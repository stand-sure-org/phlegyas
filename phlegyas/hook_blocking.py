"""
Blocking approval hook logic for Cygnus fleet workers.

This module contains the core logic for the blocking mode of the
phlegyas-guardrail hook. In blocking mode, the hook creates a pending
approval in the file queue and polls for resolution through a delegation
chain: supervisor first, then (if the policy turns it on) an automatic
responder, then human escalation.

The hook script (~/.claude/hooks/phlegyas-guardrail.py) imports from
this module — keeping it a thin entrypoint while all testable logic
lives here.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from phlegyas import file_queue, nudgehound
from phlegyas.file_queue import FileQueueWriter
from phlegyas.notifiers import MacOSNotifier
from phlegyas.policy import REQUIRED_UID, ResolvedPolicy, current_policy
from phlegyas.risk import CategorySource, effective_category

# The live hook treats an ImportError from this module as "advisory" (the
# tool runs). Signing needs `cryptography`; if it is missing, this module must
# still import and run_blocking_delegation must deny. So the import is guarded
# and the failure is re-raised at run time, inside the fail-closed wrapper.
try:
    from phlegyas import signing
    from phlegyas.verifier import (
        AuditFn,
        DecisionVerifier,
        WaitingRequest,
        jsonl_audit,
        read_small_file,
    )

    _SIGNING_IMPORT_ERROR: ImportError | None = None
except ImportError as _exc:  # pragma: no cover - exercised in a subprocess test
    _SIGNING_IMPORT_ERROR = _exc

APPROVE, DENY, ESCALATE = "approve", "deny", "escalate_to_human"

# The responder rewrites this file (epoch seconds) while it is running.
RESPONDER_HEARTBEAT_REL = Path("Library/Logs/phlegyas/responder.heartbeat")
RESPONDER_HEARTBEAT_MAX_AGE = 90

logger = logging.getLogger(__name__)

# Single source of truth lives in file_queue; tests patch this name to isolate.
DEFAULT_QUEUE_DIR = file_queue.DEFAULT_QUEUE_DIR


# ---------------------------------------------------------------------------
# Mode detection
# ---------------------------------------------------------------------------


def is_blocking_mode(resolved: ResolvedPolicy | None = None) -> bool:
    """Return True when the resolved policy says this session blocks on Tier 3.

    Policy comes from the protected policy.json; env (e.g.
    PHLEGYAS_APPROVAL_MODE=blocking, or being a non-interactive agent) can
    only make a session stricter. See phlegyas.policy.
    """
    if resolved is None:
        resolved = current_policy()
    return resolved.blocking


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class BlockingConfig:
    """Configuration for the blocking delegation chain."""

    supervisor_timeout: int = 60
    human_timeout: int = 120
    poll_interval: float = 2.0
    queue_dir: Path = field(default_factory=lambda: DEFAULT_QUEUE_DIR)
    supervisor_id: str | None = None
    workflow_id: str | None = None
    agent_id: str | None = None
    cygnus_api_url: str = "http://localhost:4000"
    # Signed decisions (DESIGN section 5). Filled from policy by get_blocking_config.
    require_signed_decisions: str = "warn"
    remote_ceiling: str = "moderate_risk"
    trust_dir: Path | None = None  # None: signing.TRUST_DIR
    trust_uid: int = REQUIRED_UID
    audit_path: Path | None = None  # None: next to the queue dir
    # Automatic responder, asked before the human. 0: no such phase.
    responder_timeout: int = 0
    responder_heartbeat: Path | None = None
    # What the guard knows about the call (cwd, judged_as, ...), for the queue file.
    context: dict[str, Any] = field(default_factory=dict)
    # Output: who answered (DecisionVerifier.decided_by), for the guard's log.
    decided_by: str | None = None
    signed: bool = False  # whether that answer carried a valid signature

    def audit_sink(self) -> AuditFn:
        if _SIGNING_IMPORT_ERROR is not None:
            raise _SIGNING_IMPORT_ERROR
        path = self.audit_path or self.queue_dir.parent / "phlegyas-hook-audit.jsonl"
        return jsonl_audit(path)


def get_blocking_config(
    resolved: ResolvedPolicy | None = None,
    env: Mapping[str, str] | None = None,
) -> BlockingConfig:
    """Build a BlockingConfig from the resolved policy plus non-security env.

    Queue dir and timeouts come from policy (env may only shorten timeouts,
    already applied by resolve_policy). Identity and endpoint values still
    come from env: they are routing information, not security switches.
    """
    if env is None:
        env = os.environ
    if resolved is None:
        resolved = current_policy(env)

    def _safe_float(var: str, default: float) -> float:
        try:
            value = float(env.get(var, str(default)))
        except ValueError:
            logger.warning("Invalid %s, using default %s", var, default)
            return default
        # Polling cadence is not a security switch, but keep it sane.
        return value if 0.05 <= value <= 10.0 else default

    home = env.get("HOME", "")
    return BlockingConfig(
        supervisor_timeout=resolved.supervisor_timeout_seconds,
        human_timeout=resolved.human_timeout_seconds,
        poll_interval=_safe_float("PHLEGYAS_POLL_INTERVAL_SECONDS", 2.0),
        queue_dir=resolved.queue_dir if resolved.queue_dir is not None else DEFAULT_QUEUE_DIR,
        supervisor_id=env.get("CYGNUS_SUPERVISOR_ID"),
        workflow_id=env.get("CYGNUS_WORKFLOW_ID"),
        agent_id=env.get("CYGNUS_AGENT_ID"),
        cygnus_api_url=env.get("CYGNUS_API_URL", "http://localhost:4000"),
        require_signed_decisions=resolved.require_signed_decisions,
        remote_ceiling=resolved.remote_ceiling,
        # Interactive sessions have a human at hand: ask them, not the responder.
        responder_timeout=resolved.responder_timeout_seconds if resolved.noninteractive else 0,
        responder_heartbeat=Path(home) / RESPONDER_HEARTBEAT_REL if os.path.isabs(home) else None,
    )


# ---------------------------------------------------------------------------
# Pending approval creation
# ---------------------------------------------------------------------------


def create_pending_approval(
    tool_name: str,
    input_data: dict,
    config: BlockingConfig,
) -> str | None:
    """Create a pending approval file; return its request_id or None."""
    request = create_waiting_request(tool_name, input_data, config)
    return request.request_id if request is not None else None


def create_waiting_request(
    tool_name: str,
    input_data: dict,
    config: BlockingConfig,
) -> WaitingRequest | None:
    """
    Create a v3 pending approval file and return the in-memory request.

    The returned WaitingRequest (operation, op_hash, window, category) is
    what the verifier checks decisions against; nothing is read back from
    the file. Returns None on any failure, including an operation that
    cannot be canonicalized (the caller fails closed).
    """
    try:
        request_id = str(uuid.uuid4())
        now = datetime.now(UTC).replace(microsecond=0)
        # Every phase plus a buffer: the verifier denies once this has passed.
        ttl = config.supervisor_timeout + config.responder_timeout + config.human_timeout + 60
        operation = signing.operation_of(tool_name, input_data)
        operation_fields = {
            "operation": operation,
            "operation_c14n": signing.operation_c14n(operation),
            "op_hash": signing.op_hash(operation),
        }

        # Build a minimal object compatible with FileQueueWriter.write_pending()
        # which accesses attributes on the pending object.
        pending = _MinimalPending(
            request_id=request_id,
            tool_name=tool_name,
            reason="Ambiguous operation (blocking hook evaluation)",
            # The hook runs no AI evaluation: no confidence, no category.
            # Policy treats this as high_risk; humans see UNCLASSIFIED.
            confidence=None,
            category=None,
            category_source=CategorySource.NONE,
            workflow_id=config.workflow_id,
            agent_id=config.agent_id,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl),
        )

        writer = FileQueueWriter(queue_dir=config.queue_dir, resolve_ttl=0)
        input_summary = FileQueueWriter.summarize_input(tool_name, input_data)

        result = writer.write_pending(
            pending,
            input_summary,
            supervisor_id=config.supervisor_id,
            source="hook",
            operation_fields=operation_fields,
            context=config.context,
        )

        if result is None:
            logger.error("FileQueueWriter.write_pending returned None")
            return None

        logger.info(f"Created pending approval {request_id} for {tool_name}")
        return WaitingRequest(
            request_id=request_id,
            operation=operation,
            op_hash=operation_fields["op_hash"],
            created_at=pending.created_at,
            expires_at=pending.expires_at,
            category=None,
            category_source=CategorySource.NONE.value,
        )

    except Exception as e:
        logger.error(f"Failed to create pending approval: {e}")
        return None


@dataclass
class _MinimalPending:
    """Minimal duck-typed object compatible with FileQueueWriter.write_pending()."""

    request_id: str
    tool_name: str
    reason: str
    confidence: float | None
    workflow_id: str | None
    agent_id: str | None
    created_at: datetime
    expires_at: datetime
    category: str | None = None
    category_source: str = CategorySource.NONE


# ---------------------------------------------------------------------------
# Polling
# ---------------------------------------------------------------------------


def poll_for_resolution(
    request_id: str,
    timeout_seconds: float,
    poll_interval: float,
    queue_dir: Path,
    *,
    verifier: DecisionVerifier | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> str | None:
    """
    Poll the file queue for a resolution on the given request_id.

    With a *verifier*, each poll is one ``verifier.scan()`` (signed
    decisions, policy mode, wall-clock expiry). Without one, only the status
    field is read (the pre-S3 behaviour, i.e. mode ``off``).

    Deadlines use the wall clock, not ``time.monotonic()``, which pauses
    while the Mac sleeps (DESIGN section 5.7).

    Returns:
        "approve" — approved (normalizes "approved" too)
        "deny" — denied (normalizes "denied" too)
        "escalate_to_human" — supervisor explicitly escalated
        None — timed out without resolution
    """
    deadline = clock() + timeout_seconds
    queue_file = queue_dir / f"{request_id}.json"

    while True:
        if verifier is not None:
            result = verifier.scan()
            if result is not None:
                return result
        else:
            result = _legacy_status(queue_file)
            if result is not None:
                return result
        if clock() >= deadline:
            return None  # Timed out
        sleep(poll_interval)


def _legacy_status(queue_file: Path) -> str | None:
    try:
        if queue_file.exists():
            data = json.loads(queue_file.read_text())
            status = data.get("status", "pending")
            if status in ("approve", "approved"):
                return APPROVE
            if status in ("deny", "denied", "expired"):
                return DENY
            if status == ESCALATE:
                return ESCALATE
    except (json.JSONDecodeError, OSError, AttributeError):
        # File in mid-write or read error; retry next cycle
        pass
    return None


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------


def notify_supervisor(
    request_id: str,
    tool_name: str,
    input_summary: str,
    config: BlockingConfig,
) -> None:
    """
    Best-effort notification to the Cygnus supervisor.

    1. HTTP POST to cygnus_api_url/api/approvals/notify (stdlib urllib, 2s timeout)
    2. macOS system notification

    Never raises, never blocks beyond the 2s HTTP timeout.
    """
    # HTTP POST to Cygnus supervisor API
    # SSRF guard: only allow localhost targets
    try:
        from urllib.parse import urlparse

        parsed = urlparse(config.cygnus_api_url)
        if parsed.scheme not in ("http", "https"):
            logger.warning("CYGNUS_API_URL has invalid scheme: %s", parsed.scheme)
            return
        if parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            logger.warning("CYGNUS_API_URL must be localhost, got: %s", parsed.hostname)
            return
    except Exception:
        logger.warning("Failed to parse CYGNUS_API_URL: %s", config.cygnus_api_url)
        return

    try:
        data = json.dumps(
            {
                "type": "worker_blocked",
                "request_id": request_id,
                "workflow_id": config.workflow_id,
                "agent_id": config.agent_id,
                "supervisor_id": config.supervisor_id,
                "tool_name": tool_name,
                "input_summary": input_summary,
            }
        ).encode()

        req = urllib.request.Request(
            f"{config.cygnus_api_url}/api/approvals/notify",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=2)
    except Exception as exc:
        logger.debug("HTTP notification to supervisor failed for %s: %s", request_id, exc)

    try:  # runs in the guard, in the agent's environment: NudgeHound's own folder only
        nudgehound.approval_waiting(tool_name, request_id, default_folder_only=True)
    except Exception as exc:
        logger.debug("NudgeHound nudge failed for %s: %s", request_id, exc)

    # macOS notification
    try:
        notifier = MacOSNotifier()
        notifier.notify(
            tool_name=tool_name,
            reason=f"Worker blocked: {input_summary}",
            request_id=request_id,
        )
    except Exception as exc:
        logger.debug("macOS notification failed for %s: %s", request_id, exc)


def notify_human_escalation(
    request_id: str,
    tool_name: str,
    input_summary: str,
    config: BlockingConfig,
) -> None:
    """
    Notify human that supervisor timed out and approval is needed.

    1. Slack notification (if phlegyas[slack] is installed and configured)
    2. macOS system notification

    Never raises.
    """
    # Slack notification (best-effort)
    try:
        from phlegyas.slack import SlackApprovalService

        if SlackApprovalService.is_available():
            import asyncio

            service = SlackApprovalService()

            async def _send():
                await service.notify_pending(
                    tool_name=tool_name,
                    input_data={"summary": input_summary},
                    reasoning=f"Supervisor timeout — escalated to human: {input_summary}",
                    # Hook requests are unclassified, which counts as high_risk.
                    category=effective_category(None, CategorySource.NONE),
                    request_id=request_id,
                )

            asyncio.run(_send())
    except Exception as exc:
        logger.debug("Slack escalation failed for %s: %s", request_id, exc)

    try:  # runs in the guard, in the agent's environment: NudgeHound's own folder only
        nudgehound.approval_waiting(tool_name, request_id, default_folder_only=True)
    except Exception as exc:
        logger.debug("NudgeHound nudge failed for %s: %s", request_id, exc)

    # macOS notification
    try:
        notifier = MacOSNotifier()
        notifier.notify(
            tool_name=tool_name,
            reason=f"Supervisor timeout — needs human approval: {input_summary}",
            request_id=request_id,
        )
    except Exception as exc:
        logger.debug("macOS escalation notification failed for %s: %s", request_id, exc)


# ---------------------------------------------------------------------------
# Responder
# ---------------------------------------------------------------------------


def responder_alive(heartbeat: Path | None, clock: Callable[[], float] = time.time) -> bool:
    """True when the responder wrote its heartbeat recently. Never raises.

    The file is user-writable, so this is a liveness check, not a control: a
    forged heartbeat only delays the human's notification.
    """
    if heartbeat is None:
        return False
    try:
        age = clock() - int(read_small_file(heartbeat, 64))
    except Exception:  # noqa: BLE001 - missing, unreadable or garbage: not running
        return False
    return -5 <= age <= RESPONDER_HEARTBEAT_MAX_AGE


# ---------------------------------------------------------------------------
# Full delegation chain
# ---------------------------------------------------------------------------


def run_blocking_delegation(
    tool_name: str,
    input_data: dict,
    config: BlockingConfig,
) -> int:
    """
    Run the blocking delegation chain.

    Phase 1: Notify supervisor, poll for supervisor_timeout seconds.
    Responder phase: if configured and running, poll for responder_timeout
    seconds. Nobody is notified; the responder watches the queue.
    Phase 2: Escalate to human, poll for human_timeout seconds.

    If supervisor_id is absent, skip Phase 1 and go directly to Phase 2.
    Under ``enforce`` Phase 1 and the responder phase are skipped too: no
    supervisor decision can verify until P3 grants exist. With no trust anchor installed,
    ``enforce`` denies at once (nothing could approve).

    Returns:
        0 — approved (allow tool)
        2 — denied (block tool); also on any internal error
    """
    try:
        return _run_blocking_delegation(tool_name, input_data, config)
    except Exception as exc:  # noqa: BLE001 - an exception would let the tool run
        logger.error("Blocking delegation failed, failing closed: %r", exc)
        return 2


def _run_blocking_delegation(tool_name: str, input_data: dict, config: BlockingConfig) -> int:
    if _SIGNING_IMPORT_ERROR is not None:
        raise _SIGNING_IMPORT_ERROR
    audit = config.audit_sink()
    mode = config.require_signed_decisions
    anchors = signing.TrustAnchors()
    if mode != "off":
        trust_dir = config.trust_dir if config.trust_dir is not None else signing.TRUST_DIR
        anchors = signing.load_trust_anchors(trust_dir, required_uid=config.trust_uid)
        for note in anchors.notes:
            if mode == "enforce" or not note.startswith("trust_anchors_absent"):
                audit("trust_anchor_note", {"note": note})
    if mode == "enforce" and not anchors.any:
        audit("enforce_no_anchors", {"tool_name": tool_name})
        logger.warning("Signed decisions enforced but no trust anchor installed: deny")
        return 2

    request = create_waiting_request(tool_name, input_data, config)
    if request is None:
        logger.error("Failed to create pending approval — fail closed")
        return 2  # Fail closed

    verifier = DecisionVerifier(
        request=request,
        mode=mode,
        anchors=anchors,
        remote_ceiling=config.remote_ceiling,
        queue_dir=config.queue_dir,
        audit=audit,
    )
    try:
        return _delegate(tool_name, input_data, config, verifier, audit, mode)
    finally:
        config.decided_by, config.signed = verifier.decided_by, verifier.signed
        try:  # in the guard, in the agent's environment: NudgeHound's own folder only
            nudgehound.approval_answered(request.request_id, default_folder_only=True)
        except Exception as exc:
            logger.debug("NudgeHound recall failed for %s: %s", request.request_id, exc)


def _delegate(
    tool_name: str,
    input_data: dict,
    config: BlockingConfig,
    verifier: DecisionVerifier,
    audit: AuditFn,
    mode: str,
) -> int:
    request_id = verifier.request.request_id
    input_summary = FileQueueWriter.summarize_input(tool_name, input_data)

    has_supervisor = config.supervisor_id is not None and config.workflow_id is not None
    result = None

    # Phase 1: Supervisor delegation
    if has_supervisor and mode != "enforce":
        notify_supervisor(request_id, tool_name, input_summary, config)

        result = poll_for_resolution(
            request_id=request_id,
            timeout_seconds=config.supervisor_timeout,
            poll_interval=config.poll_interval,
            queue_dir=config.queue_dir,
            verifier=verifier,
        )

        if result == APPROVE:
            return 0
        if result == DENY:
            return 2
        # ESCALATE or None (timeout): fall through

    # Responder phase, unless the supervisor asked for a human
    if config.responder_timeout > 0 and mode != "enforce" and result != ESCALATE:
        if responder_alive(config.responder_heartbeat):
            result = poll_for_resolution(
                request_id=request_id,
                timeout_seconds=config.responder_timeout,
                poll_interval=config.poll_interval,
                queue_dir=config.queue_dir,
                verifier=verifier,
            )
            if result == APPROVE:
                return 0
            if result == DENY:
                return 2
        else:
            audit("responder_not_running", {"request_id": request_id})

    # Phase 2: Human escalation
    verifier.escalated = True
    notify_human_escalation(request_id, tool_name, input_summary, config)

    result = poll_for_resolution(
        request_id=request_id,
        timeout_seconds=config.human_timeout,
        poll_interval=config.poll_interval,
        queue_dir=config.queue_dir,
        verifier=verifier,
    )

    if result == APPROVE:
        return 0

    # Deny on timeout, escalation with no one left, or explicit deny
    return 2
