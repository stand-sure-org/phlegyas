"""
Decision verifier for the blocking hook (DESIGN sections 2.1 and 5.6).

The hook holds the request it is waiting on in memory (``WaitingRequest``).
Each poll calls ``DecisionVerifier.scan()``, which reads the queue directory
and returns a resolution. Nothing that gates a decision is read back from
the pending file: request id, operation hash, time window and risk category
all come from memory.

Modes (``require_signed_decisions``):

* ``off``: today's behaviour; only the status field of the pending file.
* ``warn`` (default): status flips still count but each unsigned approval
  is audited as ``decision_unsigned``; signed decision files are verified,
  honoured when valid and audited as ``decision_invalid`` when not.
* ``enforce``: a status ``approve`` is ignored (``status_flip_ignored``);
  only a valid signed decision approves.

In every mode an unsigned *deny* is honoured (denying only tightens; DESIGN
section 1 accepts the denial-of-service risk), and it beats any approval
seen in the same scan.

``scan()`` never raises: an unreadable or hostile file means "no valid
decision", because an exception in the guard would let the tool run.
"""

from __future__ import annotations

import json
import logging
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from phlegyas.audit_log import append_line
from phlegyas.risk import effective_category, rank
from phlegyas.signing import (
    Decision,
    DecisionFormatError,
    SignatureError,
    TrustAnchors,
    parse_decision,
    verify_decision,
)

logger = logging.getLogger(__name__)

AuditFn = Callable[[str, dict[str, Any]], None]

MAX_FILE_BYTES = 64 * 1024  # decision files are small
# Pending records hold the operation (twice: as JSON and as its c14n text),
# so a large Write or heredoc is legitimately big. Still bounded.
MAX_STATUS_BYTES = 8 * 1024 * 1024
CLOCK_SKEW = timedelta(seconds=5)
DECISION_SUFFIX = ".decision.json"
_KIND_RANK = {"human": 2, "human_remote": 1, "supervisor": 0}
_UNSIGNED_DENY = ("deny", "denied", "expired")
_UNSIGNED_APPROVE = ("approve", "approved")

APPROVE = "approve"
DENY = "deny"
ESCALATE = "escalate_to_human"


@dataclass(frozen=True)
class WaitingRequest:
    """What the hook knows about the request it is blocking on (in memory)."""

    request_id: str
    operation: dict[str, Any]
    op_hash: str
    created_at: datetime
    expires_at: datetime
    category: str | None = None
    category_source: str = "none"


class _Unreadable(Exception):
    pass


def read_small_file(path: Path, limit: int = MAX_FILE_BYTES) -> bytes:
    """Read a regular file without following symlinks or blocking on FIFOs."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise _Unreadable(f"cannot open: {exc.strerror or exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _Unreadable("not a regular file")
        if info.st_size > limit:
            raise _Unreadable(f"larger than {limit} bytes")
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            raise _Unreadable(f"larger than {limit} bytes")
        return data
    finally:
        os.close(fd)


@dataclass
class DecisionVerifier:
    """Resolves one waiting request from the queue directory."""

    request: WaitingRequest
    mode: str
    anchors: TrustAnchors
    remote_ceiling: str
    queue_dir: Path
    audit: AuditFn
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    # Set once the human phase starts: a leftover supervisor escalation in
    # the status field then means "keep waiting", not a resolution.
    escalated: bool = False
    # Who answered, once scan() returns APPROVE or DENY: a signed decision's
    # signer kind, or the queue file's ``decided_by`` (unsigned, so a claim).
    # None on expiry or when nothing says. Only labels the decision log.
    decided_by: str | None = field(default=None, init=False)
    # True when that answer is a signed decision that verified.
    signed: bool = field(default=False, init=False)
    _author: str | None = field(default=None, init=False, repr=False)
    _reported: set[str] = field(default_factory=set, init=False, repr=False)

    # -- public ---------------------------------------------------------------

    def scan(self) -> str | None:
        """One pass over the queue: APPROVE, DENY, ESCALATE or None (keep waiting)."""
        try:
            return self._scan()
        except Exception as exc:  # noqa: BLE001 - must never escape the guard
            self._once("verifier_error", "verifier_error", {"error": repr(exc)})
            return None

    # -- internals ------------------------------------------------------------

    def _scan(self) -> str | None:
        self.decided_by, self.signed = None, False
        if self.clock() >= self.request.expires_at:
            return DENY

        status = self._status()
        unsigned_deny = status in _UNSIGNED_DENY
        unsigned_approve = False
        if status in _UNSIGNED_APPROVE:
            if self.mode == "off":
                self.decided_by = self._author
                return APPROVE
            if self.mode == "warn":
                self._once("unsigned", "decision_unsigned", {"status": status})
                unsigned_approve = True
            else:
                self._once("flip", "status_flip_ignored", {"status": status})

        signed: list[tuple[Decision, str]] = []
        if self.mode != "off":
            signed = self._valid_decisions()

        # An unsigned deny beats everything (fail closed); otherwise the
        # section 5.6 precedence picks among the valid signed decisions.
        if unsigned_deny:
            self.decided_by = self._author
            return DENY
        best = self._best(signed)
        if best is not None:
            result = self._consume(best)
            if result is not None:
                self.decided_by, self.signed = best[0].signer_kind, True
            return result
        if unsigned_approve:
            self.decided_by = self._author
            return APPROVE
        if status == ESCALATE and not self.escalated:
            return ESCALATE
        return None

    def _status(self) -> str | None:
        """The queue file's status; also keeps its ``decided_by`` in ``_author``."""
        self._author = None
        path = self.queue_dir / f"{self.request.request_id}.json"
        try:
            data = json.loads(read_small_file(path, MAX_STATUS_BYTES))
        except (_Unreadable, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        author = data.get("decided_by")
        if isinstance(author, str) and author:
            self._author = author[:64]
        status = data.get("status")
        return status if isinstance(status, str) else None

    def _valid_decisions(self) -> list[tuple[Decision, str]]:
        prefix = f"{self.request.request_id}."
        valid: list[tuple[Decision, str]] = []
        try:
            names = sorted(os.listdir(self.queue_dir))
        except OSError:
            return valid
        for name in names:
            if not (name.startswith(prefix) and name.endswith(DECISION_SUFFIX)):
                continue
            if name in self._reported:
                continue
            problem, decision = self._check(name)
            if problem is not None:
                self._reported.add(name)
                event = "decision_unsupported" if problem.startswith("unsupported") else None
                self.audit(event or "decision_invalid", {"file": name, "reason": problem})
                continue
            valid.append((decision, name))
        return valid

    def _check(self, name: str) -> tuple[str | None, Decision | None]:
        req = self.request
        try:
            raw = json.loads(read_small_file(self.queue_dir / name))
            decision = parse_decision(raw)
        except _Unreadable as exc:
            return f"unreadable: {exc}", None
        except (ValueError, DecisionFormatError) as exc:
            return f"malformed: {exc}", None

        if decision.request_id != req.request_id:
            return "request_id does not match the request being waited on", None
        if decision.op_hash != req.op_hash:
            return "op_hash does not match the operation being waited on", None
        try:
            verify_decision(decision, self.anchors)
        except SignatureError as exc:
            return f"signature: {exc}", None
        lo, hi = req.created_at - CLOCK_SKEW, req.expires_at + CLOCK_SKEW
        if not lo <= decision.decided_at <= hi:
            return "decided_at outside the request window", None
        if decision.decision not in ("approve", "deny"):
            return f"unsupported decision {decision.decision!r} (not before P2/P3)", None
        if decision.signer_kind == "human_remote" and decision.decision == "approve":
            category = effective_category(req.category, req.category_source)
            if rank(category) > rank(self.remote_ceiling):
                return f"remote approval above ceiling {self.remote_ceiling}", None
        return None, decision

    @staticmethod
    def _best(items: list[tuple[Decision, str]]) -> tuple[Decision, str] | None:
        """Human > human_remote > supervisor; deny beats approve; earliest wins."""
        if not items:
            return None
        return min(
            items,
            key=lambda item: (
                -_KIND_RANK[item[0].signer_kind],
                0 if item[0].decision == "deny" else 1,
                item[0].decided_at,
                item[1],
            ),
        )

    def _consume(self, item: tuple[Decision, str]) -> str | None:
        decision, name = item
        if decision.decision == "deny":
            return DENY
        marker = self.queue_dir / f"{self.request.request_id}.consumed"
        try:
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            self._once("consume", "decision_consume_failed", {"file": name, "error": str(exc)})
            return None
        try:
            os.write(fd, name.encode("utf-8"))
        finally:
            os.close(fd)
        self.audit(
            "decision_accepted",
            {"file": name, "kind": decision.signer_kind, "kid": decision.signer_kid},
        )
        return APPROVE

    def _once(self, key: str, event: str, detail: dict[str, Any]) -> None:
        if key in self._reported:
            return
        self._reported.add(key)
        self.audit(event, {"request_id": self.request.request_id, **detail})


def jsonl_audit(path: Path) -> AuditFn:
    """Audit sink that appends one JSON object per event. Never raises."""

    def _audit(event: str, detail: dict[str, Any]) -> None:
        entry = {"timestamp": datetime.now(UTC).isoformat(), "event": event, **detail}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            append_line(path, (json.dumps(entry, default=str) + "\n").encode("utf-8"))
        except OSError as exc:
            logger.warning("audit write failed (%s): %s", event, entry)
            logger.debug("audit error: %s", exc)

    return _audit
