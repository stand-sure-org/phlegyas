"""
Security policy for the guard (DESIGN v1.2 section 3).

Policy comes from a root-owned ``policy.json``. Environment variables are
agent-controllable (an agent can write a project ``.claude/settings.local.json``
with an ``env`` block), so they may only *tighten* policy, never loosen it.
Security switches that cannot be expressed as "tighter" (queue location,
fail-open, remote ceiling) are never read from env at all.

Everything here is pure: callers inject the path, the required owner and the
environment, which keeps the rules testable without root.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from phlegyas.tool_alias import ToolAlias, parse_aliases

POLICY_PATH = Path("/Library/Application Support/Phlegyas/policy.json")
REQUIRED_UID = 0  # root

APPROVAL_MODES = ("advisory", "blocking")  # ordered loosest -> tightest
SIGNED_LEVELS = ("off", "warn", "enforce")  # ordered loosest -> tightest
GATED_LEVELS = ("off", "log", "enforce")  # ordered loosest -> tightest (ask-gate, DESIGN s7)
# Classes of gated action, each with its own mode (gated_actions_by_class); gated_actions is
# the default for any class not named. Only "merge" can ever be covered by a standing rule.
GATE_CLASSES = ("merge", "merge_admin", "repo_delete", "api_delete", "ruleset_write", "pr_approve")
CATEGORIES = ("benign", "moderate_risk", "high_risk", "critical")
SCHEMA_VERSION = 1

# Env vars that used to be security switches. They are ignored by the guard and
# their presence is noted so tampering attempts show up in the audit trail.
_IGNORED_ENV = ("PHLEGYAS_QUEUE_DIR", "PHLEGYAS_GUARD_FAIL_OPEN", "PHLEGYAS_REMOTE_CEILING")

# Signals that a session is not interactive. All are agent-controlled, so they
# can only switch the *non-interactive* (stricter) defaults on, never off.
_NONINTERACTIVE_ENV = ("CYGNUS_AGENT_ID", "CYGNUS_WORKFLOW_ID")


@dataclass(frozen=True)
class Policy:
    """Policy as loaded from disk (or compiled-in defaults)."""

    approval_mode: str = "advisory"
    approval_mode_noninteractive: str = "blocking"
    require_signed_decisions: str = "warn"
    fail_open: bool = False
    queue_dir: Path | None = None  # None: the package default queue dir
    remote_ceiling: str = "moderate_risk"
    supervisor_timeout_seconds: int = 60
    human_timeout_seconds: int = 120
    # How long an automatic responder may answer an unattended session before a
    # human is notified. 0: no such phase.
    responder_timeout_seconds: int = 0
    tool_aliases: tuple[ToolAlias, ...] = ()
    gated_actions: str = "log"
    # A separate key, not a dict in gated_actions: runtimes before it ignore unknown keys,
    # so rolling back never makes a policy invalid.
    gated_actions_by_class: dict[str, str] = field(default_factory=dict)
    # Unclear calls in a session that skips Claude Code's own approvals.
    skipped_approvals: str = "log"
    protected: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)

    def replace(self, **changes: Any) -> Policy:
        return replace(self, **changes)


DEFAULT_POLICY = Policy()


@dataclass(frozen=True)
class ResolvedPolicy:
    """Policy after applying the tighten-only environment overlay."""

    approval_mode: str
    require_signed_decisions: str
    fail_open: bool
    queue_dir: Path | None
    remote_ceiling: str
    supervisor_timeout_seconds: int
    human_timeout_seconds: int
    noninteractive: bool
    protected: bool
    notes: tuple[str, ...]
    tool_aliases: tuple[ToolAlias, ...] = ()
    responder_timeout_seconds: int = 0
    gated_actions: str = "log"
    gated_actions_by_class: dict[str, str] = field(default_factory=dict)
    skipped_approvals: str = "log"

    @property
    def blocking(self) -> bool:
        return self.approval_mode == "blocking"


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _unprotected(reason: str) -> Policy:
    return DEFAULT_POLICY.replace(notes=(f"policy_unprotected: {reason}",))


def check_owner_and_mode(path: Path, required_uid: int, what: str) -> str | None:
    """Why `path` cannot be trusted as root-protected, or None if it can."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return f"{what} {path} is a symlink"
    if st.st_uid != required_uid:
        return f"{what} {path} owner uid {st.st_uid} != {required_uid}"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{what} {path} is group- or world-writable"
    return None


def _positive_int(value: Any) -> bool:
    return _non_negative_int(value) and value > 0


def _non_negative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


_VALIDATORS = {
    "approval_mode": lambda v: v in APPROVAL_MODES,
    "approval_mode_noninteractive": lambda v: v in APPROVAL_MODES,
    "require_signed_decisions": lambda v: v in SIGNED_LEVELS,
    "fail_open": lambda v: isinstance(v, bool),
    "queue_dir": lambda v: isinstance(v, str) and v != "",
    "remote_ceiling": lambda v: v in CATEGORIES,
    "supervisor_timeout_seconds": _positive_int,
    "human_timeout_seconds": _positive_int,
    "responder_timeout_seconds": _non_negative_int,
    "tool_aliases": lambda v: parse_aliases(v) is not None,
    "gated_actions": lambda v: v in GATED_LEVELS,
    "skipped_approvals": lambda v: v in GATED_LEVELS,
    "gated_actions_by_class": lambda v: (
        isinstance(v, dict) and all(k in GATE_CLASSES and m in GATED_LEVELS for k, m in v.items())
    ),
}


def load_policy(path: Path = POLICY_PATH, *, required_uid: int = REQUIRED_UID) -> Policy:
    """Load policy.json if it is protected and valid; otherwise defaults.

    Never raises. Any failure yields compiled-in defaults with a
    ``policy_unprotected`` note explaining why.
    """
    try:
        if not os.path.lexists(path):
            return _unprotected(f"{path} missing")
        problem = check_owner_and_mode(path, required_uid, "file") or check_owner_and_mode(
            path.parent, required_uid, "directory"
        )
        if problem:
            return _unprotected(problem)
        data = path.read_bytes()
    except (OSError, ValueError) as exc:
        return _unprotected(f"invalid {path}: {exc}")
    return parse_policy(data, path)


def parse_policy(data: bytes, path: Path) -> Policy:
    """The policy in ``data``, read from ``path`` (only named in the notes)."""
    try:
        raw = json.loads(data.decode("utf-8"))
    except ValueError as exc:
        return _unprotected(f"invalid {path}: {exc}")

    if not isinstance(raw, dict):
        return _unprotected(f"invalid {path}: not a JSON object")
    if raw.get("version") != SCHEMA_VERSION:
        return _unprotected(f"invalid {path}: version must be {SCHEMA_VERSION}")

    values: dict[str, Any] = {}
    for key, ok in _VALIDATORS.items():
        if key not in raw:
            continue
        try:
            valid = ok(raw[key])
        except Exception:  # noqa: BLE001 - load_policy never raises
            valid = False
        if not valid:
            return _unprotected(f"invalid {path}: bad value for {key!r}")
        values[key] = raw[key]

    if "queue_dir" in values:
        values["queue_dir"] = Path(values["queue_dir"]).expanduser()
    if "tool_aliases" in values:
        values["tool_aliases"] = parse_aliases(values["tool_aliases"])
    return DEFAULT_POLICY.replace(protected=True, notes=(), **values)


# ---------------------------------------------------------------------------
# Environment overlay (tighten only)
# ---------------------------------------------------------------------------


def _tighter(levels: tuple[str, ...], current: str, requested: str | None) -> str:
    if requested is None:
        return current
    requested = requested.strip().lower()
    if requested not in levels:
        return current
    return max(current, requested, key=levels.index)


def _shorter(current: int, requested: str | None) -> int:
    if requested is None:
        return current
    try:
        value = int(requested.strip())
    except ValueError:
        return current
    return value if 0 < value < current else current


def is_noninteractive(env: Mapping[str, str]) -> bool:
    """Best-effort detection of an unattended session.

    Signals are agent-controlled; hiding them only means the interactive
    defaults apply, which is a documented residual risk (DESIGN section 1).
    """
    if any(env.get(name) for name in _NONINTERACTIVE_ENV):
        return True
    if env.get("PHLEGYAS_NONINTERACTIVE", "").strip().lower() in ("1", "true", "yes"):
        return True
    return env.get("CLAUDE_CODE_ENTRYPOINT", "").startswith("sdk")


def resolve_policy(policy: Policy, env: Mapping[str, str]) -> ResolvedPolicy:
    """Apply the tighten-only env overlay to a loaded policy."""
    notes = list(policy.notes)
    for name in _IGNORED_ENV:
        if name in env:
            notes.append(f"env_ignored: {name} is not honoured by the guard")

    noninteractive = is_noninteractive(env)
    base_mode = policy.approval_mode
    if noninteractive:
        # The interactive mode is a floor even for non-interactive sessions.
        base_mode = max(
            policy.approval_mode_noninteractive, policy.approval_mode, key=APPROVAL_MODES.index
        )

    return ResolvedPolicy(
        approval_mode=_tighter(APPROVAL_MODES, base_mode, env.get("PHLEGYAS_APPROVAL_MODE")),
        require_signed_decisions=_tighter(
            SIGNED_LEVELS,
            policy.require_signed_decisions,
            env.get("PHLEGYAS_REQUIRE_SIGNED_DECISIONS"),
        ),
        fail_open=policy.fail_open,
        queue_dir=policy.queue_dir,
        remote_ceiling=policy.remote_ceiling,
        supervisor_timeout_seconds=_shorter(
            policy.supervisor_timeout_seconds, env.get("PHLEGYAS_SUPERVISOR_TIMEOUT_SECONDS")
        ),
        human_timeout_seconds=_shorter(
            policy.human_timeout_seconds, env.get("PHLEGYAS_HUMAN_TIMEOUT_SECONDS")
        ),
        noninteractive=noninteractive,
        protected=policy.protected,
        notes=tuple(notes),
        # Never from env: an alias lets Tier 2 approve a tool.
        tool_aliases=policy.tool_aliases,
        # Never from env either: it lets something other than a human answer.
        responder_timeout_seconds=policy.responder_timeout_seconds,
        gated_actions=_tighter(
            GATED_LEVELS, policy.gated_actions, env.get("PHLEGYAS_GATED_ACTIONS")
        ),
        gated_actions_by_class={
            cls: _tighter(GATED_LEVELS, mode, env.get("PHLEGYAS_GATED_ACTIONS"))
            for cls, mode in policy.gated_actions_by_class.items()
        },
        skipped_approvals=_tighter(
            GATED_LEVELS, policy.skipped_approvals, env.get("PHLEGYAS_SKIPPED_APPROVALS")
        ),
    )


def gated_mode(resolved: ResolvedPolicy, classes: tuple[str, ...]) -> str:
    """The tightest mode among an action's classes (an admin merge is also a merge)."""
    by_class = getattr(resolved, "gated_actions_by_class", {}) or {}
    default = getattr(resolved, "gated_actions", "log")
    modes = [by_class.get(c, default) for c in classes] or [default]
    return max(modes, key=GATED_LEVELS.index)


def gated_modes(resolved: ResolvedPolicy) -> tuple[str, ...]:
    """Every mode that applies to some class (for the step's early exit and fallback)."""
    return tuple(gated_mode(resolved, (c,)) for c in GATE_CLASSES)


def current_policy(env: Mapping[str, str] | None = None) -> ResolvedPolicy:
    """Load the installed policy and resolve it against the given env."""
    return resolve_policy(
        load_policy(POLICY_PATH, required_uid=REQUIRED_UID),
        os.environ if env is None else env,
    )
