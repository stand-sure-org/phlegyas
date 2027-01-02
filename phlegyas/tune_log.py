"""Reads the guard's decision log for ``phlegyas-tune report``.

Any process running as the user can write that log, and agents write most of the text in it.
So every field is checked here, and a wrong one reads as missing: lines never stop the report,
and a name is kept only if it is one the guard uses.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, BinaryIO

from phlegyas.audit_log import MAX_LINE_BYTES
from phlegyas.policy import GATE_CLASSES
from phlegyas.self_test import DANGEROUS

OTHER = "other"
HOOKS = ("claude", "agy")
DECISIONS = ("allow", "ask", "force_ask", "deny")
TIERS = (
    "tier1_dangerous",
    "tier1_unavailable",
    "tier1_unavailable_fail_open",
    "deny_patterns_invalid",
    "gated_action_uncovered",
    "tier2_safe",
    "tier2_5_trusted_script",
    "tier3_unsigned_approved",
    "tier3_human_approved",
    "tier3_human_denied",
    "tier3_supervisor_approved",
    "tier3_supervisor_denied",
    "tier3_responder_approved",
    "tier3_responder_denied",
    "approvals_skipped",
    "advisory_passthrough",
    "unparseable",
    "guard_error",
    "agy",
)
PERMISSION_MODES = ("default", "acceptEdits", "auto", "plan", "dontAsk", "bypassPermissions")
OUTCOMES = ("ask", "deny", "covered")

_TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")
# What audit_log and sanitize leave where they took text out.
_CUT_OR_MASKED = ("…[truncated ", "***REDACTED***")


@dataclass(frozen=True)
class Gate:
    """What the line says about a gated action."""

    classes: tuple[str, ...]
    complete: bool  # it lists every class, not only the first
    would: str | None
    enforced: bool


@dataclass(frozen=True)
class Row:
    ts: str | None
    hook: str
    decision: str
    tier: str
    tool: str
    judged_as: str
    reason: str
    input: dict[str, Any]
    session: str | None
    noninteractive: bool | None
    permission_mode: str | None
    gate: Gate | None
    skipped_would: str | None  # approvals_skipped: what enforce would do
    has_permission_mode: bool

    @property
    def whole_input(self) -> bool:
        """Whether the log holds all of the call: nothing cut, nothing masked."""
        if self.input.get("_truncated") is True:
            return False
        text = json.dumps(self.input, ensure_ascii=False, default=str)
        return not any(mark in text for mark in _CUT_OR_MASKED)


@dataclass
class Log:
    rows: list[Row] = field(default_factory=list)
    duplicates: int = 0
    unreadable: int = 0
    self_tests: int = 0
    undated: int = 0  # dropped by --days: no valid time

    @property
    def first(self) -> str | None:
        return min((r.ts for r in self.rows if r.ts), default=None)

    @property
    def last(self) -> str | None:
        return max((r.ts for r in self.rows if r.ts), default=None)


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _one_of(value: Any, known: tuple[str, ...]) -> str:
    return value if isinstance(value, str) and value in known else OTHER


def _time(value: Any) -> str | None:
    if not isinstance(value, str) or not _TS.fullmatch(value):
        return None
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def _gate(value: Any) -> Gate | None:
    if not isinstance(value, dict):
        return None
    listed = value.get("classes")
    complete = isinstance(listed, list)
    found = listed if complete else [value.get("class")]
    classes = tuple(c for c in GATE_CLASSES if c in found)
    would = value.get("would")
    return Gate(
        classes=classes,
        complete=complete,
        would=would if isinstance(would, str) and would in OUTCOMES else None,
        enforced=value.get("mode") == "enforce",
    )


def _row(data: dict[str, Any]) -> Row:
    skipped = data.get("approvals_skipped")
    skipped = skipped if isinstance(skipped, dict) else {}
    would = skipped.get("would")
    mode = data.get("permission_mode", skipped.get("session"))
    noninteractive = data.get("noninteractive")
    inp = data.get("input")
    return Row(
        ts=_time(data.get("ts")),
        hook=_one_of(data.get("hook"), HOOKS),
        decision=_one_of(data.get("decision"), DECISIONS),
        tier=_one_of(data.get("tier"), TIERS),
        tool=_text(data.get("tool")),
        judged_as=_text(data.get("judged_as")),
        reason=_text(data.get("reason")),
        input=inp if isinstance(inp, dict) else {},
        session=_text(data.get("session_id")) or None,
        noninteractive=noninteractive if isinstance(noninteractive, bool) else None,
        permission_mode=None if mode is None else _one_of(mode, PERMISSION_MODES),
        gate=_gate(data.get("gated_action")),
        skipped_would=would if would in ("ask", "deny") else None,
        has_permission_mode="permission_mode" in data,
    )


def _is_self_test(row: Row) -> bool:
    """The guard's own dangerous sample, as an installer's check sends it: no session."""
    tool, sample = DANGEROUS
    return (
        row.tier == "tier1_dangerous"
        and row.session is None
        and row.tool == tool
        and row.input == sample
    )


def _lines(source: BinaryIO) -> Iterator[bytes | None]:
    """Each line, or None for one longer than the guard writes (never held in full)."""
    while chunk := source.readline(MAX_LINE_BYTES + 1):
        if chunk.endswith(b"\n") or len(chunk) <= MAX_LINE_BYTES:
            yield chunk
            continue
        while chunk and not chunk.endswith(b"\n"):
            chunk = source.readline(MAX_LINE_BYTES + 1)
        yield None


def _parse(line: bytes | None) -> Row | None:
    if line is None:
        return None
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):  # bad JSON, bad UTF-8, an absurd number
        return None
    return _row(data) if isinstance(data, dict) else None


def read(sources: Iterable[BinaryIO], *, days: int | None = None) -> Log:
    """Every usable line of every source. Order doesn't matter; a repeated line counts once."""
    log = Log()
    seen: set[bytes] = set()
    for source in sources:
        for line in _lines(source):
            key = None if line is None else line.strip()
            if key == b"":
                continue
            if key is not None and key in seen:
                log.duplicates += 1
                continue
            row = _parse(line)
            if row is None:
                log.unreadable += 1
                continue
            seen.add(key or b"")
            if _is_self_test(row):
                log.self_tests += 1
            else:
                log.rows.append(row)
    if days is not None:
        dated = [(datetime.fromisoformat(r.ts), r) for r in log.rows if r.ts]
        log.undated = len(log.rows) - len(dated)
        newest = max((ts for ts, _ in dated), default=None)
        log.rows = [r for ts, r in dated if newest - ts <= timedelta(days=days)]
    return log
