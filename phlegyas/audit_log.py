"""Guard decision log: one JSONL line per decision, in the user's own log folder.

    ~/Library/Logs/phlegyas/guard.jsonl   (dir 0700, file 0600)

Written by the PreToolUse guard and the agy adapter after the decision is final.
It is a record for humans ("why was this blocked?"), not a control: it lives in
a user-writable place, so nothing reads it back to make a decision.

Rules:
- Never raise. Every failure (no HOME, unwritable folder, a symlink in the
  way, a masking bug) is swallowed; the caller's decision stands.
- HOME comes from the hook's environment mapping, never from ``os.environ``
  or ``Path.home()``, so tests that pass ``env={}`` never touch a real home.
- Inputs are masked with ``sanitize_value`` before truncation, and each line
  is bounded, written with a single ``os.write`` on an O_APPEND descriptor.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from phlegyas.sanitize import sanitize_value

LOG_REL = Path("Library/Logs/phlegyas/guard.jsonl")
MAX_FIELD_CHARS = 2000
MAX_LINE_BYTES = 8192


def log_path(env: Mapping[str, str]) -> Path | None:
    home = env.get("HOME", "")
    if not home or not os.path.isabs(home):
        return None
    return Path(home) / LOG_REL


def _version() -> str:
    try:
        from phlegyas import __version__

        return str(__version__)
    except Exception:  # noqa: BLE001
        return "unknown"


def _clip(value: Any, limit: int = MAX_FIELD_CHARS) -> Any:
    if isinstance(value, str):
        if len(value) <= limit:
            return value
        return value[:limit] + f"…[truncated {len(value) - limit} chars]"
    if isinstance(value, dict):
        return {str(k): _clip(v, limit) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_clip(v, limit) for v in value]
    if value is None or isinstance(value, bool | int | float):
        return value
    return _clip(repr(value), limit)


def _encode(record: dict[str, Any]) -> bytes:
    line = json.dumps(record, ensure_ascii=False, default=str).encode() + b"\n"
    if len(line) <= MAX_LINE_BYTES:
        return line
    # Too big even after per-field clipping: keep the shape, drop the bulk.
    record = dict(record)
    inp = record.get("input")
    keys = list(inp)[:20] if isinstance(inp, dict) else []
    record["input"] = {"_truncated": True, "_keys": keys}
    record["reason"] = _clip(record.get("reason"), 500)
    line = json.dumps(record, ensure_ascii=False, default=str).encode() + b"\n"
    return line[: MAX_LINE_BYTES - 1].rstrip(b"\n") + b"\n" if len(line) > MAX_LINE_BYTES else line


def _append(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    append_line(path, data)


def append_line(path: Path, data: bytes) -> None:
    """Append to a regular file. Anything else (a pipe, say) is an OSError, never a wait."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a regular file")
        os.write(fd, data)
    finally:
        os.close(fd)


_SESSION_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def session_id(raw: str, key: str) -> str | None:
    """The session's id from a hook's stdin, to join this log with others. Never raises.

    It comes from the client, but only labels a line: nothing decides on it.
    """
    try:
        value = json.loads(raw).get(key)
    except (ValueError, AttributeError, TypeError, RecursionError):
        return None
    return value if isinstance(value, str) and _SESSION_ID.fullmatch(value) else None


def record_decision(
    env: Mapping[str, str],
    *,
    hook: str,
    decision: str,
    tier: str,
    tool: str | None,
    input_data: Any,
    reason: str | None = None,
    judged_as: str | None = None,
    context: Mapping[str, Any] | None = None,
    session: str | None = None,
    notes: tuple[str, ...] | list[str] | None = None,
) -> None:
    """Append one decision. Never raises."""
    try:
        path = log_path(env)
        if path is None:
            return
        record: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            + f".{int(time.time() * 1000) % 1000:03d}Z",
            "hook": hook,
            "decision": decision,
            "tier": tier,
            "tool": tool,
        }
        if judged_as and judged_as != tool:
            record["judged_as"] = judged_as
        record["reason"] = _clip(reason)
        record["input"] = _clip(sanitize_value(input_data))
        try:
            record["cwd"] = os.getcwd()
        except OSError:
            record["cwd"] = None
        if session:
            record["session_id"] = session
        for key, value in (context or {}).items():
            record.setdefault(key, _clip(value, 200))
        if notes:
            record["notes"] = _clip("; ".join(notes))
        record["version"] = _version()
        _append(path, _encode(record))
    except BaseException:  # noqa: BLE001 - logging must never change a decision
        return
