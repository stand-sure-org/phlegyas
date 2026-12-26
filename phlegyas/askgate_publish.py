"""Ask-gate capture: a Stop hook that records the question a session ends its turn with.

Run as ``python -I -m phlegyas.askgate_publish`` with the Stop payload on stdin. If the last
message seems to ask something, it writes ``~/.claude/ask-gate/<request_id>.json`` for the
ask-gate daemon (design: ``.specify/features/ask-gate/DESIGN.md`` section 2).

It only observes. It always exits 0 and prints nothing, because a Stop hook that exits 2 or
prints a decision keeps the session from stopping. Any error means no event.

``question`` is agent-written text: readers must treat it as untrusted. Known secret shapes are
masked before it is cut and hashed, so ``question_sha256`` matches the stored text.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import sys
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, TextIO

SCHEMA = 1
MAX_QUESTION_CHARS = 4_000
# The daemon clears events once judged. Without one, stop here instead of filling the disk.
MAX_EVENTS = 2_000
_MAX_INPUT_CHARS = 8_000_000

# Cheap on purpose: the detector makes the real call.
_ASKS_RE = re.compile(r"\?|\b(?:shall i|should i|want me to|do you want)\b", re.IGNORECASE)


def _asks(message: str) -> bool:
    """The last paragraph has a question mark or an asking phrase."""
    paragraphs = [p for p in re.split(r"\n\s*\n", message) if p.strip()]
    return bool(paragraphs) and _ASKS_RE.search(paragraphs[-1]) is not None


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def build_event(payload: Any, env: Mapping[str, str]) -> dict[str, Any] | None:
    """The event for a Stop payload, or None when there is nothing to ask."""
    if not isinstance(payload, dict) or payload.get("hook_event_name", "Stop") != "Stop":
        return None
    # Already continuing because of a Stop hook, or paused on its own work: not asking.
    if any(payload.get(k) for k in ("stop_hook_active", "background_tasks", "session_crons")):
        return None
    message = payload.get("last_assistant_message")
    if not isinstance(message, str) or not _asks(message):
        return None

    # Imported late: most turns end without a question.
    from phlegyas.askgate import UNATTENDED, resolve_role
    from phlegyas.sanitize import sanitize_value

    role = resolve_role(payload, env)
    question = sanitize_value(message)[-MAX_QUESTION_CHARS:]
    return {
        "schema": SCHEMA,
        "event": "question",
        "request_id": str(uuid.uuid4()),
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "session_id": _str_or_none(payload.get("session_id")),
        "transcript_path": _str_or_none(payload.get("transcript_path")),
        "cwd": _str_or_none(payload.get("cwd")),
        "role": role.as_input(),
        "unattended": role.kind == UNATTENDED,
        "question": question,
        "question_sha256": hashlib.sha256(question.encode("utf-8", "replace")).hexdigest(),
        "permission_mode": _str_or_none(payload.get("permission_mode")),
        "entrypoint": env.get("CLAUDE_CODE_ENTRYPOINT"),
    }


def _open_folder(home: str) -> int:
    """A descriptor for ~/.claude/ask-gate: ours, private, and not a symlink."""
    path = os.path.join(home, ".claude", "ask-gate")
    with contextlib.suppress(FileExistsError):
        os.mkdir(path, 0o700)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            raise PermissionError("the ask-gate folder belongs to another user")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(fd, 0o700)
    except BaseException:
        os.close(fd)
        raise
    return fd


def write_event(event: dict[str, Any], home: str) -> None:
    """Write the event so that a reader sees all of it or none of it."""
    data = json.dumps(event, ensure_ascii=False).encode("utf-8", "replace") + b"\n"
    folder = _open_folder(home)
    try:
        if len(os.listdir(folder)) >= MAX_EVENTS:
            return
        name = f"{event['request_id']}.json"
        temp = f".{name}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(temp, flags, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.rename(temp, name, src_dir_fd=folder, dst_dir_fd=folder)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temp, dir_fd=folder)
            raise
    finally:
        os.close(folder)


def main(stdin: TextIO | None = None, env: Mapping[str, str] | None = None) -> int:
    """Publish the question in a Stop payload, if any. Always returns 0."""
    try:
        env = os.environ if env is None else env
        raw = (sys.stdin if stdin is None else stdin).read(_MAX_INPUT_CHARS)
        event = build_event(json.loads(raw), env)
        home = env.get("HOME", "")
        if event is not None and os.path.isabs(home):
            write_event(event, home)
    except Exception:  # noqa: BLE001 - observing must never disturb the session
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
