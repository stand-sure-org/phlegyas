"""Optional NudgeHound alerts: a dog that walks onto the screen when a human is needed.

Opt-in: set ``PHLEGYAS_NUDGEHOUND_DIR`` to NudgeHound's drop folder (usually
``~/Library/Application Support/NudgeHound/drop``). Unset means nothing happens. A nudge is a
JSON file written as ``<name>.json.tmp`` and renamed into place, the folder's own protocol.
Names start with the time in milliseconds, since NudgeHound reads the folder in name order.
It never raises and never replaces the existing notifications. If NudgeHound isn't running,
the file waits in the folder. Quiet hours drop anything below ``high``, so approvals use
``high`` (and paw at a closed door). Approval nudges carry the request id as ``id``; when the
request is answered, a separate ``{"recall": "<id>"}`` file sends the dog away. Nothing uses
``critical`` yet.

The guard runs in the agent's environment, so an agent can set the variable. Calls made from
the guard pass ``default_folder_only=True``: they write only when the folder resolves to
NudgeHound's own drop folder, so an agent can turn them on but cannot pick where they land.
That home is read from the account database, not ``$HOME``.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import time
import uuid
from collections.abc import Mapping

ENV = "PHLEGYAS_NUDGEHOUND_DIR"
KINDS = frozenset({"eat", "break", "suspicious", "attention"})
URGENCIES = frozenset({"low", "normal", "high"})
POSES = frozenset({"door"})
MAX_MESSAGE = 140
MAX_ID = 64
DEFAULT_FOLDER = "~/Library/Application Support/NudgeHound/drop"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def nudge(
    kind: str,
    message: str,
    urgency: str = "normal",
    env: Mapping[str, str] | None = None,
    *,
    pose: str | None = None,
    id: str | None = None,  # noqa: A002 - NudgeHound's field name
    default_folder_only: bool = False,
) -> bool:
    """Drop one nudge. True if a file was written. Never raises."""
    try:
        if kind not in KINDS or urgency not in URGENCIES:
            return False
        if pose is not None and pose not in POSES:
            return False
        record: dict[str, str] = {
            "kind": kind,
            "message": _printable(message)[:MAX_MESSAGE],
            "urgency": urgency,
            "source": "phlegyas",
        }
        if pose is not None:
            record["pose"] = pose
        nid = _clean_id(id)
        if nid:
            record["id"] = nid
    except Exception:  # noqa: BLE001 - an alert must never break a decision
        return False
    return _drop(record, env, default_folder_only)


def recall(
    id: str,  # noqa: A002 - NudgeHound's field name
    env: Mapping[str, str] | None = None,
    *,
    default_folder_only: bool = False,
) -> bool:
    """Send away the dog (or drop the waiting nudge) with this id. Never raises."""
    try:
        nid = _clean_id(id)
    except Exception:  # noqa: BLE001
        return False
    if not nid:
        return False
    return _drop({"recall": nid}, env, default_folder_only)


def _printable(value: object) -> str:
    return re.sub(r"[^\x20-\x7E]", "", str(value))


def _clean_id(value: object) -> str:
    """Printable ASCII, trimmed, at most MAX_ID: the same for a nudge and its recall."""
    if value is None:
        return ""
    return _printable(value).strip()[:MAX_ID].strip()


def _drop(record: dict[str, str], env: Mapping[str, str] | None, default_folder_only: bool) -> bool:
    try:
        folder = (os.environ if env is None else env).get(ENV, "").strip()
        if not folder:
            return False
        if default_folder_only:
            folder = _default_folder_or_none(folder)
            if folder is None:
                return False
        else:
            folder = os.path.abspath(os.path.expanduser(folder))
        # The folder itself is opened without following a link, and every later step is
        # relative to that descriptor, so swapping it for a symlink meanwhile changes nothing.
        dfd = os.open(folder, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW)
    except Exception:  # noqa: BLE001 - an alert must never break a decision
        return False
    try:
        return _write(dfd, record)
    finally:
        os.close(dfd)


def _default_folder_or_none(folder: str) -> str | None:
    """The folder if it is NudgeHound's default drop folder, else None.

    ``~`` and the default are resolved against the account database, never ``$HOME``: in the
    guard the environment belongs to the agent.
    """
    home = pwd.getpwuid(os.getuid()).pw_dir
    if folder == "~" or folder.startswith("~/"):
        folder = home + folder[1:]
    elif not os.path.isabs(folder):
        return None
    default = os.path.normpath(home + DEFAULT_FOLDER[1:])
    return default if os.path.normpath(folder) == default else None


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _write(dfd: int, record: dict[str, str]) -> bool:
    # NudgeHound reads the folder in name order, so a time prefix keeps a recall behind its nudge.
    name = f"phlegyas-{_now_ms():015d}-{uuid.uuid4().hex}"
    tmp = name + ".json.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=dfd)
    except Exception:  # noqa: BLE001
        return False
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(record))
        os.replace(tmp, name + ".json", src_dir_fd=dfd, dst_dir_fd=dfd)
        return True
    except Exception:  # noqa: BLE001
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        return False


def approval_waiting(
    tool_name: str,
    request_id: str,
    env: Mapping[str, str] | None = None,
    *,
    default_folder_only: bool = False,
) -> bool:
    """The nudge for a pending approval, whether or not macOS notifications are on. Never raises."""
    return nudge(
        "attention",
        f"phlegyas approval {str(request_id)[:8]} waiting: {tool_name}",
        "high",
        env,
        pose="door",
        id=request_id,
        default_folder_only=default_folder_only,
    )


def approval_answered(
    request_id: str,
    env: Mapping[str, str] | None = None,
    *,
    default_folder_only: bool = False,
) -> bool:
    """Recall the dog for a pending approval that has been answered (or expired). Never raises."""
    return recall(request_id, env, default_folder_only=default_folder_only)
