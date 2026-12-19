"""Optional NudgeHound alerts: a dog that walks onto the screen when a human is needed.

Opt-in: set ``PHLEGYAS_NUDGEHOUND_DIR`` to NudgeHound's drop folder (usually
``~/Library/Application Support/NudgeHound/drop``). Unset means nothing happens. A nudge is a
JSON file written as ``<name>.json.tmp`` and renamed into place, the folder's own protocol.
It never raises and never replaces the existing notifications. If NudgeHound isn't running,
the file waits in the folder. Quiet hours drop anything below ``high``, so approvals use
``high``. There is no way to recall a dog yet, so nothing uses ``critical``.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import Mapping

ENV = "PHLEGYAS_NUDGEHOUND_DIR"
KINDS = frozenset({"eat", "break", "suspicious", "attention"})
URGENCIES = frozenset({"low", "normal", "high"})
MAX_MESSAGE = 140


def nudge(
    kind: str, message: str, urgency: str = "normal", env: Mapping[str, str] | None = None
) -> bool:
    """Drop one nudge. True if a file was written. Never raises."""
    try:
        folder = (os.environ if env is None else env).get(ENV, "").strip()
        if not folder or kind not in KINDS or urgency not in URGENCIES:
            return False
        folder = os.path.expanduser(folder)
        if not os.path.isdir(folder) or os.path.islink(folder):
            return False
        text = re.sub(r"[^\x20-\x7E]", "", str(message))[:MAX_MESSAGE]
        body = json.dumps({"kind": kind, "message": text, "urgency": urgency, "source": "phlegyas"})
        name = f"phlegyas-{uuid.uuid4().hex}"
        tmp = os.path.join(folder, name + ".json.tmp")
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600
        )
    except Exception:  # noqa: BLE001 - an alert must never break a decision
        return False
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(body)
        os.replace(tmp, os.path.join(folder, name + ".json"))
        return True
    except Exception:  # noqa: BLE001
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


def approval_waiting(tool_name: str, request_id: str, env: Mapping[str, str] | None = None) -> bool:
    """The nudge for a pending approval, whether or not macOS notifications are on. Never raises."""
    return nudge(
        "attention", f"phlegyas approval {str(request_id)[:8]} waiting: {tool_name}", "high", env
    )
