"""
S0: tests must never touch the real approval queue or fire real notifications.

The suite used to write CustomTool/UnknownTool records into the user's live
~/.claude/pending-approvals, where they looked like unseen real approvals.
"""

import os
import pwd
from pathlib import Path

import pytest

from phlegyas.file_queue import FileQueueWriter
from phlegyas.hook_blocking import BlockingConfig
from phlegyas.notifiers import MacOSNotifier

pytestmark = pytest.mark.unit

REAL_QUEUE = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".claude" / "pending-approvals"


def _is_real(path: Path) -> bool:
    try:
        return path.resolve() == REAL_QUEUE.resolve()
    except OSError:
        return False


def test_default_file_queue_writer_is_isolated():
    assert not _is_real(FileQueueWriter().queue_dir)


def test_blocking_config_default_queue_is_isolated():
    assert not _is_real(BlockingConfig().queue_dir)


def test_server_state_queue_is_isolated():
    from phlegyas.approver_mcp import state

    if state.file_queue is not None:
        assert not _is_real(state.file_queue.queue_dir)


def test_macos_notifier_is_captured_not_shown(osascript_calls):
    MacOSNotifier().notify(tool_name="Bash", reason="x", request_id="r")
    assert len(osascript_calls) == 1
    assert osascript_calls[0][0] == "osascript"


def test_isolated_queue_dir_fixture_is_tmp(isolated_queue_dir):
    assert not _is_real(isolated_queue_dir)
    assert FileQueueWriter().queue_dir == isolated_queue_dir
