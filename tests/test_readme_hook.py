"""The hook the README tells people to install must actually block.

From March to December 2026 the Quick Start shipped a pasted script that read the wrong
payload field and exited 1, so it let every call through. These tests run the documented
command itself, against the payload Claude Code sends.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = [ROOT / "README.md", ROOT / "examples" / "cygnus-spawn-contract.md"]
DANGEROUS = {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
SAFE = {"tool_name": "Bash", "tool_input": {"command": "pwd"}}

pytestmark = pytest.mark.integration


def _hooks(doc: Path) -> list[dict]:
    found = []
    for block in re.findall(r"```json\n(.*?)```", doc.read_text(encoding="utf-8"), re.S):
        if '"PreToolUse"' not in block:
            continue
        for entry in json.loads(block)["hooks"]["PreToolUse"]:
            assert entry["matcher"] == "*"
            found += entry["hooks"]
    return found


def _home(tmp_path: Path, *, installed: bool = True) -> Path:
    if installed:
        python = tmp_path / ".phlegyas" / "venv" / "bin" / "python"
        python.parent.mkdir(parents=True)
        python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        python.chmod(0o755)
    return tmp_path


def _run(hook: dict, home: Path, payload: str) -> subprocess.CompletedProcess:
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "PHLEGYAS_NOTIFY_MACOS": "false"}
    return subprocess.run(
        ["/bin/sh", "-c", hook["command"]],
        input=payload,
        capture_output=True,
        text=True,
        env=env,
        cwd=home,
        timeout=60,
    )


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
class TestDocumentedHook:
    def test_there_is_one(self, doc):
        assert len(_hooks(doc)) == 1

    def test_blocks_a_dangerous_call(self, doc, tmp_path):
        (hook,) = _hooks(doc)
        proc = _run(hook, _home(tmp_path), json.dumps(DANGEROUS))
        assert proc.returncode == 2, proc.stderr
        assert "Blocked by phlegyas" in proc.stderr

    def test_passes_a_safe_call(self, doc, tmp_path):
        (hook,) = _hooks(doc)
        proc = _run(hook, _home(tmp_path), json.dumps(SAFE))
        assert proc.returncode == 0, proc.stderr

    def test_blocks_when_phlegyas_is_missing(self, doc, tmp_path):
        (hook,) = _hooks(doc)
        proc = _run(hook, _home(tmp_path, installed=False), json.dumps(SAFE))
        assert proc.returncode == 2

    def test_timeout_is_seconds_and_covers_the_approval_wait(self, doc):
        (hook,) = _hooks(doc)
        assert hook["timeout"] == 240


def test_the_broken_script_is_gone():
    for doc in DOCS:
        assert "import DangerousPatternDetector" not in doc.read_text(encoding="utf-8")
