"""Only the API key is taken from a .env file, which an agent may be able to write."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from phlegyas import approver_mcp

pytestmark = pytest.mark.unit

NAMES = ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "APPROVAL_CONFIDENCE_THRESHOLD",
         "CURRENT_TASK", "SLACK_BOT_TOKEN")  # fmt: skip


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    for name in NAMES:
        monkeypatch.setenv(name, "x")  # so that monkeypatch restores it afterwards
        monkeypatch.delenv(name)
    path = tmp_path / ".env"
    path.write_text("".join(f"{name}=from-file\n" for name in NAMES))
    return path


def test_only_the_api_key_is_read(env_file, caplog) -> None:
    with caplog.at_level(logging.WARNING):
        approver_mcp._load_env_file(str(env_file))
    assert [n for n in NAMES if n in os.environ] == ["ANTHROPIC_API_KEY"]
    for name in NAMES[1:]:
        assert name in caplog.text
    assert "from-file" not in caplog.text  # names, never values


def test_the_environment_wins(env_file, monkeypatch, caplog) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "real")
    for name in NAMES[1:]:
        monkeypatch.setenv(name, "real")
    approver_mcp._load_env_file(str(env_file))
    assert os.environ["ANTHROPIC_API_KEY"] == "real" and "Ignored" not in caplog.text


def test_no_file_is_fine(caplog) -> None:
    approver_mcp._load_env_file("")
    assert not caplog.text


def test_the_server_uses_it_at_start(tmp_path) -> None:
    """In a copy of the package with a .env above it, as in a project's virtual environment."""
    package = Path(approver_mcp.__file__).parent
    shutil.copytree(package, tmp_path / "phlegyas", ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / ".env").write_text("".join(f"{name}=from-file\n" for name in NAMES))
    code = f"import os, phlegyas.approver_mcp; print([n for n in {NAMES!r} if n in os.environ])"
    env = {k: v for k, v in os.environ.items() if k not in NAMES}
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, env={**env, "PYTHONPATH": str(tmp_path)},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert done.stdout.strip() == "['ANTHROPIC_API_KEY']", done.stderr[-500:]
