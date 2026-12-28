"""Only the API key is taken from a .env file, which an agent may be able to write."""

from __future__ import annotations

import logging
import os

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
