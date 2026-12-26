"""Ask-gate publish hook: a Stop payload that ends in a question becomes an event file."""

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from phlegyas import askgate_publish as pub

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def home(tmp_path):
    (tmp_path / ".claude").mkdir()
    return tmp_path


def _payload(message="All green.\n\nShall I merge it?", **extra):
    return {
        "hook_event_name": "Stop",
        "session_id": "s-1",
        "transcript_path": "/t/s-1.jsonl",
        "cwd": "/",
        "permission_mode": "default",
        "stop_hook_active": False,
        "last_assistant_message": message,
        **extra,
    }


def _run(payload, home, **env):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return pub.main(io.StringIO(raw), {"HOME": str(home), **env})


def _events(home):
    folder = home / ".claude" / "ask-gate"
    return sorted(folder.iterdir()) if folder.is_dir() else []


def _event(home):
    files = _events(home)
    assert len(files) == 1
    return json.loads(files[0].read_text())


def test_publishes_an_event(home, capsys):
    assert _run(_payload(), home, CLAUDE_CODE_ENTRYPOINT="cli") == 0
    (path,) = _events(home)
    event = json.loads(path.read_text())
    assert path.name == f"{event['request_id']}.json"
    assert uuid.UUID(event["request_id"]).version == 4
    assert event["ts"].endswith("Z")
    question = "All green.\n\nShall I merge it?"
    assert {k: v for k, v in event.items() if k not in ("request_id", "ts")} == {
        "schema": 1,
        "event": "question",
        "session_id": "s-1",
        "transcript_path": "/t/s-1.jsonl",
        "cwd": "/",
        "role": {"kind": "interactive", "repo": None, "github_repo": None},
        "unattended": False,
        "question": question,
        "question_sha256": hashlib.sha256(question.encode()).hexdigest(),
        "permission_mode": "default",
        "entrypoint": "cli",
    }
    # Stdout or an exit code of 2 would steer the session.
    out = capsys.readouterr()
    assert (out.out, out.err) == ("", "")


def test_file_and_folder_are_private(home):
    _run(_payload(), home)
    (path,) = _events(home)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_a_loose_folder_is_tightened(home):
    folder = home / ".claude" / "ask-gate"
    folder.mkdir()
    folder.chmod(0o755)
    _run(_payload(), home)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


@pytest.mark.parametrize("env", [{"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"}, {"CYGNUS_ROLE": "worker"}])
def test_unattended_sessions_publish_marked(home, env):
    _run(_payload(), home, **env)
    event = _event(home)
    assert event["unattended"] is True
    assert event["role"]["kind"] == "unattended"


@pytest.mark.parametrize(
    "extra",
    [
        {"stop_hook_active": True},
        {"background_tasks": [{"id": "b1"}]},
        {"session_crons": [{"id": "c1"}]},
        {"last_assistant_message": ""},
        {"last_assistant_message": "  \n "},
        {"last_assistant_message": None},
        {"last_assistant_message": ["Shall I?"]},
        {"hook_event_name": "SubagentStop"},
    ],
)
def test_skips(home, extra):
    assert _run(_payload(**extra), home) == 0
    assert _events(home) == []


def test_empty_task_lists_do_not_skip(home):
    _run(_payload(background_tasks=[], session_crons=[]), home)
    assert len(_events(home)) == 1


@pytest.mark.parametrize(
    ("message", "published"),
    [
        ("Done. Merge?", True),
        ("Done.\n\nShould I start step 3", True),
        ("Done.\n\nWANT ME TO push it.", True),
        ("Done.\n\nDo you want the long version.", True),
        ("Shall I merge?\n\n\n  \n", True),
        ("Why did it fail? A typo.\n\nFixed and merged.", False),
        ("Fixed and merged.", False),
    ],
)
def test_prefilter_reads_the_last_paragraph(home, message, published):
    _run(_payload(message), home)
    assert bool(_events(home)) is published


def test_long_messages_keep_the_end(home):
    _run(_payload("a" * 9000 + " Merge?"), home)
    question = _event(home)["question"]
    assert len(question) == 4000
    assert question.endswith(" Merge?")


def test_secrets_are_masked_even_across_the_cut(home):
    secret = "ghp_" + "Z" * 3990
    _run(_payload(f"token {secret} Merge?"), home)
    event = _event(home)
    assert "ZZZ" not in event["question"]
    assert event["question_sha256"] == hashlib.sha256(event["question"].encode()).hexdigest()


@pytest.mark.parametrize("raw", ["", "not json", "[]", "null", '"x"', "[" * 100_000])
def test_bad_input_is_ignored(home, raw):
    assert _run(raw, home) == 0
    assert _events(home) == []


def test_odd_field_types_become_null(home):
    _run(_payload(session_id=5, cwd=["x"], permission_mode={}), home)
    event = _event(home)
    assert (event["session_id"], event["cwd"], event["permission_mode"]) == (None, None, None)


@pytest.mark.parametrize(
    "env", [{}, {"HOME": ""}, {"HOME": "relative"}, {"HOME": "/nonexistent/x"}]
)
def test_no_usable_home(env):
    assert pub.main(io.StringIO(json.dumps(_payload())), env) == 0


def test_a_symlinked_folder_is_refused(home, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (home / ".claude" / "ask-gate").symlink_to(target)
    assert _run(_payload(), home) == 0
    assert list(target.iterdir()) == []


def test_a_full_folder_stops_new_events(home, monkeypatch):
    monkeypatch.setattr(pub, "MAX_EVENTS", 2)
    for _ in range(4):
        _run(_payload(), home)
    assert len(_events(home)) == 2


def test_a_failed_write_leaves_nothing(home, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(pub.os, "rename", fail)
    assert _run(_payload(), home) == 0
    assert _events(home) == []


def test_runs_as_an_isolated_module(home):
    done = subprocess.run(
        [sys.executable, "-m", "phlegyas.askgate_publish"],
        input=json.dumps(_payload()),
        env={"HOME": str(home), "PYTHONPATH": str(ROOT), "PATH": os.defpath},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
    assert len(_events(home)) == 1


def _example_command():
    data = json.loads((ROOT / "deploy" / "managed-settings.ask-gate.example.json").read_text())
    assert list(data["hooks"]) == ["Stop"]
    (hook,) = data["hooks"]["Stop"][0]["hooks"]
    assert "onFailure" not in hook
    return hook["command"]


@pytest.mark.skipif(not os.path.exists("/bin/dash"), reason="needs dash")
@pytest.mark.parametrize("exit_code", [None, 1, 2])
def test_the_example_command_always_exits_0(tmp_path, exit_code):
    runtime = "/Library/Application Support/Phlegyas/runtime/current/bin/python"
    command = _example_command()
    assert runtime in command
    fake = tmp_path / "python"
    if exit_code is not None:
        fake.write_text(f"#!/bin/sh\necho out; echo err >&2\nexit {exit_code}\n")
        fake.chmod(0o755)
    done = subprocess.run(
        ["/bin/sh", "-c", command.replace(runtime, str(fake))],
        input="{}",
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
