"""Optional NudgeHound alerts (phlegyas/nudgehound.py)."""

from __future__ import annotations

import json

import pytest

from phlegyas import nudgehound


def _files(folder):
    return sorted(p for p in folder.iterdir())


def test_off_unless_the_folder_is_set(tmp_path) -> None:
    assert not nudgehound.nudge("attention", "x", "high", env={})
    assert _files(tmp_path) == []


def test_writes_one_json_file(tmp_path) -> None:
    assert nudgehound.nudge(
        "attention", "approval abc waiting", "high", env={nudgehound.ENV: str(tmp_path)}
    )
    (only,) = _files(tmp_path)
    assert only.suffix == ".json" and only.stat().st_mode & 0o777 == 0o600
    assert json.loads(only.read_text()) == {
        "kind": "attention", "message": "approval abc waiting", "urgency": "high", "source": "phlegyas",
    }  # fmt: skip


def test_message_is_sanitised_and_capped(tmp_path) -> None:
    nudgehound.nudge("suspicious", "a\nb\x1b" + "x" * 500, env={nudgehound.ENV: str(tmp_path)})
    msg = json.loads(_files(tmp_path)[0].read_text())["message"]
    assert msg.startswith("ab") and len(msg) == nudgehound.MAX_MESSAGE


@pytest.mark.parametrize(("kind", "urgency"), [("bark", "high"), ("attention", "critical")])
def test_unknown_kind_or_urgency_writes_nothing(tmp_path, kind, urgency) -> None:
    assert not nudgehound.nudge(kind, "x", urgency, env={nudgehound.ENV: str(tmp_path)})
    assert _files(tmp_path) == []


def test_missing_or_symlinked_folder_writes_nothing(tmp_path) -> None:
    assert not nudgehound.nudge("attention", "x", env={nudgehound.ENV: str(tmp_path / "nope")})
    link = tmp_path / "link"
    link.symlink_to(tmp_path)
    assert not nudgehound.nudge("attention", "x", env={nudgehound.ENV: str(link)})


def test_failed_write_leaves_no_temp_file(tmp_path, monkeypatch) -> None:
    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(nudgehound.os, "replace", boom)
    assert not nudgehound.nudge("attention", "x", env={nudgehound.ENV: str(tmp_path)})
    assert _files(tmp_path) == []


def test_approval_waiting_message(tmp_path) -> None:
    assert nudgehound.approval_waiting("Bash", "abcdef123456", env={nudgehound.ENV: str(tmp_path)})
    body = json.loads(_files(tmp_path)[0].read_text())
    assert body["kind"] == "attention" and body["urgency"] == "high"
    assert body["message"] == "phlegyas approval abcdef12 waiting: Bash"


def test_macos_notifier_does_not_nudge(tmp_path, monkeypatch) -> None:
    from phlegyas.notifiers import MacOSNotifier

    monkeypatch.setenv(nudgehound.ENV, str(tmp_path))
    monkeypatch.setattr("phlegyas.notifiers.subprocess.run", lambda *a, **k: None)
    MacOSNotifier().notify("Bash", "deploy to staging", "abcdef123456")
    assert _files(tmp_path) == []


def test_pending_approval_nudges_without_macos_notifier(monkeypatch) -> None:
    from phlegyas import approver_mcp

    calls = []
    monkeypatch.setattr(nudgehound, "approval_waiting", lambda *a, **k: calls.append(a) or True)
    monkeypatch.setattr(approver_mcp.state, "file_queue", None)
    monkeypatch.setattr(approver_mcp.state, "macos_notifier", None)
    approver_mcp._notify_pending(None, "Bash", {"command": "x"}, "why", "abcdef123456")
    assert calls == [("Bash", "abcdef123456")]


def test_judge_outage_nudges(tmp_path, monkeypatch) -> None:
    from phlegyas import shadow_judge

    calls = []
    monkeypatch.setattr(nudgehound, "nudge", lambda *a, **k: calls.append(a) or True)
    shadow_judge._nudge_outage({"error": "402"})
    shadow_judge._nudge_outage(None)
    assert calls == [("suspicious", "phlegyas judge unavailable: 402", "normal")]


def test_approval_waiting_paws_at_the_door(tmp_path) -> None:
    nudgehound.approval_waiting("Bash", "abcdef123456", env={nudgehound.ENV: str(tmp_path)})
    assert json.loads(_files(tmp_path)[0].read_text())["pose"] == "door"


def test_unknown_pose_writes_nothing(tmp_path) -> None:
    assert not nudgehound.nudge("attention", "x", pose="dance", env={nudgehound.ENV: str(tmp_path)})
    assert _files(tmp_path) == []


def test_no_pose_key_without_a_pose(tmp_path) -> None:
    nudgehound.nudge("suspicious", "x", env={nudgehound.ENV: str(tmp_path)})
    assert "pose" not in json.loads(_files(tmp_path)[0].read_text())


def _account_home(monkeypatch, home) -> None:
    """The account database's home (what pwd returns), independent of $HOME."""

    class Entry:
        pw_dir = str(home)

    monkeypatch.setattr(nudgehound.pwd, "getpwuid", lambda uid: Entry())


def test_guard_side_nudge_ignores_home_from_the_environment(tmp_path, monkeypatch) -> None:
    real = tmp_path / "real"
    evil = tmp_path / "evil" / "Library" / "Application Support" / "NudgeHound" / "drop"
    evil.mkdir(parents=True)
    _account_home(monkeypatch, real)
    monkeypatch.setenv("HOME", str(tmp_path / "evil"))
    env = {nudgehound.ENV: "~/Library/Application Support/NudgeHound/drop"}
    assert not nudgehound.approval_waiting("Bash", "abc", env=env, default_folder_only=True)
    env = {nudgehound.ENV: str(evil)}
    assert not nudgehound.approval_waiting("Bash", "abc", env=env, default_folder_only=True)
    assert _files(evil) == []


def test_guard_side_nudge_only_writes_to_the_default_folder(tmp_path, monkeypatch) -> None:
    default = tmp_path / "home" / "Library" / "Application Support" / "NudgeHound" / "drop"
    default.mkdir(parents=True)
    _account_home(monkeypatch, tmp_path / "home")
    monkeypatch.setenv("HOME", "/nonexistent")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    env = {nudgehound.ENV: str(elsewhere)}
    assert not nudgehound.approval_waiting("Bash", "abc", env=env, default_folder_only=True)
    assert _files(elsewhere) == []
    env = {nudgehound.ENV: "~/Library/Application Support/NudgeHound/drop"}
    assert nudgehound.approval_waiting("Bash", "abc", env=env, default_folder_only=True)
    assert len(_files(default)) == 1


@pytest.mark.parametrize("fn", ["notify_supervisor", "notify_human_escalation"])
def test_blocking_hook_nudges_default_folder_only_and_survives_errors(monkeypatch, fn) -> None:
    import inspect

    from phlegyas import hook_blocking

    seen = []

    def boom(*a, **k):
        seen.append(k)
        raise RuntimeError("x")

    notified = []
    monkeypatch.setattr(nudgehound, "approval_waiting", boom)
    monkeypatch.setattr(hook_blocking.MacOSNotifier, "notify", lambda *a, **k: notified.append(1))
    monkeypatch.setattr(hook_blocking.urllib.request, "urlopen", lambda *a, **k: None)
    func = getattr(hook_blocking, fn)
    args = {"request_id": "abcdef123456", "tool_name": "Bash", "input_summary": "x"}
    names = list(inspect.signature(func).parameters)
    func(**{n: args.get(n, hook_blocking.BlockingConfig()) for n in names})
    assert seen == [{"default_folder_only": True}] and notified == [1]
