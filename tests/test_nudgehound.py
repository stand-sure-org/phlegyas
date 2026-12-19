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


def test_pending_approval_notifier_also_nudges(tmp_path, monkeypatch) -> None:
    from phlegyas.notifiers import MacOSNotifier

    monkeypatch.setenv(nudgehound.ENV, str(tmp_path))
    monkeypatch.setattr("phlegyas.notifiers.subprocess.run", lambda *a, **k: None)
    MacOSNotifier().notify("Bash", "deploy to staging", "abcdef123456")
    body = json.loads(_files(tmp_path)[0].read_text())
    assert (
        body["kind"] == "attention" and body["urgency"] == "high" and "abcdef12" in body["message"]
    )


def test_judge_outage_nudges(tmp_path, monkeypatch) -> None:
    from phlegyas import shadow_judge

    calls = []
    monkeypatch.setattr(nudgehound, "nudge", lambda *a, **k: calls.append(a) or True)
    shadow_judge._nudge_outage("judge unavailable: 402")
    shadow_judge._nudge_outage("judge recovered")
    assert calls == [("suspicious", "phlegyas judge unavailable: 402", "normal")]
