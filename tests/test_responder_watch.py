"""The shadow judge alerts when the responder's heartbeat goes stale (rollout step 2).

A dead responder can't report itself, so a separate process watches its heartbeat.
"""

from __future__ import annotations

import json
import time

import pytest

from phlegyas import nudgehound
from phlegyas import shadow_judge as sj
from phlegyas.hook_blocking import RESPONDER_HEARTBEAT_MAX_AGE, RESPONDER_HEARTBEAT_REL

pytestmark = pytest.mark.unit


class NoCalls:
    """No guard lines are written, so the judge's API is never called."""

    messages = None


@pytest.fixture
def home(tmp_path):
    (tmp_path / "Library/Logs/phlegyas").mkdir(parents=True)
    return tmp_path


@pytest.fixture
def nudges(monkeypatch):
    calls = []
    monkeypatch.setattr(nudgehound, "nudge", lambda *a, **k: calls.append((a, k)) or True)
    return calls


def _beat(home, age: float) -> None:
    (home / RESPONDER_HEARTBEAT_REL).write_text(str(int(time.time() - age)))


def _run(home, sent) -> None:
    sj.run_once(home=home, client=NoCalls(), notify=sent.append)


def _status(home) -> dict:
    return json.loads((home / "Library/Logs/phlegyas/shadow-judge.status").read_text())


def test_fresh_heartbeat_is_ok_and_quiet(home, nudges) -> None:
    sent = []
    _beat(home, 1)
    _run(home, sent)
    assert sent == [] and nudges == []
    assert _status(home)["responder"] == {"state": "ok"}


def test_never_installed_responder_is_quiet(home, nudges) -> None:
    sent = []
    _run(home, sent)
    _run(home, sent)
    assert sent == [] and nudges == []
    assert _status(home)["responder"] == {"state": "absent"}


def test_stale_heartbeat_alerts_once(home, nudges) -> None:
    sent = []
    _beat(home, RESPONDER_HEARTBEAT_MAX_AGE + 30)
    _run(home, sent)
    _run(home, sent)
    assert len(sent) == 1 and sent[0].startswith("responder heartbeat stale")
    assert len(nudges) == 1
    (kind, message, urgency), _ = nudges[0]
    assert kind == "suspicious" and urgency == "normal" and "responder" in message
    status = _status(home)["responder"]
    assert status["state"] == "stale" and status["since"]


def test_recovery_notifies_once_without_a_dog(home, nudges) -> None:
    sent = []
    _beat(home, RESPONDER_HEARTBEAT_MAX_AGE + 30)
    _run(home, sent)
    _beat(home, 1)
    _run(home, sent)
    _run(home, sent)
    assert sent[1:] == ["responder recovered"] and len(nudges) == 1
    assert _status(home)["responder"] == {"state": "ok"}


def test_heartbeat_vanishing_after_being_seen_alerts(home, nudges) -> None:
    sent = []
    _beat(home, 1)
    _run(home, sent)
    (home / RESPONDER_HEARTBEAT_REL).unlink()
    _run(home, sent)
    assert len(sent) == 1 and _status(home)["responder"]["state"] == "stale"


def test_garbage_heartbeat_counts_as_stale(home, nudges) -> None:
    sent = []
    (home / RESPONDER_HEARTBEAT_REL).write_text("not a number")
    _run(home, sent)
    assert len(sent) == 1


def test_alert_survives_a_judge_restart(home, nudges) -> None:
    """The down state is saved, so restarting the judge doesn't alert again."""
    sent = []
    _beat(home, RESPONDER_HEARTBEAT_MAX_AGE + 30)
    _run(home, sent)
    _run(home, sent)  # a new run_once loads the saved state, as after a restart
    assert len(sent) == 1


def test_a_failing_notifier_never_stops_the_pass(home, nudges) -> None:
    def boom(message):
        raise RuntimeError("osascript gone")

    _beat(home, RESPONDER_HEARTBEAT_MAX_AGE + 30)
    assert sj.run_once(home=home, client=NoCalls(), notify=boom) == 0
    assert _status(home)["responder"]["state"] == "stale"
