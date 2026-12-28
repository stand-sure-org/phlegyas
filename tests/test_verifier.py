"""Decision verifier (DESIGN sections 2.1 and 5.6)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from phlegyas.signing import TrustAnchors, op_hash, operation_of
from phlegyas.verifier import APPROVE, DENY, ESCALATE, DecisionVerifier, WaitingRequest
from tests.signing_helpers import decision_record, make_key

NOW = datetime(2026, 12, 6, 14, 0, 0, tzinfo=UTC)
OPERATION = operation_of("Bash", {"command": "git push origin feature/x", "timeout": 120000})
RID = "6f1c2b9e-4d3a-4c5b-9a8e-1f2d3c4b5a69"


@pytest.fixture
def human():
    return make_key()


@pytest.fixture
def relay():
    return make_key()


@pytest.fixture
def events():
    return []


@pytest.fixture
def queue(tmp_path):
    queue_dir = tmp_path / "q"
    queue_dir.mkdir()
    return queue_dir


def _request(**kw) -> WaitingRequest:
    values = {
        "request_id": RID,
        "operation": OPERATION,
        "op_hash": op_hash(OPERATION),
        "created_at": NOW,
        "expires_at": NOW + timedelta(minutes=5),
    }
    values.update(kw)
    return WaitingRequest(**values)


def _verifier(queue, events, human, relay=None, mode="enforce", request=None, **kw):
    anchors = TrustAnchors(
        human=human.public_key(), human_remote=relay.public_key() if relay else None
    )
    return DecisionVerifier(
        request=request or _request(),
        mode=mode,
        anchors=anchors,
        remote_ceiling=kw.pop("remote_ceiling", "moderate_risk"),
        queue_dir=queue,
        audit=lambda event, detail: events.append((event, detail)),
        clock=kw.pop("clock", lambda: NOW + timedelta(seconds=10)),
    )


def _status(queue, status):
    (queue / f"{RID}.json").write_text(json.dumps({"request_id": RID, "status": status}))


_counter = iter(range(10_000))


def _decide(queue, key, file_rid=RID, **kw):
    kw.setdefault("request_id", RID)
    kw.setdefault("op_hash", op_hash(OPERATION))
    kw.setdefault("decided_at", NOW + timedelta(seconds=30))
    record = decision_record(key=key, **kw)
    kind = kw.get("kind", "human")
    name = f"{file_rid}.{kind}-{next(_counter):05d}.decision.json"
    (queue / name).write_text(json.dumps(record))
    return name


def _names(events):
    return [event for event, _ in events]


# --- modes and status flips ---------------------------------------------------


def test_off_mode_honours_status_and_ignores_decision_files(queue, events, human):
    _decide(queue, human, decision="deny")
    v = _verifier(queue, events, human, mode="off")
    assert v.scan() is None
    _status(queue, "approved")
    assert v.scan() == APPROVE
    assert events == []


def test_warn_mode_honours_status_flip_and_audits_it(queue, events, human):
    _status(queue, "approved")
    v = _verifier(queue, events, human, mode="warn")
    assert v.scan() == APPROVE
    assert _names(events) == ["decision_unsigned"]


def test_warn_mode_honours_valid_signed_approval(queue, events, human):
    _decide(queue, human)
    assert _verifier(queue, events, human, mode="warn").scan() == APPROVE
    assert (queue / f"{RID}.consumed").exists()


def test_enforce_ignores_status_flip_and_audits_once(queue, events, human):
    _status(queue, "approved")
    v = _verifier(queue, events, human)
    assert v.scan() is None
    assert v.scan() is None
    assert _names(events) == ["status_flip_ignored"]


def test_enforce_accepts_valid_signed_human_approval(queue, events, human):
    name = _decide(queue, human)
    assert _verifier(queue, events, human).scan() == APPROVE
    assert (queue / f"{RID}.consumed").read_text() == name
    assert _names(events) == ["decision_accepted"]


@pytest.mark.parametrize("status", ["deny", "denied", "expired"])
def test_unsigned_deny_is_honoured_in_every_mode(queue, events, human, status):
    _status(queue, status)
    for mode in ("off", "warn", "enforce"):
        assert _verifier(queue, events, human, mode=mode).scan() == DENY


def test_unsigned_deny_beats_signed_approval(queue, events, human):
    _status(queue, "denied")
    _decide(queue, human)
    assert _verifier(queue, events, human).scan() == DENY
    assert not (queue / f"{RID}.consumed").exists()


def test_escalation_status_is_passed_through(queue, events, human):
    _status(queue, "escalate_to_human")
    assert _verifier(queue, events, human).scan() == ESCALATE


# --- one-time consumption ----------------------------------------------------------


def test_approval_is_consumed_only_once(queue, events, human):
    _decide(queue, human)
    assert _verifier(queue, events, human).scan() == APPROVE
    second = _verifier(queue, events, human)
    assert second.scan() is None
    assert "decision_consume_failed" in _names(events)


# --- verifier rules ----------------------------------------------------------------


@pytest.mark.parametrize(
    "changes, reason",
    [
        ({"op_hash": "sha256:" + "a" * 64}, "op_hash"),
        ({"request_id": "another-request"}, "request_id"),
        ({"decided_at": NOW - timedelta(seconds=6)}, "window"),
        ({"decided_at": NOW + timedelta(minutes=5, seconds=6)}, "window"),
        ({"kind": "supervisor"}, "signature"),
    ],
)
def test_invalid_signed_decisions_are_dropped_and_audited(queue, events, human, changes, reason):
    _decide(queue, human, **changes)
    v = _verifier(queue, events, human)
    assert v.scan() is None
    assert v.scan() is None
    assert _names(events) == ["decision_invalid"]
    assert reason in events[0][1]["reason"]


def test_decision_signed_by_wrong_key_is_invalid(queue, events, human):
    _decide(queue, make_key())
    assert _verifier(queue, events, human).scan() is None
    assert _names(events) == ["decision_invalid"]


def test_decisions_for_other_requests_are_not_read(queue, events, human):
    _decide(queue, human, request_id="other", file_rid="other")
    assert _verifier(queue, events, human).scan() is None
    assert events == []


def test_window_edges_allow_five_seconds_of_skew(queue, events, human):
    _decide(queue, human, decided_at=NOW - timedelta(seconds=5))
    assert _verifier(queue, events, human).scan() == APPROVE


def test_remote_approval_above_ceiling_is_invalid(queue, events, human, relay):
    # Hook requests are unclassified, which counts as high_risk.
    _decide(queue, relay, kind="human_remote")
    assert _verifier(queue, events, human, relay).scan() is None
    assert "ceiling" in events[0][1]["reason"]


def test_remote_approval_within_ceiling_is_accepted(queue, events, human, relay):
    _decide(queue, relay, kind="human_remote")
    request = _request(category="benign", category_source="rule")
    assert _verifier(queue, events, human, relay, request=request).scan() == APPROVE


def test_remote_deny_is_always_accepted(queue, events, human, relay):
    _decide(queue, relay, kind="human_remote", decision="deny")
    assert _verifier(queue, events, human, relay).scan() == DENY


def test_untrusted_category_is_not_used_for_the_ceiling(queue, events, human, relay):
    _decide(queue, relay, kind="human_remote")
    request = _request(category="benign", category_source="none")
    assert _verifier(queue, events, human, relay, request=request).scan() is None


@pytest.mark.parametrize("decision", ["escalate", "extend"])
def test_escalate_and_extend_are_not_actionable_yet(queue, events, human, decision):
    _decide(queue, human, decision=decision)
    assert _verifier(queue, events, human).scan() is None
    assert _names(events) == ["decision_unsupported"]


# --- precedence within one scan ------------------------------------------------------


def test_human_beats_remote(queue, events, human, relay):
    _decide(queue, relay, kind="human_remote", decision="deny")
    _decide(queue, human)
    assert _verifier(queue, events, human, relay).scan() == APPROVE


def test_deny_beats_approve_for_the_same_kind(queue, events, human):
    _decide(queue, human)
    _decide(queue, human, decision="deny", decided_at=NOW + timedelta(seconds=60))
    assert _verifier(queue, events, human).scan() == DENY


# --- expiry by wall clock ----------------------------------------------------------------


def test_expired_by_wall_clock_denies_even_with_valid_approval(queue, events, human):
    _decide(queue, human)
    v = _verifier(queue, events, human, clock=lambda: NOW + timedelta(minutes=5))
    assert v.scan() == DENY
    assert not (queue / f"{RID}.consumed").exists()


# --- hostile files never raise -------------------------------------------------------------


def _hostile(queue, kind, name=f"{RID}.human-x.decision.json"):
    path = queue / name
    if kind == "malformed":
        path.write_text("{not json")
    elif kind == "binary":
        path.write_bytes(os.urandom(512))
    elif kind == "oversized":
        # Above both caps: 64 KiB for decisions, 8 MiB for the status file.
        path.write_text(json.dumps({"pad": "x" * (8 * 1024 * 1024 + 1)}))
    elif kind == "symlink":
        path.symlink_to("/dev/zero")
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "directory":
        path.mkdir()
    elif kind == "array":
        path.write_text("[1, 2]")


@pytest.mark.parametrize(
    "kind", ["malformed", "binary", "oversized", "symlink", "fifo", "directory", "array"]
)
def test_hostile_decision_files_are_invalid_not_fatal(queue, events, human, kind):
    _hostile(queue, kind)
    v = _verifier(queue, events, human)
    assert v.scan() is None
    assert _names(events) == ["decision_invalid"]


@pytest.mark.parametrize("kind", ["malformed", "binary", "oversized", "symlink", "fifo"])
def test_hostile_status_file_is_ignored(queue, events, human, kind):
    _hostile(queue, kind, name=f"{RID}.json")
    assert _verifier(queue, events, human).scan() is None


def test_unexpected_error_is_contained(queue, events, human, monkeypatch):
    v = _verifier(queue, events, human)
    monkeypatch.setattr(v, "_scan", lambda: 1 / 0)
    assert v.scan() is None
    assert _names(events) == ["verifier_error"]


# --- who decided (for the guard's decision log) ---------------------------------


def _status_by(queue, status, decided_by):
    record = {"request_id": RID, "status": status, "decided_by": decided_by}
    (queue / f"{RID}.json").write_text(json.dumps(record))


@pytest.mark.parametrize(
    ("status", "decided_by", "result"),
    [
        ("approved", "responder", APPROVE),
        ("approved", "supervisor:cygnus-1", APPROVE),
        ("denied", "human:chris", DENY),
    ],
)
def test_unsigned_answer_reports_who_wrote_it(queue, events, human, status, decided_by, result):
    _status_by(queue, status, decided_by)
    v = _verifier(queue, events, human, mode="warn")
    assert v.scan() == result
    assert v.decided_by == decided_by
    assert v.signed is False


@pytest.mark.parametrize("decided_by", [None, 7, {"x": 1}, "", "r" * 200])
def test_odd_decided_by_is_dropped_or_clipped(queue, events, human, decided_by):
    _status_by(queue, "approved", decided_by)
    v = _verifier(queue, events, human, mode="warn")
    assert v.scan() == APPROVE
    if isinstance(decided_by, str) and decided_by:
        assert v.decided_by == decided_by[:64]
    else:
        assert v.decided_by is None


def test_signed_answer_reports_the_signer_kind(queue, events, human):
    _decide(queue, human)
    v = _verifier(queue, events, human, mode="enforce")
    assert v.scan() == APPROVE
    assert v.decided_by == "human"
    assert v.signed is True


def test_unsigned_deny_over_a_signed_approval_is_not_signed(queue, events, human):
    _decide(queue, human)
    _status_by(queue, "denied", "human:chris")
    v = _verifier(queue, events, human, mode="warn")
    assert v.scan() == DENY
    assert v.signed is False


def test_nobody_decided_while_waiting_or_on_expiry(queue, events, human):
    v = _verifier(queue, events, human, mode="warn")
    assert v.scan() is None
    assert v.decided_by is None
    late = _verifier(queue, events, human, mode="warn", clock=lambda: NOW + timedelta(hours=1))
    _status_by(queue, "approved", "responder")
    assert late.scan() == DENY
    assert late.decided_by is None
