"""Blocking hook with signed decisions (S3: DESIGN sections 2.1, 5)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from phlegyas import hook_blocking
from phlegyas.hook_blocking import (
    BlockingConfig,
    create_waiting_request,
    poll_for_resolution,
    run_blocking_delegation,
)
from phlegyas.signing import TrustAnchors, op_hash
from phlegyas.verifier import DENY, DecisionVerifier, WaitingRequest
from tests.signing_helpers import decision_record, make_key, public_pem

COMMAND = {"command": "npm install left-pad", "timeout": 60000}


@pytest.fixture(autouse=True)
def quiet_notifications(monkeypatch):
    calls = []
    monkeypatch.setattr(hook_blocking, "notify_supervisor", lambda *a, **k: calls.append("sup"))
    monkeypatch.setattr(
        hook_blocking, "notify_human_escalation", lambda *a, **k: calls.append("human")
    )
    return calls


@pytest.fixture
def human():
    return make_key()


@pytest.fixture
def trust_dir(tmp_path, human):
    trust = tmp_path / "trust"
    trust.mkdir(mode=0o755)
    (trust / "human.pub").write_bytes(public_pem(human))
    (trust / "human.pub").chmod(0o644)
    return trust


def _config(tmp_path, mode="enforce", trust_dir=None, **kw) -> BlockingConfig:
    queue = tmp_path / "queue"
    queue.mkdir(exist_ok=True)
    values = {
        "queue_dir": queue,
        "require_signed_decisions": mode,
        "trust_dir": trust_dir if trust_dir is not None else tmp_path / "no-trust",
        "trust_uid": os.getuid(),
        "audit_path": tmp_path / "audit.jsonl",
        "supervisor_timeout": 1,
        "human_timeout": 1,
        "poll_interval": 0.05,
    }
    values.update(kw)
    return BlockingConfig(**values)


def _audit_events(config: BlockingConfig) -> list[str]:
    if not config.audit_path.exists():
        return []
    return [json.loads(line)["event"] for line in config.audit_path.read_text().splitlines()]


def _pending(queue: Path, timeout: float = 2.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for path in queue.glob("*.json"):
            if not path.name.endswith(".decision.json"):
                try:
                    return json.loads(path.read_text())
                except ValueError:
                    pass
        time.sleep(0.02)
    raise AssertionError("no pending file appeared")


def _run_with(config, actor):
    """Run the delegation chain while `actor(pending_record)` acts as the app."""
    result = {}

    def run():
        result["code"] = run_blocking_delegation("Bash", COMMAND, config)

    worker = threading.Thread(target=run)
    worker.start()
    actor(_pending(config.queue_dir))
    worker.join(timeout=10)
    assert not worker.is_alive()
    return result["code"]


def _write_decision(queue: Path, record: dict, name: str = "human-0001") -> None:
    path = queue / f"{record['request_id']}.{name}.decision.json"
    path.write_text(json.dumps(record))


# --- pending record v3 --------------------------------------------------------------


def test_v3_record_matches_the_in_memory_request(tmp_path):
    config = _config(tmp_path)
    request = create_waiting_request("Bash", COMMAND, config)
    path = config.queue_dir / f"{request.request_id}.json"
    data = json.loads(path.read_text())

    assert data["schema_version"] == 3
    assert data["operation"] == {"tool_name": "Bash", "input": COMMAND}
    assert data["op_hash"] == request.op_hash == op_hash(request.operation)
    digest = hashlib.sha256(data["operation_c14n"].encode("utf-8")).hexdigest()
    assert data["op_hash"] == "sha256:" + digest
    # v2 fields stay for existing readers
    assert data["tool_name"] == "Bash" and data["source"] == "hook" and data["input_summary"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_operation_that_cannot_be_hashed_fails_closed(tmp_path):
    config = _config(tmp_path, mode="warn")
    assert create_waiting_request("Bash", {"timeout": 2**60}, config) is None
    assert run_blocking_delegation("Bash", {"timeout": 2**60}, config) == 2


# --- enforce ------------------------------------------------------------------------


def test_enforce_without_anchors_denies_at_once(tmp_path, quiet_notifications):
    config = _config(tmp_path)
    started = time.monotonic()
    assert run_blocking_delegation("Bash", COMMAND, config) == 2
    assert time.monotonic() - started < 0.5
    assert "enforce_no_anchors" in _audit_events(config)
    assert list(config.queue_dir.glob("*.json")) == []
    assert quiet_notifications == []


def test_enforce_ignores_a_status_flip(tmp_path, trust_dir):
    config = _config(tmp_path, trust_dir=trust_dir)

    def flip(pending):
        path = config.queue_dir / f"{pending['request_id']}.json"
        path.write_text(json.dumps(dict(pending, status="approved")))

    assert _run_with(config, flip) == 2
    assert "status_flip_ignored" in _audit_events(config)


def test_enforce_accepts_a_signed_human_approval(tmp_path, trust_dir, human):
    config = _config(tmp_path, trust_dir=trust_dir, human_timeout=5)

    def approve(pending):
        record = decision_record(
            request_id=pending["request_id"], op_hash=pending["op_hash"], key=human
        )
        _write_decision(config.queue_dir, record)

    assert _run_with(config, approve) == 0
    assert "decision_accepted" in _audit_events(config)


def test_enforce_rejects_approval_for_a_rewritten_operation(tmp_path, trust_dir, human):
    """The pending file is agent-writable; the hook checks its in-memory op_hash."""
    config = _config(tmp_path, trust_dir=trust_dir)

    def tamper_then_approve(pending):
        other = {"tool_name": "Bash", "input": {"command": "echo harmless"}}
        path = config.queue_dir / f"{pending['request_id']}.json"
        path.write_text(json.dumps(dict(pending, operation=other, op_hash=op_hash(other))))
        record = decision_record(
            request_id=pending["request_id"], op_hash=op_hash(other), key=human
        )
        _write_decision(config.queue_dir, record)

    assert _run_with(config, tamper_then_approve) == 2
    assert "decision_invalid" in _audit_events(config)


def test_enforce_skips_the_supervisor_phase(tmp_path, trust_dir, quiet_notifications):
    config = _config(
        tmp_path, trust_dir=trust_dir, supervisor_id="sup-1", workflow_id="wf-1", agent_id="a"
    )
    assert run_blocking_delegation("Bash", COMMAND, config) == 2
    assert quiet_notifications == ["human"]


def test_enforce_honours_an_unsigned_deny(tmp_path, trust_dir):
    config = _config(tmp_path, trust_dir=trust_dir, human_timeout=5)

    def deny(pending):
        path = config.queue_dir / f"{pending['request_id']}.json"
        path.write_text(json.dumps(dict(pending, status="denied")))

    started = time.monotonic()
    assert _run_with(config, deny) == 2
    assert time.monotonic() - started < 4


# --- warn (default) -------------------------------------------------------------------


def test_warn_honours_a_status_flip_and_audits_it(tmp_path):
    config = _config(tmp_path, mode="warn", human_timeout=5)

    def flip(pending):
        path = config.queue_dir / f"{pending['request_id']}.json"
        path.write_text(json.dumps(dict(pending, status="approved")))

    assert _run_with(config, flip) == 0
    assert "decision_unsigned" in _audit_events(config)


def test_policy_mode_reaches_the_config(monkeypatch):
    from phlegyas.policy import DEFAULT_POLICY, resolve_policy

    resolved = resolve_policy(DEFAULT_POLICY, {"PHLEGYAS_REQUIRE_SIGNED_DECISIONS": "enforce"})
    config = hook_blocking.get_blocking_config(resolved, env={})
    assert config.require_signed_decisions == "enforce"
    assert config.remote_ceiling == "moderate_risk"


# --- wall clock and containment -----------------------------------------------------------


def test_clock_jump_past_expiry_denies_without_waiting(tmp_path, human):
    now = datetime.now(UTC)
    request = WaitingRequest(
        request_id="r1",
        operation={"tool_name": "Bash", "input": {}},
        op_hash=op_hash({"tool_name": "Bash", "input": {}}),
        created_at=now - timedelta(hours=1),
        expires_at=now - timedelta(minutes=50),  # the Mac slept through it
    )
    verifier = DecisionVerifier(
        request=request,
        mode="enforce",
        anchors=TrustAnchors(human=human.public_key()),
        remote_ceiling="moderate_risk",
        queue_dir=tmp_path,
        audit=lambda *a: None,
    )
    sleeps = []
    result = poll_for_resolution("r1", 300, 2.0, tmp_path, verifier=verifier, sleep=sleeps.append)
    assert result == DENY
    assert sleeps == []


def test_poll_deadline_is_wall_clock(tmp_path):
    ticks = iter([1000.0, 1000.0, 1001.0, 5000.0])
    sleeps = []
    result = poll_for_resolution(
        "missing", 10, 1.0, tmp_path, clock=lambda: next(ticks), sleep=sleeps.append
    )
    assert result is None
    assert sleeps == [1.0, 1.0]  # two polls, then the jump ends it


def test_internal_error_fails_closed(tmp_path, monkeypatch):
    config = _config(tmp_path, mode="warn")

    def boom(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setattr(hook_blocking, "create_waiting_request", boom)
    assert run_blocking_delegation("Bash", COMMAND, config) == 2


def test_missing_cryptography_fails_closed_not_open(tmp_path):
    """The live hook treats an ImportError from hook_blocking as 'advisory'.

    So hook_blocking must import without cryptography and deny at run time.
    """
    import subprocess
    import sys

    script = (
        "import sys; sys.modules['cryptography'] = None\n"
        "from pathlib import Path\n"
        "from phlegyas.hook_blocking import BlockingConfig, run_blocking_delegation\n"
        f"q = Path({str(tmp_path)!r})\n"
        "config = BlockingConfig(queue_dir=q, audit_path=q / 'a.jsonl', human_timeout=1)\n"
        "print(run_blocking_delegation('Bash', {'command': 'x'}, config))\n"
    )
    env = dict(os.environ, PHLEGYAS_NOTIFY_MACOS="false", HOME=str(tmp_path))
    out = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=Path(__file__).parent.parent,
        env=env,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "2"


@pytest.mark.parametrize("mode", ["off", "warn"])
def test_large_operation_can_still_be_approved_by_status(tmp_path, mode):
    """v3 records hold the operation twice; a 100 KB Write must stay approvable."""
    config = _config(tmp_path, mode=mode, human_timeout=5)
    big = {"file_path": "notes.md", "content": "xé" * 50_000}
    result = {}

    def run():
        result["code"] = run_blocking_delegation("Write", big, config)

    worker = threading.Thread(target=run)
    worker.start()
    pending = _pending(config.queue_dir)
    assert len(json.dumps(pending)) > 64 * 1024
    path = config.queue_dir / f"{pending['request_id']}.json"
    path.write_text(json.dumps(dict(pending, status="approved")))
    worker.join(timeout=10)
    assert result["code"] == 0


def test_human_is_still_asked_after_supervisor_escalates(tmp_path, quiet_notifications):
    config = _config(
        tmp_path,
        mode="warn",
        supervisor_id="sup-1",
        workflow_id="wf-1",
        supervisor_timeout=5,
        human_timeout=5,
    )

    def escalate_then_approve(pending):
        path = config.queue_dir / f"{pending['request_id']}.json"
        path.write_text(json.dumps(dict(pending, status="escalate_to_human")))
        deadline = time.monotonic() + 3
        while "human" not in quiet_notifications and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.2)  # a few phase-2 polls see the leftover escalation
        path.write_text(json.dumps(dict(pending, status="approved")))

    assert _run_with(config, escalate_then_approve) == 0
    assert quiet_notifications == ["sup", "human"]
