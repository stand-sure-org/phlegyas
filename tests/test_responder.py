"""The queue responder: answers unattended requests in their window, records the judge."""

import json
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from phlegyas import hook_blocking, responder, signing
from phlegyas.policy import DEFAULT_POLICY, resolve_policy

pytestmark = pytest.mark.unit

POLICY = resolve_policy(DEFAULT_POLICY.replace(responder_timeout_seconds=30), {})
INPUT = {"command": "make deploy"}
OWNER = "Owner policy: test."


def _client(decision="deny", error=None):
    calls = []

    def create(**kwargs):
        calls.append(kwargs)
        if error:
            raise error
        verdict = {
            "decision": decision,
            "category": "high_risk",
            "reasoning": "because",
            "confidence": 0.9,
        }
        return SimpleNamespace(
            stop_reason="end_turn",
            usage=SimpleNamespace(input_tokens=1000, output_tokens=100),
            content=[SimpleNamespace(type="text", text=json.dumps(verdict))],
        )

    return SimpleNamespace(messages=SimpleNamespace(create=create), calls=calls)


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def queue_dir(tmp_path):
    path = tmp_path / "queue"
    path.mkdir()
    return path


def _request(queue_dir, *, age=0, tool="mcp__openclaw__exec", tool_input=None, **changes):
    request_id = str(uuid.uuid4())
    now = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=age)
    operation = signing.operation_of(tool, tool_input or INPUT)
    data = {
        "schema_version": 3,
        "request_id": request_id,
        "tool_name": tool,
        "status": "pending",
        "source": "hook",
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=240)).isoformat(),
        "operation": operation,
        "op_hash": signing.op_hash(operation),
        "context": {"cwd": "/tmp", "judged_as": "Bash", "noninteractive": True},
        **changes,
    }
    path = queue_dir / f"{request_id}.json"
    path.write_text(json.dumps({k: v for k, v in data.items() if v is not None}))
    return path


def _responder(home, queue_dir, client=None, policy=POLICY, started=None, **kw):
    return responder.Responder(
        home=home,
        client=client or _client(),
        queue_dir=queue_dir,
        load_policy=lambda: policy,
        owner_policy=OWNER,
        started=time.time() - 3600 if started is None else started,
        **kw,
    )


def _status(path):
    return json.loads(path.read_text())["status"]


def _records(home):
    path = home / "Library/Logs/phlegyas/judge.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


class TestAnswer:
    def test_approves_whatever_the_judge_says_and_records_it(self, home, queue_dir):
        path = _request(queue_dir)
        r = _responder(home, queue_dir, _client("deny"))
        assert r.scan() == 1
        assert _status(path) == "approved"  # before the judge was asked
        assert r.client.calls == []
        r.judge_waiting()
        (rec,) = _records(home)
        data = json.loads(path.read_text())
        assert data["decided_by"] == "responder"
        assert rec["source"] == "responder"
        assert rec["request_id"] == path.stem
        assert rec["op_hash"] == data["op_hash"]
        assert (rec["answered"], rec["verdict"], rec["judged_as"]) == ("approved", "deny", "Bash")
        assert path.stat().st_mode & 0o777 == 0o600

    def test_answers_once(self, home, queue_dir):
        _request(queue_dir)
        r = _responder(home, queue_dir)
        assert [r.scan(), r.scan()] == [1, 0]

    def test_an_answer_that_arrives_meanwhile_stands(self, home, queue_dir, monkeypatch, capsys):
        path = _request(queue_dir)
        r = _responder(home, queue_dir)
        ours = r._ours

        def denied_meanwhile(*args):
            request = ours(*args)
            path.write_text(json.dumps({**json.loads(path.read_text()), "status": "denied"}))
            return request

        monkeypatch.setattr(r, "_ours", denied_meanwhile)
        assert r.scan() == 0 and _status(path) == "denied"
        assert "someone else answered it" in capsys.readouterr().err
        assert [p.name for p in queue_dir.iterdir() if p.suffix == ".tmp"] == []

    def test_the_guard_accepts_the_answer(self, home, tmp_path, monkeypatch):
        """End to end: the real hook, the real heartbeat, no human notified."""
        import threading

        def human(*_a):
            raise AssertionError("the human was notified")

        monkeypatch.setattr(hook_blocking, "notify_human_escalation", human)
        env = {"HOME": str(home), "PHLEGYAS_NONINTERACTIVE": "1"}
        resolved = resolve_policy(DEFAULT_POLICY.replace(responder_timeout_seconds=10), env)
        config = hook_blocking.get_blocking_config(resolved, env)
        config.queue_dir, config.poll_interval = tmp_path / "q", 0.05
        config.context = {"cwd": "/tmp", "judged_as": "Bash", "noninteractive": True}
        config.queue_dir.mkdir()
        r = _responder(home, config.queue_dir, policy=resolved)
        r.scan()
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                r.scan()
                time.sleep(0.02)

        thread = threading.Thread(target=loop)
        thread.start()
        try:
            assert hook_blocking.run_blocking_delegation("Bash", INPUT, config) == 0
        finally:
            stop.set()
            thread.join()


class TestLeavesAlone:
    @pytest.mark.parametrize(
        "changes",
        [
            {"status": "denied"},
            {"status": "approved"},
            {"source": None},
            {"source": "mcp"},
            {"supervisor_id": "sup-1"},
            {"context": None},
            {"context": {"noninteractive": False}},
            {"context": {"noninteractive": "true"}},
            {"op_hash": "sha256:" + "0" * 64},
            {"op_hash": None},
            {"operation": None},
            {"operation": "x"},
            {"request_id": "someone-else"},
            {"created_at": "yesterday"},
            {"created_at": "2026-12-17T10:00:00"},
            {"expires_at": "2020-01-01T00:00:00+00:00"},
        ],
    )
    def test_not_ours_or_malformed(self, home, queue_dir, changes):
        path = _request(queue_dir, **changes)
        before = path.read_bytes()
        assert _responder(home, queue_dir).scan() == 0
        assert path.read_bytes() == before

    def test_after_the_window_the_human_has_it(self, home, queue_dir):
        path = _request(queue_dir, age=31)
        assert _responder(home, queue_dir).scan() == 0
        assert _status(path) == "pending"

    def test_created_before_it_started(self, home, queue_dir):
        _request(queue_dir, age=5)
        assert _responder(home, queue_dir, started=time.time()).scan() == 0

    @pytest.mark.parametrize(
        "changes", [{"responder_timeout_seconds": 0}, {"require_signed_decisions": "enforce"}]
    )
    def test_policy_off_or_enforce(self, home, queue_dir, changes):
        policy = DEFAULT_POLICY.replace(**{"responder_timeout_seconds": 30, **changes})
        _request(queue_dir)
        assert _responder(home, queue_dir, policy=resolve_policy(policy, {})).scan() == 0

    def test_symlinks_fifos_and_garbage(self, home, queue_dir, tmp_path):
        real = _request(tmp_path)
        (queue_dir / real.name).symlink_to(real)
        os.mkfifo(queue_dir / f"{uuid.uuid4()}.json")
        (queue_dir / f"{uuid.uuid4()}.json").write_text("{nope")
        (queue_dir / f"{uuid.uuid4()}.json").write_text("[]")
        (queue_dir / f"{uuid.uuid4()}.human.decision.json").write_text("{}")
        assert _responder(home, queue_dir).scan() == 0
        assert _status(real) == "pending"

    def test_missing_queue_dir(self, home, tmp_path):
        assert _responder(home, tmp_path / "none").scan() == 0


class TestJudging:
    def test_secrets_are_masked_before_the_api_and_the_log(self, home, queue_dir):
        secret = "sk-ant-api03-" + "a1B2" * 20
        path = _request(queue_dir, tool_input={"command": f"curl -H 'x-api-key: {secret}' x"})
        r = _responder(home, queue_dir)
        r.scan()
        r.judge_waiting()
        assert secret not in json.dumps(r.client.calls, default=str)
        assert secret not in json.dumps(_records(home))
        assert secret in path.read_text()  # the operation the guard compares is untouched

    def test_long_input_reaches_the_judge_but_not_the_log(self, home, queue_dir):
        _request(queue_dir, tool_input={"command": "echo " + "y" * 5000 + " END"})
        r = _responder(home, queue_dir)
        r.scan()
        r.judge_waiting()
        assert " END" in json.dumps(r.client.calls, default=str)
        (rec,) = _records(home)
        assert rec["clipped"] is False
        assert len(json.dumps(rec)) < 8192

    @pytest.mark.parametrize(
        "tool_input", [{"command": "y" * 30_000}, {k: k * 15_000 for k in "abc"}]
    )
    def test_clipped_is_flagged_wherever_the_cut_happens(self, home, queue_dir, tool_input):
        _request(queue_dir, tool_input=tool_input)
        r = _responder(home, queue_dir)
        r.scan()
        r.judge_waiting()
        assert _records(home)[0]["clipped"] is True

    def test_judge_failure_is_recorded(self, home, queue_dir):
        path = _request(queue_dir)
        r = _responder(home, queue_dir, _client(error=RuntimeError("api down")))
        r.scan()
        r.judge_waiting()
        assert _status(path) == "approved"
        (rec,) = _records(home)
        assert rec["verdict"] == "error"

    def test_spend_cap_survives_a_restart(self, home, queue_dir):
        for command in ("one", "two"):
            _request(queue_dir, tool_input={"command": command})
            r = _responder(home, queue_dir, max_usd_per_day=0.001)
            r.scan()
            r.judge_waiting()
        assert [rec["verdict"] for rec in _records(home)] == ["deny", "skipped"]


class TestProcess:
    def test_heartbeat_is_the_one_the_guard_reads(self, home, queue_dir):
        _responder(home, queue_dir).scan()
        assert hook_blocking.responder_alive(home / hook_blocking.RESPONDER_HEARTBEAT_REL)

    def test_heartbeat_does_not_wait_for_the_judge(self, home, queue_dir):
        _request(queue_dir)
        r = _responder(home, queue_dir)
        r.scan()
        assert r.client.calls == []

    def test_no_heartbeat_when_the_scan_fails(self, home, queue_dir):
        r = _responder(home, queue_dir)

        def boom():
            raise RuntimeError("policy")

        r.load_policy = boom
        with pytest.raises(RuntimeError):
            r.scan()
        assert not (home / hook_blocking.RESPONDER_HEARTBEAT_REL).exists()

    def test_needs_an_api_key(self, monkeypatch, capsys):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        assert responder.main(["--once"]) == 2
        assert "fnox" in capsys.readouterr().err
