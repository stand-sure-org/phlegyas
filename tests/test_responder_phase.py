"""
Responder phase of the blocking hook: an automatic responder may answer an
unattended session's request before a human is notified.

Off by default, configured only by the root-owned policy, and skipped when the
responder's heartbeat is stale, so a dead responder costs nothing.
"""

import io
import json
import os
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest

from phlegyas import guard, hook_blocking
from phlegyas.hook_blocking import BlockingConfig, get_blocking_config, run_blocking_delegation
from phlegyas.policy import DEFAULT_POLICY, load_policy, resolve_policy
from phlegyas.tool_alias import parse_aliases

pytestmark = pytest.mark.unit

COMMAND = {"command": "make deploy"}


@pytest.fixture
def notified(monkeypatch):
    """Who was notified, in order, without sending anything."""
    calls: list[str] = []
    monkeypatch.setattr(hook_blocking, "notify_supervisor", lambda *a: calls.append("supervisor"))
    monkeypatch.setattr(hook_blocking, "notify_human_escalation", lambda *a: calls.append("human"))
    return calls


def _beat(path: Path, age: float = 0) -> Path:
    path.write_text(str(int(time.time() - age)))
    return path


def _config(tmp_path: Path, **changes) -> BlockingConfig:
    values = {
        "queue_dir": tmp_path / "queue",
        "audit_path": tmp_path / "audit.jsonl",
        "trust_dir": tmp_path / "no-trust",
        "supervisor_timeout": 1,
        "human_timeout": 1,
        "responder_timeout": 1,
        "responder_heartbeat": _beat(tmp_path / "beat"),
        "poll_interval": 0.05,
    }
    return BlockingConfig(**{**values, **changes})


def _run(config: BlockingConfig, status: str | None = None, decided_by: str | None = None) -> int:
    """Run the delegation; a thread sets ``status`` as soon as the request appears."""

    def answer():
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            for path in config.queue_dir.glob("*.json"):
                data = json.loads(path.read_text())
                data["status"] = status
                if decided_by is not None:
                    data["decided_by"] = decided_by
                tmp = path.with_suffix(".new")
                tmp.write_text(json.dumps(data))
                os.replace(tmp, path)
                return
            time.sleep(0.01)

    thread = threading.Thread(target=answer) if status else None
    if thread:
        thread.start()
    code = run_blocking_delegation("Bash", COMMAND, config)
    if thread:
        thread.join()
    return code


def _events(tmp_path: Path) -> list[str]:
    path = tmp_path / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line)["event"] for line in path.read_text().splitlines()]


class TestPhase:
    @pytest.mark.parametrize(("status", "code"), [("approved", 0), ("denied", 2)])
    def test_answer_settles_it_without_notifying_the_human(self, tmp_path, notified, status, code):
        assert _run(_config(tmp_path, responder_timeout=3), status) == code
        assert notified == []

    def test_escalation_goes_to_the_human_at_once(self, tmp_path, notified):
        started = time.monotonic()
        assert _run(_config(tmp_path, responder_timeout=30), "escalate_to_human") == 2
        assert time.monotonic() - started < 10
        assert notified == ["human"]

    def test_silence_goes_to_the_human(self, tmp_path, notified):
        assert _run(_config(tmp_path)) == 2
        assert notified == ["human"]

    def test_runs_after_the_supervisor_phase(self, tmp_path, notified, monkeypatch):
        windows: list[float] = []
        monkeypatch.setattr(
            hook_blocking,
            "poll_for_resolution",
            lambda **kw: windows.append(kw["timeout_seconds"]),
        )
        config = _config(
            tmp_path,
            supervisor_id="s",
            workflow_id="w",
            supervisor_timeout=11,
            responder_timeout=12,
            human_timeout=13,
        )
        assert run_blocking_delegation("Bash", COMMAND, config) == 2
        assert windows == [11, 12, 13]
        assert notified == ["supervisor", "human"]

    def test_supervisor_escalation_skips_the_responder(self, tmp_path, notified, monkeypatch):
        windows: list[float] = []

        def poll(**kw):
            windows.append(kw["timeout_seconds"])
            return "escalate_to_human" if len(windows) == 1 else None

        monkeypatch.setattr(hook_blocking, "poll_for_resolution", poll)
        config = _config(
            tmp_path,
            supervisor_id="s",
            workflow_id="w",
            supervisor_timeout=11,
            responder_timeout=12,
            human_timeout=13,
        )
        assert run_blocking_delegation("Bash", COMMAND, config) == 2
        assert windows == [11, 13]


class TestSkipped:
    @pytest.fixture
    def windows(self, monkeypatch, notified):
        seen: list[float] = []
        monkeypatch.setattr(
            hook_blocking, "poll_for_resolution", lambda **kw: seen.append(kw["timeout_seconds"])
        )
        return seen

    def _expect_human_only(self, config, windows):
        assert run_blocking_delegation("Bash", COMMAND, config) == 2
        assert windows == [13]

    def test_when_off(self, tmp_path, windows):
        config = _config(tmp_path, responder_timeout=0, human_timeout=13)
        self._expect_human_only(config, windows)
        assert "responder_not_running" not in _events(tmp_path)

    @pytest.mark.parametrize("age", [91, 3600, -60])
    def test_when_the_heartbeat_is_stale_or_in_the_future(self, tmp_path, windows, age):
        config = _config(
            tmp_path, human_timeout=13, responder_heartbeat=_beat(tmp_path / "old", age)
        )
        self._expect_human_only(config, windows)
        assert "responder_not_running" in _events(tmp_path)

    @pytest.mark.parametrize("content", [None, "", "soon", "nan", "9" * 400])
    def test_when_the_heartbeat_is_missing_or_garbage(self, tmp_path, windows, content):
        path = tmp_path / "bad"
        if content is not None:
            path.write_text(content)
        self._expect_human_only(
            _config(tmp_path, human_timeout=13, responder_heartbeat=path), windows
        )

    def test_when_the_heartbeat_is_a_fifo(self, tmp_path, windows):
        os.mkfifo(tmp_path / "pipe")
        self._expect_human_only(
            _config(tmp_path, human_timeout=13, responder_heartbeat=tmp_path / "pipe"), windows
        )

    def test_when_there_is_no_home(self, tmp_path, windows):
        self._expect_human_only(
            _config(tmp_path, human_timeout=13, responder_heartbeat=None), windows
        )

    def test_under_enforce(self, tmp_path, windows, monkeypatch):
        """An unsigned answer can't count there, so the phase would only add delay."""

        class Anchors:
            any = True
            notes = ()

        monkeypatch.setattr(hook_blocking.signing, "load_trust_anchors", lambda *a, **k: Anchors())
        self._expect_human_only(
            _config(tmp_path, human_timeout=13, require_signed_decisions="enforce"), windows
        )


class TestRequestRecord:
    def _record(self, tmp_path, config) -> dict:
        run_blocking_delegation("Bash", COMMAND, config)
        (path,) = (tmp_path / "queue").glob("*.json")
        return json.loads(path.read_text())

    @pytest.fixture(autouse=True)
    def _no_wait(self, monkeypatch, notified):
        monkeypatch.setattr(hook_blocking, "poll_for_resolution", lambda **kw: None)

    def test_expiry_covers_every_phase(self, tmp_path):
        config = _config(tmp_path, supervisor_timeout=60, responder_timeout=30, human_timeout=120)
        data = self._record(tmp_path, config)
        window = datetime.fromisoformat(data["expires_at"]) - datetime.fromisoformat(
            data["created_at"]
        )
        assert window.total_seconds() == 60 + 30 + 120 + 60

    def test_context_is_recorded_outside_the_signed_operation(self, tmp_path):
        context = {"cwd": "/w", "entrypoint": "sdk-cli", "judged_as": "Bash"}
        data = self._record(tmp_path, _config(tmp_path, context=context))
        assert data["context"] == context
        assert data["operation"] == {"tool_name": "Bash", "input": COMMAND}

    def test_no_context_no_key(self, tmp_path):
        assert "context" not in self._record(tmp_path, _config(tmp_path))


class TestPolicyKey:
    def _load(self, tmp_path, value):
        folder = tmp_path / "Phlegyas"
        folder.mkdir(mode=0o755)
        path = folder / "policy.json"
        path.write_text(json.dumps({"version": 1, "responder_timeout_seconds": value}))
        path.chmod(0o644)
        return load_policy(path, required_uid=os.getuid())

    def test_off_by_default(self):
        assert DEFAULT_POLICY.responder_timeout_seconds == 0

    @pytest.mark.parametrize("value", [0, 30])
    def test_valid(self, tmp_path, value):
        policy = self._load(tmp_path, value)
        assert policy.protected is True
        assert policy.responder_timeout_seconds == value

    @pytest.mark.parametrize("value", [-1, True, "30", 1.5, None])
    def test_invalid(self, tmp_path, value):
        assert self._load(tmp_path, value).protected is False

    def test_never_from_env(self):
        resolved = resolve_policy(DEFAULT_POLICY, {"PHLEGYAS_RESPONDER_TIMEOUT_SECONDS": "30"})
        assert resolved.responder_timeout_seconds == 0


class TestConfig:
    POLICY = DEFAULT_POLICY.replace(responder_timeout_seconds=30)

    def _config(self, env):
        return get_blocking_config(resolve_policy(self.POLICY, env), env)

    def test_unattended_session_gets_the_window(self):
        config = self._config({"HOME": "/h", "PHLEGYAS_NONINTERACTIVE": "1"})
        assert config.responder_timeout == 30
        assert config.responder_heartbeat == Path("/h/Library/Logs/phlegyas/responder.heartbeat")

    def test_interactive_session_does_not(self):
        env = {"HOME": "/h", "PHLEGYAS_APPROVAL_MODE": "blocking"}
        assert self._config(env).responder_timeout == 0

    def test_no_home_no_heartbeat(self):
        assert self._config({"PHLEGYAS_NONINTERACTIVE": "1"}).responder_heartbeat is None


def test_guard_passes_the_call_context(monkeypatch):
    """The queue holds the original MCP tool name, so a responder needs judged_as."""
    seen = {}

    def capture(tool_name, input_data, config):
        seen.update(tool=tool_name, context=config.context)
        return 0

    monkeypatch.setattr(hook_blocking, "run_blocking_delegation", capture)
    policy = DEFAULT_POLICY.replace(
        tool_aliases=parse_aliases(
            [{"tool": "mcp__openclaw__exec", "as": "Bash", "field": "command"}]
        )
    )
    payload = {"tool_name": "mcp__openclaw__exec", "tool_input": COMMAND, "cwd": "/work/dir"}
    env = {"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"}
    assert guard.main(io.StringIO(json.dumps(payload)), env, policy) == 0
    assert seen == {
        "tool": "mcp__openclaw__exec",
        "context": {
            "cwd": "/work/dir",
            "judged_as": "Bash",
            "noninteractive": True,
            "entrypoint": "sdk-cli",
        },
    }


class TestDecidedBy:
    """The guard labels its decision log with who answered (config.decided_by)."""

    def test_responder_answer_is_reported(self, tmp_path, notified):
        config = _config(tmp_path, supervisor_timeout=0)
        assert _run(config, "approved", decided_by="responder") == 0
        assert config.decided_by == "responder"
        assert config.signed is False

    def test_a_forged_human_approval_is_logged_as_unsigned(self, tmp_path, notified, monkeypatch):
        """End to end: the queue file is writable by the agent that is waiting."""
        config = _config(tmp_path, supervisor_timeout=0)
        monkeypatch.setattr(
            hook_blocking,
            "run_blocking_delegation",
            lambda *a: _run(config, "approved", decided_by="human:chris"),
        )
        monkeypatch.setattr(hook_blocking, "get_blocking_config", lambda *a, **k: config)
        call = {"tool_name": "Bash", "tool_input": {"command": "npm install left-pad"}}
        env = {"HOME": str(tmp_path / "home")}
        (tmp_path / "home").mkdir()
        policy = DEFAULT_POLICY.replace(approval_mode="blocking")
        assert guard.main(io.StringIO(json.dumps(call)), env, policy) == 0
        log = tmp_path / "home" / "Library" / "Logs" / "phlegyas" / "guard.jsonl"
        rec = json.loads(log.read_text())
        assert rec["tier"] == "tier3_unsigned_approved"
        assert rec["claimed_by"] == "human:chris"

    def test_timeout_reports_nobody(self, tmp_path, notified):
        config = _config(tmp_path, responder_timeout=1, human_timeout=1)
        assert _run(config) == 2
        assert config.decided_by is None
