"""Guard decision log: one JSONL line per decision at ~/Library/Logs/phlegyas/guard.jsonl.

The log is for humans after the fact (why was this blocked, what did the agents
run). It must never change a decision: every logging failure is swallowed after
the decision is final.
"""

from __future__ import annotations

import io
import json
import os
import stat
from pathlib import Path

import pytest

from phlegyas import agy_guard, audit_log, guard
from phlegyas.policy import DEFAULT_POLICY
from phlegyas.tool_alias import ToolAlias

LOG_REL = Path("Library/Logs/phlegyas/guard.jsonl")

DANGEROUS = {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
SAFE = {"tool_name": "Bash", "tool_input": {"command": "git status"}}
AMBIGUOUS = {"tool_name": "Bash", "tool_input": {"command": "./deploy.sh staging"}}


@pytest.fixture
def home(tmp_path) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    return h


def _run(payload, home: Path | None, policy=DEFAULT_POLICY, **env: str) -> int:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    if home is not None:
        env["HOME"] = str(home)
    return guard.main(stdin=io.StringIO(raw), env=env, policy=policy)


def _lines(home: Path) -> list[dict]:
    path = home / LOG_REL
    return [json.loads(line) for line in path.read_text().splitlines()]


# --- one line per decision ---------------------------------------------------


class TestRecords:
    def test_safe_call_is_logged_as_allow_tier2(self, home):
        assert _run(SAFE, home) == 0
        (rec,) = _lines(home)
        assert rec["hook"] == "claude"
        assert rec["decision"] == "allow"
        assert rec["tier"] == "tier2_safe"
        assert rec["tool"] == "Bash"
        assert rec["input"] == {"command": "git status"}
        assert rec["ts"].endswith("Z")
        assert rec["cwd"] == os.getcwd()
        assert rec["version"]

    def test_tier1_block_is_logged_as_deny(self, home):
        assert _run(DANGEROUS, home) == 2
        (rec,) = _lines(home)
        assert rec["decision"] == "deny"
        assert rec["tier"] == "tier1_dangerous"
        assert "rm" in rec["reason"]

    def test_advisory_passthrough_is_labelled(self, home):
        assert _run(AMBIGUOUS, home) == 0
        (rec,) = _lines(home)
        assert rec["decision"] == "allow"
        assert rec["tier"] == "advisory_passthrough"

    def test_blocking_denial_is_labelled(self, home, monkeypatch):
        from phlegyas import hook_blocking

        monkeypatch.setattr(hook_blocking, "run_blocking_delegation", lambda *a: 2)
        blocking = DEFAULT_POLICY.replace(approval_mode="blocking")
        assert _run(AMBIGUOUS, home, policy=blocking) == 2
        (rec,) = _lines(home)
        assert rec["decision"] == "deny"
        assert rec["tier"] == "tier3_human_denied"

    @pytest.mark.parametrize(
        ("decided_by", "signed", "code", "tier"),
        [
            ("human", True, 0, "tier3_human_approved"),
            ("human_remote", True, 0, "tier3_human_approved"),
            ("supervisor", True, 0, "tier3_supervisor_approved"),
            # Unsigned: anything running as the user could have written the name.
            ("human:chris", False, 0, "tier3_unsigned_approved"),
            ("human", False, 0, "tier3_unsigned_approved"),
            ("responder", False, 0, "tier3_unsigned_approved"),
            ("supervisor:cygnus-1", False, 0, "tier3_unsigned_approved"),
            (None, False, 0, "tier3_unsigned_approved"),
            # A denial only tightens, so its claimed author is good enough.
            ("supervisor:cygnus-1", False, 2, "tier3_supervisor_denied"),
            ("human", True, 2, "tier3_human_denied"),
            (None, False, 2, "tier3_human_denied"),
        ],
    )
    def test_blocking_decision_names_who_answered(
        self, home, monkeypatch, decided_by, signed, code, tier
    ):
        from phlegyas import hook_blocking

        def fake_run(tool_name, input_data, config):
            config.decided_by, config.signed = decided_by, signed
            return code

        monkeypatch.setattr(hook_blocking, "run_blocking_delegation", fake_run)
        blocking = DEFAULT_POLICY.replace(approval_mode="blocking")
        assert _run(AMBIGUOUS, home, policy=blocking) == code
        (rec,) = _lines(home)
        assert rec["tier"] == tier
        assert rec.get("claimed_by") == (None if signed else decided_by)

    @pytest.mark.parametrize("payload", [SAFE, DANGEROUS, AMBIGUOUS])
    def test_session_id_is_recorded(self, home, payload):
        sid = "8c8baa8c-322f-4120-bad4-f5bf2d1d9e54"
        _run({**payload, "session_id": sid}, home)
        (rec,) = _lines(home)
        assert rec["session_id"] == sid

    @pytest.mark.parametrize("sid", [None, 7, {"a": 1}, "", "a b", "x\ny", "x" * 65, "../x"])
    def test_an_odd_session_id_is_left_out(self, home, sid):
        assert _run({**SAFE, "session_id": sid}, home) == 0
        (rec,) = _lines(home)
        assert "session_id" not in rec

    def test_agy_root_conversation_is_recorded(self, home):
        raw = json.dumps(
            {
                "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": "ls"}},
                "conversationId": "child-0001",
                "rootConversationId": "root-0001",
            }
        )
        agy_guard.main(stdin=io.StringIO(raw), stdout=io.StringIO(), env={"HOME": str(home)})
        rec = _lines(home)[-1]
        assert rec["session_id"] == "child-0001"
        assert rec["root_session_id"] == "root-0001"

    def test_agy_conversation_is_the_session_id(self, home):
        from phlegyas import agy_guard

        call = {"name": "run_command", "args": {"CommandLine": "ls"}}
        raw = json.dumps({"toolCall": call, "conversationId": "c0ffee00-0000"})
        agy_guard._record({"HOME": str(home)}, raw, {"decision": "ask"})
        (rec,) = _lines(home)
        assert rec["session_id"] == "c0ffee00-0000"

    def test_agent_context_is_recorded(self, home):
        _run(SAFE, home, CYGNUS_AGENT_ID="agent-7", CYGNUS_TASK_ID="t-1")
        (rec,) = _lines(home)
        assert rec["agent"] == "agent-7"
        assert rec["task"] == "t-1"

    def test_aliased_tool_records_both_names(self, home):
        policy = DEFAULT_POLICY.replace(
            tool_aliases=(ToolAlias("mcp__x__exec", "Bash", "command", frozenset()),)
        )
        payload = {"tool_name": "mcp__x__exec", "tool_input": {"command": "git status"}}
        _run(payload, home, policy=policy)
        (rec,) = _lines(home)
        assert rec["tool"] == "mcp__x__exec"
        assert rec["judged_as"] == "Bash"

    def test_every_call_appends(self, home):
        for payload in (SAFE, DANGEROUS, AMBIGUOUS):
            _run(payload, home)
        assert [r["decision"] for r in _lines(home)] == ["allow", "deny", "allow"]

    def test_guard_error_is_logged_and_still_blocks(self, home, monkeypatch):
        def boom(*a, **k):
            raise RuntimeError("kaput")

        monkeypatch.setattr(guard, "_resolve", boom)
        assert _run(SAFE, home) == 2
        (rec,) = _lines(home)
        assert rec["decision"] == "deny"
        assert rec["tier"] == "guard_error"


# --- what goes in the line ---------------------------------------------------


class TestContent:
    def test_secrets_are_masked(self, home):
        token = "ghp_" + "A" * 36
        _run(
            {"tool_name": "Bash", "tool_input": {"command": f"gh auth login --with-token {token}"}},
            home,
        )
        line = (home / LOG_REL).read_text()
        assert token not in line
        assert "REDACTED" in line

    def test_long_input_is_truncated_and_line_is_bounded(self, home):
        _run({"tool_name": "Bash", "tool_input": {"command": "echo " + "x" * 50_000}}, home)
        raw = (home / LOG_REL).read_bytes()
        assert len(raw) <= audit_log.MAX_LINE_BYTES
        assert raw.endswith(b"\n")
        rec = json.loads(raw)
        assert "truncated" in rec["input"]["command"]

    def test_line_stays_valid_json_when_many_fields_are_long(self, home):
        tool_input = {f"k{i}": "y" * 5000 for i in range(20)}
        _run({"tool_name": "Write", "tool_input": tool_input}, home)
        raw = (home / LOG_REL).read_bytes()
        assert len(raw) <= audit_log.MAX_LINE_BYTES
        json.loads(raw)


# --- where it goes, and with what permissions --------------------------------


class TestLocation:
    def test_private_permissions(self, home):
        _run(SAFE, home)
        path = home / LOG_REL
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    def test_no_home_means_no_log(self, tmp_path, monkeypatch):
        """The path comes from the hook's env, never from os.environ / Path.home()."""
        fake = tmp_path / "process-home"
        fake.mkdir()
        monkeypatch.setenv("HOME", str(fake))
        assert _run(SAFE, None) == 0
        assert not (fake / "Library").exists()

    def test_symlinked_log_is_not_followed(self, home, tmp_path):
        target = tmp_path / "elsewhere.txt"
        target.write_text("")
        path = home / LOG_REL
        path.parent.mkdir(parents=True, mode=0o700)
        path.symlink_to(target)
        assert _run(SAFE, home) == 0
        assert target.read_text() == ""


# --- logging never changes a decision ----------------------------------------


class TestNeverChangesTheDecision:
    @pytest.mark.parametrize("payload,code", [(SAFE, 0), (DANGEROUS, 2), (AMBIGUOUS, 0)])
    def test_log_dir_is_a_file(self, home, payload, code):
        (home / "Library").mkdir()
        (home / "Library" / "Logs").write_text("not a dir")
        assert _run(payload, home) == code

    @pytest.mark.parametrize("payload,code", [(SAFE, 0), (DANGEROUS, 2)])
    def test_log_path_is_a_directory(self, home, payload, code):
        (home / LOG_REL).mkdir(parents=True)
        assert _run(payload, home) == code

    @pytest.mark.parametrize("payload,code", [(SAFE, 0), (DANGEROUS, 2)])
    def test_unwritable_dir(self, home, payload, code):
        d = (home / LOG_REL).parent
        d.mkdir(parents=True)
        d.chmod(0o500)
        try:
            assert _run(payload, home) == code
        finally:
            d.chmod(0o700)

    @pytest.mark.parametrize("payload,code", [(SAFE, 0), (DANGEROUS, 2)])
    def test_masking_failure(self, home, monkeypatch, payload, code):
        def boom(value):
            raise RuntimeError("mask failed")

        monkeypatch.setattr(audit_log, "sanitize_value", boom)
        assert _run(payload, home) == code

    def test_base_exception_in_logging_is_swallowed(self, home, monkeypatch):
        def boom(*a, **k):
            raise KeyboardInterrupt

        monkeypatch.setattr(audit_log, "_append", boom)
        assert _run(SAFE, home) == 0
        assert _run(DANGEROUS, home) == 2


# --- agy adapter ---------------------------------------------------------------


def _agy(home: Path, name: str, args: dict) -> dict:
    raw = json.dumps({"toolCall": {"id": "t", "name": name, "args": args}, "cwd": "/x"})
    out = io.StringIO()
    code = agy_guard.main(
        stdin=io.StringIO(raw), stdout=out, env={"HOME": str(home)}, policy=DEFAULT_POLICY
    )
    assert code == 0
    return json.loads(out.getvalue())


class TestAgy:
    def test_agy_decision_is_logged(self, home):
        decision = _agy(home, "run_command", {"CommandLine": "rm -rf /"})
        assert decision["decision"] == "deny"
        (rec,) = _lines(home)
        assert rec["hook"] == "agy"
        assert rec["decision"] == "deny"
        assert rec["tool"] == "run_command"
        assert rec["reason"] == decision["reason"]

    def test_agy_logging_failure_keeps_the_decision(self, home, monkeypatch):
        def boom(*a, **k):
            raise OSError("disk full")

        monkeypatch.setattr(audit_log, "_append", boom)
        assert _agy(home, "run_command", {"CommandLine": "rm -rf /"})["decision"] == "deny"


@pytest.mark.parametrize("has_reader", [True, False])
@pytest.mark.parametrize("log", ["guard", "verifier"])
def test_a_pipe_in_place_of_the_log_does_not_hang(tmp_path, log, has_reader):
    from phlegyas.verifier import jsonl_audit

    path = tmp_path / audit_log.LOG_REL
    path.parent.mkdir(parents=True)
    os.mkfifo(path)
    reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK) if has_reader else None
    if log == "guard":
        audit_log.record_decision(
            {"HOME": str(tmp_path)}, hook="h", decision="deny", tier="t", tool="Bash", input_data={}
        )
    else:
        jsonl_audit(path)("event", {})
    if reader is not None:
        assert os.read(reader, 10) == b""
        os.close(reader)
