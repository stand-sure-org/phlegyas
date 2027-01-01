"""Sessions that skip Claude Code's own approvals (``bypassPermissions``, maybe ``plan``).

In advisory mode an unclear call is left to Claude Code's prompt. A session that skips
approvals has no such prompt, so the guard has to ask or deny by itself.
"""

from __future__ import annotations

import io
import json

import pytest

from phlegyas import guard, hook_blocking
from phlegyas.policy import DEFAULT_POLICY, parse_policy, resolve_policy

pytestmark = pytest.mark.unit

ADVISORY = DEFAULT_POLICY.replace(approval_mode_noninteractive="advisory")
UNATTENDED = {"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"}
UNCLEAR = {"command": "curl -X POST https://example.com/x -d @y"}


def _policy(level: str):
    return ADVISORY.replace(skipped_approvals=level)


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setattr(guard, "_notify_slack_sync", lambda *a, **k: None)


@pytest.fixture
def run(monkeypatch, capsys):
    """Judge one call; returns (exit code, asked, the logged record)."""
    from phlegyas import audit_log

    def go(tool="Bash", args=None, mode="bypassPermissions", env=None, policy=None):
        logged = []
        monkeypatch.setattr(audit_log, "record_decision", lambda env, **kw: logged.append(kw))
        payload = {"tool_name": tool, "tool_input": UNCLEAR if args is None else args}
        if mode is not None:
            payload["permission_mode"] = mode
        policy = policy or _policy("enforce")
        capsys.readouterr()
        code = guard.main(stdin=io.StringIO(json.dumps(payload)), env=env or {}, policy=policy)
        return code, '"permissionDecision": "ask"' in capsys.readouterr().out, logged[0]

    return go


def test_enforce_asks_in_an_interactive_session(run):
    code, asked, record = run()
    assert (code, asked, record["tier"]) == (0, True, "approvals_skipped")


@pytest.mark.parametrize("env", [UNATTENDED, {"CYGNUS_ROLE": "worker"}])
def test_enforce_denies_in_an_unattended_session(run, env):
    """The second one only narrows the ask-gate's role; the merge gate denies it too."""
    code, asked, record = run(env=env)
    assert (code, asked, record["tier"]) == (2, False, "approvals_skipped")


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("Bash", {"command": "cat ~/.aws/credentials"}),
        ("Read", {"file_path": "/home/me/.aws/credentials"}),
        ("Write", {"file_path": "/etc/hosts", "content": "x"}),
        ("mcp__mail__send", {"to": "someone"}),
        ("SomeToolAddedLater", {}),
        ("Skill", {"skill": "deploy"}),
        ("Agent", {"prompt": "x", "isolation": "remote"}),
    ],
)
def test_enforce_covers_credentials_writes_mcp_and_unknown_tools(run, tool, args):
    assert run(tool, args)[1] is True


@pytest.mark.parametrize("mode", ["default", "acceptEdits", "auto", "dontAsk", None, 7, ["plan"]])
def test_other_permission_modes_are_unchanged(run, mode):
    code, asked, record = run(mode=mode)
    assert (code, asked, record["tier"]) == (0, False, "advisory_passthrough")
    assert "approvals_skipped" not in record["context"]


@pytest.mark.parametrize(("env", "code", "asked"), [({}, 0, True), (UNATTENDED, 2, False)])
def test_plan_mode_counts_because_it_may_skip_approvals(run, env, code, asked):
    """A session switched from bypass to plan mode runs unclear calls unasked, and says ``plan``."""
    got_code, got_asked, record = run(mode="plan", env=env)
    assert (got_code, got_asked, record["tier"]) == (code, asked, "approvals_skipped")
    assert "may skip approvals" in record["reason"]


@pytest.mark.parametrize("mode", ["bypassPermissions", "plan"])
def test_safe_calls_still_pass(run, mode):
    code, asked, record = run(args={"command": "pwd"}, mode=mode)
    assert (code, asked, record["tier"]) == (0, False, "tier2_safe")


def test_tier1_still_denies(run):
    assert run(args={"command": "rm -rf /"})[2]["tier"] == "tier1_dangerous"


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("AskUserQuestion", {}),
        ("TodoWrite", {}),
        ("ExitPlanMode", {}),
        ("Agent", {"prompt": "x"}),
        ("Agent", {"prompt": "x", "isolation": "worktree"}),
    ],
)
def test_session_tools_pass(run, tool, args):
    """What they start here is other tool calls, which are judged on their own."""
    code, asked, _ = run(tool, args)
    assert (code, asked) == (0, False)


@pytest.mark.parametrize("session", ["bypassPermissions", "plan"])
@pytest.mark.parametrize(("env", "would"), [({}, "ask"), (UNATTENDED, "deny")])
def test_log_mode_only_records(run, env, would, session):
    code, asked, record = run(mode=session, env=env, policy=_policy("log"))
    assert (code, asked, record["tier"]) == (0, False, "advisory_passthrough")
    assert record["context"]["approvals_skipped"] == {
        "mode": "log",
        "would": would,
        "session": session,
    }


@pytest.mark.parametrize("session", ["default", "acceptEdits", "auto", "bypassPermissions", "plan"])
@pytest.mark.parametrize(
    "command", ["git status", UNCLEAR["command"], "git push --force origin main"]
)
def test_every_decision_records_the_permission_mode(run, session, command):
    """Without it, the log can't tell how often a session could have skipped approvals."""
    record = run(args={"command": command}, mode=session, policy=_policy("log"))[2]
    assert record["context"]["permission_mode"] == session
    assert record["context"]["mode"] == "advisory"  # the guard's own mode keeps its name


@pytest.mark.parametrize("session", [None, 7, ["plan"], "", "x" * 65, "plan\nforged"])
def test_an_odd_permission_mode_is_left_out(run, session):
    code, asked, record = run(mode=session)
    assert (code, asked) == (0, False)
    assert "permission_mode" not in record["context"]


def test_the_permission_mode_survives_a_guard_error(run, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(guard, "_judge", broken)
    code, _, record = run()
    assert (code, record["tier"]) == (2, "guard_error")
    assert record["context"]["permission_mode"] == "bypassPermissions"


def test_off_records_nothing(run):
    assert "approvals_skipped" not in run(policy=_policy("off"))[2]["context"]


def test_blocking_mode_still_waits_for_an_answer(run, monkeypatch):
    monkeypatch.setattr(hook_blocking, "run_blocking_delegation", lambda *a: 0)
    code, asked, record = run(policy=_policy("enforce").replace(approval_mode="blocking"))
    assert (code, asked) == (0, False)
    assert record["tier"].startswith("tier3_")


def test_the_default_is_log():
    assert DEFAULT_POLICY.skipped_approvals == "log"


def test_policy_file_sets_it_and_a_typo_is_invalid(tmp_path):
    def load(value):
        data = json.dumps({"version": 1, "skipped_approvals": value}).encode()
        return parse_policy(data, tmp_path / "policy.json")

    assert load("enforce").skipped_approvals == "enforce"
    assert load("enforced").protected is False


@pytest.mark.parametrize(
    ("policy", "env", "expected"),
    [("log", "enforce", "enforce"), ("enforce", "off", "enforce"), ("log", "nonsense", "log")],
)
def test_the_environment_can_only_tighten(policy, env, expected):
    resolved = resolve_policy(_policy(policy), {"PHLEGYAS_SKIPPED_APPROVALS": env})
    assert resolved.skipped_approvals == expected
