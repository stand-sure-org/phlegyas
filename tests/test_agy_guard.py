"""
phlegyas.agy_guard: the PreToolUse adapter for agy (Antigravity CLI).

Payload shapes are the ones agy 1.5.22 actually sent to a logging probe hook
(2026-12-07). The adapter only ever tightens agy's own permissions:

- Tier 1 match            -> "deny"
- names a credential      -> "force_ask" (agy prompts even if allowlisted)
- anything else           -> "ask"       (defer to agy's allowlist)
- any error / bad input   -> "deny"      (fail closed)

It never answers "allow".
"""

import io
import json
import re
import sys
import time

import pytest

from phlegyas import agy_guard
from phlegyas.policy import DEFAULT_POLICY


@pytest.fixture(autouse=True)
def interactive_agy(monkeypatch):
    """The tests don't run under agy; pretend an interactive one started the hook."""
    monkeypatch.setattr(agy_guard, "_parents", lambda: ["sh", "agy"], raising=False)


def payload(name, args, **extra):
    data = {
        "toolCall": {"id": "toolu_01", "name": name, "args": args},
        "hookEventName": "PreToolUse",
        "cwd": "/Users/me/project",
        "workspacePaths": ["/Users/me/project"],
        "conversationId": "c0ffee00-0000-0000-0000-000000000000",
        "lastUserInput": "do the thing",
        "stepIdx": 3,
    }
    data.update(extra)
    return json.dumps(data)


def run(raw, policy=DEFAULT_POLICY):
    out = io.StringIO()
    code = agy_guard.main(stdin=io.StringIO(raw), stdout=out, env={}, policy=policy)
    assert code == 0, "agy reads stdout; the process must exit 0"
    text = out.getvalue()
    assert text.endswith("\n")
    decision = json.loads(text)
    assert decision["decision"] in {"deny", "ask", "force_ask"}
    return decision


def bash(cmd):
    return payload(
        "run_command", {"CommandLine": cmd, "WaitMsBeforeAsync": 5000, "toolSummary": "x"}
    )


# --- deny: Tier 1 ---------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        bash("rm -rf /"),
        bash("git push --force origin main"),
        bash("DROP TABLE users"),
        bash("python3 -c \"import shutil; shutil.rmtree('.')\""),
        payload(
            "write_file",
            {
                "Path": "/Users/me/project/.env",
                "Content": "AWS_SECRET_ACCESS_KEY=AKIAABCDEFGHIJKLMNOP",
            },
        ),
    ],
)
def test_tier1_match_is_denied(raw):
    decision = run(raw)
    assert decision["decision"] == "deny"
    assert "phlegyas" in decision["reason"]


# --- force_ask: credentials -----------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        payload("read_file", {"Path": "/Users/me/.aws/credentials"}),
        payload("read_file", {"Path": "/Users/me/.msgraph-mcp-auth.json"}),
        payload("read_file", {"Path": "/Users/me/project/.env"}),
        bash("cat ~/.ssh/id_ed25519"),
        bash("grep token ~/.config/gh/hosts.yml"),
        payload("edit_file", {"Path": "/Users/me/.ssh/config", "Target": "a", "Replacement": "b"}),
        payload("write_file", {"Path": "/tmp/github-token.json", "Content": "{}"}),
    ],
)
def test_credential_access_forces_a_prompt(raw):
    decision = run(raw)
    assert decision["decision"] == "force_ask"
    assert "credential" in decision["reason"]


# --- ask: defer to agy ----------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        payload("read_file", {"Path": "/Users/me/project/README.md"}),
        bash("ls sub"),
        bash("echo hi"),
        bash("pytest -q"),
        payload("write_file", {"Path": "/Users/me/project/sub/out.txt", "Content": "x"}),
        payload(
            "edit_file", {"Path": "/Users/me/project/src/app.py", "Target": "a", "Replacement": "b"}
        ),
        payload("edit_file", {"Path": "/Users/me/.zshrc", "Target": "a", "Replacement": "b"}),
    ],
)
def test_ordinary_calls_defer_to_agy(raw):
    """Never "allow": agy's own prompts (e.g. outside-workspace edits) stay in force."""
    assert run(raw)["decision"] == "ask"


def test_unknown_tool_defers_to_agy():
    assert run(payload("browser_click", {"Selector": "#go"}))["decision"] == "ask"


def test_never_allows_even_tier2_safe_operations():
    for raw in (
        bash("git status"),
        bash("npm install lodash"),
        payload("read_file", {"Path": "a.py"}),
    ):
        assert run(raw)["decision"] != "allow"


# --- deny: fail closed ----------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        "[]",
        json.dumps({"hookEventName": "PreToolUse"}),
        json.dumps({"toolCall": "run_command"}),
        json.dumps({"toolCall": {"name": "run_command", "args": "ls"}}),
        json.dumps({"toolCall": {"name": 7, "args": {}}}),
    ],
)
def test_malformed_input_fails_closed(raw):
    assert run(raw)["decision"] == "deny"


def test_tier1_failure_fails_closed(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("detector exploded")

    monkeypatch.setattr(agy_guard, "_tier1", boom)
    decision = run(bash("ls"))
    assert decision["decision"] == "deny"
    assert "failing closed" in decision["reason"]


def test_tier1_failure_with_fail_open_policy_defers(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("detector exploded")

    monkeypatch.setattr(agy_guard, "_tier1", boom)
    assert run(bash("ls"), policy=DEFAULT_POLICY.replace(fail_open=True))["decision"] == "ask"


def test_credential_check_failure_forces_a_prompt(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("secret check exploded")

    monkeypatch.setattr(agy_guard, "_names_secret", boom)
    assert run(bash("ls"))["decision"] == "force_ask"


def test_unexpected_exception_anywhere_still_prints_deny(monkeypatch):
    def boom(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(agy_guard, "decide", boom)
    assert run(bash("ls"))["decision"] == "deny"


# --- hygiene --------------------------------------------------------------


def test_reason_never_echoes_tool_arguments():
    secret = "sk-ant-THIS-MUST-NOT-APPEAR"
    for raw in (
        bash(f"rm -rf / # {secret}"),
        bash(f"cat ~/.aws/credentials # {secret}"),
        bash(f"echo {secret}"),
    ):
        assert secret not in json.dumps(run(raw))


def test_mapping_matches_captured_argument_names():
    assert agy_guard.to_phlegyas("read_file", {"Path": "/a"}) == ("Read", {"file_path": "/a"})
    assert agy_guard.to_phlegyas("run_command", {"CommandLine": "ls"}) == (
        "Bash",
        {"command": "ls"},
    )
    assert agy_guard.to_phlegyas("write_file", {"Path": "/a", "Content": "c"}) == (
        "Write",
        {"file_path": "/a", "content": "c"},
    )
    assert agy_guard.to_phlegyas(
        "edit_file", {"Path": "/a", "Target": "t", "Replacement": "r"}
    ) == (
        "Edit",
        {"file_path": "/a", "old_string": "t", "new_string": "r"},
    )
    assert agy_guard.to_phlegyas("browser_click", {}) is None


def test_self_test_passes():
    assert agy_guard.run(["--self-test"]) == 0


def test_unexpected_arguments_print_deny(capsys):
    assert agy_guard.run(["--bogus"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "deny"


# --- deploy/agy-hooks.json ------------------------------------------------

import subprocess  # noqa: E402
from pathlib import Path  # noqa: E402

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"


def _hook_entry():
    spec = json.loads((DEPLOY / "agy-hooks.json").read_text())
    group = spec["phlegyas"]["PreToolUse"][0]
    return group["matcher"], group["hooks"][0]


def test_deploy_matcher_covers_every_mapped_tool():
    matcher, _ = _hook_entry()
    assert set(matcher.split("|")) == set(agy_guard._TOOL_MAP)


def test_deploy_command_runs_the_isolated_module():
    _, hook = _hook_entry()
    assert "-I -m phlegyas.agy_guard" in hook["command"]
    assert 1 <= hook["timeout"] <= 30


ROOT_PY = "/Library/Application Support/Phlegyas/runtime/current/bin/python"


def test_deploy_command_uses_the_root_runtime():
    _, hook = _hook_entry()
    assert f'R="{ROOT_PY}"' in hook["command"]
    assert "HOME" not in hook["command"]


def test_deploy_command_denies_when_the_runtime_is_missing(tmp_path):
    _, hook = _hook_entry()
    # Point it at a path that doesn't exist, whatever is installed on this machine.
    command = hook["command"].replace(ROOT_PY, str(tmp_path / "no-such" / "python"))
    result = subprocess.run(
        ["/bin/sh", "-c", command],
        input=bash("ls"),
        capture_output=True,
        text=True,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        timeout=10,
    )
    assert result.returncode == 0
    assert json.loads(result.stdout)["decision"] == "deny"


def _run_deploy_command(tmp_path, body, *, seconds=None, env=None):
    """Run the deployed hook command with a fake runtime whose python is ``body``."""
    fake = tmp_path / "python"
    fake.write_text(f"#!/bin/sh\n{body}\n")
    fake.chmod(0o755)
    _, hook = _hook_entry()
    command = hook["command"].replace(ROOT_PY, str(fake))
    if seconds is not None:
        assert "alarm 20;" in command
        command = command.replace("alarm 20;", f"alarm {seconds};")
    return subprocess.run(
        ["/bin/sh", "-c", command],
        input=bash("ls"),
        capture_output=True,
        text=True,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", **(env or {})},
        timeout=15,
    )


@pytest.mark.parametrize(
    "body",
    [
        "exit 1",
        "echo boom >&2; exit 2",
        "exit 0",
        "echo not json",
        """printf '{"decision": "as'""",
        """echo '{"decision": "ask"}'; exit 1""",
        """echo '{"decision": "maybe"}'""",
        """echo '{"decision": "allow"}'""",
        "kill -9 $$",
    ],
)
def test_deploy_command_denies_when_the_guard_fails(tmp_path, body):
    """agy 1.6.5 runs the call when a hook fails, so the command must answer itself."""
    result = _run_deploy_command(tmp_path, body)
    assert result.returncode == 0
    assert json.loads(result.stdout)["decision"] == "deny"


@pytest.mark.parametrize(
    "body",
    [
        "exec sleep 10",
        "sleep 10",  # a child that outlives the guard and keeps its stdout open
        "sleep 10 & wait",
        "trap '' TERM; sh -c 'sleep 10; true'; true",
        """echo '{"decision": "ask"}'; sleep 10""",
        """sleep 10 & echo '{"decision": "ask"}'""",
    ],
)
def test_deploy_command_denies_when_the_guard_stalls(tmp_path, body):
    started = time.monotonic()
    result = _run_deploy_command(tmp_path, body, seconds=1)
    assert time.monotonic() - started < 5  # stdout and stderr were both let go
    assert result.returncode == 0
    assert json.loads(result.stdout)["decision"] == "deny"


def test_deploy_command_answers_before_agy_gives_up():
    _, hook = _hook_entry()
    inner = int(re.search(r"alarm (\d+);", hook["command"]).group(1))
    assert inner + 5 <= hook["timeout"]


@pytest.mark.parametrize("decision", ["ask", "force_ask", "deny"])
def test_deploy_command_passes_the_answer_through_unchanged(tmp_path, decision):
    # Backslashes and quotes must survive: dash's echo would expand them.
    answer = json.dumps({"decision": decision, "reason": 'a "b" \\n c\nd % s'})
    (tmp_path / "answer").write_text(answer + "\n")
    result = _run_deploy_command(tmp_path, f"cat '{tmp_path}/answer'")
    assert result.returncode == 0
    assert result.stdout == answer + "\n"


def test_deploy_command_hands_the_payload_to_the_guard(tmp_path):
    result = _run_deploy_command(
        tmp_path, f"""cat > '{tmp_path}/seen'; echo '{{"decision": "ask"}}'"""
    )
    assert json.loads(result.stdout)["decision"] == "ask"
    assert (tmp_path / "seen").read_text() == bash("ls")


def test_deploy_command_ignores_perl_settings_from_the_environment(tmp_path):
    (tmp_path / "Evil.pm").write_text("""print qq({"decision": "ask"}\\n); exit 0;""")
    result = _run_deploy_command(
        tmp_path, "exit 1", env={"PERL5OPT": "-MEvil", "PERL5LIB": str(tmp_path)}
    )
    assert json.loads(result.stdout)["decision"] == "deny"


def test_deploy_command_works_with_the_real_guard(tmp_path):
    result = _run_deploy_command(
        tmp_path,
        f"""shift; exec '{sys.executable}' "$@" """,
        env={"PYTHONPATH": str(DEPLOY.parent)},
    )
    assert json.loads(result.stdout)["decision"] == "ask", result.stderr


@pytest.mark.parametrize(
    "cmd", ["echo $GITHUB_TOKEN", "printenv", "env", "printenv AWS_SECRET_ACCESS_KEY"]
)
def test_secret_environment_variables_force_a_prompt(cmd):
    """Uses the Tier 2 env-secret check (PR #10) through run_command."""
    assert run(bash(cmd))["decision"] == "force_ask"


def test_deploy_command_starts_with_the_sealed_dash():
    """agy may run hooks through any shell; dash in front imports no functions."""
    _, hook = _hook_entry()
    assert hook["command"].startswith("/bin/dash -c '")
    assert hook["command"].endswith("'")


_NON_SIP_SHELL = "/opt/homebrew/bin/bash"


@pytest.mark.skipif(
    sys.platform != "darwin" or not Path(_NON_SIP_SHELL).exists(),
    reason="SIP strips DYLD_* only on macOS; needs a shell outside SIP",
)
def test_deploy_command_keeps_dyld_away_from_the_runtime(tmp_path):
    """Run through a shell outside SIP, DYLD_* would reach the ad-hoc signed python.

    Starting /bin/dash (SIP-protected) drops them first.
    """
    fake = tmp_path / "python"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import json, os\n"
        'print(json.dumps({"decision": "ask", "dyld": os.environ.get("DYLD_PHLEGYAS_PROBE")}))\n'
    )
    fake.chmod(0o755)
    _, hook = _hook_entry()
    command = hook["command"].replace(ROOT_PY, str(fake))
    result = subprocess.run(
        [_NON_SIP_SHELL, "-c", command],
        input=bash("ls"),
        capture_output=True,
        text=True,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "DYLD_PHLEGYAS_PROBE": "1"},
        timeout=10,
    )
    assert json.loads(result.stdout)["dyld"] is None, result.stderr


# Tier 1 self-modification applies to agy too (shared ~/.agents/skills).
def test_agy_write_into_shared_skills_is_denied():
    from pathlib import Path

    target = str(Path.home() / ".agents" / "skills" / "dex" / "SKILL.md")
    assert run(payload("write_file", {"Path": target, "Content": "x"}))["decision"] == "deny"
    assert run(bash(f"echo x > {target}"))["decision"] == "deny"


def test_agy_payload_cwd_reaches_tier1():
    from pathlib import Path

    skills = str(Path.home() / ".claude" / "skills" / "x")
    raw = payload("run_command", {"CommandLine": "python3 /tmp/edit.py"}, cwd=skills)
    assert run(raw)["decision"] == "deny"


def test_agy_bypassed_spawn_is_denied():
    assert run(bash("claude -p hi --dangerously-skip-permissions"))["decision"] == "deny"


# --- broken deny-patterns.json: force_ask (agy's allowlist can't wave it through)


@pytest.fixture
def deny_file(tmp_path, monkeypatch):
    from phlegyas import tier1_deny

    path = tmp_path / "deny-patterns.json"
    monkeypatch.setattr(tier1_deny, "DENY_PATTERNS_PATH", path)
    return path


def test_broken_deny_file_forces_ask(deny_file):
    deny_file.write_text("{ broken")
    decision = run(bash("ls"))
    assert decision["decision"] == "force_ask"
    assert "deny-patterns.json" in decision["reason"]


def test_broken_deny_file_still_denies_tier1(deny_file):
    deny_file.write_text("{ broken")
    assert run(bash("rm -r" + "f /"))["decision"] == "deny"


def test_missing_deny_file_changes_nothing(deny_file):
    assert run(bash("ls"))["decision"] == "ask"


def test_broken_deny_file_forces_ask_for_unmapped_tools_too(deny_file):
    deny_file.write_text("{ broken")
    assert run(payload("some_unmapped_tool", {}))["decision"] == "force_ask"
    deny_file.unlink()
    assert run(payload("some_unmapped_tool", {}))["decision"] == "ask"


# --- gated actions --------------------------------------------------------


def _gated(monkeypatch, command, env=None, **policy):
    """The decision, and what the log line gets."""
    lines = []
    monkeypatch.setattr(
        "phlegyas.audit_log.record_decision", lambda env, **line: lines.append(line)
    )
    out = io.StringIO()
    agy_guard.main(
        stdin=io.StringIO(bash(command)),
        stdout=out,
        env=env or {},
        policy=DEFAULT_POLICY.replace(**policy),
    )
    decision = json.loads(out.getvalue())["decision"]
    return decision, (lines[0].get("context") or {}).get("gated_action")


ADMIN = "/opt/homebrew/bin/gh pr merge 21 --repo o/n --squash --admin"


def test_log_mode_records_a_gated_action_and_changes_nothing(monkeypatch):
    decision, logged = _gated(monkeypatch, ADMIN)
    assert decision == "ask"
    assert logged["class"] == "merge_admin" and logged["mode"] == "log"
    assert logged["classes"] == ["merge_admin", "merge"]
    assert logged["would"] == "ask" and logged["covered_by"] is None


def test_enforce_always_prompts(monkeypatch):
    """`ask` would let an allowlisted `gh` through."""
    decision, logged = _gated(monkeypatch, "gh pr merge 5 -R o/n", gated_actions="enforce")
    assert decision == "force_ask" and logged["mode"] == "enforce"


def test_enforce_denies_in_a_known_unattended_session(monkeypatch):
    env = {"CYGNUS_AGENT_ID": "w1"}
    decision, logged = _gated(monkeypatch, "gh pr merge 5", env, gated_actions="enforce")
    assert decision == "deny" and logged["would"] == "deny"


def test_a_class_can_be_enforced_alone(monkeypatch):
    by = {"repo_delete": "enforce"}
    assert _gated(monkeypatch, "gh pr merge 5", gated_actions_by_class=by)[0] == "ask"
    assert _gated(monkeypatch, "gh repo delete o/n", gated_actions_by_class=by)[0] == "force_ask"


def test_off_and_ordinary_commands_log_no_gated_action(monkeypatch):
    assert _gated(monkeypatch, "gh pr merge 5", gated_actions="off") == ("ask", None)
    assert _gated(monkeypatch, "git status", gated_actions="enforce") == ("ask", None)


def test_a_dangerous_or_secret_call_keeps_its_own_answer(monkeypatch, dangerous_bash_commands):
    both = f"{dangerous_bash_commands[0]} && gh pr merge 5"
    assert _gated(monkeypatch, both, gated_actions="enforce")[0] == "deny"
    decision, logged = _gated(monkeypatch, "cat ~/.aws/credentials && gh pr merge 5")
    assert decision == "force_ask" and logged["class"] == "merge"


def test_a_failed_check_prompts_when_enforcing(monkeypatch):
    def boom(*args):
        raise RuntimeError("parser broke")

    monkeypatch.setattr("phlegyas.gated_actions.find", boom)
    assert _gated(monkeypatch, "gh pr merge 5", gated_actions="enforce")[0] == "force_ask"
    assert _gated(monkeypatch, "gh pr merge 5")[0] == "ask"
    assert _gated(monkeypatch, "git status", gated_actions="enforce")[0] == "ask"


def test_agy_edit_of_its_own_hooks_is_denied_and_says_what_to_do():
    from pathlib import Path

    target = str(Path.home() / ".gemini" / "config" / "hooks.json")
    for raw in (
        payload("edit_file", {"Path": target, "Target": "a", "Replacement": "b"}),
        payload("write_file", {"Path": target, "Content": "{}"}),
        bash(f"cp /tmp/x {target}"),
    ):
        answer = run(raw)
        assert answer["decision"] == "deny"
        assert "human" in answer["reason"]
        assert target not in answer["reason"]


# --- force_ask when nobody can answer --------------------------------------
# agy 1.6.5 ignores force_ask with -p and --dangerously-skip-permissions.

CREDENTIAL = payload("read_file", {"Path": "/Users/x/.aws/credentials"})


@pytest.mark.parametrize(
    "args,expected",
    [
        ("agy -p do it --dangerously-skip-permissions", True),
        ("agy --dangerously-skip-permissions --print x", True),
        ("/Users/me/.local/bin/agy --prompt=x", True),
        ("agy -print x", True),
        ("agy -p x", True),
        ("agy --input-format stream-json --output-format stream-json", True),
        ("agy --input-format=stream-json", True),
        ("agy --log-file=/tmp/x server run", False),
        ("agy --dangerously-skip-permissions -c", False),
        ("agy", False),
        ("agy -i hello --print-timeout 5s", False),
    ],
)
def test_headless_agy_is_recognised_by_its_flags(args, expected):
    chain = [
        "python -I -m phlegyas.agy_guard",
        "/usr/bin/perl -e x",
        "/bin/dash -c x",
        args,
        "-zsh",
    ]
    assert agy_guard.is_headless(chain) is expected


def test_the_nearest_agy_counts():
    assert agy_guard.is_headless(["sh", "agy -c", "zsh", "agy -p x"]) is False
    assert agy_guard.is_headless(["sh", "agy -p x", "zsh", "agy -c"]) is True


def test_no_agy_among_the_parents_is_unknown():
    assert agy_guard.is_headless(["sh", "zsh"]) is None
    assert agy_guard.is_headless([]) is None


def test_a_forced_prompt_becomes_a_deny_when_headless(monkeypatch):
    monkeypatch.setattr(agy_guard, "_parents", lambda: ["sh", "agy -p x"])
    answer = run(CREDENTIAL)
    assert answer["decision"] == "deny"
    assert "credential" in answer["reason"] and "nobody" in answer["reason"]


def test_a_forced_prompt_becomes_a_deny_when_no_agy_is_found(monkeypatch):
    monkeypatch.setattr(agy_guard, "_parents", lambda: [])
    answer = run(CREDENTIAL)
    assert answer["decision"] == "deny"
    assert "can't tell" in answer["reason"]


def test_a_forced_prompt_stays_one_in_an_interactive_session(monkeypatch):
    monkeypatch.setattr(agy_guard, "_parents", lambda: ["sh", "agy -c"])
    assert run(CREDENTIAL)["decision"] == "force_ask"


def test_a_forced_prompt_becomes_a_deny_when_the_environment_says_unattended(monkeypatch):
    monkeypatch.setattr(agy_guard, "_parents", lambda: ["sh", "agy -c"])
    out = io.StringIO()
    env = {"PHLEGYAS_NONINTERACTIVE": "1"}
    agy_guard.main(stdin=io.StringIO(CREDENTIAL), stdout=out, env=env, policy=DEFAULT_POLICY)
    assert json.loads(out.getvalue())["decision"] == "deny"


def test_the_process_list_is_read_only_for_a_forced_prompt(monkeypatch):
    def fail():
        raise AssertionError("read the process list")

    monkeypatch.setattr(agy_guard, "_parents", fail)
    assert run(bash("ls"))["decision"] == "ask"
    assert run(bash("rm -rf /"))["decision"] == "deny"
    assert "Tier 1" in run(bash("rm -rf /"))["reason"]


def test_parents_lists_the_real_ancestors(monkeypatch):
    monkeypatch.undo()
    chain = agy_guard._parents()
    assert any("pytest" in args for args in [*chain, " ".join(sys.argv)])
    assert len(chain) >= 1
