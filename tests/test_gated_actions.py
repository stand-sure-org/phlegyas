"""Gated actions (phlegyas/gated_actions.py): finding merges, and the guard step."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path

import pytest

from phlegyas import gated_actions as ga
from phlegyas.tier2_5_trust import ScriptTrustStore


def _bash(command: str) -> ga.GatedAction | None:
    return ga.find("Bash", {"command": command})


@pytest.mark.parametrize(
    ("command", "repo"),
    [
        ("gh pr merge 5", None),
        ("gh pr merge 5 --squash --delete-branch", None),
        ("gh pr merge -R Stand-Sure-Org/Phlegyas 5", "stand-sure-org/phlegyas"),
        ("gh pr merge --repo stand-sure-org/phlegyas 5", "stand-sure-org/phlegyas"),
        ("gh pr merge --repo=stand-sure-org/phlegyas 5", "stand-sure-org/phlegyas"),
        ("gh pr merge 5 -Rstand-sure-org/phlegyas", "stand-sure-org/phlegyas"),
        ("gh pr merge -R github.com/stand-sure-org/phlegyas 5", "stand-sure-org/phlegyas"),
        ("gh pr merge -R https://github.com/stand-sure-org/phlegyas 5", "stand-sure-org/phlegyas"),
        ("gh api -X PUT repos/stand-sure-org/phlegyas/pulls/5/merge", "stand-sure-org/phlegyas"),
        ("gh pr merge https://github.com/Other/Repo/pull/7", "other/repo"),
        ("gh pr -R o/n merge 5", "o/n"),
        ("gh pr --repo o/n merge 5", "o/n"),
        ("gh api --method PUT /repos/o/n/pulls/5/merge -f merge_method=squash", "o/n"),
    ],
)
def test_plain_merges(command, repo) -> None:
    action = _bash(command)
    assert action is not None and action.plain
    assert action.github_repo == repo
    assert action.argv[0] == "gh"


@pytest.mark.parametrize(
    "command",
    [
        "cd /tmp && gh pr merge 5",
        "gh pr checks 5 && gh pr merge 5",
        "echo y | gh pr merge 5",
        "bash -c 'gh pr merge 5'",
        "sudo gh pr merge 5",
        "env GH_TOKEN=x gh pr merge 5",
        "GH_REPO=o/n gh pr merge 5",
        "x=$(gh pr merge 5)",
        "/opt/homebrew/bin/gh pr merge 5",
        "curl -X PUT https://api.github.com/repos/o/n/pulls/5/merge",
        "gh api repos/o/n/pulls/5/merge",
        "eval gh pr merge 5",
        "gh pr merge 5; echo done",
        "gh pr merge git@github.com:o/n/7",
        "gh pr merge 5 -R covered/repo -R other/repo",
        "gh api graphql -f query='mutation{mergePullRequest(input:{pullRequestId:\"x\"}){clientMutationId}}'",
        "gh api graphql -f query=@m.graphql -f q2='enablePullRequestAutoMerge'",
        "gh pr merge 5 --repo=covered/repo -R other/repo",
        "gh api -X PUT -f x=/repos/covered/r/pulls/1/merge repos/evil/x/pulls/1/merge",
        "gh api -X PUT repos/evil/x/pulls/1/merge -H x:/repos/covered/r/pulls/1/merge",
        "gh api --hostname ghe.example -X PUT repos/o/n/pulls/5/merge",
    ],
)
def test_merges_that_are_not_a_single_plain_call(command) -> None:
    action = _bash(command)
    assert action is not None, command
    assert not action.plain


@pytest.mark.parametrize(
    "command",
    [
        "gh pr view 5",
        "gh pr checks 5",
        "gh pr list --search merge",
        "git merge main",
        "echo gh pr",
        "gh api repos/o/n/pulls/5",
        "gh api repos/o/n/pulls/5/merge-requests",
    ],
)
def test_not_gated(command) -> None:
    assert _bash(command) is None


def test_mcp_merge_tools_are_gated_never_plain() -> None:
    action = ga.find("mcp__github__merge_pull_request", {"owner": "o", "repo": "n"})
    assert action is not None and not action.plain
    assert ga.find("mcp__github__get_pull_request", {}) is None


@pytest.mark.parametrize("tool", ["Read", "Edit", "Write"])
def test_other_tools_are_not_gated(tool) -> None:
    assert ga.find(tool, {"file_path": "/x/pulls/5/merge"}) is None


def test_bad_input_is_not_gated() -> None:
    assert ga.find("Bash", {"command": 5}) is None
    assert ga.find("Bash", "nope") is None  # type: ignore[arg-type]


def test_gh_repo_env_makes_the_target_unknown() -> None:
    # gh reads GH_REPO; a prefix assignment is not a plain call, so no rule covers it.
    action = _bash("GH_REPO=a/b gh pr merge 5")
    assert action is not None and not action.plain and action.github_repo is None


# ----------------------------------------------------------------------
# The guard step
# ----------------------------------------------------------------------


from phlegyas import askgate, guard  # noqa: E402
from phlegyas.policy import DEFAULT_POLICY  # noqa: E402

MERGE = {"tool_name": "Bash", "tool_input": {"command": "gh pr merge 5"}}


def _judge(payload, *, env=None, mode="log", covers=None, monkeypatch=None):
    if monkeypatch is not None:
        rules = askgate.StandingRules(None, present=False)
        monkeypatch.setattr(rules, "covers", lambda *a, **k: covers)
        monkeypatch.setattr(askgate, "load_standing_rules", lambda *a, **k: rules)
    seen: dict = {}
    verdict = guard._judge(
        json.dumps(payload), env or {}, DEFAULT_POLICY.replace(gated_actions=mode), seen
    )
    return verdict, seen


def test_log_mode_records_and_changes_nothing(monkeypatch) -> None:
    verdict, seen = _judge(MERGE, monkeypatch=monkeypatch)
    assert verdict.tier != "gated_action_uncovered"
    g = seen["ctx"]["gated_action"]
    assert g == {
        "kind": "gh_pr_merge", "class": "merge", "classes": ["merge"], "plain": True,
        "github_repo": None, "covered_by": None, "would": "ask", "mode": "log",
    }  # fmt: skip


def test_enforce_asks_interactive_when_uncovered(monkeypatch) -> None:
    verdict, _ = _judge(MERGE, mode="enforce", monkeypatch=monkeypatch)
    assert verdict.tier == "gated_action_uncovered" and verdict.ask and verdict.code == 0


def test_enforce_denies_unattended_when_uncovered(monkeypatch, capsys) -> None:
    verdict, seen = _judge(
        MERGE, env={"CYGNUS_AGENT_ID": "w1"}, mode="enforce", monkeypatch=monkeypatch
    )
    assert verdict.tier == "gated_action_uncovered" and verdict.code == guard.BLOCK
    assert seen["ctx"]["gated_action"]["would"] == "deny"


def test_enforce_covered_goes_on_to_the_tiers(monkeypatch) -> None:
    verdict, seen = _judge(MERGE, mode="enforce", covers="rule-1", monkeypatch=monkeypatch)
    assert verdict.tier != "gated_action_uncovered"
    assert seen["ctx"]["gated_action"]["covered_by"] == "rule-1"


def test_enforce_never_covers_a_compound_command(monkeypatch) -> None:
    payload = {"tool_name": "Bash", "tool_input": {"command": "gh pr checks 5 && gh pr merge 5"}}
    verdict, seen = _judge(payload, mode="enforce", covers="rule-1", monkeypatch=monkeypatch)
    assert verdict.tier == "gated_action_uncovered"
    assert seen["ctx"]["gated_action"]["covered_by"] is None


def test_off_skips_the_step(monkeypatch) -> None:
    _, seen = _judge(MERGE, mode="off", monkeypatch=monkeypatch)
    assert "gated_action" not in seen.get("ctx", {})


def test_tier1_still_comes_first(monkeypatch) -> None:
    payload = {"tool_name": "Bash", "tool_input": {"command": "rm -rf / && gh pr merge 5"}}
    verdict, _ = _judge(payload, mode="enforce", monkeypatch=monkeypatch)
    assert verdict.tier == "tier1_dangerous"


def test_broken_rules_mean_uncovered(monkeypatch) -> None:
    def boom(*a, **k):
        raise RuntimeError("store broke")

    monkeypatch.setattr(askgate, "load_standing_rules", boom)
    seen: dict = {}
    verdict = guard._judge(
        json.dumps(MERGE), {}, DEFAULT_POLICY.replace(gated_actions="enforce"), seen
    )
    assert verdict.tier == "gated_action_uncovered"
    assert any("gated_action_rules_unavailable" in n for n in seen["notes"])


def test_ordinary_calls_never_load_rules(monkeypatch) -> None:
    def boom(*a, **k):
        raise AssertionError("rules loaded for an ordinary call")

    monkeypatch.setattr(askgate, "load_standing_rules", boom)
    _judge({"tool_name": "Bash", "tool_input": {"command": "git status"}}, mode="enforce")


def test_env_can_only_tighten_the_mode() -> None:
    from phlegyas.policy import resolve_policy

    assert (
        resolve_policy(DEFAULT_POLICY, {"PHLEGYAS_GATED_ACTIONS": "enforce"}).gated_actions
        == "enforce"
    )
    off = DEFAULT_POLICY.replace(gated_actions="enforce")
    assert resolve_policy(off, {"PHLEGYAS_GATED_ACTIONS": "off"}).gated_actions == "enforce"
    assert resolve_policy(DEFAULT_POLICY, {}).gated_actions == "log"


def test_find_failure_in_enforce_is_uncovered(monkeypatch) -> None:
    from phlegyas import gated_actions as mod

    def boom(*a, **k):
        raise RuntimeError("parser broke")

    monkeypatch.setattr(mod, "find", boom)
    verdict, _ = _judge(MERGE, mode="enforce")
    assert verdict.tier == "gated_action_uncovered"
    verdict, _ = _judge(MERGE, mode="log")
    assert verdict.tier != "gated_action_uncovered"


@pytest.mark.parametrize("value", ["bogus", "", 1, None, True])
def test_malformed_gated_actions_value_is_rejected(value) -> None:
    from phlegyas import policy

    assert not policy._VALIDATORS["gated_actions"](value)
    assert policy.DEFAULT_POLICY.gated_actions == "log"


# ----------------------------------------------------------------------
# A gh call is read the way gh reads it
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "repo"),
    [
        ("gh pr merge 5 -sR o/n", "o/n"),
        ("gh pr merge 5 -sRo/n", "o/n"),
        ("gh pr merge 5 -R=o/n", "o/n"),
        ("gh pr merge 5 -b 'see /x' -R o/n", "o/n"),
        ("gh api -iX PUT repos/o/n/pulls/5/merge", "o/n"),
        ("gh api -X GET -X PUT repos/o/n/pulls/5/merge", "o/n"),
    ],
)
def test_grouped_and_attached_flags_are_read(command, repo) -> None:
    action = _bash(command)
    assert action is not None and action.plain and action.github_repo == repo


@pytest.mark.parametrize(
    "command",
    [
        # an endpoint with anything besides the merge path
        "gh api -X PUT 'repos/:owner/:repo/pulls/5/merge?x=/repos/covered/r/pulls/5/merge'",
        "gh api -X PUT 'repos/o/n/pulls/5/merge?x=1'",
        "gh api -X PUT 'repos/o/n/pulls/5/merge#x'",
        "gh api -X PUT repos/o/n/pulls/5/%6Derge",
        "gh api -X PUT https://ghe.example/api/v3/repos/o/n/pulls/5/merge",
        "gh api -X PUT x/repos/o/n/pulls/5/merge",
        # placeholders gh fills in itself
        "gh api -X PUT repos/:owner/:repo/pulls/5/merge",
        "gh api -X PUT repos/{owner}/{repo}/pulls/5/merge",
        "gh api -X PUT repositories/12/pulls/5/merge",
        "gh api -X PUT -X GET repos/o/n/pulls/5/merge",
        # a repository we can't read is not the same as none
        "gh pr merge 5 -R ghe.example/o/n",
        "gh pr merge 5 -sR ghe.example/o/n",
        "gh pr merge 5 -R git@ghe.example:o/n",
        "gh pr merge 5 --repo=",
        "gh pr merge 5 -R",
        # a flag we don't know may take the next word
        "gh pr merge 5 --new-flag o/n",
        "gh pr merge 5 -z",
        "gh pr merge 5 6",
        # continued lines
        "gh pr \\\n  merge 5",
        "gh pr checks 5 && gh pr \\\n merge 5",
        "gh pr checks 5 && gh 'pr' 'merge' 5",
    ],
)
def test_merges_no_rule_can_cover(command) -> None:
    action = _bash(command)
    assert action is not None and "merge" in action.classes, command
    assert not action.plain, command


def _guard_env_repo(tmp_path, monkeypatch, extra: str = "") -> str:
    home = tmp_path / "home"
    repo = home / "work" / "n"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/o/n.git\n' + extra
    )
    monkeypatch.setenv("HOME", str(home))
    return str(repo.resolve())


UPSTREAM = '[remote "upstream"]\n\turl = https://github.com/up/n.git\n'


@pytest.mark.parametrize(
    ("command", "extra", "env", "covered"),
    [
        ("gh pr merge 5", "", {}, True),
        ("gh pr merge 5", "\tgh-resolved = base\n", {}, True),
        ("gh pr merge 5", UPSTREAM, {}, False),
        ("gh pr merge 5", "\tgh-resolved = up/n\n", {}, False),
        ("gh pr merge 5", "[include]\n\tpath = more\n", {}, False),
        ("gh pr merge 5", "[extensions]\n\tworktreeConfig = true\n", {}, False),
        ("gh pr merge 5", "# " + "x" * 70_000, {}, False),
        ("gh pr merge 5", "", {"GH_REPO": "up/n"}, False),
        ("gh pr merge 5", "", {"GH_HOST": "ghe.example"}, False),
        ("gh pr merge 5 -R o/n", UPSTREAM, {"GH_REPO": "up/n"}, True),
        ("gh pr merge 5 -R o/n", "", {"GH_HOST": "ghe.example"}, False),
        ("gh pr merge 5 -R o/n", "", {"GH_HOST": "github.com"}, True),
    ],
)
def test_a_merge_is_covered_only_when_its_target_is_known(
    tmp_path, monkeypatch, command, extra, env, covered
) -> None:
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": _guard_env_repo(tmp_path, monkeypatch, extra),
    }
    verdict, seen = _judge(
        payload, env=env, mode="enforce", covers="rule-1", monkeypatch=monkeypatch
    )
    assert (seen["ctx"]["gated_action"]["covered_by"] == "rule-1") is covered
    assert (verdict.tier != "gated_action_uncovered") is covered
    unknown = any("gated_action_target_unknown" in n for n in seen.get("notes", []))
    assert unknown is not covered


def test_a_merge_through_an_aliased_shell_is_gated_and_never_covered(monkeypatch) -> None:
    from phlegyas.tool_alias import ToolAlias

    policy = DEFAULT_POLICY.replace(
        gated_actions="enforce", tool_aliases=(ToolAlias("mcp__x__exec", "Bash", "cmd"),)
    )
    rules = askgate.StandingRules(None, present=False)
    monkeypatch.setattr(rules, "covers", lambda *a, **k: "rule-1")
    monkeypatch.setattr(askgate, "load_standing_rules", lambda *a, **k: rules)
    payload = {"tool_name": "mcp__x__exec", "tool_input": {"cmd": "gh pr merge 5 -R o/n"}}
    seen: dict = {}
    verdict = guard._judge(json.dumps(payload), {}, policy, seen)
    assert verdict.tier == "gated_action_uncovered"
    assert seen["ctx"]["gated_action"]["covered_by"] is None


@pytest.mark.parametrize(
    "command",
    [
        "/rulesets " + "curl " * 40_000,
        "merge; " + "pr " * 60_000,
        "pr merge" + " --admi" * 40_000,
        "merge " + "/pulls/a" * 30_000,
        "delete " + "-aX " * 40_000,
        "delete -X DELETE " + "repos/a/b/" * 20_000,
    ],
)
def test_finding_answers_quickly_on_long_input(command) -> None:
    """A hook that times out may let the call through."""
    start = time.perf_counter()
    _bash(command)
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize(
    ("command", "origin", "extra", "covered"),
    [
        ("gh pr merge 5", "stand-sure-org/phlegyas", "", True),
        ("gh pr merge 5 -R stand-sure-org/phlegyas", "o/n", "", True),
        ("gh pr merge 5", "o/n", "", False),  # no rule for that repository
        ("gh pr merge 5 -R o/n", "stand-sure-org/phlegyas", "", False),
        ("gh pr merge 5", "stand-sure-org/phlegyas", UPSTREAM, False),
        ("gh pr merge 5 --admin", "stand-sure-org/phlegyas", "", False),
        ("gh pr merge 5 && ls", "stand-sure-org/phlegyas", "", False),
    ],
)
def test_real_compiled_rules_cover_a_merge_by_its_target(
    tmp_path, monkeypatch, command, origin, extra, covered
) -> None:
    """With the real Wasm rules: a rule must see the target even if the command names none."""
    wasm = (Path(__file__).parent / "fixtures/askgate/rules.wasm").read_bytes()
    store = tmp_path / "trusted.json"
    section = {
        "version": 1,
        "wasm_sha256": "sha256:" + hashlib.sha256(wasm).hexdigest(),
        "wasm_b64": base64.b64encode(wasm).decode(),
        "entrypoints": sorted(askgate.ENTRYPOINTS),
        "approved_at": "2026-12-19T00:00:00Z",
    }
    store.write_text(json.dumps({askgate.SECTION_KEY: section}))
    rules = askgate.load_standing_rules(ScriptTrustStore(store))
    assert rules.valid
    monkeypatch.setattr(askgate, "load_standing_rules", lambda *a, **k: rules)
    cwd = Path(_guard_env_repo(tmp_path, monkeypatch, extra))
    config = cwd / ".git" / "config"
    config.write_text(config.read_text().replace("github.com/o/n", f"github.com/{origin}"))
    payload = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)}
    verdict, seen = _judge(payload, mode="enforce")
    logged = seen["ctx"]["gated_action"]
    assert logged["covered_by"] == ("merge-own-pr-phlegyas" if covered else None)
    assert (verdict.tier != "gated_action_uncovered") is covered
