"""Gated actions beyond plain merges (rollout step 6), with a mode per action class.

Chris chose a mode per class (2026-12-25) so merges can go to ``enforce`` after their log
week while the new classes stay in ``log`` until theirs.
"""

from __future__ import annotations

import json

import pytest

from phlegyas import askgate, guard, policy
from phlegyas import gated_actions as ga
from phlegyas.policy import DEFAULT_POLICY, resolve_policy

pytestmark = pytest.mark.unit


def _bash(command: str) -> ga.GatedAction | None:
    return ga.find("Bash", {"command": command})


# --- finding -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "classes", "plain"),
    [
        ("gh pr merge 5 --admin", ("merge_admin", "merge"), False),
        ("gh pr merge --admin --squash 5", ("merge_admin", "merge"), False),
        ("gh pr checks 5 && gh pr merge 5 --admin", ("merge_admin", "merge"), False),
        ("gh repo delete stand-sure-org/x --yes", ("repo_delete",), False),
        ("gh repo delete", ("repo_delete",), False),
        ("gh api -X DELETE repos/o/n", ("repo_delete", "api_delete"), False),
        ("gh api --method=DELETE repos/o/n/", ("repo_delete", "api_delete"), False),
        ("gh api -X DELETE repos/o/n/git/refs/heads/x", ("api_delete",), False),
        ("gh api -XDELETE /repos/o/n/issues/comments/1", ("api_delete",), False),
        ("gh api repos/o/n/rulesets -f name=x", ("ruleset_write",), False),
        ("gh api -X PUT repos/o/n/rulesets/7 --input r.json", ("ruleset_write",), False),
        ("gh api -X DELETE orgs/o/rulesets/7", ("ruleset_write", "api_delete"), False),
        ("gh api --input r.json orgs/o/rulesets", ("ruleset_write",), False),
        ("echo x | gh api -X DELETE repos/o/n", ("repo_delete", "api_delete"), False),
        (
            "curl -X DELETE https://api.github.com/repos/o/n",
            ("repo_delete", "api_delete"),
            False,
        ),  # fmt: skip
        (
            "gh api graphql -f query='mutation{deleteRepositoryRuleset(input:{})}'",
            ("ruleset_write",),
            False,
        ),  # fmt: skip
    ],
)
def test_new_kinds_are_found(command, classes, plain) -> None:
    action = _bash(command)
    assert action is not None and action.classes == classes and action.plain is plain


@pytest.mark.parametrize(
    "command",
    [
        "gh api repos/o/n/rulesets",  # a read
        "gh api -X GET orgs/o/rulesets",
        "gh repo view o/n",
        "gh pr list --search admin",
        "git branch -D delete-me",
        "rg -n 'DELETE' phlegyas/",
        "gh api repos/o/n/pulls/5",
    ],
)
def test_reads_and_unrelated_words_are_not_gated(command) -> None:
    assert _bash(command) is None


def test_plain_merges_keep_their_class_and_kind() -> None:
    action = _bash("gh pr merge 5")
    assert action.classes == ("merge",) and action.kind == "gh_pr_merge" and action.plain


@pytest.mark.parametrize("tool", ["mcp__github__delete_repository", "mcp__gh__delete_repo"])
def test_mcp_repo_delete_tools_are_gated(tool) -> None:
    action = ga.find(tool, {})
    assert action is not None and action.classes == ("repo_delete",) and not action.plain


# --- policy ------------------------------------------------------------------------------


def test_by_class_validator_is_strict() -> None:
    ok = policy._VALIDATORS["gated_actions_by_class"]
    assert ok({"merge": "enforce", "repo_delete": "log"})
    assert not ok({"merges": "enforce"})  # a typo must not leave merges in log
    assert not ok({"merge": "on"})
    assert not ok(["merge"])


def _resolved(default="log", by_class=None, env=None):
    p = DEFAULT_POLICY.replace(gated_actions=default, gated_actions_by_class=by_class or {})
    return resolve_policy(p, env or {})


def test_mode_per_class_falls_back_to_the_default() -> None:
    r = _resolved("log", {"merge": "enforce"})
    assert policy.gated_mode(r, ("merge",)) == "enforce"
    assert policy.gated_mode(r, ("repo_delete",)) == "log"


def test_an_action_gets_its_tightest_class() -> None:
    r = _resolved("log", {"merge": "enforce", "merge_admin": "log"})
    assert policy.gated_mode(r, ("merge_admin", "merge")) == "enforce"  # --admin can't escape


def test_env_tightens_every_class() -> None:
    r = _resolved("log", {"merge": "off"}, env={"PHLEGYAS_GATED_ACTIONS": "enforce"})
    assert policy.gated_mode(r, ("merge",)) == "enforce"
    assert policy.gated_mode(r, ("api_delete",)) == "enforce"
    r = _resolved("enforce", {"merge": "enforce"}, env={"PHLEGYAS_GATED_ACTIONS": "off"})
    assert policy.gated_mode(r, ("merge",)) == "enforce"


# --- the guard step ----------------------------------------------------------------------


def _judge(command, *, default="log", by_class=None, env=None, covers="rule-1", monkeypatch):
    rules = askgate.StandingRules(None, present=False)
    calls = []
    monkeypatch.setattr(rules, "covers", lambda *a, **k: calls.append(a) or covers)
    monkeypatch.setattr(askgate, "load_standing_rules", lambda *a, **k: rules)
    seen: dict = {}
    p = DEFAULT_POLICY.replace(gated_actions=default, gated_actions_by_class=by_class or {})
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    verdict = guard._judge(json.dumps(payload), env or {}, p, seen)
    return verdict, seen.get("ctx", {}).get("gated_action"), calls


def test_merges_enforced_alone(monkeypatch) -> None:
    by = {"merge": "enforce"}
    v, g, _ = _judge("gh pr merge 5", by_class=by, covers=None, monkeypatch=monkeypatch)
    assert v.tier == "gated_action_uncovered" and g["mode"] == "enforce" and g["class"] == "merge"
    v, g, _ = _judge("gh repo delete o/n --yes", by_class=by, monkeypatch=monkeypatch)
    assert v.tier != "gated_action_uncovered" and g["mode"] == "log"
    assert g["class"] == "repo_delete" and g["would"] == "ask"


def test_every_class_is_logged(monkeypatch) -> None:
    """``class`` is only the first, so a delete chained to a merge looked like a merge."""
    chained = "gh pr merge 5 && gh repo delete o/n --yes"
    _, g, _ = _judge(chained, monkeypatch=monkeypatch)
    assert g["class"] == "merge" and g["classes"] == ["merge", "repo_delete"]
    _, g, _ = _judge("gh pr merge 5", monkeypatch=monkeypatch)
    assert g["classes"] == ["merge"]


def test_admin_merge_is_never_covered(monkeypatch) -> None:
    v, g, calls = _judge("gh pr merge 5 --admin", default="enforce", monkeypatch=monkeypatch)
    assert v.tier == "gated_action_uncovered" and g["covered_by"] is None and calls == []


def test_admin_merge_follows_merge_enforce(monkeypatch) -> None:
    by = {"merge": "enforce", "merge_admin": "log"}
    v, g, _ = _judge("gh pr merge 5 --admin", by_class=by, monkeypatch=monkeypatch)
    assert v.tier == "gated_action_uncovered" and g["class"] == "merge_admin"


@pytest.mark.parametrize(
    "command",
    ["gh repo delete o/n --yes", "gh api -X DELETE repos/o/n/git/refs/heads/x",
     "gh api repos/o/n/rulesets -f name=x"],
)  # fmt: skip
def test_new_classes_never_consult_rules(monkeypatch, command) -> None:
    v, g, calls = _judge(command, default="enforce", monkeypatch=monkeypatch)
    assert calls == [] and g["covered_by"] is None and v.tier == "gated_action_uncovered"


def test_unattended_new_class_is_denied_when_enforced(monkeypatch) -> None:
    v, g, _ = _judge(
        "gh repo delete o/n --yes",
        by_class={"repo_delete": "enforce"},
        env={"CYGNUS_AGENT_ID": "w1"},
        monkeypatch=monkeypatch,
    )
    assert v.code == guard.BLOCK and g["would"] == "deny"


def test_all_off_skips_the_step(monkeypatch) -> None:
    _, g, _ = _judge("gh repo delete o/n", default="off", monkeypatch=monkeypatch)
    assert g is None


def test_one_class_on_still_runs_the_step(monkeypatch) -> None:
    _, g, _ = _judge(
        "gh repo delete o/n", default="off", by_class={"repo_delete": "log"},
        monkeypatch=monkeypatch,
    )  # fmt: skip
    assert g["mode"] == "log"


def test_find_failure_uses_the_tightest_mode(monkeypatch) -> None:
    def boom(*a, **k):
        raise RuntimeError("parser broke")

    monkeypatch.setattr(ga, "find", boom)
    v, _, _ = _judge(
        "gh repo delete o/n --yes", by_class={"repo_delete": "enforce"}, monkeypatch=monkeypatch
    )
    assert v.tier == "gated_action_uncovered"


# --- review of #90: no escape through compounds or another host ---------------------------


@pytest.mark.parametrize(
    ("command", "must_include"),
    [
        ("gh pr merge 5 && gh repo delete o/n --yes", {"merge", "repo_delete"}),
        ("gh pr merge 5; gh api -X DELETE repos/o/n", {"merge", "repo_delete", "api_delete"}),
        ("gh pr merge 5; gh pr merge 6 --admin", {"merge", "merge_admin"}),
        ("curl -X PUT https://x/repos/o/n/pulls/5/merge; gh api repos/o/n/rulesets -f a=b",
         {"merge", "ruleset_write"}),
    ],
)  # fmt: skip
def test_compound_commands_collect_every_class(command, must_include) -> None:
    action = _bash(command)
    assert must_include <= set(action.classes) and not action.plain


def test_compound_delete_cannot_hide_behind_a_merge(monkeypatch) -> None:
    v, g, _ = _judge(
        "gh pr merge 5 && gh repo delete o/n --yes",
        by_class={"merge": "log", "repo_delete": "enforce"},
        monkeypatch=monkeypatch,
    )
    assert v.tier == "gated_action_uncovered" and g["mode"] == "enforce"


@pytest.mark.parametrize(
    ("command", "cls"),
    [
        ("gh api --hostname ghe.example.com -X DELETE repos/o/n", "repo_delete"),
        ("gh api --hostname=ghe.example.com repos/o/n/rulesets -f a=b", "ruleset_write"),
        ("gh repo delete o/n --yes --hostname ghe.example.com", "repo_delete"),
    ],
)
def test_other_host_calls_are_gated(command, cls) -> None:
    action = _bash(command)
    assert action is not None and cls in action.classes and not action.plain


@pytest.mark.parametrize(
    ("command", "cls"),
    [
        ("gh api -X DELETE repos/:owner/:repo", "repo_delete"),
        ("gh api -X DELETE repos/{owner}/{repo}", "repo_delete"),
        ("gh api -iX DELETE repos/o/n/git/refs/heads/x", "api_delete"),
        ("gh api -X GET -X DELETE repos/o/n", "repo_delete"),
        ("gh api -X DELETE 'repos/o/n?x=1'", "repo_delete"),
        ("gh api -X DELETE 'repos/o/n?x=/pulls/5/merge'", "repo_delete"),
        ("gh api -X \\\n DELETE repos/o/n", "repo_delete"),
        ("gh api repos/o/n/rulesets -fname=x", "ruleset_write"),
        ("gh api repos/:owner/:repo/rulesets -iFname=x", "ruleset_write"),
        ("echo x | gh api repos/o/n/rulesets -fname=x", "ruleset_write"),
        ("curl -sX DELETE https://api.github.com/repos/o/n", "repo_delete"),
        ("curl --request PUT https://api.github.com/repos/o/n/rulesets/7", "ruleset_write"),
        ("curl https://api.github.com/repos/o/n/rulesets -d @r.json", "ruleset_write"),
        ("curl --json @r.json https://api.github.com/repos/o/n/rulesets", "ruleset_write"),
    ],
)
def test_common_spellings_of_writes_are_found(command, cls) -> None:
    action = _bash(command)
    assert action is not None and cls in action.classes and not action.plain


@pytest.mark.parametrize(
    "command",
    [
        "curl -fsSL https://api.github.com/repos/o/n/rulesets",
        "gh api -i repos/:owner/:repo/rulesets",
        "gh api -X DELETE -X GET repos/o/n/rulesets",
        "gh api repos/o/n/rulesets \\\n --jq '.[].name'",
    ],
)
def test_common_spellings_of_reads_are_not_gated(command) -> None:
    assert _bash(command) is None
