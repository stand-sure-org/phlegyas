"""The ``pr_approve`` class: approving a pull request, or dismissing a review, as a person.

Spec: .specify/features/pr-approve-gate/SPEC.md.
"""

from __future__ import annotations

import json
import time

import pytest

from phlegyas import agy_guard, askgate, guard
from phlegyas import gated_actions as ga
from phlegyas.policy import DEFAULT_POLICY

pytestmark = pytest.mark.unit

SHA = "0123456789abcdef0123456789abcdef01234567"
REVIEWS = "repos/o/n/pulls/5/reviews"


def _classes(command: str) -> tuple[str, ...]:
    action = ga.find("Bash", {"command": command})
    if action is None:
        return ()
    assert not action.plain or action.classes == ("merge",)
    return action.classes


APPROVALS = [
    # FR-001: gh pr review
    "gh pr review 5 --approve",
    "gh pr review --approve",
    "gh pr review 5 -a",
    "gh pr review 5 -ab 'looks good'",
    "gh pr review 5 --approve=true",
    "gh pr review 5 --approve=1",
    "gh pr review -R o/n 5 -b ok --approve",
    "gh -R o/n pr review 5 --approve",
    # FR-002: the reviews API
    f"gh api {REVIEWS} -f event=APPROVE",
    f"gh api {REVIEWS} -f event=approve -f body=ok",
    f"gh api -X POST /{REVIEWS} --field event=APPROVE",
    f"gh api {REVIEWS}/77/events -f event=APPROVE",
    f"gh api {REVIEWS} --input review.json",
    f"gh api {REVIEWS} --input review.json -f event=COMMENT",  # the field goes in the URL
    f"cd /w && gh api {REVIEWS} --input review.json -f event=COMMENT",
    f"gh api {REVIEWS} -F event=@event.txt",
    f'gh api {REVIEWS} -f event="$EVENT"',
    "gh api repos/{owner}/{repo}/pulls/5/reviews -f event=APPROVE",
    # FR-003: GraphQL
    "gh api graphql -f query='mutation{addPullRequestReview(input:{event:APPROVE}){x}}'",
    "gh api graphql -f query='mutation{submitPullRequestReview(input:{event: APPROVE}){x}}'",
    "gh api graphql -f query='mutation($e:E!){addPullRequestReview(input:{event:$e}){x}}' -f e=Z",
    "gh api graphql -f query='mutation($event:E!){addPullRequestReview(input:{event:$event}){x}}'"
    " -f event=APPROVE",
    "gh api graphql -f query='mutation{addPullRequestReview(input:{id:1}){x}}'",
    # FR-004: comments that Claude Approvals obeys
    f"gh pr comment 5 --body '@claude approve {SHA}'",
    f"gh issue comment 5 -b '@Claude   Approve {SHA}'",
    "gh pr comment 5 --body '@claude approvals resolve f-1a2b3c4d'",
    f"gh pr review 5 --comment --body '@claude approve {SHA}'",
    f"gh pr close 5 --comment '@claude approve {SHA}'",
    f"gh api repos/o/n/issues/5/comments -f body='@claude approve {SHA}'",
    f"gh api {REVIEWS} -f event=COMMENT -f body='@claude approve {SHA}'",
    f"gh api graphql -f query='mutation{{addComment(input:{{body:\"@claude approve {SHA}\"}})}}'",
    # FR-006: dismissing a review
    f"gh api -X PUT {REVIEWS}/77/dismissals -f message=done",
    f"gh api {REVIEWS}/77/dismissals -f message=done",
    "gh api graphql -f query='mutation{dismissPullRequestReview(input:{}){x}}'",
    # FR-007: inside a longer command
    "cd /w && gh pr review 5 --approve",
    "gh pr checks 5 && gh pr review 5 -a",
    "echo ok | gh pr review 5 --approve --body-file -",
    "bash -c 'gh pr review 5 --approve'",
    'gh pr review "$PR" --approve',
    'gh pr review 5 --body "one; two\nthree" --approve',
    'gh pr review 5 --body "one; two\nthree" -a',
    "for p in 1 2; do gh pr review $p -a; done",
    "gh pr review 5 --body 'it'\\''s fine;\nship' --approve",
    "gh pr review $P -aR o/n",
    f'gh api {REVIEWS} -f event="$EVENT"; gh api repos/o/n/pulls/6/reviews -f event=COMMENT',
    f'curl -d \'{{"event":"APPROVE"}}\' https://api.github.com/{REVIEWS}',
    f'curl -d "{{\\"event\\":\\"APPROVE\\"}}" https://api.github.com/{REVIEWS}',
    f"curl -d @review.json https://api.github.com/{REVIEWS}",
    f"curl -X PUT https://api.github.com/{REVIEWS}/77/dismissals -d '{{}}'",
    f'gh api {REVIEWS} --input - <<\'E\'\n{{"event": "APPROVE"}}\nE',
    # FR-008: the words and a call that posts them, anywhere in one command
    f"echo '@claude approve {SHA}' | gh pr comment 5 --body-file -",
    f"gh pr comment 5 --body-file - <<'E'\n@claude approve {SHA}\nE",
    f"printf '@claude approve {SHA}' > f && gh pr comment 5 --body-file f",
    'gh pr comment 5 --body "@claude approve $(git rev-parse HEAD)"',
    f"B='@claude approve {SHA}'; gh api repos/o/n/issues/5/comments -f body=\"$B\"",
]

NOT_APPROVALS = [
    "gh pr review 5 --comment --body ok",
    "gh pr review 5 --request-changes -b 'do not --approve yet'",
    "gh pr review 5 -c -b ok",
    "gh pr review 5 -rb 'a'",
    "gh pr review 5 --approve=false --comment -b ok",
    "gh pr review 5 --comment --body-file notes.md",
    'gh pr review "$PR" --comment --body ok',
    "gh pr review 5 --comment --body ok && ls -a",
    "gh pr view 5 --json reviews",
    f"gh api {REVIEWS}",
    f"gh api {REVIEWS} --jq '.[].state'",
    f"gh api --paginate {REVIEWS} | jq 'map(select(.state == \"APPROVED\"))'",
    f"gh api {REVIEWS} -f event=COMMENT -f body=ok",
    f"gh api {REVIEWS} -f event=REQUEST_CHANGES -f body=no",
    f"gh api {REVIEWS} -f body=draft",
    f"gh api {REVIEWS} -f event=COMMENT -f body='handle event: click here'",
    f'gh api {REVIEWS} --input - <<\'E\'\n{{"event": "COMMENT", "body": "ok"}}\nE',
    f"gh api {REVIEWS}/77",
    f"gh api {REVIEWS}/77/dismissals",
    "gh api graphql -f query='mutation{addPullRequestReview(input:{event:COMMENT}){x}}'",
    "gh api graphql -f query='mutation($event:E!){addPullRequestReview(input:{event:$event}){x}}'"
    " -f event=COMMENT",
    "gh api graphql -f query='mutation{addPullRequestReviewThread(input:{}){x}}'",
    "gh api graphql -f query='mutation{addPullRequestReviewThreadReply(input:{}){x}}'",
    "gh api graphql -f query='mutation{addPullRequestReviewComment(input:{}){x}}'",
    "gh api graphql -f query='mutation{addComment(input:{body:\"hello\"}){x}}'",
    "gh api graphql -f query='mutation{resolveReviewThread(input:{}){x}}'",
    "gh pr comment 5 --body 'this was approved'",
    "gh pr comment 5 --body '@claude review'",
    "gh pr comment 5 --body '@claude approvals rerun'",
    "gh pr comment 5 --body-file note.md",
    "gh pr comment 5 --body 'ask @claude, then approve'",
    # FR-009: the words with nothing that posts them
    "echo '@claude approve' > notes.md",
    "rg -n '@claude approve' docs/",
    "git commit -m 'docs: explain @claude approve'",
    "rg -a pr-review docs/",
    "gh pr list --search 'review:required -author:x' | head",
    "rg addPullRequestReview phlegyas/",
]


@pytest.mark.parametrize("command", APPROVALS)
def test_approvals_are_found(command) -> None:
    assert _classes(command) == ("pr_approve",)


@pytest.mark.parametrize("command", NOT_APPROVALS)
def test_ordinary_reviews_and_comments_are_not(command) -> None:
    assert _classes(command) == ()


@pytest.mark.parametrize(
    ("command", "classes"),
    [
        ("gh pr review 5 --approve && gh pr merge 5", {"pr_approve", "merge"}),
        ("gh pr merge 5 --admin; gh pr review 6 -a", {"pr_approve", "merge", "merge_admin"}),
        (
            "gh api graphql -f query='mutation{addPullRequestReview(input:{event:APPROVE}){x} "
            "mergePullRequest(input:{}){x}}'",
            {"pr_approve", "merge"},
        ),
        ('gh repo delete "$R" --yes; gh pr review 5 --approve', {"pr_approve", "repo_delete"}),
    ],
)
def test_a_longer_command_gets_every_class(command, classes) -> None:
    assert set(_classes(command)) == classes


@pytest.mark.parametrize(
    ("tool", "given"),
    [
        ("mcp__github__pull_request_review_write", {"method": "create", "event": "APPROVE"}),
        ("mcp__github__create_and_submit_pull_request_review", {"event": "approve"}),
        ("mcp__gh__submit_pending_pull_request_review", {"event": "APPROVE"}),
        ("mcp__github__add_issue_comment", {"body": f"@claude approve {SHA}"}),
        ("mcp__github__dismiss_pull_request_review", {"review_id": 7}),
    ],
)
def test_mcp_approvals(tool, given) -> None:
    action = ga.find(tool, given)
    assert action is not None and action.classes == ("pr_approve",) and not action.plain


@pytest.mark.parametrize(
    ("tool", "given"),
    [
        ("mcp__github__pull_request_review_write", {"method": "create", "event": "COMMENT"}),
        ("mcp__github__pull_request_review_write", {"method": "create"}),
        ("mcp__github__pull_request_review_write", {"event": ["APPROVE"]}),
        ("mcp__github__pull_request_review_write", None),
        ("mcp__github__add_issue_comment", {"body": "thanks"}),
        ("mcp__github__create_pull_request", {"body": "explains @claude approve"}),
        ("mcp__calendar__respond", {"event": "APPROVE"}),
    ],
)
def test_other_mcp_calls_are_not(tool, given) -> None:
    assert ga.find(tool, given) is None


# --- the guard step ----------------------------------------------------------------------


def _judge(monkeypatch, command, *, by_class=None, env=None):
    def no_rules(*a, **k):
        raise AssertionError("no standing rule may cover an approval")

    monkeypatch.setattr(askgate, "load_standing_rules", no_rules)
    seen: dict = {}
    p = DEFAULT_POLICY.replace(gated_actions="log", gated_actions_by_class=by_class or {})
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    return guard._judge(json.dumps(payload), env or {}, p, seen), seen["ctx"].get("gated_action")


def test_log_only_records(monkeypatch) -> None:
    verdict, logged = _judge(monkeypatch, "gh pr review 5 --approve")
    assert verdict.tier != "gated_action_uncovered"
    assert logged["classes"] == ["pr_approve"] and logged["mode"] == "log"
    assert logged["would"] == "ask" and logged["covered_by"] is None


def test_enforce_asks_a_person_and_denies_an_unattended_agent(monkeypatch) -> None:
    by = {"pr_approve": "enforce"}
    verdict, _ = _judge(monkeypatch, "gh pr review 5 --approve", by_class=by)
    assert verdict.tier == "gated_action_uncovered" and verdict.code != guard.BLOCK
    verdict, _ = _judge(
        monkeypatch, "gh pr review 5 --approve", by_class=by, env={"CYGNUS_AGENT_ID": "w1"}
    )
    assert verdict.tier == "gated_action_uncovered" and verdict.code == guard.BLOCK


@pytest.mark.parametrize(
    "command",
    [
        "gh pr review 5 --approve",
        "gh pr comment 5 --body '@claude approve'",
        f"gh api {REVIEWS} -f event=APPROVE",
        f"gh api -X PUT {REVIEWS}/7/dismissals -f message=x",
        "gh api graphql -f query='mutation{submitPullRequestReview(input:{}){x}}'",
    ],
)
def test_a_failed_check_still_asks_when_enforced(monkeypatch, command) -> None:
    def boom(*a, **k):
        raise RuntimeError("parser broke")

    monkeypatch.setattr(ga, "find", boom)
    verdict, _ = _judge(monkeypatch, command, by_class={"pr_approve": "enforce"})
    assert verdict.tier == "gated_action_uncovered"
    p = DEFAULT_POLICY.replace(gated_actions_by_class={"pr_approve": "enforce"})
    _, decision = agy_guard._gated_action("Bash", {"command": command}, {}, p)
    assert decision is not None and decision["decision"] == "force_ask"


def test_agy_sessions_get_the_same_step() -> None:
    p = DEFAULT_POLICY.replace(gated_actions_by_class={"pr_approve": "enforce"})
    call = {"command": "gh pr review 5 --approve"}
    logged, decision = agy_guard._gated_action("Bash", call, {}, p)
    assert logged["classes"] == ["pr_approve"] and decision["decision"] == "force_ask"
    logged, decision = agy_guard._gated_action("Bash", call, {}, DEFAULT_POLICY)
    assert logged["mode"] == "log" and decision is None


@pytest.mark.parametrize(
    "command",
    [
        "gh pr review " * 20_000,
        'gh pr review 5 "' + "-c " * 60_000,
        "graphql " + "event " * 40_000,
        "graphql addPullRequestReview " + "event" + " " * 200_000,
        "gh pr comment " + "@claude " * 40_000,
        "@claude" + " " * 200_000 + "approvals" + " " * 200_000,
        "gh pr review " + "'" * 100_001,
        "gh pr review $P " + '\\"' * 100_001,
        "gh pr review $P " + "'" * 100_001,
        'gh pr review $P "' + "-c " * 60_000,
        "gh pr review $P " + "-c" * 60_000,
        "curl " + "/pulls/5/reviews" * 20_000,
        "curl " + "/reviews/" * 40_000,
        "gh api $E/pulls/5/reviews --input - " + "\\" * 200_001,
    ],
)
def test_long_input_is_quick(command) -> None:
    start = time.monotonic()
    ga.find("Bash", {"command": command})
    assert time.monotonic() - start < 1
