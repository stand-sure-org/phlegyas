# SPEC: the `pr_approve` gated class

**Version:** 1.1
**Date:** 2027-01-02
**Changes:** As built: `--input` with the JSON in plain sight and another event doesn't count (FR-002); closing or reopening with a comment does (FR-004).

## What counts

| ID | Requirement | Source |
|----|-------------|--------|
| FR-001 | `gh pr review` with `--approve` or `-a`, also grouped with other short flags, or with any value except an explicit false (`--approve=1` counts, `--approve=false` doesn't). `--comment` and `--request-changes` alone don't count. | D2 |
| FR-002 | `gh api` writes to `…/pulls/<n>/reviews` or `…/reviews/<id>/events` with the event `APPROVE` in any case, with `--input` (unless the JSON itself is in the command and gives only other events; fields go to the URL then), or with an event the guard can't read (a variable, `@file`). Reading reviews, and writing one whose fields show another event or none, don't count. | D5, D6 |
| FR-003 | `gh api graphql` with the mutation `addPullRequestReview` or `submitPullRequestReview`, unless the call visibly gives only other events. The exact name is needed: `addPullRequestReviewThread`, `…ThreadReply` and `…Comment` are ordinary replies and don't count. | D5 |
| FR-004 | `gh pr comment`, `gh issue comment`, `gh pr review`, `close` and `reopen` with a comment, `gh api` comment or review writes, and the GraphQL mutation `addComment`, when the text holds `@claude approve` or `@claude approvals resolve`. Case and extra spaces don't matter. | D2 |
| FR-005 | An MCP tool whose name holds `review` and whose `event` is `APPROVE` in any case (GitHub's server: `pull_request_review_write`, and the older `create_and_submit_pull_request_review` and `submit_pending_pull_request_review`). Also one whose name holds `comment` or `review` and whose `body` holds a command from FR-004 (`add_issue_comment`). Another event, or none, doesn't count. | D2 |
| FR-006 | Dismissing a review: `gh api` writes to `…/reviews/<id>/dismissals`, the GraphQL mutation `dismissPullRequestReview`, and an MCP tool whose name holds `dismiss` and `review`. Reading a review doesn't count. | D7 |
| FR-007 | The same calls inside a longer command (`cd … &&`, pipes, `bash -c`, `curl` to the same endpoints) are found from the text, as for the other classes. A command chained to a merge or delete gets every class. | D5 |
| FR-008 | If the words of FR-004 and a call that posts a comment or review are anywhere in the same Bash call, it counts: text piped to `--body-file -`, a heredoc, or a file written and then posted. | D5 |
| FR-009 | The words without such a call don't count: writing them to a file, searching for them, or a commit message that quotes them. | D5 |
| FR-010 | A comment or `gh pr review --comment` from a file whose text isn't in the command doesn't count, and the guard doesn't open the file. | D6 |

## What happens

| ID | Requirement | Source |
|----|-------------|--------|
| FR-020 | `off`, `log` and `enforce` work as for the other classes, from `gated_actions_by_class` or else `gated_actions`. The agy adapter does the same. | D1, D4 |
| FR-021 | The action is never plain, so no standing rule covers it. | D3 |
| FR-022 | If finding fails while the class is on `enforce`, a command that looks like an approval is asked about in an interactive session and denied in an unattended one, as for merges. | FR-020 |
| FR-023 | `phlegyas-tune report` counts the class. A line whose `classes` were recorded by a runtime without this class is checked again, so an approval chained to a merge isn't missed. It never guesses "only in quoted text" for a comment command, whose words are always in quotes. | D1 |
| FR-024 | `phlegyas-tune draft policy --enforce pr_approve` works. | D1 |

## Safety

| ID | Requirement | Source |
|----|-------------|--------|
| NFR-001 | Long input stays fast: no new pattern takes quadratic time, tested as in `test_tier1_bounded.py`. | FR-007 |
| NFR-002 | The docs and release notes say that a runtime without this class ignores the **whole** policy if it names `pr_approve`, and uses the built-in defaults: every enforced class, tool alias and timeout in it is lost. So upgrade first, then name the class; take the name out before a rollback. The guard already records this as `policy_unprotected` in `notes`. | source: `policy.parse_policy` |
| NFR-003 | The release notes say that `"gated_actions": "enforce"` also enforces this class from the upgrade on. | D4 |

## Done when

1. Each row above has a passing test, with at least one case that must not match for FR-001 to FR-006.
2. The full suite passes, and a log from before this change gives the same counts for the five older classes.
3. `deploy/README.md`, the `phlegyas-tune` skill and the changelog name the class and its gaps, and recommend a separate GitHub account for agents.

Size: 5 points, one PR. It ships on `log`. Enforcing it is a separate choice, after at least a week of log.
