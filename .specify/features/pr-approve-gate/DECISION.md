# Decision: a gated class for pull request approvals

**Version:** 1.0
**Date:** 2027-01-02
**Changes:** Owner answered Q1: dismissals count (D7).
**Status:** Approved by the owner, 2027-01-02.

## Problem

An agent usually runs `gh` with a person's login. If it approves a pull request, GitHub records
that person's approval, and a rule that asks for a human review is met with no human involved.

Two kinds of call do this:

- **GitHub's own approval:** `gh pr review --approve`, the reviews API, or an MCP tool.
- **A comment that a review product obeys.** Claude Approvals counts a comment holding only
  `@claude approve` and the commit as its author's approval. `@claude approvals resolve` closes
  review findings, which can turn a failed review into a pass.

The guard gates merges, deletes and ruleset writes, but not approvals. Today these calls are
neither denied by Tier 1 nor approved by Tier 2, so they are ordinary unclear calls: in advisory
mode they pass to Claude Code's own permissions, and the log doesn't mark them.

## Use case

Someone runs agents with their own GitHub login, in repositories where an approval means that a
person looked. They want to see whether agents ever approve, and then to be asked first.

## Decisions

| ID | Decision | Why |
|----|----------|-----|
| D1 | One new gated class, `pr_approve`, in the existing step. No new Tier 1 rule. | Approving is sometimes wanted, so it should ask, not always deny. The class gets modes, logging, the report and `draft` from what exists. |
| D2 | It covers GitHub approvals and the two comment commands that stand in for a person: `@claude approve` and `@claude approvals resolve`. | They have the same effect: a person's judgement is recorded. |
| D3 | No standing rule can cover it. | A rule that approves for a person defeats the approval. |
| D4 | It follows `gated_actions` like every class, so it starts on `log` unless that is set to `enforce`. | One way to set modes. Someone who enforces everything has asked for new classes too. |
| D5 | If the call may approve and the guard can't tell, it counts. An ordinary review or comment does not. | Over-matching only means asking, but asking about every comment would teach people to click yes. |
| D6 | The guard does not open files named by `--body-file` or `--input`. A review sent with `--input` counts, because it can approve. A comment from a file does not count, unless its text is in the same command. | The file can change after the check. Agents often comment from files, so counting them all would break D5. This leaves a gap, listed below. |
| D7 | Dismissing a review counts too. | Owner's answer to Q1. Like `@claude approvals resolve`, it clears an objection in the name of the person logged in. |

## Alternatives

- **Do nothing.** It may be rare, but one such approval is enough to make a required review
  meaningless, and `log` costs nothing.
- **Deny in Tier 1.** Rejected: Tier 1 can't be overridden, and it matches text inside commands, so
  documentation about these commands would be blocked too.
- **Give agents their own GitHub account.** Better where it is possible, because an approval by a
  bot isn't a person's. It is a setup choice the guard can't make. The docs should recommend it.

## Known gaps

- A comment command, or a GraphQL query, in a file whose text isn't in the command (D6).
- `gh` aliases, and scripts that call GitHub themselves, as for the other classes.
- An MCP tool that wraps other tools and takes the real tool's name as input. Merges have this
  gap today.

## Out of scope

- Editing `.claude/approvals.yml` or `.claude/classifiers/`. A change takes effect only after a
  merge, which is gated.
- Resolving review threads. It can unblock a merge, but agents do it as part of normal work. Look
  again once there is a log.
- Approving a deployment (`…/pending_deployments`). Also a person's approval, but for a release, not
  a pull request. It could be a class of its own.
- `@claude review` and `@claude approvals rerun`. They cost money but approve nothing.

## Answered question

| ID | Question | Answer |
|----|----------|--------|
| Q1 | Should dismissing someone's review be in this class? | Yes (2027-01-02). |
