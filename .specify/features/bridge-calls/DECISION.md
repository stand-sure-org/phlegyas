# Decision: gated actions behind an MCP bridge

**Version:** 1.1
**Date:** 2027-01-02
**Changes:** Owner answered Q1: an MCP merge is a `merge` (D8).
**Status:** Approved by the owner, 2027-01-02.

## Problem

Some MCP servers are bridges: one tool runs any tool of the servers behind it, and takes the real
tool's name as input.

```json
{"tool_name": "mcp__bridge__execute_tool",
 "tool_input": {"serverName": "github", "toolName": "merge_pull_request", "arguments": {"pull_number": 5}}}
```

The gated-actions step looks at the outer name only, here `execute_tool`. So a merge, a repository
delete or an approval that it finds when GitHub's MCP server is called directly goes unseen through
a bridge. Nothing is logged, and nothing is asked when the class is on `enforce`.

There is a second hole next to it. GitHub's server has `create_repository_ruleset`, and no MCP tool
counts as `ruleset_write` today, with or without a bridge.

## Use case

Someone enforces `repo_delete` and believes that an agent can't delete a repository without being
asked. That should hold whichever way the agent reaches GitHub's tools.

## Decisions

| ID | Decision | Why |
|----|----------|-----|
| D1 | The finder (`gated_actions.find`) looks inside every MCP call for another tool call. Bridges are not named in the policy. | It works for everyone from the upgrade on. A list of bridges would protect only those who know to write one. With no new policy key, a rollback can't make a policy invalid. |
| D2 | An inner call is recognised by its shape: a tool's name together with its arguments. A name alone is not a call. | Bridges also have tools that describe or search for a tool, and those name it too. Asking about a schema lookup would teach people to click yes. |
| D3 | The inner call is judged as if it had been made directly, by the same rules. The name of the server behind the bridge is ignored. | One set of rules. Server names are whatever the user typed in a config file. |
| D4 | Only the gated-actions step sees the inner call. Tier 1, Tier 2, the trust store, `tool_aliases` and the log's `judged_as` work as before. | A bridged call must never become easier to approve. An alias would do that: what it maps to can be approved by Tier 2. |
| D5 | If the inner call may be gated and the guard can't tell, it counts. | The same rule as for the other calls: over-matching only means asking. |
| D6 | An MCP tool that writes rulesets counts as `ruleset_write`, direct or bridged. | Without this, looking inside the bridge would still find no ruleset write. |
| D7 | phlegyas's own tools that ask about a call (`validate_operation`, `permissions__approve`) are not calls. | They are how an agent checks first. Stopping them would punish the right behaviour. |
| D8 | An MCP merge counts as `merge`, not `merge_admin`. | Owner's answer to Q1. |

## Alternatives

- **Name the bridges in the policy.** Exact, and it would handle unusual shapes. Rejected for now
  (D1). It can be added later for a bridge whose shape the finder doesn't know.
- **Extend `tool_aliases`.** Rejected (D4). An alias exists so that the other tiers can judge, and
  approve, a call.
- **Gate every bridged call.** Rejected: most are harmless, and the prompts would be noise.
- **Tell people to deny the GitHub server in the bridge.** Good advice where it fits, and the docs
  should give it, but it isn't a check.

## Known gaps

- **Tier 1 doesn't see inside MCP calls.** An MCP shell or file tool gets Tier 1 only through
  `tool_aliases`, and a bridged one can't be aliased. This is true of direct MCP tools as well, so it
  needs its own decision.
- A bridge with another shape: a list of calls, arguments next to the name instead of in their own
  object, or other key names than those in the spec.
- A bridge tool that takes the request in plain words, or runs code that calls tools.
- MCP tools whose names don't show what they do.
- agy: its hook is only run for shell and file tools, so no MCP call reaches the guard there.
- The guard can't see whether a merge needs an admin's rights (Q1).

## Out of scope

- Standing rules for MCP merges. No MCP call can be covered by one, as today.
- Other GitHub writes through MCP, such as deleting a file or a branch. `api_delete` is about
  `gh api` and `curl`.

## Answered question

| ID | Question | Answer |
|----|----------|--------|
| Q1 | Should a merge through MCP count as `merge_admin` too? GitHub's tool has no admin option, so the call never shows it. But if the login may bypass the branch's rules, GitHub can accept the merge although a required check or review is missing. | No (2027-01-02). A `gh api` merge has the same uncertainty and is a `merge` today. Someone who wants to be asked can enforce `merge`. |
