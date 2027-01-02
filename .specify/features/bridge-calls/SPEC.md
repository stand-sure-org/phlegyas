# SPEC: gated actions behind an MCP bridge

**Version:** 1.0
**Date:** 2027-01-02
**Changes:** First version, from DECISION 1.0. FR-012 follows the recommendation for Q1, which is open.

## Finding the inner call

| ID | Requirement | Source |
|----|-------------|--------|
| FR-001 | In the input of an `mcp__…` tool, an object is an inner call if it has a tool's name and its arguments. The name is a string under `toolName`, `tool_name` or `tool`; the arguments are under `arguments`, `args`, `params` or `parameters`. Case, `_` and `-` in the keys don't matter. | D2 |
| FR-002 | `name` counts as the tool's name only next to `arguments`, the shape of MCP's own `tools/call`. Creating something *named* `delete_repository` is not a call. | D2 |
| FR-003 | A name without arguments is not a call: looking up the schema of `merge_pull_request`, or searching for it. | D2 |
| FR-004 | Arguments given as a JSON string are read as JSON. | D5 |
| FR-005 | If the arguments can't be read (not an object, not valid JSON, or a string over 256 KiB), the name decides. Merges, repository deletes and ruleset writes count. A tool with `review` in its name counts as `pr_approve` unless the name says it only reads (FR-011). | D5 |
| FR-006 | An inner call can hold another one. The finder follows up to five levels and doesn't look further. | D3 |
| FR-007 | The outer call is judged as well, and the classes are combined, so the tightest mode applies. | D5 |
| FR-008 | `mcp__phlegyas__validate_operation` and `mcp__phlegyas__permissions__approve` are never looked into. | D7 |

## Judging it

| ID | Requirement | Source |
|----|-------------|--------|
| FR-010 | The inner call goes through the same MCP rules as a direct one, for merges, repository deletes, approvals and ruleset writes. In all of them, case doesn't matter and `-` is read as `_`, for direct calls too. An inner tool named `Bash` is not treated as Claude Code's `Bash`. | D3 |
| FR-011 | An MCP tool counts as `ruleset_write` if its own name (the part after the last `__`) holds `ruleset`, unless one of its words is `read`, `get`, `list` or `search`. `create_repository_ruleset` counts; `repository_ruleset_read` doesn't. The kind is `mcp_ruleset`. | D6 |
| FR-012 | An MCP merge has the class `merge`, not `merge_admin`. | Q1 |
| FR-013 | The action is never plain, so no standing rule covers it. Kinds stay the same as for direct calls. | D3 |

## What happens

| ID | Requirement | Source |
|----|-------------|--------|
| FR-020 | `off`, `log` and `enforce` work as for a direct call. There is no new policy key. | D1 |
| FR-021 | If finding fails while a class is on `enforce`, an MCP call is asked about (denied when unattended) if its name or the text of its input names a merge, repository delete, ruleset or review tool. Today that check reads only shell commands, so an MCP call would pass. | D5 |
| FR-022 | `phlegyas-tune report` counts bridged calls, also in lines logged before this change, and calls them `direct_call`. | D1 |

## Safety

| ID | Requirement | Source |
|----|-------------|--------|
| NFR-001 | No call gets easier to approve. For a set of bridged calls, Tier 1, Tier 2, the trust store, `clean` and `judged_as` give the same result before and after, also when `safe_tools` names the bridge's tool. The gated-actions step still runs before Tier 2. | D4 |
| NFR-002 | Large or deeply nested input is answered quickly and never raises. Tested as in `test_tier1_bounded.py`. | FR-006 |
| NFR-003 | The release notes say that classes already on `enforce` also stop bridged calls and MCP ruleset writes from the upgrade on. | D1, D6 |

## Done when

1. Each row has a passing test, with at least one case that must not match for FR-001 to FR-003, FR-005, FR-008 and FR-011. Tests only judge sample calls; none is ever run.
2. The full suite passes, and logged calls that are not MCP calls give the same counts as before.
3. `deploy/README.md` no longer lists the bridge as a gap for the shapes above, and names the gaps that remain. The changelog covers NFR-003.

Cleanups in the same PR: one shared pattern for "could not check this call" in `guard.py` and
`agy_guard.py`, and the loose bullet in the `phlegyas-tune` skill.

Size: 5 points, one PR. It is released together with `pr_approve`.
