# Decision: Tier 2 Bash becomes allow-only

**Date:** 2026-12-10
**Status:** approved by the maintainer, 2026-12-10
**Disclosure:** this folder lands in the same PR as the fix. Until it merges,
the literal red-team inputs stay outside the repository.

## Problem

Tier 2 approves a Bash command when a regex matches its head, and then removes
risky variants with negative lookaheads and deny-lists. For example,
`^git\s+log(?!.*--output\b)` and `^mkdir\s+(?!.*\.git)`. Three red-team rounds
against 0.6.x each found new approvals that write arbitrary files or leak
secrets:

- **Quoting splits a word the lookahead looks for.** `--""output=`,
  `.g''it`, `\.git`.
- **Writer forms nobody listed.** `sort -o FILE`, `sort --compress-program=`,
  `uniq IN OUT`.
- **Environment dumps.** `jq -n env`, `export --`.

A deny-list has to name every bad spelling. An allow-list only has to name the
good ones.

## Why it matters

- **A Tier 2 "yes" is final.** It skips every judge.
- **Everything else already has a judge.**
  - In advisory mode (live), a call that Tier 2 doesn't approve goes to Claude
    Code's own permission check.
  - In blocking or headless mode it goes to phlegyas Tier 3.
- **So a false negative is cheap and a false positive is a bypass.**
  - A false negative costs one judge call.
  - A false positive lets the call through unchecked.
- **Measured split.** In the last ~2,300 guard decisions, 44.5% were
  `tier2_safe` and 44.5% `advisory_passthrough`.

## Decision

1. **Tier 2 Bash approves only parsed, allow-listed shapes.**
   - The command is split into words, with quoting removed, before any rule
     runs.
   - Each allowed head lists its subcommands, flags and positional arguments.
   - Anything not listed goes to the next layer: an unknown flag, an extra
     positional, unquoted expansion or glob characters, or any operator other
     than a pipe.
   - No negative lookaheads remain.
2. **Everything else goes to a model judge.**
   - Interactive sessions: Claude Code's permission check.
   - Headless sessions: phlegyas Tier 3.
   - Upgrading Tier 3's Bash judging (a stronger model, plus deterministic
     facts) is a **separate, later** change. It is not part of 0.6.3.
3. **A local model may pre-filter, but never makes the final approval.**

## Scope of 0.6.3

| Item | Covered by the allow-list? |
|------|----------------------------|
| Bash write gadgets: sort/uniq writers, `--output` spellings, git exec options | yes |
| `mkdir`/`touch` `.git` quoting and brace expansion | yes |
| Environment dumps: `jq env`, `export --`, `export -p` | yes |
| Reads through symlinks or a secret cwd in Bash | yes (path facts, see DESIGN) |
| Read/Grep/Glob with relative paths in a secret cwd, list-valued `paths`, Glob `pattern`, agy's shared helper | **no: separate fix, same release** |
| Nested `.claude/worktrees` walk | **no: separate fix, same release** |
| Tier 3 Bash judge upgrade | no: later |

## Alternatives considered

- **Keep patching the deny-lists.** Rejected. Three rounds show that each patch
  invites the next spelling.
- **Drop Tier 2 Bash entirely and judge everything.** Rejected for now. About
  half of all calls would go to a judge, which is slow and costly, while a few
  heads (grep, head, sed -n, cat, tail, git read commands) cover most traffic
  and are easy to describe exactly.
- **Have a local model approve.** Rejected as the final approver. It is weaker
  than the frontier judge already in the path.
