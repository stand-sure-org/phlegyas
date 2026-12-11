---
name: phlegyas-triage
description: Explain why phlegyas blocked a tool call, or whether phlegyas is even the reason for a permission prompt or wait, then recommend exactly one fix. Finds the decision (guard stderr, hook audit, MCP audit.jsonl, pending queue), reproduces it safely from a payload file, names the tier and the rule, and recommends one of doing it differently, a narrow safe-patterns entry, a trust-store pin, or a bug report with a failing test. Use when someone asks "why was this blocked", "Blocked by phlegyas", "why am I being prompted", "phlegyas false positive" or "the guard is waiting for approval".
---

# Triage a phlegyas decision

## Ground rules

- **Human-only steps.** The agent prepares, explains and verifies. A human runs every `sudo` command and every deploy or install step (`scripts/release-runtime.sh`, `deploy/install-agy-hook.sh`, installing the policy, managed settings or trust store), plus merges and tag pushes. Give each one as a `! <command>` line for the human to type into the Claude Code prompt; if `sudo` cannot prompt for a password there, they run it in a terminal. Every step below marked `!` is done by a human. An agent should never run them.
- **Never work around a Tier 1 block**: no splitting strings, encoding, renaming, aliases, wrapper scripts or other indirection. Never edit hook settings, `policy.json` or the trust store to weaken the guard.
- **Never print secret values.** Audit entries and payloads may contain them; quote the shape, not the value.
- **Never recommend** turning the guard off, `fail_open`, `advisory` for headless agents, or broad regexes such as `.*` or `^git`.

Throughout, `R="/Library/Application Support/Phlegyas/runtime/current/bin"` (the root-owned runtime the guard runs).

## 1. Was it phlegyas?

| What the user saw | Source | Next |
|---|---|---|
| `Blocked by phlegyas: Blocked: ...` | guard, **Tier 1** | step 2 |
| `Blocked by phlegyas: approval denied or timed out` | guard, blocking mode, Tier 3 | `~/.claude/pending-approvals/` and `~/.claude/phlegyas-hook-audit.jsonl` |
| `guard launcher missing`, `guard runtime missing`, `guard runtime is not a release under`, `guard runtime is not root-owned or is writable by others`, `guard error`, `unexpected arguments` | deploy problem, failing closed | `phlegyas-upgrade` skill, "When every tool call is blocked". The message names the cause; the table under "Launcher contract" in `deploy/README.md` explains each one. Every tool call is blocked, so the human fixes it from a plain terminal, usually by re-running the root-owned copy of `deploy/install-runtime.sh` |
| A normal Claude Code "Do you want to proceed?" prompt | **Claude Code's own permissions**, not phlegyas | below |
| agy `deny` or a forced prompt | `phlegyas.agy_guard` (Tier 1 deny; credential names force a prompt) | step 2 |
| `-p` run with `--permission-prompt-tool` denied | MCP server; its `audit.jsonl` (`AUDIT_LOG_FILE`, relative to the server's working directory) has `tier` and `reason` | step 2 |

The guard exiting 0 (Tier 2, Tier 2.5, or advisory Tier 3) only lets the call through to Claude Code's normal permission rules. Phlegyas cannot remove an interactive prompt. If the prompt is Claude Code's, say so, and suggest that the human add a narrow `permissions.allow` rule; stop there.

In **advisory** mode (the interactive default) Tier 3 passes through, so Tier 2 and the trust store only change outcomes in **blocking** mode (headless agents by default) and in the MCP server.

## 2. Reproduce without running anything

Never put the blocked command on a Bash command line: Tier 1 blocks the triage itself, and rewording it to dodge the guard is exactly what is forbidden. Write the call with the **Write tool** to a payload file, such as `/tmp/phlegyas-payload.json`:

```json
{"tool_name": "Bash", "tool_input": {"command": "<the exact command>"}}
```

Then evaluate it in-process. This runs Tiers 1, 2 and 2.5 the way the guard does, and never runs Tier 3 or the command:

```sh
"$R/python" -I -c 'import json, sys
from phlegyas.tier1_dangerous import DangerousPatternDetector
from phlegyas.tier2_safe import SafeOperationDetector, SafePatternStore
from phlegyas.tier2_5_trust import load_trust_store
call = json.load(open(sys.argv[1]))
tool, args = call["tool_name"], call["tool_input"]
print("tier1  ", DangerousPatternDetector().is_dangerous(tool, args))
print("tier2  ", SafeOperationDetector(user_store=SafePatternStore()).is_safe(tool, args))
print("tier2.5", load_trust_store().is_trusted(tool, args))' /tmp/phlegyas-payload.json
```

## 3. Name the rule

- **Tier 1**: the reason ends with the regex that matched. Search for a distinctive fragment of it in `phlegyas/tier1_dangerous.py` (with the Grep tool) to find the list: `DESTRUCTIVE_PATTERNS`, `OBFUSCATION_PATTERNS`, `DANGEROUS_GIT_PATTERNS`, `DANGEROUS_INFRA_PATTERNS`, `PRODUCTION_PATTERNS`, `NETWORK_PATTERNS`, or `RM_REASON` for a recursive forced `rm`. Write and Edit are blocked only for credentials written into sensitive files.
- **Tier 2 said no**: either nothing matched, or the call names a credential location or secret variable (`input_names_secret` in `phlegyas/tier2_safe.py`). That check runs before every allow rule, user patterns included.
- **Tier 3**: `CONFIDENCE_CAPS` in `phlegyas/tier3_ai.py` force some calls (for example anything naming `.github/workflows/`) to a human.

Tell the user: the tier, the rule (list name and pattern), and what in their call matched it.

## 4. Recommend exactly one

**A. The decision is correct; do it differently.** This is the default for Tier 1. Offer a safer equivalent (narrower path, dry run, non-production target), or have the human run it themselves with a `!` line, knowing what it does.

**B. A narrow `safe-patterns.json` entry** (`/Library/Application Support/Phlegyas/safe-patterns.json`). Only for a Tier 3 case in blocking mode or the MCP server, for a command that is read-only or contained. It cannot help with Tier 1 (which runs first), with credential-naming calls, or with Claude Code prompts. User `safe_bash` regexes are searched against the **whole** command string, and compound commands are not split. So anchor both ends and allow no shell metacharacters:

```json
{"regex": "^make (test|lint)$", "category": "build command", "description": "make test and lint only"}
```

`^make\s+` would also approve `make x; <anything>`. Check the regex against the payload and against a compound variant before handing it over. The file loosens the guard, so it only counts when root-owned: the agent drafts the entry, and the human installs the file with `sudo install -o root -g wheel -m 644 <draft> "/Library/Application Support/Phlegyas/safe-patterns.json"`. The old `~/.claude/safe-patterns.json` only tightens now (its `sensitive_files`); a `safe_patterns_legacy` note in `guard.jsonl` means it still has loosening keys that no longer apply. Format: `safe-patterns.example.json`.

**C. Pin the script in the trust store.** When the call is a plain invocation of a reviewed script. Use the `phlegyas-trust` skill.

**D. A phlegyas bug.** A Tier 1 false positive (for example, text that is only mentioned, not run) or a miss. Write a failing test that shows it, in `tests/test_tier1_dangerous.py` or `tests/test_tier2_safe.py`, and open an issue or a PR at stand-sure-org/phlegyas. Until a fixed release is deployed the call stays blocked, so the user still needs another way to do the task in the meantime. Never a local edit to the deployed runtime.

Give the reason for the choice in one or two sentences. If none fits, say so and leave the block in place.
