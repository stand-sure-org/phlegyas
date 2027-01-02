# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**phlegyas** is an MCP server that provides AI-powered permission approval for Claude Code using a three-tier intelligent evaluation system. It enables autonomous multi-agent workflows by automatically approving safe operations while blocking dangerous ones.

**Core Architecture:** Three-tier evaluation pipeline
- **Tier 1 (Dangerous):** Instant denial using regex pattern matching for destructive operations
- **Tier 2 (Safe):** Instant approval for known-safe operations (read-only tools, tests, builds)
- **Tier 3 (AI):** Claude AI evaluation for ambiguous cases with confidence thresholds

## Task Agent Permission Validation

**For Task agents running autonomous workflows**, use the `validate_operation` tool before risky operations:

### When to Validate

Validate before executing:
- **Bash commands** that aren't obviously safe (anything beyond ls, git status, etc.)
- **Edit/Write operations** to files outside your working scope
- **Any operation** you're uncertain about

### How to Use

```python
# Before executing a potentially risky operation
validation = await mcp__phlegyas__validate_operation(
    tool_name="Bash",
    input={"command": "npm install new-package", "description": "Install dependency"}
)

# Handle the response
if validation["status"] == "approved":
    # Proceed with operation
    result = bash("npm install new-package")
elif validation["status"] == "denied":
    # Skip operation and report in final output
    report(f"❌ SKIPPED: {validation['reason']}")
elif validation["status"] == "pending":
    # Poll for resolution or skip and report
    request_id = validation["request_id"]
    # Option A: Continue other work, poll later
    poll = await mcp__phlegyas__poll_approval(request_id=request_id)
    if poll["status"] == "approved":
        result = bash("npm install new-package")  # Resume
    # Option B: Skip and report for parent session
    report(f"🔐 NEEDS_APPROVAL [request_id: {request_id}]")
    report(f"   Operation: {tool_name} {input}")
    report(f"   Reason: {validation['reason']}")
    report(f"   Confidence: {validation['confidence']}")
```

### Response Format

```json
{
  "status": "approved" | "denied" | "pending",
  "tier": "tier1_dangerous | tier2_safe | tier2_5_trusted_script | tier3_ai_approve | tier3_ai_deny | tier3_needs_human",
  "reason": "Explanation of decision",
  "confidence": 0.85,  // Only for tier3
  "request_id": "uuid",  // Only for pending
  "expires_at": "ISO8601",  // Only for pending
  "ttl_seconds": 1800  // Only for pending
}
```

### Graceful Handling

**Best practice:** Skip operations that need human approval and report them in your final output:

```
Task completed with 2 operations requiring approval:

🔐 NEEDS_APPROVAL [request_id: abc-123]
   Operation: Bash command "curl -X POST https://api.prod.com/deploy"
   Reason: Production API modification requires human approval
   Confidence: 0.65

🔐 NEEDS_APPROVAL [request_id: def-456]
   Operation: Edit file ".env.production"
   Reason: Production configuration change
   Confidence: 0.72
```

The parent session or supervisor agent can:
1. Call `submit_approval(request_id, "approve")` (human) or `supervisor_approve(request_id, "approve", ...)` (supervisor)
2. Add operations to allow list and re-run
3. Execute operations manually
4. Decide the operations aren't needed

### Supervisor Agent Delegation

A Cygnus supervisor can approve pending requests from its workers using `supervisor_approve`:

```python
result = await mcp__phlegyas__supervisor_approve(
    request_id="abc-123",
    decision="approve",  # or "deny" or "escalate_to_human"
    supervisor_id="cygnus-supervisor-001",
    workflow_id="workflow-uuid",
    reasoning="Operation aligns with task objectives"
)
```

**Policy constraints (enforced server-side):**
- `workflow_id` must match the pending request's workflow_id
- Cannot override Tier 1 dangerous decisions
- Cannot approve when confidence < 0.3
- Cannot approve own requests (recursion guard)

### File Queue (Non-Slack Notification)

When `validate_operation` creates a pending approval, a JSON file is written to `~/.claude/pending-approvals/<request_id>.json`. This enables:
- External tools (Pharos, scripts) to watch the directory
- Human-readable: `ls ~/.claude/pending-approvals/` shows what's waiting
- Cross-session visibility without Slack
- macOS system notification fires automatically on darwin

## Development Commands

### Environment Setup
```bash
# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
aut
# Install in editable mode
pip install -e .

# Install with dev dependencies (includes pytest)
pip install -e ".[dev]"

# Install with Slack integration
pip install -e ".[slack]"
```

### Testing
```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run specific test file
pytest tests/test_tier1_dangerous.py -v

# Run specific test by name
pytest tests/test_tier2_safe.py::test_safe_git_commands -v

# Run with coverage
pytest --cov=phlegyas --cov-report=html

# Run only unit tests (skip integration)
pytest -m unit

# Run only integration tests
pytest -m integration
```

### Running the MCP Server

```bash
# The PreToolUse guard runs from a pinned runtime, never from this checkout.
# See deploy/README.md (scripts/release-runtime.sh, managed settings).

# Run directly with Python (official MCP SDK)
python phlegyas/approver_mcp.py
```

### Code Quality
```bash
# Format code with Black
black phlegyas/ tests/

# Lint with Ruff
ruff check phlegyas/ tests/

# Auto-fix issues
ruff check --fix phlegyas/ tests/
```

## Architecture Details

### Three-Tier Evaluation Pipeline

**Flow:** `permissions__approve()` → Tier 1 → Tier 2 → Tier 2.5 → Tier 3 → Decision

1. **Tier 1: DangerousPatternDetector** (phlegyas/tier1_dangerous.py:12)
   - Regex-based pattern matching for immediate denial
   - Checks: destructive ops, production patterns, credentials, dangerous git, network ops
   - Returns: `(is_dangerous: bool, reason: str | None)`

2. **Tier 2: SafeOperationDetector** (phlegyas/tier2_safe.py:12)
   - Regex-based pattern matching for immediate approval
   - Checks: read-only tools, safe bash commands (git/test/lint/build/info), Edit/Write inside the project (the enclosing git repository) or `/tmp/` (resolved; no dot-directories or launchd folders)
   - Never approves a call that names a credential location (`~/.ssh`, `~/.aws`, `.env`, token/auth/secret files, keys); those fall through to Tier 3
   - Returns: `(is_safe: bool, category: str | None)`

3. **Tier 2.5: ScriptTrustStore** (phlegyas/tier2_5_trust.py)
   - Scripts pinned by SHA-256 (plus pinned dependencies) in a root-owned store
   - Only a single plain invocation matches; hash mismatch or missing file → Tier 3
   - Store at `/Library/Application Support/Phlegyas/trusted-scripts.json` (see below)
   - Returns: `(is_trusted: bool, category: str | None)`

4. **Tier 3: AIEvaluator** (phlegyas/tier3_ai.py:26)
   - Claude AI evaluation for ambiguous cases
   - Uses Haiku 4.5 (default) or Sonnet models
   - Returns: `(decision: str, evaluation: EvaluationResult)` where decision is "allow", "deny", or "ask_user"
   - Applies confidence thresholds to final decision

### Main Entry Point

**phlegyas/approver_mcp.py** - Official MCP SDK server with seven tools:
- `permissions__approve` - Main permission gate (`allow`/`deny` for `--permission-prompt-tool`)
- `validate_operation` - Pre-flight check for Task agents (`approved`/`denied`/`pending`); writes to file queue + macOS notification on pending
- `poll_approval` - Agent-oriented polling: check resolution status of a specific `request_id`
- `submit_approval` - Human decision submission for pending approvals
- `supervisor_approve` - Supervisor agent delegation: approve/deny/escalate within workflow policy constraints
- `get_pending_approvals` - List pending approvals (filterable by workflow/agent ID)
- `get_approval_stats` - Audit log statistics

### Audit Logging

**Format:** JSONL (one JSON object per line) in `audit.jsonl`
- Fields: timestamp, tool_name, input, decision, tier, reason, confidence
- Read via: `get_approval_stats` MCP tool or `cat audit.jsonl | jq '.'`

## Configuration

### Environment Variables

Set these in the MCP server's environment. From a `.env` file, only `ANTHROPIC_API_KEY` is read (since 0.13); other names in it are ignored with a warning. A project's `.env` can still supply the key itself, unless the environment already has one.

**Required:**
- `ANTHROPIC_API_KEY` - Your Anthropic API key

**Optional (with defaults):**
- `CLAUDE_MODEL` (default: `claude-haiku-4-5-20251001`) - Model for AI evaluation
- `APPROVAL_CONFIDENCE_THRESHOLD` (default: `0.8`) - Min confidence for auto-approval
- `DENIAL_CONFIDENCE_THRESHOLD` (default: `0.2`) - Max confidence for auto-denial
- `LOG_LEVEL` (default: `INFO`) - Python logging level
- `ENABLE_AUDIT_LOG` (default: `true`) - Enable audit logging
- `AUDIT_LOG_FILE` (default: `audit.jsonl`) - Audit log file path
- `CACHE_TTL_SECONDS` (default: `3600`) - TTL for Tier 3 decision cache
- `ENABLE_APPROVAL_CACHE` (default: `true`) - Enable caching of Tier 3 decisions
- `PENDING_TTL_SECONDS` (default: `1800`) - TTL for pending human approvals
- `PHLEGYAS_QUEUE_ENABLED` (default: `true`) - Enable file-based pending approval queue
- `PHLEGYAS_QUEUE_DIR` (default: `~/.claude/pending-approvals`) - File queue directory
- `PHLEGYAS_NOTIFY_MACOS` (default: `true` on darwin) - Enable macOS system notifications
- `PHLEGYAS_NUDGEHOUND_DIR` (default: unset) - NudgeHound drop folder; when set, pending approvals and judge outages also send a dog, recalled by request id once the approval is answered. From the guard, only NudgeHound's default drop folder is used (see deploy/README.md)

**Project Context (improves AI decisions):**
- `PROJECT_NAME` (default: `Unknown`) - Your project name
- `PROJECT_TYPE` (default: `Software project`) - Project type
- `CURRENT_TASK` (default: `Development work`) - Current task description

### Permission Configuration

**The MCP permission approver works ONLY in print mode (`-p` flag).** For interactive sessions and Task agents, use static allow/deny rules.

#### Option 1: Static Allow/Deny Rules (Recommended for Interactive Sessions)

Create `.claude/settings.local.json` in your project:

```json
{
  "permissions": {
    "allow": [
      "Read",
      "Glob",
      "Grep",
      "WebFetch",
      "WebSearch",
      "Edit",
      "Write",
      "Bash(git *)",
      "Bash(ls *)",
      "Bash(npm test*)",
      "Bash(pytest*)",
      "Bash(dotnet test*)"
    ],
    "deny": [
      "Bash(rm -rf*)",
      "Bash(git push --force*)",
      "Bash(DROP TABLE*)"
    ]
  }
}
```

See `.claude/settings.local.json` in this project for a complete Tier 2 allow list.

#### Option 2: CLI Flag for Print Mode (Non-Interactive)

The MCP permission approver works in print mode with explicit flag:

```bash
claude -p "Your task here" \
  --permission-prompt-tool mcp__phlegyas__permissions__approve
```

**Note:** Task agents and interactive sessions do NOT use this flag.

## Script Trust Store (Tier 2.5)

A human pins a script (and any files it sources or runs) by SHA-256. Afterwards a
**single plain invocation** of it skips Tier 3, in both the guard and the MCP server,
including in blocking mode.

### Rules
- Store: `/Library/Application Support/Phlegyas/trusted-scripts.json`, root-owned, file 0644,
  directory 0755, not a symlink. Anything else is treated as an empty store, so agents can't
  trust their own scripts.
- Match: an absolute or unquoted `~/` path, optionally after `/bin/bash` or `/bin/sh`, then
  arguments. Any `;`, `&&`, `||`, `|`, `&`, redirect, subshell, `$(…)`, `${…}`, `$[…]`, `$'…'`,
  backtick or newline means no match (conservatively, even inside quotes). Relative paths, symlinked paths and
  `..` never match (a symlinked trusted script would load the link's neighbours).
- Every call re-hashes the script and its pinned dependencies. Non-regular files and files over
  1 MiB never match. Tier 1 still runs first.

### Pinned binaries (hash AND subcommand)
A `binaries` section pins a program by SHA-256 for a list of subcommands only; each may refuse
flags (`pr watch --on-merge` runs an executable). A call matches only when it runs the pinned
file by its full path (absolute or `~/`; a bare name is resolved by the agent's shell, so its hash
proves nothing), the words right after it are a listed subcommand (no flags before it), no
refused flag is given (nor, if any is listed, an argument with `*?[]{}$`), and the hash matches. Binaries may be up to 64 MiB. An entry must list at
least one subcommand; there is no "all subcommands". Runtimes before 0.10 skip the section, so a
rollback approves nothing.

```json
{"binaries": {"/Users/me/.local/bin/mytool": {
  "content_hash": "sha256:…",
  "subcommands": [{"words": ["audit"]}, {"words": ["pr", "watch"], "deny_flags": ["--on-merge"]}]
}}}
```

### CLI: `phlegyas-trust` (prints; you install with sudo)
```bash
phlegyas-trust /path/to/script.sh --with /path/to/sourced.sh --note "why" > /tmp/trusted.json
# then the sudo steps it prints: copy to the root-owned incoming/, read that copy, install that copy

phlegyas-trust ~/.local/bin/mytool --subcommand audit --subcommand "pr watch" \
  --deny-flag "pr watch:--on-merge" --note "v0.1.0" > /tmp/trusted.json   # then install

phlegyas-trust --list
phlegyas-trust --verify
phlegyas-trust --revoke /path/to/script.sh > /tmp/trusted.json   # then install as above
```

## User-Configurable Safe Patterns (H2)

`SafePatternStore` (`phlegyas/tier2_safe.py`) loads project- or user-specific safe patterns from `/Library/Application Support/Phlegyas/safe-patterns.json` and merges them into Tier 2's built-in defaults. User patterns augment — they never replace — the built-in pattern sets.

**Root-owned to loosen.** `safe_bash`, `safe_tools` and `safe_write_dirs` apply only when the file is a regular file (not a symlink or hard link) owned by root and not writable by group or others, in a directory with the same ownership and mode. Otherwise only `sensitive_files`, which can only tighten, is used. The agent drafts the file; the human copies it where no agent can change it, reads that copy and installs it:

```bash
sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas" "/Library/Application Support/Phlegyas/incoming"
sudo install -o root -g wheel -m 644 /tmp/safe-patterns.json "/Library/Application Support/Phlegyas/incoming/safe-patterns.json"
cat -v "/Library/Application Support/Phlegyas/incoming/safe-patterns.json"
sudo install -o root -g wheel -m 644 "/Library/Application Support/Phlegyas/incoming/safe-patterns.json" "/Library/Application Support/Phlegyas/safe-patterns.json"
```

**Legacy `~/.claude/safe-patterns.json`** (before 0.7) is still read, but only for `sensitive_files`, even when root-owned: an agent can write `~/.claude`. If it still has loosening keys, `SafePatternStore.notes` holds a `safe_patterns_legacy` note, and the guard writes it to the `notes` field of each `guard.jsonl` line.

### Schema (version 1)

```json
{
  "version": 1,
  "patterns": {
    "safe_bash": [
      {
        "regex": "^make\\s+",
        "category": "build command",
        "description": "GNU make targets",
        "flags": ["IGNORECASE"]
      }
    ],
    "safe_tools": ["mcp__custom__read_data"],
    "safe_write_dirs": ["/opt/outputs/", "reports/"],
    "sensitive_files": ["config/prod.yaml", "terraform.tfstate"]
  }
}
```

**Pattern types:**
- `safe_bash` — Extra bash command patterns to auto-approve; each entry needs `regex`, optional `category`, `description`, and `flags` (valid values: `IGNORECASE`, `MULTILINE`, `DOTALL`, `VERBOSE`, `ASCII`, `UNICODE`)
- `safe_tools` — Additional MCP tool names to treat as read-only (always approved)
- `safe_write_dirs` — Extra directories (absolute, or relative to the project) where Edit and Write are safe. Tier 2 already approves Edit/Write inside the project and `/tmp/`, after resolving symlinks and `..`, and never below a dot-directory or a LaunchAgents/LaunchDaemons folder. The project is the git repository enclosing the guard's working directory (which follows the agent's `cd`): a `.git` directory with a valid `HEAD`, or a worktree's `.git` file. An empty `.git` doesn't count. There is no project outside a repository, or when that repository is home, in a dot-directory at any depth (except `<repo>/.claude/worktrees/<name>`), in `~/Library`, `~/Applications`, `~/bin` or a launchd folder, or in, below or above a system location (`/opt/homebrew`, `/usr`, `/Library`; `/opt`, `/private`, `/var`). On macOS these comparisons ignore case.
- `sensitive_files` — Filename substrings that block auto-approval for Write/Edit operations, and for reads, searches and shell commands that name them

**Note:** Invalid regex patterns are skipped with a warning; unrecognised flag names are also skipped. A missing or malformed file is silently ignored (falls through to Tier 3).

See `safe-patterns.example.json` in the repo root for a complete example with Terraform, kubectl, and custom MCP tool patterns.

## Sessions That Skip Approvals

Policy `skipped_approvals` (`off`, `log` by default, `enforce`): in advisory mode, an unclear call from a Claude Code session in `bypassPermissions` or `plan` mode (plan mode may skip approvals without saying so) is asked about (interactive) or denied (unattended), tier `approvals_skipped`. See deploy/README.md. agy is not covered.

## Ask-Gate Standing Rules (groundwork)

Rules for the ask-gate (`.specify/features/ask-gate/DESIGN.md` sections 4 to 6) are written in Rego, compiled to Wasm and pinned by SHA-256 in the trust store's `standing_rules` section. The guard's gated-actions step (policy `gated_actions`, default `log`, plus `gated_actions_by_class` for a mode per class: `merge`, `merge_admin`, `repo_delete`, `api_delete`, `ruleset_write`, `pr_approve`; see deploy/README.md) consults them for plain merges; the other classes are never covered. The SessionStart hook comes next.

```bash
opa build -t wasm -e phlegyas/askgate/covers -e phlegyas/askgate/rules_for_role \
    examples/askgate-rules.rego -o /tmp/askgate.tar.gz
phlegyas-rules check --wasm /tmp/askgate.tar.gz --cwd . --class merge_own_pr_green
phlegyas-rules build /tmp/askgate.tar.gz --note "v1" > /tmp/trusted.json   # then sudo install, as for phlegyas-trust
phlegyas-rules show
```

- Only `policy.wasm` is pinned, never the bundle (it carries the Rego source). This adds friction, not secrecy: rules hold no secrets.
- Strict load: an unknown key, a wrong `version`, a hash mismatch, wrong entry points or a module needing host built-ins (`builtins` export not empty) means no rules, with a `standing_rules_invalid` note. No rules never covers anything.
- `covers` returns the set of rule ids that apply; the smallest id wins. The classes in `askgate.NEVER_PROMOTED` are never covered.
- `resolve_role(payload, env)`: kind (`interactive`/`unattended`), the repository enclosing `cwd` (Tier 2's resolver) and its github.com `origin` as lowercase `owner/name`. Env claims (`CYGNUS_*`, `PHLEGYAS_NONINTERACTIVE`, SDK entrypoints) only narrow to `unattended`.
- `wasmtime` is imported lazily. Each evaluation gets a fuel budget, and memory is capped at 16 MiB.

## Private Tier 1 Deny Rules

`phlegyas/tier1_deny.py` loads deny rules from `/Library/Application Support/Phlegyas/deny-patterns.json`, so rules for private tools never ship in the public code. A deny list only tightens, so it applies whoever owns the file. Install it root-owned anyway (as below), or an agent could delete a rule; an unprotected file logs a `deny_patterns_unprotected` warning.

```json
{
  "version": 1,
  "deny": [
    {"command": ["mytool", "hooks", "install-global"],
     "unless_flags": ["--print-commands", "--dry-run"],
     "reason": "installing global git hooks needs a human"}
  ]
}
```

A rule matches a command whose head (basename) is `command[0]` and whose non-option words contain the rest of `command` as a contiguous run, unless an argument is one of `unless_flags` (or `flag=value`). Commands are found through `sudo`/`env`/`cd … &&` prefixes, pipes, `bash -c`, `eval`, `$(...)`, heredoc-fed shells and variables. See `deny-patterns.example.json`.

The file is parsed strictly, so a typo can't silently drop a rule: unknown keys, a wrong `version` or a bad entry make the whole file invalid. Keys starting with `_` are comments. A missing file means no private rules. A file that is present but broken (or unreadable, say installed `-m 600`) falls back to `deny-patterns.prev.json` if that is root-owned and valid, with a `deny_patterns_fallback` note in `guard.jsonl`. With no good previous file, the guard asks on every call (after the Tier 1 deny) and the agy adapter returns `force_ask`, until it is fixed; in `-p` runs and unattended agents that ask is a deny. The guard self-test reports a broken file but still passes, so a fixed runtime can always be installed.

Install with the root-owned script, which validates the file with the installed runtime and keeps the current one as `deny-patterns.prev.json` (only if it is valid). An invalid file is refused and nothing changes:

```bash
python -m phlegyas.tier1_deny --check /tmp/deny-patterns.json   # optional dry run
sudo "/Library/Application Support/Phlegyas/libexec/install-deny-patterns.sh" /tmp/deny-patterns.json
```

Install the script itself once, next to `install-runtime.sh`: `sudo install -o root -g wheel -m 755 deploy/install-deny-patterns.sh "/Library/Application Support/Phlegyas/libexec/"`. A file installed by hand has no `.prev.json` until the first install through the script.

## Slack Escalation

When Tier 3 returns `ask_user` and Slack is configured, phlegyas escalates the decision to a human via an interactive Slack message with Approve/Deny buttons instead of falling back to an automatic deny.

### Required Environment Variables

- `SLACK_BOT_TOKEN` — Bot OAuth token (`xoxb-...`)
- `SLACK_APP_TOKEN` — App-level token for Socket Mode (`xapp-...`)
- `SLACK_APPROVAL_CHANNEL` — Channel name (without `#`) to post approval requests

### Installation

```bash
pip install phlegyas[slack]
# or in editable mode
pip install -e ".[slack]"
```

### Behavior by Tool

| Tool | Slack behavior |
|------|---------------|
| `permissions__approve` | Blocks the permission prompt, waiting for a button click before returning `allow`/`deny` |
| `validate_operation` | Fire-and-forget notification; returns `pending` immediately with a `request_id` for later retrieval |

### Long calls

A message shows up to 2,900 characters of the call, command or file path first, as plain text. A longer call is posted without buttons and `permissions__approve` denies it at once: nobody can approve what they can't read. Secrets phlegyas recognises are shown as `***REDACTED***`. If a hidden part could contain a command (`TOKEN=$(…)`), the call can't be approved in Slack either. A new channel should use `sanitize.mask_for_approval` too. Tier 3 likewise never approves input over 4,000 characters, because the model sees only part of it; it can only deny it or ask.

### Timeout

If no human clicks Approve or Deny within the timeout window (default: 300 seconds), the request is **auto-denied**. Override with the `SLACK_APPROVAL_TIMEOUT_SECONDS` env var or the `timeout_seconds` parameter on `request_approval()`.

### Audit Log Tier Labels

Approval decisions appear in `audit.jsonl` with these tier values:

- `tier3_slack_approved` — Human clicked Approve in Slack
- `tier3_slack_denied` — Human clicked Deny in Slack (or request timed out)
- `tier3_unsigned_approved` — Approved via `submit_approval` or `supervisor_approve`. The caller only says who it is, so the name is in `claimed_by`, unproven (before 0.13: `tier3_needs_human_human_approved` and `tier3_supervisor_approved`)
- `tier3_supervisor_denied` — Denied via `supervisor_approve` (name in `claimed_by`)
- `tier3_supervisor_escalated` — Supervisor escalated to human
- `tier3_needs_human_human_denied` — Denied via `submit_approval` (name in `claimed_by`)

The guard's own log (`~/Library/Logs/phlegyas/guard.jsonl`) names who approved a blocking-mode call only when the approval was signed: `tier3_human_approved` (and `tier3_supervisor_approved`, once supervisors can sign). Any other approval is `tier3_unsigned_approved`, with the unproven name in `claimed_by`. Denials are `tier3_human_denied` (timeouts too), `tier3_supervisor_denied` or `tier3_responder_denied`.

### Setup Guide

See `examples/SLACK_SETUP.md` for full Slack App creation, scopes, Socket Mode configuration, and workspace installation steps.

## Testing Strategy

**5296 tests passing** (plus one opt-in runtime build test: `PHLEGYAS_RELEASE_TEST=1`).

**Test Files:**
- `tests/test_tier1_dangerous.py` - Dangerous pattern detection (107 tests)
- `tests/test_tier1_env_names.py` - Environment names: local copies, "repro" wording, harmless redirects (112 tests)
- `tests/test_tier1_bounded.py` - Tier 1 answers quickly whatever a command expands to; so does masking (19 tests)
- `tests/test_tier1_agent_settings.py` - Agent settings files: denied writes, allowed reads and drafts (358 tests)
- `tests/test_sanitize.py` - Credential masking (28 tests)
- `tests/test_tier2_safe.py` - Safe operation detection (126 tests)
- `tests/test_tier2_safe_custom.py` - User-configurable safe patterns (23 tests)
- `tests/test_tier2_5_trust.py` - Script trust store (97 tests)
- `tests/test_tier2_5_integration.py` - Tier 2.5 pipeline integration (7 tests)
- `tests/test_tier3_ai.py` - AI evaluation logic (34 tests)
- `tests/test_c3_prompt_injection.py` - Prompt injection hardening (56 tests)
- `tests/test_validate_operation.py` - Task agent validation workflow (24 tests)
- `tests/test_approver.py` - Integration tests + enhanced audit logging (37 tests)
- `tests/test_poll_approval.py` - Agent polling for approval resolution (22 tests)
- `tests/test_file_queue.py` - File queue writer + macOS notifier (42 tests)
- `tests/test_supervisor_approve.py` - Supervisor delegation MCP tool (30 tests)
- `tests/test_supervisor_approve_file_fallback.py` - File queue fallback for supervisor approve (10 tests)
- `tests/test_supervisor_policy.py` - Supervisor delegation policy (17 tests)
- `tests/test_slack.py` - Slack escalation service (35 tests)
- `tests/test_blocking_hook.py` - Blocking hook unit tests (25 tests)
- `tests/test_blocking_hook_integration.py` - Blocking hook integration tests (5 tests)
- `tests/test_responder_phase.py` - Responder window in the blocking hook (37 tests)
- `tests/test_responder.py` - Queue responder (35 tests)
- `tests/test_trust_cli.py` - Trust CLI tests (24 tests)
- `tests/test_askgate.py` - Ask-gate role and standing rules (53 tests)
- `tests/test_askgate_publish.py` - Ask-gate capture: the Stop hook that writes question events (41 tests)
- `tests/test_opa_wasm.py` - OPA Wasm evaluator (16 tests)
- `tests/test_rules_cli.py` - Rules CLI (13 tests)
- `tests/test_tune.py` - `phlegyas-tune report`: reading the log, counting, guesses, rule checks, no log text by default (217 tests)
- `tests/test_tune_draft.py` - `phlegyas-tune draft`: tighten only, keeps the rest, refuses untrusted files, never reads the log (36 tests)
- `tests/test_gated_actions.py` - Gated actions: finding merges, the guard step (63 tests)
- `tests/test_gated_actions_classes.py` - Per-class modes, admin merges, deletes, ruleset writes (51 tests)
- `tests/test_gated_actions_approve.py` - Approving a pull request or dismissing a review as a person (130 tests)
- `tests/test_skipped_approvals.py` - Unclear calls in sessions that skip approvals (38 tests)
- `tests/test_readme_hook.py` - The hook documented in the README really blocks (11 tests)
- `tests/test_setup_cli.py` - `phlegyas-setup`: inspection, order of steps, refusals (81 tests)
- `tests/test_handback_gate.py` - Hand-back gate: modes, masking, storage, failing open (88 tests)
- `tests/test_start_mcp_server.py` - `start-mcp-server.sh`: the caller's folder, fnox config, audit log, environment allow-list (22 tests)
- `tests/test_launchd_examples.py` - Example launchd jobs ask fnox for one secret; the weekly review only reports, and the Pyxis copy matches it (4 tests)
- `tests/test_main.py` - Module entry point smoke tests (3 tests)
- `tests/conftest.py` - Shared fixtures and test data

**Key Fixtures (conftest.py):**
- `mock_env_vars` - Sets up test environment variables
- `dangerous_bash_commands` - Collection of commands that should be denied
- `safe_*_commands` - Collections of safe commands (git, test, lint, build, info, install)
- `mock_anthropic_response` - Factory for mocking AI text responses (legacy)
- `mock_anthropic_tool_use_response` - Factory for mocking AI tool_use responses (current)

**Markers:**
- `@pytest.mark.unit` - Unit tests for individual components
- `@pytest.mark.integration` - Integration tests for multi-tier flow
- `@pytest.mark.asyncio` - Tests using async/await

## Adding New Patterns

### Adding Dangerous Patterns
Edit `phlegyas/tier1_dangerous.py`:
1. Add regex pattern to appropriate constant (e.g., `DESTRUCTIVE_PATTERNS`)
2. Add test case to `tests/test_tier1_dangerous.py`

### Adding Safe Patterns
Tier 2 Bash is allow-only (`.specify/features/tier2-allowlist/DESIGN.md`):
1. Add or extend a `Spec` in `phlegyas/tier2_bash.py` (`HEADS` or `EXACT`). List exact flags; never add a negative lookahead or deny-list.
2. Add red and green cases to `tests/test_tier2_allowlist.py`

### Modifying AI Evaluation
Edit `phlegyas/tier3_ai.py`:
1. Update `_build_evaluation_prompt()` for prompt changes (phlegyas/tier3_ai.py:103)
2. Update `_apply_thresholds()` for threshold logic changes (phlegyas/tier3_ai.py:199)

## Common Development Tasks

### Debugging Permission Decisions
```bash
# Enable debug logging
export LOG_LEVEL=DEBUG
python phlegyas/approver_mcp.py

# Review audit log
cat audit.jsonl | jq '.'

# Filter by tier
cat audit.jsonl | jq 'select(.tier == "tier3_ai_approve")'
```

> **Security note:** Debug logging (`LOG_LEVEL=DEBUG`) only logs input keys, never full input values. The audit log (`audit.jsonl`) applies credential masking via `_sanitize_value()`. Do not add `logger.debug` calls that dump raw `input_data` — this could expose credentials captured by process managers or log aggregation.

### Testing AI Evaluation Locally
```python
from phlegyas.tier3_ai import AIEvaluator

evaluator = AIEvaluator(
    model="claude-haiku-4-5-20251001",
    approval_threshold=0.8
)

decision, evaluation = await evaluator.evaluate(
    "Bash",
    {"command": "npm install lodash"}
)
print(f"Decision: {decision}")
print(f"Reasoning: {evaluation.reasoning}")
print(f"Confidence: {evaluation.confidence}")
```

### Running with Claude Code

**With Persistent Configuration (Recommended):**
```bash
# Just run normally - permission approver is auto-configured
claude -p "Your task here"
```

**With CLI Flag (Manual Override):**
```bash
# Use permission approver for all permission prompts
claude --permission-prompt-tool mcp__phlegyas__permissions__approve \
  -p "Your task here"
```

## Troubleshooting

### Still Seeing Permission Prompts in Interactive Sessions?

**Problem:** You're getting permission prompts for safe operations like Read, Glob, or git status.

**Solution:** The MCP permission approver only works in print mode (`-p`). For interactive sessions and Task agents, use static allow rules in `.claude/settings.local.json`:

```json
{
  "permissions": {
    "allow": [
      "Read",
      "Glob",
      "Grep",
      "WebFetch",
      "Edit",
      "Write",
      "Bash(git *)",
      "Bash(ls *)"
    ]
  }
}
```

**Verify static rules are working:**
- Operations in the allow list should not prompt
- Check `.claude/settings.local.json` exists in your project
- Restart Claude Code session to pick up changes

### MCP Permission Approver Not Working?

**Problem:** Using `--permission-prompt-tool` but not seeing audit log entries.

**Solution:** The flag only works in print mode:

```bash
# ✅ Works - print mode
claude -p "List files" --permission-prompt-tool mcp__phlegyas__permissions__approve

# ❌ Doesn't work - interactive mode (use static rules instead)
claude
```

**Verify it's working in print mode:**
```bash
# Check audit log after running a print mode command
tail /Volumes/Repos/phlegyas/audit.jsonl

# Should see entries like:
# {"decision": "allow", "tier": "tier2_safe", "tool_name": "Bash", ...}
```

## Project Dependencies

**Core:**
- `mcp` - Official MCP SDK (used by `approver_mcp.py`)
- `anthropic>=0.39.0` - Anthropic API client for AI evaluation
- `pydantic>=2.0.0` - Data validation and settings management
- `python-dotenv>=1.0.0` - Environment variable management

**Dev:**
- `pytest>=8.0.0` - Testing framework
- `pytest-asyncio>=0.23.0` - Async test support
- `pytest-mock>=3.14.0` - Mocking utilities

**Optional:**
- `slack-sdk>=3.31.0` - Slack integration for human escalation (not yet implemented)

## File Structure

```
phlegyas/
  __init__.py              # Package version (importlib.metadata + literal fallback)
  __main__.py              # python -m phlegyas entry point
  approver_mcp.py          # Main MCP server (official SDK) with seven MCP tools
  tier1_dangerous.py       # Tier 1: Dangerous pattern detection (regex-based)
  tier1_gitops.py          # Tier 1: force pushes and git clean by real argv; when an environment name is harmless
  tier1_selfmod.py         # Tier 1: agent self-modification (writes to skills/hooks, ~/.config/git/hooks and agent settings files; bypassed agent spawns)
  tier1_githooks.py        # Tier 1: git hook bypass (--no-verify, core.hooksPath, SKIP=/ALLOW_*=, hooks.* config)
  tier1_deny.py            # Tier 1: private deny rules from root-owned deny-patterns.json
  selfmod_code.py          # Interpreter code (Python via ast) that writes to skills, hooks or agent settings
  tier2_safe.py            # Tier 2: Safe operation detection (tools, paths, project scope)
  tier2_bash.py            # Tier 2 Bash allow-list: heads, subcommands, flags, positionals
  argv.py                  # Bash -> dequoted argv per pipeline stage; fails closed
  tier2_5_trust.py         # Tier 2.5: Script trust store (TOFU + content hashing)
  tier3_ai.py              # Tier 3: AI evaluation with Claude (Haiku/Sonnet)
  file_queue.py            # File-based pending approval queue (~/.claude/pending-approvals/)
  notifiers.py             # macOS system notifications via osascript
  sanitize.py              # Credential masking for audit logs
  audit_log.py             # Guard decision log (~/Library/Logs/phlegyas/guard.jsonl); never raises
  supervisor_policy.py     # Supervisor delegation policy enforcement
  trust_cli.py             # CLI for managing trusted scripts (phlegyas-trust)
  askgate.py               # Ask-gate: resolve_role (facts only; env narrows) + standing rules from the trust store
  askgate_publish.py       # Ask-gate Stop hook: writes a question event to ~/.claude/ask-gate; always exits 0
  handback_gate.py         # Experiment: PreToolUse hook on SubagentHandback; records a challenge (shadow), fails open
  opa_wasm.py              # Evaluates OPA policy.wasm in-process (wasmtime, ABI 1.2+ fast path); fails closed
  setup_cli.py             # phlegyas-setup: guided root-owned install; prints sudo commands, never runs them
  rules_cli.py             # CLI for pinning ask-gate standing rules (phlegyas-rules)
  tune.py                  # phlegyas-tune report: what enforcing would change, from guard.jsonl; read-only
  tune_draft.py            # phlegyas-tune draft: prints a tighter policy or safe-patterns file; never reads the log
  cli_output.py            # Shared by the CLIs: escaped text, sudo install steps
  self_test.py             # The guard self-test's sample calls
  tune_log.py              # Reads guard.jsonl for it; every field is untrusted
  gated_actions.py         # Finds merges, deletes, ruleset writes and PR approvals; guard checks merges vs standing rules
  hook_blocking.py         # Blocking hook mode: delegation chain, file polling, supervisor notification
  shadow_judge.py          # Follows guard.jsonl; records a judge's verdict on unattended passthroughs (judge.jsonl)
  responder.py             # Answers unattended queue requests in the policy's window (approves; records the judge)
  guard.py                 # PreToolUse hook entry point (python -I -m phlegyas.guard); exits only 0 or 2
  agy_guard.py             # agy (Antigravity CLI) PreToolUse adapter; deny / force_ask / ask, never allow
  agy_rules.py             # awk/sort invocations an agy allowlist would let through (denied by agy_guard)

tests/
  conftest.py                  # Shared fixtures and test data
  test_tier1_dangerous.py      # Tier 1 tests
  test_tier1_githooks.py       # Tier 1 git hook-bypass tests
  test_tier1_deny.py           # Tier 1 private deny rules (deny-patterns.json): strict parse, fallback
  test_install_deny_patterns.py # deploy/install-deny-patterns.sh: validate, keep previous, install
  test_tier2_safe.py           # Tier 2 tests
  test_tier2_allowlist.py      # Tier 2 Bash allow-only: red-team inputs, kept shapes, path facts
  test_tier2_safe_custom.py    # Custom safe patterns tests
  test_tier2_5_trust.py        # Tier 2.5 tests
  test_tier3_ai.py             # Tier 3 tests
  test_c3_prompt_injection.py  # Prompt injection hardening tests
  test_validate_operation.py   # Validate operation (Task agent) tests
  test_approver.py             # Integration tests
  test_poll_approval.py        # Agent polling tests
  test_file_queue.py           # File queue + macOS notifier tests
  test_supervisor_approve.py   # Supervisor delegation tool tests
  test_supervisor_policy.py    # Supervisor policy unit tests
  test_skills.py               # Agent Skills: frontmatter, referenced paths, ground rules

skills/                      # Agent Skills (SKILL.md each); the agent prepares, a human runs sudo/deploy steps
  phlegyas-setup/              # First install: runtime, policy, managed settings, trust store, agy hook
  phlegyas-upgrade/            # New release or rollback: CHANGELOG notes, rebuild runtime, self-tests
  phlegyas-trust/              # Pin, verify, re-pin and revoke Tier 2.5 trusted scripts
  phlegyas-triage/             # Why was this blocked / prompted: find the tier and rule, recommend one fix
  phlegyas-tune/               # Explain the guard's log; draft the tighter settings a human chose

audit.jsonl              # Audit log (JSONL format, gitignored)
.env                     # Environment variables (gitignored)
.env.example             # Example environment configuration
```
