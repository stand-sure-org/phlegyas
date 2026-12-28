---
name: phlegyas-setup
description: First-time install of the phlegyas permission guard on macOS. Covers choosing PyPI or a git checkout, building the pinned runtime and installing it root-owned, the root-owned policy.json, managed settings for Claude Code, the optional script trust store and agy hook, and checking that a known-dangerous call is blocked. Use when someone says "install phlegyas", "set up the guard", "add phlegyas to Claude Code" or "protect agy with phlegyas".
---

# Set up phlegyas

## Ground rules

- **Human-only steps.** The agent prepares, explains and verifies. A human runs every `sudo` command and every deploy or install step (`scripts/release-runtime.sh`, the root-owned copy of `deploy/install-runtime.sh`, `deploy/install-agy-hook.sh`, installing the policy, managed settings or trust store), plus merges and tag pushes. Give each one as a `! <command>` line for the human to type into the Claude Code prompt; if `sudo` cannot prompt for a password there, they run it in a terminal. Every step below marked `!` is done by a human. An agent should never run them.
- **Never work around a Tier 1 block**: no splitting strings, encoding, renaming, aliases, wrapper scripts or other indirection. Never edit hook settings, `policy.json` or the trust store to weaken the guard.
- **Never print secret values** (`ANTHROPIC_API_KEY`, Slack tokens). Refer to them by name only.

**Shortcut (0.12.0 or later).** `phlegyas-setup` does steps 1, 2 and 4. The human runs it and the `sudo` commands it prints, then runs it again until it says the guard is on: `! uvx --from phlegyas phlegyas-setup`. The agent explains each command first, goes through the hooks it says will stop working (step 4), and may run `uvx --from phlegyas phlegyas-setup --check`, which only reads. Use the steps below for older releases, or when the human wants to do it by hand.

Source of truth: `deploy/README.md`. If this skill and that file disagree, follow `deploy/README.md` and say so.

## 0. Decide what to install

| Piece | Needs | Gives |
|---|---|---|
| PreToolUse guard (recommended) | a **git checkout** (the runtime is built with `git archive`) | Tier 1, 2, 2.5 and, in blocking mode, signed approvals on every tool call |
| MCP server, optional | `pip install phlegyas` or `uv tool install phlegyas`, or the checkout | `--permission-prompt-tool`, `validate_operation`, Tier 3 AI, Slack |
| `phlegyas-trust` | comes with either; the runtime has one at `$R/phlegyas-trust` | manages the Tier 2.5 trust store |

Requirements: macOS, git, `uv`, `jq` (agy only), and a human with `sudo`.

Throughout, `R="/Library/Application Support/Phlegyas/runtime/current/bin"` (the root-owned runtime the guard runs). The build lands first in `S="$HOME/Library/Application Support/phlegyas/runtime"`, a staging area the guard never runs from.

## 1. Get the source and build the pinned runtime

The agent may clone and fetch tags (tags are bare versions, such as `0.5.0`):

```sh
git clone https://github.com/stand-sure-org/phlegyas.git && cd phlegyas && git fetch --tags origin
git tag --list | sort -V | tail -3
```

The human builds the runtime from a tag, never from the working tree:

```
! scripts/release-runtime.sh 0.5.0
```

It builds into `$S/releases/<version>-<sha>/`, smoke-tests it (self-tests, a dangerous sample exits 2, a safe sample exits 0), writes its manifest, then switches `$S/current`. Each release carries its own pinned CPython, fetched with `uv`. The script only builds commits that are on upstream `main`.

Then the human installs the root-owned helpers once (the installer, the manifest script and the launcher), and the release. The installer refuses to run as root from anywhere a user process could edit, such as the checkout:

```
! sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas/libexec"
! sudo install -o root -g wheel -m 755 deploy/install-runtime.sh scripts/runtime-manifest.sh deploy/phlegyas-guard.sh deploy/install-deny-patterns.sh "/Library/Application Support/Phlegyas/libexec/"
! sudo "/Library/Application Support/Phlegyas/libexec/install-runtime.sh" "$HOME/Library/Application Support/phlegyas/runtime/current"
```

The installer prints the commit it installed; check it matches the tag.

Agent verifies:

```sh
readlink "/Library/Application Support/Phlegyas/runtime/current"
stat -f '%Su %Sp' "/Library/Application Support/Phlegyas/runtime/current/"   # root drwxr-xr-x
"$R/python" -I -m phlegyas.guard --self-test        # phlegyas guard self-test: ok
"$R/python" -I -m phlegyas.agy_guard --self-test    # phlegyas agy self-test: ok
```

The guard takes no `--help`: any argument other than `--self-test` makes it block (exit 2), by design.

## 2. Install the policy (root)

There is no example file in the repo. The schema is in `phlegyas/policy.py`; `"version": 1` is required, or the file is ignored. The agent writes a draft, for example `/tmp/policy.json`, with the defaults made explicit:

```json
{
  "version": 1,
  "approval_mode": "advisory",
  "approval_mode_noninteractive": "blocking",
  "require_signed_decisions": "warn",
  "fail_open": false,
  "remote_ceiling": "moderate_risk",
  "supervisor_timeout_seconds": 60,
  "human_timeout_seconds": 120
}
```

Explain each value; let the human choose. Tell them that with `"require_signed_decisions": "warn"`, any process running as them can approve a waiting call, the agent included: blocking mode then catches mistakes, not an agent that tries to get around it. If they raise the timeouts, the managed-settings hook `timeout` (240 s) must be raised to `human + supervisor + 60`. The first copy puts the draft where no agent can change it, so what the human reads is what gets installed.

```
! sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas" "/Library/Application Support/Phlegyas/incoming"
! sudo install -o root -g wheel -m 644 /tmp/policy.json "/Library/Application Support/Phlegyas/incoming/policy.json"
! cat -v "/Library/Application Support/Phlegyas/incoming/policy.json"
! sudo install -o root -g wheel -m 644 "/Library/Application Support/Phlegyas/incoming/policy.json" "/Library/Application Support/Phlegyas/policy.json"
```

Agent verifies (expect `True ()`; anything in the notes explains why the file was ignored):

```sh
"$R/python" -I -c 'from phlegyas.policy import load_policy; p = load_policy(); print(p.protected, p.notes)'
```

## 3. Optional: trusted scripts

Use the `phlegyas-trust` skill. The store lives next to the policy, with the same root-only rules.

Safe patterns (`safe-patterns.example.json`) go in the same directory, same rules. An old `~/.claude/safe-patterns.json` now only tightens: install it with the same four steps as the policy (copy to `incoming/`, read that copy, install that copy). Verify with `"$R/python" -I -c 'from phlegyas.tier2_safe import SafePatternStore; print(SafePatternStore().notes)'` (expect `()`).

## 4. Install managed settings (root)

`allowManagedHooksOnly: true` turns off **every** user, project, local, agent-frontmatter and non-forced plugin hook, for **every** event. It also turns off the user's `statusLine`, with no error. Before drafting anything:

1. List the hooks in `~/.claude/settings.json`, project `.claude/settings*.json` and `~/.claude/plugins/cache/*/*/*/hooks/hooks.json`, plus any `statusLine` in `~/.claude/settings.json`. Show the human the list. To keep the status line, copy its `statusLine` block into the managed file, pointing at a root-owned copy of its script (step 2).
2. Mark the ones to move into managed settings. Never move a hook that rewrites tool input (`updatedInput`). Flag other guard hooks (push-to-main, git interceptors): they stop silently.
   For every hook and the `statusLine` that moves: the managed command must point at a root-owned copy, not at `~/.claude/hooks/`. A file the user can write runs outside the guard, and a `PreToolUse` hook edited to return `updatedInput` could rewrite tool input after the guard approved it. Draft the `sudo install` lines into `/Library/Application Support/ClaudeCode/hooks` for the human. Read each script and flag what it runs or reads from user-owned places: `/opt/homebrew`, version-manager interpreters, and configs that can run commands (an oh-my-posh theme's `command` segment). Those stay open to change until they are root-owned too; see "Keep every managed command root-owned" in `deploy/README.md`.
3. Draft the merged file from `deploy/managed-settings.example.json` (plus the existing managed file, if any) at `/tmp/managed-settings.json`, and validate it. A broken managed file stops Claude Code from starting.

```sh
python3 -m json.tool < /tmp/managed-settings.json > /dev/null && echo valid
```

The human installs it the same way, reading the root-owned copy:

```
! sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas" "/Library/Application Support/Phlegyas/incoming" "/Library/Application Support/ClaudeCode"
! sudo install -o root -g wheel -m 644 /tmp/managed-settings.json "/Library/Application Support/Phlegyas/incoming/managed-settings.json"
! cat -v "/Library/Application Support/Phlegyas/incoming/managed-settings.json"
! sudo install -o root -g wheel -m 644 "/Library/Application Support/Phlegyas/incoming/managed-settings.json" "/Library/Application Support/ClaudeCode/managed-settings.json"
```

An MDM profile in the `com.anthropic.claudecode` domain makes this file ignored. The human then removes any old user-settings `PreToolUse` entry that ran the guard from a repo venv, and restarts every Claude Code session.

If an older managed settings file is already installed (its command mentions `$HOME/Library/Application Support/phlegyas/runtime`), follow "Moving an existing install to the root-owned runtime" in `deploy/README.md`. In particular, the human tests the new command from a plain terminal before installing it, and keeps a backup to roll back to. Every session, including this one, is guarded by the hook being changed.

## 5. Optional: agy (Antigravity CLI)

Needs a runtime that includes `phlegyas.agy_guard` (0.5.0 or later). Show the human the dry run first, then the install:

```
! deploy/install-agy-hook.sh --dry-run
! deploy/install-agy-hook.sh
```

It merges `deploy/agy-hooks.json` into `~/.gemini/config/hooks.json` with a backup. Restart agy sessions. That file is user-writable, so it is weaker than managed settings; say so.

## 6. Optional: MCP server

See "Option B" in `README.md` and `start-mcp-server.sh`. The API key comes from the environment or fnox; never paste it into chat or print it.

## 7. Verify end to end

- Self-tests in step 1 pass, and the policy check in step 2 prints `True ()`.
- In a restarted session, the human opens `/hooks` and sees the managed `PreToolUse` entry.
- A known-dangerous sample is blocked. Write the payload with the Write tool, never on a Bash command line. For example, write `/tmp/phlegyas-dangerous.json` containing `{"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}`, then:

```sh
env -i HOME="$HOME" PATH=/usr/bin:/bin PHLEGYAS_NOTIFY_MACOS=false "$R/python" -I -m phlegyas.guard < /tmp/phlegyas-dangerous.json; echo "exit $?"
```

Expect `Blocked by phlegyas: ...` and `exit 2`. Never test by running a dangerous command for real.

Report back what was installed, what was skipped, and which hooks `allowManagedHooksOnly` turned off, and whether the status line was kept.
