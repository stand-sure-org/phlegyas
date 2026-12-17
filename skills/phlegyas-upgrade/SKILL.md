---
name: phlegyas-upgrade
description: Upgrade an installed phlegyas guard to a new release, or roll it back. Reads the CHANGELOG "Upgrading from" notes, has a human rebuild the pinned runtime from the release tag, re-runs the guard and agy self-tests, refreshes the agy hook and MCP server if needed, and explains rollback. Use when someone says "upgrade phlegyas", "new phlegyas release", "update the guard runtime", "roll back phlegyas" or after a Python upgrade breaks every tool call.
---

# Upgrade (or roll back) phlegyas

## Ground rules

- **Human-only steps.** The agent prepares, explains and verifies. A human runs every `sudo` command and every deploy or install step (`scripts/release-runtime.sh`, `deploy/install-agy-hook.sh`, installing the policy, managed settings or trust store), plus merges and tag pushes. Give each one as a `! <command>` line for the human to type into the Claude Code prompt; if `sudo` cannot prompt for a password there, they run it in a terminal. Every step below marked `!` is done by a human. An agent should never run them.
- **Never work around a Tier 1 block**: no splitting strings, encoding, renaming, aliases, wrapper scripts or other indirection. Never edit hook settings, `policy.json` or the trust store to weaken the guard.
- **Never print secret values** (`ANTHROPIC_API_KEY`, Slack tokens). Refer to them by name only.

Throughout, `RT="/Library/Application Support/Phlegyas/runtime"` (the root-owned runtime the guard runs), `R="$RT/current/bin"`, `S="$HOME/Library/Application Support/phlegyas/runtime"` (the build staging area) and `LX="/Library/Application Support/Phlegyas/libexec"`. Run git commands in the phlegyas checkout that built the runtime.

If `$RT` doesn't exist yet, this machine still runs the guard from `$S`. Follow "Moving an existing install to the root-owned runtime" in `deploy/README.md` instead of this skill.

## 1. Where are we, where are we going?

```sh
readlink "$RT/current"            # releases/<version>-<sha>
ls "$RT/releases"                 # releases kept on disk (rollback targets)
git fetch --tags origin && git tag --list | sort -V | tail -5
```

## 2. Read the release notes

Read `CHANGELOG.md` for **every** version after the current one, up to the target. For each, pull out:

- the "Upgrading from X" steps, in order;
- "Breaking changes" and any **Behaviour change** called out in the summary or Security section (for example 0.5.0 stopped auto-approving bare `env`);
- changes to deploy files. Check them directly:

```sh
git diff <current-tag> <target-tag> --stat -- deploy/ scripts/
```

If `deploy/managed-settings.example.json` changed, the managed settings need a human re-merge (see the `phlegyas-setup` skill, step 4). If `deploy/agy-hooks.json` changed, the agy hook needs reinstalling. If `deploy/install-runtime.sh`, `scripts/runtime-manifest.sh` or `deploy/phlegyas-guard.sh` changed, the human reviews that diff and reinstalls the `libexec` copies (step 3).

Summarise the plan for the human before anything is run.

## 3. Rebuild the runtime from the tag, then install it

```
! scripts/release-runtime.sh <target-tag>
```

It builds into `$S` from the commit, smoke-tests, then switches `$S/current`. If the smoke test fails, nothing is touched; report the error and stop.

Only if the `libexec` scripts changed (step 2), after the human has read that diff, check out the target tag and reinstall them:

```
! sudo install -o root -g wheel -m 755 deploy/install-runtime.sh scripts/runtime-manifest.sh deploy/phlegyas-guard.sh deploy/install-deny-patterns.sh "/Library/Application Support/Phlegyas/libexec/"
```

Then install the release root-owned, right after building it:

```
! sudo "/Library/Application Support/Phlegyas/libexec/install-runtime.sh" "$HOME/Library/Application Support/phlegyas/runtime/current"
```

It checks the copy against the release's manifest, smoke-tests it as `nobody`, then switches `$RT/current` atomically. It prints the commit it installed; check it matches the tag.

## 4. Verify

```sh
readlink "$RT/current"                               # now <target-version>-<sha>
"$R/python" -I -m phlegyas.guard --self-test         # phlegyas guard self-test: ok
"$R/python" -I -m phlegyas.agy_guard --self-test     # only if the release has the agy adapter
"$R/python" -I -c 'from phlegyas.policy import load_policy; p = load_policy(); print(p.protected, p.notes)'
"$R/phlegyas-trust" --verify                         # if a trust store is installed
```

The policy check should still print `True ()`. If the new release added policy keys you want, draft a new `policy.json` for the human to install (see `phlegyas-setup`, step 2).

## 5. agy hook

If agy is guarded (`~/.gemini/config/hooks.json` has a `phlegyas` entry) and `deploy/agy-hooks.json` changed, or this is the first release with the adapter:

```
! deploy/install-agy-hook.sh --dry-run
! deploy/install-agy-hook.sh
```

Restart agy sessions.

## 6. MCP server

The MCP server does not use the pinned runtime. Find what actually launches it (`claude mcp list`, the MCP config, or `start-mcp-server.sh` if it runs from a checkout). Have the human upgrade that environment, for example:

```
! uv tool upgrade phlegyas
```

or `! pip install -U phlegyas` in its venv, or a `git pull` plus `pip install -e .` in the checkout. Then reconnect it with `/mcp` in each Claude Code session.

## 7. Restart sessions

Settings hot-reload, but ask the human to restart running Claude Code and agy sessions so none keeps an old hook set.

If the shadow judge or responder LaunchAgent is loaded (`launchctl print gui/$(id -u)/io.phlegyas.shadow-judge`, `…/io.phlegyas.responder`), it keeps running the old release until restarted. Restart the ones that are loaded:
```
! launchctl kickstart -k gui/$(id -u)/io.phlegyas.shadow-judge
! launchctl kickstart -k gui/$(id -u)/io.phlegyas.responder
```

## Rollback

```sh
ls "$RT/releases"                 # pick the previous <version>-<sha>
```

```
! sudo "/Library/Application Support/Phlegyas/libexec/install-runtime.sh" "$RT/releases/<version>-<sha>"
```

An installed release is re-checked (root-owned, matches its manifest), re-tested and re-pointed, not rebuilt. Do not hand-edit the `current` symlink; the installer switches it atomically after the smoke test. Then repeat step 4.

Caveat: rolling back below 0.5.0 while the agy hook is installed leaves agy with no `phlegyas.agy_guard`. The hook then fails, and agy refuses every guarded tool call. Tell the human before they roll back.

## When every tool call is blocked

If the launcher can't find or trust the runtime, it blocks every tool call in every session, so the agent can't run anything, not even a read. The message names the reason (see the `phlegyas-triage` skill). Tell the human to fix it from a plain terminal, outside Claude Code:

```sh
sudo "/Library/Application Support/Phlegyas/libexec/install-runtime.sh" "/Library/Application Support/Phlegyas/runtime/releases/<version>-<sha>"
```

That re-checks and re-points a release that's still intact. If none is, they rebuild with `scripts/release-runtime.sh <tag>` and install it as in step 3.

Releases carry their own CPython, so `brew upgrade python` doesn't affect them. A release without a manifest (`.phlegyas-manifest.sha256`) can't be installed; rebuild it. If a release fails its manifest check, the installer refuses it; tell the human, because something changed a file inside it.
