# Deploying the phlegyas guard

The guard is the `PreToolUse` hook that runs Tier 1, Tier 2 and (in blocking mode) the signed
approval chain on every tool call. It runs from a **pinned, root-owned runtime** rather than from
a repo checkout, and it is registered in **managed settings** so agents can't edit the hook entry
or switch it off.

You build a release as yourself (`release-runtime.sh`, into your own runtime folder, which is
only a staging area). Then you install it with `sudo` into
`/Library/Application Support/Phlegyas/runtime/`. The launcher only runs a release there that is
owned by root and not writable by anyone else, so a process running as you can't patch the guard
or point it somewhere else. What this doesn't cover: a release tampered with between building and
installing (install right after building), and agy, whose hooks file is in your home folder. See
DESIGN §1, "What it does not guarantee".

| File | Purpose |
|---|---|
| `../scripts/release-runtime.sh` | Builds a release from a git commit (staging, in your home), smoke-tests it, writes its manifest |
| `../scripts/runtime-manifest.sh` | Creates and verifies a release's manifest of files and symlinks |
| `install-runtime.sh` | Run with `sudo` from a root-owned copy: installs a release into the root-owned runtime |
| `../scripts/clean-mac-setup.sh` | Tests `phlegyas-setup` with real `sudo` on a disposable CI Mac (`clean-mac-setup.yml`, started by hand); refuses to run elsewhere |
| `phlegyas-guard.sh` | The launcher, installed root-owned in `libexec`; checks the runtime, then runs the guard |
| `managed-settings.example.json` | The managed-settings stanza: runs the launcher, `onFailure: "block"`, `allowManagedHooksOnly` |
| `managed-settings.ask-gate.example.json` | Optional Stop hook for ask-gate capture; never blocks |
| `agy-hooks.json` | The hook entry for agy (Antigravity CLI); see "agy (Antigravity CLI)" below |
| `install-agy-hook.sh` | Merges that entry into agy's global `hooks.json`, with a backup |

Every step below is done by a human. An agent should never run them.

**`phlegyas-setup` does sections 1 to 3 for you**, apart from the `sudo` commands, which it prints:
`uvx --from phlegyas phlegyas-setup`. It works in `~/.phlegyas`, from a new clone each
run with your git settings and hooks switched off. It builds the latest release, or the installed one
if it's repairing an install (`--ref` picks another), and prints the settings step only once the installed guard has blocked a
dangerous sample. It adds a file of its own, `managed-settings.d/50-phlegyas.json`, and leaves
`managed-settings.json` alone. `--check` inspects an install without changing anything and exits 1
if something is wrong; it works on installs made by hand too. The rest of this file explains what it
does, and covers the optional parts.

An agent running as you can write to `~/.phlegyas` and the staged build. So the printed commands copy
the files into a root-owned `incoming` folder, check them there against hashes that are part of the
command, and only then install them. The runtime's manifests are checked the same way after it is
installed. If a check prints `FAILED`, stop and run `phlegyas-setup` again; if it was the runtime,
don't go on to the settings step, and on a machine already guarded, reinstall the previous release
(section 1). What this can't cover is an agent that had
already changed phlegyas-setup itself, your shell, or your uv or pip settings, or that changes the
build while it runs: for the strongest assurance, run it when no agent is running.

## 1. Build the runtime

```sh
scripts/release-runtime.sh <git-ref>        # e.g. a release tag, or main
```

- It only builds a commit that is **already on `main` upstream**. It fetches `main` from
  `https://github.com/stand-sure-org/phlegyas.git` into a private ref (not `origin`, which any
  local process can repoint) and refuses a commit that isn't an ancestor of it. A local-only
  commit or tag, meaning unreviewed code, is refused, and so is a failed fetch. Forks set
  `PHLEGYAS_RELEASE_REMOTE` and `PHLEGYAS_RELEASE_BRANCH`.
- It builds from the **commit**, using `git archive`, never from the working tree, into
  `~/Library/Application Support/phlegyas/runtime/releases/<version>-<sha>/`.
- Each release carries **its own CPython**, the version pinned as `PY_VERSION` in the script.
  It is a python-build-standalone build that `uv python install` fetches and checksums, so
  `uv` must be installed. phlegyas is installed into that interpreter, not a venv, at
  `python/`, and `bin/python` points at it. Nothing in a release refers to anything outside
  it.
- Every module is precompiled (hash-based `.pyc`), so running the guard never writes into the
  release.
- It smoke-tests the release before switching anything:
  - the package and the interpreter both live inside the release
  - `python -I -m phlegyas.guard --self-test` passes
  - a dangerous sample exits 2 and a safe sample exits 0
- It writes a manifest of every file and symlink (`scripts/runtime-manifest.sh`):
  `.phlegyas-manifest.sha256`, which is plain `shasum -a 256` output, and
  `.phlegyas-symlinks`. It runs the smoke test again and checks the manifest still matches.
- It then points `current` at the release with an atomic rename.

**Upgrading** means running the script again with a new ref. Editing or checking out the repo
changes nothing live.

**Rollback:** run `scripts/release-runtime.sh <previous-ref>`. An existing release is checked
against its manifest, re-tested and re-pointed, not rebuilt. Releases built before manifests
existed are rebuilt.

**Python upgrades** (`brew upgrade python` and similar) no longer affect the guard, because a
release doesn't use the system or Homebrew interpreter. To move to a newer CPython, bump
`PY_VERSION` in a PR and release that commit.

### Install the release root-owned (root)

The installer runs as root, so it must never run from the checkout, which any process running
as you can edit. Install it once into a root-owned `libexec`, together with the manifest script
and the launcher. Review the diff and repeat this whenever any of the three changes in a
release:

```sh
sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas/libexec"
sudo install -o root -g wheel -m 755 deploy/install-runtime.sh scripts/runtime-manifest.sh \
    deploy/phlegyas-guard.sh deploy/install-deny-patterns.sh \
    "/Library/Application Support/Phlegyas/libexec/"
```

Those commands copy whatever is in the checkout at that moment. **Before you run any of the copies**,
compare them with the release on GitHub; your user's processes can't change them any more. Every
line must say `OK`:

```sh
tag=X.Y.Z   # change this to the release you are installing
for f in deploy/install-runtime.sh scripts/runtime-manifest.sh \
    deploy/phlegyas-guard.sh deploy/install-deny-patterns.sh; do
  curl -fsSL "https://raw.githubusercontent.com/stand-sure-org/phlegyas/$tag/$f" \
    | cmp - "/Library/Application Support/Phlegyas/libexec/${f##*/}" && echo "OK $f"
done
```

`phlegyas-setup` does this check for you, in the commands it prints.

Then, after each `release-runtime.sh`:

```sh
sudo "/Library/Application Support/Phlegyas/libexec/install-runtime.sh" \
    "$HOME/Library/Application Support/phlegyas/runtime/current"
```

When run as root, it refuses unless it, the manifest script and every folder above them are
root-owned and not group- or world-writable. It runs with a fixed `PATH`, so nothing on your
`PATH` runs as root.

It copies the release you just built into
`/Library/Application Support/Phlegyas/runtime/releases/<version>-<sha>/` and makes it
`root:wheel`, with nothing group- or world-writable, no setuid or setgid bits, and no ACLs or
extended attributes (an ACL would survive the `chown`, and `stat`'s mode string doesn't show it). It checks the
copy against the release's manifest, smoke-tests it as `nobody`, then switches `current` there
with an atomic rename.

- `--expect <manifest-sha256> <symlinks-sha256>`, before the folder, makes it refuse a release whose
  manifest or symlink list has another hash. `phlegyas-setup` passes the hashes it took right after
  building.
- Running it again for an already-installed release re-checks that release and re-points
  `current` at it, so that's how you roll back.
- Anything that fails leaves `current` and the installed releases alone.
- The manifest proves the root copy is exactly what you built, and your user's processes can't
  change it afterwards. It doesn't prove what you built, so install right after building and
  check the commit the installer prints.

## 2. Install the policy (root)

Put `policy.json` in `/Library/Application Support/Phlegyas/`. The file must be 0644 and the
directory 0755, both owned by root. Anything else is treated as absent, and compiled-in defaults
are used. See DESIGN §3 for the schema.

### Optional: trusted scripts (root)

Scripts in `trusted-scripts.json` in the same directory skip Tier 3 when run as a single plain
command. `phlegyas-trust` prints the store; install it the same way (root, 0644). See CLAUDE.md,
"Script Trust Store". Pin every file a trusted script sources or runs with `--with`.

### Optional: safe patterns (root)

Extra Tier 2 patterns go in `safe-patterns.json` in the same directory, root-owned, 0644 (format:
`safe-patterns.example.json`). Its `safe_bash`, `safe_tools` and `safe_write_dirs` apply only when
the file and directory are root-owned and not group- or world-writable, and the file is not a
symlink or hard link. Otherwise only its `sensitive_files` apply. The old
`~/.claude/safe-patterns.json` now only tightens: its `sensitive_files` still apply, and if it has
loosening keys, `guard.jsonl` records a `safe_patterns_legacy` note. Move it:

```sh
sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas" "/Library/Application Support/Phlegyas/incoming"
sudo install -o root -g wheel -m 644 ~/.claude/safe-patterns.json "/Library/Application Support/Phlegyas/incoming/safe-patterns.json"
cat -v "/Library/Application Support/Phlegyas/incoming/safe-patterns.json"   # read it before the last step
sudo install -o root -g wheel -m 644 "/Library/Application Support/Phlegyas/incoming/safe-patterns.json" "/Library/Application Support/Phlegyas/safe-patterns.json"
```

An agent can change the file in `~/.claude`, but not the copy in `incoming`, so read that one.
Install every file an agent drafted this way.

### Optional: tool aliases (in `policy.json`)

Some agent runtimes give the model their own shell or file tools, such as openclaw's
`mcp__openclaw__exec` (`command`) and `mcp__openclaw__read` (`path`). The tiers only inspect a
command when the tool is `Bash`, so **without an alias these calls get no Tier 1 check at all**,
and in blocking mode none of them can be auto-approved either.

An alias tells the guard to judge the payload as `Bash` (`{"command": …}`) or `Read`
(`{"file_path": …}`). Tier 1 then blocks dangerous commands, Tier 2 approves safe ones, and
trusted scripts match. Tier 1 still sees the original call too.

```json
"tool_aliases": [
  {"tool": "mcp__openclaw__exec", "as": "Bash", "field": "command",
   "allowed_extra_fields": ["title", "awaitResults", "timeoutSeconds", "yieldMs", "pty", "ask"]},
  {"tool": "mcp__openclaw__read", "as": "Read", "field": "path",
   "allowed_extra_fields": ["optional", "offset", "limit"]}
]
```

- **Root-owned only.** An alias lets Tier 2 *approve* a tool, so it lives in `policy.json`, never
  in `safe-patterns.json` or env.
- **`allowed_extra_fields`** lists keys that don't change what runs or where. A call with any
  other key (openclaw's `workdir`, `env`, `background`, `durable`, `host`, `node`, `elevated`)
  still gets Tier 1, but is never auto-approved. Why the example's extras are safe, per openclaw's
  `docs/tools/exec.md`: `ask` can only make openclaw's own approval *stricter*; `yieldMs` (default
  10 s) and `awaitResults` only decide when the call returns, and a yielded command stays owned by
  the request. Unlike `background` and `durable`, neither detaches it.
- Only `mcp__…` tools can be aliased. Built-ins (`Bash`, `NotebookEdit`, `ToolSearch` and so on)
  cannot be re-mapped.
- A missing or non-string `field` means the call is not aliased. A malformed `tool_aliases`
  entry invalidates the whole policy file, so the compiled-in defaults apply.

## 3. Install managed settings (root)

1. Merge `managed-settings.example.json` into
   `/Library/Application Support/ClaudeCode/managed-settings.json`. Alternatively, drop it into
   `managed-settings.d/`.
2. **Validate the JSON before installing it.** An unparseable managed file stops Claude Code from
   starting.

   ```sh
   python3 -m json.tool < managed-settings.json > /dev/null
   ```

3. An MDM profile in the `com.anthropic.claudecode` domain, if one exists, makes the file ignored.
4. Remove the old user-settings `PreToolUse` entry that runs the guard from a repo venv.

### Moving an existing install to the root-owned runtime

Earlier versions ran the guard from your own runtime folder. The new launcher refuses that
folder and has no fallback, so switch over in this order. Use a plain terminal: every
Claude Code session is guarded by the hook you're changing.

1. Build: `scripts/release-runtime.sh <ref>`.
2. Install `libexec` (above) and the release:

   ```sh
   sudo "/Library/Application Support/Phlegyas/libexec/install-runtime.sh" \
       "$HOME/Library/Application Support/phlegyas/runtime/current"
   ```

3. Test the exact new hook command before switching to it. Both must print what's shown:

   ```sh
   CMD=$(python3 -c 'import json; print(json.load(open("deploy/managed-settings.example.json"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"])')
   echo '{"tool_name":"Bash","tool_input":{"command":"git status"}}' | /bin/sh -c "$CMD"; echo "exit $?"   # exit 0
   echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}'  | /bin/sh -c "$CMD"; echo "exit $?"   # exit 2, "Blocked by phlegyas"
   ```

4. Back up the live file:
   `sudo cp "/Library/Application Support/ClaudeCode/managed-settings.json" ~/managed-settings.json.bak`.
5. Install the new stanza (above), validate it, and start a **new** session to check that a
   harmless command runs. Then restart the others.
6. To roll back, put the backup back with `sudo cp`.

### What `allowManagedHooksOnly` turns off

`allowManagedHooksOnly: true` makes the guard the only `PreToolUse` hook. Matching hooks run in
parallel, and any of them could rewrite the tool input after the guard has hashed it.

It turns off **every** user, project, local, agent-frontmatter and non-forced plugin hook, **for
every event**, not just `PreToolUse`. That includes `SessionStart`, `Stop`, `PostToolUse`,
`UserPromptSubmit` and the rest.

It also turns off the **`statusLine`** in user settings: sessions started after the install show no
status line, with no error. To keep it, copy the user's `statusLine` block into the managed
settings file, with its command pointing at a root-owned copy of the script (next section).
Claude Code picks it up without a restart.

Before installing:

- List every hook in `~/.claude/settings.json`, in project `.claude/settings*.json` files and in
  installed plugins (`~/.claude/plugins/cache/*/*/*/hooks/hooks.json`).
- Move the ones you still want into managed settings, **except** hooks that rewrite the tool
  input (`updatedInput`). Such a hook runs in parallel with the guard and can change what
  actually runs after the guard judged it; that is exactly what `allowManagedHooksOnly` prevents.
  Replace those some other way, such as a wrapper command outside hooks.
- Install each one you move root-owned, as the next section describes. A hook left in a file you
  can write is one edit away from becoming a hook that rewrites tool input.
- Pay particular attention to other **guard** hooks, such as hooks that stop pushes to main or
  intercept git. They stop running silently.

### Keep every managed command root-owned

Every command in managed settings, each hook and the `statusLine`, runs as you, outside the
guard, every time its event fires. If the script lives in a file you can write, such as
`~/.claude/hooks/`, any process running as you can change what runs, and the guard never sees
the change. A `PreToolUse` hook can also return `updatedInput` and rewrite a tool call after the
guard approved it. Managed settings protect the list of commands, not the files they point at.

So, for each command you put in managed settings:

1. **Install the script root-owned**, in a folder only root can write, and point the command at
   that copy:

   ```sh
   sudo install -d -o root -g wheel -m 755 "/Library/Application Support/ClaudeCode/hooks"
   sudo install -o root -g wheel -m 755 ~/.claude/hooks/statusline-wrapper.sh \
       "/Library/Application Support/ClaudeCode/hooks/"
   ```

2. **Check what the script runs.** Everything it executes must be root-owned too. `/bin`,
   `/usr/bin` and `/usr/sbin` are. Homebrew's `/opt/homebrew` belongs to you, so a hook that calls
   `jq` or `oh-my-posh` from there is still yours to change. Set a fixed `PATH` at the top of the
   script (`PATH=/usr/bin:/bin:/usr/sbin:/sbin`) and call anything else by its root-owned path, or
   copy that binary into the same folder. Watch for `python3`, `node` and other interpreters from
   Homebrew or a version manager: they run whatever their own user-owned libraries contain.

3. **Check what it reads.** A config file that can name commands is code. An oh-my-posh theme, for
   example, can run commands through its `command` segment. Install such files root-owned next to
   the script, and pass their root-owned path.

4. **Repeat after every change.** Edit the copy in your home folder, review the diff, then
   `sudo install` again. Nothing updates the root-owned copies by itself.

To list what managed settings run today, and who owns each file:

```sh
python3 -c 'import json,shlex; d=json.load(open("/Library/Application Support/ClaudeCode/managed-settings.json")); cmds=[h["command"] for es in d.get("hooks",{}).values() for e in es for h in e.get("hooks",[])]+([d["statusLine"]["command"]] if "statusLine" in d else []); print("\n".join(sorted({w for c in cmds for w in shlex.split(c) if w.startswith("/")})))' \
    | while read -r f; do [ -e "$f" ] && /usr/bin/stat -f '%Su %Sp %N' "$f"; done
```

Anything not owned by `root`, or writable by group or others, is still open to change. The list
doesn't look inside `sh -c '...'` strings, so read those commands yourself. The guard
itself already passes this test: its launcher and runtime are root-owned, and the launcher checks
the runtime on every call.

## 4. Restart sessions

Settings hot-reload, but restart running sessions so none of them keeps an older hook set.

## Decision log

Every decision the guard makes (and every agy adapter decision) is appended as one JSON
line to `~/Library/Logs/phlegyas/guard.jsonl`:

```json
{"ts": "2026-12-07T22:14:03.512Z", "hook": "claude", "decision": "deny",
 "tier": "tier1_dangerous", "tool": "mcp__openclaw__exec", "judged_as": "Bash",
 "reason": "...", "input": {"command": "..."}, "cwd": "/Users/me/dogs/brodie",
 "agent": "brodie", "mode": "blocking", "noninteractive": true,
 "entrypoint": "sdk-ts", "version": "0.11.0"}
```

- `tier` is one of `tier1_dangerous`, `tier1_unavailable`, `tier1_unavailable_fail_open`,
  `tier2_safe`, `tier2_5_trusted_script`, `tier3_unsigned_approved`, `tier3_human_approved`,
  `tier3_human_denied`, `tier3_supervisor_approved`, `tier3_supervisor_denied`, `tier3_responder_denied`,
  `advisory_passthrough`, `approvals_skipped`, `unparseable`, `guard_error`, or `agy`.
- `tier3_unsigned_approved` is a blocking-mode approval without a valid signature. Any process running
  as you could have written it, the waiting agent included, so the tier names nobody; `claimed_by` holds
  the name the queue file gave. Only a signed approval is logged as `tier3_human_approved` or
  `tier3_supervisor_approved`, and supervisors can't sign yet, so the latter doesn't occur today.
  Denials keep their names (a timeout is `tier3_human_denied`); an unsigned one has `claimed_by` too.
- `mode` is the approval mode the guard applied (`advisory` or `blocking`), and
  `noninteractive` whether it took the session for an unattended one (a `CYGNUS_*` ID,
  `PHLEGYAS_NONINTERACTIVE`, or an `sdk*` entrypoint). `entrypoint` is
  `CLAUDE_CODE_ENTRYPOINT` when set. Use them to check how a session will be treated
  before you set `approval_mode_noninteractive` to `blocking`. Lines that stop before the
  policy is read (`unparseable`, `guard_error`) have none of the three.
- `permission_mode` is Claude Code's own mode for the session (`default`, `acceptEdits`, `auto`,
  `plan`, `bypassPermissions`), as the client sent it. Every line has it unless the client sent
  none; agy sends none. Don't confuse it with `mode`, the guard's.
- `session_id` is the id the client sent with the call: Claude Code's `session_id`, or agy's
  `conversationId`. `judge.jsonl` has it too. It is missing if the client sent none.
  An agy subagent has its own; `root_session_id` is the conversation it belongs to.
- Inputs are masked (`phlegyas/sanitize.py`) and truncated; a line is at most 8 KiB.
- The folder is 0700 and the file 0600. The guard never reads the log back to decide
  anything (`phlegyas-tune report` and the shadow judge read it), and a
  logging failure never changes a decision.
- The file is not rotated by phlegyas. Rotate it with your usual log rotation, or ship it to
  your log stack (for example a Promtail or Alloy file target).
- `hook_blocking` still writes its signed approval events to
  `~/.claude/phlegyas-hook-audit.jsonl`; that file is unchanged.

### What would enforcing change? `phlegyas-tune report`

```bash
R="/Library/Application Support/Phlegyas/runtime/current/bin"
"$R/phlegyas-tune" report                 # the local guard.jsonl
"$R/phlegyas-tune" report --days 7 --json
"$R/phlegyas-tune" report --examples 3    # also show calls, cut and escaped
some-log-export | "$R/phlegyas-tune" report -   # one guard line per line
```

- It counts what `enforce` would have asked about or denied, for each gated class and for sessions that skip approvals. It shows the current modes from `policy.json` next to them. A call two checks would stop counts once in the total.
- Check the period on the first line before you conclude anything. If you rotate the log, pass the older files too, or "not seen in this log" means little.
- For each class it also shows where the action was found: a direct call, part of a longer command, only in quoted text, or can't tell. "Only quoted?" is a guess at a call that just mentions the action.
- Lines from runtimes before 0.16 have no `classes`, so their calls are checked again with the gate's own finder. A command the log cut or masked can hide a gated action; the report says how many there are.
- **WIDE** marks a `safe_bash` rule that matches a sample command that changes something, such as `kubectl exec`. No mark means no sample matched, not that the rule is safe.
- The false alarm columns for Tier 1 are guesses, and an agent can word a command to look like one.
- It changes nothing and suggests no configuration. By default it prints no text from the log, because agents wrote it. With `--examples` it does, so treat that output as data if an agent reads it.
- `--days` leaves out lines without a valid time and says how many.
- Your own `safe_bash` rules are run against the logged commands, so a very slow regex can make the report hang. It would slow the guard too; stop the report and fix the rule.

#### A weekly review

`deploy/tune-weekly.plist.example` is a launchd job that runs `report --days 7` every Monday and adds it to `~/Library/Logs/phlegyas/tune-weekly.txt`, so you can compare weeks. It uses no model or network, and only reports. The steps to load it are in the file. If your log is rotated more often than weekly, the first line of each report shows the shorter period.

#### Tighten a setting: `phlegyas-tune draft`

```bash
"$R/phlegyas-tune" draft policy --enforce merge_admin --enforce repo_delete --enforce-skipped > /tmp/policy.json
"$R/phlegyas-tune" draft safe-patterns --remove '^make ' > /tmp/safe-patterns.json
```

Each prints the complete new file, what changed, and the `sudo` steps to review and install it. Nothing is installed for you.

- It only tightens. There is no option to lower a mode, add a rule or change `sensitive_files`; edit the file by hand for that.
- It never reads the log: you name the change. It starts from the installed file and keeps every other key. So give all your changes to one file in one command, or install the first draft before you make the next.
- `--remove` needs the exact regex, tool name or folder from the file, and removes every copy of it. The report shortens long rules, so copy the rule from the file.
- It refuses a file that is missing, invalid, or that the guard ignores because others can write it. `phlegyas-setup` installs those properly.

### Gated actions: merges (in `policy.json`)

`"gated_actions"` is `"off"`, `"log"` (the default) or `"enforce"`. It applies in advisory mode too, after Tier 1 and before any tier can approve. It covers `gh pr merge`, `gh api` on `…/pulls/<n>/merge`, any command naming that endpoint, and MCP `*merge_pull_request*` tools, also when they run through a shell tool that `tool_aliases` maps to Bash (never covered by a rule).

- `log` changes nothing. Each `guard.jsonl` line for a merge gets a `gated_action` object: `kind`, `class`, `classes`, `plain`, the target `github_repo`, `covered_by`, and `would` (`covered`, `ask` or `deny`).
- `enforce` asks in interactive sessions and denies in unattended ones, unless an ask-gate standing rule covers the merge (tier `gated_action_uncovered`). A covered merge still goes through the normal tiers and Claude Code's own permissions.
- A rule covers a merge only if it can tell the target: `-R owner/name`, a github.com PR URL, or a full `repos/<o>/<n>/pulls/<n>/merge` endpoint with nothing after it. A merge that names no repository counts only when `origin` is the repository's only remote and nothing (`GH_REPO`, `gh repo set-default`, a config include, `extensions.worktreeConfig`) can choose another. Otherwise the line has a `gated_action_target_unknown` note. `GH_HOST` set to anything but `github.com` means no merge is covered. Not checked: your global git config and `gh`'s own config, which an agent running as you can also change.
- Only a plain call can be covered: the `gh` command alone, called by its bare name, with no prefix, list, pipe or substitution. Its target is `-R`/`--repo`, a PR URL or the `gh api` path, else the session's repo. A call to another GitHub host (`--hostname`) is never covered.
- `PHLEGYAS_GATED_ACTIONS` can only tighten the mode.
- Plan: keep `log` for a week, review the `would` values, then switch to `enforce`.
- `gh api graphql` calls carrying `mergePullRequest` or `enablePullRequestAutoMerge` are gated, but never covered.
- **Classes, each with its own mode.** `"gated_actions_by_class"` maps a class to a mode; `"gated_actions"` is the default for any class not named. Classes: `merge` (the above), `merge_admin` (`gh pr merge --admin`), `repo_delete` (`gh repo delete`, a DELETE of `repos/<o>/<n>`, MCP `*delete_repo*`, GraphQL `deleteRepository`), `api_delete` (any other `gh api`/`curl` DELETE), `ruleset_write` (POST/PUT/PATCH/DELETE on `…/rulesets`, including `gh api` with fields and no `-X`, ruleset GraphQL mutations) and `pr_approve` (below). Unknown class names make the policy invalid, so a typo can't leave merges in `log`. Example: `{"gated_actions": "log", "gated_actions_by_class": {"merge": "enforce"}}`.
- **`pr_approve`: an approval given in your name.** An agent that uses your `gh` login can meet a rule that asks for a human review. This class covers `gh pr review --approve`, the same through the API, GraphQL or an MCP tool, and dismissing a review. It also covers comments that Claude Approvals obeys as yours: `@claude approve` and `@claude approvals resolve`. Ordinary reviews, replies and comments don't count. If the call may approve and the guard can't tell (`--input review.json`), it counts.
  - Not seen: a comment posted from a file whose text isn't in the same command, a GraphQL query read from a file, `gh` aliases, scripts that call GitHub themselves, and an MCP tool that runs other tools by name (a bridge). Merges have that last gap too. agy sessions are checked for shell commands only.
  - Better than any check: give agents their own GitHub account or App, so their approval is never yours.
  - **Install the new runtime first, then name `pr_approve` in the policy.** A runtime without this class ignores the whole policy when it sees the name, and uses the built-in defaults: everything you enforce is lost. Take the name out before you roll back. `policy_unprotected` in a log line's `notes` shows when this happens.
- Only a plain `merge` can be covered. The other classes always ask or deny when enforced. An admin merge also counts as a `merge`, so it gets the tighter of the two modes and can't slip past an enforced merge. The log line gains `class`, the first class found, and `classes`, all of them: a delete chained to a merge has `"class": "merge"`, so count `classes`.
- Runtimes before this ignore `gated_actions_by_class`, so a rollback keeps the policy valid (everything follows `gated_actions`). The new classes' log week starts when this runtime is installed.
- agy sessions get the same step (see "agy" below). Before 0.13 they had none, so a log week from an older runtime has no agy merges in it.
- Known gaps: gh aliases, and `git push` to a protected branch (branch protection covers that one).

### Sessions that skip approvals (in `policy.json`)

`"skipped_approvals"` is `"off"`, `"log"` (the default) or `"enforce"`. In advisory mode the guard leaves a call that no tier recognises to Claude Code's own prompt. A session started with `--dangerously-skip-permissions`, or otherwise in `bypassPermissions` mode, has no such prompt, so the call just runs.

- `log` changes nothing. The `guard.jsonl` line gets `approvals_skipped`: `mode`, `would` (`ask` or `deny`) and `session` (the permission mode).
- `enforce` asks in interactive sessions and denies in unattended ones (tier `approvals_skipped`). Claude Code shows a hook's question even when approvals are skipped.
- It covers every tool that the safe list and the trust store don't approve: shell commands, writes, credential reads, MCP tools and tools phlegyas doesn't know. Tools that only steer the session (`Agent`, `TodoWrite` and so on) pass; what they start here is judged call by call. An agent started with remote isolation, and `Skill`, count as unclear.
- Plan mode counts too. An interactive session that can bypass permissions also runs unclear calls unasked in plan mode, and Claude Code tells the guard only `plan`. So with `enforce`, ordinary plan mode asks more often than before, about writing its plan file too, and unattended sessions in plan mode are denied such calls. In the log, `"session": "plan"` means approvals may have been skipped, not that they were.
- In blocking mode it does nothing extra: such calls already wait for an answer.
- `PHLEGYAS_SKIPPED_APPROVALS` can only tighten it. Older runtimes ignore the key.
- Not covered: the other permission modes, `default` included, where Claude Code asks. `auto` has Claude Code's own classifier, and `acceptEdits` approves file edits without asking. agy doesn't get this step.

### Optional: ask-gate capture (managed settings)

Records the question a session ends its turn with, for the ask-gate judge (`.specify/features/ask-gate/DESIGN.md`). Nothing reads the events yet, so the only reason to turn it on now is to collect examples.

- Merge the `Stop` entry of `managed-settings.ask-gate.example.json` into the `hooks` of your managed settings (section 3). It needs a runtime that has `phlegyas.askgate_publish`; with an older one it does nothing.
- Events go to `~/.claude/ask-gate/<request_id>.json`. They hold up to the last 4,000 characters of the message. Known secret shapes are masked, but treat the folder as private.
- The command always exits 0 and prints nothing. A Stop hook that exits 2 would keep the session from stopping, so don't add `onFailure: "block"`.
- It stops writing at 2,000 files. Until the daemon exists, delete old ones yourself.
- Unattended sessions are recorded too, with `unattended: true`.

### Optional: hand-back gate (managed settings, experiment)

Before a general-purpose subagent's report is delivered, a second model compares it with the task and writes one challenge. Use `shadow` mode, which records the challenge and never sends it. Don't use `live` mode: what a subagent does after a refused hand-back is untested, and a refused report could be lost.

- **Hook:** `PreToolUse`, matcher `SubagentHandback`, timeout 180, no `onFailure: "block"`. Run `python -I -m phlegyas.handback_gate --mode shadow --claude <absolute path of the CLI>` through a wrapper that discards output and always exits 0. Early errors are then silent, so check that `gate` rows appear. That wrapper would also discard a `live` challenge.
- **After installing:** restart open Claude Code sessions. In our test, a session that was already open didn't run the new hook; a fresh one did.
- **Login:** the gate passes only `HOME`, `USER`, `LANG` and `TMPDIR` to the CLI, so it needs a saved Claude login. With only `ANTHROPIC_API_KEY` set, expect every call to fail; the report still goes through and the `gate` row has an `error`.
- **Cost:** one `claude-fable-5-2` call per subagent (`--model` changes it). Eight test runs cost $0.10 to $0.30 each, about $0.20 on average. Each `gate` row has the CLI's reported `cost_usd`. It is empty when the call fails or times out, so the sum is a lower bound.
- **Delay:** usually 8 to 40 seconds per report. The worst case is the hook timeout, 180 seconds; the model call alone may take 120.
- **What it stores:** `~/.claude/handback-gate/runs/` holds hashes, scores, cost, session and agent ids, and the working folder's name, and is kept. `texts/` holds the masked task, report and challenge for 30 days. The guard's log also sees the challenger's answer.
- **Turning it off:** remove the hook. Old texts are deleted only when a new subagent is gated, so delete `~/.claude/handback-gate/texts/` yourself afterwards.
- **Known gaps:** masking is best effort, so treat the folder as sensitive. Part of a very long JWT can stay readable if a private key of several KB sits beside it; the longer the JWT, the smaller the key that is enough. A crafted set of 60 URL-like actions took 46 seconds to mask; the hook timeout bounds that.
- **Trust:** the `claude` binary is usually writable by the user, so an agent could forge results. Don't use them as the only evidence for turning on `live`.

### Optional: responder window (in `policy.json`)

`"responder_timeout_seconds": 30` gives an automatic responder that long to answer a blocked
call from an **unattended** session before a human is notified. The default, 0, means no such
phase. `phlegyas.responder` is that responder.

**It approves every request it may answer**, then records what the shadow judge would have
decided in `judge.jsonl` (`"source": "responder"`, with `request_id`, `op_hash` and `answered`).
The verdict doesn't count yet. Use it to check that answering works and to collect verdicts, not
to stop anything: Tier 1 still does that.

- It answers only requests from unattended sessions with no Cygnus supervisor, created after it
  started and still inside the window. With the window at 0 it answers nothing.
- Run it under launchd: see `deploy/responder.plist.example`. Start it and check its heartbeat
  before setting the window. After installing a new runtime, restart it with
  `launchctl kickstart -k gui/$(id -u)/io.phlegyas.responder`.
- Its daily spend cap (`--max-usd-per-day`, default 5) is separate from the shadow judge's. Past
  the cap it still approves, and records `skipped`.

To write your own:

- A responder watches the queue folder. Each request has the full call in `operation`, and
  `context` holds `cwd`, `entrypoint`, `noninteractive` and `judged_as` (the tool an alias maps
  it to). It answers by setting `status` to `approved`, `denied` or `escalate_to_human`.
- `operation` is **not masked**. Mask it before sending it anywhere.
- It must write the current epoch time to `~/Library/Logs/phlegyas/responder.heartbeat` at least
  every 90 seconds. With an older heartbeat the guard skips the phase, notifies the human right
  away and records `responder_not_running` in `phlegyas-hook-audit.jsonl`.
- A Cygnus supervisor is asked first. If it escalates, the request goes straight to the human.
- The phase is skipped under `"require_signed_decisions": "enforce"`. Under `warn`, any process
  running as you can set `status`, so this saves interruptions; it is not a control on a
  misbehaving agent.
- Only the root-owned policy can set it; no environment variable does.
- **Check `policy.json` before installing it.** One bad value makes the guard ignore the whole
  file, and the built-in defaults block unattended sessions.

## Shadow judge (optional)

`phlegyas.shadow_judge` follows `guard.jsonl`. For each call from an unattended session
(`noninteractive: true`) that passed through only because the policy is `advisory`, it
asks a model (Opus 5.5, effort low) what it would have decided, and appends one line to
`~/Library/Logs/phlegyas/judge.jsonl`: the guard line's time, the tool, the masked input,
`verdict` (`approve`, `ask_user`, `deny`, `error` or `skipped`), category, confidence,
reasoning, `clipped` (the logged input was truncated), `cached`, cost and latency.

It decides nothing and writes no queue file. Review the `deny` and `ask_user` lines: they
are the calibration set before a judge gets to decide.

- Repeated inputs are answered from a cache; a daily spend cap (`--max-usd-per-day`,
  default 5) records `skipped` once reached. State (log offset, spend, cache) is in
  `~/Library/Application Support/phlegyas/shadow-judge-state.json`.
- `shadow-judge.heartbeat` in the log folder holds the time of the last pass. A fresh
  heartbeat doesn't mean verdicts are arriving: check `shadow-judge.status` too.
- `shadow-judge.status` says `ok`, or `unavailable` with `since` and `error`, when the API
  refuses everyone: a usage or billing limit, a bad key, or rate limiting (401, 402, 403,
  429, or a 400 naming a usage, credit, billing or spend limit). Then rows are recorded
  as `unavailable`, not `error`, and the API is asked again at most every 5 minutes. A
  macOS notification fires when it becomes unavailable and when it recovers. Rows recorded
  as `unavailable` are not judged again later, so a burst of 429s costs those verdicts.
- It also watches the responder, which can't report its own death: when
  `responder.heartbeat` goes stale (older than 90 s, missing after it was seen, or garbage),
  a macOS notification (and a NudgeHound `suspicious` dog, if configured) fires once, and
  again ("responder recovered") when it is back. `shadow-judge.status` carries
  `responder`: `ok`, `stale` with `since`, or `absent` (never seen: not installed, no alert).
  Keep both jobs running before unattended sessions move to `blocking`.
- The owner-policy paragraph in the prompt comes from
  `/Library/Application Support/Phlegyas/judge-owner-policy.txt` when that file is
  root-owned and not group/other-writable; otherwise a generic default is used.
- Run it under launchd with `fnox exec --only ANTHROPIC_API_KEY`: see
  `deploy/shadow-judge.plist.example`. Without `--only`, fnox also hands over every other secret
  it finds in that folder, its parents and your global config. After installing a new runtime, restart it with
  `launchctl kickstart -k gui/$(id -u)/io.phlegyas.shadow-judge`.

## NudgeHound alerts (optional)

NudgeHound drops a dog on screen when a human is needed.
Set `PHLEGYAS_NUDGEHOUND_DIR` to its drop folder,
`~/Library/Application Support/NudgeHound/drop`. Unset, nothing happens.

- A pending approval sends `attention` at `high` with the `door` pose, its request id as
  `id` and the first 8 characters in the message; a judge outage sends `suspicious` at
  `normal`. Nothing sends `critical` yet.
- When the approval is answered (human, supervisor, responder, timeout) or expires, a
  `{"recall": "<id>"}` file sends that dog away, or drops it if it is still queued. Names
  start with the time in milliseconds, so a recall sorts after its nudge.
- Set the variable where the responder, the shadow judge and the MCP server get their
  environment (the `EnvironmentVariables` of their launchd plists, the MCP server's `env`).
- Leave it out of the guard's managed settings. The guard runs in the agent's environment,
  so an agent could set it there; for that reason the guard's blocking hook writes only when
  the variable names NudgeHound's default drop folder (home taken from the account
  database, not `$HOME`), and ignores any other folder.
- Files are `0600` JSON, written as `<name>.json.tmp` and renamed in place, relative to the
  folder opened without following links. A symlinked folder is refused.

## Launcher contract

Managed settings run:

```sh
/bin/dash -c 'L="/Library/Application Support/Phlegyas/libexec/phlegyas-guard.sh";
  [ -f "$L" ] || { echo "phlegyas: guard launcher missing; failing closed" >&2; exit 2; };
  exec /bin/dash "$L"'
```

`phlegyas-guard.sh` then:
- resolves `runtime/current`, which must be a release directly under `runtime/releases/`
- requires an executable `bin/python`
- requires the Phlegyas folder, `runtime/`, `releases/`, the release, and its `bin/` and `python/`
  to be owned by root and not writable by group or others
- requires the same of every folder above Phlegyas, up to `/`: whoever can write one of them can
  rename what's below and put another runtime in its place
- requires that none of those folders has an access control list, which can grant write access
  that the mode bits don't show (checked with `/bin/ls -lde`)
- then runs `bin/python -I -m phlegyas.guard`

Every failure exits **2**, with its own message:

| Message | Meaning |
|---|---|
| `guard launcher missing` | `libexec/phlegyas-guard.sh` isn't installed |
| `guard runtime missing` | no `runtime/current`, it dangles, or there's no executable `bin/python` |
| `guard runtime is not a release under …` | `current` points somewhere other than one release folder |
| `guard runtime is not root-owned or is writable by others (…)` | ownership or permissions changed, on the runtime or a folder above it; reinstall with `install-runtime.sh`, or fix the named folder |
| `guard runtime has an access control list` | one of those folders has an ACL; list them with `ls -lde`, remove with `sudo chmod -N <folder>` |

- There's no fallback to a runtime in your home folder, and no environment variable changes
  the paths.
- `/bin/dash`, `/usr/bin/stat` and `/bin/ls` are on the sealed system volume.
- It uses `dash`, not `/bin/sh`. `/bin/sh` is bash, which imports functions exported in the
  environment (`BASH_FUNC_read%%=...`), and one named `read`, `cd` or `pwd` could skip or redirect
  the checks. `dash` imports none. Starting it, like any SIP-protected binary, also drops `DYLD_*`
  variables, so they never reach the runtime's python.
- A missing runtime exits **2**, which means block. A missing interpreter would give 127, which
  is non-blocking by default. With `onFailure: "block"`, it blocks too.
- `-I` ignores `PYTHONPATH`, the user site and the cwd.
- The guard exits only 0 or 2. `onFailure: "block"` covers crashes, kills and timeouts (verified
  on Claude Code 2.1.341; pinned-managed-commands DESIGN Q1). It needs Claude Code 2.1.295 or later;
  older versions ignore it and let a failed guard's call through.
- `timeout` is in **seconds**: 240 is `human_timeout + supervisor_timeout + 60` under the default
  policy. **If you raise the policy timeouts or set `responder_timeout_seconds`, raise this to
  match.** Otherwise Claude Code kills
  the guard mid-wait, and `onFailure: "block"` turns that into a denial.

## agy (Antigravity CLI)

agy has its own hook system and does not read Claude Code's settings. Gemini CLI's `BeforeTool`
hooks in `~/.gemini/settings.json` are not agy's either. `phlegyas.agy_guard` adapts phlegyas to
agy's `PreToolUse` contract, and runs from the same root-owned runtime as the guard.
agy's `hooks.json` is in your home folder, though, so a process running as you can still edit
or remove the hook. agy gets the guard's checks, but not its tamper resistance.

**What it decides.** It only ever tightens agy's own permissions:

| phlegyas finding | agy decision | Effect |
|---|---|---|
| Tier 1 match | `deny` | Refused, with the reason shown |
| Names a credential file or secret variable | `force_ask`, or `deny` in a headless run | Always prompts, even for allowlisted commands like `cat` |
| Gated action (merge, delete, ruleset write) in `enforce` | `force_ask`, or `deny` in a headless run | Always prompts. No standing rule covers it. In `log` mode only the log line gets `gated_action` |
| Anything else | `ask` | agy's own allowlist and prompts decide, as before |
| Unreadable input or an internal error | `deny` | Fails closed |

It never answers `allow`. Tier 2 would approve edits to any non-sensitive absolute path, curl GETs
and package installs, and an `allow` would override agy's own prompts, including those for files
outside the workspace.

**Tools checked.** `read_file`, `run_command`, `write_file` and `edit_file` (agy 1.5.22). Listing,
grep and find arrive as `run_command`. Other tools (MCP, browser, web) are not matched and behave
as before.

**Install** (after a runtime release that includes `phlegyas.agy_guard`):

```sh
deploy/install-agy-hook.sh --dry-run          # show the merged file
deploy/install-agy-hook.sh                    # install
deploy/install-agy-hook.sh --remove-gemini-cli-hook   # also drop the dead Gemini CLI hook
```

The script adds a named hook `phlegyas` to `~/.gemini/config/hooks.json`, agy's global hooks file.
It keeps the other named hooks, writes a timestamped backup and preserves the file mode. Running it
again replaces the `phlegyas` entry. agy 1.6.5 was seen to reload the file between turns; restart
running sessions anyway to be sure.

**Limits.**
- `~/.gemini/config/hooks.json` is user-writable, and agy reloads it between turns. Tier 1 denies an
  agent's edits to it, to agy's `config.json` and `settings.json`, and to a workspace's
  `.agents/hooks.json` (see [Agent settings files](#agent-settings-files)). That stops the direct
  routes, not every program an agent could run as you.
- A session started with `--dangerously-skip-permissions` treats `ask` as yes. Seen with agy 1.6.5:
  `deny` still blocks, and `force_ask` still prompts in an interactive session. With `agy -p` and
  that flag, agy ignores `force_ask` and runs the call. So the guard answers `deny` instead when
  nobody can answer: when the nearest `agy` among its parent processes has a print mode flag (`-p`,
  `--print`, `--prompt`, `--input-format` or `--output-format`), when it finds no `agy` there, or
  when the environment marks the run as unattended. `guard.jsonl` records what it found in
  `headless`.
- Blocking delegation (supervisor or human approval through the queue) is not wired for agy:
  `agy -p` is not detected as non-interactive.
- The command runs under `/bin/dash`, whatever shell agy uses. Starting it, a SIP-protected
  binary, drops `DYLD_*` variables, which the runtime's ad-hoc signed python would otherwise honour.
- **agy runs the call when a hook fails** (agy 1.6.5, seen with a non-zero exit, empty or invalid
  output, an unknown decision, a timeout and a missing command; 1.5.22 refused a non-zero exit). So the hook command answers for the guard: it prints a `deny` if the runtime is missing, or if
  the guard exits non-zero, prints anything but a decision, or takes over 20 seconds
  (`/usr/bin/perl` keeps the time and kills the guard with anything it started; agy's own limit is
  30). Hooks installed before this change lack
  it: run `deploy/install-agy-hook.sh` again.

### Agent settings files

Tier 1 denies agent writes to the files that decide which hooks and permissions apply, for agy and
Claude Code alike:

- `~/.claude/settings.json` and `~/.claude/settings.local.json`
- `hooks.json`, `config.json` and `mcp_config.json` in `~/.gemini/config`, and
  `~/.gemini/antigravity-cli/settings.json`
- the folders `skills`, `rules` and `plugins` in `~/.gemini/config`, and `~/.gemini/skills`, as for
  `~/.claude/skills`, `~/.claude/hooks` and `~/.agents/skills`
- `.agents/hooks.json` in any folder, and the same in `.agent`, `_agents` and `_agent`

Reading and copying them stays allowed. To change one, let the agent write the new version to
another file, read it, and copy it into place yourself; in Claude Code, `! cp draft.json
~/.claude/settings.json` does it from the session. A project's own `.claude/settings.json` isn't
covered.
