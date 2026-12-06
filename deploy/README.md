# Deploying the phlegyas guard

The guard is the `PreToolUse` hook that runs Tier 1, Tier 2 and (in blocking mode) the signed
approval chain on every tool call. It runs from a **pinned runtime** rather than from a repo
checkout, and it is registered in **managed settings** so agents can't edit the hook entry or
switch it off.

The runtime itself is user-writable, so a same-user agent that deliberately patches it is **not**
stopped. The pinned runtime defends against drift, checkouts and a missing volume. See DESIGN §1,
"What it does not guarantee".

| File | Purpose |
|---|---|
| `../scripts/release-runtime.sh` | Builds the runtime from a git commit, smoke-tests it, switches `current` |
| `managed-settings.example.json` | The managed-settings stanza: fail-closed launcher, `onFailure: "block"`, `allowManagedHooksOnly` |
| `phlegyas-guard.sh` | The same launcher as a file, for registering the hook in user settings instead |

Every step below is done by a human. An agent should never run them.

## 1. Build the runtime

```sh
scripts/release-runtime.sh <git-ref>        # e.g. a release tag, or main
```

- It builds from the **commit**, using `git archive`, never from the working tree. It does a
  non-editable install into a fresh venv at
  `~/Library/Application Support/phlegyas/runtime/releases/<version>-<sha>/`.
- It smoke-tests the release before switching anything: the package imports from inside the
  release, `python -I -m phlegyas.guard --self-test` passes, a dangerous sample exits 2 and a
  safe sample exits 0.
- It then points `current` at the release with an atomic rename.
- Set `PHLEGYAS_BASE_PYTHON` to choose the interpreter (3.11 or later).

**Upgrading** means running the script again with a new ref. Editing or checking out the repo
changes nothing live.

**Rollback:** run `scripts/release-runtime.sh <previous-ref>`. An existing release is only
re-tested and re-pointed, not rebuilt.

**Python upgrades:** the venv links to its base interpreter. If that interpreter is removed or
replaced (for example `brew upgrade python`), the launcher finds no runtime and **blocks every
tool call** in every session. Re-run the release script after upgrading Python.

## 2. Install the policy (root)

Put `policy.json` in `/Library/Application Support/Phlegyas/`. The file must be 0644 and the
directory 0755, both owned by root. Anything else is treated as absent, and compiled-in defaults
are used. See DESIGN §3 for the schema.

### Optional: trusted scripts (root)

Scripts in `trusted-scripts.json` in the same directory skip Tier 3 when run as a single plain
command. `phlegyas-trust` prints the store; install it the same way (root, 0644). See CLAUDE.md,
"Script Trust Store". Pin every file a trusted script sources or runs with `--with`.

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

### What `allowManagedHooksOnly` turns off

`allowManagedHooksOnly: true` makes the guard the only `PreToolUse` hook. Matching hooks run in
parallel, and any of them could rewrite the tool input after the guard has hashed it.

It turns off **every** user, project, local, agent-frontmatter and non-forced plugin hook, **for
every event**, not just `PreToolUse`. That includes `SessionStart`, `Stop`, `PostToolUse`,
`UserPromptSubmit` and the rest.

Before installing:

- List every hook in `~/.claude/settings.json`, in project `.claude/settings*.json` files and in
  installed plugins (`~/.claude/plugins/cache/*/*/*/hooks/hooks.json`).
- Move the ones you still want into managed settings, **except** hooks that rewrite the tool
  input (`updatedInput`). Such a hook runs in parallel with the guard and can change what
  actually runs after the guard judged it; that is exactly what `allowManagedHooksOnly` prevents.
  Replace those some other way, such as a wrapper command outside hooks.
- Pay particular attention to other **guard** hooks, such as hooks that stop pushes to main or
  intercept git. They stop running silently.

## 4. Restart sessions

Settings hot-reload, but restart running sessions so none of them keeps an older hook set.

## Launcher contract

```sh
/bin/sh -c 'R="$HOME/Library/Application Support/phlegyas/runtime/current/bin/python";
  [ -x "$R" ] || { echo "phlegyas: guard runtime missing; failing closed" >&2; exit 2; };
  exec "$R" -I -m phlegyas.guard'
```

- `/bin/sh` is on the sealed system volume.
- A missing runtime exits **2**, which means block. A missing interpreter would give 127, which
  is non-blocking.
- `-I` ignores `PYTHONPATH`, the user site and the cwd.
- The guard exits only 0 or 2. `onFailure: "block"` covers crashes and timeouts.
- `timeout` is in **seconds**: 240 is `human_timeout + supervisor_timeout + 60` under the default
  policy. **If you raise the policy timeouts, raise this to match.** Otherwise Claude Code kills
  the guard mid-wait, and `onFailure: "block"` turns that into a denial.
