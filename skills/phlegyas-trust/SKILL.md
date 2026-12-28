---
name: phlegyas-trust
description: Pin a script in the phlegyas Tier 2.5 trust store so a plain invocation of it skips AI or human review, and manage existing pins (list, verify, revoke, re-pin after an edit). Explains what qualifies, generates the new store with phlegyas-trust, and hands the root install to a human. Use when someone says "trust this script", "pin this script in phlegyas", "stop prompting for my deploy script", "phlegyas-trust --verify fails" or "revoke a trusted script".
---

# Pin a script in the trust store (Tier 2.5)

## Ground rules

- **Human-only steps.** The agent prepares, explains and verifies. A human runs every `sudo` command and every deploy or install step (`scripts/release-runtime.sh`, `deploy/install-agy-hook.sh`, installing the policy, managed settings or trust store), plus merges and tag pushes. Give each one as a `! <command>` line for the human to type into the Claude Code prompt; if `sudo` cannot prompt for a password there, they run it in a terminal. Every step below marked `!` is done by a human. An agent should never run them.
- **Never work around a Tier 1 block**: no splitting strings, encoding, renaming, aliases, wrapper scripts or other indirection. Never edit hook settings, `policy.json` or the trust store to weaken the guard.
- **Never print secret values.** If a script embeds a secret, say that it does and where, not what it is.

Throughout, `R="/Library/Application Support/Phlegyas/runtime/current/bin"` (the root-owned runtime the guard runs). Use `$R/phlegyas-trust` so the CLI matches the guard's version. The store is `/Library/Application Support/Phlegyas/trusted-scripts.json`; the code is `phlegyas/tier2_5_trust.py`.

## What qualifies

A call is trusted only if **all** of these hold:

- It is a **single plain invocation**: an absolute path or an unquoted `~/` path, optionally after `/bin/bash` or `/bin/sh` (not bare `bash`), then arguments.
- It has no `;`, `&&`, `||`, `|`, `&`, redirect, subshell, `$(…)`, `${…}`, `$[…]`, `$'…'`, backtick or newline anywhere, **even inside quotes**.
- The path is canonical: no relative path, no `..`, no symlink in any component. Pins are stored by real path, so invoke the script by that same path.
- The script and every pinned dependency are regular files of 1 MiB or less, and still hash to the pinned SHA-256.
- Tier 1 still runs first. A trusted script never bypasses a dangerous-pattern block.

Do **not** pin:

- scripts that run or `eval` their arguments, or any general-purpose wrapper (that would trust everything);
- interpreters or shells themselves;
- a script an agent wrote or changed in this session, until a human has read it.

Residual risk to state plainly: binaries the script executes are not pinned, and an edit raced between the hash check and execution is not caught.

## Pin a script

1. **Review.** Read the script and every file it sources or runs. Summarise for the human what it does, what it touches and what it runs. List the files to pin with `--with`.
2. **Canonical paths.** Check that the path you will invoke is the real one:
   ```sh
   python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' /abs/path/script.sh
   ```
3. **Generate the new store.** This only prints; it never writes the installed store. The agent may run it.
   ```sh
   "$R/phlegyas-trust" /abs/path/script.sh --with /abs/path/lib.sh --note "why this is trusted" > /tmp/trusted.json
   ```
   The output is the **complete** new store: the installed entries plus this one. If stderr says `Warning: ... (starting from an empty store)` while a store is installed, **stop**: installing this file would wipe every other pin. Find out why the installed store was unreadable first.
4. **Show the human** the stderr summary (path and hash, each pinned dependency) and the current pins (`"$R/phlegyas-trust" --list`).
5. **Human reads, then installs** it. The first copy puts the agent's draft where no agent can change it, so what the human reads is what gets installed.
   ```
   ! sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas" "/Library/Application Support/Phlegyas/incoming"
   ! sudo install -o root -g wheel -m 644 /tmp/trusted.json "/Library/Application Support/Phlegyas/incoming/trusted-scripts.json"
   ! "/Library/Application Support/Phlegyas/runtime/current/bin/phlegyas-trust" --list --store "/Library/Application Support/Phlegyas/incoming/trusted-scripts.json"
   ! sudo install -o root -g wheel -m 644 "/Library/Application Support/Phlegyas/incoming/trusted-scripts.json" "/Library/Application Support/Phlegyas/trusted-scripts.json"
   ```
6. **Verify.**
   ```sh
   "$R/phlegyas-trust" --list
   "$R/phlegyas-trust" --verify      # All N trusted script(s) verified.
   ```
   To confirm the guard will match a specific call, use the reproduction step in the `phlegyas-triage` skill and check that `tier2.5` prints `(True, ...)`.

## Re-pin after an edit

`--verify` prints `HASH CHANGED` (or `MISSING`) for a script or a dependency, and the guard stops trusting it. Then:

1. Review the change (`git diff` or `git log -p` on the script and its dependencies). Pinning again approves the new content.
2. Generate again with **every** `--with` flag. A re-pin replaces the whole entry, so a dependency left out is dropped.
3. The human reads and installs it as in step 5, then verify.

## Revoke

```sh
"$R/phlegyas-trust" --revoke /abs/path/script.sh > /tmp/trusted.json
```

Check the same empty-store warning, then the human reads and installs `/tmp/trusted.json` as in step 5.

## Reference

| Command | Effect |
|---|---|
| `phlegyas-trust PATH [--with DEP]... [--note TEXT]` | print the store with PATH pinned |
| `phlegyas-trust --list` | list pins, hashes, notes and dependencies |
| `phlegyas-trust --verify` | re-hash every pin; exit 1 on any problem |
| `phlegyas-trust --revoke PATH` | print the store without PATH |
| `--store PATH` | read another store instead of the installed one (never written) |

The store's rules (root-owned, file 0644, directory 0755, not a symlink) are the same as for `policy.json`. Anything else makes the guard treat it as empty.
