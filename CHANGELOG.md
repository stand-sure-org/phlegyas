# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **The guard notices when an agent approves a pull request as you.** An agent that uses your `gh` login can meet a rule that asks for a human review. The new gated class `pr_approve` covers approving or dismissing a review through `gh`, the API or an MCP tool, and the comments that Claude Approvals obeys as yours (`@claude approve`, `@claude approvals resolve`). It starts on `log`, so nothing new is asked or denied. See deploy/README.md for what it can't see.

### Upgrading

- **If your policy has `"gated_actions": "enforce"`, this class is enforced from the upgrade on**, like every class you don't name. To only log it, set `"pr_approve": "log"` in `gated_actions_by_class`.
- **Name `pr_approve` in the policy only after the new runtime is installed**, and take it out before a rollback. An older runtime ignores a whole policy that names it, including everything you enforce.

### Fixed

- **The weekly review example has no path to fill in.** `deploy/tune-weekly.plist.example` had a `USER` placeholder in its log paths, and a job loaded with it unchanged never wrote a report. It now writes to your own log folder by itself. If you loaded the old one, copy the new one and load it again. It also creates the log folder if it's missing.

## [0.16.1] - 2027-01-02

### Fixed

- **`phlegyas-tune` is in the installed runtime.** 0.16.0 left it out of `runtime/current/bin`, so the commands in deploy/README.md and the `phlegyas-tune` skill failed there. On 0.16.0, run `runtime/current/bin/python -I -m phlegyas.tune` instead. The weekly review example already does.

### Upgrading from 0.16.0

- **Build and install the new runtime** (`uvx --from phlegyas@0.16.1 phlegyas-setup --ref 0.16.1` or deploy/README.md). The guard itself hasn't changed.

## [0.16.0] - 2027-01-02

**See what enforcing a check would change before you turn it on.** `phlegyas-tune` reads the guard's own log, and drafts tighter settings once you decide. What the guard allows, asks or denies hasn't changed.

### Added

- **`phlegyas-tune report` tells you what enforcing a check would change.** It reads your own `guard.jsonl` (or files you name, or stdin) and counts, for each gated class and for sessions that skip approvals, the calls `enforce` would have asked about or denied. It also lists your Tier 1 denials with guesses at the false alarms, `safe_bash` rules that allow more than reading, and rules and pins that the log never shows in use. It only reads, and prints text from the log only with `--examples`.
- **`phlegyas-tune draft` prints a tighter settings file for you to install.** `draft policy --enforce CLASS` and `--enforce-skipped` raise checks to `enforce`; `draft safe-patterns --remove RULE` takes out a rule that approves calls. It starts from the installed file, keeps everything else, and prints the `sudo` steps. It can't loosen anything and never reads the log.
- **A `phlegyas-tune` skill** has a coding agent run the report, explain it and ask what you want to tighten. It drafts only what you choose, and you install it.
- **A weekly review.** `deploy/tune-weekly.plist.example` is a launchd job that adds `phlegyas-tune report --days 7` to a file every Monday. It only reports.
- **`guard.jsonl` records the session's permission mode.** `permission_mode` is on every Claude Code line, not only on calls that `skipped_approvals` would stop, so you can see how your sessions really run before you set it to `enforce`.
- **`guard.jsonl` records every gated class.** `gated_action` had only `class`, the first one found, so a repository delete chained to a merge looked like a merge. `classes` lists them all. What gets asked or denied hasn't changed: `enforce` always looked at every class.

### Changed

- **The responder and shadow judge examples ask fnox for one secret.** `deploy/responder.plist.example` and `deploy/shadow-judge.plist.example` now run `fnox exec --only ANTHROPIC_API_KEY`. Plain `fnox exec` gave both services every secret fnox could see. An installed copy keeps the old command until you edit it and load it again (`launchctl bootout`, then `bootstrap`).

### Upgrading from 0.15.0

- **Upgrading the package doesn't update a root-owned guard.** Build and install the new runtime (`uvx --from phlegyas@0.16.0 phlegyas-setup --ref 0.16.0` or deploy/README.md), then restart `io.phlegyas.shadow-judge` and `io.phlegyas.responder` if you run them. The root-owned scripts haven't changed since 0.13.0, and the agy hook hasn't changed since 0.15.0.
- **Your settings files stay valid.** Nothing needs editing. `permission_mode` and `classes` appear only on log lines written after the upgrade; `phlegyas-tune report` copes with older lines.

## [0.15.0] - 2026-12-30

**Security release for agy users. agy 1.6.5 runs a tool call when a hook fails, so upgrade the runtime and run `deploy/install-agy-hook.sh` again.** Agents can also no longer edit the settings files that control them, in agy or Claude Code.

### Security

- **The agy hook answers `deny` when the guard fails.** agy 1.6.5 runs the tool call when a hook exits non-zero (1.5.22 refused it), so a crashed or stalled guard would have let the call through. The command in `deploy/agy-hooks.json` now prints a `deny` itself if the guard dies, prints anything but a decision or takes over 20 seconds. **Run `deploy/install-agy-hook.sh` again to get it;** a new runtime alone doesn't change the installed hook.
- **The agy guard denies instead of asking when nobody can answer.** With `agy -p` and `--dangerously-skip-permissions`, agy 1.6.5 ignores a hook's `force_ask` and runs the call, reads of credential files included. The guard now looks for a print mode flag (`-p`, `--print`, `--prompt`, `--input-format` or `--output-format`) on the agy that started it, and answers `deny` there.
- **Agents can't edit the settings that control them.** Tier 1 now denies writes to `~/.claude/settings.json`, `~/.claude/settings.local.json`, agy's `hooks.json`, `config.json` and `mcp_config.json` in `~/.gemini/config`, its `skills`, `rules` and `plugins` folders there, `~/.gemini/skills`, `~/.gemini/antigravity-cli/settings.json`, and any workspace `hooks.json` that agy loads (in `.agents`, `.agent`, `_agents` or `_agent`). agy reloads its hooks between turns, so a session that skips approvals could edit that file and lose the guard on its next turn. Renaming or deleting a folder that holds a protected file is denied too, and so are copying a file into such a folder under a protected name and `git clone` into a protected folder. Reading them stays allowed, and the message tells the agent to prepare a draft and give you the command.

### Added

- **`guard.jsonl` records agy's root conversation.** `root_session_id` is the conversation a subagent belongs to; `session_id` stays the subagent's own.

### Fixed

- **`start-mcp-server.sh` runs the server in the caller's folder.** It used to stay in the phlegyas checkout, which the server then took for the project: writes in the caller's own project went to Tier 3, and writes into the checkout passed Tier 2 from any project. The audit log still goes to the checkout unless `AUDIT_LOG_FILE` is an absolute path. The guard hook doesn't use this script.
- **`start-mcp-server.sh` gives the server only the environment it needs.** The server used to get everything in the caller's shell and in fnox, unrelated secrets included. It now gets the names on a list in the script, plus `PHLEGYAS_*` and `LC_*`. A test finds the names in the server's code and fails if the list misses one.

### Upgrading from 0.14.0

- **agy: reinstall the hook.** From a checkout of 0.15.0, run `deploy/install-agy-hook.sh`, then restart agy sessions. A new runtime alone leaves the old hook command in place.
- **Upgrading the package doesn't update a root-owned guard.** Build and install the new runtime (`uvx --from phlegyas@0.15.0 phlegyas-setup --ref 0.15.0` or deploy/README.md), then restart `io.phlegyas.shadow-judge` and `io.phlegyas.responder` if you run them. The root-owned scripts haven't changed since 0.13.0.
- **Agents can't change their settings for you any more.** They prepare a draft and give you a command to copy it into place. In Claude Code, `! cp draft.json ~/.claude/settings.json` runs it from the session.

## [0.14.0] - 2026-12-29

**The guard can now stop unclear calls in Claude Code sessions that skip approvals. It only records them until you set `"skipped_approvals": "enforce"`.**

### Added

- **The guard notices sessions that skip Claude Code's approvals.** In advisory mode an unclear call is left to Claude Code's own prompt, and a session in `bypassPermissions` mode has none, so the call simply ran, reads of credential files included. With `"skipped_approvals": "enforce"` in `policy.json`, the guard asks about such calls in interactive sessions and denies them in unattended ones. The default, `"log"`, changes no decision: `guard.jsonl` records `approvals_skipped` with what `enforce` would do. Plan mode is treated the same way, because a session that can bypass permissions also skips the prompt in plan mode and doesn't say so; with `enforce`, expect more questions in ordinary plan mode. agy sessions are not covered yet.

### Upgrading from 0.13.0

- **Upgrading the package doesn't update a root-owned guard.** Build and install the new runtime (`uvx --from phlegyas@0.14.0 phlegyas-setup --ref 0.14.0` or deploy/README.md), then restart `io.phlegyas.shadow-judge` and `io.phlegyas.responder` if you run them. The root-owned scripts haven't changed since 0.13.0.
- **No decision changes until you turn it on.** To see what `enforce` would stop, look for `approvals_skipped` in `guard.jsonl` for a while first.
- **Before you set `enforce`,** add the MCP tools that unattended agents need, such as one that asks you a question, to `safe_tools` in `safe-patterns.json`. Otherwise those calls are denied in sessions that skip approvals.

## [0.13.0] - 2026-12-28

**A security-hardening release. Read "Upgrading from 0.12.1" first: the root-owned scripts changed, settings in `.env` are no longer read, and some audit labels changed.**

### Security

- **`install-runtime.sh` keeps its copy private until it is locked down and checked,** and takes `--expect` with the hashes of the build. `phlegyas-setup` passes them, so a build that changed after it was made is refused before anything is put in place, not reported afterwards.
- **Files an agent drafts are reviewed where it can't change them.** `phlegyas-trust`, `phlegyas-rules`, the skills and the docs now have you copy a draft into the root-owned `incoming` folder, read that copy and install that copy. The printed review step runs the root-owned `phlegyas-trust` by its full path, or `/bin/cat -v` if no runtime is installed.
- **`phlegyas-trust --list` shows everything in the store,** standing rules included, and escapes control characters. With `--store` it says when the file can't be read.
- **Tier 3 never approves a call it saw only part of.** Input over 4,000 characters is cut before the AI sees it. Such a call can still be denied, but no longer approved: `validate_operation` leaves it pending for a human (a supervisor agent can't approve it), and `permissions__approve` denies it, with or without Slack. **Expect this for long `Write` calls and heredocs in `claude -p` runs** that Tier 2 doesn't approve. The start of a long value is no longer dropped from what the AI sees.
- **Slack requests show the whole call or can't be approved.** The command or file path comes first, up to 2,900 characters are shown (it was 500), and all text appears as written, without formatting. A longer call is posted without buttons, and `permissions__approve` denies it at once instead of waiting. Secrets phlegyas recognises are shown as `***REDACTED***`. If a hidden part could contain a command (`TOKEN=$(…)`), the call can't be approved in Slack either.
- **Gated actions read a `gh` call the way `gh` does.** Grouped and attached flags (`-iX DELETE`, `-R=o/n`), repeated flags, `:owner/:repo` placeholders, continued lines, `curl --request` and `curl -d` are now recognised, and so are calls through a shell tool aliased to Bash. Finding them no longer slows down on very long commands.
- **A standing rule covers a merge only when the guard can tell its target.** The `gh api` endpoint must be the merge path and nothing else, and a repository that can't be read is no longer treated as "none given". A merge that names no repository needs `origin` to be the only remote, with no `GH_REPO`, no other `gh repo set-default` and no config includes. With `GH_HOST` set to another host, nothing is covered. An `origin` with more than one URL counts as no repository; the last URL was used before, but `gh` uses the first. The guard then logs a `gated_action_target_unknown` note.
- **The shadow judge's trusted facts hold only phlegyas's own labels.** File, program and folder names from the command were in that block too; they now appear only in the untrusted input. The judge still changes no decision. Its verdicts before and after this change aren't strictly comparable, because its prompt changed.
- **From a `.env` file, only `ANTHROPIC_API_KEY` is read.** With phlegyas installed in a project's virtual environment, that file is the project's own, and its settings could change thresholds, the judge's address or the Slack channel. **If you kept Slack tokens, `CLAUDE_MODEL`, thresholds or other settings in `.env`, move them to the MCP server's environment.** The server's log names the settings it ignores.
- **An answered approval request can't be answered again.** `supervisor_approve` could act on a request's file after a human had denied it. When phlegyas's tools or its responder answer at the same moment, only the first answer counts. The file must now be for that request and still pending, its id must be a plain name, and a `critical` label in it is kept, so a supervisor can't approve it.
- **The by-hand install steps in `deploy/README.md` now compare the root-owned scripts with the release** before you run them.

**Install the root-owned scripts again** with this release: `install-runtime.sh` changed. `phlegyas-setup` prints the commands.

### Added

- **`guard.jsonl` and `judge.jsonl` record the `session_id`** (agy's `conversationId`), so their lines can be joined with other tools' logs.

### Changed

- **The guard's log no longer says a human approved a call when it can't know.** In blocking mode, an approval without a valid signature is logged as `tier3_unsigned_approved`, with the name from the queue file in `claimed_by`. Before, it was `tier3_human_approved`, `tier3_supervisor_approved` or `tier3_responder_approved`. Only a human's approval can be signed today, so supervisor and responder approvals always get the new tier. An unsigned denial keeps its tier and also gets `claimed_by`. **If you filter `guard.jsonl` on those tiers, update the filter.** What gets approved hasn't changed.
- **The MCP server's `audit.jsonl` doesn't vouch for an approver either.** An approval through `submit_approval` or `supervisor_approve` is now `tier3_unsigned_approved`, with the name the caller gave in `claimed_by`. It was `tier3_needs_human_human_approved` or `tier3_supervisor_approved`: **update anything that filters on those.** Denials keep their labels and get `claimed_by` too.
- **`phlegyas-setup` says when approvals aren't signed.** With a blocking policy and `require_signed_decisions` below `enforce`, any process running as you can approve a waiting call, the agent included.

### Fixed

- **A standing rule can cover a plain `gh pr merge 5`.** When the command named no repository, a rule written like the example never matched, even where the guard knew the target. Rules now get that target. **This makes more merges coverable** if you have pinned standing rules and set `gated_actions` to `enforce`; the conditions on when a target is known are above, under Security. No rule needs to change.
- **agy sessions get the gated-actions step.** Merges, deletes and ruleset writes made through agy are now recorded in `log` mode, and always prompt in `enforce` (`force_ask`, so agy's allowlist can't pass them). Before, they were neither. **If you are reviewing a log week, it has no agy merges in it.**
- **`phlegyas-setup --check` no longer reports the hand-back gate's hook** as an older or partial guard entry.

### Upgrading from 0.12.1

- **Upgrading the package doesn't update a root-owned guard.** Build and install the new runtime, and install the root-owned scripts again (`uvx --from phlegyas@0.13.0 phlegyas-setup --ref 0.13.0` or deploy/README.md). Then restart `io.phlegyas.shadow-judge` and `io.phlegyas.responder` if you run them.
- **Move settings out of `.env`,** except `ANTHROPIC_API_KEY`: Slack tokens, `CLAUDE_MODEL`, thresholds and the rest go in the MCP server's environment.
- **Update anything that filters on the old approval labels:** `tier3_needs_human_human_approved` and `tier3_supervisor_approved` in `audit.jsonl`, and unsigned approvals in `guard.jsonl`, are now `tier3_unsigned_approved`.
- **If you are collecting a `gated_actions` log week,** lines from before this release have no agy merges.

## [0.12.1] - 2026-12-27

**A security release: upgrade if you use trusted scripts or pinned binaries (`trusted-scripts.json`), or set the guard up with 0.12.0's `phlegyas-setup`.**

### Security

- **Trusted scripts and pinned binaries match more strictly.** Words are split the way a shell splits them, and a command with `${…}`, `$[…]` or `$'…'` never matches: it goes to Tier 3. Plain `$NAME` still works, except for a pinned binary with refused flags, where arguments may not hold `*?[]{}$`.
- **Tier 1 always answers quickly.** A command whose variables or loops expand very far is denied with a reason that says so, and long runs of git options no longer take exponential time.
- **Credential masking covers more forms:** `AWS_SECRET_ACCESS_KEY=…`, `api_key: …`, JSON, quoted values with spaces, `--password …`, and any field whose name is a credential's. In a quoted value that holds `;`, `&`, `|`, `<`, `>`, a backtick or `$(`, only the first word is masked, so that a command after it is never hidden from the log.
- **The guard's logs must be regular files.** Anything else, a symlink included, is skipped instead of waited for.

### Added

- **Hand-back gate (experiment, off until you add the hook).** `phlegyas.handback_gate` is a `PreToolUse` hook on `SubagentHandback`. In `shadow` mode a second model reads a general-purpose subagent's task, last actions and report, and writes one challenge, which is recorded and never sent. The report always goes through. It keeps masked texts for 30 days and calls a paid model once per subagent: see `deploy/README.md`. Don't use `live` mode, which sends challenges back: it is untested against a real refusal.

### Fixed

- **`phlegyas-setup` hashes the content it fetched, not the draft files on disk.** It also writes every draft as a new file, and says when the policy it offers isn't the default one.
- **The shadow judge no longer pays to judge `StructuredOutput`.** That is how a `claude -p --json-schema` run returns its answer, not an action. On one machine it was a third of the judge's spend.

### Upgrading from 0.12.0

- **Upgrading the package doesn't update a root-owned guard.** Build and install the new runtime (`uvx --from phlegyas@0.12.1 phlegyas-setup --ref 0.12.1` or deploy/README.md), then restart `io.phlegyas.shadow-judge` and `io.phlegyas.responder` if you run them.
- A trusted call that uses `${NAME}` now goes to Tier 3. Write `$NAME`, or the value.

## [0.12.0] - 2026-12-26

### Security

- **The Quick Start hook in the README never blocked anything.** The script it told you to paste into `~/.claude/hooks/phlegyas-guardrail.py` (since 2026-03-18) read `input` instead of `tool_input`, exited 1 (which Claude Code doesn't treat as a block), and let calls through when phlegyas couldn't be imported. **If you use it, replace it** with the hook in the README, which runs the real guard and blocks if the guard can't start. The example in `examples/cygnus-spawn-contract.md` used the same script and is fixed too. The guard installed through `deploy/README.md` was never affected. The documented hooks are now tested.

### Added

- **`phlegyas-setup`: guided install of the root-owned guard on macOS.** `uvx --from phlegyas phlegyas-setup` builds and tests the guard, drafts the policy, and prints the `sudo` commands left to run; run it again until it says the guard is on. It never runs `sudo`. It prints the settings step only once the installed guard has blocked a dangerous sample, lists the hooks and status line that will stop working first, and adds its own `managed-settings.d/50-phlegyas.json` instead of editing your settings. `--check` inspects any install, including ones made by hand, and exits 1 on a problem. `--ref` moves to another release.
- **Ask-gate capture (optional, off until you add the hook).** `phlegyas.askgate_publish` is a Stop hook. When a session ends its turn with what looks like a question, it writes `~/.claude/ask-gate/<request_id>.json` (0600, folder 0700) with the masked question, its hash and the session's role. It only observes: it always exits 0 and prints nothing. It skips sessions paused on background tasks or crons, and stops at 2,000 files. Nothing reads the events yet; the detector and judge come next. See "Ask-gate capture" in deploy/README.md.
- **More gated actions, a mode per class.** `gh pr merge --admin` (never coverable; also counts as a merge, so it can't escape an enforced merge), `gh repo delete` and repo DELETEs, other `gh api` DELETEs, and ruleset writes (including `-f` without `-X`, and GraphQL ruleset mutations). New policy key `gated_actions_by_class` (for example `{"merge": "enforce"}`); `gated_actions` stays the default. Older runtimes ignore the key, so rollback is safe. Log lines gain `class`.
- **Alert when the responder dies.** The shadow judge watches `responder.heartbeat` on every pass and notifies once when it goes stale (older than 90 s, or missing after it was seen) and once when it recovers, with a NudgeHound `suspicious` dog if configured. `shadow-judge.status` gains `responder` (`ok`, `stale` with `since`, `absent`). A responder that was never installed stays quiet. This is the alert unattended `blocking` waits on.
- **Optional NudgeHound alerts.** Set `PHLEGYAS_NUDGEHOUND_DIR` to NudgeHound's drop folder (`~/Library/Application Support/NudgeHound/drop`) and a dog joins the existing notifications. A pending approval sends `attention` at `high` with the `door` pose (pawing at a closed door), which gets through quiet hours. It carries the request id, and once the approval is answered, expires or the blocking hook returns, a `{"recall": "<id>"}` file sends the dog away. File names start with the time in milliseconds, since NudgeHound reads the folder in name order. The judge becoming unavailable sends `suspicious` at `normal`. Unset (the default), nothing changes. It never raises. Approvals nudge whether or not macOS notifications are on. Nudges from the guard (blocking hook) are written only to NudgeHound's own drop folder, since an agent can set the variable there; the folder is opened without following links and written relative to that descriptor.
- **Ask-gate standing rules, groundwork** (nothing consults them yet). The rules are written in Rego and compiled to Wasm with `opa build -t wasm`. They are pinned by SHA-256 in a new `standing_rules` section of the root-owned trust store. Only `policy.wasm` is pinned, never the bundle's Rego source.
  - `phlegyas-rules build` prints the store with the section added, for you to install with sudo. `show`, `check` and `remove` do what they say; `check --wasm` tries a build before you pin it.
  - Loading is strict. An unknown key, a wrong version, a hash mismatch or a module that needs a host built-in (`http.send` and the like) means "no rules", and a `standing_rules_invalid` note.
  - The always-escalate question classes (`deploy_or_restart`, `delete_data`, `leaves_machine`, `credentials_or_config`, `other`) are never covered, whatever a rule says.
  - `phlegyas.askgate.resolve_role` derives a session's role from facts the guard checks: the enclosing repository, its github.com `origin`, and the session kind. Environment claims can only narrow the kind to unattended.
  - Example rules: `examples/askgate-rules.rego`.
- **Gated actions (merges), `log` mode by default.** The new policy key `gated_actions` (`off`, `log` or `enforce`) checks merges (`gh pr merge`, the `pulls/<n>/merge` API, MCP merge tools) against the standing rules, in advisory mode too.
  - `log`, the default, changes nothing. It records `context.gated_action` in `guard.jsonl`, including what `enforce` would do.
  - `enforce` asks in interactive sessions, or denies in unattended ones, for any merge no rule covers.
  - Only a single plain `gh` call can be covered. See deploy/README.md.
- New dependency: `wasmtime` (Bytecode Alliance; Apache-2.0 WITH LLVM-exception). It is imported only when rules are evaluated, never on ordinary tool calls. Each evaluation runs with a fuel budget and capped memory.

### Fixed

- **Tier 1 missed force pushes and `git clean` in some spellings.** `git -C <dir> push --force`, a flag after the branch (`git push origin x --force`, `-uf`), `+branch` refspecs, `--mirror` and `git clean -xdf` got through. The check now reads git's real arguments, including inside `bash -c`, `$(...)` and through variables set earlier in the command.
- **Tier 1 no longer blocks an environment's name in notes and local reads.** `production` and `prod-` are ignored when every program in the command only reads local files (`ls`, `wc`, `grep` and the like), and in the text of a quoted heredoc that `cat` writes to a `.md` file the command doesn't name again. All other rules still see that text. An unquoted `grep production notes.md` used to be blocked on purpose and now passes.
- **Tier 1 no longer blocks "reproduction", or a local copy out of a folder named for an environment.** The word "reproduction" isn't an environment, and `2>&1` no longer makes a local read look like a write. `cp` and `mkdir` pass beside local reads when every path they write is spelled out (no variable, glob or dot-directory), is in a home folder, a temp folder or a mounted volume but not in `Library`, `Applications`, `bin` or another system folder, and doesn't contain "prod", and no `cp` source is a credential, `.env` or kubeconfig. A symlink already at the destination isn't seen. `scp`, `rsync`, `mv`, `aws s3 cp`, contexts, hosts and redirects into files are still blocked.
- The denial for switching to main now says how to start a branch instead.
- **The shadow judge no longer looks healthy while its API refuses every call.** A usage or billing limit, a bad key or rate limiting (see `is_unavailable`) is recorded as `unavailable` rather than `error`, and the API is asked again at most every 5 minutes, not once per row. `shadow-judge.status` in the log folder shows `ok` or `unavailable` with `since` and `error`, and a macOS notification fires when it becomes unavailable and when it recovers. Before this, the heartbeat stayed fresh while every verdict was an error.
- A failed write to `judge.jsonl` no longer skips saving the log offset, which made the judge judge (and pay for) the same lines again.
- `phlegyas-trust` keeps top-level sections of `trusted-scripts.json` that this runtime doesn't know (a later release may add one) when it prints the updated store. Before, it dropped them. They are never matched. Runtimes before this release still drop them, so use this release's CLI once such a section is installed.
- The example LaunchAgents set `WorkingDirectory` to the folder whose `fnox.toml` supplies `ANTHROPIC_API_KEY`.

### Upgrading from 0.11.0

- **If you use `~/.claude/hooks/phlegyas-guardrail.py` from the README, replace it now.** It never blocked anything. Remove the script and its settings entry, then follow the README's Quick Start.
- If you installed the root-owned guard, build and install the new runtime (`phlegyas-setup --ref 0.12.0` or deploy/README.md), then restart `io.phlegyas.shadow-judge` and `io.phlegyas.responder` if you run them.
- Gated actions start in `log` mode, which changes nothing but the log. Ask-gate capture and NudgeHound alerts are off until you turn them on.
- `phlegyas-setup` is new. Its last step turns off every hook that isn't in managed settings; it lists them first.

## [0.11.0] - 2026-12-18

### Added

- **Responder window** (`responder_timeout_seconds` in `policy.json`, default 0 = off): in blocking mode, an automatic responder may answer an unattended session's request before a human is notified. Skipped when its heartbeat is over 90 seconds old. See "Responder window" in `deploy/README.md`.
- **Responder** (`python -m phlegyas.responder`): answers requests inside that window. At this stage it approves every request it may answer and records the shadow judge's verdict, on the full masked input, in `judge.jsonl`. `deploy/responder.plist.example` runs it under launchd.
- Approval requests from the blocking hook record `context`: the call's `cwd`, `entrypoint`, `noninteractive` and `judged_as`.
- **Shadow judge** (`python -m phlegyas.shadow_judge`): follows `guard.jsonl` and records what a Tier 3 judge (Opus 5.5) would have decided for each unattended call that passed through in advisory mode, in `judge.jsonl`. It changes no decision. Cached by input, with a daily spend cap and a heartbeat file; `deploy/shadow-judge.plist.example` runs it under launchd. See "Shadow judge" in `deploy/README.md`.
- `guard.jsonl` lines record the approval mode the guard applied (`mode`), whether it took the session for an unattended one (`noninteractive`), and `CLAUDE_CODE_ENTRYPOINT` (`entrypoint`). They show which sessions a `blocking` `approval_mode_noninteractive` would hold before you turn it on.

### Fixed

- `guard.jsonl` named every blocking-mode answer `tier3_human_approved` or `tier3_human_denied`, including ones from the responder or a supervisor. The tier now names who answered: `tier3_responder_approved`, `tier3_supervisor_approved` and `tier3_supervisor_denied` join the two `tier3_human_*` labels, which remain for humans, timeouts and anything unrecognised. The name comes from the signed decision's signer, or else from the queue file's `decided_by`. That field is unsigned, so the label is a record, not proof.
- The shadow judge sees up to 40,000 characters of an input. The evaluator's 4,000-character cut, made back to the last line break, left almost nothing of a long one-line command. `clipped` now reports that cut too. The MCP server's Tier 3 limit is unchanged.

### Upgrading from 0.10.0

- Nothing changes until you opt in. `responder_timeout_seconds` defaults to 0, and the shadow judge and responder run only if you load their LaunchAgents.
- After installing the runtime, restart whichever of `io.phlegyas.shadow-judge` and `io.phlegyas.responder` you run (`launchctl kickstart -k gui/$(id -u)/<label>`). They run from the runtime folder.
- Turn the window on (`"responder_timeout_seconds": 30` in `policy.json`) only after the responder is running. The guard skips the window while the responder's heartbeat is missing or more than 90 seconds old. Keep supervisor + responder + human timeouts under the managed hook's `timeout`.
- A guard approval doesn't grant Claude Code's own permissions. In a `-p` session the call still needs an allow rule, or Claude Code refuses it.

## [0.10.0] - 2026-12-15

### Added

- **Pinned binaries: Tier 2.5 trusts a program by hash AND subcommand.** A `binaries` section in `trusted-scripts.json` pins a program by SHA-256 for listed subcommands only, and each subcommand can refuse flags. A call matches only when it runs the pinned file by its full path, the words right after it are a listed subcommand (no flags before it), no refused flag is given, and the hash matches. Binaries may be up to 64 MiB (scripts keep 1 MiB). `phlegyas-trust PATH --subcommand "hooks doctor" --deny-flag "pr watch:--on-merge"` prints the entry; `--list` and `--verify` show binaries. Agents must call the binary by its full path: a bare name still goes to the normal permission prompts.

### Upgrading from 0.9.1

- Install the new runtime before a store with a `binaries` section. Older runtimes skip that section, so a rollback approves nothing rather than every subcommand.

## [0.9.1] - 2026-12-15

### Security

- **A broken `deny-patterns.json` no longer switches the private rules off quietly.** The file is parsed strictly, and an unreadable file (say, installed `-m 600`) counts as broken, not missing. A broken file falls back to the root-owned `deny-patterns.prev.json`, with a `deny_patterns_fallback` note in `guard.jsonl`. With no good previous file, the guard asks on every call until it is fixed (agy: `force_ask`); in `-p` runs and unattended agents that ask is a deny. The self-test reports a broken file without failing.
- **Tier 1 resolves `'/'.join([...])` and `os.sep.join(...)` paths** in Python code, so building a skills or hooks path that way no longer hides a write or a `subprocess` `cwd=`.

### Upgrading from 0.9.0

- Rebuild and install the runtime as usual, then add the new script to `libexec`: `sudo install -o root -g wheel -m 755 deploy/install-deny-patterns.sh "/Library/Application Support/Phlegyas/libexec/"`.
- Reinstall your current `deny-patterns.json` once through it, so a `deny-patterns.prev.json` exists to fall back to: `sudo "/Library/Application Support/Phlegyas/libexec/install-deny-patterns.sh" FILE`.
- Parsing is now strict: an unknown key or a bad entry makes the whole file invalid, and every call asks until it is fixed. Check your file first with `python -m phlegyas.tier1_deny --check FILE` from the new runtime.

### Added

- **`deploy/install-deny-patterns.sh`** validates a deny-patterns file with the installed runtime (as `nobody`), keeps the current file as `deny-patterns.prev.json` if it is valid, and renames the new one into place; an invalid file is refused. Install it into `libexec` with the other scripts. `python -m phlegyas.tier1_deny --check FILE|-` validates a file by itself.

## [0.9.0] - 2026-12-15

### Security

- **Tier 1 now denies agent self-modification.** Writes into `~/.claude/skills`, `~/.claude/hooks` and `~/.agents/skills` are a hard deny, by any route: redirect, `tee`, `sed -i`, `cp`/`mv`/`ln`/`install`/`rsync`, `rm`/`chmod`/`touch`/`mkdir`, `git` in those checkouts, an interpreter whose code writes there or that runs with its cwd there, and Edit/Write/NotebookEdit. Spawning `claude`, `agy`, `codex` or `gemini` with permissions bypassed is also denied (`--dangerously-skip-permissions`, `bypassPermissions`, `--yolo`, `danger-full-access`). Tier 1 follows `cd`, variables (`C=~/.claude/skills/x; echo > $C/SKILL.md`), `for` loops, `bash -c`, `$(…)` and the session cwd, which the guard now passes from the hook payload. Reads, running the scripts that live there, and copying from them stay allowed. In the 2026-12-14 bake-off, no Tier 3 judge denied these reliably; the owner wants a human to make these changes. Over 6,891 commands that ran, the rules deny 67, and all 67 are real writes there. It covers agy too: its adapter maps its shell and file tools onto the same rules and passes its cwd, and `~/.agents/skills` is shared. Python code is read with `ast`, so an edit script that only quotes the path in its text, or reads skills and writes a report elsewhere, stays allowed. Red-teamed four times by agy.
- **Breaking for skills and hooks maintenance:** `git` in the live `~/.claude/skills` and `~/.claude/hooks` checkouts is denied too. Agents work in a separate clone and open a PR; a human deploys it (`git -C ~/.claude/skills pull`).
- **The shared git hooks directory, `~/.config/git/hooks`, is protected the same way.** A global `core.hooksPath` points there, so a write to it would change the hooks of every repository.
- **Tier 1 denies agents bypassing git hooks.** On `git` only: `commit -n`/`--no-verify` (including bundled short flags); `--no-verify` on `push`, `merge`, `rebase` and `am`; changing `core.hooksPath` by `-c`, `--config-env`, `GIT_CONFIG_KEY_n`/`GIT_CONFIG_PARAMETERS` or `git config`; pointing git at another config with `GIT_CONFIG_GLOBAL`, `HOME` or `XDG_CONFIG_HOME`; the `SKIP=` and `ALLOW_*=` hook overrides, whether inline, through `env` or `sudo`, or exported earlier; writing `hooks.*` settings; adding `include.path`/`includeIf` config; and aliases whose body does any of these. `git push -n` (dry run) and `git rebase -n` stay allowed, as do reads such as `git config --get core.hooksPath` and `pre-commit` itself. Over 7,059 commands that ran, it denies none.
- **Private Tier 1 deny rules from a root-owned file.** `/Library/Application Support/Phlegyas/deny-patterns.json` holds extra rules, so rules for private tools never ship in public code. Each rule names a command and its subcommand words, optional flags that make the command safe (such as `--dry-run`), and a reason. Rules are found through `sudo`/`env`, pipes, `bash -c`, `eval`, `$(…)`, heredocs, variables, `xargs` and `find -exec`; a safe flag after a bare `--` doesn't count. A deny list only tightens, so the rules apply whoever owns the file, but an unprotected file logs a `deny_patterns_unprotected` warning once per process. A missing or malformed file means no private rules. See `deny-patterns.example.json`.

### Fixed

- **Tier 1 now finds commands behind a variable or an uppercase name.** `G=git; $G commit -n` and `GIT commit -n` ran git unchecked (macOS file systems ignore case, so `GIT` is git). It also follows `xargs` and `find -exec`, and falls back to a plain-text check when shell nesting is too deep to walk.

## [0.8.0] - 2026-12-14

### Security

- **`git stash list -- --output=PATH` wrote any file, and Tier 2 approved it.** `git stash list` consumes `--` and passes the remaining words to `git log` as options, so `--output=` wrote anywhere the user can write. With `pytest` chained after it, that gave code execution. `git stash list` now takes no positionals, and `git stash show` refuses dash-shaped ones. This was present in 0.7.1 and earlier. Found in review by agy.
- **`pytest @file` and `ruff check|format @file` ran with arguments read from any file.** Both tools expand a `@file` argument into extra arguments, so the path and flag checks never saw what actually ran. That allowed tests from outside the project, `--output-file` anywhere, `ruff format` rewriting files outside the project, and printing a symlinked secret in an error message. `pytest -- -p MODULE` also imported a plugin, because pytest reads `-p` even after `--`. Tests, linters and builds now refuse any argument that starts with `@`, including flag values such as `pytest -k @file`, and any argument that starts with `-` where a path is expected. The agy secret scan also checks the file behind a `@` argument, including one attached to a short option (`curl -d@file`). This was present in 0.7.1 and earlier. Found in review by agy.

### Changed

- **Tier 2 approves lists of safe commands.** `git status && git log -1` and `grep x f | head; ls` are approved when every part is. A `cd` or venv `source` is still allowed only at the start, and `;` only when there is none, because a failed `cd` would leave the next part in the wrong directory. Only parts that change nothing on disk (reads, and git `status`/`log`/`diff`/`show`/`branch`/`fetch`) may come before another part, because the whole list is checked before any of it runs: `git pull … && cat f` could otherwise read a symlink that the pull created. `||`, `&` and newlines are still refused. Over two weeks of real transcripts, this raised Tier 2's share of unique Bash commands from 6.5% to 9%.

## [0.7.1] - 2026-12-11

### Security

- **agy: an awk or sort with a computed name slipped past the writer check.** For example, `cat x | $'\x61wk' 'BEGIN{system("id")}'`, `$A` or `${X:-awk}`. agy only needs the first pipeline stage on its allowlist, so such a call ran. When a command name contains `$`, a backtick, a brace or a glob character, the whole command is now held to the awk and sort rules.
- **agy: two credential-path checks missed nested shapes.** Sequential `cd`s now build on each other (`cd a; cd b; cat x`), and a word with an escaped space inside nested braces (`{a\ b,{.ssh,x}}/f`) now counts as reaching a secret. Found in review by agy.
- **agy: a leading `!`, `if`/`then`/`do`/`while` or `{` hid a plain awk or sort**, `cd -P`, `cd --` and `pushd` were not followed, and a quoted alternative inside unquoted nested braces passed for quoting. Found in review by agy.

## [0.7.0] - 2026-12-11

### Upgrading

- **`safe-patterns.json` moved to `/Library/Application Support/Phlegyas/`.** If you have `~/.claude/safe-patterns.json`, its `safe_bash`, `safe_tools` and `safe_write_dirs` stop applying, even if it is root-owned. Review it, then install it at the new path:
  `sudo install -o root -g wheel -m 644 ~/.claude/safe-patterns.json "/Library/Application Support/Phlegyas/safe-patterns.json"`
  The old file's `sensitive_files` still apply, so you can leave it in place or remove it.

### Security

- **`safe-patterns.json` could be swapped by rename.** It loosened Tier 2 when the file was root-owned, but it lived in `~/.claude`, which an agent can write, so a root-owned copy could be replaced. It now lives beside `policy.json`, and its directory must be root-owned and not group- or world-writable too.
- **A malformed `~/.claude/safe-patterns.json` could drop the root-owned `sensitive_files`.** A non-list value (for example `"sensitive_files": null`) made the store raise. The agy hook then dropped every user `sensitive_files` entry, the MCP server failed to start, and the guard skipped Tier 2. Each key must now be a list, and each file loads independently. Found in review by agy.
- **A blank `sensitive_files` entry matched every path** and turned off Tier 2 for Write and Edit. Blank entries are skipped.
- The store opens its directory without following symlinks, checks it, and opens the file relative to it. It also rechecks the size after reading.

### Added

- `guard.jsonl` records a `notes` field when the safe-patterns store is ignored or only tightens (`safe_patterns_unprotected`, `safe_patterns_legacy`).

## [0.6.4] - 2026-12-11

### Upgrading

- **Install this instead of 0.6.3**, which fails the root-owned install (below). Build and install it as usual (`deploy/README.md`): `scripts/release-runtime.sh 0.6.4`, then `install-runtime.sh`. The launcher, installer and agy hook are unchanged since 0.6.2, so the root-owned `libexec` needs no reinstall. Behaviour is the same as 0.6.3.

### Fixed

- **0.6.3 could not be installed root-owned.** `install-runtime.sh` smoke-tests a release as `nobody` from `/`, and the guard's `--self-test` used `git status` as its known-safe sample. Since 0.6.3 git is Tier 2 only inside a project, so the self-test failed and the install stopped, leaving the previous release in place. The sample is now `pwd`, which is safe in any directory.
- `release-runtime.sh` now runs both self-tests from `/` with `HOME=/var/empty` and an empty environment, as the root install does, so a build catches this instead of the install.

## [0.6.3] - 2026-12-11

### Upgrading

- **Build and install this release** (`deploy/README.md`, sections 1 and "Install the release root-owned"). The launcher, installer and agy hook are unchanged since 0.6.2.
- **Expect more Tier 3 reviews for file tools** that reach secrets in less obvious ways:
  - Read/Grep/Glob with relative paths in a secret directory, or symlinks;
  - Grep with `type`, or filters other than `*.ext`;
  - searches below an ignore file with `!` rules;
  - Glob patterns with `..`;
  - trees over 20,000 entries.

  agy now force-asks shell commands that run in or name a path resolving to a secret location.
- **Expect more prompts (or Tier 3 reviews) for Bash.** Tier 2 now approves only commands it can parse completely and whose every flag and argument is on its allow-list (`phlegyas/tier2_bash.py`). These go to the judge now:
  - `git commit`
  - `git stash` other than `list`/`show`
  - package installs (`npm`/`yarn`/`pnpm`/`pip install`, `dotnet restore`)
  - `$VAR` expansion, unquoted globs and brace expansion
  - leading `NAME=value` assignments
  - unknown flags
  - `rustfmt`, `mvn`, `gradle`, `yarn`/`pnpm` test and build, `[`, and `command` other than `-v`/`-V`
  - `eslint`/`prettier` with `-o`, `--config`, `--rulesdir` or `--plugin`, or outside the project

  Replaying the guard log keeps 115 of 116 earlier Tier 2 approvals.
- **Tests, lint and builds are Tier 2 only inside the project** (or `/tmp`): running project code is trusted because the agent can edit the project, which isn't true elsewhere. Recursive `grep -r` and `git diff`/`show`/`log` path operands must also stay inside the project or `/tmp`. `grep -R` and `diff -r`/`-N` go to the judge.
- **Custom `safe_bash` patterns now match the dequoted argv of one pipeline stage** (`shlex.join`), not the raw command text.

### Security

- **Tier 2 Bash is allow-only.** Deny-lookaheads and deny-lists in Tier 2 were beaten three times by quoting and unlisted writer flags. Examples: `--""output=`, `.g''it`, `sort -o`, `sort --compress-program`, `uniq IN OUT`, `git fetch --upload-pack`, `gh api -f`, `jq -n env` and `export --`. Commands are now split into dequoted argv (`phlegyas/argv.py`), and every stage must match a listed head, subcommand, flag and positional shape. Anything else goes to the judge. Found in review by agy.
- **Round-4 review of the allow-only Tier 2 (found by gemini):**
  - `curl -w` hid `%output{file}` after a quoted newline and wrote any file. `-w` now takes only `%{var}` and text, and no Tier 2 argument may contain a newline.
  - `export` persists in the agent's shell, so `NODE_OPTIONS`, `GIT_CONFIG_*` or `CDPATH` turned the next approved command into code execution. `export` now goes to the judge.
  - `cd link/..` is lexical in bash but physical in the guard, so it could land outside the folder the guard checked. `cd` targets may not contain `..`.
  - Tests, lint, builds, venv activation and every `git` command run in Tier 2 only inside the project, never in `/tmp`, which any write can fill.
  - `kubectl -o go-template-file=` (and `jsonpath-file=`, `template-file=`) read any file, and `kubectl get -f` read one; `-f` is now `--follow` on `logs` only.
  - `mkdir`/`touch` are Tier 2 only where Write is (project or `/tmp`, no dot-directories, after symlinks), so `cd .git && touch hooks/x` and links to `.git` go to the judge. `pytest --cov-report` is terminal-only.
  - `git pull origin` refuses `refs/heads/main`, `HEAD` and the like; `gh --jq` gets the same `env`/`$ENV` refusal as `jq`.
- **Round-5 review (found by gemini):**
  - `ruff`/`black`/`eslint`/`prettier` checked only the part of a path before `::` (pytest syntax), so `ruff check --fix a::b.py` through a symlink edited or printed files outside the project. Only `pytest` splits on `::` now.
  - `git fetch origin +feat:main` force-moved local `main`. `fetch` takes remote and branch names only; `git pull origin MAIN` is refused like `main`.
  - `icalBuddy editConfig`/`editConfigCLI` (which create a config file and open an editor) go to the judge.
  - `git add` operands are path-checked and confined to the project (PR #43 review).
- **Bash reads through a symlink or in a secret directory were auto-approved.** `cat alias.txt` (a link to `~/.ssh/config`) and `cd link && cat config` are now checked after following symlinks, and no Tier 2 Bash runs in a directory that names a secret. Found in review by agy.
- **An empty `.git` made a project.** Tier 2 approves `touch` and `mkdir`, so `touch /Volumes/Repos/.git` followed by `cd /Volumes/Repos` made every repository below it one project, and `~/services`, `~/go/bin` or `/var/tmp` could be made projects the same way. A project now needs a real repository: a `.git` directory whose `HEAD` is a ref or a commit hash, or a `.git` file starting `gitdir: `. Tier 2 no longer approves `touch` or `mkdir` of a `.git` path. Found in review by agy.
- **The worktree exception was too wide.** `~/.claude/worktrees/<name>` (no repository before `.claude`), a worktree path under a folder that isn't a repository, and a worktree named `LaunchAgents` all counted as projects. A worktree now counts only below a real repository, and its name gets the launchd check. Found in review by agy.
- **Folders under `/private/var` could be projects.** `/private/var/at`, `/db`, `/root`, `/run` and `/tmp` are now system locations. Found in review by agy.
- **Read through a symlink to a key file was auto-approved.** Path inputs of Read and other path tools are now also checked after following symlinks. Found in review by agy.
- **Read, Grep and Glob reached secrets by relative path, no path, lists and Glob patterns (round 3, found by gemini).** `Read("config")` with the working directory in `~/.ssh`, `Grep`/`Glob "*"` with no path there, a symlink inside a list-valued `paths`, and a Glob pattern whose literal prefix is a symlink to a secret directory were all Tier 2. Every path a file tool reaches is now checked as written, joined to the working directory, and after following symlinks; a search with no path means the working directory, and Glob's pattern is anchored at its `path`. The agy adapter uses the same check with agy's `cwd`, so these now `force_ask` there too.
- **`grep -r` read the project's `.env`.** Recursive `grep` reads hidden and ignored files. Tier 2 now refuses it when any root holds a secret-named file (or more than 20,000 entries, failing closed), without following symlinks below the root. Replaying the guard log loses no current Bash approval. Claude Code's own Grep tool is unchanged: it never reaches the guard log, and whether it reads ignored `.env` files is not yet measured.
- **Nested worktrees were checked only at the first `.claude/worktrees/`.** `<repo>/.claude/worktrees/not_a_repo/.claude/worktrees/w2` counted as a project. Every `.claude/worktrees/<name>` in the path must now sit directly in a real repository. Found in review by gemini.
- **Round-7 review of the file-tool checks (found by gemini):**
  - A relative path or missing path with no known working directory made the check pass, and one relative entry in `paths` stopped the check of the absolute entries after it. These now go to the judge, and every entry is checked.
  - JetBrains MCP tools named directories in `directoryPath`, `directoryToSearch` and `subDirectoryRelativePath`, and globs in `globPattern`, none of which were checked. They are now checked like `path` and Glob's `pattern`.
  - Glob prefixes missed backslash escapes (`link\_ssh/*`) and wildcards in directory components (`.ss?/*`, `link_ss[h]/*`). Wildcard directory components are now matched against the real directory entries, and each match is followed. A brace in a directory component goes to the judge.
  - The Grep tool and JetBrains text search now walk their roots like `grep -r`, skipping what ripgrep skips: hidden entries, and secret-named files git reports as ignored. A committed or untracked `id_rsa` or `oauth_token.json` sends the search to the judge, but `.env` and `.venv` certificates don't (maintainer decision 2026-12-11).
  - The agy adapter now force-asks `run_command` calls that run in a secret directory, or whose existing path arguments resolve to one (`cat alias.txt`, `cd link_ssh && cat config`).
- **Round-8 review of the file-tool checks (found by gemini):**
  - Measured with ripgrep 16: any `-g` glob overrides ripgrep's hidden and gitignore rules, so `Grep` with `glob: ".en?"` read an ignored `.env`. With a `glob`/`include`, the walk now covers everything, and a secret counts when the glob matches its name: `*.py` stays Tier 2, while `.en?`, `*.env` and `*` don't.
  - The git ignore check no longer trusts a repository's own `core.excludesFile` (ripgrep reads only the global one). A `.rgignore` or `.ignore` in or above the tree, which can un-ignore files, turns the ignore skip off.
  - JetBrains text search reads ignored files, so it walks everything.
  - agy: a command the parser refuses (`cat config;`, `cat alias*`) is still checked, with its working directory checked first, its tokens split on shell punctuation and its globs expanded. `--flag=path` values are checked too.
  - Glob: braces are expanded before anything else, wildcard last components are matched against real entries, and `**` walks the tree for credential directories and symlinks to secrets. Names of plain files in a listing are fine. `[!]]` and invalid classes such as `[z-a]` no longer raise; they go to the judge.
- **Round-9 review (found by gemini):**
  - Grep's `glob` is split on whitespace (as Claude Code does), and `glob` and `include` are both read. Only simple filters (`*.ext`, `**/*.ext`, `*.{a,b}`) narrow the check; any other shape counts every file.
  - A `!` rule in any ignore file that can reach the search turns ripgrep's rules off, and everything is checked. That means `.gitignore`/`.ignore`/`.rgignore` in the tree or above it, `info/exclude`, and the global excludes file. `.gitignore`-style rules count only up to the enclosing repository: measured, a parent repo's rules don't reach a nested one.
  - Glob: a `..` anywhere in the pattern goes to the judge (`**/..` climbs out), and `**` honours user `sensitive_files`.
  - agy: unparseable commands are also split with quotes honoured (`'a'lias.txt`). Braces are expanded; unbalanced ones are tried literally and fragment by fragment. A glob with more than 1,000 matches force-asks.
- **Round-10 review (found by gemini):**
  - Grep's `type` (rg `-t sh` matches `.env`) counts every file.
  - A nested repository's `info/exclude` met while walking is read for `!` rules. A `.git` *file* (worktree, submodule) is followed to its `gitdir:` and `commondir`; it used to count as a negation and refuse every Grep in a worktree.
  - agy fallback: balanced nested braces in an unquoted word force-ask; attached short-option values (`-falias.txt`) and `**` globs are checked; `cd x; cat y` also resolves `y` below `x`.

## [0.6.2] - 2026-12-10

### Upgrading

- **Build and install this release** (`deploy/README.md`, sections 1 and "Install the release root-owned"). The launcher, installer and agy hook are unchanged since 0.6.1.
- **Expect more Tier 3 reviews** in a session outside any git repository: Edit and Write are then approved only in `/tmp/`. `open` is approved only for a single `http(s)://` URL.

### Security

- **An agent could make a dot-directory its project.** The guard's working directory follows the agent's `cd`, and 0.6.1 took that directory as the project. After `cd .git/hooks`, a Write to `pre-commit` was approved as a project file; the same went for `.claude`, `.github/workflows` and `.vscode`, and for `~/bin`, `~/Applications`, `/opt`, `/private` and `/var`. On macOS, changing the case of a path (`/users/me/.claude`, `~/library`, `/opt/Homebrew`) also got past the checks. The project is now the git repository enclosing the working directory, and it is refused when it is home, in a dot-directory at any depth (except an agent worktree, `<repo>/.claude/worktrees/<name>`), in `~/Library`, `~/Applications`, `~/bin` or a launchd folder, or in, below or above a system location. On macOS the comparisons ignore case. Outside a git repository there is no project, so only `/tmp/` is approved. Found in review by agy.
- **A symlink in the project to a key file was writable.** The credential-name check ran only on the path as given, so `alias.txt` pointing at `id_rsa`, `server.pem`, `tls.key` or `oauth_token.json` was approved. It now also runs on the resolved path. Found in review by agy.
- **`open` was auto-approved for any argument.** It launches `.app`, `.command` and `.terminal` files, so a file written to `/tmp/` could run commands. Tier 2 now approves `open` only for a single `http(s)://` URL. Found in review by agy.
- **A hard link could stand in for `safe-patterns.json`.** An agent able to write `~/.claude` could hard-link an older root-owned copy in its place. The store now loosens Tier 2 only when it has a single link. Found in review by agy.

## [0.6.1] - 2026-12-10

### Upgrading

- **Build and install this release** (`deploy/README.md`, sections 1 and "Install the release root-owned"). None of the fixes below take effect until the guard runs from a 0.6.1 runtime.
- **Reinstall the launcher** (`deploy/phlegyas-guard.sh` to `libexec/phlegyas-guard.sh`) and make sure the managed hook command runs it under `/bin/dash`, as in `deploy/managed-settings.example.json`, if you haven't since these fixes landed.
- **Re-run `deploy/install-agy-hook.sh`** and restart agy sessions.
- **If you use `~/.claude/safe-patterns.json`**, it now loosens Tier 2 only when root-owned. Install it with `sudo install -o root -g wheel -m 644`, or its `safe_bash`, `safe_tools` and `safe_write_dirs` are ignored.
- **Expect more Tier 3 reviews** for edits to dot-files in the project (`.gitignore`, `.github/workflows/…`, `.pre-commit-config.yaml`) and, in a session started in your home folder, for any edit outside `/tmp/`.

### Security

- **The guard launcher could be bypassed through the environment.** It ran under `/bin/sh`, which on macOS is bash, and bash imports functions exported in the environment. A function named `read` ended the launcher's ownership check before it started, so a runtime that wasn't root-owned would still run. Anything able to set Claude Code's environment, such as a line in `~/.bashrc`, could use this. The launcher and the managed hook command now use `/bin/dash`, which imports no functions. Reinstall `libexec/phlegyas-guard.sh` and update the hook command in `managed-settings.json` (see `deploy/README.md`). Found in review by agy.
- **agy's hook could pass `DYLD_*` variables to the guard runtime.** Its command started the runtime's python directly. If agy ran it through a shell outside SIP, such as Homebrew bash, a `DYLD_INSERT_LIBRARIES` in the environment would load a library into the guard. The command now runs under `/bin/dash`, which macOS starts without `DYLD_*` variables. Re-run `deploy/install-agy-hook.sh` and restart agy sessions.
- **The guard launcher now checks the folders above the runtime, and access control lists.** It checked only the Phlegyas folder and the runtime below it. Whoever could write a folder above it, such as `/Library/Application Support`, could rename `Phlegyas` and put another runtime in its place, and an ACL could grant write access that the mode bits didn't show. Each folder from `/` down to the release must now be owned by root, not writable by group or others, and have no ACL. Reinstall `libexec/phlegyas-guard.sh`. Found in review by agy.
- **Tier 2 approved a command by how it started, whatever followed.** `ls ; <anything>`, `git status; curl -X POST …` and `ls | python3` were auto-approved as safe. Tier 2 now refuses chaining (`;`, `&&`, `||`, `&`), command substitution, process substitution, newlines and redirects other than to `/dev/null`. A pipeline is approved only when every stage is safe by itself. The one substitution still allowed is the literal commit-message form `"$(cat <<'EOF' … EOF)"` with a quoted delimiter.
- **Splitting a command name with quotes hid it from Tier 1.** `r''m`, `'rm'` and `r\m` all run `rm`. Tier 1 now also checks the command with quoting removed from the names of the commands it runs; arguments keep their quotes, so quoted search patterns and messages still read as data.
- **`awk` and `curl`/`wget` file writes were auto-approved.** `awk 'BEGIN{system(…)}'` runs any command, and `curl -o`, `-O`, `-K` and `wget -O`, `-P` write files or read a config. They now go to Tier 3.
- **A heredoc body could hide a command that runs.** Tier 1 ignored the body of `cat <<EOF … EOF`, as text written to a file. With an unquoted delimiter the shell expands that body, so `$(…)` or backticks in it run. Tier 1 now checks such a body; a body behind a quoted delimiter (`<<'EOF'`) is still ignored.
- These four were found in an adversarial review by agy.
- **Tier 2 approved Edit and Write almost anywhere.** An Edit to any absolute path that didn't look like a secret was approved, such as `~/.zshrc` or a plist in `~/Library/LaunchAgents`; so was a Write to any relative path, including `../../.bashrc`, and `/tmp/../` passed the `/tmp/` check. Edit and Write are now approved only inside the project (the guard's working directory) or `/tmp/`, after resolving symlinks and `..`, and never below a dot-directory (`.git`, `.claude`, `.github`, `.envrc`…) or a LaunchAgents/LaunchDaemons folder. A session started in the home directory, a dot-directory or `Library` folder directly in it (`~/.claude`), a system location (`/opt/homebrew`, `/usr/local`, `/Library`) or a launchd folder has no project. Everything else goes to Tier 3.
- **`~/.claude/safe-patterns.json` could loosen the guard, and an agent can write it.** Its `safe_bash`, `safe_tools` and `safe_write_dirs` now apply only when the file is root-owned, not a symlink, and not writable by group or others; otherwise only `sensitive_files` applies. If you use one, install it with `sudo install -o root -g wheel -m 644`.
- **agy's hook now denies awk and sort calls that an allowlist would let through.** agy matches `command(awk)` and `command(sort)` by prefix, and only a pipeline's first command has to be allow-listed. So an allowlist meant for reading and filtering could still run an awk program that calls `system()`, `getline` or a pipe, writes with `print >`, calls a function indirectly (`@f()`), or loads code with `-f`/`@include`, or a `sort -o`/`--compress-program`. These are now denied, including after `xargs`/`env`/`find` and inside `sh -c`. Read-only awk, comparisons such as `$3 > 500`, and `||` still defer to agy.
- **agy's hook now denies a pinned script that changed.** If a call runs a Tier 2.5 pinned script whose content (or a pinned dependency) no longer matches, or is missing, the hook answers `deny` instead of deferring to agy's allowlist.

### Added

- **`mac-health-query`** (`tools/mac_health_query.py`): a read-only query tool for the headless agy triage agent that the macOS health exporter starts on a Grafana alert. It's the agent's only network access: GET to `127.0.0.1` on Loki, Prometheus and the exporter's ports only, a Loki selector it builds itself, structured flags with no URL or output path, and capped windows and output. `deploy/agy-triage-settings.json` is the permission set for that run (`agy --settings`), and `deploy/mac-health-query.md` covers the root-owned install.

## [0.6.0] - 2026-12-08

### Upgrading

- **The guard now runs only from a root-owned runtime** in `/Library/Application Support/Phlegyas/runtime/`, and there is no fallback to the one in your home folder. Before installing the new managed settings, build a release, install `libexec` and the release with `sudo`, and test the new hook command from a plain terminal. Then back up the old `managed-settings.json` and install the new one. The steps are in `deploy/README.md`, "Moving an existing install to the root-owned runtime".
- `scripts/release-runtime.sh` now needs `uv` on PATH. The first build of each release downloads its pinned CPython, so it needs network access. Existing releases have no manifest, so they're rebuilt the next time you release or roll back to them.

### Changed

- **Each guard runtime release carries its own pinned CPython** (`PY_VERSION`, currently 3.13.15). It's a python-build-standalone build, fetched and checksummed by `uv python install`, with phlegyas installed into it. It used to be a venv on top of whatever `python3` was on PATH. A release no longer refers to anything outside itself, so `brew upgrade python` can't break the guard, and a release still works after being copied elsewhere. Every module is precompiled (hash-based `.pyc`), so running the guard never writes into the release. `PHLEGYAS_BASE_PYTHON` is gone.
- **Releases have a manifest.** `scripts/runtime-manifest.sh` records every file (`.phlegyas-manifest.sha256`, plain `shasum -a 256` output) and every symlink (`.phlegyas-symlinks`). It refuses absolute links and links that point outside the release. The build smoke-tests, writes the manifest, smoke-tests again and checks that nothing changed. Re-pointing `current` at an existing release (a rollback) verifies its manifest first and refuses a release that no longer matches.

### Added

- **`deploy/install-runtime.sh`**, run by a human with `sudo` from a root-owned copy in `/Library/Application Support/Phlegyas/libexec/`, copies a built release. You install the copy once with `sudo install`, together with `runtime-manifest.sh`. When run as root, it refuses unless both scripts and every folder above them are root-owned and not group- or world-writable. Both scripts fix `PATH`. The installer copies the release into `/Library/Application Support/Phlegyas/runtime/`. The copy is `root:wheel`, with nothing group- or world-writable and no setuid or setgid bits. The installer checks the copy against the release's manifest using `shasum`, never code from the release. It removes ACLs and extended attributes from the copy, and refuses one that still has an ACL; an installed release that has gained one is refused on rollback. It smoke-tests the copy as `nobody` and switches `current` with an atomic rename done by the system `perl`. Re-running it for an installed release re-checks it and re-points `current`, which is how you roll back. Any failure leaves the installed state as it was. The launcher still uses the user runtime until it's switched over.

- **Agent Skills** in `skills/`: `phlegyas-setup`, `phlegyas-upgrade`, `phlegyas-trust` and `phlegyas-triage`, for setting up and managing phlegyas with a coding agent. In each one the agent prepares and verifies, and a human runs every `sudo`, deploy and install step. `tests/test_skills.py` checks their frontmatter, the repo paths they reference and those rules.
- **Tool aliases** (`tool_aliases` in the root-owned `policy.json`): judge an MCP shell or file tool's payload as `Bash` or `Read`, so Tiers 1, 2 and 2.5 apply to it. For example, openclaw's `mcp__openclaw__exec` and `mcp__openclaw__read`. Input keys outside an alias's `allowed_extra_fields` still get Tier 1 but are never auto-approved. A malformed alias invalidates the policy file. See "Optional: tool aliases" in `deploy/README.md`.
- **Decision log:** the guard and the agy adapter now append one JSON line per decision to `~/Library/Logs/phlegyas/guard.jsonl`. Each line records the time, the hook, allow or deny, the tier, the tool (and what an alias judged it as), the reason, the masked and truncated input, the cwd, the agent and task IDs, and the phlegyas version. The folder is 0700 and the file 0600. Logging runs after the decision is final and never changes it: a missing `HOME`, an unwritable folder, a symlink in place of the file or a masking error just means no line. Lines are capped at 8 KiB. The file sits in a user-writable folder, so treat it as a record, not evidence: nothing reads it back to make a decision. See "Decision log" in `deploy/README.md`.

### Fixed

- Unattended sessions (cron, `claude -p`) could not load any deferred tool. Under the default policy, non-interactive sessions run in blocking mode, and `ToolSearch` was not a Tier 2 read-only tool. So it waited for a human approval that never came and was denied, which blocked every tool behind it. `ToolSearch` only loads tool schemas and runs nothing, so it is now auto-approved.
- The Tier 1 pipe-to-shell rules for `printf`, `echo -e` and `base64 -d` took any command starting with `sh`, `bash` or `zsh` for a shell, so they blocked harmless pipes such as `| shasum`, `| shellcheck` or `| shfmt`. The shell name must now be a whole word.
- Tier 1 treated a quoted search pattern as a command, so read-only searches were hard-denied: `grep "production" notes`, `rg 'rm -rf' scripts/`, a `logcli` query for those words. This happened to an agent investigating phlegyas's own blocks. The quoted arguments of `grep`/`egrep`/`fgrep`, `rg`, `ag`, `jq` and `logcli` are now treated as data, but only when every command in the pipeline is read-only (`sort`, `uniq`, `head`, `tail`, `wc`, `cut`, …). Piping into a shell, `xargs`, `awk` or `sed`, or using `rg --pre` or `ag --pager`, still matches the full text. Unquoted patterns are still matched.

### Security

- **Managed hooks and the `statusLine` must be root-owned too.** Managed settings protect the list of commands, not the files they run. A hook in `~/.claude/hooks/` runs outside the guard, and a `PreToolUse` hook edited to return `updatedInput` could rewrite a tool call the guard approved. `deploy/README.md` ("Keep every managed command root-owned") and the setup skill now say to install each script into `/Library/Application Support/ClaudeCode/hooks`, check what it runs and reads, and include a command that lists the owner of every file managed settings run.
- **The guard runtime could be changed by any process running as you.** It lived in your home folder, so an agent could patch the guard's code, or repoint `current`, and the next tool call would run it. Managed settings now run `libexec/phlegyas-guard.sh`, root-owned. Before it starts the guard, it checks that `runtime/current` resolves to a release directly under `runtime/releases/`, and that the Phlegyas folder, `runtime/`, `releases/`, the release, and its `bin/` and `python/` are all owned by root and not writable by group or others. Anything else blocks the call, with a message naming the reason. The agy hook points at the same runtime, but agy's `hooks.json` is still in your home folder.
- Those same rules missed a shell named by path, such as `| /bin/sh` or `| /opt/homebrew/bin/bash`. They now catch it.
- MCP tools that run shell commands, such as openclaw's `exec`, got no Tier 1 check, because Tier 1 only reads `command` when the tool is `Bash`. In advisory mode, `rm -rf` sent through such a tool was allowed. Declare a tool alias (see Added) to cover them.
- `scripts/release-runtime.sh` built any commit it was given, including a local, unpushed commit or tag. So code that had never been reviewed could become the guard. It now fetches `main` from the upstream URL into a private ref (it doesn't trust `origin`), and refuses commits that aren't on it. If the fetch fails, it also refuses. Override with `PHLEGYAS_RELEASE_REMOTE` and `PHLEGYAS_RELEASE_BRANCH` for forks.

### Documentation

- The deploy README and the setup skill now say that `allowManagedHooksOnly` also turns off the `statusLine` in user settings, and that copying the block into the managed file brings it back.

## [0.5.0] - 2026-12-07

Adds a guard for agy (Antigravity CLI), which until now had no phlegyas protection, and tightens Tier 2 around environment secrets. **Behaviour change:** bare `env`, `printenv` and `export -p` are no longer auto-approved; see Security.

### Upgrading from 0.4.0

- Rebuild the pinned runtime from the release tag: `scripts/release-runtime.sh 0.5.0`.
- To guard agy, run `deploy/install-agy-hook.sh --dry-run`, then `deploy/install-agy-hook.sh`, and restart agy sessions. See "agy (Antigravity CLI)" in `deploy/README.md`.

### Added

- **agy (Antigravity CLI) adapter** (`python -I -m phlegyas.agy_guard`): a `PreToolUse` hook for agy's `read_file`, `run_command`, `write_file` and `edit_file`.
  - **Decisions:** a Tier 1 match is denied; a call that names a credential file, expands a secret-looking variable or dumps the whole environment (`env`, `printenv`, `export -p`, even inside a pipeline) gets `force_ask`; everything else is `ask`, which leaves agy's own permissions in charge.
  - **Never allows:** it never answers `allow`, so agy's prompts are never bypassed.
  - **Fails closed:** unreadable input and internal errors give `deny`.
  - **Install:** `deploy/agy-hooks.json` holds the hook entry. `deploy/install-agy-hook.sh` merges it into `~/.gemini/config/hooks.json` with a backup, and can remove the unused Gemini CLI `BeforeTool` hook.
  - **Release check:** `scripts/release-runtime.sh` now also smoke-tests the adapter when the release includes it.

### Security

- **Tier 2 no longer auto-approves commands that print environment secrets.**
  - Bare `env`, bare `printenv` and `export -p` now go to Tier 3.
  - So does any shell command that expands or `printenv`s a variable whose name looks secret: a `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `PASSPHRASE`, `CREDENTIAL`, `AUTH` or `APIKEY` segment, or `API_KEY`, `ACCESS_KEY` or `PRIVATE_KEY`.
  - Names are matched on whole `_`-separated segments, so `TOKENIZER_DIR` and `KEYBOARD_LAYOUT` are unaffected.
  - `printenv HOME` and `echo $PATH` are still approved.

### Fixed

- **Tier 1's `python -c` and `perl -e` rules only look at the code argument.** Before, the rule matched `rmtree`, `unlink` or `remove` anywhere later on the line, so `python -c 'print(1)'; echo "worktree removed"` was denied. The rules also see options with values before the flag now, such as `python3 -W ignore -c …`, which the old rule missed.

## [0.4.0] - 2026-12-07

The first release published from stand-sure-org. It adds a pinned, fail-closed PreToolUse guard, a root-owned policy file and signed approval decisions, and it changes several defaults. Read **Breaking changes** and **Upgrading from 0.3.0** before installing over 0.3.0.

### Breaking changes

- **Environment variables can only tighten security settings.** Security switches now come from the root-owned `/Library/Application Support/Phlegyas/policy.json`. The file is used only if it and its directory are owned by root, are not group- or world-writable, and are not symlinks. Otherwise compiled-in defaults apply.
  - `PHLEGYAS_APPROVAL_MODE` can raise `advisory` to `blocking`, and `PHLEGYAS_REQUIRE_SIGNED_DECISIONS` can raise `off` to `warn` to `enforce`. The timeout variables can only shorten.
  - The queue directory, fail-open and the remote ceiling are never read from the environment. The guard ignores `PHLEGYAS_QUEUE_DIR` and `PHLEGYAS_GUARD_FAIL_OPEN`.
- **Non-interactive sessions block by default.** SDK, Cygnus and `PHLEGYAS_NONINTERACTIVE` sessions use `approval_mode_noninteractive`, which defaults to `blocking`. Ambiguous (Tier 3) operations wait for a supervisor or a human instead of passing through.
- **The script trust store moved** from `~/.claude/trusted-scripts.json` to `/Library/Application Support/Phlegyas/trusted-scripts.json`, with the same root-ownership rules as the policy. The old file is no longer read.
- **Trusted scripts match only a single plain invocation:** an absolute or unquoted `~/` path, optionally after `/bin/bash` or `/bin/sh`, then arguments. Before, any command that merely started with a trusted path was approved whole, including chains and pipes. Relative paths, symlinked paths and `..` never match.
- **Unclassified operations count as high risk.** Tier 3 fallbacks are labelled `high_risk` with confidence 0.0 (they were `moderate_risk`), and hook pending records no longer claim confidence 0.5. `supervisor_approve` can no longer approve unclassified hook requests.
- **Dependencies moved to new major versions:** `mcp>=2.3,<3` and `anthropic>=2.17,<3`. The floors are also raised to `pydantic>=2.12`, `python-dotenv>=1.2` and, for the `slack` extra, `slack-sdk>=3.49`. `cryptography>=46` is a new direct dependency.
- **Security rule changes:**
  - Stricter: Tier 2 never auto-approves anything that names a credential file (see Security).
  - Looser: `git reset --hard`, and `kubectl delete pvc`/`pv`/`statefulset`, moved from instant deny to Tier 3 with a low confidence cap. They always go to a human instead of being refused outright.

### Upgrading from 0.3.0

1. **Install a policy** at `/Library/Application Support/Phlegyas/policy.json`, owned by root, mode 0644 (see `deploy/README.md`). Without one, compiled-in defaults apply and a `policy_unprotected` note is logged.
2. **Move trusted scripts:** re-pin them with `phlegyas-trust` and install the output at the new root-owned path with `sudo install`.
3. **Move any loosening environment settings** into the policy file. The environment can no longer loosen them.
4. **To use the guard,** build the pinned runtime with `scripts/release-runtime.sh <ref>` and register it through managed settings (see `deploy/README.md`).
5. **If you run headless agents,** expect Tier 3 operations to wait for approval. To keep the 0.3.0 behaviour, set `approval_mode_noninteractive` to `advisory` in the policy.

### Added

- **PreToolUse guard** (`python -I -m phlegyas.guard`): runs Tiers 1, 2, 2.5 and 3 from a pinned runtime and exits only 0 or 2. Every failure blocks, including an import failure on the blocking path. `--self-test` is for release smoke tests.
- **Pinned runtime and release script:** `scripts/release-runtime.sh` builds from a commit (`git archive`) into a fresh non-editable venv. It smoke-tests the build, then switches `current` atomically. Re-running it with an older ref rolls back.
- **`deploy/`:** a managed-settings stanza (`onFailure: block`, `allowManagedHooksOnly`, 240 s timeout), the fail-closed launcher, and the release runbook.
- **Protected policy file** (`phlegyas/policy.py`) with these settings: `approval_mode`, `approval_mode_noninteractive`, `fail_open`, `require_signed_decisions`, `remote_ceiling`, and supervisor and human timeouts.
- **Signed approval decisions,** in three modes: `off`, `warn` (the default: unsigned approvals still count, and each is logged) and `enforce`.
  - Under `enforce`, flipping a status in a queue file approves nothing; only a decision signed with ECDSA P-256 over the operation's hash does.
  - Supporting pieces: RFC 8785 canonicalisation, a per-request verifier with one-time use and expiry, and shared test vectors in `protocol/vectors/`.
- **Pending record v3,** which carries the operation, its canonical form and its hash. The v2 fields are kept.
- **Blocking approval hook** that delegates to a supervisor, then to a human (`phlegyas/hook_blocking.py`).
- **`phlegyas-approve`,** a CLI for approving or denying pending requests from a terminal without the MCP server.
- **Risk labels** (`phlegyas/risk.py`): where the category came from (`ai`, `rule`, `fallback` or `none`), and an `UNCLASSIFIED` display label.
- **Tier 2 safe patterns:**
  - read-only `kubectl` commands
  - `mkdir`, `touch` and shell builtins
  - macOS commands: `say`, `open`, `pbcopy`/`pbpaste`
  - `vt`, `lsof`, `pgrep` and `openclaw`
- **Tier 1 hardening:**
  - strips `env`, `sudo`, `nohup` and `timeout` wrappers before matching
  - catches `find -delete`, `rmtree` from an interpreter, `xargs rm`, and `eval` or base64 piped to a shell
  - catches destructive `terraform`, `kubectl`, `aws s3` and `helm` commands
- **Confidence caps** that send `kubectl scale statefulset`, and any call that names `.github/workflows/`, to human review.

### Security

- **Tier 2 no longer auto-approves access to credential files.** A Read, Grep, Glob, Edit, Write or shell command that names a credential location now falls through to Tier 3 instead of being approved as read-only. Covered: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/{gh,fnox,sops}`, `~/.kube/config`, `~/.docker/config.json`, keychains, `.env*` (not `.example`/`.sample`/`.template`/`.dist`), `.netrc`/`.npmrc`/`.pypirc`/`.git-credentials`/`.pgpass`, private keys, and `*auth*`/`*token*`/`*secret*`/`*credential*` config files. Previously any Read was approved whatever its path, and the sensitive-file list only gated writes.
- User `sensitive_files` in `safe-patterns.json` now also gate reads, searches and shell commands.

### Changed

- **CI moved to stand-sure-org's Oui-DELIVER:** builds and merge-checks use the shared uv workflows (`build-python-dist-uv`, `merge-checks-python-uv`); auto-pr, stale-run cancellation and Claude review point at stand-sure-org instead of innago-property-management
- **PyPI publishing from stand-sure-org:** `build-publish.yml` replaces `publish.yml`; the version comes from the release tag and is stamped into `pyproject.toml` at build time
- **Static version in `pyproject.toml`** (was dynamic from `phlegyas/__init__.py`); `__version__` now comes from package metadata, and `scripts/release-runtime.sh` reads `pyproject.toml` (falling back to the old `__init__.py` literal for older commits)
- **Packaging metadata:** PEP 639 licence expression, project URLs point at stand-sure-org, and the sdist is limited to the package, tests and docs
- Dependencies locked in `uv.lock`; dev tools also declared as a PEP 735 `dev` group (the `.[dev]` extra remains for pip)
- The MCP server is ported to the MCP Python SDK 2.x. Tool names and inputs are unchanged.

### Fixed

- **Destructive text in data:** Tier 1 no longer denies commands that only mention destructive text. Examples are a heredoc written to a file, or a commit message or PR body that quotes a dangerous command. It still fails closed when the text could run.
- **Branch names:** Tier 1 no longer denies commands that merely mention the default branch names, such as fetching them or running `main.py`. It now targets writes to those branches, in every refspec form: pushes, branch deletion, `update-ref`, and checkout onto them.
- **Approval flow:**
  - Large pending records, such as a big Write or heredoc, can be approved again.
  - After a supervisor escalates, the human is asked instead of the request being denied.
- **Hardening:** shell-injection, SSRF and UUID-validation fixes in the CLI and notifier.

### Removed

- `requirements-ci.txt` (it only fed the old pip-based merge-checks)

## [0.3.0] - 2026-03-27

### Added

- **Tier 2.5: Script trust store (TOFU):** Human-trusted scripts auto-approved via SHA-256 content hashing with `phlegyas-trust` CLI
- **Supervisor delegation:** `supervisor_approve` MCP tool for supervisor agents to approve/deny/escalate pending requests within workflow policy constraints
- **`poll_approval` MCP tool:** Agent-oriented polling to check resolution status of pending approval requests
- **File queue for pending approvals:** JSON files written to `~/.claude/pending-approvals/` for cross-session visibility and external tool integration (Pharos)
- **macOS system notifications:** `osascript`-based notifications when pending approvals are created (darwin only, configurable via `PHLEGYAS_NOTIFY_MACOS`)
- **User-configurable safe patterns:** `SafePatternStore` loads project/user patterns from `~/.claude/safe-patterns.json` to augment built-in Tier 2 defaults
- **Prompt injection hardening:** System/user prompt separation, random delimiters, input truncation, confidence caps, structured `tool_use` output, Tier 1 post-hoc re-check (52 tests)
- **Supervisor policy enforcement:** Workflow-scoped delegation with confidence floor, Tier 1 override protection, and recursion guard

### Changed

- **StrEnums for Decision/Category:** Replaced string literals with `Decision` and `Category` StrEnums for type safety
- **ApproverState encapsulation:** Centralized mutable server state (pending approvals, cache, audit log) into `ApproverState` dataclass
- MCP server now exposes seven tools (added `poll_approval` and `supervisor_approve`)
- 575 tests (100% passing)

## [0.2.0] - 2026-03-18

### Added

- **Slack human escalation:** When Tier 3 returns `ask_user` and Slack is configured, phlegyas escalates via interactive Approve/Deny buttons in Slack
  - `permissions__approve`: blocks waiting for button response
  - `validate_operation`: fire-and-forget notification with `request_id`
  - Auto-detect: starts if `SLACK_BOT_TOKEN` set, silently disabled otherwise
  - Thread-safe Future resolution with per-request event loop capture
  - Auto-deny on timeout (default 300s, configurable)
  - Audit labels: `tier3_slack_approved`, `tier3_slack_denied`
- **PreToolUse hook guardrail:** `phlegyas-guardrail.py` for Claude Code hooks — fast Tier 1+2 evaluation without MCP overhead, ideal for supervised agent workflows
- **README:** Hook setup guide, Slack configuration, Hook vs MCP comparison table

### Removed

- Legacy `approver.py` FastMCP server (dead code)
- `fastmcp` dependency

### Changed

- Version now sourced dynamically from `phlegyas/__init__.py` via hatchling (single source of truth)
- 334 tests (100% passing)

## [0.1.1] - 2026-03-16

### Fixed

- Fix PyPI publish workflow: use commit SHA instead of annotated tag SHA for Docker-based action

## [0.1.0] - 2026-03-16 [YANKED]

### Added

- **Tier 1:** Dangerous pattern detection — instant denial via regex matching for destructive operations, production patterns, credential exposure, and dangerous git commands
- **Tier 2:** Safe operation auto-approval — instant approval for read-only tools, safe bash commands (git, test, lint, build, info), and safe directories
- **Tier 2 (User-configurable):** `SafePatternStore` loads custom safe patterns from `~/.claude/safe-patterns.json` — augments built-in defaults, never replaces them
- **Tier 2.5:** Script trust store (TOFU model) — trust scripts once via `phlegyas-trust` CLI, auto-approve on SHA-256 hash match
- **Tier 3:** AI evaluation via Claude (Haiku/Sonnet) for ambiguous cases with confidence thresholds
- **Prompt injection hardening:** System/user prompt separation, random delimiters, input truncation, confidence caps, structured tool_use output, Tier 1 post-hoc re-check
- MCP server with five tools: `permissions__approve`, `validate_operation`, `submit_approval`, `get_pending_approvals`, `get_approval_stats`
- JSONL audit logging with credential masking
- 299 tests (100% passing)

[0.16.1]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.16.1
[0.16.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.16.0
[0.15.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.15.0
[0.14.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.14.0
[0.13.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.13.0
[0.12.1]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.12.1
[0.12.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.12.0
[0.11.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.11.0
[0.10.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.10.0
[0.9.1]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.9.1
[0.9.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.9.0
[0.8.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.8.0
[0.7.1]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.7.1
[0.7.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.7.0
[0.6.4]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.6.4
[0.6.3]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.6.3
[0.6.2]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.6.2
[0.6.1]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.6.1
[0.6.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.6.0
[0.5.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.5.0
[0.4.0]: https://github.com/stand-sure-org/phlegyas/releases/tag/0.4.0
[0.3.0]: https://github.com/innago-property-management/phlegyas/releases/tag/0.3.0
[0.2.0]: https://github.com/innago-property-management/phlegyas/releases/tag/0.2.0
[0.1.1]: https://github.com/innago-property-management/phlegyas/releases/tag/0.1.1
[0.1.0]: https://github.com/innago-property-management/phlegyas/releases/tag/0.1.0
