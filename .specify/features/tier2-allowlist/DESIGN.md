# Design: allow-only Tier 2 Bash

**Version:** 0.8 (lists)
**Date:** 2026-12-14
**Changes:** §19: `&&` and `;` lists whose every pipeline is safe; §19.1 Gemini fixes.

## Goal

A Bash command is approved by Tier 2 only when every pipeline stage is a parsed
argv whose head, subcommand, flags and positional arguments are all on an
allow-list. The rules contain no negative lookaheads and no deny-lists. There is
one narrow exception: the jq `env` builtins, described in the jq section below.

**Invariant:** for every input, the new Tier 2 approves a subset of what 0.6.2
approves. Allow-only never widens.

## 1. Parsing (`phlegyas/argv.py`, new)

One tokenizer, used by both Tier 2 and `agy_rules`. Today the two diverge, and
that divergence was itself a red-team finding.

```
parse(command) -> Parsed | None
Parsed.cwd_prefixes: list[str]        # targets of leading `cd X &&`
Parsed.stages: list[Stage]            # split on unquoted `|` only
Stage.argv: list[str]                 # fully dequoted (shlex, POSIX)
Stage.raw:  list[str]                 # each word as written, quotes kept
```

`parse` returns None, which means the command goes to the next layer, when any
of the following holds:

- **Quoting.** A quote is unbalanced, or the line ends in a backslash.
- **Operators.** It contains any unquoted operator other than `|`: `;`, `&`,
  `&&`, `||`, `(`, `)`, `<`, `>`, a newline, a backtick, `$(` or `<(`. Two
  exceptions apply:
  - Redirects to /dev/null: `2>&1`, `>/dev/null`, `2>/dev/null`, `&>/dev/null`.
  - The leading prefixes `cd PATH &&` and `source .venv/bin/activate &&`. PATH
    must be plain: no expansion characters.
- **Expansion characters.** Any word contains, outside single quotes, one of
  `$`, a backtick, `{`, `}`, `*`, `?` or `[`. Brace expansion, globs and
  variables can all turn one written word into other argv, including a flag:
  a file named `--output=x` matched by a glob becomes a flag. A leading `~/`
  in a path is allowed and expanded by `parse`.
- **Environment assignments.** A stage starts with `NAME=value`, which covers
  `GIT_PAGER=`, `GIT_SSH_COMMAND=`, `GIT_EXTERNAL_DIFF=`, `PAGER=` and
  `LESSOPEN=`. The regex era rejected these by accident; the parser must reject
  them on purpose.
- **The head is not a bare name.** For example `/usr/bin/x`, `./x`, or a
  wrapper such as `env`, `sudo`, `timeout`, `xargs`, `nice`, `command` (other
  than `command -v`) or `exec`.

Unquoted globs: rejecting them costs some `ls *.py` and `grep … src/*.py`. The
corpus replay (§6) measures how much, and the judge handles those calls.

## 2. Matching argv against a head spec

```python
@dataclass(frozen=True)
class Spec:
    flags: frozenset[str]            # boolean flags, e.g. {"-n", "-r", "--stat"}
    valued: dict[str, Pattern]       # flags that take a value -> value shape
    positionals: tuple[int, int|None]  # min, max count
    positional_kind: Callable | None # e.g. path check, "no .git component"
    subcommands: dict[str, Spec] | None
```

Matching rules:

- **Exact flag names.** git and GNU getopt accept unambiguous prefixes of long
  options (`--out` means `--output`). Matching is exact, so a prefix is unknown
  and falls through. Nothing is matched with `startswith`.
- **Short-flag bundles.** `-rn` expands to `-r -n` when every letter is a
  boolean flag in the spec. An attached value (`-A3`, `-n20`) is accepted only
  for a valued short flag whose value matches its pattern.
- **Long-flag values.** `--x=y` and `--x y` are both accepted for valued long
  flags.
- **`--`.** It ends flag parsing; everything after it is positional.
- **No recognised value.** If a flag spelled `-…` is in neither `flags` nor
  `valued`, the call goes to the next layer.
- **Numeric shorthand.** Bare numeric flags (`head -30`) are listed per head.

## 3. Allowed heads (initial list)

All of these come from the 0.6.2 list, narrowed. The counts are from the guard
log, 2026-12-09 21:00 to 2026-12-10 19:40 (547 `tier2_safe` Bash calls). The
log holds about one day, so rare heads are under-counted.

| Head | Allowed shape | Notes |
|------|---------------|-------|
| `grep` `egrep` `fgrep` (449) | flags `-n -r -R -l -L -c -i -v -E -F -w -x -o -h -H -s -q -I`; valued `-A -B -C -m` (digits), `-e PAT`, `--include= --exclude= --exclude-dir=`, `--color=never` | First positional is the pattern unless `-e` is given; the rest are paths (§4). No `-f`. |
| `head` `tail` (411) | `-N`, `-n N`, `-c N`, `-q`; `tail` also `-f`/`-F` | Paths (§4). |
| `sed` (283) | exactly `-n`, then one script matching `^\d+(,(\d+\|\$))?p$`, then ≥1 path | Same as today, but on argv. |
| `cat` (99) | `-n` | Paths (§4). |
| `cut` (29) | valued `-c -f -b` (list), `-d` (one char), `-s` | Paths. |
| `wc` (21) | `-l -w -c -m` | Paths. |
| `ls` | short flags from `laAdhRrtSF1G` | Paths. |
| `sort` | `-u -n -r -f -h -V -b`, valued `-k` (key), `-t` (one char) | **No `-o`, `--output`, `--compress-program`, `-T`.** Paths. |
| `uniq` | `-c -d -u -i` | **At most one positional.** A second one is an output file. |
| `echo` | `-n -e`; any positionals | Expansion is already rejected by §1. |
| `git` (≈ 240) | **No global options** (`-C`, `-c`, `--git-dir`, `--work-tree`, `--exec-path`, `--config-env`, `-p`, …). Subcommands below. | Every subcommand is its own spec. |
| … `status` | `-s --short -b --branch --porcelain --ignored -uno -unormal -uall` | |
| … `log` | `--oneline --graph --decorate --first-parent --all --stat --name-only --name-status -p -i`, `-N`, valued `-n --format= --pretty= --grep= --since= --until= --author=`; revisions and `-- paths` | No `--output`, `--ext-diff`, `--textconv`. |
| … `diff` | `--stat --cached --staged --name-only --name-status --no-ext-diff`, valued `--diff-filter= -U`; revisions and `-- paths` | |
| … `show` | `--stat --oneline --name-only -s --no-patch`, valued `--format= --pretty=`; revisions and `-- paths` | |
| … `branch` | `-a -v -vv -r --list --show-current`; **no positionals** (a positional creates a branch) | |
| … `add` | `-A -u --all`; `-- paths` | |
| … `fetch` | `-q --prune --all --tags`; remote and refspec | No `--upload-pack`/`-u` (runs a command). |
| … `checkout -b` | `-b (feature\|feat\|fix)/NAME` | Same as today. |
| … `pull` | `-q --ff-only --rebase`; `origin BRANCH`, BRANCH not main/master | Same as today. |
| … `stash` | `list`, `show` only | **Narrowed:** push and pop go to the judge. |
| … `commit` | **dropped** | Commits go through the agent-git wrapper (Tier 2.5). |
| `gh` (85) | `pr\|issue\|run\|repo` × `list\|view\|status\|checks\|diff`; valued `--json --jq -q --state --limit -L --repo -R --head --base --author --label --search --interval`, `--watch --fail-fast --log --log-failed` | No `--web`. |
| `gh api` (18) | one endpoint positional; `--jq -q --paginate -i --include` | **No `-f -F --field --raw-field --input -X --method`.** gh switches to POST when fields are present. |
| `jq` | `-r -c -e -s -S -n -M`; filter, then paths (no `--arg`, §9) | Filter must not contain the `env` builtin or `$ENV`. This is the one deny check, on a data language, documented. No `--rawfile`/`--slurpfile`. |
| `curl` | the existing allow-list parser, unchanged | Already allow-only. |
| `say` | valued `-v VOICE`, `-r RATE`; text | No `-o`/`-f`. |
| `vt` | `vt title TEXT…` only | `vt CMD` runs CMD. |
| `mkdir` / `touch` | `-p` (mkdir only); paths with no component that casefolds to `.git` | Quoting and braces are already handled by §1. |
| `tree` | `-a -d -f --noreport`, valued `-L N`, `-I PAT` | No `-o`. |
| `file` | `-b -I -L --mime` | No `-C`, `-m`. |
| `kubectl` | `get describe logs top explain version cluster-info api-resources api-versions`, `config current-context\|get-contexts\|view`; valued `-n -o -l -c --context --tail --since`, `-A --all-namespaces --previous` | No `--kubeconfig`, `-f`, `--raw`. Secrets stay Tier 2 (k8s Secrets are not treated as sensitive). |
| info heads | `pwd hostname whoami uptime sw_vers true false :` (no args); `uname -a/-m/-r/-s`; `date [+FMT]`; `which type basename dirname realpath readlink(-f) stat(-L) wc du(-s -h -d N -k) df(-h -k) ps lsof pgrep md5 shasum sha256sum diff(-u -q --brief, two paths) test [ sleep printenv NAME…` (names that are not secret) | Each one still gets a flag list. |
| version heads | `python3/node/ruby/java --version`, `dotnet --version/--info/--list-sdks/--list-runtimes`, `xcodebuild -version`, `pip list/show/freeze`, `npm list/ls/outdated`, `brew list/info/search/outdated` | |
| `export` | `NAME=value` words only; no flags | |
| `open` | one http(s) URL | Same as today. |
| `pbcopy` `pbpaste` | no args | |
| tests / lint / build | `pytest`, `python -m pytest`, `npm test`, `npm run test\|lint\|build`, `dotnet test\|build\|format`, `cargo test\|build`, `go test\|build`, `ruff`, `black` | Running project code is accepted: the agent can edit the project anyway. pytest: **no `--basetemp`**, since pytest deletes that directory. |

**Dropped (to the judge):**

- `npm/yarn/pnpm/pip install` and `dotnet restore`: these run third-party code
  from the network.
- `git commit`, and `git stash push`/`pop`.
- `top`, `free`, `rustfmt`, `mvn`, `gradle`, `yarn`/`pnpm` test and build.

  None of these appeared in the window. They can return later as specs, but
  only when the data shows use.

**Decided 2026-12-10 (maintainer accepted the recommendations):**

- Drop installs, `git commit`, and `git stash push`/`pop`.
- Drop the unused info heads listed above.
- **Revised 2026-12-11:** the maintainer restored `icalBuddy` and `remindctl`
  (any arguments; neither writes files), `whereis`, `id` (flags only, one
  user), `command -v`/`-V` (never `-p` or bare `command X`, which run X), and
  `eslint`/`prettier` as project code (confined like `ruff`; no output file,
  config, rules dir or plugin flags).
- Keep `openclaw` broad. It is the only broad head, documented in code as an
  exception, and still subject to §1.
- Reject unquoted globs (§1).

## 4. Path facts (fixes Bash reads through symlinks and a secret cwd)

- **Effective cwd.** Start from the guard's cwd, then apply each `cd X` prefix
  in order.
- **Secret cwd.** If the effective cwd names a secret (`text_names_secret`, or
  after `realpath`), no Tier 2 for any head that takes paths.
- **Path positionals.** Every path positional of a read head is resolved
  against the effective cwd with `os.path.realpath`. The resolved path goes
  through the existing secret check. Symlinks are therefore followed: `cat
  alias.txt` pointing at `~/.ssh/config` is refused.
- **Path flag values.** Values of path-taking flags (`--include` is a glob, not
  a path) do not need this. No allowed flag takes a file path.

## 5. User `safe_bash` patterns

- **What they match.** They match `shlex.join(stage.argv)`, the canonical
  dequoted argv, one stage at a time. The raw text is never used.
- **What still applies.** They are still subject to §1 (operators, expansion,
  assignments, head shape) and §4.
- **Ownership.** They apply only from the root-owned store (unchanged).

## 6. Acceptance

1. **Red-team inputs.** Every input from the three red-team rounds is a red
   test first. The inputs are kept in work-state, not in the repo, until this
   merges.
2. **Corpus replay** (local only; log contents are never committed):
   - Replay every `tier2_safe` Bash input from `guard.jsonl` through the new
     detector.
   - Assert that newly approved ⊆ previously approved.
   - Report the retention percentage and the top commands that fell to the
     judge, so we can decide which specs to add.
3. **Existing tests.**
   - Run the full suite. Tests that asserted the old broad approvals (for
     example `git commit`, `npm install`) are updated to expect fall-through,
     each with a one-line reason.
   - Run the Linux-CI-shaped tier-2 tests with `--basetemp=/tmp/...` locally,
     because CI's tmp is under `/tmp`, which is a safe write dir.
4. **Live check.** After the human installs the release, run the scratchpad
   live check with the root runtime: `python -I`.

## 7. Out of scope here (same release, separate commits)

- Read/Grep/Glob secret checks for relative paths, a secret cwd, list-valued
  `paths` and Glob `pattern`. Share the helper with `agy_guard._names_secret`.
- Walking nested `.claude/worktrees` and validating each level.

## 8. Later

- A Tier 3 Bash judge upgrade: a stronger model, fed deterministic facts from
  `argv.py` (files written, redirects, exec-capable flags, resolved paths) as
  well as the raw command. C3 injection hardening is kept.
- ~~Moving `safe-patterns.json` to `/Library/Application Support/Phlegyas/`.~~ Done, §17.

## 9. As built (2026-12-10)

- **Invariant, refined.** The new Tier 2 approves a subset of what 0.6.2
  approved, with one exception. Quoted `|` and `>` inside an argument, as in
  `grep -n "a\|b"` and `grep "f() -> bool"`, are data. 0.6.2 refused them only
  because it did not parse quotes.
- **Replay result.** 1,342 unique Bash inputs from the guard log were replayed.
  - 115 of 116 earlier approvals are kept. The one lost is `git stash drop`,
    which was intended.
  - 43 commands are newly approved. Each is one of the quoted-operator cases
    above.
- **`cd` targets.** They keep 0.6.2's character set (`[\w./+-]+`), so no
  widening comes in through prefixes.
- **Kept from 0.6.2.**
  - `tail -f` and `kubectl logs -f`, because following a file is still a read.
  - `pip show` and `brew info`/`search`, as specs.
- **Not added.**
  - `jq --arg`: it takes two values, and no measured use.
  - `gh … diff`: it was not in 0.6.2.
- **Review fixes.**
  - The parser refuses whitespace other than space and tab. Without that, it
    looped forever on characters like `\x0b` or NBSP.
  - Recursive grep, `git diff`/`show`/`log` path operands and test, lint and
    build runs must stay inside the project or `/tmp`.
  - Dropped `grep -R` and `diff -r`/`-N`, which follow symlinks while
    recursing.
  - jq filters may not use `import` or `include`.
- **Deferred.** `agy_rules` still has its own tokenizer. Tier 2 no longer
  depends on it. Moving `agy_rules` onto `argv.py` is a follow-up.


## 10. Round-4 review (2026-12-11, gemini)

All seven findings fixed test-first (`tests/test_tier2_round4.py`). Rules added:

- No newline or CR inside a quoted word (§1); `cd` targets have no `..`
  component (bash `cd -L` is lexical, `realpath` physical).
- `source`/`.` of `[./].venv/bin/activate` only, resolved against the cwd at
  that prefix, inside the project.
- `Match.project_only`: tests, lint, builds and all `git` run only in the
  project; `/tmp` is a confinement base for reads and writes, never for code.
- `mkdir`/`touch` targets pass the Write check (`_check_file_operation`).
- `export` dropped; `kubectl -o` allow-listed (no `*-file=`), `-f` only on
  `logs`; `--cov-report` terminal-only; `--cov` never takes an option as its
  value; `gh --jq` checked like `jq`; `git pull` never a default-branch ref.
- Deferred to the Read/Grep/Glob PR: `grep -r` inside the project still reads
  a project `.env` (same class as the Grep tool; not a regression from 0.6.2).

Replay: 113 of 116 0.6.2 approvals kept (losses: `git stash drop`, and `git
status` in two `/var/folders` release temp dirs, which are not projects).

## 11. PR #43 review nits (2026-12-11)

- `git add` operands are path-checked (secret names, symlinks) and confined to
  the project, instead of relying on git's work-tree rule.
- §3 table corrected to the as-built specs: `tail -f/-F`, no `jq --arg`, and
  `diff` without `-r`/`-N`.
- Round 5 (gemini): `path::test` splitting is pytest-only (ruff, black,
  eslint and prettier open `a::b` as a file, so it is checked whole);
  `git fetch` takes remote/branch names only (no `+` or `:` refspecs);
  `_NOT_MAIN` ignores case; `icalBuddy editConfig*` goes to the judge, and an
  `any_args` spec now runs its check.

## 12. Round 3 finding 1 and 4: file tools (2026-12-11)

- One helper, `tier2_safe.names_secret(tool, input, cwd, extra)`, used by Tier 2 and `agy_guard` (with the payload `cwd`). It checks every path a file tool reaches: as written, joined to `cwd`, and after `realpath`. List values count. A search or listing tool (`Grep`, `Glob`, jetbrains search/list) with no path means `cwd`; other path-less tools (WebSearch, ToolSearch) are unaffected. Glob's literal prefix (components before the first `*?[{`) is anchored at its `path`, else `cwd`. Grep's `glob`/`include` are filename filters and are only checked literally.
- Glob wildcards that *could* match a secret (`**/*`, `.env*` beyond the literal name check) are not refused: Glob returns names, not contents.
- `grep -r` (Match.walk_secrets): each root (or `cwd`) is walked with `os.scandir`, no symlinks followed below the root, and refused on the first secret-named entry, an unreadable directory, or past `_WALK_CAP` (20,000) entries. No `--include` shortcut yet: replay showed only 3 recursive greps still reach Tier 2, none over a secret.
- Open: Claude Code's Grep tool (ripgrep) over a project with an ignored `.env`. It never appears in `guard.jsonl`, and the probe could not run (no Grep tool in subagents). Measure before adding a walk there.
- Worktrees: `_worktrees_below_repos` walks the unfolded path and requires `_is_repo` directly before every `.claude/worktrees/<name>`, replacing the first-marker `find` (which also mis-sliced on case-folding).

## 13. Round 7 (2026-12-11, gemini)

- `names_secret` fails closed: an input it can't place (relative with no cwd, a brace in a glob directory component, more than 2,000 glob matches) returns True, after the paths it *can* place are checked.
- JetBrains keys `directoryPath`, `directoryToSearch` and `subDirectoryRelativePath` are path keys, and `globPattern` is a glob pattern like Glob's `pattern` (`_GLOB_PATTERN_KEYS`).
- `_glob_targets` handles `\x` escapes. A wildcard directory component is matched against the real entries of the directory, then followed recursively; a wildcard in the last component, or `**`, stops there (Glob returns names).
- Content searches (`Grep`, jetbrains `search_in_files_by_text`) walk their roots with `skip_ignored=True`. Maintainer decision 2026-12-11: mirror ripgrep's defaults. Hidden entries are not entered. A secret-named candidate is skipped only when `git -c core.fsmonitor=false check-ignore -q --no-index` says it is ignored (at most 32 candidates, 2-second timeout; any failure counts it). Bash `grep -r` walks everything.
  - Known limit: ignored *directories* that aren't hidden (`node_modules`) are still walked, so a huge tree hits `_WALK_CAP` and goes to the judge.
- agy only: `bash_reaches_secret` tries every word of a parseable command as a path from the effective cwd, and checks the cwd and `cd` target, all after realpath. It's coarse (grep patterns count), which is fine for `force_ask` but not for Tier 2, which keeps its exact path facts.

## 14. Round 8 (2026-12-11, gemini)

- Measured with ripgrep 16.0.0: `-g '*'`, `-g '*.env'` and `-g '.en?'` all print an ignored, hidden `.env`. Any glob overrides the hidden and ignore rules. `search_filter(glob)` returns None (no filter: ripgrep rules, `skip_ignored`), a name regex (walk everything, and count a secret file only if its basename matches; credential directories always count), or True (`!neg`, a `/` after stripping leading `**/`, nested braces, a bad class: everything counts).
- `_git_ignores` adds `-c core.excludesFile=`. A `.rgignore`/`.ignore` in or above the root, which can re-include files, makes every ignore-skipped secret count again.
- JetBrains `search_in_files_by_text` reads ignored files (gemini), so it walks with filter True.
- agy `bash_reaches_secret`: cwd first; unparseable commands are split with `_TOKEN_SPLIT`; each word's `=` pieces are tried; globs are expanded (`glob.glob`, up to 64 matches). Word cap 2,000; past it, force_ask. The agy replay flips nothing; the 6 ask→force_ask entries come from the maintainer's newer `sensitive_files` entry.
- Glob: `_expand_braces` runs first (no nesting, at most 64 alternatives). Wildcard components, the last included, match real entries; directory and symlink matches are checked after realpath, plain-file matches aren't (Glob lists names). `**` runs `_double_star_hits`: credential directories (`_SECRET_PATH_PATTERNS`) and symlinks resolving to a secret, no symlinks followed, capped at `_WALK_CAP`. So `**/*.py` goes to the judge in a tree holding a link to `~/.ssh`.
- `_glob_component_regex` handles `[!]...]`/`[]...]`, and raises ValueError on a class that won't compile, which means "can't tell".

## 15. Round 9 (2026-12-11, gemini): narrow the model

The lesson after rounds 7–9: modelling ripgrep, Glob and bash precisely keeps leaking. So, as for Bash, only the simple shapes are modelled, and anything else counts as "may read a secret".
- `search_filter(glob, include)`: tokens split on whitespace. Every token must be `(**/)*\*.(ext|{a,b})`; otherwise True.
- Ripgrep rules (`skip_ignored`) apply only with no `!` rule anywhere that can reach the search. `_negation_outside` reads `.ignore`/`.rgignore` in every ancestor. It reads `.gitignore`, `info/exclude` and the global excludes (`~/.config/git/ignore`, `git config --global core.excludesFile`) only up to the enclosing repository's root (measured with rg 16: a parent repo's `!.env` doesn't reach a nested repo, but does reach a subdirectory of the same repo). An ignore file with `!` met while walking restarts the walk without the rules.
- Glob: `..` in any brace alternative refuses; `_double_star_hits` takes user `sensitive_files`.
- agy fallback: `_shell_words` adds the words of `shlex` (posix, `punctuation_chars`) to the coarse split. Braces: `_expand_braces`, or literally and per fragment when unbalanced or nested (PromQL `{__name__=~…}` and Python dicts must not prompt). Globs: `iglob` with an `islice` of `_BASH_GLOB_CAP + 1` (1,000); over that means yes.

## 16. Round 10 (2026-12-11, gemini)

- Grep `type` means filter True (rg types can name dotfiles).
- `_info_excludes(.git)`: directory -> `info/exclude`; file -> `gitdir:` (+ `commondir`) excludes, None (meaning negation) if unreadable. Used for ancestors and for `.git` entries met while walking.
- agy: nested balanced braces in a word without whitespace -> force_ask (a word with whitespace was quoted: no expansion). `iglob(recursive=True)`. `-xVALUE` tries VALUE. In unparseable commands every `cd T` adds T as a base for all words.
- `_has_negation` treats files over 256 KiB as negating.

## 17. `safe-patterns.json` moves to `/Library` (2026-12-11)

`safe-patterns.json` was the only Tier 2 loosening input still under `~/.claude`, which an agent can write. Since 0.5 it already loosened only when root-owned, but its directory was not checked. A root-owned file in an agent-writable directory can be replaced by rename.

- **Authoritative:** `/Library/Application Support/Phlegyas/safe-patterns.json`, beside `policy.json` and `trusted-scripts.json`. It loosens only when it is a regular file with one link, owned by root and not group- or world-writable, **and** its directory passes `policy.check_owner_and_mode`. Otherwise only `sensitive_files` apply, and `notes` gets a `safe_patterns_unprotected` entry.
- **Legacy `~/.claude/safe-patterns.json`:** still read, for `sensitive_files` only, **even when root-owned**. Its `sensitive_files` are unioned with the new file's. If it has loosening keys, `notes` gets a `safe_patterns_legacy` entry.
  - We chose this over ignoring the old file, which would drop tightening rules people rely on. We also rejected honouring the old file during a transition, since that keeps the hole open.
- **Visibility:** the guard copies the store's notes into a `notes` field of the `guard.jsonl` record. Notes never change a decision, and nothing goes to stderr per call.
- **Upgrade cost:** a root-owned `~/.claude` copy installed per the 0.5/0.6 Upgrading notes stops loosening. The human re-installs it at the new path, so this is a minor version bump.
- **Self-tests:** the root install smoke-tests as `nobody` with `HOME=/var/empty`, and from now on it loads the `/Library` file.
  - The Claude guard's self-test builds `SafeOperationDetector()` without a user store, so it is unaffected.
  - The agy self-test reads only `sensitive_files`, which can only tighten. In theory an entry matching `ls` could turn its `ask` sample into `force_ask` and fail the install. Residual risk: accepted, documented here. `install-agy-hook.sh` also runs the agy self-test as the real user with the real `HOME`, so a `~/.claude` entry can fail it in the same way.
- **Tests:** `conftest.py` points both paths into the per-test tmp dir, so no test reads the installed or home-folder file.

### 17.1 Gemini review of #52 (2026-12-11)

1. **High: a malformed legacy file wiped out the root rules.** `sensitive_files: null` in `~/.claude/safe-patterns.json` raised `TypeError` from `SafePatternStore()`. As a result:
   - `agy_guard` fell back to `extra = []`, dropping the root-owned `/Library` `sensitive_files` (`force_ask` -> `ask`);
   - `approver_mcp` crashed on startup;
   - the guard skipped Tier 2 for every call.

   Fixes:
   - Every key must be a list; anything else counts as empty, and a string is no longer iterated character by character.
   - Each file is loaded under its own `try`, so a failure costs only that file and leaves a `safe_patterns_invalid` note.
2. **Low-medium: a blank `sensitive_files` entry (`""`) matched every path** and disabled Tier 2 Write/Edit. Blank entries are now skipped, and so are blank `safe_tools` and `safe_write_dirs` entries.
3. **Hardening:**
   - `_read` opens the directory with `O_DIRECTORY | O_NOFOLLOW`, checks it with `fstat`, and opens the file relative to it (`dir_fd`). The directory checked is therefore the one read, with no rename window.
   - The size is rechecked after `read`, in case the file grew after `fstat`.

## 18. agy: hidden command names, and two `bash_reaches_secret` corners (2026-12-11)

**Not ported onto `argv.parse`.** `parse()` refuses anything that isn't a plain pipeline, and `agy_rules` exists to inspect exactly those commands. A port would either deny every `;`, `&&` or substitution through the mention fallback, or stop looking inside them. Both are wrong for a deny-detector. `agy_rules` keeps its lenient `shlex` reading. The one idea taken from `argv.py` is that a name you can't know statically is unsafe.

- **Hidden heads.** Some segment heads contain `$`, a backtick, a brace or a glob character: `$'\x61wk'`, `${X:-awk}`, `A=awk; … $A`, `` `echo awk` ``, `$(echo awk)`, `{awk,x}`, `aw?`. None of these was caught. agy needs only the first pipeline stage allow-listed, so `cat x | $'\x61wk' 'BEGIN{system("id")}'` ran. Now, when any head is hidden, every word of the command is held to both the awk and the sort rules. That denies `$X 'BEGIN{system(...)}'` and `${S:-sort} -o f`, while `$HOME/bin/tool file` and `${EDITOR:-vi} notes.md` are left to agy.
  - Residual: words after a wrapper (`xargs $X …`, `env $X …`) are not treated as hidden heads, because `xargs -I{}` and `find -name '*.py'` would start being denied.
- **Sequential `cd`s.** `cd a; cd b; cat z` resolved each target against the starting cwd only. Targets are now resolved against every directory reachable before them. Earlier directories stay candidates, since a `cd` can fail or sit behind `||`. Capped at 32 candidates; past the cap, the call counts as reaching a secret.
- **Escaped space in nested braces.** `_word_reaches_secret` reads whitespace in a dequoted word as quoting, under which bash expands no braces. `shlex` turns `\ ` into a plain space, so `{a\ b,{.ssh,x}}/f` skipped the check, although bash expands it. Now, if the command has a backslash followed by whitespace, a copy is lexed with a placeholder in its place. Any word that holds the placeholder and has balanced nested braces counts as reaching a secret.
- `bash_reaches_secret` is only used by `agy_guard`, so the Claude guard is unchanged.

### 18.1 Gemini review of #57 (2026-12-11)

1. **False denials.** `[`, `[[` and `{` counted as hidden heads, and one hidden head held every word in the command to the rules. Now:
   - test builtins and group words are not hidden;
   - only the hidden command's own arguments count (or what follows it, for a `$(...)` or backtick name);
   - awk-program and `--compress-program` patterns always apply;
   - the other awk and sort rules apply only when the name mentions awk or sort, or is a plain glob matching one (`sor?`). So `$KUBECTL get pods -o json` is left to agy.

   Residual: `$'\x73ort' -o f`, a sort that writes a file rather than one that runs code.
2. **Keyword prefixes.** `!`, `if`, `then`, `else`, `elif`, `do`, `while`, `until`, `coproc` and `{` hid even a plain `awk` or `sort`. They are now skipped, as assignments are, for every check.
3. **Quoted alternative in unquoted nested braces** (`{x,{f,'a b'}}`). The escaped-space check was replaced by `_unquoted_nested_brace`, a quote-aware scan of the raw command. Braces inside quotes and `${...}` don't count.
4. **`cd -P`, `cd --`, `pushd`.** Options are skipped to reach the target, and `pushd` is followed like `cd`.

## 19. Lists of safe pipelines (2026-12-14)

The Tier 3 measurement (`.specify/features/tier3-judge/reviews/measure-2026-12-11.md`) found that 91% of unique Bash commands from two weeks of transcripts fell through to Tier 3. Many were two or three read-only commands joined by `&&` or `;`, for example `git status && git log -1` or `grep x f | head; grep -c y f`. Each part was safe on its own.

`argv.parse` now accepts:

```
[cd PATH && | source .venv/bin/activate && ]... PIPELINE [&& PIPELINE]...
PIPELINE [; PIPELINE]...          (only without a cd/source prefix)
```

and returns every stage of every pipeline, in order, in `Parsed.stages`. Consumers already check each stage, and `bash_reaches_secret` already reads the words of every stage, so neither changes.

Rules:
- **`cd` and `source` stay leading prefixes.** One after a pipeline (`git status && cd x && ls`, `ls && cd /`) is refused. Otherwise it would move or change what later stages run with, and the check would have looked somewhere else.
- **`;` only when there is no prefix.** In `cd x; ls`, or `cd x && a; b`, a failed `cd` leaves the later part running in the old directory. The project and secret-path checks would then be judging the wrong cwd. With no prefix, every part runs in the hook's cwd whether or not an earlier part fails.
- **Still refused:** `||` (it runs the right side only when the left fails, and with `cd` the same cwd problem applies), `&`, newlines, and empty parts (`a &&`, `a; ; b`).
- A `/dev/null` redirect may sit directly before `;` (`ls 2>/dev/null; git status`).

Measured on the same corpus: Tier 2 approvals rose from 512 to 787 unique commands (6.5% to 10.0%). After §19.1: 711 of 7,940 (9.0%).

### 19.1 Gemini review of #59 (2026-12-14)

1. **The agy secret scan got weaker** (reproduced live). Before lists parsed, `builtin cd sub && cat f`, `command pushd sub; cat f`, `eval "cd sub" && cat f` and `bash -c "cat alias" && true` fell to `bash_reaches_secret`'s conservative scan, which follows `cd`/`pushd` through any wrapper and splits quoted text. Once they parsed, they took the exact-argv path with no cd targets and stayed unsplit: `force_ask` became `ask`. Fix: `bash_reaches_secret` uses the exact path only for a single pipeline (`Parsed.pipelines == 1`). Lists always get the conservative scan, as before.
2. **Checked before the first part runs** (reproduced live). `git pull origin feat && cat pulled_link.txt` was judged against the tree before the pull. The pull then checked out a symlink to `~/.ssh/id_rsa` (or a `.env`), and `cat` read it. As two separate calls, the second is refused. Fix: every stage of every pipeline before the last must pass `tier2_bash.leaves_files_alone`, an allow-list of heads that write nothing when they match: reads, `echo`, `say`, `vt`, `ps` and the like, plus git `status`/`log`/`diff`/`show`/`branch`/`fetch` and `stash list|show`, with no write paths (`sort -o`, `tree -o`, `uniq IN OUT`). Pull, checkout, add, touch, mkdir, tests, linters, builds and openclaw may appear only in the last pipeline.

### 19.2 Gemini re-review of #59 (2026-12-14)

- **`git stash list` forwards options (present on main since the allow-list began).** `builtin/stash.c` parses its own options, consumes `--`, and hands the rest to `git log` without a `--`. So `git stash list -- --output=PATH` wrote arbitrary content anywhere (reproduced live). `leaves_files_alone` then let it precede `pytest`, which imported a planted `conftest.py`. Fix: `stash list` has `max_pos=0`; `stash show` adds `_no_dash_positional` (it keeps `--` as a pathspec separator today, so this is defence in depth). `git log`/`diff`/`show` keep `--` as a separator; that was verified live.
- Notes, not gaps: `diff.external`, textconv and `core.fsmonitor` come from git config, which is already inside the project trust boundary (`confine_cwd`). `git fetch --tags` writes tag refs and can trigger auto-gc hooks, but never touches the work tree, so it adds no ordering gap.

### 19.3 Gemini sweep for forwarded and response-file arguments (2026-12-14)

The sweep covered every head and subcommand in `tier2_bash.py`. Two findings, both present on main, both reproduced live:
- **`@file` response files.** pytest (`fromfile_prefix_chars="@"`) and ruff (`argfile`) splice a file's lines into argv, after `--` too. `_absolute("@/tmp/x")` treats the word as relative, so it resolved inside the project and confinement passed. Effects: tests from `/tmp` ran, `ruff --output-file` wrote outside the project, `ruff format` rewrote files outside it, and `pytest @alias.txt` printed a symlinked key in an error message.
- **`pytest -- -p MODULE`.** `consider_preparse` scans raw args for `-p` without stopping at `--`, so the plugin was imported.

Fix: `match_stage` refuses any `@`- or `-`-shaped positional for `_PROJECT_CODE` categories (pytest, ruff, black, eslint, prettier, builds). `_word_reaches_secret` also checks `word[1:]` for `@`-words, so agy sees `@alias.txt`.

Swept clean (`--` honoured, `@` not expanded): git log/diff/show/add, gh, kubectl, black, jq, tree, sort, uniq, sed, grep, file, shasum, diff, stat, du, df, readlink, realpath, basename, dirname, which, pgrep, curl (refuses `--`), vt, icalBuddy, remindctl.

Follow-up (Gemini, same day): argparse expands every standalone `@` token before parsing flags, so `pytest -k @/tmp/x` (also `-m`, `--tb`, `--cov`, `-W`) ran tests from outside the project, and `-k @alias.txt` leaked line 2 of a key. Project code now refuses an `@` word anywhere in argv. `_word_reaches_secret` strips an attached short option before checking for `@` (`curl -d@alias.txt`).

