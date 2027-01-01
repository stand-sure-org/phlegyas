# DESIGN: phlegyas-tune

**Version:** 1.0
**Date:** 2027-01-01
**Changes:** First version (from SPEC 1.0, DECISION 1.0).

## Shape

- `phlegyas/tune_log.py`: reads lines into checked `Row` objects. The only code that touches raw log text.
- `phlegyas/tune.py`: the report (a plain dict), its text form, and the CLI `phlegyas-tune`.
- `draft` gets its own module later and may not import `tune_log`; a test holds that line (D1).

## Counting

1. **Did and would are separate.** A line with tier `gated_action_uncovered` or
   `approvals_skipped` was stopped. Otherwise the recorded `would` says what `enforce` would do.
2. **Order follows the guard.** Lines that ended before the gate (Tier 1, broken deny rules, guard
   errors) have no class.
   The gate runs before the skipped-approvals step, so a call both would stop counts once.
3. **No recorded `would`** (a line worked out again): `deny` if the line says `noninteractive`,
   `ask` if it says it isn't, else unknown.
4. **Tiers 1 and 2 are not replayed as truth.** They depend on the folder, the files and today's
   rules. Only the gate's finder is replayed, because it reads nothing but the call.
5. **The log never holds the human's answer**, so the report doesn't say a question was needless.

## Guesses about Tier 1 denials

For a Bash denial whose input is whole, and which Tier 1 still denies today:

- **Only in quoted text:** with quoted strings and heredoc bodies removed, Tier 1 no longer
  denies it. Not guessed when the command names a shell, `eval`, `ssh`, `xargs` or an
  interpreter, since those can run quoted text.
- **Scratch folder:** every target of the recursive delete is a plain path below `/tmp`,
  `/private/tmp` or `/var/folders`, with no `..` and no glob at the top. A variable counts only
  if the command sets it exactly once, to a plain path.
- **Build output:** every target's last part is a well-known output folder (`node_modules`,
  `dist`, `.venv` and so on).

## Rule checks

- Rules are matched as Tier 2 matches them: the command is parsed, each stage the built-in list
  doesn't know is joined again, and the first matching rule gets the credit.
- The samples are a fixed table in the code, never taken from the log. A nonsense command is
  one of them, to catch a rule that matches everything.
- The report names a rule by its position and its regex. The regex comes from the user's own
  file, not from the log, and is escaped like any other text.

## Residual risks

- The log is writable by any process running as the user. Forged lines can skew the counts. The
  report says so, and a draft doesn't depend on them.
- A guess can be wrong in both directions.
