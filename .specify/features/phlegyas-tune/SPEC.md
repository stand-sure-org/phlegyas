# SPEC: phlegyas-tune

**Version:** 1.2
**Date:** 2027-01-02
**Changes:** Adds the weekly review (from DECISION 1.1).

## Reading the log

| ID | Requirement | Source |
|----|-------------|--------|
| FR-001 | Reads `~/Library/Logs/phlegyas/guard.jsonl` by default, or the files named, or stdin for `-`. | D4 |
| FR-002 | Line order doesn't matter, and an exact duplicate line counts once. | D4 |
| FR-003 | A line that isn't a JSON object, or is longer than the guard ever writes, is skipped and counted. A field of the wrong type never stops the report. | D5 |
| FR-004 | Self-test lines (the guard's own dangerous sample, denied by Tier 1, no session id) are left out and counted. | D8 |
| FR-005 | The report starts with the first and last time and the number of lines used. `--days N` keeps the N days before the newest line, drops lines without a valid time and says how many. | D4 |

## The report

| ID | Requirement | Source |
|----|-------------|--------|
| FR-010 | Counts calls by hook, decision and tier. An agy `ask` is shown as "left to agy's own permissions", never as a phlegyas question. | D5 |
| FR-011 | For each gated class: calls whose classes include it, what `enforce` would do, and what it already did. Also, per class, where the action was found: a direct call, part of a longer command, only in quoted text (a guess), or can't tell. | D8 |
| FR-012 | A line without `classes` is checked again with the gate's own finder. The result is added to the recorded class and counted as "worked out again". A shell call that was cut or masked is also counted as incomplete, since it may hide more. | FR-011 |
| FR-013 | For sessions that skip approvals: calls, calls that would be asked about or denied, and sessions. | D8 |
| FR-014 | A combined total counts a call once, even if two checks would stop it. | FR-011 |
| FR-015 | Sessions by permission mode. A line without it uses `approvals_skipped.session`, else "not recorded". | D8 |
| FR-016 | Tier 1 denials by kind, with guesses for "only in quoted text", "scratch folder" and "build output", labelled as guesses. Denials whose call was cut or masked in the log get no guess and are counted. | D8 |
| FR-017 | Each of the user's `safe_bash` rules is tried against fixed sample commands that change things. Samples Tier 1 denies anyway are left out. | D8 |
| FR-018 | Each of the user's safe rules and trust store pins shows how often it was used in this log. Zero reads "not seen in this log", with the reminder that the MCP approver logs elsewhere. | D8 |
| FR-019 | `--json` prints the same facts as JSON. | D5 |

## Safety

| ID | Requirement | Source |
|----|-------------|--------|
| NFR-001 | `report` writes no file, runs no command and makes no network call. | D3 |
| NFR-002 | Without `--examples`, no free text from the log is printed. An unknown tier, mode or decision is shown as `other`. | D5 |
| NFR-003 | With `--examples N`, text is cut, and control, ANSI and bidi characters are escaped. | D5 |
| NFR-004 | The report prints no configuration and no install command. | D1 |

## Weekly review

| ID | Requirement | Source |
|----|-------------|--------|
| FR-020 | `deploy/tune-weekly.plist.example` runs `report --days 7` once a week from the installed runtime and adds the output to a file. It runs nothing else, and never with `--examples`. | D9 |

## Draft

| ID | Requirement | Source |
|----|-------------|--------|
| FR-030 | `draft policy --enforce CLASS` (repeatable) and `--enforce-skipped` raise modes in the installed policy. Lowering is refused. | D2 |
| FR-031 | `draft safe-patterns --remove RULE` (repeatable) removes the `safe_bash`, `safe_tools` or `safe_write_dirs` entry with exactly that text, and every copy of it. `sensitive_files` can't be changed. | D2 |
| FR-032 | Keys it doesn't know are kept. An installed file that is missing, invalid, or not protected the way the guard requires is refused, with a pointer to `phlegyas-setup`. | D3 |
| FR-033 | The file goes to stdout and the install steps to stderr. The result is checked with the guard's own parser first. | D3 |
| FR-034 | If nothing would change, or one of the rules isn't found, nothing goes to stdout and the exit code is 1. | FR-033 |
