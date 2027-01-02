# Decision: phlegyas-tune

**Version:** 1.1
**Date:** 2027-01-02
**Changes:** Adds the weekly review (D9).

## Problem

The guard can run a check in `log` mode, where it only records what `enforce` would do. Nobody
can tell from raw JSON lines whether enforcing would stop three calls or three hundred, or
whether those calls were real. So checks stay on `log`, or get enforced blind.

## Use case

Someone who has run the guard for a while asks: what would change if I enforced this, and which
of my own rules are too wide or unused? They get an answer from their own log, on their own
machine, and then decide.

## Decisions

| ID | Decision | Why |
|----|----------|-----|
| D1 | Two subcommands that never feed each other. `report` reads the log and prints no configuration. `draft` takes the human's choices as flags, starts from the installed file, and never reads the log. | Agents write the text in the log. If nothing carries log text to a draft, it can't argue for an allow rule. |
| D2 | `draft` only tightens: a higher mode, or one loosening rule removed. | Loosening needs a person to write and read the rule. |
| D3 | Nothing is installed. `draft` prints the file and the `sudo` steps. | Same as `phlegyas-trust` and `phlegyas-rules`. |
| D4 | It reads the local `guard.jsonl`, files it is given, or stdin. No log server is needed. | Most users have none. Those who do can export raw lines. |
| D5 | The report is counts and fixed wording. Log text appears only with `--examples`, clipped and escaped. | An agent may read the report, so log text is a way to inject instructions. |
| D6 | Likely false alarms are labelled as guesses and lead to no change. | An agent can shape a command to look harmless. |
| D8 | The report covers: what `enforce` would stop, by class and by session mode; likely false alarms; rules that are too wide; rules not seen in use. It leaves out the guard's self-tests. | Approved scope: these are the questions someone asks before they enforce a check. |
| D9 | The weekly review is the plain report on a schedule, written to a file. No model runs, and nothing is drafted or proposed. | It must only report. A model would read agents' text with nobody watching (D5). |
| D7 | `report` ships first, `draft` second. | The report is useful alone and carries no risk of a wrong file. |

## Alternatives

- **One command that reports and proposes settings.** Rejected: log text would shape the proposal (D1).
- **`jq` recipes in the docs.** Rejected: overlapping fields make double counting easy, and older
  lines need the gate's own code to find their classes.
- **A model that reads the log.** Rejected for the tool: it costs money, can be steered by the
  text it reads, and counting needs no model.

## Out of scope

Changing Tier 1 patterns, proposing allow rules, and reading `judge.jsonl`.
