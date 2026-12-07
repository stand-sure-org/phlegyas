# DECISION.md: Approval Notifications & Signed Decisions

**Version:** 1.0
**Date:** 2026-12-04
**Status:** Scoping complete, design drafted, awaiting Delphi review

---

## Use Case

When an operation needs a human, phlegyas writes a pending approval to
`~/.claude/pending-approvals/<request_id>.json`. Then the blocking hook or `poll_approval` waits for
someone to decide. As of 2026-12-04, **no decision path reaches the human**:

| Channel | State |
|---|---|
| Slack | Bot answers `account_inactive`. Every post fails. |
| macOS `osascript display notification` | Shows up as coming from Script Editor, with no buttons. Easy to miss or silenced. |
| File queue | Works, but nobody watches it. 22 unseen pending files were found on 2026-12-04. |

A sibling project, skant, hit the same wall with `terminal-notifier -execute`, which failed with
`rc=3` because notifications were disabled. Its last release was in 2017, which is a red flag.

## Security finding (drives the scope)

`hook_blocking.poll_for_resolution` reads only the `status` field. It checks no signature, does not
check who decided, and does not check that the request still matches what was approved. File modes
(0600/0700) only keep out *other users*, and every agent runs as the same user. So:

- **Any agent can approve its own request** by writing `"status": "approved"` into its queue file.
- Any agent connected to the MCP server can call `submit_approval` (the "human" path) or
  `supervisor_approve`.

`approval-delegation/DESIGN.md` §"Trust Boundary Reality Check" accepted that supervisor approval
was "not a cryptographic boundary". Adding Approve buttons on top of an unauthenticated store would
make the gate *look* safer than it is. Signed decisions are therefore in scope from the start, not
deferred.

## Decisions (user, 2026-12-04)

| # | Decision |
|---|---|
| D1 | **Channels:** a native macOS menu-bar app, **ntfy**, a **Hue** light nudge (home-notify), and **Telegram** inline buttons. Pushover is rejected because it has no action buttons. |
| D2 | **App stack:** a Swift menu-bar app, Developer ID signed and notarized. Python phlegyas stays Python. The app works through the existing file queue. |
| D3 | **Human approvals require Touch ID, every time.** |
| D4 | **Coordinator and supervisor agents can sign on behalf of the agents they administer.** Requests they cannot or will not decide escalate up the chain to the human. |
| D5 | **ntfy:** hosted ntfy.sh is fine. The server URL stays configurable so self-hosting remains an option. |
| D6 | **The phone is Android** (Pixel). ntfy and Telegram behaviour is verified against the Android apps; iOS is out of scope. |

## Business value

- Blocked agents get unblocked from wherever the human is: at the desk (banner), away (phone), or
  in the room (light).
- Approvals become attributable and unforgeable for humans, and bounded by grants for supervisors.
  This turns the gate from advisory into an actual boundary.
- The signed app is reusable infrastructure. skant's dead banners can route through it later.

## Scope

**In:**
- Signed decision records and verification in Python.
- A delegation grant model for supervisors.
- The Swift menu-bar app as the single daemon: queue watcher, notifier fan-out, decision signer.
- The ntfy and Telegram channels.
- The Hue nudge.
- Retiring the unsigned `submit_approval` decision path.
- Tier 1 defence-in-depth rules.
- Signing, notarization and launch-at-login packaging.

**Out (for now):**
- iOS.
- Pushover.
- Making the Slack channel work again (left as a possible future plugin).
- Migrating skant (follow-up).
- Running phlegyas's Python inside the app bundle (rejected in D2).

## Estimate

**21+ points. Too large for one unit, so it is decomposed in PLAN.md into phases of ≤ 8 points.**
