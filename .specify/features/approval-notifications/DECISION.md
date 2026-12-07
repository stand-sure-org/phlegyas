# DECISION.md: Approval Notifications & Signed Decisions

**Version:** 1.3 (User answers, 2026-12-07)
**Date:** 2026-12-07
**Changes:** 1.3: added D11 (Swift code in a separate repo). 1.2: added D8 (Tier 3 risk labels on the hook path), D9 (notifications through
home-notify, generalized) and D10 (Apple identity: Team ID and bundle id). D9 settles the Hue
conflict noted in 1.1. 1.1 added D7 (Developer ID + notarization, not the Mac App Store).
**Status:** Substrate shipped in phlegyas 0.4.0 (2026-12-07). App spec in DESIGN v2.0, SPEC.md
and PLAN v2.0.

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
| D7 | **Distribution (2026-12-07): Developer ID signed and notarized, shipped as a Homebrew cask and a GitHub release. Not the Mac App Store.** See below. |

Note on D1: the Hue nudge was first listed as going through home-notify. DESIGN Q3 (settled
2026-12-04, after the Delphi round) moved it to Hue CLIP v2 called directly from Swift. DESIGN
follows Q3. The 2026-12-07 brief again said "Hue nudge via home-notify", so this needs the user's
confirmation (DESIGN §11).

### D7: why not the Mac App Store

App Store apps must be sandboxed. This app's job conflicts with the sandbox at every point:

| The app must | Under the App Sandbox |
|---|---|
| Watch, read and write `~/.claude/pending-approvals/` continuously | Outside the container. It needs a user-chosen folder bookmark (powerbox) or a temporary-exception entitlement, and App Review rejects those exceptions for paths like this. |
| Read root-owned `/Library/Application Support/Phlegyas/` (policy, trust anchors) | Outside the container. It needs another exception. |
| Run from login as a long-lived daemon, restarted if it crashes, and later install a privileged helper that writes trust anchors | A login item is allowed. A root `SMAppService` daemon that writes outside the container is not. |
| Hold Secure Enclave keys bound to its own code signature | Possible either way. Developer ID needs a provisioning profile for the keychain access group (see DESIGN §9). |

Every workaround either weakens the sandbox until it means nothing, or adds a user-chosen bookmark
that an agent could steer. The sandbox adds no protection here anyway: the threat is a same-user
agent outside the app, not the app itself.

Developer ID gives the properties that matter: a stable Team ID that the keychain and Gatekeeper
check, a hardened runtime and Apple notarization. Homebrew cask fits how the user already installs
tools. The GitHub release carries the notarized artifact and its checksum.

### D8: hook-path requests get a Tier 3 risk label (answers DESIGN §11 Q1)

Decided 2026-12-07: run the Tier 3 AI evaluation on the hook path so hook requests get a real
risk label instead of UNCLASSIFIED (effective `high_risk`). This is what lets a supervisor or a
phone approve lower-risk requests within their ceilings.

Constraints that follow from it (to be designed in DESIGN §5/§10):
- Run it only when a request becomes pending (blocking mode), not on every tool call, so the
  common path stays fast and offline.
- The label only decides *who may approve*; it never approves anything. Every approval is still a
  signed decision.
- Treat the label as attacker-influenced: the operation text is agent-controlled and may try to
  talk the model down. Keep the C3 prompt-injection hardening, take the higher of the rule-based
  and AI labels, and default to `high_risk` on any error, timeout or missing API key.
- The guard needs an API key at that point; it must come from the protected environment (fnox),
  never from the agent's environment.

### D9: notifications go through home-notify, generalized (answers DESIGN §11 Q12)

Decided 2026-12-07: the Hue nudge goes through home-notify (the user's own notification service),
not CLIP v2 from Swift. Generalize it: the app sends a small, fixed notification event (request
id, risk, count; never operation text or secrets) to a pluggable notifier, and home-notify is the
first implementation. Hue, and later other channels behind home-notify, need no Swift changes.
This replaces DESIGN Q3's CLIP v2 decision of 2026-12-04.

### D10: Apple identity (answers DESIGN §11 Q3, in part)

- Team ID `WYDW5YU7D6`. A Developer ID Application certificate is issued (valid to 2028-01-01) and
  installed with its private key in the login keychain.
- App ID: `com.standsure.phlegyas.*` (wildcard). The app's bundle id will sit under it (for
  example `com.standsure.phlegyas.menubar`).
- Open: whether the capabilities the app needs (keychain access group, time-sensitive
  notifications) work under a wildcard App ID with a Developer ID profile, or need an explicit
  App ID. Spike A0 answers this.
- Open: where the signing and notarization secrets live for CI.

### D11: the Swift app lives in its own repo (answers DESIGN §11 Q2)

Decided 2026-12-07: the app goes in a separate repo (working name `stand-sure-org/phlegyas-app`),
not `apps/macos/` in phlegyas.

- phlegyas stays a focused Python package: Python-only CI on Linux, PyPI releases on its own tags.
- The app has its own tags, notarized cask releases, macOS runners and the Apple signing and
  notarization secrets, kept out of the repo with the most contributors and workflows.
- The Swift/Python contract stays tested: phlegyas publishes the shared test vectors (canonical
  bytes, signed decisions) as the single source of truth, and the app's CI checks out a pinned
  phlegyas tag and runs the Python verifier against Swift-signed decisions.
- Cost accepted: a contract change needs a PR in each repo, and the app pins a phlegyas version.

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
- Distribution as a Homebrew cask and a GitHub release (D7).

**Out (for now):**
- iOS.
- Pushover.
- Making the Slack channel work again (left as a possible future plugin).
- Migrating skant (follow-up).
- Running phlegyas's Python inside the app bundle (rejected in D2).
- The Mac App Store (D7).

## Estimate

**21+ points. Too large for one unit, so it is decomposed in PLAN.md into phases of ≤ 8 points.**
