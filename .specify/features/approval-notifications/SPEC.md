# SPEC.md: Phlegyas macOS approval app

**Version:** 1.0
**Date:** 2026-12-07
**Changes:** First functional spec for the app. Design detail is in DESIGN v2.0; phases are in
PLAN v2.0.

Actors: **the human** (the Mac's owner, with a Pixel phone), **an agent** (Claude Code, a Cygnus
worker, or agy), **a supervisor** (a Cygnus supervisor or coordinator agent), and **the guard**
(the phlegyas PreToolUse hook in blocking mode).

## US1: See what is waiting (Slice 1)

As the human, I see every request that is waiting for me, from the menu bar, within a second or
two.

- AC1.1 A v3 pending record that appears in the queue dir shows in the menu within 2 s (FSEvents),
  or within 30 s if events were dropped (rescan).
- AC1.2 Each entry shows the tool, the head of the operation, the agent and workflow (labelled as
  agent-supplied), the display category (`UNCLASSIFIED` on the hook path) and a countdown to the
  end of the human wait. It follows the phase rule in DESIGN §8.2, so the countdown never runs
  past the guard's own deadline.
- AC1.3 An entry disappears when the request is consumed, expires, or (after 0.6.0) has an outcome
  file or a dead waiter.
- AC1.4 Records that aren't schema 3, symlinks, non-regular files and files over 8 MiB are ignored.
- AC1.5 A record whose `op_hash` doesn't match its own `operation_c14n` is shown as *tampered* and
  can only be denied.

## US2: Approve at the Mac with Touch ID (Slice 1)

As the human, I approve one request after seeing all of it, and my fingerprint is the approval.

- AC2.1 Approve is offered only in the detail window, which renders the full operation from
  `operation_c14n` losslessly (escapes for bidi, control characters and ANSI; a diff for
  Edit/Write).
- AC2.2 Every approval asks for Touch ID. The sheet names the operation. There is no reuse window,
  no passcode fallback and no batch approve.
- AC2.3 After Touch ID succeeds, a decision file appears that the guard accepts under `enforce`,
  and the guard lets the tool run.
- AC2.4 If Touch ID is cancelled, fails or is unavailable, no decision file is written.
- AC2.5 The app refuses to sign within 3 s of the request's deadline, and says so.

## US3: Deny quickly (Slice 1)

As the human, I can deny one request or all of them without Touch ID.

- AC3.1 Deny writes a relay-signed `human_remote` deny that the guard honours at its next poll.
- AC3.2 Deny all pending denies every listed request. There is no "approve all".
- AC3.3 An optional reason is shown to the agent (it is signed as `reason_sha256`).

## US4: Nothing approves without me (Slice 1, A4)

As the human, I know that when the app is missing, broken or tampered with, requests are denied.

- AC4.1 Under `enforce`, writing `"status": "approved"` into a queue file approves nothing.
- AC4.2 App not running → the guard denies at its deadline; after 0.6.0, at once, with "approver
  offline".
- AC4.3 A modified or re-signed app bundle cannot use the keys.
- AC4.4 After Enrol, the app reads the installed anchors back and shows red if they aren't its
  keys.
- AC4.5 After a fingerprint change, the app shows "Re-enrol" and disables Approve.

## US5: Hear about it away from the screen (A6, A7, A9)

As the human, I learn about a waiting request on my Pixel or from a lamp.

- AC5.1 When a request enters the human phase, the menu, banner, Hue lamp, ntfy and Telegram are
  all notified at once.
- AC5.2 Phone messages carry only a short id, the tool, the category, the sanitized summary and the
  deadline. Nothing the sanitizer redacts is ever sent.
- AC5.3 More than 3 requests in 30 s are sent as one summary. Quiet hours silence the phone and
  the lamp.
- AC5.4 When a request is resolved or expires, the Telegram message is edited, ntfy gets a
  "resolved" message, and the lamp is restored.
- AC5.5 Verified on the Pixel's ntfy and Telegram apps.

## US6: Decide from the phone (A9; usefulness depends on Q1)

As the human, I can deny anything from Telegram, and approve from Telegram what the remote ceiling
allows.

- AC6.1 A Telegram button press counts only if it comes from the enrolled Telegram user, on the
  message the app sent for that request, with the app's in-memory nonce, before the deadline.
- AC6.2 Accepted presses become `human_remote` decisions signed by the relay key, with the
  Telegram identity in the signed evidence.
- AC6.3 Above `remote_ceiling`, the phone offers only Deny and "Approve at your Mac". Hook-path
  requests are above it today.
- AC6.4 Presses after a restart or after the deadline are answered "expired" and logged.

## US7: Let a supervisor decide for its workers (P3, A10, C1)

As the human, I let a supervisor approve its workers' requests within limits I set, and anything
beyond those limits comes to me.

- AC7.1 A grant names the workflow, the supervisor's key, a maximum category and an expiry
  (default 1 h, at most 8 h). It is signed with Touch ID.
- AC7.2 The guard accepts a supervisor decision only within a valid grant: same workflow, inside
  the time window, at or below the category, never `critical`, never unclassified.
- AC7.3 A supervisor can escalate, and the request then reaches the human through every channel.
- AC7.4 The app lists active grants; revoke and "Pause all" take one click.

## US8: Install and update like any other tool (A5)

As the human, I install and update the app with Homebrew.

- AC8.1 `brew install --cask stand-sure-org/tap/phlegyas-app` installs a notarized, stapled
  Developer ID build that passes Gatekeeper with no warnings.
- AC8.2 `brew upgrade --cask` updates it, and the keys keep working.
- AC8.3 Every release is a GitHub release with the zip and `SHA256SUMS`.
- AC8.4 The app starts at login and is restarted by launchd if it crashes.
- AC8.5 Uninstall and `zap` never touch the root-owned trust dir or the policy.
