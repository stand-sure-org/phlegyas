# PLAN.md: Approval Notifications & Signed Decisions

**Version:** 2.0 (App spec)
**Date:** 2026-12-07
**Changes:** P0 (the substrate) shipped in 0.4.0. The app phases are re-cut around a first
vertical slice (A0–A3): a menu-bar list plus a Touch-ID-signed approval that the guard accepts
under `enforce`. The Python changes the app needs are versioned (0.6.0, 0.7.0, 0.8.0, from DESIGN
§10). Distribution is now the cask and GitHub release (D7). Phases that depend on open questions
are marked. v1.1 is in git history.

Every phase is test-first: the failing test or witness is written before the code. A phase is done
when pytest is green, `swift test` is green, and both pass the shared `protocol/vectors/`.
Points use Fibonacci; nothing here is 13 or more.

## Done

| Phase | Shipped |
|---|---|
| P0 Substrate (S0–S4): test isolation, risk labels, protected policy, signing and verifier, pinned guard runtime | 0.4.0 (2026-12-07) |
| agy adapter, Tier 2 secret hardening | 0.5.0 (2026-12-07) |

## Slice 1: the first vertical slice (18 pts)

**Goal:** a request created by the real guard in blocking mode under `enforce` appears in the
menu bar. The human approves it with Touch ID, and the guard exits 0. Nothing else is in scope:
no channels, no grants, no packaging beyond a locally signed Developer ID build.

| Step | Pts | Deliverable | Test first |
|---|---|---|---|
| A0 Spikes | 3 | Throwaway builds that answer: (1) an SE key in the data-protection keychain, under the app's access group and a Developer ID provisioning profile, is usable by the signed app and **refused** to an ad-hoc re-signed copy; (2) the Touch ID sheet appears from an `LSUIElement` app launched by `SMAppService.agent`, with a fresh `LAContext` each time, and a cancel yields no signature; (3) how often SE signatures come out high-S, so the normalizer's test case is real; (4) whether the time-sensitive notification entitlement is granted. Results are written into DESIGN §5 and §9. | Each spike states its pass condition before it is built. |
| A1 `PhlegyasCore` (SwiftPM) | 5 | Pending v3 parser (T1, T9, T10); `op_hash` from the `operation_c14n` bytes (T2); payload builder; flat evidence (T7); kid from SPKI (T5); low-S strict DER (T4); atomic decision writer (T6). No UI. | `swift test` runs `protocol/vectors/jcs.json` (op_hash rows only) and `signing.json` (payloads, verify-only signatures, charset rejections). A software-key round trip: Swift signs, and a pytest helper runs `verifier.DecisionVerifier` on the file and accepts it. |
| A2 Queue and menu | 5 | FSEvents watcher with rescan; request model; deadline estimate from `policy.json`; menu list; detail window rendered from `operation_c14n` with the lossless-render check and a *tampered* state. | Unit tests over a temp queue dir: new, changed, consumed, expired and tampered files; FSEvents drop leads to a rescan; non-uuid and symlinked names are ignored. |
| A3 Enrol, approve, deny | 5 | SE human and relay keys (§5.1); Enrol exports the PEMs, shows the kids and reads the installed anchors back (§5.3); Approve with Touch ID; Deny signed by the relay key. | The end-to-end witnesses below, scripted. |

### Slice 1 acceptance witnesses

Run against the real `hook_blocking.run_blocking_delegation`, with `require_signed_decisions =
enforce`. The harness injects `queue_dir`, `trust_dir` and `trust_uid` through `BlockingConfig`,
so no root is needed. The app reads the same queue dir through a **debug-build-only** override
that is compiled out of release builds. Then everything is repeated once live, after the user
installs the anchors and sets `enforce` in `policy.json`.

1. Approve with Touch ID → the guard returns 0; the audit shows `decision_accepted`, kind `human`.
2. A script writes `"status": "approved"` into the pending file → `status_flip_ignored`; the guard
   returns 2 at the deadline.
3. A script rewrites `operation_c14n` in the pending file to something benign → the app shows
   *tampered*, deny-only. A decision forced over the benign bytes is rejected by the guard
   (`op_hash` mismatch) → 2.
4. Cancel the Touch ID sheet → no decision file and no `.tmp` is left; the guard returns 2.
5. Quit the app → the guard returns 2 at the deadline.
6. Deny from the app (no Touch ID) → the guard returns 2 at once; the audit shows kind
   `human_remote`, evidence channel `app`.
7. A decision produced by Swift with a fixed test key is committed as a **verify-only vector**, and
   pytest passes it on Linux CI.
8. Swap the exported `human.pub` before install → the app shows "Installed anchor is not this
   Mac's key".

## Later phases

| Phase | Pts | Deliverable | Depends |
|---|---|---|---|
| **P1 phlegyas 0.6.0** (Python) | 5 | `deadline_at`, `waiter`, the phase and outcome files, heartbeat reader with fast "approver offline" deny, sweep CLI, flat-evidence rule, sanitize vectors (DESIGN §10). | none; can run alongside Slice 1 |
| A4 Liveness | 3 | `SMAppService.agent` registration, single instance, heartbeat writer, onboarding checklist (runtime, policy, anchors, mode), app uses `deadline_at`, `waiter` and the outcome file. | Slice 1, P1 |
| A5 Release pipeline | 5 | Developer ID signing with the provisioning profile, hardened runtime, `notarytool` and `stapler`, GitHub release workflow (macOS runner, protected environment), cask in `stand-sure-org/homebrew-tap`, `spctl` check in CI. | A4; Q2, Q3 |
| A6 Banner and ntfy | 3 | `UNUserNotificationCenter` banner (Open, Deny); ntfy publish and the "resolved" follow-up; coalescing; quiet hours; verified on the Pixel. | A4; Q11 |
| A7 Hue | 2 | CLIP v2 client, pinned certificate, one lamp, snapshot and restore, state table. | A4 |
| **P2 phlegyas 0.7.0** (Python) | 2 | `trust/keys.json` kid set; `phlegyas-trust anchor --kid`. | none |
| A8 Key lifecycle | 3 | Detect invalidated keys; Re-enrol; show installed kids; rotate using the kid set. | A3, P2 |
| A9 Telegram | 5 | Dedicated bot; tokens in the keychain; long-poll with a persisted offset; nonce binding; relay-signed `human_remote` decisions; message edit on resolution; Swift sanitizer passing the vectors. Deny and notify are useful at once. **Approve is useful only once Q1 is answered.** | A4, P1; Q1, Q7 |
| **P3 phlegyas 0.8.0** (Python) | 5 | Grant and revocation verification, supervisor kind, signed `escalate`, kinds per phase, Phase 1 under `enforce` with a grant (DESIGN §6.2). | P2; Q1, Q4 |
| A10 Grants UI | 3 | Grant requests, presets, Touch ID grant signing, active-grant list, revoke, Pause all. | A8, P3 |
| C1 Cygnus signing endpoint (Cygnus repo) | 5 | Non-exportable supervisor key; Unix-socket endpoint with a per-spawn capability; grant request writer. | P3 |
| P7 Tier 1 tripwires (Python) | 2 | Protected-path rules with an `audit` stage, then `block`; deny `with administrator privileges`. | none |
| P8 Enforce | 1 | User sets `require_signed_decisions = enforce` in `policy.json`; docs. | Slice 1, A4, A5 |

**Total:** Slice 1 is 18. The later phases add 44 (39 in this repo or the app repo, plus 5 in
Cygnus). Grand total about **62 points**. P1, P2 and P7 can run alongside Slice 1. A6, A7 and A9
can run in parallel after A4.

### Optional, by answer to an open question

| Item | Pts | Question |
|---|---|---|
| Hook-path rule classifier | 5 | Q1 (b) |
| `SMAppService` root helper for the anchor install and rollback-proof revocations | 5 | Q6 |
| `human_phone` Android passkey: static page, verifier, enrolment | 8 | Q5 |
| Signed `extend` ("On my way") and a longer managed hook timeout | 3 | Q9 |
| Multi-level grants (`max_depth > 1`) | 5 | Q4 |
| Sparkle updater | 3 | (revisit later; DESIGN §9.4) |

## Open questions

See DESIGN §11. The ones that block this plan: **Q1** (hook-path classification) blocks useful
phone and supervisor approvals; **Q2 and Q3** (where the code lives, Team ID and secrets) block A5;
Q4 shapes P3.
