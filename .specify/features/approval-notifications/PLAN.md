# PLAN.md: Approval Notifications & Signed Decisions

**Version:** 1.1 (Post-Delphi)
**Date:** 2026-12-05
**Changes:** New P0 is the ~13-point substrate slice (DESIGN v1.2 §2). The old P0 (protocol and
vectors) is folded into it. The old phases are renumbered and re-estimated with the systems
architect's corrections: P2 is split into three, and phases are added for liveness and lifecycle
and for the Tier 1 tripwires. Realistic total is ~45 points.

**Prerequisites:** PR #1 and PR #2 merged (done). sudo requires a password (verified 2026-12-05).

Every phase is test-first. A phase is done when its tests are green and, once Swift exists, both
pytest and `swift test` pass the shared vectors.

## P0: Substrate slice (~13 pts, one PR, no live change until the user releases it)

Worktree `../phlegyas-substrate`, branch `feat/guard-substrate`, its own venv. **Never**
`pip install -e` into `/Volumes/Repos/phlegyas/.venv`, because the live hook runs from it.

| Step | Pts | Deliverable | Witness test |
|---|---|---|---|
| S0 | 1 | Test isolation: an autouse fixture points the queue dir at `tmp_path` and stubs the macOS notifier; `FileQueueWriter` and the hook take the dir as an argument. Record the baseline test count first. | The suite leaves `~/.claude/pending-approvals` untouched. |
| S1 | 2 | Risk labels: `category`, `category_source` and display `UNCLASSIFIED`; the effective category is computed in memory; hardcoded `moderate_risk` and `confidence=0.5` removed; Tier 3 fallbacks become `fallback`. | Tampering with `category` in the file changes nothing. |
| S2 | 3 | `phlegyas/policy.py`: root-owned `policy.json` loader; env only tightens; queue dir and fail-open never come from env. | One test per DESIGN §3.2 rule. |
| S3 | 5 | `phlegyas/signing.py` (JCS, `op_hash`, payload, charset, key bound to kind, DER low-S, trust-anchor loader); pending record v3; verifier in `poll_for_resolution` with `off`/`warn`/`enforce`; one-time `.consumed` marker; wall-clock deadlines; `submit_approval`/`supervisor_approve` deny-only under `enforce`; `protocol/vectors/`. | Under `enforce` a status flip is ignored; the vectors pass; tamper attempts are audited. |
| S4 | 2 | `phlegyas/guard.py` (entry point moved from `~/.claude/hooks`), `scripts/release-runtime.sh`, `deploy/managed-settings.example.json`, `deploy/phlegyas-guard.sh`, release runbook. | Missing runtime exits 2; smoke test passes in a fresh runtime built from a commit. |

Then: open a PR against `stand-sure-org/phlegyas`; **do not merge.** The PR body carries the
design summary, because `.specify/` is gitignored, and the release steps (DESIGN §4.4) for the user.

Separate chore: archive the 38 stale queue files (they are test pollution) once S0 has landed.

## Later phases

| Phase | Pts | Deliverable | Depends |
|---|---|---|---|
| P1 Lifecycle & liveness | 5 | `<id>.outcome.json`, `waiter` pid, sweep CLI and archive, heartbeat reader with fast "approver offline" deny, cross-request `op_hash` reuse (`validate_operation` → hook) | P0 |
| P2a App core | 5 | SwiftPM `PhlegyasCore` passing the vectors; menu bar; queue watch with re-arm and rescan; heartbeat writer; ignores pre-v3 records | P0 |
| P2b Keys & anchors | 5 | Spikes first (DESIGN §9). Then: SE human key with Touch ID; relay key; `SMAppService` helper for the anchor install over XPC; kid set and rotation | P2a |
| P2c Release | 3 | `release.sh`: sign, notarize, staple; launch at login; onboarding checklist | P2a |
| P3 Grants (one level) | 5 | `phlegyas-grant-v1`; grant UI with presets; authenticated Cygnus signing endpoint; signed monotonic revocations; supervisor decisions accepted under `enforce` | P1, P2b |
| P4 Telegram (remote approve) | 3 | Dedicated bot, tokens in the app keychain, message-id binding, ceiling rule, signed `extend` | P2b |
| P5 ntfy (notify only) | 2 | Publish sanitized text; verified on the Pixel | P2a |
| P6 Hue | 2 | CLIP v2 from Swift, one lamp, state table | P2a |
| P7 Tier 1 tripwires | 2 | Protected-path rules with an `audit` stage, then `block`; deny `with administrator privileges` | P0 |
| P8 Enforce | 1 | Flip `require_signed_decisions` to `enforce` in `policy.json`; docs | P1–P4 |
| *Follow-up* | — | skant through Phlegyas.app; Slack as a channel plugin; root-owned runtime option | — |

**Total ≈ 13 + 33 = ~46 points.** P2a, P1 and P7 can run in parallel after P0; P4, P5 and P6 run
in parallel after P2.

## Open user questions (from DESIGN v1.2 §12)

- Q6: make `approval_mode = blocking` the default for non-interactive agents?
- Q7: decided 2026-12-06, one approval per Touch ID (no batch approve).
