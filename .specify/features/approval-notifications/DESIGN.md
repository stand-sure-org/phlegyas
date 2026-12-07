# DESIGN.md: Approval Notifications & Signed Decisions

**Version:** 1.2.1 (Post-Delphi; S1 notes)
**Date:** 2026-12-06
**Changes:** §1 threat model rewritten to drop the overclaims the Delphi panel found. New §2: the
~13-point substrate slice (pinned fail-closed runtime, real risk labels, protected policy, signed
decisions consumed by `op_hash`) comes first. The signing contract is frozen (§5): key bound to
signer kind, field charset, domain tags, signed reason/evidence hashes, RFC 8785 `op_hash`, DER
low-S. Delphi fixes added for later phases (§9): app heartbeat, wall-clock expiry, signed one-time
"On my way" extension, Approve only where the full operation is visible, app-generated nonces,
channel tokens only in the app keychain, coalescing, an outcome file and sweeping. Q3–Q5 settled.
v1.1 was pre-Delphi; v1.0 was the initial design.

**Inputs:** `reviews/delphi-2026-12-04.md` and the five reports in
`reviews/delphi-panel-2026-12-04/`. User decisions recorded there: sudo now requires a password
(verified 2026-12-05), substrate first, runtime on the internal disk.

---

## 1. Threat model (read first)

Every agent runs as the **same Unix user** and most have Bash. An agent that can write a script and
run it has arbitrary code execution as that user. **Nothing in this design stops a determined
same-user agent that sets out to tamper with phlegyas.** It can edit user-owned files (including the
guard runtime, which the user chose to keep in `~/Library`), kill processes and talk to localhost.
What the design does is make tampering *deliberate, multi-step and visible*, and close the paths an
agent would take by accident or by "just being helpful".

### What it guarantees

| # | Guarantee | Holds when | Mechanism |
|---|---|---|---|
| G1 | Writing `"status":"approved"` (or calling an MCP tool) does not approve a blocked operation. | `require_signed_decisions = enforce` | Only a signature that verifies against a root-owned trust anchor, over the in-memory `op_hash`, approves (§5). |
| G2 | The live guard does not change when the repo changes, and a missing runtime blocks rather than skips. | Runtime installed, hook registered through managed settings | Pinned, non-editable install; the fail-closed launcher lives in root-owned managed settings (§4). |
| G3 | An agent cannot loosen policy through env vars or project settings. | `policy.json` installed root-owned | Policy comes from the root-owned file; env may only tighten (§3). |
| G4 | Risk labels used for policy are computed in memory by the guard, never read from the queue file. Unknown means `high_risk`. | Always | §6. |
| G5 | Supervisor authority is bounded by a human-signed grant (scope, ceiling, expiry). | P3 shipped | §8. A scope limit, not a boundary: a sibling can still reach the supervisor's signing endpoint unless it authenticates its caller. |

### What it does not guarantee (residual risk, stated plainly)

- **A same-user agent can patch the runtime** in `~/Library/Application Support/phlegyas/runtime`
  (user's choice of location, D-runtime). G2 defends against drift, checkouts and a missing
  volume, not against a deliberate patch. Moving the runtime root-owned would close this; it is a
  later option, not part of this design.
- **Root-owned files are a boundary only because sudo now needs a password.** If `NOPASSWD`
  returns, G1 and G3 collapse.
- **Tier 1 regexes are tripwires, not a boundary.** `$HOME`, globs, `cd` then relative paths,
  `ln -s`, write-a-script-then-run-it and MCP write tools (serena etc.) all get past them. Their job
  is to stop accidents and produce audit entries.
- **Advisory mode stays advisory.** Interactive sessions default to `advisory`, where Tier 3 passes
  through. Signing protects only the blocking path. Whether blocking becomes the default for
  non-interactive agents is an explicit policy decision (`policy.json`), not something this
  design changes silently.
- **`validate_operation` is voluntary.** An agent told "pending" can still try the operation; the
  hook is what stops it.
- **Unsigned deny is a denial-of-service vector.** Any sibling can deny any request. Accepted;
  audited per caller.

| Decision kind | Assurance | Key |
|---|---|---|
| Human, at the Mac | Strong, given G2 holds | Secure Enclave P-256, Touch ID on every signature |
| Human, remote (phone) | Medium; approve only up to the remote ceiling | Relay key held by the app (SE, no biometry), app-generated nonce, channel identity |
| Supervisor | Bounded by a human-signed grant | Per-workflow key in the Cygnus runtime |
| Tier 1 deny | Absolute | No one can override it through phlegyas |

## 2. The substrate slice (new P0, ~13 points)

The panel's consensus: fix the enforcement substrate before building signatures on top. The slice
ships in one PR and changes **no live behaviour** until the user performs the release steps (§4.4).

| Step | Delivers | Witness |
|---|---|---|
| S0 | Test isolation. No test writes to the real `~/.claude/pending-approvals` or fires a notification. Queue dir is injected by constructor or fixture, not env. | Suite passes with `HOME` pointed at an empty temp dir and the real queue unchanged. |
| S1 | Risk labels (§6). The hook path computes a category in memory; unknown → `high_risk` shown as `UNCLASSIFIED`; hardcoded `moderate_risk` and `confidence=0.5` removed. | Rewriting `category` in the pending file changes nothing. |
| S2 | Policy loader (§3). Root-owned `policy.json`; env only tightens. | One test per rule in §3.2. |
| S3 | `phlegyas/signing.py` and the verifier in `poll_for_resolution` (§5). | Status flips ignored under `enforce`; vectors pass. |
| S4 | Runtime release script, `phlegyas.guard` entry point, fail-closed launcher, example managed settings (§4). | Missing runtime → exit 2; smoke test in the fresh runtime. |

### 2.1 What `enforce` means before the app exists

Touch ID signing arrives with the app (P2). **Until then nothing can produce a valid human
signature, and the design does not add a Python signer to fill the gap:** a key any same-user agent
can use to sign is the status flip with extra steps.

So during the slice:

- `off`: today's behaviour (status read from the file).
- `warn` (**default**): status flips are still honoured, but every unsigned approval is audited as
  `decision_unsigned` and every invalid decision file as `decision_invalid`.
- `enforce`: `status` is ignored. Only a valid signed decision file counts. **With no trust anchor
  installed, the blocking hook is deny-only.** Cygnus supervisor approvals in blocking mode stop
  working under `enforce` until P3 grants exist.

Witness anchor 4 ("only a signed human decision approves") therefore holds under `enforce`, which
the user turns on once the app ships.

## 3. Policy (`policy.json`)

### 3.1 Location and protection

`/Library/Application Support/Phlegyas/policy.json`. The loader accepts it only if:

- the file and its parent directory are owned by uid 0;
- neither is group- or world-writable;
- it parses and validates against the schema below.

Anything else is treated as **absent**, and the reason is audited.

```json
{
  "version": 1,
  "approval_mode": "advisory | blocking",
  "require_signed_decisions": "off | warn | enforce",
  "fail_open": false,
  "queue_dir": "~/.claude/pending-approvals",
  "remote_ceiling": "moderate_risk",
  "supervisor_timeout_seconds": 60,
  "human_timeout_seconds": 120
}
```

### 3.2 Rules (one test each)

1. **Absent or unprotected:** compiled-in defaults (`advisory`, `warn`, `fail_open=false`, default
   queue dir, `moderate_risk`, 60 s, 120 s), plus a loud `policy_unprotected` audit entry once per
   process.
2. **Env may only tighten.**
   - `PHLEGYAS_APPROVAL_MODE=blocking` may raise `advisory` → `blocking`; `advisory` never lowers
     `blocking`. This keeps Cygnus's env-driven blocking mode working before the user installs
     `policy.json`.
   - `PHLEGYAS_REQUIRE_SIGNED_DECISIONS` may raise `off` → `warn` → `enforce`, never lower.
   - Timeout env vars may shorten a timeout, never lengthen it.
3. **Never from env:** `queue_dir`, `fail_open`, `remote_ceiling`. `PHLEGYAS_GUARD_FAIL_OPEN` and
   `PHLEGYAS_QUEUE_DIR` are ignored by the guard (audited if set).
4. **In tests** the policy path and the queue dir are passed as arguments; nothing reads them from
   env.
5. Unknown keys are ignored; a wrong type for a known key makes the whole file invalid (rule 1).

### 3.3 Trust anchors

`/Library/Application Support/Phlegyas/trust/` with the same ownership checks: `human.pub`,
`relay.pub` (PEM SubjectPublicKeyInfo) and later a `keys.json` kid set with `valid_from` /
`retired_at` for rotation (§9). The slice ships the loader; none are installed until P2.

## 4. Guard runtime and hook registration

### 4.1 Pinned runtime

```
~/Library/Application Support/phlegyas/runtime/
  releases/<version>-<shortsha>/      venv with a non-editable wheel
  current -> releases/<...>           switched atomically (ln -sfn + rename)
```

- `scripts/release-runtime.sh` builds a wheel **from a commit, not the working tree**
  (`git archive <ref>` into a temp dir), creates a fresh venv on the internal disk, installs the
  wheel (no `-e`), runs a smoke test (import, Tier 1 on a known-dangerous and a known-safe sample,
  `--self-test` of the launcher), and only then switches `current`.
- Upgrading is that deliberate step. Editing or checking out the repo changes nothing live.
- `signing.py` is imported lazily, only on the blocking path, so a signing bug can't take down
  Tier 1.

### 4.2 Entry point

The hook logic moves from `~/.claude/hooks/phlegyas-guardrail-v2.py` into the package as
`phlegyas/guard.py` (`python -I -m phlegyas.guard`). `-I` ignores `PYTHONPATH`, user site and the
cwd, so a project can't shadow the package. Behaviour is unchanged apart from §3 and §6.

### 4.3 Fail-closed launcher

The launcher must live somewhere that is always present and that agents can't edit, so it is
inlined into the managed-settings hook command (root-owned):

```sh
/bin/sh -c 'R="$HOME/Library/Application Support/phlegyas/runtime/current/bin/python";
  [ -x "$R" ] || { echo "phlegyas: guard runtime missing; failing closed" >&2; exit 2; };
  exec "$R" -I -m phlegyas.guard'
```

`/bin/sh` is on the sealed system volume. A missing runtime exits **2**, which Claude Code treats
as a block (exit 127 from a missing interpreter is a non-blocking error, which is today's gap).
Belt and braces: the hook entry also sets **`"onFailure": "block"`**, so a crash, any other
non-zero exit or a timeout blocks too. **`timeout` is in seconds**: today's `5000` is 83 minutes.
The managed entry uses `human_timeout + supervisor_timeout + 60` (≈ 240 s) under policy defaults.

The managed settings also set **`allowManagedHooksOnly: true`**. Matching hooks run **in
parallel**, and any of them can return `updatedInput`, so a second PreToolUse hook could change
what runs after the guard hashed it. With managed hooks only, the guard is the sole PreToolUse hook
(user, project, local, agent-frontmatter and non-forced plugin hooks are all blocked). The
user's other PreToolUse hooks must be moved into managed settings or dropped; the release notes
list them.

`deploy/managed-settings.example.json` ships the full stanza; `deploy/phlegyas-guard.sh` is the
same launcher as a file, for anyone who registers the hook in user settings instead.

### 4.4 Release steps (performed by the user, not by an agent)

1. `scripts/release-runtime.sh <ref>` (user-level; creates the runtime).
2. `sudo` install `policy.json` and its directory, root-owned 0644/0755.
3. Validate the JSON, then `sudo` install managed settings with the guard hook
   (`onFailure: "block"`, `allowManagedHooksOnly: true`). Move any other PreToolUse hooks the
   user still wants into managed settings, and remove the user-settings hook entry that points at
   `/Volumes/Repos/phlegyas/.venv`.
4. Restart sessions.

Rollback: point `current` at the previous release, or remove the managed hook (admin edit).

## 5. Queue records, signing contract and verifier

### 5.1 Pending record v3

Python writes it; the app (later) reads it.

```json
{
  "schema_version": 3,
  "request_id": "<uuid4>",
  "operation": {"tool_name": "Bash", "input": {"command": "..."}},
  "operation_c14n": "<exact RFC 8785 bytes of operation, as a string>",
  "op_hash": "sha256:<hex of operation_c14n UTF-8 bytes>",
  "tier": "tier3_needs_human",
  "category": "high_risk",
  "category_source": "ai | rule | fallback | none",
  "display_category": "UNCLASSIFIED",
  "confidence": null,
  "reason": "...",
  "workflow_id": "...", "agent_id": "...",
  "context": {"agent_supplied": true, "repo": "...", "vt": "...", "task": "..."},
  "waiter": {"pid": 12345, "started_at": "..."},
  "created_at": "...", "expires_at": "...",
  "status": "pending"
}
```

- **No nonce in the file.** Remote nonces are generated by the app and kept in its memory (§9).
- **`status` is informational.** Under `enforce` nothing reads it.
- `operation_c14n` exists so Swift hashes and displays exact bytes and **never canonicalizes**.
  Python is the only canonicalizer.
- `confidence` is `null` when no AI evaluation ran (the hook path). No fake 0.5.
- The file stays 0600.

### 5.2 `op_hash`

`op_hash = "sha256:" + hex(sha256(JCS(operation)))`, where JCS is RFC 8785 (sorted keys by UTF-16
code units, no insignificant whitespace, ES6 number rendering, `ensure_ascii=False`, reject NaN and
Infinity). `operation = {"tool_name": ..., "input": ...}`. It is **not** the existing
`approver_mcp.compute_operation_hash` (which uses `default=str`); the two must not be confused.

### 5.3 Decision record

Each decision is a new file, `<request_id>.<kind>-<ulid>.decision.json`, created with
tmp-then-`O_EXCL` link/rename. The pending record is never rewritten.

```json
{
  "v": 1,
  "request_id": "...",
  "op_hash": "sha256:...",
  "decision": "approve | deny | escalate | extend",
  "reason": "optional free text",
  "evidence": {"channel": "telegram", "remote_user": "...", "message_id": "..."},
  "decided_at": "2026-12-05T14:03:22Z",
  "signer": {"kind": "human | human_remote | supervisor", "kid": "..."},
  "grant_id": "g-... or absent",
  "sig": "<base64 DER ECDSA-P256-SHA256, low-S>"
}
```

### 5.4 Signing payload (frozen; vectors depend on it)

Newline-joined, no trailing newline, UTF-8:

```
phlegyas-decision-v1
<request_id>
<op_hash>
<decision>
<decided_at>
<signer.kind>
<signer.kid>
<grant_id or ->
<reason_sha256 or ->
<evidence_sha256 or ->
```

- **Charset:** every field must match `^[A-Za-z0-9._:+-]{1,128}$`. Anything else is rejected
  before verification. This closes newline-shift ambiguity.
- `reason_sha256 = "sha256:" + hex(sha256(reason UTF-8))`. The reason is shown to the denied agent,
  so it is signed.
- `evidence_sha256 = "sha256:" + hex(sha256(JCS(evidence)))`.
- `decided_at`: RFC 3339, UTC, `Z` suffix, whole seconds.
- **Domain tags** are distinct per object: `phlegyas-decision-v1`, `phlegyas-grant-v1`,
  `phlegyas-revocation-v1`, `phlegyas-anchor-v1`.
- **Signature:** ECDSA P-256 / SHA-256, DER-encoded, **low-S required** (high-S rejected).
- **kid:** `p256:` + first 32 hex chars of `sha256(SubjectPublicKeyInfo DER)`.

### 5.5 Key bound to kind

- `human` verifies **only** against `trust/human.pub`; `kid` must equal its fingerprint.
- `human_remote` verifies **only** against `trust/relay.pub`.
- `supervisor` verifies **only** against `grant.supervisor_pub` of a valid grant (P3); until P3,
  supervisor decisions are rejected under `enforce`.

### 5.6 Verifier rules

All checks use **in-memory** values held by the waiting hook, never values from the pending file.

1. Parse; enforce the charset; drop failures and audit `decision_invalid` with the reason.
2. `request_id` equals both the filename prefix and the request the hook is waiting on.
3. `op_hash` equals the hash recomputed from the in-memory operation.
4. Signature verifies against the key bound to `signer.kind` (§5.5).
5. `decided_at` is within `[created_at − 5 s, expires_at + 5 s]` (in-memory window), **and**
   verification happens before `expires_at` by the wall clock.
6. The kind is allowed for this request and phase: humans in both phases; supervisors in phase 1
   only; after a valid `escalate`, only kinds above the escalating one. `human_remote` may approve
   only if the in-memory effective category ≤ `remote_ceiling`; it may deny anything.
7. **One-time consumption:** an accepted approval is consumed by creating
   `<request_id>.consumed` with `O_EXCL`. If that fails, the approval is not used.

Precedence (human > human_remote > supervisor; deny beats approve; earliest wins) applies **within
one scan of the directory**. The hook returns on the first scan that yields a valid decision, and
that resolution is final. A later human deny cannot undo an operation that has already run.

### 5.7 Deadlines

Deadlines are wall-clock (`expires_at`), not `time.monotonic()`, which pauses while the Mac sleeps.
After wake the hook sees the request has expired and denies immediately.

### 5.8 MCP tools under `enforce`

- `submit_approval`: deny only; an approve returns "approval requires a signed decision".
- `supervisor_approve`: deny and escalate only, until P3 accepts a signed decision plus grant.
- `poll_approval` keeps reading in-memory state (it gates nothing; the hook does).

## 6. Risk labels

- Categories: `benign`, `moderate_risk`, `high_risk`, `critical`.
- `category_source`: `ai` (Tier 3 evaluated), `rule` (deterministic classifier), `fallback` (AI
  failed) or `none`.
- **Effective category** = the category if `category_source ∈ {ai, rule}`; otherwise at least
  `high_risk` (an untrusted `critical` is never lowered). Display = `UNCLASSIFIED` when the source is
  `fallback` or `none`. Implemented in `phlegyas/risk.py`.
- **Supervisors (pre-P3):** may approve up to `high_risk` (effective), never `critical`, and never a
  request with no confidence. Unclassified hook requests therefore escalate to the human instead of
  being delegated. Previously they passed because the file loader invented `confidence = 0.5`.
- Labels loaded from the queue file are always treated as `category_source = none`.
- The hook path runs no Tier 3 (and the API key is currently revoked), so **every hook-path request
  is `UNCLASSIFIED` / effective `high_risk`.** That is correct: it means no phone approvals and no
  delegation for hook requests until something real classifies them.
- Tier 3's two `MODERATE_RISK` fallbacks become `category_source=fallback` (effective `high_risk`).
  `notify_human_escalation`'s hardcoded `moderate_risk` goes.
- The effective category is computed in the hook process and held in memory. The value in the file
  is for display only.

## 7. Architecture (target, after P2)

```
 agent ──tool call──▶ managed-settings hook ─▶ runtime/current python -I -m phlegyas.guard
                          │  Tier 1 → 2 → (blocking) pending v3 + wait
                          ▼
              ~/.claude/pending-approvals/<id>.json        (pending record v3)
                          │  DispatchSource watch + 30 s rescan
                          ▼
        Phlegyas.app (Swift menu bar): queue model, fan-out, decision signer, heartbeat
                          │  writes signed decision file
                          ▼
              ~/.claude/pending-approvals/<id>.<kind>-<ulid>.decision.json
                          │
                          ▼
              guard verifier (§5.6) → consume → allow / deny → <id>.outcome.json
```

Unchanged principles: fan out to every channel at once; the app is the only holder of human and
relay keys; Python owns policy and verification, the app owns presentation and keys; the queue
protocol plus shared vectors is the interface.

## 8. Delegation grants (P3)

Unchanged in shape from v1.1 except:

- **v1 is one level:** `max_depth = 1`, `may_delegate = false` (supervisor → human). This already
  satisfies D4. Sub-delegation is deferred to a v2 with its own vectors.
- Grant payload uses the `phlegyas-grant-v1` domain tag and the §5.4 charset.
- Grant validity is checked at **verification time**, not taken from `decided_at`.
- Revocation: a signed, monotonic `seq` list written only by the privileged helper after it checks
  the human signature. Otherwise rely on TTL ≤ 4 h.
- Grant prompt presets: default 1 h, `moderate_risk`; `high_risk` is an explicit toggle; max 8 h.
  The Touch ID `localizedReason` restates the scope. The menu lists active grants with one-click
  revoke and a "Pause all approvals" kill switch.
- **Q5 (settled):** the supervisor key lives in the Cygnus runtime, non-exportable, never in a file.
  The real control is the signing endpoint: it must authenticate its caller with a per-spawn
  capability over a Unix socket, not an env var (`ps eww` shows same-user env). Today's
  unauthenticated `localhost:4000` is a signing oracle and must not be used for signing.

## 9. App, channels and operations (P2+), with Delphi fixes

- **Heartbeat.** The app writes `~/.claude/phlegyas/heartbeat.json` every 10 s (wall time, pid,
  protocol version, per-channel status). Used for **routing only, never trust**. Older than 30 s →
  the hook skips the human wait, denies at once with "approver offline" and fires the osascript
  fallback. `enforce` is refused against an app whose protocol version is older than Python's.
- **Sleep.** A sleeping Mac has no listeners. Wall-clock expiry everywhere (§5.7). The app persists
  the Telegram `offset`, ntfy `since=` and used nonces; late replies are dropped, audited, and the
  phone is told "expired". With the lid closed and no Touch ID keyboard, no one can approve
  `high_risk`; the app checks `canEvaluatePolicy` and says "Touch ID unavailable".
- **"On my way"** is a relay-signed, one-time `extend` decision (at most +10 min, no other
  authority). A countdown is shown everywhere. The phone label is "High risk: approve at your Mac
  (Touch ID)".
- **Full operation before Approve.** Approve is offered only where the full operation is rendered:
  the app's detail window, or Telegram if it fits in 4096 chars. If rendering is lossy (truncated,
  Cc/Cf or bidi characters, CR, ANSI escapes), banners and phones offer only Open and Deny. Always
  show head…tail; highlight `;`, `&&`, `|`, `$(` and newlines; Edit/Write show a diff.
- **Nonces** are generated by the app and kept in memory. A callback is accepted only if its
  message id is one the app sent for that `request_id`.
- **Tokens** (ntfy, Telegram bot) live only in the app's keychain with a code-signature ACL. Never
  fnox. The relay key is an SE key with `.privateKeyUsage` and no biometry.
- **ntfy is notify-only in v1.** Telegram (server-attested `from.id`) is the only remote approve
  channel.
- **Coalescing:** more than 3 requests within 30 s become one summary ("N pending, 2 high"); bulk
  Deny; quiet hours. Notifications are grouped by session using the agent-supplied `context`.
- **Lifecycle:** the waiter writes an unsigned, informational `<id>.outcome.json` and cleans up its
  files after a grace period. The app hides requests whose `waiter.pid` is dead and sweeps anything
  past `expires_at` + grace into `archive/YYYY-MM-DD/` (kept 30 days). A Python CLI does the same
  sweep when the app is absent. Pre-v3 records are ignored by the app.
- **Key loss:** adding a fingerprint invalidates the `.biometryCurrentSet` key. The trust dir holds
  a kid set with `valid_from`/`retired_at`; rotation authority is the root write via the privileged
  helper. The app detects an invalidated key at launch and goes red ("Re-enrol").
- **Trust-anchor install** goes only through an `SMAppService` daemon that receives the public key
  over XPC from the code-signed app (audit-token check), never from a file path. Tier 1 denies
  `with administrator privileges` everywhere. The app shows the anchor fingerprint.
- **Spikes before P2 commits** (all flagged unverified by the panel): SE key usable only by the app
  (keychain access group / code-signature ACL vs a bare `dataRepresentation` blob); Touch ID sheet
  from an `LSUIElement` notification action; `.authenticationRequired` means "unlocked", not
  biometry, so a cancelled `LAContext` must write no decision; `.timeSensitive` entitlement;
  ntfy `http` actions from the Pixel lock screen.
- **Hue (Q3, settled):** CLIP v2 directly from Swift, own application key, pinned certificate, one
  designated lamp, snapshot and restore. New request: one flash; anything pending: dim amber;
  high-risk waiting: red; queue empty: restore.
- Channels, app packaging and the release script are otherwise as in v1.1 §6 and §8.

## 10. Cross-language contract

`protocol/vectors/*.json`, passed by pytest now and by `swift test` from P2:

- JCS canonicalization (including non-ASCII, `/`, large integers, floats; reject NaN)
- `op_hash`
- signing payloads, charset rejections
- **verify-only** signature vectors from fixed test keys (ECDSA is randomized; signing is tested by
  round-trip), including high-S rejection and kind/key mismatch
- grant cases (P3), precedence cases

## 11. Claude Code facts this design depends on

Checked against code.claude.com docs on 2026-12-05 (hooks, settings, settings-reference,
managed-settings pages):

- **Managed settings:** `/Library/Application Support/ClaudeCode/managed-settings.json`, plus a
  `managed-settings.d/*.json` drop-in directory merged alphabetically. Managed beats `--settings`,
  project-local, project and user. **An MDM profile in `com.anthropic.claudecode`, if present,
  makes the file ignored.** An unparseable managed file stops Claude Code from starting, so the
  release step validates the JSON before installing it.
- **`allowManagedHooksOnly`** exists, is honoured only from managed settings, and blocks user,
  project, local, agent-frontmatter and non-forced plugin hooks. `disableAllHooks` outside managed
  settings cannot disable managed hooks.
- **Exit codes:** 0 proceeds (subject to JSON output); 2 blocks; every other code, 126/127
  included, is a non-blocking error unless the entry sets `onFailure: "block"`. A timeout is also
  non-blocking without `onFailure: "block"`. `timeout` is in seconds (default 600).
- **Env:** a local `env` cannot override a managed `env`. Project and local `env` apply after
  workspace trust, and settings files are hot-reloaded mid-session, which confirms the Delphi B1
  attack (an agent writes `.claude/settings.local.json`) works within a session.
- **Hook ordering:** matching hooks run in parallel; disagreement resolves deny > defer > ask >
  allow; `updatedInput` replaces the whole input. How several hooks' `updatedInput` combine is
  **undocumented**, hence `allowManagedHooksOnly` (§4.3).
- **Unverified:** whether hooks are snapshotted at session start; the `updatedInput` merge rule.

## 12. Open questions

- Q1, Q2: decided in v1.1 (remote ceiling; biometry only).
- Q3: settled, §9 (Hue from Swift).
- Q4: settled, moot. The guard no longer runs from the repo, so no worktree exemption is needed;
  the Tier 1 path tripwires (P1) get an `audit` stage before they block.
- Q5: settled, §8.
- **Q6: DECIDED (2026-12-06): non-interactive agents default to `blocking`.** Policy gains
  `approval_mode_noninteractive` (default `blocking`). Detection of "non-interactive" uses signals
  the agent controls (Cygnus env, `-p` mode), so a session that hides them falls back to the
  interactive mode; design the S2 detector so missing signals can't *loosen* a session that the
  policy already marks blocking, and record this as residual risk in §1.
- **Unclassified escalation: CONFIRMED (2026-12-06).** Supervisors may not approve unclassified
  requests; they go to the human.
- **Q7: DECIDED (2026-12-06): approvals are one at a time.** One Touch ID per approval; no batch
  approve. Bulk *deny* stays (denying needs no signature).
