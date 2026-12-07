# DESIGN.md: Approval Notifications & Signed Decisions

**Version:** 2.1 (User answers)
**Date:** 2026-12-07
**Changes:** 2.1: §11 Q1, Q2, Q3 and Q12 answered (DECISION D8–D11): Tier 3 labels hook-path requests; notifications go through home-notify, generalized; Team ID and App ID recorded. Sections that assume CLIP v2 or UNCLASSIFIED hook requests are superseded by those decisions until the next revision. 2.0: The substrate (v1.2 §2–§6) shipped in phlegyas 0.4.0. Those sections are condensed
into an as-built contract (§2) that points at the code and corrects the pending-record fields to
what `file_queue.py` actually writes. New: the macOS app design: boundary and process model (§3),
the app-to-guard contract traps (§4), keys and Touch ID (§5), supervisor delegation (§6), the
threat model for the app and channels (§7), channels (§8), distribution (§9), the phlegyas changes
the app needs, with versions (§10), and open questions (§11). v1.2.1 is in git history.

**Inputs:** DECISION.md v1.1 (D1–D7), `reviews/delphi-2026-12-04.md` (local only), CHANGELOG
[0.4.0] and [0.5.0], `deploy/README.md`, and `phlegyas/{signing,verifier,hook_blocking,file_queue,
policy,risk,jcs}.py` at `2e04408`.

---

## 1. What the app is for

When a blocking-mode guard needs a human, it writes a pending record and waits. Today nothing
reaches the human (Slack is dead, osascript banners are easy to miss), and under
`require_signed_decisions = enforce` nothing can produce a valid human signature, so every such
request is denied.

`Phlegyas.app` is a signed Swift menu-bar app. It is the single long-lived process that:

1. watches the queue and shows pending requests;
2. holds the human key (Secure Enclave, Touch ID every time) and the relay key;
3. writes signed decision files that the existing Python verifier accepts;
4. fans requests out to ntfy, Telegram and a Hue lamp;
5. lets the human issue and revoke supervisor grants (§6).

Python phlegyas stays as it is: policy, risk labels, canonicalization, verification, consumption
and audit all stay in Python (§3.3).

## 2. As-built contract (0.4.0 / 0.5.0)

The app builds on these interfaces. Where this section and the code disagree, the code wins.

### 2.1 Policy (`phlegyas/policy.py`)

`/Library/Application Support/Phlegyas/policy.json` is trusted only if the file and its directory
are uid 0, not group- or world-writable, and not symlinks. Keys: `version` (1), `approval_mode`,
`approval_mode_noninteractive` (default `blocking`), `require_signed_decisions` (`off`/`warn`/
`enforce`, default `warn`), `fail_open`, `queue_dir`, `remote_ceiling` (default `moderate_risk`),
`supervisor_timeout_seconds` (60), `human_timeout_seconds` (120). Env can only tighten.

The file is world-readable, so **the app reads it** for `queue_dir`, the mode, the ceiling and the
timeouts. The app treats it as display and routing input only; the guard enforces it.

### 2.2 Pending record v3 (`file_queue.FileQueueWriter.write_pending`)

`<queue_dir>/<request_id>.json`, mode 0600, directory 0700, written tmp-then-rename. As written
by `hook_blocking.create_waiting_request`:

| Field | Value |
|---|---|
| `schema_version` | `3` |
| `request_id` | uuid4 |
| `tool_name`, `input_summary` | tool name; sanitized summary, cut at 100 chars |
| `reason` | `"Ambiguous operation (blocking hook evaluation)"` |
| `confidence`, `category` | `null` on the hook path |
| `category_source`, `display_category` | `"none"`, `"UNCLASSIFIED"` |
| `workflow_id`, `agent_id`, `supervisor_id` | from Cygnus env, may be null or absent |
| `source` | `"hook"` |
| `created_at`, `expires_at` | `isoformat()`, **`+00:00` suffix**, whole seconds; `expires_at = created_at + supervisor_timeout + human_timeout + 60` |
| `status` | `"pending"` |
| `operation` | `{"tool_name", "input"}` |
| `operation_c14n` | exact RFC 8785 text of `operation` |
| `op_hash` | `"sha256:" + hex(sha256(operation_c14n UTF-8))` |

Not written today, although v1.2 §5.1 listed them: `tier`, `context`, `waiter`. See §10.

### 2.3 Decision record and signature (`phlegyas/signing.py`)

File `<request_id>.<anything>.decision.json` in the queue dir. The verifier only checks the
`<request_id>.` prefix and the `.decision.json` suffix; the convention is
`<request_id>.<kind>-<ulid>.decision.json`.

```json
{"v": 1, "request_id": "...", "op_hash": "sha256:...", "decision": "approve",
 "decided_at": "2026-12-07T14:03:22Z", "signer": {"kind": "human", "kid": "p256:..."},
 "reason": "optional", "evidence": {"channel": "app"}, "sig": "<base64 DER>"}
```

Signed payload (frozen; `protocol/vectors/signing.json`): newline-joined, no trailing newline:
`phlegyas-decision-v1`, `request_id`, `op_hash`, `decision`, `decided_at`, `signer.kind`,
`signer.kid`, `grant_id` or `-`, `sha256(reason)` or `-`, `sha256(JCS(evidence))` or `-`. Every
field matches `^[A-Za-z0-9._:+-]{1,128}$`. ECDSA P-256/SHA-256, strict DER, low-S only, at most
80 bytes. `kid = "p256:" + first 32 hex of sha256(SubjectPublicKeyInfo DER)`.

Key bound to kind: `human` → `trust/human.pub`, `human_remote` → `trust/relay.pub` (PEM SPKI,
root-owned, in `/Library/Application Support/Phlegyas/trust/`). `supervisor` → no key yet: always
rejected.

### 2.4 Verifier behaviour (`phlegyas/verifier.py`, `hook_blocking.py`)

- Each poll (every 2 s) scans the queue for decision files for the one request it waits on. It
  checks `request_id` and `op_hash` against **in-memory** values, then the signature, then
  `decided_at ∈ [created_at − 5 s, expires_at + 5 s]`.
- Accepts only `approve` and `deny`. **`escalate` and `extend` are rejected as unsupported.**
- `human_remote` may approve only if the effective category ≤ `remote_ceiling`. Hook requests are
  unclassified, so their effective category is `high_risk`, **so no remote approval of a hook
  request passes today** (§11 Q1).
- Precedence within one scan: human > human_remote > supervisor; deny beats approve; earliest
  wins. An approval is consumed by creating `<request_id>.consumed` with `O_EXCL`.
- An unsigned deny (`status` deny/denied/expired) is honoured in every mode. An unsigned approve is
  honoured under `off`, honoured and audited under `warn`, ignored under `enforce`.
- A filename that failed verification once is never re-read (`_reported`).
- Phase 1 (supervisor) runs only when `supervisor_id` and `workflow_id` are both set and the mode
  is not `enforce`. Otherwise the human wait starts at once and ends at roughly
  `created_at + human_timeout`, not `expires_at`. Under `enforce` with no anchor the hook denies
  at once.
- Audit: `~/.claude/phlegyas-hook-audit.jsonl` (queue dir's parent), JSONL.
- The managed hook `timeout` is 240 s. Claude Code kills the guard after that and `onFailure:
  block` turns it into a deny.

## 3. Architecture

```
agent ─▶ managed PreToolUse hook ─▶ runtime/current python -I -m phlegyas.guard
           Tier 1 → 2 → 2.5 → (blocking) write <id>.json, wait, verify
                         │                                    ▲
           <queue_dir>/<id>.json                <id>.<kind>-<ulid>.decision.json
                         │ FSEvents + 30 s rescan             │ O_EXCL link
                         ▼                                    │
 Phlegyas.app (LSUIElement, LaunchAgent) ── queue model ─ signer (SE keys) ─┘
      │ fan-out                    ▲ callbacks
      ├─▶ menu bar + detail window │
      ├─▶ Telegram bot ────────────┘ (getUpdates long-poll, no inbound port)
      ├─▶ ntfy (notify only)
      └─▶ Hue CLIP v2 (one lamp)
```

### 3.1 Boundary

The **file queue plus the shared vectors** is the whole interface. The app never calls Python,
the MCP server or Cygnus, and Python never calls the app. The app:

- **reads** `policy.json`, `trust/*.pub` (to show anchor state), and `<queue_dir>/*.json` pending
  records (schema 3 only; older versions are ignored);
- **writes** only decision files (and, after §10's changes, its heartbeat and grant files);
- **never** rewrites a pending record or its `status`, and never deletes queue files. Sweeping is
  Python's job (§10, 0.6.0).

### 3.2 Process model

- One app bundle, `LSUIElement` (menu bar only, no Dock icon). Swift, SwiftUI for windows,
  AppKit `NSStatusItem` for the menu.
- Started at login as a **LaunchAgent registered through `SMAppService.agent(plistName:)`**. The
  plist lives in `Contents/Library/LaunchAgents/`, uses `BundleProgram`,
  `LimitLoadToSessionType = Aqua` and `KeepAlive = {SuccessfulExit = false}`, so launchd restarts
  it after a crash. (`SMAppService.mainApp` is the fallback if the agent form can't present the
  Touch ID sheet; spike A0.) The user approves it once in System Settings → Login Items.
- Single instance: a second launch activates the first and exits.
- **Queue watching:** an `FSEventStream` on the queue dir with `FileEvents | NoDefer`, latency
  0.2 s. A full rescan happens on `MustScanSubDirs`, `UserDropped`, `KernelDropped` or
  `RootChanged`, and every 30 s anyway. Reads use `O_NOFOLLOW | O_NONBLOCK`, regular files only,
  8 MiB cap (the verifier's `MAX_STATUS_BYTES`). It ignores `*.decision.json`, `*.consumed`,
  `*.tmp` and names that aren't `<uuid>.json`.
- A request leaves the list when any of these happens: a `.consumed` marker appears, the
  deadline passes, or (after 0.6.0) an outcome file appears or the waiter's pid is dead.

### 3.3 What stays in Python

Tier 1–3, policy resolution, risk labels, **canonicalization** (Swift hashes and shows the
`operation_c14n` bytes and never re-canonicalizes an operation), verification, consumption,
the guard audit log, the MCP server, and sweeping. Python has no human signer, and never will
(v1.2 §2.1).

## 4. App-to-guard contract traps

Each of these breaks verification silently. Each gets a Swift unit test and, where possible, a
shared vector.

| # | Trap | Rule |
|---|---|---|
| T1 | Timestamp formats differ | Pending timestamps carry `+00:00`; `decided_at` must be `YYYY-MM-DDTHH:MM:SSZ`, UTC, whole seconds. Parse one, emit the other. |
| T2 | `op_hash` source | Compute `sha256` over the UTF-8 bytes of `operation_c14n`, lowercase hex. **Never copy the file's `op_hash`.** If they differ, mark the record *tampered*: show it, offer Deny only. |
| T3 | What is shown is what is hashed | Render the operation from `operation_c14n` (parsed), never from `operation` or `input_summary`. |
| T4 | Low-S | Secure Enclave signatures are not guaranteed low-S. If `s > n/2`, set `s = n − s`, then re-encode **strict DER** yourself (minimal integers, leading `0x00` only when the high bit is set). |
| T5 | kid | Hash the **SPKI DER** (CryptoKit `derRepresentation`, or the fixed 26-byte P-256 SPKI prefix + the 65-byte X9.63 point), not the raw point. |
| T6 | Atomic write | Write to `.<request_id>.<kind>-<ulid>.tmp` (no `.decision.json` suffix), `fsync`, mode 0600, then `link()` to the final name (fails if it exists), then unlink the tmp. A half-written final name is rejected once and never re-read (§2.4). |
| T7 | Evidence without JCS | Swift must not canonicalize. So `evidence` is restricted to a **flat object of ASCII keys and string values that match the field charset**. For that shape, JCS is: keys sorted by byte, `{"k":"v",...}`, no escapes. A vector pins it, and 0.6.0 makes the verifier reject other shapes (§10). |
| T8 | Window | `decided_at` must be ≤ `expires_at + 5 s` and the file must land before the guard's deadline. The human wait ends long before `expires_at`: at about `created_at + human_timeout` unless Phase 1 exists (§8.2 phase rule). The app refuses to sign after its own deadline estimate (§8.4). |
| T9 | Charset | `request_id`, `kid` and `grant_id` must match the field charset. The app refuses to sign for a record whose `request_id` isn't a uuid. |
| T10 | Queue dir | Take it from `policy.json` (expand `~` against the user's home), else `~/.claude/pending-approvals`. Never from env. |

## 5. Keys, Touch ID and trust anchors

### 5.1 Keys

| Key | Where | Access control | Signs |
|---|---|---|---|
| Human | Secure Enclave P-256, **stored in the data-protection keychain** under the app's access group | `.privateKeyUsage` + `.biometryCurrentSet` (biometry only, no passcode fallback) | `human` approve/deny, grants, revocations |
| Relay | Secure Enclave P-256, same keychain group | `.privateKeyUsage`, no biometry | `human_remote` decisions from Telegram, and app-side denies |
| Channel tokens | Keychain generic passwords, same group | app only | not keys: ntfy topic and token, Telegram bot token, Hue app key |

**Never use a bare `dataRepresentation` blob** (CryptoKit's `SecureEnclave.P256...` key saved to a
file). Any same-user process holding the blob can ask the Secure Enclave to use it. For the human
key, that process could then show its own Touch ID prompt with misleading text. For the relay key,
it could sign without any prompt. Keychain items in the app's access group can be used only by
binaries signed with the app's Team ID and entitlement. Spike A0 must prove this on a Developer
ID build (it needs `keychain-access-groups` and an embedded Developer ID provisioning profile).

### 5.2 Touch ID, every time

- Each approval creates a **fresh `LAContext`** with
  `touchIDAuthenticationAllowableReuseDuration = 0`. It goes in as `kSecUseAuthenticationContext`
  in the `SecItemCopyMatching` query that fetches the key reference. That reference is then
  passed to `SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256)`, which takes no attribute
  dictionary of its own. The context is invalidated after the call.
- `localizedReason` names the operation: `approve Bash: git push origin feat/x (UNCLASSIFIED,
  agent w-3)`, using head…tail if it's long. The system sheet then reads "Phlegyas is trying to
  approve …".
- The order is: the human clicks Approve in the detail window, which shows the full operation.
  The app recomputes `op_hash` (T2), builds the payload with `decided_at = now`, signs, and writes
  the file. **If the sign call fails or is cancelled, nothing is written.**
- One Touch ID per approval; no batch approve (decided 2026-12-06).
- Before offering Approve, the app checks
  `canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`. If that fails (lid closed with no
  Touch ID keyboard, or biometry locked out), Approve is disabled and says why.
- **Deny needs no Touch ID.** An app-side deny is signed with the relay key as `human_remote`,
  with evidence `{"channel":"app"}`. The verifier allows `human_remote` to deny anything. If the
  relay key is unavailable, the app does not fall back to rewriting `status`; the request simply
  times out to a deny.

### 5.3 Installing the trust anchors

The anchors live in the root-owned trust dir. That root step is the real boundary: an agent can
build its own app with its own key, but it cannot install that key as an anchor without the sudo
password.

- **Slice (manual):** "Enrol" generates both keys, writes `human.pub` and `relay.pub` to
  `~/Library/Application Support/Phlegyas/enrol/`, shows both kids, and shows the commands:
  `sudo install -d -o root -g wheel -m 755 ".../Phlegyas/trust"` and `sudo install -o root -g
  wheel -m 644 human.pub relay.pub ".../Phlegyas/trust/"`. An agent could swap the exported files
  before the human runs `sudo`. So after the install the **app reads the installed anchors back
  and compares their kids with its own keys**. A mismatch shows red: "Installed anchor is not this
  Mac's key".
- **Later (optional helper):** an `SMAppService.daemon` helper receives the public key over XPC
  from the code-signed app (audit-token check) and writes it. It removes the copy-paste step but
  adds a root daemon. §11 Q6.

### 5.4 Rotation and revocation

- **Fingerprint change:** adding or removing a fingerprint invalidates a `.biometryCurrentSet`
  key. The app detects this at launch and on each sign failure, turns red ("Re-enrol"), and
  re-runs §5.3 with a new key.
- **Overlap:** today the trust dir holds exactly one `human.pub`, so swapping it invalidates any
  approval in flight (harmless: those requests time out to a deny). Planned rotations and
  retiring a compromised key use a kid set, `trust/keys.json` (`kid`, `kind`, `pem`,
  `valid_from`, `retired_at`), which needs a phlegyas change (§10, 0.7.0).
- **Compromise:** retiring a kid is a root edit of the trust dir. The app shows the installed kids
  and which one it holds.

### 5.5 When the app isn't running

The app is never needed to *deny*. Every absence fails closed:

| Situation | Result |
|---|---|
| App not running, crashed, suspended (`kill -STOP`) | No decision file. The guard denies at its deadline. With a heartbeat reader (0.6.0) it denies at once: "approver offline". |
| `enforce` and no anchor installed | The guard denies at once (`enforce_no_anchors`), as today. |
| Keychain key missing or invalidated | Approve disabled; requests time out to a deny. |
| App crashes mid-sign | No file, or only a `.tmp` (T6). Deny. |

## 6. Supervisor delegation (D4)

Supervisor and coordinator agents must be able to sign for the agents they administer, and
escalate to the human. The human stays the root of authority through **grants**.

### 6.1 Shape (one level in v1)

```
human (Touch ID) ──signs grant──▶ supervisor key (Cygnus runtime, non-exportable)
                                      │ signs decisions for its workflow, within the grant
                                      ▼
                              worker requests (phase 1)
                                      │ escalate / timeout
                                      ▼
                              human (app, phone)  (phase 2)
```

- **Grant** (`phlegyas-grant-v1`, same charset and ECDSA rules): `grant_id`, `workflow_id`,
  `supervisor_kid`, `supervisor_pub` (base64 SPKI DER), `max_category`, `not_before`,
  `not_after` (≤ 8 h, default 1 h), `max_depth = 1`, signed by the human key with Touch ID. The
  sheet restates the scope ("let supervisor S approve up to moderate_risk for workflow W for
  1 h").
- **Grant request:** the supervisor writes `~/.claude/phlegyas/grant-requests/<id>.json` (its
  public key, workflow, the scope it wants). The app shows it; the human edits the scope (presets:
  1 h, `moderate_risk`; `high_risk` is an explicit toggle) and signs. The grant goes to
  `~/.claude/phlegyas/grants/<grant_id>.json`. Because a grant is signed, an agent can delete it
  (denial of service) but not forge or widen it.
- **Supervisor key:** lives in the Cygnus runtime, non-exportable, behind a signing endpoint on a
  Unix socket that authenticates its caller with a per-spawn capability. The unauthenticated
  `localhost:4000` API is never a signing path (v1.2 §8, Q5).
- **Escalation up the chain:** the supervisor signs `escalate` (or lets Phase 1 time out), and the
  request moves to the human phase, where the app fans it out. Multi-level chains (coordinator →
  supervisor → worker) need `max_depth > 1` and sub-grants; that's v2 (§11 Q4).

### 6.2 Verifier changes needed (phlegyas 0.8.0, §10)

1. `supervisor` verifies against `grant.supervisor_pub`; `kid` must match `supervisor_kid`.
2. The grant verifies against a **human** anchor, its `workflow_id` equals the hook's in-memory
   workflow, and `now ∈ [not_before, not_after]`, checked at verification time.
3. Effective category ≤ `max_category`, never `critical`. **Unclassified requests are not
   delegable** (confirmed 2026-12-06). Every hook-path request is unclassified today, so until
   §11 Q1 is answered no supervisor can approve a hook request.
4. Kinds per phase (v1.2 §5.6 rule 6, not implemented): supervisors only in phase 1; after a valid
   signed `escalate`, only higher kinds.
5. Under `enforce`, Phase 1 runs when a valid grant for the workflow exists (today it is skipped).
6. Signed `escalate` ends Phase 1.

**Revocation:** the app's grant list has one-click revoke and "Pause all". A revocation is a
signed, monotonic `seq` list. Kept in a user-writable file, a same-user agent could roll it back,
so the real control is a short TTL. Revocations become rollback-proof only when written to the
root-owned trust dir (by hand or by the helper, §5.3).

**Residual risk:** `workflow_id` comes from the worker's env, so a worker can claim another
workflow and route its request to a different supervisor. That supervisor must still choose to
approve it, within its own grant.

## 7. Threat model

### 7.1 What still holds from v1.2 §1

Same Unix user for everything. The design makes tampering deliberate and visible, not
impossible. It does not stop an agent that patches the user-owned guard runtime. Root-owned files
are a boundary only while sudo needs a password. Tier 1 is a tripwire. Unsigned deny is an
accepted denial-of-service vector.

### 7.2 A same-user malicious agent against the app

| Attack | Outcome |
|---|---|
| Forge a decision | Needs the human or relay key. Both are SE keys in the app's keychain access group, so another binary can't use them (§5.1). |
| Drive the app to sign | The app exposes no signing IPC, no AppleScript dictionary and no URL scheme that acts. Approve always needs Touch ID. Clicking Approve through Accessibility still stops at the sheet. |
| Rewrite a pending record so the display looks benign | The app hashes the bytes it shows (T2, T3). The guard compares against its in-memory hash, so the approval fails. A file whose `op_hash` doesn't match its own c14n is shown as *tampered* and is deny-only. |
| Plant a fake request (no real waiter) | Approving it changes nothing. It costs a Touch ID and adds to approval fatigue. Mitigation: hide requests with no live waiter (0.6.0), coalesce, rate-limit per agent. |
| Hide the payload with rendering tricks | Approve is offered only where the full operation renders losslessly. Bidi, Cc/Cf, CR, ANSI and over-long lines show as escapes; head…tail is always shown; `;`, `&&`, `\|`, `$(` and newlines are highlighted; Edit/Write show a diff. Otherwise only Open and Deny. |
| Replay an old approval | A decision is bound to `request_id` (a fresh uuid4 the hook holds in memory), `op_hash` and the time window, and is consumed once. |
| Spoof the UI (fake window, osascript dialog, fake notification) | A fake UI can't produce a signature. **The real risk is a borrowed fingerprint:** an agent triggers a different Touch ID prompt (for example `sudo` with `pam_tid`) while the human expects Phlegyas's. The sheet names the requester. The human is told to approve only sheets that say "Phlegyas". §11 Q8 asks about `pam_tid`. |
| Tamper with the app bundle | A modified bundle fails code-signature checks, so keychain access to the keys stops. Replacing the app with one signed by another Team ID gets other keys, which are not anchors. Installing them as anchors needs root. macOS App Management protection also guards `/Applications`. |
| Unregister the LaunchAgent, kill or stop the app | Fails closed (§5.5). The heartbeat shows the app as offline. |
| Write a fake heartbeat | The heartbeat is routing only, never trust. The worst case is waiting for the full timeout. |
| Read channel tokens | They live only in the app's keychain group, never in fnox, env or files. |
| Use Telegram Desktop on this Mac to tap the inline button | **This works if the approving Telegram account is logged in on the Mac.** `from.id` is genuine, so the relay signs. Mitigations: don't log that account in on the Mac; the remote ceiling; and history shows the channel. §11 Q7. |

### 7.3 Notification channels are untrusted transport

- ntfy and Telegram carry: a short request id, the tool name, the display category, the sanitized
  100-char `input_summary`, and the deadline. **Never** the agent's env, file contents, tokens or
  anything the sanitizer redacted.
- Telegram may also carry the full operation, but only if it renders losslessly within 4096
  characters **and** the Swift sanitizer changes nothing. The Swift port of `sanitize.py` passes
  shared vectors (§10). Otherwise Telegram offers only Deny and "Approve at your Mac".
- ntfy is **notify-only**: hosted ntfy.sh topics are effectively public, and an `http` action on
  the phone can't be bound to a person. Its click action opens nothing that approves.
- **Telegram approve (medium assurance):** the app sends the message and remembers
  `(request_id, chat_id, message_id, nonce)` in memory. The callback data is `a:<nonce>` or
  `d:<nonce>`, where the nonce is 16 random bytes, base64url, generated by the app and never
  written to disk or the queue. A callback is accepted only if `from.id` is the enrolled user, the
  chat and message match, the nonce matches, and it arrives before the deadline. The app then
  signs with the **relay key** as `human_remote`, with evidence
  `{"channel":"telegram","remote_user":"<id>","message_id":"<id>"}`. The guard applies
  `remote_ceiling`. Telegram is trusted for identity only; that's why this kind sits below `human`.
- **Stronger phone binding (option, §11 Q5):** an Android passkey. A static HTTPS page (for
  example on GitHub Pages) runs WebAuthn with a platform passkey on the Pixel, with `challenge =
  sha256(signing payload)`. The assertion comes back through Telegram, and the app writes it as a
  decision of a new kind, `human_phone`. Python verifies the `rpIdHash`, the UV flag, the
  `clientDataJSON` challenge and origin, and the ES256 signature against `trust/phone.json`. Then
  the phone's own biometric signs, and Telegram is only transport. Cost about 8 points.

### 7.4 Audit

- The guard's audit log (`phlegyas-hook-audit.jsonl`) is the record of what was accepted or
  rejected, and why.
- The app logs every request seen, every channel send, every callback (accepted or rejected, with
  the reason), every signature and every enrol or rotation. It logs to unified logging (`os_log`,
  subsystem `<bundle-id>`, which agents can't easily rewrite) and to
  `~/Library/Logs/Phlegyas/app.jsonl`.
- Both logs are evidence, not a boundary: the JSONL files are user-writable.

## 8. Channels

### 8.1 App UI

- **Menu bar icon:** idle; pending (count badge); high-risk waiting (red); offline or error
  (yellow, for example anchor missing or key invalidated).
- **Menu:** pending requests, newest first: tool, head of the operation, agent and workflow,
  display category, countdown. Each opens the detail window. Also in the menu: Deny all pending,
  Pause all approvals, Grants…, Enrol / Keys…, Channels…, History….
- **Detail window:** the full operation rendered from `operation_c14n` (T3), with a diff for
  Edit/Write; the agent-supplied context labelled as agent-supplied; the risk label; the countdown;
  Approve (Touch ID) and Deny (with an optional reason).
- **Banner:** a `UNUserNotificationCenter` notification with Open and Deny actions, no Approve.
  `timeSensitive` if the entitlement is granted (spike).

### 8.2 Fan-out and ordering

- When a request enters the **human phase**, every channel is notified at once: menu, banner, Hue,
  ntfy and Telegram. There is no "try the Mac first, then the phone" delay; 120 s is too short.
- **Phase rule** (matches `_run_blocking_delegation`): Phase 1 exists only if the record has a
  `supervisor_id`, its `workflow_id` is non-null, **and** the mode is not `enforce`. Otherwise the
  request is in the human phase from the start. This includes the common case: a Claude Code
  session with no Cygnus supervisor. In Phase 1 the app shows the request in the menu as "with
  supervisor", and notifies externally only when the phase marker appears (0.6.0) or Phase 1's
  estimated end passes.
- **Dedupe:** keyed by `request_id`. Channel sends are recorded in
  `~/Library/Application Support/Phlegyas/state.json` (request id → sent message ids), so a
  restart or FSEvents replay doesn't send twice. The nonces are not stored; a restart invalidates
  outstanding Telegram buttons, which then answer "expired, decide at your Mac".
- **Coalescing:** more than 3 new requests within 30 s become one external message ("N pending,
  M high risk"). The menu still lists each one. Bulk Deny is allowed; bulk Approve is not.
  Quiet hours suppress phone and Hue, not the menu.
- **On resolution or expiry:** the Telegram message is edited to the outcome and its buttons
  removed; ntfy gets a follow-up "resolved" message; Hue is restored.

### 8.3 Channel specifics

| Channel | Transport | Authority |
|---|---|---|
| ntfy | HTTPS POST to a configurable server (default ntfy.sh), random topic, optional access token. Priority 4, or 5 for high risk. | None (notify only) |
| Telegram | A dedicated bot, `getUpdates` long-poll from the app (no inbound port, no webhook). It persists `offset` so late callbacks are dropped. | `human_remote`, up to `remote_ceiling` |
| Hue | CLIP v2 on the LAN, the app's own application key, pinned bridge certificate, one designated lamp. Snapshot and restore. New request: one flash; pending: dim amber; high risk: red; empty: restore. | None |

### 8.4 Timeouts

- The app's deadline per request is `min(expires_at, deadline_at)`. `deadline_at` is a 0.6.0
  field. Until then the app estimates it from the policy timeouts, using the §8.2 phase rule: with
  no Phase 1, `created_at + human_timeout`; with Phase 1, `created_at + supervisor_timeout +
  human_timeout`, an upper bound, since an early escalation ends the human wait sooner.
- The app refuses to sign within 3 s of the deadline (the 2 s poll plus margin) and says
  "too late".
- "On my way" (a signed one-time `extend`) needs verifier support **and** headroom under the
  managed hook's 240 s `timeout`. Claude Code kills the guard at 240 s whatever the verifier says.
  It is deferred (§10, §11 Q9).

## 9. Distribution (D7)

### 9.1 Signing and runtime

- **Developer ID Application** certificate, Team ID `<TEAM_ID>` (§11 Q3). `codesign --options
  runtime --timestamp` on every nested binary, then on the app.
- **Hardened runtime with no exceptions:** no `cs.allow-jit`, `disable-library-validation` or
  `allow-dyld-environment-variables`.
- **No App Sandbox** (D7).
- **Entitlements:** `keychain-access-groups` (`<TEAM_ID>.<bundle-id>`), plus the
  `application-identifier` and `team-identifier` that come with it, carried by an embedded
  **Developer ID provisioning profile**. `com.apple.developer.usernotifications.time-sensitive`
  is optional (spike). Nothing else. Reading `~/.claude` and `/Library/Application Support` needs
  no TCC grant.
- **Info.plist:** `LSUIElement = YES` and `LSMinimumSystemVersion` (§11 Q10; `SMAppService`
  needs macOS 13). Touch ID on macOS isn't expected to need a usage-description key
  (`NSFaceIDUsageDescription` is for iOS Face ID); A0 confirms this.
- Keychain access survives updates only while the Team ID, bundle id and access group stay the
  same. Changing any of them means re-enrolling.

### 9.2 Notarization and artifacts

- `xcrun notarytool submit Phlegyas-<v>.zip --wait` with an App Store Connect API key, then
  `xcrun stapler staple Phlegyas.app`, then re-zip. Verify with `spctl -a -vv` and `codesign
  --verify --deep --strict`.
- **GitHub release** (tag `app-v<version>`, in the repo chosen in §11 Q2): the zip, a
  `SHA256SUMS` file and release notes.
- **CI:** a macOS runner in a GitHub environment with required reviewers. It holds the Developer
  ID `.p12` and password, the provisioning profile, and the API key id, issuer and `.p8`. A
  release is a manual dispatch from a tag. Whether Oui-DELIVER gets a shared macOS signing
  workflow is §11 Q3.

### 9.3 Homebrew cask

The cask lives in a stand-sure-org tap (`stand-sure-org/homebrew-tap`, `Casks/phlegyas-app.rb`),
not homebrew/cask, which requires notability:

- `url` points at the GitHub release zip, with a pinned `sha256` and a `livecheck` on GitHub
  releases;
- `depends_on macos:` matching `LSMinimumSystemVersion`;
- `app "Phlegyas.app"`;
- `uninstall quit:` the bundle id and `launchctl:` the agent label;
- `zap trash:` `~/Library/Application Support/Phlegyas` and `~/Library/Logs/Phlegyas`. Not the
  keychain items, and never the root trust dir.

Install: `brew install --cask stand-sure-org/tap/phlegyas-app`. The Python runtime stays a
separate install (`scripts/release-runtime.sh`); the cask does not touch it.

### 9.4 Updates

**Cask-only for v1** (`auto_updates false`; `brew upgrade --cask`). Sparkle is deferred: it adds
a second updater that rewrites the bundle, an EdDSA key to protect, and an appcast to host, for a
single-user tool whose owner already runs `brew upgrade`. The app shows "update available" from a
GitHub release check, and does nothing else. Revisit if the app gains other users.

### 9.5 Why not the App Store

See DECISION D7. In short: the sandbox blocks the queue directory, the root-owned policy and trust
reads, and the root helper, and the workarounds hollow it out.

## 10. phlegyas (Python) changes the app needs

Each is test-first, with vectors where Swift is involved. The versions are proposed.

| Version | Change | Why |
|---|---|---|
| **0.6.0** | Pending record adds `deadline_at` (end of the human wait under the resolved mode) and `waiter: {pid, started_at}`. The waiter writes `<id>.phase.json` at the start of Phase 2 and `<id>.outcome.json` when it returns. All informational and unsigned. | An honest countdown; hiding dead requests; fan-out only in the human phase. |
| 0.6.0 | Heartbeat reader: `~/.claude/phlegyas/heartbeat.json` older than 30 s means the hook denies at once ("approver offline") and fires the osascript fallback. | Fast fail-closed when the app is down. |
| 0.6.0 | Sweep CLI: archive anything past its deadline plus grace to `archive/YYYY-MM-DD/`, keep 30 days. | The app never deletes queue files. |
| 0.6.0 | Verifier: `evidence` must be a flat object of ASCII keys with charset-limited string values (T7). Added vectors: flat evidence hash, `sanitize.json`, and **one decision signed by Swift** (verify-only), so Python CI checks Swift output without a macOS runner. | Swift never canonicalizes; a cross-language witness. |
| **0.7.0** | `trust/keys.json` kid set (`kid`, `kind`, `pem`, `valid_from`, `retired_at`), with `human.pub`/`relay.pub` as fallback. A `phlegyas-trust anchor --kid <pem>` subcommand prints a PEM's kid. | Rotation without breaking requests in flight; the human can check fingerprints. |
| **0.8.0** | Grants and supervisor verification (§6.2 items 1–6): `phlegyas-grant-v1` and `phlegyas-revocation-v1` vectors; signed `escalate`; kinds per phase; Phase 1 under `enforce` when a grant exists. | D4. |
| later | `extend` (one per request, at most +10 min, relay-signed), bounded by the managed hook timeout. `human_phone` WebAuthn verification if Q5 says yes. A hook-path classifier if Q1 says yes. | Deferred features. |

Each release gets a CHANGELOG entry and a runtime rebuild (`scripts/release-runtime.sh`).
`signing.py` stays verify-only.

## 11. Open questions for the user

1. **Decided 2026-12-07 (DECISION D8): (c), Tier 3 on the hook path.** Was: **Hook-path requests are all UNCLASSIFIED (effective `high_risk`).** With today's
   `remote_ceiling = moderate_risk` and "unclassified is not delegable", **neither Telegram nor
   any supervisor can approve a hook request**. Only Touch ID at the Mac can. Options:
   (a) accept that: phone and supervisors only deny or escalate for now;
   (b) add a deterministic rule classifier on the hook path;
   (c) run Tier 3 on the hook path (needs an API key);
   (d) raise `remote_ceiling` to `high_risk` and let grants cover UNCLASSIFIED explicitly.
   P4 (Telegram approve) and P3 (grants) depend on this answer.
2. **Decided 2026-12-07 (DECISION D11): a separate repo** (working name `stand-sure-org/phlegyas-app`), with the shared vectors published from phlegyas and a pinned phlegyas tag in the app's CI. Was: **Where does the Swift code live?** `apps/macos/` in this repo, or a separate
   `stand-sure-org/phlegyas-app` repo? This repo is public and on PyPI; the sdist already
   excludes everything except the package.
3. **Partly decided 2026-12-07 (DECISION D10):** Team ID `WYDW5YU7D6`, certificate issued, App ID `com.standsure.phlegyas.*`. Still open: CI secrets location. Was: **Apple Developer Program:** which Team ID, and is a Developer ID Application certificate
   already issued? Where do the signing and notarization secrets live (a GitHub environment, or an
   Oui-DELIVER shared macOS workflow)? What bundle id (for example `org.standsure.phlegyas`)?
4. **Delegation depth:** is one level (supervisor → human) enough for now, or do Cygnus
   coordinators need to sign for supervisors (`max_depth > 1`) soon?
5. **Phone binding:** is Telegram identity plus the app's relay key enough for remote approvals,
   or do you want the Android passkey path (`human_phone`, about 8 points)?
6. **Anchor install:** a manual `sudo install` with the kid read back (the slice), or build the
   `SMAppService` root helper as well?
7. **Telegram account:** is the approving Telegram account logged in on this Mac (Telegram
   Desktop, or the web client in a browser that agents can drive)? If so, use a separate account,
   or treat Telegram approvals as same-Mac.
8. **`pam_tid` for sudo:** if Touch ID is enabled for sudo, an agent can raise a sudo Touch ID
   prompt that a human might confuse with a Phlegyas prompt. Keep it, or keep sudo password-only?
9. **"On my way":** is a +10 min extension worth raising the managed hook timeout (currently
   240 s) to about 900 s? Every blocked call could then hang that long.
10. **Minimum macOS version:** 14 (Sonoma) or 15?
11. **ntfy content:** send the 100-char sanitized summary, or only "Phlegyas: 1 pending (high
    risk)"? ntfy.sh topics are effectively public.
12. **Decided 2026-12-07 (DECISION D9): home-notify, generalized.** Was: **Hue route:** DESIGN Q3 (2026-12-04) settled on CLIP v2 directly from Swift, but the
    2026-12-07 brief said "Hue nudge via home-notify". Which holds? This design assumes CLIP v2.
