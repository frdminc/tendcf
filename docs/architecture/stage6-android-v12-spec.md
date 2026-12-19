# Stage 6: Android Schema v12 Design Specification and Profile Contract (Refs #1)

**Status:** Stage 6 preparation design specification and pure-stdlib contract test suite ([`tests/android/test_android_profile_contract.py`](../../tests/android/test_android_profile_contract.py)). **Zero `schema/`, `tools/`, or `.github/workflows/` edits** land in this prep PR; the actual `v11 -> v12` schema bump requires a dedicated Tier 2 two-frontier design review PR under [`../agents/review-rule-3.md`](../agents/review-rule-3.md), and wiring `tests/android/` into `.github/workflows/check.yml` is tracked in the dedicated lead-only CI workflow wiring follow-up PR.

**Governing authorities:**
- [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (`map §8`, `map §9.6`, `map §9.8`, `map §12` including item 4 and item 9 Design A / `SafeguardPolicy`, `map §13` Stage 6, `D1`, `D18`, `D45`, `D48`)
- [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md) (Phase 2 Stage 6; Design A / PRs `#248` & `#249`)
- [`../../AGENTS.md`](../../AGENTS.md) (hold (a)–(e), including Design A proposer/signer separation and `SafeguardPolicy`)
- [`../review-2026-11-13/rulings-record-2026-11-14.md`](../review-2026-11-13/rulings-record-2026-11-14.md) (`B3`, `B3 sub 1`–`4`, `B9`, `Smaller 1`, `PR 62 review Q3`)
- [`../review-2026-11-13/07-android-landscape.md`](../review-2026-11-13/07-android-landscape.md) (`X-android-05`, `X-android-06`, `X-android-09`)
- [`../review-2026-11-13/09-safety-score-and-tui.md`](../review-2026-11-13/09-safety-score-and-tui.md) (`X-safety-08`, `R14`)
- [`../agents/android-shizukutendcf.md`](../agents/android-shizukutendcf.md) (items 1–5; `Smaller 1`, `R1`–`R10`, `issue #76` items 6, 15, 17)
- [`audit-android-push.md`](audit-android-push.md) and [`stage7-event-join-sqlite.md`](stage7-event-join-sqlite.md)

---

## 1. 2026-12-18 Operator `/steps` Ruling and Monotonic Version Allocation (`D1`)

### 1.1 `v12` grouping ruling (2026-12-18)

Per the **2026-12-18 operator `/steps` ruling** (Issue `#1` comment `7841874343`), `schema_version: 12` carries **strictly** the two Stage 6 Android goal-file changes ruled together under `B3 sub 1` and `map §12` item 4:

1. **Android `profile` on entries:** explicit `target_user` (`owner | work | private`) and `work_profile_owner` (`island | insular | none`), scoped to `runit` (Android/Termux) hosts.
2. **Typed `device-trust` `agent` identifier:** replacing the single legacy `"tendcf-agent"` constant so non-Android hosts bind `"tendcf-validate"` and Android hosts bind both `"tendcf-validate"` (Termux Python validator) and `"tendcf-agent"` (thin Kotlin trust/consent gate).

**Deferred P-256 `sig_alg` (Branch A2) stays outside `v12`:** Keeping hardware-backed P-256 (`ecdsa-p256`) out of `v12` minimizes the two-frontier schema review surface for Stage 6 and preserves pure RFC 8032 Ed25519 verification (`sig_alg: "ed25519"`) unchanged across `v11` and `v12`. Any future Branch A2 `sig_alg` widening or Darwin Slice 4 lock-binding change takes a subsequent unused version (`v13+`) under the `map §12` erratum allocation rule.

### 1.2 Monotonic upgrade from `v11` (`D1`, `E1 §5.6`)

- Under `issue #156` operator ruling `D1`, `v10` was historically reserved for Android `profile` + `agent` id while macOS user-scope landed at `v11`. Because devices adopt `v11` first, schema versions advance **strictly monotonically** (`new > old`), moving the Android schema bump to **`v12`** (and permanently excluding reserved `v10` as either a baseline or proposed version, matching `tools/approval_enforce.py` `LEGACY_MIGRATION_BASE_VERSIONS`, PR `#161` M1).
- Both `standing-application` and `per-change` owner records refuse downward or equal `version_bump` transitions (`new <= old`, `issue #76` item 15, enforced by [`../../tools/approval_enforce.py`](../../tools/approval_enforce.py)).
- Because `v12` is a schema bump and modifies `device-trust/agent` keys (both on the `R1` standing-grant carve-out and Design A `trust_or_policy_boundary`), migrating an existing `v11` host to `v12` requires a **per-change baseline/re-adoption owner ceremony** — never a `standing-application` (`schema/goal-diff.schema.json`, `schema/approval-record.schema.json`).

### 1.3 Fail-closed version dispatch (`map §9.6`, `E1 §5.6`)

- `tendcf-validate` dispatches on `schema_version` **first**, before structural schema validation or diff computation, clamping to `min(max_schema_version, MAX_SUPPORTED_GOAL_SCHEMA_VERSION)` ([`../../tools/tendcf_validate.py`](../../tools/tendcf_validate.py)).
- Any `v11` host (`schema_ceiling == 11`) receiving a canonical `v12` goal file MUST refuse it distinctly with error code **`version_above_ceiling`** (exit code `3`), never `schema_invalid` and never partial parsing.
- Approval records maintain `floor == ceiling` (**lead proposal**, labelled so in `schema/approval-record.schema.json` and `docs/agents/android-shizukutendcf.md`, pending operator ruling): a `v12` validator accepts only `schema_version: 12` approval records.

---

## 2. Proposed `v12` JSON Schema Changes (Proposal Only — Zero `schema/` Edits Here)

All files under `schema/` remain frozen at `schema_version: 11` (`contract_version: 4` in [`../../schema/services.schema.json`](../../schema/services.schema.json)) in this PR. The dedicated follow-up two-frontier `v12` schema PR (Slice 6a) will implement the complete family delta outlined below.

### 2.1 Family version const bump & validator version tables

Bump `schema_version.const` from `11` to `12` in lockstep across the three family schemas (preserving one version number = one acceptance set, `C-policy-01`):
- [`../../schema/goal-file.schema.json`](../../schema/goal-file.schema.json) (base `$defs`, `oneOf` branches, and per-supervisor `allOf` constraints below)
- [`../../schema/goal-diff.schema.json`](../../schema/goal-diff.schema.json) (adding Android `profile` on `service` and `interlock` hunks plus two-step profile-change enforcement)
- [`../../schema/approval-record.schema.json`](../../schema/approval-record.schema.json)
- [`../../tools/approval_enforce.py`](../../tools/approval_enforce.py) (`SUPPORTED_SCHEMA_VERSIONS` adding `12` alongside `9`/`11` — moving `11` to `LEGACY_MIGRATION_BASE_VERSIONS` only if `11` later leaves `SUPPORTED_SCHEMA_VERSIONS`, while keeping reserved `10` permanently excluded per PR `#161` M1 — and updating `diff_schema_ver` so `v11 -> v12` diffs emit `schema_version: 12`).

### 2.2 Android `profile` object (`B3 sub 1`, `X-android-05`)

One host per phone (one host Ed25519 key, one baseline, one review). Each executable Android promise carries an explicit, default-free `profile` object. Below are the proposed `#/$defs/android_profile` and `#/$defs/android_service_absent` definitions:

```json
{
  "android_profile": {
    "type": "object",
    "properties": {
      "target_user": {
        "enum": ["owner", "work", "private"]
      },
      "work_profile_owner": {
        "enum": ["island", "insular", "none"]
      }
    },
    "required": ["target_user", "work_profile_owner"],
    "additionalProperties": false,
    "allOf": [
      {
        "if": {
          "properties": { "target_user": { "const": "work" } },
          "required": ["target_user"]
        },
        "then": {
          "properties": { "work_profile_owner": { "enum": ["island", "insular"] } }
        },
        "else": {
          "properties": { "work_profile_owner": { "const": "none" } }
        }
      }
    ]
  },
  "android_service_absent": {
    "type": "object",
    "properties": {
      "state": { "const": "absent" },
      "profile": { "$ref": "#/$defs/android_profile" }
    },
    "required": ["state", "profile"],
    "additionalProperties": false
  }
}
```

**Required base-schema integration in Slice 6a (not a bare outer `allOf` overlay):**
Because `v11`'s `#/$defs/service_present` and `#/$defs/absent` both enforce `additionalProperties: false`, an outer `allOf` overlay alone cannot add `profile` to them. Slice 6a MUST update the base `$defs` directly:
1. Declare optional `"profile": { "$ref": "#/$defs/android_profile" }` inside `#/$defs/service_present.properties` (and `#/$defs/interlock_entry.properties` if `interlock` carries `profile` per the per-kind rule below), then constrain it in top-level `allOf`: **required** on `runit` and **forbidden** (`"profile": false`) on `launchd` and `systemd` (`nixos` already forbids `service` altogether via `"service": false`).
2. Add `#/$defs/android_service_absent` as a mutually exclusive third branch in `service_map.additionalProperties.oneOf` alongside `service_present` and `absent`, then in top-level `allOf` require `android_service_absent` (and forbid bare `absent`) on `runit` while forbidding `android_service_absent` (allowing only bare `absent`) on `launchd` and `systemd`.

**Normative `profile` invariants:**

| `target_user` | Allowed `work_profile_owner` | Refused `work_profile_owner` | Actuation channel |
| --- | --- | --- | --- |
| `owner` | `"none"` | `"island"`, `"insular"`, any other value | Termux / `ShizukuPlus` user `0` |
| `work` | `"island"` or `"insular"` | `"none"`, any other value | `ShizukuPlus` `--user N` and owner-app API (never DPC/MDM) |
| `private` | `"none"` | `"island"`, `"insular"`, any other value | `ShizukuPlus` `--user N` when unlocked; `not_kept` when locked/unreachable |

**Per-kind `profile` scope on `runit` hosts (`B3 sub 1` "each Android promise"):**
- **`service` (`present` & `absent`):** MUST carry `profile` (`#/$defs/android_profile`). Preserving `profile` on `runit` removal tombstones (`#/$defs/android_service_absent`) upholds the convergent-removal contract (`schema/goal-file.schema.json#/$defs/absent`, reconciliation §6): every convergence run — including first-adoption tombstones and repeated runs after prior baseline history is gone — can unambiguously target `--user N` / the work-profile owner app from the signed goal file alone and report `not_kept` when that target profile is unreachable, while still rejecting stale present-only body fields (`bundle`, `command`, `run_as`, `working_dir`, `unit`, `env`). Bare `{"state": "absent"}` tombstones are structurally refused on `runit`.
- **`interlock` (`present` only — lead reading for Slice 6a ratification):** Because `interlock.pre_action.command` executes a command whose target user matters (`B3 sub 1`), every `runit` `interlock` entry (`#/$defs/interlock_entry`, which is `state: "present"` only in `v11`) MUST carry an explicit `profile` (`#/$defs/android_profile`), while off-Android supervisors forbid `profile` on `interlock`. (Adding a separate `android_interlock_absent` tombstone form would require an explicit Slice 6a decision.)
- **`unit-writer`:** Namespace ownership claim only (no per-user actuation command); scoped across the phone's single `runit` host baseline and does not carry `profile`.
- **`artifact-tree`, `file`, `symlink`, `link-writer`:** Remain `false` on `runit` (darwin-first `launchd`-only until a later bump).

**Normative two-step profile-move identity & anti-orphaning rule:**
- `profile` is part of a `runit` service's identity for diff and enforcement purposes. One service ID cannot exist in two profiles at once (a work-profile twin MUST use a distinct service ID).
- Moving an existing service ID between profiles (`owner` <-> `work` <-> `private`) is a strict two-step change: (1) tombstone the ID with its old `profile` and converge until the device records removal as `kept`, then (2) re-add the ID as `state: "present"` under the new `profile`.
- The device diff and validator MUST fail closed (never silently orphan an old-profile instance):
  - **`profile_change_requires_two_step_tombstone`:** refused whenever a proposal mutates `profile` in place on an existing `state: "present"` service ID (or replaces an unconverged tombstone with a different `profile`).
  - **`profile_tombstone_not_converged`:** refused whenever a proposal re-adds a `state: "present"` service ID under a new `profile` while the prior old-profile `state: "absent"` tombstone has not been recorded as `kept` (e.g., old profile was paused/locked and reported `not_kept`). Deleting an unconverged tombstone from the goal file does **not** clear this requirement: the device records per-service-ID `(profile, tombstone_converged)` history in the authoritative §3.3 store and enforces `profile_tombstone_not_converged` against that persisted history even when no baseline entry remains for the ID.

**Open design decision for Slice 6a/6b (`work`/`private` `runit` execution model):**
`termux-services` (`runit`) runs under Termux's owner-user app UID (`user 0`). Slice 6a/6b MUST ratify how a `service` with `target_user: "work"` or `"private"` executes (e.g., a cloned Termux instance in the target profile vs. an owner-user `runit` supervisor wrapper dispatching `--user N` via `ShizukuPlus` / Island-Insular API), where its `sv` directory lives, and the `run_as` grammar for non-owner profiles. Until ratified, a user-0 app UID (`u0_a*`) in `run_as` is inconsistent with `target_user != "owner"` and rejected in the reference model.

**Off-Android supervisor scoping & anti-DPC/MDM guard:**
- **`launchd`, `systemd` hosts:** `profile` is structurally forbidden (`"profile": false`) on **both** `state: "present"` and `state: "absent"` `service` (and `interlock`) entries; tombstones remain bare `{"state": "absent"}`.
- **`nixos` hosts:** `service` itself remains structurally forbidden (`"service": false`, matching `v11`), and `profile` is forbidden everywhere.
- **Closed object (anti-DPC/MDM guard):** `additionalProperties: false` structurally refuses any DPC, MDM, numeric Android UID, or device-owner fields (`dpc`, `mdm`, `device_owner`, `profile_owner`, `dpc_component`, `mdm_enrollment`, `android_user_id`, etc.).

**Existing Site Model & fixture compatibility:**
- [`../../schema/services.schema.json`](../../schema/services.schema.json) (`contract_version: 4`) already defines `platform: "android"` and `termux.service_name` (`^[A-Za-z0-9._-]+$`).
- [`../../examples/services.yml`](../../examples/services.yml) declares the `android-termux-services` domain (`comprehensive: false`, `opt_out_reason: not-yet-migrated`), and [`../../examples/report-rows.yml`](../../examples/report-rows.yml) exercises `domain: android-termux-services`. Both remain valid with zero changes in this prep PR.
- [`../../plugins/supervisors/runit/renderer.py`](../../plugins/supervisors/runit/renderer.py) stays fail-closed (`RENDERED = False`) until Slice 6b lands alongside/after `v12`.

### 2.3 `device-trust` `agent` identifier (`map §12` item 4, `D45`, `B3 sub 2`)

In `v11`, `goal-file.schema.json#/$defs/agent_map` pins `propertyNames: { "const": "tendcf-agent" }` on every platform, even though Linux and macOS have no `tendcf-agent` daemon (`D45`) and Android runs **both** Termux `tendcf-validate` and the thin Kotlin `tendcf-agent` (`B3 sub 2`).

Proposed `v12` `agent_map` widens `propertyNames` to the closed two-member enum `["tendcf-validate", "tendcf-agent"]` (each entry preserving `{ "state": "present", "version": release_stamp, "sha256": sha256 }`, `additionalProperties: false`), paired with supervisor-scoped `allOf` rules:

| Host `supervisor` | Required `device-trust/agent` keys | Forbidden keys | What `sha256` binds (`DC-11`) |
| --- | --- | --- | --- |
| `launchd`, `systemd`, `nixos` | `["tendcf-validate"]` | `"tendcf-agent"` | Digest-bound Python `tendcf-validate` artifact |
| `runit` (Android) | `["tendcf-validate", "tendcf-agent"]` | none (closed 2-key set) | Termux Python `tendcf-validate` artifact **and** thin Kotlin `tendcf-agent` APK/artifact |

Both entries remain inside `device-trust/agent`, which is governed by the **default-deny** `R1` standing-grant carve-out (`ALLOWED_STANDING_DEVICE_TRUST_KINDS = {"supervisor"}` in `tools/approval_enforce.py`) and Design A `trust_or_policy_boundary`: any update to either validator or agent is `privileged` (`map §9.8`) and always requires a `per-change` owner accept with `briefing_sha256`.

### 2.4 Unreachable-profile outcome contract (`B3 sub 1`, `B3 sub 3`, `X-android-05`)

When a target Android user/profile named on a `state: "present"` or `state: "absent"` promise cannot be reached — because a work profile is paused/stopped, its owner app (`island` / `insular`) refuses shell access (`DISALLOW_DEBUGGING_FEATURES`), Private Space is locked, or `ShizukuPlus` has not resumed after a cold reboot (`privilege-unavailable`) — actuation MUST fail closed:

- **CFEngine / device promise outcome:** report **`not_kept`** (never silently skipped, never omitted, never falsely `kept`).
- **v1 `report-row` / `audit-envelope` mapping ([`../../schema/common.schema.json`](../../schema/common.schema.json), [`audit-android-push.md`](audit-android-push.md) §3):**
  - Under `mode: "enforce"`: map unreachable profile -> `outcome: "error"` (never `"success"`, never `"repaired"`, never `"n-a"`).
  - Under `mode: "audit"`: map unreachable profile -> `outcome: "error"` (never `"compliant"`, never `"noncompliant"`, never `"n-a"` — an unreachable profile cannot be observed).
  - `outcome: "n-a"` remains reserved strictly for interlock-blocked bundles (`blocked_by_interlock`, [`../../schema/report-row.schema.json`](../../schema/report-row.schema.json)), not unreachable profiles.
- **`device_convergence.complete`:** set to `false` whenever any in-scope profile promise reports `not_kept`, so a partially converged phone never reads as converged.

---

## 3. Termux + Thin Kotlin `tendcf-agent` Trust Split, R9 Disclosure & Design A (`B3`, `B3 sub 2`–`4`, `PR 62 review Q3`)

```text
+-------------------------------------------------------------------------+
| Android Phone (one host Ed25519 key, one baseline, one review — B3 s1)  |
|                                                                         |
|  +------------------------------+    +-------------------------------+  |
|  | Termux UID (com.termux)      |    | tendcf-agent UID (Kotlin)     |  |
|  | - Python tendcf-validate     |    | - AUTHORITATIVE store (0700): |  |
|  |   (single normative code,    |    |   trust anchor, approval      |  |
|  |    subordinate state cache)  |    |   records, replay HWM store   |  |
|  | - CFEngine (cf-agent)        |    | - Independent per-kind Ed25519|  |
|  | - termux-services (runit)    |    |   + HWM + SafeguardPolicy chk |  |
|  | - Operator CLI / Textual TUI |    | - Native R14 consent screen   |  |
|  +--------------+---------------+    |   (Accept / Refuse, no math)  |  |
|                 |                    | - Support role (PR 62 Q3):    |  |
|                 | Binder / intent    |   canonical JSONL + local     |  |
|                 | (NO cross-profile  |   SQLite index + WorkManager  |  |
|                 |  127.0.0.1 socket) |   outbound audit push         |  |
|                 v                    +---------------+---------------+  |
|  +---------------------------------------------------+---------------+  |
|  | ShizukuPlus (shell UID 2000; pinned signer allowlist)             |  |
|  | - --user N shell dispatch & Island/Insular owner-app API          |  |
|  | - NEVER holds a DPC / Device Owner / Profile Owner / MDM slot     |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+
```

### 3.1 Single Python validator in Termux (`B3 sub 2`, amends `D45` (1)–(2))

Termux runs the exact same Python `tendcf-validate` (`tools/tendcf_validate.py` + `tools/projector.py`) as macOS and Linux, feeding projections (`host_specific.json`) to Termux CFEngine and `termux-services` (`runit`). There is no full Kotlin port of the validator.

### 3.2 Independent Kotlin re-check & Android R9 disclosure (`B3 sub 2`, `R9`, [`audit-android-push.md`](audit-android-push.md) §1)

`tendcf-agent` runs under its own Android app UID with SELinux-isolated app-private storage (`/data/user/0/<agent-pkg>/files/`), which Termux's unprivileged `com.termux` UID cannot directly read. Before presenting consent or releasing a verified approval to Termux, Kotlin `tendcf-agent` performs an independent verification tailored to each `record_kind`:

- **`per-change` (owner):** canonical RFC 8032 Ed25519 signature (`sig_alg == "ed25519"`), `host` matches this device's pinned host key, `proposed_sha256` equals the exact goal file being released to Termux, `signer` has `role == "owner"` in verified baseline `device-trust/advisor-key`, `briefing_sha256` matches the displayed R14 document, valid device-issued `nonce`, monotonic `approval_seq`, and persisted-rejects check.
- **`standing-enrollment` (active enrollment and terminal revocation variant):** `host` matches this device, `signer` has `role == "owner"` in verified baseline `advisor-key`, monotonic `generation` strictly above the stored generation (never `approval_seq`, which `schema/approval-record.schema.json` forbids on `standing-enrollment`), terminal revocation per `grant_id` (`grant_state: "revoked"` is a `standing-enrollment` variant, nonce-less with its minimal schema shape), `#76` item 6 zero-write identical-redelivery semantics, device-issued `nonce` for non-revocation enrollments, and refusal of `owner_in_covered_signers`.
- **`safeguard-policy-update` (owner governance payload, separate from `approval-record` `record_kind`):** `host` matches this device, `signer` has `role == "owner"` in verified baseline `advisor-key` (or `bootstrap_owner_keys` in fresh uncommitted state per master-plan `N2`), canonical safeguard-policy payload digest, single-use safeguard `nonce` (no sequence counter), and `r9_disclosure_sha256` whenever any R9-gated safeguard category is disabled.
- **`standing-application`:** canonical RFC 8032 Ed25519 signature (`sig_alg == "ed25519"`), `host` matches this device, `proposed_sha256` equals the exact goal file being released to Termux and `baseline_sha256` equals the device's committed baseline, `signer` listed in the active enrollment's `covered_signers` AND holding `role == "covered-signer"` in verified baseline `advisor-key` — an `owner` key **never** signs a `standing-application` (`owner_in_covered_signers` and `signer_not_covered_signer_role` refused; for `developer_mode: true` grants, baseline `covered-signer` role is not required per live `tools/approval_enforce.py`, while `owner` remains strictly forbidden), `enrollment_nonce` matching the stored enrollment (`R10`), exact derived `class` match (`R2`), unexpired `not_after` under strict calendar UTC (`R4`, `#76` item 17), not terminally revoked, default-deny `R1`/`R7` carve-out (`supervisor` only inside `device-trust`), monotonic `application_seq`, persisted-rejects precedence, and `SafeguardPolicy` gate (§3.5).

**Android `R9` root/shell-equivalent disclosure (normative):**
App-private SELinux separation protects against passive reads by Termux, **not** against arbitrary code installed by a covered change. Because Termux drives `ShizukuPlus` as Android shell (`UID 2000`), already-installed Termux-side code can invoke shell capabilities (`pm clear`, `pm uninstall`, `am force-stop`, `appops`) to wipe or reset `tendcf-agent`'s trust anchor and replay store, alter the Termux validator, or manipulate device state. Exactly as ruled in [`../agents/android-shizukutendcf.md`](../agents/android-shizukutendcf.md) item 1 and `R9`:
- A standing grant on Android delegates Termux-UID + `ShizukuPlus` shell-UID authority to its covered signers; grant only signers the owner trusts with that authority.
- The `R1`/`R7` carve-out and revocation bind the **approval path**, never code already installed by an earlier application.
- If `tendcf-agent`'s replay store is wiped or lost, `R3` voids every standing grant on the phone; if its trust anchor is wiped or lost, actuation halts fail-closed (`trust_anchor_missing_requires_rebootstrap`) until explicit out-of-band owner re-bootstrap.

### 3.3 Authoritative replay/HWM store & crash ordering (`B3 sub 2`, `R3`, `issue #76` items 6 & 17)

To eliminate split-brain replay between Kotlin `tendcf-agent` and Termux `tendcf-validate`:

1. **Single authoritative store:** `tendcf-agent`'s app-private rollback-protected store is the **sole authoritative** store for trust anchor, `approval_seq`/`application_seq` HWM, active grants, consumed nonces, and `persisted_rejects`. Termux `tendcf-validate`'s local state directory holds a **subordinate actuation cache** synchronized strictly from `tendcf-agent`'s committed decisions.
2. **Crash-safe commit order:** `tendcf-agent` MUST durably persist (`fsync` temp file -> atomic rename -> parent dir `fsync`) the updated monotonic sequence number, nonce consumption, or `persisted_rejects` entry **before** releasing any approval token/verdict to Termux. Termux never advances approval HWM independently.
3. **Desync & wipe recovery:** Whenever Termux and `tendcf-agent` disagree after a crash, Termux reinstall, or `pm clear` (e.g., Termux active generation or HWM mismatches `tendcf-agent`, or `tendcf-agent`'s store is missing while Termux holds active state), BOTH sides MUST fail closed (`android_store_desync_halt` or `trust_anchor_missing_requires_rebootstrap`), voiding all standing grants (`R3`) until explicit owner reconciliation/re-bootstrap.
4. **Issue `#76` item 6 (Option B) & item 17 parity:**
   - Identical redelivery at the active committed generation receives a zero-write delivery acknowledgment only after authenticated equality and liveness checks across both stores (never advancing sequence numbers).
   - Strict RFC 3339 calendar validation (rejecting impossible dates such as Feb 30) and fail-closed monotonic clock-rollback detection (`last_seen_utc`) are enforced identically on both `tendcf-agent` and Termux `tendcf-validate`.

### 3.4 Single `R14` review document rendered three ways & log support role (`B3 sub 4`, `X-safety-08`, `PR 62 review Q3`)

- **Single `R14` review document rendered three ways:** Termux `tendcf-validate` produces one canonical `R14` review document rendered identically by CLI (`--plain` / `--json`), Textual TUI (Termux / SSH), and the native Android consent screen in `tendcf-agent` (explicit `Accept` / `Refuse`). Golden fixtures hold all three renderings; **renderers compute nothing** (no re-diffing, no re-scoring, no re-classification). No answer equals held; every refusal is persisted and logged.
- **Log and index support role (`PR 62 review Q3`, `map §8`, `D18`):** `B3`'s "trust and consent only" constrains *decision authority*. `tendcf-agent` keeps the support role of writing the device's canonical hash-chained JSONL audit spool and local rebuildable SQLite index (reusing `schema/audit-envelope.schema.json` v1 and [`stage7-event-join-sqlite.md`](stage7-event-join-sqlite.md)), pushing outbound via `WorkManager` to `log-archive` without blocking convergence.

### 3.5 Design A / `SafeguardPolicy` on Android (`map §12` item 9, PRs `#248` & `#249`, `AGENTS.md` hold (b))

Under merged Design A (`v11` standing-enrollment + `SafeguardPolicy`):
- **Enforcement split & honest Kotlin boundary:** Because Termux `tendcf-validate` is the single normative diff engine (`B3 sub 2`, §3.1), Termux computes the canonical goal diff and runs full `evaluate_safeguards` over that diff. Before releasing any `standing-application` approval, Kotlin `tendcf-agent` independently re-verifies the cryptographic bindings (`host`, `proposed_sha256`, `baseline_sha256`, active `SafeguardPolicy` config digest) and checks the non-opt-outable `trust_or_policy_boundary` floor (`device-trust`, `policy-tree`, `version_bump`) on the goal/diff artifacts it holds; full diff completeness and opt-outable category re-evaluation rely on Termux (matching §3.2's R9 boundary; whether Kotlin checks additional hunk domains is an open Slice 6d design question).
- **Halt & escalation to native R14 screen:** Any delegated AI `covered-signer` application that triggers a `SafeguardPolicy` rule or touches `trust_or_policy_boundary` (`device-trust`, `policy-tree`, any schema bump including `v11 -> v12`, or validator/agent state paths) MUST halt with `safeguard_halt_needs_owner` and route to the native R14 owner consent screen (never AI self-approved; proposer/release keys never self-approve).
- **Ordinary in-grant delegated flow:** When a delegated AI `covered-signer` application is strictly in-grant, passes all `standing-application` checks (§3.2), and passes `SafeguardPolicy`, it may converge without blocking on the native R14 consent prompt, with per-change signer attribution (`signer` + `grant_id`) recorded in `tendcf-agent`'s canonical audit spool. Governance updates (enrolling/widening/revoking grants, editing/disabling `SafeguardPolicy`) remain permanently owner-authenticated.

### 3.6 Never a DPC/MDM slot and zero cross-profile loopback (`B3 sub 3`, `X-android-09`, `X-android-06`, `B9`)

- `tendcf` **never** acquires Android Device Owner or Profile Owner (DPC) and **never** requires MDM enrollment.
- Work-profile operations route through `ShizukuPlus` shell (`--user N`, UID 2000) and the Island/Insular owner app's API; unreachable profiles report `not_kept`.
- Android 17 blocks cross-profile loopback traffic by default (`X-android-06`); no component listens on loopback (`127.0.0.0/8`, `::1`, `0.0.0.0`, `::`, `localhost`) for another Android user.
- Public claim wording (`B9`): *"we know of no other tool that converges an owner's own unrooted phone, including its Island/Insular work profile, from a signed goal file, without MDM enrollment or root"* — paired with Android developer-verification terms (ADB exempt; advanced flow one-day wait; limited-distribution 20 vs 50 devices discrepancy).

---

## 4. Developer Mode vs. Separate Contributor Developer Build (`Smaller 1`, `android-shizukutendcf.md` Items 1–5)

Per `Smaller 1` (2026-11-14), `R1`–`R10` (2026-11-20), and [`../agents/android-shizukutendcf.md`](../agents/android-shizukutendcf.md) items 1–5:

| Property | Public Build — Owner Developer Mode (Item 1) | Separate Contributor Dev Build (Item 2) |
| --- | --- | --- |
| **Audience / publication** | Every build, open to any owner; **off by default** | Contributors' test devices only; **never published** |
| **Enrollment mechanism** | `B2` `standing-enrollment` (`developer_mode: true`, `class: "ordinary"`, enrolled via `>= privileged` owner ceremony, `not_after` required — `R4`, `R6`) | Same plus contributor test override |
| **Revoke / deny handling** | Deny and terminal revocation **always honored** (stops later applications and pending holds; never undoes already-installed code or its shell/root reach, `R9`) | Keeps the `ignore-revoke` fleet-signer override (`C-android-03`), narrowed to `developer_mode: true` (`class: "ordinary"`) contributor testing **(lead reading pending ratification)** |
| **UI indicator** | **Persistent visible indicator** whenever active | Dev-build indicator |
| **Standing-mode checks kept (Item 5)** | Drops **only** per-change device nonce; keeps `B1` content checks, `DC-2` per-target validity + monotonic `application_seq` + persisted rejects, `X-trust-06` bound `signer`/`sig_alg`, `R1`/`R7` default-deny carve-out, `R10` `enrollment_nonce`, and Design A `SafeguardPolicy` | Same baseline checks except narrow contributor `ignore-revoke` override |
| **Build policy (Item 3, `Smaller 1` rider)** | Build/test only the flavour appropriate to the task, not both every time | Build/test only when a task specifically requires the dev flavour |

**Recommended follow-ups (Item 4 — explicitly recommended, not operator-ruled):** assign the contributor dev build a distinct `applicationId`, a distinct APK signing key, and a release-pipeline gate that refuses shipping the dev flavour as a public release.

---

## 5. Pure-Stdlib Contract Tests (`tests/android/test_android_profile_contract.py`)

[`../../tests/android/test_android_profile_contract.py`](../../tests/android/test_android_profile_contract.py) runs with zero third-party dependencies (`python3 -I -S -B -W error -m unittest discover -s tests/android -v`). Wiring `tests/android/` into `.github/workflows/check.yml` is intentionally deferred to the dedicated lead-only CI workflow follow-up PR.

**Live repository checks (touching live repo files/code):**
1. **Prep-PR zero-schema-edit boundary:** live `schema/goal-file.schema.json`, `schema/goal-diff.schema.json`, and `schema/approval-record.schema.json` remain at `schema_version: const 11`; `schema/services.schema.json` remains at `contract_version: const 4` with `termux.service_name`; `plugins/supervisors/runit/renderer.py` remains fail-closed (`RENDERED is False`).
2. **Existing `android-termux-services` fixture compatibility:** [`../../examples/services.yml`](../../examples/services.yml) and [`../../examples/report-rows.yml`](../../examples/report-rows.yml) preserve the `android-termux-services` domain (`not-yet-migrated`) cleanly.
3. **Live `v11` fail-closed ceiling dispatch:** feeds a canonical JCS `schema_version: 12` Android goal file directly into live [`../../tools/tendcf_validate.py`](../../tools/tendcf_validate.py) (`validate_device_goal_file`) and verifies it refuses with `code == "version_above_ceiling"` and `exit_code == 3`.
4. **Spec-to-model JSON Schema drift check:** parses the ` ```json ` block in §2.2 of this specification and asserts its enums, `required` arrays, and `additionalProperties: false` constraints match the Python reference model constants.

**Reference-model contract checks (self-contained Python specification model — not live schema/validator enforcement):**
5. **`v12` `profile` positive & negative matrix (reference model):** checks `(owner, none)`, `(private, none)`, `(work, island)`, and `(work, insular)` on `runit` services (`present` and `absent`) and `runit` interlocks; rejects invalid pairs, DPC/MDM fields, missing/stale tombstone fields, user-0 `run_as` under non-owner profiles, `profile` on `launchd`/`systemd`, `service` on `nixos`, and single-step or unconverged cross-profile moves (`profile_change_requires_two_step_tombstone`, `profile_tombstone_not_converged`).
6. **`v12` `device-trust/agent`, default-deny `R1` carve-out & `D1` monotonicity (reference model):** requires `{"tendcf-validate", "tendcf-agent"}` on `runit` and `{"tendcf-validate"}` on off-Android hosts; enforces default-deny `device-trust` carve-out (`supervisor` only), `v11` R1 extensions, P-256 deferral, reserved `v10` exclusion, and monotonic `v12 > v11`.
7. **Unreachable-profile outcome mapping, cross-profile socket hygiene & Developer Mode (reference model):** maps unreachable profiles strictly to `not_kept` / `error` (`device_convergence.complete = False`); rejects loopback/unspecified IPv4 & IPv6 endpoints (`127.0.0.1`, `127.1`, `0.0.0.0`, `::1`, `[0:0:0:0:0:0:0:1]`, `localhost`); enforces strict RFC 3339 calendar parsing (`#76` item 17), expiry, `R6`, and narrow contributor `ignore-revoke` scope.

---

## 6. Follow-Up Implementation Checklist (Stage 6 Slices)

1. **Slice 6a — Two-Frontier `v12` Schema PR (Tier 2: two frontier reviews + adversary):**
   - Bump `schema/goal-file.schema.json` (base `$defs` + third `oneOf` `android_service_absent` + per-supervisor `allOf` + `agent_map`), `schema/goal-diff.schema.json`, and `schema/approval-record.schema.json` to `schema_version: 12` (carrying strictly Android `profile` + `agent` id per the 2026-12-18 ruling; keep Branch A2 P-256 deferred).
   - Ratify `interlock` `profile` scope and `work`/`private` `runit` actuation semantics (`sv` dir + `run_as`).
   - Update `tools/schema_lint.py`, `tools/tendcf_validate.py`, `tools/approval_enforce.py` (`SUPPORTED_SCHEMA_VERSIONS` adding `12`, keeping `10` excluded, and updating `diff_schema_ver` for `v12`), and `tools/projector.py`; enforce `profile_change_requires_two_step_tombstone` and `profile_tombstone_not_converged` (including against persisted §3.3 tombstone history); add positive/negative `v12` fixtures under `examples/` and `examples/broken/`.
2. **Slice 6b — Termux `runit` Renderer & Policy (`plugins/supervisors/runit/renderer.py`, `policy/`):**
   - Implement `termux-services` (`runit`) rendering with explicit `profile` projection into `host_specific.json` and CFEngine policy enforcing `not_kept` on unreachable profiles.
3. **Slice 6c — `ShizukuPlus` Port & Cross-Profile Bridge:**
   - Port `ShizukuTendCF` (`#26`, `#29`, `#30`, `#31`, `#44`, `#47`) into `frdminc/ShizukuPlus` before archiving `ShizukuTendCF`; enforce pinned signer allowlist, `--user N` shell execution, Island/Insular API integration, zero DPC/MDM slot usage, and zero cross-profile loopback sockets.
4. **Slice 6d — Thin Kotlin `tendcf-agent` & Native `R14` Consent Screen:**
   - Implement authoritative app-private trust anchor + rollback-protected HWM store with crash-safe commit ordering and Termux desync/wipe fail-closed tests (`android_store_desync_halt`, `trust_anchor_missing_requires_rebootstrap`, `#76` items 6 & 17), independent per-`record_kind` Ed25519 re-verification (including refusing `owner_in_covered_signers` / `signer_not_covered_signer_role` on `standing-application`, `generation` replay on `standing-enrollment`, and `host`/`proposed_sha256`/`baseline_sha256` bindings) + Design A `SafeguardPolicy` floor checks, zero-computation native `R14` consent screen matching shared CLI/TUI/native goldens, persistent Developer Mode indicator (and isolated contributor dev flavour), and Stage 7 `WorkManager` JSONL/SQLite audit support role.
5. **Slice 6e — Physical Android Cold-Reboot & Work-Profile Verification:**
   - Verify cold-reboot recovery (app tier unattended; shell tier resumes via wireless-debugging boot start or reports `not_kept: privilege-unavailable`) and live Island/Insular work-profile convergence + unreachable-profile `not_kept` reporting on a non-production test device.
