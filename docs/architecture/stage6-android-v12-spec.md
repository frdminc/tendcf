# Stage 6: Android Schema v12 Design Specification and Profile Contract (Refs #1)

**Status:** Stage 6 preparation design specification and pure-stdlib contract test suite ([`tests/android/test_android_profile_contract.py`](../../tests/android/test_android_profile_contract.py)). **Zero `schema/` edits** land in this prep PR; the actual `v11 -> v12` schema bump requires a dedicated Tier 2 two-frontier design review PR under [`../agents/review-rule-3.md`](../agents/review-rule-3.md).

**Governing authorities:**
- [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (`map §8`, `map §9.6`, `map §9.8`, `map §12`, `map §13` Stage 6, `D1`, `D18`, `D45`, `D48`)
- [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md) (Phase 2 Stage 6)
- [`../review-2026-11-13/rulings-record-2026-11-14.md`](../review-2026-11-13/rulings-record-2026-11-14.md) (`B3`, `B3 sub 1`–`4`, `B9`, `Smaller 1`, `PR 62 review Q3`)
- [`../review-2026-11-13/07-android-landscape.md`](../review-2026-11-13/07-android-landscape.md) (`X-android-05`, `X-android-06`, `X-android-09`)
- [`../review-2026-11-13/09-safety-score-and-tui.md`](../review-2026-11-13/09-safety-score-and-tui.md) (`X-safety-08`, `R14`)
- [`../agents/android-shizukutendcf.md`](../agents/android-shizukutendcf.md) (items 1–5; `Smaller 1`, `R1`–`R10`, `issue #76`)
- [`audit-android-push.md`](audit-android-push.md) and [`stage7-event-join-sqlite.md`](stage7-event-join-sqlite.md)

---

## 1. 2026-12-18 Operator `/steps` Ruling and Monotonic Version Allocation (`D1`)

### 1.1 `v12` grouping ruling (2026-12-18)

Per the **2026-12-18 operator `/steps` ruling**, `schema_version: 12` carries **strictly** the two Stage 6 Android goal-file changes ruled together under `B3 sub 1` and `map §12` item 4:

1. **Android `profile` on entries:** explicit `target_user` (`owner | work | private`) and `work_profile_owner` (`island | insular | none`), scoped to `runit` (Android/Termux) hosts.
2. **Typed `device-trust` `agent` identifier:** replacing the single legacy `"tendcf-agent"` constant so non-Android hosts bind `"tendcf-validate"` and Android hosts bind both `"tendcf-validate"` (Termux Python validator) and `"tendcf-agent"` (thin Kotlin trust/consent gate).

**Deferred P-256 `sig_alg` (Branch A2) stays outside `v12`:** Keeping hardware-backed P-256 (`ecdsa-p256`) out of `v12` minimizes the two-frontier schema review surface for Stage 6 and preserves pure RFC 8032 Ed25519 verification (`sig_alg: "ed25519"`) unchanged across `v11` and `v12`. Any future Branch A2 `sig_alg` widening or Darwin Slice 4 lock-binding change takes a subsequent unused version (`v13+`) under the `map §12` erratum allocation rule.

### 1.2 Monotonic upgrade from `v11` (`D1`, `E1 §5.6`)

- Under `issue #156` operator ruling `D1`, `v10` was historically reserved for Android `profile` + `agent` id while macOS user-scope landed at `v11`. Because devices adopt `v11` first, schema versions advance **strictly monotonically** (`new > old`), moving the Android schema bump to **`v12`** (never back to `v10`).
- Both `standing-application` and `per-change` owner records refuse downward or equal `version_bump` transitions (`new <= old`, `issue #76` item 15, enforced by [`../../tools/approval_enforce.py`](../../tools/approval_enforce.py)).
- Because `v12` modifies `device-trust/agent` keys (which are on the `R1` standing-grant carve-out), migrating an existing `v11` host to `v12` requires a **per-change baseline/re-adoption owner ceremony** — never a `standing-application` (`schema/goal-diff.schema.json`, `schema/approval-record.schema.json`).

### 1.3 Fail-closed version dispatch (`map §9.6`, `E1 §5.6`)

- `tendcf-validate` dispatches on `schema_version` **first**, before structural schema validation or diff computation, clamping to `min(max_schema_version, MAX_SUPPORTED_GOAL_SCHEMA_VERSION)` ([`../../tools/tendcf_validate.py`](../../tools/tendcf_validate.py)).
- Any `v11` host (`schema_ceiling == 11`) receiving a canonical `v12` goal file MUST refuse it distinctly with error code **`version_above_ceiling`** (exit code `3`), never `schema_invalid` and never partial parsing.
- Approval records maintain `floor == ceiling`: a `v12` validator accepts only `schema_version: 12` approval records.

---

## 2. Proposed `v12` JSON Schema Delta (Proposal Only — Zero `schema/` Edits Here)

All files under `schema/` remain frozen at `schema_version: 11` (`contract_version: 4` in [`../../schema/services.schema.json`](../../schema/services.schema.json)) in this PR. The dedicated follow-up two-frontier `v12` schema PR will apply the exact delta specified below.

### 2.1 Family version const bump

Bump `schema_version.const` from `11` to `12` in lockstep across the three family schemas (preserving one version number = one acceptance set, `C-policy-01`):
- [`../../schema/goal-file.schema.json`](../../schema/goal-file.schema.json)
- [`../../schema/goal-diff.schema.json`](../../schema/goal-diff.schema.json)
- [`../../schema/approval-record.schema.json`](../../schema/approval-record.schema.json)

### 2.2 Android `profile` object (`B3 sub 1`, `X-android-05`)

One host per phone (one host Ed25519 key, one baseline, one review). Each Android promise carries an explicit, default-free `profile` object:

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

**Normative `profile` invariants:**

| `target_user` | Allowed `work_profile_owner` | Refused `work_profile_owner` | Actuation channel |
| --- | --- | --- | --- |
| `owner` | `"none"` | `"island"`, `"insular"`, any other value | Termux / `ShizukuPlus` user `0` |
| `work` | `"island"` or `"insular"` | `"none"`, any other value | `ShizukuPlus` `--user N` and owner-app API (never DPC/MDM) |
| `private` | `"none"` | `"island"`, `"insular"`, any other value | `ShizukuPlus` `--user N` when unlocked; `not_kept` when locked/unreachable |

**Supervisor scoping in `goal-file.schema.json` top-level `allOf`:**
- **`runit` hosts (Android/Termux):** every `service` entry MUST include `profile` (`$ref: "#/$defs/android_profile"`), whether `state: "present"` (which also requires `unit.runit`) or `state: "absent"` (`$ref: "#/$defs/android_service_absent"`, exact keys `{"state", "profile"}`, `additionalProperties: false`). Preserving `profile` on Android removal tombstones upholds the convergent-removal contract (`schema/goal-file.schema.json#/$defs/absent`, reconciliation §6; parallel to `advisor-key` tombstones preserving `role`): every convergence run — including first-adoption tombstones and repeated runs after prior baseline history is gone — can unambiguously target `--user N` / the work-profile owner app from the signed goal file alone and report `not_kept` when that target profile is unreachable, while still rejecting stale present-only body fields (`bundle`, `command`, `run_as`, `working_dir`, `unit`, `env`). Bare single-field `{"state": "absent"}` tombstones are structurally refused on `runit`. Moving an existing service id between profiles (`owner` <-> `work` <-> `private`) is a two-step change (one entry per id): (1) tombstone the id with the old `profile` and converge until removed there, then (2) re-add the id as `state: "present"` under the new `profile`. `artifact-tree`, `file`, `symlink`, and `link-writer` remain `false` (darwin-first `launchd`-only until a later bump).
- **`launchd`, `systemd`, `nixos` hosts:** `profile` is structurally forbidden (`"profile": false`) on **both** `state: "present"` and `state: "absent"` `service` entries (off-Android tombstones remain the single-field `{"state": "absent"}` via `#/$defs/absent`), so Android profile metadata cannot appear anywhere on macOS or Linux goal files.
- **Closed object (anti-DPC/MDM guard):** `additionalProperties: false` structurally refuses any DPC, MDM, numeric Android UID, or device-owner fields (`dpc`, `mdm`, `device_owner`, `profile_owner`, `dpc_component`, `mdm_enrollment`, `android_user_id`, etc.).

**Existing Site Model & fixture compatibility:**
- [`../../schema/services.schema.json`](../../schema/services.schema.json) (`contract_version: 4`) already defines `platform: "android"` and `termux.service_name` (`^[A-Za-z0-9._-]+$`).
- [`../../examples/services.yml`](../../examples/services.yml) declares the `android-termux-services` domain (`comprehensive: false`, `opt_out_reason: not-yet-migrated`), and [`../../examples/report-rows.yml`](../../examples/report-rows.yml) exercises `domain: android-termux-services`. Both remain valid with zero changes in this prep PR.
- [`../../plugins/supervisors/runit/renderer.py`](../../plugins/supervisors/runit/renderer.py) stays fail-closed (`RENDERED = False`) until the Stage 6 runit renderer slice lands alongside/after `v12`.

### 2.3 `device-trust` `agent` identifier (`map §12` item 4, `D45`, `B3 sub 2`)

In `v11`, `goal-file.schema.json#/$defs/agent_map` pins `propertyNames: { "const": "tendcf-agent" }` on every platform, even though Linux and macOS have no `tendcf-agent` daemon (`D45`) and Android runs **both** Termux `tendcf-validate` and the thin Kotlin `tendcf-agent` (`B3 sub 2`).

Proposed `v12` `agent_map` widens `propertyNames` to the closed two-member enum `["tendcf-validate", "tendcf-agent"]` (each entry preserving `{ "state": "present", "version": release_stamp, "sha256": sha256 }`, `additionalProperties: false`), paired with supervisor-scoped `allOf` rules:

| Host `supervisor` | Required `device-trust/agent` keys | Forbidden keys | What `sha256` binds (`DC-11`) |
| --- | --- | --- | --- |
| `launchd`, `systemd`, `nixos` | `["tendcf-validate"]` | `"tendcf-agent"` | Digest-bound Python `tendcf-validate` artifact |
| `runit` (Android) | `["tendcf-validate", "tendcf-agent"]` | none (closed 2-key set) | Termux Python `tendcf-validate` artifact **and** thin Kotlin `tendcf-agent` APK/artifact |

Both entries remain inside `device-trust/agent`, so any update to either validator or agent is automatically `privileged` (`map §9.8`) and on the `R1` standing-grant carve-out (always requiring a `per-change` owner accept with `briefing_sha256`).

### 2.4 Unreachable-profile outcome contract (`B3 sub 1`, `B3 sub 3`, `X-android-05`)

When a target Android user/profile named on a `state: "present"` or `state: "absent"` promise cannot be reached — because a work profile is paused/stopped, its owner app (`island` / `insular`) refuses shell access (`DISALLOW_DEBUGGING_FEATURES`), Private Space is locked, or `ShizukuPlus` has not resumed after a cold reboot (`privilege-unavailable`) — actuation MUST fail closed:

- **CFEngine / device promise outcome:** report **`not_kept`** (never silently skipped, never omitted, never falsely `kept`).
- **v1 `report-row` / `audit-envelope` mapping ([`../../schema/common.schema.json`](../../schema/common.schema.json), [`audit-android-push.md`](audit-android-push.md) §3):**
  - Under `mode: "enforce"`: map unreachable profile -> `outcome: "error"` (never `"success"`, never `"repaired"`, never `"n-a"`).
  - Under `mode: "audit"`: map unreachable profile -> `outcome: "error"` (or `"noncompliant"` where observed non-compliant; never `"compliant"`, never `"n-a"`).
  - `outcome: "n-a"` remains reserved strictly for interlock-blocked bundles (`blocked_by_interlock`, [`../../schema/report-row.schema.json`](../../schema/report-row.schema.json)), not unreachable profiles.
- **`device_convergence.complete`:** set to `false` whenever any in-scope profile promise reports `not_kept`, so a partially converged phone never reads as converged.

---

## 3. Termux + Thin Kotlin `tendcf-agent` Trust Split (`B3`, `B3 sub 2`–`4`, `PR 62 review Q3`)

```text
+-------------------------------------------------------------------------+
| Android Phone (one host Ed25519 key, one baseline, one review — B3 s1)  |
|                                                                         |
|  +------------------------------+    +-------------------------------+  |
|  | Termux UID (com.termux)      |    | tendcf-agent UID (Kotlin)     |  |
|  | - Python tendcf-validate     |    | - App-private storage (0700): |  |
|  |   (single normative code,    |    |   trust anchor, approval      |  |
|  |    no full Kotlin port)      |    |   records, replay HWM store   |  |
|  | - CFEngine (cf-agent)        |    | - Independent Ed25519 sig +   |  |
|  | - termux-services (runit)    |    |   monotonic HWM re-check      |  |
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

1. **Single Python validator in Termux (`B3 sub 2`, amends `D45` (1)–(2)):** Termux runs the exact same Python `tendcf-validate` (`tools/tendcf_validate.py` + `tools/projector.py`) as macOS and Linux, feeding projections (`host_specific.json`) to Termux CFEngine and `termux-services` (`runit`). There is no full Kotlin port of the validator.
2. **Independent Kotlin trust check & app-private isolation (`B3 sub 2`, [`audit-android-push.md`](audit-android-push.md) §1):** `tendcf-agent` runs under its own Android app UID with SELinux-isolated app-private storage (`/data/user/0/<agent-pkg>/files/`). Before presenting consent or releasing a verified approval to Termux, it independently re-checks the canonical RFC 8032 Ed25519 signature (`sig_alg == "ed25519"`, `signer` matching baseline `advisor-key` role) and the rollback-protected monotonic high-water mark (`approval_seq` / `application_seq`). Termux cannot directly read or tamper with `tendcf-agent`'s trust anchor, replay store, or canonical audit spool.
3. **Single `R14` review document rendered three ways (`B3 sub 4`, `X-safety-08`):** The validator produces one `R14` review document rendered identically by:
   - CLI (`--plain` / `--json`),
   - Textual TUI (including Termux and SSH — the operator's path), and
   - the native Android consent screen in `tendcf-agent` (opened from the agent notification with explicit `Accept` / `Refuse`).
   Golden fixtures hold all three renderings; **renderers compute nothing** (no re-diffing, no re-scoring, no re-classification). No answer equals held; every refusal is persisted and logged.
4. **Log and index support role (`PR 62 review Q3`, `map §8`, `D18`):** `B3`'s "trust and consent only" constrains *decision authority*. `tendcf-agent` keeps the support role of writing the device's canonical hash-chained JSONL audit spool and local rebuildable SQLite index (reusing `schema/audit-envelope.schema.json` v1 and the Stage 7 contract in [`stage7-event-join-sqlite.md`](stage7-event-join-sqlite.md)), pushing outbound via `WorkManager` to `log-archive` without blocking convergence.
5. **Never a DPC/MDM slot and zero cross-profile loopback (`B3 sub 3`, `X-android-09`, `X-android-06`, `B9`):**
   - `tendcf` **never** acquires Android Device Owner or Profile Owner (DPC) and **never** requires MDM enrollment.
   - Work-profile operations route through `ShizukuPlus` shell (`--user N`, UID 2000) and the Island/Insular owner app's API; unreachable profiles report `not_kept`.
   - Android 17 blocks cross-profile loopback traffic by default (`X-android-06`); no component listens on `127.0.0.1` for another Android user.
   - Public claim wording (`B9`): *"we know of no other tool that converges an owner's own unrooted phone, including its Island/Insular work profile, from a signed goal file, without MDM enrollment or root"* — paired with Android developer-verification terms (ADB exempt; advanced flow one-day wait; limited-distribution 20 vs 50 devices discrepancy).

---

## 4. Developer Mode vs. Separate Contributor Developer Build (`Smaller 1`, `android-shizukutendcf.md` Items 1–5)

Per `Smaller 1` (2026-11-14), `R1`–`R10` (2026-11-20), and [`../agents/android-shizukutendcf.md`](../agents/android-shizukutendcf.md) items 1–5:

| Property | Public Build — Owner Developer Mode (Item 1) | Separate Contributor Dev Build (Item 2) |
| --- | --- | --- |
| **Audience / publication** | Every build, open to any owner; **off by default** | Contributors' test devices only; **never published** |
| **Enrollment mechanism** | `B2` `standing-enrollment` (`developer_mode: true`, `class: "ordinary"`, enrolled via `>= privileged` owner ceremony, `not_after` required — `R4`, `R6`) | Same plus contributor test override |
| **Revoke / deny handling** | Deny and terminal revocation **always honored** (stops later applications and pending holds; never undoes already-installed root/privileged code, `R9`) | Keeps the `ignore-revoke` fleet-signer override for contributor testing |
| **UI indicator** | **Persistent visible indicator** whenever active | Dev-build indicator |
| **Standing-mode checks kept (Item 5)** | Drops **only** per-change device nonce; keeps `B1` content checks, `DC-2` per-target validity + monotonic `application_seq` + persisted rejects, `X-trust-06` bound `signer`/`sig_alg`, `R1`/`R7` carve-out, `R10` `enrollment_nonce` | Same baseline checks except explicit contributor `ignore-revoke` override |
| **Build policy (Item 3, `Smaller 1` rider)** | Build/test only the flavour appropriate to the task, not both every time | Build/test only when a task specifically requires the dev flavour |

**Recommended follow-ups (Item 4 — explicitly recommended, not operator-ruled):** assign the contributor dev build a distinct `applicationId`, a distinct APK signing key, and a release-pipeline gate that refuses shipping the dev flavour as a public release.

---

## 5. Pure-Stdlib Contract Tests (`tests/android/test_android_profile_contract.py`)

[`../../tests/android/test_android_profile_contract.py`](../../tests/android/test_android_profile_contract.py) runs with zero third-party dependencies (`python3 -I -S -m unittest discover -s tests/android -v`) and verifies:

1. **Prep-PR zero-schema-edit boundary:** live `schema/goal-file.schema.json`, `schema/goal-diff.schema.json`, and `schema/approval-record.schema.json` remain at `schema_version: const 11`; `schema/services.schema.json` remains at `contract_version: const 4` with `termux.service_name`; `plugins/supervisors/runit/renderer.py` remains fail-closed (`RENDERED is False`).
2. **Existing `android-termux-services` fixture compatibility:** [`../../examples/services.yml`](../../examples/services.yml) and [`../../examples/report-rows.yml`](../../examples/report-rows.yml) preserve the `android-termux-services` domain (`not-yet-migrated`) cleanly.
3. **`v12` `profile` positive & negative matrix:** accepts `(owner, none)`, `(private, none)`, `(work, island)`, and `(work, insular)` on both `runit` `state: "present"` services and `runit` `state: "absent"` profile-scoped tombstones; rejects `(work, none)`, `(owner, island)`, `(owner, insular)`, `(private, island)`, `(private, insular)`, missing/unknown fields, non-string/control-char values, DPC/MDM fields (`dpc`, `mdm`, `device_owner`, `profile_owner`, `mdm_enrollment`, `android_user_id`), missing `profile` on `runit` present services or `runit` `state: "absent"` tombstones, stale body fields on `runit` tombstones, and `profile` on `launchd`/`systemd`/`nixos` hosts (both present services and tombstones).
4. **`v12` `device-trust/agent` & `R1` carve-out:** requires `{"tendcf-validate", "tendcf-agent"}` on `runit` hosts and `{"tendcf-validate"}` alone on `launchd`/`systemd`/`nixos` hosts; rejects unknown agent keys, missing halves on Android, or `tendcf-agent` on off-Android hosts; verifies `agent` hunks stay on the `R1` standing-grant carve-out.
5. **Unreachable-profile `not_kept` outcome mapping:** proves paused/locked/shell-refused profiles and post-reboot `privilege-unavailable` states map to CFEngine `not_kept` and v1 `promise_outcome` `error` (never `kept`, `success`, `repaired`, `compliant`, or `n-a`), forcing `device_convergence.complete = False`.
6. **Live `v11` fail-closed ceiling dispatch & monotonic `v12 > v11`:** feeds a canonical JCS `schema_version: 12` Android goal file directly into live [`../../tools/tendcf_validate.py`](../../tools/tendcf_validate.py) (`validate_device_goal_file`) and verifies it refuses with `code == "version_above_ceiling"` and `exit_code == 3`; verifies `v11 -> v12` is strictly monotonic while `v11 -> v10`, `v11 -> v11`, and `v12 -> v11` are refused.
7. **Trust split & Developer Mode invariants:** rejects cross-profile loopback endpoints (`127.0.0.1` / `::1` / `localhost`, `X-android-06`), enforces `R6` (`developer_mode: true` requires `class == "ordinary"`, `ceremony_level >= "privileged"`, and `not_after`), and proves public builds always honor revocation/deny while `ignore-revoke` is rejected outside contributor dev builds.

---

## 6. Follow-Up Implementation Checklist (Stage 6 Slices)

1. **Slice 6a — Two-Frontier `v12` Schema PR (Tier 2: two frontier reviews + adversary):**
   - Bump `schema/goal-file.schema.json`, `schema/goal-diff.schema.json`, and `schema/approval-record.schema.json` to `schema_version: 12` (carrying strictly Android `profile` + `agent` id per the 2026-12-18 ruling; keep Branch A2 P-256 deferred).
   - Update `tools/schema_lint.py`, `tools/tendcf_validate.py`, `tools/approval_enforce.py`, `tools/projector.py`, and add positive/negative `v12` fixtures under `examples/` and `examples/broken/`.
2. **Slice 6b — Termux `runit` Renderer & Policy (`plugins/supervisors/runit/renderer.py`, `policy/`):**
   - Implement `termux-services` (`runit`) rendering with explicit `profile` projection into `host_specific.json` and CFEngine policy enforcing `not_kept` on unreachable profiles.
3. **Slice 6c — `ShizukuPlus` Port & Cross-Profile Bridge:**
   - Port `ShizukuTendCF` (`#26`, `#29`, `#30`, `#31`, `#44`, `#47`) into `frdminc/ShizukuPlus` before archiving `ShizukuTendCF`; enforce pinned signer allowlist, `--user N` shell execution, Island/Insular API integration, zero DPC/MDM slot usage, and zero cross-profile loopback sockets.
4. **Slice 6d — Thin Kotlin `tendcf-agent` & Native `R14` Consent Screen:**
   - Implement app-private trust anchor + rollback-protected HWM store, independent RFC 8032 Ed25519 re-verification, zero-computation native `R14` consent screen matching shared CLI/TUI/native goldens, persistent Developer Mode indicator (and isolated contributor dev flavour), and Stage 7 `WorkManager` JSONL/SQLite audit support role.
5. **Slice 6e — Physical Android Cold-Reboot & Work-Profile Verification:**
   - Verify cold-reboot recovery (app tier unattended; shell tier resumes via wireless-debugging boot start or reports `not_kept: privilege-unavailable`) and live Island/Insular work-profile convergence + unreachable-profile `not_kept` reporting on a non-production test device.
