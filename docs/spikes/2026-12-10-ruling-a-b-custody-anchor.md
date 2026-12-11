# O1 Spike Note: Ruling A (Owner Key Custody / Touch ID) & Ruling B (Independent Rollback Anchor)

- **Date:** 2026-12-10
- **Lane:** Phase 1 `U0` / O1 unprivileged spike (`spike/ruling-a-b-custody-anchor`, never merged per `docs/agents/review-rule-3.md`)
- **Safety rails held:** Unprivileged user only (zero `sudo`); zero real secrets, real Keychain items, `~/.ssh` keys, `sudo-secretspec` secrets, or live state touched; all throwaway Swift/key artifacts created under `mktemp -d` and deleted on exit; zero hanging interactive Touch ID dialogs triggered.

## 1. Host & Tool Baseline (Physical Apple Silicon Mac, Zero Serials/UUIDs)

| Probe | Observed on physical host |
| --- | --- |
| **OS & CPU** | macOS `27.2.1` (build `26B131`), `arm64`, Apple M1 Max |
| **Compilers & crypto** | `Apple Swift 6.4`, `OpenSSL 4.1.1`, `OpenSSH 10.5p1`, `security`, `codesign`, `sc_auth` |
| **Custody / token CLIs** | `age 1.4.0` (present), `ykman 6.0.0-beta.0` (present), `sudo-ask` (present), `age-plugin-se` (absent; Homebrew bottled `0.3.0`, macOS >= 26), `fido2-token` (absent) |
| **Biometrics & SE** | `SecureEnclave.isAvailable=true`; `bioutil -r` Touch ID active (`Effective biometrics for unlock: 1`); `LAContext` `canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)=true`, `biometryType=touchID` |
| **Hardware tokens** | One USB-C FIDO2/PIV/OpenPGP security token attached (fw `5.8.0`; zero serials/IDs recorded) |

## 2. Part 1 — Ruling A: Owner Key Custody & Local Touch ID (`map §12`, `N3`, `E5`)

### 2.1 Branch A1: `v11`-Compatible Ed25519 Custody (Zero Schema Bump)

1. **SE-wrapped Ed25519 helper (`CryptoKit` + `LocalAuthentication`) — VERIFIED, RECOMMENDED:**
   - Uses `SecureEnclave.P256.KeyAgreement.PrivateKey` opaque `dataRepresentation` stored on disk (the same zero-Keychain pattern used by `age-plugin-se 0.3.0 --access-control=current-biometry`) to ECIES-wrap (ephemeral P-256 ECDH + HKDF-SHA256 + AES-GCM with `ed25519:<hex>` AAD) a 32-byte Ed25519 seed.
   - Needs **no Apple Developer Team ID**, **no provisioning profile**, **no `keychain-access-groups` entitlement** (avoiding `-34018`), and **no Keychain item**.
   - **Helper vs `age-plugin-se`:** Installing `age-plugin-se 0.3.0` works for key wrapping, but a standalone ~120-line Swift helper (`tendcf-owner-sign`) avoids external `age` pipes, binds `LAContext.localizedReason` directly to the rendered `briefing_sha256` and host/release summary, and zeroizes (`memset_s`) the Ed25519 seed in RAM immediately after signing.
   - Keeps `U2` on Schema `v11` (Android `v12`, `nix-darwin` Slice 4 `v13+`) and satisfies `map §12` local Touch ID + `N3` without amending `§12`.

2. **Hardware token touch (USB-C token, fw `5.8.0`):**
   - PIV (fw `5.7+`, `--algorithm Ed25519 --touch-policy always`) and OpenPGP (`UIF`) support touch-gated raw RFC 8032 Ed25519 (`v11`-compatible). FIDO2 (`sk-ssh-ed25519`) signs a WebAuthn wrapper and cannot produce raw `v11` `ed25519-sig:` over JCS bytes.
   - **Governance gap:** Replacing local Touch ID with USB token touch requires an explicit `map §12` operator amendment even on `v11`, and relies on a removable USB token. Better suited as an optional secondary/recovery or non-Touch-ID Mac signer.

3. **`sudo-ask` — DISQUALIFIED (`N3` & `map §12`):**
   - Script inspection confirms `sudo-ask` delegates to ADE's `approval-gate` (timed `--grant` windows), `SudoAskDialog.app`, and `/usr/bin/sudo` (`pam_tid`).
   - Violates `map §12` ("zero `sudo`"), violates `N3` ("isolated from agent sockets and ADE auto-approval UI"), and provides zero cryptographic key custody.

### 2.2 Branch A2: Native Secure Enclave P-256 `sig_alg`

- **Capability verified:** Both `CryptoKit` `SecureEnclave.P256.Signing.PrivateKey` and `Security.framework` `SecKeyCreateRandomKey` (`kSecAttrTokenIDSecureEnclave`, `kSecAttrIsPermanent: false`, `.ecdsaSignatureMessageX962SHA256`) work on an ad-hoc `swiftc` CLI without Keychain entitlements.
- **Security delta:** Private key never enters user-space RAM. Under `fiefd/docs/04`'s same-UID threat boundary, this delta over A1 (where the Ed25519 seed exists in isolated helper RAM for <1 ms strictly after live Touch ID) is narrow.
- **Exact schema, code, and staging cost:**
  - Schema edits: `schema/approval-record.schema.json` (`$defs/key_id:434`, `$defs/sig_alg:439`, `schema_version`), `schema/goal-file.schema.json` (`advisor_key_map:1123`, `schema_version`), `schema/goal-diff.schema.json`.
  - Code edits: `tools/approval_enforce.py` (add canonical low-S P-256 ECDSA verifier alongside pure-stdlib RFC 8032 Ed25519), `tools/tendcf_validate.py`, `tools/schema_lint.py`.
  - Governance & version shift: requires a **two-frontier schema design review**, bumps family schema to **`v12`** (shifting Stage 6 Android to **`v13+`** and `nix-darwin` Slice 4 to **`v14+`** under `D1`), and requires an explicit operator applicability decision extending `map §12`'s `v11` erratum.

### 2.3 Empirical Swift / Secure Enclave Verification Summary

| Throwaway probe (ad-hoc `swiftc -O`, `mktemp -d`, zero Keychain) | Result |
| --- | --- |
| A1: `SecureEnclave.P256.KeyAgreement` blob creation (`.privateKeyUsage` / `.biometryCurrentSet`) | PASS (`324 B` plain; `569 B` bio blob embedding `BiometryDatabaseHash`) |
| A1: Cross-binary reload (`probe2` reloads `probe1` blob, unwraps Ed25519, signs `v11` JCS + `briefing_sha256`) | PASS (survives binary rebuilds; zero Keychain ACL breakage) |
| A1: `tools/approval_enforce.py:verify_record_signature` on Swift-signed `v11` record | PASS (bit-for-bit RFC 8032 `v11` match) |
| A1 & A2: `.biometryCurrentSet` with `LAContext.interactionNotAllowed = true` (`probe1` & `probe2`) | PASS — failed closed (`LAError Code=-1004`, `BiometryType=1`, Touch ID only) |
| A2: `CryptoKit` SE P-256 sign/verify + cross-binary reload + `OpenSSL 4.1.1` DER verify | PASS (`64 B` raw / `71 B` DER; `Verified OK`) |
| A2: `Security.framework` `SecKeyCreateRandomKey` (`kSecAttrIsPermanent: false`, X9.62 SHA-256) | PASS (`71 B` DER verified) |

## 3. Part 2 — Ruling B: Independent Rollback Anchor (`map §12`, `N1`, `N4`)

### 3.1 Validator & Host APFS Evidence

- **Existing validator (`tools/tendcf_validate.py:4200–4264, 4330–4700, 8530–8655`):** `_StrictFileRollbackAnchor` enforces anchor outside `state_dir`, `st_state.st_dev != st_anc.st_dev` (refusing `TENDCF_ALLOW_SIMULATED_ANCHOR` on real hosts; `rollback_anchor_same_domain`), pre-existing owned `0o700` parent directory (never `chmod`s existing dirs), nonblocking `flock`, `os.fsync` + Darwin `F_FULLFSYNC`, store-dir/state-instance token pins, and `recover --reestablish-anchor`.
- **Read-only host storage structure (zero UUIDs/labels):** 4 APFS containers; primary system container holds 7 volumes (`System`, `Preboot`, `Recovery`, `Update`, `Data`, `VM`, plus 1 encrypted `None` volume) with `45.2 GiB` free. Across 11 mounted APFS volumes, 10 distinct `st_dev` values exist; `HOME`, `HOME/.local`, `HOME/Library/Keychains`, `/tmp`, `/private/var`, and `/` all share a single `st_dev`, while 9 other mounted APFS volumes have distinct `st_dev` values.

### 3.2 Option B1 vs Option B2

| Option | Independence & Offline Behavior | Runtime Privilege & Code Cost | Verdict |
| --- | --- | --- | --- |
| **B1: Dedicated second APFS volume** (snapshot-excluded via `tmutil addexclusion` + `.metadata_never_index`) | Distinct `st_dev`; isolated from Data-volume APFS local snapshots (Time Machine / CCC snapshots are per-volume); works offline & across reboots; witness JSON holds hashes/nonces only (no secrets). | One-time admin `diskutil apfs addVolume`; **100% unprivileged at runtime**; **zero new validator code** (reuses `_StrictFileRollbackAnchor` + `N4` recovery paths); needs concise `map §12` erratum. | **RECOMMENDED** |
| **B2a: macOS Keychain** (`login.keychain-db` or `keychain-2.db`) | **Fails independence:** `~/Library/Keychains` empirically shares `st_dev` with `HOME/.local`, so a Data-volume snapshot rollback reverts Keychain with `state_dir`. | Adds `-34018` Data Protection entitlement constraints + new backend. | **Disqualified** |
| **B2b: Hardware NVRAM** | Separate from APFS, but small/unstructured and lacks atomic witness locking. | `/usr/sbin/nvram` (`0755`, `uid=0`) requires root writes (violates `map §12` zero-`sudo`). | **Disqualified** |
| **B2c: External peer witness** | Survives full-disk restore, but **breaks offline/mobile Mac operation** and adds network split-brain failure modes. | Requires new two-frontier-reviewed `RollbackAnchor` backend + network `N4` drills. | **Defer to Stage 9** (additive) |

## 4. Decision Table (Ready for `/steps`)

| Ruling | Recommended Choice | Alternatives | Governance & Staging Impact |
| --- | --- | --- | --- |
| **Ruling A** (Owner key custody) | **Branch A1: SE-wrapped Ed25519 helper** (`CryptoKit` SE `dataRepresentation` + `.biometryCurrentSet`) | **A1-alt:** USB token PIV Ed25519 (requires `§12` amendment) · **A2:** Native SE P-256 `sig_alg` · *Rejected:* `sudo-ask` | **A1 keeps `v11`** (Android `v12`, `nix-darwin` `v13+`), zero schema bump, satisfies `§12` Touch ID + `N3`. **A2** requires two-frontier schema review + `v12` bump (`v13+`/`v14+`). |
| **Ruling B** (Rollback anchor) | **Option B1: Dedicated second APFS volume** (`tmutil addexclusion`, checked by `_StrictFileRollbackAnchor`) | **B2c:** External peer witness (breaks offline `U2`) · *Rejected:* Keychain (same `st_dev`), NVRAM (needs root) | **B1 reuses `_StrictFileRollbackAnchor`** + concise `map §12` erratum; run full `N4` drills in `U1`/`U2`; add peer witness later in Stage 9. |

## 5. Remaining 5-Second Interactive Touch ID Verification (Needs Operator Finger)

Non-interactive probes verified `.biometryCurrentSet` creation and fail-closed refusal (`LAError -1004`). Before implementing the production `tendcf-owner-sign` helper, run one 5-second interactive check on the physical Mac (`mktemp -d`, deleted on exit): create a `.biometryCurrentSet` SE key, invoke `sharedSecretFromKeyAgreement` with default `LAContext` (`localizedReason = "tendcf spike test"`), touch the sensor to confirm Touch ID pops cleanly from an interactive terminal session without passcode fallback, unwrap the throwaway Ed25519 key, and verify the signed `v11` record.
