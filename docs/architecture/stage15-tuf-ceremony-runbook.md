# Stage 15–16: First-Run TUF Bootstrap Ceremony, Root Rotation, and `D42` Emergency Revocation Runbook (`§14.4`, `D41`/`D42`)

**Status:** Stage 15–16 ceremony specification, operator/owner runbook, and reference pure-stdlib verification harness ([`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py), [`tests/release/test_tuf_ceremony.py`](../../tests/release/test_tuf_ceremony.py)), building directly on [`tools/tuf_release.py`](../../tools/tuf_release.py) and [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (map §9.11, map §10, map §13 Stages 15–16, map §14.4, `D41`, `D42`, `DC-20`) and [`change-process.md`](change-process.md).

> **Premium-Token Residue & Review Gate (`map §14.4`, Standing Rule 3):**
> `map §14.4` (*"TUF-subset ceremony + recovery runbook, including the first-run fingerprint check"*) is **premium-token residue** and touches trust-root, key, and handshake security boundaries. Under [`docs/agents/review-rule-3.md`](../agents/review-rule-3.md) (operator ruling `O2`, 2026-11-14), this runbook and [`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py) **MUST complete lead Rule 3 two-frontier cross-model review** (independent frontier pair), **explicit operator rulings on the proposed `map §14.4` answers in §1.2, §3.3, and §4.1**, **and** a live offline hardware-token ceremony rehearsal before any production onboarding or `consented` device enrollment uses them. Hermetic software tests alone do not clear production onboarding.

**Zero `schema/` bump:** This runbook and harness operate strictly on the existing canonical RFC 8785 JCS TUF `root.json` wire format enforced by [`tools/tuf_release.py`](../../tools/tuf_release.py) (`spec_version = "1.0.31"`, domain-separated Ed25519 signatures, offline root / online role key disjointness). The emitted `ceremony-receipt.json` is an **unsigned, non-authoritative local audit record** (never a trust input to `tendcf-validate` or `tuf_release.py`). Note on naming: "ceremony" here refers exclusively to the TUF root metadata ceremony — it is distinct from `ceremony_keys` / `attestation_keys` in [`schema/site-trust-root.schema.json`](../../schema/site-trust-root.schema.json) (Gate 5 ceremony markers), and offline TUF root keys should remain separate from those keys as well.

---

## 1. Scope, Roles, and Key-Separation Invariants

### 1.1 Who reads this runbook

1. **Device owners (non-admin, `consented` tier — map §10, map §13 Stages 15–16):** Follow **§2** once at first-run enrollment to pin a site's TUF trust root using out-of-band fingerprint confirmation, and **§3.3** only if a catastrophic loss-of-quorum re-bootstrap is ever required. No shell administration or manual hex comparison is required when using machine-assisted fingerprint verification (`--expected-fingerprint-file`) or the checksummed Short Authentication String (`SAS`).
2. **Site operators:** Follow **§1.2** when provisioning 2-of-3 offline root keys, **§2** when publishing out-of-band root fingerprints, **§3** for scheduled or compromise-driven `vN -> vN+1` root rotations, and **§4** for `D42` emergency restrictive revocations.

### 1.2 Proposed answer to `map §14.4` open question 1 (pending operator ruling): physical separation of 2-of-3 offline root keys

> **Status: Proposed answer — pending explicit operator ruling (`map §9.11`, `map §14.4`).** This section proposes a custody and key-separation policy for operator confirmation; it is not yet a settled ruling.

`map §9.11` asks whether a 2-of-3 ceremony held by one operator means anything if all three keys live on the same machine that also compiles and signs releases. Under this proposal, **it does not**: storing all three root keys on the build or signing host collapses 2-of-3 into a single online compromise domain.

For production onboarding (after two-frontier review and operator sign-off), the proposed 2-of-3 offline root floor requires:

- **Disjoint root vs. online and emergency keys:** No key ID in `roles.root.keyids` may appear in `roles.targets`, `roles.snapshot`, `roles.timestamp` (enforced mechanically by [`tools/tuf_release.py`](../../tools/tuf_release.py)), or `roles.emergency` (enforced mechanically by [`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py) with `code="root_emergency_key_overlap"` across `bootstrap`, `fingerprint --verify-signatures`, `verify-rotation`, and `verify-emergency-restriction`). Online roles (`targets`, `snapshot`, `timestamp`) are currently permitted by `tuf_release.py` to share keys in lab fixtures; requiring pairwise disjointness among online roles is left as an explicit deployment choice.
- **Three physically separated offline signing Custody Slots (`R1`, `R2`, `R3`):**
  - `R1` (primary offline hardware token, e.g., YubiKey / air-gapped Ed25519 signer) kept in the operator's primary safe.
  - `R2` (secondary offline hardware token) kept in a physically separate location (e.g., off-site safe or trusted co-custodian).
  - `R3` (cold recovery hardware token or air-gapped offline medium) sealed in tamper-evident packaging in a third location, touched only during loss/compromise of `R1` or `R2`.
- **Zero root private keys on any CI runner, build host, `deploy-origin`, or daily-driver online filesystem.** Root signing runs offline via [`CommandSigner`](../../tools/tuf_release.py) or air-gapped transfer of canonical `root.json` signing payloads.
- **Historical root chain retention (`DC-20`):** Every published root version (`1.root.json`, `2.root.json`, …, `N.root.json`) MUST be retained and served immutably in the release store so devices returning from long offline intervals can walk `v1 -> v2 -> ... -> vN` strictly one version at a time with zero gaps.

---

## 2. First-Run Trust-Root Enrollment Ceremony (`D41`)

### 2.1 Why TOFU is forbidden on `consented` devices (`D41`)

Trust On First Use (TOFU) lets a network attacker, compromised relay peer (`D50`), or spoofed mirror substitute an attacker-controlled `root.json` at install time. Once pinned, that rogue root would authorize arbitrary online signing keys for all future releases.

Under `D41` (map §9.11, map §15):

- **TOFU is unconditionally forbidden on `consented` devices.** [`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py) refuses `bootstrap_trust_root(..., trust_tier="consented")` whenever `expected_fingerprint` is missing/empty OR whenever `allow_unverified_tofu=True` is passed (`code="tofu_forbidden"`).
- **Strict default across all tiers:** Even for `managed` and `operator` tiers, `bootstrap_trust_root` requires `expected_fingerprint` by default unless a non-consented lab caller explicitly opts in with `allow_unverified_tofu=True`.
- **Offline-root quorum floor (`map §9.11`):** `bootstrap_trust_root` enforces `roles.root.threshold >= min_root_threshold` (default `2`) across all tiers, refusing self-signed `1-of-1` or `1-of-3` roots (`code="root_quorum_floor_violated"`). On `consented` devices, relaxing `min_root_threshold < 2` is unconditionally forbidden.
- **No untrusted identity echo on mismatch:** On `fingerprint_mismatch`, the error intentionally withholds the untrusted candidate root's SHA-256 and SAS so an operator cannot be steered into copying an attacker-supplied fingerprint into a retry.
- **Fail closed before touching disk, with `root.json` committed last:** All fingerprint, canonical-JSON, root/emergency key-separation, quorum-floor, threshold-signature, and expiry checks execute in memory **before** `out_dir` is created or any byte is written to disk. During the atomic commit phase, `ceremony-receipt.json` is staged and replaced before `root.json` so `root.json` is the final commit point; if any `os.replace` fails, the pinned `root.json` is never left modified on a `REFUSED` result (and the non-authoritative receipt is best-effort restored or removed).
- **Production CLI integration boundary (non-admin safety):** `tools/tuf_ceremony.py` exposes `--trust-tier`, `--allow-unverified-tofu`, `--min-root-threshold`, and `--now` for standalone verification and hermetic tests. Any production device integration (`tendcf-validate` / `tendcf-agent`) MUST derive the trust tier from enrolled device state rather than caller CLI flags, MUST NOT expose `--allow-unverified-tofu`, `--min-root-threshold < 2`, or `--now` to `consented` device owners, and MUST use a trusted parent state path.

### 2.2 Deterministic root fingerprint and checksummed SAS format (`DC-20`)

Every canonical RFC 8785 JCS `root.json` (`raw_bytes == jcs_dumps(doc)`) has one unambiguous cryptographic identity computed by `compute_root_fingerprint(root_bytes)` in [`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py):

1. **Full SHA-256 hex (`sha256` / `sha256_prefixed`):** Exact lowercase 64-hex SHA-256 of the canonical `root.json` wire bytes (matching `VerifiedRoot.sha256` and `HighWaterMarkState.root_sha256` in [`tools/tuf_release.py`](../../tools/tuf_release.py)). Non-canonical JSON (extra whitespace, unsorted keys, duplicate keys) is **refused**, never normalized.
2. **Grouped full SHA-256 (`grouped_sha256`):** All 256 bits formatted as 16 groups of 4 uppercase hex characters separated by `-`, for printed verification cards and full-width QR/file checks.
3. **Human-verifiable checksummed Short Authentication String (`sas`):** Designed for voice confirmation or short printed cards when file/QR transfer is unavailable:
   - Domain-separated 128-bit body: `body = SHA-256(b"tendcf-tuf-root-sas-v1\x00" || SHA-256(root_bytes))[:16]` (full avalanche over all 256 bits of `root_bytes`, preserving 128-bit offline second-preimage resistance).
   - 16-bit self-checksum group: `check = SHA-256(b"tendcf-tuf-root-sas-check-v1\x00" || body)[:2]`.
   - Wire representation: `TENDCF-ROOT-v1:XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX:CCCC` (8 groups of 4 uppercase hex chars + `:CCCC` check group).
   - **Typo detection:** Before comparing against a candidate `root.json`, the verifier recomputes `:CCCC` from the 8 body groups. A single mistyped character is caught immediately with probability `1 - 2^-16` (`code="invalid_fingerprint_format"`), and any residual 16-bit check collision still fails closed on the full 128-bit SAS compare (`code="fingerprint_mismatch"`).
   - **No weak prefixes:** Truncated hex prefixes (e.g., 8-char short hashes) are strictly refused.

### 2.3 Machine-assisted out-of-band confirmation steps (`DC-20`)

`DC-20` requires a **machine-assisted fingerprint compare** rather than asking humans to eyeball 64 raw hex characters.

**Step 1 — Operator publishes the out-of-band fingerprint (during root generation):**

```bash
python3 -I -S tools/tuf_ceremony.py fingerprint \
  --root /offline/ceremony/1.root.json \
  --verify-signatures \
  --json
```

With `--verify-signatures`, the harness also enforces the offline-root quorum floor (`--min-root-threshold`, default `2`) so an accidentally provisioned `1-of-n` root is caught before its fingerprint is ever published.

Publish the resulting `sha256_prefixed` (for machine-assisted `--expected-fingerprint-file` / QR scan) and `sas` (for voice / printed card confirmation) over at least one channel the device owner already trusts independently of the release mirror (in-person QR/USB file, printed welcome card, signed site-shared README, or voice call).

**Step 2 — Device owner enrolls the trust root (fail-closed):**

Prefer machine-assisted file/QR compare (`--expected-fingerprint-file`):

```bash
python3 -I -S tools/tuf_ceremony.py bootstrap \
  --root /tmp/candidate-1.root.json \
  --expected-fingerprint-file /media/oob-card/root-v1.fingerprint.txt \
  --trust-tier consented \
  --out-dir ~/.local/state/tendcf/trust-root
```

Or pass the voice/card-confirmed checksummed SAS directly (`--expected-fingerprint`):

```bash
python3 -I -S tools/tuf_ceremony.py bootstrap \
  --root /tmp/candidate-1.root.json \
  --expected-fingerprint "TENDCF-ROOT-v1:XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX:CCCC" \
  --trust-tier consented \
  --out-dir ~/.local/state/tendcf/trust-root
```

**Step 3 — What the device verifies before writing any file:**

1. `trust_tier` is valid, `D41` policy is satisfied (`consented` never permits TOFU), and `min_root_threshold` is valid (`< 2` is unconditionally refused on `consented`).
2. `candidate-1.root.json` is valid canonical RFC 8785 JCS and structurally sound (valid Ed25519 keys, no small-order points, root keys disjoint from online roles, no duplicate signature key IDs).
3. Computed fingerprint matches the out-of-band `expected_fingerprint` in constant time (`hmac.compare_digest`). On mismatch (`code="fingerprint_mismatch"`), the harness withholds the untrusted candidate's SHA-256 and SAS so operators are never steered to retry with an attacker-supplied identity.
4. `roles.root.threshold` meets the offline-root quorum floor (`>= min_root_threshold`, default `2`; a declared `1-of-1` or `1-of-3` root is refused with `code="root_quorum_floor_violated"` even if self-signed and fingerprint-matched), and valid distinct Ed25519 signatures from authorized `roles.root.keyids` meet `roles.root.threshold` (e.g., `2-of-3`; a single signature on a threshold-2 root or duplicate-key root is refused with `code="threshold_not_met"` or `code="duplicate_signature_keyid"`).
5. `now_utc < root.expires` (expired root is refused with `code="root_expired"`).
6. Only after checks 1–5 pass does the harness create/lock `out_dir` (and any missing ancestors) as owner-only `0o700` (refusing symlinks and group/world-writable `out_dir`) and atomically stage + fsync + replace `ceremony-receipt.json` (`0o600`, non-authoritative audit record) followed by `root.json` (`0o600`, committed last).

**Failure handling:** If bootstrap exits non-zero (`fingerprint_mismatch`, `root_quorum_floor_violated`, `threshold_not_met`, `root_expired`, `invalid_fingerprint_format`), **stop immediately**. Do not retry with `--allow-unverified-tofu` or `--min-root-threshold 1` (both are unconditionally refused on `consented` anyway), and do not accept a different fingerprint sent over the same untrusted channel that delivered `candidate-1.root.json` (`fingerprint_mismatch` intentionally withholds the candidate identity). Contact the operator out of band to confirm whether a mirror attack or file corruption occurred.

---

## 3. 2-of-3 Offline-Root Threshold Rotation Ceremony (`vN -> vN+1`)

Once a device has enrolled `root.json` `vN` via §2, planned rotations and single-key compromise recoveries happen **in-band** via chained TUF root updates (TUF Spec §5.3, map §9.11).

### 3.1 Step-by-step `vN -> vN+1` rotation ceremony

1. **Prepare `vN+1` unsigned payload offline:**
   - Set `signed.version = N + 1` (strict increment by exactly 1; equal versions, rollbacks, and version gaps fail closed with `code="invalid_version_transition"`).
   - Set `signed.expires` to the new UTC expiry (`expires > now_utc`).
   - Update `signed.keys` and `signed.roles` (e.g., rotate online keys, replace one offline root key `R3 -> R4`, or raise a threshold), keeping root keys strictly disjoint from `targets`, `snapshot`, and `timestamp` and preserving the offline-root quorum floor (`roles.root.threshold >= min_root_threshold`, default `2`; dropping `roles.root.threshold` to `1` fails closed with `code="root_quorum_floor_violated"`).
2. **Collect dual-quorum offline signatures:**
   - Obtain at least `current.roles.root.threshold` (e.g., 2) distinct valid Ed25519 signatures from keys in **`vN`** (`roles.root.keyids`).
   - Obtain at least `next.roles.root.threshold` (e.g., 2) distinct valid Ed25519 signatures from keys in **`vN+1`** (`roles.root.keyids`).
   - Duplicate signatures from the same key ID are structurally forbidden (`double-counting forbidden`).
   - **Operational liveness recommendation:** When replacing a single root key (`{R1, R2, R3} -> {R1, R2, R4}` with 2-of-3 threshold), signing with `{R1, R2}` mathematically satisfies both `vN` and `vN+1`, but collecting a third signature from **`R4`** during the ceremony proves the newly enrolled hardware token is functional and matches its declared public key before `vN+1` is published.
3. **Verify rotation offline before publishing:**

```bash
python3 -I -S tools/tuf_ceremony.py verify-rotation \
  --current-root /offline/ceremony/1.root.json \
  --next-root /offline/ceremony/2.root.json \
  --json
```

4. **Publish immutably (`DC-20`):**
   - Publish `2.root.json` alongside retained `1.root.json` in the release store (never delete prior `k.root.json` files).
   - Re-sign `snapshot.json` and `timestamp.json` if any online role key changed.
   - Devices verify the chain via `verify_root_chain` / `verify_tuf_release` in [`tools/tuf_release.py`](../../tools/tuf_release.py) and advance their durable high-water mark (`HighWaterMarkState`). **Current scope limit:** today, `tools/tuf_ceremony.py` enforces the offline-root quorum floor (`min_root_threshold >= 2`) and root/emergency key disjointness **operator-side before publishing**; `tools/tuf_release.verify_root_chain` does not yet enforce the quorum floor or root/emergency disjointness on devices (tracked as a required device-runtime follow-up in §6 item 4 before production onboarding).

### 3.2 Single-key compromise recovery (2-of-3 survives)

If one offline root key (e.g., `R3`) is lost, damaged, or suspected compromised:

1. **Immediate containment (`D42` proposed fast path, §4 — pending operator ruling & device integration):** Using the two intact keys `{R1, R2}`, issue a strictly restrictive `vN+1` removing `R3` (`{R1, R2}`, threshold stays `2`, zero new keys added). **Operator-side verification is implemented today** (`verify-emergency-restriction`); after operator sign-off on §4.1 and device-runtime integration (§6 item 4), consented devices will accept this strictly restrictive revocation without waiting for owner install consent.
2. **Replacement rotation (`vN+1 -> vN+2` or direct `vN -> vN+1`):** Provision a fresh offline hardware token `R4` in a separate custody slot, sign `next` (`{R1, R2, R4}`, threshold `2`) with `{R1, R2, R4}`, verify with `verify-rotation`, and publish.
3. **Audit & retire:** Permanently zeroize/destroy `R3` if physically in hand and record the rotation ceremony receipt in the site's audit log.

### 3.3 Proposed answer to `map §14.4` open question 2 (pending operator ruling): loss-of-quorum supervised re-bootstrap boundary

> **Status: Proposed answer — pending explicit operator ruling (`map §9.11`, `map §14.4`).** This section proposes the supervised re-bootstrap boundary for operator confirmation; it is not yet a settled ruling.

If **2 or more** of the 3 offline root keys are simultaneously lost or compromised, **in-band TUF recovery is intentionally impossible**:

- **Why:** Any mechanism that allowed a device to accept a new trust root without a valid `vN` quorum would let a network attacker hijack the fleet without compromising the offline root.
- **Safety property during outage:** Existing devices remain running their last approved baseline; they refuse any unverified releases and remain protected by their durable high-water mark. They become *unupdatable*, never silently hijacked.
- **Proposed supervised re-bootstrap boundary:** Recovery MUST be performed **out of band** as a fresh **§2 (`D41`) first-run ceremony**:
  1. The operator generates a brand-new 2-of-3 offline root (`v1` of the new trust chain) on fresh hardware tokens and publishes its out-of-band fingerprint (`sha256` + checksummed `sas`) with an explicit incident notice explaining why the prior root lost quorum.
  2. Before overwriting anything on the device, archive the previous `root.json` and `ceremony-receipt.json` into a separate forensic archive directory (because `bootstrap --overwrite` replaces both files in place and does not archive them automatically).
  3. Each device owner explicitly acknowledges the incident on their device and runs `bootstrap` with `--overwrite` and the new out-of-band `--expected-fingerprint` / `--expected-fingerprint-file` (still enforcing `D41` — TOFU remains forbidden on `consented` devices!), then resets the device high-water mark to the new trust chain.
  4. **Never** automate loss-of-quorum re-bootstrap via an online release, push message, or advisor prompt.

---

## 4. `D42` Emergency Restrictive Metadata Ceremony

### 4.1 Proposed `D42` root-restriction consent rule (map §9.11, map §15 — pending operator ruling & device integration)

> **Status: Proposed extension & operator-side check only.** `D42` in `map §15` explicitly covers *"revocation, 'do not apply releases signed by K,' freeze detection, and high-water rejection."* Extending that consent-free rule to strictly restrictive TUF `root.json` rotations is proposed here for explicit operator confirmation during two-frontier review. In addition, `verify_emergency_restriction` currently runs **operator-side only**; no device-side `D42` root-rotation fast path exists in `tendcf-validate` yet (§6 item 4).

Under `D42`:

> *"Revocation, 'do not apply releases signed by K,' freeze detection, and high-water rejection tighten what may run. They do not need a local yes. Installing new targets still does, on `consented` devices."*

On a `consented` device, owner consent gates **widening** or **installing** changes. When an online release key (`targets`, `snapshot`, `timestamp`), an `emergency` key, or a single compromised root key must be revoked urgently, waiting for every sleeping device owner to click "accept" leaves devices exposed to a compromised signer.

Under this proposal (once ruled on by the operator and wired into device runtime), a device MAY apply an emergency root update `vN -> vN+1` **without** owner install-consent **if and only if** [`verify_emergency_restriction`](../../tools/tuf_ceremony.py) proves structurally that the update is **strictly restrictive**.

### 4.2 Structural proof enforced by `verify_emergency_restriction`

`verify_emergency_restriction(current_root_bytes, next_root_bytes, *, now_utc, min_root_threshold=2)` in [`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py) fails closed unless **all** of the following hold simultaneously:

1. **Full chained rotation validity:** `verify_root_rotation(current, next, now_utc=now_utc, min_root_threshold=min_root_threshold)` succeeds (`next.version == current.version + 1`, `next.expires > now_utc`, offline-root quorum floor `roles.root.threshold >= min_root_threshold` on both `current` and `next`, valid dual-quorum root signatures, zero duplicate key IDs, canonical RFC 8785 JCS, root/online key disjointness).
2. **Zero new keys anywhere:** `set(next.keys) <= set(current.keys)`. Adding *any* key to `signed.keys` — even a replacement key for a revoked key — fails closed with `code="non_restrictive_change_requires_consent"`.
3. **Zero new roles:** `set(next.roles) <= set(current.roles)`. Introducing a new role (e.g., adding an `emergency` role that did not exist in `current`) fails closed with `code="non_restrictive_change_requires_consent"`.
4. **Monotonic keyset shrinkage per role (no cross-role key promotion):** For every role `r` present in `next.roles`, `set(next.roles[r].keyids) <= set(current.roles[r].keyids)`. Reassigning an existing `timestamp` key into `targets` is rejected (`code="non_restrictive_change_requires_consent"`).
5. **Monotonic threshold non-relaxation:** For every role `r` in `next.roles`, `next.roles[r].threshold >= current.roles[r].threshold`. Lowering *any* role threshold fails closed (`code="non_restrictive_change_requires_consent"`, or `code="root_quorum_floor_violated"` if `roles.root.threshold` falls below `min_root_threshold`).
6. **Monotonic expiry non-extension:** `next.expires <= current.expires`. Extending root expiry fails closed (`code="non_restrictive_change_requires_consent"`).
7. **Non-trivial strict tightening (no-op refused):** At least ONE of the following MUST occur:
   - at least one optional role (e.g., `emergency`) is removed, OR
   - at least one key is removed from at least one role, OR
   - at least one role threshold is strictly increased (`next.threshold > current.threshold`), OR
   - `next.expires < current.expires`.
   A version-bump-only no-op (or removing only an unreferenced orphan entry from `signed.keys`) fails closed with `code="no_op_emergency_restriction"`.

**Why this proves `D42` structurally:** Because `next` is a root metadata update that adds zero keys, adds zero roles, widens zero role keysets, lowers zero thresholds, extends zero lifetimes, and carries zero target artifacts or goal files, it **cannot** authorize a new install, cannot grant any new signer authority, and cannot bypass owner consent for any new target release. Any release signed by the remaining keys STILL requires normal device-side diff validation and owner approval on `consented` devices (map §9.11, map §10).

### 4.3 Operational design note: pre-provisioning `>= 2` online keys per role

Because [`tools/tuf_release.py`](../../tools/tuf_release.py) requires every mandatory TUF role (`root`, `targets`, `snapshot`, `timestamp`) to retain at least one key (`len(keyids) >= 1`), revoking a compromised online key (such as the CI `targets` key) via a strictly restrictive `D42` update requires that the role already hold at least one standby key (for example, the 1-of-n signer layout in [`change-process.md`](change-process.md): CI key + at least two enrolled hardware tokens).

- **With `>= 2` pre-enrolled keys in `targets`:** Revoking the compromised CI key removes it from `roles.targets.keyids` with zero new keys added -> passes `verify-emergency-restriction` immediately without owner consent.
- **If a role had only 1 key:** The operator can still tighten `next.expires` or revoke bad release versions via `revoked_versions` in [`tools/tuf_release.py`](../../tools/tuf_release.py), while introducing a replacement key requires a normal rotation (`verify-rotation`) subject to consent/rotation policy because a new signer is being trusted.

### 4.4 Running the `D42` emergency restriction check

```bash
python3 -I -S tools/tuf_ceremony.py verify-emergency-restriction \
  --current-root /offline/ceremony/1.root.json \
  --next-root /offline/ceremony/2.root.json \
  --json
```

Exit code `0` confirms `strictly_restrictive: true` and `requires_owner_consent: false`. Exit code `1` with `code: "non_restrictive_change_requires_consent"` means the candidate update widens authority and MUST NOT be distributed on the consent-free `D42` emergency channel.

---

## 5. Reference CLI Summary (`tools/tuf_ceremony.py`)

[`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py) runs with pure Python stdlib under `python3 -I -S -W error` and passes [`tools/device_boundary_lint.py`](../../tools/device_boundary_lint.py):

| Subcommand | Purpose | Key Invariants Enforced |
| --- | --- | --- |
| `fingerprint` | Print deterministic `sha256`, `grouped_sha256`, and checksummed `sas` for a canonical `root.json` | Canonical RFC 8785 JCS; optional `--verify-signatures` offline-root quorum floor (`--min-root-threshold`, default `2`) and threshold signature check |
| `bootstrap` | First-run `D41` trust-root enrollment into private `0o700` dir (`0o600` files) | Forbids TOFU on `consented` (and strict default); constant-time `hmac.compare_digest` withholding untrusted candidate identity on mismatch; offline-root quorum floor (`--min-root-threshold`, default `2`, `< 2` forbidden on `consented`), threshold signatures & expiry checks before any disk write |
| `verify-rotation` | Verify chained `vN -> vN+1` root rotation | `next.version == current.version + 1`; `next.expires > now`; offline-root quorum floor (`--min-root-threshold`, default `2`) on both `current` and `next`; dual `current` + `next` threshold signatures; zero duplicate key IDs |
| `verify-emergency-restriction` | Verify `D42` strictly restrictive emergency metadata | Full rotation & quorum-floor check + zero new keys/roles + no cross-role key adds + no threshold drops + no expiry extension + non-trivial tightening |

---

## 6. Verification Limits & Remaining Gates Before Production Onboarding

1. **Two-frontier Rule 3 review required (`map §14.4`):** This document and [`tools/tuf_ceremony.py`](../../tools/tuf_ceremony.py) have been verified only by hermetic software unit tests using ephemeral runtime Ed25519 keys. They MUST pass lead Rule 3 two-frontier cross-model review before production use.
2. **Physical hardware-token rehearsal:** Real air-gapped signing via `CommandSigner` / YubiKey / HSM tokens and physical split-custody storage procedures have not yet been rehearsed on live hardware.
3. **Clean-machine non-admin rehearsal (`map §13` Stages 15–16, ruling `B13`):** Before declaring State 3, a clean machine with only public docs must rehearse first-run enrollment end to end.
4. **Device-runtime integration (required before production onboarding):** Wiring `verify_emergency_restriction` into `tendcf-validate` / Android `tendcf-agent` consent flows — **and enforcing the offline-root quorum floor (`roles.root.threshold >= 2`) plus root/emergency key disjointness directly inside `tools/tuf_release.verify_root_chain`** (today enforced operator-side only by `tools/tuf_ceremony.py`) — is a required follow-up after operator rulings on §1.2/§3.3/§4.1 and two-frontier sign-off on this ceremony contract.
