# Stage 10 `nix-darwin` Slice 4: Isolated Builder Attestation and Exact-Closure Apply Design

Date: 2026-12-20 · State 2 macOS client work · Slice 4 trust design and offline compiler verifier (zero-bump prep lane)

**Status:** Normative Slice 4 trust-design specification and offline compiler verifier ([`compiler/tendcf/darwin_attest.py`](../../compiler/tendcf/darwin_attest.py), [`compiler/tests/test_darwin_attest.py`](../../compiler/tests/test_darwin_attest.py)) per [`nix-darwin-target-plan.md`](nix-darwin-target-plan.md) Slice 4 (including the 2026-12-19 operator rulings, PR `#262`) and [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md) Phase 1–2 item 5 (opportunistic zero-bump prep lane, permitted only while review pools are idle and never preempting `U2` or Android Stage 6) / Phase 3.

**Optional per-host substrate (`#262` item 1):** `nix-darwin` is an **optional** per-host choice on macOS. Plain Macs retain zero Nix runtime and stand alone on native `tendcf` `launchd` management (`B6`, `map §12`). Nothing in Slice 4 makes `nix-darwin` mandatory on any host.

**Mode 1 single-writer scope (`#262` item 2):** Slice 4 exact-closure activation targets **Mode 1** opt-in hosts only (`nix-darwin` owns typed `system.defaults.*` / `system.keyboard.*` and Homebrew Brewfile intent; `tendcf` owns user LaunchAgents, capsules, dotfiles, and owner-supplied Karabiner JSON; strict single writer per resource family validated at compile time via `launchd_ownership == "checked"` and again on device). **Mode 2** (`nix-darwin` + Home Manager co-writing user scope) is **rejected for enforcement** and stays passthrough-only under standing `D3`/`D12`. **Mode 3** (`tendcf`-owned Homebrew) is deferred while preserving its boundary. Any mixed-writer enforcement where `tendcf` writes non-Nix domains alongside `nix-darwin` additionally requires a dual-frontier-reviewed amendment to standing `D3` at the Stage 10 design review.

**Not authorized for live activation:** This specification and its offline compiler verifier do **not** unlock privileged macOS apply. Live activation remains blocked until every Slice 4 and D1 gate in [`nix-darwin-target-plan.md`](nix-darwin-target-plan.md) passes: (1) two independent frontier reviews of this trust design (design-ruling tier), (2) separate [`AGENTS.md`](../../AGENTS.md) Rule 3 code reviews (two independent frontier reviews for root, trust-root, key, and handshake code), (3) disposable Tart macOS VM verification of the trust and exact-closure apply path, (4) explicit operator confirmation of D1 completion, (5) a dual-frontier-reviewed amendment to standing `D3` if `tendcf` co-writes non-Nix domains on the host (`#262` item 2), and (6) all standing enforcement gates (`D45(3)` `tendcf-validate`, Q4/Q6 schema bump and separate device approval record contract, and D4 real-enrollment approval).

**Zero `schema/` changes:** This PR makes **zero** edits under `schema/` and keeps [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json) frozen at `schema_version: 11`. Local format counters in [`compiler/tendcf/darwin_attest.py`](../../compiler/tendcf/darwin_attest.py) (`attestation_version = 1`, `receipt_version = 1`, `keyring_version = 1`) are compiler/CLI contract versions, not `schema_version` bumps. See §6 for the future serialized `v13+` / `v14+` / `v15+` lock-binding boundary (always strictly after Android Stage 6).

---

## 1. Threat Model and Trust Boundaries

### 1.1 Why flake evaluation and `flake.lock` pinning alone are unattested

Slices 2 and 3 ([`compiler/tendcf/darwin_target.py`](../../compiler/tendcf/darwin_target.py), [`compiler/tendcf/darwin_drift.py`](../../compiler/tendcf/darwin_drift.py)) deliberately keep every evaluated record labelled `evaluation.provenance = "unattested-claim"` and `approval = "none"` for four structural reasons:

1. **Bounded recipe import cannot cover a full flake.** tendcf's D-b recipe import path uses `restrict-eval` and `MAX_CACHED_TREE_ENTRIES = 4096` in [`compiler/tendcf/input_cache.py`](../../compiler/tendcf/input_cache.py). The pinned spike `nixpkgs` tree (`8ffbc60b`) exceeds 73,000 entries (`pkgs/development/python-modules` alone has 10,152 direct entries).
2. **`flake.lock` pins input trees, not built outputs.** A matching `(flake_tree_sha256, flake_lock_sha256)` proves only that the flake source directory and lock bytes match a pin. It does not prove that a claimed `/nix/store/<hash>-darwin-system-<label>` path or option summary was genuinely evaluated and built from those inputs for that exact `(host_id, system_arch, darwin_configuration_attr)`.
3. **`darwin-rebuild switch` re-evaluates as root with a TOCTOU gap.** As recorded in [`nix-darwin-target-spike.md`](nix-darwin-target-spike.md) and [`nix-darwin-target-plan.md`](nix-darwin-target-plan.md), upstream `darwin-rebuild switch` runs as `root`, re-evaluates and rebuilds the flake at apply time, advances `/nix/var/nix/profiles/system` *before* activation finishes, and invokes Homebrew outside the Nix store. Running a preflight before `darwin-rebuild switch` cannot guarantee that the closure activated as `root` equals the closure the owner reviewed.
4. **Arbitrary module code runs with root-equivalent privilege during activation.** A nix-darwin flake may import modules from any flake input, and system activation executes activation scripts generated by those modules with root-equivalent privilege.

### 1.2 Isolated builder attestation architecture

Slice 4 splits evaluation/build from privileged activation across a strict cryptographic boundary:

```text
  Reviewed immutable flake tree + flake.lock
        │
        ▼
  [Isolated unprivileged Darwin builder]  (holds enrolled builder Ed25519 key;
        │                                  NEVER holds owner approval keys;
        │                                  NEVER runs as root on target Mac)
        │  1. Verify exact (flake_tree_sha256, flake_lock_sha256)
        │  2. Pure eval + build darwinConfigurations.<attr>.system for system_arch
        │  3. Export/hash exact store closure NAR -> closure_nar_sha256 + closure_path_count
        │  4. Extract Homebrew casks into homebrew_boundary.unattested_casks ONLY
        │  5. Emit canonical RFC 8785 JCS BuilderClosureAttestation signed with
        │     domain-separated Ed25519
        ▼
  [Offline verifier / compiler/tendcf/darwin_attest.py]
        │  - Verifies strict JSON, RFC 8032 Ed25519 signature, enrolled builder keyring,
        │    TTL/skew window, Slice 2 plan binding, cf_execd_enabled=false,
        │    root_reevaluation_allowed=false, and Homebrew exclusion boundary.
        ▼
  [Owner approval ceremony (Q4/Q6, future v13+ schema)]
        │  - Separate owner-signed device approval record binding attestation_sha256,
        │    darwin_system_store_path, closure_nar_sha256, root-equivalent disclosure,
        │    and explicit unattested Homebrew disclosure.
        ▼
  [Target Mac exact-closure activator (future, post-D1 signoff)]
        │  1. Re-verify builder attestation + owner approval + local store closure NAR digest
        │  2. Pin indirect GC root on /nix/store/<hash>-darwin-system-<label>
        │  3. Acquire exclusive activation lock
        │  4. Activate exact closure WITHOUT root flake eval/build; keep cf-execd OFF
        │  5. Run read-only post-checks (generation + darwin_drift managed state)
        │  6. Certify success receipt ONLY after generation + closure + managed state are clean
```

### 1.3 Threat matrix and fail-closed defenses

| Threat | Attack surface | Fail-closed defense in Slice 4 |
| --- | --- | --- |
| Wrong host / arch / attr replay | Valid attestation built for Mac A replayed onto Mac B or `x86_64-darwin` onto `aarch64-darwin` | Exact constant-time match of `host_id`, `system_arch`, and `darwin_configuration_attr` against expected Slice 2 plan / caller selection (`wrong-host-id`, `wrong-system-arch`, `wrong-configuration-attr`). |
| Moved flake input or source tree | `flake.lock` or `flake.nix` edited after build | Constant-time match of 64-hex `flake_tree_sha256` and `flake_lock_sha256` against expected plan; SHA-1-only plan trees are refused rather than silently downgraded (`flake-tree-mismatch`, `flake-lock-mismatch`, `plan-tree-not-sha256`). |
| Forged, malleable, or unenrolled signature | Attacker signs with rogue key, mutates `S >= L`, supplies small-order `A`/`R`, or replays a signature from another tendcf attestation kind | Pure-stdlib strict RFC 8032 verifier ([`compiler/tendcf/ed25519_verify.py`](../../compiler/tendcf/ed25519_verify.py)) over domain-prefixed `b"tendcf.darwin-builder-attestation.v1\n" \|\| JCS(unsigned)` plus `attestation_kind` binding; keyring maps `builder_id` -> enrolled keys (`key-not-trusted`, `signature-invalid`, `cross-domain-payload`). |
| Expired or backdated/future-skewed attestation | Replaying an old build or forging a far-future validity window | Explicit `now_utc` check: `issued_utc < expires_utc`, `expires_utc - issued_utc <= MAX_ATTESTATION_TTL_SECONDS`, `issued_utc - now_utc <= 60s`, and `now_utc < expires_utc` (`attestation-expired`, `attestation-future-issued`, `attestation-ttl-exceeded`). |
| Tampered store path or substituted closure | Path traversal (`..`), whitespace/control chars, non-nixbase32 hash, non-`darwin-system` derivation, or mismatched NAR digest | Strict regex `/nix/store/[0-9a-df-np-sv-z]{32}-darwin-system(?:-[A-Za-z0-9][A-Za-z0-9._+-]{0,127})?\Z`, zero `..`, constant-time match of `darwin_system_store_path` and `closure_nar_sha256` in both attestation and post-activation receipt. |
| Root re-evaluation or `cf-execd` re-enablement | Attestation or caller attempts to invoke `darwin-rebuild switch --flake` as root or turn on `cf-execd` | Both signed attestation fields (`cf_execd_enabled: false`, `root_reevaluation_allowed: false`) and runtime flags/receipt fields fail closed on `true` (`cf-execd-violation`, `root-reevaluation-violation`). |
| Unattested Homebrew cask elevation | Attestation claims Homebrew casks are part of the attested Nix closure or omits declared casks from `unattested_casks` | `homebrew_boundary.casks_excluded_from_closure` MUST be `true`; unknown keys (e.g. `attested_casks`) fail closed (`homebrew-cask-elevation-refused`); when a Slice 2 plan is supplied, `unattested_casks` MUST exactly match the plan's evaluated cask set. |
| Duplicate JSON keys / non-finite numbers / type confusion | JSON parser discrepancy (`NaN`, `Infinity`, duplicate keys, `1.0` for `1`, `true` for `1`) | Strict UTF-8 JSON parser rejecting BOM, duplicate keys, non-finite constants, floats/booleans where exact ints are required, unknown fields, non-NFC Unicode, and control characters. |
| Interrupted activation or stale generation replay | Profile advances ahead of live state on crash, or receipt replays an old generation ID | **Trust boundary (F3):** offline activation receipts are currently unauthenticated JSON and MUST NOT self-certify without caller-owned state; `evaluate_activation_receipt` requires caller-supplied generation anchoring (`min_generation_id` or `expected_generation_id`), requires `expected_previous_store_path` for `repeat_activation=true`, enforces `recorded_utc < attestation.expires_utc`, refuses unless `build_succeeded=true`, `managed_state_verdict="clean"`, and closure path/NAR match, and sets `requires_recovery=true` on any mutated profile, non-attested active closure, `cf-execd` violation, or root re-evaluation. Full live activation additionally requires a device-local/authenticated activator receipt boundary (distinct activator key + nonce/approval ID) before Stage 10 live apply. |
| Unverified rollback claimed as recovery | Rollback receipt lacks caller-owned prior-generation expectations or verified target generation/store path/NAR digest, or leaves live state `drifted`/`unverified` | Rollback certification requires caller-supplied `expected_rollback_store_path` and `expected_rollback_closure_nar_sha256` (`missing-rollback-anchor` fails closed with `requires_recovery=true`), `target_generation_id < failed_generation_id`, exact observed store path and NAR match against rollback target, and `managed_state_verdict="clean"`. |

---

## 2. Conditional Darwin-Only Exception to D3 (`cf-execd` Stays OFF)

Standing ruling D3 in [`schema-v4-reconciliation-2026-10-31.md`](schema-v4-reconciliation-2026-10-31.md) (and [`linux-targets.md`](linux-targets.md) §5) restricts tendcf on Nix-managed hosts to reporting and refusal with `cf-execd` disabled.

The 2026-12-06 operator ruling D1 in [`nix-darwin-target-plan.md`](nix-darwin-target-plan.md) authorizes a **narrow, Darwin-only exception** for exact-closure activation subject to non-negotiable constraints:

1. **`cf-execd` MUST remain OFF.** There is no daemonized CFEngine execution loop on a nix-darwin host. Every attestation, verification call, and activation receipt asserts `cf_execd_enabled == false` and fails closed if `true`.
2. **Exact-closure activation without root re-evaluation.** The privileged activation boundary NEVER runs `nix eval`, `nix build`, `nix flake update`, or `darwin-rebuild switch --flake`. It operates solely on a local `/nix/store/<hash>-darwin-system-<label>` closure whose NAR digest matches the verified `BuilderClosureAttestation` and separate owner approval record, held against garbage collection by an indirect GC root through activation.
3. **Explicit root-equivalent owner approval (Design A governance boundary, F5).** Because nix-darwin activation executes module-generated scripts as root, owner approval MUST be **owner-authenticated** via local Touch ID (`map §12`) with explicit root-equivalent disclosure and **Unattested external installs** disclosure (`#262` item 3), binding `attestation_sha256`, `evaluation_sha256`, `darwin_system_store_path`, and `closure_nar_sha256`. Under `AGENTS.md` hold (b) and Design A (`#248`/`#249`), root-equivalent closure activation and builder-key enrollment/rotation/revocation are permanently owner-authenticated and can **never** be authorized by a delegated AI `covered-signer` key under `SafeguardPolicy`.
4. **Mandatory review and confirmation gates before any live apply:**
   - Two independent frontier reviews of this trust design (design-ruling tier);
   - Separate [`AGENTS.md`](../../AGENTS.md) Rule 3 code reviews of signer, verifier, approval-binding, and apply-path code (two independent frontier reviews for root, trust-root, key, and handshake code);
   - Disposable Tart macOS VM verification covering wrong host, moved input, failed build, interrupted activation, repeat activation, and explicit rollback;
   - Explicit operator confirmation that all D1 conditions are met;
   - Dual-frontier-reviewed amendment to standing `D3` before `tendcf` writes non-Nix domains alongside `nix-darwin` on a Mode 1 host (`#262` item 2; Mode 2 remains permanently rejected for enforcement);
   - All standing enforcement gates: `D45(3)` (`tendcf-validate` in `map §15`), Q4/Q6 (`schema-v4-reconciliation-2026-10-31.md` schema bump and separate device approval record contract), and D4 real-enrollment approval (`map §14`).
5. **D4 workstation and Karabiner isolation.** Operator Macs stay inventory-only until separate explicit D4 enrollment approval. Private Karabiner JSON stays outside every flake input, Nix derivation, builder attestation, activation receipt, log, and the Nix store.

---

## 3. Strict Homebrew Cask Boundary

As verified in [`nix-darwin-target-plan.md`](nix-darwin-target-plan.md) and [`nix-darwin-target-spike.md`](nix-darwin-target-spike.md), the attested `/nix/store/<hash>-darwin-system-<label>` closure contains at most a generated `Brewfile` text; Homebrew cask and tap payloads are fetched from the network at activation time, are not pinned by `flake.lock`, and execute outside the Nix store.

Slice 4 enforces a hard cryptographic and structural boundary:

1. **Never elevated to attested status.** `homebrew_boundary.casks_excluded_from_closure` MUST be exact boolean `true`. Any attestation that sets `casks_excluded_from_closure: false` or includes any key claiming attested/verified casks (such as `attested_casks` or `elevated_casks`) is refused fail-closed (`homebrew-cask-elevation-refused`).
2. **Explicit unattested inventory.** Every cask declared in the evaluated configuration MUST appear in `homebrew_boundary.unattested_casks` as a sorted, deduplicated list of validated cask tokens (`^[a-z0-9][a-z0-9@._+-]{0,127}\Z`). When verified against a Slice 2 `darwin_target.py` plan, `unattested_casks` MUST equal the plan's evaluated `homebrew.casks` names exactly so no cask can be hidden from reviewer visibility.
3. **Inert activation defaults.** Rehearsal and apply preserve inert Homebrew flags (`auto_update: false`, `upgrade: false`, `cleanup: "none"`). Slice 2 plans verified by `darwin_attest.py` MUST carry inert `homebrew_on_activation` and duplicate-free `homebrew.casks` entries, and `darwin_attest.py` recomputes the canonical `typed-v1` `evaluation_sha256` directly from `evaluation.summary` (matching `evaluation.summary_sha256` and the builder-signed `evaluation_sha256`) so the reviewed summary and inert Homebrew flags are cryptographically bound. Plans MUST also report `launchd_ownership == "checked"` (a pre-flight plan assertion outside `binding_sha256`; on-device single-writer verification remains the binding enforcement gate under Mode 1). Standalone `ExpectedBinding` without a Slice 2 plan is non-approval-grade.
4. **Receipt enforcement & 2026-12-19 Homebrew cask ruling (`#262` item 3).** Every post-activation receipt MUST assert `homebrew_casks_attested: false`; claiming `true` is refused fail-closed. Per [`nix-darwin-target-plan.md`](nix-darwin-target-plan.md) Operator rulings (2026-12-19) item 3: Homebrew casks are `pinned` by default with a per-cask `floating` override, floating happens at authoring time via signed lock-refresh PRs (never unreviewed during activation), installed versions are tracked in a post-Stage-7 receipt ledger, and an explicit **Unattested external installs** disclosure is mandatory even for pinned casks. Per-cask mode, version, and digest fields are deferred to the future Stage 10 wire schema (`§6`).

---

## 4. `BuilderClosureAttestation` Wire Contract and Verification Rules

### 4.1 Canonical payload and domain-separated Ed25519 signature

Production compiler verification uses pure-stdlib strict RFC 8032 verification from [`compiler/tendcf/ed25519_verify.py`](../../compiler/tendcf/ed25519_verify.py) (public-key verification only; no private-key signing code ships in production compiler modules).

The signed byte string is:

```text
message = b"tendcf.darwin-builder-attestation.v1\n" || RFC8785_JCS(doc_without_signature)
```

Strict RFC 8032 verification enforces `len(pubkey) == 32`, `len(sig) == 64`, `0 <= S < L` (non-malleable scalar), canonical non-small-order `A` and `R`, and cofactorless `[S]B == R + [k]A`. Because `message` starts with the explicit ASCII domain prefix `tendcf.darwin-builder-attestation.v1\n` and the JSON payload carries `attestation_kind = "tendcf.darwin-builder-closure-attestation"`, signatures from Gate 5 ceremony markers, Job B' attestations, or device approval records can never cross-verify.

### 4.2 Closed field schema (`attestation_version = 1`)

Every top-level and nested key is closed (`additionalProperties: false`); unknown fields, duplicate keys, non-finite numbers (`NaN`/`Infinity`), non-NFC Unicode strings, control characters, and floats/booleans in integer positions are refused.

| Field | Exact type / constraint | Purpose |
| --- | --- | --- |
| `attestation_kind` | `"tendcf.darwin-builder-closure-attestation"` | Payload-level domain tag |
| `attestation_version` | exact int `1` | Local Slice 4 wire contract version |
| `sig_alg` | `"ed25519"` | Signature algorithm identifier |
| `builder_id` | `^[a-z0-9][a-z0-9._-]{0,62}\Z` | Isolated builder identity bound to keyring |
| `builder_key_id` | `^ed25519:[0-9a-f]{64}\Z` | Canonical non-small-order Ed25519 public key enrolled for `builder_id` |
| `issued_utc` | `YYYY-MM-DDTHH:MM:SSZ` | Strict UTC calendar timestamp; `issued_utc - now_utc <= 60s` |
| `expires_utc` | `YYYY-MM-DDTHH:MM:SSZ` | Strictly after `issued_utc`; `expires_utc - issued_utc <= 7d`; `now_utc < expires_utc` |
| `host_id` | `^[a-z0-9][a-z0-9._-]{0,62}\Z` | Target host ID (matches `darwin_target.TARGET_ID_RE`) |
| `system_arch` | `"aarch64-darwin"` \| `"x86_64-darwin"` | Target Darwin system architecture |
| `darwin_configuration_attr` | `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z` | Explicit `darwinConfigurations.<attr>` key |
| `flake_tree_sha256` | `^[0-9a-f]{64}\Z` | SHA-256 Git tree digest of immutable flake directory |
| `flake_lock_sha256` | `^[0-9a-f]{64}\Z` | SHA-256 digest of exact `flake.lock` bytes |
| `evaluation_sha256` | `^[0-9a-f]{64}\Z` | SHA-256 digest of normalized Slice 2 evaluated option summary (D3 lead wording: binds evaluated result; matched against recomputed plan `binding.evaluation_sha256` and `binding_sha256`) |
| `darwin_system_store_path` | `/nix/store/<32-nixbase32>-darwin-system(?:-[A-Za-z0-9][A-Za-z0-9._+-]{0,127})?\Z` | Exact system closure path; zero `..`, whitespace, or control chars |
| `closure_nar_sha256` | `^[0-9a-f]{64}\Z` | SHA-256 of canonical closure NAR |
| `closure_path_count` | exact int `1..1_000_000` | Exact number of store paths in the attested closure |
| `cf_execd_enabled` | exact bool `false` | D3 hard invariant (`true` refused fail-closed) |
| `root_reevaluation_allowed` | exact bool `false` | D1 hard invariant (`true` refused fail-closed) |
| `homebrew_boundary` | `{"casks_excluded_from_closure": true, "unattested_casks": [...]}` | Strict Homebrew exclusion boundary (§3) |
| `signature` | `^ed25519-sig:[0-9a-f]{128}\Z` | RFC 8032 Ed25519 signature over domain-separated JCS bytes |

The verifier computes `attestation_sha256 = sha256(RFC8785_JCS(doc))` over the full verified document so downstream owner approvals and activation receipts bind to one unique cryptographic identifier.

### 4.3 Trusted builder keyring and governance (`keyring_version = 1`)

The builder keyring binds each `builder_id` to one or more canonical `ed25519:<64hex>` public keys (supporting rotation). Keyring loading validates every enrolled key up front and fails closed on empty keyrings, malformed keys, small-order torsion points, or the same public key enrolled under two different `builder_id`s (`keyring-duplicate-key`). A key enrolled for `builder-a` cannot authenticate an attestation claiming `builder_id = "builder-b"`.

**Governance and key separation (Design A / Hold (b), F5):**
- In this offline verifier slice, `--keyring` is a local JSON file; in live Stage 10 enforcement, builder-key enrollment, rotation, and revocation are **owner-authenticated governance** (signed by the owner via local Touch ID and never self-approved by an AI or delegated `covered-signer` under `AGENTS.md` hold (b) and `#248`/`#249`).
- Builder signing keys MUST be cryptographically disjoint from proposer keys, Job A/B release-signing keys, owner approval keys, and AI `covered-signer` keys. A builder key attests ONLY evaluation and closure digests; it never signs owner approvals.

---

## 5. Activation State Machine and Post-Verification Receipt Contract

### 5.1 State machine

```text
  [UNVERIFIED]
       │
       ├── pre-check fails (wrong host/arch/attr, moved flake/lock, bad/expired/untrusted sig,
       │   tampered store path/NAR, cf_execd=true, root_reeval=true, cask elevation,
       │   stale/replayed generation, missing owner approval)
       │       └──► [REFUSED]  (zero host mutation; receipt status="refused")
       │
       ▼ pre-checks pass + local closure NAR matches + GC root pinned + exclusive lock acquired
  [STAGED_PINNED]
       │
       ├── build/realization failed -> [REFUSED] (never certifies success)
       │
       ▼ exact-closure profile update + activation invoked (no flake eval/build, cf-execd OFF)
  [ACTIVATING]
       │
       ├── interrupted mid-flight OR profile advanced without clean post-check
       │       └──► [INTERRUPTED]  (certified_success=false, requires_recovery=true;
       │                            records profile_ahead_of_live_state explicitly)
       │
       ├── explicit rollback to prior generation + clean post-rollback verification
       │       └──► [ROLLED_BACK]  (certified_success=false, rollback_verified=true)
       │
       ▼ generation ID matches + store path matches + closure NAR matches + managed_state="clean"
  [ACTIVATED]  (certified_success=true; post-verification success receipt issued)
```

### 5.2 Certification rules (`evaluate_activation_receipt`)

`evaluate_activation_receipt(...)` in [`compiler/tendcf/darwin_attest.py`](../../compiler/tendcf/darwin_attest.py) accepts a receipt document (`receipt_version = 1`, `receipt_kind = "tendcf.darwin-activation-receipt"`) paired with a `VerifiedAttestation` object and enforces:

1. **Universal binding and policy guards (all statuses):**
   - `host_id`, `system_arch`, `darwin_configuration_attr`, and `attestation_sha256` MUST match the `VerifiedAttestation` in constant time.
   - `cf_execd_enabled == false`, `root_reevaluation_performed == false`, and `homebrew_casks_attested == false`.
   - `recorded_utc` MUST be valid RFC 3339 UTC, within `[attestation.issued_utc, attestation.expires_utc)`, and not ahead of `now_utc` (defaulting to current UTC when omitted) by more than 60 seconds.
2. **Certified forward activation (`status = "activated"` -> `certified_success = true`):**
   - **Caller-owned anchor requirement (F3):** Because offline activation receipts are unauthenticated JSON, certification REQUIRES caller-owned generation anchoring (`expected_generation_id` or `min_generation_id`, else `missing-generation-anchor`) and, for `repeat_activation == true`, caller-supplied `expected_previous_store_path` matching `attestation.darwin_system_store_path` (else `missing-previous-store-path-anchor`). Full live Stage 10 activation additionally requires an authenticated/device-local activator receipt boundary (distinct activator key + nonce/approval ID) before certifying live runs.
   - `build_succeeded == true`.
   - `activated_store_path == attestation.darwin_system_store_path`.
   - `observed_closure_nar_sha256 == attestation.closure_nar_sha256`.
   - `managed_state_verdict == "clean"` (from Slice 3 [`darwin_drift.py`](../../compiler/tendcf/darwin_drift.py) observation; `"drifted"` or `"unverified"` MUST refuse certification — for example, a LaunchAgent remaining unregistered under upstream [nix-darwin#1926](https://github.com/nix-darwin/nix-darwin/issues/1926) yields `"drifted"` and refuses success).
   - **Monotonic generation vs. repeat idempotency:**
     - Fresh activation (`repeat_activation == false`): `profile_generation_id > previous_generation_id` (stale or replayed `profile_generation_id <= previous_generation_id` is refused).
     - Repeat activation (`repeat_activation == true`): `profile_generation_id >= previous_generation_id` AND `expected_previous_store_path == attestation.darwin_system_store_path` (a closure change cannot masquerade as a repeat activation). Repeat activation still requires `managed_state_verdict == "clean"` to certify success.
   - Any failure downgrades the evaluation to `status = "refused"` with `certified_success = false`, typed diagnostics, and `requires_recovery = true` whenever the receipt shows a non-attested active closure/NAR, `cf_execd_enabled=true`, `root_reevaluation_performed=true`, non-clean managed state, or profile ahead of live state (F4).
3. **Interrupted activation (`status = "interrupted"`):**
   - Never certifies success (`certified_success = false`, `requires_recovery = true`).
   - Requires an explicit `interruption_stage` (`"profile-updated-pre-activation" | "mid-activation" | "post-check-failed"`).
   - Explicitly computes `profile_ahead_of_live_state` to capture the upstream hazard documented in [`nix-darwin-target-spike.md`](nix-darwin-target-spike.md) where the Nix system profile advances before activation completes.
4. **Explicit rollback (`status = "rolled_back"`):**
   - Never certifies forward activation (`certified_success = false`).
   - **Caller-owned rollback anchor requirement (N1):** Because offline receipts cannot self-certify rollback or clear `requires_recovery` without caller-owned prior-generation state, `rollback_verified = true` REQUIRES caller-supplied `expected_rollback_store_path` AND `expected_rollback_closure_nar_sha256` (else `missing-rollback-anchor` fails closed to `status = "refused"`, `rollback_verified = false`, `requires_recovery = true`).
   - Sets `rollback_verified = true` **only** when the `rollback` block is present, caller-supplied `expected_rollback_store_path` and `expected_rollback_closure_nar_sha256` match, `rollback.target_generation_id < rollback.failed_generation_id`, `profile_generation_id == rollback.target_generation_id`, `activated_store_path == rollback.target_store_path`, `observed_closure_nar_sha256 == rollback.target_closure_nar_sha256`, and `managed_state_verdict == "clean"`.
   - `rollback.residual_notes` may record non-reverted side effects (such as omitted defaults keys or Homebrew casks retained under `cleanup = "none"`), keeping recovery honest without misreporting residual state as verified removal.
   - Any unverified rollback (e.g., missing caller rollback anchors, `managed_state_verdict != "clean"`, wrong target generation, or store-path/NAR mismatch) fails closed to `status = "refused"`, `rollback_verified = false`, `requires_recovery = true`.
5. **Explicit refusal (`status = "refused"`):**
   - Always yields `certified_success = false`, `rollback_verified = false`, carrying a bounded non-empty `refusal_reason`. If a `refused` receipt nevertheless reports a mutated `profile_generation_id != previous_generation_id` (contradicting zero host mutation), `evaluate_activation_receipt` emits `refused-receipt-mutated-profile` and sets `requires_recovery = true`; if it reports a policy violation (`cf_execd_enabled=true` or `root_reevaluation_performed=true`), it emits `cf-execd-violation` / `root-reevaluation-violation` and sets `requires_recovery = true` (F4).

---

## 6. Schema Versioning Boundary (`v13+` / `v14+` / `v15+`, Strictly Post-Android Stage 6)

This PR makes **zero** modifications to `schema/`. Per the monotonic schema allocation contract (`D1`), [`map §12` 2026-12-11 erratum item 4](architecture-DEFINITIVE-v3.md#12-platforms), [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md) §1, and [`nix-darwin-target-plan.md`](nix-darwin-target-plan.md) Operator rulings (2026-12-19) item 4 (priority stays strictly behind Android Stage 6 regardless of version number):

| Schema version | Scope | Status |
| --- | --- | --- |
| `v11` | Frozen macOS user-scope baseline (`schema/goal-file.schema.json`, `schema/approval-record.schema.json`) | Active (`master`) |
| `v12` | Stage 6 Android (`profile` + `agent` id; shifts monotonically to `v13+` only if a standalone P-256 `sig_alg` or rotation-only recovery-scope bump lands first) | Reserved (Android priority) |
| `v13+` / `v14+` / `v15+` | Future Stage 10 `nix-darwin` Slice 4 serialized lock-binding and device approval-record contract (shifts monotonically to `v14+` or `v15+` if one or both of standalone A2 P-256 and recovery-scope bumps land before Darwin; never lands ahead of Android Stage 6) | Future schema PR |

When the future `v13+` schema PR is drafted (requiring its own two-frontier schema design review under Q4/Q6 in [`schema-v4-reconciliation-2026-10-31.md`](schema-v4-reconciliation-2026-10-31.md)), it will carry:

1. **Goal-file lock binding (`schema/goal-file.schema.json` `v13+`):**
   - Darwin target lock-binding block carrying `builder_id`, `builder_key_id`, `attestation_sha256`, `flake_tree_sha256`, `flake_lock_sha256`, `darwin_configuration_attr`, `darwin_system_store_path`, `closure_nar_sha256`, `closure_path_count`, explicit `homebrew_boundary` (`casks_excluded_from_closure: true` + `unattested_casks`), and `cf_execd_enabled: false`.
   - Preserves current Nix goal data as display-only until a device explicitly adopts `v13+`.
2. **Separate device approval record contract (`schema/approval-record.schema.json` `v13+`):**
   - Keeps host-flake PR review/merge consent strictly separate from owner device approval (Q6).
   - Binds owner approval to `attestation_sha256`, `darwin_system_store_path`, `closure_nar_sha256`, explicit `root_equivalent_activation_disclosed: true`, and explicit `unattested_homebrew_disclosed: true`.

---

## 7. Verification Scope and Remaining Gates

1. **Verified in this slice (offline Linux CI / compiler unit tests):**
   - Strict JSON parsing, canonical RFC 8785 JCS domain-separated Ed25519 verification via [`compiler/tendcf/ed25519_verify.py`](../../compiler/tendcf/ed25519_verify.py), keyring enrollment, TTL/clock-skew checks, Slice 2 plan binding, Homebrew boundary enforcement, `cf-execd` and root-reevaluation refusal, activation receipt state machine (fresh activation, repeat idempotency, interrupted activation, explicit rollback, failed build, stale/replayed generation), and CLI exit codes in [`compiler/tests/test_darwin_attest.py`](../../compiler/tests/test_darwin_attest.py).
2. **Not verified in this slice (remaining Slice 4 gates):**
   - No live macOS, Nix, `nix-darwin`, or Tart VM execution occurs in this Linux sandbox.
   - Isolated Darwin builder signing service, target-side GC-root pinning and privileged exact-closure activator binary, Q4/Q6 `v13+` schema PR, disposable Tart VM end-to-end verification (including LaunchAgent registration drift [nix-darwin#1926](https://github.com/nix-darwin/nix-darwin/issues/1926), omitted defaults persistence, and Homebrew `cleanup = "none"` rollback behavior), two independent frontier trust-design reviews, Rule 3 code reviews, and explicit D1 operator confirmation remain required before any live activation.
