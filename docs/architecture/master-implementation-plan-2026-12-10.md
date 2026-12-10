# Master implementation plan and staging (`tendcf`, `nix2cf`, `fiefd`)

Date: 2026-12-10. Trackers: [frdminc/tendcf#1](https://github.com/frdminc/tendcf/issues/1), [frdminc/fiefd#2](https://github.com/frdminc/fiefd/issues/2)–[#6](https://github.com/frdminc/fiefd/issues/6).

**Status and authority.** This document unifies execution staging across `frdminc/tendcf` (including folded `nix2cf` in `compiler/` and `plugins/frontends/nix/`) and `frdminc/fiefd` in response to the `2026-12-10` operator directive (*"I want to incorporate your recommendations here... Try to get to a usable state as quickly as possible, and then staged rollout of new features"*), incorporating accepted patterns from the non-binding [five-paper IaC synthesis](iac-papers-research-report-2026-12-10.md) and dual frontier planning consults (`codex/gpt-6.2-astra` `5e53dc3e-f785-44d5-929b-01c94b37d38d` and `claude/claude-mythos-5-2` `8ccb1449-32bc-4fd9-8ed1-4ca915bcbfdf`). Existing operator rulings, [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (`map`), and [`tendcf-architecture-guide.md`](../paper/tendcf-architecture-guide.md) (`guide`) govern on conflict. Items marked **Needs operator ruling** require an explicit ruling before shipping.

## 1. Verified baseline (2026-12-10)

| Component | State on 2026-12-10 | Source of truth |
| --- | --- | --- |
| `frdminc/tendcf` `master` | Merged through `#177` (`c2ecaeba`) and `#173` (`c00a5ac1`): Schema `v11` (`artifact-tree`, `file`, `symlink`, `link-writer`; `PRs #150`, `#161` & `#163` closing milestone issue `#156`, `#168`, `#173`, `#174`–`#177`), `tools/approval_enforce.py` (Step 9 + v7–v11 standing grants), `tools/v11_device_stage4.py` (`run_v11_doctor`), `tools/audit_log.py` (`#119`, emitters unscheduled; no SQLite index yet), `tools/tuf_release.py`, `tools/release_pipeline.py`, `compiler/tendcf/release_job_a.py`, restricted `plugins/frontends/nix/eval.py`, Dec 3 green Tart 27.2 `v11` VM canary, `darwin_target.py` + `darwin_drift.py` (`nix-darwin` Slices 1–3), research synthesis `#177`, root GPLv3 `LICENSE` (`f288702d`, lacking `LICENSES/`, `REUSE.toml`, and SPDX headers). | `schema/goal-file.schema.json`, `deploy/darwin/state1-vm/README.md` |
| `frdminc/nix2cf` | Archived (`isArchived: true`, default HEAD `cb3cb238` `"README: archived"` on `2026-11-13`; immediate pre-archive parent commit `572b0b70` on `2026-11-10`). Code merged into `tendcf` `compiler/` (`tendcf compile`) and `plugins/frontends/nix/`. Active `compiler/examples/site/site.nix` has no module system yet. | `docs/architecture/plugin-layout.md`, archived `frdminc/nix2cf` `README.md` |
| `frdminc/fiefd` `main` | Wave 0 plans & hygiene CI at `56cc8e8e`; zero runtime code, zero `LICENSE`/`LICENSES/`/`REUSE.toml`, zero SPDX headers. Prerequisites `tendcf#168`, `sudo-secretspec#26/#20/#22/#9`, `frdminc/aiuse` `5.10.0` PyPI OIDC + tap, and `frdminc/djbclark-ade` transfer are complete. | `fiefd` `docs/02`–`06`, `fiefd#2` |

**Critical constraints discovered during planning verification:**

- **Schema monotonicity (`D1`, `2026-12-01`, `frdminc/tendcf#156`):** `D1` held `v10` reserved for Android `profile` + `agent` id and ruled that if any device adopts `v11` first, monotonic `new > old` enforcement (`tools/approval_enforce.py:2419–2422`) moves Android to `v12`. With `schema/goal-file.schema.json` at `const: 11` and `v11` already exercised on the `2026-12-03` Tart canary (and planned for daily-driver `U2`), Stage 6 Android takes **`v12`** (updating the `v10` comment in `schema/goal-file.schema.json` in that schema PR) and later `nix-darwin` Slice 4 lock binding serializes onto **`v13+`** under `Ruling A` Branch A1 — or shifts monotonically to **`v13+`** (Android) and **`v14+`** (Darwin) if `Ruling A` Branch A2 introduces a `v12` P-256 `sig_alg` schema bump first.
- **Daily-driver prerequisites have zero production code today:** `map §12` (`2026-12-03` erratum) authorizes daily-driver non-root Schema `v11` apply only behind (1) a Touch ID per-change ceremony binding `briefing_sha256` and (2) an independent off-filesystem rollback anchor. Today, the Tart canary uses ephemeral host OpenSSL keys (`deploy/darwin/state1-vm/v11_canary_pack.py:889–897`) plus `TENDCF_ALLOW_SIMULATED_ANCHOR=1`, `propose_release` (`tools/tendcf_validate.py:11234–11238, 11415, 11464`) runs with `read_only=False` and can create the approval store and persist an anchor-bound nonce, `verify` and `apply --dry-run` (`tools/tendcf_validate.py:21041–21053`) are non-actuating (skipping generation commit, HWM advance, output locks, quarantine/reject writes, and Step-9 nonce issuance) but still acquire/`fchmod(0600)` `<state_dir>/lock` (`:10779, 1099–1123`) and unpack into temporary staging (`:9907, 9918–9925, 3141–3147`), requiring an isolated scratch `--state-dir` (or a new lockless preview path) whenever literal zero writes to live daily-driver state are required, `apply-user` proceeds without consent/store when unconfigured (`tools/tendcf_validate.py:16699–16735`), `doctor` requires an active committed generation (`:16825–16835`), `briefing_sha256` is required only for `privileged`/`baseline` accepts in generic `v11` (`schema/approval-record.schema.json:212`), hunk displays truncate at `32` hunk items (`tools/tendcf_validate.py:10949–10951`) and `200` lines / `16 KiB` per file / `128 KiB` total (`tools/v11_device_stage4.py:104–107, 2261–2279`), production filesystem checks inspect `st_dev` + private `0o700` parent alongside `_StrictFileRollbackAnchor` (`tools/tendcf_validate.py:4204–4238, 4330`), and uncommitted pre-activation auto-revert is unimplemented.
- **Same-UID threat boundary:** Per `fiefd` `docs/04`, same-UID user-scope convergence defends against accidental edits and non-privileged proposer overreach, not a hostile process already running as the user's own UID.

## 2. Open operator rulings needed for Phase 1 (`U2`) and later

1. **Ruling A (owner key custody, after Day-1 spike — Needs operator ruling):** `map §12` (`architecture-DEFINITIVE-v3.md:1311–1322`) expressly requires **local per-change Touch ID** (alongside `briefing_sha256` binding and an independent anchor). Apple's documented Secure Enclave signing interface uses P-256 rather than Ed25519 (`schema/approval-record.schema.json:434, 439` and `tools/approval_enforce.py` admit Ed25519 only). Spike an SE-wrapped Ed25519 helper vs hardware token touch vs `sudo-ask` (as `O1` spike / operator options) vs P-256 `sig_alg`:
   - **Branch A1 (`v11`-compatible Ed25519 custody):** Keeps `U2` on Schema `v11` (`D1` -> Android `v12` -> `nix-darwin` Slice 4 `v13+`); any ceremony without actual local Touch ID still requires a separate, explicit `map §12` operator amendment even when it keeps `v11` Ed25519.
   - **Branch A2 (P-256 `sig_alg` schema change):** Requires a two-frontier schema design review, family bump (`v12`), and explicit operator applicability decision extending the `map §12` `v11` daily-driver erratum (and amending `§12` if not using actual local Touch ID; moving Android to `v13+` and `nix-darwin` Slice 4 to `v14+`, unless co-grouped by that two-frontier design review).
2. **Ruling B (independent rollback anchor semantics, after spike — Needs operator ruling):** Clarify whether a physical second APFS volume checked by `tools/tendcf_validate.py:4204–4238` and `_StrictFileRollbackAnchor` (`:4330`, refusing `TENDCF_ALLOW_SIMULATED_ANCHOR` on real hosts) satisfies `map §12`'s user-scope requirement via an erratum or whether a new trust-root backend is built.
3. **Home privilege list (`E9`) and non-pilot `ordinary` floor (`N2`) — Needs operator ruling before `U2`:** `map §12` (`lines 1311–1322`) **already** requires per-change Touch ID binding `briefing_sha256` on every daily-driver `U2` pilot change (including `ordinary` ones; `N2` fail-closed non-truncation enforces this on `U2` unless `map §12` is expressly amended). The open operator decisions before `U2` are whether `~/.config/gh`, `~/.aws`, `~/.npmrc`, `~/.gnupg`, `~/.cargo`, and home instruction files (`~/AGENTS.md`, `~/CLAUDE.md`) require validator-held privileged status (`E9`, two frontier reviews), and whether non-pilot `ordinary` records in `schema/approval-record.schema.json:212` retain optional `briefing_sha256`.
4. **Formal early credit for `fiefd#5` (`Wave 4a` vs `Wave 4b` — Needs operator ruling if amended):** `fiefd#5` literally depends on Waves 1–3. Execute standalone `U1` canary work immediately (`Wave 4a`) without marking `fiefd#5` closed until post-Wave-3 imported paths pass (`Wave 4b`), unless amended explicitly.
5. **Stage 8 `map §9.12` Q7 & score penalties — Needs operator ruling:** Resolve per-reviewer vs aggregate 30-point AI deduction and any mechanical non-weakening penalty weights at the schema design review.
6. **`fiefd` Wave 2 `G8.1` wait gate (`fiefd/docs/06` row 16 — Needs operator ruling):** Decide whether Wave 2 import of `projects/tendcf/` waits for `tendcf` `G8.1` (`Stages 3–8`) in addition to Ruling 1's `Wave 1 + quiet week + path-scoped rulesets + site.lock subtree digest` gate.

## 3. Master five-phase staging

```text
Phase 0 (parallel non-blocking queue drain)
   ├── #173 (<32 KiB split, MERGED c00a5ac1) -> #170 (fork pin) -> #172 (retire O4) -> #171 (closes #169) -> split #165
   └── #151 (5-item triage in parallel)
        │
Phase 1 (fastest usable Mac user scope; decoupled from fiefd Wave 2-3 subtree moves; Wave 1 #2 runs in parallel)
   ├── U0 (immediate): non-actuating verify / apply --dry-run (isolated --state-dir for zero live writes) + non-persisting Step-9 preview + #98 authoring/VM selector
   │                   + restricted eval.py -> Job A (release_job_a.py) / Job B (release_pipeline.py) + O1 Ruling A/B spike
   ├── U1 (canary VM): standalone djbclark-ade capsule in Tart VM (signed dry-run, VM root-baseline consent apply,
   │                   pre-activation auto-revert, 5 fault fixtures, 5-value doctor label, removal) + V1-V4 verify_patch.py + Hypothesis
   └── U2 (daily-driver apply unlock): full §3.1 checklist (Rulings A & B, E9 decision, N1-N6, E1-E11, L1-L6) -> non-root apply
        │                                 (Root launchd stays VM-only; NOT a "State 1.5")
Phase 2 (complete State 1 / G8.1)
   └── map §13 Stages 3-8: nix2cf module options -> Android (v12 / v13+ post-Ruling A; Termux + Kotlin + ShizukuPlus)
       -> Stage 7 event-joined log archive -> Stage 8 score & AGPL-3.0 TUI -> initial B13 CI rehearsal -> #137 paper & CSPaper
        │
Phase 3 (State 2 / G8.2 + fiefd consolidation Waves 1-3 & 4b)
   ├── fiefd Wave 1 (#2, running now) -> Wave 2 (#3 filter-repo + REUSE + rulesets) -> Wave 3 (#4 topology + sparse) -> Wave 4b (#5 close)
   └── map §13 Stages 9-14: peer pull + monitor -> nix-darwin Slices 4-5 (v13+/v14+) -> #167 mise -> ade_sched freeze/retire
       -> #153/#164/#166 Linux & Omarchy -> NixOS gateway & VPS passthrough
        │
Phase 4 (State 3 / G8.3 & later backlog)
   └── map §13 Stages 15-16 (TUF ceremony + default advisor + tendcf-Eval) -> redacted adopt -> Wave 5 CAA -> later backlog (#93 last)
```

### Phase 0 — Drain in-flight queue (parallel; does not gate Phase 1 engineering)

Order PRs by merge conflict surface and review-slot cost while starting Phase 1 `U0` and the Ruling A/B spike immediately:

1. [`#173`](https://github.com/frdminc/tendcf/pull/173) (`AGENTS.md` `<32 KiB` split into `docs/agents/*`) — **Merged** (`c00a5ac1`).
2. [`#170`](https://github.com/frdminc/tendcf/pull/170) (`overlay/fork.json` repin to `core bf78024be103` / `libntech e7f582f0`); refresh matching Mac fork artifacts before claiming runs against it.
3. [`#172`](https://github.com/frdminc/tendcf/pull/172) (retire O4 globally, two frontier reviews + adversary — pending rebase onto merged `#173` (`c00a5ac1`) and retargeting of its `AGENTS.md` hunks onto `docs/agents/review-rule-3.md` + root summary).
4. [`#171`](https://github.com/frdminc/tendcf/pull/171) (`--simulate-json` private per-run directory, closing [`#169`](https://github.com/frdminc/tendcf/issues/169)).
5. Split [`#165`](https://github.com/frdminc/tendcf/pull/165) under O2 limit (c): separate `tools/tendcf_validate.py`, `tools/v11_device_stage4.py`, and `compiler/tendcf/trust_root.py` edits from formatter/lint churn, rebase on `#171`, and review on the appropriate tier.
6. Triage [`#151`](https://github.com/frdminc/tendcf/issues/151) (five items): fix any production anchor/expiry path relied upon by `U2` pre-launch; steward simulation/test items in parallel.

### Phase 1 — Fastest path to usable daily-driver macOS user scope (`U0 -> U1 -> U2`)

`U0 -> U1 -> U2` decouples first usable macOS non-root management from Android delivery and `fiefd` Wave 2–3 subtree moves. Under `map §13` Stage 8 (`"there is no 'state 1.5'"`), Phase 1 delivers the `map §12` (`2026-12-03`) user-scope unlock and standalone capsule canary; State 1 (`G8.1`) is declared only at Phase 2 Stage 8.

1. **`U0` (Non-actuating preview, Nix-to-Job-A/Job-B path, O1 Day-1 spikes):**
   - Begin the `Ruling A` (`age-plugin-se` / SE-wrapped Ed25519 vs hardware token vs `sudo-ask` vs P-256 `sig_alg`) and `Ruling B` (second APFS volume vs new backend) spikes as an unprivileged user under O1 safety rails using throwaway keys never reused elsewhere (physical Mac for Touch ID since Tart VMs lack Touch ID hardware).
   - Design and verify in authoring/VM trees one single-writer ADE hook/symlink unit (`#98` minimal explicit private/public site selector, release-proven outside Git checkouts, zero sibling-checkout build dependency, imperative installer releasing destination ownership upon VM/U2 transition).
   - Connect restricted `plugins/frontends/nix/eval.py` cleanly to `compiler/tendcf/release_job_a.py` (unsigned Job A candidate bundle) and `tools/release_pipeline.py` (Job B verification & TUF signing) with pinned Nix binary paths and clean allowlisted env (`E11`), verifying byte parity with YAML fixtures and double convergence.
   - Non-actuating release verification via `verify` / `apply --dry-run` (`tools/tendcf_validate.py:21041–21053`; skips activation, HWM advance, quarantine/reject writes, and Step-9 nonces, while acquiring/`fchmod(0600)`ing `<state_dir>/lock` at `:10779, 1099–1123` and unpacking into temporary staging at `:9907, 9918–9925, 3141–3147` — pass an isolated scratch `--state-dir` until a tested zero-live-write path exists when literal zero writes to live daily-driver state are required; `doctor` requires an active committed generation, `:16825–16835`); add an explicitly non-persisting Step-9 preview path before running `propose` on live daily-driver state (`propose_release` at `:11234–11238, 11415, 11464` runs with `read_only=False` and persists store/nonce state).
2. **`U1` (Standalone `djbclark-ade` capsule canary in Tart VM — Prototype `Wave 4a` + verification gates):**
   - Prove the full capsule lifecycle in `deploy/darwin/state1-vm/state1_vm.py` on SIP-enabled macOS arm64 as an ordinary UID: compile-time destination/prefix collision proofs, signed dry-run, **VM root-baseline consent apply**, digest-verified CoW/copy staging (zero hardlinks), `managed-links.tsv` ledger, **defined uncommitted pre-activation auto-revert vs `tendcf_validate.py` committed `apply-user` boundary** tested under mid-activation fault/interruption without rewinding HWM, five fault-injection negative fixtures (`managed-links.tsv` corruption, broken/redirected link, occupied collision, wrong mode, staging digest mismatch), read-only `doctor` carrying the five-value display halt enum (`self-clearing | needs-reconverge | needs-owner | needs-release | integrity`), and separately signed `state: "absent"` tombstone removal.
   - Land **non-weakening check + `compiler/tendcf/verify_patch.py`** (`GPL-3.0-or-later`, reading `compute_authoritative_diff` and `analyze_diff_classes` from an isolated baseline snapshot outside the author's tree): enforce all four `V1`–`V4` gates fail-closed (`V1` positive parse/pinned schema/compile with positive coverage, `V2` base affirmatively reproduces target defect and candidate resolves it against an independent expected result so unchanged defective candidates fail, `V3` keyed finding multiset non-regression across all hosts plus non-weakening coverage/count/interlock/privilege checks, and `V4` canonical source + RFC 8785 Goal-File containment bound to exact previous approved host release and candidate Job A -> Job B handoff). Return 3-valued verdicts (`VERIFIED | FAILED | INCONCLUSIVE`), `<= 2` retries, and `L6` typed compiler error codes only.
   - Land a **pinned, derandomized `hypothesis` property suite** in `tests/` and `compiler/tests/` over v11 class derivation, R1 carve-outs, and RFC 8785 JCS canonicalization with an independent reference oracle.
3. **`U2` (Daily-driver non-root apply unlock):**
   - Unlock ONLY once every item in **§3.1 Normative U2 daily-driver unlock checklist** passes review, Rulings A and B are settled and implemented, VM integration rehearsal passes, the owner explicitly consents to one limited daily-driver non-root change, read-only `doctor` passes across reconvergence/restart, and clean removal is proved via a fresh signed `state: "absent"` release.

### 3.1 Normative U2 daily-driver unlock checklist and label glossary

All shortened `U2` references across `tendcf` and `fiefd` point here as the single authoritative gate (`N1`–`N6`, `E1`–`E11`, `L1`–`L6`, and authoring verifier `V1`–`V4`):

| ID | Normative U2 condition / definition (source of truth) |
| --- | --- |
| **N1** | Device-pinned config requires provisioned approval store and non-simulated independent rollback anchor (`tools/tendcf_validate.py:4204–4238`, `_StrictFileRollbackAnchor` at `:4330`; `TENDCF_ALLOW_SIMULATED_ANCHOR` refused on real hosts). |
| **N2** | Every daily-driver `U2` pilot approval enforces per-change `briefing_sha256` (`map §12` lines `1311–1322`), even for `ordinary` entries; general `schema/approval-record.schema.json:212` `ordinary` floor stays subject to operator ruling. |
| **N3** | External physical-presence `approve` boundary (`map §12` local per-change Touch ID per `Ruling A` — any ceremony without actual local Touch ID requires an explicit `map §12` operator amendment even on `v11` Ed25519 — with distinct owner vs build/release keys, isolated from agent sockets and ADE auto-approval UI). |
| **N4** | `Ruling B` anchor independence & recovery drills passed (offline/disappeared volume, stale witness after primary restore, interrupted write, replay, recovery). |
| **N5** | Uncommitted pre-activation transaction & auto-revert proven distinct from `tendcf_validate.py`'s committed `apply-user` HWM path under mid-activation fault and restart. |
| **N6** | Non-truncated diff & per-domain coverage display bound to nonce and release (`tools/tendcf_validate.py:10949–10951` `32`-hunk cap and `tools/v11_device_stage4.py:104–107, 2261–2279` `200`-line / `16 KiB` / `128 KiB` truncation limits fail closed on `U2`). |
| **E1** | Positive pilot allowlist over host, owner, destination, domains, and kinds (`artifact-tree`, `file`, `symlink`, `link-writer` for the single ADE capsule only; `service`, `interlock`, and `device-trust` excluded). |
| **E2** | Symlink target & managed-byte digest check across baseline and proposed goals (`tools/v11_contract.py` + compiler containment; refuse mutable live-checkout targets or silent target swaps). |
| **E3** | Coverage-retreat refusal (`comprehensive -> not-yet-migrated -> undeclared`, `deliberately-unmanaged`, silent entry deletion, or changed writer scope without signed `state: "absent"` tombstones). |
| **E4** | Standing-grant ban on the `U2` pilot and all synthesized/repaired proposals (per-change owner consent only). |
| **E5** | Presence-gated owner key custody per `Ruling A` (`approval-record.schema.json:434, 439` Ed25519 vs SE P-256 `sig_alg` schema decision; any non-Touch-ID ceremony requires an explicit `map §12` amendment even under Branch A1). |
| **E6** | Authenticated previous per-host baseline goal comparison at Job A/authoring (`release_job_a.py` + `release_pipeline.py`), independently recomputed on device. |
| **E7 / E8** | `U2` acceptance rule: foreign imported recipes are excluded and refused before evaluation. Phase-2 prerequisite before any later stage enables recipe imports: reviewed strict-release `D-b` verification at release entry before evaluation (never local `--human-ack` verdicts). |
| **E9** | Positive pilot destination allowlist plus operator ruling + two-frontier review on validator-held privileged home paths (`~/.config/gh`, `~/.aws`, `~/.npmrc`, `~/.gnupg`, `~/.cargo`, `~/AGENTS.md`, `~/CLAUDE.md`). |
| **E10** | Trusted human display fidelity: full relevant change shown without truncation/skipped sections and cryptographically bound to nonce + release. |
| **E11** | Pinned Nix executable, pinned recipe tree, clean allowlisted env (`plugins/frontends/nix/eval.py`), zero inherited secrets/network/caller `PATH`. |
| **L1 / L2** | Drift stays read-only (re-converge first); zero host values/secrets in public repos, telemetry, or model prompts; `adopt` waits for State 3 (private site, key names/structure default, `"host-originated, unreviewed"`, no `--allow-privileged`). |
| **L3 / L4** | Strict credential separation across proposing, release, and owner signing; zero self-approval, covered-signer use, or amplification on generated/repaired edits. |
| **L5 (`V1`–`V4`)** | Mandatory 4-gate authoring verifier (`V1` positive parse/schema/compile, `V2` target defect reproduction + independent fix oracle, `V3` keyed finding multiset non-regression + non-weakening, `V4` canonical baseline/candidate containment through Job A -> Job B); missing evidence yields `INCONCLUSIVE` and fails closed. |
| **L6** | Bounded typed compiler error codes and opaque identifiers only (zero raw stdout/stderr, private paths, or host secret bytes). |

### Phase 2 — Complete `tendcf` State 1 (`G8.1` Stages 3–8)

1. **Stages 3–5 (`nix2cf` & compiler/release hardening):** Implement Nix module options matching nix-darwin/NixOS (`B7`) for services, interlocks, and roles with YAML twins; wire sequence FSM Hypothesis tests (enrollment, duplicate delivery, reject, revoke, expiry, restart) and strict D-b CI boundary (`E7`/`E8`: immutable snapshot, CI-fixed reviewer family, fresh tree digest check, zero `--human-ack` bypass).
2. **Stage 6 (Android on `v12` under `D1`, or `v13+` if `Ruling A` Branch A2 uses `v12`):** Advance monotonically from `v11` (under `D1`'s `v11`-first-adoption clause) for Android `profile` (`owner | work | private` + `island | insular | none`) and `agent` id (unreachable -> `not_kept`, never DPC/MDM). Deliver Termux `tendcf-validate` + CFEngine, thin Kotlin `tendcf-agent`, native consent screen, and port `ShizukuTendCF` (`#26/#29/#30/#31/#44/#47`) into `frdminc/ShizukuPlus` before archiving `ShizukuTendCF`.
3. **Stage 7 (Peer actions & log archive):** Add Mac ADB recovery helper for `ShizukuPlus`, specify authenticated release-identity linkage across `release_decision`, `consent_decision`, and `promise_outcome` **before** enabling JSONL emitters, ship VM/device JSONL spools across disconnect/reconnect, and stand up rebuildable per-device + fleet SQLite indexes.
4. **Stage 8 (`map §9.12` safety score, TUI, initial `G8.3` CI rehearsal, `#137`):** Implement top-95 mechanical ceiling + non-weakening findings + explanation + graded highlighting + isolated AGPL-3.0-only Toad/Textual TUI (`Python >= 3.14` verified on Mac and Termux). Launch the initial clean-machine/public-doc-only CI rehearsal (B13 item 5), declare **State 1 (`G8.1`)**, and run [`#137`](https://github.com/frdminc/tendcf/issues/137) paper revision + CSPaper (citing Burgess `arXiv:2506.07756` strictly as conceptual lineage).

### Phase 3 — `fiefd` Consolidation (`Waves 1–3, 4b`) + State 2 Fleet/Toolchain/Platforms (`G8.2` Stages 9–14)

1. **`fiefd` Waves 1–3 & Wave 4b:**
   - **Wave 1 ([`fiefd#2`](https://github.com/frdminc/fiefd/issues/2), running now in parallel with Phases 1–2):** Land `aiuse#64/#66/#67/#68`, Ruling 7 MIT/SIPB split to `forgejo.mit.edu/djbclark/sipb-agent-skills`, narrowed `frdminc/ci-offload` (consumed by ADE, `sudo-secretspec` post-`#26` wiring, `ShizukuPlus`; `sudo-secretspec#26/#20/#22/#9` already complete), permissive `Apache-2.0` wire schemas (`append-ledger.v1`, `fleet-profile.v1`, `secretspec-manifest.v1`), `secretspec-sqlite` archive after commit-reachability check, and REUSE `LICENSE`/`LICENSES/`/SPDX prep across `fiefd` and `tendcf` (`tendcf` already has root GPLv3 `LICENSE`).
   - **Wave 2 ([`fiefd#3`](https://github.com/frdminc/fiefd/issues/3)):** Quiesce each source (quiet week for `tendcf`; optional `G8.1` wait gate tracked in `fiefd` `docs/06` row 16 as **Needs operator ruling**) and run `git filter-repo` in order: (1) Paseo plugins/runtime + `packages/fief-paseo-runtime/`, (2) `projects/tendcf/` (guarded by path-scoped human-review ruleset on `schema/`, `tools/`, `policy/` and `site.lock` subtree-digest pinning per D46(9d) + REUSE `LICENSES/`), (3) `projects/djbclark-ade/` (after multi-project ADE merge-gate/claims/window support).
   - **Wave 3 ([`fiefd#4`](https://github.com/frdminc/fiefd/issues/4)) & Wave 4b ([`fiefd#5`](https://github.com/frdminc/fiefd/issues/5)):** Populate `manifests/topology.toml`, `fiefd-pin/<date>` reachable tags, and cone-mode sparse profiles (`extensions.worktreeConfig`); re-run the Phase 1 ADE capsule from imported `projects/tendcf` + `projects/djbclark-ade` paths to close `fiefd#5`.
2. **`tendcf` State 2 (`map §13` Stages 9–14):**
   - **Stage 9:** Peer pull + `monitor` role (plain SQL diagnostic views over Stage 7 index once multi-device data exists; never drives enforcement).
   - **Stage 10 (`nix-darwin` Slices 4–5):** Serialize lock-binding schema bump (`v13+` if Branch A1 puts Android at `v12`, or `v14+` if Branch A2 bumps `v12`). Two-frontier-reviewed isolated builder attestation & exact-closure activation (`cf-execd` off, explicit D1 completion signoff), serial two-clone VM side-effect/rollback rehearsal under `#72`'s 2-VM cap separating unattested Homebrew casks, synthetic Karabiner rehearsal outside Nix store; live operator Macs remain inventory-only until explicit `map §14.1` enrollment.
   - **Toolchain (`#167`) & Stages 11–12:** Compiler-emitted digest-bound `mise.toml` + `mise.lock` with `mise install --locked`; extra-entry burn-down with deterministic `repair-propose` (re-converge first behind non-weakening check); optional spike-gated typed read-only defer-only interlock probes (never `when_context` variant selection); freeze new `ade_sched.py` OS backends **immediately** while migrating and retiring existing OS backends onto `tendcf` capsules domain-by-domain and retiring the legacy ops site suite.
   - **Stages 13–14 (Linux & Omarchy):** Debian server canary -> full ([`#153`](https://github.com/frdminc/tendcf/issues/153), ongoing [`#3`](https://github.com/frdminc/tendcf/issues/3) overlay); [`#164`](https://github.com/frdminc/tendcf/issues/164) Podman/Nix golden-state verification; [`#166`](https://github.com/frdminc/tendcf/issues/166) Arch/Omarchy + opportunistic non-intrusive `Try Omarchy` VM checks; NixOS gateway and operator fleet VPS passthrough.

### Phase 4 — State 3 (`G8.3` Stages 15–16), Redacted `adopt`, `fiefd` Wave 5, & `later` Backlog

1. **Stages 15–16:** Zero-admin installer and first-run TUF ceremony (`map §14.4`), replaceable `map §11` default advisor prompt (`map §14.3` red-team), public docs, `consented` tier, expanded `tendcf-Eval` CI deployability suite, and first unaided sustained adoption (`G8.3`).
2. **State-3 redacted `fiefd adopt`:** Separate verb targeting private site overlays only; emits key-names/structure by default (values only per explicit human pick after secret scan); carries `"host-originated, unreviewed"` briefing mark; never includes `--allow-privileged`; passes non-weakening V1–V4 and fresh owner consent.
3. **`fiefd` Wave 5 (`Queued Very Last`) & `tendcf` `later` backlog:** Click-through Copyright Assignment Agreement ([`frdminc/djbclark-ade#1191`](https://github.com/frdminc/djbclark-ade/issues/1191)) before relaxing `collaborators_only`; demand-driven `D16` ordering inference, `D46` out-of-tree plugin discovery, `G9` branch management, `#71`, `#72`, `#110`, `#111`, `#154`, and `#93` queued last.

## 4. Five-paper integration and explicit red lines

| Paper | Adopted now (`Phase 1` / `U1`–`U2`) | Adopted later (`Phase 2`–`4`) | Rejected permanently |
| --- | --- | --- | --- |
| **1. InfraFix (`GLITCH`)** | 5 hand-written canary fault fixtures in Tart VM (`U1`). | Deterministic `repair-propose` behind non-weakening check + disposable-VM snapshot oracle (`State 2`); redacted key-name `adopt` (`State 3`). | Any `GLITCH` IR/runtime/GPL-3.0 code copy; on-device SMT or `Z3`; live-host syscall tracing; `--allow-privileged` on `adopt`. |
| **3. DIaC + `ProTI`** | Pinned, derandomized `hypothesis` tests over class derivation, carve-out, and JCS with an independent oracle (`U1`). | Sequence FSM & Nix/YAML differential suites (`Phase 2`); optional spike-gated read-only defer-only interlock probes (`State 2+`). | Continuous reactive streams (`DIaC`); multi-branch `when_context` variant selection; unauthenticated network-trust sensors; Pulumi/`proti` JS code. |
| **4. Semantic Spacetime** | 5-value `doctor` display halt enum (`self-clearing \| needs-reconverge \| needs-owner \| needs-release \| integrity`). | Conceptual lineage in `#137` (`State 1`); plain SQL views over Stage 7 SQLite index (`State 2`). | `SSTorytime` Go/PostgreSQL daemon; $\gamma(3,4)$ generic triple tables; inline self-unblocking `candidate_remediation`; claiming graph theory proves consent design. |
| **5. IaCGen / `DPIaC-Eval`** | Nix-to-Job-A/Job-B pinned flow (`U0`); typed compiler-side error codes only (`L6`). | Initial B13 CI rehearsal (`State 1`) expanded to `tendcf-Eval` (`State 3`). | Live LLM retry loops against operator workstations; leaked host file/secret content in diagnostics; unverified validator bypasses. |
| **6. IaC-Guard-V** | Mandatory non-weakening baseline check in `tendcf`; 3-valued V1–V4 `verify_patch.py` (`<= 2` retries); never use covered signers on generated output (`U1`). | Advisory `map §9.12` mechanical penalties (by ruling, `Stage 8`); `V1`–`V4` advisor prompt (`State 3`). | Citing retracted 630-run Guard-V efficacy/cost metrics; downgrading Rule 3 frontier review for `tendcf` TCB code; weakening strict JSON in `ai_reviewer.py` / `approval_enforce.py`. |

## 5. Complete open tracker and deliverable allocation (26 pre-existing items)

Snapshot counts **26 pre-existing open GitHub items** (after `#173` merged at `c00a5ac1` on `2026-12-10`: `4` open `tendcf` PRs + `17` `tendcf` issues + `5` `fiefd` issues), explicitly excluding the plan-review PRs themselves (`tendcf#178` and `fiefd#8`).

### 5.1 Pre-existing open `frdminc/tendcf` pull requests (`4/4`; `#173` merged)

| PR | Head | Phase & Disposition |
| --- | --- | --- |
| [`#165`](https://github.com/frdminc/tendcf/pull/165) | `cf303b1c` | **Phase 0:** ADE correctness lint gate; split trust/validator hunks from lint/formatter churn, rebase after `#171`, review at required tier. |
| [`#170`](https://github.com/frdminc/tendcf/pull/170) | `f7d47e74` | **Phase 0:** Bump `overlay/fork.json` to `core bf78024be103` (`libntech e7f582f0`); refresh Mac CI/VM binary artifact after merge. |
| [`#171`](https://github.com/frdminc/tendcf/pull/171) | `7eea2851` | **Phase 0:** Enforce private per-run `--simulate-json` report placement at `run_converge`; closes `#169` on merge. |
| [`#172`](https://github.com/frdminc/tendcf/pull/172) | `c2129b68` | **Phase 0:** Global O4 docs-freeze retirement (`14-synthesis-and-rulings.md` + `AGENTS.md` summary / `docs/agents/review-rule-3.md`), needs rebase onto merged `#173` (`c00a5ac1`) and retargeting onto `docs/agents/review-rule-3.md` + root `AGENTS.md` summary; requires two frontier reviews + adversary. |
| *[`#173`](https://github.com/frdminc/tendcf/pull/173)* | *`c00a5ac1`* | ***Merged (Phase 0 done):** `<32 KiB` `AGENTS.md` split into `docs/agents/*`.* |

### 5.2 Open `frdminc/tendcf` issues (`17/17`)

| Issue | Phase | Ownership & Action |
| --- | --- | --- |
| [`#1`](https://github.com/frdminc/tendcf/issues/1) | Cross-phase | Architecture umbrella tracker; reconcile stale step table with `guide`, `map`, and this plan, and link unticketed Phase 1–2 deliverables below. |
| [`#2`](https://github.com/frdminc/tendcf/issues/2) | Cross-phase | Atomic single-host signed change process faster than multi-repo tag train; measure edit -> apply latency on Phase 1 capsule (`U1`/`U2`). |
| [`#3`](https://github.com/frdminc/tendcf/issues/3) | Cross-phase | Ongoing minimal `cfengine/core` + `libntech` patch overlay (`#170` in Phase 0; platform pin refreshes as needed). |
| [`#71`](https://github.com/frdminc/tendcf/issues/71) | Phase 4 (`later`) | Evidence-based overlay JSON-number decision; do not implicitly widen `overlay/` prematurely. |
| [`#72`](https://github.com/frdminc/tendcf/issues/72) | Phase 4 (`later`) | Revisit state-1 macOS VM CI runner / 2-VM cap; scripted Tart runs suffice for Phase 1–3 (serial two-clone rehearsal in Stage 10). |
| [`#93`](https://github.com/frdminc/tendcf/issues/93) | Phase 4 (`last`) | Galaxy Watch 6 Classic / Wear OS queued explicitly last after all primary platforms. |
| [`#98`](https://github.com/frdminc/tendcf/issues/98) | Phase 1 (`U0`) | Multi-site `~/tendcf-ops` (`tendcf-{private,public}-<site>`) pair-bound workspace selector and CLI flags; prove zero sibling-checkout build dependency in authoring/VM trees. |
| [`#110`](https://github.com/frdminc/tendcf/issues/110) | Phase 4 (`later`) | MIT CSAIL TIG / Puppet research and collaboration. |
| [`#111`](https://github.com/frdminc/tendcf/issues/111) | Phase 4 (`later`) | MIT CSAIL SigmaOS, Palimpzest, PL/SE synthesis research. |
| [`#137`](https://github.com/frdminc/tendcf/issues/137) | Phase 2 (after `Stage 8`) | Collect authoring/consent/device evidence during `U1`–`Stage 8`, revise manuscripts, render PDFs, and rerun CSPaper (`arXiv:2506.07756` cited as lineage). |
| [`#151`](https://github.com/frdminc/tendcf/issues/151) | Phase 0 / 1 | Open triage issue (5 Step-9 follow-ups): fix any reliance for `U2` pre-launch; complete doc precision, `FileRollbackAnchor.write()` private parent, 16 MiB compaction, per-nonce TTL, and DETACH zombie assertion in parallel. |
| [`#153`](https://github.com/frdminc/tendcf/issues/153) | Phase 3 (`Stage 13`) | Fix systemd `StartLimitBurst=5/10s` rapid repairs and Linux Obs 1 follow-ups before widening Linux enforcement. |
| [`#154`](https://github.com/frdminc/tendcf/issues/154) | Phase 4 (`later`) | Low-priority Windows target investigation (`CFEngine` vs native PowerShell DSC / WinGet / Intune). |
| [`#164`](https://github.com/frdminc/tendcf/issues/164) | Phase 3 (`Stage 13–14`) | Representative Podman & Nix golden-state verification (larger than Phase 1 `U0` Nix/YAML fixture). |
| [`#166`](https://github.com/frdminc/tendcf/issues/166) | Phase 3 (`Stage 14`) | Arch Linux / Omarchy support + opportunistic non-intrusive `Try Omarchy` VM checks (distinct from `fiefd#6`). |
| [`#167`](https://github.com/frdminc/tendcf/issues/167) | Phase 3 (`State 2`) | Toolchain domain: compiler-emitted digest-bound `mise.toml` + `mise.lock` with `mise install --locked`; preserve CFEngine host baseline ownership. |
| [`#169`](https://github.com/frdminc/tendcf/issues/169) | Phase 0 | Caller-side `--simulate-json` report privacy; closed on merge of `#171`. |

### 5.3 Open `frdminc/fiefd` issues (`5/5`) and unticketed Phase 1–2 deliverables

| Issue | Phase | Ownership & Adjustments |
| --- | --- | --- |
| [`#2`](https://github.com/frdminc/fiefd/issues/2) | Phase 1–3 (`Wave 1`) | Runs in parallel with Phases 1–2. Mark PyPI `frdminc` OIDC (`aiuse` `5.10.0`), `frdminc/djbclark-ade` transfer, `sudo-secretspec#26/#20/#22/#9`, and `tendcf#168` **Done**; finish `aiuse#64/#66/#67/#68`, `ci-offload` (+ `sudo-secretspec` wiring), 3 wire schemas (`append-ledger.v1`, `fleet-profile.v1`, `secretspec-manifest.v1`), `ShizukuTendCF#26/#29/#30/#31/#44/#47` -> `ShizukuPlus` + `secretspec-sqlite` archives, Ruling 7 MIT/SIPB split, `tendcf#98`, and REUSE/`LICENSE`/SPDX prep before runtime code. |
| [`#3`](https://github.com/frdminc/fiefd/issues/3) | Phase 3 (`Wave 2`) | `git filter-repo` Ring 1 imports in quiesced order (`paseo` plugins, `tendcf` with path-scoped ruleset + `site.lock` subtree pin + REUSE `LICENSES/`, `djbclark-ade` last after multi-project ADE updates); optional `G8.1` gate tracked in `fiefd/docs/06` row 16. |
| [`#4`](https://github.com/frdminc/fiefd/issues/4) | Phase 3 (`Wave 3`) | `manifests/topology.toml`, `fiefd-pin/<date>` reachable tags, sparse worktree profiles, channel rules, zero Ring 3 gitlinks. |
| [`#5`](https://github.com/frdminc/fiefd/issues/5) | Phase 1 (`U1`) -> Phase 3 (`Wave 4b`) | Build & prove standalone `U1` ADE capsule canary (`Wave 4a`) using VM root-baseline consent (Tart lacks Touch ID hardware), followed by separately gated `U2`; formally close `#5` only after Wave 3 via `Wave 4b` post-import verification (unless amended earlier). |
| [`#6`](https://github.com/frdminc/fiefd/issues/6) | Cross-phase | Omarchy-for-the-fleet product direction across profiles, channels, `fiefd doctor` halt classes, and recovery without VMs/MDM/dashboards before State 1 canary. |

Unticketed deliverables from Phases 1–2 (non-persisting Step-9 preview path, production owner ceremony, independent anchor backend/recovery, Nix-to-Job-A/Job-B artifact signing path, uncommitted pre-activation transaction + auto-revert, `verify_patch.py` + non-weakening gate, pinned Hypothesis contracts, Stage 6 `v12`/`v13+` schema bump, authenticated release-identity event join, Stage 8 AGPL-3.0 TUI/B13 rehearsal, and pre-Wave-2 REUSE/SPDX headers) must be filed or tracked explicitly under `tendcf#1` and `fiefd#5` as execution begins.
