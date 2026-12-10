# Master implementation plan and staging (`tendcf`, `nix2cf`, `fiefd`)

Date: 2026-12-10. Trackers: [frdminc/tendcf#1](https://github.com/frdminc/tendcf/issues/1), [frdminc/fiefd#2](https://github.com/frdminc/fiefd/issues/2)–[#6](https://github.com/frdminc/fiefd/issues/6).

**Status and authority.** This document unifies execution staging across `frdminc/tendcf` (including folded `nix2cf` in `compiler/` and `plugins/frontends/nix/`) and `frdminc/fiefd` in response to the `2026-12-10` operator directive (*"I want to incorporate your recommendations here... Try to get to a usable state as quickly as possible, and then staged rollout of new features"*), incorporating accepted patterns from the non-binding [five-paper IaC synthesis](iac-papers-research-report-2026-12-10.md) and dual frontier planning consults (`codex/gpt-6.2-astra` `5e53dc3e` and `claude/claude-mythos-5-2` `8ccb1449`). Existing operator rulings, [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (`map`), and [`tendcf-architecture-guide.md`](../paper/tendcf-architecture-guide.md) (`guide`) govern on conflict. Items marked **Needs operator ruling** require an explicit ruling before shipping.

## 1. Verified baseline (2026-12-10)

| Component | State on 2026-12-10 | Source of truth |
| --- | --- | --- |
| `frdminc/tendcf` `master` | Merged through `c2ecaeba`: Schema `v11` (`artifact-tree`, `file`, `symlink`, `link-writer`), `tools/approval_enforce.py` (Step 9 + v7–v11 standing grants), `tools/v11_device_stage4.py` (`run_v11_doctor`), `tools/audit_log.py` (`#119`, emitters unscheduled; no SQLite index yet), `tools/tuf_release.py`, restricted `plugins/frontends/nix/eval.py`, Dec 3 green Tart 27.2 `v11` VM canary, `darwin_target.py` + `darwin_drift.py` (`nix-darwin` Slices 1–3), research synthesis `#177`. | `schema/goal-file.schema.json`, `deploy/darwin/state1-vm/README.md` |
| `frdminc/nix2cf` | Archived (`isArchived: true`, commit `572b0b7`). Code merged into `tendcf` `compiler/` (`tendcf compile`) and `plugins/frontends/nix/`. Active `compiler/examples/site/site.nix` has no module system yet. | `docs/architecture/plugin-layout.md`, `nix2cf/README.md` |
| `frdminc/fiefd` `main` | Wave 0 plans & hygiene CI at `56cc8e8e`; zero runtime code, zero `LICENSE`/`LICENSES/`/`REUSE.toml`, zero SPDX headers in either repo. Prerequisites `tendcf#168`, `frdminc/aiuse` `5.10.0` PyPI OIDC + tap, and `frdminc/djbclark-ade` transfer are complete. | `fiefd/docs/02`–`06`, `fiefd#2` |

**Critical constraints discovered during planning verification:**

- **Schema monotonicity:** `approval_enforce.py` (`AGENTS.md` Issue 76 Item 15) rejects `new <= old` versions. Because `v11` is already shipped on `master`, Stage 6 Android (`profile` + `agent` id, historically reserved `v10`) must move to **`v12+`**, and later `nix-darwin` Slice 4 lock binding must serialize onto **`v13+`** (if Android ships `v12` first).
- **Daily-driver prerequisites have zero production code today:** `map §12` (`2026-12-03` erratum) authorizes daily-driver non-root Schema `v11` apply only behind (1) a Touch ID per-change ceremony binding `briefing_sha256` and (2) an independent off-filesystem rollback anchor. Today, the Tart canary uses ephemeral host OpenSSL keys plus `TENDCF_ALLOW_SIMULATED_ANCHOR=1`, `apply-user` proceeds without consent/store when unconfigured (`tools/tendcf_validate.py:16699–16735`), `briefing_sha256` is optional for `ordinary` records, hunk displays truncate at 32 lines / 128 KiB (`tools/v11_device_stage4.py:2261–2279`), only `file`/`in-memory` anchors exist, and pre-activation auto-revert is unimplemented.
- **Same-UID threat boundary:** Per `fiefd` `docs/04`, same-UID user-scope convergence defends against accidental edits and non-privileged proposer overreach, not a hostile process already running as the user's own UID.

## 2. Open operator rulings needed for Phase 1 (`U2`) and later

1. **Ruling A (owner key custody, after Day-1 spike):** Apple's documented Secure Enclave signing interface uses P-256 rather than Ed25519 (`tools/approval_enforce.py` validates Ed25519). Spike a Secure-Enclave-wrapped Ed25519 helper vs hardware token touch vs `sudo-ask` path before choosing between wrapped Ed25519 (no validator signature change) and a P-256 `sig_alg` schema bump (design-ruling tier).
2. **Ruling B (independent rollback anchor semantics, after spike):** Clarify whether a physical second APFS volume (`st_dev` check plus refusing `TENDCF_ALLOW_SIMULATED_ANCHOR`) satisfies `map §12`'s user-scope requirement via an erratum or whether a new trust-root backend is built.
3. **Home privilege list (`E9`) and `ordinary` briefing floor (`N2`) before `U2`:** Decide whether `~/.config/gh`, `~/.aws`, `~/.npmrc`, `~/.gnupg`, `~/.cargo`, and agent instruction files (`~/AGENTS.md`, `~/CLAUDE.md`, covered in the first ADE capsule) require validator-held privileged status and per-change `briefing_sha256` on all classes on the daily-driver Mac before `U2` apply (`E9` privilege scope takes two frontier reviews).
4. **Formal early credit for `fiefd#5` (`Wave 4a` vs `Wave 4b`):** `fiefd#5` literally depends on Waves 1–3. Unless amended, execute standalone canary work immediately (`U1` / prototype Wave 4a) without marking `fiefd#5` closed until post-Wave-3 imported paths pass (`Wave 4b`).
5. **Stage 8 `map §9.12` Q7 & score penalties:** Resolve per-reviewer vs aggregate 30-point AI deduction and any mechanical non-weakening penalty weights at the schema design review.

## 3. Master five-phase staging

```text
Phase 0 (parallel non-blocking queue drain)
   ├── #170 (fork pin) -> #172 (retire O4) <-> #173 (<32 KiB AGENTS.md split) -> #171 (closes #169) -> split #165
   └── #151 (5-item triage in parallel)
        │
Phase 1 (fastest usable Mac user scope; decoupled from fiefd Wave 2-3 subtree moves)
   ├── U0 (immediate): daily-driver read-only propose/doctor + #98 site selector + Nix-to-Job-A path + Day-1 Touch-ID/anchor spike
   ├── U1 (canary VM): standalone djbclark-ade hook/symlink capsule in Tart VM (uncommitted pre-activation auto-revert,
   │                   5 fault-injection negative fixtures, 5-value doctor halt enum) + verify_patch.py + pinned Hypothesis target
   └── U2 (daily-driver apply unlock): N1-N6/E1-E11/L1-L6 pilot closures + Rulings A & B -> non-root Schema v11 user apply
        │                                 (Root launchd stays VM-only; NOT a "State 1.5")
Phase 2 (complete State 1 / G8.1)
   └── map §13 Stages 3-8: full nix2cf module options -> Android v12 (Termux + Kotlin + ShizukuPlus) -> Stage 7 event-joined log archive
       -> Stage 8 score & AGPL-3.0 TUI -> initial B13 CI rehearsal -> #137 paper & CSPaper
        │
Phase 3 (State 2 / G8.2 + fiefd consolidation Waves 1-3 & 4b)
   ├── fiefd Wave 1 (#2) -> Wave 2 (#3 filter-repo + REUSE + rulesets) -> Wave 3 (#4 topology + sparse profiles) -> Wave 4b (#5 close)
   └── map §13 Stages 9-14: peer pull + monitor -> nix-darwin Slices 4-5 (v13+) -> #167 mise -> ade_sched freeze & ~/ops retire
       -> #153/#164/#166 Linux & Omarchy -> NixOS passthrough
        │
Phase 4 (State 3 / G8.3 & later backlog)
   └── map §13 Stages 15-16 (TUF ceremony + default advisor + tendcf-Eval) -> redacted adopt -> Wave 5 CAA -> later backlog (#93 last)
```

### Phase 0 — Drain in-flight queue (parallel; does not gate Phase 1 engineering)

Order PRs by merge conflict surface and review-slot cost while starting Phase 1 `U0` and the Ruling A/B spike immediately:

1. [`#170`](https://github.com/frdminc/tendcf/pull/170) (`overlay/fork.json` repin to `core bf78024be103` / `libntech e7f582f0`); refresh matching Mac fork artifacts before claiming runs against it.
2. [`#172`](https://github.com/frdminc/tendcf/pull/172) (retire O4 globally, two frontier reviews + adversary) then rebase [`#173`](https://github.com/frdminc/tendcf/pull/173) (`AGENTS.md` `<32 KiB` split into `docs/agents/*`), preserving `#172`'s donor hunks and verifying `<32,768` bytes cumulative from root to `compiler/`.
3. [`#171`](https://github.com/frdminc/tendcf/pull/171) (`--simulate-json` private per-run directory, closing [`#169`](https://github.com/frdminc/tendcf/issues/169)).
4. Split [`#165`](https://github.com/frdminc/tendcf/pull/165) under O2 limit (c): separate `tools/tendcf_validate.py`, `tools/v11_device_stage4.py`, and `compiler/tendcf/trust_root.py` edits from formatter/lint churn, rebase on `#171`, and review on the appropriate tier.
5. Triage [`#151`](https://github.com/frdminc/tendcf/issues/151) (five items): fix any production anchor/expiry path relied upon by `U2` ahead of launch; steward simulation/test items in parallel.

### Phase 1 — Fastest path to usable daily-driver macOS user scope (`U0 -> U1 -> U2`)

`U0 -> U1 -> U2` decouples first usable macOS non-root management from Android delivery and `fiefd` Wave 2–3 subtree moves. Under `map §13` Stage 8 (`"there is no 'state 1.5'"`), Phase 1 delivers the `map §12` (`2026-12-03`) user-scope unlock and standalone capsule canary; State 1 (`G8.1`) is declared only at Phase 2 Stage 8.

1. **`U0` (Observe on daily driver, Nix-to-Job-A path, Day-1 spikes):**
   - Begin the Ruling A (`age-plugin-se` / SE-wrapped Ed25519 vs hardware token vs `sudo-ask`) and Ruling B (second volume vs backend) spikes immediately as unprivileged spike-lane branches on non-production devices.
   - Establish one single-writer ADE hook/symlink unit (`#98` minimal explicit private/public site selector, release-proven outside Git checkouts, no sibling-checkout build dependency, imperative installer releasing destination ownership).
   - Connect restricted `plugins/frontends/nix/eval.py` cleanly to `compiler/tendcf/release_job_a.py` Job A/B artifact signing with pinned binary paths and clean allowlisted env (`E11`), verifying byte parity with YAML fixtures and double convergence.
   - Daily-driver utility unlocked immediately: read-only `propose` and `doctor` against live macOS home state (`map §12` lines 1323–1324).
2. **`U1` (Standalone `djbclark-ade` capsule canary in Tart VM + verification gates):**
   - Prove the full capsule lifecycle in `deploy/darwin/state1-vm/state1_vm.py` on SIP-enabled macOS arm64 as an ordinary UID: compile-time destination/prefix collision proofs, digest-verified CoW/copy staging (zero hardlinks), `managed-links.tsv` ledger, **defined uncommitted pre-activation auto-revert vs `tendcf_validate.py` committed `apply-user` boundary** tested under mid-activation fault/interruption without rewinding HWM, five fault-injection negative fixtures (`managed-links.tsv` corruption, broken/redirected link, occupied collision, wrong mode, staging digest mismatch), read-only `doctor` carrying the five-value display halt enum (`self-clearing | needs-reconverge | needs-owner | needs-release | integrity`), and separately signed `state: "absent"` tombstone removal.
   - Land **non-weakening check + `compiler/tendcf/verify_patch.py`** (`GPL-3.0-or-later`, reading `compute_authoritative_diff` and `analyze_diff_classes` from a read-only baseline commit outside the author's tree): refuse coverage retreats (`comprehensive -> not-yet-migrated -> undeclared`), dropped managed identities without tombstones, dropped digest-bound counts, `file -> symlink` / `dev_path` downgrades, dropped interlocks/tombstones, undeclared privileged hunks, and edits outside allowlisted site-model files. Enforce 3-valued verdicts (`VERIFIED | FAILED | INCONCLUSIVE`), `<= 2` retries, and typed compiler error codes only (`L6`, zero leaked host content/secrets).
   - Land a **pinned, derandomized `hypothesis` property suite** in `tests/` and `compiler/tests/` over v11 class derivation, R1 carve-outs, and RFC 8785 JCS canonicalization with an independent reference oracle.
3. **`U2` (Daily-driver non-root Schema `v11` apply unlock):**
   - Implement Rulings A and B and close `N1–N6`, `E1–E11`, `L1–L6` for the pilot: device-config pin requiring provisioned store + non-simulated anchor + per-change owner record (`N1`/`N2`/`E2`/`E3`); external `approve` presence tool (`N3`/`E5`/`L3`, never auto-approved by ADE UI, banning covered-signer/standing grants on the pilot or any generated/repaired output `E4`/`L4`); complete non-truncated diff & per-domain coverage display (`N6`/`E10`); positive pilot allowlist excluding `service`/`interlock`/`device-trust` (`E1`) and imported recipe trees (`E7`/`E8`); expanded `E9` home floor where ruled.
   - Rehearse integrated path in VM, obtain explicit owner consent for one limited daily-driver non-root change, verify read-only `doctor` after reconvergence/restart, and verify clean removal via a fresh signed `state: "absent"` release.

### Phase 2 — Complete `tendcf` State 1 (`G8.1` Stages 3–8)

1. **Stages 3–5 (`nix2cf` & compiler/release hardening):** Implement Nix module options matching nix-darwin/NixOS (`B7`) for services, interlocks, and roles with YAML twins; wire sequence FSM Hypothesis tests (enrollment, duplicate delivery, reject, revoke, expiry, restart) and strict D-b CI boundary (`E7`/`E8`: immutable snapshot, CI-fixed reviewer family, fresh tree digest check, zero `--human-ack` bypass).
2. **Stage 6 (Android on Schema `v12`):** Bump monotonically `v11 -> v12` for Android `profile` (`owner | work | private` + `island | insular | none`) and `agent` id (unreachable -> `not_kept`, never DPC/MDM). Deliver Termux `tendcf-validate` + CFEngine, thin Kotlin `tendcf-agent`, native consent screen, and port `ShizukuTendCF` (`#26/#29/#30/#31/#44/#47`) into `frdminc/ShizukuPlus` before archiving `ShizukuTendCF`.
3. **Stage 7 (Peer actions & log archive):** Add Mac ADB recovery helper for `ShizukuPlus`, specify authenticated release-identity linkage across `release_decision`, `consent_decision`, and `promise_outcome` **before** enabling JSONL emitters, ship VM/device JSONL spools across disconnect/reconnect, and stand up rebuildable per-device + fleet SQLite indexes.
4. **Stage 8 (`map §9.12` safety score, TUI, initial `G8.3` CI rehearsal, `#137`):** Implement top-95 mechanical ceiling + non-weakening findings + explanation + graded highlighting + isolated AGPL-3.0-only Toad/Textual TUI (`Python >= 3.14` verified on Mac and Termux). Launch the initial clean-machine/public-doc-only CI rehearsal (B13 item 5), declare **State 1 (`G8.1`)**, and run [`#137`](https://github.com/frdminc/tendcf/issues/137) paper revision + CSPaper (citing Burgess `arXiv:2506.07756` strictly as conceptual lineage).

### Phase 3 — `fiefd` Consolidation (`Waves 1–3, 4b`) + State 2 Fleet/Toolchain/Platforms (`G8.2` Stages 9–14)

1. **`fiefd` Waves 1–3 & Wave 4b:**
   - **Wave 1 ([`fiefd#2`](https://github.com/frdminc/fiefd/issues/2)):** Land `aiuse#64/#66/#67/#68`, Ruling 7 MIT/SIPB split to `forgejo.mit.edu/djbclark/sipb-agent-skills`, narrowed `frdminc/ci-offload` (consumed by ADE, `sudo-secretspec#26`, `ShizukuPlus`), permissive `Apache-2.0` wire schemas (`append-ledger.v1`, `fleet-profile.v1`, `secretspec-manifest.v1`), `secretspec-sqlite` archive after commit-reachability check, root license/SPDX prep across `fiefd` and `tendcf`.
   - **Wave 2 ([`fiefd#3`](https://github.com/frdminc/fiefd/issues/3)):** Quiesce each source (quiet week for `tendcf`) and run `git filter-repo` in order: (1) Paseo plugins/runtime + `packages/fief-paseo-runtime/`, (2) `projects/tendcf/` (guarded by path-scoped human-review ruleset on `schema/`, `tools/`, `policy/` and `site.lock` subtree-digest pinning per D46(9d) + REUSE `LICENSES/`), (3) `projects/djbclark-ade/` (after multi-project ADE merge-gate/claims/window support).
   - **Wave 3 ([`fiefd#4`](https://github.com/frdminc/fiefd/issues/4)) & Wave 4b ([`fiefd#5`](https://github.com/frdminc/fiefd/issues/5)):** Populate `manifests/topology.toml`, `fiefd-pin/<date>` reachable tags, and cone-mode sparse profiles (`extensions.worktreeConfig`); re-run the Phase 1 ADE capsule from imported `projects/tendcf` + `projects/djbclark-ade` paths to close `fiefd#5`.
2. **`tendcf` State 2 (`map §13` Stages 9–14):**
   - **Stage 9:** Peer pull + `monitor` role (plain SQL diagnostic views over Stage 7 index once multi-device data exists; never drives enforcement).
   - **Stage 10 (`nix-darwin` Slices 4–5):** Serialize lock-binding schema bump (`v13+` if Android took `v12`). Two-frontier-reviewed isolated builder attestation & exact-closure activation (`cf-execd` off, explicit D1 completion signoff), serial two-clone VM side-effect/rollback rehearsal under `#72`'s 2-VM cap separating unattested Homebrew casks, synthetic Karabiner rehearsal outside Nix store; live operator Macs remain inventory-only until explicit `map §14.1` enrollment.
   - **Toolchain (`#167`) & Stages 11–12:** Compiler-emitted digest-bound `mise.toml` + `mise.lock` with `mise install --locked`; extra-entry burn-down with deterministic `repair-propose` (re-converge first behind non-weakening check); optional spike-gated typed read-only defer-only interlock probes (never `when_context` variant selection); freeze `ade_sched.py` OS backends onto `tendcf` capsules; migrate domain-by-domain and retire `~/ops` (`stayturgid`).
   - **Stages 13–14 (Linux & Omarchy):** Debian server canary -> full ([`#153`](https://github.com/frdminc/tendcf/issues/153), ongoing [`#3`](https://github.com/frdminc/tendcf/issues/3) overlay); [`#164`](https://github.com/frdminc/tendcf/issues/164) Podman/Nix golden-state verification; [`#166`](https://github.com/frdminc/tendcf/issues/166) Arch/Omarchy + opportunistic `Try Omarchy` VM checks; NixOS passthrough (`get.sipb.cloud` -> `vps-primary`).

### Phase 4 — State 3 (`G8.3` Stages 15–16), Redacted `adopt`, `fiefd` Wave 5, & `later` Backlog

1. **Stages 15–16:** Zero-admin installer and first-run TUF ceremony (`map §14.4`), replaceable `map §11` default advisor prompt (`map §14.3` red-team), public docs, `consented` tier, expanded `tendcf-Eval` CI deployability suite, and first unaided sustained adoption (`G8.3`).
2. **State-3 redacted `fiefd adopt`:** Separate verb targeting private site overlays only; emits key-names/structure by default (values only per explicit human pick after secret scan); carries `"host-originated, unreviewed"` briefing mark; never includes `--allow-privileged`; passes non-weakening V1–V4 and fresh owner consent.
3. **`fiefd` Wave 5 & `tendcf` `later` backlog:** Click-through Copyright Assignment Agreement (`djbclark/djbclark-ade#1191` / canonical `frdminc/djbclark-ade#1191`) before relaxing `collaborators_only`; demand-driven `D16` ordering inference, `D46` out-of-tree plugin discovery, `G9` branch management, `#71`, `#72`, `#110`, `#111`, `#154`, and `#93` queued last.

## 4. Five-paper integration and explicit red lines

| Paper | Adopted now (`Phase 1` / `U1`–`U2`) | Adopted later (`Phase 2`–`4`) | Rejected permanently |
| --- | --- | --- | --- |
| **1. InfraFix (`GLITCH`)** | 5 hand-written canary fault fixtures in Tart VM (`U1`). | Deterministic `repair-propose` behind non-weakening check + disposable-VM snapshot oracle (`State 2`); redacted key-name `adopt` (`State 3`). | Any `GLITCH` IR/runtime/GPL-3.0 code copy; on-device SMT or `Z3`; live-host syscall tracing; `--allow-privileged` on `adopt`. |
| **3. DIaC + `ProTI`** | Pinned, derandomized `hypothesis` tests over class derivation, carve-out, and JCS with an independent oracle (`U1`). | Sequence FSM & Nix/YAML differential suites (`Phase 2`); optional spike-gated read-only defer-only interlock probes (`State 2+`). | Continuous reactive streams (`DIaC`); multi-branch `when_context` variant selection; unauthenticated network-trust sensors; Pulumi/`proti` JS code. |
| **4. Semantic Spacetime** | 5-value `doctor` display halt enum (`self-clearing \| needs-reconverge \| needs-owner \| needs-release \| integrity`). | Conceptual lineage in `#137` (`State 1`); plain SQL views over Stage 7 SQLite index (`State 2`). | `SSTorytime` Go/PostgreSQL daemon; $\gamma(3,4)$ generic triple tables; inline self-unblocking `candidate_remediation`; claiming graph theory proves consent design. |
| **5. IaCGen / `DPIaC-Eval`** | Nix-to-Job-A pinned flow (`U0`); typed compiler-side error codes only (`L6`). | Initial B13 CI rehearsal (`State 1`) expanded to `tendcf-Eval` (`State 3`). | Live LLM retry loops against operator workstations; leaked host file/secret content in diagnostics; unverified validator bypasses. |
| **6. IaC-Guard-V** | Mandatory non-weakening baseline check in `tendcf`; 3-valued `verify_patch.py` (`<= 2` retries); never use covered signers on generated output (`U1`). | Advisory `map §9.12` mechanical penalties (by ruling, `Stage 8`); `V1`–`V4` advisor prompt (`State 3`). | Citing retracted 630-run Guard-V efficacy/cost metrics; downgrading Rule 3 frontier review for `tendcf` TCB code; weakening strict JSON in `ai_reviewer.py` / `approval_enforce.py`. |

## 5. Complete open tracker and deliverable allocation (all 27 open GitHub items)

### 5.1 Open `frdminc/tendcf` pull requests (`5/5`)

| PR | Head | Phase & Disposition |
| --- | --- | --- |
| [`#165`](https://github.com/frdminc/tendcf/pull/165) | `cf303b1c` | **Phase 0:** ADE correctness lint gate; split trust/validator hunks from lint/formatter churn, rebase after `#171`, review at required tier. |
| [`#170`](https://github.com/frdminc/tendcf/pull/170) | `f7d47e74` | **Phase 0:** Bump `overlay/fork.json` to `core bf78024be103` (`libntech e7f582f0`); refresh Mac CI/VM binary artifact after merge. |
| [`#171`](https://github.com/frdminc/tendcf/pull/171) | `7eea2851` | **Phase 0:** Enforce private per-run `--simulate-json` report placement at `run_converge`; closes `#169` on merge. |
| [`#172`](https://github.com/frdminc/tendcf/pull/172) | `c2129b68` | **Phase 0:** Global O4 docs-freeze retirement (`AGENTS.md` + `14-synthesis-and-rulings.md`); requires two frontier reviews + adversary. Land ahead of `#173` (or coordinate rebase). |
| [`#173`](https://github.com/frdminc/tendcf/pull/173) | `061093c5` | **Phase 0:** Split `AGENTS.md` (`<32 KiB`) into `docs/agents/*`; rebase with `#172` and re-measure root + `compiler/AGENTS.md` cumulative bytes. |

### 5.2 Open `frdminc/tendcf` issues (`17/17`)

| Issue | Phase | Ownership & Action |
| --- | --- | --- |
| [`#1`](https://github.com/frdminc/tendcf/issues/1) | Cross-phase | Architecture umbrella tracker; reconcile stale step table with `guide`, `map`, and this plan, and link unticketed Phase 1–2 deliverables below. |
| [`#2`](https://github.com/frdminc/tendcf/issues/2) | Cross-phase | Atomic single-host signed change process faster than multi-repo tag train; measure edit -> apply latency on Phase 1 capsule (`U1`/`U2`). |
| [`#3`](https://github.com/frdminc/tendcf/issues/3) | Cross-phase | Ongoing minimal `cfengine/core` + `libntech` patch overlay (`#170` in Phase 0; platform pin refreshes as needed). |
| [`#71`](https://github.com/frdminc/tendcf/issues/71) | Phase 4 (`later`) | Evidence-based overlay JSON-number decision; do not implicitly widen `overlay/` prematurely. |
| [`#72`](https://github.com/frdminc/tendcf/issues/72) | Phase 4 (`later`) | Revisit state-1 macOS VM CI runner / 2-VM cap; scripted Tart runs suffice for Phase 1–3 (serial two-clone rehearsal in Stage 10). |
| [`#93`](https://github.com/frdminc/tendcf/issues/93) | Phase 4 (`last`) | Galaxy Watch 6 Classic / Wear OS queued explicitly last after all primary platforms. |
| [`#98`](https://github.com/frdminc/tendcf/issues/98) | Phase 1 (`U0`) | Multi-site `~/tendcf-ops` (`tendcf-{private,public}-<site>`) pair-bound workspace selector and CLI flags; prove zero sibling-checkout build dependency. |
| [`#110`](https://github.com/frdminc/tendcf/issues/110) | Phase 4 (`later`) | MIT CSAIL TIG / Puppet research and collaboration. |
| [`#111`](https://github.com/frdminc/tendcf/issues/111) | Phase 4 (`later`) | MIT CSAIL SigmaOS, Palimpzest, PL/SE synthesis research. |
| [`#137`](https://github.com/frdminc/tendcf/issues/137) | Phase 2 (after `Stage 8`) | Collect authoring/consent/device evidence during `U1`–`Stage 8`, revise manuscripts, render PDFs, and rerun CSPaper (`arXiv:2506.07756` cited as lineage). |
| [`#151`](https://github.com/frdminc/tendcf/issues/151) | Phase 0 / 1 | Triage 5 Step-9 follow-ups: fix any reliance for `U2` pre-launch; complete doc precision, `FileRollbackAnchor.write()` private parent, 16 MiB compaction, per-nonce TTL, and DETACH zombie assertion in parallel. |
| [`#153`](https://github.com/frdminc/tendcf/issues/153) | Phase 3 (`Stage 13`) | Fix systemd `StartLimitBurst=5/10s` rapid repairs and Linux Obs 1 follow-ups before widening Linux enforcement. |
| [`#154`](https://github.com/frdminc/tendcf/issues/154) | Phase 4 (`later`) | Low-priority Windows target investigation (`CFEngine` vs native PowerShell DSC / WinGet / Intune). |
| [`#164`](https://github.com/frdminc/tendcf/issues/164) | Phase 3 (`Stage 13–14`) | Representative Podman & Nix golden-state verification (larger than Phase 1 `U0` Nix/YAML fixture). |
| [`#166`](https://github.com/frdminc/tendcf/issues/166) | Phase 3 (`Stage 14`) | Arch Linux / Omarchy support + opportunistic non-intrusive `Try Omarchy` VM checks (distinct from `fiefd#6`). |
| [`#167`](https://github.com/frdminc/tendcf/issues/167) | Phase 3 (`State 2`) | Toolchain domain: compiler-emitted digest-bound `mise.toml` + `mise.lock` with `mise install --locked`; preserve CFEngine host baseline ownership. |
| [`#169`](https://github.com/frdminc/tendcf/issues/169) | Phase 0 | Caller-side `--simulate-json` report privacy; closed on merge of `#171`. |

### 5.3 Open `frdminc/fiefd` issues (`5/5`) and unticketed Phase 1–2 deliverables

| Issue | Phase | Ownership & Adjustments |
| --- | --- | --- |
| [`#2`](https://github.com/frdminc/fiefd/issues/2) | Phase 3 (`Wave 1`) | Run in parallel with Phase 1–2. Drop already-completed PyPI `frdminc` OIDC (`aiuse` `5.10.0`), `frdminc/djbclark-ade` org transfer, and `tendcf#168`; keep `aiuse#64/#66/#67/#68`, `ci-offload`, 3 wire schemas (`append-ledger.v1`, `fleet-profile.v1`, `secretspec-manifest.v1`), `ShizukuTendCF#26/#29/#30/#31/#44/#47` -> `ShizukuPlus` + `secretspec-sqlite` archives, Ruling 7 MIT/SIPB split, `tendcf#98`, and license/SPDX prep. |
| [`#3`](https://github.com/frdminc/fiefd/issues/3) | Phase 3 (`Wave 2`) | `git filter-repo` Ring 1 imports in quiesced order (`paseo` plugins, `tendcf` with path-scoped ruleset + `site.lock` subtree pin + REUSE `LICENSES/`, `djbclark-ade` last after multi-project ADE updates). |
| [`#4`](https://github.com/frdminc/fiefd/issues/4) | Phase 3 (`Wave 3`) | `manifests/topology.toml`, `fiefd-pin/<date>` reachable tags, sparse worktree profiles, channel rules, zero Ring 3 gitlinks. |
| [`#5`](https://github.com/frdminc/fiefd/issues/5) | Phase 1 (`U1`) -> Phase 3 (`Wave 4b`) | Build & prove standalone ADE capsule canary in Phase 1 `U1` using VM root-baseline consent (Tart lacks Touch ID hardware); formally close `#5` only after Wave 3 via `Wave 4b` post-import verification (unless operator amends `#5` earlier). |
| [`#6`](https://github.com/frdminc/fiefd/issues/6) | Cross-phase | Omarchy-for-the-fleet product direction across profiles, channels, `fiefd doctor` halt classes, and recovery without VMs/MDM/dashboards before State 1 canary. |

Unticketed deliverables from Phases 1–2 (production owner ceremony, independent anchor backend/recovery, Nix-to-Job-A artifact path, uncommitted pre-activation transaction + auto-revert, `verify_patch.py` + non-weakening gate, pinned Hypothesis contracts, Stage 6 `v12` schema bump, authenticated release-identity event join, Stage 8 AGPL-3.0 TUI/B13 rehearsal, and pre-Wave-2 REUSE/SPDX headers) must be filed or tracked explicitly under `tendcf#1` and `fiefd#5` as execution begins.
