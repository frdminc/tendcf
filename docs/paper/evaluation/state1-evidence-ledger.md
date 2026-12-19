# State-1 Evidence Ledger (Issue #137 & Issue #2)

**Date:** 2026-12-18
**Verified `origin/master` HEAD:** `b4c3cf8` (`b4c3cf8bbec4f8e9a248041b30cd45d7a0330ea7`)
**Trackers:** [frdminc/tendcf#137](https://github.com/frdminc/tendcf/issues/137), [frdminc/tendcf#2](https://github.com/frdminc/tendcf/issues/2), [frdminc/tendcf#1](https://github.com/frdminc/tendcf/issues/1)
**Prior manuscript revisions:** Issue [#137](https://github.com/frdminc/tendcf/issues/137) reviewed baseline `fbc2b9d`; PR [#135](https://github.com/frdminc/tendcf/pull/135) landed at `4e4543d` (studying `bb992d8`)

This ledger maps every evidence category in Issue `#137` and the key claims in
[`tendcf-architecture-paper.md`](../tendcf-architecture-paper.md) (`paper §8`, `paper §9`) and
[`architecture-DEFINITIVE-v3.md`](../../architecture/architecture-DEFINITIVE-v3.md) (`map §13`) to
exact, verified commits on `origin/master`, live disposable-VM records, hermetic benchmark runs,
open PRs not yet merged, and remaining live hardware or study work. It does **not** alter the
frozen evaluation packets in [`edit-benchmark/`](edit-benchmark/PROTOCOL.md) or
[`trace-exercise/`](trace-exercise/PROTOCOL.md).

## 1. Evidence Status Taxonomy

To prevent hermetic tests or unmerged branches from being cited as live device evidence when
revising the manuscripts, every item below is classified strictly into one of four states:

| Status label | Meaning |
| --- | --- |
| **Merged on `master`** | Landed on `origin/master` at the cited commit SHA and PR number (verified via `git log`). Scope (hermetic vs. live VM) is stated explicitly. |
| **Open PR (not merged)** | Open pull request awaiting Rule 3 frontier review and/or merge as of `2026-12-18`. Must **not** be cited as merged evidence in a manuscript until merged. |
| **Recorded on disposable VM** | Live root or user-scope run on a disposable macOS 27.2 Tart VM or Ubuntu 24.04 `systemd` VM with clean-tree provenance (`dirty_paths: []`) committed under [`tests/evidence/device/records/`](../../../tests/evidence/device/README.md) or cited by run ID. |
| **Pending hardware / study** | Not yet executed on physical macOS/Android hardware or with human/model study participants. |

## 2. Issue #137 Evidence Matrix by Build Stage and Claim

### 2.1 Stage 3 — Authoring, Compiler Determinism, Conflicts & AI Edit Study

| Claim / Evidence Area | Status | Verified Artifact / Commit (`origin/master`) | Observed Result & Scope Limit |
| --- | --- | --- | --- |
| Declaration-order determinism & conflicting-write refusal | **Merged on `master`** | `4646ca4` (PR `#141`), `cd0c1d8` (PR `#144`), `453e670` (PR `#146`) | Deterministic rebuild studies and four closed conflict-report gaps (`depends_on`, label/port collisions) verified in CI; tests compiler diagnostics, not AI author adherence. |
| Schema `v11` user-scope authoring & single-writer ADE capsule | **Merged on `master`** | `03a8d38` (PR `#162`), `d70a28d` (PR `#184`), `0fc1db5` (PR `#182`) | Real `tendcf compile` / Job A (`compile-fleet`) user-scope files, deterministic USTAR `artifact-tree`, tree-bound symlinks, `link-writer` reservations, restricted Nix Job A evaluation, and zero sibling-checkout dependency proven hermetically. |
| Non-weakening authoring verifier (`V1`–`V4`) & Hypothesis property suite | **Merged on `master`** | `bfcd246` (PR `#187`), `5202e29` (PR `#188`), `fad357d` (PR `#208`) | `compiler/tendcf/verify_patch.py` wired into Job B handoff; pinned derandomized Hypothesis suite covers `v11` class derivation, `R1` carve-outs, and RFC 8785 JCS against independent reference oracles. |
| Nix module options with YAML twins & advisory AI pre-change review | **Merged on `master`** | `b63b38d` (PR `#227`), `9e7e655` (PR `#224`) | Minimal Nix module options for services, interlocks, and roles with YAML parity; optional advisory AI pre-change review gate and intent-alignment skill. |
| Hostile-diff AI red-team & strict D-b CI import gate (`E7`/`E8`) | **Open PR (not merged)** | PR `#236` (`cloud/200-redteam-prechange-review`), PR `#240` (`cloud/phase2-db-import-gate`) | Awaiting Rule 3 review and merge; not counted as landed `master` evidence yet. |
| Matched AI service-edit study (Site Model vs. `launchd` plists) | **Pending hardware / study** | Materials in [`edit-benchmark/PROTOCOL.md`](edit-benchmark/PROTOCOL.md) (`7c125dd`, PR `#142`) | Zero model cells run. Needs macOS `plutil` study execution after `FREEZE.sha256` refresh (see §4.2). |

### 2.2 Stages 4–5 — Approval Precedence, Release Authority, Baseline Integrity & Recovery

| Claim / Evidence Area | Status | Verified Artifact / Commit (`origin/master`) | Observed Result & Scope Limit |
| --- | --- | --- | --- |
| Two-job release pipeline (Job A / Job B' / Job B) & TUF signing | **Merged on `master`** | `582f9b0` (PR `#133`), `5d1bb27` (PR `#138`), `6d3efc6` (PR `#161`), `4c7def0` (PR `#209`) | Pure-stdlib (`python3 -I -S`) TUF verification, plugin-free release gates, Job A pre-eval recipe eligibility, and uniform `L6` diagnostic boundary enforced in CI. |
| Step 9 local approval enforcement, non-persisting preview, & `v11` device gates (`N1`/`N2`/`N5`/`N6`/`E1`/`E4`/`E6`/`E9`/`E10`) | **Merged on `master`** | `2072008` (PR `#150`), `1fd97de` (`#158`), `1f673e0` (`#159`), `695b2e3` (`#160`), `7195c96` (`#183`), `76f5525` (`#194`), `5c127e7` (`#196`), `b31df05` (`#199`), `a4eb49f` (`#203`), `1c4d596` (`#211`), `7d84e25` (`#213`), `b825da5` (`#226`), `3e3bebf` (`#237`) | Covers non-persisting Step-9 preview, 5-value `doctor` halt enum, 5 `U1` fault fixtures + `N5` pre-activation auto-revert boundary, 4-pin production config (`N1`+`E4`+`N2`+`N6`), `E1`/`E9` positive pilot allowlist, stateful sequence-FSM Hypothesis suite, and `E6` on-device independent baseline recomputation. Hermetic/unit coverage only where hardware is not listed below. |
| Observation 2: interrupted accept/refuse, abrupt power-off, & separate-disk APFS anchor recovery | **Recorded on disposable VM** | `833946f` (PR `#143`, local fixture), `9156f59` (PR `#155`, live VM record [`2026-12-01-macos-state1-vm-obs2/obs2.json`](../../../tests/evidence/device/records/2026-12-01-macos-state1-vm-obs2/obs2.json)) | Live macOS 27.2 VM (`d63614d`, `dirty_paths: []`): **10/10 scenarios, 71/71 checks passed, 0 failed** across 9 real abrupt VM power-offs (`tart stop --timeout 0` / 10 cold boots) with dedicated 256 MiB APFS anchor volume (`/Volumes/TendcfAnchor`, `sync=full`, zero `TENDCF_ALLOW_SIMULATED_ANCHOR`). Uncovered and fixed two real Darwin bugs: APFS `F_FULLFSYNC` durability and XNU `/.vol/<dev>/<ino>` volfs handling. Uses public test Ed25519 seeds rather than Touch ID. |
| Ruling B (`N4`) second-APFS-volume planner & drill harness | **Merged on `master`** | `cdf6756` (PR `#232`) | Tooling and hermetic tests merged; real physical second-APFS-volume `N4` drill execution on a physical Mac remains pending `U2a`. |
| Touch ID one-shot owner-sign helper (`N3`/`E5`), `L1`/`L2` disclosure suite, & delegated safeguard policy | **Open PR (not merged)** | PR `#231` (draft, `feat/darwin-owner-sign-h1-h2`), PR `#247` (`test/l1-l2-u2a-disclosure-readonly`), PR `#248`, PR `#249` | Helper binary and physical `H1`/`H2` Touch ID probes are not yet merged or recorded on a physical Mac. |
| Multi-operator / independent release-authority & delegation study | **Pending hardware / study** | [`trace-exercise/PROTOCOL.md`](trace-exercise/PROTOCOL.md) (`7c125dd`, PR `#142`) | Single-signer limit and covered-signer refusal are proven mechanically; human operator trace sessions have not been run (and `trace.py` needs Schema `v11` refresh; see §4.1). |

### 2.3 Stages 6–8 — Owner & Device Execution, Disconnection/Reconnection, Audit & Review UI

| Claim / Evidence Area | Status | Verified Artifact / Commit (`origin/master`) | Observed Result & Scope Limit |
| --- | --- | --- | --- |
| Observation 1 (macOS): real `root` `launchd` + `cf-execd` apply, idempotence, drift, & inventory faults | **Recorded on disposable VM** | `b98f4e0` (PR `#148`, live VM record [`2026-11-30-macos-state1-vm/obs1.json`](../../../tests/evidence/device/records/2026-11-30-macos-state1-vm/obs1.json)) | Live macOS 27.2 VM (`05e6887`, `dirty_paths: []`, pinned fork `CFEngine Core 3.30.0a.b1d8b3652`): **10/10 scenarios, 54/54 checks passed, 0 failed**. Documented real-root differences (mode `000` DAC bypass as `root`, direct `cf-agent` zero-output missing-inventory refusal vs. wrapper exit `1`, `cf-execd` 1-minute `ifelapsed` suppression). |
| Observation 1 (Linux): real PID 1 `systemd` + `cf-execd` apply, drift, & inventory faults | **Recorded on disposable VM** | `2850dad` (PR `#152`, live VM record [`2026-12-01-linux-systemd-vm/obs1.json`](../../../tests/evidence/device/records/2026-12-01-linux-systemd-vm/obs1.json)), hardened in `54d5469` (PR `#220`) | Live Ubuntu 24.04.5 LTS VM (`19a2874`, `dirty_paths: []`, PID 1 `systemd 255`, pinned fork `b1d8b36522`): **10/10 scenarios, 59/59 checks passed, 0 failed**. Related `StartLimitBurst` policy follow-up open in PR `#228`. |
| Wave 4a (`U1`) standalone ADE user-scope capsule VM canary | **Recorded on disposable VM** | `5f6ac3d` (PR `#163`), `28fc002` (PR `#202`), recorded in `417d4fb` (PR `#230`) | Live macOS 27.2 Tart VM run `20261218T052229Z-dabd` on `e78587b` passed `w1`–`w6` (3-pin + `--pilot-allowlist`, `N6` display-incomplete refusal, `N5` HWM boundary interruption, 5 fault fixtures, signed `state: "absent"` removal, post-reboot `doctor rc=0`). Single-volume VM (`TENDCF_ALLOW_SIMULATED_ANCHOR=1`), no Touch ID hardware. |
| Non-root macOS user `LaunchAgent` installer & `U2a` inspector | **Merged on `master`** | `363cdfb` (PR `#212`), `cfe4c2d` (PR `#229`), `b4c3cf8` (PR `#238`) | Hermetic & native macOS unit tests merged (including `pilot_allowlist` parity). Live Tart VM scheduled-LaunchAgent canary is open in PR `#246` (not merged); physical Mac `U2a`/`U2b` observations pending. |
| Stage 7 authenticated event-join spec & rebuildable SQLite index | **Merged on `master`** | `b942fcf` (PR `#223`) | Spec and rebuildable index merged. Offline JSONL spool shipper / reconnect replay receiver is open in PR `#243` (not merged). |
| Stage 6 Android (`v12`), Stage 8 score / review doc / B13 rehearsal, Stage 9 views | **Open PR (not merged)** | PR `#239` (Android `v12` spec/contracts), PR `#234` (risk score engine), PR `#235` (R14 review doc), PR `#244` (Stage 9 views), PR `#245` (initial B13 rehearsal) | Design specs and hermetic engines awaiting Rule 3 review/merge; none constitutes live Android hardware execution or human usability evidence. |
| Stage 6 Android live client + Stage 8 AGPL-3.0 TUI + Mac `U2a`/`U2b` pilot | **Pending hardware / study** | Tracked in [`master-implementation-plan-2026-12-10.md`](../../architecture/master-implementation-plan-2026-12-10.md) | Live Termux + Kotlin `tendcf-agent` + `ShizukuPlus` consent/offline/reconnect run, isolated AGPL-3.0 Toad/Textual TUI, and real Mac daily-driver `U2a`/`U2b` pilot remain unexecuted. |

### 2.4 D16 Ordering Inference, Cold-Start, & CFEngine Substrate (`paper §7`)

- **D16 ordering inference:** Remains explicitly deferred (`map §7`, `paper §8`). No ordering inference is implemented or claimed; convergence loop + explicit interlocks remain the active mechanism.
- **CFEngine substrate integration (`paper §7`):** Preserve the historical August upstream study split verbatim in the revised manuscripts (**26 upstream submissions, 23 proposed defect fixes, 22 discriminating tests**). Fork pin has advanced to `403faf88f` (`e78587b`, PR `#215`). Real-VM observations (`#148`, `#152`, `#155`) add concrete runtime findings below schema checks (macOS `root` `000` DAC bypass, `cf-execd` 1-minute `ifelapsed` suppression, Darwin APFS `F_FULLFSYNC` durability loss on abrupt power-off, and XNU `/.vol/<dev>/<ino>` volfs handling).
- **Cold-start evidence:** Disposable clean-VM observations now cover single-host macOS 27.2 (`obs1`, `obs2`, Wave 4a capsule) and Ubuntu 24.04 (`obs1`). Clean-machine public-docs-only CI rehearsal is open in PR `#245` (not merged), and multi-device Mac + Android cold-start remains open.
- **State-2/platform companions merged on `master` (separate from State-1 claims):** Podman/Nix golden-state harness (`b3d61fc`, PR `#222`), pacman/Arch unit classifier (`afe16d8`, PR `#221`), and deterministic `mise.toml`/`mise.lock` compiler renderer (`a97c64d`, PR `#225`; device verifier open in PR `#233`).

## 3. Issue #2 Atomic Edit-to-Apply Latency Measurements (Linux Sandbox Hermetic)

**Important scope disclosure:** The historical timings below were measured on `2026-12-18` in an isolated **Linux cloud sandbox** (`Linux-6.18.65-x86_64-with-glibc2.39`, Python `3.12.16`, `python3 -I -S`, `distinct_fs_anchor: true` via `/dev/shm`, `job_a_backend: subprocess-compiler-venv` running real `compiler/.venv/bin/python -B -m tendcf.cli release compile-fleet`). They are **NOT** physical macOS or Android hardware timings and do **not** include CI runner startup, Git/HTTPS network transport, human review reading time, physical Touch ID biometric prompts, or `launchd`/`cf-agent` actuation.

Because isolated temp homes under `/tmp/...` fail closed to privileged in Gate 5, the timed `job_b_tuf_sign` phase includes a 3-step Gate 5 ceremony-marker sequence (`jbp-v2` refusal -> `jbp-v2-probe` digest probe refusal -> `jbp-v2-marked` signed evaluation + Job B TUF signing), making those numbers conservative relative to an ordinary non-privileged home change. `total_ms` is the sum of the five measured phase intervals (excluding harness filesystem snapshots taken around Phase 3).

One-time compiler provisioning and offline zero-write benchmark command (strictly allowlisted env, `-B` / `PYTHONDONTWRITEBYTECODE=1`, no checkout mutation):

```sh
(cd compiler && uv sync --locked)
python3 -I -S -B tests/benchmarks/test_issue2_change_latency.py --benchmark-report --runs 3
```

| Phase | What runs (real code under test) | Min (ms) | Median (ms) | Max (ms) |
| --- | --- | ---: | ---: | ---: |
| `site_edit_to_job_a` | Single-file Site Model edit (`blobs/app.conf`) -> git commit -> `tendcf release compile-fleet` (Job A candidate bundle) | 566.049 | 641.504 | 763.584 |
| `job_b_tuf_sign` | `tools/release_pipeline.py` Job B' + Gate 5 ceremony-marker sequence (`jbp-v2` / `jbp-v2-probe` / `jbp-v2-marked`) + Job B TUF release signing (against authenticated Release 1) | 712.995 | 833.013 | 865.286 |
| `device_verify_and_preview` | `tools/tendcf_validate.py` `verify_current_generation` + Release 2 TUF/blob verification & non-persisting Step-9 `preview_release` | 179.390 | 239.667 | 315.966 |
| `owner_consent_sign` | `propose_release` fresh nonce + canonical Schema `v11` Ed25519 approval over `briefing_sha256` + `accept_release` (with distinct-fs anchor `fsync`) | 1189.461 | 1411.866 | 1960.144 |
| `device_apply_and_doctor` | `apply_v11_user_state` convergence + read-only `doctor_device_state` clean | 182.635 | 250.515 | 390.543 |
| **`total_ms`** | **Sum of the five timed phase intervals (excluding harness snapshots)** | **3148.083** | **3181.092** | **4173.442** |

### 3.1 Verified Issue #2 Structural Invariants (`tests/benchmarks/test_issue2_change_latency.py`)

All nine per-run invariants returned `true` across all 3 runs, and the unit test suite (`python3 -I -S -B -W error` and offline `uv run --locked --offline --no-sync pytest -p no:cacheprovider`) additionally verifies:

- **No synthetic compiler fallback & zero checkout writes:** Compiler benchmarks require a pre-provisioned real Job A backend (`in-process-compiler`, `subprocess-compiler-venv`, or offline `--no-sync` `subprocess-compiler-uv` with isolated temp env/cache and `-B` / `PYTHONDONTWRITEBYTECODE=1`). Setup and execution never mutate the source tree (including ignored `.venv` or `__pycache__` files) and never trigger implicit network installs; when no prepared backend is available, unittest skips cleanly via `unittest.SkipTest` and CLI `--benchmark-report` exits `2`. Failed invariants or invalid phase values also fail closed (`rc=1`, empty stdout) rather than emitting success timings.
- **Zero multi-repo tag lockstep:** Editing a single file (`blobs/app.conf`) in the site repo produces a signed, deployable Release 2 ChangePlan with `0` git tags in `site-private`, `0` git tags in the pinned `tendcf` mirror, unchanged `site.lock` bytes, and an untouched sibling `tendcf` mirror (`HEAD`, `HEAD^{tree}`, and clean `git status --porcelain=v1 --untracked-files=all`).
- **Zero-write preview before consent:** `preview_release` leaves `<state_dir>` 100% byte-identical and returns `display_completeness.complete == true` under the 4-pin profile (`disallow_simulated_anchor`, `disallow_standing_grants`, `require_briefing_sha256`, `require_complete_display`).
- **Atomic all-or-nothing refusal:** Flipping 1 byte of the staged content-addressed blob in Release 2 causes `preview_release` (zero `<state_dir>` writes) and `propose_release` (allowing only coordination locks and empty `quarantine/` scaffolding) to fail closed with `blob_digest_mismatch`. Submitting a mismatched `briefing_sha256` (`briefing_sha256_mismatch`) or tampering the blob between `propose_release` and `accept_release` (`blob_digest_mismatch`) causes `accept_release` to fail closed (recording only expected refusal/quarantine/lock/replay bookkeeping). Immediately after every refusal, the live target tree, `current` generation symlink, committed generation contents, `hwm.json`, and read-only `doctor` output (`status == "ok"`, `halt_status is None`) remain 100% identical to Release 1.
- **Open operator requirement on Issue `#2`:** Section 7 of [`change-process.md`](../../architecture/change-process.md) proposes `<= 5 min p95` (edit pushed -> signed release) and `<= 10 min p95` (signed release -> converged on reachable operator hosts). The ~3.18 s hermetic sandbox median confirms local tooling overhead is negligible relative to those budgets, while elapsed wall-clock time is reported separately from functional pass/fail until a formal numeric requirement is adopted on Issue `#2` and measured over real CI + network transport.

## 4. Read-Only Audit of Pre-Existing Frozen Evaluation Packets

Neither frozen packet directory was modified in this slice. Both packets were audited read-only on
`origin/master` (`b4c3cf8`) and show two distinct pre-existing issues that must be resolved in a
dedicated packet-refresh PR before any study cells or reader observations are collected.

### 4.1 `docs/paper/evaluation/trace-exercise/` — Schema `v11` Breakage & Freeze Drift

1. **Runtime verification failure (`trace.py:182`):**
   Running `uv run --frozen --project compiler python docs/paper/evaluation/trace-exercise/trace.py verify` exits `1` with:
   ```text
   File ".../docs/paper/evaluation/trace-exercise/trace.py", line 182, in approval_stage
     ceremony = AE.analyze_diff_classes(json.loads(art["goal-diff.json"]))[0]
   File ".../tools/approval_enforce.py", line 2797, in analyze_diff_classes
     raise ScopeError(
   trace_approval_enforce.ScopeError: missing_v11_goals_for_derivation: v11 ceremony derivation requires both baseline_goal and proposed_goal (G-1)
   ```
   **Diagnosis:** `trace.py` was authored at `7c125dd` (PR `#142`) when the compiler emitted Schema `v9` goals (`trace.py:172` still hardcodes `"schema_version": 9` for per-change approval records). After Schema `v11` promotion (`6d3efc6`, PR `#161`), the compiler emits `schema_version: 11` goals, and `tools/approval_enforce.py:2797` enforces `G-1` by refusing `analyze_diff_classes(diff)` unless both `baseline_goal` and `proposed_goal` are passed.
2. **Freeze manifest drift (`FREEZE.sha256`):**
   Running `(cd docs/paper/evaluation/trace-exercise && sha256sum -c FREEZE.sha256)` exits `1`: **25/26 files `OK`**, **1 file `FAILED`**:
   - `trace.py: FAILED` — caused by commit `53b3ae1` (PR `#185`, non-TCB ADE correctness ruff lint cleanup), which edited 1 line of `trace.py` without regenerating `FREEZE.sha256`. All committed artifacts, inputs, and reader/facilitator files remain byte-identical to `FREEZE.sha256`.

### 4.2 `docs/paper/evaluation/edit-benchmark/` — `FREEZE.sha256` Drift Only

1. **Freeze manifest drift (`FREEZE.sha256`):**
   Running `(cd docs/paper/evaluation/edit-benchmark && sha256sum -c FREEZE.sha256)` exits `1`: **22/23 files `OK`**, **1 file `FAILED`**:
   - `bench.py: FAILED` — caused by the same commit `53b3ae1` (PR `#185`), which applied 12-line ruff correctness lint cleanups to `docs/paper/evaluation/edit-benchmark/bench.py` without regenerating `FREEZE.sha256`. All 22 other packet files (`PROTOCOL.md`, `tasks.json`, `budgets.json`, `participant/*`, `assessor/*`, `pilot/*`, `harness/device-trust.json`) match `FREEZE.sha256` byte-for-byte.
2. **Functional packet check:**
   Running `uv run --frozen --project compiler python docs/paper/evaluation/edit-benchmark/bench.py check --validator plistlib` exits `1` with **only 1 problem** (`FAIL FREEZE.sha256 does not match the packet files`); every functional self-check (`8 tasks x 2 formats, 29 synthetic dry-run cases, synthetic harness controls`) passed. Because zero study cells have been collected ([`README.md`](README.md)), re-freezing `FREEZE.sha256` in a dedicated PR (and confirming with macOS `plutil`) will restore a clean pre-study baseline without invalidating any collected data.

## 5. Remaining Checklist Before Issue #137 Manuscript Revision & CSPaper Rerun

Before freezing a new manuscript revision and re-entering the private CSPaper ARD queue:

- [ ] **Reconcile open Phase 1 / Phase 2 PRs:** Complete Rule 3 review and merge (or explicitly exclude from manuscript claims) open PRs `#228`, `#231`, `#233`–`#236`, `#239`–`#249`.
- [ ] **Real Mac `U2a` / `U2b` pilot:** Merge and execute `tendcf-owner-sign` physical `H1`/`H2` Touch ID probes (`N3`/`E5`), physical second-APFS-volume `N4` drills, installed 4-pin + `pilot_allowlist` user `LaunchAgent` inspection (`U2a`), post-restart scheduler reconvergence + absent-owner `needs-owner` halt + separately consented `state: "absent"` removal (`U2b`).
- [ ] **Stage 6 Android live run:** Implement and record live Android (`v12`) convergence (Termux `tendcf-validate` + CFEngine, Kotlin `tendcf-agent`, native consent screen, `ShizukuPlus` port, and disconnect/reconnect audit log sync onto the Mac archive).
- [ ] **Stage 8 review UI & score ruling:** Settle `map §9.12` Q7 penalty weights via operator ruling, ship the isolated AGPL-3.0 Toad/Textual TUI, and record an owner review walkthrough distinct from automated harness tests.
- [ ] **Evaluation packet refresh & study execution (or explicit narrowing):** In a dedicated PR, refresh `edit-benchmark/FREEZE.sha256` (and run macOS `plutil` check) and update `trace-exercise/trace.py` for Schema `v11` + re-freeze; run the blinded AI edit study and operator trace sessions, or explicitly narrow those claims as open in `paper §8` and `paper §9`.
- [ ] **Issue `#2` operator sign-off & real CI/host timing:** Obtain operator confirmation on the `<= 5 min` / `<= 10 min` targets on Issue `#2` and record end-to-end wall-clock latency from a live CI push through real Mac/Android convergence.
- [ ] **Manuscript revision & CSPaper submission:** Update [`tendcf-architecture-guide.md`](../tendcf-architecture-guide.md) and [`tendcf-architecture-paper.md`](../tendcf-architecture-paper.md) (compact `paper §8` claim-to-evidence table, equal prominence for the CFEngine integration study with its 26/23/22 split, explicit D48 Mac/Android rationale, Burgess `arXiv:2506.07756` cited strictly as conceptual lineage, and honest narrowing of any still-open items), render & verify PDFs, and run one private CSPaper ARD review.
