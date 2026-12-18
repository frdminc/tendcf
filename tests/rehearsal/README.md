# B13 Clean-Machine Public-Docs-Only Rehearsal Harness (`tendcf-Eval` Seed)

Hermetic clean-machine rehearsal suite implementing the initial **Phase 2 Stage 8** seed of Operator Ruling `2026-11-14 B13 item 5` and [`master-implementation-plan-2026-12-10.md`](../../docs/architecture/master-implementation-plan-2026-12-10.md) (Phase 2 Stage 8 / Paper 5 `tendcf-Eval` seed; see also [map §13](../../docs/architecture/architecture-DEFINITIVE-v3.md)).

## Contract (`B13` item 5)

Operator Ruling `2026-11-14 B13 item 5` requires that from State 1 onward, a clean machine with only the public repository and public documentation can rehearse the end-to-end `tendcf` lifecycle without any private site checkout, operator host state, or undocumented path.

This initial `tests/rehearsal/` harness proves that an unaided, isolated temp environment using **only** this public repository, its public documentation, synthetic site data, and ephemeral throwaway Ed25519 keys executes the complete lifecycle:

1. **Author** a synthetic Schema `v11` Site Model (`services.yml`, `roles.yml`, `launchd-writers.yml`, `user-scope.yml`, `device-trust.json`, `fleet.yml`, `site.lock`, `site-trust-root.json`, `plugins.toml`, blobs, and an `artifact-tree` directory).
2. **Compile (`tendcf compile`)** the synthetic Site Model and the public example site (`compiler/examples/site/`) in a scrubbed environment (`HOME`, `XDG_*`, `TMPDIR` isolated; zero `TENDCF_*` or credential env leakage).
3. **Job A (`tendcf release compile-fleet`)** compiles the fleet in strict release mode with zero signing keys, emitting canonical RFC 8785 JCS goal files, `targets/policy-tree.tar`, content-addressed blobs/trees, and `job-a-manifest.json`.
4. **Job B' & Job B (`tools/release_pipeline.py` + `tools/tuf_release.py`)** authenticate the release baseline, enforce Gates 3–5, bind a signed human preview approval, and emit a 2-of-3 offline-root TUF-signed release.
5. **Non-persisting Step-9 preview (`tools/tendcf_validate.py` `preview_release`)** verifies the signed release and computes the owner briefing with **byte-exact zero writes** to device state or rollback anchor.
6. **Dry-run validation & projection (`verify_and_apply_release(..., dry_run=True)` + `tools/projector.py`)** verifies projection parity and confirms `device-trust` never leaks into `host_specific.json`.
7. **Owner consent (`propose_release` + signed `accept_release`)** verifies preview/propose parity, `confirmed_domains`, and `briefing_sha256` binding before committing generation `1`.
8. **Stage 4 user-scope convergence (`apply_v11_user_state` / `tools/v11_device_stage4.py`)** converges the managed regular file, immutable `0444`/`0555` `artifact-tree` generation, digest-bound symlink, and `managed-links.tsv` ledger inside the isolated sandbox home.
9. **Read-only `doctor` (`doctor_device_state`)** confirms `status == "ok"`, `halt_status is None`, schema compliance against [`schema/doctor-report.schema.json`](../../schema/doctor-report.schema.json), and **byte-exact zero mutation** across device state, rollback anchor, and sandbox home.
10. **Signed `state: "absent"` tombstone removal (Release `v2`)** re-authors the managed file and symlink to `state: "absent"` without coverage retreat, re-runs Job A -> Job B' (with Gate 5 ceremony marker) -> Job B -> preview -> propose -> owner accept -> Stage 4 converge -> read-only `doctor`, and proves clean removal from the sandbox home.

## Test Groups in `test_b13_clean_rehearsal.py`

- **`TestPublicDocsCompletenessAndReachability`** — Verifies the key public docs ([`README.md`](../../README.md), [`docs/paper/tendcf-architecture-guide.md`](../../docs/paper/tendcf-architecture-guide.md), [`docs/architecture/architecture-DEFINITIVE-v3.md`](../../docs/architecture/architecture-DEFINITIVE-v3.md), [`docs/architecture/change-process.md`](../../docs/architecture/change-process.md), [`docs/advisor/tendcf-change-review/SKILL.md`](../../docs/advisor/tendcf-change-review/SKILL.md)) exist, contain zero private operator home paths, private network addresses, bearer tokens, or private keys, have zero dangling relative links, reference real in-tree tools/schemas, and that [`compiler/examples/site/`](../../compiler/examples/site/) compiles unaided in a scrubbed environment.
- **`TestCleanMachineEndToEndLifecycle`** — Runs the full 10-step clean-machine lifecycle above from scratch using ephemeral throwaway Ed25519 keys generated in a scrubbed `TemporaryDirectory`.
- **`TestAdversarialFailClosedRehearsal`** — Proves fail-closed security invariants:
  - Tampered goal files, tampered content-addressed blobs, and tampered TUF signatures fail before any write to device state, rollback anchor, or sandbox home.
  - Unconsented push-only apply refuses with `consent_required` (zero writes), and an explicit owner `verdict: "reject"` record halts rollout with zero host mutation.
  - Ambient `$TENDCF_DIR` overrides, sibling-checkout path traversal (`../`) and symlink escapes in `user-scope.yml`, and Gate 4 (`M1`) cross-host private-value leaks inside v11 blobs are all refused without echoing private bytes.
- **`TestCleanMachineReproducibility`** — Compiles the same synthetic Schema `v11` site in two separate scrubbed `TemporaryDirectory` workspaces and asserts byte-identical canonical goal files, `policy-tree.tar`, content-addressed blobs/trees, `job-a-manifest.json`, and `tools/projector.py` projections.

## Running the Harness

Both isolated pure-stdlib `unittest` and the locked compiler `pytest` environment are supported with zero root privileges and zero writes outside temporary directories:

```sh
python3 -I -S -m unittest discover -s tests/rehearsal -v
```

```sh
(cd compiler && uv run --locked pytest -c pyproject.toml ../tests/rehearsal -v)
```

## Scope Boundary (Phase 2 Seed vs Phase 4 `tendcf-Eval`)

This harness is the deterministic, offline **Phase 2 Stage 8** seed of `B13` item 5. Live fresh-AI-session stranger runs against a clean OS runner, interactive first-run TUF root ceremonies, hardware Touch ID / second-APFS-volume real-host drills, and the expanded `tendcf-Eval` deployability benchmark remain scoped to **Phase 4 (Stages 15–16)** per [`master-implementation-plan-2026-12-10.md`](../../docs/architecture/master-implementation-plan-2026-12-10.md).
