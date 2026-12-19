# B13 Clean-Machine Public-Docs-Only Rehearsal Harness (`tendcf-Eval` Seed)

Hermetic clean-machine rehearsal suite implementing the initial **Phase 2 Stage 8** seed of Operator Ruling `2026-11-14 B13 item 5` and [`master-implementation-plan-2026-12-10.md`](../../docs/architecture/master-implementation-plan-2026-12-10.md) (Phase 2 Stage 8 / Paper 5 `tendcf-Eval` seed; see also [map §13](../../docs/architecture/architecture-DEFINITIVE-v3.md#13-build-order)).

## Contract (`B13` item 5)

Operator Ruling `2026-11-14 B13 item 5` requires that from State 1 onward, a clean machine with only the public repository and public documentation can rehearse the end-to-end `tendcf` lifecycle without any private site checkout, operator host state, or undocumented path.

This initial `tests/rehearsal/` harness proves that an unaided, isolated temp environment using **only** this public repository, its public documentation, synthetic site data, and ephemeral throwaway Ed25519 keys executes the complete lifecycle:

1. **Author** a synthetic Schema `v11` Site Model (`services.yml`, `roles.yml`, `launchd-writers.yml`, `user-scope.yml`, `device-trust.json`, `fleet.yml`, `site.lock`, `site-trust-root.json`, `plugins.toml`, blobs, and an `artifact-tree` directory).
2. **Compile (`tendcf compile`)** the synthetic Site Model and the public example site (`compiler/examples/site/`) in a scrubbed, allowlisted environment (`HOME`, `XDG_*`, `TMPDIR`, `GNUPGHOME` isolated; `PYTHONDONTWRITEBYTECODE=1`; zero `TENDCF_*` or ambient credential leakage).
3. **Job A (`tendcf release compile-fleet`)** compiles the fleet in strict release mode with zero signing keys, emitting canonical RFC 8785 JCS goal files, `targets/policy-tree.tar`, content-addressed blobs/trees, and `job-a-manifest.json`.
4. **Job B' & Job B (`tools/release_pipeline.py` + `tools/tuf_release.py`)** authenticate the release baseline under an allowlisted environment, enforce Gates 3–5, bind a signed human preview approval, and emit a 2-of-3 offline-root TUF-signed release.
5. **Non-persisting Step-9 preview (`tools/tendcf_validate.py` `preview_release` + CLI `preview`)** verifies the signed release and computes the owner briefing with **zero observed filesystem mutations** across device state, rollback anchor, and sandbox home (checking root + descendant identity, mode, uid/gid, size, `mtime_ns`, and content digest / link target; the CLI test child isolates `DEFAULT_ANCHOR_LOCATOR_FILE` inside its temp workspace while preserving production R5 H3 checks in `tools/tendcf_validate.py`).
6. **Consented dry-run refusal & projection (`verify_and_apply_release(..., dry_run=True)` + `tools/projector.py`)** verifies push-only dry-run refuses with `consent_required`, verifies projection parity against `preview_release` and committed `host_specific.json`, and confirms `device-trust` never leaks into `host_specific.json`.
7. **Owner consent (`propose_release` + signed `accept_release`)** verifies preview/propose parity, `confirmed_domains`, and `briefing_sha256` binding before committing generation `1`.
8. **Stage 4 user-scope convergence (`apply_v11_user_state` / `tools/v11_device_stage4.py`)** converges the managed regular file, immutable `0444`/`0555` `artifact-tree` generation matching the signed tree digest, digest-bound symlink, and `managed-links.tsv` ledger inside the isolated sandbox home.
9. **Read-only `doctor` (`doctor_device_state`)** confirms `status == "ok"`, `halt_status is None`, schema compliance against [`schema/doctor-report.schema.json`](../../schema/doctor-report.schema.json), and **zero observed filesystem mutations** across device state, rollback anchor, and sandbox home.
10. **Signed `state: "absent"` tombstone removal (Release `v2`)** re-authors the managed file and symlink to `state: "absent"` without coverage retreat, re-runs Job A -> Job B' (with Gate 5 ceremony marker) -> Job B -> preview -> propose -> owner accept -> Stage 4 converge -> read-only `doctor`, and proves clean removal (including absence of dangling symlinks) from the sandbox home.

## Test Groups in `test_b13_clean_rehearsal.py`

- **`TestPublicDocsCompletenessAndReachability`** — Verifies the key public docs ([`README.md`](../../README.md), [`docs/paper/tendcf-architecture-guide.md`](../../docs/paper/tendcf-architecture-guide.md), [`docs/architecture/architecture-DEFINITIVE-v3.md`](../../docs/architecture/architecture-DEFINITIVE-v3.md), [`docs/architecture/change-process.md`](../../docs/architecture/change-process.md), [`docs/advisor/tendcf-change-review/SKILL.md`](../../docs/advisor/tendcf-change-review/SKILL.md)) exist, pass tested private-leakage pattern checks (operator home paths, Tailscale domains/CGNAT, RFC1918 including `172.16.0.0/12`, private key PEM headers, known token prefixes, generic `Authorization: Bearer` headers, and private site repo names), have zero dangling inline or single/multi-line reference-style relative links, heading fragments, or undefined reference labels (reporting only file, line, and category on failure so neither check echoes sensitive text), reference real in-tree tools/schemas, and that [`compiler/examples/site/`](../../compiler/examples/site/) compiles unaided in a scrubbed environment.
- **`TestCleanMachineEndToEndLifecycle`** — Runs the full 10-step clean-machine lifecycle above from scratch using ephemeral throwaway Ed25519 keys generated in a scrubbed `TemporaryDirectory`.
- **`TestAdversarialFailClosedRehearsal`** — Proves fail-closed invariants:
  - Tampered goal files (target digest/length mismatch), tampered content-addressed blobs (`blob_read_error`), and tampered `timestamp.json` Ed25519 signatures (real TUF signature verification refusal) fail with their specific expected reasons — with zero observed filesystem mutations on `preview_release` and zero committed state/anchor/home mutations on `propose_release` (allowing only coordination locks and empty `quarantine/` scaffolding).
  - Unconsented push-only apply refuses with `consent_required` (allowing only coordination locks, uncommitted `quarantine/` staging, and `rejects/` audit records, with zero committed state/anchor/home mutation), and an explicit owner `verdict: "reject"` record halts rollout while leaving the active v1 generation, HWM, and sandbox home untouched and advancing monotonic replay-anchor bookkeeping for the persisted rejection.
  - Ambient `$TENDCF_DIR` overrides, sibling-checkout path traversal (`../`) and symlink escapes in `user-scope.yml`, and Gate 4 (`M1`) cross-host private-value leaks inside v11 blobs are all refused with specific refusal reasons without echoing private bytes across stdout, stderr, exceptions, or newly emitted files.
- **`TestCleanMachineReproducibility`** — Compiles the same synthetic Schema `v11` site in two separate scrubbed `TemporaryDirectory` workspaces, independently verifies the exact expected on-disk artifact inventory (goal file, `policy-tree.tar`, content-addressed settings blob, `artifact-tree` tar, and `job-a-manifest.json`), and asserts byte-identical artifacts and `tools/projector.py` projections.

## Running the Harness

### 1. One-time compiler provisioning (requires locked dependencies)

Provision the in-tree compiler virtualenv once before running offline rehearsals:

```sh
(cd compiler && uv sync --locked)
```

### 2. Full offline zero-write rehearsal (fails closed if compiler env is missing)

Both isolated pure-stdlib `unittest` (with `-B` to prevent `.pyc` writes into the checkout) and offline `pytest` (with `PYTHONDONTWRITEBYTECODE=1` and `-p no:cacheprovider`) run with zero root privileges and zero writes outside temporary directories:

```sh
python3 -I -S -B -W error -m unittest discover -s tests/rehearsal -v
```

```sh
(cd compiler && PYTHONDONTWRITEBYTECODE=1 uv run --locked --offline --no-sync pytest -p no:cacheprovider -c pyproject.toml ../tests/rehearsal -v)
```

### 3. Optional docs-only check (no compiler env required)

To run only the pure-stdlib public documentation leakage and Markdown link/fragment checks without a provisioned `compiler/.venv`:

```sh
python3 -I -S -B -W error -m unittest discover -s tests/rehearsal \
  -k test_key_public_docs_exist_and_have_no_private_leakage \
  -k test_public_docs_relative_links_and_referenced_tools_exist \
  -k test_markdown_link_and_leakage_scanners_reject_negative_fixtures -v
```

## Scope Boundary (Phase 2 Seed vs Phase 4 `tendcf-Eval`)

This harness is the deterministic, offline **Phase 2 Stage 8** seed of `B13` item 5. Live fresh-AI-session stranger runs against a clean OS runner, interactive first-run TUF root ceremonies, hardware Touch ID / second-APFS-volume real-host drills, and the expanded `tendcf-Eval` deployability benchmark remain scoped to **Phase 4 (Stages 15–16)** per [`master-implementation-plan-2026-12-10.md`](../../docs/architecture/master-implementation-plan-2026-12-10.md).
