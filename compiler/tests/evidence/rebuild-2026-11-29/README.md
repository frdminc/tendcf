# Rebuild evidence, first measurement (2026-11-29 local, 2026-11-30 UTC)

Issue [#137](https://github.com/frdminc/tendcf/issues/137), "Rebuild and release
evidence". Produced by `compiler/scripts/rebuild_evidence.py` at commit
`f5d82cb4cd4d1025790b285707c8973f43050d5c`; the compiler under test is the pinned
revision `f3a2dc3dca5f2b5154379ab5333b148f5e0d24eb`, fetched from the public
repository over HTTPS in every attempt.

## Builders

| Record | Kind | OS / arch | Python | Attempts |
|---|---|---|---|---|
| `record-ubuntu-24.04.json` | GitHub-hosted runner | Linux x86_64 | 3.12.3 | 2 pass |
| `record-ubuntu-24.04-arm.json` | GitHub-hosted runner | Linux aarch64 | 3.12.3 | 2 pass |
| `record-local-macos.json` | operator's Mac (same-machine attempts) | macOS arm64 | 3.15.2 | 2 pass |

Hosted run: [46336342548](https://github.com/frdminc/tendcf/actions/runs/46336342548).
All three used uv 0.13.10, git 2.56.1 and the `uv.lock` versions recorded in
each file. Commands:

```sh
# hosted: .github/workflows/evidence-rebuild.yml
# local:
python3 -I compiler/scripts/rebuild_evidence.py run --work-root DIR --attempts 2 \
    --network --builder-label local-macos --out record-local-macos.json
python3 -I compiler/scripts/rebuild_evidence.py compare record-*.json
```

## Agreement (`compare-three-builders.json`)

All six attempts reported the same input object ids and these SHA-256 digests.

| Output or input | Digest |
|---|---|
| public example goal file (equals the committed golden) | `3c8b36d8803e8bb31d9295ecd91473662f03c05f161d30a13fda48ea23b20e7c` |
| public example projection | `73596897a5181f8db8c1a76cf833f11f609459648f1fb03a3ad29a5aea98050c` |
| pinned-input goal file | `7ed6fb132255a197d830db764eda669102b7f2b311b375c571636281c1342751` |
| pinned-input projection | `9366208d00c4c0762d12206e6ab4d780b6504a202a50f1d4dd490b1d4af57a34` |
| `site.lock` | `6602c58a9e98a07a6af5301c1ff75fbf6a1f19818d9ca508f0ea71a861618e9c` |

Pinned input: commit `f2f2f1fcb7fca218d22a74114c9ebdc5a5526868`, tree
`79a7d6a7ae2308734e50d58d4039a78add3d3c06`, built by each attempt from bytes in
the runner.

## Origin and cache outcomes (same on all six attempts)

| Situation | `lock verify` / `compile` | `cache-input` |
|---|---|---|
| cold cache, origin path absent | refused | refused |
| warm cache, origin then removed | accepted, same goal digest | re-import refused, cache unchanged |
| flipped byte, substituted tree, extra file, missing file, mode change | refused, no output | absent or wrong origin: refused, cache unchanged. Good origin: **repaired** (old entry renamed `.corrupt-*`), then same goal digest |
| cache entry replaced by a symlink to correct content | refused | refused with the good origin too: **not repaired** |
| lock names a wrong tree | compile refused | refused |
| correct entry renamed to the wrong digest | compile refused | not run |
| lock names a wrong commit, right tree, warm cache | **accepted**, same goal digest | refused |
| HTTPS fetch of the declared, nonexistent origin | n/a | `lock fetch` refused, cache unchanged |
| HTTPS fetch of the public `tendcf` pin | n/a | `lock fetch` accepted |

A "refused" row also had to carry its expected reason in the compiler's message.
"Repaired" happens only on an explicit import; `compile` never changed a cache.

## Provenance (`github-run-provenance.json`)

For both hosted records: the artifact zip hashed to the digest the GitHub API
reports, the zip member equals the committed file, and the file digest equals the
one the job printed in its log. Run and job metadata name head `f5d82cb`. This is
platform-reported provenance read with an authenticated client. It is **not** a
signed attestation: the repository's workflow lint forbids the `id-token` and
`attestations` write permissions that one needs.

## Limits

- Three machines, two infrastructure providers, **one controller**: the same
  author wrote the runner and started every build. Nothing here is a third
  party's independent rebuild.
- The two hosted runners share a provider and a workflow. Their recorded kernel
  strings differ (x86_64 `7.0.0-1018-aws`, aarch64 `7.0.0-1020-azure`), which
  does not make them independently operated.
- All builders fetched source from GitHub and wheels through `uv.lock` hashes
  from the package index; neither source of truth is independent.
- One interpreter version per builder; no Windows; no Nix frontend (`eval-nix`).
- The foreign input is a synthetic fixture with a deliberately absent HTTPS
  origin. No successful HTTPS fetch of a **foreign** input was exercised, so
  repair through `lock fetch` is untested here.
- Both fixtures target `macos`/`launchd`, the only rendered supervisor.
- Cache cases are single-process; concurrent writers are covered elsewhere.
- No release signature, device, or VM is involved.

## A failed run, kept (`failed-run-46336960638/`)

[Run 46336960638](https://github.com/frdminc/tendcf/actions/runs/46336960638) at
`e839119` (same runner file as above) **failed**: on ubuntu-24.04-arm, attempt 1,
`network.fetch-public-tendcf-pin` expected accepted and got exit 2,
`[Errno 39] Directory not empty: 'objects'`. Attempt 2 and both x86_64 attempts
passed. The compare job was skipped. All four attempts have the same pinned-goal
digest, and the later comparison logic reports `agreement: false`,
`outputs_agree: true` for these two records.

- This was not an unavailable input in the "fetch could not retrieve" sense, and
  not differing output. It is an error raised by the compiler's `lock fetch`.
- Mechanism: tracing the compiler's own fetch command (git 2.56.1, Mac) shows it
  starts `git maintenance run --auto --detach`. `lock_fetch.py` does not disable
  it, and fetches into a `TemporaryDirectory`.
- Inference, not reproduced: the detached process wrote under `objects/` while
  that directory was being removed, so an otherwise finished fetch exited 2.
- Not fixed here: the code is `compiler/tendcf/lock_fetch.py`, and these records
  test the pinned revision. A fix would pass `-c maintenance.auto=false`
  (and `-c gc.auto=0`) to the fetch, in its own reviewed change. Until the pin
  includes one, this probe can fail intermittently. The runner does not retry.

## Release side: rotation and rollback (separate, owned by Step 6f / 6e)

Measured on the Mac at `f3a2dc3`, not part of the rebuild records:

- `python3 -I -S -m unittest discover -s tests/release`: 21 tests pass,
  including `test_tuf_root_rotation_and_h10_chain_continuity` (a root update
  breaking continuity is refused; the continuous chain is accepted).
- With the four "rollback detected" high-water-mark guards in
  `tools/tuf_release.py` temporarily replaced by `if False:`, those 21 tests and
  the 8 in `compiler/tests/test_step6e_release_pipeline.py` **still pass**. These
  suites therefore do not test refusal of stale, correctly signed metadata.
- Device-side rotation and rollback tests are in draft
  [PR 138](https://github.com/frdminc/tendcf/pull/138); they are unmerged, were
  not run here, and are not counted.
