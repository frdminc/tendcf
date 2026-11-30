# Rebuild evidence, corrected study (2026-11-29 local, 2026-11-30 UTC)

Issue [#137](https://github.com/frdminc/tendcf/issues/137), "Rebuild and release
evidence". Record format `tendcf-rebuild-evidence/2`, produced by
`compiler/scripts/rebuild_evidence.py` at commit
`dbcbc864689b5685053c5dba4a5a42cb88278856` (file sha256 `31284607…`, the same in
all three records). The compiler under test is a different revision,
`f3a2dc3dca5f2b5154379ab5333b148f5e0d24eb` (tree `65843cd9…`), fetched over HTTPS
in every attempt and checked as fetched `HEAD` equal to the requested revision.

The [first study](../rebuild-2026-11-29/README.md) is kept with its corrections.

## Builders

| Record | Kind | OS / arch | Python | Attempts, cases each |
|---|---|---|---|---|
| `hosted/record-ubuntu-24.04.json` | GitHub-hosted runner | Linux x86_64 | 3.12.3 | 2 pass, 83 |
| `hosted/record-ubuntu-24.04-arm.json` | GitHub-hosted runner | Linux aarch64 | 3.12.3 | 2 pass, 83 |
| `record-local-macos.json` | operator's Mac, no provenance | macOS arm64 | 3.15.2 | 2 pass, 83 |

All three report uv 0.13.10 and git 2.56.1. Hosted run:
[46339386807](https://github.com/frdminc/tendcf/actions/runs/46339386807), whose
own `compare` job also succeeded.

```sh
# hosted: .github/workflows/evidence-rebuild.yml
# local:
python3 -I compiler/scripts/rebuild_evidence.py run --work-root DIR --attempts 2 \
    --network --builder-label local-macos --out record-local-macos.json
python3 -I compiler/scripts/rebuild_evidence.py compare --expect local-macos \
    --expect github-ubuntu-24.04 --expect github-ubuntu-24.04-arm RECORD...
```

## Agreement (`compare-three-builders.json`)

`agreement`, `outputs_agree` and `commands_as_expected` are true, with no failures
and no missing record. All six attempts report the same input object ids and:

| Output or input | SHA-256 |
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
| **cold**: cache directory does not exist, origin path absent | refused; directory still absent | refused |
| **empty**: cache directory exists with no entry, origin path absent | refused; still no entry | refused |
| warm cache, origin then removed | `compile` accepted, same goal digest (`lock verify` not run here) | re-import refused, cache unchanged |
| flipped byte, substituted tree, extra file, deleted file, mode change | refused, no output | absent or wrong origin: refused, cache unchanged. Good origin: **repaired**, old entry kept identical (names, permission bits, bytes) as `.corrupt-*`, then same goal digest |
| entry replaced by a symlink to correct content | refused; link and its target unchanged | refused with the good origin too: **not repaired** |
| lock names a wrong tree | compile refused | refused |
| correct entry renamed to the wrong digest | compile refused | not run |
| lock names a wrong commit, right tree, warm cache | **accepted**, same goal digest | refused |
| `lock fetch` of the absent HTTPS origin | n/a | refused, cache unchanged |
| `lock fetch` of the public `tendcf` pin | n/a | accepted; reports the pinned commit and tree, caches nothing (the compiler caches foreign inputs only) |

Each attempt has 38 refused, 22 accepted and 5 repaired commands and 18 other
checks. A refusal had to name the path or object id it was about. "Unchanged" is
a snapshot of names, permission bits, bytes and symlink targets; it does not
cover owner, ACLs, extended attributes or timestamps, and ignores `.cache.lock`.

The absent origin is a GitHub URL that answers anonymous requests with an
authentication prompt, so the probe shows "not anonymously fetchable". A network
outage would look similar; the probe is read only because the public fetch in the
same attempt succeeded.

## What an offline result is bound to

An offline `lock verify` or releasable `compile` binds the input **tree**, not the
commit named in the lock. The goal file does not contain that commit id. LEAD
tendcf confirmed on 2026-11-29 that this is intentional: the cache is keyed by Git
tree object id and holds verified files without a Git object store, and
`lock cache-input`, `lock fetch` and Step 6e Gate 1
(`tools/release_pipeline.py`) are where a revision is checked against its tree.

Measured here: `cache-input` refuses a wrong commit id and a commit whose tree
differs from the lock. Not measured here: `lock fetch` against a wrong revision,
ancestry checks, and Gate 1. A reproducibility claim for compiled output
therefore covers identical input trees; the commit-to-tree binding rests on the
import and release steps.

## Public-pin fetch counts and failed runs

| Run | Head | Hosted public-pin probes accepted | Run result |
|---|---|---|---|
| [46336342548](https://github.com/frdminc/tendcf/actions/runs/46336342548) | `f5d82cb` | 4 of 4 | success |
| [46336960638](https://github.com/frdminc/tendcf/actions/runs/46336960638) | `e839119` | **3 of 4** | failure |
| [46337538887](https://github.com/frdminc/tendcf/actions/runs/46337538887) | `54443b9` | 4 of 4 | success |
| [46338628799](https://github.com/frdminc/tendcf/actions/runs/46338628799) | `86baa17` | 4 of 4 | **failure**, harness error |
| [46339386807](https://github.com/frdminc/tendcf/actions/runs/46339386807) | `dbcbc86` | 4 of 4 | success |

- One public-pin probe failed in the 12 of the first three runs. The cleanup
  error replaced the fetch's own result, which is unknown. Observed once; cause
  inferred; open in [#139](https://github.com/frdminc/tendcf/issues/139). The
  compiler is unchanged here, so the later passes do not show it is fixed. Records
  and detail: [first study](../rebuild-2026-11-29/README.md).
- Run 46338628799 failed on a check added in that commit which expected a cache
  entry for the `tendcf` input. The check was wrong. In all four hosted attempts
  it was the only failed case.
- [`mac-fetch-trace-excerpt.json`](mac-fetch-trace-excerpt.json): one successful
  fetch on the Mac, where detached maintenance outlived `git fetch` and wrote
  `objects/info/commit-graphs/`. It was not taken on the runner that failed.

## Provenance (`hosted/github-run-provenance.json`)

For both hosted records the artifact zip hashes to the digest the GitHub API
reports, the record hashes to the value its job printed, and run and job metadata
name head `dbcbc86`. This is platform-reported provenance read with an
authenticated client, **not** a signed attestation.

## Limits

- **One controller** wrote the runner and started every build. Nothing here is a
  third party's independent rebuild.
- Builder fields are what each record says about itself. The Mac record rests on
  its author's word. The two hosted runners share a provider and a workflow.
- One source host and package index for everyone; one interpreter per builder; no
  Windows; no Nix frontend (`eval-nix`).
- The foreign input is synthetic with an absent HTTPS origin; no successful
  `lock fetch` of a **foreign** input, so repair by fetching is untested.
- Both fixtures target `macos`/`launchd`. Cache cases are single-process.
- The hosted rebuild measures the script's `PINNED_REV`, not the commit that
  triggered it, until that constant changes.
- The rebuild experiment measured no release signing, device or VM behavior.
  Separately, [PR 138](https://github.com/frdminc/tendcf/pull/138) merged at
  [`5d1bb27`](https://github.com/frdminc/tendcf/commit/5d1bb27b9875cc7aa48f1e53b7e2a723309613a8),
  and the release tests passed on the PR head
  [`d12011b`](https://github.com/frdminc/tendcf/commit/d12011b66c0e91353b6d545c05d9b135079cd1e5)
  in run [46341960498](https://github.com/frdminc/tendcf/actions/runs/46341960498).
  Those results are not part of this study's records or counts.
