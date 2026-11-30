# Rebuild evidence, stricter record checks (2026-11-29 local, 2026-11-30 UTC)

Issue [#137](https://github.com/frdminc/tendcf/issues/137). A repeat of the
[v2 study](../rebuild-v2/README.md) with `compiler/scripts/rebuild_evidence.py`
at commit `213b6331978948bd0674e3261f830610773759e0` (file sha256 `94ece63d…`,
the same in all three records), after an external review of head
[`2f3f55d`](https://github.com/frdminc/tendcf/commit/2f3f55df57d2ce5da8a42e56a426774bf5f4c9d6)
found that `compare` accepted incomplete or self-contradicting records. The
compiler under test is unchanged: revision
`f3a2dc3dca5f2b5154379ab5333b148f5e0d24eb`, tree `65843cd9…`. Record format,
case set, situations and limits are as in v2.

| Record | Kind | Arch | Python | Attempts, cases each |
|---|---|---|---|---|
| `hosted/record-ubuntu-24.04.json` | GitHub-hosted runner | Linux x86_64 | 3.12.3 | 2 pass, 83 |
| `hosted/record-ubuntu-24.04-arm.json` | GitHub-hosted runner | Linux aarch64 | 3.12.3 | 2 pass, 83 |
| `record-local-macos.json` | operator's Mac, no provenance | macOS arm64 | 3.15.2 | 2 pass, 83 |

All report uv 0.13.10 and git 2.56.1. Hosted run
[46345925112](https://github.com/frdminc/tendcf/actions/runs/46345925112)
succeeded, including its `compare` job. `hosted/github-run-provenance.json` ties
both artifacts to that run and head (platform-reported, not a signed
attestation).

## Results

- `compare-three-builders.json`: `agreement`, `outputs_agree` and
  `commands_as_expected` true, no problems. Each attempt has 38 refused, 22
  accepted and 5 repaired commands and 18 checks. The pinned goal file digest is
  `7ed6fb13…`, as in v2.
- Public-pin probe: accepted with the cache unchanged in all 6 attempts here (4
  hosted, 2 Mac). The one earlier failed probe stays recorded in the
  [first study](../rebuild-2026-11-29/README.md) and open in
  [#139](https://github.com/frdminc/tendcf/issues/139); these passes do not show
  it is fixed.
- `compare-archived-v2.json`: the untouched v2 records, replayed through the
  stricter `compare` (made on the Mac), also report agreement with no problems.

## What the stricter `compare` requires

```sh
python3 -I compiler/scripts/rebuild_evidence.py compare --attempts 2 \
    --expect local-macos --expect github-ubuntu-24.04 \
    --expect github-ubuntu-24.04-arm RECORD...
```

Per record: at least the stated number of attempts, numbered from 1, and the
network profile declared. Per attempt: exactly the study's case ids with their
expected outcomes, the seven digests, and raw exit, cache and output fields that
fit each recorded outcome. A public-pin check marked true needs an unchanged
cache. Tests in `compiler/tests/test_evidence_rebuild.py` damage copies of the
v2 records and expect disagreement.

These are completeness and consistency checks. A record edited consistently, or
one that never came from a run, still passes; trust in the content rests on the
provenance above (hosted) or the author's word (Mac).
