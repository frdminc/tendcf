# Upstream patch overlay

Patches on libntech and cfengine/core that tendcf's shipped policy depends
on, pinned to one upstream commit per component, applied by
[`tools/overlay.py`](../tools/overlay.py). Why it exists, what may go in it, and
how a patch leaves: [`docs/architecture/upstream-overlay.md`](../docs/architecture/upstream-overlay.md).
The issue is [frdminc/tendcf#3](https://github.com/frdminc/tendcf/issues/3).

| Path | What |
| --- | --- |
| `overlay.json` | the manifest: per component, the upstream, the fork, the pinned base, and each patch's provenance (register id, fork branch, upstream PR and its state, what shipped code it protects, when it retires) |
| `libntech/NNNN-*.patch` | `git format-patch` output, applied in order onto `libntech.base` |
| `core/NNNN-*.patch` | the same for cfengine/core, onto `core.base` |

```bash
tools/overlay.py status                                   # what is pinned
tools/overlay.py lint                                     # manifest and files agree (CI, every push)
tools/overlay.py self-test                                # the mechanism works (CI, every push)
tools/overlay.py check libntech --repo ~/src/libntech-overlay --against origin/master   # drift?
tools/overlay.py retired core --repo ~/src/cfengine-core --against upstream/master      # caught up?
tools/overlay.py apply core --checkout <clean checkout at core.base>                    # build input
```

Every file here is generated from a fork branch by `tools/overlay.py export`;
edit the fork, re-export, commit. Hand-editing a `.patch` loses the
provenance the `From` line carries, and `lint` will say so.

## License

The patches keep their upstream projects' licenses (recorded per path in the
root [`REUSE.toml`](../REUSE.toml)): `core/*.patch` are `LicenseRef-CFEngine-core-GPL-3.0-only-linking` (full text in `LICENSES/`), which is
cfengine/core's GPL version 3 with its explicit permission to link with
OpenSSL, BerkeleyDB and PCRE2, and `libntech/*.patch` are `Apache-2.0`, which is
libntech's license. Copyright is held by Northern.tech AS for upstream context
and by Freedom Included / Daniel Joseph Barnhart Clark for our changes, which are
offered upstream under those same terms. The manifests (`overlay.json`,
`fork.json`) and this README are tendcf's own `GPL-3.0-or-later`.
