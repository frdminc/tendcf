# tendcf

Configuration management for a mixed, intermittently-connected fleet:
Apple Silicon Macs, Linux (x86_64 and aarch64), and Android devices
reached through [Termux](https://termux.dev/).

Most of the configuration will be written by AI coding agents. People
still decide what should happen. A person whose computer is managed
should be able to read a proposed change in ordinary language and refuse
it — using **their** AI, not ours.

Start with [the short introduction](docs/paper/tendcf-introduction.md) for a worked example. The [architecture guide](docs/paper/tendcf-architecture-guide.md) is the vetted current-state description. Where any other
living document disagrees on the current design, **the guide wins**.

Under `~/tendcf-ops/`, each site's inventory and lockfile live in
`tendcf-private-<site>/`. Its optional `tendcf-public-<site>/` companion holds
shared recipes and exports. See the [compiler workspace examples](compiler/README.md#multi-site-workspace-tendcf-workspace-and---site-name).

| Path | What |
| --- | --- |
| [`docs/architecture/architecture-DEFINITIVE-v3.md`](docs/architecture/architecture-DEFINITIVE-v3.md) | Implementer map (decisions, build order, protection). Must agree with the guide. |
| [`docs/paper/tendcf-architecture-paper.md`](docs/paper/tendcf-architecture-paper.md) | Technical paper |
| [`schema/`](schema/), [`examples/`](examples/), [`tools/schema_lint.py`](tools/schema_lint.py) | Site Model contract, fixtures, lint |
| [`examples/broken/`](examples/broken/), [`examples/broken-bytes/`](examples/broken-bytes/), [`examples/broken-projection/`](examples/broken-projection/) | One hundred eighty-seven deliberately broken fixtures (153 + 6 + 28) the lint must catch |
| [`docs/architecture/change-process.md`](docs/architecture/change-process.md) | How a change lands: lockfile, release, rollback, CI gates (issue #2) |
| [`overlay/`](overlay/), [`tools/overlay.py`](tools/overlay.py), [`docs/architecture/upstream-overlay.md`](docs/architecture/upstream-overlay.md) | Patch overlay on libntech / cfengine/core that the generic bundle depends on (issue #3) |
| [`compiler/`](compiler/), [`plugins/`](plugins/) | The `tendcf` compiler (`tendcf compile`; Site Model → per-host goal file; was the separate `frdminc/nix2cf` repository, history preserved) and its in-tree plugins (static import table). See [`compiler/README.md`](compiler/README.md). |

Nothing described here is deployed. Some data formats exist and are
checked. The compiler exists as `tendcf compile` in [`compiler/`](compiler/)
with in-tree plugins under [`plugins/`](plugins/); the rest of it, the
on-device executor, and the consent surface are still to be built.

```bash
tools/schema_lint.py
```

CI runs it on every push and pull request. Locally, it also runs as a
pre-commit hook once git uses this repo's hooks:

```bash
git config core.hooksPath .githooks
```

Every document in this repository is mutable. No file requires a
ceremony, an approval trailer, or a named authorization to edit.

License: [GPL-3.0-or-later](LICENSE), copyright 2026 Freedom Included / Daniel Joseph Barnhart Clark, in the [REUSE 3.3](https://reuse.software/spec-3.3/) layout: license texts in [`LICENSES/`](LICENSES), per-path SPDX metadata in [`REUSE.toml`](REUSE.toml), checked by `reuse lint` in CI. The upstream patches under [`overlay/`](overlay/README.md#license) keep their upstream licenses (`GPL-3.0-only` for CFEngine core, `Apache-2.0` for libntech). The `REUSE.toml` default covers top-level files and the first-party directories it lists, so a file that no annotation matches (under a new top-level directory, or a new `overlay/` subdirectory) fails `reuse lint` unless it carries its own SPDX header or `.license` sidecar; anyone vendoring or copying third-party material into a listed directory must add its SPDX header, a `.license` sidecar, or a `REUSE.toml` entry (as done for the RFC 8785 adaptations in `tools/` and the quoted CFEngine patch).
