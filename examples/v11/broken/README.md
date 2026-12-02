# Staged Schema v11 Negative Fixtures (`frdminc/tendcf#156`)

Each directory overlays one or more canonical files from `examples/v11/` and MUST fail in the exact rule class named in `Caught by` (verified by `tools/schema_v11_lint.py` via `tools/schema_lint.py`).

| Case | Caught by | What it proves |
| --- | --- | --- |
| `01-systemd-file` | schema (`allOf`) | D1: darwin-first gate forbids `file` on `systemd` hosts |
| `02-runit-symlink` | schema (`allOf`) | D1: darwin-first gate forbids `symlink` on `runit` hosts |
| `03-nixos-link-writer` | schema (`allOf`) | D1: darwin-first gate forbids `link-writer` on `nixos` hosts |
| `04-systemd-artifact-tree` | schema (`allOf`) | D1: darwin-first gate forbids `artifact-tree` on `systemd` hosts |
| `05-comprehensive-dev-path-symlink` | schema (`required`) | D2: `comprehensive` domain forbids raw `dev_path` symlink targets |
| `06-symlink-unknown-tree` | goal cross-file | D2: symlink `target.tree` must resolve to a same-domain `artifact-tree` |
| `07-orphan-artifact-tree` | goal cross-file | D2: every declared `artifact-tree` must be referenced by at least one same-domain `symlink` |
| `08-symlink-relpath-dotdot` | schema (`pattern`) | D2: `relpath` forbids `..` traversal segments |
| `09-file-root-path` | schema (`propertyNames`) | Canonical non-root path: bare `/` is forbidden as a `file` destination |
| `10-file-inline-content` | schema (`required`) | D3: `file.content` admits TUF release blob only (no `inline` text) |
| `11-file-blob-too-large` | schema (`maximum`) | D3/O-3: `file.content.blob.size_bytes` capped at 16 MiB (16777216) |
| `12-file-setuid-mode` | schema (`pattern`) | D6/G-3: global v11 `file.mode` `^0[0-7]{3}$` forbids setuid/setgid/sticky |
| `13-link-writer-whole-dir-wildcard` | schema (`propertyNames`) | D4: `link-writer` forbids whole-directory `/*` wildcard |
| `14-link-writer-dotfile-wildcard` | schema (`propertyNames`) | D4: `link-writer` forbids `/.*` dotfile wildcard |
| `15-link-writer-cfengine-writer` | schema (`enum`) | D4: `link-writer` is non-`cfengine` co-writers only |
| `16-link-writer-operator-writer` | schema (`enum`) | D4: `link-writer` excludes `operator` blind-spot writer |
| `17-link-writer-overlap-writers` | goal cross-file | D4: no two `link-writer` keys may overlap |
| `18-link-writer-overlap-symlink-f1` | goal cross-file | D4/F-1: `link-writer` `~/.claude/skills/paseo*` collides with declared `symlink` `paseo-screen` |
| `19-duplicate-path-file-and-symlink` | goal cross-file | Destination `abs_path` cannot be claimed by both `file` and `symlink` |
| `20-ancestor-path-overlap` | goal cross-file | A managed `file`/`symlink` path cannot be a proper ancestor of another managed path |
| `21-privileged-accept-missing-briefing-sha256` | schema (`required`) | D3/O-2: `per-change` `privileged` `accept` MUST bind `briefing_sha256` |
| `22-artifact-tree-privilege-propagation-g1` | family (ceremony) (`approval-record.json`) | G-1: `artifact-tree`-only change backing `.claude/skills/steps` MUST derive `privileged`, refusing `ordinary` |
| `23-privileged-paseo-symlink-asserted-ordinary` | family (ceremony) (`approval-record.json`) | D6: symlink targeting `.paseo/config.json` MUST derive `privileged`, refusing `ordinary` |
| `24-privileged-link-writer-asserted-ordinary` | family (ceremony) (`approval-record.json`) | D4/D6: `link-writer` claim inside `.claude/skills/` MUST derive `privileged`, refusing `ordinary` |
| `25-tuf-target-digest-mismatch` | v11 target cross-file | F-5/G-8: `targets/blobs/sha256-<hex>` path hex MUST equal `hashes.sha256` |
| `26-tuf-target-human-blob-name` | schema (`propertyNames`) | F-5/G-8: TUF blob targets MUST be content-addressed (`targets/blobs/sha256-<hex>`) |
| `27-baseline-accept-missing-briefing-sha256` | schema (`required`) | D3/O-2: `per-change` `baseline` `accept` MUST bind `briefing_sha256` |
