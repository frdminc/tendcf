# Staged Schema v11 Negative Fixtures (`frdminc/tendcf#156`)

Each directory overlays one or more canonical files from `examples/v11/` and MUST fail with **every** emitted leaf finding matching the exact sub-coded rule class and **every** pinned claim in `Caught by` (verified by `tools/schema_v11_lint.py` via `tools/schema_lint.py`, rejecting any unrelated or sibling error).

| Case | Caught by | What it proves |
| --- | --- | --- |
| `01-systemd-file` | schema (`path:/domains/ade-capsule/entries`, `false`) | D1: darwin-first gate forbids `file` on `systemd` hosts |
| `02-runit-symlink` | schema (`path:/domains/dev-links/entries`, `false`) | D1: darwin-first gate forbids `symlink` on `runit` hosts |
| `03-nixos-link-writer` | schema (`path:/domains/ade-capsule/entries`, `false`) | D1: darwin-first gate forbids `link-writer` on `nixos` hosts |
| `04-systemd-artifact-tree` | schema (`path:/domains/ade-capsule/entries`, `false`) | D1: darwin-first gate forbids `artifact-tree` on `systemd` hosts |
| `05-comprehensive-dev-path-symlink` | schema (`path:/domains/ade-capsule/entries/symlink//Users/djbclark/.claude/skills/steps/target`, `required`) | D2: `comprehensive` domain forbids raw `dev_path` symlink targets |
| `06-symlink-unknown-tree` | goal cross-file (unknown-tree) | D2: symlink `target.tree` must resolve to a same-domain `artifact-tree` |
| `07-orphan-artifact-tree` | goal cross-file (orphan-tree) | D2: every declared `artifact-tree` must be referenced by at least one same-domain `symlink` |
| `08-symlink-relpath-dotdot` | schema (`path:/domains/ade-capsule/entries/symlink//Users/djbclark/.claude/skills/steps/target/relpath`, `pattern`) | D2: `relpath` forbids `..` traversal segments |
| `09-file-root-path` | schema (`path:/domains/ade-capsule/entries/file`, `propertyNames`, `pattern`) | Canonical non-root path: bare `/` is forbidden as a `file` destination |
| `10-file-inline-content` | schema (`path:/domains/ade-capsule/entries/file//Users/djbclark/.local/libexec/ade/mcp-lazy/content`, `required`, `missing:blob`; `path:/domains/ade-capsule/entries/file//Users/djbclark/.local/libexec/ade/mcp-lazy/content`, `additionalProperties`) | D3: `file.content` admits TUF release blob only (no `inline` text) |
| `11-file-blob-too-large` | schema (`path:/domains/ade-capsule/entries/file//Users/djbclark/.local/libexec/ade/mcp-lazy/content/blob/size_bytes`, `maximum`) | D3/O-3: `file.content.blob.size_bytes` capped at 16 MiB (16777216) |
| `12-file-setuid-mode` | schema (`path:/domains/ade-capsule/entries/file//Users/djbclark/.local/libexec/ade/mcp-lazy/mode`, `pattern`) | D6/G-3: global v11 `file.mode` `^0[0-7]{3}$` forbids setuid/setgid/sticky |
| `13-link-writer-whole-dir-wildcard` | schema (`path:/domains/ade-capsule/entries/link-writer`, `propertyNames`, `pattern`) | D4: `link-writer` forbids whole-directory `/*` wildcard |
| `14-link-writer-dotfile-wildcard` | schema (`path:/domains/ade-capsule/entries/link-writer`, `propertyNames`, `pattern`) | D4: `link-writer` forbids `/.*` dotfile wildcard |
| `15-link-writer-cfengine-writer` | schema (`path:/domains/ade-capsule/entries/link-writer//Users/djbclark/.claude/skills/paseo*/writer`, `enum`) | D4: `link-writer` is non-`cfengine` co-writers only |
| `16-link-writer-operator-writer` | schema (`path:/domains/ade-capsule/entries/link-writer//Users/djbclark/.claude/skills/paseo*/writer`, `enum`) | D4: `link-writer` excludes `operator` blind-spot writer |
| `17-link-writer-overlap-writers` | goal cross-file (link-writer-overlap) | D4: no two `link-writer` keys may overlap |
| `18-link-writer-overlap-symlink-f1` | goal cross-file (link-writer-collision) | D4/F-1: `link-writer` `paseo*` collides with declared `symlink` `paseo-screen` |
| `19-duplicate-path-file-and-symlink` | goal cross-file (duplicate-path) | Destination `abs_path` cannot be claimed by both `file` and `symlink` |
| `20-ancestor-path-overlap` | goal cross-file (ancestor-overlap) | A managed `file`/`symlink` path cannot be a proper ancestor of another managed path |
| `21-privileged-accept-missing-briefing-sha256` | schema (`path:/`, `required`, `missing:briefing_sha256`) | D3/O-2: `per-change` `privileged` `accept` MUST bind `briefing_sha256` |
| `22-artifact-tree-privilege-propagation-g1` | family (ceremony) (`approval-record.json`) | G-1: `artifact-tree`-only change backing `.claude/skills/steps` MUST derive `privileged` |
| `23-privileged-paseo-symlink-asserted-ordinary` | family (ceremony) (`approval-record.json`) | D6: symlink targeting `.paseo/config.json` MUST derive `privileged` |
| `24-privileged-link-writer-asserted-ordinary` | family (ceremony) (`approval-record.json`) | D4/H5: ownerless `link-writer` claim fails closed to `privileged` (see fixture `48` for privileged `link-writer` R1 carve-out) |
| `25-tuf-target-digest-mismatch` | v11 target cross-file (digest-mismatch) | F-5/G-8: `targets/blobs/sha256-<hex>` path hex MUST equal `hashes.sha256` |
| `26-tuf-target-human-blob-name` | schema (`path:/signed/targets`, `propertyNames`, `pattern`) | F-5/G-8: TUF blob targets MUST be content-addressed |
| `27-baseline-accept-missing-briefing-sha256` | schema (`path:/`, `required`, `missing:briefing_sha256`) | D3/O-2: `per-change` `baseline` `accept` MUST bind `briefing_sha256` |
| `28-lying-coverage-old-downgrade` | family (apply) | PR #158 Astra H1 / Fable H1: lying `coverage_changes.old` (`undeclared` when baseline is `comprehensive`) refused |
| `29-retreat-undeclared-with-surviving-entries` | family (apply) | PR #158 Astra H1 / Fable H1: retreating populated `dev-links` domain to `undeclared` without entry-removal hunks refused |
| `30-ancestor-overlap-with-intervening-sibling` | goal cross-file (ancestor-overlap) | PR #158 Astra M1 / Fable H2: intervening sibling `app-old` (`-` < `/`) must not hide `app` vs `app/child` ancestor overlap |
| `31-darwin-case-variant-privileged-path` | family (ceremony) (`approval-record.json`) | PR #158 Astra H2 / Fable H3: case-variant `.CLAUDE/skills/evil` MUST derive `privileged` on Darwin APFS |
| `32-darwin-private-etc-outside-home-privileged` | family (ceremony) (`approval-record.json`) | PR #158 Astra H2 / Fable H3+H5: `/private/etc/sudoers.d/tendcf` (`owner: root`, outside home) MUST derive `privileged` |
| `33-darwin-case-variant-f1-link-writer` | goal cross-file (link-writer-collision) | PR #158 Astra H2 / Fable H3: case-variant `Paseo-screen` collides with `link-writer` `paseo*` on Darwin APFS |
| `34-darwin-case-duplicate-managed-path` | goal cross-file (duplicate-path) | PR #158 Astra H2 / Fable H3: case-only duplicate `Steps` vs `steps` refused under Darwin comparison key |
| `35-link-writer-nested-under-managed-symlink` | goal cross-file (link-writer-collision) | PR #158 Fable M1 / Astra M1: `link-writer` nested inside a managed symlink (`steps/vendor*`) is refused |
| `36-standing-application-privileged-r1-carveout` | family (standing-r1-carveout) (`approval-application.json`) | PR #158 Astra H3 / Fable H4+M5: standing application cannot cover privileged `artifact-tree` content hunk (R1 carve-out) |
| `37-overwrite-on-ordinary-path-asserted-ordinary` | family (ceremony) (`approval-record.json`) | PR #158 Fable M7: `conflict_policy: overwrite` elevates even non-privileged `~/Documents/notes.txt` to `privileged` |
| `38-tuf-missing-referenced-blob-target` | v11 target cross-file (missing-target) | PR #158 Astra M2 / Fable M4: referenced `file` blob missing from release targets |
| `39-tuf-blob-length-mismatch` | v11 target cross-file (length-mismatch) | PR #158 Fable M4: goal `size_bytes` MUST equal release target `length` |
| `40-manifest-tuf-disagreement` | v11 target cross-file (manifest-tuf-mismatch) | PR #158 Astra M2: `job-a-manifest.json` and `tuf-targets.json` must agree on lengths and digests |
| `41-version-bump-equal-refused` | family (version-bump) | PR #158 Astra M5: `version_bump` requires strictly increasing `new > old` (refusing `11 -> 11`) |
| `42-ownerless-first-adoption-tombstone-asserted-ordinary` | family (ceremony) (`approval-record.json`) | PR #158 Astra R2 H2 / Fable R2 M1: ownerless first-adoption tombstone (`None -> absent`) in another user's home fails closed to `privileged` |
| `43-darwin-data-volume-alias` | goal cross-file (darwin-alias) | PR #158 Astra R2 H1 / Fable R2 L1: unresolved `/System/Volumes/Data/...` firmlink alias refused offline |
| `44-standing-application-system-state-ancestor-r1-carveout` | family (standing-r1-carveout) (`approval-application.json`) | PR #158 Astra R2 H1: proper ancestor `/opt` of system validator state `/opt/tendcf` is on the R1 carve-out |
| `45-revocation-wrong-grant-state-active` | family (event-kind) (`approval-revocation.json`) | PR #158 Astra R2 M3: schema-valid gen-2 active enrollment renewal cannot pass as `approval-revocation.json` |
| `46-tuf-missing-policy-tree` | v11 target cross-file (missing-policy-tree) | PR #158 Astra R2 M4: release manifests cannot omit mandatory `targets/policy-tree.tar` |
| `47-darwin-volfs-and-volumes-alias` | goal cross-file (darwin-alias) | PR #158 Fable R3 M1: unresolved `/Volumes/...` (and `/.vol/...`) Darwin alias prefix refused offline |
| `48-standing-application-privileged-link-writer-r1-carveout` | family (standing-r1-carveout) (`approval-application.json`) | PR #158 Fable R3 L3: `privileged` standing grant cannot add a `link-writer` claim intersecting `.claude/skills/` (D4 R1 carve-out) |
| `49-standing-application-privileged-symlink-r1-carveout` | family (standing-r1-carveout) (`approval-application.json`) | 2026-12-02 `/steps` ruling: `privileged` standing grant cannot add a privileged `dev_path` symlink at `/Users/djbclark/.zshrc` (all privileged `symlink` hunks join R1 carve-out) |
| `50-darwin-canonical-casefold-duplicate-path` | goal cross-file (duplicate-path) | PR #159 Fable M3: `U+0390` vs `U+03AA U+0301` (both NFC, both UCD 14.0 safe, same APFS file) MUST collide under canonical caseless closure `toNFC(toCasefold(toNFD(x)))` |
