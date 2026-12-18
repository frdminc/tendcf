# Golden-State Verification Harness (`tests/golden_state/`)

Hermetic, pure-stdlib **synthetic-parity** differential verification harness for Issue `#164`: validates representative **Podman** and **Nix** Schema `v11` goal-file fixtures, converges a clean target home through the real Stage 4 TUF + device pipeline (`tools/v11_device_stage4.py`), and proves exact filesystem equivalence against hand-built synthetic golden trees representing the expected Podman and Nix outputs.

> **Scope note:** Neither `fixtures/nix/config.nix` nor the `user-scope.yml` fixtures drive live translation in this slice, and live Podman/Nix daemon execution and native-output capture remain deferred follow-ups under `#164` (see [Deferred follow-ups](#deferred-follow-ups-under-164) below).

## Running the suite

Zero root privileges, zero third-party Python packages, zero running Podman daemon, and zero `nix` binary are required:

```sh
python3 -I -S -m unittest discover -s tests/golden_state -v
```

You can also invoke the standalone capture/compare CLI directly:

```sh
python3 -I -S tests/golden_state/golden_state.py capture <dir>
python3 -I -S tests/golden_state/golden_state.py compare <golden_dir> <target_dir>
```

## Layout

- `golden_state.py` — Pure-stdlib deterministic filesystem snapshotter (`capture_golden_tree`), manifest serializer (`GoldenManifest`), comparator (`compare_manifests`, `compare_trees`), and structured diagnostics (`GoldenDiff`, `GoldenMismatchError`).
- `test_golden_state.py` — Pure-stdlib `unittest` suite exercising Schema `v11` contracts, `tools/projector.py` parity, real Stage 4 TUF quarantine/stage/apply/doctor convergence for Podman and Nix, and discriminating negative tests.
- `fixtures/` — Synthetic, public-safe Podman and Nix source files, Site Model `user-scope.yml` authoring inputs, and canonical RFC 8785 JCS Schema `v11` goal files. Fixtures live here (never under `examples/`) so `tools/schema_lint.py`'s strict `examples/` schema-pairing checks stay undisturbed.

### Podman fixtures (`fixtures/podman/`)

- `files/containers.conf` (`0644`), `files/storage.conf` (`0644`), `files/registries.conf` (`0644`), and `files/auth.json` (`0600` private-mode placeholder) — rootless Podman client configuration files.
- `quadlets/app-cache.container`, `quadlets/app-net.network`, `quadlets/app-data.volume` — Quadlet units packaged as deterministic USTAR `artifact-tree` `podman-quadlets` and exposed via digest-bound symlinks under `.config/containers/systemd/`.
- `user-scope.yml` — Site Model authoring fixture validating against [`schema/user-scope.schema.json`](../../schema/user-scope.schema.json).
- `goal-file-user-scope.json` — Canonical JCS Schema `v11` goal file (`supervisor: launchd`, State 1) binding exact SHA-256 digests and sizes to `files/` and the deterministic `quadlets/` USTAR archive, plus a `third-party` `link-writer` claim.
- `goal-file-systemd-units.json` — Canonical JCS Schema `v11` system-scope fixture (`supervisor: systemd`, `wanted_by: "multi-user.target"`) expressing a representative `podman-app-cache.service` unit, `podman-info-ready` interlock, and `podman-app-*` `cfengine` `unit-writer` claim (distinct from the rootless user-scope `quadlets/app-cache.container` fixture whose `[Install]` specifies `WantedBy=default.target`).

### Nix fixtures (`fixtures/nix/`)

- `config.nix` — Representative pure synthetic declarative Nix expression describing the user-scope profile layout.
- `files/nix.conf` (`0644`) and `files/nix-env-check` (`0755` executable helper) — standalone managed user-scope files.
- `profile/git/config`, `profile/ripgrep/ripgreprc`, and `profile/bin/profile-banner` (`0755` -> normalized to `0555` in read-only generation storage) — immutable `artifact-tree` `nix-home-profile` mirroring a Nix profile closure.
- `user-scope.yml` — Site Model authoring fixture validating against [`schema/user-scope.schema.json`](../../schema/user-scope.schema.json).
- `goal-file-user-scope.json` — Canonical JCS Schema `v11` goal file (`supervisor: launchd`, representing `nix-darwin` / Nix-evaluated user-scope dotfiles) with exact SHA-256 digests, executable bit preservation, and a `homebrew` `link-writer` claim.
- `goal-file-nixos-passthrough.json` — Canonical JCS Schema `v11` NixOS passthrough goal file (`supervisor: nixos`, `supervision.coverage: deliberately-unmanaged`, projecting to `{"vars":{}}`).

## Metadata and digest comparison rules

`golden_state.py` traverses trees strictly through pinned directory file descriptors (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, `os.listdir(dir_fd)`, `os.lstat(..., dir_fd=...)`, `os.open(..., O_NOFOLLOW, dir_fd=...)`, `os.readlink(..., dir_fd=...)`) with inode/metadata consistency re-checks, and fails closed (`UnsupportedFileTypeError` / `GoldenStateError`) on unexpected FIFOs, sockets, device nodes, or concurrent replacements. CLI exits `0` on match, `1` on drift, and `2` on operational/input error:

1. **Structural presence & entry type:** Reports `missing`, `extra`, and `type_mismatch` (`regular`, `dir`, `symlink`) without ever dereferencing symlinks during tree walking.
2. **Permissions (`stat.S_IMODE`):** Verifies exact permission bits on regular files (`0600` vs `0644` vs `0755`) and directories (`0755` vs `0700`).
3. **Logical owner and group:** Normalizes numeric `(uid, gid)` via caller-supplied or OS `pwd`/`grp` resolvers so unprivileged hermetic runs verify ownership without root while still catching `owner_mismatch` / `group_mismatch`.
4. **Symlink targets & payload integrity:** Compares exact `os.readlink` values (`symlink_target_mismatch`). Supports optional logical store-prefix mapping (e.g. mapping a native Nix/Podman store root and a `tendcf` `<state_dir>/generations/sha256-<hex>` root to the same logical token) paired with explicit dereferenced payload SHA-256 verification (`symlink_content_sha256_mismatch`).
5. **Fast path + cryptographic integrity:** Verifies byte length (`size_mismatch`), optional mtime normalization or nanosecond tolerance (`mtime_mismatch`), and SHA-256 digests (`sha256_mismatch`) across either the full tree (`hash_all=True`, default) or targeted critical globs (`hash_all=False, critical_globs=(...)`), plus a canonical manifest digest (`GoldenManifest.tree_digest()`).

## Schema v11 supervisor & NixOS passthrough boundaries

- **Darwin-first user scope (Schema `v11`, State 1):** [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json) currently admits `artifact-tree`, `file`, `symlink`, and `link-writer` exclusively on `launchd` hosts. On `systemd` and `runit` hosts those four kinds remain structurally forbidden until State 2 widens Linux user-scope support under a counted schema version bump (`v12+`). Accordingly, `fixtures/podman/goal-file-user-scope.json` and `fixtures/nix/goal-file-user-scope.json` validate on `launchd`, while `fixtures/podman/goal-file-systemd-units.json` validates Podman Quadlet-generated systemd `service` + `interlock` + `unit-writer` entries on `systemd`.
- **NixOS passthrough boundary preserved:** Per [`docs/architecture/nixos-passthrough-plan.md`](../../docs/architecture/nixos-passthrough-plan.md), live NixOS hosts declare `supervisor: nixos` with `supervision.coverage: deliberately-unmanaged` and forbid CFEngine-managed systemd units and user-scope entries. `fixtures/nix/goal-file-nixos-passthrough.json` and the negative boundary tests in `test_golden_state.py` pin this refusal without weakening it; declarative Nix dotfile convergence is tested in isolated disposable directories / `launchd` user-scope fixtures.

## Deferred follow-ups under #164

The following items remain deferred to subsequent slices under `#164`:

- Live compiler translation of `fixtures/nix/config.nix` and `user-scope.yml` into goal files directly inside the differential test harness.
- Executing real `podman` / Quadlet generator and `nix` / `home-manager` binaries in disposable VMs or containers to capture genuinely tool-generated native golden trees for comparison against `tendcf` convergence.
- Linux user-scope (`systemd` / `runit`) golden-state convergence once State 2 widens Schema `v12+` beyond `launchd`.
