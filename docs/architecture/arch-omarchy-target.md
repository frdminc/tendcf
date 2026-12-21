# Arch Linux / Omarchy target specification (issue #166)

> Status: architecture spec and hermetic contract slice (`schema_version`
> stays `11`, no schema bump). Extends [`linux-targets.md`](linux-targets.md) §6
> after the `pacman` backend landed in PR #221 (`afe16d8`).

## 1. Status and scope

Arch Linux and **Omarchy** (`aarch64` edge and `x86_64`) run stock `systemd`
as PID 1 with `pacman`/ALPM package management, a usr-merged filesystem
(`/lib -> usr/lib`, `/bin -> usr/bin`, `/sbin -> usr/bin`, `/usr/sbin -> bin`),
Limine UKI boot entries, Snapper Btrfs snapshots, and a Hyprland desktop.

This document specifies:

1. Host and user-scope ownership boundaries between Omarchy/Arch and `tendcf`
   (§2).
2. The planned portable CFEngine fork artifact and `LD_LIBRARY_PATH=/opt/tendcf/lib`
   packaging model for `aarch64` and `x86_64` (§3).
3. The implemented read-only `pacman -Qo --` / `-Ql` unit-package ownership
   contract in [`tools/unit_classifier.py`](../../tools/unit_classifier.py) (§4).
4. Non-intrusive safety rules for opportunistic local `Try Omarchy`
   (`127.0.0.1:2222`) VM probing (§5).
5. Honest verification limits separating what is proven here from deferred
   work (§6).

Already on `master`:

- `tools/unit_classifier.py`: read-only `pacman` backend (`--pkg-manager`,
  `--pacman-dbpath`, K7 positive-control check, `-Qo --` / `-Ql` cross-check).
- [`tests/unit_classifier/test_pacman_classifier.py`](../../tests/unit_classifier/test_pacman_classifier.py):
  50 hermetic tests covering `pacman` classification, symlinks, fail-closed
  parsing, backend selection, allowlist enforcement, and subprocess execution
  against a synthetic ALPM DB.
- [`docs/architecture/linux-targets.md`](linux-targets.md) §6: summary entry.

Added in this slice:

- This specification (`docs/architecture/arch-omarchy-target.md`).
- [`tests/unit_classifier/test_arch_omarchy_contract.py`](../../tests/unit_classifier/test_arch_omarchy_contract.py):
  pure-stdlib (`python3 -I -S -B -W error`) contract tests using a synthetic
  `FakeArchEnv` configured with `pkg_manager="pacman"` and `--dbpath`.

Not changed in this slice: `tools/unit_classifier.py`,
`docs/architecture/linux-targets.md`, `policy/*`, `schema/*` (still
`schema_version: 11`), `AGENTS.md`, `docs/agents/*`, or `.github/workflows/*`.

## 2. Host architecture and ownership boundaries

### 2.1 Boundary matrix

| Subsystem | Authority | Typical paths | `tendcf` system-scope | `tendcf` user-scope | Preserved invariant |
| --- | --- | --- | --- | --- | --- |
| Base OS and Omarchy packages | `pacman` / ALPM, `omarchy update` | `/var/lib/pacman/local/`, `/usr/bin/`, `/usr/lib/systemd/system/`, package-shipped `/etc/systemd/system/*.d/*.conf`, `/etc/pacman.d/hooks/`, `/usr/share/libalpm/hooks/`, vendor aliases/masks | Read-only ownership queries (`pacman -Qo --`, `pacman -Ql`); vendor units covered by `unit-package` claims | None | Never invoke `pacman -S`/`-Sy`/`-R`/`-U`/`-Qm` or AUR helpers (`yay`/`paru`/`makepkg`); never install/edit pacman hooks or overwrite package-owned units |
| Bootloader and UKI | Limine, initramfs/UKI tooling | EFI System Partition, Limine config, UKIs, boot entries | Forbidden (no service/policy actuation) | None | Boot entries and UKI regeneration stay outside `tendcf` |
| Snapshots and rollback | Snapper, Btrfs | `/.snapshots/`, `/etc/snapper/` | Forbidden (no policy mutation of Snapper state) | None | Opt-in destructive tests take rollback snapshots externally before running |
| Desktop session | Hyprland, Omarchy defaults, `systemd --user` | `~/.config/*`, `~/.local/*`, `~/.config/systemd/user/`, `/usr/lib/systemd/user/` | Out of scope (`unit_classifier.py` queries system manager only, never `--user`) | Deferred (see §2.3) | User desktop configuration is never modified by system-scope scans or probes |
| `tendcf` runtime | `tendcf-install` | `/opt/tendcf/` (root-owned, no `g+w`/`o+w`), `<workdir>/inputs/`, `<workdir>/data/host_specific.json`, `/etc/systemd/system/tendcf-execd.service`, optional `tendcf-audit-shipper.{service,timer}` | Owns runtime tree and exact `tendcf-install` unit claim | None | Matches [`deploy/linux/README.md`](../../deploy/linux/README.md) root-owned layout |
| `tendcf`-managed host services | `cfengine` | `/etc/systemd/system/<id>` (e.g. `tendcf.canary.service`) | Renders, reloads, enables/starts, or tombstones only units with explicit `cfengine` `unit-writer` and `service` entries | None | Never claims a `pacman`-owned vendor unit; conflicts surface as `two-writers` |

### 2.2 Preserved Omarchy invariants

- **`omarchy update`:** Omarchy ships rolling OS and desktop defaults updated
  through `omarchy update` and `pacman`. `tendcf` treats `pacman`-owned units
  and drop-ins as vendor-tier artifacts and must not install competing
  `cfengine`-claimed units under those names or run package mutations.
- **Limine UKI and Snapper rollback:** `tendcf` policy, installers, and test
  harnesses must not edit Limine boot entries, rebuild UKIs, delete Btrfs
  snapshots, or alter Snapper configs. Rollback relies on Snapper remaining
  solely under operator/OS control.
- **No takeover of existing `pacman` services:** if an operator or policy
  mistakenly attaches a `cfengine` `unit-writer` claim to a `pacman`-owned
  vendor unit (or drops an unclaimed local fragment/drop-in/mask over it), the
  unit classifier reports `two-writers` rather than normalizing the collision.

### 2.3 Isolation from user-scope domains

- System-scope unit reconciliation (`tools/unit_classifier.py`) inspects only
  the system `systemd` manager (`/run/systemd/system`) and system load paths
  returned by `systemd-analyze unit-paths`. It never calls `systemctl --user`
  and never inspects `~/.config/systemd/user/` or Hyprland dotfiles.
- In [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json)
  (`schema_version: 11`), the user-scope kinds (`artifact-tree`, `file`,
  `symlink`, `link-writer`) are darwin-first and structurally forbidden on
  `systemd`, `runit`, and `nixos` hosts. Extending user-scope management to
  Arch/Omarchy desktop files requires a separate design and a counted
  `schema_version` bump.

### 2.4 Arch-specific fail-closed boundaries (AUR, foreign packages, partial upgrades, pacman hooks)

Without settling any future schema bump or privileged-enforcement ruling, the
Arch/Omarchy target contract preserves four fail-closed Arch boundaries:

- **AUR helpers forbidden:** `yay`, `paru`, and `makepkg` are outside
  `ALLOWED_COMMANDS` (`Env.run()` refuses them with `PermissionError`).
  `tendcf` never invokes AUR helpers or builds/installs AUR packages.
- **Foreign packages (`pacman -U` / AUR):** packages installed locally via
  `pacman -U` or an AUR helper still reside in the local ALPM database, so
  `pacman -Qo --` and `pacman -Ql` classify them identically to repository
  packages. Undeclared foreign package owners surface as `extra` (rule 8), and
  the classifier never runs `pacman -Qm` (refused by `ALLOWED_COMMANDS`).
- **Partial upgrades forbidden:** `tendcf` never runs `pacman -Sy` or partial
  package-database syncs (`-Sy`, `-Sy <pkg>`, `-S`, `-Syu`, `-R`, `-U` are all
  refused by `ALLOWED_COMMANDS`); only read-only `-Qo --` and exact `-Ql` are
  permitted.
- **Pacman / `libalpm` hooks forbidden:** `tendcf` policy, classifiers, and
  installers must not install, modify, or delete hooks under
  `/etc/pacman.d/hooks/` or `/usr/share/libalpm/hooks/`, because package
  transactions execute hooks that can reload `systemd`, rebuild initramfs/UKIs,
  or trigger Snapper snapshots outside `tendcf`'s consent boundary.

## 3. Portable CFEngine fork artifact and packaging plan

### 3.1 Build configuration (`aarch64` and `x86_64`)

Target artifacts follow the existing Debian 13 pattern in
[`.github/workflows/linux.yml`](../../.github/workflows/linux.yml) and
[`.github/actions/build-fork/action.yml`](../../.github/actions/build-fork/action.yml):

- Source pin: [`overlay/fork.json`](../../overlay/fork.json) (`core` commit
  and its `libntech` submodule commit).
- Configure flags:
  `./autogen.sh --enable-debug --prefix=/opt/tendcf --with-systemd-service=no`
  so `make install` never writes unit files into `/usr/lib/systemd/system` and
  all binaries target the root-owned `/opt/tendcf` prefix.
- Planned artifact names (not yet built in CI):
  - `cfengine-fork-arch-x86_64.tar.gz`
  - `cfengine-fork-arch-aarch64.tar.gz`
- Self-test gate before packaging (matching `build-fork/action.yml`): fork unit
  tests (`tests/unit`) and acceptance tests covering CMDB loading,
  `--simulate-json`, and `exec_timeout`
  (`00_basics/06_host_specific_data`, `29_simulate_mode`,
  `08_commands/04_exec_timeout`).

### 3.2 Bundled libraries and `LD_LIBRARY_PATH=/opt/tendcf/lib`

From [`linux-targets.md`](linux-targets.md) §3 step 7 (live finding on
`pastebin`, 2026-10-31) and
[`deploy/linux/tendcf-install.sh`](../../deploy/linux/tendcf-install.sh):

- ELF `RUNPATH` on `cf-*` binaries is **not** inherited by `libpromises.so`'s
  own transitive shared-library dependencies (`librsync.so.2*`, `libb2.so.1*`).
  A host without those packages fails at dynamic-link time even when the
  libraries exist in `/opt/tendcf/lib`.
- Packaging must therefore copy the non-base runtime libraries (and symlinks,
  `cp -P`) into `/opt/tendcf/lib/` as root-owned files with no group/other
  write bits:
  - **Path difference vs Debian:** Debian multiarch places libraries under
    `/usr/lib/<arch>-linux-gnu/`; Arch Linux uses `/usr/lib/` (usr-merged). The
    exact runtime closure (`librsync`, `libb2`, and any other non-base library
    linked by `cf-*` or `libpromises.so`) must be confirmed with `ldd` inside a
    minimal Arch container before freezing the bundle list.
- Runtime invocation must preserve `tendcf-install.sh`'s scoping rule:
  - Pass `LD_LIBRARY_PATH=/opt/tendcf/lib` **per-invocation** to `cf-agent`,
    `cf-execd`, `cf-promises`, `cf-key`, and `ldd` — never exported globally,
    so `python3 -I -S` invocations of `projector.py` and `audit_log.py` never
    load bundled C libraries from `/opt/tendcf/lib`.
  - Keep `Environment=LD_LIBRARY_PATH=/opt/tendcf/lib` in
    `tendcf-execd.service` (already written by `tendcf-install.sh`).
  - Run a bare-host verification analogous to
    [`tests/deploy/bare-host-libs.sh`](../../tests/deploy/bare-host-libs.sh)
    (moving system `librsync`/`libb2` aside in a throwaway Arch container) to
    prove the binary fails without `LD_LIBRARY_PATH`, succeeds with
    `/opt/tendcf/lib`, and resolves zero libraries outside `/opt/tendcf` and
    system library directories.

### 3.3 Tarball layout vs future native `PKGBUILD`

1. **Primary (first milestone):** root-extracted portable tarball at `/opt/tendcf`
   matching [`deploy/linux/README.md`](../../deploy/linux/README.md) — carries
   `bin/`, `lib/`, and `share/tendcf/{policy,deploy,bin/projector.py,bin/audit_log.py,REVISION}`.
   It leaves the `pacman` database untouched and uses the existing
   `deploy/linux/tendcf-install.sh` workflow unchanged.
2. **Optional follow-up:** a native Arch `PKGBUILD` / `.pkg.tar.zst` wrapping
   the same `/opt/tendcf` layout and `tendcf-execd.service`. If adopted later,
   it must preserve `/opt/tendcf` root ownership, keep `LD_LIBRARY_PATH=/opt/tendcf/lib`
   on `tendcf-execd.service` (unless depending on Arch's system `librsync`/`libb2`),
   declare ownership explicitly so `unit_classifier.py` classifies the
   packaged `tendcf-execd.service` cleanly rather than as a competing writer,
   and account for `libalpm` hook side effects (installing no custom pacman
   hooks and avoiding silent systemd/UKI/Snapper hook mutations outside
   operator consent).
3. **Rolling-release ABI note:** Arch Linux tracks current `glibc`, `openssl`,
   and `pcre2` without fixed release branches. Portable artifacts should be
   rebuilt periodically against current Arch base images and verified via `ldd`
   on target Omarchy hosts before enforcement.

### 3.4 Arch dependency and CI runner mapping (planned)

- `build-fork/action.yml` currently invokes `/tmp/core/ci/dependencies.sh`,
  whose branch in this repo's CI targets Debian/Ubuntu. An Arch CI job needs an
  explicit `pacman` build-dependency list (to be verified during CI bring-up,
  covering autotools, libtool, compiler, lmdb, pcre2, openssl, librsync, libb2,
  libyaml, python, and test utilities).
- `x86_64` can run in an Arch container (`archlinux:base-devel`) on
  `ubuntu-24.04`, matching how `debian-13` runs today (container mode exercises
  non-systemd refusal paths and bare-host library packaging, not live PID 1
  systemd enforcement).
- `aarch64` requires either an `aarch64` Arch Linux ARM container image on an
  `ubuntu-24.04-arm` runner (after checking image availability/maintenance and
  emulation vs native behavior) or a native Arch `aarch64` host. Live Arch
  PID 1 systemd enforcement is not covered by container jobs.

## 4. `pacman` unit-package ownership semantics

This section records the implemented contract in
[`tools/unit_classifier.py`](../../tools/unit_classifier.py).

### 4.1 Backend selection and CLI/API options

- `PKG_MANAGERS = ("auto", "dpkg", "pacman")`.
- CLI flags: `--pkg-manager {auto,dpkg,pacman}` (default `auto`),
  `--dpkg-admindir DIR`, and `--pacman-dbpath DIR`.
- Selection precedence in `select_pkg_manager(env)`:
  1. Reject unsupported `pkg_manager` values.
  2. Validate `pacman_dbpath` via `_validate_pacman_dbpath`.
  3. Reject setting both `dpkg_admindir` and `pacman_dbpath`, or pairing a
     backend with the other backend's DB-path flag.
  4. Honor explicit `dpkg` or `pacman`.
  5. Under `auto`: pick `dpkg` if `dpkg_admindir` is set, else `pacman` if
     `pacman_dbpath` is set, else `dpkg` if `dpkg-query` is in `PATH`, else
     `pacman` if `pacman` is in `PATH`, else fail closed.
- **No fallback across broken DBs:** if `dpkg-query` is present in `PATH` with
  a broken database, `auto` stays on `dpkg` and fails closed to `incomplete`
  rather than falling back to `pacman`.

### 4.2 Read-only command allowlist and raw-byte capture

`Env.run(argv)` enforces `ALLOWED_COMMANDS` before spawning any subprocess:

- Allowed `pacman` prefixes (after optional leading `--dbpath <dir>`):
  - `("-Qo", "--")` followed by absolute query paths.
  - Exact `("-Ql",)` with **zero** trailing arguments (`pacman -Ql <pkg>` is
    refused with `PermissionError`).
- Every `--dbpath` argument must be a non-empty string that does not start
  with `-` and contains no `\x00`.
- Mutating or unintended invocations (`-S`, `-Syu`, `-R`, `-U`, `-Q`, `-Qi`,
  `-Qo` without `--`, flag-like `--dbpath`, or non-allowlisted tools such as
  `omarchy`, `snapper`, or `limine-update`) raise `PermissionError`.
- For `pacman`, `Env.run()` captures raw bytes and decodes UTF-8 with
  `errors="replace"` instead of Python text mode, preventing universal-newline
  folding of CR/CRLF before strict line validation.

### 4.3 Input validation and schema-version gap

- `PACMAN_PKG_RE`: `^[a-z0-9@_+][a-z0-9@._+-]*\Z` (Arch `PKGBUILD(5)` /
  `libalpm` package names; allows `@`, `_`, and single-character names, and
  forbids leading `-` or `.`).
- `PACMAN_VER_RE`: `^[A-Za-z0-9.+_:~-]+\Z` (covers epochs, `+`, `_`, `.arch1`,
  `~rc1`, and `-pkgrel`).
- `_validate_pacman_dbpath` and `_validate_pacman_query_path` reject non-strings,
  relative query paths, leading `-` on `dbpath`, `\n`, `\x00`, `\ufffd`, and
  ambiguous line separators (`\r`, `\x0b`, `\x0c`, `\x1c`, `\x1d`, `\x1e`,
  `\x85`, `\u2028`, `\u2029`).
- **Schema gap (deferred):** [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json)
  `unit_package_map` currently constrains `writer` to `enum: ["dpkg"]` and
  package keys to Debian Policy 5.6.1 (`^[a-z0-9][a-z0-9+.-]+$`, minimum length
  2, no `@` or `_`). `tools/unit_classifier.py` reads `claims.packages` keys
  without checking the `writer` field, so Arch classification works today in
  the prototype detector without a schema bump. Accepting `"pacman"` and full
  Arch package names in validated goal files requires a coordinated, counted
  `schema_version` bump.

### 4.4 Exit-code contract, batching, and `-Ql` manifest cross-check

- **Batch cap (`PACMAN_MAX_CHUNK = 100`):** `pacman`'s `query_fileowner()`
  increments its return code by `1` for each unowned path in a batch. Capping
  each `-Qo --` batch at `100` paths keeps legitimate miss counts strictly below
  timeout (`124`), not-found (`127`), signals (`>= 128`), and 8-bit wraparound
  (`256`).
- **Strict `-Qo --` validation:**
  - Require `0 <= rc < 124` (reject booleans, negatives, timeouts, signals).
  - Split stdout and stderr strictly on LF (`_split_pacman_lines`), rejecting
    NUL, blank lines, ambiguous separators, and any UTF-8 replacement character.
  - Every stdout line must match `<abs_path> is owned by <pkgname> <version>`
    for a requested path in the batch, with no duplicate owner line per path.
  - Every stderr line must match `error: No package owns </abs_path>` for a
    distinct requested path in the batch.
  - Reject overlap between owned stdout paths and unowned stderr paths, any
    omitted path, and any mismatch `rc != len(nomatch)`.
- **Complete-manifest cross-check (`query_pacman_manifest`, `pacman -Ql`):**
  - Because `pacman -Qo` stops at the first matching package for regular files
    and symlinks, `query_pacman()` always runs `pacman -Ql` and compares every
    queried path against the full ALPM installed-file manifest.
  - Parent directories are canonicalized (`realpath(dirname(path))`) while the
    final filename/symlink component is preserved. This catches a second owner
    recorded via a usr-merged alias (`/lib/systemd/system/foo.service` vs
    `/usr/lib/systemd/system/foo.service`) without collapsing an alias symlink
    onto its target unit.
  - Reject non-zero `rc`, non-empty stderr, malformed lines, duplicate
    `(pkg, canonical_parent_path)` records, lossy UTF-8 near queried or
    control directories (unrelated non-UTF-8 paths elsewhere in `-Ql` are
    tolerated), and ambiguous or missing ownership of `/usr/bin/pacman`.
  - Any discrepancy (`-Qo` owner != sole `-Ql` owner, multiple `-Ql` owners, or
    `-Qo` miss contradicted by `-Ql`) yields `("unknown", reason)` and forces
    the unit and whole scan to `incomplete`.

### 4.5 K7 positive-control DB health check

Before probing units, `pacman_usable(env)` runs `query_pacman(env, ["/usr/bin/pacman"])`.
Because `query_pacman()` executes both `-Qo --` and `-Ql`, an empty, missing,
unreadable, or corrupt ALPM database, a missing `pacman` binary, a launch
`OSError`, a timeout (`rc=124`), or `error: failed to initialize alpm library`
fails closed to `extra_scan: "incomplete"` with zero unit verdicts and no
counter fields (`extra_entries`, `two_writers`, `unmet_absence` omitted). A
broken `pacman` is never interpreted as "unowned".

### 4.6 Verdict parity table

Verdicts match [`schema-v5-dpkg-reconciliation-2026-11-02.md`](schema-v5-dpkg-reconciliation-2026-11-02.md) §3.4 (`judge()` rules 1–11):

| Arch/Omarchy scenario | Claims | Verdict (rule) |
| --- | --- | --- |
| `pacman`-owned unit in `/usr/lib/systemd/system/` | `unit-package` declares owner | `clean` (11) |
| `pacman`-owned unit, drop-in, alias, or mask in vendor/etc dir | `unit-package` declares all owners | `clean` (11) |
| `pacman`-owned unit with undeclared owner (or undeclared co-owner) | Owner missing from `unit-package` | `extra` (8) |
| `tendcf` (`cfengine`) claim on a `pacman`-owned vendor unit (with or without `service` or local copy) | `unit-package` + `unit-writer: cfengine` | `two-writers` (2) |
| Local unowned fragment in `/etc/systemd/system/` hiding a `pacman`-owned vendor unit | Any claims (including `third-party`) | `two-writers` (3) |
| Local unowned drop-in or mask over a `pacman`-owned vendor unit | `unit-package` only (no exact non-`cfengine` claim) | `two-writers` (4) |
| Local unowned drop-in or mask over a `pacman`-owned vendor unit | `unit-package` + exact non-`cfengine` `unit-writer` (e.g. `third-party`) | `clean` (11) |
| Local unowned drop-in or mask under a `cfengine` claim (no vendor fragment) | `unit-writer: cfengine` | `two-writers` (5) |
| Local `cfengine`-claimed unit with `service: absent` still on disk | `unit-writer: cfengine` + `service: absent` | `unmet-absence` (6) |
| Local `cfengine`-claimed unit with no `service` entry | `unit-writer: cfengine` only | `extra` (7) |
| Local `cfengine`-claimed unit with `service: present`, or `tendcf-install` on `tendcf-execd.service`, or `third-party` on external local unit | Matching claim | `clean` (11) |
| Unowned local unit or `pacman`-owned symlink to unowned target | No claim / `unit-package` only | `extra` (10) |
| Unowned alias link not listed in target's effective `[Install] Alias=` | Even with exact `third-party` claim | `extra` (9) |
| Absent/broken/timed-out `pacman`, ALPM init error, multi-owner `-Ql`, contradictory `-Qo`/`-Ql`, dangling symlink, or conflicting service states | Any | `incomplete` (1), summary counts omitted |

### 4.7 Contract test suites

- [`tests/unit_classifier/test_pacman_classifier.py`](../../tests/unit_classifier/test_pacman_classifier.py)
  (already on `master`, 50 tests): exhaustive parser, batching, raw-byte
  capture, symlink, K7, CLI validation, and real-`Env.run()` synthetic ALPM DB
  tests.
- [`tests/unit_classifier/test_arch_omarchy_contract.py`](../../tests/unit_classifier/test_arch_omarchy_contract.py)
  (added here): standalone `FakeArchEnv` contract tests running under
  `python3 -I -S -B -W error` with explicit `pkg_manager="pacman"` and
  `pacman_dbpath` (`--dbpath`), covering Omarchy/Arch vendor units without false
  `two-writers`, `tendcf` vs `unit-package` / non-`cfengine` (`third-party`)
  conflicts, read-only `ALLOWED_COMMANDS` refusal of mutating `pacman -S`/`-R`/`-U`,
  and fail-closed `incomplete` when `pacman` is absent or errors (including a
  real-subprocess `--dbpath` synthetic ALPM DB check).

## 5. Opportunistic `Try Omarchy` (`127.0.0.1:2222`) VM probe safety rules

Per issue `#166`, a developer Mac running `Try Omarchy.app` v1.5.0+
(`omacom/try-omarchy`, `aarch64` Omarchy on QEMU + Apple Hypervisor Framework
+ VirGL) may optionally expose loopback SSH on `127.0.0.1:2222 -> guest :22`
(discoverable via `djbclark-ade`'s `ade-try-omarchy-status` probe). Any helper
or developer workflow that targets it must obey these safety rules:

1. **Never auto-launch or foreground:** `Try Omarchy.app` is a desktop GUI VM.
   Probes and tests must never start, restart, reboot, or steal focus from it
   unless the operator explicitly requests that action.
2. **Passive reachability probe first:** test whether `127.0.0.1:2222` is
   already listening and speaking SSH (or read `ade-try-omarchy-status`) with a
   short connect timeout. Never modify port-forwarding rules, bind `:2222`, or
   store/hardcode guest credentials. Keep SSH host-key verification strict
   (using known-hosts configuration provided by the operator/probe tooling).
3. **Read-only / dry-run default:** opportunistic checks default strictly to
   non-mutating inspection — piping `tools/unit_classifier.py` over SSH (zero
   files installed) and `cf-agent -n`. Never modify `~/.config/*` (Hyprland /
   Omarchy dotfiles), `systemd --user` units, installed `pacman` packages,
   `/var/lib/pacman`, Limine boot entries/UKIs, or Snapper state. Put any
   temporary files inside an unprivileged `mktemp -d` directory and remove them
   on exit.
4. **Opt-in enforcement only with external rollback:** any mutating or
   enforce-mode test on `Try Omarchy` requires an explicit opt-in flag from the
   operator and a pre-test Snapper Btrfs snapshot created outside `tendcf`.
5. **CI remains the primary gate:** an absent, stopped, busy, or unreachable
   `Try Omarchy` VM (or a non-SSH listener on `127.0.0.1:2222`) is always a
   clean skip or fallback — never a test failure or merge blocker.

## 6. Honest verification limits

### 6.1 Verified in this slice

- Pure-stdlib hermetic contract tests in
  `tests/unit_classifier/test_arch_omarchy_contract.py` pass under
  `python3 -I -S -B -W error` (zero warnings, zero bytecode residue, zero
  third-party imports, zero root).
- Existing `tests/unit_classifier/test_pacman_classifier.py` (50 tests) passes
  under `python3 -I -S -B -W error`.
- Cross-reference lint (`tools/xref_lint.py`) and whitespace check
  (`git diff --check`) pass.

### 6.2 Not yet verified / deferred

- **CI wiring gap:** [`.github/workflows/check.yml`](../../.github/workflows/check.yml)
  does **not** run `tests/unit_classifier/`. Meanwhile
  [`.github/workflows/linux.yml`](../../.github/workflows/linux.yml) line 53
  runs `-p 'test_[lps]*.py'`, which matches `test_pacman_classifier.py` but
  does **not** match `test_arch_omarchy_contract.py`. Wiring
  `test_arch_omarchy_contract.py` into CI is pending (workflow files are
  outside this slice).
- **No real Arch/Omarchy `pacman` or ALPM DB tested:** tests exercise canned
  responses and a synthetic Python `pacman` script modeling `pacman 7.0`/`7.1`
  `query_fileowner()` semantics, not a live `pacman` binary or `libalpm`.
- **No live Arch/Omarchy `systemd` probe:** `systemctl` and
  `systemd-analyze unit-paths` behavior on Arch/Omarchy (default units,
  aliases, generator units, `DropInPaths`) has not yet been measured on a real
  Arch host; the 12-directory load-path list mirrors the Ubuntu measurement in
  `schema-v5-dpkg-reconciliation-2026-11-02.md` §6 row 7.
- **No Arch CFEngine fork build or bare-host library artifact yet:** neither
  `x86_64` nor `aarch64` Arch builds, Arch dependency installation, nor the
  Arch bare-host `LD_LIBRARY_PATH=/opt/tendcf/lib` test exist in CI yet.
- **No live `Try Omarchy` (`127.0.0.1:2222`) test run:** no SSH probe or guest
  execution has been performed from this environment.
- **No schema bump:** `schema/goal-file.schema.json` still restricts
  `unit-package` to `writer: "dpkg"` and Debian Policy 5.6.1 package names;
  full Arch schema support (`"pacman"` writer and Arch `PKGBUILD(5)` key
  pattern) requires a coordinated `schema_version` bump.
- **Metadata trust limit (same as `dpkg`, R3b):** `pacman` ownership queries
  establish recorded ALPM database provenance only, not file-hash integrity or
  authorship.
