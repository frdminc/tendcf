# Linux targets (decided 2026-10-29)

> Operator ruling, 2026-10-29. Status: current. Android/Termux is deferred;
> Linux is the platform for build-order Steps 1 and 3 until further notice.

## 1. Targets

| # | Target | OS | Arch | Role |
| --- | --- | --- | --- | --- |
| T1 | GitHub CI | `ubuntu-24.04`, `ubuntu-26.04` | x86_64; arm64 as smoke row (`-arm` labels) | builds and tests; full VMs with systemd as PID 1, so the adapter runs in enforce mode there |
| T2 | CI, Debian | `debian:13` container job | x86_64 | builds the Debian package, matches T3 |
| T3 | pastebin.xvm.mit.edu | Debian 13 (trixie), kernel 6.12, systemd | x86_64 | first live Linux host: dry-run, then one stateless service enforced |
| T4 | vps-primary | NixOS 26.05, kernel 6.18, systemd | x86_64 | **not in the first milestone** (operator); the first passthrough host (§5) |
| T5 | get.sipb.cloud | NixOS 26.11 (Hyades libkrun microVM, image `forgejo.mit.edu/djbclark/get`) | x86_64 only | the first NixOS host (step 8 stage C, 2026-10-31): carries the fork as a module, `cf-execd` off; disposable, so it goes before vps-primary |
| T6 | podman images | NixOS, Debian 13, Ubuntu 24.04 | x86_64 | on Hyades, as needed |
| T7 | Apple `container` | NixOS, aarch64 | aarch64 | optional local iteration only; prefer CI over Mac resources |

OS and kernel versions for T3 and T4 were read from the hosts on 2026-10-29.
`cf-agent` is not installed on either.

## 2. Build

Every target runs the **full fork build** of CFEngine (security fixes and
`--simulate-json`), built in GitHub CI. CFEngine's supported-platform list
(3.27: Debian 12 and 13, Ubuntu up to 24.04) does not bind us. See the
ruling in [`upstream-overlay.md`](upstream-overlay.md) §2. The NixOS build
is a derivation kept in the host flake, not in this repo.

## 3. Order

| # | Step |
| --- | --- |
| 1 | Record these decisions. |
| 2 | In parallel: CI builds the fork's `cf-agent` on T1/T2 and runs the generic-bundle tests on Linux; read-only probe of T3 (os-release, glibc, systemd version, unit paths and owners). **Started 2026-10-29:** `.github/workflows/linux.yml` builds the commit pinned in `overlay/fork.json` on ubuntu-24.04, ubuntu-26.04, ubuntu-24.04-arm and a `debian:13` container (install tree uploaded for T3), then runs `tests/policy/run.sh` (cf-promises wiring against `examples/host_specific.json`; enforce-mode interlock refusal with no actuation, and the satisfied twin that exposed the 2026-10-29 verdict-ordering defect, fixed in the same change). The pin follows the refreshed `tendcf-integration` (fork `master` + every current fix branch + the `simulate-json` series), see [`upstream-overlay.md`](upstream-overlay.md) §2. T3 probe done (§1). |
| 3 | Fail-closed guard in `policy/tendcf_services.cf`: refuse any unit flavour the bundle does not implement, with a negative test. **Done 2026-10-29:** a present entry is actuated only when its `unit` flavour is `launchd` AND the host is `darwin`; otherwise it is refused and reported by name and flavour. `tests/policy/run.sh` checks 4 (systemd entry, every host) and 5 (launchd entries on a non-Darwin host, CI only). Before this, a systemd entry would have been rendered as a `LaunchDaemons` plist and a launchd entry on Linux handed to a `launchctl` that is not there. |
| 4 | One `schema_version` bump from an adapter prototype: richer goal-file systemd flavour (scope, restart, install target, externally-written unit), writer vocabulary with `dpkg`, `nixos` and `nix-darwin`, and an inventory schema carrying `supervisor` and distro family. **Slice A done 2026-10-31:** the family went to `schema_version: 2` (goal-file, goal-diff and approval-record; every fixture and digest regenerated; case 13 now claims 3). `unit.systemd` gained `restart` (`no`/`on-failure`/`always`) and `wanted_by` (a `*.target`), the two knobs the renderer writes, both explicit. A systemd entry's argv and `working_dir` are held to a safe alphabet (no `"` `\` `$` `%` or control character; `working_dir` limited to `[A-Za-z0-9._+@:-]` segments): refused structurally, not escaped, so a value systemd would re-read never reaches the unit file (`service_present` `allOf`; negative cases 70-72). **Slice B, writers, done 2026-10-31 (`schema_version: 3`):** the writer vocabulary gained `nixos` and `dpkg` (`nix-darwin` was already there) in both the goal file and `launchd-writers`; case 13 claims 4; negative case 73 (unknown writer); `deploy/linux/passthrough/goal-file.json` was the first `nixos`-writer goal file, projecting to `{"vars":{}}`. **Schema v4 (2026-11-01, [schema-v4-reconciliation-2026-10-31.md](schema-v4-reconciliation-2026-10-31.md)):** `supervisor` is a required `device-trust` fact (launchd, systemd, runit, nixos); a `nixos` host carries no service, interlock or unit-writer anywhere, and `nixos` left the writer vocabulary; the passthrough fixture says `supervisor: nixos`; cases 93-112. **Schema v5 (2026-11-02, [schema-v5-dpkg-reconciliation-2026-11-02.md](schema-v5-dpkg-reconciliation-2026-11-02.md), slice S2):** Debian package claims: the `unit-package` kind (binary package names, systemd hosts only), `dpkg` left the `unit-writer` writer vocabulary (a package's units are claimed by a `unit-package` entry, never a writer value) and `tendcf-install` joined it (one unit, `tendcf-execd.service`); the `unit-writer` key grammar is exact names, template keys and prefixes (a systemd prefix belongs to cfengine alone; launchd and runit keep the v4 language); lint overlap, cross-domain and package-uniqueness rules; `report-row` gained `extra_scan`, `two_writers` and `unmet_absence`; cases 113-155. Report-only: v5 prevents no competing write, and the detector itself (S5) is not built. Still deferred: `scope`, externally-written unit, distro family, an inventory schema (spec Q8). |
| 5 | systemd branch of the generic bundle, enforce tests on T1. **Done 2026-10-31 (PR #11):** a present `systemd` entry on a host booted by systemd (`/run/systemd/system`) renders `/etc/systemd/system/<id>` from `policy/templates/systemd.service.mustache`, then `daemon-reload`, `enable`/`disable` per `enabled`, `start` (or `restart` when a running unit changed); a tombstone with a regular unit file present (`isplain`) runs `disable --now`, deletes the file, reloads; a tombstone on an alias link, mask or dangling link is reported (`tombstone not actuated`) and nothing runs (v5 spec S0). State probes are run-cached snapshots, so one run converges and the next issues no `systemctl`. `tests/policy/run.sh` check 6 runs that lifecycle against the real manager on the three ubuntu VM jobs (`TENDCF_TEST_SYSTEMD=1`, passwordless sudo; unit passes `systemd-analyze verify`) and the refusal path on `debian:13` and Darwin; check 4 now uses a runit entry. The prototype's gaps (no restart policy, unescaped argv) closed in step 4 slice A. |
| 6 | Compiler (`tendcf compile`, was nix2cf; map D46): systemd renderer (supervisor from inventory; the `plugins/supervisors/systemd` plugin once the split of [`plugin-layout.md`](plugin-layout.md) lands), the Linux-relevant `TODO(operator)` markers. (~~The `tendcf.lock` consumer~~ dropped 2026-11-13: with the compiler in tendcf there is no `tendcf.lock`.) The compiler emits only the goal file; Augments stay on the device (`projector.py`). |
| 7 | T3 dry-run, then one enforced service. **Dry-run done 2026-10-29:** the `debian:13` CI artifact (`cfengine-fork-debian13`, fork `7363abf43`) installed under `~/cf` on pastebin as the unprivileged user; `tests/policy/run.sh` passes all five checks there, and `cf-agent -n` on `examples/host_specific.json` refuses both entries by name (interlock unmet: the example's caddy path is a Mac path; service: `launchd` flavour on `debian_13`) and touches nothing. Found on the way: the artifact needed `librsync`/`libb2` bundled (now done) and the harness had to own its umask (pastebin is 002). **Enforced service, plan decided 2026-10-31:** the canonical CFEngine shape, not a sudoers rule. pastebin's sudo asks for a password and `~/cf` is user-writable, so a passwordless root `cf-agent` there would be an escalation path; CFEngine's own model is a root-owned install and a root `cf-execd` (book ch. 19, 21, 23; [cf-execd](https://docs.cfengine.com/docs/lts/reference/components/cf-execd), [MPF](https://docs.cfengine.com/docs/lts/reference/masterfiles-policy-framework); an unprivileged `cf-agent` cannot do root work, [CFEngine blog](https://cfengine.com/blog/2024/feature-friday-25-unprivileged-execution)), and our v3 design already self-bootstraps each host. Stage A, one password-sudo session: install `/opt/tendcf` root-owned, place the policy and the canary data, one `cf-agent -K -I` run, inspect. Stage B: enable a root `cf-execd`. The canary is `tendcf.canary.service` (`sleep infinity` as `nobody`), its CMDB data a projection of a schema-valid goal file. No masterfiles framework: the installer copies the policy in as root. The CI build now uses `--prefix=/opt/tendcf` so the binaries' library path is root-owned; `tests/deploy/linux-install.sh` runs the full sequence on the ubuntu VMs. Runbook and files: [`deploy/linux/`](../../deploy/linux/README.md). **Done on pastebin 2026-10-31 (tendcf `8f63225`, fork `b8abf2840`):** operator granted root SSH, so the installer ran as root with no sudoers rule left behind. Stage A: canary rendered, enabled, active as `nobody` with `Restart=on-failure`; a second run issued no `systemctl` command. Stage B: a root `cf-execd` (`tendcf-execd.service`) restored the canary within 3 minutes of a manual stop. Found live, invisible to CI (apt installs librsync there): `RUNPATH` on the `cf-*` binaries is not inherited by `libpromises.so`'s own dependencies, so the bundled `librsync`/`libb2` were not found; the installer and the unit now set `LD_LIBRARY_PATH=/opt/tendcf/lib`. The canary is left running under `cf-execd`; its tombstone is the removal path. |
| 8 | T4: the NixOS passthrough adapter (§5), dry-run first. Then T5/T6/T7. **Probe done 2026-10-31, plan proposed:** [`nixos-passthrough-plan.md`](nixos-passthrough-plan.md). vps-primary's `/etc/systemd/system` is a read-only store symlink, so the generic systemd adapter must refuse there (guard first), and the CFEngine build is a derivation in the host flake. |

## 4. Consequences of deferring Android

1. The `termux` Site Model block, the `runit` goal-file flavour and the
   `android-termux-services` fixture stay. Deleting any is a schema bump
   for nothing. `runit` also covers Linux distributions that use it.
2. Android may still change the adapter shape later; that costs a
   `schema_version` bump and a baseline ceremony per device. Accepted.
3. D18's report rows need a Linux writer. Open. There is no tendcf-agent
   on Linux (`architecture-DEFINITIVE-v3.md` D45: it is Android-only), and
   who owns the SQLite index here is one of D45's open points (its §12).
4. Secrets on a headless host: a secretspec provider must be chosen
   before any `Environment=` is rendered.
5. **`tendcf-validate`** (`architecture-DEFINITIVE-v3.md` D45, operator
   ruling 2026-11-02; the name is the amending session's): the Linux
   device-side component, a Python command (`tools/projector.py` promoted)
   that validates the approved goal file and writes `host_specific.json`
   before cf-agent reads it; no daemon. It is built after schema v5 lands
   (erratum: v5–v9 landed, Schema v11 is live on `master`, `tendcf_validate.py`
   and `approval_enforce.py` are merged, and Linux server/client enforcement
   runs in State 2 Stages 13–14 under [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md))
   and before any further host is enforced. pastebin's canary is the only
   enforced host today; its CMDB data is a projection made in this repo
   and installed by `deploy/linux/tendcf-install.sh install --data`.

## 5. Nix (ruling 2026-10-29)

> Operator goal, 2026-10-29: a person brings their existing NixOS or
> nix-darwin configuration to tendcf **verbatim**, and a person who knows
> the Nix language writes tendcf configuration in it for hosts that are not
> Nix at all (macOS, Debian).

D12 is amended from "Nix modules MAY author the Site Model" to two paths,
both first-class:

1. **Passthrough.** On a host that already runs NixOS or nix-darwin,
   tendcf hands the host's Nix configuration to Nix unchanged. Services,
   packages and files stay Nix's; the supervisor for them is `nixos` (schema v4)
   or the unit writer is `nix-darwin`, not CFEngine. tendcf adds only the thin layer Nix does not
   do: distribution (lockfile, signed release, consent diff, pull),
   reporting, and whatever the configuration leaves out. No rewrite of a
   working configuration is ever required.
2. **Nix as an authoring language.** The Site Model's types are also Nix
   module options (`mkOption`, `mkIf`, `mkDefault`). A site authored in Nix
   evaluates (`nix eval --json --store dummy://` in this plan; the
   `eval-nix` hook that exists today runs
   `nix-instantiate --eval --strict --json`) to Site Model JSON that
   compiles to the same schema-validated goal file as one authored in
   YAML, and the compiler renders it for a launchd or systemd host with no
   Nix installed. The Nix
   frontend is the compiler plugin named `nix2cf` (map D12, D46). The
   person's Nix knowledge carries over; Nix the runtime is not needed on
   the target (D6 unchanged).

YAML and Nix are equal frontends: each fixture authored in Nix has a YAML
twin, and the two must render to byte-identical goal files. Nobody has to
learn Nix; nobody has to abandon it.

Consequences:

1. T4 is a named milestone (Step 8), still after the Debian milestone.
2. nix-darwin on the primary workstation (`architecture-DEFINITIVE-v3.md`
   §14.1) is only about that one host. The nix-darwin passthrough adapter
   is required either way and shares the Step 8 design.
3. The Step 4 schema bump adds `nix-darwin` to the writer vocabulary next
   to `nixos`.
4. Open, decided at Step 8: how a passthrough host's goal file carries the
   Nix side so that the consent diff (`architecture-DEFINITIVE-v3.md` §9)
   still renders in ordinary language. Candidates: the evaluated
   configuration's JSON, or the flake lock plus a Nix-side diff. The Nix
   frontend (path 2) is not built; until it is, the files are YAML.

## 6. Arch Linux / Omarchy (prep slice, #166)

Arch Linux and Omarchy (`aarch64` and `x86_64`) run stock `systemd` as PID 1
with `pacman`/ALPM package management. This prep slice defines the read-only
unit-classification contract and host boundaries without changing the goal-file
schema (`schema_version` stays unchanged).

### 6.1 `pacman` + `systemd` unit-classification contract

1. **Vendor unit directory:** `/usr/lib/systemd/system`. Arch Linux is
   usr-merged (`/lib` symlinks to `usr/lib`) and packages record unit paths
   under `usr/lib/systemd/system/`.
2. **Ownership backend (`tools/unit_classifier.py`):**
   - Auto-selects `dpkg` when `dpkg-query` is in `PATH` and `pacman` when
     `dpkg-query` is absent and `pacman` is in `PATH`, or accepts explicit
     `--pkg-manager dpkg|pacman|auto` (plus `--pacman-dbpath` for synthetic
     local ALPM databases in tests). If `dpkg-query` is present with a broken
     database, `auto` fails closed rather than falling back to `pacman`.
   - Enforces a read-only subprocess allowlist (`pacman -Qo -- <paths>` and
     exact `pacman -Ql`, with optional leading `--dbpath <dir>`): `--` is
     required before path arguments on `-Qo` and `-Ql` takes no extra arguments
     so mutating or unintended query flags cannot be smuggled.
   - **Exact exit-code and complete-manifest cross-check:** batches `-Qo` to at
     most 100 paths (keeping pacman's per-miss exit count strictly below
     timeout `124`, not-found `127`, signal `>= 128`, and 8-bit wraparound),
     requires `rc` to equal the exact count of distinct confirmed misses with
     one answer per requested path, and cross-checks ownership against the full
     installed file manifest (`pacman -Ql`, matching canonical parent paths
     while preserving final symlinks and requiring the positive-control binary
     in every scan manifest) so shared/multi-owner ALPM files (including
     `/lib` vs `/usr/lib` aliases where `-Qo` stops at the first match),
     duplicate manifest records, and unverifiable answers all fail closed to
     `incomplete`.
   - **K7 positive-control DB health check:** before classifying units, probes
     `pacman -Qo -- /usr/bin/pacman` corroborated by `pacman -Ql` and requires
     a valid single package owner. Invalid CLI `--pacman-dbpath` values exit 2
     via `argparse`; invalid API `pacman_dbpath` values, missing binaries,
     spawn failures, empty/unreadable ALPM databases, `error: failed to
     initialize alpm library`, permission errors, timeouts, unexpected stderr
     lines, malformed stdout lines, ambiguous line separators (captured from
     raw bytes without text-mode CR/CRLF folding), lossy UTF-8 decoding in
     `-Qo` or near queried/control directories in `-Ql` (unrelated non-UTF-8
     paths elsewhere in `-Ql` are tolerated), and duplicate/multi-owner records
     all fail closed to `extra_scan: "incomplete"` with counts omitted — a
     broken `pacman` is never treated as "unowned".
   - **Verdict parity:** vendor units owned by declared `unit-package` entries,
     undeclared packages (`extra`), unowned `/etc/systemd/system/` units
     (`extra` unless claimed), local drop-in overrides or masks over
     `pacman`-owned vendor units (`two-writers` unless covered by an exact
     non-`cfengine` `unit-writer` claim), and symlink/alias chains follow the
     same verdict rules as [`schema-v5-dpkg-reconciliation-2026-11-02.md`](schema-v5-dpkg-reconciliation-2026-11-02.md)
     §3.

### 6.2 Omarchy host boundaries

- **`omarchy update`:** Omarchy-shipped packages and system defaults remain
  managed by `pacman` and `omarchy update`; `tendcf` must not compete with
  package-owned vendor units or files.
- **Limine UKI and Snapper Btrfs rollback boundaries:** bootloader/UKI
  generation (Limine) and Btrfs snapshot/rollback metadata (Snapper) sit outside
  `tendcf`'s service actuator. Policy and tests must not implicitly alter boot
  entries, UKIs, or Snapper state.
- **User-scope configuration:** Omarchy desktop files (`~/.config/*`, systemd
  user units) stay isolated from system-scope unit reconciliation.

### 6.3 Opportunistic `Try Omarchy` local testing (non-interference)

When a developer already has a local `Try Omarchy` (`aarch64` Arch/Omarchy) VM
running with loopback SSH reachable, read-only or dry-run checks
(`tools/unit_classifier.py`, `cf-agent -n`) may opportunistically target it as
an extra local check alongside GitHub CI and containers, under strict
non-interference rules:

1. **Never auto-launch:** never start or foreground `Try Omarchy` unasked.
2. **Read-only / dry-run default:** never mutate operator desktop config or
   installed `pacman` packages by default; confine scratch output to
   unprivileged temporary directories.
3. **CI stays primary:** an absent or stopped `Try Omarchy` VM is always a clean
   skip or fallback, never a test failure.

### 6.4 Deferred follow-ups under #166

The following items remain deferred to subsequent slices under `#166`:

- Arch Linux CFEngine fork builds and packaging (`aarch64` and `x86_64`),
  including portable bundled-library handling (analogous to Step 7) and CI
  smoke jobs.
- Any goal-file schema extension (for example adding `"pacman"` to
  `unit-package`'s `writer` enum or broadening the `unit-package` key pattern
  for Arch package names containing `@`, `_`, or single-character names, which
  requires a coordinated `schema_version` bump).
- Live `Try Omarchy` VM test harness automation and opt-in Snapper-snapshotted
  enforce runs.
