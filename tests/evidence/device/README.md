# One-host device observations (issue 137)

Harnesses and committed records for two checks in the
[implementation queue](https://github.com/frdminc/tendcf/issues/137#issuecomment-7266179727):

- **Observation 1 (second run, drift, missing/unreadable inventory, scheduled `cf-execd`)**
  now has an unprivileged same-machine fixture (`obs1_apply_drift.py`), a live
  disposable macOS state-1 VM runner (`vm_obs1_apply_drift.py`, real `launchd`),
  and a live disposable Linux `systemd` root VM runner
  (`linux_vm_obs1_apply_drift.py`, real PID 1 `systemd`), both running the
  pinned CFEngine fork build as `root` against real service managers and
  `cf-execd` with independent read-only observers.
- **Observation 2 (interrupted accept/refuse)** (`obs2_interrupt.py`) remains a
  same-machine fixture only: no VM, Android device or human reader took part,
  and its queue box remains open pending Step 9.

Nothing in `obs1_apply_drift.py`, `obs2_interrupt.py`, `smoke.py` or
`selftest.py` runs in CI, starts a service, uses root, or touches a live host.
`vm_obs1_apply_drift.py` is operator-invoked only; it never runs in CI and
operates exclusively on a fresh disposable `tart` clone of `state1-golden`
(stopped and deleted in `finally:`) via `deploy/darwin/state1-vm/state1_vm.py`.
`linux_vm_obs1_apply_drift.py` runs only on disposable Linux `systemd` VMs
(requiring explicit `--allow-system-mutation` plus clean-state pre-flight
refusals) and executes on the `ubuntu-24.04` VM leg of `.github/workflows/linux.yml`.

## Run

From the repository root, as an unprivileged user (stdlib only):

```sh
python3 -I -B tests/evidence/device/smoke.py       # measuring tools only
python3 -I -B tests/evidence/device/selftest.py    # harness safety: driver death, redaction
python3 -I -B tests/evidence/device/obs1_apply_drift.py --bindir ~/opt/cfengine-dev/bin --out OUT1.json
python3 -I -B tests/evidence/device/obs2_interrupt.py --out OUT2.json
python3 -I -B tests/evidence/device/vm_obs1_apply_drift.py --artifact-run <RUN_ID> --out OUT1_VM.json
python3 -I -B tests/evidence/device/linux_vm_obs1_apply_drift.py --allow-system-mutation --reset-workdir --out OUT1_LINUX_VM.json
```

On the project Mac, put `~/ops/site-private/bin/bgrun` in front of the macOS and
same-machine runners (`linux_vm_obs1_apply_drift.py` skips with exit `3` on
macOS).
`vm_obs1_apply_drift.py` requires an existing `state1-golden` VM prepared per
`deploy/darwin/state1-vm/README.md` and a `macos-fork-build.yml` workflow run ID
(or `--tarball` + `--sha256`). Hermetic unit tests for the macOS VM runner live in
`tests/darwin/test_vm_obs1_apply_drift.py` and run without Tart, VMs, or
network access. `linux_vm_obs1_apply_drift.py` requires a disposable Linux host
booted by `systemd` (PID 1) with the pinned CFEngine fork build installed at
root-owned `/opt/tendcf` and passwordless `sudo -n` (pass `--reset-workdir` to
clear a prior `/opt/tendcf/var/*` workdir on a reused CI VM); its hermetic unit
tests live in `tests/deploy/test_linux_vm_obs1_apply_drift.py` and run without
root, `systemd`, or network access.
Exit 0: every check held. Exit 1: a check failed (it is kept in the record).
Exit 2 (VM runners): pre-flight refusal before mutating state (for example,
missing `--allow-system-mutation` or failed clean-state checks on Linux).
Exit 3 (observation 1): skipped, because the host lacks the required platform
or tool (macOS / `cf-agent` for the macOS runners; Linux booted by `systemd`
for `linux_vm_obs1_apply_drift.py`).
`--keep` leaves the scratch directory; otherwise each run removes the one it
made, and only if that directory carries its sentinel. A run killed from
outside leaves a `tendcf-evidence-*` directory under `$TMPDIR`; remove it by
hand. Run artifacts stay in scratch (and the `--out` file): `-B` and the
scripts themselves turn off Python's bytecode cache.

A blocked actor does not outlive its driver. The driver holds the only write end
of the actor's stdin and never writes; when that pipe closes, however the driver
died, the actor exits at once and the kernel drops the store lock. Independently
it exits after `--block-limit` seconds (default 120).

## What is real

| | Observation 1 (local fixture) | Observation 1 (disposable macOS state-1 VM) | Observation 1 (disposable Linux `systemd` VM) | Observation 2: interrupted accept/refuse (local fixture) |
| --- | --- | --- | --- | --- |
| Real | `cf-agent` (local dev build), `policy/tendcf_services.cf`, `tools/projector.py` | disposable macOS 27.2 VM (`state1-golden` clone), pinned CFEngine fork build (`b1d8b36522`), `deploy/darwin/tendcf-install.sh`, `policy/tendcf_services.cf`, real `root` `/bin/launchctl` (system domain), real `/opt/tendcf/bin/cf-execd --once` and `org.tendcf.execd` | disposable Ubuntu 24.04.5 LTS VM (PID 1 `systemd 255`), pinned CFEngine fork build (`b1d8b36522`) at root-owned `/opt/tendcf`, `deploy/linux/tendcf-install.sh`, `policy/tendcf_services.cf`, real `root` `/usr/bin/systemctl` & `/usr/bin/systemd-analyze`, real `/opt/tendcf/bin/cf-execd --once` and `tendcf-execd.service` | `tools/approval_enforce.py`, `tools/projector.py`, process `SIGKILL` |
| Stand-in | logging `launchctl` stub, scratch LaunchDaemons directory, direct call of `tendcf_services_apply` | none for Observation 1 (canary command is `/bin/sleep 86400`) | none for Observation 1 (canary command is `/usr/bin/sleep infinity`) | apply step and reload counter, owner signing with public test seeds, ordinary-file rollback anchor, the caller that decides `applied_on_device` |
| Managed file | the rendered plist in scratch | `/Library/LaunchDaemons/com.tendcf.canary.main.plist` (`root:wheel 0644`) | `/etc/systemd/system/tendcf.canary.service` (`root:root 0644`) | the projected `host_specific.json` |
| Reload / restart counter | stub `bootstrap`/`bootout` calls | host-side observation of `launchctl print system/com.tendcf.canary.main` (`loaded`, `state`, `pid`, `runs`) across SSH | independent read-only subprocess observing `systemctl show tendcf.canary.service` (`ActiveState`, `SubState`, `MainPID`, `InvocationID`, `ExecMainStartTimestampMonotonic`) | lines appended by a separate shim process |

Observer:
- For the same-machine fixtures: `observe.py`, a separate process that imports
  neither tendcf nor the actor. It reads the file (hash, inode, mtime), the
  counter and the raw replay store, and re-hashes the store against the anchor.
  The record keeps the agent's own report (`agent_report`) apart from the
  observer's (`observation`). It runs as the same user on the same machine, so
  it is independent of the agent's code, not of the agent's host.
- For the disposable macOS state-1 VM runner (`vm_obs1_apply_drift.py`): the
  driver runs on the host and invokes a pure-stdlib read-only observer script
  in the guest over pinned SSH (`vmssh`), independent of `tendcf-install.sh`
  and `cf-agent`. It reads `/Library/LaunchDaemons/com.tendcf.canary.main.plist`
  (hash, inode, mtime, mode, uid/gid, `plistlib` parse, `plutil -lint`),
  `host_specific.json` metadata, and `launchctl print` for both
  `com.tendcf.canary.main` and `org.tendcf.execd`, recording `agent_report`,
  `observation`, and `reload_observation` separately at every step.
- For the disposable Linux `systemd` VM runner (`linux_vm_obs1_apply_drift.py`):
  the driver invokes a pure-stdlib read-only observer subprocess (`python3 -I -S -B`)
  independent of `tendcf-install.sh` and `cf-agent`. It reads
  `/etc/systemd/system/tendcf.canary.service` (hash, inode, mtime, mode,
  uid/gid, INI parse, `systemd-analyze verify`), `host_specific.json` metadata,
  and `systemctl show` properties (`LoadState`, `ActiveState`, `SubState`,
  `Result`, `UnitFileState`, `MainPID`, `InvocationID`,
  `ExecMainStartTimestampMonotonic`, `User`, `Restart`, `NeedDaemonReload`,
  `ControlGroup`) for both `tendcf.canary.service` and `tendcf-execd.service`,
  recording `agent_report`, `observation`, and `reload_observation` separately
  at every step. It runs inside the disposable VM, so it is independent of the
  agent's code, not of the guest kernel.

Interruption: the actor stops at a named boundary and the driver sends
`SIGKILL` to its process group. The boundaries use `approval_enforce.py`'s test
hooks, except `between-write-and-reload` (inside the stand-in apply step) and
`after-return` (after the call returned, before any report). This is not power
loss: the kernel and filesystem cache survive, so it says nothing about
durability across a crash. Recovery intervals are driver timing only.

## Records

`records/` holds dated JSON from runs on a clean tree: source commit, component
hashes, platform, each step and each check (and, for observation 1, the
`cf-agent` version).

Records are meant for publication. Before a record is written, the scratch,
repository and home paths in its string values become `$WS`, `$REPO` and
`$HOME`, and the account and group name are replaced where the text marks them
as such (a directory under `/Users` or `/home`, a quoted word on a line about
owners, groups or users). Keys, numbers, booleans and other words are left
alone. This is not a guarantee: a name in any other form stays, the run prints
a note when it finds one as a word, and a record should be read before it is
published.

Committed record sets:

| Directory under `records/` | Environment | Source commit | Checks (obs 1, obs 2) | Status |
| --- | --- | --- | --- | --- |
| `2026-11-30-macos-local` | same-machine fixture | `88bc2dd`, committed at `fb3d1f5` | 22, 70 | original, before the Astra R1 fixes; kept unchanged |
| `2026-11-30-macos-local-after-r1` | same-machine fixture | `a4d3054` | 29, 74 | local fixture rerun after Astra R1 fixes |
| `2026-11-30-macos-state1-vm` | disposable macOS 27.2 state-1 VM (`state1-golden` clone, pinned fork `b1d8b36522` from `macos-fork-build.yml` run `46329395667`) | `05e6887` (`dirty_paths: []`) | 54 (0 failed), n/a | live disposable VM Observation 1 evidence (companion baseline: `state1_vm.py check --artifact-run 46329395667` passed 25/25 on `4e4543de`) |
| `2026-12-01-linux-systemd-vm` | disposable Ubuntu 24.04.5 LTS VM (PID 1 `systemd 255`, pinned fork `b1d8b36522` built at `/opt/tendcf` in `linux.yml` `workflow_dispatch` run `46759174377`) | `19a2874` (`dirty_paths: []`, tree `872691f`) | 59 (0 failed), n/a | live disposable Linux `systemd` root VM Observation 1 evidence |

## Results and limits

Observation 1 (local fixture, `obs1_apply_drift.py`, with a `cf-agent` that is
**not** the pinned fork build):

- The first plist, parsed by the observer, matched the declared service.
- A second apply changed nothing (same inode and mtime, one `print` probe).
- Content drift, deletion and an unloaded service were repaired; reloading the
  unloaded service did not rewrite the file (same inode and mtime).
- With the inventory unreadable (mode 000) or unparseable, the policy reported a
  refusal, made no supervisor call and left the drifted file. `cf-agent` still
  exited 0. For mode 000 `readjson` says `No such file or directory`.
- With the inventory **missing**, the drifted file stayed and the output of
  `cf-agent -K -I` matched the converged second run line for line (only the test
  harness's completion line). That output alone cannot tell these two states
  apart.
- `-K` ignores CFEngine locks. Scheduled `cf-execd` runs, where `ifelapsed` may
  skip promises (issue 127), are not covered by the local fixture.
- Existing coverage: `tests/policy/run.sh` already checks unchanged re-runs,
  drift and unparseable files; the macOS state-1 VM harness
  (`deploy/darwin/state1-vm/`) checks idempotent re-run and drift repair on a
  real VM. What is added here is the separate observer and counter, the
  per-step split of reports, and the permission and missing-file cases.

Observation 1 (disposable macOS 27.2 state-1 VM, `vm_obs1_apply_drift.py`,
`records/2026-11-30-macos-state1-vm/obs1.json`, pinned fork build
`CFEngine Core 3.30.0a.b1d8b3652`, 54/54 checks passed across 10 scenarios):

- **First apply and unchanged second apply:** rendered `/Library/LaunchDaemons/com.tendcf.canary.main.plist`
  (`root:wheel 0o644`, `plutil -lint` passed), bootstrapped `com.tendcf.canary.main`
  running `/bin/sleep 86400` in real `launchd`, and left the plist (same inode
  and mtime) and live `launchd` PID unchanged on the second run.
- **Content drift, deleted-file drift, and service-state drift:** content edits
  and file deletion re-rendered the golden plist and replaced the live `launchd`
  PID, followed by a converged no-op run; `launchctl bootout` while keeping the
  plist bootstrapped the service again **without rewriting the plist** (same
  inode and mtime).
- **Malformed inventory (`{bad`):** `cf-agent` emitted
  `CMDB cross-check failed: refusing to actuate anything`, exited `0`, and left
  both the drifted plist (same inode and mtime) and the live `launchd` PID
  untouched; restoring valid `host_specific.json` repaired and reloaded on the
  next apply.
- **Mode `000` inventory as `root` (real-device difference vs. local fixture):**
  unlike the unprivileged fixture where `chmod 000` triggered a refusal, real
  `root` `cf-agent` on macOS 27.2 bypasses POSIX `000` DAC bits, reads
  `host_specific.json`, and repairs the drifted plist and reloads `launchd`.
- **Missing inventory (wrapper vs. direct `cf-agent`):**
  - `tendcf-install.sh run-once` fails closed before invoking `cf-agent` with
    exit `1` (`tendcf-install: no CMDB data: run install --data FILE or data FILE first`)
    and leaves the drifted plist and `launchd` PID untouched.
  - Direct `/opt/tendcf/bin/cf-agent --no-augments -K -I -f .../inputs/promises.cf`
    (matching the policy entry scheduled by `cf-execd` without the wrapper
    preflight) exits `0` with **zero output lines**, leaving the drifted plist
    (same inode and mtime) and `launchd` PID untouched. Restoring the file
    recovers and reloads on the next apply.
- **Scheduled `cf-execd --once` and `ifelapsed` (issue 127):**
  - First `cf-execd --once` (after `-K` `run-once`, which writes no locks)
    repaired a drifted plist and reloaded `launchd`.
  - Second `cf-execd --once` ran 0.26 s after the post-first-run observation
    (`19:36:44Z` -> `19:36:45Z`, ~1 s after the first command finished)
    following a fresh drift and exited `0` while leaving the drifted plist and
    `launchd` PID untouched (`reloaded: false`). Because `cf-execd --once`
    itself emits no lock diagnostic lines, this is recorded as **observed
    behavior consistent with CFEngine's default 1-minute `ifelapsed` lock
    suppression**.
  - Third `cf-execd --once` after a 65-second wait repaired the drifted plist
    and reloaded `launchd`.
  - `tendcf-install.sh enable` booted `org.tendcf.execd` running as `root`
    (`/opt/tendcf/bin/cf-execd --no-fork`).
- **Disable, tombstone teardown, and verified VM cleanup:** `tendcf-install.sh disable`
  first unloaded `org.tendcf.execd` so scheduled runs could not race teardown;
  installing `host_specific-absent.json` and running `tendcf-install.sh run-once`
  (exit `0`, zero service failures) removed the plist and unloaded
  `com.tendcf.canary.main`. Before finalizing the JSON record, the runner
  stopped and deleted the disposable Tart clone and verified it no longer
  appeared in `tart list` (`vm_cleanup.removed: true`, separate from
  `Recorder`'s host scratch directory `cleanup: "removed"`).
- **Scope limit:** real-VM Observation 1 above covers macOS `launchd`; Linux
  `systemd` is covered directly below (`records/2026-12-01-linux-systemd-vm/obs1.json`).

Observation 1 (disposable Linux `systemd` root VM, `linux_vm_obs1_apply_drift.py`,
`records/2026-12-01-linux-systemd-vm/obs1.json`, `linux.yml` `workflow_dispatch`
run `46759174377` on commit `19a2874`, pinned fork build
`CFEngine Core 3.30.0a.b1d8b3652`, Ubuntu 24.04.5 LTS with PID 1
`systemd 255 (255.4-1ubuntu8.19)`, 59/59 checks passed across 10 scenarios):

- **First apply and unchanged second apply:** rendered
  `/etc/systemd/system/tendcf.canary.service` (`root:root 0o644`,
  `systemd-analyze verify` passed, parsed fields matching `deploy/linux/canary/host_specific.json`),
  started and enabled `tendcf.canary.service` as `User=nobody` with
  `Restart=on-failure` and `NeedDaemonReload=no`, and left both the unit file
  (same inode and mtime) and live `MainPID` / `InvocationID` unchanged on the
  second run.
- **Content drift, deleted-file drift, and service-state drift:** content edits
  and file deletion re-rendered the golden unit, ran `systemctl daemon-reload`,
  and replaced the live `MainPID` and `InvocationID`, followed by a converged
  no-op run; `systemctl stop` while keeping the unit file started the service
  again **without rewriting the unit file** (same inode and mtime) while
  keeping `UnitFileState=enabled`.
- **Malformed inventory (`{bad`):** `cf-agent` emitted
  `CMDB cross-check failed: refusing to actuate anything`, exited `0`, and left
  both the drifted unit file (same inode and mtime) and the live `MainPID` /
  `InvocationID` untouched; restoring valid `host_specific.json` repaired and
  restarted on the next apply.
- **Real `systemd` `StartLimitBurst=5/10s` observation ([issue #153](https://github.com/frdminc/tendcf/issues/153)):**
  during an earlier live PR run (`46755380632`, merge commit `f4d6c7f`, before
  the `Result` property was added), six rapid consecutive canary starts fell
  within 8 seconds (`22:14:34Z` through `22:14:42Z`), consistent with
  `systemd`'s default `StartLimitBurst=5` / `StartLimitIntervalSec=10s`
  (`start-limit-hit`): `systemctl restart` returned `1` and left
  `ActiveState=failed` while `cf-agent` exited `0` after logging the command
  error. The committed record explicitly resets the unit's rate-limit bucket
  (`systemctl reset-failed tendcf.canary.service`, recorded as a harness action
  without stopping the service) before Scenarios 7 and 9 so rapid synthetic
  test cadence does not trip the burst limit; operational handling of
  `start-limit-hit` is tracked in [issue #153](https://github.com/frdminc/tendcf/issues/153).
- **Mode `000` inventory as `root` (real Linux `CAP_DAC_OVERRIDE`):** matching
  the macOS root VM (and contrasting with the unprivileged local fixture), real
  `root` `cf-agent` on Linux bypasses POSIX `000` DAC bits, reads
  `host_specific.json`, repairs the drifted unit, and restarts `tendcf.canary.service`.
- **Missing inventory (wrapper vs. direct `cf-agent`):**
  - `tendcf-install.sh run-once` fails closed before invoking `cf-agent` with
    exit `1` (`tendcf-install: no CMDB data: run install --data FILE or data FILE first`)
    and leaves the drifted unit and `MainPID` / `InvocationID` untouched.
  - Direct `/opt/tendcf/bin/cf-agent --no-augments -K -I -f .../inputs/promises.cf`
    (locks ignored, without wrapper preflight) exits `0` with **zero output lines**,
    leaving the drifted unit (same inode and mtime) and `MainPID` / `InvocationID`
    untouched. Restoring the file recovers and restarts on the next apply.
- **Scheduled `cf-execd --once` and `ifelapsed` (issue 127):**
  - First `cf-execd --once` repaired a drifted unit and restarted `tendcf.canary.service`
    (`MainPID 116513 -> 116618`, new `InvocationID`).
  - Second `cf-execd --once` ran 0.195 s later following a fresh drift and
    exited `0` while leaving the drifted unit and `MainPID` / `InvocationID`
    untouched (`restarted: false`, strict check passing) — observed behavior
    consistent with CFEngine's default 1-minute `ifelapsed` lock suppression
    (neither `cf-execd` nor `cf-agent` emits a lock diagnostic line).
  - Third `cf-execd --once` after a 65-second wait repaired the drifted unit
    and restarted `tendcf.canary.service` (`MainPID 116618 -> 116761`, new
    `InvocationID`).
  - No `<workdir>/outputs/` file was kept for any of the three `cf-execd --once`
    runs (`execd_output_file: null`; `cf-execd` unlinks empty output files), so
    the output refusal/error scan had nothing to read and zero output is itself
    the signal (distinguishing empty output from an inspector failure is
    tracked in [issue #153](https://github.com/frdminc/tendcf/issues/153)).
  - `tendcf-install.sh enable` started and enabled `tendcf-execd.service`
    running as `root`.
- **Disable, cgroup v2 drain, tombstone teardown, and verified cleanup:**
  pre-disable inspection observed `/sys/fs/cgroup/system.slice/tendcf-execd.service/cgroup.procs`
  (`[117010]`, `0` non-main children in flight at disable time because `cf-execd`
  fires on 5-minute boundaries), `tendcf-install.sh disable` removed
  `tendcf-execd.service`, and post-disable drain completed in `mode: "cgroup"`.
  Installing `host_specific-absent.json` and running `tendcf-install.sh run-once`
  (exit `0`, zero service failures) removed `/etc/systemd/system/tendcf.canary.service`,
  stopped the canary, and left `LoadState=not-found`. Final cleanup ran
  `tendcf-install.sh uninstall --purge-spool` and verified both units absent
  (`system_cleanup.canary_removed: true`, `system_cleanup.execd_removed: true`).

Observation 2:

- Killed before the anchor advanced: the decision was never committed to the
  anchored state, and the same record works when delivered again. This is not
  "nothing on disk": killed after the new store generation was renamed into
  place, `replay-store.v2.json` stays beside `v1` while the anchor still names
  `v1`.
- Killed after the decision committed: `pending_actuation` blocks that record
  until someone reconciles. After "not applied", the nonce stays consumed, so
  the accepted change needs a new owner record.
- Killed between file write and reload: `reconcile_pending_actuation` takes only
  a boolean. It accepted "not applied" although the file had changed, leaving
  the store's baseline and the file different, with no pending marker. The
  repair path shown is a harness action, not a tendcf one.
- `approval_enforce.py` does not itself inspect the device. Whoever reconciles
  must find out what happened.
- A refusal never changed the file or the counter. If its response was lost, the
  refusal still held and the redelivered record was rejected
  (`unknown_or_consumed_nonce`).
- A redelivered acceptance that had already been promoted or published was
  rejected as `baseline_sha256_mismatch`.
- The stand-in apply step does not model the policy's persisted reload-pending
  marker, so it says nothing about how the real policy recovers mid-actuation.
- Unit tests already cover these crash points with in-process exceptions
  (`tests/approval/test_approval_enforce.py`); these runs use killed processes
  and an outside observer.

## Not covered: the device path

1. [PR 138](https://github.com/frdminc/tendcf/pull/138), merged as
   [5d1bb27](https://github.com/frdminc/tendcf/commit/5d1bb27), added
   `tools/tendcf_validate.py` (release verification, generation activation,
   push-apply and the `run` wrapper). Its push-only `apply` path continues to
   refuse `consented` / `local_yes_required: true` goals (`consent_required`).
2. Step 9 wires `tools/approval_enforce.py` directly into `tools/tendcf_validate.py`
   (`init --bootstrap-owner-key --rollback-anchor`, `configure-consent`, `propose`,
   `accept`, `hold-show`, `hold-confirm --hold-id <hold_id> --briefing-sha256 <briefing_sha256>`,
   `hold-complete`, `refresh`, `enroll-nonce`, `enroll`, `prune-nonces`,
   `reconcile --applied auto|true|false`,
   `recover-nonce [--reestablish-anchor --recovery-owner-key <key>]`,
   `recover [--recovery-epoch] [--reestablish-anchor --recovery-owner-key <key>]`, plus strictly
   non-mutating `status`, `hold-show`, and `run` approval-store integrity,
   independent enrollment witness, and baseline parity checks). Proposal release
   bindings live inside the anchored `outstanding_nonces` entry (with bounded
   expiry and safe invalidation), promised output destinations (`projection_out`,
   `policy_symlink` validated along their original ancestor walk without
   `realpath` collapse) and full release/prior-release transaction metadata live
   inside the anchored `pending_actuation.device_tx` payload, hold display
   acknowledgments bind `(hold_id, targets_version, targets_sha256,
   policy_tar_sha256, briefing_sha256)`, and epoch-bound recovery challenges plus
   pinned baseline/owner authority live inside the independent rollback anchor
   itself — leaving zero unanchored sidecars on the state volume.
   `reconcile --applied auto` inspects verified `hwm.json`, `current`, anchored
   `pending_actuation.device_tx` (verifying exact release identity and HWM on
   both ordinary activations and fleet-only metadata refreshes), and all promised
   or supplied `projection_out` / `policy_symlink` targets (idempotently rolling
   forward verified prepared generations if interrupted after HWM advance,
   refusing missing or divergent outputs on the baseline branch, and failing
   closed with `reconcile_ambiguous` or `reconcile_state_mismatch` otherwise).
   Ordinary power-loss durability (fsynced directories, atomic swaps, and
   anchored roll-forward) is distinct from rollback resistance: Step 9 refuses
   same-filesystem file anchors (including injected `FileRollbackAnchor`
   instances) unless explicitly opted into test simulation
   (`TENDCF_ALLOW_SIMULATED_ANCHOR=1`), requiring an independent rollback
   domain or hardware `RollbackAnchor` in production. Because a distinct
   filesystem `st_dev` alone does not prove independent snapshot or backup
   policy, operators using a file-backed anchor must additionally ensure the
   anchor volume is excluded from state-volume snapshots/restores (or use a
   hardware monotonic counter/TPM NV anchor) and pin the anchor locator outside
   the state volume via `TENDCF_ROLLBACK_ANCHOR` or
   `/etc/tendcf/rollback-anchor.path` (refusing any conflict with caller args or
   `device-config.json`) so ordinary CLI invocations still discover the
   independent witness even after a full state-volume restore. Loss of an
   established approval store requires explicit owner-authenticated recovery
   bound to the independent anchor's pinned owner authority, baseline commitment,
   and recovery epoch (`recover-nonce` + `recover` with mandatory domain-specific
   recovery digest), never overwrites a foreign host's witness, preserves any
   corrupt file during explicit `--reestablish-anchor`, requires explicit
   out-of-band `--recovery-owner-key` authority (rather than trusting
   state-volume `current/goal.json`) whenever the independent witness itself is
   missing or corrupt, and never silently re-provisions.
3. What remains open for Observation 2 on the device path: running Observation 2
   through `tools/tendcf_validate.py` (`propose`/`accept`/`reconcile`/`run`) on
   a reserved disposable VM with a real reboot or power-off as the interruption
   and host-side SSH observation (plus hardware/separate-domain rollback anchor
   validation beyond ordinary power-loss durability).
4. Observation 1 is now covered on live disposable root VMs for both macOS
   `launchd` (`vm_obs1_apply_drift.py`, `records/2026-11-30-macos-state1-vm/obs1.json`)
   and Linux `systemd` (`linux_vm_obs1_apply_drift.py`,
   `records/2026-12-01-linux-systemd-vm/obs1.json`), each running the pinned
   fork build, real service manager, and `cf-execd` scheduling.

`approval_actor.py` marks the stand-in: replace `actuate()` and the `deliver`
command. The observer and the expectations stay.
