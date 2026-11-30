# One-host device observations (issue 137)

Test-only fixtures for two checks in the
[implementation queue](https://github.com/frdminc/tendcf/issues/137#issuecomment-7266179727).
Nothing here runs in CI, starts a service, uses root, or touches a live host.

**These are same-machine fixture results, not tendcf device results.** No VM,
Android device or human reader took part. Neither queue box is complete.

## Run

From the repository root, as an unprivileged user (stdlib only):

```sh
python3 -I -B tests/evidence/device/smoke.py       # measuring tools only
python3 -I -B tests/evidence/device/selftest.py    # harness safety: driver death, redaction
python3 -I -B tests/evidence/device/obs1_apply_drift.py --bindir ~/opt/cfengine-dev/bin --out OUT1.json
python3 -I -B tests/evidence/device/obs2_interrupt.py --out OUT2.json
```

On the project Mac, put `~/ops/site-private/bin/bgrun` in front of each.
Exit 0: every check held. Exit 1: a check failed (it is kept in the record).
Exit 3 (observation 1): skipped, because there is no macOS or no `cf-agent`.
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

| | Observation 1: apply, drift, blind | Observation 2: interrupted accept/refuse |
| --- | --- | --- |
| Real | `cf-agent`, `policy/tendcf_services.cf`, `tools/projector.py` | `tools/approval_enforce.py`, `tools/projector.py`, process `SIGKILL` |
| Stand-in | logging `launchctl` stub, scratch LaunchDaemons directory, direct call of `tendcf_services_apply` | apply step and reload counter, owner signing with public test seeds, ordinary-file rollback anchor, the caller that decides `applied_on_device` |
| Managed file | the rendered plist | the projected `host_specific.json` |
| Reload counter | stub `bootstrap`/`bootout` calls | lines appended by a separate shim process |

Observer: `observe.py`, a separate process that imports neither tendcf nor the
actor. It reads the file (hash, inode, mtime), the counter and the raw replay
store, and re-hashes the store against the anchor. The record keeps the agent's
own report (`agent_report`) apart from the observer's (`observation`). It runs
as the same user on the same machine, so it is independent of the agent's code,
not of the agent's host.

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

Both sets are same-machine fixture results:

| Directory under `records/` | Fixture source | Checks (observation 1, 2) | Status |
| --- | --- | --- | --- |
| `2026-11-30-macos-local` | `88bc2dd`, committed at `fb3d1f5` | 22, 70 | original, before the Astra R1 fixes; kept unchanged |
| `2026-11-30-macos-local-after-r1` | `a4d3054` | 29, 74 | new run with the fixed fixtures |

## Results and limits

Observation 1, with a `cf-agent` that is **not** the pinned fork build:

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
  skip promises (issue 127), are not covered.
- Existing coverage: `tests/policy/run.sh` already checks unchanged re-runs,
  drift and unparseable files; the macOS state-1 VM harness
  (`deploy/darwin/state1-vm/`) checks idempotent re-run and drift repair on a
  real VM. What is added here is the separate observer and counter, the
  per-step split of reports, and the permission and missing-file cases.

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

On this branch's base nothing connects release verification, owner consent and
`cf-agent` on a device.

1. [PR 138](https://github.com/frdminc/tendcf/pull/138), merged as
   [5d1bb27](https://github.com/frdminc/tendcf/commit/5d1bb27) after this
   branch's base, adds `tools/tendcf_validate.py` (release verification,
   generation activation, push-apply and the `run` wrapper). Its push path
   refuses a goal with consent tier `consented` or `local_yes_required: true`
   (code `consent_required`), pending Step 9 local approval, and it does not
   use `approval_enforce.py`. Read at that commit, not run here.
2. Observation 2's goal files use exactly that tier, so the device accept and
   refuse run waits for Step 9. That integration must call `approval_enforce.py`
   between verification and activation, define who answers `applied_on_device`
   from observed state (including a partial state), and handle a killed `apply`.
3. Then rerun observation 2 with the stand-in replaced by that path, on a
   reserved disposable VM, with a reboot or power-off as the interruption, and
   `observe.py` run from the host over SSH where possible.
4. Observation 1 on a VM needs the pinned fork build, the real supervisor (the
   systemd path needs Linux and root) and `cf-execd` scheduling.

`approval_actor.py` marks the stand-in: replace `actuate()` and the `deliver`
command. The observer and the expectations stay.
