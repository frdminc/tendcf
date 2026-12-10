# Verifying policy and the CFEngine build (2026-10-29, 2026-10-31)

Part of tendcf's agent instructions: the root [`AGENTS.md`](../../AGENTS.md)
links here and this text binds exactly as if it were still inline there. It was
moved out of the root, verbatim and unchanged, on 2026-12-09 so that the root fits
Codex's 32,768-byte project-instruction budget. In the moved text, "this file"
means the root `AGENTS.md` together with the documents under `docs/agents/`;
"above", "below" and rule numbers that this document does not contain point
into the root `AGENTS.md` (standing rules 1, 2, 4 and 5, the handoffs exception).

- `tests/policy/run.sh --bindir DIR` runs the generic bundle against a real
  `cf-agent`/`cf-promises` (Mac dev build: `~/opt/cfengine-dev/bin`); it is
  the test CI runs on Linux. Policy-layer assertions that hold on any loader
  (most of the file) run against any `cf-agent`. Two kinds hold only with the
  pinned fork's all-or-nothing, strict-parse loader: loader assertions (its log
  strings, "this container was not installed") and loader+policy integration
  assertions (9b: the cross-check's refusal and no actuation for a repeated
  member, a repeated `vars`, trailing input; a lenient loader and the lenient
  `readjson` see the same surviving data, so there is nothing to refuse). A
  probe in check 4b decides once; on any other build each of those prints
  `SKIP (loader not all-or-nothing): <name>`, never passes silently, and the
  run is expected to pass with SKIP lines and a count (not yet run on the Mac:
  derived from the parser behaviour). The Mac dev build stays a target
  (operator ruling, 2026-11-14, B11 round 2 item 2, adversary D1 / Astra r2 B3:
  "1. Keep Mac, SKIPs"). The Linux CI legs set
  `TENDCF_REQUIRE_FORK_LOADER=1`, which makes a skip a failure. Follow-up of the
  same ruling: assertions that hold only with the strict loader (the
  `strict_case` policy refusals) are gated the same way, so a non-fork run
  passes with SKIPs rather than failing (implemented in the base: the
  `strict_case` calls with POLICY `fork` go through `fork_only` in
  `tests/policy/run.sh`). Run it through
  `~/ops/site-private/bin/bg`. Two checks are opt-in because they reshape the
  host and need root: `TENDCF_TEST_SYSTEMD=1` (check 6, the real-systemd
  lifecycle; the ubuntu VM jobs) and `TENDCF_TEST_NIXOS_SHAPE=1` (check 7,
  `/etc/systemd/system` as a read-only store symlink; the `debian:13` job).
- An ad-hoc `cf-agent` run needs `tests/policy/run.sh`'s scratch workdir
  (`CFENGINE_TEST_OVERRIDE_WORKDIR`, `ppkeys` from `cf-key`, `bin/` links to
  `cf-*`). Without it, an unprivileged agent uses `~/.cfagent`, cannot
  pre-validate, and runs the built-in failsafe (2026-11-02).
- `tests/deploy/linux-install.sh` (root, ubuntu VMs) proves the root-owned
  install, root `cf-execd` and the canary end to end;
  `tests/deploy/bare-host-libs.sh` (root, `debian:13`) proves the install on a
  host with no system `librsync`/`libb2`. `deploy/linux/canary/check.py` keeps
  the canary and passthrough goal files schema-valid and their projections
  byte-identical. Never run the two root scripts on a real host.
- Linux CI (`.github/workflows/linux.yml`) builds the fork at the commit in
  `overlay/fork.json` (`--prefix=/opt/tendcf`) and runs the fork's
  unit/acceptance subsets plus the scripts above on ubuntu-24.04/26.04/24.04-arm
  and a `debian:13` container, which also uploads the pastebin artifact. The
  `overlay-build` job builds upstream at the overlay bases plus `overlay/`
  (the all-or-nothing loader and the strict parse; `upstream-overlay.md` §4,
  §7) and runs `cmdb_test`, libntech's `json_test`/`mustache_test`, the
  `06_host_specific_data` acceptance directory and `run.sh` with
  `TENDCF_REQUIRE_FORK_LOADER=1` on it. Moving the pin is a commit. `check.yml` runs `tools/schema_lint.py`,
  `tools/xref_lint.py`, `tools/device_boundary_lint.py`, `tools/overlay.py lint`, the canary check and `shellcheck`.
- Plan and status: `docs/architecture/linux-targets.md` §3; the NixOS side in
  `docs/architecture/nixos-passthrough-plan.md`. Live hosts: pastebin (root
  install, canary enforced), get.sipb.cloud (module installed, nothing scheduled).
- **macOS check 8 of PR 52 (gate 2) ran on WarpBuild (historical gate).**
  Operator ruling, 2026-11-14, PR 52 gate 2: "let's finish the codewarp setup
  and then try running on their fastest mac setup". `frdminc/tendcf` is added
  to WarpBuild runner group 1 (the app already sees all repos); the spike
  branch `spike/macos-check8-warp` builds the fork pin on
  `warp-macos-26-arm64-12x` and runs `tests/policy/run.sh` (worker 68cf038a).
  The ruling's original gate text was: "Merge of PR 52 waits on that run."
  Outcome, 2026-11-14: the run ("macOS check 8 spike (WarpBuild)", branch
  `spike/macos-check8-warp` at 299f219, [run
  43602684071](https://github.com/frdminc/tendcf/actions/runs/43602684071))
  completed with conclusion success, and PR 52 merged at 2026-11-14T14:29:23Z
  (merge 2c78680). Like every spike branch (rule 3, spike lane) the branch is
  never merged.
- **PR 52 follow-ups: three issues and one tracker.** Operator ruling,
  2026-11-14, PR 52 follow-ups 1-8: "1. 3 issues + 1 tracker". Filed the same
  day, each linking PR 52: item 2 (install data skips the projector) is
  [frdminc/tendcf#53](https://github.com/frdminc/tendcf/issues/53), item 3
  (projector filter scope) is
  [frdminc/tendcf#54](https://github.com/frdminc/tendcf/issues/54), item 4 (re
  `$` before a trailing newline) is
  [frdminc/tendcf#55](https://github.com/frdminc/tendcf/issues/55), and the
  tracker, with checkboxes for items 1 and 5-8, is
  [frdminc/tendcf#56](https://github.com/frdminc/tendcf/issues/56).
