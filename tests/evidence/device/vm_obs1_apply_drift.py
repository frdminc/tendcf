#!/usr/bin/env python3
"""Disposable state-1 macOS VM Observation 1: apply, drift, blind inventory, and cf-execd.

Runs on a throwaway clone of `state1-golden` using `deploy/darwin/state1-vm/state1_vm.py`'s
existing driver lock, two-VM cap, pinned SSH host key (`vmssh`), artifact provenance check,
and always-delete clone cleanup.

REAL:
  - Disposable macOS 27.2 VM (`state1-golden` clone), `root` execution
  - Pinned CFEngine fork (`overlay/fork.json`) from verified `macos-fork-build.yml` artifact
  - `deploy/darwin/tendcf-install.sh`, `policy/tendcf_services.cf` (`tendcf_services` bundle)
  - Real `/bin/launchctl` and `/Library/LaunchDaemons/com.tendcf.canary.main.plist`
  - Real `/opt/tendcf/bin/cf-execd --once` (scheduled execution without `-K`)
  - Independent host-side observation over pinned SSH (imports nothing from `tendcf`)

Usage (run via `~/ops/site-private-djbclark/bin/bgrun` on bigmac):

    python3 -I -B tests/evidence/device/vm_obs1_apply_drift.py \
        --artifact-run 46329395667 \
        --out tests/evidence/device/records/2026-11-30-macos-state1-vm/obs1.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
VMDIR = REPO / "deploy" / "darwin" / "state1-vm"

for _p in (str(HERE), str(VMDIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lib  # noqa: E402
import state1_vm as drv  # noqa: E402
import vmssh  # noqa: E402

REFUSAL = "CMDB cross-check failed: refusing to actuate anything"
SERVICE_PROBLEM = re.compile(
    r"tendcf: service .*(failed|refused|skipped|deferred)|service actuation refused"
)
OBS1_CLONE_PREFIX = f"{drv.CHECK_PREFIX}obs1-"

# Pure-stdlib read-only guest observer streamed via stdin over pinned SSH.
# Imports nothing from tendcf and mutates nothing on the guest.
GUEST_OBSERVE_PY = r"""
import hashlib, json, os, plistlib, re, stat, subprocess, sys

plist_path, inv_path, label, execd_label = sys.argv[1:5]

def obs_file(p):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return {"exists": False}
    out = {
        "exists": True,
        "regular": stat.S_ISREG(st.st_mode),
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "size": st.st_size,
        "inode": st.st_ino,
        "mtime_ns": st.st_mtime_ns,
    }
    if stat.S_ISREG(st.st_mode):
        try:
            with open(p, "rb") as fh:
                data = fh.read()
        except PermissionError:
            out["sha256"] = None
            out["unreadable"] = True
            return out
        out["sha256"] = hashlib.sha256(data).hexdigest()
        if p.endswith(".plist"):
            try:
                out["plist"] = plistlib.loads(data)
            except Exception as exc:
                out["plist_error"] = type(exc).__name__
    return out

def obs_launchd(lbl):
    r = subprocess.run(
        ["/bin/launchctl", "print", f"system/{lbl}"],
        capture_output=True, text=True, timeout=30,
    )
    info = {
        "rc": r.returncode,
        "loaded": r.returncode == 0,
        "state": None,
        "pid": None,
        "runs": None,
        "program": None,
        "path": None,
        "arguments": [],
    }
    if r.returncode != 0:
        combined = (r.stderr or "") + "\n" + (r.stdout or "")
        if r.returncode == 113 or "Could not find service" in combined:
            return info
        sys.stderr.write(
            f"unexpected launchctl print system/{lbl} failure (rc={r.returncode}): {combined.strip()[:240]}\n"
        )
        sys.exit(2)
    in_args = False
    args = []
    for raw in r.stdout.splitlines():
        if in_args:
            if raw == "\t}":
                in_args = False
                continue
            s = raw.strip()
            if s:
                args.append(s)
            continue
        if raw == "\targuments = {":
            in_args = True
            continue
        m = re.match(r"^\t(state|program|path) = (.+)$", raw)
        if m:
            info[m.group(1)] = m.group(2).strip()
            continue
        m_int = re.match(r"^\t(pid|runs) = (\d+)$", raw)
        if m_int:
            info[m_int.group(1)] = int(m_int.group(2))
    info["arguments"] = args
    return info

plutil_ok = None
if os.path.isfile(plist_path):
    pl = subprocess.run(
        ["/usr/bin/plutil", "-lint", "-s", plist_path],
        capture_output=True, text=True, timeout=30,
    )
    plutil_ok = pl.returncode == 0

doc = {
    "resources": {
        os.path.basename(plist_path): obs_file(plist_path),
        os.path.basename(inv_path): obs_file(inv_path),
    },
    "launchd": obs_launchd(label),
    "execd": obs_launchd(execd_label),
    "plutil_lint_ok": plutil_ok,
}
sys.stdout.write(json.dumps(doc, sort_keys=True) + "\n")
"""

# Pure-stdlib guest helper to corrupt the rendered plist's sleep argument in place (preserving mode).
GUEST_DRIFT_PLIST_PY = r"""
import os, sys
p = sys.argv[1]
data = open(p, "rb").read()
changed = data.replace(b"86400", b"11111")
if changed == data:
    sys.stderr.write("drift marker 86400 not found in plist\n")
    sys.exit(2)
tmp = p + ".drift.tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
try:
    with os.fdopen(fd, "wb") as fp:
        fp.write(changed)
        fp.flush()
        os.fsync(fp.fileno())
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o644)
    os.replace(tmp, p)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
"""

# Pure-stdlib guest helper to atomically write root:wheel 0600 inventory bytes from stdin.
GUEST_WRITE_INV_CODE = (
    "import os, sys; p = sys.argv[1]; data = sys.stdin.buffer.read(); "
    "tmp = p + '.inv.tmp'; fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600)\n"
    "try:\n"
    "  with os.fdopen(fd, 'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())\n"
    "  os.chown(tmp, 0, 0); os.chmod(tmp, 0o600); os.replace(tmp, p)\n"
    "finally:\n"
    "  if os.path.exists(tmp): os.unlink(tmp)\n"
)


def identity(resource: dict[str, Any]) -> list[Any]:
    return [resource.get("inode"), resource.get("mtime_ns")]


def detect_reload(before: dict[str, Any] | None, after: dict[str, Any]) -> bool:
    """Detect whether launchd loaded or restarted the canary job between two observations."""
    if not after.get("loaded"):
        return False
    if before is None or not before.get("loaded"):
        return True
    pid_b, pid_a = before.get("pid"), after.get("pid")
    if pid_b is not None and pid_a is not None and pid_b != pid_a:
        return True
    runs_b, runs_a = before.get("runs"), after.get("runs")
    if isinstance(runs_b, int) and isinstance(runs_a, int) and runs_a > runs_b:
        return True
    return False


class VmHost:
    """Host-side coordinator for Observation 1 over pinned SSH into a disposable state-1 VM."""

    def __init__(
        self,
        rec: lib.Recorder,
        ctx: drv.Ctx,
        target: vmssh.Target,
        *,
        guest_stage: str,
        workdir: str,
        golden_plist_bytes: bytes,
        good_inventory_bytes: bytes,
        ifelapsed_wait_s: float = 65.0,
    ) -> None:
        self.rec = rec
        self.ctx = ctx
        self.t = target
        self.guest_stage = guest_stage
        self.installer = f"{guest_stage}/tendcf-install.sh"
        self.workdir = workdir
        self.plist_path = drv.CANARY_PLIST
        self.plist_name = Path(self.plist_path).name
        self.inv_path = f"{workdir}/data/host_specific.json"
        self.inv_name = "host_specific.json"
        self.golden_sha = hashlib.sha256(golden_plist_bytes).hexdigest()
        self.good_inventory_bytes = good_inventory_bytes
        self.ifelapsed_wait_s = ifelapsed_wait_s
        self.guest_python = f"{drv.FRAMEWORK_ROOT}/Versions/Current/bin/python3"
        self.last_launchd: dict[str, Any] | None = None
        self.cumulative_reloads = 0

    def observe(self, label: str, *, wait_running_s: float = 0.0) -> dict[str, Any]:
        """Run the independent read-only observer over pinned SSH."""
        deadline = time.monotonic() + wait_running_s
        seen: dict[str, Any] = {}
        while True:
            r = drv.rssh(
                self.ctx,
                self.t,
                [
                    "sudo",
                    "-n",
                    self.guest_python,
                    "-I",
                    "-B",
                    "-",
                    self.plist_path,
                    self.inv_path,
                    drv.CANARY_LABEL,
                    drv.EXECD_LABEL,
                ],
                input_bytes=GUEST_OBSERVE_PY.encode("utf-8"),
                timeout=60,
            )
            if r.rc != 0:
                raise drv.StepFail(
                    f"guest observer failed (rc {r.rc}): {drv.clip(r.stderr or r.stdout, 300)}"
                )
            seen = json.loads(r.stdout)
            ld = seen["launchd"]
            if wait_running_s <= 0 or (
                ld.get("loaded") and ld.get("state") == "running" and isinstance(ld.get("pid"), int)
            ):
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        self.rec.step(label, observation=seen)
        return seen

    def _run_agent(
        self,
        label: str,
        argv: list[str],
        *,
        wait_running_s: float = 0.0,
        timeout: int = 180,
    ) -> dict[str, Any]:
        before_ld = self.last_launchd
        started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        t0 = time.monotonic()
        r = drv.rssh(self.ctx, self.t, argv, timeout=timeout)
        finished_mono = time.monotonic()
        elapsed_s = round(finished_mono - t0, 3)
        finished_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        output = (r.stdout + r.stderr).splitlines()
        report = {
            "command": argv,
            "started_utc": started_utc,
            "finished_utc": finished_utc,
            "elapsed_s": elapsed_s,
            "exit_status": r.rc,
            "output": output[:80],
            "output_lines": len(output),
        }
        self.rec.step(label, agent_report=report)
        seen = self.observe(f"observer after: {label}", wait_running_s=wait_running_s)
        ld = seen["launchd"]
        reloaded = detect_reload(before_ld, ld)
        if reloaded:
            self.cumulative_reloads += 1
        reload_summary = {
            "reloaded": reloaded,
            "cumulative_reloads": self.cumulative_reloads,
            "pid_before": before_ld.get("pid") if before_ld else None,
            "pid_after": ld.get("pid"),
            "runs_before": before_ld.get("runs") if before_ld else None,
            "runs_after": ld.get("runs"),
        }
        self.rec.step(f"reload delta after: {label}", reload_observation=reload_summary)
        self.last_launchd = ld
        return {
            "seen": seen,
            "plist": seen["resources"][self.plist_name],
            "inventory": seen["resources"][self.inv_name],
            "launchd": ld,
            "execd": seen["execd"],
            "plutil_lint_ok": seen["plutil_lint_ok"],
            "reloaded": reloaded,
            "cumulative_reloads": self.cumulative_reloads,
            "refusal_reported": any(REFUSAL in line for line in output),
            "failures_reported": any(SERVICE_PROBLEM.search(line) for line in output),
            "output": output,
            "rc": r.rc,
            "finished_mono": finished_mono,
        }

    def apply(self, label: str, *, wait_running_s: float = 5.0) -> dict[str, Any]:
        return self._run_agent(
            label,
            ["sudo", "-n", self.installer, "run-once"],
            wait_running_s=wait_running_s,
        )

    def apply_direct_cf_agent(self, label: str, *, wait_running_s: float = 0.0) -> dict[str, Any]:
        return self._run_agent(
            label,
            [
                "sudo",
                "-n",
                f"{drv.TENDCF_PREFIX}/bin/cf-agent",
                "--no-augments",
                "-K",
                "-I",
                "-f",
                f"{self.workdir}/inputs/promises.cf",
            ],
            wait_running_s=wait_running_s,
        )

    def execd_once(self, label: str, *, wait_running_s: float = 5.0) -> dict[str, Any]:
        return self._run_agent(
            label,
            ["sudo", "-n", f"{drv.TENDCF_PREFIX}/bin/cf-execd", "--once"],
            wait_running_s=wait_running_s,
        )

    def drift_plist(self) -> None:
        r = drv.rssh(
            self.ctx,
            self.t,
            ["sudo", "-n", self.guest_python, "-I", "-B", "-", self.plist_path],
            input_bytes=GUEST_DRIFT_PLIST_PY.encode("utf-8"),
            timeout=60,
        )
        if r.rc != 0:
            raise drv.StepFail(f"failed to drift plist (rc {r.rc}): {drv.clip(r.stderr or r.stdout, 200)}")

    def unlink_plist(self) -> None:
        r = drv.rssh(self.ctx, self.t, ["sudo", "-n", "/bin/rm", "-f", self.plist_path], timeout=60)
        if r.rc != 0:
            raise drv.StepFail(f"failed to delete plist (rc {r.rc}): {drv.clip(r.stderr, 200)}")

    def bootout_canary(self) -> None:
        r = drv.rssh(
            self.ctx,
            self.t,
            ["sudo", "-n", "/bin/launchctl", "bootout", f"system/{drv.CANARY_LABEL}"],
            timeout=60,
        )
        if r.rc != 0:
            raise drv.StepFail(
                f"launchctl bootout system/{drv.CANARY_LABEL} failed (rc {r.rc}): "
                f"{drv.clip(r.stderr or r.stdout, 200)}"
            )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            p = drv.rssh(
                self.ctx,
                self.t,
                ["sudo", "-n", "/bin/launchctl", "print", f"system/{drv.CANARY_LABEL}"],
                timeout=30,
            )
            if p.rc != 0:
                return
            time.sleep(0.25)

    def write_inventory(self, payload: bytes) -> None:
        wr = drv.rssh(
            self.ctx,
            self.t,
            ["sudo", "-n", self.guest_python, "-I", "-B", "-c", GUEST_WRITE_INV_CODE, self.inv_path],
            input_bytes=payload,
            timeout=60,
        )
        if wr.rc != 0:
            raise drv.StepFail(
                f"failed to write inventory (rc {wr.rc}): {drv.clip(wr.stderr or wr.stdout, 200)}"
            )

    def chmod_inventory(self, mode: str) -> None:
        r = drv.rssh(self.ctx, self.t, ["sudo", "-n", "/bin/chmod", mode, self.inv_path], timeout=60)
        if r.rc != 0:
            raise drv.StepFail(f"chmod {mode} inventory failed (rc {r.rc}): {drv.clip(r.stderr, 200)}")

    def unlink_inventory(self) -> None:
        r = drv.rssh(self.ctx, self.t, ["sudo", "-n", "/bin/rm", "-f", self.inv_path], timeout=60)
        if r.rc != 0:
            raise drv.StepFail(f"rm inventory failed (rc {r.rc}): {drv.clip(r.stderr, 200)}")

    def check_run(
        self,
        run: dict[str, Any],
        what: str,
        *,
        sha: str | None,
        reloaded: bool,
        loaded: bool = True,
        refusal: bool = False,
        expected_rc: int = 0,
    ) -> None:
        self.rec.check(
            what,
            {
                "exit_status": expected_rc,
                "plist_sha256": sha,
                "loaded": loaded,
                "reloaded": reloaded,
                "refusal_reported": refusal,
                "service_failures": False,
            },
            {
                "exit_status": run["rc"],
                "plist_sha256": run["plist"].get("sha256"),
                "loaded": run["launchd"].get("loaded"),
                "reloaded": run["reloaded"],
                "refusal_reported": run["refusal_reported"],
                "service_failures": run["failures_reported"],
            },
        )


def scenarios(rec: lib.Recorder, host: VmHost) -> None:
    good = host.golden_sha

    # 1. Start absent -> first apply
    rec.scenario("first-apply-from-absent", "real-macos-vm-launchd")
    start = host.observe("starting state")
    host.last_launchd = start["launchd"]
    rec.check("plist starts absent", False, start["resources"][host.plist_name]["exists"])
    rec.check("service starts unloaded", False, start["launchd"]["loaded"])

    first = host.apply("first apply (run-once)")
    host.check_run(first, "first apply renders golden plist and loads once", sha=good, reloaded=True)
    rec.check("plist mode root:wheel 0o644", [0, 0, "0o644"], [
        first["plist"].get("uid"),
        first["plist"].get("gid"),
        first["plist"].get("mode"),
    ])
    rec.check("plutil -lint passes", True, first["plutil_lint_ok"])
    rec.check(
        "launchd reports running with expected program",
        ["running", drv.CANARY_PROG, [drv.CANARY_PROG, drv.CANARY_ARG]],
        [first["launchd"].get("state"), first["launchd"].get("program"), first["launchd"].get("arguments")],
    )
    rec.check("live launchd pid recorded", True, isinstance(first["launchd"].get("pid"), int))

    # 2. Unchanged second apply
    rec.scenario("unchanged-second-apply", "real-macos-vm-launchd")
    second = host.apply("second apply, nothing changed")
    host.check_run(second, "no rewrite and no reload", sha=good, reloaded=False)
    rec.check("file not rewritten (inode, mtime)", identity(first["plist"]), identity(second["plist"]))
    rec.check("launchd pid unchanged", first["launchd"].get("pid"), second["launchd"].get("pid"))

    # 3. Content drift + follow-up converge
    rec.scenario("content-drift", "real-macos-vm-launchd")
    host.drift_plist()
    drifted_obs = host.observe("HARNESS ACTION: edit the managed plist")
    host.last_launchd = drifted_obs["launchd"]
    drifted_plist = drifted_obs["resources"][host.plist_name]
    rec.check("drift is visible to host observer", True, drifted_plist.get("sha256") not in (None, good))
    repair = host.apply("apply after content drift")
    host.check_run(repair, "restored golden plist and reloaded in launchd", sha=good, reloaded=True)
    rec.check(
        "launchd pid replaced on reload",
        True,
        isinstance(repair["launchd"].get("pid"), int)
        and repair["launchd"].get("pid") != drifted_obs["launchd"].get("pid"),
    )
    again = host.apply("apply once more after repair")
    host.check_run(again, "converged again with no reload", sha=good, reloaded=False)
    rec.check("converged file not rewritten", identity(repair["plist"]), identity(again["plist"]))
    rec.check("converged pid unchanged", repair["launchd"].get("pid"), again["launchd"].get("pid"))

    # 4. Deleted file drift
    rec.scenario("deleted-file-drift", "real-macos-vm-launchd")
    host.unlink_plist()
    del_obs = host.observe("HARNESS ACTION: delete the managed plist")
    host.last_launchd = del_obs["launchd"]
    rec.check("deletion visible to host observer", False, del_obs["resources"][host.plist_name]["exists"])
    redo = host.apply("apply after deletion")
    host.check_run(redo, "re-rendered golden plist and reloaded in launchd", sha=good, reloaded=True)
    rec.check("plutil -lint passes after re-render", True, redo["plutil_lint_ok"])

    # 5. Service-state drift (bootout while plist stays intact)
    rec.scenario("service-state-drift", "real-macos-vm-launchd")
    host.bootout_canary()
    unloaded_obs = host.observe("HARNESS ACTION: bootout service while keeping plist")
    host.last_launchd = unloaded_obs["launchd"]
    rec.check("service unloaded in launchd", False, unloaded_obs["launchd"]["loaded"])
    rec.check("plist intact on disk", good, unloaded_obs["resources"][host.plist_name].get("sha256"))
    reloaded_run = host.apply("apply after bootout")
    host.check_run(reloaded_run, "bootstrapped again without rewriting plist", sha=good, reloaded=True)
    rec.check(
        "plist not rewritten (inode, mtime)",
        identity(unloaded_obs["resources"][host.plist_name]),
        identity(reloaded_run["plist"]),
    )

    # 6. Malformed inventory
    rec.scenario("unreadable-inventory-malformed", "real-macos-vm-launchd")
    host.drift_plist()
    host.write_inventory(b"{bad")
    mal_obs = host.observe("HARNESS ACTION: drift plist and write malformed host_specific.json")
    host.last_launchd = mal_obs["launchd"]
    mal_bad_plist = mal_obs["resources"][host.plist_name]
    rec.check("drift visible before blind apply", True, mal_bad_plist.get("sha256") not in (None, good))
    mal_run = host.apply("apply with malformed inventory", wait_running_s=0.0)
    host.check_run(
        mal_run,
        "refuses actuation and leaves drifted plist and pid untouched",
        sha=mal_bad_plist.get("sha256"),
        reloaded=False,
        refusal=True,
    )
    rec.check("drifted plist untouched (inode, mtime)", identity(mal_bad_plist), identity(mal_run["plist"]))
    rec.check("launchd pid untouched during refusal", mal_obs["launchd"].get("pid"), mal_run["launchd"].get("pid"))
    host.write_inventory(host.good_inventory_bytes)
    host.observe("HARNESS ACTION: restore valid host_specific.json")
    mal_rec = host.apply("apply after restoring inventory")
    host.check_run(mal_rec, "recovers and reloads on next run", sha=good, reloaded=True)

    # 7. Mode 000 inventory as root (real macOS DAC_OVERRIDE behavior vs unprivileged fixture)
    rec.scenario("unreadable-inventory-mode-000-as-root", "real-macos-vm-root-dac-override")
    host.drift_plist()
    host.chmod_inventory("000")
    m0_obs = host.observe("HARNESS ACTION: drift plist and chmod 000 host_specific.json")
    host.last_launchd = m0_obs["launchd"]
    rec.check("inventory mode is 0o0 on disk", "0o0", m0_obs["resources"][host.inv_name].get("mode"))
    m0_run = host.apply("apply as root with mode 000 inventory")
    # Real macOS root (euid=0) bypasses DAC 000 bits, contrasting with unprivileged local fixture!
    host.check_run(
        m0_run,
        "root bypasses 000 DAC bits and repairs drift (unlike unprivileged fixture)",
        sha=good,
        reloaded=True,
        refusal=False,
    )
    host.chmod_inventory("600")
    host.observe("HARNESS ACTION: restore mode 600 on host_specific.json")

    # 8. Missing inventory: compare tendcf-install.sh run-once preflight vs direct cf-agent (execd path)
    rec.scenario("missing-inventory", "real-macos-vm-launchd")
    host.drift_plist()
    host.unlink_inventory()
    miss_obs = host.observe("HARNESS ACTION: drift plist and unlink host_specific.json")
    host.last_launchd = miss_obs["launchd"]
    miss_bad_plist = miss_obs["resources"][host.plist_name]
    rec.check("inventory missing on disk", False, miss_obs["resources"][host.inv_name]["exists"])

    # 8a. Wrapper path: tendcf-install.sh run-once fails closed before invoking cf-agent
    miss_wrap = host.apply("apply via tendcf-install.sh run-once with missing inventory", wait_running_s=0.0)
    host.check_run(
        miss_wrap,
        "tendcf-install.sh run-once fails closed (exit 1) and leaves drifted plist/pid untouched",
        sha=miss_bad_plist.get("sha256"),
        reloaded=False,
        refusal=False,
        expected_rc=1,
    )
    rec.check(
        "tendcf-install.sh reports missing CMDB data",
        True,
        any("no CMDB data" in line for line in miss_wrap["output"]),
    )
    rec.check("drifted plist untouched after wrapper preflight (inode, mtime)", identity(miss_bad_plist), identity(miss_wrap["plist"]))
    rec.check("launchd pid untouched after wrapper preflight", miss_obs["launchd"].get("pid"), miss_wrap["launchd"].get("pid"))

    # 8b. Direct cf-agent path (as scheduled by cf-execd without wrapper preflight): exits 0 silently
    miss_direct = host.apply_direct_cf_agent(
        "apply via direct cf-agent (promises.cf) with missing inventory", wait_running_s=0.0
    )
    host.check_run(
        miss_direct,
        "direct cf-agent exits 0 silently and leaves drifted plist/pid untouched",
        sha=miss_bad_plist.get("sha256"),
        reloaded=False,
        refusal=False,
        expected_rc=0,
    )
    rec.check(
        "direct cf-agent emits zero output lines when inventory missing",
        0,
        len(miss_direct["output"]),
    )
    rec.check("drifted plist untouched after direct cf-agent (inode, mtime)", identity(miss_bad_plist), identity(miss_direct["plist"]))
    rec.check("launchd pid untouched after direct cf-agent", miss_obs["launchd"].get("pid"), miss_direct["launchd"].get("pid"))

    host.write_inventory(host.good_inventory_bytes)
    host.observe("HARNESS ACTION: restore host_specific.json after missing-inventory test")
    miss_rec = host.apply("apply after restoring missing inventory")
    host.check_run(miss_rec, "recovers and reloads after inventory restored", sha=good, reloaded=True)

    # 9. Real scheduled cf-execd --once (no -K) across ifelapsed lock window + org.tendcf.execd enable/disable
    rec.scenario("scheduled-cf-execd-once-and-ifelapsed", "real-macos-vm-cf-execd")
    host.drift_plist()
    ex1_drift = host.observe("HARNESS ACTION: drift plist before first cf-execd --once")
    host.last_launchd = ex1_drift["launchd"]
    rec.check(
        "drift visible before first cf-execd --once",
        True,
        ex1_drift["resources"][host.plist_name].get("sha256") not in (None, good),
    )
    ex1 = host.execd_once("first cf-execd --once (establishes promise locks)", wait_running_s=5.0)
    host.check_run(ex1, "first cf-execd --once repairs drift and reloads in launchd", sha=good, reloaded=True)

    # Immediately drift again inside CFEngine's default 1-minute ifelapsed lock window.
    host.drift_plist()
    ex2_drift = host.observe("HARNESS ACTION: drift plist immediately after first cf-execd --once (inside ifelapsed)")
    host.last_launchd = ex2_drift["launchd"]
    ex2_bad_sha = ex2_drift["resources"][host.plist_name].get("sha256")
    rec.check("drift visible before second cf-execd --once", True, ex2_bad_sha not in (None, good))
    gap_before_ex2 = round(time.monotonic() - ex1["finished_mono"], 3)
    ex2_imm = host.execd_once("second cf-execd --once immediately (inside ifelapsed)", wait_running_s=2.0)
    rec.check("second cf-execd --once exits 0", 0, ex2_imm["rc"])
    if ex2_imm["plist"].get("sha256") == good:
        rec.step(
            "ifelapsed observation",
            seconds_since_first_execd=gap_before_ex2,
            note="second immediate cf-execd --once repaired without observable lock suppression",
        )
        host.check_run(ex2_imm, "second cf-execd --once repaired drift and reloaded", sha=good, reloaded=True)
    else:
        rec.step(
            "ifelapsed observation",
            seconds_since_first_execd=gap_before_ex2,
            note=(
                "observed behavior consistent with CFEngine 1-minute ifelapsed lock suppression "
                f"(cf-execd --once emitted no lock diagnostic line; waited {host.ifelapsed_wait_s:.0f}s "
                "before re-running to confirm subsequent repair)"
            ),
        )
        rec.check("second cf-execd --once left drifted plist untouched inside ifelapsed window", ex2_bad_sha, ex2_imm["plist"].get("sha256"))
        rec.check("no reload while second cf-execd --once skipped repair", False, ex2_imm["reloaded"])
        if host.ifelapsed_wait_s > 0:
            time.sleep(host.ifelapsed_wait_s)
        ex3_after = host.execd_once(
            f"third cf-execd --once after {host.ifelapsed_wait_s:.0f}s wait", wait_running_s=5.0
        )
        host.check_run(ex3_after, "third cf-execd --once repairs drift and reloads after wait", sha=good, reloaded=True)

    # Enable org.tendcf.execd LaunchDaemon and verify root ownership + running state, then disable it
    # before tombstone teardown so scheduled runs cannot race the explicit tombstone apply.
    en = drv.rssh(host.ctx, host.t, ["sudo", "-n", host.installer, "enable"], timeout=120)
    rec.step("tendcf-install.sh enable", agent_report={"exit_status": en.rc, "output": (en.stdout + en.stderr).splitlines()[:40]})
    ok_ex, ev_ex = drv.check_execd_running(host.ctx, host.t)
    rec.check("org.tendcf.execd enabled and running as root", [0, True], [en.rc, ok_ex])
    rec.step("org.tendcf.execd verification", detail=ev_ex)

    # 10. Disable scheduled daemon, then tombstone teardown via explicit run-once
    rec.scenario("tombstone-teardown-and-disable", "real-macos-vm-launchd")
    dis = drv.rssh(host.ctx, host.t, ["sudo", "-n", host.installer, "disable"], timeout=120)
    after_dis = host.observe("observer after tendcf-install.sh disable")
    rec.check("disable exits 0 and unloads org.tendcf.execd", [0, False], [dis.rc, after_dis["execd"]["loaded"]])
    abs_data = drv.rssh(
        host.ctx,
        host.t,
        ["sudo", "-n", host.installer, "data", f"{host.guest_stage}/canary/host_specific-absent.json"],
        timeout=120,
    )
    rec.check("install absent tombstone data exits 0", 0, abs_data.rc)
    tomb = host.apply("apply tombstone (absent)", wait_running_s=0.0)
    rec.check(
        "tombstone apply exits 0 without service failures",
        [0, False],
        [tomb["rc"], tomb["failures_reported"]],
    )
    rec.check("tombstone removes plist", False, tomb["plist"]["exists"])
    rec.check("tombstone unloads canary in launchd", False, tomb["launchd"]["loaded"])


def _macos_version_label(sw_vers_text: str) -> str:
    m = re.search(r"ProductVersion:\s*([^\s/]+)", sw_vers_text)
    return f"macOS {m.group(1)}" if m else "macOS"


def run_vm_observation(
    *,
    ctx: drv.Ctx,
    image_path: Path,
    tarball: Path | None,
    sha256_path: Path | None,
    artifact_run: str | None,
    out_path: Path | None,
    ifelapsed_wait_s: float = 65.0,
) -> int:
    # Validate all arguments and golden namespace BEFORE taking any mutating action (including sweep).
    if artifact_run is not None and tarball is not None:
        raise drv.Refusal("pass only one of --artifact-run or --tarball")
    if artifact_run is None and tarball is None:
        raise drv.Refusal("pass either --artifact-run RUN_ID or --tarball FILE")
    if sha256_path is not None and tarball is None:
        raise drv.Refusal("--sha256 requires --tarball")
    if artifact_run is not None and not drv.RUN_ID_RE.fullmatch(artifact_run):
        raise drv.Refusal(f"--artifact-run must be numeric, got {artifact_run!r}")

    image = drv.load_image(image_path)
    golden = image["golden_name"]
    if golden.lower().startswith(drv.CHECK_PREFIX):
        raise drv.Refusal(
            f"golden_name {golden!r} must not live under the disposable {drv.CHECK_PREFIX!r} prefix"
        )
    clone = f"{OBS1_CLONE_PREFIX}{ctx.run_id}".lower()
    known_hosts = ctx.state_dir / "known_hosts"
    golden_plist_bytes = drv.CANARY_GOLDEN.read_bytes()
    good_inventory_bytes = (drv.DARWIN_CANARY_DIR / "host_specific.json").read_bytes()
    pin = json.loads((REPO / "overlay" / "fork.json").read_bytes())["core"]["commit"]

    artifact_tmpdir: Path | None = None
    cloned = False
    teardown_attempted = False
    vm = drv.Vm(ctx, clone)

    with drv.driver_lock(ctx), drv.signals_to_exception():
        try:
            tart_ver = drv.tart_version(ctx)
            vms = drv.local_vms(ctx)
            if golden not in vms:
                raise drv.Refusal(f"{golden} does not exist; run `state1_vm.py golden` first")
            if vms[golden].get("Running"):
                raise drv.Refusal(f"{golden} is running; stop it before vm_obs1")
            not_ours, _owner_note = drv.check_owner_refusal(ctx, golden)
            if not_ours:
                raise drv.Refusal(not_ours)
            identity_key = drv.golden_usable(ctx, golden)

            # Sweep only stale Observation 1 clones after argument and golden checks pass.
            drv.sweep(ctx, OBS1_CLONE_PREFIX)
            drv.assert_vm_cap(ctx)

            if artifact_run is not None:
                artifact_tmpdir = Path(tempfile.mkdtemp(dir=ctx.state_dir, prefix="obs1-artifact-"))
                resolved_tarball, resolved_sha, artifact_digest = drv.download_artifact_run(
                    ctx, artifact_run, artifact_tmpdir
                )
            else:
                assert tarball is not None
                resolved_sha = sha256_path or Path(str(tarball) + ".sha256")
                artifact_digest = drv.verify_local_tarball(tarball, resolved_sha)
                resolved_tarball = tarball

            cloned = True
            cr = drv.clone_vm(ctx, golden, clone, 600)
            if cr.rc != 0:
                raise drv.ToolError(f"tart clone failed (rc {cr.rc}): {drv.clip(cr.stderr or cr.stdout, 400)}")
            vm.start()
            ip = vm.ip()
            target = vmssh.Target(ip, str(known_hosts), identity=identity_key, no_agent=True)
            drv.wait_for_ssh(ctx, vm, target)

            guest_stage = drv.stage_renderer_bundle(ctx, target, resolved_tarball, resolved_sha)
            installer = f"{guest_stage}/tendcf-install.sh"
            projector_sha = hashlib.sha256(drv.PROJECTOR_SCRIPT.read_bytes()).hexdigest()
            audit_log_sha = hashlib.sha256(drv.AUDIT_LOG_SCRIPT.read_bytes()).hexdigest()
            inst = drv.rssh(
                ctx,
                target,
                [
                    "sudo",
                    "-n",
                    installer,
                    "install",
                    "--tarball",
                    f"{guest_stage}/artifact/{resolved_tarball.name}",
                    "--sha256",
                    f"{guest_stage}/artifact/{resolved_sha.name}",
                    "--policy-src",
                    f"{guest_stage}/policy",
                    "--projector-src",
                    f"{guest_stage}/bin/projector.py",
                    "--projector-sha256",
                    projector_sha,
                    "--audit-log-src",
                    f"{guest_stage}/bin/audit_log.py",
                    "--audit-log-sha256",
                    audit_log_sha,
                    "--data",
                    f"{guest_stage}/canary/host_specific.json",
                ],
                timeout=300,
            )
            if inst.rc != 0:
                raise drv.StepFail(
                    f"tendcf-install.sh install failed (rc {inst.rc}): {drv.clip(inst.stderr or inst.stdout, 400)}"
                )
            wd_r = drv.rssh(ctx, target, ["sudo", "-n", installer, "workdir"], timeout=60)
            workdir = wd_r.stdout.strip()
            if wd_r.rc != 0 or not drv.WORKDIR_RE.fullmatch(workdir) or ".." in workdir.split("/"):
                raise drv.StepFail(f"bad workdir from installer (rc {wd_r.rc}): {workdir!r}")

            ver_r = drv.rssh(ctx, target, [f"{drv.TENDCF_PREFIX}/bin/cf-agent", "--version"], timeout=60)
            if ver_r.rc != 0:
                raise drv.StepFail(
                    f"cf-agent --version failed (rc {ver_r.rc}): {drv.clip(ver_r.stderr or ver_r.stdout, 200)}"
                )
            cf_version = ver_r.stdout.strip()
            sw_r = drv.rssh(ctx, target, ["/usr/bin/sw_vers"], timeout=60)
            guest_sw_vers = " / ".join(line.strip() for line in sw_r.stdout.splitlines() if line.strip())
            os_label = _macos_version_label(guest_sw_vers)
            if artifact_run is not None:
                artifact_provenance = f"github-actions:macos-fork-build.yml#{artifact_run}"
                build_label = f"CFEngine fork build (macos-fork-build.yml run {artifact_run})"
            else:
                artifact_provenance = "local-tarball-sha256-only"
                build_label = "CFEngine build (local sha256-verified tarball)"
            cf_agent_is_pinned = bool(ver_r.rc == 0 and pin[:9] in cf_version)

            rec = lib.Recorder(
                "state1-vm-second-apply-drift-and-unreadable-inventory",
                [
                    drv.POLICY_DIR / "tendcf_services.cf",
                    drv.DARWIN_INSTALLER,
                    drv.PROJECTOR_SCRIPT,
                    drv.AUDIT_LOG_SCRIPT,
                    VMDIR / "state1_vm.py",
                    VMDIR / "vmssh.py",
                    HERE / "lib.py",
                    HERE / "vm_obs1_apply_drift.py",
                ],
                {
                    "environment_class": f"disposable macOS state-1 VM (tart clone of {golden})",
                    "tart_version": tart_ver,
                    "golden_vm": golden,
                    "guest_sw_vers": guest_sw_vers,
                    "artifact_run": artifact_run,
                    "artifact_provenance": artifact_provenance,
                    "artifact_sha256": artifact_digest,
                    "cf_agent_version": cf_version,
                    "pinned_fork_commit": pin,
                    "cf_agent_is_pinned_build": cf_agent_is_pinned,
                    "real_components": [
                        f"disposable {os_label} VM ({golden} clone)",
                        build_label,
                        "deploy/darwin/tendcf-install.sh",
                        "policy/tendcf_services.cf (tendcf_services bundle)",
                        "/bin/launchctl (system domain)",
                        "/Library/LaunchDaemons/com.tendcf.canary.main.plist (root:wheel 0644)",
                        "/opt/tendcf/bin/cf-execd --once & org.tendcf.execd LaunchDaemon",
                        "host-side read-only observer over pinned SSH (vmssh)",
                    ],
                    "simulated": [
                        "none for Observation 1 (canary service command is /bin/sleep 86400)",
                    ],
                },
            )
            host = VmHost(
                rec,
                ctx,
                target,
                guest_stage=guest_stage,
                workdir=workdir,
                golden_plist_bytes=golden_plist_bytes,
                good_inventory_bytes=good_inventory_bytes,
                ifelapsed_wait_s=ifelapsed_wait_s,
            )
            with lib.Workspace(keep=False) as ws:
                try:
                    scenarios(rec, host)
                except Exception as exc:  # noqa: BLE001  Record unexpected scenario errors as failed evidence.
                    if not rec.doc["scenarios"]:
                        rec.scenario("setup", "real-macos-vm-launchd")
                    rec.check("scenarios ran to completion", None, f"{type(exc).__name__}: {exc}")

                # Stop, delete, and verify removal of the disposable VM clone BEFORE finalizing the
                # evidence record so cleanup failures cannot exit 0 or write a green record.
                vm_removed = False
                vm_cleanup_error: str | None = None
                with drv.signals_ignored():
                    teardown_attempted = True
                    try:
                        drv.remove_vm(ctx, clone, vm.proc)
                        remaining = drv.local_vms(ctx)
                        if clone in remaining:
                            vm_cleanup_error = f"clone {clone} still present in tart list after remove_vm"
                        else:
                            vm_removed = True
                            cloned = False
                    except Exception as exc:  # noqa: BLE001  Keep VM cleanup failures in the evidence record.
                        vm_cleanup_error = f"{type(exc).__name__}: {exc}"
                rec.doc["vm_cleanup"] = {
                    "clone": clone,
                    "removed": vm_removed,
                    "error": vm_cleanup_error,
                }
                if not rec.doc["scenarios"]:
                    rec.scenario("vm-cleanup", "disposable-tart-vm")
                rec.check("disposable VM clone stopped and removed", True, vm_removed)
                return rec.finish(ws, out_path)
        finally:
            with drv.signals_ignored():
                if artifact_tmpdir is not None:
                    shutil.rmtree(artifact_tmpdir, ignore_errors=True)
                if cloned and not teardown_attempted:
                    drv.remove_vm(ctx, clone, vm.proc)


def main(argv: list[str] | None = None, ctx: drv.Ctx | None = None) -> int:
    lib.refuse_root()
    if platform.system() != "Darwin":
        print("SKIP: disposable state-1 macOS VM observation requires macOS host", file=sys.stderr)
        return 3
    parser = argparse.ArgumentParser(
        description="Disposable state-1 macOS VM Observation 1 (apply, drift, unavailable inventory, cf-execd)"
    )
    parser.add_argument("--image", type=Path, default=VMDIR / "image.json")
    parser.add_argument("--state-dir", type=Path, default=drv.DEFAULT_STATE_DIR)
    parser.add_argument("--artifact-run", type=str, default=None)
    parser.add_argument("--tarball", type=Path, default=None)
    parser.add_argument("--sha256", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--ifelapsed-wait", type=float, default=65.0)
    args = parser.parse_args(argv)

    os.umask(0o077)
    ctx = ctx or drv.Ctx(state_dir=args.state_dir.expanduser())
    try:
        return run_vm_observation(
            ctx=ctx,
            image_path=args.image,
            tarball=args.tarball,
            sha256_path=args.sha256,
            artifact_run=args.artifact_run,
            out_path=args.out,
            ifelapsed_wait_s=args.ifelapsed_wait,
        )
    except drv.Refusal as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    except drv.Interrupted as exc:
        print(f"INTERRUPTED: {exc}", file=sys.stderr)
        return 130
    except (drv.ToolError, drv.StepFail) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
