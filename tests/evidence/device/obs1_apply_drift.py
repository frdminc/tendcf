#!/usr/bin/env python3
"""Observation 1: apply, apply again, drift, and unreadable inventory.

REAL: tools/projector.py makes host_specific.json from a goal file, and a real
cf-agent evaluates policy/tendcf_services.cf in a scratch CFEngine workdir.

STAND-IN: launchctl is a logging stub, the LaunchDaemons directory is a scratch
directory, and the harness bundle calls tendcf_services_apply() directly (as
tests/policy/run.sh does). Nothing is loaded into the host's launchd.

NEVER put the `tendcf_services` bundle in this harness: on macOS it hard-wires
/bin/launchctl and the user's own ~/Library/LaunchAgents.

macOS only, unprivileged. The systemd path needs Linux and root; see README.md.

    obs1_apply_drift.py [--bindir DIR] [--out RECORD.json] [--keep]
"""

from __future__ import annotations

import argparse
import getpass
import grp
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True  # keep run artifacts out of the source tree

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lib  # noqa: E402

PJ = lib.load_module("tendcf_evidence_projector", lib.REPO / "tools" / "projector.py")

LABEL = "com.tendcf.evidence.main"
POLICY = lib.REPO / "policy" / "tendcf_services.cf"
DONE_CF = lib.REPO / "tests" / "policy" / "fixtures" / "test-done.cf"
DONE_MARK = "tendcf-test-done:"
REFUSAL = "CMDB cross-check failed: refusing to actuate anything"
SERVICE_PROBLEM = re.compile(
    r"tendcf: service .*(failed|refused|skipped|deferred)|service actuation refused"
)

# `print` answers 113 for an unloaded service, as run.sh's stub does.
STUB = """\
import datetime, json, os, sys
root = os.path.dirname(os.path.abspath(__file__))
def log(name, entry):
    fd = os.open(os.path.join(root, name), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.write(fd, (json.dumps(entry) + "\\n").encode("ascii"))
    os.close(fd)
argv = sys.argv[1:]
entry = {"utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "argv": argv}
log("calls.log", entry)
verb = argv[0] if argv else ""
loaded = os.path.join(root, "loaded")
if verb == "print" and len(argv) == 2 and argv[1].startswith("system/"):
    sys.exit(0 if os.path.exists(os.path.join(loaded, argv[1][7:])) else 113)
if verb == "bootstrap" and len(argv) == 3 and argv[1] == "system" and os.path.isfile(argv[2]):
    log("reload.log", entry)
    open(os.path.join(loaded, os.path.basename(argv[2])[: -len(".plist")]), "w").close()
    sys.exit(0)
if verb == "bootout" and len(argv) == 2 and argv[1].startswith("system/"):
    log("reload.log", entry)
    try:
        os.unlink(os.path.join(loaded, argv[1][7:]))
    except FileNotFoundError:
        pass
    sys.exit(0)
sys.exit(64)
"""


def declared_plist(service: dict[str, Any]) -> dict[str, Any]:
    """What a system-domain launchd unit for the declared service must contain."""
    unit = service["unit"]["launchd"]
    return {
        "Label": LABEL,
        "ProgramArguments": service["command"],
        "UserName": service["run_as"],
        "WorkingDirectory": service["working_dir"],
        "RunAtLoad": unit["run_at_load"],
        "KeepAlive": unit["keep_alive"],
    }


def identity(resource: dict[str, Any]) -> list[Any]:
    """Which file this is and when it was last written, as the observer saw it."""
    return [resource.get("inode"), resource.get("mtime_ns")]


def goal() -> dict[str, Any]:
    """Only the projecting domain matters to cf-agent."""
    return {
        "schema_version": 9,
        "host": "ed25519:" + "a1" * 32,
        "domains": {
            "supervision": {
                "coverage": "comprehensive",
                "entries": {
                    "service": {
                        LABEL: {
                            "bundle": "evidence",
                            "command": ["/bin/sleep", "86400"],
                            "run_as": "nobody",
                            "state": "present",
                            "unit": {
                                "launchd": {
                                    "domain": "system",
                                    "keep_alive": False,
                                    "run_at_load": True,
                                }
                            },
                            "working_dir": "/",
                        }
                    }
                },
            }
        },
    }


class Host:
    """The scratch 'one host': CFEngine workdir, unit directory, stub."""

    def __init__(self, rec: lib.Recorder, root: Path, bindir: Path) -> None:
        self.rec = rec
        self.bindir = bindir
        self.work = root / "cf"
        self.units = root / "LaunchDaemons"
        self.stubdir = root / "launchctl"
        self.home = root / "home"
        for path in (
            self.work, self.units, self.stubdir, self.stubdir / "loaded", self.home,
            *(self.work / d for d in ("data", "inputs", "state", "ppkeys", "tmp", "bin")),
        ):  # fmt: skip
            path.mkdir(mode=0o700)
        for tool in sorted(bindir.glob("cf-*")):
            (self.work / "bin" / tool.name).symlink_to(tool)
        self.env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home),
            "CFENGINE_TEST_OVERRIDE_WORKDIR": str(self.work),
        }
        subprocess.run(
            [str(bindir / "cf-key")], env=self.env, capture_output=True, timeout=120
        )
        self.stub = self.stubdir / "launchctl-stub"
        self.stub.write_text(f"#!{sys.executable} -I\n{STUB}", encoding="ascii")
        self.stub.chmod(0o700)
        self.plist = self.units / f"{LABEL}.plist"
        self.inventory = self.work / "data" / "host_specific.json"
        self.projection = PJ.project(goal())
        lib.atomic_write(self.inventory, self.projection)

        user = getpass.getuser()
        group = grp.getgrgid(os.getgid()).gr_name
        self.harness = self.work / "inputs" / "evidence-harness.cf"
        self.harness.write_text(
            f"""body common control
{{
      inputs => {{ "{POLICY}", "{DONE_CF}" }};
      bundlesequence => {{ "tendcf_interlocks", "tendcf_evidence_harness", "tendcf_test_done" }};
}}
bundle agent tendcf_evidence_harness
{{
  methods:
      "run"
        usebundle => tendcf_services_apply("system", "{self.units}", "{self.stub}", "{user}", "{group}", "{user}", "0");
}}
""",
            encoding="utf-8",
        )
        self.reloads_seen = 0
        self.calls_seen = 0

    def observe(self, label: str) -> dict[str, Any]:
        done = subprocess.run(
            [
                sys.executable, "-I", "-B", str(HERE / "observe.py"),
                "--resource", str(self.plist),
                "--resource", str(self.inventory),
                "--counter", str(self.stubdir / "reload.log"),
                "--calls", str(self.stubdir / "calls.log"),
                "--loaded-dir", str(self.stubdir / "loaded"),
            ],  # fmt: skip
            capture_output=True, text=True, timeout=60, check=True,
        )
        seen = json.loads(done.stdout)
        self.rec.step(label, observation=seen)
        return seen

    def apply(self, label: str) -> dict[str, Any]:
        """One real cf-agent run; returns its report and the new stub calls."""
        done = subprocess.run(
            # -K: ignore CFEngine locks, so a second run really re-evaluates.
            [str(self.bindir / "cf-agent"), "-K", "-I", "-f", str(self.harness)],
            env=self.env, capture_output=True, text=True, timeout=300,
        )  # fmt: skip
        output = (done.stdout + done.stderr).splitlines()
        report = {"exit_status": done.returncode, "output": output[:60], "output_lines": len(output)}
        self.rec.step(label, agent_report=report)
        seen = self.observe(f"observer after: {label}")
        calls = seen["supervisor_calls"]["entries"]
        reloads = seen["reload_counter"]["entries"]
        new_calls = [c["argv"][0] for c in calls[self.calls_seen :]]
        new_reloads = [c["argv"][0] for c in reloads[self.reloads_seen :]]
        self.calls_seen, self.reloads_seen = len(calls), len(reloads)
        plist = seen["resources"][self.plist.name]
        return {
            "seen": seen,
            "plist": plist,
            "calls": new_calls,
            "reloads": new_reloads,
            "evaluated": any(DONE_MARK in line for line in output),
            "refusal_reported": any(REFUSAL in line for line in output),
            "failures_reported": any(SERVICE_PROBLEM.search(line) for line in output),
            "output": output,
            "rc": done.returncode,
        }

    def check_run(
        self, run: dict[str, Any], what: str, *, sha: str | None, reloads: list[str],
        refusal: bool = False,
    ) -> None:  # fmt: skip
        self.rec.check(
            what,
            {"exit_status": 0, "evaluated_to_end": True, "plist_sha256": sha, "reloads": reloads,
             "refusal_reported": refusal, "service_failures": False},
            {"exit_status": run["rc"], "evaluated_to_end": run["evaluated"], "plist_sha256": run["plist"].get("sha256"),
             "reloads": run["reloads"], "refusal_reported": run["refusal_reported"],
             "service_failures": run["failures_reported"]},
        )  # fmt: skip


def scenarios(rec: lib.Recorder, host: Host) -> None:
    rec.scenario("first-apply-from-absent", "none")
    start = host.observe("starting state")
    rec.check("starts absent", False, start["resources"][host.plist.name]["exists"])
    first = host.apply("first apply")
    good = first["plist"].get("sha256")
    service = goal()["domains"]["supervision"]["entries"]["service"][LABEL]
    rec.check(
        "rendered plist matches the declared service",
        declared_plist(service),
        first["plist"].get("plist"),
    )
    host.check_run(first, "first apply loads once", sha=good, reloads=["bootstrap"])
    rec.check("stub reports it loaded", [LABEL], first["seen"]["loaded_markers"])

    rec.scenario("unchanged-second-apply", "none")
    second = host.apply("second apply, nothing changed")
    host.check_run(second, "no rewrite and no reload", sha=good, reloads=[])
    rec.check(
        "file not rewritten (inode, mtime)", identity(first["plist"]), identity(second["plist"])
    )
    rec.check("exactly one state probe", ["print"], second["calls"])

    def corrupt() -> None:
        text = host.plist.read_bytes()
        changed = text.replace(b"86400", b"11111")
        if changed == text:
            raise RuntimeError("drift marker not found in the rendered plist")
        host.plist.write_bytes(changed)

    rec.scenario("content-drift", "none")
    corrupt()
    drifted = host.observe("HARNESS ACTION: edit the managed file")["resources"][host.plist.name]
    rec.check(
        "drift is visible to the observer",
        True,
        drifted.get("sha256") not in (None, good),
    )
    repair = host.apply("apply after content drift")
    host.check_run(repair, "restored and reloaded once", sha=good, reloads=["bootout", "bootstrap"])
    again = host.apply("apply once more")
    host.check_run(again, "converged again", sha=good, reloads=[])

    rec.scenario("deleted-file-drift", "none")
    host.plist.unlink()
    host.observe("HARNESS ACTION: delete the managed file")
    redo = host.apply("apply after deletion")
    host.check_run(redo, "re-rendered and reloaded once", sha=good, reloads=["bootout", "bootstrap"])

    rec.scenario("service-state-drift", "none")
    (host.stubdir / "loaded" / LABEL).unlink()
    unloaded = host.observe("HARNESS ACTION: mark the service unloaded")
    reload = host.apply("apply after unload")
    host.check_run(reload, "loaded again with the same content", sha=good, reloads=["bootstrap"])
    rec.check(
        "file not rewritten (inode, mtime)",
        identity(unloaded["resources"][host.plist.name]),
        identity(reload["plist"]),
    )

    def blind(name: str, break_it, restore, *, refusal: bool, silent: bool = False) -> None:
        rec.scenario(name, "none")
        corrupt()
        break_it()
        seen = host.observe("HARNESS ACTION: drift the file and break the inventory")
        rec.step("inventory state", observer=seen["resources"]["host_specific.json"])
        bad = seen["resources"][host.plist.name]
        rec.check("drift is visible to the observer", True, bad.get("sha256") not in (None, good))
        run = host.apply("apply while blind")
        host.check_run(run, "drift left in place, nothing reloaded", sha=bad.get("sha256"),
                       reloads=[], refusal=refusal)
        rec.check("drifted file not rewritten (inode, mtime)", identity(bad), identity(run["plist"]))
        rec.check("no supervisor call at all", [], run["calls"])
        if silent:
            rec.check("agent output equals the converged second run", second["output"], run["output"])
        restore()
        host.observe("HARNESS ACTION: restore the inventory")
        back = host.apply("apply with inventory restored")
        host.check_run(back, "recovers on the next run", sha=good, reloads=["bootout", "bootstrap"])

    blind(
        "unreadable-inventory-permission",
        lambda: host.inventory.chmod(0),
        lambda: host.inventory.chmod(0o600),
        refusal=True,
    )
    blind(
        "unreadable-inventory-malformed",
        lambda: lib.atomic_write(host.inventory, b"{bad"),
        lambda: lib.atomic_write(host.inventory, host.projection),
        refusal=True,
    )
    # A missing file is not "unreadable" to the policy: it declares nothing.
    blind(
        "missing-inventory",
        host.inventory.unlink,
        lambda: lib.atomic_write(host.inventory, host.projection),
        refusal=False,
        silent=True,
    )


def main() -> int:
    lib.refuse_root()
    parser = argparse.ArgumentParser(description="apply, drift and unreadable inventory")
    parser.add_argument("--bindir", type=Path, default=Path.home() / "opt/cfengine-dev/bin")
    parser.add_argument("--out", type=Path, help="write the JSON record here")
    parser.add_argument("--keep", action="store_true", help="keep the scratch directory")
    args = parser.parse_args()
    if platform.system() != "Darwin":
        print("SKIP: this observation drives the launchd flavour, which needs macOS", file=sys.stderr)
        return 3
    bindir = args.bindir.resolve()
    if not (bindir / "cf-agent").is_file():
        print(f"SKIP: no cf-agent in {bindir}", file=sys.stderr)
        return 3
    version = subprocess.run(
        [str(bindir / "cf-agent"), "--version"], capture_output=True, text=True, timeout=60
    ).stdout.strip()
    pin = json.loads((lib.REPO / "overlay" / "fork.json").read_bytes())["core"]["commit"]
    rec = lib.Recorder(
        "second-apply-drift-and-unreadable-inventory",
        [POLICY, DONE_CF, lib.REPO / "tools" / "projector.py", HERE / "lib.py",
         HERE / "observe.py", HERE / "obs1_apply_drift.py"],
        {
            "environment_class": "same-machine fixture (not a VM, not a device)",
            "cf_agent_version": version,
            "pinned_fork_commit": pin,
            "cf_agent_is_pinned_build": pin[:9] in version,
            "real_components": ["cf-agent", "policy/tendcf_services.cf", "tools/projector.py"],
            "simulated": [
                "launchctl (logging stub); no service is ever started",
                "LaunchDaemons directory (scratch), owned by the unprivileged user",
                "entry bundle: tendcf_services_apply() called directly, not tendcf_services",
                "scheduling: cf-agent -K run by hand, no cf-execd",
            ],
        },
    )  # fmt: skip
    os.umask(0o077)
    with lib.Workspace(keep=args.keep) as workspace:
        try:
            scenarios(rec, Host(rec, workspace.root, bindir))
        except Exception as exc:  # noqa: BLE001  Record unexpected scenario errors as failed evidence.
            if not rec.doc["scenarios"]:
                rec.scenario("setup", "none")
            rec.check("scenarios ran to completion", None, f"{type(exc).__name__}: {exc}")
        return rec.finish(workspace, args.out)


if __name__ == "__main__":
    sys.exit(main())
