#!/usr/bin/env python3
"""Observation 2: interrupt an owner acceptance or refusal, then recover.

Each scenario gets a fresh device directory. The actor process is stopped with
SIGKILL (its whole process group) at a named boundary; if this driver dies
first, the blocked actor exits by itself. A separate observer process then reads the managed file, the reload counter and the replay store.
Recovery is a new actor process.

Same-machine fixture: no VM, no root, no tendcf device path. See README.md for
which parts are real components and which are stand-ins.

    obs2_interrupt.py [--out RECORD.json] [--keep] [--only NAME]
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True  # keep run artifacts out of the source tree

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lib  # noqa: E402

AE = lib.load_module("tendcf_evidence_approval", lib.REPO / "tools" / "approval_enforce.py")
PJ = lib.load_module("tendcf_evidence_projector", lib.REPO / "tools" / "projector.py")
SIGNER = lib.load_module(
    "tendcf_evidence_signer", lib.REPO / "tests" / "approval" / "_ed25519_test_signer.py"
)

# Public test seeds. They protect nothing and must never be used on a device.
SEED_HOST = bytes([0x11]) * 32
SEED_OWNER = bytes([0x33]) * 32
KEY_HOST = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_HOST))
KEY_OWNER = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_OWNER))
SERVICE = "com.tendcf.evidence.demo"
NO_SEQ = -1  # approval_seq of a store that has consumed no per-change record

SHIM = '''\
import datetime, hashlib, json, os, sys
counter, resource = sys.argv[1], sys.argv[2]
with open(resource, "rb") as handle:
    digest = hashlib.sha256(handle.read()).hexdigest()
line = json.dumps({"utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   "pid": os.getpid(), "resource_sha256": digest}) + "\\n"
fd = os.open(counter, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
os.write(fd, line.encode("ascii"))
os.fsync(fd)
os.close(fd)
'''


def goal(seconds: str) -> dict[str, Any]:
    """A minimal goal file with one service; `seconds` is the only variable."""
    return {
        "schema_version": 9,
        "host": KEY_HOST,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {KEY_OWNER: {"role": "owner", "state": "present"}},
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "d4" * 32,
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {"sha256": "sha256:" + "c3" * 32, "state": "present"}
                    },
                    "supervisor": {"host": {"name": "launchd", "state": "present"}},
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": True,
                            "state": "present",
                            "tier": "consented",
                        }
                    },
                },
            },
            "supervision": {
                "coverage": "comprehensive",
                "entries": {
                    "service": {
                        SERVICE: {
                            "bundle": "evidence",
                            "command": ["/bin/sleep", seconds],
                            "run_as": "nobody",
                            "state": "present",
                            "unit": {
                                "launchd": {
                                    "domain": "user-background",
                                    "keep_alive": False,
                                    "run_at_load": True,
                                }
                            },
                            "working_dir": "/",
                        }
                    }
                },
            },
        },
    }


class Scenario:
    def __init__(self, rec: lib.Recorder, root: Path, name: str, boundary: str) -> None:
        self.rec = rec
        self.dir = root / name
        for sub in ("", "anchor", "device", "counter", "inbox"):
            (self.dir / sub).mkdir(mode=0o700, exist_ok=True)
        lib.atomic_write(self.dir / "counter" / "reload_shim.py", SHIM.encode("ascii"))
        rec.scenario(name, boundary)

        self.old, self.new = goal("86400"), goal("86401")
        self.old_sha = AE.canonical_sha256(self.old)
        self.new_sha = AE.canonical_sha256(self.new)
        self.old_res = lib.hashlib.sha256(PJ.project(self.old)).hexdigest()
        self.new_res = lib.hashlib.sha256(PJ.project(self.new)).hexdigest()
        self.ceremony, _ = AE.analyze_diff_classes(
            AE.compute_authoritative_diff(self.old, self.new, KEY_HOST)
        )
        (self.dir / "inbox" / "old.json").write_bytes(AE.jcs_dumps(self.old))
        (self.dir / "inbox" / "new.json").write_bytes(AE.jcs_dumps(self.new))
        self.agent("provision", "provision", "--goal", str(self.dir / "inbox" / "old.json"))
        self.observe("accepted starting state")

    def argv(self, command: str, *extra: str) -> list[str]:
        return [
            sys.executable, "-I", "-B", str(HERE / "approval_actor.py"),
            "--dir", str(self.dir), command, "--host", KEY_HOST, *extra,
        ]  # fmt: skip

    def agent(self, label: str, command: str, *extra: str) -> dict[str, Any]:
        """Run the actor to completion; its output is the agent's own report."""
        done = subprocess.run(
            self.argv(command, *extra), capture_output=True, text=True, timeout=120
        )
        if done.returncode == 0:
            report = json.loads(done.stdout)
        else:
            report = {"crashed": done.returncode, "stderr_tail": done.stderr[-2000:]}
        shown = {"nonce": "<device nonce>"} if "nonce" in report else report
        self.rec.step(label, agent_report=shown, exit_status=done.returncode)
        return report

    def observe(self, label: str) -> dict[str, Any]:
        done = subprocess.run(
            [
                sys.executable, "-I", "-B", str(HERE / "observe.py"),
                "--resource", str(self.dir / "device" / "host_specific.json"),
                "--counter", str(self.dir / "counter" / "reload.log"),
                "--store-dir", str(self.dir / "replay-store"),
                "--anchor", str(self.dir / "anchor" / "anchor.json"),
            ],  # fmt: skip
            capture_output=True, text=True, timeout=60, check=True,
        )
        seen = json.loads(done.stdout)
        self.rec.step(label, observation=seen)
        return seen

    def expect(
        self,
        seen: dict[str, Any],
        when: str,
        *,
        resource: str,
        reloads: int,
        baseline: str,
        pending: bool,
        seq: int,
        rejected: bool = False,
    ) -> None:
        names = {self.old_res: "old", self.new_res: "new"}
        shas = {self.old_sha: "old", self.new_sha: "new"}
        store = seen["store"]
        file_seen = seen["resources"]["host_specific.json"].get("sha256")
        got = {
            "resource": names.get(file_seen, "other"),
            "reloads": seen["reload_counter"]["count"],
            "baseline": shas.get(store.get("applied_baseline_sha256"), "other"),
            "pending": store.get("pending_actuation") is not None,
            "approval_seq": store.get("approval_seq"),
            "reject_persisted": self.new_sha in store.get("persisted_rejects", []),
            "anchor_digest_matches": store.get("anchor_digest_matches"),
            "voided": store.get("voided"),
        }
        want = {
            "resource": resource,
            "reloads": reloads,
            "baseline": baseline,
            "pending": pending,
            "approval_seq": seq,
            "reject_persisted": rejected,
            "anchor_digest_matches": True,
            "voided": False,
        }
        self.rec.check(when, want, got)

    def record(self, verdict: str, seq: int, label: str) -> Path:
        """Owner side (simulated): fresh device nonce, then a signed record."""
        reply = self.agent(
            f"owner asks for a nonce ({label})", "nonce",
            "--proposed-sha256", self.new_sha, "--ceremony", self.ceremony,
        )  # fmt: skip
        unsigned = {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "baseline_sha256": self.old_sha,
            "proposed_sha256": self.new_sha,
            "nonce": reply.get("nonce", "missing"),
            "approval_seq": seq,
            "verdict": verdict,
            "ceremony_class": self.ceremony,
        }
        if verdict == "reject":
            unsigned["refused"] = [f"supervision/service/{SERVICE}"]
        path = self.dir / "inbox" / f"{verdict}-{seq}.json"
        path.write_bytes(
            AE.jcs_dumps(SIGNER.sign_approval_record(unsigned, SEED_OWNER, AE.jcs_dumps))
        )
        return path

    def deliver_args(self, record: Path) -> list[str]:
        return ["--record", str(record), "--proposed", str(self.dir / "inbox" / "new.json")]

    def deliver(self, label: str, record: Path) -> dict[str, Any]:
        return self.agent(label, "deliver", *self.deliver_args(record))

    def spawn_blocked(
        self, record: Path, boundary: str, *extra: str
    ) -> subprocess.Popen[str]:
        """Start a delivery that stops at `boundary`.

        The stdin pipe is never written to. Only this process holds its write
        end, so the actor sees it close if this process dies in any way.
        """
        (self.dir / "boundary.reached").unlink(missing_ok=True)
        return subprocess.Popen(
            self.argv("deliver", *self.deliver_args(record), "--block-at", boundary, *extra),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )

    def wait_for_boundary(self, proc: subprocess.Popen[str]) -> bool:
        marker = self.dir / "boundary.reached"
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and proc.poll() is None:
            if marker.exists():
                return True
            time.sleep(0.01)
        return marker.exists()

    def interrupt(self, record: Path, boundary: str) -> float:
        """Deliver, wait for the boundary, SIGKILL; return the kill time."""
        proc = self.spawn_blocked(record, boundary)
        reached = False
        try:
            reached = self.wait_for_boundary(proc)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            killed_at = time.monotonic()
            out, err = proc.communicate(timeout=30)
        self.rec.step(
            f"SIGKILL at {boundary}",
            boundary_reached=reached,
            exit_status=proc.returncode,
            agent_stdout=out,
            stderr_tail=err[-2000:],
        )
        self.rec.check("boundary reached before the kill", True, reached)
        self.rec.check("actor died of SIGKILL", -signal.SIGKILL, proc.returncode)
        self.rec.check("no agent report was emitted", "", out)
        return killed_at

    def unanchored(self, seen: dict[str, Any], boundary: str) -> None:
        """Store generations on disk against the one the anchor still names."""
        renamed = boundary == "before-anchor"
        self.rec.check(
            "store generations on disk and in the anchor",
            {"files": [f"replay-store.v{n}.json" for n in ((1, 2) if renamed else (1,))],
             "anchor": 1},
            {"files": seen["store"].get("version_files"),
             "anchor": seen["store"].get("anchor_generation")},
        )  # fmt: skip

    def refused(self, label: str, report: dict[str, Any], code: str) -> None:
        got = (report.get("refused") or {}).get("code")
        self.rec.check(f"{label}: refusal code", code, got)

    def decision(self, label: str, report: dict[str, Any], decision: str) -> None:
        self.rec.check(f"{label}: decision", decision, report.get("decision"))

    def recovered(self, killed_at: float) -> None:
        self.rec.step(
            "recovery interval",
            seconds_from_kill_to_observed_final_state=round(time.monotonic() - killed_at, 3),
            note="harness-driven same-machine timing; not a device recovery time",
        )


def accept_control(s: Scenario) -> None:
    report = s.deliver("deliver acceptance", s.record("accept", 1, "first"))
    s.decision("acceptance", report, "applied")
    s.expect(s.observe("after acceptance"), "applied once",
             resource="new", reloads=1, baseline="new", pending=False, seq=1)  # fmt: skip


def accept_not_committed(boundary: str):
    def run(s: Scenario) -> None:
        record = s.record("accept", 1, "first")
        killed = s.interrupt(record, boundary)
        seen = s.observe("after kill")
        s.expect(seen, "decision not in the anchored state, nothing applied",
                 resource="old", reloads=0, baseline="old", pending=False, seq=NO_SEQ)  # fmt: skip
        s.unanchored(seen, boundary)
        report = s.deliver("redeliver the same record", record)
        s.decision("redelivery", report, "applied")
        s.expect(s.observe("after redelivery"), "applied exactly once",
                 resource="new", reloads=1, baseline="new", pending=False, seq=1)  # fmt: skip
        s.recovered(killed)

    return run


def accept_before_apply(s: Scenario) -> None:
    record = s.record("accept", 1, "first")
    killed = s.interrupt(record, "before-apply")
    s.expect(s.observe("after kill"), "decision recorded, nothing applied",
             resource="old", reloads=0, baseline="old", pending=True, seq=1)  # fmt: skip
    s.refused("redelivery while pending", s.deliver("redeliver while pending", record),
              "pending_actuation_unreconciled")
    s.expect(s.observe("after refused redelivery"), "redelivery changed nothing",
             resource="old", reloads=0, baseline="old", pending=True, seq=1)  # fmt: skip
    # The observer showed the old file and no reload, so the driver says "not applied".
    report = s.agent("reconcile: not applied", "reconcile", "--applied", "false")
    s.rec.check("reconcile status", "aborted", (report.get("reconcile") or {}).get("status"))
    s.refused("redelivery after abort", s.deliver("redeliver after abort", record),
              "unknown_or_consumed_nonce")
    s.expect(s.observe("after abort"), "accepted change is dropped, not retried",
             resource="old", reloads=0, baseline="old", pending=False, seq=1)  # fmt: skip
    again = s.deliver("deliver a new acceptance", s.record("accept", 2, "second"))
    s.decision("second ceremony", again, "applied")
    s.expect(s.observe("after second ceremony"), "applied once, after a second owner record",
             resource="new", reloads=1, baseline="new", pending=False, seq=2)  # fmt: skip
    s.recovered(killed)


def mid_actuation_abort(s: Scenario) -> None:
    killed = s.interrupt(s.record("accept", 1, "first"), "between-write-and-reload")
    s.expect(s.observe("after kill"), "partial: file written, not reloaded",
             resource="new", reloads=0, baseline="old", pending=True, seq=1)  # fmt: skip
    report = s.agent("reconcile: not applied", "reconcile", "--applied", "false")
    s.rec.check("reconcile status", "aborted", (report.get("reconcile") or {}).get("status"))
    s.expect(s.observe("after abort"),
             "store accepts 'not applied' although the device file changed",
             resource="new", reloads=0, baseline="old", pending=False, seq=1)  # fmt: skip
    s.recovered(killed)


def mid_actuation_repair(s: Scenario) -> None:
    killed = s.interrupt(s.record("accept", 1, "first"), "between-write-and-reload")
    s.expect(s.observe("after kill"), "partial: file written, not reloaded",
             resource="new", reloads=0, baseline="old", pending=True, seq=1)  # fmt: skip
    subprocess.run(
        [sys.executable, "-I", "-B", str(s.dir / "counter" / "reload_shim.py"),
         str(s.dir / "counter" / "reload.log"), str(s.dir / "device" / "host_specific.json")],
        check=True, timeout=30,
    )  # fmt: skip
    s.rec.step("HARNESS ACTION (not tendcf): run the missing reload")
    report = s.agent("reconcile: applied", "reconcile", "--applied", "true")
    s.rec.check("reconcile status", "promoted", (report.get("reconcile") or {}).get("status"))
    s.expect(s.observe("after repair and promote"), "repaired by the harness",
             resource="new", reloads=1, baseline="new", pending=False, seq=1)  # fmt: skip
    s.recovered(killed)


def accept_before_publish(s: Scenario) -> None:
    record = s.record("accept", 1, "first")
    killed = s.interrupt(record, "before-publish")
    s.expect(s.observe("after kill"), "applied, baseline not published",
             resource="new", reloads=1, baseline="old", pending=True, seq=1)  # fmt: skip
    report = s.agent("reconcile: applied", "reconcile", "--applied", "true")
    s.rec.check("reconcile status", "promoted", (report.get("reconcile") or {}).get("status"))
    s.refused("redelivery after promote", s.deliver("redeliver after promote", record),
              "baseline_sha256_mismatch")
    s.expect(s.observe("final"), "promoted without a second reload",
             resource="new", reloads=1, baseline="new", pending=False, seq=1)  # fmt: skip
    s.recovered(killed)


def accept_response_lost(s: Scenario) -> None:
    record = s.record("accept", 1, "first")
    killed = s.interrupt(record, "after-return")
    s.expect(s.observe("after kill"), "complete although never reported",
             resource="new", reloads=1, baseline="new", pending=False, seq=1)  # fmt: skip
    s.refused("redelivery", s.deliver("redeliver after lost response", record),
              "baseline_sha256_mismatch")
    s.expect(s.observe("final"), "no second application",
             resource="new", reloads=1, baseline="new", pending=False, seq=1)  # fmt: skip
    s.recovered(killed)


def refuse_control(s: Scenario) -> None:
    report = s.deliver("deliver refusal", s.record("reject", 1, "first"))
    s.decision("refusal", report, "rejected")
    s.expect(s.observe("after refusal"), "refused, no side effect",
             resource="old", reloads=0, baseline="old", pending=False, seq=1,
             rejected=True)  # fmt: skip


def refuse_not_committed(boundary: str):
    def run(s: Scenario) -> None:
        record = s.record("reject", 1, "first")
        killed = s.interrupt(record, boundary)
        seen = s.observe("after kill")
        s.expect(seen, "refusal not in the anchored state",
                 resource="old", reloads=0, baseline="old", pending=False, seq=NO_SEQ)  # fmt: skip
        s.unanchored(seen, boundary)
        s.decision("redelivery", s.deliver("redeliver the refusal", record), "rejected")
        s.expect(s.observe("after redelivery"), "refusal recorded, no side effect",
                 resource="old", reloads=0, baseline="old", pending=False, seq=1,
                 rejected=True)  # fmt: skip
        s.recovered(killed)

    return run


def refuse_response_lost(s: Scenario) -> None:
    record = s.record("reject", 1, "first")
    killed = s.interrupt(record, "after-return")
    s.expect(s.observe("after kill"), "refusal recorded although never reported",
             resource="old", reloads=0, baseline="old", pending=False, seq=1,
             rejected=True)  # fmt: skip
    s.refused("redelivery", s.deliver("redeliver the refusal", record),
              "unknown_or_consumed_nonce")
    s.expect(s.observe("final"), "still refused, no side effect",
             resource="old", reloads=0, baseline="old", pending=False, seq=1,
             rejected=True)  # fmt: skip
    s.recovered(killed)


SCENARIOS = {
    "accept-control": ("none", accept_control),
    "accept-kill-before-decision-rename": (
        "before-decision-rename", accept_not_committed("before-decision-rename")),
    "accept-kill-before-anchor": ("before-anchor", accept_not_committed("before-anchor")),
    "accept-kill-before-apply": ("before-apply", accept_before_apply),
    "accept-kill-mid-actuation-abort": ("between-write-and-reload", mid_actuation_abort),
    "accept-kill-mid-actuation-repair": ("between-write-and-reload", mid_actuation_repair),
    "accept-kill-before-publish": ("before-publish", accept_before_publish),
    "accept-kill-after-return": ("after-return", accept_response_lost),
    "refuse-control": ("none", refuse_control),
    "refuse-kill-before-decision-rename": (
        "before-decision-rename", refuse_not_committed("before-decision-rename")),
    "refuse-kill-before-anchor": ("before-anchor", refuse_not_committed("before-anchor")),
    "refuse-kill-after-return": ("after-return", refuse_response_lost),
}  # fmt: skip


def main() -> int:
    lib.refuse_root()
    parser = argparse.ArgumentParser(description="interrupted acceptance and refusal")
    parser.add_argument("--out", type=Path, help="write the JSON record here")
    parser.add_argument("--keep", action="store_true", help="keep the scratch directory")
    parser.add_argument("--only", action="append", choices=sorted(SCENARIOS))
    args = parser.parse_args()
    components = [
        lib.REPO / "tools" / "approval_enforce.py",
        lib.REPO / "tools" / "projector.py",
        lib.REPO / "tests" / "approval" / "_ed25519_test_signer.py",
        HERE / "lib.py",
        HERE / "observe.py",
        HERE / "approval_actor.py",
        HERE / "obs2_interrupt.py",
    ]
    rec = lib.Recorder(
        "interrupted-acceptance-and-refusal",
        components,
        {
            "environment_class": "same-machine fixture (not a VM, not a device)",
            "real_components": ["tools/approval_enforce.py", "tools/projector.py"],
            "simulated": [
                "actuator and reload (approval_actor.actuate, counter shim)",
                "owner ceremony and signing (public test seeds)",
                "rollback anchor is an ordinary file, not protected storage",
                "interruption is SIGKILL of one process, not power loss or reboot",
                "who decides applied_on_device: this driver, from the observer",
            ],
        },
    )
    with lib.Workspace(keep=args.keep) as workspace:
        for name, (boundary, body) in SCENARIOS.items():
            if args.only and name not in args.only:
                continue
            try:
                body(Scenario(rec, workspace.root, name, boundary))
            except Exception as exc:  # noqa: BLE001  Record unexpected scenario errors as failed evidence.
                if not rec.doc["scenarios"] or rec.doc["scenarios"][-1]["name"] != name:
                    rec.scenario(name, boundary)
                rec.check("scenario ran to completion", None, f"{type(exc).__name__}: {exc}")
        return rec.finish(workspace, args.out)


if __name__ == "__main__":
    sys.exit(main())
