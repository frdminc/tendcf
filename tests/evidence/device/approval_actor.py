#!/usr/bin/env python3
"""The process under observation for observation 2; run one command and exit.

REAL: tools/approval_enforce.py (record checks, replay store, pending
actuation, reconcile) and tools/projector.py (goal file -> host_specific.json).

FIXTURE: `actuate()` below stands in for the device's apply path, which does
not exist on master. It writes the projection to one harmless file and calls a
reload shim. It is not the Step 6f push-apply of PR 138 and not cf-agent.

    approval_actor.py --dir DIR provision --host KEY --goal FILE
    approval_actor.py --dir DIR nonce --host KEY --proposed-sha256 H --ceremony C
    approval_actor.py --dir DIR deliver --host KEY --record FILE --proposed FILE [--block-at B]
    approval_actor.py --dir DIR reconcile --host KEY --applied true|false

With --block-at, the process marks that it reached the named boundary and then
waits for its parent to kill it. The parent holds the other end of the actor's
stdin and never writes: if that pipe closes (the parent is gone) or
--block-limit seconds pass, the actor exits at once, without unwinding.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True  # keep run artifacts out of the source tree

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lib  # noqa: E402

AE = lib.load_module("tendcf_evidence_approval", lib.REPO / "tools" / "approval_enforce.py")
PJ = lib.load_module("tendcf_evidence_projector", lib.REPO / "tools" / "projector.py")

# Boundary name -> where the process stops.
BOUNDARIES = (
    "before-decision-rename",  # new store generation written to a temp file only
    "before-anchor",  # new generation renamed into place; anchor not advanced
    "before-apply",  # decision committed; actuation callback not entered
    "between-write-and-reload",  # inside the fixture actuator
    "before-publish",  # actuator returned; baseline not yet published
    "after-return",  # call returned; the result never reaches the caller
)
BLOCK_LIMIT_SECONDS = 120.0  # backstop; the driver kills long before this
EXIT_ORPHANED = 70
EXIT_BLOCK_TIMEOUT = 71


class Device:
    def __init__(self, root: Path, block_limit: float = BLOCK_LIMIT_SECONDS) -> None:
        self.root = root
        self.block_limit = block_limit
        self.store_dir = root / "replay-store"
        self.anchor = root / "anchor" / "anchor.json"
        self.resource = root / "device" / "host_specific.json"
        self.counter = root / "counter" / "reload.log"
        self.shim = root / "counter" / "reload_shim.py"
        self.marker = root / "boundary.reached"


def block_if(device: Device, wanted: str | None, here: str) -> None:
    if wanted != here:
        return
    lib.atomic_write(device.marker, here.encode("ascii"))
    parent_gone, _, _ = select.select([sys.stdin], [], [], device.block_limit)
    # Leave as a kill would: no cleanup code runs past the boundary, and the
    # kernel drops the store lock.
    os._exit(EXIT_ORPHANED if parent_gone else EXIT_BLOCK_TIMEOUT)


def actuate(device: Device, goal: dict[str, Any], block_at: str | None) -> None:
    data = PJ.project(goal)
    if device.resource.exists() and device.resource.read_bytes() == data:
        return
    lib.atomic_write(device.resource, data)
    block_if(device, block_at, "between-write-and-reload")
    subprocess.run(
        [sys.executable, "-I", "-B", str(device.shim), str(device.counter), str(device.resource)],
        check=True,
        timeout=30,
    )


def open_store(device: Device, host: str) -> Any:
    return AE.ReplayStore(device.store_dir, host, anchor=AE.FileRollbackAnchor(device.anchor))


def run(args: argparse.Namespace) -> dict[str, Any]:
    device = Device(args.dir, getattr(args, "block_limit", BLOCK_LIMIT_SECONDS))
    if args.command == "provision":
        goal = json.loads(args.goal.read_bytes())
        AE.ReplayStore.provision(
            device.store_dir,
            args.host,
            anchor=AE.FileRollbackAnchor(device.anchor),
            baseline_goal=goal,
        )
        # Simulated earlier accepted application: the resource matches the baseline.
        lib.atomic_write(device.resource, PJ.project(goal))
        return {"provisioned": True, "baseline_sha256": AE.canonical_sha256(goal)}

    block_at = getattr(args, "block_at", None)
    enforcer = AE.ApprovalEnforcer(
        args.host,
        open_store(device, args.host),
        apply_callback=lambda goal: actuate(device, goal, block_at),
    )
    if args.command == "nonce":
        nonce = enforcer.issue_per_change_nonce(
            proposed_sha256=args.proposed_sha256,
            ceremony_class=args.ceremony,
            now_utc=lib.utc_now(),
        )
        return {"nonce": nonce}
    if args.command == "reconcile":
        pending = enforcer.store.snapshot()["pending_actuation"]
        if pending is None:
            return {"reconcile": None, "note": "no pending actuation"}
        return {
            "reconcile": enforcer.reconcile_pending_actuation(
                pending["actuation_id"], applied_on_device=args.applied == "true"
            )
        }
    result = enforcer.process_per_change(
        args.record.read_bytes(),
        proposed_goal=json.loads(args.proposed.read_bytes()),
        now_utc=lib.utc_now(),
        before_replace_hook=lambda: block_if(device, block_at, "before-decision-rename"),
        before_anchor_hook=lambda: block_if(device, block_at, "before-anchor"),
        before_apply_hook=lambda: block_if(device, block_at, "before-apply"),
        before_publish_hook=lambda: block_if(device, block_at, "before-publish"),
    )
    block_if(device, block_at, "after-return")
    return {"decision": result.decision, "approval_seq": result.approval_seq}


def main() -> int:
    lib.refuse_root()
    parser = argparse.ArgumentParser(description="observation 2 actor")
    parser.add_argument("--dir", required=True, type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("provision", "nonce", "deliver", "reconcile"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--host", required=True)
        if name == "provision":
            cmd.add_argument("--goal", required=True, type=Path)
        elif name == "nonce":
            cmd.add_argument("--proposed-sha256", required=True)
            cmd.add_argument("--ceremony", required=True)
        elif name == "deliver":
            cmd.add_argument("--record", required=True, type=Path)
            cmd.add_argument("--proposed", required=True, type=Path)
            cmd.add_argument("--block-at", choices=BOUNDARIES)
            cmd.add_argument("--block-limit", type=float, default=BLOCK_LIMIT_SECONDS)
        else:
            cmd.add_argument("--applied", required=True, choices=("true", "false"))
    args = parser.parse_args()
    try:
        report = run(args)
    except AE.EnforcementError as exc:
        # A refusal is a normal observable outcome, reported with its code.
        report = {"refused": {"type": type(exc).__name__, "code": exc.code, "message": str(exc)}}
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
