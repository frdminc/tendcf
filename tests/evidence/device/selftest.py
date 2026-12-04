#!/usr/bin/env python3
"""FIXTURE SELF-TEST ONLY: the harness's own safety properties.

A pass says that a blocked actor does not outlive its driver and that record
redaction leaves the evidence intact. It says nothing about how tendcf behaves,
although the actor it blocks does load tools/approval_enforce.py.

    selftest.py
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import io
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True  # keep run artifacts out of the source tree

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import approval_actor  # noqa: E402
import lib  # noqa: E402
import obs2_interrupt as obs2  # noqa: E402


def drive(root: Path, boundary: str) -> int:
    """Child mode: block an actor, report its pid, then wait to be killed."""
    scenario = obs2.Scenario(lib.Recorder("selftest-driver", [], {}), root, "orphan", boundary)
    proc = scenario.spawn_blocked(scenario.record("accept", 1, "first"), boundary)
    if not scenario.wait_for_boundary(proc):
        proc.kill()
        return 1
    print(proc.pid, flush=True)
    time.sleep(60)  # the test signals this process long before this ends
    return 1


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def locked(lock: Path) -> bool:
    fd = os.open(lock, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def driver_death(rec: lib.Recorder, root: Path, boundary: str, sig: signal.Signals) -> None:
    rec.scenario(f"driver {sig.name} at {boundary}", boundary)
    sub = root / f"{sig.name}-{boundary}"
    sub.mkdir(mode=0o700)
    driver = subprocess.Popen(
        [sys.executable, "-I", "-B", str(HERE / "selftest.py"),
         "--drive", str(sub), "--boundary", boundary],
        stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    pid = None
    try:
        assert driver.stdout is not None
        pid = int(driver.stdout.readline())
        device = sub / "orphan"
        lock = device / "replay-store" / "replay-store.lock"
        rec.check("actor blocked while the driver lives", True, alive(pid))
        rec.check("blocked actor holds the store lock", True, locked(lock))
        driver.send_signal(sig)
        rec.check("driver died of the signal", -sig, driver.wait(timeout=30))
        # Well under the actor's own block limit, so only the closed pipe explains it.
        deadline = time.monotonic() + 15
        while alive(pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        rec.check("actor exited after its driver died", False, alive(pid))
        rec.check("store lock is free", False, locked(lock))
        rec.check("no reload ran past the boundary", False, (device / "counter" / "reload.log").exists())
    finally:
        if pid is not None and alive(pid):
            os.killpg(pid, signal.SIGKILL)
        if driver.poll() is None:
            driver.kill()
            driver.wait(timeout=30)


def actor_exits(rec: lib.Recorder, root: Path) -> None:
    cases = (
        ("parent closes the pipe", (), True, approval_actor.EXIT_ORPHANED),
        ("block limit passes", ("--block-limit", "1"), False, approval_actor.EXIT_BLOCK_TIMEOUT),
    )
    for number, (name, extra, close, status) in enumerate(cases):
        scenario = obs2.Scenario(rec, root, f"exit-{number}", "before-apply")
        rec.step(name)
        proc = scenario.spawn_blocked(scenario.record("accept", 1, "first"), "before-apply", *extra)
        try:
            rec.check(f"{name}: boundary reached", True, scenario.wait_for_boundary(proc))
            if close:
                assert proc.stdin is not None
                proc.stdin.close()
            rec.check(f"{name}: exit status", status, proc.wait(timeout=30))
            assert proc.stdout is not None
            rec.check(f"{name}: no agent report", "", proc.stdout.read())
            scenario.expect(scenario.observe(f"after: {name}"), f"{name}: nothing ran past the boundary",
                            resource="old", reloads=0, baseline="old", pending=True, seq=1)  # fmt: skip
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)


def colliding_names(rec: lib.Recorder, root: Path) -> None:
    """Publish a record while the login name collides with the record's own words."""
    rec.scenario("redaction with colliding account names", "none")
    real_identity, real_home = lib.host_identity, os.environ.get("HOME")
    try:
        for user in ("true", "old", "check", "step", "ok"):
            os.environ["HOME"] = f"/Users/{user}"
            lib.host_identity = lambda user=user: (user, "new")
            inner = lib.Recorder("redaction-probe", [], {})
            inner.scenario("check", "none")
            evidence = {"resource": "old", "pending": True, "voided": False, "seq": 1,
                        "none": None, "ok": "new", "files": ["true", "check", "step"]}  # fmt: skip
            inner.step(
                "step",
                observation=evidence,
                home_path=f"/Users/{user}/x",
                other_home=f"in /home/{user}/y and /Users/{user}",
                longer_name=f"/Users/{user}er/z",
                host_line=f"error: Unknown user '{user}' in group 'new'",
            )
            inner.check("old", evidence, dict(evidence))
            out = root / f"probe-{user}.json"
            with lib.Workspace() as scratch, contextlib.redirect_stdout(io.StringIO()):
                inner.finish(scratch, out)
            published = json.loads(out.read_text(encoding="utf-8"))
            case = published["scenarios"][0]
            step = case["steps"][0]
            rec.check(f"{user}: checks keep types and values",
                      inner.doc["scenarios"][0]["checks"], case["checks"])  # fmt: skip
            # == treats True and 1 alike; compare the serialised form too.
            rec.check(f"{user}: evidence serialises identically",
                      json.dumps(evidence), json.dumps(step["observation"]))  # fmt: skip
            rec.check(
                f"{user}: host fields are redacted",
                ["$HOME/x", "in /home/$USER/y and $HOME", f"/Users/{user}er/z",
                 "error: Unknown user '$USER' in group '$GROUP'"],
                [step["home_path"], step["other_home"], step["longer_name"], step["host_line"]],
            )  # fmt: skip
    finally:
        lib.host_identity = real_identity
        if real_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = real_home


def main() -> int:
    lib.refuse_root()
    parser = argparse.ArgumentParser(description="harness self-test")
    parser.add_argument("--drive", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--boundary", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.drive:
        return drive(args.drive, args.boundary)
    rec = lib.Recorder(
        "fixture-selftest",
        [HERE / n for n in ("lib.py", "approval_actor.py", "obs2_interrupt.py", "selftest.py")],
        {"environment_class": "fixture self-test (not a tendcf result)"},
    )
    with lib.Workspace() as workspace:
        try:
            driver_death(rec, workspace.root, "before-anchor", signal.SIGKILL)
            driver_death(rec, workspace.root, "between-write-and-reload", signal.SIGTERM)
            actor_exits(rec, workspace.root)
            colliding_names(rec, workspace.root)
        except Exception as exc:  # noqa: BLE001  Record unexpected scenario errors as failed evidence.
            if not rec.doc["scenarios"]:
                rec.scenario("setup", "none")
            rec.check("self-test ran to completion", None, f"{type(exc).__name__}: {exc}")
        return rec.finish(workspace, None)


if __name__ == "__main__":
    sys.exit(main())
