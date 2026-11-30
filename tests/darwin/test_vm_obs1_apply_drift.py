"""Hermetic unit tests for tests/evidence/device/vm_obs1_apply_drift.py (no VM, no tart, no network)."""

from __future__ import annotations

import hashlib
import json
import plistlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
EVDIR = REPO / "tests" / "evidence" / "device"
VMDIR = REPO / "deploy" / "darwin" / "state1-vm"
for _p in (str(EVDIR), str(VMDIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lib  # noqa: E402
import state1_vm as drv  # noqa: E402
import vm_obs1_apply_drift as obs1_vm  # noqa: E402
import vmssh  # noqa: E402


class FakeGuest:
    """In-memory simulator of the disposable macOS state-1 guest for vm_obs1_apply_drift."""

    def __init__(self, golden_bytes: bytes, good_inv: bytes) -> None:
        self.golden_bytes = golden_bytes
        self.good_inv = good_inv
        self.plist_bytes: bytes | None = None
        self.plist_inode = 100
        self.plist_mtime = 1000
        self.inv_bytes: bytes | None = good_inv
        self.inv_mode = "0o600"
        self.canary_loaded = False
        self.canary_pid: int | None = None
        self.canary_runs = 0
        self.execd_loaded = False
        self.execd_pid: int | None = None
        self.next_pid = 5000
        self.execd_calls = 0
        self.tombstone = False

    def _bump_plist(self, data: bytes) -> None:
        self.plist_bytes = data
        self.plist_inode += 1
        self.plist_mtime += 100

    def _start_canary(self) -> None:
        self.canary_loaded = True
        self.next_pid += 17
        self.canary_pid = self.next_pid
        self.canary_runs += 1

    def observe_json(self) -> str:
        if self.plist_bytes is None:
            p_doc = {"exists": False}
            plutil_ok = None
        else:
            p_doc = {
                "exists": True,
                "regular": True,
                "mode": "0o644",
                "uid": 0,
                "gid": 0,
                "size": len(self.plist_bytes),
                "inode": self.plist_inode,
                "mtime_ns": self.plist_mtime,
                "sha256": hashlib.sha256(self.plist_bytes).hexdigest(),
                "plist": plistlib.loads(self.plist_bytes),
            }
            plutil_ok = True
        if self.inv_bytes is None:
            i_doc = {"exists": False}
        else:
            i_doc = {
                "exists": True,
                "regular": True,
                "mode": self.inv_mode,
                "uid": 0,
                "gid": 0,
                "size": len(self.inv_bytes),
                "inode": 200,
                "mtime_ns": 2000,
                "sha256": hashlib.sha256(self.inv_bytes).hexdigest(),
            }
        ld = (
            {
                "rc": 0,
                "loaded": True,
                "state": "running",
                "pid": self.canary_pid,
                "runs": self.canary_runs,
                "program": drv.CANARY_PROG,
                "path": drv.CANARY_PLIST,
                "arguments": [drv.CANARY_PROG, drv.CANARY_ARG],
            }
            if self.canary_loaded
            else {
                "rc": 113,
                "loaded": False,
                "state": None,
                "pid": None,
                "runs": None,
                "program": None,
                "path": None,
                "arguments": [],
            }
        )
        ex = (
            {
                "rc": 0,
                "loaded": True,
                "state": "running",
                "pid": self.execd_pid,
                "runs": 1,
                "program": drv.EXECD_PROG,
                "path": drv.EXECD_PLIST,
                "arguments": [drv.EXECD_PROG, "--no-fork"],
            }
            if self.execd_loaded
            else {
                "rc": 113,
                "loaded": False,
                "state": None,
                "pid": None,
                "runs": None,
                "program": None,
                "path": None,
                "arguments": [],
            }
        )
        return json.dumps(
            {
                "resources": {
                    Path(drv.CANARY_PLIST).name: p_doc,
                    "host_specific.json": i_doc,
                },
                "launchd": ld,
                "execd": ex,
                "plutil_lint_ok": plutil_ok,
            },
            sort_keys=True,
        )

    def handle_rssh(
        self, _ctx: object, _t: object, argv: list[str], *, input_bytes: bytes | None = None, **_kw: object
    ) -> drv.Result:
        # Strip leading sudo -n
        cmd = argv[2:] if argv[:2] == ["sudo", "-n"] else argv
        if cmd[:4] == [f"{drv.FRAMEWORK_ROOT}/Versions/Current/bin/python3", "-I", "-B", "-"]:
            if len(cmd) == 8:
                return drv.Result(0, self.observe_json() + "\n", "")
            if len(cmd) == 5:
                assert self.plist_bytes is not None
                self._bump_plist(self.plist_bytes.replace(b"86400", b"11111"))
                return drv.Result(0, "", "")
        if cmd[:4] == [f"{drv.FRAMEWORK_ROOT}/Versions/Current/bin/python3", "-I", "-B", "-c"]:
            assert input_bytes is not None
            self.inv_bytes = input_bytes
            self.inv_mode = "0o600"
            return drv.Result(0, "", "")
        if cmd == ["/bin/rm", "-f", drv.CANARY_PLIST]:
            self.plist_bytes = None
            return drv.Result(0, "", "")
        if cmd == ["/bin/rm", "-f", "/opt/tendcf/var/libntech/data/host_specific.json"]:
            self.inv_bytes = None
            return drv.Result(0, "", "")
        if cmd[:1] == ["/bin/chmod"]:
            self.inv_mode = f"0o{int(cmd[1], 8):o}"
            return drv.Result(0, "", "")
        if cmd == ["/bin/launchctl", "bootout", f"system/{drv.CANARY_LABEL}"]:
            self.canary_loaded = False
            self.canary_pid = None
            return drv.Result(0, "", "")
        if cmd == ["/bin/launchctl", "print", f"system/{drv.CANARY_LABEL}"]:
            return drv.Result(0 if self.canary_loaded else 113, "", "")
        if len(cmd) >= 2 and cmd[0].endswith("tendcf-install.sh"):
            sub = cmd[1]
            if sub == "run-once":
                if self.inv_bytes is None:
                    return drv.Result(
                        1,
                        "",
                        "tendcf-install: no CMDB data: run install --data FILE or data FILE first\n",
                    )
                return self._apply_policy()
            if sub == "enable":
                self.execd_loaded = True
                self.execd_pid = 8001
                return drv.Result(0, "tendcf-install: enabled\n", "")
            if sub == "disable":
                self.execd_loaded = False
                self.execd_pid = None
                return drv.Result(0, "tendcf-install: disabled\n", "")
            if sub == "data":
                self.tombstone = cmd[2].endswith("host_specific-absent.json")
                return drv.Result(0, "tendcf-install: data updated\n", "")
        if cmd[:2] == [f"{drv.TENDCF_PREFIX}/bin/cf-agent", "--no-augments"]:
            return self._apply_policy()
        if cmd == [f"{drv.TENDCF_PREFIX}/bin/cf-execd", "--once"]:
            self.execd_calls += 1
            if self.execd_calls == 2:
                # Simulate default 1-minute ifelapsed skipping second immediate repair
                return drv.Result(0, "", "")
            return self._apply_policy()
        raise AssertionError(f"unexpected guest command: {argv!r}")

    def _apply_policy(self) -> drv.Result:
        if self.tombstone:
            self.plist_bytes = None
            self.canary_loaded = False
            self.canary_pid = None
            return drv.Result(0, "info: removed canary\n", "")
        if self.inv_bytes is None:
            return drv.Result(0, "", "")
        try:
            json.loads(self.inv_bytes.decode("utf-8"))
        except ValueError:
            return drv.Result(0, f"R: {obs1_vm.REFUSAL}\n", "")
        if self.plist_bytes != self.golden_bytes:
            self._bump_plist(self.golden_bytes)
            self._start_canary()
            return drv.Result(0, "info: repaired and reloaded\n", "")
        if not self.canary_loaded:
            self._start_canary()
            return drv.Result(0, "info: bootstrapped without rewrite\n", "")
        return drv.Result(0, "", "")


class TestVmObs1ApplyDrift(unittest.TestCase):
    def test_detect_reload_semantics(self) -> None:
        self.assertFalse(obs1_vm.detect_reload(None, {"loaded": False}))
        self.assertTrue(obs1_vm.detect_reload({"loaded": False}, {"loaded": True, "pid": 10, "runs": 1}))
        self.assertFalse(obs1_vm.detect_reload({"loaded": True, "pid": 10, "runs": 1}, {"loaded": True, "pid": 10, "runs": 1}))
        self.assertTrue(obs1_vm.detect_reload({"loaded": True, "pid": 10, "runs": 1}, {"loaded": True, "pid": 20, "runs": 1}))
        self.assertTrue(obs1_vm.detect_reload({"loaded": True, "pid": 10, "runs": 1}, {"loaded": True, "pid": 10, "runs": 2}))

    def test_all_ten_scenarios_pass_on_fake_guest(self) -> None:
        golden_bytes = drv.CANARY_GOLDEN.read_bytes()
        good_inv = (drv.DARWIN_CANARY_DIR / "host_specific.json").read_bytes()
        guest = FakeGuest(golden_bytes, good_inv)
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "obs1.json"
            rec = lib.Recorder(
                "test-state1-vm-obs1",
                [EVDIR / "vm_obs1_apply_drift.py"],
                {"environment_class": "unit-test fake guest"},
            )
            fake_ctx = mock.MagicMock()
            fake_target = vmssh.Target("192.0.2.10", "/dev/null", identity="/dev/null", no_agent=True)
            host = obs1_vm.VmHost(
                rec,
                fake_ctx,
                fake_target,
                guest_stage="/var/tmp/tendcf-stage.unit",
                workdir="/opt/tendcf/var/libntech",
                golden_plist_bytes=golden_bytes,
                good_inventory_bytes=good_inv,
                ifelapsed_wait_s=0.0,
            )
            with (
                mock.patch.object(drv, "rssh", side_effect=guest.handle_rssh),
                mock.patch.object(drv, "check_execd_running", return_value=(True, "org.tendcf.execd running")),
            ):
                with lib.Workspace(keep=False) as ws:
                    obs1_vm.scenarios(rec, host)
                    rc = rec.finish(ws, out_file)
            self.assertEqual(rc, 0)
            doc = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(doc["summary"]["scenarios"], 10)
            self.assertEqual(doc["summary"]["failed"], 0)
            self.assertGreaterEqual(doc["summary"]["checks"], 30)
            names = [s["name"] for s in doc["scenarios"]]
            self.assertIn("unreadable-inventory-mode-000-as-root", names)
            self.assertIn("scheduled-cf-execd-once-and-ifelapsed", names)


if __name__ == "__main__":
    unittest.main()
