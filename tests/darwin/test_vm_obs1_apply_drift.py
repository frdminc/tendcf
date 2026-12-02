"""Hermetic unit tests for tests/evidence/device/vm_obs1_apply_drift.py (no VM, no tart, no network)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import plistlib
import subprocess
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


def _pinned_cf_version() -> str:
    pin = json.loads((REPO / "overlay" / "fork.json").read_bytes())["core"]["commit"]
    return f"CFEngine Core 3.30.0a.{pin[:9]}"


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
            if input_bytes == obs1_vm.GUEST_OBSERVE_PY.encode("utf-8"):
                assert len(cmd) == 8
                return drv.Result(0, self.observe_json() + "\n", "")
            if input_bytes == obs1_vm.GUEST_DRIFT_PLIST_PY.encode("utf-8"):
                assert len(cmd) == 5
                assert self.plist_bytes is not None
                self._bump_plist(self.plist_bytes.replace(b"86400", b"11111"))
                return drv.Result(0, "", "")
            raise AssertionError(f"unexpected guest python stdin script for cmd={cmd!r}")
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
            self.assertGreaterEqual(doc["summary"]["checks"], 50)
            names = [s["name"] for s in doc["scenarios"]]
            self.assertIn("unreadable-inventory-mode-000-as-root", names)
            self.assertIn("scheduled-cf-execd-once-and-ifelapsed", names)

    def test_guest_observe_py_parser_and_unexpected_launchctl_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plist_p = Path(td) / "com.tendcf.canary.main.plist"
            inv_p = Path(td) / "host_specific.json"
            plist_p.write_bytes(drv.CANARY_GOLDEN.read_bytes())
            inv_p.write_bytes(b'{"services": []}')

            sample_print = (
                "system/com.tendcf.canary.main = {\n"
                "\tpath = /Library/LaunchDaemons/com.tendcf.canary.main.plist\n"
                "\tstate = running\n"
                "\tprogram = /bin/sleep\n"
                "\targuments = {\n"
                "\t\t/bin/sleep\n"
                "\t\t86400\n"
                "\t}\n"
                "\truns = 2\n"
                "\tpid = 4242\n"
                "}\n"
            )

            def fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if argv[:2] == ["/usr/bin/plutil", "-lint"]:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv == ["/bin/launchctl", "print", "system/com.tendcf.canary.main"]:
                    return subprocess.CompletedProcess(argv, 0, sample_print, "")
                if argv == ["/bin/launchctl", "print", "system/org.tendcf.execd"]:
                    return subprocess.CompletedProcess(
                        argv, 113, "", 'Could not find service "org.tendcf.execd" in domain for system\n'
                    )
                raise AssertionError(f"unexpected subprocess argv: {argv!r}")

            out_buf = io.StringIO()
            with (
                mock.patch.object(subprocess, "run", side_effect=fake_run),
                mock.patch.object(sys, "argv", ["guest_obs", str(plist_p), str(inv_p), "com.tendcf.canary.main", "org.tendcf.execd"]),
                contextlib.redirect_stdout(out_buf),
            ):
                exec(compile(obs1_vm.GUEST_OBSERVE_PY, "<GUEST_OBSERVE_PY>", "exec"), {})
            parsed = json.loads(out_buf.getvalue())
            self.assertTrue(parsed["launchd"]["loaded"])
            self.assertEqual(parsed["launchd"]["pid"], 4242)
            self.assertEqual(parsed["launchd"]["runs"], 2)
            self.assertEqual(parsed["launchd"]["arguments"], ["/bin/sleep", "86400"])
            self.assertFalse(parsed["execd"]["loaded"])
            self.assertEqual(parsed["execd"]["rc"], 113)
            self.assertTrue(parsed["plutil_lint_ok"])

            # Unexpected launchctl error (e.g. rc=1 without missing-service text) MUST exit nonzero.
            def fake_run_err(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if argv[:2] == ["/usr/bin/plutil", "-lint"]:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 1, "", "Operation not permitted\n")

            err_buf = io.StringIO()
            with (
                mock.patch.object(subprocess, "run", side_effect=fake_run_err),
                mock.patch.object(sys, "argv", ["guest_obs", str(plist_p), str(inv_p), "com.tendcf.canary.main", "org.tendcf.execd"]),
                contextlib.redirect_stderr(err_buf),
            ):
                with self.assertRaises(SystemExit) as cm:
                    exec(compile(obs1_vm.GUEST_OBSERVE_PY, "<GUEST_OBSERVE_PY>", "exec"), {})
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("unexpected launchctl print", err_buf.getvalue())

    def test_refuses_golden_in_check_namespace_or_invalid_artifact_args_with_zero_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir()
            valid_image = json.loads((VMDIR / "image.json").read_text(encoding="utf-8"))
            valid_image["golden_name"] = "state1-check-golden"
            bad_image = Path(td) / "image.json"
            bad_image.write_text(json.dumps(valid_image), encoding="utf-8")
            ctx = drv.Ctx(state_dir=state_dir)

            with (
                mock.patch.object(drv, "sweep") as m_sweep,
                mock.patch.object(drv, "clone_vm") as m_clone,
                mock.patch.object(drv, "remove_vm") as m_remove,
            ):
                with self.assertRaises(drv.Refusal) as cm_ns:
                    obs1_vm.run_vm_observation(
                        ctx=ctx,
                        image_path=bad_image,
                        tarball=None,
                        sha256_path=None,
                        artifact_run="46329395667",
                        out_path=None,
                    )
                self.assertIn("must not live under the disposable", str(cm_ns.exception))

                with self.assertRaises(drv.Refusal) as cm_missing:
                    obs1_vm.run_vm_observation(
                        ctx=ctx,
                        image_path=VMDIR / "image.json",
                        tarball=None,
                        sha256_path=None,
                        artifact_run=None,
                        out_path=None,
                    )
                self.assertIn("--artifact-run", str(cm_missing.exception))

                with self.assertRaises(drv.Refusal) as cm_sha:
                    obs1_vm.run_vm_observation(
                        ctx=ctx,
                        image_path=VMDIR / "image.json",
                        tarball=None,
                        sha256_path=Path(td) / "custom.sha256",
                        artifact_run="46329395667",
                        out_path=None,
                    )
                self.assertIn("--sha256 requires --tarball", str(cm_sha.exception))

                m_sweep.assert_not_called()
                m_clone.assert_not_called()
                m_remove.assert_not_called()

    def test_direct_missing_inventory_nonempty_output_fails_check(self) -> None:
        golden_bytes = drv.CANARY_GOLDEN.read_bytes()
        good_inv = (drv.DARWIN_CANARY_DIR / "host_specific.json").read_bytes()
        guest = FakeGuest(golden_bytes, good_inv)
        orig_apply = guest._apply_policy

        def noisy_missing() -> drv.Result:
            if guest.inv_bytes is None:
                return drv.Result(0, "unexpected stdout line\n", "")
            return orig_apply()

        guest._apply_policy = noisy_missing  # type: ignore[method-assign]
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "obs1.json"
            rec = lib.Recorder("test-noisy-missing", [EVDIR / "vm_obs1_apply_drift.py"], {})
            host = obs1_vm.VmHost(
                rec,
                mock.MagicMock(),
                vmssh.Target("192.0.2.10", "/dev/null", identity="/dev/null", no_agent=True),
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
            self.assertEqual(rc, 1)
            doc = json.loads(out_file.read_text(encoding="utf-8"))
            failed_checks = [
                c["check"] for s in doc["scenarios"] for c in s["checks"] if not c["ok"]
            ]
            self.assertEqual(failed_checks, ["direct cf-agent emits zero output lines when inventory missing"])

    def _run_mocked_observation(
        self,
        td: Path,
        *,
        artifact_run: str | None,
        tarball: Path | None,
        cf_version: str,
        remove_vm_side_effect: object = None,
    ) -> tuple[int, dict]:
        state_dir = td / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        out_file = td / "obs1.json"
        ctx = drv.Ctx(state_dir=state_dir)
        golden_bytes = drv.CANARY_GOLDEN.read_bytes()
        good_inv = (drv.DARWIN_CANARY_DIR / "host_specific.json").read_bytes()
        guest = FakeGuest(golden_bytes, good_inv)

        def fake_rssh(c: object, t: object, argv: list[str], *, input_bytes: bytes | None = None, **kw: object) -> drv.Result:
            cmd = argv[2:] if argv[:2] == ["sudo", "-n"] else argv
            if len(cmd) >= 2 and cmd[0].endswith("tendcf-install.sh") and cmd[1] == "install":
                return drv.Result(0, "installed\n", "")
            if len(cmd) >= 2 and cmd[0].endswith("tendcf-install.sh") and cmd[1] == "workdir":
                return drv.Result(0, "/opt/tendcf/var/libntech\n", "")
            if cmd == [f"{drv.TENDCF_PREFIX}/bin/cf-agent", "--version"]:
                return drv.Result(0, cf_version + "\n", "")
            if cmd == ["/usr/bin/sw_vers"]:
                return drv.Result(0, "ProductName:\tmacOS\nProductVersion:\t27.2\nBuildVersion:\t26B123\n", "")
            return guest.handle_rssh(c, t, argv, input_bytes=input_bytes, **kw)

        fake_vm = mock.MagicMock()
        fake_vm.proc = None
        fake_vm.ip.return_value = "192.0.2.20"
        fake_tarball = td / "fake.tar.gz"
        fake_sha = td / "fake.tar.gz.sha256"
        fake_tarball.write_bytes(b"tarball")
        fake_sha.write_text("0" * 64 + "  fake.tar.gz\n", encoding="utf-8")

        with (
            mock.patch.object(drv, "driver_lock", return_value=contextlib.nullcontext()),
            mock.patch.object(drv, "signals_to_exception", return_value=contextlib.nullcontext()),
            mock.patch.object(drv, "signals_ignored", return_value=contextlib.nullcontext()),
            mock.patch.object(drv, "tart_version", return_value="2.42.0"),
            mock.patch.object(drv, "local_vms", return_value={"state1-golden": {"Running": False}}),
            mock.patch.object(drv, "check_owner_refusal", return_value=(None, "ours")),
            mock.patch.object(drv, "golden_usable", return_value="/dev/null"),
            mock.patch.object(drv, "sweep"),
            mock.patch.object(drv, "assert_vm_cap"),
            mock.patch.object(drv, "download_artifact_run", return_value=(fake_tarball, fake_sha, "a" * 64)),
            mock.patch.object(drv, "verify_local_tarball", return_value="b" * 64),
            mock.patch.object(drv, "clone_vm", return_value=drv.Result(0, "", "")),
            mock.patch.object(drv, "Vm", return_value=fake_vm),
            mock.patch.object(drv, "wait_for_ssh"),
            mock.patch.object(drv, "stage_renderer_bundle", return_value="/var/tmp/tendcf-stage.unit"),
            mock.patch.object(drv, "rssh", side_effect=fake_rssh),
            mock.patch.object(drv, "check_execd_running", return_value=(True, "org.tendcf.execd running")),
            mock.patch.object(drv, "remove_vm", side_effect=remove_vm_side_effect),
        ):
            rc = obs1_vm.run_vm_observation(
                ctx=ctx,
                image_path=VMDIR / "image.json",
                tarball=tarball,
                sha256_path=fake_sha if tarball else None,
                artifact_run=artifact_run,
                out_path=out_file,
                ifelapsed_wait_s=0.0,
            )
        return rc, json.loads(out_file.read_text(encoding="utf-8"))

    def test_vm_cleanup_failure_prevents_exit_zero_and_records_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc, doc = self._run_mocked_observation(
                Path(td),
                artifact_run="46329395667",
                tarball=None,
                cf_version=_pinned_cf_version(),
                remove_vm_side_effect=RuntimeError("tart delete failed"),
            )
            self.assertEqual(rc, 1)
            self.assertFalse(doc["vm_cleanup"]["removed"])
            self.assertIn("tart delete failed", doc["vm_cleanup"]["error"])
            self.assertEqual(doc["summary"]["failed"], 1)

    def test_provenance_and_pin_flag_depend_on_observed_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Artifact run ID alone MUST NOT force cf_agent_is_pinned_build=True when version mismatches.
            rc1, doc1 = self._run_mocked_observation(
                Path(td) / "r1",
                artifact_run="46329395667",
                tarball=None,
                cf_version="CFEngine Core 3.30.0a.deadbeef0",
            )
            self.assertEqual(rc1, 0)
            self.assertFalse(doc1["cf_agent_is_pinned_build"])
            self.assertEqual(doc1["artifact_provenance"], "github-actions:macos-fork-build.yml#46329395667")

            # Local tarball MUST NOT claim macos-fork-build.yml provenance.
            td2 = Path(td) / "r2"
            td2.mkdir()
            tb = td2 / "local.tar.gz"
            tb.write_bytes(b"tarball")
            rc2, doc2 = self._run_mocked_observation(
                td2,
                artifact_run=None,
                tarball=tb,
                cf_version=_pinned_cf_version(),
            )
            self.assertEqual(rc2, 0)
            self.assertTrue(doc2["cf_agent_is_pinned_build"])
            self.assertEqual(doc2["artifact_provenance"], "local-tarball-sha256-only")
            self.assertFalse(any("macos-fork-build.yml" in s for s in doc2["real_components"]))

    def test_interruption_before_cleanup_guard_runs_finally_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            state_dir = td / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            ctx = drv.Ctx(state_dir=state_dir)
            golden_bytes = drv.CANARY_GOLDEN.read_bytes()
            good_inv = (drv.DARWIN_CANARY_DIR / "host_specific.json").read_bytes()
            guest = FakeGuest(golden_bytes, good_inv)

            def fake_rssh(c: object, t: object, argv: list[str], *, input_bytes: bytes | None = None, **kw: object) -> drv.Result:
                cmd = argv[2:] if argv[:2] == ["sudo", "-n"] else argv
                if len(cmd) >= 2 and cmd[0].endswith("tendcf-install.sh") and cmd[1] == "install":
                    return drv.Result(0, "installed\n", "")
                if len(cmd) >= 2 and cmd[0].endswith("tendcf-install.sh") and cmd[1] == "workdir":
                    return drv.Result(0, "/opt/tendcf/var/libntech\n", "")
                if cmd == [f"{drv.TENDCF_PREFIX}/bin/cf-agent", "--version"]:
                    return drv.Result(0, f"{_pinned_cf_version()}\n", "")
                if cmd == ["/usr/bin/sw_vers"]:
                    return drv.Result(0, "ProductName:\tmacOS\nProductVersion:\t27.2\nBuildVersion:\t26B123\n", "")
                return guest.handle_rssh(c, t, argv, input_bytes=input_bytes, **kw)

            fake_vm = mock.MagicMock()
            fake_vm.proc = None
            fake_vm.ip.return_value = "192.0.2.20"
            fake_tarball = td / "fake.tar.gz"
            fake_sha = td / "fake.tar.gz.sha256"
            fake_tarball.write_bytes(b"tarball")
            fake_sha.write_text("0" * 64 + "  fake.tar.gz\n", encoding="utf-8")

            calls = {"sig_ign": 0}

            @contextlib.contextmanager
            def interrupt_first_guard():
                calls["sig_ign"] += 1
                if calls["sig_ign"] == 1:
                    raise drv.Interrupted("simulated SIGTERM before entering first signals_ignored guard")
                yield

            with (
                mock.patch.object(drv, "driver_lock", return_value=contextlib.nullcontext()),
                mock.patch.object(drv, "signals_to_exception", return_value=contextlib.nullcontext()),
                mock.patch.object(drv, "signals_ignored", side_effect=interrupt_first_guard),
                mock.patch.object(drv, "tart_version", return_value="2.42.0"),
                mock.patch.object(drv, "local_vms", return_value={"state1-golden": {"Running": False}}),
                mock.patch.object(drv, "check_owner_refusal", return_value=(None, "ours")),
                mock.patch.object(drv, "golden_usable", return_value="/dev/null"),
                mock.patch.object(drv, "sweep"),
                mock.patch.object(drv, "assert_vm_cap"),
                mock.patch.object(drv, "download_artifact_run", return_value=(fake_tarball, fake_sha, "a" * 64)),
                mock.patch.object(drv, "clone_vm", return_value=drv.Result(0, "", "")),
                mock.patch.object(drv, "Vm", return_value=fake_vm),
                mock.patch.object(drv, "wait_for_ssh"),
                mock.patch.object(drv, "stage_renderer_bundle", return_value="/var/tmp/tendcf-stage.unit"),
                mock.patch.object(drv, "rssh", side_effect=fake_rssh),
                mock.patch.object(drv, "check_execd_running", return_value=(True, "org.tendcf.execd running")),
                mock.patch.object(drv, "remove_vm") as m_remove,
            ):
                with self.assertRaises(drv.Interrupted):
                    obs1_vm.run_vm_observation(
                        ctx=ctx,
                        image_path=VMDIR / "image.json",
                        tarball=None,
                        sha256_path=None,
                        artifact_run="46329395667",
                        out_path=td / "obs1.json",
                        ifelapsed_wait_s=0.0,
                    )
            m_remove.assert_called_once()


if __name__ == "__main__":
    unittest.main()
