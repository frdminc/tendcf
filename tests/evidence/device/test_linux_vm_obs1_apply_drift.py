"""Focused pure-stdlib unit tests for issue #153 hardening in linux_vm_obs1_apply_drift.py.

Note: broader hermetic coverage for linux_vm_obs1_apply_drift.py (already wired into
.github/workflows/check.yml) lives in tests/deploy/test_linux_vm_obs1_apply_drift.py.
This standalone stdlib suite specifically verifies N1, N2, N4 cleanup, and
best-effort pre-scenario `systemctl reset-failed` under `python3 -I -S -B -W error`.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lib  # noqa: E402
import linux_vm_obs1_apply_drift as obs1  # noqa: E402


class _FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def monotonic(self) -> float:
        self.now += 0.05
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class _MinimalGuest:
    """In-memory fake for running _check_clean_starting_state, _cleanup_system_state, and scenarios."""

    def __init__(
        self,
        good_inv: bytes,
        golden_bytes: bytes,
        *,
        workdir_rc: int = 0,
        workdir_stdout: str = "/opt/tendcf/var/libntech\n",
        preexisting_inv: bytes | None = None,
        canary_failed: bool = False,
        reset_failed_rc: int = 0,
        reset_failed_exc: BaseException | None = None,
        reset_failed_rc_by_call: dict[int, int] | None = None,
    ) -> None:
        self.good_inv = good_inv
        self.golden_bytes = golden_bytes
        self.workdir_rc = workdir_rc
        self.workdir_stdout = workdir_stdout
        self.inv_bytes: bytes | None = preexisting_inv
        self.inv_mode = "0o600"
        self.unit_bytes: bytes | None = None
        self.canary_loaded = canary_failed
        self.canary_active = False
        self.canary_enabled = False
        self.canary_failed = canary_failed
        self.canary_pid: int | None = None
        self.canary_inv_id: str | None = None
        self.canary_start_mono: int | None = None
        self.execd_loaded = False
        self.execd_active = False
        self.execd_enabled = False
        self.execd_pid: int | None = None
        self.next_pid = 1000
        self.next_inv = 0
        self.next_mono = 200_000
        self.inode = 10
        self.mtime = 1000
        self.execd_calls = 0
        self.execd_outputs: list[tuple[str, list[str]]] = []
        self.reset_failed_rc = reset_failed_rc
        self.reset_failed_exc = reset_failed_exc
        self.reset_failed_rc_by_call = reset_failed_rc_by_call or {}
        self.reset_failed_calls = 0
        self.commands: list[list[str]] = []

    def _start_canary(self) -> None:
        self.canary_loaded = True
        self.canary_active = True
        self.canary_enabled = True
        self.next_pid += 7
        self.next_inv += 1
        self.next_mono += 5000
        self.canary_pid = self.next_pid
        self.canary_inv_id = f"inv-{self.next_inv:032x}"
        self.canary_start_mono = self.next_mono

    def _bump_unit(self, data: bytes) -> None:
        self.unit_bytes = data
        self.inode += 1
        self.mtime += 100

    def _parse_unit(self, data: bytes) -> dict[str, dict[str, str]]:
        sections: dict[str, dict[str, str]] = {}
        current: str | None = None
        for raw in data.decode("utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if line.startswith("[") and line.endswith("]"):
                current = line[1:-1].strip()
                sections.setdefault(current, {})
            elif "=" in line and current is not None:
                k, v = line.split("=", 1)
                sections[current][k.strip()] = v.strip()
        return sections

    def _observe_json(self) -> str:
        if self.unit_bytes is None:
            u_doc: dict[str, Any] = {"exists": False}
            verify_ok: bool | None = None
        else:
            u_doc = {
                "exists": True,
                "regular": True,
                "mode": "0o644",
                "uid": 0,
                "gid": 0,
                "size": len(self.unit_bytes),
                "inode": self.inode,
                "mtime_ns": self.mtime,
                "sha256": hashlib.sha256(self.unit_bytes).hexdigest(),
                "unit": self._parse_unit(self.unit_bytes),
            }
            verify_ok = True

        if self.inv_bytes is None:
            i_doc: dict[str, Any] = {"exists": False}
        else:
            i_doc = {
                "exists": True,
                "regular": True,
                "mode": self.inv_mode,
                "uid": 0,
                "gid": 0,
                "size": len(self.inv_bytes),
                "inode": 50,
                "mtime_ns": 500,
                "sha256": hashlib.sha256(self.inv_bytes).hexdigest(),
            }

        if self.canary_active:
            active_state, sub_state, result = "active", "running", "success"
        elif self.canary_failed:
            active_state, sub_state, result = "failed", "failed", "start-limit-hit"
        else:
            active_state, sub_state, result = "inactive", "dead", "success"

        return json.dumps(
            {
                "resources": {obs1.CANARY_UNIT: u_doc, "host_specific.json": i_doc},
                "systemd": {
                    "rc": 0,
                    "load_state": "loaded" if self.canary_loaded else "not-found",
                    "active_state": active_state,
                    "sub_state": sub_state,
                    "result": result,
                    "unit_file_state": "enabled" if self.canary_enabled else None,
                    "main_pid": self.canary_pid if self.canary_active else None,
                    "exec_main_pid": self.canary_pid if self.canary_active else None,
                    "exec_main_start_monotonic": self.canary_start_mono if self.canary_active else None,
                    "invocation_id": self.canary_inv_id if self.canary_active else None,
                    "user": "nobody" if self.canary_loaded else None,
                    "restart": "on-failure" if self.canary_loaded else None,
                    "fragment_path": obs1.CANARY_UNIT_PATH if self.unit_bytes is not None else None,
                    "need_daemon_reload": "no",
                    "control_group": "/system.slice/tendcf.canary.service" if self.canary_active else None,
                    "unit_file_exists": self.unit_bytes is not None,
                },
                "execd": {
                    "rc": 0,
                    "load_state": "loaded" if self.execd_loaded else "not-found",
                    "active_state": "active" if self.execd_active else "inactive",
                    "sub_state": "running" if self.execd_active else "dead",
                    "result": "success",
                    "unit_file_state": "enabled" if self.execd_enabled else None,
                    "main_pid": self.execd_pid if self.execd_active else None,
                    "exec_main_pid": self.execd_pid if self.execd_active else None,
                    "exec_main_start_monotonic": 111 if self.execd_active else None,
                    "invocation_id": "execd-1" if self.execd_active else None,
                    "user": None,
                    "restart": "on-failure" if self.execd_loaded else None,
                    "fragment_path": obs1.EXECD_UNIT_PATH if self.execd_loaded else None,
                    "need_daemon_reload": "no",
                    "control_group": "/system.slice/tendcf-execd.service" if self.execd_active else None,
                    "process_user": "root" if self.execd_active else None,
                    "unit_file_exists": self.execd_loaded,
                },
                "systemd_analyze_verify_ok": verify_ok,
            },
            sort_keys=True,
        )

    def _run_agent(self, *, via_wrapper: bool, is_execd: bool = False) -> obs1.CmdResult:
        if self.inv_bytes is None:
            if via_wrapper:
                return obs1.CmdResult(1, "", "tendcf-install: no CMDB data\n")
            return obs1.CmdResult(0, "", "")
        try:
            doc = json.loads(self.inv_bytes.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError):
            return obs1.CmdResult(0, f"R: {obs1.REFUSAL}\n", "")
        if is_execd:
            self.execd_calls += 1
            if self.execd_calls == 2:
                return obs1.CmdResult(0, "", "")
            self.execd_outputs.append((f"out_{self.execd_calls}", ["info: converged"]))
        svc = doc.get("vars", {}).get("tendcf_service", {}).get(obs1.CANARY_UNIT, {})
        if svc.get("state") == "absent":
            self.unit_bytes = None
            self.canary_active = False
            self.canary_loaded = False
            self.canary_enabled = False
            self.canary_pid = None
            self.canary_inv_id = None
            return obs1.CmdResult(0, "info: removed\n", "")
        changed = self.unit_bytes != self.golden_bytes
        if changed:
            self._bump_unit(self.golden_bytes)
        self.canary_loaded = True
        self.canary_enabled = True
        if not self.canary_active or changed:
            self._start_canary()
        return obs1.CmdResult(0, "info: converged\n" if changed else "", "")

    def run_cmd(
        self,
        argv: list[str],
        *,
        input_bytes: bytes | None = None,
        timeout: int = 120,
    ) -> obs1.CmdResult:
        del timeout
        self.commands.append(list(argv))
        if input_bytes == obs1.LINUX_PREFLIGHT_PY.encode("utf-8"):
            idx = argv.index("-")
            out: dict[str, Any] = {}
            for p in argv[idx + 1 :]:
                if p.endswith("host_specific.json") and self.inv_bytes is not None:
                    out[p] = {
                        "exists": True,
                        "is_file": True,
                        "sha256": hashlib.sha256(self.inv_bytes).hexdigest(),
                    }
                else:
                    out[p] = {"exists": False}
            return obs1.CmdResult(0, json.dumps(out, sort_keys=True) + "\n", "")
        if input_bytes == obs1.LINUX_OBSERVE_PY.encode("utf-8"):
            return obs1.CmdResult(0, self._observe_json() + "\n", "")
        if input_bytes == obs1.LINUX_EXECD_OUTPUTS_PY.encode("utf-8"):
            files = [[n, i + 1, len("\n".join(ls))] for i, (n, ls) in enumerate(self.execd_outputs)]
            return obs1.CmdResult(0, json.dumps({"files": files}) + "\n", "")
        if "-c" in argv and obs1.LINUX_EXECD_OUTPUTS_PY in argv:
            known = set(json.loads((input_bytes or b"[]").decode("utf-8")))
            new_entries = [(n, ls) for (n, ls) in self.execd_outputs if n not in known]
            newest = (
                {"file": new_entries[-1][0], "lines": new_entries[-1][1], "total_lines": len(new_entries[-1][1])}
                if new_entries
                else None
            )
            return obs1.CmdResult(0, json.dumps({"newest": newest}) + "\n", "")
        if input_bytes == obs1.LINUX_DRIFT_UNIT_PY.encode("utf-8"):
            assert self.unit_bytes is not None
            self._bump_unit(self.unit_bytes.replace(b'"infinity"', b'"86400"'))
            return obs1.CmdResult(0, "", "")
        if "-c" in argv and obs1.LINUX_WRITE_INV_PY in argv:
            assert input_bytes is not None
            self.inv_bytes = input_bytes
            return obs1.CmdResult(0, "", "")
        if "/usr/bin/systemctl" in argv:
            if "show" in argv and "LoadState" in argv:
                return obs1.CmdResult(0, "not-found\n", "")
            if "reset-failed" in argv:
                self.reset_failed_calls += 1
                if self.reset_failed_exc is not None:
                    raise self.reset_failed_exc
                rc = self.reset_failed_rc_by_call.get(self.reset_failed_calls, self.reset_failed_rc)
                if rc == 0:
                    self.canary_failed = False
                return obs1.CmdResult(rc, "", "" if rc == 0 else "Unit tendcf.canary.service not loaded.\n")
            if "stop" in argv and obs1.CANARY_UNIT in argv:
                self.canary_active = False
                self.canary_pid = None
                self.canary_inv_id = None
                return obs1.CmdResult(0, "", "")
            if "is-active" in argv and obs1.CANARY_UNIT in argv:
                return obs1.CmdResult(0 if self.canary_active else 3, "", "")
            if "disable" in argv and obs1.CANARY_UNIT in argv:
                self.canary_active = False
                self.canary_enabled = False
                return obs1.CmdResult(0, "", "")
            if "daemon-reload" in argv:
                if self.unit_bytes is None and not self.canary_active and not self.canary_failed:
                    self.canary_loaded = False
                return obs1.CmdResult(0, "", "")
        if "/bin/rm" in argv:
            target = argv[-1]
            if target == obs1.CANARY_UNIT_PATH:
                self.unit_bytes = None
            elif target.endswith("host_specific.json"):
                self.inv_bytes = None
            return obs1.CmdResult(0, "", "")
        if "/bin/chmod" in argv:
            mode = argv[argv.index("/bin/chmod") + 1]
            self.inv_mode = "0o0" if mode == "000" else f"0o{mode.lstrip('0') or '0'}"
            return obs1.CmdResult(0, "", "")
        if "/usr/bin/ps" in argv:
            return obs1.CmdResult(0, "    1 Ss   systemd         /sbin/init\n", "")
        if any(a.endswith("/cf-agent") for a in argv) and "--no-augments" in argv:
            return self._run_agent(via_wrapper=False, is_execd=False)
        if any(a.endswith("/cf-execd") for a in argv) and "--once" in argv:
            return self._run_agent(via_wrapper=False, is_execd=True)
        if any(a.endswith("tendcf-install.sh") for a in argv):
            idx = next(i for i, a in enumerate(argv) if a.endswith("tendcf-install.sh"))
            sub = argv[idx + 1]
            if sub == "workdir":
                if self.workdir_rc != 0:
                    return obs1.CmdResult(self.workdir_rc, "", "workdir failed\n")
                return obs1.CmdResult(0, self.workdir_stdout, "")
            if sub == "run-once":
                return self._run_agent(via_wrapper=True, is_execd=False)
            if sub == "enable":
                self.execd_loaded = True
                self.execd_active = True
                self.execd_enabled = True
                self.execd_pid = 9001
                return obs1.CmdResult(0, "", "")
            if sub == "disable":
                self.execd_loaded = False
                self.execd_active = False
                self.execd_enabled = False
                self.execd_pid = None
                return obs1.CmdResult(0, "", "")
            if sub == "data":
                self.inv_bytes = Path(argv[idx + 2]).read_bytes()
                return obs1.CmdResult(0, "", "")
            if sub == "uninstall":
                self.execd_loaded = False
                self.execd_active = False
                self.execd_enabled = False
                self.execd_pid = None
                return obs1.CmdResult(0, "", "")
        raise AssertionError(f"unexpected command: {argv!r}")


class TestIssue153Hardening(unittest.TestCase):
    def setUp(self) -> None:
        self.good_inv = (obs1.LINUX_CANARY_DIR / "host_specific.json").read_bytes()
        self.golden = obs1._expected_golden_unit_bytes(self.good_inv)
        self.allowed_hashes = {
            hashlib.sha256(self.good_inv).hexdigest(),
            hashlib.sha256((obs1.LINUX_CANARY_DIR / "host_specific-absent.json").read_bytes()).hexdigest(),
        }

    def test_n1_preflight_fails_closed_on_workdir_errors(self) -> None:
        cases = [
            ("nonzero_rc", {"workdir_rc": 2}, "preflight workdir query failed"),
            ("empty_output", {"workdir_stdout": "  \n"}, "empty output"),
            ("bad_path", {"workdir_stdout": "/opt/tendcf/var/../bin\n"}, "bad workdir"),
        ]
        for label, kw, msg in cases:
            with self.subTest(case=label):
                guest = _MinimalGuest(self.good_inv, self.golden, **kw)
                with self.assertRaises(obs1.StepFail) as cm:
                    obs1._check_clean_starting_state(
                        str(obs1.LINUX_INSTALLER),
                        guest.run_cmd,
                        allowed_inventory_hashes=self.allowed_hashes,
                        lexists_fn=lambda _p: False,
                    )
                self.assertIn(msg, str(cm.exception))
                self.assertFalse(any(c[:2] == ["sudo", "-n"] and "install" in c for c in guest.commands))

        guest_non_canary = _MinimalGuest(
            self.good_inv,
            self.golden,
            preexisting_inv=b'{"vars":{"tendcf_service":{"other.service":{"state":"absent"}}}}',
        )
        with self.assertRaises(obs1.Refusal):
            obs1._check_clean_starting_state(
                str(obs1.LINUX_INSTALLER),
                guest_non_canary.run_cmd,
                allowed_inventory_hashes=self.allowed_hashes,
                lexists_fn=lambda _p: False,
            )

    def test_n2_default_runner_interrupt_and_timeout_permission_error(self) -> None:
        doc = obs1.default_runner.__doc__ or ""
        self.assertIn("PermissionError", doc)
        self.assertIn("interrupt_wait_s", doc)
        self.assertIn("/usr/bin/timeout", doc)

        for wait_timeout in (False, True):
            with self.subTest(mode="interrupt", wait_timeout=wait_timeout):
                observed: dict[str, Any] = {}

                class FakeInterruptProc:
                    def __init__(self, *_a: Any, **_kw: Any) -> None:
                        self.returncode = None
                        self.stdin = io.BytesIO()
                        self.stdout = io.BytesIO()
                        self.stderr = io.BytesIO()

                    def communicate(self, input: Any = None, timeout: Any = None) -> tuple[bytes, bytes]:
                        del input, timeout
                        raise obs1.Interrupted("received signal 15")

                    def kill(self) -> None:
                        raise PermissionError(1, "Operation not permitted")

                    def wait(self, timeout: Any = None) -> int:
                        observed["pipes_closed"] = (
                            self.stdin.closed and self.stdout.closed and self.stderr.closed
                        )
                        observed["wait_timeout"] = timeout
                        if wait_timeout:
                            raise subprocess.TimeoutExpired(["sudo", "-n", "sleep", "999"], timeout or 0)
                        return 0

                with self.assertRaises(obs1.Interrupted):
                    obs1.default_runner(
                        ["sudo", "-n", "sleep", "999"],
                        input_bytes=b"x",
                        timeout=10,
                        popen_cls=FakeInterruptProc,
                        interrupt_wait_s=0.15,
                    )
                self.assertTrue(observed["pipes_closed"])
                self.assertEqual(observed["wait_timeout"], 0.15)

        class FakeTimeoutProc:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                self.returncode = None
                self.wait_called = False
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO()
                self.stderr = io.BytesIO()

            def communicate(self, input: Any = None, timeout: Any = None) -> tuple[bytes, bytes]:
                del input
                raise subprocess.TimeoutExpired(["sudo", "-n", "sleep", "999"], timeout)

            def kill(self) -> None:
                raise PermissionError(1, "Operation not permitted")

            def wait(self, timeout: Any = None) -> int:
                del timeout
                self.wait_called = True
                return 0

        created: list[FakeTimeoutProc] = []

        def _make_timeout(*a: Any, **kw: Any) -> FakeTimeoutProc:
            p = FakeTimeoutProc(*a, **kw)
            created.append(p)
            return p

        with self.assertRaises(obs1.StepFail) as cm:
            obs1.default_runner(["sudo", "-n", "sleep", "999"], timeout=5, popen_cls=_make_timeout)
        self.assertIn("cannot signal privileged child", str(cm.exception))
        self.assertFalse(created[0].wait_called)
        self.assertTrue(created[0].stdout.closed)

    def test_n4_cleanup_best_effort_reset_failed_ordering_and_resilience(self) -> None:
        guest = _MinimalGuest(self.good_inv, self.golden, canary_failed=True)
        guest.unit_bytes = self.golden
        res = obs1._cleanup_system_state(str(obs1.LINUX_INSTALLER), guest.run_cmd)
        self.assertTrue(res["canary_removed"])
        self.assertTrue(res["execd_removed"])
        self.assertIsNone(res["error"])
        ops = [c[c.index("/usr/bin/systemctl") + 1] for c in guest.commands if "/usr/bin/systemctl" in c]
        self.assertLess(ops.index("stop"), ops.index("reset-failed"))
        self.assertLess(ops.index("reset-failed"), ops.index("disable"))
        self.assertLess(ops.index("reset-failed"), ops.index("daemon-reload"))

        for exc in (obs1.StepFail("timeout"), OSError("exec error")):
            with self.subTest(reset_exc=type(exc).__name__):
                g_err = _MinimalGuest(self.good_inv, self.golden, reset_failed_exc=exc)
                g_err.unit_bytes = self.golden
                r_err = obs1._cleanup_system_state(str(obs1.LINUX_INSTALLER), g_err.run_cmd)
                self.assertTrue(r_err["canary_removed"])
                self.assertIsNone(r_err["error"])

        g_rc5 = _MinimalGuest(self.good_inv, self.golden, reset_failed_rc=5)
        r_rc5 = obs1._cleanup_system_state(str(obs1.LINUX_INSTALLER), g_rc5.run_cmd)
        self.assertTrue(r_rc5["canary_removed"])
        self.assertIsNone(r_rc5["error"])

        g_stuck = _MinimalGuest(self.good_inv, self.golden, canary_failed=True, reset_failed_rc=1)
        g_stuck.unit_bytes = self.golden
        r_stuck = obs1._cleanup_system_state(str(obs1.LINUX_INSTALLER), g_stuck.run_cmd)
        self.assertFalse(r_stuck["canary_removed"])

    def test_pre_scenario_reset_failed_runs_before_all_ten_scenarios(self) -> None:
        # Scenario 1 runs before the unit exists, so exit 5 on call 1 must be tolerated.
        guest = _MinimalGuest(
            self.good_inv,
            self.golden,
            reset_failed_rc_by_call={1: 5},
        )
        guest.inv_bytes = self.good_inv
        clock = _FakeClock()
        rec = lib.Recorder("test-obs1", [], {"environment_class": "unit-test"})
        host = obs1.LinuxSystemdHost(
            rec,
            prefix=obs1.DEFAULT_PREFIX,
            installer=str(obs1.LINUX_INSTALLER),
            workdir="/opt/tendcf/var/libntech",
            golden_unit_bytes=self.golden,
            good_inventory_bytes=self.good_inv,
            absent_inventory_path=str(obs1.LINUX_CANARY_DIR / "host_specific-absent.json"),
            cf_agent_is_pinned=True,
            ifelapsed_wait_s=0.0,
            drain_timeout_s=5.0,
            run_cmd=guest.run_cmd,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
            cgroup_root=Path("/nonexistent-cg-root"),
        )
        obs1.scenarios(rec, host)
        self.assertEqual(len(rec.doc["scenarios"]), 10)
        self.assertEqual(guest.reset_failed_calls, 10)
        self.assertEqual(sum(1 for sc in rec.doc["scenarios"] for c in sc["checks"] if not c["ok"]), 0)

        for idx, sc in enumerate(rec.doc["scenarios"], start=1):
            with self.subTest(scenario=sc["name"]):
                first_step = sc["steps"][0]
                self.assertIn("reset systemd start-limit counter", first_step["step"])
                if idx == 1:
                    self.assertIs(first_step["best_effort"], True)
                    self.assertEqual(first_step["exit_status"], 5)
                elif idx in (7, 9):
                    self.assertIs(first_step["best_effort"], False)
                    self.assertEqual(first_step["exit_status"], 0)
                else:
                    self.assertIs(first_step["best_effort"], True)
                    self.assertEqual(first_step["exit_status"], 0)

    def test_reset_start_limit_best_effort_vs_strict_and_interrupt(self) -> None:
        rec = lib.Recorder("test-reset", [], {"environment_class": "unit-test"})
        rec.scenario("s1", "unit-test")
        guest_err = _MinimalGuest(self.good_inv, self.golden, reset_failed_exc=obs1.StepFail("timeout"))
        host = obs1.LinuxSystemdHost(
            rec,
            prefix=obs1.DEFAULT_PREFIX,
            installer=str(obs1.LINUX_INSTALLER),
            workdir="/opt/tendcf/var/libntech",
            golden_unit_bytes=self.golden,
            good_inventory_bytes=self.good_inv,
            absent_inventory_path=str(obs1.LINUX_CANARY_DIR / "host_specific-absent.json"),
            cf_agent_is_pinned=True,
            run_cmd=guest_err.run_cmd,
        )
        host.reset_start_limit(best_effort=True)
        self.assertIn("StepFail", rec.doc["scenarios"][0]["steps"][-1]["error"])
        with self.assertRaises(obs1.StepFail):
            host.reset_start_limit(best_effort=False)

        guest_int = _MinimalGuest(self.good_inv, self.golden, reset_failed_exc=obs1.Interrupted("sigint"))
        host.run_cmd = guest_int.run_cmd
        with self.assertRaises(obs1.Interrupted):
            host.reset_start_limit(best_effort=True)


if __name__ == "__main__":
    unittest.main()
