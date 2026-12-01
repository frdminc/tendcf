"""Hermetic unit tests for tests/evidence/device/linux_vm_obs1_apply_drift.py (no root, no systemd, no network)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
EVDIR = REPO / "tests" / "evidence" / "device"
if str(EVDIR) not in sys.path:
    sys.path.insert(0, str(EVDIR))

import lib  # noqa: E402
import linux_vm_obs1_apply_drift as obs1_linux  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        self.now += 0.05
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeLinuxSystemdGuest:
    """In-memory simulator of a disposable Linux systemd VM for linux_vm_obs1_apply_drift."""

    def __init__(
        self,
        golden_bytes: bytes,
        good_inv: bytes,
        pin_commit: str,
        *,
        suppress_second_execd: bool = True,
        fail_cleanup: bool = False,
        fail_on_apply_label_index: int | None = None,
        abort_on_apply_index: int | None = None,
    ) -> None:
        self.golden_bytes = golden_bytes
        self.good_inv = good_inv
        self.pin_commit = pin_commit
        self.suppress_second_execd = suppress_second_execd
        self.fail_cleanup = fail_cleanup
        self.fail_on_apply_label_index = fail_on_apply_label_index
        self.abort_on_apply_index = abort_on_apply_index

        self.workdir = "/opt/tendcf/var/libntech"
        self.unit_bytes: bytes | None = None
        self.unit_inode = 100
        self.unit_mtime = 1000
        self.inv_bytes: bytes | None = None
        self.inv_mode = "0o600"
        self.canary_loaded = False
        self.canary_active = False
        self.canary_enabled = False
        self.canary_pid: int | None = None
        self.canary_inv_id: str | None = None
        self.canary_start_mono: int | None = None
        self.execd_loaded = False
        self.execd_active = False
        self.execd_enabled = False
        self.execd_pid: int | None = None
        self.execd_inv_id: str | None = None
        self.execd_cg = "/system.slice/tendcf-execd.service"
        self.next_pid = 4000
        self.next_inv = 0
        self.next_mono = 500_000
        self.execd_calls = 0
        self.apply_calls = 0
        self.tombstone = False
        self.commands: list[list[str]] = []
        self.workdir_reset_called = False
        self.uninstalled = False

    def _bump_unit(self, data: bytes) -> None:
        self.unit_bytes = data
        self.unit_inode += 1
        self.unit_mtime += 100

    def _start_canary(self) -> None:
        self.canary_loaded = True
        self.canary_active = True
        self.next_pid += 13
        self.next_inv += 1
        self.next_mono += 10_000
        self.canary_pid = self.next_pid
        self.canary_inv_id = f"inv-{self.next_inv:032x}"
        self.canary_start_mono = self.next_mono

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
                continue
            if "=" in line and current is not None:
                k, v = line.split("=", 1)
                sections[current][k.strip()] = v.strip()
        return sections

    def observe_json(self) -> str:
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
                "inode": self.unit_inode,
                "mtime_ns": self.unit_mtime,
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
                "inode": 200,
                "mtime_ns": 2000,
                "sha256": hashlib.sha256(self.inv_bytes).hexdigest(),
            }

        sd = {
            "rc": 0,
            "load_state": "loaded" if self.canary_loaded else "not-found",
            "active_state": "active" if self.canary_active else "inactive",
            "sub_state": "running" if self.canary_active else "dead",
            "unit_file_state": "enabled" if self.canary_enabled else None,
            "main_pid": self.canary_pid if self.canary_active else None,
            "exec_main_pid": self.canary_pid if self.canary_active else None,
            "exec_main_start_monotonic": self.canary_start_mono if self.canary_active else None,
            "invocation_id": self.canary_inv_id if self.canary_active else None,
            "user": "nobody" if self.canary_loaded else None,
            "restart": "on-failure" if self.canary_loaded else None,
            "fragment_path": obs1_linux.CANARY_UNIT_PATH if self.unit_bytes is not None else None,
            "need_daemon_reload": "no",
            "control_group": "/system.slice/tendcf.canary.service" if self.canary_active else None,
            "unit_file_exists": self.unit_bytes is not None,
        }
        ex = {
            "rc": 0,
            "load_state": "loaded" if self.execd_loaded else "not-found",
            "active_state": "active" if self.execd_active else "inactive",
            "sub_state": "running" if self.execd_active else "dead",
            "unit_file_state": "enabled" if self.execd_enabled else None,
            "main_pid": self.execd_pid if self.execd_active else None,
            "exec_main_pid": self.execd_pid if self.execd_active else None,
            "exec_main_start_monotonic": 12345 if self.execd_active else None,
            "invocation_id": self.execd_inv_id if self.execd_active else None,
            "user": None,
            "restart": "on-failure" if self.execd_loaded else None,
            "fragment_path": obs1_linux.EXECD_UNIT_PATH if self.execd_loaded else None,
            "need_daemon_reload": "no",
            "control_group": self.execd_cg if self.execd_active else None,
            "process_user": "root" if self.execd_active else None,
            "unit_file_exists": self.execd_loaded,
        }
        return json.dumps(
            {
                "resources": {
                    obs1_linux.CANARY_UNIT: u_doc,
                    "host_specific.json": i_doc,
                },
                "systemd": sd,
                "execd": ex,
                "systemd_analyze_verify_ok": verify_ok,
            },
            sort_keys=True,
        )

    def _run_cf_agent(self, *, via_wrapper: bool, is_execd: bool = False) -> obs1_linux.CmdResult:
        self.apply_calls += 1
        if self.abort_on_apply_index is not None and self.apply_calls == self.abort_on_apply_index:
            raise obs1_linux.StepFail("simulated mid-run crash")
        if (
            self.fail_on_apply_label_index is not None
            and self.apply_calls == self.fail_on_apply_label_index
        ):
            return obs1_linux.CmdResult(1, "", "simulated failure\n")
        if self.inv_bytes is None:
            if via_wrapper:
                return obs1_linux.CmdResult(
                    1,
                    "",
                    "tendcf-install: no CMDB data: run install --data FILE or data FILE first\n",
                )
            return obs1_linux.CmdResult(0, "", "")
        try:
            doc = json.loads(self.inv_bytes.decode("utf-8"))
        except Exception:
            return obs1_linux.CmdResult(0, f"R: {obs1_linux.REFUSAL}\n", "")
        if is_execd:
            self.execd_calls += 1
            if self.execd_calls == 2 and self.suppress_second_execd:
                return obs1_linux.CmdResult(0, "", "")
        svc = doc.get("vars", {}).get("tendcf_service", {}).get(obs1_linux.CANARY_UNIT, {})
        if svc.get("state") == "absent":
            self.tombstone = True
            self.unit_bytes = None
            self.canary_active = False
            self.canary_loaded = False
            self.canary_enabled = False
            self.canary_pid = None
            self.canary_inv_id = None
            return obs1_linux.CmdResult(0, "info: removed unit\n", "")
        changed = self.unit_bytes != self.golden_bytes
        if changed:
            self._bump_unit(self.golden_bytes)
        self.canary_loaded = True
        self.canary_enabled = True
        if not self.canary_active or changed:
            self._start_canary()
        return obs1_linux.CmdResult(0, "info: converged\n" if changed else "", "")

    def run_cmd(
        self,
        argv: list[str],
        *,
        input_bytes: bytes | None = None,
        timeout: int = 120,
    ) -> obs1_linux.CmdResult:
        del timeout
        self.commands.append(list(argv))
        # Read-only observer
        if input_bytes == obs1_linux.LINUX_OBSERVE_PY.encode("utf-8"):
            return obs1_linux.CmdResult(0, self.observe_json() + "\n", "")
        # Drift unit
        if input_bytes == obs1_linux.LINUX_DRIFT_UNIT_PY.encode("utf-8"):
            assert self.unit_bytes is not None
            self._bump_unit(self.unit_bytes.replace(b'"infinity"', b'"86400"'))
            return obs1_linux.CmdResult(0, "", "")
        # Write inventory
        if "-c" in argv and obs1_linux.LINUX_WRITE_INV_PY in argv:
            assert input_bytes is not None
            self.inv_bytes = input_bytes
            self.inv_mode = "0o600"
            return obs1_linux.CmdResult(0, "", "")
        # systemctl commands
        if "/usr/bin/systemctl" in argv:
            if "show" in argv and "--value" in argv and "LoadState" in argv:
                unit = argv[-1]
                if unit == obs1_linux.CANARY_UNIT:
                    return obs1_linux.CmdResult(0, ("loaded\n" if self.canary_loaded else "not-found\n"), "")
                if unit == obs1_linux.EXECD_UNIT:
                    return obs1_linux.CmdResult(0, ("loaded\n" if self.execd_loaded else "not-found\n"), "")
            if "stop" in argv and obs1_linux.CANARY_UNIT in argv:
                self.canary_active = False
                self.canary_pid = None
                self.canary_inv_id = None
                return obs1_linux.CmdResult(0, "", "")
            if "is-active" in argv and obs1_linux.CANARY_UNIT in argv:
                return obs1_linux.CmdResult(0 if self.canary_active else 3, "", "")
            if "disable" in argv and obs1_linux.CANARY_UNIT in argv:
                if not self.fail_cleanup:
                    self.canary_active = False
                    self.canary_enabled = False
                return obs1_linux.CmdResult(0, "", "")
            if "daemon-reload" in argv:
                if not self.fail_cleanup and self.unit_bytes is None and not self.canary_active:
                    self.canary_loaded = False
                return obs1_linux.CmdResult(0, "", "")
            if "--version" in argv:
                return obs1_linux.CmdResult(0, "systemd 255 (255.4-1ubuntu8.4)\n+PAM +AUDIT\n", "")
        # rm / chmod
        if "/bin/rm" in argv:
            target = argv[-1]
            if target == obs1_linux.CANARY_UNIT_PATH:
                if not self.fail_cleanup:
                    self.unit_bytes = None
            elif target.endswith("host_specific.json"):
                self.inv_bytes = None
            elif target == self.workdir:
                self.workdir_reset_called = True
            return obs1_linux.CmdResult(0, "", "")
        if "/bin/chmod" in argv:
            mode = argv[argv.index("/bin/chmod") + 1]
            self.inv_mode = "0o0" if mode == "000" else f"0o{mode.lstrip('0') or '0'}"
            return obs1_linux.CmdResult(0, "", "")
        # ps (for drain fallback)
        if "/usr/bin/ps" in argv:
            return obs1_linux.CmdResult(0, "    1 Ss   systemd         /sbin/init\n", "")
        # cf-agent --version
        if any(a.endswith("/cf-agent") for a in argv) and "--version" in argv:
            return obs1_linux.CmdResult(0, f"CFEngine Core 3.30.0a.{self.pin_commit[:9]}\n", "")
        # Direct cf-agent
        if any(a.endswith("/cf-agent") for a in argv) and "--no-augments" in argv:
            return self._run_cf_agent(via_wrapper=False, is_execd=False)
        # cf-execd --once
        if any(a.endswith("/cf-execd") for a in argv) and "--once" in argv:
            return self._run_cf_agent(via_wrapper=False, is_execd=True)
        # tendcf-install.sh subcommands
        if any(a.endswith("tendcf-install.sh") for a in argv):
            idx = next(i for i, a in enumerate(argv) if a.endswith("tendcf-install.sh"))
            sub = argv[idx + 1]
            if sub == "workdir":
                return obs1_linux.CmdResult(0, self.workdir + "\n", "")
            if sub == "install":
                self.inv_bytes = self.good_inv
                self.inv_mode = "0o600"
                return obs1_linux.CmdResult(0, "tendcf-install: installed\n", "")
            if sub == "run-once":
                return self._run_cf_agent(via_wrapper=True, is_execd=False)
            if sub == "enable":
                self.execd_loaded = True
                self.execd_active = True
                self.execd_enabled = True
                self.execd_pid = 9001
                self.execd_inv_id = "execd-inv-1"
                return obs1_linux.CmdResult(0, "tendcf-install: enabled\n", "")
            if sub == "disable":
                self.execd_loaded = False
                self.execd_active = False
                self.execd_enabled = False
                self.execd_pid = None
                self.execd_inv_id = None
                return obs1_linux.CmdResult(0, "tendcf-install: disabled\n", "")
            if sub == "data":
                src = Path(argv[idx + 2])
                self.inv_bytes = src.read_bytes()
                return obs1_linux.CmdResult(0, "tendcf-install: data installed\n", "")
            if sub == "uninstall":
                self.uninstalled = True
                self.execd_loaded = False
                self.execd_active = False
                self.execd_enabled = False
                self.execd_pid = None
                self.execd_inv_id = None
                return obs1_linux.CmdResult(0, "tendcf-install: uninstalled\n", "")
        raise AssertionError(f"unexpected command in fake guest: {argv!r}")


class TestLinuxVmObs1(unittest.TestCase):
    def setUp(self) -> None:
        self.good_inv = (obs1_linux.LINUX_CANARY_DIR / "host_specific.json").read_bytes()
        self.golden = obs1_linux._expected_golden_unit_bytes(self.good_inv)
        self.pin = json.loads((REPO / "overlay" / "fork.json").read_bytes())["core"]["commit"]

    def _run_fake(
        self,
        guest: FakeLinuxSystemdGuest,
        *,
        out_path: Path | None = None,
        reset_workdir: bool = False,
        ifelapsed_wait_s: float = 65.0,
        cgroup_root: Path | None = None,
    ) -> tuple[int, FakeClock]:
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as td:
            os_rel = Path(td) / "os-release"
            os_rel.write_text('NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.2 LTS"\n', encoding="utf-8")
            cg_root = cgroup_root if cgroup_root is not None else Path(td) / "no-cgroup"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = obs1_linux.run_linux_vm_observation(
                    allow_system_mutation=True,
                    reset_workdir=reset_workdir,
                    out_path=out_path,
                    ifelapsed_wait_s=ifelapsed_wait_s,
                    drain_timeout_s=5.0,
                    run_cmd=guest.run_cmd,
                    sleep_fn=clock.sleep,
                    monotonic_fn=clock.monotonic,
                    cgroup_root=cg_root,
                    os_release_path=os_rel,
                    require_prefix_fs=False,
                    lexists_fn=lambda _p: False,
                )
        return rc, clock

    def test_full_10_scenarios_pass_with_ifelapsed_suppression(self) -> None:
        guest = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin, suppress_second_execd=True)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "obs1.json"
            rc, clock = self._run_fake(guest, out_path=out, reset_workdir=True)
            self.assertEqual(rc, 0)
            self.assertTrue(guest.workdir_reset_called)
            self.assertTrue(guest.uninstalled)
            self.assertIn(65.0, clock.sleeps)
            doc = json.loads(out.read_text(encoding="utf-8"))

        self.assertEqual(doc["observation"], "linux-systemd-vm-second-apply-drift-and-unreadable-inventory")
        self.assertTrue(doc["cf_agent_is_pinned_build"])
        self.assertEqual(doc["summary"]["scenarios"], 10)
        self.assertEqual(doc["summary"]["failed"], 0)
        self.assertGreaterEqual(doc["summary"]["checks"], 50)
        self.assertEqual(
            doc["system_cleanup"],
            {"canary_removed": True, "execd_removed": True, "error": None},
        )
        names = [s["name"] for s in doc["scenarios"]]
        self.assertEqual(
            names,
            [
                "first-apply-from-absent",
                "unchanged-second-apply",
                "content-drift",
                "deleted-file-drift",
                "service-state-drift",
                "unreadable-inventory-malformed",
                "unreadable-inventory-mode-000-as-root",
                "missing-inventory",
                "scheduled-cf-execd-once-and-ifelapsed",
                "tombstone-teardown-and-disable",
            ],
        )

    def test_full_10_scenarios_pass_without_ifelapsed_suppression(self) -> None:
        guest = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin, suppress_second_execd=False)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "obs1.json"
            rc, clock = self._run_fake(guest, out_path=out)
            self.assertEqual(rc, 0)
            self.assertNotIn(65.0, clock.sleeps)
            doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(doc["summary"]["failed"], 0)
        self.assertEqual(doc["summary"]["scenarios"], 10)

    def test_detect_reload_variants(self) -> None:
        a = {"active_state": "active", "main_pid": 100, "invocation_id": "id1", "exec_main_start_monotonic": 500}
        self.assertTrue(obs1_linux.detect_reload(None, a))
        self.assertTrue(obs1_linux.detect_reload({"active_state": "inactive"}, a))
        self.assertFalse(obs1_linux.detect_reload(a, dict(a)))
        self.assertTrue(obs1_linux.detect_reload(a, {**a, "invocation_id": "id2"}))
        self.assertTrue(obs1_linux.detect_reload(a, {**a, "main_pid": 101}))
        self.assertTrue(obs1_linux.detect_reload(a, {**a, "exec_main_start_monotonic": 600}))
        self.assertFalse(obs1_linux.detect_reload(a, {**a, "active_state": "inactive"}))

    def test_wait_execd_drained_cgroup_and_ps_fallback(self) -> None:
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as td:
            cg_root = Path(td)
            cg_dir = cg_root / "system.slice" / "tendcf-execd.service"
            cg_dir.mkdir(parents=True)
            procs = cg_dir / "cgroup.procs"
            procs.write_text("1234\n", encoding="ascii")

            polls = {"n": 0}

            def _sleep(sec: float) -> None:
                clock.sleep(sec)
                polls["n"] += 1
                if polls["n"] == 1:
                    procs.unlink()

            res = obs1_linux.wait_execd_drained(
                "/system.slice/tendcf-execd.service",
                timeout_s=5.0,
                cgroup_root=cg_root,
                sleep_fn=_sleep,
                monotonic_fn=clock.monotonic,
            )
            self.assertTrue(res["drained"])
            self.assertEqual(res["mode"], "cgroup")

        # Fallback to ps when cgroup is unobserved, ignoring zombie cf-agent and unrelated binaries.
        ps_calls = {"n": 0}

        def fake_ps(argv: list[str], *, timeout: int = 30) -> obs1_linux.CmdResult:
            del argv, timeout
            ps_calls["n"] += 1
            if ps_calls["n"] == 1:
                return obs1_linux.CmdResult(
                    0,
                    " 101 S  cf-agent /opt/tendcf/bin/cf-agent --no-augments\n"
                    " 102 Z  cf-agent /opt/tendcf/bin/cf-agent [defunct]\n",
                    "",
                )
            return obs1_linux.CmdResult(
                0,
                " 102 Z  cf-agent /opt/tendcf/bin/cf-agent [defunct]\n"
                " 200 S  cf-agent /usr/bin/cf-agent --other\n",
                "",
            )

        clock2 = FakeClock()
        res_ps = obs1_linux.wait_execd_drained(
            "/system.slice/missing.service",
            timeout_s=5.0,
            cgroup_root=Path("/nonexistent-cg-root"),
            run_cmd=fake_ps,
            sleep_fn=clock2.sleep,
            monotonic_fn=clock2.monotonic,
        )
        self.assertTrue(res_ps["drained"])
        self.assertEqual(res_ps["mode"], "ps")
        self.assertEqual(ps_calls["n"], 2)

        # Timeout case
        clock3 = FakeClock()
        res_to = obs1_linux.wait_execd_drained(
            None,
            timeout_s=0.3,
            run_cmd=lambda _a, timeout=30: obs1_linux.CmdResult(
                0, " 101 S  cf-agent /opt/tendcf/bin/cf-agent -f x\n", ""
            ),
            sleep_fn=clock3.sleep,
            monotonic_fn=clock3.monotonic,
        )
        self.assertFalse(res_to["drained"])
        self.assertIn("timed out", res_to["error"])

    def test_preflight_refusals_make_zero_mutating_calls(self) -> None:
        calls: list[list[str]] = []

        def spy(argv: list[str], **_kw: Any) -> obs1_linux.CmdResult:
            calls.append(argv)
            return obs1_linux.CmdResult(0, "not-found\n", "")

        with self.assertRaises(obs1_linux.Refusal):
            obs1_linux.run_linux_vm_observation(allow_system_mutation=False, run_cmd=spy)
        with self.assertRaises(obs1_linux.Refusal):
            obs1_linux.run_linux_vm_observation(
                allow_system_mutation=True, prefix="/tmp/bad", run_cmd=spy
            )
        with self.assertRaises(obs1_linux.Refusal):
            obs1_linux.run_linux_vm_observation(
                allow_system_mutation=True, ifelapsed_wait_s=-1.0, run_cmd=spy
            )
        with self.assertRaises(obs1_linux.Refusal):
            obs1_linux.run_linux_vm_observation(
                allow_system_mutation=True, drain_timeout_s=0.0, run_cmd=spy
            )
        self.assertEqual(calls, [])

        # Existing unit file on disk refused before systemctl or install
        with self.assertRaises(obs1_linux.Refusal):
            obs1_linux.run_linux_vm_observation(
                allow_system_mutation=True,
                run_cmd=spy,
                require_prefix_fs=False,
                lexists_fn=lambda p: p == obs1_linux.CANARY_UNIT_PATH,
            )
        self.assertEqual(calls, [])

        # Existing loaded unit in systemd refused before install
        with self.assertRaises(obs1_linux.Refusal):
            obs1_linux.run_linux_vm_observation(
                allow_system_mutation=True,
                run_cmd=lambda argv, **_kw: obs1_linux.CmdResult(0, "loaded\n", ""),
                require_prefix_fs=False,
                lexists_fn=lambda _p: False,
            )

    def test_cleanup_runs_even_on_scenario_failure_and_surfaces_cleanup_error(self) -> None:
        guest = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, fail_on_apply_label_index=1
        )
        rc, _ = self._run_fake(guest)
        self.assertEqual(rc, 1)
        self.assertTrue(guest.uninstalled)

        guest_dirty = FakeLinuxSystemdGuest(
            self.golden,
            self.good_inv,
            self.pin,
            fail_cleanup=True,
            abort_on_apply_index=2,
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "obs1-dirty.json"
            rc2, _ = self._run_fake(guest_dirty, out_path=out)
            self.assertEqual(rc2, 1)
            doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertFalse(doc["system_cleanup"]["canary_removed"])
        self.assertGreaterEqual(doc["summary"]["failed"], 1)

    def test_main_skips_on_non_linux_or_without_systemd(self) -> None:
        with (
            mock.patch.object(obs1_linux.lib, "refuse_root"),
            mock.patch.object(obs1_linux.platform, "system", return_value="Darwin"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(obs1_linux.main([]), 3)

    def test_embedded_scripts_compile_cleanly(self) -> None:
        compile(obs1_linux.LINUX_OBSERVE_PY, "LINUX_OBSERVE_PY", "exec")
        compile(obs1_linux.LINUX_DRIFT_UNIT_PY, "LINUX_DRIFT_UNIT_PY", "exec")
        compile(obs1_linux.LINUX_WRITE_INV_PY, "LINUX_WRITE_INV_PY", "exec")


if __name__ == "__main__":
    unittest.main()
