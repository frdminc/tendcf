"""Hermetic unit tests for tests/evidence/device/linux_vm_obs1_apply_drift.py (no root, no systemd, no network)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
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
        misbehave: str | None = None,
        fail_cleanup: bool = False,
        fail_on_apply_label_index: int | None = None,
        abort_on_apply_index: int | None = None,
        interrupt_on_apply_index: int | None = None,
        preexisting_spool: bool = False,
        preexisting_audit_log: bool = False,
        preexisting_inv_bytes: bytes | None = None,
        bad_workdir: str | None = None,
        workdir_rc: int = 0,
        workdir_stdout: str | None = None,
        unpinned_version: bool = False,
        canary_failed: bool = False,
        reset_failed_rc: int = 0,
        suppress_execd_outputs: bool = False,
        fail_enable_rc: int | None = None,
        interrupt_on_enable: bool = False,
    ) -> None:
        self.golden_bytes = golden_bytes
        self.good_inv = good_inv
        self.pin_commit = pin_commit
        self.misbehave = misbehave
        self.fail_cleanup = fail_cleanup
        self.fail_on_apply_label_index = fail_on_apply_label_index
        self.abort_on_apply_index = abort_on_apply_index
        self.interrupt_on_apply_index = interrupt_on_apply_index
        self.preexisting_spool = preexisting_spool
        self.preexisting_audit_log = preexisting_audit_log
        self.preexisting_inv_bytes = preexisting_inv_bytes
        self.bad_workdir = bad_workdir
        self.workdir_rc = workdir_rc
        self.workdir_stdout = workdir_stdout
        self.unpinned_version = unpinned_version
        self.canary_failed = canary_failed
        self.reset_failed_rc = reset_failed_rc
        self.suppress_execd_outputs = suppress_execd_outputs
        self.fail_enable_rc = fail_enable_rc
        self.interrupt_on_enable = interrupt_on_enable

        self.workdir = bad_workdir or "/opt/tendcf/var/libntech"
        self.unit_bytes: bytes | None = None
        self.unit_inode = 100
        self.unit_mtime = 1000
        self.unit_mode = "0o644"
        self.inv_bytes: bytes | None = preexisting_inv_bytes
        self.inv_mode = "0o600"
        self.canary_loaded = canary_failed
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
        self.reset_failed_calls = 0
        self.tombstone = False
        self.commands: list[list[str]] = []
        self.workdir_reset_called = False
        self.uninstalled = False
        self.uninstall_purged_spool: bool | None = None
        self.execd_outputs: list[tuple[str, list[str]]] = []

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
                "mode": "0o600" if self.misbehave == "bad_perms" else self.unit_mode,
                "uid": 0,
                "gid": 0,
                "size": len(self.unit_bytes),
                "inode": self.unit_inode,
                "mtime_ns": self.unit_mtime,
                "sha256": hashlib.sha256(self.unit_bytes).hexdigest(),
                "unit": self._parse_unit(self.unit_bytes),
            }
            verify_ok = False if self.misbehave == "bad_verify" else True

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

        if self.canary_active:
            canary_active_state = "active"
            canary_sub_state = "running"
            canary_result = "success"
        elif self.canary_failed:
            canary_active_state = "failed"
            canary_sub_state = "failed"
            canary_result = "start-limit-hit"
        else:
            canary_active_state = "inactive"
            canary_sub_state = "dead"
            canary_result = "success"

        sd = {
            "rc": 0,
            "load_state": "loaded" if self.canary_loaded else "not-found",
            "active_state": canary_active_state,
            "sub_state": canary_sub_state,
            "result": canary_result,
            "unit_file_state": "enabled" if self.canary_enabled else None,
            "main_pid": self.canary_pid if self.canary_active else None,
            "exec_main_pid": self.canary_pid if self.canary_active else None,
            "exec_main_start_monotonic": self.canary_start_mono if self.canary_active else None,
            "invocation_id": self.canary_inv_id if self.canary_active else None,
            "user": "nobody" if self.canary_loaded else None,
            "restart": "on-failure" if self.canary_loaded else None,
            "fragment_path": obs1_linux.CANARY_UNIT_PATH if self.unit_bytes is not None else None,
            "need_daemon_reload": "yes" if self.misbehave == "need_daemon_reload" else "no",
            "control_group": "/system.slice/tendcf.canary.service" if self.canary_active else None,
            "unit_file_exists": self.unit_bytes is not None,
        }
        ex = {
            "rc": 0,
            "load_state": "loaded" if self.execd_loaded else "not-found",
            "active_state": "active" if self.execd_active else "inactive",
            "sub_state": "running" if self.execd_active else "dead",
            "result": "success",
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
        if (
            self.interrupt_on_apply_index is not None
            and self.apply_calls == self.interrupt_on_apply_index
        ):
            raise obs1_linux.Interrupted("received signal 15")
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
        except (UnicodeError, ValueError, RecursionError):
            if self.misbehave == "missing_refusal_line":
                return obs1_linux.CmdResult(0, "", "")
            return obs1_linux.CmdResult(0, f"R: {obs1_linux.REFUSAL}\n", "")
        if is_execd:
            self.execd_calls += 1
            if self.execd_calls == 2 and self.misbehave != "skip_ifelapsed_suppression":
                return obs1_linux.CmdResult(0, "", "")
            if not self.suppress_execd_outputs:
                self.execd_outputs.append(
                    (f"cf_execd_{self.execd_calls}", ["info: Updated rendering of tendcf.canary.service"])
                )
        svc = doc.get("vars", {}).get("tendcf_service", {}).get(obs1_linux.CANARY_UNIT, {})
        if svc.get("state") == "absent":
            self.tombstone = True
            if self.misbehave == "leave_unit_after_tombstone":
                return obs1_linux.CmdResult(0, "info: skipped delete\n", "")
            self.unit_bytes = None
            self.canary_active = False
            self.canary_loaded = False
            self.canary_enabled = False
            self.canary_pid = None
            self.canary_inv_id = None
            return obs1_linux.CmdResult(0, "info: removed unit\n", "")

        # Unchanged second apply misbehavior
        if self.apply_calls == 2 and self.misbehave == "restart_on_unchanged":
            self._start_canary()
            return obs1_linux.CmdResult(0, "info: restarted unnecessarily\n", "")
        # Content drift misbehavior (apply #3 is repair after content drift)
        if self.apply_calls == 3 and self.misbehave == "no_repair_content_drift":
            return obs1_linux.CmdResult(0, "", "")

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
        # Preflight inspector
        if input_bytes == obs1_linux.LINUX_PREFLIGHT_PY.encode("utf-8"):
            idx = argv.index("-")
            paths = argv[idx + 1 :]
            out: dict[str, Any] = {}
            for p in paths:
                if p == obs1_linux.AUDIT_SPOOL_DIR:
                    out[p] = {"exists": self.preexisting_spool, "is_file": False}
                elif p == obs1_linux.AUDIT_SPOOL_LOG:
                    out[p] = {"exists": self.preexisting_audit_log, "is_file": self.preexisting_audit_log}
                elif p.endswith("host_specific.json"):
                    if self.inv_bytes is None:
                        out[p] = {"exists": False}
                    else:
                        out[p] = {
                            "exists": True,
                            "is_file": True,
                            "sha256": hashlib.sha256(self.inv_bytes).hexdigest(),
                        }
                else:
                    out[p] = {"exists": False}
            return obs1_linux.CmdResult(0, json.dumps(out, sort_keys=True) + "\n", "")
        # Read-only observer
        if input_bytes == obs1_linux.LINUX_OBSERVE_PY.encode("utf-8"):
            return obs1_linux.CmdResult(0, self.observe_json() + "\n", "")
        # cf-execd outputs inspector (list)
        if input_bytes == obs1_linux.LINUX_EXECD_OUTPUTS_PY.encode("utf-8"):
            files = [[name, i + 1, len("\n".join(lines))] for i, (name, lines) in enumerate(self.execd_outputs)]
            return obs1_linux.CmdResult(0, json.dumps({"files": files}) + "\n", "")
        # cf-execd outputs inspector (read)
        if "-c" in argv and obs1_linux.LINUX_EXECD_OUTPUTS_PY in argv:
            known = set(json.loads((input_bytes or b"[]").decode("utf-8")))
            new_entries = [(n, ls) for (n, ls) in self.execd_outputs if n not in known]
            newest = (
                {"file": new_entries[-1][0], "lines": new_entries[-1][1], "total_lines": len(new_entries[-1][1])}
                if new_entries
                else None
            )
            return obs1_linux.CmdResult(0, json.dumps({"newest": newest}) + "\n", "")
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
                return obs1_linux.CmdResult(0, "not-found\n", "")
            if "reset-failed" in argv:
                self.reset_failed_calls += 1
                rc = (
                    self.reset_failed_rc
                    if self.reset_failed_rc != 0
                    else (0 if self.canary_loaded else 5)
                )
                if not self.fail_cleanup and rc == 0:
                    self.canary_failed = False
                return obs1_linux.CmdResult(
                    rc,
                    "",
                    "" if rc == 0 else "Unit tendcf.canary.service not loaded.\n",
                )
            if "stop" in argv and obs1_linux.CANARY_UNIT in argv:
                if not self.fail_cleanup:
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
                if (
                    not self.fail_cleanup
                    and self.unit_bytes is None
                    and not self.canary_active
                    and not self.canary_failed
                ):
                    self.canary_loaded = False
                return obs1_linux.CmdResult(0, "", "")
            if "--version" in argv:
                return obs1_linux.CmdResult(0, "systemd 255 (255.4-1ubuntu8.19)\n+PAM +AUDIT\n", "")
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
            ver = "CFEngine Core 3.27.0" if self.unpinned_version else f"CFEngine Core 3.30.0a.{self.pin_commit[:9]}"
            return obs1_linux.CmdResult(0, ver + "\n", "")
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
                if self.workdir_rc != 0:
                    return obs1_linux.CmdResult(self.workdir_rc, "", "workdir probe failed\n")
                out = self.workdir_stdout if self.workdir_stdout is not None else self.workdir + "\n"
                return obs1_linux.CmdResult(0, out, "")
            if sub == "install":
                self.inv_bytes = self.good_inv
                self.inv_mode = "0o600"
                return obs1_linux.CmdResult(0, "tendcf-install: installed\n", "")
            if sub == "run-once":
                return self._run_cf_agent(via_wrapper=True, is_execd=False)
            if sub == "enable":
                if self.interrupt_on_enable:
                    raise obs1_linux.Interrupted("received signal 15 during enable")
                if self.fail_enable_rc is not None:
                    self.execd_loaded = True
                    self.execd_active = True
                    return obs1_linux.CmdResult(self.fail_enable_rc, "", "enable failed mid-way\n")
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
                self.uninstall_purged_spool = "--purge-spool" in argv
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
        lexists_fn: Any = None,
    ) -> tuple[int, FakeClock]:
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as td:
            os_rel = Path(td) / "os-release"
            os_rel.write_text('NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\n', encoding="utf-8")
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
                    lexists_fn=lexists_fn if lexists_fn is not None else (lambda _p: False),
                )
        return rc, clock

    def test_full_10_scenarios_pass_and_use_root_timeout_wrappers(self) -> None:
        guest = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "obs1.json"
            cg_root = Path(td) / "cgroup"
            cg_dir = cg_root / "system.slice" / "tendcf-execd.service"
            cg_dir.mkdir(parents=True)
            (cg_dir / "cgroup.procs").write_text("9001\n", encoding="ascii")

            orig_run = guest.run_cmd

            def _run_and_clear_cg(argv: list[str], **kw: Any) -> obs1_linux.CmdResult:
                res = orig_run(argv, **kw)
                if any(a.endswith("tendcf-install.sh") for a in argv) and "disable" in argv:
                    (cg_dir / "cgroup.procs").unlink(missing_ok=True)
                return res

            guest.run_cmd = _run_and_clear_cg  # type: ignore[method-assign]
            rc, clock = self._run_fake(guest, out_path=out, reset_workdir=True, cgroup_root=cg_root)
            self.assertEqual(rc, 0)
            self.assertTrue(guest.workdir_reset_called)
            self.assertTrue(guest.uninstalled)
            self.assertTrue(guest.uninstall_purged_spool)
            self.assertIn(65.0, clock.sleeps)
            doc = json.loads(out.read_text(encoding="utf-8"))

        # Every sudo -n call must be wrapped in root-side /usr/bin/timeout --kill-after=10.
        sudo_cmds = [c for c in guest.commands if c[:2] == ["sudo", "-n"]]
        self.assertGreater(len(sudo_cmds), 10)
        for cmd in sudo_cmds:
            self.assertEqual(cmd[2:4], ["/usr/bin/timeout", "--kill-after=10"], cmd)

        self.assertEqual(doc["observation"], "linux-systemd-vm-second-apply-drift-and-unreadable-inventory")
        self.assertTrue(doc["cf_agent_is_pinned_build"])
        self.assertEqual(doc["summary"]["scenarios"], 10)
        self.assertEqual(doc["summary"]["failed"], 0)
        self.assertGreaterEqual(doc["summary"]["checks"], 55)
        self.assertEqual(
            doc["system_cleanup"],
            {"canary_removed": True, "execd_removed": True, "purge_spool": True, "error": None},
        )
        # Pre-observed cgroup.procs keeps drain in cgroup mode even when systemd removes the dir on disable.
        s10 = [s for s in doc["scenarios"] if s["name"] == "tombstone-teardown-and-disable"][0]
        drain_steps = [st for st in s10["steps"] if "drain_observation" in st]
        self.assertEqual(len(drain_steps), 1)
        self.assertEqual(drain_steps[0]["drain_observation"]["mode"], "cgroup")
        self.assertTrue(drain_steps[0]["drain_observation"]["drained"])

    def test_discriminating_negative_guests_fail_expected_checks(self) -> None:
        cases = [
            ("restart_on_unchanged", "no rewrite and no restart"),
            ("no_repair_content_drift", "restored golden unit and restarted in systemd"),
            ("missing_refusal_line", "refuses actuation and leaves drifted unit and process untouched"),
            ("skip_ifelapsed_suppression", "second immediate cf-execd --once is lock-suppressed (drifted unit untouched)"),
            ("leave_unit_after_tombstone", "tombstone removes unit file"),
            ("bad_perms", "unit mode root:root 0o644"),
            ("bad_verify", "systemd-analyze verify passes"),
            ("need_daemon_reload", "no pending daemon-reload after repair"),
        ]
        for mode, expected_check in cases:
            with self.subTest(misbehave=mode):
                guest = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin, misbehave=mode)
                with tempfile.TemporaryDirectory() as td:
                    out = Path(td) / f"{mode}.json"
                    rc, _ = self._run_fake(guest, out_path=out)
                    doc = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(rc, 1)
                self.assertGreaterEqual(doc["summary"]["failed"], 1)
                failed_names = [
                    c["check"] for s in doc["scenarios"] for c in s["checks"] if not c["ok"]
                ]
                self.assertIn(expected_check, failed_names)

        # Unpinned cf-agent version fails the pinned-build check and updates real_components wording.
        guest_unpinned = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, unpinned_version=True
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "unpinned.json"
            rc, _ = self._run_fake(guest_unpinned, out_path=out)
            doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 1)
        self.assertFalse(doc["cf_agent_is_pinned_build"])
        self.assertTrue(any("NOT pinned fork" in item for item in doc["real_components"]))
        failed_names = [c["check"] for s in doc["scenarios"] for c in s["checks"] if not c["ok"]]
        self.assertIn("cf-agent is the pinned fork build", failed_names)

    def test_preexisting_spool_dir_not_purged_on_cleanup(self) -> None:
        guest = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, preexisting_spool=True
        )
        rc, _ = self._run_fake(guest)
        self.assertEqual(rc, 0)
        self.assertTrue(guest.uninstalled)
        self.assertFalse(guest.uninstall_purged_spool)

    def test_execd_outputs_inspectors_fail_closed_on_error_or_malformed_json(self) -> None:
        # Issue #153 item 6 (Opus L2): outputs inspectors must raise StepFail on non-zero exit,
        # invalid JSON, or malformed schema instead of silently returning [] / None.
        host = obs1_linux.LinuxSystemdHost.__new__(obs1_linux.LinuxSystemdHost)
        host.python_bin = "/usr/bin/python3"
        host.outputs_dir = "/var/cfengine/outputs"

        host.run_cmd = lambda *_a, **_k: obs1_linux.CmdResult(1, "", "permission denied")
        with self.assertRaises(obs1_linux.StepFail):
            host._list_execd_outputs()
        with self.assertRaises(obs1_linux.StepFail):
            host._read_new_execd_output([])

        bad_list_outputs = [
            '{"files":[{}]}',
            '{"files":[{"a":1}]}',
            '{"files":[[]]}',
            '{"files":[["a"]]}',
            '{"files":[["a",1]]}',
            '{"files":[["a",1,2,3]]}',
            '{"files":[["",1,2]]}',
            '{"files":[["a.out",true,2]]}',
            '{"files":[["a.out",1,false]]}',
            '{"files":[["a.out",-1,2]]}',
            '{"files":[["a.out",1,-1]]}',
            '{"files":[5]}',
            '{"files":[[5,1,2]]}',
            '{"files":5}',
            "{}",
            "[]",
            "not json",
        ]
        for stdout in bad_list_outputs:
            with self.subTest(list_stdout=stdout):
                host.run_cmd = lambda *_a, _o=stdout, **_k: obs1_linux.CmdResult(0, _o, "")
                with self.assertRaises(obs1_linux.StepFail):
                    host._list_execd_outputs()

        host.run_cmd = lambda *_a, **_k: obs1_linux.CmdResult(
            0, '{"files":[["a.out",1,2],["b.out",2,3]]}', ""
        )
        self.assertEqual(host._list_execd_outputs(), ["a.out", "b.out"])

        bad_read_outputs = [
            "not json",
            "[]",
            "{}",
            '{"newest":5}',
            '{"newest":{}}',
            '{"newest":{"file":"","lines":[],"total_lines":0}}',
            '{"newest":{"file":"a.out","lines":[]}}',
            '{"newest":{"file":"a.out","lines":[],"total_lines":true}}',
            '{"newest":{"file":"a.out","lines":["x"],"total_lines":0}}',
            '{"newest":{"file":"a.out","lines":["x"],"total_lines":5}}',
            json.dumps({"newest": {"file": "a.out", "lines": ["x"] * 81, "total_lines": 81}}),
            '{"newest":{"file":123,"lines":[],"total_lines":0}}',
            '{"newest":{"file":"a.out","lines":"not-a-list","total_lines":0}}',
            '{"newest":{"file":"a.out","lines":[1],"total_lines":1}}',
        ]
        for stdout in bad_read_outputs:
            with self.subTest(read_stdout=stdout):
                host.run_cmd = lambda *_a, _o=stdout, **_k: obs1_linux.CmdResult(0, _o, "")
                with self.assertRaises(obs1_linux.StepFail):
                    host._read_new_execd_output([])

        # Legitimate empty/no-new-output response returns None (real cf-execd unlinks empty outputs).
        host.run_cmd = lambda *_a, **_k: obs1_linux.CmdResult(0, '{"newest":null}', "")
        self.assertIsNone(host._read_new_execd_output([]))

        host.run_cmd = lambda *_a, **_k: obs1_linux.CmdResult(
            0, '{"newest":{"file":"cf_1","lines":["ok"],"total_lines":1}}', ""
        )
        self.assertEqual(
            host._read_new_execd_output([]),
            {"file": "cf_1", "lines": ["ok"], "total_lines": 1},
        )
        truncated = {"file": "cf_2", "lines": ["ln"] * 80, "total_lines": 120}
        host.run_cmd = lambda *_a, **_k: obs1_linux.CmdResult(0, json.dumps({"newest": truncated}), "")
        self.assertEqual(host._read_new_execd_output([]), truncated)

    def test_execd_no_output_file_branch_records_execd_output_kept_false(self) -> None:
        # Issue #153 item 6: real cf-execd unlinks empty output files when cf-agent emits zero
        # output; verify the harness passes cleanly and records explicit execd_output_kept: False.
        guest = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, suppress_execd_outputs=True
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "obs1-no-execd-out.json"
            rc, _ = self._run_fake(guest, out_path=out)
            doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 0)
        self.assertEqual(doc["summary"]["failed"], 0)
        s9 = next(s for s in doc["scenarios"] if s["name"] == "scheduled-cf-execd-once-and-ifelapsed")
        execd_reports = [
            st["agent_report"]
            for st in s9["steps"]
            if "agent_report" in st and "execd_output_kept" in st["agent_report"]
        ]
        self.assertEqual(len(execd_reports), 3)
        for rep in execd_reports:
            self.assertIs(rep["execd_output_kept"], False)
            self.assertIsNone(rep["execd_output_file"])
            self.assertEqual(rep["execd_output_lines"], [])
        ifelapsed_step = next(st for st in s9["steps"] if st["step"] == "ifelapsed observation")
        self.assertIs(ifelapsed_step["execd_output_kept"], False)

        # Contrast: when cf-execd keeps output files for repairing runs (1st and 3rd),
        # execd_output_kept is True on those runs and False on the lock-suppressed 2nd run.
        guest_with_out = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin)
        with tempfile.TemporaryDirectory() as td:
            out2 = Path(td) / "obs1-with-execd-out.json"
            rc2, _ = self._run_fake(guest_with_out, out_path=out2)
            doc2 = json.loads(out2.read_text(encoding="utf-8"))
        self.assertEqual(rc2, 0)
        s9_2 = next(s for s in doc2["scenarios"] if s["name"] == "scheduled-cf-execd-once-and-ifelapsed")
        kept_flags = [
            st["agent_report"]["execd_output_kept"]
            for st in s9_2["steps"]
            if "agent_report" in st and "execd_output_kept" in st["agent_report"]
        ]
        self.assertEqual(kept_flags, [True, False, True])

    def test_detect_reload_variants(self) -> None:
        a = {"active_state": "active", "main_pid": 100, "invocation_id": "id1", "exec_main_start_monotonic": 500}
        self.assertTrue(obs1_linux.detect_reload(None, a))
        self.assertTrue(obs1_linux.detect_reload({"active_state": "inactive"}, a))
        self.assertFalse(obs1_linux.detect_reload(a, dict(a)))
        self.assertTrue(obs1_linux.detect_reload(a, {**a, "invocation_id": "id2"}))
        self.assertTrue(obs1_linux.detect_reload(a, {**a, "main_pid": 101}))
        self.assertTrue(obs1_linux.detect_reload(a, {**a, "exec_main_start_monotonic": 600}))
        self.assertFalse(obs1_linux.detect_reload(a, {**a, "active_state": "inactive"}))

    def test_default_runner_handles_permission_error_on_timeout_without_unbounded_wait(self) -> None:
        class FakeHungRootPopen:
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

        created: list[FakeHungRootPopen] = []

        def _factory(*a: Any, **kw: Any) -> FakeHungRootPopen:
            p = FakeHungRootPopen(*a, **kw)
            created.append(p)
            return p

        with self.assertRaises(obs1_linux.StepFail) as cm:
            obs1_linux.default_runner(["sudo", "-n", "sleep", "999"], timeout=5, popen_cls=_factory)
        self.assertIn("cannot signal privileged child", str(cm.exception))
        self.assertEqual(len(created), 1)
        self.assertFalse(created[0].wait_called)
        self.assertTrue(created[0].stdout.closed)

    def test_default_runner_interrupt_permission_error_closes_pipes_and_bounds_wait(self) -> None:
        # Issue #153 N2: when SIGINT/SIGTERM interrupts a root-wrapped child and proc.kill()
        # raises PermissionError, close pipes first and wait boundedly before re-raising.
        class FakeInterruptedRootPopen:
            def __init__(
                self,
                *,
                wait_times_out: bool,
                pipes_closed_before_wait: list[bool],
                wait_timeouts: list[Any],
            ) -> None:
                self.returncode = None
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO()
                self.stderr = io.BytesIO()
                self._wait_times_out = wait_times_out
                self._pipes_closed_before_wait = pipes_closed_before_wait
                self._wait_timeouts = wait_timeouts

            def communicate(self, input: Any = None, timeout: Any = None) -> tuple[bytes, bytes]:
                del input, timeout
                raise obs1_linux.Interrupted("received signal 15")

            def kill(self) -> None:
                raise PermissionError(1, "Operation not permitted")

            def wait(self, timeout: Any = None) -> int:
                self._pipes_closed_before_wait.append(
                    self.stdin.closed and self.stdout.closed and self.stderr.closed
                )
                self._wait_timeouts.append(timeout)
                if self._wait_times_out:
                    raise subprocess.TimeoutExpired(["sudo", "-n", "sleep", "999"], timeout or 0)
                return 0

        for wait_times_out in (False, True):
            with self.subTest(wait_times_out=wait_times_out):
                pipes_closed_before_wait: list[bool] = []
                wait_timeouts: list[Any] = []

                def _make_proc(
                    *_a: Any,
                    _wto: bool = wait_times_out,
                    _closed: list[bool] = pipes_closed_before_wait,
                    _timeouts: list[Any] = wait_timeouts,
                    **_kw: Any,
                ) -> FakeInterruptedRootPopen:
                    return FakeInterruptedRootPopen(
                        wait_times_out=_wto,
                        pipes_closed_before_wait=_closed,
                        wait_timeouts=_timeouts,
                    )

                with self.assertRaises(obs1_linux.Interrupted):
                    obs1_linux.default_runner(
                        ["sudo", "-n", "sleep", "999"],
                        input_bytes=b"payload",
                        timeout=30,
                        popen_cls=_make_proc,
                        interrupt_wait_s=0.25,
                    )
                self.assertEqual(pipes_closed_before_wait, [True])
                self.assertEqual(wait_timeouts, [0.25])

    def test_preflight_fails_closed_on_workdir_error_or_empty_output(self) -> None:
        # Issue #153 N1: non-zero or empty `tendcf-install.sh workdir` must fail closed instead
        # of silently skipping the non-canary host_specific.json preflight check.
        for label, kw, expected_msg in (
            ("nonzero_rc", {"workdir_rc": 1}, "preflight workdir query failed"),
            ("empty_stdout", {"workdir_stdout": "   \n"}, "empty output"),
        ):
            with self.subTest(case=label):
                guest = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin, **kw)
                with self.assertRaises(obs1_linux.StepFail) as cm:
                    self._run_fake(guest)
                self.assertIn(expected_msg, str(cm.exception))
                # Zero mutating commands (install/data/rm/chmod) may have been invoked.
                for cmd in guest.commands:
                    self.assertNotIn("/bin/rm", cmd)
                    self.assertNotIn("/bin/chmod", cmd)
                    if any(a.endswith("tendcf-install.sh") for a in cmd):
                        idx = next(i for i, a in enumerate(cmd) if a.endswith("tendcf-install.sh"))
                        self.assertEqual(cmd[idx + 1], "workdir")

    def test_cleanup_resets_failed_canary_unit_and_tolerates_nonzero_reset_failed(self) -> None:
        # Issue #153 N4: a unit left in ActiveState=failed remains LoadState=loaded across
        # unit removal and daemon-reload unless `systemctl reset-failed` runs after `stop`.
        guest_failed = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, canary_failed=True
        )
        guest_failed.unit_bytes = self.golden
        res = obs1_linux._cleanup_system_state(
            str(obs1_linux.LINUX_INSTALLER), guest_failed.run_cmd
        )
        self.assertTrue(res["canary_removed"])
        self.assertTrue(res["execd_removed"])
        self.assertIsNone(res["error"])

        # Verify ordering: stop -> reset-failed -> daemon-reload
        systemctl_ops = [
            cmd[cmd.index("/usr/bin/systemctl") + 1]
            for cmd in guest_failed.commands
            if "/usr/bin/systemctl" in cmd
        ]
        self.assertIn("stop", systemctl_ops)
        self.assertIn("reset-failed", systemctl_ops)
        self.assertIn("daemon-reload", systemctl_ops)
        self.assertLess(systemctl_ops.index("stop"), systemctl_ops.index("reset-failed"))
        self.assertLess(systemctl_ops.index("reset-failed"), systemctl_ops.index("daemon-reload"))

        # Best-effort: non-zero exit from reset-failed on an already-absent unit is not an error.
        guest_absent = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, canary_failed=False, reset_failed_rc=5
        )
        res_absent = obs1_linux._cleanup_system_state(
            str(obs1_linux.LINUX_INSTALLER), guest_absent.run_cmd
        )
        self.assertTrue(res_absent["canary_removed"])
        self.assertIsNone(res_absent["error"])

        # Persistently failed unit (reset-failed fails and fails to clear ActiveState=failed):
        # final read-only observer still catches LoadState=loaded / ActiveState=failed.
        guest_stuck_failed = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, canary_failed=True, reset_failed_rc=1
        )
        guest_stuck_failed.unit_bytes = self.golden
        res_stuck = obs1_linux._cleanup_system_state(
            str(obs1_linux.LINUX_INSTALLER), guest_stuck_failed.run_cmd
        )
        self.assertFalse(res_stuck["canary_removed"])
        self.assertTrue(res_stuck["execd_removed"])

        # Outer timeout (StepFail) or launch OSError on optional reset-failed must NOT skip
        # disable, rm, daemon-reload, or the strict final observer.
        for injected_exc in (
            obs1_linux.StepFail("command timed out after 60s: systemctl reset-failed"),
            OSError("exec failed"),
        ):
            with self.subTest(reset_exc=type(injected_exc).__name__):
                guest_to = FakeLinuxSystemdGuest(
                    self.golden, self.good_inv, self.pin, canary_failed=False
                )
                guest_to.unit_bytes = self.golden
                orig_to_run = guest_to.run_cmd

                def _raise_on_reset(
                    argv: list[str],
                    _orig: Any = orig_to_run,
                    _exc: BaseException = injected_exc,
                    **kw: Any,
                ) -> obs1_linux.CmdResult:
                    if "/usr/bin/systemctl" in argv and "reset-failed" in argv:
                        raise _exc
                    return _orig(argv, **kw)

                res_to = obs1_linux._cleanup_system_state(
                    str(obs1_linux.LINUX_INSTALLER), _raise_on_reset
                )
                self.assertTrue(res_to["canary_removed"])
                self.assertTrue(res_to["execd_removed"])
                self.assertIsNone(res_to["error"])
                self.assertIsNone(guest_to.unit_bytes)
                ops_to = [
                    cmd[cmd.index("/usr/bin/systemctl") + 1]
                    for cmd in guest_to.commands
                    if "/usr/bin/systemctl" in cmd
                ]
                self.assertIn("disable", ops_to)
                self.assertIn("daemon-reload", ops_to)

    def test_interrupt_or_failure_during_enable_still_drains_execd_in_cleanup(self) -> None:
        # Issue #153 item 5 (Codex P2): execd_enabled_during_run must be armed BEFORE calling
        # `tendcf-install.sh enable` so interrupt or mid-enable failure still drains cf-agent.
        guest_int = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, interrupt_on_enable=True
        )
        with self.assertRaises(obs1_linux.Interrupted):
            self._run_fake(guest_int)
        self.assertTrue(guest_int.uninstalled)
        uninstall_idx = next(
            i for i, cmd in enumerate(guest_int.commands) if "uninstall" in cmd
        )
        post_uninstall_cmds = guest_int.commands[uninstall_idx + 1 :]
        self.assertTrue(
            any("/usr/bin/ps" in cmd for cmd in post_uninstall_cmds),
            "expected cleanup to drain execd after interrupt during enable",
        )

        # Mid-enable non-zero exit followed by disable failure keeps drain armed for cleanup.
        guest_fail = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, fail_enable_rc=1
        )
        orig_run = guest_fail.run_cmd

        def _fail_disable_too(argv: list[str], **kw: Any) -> obs1_linux.CmdResult:
            if any(a.endswith("tendcf-install.sh") for a in argv) and "disable" in argv:
                return obs1_linux.CmdResult(1, "", "disable failed\n")
            return orig_run(argv, **kw)

        guest_fail.run_cmd = _fail_disable_too  # type: ignore[method-assign]
        rc, _ = self._run_fake(guest_fail)
        self.assertEqual(rc, 1)
        uninstall_idx2 = next(
            i for i, cmd in enumerate(guest_fail.commands) if "uninstall" in cmd
        )
        post_uninstall_cmds2 = guest_fail.commands[uninstall_idx2 + 1 :]
        self.assertTrue(
            any("/usr/bin/ps" in cmd for cmd in post_uninstall_cmds2),
            "expected cleanup to drain execd after failed enable/disable",
        )

        # Isolate disable rc=0 + drained=False: cleanup must still run a second drain after uninstall.
        guest_undrained = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin)
        drain_calls: list[int] = []

        def _fake_drain(*_a: Any, **_kw: Any) -> dict[str, Any]:
            drain_calls.append(1)
            if len(drain_calls) == 1:
                return {"drained": False, "error": "timed out waiting for cf-agent"}
            return {"drained": True, "error": None}

        with mock.patch.object(obs1_linux, "wait_execd_drained", side_effect=_fake_drain):
            rc3, _ = self._run_fake(guest_undrained)
        self.assertEqual(rc3, 1)
        self.assertEqual(len(drain_calls), 2)

        # Contrast: when disable exits 0 AND wait_execd_drained returns drained=True, cleanup must
        # NOT run a redundant post-uninstall drain.
        guest_clean = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin)
        clean_drain_calls: list[int] = []

        def _clean_drain(*_a: Any, **_kw: Any) -> dict[str, Any]:
            clean_drain_calls.append(1)
            return {"drained": True, "error": None}

        with mock.patch.object(obs1_linux, "wait_execd_drained", side_effect=_clean_drain):
            rc4, _ = self._run_fake(guest_clean)
        self.assertEqual(rc4, 0)
        self.assertEqual(len(clean_drain_calls), 1)

    def test_wait_execd_drained_cgroup_and_ps_fallback(self) -> None:
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as td:
            cg_root = Path(td)
            cg_dir = cg_root / "system.slice" / "tendcf-execd.service"
            cg_dir.mkdir(parents=True)
            procs = cg_dir / "cgroup.procs"
            procs.write_text("1234\n", encoding="ascii")

            pre_ok, pre_pids = obs1_linux.snapshot_cgroup_pids(
                "/system.slice/tendcf-execd.service", cgroup_root=cg_root
            )
            self.assertTrue(pre_ok)
            self.assertEqual(pre_pids, [1234])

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
                cg_pre_observed=pre_ok,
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
        mutating_subs = ("install", "data", "run-once", "enable", "disable", "uninstall")
        calls: list[list[str]] = []

        def assert_no_mutations(recorded: list[list[str]]) -> None:
            for c in recorded:
                for tok in ("/bin/rm", "/bin/chmod"):
                    self.assertNotIn(tok, c)
                if any(a.endswith("tendcf-install.sh") for a in c):
                    idx = next(i for i, a in enumerate(c) if a.endswith("tendcf-install.sh"))
                    self.assertNotIn(c[idx + 1], mutating_subs, c)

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

        # Existing canary unit, shipper unit, or tripwire rules refused before install
        for existing_path in (
            obs1_linux.CANARY_UNIT_PATH,
            obs1_linux.SHIPPER_TIMER_PATH,
            obs1_linux.AUDITD_RULES_PATH,
            obs1_linux.AIDE_RULES_PATH,
        ):
            calls.clear()
            with self.assertRaises(obs1_linux.Refusal):
                obs1_linux.run_linux_vm_observation(
                    allow_system_mutation=True,
                    run_cmd=spy,
                    require_prefix_fs=False,
                    lexists_fn=lambda p, target=existing_path: p == target,
                )
            assert_no_mutations(calls)

        # Existing loaded unit in systemd refused with zero mutating calls
        loaded_calls: list[list[str]] = []

        def loaded_spy(argv: list[str], **_kw: Any) -> obs1_linux.CmdResult:
            loaded_calls.append(argv)
            return obs1_linux.CmdResult(0, "loaded\n", "")

        with self.assertRaises(obs1_linux.Refusal):
            obs1_linux.run_linux_vm_observation(
                allow_system_mutation=True,
                run_cmd=loaded_spy,
                require_prefix_fs=False,
                lexists_fn=lambda _p: False,
            )
        assert_no_mutations(loaded_calls)

        # Existing non-canary host_specific.json refused with zero mutating calls
        guest_custom = FakeLinuxSystemdGuest(
            self.golden,
            self.good_inv,
            self.pin,
            preexisting_inv_bytes=b'{"vars":{"tendcf_service":{"custom.service":{"state":"absent"}}}}',
        )
        with self.assertRaises(obs1_linux.Refusal):
            self._run_fake(guest_custom)
        assert_no_mutations(guest_custom.commands)

        # Existing audit.jsonl refused with zero mutating calls
        guest_audit = FakeLinuxSystemdGuest(
            self.golden,
            self.good_inv,
            self.pin,
            preexisting_spool=True,
            preexisting_audit_log=True,
        )
        with self.assertRaises(obs1_linux.Refusal):
            self._run_fake(guest_audit)
        assert_no_mutations(guest_audit.commands)

    def test_bad_workdir_and_golden_mismatch_rejected(self) -> None:
        for bad_wd in ("/opt/tendcf", "/opt/tendcf/bin", "/opt/tendcf//var/libntech", "/opt/tendcf/var/../bin"):
            with self.subTest(bad_wd=bad_wd):
                with self.assertRaises(obs1_linux.StepFail):
                    obs1_linux._validate_workdir(bad_wd)

        guest_bad_wd = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, bad_workdir="/opt/tendcf/bin"
        )
        with self.assertRaises(obs1_linux.StepFail):
            self._run_fake(guest_bad_wd, reset_workdir=True)
        self.assertFalse(guest_bad_wd.workdir_reset_called)

        bad_inv = self.good_inv.replace(b'"infinity"', b'"3600"')
        with self.assertRaises(obs1_linux.StepFail):
            obs1_linux._expected_golden_unit_bytes(bad_inv)

    def test_cleanup_and_interrupt_handling(self) -> None:
        # Mid-run failure still cleans up
        guest = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, abort_on_apply_index=2
        )
        rc, _ = self._run_fake(guest)
        self.assertEqual(rc, 1)
        self.assertTrue(guest.uninstalled)

        # Cleanup failure surfaces in system_cleanup and returns 1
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

        # Interrupted signal during scenarios runs cleanup AND re-raises Interrupted (main exits 130)
        guest_int = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, interrupt_on_apply_index=2
        )
        with self.assertRaises(obs1_linux.Interrupted):
            self._run_fake(guest_int)
        self.assertTrue(guest_int.uninstalled)

    def test_observe_script_parses_real_unit_file_and_systemctl_show(self) -> None:
        # Execute LINUX_OBSERVE_PY in-process with a real temp unit file & mocked subprocess.run.
        with tempfile.TemporaryDirectory() as td:
            unit_p = Path(td) / obs1_linux.CANARY_UNIT
            inv_p = Path(td) / "host_specific.json"
            unit_p.write_bytes(self.golden)
            inv_p.write_bytes(self.good_inv)
            os.chmod(unit_p, 0o644)
            os.chmod(inv_p, 0o600)

            def fake_subproc_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[0] == "/usr/bin/systemctl":
                    unit = cmd[-1]
                    if unit == obs1_linux.CANARY_UNIT:
                        out = (
                            "LoadState=loaded\n"
                            "ActiveState=active\n"
                            "SubState=running\n"
                            "Result=success\n"
                            "UnitFileState=enabled\n"
                            "MainPID=4321\n"
                            "ExecMainPID=4321\n"
                            "ExecMainStartTimestampMonotonic=987654\n"
                            "InvocationID=abcdef0123456789\n"
                            "User=nobody\n"
                            "Restart=on-failure\n"
                            f"FragmentPath={unit_p}\n"
                            "NeedDaemonReload=no\n"
                            "ControlGroup=/system.slice/tendcf.canary.service\n"
                        )
                    else:
                        out = (
                            "LoadState=not-found\n"
                            "ActiveState=inactive\n"
                            "SubState=dead\n"
                            "Result=success\n"
                            "UnitFileState=\n"
                            "MainPID=0\n"
                            "ExecMainPID=0\n"
                            "ExecMainStartTimestampMonotonic=0\n"
                            "InvocationID=\n"
                            "User=\n"
                            "Restart=\n"
                            "FragmentPath=\n"
                            "NeedDaemonReload=no\n"
                            "ControlGroup=\n"
                        )
                    return subprocess.CompletedProcess(cmd, 0, out, "")
                if cmd[0] == "/usr/bin/systemd-analyze":
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                raise AssertionError(f"unexpected subprocess.run: {cmd!r}")

            buf = io.StringIO()
            ns: dict[str, Any] = {}
            with (
                mock.patch.object(sys, "argv", ["observe", str(unit_p), str(inv_p), obs1_linux.CANARY_UNIT, obs1_linux.EXECD_UNIT]),
                mock.patch.object(subprocess, "run", side_effect=fake_subproc_run),
                mock.patch.object(os, "access", return_value=True),
                contextlib.redirect_stdout(buf),
            ):
                exec(compile(obs1_linux.LINUX_OBSERVE_PY, "LINUX_OBSERVE_PY", "exec"), ns)
            parsed = json.loads(buf.getvalue())

        self.assertEqual(parsed["systemd"]["main_pid"], 4321)
        self.assertEqual(parsed["systemd"]["invocation_id"], "abcdef0123456789")
        self.assertEqual(parsed["systemd"]["result"], "success")
        self.assertEqual(parsed["execd"]["load_state"], "not-found")
        self.assertIsNone(parsed["execd"]["main_pid"])
        self.assertTrue(parsed["systemd_analyze_verify_ok"])
        u_res = parsed["resources"][obs1_linux.CANARY_UNIT]
        self.assertEqual(u_res["sha256"], hashlib.sha256(self.golden).hexdigest())
        self.assertEqual(u_res["unit"]["Service"]["User"], "nobody")
        self.assertEqual(u_res["unit"]["Service"]["ExecStart"], '"/usr/bin/sleep" "infinity"')
        self.assertEqual(u_res["unit"]["Install"]["WantedBy"], "multi-user.target")

    def test_main_skips_on_non_linux_or_without_systemd(self) -> None:
        with (
            mock.patch.object(obs1_linux.lib, "refuse_root"),
            mock.patch.object(obs1_linux.platform, "system", return_value="Darwin"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(obs1_linux.main([]), 3)

    def test_embedded_scripts_compile_cleanly(self) -> None:
        compile(obs1_linux.LINUX_PREFLIGHT_PY, "LINUX_PREFLIGHT_PY", "exec")
        compile(obs1_linux.LINUX_OBSERVE_PY, "LINUX_OBSERVE_PY", "exec")
        compile(obs1_linux.LINUX_EXECD_OUTPUTS_PY, "LINUX_EXECD_OUTPUTS_PY", "exec")
        compile(obs1_linux.LINUX_DRIFT_UNIT_PY, "LINUX_DRIFT_UNIT_PY", "exec")
        compile(obs1_linux.LINUX_WRITE_INV_PY, "LINUX_WRITE_INV_PY", "exec")

    def test_pre_scenario_reset_failed_runs_before_all_ten_scenarios(self) -> None:
        # Scenario 1 runs before tendcf.canary.service is loaded, so FakeLinuxSystemdGuest
        # returns exit 5 on call 1 and 0 on calls 2..10; best_effort=True must be active
        # across all 10 scenarios (including Scenarios 7 and 9).
        guest = FakeLinuxSystemdGuest(self.golden, self.good_inv, self.pin)
        guest.inv_bytes = self.good_inv
        clock = FakeClock()
        rec = obs1_linux.lib.Recorder("test-obs1", [], {"environment_class": "unit-test"})
        host = obs1_linux.LinuxSystemdHost(
            rec,
            prefix=obs1_linux.DEFAULT_PREFIX,
            installer=str(obs1_linux.LINUX_INSTALLER),
            workdir="/opt/tendcf/var/libntech",
            golden_unit_bytes=self.golden,
            good_inventory_bytes=self.good_inv,
            absent_inventory_path=str(obs1_linux.LINUX_CANARY_DIR / "host_specific-absent.json"),
            cf_agent_is_pinned=True,
            ifelapsed_wait_s=0.0,
            drain_timeout_s=5.0,
            run_cmd=guest.run_cmd,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
            cgroup_root=Path("/nonexistent-cg-root"),
        )
        obs1_linux.scenarios(rec, host)
        self.assertEqual(len(rec.doc["scenarios"]), 10)
        self.assertEqual(guest.reset_failed_calls, 10)
        self.assertEqual(
            sum(1 for sc in rec.doc["scenarios"] for c in sc["checks"] if not c["ok"]), 0
        )

        for idx, sc in enumerate(rec.doc["scenarios"], start=1):
            with self.subTest(scenario=sc["name"]):
                first_step = sc["steps"][0]
                self.assertIn("reset systemd start-limit counter", first_step["step"])
                self.assertIs(first_step["best_effort"], True)
                self.assertEqual(first_step["exit_status"], 5 if idx == 1 else 0)

        # Even if systemctl reset-failed returns non-zero (rc=5) before Scenarios 7 and 9,
        # all 10 scenarios must still execute without raising StepFail.
        guest_rc5 = FakeLinuxSystemdGuest(
            self.golden, self.good_inv, self.pin, reset_failed_rc=5
        )
        guest_rc5.inv_bytes = self.good_inv
        rec_rc5 = obs1_linux.lib.Recorder("test-obs1-rc5", [], {"environment_class": "unit-test"})
        host_rc5 = obs1_linux.LinuxSystemdHost(
            rec_rc5,
            prefix=obs1_linux.DEFAULT_PREFIX,
            installer=str(obs1_linux.LINUX_INSTALLER),
            workdir="/opt/tendcf/var/libntech",
            golden_unit_bytes=self.golden,
            good_inventory_bytes=self.good_inv,
            absent_inventory_path=str(obs1_linux.LINUX_CANARY_DIR / "host_specific-absent.json"),
            cf_agent_is_pinned=True,
            ifelapsed_wait_s=0.0,
            drain_timeout_s=5.0,
            run_cmd=guest_rc5.run_cmd,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
            cgroup_root=Path("/nonexistent-cg-root"),
        )
        obs1_linux.scenarios(rec_rc5, host_rc5)
        self.assertEqual(len(rec_rc5.doc["scenarios"]), 10)
        self.assertEqual(guest_rc5.reset_failed_calls, 10)

    def test_reset_start_limit_best_effort_vs_strict_and_interrupt(self) -> None:
        rec = obs1_linux.lib.Recorder("test-reset", [], {"environment_class": "unit-test"})
        rec.scenario("s1", "unit-test")

        def _raise_step_fail(_argv: list[str], **_kw: Any) -> obs1_linux.CmdResult:
            raise obs1_linux.StepFail("timeout")

        host = obs1_linux.LinuxSystemdHost(
            rec,
            prefix=obs1_linux.DEFAULT_PREFIX,
            installer=str(obs1_linux.LINUX_INSTALLER),
            workdir="/opt/tendcf/var/libntech",
            golden_unit_bytes=self.golden,
            good_inventory_bytes=self.good_inv,
            absent_inventory_path=str(obs1_linux.LINUX_CANARY_DIR / "host_specific-absent.json"),
            cf_agent_is_pinned=True,
            run_cmd=_raise_step_fail,
        )
        host.reset_start_limit(best_effort=True)
        self.assertIn("StepFail", rec.doc["scenarios"][0]["steps"][-1]["error"])
        with self.assertRaises(obs1_linux.StepFail):
            host.reset_start_limit(best_effort=False)

        def _raise_interrupted(_argv: list[str], **_kw: Any) -> obs1_linux.CmdResult:
            raise obs1_linux.Interrupted("sigint")

        host.run_cmd = _raise_interrupted
        with self.assertRaises(obs1_linux.Interrupted):
            host.reset_start_limit(best_effort=True)


if __name__ == "__main__":
    unittest.main()

