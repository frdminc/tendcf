#!/usr/bin/env python3
"""Disposable Linux systemd root VM Observation 1: apply, drift, blind inventory, and cf-execd.

Linux systemd counterpart to `tests/evidence/device/vm_obs1_apply_drift.py` (issue #137).
Runs on a disposable Linux host booted by real `systemd` (PID 1) with the pinned CFEngine
fork build installed at root-owned `/opt/tendcf` and passwordless `sudo -n` (for example,
the GitHub Actions `ubuntu-24.04` VM job in `.github/workflows/linux.yml`).

REAL:
  - Disposable Linux VM booted by real `systemd` (PID 1), `root` execution via `sudo -n`
  - Pinned CFEngine fork (`overlay/fork.json`) installed at root-owned `/opt/tendcf`
  - `deploy/linux/tendcf-install.sh`, `policy/tendcf_services.cf` (`tendcf_services` bundle)
  - Real `/usr/bin/systemctl`, `/usr/bin/systemd-analyze`, `/etc/systemd/system/tendcf.canary.service`
  - Real `/opt/tendcf/bin/cf-execd --once` (scheduled execution without `-K`) and `tendcf-execd.service`
  - Independent pure-stdlib read-only observer subprocess (imports nothing from `tendcf`)

Refuses to run unless `--allow-system-mutation` is passed, and refuses if any existing
tendcf service units, shipper units, tripwire rules, audit spool log, or non-canary CMDB
data exist before start.

Usage (on a disposable Linux systemd VM):

    python3 -I -B tests/evidence/device/linux_vm_obs1_apply_drift.py \
        --allow-system-mutation \
        --out tests/evidence/device/records/<date>-linux-systemd-vm/obs1.json
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import os
import platform
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
LINUX_DEPLOY_DIR = REPO / "deploy" / "linux"
LINUX_INSTALLER = LINUX_DEPLOY_DIR / "tendcf-install.sh"
LINUX_CANARY_DIR = LINUX_DEPLOY_DIR / "canary"
POLICY_DIR = REPO / "policy"
PROJECTOR_SCRIPT = REPO / "tools" / "projector.py"
AUDIT_LOG_SCRIPT = REPO / "tools" / "audit_log.py"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lib  # noqa: E402

DEFAULT_PREFIX = "/opt/tendcf"
CANARY_UNIT = "tendcf.canary.service"
CANARY_UNIT_PATH = f"/etc/systemd/system/{CANARY_UNIT}"
EXECD_UNIT = "tendcf-execd.service"
EXECD_UNIT_PATH = f"/etc/systemd/system/{EXECD_UNIT}"
SHIPPER_SERVICE_UNIT = "tendcf-audit-shipper.service"
SHIPPER_SERVICE_PATH = f"/etc/systemd/system/{SHIPPER_SERVICE_UNIT}"
SHIPPER_TIMER_UNIT = "tendcf-audit-shipper.timer"
SHIPPER_TIMER_PATH = f"/etc/systemd/system/{SHIPPER_TIMER_UNIT}"
AUDITD_RULES_PATH = "/etc/audit/rules.d/99-tendcf-tripwire.rules"
AIDE_RULES_PATH = "/etc/aide/aide.conf.d/99-tendcf-tripwire"
AUDIT_SPOOL_DIR = f"{DEFAULT_PREFIX}/var/audit-spool"
AUDIT_SPOOL_LOG = f"{AUDIT_SPOOL_DIR}/audit.jsonl"

REFUSAL = "CMDB cross-check failed: refusing to actuate anything"
SERVICE_PROBLEM = re.compile(
    r"tendcf: service .*(failed|refused|skipped|deferred)"
    r"|service actuation refused"
    r"|error: Finished command related to promiser"
    r"|error: Method 'tendcf_services_apply' failed"
)
PREFIX_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
WORKDIR_RE = re.compile(r"^/opt/tendcf/var/[A-Za-z0-9._/-]+$")

GOLDEN_CANARY_UNIT_BYTES = (
    b"# Managed by tendcf; edits are overwritten on the next agent run.\n"
    b"[Unit]\n"
    b"Description=tendcf service tendcf.canary.service\n"
    b"\n"
    b"[Service]\n"
    b"Type=simple\n"
    b"User=nobody\n"
    b"WorkingDirectory=/\n"
    b"Restart=on-failure\n"
    b'ExecStart="/usr/bin/sleep" "infinity" \n'
    b"\n"
    b"[Install]\n"
    b"WantedBy=multi-user.target\n"
)


class Refusal(RuntimeError):
    """Pre-flight refusal before mutating system state (exit 2)."""


class StepFail(RuntimeError):
    """Unexpected harness or system command failure during observation (exit 1)."""


class Interrupted(RuntimeError):
    """Received SIGINT or SIGTERM during observation (exit 130)."""


@dataclasses.dataclass(frozen=True)
class CmdResult:
    rc: int
    stdout: str
    stderr: str


def clip(text: str, limit: int = 300) -> str:
    s = text.strip()
    return s if len(s) <= limit else s[:limit] + "..."


def _sha256_file_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_workdir(workdir: str) -> str:
    """Validate installer-reported workdir strictly under /opt/tendcf/var/ with canonical path."""
    if (
        not WORKDIR_RE.fullmatch(workdir)
        or ".." in workdir.split("/")
        or os.path.normpath(workdir) != workdir
    ):
        raise StepFail(f"bad workdir from installer: {workdir!r}")
    return workdir


def sudo_argv(argv: list[str], *, timeout: int) -> list[str]:
    """Wrap a privileged command in root-side `/usr/bin/timeout --kill-after=10` so hangs die cleanly."""
    return ["sudo", "-n", "/usr/bin/timeout", "--kill-after=10", str(int(timeout)), *argv]


def _parse_os_release(text: str) -> str:
    pretty = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("PRETTY_NAME="):
            val = line.split("=", 1)[1].strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            pretty = val
            break
    return pretty or "Linux"


def _expected_golden_unit_bytes(canary_inv_bytes: bytes) -> bytes:
    """Validate canary inventory matches the expected golden unit bytes."""
    doc = json.loads(canary_inv_bytes.decode("utf-8"))
    svc = doc["vars"]["tendcf_service"][CANARY_UNIT]
    cmd = " ".join(f'"{arg}"' for arg in svc["command"]) + " "
    rendered = (
        "# Managed by tendcf; edits are overwritten on the next agent run.\n"
        "[Unit]\n"
        f"Description=tendcf service {CANARY_UNIT}\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={svc['run_as']}\n"
        f"WorkingDirectory={svc['working_dir']}\n"
        f"Restart={svc['unit']['systemd']['restart']}\n"
        f"ExecStart={cmd}\n"
        "\n"
        "[Install]\n"
        f"WantedBy={svc['unit']['systemd']['wanted_by']}\n"
    ).encode("utf-8")
    if rendered != GOLDEN_CANARY_UNIT_BYTES:
        raise StepFail(
            "canary host_specific.json does not match expected GOLDEN_CANARY_UNIT_BYTES"
        )
    return rendered


# Pure-stdlib read-only preflight inspector run as root (checks mode-0600 existing host_specific.json
# and root-only audit spool without mutating anything).
LINUX_PREFLIGHT_PY = r"""
import hashlib, json, os, sys

paths = sys.argv[1:]
out = {}
for p in paths:
    if not os.path.lexists(p):
        out[p] = {"exists": False}
        continue
    info = {"exists": True, "is_file": os.path.isfile(p) and not os.path.islink(p)}
    if info["is_file"]:
        with open(p, "rb") as fh:
            info["sha256"] = hashlib.sha256(fh.read()).hexdigest()
    out[p] = info
sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
"""

# Pure-stdlib read-only observer run in a separate subprocess as root.
# Imports nothing from tendcf and mutates nothing on the system.
LINUX_OBSERVE_PY = r"""
import hashlib, json, os, stat, subprocess, sys

unit_path, inv_path, canary_unit, execd_unit = sys.argv[1:5]

def parse_unit_file(text):
    sections = {}
    current = None
    for raw in text.splitlines():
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
        if p.endswith(".service"):
            try:
                out["unit"] = parse_unit_file(data.decode("utf-8"))
            except Exception as exc:
                out["unit_parse_error"] = type(exc).__name__
    return out

def obs_systemd(unit, include_proc_user=False):
    props = [
        "LoadState",
        "ActiveState",
        "SubState",
        "Result",
        "UnitFileState",
        "MainPID",
        "ExecMainPID",
        "ExecMainStartTimestampMonotonic",
        "InvocationID",
        "User",
        "Restart",
        "FragmentPath",
        "NeedDaemonReload",
        "ControlGroup",
    ]
    cmd = ["/usr/bin/systemctl", "show", "--no-pager"]
    for prop in props:
        cmd.extend(["-p", prop])
    cmd.extend(["--", unit])
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        combined = (r.stderr or "") + "\n" + (r.stdout or "")
        sys.stderr.write(
            f"unexpected systemctl show {unit} failure (rc={r.returncode}): {combined.strip()[:240]}\n"
        )
        sys.exit(2)
    raw = {}
    for line in r.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            raw[k] = v

    def opt_str(key):
        val = raw.get(key, "")
        return val if val else None

    def opt_pos_int(key):
        val = raw.get(key, "")
        if val.isdigit():
            n = int(val)
            return n if n > 0 else None
        return None

    info = {
        "rc": r.returncode,
        "load_state": opt_str("LoadState"),
        "active_state": opt_str("ActiveState"),
        "sub_state": opt_str("SubState"),
        "result": opt_str("Result"),
        "unit_file_state": opt_str("UnitFileState"),
        "main_pid": opt_pos_int("MainPID"),
        "exec_main_pid": opt_pos_int("ExecMainPID"),
        "exec_main_start_monotonic": opt_pos_int("ExecMainStartTimestampMonotonic"),
        "invocation_id": opt_str("InvocationID"),
        "user": opt_str("User"),
        "restart": opt_str("Restart"),
        "fragment_path": opt_str("FragmentPath"),
        "need_daemon_reload": opt_str("NeedDaemonReload"),
        "control_group": opt_str("ControlGroup"),
        "unit_file_exists": os.path.lexists(f"/etc/systemd/system/{unit}"),
    }
    if include_proc_user:
        proc_user = None
        pid = info["main_pid"]
        if info["active_state"] == "active" and isinstance(pid, int):
            pr = subprocess.run(
                ["/usr/bin/ps", "-o", "user=", "-p", str(pid)],
                capture_output=True, text=True, timeout=15,
            )
            if pr.returncode == 0 and pr.stdout.strip():
                proc_user = pr.stdout.strip().splitlines()[0].strip()
        info["process_user"] = proc_user
    return info

verify_ok = None
if os.path.isfile(unit_path) and os.access("/usr/bin/systemd-analyze", os.X_OK):
    vr = subprocess.run(
        ["/usr/bin/systemd-analyze", "verify", unit_path],
        capture_output=True, text=True, timeout=30,
    )
    verify_ok = vr.returncode == 0

doc = {
    "resources": {
        os.path.basename(unit_path): obs_file(unit_path),
        os.path.basename(inv_path): obs_file(inv_path),
    },
    "systemd": obs_systemd(canary_unit, include_proc_user=False),
    "execd": obs_systemd(execd_unit, include_proc_user=True),
    "systemd_analyze_verify_ok": verify_ok,
}
sys.stdout.write(json.dumps(doc, sort_keys=True) + "\n")
"""

# Pure-stdlib read-only helper to inspect cf-execd output files under <workdir>/outputs/.
LINUX_EXECD_OUTPUTS_PY = r"""
import json, os, sys

outputs_dir = sys.argv[1]
mode = sys.argv[2]
if mode == "list":
    names = []
    if os.path.isdir(outputs_dir):
        for name in sorted(os.listdir(outputs_dir)):
            full = os.path.join(outputs_dir, name)
            if os.path.isfile(full) and not os.path.islink(full):
                st = os.lstat(full)
                names.append([name, st.st_mtime_ns, st.st_size])
    sys.stdout.write(json.dumps({"files": names}, sort_keys=True) + "\n")
elif mode == "read":
    known = set(json.loads(sys.stdin.read() or "[]"))
    newest = None
    if os.path.isdir(outputs_dir):
        candidates = []
        for name in sorted(os.listdir(outputs_dir)):
            if name in known:
                continue
            full = os.path.join(outputs_dir, name)
            if os.path.isfile(full) and not os.path.islink(full):
                st = os.lstat(full)
                candidates.append((st.st_mtime_ns, name, full))
        if candidates:
            candidates.sort()
            _, name, full = candidates[-1]
            with open(full, "rb") as fh:
                raw = fh.read(65536)
            lines = raw.decode("utf-8", errors="replace").splitlines()
            newest = {"file": name, "lines": lines[:80], "total_lines": len(lines)}
    sys.stdout.write(json.dumps({"newest": newest}, sort_keys=True) + "\n")
else:
    sys.exit(2)
"""

# Pure-stdlib helper to drift the rendered unit's sleep argument in place (preserving root:root 0644).
LINUX_DRIFT_UNIT_PY = r"""
import os, sys
p = sys.argv[1]
data = open(p, "rb").read()
changed = data.replace(b'"infinity"', b'"86400"')
if changed == data:
    sys.stderr.write('drift marker "infinity" not found in unit file\n')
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

# Pure-stdlib helper to atomically write root:root 0600 inventory bytes from stdin.
LINUX_WRITE_INV_PY = (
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
    """Detect whether systemd started or restarted the canary service between two observations.

    Checks ActiveState transition into `active`, `InvocationID` change, `MainPID` change,
    and `ExecMainStartTimestampMonotonic` advance. Note: detects service start/restart only;
    a bare `systemctl daemon-reload` without restarting the service is not a service restart.
    """
    if after.get("active_state") != "active":
        return False
    if before is None or before.get("active_state") != "active":
        return True
    inv_b, inv_a = before.get("invocation_id"), after.get("invocation_id")
    if inv_b and inv_a and inv_b != inv_a:
        return True
    pid_b, pid_a = before.get("main_pid"), after.get("main_pid")
    if isinstance(pid_b, int) and isinstance(pid_a, int) and pid_b != pid_a:
        return True
    ts_b = before.get("exec_main_start_monotonic")
    ts_a = after.get("exec_main_start_monotonic")
    if isinstance(ts_b, int) and isinstance(ts_a, int) and ts_a > ts_b:
        return True
    return False


def _close_proc_pipes(proc: Any) -> None:
    for stream in (getattr(proc, "stdin", None), getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


PRIVILEGED_INTERRUPT_WAIT_S = 5.0


def default_runner(
    argv: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: int = 120,
    popen_cls: Any = subprocess.Popen,
    interrupt_wait_s: float = PRIVILEGED_INTERRUPT_WAIT_S,
) -> CmdResult:
    """Run a command with bounded wait, handling PermissionError when signaling privileged children.

    When an interrupt (`SIGINT`/`SIGTERM`) arrives during a root-wrapped child and
    `proc.kill()` raises `PermissionError`, pipes are closed first and `proc.wait`
    waits up to `interrupt_wait_s` seconds before re-raising. If the privileged child
    outlives that window, it remains bounded by its root-side `/usr/bin/timeout`
    wrapper, though cleanup may briefly race the in-flight child.
    """
    # Privileged commands are wrapped in root-side `/usr/bin/timeout`; give Python a +15s backstop.
    outer_timeout = timeout + 15 if argv[:2] == ["sudo", "-n"] else timeout
    proc = popen_cls(
        argv,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = proc.communicate(input=input_bytes, timeout=outer_timeout)
        return CmdResult(
            rc=proc.returncode,
            stdout=(stdout_b or b"").decode("utf-8", errors="replace"),
            stderr=(stderr_b or b"").decode("utf-8", errors="replace"),
        )
    except subprocess.TimeoutExpired as exc:
        kill_denied = False
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        except PermissionError:
            kill_denied = True
        if kill_denied:
            _close_proc_pipes(proc)
            raise StepFail(
                f"command timed out after {outer_timeout}s (cannot signal privileged child): {argv!r}"
            ) from exc
        try:
            proc.communicate(timeout=5)
        except (OSError, ValueError, subprocess.SubprocessError):
            _close_proc_pipes(proc)
        raise StepFail(f"command timed out after {outer_timeout}s: {argv!r}") from exc
    except BaseException:
        kill_denied = False
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        except PermissionError:
            kill_denied = True
        if kill_denied:
            # Close pipes first so a child blocked on stdin/stdout can exit, then
            # bound-wait briefly before cleanup runs.
            _close_proc_pipes(proc)
            try:
                proc.wait(timeout=interrupt_wait_s)
            except (OSError, subprocess.SubprocessError):
                pass
        else:
            try:
                proc.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                _close_proc_pipes(proc)
        raise


def snapshot_cgroup_pids(
    control_group: str | None,
    *,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> tuple[bool, list[int]]:
    """Read cgroup.procs once before disable so we know whether cgroup v2 was observed."""
    if not control_group or control_group == "/" or not control_group.startswith("/"):
        return False, []
    if not cgroup_root.is_dir():
        return False, []
    cg_procs = cgroup_root / control_group.lstrip("/") / "cgroup.procs"
    try:
        text = cg_procs.read_text(encoding="ascii")
    except OSError:
        return False, []
    pids = [int(tok) for tok in text.split() if tok.isdigit()]
    return True, pids


def wait_execd_drained(
    control_group: str | None,
    *,
    timeout_s: float = 60.0,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    install_prefix: str = DEFAULT_PREFIX,
    cg_pre_observed: bool = False,
    run_cmd: Any = default_runner,
    sleep_fn: Any = time.sleep,
    monotonic_fn: Any = time.monotonic,
) -> dict[str, Any]:
    """Drain any in-flight cf-execd/cf-agent children after stopping tendcf-execd.service (#127).

    `tendcf-execd.service` uses `KillMode=process`, so a scheduled `cf-agent` child may
    briefly outlive `systemctl disable --now tendcf-execd.service`. Mirrors
    `wait_execd_drained` in `tests/deploy/linux-install.sh`: prefer cgroup v2 `cgroup.procs`,
    falling back to a scoped non-zombie `ps` scan for `install_prefix/` when unavailable.
    """
    t0 = monotonic_fn()
    deadline = t0 + timeout_s
    mode = "cgroup"
    cg_procs: Path | None = None
    cg_observed = cg_pre_observed
    fallback_reason: str | None = None

    if not control_group or control_group == "/" or not control_group.startswith("/"):
        mode = "ps"
        fallback_reason = f"unit cgroup unavailable ({control_group!r})"
    elif not cgroup_root.is_dir():
        mode = "ps"
        fallback_reason = f"cgroup root {str(cgroup_root)!r} not present"
    else:
        cg_procs = cgroup_root / control_group.lstrip("/") / "cgroup.procs"

    pfx = install_prefix.rstrip("/") + "/"
    while True:
        remaining_detail = ""
        if mode == "cgroup":
            assert cg_procs is not None
            try:
                pids_text = cg_procs.read_text(encoding="ascii")
                cg_observed = True
                if not pids_text.strip():
                    return {
                        "drained": True,
                        "mode": "cgroup",
                        "elapsed_s": round(monotonic_fn() - t0, 3),
                        "fallback_reason": fallback_reason,
                    }
                remaining_detail = f"cgroup.procs: {' '.join(pids_text.split())}"
            except FileNotFoundError:
                if cg_observed:
                    return {
                        "drained": True,
                        "mode": "cgroup",
                        "elapsed_s": round(monotonic_fn() - t0, 3),
                        "fallback_reason": fallback_reason,
                    }
                mode = "ps"
                fallback_reason = f"{cg_procs} not present (unobserved)"
            except OSError as exc:
                mode = "ps"
                fallback_reason = f"failed reading {cg_procs}: {type(exc).__name__}"

        if mode == "ps":
            pr = run_cmd(["/usr/bin/ps", "-e", "-o", "pid=,stat=,comm=,args="], timeout=30)
            if pr.rc != 0:
                return {
                    "drained": False,
                    "mode": "ps",
                    "elapsed_s": round(monotonic_fn() - t0, 3),
                    "fallback_reason": fallback_reason,
                    "error": f"ps failed (rc {pr.rc}): {clip(pr.stderr or pr.stdout, 160)}",
                }
            matches: list[str] = []
            for raw_line in pr.stdout.splitlines():
                parts = raw_line.split(None, 3)
                if len(parts) < 4:
                    continue
                _pid, st, comm, args = parts
                if st.startswith("Z"):
                    continue
                if comm not in ("cf-execd", "cf-agent"):
                    continue
                if args.startswith(pfx):
                    matches.append(raw_line.strip())
            if not matches:
                return {
                    "drained": True,
                    "mode": "ps",
                    "elapsed_s": round(monotonic_fn() - t0, 3),
                    "fallback_reason": fallback_reason,
                }
            remaining_detail = "; ".join(matches[:5])

        if monotonic_fn() >= deadline:
            return {
                "drained": False,
                "mode": mode,
                "elapsed_s": round(monotonic_fn() - t0, 3),
                "fallback_reason": fallback_reason,
                "error": f"timed out after {timeout_s}s ({remaining_detail})",
            }
        sleep_fn(0.1)


class LinuxSystemdHost:
    """Coordinator for Linux systemd root VM Observation 1."""

    def __init__(
        self,
        rec: lib.Recorder,
        *,
        prefix: str,
        installer: str,
        workdir: str,
        golden_unit_bytes: bytes,
        good_inventory_bytes: bytes,
        absent_inventory_path: str,
        cf_agent_is_pinned: bool,
        ifelapsed_wait_s: float = 65.0,
        drain_timeout_s: float = 60.0,
        python_bin: str = "/usr/bin/python3",
        run_cmd: Any = default_runner,
        sleep_fn: Any = time.sleep,
        monotonic_fn: Any = time.monotonic,
        cgroup_root: Path = Path("/sys/fs/cgroup"),
    ) -> None:
        self.rec = rec
        self.prefix = prefix
        self.installer = installer
        self.workdir = workdir
        self.unit_name = CANARY_UNIT
        self.unit_path = CANARY_UNIT_PATH
        self.execd_unit = EXECD_UNIT
        self.inv_path = f"{workdir}/data/host_specific.json"
        self.outputs_dir = f"{workdir}/outputs"
        self.inv_name = "host_specific.json"
        self.golden_sha = hashlib.sha256(golden_unit_bytes).hexdigest()
        self.good_inventory_bytes = good_inventory_bytes
        self.absent_inventory_path = absent_inventory_path
        self.cf_agent_is_pinned = cf_agent_is_pinned
        self.ifelapsed_wait_s = ifelapsed_wait_s
        self.drain_timeout_s = drain_timeout_s
        self.python_bin = python_bin
        self.run_cmd = run_cmd
        self.sleep_fn = sleep_fn
        self.monotonic_fn = monotonic_fn
        self.cgroup_root = cgroup_root
        self.last_systemd: dict[str, Any] | None = None
        self.cumulative_restarts = 0
        self.execd_enabled_during_run = False

    def observe(self, label: str, *, wait_active_s: float = 0.0) -> dict[str, Any]:
        """Run the independent pure-stdlib read-only observer subprocess."""
        deadline = self.monotonic_fn() + wait_active_s
        seen: dict[str, Any] = {}
        while True:
            r = self.run_cmd(
                sudo_argv(
                    [
                        self.python_bin,
                        "-I",
                        "-S",
                        "-B",
                        "-",
                        self.unit_path,
                        self.inv_path,
                        self.unit_name,
                        self.execd_unit,
                    ],
                    timeout=60,
                ),
                input_bytes=LINUX_OBSERVE_PY.encode("utf-8"),
                timeout=60,
            )
            if r.rc != 0:
                raise StepFail(
                    f"read-only observer failed (rc {r.rc}): {clip(r.stderr or r.stdout, 300)}"
                )
            seen = json.loads(r.stdout)
            sd = seen["systemd"]
            if wait_active_s <= 0 or (
                sd.get("active_state") == "active"
                and sd.get("sub_state") == "running"
                and isinstance(sd.get("main_pid"), int)
            ):
                break
            if self.monotonic_fn() >= deadline:
                break
            self.sleep_fn(0.25)
        self.rec.step(label, observation=seen)
        return seen

    def _list_execd_outputs(self) -> list[str]:
        r = self.run_cmd(
            sudo_argv([self.python_bin, "-I", "-S", "-B", "-", self.outputs_dir, "list"], timeout=30),
            input_bytes=LINUX_EXECD_OUTPUTS_PY.encode("utf-8"),
            timeout=30,
        )
        if r.rc != 0:
            raise StepFail(
                f"cf-execd outputs list failed (rc {r.rc}): {clip(r.stderr or r.stdout, 200)}"
            )
        try:
            doc = json.loads(r.stdout)
        except (ValueError, RecursionError) as exc:
            raise StepFail(
                f"cf-execd outputs list returned invalid JSON: {clip(r.stdout, 200)}"
            ) from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("files"), list):
            raise StepFail(
                f"cf-execd outputs list returned malformed schema: {clip(r.stdout, 200)}"
            )
        names: list[str] = []
        for row in doc["files"]:
            if (
                not isinstance(row, list)
                or len(row) != 3
                or not isinstance(row[0], str)
                or not row[0]
                or type(row[1]) is not int
                or row[1] < 0
                or type(row[2]) is not int
                or row[2] < 0
            ):
                raise StepFail(
                    f"cf-execd outputs list returned malformed file row: {clip(repr(row), 200)}"
                )
            names.append(row[0])
        return names

    def _read_new_execd_output(self, before_names: list[str]) -> dict[str, Any] | None:
        r = self.run_cmd(
            sudo_argv(
                [self.python_bin, "-I", "-S", "-B", "-c", LINUX_EXECD_OUTPUTS_PY, self.outputs_dir, "read"],
                timeout=30,
            ),
            input_bytes=json.dumps(before_names).encode("utf-8"),
            timeout=30,
        )
        if r.rc != 0:
            raise StepFail(
                f"cf-execd outputs read failed (rc {r.rc}): {clip(r.stderr or r.stdout, 200)}"
            )
        try:
            doc = json.loads(r.stdout)
        except (ValueError, RecursionError) as exc:
            raise StepFail(
                f"cf-execd outputs read returned invalid JSON: {clip(r.stdout, 200)}"
            ) from exc
        if not isinstance(doc, dict) or "newest" not in doc:
            raise StepFail(
                f"cf-execd outputs read returned malformed schema: {clip(r.stdout, 200)}"
            )
        newest = doc["newest"]
        if newest is None:
            return None
        lines = newest.get("lines") if isinstance(newest, dict) else None
        total_lines = newest.get("total_lines") if isinstance(newest, dict) else None
        if (
            not isinstance(newest, dict)
            or not isinstance(newest.get("file"), str)
            or not newest["file"]
            or not isinstance(lines, list)
            or len(lines) > 80
            or not all(isinstance(line, str) for line in lines)
            or type(total_lines) is not int
            or total_lines < len(lines)
            or (len(lines) < 80 and total_lines != len(lines))
        ):
            raise StepFail(
                f"cf-execd outputs read returned malformed newest entry: {clip(repr(newest), 200)}"
            )
        return newest

    def _run_agent(
        self,
        label: str,
        argv: list[str],
        *,
        wait_active_s: float = 0.0,
        timeout: int = 180,
        capture_execd_output: bool = False,
    ) -> dict[str, Any]:
        before_sd = self.last_systemd
        before_outputs = self._list_execd_outputs() if capture_execd_output else []
        started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        t0 = self.monotonic_fn()
        r = self.run_cmd(argv, timeout=timeout)
        finished_mono = self.monotonic_fn()
        elapsed_s = round(finished_mono - t0, 3)
        finished_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        output = (r.stdout + r.stderr).splitlines()
        execd_new_output = self._read_new_execd_output(before_outputs) if capture_execd_output else None
        execd_output_kept = execd_new_output is not None if capture_execd_output else None
        scan_lines = list(output)
        if execd_new_output is not None:
            scan_lines.extend(execd_new_output.get("lines") or [])
        report: dict[str, Any] = {
            "command": argv,
            "started_utc": started_utc,
            "finished_utc": finished_utc,
            "elapsed_s": elapsed_s,
            "exit_status": r.rc,
            "output": output[:80],
            "output_lines": len(output),
        }
        if capture_execd_output:
            report["execd_output_kept"] = bool(execd_output_kept)
            report["execd_output_file"] = execd_new_output["file"] if execd_new_output else None
            report["execd_output_lines"] = execd_new_output["lines"] if execd_new_output else []
        self.rec.step(label, agent_report=report)
        seen = self.observe(f"observer after: {label}", wait_active_s=wait_active_s)
        sd = seen["systemd"]
        restarted = detect_reload(before_sd, sd)
        if restarted:
            self.cumulative_restarts += 1
        restart_summary = {
            "restarted": restarted,
            "cumulative_restarts": self.cumulative_restarts,
            "main_pid_before": before_sd.get("main_pid") if before_sd else None,
            "main_pid_after": sd.get("main_pid"),
            "invocation_id_before": before_sd.get("invocation_id") if before_sd else None,
            "invocation_id_after": sd.get("invocation_id"),
            "exec_main_start_monotonic_before": (
                before_sd.get("exec_main_start_monotonic") if before_sd else None
            ),
            "exec_main_start_monotonic_after": sd.get("exec_main_start_monotonic"),
        }
        self.rec.step(f"restart delta after: {label}", reload_observation=restart_summary)
        self.last_systemd = sd
        return {
            "seen": seen,
            "unit": seen["resources"][self.unit_name],
            "inventory": seen["resources"][self.inv_name],
            "systemd": sd,
            "execd": seen["execd"],
            "systemd_analyze_verify_ok": seen["systemd_analyze_verify_ok"],
            "restarted": restarted,
            "cumulative_restarts": self.cumulative_restarts,
            "refusal_reported": any(REFUSAL in line for line in scan_lines),
            "failures_reported": any(SERVICE_PROBLEM.search(line) for line in scan_lines),
            "output": output,
            "execd_output_kept": execd_output_kept,
            "execd_output_file": execd_new_output["file"] if execd_new_output else None,
            "rc": r.rc,
            "finished_mono": finished_mono,
        }

    def apply(self, label: str, *, wait_active_s: float = 5.0) -> dict[str, Any]:
        return self._run_agent(
            label,
            sudo_argv([self.installer, "run-once"], timeout=180),
            wait_active_s=wait_active_s,
            timeout=180,
        )

    def apply_direct_cf_agent(self, label: str, *, wait_active_s: float = 0.0) -> dict[str, Any]:
        return self._run_agent(
            label,
            sudo_argv(
                [
                    "/usr/bin/env",
                    f"LD_LIBRARY_PATH={self.prefix}/lib",
                    f"{self.prefix}/bin/cf-agent",
                    "--no-augments",
                    "-K",
                    "-I",
                    "-f",
                    f"{self.workdir}/inputs/promises.cf",
                ],
                timeout=180,
            ),
            wait_active_s=wait_active_s,
            timeout=180,
        )

    def execd_once(self, label: str, *, wait_active_s: float = 5.0) -> dict[str, Any]:
        return self._run_agent(
            label,
            sudo_argv(
                [
                    "/usr/bin/env",
                    f"LD_LIBRARY_PATH={self.prefix}/lib",
                    f"{self.prefix}/bin/cf-execd",
                    "--once",
                ],
                timeout=300,
            ),
            wait_active_s=wait_active_s,
            timeout=300,
            capture_execd_output=True,
        )

    def drift_unit(self) -> None:
        r = self.run_cmd(
            sudo_argv([self.python_bin, "-I", "-S", "-B", "-", self.unit_path], timeout=60),
            input_bytes=LINUX_DRIFT_UNIT_PY.encode("utf-8"),
            timeout=60,
        )
        if r.rc != 0:
            raise StepFail(f"failed to drift unit (rc {r.rc}): {clip(r.stderr or r.stdout, 200)}")

    def unlink_unit(self) -> None:
        r = self.run_cmd(sudo_argv(["/bin/rm", "-f", self.unit_path], timeout=60), timeout=60)
        if r.rc != 0:
            raise StepFail(f"failed to delete unit (rc {r.rc}): {clip(r.stderr or r.stdout, 200)}")

    def stop_canary(self) -> None:
        r = self.run_cmd(sudo_argv(["/usr/bin/systemctl", "stop", self.unit_name], timeout=60), timeout=60)
        if r.rc != 0:
            raise StepFail(
                f"systemctl stop {self.unit_name} failed (rc {r.rc}): {clip(r.stderr or r.stdout, 200)}"
            )
        deadline = self.monotonic_fn() + 10.0
        while self.monotonic_fn() < deadline:
            p = self.run_cmd(
                ["/usr/bin/systemctl", "is-active", "--quiet", self.unit_name],
                timeout=30,
            )
            if p.rc != 0:
                return
            self.sleep_fn(0.2)

    def reset_start_limit(self, *, best_effort: bool = False) -> None:
        """Reset systemd's per-unit StartLimitBurst counter (default 5 starts / 10s) without stopping the service."""
        try:
            r = self.run_cmd(
                sudo_argv(["/usr/bin/systemctl", "reset-failed", self.unit_name], timeout=30),
                timeout=30,
            )
        except (StepFail, OSError) as exc:
            if not best_effort:
                raise
            self.rec.step(
                "HARNESS ACTION: reset systemd start-limit counter (StartLimitBurst=5/10s)",
                best_effort=True,
                error=clip(f"{type(exc).__name__}: {exc}", 200),
                note="best-effort pre-scenario reset-failed did not complete; continuing scenario",
            )
            return
        if r.rc != 0:
            if not best_effort:
                raise StepFail(
                    f"systemctl reset-failed {self.unit_name} failed (rc {r.rc}): {clip(r.stderr or r.stdout, 200)}"
                )
            self.rec.step(
                "HARNESS ACTION: reset systemd start-limit counter (StartLimitBurst=5/10s)",
                best_effort=True,
                exit_status=r.rc,
                error=clip(r.stderr or r.stdout, 200),
                note="best-effort pre-scenario reset-failed exited non-zero (e.g. unit not yet loaded); continuing scenario",
            )
            return
        self.rec.step(
            "HARNESS ACTION: reset systemd start-limit counter (StartLimitBurst=5/10s)",
            best_effort=best_effort,
            exit_status=0,
            note="rapid synthetic scenario cadence exceeds systemd default 5 starts per 10s; unit stays running",
        )

    def write_inventory(self, payload: bytes) -> None:
        wr = self.run_cmd(
            sudo_argv(
                [self.python_bin, "-I", "-S", "-B", "-c", LINUX_WRITE_INV_PY, self.inv_path],
                timeout=60,
            ),
            input_bytes=payload,
            timeout=60,
        )
        if wr.rc != 0:
            raise StepFail(
                f"failed to write inventory (rc {wr.rc}): {clip(wr.stderr or wr.stdout, 200)}"
            )

    def chmod_inventory(self, mode: str) -> None:
        r = self.run_cmd(sudo_argv(["/bin/chmod", mode, self.inv_path], timeout=60), timeout=60)
        if r.rc != 0:
            raise StepFail(f"chmod {mode} inventory failed (rc {r.rc}): {clip(r.stderr, 200)}")

    def unlink_inventory(self) -> None:
        r = self.run_cmd(sudo_argv(["/bin/rm", "-f", self.inv_path], timeout=60), timeout=60)
        if r.rc != 0:
            raise StepFail(f"rm inventory failed (rc {r.rc}): {clip(r.stderr, 200)}")

    def check_run(
        self,
        run: dict[str, Any],
        what: str,
        *,
        sha: str | None,
        restarted: bool,
        active: bool = True,
        refusal: bool = False,
        expected_rc: int = 0,
        check_output_signals: bool = True,
    ) -> None:
        expected: dict[str, Any] = {
            "exit_status": expected_rc,
            "unit_sha256": sha,
            "active": active,
            "restarted": restarted,
        }
        observed: dict[str, Any] = {
            "exit_status": run["rc"],
            "unit_sha256": run["unit"].get("sha256"),
            "active": run["systemd"].get("active_state") == "active",
            "restarted": run["restarted"],
        }
        if check_output_signals:
            expected["refusal_reported"] = refusal
            expected["service_failures"] = False
            observed["refusal_reported"] = run["refusal_reported"]
            observed["service_failures"] = run["failures_reported"]
        self.rec.check(what, expected, observed)


def scenarios(rec: lib.Recorder, host: LinuxSystemdHost) -> None:
    good = host.golden_sha

    # 1. Start absent -> first apply
    rec.scenario("first-apply-from-absent", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    rec.check("cf-agent is the pinned fork build", True, host.cf_agent_is_pinned)
    start = host.observe("starting state")
    host.last_systemd = start["systemd"]
    rec.check("unit file starts absent", False, start["resources"][host.unit_name]["exists"])
    rec.check(
        "service starts not-found and inactive",
        ["not-found", "inactive"],
        [start["systemd"].get("load_state"), start["systemd"].get("active_state")],
    )

    first = host.apply("first apply (run-once)")
    host.check_run(first, "first apply renders golden unit and starts once", sha=good, restarted=True)
    rec.check(
        "unit mode root:root 0o644",
        [0, 0, "0o644"],
        [
            first["unit"].get("uid"),
            first["unit"].get("gid"),
            first["unit"].get("mode"),
        ],
    )
    rec.check("systemd-analyze verify passes", True, first["systemd_analyze_verify_ok"])
    parsed_unit = first["unit"].get("unit") or {}
    rec.check(
        "parsed unit matches declared canary fields",
        {
            "Type": "simple",
            "User": "nobody",
            "WorkingDirectory": "/",
            "Restart": "on-failure",
            "ExecStart": '"/usr/bin/sleep" "infinity"',
            "WantedBy": "multi-user.target",
        },
        {
            "Type": (parsed_unit.get("Service") or {}).get("Type"),
            "User": (parsed_unit.get("Service") or {}).get("User"),
            "WorkingDirectory": (parsed_unit.get("Service") or {}).get("WorkingDirectory"),
            "Restart": (parsed_unit.get("Service") or {}).get("Restart"),
            "ExecStart": (parsed_unit.get("Service") or {}).get("ExecStart"),
            "WantedBy": (parsed_unit.get("Install") or {}).get("WantedBy"),
        },
    )
    rec.check(
        "systemd reports active/running, enabled, User=nobody, Restart=on-failure, no daemon-reload needed",
        ["active", "running", "enabled", "nobody", "on-failure", "no"],
        [
            first["systemd"].get("active_state"),
            first["systemd"].get("sub_state"),
            first["systemd"].get("unit_file_state"),
            first["systemd"].get("user"),
            first["systemd"].get("restart"),
            first["systemd"].get("need_daemon_reload"),
        ],
    )
    rec.check(
        "live systemd MainPID and InvocationID recorded",
        [True, True],
        [
            isinstance(first["systemd"].get("main_pid"), int),
            bool(first["systemd"].get("invocation_id")),
        ],
    )

    # 2. Unchanged second apply
    rec.scenario("unchanged-second-apply", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    second = host.apply("second apply, nothing changed")
    host.check_run(second, "no rewrite and no restart", sha=good, restarted=False)
    rec.check("file not rewritten (inode, mtime)", identity(first["unit"]), identity(second["unit"]))
    rec.check(
        "systemd MainPID and InvocationID unchanged",
        [first["systemd"].get("main_pid"), first["systemd"].get("invocation_id")],
        [second["systemd"].get("main_pid"), second["systemd"].get("invocation_id")],
    )

    # 3. Content drift + follow-up converge
    rec.scenario("content-drift", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    host.drift_unit()
    drifted_obs = host.observe("HARNESS ACTION: edit the managed unit file")
    host.last_systemd = drifted_obs["systemd"]
    drifted_unit = drifted_obs["resources"][host.unit_name]
    rec.check("drift is visible to observer", True, drifted_unit.get("sha256") not in (None, good))
    repair = host.apply("apply after content drift")
    host.check_run(repair, "restored golden unit and restarted in systemd", sha=good, restarted=True)
    rec.check(
        "systemd MainPID and InvocationID replaced on restart",
        [True, True],
        [
            isinstance(repair["systemd"].get("main_pid"), int)
            and repair["systemd"].get("main_pid") != drifted_obs["systemd"].get("main_pid"),
            bool(repair["systemd"].get("invocation_id"))
            and repair["systemd"].get("invocation_id") != drifted_obs["systemd"].get("invocation_id"),
        ],
    )
    rec.check("no pending daemon-reload after repair", "no", repair["systemd"].get("need_daemon_reload"))
    again = host.apply("apply once more after repair")
    host.check_run(again, "converged again with no restart", sha=good, restarted=False)
    rec.check("converged file not rewritten", identity(repair["unit"]), identity(again["unit"]))
    rec.check(
        "converged MainPID and InvocationID unchanged",
        [repair["systemd"].get("main_pid"), repair["systemd"].get("invocation_id")],
        [again["systemd"].get("main_pid"), again["systemd"].get("invocation_id")],
    )

    # 4. Deleted file drift
    rec.scenario("deleted-file-drift", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    host.unlink_unit()
    del_obs = host.observe("HARNESS ACTION: delete the managed unit file")
    host.last_systemd = del_obs["systemd"]
    rec.check("deletion visible to observer", False, del_obs["resources"][host.unit_name]["exists"])
    redo = host.apply("apply after deletion")
    host.check_run(redo, "re-rendered golden unit and restarted in systemd", sha=good, restarted=True)
    rec.check("systemd-analyze verify passes after re-render", True, redo["systemd_analyze_verify_ok"])
    rec.check("no pending daemon-reload after re-render", "no", redo["systemd"].get("need_daemon_reload"))

    # 5. Service-state drift (systemctl stop while unit file stays intact)
    rec.scenario("service-state-drift", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    host.stop_canary()
    stopped_obs = host.observe("HARNESS ACTION: stop service while keeping unit file")
    host.last_systemd = stopped_obs["systemd"]
    rec.check("service stopped in systemd", "inactive", stopped_obs["systemd"].get("active_state"))
    rec.check("unit file intact on disk", good, stopped_obs["resources"][host.unit_name].get("sha256"))
    restarted_run = host.apply("apply after stop")
    host.check_run(restarted_run, "started again without rewriting unit file", sha=good, restarted=True)
    rec.check(
        "unit file not rewritten (inode, mtime)",
        identity(stopped_obs["resources"][host.unit_name]),
        identity(restarted_run["unit"]),
    )
    rec.check("unit remains enabled", "enabled", restarted_run["systemd"].get("unit_file_state"))

    # 6. Malformed inventory
    rec.scenario("unreadable-inventory-malformed", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    host.drift_unit()
    host.write_inventory(b"{bad")
    mal_obs = host.observe("HARNESS ACTION: drift unit and write malformed host_specific.json")
    host.last_systemd = mal_obs["systemd"]
    mal_bad_unit = mal_obs["resources"][host.unit_name]
    rec.check("drift visible before blind apply", True, mal_bad_unit.get("sha256") not in (None, good))
    mal_run = host.apply("apply with malformed inventory", wait_active_s=0.0)
    host.check_run(
        mal_run,
        "refuses actuation and leaves drifted unit and process untouched",
        sha=mal_bad_unit.get("sha256"),
        restarted=False,
        refusal=True,
    )
    rec.check("drifted unit untouched (inode, mtime)", identity(mal_bad_unit), identity(mal_run["unit"]))
    rec.check(
        "systemd MainPID and InvocationID untouched during refusal",
        [mal_obs["systemd"].get("main_pid"), mal_obs["systemd"].get("invocation_id")],
        [mal_run["systemd"].get("main_pid"), mal_run["systemd"].get("invocation_id")],
    )
    host.write_inventory(host.good_inventory_bytes)
    host.observe("HARNESS ACTION: restore valid host_specific.json")
    mal_rec = host.apply("apply after restoring inventory")
    host.check_run(mal_rec, "recovers and restarts on next run", sha=good, restarted=True)

    # 7. Mode 000 inventory as root (real Linux CAP_DAC_OVERRIDE behavior vs unprivileged fixture)
    # Reset systemd's StartLimitBurst (5 starts / 10s) before rapid scenario 7 restarts.
    rec.scenario("unreadable-inventory-mode-000-as-root", "real-linux-vm-root-dac-override")
    host.reset_start_limit(best_effort=True)
    host.drift_unit()
    host.chmod_inventory("000")
    m0_obs = host.observe("HARNESS ACTION: drift unit and chmod 000 host_specific.json")
    host.last_systemd = m0_obs["systemd"]
    rec.check("inventory mode is 0o0 on disk", "0o0", m0_obs["resources"][host.inv_name].get("mode"))
    m0_run = host.apply("apply as root with mode 000 inventory")
    host.check_run(
        m0_run,
        "root bypasses 000 DAC bits (CAP_DAC_OVERRIDE) and repairs drift",
        sha=good,
        restarted=True,
        refusal=False,
    )
    host.chmod_inventory("600")
    host.observe("HARNESS ACTION: restore mode 600 on host_specific.json")

    # 8. Missing inventory: compare tendcf-install.sh run-once preflight vs direct cf-agent (locks ignored)
    rec.scenario("missing-inventory", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    host.drift_unit()
    host.unlink_inventory()
    miss_obs = host.observe("HARNESS ACTION: drift unit and unlink host_specific.json")
    host.last_systemd = miss_obs["systemd"]
    miss_bad_unit = miss_obs["resources"][host.unit_name]
    rec.check("inventory missing on disk", False, miss_obs["resources"][host.inv_name]["exists"])

    # 8a. Wrapper path: tendcf-install.sh run-once fails closed before invoking cf-agent
    miss_wrap = host.apply("apply via tendcf-install.sh run-once with missing inventory", wait_active_s=0.0)
    host.check_run(
        miss_wrap,
        "tendcf-install.sh run-once fails closed (exit 1) and leaves drifted unit/process untouched",
        sha=miss_bad_unit.get("sha256"),
        restarted=False,
        refusal=False,
        expected_rc=1,
    )
    rec.check(
        "tendcf-install.sh reports missing CMDB data",
        True,
        any("no CMDB data" in line for line in miss_wrap["output"]),
    )
    rec.check(
        "drifted unit untouched after wrapper preflight (inode, mtime)",
        identity(miss_bad_unit),
        identity(miss_wrap["unit"]),
    )
    rec.check(
        "systemd MainPID and InvocationID untouched after wrapper preflight",
        [miss_obs["systemd"].get("main_pid"), miss_obs["systemd"].get("invocation_id")],
        [miss_wrap["systemd"].get("main_pid"), miss_wrap["systemd"].get("invocation_id")],
    )

    # 8b. Direct cf-agent (locks ignored via -K -I, without wrapper preflight): exits 0 silently
    miss_direct = host.apply_direct_cf_agent(
        "apply via direct cf-agent (promises.cf, locks ignored) with missing inventory",
        wait_active_s=0.0,
    )
    host.check_run(
        miss_direct,
        "direct cf-agent exits 0 silently and leaves drifted unit/process untouched",
        sha=miss_bad_unit.get("sha256"),
        restarted=False,
        refusal=False,
        expected_rc=0,
    )
    rec.check(
        "direct cf-agent emits zero output lines when inventory missing",
        0,
        len(miss_direct["output"]),
    )
    rec.check(
        "drifted unit untouched after direct cf-agent (inode, mtime)",
        identity(miss_bad_unit),
        identity(miss_direct["unit"]),
    )
    rec.check(
        "systemd MainPID and InvocationID untouched after direct cf-agent",
        [miss_obs["systemd"].get("main_pid"), miss_obs["systemd"].get("invocation_id")],
        [miss_direct["systemd"].get("main_pid"), miss_direct["systemd"].get("invocation_id")],
    )

    host.write_inventory(host.good_inventory_bytes)
    host.observe("HARNESS ACTION: restore host_specific.json after missing-inventory test")
    miss_rec = host.apply("apply after restoring missing inventory")
    host.check_run(miss_rec, "recovers and restarts after inventory restored", sha=good, restarted=True)

    # 9. Real scheduled cf-execd --once (no -K) across ifelapsed lock window + tendcf-execd.service enable
    rec.scenario("scheduled-cf-execd-once-and-ifelapsed", "real-linux-vm-cf-execd")
    host.reset_start_limit(best_effort=True)
    host.drift_unit()
    ex1_drift = host.observe("HARNESS ACTION: drift unit before first cf-execd --once")
    host.last_systemd = ex1_drift["systemd"]
    rec.check(
        "drift visible before first cf-execd --once",
        True,
        ex1_drift["resources"][host.unit_name].get("sha256") not in (None, good),
    )
    ex1 = host.execd_once("first cf-execd --once (establishes promise locks)", wait_active_s=5.0)
    host.check_run(
        ex1,
        "first cf-execd --once repairs drift and restarts in systemd",
        sha=good,
        restarted=True,
        check_output_signals=bool(ex1["execd_output_kept"]),
    )

    # Immediately drift again inside CFEngine's default 1-minute ifelapsed lock window.
    host.drift_unit()
    ex2_drift = host.observe(
        "HARNESS ACTION: drift unit immediately after first cf-execd --once (inside ifelapsed)"
    )
    host.last_systemd = ex2_drift["systemd"]
    ex2_bad_sha = ex2_drift["resources"][host.unit_name].get("sha256")
    rec.check("drift visible before second cf-execd --once", True, ex2_bad_sha not in (None, good))
    gap_before_ex2 = round(host.monotonic_fn() - ex1["finished_mono"], 3)
    ex2_imm = host.execd_once("second cf-execd --once immediately (inside ifelapsed)", wait_active_s=2.0)
    rec.step(
        "ifelapsed observation",
        seconds_since_first_execd=gap_before_ex2,
        execd_output_kept=ex2_imm["execd_output_kept"],
        execd_output_file=ex2_imm["execd_output_file"],
        note=(
            "expecting CFEngine 1-minute ifelapsed lock suppression on immediate second "
            f"cf-execd --once (without -K), followed by {host.ifelapsed_wait_s:.0f}s wait "
            "and third cf-execd --once to confirm subsequent repair"
        ),
    )
    rec.check("second cf-execd --once exits 0", 0, ex2_imm["rc"])
    rec.check(
        "second immediate cf-execd --once is lock-suppressed (drifted unit untouched)",
        ex2_bad_sha,
        ex2_imm["unit"].get("sha256"),
    )
    rec.check("no restart while second cf-execd --once is lock-suppressed", False, ex2_imm["restarted"])
    if host.ifelapsed_wait_s > 0:
        host.sleep_fn(host.ifelapsed_wait_s)
    ex3_after = host.execd_once(
        f"third cf-execd --once after {host.ifelapsed_wait_s:.0f}s wait", wait_active_s=5.0
    )
    host.check_run(
        ex3_after,
        "third cf-execd --once repairs drift and restarts after wait",
        sha=good,
        restarted=True,
        check_output_signals=bool(ex3_after["execd_output_kept"]),
    )

    # Enable tendcf-execd.service and verify active/enabled/root before disabling and draining it.
    # Mark drain armed BEFORE calling enable so an interrupt or mid-enable failure after
    # `systemctl enable --now` still drains in-flight cf-agent children during cleanup.
    host.execd_enabled_during_run = True
    en = host.run_cmd(sudo_argv([host.installer, "enable"], timeout=120), timeout=120)
    rec.step(
        "tendcf-install.sh enable",
        agent_report={"exit_status": en.rc, "output": (en.stdout + en.stderr).splitlines()[:40]},
    )
    after_en = host.observe("observer after tendcf-install.sh enable")
    ex_sd = after_en["execd"]
    rec.check(
        "tendcf-execd.service enabled, active/running as root",
        [0, "active", "running", "enabled", "root", True],
        [
            en.rc,
            ex_sd.get("active_state"),
            ex_sd.get("sub_state"),
            ex_sd.get("unit_file_state"),
            ex_sd.get("process_user"),
            isinstance(ex_sd.get("main_pid"), int),
        ],
    )

    # 10. Disable scheduled daemon, check no cf-execd/cf-agent processes remain (#127), then tombstone teardown
    rec.scenario("tombstone-teardown-and-disable", "real-linux-vm-systemd")
    host.reset_start_limit(best_effort=True)
    execd_cg = ex_sd.get("control_group")
    execd_main_pid = ex_sd.get("main_pid")
    cg_pre_observed, pre_pids = snapshot_cgroup_pids(execd_cg, cgroup_root=host.cgroup_root)
    in_flight_children = [p for p in pre_pids if p != execd_main_pid]
    rec.step(
        "pre-disable tendcf-execd.service cgroup snapshot",
        cgroup_path=execd_cg,
        cgroup_observed=cg_pre_observed,
        pre_disable_cgroup_pids=pre_pids,
        in_flight_children_before_disable=len(in_flight_children),
        note=(
            "cf-execd fires on 5-minute marks, so 0 non-main children is normal when disable "
            "runs immediately after enable; pre-observing cgroup.procs confirms cgroup v2 drain path"
        ),
    )
    dis = host.run_cmd(sudo_argv([host.installer, "disable"], timeout=120), timeout=120)
    rec.step(
        "tendcf-install.sh disable",
        agent_report={"exit_status": dis.rc, "output": (dis.stdout + dis.stderr).splitlines()[:40]},
    )
    drain = wait_execd_drained(
        execd_cg,
        timeout_s=host.drain_timeout_s,
        cgroup_root=host.cgroup_root,
        install_prefix=host.prefix,
        cg_pre_observed=cg_pre_observed,
        run_cmd=host.run_cmd,
        sleep_fn=host.sleep_fn,
        monotonic_fn=host.monotonic_fn,
    )
    if dis.rc == 0 and drain.get("drained"):
        host.execd_enabled_during_run = False
    rec.step("post-disable tendcf-execd.service drain", drain_observation=drain)
    after_dis = host.observe("observer after tendcf-install.sh disable")
    rec.check(
        "disable exits 0, no cf-execd/cf-agent processes remain, and tendcf-execd.service removed",
        [0, True, "not-found", "inactive"],
        [
            dis.rc,
            drain.get("drained"),
            after_dis["execd"].get("load_state"),
            after_dis["execd"].get("active_state"),
        ],
    )
    abs_data = host.run_cmd(
        sudo_argv([host.installer, "data", host.absent_inventory_path], timeout=120),
        timeout=120,
    )
    rec.step(
        "tendcf-install.sh data (tombstone)",
        agent_report={
            "exit_status": abs_data.rc,
            "output": (abs_data.stdout + abs_data.stderr).splitlines()[:40],
        },
    )
    rec.check("install absent tombstone data exits 0", 0, abs_data.rc)
    tomb = host.apply("apply tombstone (absent)", wait_active_s=0.0)
    rec.check(
        "tombstone apply exits 0 without service failures",
        [0, False],
        [tomb["rc"], tomb["failures_reported"]],
    )
    rec.check("tombstone removes unit file", False, tomb["unit"]["exists"])
    rec.check(
        "tombstone stops service and systemd forgets unit (not-found)",
        ["inactive", "not-found"],
        [tomb["systemd"].get("active_state"), tomb["systemd"].get("load_state")],
    )


def _check_clean_starting_state(
    installer: str,
    run_cmd: Any,
    *,
    allowed_inventory_hashes: set[str],
    python_bin: str = "/usr/bin/python3",
    lexists_fn: Any = os.path.lexists,
) -> bool:
    """Refuse to run if existing tendcf units, tripwire rules, audit log, or non-canary data exist.

    Returns whether the audit spool directory already existed before this run.
    """
    guarded_units = (
        (CANARY_UNIT, CANARY_UNIT_PATH),
        (EXECD_UNIT, EXECD_UNIT_PATH),
        (SHIPPER_SERVICE_UNIT, SHIPPER_SERVICE_PATH),
        (SHIPPER_TIMER_UNIT, SHIPPER_TIMER_PATH),
    )
    for unit_name, unit_path in guarded_units:
        if lexists_fn(unit_path):
            raise Refusal(f"{unit_path} already exists; refusing to mutate an existing installation")
        r = run_cmd(
            ["/usr/bin/systemctl", "show", "--no-pager", "-p", "LoadState", "--value", "--", unit_name],
            timeout=30,
        )
        if r.rc != 0:
            raise StepFail(
                f"systemctl show LoadState {unit_name} failed (rc {r.rc}): {clip(r.stderr or r.stdout, 200)}"
            )
        load_state = r.stdout.strip()
        if load_state != "not-found":
            raise Refusal(
                f"{unit_name} already loaded in systemd (LoadState={load_state!r}); refusing"
            )

    for rule_path in (AUDITD_RULES_PATH, AIDE_RULES_PATH):
        if lexists_fn(rule_path):
            raise Refusal(
                f"{rule_path} already exists; refusing to overwrite or remove an existing installation's tripwire rules"
            )

    # Check root-only audit spool and any pre-existing CMDB host_specific.json.
    wd_r = run_cmd(sudo_argv([installer, "workdir"], timeout=60), timeout=60)
    if wd_r.rc != 0:
        raise StepFail(
            f"preflight workdir query failed (rc {wd_r.rc}): {clip(wd_r.stderr or wd_r.stdout, 200)}"
        )
    wd_str = wd_r.stdout.strip()
    if not wd_str:
        raise StepFail("preflight workdir query returned empty output")
    wd = _validate_workdir(wd_str)
    existing_inv_path = f"{wd}/data/host_specific.json"

    inspect_paths = [AUDIT_SPOOL_DIR, AUDIT_SPOOL_LOG, existing_inv_path]
    pre_r = run_cmd(
        sudo_argv([python_bin, "-I", "-S", "-B", "-", *inspect_paths], timeout=30),
        input_bytes=LINUX_PREFLIGHT_PY.encode("utf-8"),
        timeout=30,
    )
    if pre_r.rc != 0:
        raise StepFail(
            f"preflight inspection failed (rc {pre_r.rc}): {clip(pre_r.stderr or pre_r.stdout, 200)}"
        )
    pre_info = json.loads(pre_r.stdout)
    if pre_info.get(AUDIT_SPOOL_LOG, {}).get("exists"):
        raise Refusal(
            f"{AUDIT_SPOOL_LOG} already exists; refusing to run on a host with existing audit spool records"
        )
    inv_info = pre_info.get(existing_inv_path, {})
    if inv_info.get("exists"):
        if not inv_info.get("is_file") or inv_info.get("sha256") not in allowed_inventory_hashes:
            raise Refusal(
                f"{existing_inv_path} exists with non-canary data; refusing to overwrite a live host's CMDB"
            )
    return bool(pre_info.get(AUDIT_SPOOL_DIR, {}).get("exists"))


def _cleanup_system_state(
    installer: str,
    run_cmd: Any,
    *,
    purge_spool: bool = True,
    drain_execd: bool = False,
    install_prefix: str = DEFAULT_PREFIX,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    python_bin: str = "/usr/bin/python3",
    sleep_fn: Any = time.sleep,
    monotonic_fn: Any = time.monotonic,
) -> dict[str, Any]:
    """Always uninstall tendcf scheduler/audit/tripwire state and ensure canary unit is removed."""
    errors: list[str] = []
    un_args = [installer, "uninstall"]
    if purge_spool:
        un_args.append("--purge-spool")
    un = run_cmd(sudo_argv(un_args, timeout=120), timeout=120)
    if un.rc != 0:
        errors.append(f"uninstall rc={un.rc}: {clip(un.stderr or un.stdout, 160)}")
    if drain_execd:
        dr_ex = wait_execd_drained(
            None,
            timeout_s=30.0,
            cgroup_root=cgroup_root,
            install_prefix=install_prefix,
            run_cmd=run_cmd,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
        )
        if not dr_ex.get("drained"):
            errors.append(f"execd drain failed: {dr_ex.get('error')}")

    # Stop canary first (so an unlinked unit file still stops the live process; L2),
    # clear any failed state (best-effort; reset-failed may exit non-zero when the
    # unit is absent or not failed, and a timeout/launch error must not skip
    # disable, removal, daemon-reload, or the strict final observer), then disable/remove.
    run_cmd(sudo_argv(["/usr/bin/systemctl", "stop", CANARY_UNIT], timeout=60), timeout=60)
    try:
        run_cmd(sudo_argv(["/usr/bin/systemctl", "reset-failed", CANARY_UNIT], timeout=60), timeout=60)
    except (StepFail, OSError):
        pass
    run_cmd(sudo_argv(["/usr/bin/systemctl", "disable", "--now", CANARY_UNIT], timeout=60), timeout=60)
    rm = run_cmd(sudo_argv(["/bin/rm", "-f", CANARY_UNIT_PATH], timeout=60), timeout=60)
    if rm.rc != 0:
        errors.append(f"rm canary rc={rm.rc}: {clip(rm.stderr or rm.stdout, 120)}")
    dr = run_cmd(sudo_argv(["/usr/bin/systemctl", "daemon-reload"], timeout=60), timeout=60)
    if dr.rc != 0:
        errors.append(f"daemon-reload rc={dr.rc}: {clip(dr.stderr or dr.stdout, 120)}")

    # Verify both units are absent and not-found via the read-only observer.
    obs = run_cmd(
        sudo_argv(
            [
                python_bin,
                "-I",
                "-S",
                "-B",
                "-",
                CANARY_UNIT_PATH,
                "/nonexistent-cleanup-check",
                CANARY_UNIT,
                EXECD_UNIT,
            ],
            timeout=60,
        ),
        input_bytes=LINUX_OBSERVE_PY.encode("utf-8"),
        timeout=60,
    )
    canary_removed = False
    execd_removed = False
    if obs.rc != 0:
        errors.append(f"cleanup observer rc={obs.rc}: {clip(obs.stderr or obs.stdout, 160)}")
    else:
        seen = json.loads(obs.stdout)
        canary_removed = (
            not seen["resources"][CANARY_UNIT]["exists"]
            and not seen["systemd"].get("unit_file_exists", False)
            and seen["systemd"].get("load_state") == "not-found"
            and seen["systemd"].get("active_state") == "inactive"
        )
        execd_removed = (
            not seen["execd"].get("unit_file_exists", False)
            and seen["execd"].get("load_state") == "not-found"
            and seen["execd"].get("active_state") == "inactive"
        )
    return {
        "canary_removed": canary_removed,
        "execd_removed": execd_removed,
        "purge_spool": purge_spool,
        "error": "; ".join(errors) if errors else None,
    }


def _install_signal_handlers() -> tuple[Any, Any]:
    def _handler(signum: int, _frame: Any) -> None:
        raise Interrupted(f"received signal {signum}")

    prev_int = signal.signal(signal.SIGINT, _handler)
    prev_term = signal.signal(signal.SIGTERM, _handler)
    return prev_int, prev_term


def _restore_signal_handlers(prev_int: Any, prev_term: Any) -> None:
    signal.signal(signal.SIGINT, prev_int)
    signal.signal(signal.SIGTERM, prev_term)


def run_linux_vm_observation(
    *,
    allow_system_mutation: bool,
    prefix: str = DEFAULT_PREFIX,
    reset_workdir: bool = False,
    out_path: Path | None = None,
    ifelapsed_wait_s: float = 65.0,
    drain_timeout_s: float = 60.0,
    python_bin: str = "/usr/bin/python3",
    run_cmd: Any = default_runner,
    sleep_fn: Any = time.sleep,
    monotonic_fn: Any = time.monotonic,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    os_release_path: Path = Path("/etc/os-release"),
    require_prefix_fs: bool = True,
    lexists_fn: Any = os.path.lexists,
) -> int:
    # Validate all arguments and preconditions BEFORE any mutation.
    if not allow_system_mutation:
        raise Refusal(
            "pass --allow-system-mutation only on a disposable Linux systemd VM "
            "(this harness mutates /etc/systemd/system and /opt/tendcf)"
        )
    if not PREFIX_RE.fullmatch(prefix) or ".." in prefix.split("/"):
        raise Refusal(f"invalid --prefix {prefix!r}")
    if prefix != DEFAULT_PREFIX:
        raise Refusal(f"deploy/linux/tendcf-install.sh requires --prefix {DEFAULT_PREFIX!r}, got {prefix!r}")
    if not math.isfinite(ifelapsed_wait_s) or ifelapsed_wait_s < 0.0 or ifelapsed_wait_s > 600.0:
        raise Refusal(f"--ifelapsed-wait must be between 0 and 600 seconds, got {ifelapsed_wait_s!r}")
    if not math.isfinite(drain_timeout_s) or drain_timeout_s < 1.0 or drain_timeout_s > 300.0:
        raise Refusal(f"--drain-timeout must be between 1 and 300 seconds, got {drain_timeout_s!r}")

    if require_prefix_fs:
        pfx_path = Path(prefix)
        if not pfx_path.is_dir() or pfx_path.is_symlink():
            raise Refusal(f"{prefix} must be an existing non-symlink directory with the CFEngine fork build")
        for bname in ("cf-agent", "cf-execd", "cf-promises"):
            bpath = pfx_path / "bin" / bname
            if not bpath.is_file() or bpath.is_symlink():
                raise Refusal(f"missing CFEngine binary {bpath}")

    good_inventory_path = LINUX_CANARY_DIR / "host_specific.json"
    absent_inventory_path = LINUX_CANARY_DIR / "host_specific-absent.json"
    good_inventory_bytes = good_inventory_path.read_bytes()
    absent_inventory_bytes = absent_inventory_path.read_bytes()
    allowed_inventory_hashes = {
        hashlib.sha256(good_inventory_bytes).hexdigest(),
        hashlib.sha256(absent_inventory_bytes).hexdigest(),
    }

    installer = str(LINUX_INSTALLER)
    spool_preexisted = _check_clean_starting_state(
        installer,
        run_cmd,
        allowed_inventory_hashes=allowed_inventory_hashes,
        python_bin=python_bin,
        lexists_fn=lexists_fn,
    )
    purge_spool_on_cleanup = not spool_preexisted

    golden_unit_bytes = _expected_golden_unit_bytes(good_inventory_bytes)
    pin = json.loads((REPO / "overlay" / "fork.json").read_bytes())["core"]["commit"]
    projector_sha = _sha256_file_hex(PROJECTOR_SCRIPT)
    audit_log_sha = _sha256_file_hex(AUDIT_LOG_SCRIPT)

    prev_int, prev_term = _install_signal_handlers()
    cleanup_attempted = False
    mutated = False
    host_ref: LinuxSystemdHost | None = None
    try:
        if reset_workdir:
            wd_pre = run_cmd(sudo_argv([installer, "workdir"], timeout=60), timeout=60)
            if wd_pre.rc != 0:
                raise StepFail(f"workdir query failed (rc {wd_pre.rc}): {clip(wd_pre.stderr or wd_pre.stdout, 200)}")
            wd_pre_str = _validate_workdir(wd_pre.stdout.strip())
            rm_wd = run_cmd(sudo_argv(["/bin/rm", "-rf", "--", wd_pre_str], timeout=60), timeout=60)
            if rm_wd.rc != 0:
                raise StepFail(f"failed resetting workdir {wd_pre_str}: {clip(rm_wd.stderr or rm_wd.stdout, 200)}")

        mutated = True
        inst = run_cmd(
            sudo_argv(
                [
                    installer,
                    "install",
                    "--policy-src",
                    str(POLICY_DIR),
                    "--projector-src",
                    str(PROJECTOR_SCRIPT),
                    "--projector-sha256",
                    projector_sha,
                    "--audit-log-src",
                    str(AUDIT_LOG_SCRIPT),
                    "--audit-log-sha256",
                    audit_log_sha,
                    "--data",
                    str(good_inventory_path),
                ],
                timeout=180,
            ),
            timeout=180,
        )
        if inst.rc != 0:
            raise StepFail(
                f"tendcf-install.sh install failed (rc {inst.rc}): {clip(inst.stderr or inst.stdout, 400)}"
            )

        wd_r = run_cmd(sudo_argv([installer, "workdir"], timeout=60), timeout=60)
        if wd_r.rc != 0:
            raise StepFail(f"workdir query failed (rc {wd_r.rc}): {clip(wd_r.stderr or wd_r.stdout, 200)}")
        workdir = _validate_workdir(wd_r.stdout.strip())

        ver_r = run_cmd(
            ["/usr/bin/env", f"LD_LIBRARY_PATH={prefix}/lib", f"{prefix}/bin/cf-agent", "--version"],
            timeout=60,
        )
        if ver_r.rc != 0:
            raise StepFail(
                f"cf-agent --version failed (rc {ver_r.rc}): {clip(ver_r.stderr or ver_r.stdout, 200)}"
            )
        cf_version = ver_r.stdout.strip()
        cf_agent_is_pinned = bool(pin[:9] in cf_version)

        sd_ver_r = run_cmd(["/usr/bin/systemctl", "--version"], timeout=30)
        systemd_version = (
            sd_ver_r.stdout.splitlines()[0].strip()
            if sd_ver_r.rc == 0 and sd_ver_r.stdout.splitlines()
            else "systemd (unknown version)"
        )
        os_pretty = (
            _parse_os_release(os_release_path.read_text(encoding="utf-8", errors="replace"))
            if os_release_path.is_file()
            else "Linux"
        )
        gh_run_id = os.environ.get("GITHUB_RUN_ID")
        env_provenance = (
            f"github-actions:linux.yml#{gh_run_id}"
            if gh_run_id and gh_run_id.isdigit()
            else "disposable-linux-systemd-vm"
        )
        ci_context: dict[str, Any] = {
            "source_tree": lib._git("rev-parse", "HEAD^{tree}"),
        }
        if gh_run_id and gh_run_id.isdigit():
            ci_context.update(
                {
                    "github_run_id": gh_run_id,
                    "github_event_name": os.environ.get("GITHUB_EVENT_NAME") or None,
                    "github_sha": os.environ.get("GITHUB_SHA") or None,
                    "github_ref": os.environ.get("GITHUB_REF") or None,
                    "pr_head_sha": os.environ.get("TENDCF_PR_HEAD_SHA") or None,
                }
            )

        cf_component_label = (
            f"pinned CFEngine fork build ({pin[:10]}) at {prefix}"
            if cf_agent_is_pinned
            else f"CFEngine build ({cf_version}; NOT pinned fork {pin[:10]}) at {prefix}"
        )

        rec = lib.Recorder(
            "linux-systemd-vm-second-apply-drift-and-unreadable-inventory",
            [
                POLICY_DIR / "tendcf_services.cf",
                POLICY_DIR / "templates" / "systemd.service.mustache",
                LINUX_INSTALLER,
                PROJECTOR_SCRIPT,
                AUDIT_LOG_SCRIPT,
                LINUX_CANARY_DIR / "host_specific.json",
                LINUX_CANARY_DIR / "host_specific-absent.json",
                HERE / "lib.py",
                HERE / "linux_vm_obs1_apply_drift.py",
            ],
            {
                "environment_class": f"disposable Linux systemd VM ({os_pretty})",
                "environment_provenance": env_provenance,
                "ci_context": ci_context,
                "os_pretty_name": os_pretty,
                "systemd_version": systemd_version,
                "cf_agent_version": cf_version,
                "pinned_fork_commit": pin,
                "cf_agent_is_pinned_build": cf_agent_is_pinned,
                "real_components": [
                    f"disposable {os_pretty} VM with PID 1 {systemd_version}",
                    cf_component_label,
                    "deploy/linux/tendcf-install.sh",
                    "policy/tendcf_services.cf (tendcf_services bundle)",
                    "/usr/bin/systemctl & /usr/bin/systemd-analyze",
                    f"{CANARY_UNIT_PATH} (root:root 0644)",
                    f"{prefix}/bin/cf-execd --once & {EXECD_UNIT}",
                    "independent pure-stdlib read-only observer subprocess",
                ],
                "simulated": [
                    "none for Observation 1 (canary service command is /usr/bin/sleep infinity)",
                ],
            },
        )
        host = LinuxSystemdHost(
            rec,
            prefix=prefix,
            installer=installer,
            workdir=workdir,
            golden_unit_bytes=golden_unit_bytes,
            good_inventory_bytes=good_inventory_bytes,
            absent_inventory_path=str(absent_inventory_path),
            cf_agent_is_pinned=cf_agent_is_pinned,
            ifelapsed_wait_s=ifelapsed_wait_s,
            drain_timeout_s=drain_timeout_s,
            python_bin=python_bin,
            run_cmd=run_cmd,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
            cgroup_root=cgroup_root,
        )
        host_ref = host
        interrupted_exc: Interrupted | None = None
        with lib.Workspace(keep=False) as ws:
            try:
                scenarios(rec, host)
            except Interrupted as exc:
                interrupted_exc = exc
                if not rec.doc["scenarios"]:
                    rec.scenario("setup", "real-linux-vm-systemd")
                rec.check("scenarios ran to completion", None, f"{type(exc).__name__}: {exc}")
            except Exception as exc:  # noqa: BLE001  Record unexpected scenario errors as failed evidence.
                if not rec.doc["scenarios"]:
                    rec.scenario("setup", "real-linux-vm-systemd")
                rec.check("scenarios ran to completion", None, f"{type(exc).__name__}: {exc}")

            # Clean up system state and verify removal BEFORE finalizing the JSON record.
            prev_i2 = signal.signal(signal.SIGINT, signal.SIG_IGN)
            prev_t2 = signal.signal(signal.SIGTERM, signal.SIG_IGN)
            try:
                cleanup_attempted = True
                cleanup_res = _cleanup_system_state(
                    installer,
                    run_cmd,
                    purge_spool=purge_spool_on_cleanup,
                    drain_execd=host.execd_enabled_during_run,
                    install_prefix=prefix,
                    cgroup_root=cgroup_root,
                    python_bin=python_bin,
                    sleep_fn=sleep_fn,
                    monotonic_fn=monotonic_fn,
                )
            finally:
                signal.signal(signal.SIGINT, prev_i2)
                signal.signal(signal.SIGTERM, prev_t2)

            rec.doc["system_cleanup"] = cleanup_res
            if not rec.doc["scenarios"]:
                rec.scenario("system-cleanup", "disposable-linux-systemd-vm")
            rec.check(
                "disposable VM system state cleaned up (canary and execd removed)",
                [True, True, None],
                [
                    cleanup_res["canary_removed"],
                    cleanup_res["execd_removed"],
                    cleanup_res["error"],
                ],
            )
            rc = rec.finish(ws, out_path)
            if interrupted_exc is not None:
                raise interrupted_exc
            return rc
    finally:
        if mutated and not cleanup_attempted:
            prev_i3 = signal.signal(signal.SIGINT, signal.SIG_IGN)
            prev_t3 = signal.signal(signal.SIGTERM, signal.SIG_IGN)
            try:
                _cleanup_system_state(
                    installer,
                    run_cmd,
                    purge_spool=purge_spool_on_cleanup,
                    drain_execd=bool(host_ref and host_ref.execd_enabled_during_run),
                    install_prefix=prefix,
                    cgroup_root=cgroup_root,
                    python_bin=python_bin,
                    sleep_fn=sleep_fn,
                    monotonic_fn=monotonic_fn,
                )
            finally:
                signal.signal(signal.SIGINT, prev_i3)
                signal.signal(signal.SIGTERM, prev_t3)
        _restore_signal_handlers(prev_int, prev_term)


def main(argv: list[str] | None = None) -> int:
    lib.refuse_root()
    if platform.system() != "Linux" or not Path("/run/systemd/system").is_dir():
        print(
            "SKIP: disposable Linux systemd VM observation requires Linux booted by systemd",
            file=sys.stderr,
        )
        return 3
    parser = argparse.ArgumentParser(
        description=(
            "Disposable Linux systemd root VM Observation 1 "
            "(apply, drift, unavailable inventory, cf-execd)"
        )
    )
    parser.add_argument(
        "--allow-system-mutation",
        action="store_true",
        help="Required safety acknowledgement: mutates /etc/systemd/system and /opt/tendcf",
    )
    parser.add_argument(
        "--reset-workdir",
        action="store_true",
        help="Remove existing /opt/tendcf/var/* workdir before install (for clean CI VM reuse)",
    )
    parser.add_argument("--prefix", type=str, default=DEFAULT_PREFIX)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--ifelapsed-wait", type=float, default=65.0)
    parser.add_argument("--drain-timeout", type=float, default=60.0)
    args = parser.parse_args(argv)

    os.umask(0o077)
    try:
        return run_linux_vm_observation(
            allow_system_mutation=args.allow_system_mutation,
            prefix=args.prefix,
            reset_workdir=args.reset_workdir,
            out_path=args.out,
            ifelapsed_wait_s=args.ifelapsed_wait,
            drain_timeout_s=args.drain_timeout,
        )
    except Refusal as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    except Interrupted as exc:
        print(f"INTERRUPTED: {exc}", file=sys.stderr)
        return 130
    except StepFail as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
