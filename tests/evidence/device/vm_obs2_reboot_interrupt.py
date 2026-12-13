#!/usr/bin/env python3
"""Disposable state-1 macOS VM Observation 2: Step 9 real power-off/reboot interruption & recovery.

Runs on a throwaway clone of `state1-golden` using `deploy/darwin/state1-vm/state1_vm.py`'s
driver lock, two-VM cap, pinned SSH host key (`vmssh`), artifact provenance check, and
always-delete clone cleanup — plus a dedicated virtual secondary disk attached via
`tart run --root-disk-opts=sync=full --disk=<anchor.img>:sync=full` (formatted as APFS `/Volumes/TendcfAnchor` and
pinned in `/etc/tendcf/rollback-anchor.path`, with ZERO `TENDCF_ALLOW_SIMULATED_ANCHOR=1`).

REAL:
  - Disposable macOS 27.2 VM (`state1-golden` clone), `root` execution
  - Real abrupt VM power-offs (`tart stop --timeout 0` -> `VZVirtualMachine.stop`, kernel &
    page cache lost) followed by cold reboots (verified via `sysctl -n kern.bootsessionuuid`)
  - Dedicated secondary virtual block device (`--disk=<anchor.img>:sync=full`, APFS
    `/Volumes/TendcfAnchor`, `st_dev != state_dir.st_dev`) pinned in `/etc/tendcf/rollback-anchor.path`
  - Real Step 9 device path: `tools/tendcf_validate.py` (`init`, `propose`, `accept`,
    `reconcile --applied auto`, `status`, `run`, `recover-nonce`, `recover`),
    `tools/approval_enforce.py`, `tools/tuf_release.py`, `tools/projector.py`
  - Pinned CFEngine fork (`overlay/fork.json`) from verified `macos-fork-build.yml` artifact,
    invoked as real `/opt/tendcf/bin/cf-agent` by `tendcf_validate.py run`
  - Independent host-side read-only observer over pinned SSH (imports nothing from `tendcf`)

SIMULATED (explicitly recorded in the JSON evidence):
  - TUF release signing and owner approval/recovery signing use public test seeds
    (`tests/approval/_ed25519_test_signer.py`); they protect nothing on a real host
  - Approved policy inside `policy-tree.tar` is a minimal CFEngine marker bundle proving real
    `cf-agent` loaded the verified private workdir's `host_specific.json` (not LaunchDaemons)
  - Crash boundaries pause via `tendcf_validate.accept_release`'s hook arguments right before
    the host pulls virtual power (`tart stop --timeout 0`)

Usage (run via `~/ops/site-private-djbclark/bin/bgrun` on bigmac):

    python3 -I -B tests/evidence/device/vm_obs2_reboot_interrupt.py \
        --artifact-run 46329395667 \
        --out tests/evidence/device/records/2026-12-01-macos-state1-vm-obs2/obs2.json
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
VMDIR = REPO / "deploy" / "darwin" / "state1-vm"

for _p in (str(HERE), str(VMDIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lib  # noqa: E402
import state1_vm as drv  # noqa: E402
import vmssh  # noqa: E402

AE = lib.load_module("tendcf_vm_obs2_ae", REPO / "tools" / "approval_enforce.py")
PJ = lib.load_module("tendcf_vm_obs2_pj", REPO / "tools" / "projector.py")
TUF = lib.load_module("tendcf_vm_obs2_tuf", REPO / "tools" / "tuf_release.py")
SIGNER = lib.load_module(
    "tendcf_vm_obs2_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py"
)

OBS2_CLONE_PREFIX = f"{drv.CHECK_PREFIX}obs2-"
ANCHOR_VOLUME_LABEL = "TendcfAnchor"
ANCHOR_VOLUME_MOUNT = f"/Volumes/{ANCHOR_VOLUME_LABEL}"
ANCHOR_LOCATOR_PATH = "/etc/tendcf/rollback-anchor.path"
ANCHOR_DISK_BYTES = 256 * 1024 * 1024  # 256 MiB sparse raw disk image (plenty of room for GPT+APFS)
GUEST_WORK_ROOT = "/private/var/db/tendcf-obs2"
SHARED_CF_MARKER_PATH = f"{GUEST_WORK_ROOT}/cf_run_marker.txt"
HOST_ID = "obs2-vm"
SERVICE_ID = "com.tendcf.obs2.demo"
DEFAULT_DOMAINS = ("device-trust", "supervision")

# Public test seeds (never used on a real device).
SEED_HOST = bytes([0x11]) * 32
SEED_OWNER = bytes([0x33]) * 32
HOST_KEY = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_HOST))
OWNER_KEY = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_OWNER))


def _mk_tuf_signer(seed_byte: int) -> tuple[Any, str]:
    seed = bytes([seed_byte] * 32)
    pub = SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return TUF.CallbackSigner(kid, lambda msg, s=seed: SIGNER.sign(s, msg)), kid


def sign_approval_record(seed: bytes, record: dict[str, Any]) -> bytes:
    unsigned = dict(record)
    unsigned.pop("signature", None)
    payload = AE.signing_payload_bytes({**unsigned, "signature": "ed25519-sig:" + "0" * 128})
    sig_hex = SIGNER.sign(seed, payload).hex()
    return AE.jcs_dumps({**unsigned, "signature": f"ed25519-sig:{sig_hex}"})


def make_marker_policy_tar(marker_path: str) -> bytes:
    """Build a deterministic USTAR policy-tree.tar that proves real cf-agent loaded host_specific.json."""
    entry_cf = (
        "body common control\n"
        "{\n"
        '      bundlesequence => { "obs2_real_cf_check" };\n'
        "}\n"
        "bundle agent obs2_real_cf_check\n"
        "{\n"
        "  vars:\n"
        '      "doc" data => readjson("$(sys.workdir)/data/host_specific.json", 65536);\n'
        '      "cmd" string => format("%S", "doc");\n'
        "  commands:\n"
        f'      "/bin/sh -c \'printf \\"%s\\" \\"$1\\" > {marker_path}\' _ \'$(sys.workdir)|$(cmd)\'"\n'
        "        contain => obs2_in_shell;\n"
        "}\n"
        "body contain obs2_in_shell\n"
        "{\n"
        '      useshell => "useshell";\n'
        "}\n"
    ).encode("utf-8")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        fi = tarfile.TarInfo(name="policy/tendcf_services.cf")
        fi.type = tarfile.REGTYPE
        fi.mode = 0o644
        fi.uid = 0
        fi.gid = 0
        fi.mtime = 0
        fi.size = len(entry_cf)
        tf.addfile(fi, io.BytesIO(entry_cf))
    return buf.getvalue()


def make_goal_doc(policy_tar_bytes: bytes, seconds: str) -> dict[str, Any]:
    pt_sha = "sha256:" + hashlib.sha256(policy_tar_bytes).hexdigest()
    return {
        "schema_version": 9,
        "host": HOST_KEY,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {OWNER_KEY: {"role": "owner", "state": "present"}},
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "d4" * 32,
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {"sha256": pt_sha, "state": "present"}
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
                        SERVICE_ID: {
                            "bundle": "obs2",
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


def build_tuf_releases(base_dir: Path, marker_path: str, now: datetime.datetime) -> dict[str, Any]:
    """Create signed TUF root + release v1 (86400) and release v2 (86401) in base_dir."""
    r1, r1k = _mk_tuf_signer(11)
    r2, r2k = _mk_tuf_signer(12)
    r3, r3k = _mk_tuf_signer(13)
    ts, tsk = _mk_tuf_signer(21)
    sn, snk = _mk_tuf_signer(22)
    tg, tgk = _mk_tuf_signer(23)
    roles = {
        "root": TUF.TufRoleSpec(keyids=(r1k, r2k, r3k), threshold=2),
        "timestamp": TUF.TufRoleSpec(keyids=(tsk,), threshold=1),
        "snapshot": TUF.TufRoleSpec(keyids=(snk,), threshold=1),
        "targets": TUF.TufRoleSpec(keyids=(tgk,), threshold=1),
    }
    root_v1 = TUF.build_root_metadata(
        version=1,
        expires=now + datetime.timedelta(days=365),
        roles=roles,
        signers=(r1, r2),
    )
    policy_tar = make_marker_policy_tar(marker_path)
    g1_doc = make_goal_doc(policy_tar, "86400")
    g2_doc = make_goal_doc(policy_tar, "86401")
    g1_bytes = TUF.jcs_bytes(g1_doc)
    g2_bytes = TUF.jcs_bytes(g2_doc)

    def _cut(rel_dir: Path, ver: int, goal_bytes: bytes) -> None:
        targets_dir = rel_dir / "targets"
        targets_dir.mkdir(parents=True, exist_ok=True)
        TUF.atomic_write_bytes(rel_dir / "root.json", root_v1, mode=0o644)
        TUF.atomic_write_bytes(targets_dir / "policy-tree.tar", policy_tar, mode=0o644)
        TUF.atomic_write_bytes(targets_dir / f"{HOST_ID}.goal.json", goal_bytes, mode=0o644)
        custom = {
            "release_number": ver,
            "site_repo": "https://github.com/example/tendcf-obs2-vm",
            "site_private_commit": ("1" if ver == 1 else "2") * 40,
            "site_private_tree": ("2" if ver == 1 else "3") * 40,
            "site_lock_sha256": "sha256:" + "3" * 64,
            "tendcf_rev": "4" * 40,
            "tendcf_tree": "5" * 40,
            "gate_tools_tendcf_rev": "4" * 40,
            "plugin_set": {
                "in_tree": [],
                "out_of_tree": [],
                "canonical_digest": "sha256:" + "6" * 64,
            },
            "signer_backend": "ci-env-secret",
            "signer_path": "job-b-ci",
            "break_glass": False,
            "job_a_run_id": f"obs2-vm-job-a-{ver}",
            "job_b_prime_run_id": f"obs2-vm-job-bp-{ver}",
            "ceremony_marker_id": None,
        }
        TUF.build_and_sign_tuf_release(
            trusted_root_bytes=root_v1,
            release_dir=rel_dir,
            target_digests={
                "targets/policy-tree.tar": (len(policy_tar), hashlib.sha256(policy_tar).hexdigest()),
                f"targets/{HOST_ID}.goal.json": (len(goal_bytes), hashlib.sha256(goal_bytes).hexdigest()),
            },
            custom=custom,
            release_version=ver,
            targets_signers=(tg,),
            snapshot_signers=(sn,),
            timestamp_signers=(ts,),
            now=now,
        )

    rel_v1 = base_dir / "rel_v1"
    rel_v2 = base_dir / "rel_v2"
    _cut(rel_v1, 1, g1_bytes)
    _cut(rel_v2, 2, g2_bytes)
    root_path = base_dir / "root.json"
    root_path.write_bytes(root_v1)
    return {
        "root_path": root_path,
        "rel_v1": rel_v1,
        "rel_v2": rel_v2,
        "g1_sha": AE.canonical_sha256(g1_doc),
        "g2_sha": AE.canonical_sha256(g2_doc),
        "proj_v1_sha": hashlib.sha256(PJ.project(g1_doc)).hexdigest(),
        "proj_v2_sha": hashlib.sha256(PJ.project(g2_doc)).hexdigest(),
    }


# Pure-stdlib read-only guest observer streamed over pinned SSH.
# Imports nothing from tendcf and mutates nothing on the guest.
GUEST_OBS2_OBSERVE_PY = r"""
import hashlib, json, os, re, stat, subprocess, sys

state_dir, anchor_path, proj_path, pol_link, marker_path, locator_path = sys.argv[1:7]

def sha256_file(p):
    try:
        with open(p, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None

def obs_file(p):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return {"exists": False}
    info = {
        "exists": True,
        "regular": stat.S_ISREG(st.st_mode),
        "is_symlink": stat.S_ISLNK(st.st_mode),
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "dev": st.st_dev,
        "inode": st.st_ino,
        "mtime_ns": st.st_mtime_ns,
        "size": st.st_size,
    }
    if stat.S_ISREG(st.st_mode):
        info["sha256"] = sha256_file(p)
    elif stat.S_ISLNK(st.st_mode):
        try:
            info["target"] = os.readlink(p)
        except OSError:
            info["target"] = None
    return info

def read_json(p):
    try:
        with open(p, "rb") as fh:
            return json.loads(fh.read().decode("utf-8"))
    except Exception:
        return None

boot_r = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], capture_output=True, text=True, timeout=15)
boot_uuid = boot_r.stdout.strip() if boot_r.returncode == 0 else None

state_dev = None
try:
    state_dev = os.stat(state_dir).st_dev
except OSError:
    pass

anchor_parent_dev = None
try:
    anchor_parent_dev = os.stat(os.path.dirname(anchor_path)).st_dev
except OSError:
    pass

hwm_doc = read_json(os.path.join(state_dir, "hwm.json"))
cur_info = obs_file(os.path.join(state_dir, "current"))
gens_dir = os.path.join(state_dir, "gen")
gens = sorted(os.listdir(gens_dir)) if os.path.isdir(gens_dir) else []

store_dir = os.path.join(state_dir, "approval", "replay-store")
version_files = []
if os.path.isdir(store_dir):
    for name in sorted(os.listdir(store_dir)):
        if re.fullmatch(r"replay-store\.v\d+\.json", name):
            version_files.append(name)

anchor_doc = read_json(anchor_path)
anchor_gen = anchor_doc.get("store_generation") if isinstance(anchor_doc, dict) else None
anchor_sha = anchor_doc.get("store_sha256") if isinstance(anchor_doc, dict) else None
active_store_path = (
    os.path.join(store_dir, f"replay-store.v{anchor_gen}.json")
    if isinstance(anchor_gen, int)
    else None
)
active_store_sha = sha256_file(active_store_path) if active_store_path else None
active_store_doc = read_json(active_store_path) if active_store_path else None
raw_rejects = active_store_doc.get("persisted_rejects") if isinstance(active_store_doc, dict) else None
if isinstance(raw_rejects, dict):
    persisted_rejects = sorted(raw_rejects.keys())
elif isinstance(raw_rejects, list):
    persisted_rejects = list(raw_rejects)
else:
    persisted_rejects = []

store_obs = {
    "version_files": version_files,
    "anchor_exists": os.path.isfile(anchor_path),
    "anchor_generation": anchor_gen,
    "anchor_recovery_epoch": anchor_doc.get("recovery_epoch") if isinstance(anchor_doc, dict) else None,
    "anchor_digest_matches": (
        bool(anchor_sha) and active_store_sha == anchor_sha
    ),
    "state_dev": state_dev,
    "anchor_dev": anchor_parent_dev,
    "separate_filesystem": (
        state_dev is not None and anchor_parent_dev is not None and state_dev != anchor_parent_dev
    ),
    "approval_seq": active_store_doc.get("approval_seq") if isinstance(active_store_doc, dict) else None,
    "applied_baseline_sha256": (
        active_store_doc.get("applied_baseline_sha256") if isinstance(active_store_doc, dict) else None
    ),
    "pending_actuation": (
        active_store_doc.get("pending_actuation") is not None
        if isinstance(active_store_doc, dict)
        else None
    ),
    "persisted_rejects": persisted_rejects,
    "voided": active_store_doc.get("voided") if isinstance(active_store_doc, dict) else None,
}

marker_text = None
if os.path.isfile(marker_path):
    try:
        marker_text = open(marker_path, "r", encoding="utf-8", errors="replace").read()[:512]
    except OSError:
        marker_text = None

locator_text = None
if os.path.isfile(locator_path):
    try:
        locator_text = open(locator_path, "r", encoding="utf-8", errors="replace").read().strip()
    except OSError:
        locator_text = None

doc = {
    "boot_session_uuid": boot_uuid,
    "hwm_targets_version": hwm_doc.get("targets_version") if isinstance(hwm_doc, dict) else None,
    "current": cur_info,
    "generations": gens,
    "store": store_obs,
    "projection": obs_file(proj_path),
    "policy_symlink": obs_file(pol_link),
    "cf_marker": {"exists": os.path.isfile(marker_path), "text": marker_text},
    "anchor_locator_path": locator_text,
}
sys.stdout.write(json.dumps(doc, sort_keys=True) + "\n")
"""

# Pure-stdlib guest helper to format the newly attached unformatted secondary disk as APFS TendcfAnchor.
GUEST_FORMAT_ANCHOR_DISK_PY = r"""
import json, os, plistlib, stat, subprocess, sys

label = sys.argv[1]
expected_size = int(sys.argv[2])
mount_point = f"/Volumes/{label}"
if os.path.ismount(mount_point):
    subprocess.run(["/usr/sbin/diskutil", "enableOwnership", mount_point], capture_output=True, text=True, check=True, timeout=30)
    os.chown(mount_point, 0, 0)
    os.chmod(mount_point, 0o755)
    st = os.stat(mount_point)
    sys.stdout.write(json.dumps({"formatted": False, "mount": mount_point, "uid": st.st_uid, "mode": oct(stat.S_IMODE(st.st_mode)), "dev": st.st_dev}) + "\n")
    sys.exit(0)

# List all whole disks and find the single unformatted secondary disk matching expected_size
# (note: Tart --disk VirtIO devices can enumerate as disk0 ahead of the 50 GB GPT boot disk).
r = subprocess.run(["/usr/sbin/diskutil", "list", "-plist"], capture_output=True, check=True, timeout=30)
pl = plistlib.loads(r.stdout)
candidates = []
summary = []
for d in pl.get("AllDisksAndPartitions", []):
    dev = d.get("DeviceIdentifier", "")
    size = d.get("Size", 0)
    parts = d.get("Partitions") or []
    apfs = d.get("APFSPhysicalStores") or []
    vols = d.get("APFSVolumes") or []
    content = d.get("Content") or ""
    summary.append((dev, size, len(parts), len(apfs), len(vols), content, d.get("OSInternal")))
    if d.get("OSInternal") or content:
        continue
    if not parts and not apfs and not vols and size == expected_size:
        candidates.append((dev, size))
if len(candidates) != 1:
    sys.stderr.write(f"expected exactly 1 unformatted {expected_size}-byte secondary disk, found: {candidates!r}; all={summary!r}\n")
    sys.exit(2)

dev, size = candidates[0]
subprocess.run(
    ["/usr/sbin/diskutil", "eraseDisk", "APFS", label, "GPT", f"/dev/{dev}"],
    capture_output=True, text=True, check=True, timeout=120,
)
if not os.path.ismount(mount_point):
    subprocess.run(["/usr/sbin/diskutil", "mount", label], capture_output=True, text=True, check=True, timeout=30)
subprocess.run(["/usr/sbin/diskutil", "enableOwnership", mount_point], capture_output=True, text=True, check=True, timeout=30)
os.chown(mount_point, 0, 0)
os.chmod(mount_point, 0o755)
st = os.stat(mount_point)
sys.stdout.write(json.dumps({
    "formatted": True,
    "device": f"/dev/{dev}",
    "size": size,
    "mount": mount_point,
    "uid": st.st_uid,
    "mode": oct(stat.S_IMODE(st.st_mode)),
    "dev": st.st_dev,
}) + "\n")
"""

# Pure-stdlib guest helper to invoke real tendcf_validate.accept_release with a named crash boundary hook.
# When the hook fires, it writes & fsyncs boundary.reached (and its directory) and blocks until host power-off.
GUEST_BLOCKED_ACCEPT_PY = r"""
import errno, fcntl, importlib.util, json, os, select, sys
from pathlib import Path

tools_dir, state_dir, release_dir, record_path, proj_out, pol_link, boundary, marker_file = sys.argv[1:9]

def fullsync(fd):
    os.fsync(fd)
    fs = getattr(fcntl, "F_FULLFSYNC", None)
    if fs is not None:
        try:
            fcntl.fcntl(fd, fs)
        except OSError as exc:
            if exc.errno not in (errno.ENOTSUP, errno.EINVAL, errno.ENOTTY):
                raise

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

dv = load("tendcf_validate_live", Path(tools_dir) / "tendcf_validate.py")

def hit_boundary(name):
    if name != boundary:
        return
    tmp = marker_file + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (name + "\n").encode("ascii"))
        fullsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, marker_file)
    dfd = os.open(os.path.dirname(marker_file), os.O_RDONLY)
    try:
        fullsync(dfd)
    finally:
        os.close(dfd)
    # Wait indefinitely for the host to pull virtual power (tart stop --timeout 0).
    select.select([], [], [], 300.0)
    os._exit(71)

kwargs = {}
hook_map = {
    "before-replace": "before_replace_hook",
    "before-anchor": "before_anchor_hook",
    "before-apply": "before_apply_hook",
    "after-hwm": "after_hwm_hook",
    "after-current-swap": "after_current_swap_hook",
    "before-publish": "before_publish_hook",
}
if boundary in hook_map:
    kwargs[hook_map[boundary]] = lambda: hit_boundary(boundary)

res = dv.accept_release(
    Path(state_dir),
    release_source=Path(release_dir),
    record_bytes=Path(record_path).read_bytes(),
    projection_out=Path(proj_out),
    policy_symlink=Path(pol_link),
    **kwargs,
)
hit_boundary("after-return")
sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
"""

# Pure-stdlib guest helper to atomically write and fsync a root-owned file from stdin.
GUEST_WRITE_FILE_PY = r"""
import errno, fcntl, os, sys
p, mode_s = sys.argv[1], sys.argv[2]
mode = int(mode_s, 8)
data = sys.stdin.buffer.read()
def fullsync(fd):
    os.fsync(fd)
    fs = getattr(fcntl, "F_FULLFSYNC", None)
    if fs is not None:
        try:
            fcntl.fcntl(fd, fs)
        except OSError as exc:
            if exc.errno not in (errno.ENOTSUP, errno.EINVAL, errno.ENOTTY):
                raise
os.makedirs(os.path.dirname(p), mode=0o755, exist_ok=True)
tmp = p + ".tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
try:
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        fullsync(fh.fileno())
    os.chown(tmp, 0, 0)
    os.chmod(tmp, mode)
    os.replace(tmp, p)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
dfd = os.open(os.path.dirname(p), os.O_RDONLY)
try:
    fullsync(dfd)
finally:
    os.close(dfd)
"""


# Pure-stdlib guest helper to flush directory/file trees to APFS storage (F_FULLFSYNC).
GUEST_FULLSYNC_TREE_PY = r"""
import errno, fcntl, os, sys

fs = getattr(fcntl, "F_FULLFSYNC", None)

def sync_fd(fd):
    os.fsync(fd)
    if fs is not None:
        try:
            fcntl.fcntl(fd, fs)
        except OSError as exc:
            if exc.errno not in (errno.ENOTSUP, errno.EINVAL, errno.ENOTTY):
                raise

def sync_path(p):
    if not os.path.exists(p) or os.path.islink(p):
        return
    fd = os.open(p, os.O_RDONLY)
    try:
        sync_fd(fd)
    finally:
        os.close(fd)

for target in sys.argv[1:]:
    if os.path.isdir(target) and not os.path.islink(target):
        for root, dirs, files in os.walk(target):
            for f in files:
                sync_path(os.path.join(root, f))
            sync_path(root)
        parent = os.path.dirname(target.rstrip("/"))
        if parent:
            sync_path(parent)
    else:
        sync_path(target)
"""


# Pure-stdlib guest helper (Issue #151 / PR #155 R2 L2): roll a state directory back to a snapshot IN PLACE, i.e.
# empty `dst` and re-populate it from `src` WITHOUT replacing `dst` itself, so `dst` keeps its (st_dev, st_ino)
# identity. Any top-level names given after `src` are KEPT untouched in `dst` (not removed, not overwritten from `src`):
# the caller keeps `consent-authority.json` so the caller-authority pins still match and `run` is refused on the
# post-authority-check rollback path rather than at the authority-identity check. Prints
# `{"before": [dev, ino], "after": [dev, ino], "kept": [...]}` so the caller can assert identity was preserved.
GUEST_INPLACE_ROLLBACK_PY = r"""
import json, os, shutil, stat, sys

dst, src = sys.argv[1], sys.argv[2]
keep = set(sys.argv[3:])
before = os.stat(dst)
for name in os.listdir(dst):
    if name in keep:
        continue
    path = os.path.join(dst, name)
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        os.unlink(path)
for name in os.listdir(src):
    if name in keep:
        continue
    s_path = os.path.join(src, name)
    d_path = os.path.join(dst, name)
    if os.path.isdir(s_path) and not os.path.islink(s_path):
        shutil.copytree(s_path, d_path, symlinks=True)
    else:
        shutil.copy2(s_path, d_path, follow_symlinks=False)
for name in os.listdir(src):
    if name in keep:
        continue
    s_top = os.path.join(src, name)
    top = os.lstat(s_top)
    os.lchown(os.path.join(dst, name), top.st_uid, top.st_gid)
    # Recurse ONLY into a real directory (lstat, never a symlink-to-directory): os.walk() follows a symlink passed
    # as its root even with followlinks=False, which would chown/walk outside the restored tree.
    if not stat.S_ISDIR(top.st_mode):
        continue
    for root, dirs, files in os.walk(s_top, followlinks=False):
        for entry in dirs + files:
            s_path = os.path.join(root, entry)
            d_path = os.path.normpath(os.path.join(dst, os.path.relpath(s_path, src)))
            st = os.lstat(s_path)
            os.lchown(d_path, st.st_uid, st.st_gid)
src_st = os.stat(src)
os.chown(dst, src_st.st_uid, src_st.st_gid)
os.chmod(dst, stat.S_IMODE(src_st.st_mode))
after = os.stat(dst)
sys.stdout.write(json.dumps({"before": [before.st_dev, before.st_ino], "after": [after.st_dev, after.st_ino], "kept": sorted(keep & set(os.listdir(dst)))}) + "\n")
"""


def _create_sparse_anchor_disk(path: Path, size_bytes: int = ANCHOR_DISK_BYTES) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.ftruncate(fd, size_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)


class DiskVm(drv.Vm):
    """Subclass of state1_vm.Vm attaching both root and secondary anchor disk with sync=full."""

    def __init__(self, ctx: drv.Ctx, name: str, anchor_disk: Path):
        super().__init__(ctx, name)
        self.anchor_disk = anchor_disk

    def start(self, *, limit: int = drv.VM_CAP) -> None:
        drv.assert_vm_cap(self.ctx, limit=limit)
        log = self.ctx.logs() / f"{self.name}-run.log"
        argv = [
            "tart",
            "run",
            "--no-graphics",
            "--root-disk-opts=sync=full",
            f"--disk={self.anchor_disk}:sync=full",
            self.name,
        ]
        self.ctx.err("$ " + shlex.join(argv) + f"   (log {log})")
        self.proc = self.ctx.runner.start(  # type: ignore[attr-defined]
            argv, log_path=log, env=self.ctx.tart_env()
        )


def _macos_version_label(sw_vers_text: str) -> str:
    m = re.search(r"ProductVersion:\s*([^\s/]+)", sw_vers_text)
    return f"macOS {m.group(1)}" if m else "macOS"


def _stage_obs2_bundle(
    ctx: drv.Ctx,
    t: vmssh.Target,
    tarball: Path,
    sha256_path: Path,
    releases_root: Path,
) -> tuple[str, str]:
    """Stage CFEngine artifact + Step 9 validator tools + signed TUF releases into root-owned guest dirs."""
    installer_stage = drv.stage_renderer_bundle(ctx, t, tarball, sha256_path)
    obs2_stage = f"{GUEST_WORK_ROOT}/stage"
    mk = drv.rssh(
        ctx,
        t,
        ["sudo", "-n", "/bin/mkdir", "-p", GUEST_WORK_ROOT, obs2_stage],
        timeout=30,
    )
    if mk.rc != 0:
        raise drv.StepFail(f"mkdir {obs2_stage} failed (rc {mk.rc}): {drv.clip(mk.stderr, 200)}")
    cm = drv.rssh(
        ctx,
        t,
        ["sudo", "-n", "/bin/chmod", "0700", GUEST_WORK_ROOT, obs2_stage],
        timeout=30,
    )
    if cm.rc != 0:
        raise drv.StepFail(f"chmod {obs2_stage} failed (rc {cm.rc}): {drv.clip(cm.stderr, 200)}")

    files_to_send: list[tuple[Path, str]] = [
        (REPO / "tools" / "tendcf_validate.py", "tools/tendcf_validate.py"),
        (REPO / "tools" / "approval_enforce.py", "tools/approval_enforce.py"),
        (REPO / "tools" / "tuf_release.py", "tools/tuf_release.py"),
        (REPO / "tools" / "projector.py", "tools/projector.py"),
        (REPO / "tools" / "v11_contract.py", "tools/v11_contract.py"),
        (REPO / "tools" / "v11_device_stage4.py", "tools/v11_device_stage4.py"),
    ]
    for sub in sorted(releases_root.rglob("*")):
        if sub.is_file():
            rel = sub.relative_to(releases_root).as_posix()
            files_to_send.append((sub, f"releases/{rel}"))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for src, arcname in files_to_send:
            ti = tarfile.TarInfo(name=arcname)
            data = src.read_bytes()
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    r = drv.rssh(
        ctx,
        t,
        ["sudo", "-n", "/usr/bin/tar", "-C", obs2_stage, "-xzf", "-"],
        input_bytes=buf.getvalue(),
        timeout=120,
    )
    if r.rc != 0:
        raise drv.StepFail(f"failed staging obs2 tools/releases (rc {r.rc}): {drv.clip(r.stderr, 200)}")
    r2 = drv.rssh(
        ctx,
        t,
        ["sudo", "-n", "/usr/sbin/chown", "-R", "root:wheel", GUEST_WORK_ROOT],
        timeout=60,
    )
    if r2.rc != 0:
        raise drv.StepFail(f"chown staged obs2 tools failed (rc {r2.rc}): {drv.clip(r2.stderr, 200)}")
    guest_python = f"{drv.FRAMEWORK_ROOT}/Versions/Current/bin/python3"
    r3 = drv.rssh(
        ctx,
        t,
        ["sudo", "-n", guest_python, "-I", "-S", "-B", "-", GUEST_WORK_ROOT],
        input_bytes=GUEST_FULLSYNC_TREE_PY.encode("utf-8"),
        timeout=60,
    )
    if r3.rc != 0:
        raise drv.StepFail(f"fullsync staged obs2 tools failed (rc {r3.rc}): {drv.clip(r3.stderr, 200)}")
    return installer_stage, obs2_stage


class Obs2VmHost:
    """Host-side coordinator for macOS VM Observation 2 with real hard power-off & cold reboot."""

    def __init__(
        self,
        rec: lib.Recorder,
        ctx: drv.Ctx,
        vm: DiskVm,
        known_hosts: Path,
        identity_key: Path,
        target: vmssh.Target,
        *,
        guest_stage: str,
        rel_meta: dict[str, Any],
        cf_agent_is_pinned: bool,
        popen_cls: Any = None,
        sleep_fn: Any = None,
        monotonic_fn: Any = None,
    ) -> None:
        self.rec = rec
        self.ctx = ctx
        self.vm = vm
        self.known_hosts = known_hosts
        self.identity_key = identity_key
        self.t = target
        self.guest_stage = guest_stage
        self.tools_dir = f"{guest_stage}/tools"
        self.validate_py = f"{self.tools_dir}/tendcf_validate.py"
        self.rel_root_json = f"{guest_stage}/releases/root.json"
        self.rel_v1 = f"{guest_stage}/releases/rel_v1"
        self.rel_v2 = f"{guest_stage}/releases/rel_v2"
        self.rel_meta = rel_meta
        self.cf_agent_is_pinned = cf_agent_is_pinned
        self.guest_python = f"{drv.FRAMEWORK_ROOT}/Versions/Current/bin/python3"
        self.cf_agent_bin = f"{drv.TENDCF_PREFIX}/bin/cf-agent"
        self.popen_cls = popen_cls if popen_cls is not None else subprocess.Popen
        self.sleep_fn = sleep_fn if sleep_fn is not None else time.sleep
        self.monotonic_fn = monotonic_fn if monotonic_fn is not None else time.monotonic

    def ensure_anchor_volume_mounted(self) -> None:
        """Ensure `/Volumes/TendcfAnchor` is mounted as a real filesystem after cold boot."""
        deadline = self.monotonic_fn() + 45.0
        check_mount_py = (
            "import os, sys; p = sys.argv[1]; "
            "sys.exit(0 if os.path.ismount(p) else 1)"
        )
        while True:
            r = drv.rssh(
                self.ctx,
                self.t,
                [self.guest_python, "-I", "-S", "-B", "-c", check_mount_py, ANCHOR_VOLUME_MOUNT],
                timeout=30,
            )
            if r.rc == 0:
                return
            drv.rssh(
                self.ctx,
                self.t,
                ["sudo", "-n", "/usr/sbin/diskutil", "mount", ANCHOR_VOLUME_LABEL],
                timeout=30,
            )
            if self.monotonic_fn() >= deadline:
                raise drv.StepFail(f"secondary anchor volume {ANCHOR_VOLUME_MOUNT} did not mount after reboot")
            self.sleep_fn(1.0)

    def write_guest_file(self, path: str, data: bytes, mode: str = "0600") -> None:
        r = drv.rssh(
            self.ctx,
            self.t,
            ["sudo", "-n", self.guest_python, "-I", "-S", "-B", "-c", GUEST_WRITE_FILE_PY, path, mode],
            input_bytes=data,
            timeout=60,
        )
        if r.rc != 0:
            raise drv.StepFail(
                f"failed writing {path} in guest (rc {r.rc}): {drv.clip(r.stderr or r.stdout, 240)}"
            )

    def rollback_state_dir_in_place(self, state_dir: str, snapshot: str, *, keep: tuple[str, ...] = ()) -> dict[str, Any]:
        """Restore `snapshot` over `state_dir` IN PLACE (state-dir identity preserved; `keep` names left untouched)."""
        r = drv.rssh(
            self.ctx,
            self.t,
            ["sudo", "-n", self.guest_python, "-I", "-S", "-B", "-c", GUEST_INPLACE_ROLLBACK_PY, state_dir, snapshot, *keep],
            timeout=120,
        )
        if r.rc != 0:
            raise drv.StepFail(f"in-place state-dir rollback failed (rc {r.rc}): {drv.clip(r.stderr or r.stdout, 240)}")
        try:
            doc = json.loads(r.stdout)
            before, after = doc["before"], doc["after"]
        except (ValueError, KeyError, TypeError) as exc:
            raise drv.StepFail(f"in-place state-dir rollback emitted unparsable identity proof: {exc}") from exc
        return {
            "before": before,
            "after": after,
            "identity_preserved": before == after,
            "kept": doc.get("kept"),
        }

    def fullsync_guest_paths(self, *paths: str) -> None:
        r = drv.rssh(
            self.ctx,
            self.t,
            ["sudo", "-n", self.guest_python, "-I", "-S", "-B", "-", *paths],
            input_bytes=GUEST_FULLSYNC_TREE_PY.encode("utf-8"),
            timeout=60,
        )
        if r.rc != 0:
            raise drv.StepFail(f"fullsync failed for {paths!r} (rc {r.rc}): {drv.clip(r.stderr, 200)}")

    def pin_anchor_locator(self, anchor_path: str) -> None:
        self.write_guest_file(ANCHOR_LOCATOR_PATH, (anchor_path + "\n").encode("utf-8"), mode="0644")

    def run_validate_cli(self, label: str, args: list[str], *, timeout: int = 120) -> dict[str, Any]:
        argv = [
            "sudo",
            "-n",
            "/usr/bin/env",
            f"TENDCF_CFENGINE_BINDIR={drv.TENDCF_PREFIX}/bin",
            self.guest_python,
            "-I",
            "-S",
            "-B",
            self.validate_py,
            *args,
        ]
        t0 = self.monotonic_fn()
        r = drv.rssh(self.ctx, self.t, argv, timeout=timeout)
        elapsed_s = round(self.monotonic_fn() - t0, 3)
        parsed: dict[str, Any] | None = None
        for text in (r.stdout, r.stderr):
            s = text.strip()
            if s.startswith("{"):
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        parsed = obj
                        break
                except (ValueError, RecursionError):
                    pass
            for line in reversed(s.splitlines()):
                ls = line.strip()
                if ls.startswith("{") and ls.endswith("}"):
                    try:
                        obj = json.loads(ls)
                        if isinstance(obj, dict):
                            parsed = obj
                            break
                    except (ValueError, RecursionError):
                        pass
            if parsed is not None:
                break
        shown = dict(parsed) if isinstance(parsed, dict) else None
        if shown is not None and "nonce" in shown:
            shown["nonce"] = "<device nonce>"
        self.rec.step(
            label,
            agent_report={
                "exit_status": r.rc,
                "elapsed_s": elapsed_s,
                "parsed": shown,
                "stdout_tail": r.stdout[-600:],
                "stderr_tail": r.stderr[-600:],
            },
        )
        return {
            "rc": r.rc,
            "parsed": parsed or {},
            "stdout": r.stdout,
            "stderr": r.stderr,
            "code": (parsed or {}).get("code"),
        }

    def observe(self, label: str, sc: dict[str, str]) -> dict[str, Any]:
        r = drv.rssh(
            self.ctx,
            self.t,
            [
                "sudo",
                "-n",
                self.guest_python,
                "-I",
                "-S",
                "-B",
                "-",
                sc["state_dir"],
                sc["anchor_path"],
                sc["proj_path"],
                sc["pol_link"],
                sc["marker_path"],
                ANCHOR_LOCATOR_PATH,
            ],
            input_bytes=GUEST_OBS2_OBSERVE_PY.encode("utf-8"),
            timeout=60,
        )
        if r.rc != 0:
            raise drv.StepFail(
                f"guest obs2 observer failed (rc {r.rc}): {drv.clip(r.stderr or r.stdout, 300)}"
            )
        seen = json.loads(r.stdout)
        self.rec.step(label, observation=seen)
        return seen

    def hard_poweroff_and_cold_boot(self, label: str, before_boot_uuid: str | None) -> tuple[str | None, float]:
        """Pull virtual power (`tart stop --timeout 0`), cold-boot the clone, and verify boot UUID changed."""
        t0 = self.monotonic_fn()
        sr = self.ctx.run(["tart", "stop", "--timeout", "0", self.vm.name], timeout=120)
        if not drv.wait_until(
            self.ctx,
            lambda: not (drv.local_vms(self.ctx).get(self.vm.name) or {}).get("Running"),
            60,
            1.0,
        ):
            raise drv.StepFail(
                f"tart stop --timeout 0 did not power off {self.vm.name} (rc={sr.rc})"
            )
        if self.vm.proc is not None:
            if self.vm.proc.wait(30) is None:
                self.vm.proc.kill()
                self.vm.proc.wait(10)
        poweroff_at = self.monotonic_fn()

        # Cold-boot the same clone with the same secondary anchor disk attached.
        self.vm.start()
        ip = self.vm.ip(wait=120)
        self.t = vmssh.Target(ip, str(self.known_hosts), identity=str(self.identity_key), no_agent=True)
        drv.wait_for_ssh(self.ctx, self.vm, self.t, timeout=180)
        self.ensure_anchor_volume_mounted()
        br = drv.rssh(self.ctx, self.t, ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], timeout=30)
        after_boot_uuid = br.stdout.strip() if br.rc == 0 else None
        reboot_elapsed = round(self.monotonic_fn() - t0, 3)
        self.rec.step(
            label,
            poweroff_event={
                "mechanism": "tart stop --timeout 0 (VZVirtualMachine.stop abrupt power-off)",
                "boot_uuid_before": before_boot_uuid,
                "boot_uuid_after": after_boot_uuid,
                "reboot_elapsed_s": reboot_elapsed,
            },
        )
        self.rec.check(
            "real kernel cold reboot verified (kern.bootsessionuuid changed)",
            True,
            bool(before_boot_uuid and after_boot_uuid and before_boot_uuid != after_boot_uuid),
        )
        return after_boot_uuid, poweroff_at

    def interrupt_accept_with_poweroff(
        self,
        sc: dict[str, str],
        record_path: str,
        boundary: str,
        before_boot_uuid: str | None,
    ) -> float:
        """Start blocked accept_release over SSH, wait for fsynced marker, then hard power-off VM."""
        drv.rssh(self.ctx, self.t, ["sudo", "-n", "/bin/rm", "-f", sc["boundary_marker"]], timeout=30)
        ssh_cmd = vmssh.ssh_argv(
            self.t,
            [
                "sudo",
                "-n",
                self.guest_python,
                "-I",
                "-S",
                "-B",
                "-",
                self.tools_dir,
                sc["state_dir"],
                self.rel_v2,
                record_path,
                sc["proj_path"],
                sc["pol_link"],
                boundary,
                sc["boundary_marker"],
            ],
        )
        proc = self.popen_cls(
            ssh_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=vmssh.ssh_env(self.t),
        )
        try:
            assert proc.stdin is not None
            proc.stdin.write(GUEST_BLOCKED_ACCEPT_PY.encode("utf-8"))
            proc.stdin.close()
            # Clear closed stdin handle before communicate() so Python 3.12 does not raise ValueError on flush.
            proc.stdin = None

            reached = False
            deadline = self.monotonic_fn() + 90.0
            while self.monotonic_fn() < deadline and proc.poll() is None:
                chk = drv.rssh(self.ctx, self.t, ["sudo", "-n", "/bin/test", "-f", sc["boundary_marker"]], timeout=30)
                if chk.rc == 0:
                    reached = True
                    break
                self.sleep_fn(0.25)

            if not reached:
                try:
                    out_b, err_b = proc.communicate(timeout=10)
                except (OSError, ValueError, subprocess.SubprocessError):
                    proc.kill()
                    out_b, err_b = proc.communicate(timeout=10)
                self.rec.check(
                    f"boundary {boundary!r} reached before power-off",
                    True,
                    f"not reached (rc={proc.returncode}, stderr={err_b.decode('utf-8', errors='replace')[-300:]})",
                )
                raise drv.StepFail(f"blocked accept did not reach boundary {boundary!r}")

            self.rec.check(f"boundary {boundary!r} reached and fsynced before power-off", True, True)
            # Pull virtual power immediately while accept_release is paused at the boundary!
            _new_boot, poweroff_at = self.hard_poweroff_and_cold_boot(
                f"REAL POWER-OFF at {boundary}", before_boot_uuid
            )
            try:
                out_b, err_b = proc.communicate(timeout=15)
            except (OSError, ValueError, subprocess.SubprocessError):
                proc.kill()
                out_b, err_b = proc.communicate(timeout=10)
            self.rec.check("no accept_release JSON report emitted across power-off", "", out_b.decode("utf-8", errors="replace").strip())
            return poweroff_at
        finally:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=10)
                except (OSError, subprocess.SubprocessError):
                    pass
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

    def setup_scenario(self, name: str, boundary: str) -> tuple[dict[str, str], dict[str, Any]]:
        """Create fresh isolated state_dir, workdir, and separate-disk anchor for one scenario and adopt v1."""
        self.rec.scenario(name, boundary)
        sc_root = f"{GUEST_WORK_ROOT}/{name}"
        anchor_dir = f"{ANCHOR_VOLUME_MOUNT}/{name}"
        sc = {
            "name": name,
            "root": sc_root,
            "state_dir": f"{sc_root}/state",
            "anchor_dir": anchor_dir,
            "anchor_path": f"{anchor_dir}/anchor.json",
            "wd": f"{sc_root}/workdir",
            "proj_path": f"{sc_root}/workdir/data/host_specific.json",
            "pol_link": f"{sc_root}/workdir/inputs",
            "marker_path": SHARED_CF_MARKER_PATH,
            "boundary_marker": f"{sc_root}/boundary.reached",
            "records_dir": f"{sc_root}/records",
        }
        mk = drv.rssh(
            self.ctx,
            self.t,
            [
                "sudo",
                "-n",
                "/bin/mkdir",
                "-p",
                GUEST_WORK_ROOT,
                f"{sc['wd']}/data",
                sc["records_dir"],
                anchor_dir,
            ],
            timeout=30,
        )
        if mk.rc != 0:
            raise drv.StepFail(f"mkdir scenario {name} failed: {drv.clip(mk.stderr, 200)}")
        drv.rssh(
            self.ctx,
            self.t,
            ["sudo", "-n", "/bin/chmod", "0700", GUEST_WORK_ROOT, sc_root, sc["wd"], f"{sc['wd']}/data", anchor_dir],
            timeout=30,
        )
        self.fullsync_guest_paths(sc_root, anchor_dir)
        self.pin_anchor_locator(sc["anchor_path"])

        # Step 9 init + configure-consent (real separate-disk anchor, NO TENDCF_ALLOW_SIMULATED_ANCHOR!)
        init_res = self.run_validate_cli(
            "init device state",
            [
                "init",
                "--state-dir",
                sc["state_dir"],
                "--bootstrap-root",
                self.rel_root_json,
                "--host-id",
                HOST_ID,
                "--host-key",
                HOST_KEY,
                "--expected-supervisor",
                "launchd",
            ],
        )
        if init_res["rc"] != 0:
            raise drv.StepFail(f"init failed in {name}: {init_res['stderr'][:240]}")

        # Step 9 configure-consent (writes provisioning_pending witness to separate-disk anchor)
        cfg_res = self.run_validate_cli(
            "configure-consent on separate-disk anchor",
            [
                "configure-consent",
                "--state-dir",
                sc["state_dir"],
                "--rollback-anchor",
                sc["anchor_path"],
                "--bootstrap-owner-key",
                OWNER_KEY,
            ],
        )
        if cfg_res["rc"] != 0:
            raise drv.StepFail(f"configure-consent failed in {name}: {cfg_res['stderr'][:240]}")

        # First adoption of v1 (86400)
        p1 = self.run_validate_cli(
            "propose v1 (first adoption)",
            [
                "propose",
                "--state-dir",
                sc["state_dir"],
                "--release-dir",
                self.rel_v1,
                "--confirmed-domain",
                DEFAULT_DOMAINS[0],
                "--confirmed-domain",
                DEFAULT_DOMAINS[1],
            ],
        )
        if p1["rc"] != 0:
            raise drv.StepFail(f"propose v1 failed in {name}: {p1['stderr'][:240]}")
        rec1_bytes = sign_approval_record(
            SEED_OWNER,
            {
                "schema_version": 9,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "proposed_sha256": p1["parsed"]["proposed_sha256"],
                "nonce": p1["parsed"]["nonce"],
                "approval_seq": 1,
                "briefing_sha256": p1["parsed"]["briefing_sha256"],
                "verdict": "accept",
                "ceremony_class": p1["parsed"]["ceremony_class"],
            },
        )
        rec1_path = f"{sc['records_dir']}/v1-accept.json"
        self.write_guest_file(rec1_path, rec1_bytes, mode="0600")
        a1 = self.run_validate_cli(
            "accept v1 (baseline)",
            [
                "accept",
                "--state-dir",
                sc["state_dir"],
                "--release-dir",
                self.rel_v1,
                "--record",
                rec1_path,
                "--projection-out",
                sc["proj_path"],
                "--policy-symlink",
                sc["pol_link"],
                "--confirmed-domain",
                DEFAULT_DOMAINS[0],
                "--confirmed-domain",
                DEFAULT_DOMAINS[1],
            ],
        )
        if a1["rc"] != 0:
            raise drv.StepFail(f"accept v1 failed in {name}: {a1['stderr'][:240]}")
        start_obs = self.observe("baseline v1 observed", sc)
        return sc, start_obs

    def propose_and_sign_v2(
        self, sc: dict[str, str], *, verdict: str, seq: int, label: str
    ) -> tuple[str, dict[str, Any]]:
        p2 = self.run_validate_cli(
            f"propose v2 ({label})",
            [
                "propose",
                "--state-dir",
                sc["state_dir"],
                "--release-dir",
                self.rel_v2,
            ],
        )
        if p2["rc"] != 0:
            raise drv.StepFail(f"propose v2 failed: {p2['stderr'][:240]}")
        unsigned: dict[str, Any] = {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": HOST_KEY,
            "signer": OWNER_KEY,
            "sig_alg": "ed25519",
            "baseline_sha256": p2["parsed"]["baseline_sha256"],
            "proposed_sha256": p2["parsed"]["proposed_sha256"],
            "nonce": p2["parsed"]["nonce"],
            "approval_seq": seq,
            "briefing_sha256": p2["parsed"]["briefing_sha256"],
            "verdict": verdict,
            "ceremony_class": p2["parsed"]["ceremony_class"],
        }
        if verdict == "reject":
            unsigned["refused"] = [f"supervision/service/{SERVICE_ID}"]
        rec_bytes = sign_approval_record(SEED_OWNER, unsigned)
        rec_path = f"{sc['records_dir']}/v2-{verdict}-{seq}.json"
        self.write_guest_file(rec_path, rec_bytes, mode="0600")
        return rec_path, p2["parsed"]

    def run_cf_agent_validated(self, label: str, sc: dict[str, str]) -> dict[str, Any]:
        rm_r = drv.rssh(self.ctx, self.t, ["sudo", "-n", "/bin/rm", "-f", sc["marker_path"]], timeout=30)
        if rm_r.rc != 0:
            raise drv.StepFail(f"failed removing stale cf marker {sc['marker_path']} (rc {rm_r.rc}): {drv.clip(rm_r.stderr, 200)}")
        return self.run_validate_cli(
            label,
            [
                "run",
                "--state-dir",
                sc["state_dir"],
                "--projection-out",
                sc["proj_path"],
                "--policy-symlink",
                sc["pol_link"],
                "--",
                self.cf_agent_bin,
                "--workdir",
                sc["wd"],
                "-K",
                "-f",
                f"{sc['pol_link']}/tendcf_services.cf",
            ],
            timeout=120,
        )

    def check_state(
        self,
        seen: dict[str, Any],
        what: str,
        *,
        hwm: int,
        proj: str,
        baseline: str,
        pending: bool,
        seq: int,
        rejected: bool = False,
        separate_fs: bool = True,
    ) -> None:
        proj_map = {self.rel_meta["proj_v1_sha"]: "v1", self.rel_meta["proj_v2_sha"]: "v2"}
        sha_map = {self.rel_meta["g1_sha"]: "v1", self.rel_meta["g2_sha"]: "v2"}
        st = seen["store"]
        got = {
            "hwm": seen.get("hwm_targets_version"),
            "projection": proj_map.get(seen["projection"].get("sha256"), "other"),
            "baseline": sha_map.get(st.get("applied_baseline_sha256"), "other"),
            "pending": st.get("pending_actuation"),
            "approval_seq": st.get("approval_seq"),
            "reject_persisted": self.rel_meta["g2_sha"] in st.get("persisted_rejects", []),
            "anchor_digest_matches": st.get("anchor_digest_matches"),
            "separate_filesystem": st.get("separate_filesystem"),
            "voided": st.get("voided"),
        }
        want = {
            "hwm": hwm,
            "projection": proj,
            "baseline": baseline,
            "pending": pending,
            "approval_seq": seq,
            "reject_persisted": rejected,
            "anchor_digest_matches": True,
            "separate_filesystem": separate_fs,
            "voided": False,
        }
        self.rec.check(what, want, got)


def scenarios(rec: lib.Recorder, host: Obs2VmHost) -> None:
    # 1. Control: clean accept + real pinned cf-agent execution through tendcf_validate.py run
    sc, base_obs = host.setup_scenario("accept-control", "real-macos-vm-step9")
    rec.check("cf-agent is the pinned fork build", True, host.cf_agent_is_pinned)
    host.check_state(base_obs, "v1 baseline on separate-disk anchor", hwm=1, proj="v1", baseline="v1", pending=False, seq=1)
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="control")
    a2 = host.run_validate_cli(
        "accept v2",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("accept v2 exits 0", 0, a2["rc"])
    obs_v2 = host.observe("after v2 accept", sc)
    host.check_state(obs_v2, "v2 active and published", hwm=2, proj="v2", baseline="v2", pending=False, seq=2)
    run_res = host.run_cf_agent_validated("run real pinned cf-agent on v2", sc)
    obs_run = host.observe("after real cf-agent run", sc)
    rec.check("tendcf_validate run exits 0 and cf-agent loaded v2 (86401) from scenario workdir", [0, True, True], [
        run_res["rc"],
        obs_run["cf_marker"]["exists"] and "86401" in (obs_run["cf_marker"].get("text") or ""),
        sc["name"] in (obs_run["cf_marker"].get("text") or ""),
    ])

    # 2. Power-off BEFORE anchor advance (unanchored v2 store file on disk; anchor still v1)
    sc, obs0 = host.setup_scenario("accept-poweroff-before-anchor", "real-macos-vm-poweroff")
    anchor_gen_before = obs0["store"]["anchor_generation"]
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="before-anchor")
    pre_obs = host.observe("before power-off at before-anchor", sc)
    anchor_gen_pre = pre_obs["store"]["anchor_generation"]
    host.interrupt_accept_with_poweroff(sc, rec_v2, "before-anchor", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from before-anchor power-off", sc)
    host.check_state(post, "decision unanchored across power-off, nothing applied", hwm=1, proj="v1", baseline="v1", pending=False, seq=1)
    rec.check(
        "unanchored next generation file present while anchor stayed at pre-interrupt gen",
        [anchor_gen_pre, True],
        [
            post["store"]["anchor_generation"],
            f"replay-store.v{anchor_gen_pre + 1}.json" in post["store"]["version_files"],
        ],
    )
    del anchor_gen_before
    redel = host.run_validate_cli(
        "redeliver same record after before-anchor power-off",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("redelivery succeeds cleanly", 0, redel["rc"])
    obs_final = host.observe("after redelivery", sc)
    host.check_state(obs_final, "v2 applied cleanly once", hwm=2, proj="v2", baseline="v2", pending=False, seq=2)

    # 3. Power-off BEFORE apply (decision committed & anchored, pending_actuation set, HWM/proj still v1)
    sc, _ = host.setup_scenario("accept-poweroff-before-apply", "real-macos-vm-poweroff")
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="before-apply")
    pre_obs = host.observe("before power-off at before-apply", sc)
    host.interrupt_accept_with_poweroff(sc, rec_v2, "before-apply", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from before-apply power-off", sc)
    host.check_state(post, "decision committed with pending_actuation, v1 intact", hwm=1, proj="v1", baseline="v1", pending=True, seq=2)
    redel_p = host.run_validate_cli(
        "redeliver while pending",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("redelivery refused while pending", "pending_actuation_unreconciled", redel_p["code"])
    run_blocked = host.run_cf_agent_validated("run refused while pending_actuation unreconciled", sc)
    rec.check("tendcf_validate run refuses while pending", True, run_blocked["rc"] != 0)
    reconc = host.run_validate_cli(
        "reconcile --applied auto (expects abort on intact v1 baseline)",
        [
            "reconcile",
            "--state-dir", sc["state_dir"],
            "--applied", "auto",
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check(
        "reconcile auto aborts cleanly",
        [0, "aborted", False],
        [reconc["rc"], reconc["parsed"].get("status"), reconc["parsed"].get("applied_on_device")],
    )
    obs_ab = host.observe("after auto-abort", sc)
    host.check_state(obs_ab, "pending cleared, v1 preserved, seq 2 consumed", hwm=1, proj="v1", baseline="v1", pending=False, seq=2)
    redel_after = host.run_validate_cli(
        "redeliver old record after abort",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("old record refused after abort", "unknown_or_consumed_nonce", redel_after["code"])
    rec_v2_new, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=3, label="second-ceremony")
    a_new = host.run_validate_cli(
        "accept new v2 ceremony (seq=3)",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2_new,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("second ceremony applies cleanly", 0, a_new["rc"])
    obs_s3 = host.observe("after second ceremony", sc)
    host.check_state(obs_s3, "v2 applied after new ceremony", hwm=2, proj="v2", baseline="v2", pending=False, seq=3)

    # 4. Power-off AFTER HWM advance (hwm==2, prepared gen staged, current & projection still v1 -> auto roll-forward!)
    sc, _ = host.setup_scenario("accept-poweroff-after-hwm", "real-macos-vm-poweroff")
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="after-hwm")
    pre_obs = host.observe("before power-off at after-hwm", sc)
    host.interrupt_accept_with_poweroff(sc, rec_v2, "after-hwm", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from after-hwm power-off", sc)
    host.check_state(post, "hwm advanced to 2 while projection still v1 and pending set", hwm=2, proj="v1", baseline="v1", pending=True, seq=2)
    reconc = host.run_validate_cli(
        "reconcile --applied auto (rolls forward verified prepared generation)",
        [
            "reconcile",
            "--state-dir", sc["state_dir"],
            "--applied", "auto",
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check(
        "reconcile auto rolls forward and promotes",
        [0, "promoted", True],
        [reconc["rc"], reconc["parsed"].get("status"), reconc["parsed"].get("applied_on_device")],
    )
    obs_rf = host.observe("after auto roll-forward", sc)
    host.check_state(obs_rf, "v2 rolled forward, projected, and promoted", hwm=2, proj="v2", baseline="v2", pending=False, seq=2)
    run_rf = host.run_cf_agent_validated("run real cf-agent after after-hwm roll-forward", sc)
    obs_rf_run = host.observe("after cf-agent run post roll-forward", sc)
    rec.check("cf-agent runs v2 (86401) cleanly after roll-forward from scenario workdir", [0, True, True], [
        run_rf["rc"],
        obs_rf_run["cf_marker"]["exists"] and "86401" in (obs_rf_run["cf_marker"].get("text") or ""),
        sc["name"] in (obs_rf_run["cf_marker"].get("text") or ""),
    ])

    # 5. Power-off AFTER current symlink swap (current->v2, projection still v1 -> auto reconcile completes projection!)
    sc, _ = host.setup_scenario("accept-poweroff-after-current-swap", "real-macos-vm-poweroff")
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="after-current-swap")
    pre_obs = host.observe("before power-off at after-current-swap", sc)
    host.interrupt_accept_with_poweroff(sc, rec_v2, "after-current-swap", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from after-current-swap power-off", sc)
    host.check_state(post, "hwm=2 and current swapped while projection still v1 and pending set", hwm=2, proj="v1", baseline="v1", pending=True, seq=2)
    reconc = host.run_validate_cli(
        "reconcile --applied auto (finishes projection and promotes)",
        [
            "reconcile",
            "--state-dir", sc["state_dir"],
            "--applied", "auto",
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check(
        "reconcile auto promotes after current swap",
        [0, "promoted", True],
        [reconc["rc"], reconc["parsed"].get("status"), reconc["parsed"].get("applied_on_device")],
    )
    obs_cs = host.observe("after reconcile post current swap", sc)
    host.check_state(obs_cs, "v2 projected and promoted", hwm=2, proj="v2", baseline="v2", pending=False, seq=2)

    # 6. Power-off BEFORE publish (activation & projection complete, approval baseline not yet promoted)
    sc, _ = host.setup_scenario("accept-poweroff-before-publish", "real-macos-vm-poweroff")
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="before-publish")
    pre_obs = host.observe("before power-off at before-publish", sc)
    host.interrupt_accept_with_poweroff(sc, rec_v2, "before-publish", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from before-publish power-off", sc)
    host.check_state(post, "v2 projected on disk while baseline still v1 and pending set", hwm=2, proj="v2", baseline="v1", pending=True, seq=2)
    reconc = host.run_validate_cli(
        "reconcile --applied auto (promotes already-activated v2)",
        [
            "reconcile",
            "--state-dir", sc["state_dir"],
            "--applied", "auto",
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check(
        "reconcile auto promotes before-publish",
        [0, "promoted", True],
        [reconc["rc"], reconc["parsed"].get("status"), reconc["parsed"].get("applied_on_device")],
    )
    obs_bp = host.observe("after promote", sc)
    host.check_state(obs_bp, "baseline promoted cleanly to v2", hwm=2, proj="v2", baseline="v2", pending=False, seq=2)
    redel_bp = host.run_validate_cli(
        "redeliver after promote",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("redelivery refused after promote", "empty_diff", redel_bp["code"])

    # 7. Power-off AFTER return (response lost after complete publish)
    sc, _ = host.setup_scenario("accept-poweroff-after-return", "real-macos-vm-poweroff")
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="after-return")
    pre_obs = host.observe("before power-off at after-return", sc)
    host.interrupt_accept_with_poweroff(sc, rec_v2, "after-return", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from after-return power-off", sc)
    host.check_state(post, "v2 completely published despite lost response", hwm=2, proj="v2", baseline="v2", pending=False, seq=2)
    redel_ar = host.run_validate_cli(
        "redeliver after lost response",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("redelivery refused after lost response", "empty_diff", redel_ar["code"])

    # 8. Refuse interrupted BEFORE anchor advance
    sc, _ = host.setup_scenario("refuse-poweroff-before-anchor", "real-macos-vm-poweroff")
    rec_rej, _ = host.propose_and_sign_v2(sc, verdict="reject", seq=2, label="refuse-before-anchor")
    pre_obs = host.observe("before power-off on refusal at before-anchor", sc)
    host.interrupt_accept_with_poweroff(sc, rec_rej, "before-anchor", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from refusal before-anchor", sc)
    host.check_state(post, "refusal unanchored across power-off, v1 untouched", hwm=1, proj="v1", baseline="v1", pending=False, seq=1, rejected=False)
    redel_r = host.run_validate_cli(
        "redeliver refusal after before-anchor power-off",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_rej,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("redelivered refusal recorded", [0, "rejected"], [redel_r["rc"], redel_r["parsed"].get("decision")])
    obs_r = host.observe("after redelivered refusal", sc)
    host.check_state(obs_r, "refusal persisted, zero activation", hwm=1, proj="v1", baseline="v1", pending=False, seq=2, rejected=True)

    # 9. Refuse interrupted AFTER return (lost response)
    sc, _ = host.setup_scenario("refuse-poweroff-after-return", "real-macos-vm-poweroff")
    rec_rej, _ = host.propose_and_sign_v2(sc, verdict="reject", seq=2, label="refuse-after-return")
    pre_obs = host.observe("before power-off on refusal at after-return", sc)
    host.interrupt_accept_with_poweroff(sc, rec_rej, "after-return", pre_obs["boot_session_uuid"])
    post = host.observe("after cold boot from refusal after-return", sc)
    host.check_state(post, "refusal persisted despite lost response", hwm=1, proj="v1", baseline="v1", pending=False, seq=2, rejected=True)
    redel_r2 = host.run_validate_cli(
        "redeliver refusal after lost response",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_rej,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("redelivered refusal rejected as consumed nonce", "unknown_or_consumed_nonce", redel_r2["code"])

    # 10. Separate-disk rollback detection + owner-authenticated epoch-bound recovery
    sc, _ = host.setup_scenario("separate-disk-rollback-detection-and-recovery", "real-macos-vm-separate-disk-anchor")
    snap_v1 = f"{sc['root']}/state-v1-snap"
    snap_v2 = f"{sc['root']}/state-v2-snap"
    cp1 = drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/cp", "-pRP", sc["state_dir"], snap_v1], timeout=60)
    if cp1.rc != 0:
        raise drv.StepFail(f"failed snapshotting v1 state: {drv.clip(cp1.stderr, 200)}")

    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="separate-disk-v2")
    a2 = host.run_validate_cli(
        "accept v2 (advances separate-disk anchor)",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("v2 accept succeeds before rollback simulation", 0, a2["rc"])
    cp2 = drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/cp", "-pRP", sc["state_dir"], snap_v2], timeout=60)
    if cp2.rc != 0:
        raise drv.StepFail(f"failed snapshotting v2 state: {drv.clip(cp2.stderr, 200)}")
    obs_v2 = host.observe("v2 active before root-volume rollback simulation", sc)
    epoch_before = obs_v2["store"]["anchor_recovery_epoch"]

    # 10a: Simulate root-volume snapshot restore back to v1 while separate-disk anchor remains at v2!
    drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/rm", "-rf", sc["state_dir"]], timeout=60)
    drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/cp", "-pRP", snap_v1, sc["state_dir"]], timeout=60)
    host.fullsync_guest_paths(sc["root"])
    host.hard_poweroff_and_cold_boot("REAL POWER-OFF after root-volume rollback to v1", obs_v2["boot_session_uuid"])
    obs_rb = host.observe("after cold boot with rolled-back state volume", sc)
    rec.check("separate-disk anchor detects digest mismatch after root rollback", False, obs_rb["store"]["anchor_digest_matches"])
    st_rb = host.run_validate_cli("status fails closed on state-volume rollback", ["status", "--state-dir", sc["state_dir"]])
    rec.check("status refuses rolled-back state volume", [True, "store_missing_rollback"], [st_rb["rc"] != 0, st_rb["code"]])
    run_rb = host.run_cf_agent_validated("run fails closed on state-volume rollback", sc)
    rec.check("run refuses rolled-back state volume", [True, "anchor_authority_mismatch"], [run_rb["rc"] != 0, run_rb["code"]])

    # 10b: Restore intact v2 state with approval store wiped (legitimate store loss) -> owner recovery!
    drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/rm", "-rf", sc["state_dir"]], timeout=60)
    drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/cp", "-pRP", snap_v2, sc["state_dir"]], timeout=60)
    drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/rm", "-rf", f"{sc['state_dir']}/approval/replay-store"], timeout=60)
    st_lost = host.run_validate_cli("status fails closed after store loss", ["status", "--state-dir", sc["state_dir"]])
    rec.check("status refuses missing approval store", [True, "approval_store_lost"], [st_lost["rc"] != 0, st_lost["code"]])
    rn = host.run_validate_cli("recover-nonce against separate-disk anchor", ["recover-nonce", "--state-dir", sc["state_dir"]])
    rec.check("recover-nonce succeeds without authority-pin migration", [0, False], [rn["rc"], rn["parsed"].get("migrate_authority_pin")])
    recov_bytes = sign_approval_record(
        SEED_OWNER,
        {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": HOST_KEY,
            "signer": OWNER_KEY,
            "sig_alg": "ed25519",
            "proposed_sha256": rn["parsed"]["baseline_sha256"],
            "nonce": rn["parsed"]["nonce"],
            "approval_seq": 1,
            "briefing_sha256": rn["parsed"]["recovery_action_sha256"],
            "verdict": "accept",
            "ceremony_class": "baseline",
        },
    )
    recov_path = f"{sc['records_dir']}/owner-recover.json"
    host.write_guest_file(recov_path, recov_bytes, mode="0600")
    recov = host.run_validate_cli(
        "recover approval store with owner-signed challenge",
        ["recover", "--state-dir", sc["state_dir"], "--record", recov_path],
    )
    rec.check("owner recovery exits 0", 0, recov["rc"])
    obs_recov = host.observe("after owner recovery", sc)
    rec.check(
        "recovery epoch advanced and anchor digest matches again",
        [True, True, True],
        [
            obs_recov["store"]["anchor_digest_matches"],
            obs_recov["store"]["separate_filesystem"],
            isinstance(obs_recov["store"]["anchor_recovery_epoch"], int)
            and obs_recov["store"]["anchor_recovery_epoch"] == recov["parsed"].get("recovery_epoch")
            and obs_recov["store"]["anchor_recovery_epoch"] > (epoch_before or 0),
        ],
    )
    st_ok = host.run_validate_cli("status passes after owner recovery", ["status", "--state-dir", sc["state_dir"]])
    rec.check("status exits 0 after recovery", 0, st_ok["rc"])
    run_ok = host.run_cf_agent_validated("run real pinned cf-agent passes after recovery", sc)
    obs_ok = host.observe("after cf-agent run post recovery", sc)
    rec.check("cf-agent runs v2 (86401) cleanly after recovery from scenario workdir", [0, True, True], [
        run_ok["rc"],
        obs_ok["cf_marker"]["exists"] and "86401" in (obs_ok["cf_marker"].get("text") or ""),
        sc["name"] in (obs_ok["cf_marker"].get("text") or ""),
    ])

    # 11. In-place state-dir rollback preserving state-dir identity (PR #155 R2 L2). Unlike Scenario 10a (which replaces
    # the whole directory and is refused at the authority-identity check), restoring a pre-v2 snapshot INTO the same
    # directory keeps its (st_dev, st_ino), so `run` passes the authority check and must fail closed on the
    # post-authority-check rollback path while the separate-disk anchor stays at v2.
    sc, _ = host.setup_scenario("in-place-state-dir-rollback-identity-preserved", "real-macos-vm-separate-disk-anchor")
    snap_v1 = f"{sc['root']}/state-v1-inplace-snap"
    cp_ip = drv.rssh(host.ctx, host.t, ["sudo", "-n", "/bin/cp", "-pRP", sc["state_dir"], snap_v1], timeout=60)
    if cp_ip.rc != 0:
        raise drv.StepFail(f"failed snapshotting v1 state for in-place rollback: {drv.clip(cp_ip.stderr, 200)}")
    rec_v2, _ = host.propose_and_sign_v2(sc, verdict="accept", seq=2, label="inplace-rollback-v2")
    a2 = host.run_validate_cli(
        "accept v2 (advances separate-disk anchor) before in-place rollback",
        [
            "accept",
            "--state-dir", sc["state_dir"],
            "--release-dir", host.rel_v2,
            "--record", rec_v2,
            "--projection-out", sc["proj_path"],
            "--policy-symlink", sc["pol_link"],
        ],
    )
    rec.check("v2 accept succeeds before in-place rollback", 0, a2["rc"])
    # `consent-authority.json` is rotated by the v2 accept; keep the CURRENT token so both caller-authority pins
    # (store-dir realpath + state-instance token) still match and the rollback is only visible to the store/anchor
    # generation comparison that happens AFTER the authority check.
    ident = host.rollback_state_dir_in_place(sc["state_dir"], snap_v1, keep=("consent-authority.json",))
    host.fullsync_guest_paths(sc["root"])
    rec.check(
        "in-place rollback preserved state-dir (st_dev, st_ino) identity and the current authority token",
        [True, ["consent-authority.json"]],
        [ident["identity_preserved"], ident["kept"]],
    )
    run_ip = host.run_cf_agent_validated("run fails closed on in-place state-volume rollback", sc)
    rec.check(
        "run refuses in-place rolled-back state past the authority check (not an authority-identity mismatch)",
        [True, "store_missing_rollback"],
        [run_ip["rc"] != 0, run_ip["code"]],
    )
    obs_ip = host.observe("after refused run on in-place rolled-back state", sc)
    rec.check(
        "refused run executed no policy from the rolled-back v1 state",
        False,
        obs_ip["cf_marker"]["exists"],
    )


def run_vm_obs2(
    *,
    ctx: drv.Ctx,
    image_path: Path,
    tarball: Path | None,
    sha256_path: Path | None,
    artifact_run: str | None,
    out_path: Path | None,
) -> int:
    if artifact_run is not None and tarball is not None:
        raise drv.Refusal("pass only one of --artifact-run or --tarball")
    if artifact_run is None and tarball is None:
        raise drv.Refusal("pass either --artifact-run RUN_ID or --tarball FILE")
    if sha256_path is not None and tarball is None:
        raise drv.Refusal("--sha256 requires --tarball")
    if artifact_run is not None and not drv.RUN_ID_RE.fullmatch(artifact_run):
        raise drv.Refusal(f"--artifact-run must be numeric, got {artifact_run!r}")

    image = drv.load_image(image_path)
    golden = image["golden_name"]
    if golden.lower().startswith(drv.CHECK_PREFIX):
        raise drv.Refusal(
            f"golden_name {golden!r} must not live under the disposable {drv.CHECK_PREFIX!r} prefix"
        )
    clone = f"{OBS2_CLONE_PREFIX}{ctx.run_id}".lower()
    known_hosts = ctx.state_dir / "known_hosts"
    pin = json.loads((REPO / "overlay" / "fork.json").read_bytes())["core"]["commit"]

    artifact_tmpdir: Path | None = None
    work_tmpdir: Path | None = None
    cloned = False
    teardown_attempted = False
    vm: DiskVm | None = None

    with drv.driver_lock(ctx), drv.signals_to_exception():
        try:
            tart_ver = drv.tart_version(ctx)
            vms = drv.local_vms(ctx)
            if golden not in vms:
                raise drv.Refusal(f"{golden} does not exist; run `state1_vm.py golden` first")
            if vms[golden].get("Running"):
                raise drv.Refusal(f"{golden} is running; stop it before vm_obs2")
            not_ours, _owner_note = drv.check_owner_refusal(ctx, golden)
            if not_ours:
                raise drv.Refusal(not_ours)
            identity_key = drv.golden_usable(ctx, golden)

            drv.sweep(ctx, OBS2_CLONE_PREFIX)
            drv.assert_vm_cap(ctx)

            if artifact_run is not None:
                artifact_tmpdir = Path(tempfile.mkdtemp(dir=ctx.state_dir, prefix="obs2-artifact-"))
                resolved_tarball, resolved_sha, artifact_digest = drv.download_artifact_run(
                    ctx, artifact_run, artifact_tmpdir
                )
            else:
                assert tarball is not None
                resolved_sha = sha256_path or Path(str(tarball) + ".sha256")
                artifact_digest = drv.verify_local_tarball(tarball, resolved_sha)
                resolved_tarball = tarball

            work_tmpdir = Path(tempfile.mkdtemp(dir=ctx.state_dir, prefix="obs2-work-"))
            anchor_disk = work_tmpdir / "anchor-disk.img"
            _create_sparse_anchor_disk(anchor_disk)
            releases_dir = work_tmpdir / "releases"
            rel_meta = build_tuf_releases(
                releases_dir,
                marker_path=SHARED_CF_MARKER_PATH,
                now=datetime.datetime.now(datetime.timezone.utc),
            )

            vm = DiskVm(ctx, clone, anchor_disk)
            cloned = True
            cr = drv.clone_vm(ctx, golden, clone, 600)
            if cr.rc != 0:
                raise drv.ToolError(f"tart clone failed (rc {cr.rc}): {drv.clip(cr.stderr or cr.stdout, 400)}")
            vm.start()
            ip = vm.ip(wait=120)
            target = vmssh.Target(ip, str(known_hosts), identity=str(identity_key), no_agent=True)
            drv.wait_for_ssh(ctx, vm, target)

            guest_python = f"{drv.FRAMEWORK_ROOT}/Versions/Current/bin/python3"
            # Format secondary virtual disk as APFS TendcfAnchor
            fmt = drv.rssh(
                ctx,
                target,
                ["sudo", "-n", guest_python, "-I", "-S", "-B", "-", ANCHOR_VOLUME_LABEL, str(ANCHOR_DISK_BYTES)],
                input_bytes=GUEST_FORMAT_ANCHOR_DISK_PY.encode("utf-8"),
                timeout=150,
            )
            if fmt.rc != 0:
                raise drv.StepFail(f"failed formatting secondary anchor disk (rc {fmt.rc}): {drv.clip(fmt.stderr or fmt.stdout, 300)}")
            anchor_disk_info = json.loads(fmt.stdout)

            # Stage artifact + Step 9 tools + signed TUF releases and install pinned CFEngine at /opt/tendcf
            installer_stage, obs2_stage = _stage_obs2_bundle(
                ctx, target, resolved_tarball, resolved_sha, releases_dir
            )
            installer = f"{installer_stage}/tendcf-install.sh"
            projector_sha = hashlib.sha256(drv.PROJECTOR_SCRIPT.read_bytes()).hexdigest()
            audit_log_sha = hashlib.sha256(drv.AUDIT_LOG_SCRIPT.read_bytes()).hexdigest()
            inst = drv.rssh(
                ctx,
                target,
                [
                    "sudo",
                    "-n",
                    installer,
                    "install",
                    "--tarball",
                    f"{installer_stage}/artifact/{resolved_tarball.name}",
                    "--sha256",
                    f"{installer_stage}/artifact/{resolved_sha.name}",
                    "--policy-src",
                    f"{installer_stage}/policy",
                    "--projector-src",
                    f"{installer_stage}/bin/projector.py",
                    "--projector-sha256",
                    projector_sha,
                    "--audit-log-src",
                    f"{installer_stage}/bin/audit_log.py",
                    "--audit-log-sha256",
                    audit_log_sha,
                ],
                timeout=300,
            )
            if inst.rc != 0:
                raise drv.StepFail(
                    f"tendcf-install.sh install failed (rc {inst.rc}): {drv.clip(inst.stderr or inst.stdout, 400)}"
                )
            sync_opt = drv.rssh(
                ctx,
                target,
                ["sudo", "-n", guest_python, "-I", "-S", "-B", "-", drv.TENDCF_PREFIX],
                input_bytes=GUEST_FULLSYNC_TREE_PY.encode("utf-8"),
                timeout=120,
            )
            if sync_opt.rc != 0:
                raise drv.StepFail(f"fullsync {drv.TENDCF_PREFIX} failed (rc {sync_opt.rc}): {drv.clip(sync_opt.stderr, 200)}")

            ver_r = drv.rssh(ctx, target, [f"{drv.TENDCF_PREFIX}/bin/cf-agent", "--version"], timeout=60)
            if ver_r.rc != 0:
                raise drv.StepFail(
                    f"cf-agent --version failed (rc {ver_r.rc}): {drv.clip(ver_r.stderr or ver_r.stdout, 200)}"
                )
            cf_version = ver_r.stdout.strip()
            sw_r = drv.rssh(ctx, target, ["/usr/bin/sw_vers"], timeout=60)
            guest_sw_vers = " / ".join(line.strip() for line in sw_r.stdout.splitlines() if line.strip())
            os_label = _macos_version_label(guest_sw_vers)
            cf_agent_is_pinned = bool(pin[:9] in cf_version)
            if artifact_run is not None:
                artifact_provenance = f"github-actions:macos-fork-build.yml#{artifact_run}"
                build_label = f"CFEngine fork build (macos-fork-build.yml run {artifact_run})"
            else:
                artifact_provenance = "local-tarball-sha256-only"
                build_label = "CFEngine build (local sha256-verified tarball)"

            rec = lib.Recorder(
                "state1-vm-step9-poweroff-reboot-and-separate-disk-anchor",
                [
                    REPO / "tools" / "tendcf_validate.py",
                    REPO / "tools" / "approval_enforce.py",
                    REPO / "tools" / "tuf_release.py",
                    REPO / "tools" / "projector.py",
                    REPO / "tools" / "v11_contract.py",
                    REPO / "tools" / "v11_device_stage4.py",
                    VMDIR / "state1_vm.py",
                    VMDIR / "vmssh.py",
                    HERE / "lib.py",
                    HERE / "vm_obs2_reboot_interrupt.py",
                ],
                {
                    "environment_class": f"disposable macOS state-1 VM (tart clone of {golden} + separate APFS anchor disk)",
                    "tart_version": tart_ver,
                    "golden_vm": golden,
                    "guest_sw_vers": guest_sw_vers,
                    "artifact_run": artifact_run,
                    "artifact_provenance": artifact_provenance,
                    "artifact_sha256": artifact_digest,
                    "cf_agent_version": cf_version,
                    "pinned_fork_commit": pin,
                    "cf_agent_is_pinned_build": cf_agent_is_pinned,
                    "anchor_disk": anchor_disk_info,
                    "real_components": [
                        f"disposable {os_label} VM ({golden} clone)",
                        "real abrupt VM power-offs (tart stop --timeout 0 / VZVirtualMachine.stop) and cold reboots",
                        f"separate virtual APFS disk ({ANCHOR_VOLUME_MOUNT}, sync=full; root disk sync=full) pinned in {ANCHOR_LOCATOR_PATH}",
                        "tools/tendcf_validate.py (init, propose, accept, reconcile --applied auto, status, run, recover-nonce, recover)",
                        "tools/approval_enforce.py, tools/tuf_release.py, tools/projector.py, tools/v11_contract.py, tools/v11_device_stage4.py",
                        build_label,
                        "host-side read-only observer over pinned SSH (vmssh)",
                    ],
                    "simulated": [
                        "TUF release signing and owner approval/recovery signing use public test seeds (tests/approval/_ed25519_test_signer.py)",
                        "policy-tree.tar uses a minimal marker CFEngine policy proving real cf-agent loaded the private verified host_specific.json",
                        "crash boundaries pause via accept_release hook arguments immediately before host-initiated hard power-off",
                        "Scenario 10 simulates a state-volume rollback by restoring a pre-v2 state_dir copy over state_dir (while /Volumes/TendcfAnchor stays at v2) before hard power-off",
                    ],
                },
            )
            host = Obs2VmHost(
                rec,
                ctx,
                vm,
                known_hosts,
                identity_key,
                target,
                guest_stage=obs2_stage,
                rel_meta=rel_meta,
                cf_agent_is_pinned=cf_agent_is_pinned,
            )

            with lib.Workspace(keep=False) as ws:
                try:
                    scenarios(rec, host)
                except drv.Interrupted:
                    raise
                except Exception as exc:  # noqa: BLE001  Record unexpected scenario errors as failed evidence.
                    if not rec.doc["scenarios"]:
                        rec.scenario("setup", "real-macos-vm-step9")
                    rec.check("scenarios ran to completion", None, f"{type(exc).__name__}: {exc}")

                vm_removed = False
                vm_cleanup_error: str | None = None
                with drv.signals_ignored():
                    teardown_attempted = True
                    try:
                        drv.remove_vm(ctx, clone, vm.proc)
                        remaining = drv.local_vms(ctx)
                        if clone in remaining:
                            vm_cleanup_error = f"clone {clone} still present in tart list after remove_vm"
                        else:
                            vm_removed = True
                            cloned = False
                    except Exception as exc:  # noqa: BLE001  Keep VM cleanup failures in the evidence record.
                        vm_cleanup_error = f"{type(exc).__name__}: {exc}"
                rec.doc["vm_cleanup"] = {
                    "clone": clone,
                    "removed": vm_removed,
                    "error": vm_cleanup_error,
                }
                if not rec.doc["scenarios"]:
                    rec.scenario("vm-cleanup", "disposable-tart-vm")
                rec.check("disposable VM clone stopped and removed", True, vm_removed)
                return rec.finish(ws, out_path)
        finally:
            with drv.signals_ignored():
                # PR #155 R2 L3: a VM-removal error must never skip deleting the temporary work/artifact trees
                # (they hold the sparse anchor disk and staged releases); it still propagates after they are gone.
                try:
                    if cloned and not teardown_attempted and vm is not None:
                        drv.remove_vm(ctx, clone, vm.proc)
                finally:
                    try:
                        if artifact_tmpdir is not None:
                            shutil.rmtree(artifact_tmpdir, ignore_errors=True)
                    finally:
                        if work_tmpdir is not None:
                            shutil.rmtree(work_tmpdir, ignore_errors=True)


def main(argv: list[str] | None = None, ctx: drv.Ctx | None = None) -> int:
    lib.refuse_root()
    if platform.system() != "Darwin":
        print("SKIP: disposable state-1 macOS VM Observation 2 requires macOS host", file=sys.stderr)
        return 3
    parser = argparse.ArgumentParser(
        description=(
            "Disposable state-1 macOS VM Observation 2 "
            "(Step 9 real power-off/reboot interruption, reconcile --applied auto, separate-disk anchor)"
        )
    )
    parser.add_argument("--image", type=Path, default=VMDIR / "image.json")
    parser.add_argument("--state-dir", type=Path, default=drv.DEFAULT_STATE_DIR)
    parser.add_argument("--artifact-run", type=str, default=None)
    parser.add_argument("--tarball", type=Path, default=None)
    parser.add_argument("--sha256", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    os.umask(0o077)
    ctx = ctx or drv.Ctx(state_dir=args.state_dir.expanduser())
    try:
        return run_vm_obs2(
            ctx=ctx,
            image_path=args.image,
            tarball=args.tarball,
            sha256_path=args.sha256,
            artifact_run=args.artifact_run,
            out_path=args.out,
        )
    except drv.Refusal as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    except drv.Interrupted as exc:
        print(f"INTERRUPTED: {exc}", file=sys.stderr)
        return 130
    except (drv.ToolError, drv.StepFail) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
