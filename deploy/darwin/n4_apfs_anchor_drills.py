#!/usr/bin/env python3
"""N4 (Ruling B Option B1) second-APFS-volume setup planner and drill suite.

Implements the physical second-APFS-volume rollback-anchor verification required by:
  - docs/architecture/master-implementation-plan-2026-12-10.md (§3.1 row N4)
  - docs/architecture/architecture-DEFINITIVE-v3.md (§12 Ruling B Option B1 erratum)
  - docs/spikes/2026-12-10-ruling-a-b-custody-anchor.md (§3)

Subcommands:
  plan-volume       Print an operator-reviewable, fail-closed one-time admin
                    `diskutil apfs addVolume` + `tmutil addexclusion -v` +
                    `.metadata_never_index` setup plan (read-only; zero mutations;
                    zero embedded host UUIDs/serials).
  run               Run the unprivileged N4 drills against an isolated drill
                    directory on a dedicated internal APFS volume and an isolated
                    state directory on the primary Data volume (zero daily-driver
                    state touched). Note: Drills 3 and 4 model volume disappearance
                    and Data-volume rollback using config rewrite and state backup
                    copies; real physical unmount and APFS snapshot exclusion remain
                    explicitly listed as manual physical checks.
  verify-post-reboot
                    Verify a preserved `--keep-for-reboot` drill manifest after a
                    real reboot (boot-id change, distinct internal APFS volumes,
                    rechecked Darwin volume hygiene, intact witness digest,
                    read-only `doctor` clean, and complete `apply-user` reconvergence).

Pure Python stdlib (runs under `python3 -I -S`).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import grp
import hashlib
import importlib.util
import io
import json
import os
import platform
import plistlib
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]
_CONTAINER_RE = re.compile(r"^disk[0-9]+$")
_VOLNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SIZE_RE = re.compile(r"^([1-9][0-9]*)([kKmMgGtT])$")
_SIZE_MULT = {"k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}
_MARKER_FILENAME = ".tendcf-n4-drill-marker.json"
_MANIFEST_SCHEMA_VERSION = 2
_MAX_JSON_FILE_BYTES = 1024 * 1024
_ROLLBACK_REFUSAL_CODES = frozenset(
    {
        "store_missing_rollback",
        "store_rollback_detected",
        "anchor_generation_mismatch",
        "anchor_hwm_rollback",
        "anchor_authority_mismatch",
    }
)
_EPHEMERAL_PREFIXES = ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders")


def _load_mod(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_validator_stack() -> tuple[Any, Any, Any, Any]:
    signer = _load_mod("_n4_ed25519_signer", REPO_ROOT / "tests" / "approval" / "_ed25519_test_signer.py")
    tuf = _load_mod("_n4_tuf_release", REPO_ROOT / "tools" / "tuf_release.py")
    ae = _load_mod("_n4_approval_enforce", REPO_ROOT / "tools" / "approval_enforce.py")
    dv = _load_mod("_n4_tendcf_validate", REPO_ROOT / "tools" / "tendcf_validate.py")
    return signer, tuf, ae, dv


def _parse_size_bytes(raw: str, *, label: str) -> int:
    m = _SIZE_RE.fullmatch(raw)
    if not m:
        raise ValueError(f"invalid {label} {raw!r} (expected e.g. 256m or 1g)")
    return int(m.group(1)) * _SIZE_MULT[m.group(2).lower()]


def _get_boot_id() -> str:
    if platform.system() == "Darwin":
        res = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"], capture_output=True, text=True, check=False)
        out = res.stdout.strip()
        if res.returncode != 0 or not out:
            raise RuntimeError(f"REFUSED: cannot determine Darwin boot identity via sysctl kern.boottime: {res.stderr.strip()}")
        return f"darwin:{out}"
    boot_path = Path("/proc/sys/kernel/random/boot_id")
    if boot_path.is_file():
        bid = boot_path.read_text(encoding="utf-8").strip()
        if bid:
            return f"linux:{bid}"
    raise RuntimeError("REFUSED: cannot determine OS boot identity")


def _validate_path_no_symlinks(
    path: Path,
    *,
    label: str,
    must_exist: bool,
    expect_kind: str,
    require_owned: bool = True,
    require_private: bool = False,
) -> tuple[Path, os.stat_result | None]:
    """Validate an absolute path rejecting symlink traversal at every component."""
    raw = os.fspath(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise RuntimeError(f"REFUSED: {label} contains invalid characters")
    if not path.is_absolute():
        raise RuntimeError(f"REFUSED: {label} must be an absolute path: {path}")
    if ".." in path.parts:
        raise RuntimeError(f"REFUSED: {label} must not contain '..' components: {path}")

    uid = os.geteuid()
    cur = Path(path.anchor)
    parts = path.parts[1:]
    for i, part in enumerate(parts):
        is_last = i == len(parts) - 1
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if is_last and not must_exist:
                return cur, None
            raise RuntimeError(f"REFUSED: {label} path component missing: {cur}") from None
        except OSError as exc:
            raise RuntimeError(f"REFUSED: cannot lstat {label} component {cur}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError(f"REFUSED: {label} traverses a symlink at {cur}")

        if not is_last:
            if not stat.S_ISDIR(st.st_mode):
                raise RuntimeError(f"REFUSED: {label} parent component is not a directory: {cur}")
            # Parent components must be owned by root or current user and not world-writable unless sticky (/tmp, /var/tmp)
            if st.st_uid not in (0, uid):
                raise RuntimeError(f"REFUSED: {label} parent component owned by unexpected uid {st.st_uid}: {cur}")
            mode = stat.S_IMODE(st.st_mode)
            if (mode & 0o002) and not (mode & stat.S_ISVTX):
                raise RuntimeError(f"REFUSED: {label} parent component is world-writable without sticky bit: {cur}")
            continue

        # Leaf checks
        if expect_kind == "dir" and not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"REFUSED: {label} must be a directory: {cur}")
        if expect_kind == "file" and not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"REFUSED: {label} must be a regular file: {cur}")
        if expect_kind == "new_file":
            raise RuntimeError(f"REFUSED: {label} already exists (refusing overwrite): {cur}")
        if require_owned and st.st_uid != uid:
            raise RuntimeError(f"REFUSED: {label} must be owned by current user (uid {uid}): {cur}")
        if require_private and (stat.S_IMODE(st.st_mode) & 0o077):
            raise RuntimeError(
                f"REFUSED: {label} has unsafe permissions 0o{stat.S_IMODE(st.st_mode):o} (expected private 0700/0600): {cur}"
            )
        return cur, st
    raise RuntimeError(f"REFUSED: {label} cannot be filesystem root")


def _check_not_ephemeral_manifest_path(manifest_path: Path) -> None:
    norm = os.path.normpath(os.fspath(manifest_path))
    for pref in _EPHEMERAL_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise RuntimeError(
                f"REFUSED: --keep-for-reboot manifest path {manifest_path} is inside an ephemeral directory "
                f"({pref}) that macOS clears across reboot; choose a persistent private path such as "
                f"$HOME/.local/state/tendcf-n4-reboot-manifest.json"
            )


def _write_exclusive_private_json(path: Path, payload: bytes, *, label: str) -> None:
    """Create a brand-new 0600 regular file using O_CREAT|O_EXCL|O_NOFOLLOW without overwriting."""
    parent, _ = _validate_path_no_symlinks(
        path.parent, label=f"{label} parent", must_exist=True, expect_kind="dir", require_owned=True, require_private=False
    )
    _validate_path_no_symlinks(path, label=label, must_exist=False, expect_kind="new_file")
    dir_fd = os.open(
        parent,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(path.name, flags, 0o600, dir_fd=dir_fd)
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise RuntimeError(f"REFUSED: short write creating {label}")
                written += n
            os.fsync(fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(path.name, dir_fd=dir_fd)
            raise
        finally:
            os.close(fd)
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _read_private_json_file(path: Path, *, label: str) -> dict[str, Any]:
    checked, _ = _validate_path_no_symlinks(
        path, label=label, must_exist=True, expect_kind="file", require_owned=True, require_private=True
    )
    fd = os.open(checked, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077):
            raise RuntimeError(f"REFUSED: {label} failed fstat ownership/mode verification: {checked}")
        if st.st_size > _MAX_JSON_FILE_BYTES:
            raise RuntimeError(f"REFUSED: {label} exceeds size limit")
        raw = os.read(fd, _MAX_JSON_FILE_BYTES + 1)
        if len(raw) > _MAX_JSON_FILE_BYTES:
            raise RuntimeError(f"REFUSED: {label} exceeds size limit")
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"REFUSED: {label} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise RuntimeError(f"REFUSED: {label} root must be a JSON object")
    return doc


def _snapshot_tree(root: Path) -> dict[str, tuple[Any, ...]]:
    """Byte-exact structural snapshot (kind, mode, size, sha256 or link target); excludes mtimes."""
    out: dict[str, tuple[Any, ...]] = {}
    if not os.path.lexists(root):
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode))
            else:
                out[rel] = (
                    "file",
                    stat.S_IMODE(st.st_mode),
                    st.st_size,
                    hashlib.sha256(p.read_bytes()).hexdigest(),
                )
    return out


def _build_tar(files: dict[str, tuple[int, bytes]], *, prefix: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        seen_dirs: set[str] = set()
        for rel in sorted(files.keys()):
            parts = rel.split("/")
            for i in range(1, len(parts)):
                drel = "/".join(parts[:i])
                if drel not in seen_dirs:
                    seen_dirs.add(drel)
                    di = tarfile.TarInfo(name=f"{prefix}{drel}")
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    di.uid = 0
                    di.gid = 0
                    di.mtime = 0
                    tf.addfile(di)
            mode, data = files[rel]
            fi = tarfile.TarInfo(name=f"{prefix}{rel}")
            fi.type = tarfile.REGTYPE
            fi.mode = mode
            fi.uid = 0
            fi.gid = 0
            fi.mtime = 0
            fi.size = len(data)
            tf.addfile(fi, io.BytesIO(data))
    return buf.getvalue()


def _sha256_pref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


@contextlib.contextmanager
def _clean_anchor_env(dv: Any, *, allow_sim_env: str | None = None) -> Iterator[None]:
    """Isolate ambient anchor env vars and default system locator during drill execution."""
    saved_env = {
        k: os.environ.get(k)
        for k in ("TENDCF_ROLLBACK_ANCHOR", "TENDCF_ANCHOR_LOCATOR_FILE", "TENDCF_ALLOW_SIMULATED_ANCHOR")
    }
    saved_locator = dv.DEFAULT_ANCHOR_LOCATOR_FILE
    try:
        for k in saved_env:
            os.environ.pop(k, None)
        if allow_sim_env is not None:
            os.environ["TENDCF_ALLOW_SIMULATED_ANCHOR"] = allow_sim_env
        dv.DEFAULT_ANCHOR_LOCATOR_FILE = Path("/nonexistent-tendcf-n4-drill/rollback-anchor.path")
        yield
    finally:
        dv.DEFAULT_ANCHOR_LOCATOR_FILE = saved_locator
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _find_mountpoint(path: Path) -> Path:
    cur = path.resolve()
    while cur != cur.parent:
        if os.stat(cur).st_dev != os.stat(cur.parent).st_dev:
            return cur
        cur = cur.parent
    return cur


def _inspect_darwin_apfs_volume(path: Path) -> dict[str, Any]:
    """Inspect a path's backing APFS volume on Darwin via `diskutil info -plist` (no UUIDs emitted to reports)."""
    if platform.system() != "Darwin":
        return {"is_darwin": False, "is_apfs": False, "is_internal": False}
    diskutil_bin = shutil.which("diskutil") or "/usr/sbin/diskutil"
    if not os.path.isfile(diskutil_bin):
        raise RuntimeError("REFUSED: /usr/sbin/diskutil unavailable on Darwin")
    res = subprocess.run([diskutil_bin, "info", "-plist", os.fspath(path)], capture_output=True, check=False)
    if res.returncode != 0 or not res.stdout:
        raise RuntimeError(f"REFUSED: diskutil info -plist failed for {path}: {res.stderr.decode('utf-8', 'replace').strip()}")
    try:
        info = plistlib.loads(res.stdout)
    except Exception as exc:
        raise RuntimeError(f"REFUSED: cannot parse diskutil plist for {path}: {exc}") from exc
    if not isinstance(info, dict):
        raise RuntimeError(f"REFUSED: unexpected diskutil plist root for {path}")
    fs_type = str(info.get("FilesystemType") or info.get("FilesystemName") or "").lower()
    is_apfs = fs_type == "apfs" or "apfs" in fs_type
    is_internal = info.get("Internal") is True
    vol_uuid = str(info.get("VolumeUUID") or "")
    dev_id = str(info.get("DeviceIdentifier") or "")
    container = str(info.get("APFSContainerReference") or "")
    return {
        "is_darwin": True,
        "is_apfs": is_apfs,
        "is_internal": is_internal,
        "has_volume_identity": bool(vol_uuid and dev_id),
        "_vol_uuid": vol_uuid,
        "_dev_id": dev_id,
        "_container": container,
    }


def _check_darwin_volume_hygiene(anchor_dir: Path, *, require_pass: bool) -> dict[str, Any]:
    """Fail-closed check for regular non-symlink `.metadata_never_index` and exact `tmutil isexcluded` on stdout."""
    mountpoint = _find_mountpoint(anchor_dir)
    marker_path = mountpoint / ".metadata_never_index"
    marker_is_regular = False
    try:
        mst = os.lstat(marker_path)
        marker_is_regular = stat.S_ISREG(mst.st_mode)
    except OSError:
        marker_is_regular = False

    info: dict[str, Any] = {
        "mountpoint": os.fspath(mountpoint),
        "metadata_never_index_regular": marker_is_regular,
        "tmutil_excluded": False,
        "tmutil_checked": False,
    }
    if platform.system() != "Darwin":
        return info

    tmutil_bin = shutil.which("tmutil")
    if not tmutil_bin:
        if require_pass:
            raise RuntimeError("REFUSED: tmutil binary not found on Darwin; cannot verify Time Machine exclusion")
        return info

    res = subprocess.run([tmutil_bin, "isexcluded", os.fspath(mountpoint)], capture_output=True, text=True, check=False)
    info["tmutil_checked"] = True
    stdout_lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    expected_mount = os.path.normpath(os.fspath(mountpoint))
    exact_excluded = False
    if res.returncode == 0 and len(stdout_lines) == 1:
        line = stdout_lines[0]
        if line.startswith("[Excluded]"):
            reported = os.path.normpath(line[len("[Excluded]") :].strip())
            if reported == expected_mount:
                exact_excluded = True
    info["tmutil_excluded"] = exact_excluded
    info["tmutil_returncode"] = res.returncode

    if require_pass:
        if not exact_excluded:
            raise RuntimeError(
                f"REFUSED: anchor volume {mountpoint} failed strict tmutil isexcluded verification "
                f"(rc={res.returncode}, stdout={stdout_lines!r})"
            )
        if not marker_is_regular:
            raise RuntimeError(
                f"REFUSED: {marker_path} must exist as a regular non-symlink file on the anchor volume"
            )
    return info


def _verify_physical_apfs_pair(state_parent: Path, anchor_dir: Path, *, require_pass: bool) -> dict[str, Any]:
    """Verify distinct internal APFS volumes on Darwin; returns sanitized summary without raw UUIDs."""
    state_dev = os.stat(state_parent).st_dev
    anchor_dev = os.stat(anchor_dir).st_dev
    distinct_dev = state_dev != anchor_dev
    if platform.system() != "Darwin":
        return {
            "platform": platform.system(),
            "distinct_st_dev": distinct_dev,
            "physical_apfs_verified": False,
            "volume_hygiene": _check_darwin_volume_hygiene(anchor_dir, require_pass=False),
        }

    st_info = _inspect_darwin_apfs_volume(state_parent)
    an_info = _inspect_darwin_apfs_volume(anchor_dir)
    distinct_vol = (
        distinct_dev
        and st_info["has_volume_identity"]
        and an_info["has_volume_identity"]
        and st_info["_vol_uuid"] != an_info["_vol_uuid"]
        and st_info["_dev_id"] != an_info["_dev_id"]
    )
    apfs_ok = st_info["is_apfs"] and an_info["is_apfs"] and st_info["is_internal"] and an_info["is_internal"] and distinct_vol
    if require_pass and not apfs_ok:
        raise RuntimeError(
            "REFUSED: physical N4 requires two distinct INTERNAL APFS volumes "
            f"(state apfs={st_info['is_apfs']}/internal={st_info['is_internal']}, "
            f"anchor apfs={an_info['is_apfs']}/internal={an_info['is_internal']}, distinct={distinct_vol})"
        )
    hygiene = _check_darwin_volume_hygiene(anchor_dir, require_pass=require_pass)
    return {
        "platform": "Darwin",
        "distinct_st_dev": distinct_dev,
        "physical_apfs_verified": bool(apfs_ok and hygiene["tmutil_excluded"] and hygiene["metadata_never_index_regular"]),
        "volume_hygiene": hygiene,
    }


def build_volume_plan(
    *,
    container: str,
    volume_name: str,
    owner_user: str,
    quota: str | None = None,
    reserve: str | None = None,
) -> dict[str, Any]:
    if not _CONTAINER_RE.fullmatch(container):
        raise ValueError(f"invalid APFS container {container!r} (expected diskN, e.g. disk3)")
    if not _VOLNAME_RE.fullmatch(volume_name):
        raise ValueError(f"invalid APFS volume name {volume_name!r}")
    if not _USER_RE.fullmatch(owner_user):
        raise ValueError(f"invalid owner user {owner_user!r}")
    quota_bytes = _parse_size_bytes(quota, label="--quota") if quota is not None else None
    reserve_bytes = _parse_size_bytes(reserve, label="--reserve") if reserve is not None else None
    if quota_bytes is not None and reserve_bytes is not None and reserve_bytes > quota_bytes:
        raise ValueError(f"--reserve ({reserve}) must not exceed --quota ({quota}) per diskutil(8)")

    mount = f"/Volumes/{volume_name}"
    anchor_dir = f"{mount}/tendcf-anchor"
    add_cmd = ["sudo", "/usr/sbin/diskutil", "apfs", "addVolume", container, "APFS", volume_name]
    if reserve is not None:
        add_cmd += ["-reserve", reserve]
    if quota is not None:
        add_cmd += ["-quota", quota]

    q_mount = shlex.quote(mount)
    q_anchor = shlex.quote(anchor_dir)
    q_container = shlex.quote(container)
    q_owner = shlex.quote(f"{owner_user}:staff")

    # Fail-closed shell snippet: refuse occupied mount path, create volume, bind subsequent
    # admin actions strictly to the verified APFS device inside `container`, and use `tmutil -v`.
    commands = [
        "set -euo pipefail",
        f"test ! -e {q_mount}",
        shlex.join(add_cmd),
        (
            f"ACTUAL_MOUNT=$(python3 -I -S -c 'import plistlib, subprocess, sys; "
            f"d=plistlib.loads(subprocess.check_output([\"/usr/sbin/diskutil\",\"info\",\"-plist\",sys.argv[1]])); "
            f"assert d.get(\"APFSContainerReference\")==sys.argv[2] and d.get(\"Internal\") is True and "
            f"\"apfs\" in str(d.get(\"FilesystemType\",\"\")).lower(), d; "
            f"print(d[\"MountPoint\"])' {q_mount} {q_container})"
        ),
        'sudo /usr/bin/tmutil addexclusion -v "$ACTUAL_MOUNT"',
        'sudo /usr/bin/touch "$ACTUAL_MOUNT/.metadata_never_index"',
        'sudo /bin/mkdir -p "$ACTUAL_MOUNT/tendcf-anchor"',
        f'sudo /usr/sbin/chown {q_owner} "$ACTUAL_MOUNT/tendcf-anchor"',
        'sudo /bin/chmod 0700 "$ACTUAL_MOUNT/tendcf-anchor"',
    ]
    verify_commands = [
        f"stat -f '%d %Su %Mp%Lp %N' \"$HOME/.local\" {q_anchor}",
        shlex.join(["/usr/bin/tmutil", "isexcluded", mount]),
        shlex.join(["/bin/ls", "-la", mount]),
    ]
    manifest_suggestion = "$HOME/.local/state/tendcf-n4-reboot-manifest.json"
    drill_command = (
        f"python3 -I -S deploy/darwin/n4_apfs_anchor_drills.py run "
        f"--anchor-dir {q_anchor} --keep-for-reboot {manifest_suggestion}"
    )
    post_reboot_command = (
        f"python3 -I -S deploy/darwin/n4_apfs_anchor_drills.py verify-post-reboot "
        f"--manifest {manifest_suggestion} --cleanup"
    )
    cleanup_note = (
        "Inspect `diskutil apfs list` first and delete only by verified device identifier "
        "(e.g. `sudo /usr/sbin/diskutil apfs deleteVolume diskNsM`), never by an unverified volume name."
    )
    return {
        "container": container,
        "volume_name": volume_name,
        "mountpoint": mount,
        "anchor_dir": anchor_dir,
        "owner_user": owner_user,
        "quota_bytes": quota_bytes,
        "reserve_bytes": reserve_bytes,
        "bootstrap_commands": commands,
        "verify_commands": verify_commands,
        "drill_command": drill_command,
        "post_reboot_command": post_reboot_command,
        "cleanup_note": cleanup_note,
    }


def _make_tuf_keyring(signer: Any, tuf: Any, now: datetime.datetime) -> dict[str, Any]:
    def mk_signer(seed_byte: int) -> tuple[Any, str]:
        seed = bytes([seed_byte] * 32)
        pub = signer.public_key_from_seed(seed)
        kid = "ed25519:" + pub.hex()
        return tuf.CallbackSigner(kid, lambda msg, s=seed: signer.sign(s, msg)), kid

    r1_s, r1_k = mk_signer(21)
    r2_s, r2_k = mk_signer(22)
    t_s, t_k = mk_signer(23)
    s_s, s_k = mk_signer(24)
    ts_s, ts_k = mk_signer(25)
    root_signed = {
        "_type": "root",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": 1,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=365)),
        "consistent_snapshot": True,
        "keys": {
            k: {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": k.split(":", 1)[1]}}
            for k in (r1_k, r2_k, t_k, s_k, ts_k)
        },
        "roles": {
            "root": {"keyids": [r1_k, r2_k], "threshold": 2},
            "targets": {"keyids": [t_k], "threshold": 1},
            "snapshot": {"keyids": [s_k], "threshold": 1},
            "timestamp": {"keyids": [ts_k], "threshold": 1},
        },
    }
    return {
        "root_v1": tuf.sign_tuf_metadata("root", root_signed, [r1_s, r2_s]),
        "targets_s": t_s,
        "snapshot_s": s_s,
        "timestamp_s": ts_s,
    }


def _write_v11_release(
    release_dir: Path,
    *,
    tuf: Any,
    kr: dict[str, Any],
    now: datetime.datetime,
    version: int,
    host_id: str,
    policy_tar_bytes: bytes,
    goal_doc: dict[str, Any],
    blobs: dict[str, bytes],
) -> None:
    (release_dir / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
    tuf.atomic_write_bytes(release_dir / "root.json", kr["root_v1"], mode=0o644)

    goal_bytes = tuf.jcs_bytes(goal_doc)
    tuf.atomic_write_bytes(release_dir / "targets" / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    tuf.atomic_write_bytes(release_dir / "targets" / f"{host_id}.goal.json", goal_bytes, mode=0o644)

    targets_map: dict[str, Any] = {
        "targets/policy-tree.tar": {
            "hashes": {"sha256": hashlib.sha256(policy_tar_bytes).hexdigest()},
            "length": len(policy_tar_bytes),
        },
        f"targets/{host_id}.goal.json": {
            "hashes": {"sha256": hashlib.sha256(goal_bytes).hexdigest()},
            "length": len(goal_bytes),
        },
    }
    for sha_hex, raw in blobs.items():
        tuf.atomic_write_bytes(release_dir / "targets" / "blobs" / f"sha256-{sha_hex}", raw, mode=0o644)
        targets_map[f"targets/blobs/sha256-{sha_hex}"] = {"hashes": {"sha256": sha_hex}, "length": len(raw)}

    targets_signed = {
        "_type": "targets",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": version,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=30)),
        "custom": {
            "release_number": version,
            "site_repo": "https://github.com/example/tendcf-n4-drill",
            "site_private_commit": "1" * 40,
            "site_private_tree": "2" * 40,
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
            "job_a_run_id": f"n4-drill-a-{version}",
            "job_b_prime_run_id": f"n4-drill-bp-{version}",
            "ceremony_marker_id": None,
        },
        "targets": targets_map,
    }
    targets_bytes = tuf.sign_tuf_metadata("targets", targets_signed, [kr["targets_s"]])
    tuf.atomic_write_bytes(release_dir / "targets.json", targets_bytes, mode=0o644)

    snapshot_signed = {
        "_type": "snapshot",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": version,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=14)),
        "meta": {
            "targets.json": {
                "version": version,
                "hashes": {"sha256": hashlib.sha256(targets_bytes).hexdigest()},
                "length": len(targets_bytes),
            }
        },
    }
    snapshot_bytes = tuf.sign_tuf_metadata("snapshot", snapshot_signed, [kr["snapshot_s"]])
    tuf.atomic_write_bytes(release_dir / "snapshot.json", snapshot_bytes, mode=0o644)

    timestamp_signed = {
        "_type": "timestamp",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": version,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=7)),
        "snapshot_meta": {
            "version": version,
            "hashes": {"sha256": hashlib.sha256(snapshot_bytes).hexdigest()},
            "length": len(snapshot_bytes),
        },
    }
    timestamp_bytes = tuf.sign_tuf_metadata("timestamp", timestamp_signed, [kr["timestamp_s"]])
    tuf.atomic_write_bytes(release_dir / "timestamp.json", timestamp_bytes, mode=0o644)


def _sign_approval(signer: Any, ae: Any, seed: bytes, fields: dict[str, Any]) -> bytes:
    body = {k: v for k, v in fields.items() if k != "signature"}
    payload = ae.jcs_dumps(body)
    sig_hex = signer.sign(seed, payload).hex()
    return ae.jcs_dumps({**body, "signature": f"ed25519-sig:{sig_hex}"})


def _make_goal(
    *,
    host_key: str,
    owner_key: str,
    policy_tar_bytes: bytes,
    dest_path: Path,
    content: bytes,
    user: str,
    group: str,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    sha_hex = hashlib.sha256(content).hexdigest()
    goal = {
        "schema_version": 11,
        "host": host_key,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {owner_key: {"role": "owner", "state": "present"}},
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "d" * 64,
                            "state": "present",
                            "version": "n4-drill-v1.0.0",
                        }
                    },
                    "policy-tree": {"tree": {"sha256": _sha256_pref(policy_tar_bytes), "state": "present"}},
                    "supervisor": {"host": {"name": "launchd", "state": "present"}},
                    "trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}},
                },
            },
            "supervision": {"coverage": "deliberately-unmanaged"},
            "dotfiles": {
                "coverage": "comprehensive",
                "entries": {
                    "file": {
                        os.fspath(dest_path): {
                            "state": "present",
                            "bundle": "dotfiles",
                            "owner": user,
                            "group": group,
                            "mode": "0644",
                            "conflict_policy": "overwrite",
                            "content": {"blob": {"sha256": f"sha256:{sha_hex}", "size_bytes": len(content)}},
                        }
                    }
                },
            },
        },
    }
    return goal, {sha_hex: content}


def _apply_and_verify_complete(
    dv: Any,
    state_dir: Path,
    dest_file: Path,
    expected_bytes: bytes,
    *,
    now: datetime.datetime,
    sim_kw: dict[str, Any],
    label: str,
) -> dict[str, Any]:
    rep = dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
    if not isinstance(rep, dict) or rep.get("status") != "applied":
        raise RuntimeError(f"{label}: apply-user did not achieve complete reconvergence (status={rep.get('status') if isinstance(rep, dict) else rep!r})")
    dest_checked, _ = _validate_path_no_symlinks(dest_file, label=f"{label} dest_file", must_exist=True, expect_kind="file")
    actual = dest_checked.read_bytes()
    if actual != expected_bytes:
        raise RuntimeError(f"{label}: dest_file bytes mismatch after apply-user")
    return rep


def run_n4_drills(
    *,
    anchor_dir: Path,
    state_parent: Path | None = None,
    keep_for_reboot: Path | None = None,
    allow_same_fs_for_hermetic_test: bool = False,
) -> dict[str, Any]:
    if os.geteuid() == 0:
        raise RuntimeError("REFUSED: N4 drills must run as an unprivileged user (Ruling B runtime is 100% unprivileged)")

    # Validate path arguments fail-closed (zero symlink traversal, private ownership/mode on anchor_dir)
    checked_anchor_dir, _ = _validate_path_no_symlinks(
        anchor_dir, label="--anchor-dir", must_exist=True, expect_kind="dir", require_owned=True, require_private=True
    )
    if state_parent is None:
        default_parent = Path.home() / ".local" / "state"
        default_parent.mkdir(parents=True, exist_ok=True)
        state_parent = default_parent
    checked_state_parent, _ = _validate_path_no_symlinks(
        state_parent, label="--state-parent", must_exist=True, expect_kind="dir", require_owned=True, require_private=False
    )
    if keep_for_reboot is not None:
        if not allow_same_fs_for_hermetic_test or platform.system() == "Darwin":
            _check_not_ephemeral_manifest_path(keep_for_reboot)
        _validate_path_no_symlinks(
            keep_for_reboot.parent,
            label="--keep-for-reboot parent",
            must_exist=True,
            expect_kind="dir",
            require_owned=True,
            require_private=False,
        )
        _validate_path_no_symlinks(
            keep_for_reboot, label="--keep-for-reboot", must_exist=False, expect_kind="new_file"
        )

    signer, tuf, ae, dv = _load_validator_stack()
    cur_uid = os.geteuid()
    cur_gid = os.getegid()
    cur_user = pwd.getpwuid(cur_uid).pw_name
    cur_group = grp.getgrgid(cur_gid).gr_name

    state_dev = os.stat(checked_state_parent).st_dev
    anchor_dev = os.stat(checked_anchor_dir).st_dev
    distinct_dev = state_dev != anchor_dev
    if not distinct_dev and not allow_same_fs_for_hermetic_test:
        raise RuntimeError(
            f"REFUSED: --anchor-dir ({checked_anchor_dir}, st_dev={anchor_dev}) shares filesystem with "
            f"--state-parent ({checked_state_parent}, st_dev={state_dev}); N4 requires a distinct second APFS volume"
        )

    vol_check = _verify_physical_apfs_pair(
        checked_state_parent, checked_anchor_dir, require_pass=(not allow_same_fs_for_hermetic_test)
    )
    pre_boot_id = _get_boot_id()

    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    work_state_root = Path(tempfile.mkdtemp(prefix=f"tendcf-n4-state-{run_id}-", dir=checked_state_parent))
    os.chmod(work_state_root, 0o700)
    work_anchor_sub = Path(tempfile.mkdtemp(prefix=f"tendcf-n4-anchor-{run_id}-", dir=checked_anchor_dir))
    os.chmod(work_anchor_sub, 0o700)

    cleanup_needed = keep_for_reboot is None
    checks: list[dict[str, Any]] = []
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    host_seed = bytes([0x61] * 32)
    owner_seed = bytes([0x62] * 32)
    host_key = "ed25519:" + signer.public_key_from_seed(host_seed).hex()
    owner_key = "ed25519:" + signer.public_key_from_seed(owner_seed).hex()
    host_id = "n4-drill-host"
    confirmed_domains = ("device-trust", "dotfiles")

    try:
        state_dir = work_state_root / "state"
        home_dir = work_state_root / "home"
        home_dir.mkdir(mode=0o700)
        dest_file = home_dir / "n4-sample.txt"
        anchor_file = work_anchor_sub / "rollback-anchor.json"
        kr = _make_tuf_keyring(signer, tuf, now)
        policy_tar = _build_tar({"promises.cf": (0o644, b"# n4 drill policy\n")}, prefix="policy/")

        # Write independent private markers binding both drill directories to this exact run
        for role, root_dir in (("state_root", work_state_root), ("anchor_sub", work_anchor_sub)):
            marker_doc = {
                "schema_version": 1,
                "run_id": run_id,
                "role": role,
                "host_key": host_key,
                "owner_key": owner_key,
                "boot_id": pre_boot_id,
                "created_at": tuf.format_utc_timestamp(now),
            }
            _write_exclusive_private_json(root_dir / _MARKER_FILENAME, tuf.jcs_bytes(marker_doc), label=f"{role} marker")

        # Drill 1: distinct st_dev & Darwin internal APFS / volume hygiene
        checks.append(
            {
                "drill": "1_distinct_st_dev_and_exclusions",
                "status": "pass",
                "state_st_dev": state_dev,
                "anchor_st_dev": anchor_dev,
                "distinct_st_dev": distinct_dev,
                "physical_apfs_verified": vol_check["physical_apfs_verified"],
                "volume_hygiene": vol_check["volume_hygiene"],
            }
        )

        sim_kw = {"allow_same_fs_anchor": True} if allow_same_fs_for_hermetic_test else {}
        pin_flags = {
            "disallow_simulated_anchor": not allow_same_fs_for_hermetic_test,
            "disallow_standing_grants": True,
            "require_briefing_sha256": True,
            "require_complete_display": True,
        }

        # Production drills run with ZERO TENDCF_ALLOW_SIMULATED_ANCHOR env opt-in!
        with _clean_anchor_env(dv, allow_sim_env=None):
            # Drill 2: N1 pinned bootstrap + Release 1 commit + complete reconvergence
            dv.init_device_state(
                state_dir,
                bootstrap_root_bytes=kr["root_v1"],
                host_id=host_id,
                host_key=host_key,
                max_schema_version=11,
                expected_supervisor="launchd",
                bootstrap_owner_keys=(owner_key,),
                rollback_anchor_path=anchor_file,
                now=now,
                **pin_flags,
            )
            rel1_dir = work_state_root / "rel1"
            g1, b1 = _make_goal(
                host_key=host_key,
                owner_key=owner_key,
                policy_tar_bytes=policy_tar,
                dest_path=dest_file,
                content=b"n4-release-1\n",
                user=cur_user,
                group=cur_group,
            )
            _write_v11_release(
                rel1_dir, tuf=tuf, kr=kr, now=now, version=1, host_id=host_id,
                policy_tar_bytes=policy_tar, goal_doc=g1, blobs=b1,
            )
            prop1 = dv.propose_release(
                state_dir, release_source=rel1_dir, confirmed_domains=confirmed_domains, now=now, **sim_kw
            )
            rec1 = _sign_approval(
                signer,
                ae,
                owner_seed,
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": host_key,
                    "signer": owner_key,
                    "sig_alg": "ed25519",
                    "proposed_sha256": prop1["proposed_sha256"],
                    "nonce": prop1["nonce"],
                    "approval_seq": 1,
                    "briefing_sha256": prop1["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
            )
            dv.accept_release(
                state_dir, release_source=rel1_dir, record_bytes=rec1,
                confirmed_domains=confirmed_domains, now=now, **sim_kw,
            )
            _apply_and_verify_complete(
                dv, state_dir, dest_file, b"n4-release-1\n", now=now, sim_kw=sim_kw, label="Drill 2 rel1"
            )
            doc1 = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc1["status"], doc1["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 2 doctor not clean after rel1: {doc1}")
            if not anchor_file.is_file():
                raise RuntimeError("Drill 2 rollback anchor witness not written on B1 volume")
            checks.append({"drill": "2_n1_pinned_bootstrap_and_commit", "status": "pass", "doctor": doc1["status"]})

            # Prepare Release 2 and Release 3 (non-empty diff for real replay checks)
            rel2_dir = work_state_root / "rel2"
            g2, b2 = _make_goal(
                host_key=host_key,
                owner_key=owner_key,
                policy_tar_bytes=policy_tar,
                dest_path=dest_file,
                content=b"n4-release-2\n",
                user=cur_user,
                group=cur_group,
            )
            _write_v11_release(
                rel2_dir, tuf=tuf, kr=kr, now=now, version=2, host_id=host_id,
                policy_tar_bytes=policy_tar, goal_doc=g2, blobs=b2,
            )

            rel3_dir = work_state_root / "rel3"
            g3, b3 = _make_goal(
                host_key=host_key,
                owner_key=owner_key,
                policy_tar_bytes=policy_tar,
                dest_path=dest_file,
                content=b"n4-release-3\n",
                user=cur_user,
                group=cur_group,
            )
            _write_v11_release(
                rel3_dir, tuf=tuf, kr=kr, now=now, version=3, host_id=host_id,
                policy_tar_bytes=policy_tar, goal_doc=g3, blobs=b3,
            )

            # Drill 3: Modeled disappeared/unmounted B1 volume -> integrity BEFORE state lock or ANY write
            # (explicitly testing N1 refusal even when TENDCF_ALLOW_SIMULATED_ANCHOR=1 is injected).
            cfg_path = state_dir / "device-config.json"
            saved_cfg_bytes = cfg_path.read_bytes()
            if not allow_same_fs_for_hermetic_test:
                vanished_dir = work_state_root / "vanished-b1-mount"
                vanished_dir.mkdir(mode=0o700)
                cfg_doc = json.loads(saved_cfg_bytes)
                cfg_doc["rollback_anchor_path"] = os.fspath(vanished_dir / "rollback-anchor.json")
                tuf.atomic_write_bytes(cfg_path, tuf.jcs_bytes(cfg_doc), mode=0o600)
                watched = {"state": state_dir, "home": home_dir, "anchor": work_anchor_sub, "vanished": vanished_dir}
                before_snaps = {k: _snapshot_tree(v) for k, v in watched.items()}

                orig_lock = dv._acquire_state_lock

                def _fail_if_locked(*_args: Any, **_kwargs: Any) -> Any:
                    raise AssertionError("Drill 3: state lock acquired before N1 vanished-volume refusal")

                try:
                    dv._acquire_state_lock = _fail_if_locked
                    with _clean_anchor_env(dv, allow_sim_env="1"):
                        for fn_name, call in (
                            ("propose", lambda: dv.propose_release(state_dir, release_source=rel2_dir, now=now)),
                            ("preview", lambda: dv.preview_release(state_dir, release_source=rel2_dir, now=now)),
                            ("apply-user", lambda: dv.apply_v11_user_state(state_dir, now=now)),
                        ):
                            try:
                                call()
                            except dv.DeviceValidateError as exc:
                                if exc.code != "rollback_anchor_same_domain":
                                    raise RuntimeError(f"Drill 3 {fn_name} unexpected error code: {exc.code}") from exc
                            else:
                                raise RuntimeError(f"Drill 3 {fn_name} unexpectedly succeeded on vanished B1 volume")
                        doc_vanished = dv.doctor_device_state(state_dir, now=now)
                finally:
                    dv._acquire_state_lock = orig_lock

                if (doc_vanished["status"], doc_vanished["halt_status"]) != ("findings", "integrity"):
                    raise RuntimeError(f"Drill 3 doctor did not report integrity: {doc_vanished}")
                if "rollback_anchor_same_domain" not in [f["code"] for f in doc_vanished.get("findings", [])]:
                    raise RuntimeError(f"Drill 3 doctor missing rollback_anchor_same_domain finding: {doc_vanished}")
                after_snaps = {k: _snapshot_tree(v) for k, v in watched.items()}
                if after_snaps != before_snaps:
                    raise RuntimeError("Drill 3 vanished-volume refusal mutated protected directories!")
                tuf.atomic_write_bytes(cfg_path, saved_cfg_bytes, mode=0o600)
                checks.append(
                    {
                        "drill": "3_disappeared_volume_zero_write_integrity",
                        "status": "pass",
                        "modeled": True,
                        "code": "rollback_anchor_same_domain",
                    }
                )
            else:
                missing_anchor = work_state_root / "missing-b1-dir" / "rollback-anchor.json"
                cfg_doc = json.loads(saved_cfg_bytes)
                cfg_doc["rollback_anchor_path"] = os.fspath(missing_anchor)
                tuf.atomic_write_bytes(cfg_path, tuf.jcs_bytes(cfg_doc), mode=0o600)
                watched = {"state": state_dir, "home": home_dir, "anchor": work_anchor_sub}
                before_snaps = {k: _snapshot_tree(v) for k, v in watched.items()}
                try:
                    dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
                except dv.DeviceValidateError as exc:
                    if exc.code != "anchor_missing":
                        raise RuntimeError(f"Drill 3 (hermetic) expected anchor_missing, got {exc.code}") from exc
                else:
                    raise RuntimeError("Drill 3 (hermetic) unexpectedly succeeded on missing anchor")
                doc_vanished = dv.doctor_device_state(state_dir, now=now, **sim_kw)
                if (doc_vanished["status"], doc_vanished["halt_status"]) != ("findings", "integrity"):
                    raise RuntimeError(f"Drill 3 (hermetic) doctor did not report integrity: {doc_vanished}")
                if {k: _snapshot_tree(v) for k, v in watched.items()} != before_snaps:
                    raise RuntimeError("Drill 3 (hermetic) mutated protected directories!")
                tuf.atomic_write_bytes(cfg_path, saved_cfg_bytes, mode=0o600)
                checks.append(
                    {
                        "drill": "3_disappeared_volume_zero_write_integrity",
                        "status": "pass",
                        "hermetic": True,
                        "code": "anchor_missing",
                    }
                )

            # Drill 4: Modeled stale witness after primary Data-volume restore (rollback detection)
            rel1_backup = work_state_root / "state-backup-rel1"
            shutil.copytree(state_dir, rel1_backup, symlinks=True)
            os.chmod(rel1_backup, 0o700)

            prop2 = dv.propose_release(state_dir, release_source=rel2_dir, now=now, **sim_kw)
            rec2 = _sign_approval(
                signer,
                ae,
                owner_seed,
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": host_key,
                    "signer": owner_key,
                    "sig_alg": "ed25519",
                    "baseline_sha256": prop2["baseline_sha256"],
                    "proposed_sha256": prop2["proposed_sha256"],
                    "nonce": prop2["nonce"],
                    "approval_seq": 2,
                    "briefing_sha256": prop2["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": prop2["ceremony_class"],
                },
            )
            dv.accept_release(state_dir, release_source=rel2_dir, record_bytes=rec2, now=now, **sim_kw)
            _apply_and_verify_complete(
                dv, state_dir, dest_file, b"n4-release-2\n", now=now, sim_kw=sim_kw, label="Drill 4 rel2"
            )

            rel2_backup = work_state_root / "state-backup-rel2"
            shutil.copytree(state_dir, rel2_backup, symlinks=True)
            os.chmod(rel2_backup, 0o700)

            # Simulate Data-volume snapshot rollback: restore rel1 state while B1 anchor stays at rel2!
            shutil.rmtree(state_dir)
            shutil.copytree(rel1_backup, state_dir, symlinks=True)
            os.chmod(state_dir, 0o700)

            before_home_d4 = _snapshot_tree(home_dir)
            doc_stale = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_stale["status"], doc_stale["halt_status"]) != ("findings", "integrity"):
                raise RuntimeError(f"Drill 4 stale primary restore did not halt as integrity: {doc_stale}")
            try:
                dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
            except dv.DeviceValidateError as exc:
                stale_code = exc.code
                if stale_code not in _ROLLBACK_REFUSAL_CODES:
                    raise RuntimeError(
                        f"Drill 4 expected rollback refusal code in {sorted(_ROLLBACK_REFUSAL_CODES)}, got {stale_code!r}"
                    ) from exc
            else:
                raise RuntimeError("Drill 4 apply-user unexpectedly succeeded after primary rollback!")
            if _snapshot_tree(home_dir) != before_home_d4:
                raise RuntimeError("Drill 4 refused stale apply mutated home_dir!")

            # Restore genuine rel2 state_dir
            shutil.rmtree(state_dir)
            shutil.copytree(rel2_backup, state_dir, symlinks=True)
            os.chmod(state_dir, 0o700)
            doc_restored = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_restored["status"], doc_restored["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 4 doctor not clean after restoring rel2: {doc_restored}")
            checks.append(
                {
                    "drill": "4_stale_witness_after_primary_restore",
                    "status": "pass",
                    "modeled": True,
                    "refusal_code": stale_code,
                }
            )

            # Drill 5: Real non-empty replay refusals (consumed nonce + stale approval_seq),
            # orphaned temp tolerance, corrupt witness refusal, and owner re-establishment recovery.
            prop3 = dv.propose_release(state_dir, release_source=rel3_dir, now=now, **sim_kw)

            # 5a: Re-submit consumed prop2 nonce against non-empty rel3 -> exact unknown_or_consumed_nonce
            rec_old_nonce = _sign_approval(
                signer,
                ae,
                owner_seed,
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": host_key,
                    "signer": owner_key,
                    "sig_alg": "ed25519",
                    "baseline_sha256": prop3["baseline_sha256"],
                    "proposed_sha256": prop3["proposed_sha256"],
                    "nonce": prop2["nonce"],
                    "approval_seq": 3,
                    "briefing_sha256": prop3["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": prop3["ceremony_class"],
                },
            )
            before_home_d5 = _snapshot_tree(home_dir)
            try:
                dv.accept_release(state_dir, release_source=rel3_dir, record_bytes=rec_old_nonce, now=now, **sim_kw)
            except dv.DeviceValidateError as exc:
                if exc.code != "unknown_or_consumed_nonce":
                    raise RuntimeError(f"Drill 5a expected unknown_or_consumed_nonce, got {exc.code!r}") from exc
                nonce_replay_code = exc.code
            else:
                raise RuntimeError("Drill 5a consumed-nonce replay unexpectedly succeeded!")

            # 5b: Submit valid prop3 nonce with stale approval_seq=2 -> exact stale_approval_seq
            rec_stale_seq = _sign_approval(
                signer,
                ae,
                owner_seed,
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": host_key,
                    "signer": owner_key,
                    "sig_alg": "ed25519",
                    "baseline_sha256": prop3["baseline_sha256"],
                    "proposed_sha256": prop3["proposed_sha256"],
                    "nonce": prop3["nonce"],
                    "approval_seq": 2,
                    "briefing_sha256": prop3["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": prop3["ceremony_class"],
                },
            )
            try:
                dv.accept_release(state_dir, release_source=rel3_dir, record_bytes=rec_stale_seq, now=now, **sim_kw)
            except dv.DeviceValidateError as exc:
                if exc.code != "stale_approval_seq":
                    raise RuntimeError(f"Drill 5b expected stale_approval_seq, got {exc.code!r}") from exc
                seq_replay_code = exc.code
            else:
                raise RuntimeError("Drill 5b stale approval_seq replay unexpectedly succeeded!")
            if _snapshot_tree(home_dir) != before_home_d5:
                raise RuntimeError("Drill 5 replay refusals mutated home_dir!")

            # Orphaned partial temp file beside anchor must not corrupt witness
            stray_tmp = work_anchor_sub / ".rollback-anchor.json.tmp.interrupted"
            stray_tmp.write_bytes(b'{"partial":')
            os.chmod(stray_tmp, 0o600)
            doc_tmp = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_tmp["status"], doc_tmp["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 5 stray temp file broke healthy anchor: {doc_tmp}")
            stray_tmp.unlink()

            # Corrupt witness bytes (interrupted/torn write) -> integrity halt, refused without --reestablish-anchor
            anchor_file.write_bytes(b"{corrupt-interrupted-write")
            doc_corrupt = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_corrupt["status"], doc_corrupt["halt_status"]) != ("findings", "integrity"):
                raise RuntimeError(f"Drill 5 corrupt anchor did not halt as integrity: {doc_corrupt}")
            try:
                dv.issue_recovery_nonce_for_device(state_dir, reestablish_anchor=False, now=now, **sim_kw)
            except dv.DeviceValidateError as exc:
                if exc.code != "anchor_corrupt":
                    raise RuntimeError(f"Drill 5 expected anchor_corrupt, got {exc.code}") from exc
            else:
                raise RuntimeError("Drill 5 recover-nonce succeeded without --reestablish-anchor on corrupt anchor")

            # Owner-authenticated anchor re-establishment recovery
            rn = dv.issue_recovery_nonce_for_device(
                state_dir, reestablish_anchor=True, recovery_owner_keys=(owner_key,), now=now, **sim_kw
            )
            recov_rec = _sign_approval(
                signer,
                ae,
                owner_seed,
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": host_key,
                    "signer": owner_key,
                    "sig_alg": "ed25519",
                    "proposed_sha256": rn["baseline_sha256"],
                    "nonce": rn["nonce"],
                    "approval_seq": 1,
                    "briefing_sha256": rn["recovery_action_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
            )
            recov_out = dv.recover_approval_store(
                state_dir,
                record_bytes=recov_rec,
                reestablish_anchor=True,
                recovery_owner_keys=(owner_key,),
                now=now,
                **sim_kw,
            )
            if recov_out["status"] != "recovered" or not recov_out.get("preserved_corrupt_anchor"):
                raise RuntimeError(f"Drill 5 recovery did not preserve corrupt anchor: {recov_out}")
            _apply_and_verify_complete(
                dv, state_dir, dest_file, b"n4-release-2\n", now=now, sim_kw=sim_kw, label="Drill 5 post-recovery"
            )
            doc_post_recov = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_post_recov["status"], doc_post_recov["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 5 doctor not clean after recovery: {doc_post_recov}")
            checks.append(
                {
                    "drill": "5_replay_interrupted_write_and_recovery",
                    "status": "pass",
                    "nonce_replay_code": nonce_replay_code,
                    "seq_replay_code": seq_replay_code,
                    "recovery_epoch": recov_out["recovery_epoch"],
                }
            )

        manifest_written: str | None = None
        if keep_for_reboot is not None:
            manifest = {
                "schema_version": _MANIFEST_SCHEMA_VERSION,
                "run_id": run_id,
                "created_at": tuf.format_utc_timestamp(now),
                "pre_boot_id": pre_boot_id,
                "platform": platform.system(),
                "simulated_same_fs": allow_same_fs_for_hermetic_test,
                "physical_apfs_verified": vol_check["physical_apfs_verified"],
                "host_key": host_key,
                "owner_key": owner_key,
                "work_state_root": os.fspath(work_state_root),
                "work_anchor_sub": os.fspath(work_anchor_sub),
                "expected_dest_sha256": hashlib.sha256(b"n4-release-2\n").hexdigest(),
                "witness_sha256": hashlib.sha256(anchor_file.read_bytes()).hexdigest(),
            }
            _write_exclusive_private_json(keep_for_reboot, tuf.jcs_bytes(manifest), label="--keep-for-reboot manifest")
            manifest_written = os.fspath(keep_for_reboot)
            cleanup_needed = False

        return {
            "status": "pass",
            "run_id": run_id,
            "platform": platform.system(),
            "simulated_same_fs": allow_same_fs_for_hermetic_test,
            "physical_apfs_verified": vol_check["physical_apfs_verified"],
            "valid_n4_evidence": False,
            "evidence_scope": "pre_reboot_drills_only",
            "remaining_physical_checks": [
                "post_reboot_verification",
                "real_unmount_disappearance",
                "real_apfs_snapshot_exclusion",
            ],
            "checks": checks,
            "reboot_manifest": manifest_written,
        }
    finally:
        if cleanup_needed:
            shutil.rmtree(work_state_root, ignore_errors=False)
            shutil.rmtree(work_anchor_sub, ignore_errors=False)


def _validate_manifest_schema(manifest: dict[str, Any]) -> None:
    expected_keys = {
        "schema_version",
        "run_id",
        "created_at",
        "pre_boot_id",
        "platform",
        "simulated_same_fs",
        "physical_apfs_verified",
        "host_key",
        "owner_key",
        "work_state_root",
        "work_anchor_sub",
        "expected_dest_sha256",
        "witness_sha256",
    }
    if set(manifest.keys()) != expected_keys:
        raise RuntimeError("REFUSED: manifest keys do not match schema_version 2")
    sv = manifest["schema_version"]
    if isinstance(sv, bool) or sv != _MANIFEST_SCHEMA_VERSION:
        raise RuntimeError(f"REFUSED: unsupported manifest schema_version {sv!r}")
    for bk in ("simulated_same_fs", "physical_apfs_verified"):
        if not isinstance(manifest[bk], bool):
            raise RuntimeError(f"REFUSED: manifest.{bk} must be boolean")
    for sk in (
        "run_id",
        "created_at",
        "pre_boot_id",
        "platform",
        "host_key",
        "owner_key",
        "work_state_root",
        "work_anchor_sub",
        "expected_dest_sha256",
        "witness_sha256",
    ):
        v = manifest[sk]
        if not isinstance(v, str) or not v:
            raise RuntimeError(f"REFUSED: manifest.{sk} must be a non-empty string")


def _verify_drill_marker(root_dir: Path, *, expected_role: str, manifest: dict[str, Any]) -> os.stat_result:
    checked_dir, dir_st = _validate_path_no_symlinks(
        root_dir,
        label=f"manifest {expected_role}",
        must_exist=True,
        expect_kind="dir",
        require_owned=True,
        require_private=True,
    )
    assert dir_st is not None
    marker = _read_private_json_file(checked_dir / _MARKER_FILENAME, label=f"{expected_role} marker")
    for field, exp in (
        ("schema_version", 1),
        ("run_id", manifest["run_id"]),
        ("role", expected_role),
        ("host_key", manifest["host_key"]),
        ("owner_key", manifest["owner_key"]),
        ("boot_id", manifest["pre_boot_id"]),
    ):
        val = marker.get(field)
        if isinstance(val, bool) != isinstance(exp, bool) or val != exp:
            raise RuntimeError(f"REFUSED: {expected_role} marker mismatch on '{field}' (refusing unrelated directory)")
    return dir_st


def verify_post_reboot(manifest_path: Path, *, cleanup: bool = False) -> dict[str, Any]:
    if os.geteuid() == 0:
        raise RuntimeError("REFUSED: verify-post-reboot must run unprivileged")
    _signer, _tuf, _ae, dv = _load_validator_stack()

    # 1. Strictly validate manifest file (private owned regular file, zero symlink traversal, exact schema)
    manifest = _read_private_json_file(manifest_path, label="--manifest")
    _validate_manifest_schema(manifest)
    sim = bool(manifest["simulated_same_fs"])
    sim_kw = {"allow_same_fs_anchor": True} if sim else {}

    # 2. Bind both generated directories via private markers and derive ALL child paths
    work_state_root = Path(manifest["work_state_root"])
    work_anchor_sub = Path(manifest["work_anchor_sub"])
    state_root_st = _verify_drill_marker(work_state_root, expected_role="state_root", manifest=manifest)
    anchor_sub_st = _verify_drill_marker(work_anchor_sub, expected_role="anchor_sub", manifest=manifest)

    state_dir = work_state_root / "state"
    dest_file = work_state_root / "home" / "n4-sample.txt"
    anchor_file = work_anchor_sub / "rollback-anchor.json"

    _validate_path_no_symlinks(state_dir, label="derived state_dir", must_exist=True, expect_kind="dir", require_owned=True, require_private=True)
    _validate_path_no_symlinks(anchor_file, label="derived anchor_file", must_exist=True, expect_kind="file", require_owned=True, require_private=True)

    # 3. Verify device-config.json binds to this exact drill BEFORE running doctor or apply-user
    cfg_doc = _read_private_json_file(state_dir / "device-config.json", label="drill device-config.json")
    if cfg_doc.get("host_key") != manifest["host_key"]:
        raise RuntimeError("REFUSED: state_dir device-config.json host_key does not match drill manifest")
    if cfg_doc.get("rollback_anchor_path") != os.fspath(anchor_file):
        raise RuntimeError("REFUSED: state_dir device-config.json rollback_anchor_path does not match drill anchor")
    if not sim and cfg_doc.get("disallow_simulated_anchor") is not True:
        raise RuntimeError("REFUSED: production N4 device-config.json missing disallow_simulated_anchor=true")

    # Verify committed goal targets ONLY the drill's own dest_file
    cur_goal_path = state_dir / "current" / "goal.json"
    if not cur_goal_path.is_file():
        raise RuntimeError("REFUSED: committed current/goal.json missing in drill state_dir")
    cur_goal = json.loads(cur_goal_path.read_bytes().decode("utf-8"))
    file_entries = ((cur_goal.get("domains") or {}).get("dotfiles") or {}).get("entries", {}).get("file", {})
    if list(file_entries.keys()) != [os.fspath(dest_file)]:
        raise RuntimeError("REFUSED: committed goal targets unexpected paths outside drill home")

    # 4. Verify distinct device/APFS, Darwin hygiene, witness digest, and boot-id transition
    cur_state_dev = os.stat(state_dir).st_dev
    cur_anchor_dev = os.stat(anchor_file).st_dev
    if not sim and cur_state_dev == cur_anchor_dev:
        raise RuntimeError("REFUSED: state_dir and anchor_file share st_dev after reboot!")
    vol_check = _verify_physical_apfs_pair(work_state_root, work_anchor_sub, require_pass=(not sim))
    cur_sha = hashlib.sha256(anchor_file.read_bytes()).hexdigest()
    if cur_sha != manifest["witness_sha256"]:
        raise RuntimeError("REFUSED: anchor witness digest changed across reboot!")

    post_boot_id = _get_boot_id()
    reboot_verified = post_boot_id != manifest["pre_boot_id"]

    # 5. Re-verify doctor clean and complete apply-user reconvergence (NO TENDCF_ALLOW_SIMULATED_ANCHOR opt-in!)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    with _clean_anchor_env(dv, allow_sim_env=None):
        doc = dv.doctor_device_state(state_dir, now=now, **sim_kw)
        if (doc["status"], doc["halt_status"]) != ("ok", None):
            raise RuntimeError(f"REFUSED: post-reboot doctor not clean: {doc}")
        rep = dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
        if not isinstance(rep, dict) or rep.get("status") != "applied":
            raise RuntimeError(f"REFUSED: post-reboot apply-user incomplete: {rep!r}")
        dest_checked, _ = _validate_path_no_symlinks(dest_file, label="derived dest_file", must_exist=True, expect_kind="file")
        if hashlib.sha256(dest_checked.read_bytes()).hexdigest() != manifest["expected_dest_sha256"]:
            raise RuntimeError("REFUSED: post-reboot dest_file digest mismatch")
        doc2 = dv.doctor_device_state(state_dir, now=now, **sim_kw)
        if (doc2["status"], doc2["halt_status"]) != ("ok", None):
            raise RuntimeError(f"REFUSED: post-reboot doctor not clean after apply-user: {doc2}")

    # 6. Cleanup ONLY the identity-verified drill directories and report any error (never ignore_errors=True)
    cleaned_up = False
    if cleanup:
        st_now = os.lstat(work_state_root)
        an_now = os.lstat(work_anchor_sub)
        if (st_now.st_dev, st_now.st_ino) != (state_root_st.st_dev, state_root_st.st_ino):
            raise RuntimeError("REFUSED: work_state_root identity changed before cleanup")
        if (an_now.st_dev, an_now.st_ino) != (anchor_sub_st.st_dev, anchor_sub_st.st_ino):
            raise RuntimeError("REFUSED: work_anchor_sub identity changed before cleanup")
        shutil.rmtree(work_state_root, ignore_errors=False)
        shutil.rmtree(work_anchor_sub, ignore_errors=False)
        manifest_path.unlink()
        cleaned_up = True

    partial_physical = bool(
        (not sim)
        and (cur_state_dev != cur_anchor_dev)
        and vol_check["physical_apfs_verified"]
        and reboot_verified
    )
    return {
        "status": "pass",
        "run_id": manifest["run_id"],
        "platform": platform.system(),
        "reboot_verified": reboot_verified,
        "physical_apfs_verified": vol_check["physical_apfs_verified"],
        "partial_physical_n4_evidence": partial_physical,
        "valid_n4_evidence": False,
        "remaining_manual_physical_checks": [
            "real_unmount_disappearance",
            "real_apfs_snapshot_exclusion",
        ],
        "state_st_dev": cur_state_dev,
        "anchor_st_dev": cur_anchor_dev,
        "witness_sha256": cur_sha,
        "cleaned_up": cleaned_up,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="n4_apfs_anchor_drills",
        description="Ruling B Option B1 (N4) second-APFS-volume planner and drill suite.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan-volume", help="Print fail-closed admin diskutil/tmutil setup commands (read-only)")
    p_plan.add_argument("--container", required=True, help="Internal APFS container reference, e.g. disk3")
    p_plan.add_argument("--name", default="TendcfAnchor", help="New APFS volume name (default: TendcfAnchor)")
    p_plan.add_argument("--owner-user", default=pwd.getpwuid(os.geteuid()).pw_name)
    p_plan.add_argument("--quota", default="256m", help="Optional APFS volume quota (default: 256m; 'none' to omit)")
    p_plan.add_argument("--reserve", default=None, help="Optional APFS volume reserve, e.g. 16m")
    p_plan.add_argument("--json", action="store_true", dest="as_json")

    p_run = sub.add_parser("run", help="Run unprivileged N4 drills against a dedicated second APFS volume")
    p_run.add_argument("--anchor-dir", type=Path, required=True, help="Private 0700 directory on the second APFS volume")
    p_run.add_argument("--state-parent", type=Path, default=None, help="Parent directory on primary Data volume")
    p_run.add_argument(
        "--keep-for-reboot",
        type=Path,
        default=None,
        help="Preserve drill state and write reboot verification manifest to a persistent private path",
    )

    p_post = sub.add_parser("verify-post-reboot", help="Verify preserved N4 drill manifest after macOS reboot")
    p_post.add_argument("--manifest", type=Path, required=True)
    p_post.add_argument("--cleanup", action="store_true", help="Remove verified drill directories after passing")

    args = parser.parse_args(argv)
    if args.cmd == "plan-volume":
        quota = None if args.quota == "none" else args.quota
        plan = build_volume_plan(
            container=args.container,
            volume_name=args.name,
            owner_user=args.owner_user,
            quota=quota,
            reserve=args.reserve,
        )
        if args.as_json:
            print(json.dumps(plan, indent=2, sort_keys=True))
        else:
            print(f"# One-time admin Ruling B (Option B1) APFS anchor volume bootstrap ({plan['container']} -> {plan['mountpoint']})")
            for c in plan["bootstrap_commands"]:
                print(c)
            print("\n# Verify distinct st_dev, 0700 ownership, and Time Machine exclusion:")
            for c in plan["verify_commands"]:
                print(c)
            print("\n# Run unprivileged N4 drills (preserving manifest outside /tmp for post-reboot check):")
            print(plan["drill_command"])
            print("\n# After real macOS reboot, verify persistence & clean up:")
            print(plan["post_reboot_command"])
            print(f"\n# Removal note: {plan['cleanup_note']}")
        return 0
    if args.cmd == "run":
        rep = run_n4_drills(
            anchor_dir=args.anchor_dir,
            state_parent=args.state_parent,
            keep_for_reboot=args.keep_for_reboot,
        )
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0
    if args.cmd == "verify-post-reboot":
        rep = verify_post_reboot(args.manifest, cleanup=args.cleanup)
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
