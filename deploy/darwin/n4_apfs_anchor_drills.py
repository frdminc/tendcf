#!/usr/bin/env python3
"""N4 (Ruling B Option B1) second-APFS-volume setup planner and drill suite.

Implements the physical second-APFS-volume rollback-anchor verification required by:
  - docs/architecture/master-implementation-plan-2026-12-10.md (§3.1 row N4)
  - docs/architecture/architecture-DEFINITIVE-v3.md (§12 Ruling B Option B1 erratum)
  - docs/spikes/2026-12-10-ruling-a-b-custody-anchor.md (§3)

Subcommands:
  plan-volume       Print an operator-reviewable, fail-closed one-time admin
                    `diskutil apfs addVolume` + `tmutil addexclusion -v` +
                    `.metadata_never_index` setup plan bound to the exact newly
                    created APFS volume UUID (read-only; zero mutations; zero
                    embedded host UUIDs/serials).
  run               Run the unprivileged N4 drills against an isolated drill
                    directory on a dedicated internal APFS volume and an isolated
                    state directory on the primary Data volume (zero daily-driver
                    state touched). Note: Drills 3 and 4 model volume disappearance
                    and Data-volume rollback using config rewrite and state backup
                    copies; real physical unmount and APFS snapshot exclusion remain
                    explicitly listed as manual physical checks.
  verify-post-reboot
                    Verify a preserved `--keep-for-reboot` drill manifest after a
                    real reboot (boot session UUID change, same verified Data and
                    dedicated internal APFS volume identities, rechecked Darwin
                    volume hygiene, exact Release 2 goal/config/ledger/claim
                    confinement, intact witness digest, read-only `doctor` clean,
                    and complete `apply-user` reconvergence).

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
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
# diskutil(8) SIZES uses decimal (powers-of-1000) multipliers for K/M/G/T.
_SIZE_MULT = {"k": 1000, "m": 1000**2, "g": 1000**3, "t": 1000**4}
_MARKER_FILENAME = ".tendcf-n4-drill-marker.json"
_MANIFEST_SCHEMA_VERSION = 2
_MAX_JSON_FILE_BYTES = 1024 * 1024
_REL1_BYTES = b"n4-release-1\n"
_REL2_BYTES = b"n4-release-2\n"
_REL3_BYTES = b"n4-release-3\n"
_DRILL_HOST_ID = "n4-drill-host"
_DRILL_HOST_SEED = bytes([0x61] * 32)
_DRILL_OWNER_SEED = bytes([0x62] * 32)
_ROLLBACK_REFUSAL_CODES = frozenset(
    {
        "store_missing_rollback",
        "store_rollback_detected",
        "anchor_generation_mismatch",
        "anchor_hwm_rollback",
        "anchor_authority_mismatch",
    }
)
_EPHEMERAL_ROOTS_LOWER = (
    "/tmp",
    "/var/tmp",
    "/var/folders",
    "/var/run",
    "/run",
    "/dev/shm",
)
_EPHEMERAL_PREFIXES_LOWER = tuple(
    sorted(
        {
            pref
            for root in _EPHEMERAL_ROOTS_LOWER
            for pref in (
                (root, f"/private{root}", f"/system/volumes/data{root}", f"/system/volumes/data/private{root}")
                if root.startswith(("/tmp", "/var/"))
                else (root,)
            )
        }
    )
)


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


def _get_boot_session_id() -> str:
    """Return an OS boot-session identifier immune to wall-clock / NTP adjustments."""
    if platform.system() == "Darwin":
        res = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], capture_output=True, text=True, check=False
        )
        out = res.stdout.strip()
        if res.returncode != 0 or not out:
            raise RuntimeError(
                f"REFUSED: cannot determine Darwin boot session UUID via sysctl kern.bootsessionuuid: {res.stderr.strip()}"
            )
        return f"darwin-boot:{out}"
    boot_path = Path("/proc/sys/kernel/random/boot_id")
    if boot_path.is_file():
        bid = boot_path.read_text(encoding="utf-8").strip()
        if bid:
            return f"linux-boot:{bid}"
    raise RuntimeError("REFUSED: cannot determine OS boot session identity")


def _validate_path_no_symlinks(
    path: Path,
    *,
    label: str,
    must_exist: bool,
    expect_kind: str,
    require_owned: bool = True,
    require_private: bool = False,
) -> tuple[Path, os.stat_result | None]:
    """Validate an absolute path rejecting symlink traversal and group/world-writable ancestors."""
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

        mode = stat.S_IMODE(st.st_mode)
        if not is_last:
            if not stat.S_ISDIR(st.st_mode):
                raise RuntimeError(f"REFUSED: {label} parent component is not a directory: {cur}")
            if st.st_uid not in (0, uid):
                raise RuntimeError(f"REFUSED: {label} parent component owned by unexpected uid {st.st_uid}: {cur}")
            # Reject group-writable or world-writable ancestors unless sticky root-owned shared dir (/tmp, /var/tmp, /dev/shm)
            is_sticky_root = st.st_uid == 0 and bool(mode & stat.S_ISVTX)
            if (mode & 0o022) and not is_sticky_root:
                raise RuntimeError(
                    f"REFUSED: {label} parent component {cur} is group/world-writable (mode 0o{mode:o})"
                )
            continue

        if expect_kind == "dir" and not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"REFUSED: {label} must be a directory: {cur}")
        if expect_kind == "file" and not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"REFUSED: {label} must be a regular file: {cur}")
        if expect_kind == "new_file":
            raise RuntimeError(f"REFUSED: {label} already exists (refusing overwrite): {cur}")
        if require_owned and st.st_uid != uid:
            raise RuntimeError(f"REFUSED: {label} must be owned by current user (uid {uid}): {cur}")
        if require_private and (mode & 0o077):
            raise RuntimeError(
                f"REFUSED: {label} has unsafe permissions 0o{mode:o} (expected private 0700/0600): {cur}"
            )
        if not require_private and expect_kind == "dir" and (mode & 0o022):
            raise RuntimeError(f"REFUSED: {label} directory {cur} is group/world-writable (mode 0o{mode:o})")
        return cur, st
    raise RuntimeError(f"REFUSED: {label} cannot be filesystem root")


def _ensure_safe_default_state_parent() -> Path:
    """Validate ~/.local/state ancestors strictly without following symlinks BEFORE creating missing leaves."""
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    _validate_path_no_symlinks(home, label="home directory", must_exist=True, expect_kind="dir", require_owned=True)
    local_dir = home / ".local"
    state_dir = local_dir / "state"
    for d, lbl in ((local_dir, "~/.local"), (state_dir, "~/.local/state")):
        try:
            os.lstat(d)
        except FileNotFoundError:
            os.mkdir(d, 0o700)
        _validate_path_no_symlinks(d, label=lbl, must_exist=True, expect_kind="dir", require_owned=True)
    return state_dir


def _check_not_ephemeral_persistent_path(target_path: Path, *, label: str) -> None:
    """Case-insensitive check rejecting ephemeral directories (and Data/symlink aliases) for preserved reboot paths."""
    candidates = [os.path.normpath(os.fspath(target_path))]
    try:
        candidates.append(os.path.normpath(os.fspath(target_path.resolve())))
    except OSError:
        pass
    try:
        candidates.append(os.path.normpath(os.fspath(target_path.parent.resolve() / target_path.name)))
    except OSError:
        pass
    for cand in candidates:
        low = cand.lower()
        for pref in _EPHEMERAL_PREFIXES_LOWER:
            if low == pref or low.startswith(pref + "/"):
                raise RuntimeError(
                    f"REFUSED: {label} path {target_path} resolves into ephemeral directory "
                    f"({pref}) that may be cleared across reboot; choose a persistent private path such as "
                    f"$HOME/.local/state/..."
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
    rst = os.lstat(root)
    out["."] = ("dir" if stat.S_ISDIR(rst.st_mode) else "other", stat.S_IMODE(rst.st_mode))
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


def _hash_volume_identity(*, vol_uuid: str, container_uuid: str) -> str:
    """One-way opaque hash of (APFSContainerUUID, VolumeUUID) — immune to diskN renumbering across reboot."""
    return hashlib.sha256(f"tendcf-n4-vol-v2\x00{container_uuid}\x00{vol_uuid}".encode("utf-8")).hexdigest()


def _resolve_darwin_backing(path: Path) -> tuple[str, Path]:
    """Resolve real backing device node and mountpoint on Darwin via `/bin/df -P` (handles APFS firmlinks)."""
    df_bin = shutil.which("df") or "/bin/df"
    if not os.path.isfile(df_bin):
        raise RuntimeError("REFUSED: /bin/df unavailable on Darwin")
    res = subprocess.run([df_bin, "-P", os.fspath(path.resolve())], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"REFUSED: df -P failed for {path}: {res.stderr.strip()}")
    lines = [line for line in res.stdout.splitlines() if line.strip()]
    if len(lines) != 2:
        raise RuntimeError(f"REFUSED: unexpected df -P output for {path}: {lines!r}")
    parts = lines[1].split(None, 5)
    if len(parts) != 6 or not parts[0].startswith("/dev/"):
        raise RuntimeError(f"REFUSED: unexpected df -P row for {path}: {lines[1]!r}")
    return parts[0], Path(parts[5])


def _inspect_darwin_apfs_volume(path: Path) -> dict[str, Any]:
    """Inspect a path's real backing APFS volume on Darwin via `df -P`, `diskutil info`, and `diskutil apfs list`."""
    if platform.system() != "Darwin":
        return {
            "is_darwin": False,
            "is_apfs": False,
            "is_internal": False,
            "identity_sha256": None,
            "is_primary_boot_data": False,
            "is_dedicated_anchor": False,
        }
    diskutil_bin = shutil.which("diskutil") or "/usr/sbin/diskutil"
    if not os.path.isfile(diskutil_bin):
        raise RuntimeError("REFUSED: /usr/sbin/diskutil unavailable on Darwin")
    dev_node, mountpoint = _resolve_darwin_backing(path)
    res = subprocess.run([diskutil_bin, "info", "-plist", dev_node], capture_output=True, check=False)
    if res.returncode != 0 or not res.stdout:
        raise RuntimeError(
            f"REFUSED: diskutil info -plist failed for {dev_node} ({mountpoint}): {res.stderr.decode('utf-8', 'replace').strip()}"
        )
    try:
        info = plistlib.loads(res.stdout)
    except Exception as exc:
        raise RuntimeError(f"REFUSED: cannot parse diskutil info plist for {dev_node}: {exc}") from exc
    if not isinstance(info, dict):
        raise RuntimeError(f"REFUSED: unexpected diskutil info plist root for {dev_node}")
    fs_type = str(info.get("FilesystemType") or info.get("FilesystemName") or "").lower()
    is_apfs = fs_type == "apfs" or "apfs" in fs_type
    is_internal = info.get("Internal") is True
    vol_uuid = str(info.get("VolumeUUID") or "")
    dev_id = str(info.get("DeviceIdentifier") or "")
    container = str(info.get("APFSContainerReference") or "")
    actual_mount = os.path.normpath(str(info.get("MountPoint") or ""))
    if actual_mount != os.path.normpath(os.fspath(mountpoint)):
        raise RuntimeError(
            f"REFUSED: df -P mountpoint {mountpoint} disagrees with diskutil info MountPoint {actual_mount!r}"
        )

    roles: list[str] | None = None
    container_uuid = ""
    found_in_apfs_list = False
    if is_apfs and container and vol_uuid:
        apfs_res = subprocess.run([diskutil_bin, "apfs", "list", "-plist", container], capture_output=True, check=False)
        if apfs_res.returncode != 0 or not apfs_res.stdout:
            raise RuntimeError(
                f"REFUSED: diskutil apfs list -plist {container} failed: {apfs_res.stderr.decode('utf-8', 'replace').strip()}"
            )
        try:
            apfs_doc = plistlib.loads(apfs_res.stdout)
        except Exception as exc:
            raise RuntimeError(f"REFUSED: cannot parse diskutil apfs list plist for {container}: {exc}") from exc
        if isinstance(apfs_doc, dict):
            matching_conts = [c for c in apfs_doc.get("Containers", []) if c.get("ContainerReference") == container]
            if len(matching_conts) == 1:
                cont = matching_conts[0]
                cu = cont.get("APFSContainerUUID")
                if isinstance(cu, str) and cu:
                    container_uuid = cu
                for vol in cont.get("Volumes", []):
                    if vol.get("APFSVolumeUUID") == vol_uuid:
                        # macOS diskutil apfs list explicitly emits `"Roles": []` for unroled APFS volumes;
                        # never treat an omitted or non-list Roles field as an empty role list.
                        if "Roles" in vol and isinstance(vol["Roles"], list) and all(isinstance(r, str) for r in vol["Roles"]):
                            roles = list(vol["Roles"])
                            found_in_apfs_list = True
                        else:
                            roles = None
                            found_in_apfs_list = False
                        break

    is_primary_boot_data = bool(
        found_in_apfs_list
        and roles is not None
        and ("Data" in roles)
        and (actual_mount == "/System/Volumes/Data")
    )
    # Dedicated anchor volume must be positively found in APFS inventory with no system/Data role and mounted outside / and /System/Volumes/Data
    is_dedicated_anchor = bool(
        found_in_apfs_list
        and roles == []
        and actual_mount not in ("/", "/System/Volumes/Data")
    )
    has_identity = bool(found_in_apfs_list and vol_uuid and dev_id and container_uuid)
    id_hash = _hash_volume_identity(vol_uuid=vol_uuid, container_uuid=container_uuid) if has_identity else None
    return {
        "is_darwin": True,
        "is_apfs": is_apfs,
        "is_internal": is_internal,
        "found_in_apfs_list": found_in_apfs_list,
        "is_primary_boot_data": is_primary_boot_data,
        "is_dedicated_anchor": is_dedicated_anchor,
        "has_volume_identity": has_identity,
        "identity_sha256": id_hash,
        "_vol_uuid": vol_uuid,
        "_dev_id": dev_id,
        "_container_uuid": container_uuid,
    }


def _check_darwin_volume_hygiene(anchor_dir: Path, *, require_pass: bool) -> dict[str, Any]:
    """Fail-closed check for regular non-symlink `.metadata_never_index` and exact `tmutil isexcluded` on stdout."""
    mountpoint = _resolve_darwin_backing(anchor_dir)[1] if platform.system() == "Darwin" else _find_mountpoint(anchor_dir)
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
    """Verify distinct internal APFS volumes (Data + dedicated anchor) on Darwin without emitting raw UUIDs."""
    state_dev = os.stat(state_parent).st_dev
    anchor_dev = os.stat(anchor_dir).st_dev
    distinct_dev = state_dev != anchor_dev
    if platform.system() != "Darwin":
        return {
            "platform": platform.system(),
            "distinct_st_dev": distinct_dev,
            "physical_apfs_verified": False,
            "state_volume_id_sha256": None,
            "anchor_volume_id_sha256": None,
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
    apfs_ok = (
        st_info["is_apfs"]
        and an_info["is_apfs"]
        and st_info["is_internal"]
        and an_info["is_internal"]
        and st_info["is_primary_boot_data"]
        and an_info["is_dedicated_anchor"]
        and distinct_vol
    )
    if require_pass and not apfs_ok:
        raise RuntimeError(
            "REFUSED: physical N4 requires primary boot Data APFS volume + distinct dedicated unroled INTERNAL APFS anchor volume "
            f"(state apfs={st_info['is_apfs']}/internal={st_info['is_internal']}/primary_boot_data={st_info['is_primary_boot_data']}, "
            f"anchor apfs={an_info['is_apfs']}/internal={an_info['is_internal']}/dedicated_anchor={an_info['is_dedicated_anchor']}, distinct={distinct_vol})"
        )
    hygiene = _check_darwin_volume_hygiene(anchor_dir, require_pass=require_pass)
    return {
        "platform": "Darwin",
        "distinct_st_dev": distinct_dev,
        "physical_apfs_verified": bool(apfs_ok and hygiene["tmutil_excluded"] and hygiene["metadata_never_index_regular"]),
        "state_volume_id_sha256": st_info["identity_sha256"],
        "anchor_volume_id_sha256": an_info["identity_sha256"],
        "volume_hygiene": hygiene,
    }


def select_new_apfs_volume(
    before_list_plist: dict[str, Any],
    after_list_plist: dict[str, Any],
    *,
    expected_container: str,
    expected_name: str,
    expected_mount: str,
    info_by_uuid: dict[str, dict[str, Any]],
) -> tuple[str, str]:
    """Identify the single newly created APFS volume by before/after container UUID diff and verify its identity."""

    def _extract_uuids(plist_doc: dict[str, Any], *, snapshot_label: str) -> set[str]:
        conts = [c for c in plist_doc.get("Containers", []) if c.get("ContainerReference") == expected_container]
        if len(conts) != 1:
            raise RuntimeError(
                f"REFUSED: expected exactly 1 matching container {expected_container} in {snapshot_label} plist, found {len(conts)}"
            )
        vols = conts[0].get("Volumes")
        if not isinstance(vols, list):
            raise RuntimeError(f"REFUSED: malformed Volumes list in {snapshot_label} plist for {expected_container}")
        found: set[str] = set()
        for vol in vols:
            uid = vol.get("APFSVolumeUUID") if isinstance(vol, dict) else None
            if not isinstance(uid, str) or not uid:
                raise RuntimeError(f"REFUSED: volume entry missing APFSVolumeUUID in {snapshot_label} plist")
            found.add(uid)
        return found

    added = _extract_uuids(after_list_plist, snapshot_label="after") - _extract_uuids(
        before_list_plist, snapshot_label="before"
    )
    if len(added) != 1:
        raise RuntimeError(
            f"REFUSED: expected exactly 1 new APFS volume in {expected_container}, found {len(added)}"
        )
    new_uuid = next(iter(added))
    info = info_by_uuid.get(new_uuid)
    if not isinstance(info, dict):
        raise RuntimeError(f"REFUSED: missing diskutil info for newly created volume {new_uuid}")
    if info.get("VolumeUUID") != new_uuid:
        raise RuntimeError(
            f"REFUSED: diskutil info VolumeUUID mismatch ({info.get('VolumeUUID')!r} != {new_uuid!r})"
        )
    if info.get("APFSContainerReference") != expected_container:
        raise RuntimeError("REFUSED: newly created volume belongs to an unexpected APFS container")
    if info.get("Internal") is not True:
        raise RuntimeError("REFUSED: newly created volume is not an internal disk")
    if "apfs" not in str(info.get("FilesystemType") or "").lower():
        raise RuntimeError("REFUSED: newly created volume is not APFS")
    if info.get("VolumeName") != expected_name:
        raise RuntimeError(f"REFUSED: newly created volume name mismatch ({info.get('VolumeName')!r} != {expected_name!r})")
    actual_mount = os.path.normpath(str(info.get("MountPoint") or ""))
    if actual_mount != os.path.normpath(expected_mount):
        raise RuntimeError(f"REFUSED: newly created volume mounted at {actual_mount!r}, expected {expected_mount!r}")
    return new_uuid, actual_mount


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
        raise ValueError(f"--reserve ({reserve}) must not exceed --quota ({quota}) per diskutil(8) decimal SIZES")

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
    q_name = shlex.quote(volume_name)
    q_owner = shlex.quote(f"{owner_user}:staff")

    # Fail-closed shell snippet: refuse occupied mount path, snapshot container UUIDs before
    # creation, add volume, verify the exact single newly added APFS volume UUID + container +
    # Internal + VolumeName + MountPoint before any subsequent sudo action, and use `tmutil -v`.
    commands = [
        "set -euo pipefail",
        f"test ! -e {q_mount}",
        f"BEFORE_PLIST=$(/usr/sbin/diskutil apfs list -plist {q_container})",
        shlex.join(add_cmd),
        f"AFTER_PLIST=$(/usr/sbin/diskutil apfs list -plist {q_container})",
        (
            'ACTUAL_MOUNT=$(BEFORE_PLIST="$BEFORE_PLIST" AFTER_PLIST="$AFTER_PLIST" python3 -I -S -c \'import os, plistlib, subprocess, sys; '
            "b=plistlib.loads(os.environ[\"BEFORE_PLIST\"].encode()); "
            "a=plistlib.loads(os.environ[\"AFTER_PLIST\"].encode()); "
            "cs=lambda p: [c for c in p.get(\"Containers\",[]) if c.get(\"ContainerReference\")==sys.argv[1]]; "
            "bc,ac=cs(b),cs(a); assert len(bc)==1 and len(ac)==1, (len(bc),len(ac)); "
            "bv,av=bc[0].get(\"Volumes\"),ac[0].get(\"Volumes\"); "
            "assert isinstance(bv,list) and isinstance(av,list); "
            "bu=[v.get(\"APFSVolumeUUID\") if isinstance(v,dict) else None for v in bv]; "
            "au=[v.get(\"APFSVolumeUUID\") if isinstance(v,dict) else None for v in av]; "
            "assert all(isinstance(x,str) and x for x in bu+au); "
            "added=set(au)-set(bu); assert len(added)==1, added; uid=next(iter(added)); "
            "d=plistlib.loads(subprocess.check_output([\"/usr/sbin/diskutil\",\"info\",\"-plist\",uid])); "
            "assert d.get(\"VolumeUUID\")==uid and d.get(\"APFSContainerReference\")==sys.argv[1] and d.get(\"Internal\") is True and "
            "\"apfs\" in str(d.get(\"FilesystemType\",\"\")).lower() and d.get(\"VolumeName\")==sys.argv[2] and "
            "os.path.normpath(d.get(\"MountPoint\",\"\"))==os.path.normpath(sys.argv[3]), d; "
            f"print(d[\"MountPoint\"])' {q_container} {q_name} {q_mount})"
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


def _drill_policy_tar() -> bytes:
    return _build_tar({"promises.cf": (0o644, b"# n4 drill policy\n")}, prefix="policy/")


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
        raise RuntimeError(
            f"{label}: apply-user did not achieve complete reconvergence "
            f"(status={rep.get('status') if isinstance(rep, dict) else rep!r})"
        )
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

    checked_anchor_dir, _ = _validate_path_no_symlinks(
        anchor_dir, label="--anchor-dir", must_exist=True, expect_kind="dir", require_owned=True, require_private=True
    )
    if state_parent is None:
        checked_state_parent = _ensure_safe_default_state_parent()
    else:
        checked_state_parent, _ = _validate_path_no_symlinks(
            state_parent, label="--state-parent", must_exist=True, expect_kind="dir", require_owned=True, require_private=False
        )
    if keep_for_reboot is not None:
        if not allow_same_fs_for_hermetic_test or platform.system() == "Darwin":
            _check_not_ephemeral_persistent_path(keep_for_reboot, label="--keep-for-reboot manifest")
            _check_not_ephemeral_persistent_path(checked_state_parent, label="--state-parent")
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
    pre_boot_id = _get_boot_session_id()

    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    work_state_root = Path(tempfile.mkdtemp(prefix=f"tendcf-n4-state-{run_id}-", dir=checked_state_parent))
    os.chmod(work_state_root, 0o700)
    work_anchor_sub: Path | None = None

    manifest_published = False
    checks: list[dict[str, Any]] = []
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    host_seed = _DRILL_HOST_SEED
    owner_seed = _DRILL_OWNER_SEED
    host_key = "ed25519:" + signer.public_key_from_seed(host_seed).hex()
    owner_key = "ed25519:" + signer.public_key_from_seed(owner_seed).hex()
    confirmed_domains = ("device-trust", "dotfiles")

    try:
        work_anchor_sub = Path(tempfile.mkdtemp(prefix=f"tendcf-n4-anchor-{run_id}-", dir=checked_anchor_dir))
        os.chmod(work_anchor_sub, 0o700)

        state_dir = work_state_root / "state"
        home_dir = work_state_root / "home"
        home_dir.mkdir(mode=0o700)
        dest_file = home_dir / "n4-sample.txt"
        anchor_file = work_anchor_sub / "rollback-anchor.json"
        kr = _make_tuf_keyring(signer, tuf, now)
        policy_tar = _drill_policy_tar()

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

        with _clean_anchor_env(dv, allow_sim_env=None):
            # Drill 2: N1 pinned bootstrap + Release 1 commit + complete reconvergence
            dv.init_device_state(
                state_dir,
                bootstrap_root_bytes=kr["root_v1"],
                host_id=_DRILL_HOST_ID,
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
                content=_REL1_BYTES,
                user=cur_user,
                group=cur_group,
            )
            _write_v11_release(
                rel1_dir, tuf=tuf, kr=kr, now=now, version=1, host_id=_DRILL_HOST_ID,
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
                dv, state_dir, dest_file, _REL1_BYTES, now=now, sim_kw=sim_kw, label="Drill 2 rel1"
            )
            doc1 = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc1["status"], doc1["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 2 doctor not clean after rel1: {doc1}")
            if not anchor_file.is_file():
                raise RuntimeError("Drill 2 rollback anchor witness not written on B1 volume")
            checks.append({"drill": "2_n1_pinned_bootstrap_and_commit", "status": "pass", "doctor": doc1["status"]})

            rel2_dir = work_state_root / "rel2"
            g2, b2 = _make_goal(
                host_key=host_key,
                owner_key=owner_key,
                policy_tar_bytes=policy_tar,
                dest_path=dest_file,
                content=_REL2_BYTES,
                user=cur_user,
                group=cur_group,
            )
            _write_v11_release(
                rel2_dir, tuf=tuf, kr=kr, now=now, version=2, host_id=_DRILL_HOST_ID,
                policy_tar_bytes=policy_tar, goal_doc=g2, blobs=b2,
            )

            rel3_dir = work_state_root / "rel3"
            g3, b3 = _make_goal(
                host_key=host_key,
                owner_key=owner_key,
                policy_tar_bytes=policy_tar,
                dest_path=dest_file,
                content=_REL3_BYTES,
                user=cur_user,
                group=cur_group,
            )
            _write_v11_release(
                rel3_dir, tuf=tuf, kr=kr, now=now, version=3, host_id=_DRILL_HOST_ID,
                policy_tar_bytes=policy_tar, goal_doc=g3, blobs=b3,
            )

            # Drill 3: Modeled disappeared/unmounted B1 volume -> integrity BEFORE state lock or ANY write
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
                            if {k: _snapshot_tree(v) for k, v in watched.items()} != before_snaps:
                                raise RuntimeError(f"Drill 3 {fn_name} refusal mutated protected directories!")
                        doc_vanished = dv.doctor_device_state(state_dir, now=now)
                finally:
                    dv._acquire_state_lock = orig_lock

                if (doc_vanished["status"], doc_vanished["halt_status"]) != ("findings", "integrity"):
                    raise RuntimeError(f"Drill 3 doctor did not report integrity: {doc_vanished}")
                if "rollback_anchor_same_domain" not in [f["code"] for f in doc_vanished.get("findings", [])]:
                    raise RuntimeError(f"Drill 3 doctor missing rollback_anchor_same_domain finding: {doc_vanished}")
                if {k: _snapshot_tree(v) for k, v in watched.items()} != before_snaps:
                    raise RuntimeError("Drill 3 doctor mutated protected directories!")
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
                if {k: _snapshot_tree(v) for k, v in watched.items()} != before_snaps:
                    raise RuntimeError("Drill 3 (hermetic) apply-user mutated protected directories!")
                doc_vanished = dv.doctor_device_state(state_dir, now=now, **sim_kw)
                if (doc_vanished["status"], doc_vanished["halt_status"]) != ("findings", "integrity"):
                    raise RuntimeError(f"Drill 3 (hermetic) doctor did not report integrity: {doc_vanished}")
                if {k: _snapshot_tree(v) for k, v in watched.items()} != before_snaps:
                    raise RuntimeError("Drill 3 (hermetic) doctor mutated protected directories!")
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
                dv, state_dir, dest_file, _REL2_BYTES, now=now, sim_kw=sim_kw, label="Drill 4 rel2"
            )

            rel2_backup = work_state_root / "state-backup-rel2"
            shutil.copytree(state_dir, rel2_backup, symlinks=True)
            os.chmod(rel2_backup, 0o700)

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

            # Drill 5: Non-empty replay refusals, orphaned temp tolerance, corrupt witness, owner recovery
            prop3 = dv.propose_release(state_dir, release_source=rel3_dir, now=now, **sim_kw)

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

            stray_tmp = work_anchor_sub / ".rollback-anchor.json.tmp.interrupted"
            stray_tmp.write_bytes(b'{"partial":')
            os.chmod(stray_tmp, 0o600)
            doc_tmp = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_tmp["status"], doc_tmp["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 5 stray temp file broke healthy anchor: {doc_tmp}")
            stray_tmp.unlink()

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
                dv, state_dir, dest_file, _REL2_BYTES, now=now, sim_kw=sim_kw, label="Drill 5 post-recovery"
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
            manifest: dict[str, Any] = {
                "schema_version": _MANIFEST_SCHEMA_VERSION,
                "run_id": run_id,
                "created_at": tuf.format_utc_timestamp(now),
                "pre_boot_id": pre_boot_id,
                "platform": platform.system(),
                "simulated_same_fs": allow_same_fs_for_hermetic_test,
                "physical_apfs_verified": vol_check["physical_apfs_verified"],
                "state_volume_id_sha256": vol_check["state_volume_id_sha256"],
                "anchor_volume_id_sha256": vol_check["anchor_volume_id_sha256"],
                "host_key": host_key,
                "owner_key": owner_key,
                "work_state_root": os.fspath(work_state_root),
                "work_anchor_sub": os.fspath(work_anchor_sub),
                "witness_sha256": hashlib.sha256(anchor_file.read_bytes()).hexdigest(),
            }
            _write_exclusive_private_json(keep_for_reboot, tuf.jcs_bytes(manifest), label="--keep-for-reboot manifest")
            manifest_written = os.fspath(keep_for_reboot)
            manifest_published = True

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
        if not manifest_published:
            shutil.rmtree(work_state_root, ignore_errors=False)
            if work_anchor_sub is not None:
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
        "state_volume_id_sha256",
        "anchor_volume_id_sha256",
        "host_key",
        "owner_key",
        "work_state_root",
        "work_anchor_sub",
        "witness_sha256",
    }
    if set(manifest.keys()) != expected_keys:
        raise RuntimeError("REFUSED: manifest keys do not match schema_version 2")
    sv = manifest["schema_version"]
    if type(sv) is not int or sv != _MANIFEST_SCHEMA_VERSION:
        raise RuntimeError(f"REFUSED: unsupported manifest schema_version {sv!r}")
    for bk in ("simulated_same_fs", "physical_apfs_verified"):
        if type(manifest[bk]) is not bool:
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
    ):
        v = manifest[sk]
        if not isinstance(v, str) or not v:
            raise RuntimeError(f"REFUSED: manifest.{sk} must be a non-empty string")
    if not isinstance(manifest["witness_sha256"], str) or not _SHA256_HEX_RE.fullmatch(manifest["witness_sha256"]):
        raise RuntimeError("REFUSED: manifest.witness_sha256 must be 64 lowercase hex chars")
    for vk in ("state_volume_id_sha256", "anchor_volume_id_sha256"):
        vv = manifest[vk]
        if vv is not None and (not isinstance(vv, str) or not _SHA256_HEX_RE.fullmatch(vv)):
            raise RuntimeError(f"REFUSED: manifest.{vk} must be null or 64 lowercase hex chars")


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
        if type(val) is not type(exp) or val != exp:
            raise RuntimeError(f"REFUSED: {expected_role} marker mismatch on '{field}' (refusing unrelated directory)")
    return dir_st


def _verify_drill_state_confinement(
    *,
    signer: Any,
    tuf: Any,
    dv: Any,
    state_dir: Path,
    dest_file: Path,
    anchor_file: Path,
    manifest: dict[str, Any],
    sim: bool,
) -> None:
    """Prove state_dir holds ONLY the exact drill config, gen-pinned Release 2 goal, and zero ledger/claim rows."""
    expected_host_key = "ed25519:" + signer.public_key_from_seed(_DRILL_HOST_SEED).hex()
    expected_owner_key = "ed25519:" + signer.public_key_from_seed(_DRILL_OWNER_SEED).hex()
    if manifest["host_key"] != expected_host_key:
        raise RuntimeError("REFUSED: manifest.host_key does not match independently derived drill host key")
    if manifest["owner_key"] != expected_owner_key:
        raise RuntimeError("REFUSED: manifest.owner_key does not match independently derived drill owner key")

    cfg_doc = _read_private_json_file(state_dir / "device-config.json", label="drill device-config.json")
    expected_cfg: dict[str, Any] = {
        "schema_version": 1,
        "host_id": _DRILL_HOST_ID,
        "host_key": expected_host_key,
        "max_schema_version": 11,
        "created_at": manifest["created_at"],
        "expected_supervisor": "launchd",
        "bootstrap_owner_keys": [expected_owner_key],
        "rollback_anchor_path": os.fspath(anchor_file),
        "disallow_standing_grants": True,
        "require_briefing_sha256": True,
        "require_complete_display": True,
    }
    if not sim:
        expected_cfg["disallow_simulated_anchor"] = True
    if tuf.jcs_bytes(cfg_doc) != tuf.jcs_bytes(expected_cfg):
        raise RuntimeError(
            "REFUSED: device-config.json does not match exact expected drill configuration "
            "(extra optional roots/allowlists or modified pin/supervisor refused)"
        )

    # Validate `current` symlink target strictly inside `state_dir/gen/<gen_name>` (matching validator _resolve_current_gen_name)
    try:
        gen_name = dv._resolve_current_gen_name(state_dir)
    except dv.DeviceValidateError as exc:
        raise RuntimeError(f"REFUSED: invalid state_dir/current symlink: {exc}") from exc
    if not gen_name:
        raise RuntimeError("REFUSED: state_dir/current symlink missing in drill state_dir")
    gen_dir = state_dir / "gen" / gen_name
    _validate_path_no_symlinks(
        gen_dir, label="committed generation dir", must_exist=True, expect_kind="dir", require_owned=True, require_private=True
    )
    cur_goal_path = gen_dir / "goal.json"
    _validate_path_no_symlinks(
        cur_goal_path, label="committed gen/goal.json", must_exist=True, expect_kind="file", require_owned=True, require_private=False
    )

    # Recompute exact Release 2 goal independently and compare canonical JCS bytes
    cur_user = pwd.getpwuid(os.geteuid()).pw_name
    cur_group = grp.getgrgid(os.getegid()).gr_name
    expected_goal, _ = _make_goal(
        host_key=expected_host_key,
        owner_key=expected_owner_key,
        policy_tar_bytes=_drill_policy_tar(),
        dest_path=dest_file,
        content=_REL2_BYTES,
        user=cur_user,
        group=cur_group,
    )
    gfd = os.open(cur_goal_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        gst = os.fstat(gfd)
        if not stat.S_ISREG(gst.st_mode) or gst.st_uid != os.geteuid() or gst.st_size > _MAX_JSON_FILE_BYTES:
            raise RuntimeError("REFUSED: committed gen/goal.json failed fstat regular/owner/size check")
        actual_goal = json.loads(os.read(gfd, _MAX_JSON_FILE_BYTES + 1).decode("utf-8"))
    finally:
        os.close(gfd)
    if tuf.jcs_bytes(actual_goal) != tuf.jcs_bytes(expected_goal):
        raise RuntimeError("REFUSED: committed current/goal.json does not match exact Release 2 drill goal")

    # Refuse any managed-links ledger rows or pending claims (or unreadable ledger/claims) via Stage 4 dirfd parser
    s4 = dv._get_v11_stage4()
    try:
        ledger_rows = s4.read_managed_links_ledger(state_dir)
    except (s4.V11Stage4Error, OSError) as exc:
        raise RuntimeError(f"REFUSED: unreadable managed-links ledger in drill state_dir: {exc}") from exc
    if ledger_rows:
        raise RuntimeError(
            f"REFUSED: unexpected managed-links ledger rows in drill state_dir: {[r.dest_path for r in ledger_rows]}"
        )
    try:
        claims, unreadable_claims = s4.inspect_pending_claims_readonly(state_dir)
    except (s4.V11Stage4Error, OSError, RecursionError) as exc:
        raise RuntimeError(f"REFUSED: unreadable pending claims in drill state_dir: {exc}") from exc
    if unreadable_claims or claims:
        raise RuntimeError(
            f"REFUSED: unexpected pending claims in drill state_dir (claims={len(claims)}, unreadable={len(unreadable_claims)})"
        )


def verify_post_reboot(manifest_path: Path, *, cleanup: bool = False) -> dict[str, Any]:
    if os.geteuid() == 0:
        raise RuntimeError("REFUSED: verify-post-reboot must run unprivileged")
    signer, tuf, _ae, dv = _load_validator_stack()

    # 1. Strictly validate manifest file (private owned regular file, zero symlink traversal, exact schema)
    manifest = _read_private_json_file(manifest_path, label="--manifest")
    _validate_manifest_schema(manifest)
    if manifest["platform"] != platform.system():
        raise RuntimeError(
            f"REFUSED: manifest platform {manifest['platform']!r} does not match current OS {platform.system()!r}"
        )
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

    # 3. Verify EXACT drill config, gen-pinned Release 2 goal, and empty ledger/claims BEFORE calling doctor or apply-user
    _verify_drill_state_confinement(
        signer=signer,
        tuf=tuf,
        dv=dv,
        state_dir=state_dir,
        dest_file=dest_file,
        anchor_file=anchor_file,
        manifest=manifest,
        sim=sim,
    )

    # 4. Require changed boot session UUID BEFORE any actuation, pass, or cleanup (preserves fixture on premature run)
    post_boot_id = _get_boot_session_id()
    reboot_verified = post_boot_id != manifest["pre_boot_id"]
    if not reboot_verified:
        raise RuntimeError(
            "REFUSED: OS boot session UUID has not changed yet; "
            "fixture preserved so you can reboot and re-run verify-post-reboot"
        )

    # 5. Verify distinct device/APFS, identical stable volume identities across boot, Darwin hygiene, and witness digest
    cur_state_dev = os.stat(state_dir).st_dev
    cur_anchor_dev = os.stat(anchor_file).st_dev
    if not sim and cur_state_dev == cur_anchor_dev:
        raise RuntimeError("REFUSED: state_dir and anchor_file share st_dev after reboot!")
    vol_check = _verify_physical_apfs_pair(work_state_root, work_anchor_sub, require_pass=(not sim))

    require_apfs_identity = ((not sim) and platform.system() == "Darwin") or bool(manifest["physical_apfs_verified"])
    if require_apfs_identity:
        if not manifest["physical_apfs_verified"]:
            raise RuntimeError("REFUSED: Darwin non-simulated manifest lacks pre-reboot physical_apfs_verified=true")
        if not manifest["state_volume_id_sha256"] or not manifest["anchor_volume_id_sha256"]:
            raise RuntimeError("REFUSED: manifest missing required state/anchor volume identity hashes")
        if not vol_check["physical_apfs_verified"]:
            raise RuntimeError("REFUSED: post-reboot APFS/hygiene check failed after pre-reboot APFS pass")
        if vol_check["state_volume_id_sha256"] != manifest["state_volume_id_sha256"]:
            raise RuntimeError("REFUSED: state volume identity changed across reboot")
        if vol_check["anchor_volume_id_sha256"] != manifest["anchor_volume_id_sha256"]:
            raise RuntimeError("REFUSED: anchor volume identity changed across reboot (different volume at same mount)")

    cur_sha = hashlib.sha256(anchor_file.read_bytes()).hexdigest()
    if cur_sha != manifest["witness_sha256"]:
        raise RuntimeError("REFUSED: anchor witness digest changed across reboot!")

    # 6. Re-verify doctor clean and complete apply-user reconvergence (NO TENDCF_ALLOW_SIMULATED_ANCHOR opt-in!)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    with _clean_anchor_env(dv, allow_sim_env=None):
        doc = dv.doctor_device_state(state_dir, now=now, **sim_kw)
        if (doc["status"], doc["halt_status"]) != ("ok", None):
            raise RuntimeError(f"REFUSED: post-reboot doctor not clean: {doc}")
        _apply_and_verify_complete(
            dv, state_dir, dest_file, _REL2_BYTES, now=now, sim_kw=sim_kw, label="post-reboot"
        )
        doc2 = dv.doctor_device_state(state_dir, now=now, **sim_kw)
        if (doc2["status"], doc2["halt_status"]) != ("ok", None):
            raise RuntimeError(f"REFUSED: post-reboot doctor not clean after apply-user: {doc2}")

    # 7. Cleanup ONLY the identity-verified drill directories and report any error (never ignore_errors=True)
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
        and manifest["physical_apfs_verified"]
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
