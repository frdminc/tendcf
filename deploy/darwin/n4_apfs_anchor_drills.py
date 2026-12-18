#!/usr/bin/env python3
"""N4 (Ruling B Option B1) second-APFS-volume setup planner and drill suite.

Implements the physical second-APFS-volume rollback-anchor verification required by:
  - docs/architecture/master-implementation-plan-2026-12-10.md (§3.1 row N4)
  - docs/architecture/architecture-DEFINITIVE-v3.md (§12 Ruling B Option B1 erratum)
  - docs/spikes/2026-12-10-ruling-a-b-custody-anchor.md (§3)

Subcommands:
  plan-volume       Print the exact one-time admin `diskutil apfs addVolume` +
                    `tmutil addexclusion` + `.metadata_never_index` commands for
                    operator review (read-only; zero mutations; zero embedded UUIDs).
  run               Run the unprivileged N4 drill suite against an isolated drill
                    directory on the dedicated second APFS volume and an isolated
                    state directory on the Data volume (zero daily-driver state touched).
  verify-post-reboot
                    Verify a preserved `--keep-for-reboot` drill manifest after a
                    real macOS reboot (distinct st_dev, intact witness digest,
                    read-only `doctor` clean, and `apply-user` reconvergence).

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
_SIZE_RE = re.compile(r"^[1-9][0-9]*[kKmMgGtT]$")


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


def _check_darwin_volume_hygiene(anchor_dir: Path) -> dict[str, Any]:
    mountpoint = _find_mountpoint(anchor_dir)
    info: dict[str, Any] = {
        "mountpoint": os.fspath(mountpoint),
        "metadata_never_index_present": (mountpoint / ".metadata_never_index").exists(),
        "tmutil_excluded": None,
        "tmutil_output": None,
    }
    if platform.system() == "Darwin" and shutil.which("tmutil"):
        res = subprocess.run(
            ["/usr/bin/tmutil", "isexcluded", os.fspath(mountpoint)],
            capture_output=True,
            text=True,
            check=False,
        )
        out = (res.stdout + res.stderr).strip()
        info["tmutil_output"] = out
        info["tmutil_excluded"] = "[Excluded]" in out
    return info


def build_volume_plan(
    *,
    container: str,
    volume_name: str,
    owner_user: str,
    quota: str | None = None,
    reserve: str | None = None,
) -> dict[str, Any]:
    if not _CONTAINER_RE.match(container):
        raise ValueError(f"invalid APFS container '{container}' (expected diskN, e.g. disk3)")
    if not _VOLNAME_RE.match(volume_name):
        raise ValueError(f"invalid APFS volume name '{volume_name}'")
    if not _USER_RE.match(owner_user):
        raise ValueError(f"invalid owner user '{owner_user}'")
    if quota is not None and not _SIZE_RE.match(quota):
        raise ValueError(f"invalid --quota '{quota}' (expected e.g. 256m or 1g)")
    if reserve is not None and not _SIZE_RE.match(reserve):
        raise ValueError(f"invalid --reserve '{reserve}' (expected e.g. 16m)")

    mount = f"/Volumes/{volume_name}"
    anchor_dir = f"{mount}/tendcf-anchor"
    add_cmd = ["sudo", "/usr/sbin/diskutil", "apfs", "addVolume", container, "APFS", volume_name]
    if reserve is not None:
        add_cmd += ["-reserve", reserve]
    if quota is not None:
        add_cmd += ["-quota", quota]

    commands = [
        shlex.join(add_cmd),
        shlex.join(["sudo", "/usr/bin/tmutil", "addexclusion", "-p", mount]),
        shlex.join(["sudo", "/usr/bin/touch", f"{mount}/.metadata_never_index"]),
        shlex.join(["sudo", "/bin/mkdir", "-p", anchor_dir]),
        shlex.join(["sudo", "/usr/sbin/chown", f"{owner_user}:staff", anchor_dir]),
        shlex.join(["sudo", "/bin/chmod", "0700", anchor_dir]),
    ]
    verify_commands = [
        f"stat -f '%d %Su %Mp%Lp %N' \"$HOME/.local\" {shlex.quote(anchor_dir)}",
        shlex.join(["/usr/bin/tmutil", "isexcluded", mount]),
        shlex.join(["/bin/ls", "-la", mount]),
    ]
    drill_command = shlex.join(
        [
            "python3",
            "-I",
            "-S",
            "deploy/darwin/n4_apfs_anchor_drills.py",
            "run",
            "--anchor-dir",
            anchor_dir,
            "--keep-for-reboot",
            "/tmp/tendcf-n4-reboot-manifest.json",
        ]
    )
    cleanup_command = shlex.join(["sudo", "/usr/sbin/diskutil", "apfs", "deleteVolume", mount])
    return {
        "container": container,
        "volume_name": volume_name,
        "mountpoint": mount,
        "anchor_dir": anchor_dir,
        "owner_user": owner_user,
        "bootstrap_commands": commands,
        "verify_commands": verify_commands,
        "drill_command": drill_command,
        "cleanup_command": cleanup_command,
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
        "meta": {"targets.json": {"version": version, "hashes": {"sha256": hashlib.sha256(targets_bytes).hexdigest()}, "length": len(targets_bytes)}},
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


def run_n4_drills(
    *,
    anchor_dir: Path,
    state_parent: Path | None = None,
    keep_for_reboot: Path | None = None,
    allow_same_fs_for_hermetic_test: bool = False,
) -> dict[str, Any]:
    if os.geteuid() == 0:
        raise RuntimeError("REFUSED: N4 drills must run as an unprivileged user (Ruling B runtime is 100% unprivileged)")
    if not anchor_dir.is_dir():
        raise RuntimeError(f"REFUSED: --anchor-dir does not exist or is not a directory: {anchor_dir}")

    signer, tuf, ae, dv = _load_validator_stack()
    cur_uid = os.geteuid()
    cur_gid = os.getegid()
    cur_user = pwd.getpwuid(cur_uid).pw_name
    cur_group = grp.getgrgid(cur_gid).gr_name

    if state_parent is None:
        default_parent = Path.home() / ".local" / "state"
        default_parent.mkdir(parents=True, exist_ok=True)
        state_parent = default_parent
    if not state_parent.is_dir():
        raise RuntimeError(f"REFUSED: --state-parent does not exist or is not a directory: {state_parent}")

    state_dev = os.stat(state_parent).st_dev
    anchor_dev = os.stat(anchor_dir).st_dev
    distinct_dev = state_dev != anchor_dev
    if not distinct_dev and not allow_same_fs_for_hermetic_test:
        raise RuntimeError(
            f"REFUSED: --anchor-dir ({anchor_dir}, st_dev={anchor_dev}) shares filesystem with "
            f"--state-parent ({state_parent}, st_dev={state_dev}); N4 requires a distinct second APFS volume"
        )

    hygiene = _check_darwin_volume_hygiene(anchor_dir)
    if platform.system() == "Darwin" and not allow_same_fs_for_hermetic_test:
        if hygiene["tmutil_excluded"] is False:
            raise RuntimeError(f"REFUSED: anchor volume {hygiene['mountpoint']} is NOT excluded from Time Machine (tmutil)")
        if not hygiene["metadata_never_index_present"]:
            raise RuntimeError(f"REFUSED: {hygiene['mountpoint']}/.metadata_never_index is missing")

    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    work_state_root = Path(tempfile.mkdtemp(prefix=f"tendcf-n4-state-{run_id}-", dir=state_parent))
    os.chmod(work_state_root, 0o700)
    work_anchor_sub = Path(tempfile.mkdtemp(prefix=f"tendcf-n4-anchor-{run_id}-", dir=anchor_dir))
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
        home_dir.mkdir(mode=0o755)
        dest_file = home_dir / "n4-sample.txt"
        anchor_file = work_anchor_sub / "rollback-anchor.json"
        kr = _make_tuf_keyring(signer, tuf, now)
        policy_tar = _build_tar({"promises.cf": (0o644, b"# n4 drill policy\n")}, prefix="policy/")

        # Drill 1: distinct st_dev & Darwin volume hygiene
        checks.append(
            {
                "drill": "1_distinct_st_dev_and_exclusions",
                "status": "pass",
                "state_st_dev": state_dev,
                "anchor_st_dev": anchor_dev,
                "distinct_st_dev": distinct_dev,
                "volume_hygiene": hygiene,
            }
        )

        sim_kw = {"allow_same_fs_anchor": True} if allow_same_fs_for_hermetic_test else {}
        pin_flags = {
            "disallow_simulated_anchor": not allow_same_fs_for_hermetic_test,
            "disallow_standing_grants": True,
            "require_briefing_sha256": True,
            "require_complete_display": True,
        }

        with _clean_anchor_env(dv, allow_sim_env="1"):
            # Drill 2: N1 pinned bootstrap + Release 1 commit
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
            dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
            doc1 = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc1["status"], doc1["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 2 doctor not clean after rel1: {doc1}")
            if not anchor_file.is_file():
                raise RuntimeError("Drill 2 rollback anchor witness not written on B1 volume")
            checks.append({"drill": "2_n1_pinned_bootstrap_and_commit", "status": "pass", "doctor": doc1["status"]})

            # Prepare Release 2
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

            # Drill 3: Disappeared / unmounted B1 volume -> integrity BEFORE any write (even with TENDCF_ALLOW_SIMULATED_ANCHOR=1)
            cfg_path = state_dir / "device-config.json"
            saved_cfg_bytes = cfg_path.read_bytes()
            if not allow_same_fs_for_hermetic_test:
                vanished_dir = work_state_root / "vanished-b1-mount"
                vanished_dir.mkdir(mode=0o700)
                cfg_doc = json.loads(saved_cfg_bytes)
                cfg_doc["rollback_anchor_path"] = os.fspath(vanished_dir / "rollback-anchor.json")
                tuf.atomic_write_bytes(cfg_path, tuf.jcs_bytes(cfg_doc), mode=0o600)
                before_snap = _snapshot_tree(state_dir)
                for fn_name, call in (
                    ("propose", lambda: dv.propose_release(state_dir, release_source=rel2_dir, now=now)),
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
                if (doc_vanished["status"], doc_vanished["halt_status"]) != ("findings", "integrity"):
                    raise RuntimeError(f"Drill 3 doctor did not report integrity: {doc_vanished}")
                if _snapshot_tree(state_dir) != before_snap:
                    raise RuntimeError("Drill 3 vanished-volume refusal mutated state_dir!")
                tuf.atomic_write_bytes(cfg_path, saved_cfg_bytes, mode=0o600)
                checks.append({"drill": "3_disappeared_volume_zero_write_integrity", "status": "pass", "code": "rollback_anchor_same_domain"})
            else:
                # Hermetic same-fs fallback: verify missing anchor directory halts as integrity with zero writes
                missing_anchor = work_state_root / "missing-b1-dir" / "rollback-anchor.json"
                cfg_doc = json.loads(saved_cfg_bytes)
                cfg_doc["rollback_anchor_path"] = os.fspath(missing_anchor)
                tuf.atomic_write_bytes(cfg_path, tuf.jcs_bytes(cfg_doc), mode=0o600)
                before_snap = _snapshot_tree(state_dir)
                try:
                    dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
                except dv.DeviceValidateError:
                    pass
                else:
                    raise RuntimeError("Drill 3 (hermetic) unexpectedly succeeded on missing anchor")
                doc_vanished = dv.doctor_device_state(state_dir, now=now, **sim_kw)
                if (doc_vanished["status"], doc_vanished["halt_status"]) != ("findings", "integrity"):
                    raise RuntimeError(f"Drill 3 (hermetic) doctor did not report integrity: {doc_vanished}")
                if _snapshot_tree(state_dir) != before_snap:
                    raise RuntimeError("Drill 3 (hermetic) mutated state_dir!")
                tuf.atomic_write_bytes(cfg_path, saved_cfg_bytes, mode=0o600)
                checks.append({"drill": "3_disappeared_volume_zero_write_integrity", "status": "pass", "hermetic": True})

            # Drill 4: Stale witness after primary Data-volume restore (rollback detection)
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
            dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
            if dest_file.read_bytes() != b"n4-release-2\n":
                raise RuntimeError("Drill 4 rel2 did not converge dest_file")

            rel2_backup = work_state_root / "state-backup-rel2"
            shutil.copytree(state_dir, rel2_backup, symlinks=True)
            os.chmod(rel2_backup, 0o700)

            # Simulate Data-volume snapshot rollback: restore rel1 state while B1 anchor stays at rel2!
            shutil.rmtree(state_dir)
            shutil.copytree(rel1_backup, state_dir, symlinks=True)
            os.chmod(state_dir, 0o700)

            doc_stale = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_stale["status"], doc_stale["halt_status"]) != ("findings", "integrity"):
                raise RuntimeError(f"Drill 4 stale primary restore did not halt as integrity: {doc_stale}")
            try:
                dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
            except dv.DeviceValidateError as exc:
                stale_code = exc.code
            else:
                raise RuntimeError("Drill 4 apply-user unexpectedly succeeded after primary rollback!")

            # Restore genuine rel2 state_dir
            shutil.rmtree(state_dir)
            shutil.copytree(rel2_backup, state_dir, symlinks=True)
            os.chmod(state_dir, 0o700)
            doc_restored = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_restored["status"], doc_restored["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 4 doctor not clean after restoring rel2: {doc_restored}")
            checks.append({"drill": "4_stale_witness_after_primary_restore", "status": "pass", "refusal_code": stale_code})

            # Drill 5: Replay refusal + interrupted/corrupt anchor write detection + owner recovery
            try:
                dv.accept_release(state_dir, release_source=rel2_dir, record_bytes=rec2, now=now, **sim_kw)
            except dv.DeviceValidateError as exc:
                replay_code = exc.code
            else:
                raise RuntimeError("Drill 5 replayed approval_seq=2 record unexpectedly succeeded!")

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
            dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
            doc_post_recov = dv.doctor_device_state(state_dir, now=now, **sim_kw)
            if (doc_post_recov["status"], doc_post_recov["halt_status"]) != ("ok", None):
                raise RuntimeError(f"Drill 5 doctor not clean after recovery: {doc_post_recov}")
            checks.append(
                {
                    "drill": "5_replay_interrupted_write_and_recovery",
                    "status": "pass",
                    "replay_code": replay_code,
                    "recovery_epoch": recov_out["recovery_epoch"],
                }
            )

        manifest_written: str | None = None
        if keep_for_reboot is not None:
            manifest = {
                "schema_version": 1,
                "run_id": run_id,
                "created_at": tuf.format_utc_timestamp(now),
                "simulated_same_fs": allow_same_fs_for_hermetic_test,
                "work_state_root": os.fspath(work_state_root),
                "work_anchor_sub": os.fspath(work_anchor_sub),
                "state_dir": os.fspath(state_dir),
                "anchor_file": os.fspath(anchor_file),
                "dest_file": os.fspath(dest_file),
                "state_st_dev": os.stat(state_dir).st_dev,
                "anchor_st_dev": os.stat(anchor_file).st_dev,
                "witness_sha256": hashlib.sha256(anchor_file.read_bytes()).hexdigest(),
                "volume_hygiene": hygiene,
            }
            keep_for_reboot.parent.mkdir(parents=True, exist_ok=True)
            tuf.atomic_write_bytes(keep_for_reboot, tuf.jcs_bytes(manifest), mode=0o600)
            manifest_written = os.fspath(keep_for_reboot)
            cleanup_needed = False

        return {
            "status": "pass",
            "run_id": run_id,
            "simulated_same_fs": allow_same_fs_for_hermetic_test,
            "valid_n4_evidence": not allow_same_fs_for_hermetic_test and distinct_dev,
            "checks": checks,
            "reboot_manifest": manifest_written,
        }
    finally:
        if cleanup_needed:
            shutil.rmtree(work_state_root, ignore_errors=True)
            shutil.rmtree(work_anchor_sub, ignore_errors=True)


def verify_post_reboot(manifest_path: Path, *, cleanup: bool = False) -> dict[str, Any]:
    if os.geteuid() == 0:
        raise RuntimeError("REFUSED: verify-post-reboot must run unprivileged")
    _signer, _tuf, _ae, dv = _load_validator_stack()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    state_dir = Path(manifest["state_dir"])
    anchor_file = Path(manifest["anchor_file"])
    sim = bool(manifest.get("simulated_same_fs", False))
    sim_kw = {"allow_same_fs_anchor": True} if sim else {}

    if not state_dir.is_dir():
        raise RuntimeError(f"REFUSED: preserved state_dir missing after reboot: {state_dir}")
    if not anchor_file.is_file():
        raise RuntimeError(f"REFUSED: B1 anchor witness missing after reboot (volume not mounted?): {anchor_file}")

    cur_state_dev = os.stat(state_dir).st_dev
    cur_anchor_dev = os.stat(anchor_file).st_dev
    if not sim and cur_state_dev == cur_anchor_dev:
        raise RuntimeError("REFUSED: state_dir and anchor_file share st_dev after reboot!")
    cur_sha = hashlib.sha256(anchor_file.read_bytes()).hexdigest()
    if cur_sha != manifest["witness_sha256"]:
        raise RuntimeError("REFUSED: anchor witness digest changed across reboot!")

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    with _clean_anchor_env(dv, allow_sim_env="1"):
        doc = dv.doctor_device_state(state_dir, now=now, **sim_kw)
        if (doc["status"], doc["halt_status"]) != ("ok", None):
            raise RuntimeError(f"REFUSED: post-reboot doctor not clean: {doc}")
        dv.apply_v11_user_state(state_dir, now=now, **sim_kw)
        doc2 = dv.doctor_device_state(state_dir, now=now, **sim_kw)
        if (doc2["status"], doc2["halt_status"]) != ("ok", None):
            raise RuntimeError(f"REFUSED: post-reboot doctor not clean after apply-user: {doc2}")

    if cleanup:
        shutil.rmtree(Path(manifest["work_state_root"]), ignore_errors=True)
        shutil.rmtree(Path(manifest["work_anchor_sub"]), ignore_errors=True)
        manifest_path.unlink(missing_ok=True)

    return {
        "status": "pass",
        "run_id": manifest["run_id"],
        "valid_n4_evidence": (not sim) and (cur_state_dev != cur_anchor_dev),
        "state_st_dev": cur_state_dev,
        "anchor_st_dev": cur_anchor_dev,
        "witness_sha256": cur_sha,
        "cleaned_up": cleanup,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="n4_apfs_anchor_drills",
        description="Ruling B Option B1 (N4) second-APFS-volume planner and drill suite.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan-volume", help="Print exact admin diskutil/tmutil setup commands (read-only)")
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
        help="Preserve drill state and write reboot verification manifest to this path",
    )

    p_post = sub.add_parser("verify-post-reboot", help="Verify preserved N4 drill manifest after macOS reboot")
    p_post.add_argument("--manifest", type=Path, required=True)
    p_post.add_argument("--cleanup", action="store_true", help="Remove preserved drill directories after passing")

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
            print("\n# Run unprivileged N4 drills (preserving manifest for post-reboot check):")
            print(plan["drill_command"])
            print("\n# Optional rollback / remove volume:")
            print(f"# {plan['cleanup_command']}")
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
