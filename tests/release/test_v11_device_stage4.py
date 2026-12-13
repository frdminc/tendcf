"""Pure-stdlib isolated tests (`python3 -I -S -W error`) for Schema v11 Stage 4 device validator & read-only `doctor` (PR B2)."""

from __future__ import annotations

import datetime
import errno
import grp
import hashlib
import importlib.util
import io
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_SIGNER = _load("_v11s4_test_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_TUF = _load("_v11s4_test_tuf", REPO / "tools" / "tuf_release.py")
_AE = _load("_v11s4_test_ae", REPO / "tools" / "approval_enforce.py")
_DV = _load("_v11s4_test_dv", REPO / "tools" / "tendcf_validate.py")
_V11S4 = _load("_v11s4_test_stage4", REPO / "tools" / "v11_device_stage4.py")

NOW = datetime.datetime(2026, 12, 2, 16, 0, 0, tzinfo=datetime.timezone.utc)
NOW_S = _TUF.format_utc_timestamp(NOW)  # doctor ages persisted TUF metadata; every doctor call pins this clock
SEED_HOST = bytes([0x41] * 32)
SEED_OWNER = bytes([0x42] * 32)
HOST_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_HOST).hex()
OWNER_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_OWNER).hex()
CUR_UID = os.geteuid()
CUR_GID = os.getegid()
CUR_USER = pwd.getpwuid(CUR_UID).pw_name
CUR_GROUP = grp.getgrgid(CUR_GID).gr_name


def _mk_tuf_signer(seed_byte: int) -> tuple[Any, str]:
    seed = bytes([seed_byte] * 32)
    pub = _SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid


def _make_tuf_keyring() -> dict[str, Any]:
    r1_s, r1_k = _mk_tuf_signer(11)
    r2_s, r2_k = _mk_tuf_signer(12)
    t_s, t_k = _mk_tuf_signer(13)
    s_s, s_k = _mk_tuf_signer(14)
    ts_s, ts_k = _mk_tuf_signer(15)
    root_signed = {
        "_type": "root",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": 1,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=365)),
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
    root_bytes = _TUF.sign_tuf_metadata("root", root_signed, [r1_s, r2_s])
    return {
        "root_v1": root_bytes,
        "targets_s": t_s,
        "snapshot_s": s_s,
        "timestamp_s": ts_s,
    }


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


def _sign_approval_record(rec: dict[str, Any], seed: bytes) -> bytes:
    body = {k: v for k, v in rec.items() if k != "signature"}
    payload = _AE.jcs_dumps(body)
    sig_hex = _SIGNER.sign(seed, payload).hex()
    full = dict(body)
    full["signature"] = "ed25519-sig:" + sig_hex
    return _AE.jcs_dumps(full)


def _sha256_pref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _build_v11_goal(
    *,
    policy_tar_bytes: bytes,
    files: dict[str, dict[str, Any]] | None = None,
    trees: dict[str, dict[str, Any]] | None = None,
    symlinks: dict[str, dict[str, Any]] | None = None,
    link_writers: dict[str, dict[str, Any]] | None = None,
    dev_symlinks: dict[str, dict[str, Any]] | None = None,
    domain_coverage: str = "comprehensive",
    tier: str = "consented",
    local_yes_required: bool = True,
) -> dict[str, Any]:
    user_entries: dict[str, Any] = {}
    if trees:
        user_entries["artifact-tree"] = trees
    if files:
        user_entries["file"] = files
    if symlinks:
        user_entries["symlink"] = symlinks
    if link_writers:
        user_entries["link-writer"] = link_writers

    domains: dict[str, Any] = {
        "device-trust": {
            "coverage": "comprehensive",
            "entries": {
                "advisor-key": {OWNER_KEY: {"role": "owner", "state": "present"}},
                "agent": {
                    "tendcf-agent": {
                        "sha256": "sha256:" + "d" * 64,
                        "state": "present",
                        "version": "ops-v1.0.0",
                    }
                },
                "policy-tree": {
                    "tree": {
                        "sha256": _sha256_pref(policy_tar_bytes),
                        "state": "present",
                    }
                },
                "supervisor": {"host": {"name": "launchd", "state": "present"}},
                "trust-policy": {
                    "consent": {
                        "local_yes_required": local_yes_required,
                        "state": "present",
                        "tier": tier,
                    }
                },
            },
        },
        "supervision": {"coverage": "deliberately-unmanaged"},
        "dotfiles": {
            "coverage": domain_coverage,
            "entries": user_entries,
        },
    }
    if dev_symlinks:
        domains["dev-links"] = {
            "coverage": "not-yet-migrated",
            "entries": {"symlink": dev_symlinks},
        }
    return {
        "schema_version": 11,
        "host": HOST_KEY,
        "domains": domains,
    }


def _write_v11_release_dir(
    release_dir: Path,
    *,
    kr: dict[str, Any],
    version: int,
    host_id: str,
    policy_tar_bytes: bytes,
    goal_doc: dict[str, Any],
    blobs: dict[str, bytes] | None = None,
    trees: dict[str, bytes] | None = None,
    snapshot_version: int | None = None,
    timestamp_version: int | None = None,
) -> bytes:
    """Create a complete TUF-signed v11 release directory with blobs & artifact-trees."""
    (release_dir / "targets").mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(release_dir / "root.json", kr["root_v1"], mode=0o644)

    goal_bytes = _TUF.jcs_bytes(goal_doc)
    _TUF.atomic_write_bytes(release_dir / "targets" / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    _TUF.atomic_write_bytes(release_dir / "targets" / f"{host_id}.goal.json", goal_bytes, mode=0o644)

    targets_map: dict[str, dict[str, Any]] = {
        "targets/policy-tree.tar": {
            "hashes": {"sha256": hashlib.sha256(policy_tar_bytes).hexdigest()},
            "length": len(policy_tar_bytes),
        },
        f"targets/{host_id}.goal.json": {
            "hashes": {"sha256": hashlib.sha256(goal_bytes).hexdigest()},
            "length": len(goal_bytes),
        },
    }
    if blobs:
        (release_dir / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
        for bsha, raw in blobs.items():
            bhex = bsha.split(":", 1)[1]
            tkey = f"targets/blobs/sha256-{bhex}"
            _TUF.atomic_write_bytes(release_dir / "targets" / "blobs" / f"sha256-{bhex}", raw, mode=0o644)
            targets_map[tkey] = {"hashes": {"sha256": bhex}, "length": len(raw)}
    if trees:
        (release_dir / "targets" / "trees").mkdir(parents=True, exist_ok=True)
        for tsha, raw in trees.items():
            thex = tsha.split(":", 1)[1]
            tkey = f"targets/trees/sha256-{thex}.tar"
            _TUF.atomic_write_bytes(release_dir / "targets" / "trees" / f"sha256-{thex}.tar", raw, mode=0o644)
            targets_map[tkey] = {"hashes": {"sha256": thex}, "length": len(raw)}

    tgt_signed = {
        "_type": "targets",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=30)),
        "custom": {
            "release_number": version,
            "site_repo": "https://github.com/example/tendcf-private-home",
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
            "job_a_run_id": f"gha-run-{version}",
            "job_b_prime_run_id": f"gha-bp-{version}",
            "ceremony_marker_id": None,
        },
        "targets": targets_map,
    }
    tgt_bytes = _TUF.sign_tuf_metadata("targets", tgt_signed, [kr["targets_s"]])
    _TUF.atomic_write_bytes(release_dir / "targets.json", tgt_bytes, mode=0o644)

    snap_ver = snapshot_version if snapshot_version is not None else version
    ts_ver = timestamp_version if timestamp_version is not None else version
    snap_signed = {
        "_type": "snapshot",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": snap_ver,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=14)),
        "meta": {
            "targets.json": {
                "version": version,
                "hashes": {"sha256": hashlib.sha256(tgt_bytes).hexdigest()},
                "length": len(tgt_bytes),
            }
        },
    }
    snap_bytes = _TUF.sign_tuf_metadata("snapshot", snap_signed, [kr["snapshot_s"]])
    _TUF.atomic_write_bytes(release_dir / "snapshot.json", snap_bytes, mode=0o644)

    ts_signed = {
        "_type": "timestamp",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": ts_ver,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=2)),
        "snapshot_meta": {
            "version": snap_ver,
            "hashes": {"sha256": hashlib.sha256(snap_bytes).hexdigest()},
            "length": len(snap_bytes),
        },
    }
    ts_bytes = _TUF.sign_tuf_metadata("timestamp", ts_signed, [kr["timestamp_s"]])
    _TUF.atomic_write_bytes(release_dir / "timestamp.json", ts_bytes, mode=0o644)
    return goal_bytes


class TestV11TreeArchiveAndExtraction(unittest.TestCase):
    def test_valid_tree_archive_extracts_immutable_0555_0444_and_detects_tamper(self) -> None:
        tar_bytes = _build_tar(
            {
                "skills/alpha/SKILL.md": (0o644, b"# alpha\n"),
                "skills/alpha/run.sh": (0o755, b"#!/bin/sh\necho hi\n"),
            }
        )
        tsha = _sha256_pref(tar_bytes)
        parsed = _V11S4.parse_and_validate_tree_archive(
            tar_bytes,
            expected_sha256=tsha,
            expected_file_count=2,
            expected_total_bytes=len(tar_bytes),
            required_relpaths=("skills/alpha", "skills/alpha/run.sh"),
        )
        self.assertEqual(parsed.files["skills/alpha/SKILL.md"][0], 0o444)
        self.assertEqual(parsed.files["skills/alpha/run.sh"][0], 0o555)

        with tempfile.TemporaryDirectory() as td:
            state = Path(td).resolve() / "state"
            state.mkdir(mode=0o700)
            gen_dir = _V11S4.extract_tree_to_generation_dir(state, parsed)
            self.assertEqual(gen_dir.name, f"sha256-{parsed.sha256_hex}")
            self.assertEqual(stat.S_IMODE(os.lstat(gen_dir).st_mode), 0o555)
            self.assertEqual(stat.S_IMODE(os.lstat(gen_dir / "skills" / "alpha").st_mode), 0o555)
            self.assertEqual(stat.S_IMODE(os.lstat(gen_dir / "skills" / "alpha" / "SKILL.md").st_mode), 0o444)
            self.assertEqual(stat.S_IMODE(os.lstat(gen_dir / "skills" / "alpha" / "run.sh").st_mode), 0o555)

            # Reuse of unmodified generation succeeds cleanly.
            self.assertEqual(_V11S4.extract_tree_to_generation_dir(state, parsed), gen_dir)

            # Tampering a file inside the generation dir MUST fail closed on reuse!
            os.chmod(gen_dir / "skills" / "alpha", 0o700)
            os.chmod(gen_dir / "skills" / "alpha" / "SKILL.md", 0o600)
            (gen_dir / "skills" / "alpha" / "SKILL.md").write_bytes(b"# EVIL\n")
            os.chmod(gen_dir / "skills" / "alpha" / "SKILL.md", 0o444)
            os.chmod(gen_dir / "skills" / "alpha", 0o555)
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.extract_tree_to_generation_dir(state, parsed)
            self.assertEqual(cm.exception.code, "generation_tampered")

    def test_tree_archive_rejects_pax_symlinks_hardlinks_casefold_and_mismatches(self) -> None:
        # 1. PAX extended headers rejected
        pax_buf = io.BytesIO()
        with tarfile.open(fileobj=pax_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
            ti = tarfile.TarInfo(name="a.txt")
            ti.type = tarfile.REGTYPE
            ti.mode = 0o644
            ti.size = 2
            ti.pax_headers = {"SCHILY.xattr.user.x": "1"}
            tf.addfile(ti, io.BytesIO(b"hi"))
        pax_b = pax_buf.getvalue()
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(
                pax_b, expected_sha256=_sha256_pref(pax_b), expected_file_count=1, expected_total_bytes=len(pax_b)
            )
        self.assertEqual(cm.exception.code, "tar_unsafe")

        # 2. Symlink member rejected
        sym_buf = io.BytesIO()
        with tarfile.open(fileobj=sym_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            ti = tarfile.TarInfo(name="evil")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        sym_b = sym_buf.getvalue()
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(
                sym_b, expected_sha256=_sha256_pref(sym_b), expected_file_count=0, expected_total_bytes=len(sym_b)
            )
        self.assertEqual(cm.exception.code, "tar_unsafe")

        # 3. Hardlink member rejected
        lnk_buf = io.BytesIO()
        with tarfile.open(fileobj=lnk_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            ti = tarfile.TarInfo(name="a")
            ti.type = tarfile.REGTYPE
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x"))
            hl = tarfile.TarInfo(name="b")
            hl.type = tarfile.LNKTYPE
            hl.linkname = "a"
            tf.addfile(hl)
        lnk_b = lnk_buf.getvalue()
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(
                lnk_b, expected_sha256=_sha256_pref(lnk_b), expected_file_count=1, expected_total_bytes=len(lnk_b)
            )
        self.assertEqual(cm.exception.code, "tar_unsafe")

        # 4. Darwin casefold collision rejected
        cf_b = _build_tar({"Skill/README.md": (0o644, b"A"), "skill/readme.md": (0o644, b"B")})
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(
                cf_b, expected_sha256=_sha256_pref(cf_b), expected_file_count=2, expected_total_bytes=len(cf_b)
            )
        self.assertEqual(cm.exception.code, "tar_unsafe")

        # 5. Special mode bits (setuid) rejected
        suid_b = _build_tar({"run.sh": (0o4755, b"#!/bin/sh\n")})
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(
                suid_b, expected_sha256=_sha256_pref(suid_b), expected_file_count=1, expected_total_bytes=len(suid_b)
            )
        self.assertEqual(cm.exception.code, "tar_unsafe")

        # 6. file_count / total_bytes / missing relpath rejected
        good = _build_tar({"a/b.txt": (0o644, b"ok\n")})
        gsha = _sha256_pref(good)
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(good, expected_sha256=gsha, expected_file_count=2, expected_total_bytes=len(good))
        self.assertEqual(cm.exception.code, "tree_file_count_mismatch")
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(good, expected_sha256=gsha, expected_file_count=1, expected_total_bytes=len(good) + 1)
        self.assertEqual(cm.exception.code, "tree_size_mismatch")
        with self.assertRaises(_V11S4.V11Stage4Error) as cm:
            _V11S4.parse_and_validate_tree_archive(
                good, expected_sha256=gsha, expected_file_count=1, expected_total_bytes=len(good), required_relpaths=("no/such/path",)
            )
        self.assertEqual(cm.exception.code, "missing_tree_relpath")


class TestV11DarwinParentGuardsAndActuation(unittest.TestCase):
    def test_parent_symlink_escape_validator_state_and_privileged_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            escape_link = home / "foo"
            escape_link.symlink_to(ssh_dir)

            # 1. Intermediate symlink `~/foo -> ~/.ssh` refused with parent_symlink_escape (even when allow_privileged=True)!
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.open_parent_nofollow_verified(
                    os.fspath(escape_link / "authorized_keys"),
                    state_dir=state,
                    owner="alice",
                    pw_dir_resolver=lambda u: os.fspath(home) if u == "alice" else None,
                    allow_privileged=True,
                    create_missing_parents=False,
                )
            self.assertEqual(cm.exception.code, "parent_symlink_escape")

            # 2. Destination inside validator state dir refused!
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.open_parent_nofollow_verified(
                    os.fspath(state / "hwm.json"),
                    state_dir=state,
                    allow_privileged=True,
                )
            self.assertEqual(cm.exception.code, "validator_state_protected")

            # 3. Privileged destination with allow_privileged=False refused WITHOUT creating missing parents!
            priv_sub = ssh_dir / "nested-new"
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.open_parent_nofollow_verified(
                    os.fspath(priv_sub / "config"),
                    state_dir=state,
                    owner="alice",
                    pw_dir_resolver=lambda u: os.fspath(home) if u == "alice" else None,
                    allow_privileged=False,
                    create_missing_parents=True,
                )
            self.assertEqual(cm.exception.code, "aliased_privileged_path")
            self.assertFalse(priv_sub.exists(), "must never mkdir inside privileged path when allow_privileged=False")

            # 4. Unresolved Darwin firmlink/volume alias refused (`invalid_path`) and `/tmp` symlink refused on macOS!
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.open_parent_nofollow_verified("/System/Volumes/Data/Users/alice/foo", state_dir=state)
            self.assertEqual(cm.exception.code, "invalid_path")
            if sys.platform == "darwin" and os.path.islink("/tmp"):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_tmp:
                    _V11S4.open_parent_nofollow_verified("/tmp/tendcf-alias-test", state_dir=state)
                self.assertEqual(cm_tmp.exception.code, "parent_symlink_escape")

    def test_conflict_policies_overwrite_refuses_dir_backup_in_state_and_g6_tombstones(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            dest_root = root / "home"
            dest_root.mkdir()
            pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")

            blob_a = b"hello world\n"
            bsha_a = _sha256_pref(blob_a)
            blobs_dir = state / "blobs"
            blobs_dir.mkdir(mode=0o755)
            (blobs_dir / f"sha256-{bsha_a.split(':', 1)[1]}").write_bytes(blob_a)
            staged_blobs = {bsha_a: os.fspath(blobs_dir / f"sha256-{bsha_a.split(':', 1)[1]}")}

            # 1. conflict_policy='overwrite' MUST refuse real directory (M7)!
            real_dir = dest_root / "my-real-dir"
            real_dir.mkdir()
            (real_dir / "keep.txt").write_text("precious")
            goal_ow_dir = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(real_dir): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "overwrite",
                        "content": {"blob": {"sha256": bsha_a, "size_bytes": len(blob_a)}},
                    }
                },
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.apply_v11_user_entries(state, goal_ow_dir, staged_blobs=staged_blobs, staged_trees={}, now=NOW)
            self.assertEqual(cm.exception.code, "overwrite_refuses_directory")
            self.assertTrue((real_dir / "keep.txt").is_file(), "real directory must remain completely intact")

            # 2. conflict_policy='backup' moves displaced file into <state_dir>/backups/ (NEVER beside dest!)
            existing_f = dest_root / "zshrc"
            existing_f.write_bytes(b"old zshrc\n")
            goal_bak = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(existing_f): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "backup",
                        "content": {"blob": {"sha256": bsha_a, "size_bytes": len(blob_a)}},
                    }
                },
            )
            rep_bak = _V11S4.apply_v11_user_entries(state, goal_bak, staged_blobs=staged_blobs, staged_trees={}, now=NOW)
            self.assertEqual(existing_f.read_bytes(), blob_a)
            self.assertEqual(len(rep_bak["backups_created"]), 1)
            bak_path = Path(rep_bak["backups_created"][0]["backup"])
            self.assertTrue(os.fspath(bak_path).startswith(os.fspath(state / "backups") + "/"))
            self.assertEqual(bak_path.read_bytes(), b"old zshrc\n")
            # Zero sibling backup files in dest_root!
            self.assertEqual(sorted(p.name for p in dest_root.iterdir()), ["my-real-dir", "zshrc"])

            # 3. conflict_policy='refuse' blocks unmanaged existing file!
            unmanaged = dest_root / "keep.conf"
            unmanaged.write_bytes(b"user custom\n")
            goal_ref = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(unmanaged): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha_a, "size_bytes": len(blob_a)}},
                    }
                },
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.apply_v11_user_entries(state, goal_ref, staged_blobs=staged_blobs, staged_trees={}, now=NOW)
            self.assertEqual(cm.exception.code, "unmanaged_target_conflict")
            self.assertEqual(unmanaged.read_bytes(), b"user custom\n")

            # 4. G-6 symlink tombstone (`state: "absent"`) refuses regular file & directory, deletes symlink ONLY!
            goal_sym_tomb_file = _build_v11_goal(
                policy_tar_bytes=pol,
                symlinks={os.fspath(unmanaged): {"state": "absent"}},
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.apply_v11_user_entries(state, goal_sym_tomb_file, staged_blobs={}, staged_trees={}, now=NOW)
            self.assertEqual(cm.exception.code, "tombstone_refuses_non_symlink")
            self.assertTrue(unmanaged.is_file())

            goal_sym_tomb_dir = _build_v11_goal(
                policy_tar_bytes=pol,
                symlinks={os.fspath(real_dir): {"state": "absent"}},
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                _V11S4.apply_v11_user_entries(state, goal_sym_tomb_dir, staged_blobs={}, staged_trees={}, now=NOW)
            self.assertEqual(cm.exception.code, "tombstone_refuses_non_symlink")
            self.assertTrue(real_dir.is_dir())

            stale_sym = dest_root / "old-link"
            stale_sym.symlink_to("/nonexistent/legacy")
            goal_sym_tomb_ok = _build_v11_goal(
                policy_tar_bytes=pol,
                symlinks={os.fspath(stale_sym): {"state": "absent"}},
            )
            rep_tomb = _V11S4.apply_v11_user_entries(state, goal_sym_tomb_ok, staged_blobs={}, staged_trees={}, now=NOW)
            self.assertEqual(rep_tomb["tombstones_removed"], [os.fspath(stale_sym)])
            self.assertFalse(os.path.lexists(os.fspath(stale_sym)))


class TestV11EndToEndLifecycleBriefingSweepAndDoctor(unittest.TestCase):
    def test_v11_bootstrap_preview_matches_propose_at_same_paths(self) -> None:
        kr = _make_tuf_keyring()
        policy = _build_tar({"promises.cf": (0o644, b"# policy\n")}, prefix="policy/")
        blob = b"dotfile\n"
        tree = _build_tar({"skill/SKILL.md": (0o644, b"# skill\n")})
        blob_sha, tree_sha = _sha256_pref(blob), _sha256_pref(tree)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            release = root / "release"
            bootstrap_root = root / "root.json"
            bootstrap_root.write_bytes(kr["root_v1"])
            goal = _build_v11_goal(
                policy_tar_bytes=policy,
                files={str(root / "config"): {
                    "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP,
                    "mode": "0644", "conflict_policy": "refuse",
                    "content": {"blob": {"sha256": blob_sha, "size_bytes": len(blob)}},
                }},
                trees={"skills": {
                    "state": "present", "sha256": tree_sha, "file_count": 1, "total_bytes": len(tree),
                }},
                symlinks={str(root / "skill"): {
                    "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP,
                    "conflict_policy": "refuse", "target": {"tree": "skills", "relpath": "skill"},
                }},
            )
            _write_v11_release_dir(
                release, kr=kr, version=1, host_id="mac-v11", policy_tar_bytes=policy,
                goal_doc=goal, blobs={blob_sha: blob}, trees={tree_sha: tree},
            )
            anchor_dir = root / "anchors"
            anchor_dir.mkdir(mode=0o700)
            for name, generations_root in (("default", None), ("external", root / "external-generations")):
                with self.subTest(generations_root=generations_root):
                    state = root / f"state-{name}"
                    anchor = anchor_dir / f"{name}.json"
                    cli_args = [
                        sys.executable, "-I", "-S", str(REPO / "tools" / "tendcf_validate.py"),
                        "preview", "--state-dir", str(state), "--release-dir", str(release),
                        "--bootstrap-root", str(bootstrap_root), "--host-id", "mac-v11", "--host-key", HOST_KEY,
                        "--max-schema-version", "11", "--expected-supervisor", "launchd",
                        "--bootstrap-owner-key", OWNER_KEY, "--rollback-anchor", str(anchor),
                        "--confirmed-domain", "device-trust", "--confirmed-domain", "dotfiles",
                        "--now", _TUF.format_utc_timestamp(NOW),
                    ]
                    if generations_root is not None:
                        cli_args.extend(("--generations-root", str(generations_root)))
                    cli = subprocess.run(
                        cli_args, capture_output=True, timeout=30,
                        env={**os.environ, "TENDCF_ALLOW_TEST_CLOCK": "1", "TENDCF_ALLOW_SIMULATED_ANCHOR": "1"},
                    )
                    self.assertEqual(cli.returncode, 0, cli.stderr)
                    preview = json.loads(cli.stdout)
                    self.assertEqual(preview["status"], "previewed")
                    self.assertEqual(preview["trust_basis"], "bootstrap_argument")
                    self.assertFalse(state.exists())
                    self.assertFalse(anchor.exists())
                    if generations_root is not None:
                        self.assertFalse(generations_root.exists())
                    _DV.init_device_state(
                        state, bootstrap_root_bytes=kr["root_v1"], host_id="mac-v11", host_key=HOST_KEY,
                        max_schema_version=11, expected_supervisor="launchd", bootstrap_owner_keys=(OWNER_KEY,),
                        rollback_anchor_path=anchor, generations_root=generations_root, now=NOW,
                    )
                    proposal = _DV.propose_release(
                        state, release_source=release, confirmed_domains=["device-trust", "dotfiles"],
                        allow_same_fs_anchor=True, now=NOW,
                    )
                    self.assertRegex(preview["projection_sha256"], r"^[0-9a-f]{64}$")
                    self.assertRegex(preview["briefing_sha256"], r"^sha256:[0-9a-f]{64}$")
                    for digest in ("projection_sha256", "briefing_sha256"):
                        self.assertEqual(preview[digest], proposal[digest], digest)

    def test_full_v11_propose_accept_apply_user_sweep_gc_and_readonly_doctor_cli(self) -> None:
        kr = _make_tuf_keyring()
        pol = _build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            anchor = root / "anchor.json"
            home = root / "home"
            skills_dir = home / "skills"
            skills_dir.mkdir(parents=True)
            dev_target = root / "dev-skill"
            dev_target.mkdir()

            # Init device with max_schema_version=11 + bootstrap owner key + rollback anchor.
            _DV.init_device_state(
                state,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-v11",
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                bootstrap_owner_keys=(OWNER_KEY,),
                rollback_anchor_path=anchor,
                now=NOW,
            )

            # Release v1: 1 text file + 1 artifact-tree with 2 generation-bound symlinks (alpha, beta).
            file_v1 = b"line1\nline2\n"
            bsha1 = _sha256_pref(file_v1)
            tree_v1 = _build_tar(
                {
                    "alpha/SKILL.md": (0o644, b"alpha v1\n"),
                    "beta/SKILL.md": (0o644, b"beta v1\n"),
                }
            )
            tsha1 = _sha256_pref(tree_v1)
            f_dest = os.fspath(home / "config.txt")
            s_alpha = os.fspath(skills_dir / "alpha")
            s_beta = os.fspath(skills_dir / "beta")
            s_dev = os.fspath(skills_dir / "devlink")

            goal_v1 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"skills": {"state": "present", "sha256": tsha1, "file_count": 2, "total_bytes": len(tree_v1)}},
                files={
                    f_dest: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha1, "size_bytes": len(file_v1)}},
                    }
                },
                symlinks={
                    s_alpha: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "skills", "relpath": "alpha"},
                    },
                    s_beta: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "skills", "relpath": "beta"},
                    },
                },
                link_writers={
                    os.fspath(skills_dir / "paseo*"): {"state": "present", "writer": "third-party"},
                },
            )
            rel1 = root / "rel1"
            _write_v11_release_dir(
                rel1,
                kr=kr,
                version=1,
                host_id="mac-v11",
                policy_tar_bytes=pol,
                goal_doc=goal_v1,
                blobs={bsha1: file_v1},
                trees={tsha1: tree_v1},
            )

            preview1 = _DV.preview_release(
                state,
                release_source=rel1,
                confirmed_domains=["device-trust", "dotfiles"],
                allow_same_fs_anchor=True,
                now=NOW,
            )
            self.assertIsNone(preview1["nonce"])
            self.assertFalse((state / "quarantine").exists())
            self.assertFalse((state / "approval").exists())
            self.assertFalse(anchor.exists())

            # 1. Propose v1: quarantines ONLY; active blobs/ and generations/ MUST NOT exist yet!
            prop1 = _DV.propose_release(
                state,
                release_source=rel1,
                confirmed_domains=["device-trust", "dotfiles"],
                allow_same_fs_anchor=True,
                now=NOW,
            )
            self.assertEqual(preview1["briefing"], prop1["briefing"])
            self.assertEqual(preview1["briefing_sha256"], prop1["briefing_sha256"])
            self.assertEqual(prop1["status"], "proposed")
            self.assertEqual(prop1["briefing"]["schema_version"], 11)
            self.assertTrue((state / "quarantine" / "blobs" / f"sha256-{bsha1.split(':', 1)[1]}").is_file())
            self.assertTrue((state / "quarantine" / "trees" / f"sha256-{tsha1.split(':', 1)[1]}.tar").is_file())
            self.assertFalse((state / "blobs").exists())
            self.assertFalse((state / "generations").exists())

            # 2. O-2 check: accepting v1 WITHOUT briefing_sha256 OR with WRONG briefing_sha256 MUST fail closed!
            rec_no_brief = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": prop1["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": prop1["proposed_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_o2_miss:
                _DV.accept_release(
                    state,
                    release_source=rel1,
                    record_bytes=rec_no_brief,
                    confirmed_domains=["device-trust", "dotfiles"],
                    allow_same_fs_anchor=True,
                    now=NOW,
                )
            self.assertEqual(cm_o2_miss.exception.code, "missing_briefing_sha256")

            rec_wrong_brief = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": prop1["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": prop1["proposed_sha256"],
                    "briefing_sha256": "sha256:" + "0" * 64,
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_o2_wrong:
                _DV.accept_release(
                    state,
                    release_source=rel1,
                    record_bytes=rec_wrong_brief,
                    confirmed_domains=["device-trust", "dotfiles"],
                    allow_same_fs_anchor=True,
                    now=NOW,
                )
            self.assertEqual(cm_o2_wrong.exception.code, "briefing_sha256_mismatch")

            # 3. Accept v1 WITH exact briefing_sha256 via per-host bundle roundtrip!
            bundle1 = _DV.bundle_host_release(rel1, host_id="mac-v11")
            ok_rec1 = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": prop1["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": prop1["proposed_sha256"],
                    "briefing_sha256": prop1["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            proj_out = root / "host_specific.json"
            acc1 = _DV.accept_release(
                state,
                release_source=bundle1,
                is_bundle=True,
                record_bytes=ok_rec1,
                projection_out=proj_out,
                confirmed_domains=["device-trust", "dotfiles"],
                allow_same_fs_anchor=True,
                now=NOW,
            )
            self.assertEqual(acc1["status"], "applied")
            self.assertTrue((state / "blobs" / f"sha256-{bsha1.split(':', 1)[1]}").is_file())
            self.assertTrue((state / "generations" / f"sha256-{tsha1.split(':', 1)[1]}" / "alpha" / "SKILL.md").is_file())

            # 4. Actuate v1 user entries via apply_v11_user_state & verify clean doctor CLI (exit 0)!
            app_u1 = _DV.apply_v11_user_state(state, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(app_u1["status"], "applied")
            self.assertEqual(Path(f_dest).read_bytes(), file_v1)
            self.assertEqual(os.readlink(s_alpha), f"{state}/generations/sha256-{tsha1.split(':', 1)[1]}/alpha")
            self.assertEqual(os.readlink(s_beta), f"{state}/generations/sha256-{tsha1.split(':', 1)[1]}/beta")

            # Add a foreign link + a link-writer-claimed link (`paseo-ext`) — doctor MUST NOT false-alarm on either!
            (skills_dir / "foreign-user-link").symlink_to("/usr/bin/true")
            (skills_dir / "paseo-ext").symlink_to(f"{state}/generations/sha256-{tsha1.split(':', 1)[1]}/alpha")

            ledger_before = (state / "managed-links.tsv").read_bytes()
            sim_env = {**os.environ, "TENDCF_ALLOW_SIMULATED_ANCHOR": "1", "TENDCF_ALLOW_TEST_CLOCK": "1"}
            doc_cli_ok = subprocess.run(
                [sys.executable, "-I", "-S", os.fspath(REPO / "tools" / "tendcf_validate.py"), "doctor", "--state-dir", os.fspath(state), "--now", NOW_S],
                capture_output=True,
                text=True,
                check=False,
                env=sim_env,
            )
            self.assertEqual(doc_cli_ok.returncode, 0, doc_cli_ok.stdout + doc_cli_ok.stderr)
            doc_ok_json = json.loads(doc_cli_ok.stdout)
            self.assertEqual(doc_ok_json["status"], "ok")
            self.assertEqual(doc_ok_json["finding_count"], 0)
            self.assertEqual((state / "managed-links.tsv").read_bytes(), ledger_before)

            # 5. Now prepare Release v2:
            #    - updates file_v1 -> file_v2 (text diff)
            #    - updates artifact-tree alpha/SKILL.md -> v2 (per-file tree diff)
            #    - keeps s_alpha (generation update under double-lock!)
            #    - drops s_beta (D5 sweep!) AND adds a repointed scenario via s_gamma? Let's test BOTH:
            #      first repoint s_beta? No, let's keep s_beta pointing into gen1 (gets swept!), and add a 3rd link
            #      or verify sweep + repoint separately; here let's also add dev_path symlink s_dev!
            file_v2 = b"line1\nline2-updated\n"
            bsha2 = _sha256_pref(file_v2)
            tree_v2 = _build_tar({"alpha/SKILL.md": (0o644, b"alpha v2\n")})
            tsha2 = _sha256_pref(tree_v2)

            goal_v2 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"skills": {"state": "present", "sha256": tsha2, "file_count": 1, "total_bytes": len(tree_v2)}},
                files={
                    f_dest: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "overwrite",
                        "content": {"blob": {"sha256": bsha2, "size_bytes": len(file_v2)}},
                    }
                },
                symlinks={
                    s_alpha: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "skills", "relpath": "alpha"},
                    },
                },
                dev_symlinks={
                    s_dev: {
                        "state": "present",
                        "bundle": "dev-links",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"dev_path": os.fspath(dev_target)},
                    },
                },
                link_writers={
                    os.fspath(skills_dir / "paseo*"): {"state": "present", "writer": "third-party"},
                },
            )
            rel2 = root / "rel2"
            _write_v11_release_dir(
                rel2,
                kr=kr,
                version=2,
                host_id="mac-v11",
                policy_tar_bytes=pol,
                goal_doc=goal_v2,
                blobs={bsha2: file_v2},
                trees={tsha2: tree_v2},
            )

            anchor_before = anchor.read_bytes()
            preview2 = _DV.preview_release(state, release_source=rel2, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(anchor.read_bytes(), anchor_before)
            self.assertFalse((state / "quarantine" / "blobs" / f"sha256-{bsha2.split(':', 1)[1]}").exists())
            self.assertFalse((state / "quarantine" / "trees" / f"sha256-{tsha2.split(':', 1)[1]}.tar").exists())

            # Propose v2 & verify ALL O-1, G-2, G-4, D5 briefing annotations!
            prop2 = _DV.propose_release(state, release_source=rel2, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(preview2["briefing"], prop2["briefing"])
            self.assertEqual(preview2["briefing_sha256"], prop2["briefing_sha256"])
            self.assertEqual(preview2["diff"], prop2["diff"])
            v11_b = prop2["briefing"]["v11_briefing"]
            self.assertIn(f"dotfiles/{f_dest}", v11_b["file_diffs"])
            self.assertIn("-line2", v11_b["file_diffs"][f"dotfiles/{f_dest}"])
            self.assertIn("+line2-updated", v11_b["file_diffs"][f"dotfiles/{f_dest}"])
            self.assertIn("dotfiles/skills", v11_b["tree_diffs"])
            self.assertIn("-alpha v1", v11_b["tree_diffs"]["dotfiles/skills"]["alpha/SKILL.md"])
            self.assertIn("+alpha v2", v11_b["tree_diffs"]["dotfiles/skills"]["alpha/SKILL.md"])
            self.assertEqual(v11_b["dev_path_warnings"][0]["notice"], "content not bound")
            self.assertEqual(v11_b["sweep_removals"], [{"path": s_beta, "notice": "will be removed (skipped if repointed)"}])
            joined_summary = "\n".join(prop2["briefing"]["summary"])
            self.assertIn("content not bound", joined_summary)
            self.assertIn("will be removed (skipped if repointed)", joined_summary)

            # Accept v2 with exact briefing_sha256
            ok_rec2 = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": prop2["nonce"],
                    "approval_seq": 2,
                    "baseline_sha256": prop2["baseline_sha256"],
                    "proposed_sha256": prop2["proposed_sha256"],
                    "briefing_sha256": prop2["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": prop2["ceremony_class"],
                },
                SEED_OWNER,
            )
            acc2 = _DV.accept_release(
                state,
                release_source=rel2,
                record_bytes=ok_rec2,
                allow_same_fs_anchor=True,
                now=NOW,
            )
            self.assertEqual(acc2["status"], "applied")

            # Actuate v2: updates s_alpha under double-lock, creates s_dev, sweeps s_beta!
            # H8: Because gen/1-* is still retained under MAX_RETAINED_GENERATIONS=2, GC MUST preserve gen1 & blob1!
            app_u2 = _DV.apply_v11_user_state(state, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(app_u2["swept_links"], [s_beta])
            self.assertFalse(os.path.lexists(s_beta))
            self.assertEqual(os.readlink(s_alpha), f"{state}/generations/sha256-{tsha2.split(':', 1)[1]}/alpha")
            self.assertEqual(os.readlink(s_dev), os.fspath(dev_target))
            self.assertEqual(Path(f_dest).read_bytes(), file_v2)
            self.assertTrue((state / "generations" / f"sha256-{tsha1.split(':', 1)[1]}").is_dir(), "H8: retained gen1 tree must survive GC")
            self.assertTrue((state / "blobs" / f"sha256-{bsha1.split(':', 1)[1]}").is_file(), "H8: retained gen1 blob must survive GC")

            # 6. Drift injection + Read-only `doctor` CLI (exit 1, ZERO disk/ledger mutation)!
            #    - mutate f_dest content (content_mismatch)
            #    - add undeclared symlink pointing into generations/ (extra_managed_link)
            Path(f_dest).write_bytes(b"drifted!\n")
            extra_link = skills_dir / "rogue-gen-link"
            extra_link.symlink_to(f"{state}/generations/sha256-{tsha2.split(':', 1)[1]}/alpha")
            ledger_snap = (state / "managed-links.tsv").read_bytes()

            doc_cli_fail = subprocess.run(
                [sys.executable, "-I", "-S", os.fspath(REPO / "tools" / "tendcf_validate.py"), "doctor", "--state-dir", os.fspath(state), "--now", NOW_S],
                capture_output=True,
                text=True,
                check=False,
                env=sim_env,
            )
            self.assertEqual(doc_cli_fail.returncode, 1, doc_cli_fail.stdout + doc_cli_fail.stderr)
            doc_fail_json = json.loads(doc_cli_fail.stdout)
            self.assertEqual(doc_fail_json["status"], "findings")
            codes = {f["code"] for f in doc_fail_json["findings"]}
            self.assertIn("content_mismatch", codes)
            self.assertIn("extra_managed_link", codes)
            # Zero mutation by doctor: rogue link, drifted file, and ledger are untouched!
            self.assertTrue(os.path.islink(os.fspath(extra_link)))
            self.assertEqual(Path(f_dest).read_bytes(), b"drifted!\n")
            self.assertEqual((state / "managed-links.tsv").read_bytes(), ledger_snap)

    def test_d5_sweep_skips_operator_repointed_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
            t1 = _build_tar({"s1/SKILL.md": (0o644, b"1"), "s2/SKILL.md": (0o644, b"2")})
            tsha1 = _sha256_pref(t1)
            parsed1 = _V11S4.parse_and_validate_tree_archive(
                t1, expected_sha256=tsha1, expected_file_count=2, expected_total_bytes=len(t1)
            )
            gdir1 = _V11S4.extract_tree_to_generation_dir(state, parsed1)
            s1 = os.fspath(home / "s1")
            s2 = os.fspath(home / "s2")
            goal1 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": tsha1, "file_count": 2, "total_bytes": len(t1)}},
                symlinks={
                    s1: {"state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "conflict_policy": "refuse", "target": {"tree": "sk", "relpath": "s1"}},
                    s2: {"state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "conflict_policy": "refuse", "target": {"tree": "sk", "relpath": "s2"}},
                },
            )
            _V11S4.apply_v11_user_entries(state, goal1, staged_blobs={}, staged_trees={tsha1: os.fspath(gdir1)}, now=NOW)

            # Operator repoints s2 outside <state_dir>/generations/!
            custom = root / "operator-custom"
            custom.mkdir()
            os.unlink(s2)
            os.symlink(os.fspath(custom), s2)

            # Release 2 drops BOTH s1 and s2: s1 MUST be swept, s2 MUST be skipped and preserved!
            goal2 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": tsha1, "file_count": 2, "total_bytes": len(t1)}},
                symlinks={},
            )
            rep2 = _V11S4.apply_v11_user_entries(state, goal2, staged_blobs={}, staged_trees={tsha1: os.fspath(gdir1)}, now=NOW)
            self.assertEqual(rep2["swept_links"], [s1])
            self.assertEqual(rep2["skipped_repointed"], [s2])
            self.assertFalse(os.path.lexists(s1))
            self.assertEqual(os.readlink(s2), os.fspath(custom))

    def test_doctor_reports_all_drift_tombstone_orphan_and_hardlink_findings_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
            t1 = _build_tar({"s1/SKILL.md": (0o644, b"1")})
            tsha1 = _sha256_pref(t1)
            parsed1 = _V11S4.parse_and_validate_tree_archive(
                t1, expected_sha256=tsha1, expected_file_count=1, expected_total_bytes=len(t1)
            )
            gdir1 = _V11S4.extract_tree_to_generation_dir(state, parsed1)

            f_missing = os.fspath(home / "missing.txt")
            f_mode = os.fspath(home / "mode.txt")
            f_hard = os.fspath(home / "hard.txt")
            s_wrong = os.fspath(home / "wrong-link")
            s_tomb = os.fspath(home / "tomb-link")
            s_orphan = os.fspath(home / "orphan-link")

            blob = b"hello\n"
            bsha = _sha256_pref(blob)
            Path(f_mode).write_bytes(blob)
            os.chmod(f_mode, 0o600)  # expected 0644 -> mode_mismatch
            Path(f_hard).write_bytes(blob)
            os.chmod(f_hard, 0o644)
            os.link(f_hard, os.fspath(home / "hard-alias.txt"))  # st_nlink == 2 -> hardlinked_entry
            os.symlink("/wrong/target", s_wrong)  # target_mismatch
            os.symlink("/stale/target", s_tomb)  # tombstone_present
            os.symlink(f"{gdir1}/s1", s_orphan)  # ledgered orphan -> orphaned_managed_link

            _V11S4.write_managed_links_ledger(
                state,
                [
                    _V11S4.ManagedLinkRow(
                        s_orphan, "dotfiles", "sk", tsha1, "s1", f"{gdir1}/s1"
                    )
                ],
            )
            goal = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": tsha1, "file_count": 1, "total_bytes": len(t1)}},
                files={
                    f_missing: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha, "size_bytes": len(blob)}},
                    },
                    f_mode: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha, "size_bytes": len(blob)}},
                    },
                    f_hard: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha, "size_bytes": len(blob)}},
                    },
                },
                symlinks={
                    s_wrong: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "sk", "relpath": "s1"},
                    },
                    s_tomb: {"state": "absent"},
                },
            )
            rep = _V11S4.run_v11_doctor(state, goal_doc=goal)
            self.assertEqual(rep["status"], "findings")
            codes = {f["code"] for f in rep["findings"]}
            self.assertTrue(
                {
                    "missing_entry",
                    "mode_mismatch",
                    "hardlinked_entry",
                    "target_mismatch",
                    "tombstone_present",
                    "orphaned_managed_link",
                }.issubset(codes),
                codes,
            )

    def test_v9_ceiling_rejects_v11_and_standalone_four_file_v9_bundle_stays_self_contained(self) -> None:
        kr = _make_tuf_keyring()
        pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # 1. Explicit max_schema_version=9 device refuses v11 release with version_above_ceiling (exit 3)!
            state9 = root / "state9"
            _DV.init_device_state(
                state9,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-v9",
                host_key=HOST_KEY,
                max_schema_version=9,
                expected_supervisor="launchd",
                now=NOW,
            )
            goal11 = _build_v11_goal(policy_tar_bytes=pol, tier="operator", local_yes_required=False)
            rel11 = root / "rel11"
            _write_v11_release_dir(rel11, kr=kr, version=1, host_id="mac-v9", policy_tar_bytes=pol, goal_doc=goal11)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(state9, release_source=rel11, dry_run=True, now=NOW)
            self.assertEqual(cm.exception.code, "version_above_ceiling")
            self.assertEqual(cm.exception.exit_code, _DV.EXIT_VERSION_ABOVE_CEILING)

            # 2. L1: Isolated 4-file v9 verifier bundle (WITHOUT v11_contract.py or v11_device_stage4.py)
            #    MUST import cleanly under `python3 -I -S -W error`, actually commit a signed v9 release,
            #    re-verify active generation, run doctor (ok), AND fail closed on v11!
            bundle_dir = root / "four-file-v9"
            bundle_dir.mkdir()
            for fname in ("tendcf_validate.py", "approval_enforce.py", "projector.py", "tuf_release.py"):
                shutil.copy2(REPO / "tools" / fname, bundle_dir / fname)

            v9_goal = {
                "schema_version": 9,
                "host": HOST_KEY,
                "domains": {
                    "device-trust": {
                        "coverage": "comprehensive",
                        "entries": {
                            "agent": {
                                "tendcf-agent": {
                                    "sha256": "sha256:" + "d" * 64,
                                    "state": "present",
                                    "version": "ops-v1.0.0",
                                }
                            },
                            "policy-tree": {"tree": {"sha256": _sha256_pref(pol), "state": "present"}},
                            "supervisor": {"host": {"name": "launchd", "state": "present"}},
                            "trust-policy": {
                                "consent": {"local_yes_required": False, "state": "present", "tier": "operator"}
                            },
                        },
                    },
                    "supervision": {
                        "coverage": "comprehensive",
                        "entries": {
                            "service": {
                                "com.tendcf.demo.main": {
                                    "bundle": "demo",
                                    "command": ["/usr/bin/true"],
                                    "working_dir": "/",
                                    "unit": {"launchd": {"domain": "system", "keep_alive": True, "run_at_load": True}},
                                    "run_as": "demo",
                                    "state": "present",
                                }
                            }
                        },
                    },
                },
            }
            rel9 = root / "rel9"
            _write_v11_release_dir(rel9, kr=kr, version=1, host_id="mac-v9", policy_tar_bytes=pol, goal_doc=v9_goal)
            v11_b = b"v11-bundle-blob\n"
            v11_bsha = _sha256_pref(v11_b)
            goal11_bundle = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    f"/Users/{CUR_USER}/v11-bundle-test.txt": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": v11_bsha, "size_bytes": len(v11_b)}},
                    }
                },
                tier="operator",
                local_yes_required=False,
            )
            rel11_v2 = root / "rel11-v2"
            _write_v11_release_dir(
                rel11_v2,
                kr=kr,
                version=2,
                host_id="mac-v9",
                policy_tar_bytes=pol,
                goal_doc=goal11_bundle,
                blobs={v11_bsha: v11_b},
            )
            bundle11_path = root / "mac-v9-v11.bundle.tar"
            _DV.bundle_host_release(rel11_v2, host_id="mac-v9", out_bundle_path=bundle11_path)
            state_iso = root / "state-iso-v9"

            probe = (
                "import datetime, importlib.util, sys\n"
                "from pathlib import Path\n"
                "p, rel_dir, st_dir, rel11_dir, bundle11 = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[5]), Path(sys.argv[6])\n"
                "spec = importlib.util.spec_from_file_location('_dv4', p / 'tendcf_validate.py')\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "sys.modules['_dv4'] = mod\n"
                "spec.loader.exec_module(mod)\n"
                "now = datetime.datetime(2026, 12, 2, 16, 0, 0, tzinfo=datetime.timezone.utc)\n"
                "init_rep = mod.init_device_state(st_dir, bootstrap_root_bytes=(rel_dir / 'root.json').read_bytes(), "
                "host_id='mac-v9', host_key=sys.argv[4], expected_supervisor='launchd', now=now)\n"
                "assert init_rep['max_schema_version'] == 9, init_rep\n"
                "try:\n"
                "    mod.init_device_state(st_dir.parent / 'bad-v11-init', bootstrap_root_bytes=(rel_dir / 'root.json').read_bytes(), "
                "host_id='mac-v9', host_key=sys.argv[4], max_schema_version=11, expected_supervisor='launchd', now=now)\n"
                "    raise AssertionError('4-file v9 bundle must refuse explicit max_schema_version=11')\n"
                "except mod.DeviceValidateError as e_init:\n"
                "    assert e_init.code == 'missing_v11_stage4', e_init.code\n"
                "rep = mod.verify_and_apply_release(st_dir, release_source=rel_dir, now=now)\n"
                "assert rep['status'] == 'applied', rep\n"
                "# Astra R7 M2: 4-file standalone v9 init with external --generations-root MUST succeed without v11_device_stage4.py!\n"
                "st_ext9 = st_dir.parent / 'state-iso-v9-ext'\n"
                "gens_ext9 = st_dir.parent / 'gens-iso-v9-ext'\n"
                "gens_ext9.mkdir(mode=0o755)\n"
                "init_ext9 = mod.init_device_state(st_ext9, bootstrap_root_bytes=(rel_dir / 'root.json').read_bytes(), "
                "host_id='mac-v9', host_key=sys.argv[4], expected_supervisor='launchd', generations_root=gens_ext9, now=now)\n"
                "assert init_ext9['status'] == 'initialized', init_ext9\n"
                "assert (gens_ext9 / '.tendcf-generations-owner.json').is_file()\n"
                "st = mod.get_device_status(st_dir, now=now)\n"
                "assert st['status'] == 'ok' and st['integrity_verified'] is True, st\n"
                "doc = mod.doctor_device_state(st_dir, now=now)\n"
                "assert doc['status'] == 'ok' and doc['schema_version'] == 9, doc\n"
                "# M8: BOTH directory AND bundle v11 transports MUST return version_above_ceiling (exit 3) on a 4-file v9 install!\n"
                "for src, is_b in ((rel11_dir, False), (bundle11, True)):\n"
                "    try:\n"
                "        mod.verify_and_apply_release(st_dir, release_source=src, is_bundle=is_b, dry_run=True, now=now)\n"
                "        raise SystemExit(f'expected version_above_ceiling for is_bundle={is_b}')\n"
                "    except mod.DeviceValidateError as e:\n"
                "        assert e.code == 'version_above_ceiling', (is_b, e.code)\n"
                "        assert e.exit_code == mod.EXIT_VERSION_ABOVE_CEILING, (is_b, e.exit_code)\n"
                "try:\n"
                "    mod._get_v11_contract()\n"
                "    raise SystemExit('expected missing_v11_contract')\n"
                "except mod.DeviceValidateError as e:\n"
                "    assert e.code == 'missing_v11_contract', e.code\n"
                "try:\n"
                "    mod._get_v11_stage4()\n"
                "    raise SystemExit('expected missing_v11_stage4')\n"
                "except mod.DeviceValidateError as e:\n"
                "    assert e.code == 'missing_v11_stage4', e.code\n"
                "print('STANDALONE_V9_OK')\n"
            )
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-W",
                    "error",
                    "-c",
                    probe,
                    os.fspath(bundle_dir),
                    os.fspath(rel9),
                    os.fspath(state_iso),
                    HOST_KEY,
                    os.fspath(rel11_v2),
                    os.fspath(bundle11_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("STANDALONE_V9_OK", res.stdout)


class TestV11Stage4R2SecurityHardening(unittest.TestCase):
    """Targeted regression tests for PR #160 R1 Astra (H1-H8, M1-M10) & codex-bot (P1/P2) findings."""

    def test_h1_darwin_f_getpath_returns_real_kernel_path_not_fallback(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("Darwin-specific F_GETPATH regression test")
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td).resolve()
            fd = os.open(os.fspath(real_dir), _V11S4._O_DIR_NOFOLLOW)
            try:
                got = _V11S4._kernel_path_from_fd(fd, "/deliberately/wrong/fallback")
            finally:
                os.close(fd)
            self.assertEqual(got, os.fspath(real_dir))
            self.assertNotEqual(got, "/deliberately/wrong/fallback")

    def test_renameat_noreplace_audit_hook_denial_returns_enosys(self) -> None:
        """An audit hook (`sys.addaudithook`) may raise on `ctypes.dlopen`/`ctypes.dlsym`; that must surface as
        `(False, ENOSYS)` (recorded as a per-generation GC failure), never as an exception aborting the caller.

        Subprocess-isolated because audit hooks cannot be removed once installed."""
        probe = (
            "import errno, importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('_v11s4_audit_probe', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "sys.modules['_v11s4_audit_probe'] = mod\n"
            "spec.loader.exec_module(mod)\n"
            "fired = []\n"
            "def hook(event, args):\n"
            "    if event in ('ctypes.dlopen', 'ctypes.dlsym', 'ctypes.dlsym/handle'):\n"
            "        fired.append(event)\n"
            "        raise RuntimeError('audit denial: ' + event)\n"
            "sys.addaudithook(hook)\n"
            "got = mod._renameat_noreplace(-1, 'a', -1, 'b')\n"
            "assert fired, 'audit hook never fired; probe is vacuous'\n"
            "assert got == (False, errno.ENOSYS), got\n"
            "print('AUDIT_DENIAL_OK')\n"
        )
        res = subprocess.run(
            [sys.executable, "-I", "-c", probe, os.fspath(REPO / "tools" / "v11_device_stage4.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("AUDIT_DENIAL_OK", res.stdout)

    def test_h2_and_codex_p1_ownership_and_generations_root_traversability(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
            blob = b"secret\n"
            bsha = _sha256_pref(blob)
            (state / "blobs").mkdir(mode=0o700)
            bpath = state / "blobs" / f"sha256-{bsha.split(':', 1)[1]}"
            bpath.write_bytes(blob)

            # 1. H2 / L1: Deterministic root-safe EPERM check on fchown AND separate positive authorized CUR_USER:CUR_GROUP check!
            goal_f = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(home / "priv.txt"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0600",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha, "size_bytes": len(blob)}},
                    }
                },
            )
            with mock.patch.object(os, "fchown", side_effect=PermissionError(errno.EPERM, "Operation not permitted")):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                    _V11S4.apply_v11_user_entries(
                        state,
                        goal_f,
                        staged_blobs={bsha: os.fspath(bpath)},
                        staged_trees={},
                        owner_group_resolver=lambda _u, _g: (CUR_UID + 1, CUR_GID + 1),
                        now=NOW,
                    )
            self.assertEqual(cm.exception.code, "ownership_apply_failed")
            self.assertFalse((home / "priv.txt").exists())

            # Positive authorized case: CUR_USER:CUR_GROUP succeeds with exact resulting (CUR_UID, CUR_GID)!
            rep_ok_own = _V11S4.apply_v11_user_entries(
                state,
                goal_f,
                staged_blobs={bsha: os.fspath(bpath)},
                staged_trees={},
                now=NOW,
            )
            self.assertEqual(rep_ok_own["files_applied"], [os.fspath(home / "priv.txt")])
            st_ok = os.lstat(home / "priv.txt")
            self.assertEqual((st_ok.st_uid, st_ok.st_gid), (CUR_UID, CUR_GID))
            self.assertEqual(stat.S_IMODE(st_ok.st_mode), 0o600)

            # 2. H2: Doctor reports ownership_mismatch when file uid/gid differs from declared owner:group!
            rep_doc = _V11S4.run_v11_doctor(
                state,
                goal_doc=goal_f,
                owner_group_resolver=lambda _u, _g: (CUR_UID + 1, CUR_GID),
            )
            self.assertIn("ownership_mismatch", {f["code"] for f in rep_doc["findings"]})

            # 3. M2 + codex-bot P1 #2: Real primary + supplementary group traversability & distinct non-caller account!
            t1 = _build_tar({"a/SKILL.md": (0o644, b"ok\n")})
            tsha1 = _sha256_pref(t1)
            parsed1 = _V11S4.parse_and_validate_tree_archive(
                t1, expected_sha256=tsha1, expected_file_count=1, expected_total_bytes=len(t1)
            )
            gdir_priv = _V11S4.extract_tree_to_generation_dir(state, parsed1)
            goal_sym = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": tsha1, "file_count": 1, "total_bytes": len(t1)}},
                symlinks={
                    os.fspath(home / "a"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "sk", "relpath": "a"},
                    }
                },
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_trav:
                _V11S4.apply_v11_user_entries(
                    state,
                    goal_sym,
                    staged_blobs={},
                    staged_trees={tsha1: os.fspath(gdir_priv)},
                    owner_group_resolver=lambda _u, _g: (CUR_UID + 10, CUR_GID + 10),
                    user_gids_resolver=lambda _u, _uid: frozenset({CUR_GID + 10}),
                    now=NOW,
                )
            self.assertEqual(cm_trav.exception.code, "generation_not_traversable")

            # M2: Positive distinct non-caller account under 0755 public ancestors + group-only 0750 ancestor check!
            with tempfile.TemporaryDirectory(dir="/tmp") as pub_td:
                pub_root = Path(pub_td).resolve()
                os.chmod(pub_root, 0o755)
                pub_state = pub_root / "state"
                pub_state.mkdir(mode=0o700)
                pub_gens = pub_root / "gens"
                pub_gens.mkdir(mode=0o755)
                _V11S4.bind_external_generations_root(pub_state, pub_gens, host_id="mac-m2", host_key=HOST_KEY)
                gdir_pub = _V11S4.extract_tree_to_generation_dir(pub_state, parsed1, generations_root=pub_gens)
                distinct_uid = CUR_UID + 10
                # Distinct non-caller account can traverse 0755 external generations_root!
                ok_pub, reason_pub = _V11S4._check_user_can_traverse_path(
                    gdir_pub, target_uid=distinct_uid, target_gids=frozenset({99999})
                )
                self.assertTrue(ok_pub, reason_pub)
                # Group-only 0750 ancestor: symlink's signed group does NOT grant access when account lacks that group,
                # whereas account's supplementary group DOES grant access even if symlink's signed group differs!
                grp_parent = pub_root / "grp-only"
                grp_parent.mkdir(mode=0o750)
                grp_parent_gid = os.lstat(grp_parent).st_gid
                grp_gens = grp_parent / "gens"
                grp_gens.mkdir(mode=0o755)
                _V11S4.bind_external_generations_root(pub_state, grp_gens, host_id="mac-m2", host_key=HOST_KEY)
                gdir_grp = _V11S4.extract_tree_to_generation_dir(pub_state, parsed1, generations_root=grp_gens)
                # Negative: signed symlink group == grp_parent_gid, but account's real gids do NOT include grp_parent_gid!
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_m2_neg:
                    _V11S4.apply_v11_user_entries(
                        pub_state,
                        goal_sym,
                        staged_blobs={},
                        staged_trees={tsha1: os.fspath(gdir_grp)},
                        generations_root=grp_gens,
                        owner_group_resolver=lambda _u, _g: (distinct_uid, grp_parent_gid),
                        user_gids_resolver=lambda _u, _uid: frozenset({grp_parent_gid + 77}),
                        now=NOW,
                    )
                self.assertEqual(cm_m2_neg.exception.code, "generation_not_traversable")
                # Positive: supplementary group includes grp_parent_gid even when signed group differs!
                ok_supp, reason_supp = _V11S4._check_user_can_traverse_path(
                    gdir_grp, target_uid=distinct_uid, target_gids=frozenset({grp_parent_gid + 77, grp_parent_gid})
                )
                self.assertTrue(ok_supp, reason_supp)

            # Now test end-to-end traversable --generations-root outside 0700 state_dir!
            kr = _make_tuf_keyring()
            state_pub = root / "state-pub"
            gens_pub = root / "public-generations"
            _DV.init_device_state(
                state_pub,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-pub",
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                generations_root=gens_pub,
                now=NOW,
            )
            self.assertEqual(stat.S_IMODE(os.lstat(state_pub).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(gens_pub).st_mode), 0o755)
            self.assertTrue((gens_pub / _V11S4.GENERATIONS_OWNER_FILENAME).is_file())
            goal_pub = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": tsha1, "file_count": 1, "total_bytes": len(t1)}},
                symlinks={
                    os.fspath(home / "a-pub"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "sk", "relpath": "a"},
                    }
                },
                tier="operator",
                local_yes_required=False,
            )
            rel_pub = root / "rel-pub"
            _write_v11_release_dir(
                rel_pub, kr=kr, version=1, host_id="mac-pub", policy_tar_bytes=pol, goal_doc=goal_pub, trees={tsha1: t1}
            )
            acc_pub = _DV.verify_and_apply_release(state_pub, release_source=rel_pub, now=NOW)
            self.assertEqual(acc_pub["status"], "applied")
            self.assertTrue((gens_pub / f"sha256-{tsha1.split(':', 1)[1]}" / "a" / "SKILL.md").is_file())
            self.assertFalse((state_pub / "generations").exists())
            app_pub = _DV.apply_v11_user_state(state_pub, now=NOW)
            self.assertEqual(app_pub["status"], "applied")
            self.assertEqual(os.readlink(home / "a-pub"), os.fspath(gens_pub / f"sha256-{tsha1.split(':', 1)[1]}" / "a"))
            self.assertEqual(_DV.doctor_device_state(state_pub, now=NOW)["status"], "ok")

    def test_h4_h5_m1_m2_m3_m4_m5_m7_m9_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")

            # M1: Reject world-writable mode (0666), GNU longname ('L'), and trailing non-NUL garbage!
            ww_tar = _build_tar({"a.txt": (0o666, b"hi")})
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_ww:
                _V11S4.parse_and_validate_tree_archive(
                    ww_tar, expected_sha256=_sha256_pref(ww_tar), expected_file_count=1, expected_total_bytes=len(ww_tar)
                )
            self.assertEqual(cm_ww.exception.code, "tar_unsafe")

            good_tar = _build_tar({"a.txt": (0o644, b"hi")})
            garb_tar = good_tar[:-1] + b"X"
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_g:
                _V11S4.parse_and_validate_tree_archive(
                    garb_tar, expected_sha256=_sha256_pref(garb_tar), expected_file_count=1, expected_total_bytes=len(garb_tar)
                )
            self.assertEqual(cm_g.exception.code, "tar_unsafe")

            # M2: Reject case-variant implicit parent directory spellings (`Skills/a.md` + `skills/b.md`)!
            case_parent_tar = _build_tar({"Skills/a.md": (0o644, b"1"), "skills/b.md": (0o644, b"2")})
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m2:
                _V11S4.parse_and_validate_tree_archive(
                    case_parent_tar,
                    expected_sha256=_sha256_pref(case_parent_tar),
                    expected_file_count=2,
                    expected_total_bytes=len(case_parent_tar),
                )
            self.assertEqual(cm_m2.exception.code, "tar_unsafe")

            # M4: Line-ending-only (CRLF vs LF) and trailing-newline-only diffs MUST be non-empty!
            d_crlf, _, t_crlf = _V11S4._format_unified_diff_bounded(b"a\nb\n", b"a\r\nb\r\n", label="f.txt", budget_remaining=4096)
            self.assertTrue(d_crlf and "<CRLF>" in d_crlf and not t_crlf, d_crlf)
            d_nl, _, t_nl = _V11S4._format_unified_diff_bounded(b"hello\n", b"hello", label="f.txt", budget_remaining=4096)
            self.assertTrue(d_nl and "No newline at end of file" in d_nl and not t_nl, d_nl)

            # M5/M6: Truncation notices strictly fit within budget_remaining and report was_truncated=True!
            big_a = "\n".join(f"line-{i}" for i in range(400)).encode("utf-8")
            big_b = "\n".join(f"changed-{i}" for i in range(400)).encode("utf-8")
            d_trunc, used_trunc, was_trunc = _V11S4._format_unified_diff_bounded(big_a, big_b, label="big.txt", budget_remaining=200)
            self.assertLessEqual(used_trunc, 200)
            self.assertLessEqual(len(d_trunc.encode("utf-8")), 200)
            self.assertTrue(was_trunc)

            # H5: _rmtree_at_dfd_readonly deletes read-only tree WITHOUT chmodding surviving external hardlink!
            ext_file = root / "external-survivor.txt"
            ext_file.write_bytes(b"keep mode")
            os.chmod(ext_file, 0o444)
            ro_dir = root / "ro-gen"
            ro_dir.mkdir(mode=0o700)
            os.link(ext_file, ro_dir / "linked.txt")
            os.chmod(ro_dir, 0o555)
            p_dfd = os.open(os.fspath(root), _V11S4._O_DIR_NOFOLLOW)
            try:
                p_st = os.fstat(p_dfd)
                ok_rm = _V11S4._rmtree_at_dfd_readonly(
                    p_dfd, "ro-gen", expected_dev=p_st.st_dev, expected_mnt_id=_V11S4._read_linux_fd_mount_id(p_dfd)
                )
            finally:
                os.close(p_dfd)
            self.assertTrue(ok_rm)
            self.assertFalse(ro_dir.exists())
            self.assertEqual(stat.S_IMODE(os.lstat(ext_file).st_mode), 0o444, "H5: external hardlink mode must not change")

            # M7 + codex-bot P2 #3: Absent file & symlink tombstones with missing parent succeed cleanly!
            goal_m7 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={os.fspath(home / "no-such-dir" / "gone.txt"): {"state": "absent"}},
                symlinks={os.fspath(home / "no-such-dir" / "gone-link"): {"state": "absent"}},
            )
            rep_m7 = _V11S4.apply_v11_user_entries(state, goal_m7, staged_blobs={}, staged_trees={}, now=NOW)
            self.assertEqual(rep_m7["tombstones_removed"], [])

            # M3: Guarded sweep retains ledger row & target tree when parent verification fails (symlinked parent)!
            t1 = _build_tar({"s1/SKILL.md": (0o644, b"1")})
            tsha1 = _sha256_pref(t1)
            parsed1 = _V11S4.parse_and_validate_tree_archive(
                t1, expected_sha256=tsha1, expected_file_count=1, expected_total_bytes=len(t1)
            )
            gdir1 = _V11S4.extract_tree_to_generation_dir(state, parsed1)
            real_sub = home / "real-sub"
            real_sub.mkdir()
            sym_parent = home / "sym-parent"
            sym_parent.symlink_to(real_sub)
            _V11S4.write_managed_links_ledger(
                state,
                [_V11S4.ManagedLinkRow(os.fspath(sym_parent / "s1"), "dotfiles", "sk", tsha1, "s1", f"{gdir1}/s1", CUR_USER)],
            )
            rep_m3 = _V11S4.apply_v11_user_entries(
                state, _build_v11_goal(policy_tar_bytes=pol), staged_blobs={}, staged_trees={}, now=NOW
            )
            self.assertFalse(rep_m3["sweep_complete"])
            self.assertEqual(len(rep_m3["unresolved_sweep"]), 1)
            self.assertTrue(gdir1.is_dir(), "M3: unresolved sweep row must protect its generation tree from GC")
            self.assertEqual(len(_V11S4.read_managed_links_ledger(state)), 1)

            # M4 (R2): Simulated cross-device (EXDEV) backup MUST fail closed BEFORE displacing the live entry!
            exdev_f = home / "exdev.txt"
            exdev_f.write_bytes(b"cross-device-payload\n")
            handle = _V11S4.open_parent_nofollow_verified(os.fspath(exdev_f), state_dir=state)
            def _fake_exdev(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            try:
                with mock.patch.object(os, "rename", side_effect=_fake_exdev):
                    with self.assertRaises(_V11S4.V11Stage4Error) as cm_exdev:
                        _V11S4._backup_displaced_entry(state, handle, os.fspath(exdev_f), now=NOW)
            finally:
                os.close(handle.dir_fd)
            self.assertEqual(cm_exdev.exception.code, "cross_device_unsupported")
            self.assertTrue(exdev_f.exists(), "M4: live entry must NEVER be displaced on EXDEV")
            self.assertEqual(exdev_f.read_bytes(), b"cross-device-payload\n")

    def test_m6_ordinary_v11_accept_without_briefing_sha_m8_bundle_inventory_and_m10_readoption_scope(self) -> None:
        kr = _make_tuf_keyring()
        pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            anchor = root / "anchor.json"
            _DV.init_device_state(
                state,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-m6",
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                bootstrap_owner_keys=(OWNER_KEY,),
                rollback_anchor_path=anchor,
                now=NOW,
            )
            # M10: First adopt v9 baseline with a service, then re-adopt v11 changing that service!
            v9_base = {
                "schema_version": 9,
                "host": HOST_KEY,
                "domains": {
                    "device-trust": {
                        "coverage": "comprehensive",
                        "entries": {
                            "advisor-key": {OWNER_KEY: {"role": "owner", "state": "present"}},
                            "agent": {"tendcf-agent": {"sha256": "sha256:" + "d" * 64, "state": "present", "version": "ops-v1.0.0"}},
                            "policy-tree": {"tree": {"sha256": _sha256_pref(pol), "state": "present"}},
                            "supervisor": {"host": {"name": "launchd", "state": "present"}},
                            "trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}},
                        },
                    },
                    "supervision": {
                        "coverage": "comprehensive",
                        "entries": {
                            "service": {
                                "com.tendcf.demo.main": {
                                    "bundle": "demo",
                                    "command": ["/usr/bin/old-demo"],
                                    "working_dir": "/",
                                    "unit": {"launchd": {"domain": "system", "keep_alive": True, "run_at_load": True}},
                                    "run_as": "demo",
                                    "state": "present",
                                }
                            }
                        },
                    },
                },
            }
            rel_v9 = root / "rel-v9"
            _write_v11_release_dir(rel_v9, kr=kr, version=1, host_id="mac-m6", policy_tar_bytes=pol, goal_doc=v9_base)
            p1 = _DV.propose_release(
                state, release_source=rel_v9, confirmed_domains=["device-trust", "supervision"], allow_same_fs_anchor=True, now=NOW
            )
            r1 = _sign_approval_record(
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": p1["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": p1["proposed_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            _DV.accept_release(
                state, release_source=rel_v9, record_bytes=r1, confirmed_domains=["device-trust", "supervision"],
                allow_same_fs_anchor=True, now=NOW,
            )

            # M8: A v9 bundle smuggling a targets/blobs/* file MUST be refused!
            b_v9_bad = io.BytesIO()
            good_b9 = _DV.bundle_host_release(rel_v9, host_id="mac-m6")
            with tarfile.open(fileobj=io.BytesIO(good_b9), mode="r:") as src_tf, tarfile.open(
                fileobj=b_v9_bad, mode="w", format=tarfile.USTAR_FORMAT
            ) as dst_tf:
                for m in src_tf.getmembers():
                    ef = src_tf.extractfile(m)
                    assert ef is not None
                    dst_tf.addfile(m, io.BytesIO(ef.read()))
                extra = tarfile.TarInfo(name="targets/blobs/sha256-" + "f" * 64)
                extra.type = tarfile.REGTYPE
                extra.mode = 0o644
                extra.size = 4
                dst_tf.addfile(extra, io.BytesIO(b"evil"))
            with self.assertRaises(_DV.DeviceValidateError) as cm_m8:
                _DV._unpack_host_bundle_safely(b_v9_bad.getvalue(), host_id="mac-m6", dest_dir=root / "unp-m8")
            self.assertEqual(cm_m8.exception.code, "tar_unsafe")

            # M10: Re-adopt 9 -> 11 changing com.tendcf.demo.main command AND adding an ordinary user file!
            f_v1 = b"notes v1\n"
            bsha1 = _sha256_pref(f_v1)
            ord_path = f"/Users/{CUR_USER}/tendcf-test-ordinary-notes.txt"
            v11_ro = {
                "schema_version": 11,
                "host": HOST_KEY,
                "domains": {
                    "device-trust": v9_base["domains"]["device-trust"],
                    "supervision": {
                        "coverage": "comprehensive",
                        "entries": {
                            "service": {
                                "com.tendcf.demo.main": {
                                    "bundle": "demo",
                                    "command": ["/usr/bin/new-demo"],
                                    "working_dir": "/",
                                    "unit": {"launchd": {"domain": "system", "keep_alive": True, "run_at_load": True}},
                                    "run_as": "demo",
                                    "state": "present",
                                }
                            }
                        },
                    },
                    "dotfiles": {
                        "coverage": "comprehensive",
                        "entries": {
                            "file": {
                                ord_path: {
                                    "state": "present",
                                    "bundle": "dotfiles",
                                    "owner": CUR_USER,
                                    "group": CUR_GROUP,
                                    "mode": "0644",
                                    "conflict_policy": "refuse",
                                    "content": {"blob": {"sha256": bsha1, "size_bytes": len(f_v1)}},
                                }
                            }
                        },
                    },
                },
            }
            rel_v11_ro = root / "rel-v11-ro"
            _write_v11_release_dir(
                rel_v11_ro, kr=kr, version=2, host_id="mac-m6", policy_tar_bytes=pol, goal_doc=v11_ro, blobs={bsha1: f_v1}
            )
            p2 = _DV.propose_release(state, release_source=rel_v11_ro, is_readoption=True, allow_same_fs_anchor=True, now=NOW)
            ro_scope = p2["briefing"].get("readoption_scope")
            self.assertIsNotNone(ro_scope, "M10: cross-version re-adoption must include readoption_scope")
            self.assertTrue(ro_scope["display_only"])
            svc_changes = [ch for ch in ro_scope["entry_changes"] if ch["id"] == "com.tendcf.demo.main" and ch["op"] == "modify"]
            self.assertEqual(len(svc_changes), 1, ro_scope)
            # M7: Changed service field values (old -> new command) must be explicitly bound in readoption_scope & summary!
            self.assertEqual(
                svc_changes[0]["changed_fields"]["command"],
                {"op": "modify", "old": ["/usr/bin/old-demo"], "new": ["/usr/bin/new-demo"]},
            )
            self.assertTrue(
                any("/usr/bin/old-demo" in ln and "/usr/bin/new-demo" in ln for ln in p2["briefing"]["summary"]),
                p2["briefing"]["summary"],
            )
            r2 = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": p2["nonce"],
                    "approval_seq": 2,
                    "baseline_sha256": p2["baseline_sha256"],
                    "proposed_sha256": p2["proposed_sha256"],
                    "briefing_sha256": p2["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            _DV.accept_release(
                state, release_source=rel_v11_ro, record_bytes=r2, is_readoption=True, allow_same_fs_anchor=True, now=NOW
            )

            # M6: Ordinary v11 update under `/Users/<CUR_USER>/...` (with real pwd home!) omitting optional briefing_sha256 SUCCEEDS!
            cur_home = pwd.getpwuid(CUR_UID).pw_dir
            if cur_home == f"/Users/{CUR_USER}":
                f_v2 = b"notes v2\n"
                bsha2 = _sha256_pref(f_v2)
                v11_ord = json.loads(json.dumps(v11_ro))
                v11_ord["domains"]["dotfiles"]["entries"]["file"][ord_path]["content"]["blob"] = {
                    "sha256": bsha2,
                    "size_bytes": len(f_v2),
                }
                rel_v11_ord = root / "rel-v11-ord"
                _write_v11_release_dir(
                    rel_v11_ord, kr=kr, version=3, host_id="mac-m6", policy_tar_bytes=pol, goal_doc=v11_ord, blobs={bsha2: f_v2}
                )
                p3 = _DV.propose_release(state, release_source=rel_v11_ord, allow_same_fs_anchor=True, now=NOW)
                self.assertEqual(p3["ceremony_class"], "ordinary")
                r3_no_brief = _sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": p3["nonce"],
                        "approval_seq": 3,
                        "baseline_sha256": p3["baseline_sha256"],
                        "proposed_sha256": p3["proposed_sha256"],
                        "verdict": "accept",
                        "ceremony_class": "ordinary",
                    },
                    SEED_OWNER,
                )
                acc3 = _DV.accept_release(
                    state, release_source=rel_v11_ord, record_bytes=r3_no_brief, allow_same_fs_anchor=True, now=NOW
                )
                self.assertEqual(acc3["status"], "applied")

    def test_r2_astra_h1_h2_h3_h4_m1_m3_m5_m6_hardening(self) -> None:
        kr = _make_tuf_keyring()
        pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            (state / "blobs").mkdir(mode=0o700)
            b1 = b"content-one\n"
            b1_sha = _sha256_pref(b1)
            b1_path = state / "blobs" / f"sha256-{b1_sha.split(':', 1)[1]}"
            b1_path.write_bytes(b1)

            # H1: Hardlinked regular file (st_nlink == 2) MUST NOT have metadata modified in-place!
            hard_target = home / "hard.txt"
            hard_target.write_bytes(b1)
            os.chmod(hard_target, 0o600)
            hard_alias = home / "hard-alias.txt"
            os.link(hard_target, hard_alias)
            goal_h1 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(hard_target): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_h1:
                _V11S4.apply_v11_user_entries(
                    state, goal_h1, staged_blobs={b1_sha: os.fspath(b1_path)}, staged_trees={}, now=NOW
                )
            self.assertEqual(cm_h1.exception.code, "unmanaged_target_conflict")
            self.assertEqual(stat.S_IMODE(os.lstat(hard_alias).st_mode), 0o600)

            # H2: No-replace publication under `refuse` catches concurrent creation instead of clobbering!
            race_file = home / "raced.txt"
            goal_h2 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(race_file): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
            )
            orig_nr = _V11S4._renameat_noreplace
            def _race_create_before_publish(src_dfd, src, dst_dfd, dst):
                race_file.write_bytes(b"concurrent-user-file\n")
                return orig_nr(src_dfd, src, dst_dfd, dst)
            with mock.patch.object(_V11S4, "_renameat_noreplace", side_effect=_race_create_before_publish):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_h2:
                    _V11S4.apply_v11_user_entries(
                        state, goal_h2, staged_blobs={b1_sha: os.fspath(b1_path)}, staged_trees={}, now=NOW
                    )
            self.assertEqual(cm_h2.exception.code, "unmanaged_target_conflict")
            self.assertEqual(race_file.read_bytes(), b"concurrent-user-file\n")
            # Also verify zero temporary sibling files leaked in user parent!
            self.assertEqual([n for n in os.listdir(home) if n.startswith(".tendcf-")], [])

            # H2: Interrupted claim in `<state_dir>/claims/claim-*` is reconciled before retry!
            claims_dir = state / "claims"
            claims_dir.mkdir(mode=0o700, exist_ok=True)
            slot = claims_dir / "claim-interrupted-test"
            slot.mkdir(mode=0o700)
            claimed_victim = home / "restored-after-crash.txt"
            (slot / "entry").write_bytes(b"precious-user-file\n")
            ent_st = os.lstat(slot / "entry")
            (slot / "meta.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "dest_path": os.fspath(claimed_victim),
                        "leaf": claimed_victim.name,
                        "expected_kind": "symlink",  # mismatch -> must restore non-clobbering!
                        "removal_intent": "tombstone_symlink",
                        "domain": "dotfiles",
                        "expected_dev": ent_st.st_dev,
                        "expected_ino": ent_st.st_ino,
                        "owner": CUR_USER,
                        "authorized_scope": "privileged",
                        "allow_privileged": True,
                    }
                ),
                encoding="utf-8",
            )
            # R4 H1: mismatched interrupted claim restores user's replacement AND aborts apply before Phase 1!
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_rec:
                _V11S4.apply_v11_user_entries(
                    state,
                    _build_v11_goal(policy_tar_bytes=pol),
                    staged_blobs={},
                    staged_trees={},
                    now=NOW,
                )
            self.assertEqual(cm_rec.exception.code, "claim_identity_conflict")
            self.assertEqual(claimed_victim.read_bytes(), b"precious-user-file\n")
            self.assertFalse(slot.exists())

            # H3: External generations_root rejects bidirectional overlap, non-empty dir, and foreign state reuse!
            overlap_parent = root / "overlap-gens"
            overlap_parent.mkdir(mode=0o755)
            with self.assertRaises(_DV.DeviceValidateError) as cm_ov:
                _DV.init_device_state(
                    overlap_parent / "nested-state",
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="mac-ov",
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    generations_root=overlap_parent,
                    now=NOW,
                )
            self.assertEqual(cm_ov.exception.code, "usage_error")

            nonempty_gens = root / "nonempty-gens"
            nonempty_gens.mkdir(mode=0o755)
            (nonempty_gens / ("sha256-" + "a" * 64)).mkdir(mode=0o555)
            with self.assertRaises(_DV.DeviceValidateError) as cm_ne:
                _DV.init_device_state(
                    root / "state-ne",
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="mac-ne",
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    generations_root=nonempty_gens,
                    now=NOW,
                )
            self.assertEqual(cm_ne.exception.code, "generations_root_not_empty")
            # Foreign GC on unbound generations_root MUST refuse and NEVER delete preexisting hash-shaped dirs!
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_gc_own:
                _V11S4.gc_v11_content_store(state, keep_blob_shas=set(), keep_tree_shas=set(), generations_root=nonempty_gens)
            self.assertEqual(cm_gc_own.exception.code, "generations_root_owner_mismatch")
            self.assertTrue((nonempty_gens / ("sha256-" + "a" * 64)).is_dir())

            # Two initialized states CANNOT share the same external generations_root!
            shared_gens = root / "shared-gens"
            _DV.init_device_state(
                root / "state-owner1",
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-own1",
                host_key=HOST_KEY,
                max_schema_version=11,
                generations_root=shared_gens,
                now=NOW,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_sh:
                _DV.init_device_state(
                    root / "state-owner2",
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="mac-own2",
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    generations_root=shared_gens,
                    now=NOW,
                )
            self.assertEqual(cm_sh.exception.code, "generations_root_owner_mismatch")

            # H4 + M1: Present -> absent ordinary tombstone preserves previous_owner across commit & restricted apply,
            # bars privileged escalation even when allow_privileged=True, keeps first-adoption ownerless tombstones
            # privileged, AND skips GC with status="incomplete" when a retained generation cannot be read!
            cur_home = pwd.getpwuid(CUR_UID).pw_dir
            if _V11S4._V11C._is_safe_user_home_dir(cur_home) is not None:
                with tempfile.TemporaryDirectory(dir=cur_home, prefix="tendcf-h4-test-") as home_td:
                    h4_root = Path(home_td).resolve()
                    state_h4 = h4_root / "state-h4"
                    _DV.init_device_state(
                        state_h4,
                        bootstrap_root_bytes=kr["root_v1"],
                        host_id="mac-h4",
                        host_key=HOST_KEY,
                        max_schema_version=11,
                        expected_supervisor="launchd",
                        now=NOW,
                    )
                    ord_del_file = h4_root / "ord-delete.txt"
                    ord_del_file.write_bytes(b1)
                    rel_h4_v1 = h4_root / "rel-h4-v1"
                    g_h4_v1 = _build_v11_goal(
                        policy_tar_bytes=pol,
                        files={
                            os.fspath(ord_del_file): {
                                "state": "present",
                                "bundle": "dotfiles",
                                "owner": CUR_USER,
                                "group": CUR_GROUP,
                                "mode": "0644",
                                "conflict_policy": "refuse",
                                "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                            }
                        },
                        tier="operator",
                        local_yes_required=False,
                    )
                    _write_v11_release_dir(
                        rel_h4_v1, kr=kr, version=1, host_id="mac-h4", policy_tar_bytes=pol, goal_doc=g_h4_v1, blobs={b1_sha: b1}
                    )
                    self.assertEqual(_DV.verify_and_apply_release(state_h4, release_source=rel_h4_v1, now=NOW)["status"], "applied")
                    rel_h4_v2 = h4_root / "rel-h4-v2"
                    g_h4_v2 = _build_v11_goal(
                        policy_tar_bytes=pol,
                        files={os.fspath(ord_del_file): {"state": "absent"}},
                        tier="operator",
                        local_yes_required=False,
                    )
                    _write_v11_release_dir(rel_h4_v2, kr=kr, version=2, host_id="mac-h4", policy_tar_bytes=pol, goal_doc=g_h4_v2)
                    self.assertEqual(_DV.verify_and_apply_release(state_h4, release_source=rel_h4_v2, now=NOW)["status"], "applied")

                    # H4: Even with default allow_privileged=True, an ordinary present->absent tombstone refuses
                    # any kernel-resolved escalation onto a privileged surface!
                    with mock.patch.object(_DV._get_v11_stage4(), "_kernel_path_from_fd", return_value="/etc"):
                        with self.assertRaises(_DV.DeviceValidateError) as cm_esc:
                            _DV.apply_v11_user_state(state_h4, allow_privileged=True, now=NOW)
                    self.assertEqual(cm_esc.exception.code, "aliased_privileged_path")
                    self.assertTrue(ord_del_file.exists())

                    # H4: Restricted apply_v11_user_state(allow_privileged=False) SUCCEEDS for ordinary present->absent tombstone!
                    app_h4 = _DV.apply_v11_user_state(state_h4, allow_privileged=False, now=NOW)
                    self.assertEqual(app_h4["status"], "applied")
                    self.assertEqual(app_h4["tombstones_removed"], [os.fspath(ord_del_file)])
                    self.assertFalse(ord_del_file.exists())

                    # H4: First-adoption ownerless tombstone (no prior present owner) is STILL privileged & refused when allow_privileged=False!
                    ownerless_f = h4_root / "ownerless.txt"
                    ownerless_f.write_bytes(b"stay")
                    with self.assertRaises(_V11S4.V11Stage4Error) as cm_ol:
                        _V11S4.apply_v11_user_entries(
                            state_h4,
                            _build_v11_goal(policy_tar_bytes=pol, files={os.fspath(ownerless_f): {"state": "absent"}}),
                            staged_blobs={},
                            staged_trees={},
                            allow_privileged=False,
                            now=NOW,
                        )
                    self.assertEqual(cm_ol.exception.code, "privileged_tombstone_refused")
                    self.assertTrue(ownerless_f.exists())

                    # M1: Corrupt a retained older generation's goal.json -> apply_v11_user_state MUST skip GC & return incomplete!
                    gen_dirs = sorted(d for d in (state_h4 / "gen").iterdir() if d.is_dir() and d.name.startswith("1-"))
                    self.assertEqual(len(gen_dirs), 1)
                    (gen_dirs[0] / "goal.json").write_bytes(b"{corrupt-json")
                    retained_blob_file = state_h4 / "blobs" / f"sha256-{b1_sha.split(':', 1)[1]}"
                    self.assertTrue(retained_blob_file.is_file())
                    app_m1 = _DV.apply_v11_user_state(state_h4, allow_privileged=False, now=NOW)
                    self.assertEqual(app_m1["status"], "applied")
                    self.assertTrue(app_m1["gc_skipped_uncertain"])
                    self.assertTrue(app_m1["gc"]["skipped"])
                    self.assertTrue(app_m1["uncertain_generations"])
                    self.assertTrue(retained_blob_file.is_file(), "M1: uncertain read must skip GC and retain blobs")

            # M3: Linux mount-ID fail-closed & parent-relative generation root verification!
            t_m3 = _build_tar({"a/f.txt": (0o644, b"ok")})
            t_m3_sha = _sha256_pref(t_m3)
            p_m3 = _V11S4.parse_and_validate_tree_archive(
                t_m3, expected_sha256=t_m3_sha, expected_file_count=1, expected_total_bytes=len(t_m3)
            )
            g_m3 = _V11S4.extract_tree_to_generation_dir(state, p_m3)
            with mock.patch.object(_V11S4.sys, "platform", "linux"):
                with mock.patch.object(_V11S4, "_read_linux_fd_mount_id", return_value=None):
                    p_fd = os.open(os.fspath(g_m3.parent), _V11S4._O_DIR_NOFOLLOW)
                    try:
                        p_st = os.fstat(p_fd)
                        self.assertFalse(
                            _V11S4._rmtree_at_dfd_readonly(p_fd, g_m3.name, expected_dev=p_st.st_dev, expected_mnt_id=None)
                        )
                        with self.assertRaises(_V11S4.V11Stage4Error) as cm_m3_none:
                            _V11S4._assert_same_mount(p_st.st_dev, None, p_fd, label="test")
                        self.assertEqual(cm_m3_none.exception.code, "integrity_error")
                    finally:
                        os.close(p_fd)
                # Parent has mnt_id=10, generation root has mnt_id=99 -> MUST catch bind mount at generation root!
                mnt_seq = iter([10, 99])
                with mock.patch.object(_V11S4, "_read_linux_fd_mount_id", side_effect=lambda _fd: next(mnt_seq)):
                    with self.assertRaises(_V11S4.V11Stage4Error) as cm_m3_root:
                        _V11S4._verify_extracted_generation_dir(g_m3, p_m3)
                self.assertEqual(cm_m3_root.exception.code, "integrity_error")

            # M5 + M6: Briefing fails closed on unavailable referenced blob/tree AND binds exact total/displayed/omitted counts!
            missing_sha = "sha256:" + "9" * 64
            g_m5 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(home / "missing-blob.txt"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": missing_sha, "size_bytes": 10}},
                    }
                },
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m5:
                _V11S4.render_v11_briefing_annotations(state, baseline_goal=None, proposed_goal=g_m5, diff=None)
            self.assertEqual(cm_m5.exception.code, "briefing_content_unavailable")

            # M6: Exhausted diff budget still reports exact total_changed, displayed, omitted, and briefing_truncated=True!
            t_big = _build_tar({f"f{i:02d}.txt": (0o644, (f"val-{i}\n" * 20).encode()) for i in range(6)})
            t_big_sha = _sha256_pref(t_big)
            (state / "trees").mkdir(mode=0o700, exist_ok=True)
            (state / "trees" / f"sha256-{t_big_sha.split(':', 1)[1]}.tar").write_bytes(t_big)
            g_m6 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": t_big_sha, "file_count": 6, "total_bytes": len(t_big)}},
            )
            with mock.patch.object(_V11S4, "MAX_BRIEFING_TOTAL_DIFF_BYTES", 250):
                ann_m6, sum_m6 = _V11S4.render_v11_briefing_annotations(
                    state, baseline_goal=None, proposed_goal=g_m6, diff=None
                )
            tstats = ann_m6["tree_diff_stats"]["dotfiles/sk"]
            self.assertEqual(tstats["total_changed"], 6)
            self.assertLess(tstats["displayed"], 6)
            self.assertEqual(tstats["displayed"] + tstats["omitted"], 6)
            self.assertGreater(tstats["omitted"], 0)
            self.assertTrue(tstats["truncated"])
            self.assertTrue(ann_m6["briefing_truncated"])
            self.assertTrue(any("briefing-truncated" in ln for ln in sum_m6), sum_m6)

    def test_r3_astra_h1_h2_h3_h4_h5_m1_m2_m3_m4_m5_m6_hardening(self) -> None:
        kr = _make_tuf_keyring()
        pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            (state / "blobs").mkdir(mode=0o700)
            b1 = b"same-content\n"
            b1_sha = _sha256_pref(b1)
            b1_path = state / "blobs" / f"sha256-{b1_sha.split(':', 1)[1]}"
            b1_path.write_bytes(b1)

            # H1/H2 (R4): Interrupted claim with mismatched (dev, ino) MUST restore AND stop this apply run
            # (NEVER delete the restored replacement in the same apply!); empty slot cleans idempotently (M1)!
            claims_dir = state / "claims"
            claims_dir.mkdir(mode=0o700)
            slot_swap = claims_dir / "claim-swapped-ino"
            slot_swap.mkdir(mode=0o700)
            swapped_dest = home / "swapped-reg.txt"
            (slot_swap / "entry").write_bytes(b"concurrent-replacement\n")
            sw_st = os.lstat(slot_swap / "entry")
            (slot_swap / "meta.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "dest_path": os.fspath(swapped_dest),
                        "leaf": swapped_dest.name,
                        "expected_kind": "reg",
                        "removal_intent": "tombstone_file",
                        "domain": "dotfiles",
                        "expected_dev": sw_st.st_dev,
                        "expected_ino": sw_st.st_ino + 999999,  # mismatched inode!
                        "owner": CUR_USER,
                        "authorized_scope": "privileged",
                        "allow_privileged": True,
                    }
                ),
                encoding="utf-8",
            )
            # Also create a provably empty slot (M1: must clean idempotently without stranding!)
            (claims_dir / "claim-empty-after-mkdir").mkdir(mode=0o700)
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_h1_rec:
                _V11S4.apply_v11_user_entries(
                    state,
                    _build_v11_goal(policy_tar_bytes=pol, files={os.fspath(swapped_dest): {"state": "absent"}}),
                    staged_blobs={},
                    staged_trees={},
                    now=NOW,
                )
            self.assertEqual(cm_h1_rec.exception.code, "claim_identity_conflict")
            self.assertTrue(swapped_dest.exists(), "H1: restored concurrent replacement must NOT be deleted in the same apply")
            self.assertEqual(swapped_dest.read_bytes(), b"concurrent-replacement\n")
            self.assertFalse((claims_dir / "claim-empty-after-mkdir").exists())
            self.assertFalse(slot_swap.exists())
            # Merely omitted regular file from a later goal restores instead of deleting!
            slot_omit = claims_dir / "claim-omitted-reg"
            slot_omit.mkdir(mode=0o700)
            omitted_dest = home / "omitted-reg.txt"
            (slot_omit / "entry").write_bytes(b"do-not-delete-on-omit\n")
            om_st = os.lstat(slot_omit / "entry")
            (slot_omit / "meta.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "dest_path": os.fspath(omitted_dest),
                        "leaf": omitted_dest.name,
                        "expected_kind": "reg",
                        "removal_intent": "tombstone_file",
                        "domain": "dotfiles",
                        "expected_dev": om_st.st_dev,
                        "expected_ino": om_st.st_ino,
                        "owner": CUR_USER,
                        "authorized_scope": "privileged",
                        "allow_privileged": True,
                    }
                ),
                encoding="utf-8",
            )
            rep_omit = _V11S4.apply_v11_user_entries(
                state, _build_v11_goal(policy_tar_bytes=pol), staged_blobs={}, staged_trees={}, now=NOW
            )
            self.assertEqual(rep_omit["recovered_claims"], [f"restored:{omitted_dest}"])
            self.assertEqual(omitted_dest.read_bytes(), b"do-not-delete-on-omit\n")

            # H3: Managed symlink update under refuse MUST NOT clobber a concurrent new occupant!
            t_old = _build_tar({"a/f.txt": (0o644, b"old")})
            t_new = _build_tar({"a/f.txt": (0o644, b"new")})
            sha_old, sha_new = _sha256_pref(t_old), _sha256_pref(t_new)
            g_old = _V11S4.extract_tree_to_generation_dir(
                state,
                _V11S4.parse_and_validate_tree_archive(t_old, expected_sha256=sha_old, expected_file_count=1, expected_total_bytes=len(t_old)),
            )
            g_new = _V11S4.extract_tree_to_generation_dir(
                state,
                _V11S4.parse_and_validate_tree_archive(t_new, expected_sha256=sha_new, expected_file_count=1, expected_total_bytes=len(t_new)),
            )
            sym_h3 = home / "managed-h3"
            sym_h3.symlink_to(f"{g_old}/a")
            _V11S4.write_managed_links_ledger(
                state, [_V11S4.ManagedLinkRow(os.fspath(sym_h3), "dotfiles", "sk", sha_old, "a", f"{g_old}/a", CUR_USER)]
            )
            goal_h3 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": sha_new, "file_count": 1, "total_bytes": len(t_new)}},
                symlinks={
                    os.fspath(sym_h3): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "sk", "relpath": "a"},
                    }
                },
            )
            orig_nr = _V11S4._renameat_noreplace
            def _inject_new_occupant(src_dfd, src, dst_dfd, dst):
                # Simulate concurrent user writing a regular file right after old symlink was claimed!
                sym_h3.write_bytes(b"new-user-occupant\n")
                return orig_nr(src_dfd, src, dst_dfd, dst)
            with mock.patch.object(_V11S4, "_renameat_noreplace", side_effect=_inject_new_occupant):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_h3:
                    _V11S4.apply_v11_user_entries(state, goal_h3, staged_blobs={}, staged_trees={sha_new: os.fspath(g_new)}, now=NOW)
            self.assertEqual(cm_h3.exception.code, "unmanaged_target_conflict")
            self.assertFalse(sym_h3.is_symlink())
            self.assertEqual(sym_h3.read_bytes(), b"new-user-occupant\n")
            # Claimed old symlink is preserved in claims/ (not silently lost)!
            leftover_slots = [p for p in (state / "claims").iterdir() if p.name.startswith("claim-")]
            self.assertEqual(len(leftover_slots), 1)
            self.assertTrue((leftover_slots[0] / "entry").is_symlink())
            shutil.rmtree(leftover_slots[0])

            # H4: Withdrawing write bits (0664 -> 0400) on matching-content file MUST stage a fresh inode (never in-place fchmod)!
            b1_path.write_bytes(b1)
            f_h4 = home / "tighten.txt"
            f_h4.write_bytes(b1)
            os.chmod(f_h4, 0o664)
            old_ino = os.lstat(f_h4).st_ino
            # Hold an open writable fd simulating a prior writer!
            held_wfd = os.open(os.fspath(f_h4), os.O_WRONLY)
            try:
                goal_h4_bak = _build_v11_goal(
                    policy_tar_bytes=pol,
                    files={
                        os.fspath(f_h4): {
                            "state": "present",
                            "bundle": "dotfiles",
                            "owner": CUR_USER,
                            "group": CUR_GROUP,
                            "mode": "0400",
                            "conflict_policy": "backup",
                            "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                        }
                    },
                )
                rep_h4 = _V11S4.apply_v11_user_entries(
                    state, goal_h4_bak, staged_blobs={b1_sha: os.fspath(b1_path)}, staged_trees={}, now=NOW
                )
                self.assertEqual(len(rep_h4["backups_created"]), 1)
                new_st = os.lstat(f_h4)
                self.assertNotEqual(new_st.st_ino, old_ino, "H4: withdrawing write authority must publish a fresh inode")
                self.assertEqual(stat.S_IMODE(new_st.st_mode), 0o400)
                # Prior writer writing to held_wfd CANNOT alter the newly protected file!
                os.write(held_wfd, b"TAMPERED")
                self.assertEqual(f_h4.read_bytes(), b1)
            finally:
                os.close(held_wfd)

            # H5: Explicit privileged tombstone scope on an ordinary home pathname (from prior overwrite policy)
            # MUST be refused in restricted mode (allow_privileged=False) BEFORE touching disk!
            cur_home = pwd.getpwuid(CUR_UID).pw_dir
            if _V11S4._V11C._is_safe_user_home_dir(cur_home) is not None:
                with tempfile.TemporaryDirectory(dir=cur_home, prefix="tendcf-h5-test-") as h5_td:
                    h5_root = Path(h5_td).resolve()
                    h5_state = h5_root / "state"
                    h5_state.mkdir(mode=0o700)
                    h5_file = h5_root / "ord-overwrite.txt"
                    h5_file.write_bytes(b"keep-me\n")
                    prior_ow = _build_v11_goal(
                        policy_tar_bytes=pol,
                        files={
                            os.fspath(h5_file): {
                                "state": "present",
                                "bundle": "dotfiles",
                                "owner": CUR_USER,
                                "group": CUR_GROUP,
                                "mode": "0644",
                                "conflict_policy": "overwrite",
                                "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                            }
                        },
                    )
                    next_abs = _build_v11_goal(policy_tar_bytes=pol, files={os.fspath(h5_file): {"state": "absent"}})
                    tctx_h5 = _V11S4.build_v11_tombstone_context(next_abs, prior_goal_doc=prior_ow)
                    self.assertEqual(
                        tctx_h5["entries"]["dotfiles"]["file"][os.fspath(h5_file)]["authorized_scope"], "privileged"
                    )
                    with self.assertRaises(_V11S4.V11Stage4Error) as cm_h5:
                        _V11S4.apply_v11_user_entries(
                            h5_state,
                            next_abs,
                            staged_blobs={},
                            staged_trees={},
                            tombstone_context=tctx_h5,
                            allow_privileged=False,
                            now=NOW,
                        )
                    self.assertEqual(cm_h5.exception.code, "privileged_tombstone_refused")
                    self.assertTrue(h5_file.exists())

            # M2: Foreign/unbound external generations_root fails BEFORE mutating any destination file (even with skip_gc=True)!
            foreign_gens = root / "foreign-gens"
            foreign_gens.mkdir(mode=0o755)
            untouched_dst = home / "must-not-be-created.txt"
            goal_m2 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(untouched_dst): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m2_pre:
                _V11S4.apply_v11_user_entries(
                    state,
                    goal_m2,
                    staged_blobs={b1_sha: os.fspath(b1_path)},
                    staged_trees={},
                    generations_root=foreign_gens,
                    skip_gc=True,
                    now=NOW,
                )
            self.assertEqual(cm_m2_pre.exception.code, "generations_root_owner_mismatch")
            self.assertFalse(untouched_dst.exists(), "M2: invalid generations_root must fail BEFORE destination mutations")

            # M4/M8: Unrecorded prefix-matching file is REFUSED & PRESERVED; journaled interrupted bind recovers cleanly!
            m4_state = root / "m4-state"
            m4_state.mkdir(mode=0o700)
            m4_st = os.lstat(m4_state)
            m4_gens = root / "m4-gens"
            m4_gens.mkdir(mode=0o755)
            unrecorded_prefix_file = m4_gens / f".tendcf-generations-owner.tmp-{m4_st.st_dev}-{m4_st.st_ino}-999-abc"
            unrecorded_prefix_file.write_bytes(b"unrelated-preexisting")
            with self.assertRaises(_DV.DeviceValidateError) as cm_m8_unrec:
                _DV.init_device_state(
                    m4_state,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="mac-m4",
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    generations_root=m4_gens,
                    now=NOW,
                )
            self.assertEqual(cm_m8_unrec.exception.code, "generations_root_not_empty")
            self.assertTrue(unrecorded_prefix_file.is_file(), "M8: unrelated prefix file must be preserved on refusal")
            unrecorded_prefix_file.unlink()
            recorded_tmp = f".tendcf-generations-owner.tmp-{m4_st.st_dev}-{m4_st.st_ino}-999-abcdef012345"
            rec_tmp_path = m4_gens / recorded_tmp
            rec_tmp_path.write_bytes(b"partial")
            m4_gens_st = os.stat(m4_gens)
            rec_tmp_st = os.lstat(rec_tmp_path)
            (m4_state / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "generations_root": os.path.realpath(os.fspath(m4_gens)),
                        "generations_root_dev": m4_gens_st.st_dev,
                        "generations_root_ino": m4_gens_st.st_ino,
                        "tmp_name": recorded_tmp,
                        "tmp_dev": rec_tmp_st.st_dev,
                        "tmp_ino": rec_tmp_st.st_ino,
                        "state_dir_dev": m4_st.st_dev,
                        "state_dir_ino": m4_st.st_ino,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            os.chmod(m4_state / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME, 0o600)
            _DV.init_device_state(
                m4_state,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-m4",
                host_key=HOST_KEY,
                max_schema_version=11,
                generations_root=m4_gens,
                now=NOW,
            )
            self.assertEqual(sorted(os.listdir(m4_gens)), [_V11S4.GENERATIONS_OWNER_FILENAME])

            # M5/M6: Content-identical 0645->0745 (group/other-x without owner-x -> owner-x added => 0444->0555)
            # AND added empty directory are BOTH counted & rendered in tree_diff_stats!
            t_m5_old = _build_tar({"bin/tool.sh": (0o645, b"#!/bin/sh\necho hi\n")})
            buf_new = io.BytesIO()
            with tarfile.open(fileobj=buf_new, mode="w", format=tarfile.USTAR_FORMAT) as tf_n:
                ti_f = tarfile.TarInfo(name="bin/tool.sh")
                ti_f.mode = 0o745  # 0444 -> 0555 normalized mode change (owner-x bit!), identical bytes!
                ti_f.size = len(b"#!/bin/sh\necho hi\n")
                tf_n.addfile(ti_f, io.BytesIO(b"#!/bin/sh\necho hi\n"))
                ti_d = tarfile.TarInfo(name="empty-dir/")
                ti_d.type = tarfile.DIRTYPE
                ti_d.mode = 0o755
                tf_n.addfile(ti_d)
            t_m5_new = buf_new.getvalue()
            sha_m5_o, sha_m5_n = _sha256_pref(t_m5_old), _sha256_pref(t_m5_new)
            (state / "trees").mkdir(mode=0o700, exist_ok=True)
            (state / "trees" / f"sha256-{sha_m5_o.split(':', 1)[1]}.tar").write_bytes(t_m5_old)
            (state / "trees" / f"sha256-{sha_m5_n.split(':', 1)[1]}.tar").write_bytes(t_m5_new)
            g_m5_o = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": sha_m5_o, "file_count": 1, "total_bytes": len(t_m5_old)}},
            )
            g_m5_n = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": sha_m5_n, "file_count": 1, "total_bytes": len(t_m5_new)}},
            )
            diff_m5 = {
                "hunks": {
                    "dotfiles": {
                        "artifact-tree": {
                            "sk": {
                                "old": g_m5_o["domains"]["dotfiles"]["entries"]["artifact-tree"]["sk"],
                                "new": g_m5_n["domains"]["dotfiles"]["entries"]["artifact-tree"]["sk"],
                            }
                        }
                    }
                }
            }
            ann_m5, _sum_m5 = _V11S4.render_v11_briefing_annotations(
                state, baseline_goal=g_m5_o, proposed_goal=g_m5_n, diff=diff_m5
            )
            self.assertEqual(ann_m5["tree_diff_stats"]["dotfiles/sk"]["total_changed"], 2)
            self.assertIn("mode-change", ann_m5["tree_diffs"]["dotfiles/sk"]["bin/tool.sh"])
            self.assertIn("dir-change", ann_m5["tree_diffs"]["dotfiles/sk"]["empty-dir"])

            # M6: Linux file-level bind mount (different mnt_id on opened regular file fd) caught by _verify_extracted_generation_dir!
            p_m6 = _V11S4.parse_and_validate_tree_archive(
                t_old, expected_sha256=sha_old, expected_file_count=1, expected_total_bytes=len(t_old)
            )
            g_m6 = _V11S4.extract_tree_to_generation_dir(state, p_m6)
            # Call sequence on Linux: parent_dfd (10), gen_dfd outer (10), gen_dfd walk (10), subdir 'a' (10), file ffd 'a/f.txt' (99!)
            mnt_vals = iter([10, 10, 10, 10, 99])
            with mock.patch.object(_V11S4.sys, "platform", "linux"):
                with mock.patch.object(_V11S4, "_read_linux_fd_mount_id", side_effect=lambda _fd: next(mnt_vals)):
                    with self.assertRaises(_V11S4.V11Stage4Error) as cm_m6_file:
                        _V11S4._verify_extracted_generation_dir(g_m6, p_m6)
            self.assertEqual(cm_m6_file.exception.code, "integrity_error")
            self.assertIn("a/f.txt", cm_m6_file.exception.detail)

            # H1 + M3: Tampered tombstone sidecar (preserving goal_sha256) fails release-meta SHA-256 auth,
            # AND incomplete retained canonical goal (missing domains) skips GC!
            state_h1 = root / "state-h1"
            _DV.init_device_state(
                state_h1,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-h1",
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                now=NOW,
            )
            rel_h1_v1 = root / "rel-h1-v1"
            g_h1_v1 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(home / "h1.txt"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
                tier="operator",
                local_yes_required=False,
            )
            _write_v11_release_dir(
                rel_h1_v1, kr=kr, version=1, host_id="mac-h1", policy_tar_bytes=pol, goal_doc=g_h1_v1, blobs={b1_sha: b1}
            )
            self.assertEqual(_DV.verify_and_apply_release(state_h1, release_source=rel_h1_v1, now=NOW)["status"], "applied")
            rel_h1_v2 = root / "rel-h1-v2"
            g_h1_v2 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={os.fspath(home / "h1.txt"): {"state": "absent"}},
                tier="operator",
                local_yes_required=False,
            )
            _write_v11_release_dir(rel_h1_v2, kr=kr, version=2, host_id="mac-h1", policy_tar_bytes=pol, goal_doc=g_h1_v2)
            self.assertEqual(_DV.verify_and_apply_release(state_h1, release_source=rel_h1_v2, now=NOW)["status"], "applied")
            # H1: Tamper with v2's sidecar entry while preserving goal_sha256 -> MUST fail closed!
            cur_gen_dir = state_h1 / os.readlink(state_h1 / "current")
            tctx_file = cur_gen_dir / _V11S4.TOMBSTONE_CONTEXT_FILENAME
            orig_tctx_bytes = tctx_file.read_bytes()
            tampered_doc = json.loads(orig_tctx_bytes.decode("utf-8"))
            tampered_doc["entries"]["dotfiles"]["file"][os.fspath(home / "h1.txt")]["authorized_scope"] = "ordinary"
            tctx_file.write_bytes(json.dumps(tampered_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            with self.assertRaises(_DV.DeviceValidateError) as cm_h1_tamp:
                _DV.apply_v11_user_state(state_h1, now=NOW)
            self.assertEqual(cm_h1_tamp.exception.code, "integrity_error")
            # Restore valid sidecar, then test M3: replace retained gen 1 goal.json with readable canonical incomplete JSON!
            tctx_file.write_bytes(orig_tctx_bytes)
            gen1_dir = sorted(d for d in (state_h1 / "gen").iterdir() if d.is_dir() and d.name.startswith("1-"))[0]
            (gen1_dir / "goal.json").write_bytes(b'{"schema_version":11}')
            app_m3 = _DV.apply_v11_user_state(state_h1, now=NOW)
            self.assertEqual(app_m3["status"], "applied")
            self.assertTrue(app_m3["gc_skipped_uncertain"])
            self.assertTrue(app_m3["gc"]["skipped"])
            self.assertTrue((state_h1 / "blobs" / f"sha256-{b1_sha.split(':', 1)[1]}").is_file())

    def test_r4_astra_h2_m1_m2_m3_m4_m5_m7_m9_l1_hardening(self) -> None:
        _kr = _make_tuf_keyring()
        pol = _build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir()
            b1 = b"payload-r4\n"
            b1_sha = _sha256_pref(b1)
            (state / "blobs").mkdir(mode=0o700)
            b1_path = state / "blobs" / f"sha256-{b1_sha.split(':', 1)[1]}"
            b1_path.write_bytes(b1)

            # M2: Pre-claim .tmp-meta.json-* file (no "entry") inside claim slot recovers cleanly without stranding!
            claims_dir = state / "claims"
            claims_dir.mkdir(mode=0o700)
            pre_slot = claims_dir / "claim-preclaim-tmp"
            pre_slot.mkdir(mode=0o700)
            (pre_slot / ".tmp-meta.json-999-abcdef").write_bytes(b"partial")
            rep_m2 = _V11S4.apply_v11_user_entries(
                state, _build_v11_goal(policy_tar_bytes=pol), staged_blobs={}, staged_trees={}, gc_keep_hashes=(b1_sha,), now=NOW
            )
            self.assertEqual(rep_m2["recovered_claims"], ["cleaned_preclaim:claim-preclaim-tmp"])
            self.assertFalse(pre_slot.exists())

            # M3: Unsafe permissions on <state_dir>/claims MUST fail closed BEFORE mutating destinations!
            os.chmod(claims_dir, 0o777)
            dst_m3 = home / "m3-untouched.txt"
            goal_m3 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(dst_m3): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
            )
            try:
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_m3:
                    _V11S4.apply_v11_user_entries(
                        state, goal_m3, staged_blobs={b1_sha: os.fspath(b1_path)}, staged_trees={}, now=NOW
                    )
                self.assertEqual(cm_m3.exception.code, "integrity_error")
                self.assertFalse(dst_m3.exists())
            finally:
                os.chmod(claims_dir, 0o700)

            # M4: Recovery for managed_symlink_update MUST NOT dispose of old claim if live symlink has same target text
            # but a DIFFERENT inode than the privately staged symlink!
            t1 = _build_tar({"a/f.txt": (0o644, b"1")})
            sha1 = _sha256_pref(t1)
            g1 = _V11S4.extract_tree_to_generation_dir(
                state,
                _V11S4.parse_and_validate_tree_archive(t1, expected_sha256=sha1, expected_file_count=1, expected_total_bytes=len(t1)),
            )
            sym_m4 = home / "same-target-other-ino"
            sym_m4.symlink_to(f"{g1}/a")
            live_other_st = os.lstat(sym_m4)
            slot_m4 = claims_dir / "claim-sym-m4"
            slot_m4.mkdir(mode=0o700)
            os.symlink(f"{g1}/a", slot_m4 / "entry")
            old_ent_st = os.lstat(slot_m4 / "entry")
            (slot_m4 / "meta.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "dest_path": os.fspath(sym_m4),
                        "leaf": sym_m4.name,
                        "expected_kind": "symlink",
                        "removal_intent": "managed_symlink_update",
                        "domain": "dotfiles",
                        "expected_dev": old_ent_st.st_dev,
                        "expected_ino": old_ent_st.st_ino,
                        "expected_target": f"{g1}/a",
                        "new_staged_dev": live_other_st.st_dev,
                        "new_staged_ino": live_other_st.st_ino + 123456,  # different inode!
                        "new_expected_target": f"{g1}/a",
                        "new_target_uid": CUR_UID,
                        "new_target_gid": CUR_GID,
                        "owner": CUR_USER,
                        "authorized_scope": "privileged",
                        "allow_privileged": True,
                    }
                ),
                encoding="utf-8",
            )
            goal_m4 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"sk": {"state": "present", "sha256": sha1, "file_count": 1, "total_bytes": len(t1)}},
                symlinks={
                    os.fspath(sym_m4): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "sk", "relpath": "a"},
                    }
                },
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m4:
                _V11S4.apply_v11_user_entries(state, goal_m4, staged_blobs={}, staged_trees={sha1: os.fspath(g1)}, now=NOW)
            self.assertEqual(cm_m4.exception.code, "pending_claim_recovery_required")
            self.assertTrue((slot_m4 / "entry").is_symlink(), "M4: old claim must be preserved when live inode differs")
            self.assertEqual(os.lstat(sym_m4).st_ino, live_other_st.st_ino)
            shutil.rmtree(slot_m4)

            # M5: Missing configured external generations_root in gc_v11_content_store MUST fail closed
            # and NEVER fall back to internal state_dir/generations or proceed to blob GC!
            missing_ext_gens = root / "deleted-ext-gens"
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m5:
                _V11S4.gc_v11_content_store(state, keep_blob_shas=set(), keep_tree_shas=set(), generations_root=missing_ext_gens)
            self.assertEqual(cm_m5.exception.code, "integrity_error")
            self.assertTrue(g1.is_dir(), "M5: internal generations must NOT be touched when external root is missing")
            self.assertTrue(b1_path.is_file(), "M5: blobs must NOT be collected when external root is missing")

            # L1: Vanished-old-link branch in _replace_managed_symlink_via_claim syncs BOTH handle.dir_fd and work_dfd!
            sym_l1 = home / "vanished-l1"
            sym_l1.symlink_to(f"{g1}/a")
            l1_live_st = os.lstat(sym_l1)
            sym_l1.unlink()  # vanished before claim!
            work_dir = state / "work"
            work_dir.mkdir(mode=0o700, exist_ok=True)
            work_dfd = os.open(os.fspath(work_dir), _V11S4._O_DIR_NOFOLLOW)
            h_l1 = _V11S4.open_parent_nofollow_verified(os.fspath(sym_l1), state_dir=state)
            fsynced_fds: list[int] = []
            orig_fsync = _V11S4._fsync_fd
            def _track_fsync(fd):
                fsynced_fds.append(fd)
                return orig_fsync(fd)
            try:
                os.symlink(f"{g1}/a", "tmp-l1", dir_fd=work_dfd)
                with mock.patch.object(_V11S4, "_fsync_fd", side_effect=_track_fsync):
                    _V11S4._replace_managed_symlink_via_claim(
                        h_l1,
                        work_dfd=work_dfd,
                        tmp_lnk="tmp-l1",
                        live_st=l1_live_st,
                        expected_kind="symlink",
                        expected_old_target=f"{g1}/a",
                        new_expected_target=f"{g1}/a",
                        target_uid=CUR_UID,
                        target_gid=CUR_GID,
                        domain="dotfiles",
                        state_dir=state,
                        generations_root=None,
                        dest_label=os.fspath(sym_l1),
                        owner=CUR_USER,
                        allow_privileged=True,
                    )
                self.assertIn(h_l1.dir_fd, fsynced_fds)
                self.assertIn(work_dfd, fsynced_fds)
            finally:
                os.close(h_l1.dir_fd)
                os.close(work_dfd)

    def test_r4_astra_home_dependent_h2_m1_m7_m9_hardening(self) -> None:
        """Regression tests for Astra R4 H2/M1/M7/M9 split cleanly with explicit skipTest (R5 L1)."""
        cur_home = pwd.getpwuid(CUR_UID).pw_dir
        if _V11S4._V11C._is_safe_user_home_dir(cur_home) is None:
            self.skipTest(f"current user home {cur_home!r} is not a recognized safe user home")
        kr = _make_tuf_keyring()
        pol = _build_tar({"policy/promises.cf": (0o644, b"body common control {}\n")})
        b1 = b"r4-payload\n"
        b1_sha = _sha256_pref(b1)
        with tempfile.TemporaryDirectory(dir=cur_home, prefix="tendcf-r4-h2-") as h2_td:
            h2_root = Path(h2_td).resolve()
            target_f = h2_root / "shared-target.txt"
            target_f.write_bytes(b1)

            def _run_two_step_consented(tag: str, v1_cp: str) -> tuple[Path, Path, Path]:
                st_d = h2_root / f"st-{tag}"
                anc_p = h2_root / f"anc-{tag}.json"
                _DV.init_device_state(
                    st_d,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id=f"mac-{tag}",
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    expected_supervisor="launchd",
                    bootstrap_owner_keys=(OWNER_KEY,),
                    rollback_anchor_path=anc_p,
                    now=NOW,
                )
                g1_doc = _build_v11_goal(
                    policy_tar_bytes=pol,
                    files={
                        os.fspath(target_f): {
                            "state": "present",
                            "bundle": "dotfiles",
                            "owner": CUR_USER,
                            "group": CUR_GROUP,
                            "mode": "0644",
                            "conflict_policy": v1_cp,
                            "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                        }
                    },
                    tier="consented",
                    local_yes_required=True,
                )
                r1_dir = h2_root / f"rel1-{tag}"
                _write_v11_release_dir(
                    r1_dir, kr=kr, version=1, host_id=f"mac-{tag}", policy_tar_bytes=pol, goal_doc=g1_doc, blobs={b1_sha: b1}
                )
                p1 = _DV.propose_release(
                    st_d, release_source=r1_dir, confirmed_domains=["device-trust", "dotfiles"], allow_same_fs_anchor=True, now=NOW
                )
                rec1 = _sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": p1["nonce"],
                        "approval_seq": 1,
                        "proposed_sha256": p1["proposed_sha256"],
                        "briefing_sha256": p1["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": "baseline",
                    },
                    SEED_OWNER,
                )
                _DV.accept_release(
                    st_d, release_source=r1_dir, record_bytes=rec1, confirmed_domains=["device-trust", "dotfiles"],
                    allow_same_fs_anchor=True, now=NOW,
                )
                g2_doc = _build_v11_goal(
                    policy_tar_bytes=pol,
                    files={os.fspath(target_f): {"state": "absent"}},
                    tier="consented",
                    local_yes_required=True,
                )
                r2_dir = h2_root / f"rel2-{tag}"
                _write_v11_release_dir(
                    r2_dir, kr=kr, version=2, host_id=f"mac-{tag}", policy_tar_bytes=pol, goal_doc=g2_doc
                )
                p2 = _DV.propose_release(st_d, release_source=r2_dir, allow_same_fs_anchor=True, now=NOW)
                rec2 = _sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": p2["nonce"],
                        "approval_seq": 2,
                        "baseline_sha256": p2["baseline_sha256"],
                        "proposed_sha256": p2["proposed_sha256"],
                        "briefing_sha256": p2["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": p2["ceremony_class"],
                    },
                    SEED_OWNER,
                )
                _DV.accept_release(st_d, release_source=r2_dir, record_bytes=rec2, allow_same_fs_anchor=True, now=NOW)
                return st_d, anc_p, r2_dir

            st_ord, _anc_ord, _r2_ord = _run_two_step_consented("ord", "refuse")
            st_priv, anc_priv, r2_priv = _run_two_step_consented("priv", "overwrite")

            # H2: Substitute an internally consistent (release-meta.json, v11-tombstone-context.json) pair
            # from the ordinary history into the anchored overwrite history's generation dir -> MUST be refused!
            gen_ord = st_ord / os.readlink(st_ord / "current")
            gen_priv = st_priv / os.readlink(st_priv / "current")
            orig_priv_meta = (gen_priv / "release-meta.json").read_bytes()
            orig_priv_tctx = (gen_priv / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes()

            # Craft a consistent pair using ord's tombstone context + priv's host_id/targets_sha256!
            ord_tctx_bytes = (gen_ord / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes()
            priv_meta_doc = json.loads(orig_priv_meta.decode("utf-8"))
            priv_meta_doc["v11_tombstone_context_sha256"] = hashlib.sha256(ord_tctx_bytes).hexdigest()
            (gen_priv / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(ord_tctx_bytes)
            (gen_priv / "release-meta.json").write_bytes(
                json.dumps(priv_meta_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_h2_sub:
                _DV.apply_v11_user_state(st_priv, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(cm_h2_sub.exception.code, "integrity_error")
            # Restore authentic pair!
            (gen_priv / "release-meta.json").write_bytes(orig_priv_meta)
            (gen_priv / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(orig_priv_tctx)

            # M1: Deleting v11-tombstone-context.json inside a candidate generation dir fails _verify_candidate_generation_dir!
            cfg_p = _DV._load_device_config(st_priv)
            hwm_p = _DV._TUF.HighWaterMarkState.from_bytes((st_priv / "hwm.json").read_bytes())
            g2_loaded = json.loads((gen_priv / "goal.json").read_bytes().decode("utf-8"))
            (gen_priv / _V11S4.TOMBSTONE_CONTEXT_FILENAME).unlink()
            with self.assertRaises(_DV.DeviceValidateError) as cm_m1_rf:
                _DV._verify_candidate_generation_dir(
                    st_priv,
                    cfg=cfg_p,
                    hwm=hwm_p,
                    rel_dir_name=gen_priv.name,
                    expected_gen_name=gen_priv.name,
                    expected_proposed_sha=_DV._AE.canonical_sha256(g2_loaded),
                )
            self.assertEqual(cm_m1_rf.exception.code, "reconcile_ambiguous")
            (gen_priv / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(orig_priv_tctx)

            # M7: An unidentifiable `.prepared-bogus` dir under gen/ marks GC uncertain & skips collection!
            bogus_prep = st_priv / "gen" / ".prepared-bogus"
            shutil.copytree(gen_priv, bogus_prep)
            eff_r = _DV._load_effective_root_for_hwm(st_priv, hwm_p)
            _keep_m7, unc_m7 = _DV._collect_retained_v11_generation_hashes_locked(
                st_priv, cfg=cfg_p, eff_root=eff_r, pending_actuation=None
            )
            self.assertTrue(any(u["generation"] == ".prepared-bogus" for u in unc_m7), unc_m7)
            shutil.rmtree(bogus_prep)

            # M9: Unified tombstone context size bound rejects oversized context on BOTH reader AND writer!
            with mock.patch.object(_DV, "MAX_TOMBSTONE_CONTEXT_BYTES", 64):
                with self.assertRaises(_DV.DeviceValidateError) as cm_m9_rd:
                    _DV.verify_current_generation(st_priv, config=cfg_p, hwm=hwm_p, require_hwm_match=True)
                self.assertEqual(cm_m9_rd.exception.code, "integrity_error")

            # Writer bound: install v3 with a long-named entry (empty tombstone context), then propose/accept v4
            # removing it under a bound slightly larger than v3's empty context but smaller than v4's context!
            m9_blob_bytes = b"m9-writer-bound\n"
            m9_blob_sha = f"sha256:{hashlib.sha256(m9_blob_bytes).hexdigest()}"
            m9_long_path = os.fspath(h2_root / (("m9_" * 30) + "file.txt"))
            g3_m9 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    m9_long_path: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": m9_blob_sha, "size_bytes": len(m9_blob_bytes)}},
                    }
                },
                tier="consented",
                local_yes_required=True,
            )
            r3_dir = h2_root / "rel3-m9"
            _write_v11_release_dir(
                r3_dir,
                kr=kr,
                version=3,
                host_id="mac-priv",
                policy_tar_bytes=pol,
                goal_doc=g3_m9,
                blobs={m9_blob_sha: m9_blob_bytes},
            )
            p3 = _DV.propose_release(st_priv, release_source=r3_dir, allow_same_fs_anchor=True, now=NOW)
            rec3 = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": p3["nonce"],
                    "approval_seq": 3,
                    "baseline_sha256": p3["baseline_sha256"],
                    "proposed_sha256": p3["proposed_sha256"],
                    "briefing_sha256": p3["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": p3["ceremony_class"],
                },
                SEED_OWNER,
            )
            _DV.accept_release(st_priv, release_source=r3_dir, record_bytes=rec3, allow_same_fs_anchor=True, now=NOW)
            v3_tctx_len = len((st_priv / os.readlink(st_priv / "current") / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes())

            g4_m9 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={m9_long_path: {"state": "absent"}},
                tier="consented",
                local_yes_required=True,
            )
            r4_dir = h2_root / "rel4-m9"
            _write_v11_release_dir(
                r4_dir, kr=kr, version=4, host_id="mac-priv", policy_tar_bytes=pol, goal_doc=g4_m9
            )
            with mock.patch.object(_DV, "MAX_TOMBSTONE_CONTEXT_BYTES", v3_tctx_len + 16):
                p4 = _DV.propose_release(st_priv, release_source=r4_dir, allow_same_fs_anchor=True, now=NOW)
                rec4 = _sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": p4["nonce"],
                        "approval_seq": 4,
                        "baseline_sha256": p4["baseline_sha256"],
                        "proposed_sha256": p4["proposed_sha256"],
                        "briefing_sha256": p4["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": p4["ceremony_class"],
                    },
                    SEED_OWNER,
                )
                with self.assertRaises(_DV.DeviceValidateError) as cm_m9:
                    _DV.accept_release(st_priv, release_source=r4_dir, record_bytes=rec4, allow_same_fs_anchor=True, now=NOW)
                self.assertEqual(cm_m9.exception.code, "tombstone_context_too_large")
            # v3 remains committed because v4 failed BEFORE commit!
            hwm_after_m9 = _DV._TUF.HighWaterMarkState.from_bytes((st_priv / "hwm.json").read_bytes())
            self.assertEqual(hwm_after_m9.targets_version, 3)

    def test_r5_astra_unconditional_m4_m5_m6_hardening(self) -> None:
        """Unconditional regression tests for Astra R5 M4 (historical root provenance), M5 (bind identity), and M6 (v11 witness budget)."""
        kr = _make_tuf_keyring()
        with tempfile.TemporaryDirectory(prefix="tendcf-r5-uncond-") as td:
            root = Path(td).resolve()

            # M4: Historical root version != eff_root.version has no authenticated digest provenance -> fail closed!
            st_m4 = root / "st-m4"
            _DV.init_device_state(
                st_m4,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-m4",
                host_key=HOST_KEY,
                max_schema_version=11,
                now=NOW,
            )
            eff_v1 = _DV._load_effective_root_for_hwm(st_m4, None)
            self.assertEqual(_DV._load_trusted_root_for_gen_version(st_m4, root_version=1, eff_root=eff_v1).version, 1)
            # Even with a local roots/0.root.json or forged roots/1.root.json when eff_root is v2, fail closed!
            fake_eff_v2 = types.SimpleNamespace(version=2, keys=eff_v1.keys, roles=eff_v1.roles)
            with self.assertRaises(_DV.DeviceValidateError) as cm_m4:
                _DV._load_trusted_root_for_gen_version(st_m4, root_version=1, eff_root=fake_eff_v2)
            self.assertEqual(cm_m4.exception.code, "integrity_error")

            # M5: External generations_root bind recovery verifies external dir AND staged object identity (and hard-link inode match)!
            st_m5 = root / "st-m5"
            st_m5.mkdir(mode=0o700)
            st_m5_stat = os.stat(st_m5)
            gens_m5 = root / "gens-m5"
            gens_m5.mkdir(mode=0o755)
            gens_m5_stat = os.stat(gens_m5)
            tmp_name = f".tendcf-generations-owner.tmp-{st_m5_stat.st_dev}-{st_m5_stat.st_ino}-777-abcdef012345"
            tmp_file = gens_m5 / tmp_name
            tmp_file.write_bytes(b"precious-same-owner-file\n")
            tmp_stat = os.lstat(tmp_file)

            # (a) Ambiguous journal (tmp_dev=None, tmp_ino=None) preserves file & refuses!
            (st_m5 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "generations_root": os.path.realpath(os.fspath(gens_m5)),
                        "generations_root_dev": gens_m5_stat.st_dev,
                        "generations_root_ino": gens_m5_stat.st_ino,
                        "tmp_name": tmp_name,
                        "tmp_dev": None,
                        "tmp_ino": None,
                        "state_dir_dev": st_m5_stat.st_dev,
                        "state_dir_ino": st_m5_stat.st_ino,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            os.chmod(st_m5 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME, 0o600)
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m5_amb:
                _V11S4.bind_external_generations_root(st_m5, gens_m5, host_id="mac-m5", host_key=HOST_KEY)
            self.assertEqual(cm_m5_amb.exception.code, "generations_root_bind_incomplete")
            self.assertTrue(tmp_file.is_file())

            # (b) Wrong staged inode preserves file & refuses!
            (st_m5 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "generations_root": os.path.realpath(os.fspath(gens_m5)),
                        "generations_root_dev": gens_m5_stat.st_dev,
                        "generations_root_ino": gens_m5_stat.st_ino,
                        "tmp_name": tmp_name,
                        "tmp_dev": tmp_stat.st_dev,
                        "tmp_ino": tmp_stat.st_ino + 999999,
                        "state_dir_dev": st_m5_stat.st_dev,
                        "state_dir_ino": st_m5_stat.st_ino,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m5_ino:
                _V11S4.bind_external_generations_root(st_m5, gens_m5, host_id="mac-m5", host_key=HOST_KEY)
            self.assertEqual(cm_m5_ino.exception.code, "generations_root_bind_incomplete")
            self.assertTrue(tmp_file.is_file())

            # (c) Exact matching dir + object identity cleans up & binds!
            (st_m5 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "generations_root": os.path.realpath(os.fspath(gens_m5)),
                        "generations_root_dev": gens_m5_stat.st_dev,
                        "generations_root_ino": gens_m5_stat.st_ino,
                        "tmp_name": tmp_name,
                        "tmp_dev": tmp_stat.st_dev,
                        "tmp_ino": tmp_stat.st_ino,
                        "state_dir_dev": st_m5_stat.st_dev,
                        "state_dir_ino": st_m5_stat.st_ino,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            owner_marker = _V11S4.bind_external_generations_root(st_m5, gens_m5, host_id="mac-m5", host_key=HOST_KEY)
            self.assertEqual(sorted(os.listdir(gens_m5)), [_V11S4.GENERATIONS_OWNER_FILENAME])

            # (d) Both owner marker & staging file exist: DIFFERENT inode -> preserve & refuse; SAME hard-link inode -> unlink!
            tmp_diff = gens_m5 / tmp_name
            tmp_diff.write_bytes(b"unrelated-file\n")
            (st_m5 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "generations_root": os.path.realpath(os.fspath(gens_m5)),
                        "generations_root_dev": gens_m5_stat.st_dev,
                        "generations_root_ino": gens_m5_stat.st_ino,
                        "tmp_name": tmp_name,
                        "tmp_dev": None,
                        "tmp_ino": None,
                        "state_dir_dev": st_m5_stat.st_dev,
                        "state_dir_ino": st_m5_stat.st_ino,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m5_hl:
                _V11S4.bind_external_generations_root(st_m5, gens_m5, host_id="mac-m5", host_key=HOST_KEY)
            self.assertEqual(cm_m5_hl.exception.code, "generations_root_bind_incomplete")
            self.assertTrue(tmp_diff.is_file())
            tmp_diff.unlink()
            os.link(owner_marker, tmp_diff)
            _V11S4.bind_external_generations_root(st_m5, gens_m5, host_id="mac-m5", host_key=HOST_KEY)
            self.assertEqual(sorted(os.listdir(gens_m5)), [_V11S4.GENERATIONS_OWNER_FILENAME])

            # M6: Witness admission budget accounts for v11 pin fields (`include_v11_pins=True`) at exact boundary!
            cfg_m6 = _DV._load_device_config(st_m4)
            # Find boundary owner count that fits WITHOUT v11 pins, then verify include_v11_pins=True rejects it!
            def _make_owners(n: int) -> list[str]:
                return [f"ed25519:{i:064x}" for i in range(n)]

            lo, hi = 1, 900
            while lo < hi:
                mid = (lo + hi + 1) // 2
                try:
                    _DV._validate_anchor_witness_size_budget(cfg_m6, owners=_make_owners(mid), include_v11_pins=False)
                    lo = mid
                except _DV.DeviceValidateError:
                    hi = mid - 1
            boundary_owners = _make_owners(lo)
            _DV._validate_anchor_witness_size_budget(cfg_m6, owners=boundary_owners, include_v11_pins=False)
            with self.assertRaises(_DV.DeviceValidateError) as cm_m6:
                _DV._validate_anchor_witness_size_budget(cfg_m6, owners=boundary_owners, include_v11_pins=True)
            self.assertEqual(cm_m6.exception.code, "anchor_size_cap_exceeded")

    def test_r5_astra_home_dependent_h1_h2_h3_m1_m2_m3_hardening(self) -> None:
        """Regression tests for Astra R5 H1, H2, H3, M1, M2, and M3 (explicit skipTest if home dir is non-user)."""
        cur_home = pwd.getpwuid(CUR_UID).pw_dir
        if _V11S4._V11C._is_safe_user_home_dir(cur_home) is None:
            self.skipTest(f"current user home {cur_home!r} is not a recognized safe user home")
        kr = _make_tuf_keyring()
        pol = _build_tar({"policy/promises.cf": (0o644, b"body common control {}\n")})
        b1 = b"r5-v1-content\n"
        b1_sha = _sha256_pref(b1)

        with tempfile.TemporaryDirectory(dir=cur_home, prefix="tendcf-r5-") as td:
            root = Path(td).resolve()

            # H1: Same-target metadata refresh (newer snapshot/timestamp, identical targets) preserves active v11 context & predecessor!
            st_h1 = root / "st-h1"
            anc_h1 = root / "anc-h1.json"
            _DV.init_device_state(
                st_h1,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-h1",
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                bootstrap_owner_keys=(OWNER_KEY,),
                rollback_anchor_path=anc_h1,
                now=NOW,
            )
            f_h1 = root / "h1-file.txt"
            g1_h1 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(f_h1): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
                tier="consented",
                local_yes_required=True,
            )
            r1_h1 = root / "rel1-h1"
            _write_v11_release_dir(r1_h1, kr=kr, version=1, host_id="mac-h1", policy_tar_bytes=pol, goal_doc=g1_h1, blobs={b1_sha: b1})
            p1_h1 = _DV.propose_release(
                st_h1, release_source=r1_h1, confirmed_domains=["device-trust", "dotfiles"], allow_same_fs_anchor=True, now=NOW
            )
            rec1_h1 = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": p1_h1["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": p1_h1["proposed_sha256"],
                    "briefing_sha256": p1_h1["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            _DV.accept_release(
                st_h1, release_source=r1_h1, record_bytes=rec1_h1, confirmed_domains=["device-trust", "dotfiles"],
                allow_same_fs_anchor=True, now=NOW,
            )
            self.assertEqual(_DV.apply_v11_user_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "applied")

            # Same-target metadata refresh (version=1 targets, version=2 snapshot & timestamp)!
            r1_ref = root / "rel1-h1-refresh"
            _write_v11_release_dir(
                r1_ref, kr=kr, version=1, snapshot_version=2, timestamp_version=2,
                host_id="mac-h1", policy_tar_bytes=pol, goal_doc=g1_h1, blobs={b1_sha: b1},
            )
            ref_res = _DV.refresh_metadata_for_device(st_h1, release_source=r1_ref, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(ref_res["status"], "refreshed")
            # apply-user AND doctor MUST BOTH succeed after same-target refresh!
            self.assertEqual(_DV.apply_v11_user_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "applied")
            self.assertEqual(_DV.doctor_device_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "ok")

            # Interrupted same-target refresh (version=3 snapshot/timestamp) -> reconcile -> apply-user & doctor MUST succeed!
            r1_ref3 = root / "rel1-h1-refresh3"
            _write_v11_release_dir(
                r1_ref3, kr=kr, version=1, snapshot_version=3, timestamp_version=3,
                host_id="mac-h1", policy_tar_bytes=pol, goal_doc=g1_h1, blobs={b1_sha: b1},
            )

            def _crash_before_pub() -> None:
                raise RuntimeError("simulated power loss before publish")

            with self.assertRaises(RuntimeError):
                _DV.refresh_metadata_for_device(
                    st_h1, release_source=r1_ref3, allow_same_fs_anchor=True, before_publish_hook=_crash_before_pub, now=NOW
                )
            _DV.reconcile_device_actuation(st_h1, applied="auto", allow_same_fs_anchor=True)
            self.assertEqual(_DV.apply_v11_user_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "applied")
            self.assertEqual(_DV.doctor_device_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "ok")

            # H2: Restored/tampered local generation consistent with itself but disagreeing with witness MUST NOT propagate to successor!
            gen1_h1 = st_h1 / os.readlink(st_h1 / "current")
            orig_meta_h1 = (gen1_h1 / "release-meta.json").read_bytes()
            orig_tctx_h1 = (gen1_h1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes()
            # Prepare v2 removing f_h1 first (while v1 is authentic) so we have a valid signed v2 record:
            g2_h1 = _build_v11_goal(
                policy_tar_bytes=pol, files={os.fspath(f_h1): {"state": "absent"}}, tier="consented", local_yes_required=True
            )
            r2_h1 = root / "rel2-h1"
            _write_v11_release_dir(r2_h1, kr=kr, version=2, snapshot_version=4, timestamp_version=4, host_id="mac-h1", policy_tar_bytes=pol, goal_doc=g2_h1)
            p2_h1 = _DV.propose_release(st_h1, release_source=r2_h1, allow_same_fs_anchor=True, now=NOW)
            rec2_h1 = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": p2_h1["nonce"],
                    "approval_seq": 2,
                    "baseline_sha256": p2_h1["baseline_sha256"],
                    "proposed_sha256": p2_h1["proposed_sha256"],
                    "briefing_sha256": p2_h1["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": p2_h1["ceremony_class"],
                },
                SEED_OWNER,
            )
            # Now tamper local gen1 sidecar + release-meta consistently (carrying a bogus prior_goal_sha256)!
            tampered_tctx = json.loads(orig_tctx_h1.decode("utf-8"))
            tampered_tctx["prior_goal_sha256"] = "a" * 64
            tampered_tctx_bytes = _TUF.jcs_bytes(tampered_tctx)
            tampered_meta = json.loads(orig_meta_h1.decode("utf-8"))
            tampered_meta["v11_tombstone_context_sha256"] = hashlib.sha256(tampered_tctx_bytes).hexdigest()
            (gen1_h1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(tampered_tctx_bytes)
            (gen1_h1 / "release-meta.json").write_bytes(_TUF.jcs_bytes(tampered_meta))
            with self.assertRaises(_DV.DeviceValidateError) as cm_h2_prop:
                _DV.accept_release(st_h1, release_source=r2_h1, record_bytes=rec2_h1, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(cm_h2_prop.exception.code, "integrity_error")
            # Restore authentic gen1!
            (gen1_h1 / "release-meta.json").write_bytes(orig_meta_h1)
            (gen1_h1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(orig_tctx_h1)

            # H3: Interrupted actuation AFTER `current` is published: tampered consistent local `current` disagreeing with
            # `device_tx` MUST be refused by `reconcile_device_actuation`!
            with self.assertRaises(RuntimeError):
                _DV.accept_release(
                    st_h1, release_source=r2_h1, record_bytes=rec2_h1, allow_same_fs_anchor=True,
                    before_publish_hook=_crash_before_pub, now=NOW,
                )
            gen2_h1 = st_h1 / os.readlink(st_h1 / "current")
            orig_g2_meta = (gen2_h1 / "release-meta.json").read_bytes()
            orig_g2_tctx = (gen2_h1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes()
            # Tamper gen2 consistently (change absent entry scope from ordinary -> privileged) while keeping targets/goal intact!
            bad_g2_tctx = json.loads(orig_g2_tctx.decode("utf-8"))
            bad_g2_tctx["entries"]["dotfiles"]["file"][os.fspath(f_h1)]["authorized_scope"] = "privileged"
            bad_g2_tctx_bytes = _TUF.jcs_bytes(bad_g2_tctx)
            bad_g2_meta = json.loads(orig_g2_meta.decode("utf-8"))
            bad_g2_meta["v11_tombstone_context_sha256"] = hashlib.sha256(bad_g2_tctx_bytes).hexdigest()
            (gen2_h1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(bad_g2_tctx_bytes)
            (gen2_h1 / "release-meta.json").write_bytes(_TUF.jcs_bytes(bad_g2_meta))
            with self.assertRaises(_DV.DeviceValidateError) as cm_h3_rec:
                _DV.reconcile_device_actuation(st_h1, applied="auto", allow_same_fs_anchor=True)
            self.assertEqual(cm_h3_rec.exception.code, "reconcile_ambiguous")
            # Restore authentic gen2 and reconcile cleanly!
            (gen2_h1 / "release-meta.json").write_bytes(orig_g2_meta)
            (gen2_h1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(orig_g2_tctx)
            _DV.reconcile_device_actuation(st_h1, applied="auto", allow_same_fs_anchor=True)
            self.assertEqual(_DV.apply_v11_user_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "applied")

            # M1 (Recovery): Delete approval replay-store, issue recovery challenge (must preserve witness v11 pin!),
            # complete recovery, and verify apply-user & doctor succeed immediately!
            shutil.rmtree(st_h1 / "approval" / "replay-store")
            # M2: While store is missing, doctor MUST report a finding (NEVER return ok)!
            doc_lost = _DV.doctor_device_state(st_h1, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(doc_lost["status"], "findings")
            self.assertTrue(any(f.get("kind") == "consent_witness_error" for f in doc_lost["findings"]), doc_lost)
            # Also verify missing/unreadable anchor reports finding!
            anc_h1_bak = anc_h1.read_bytes()
            anc_h1.unlink()
            doc_noanc = _DV.doctor_device_state(st_h1, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(doc_noanc["status"], "findings")
            self.assertTrue(any(f.get("kind") == "consent_witness_error" for f in doc_noanc["findings"]), doc_noanc)
            anc_h1.write_bytes(anc_h1_bak)
            os.chmod(anc_h1, 0o600)

            rchal = _DV.issue_recovery_nonce_for_device(st_h1, allow_same_fs_anchor=True, now=NOW)
            w_after_chal = json.loads(anc_h1.read_text(encoding="utf-8"))
            self.assertIsNotNone(w_after_chal.get("pinned_v11_tombstone_context_sha256"))
            self.assertEqual(rchal.get("v11_tombstone_context_sha256"), w_after_chal["pinned_v11_tombstone_context_sha256"])
            rec_rec = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": rchal["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": rchal["baseline_sha256"],
                    "briefing_sha256": rchal["recovery_action_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            _DV.recover_approval_store(st_h1, record_bytes=rec_rec, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(_DV.apply_v11_user_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "applied")
            self.assertEqual(_DV.doctor_device_state(st_h1, allow_same_fs_anchor=True, now=NOW)["status"], "ok")

            # M1 (Provisioning against an already-active v11 baseline):
            st_prov = root / "st-prov"
            anc_prov = root / "anc-prov.json"
            _DV.init_device_state(
                st_prov, bootstrap_root_bytes=kr["root_v1"], host_id="mac-prov", host_key=HOST_KEY, max_schema_version=11, now=NOW
            )
            g_auto = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(root / "prov-file.txt"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            r_auto = root / "rel-auto"
            _write_v11_release_dir(r_auto, kr=kr, version=1, host_id="mac-prov", policy_tar_bytes=pol, goal_doc=g_auto, blobs={b1_sha: b1})
            _DV.verify_and_apply_release(st_prov, release_source=r_auto, now=NOW)
            # Now enroll Step 9 consent over the already-active v11 baseline!
            _DV.configure_device_consent(
                st_prov, rollback_anchor_path=anc_prov, allow_same_fs_anchor=True
            )
            g_cons2 = _build_v11_goal(
                policy_tar_bytes=pol,
                files={os.fspath(root / "prov-file.txt"): {"state": "absent"}},
                tier="consented",
                local_yes_required=True,
            )
            r_cons2 = root / "rel-cons2"
            _write_v11_release_dir(r_cons2, kr=kr, version=2, host_id="mac-prov", policy_tar_bytes=pol, goal_doc=g_cons2)
            # propose_release provisions the replay-store & pins the active v11 baseline context!
            _DV.propose_release(st_prov, release_source=r_cons2, allow_same_fs_anchor=True, now=NOW)
            # apply-user against the enrolled baseline MUST succeed immediately!
            self.assertEqual(_DV.apply_v11_user_state(st_prov, allow_same_fs_anchor=True, now=NOW)["status"], "applied")
            self.assertEqual(_DV.doctor_device_state(st_prov, allow_same_fs_anchor=True, now=NOW)["status"], "ok")

            # M3: Non-file (hardware-style) RollbackAnchor backend enforces active v11 tombstone context via committed ReplayStore!
            class _MemoryHardwareAnchor(_DV._AE.RollbackAnchor):
                def __init__(self) -> None:
                    self._st: Any | None = None

                def read(self) -> Any | None:
                    return self._st

                def write(self, state: Any) -> None:
                    if self._st is not None and state.store_generation <= self._st.store_generation:
                        raise _DV._AE.StoreRollbackError("rollback_detected", "monotonic violation")
                    self._st = state

            hw_anchor = _MemoryHardwareAnchor()
            st_hw = root / "st-hw"
            _DV.init_device_state(
                st_hw,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-hw",
                host_key=HOST_KEY,
                max_schema_version=11,
                bootstrap_owner_keys=(OWNER_KEY,),
                now=NOW,
            )
            r1_hw = root / "rel1-hw"
            _write_v11_release_dir(r1_hw, kr=kr, version=1, host_id="mac-hw", policy_tar_bytes=pol, goal_doc=g1_h1, blobs={b1_sha: b1})
            p1_hw = _DV.propose_release(
                st_hw, release_source=r1_hw, confirmed_domains=["device-trust", "dotfiles"], rollback_anchor=hw_anchor, now=NOW
            )
            rec1_hw = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": p1_hw["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": p1_hw["proposed_sha256"],
                    "briefing_sha256": p1_hw["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            _DV.accept_release(
                st_hw, release_source=r1_hw, record_bytes=rec1_hw, confirmed_domains=["device-trust", "dotfiles"],
                rollback_anchor=hw_anchor, now=NOW,
            )
            self.assertEqual(_DV.apply_v11_user_state(st_hw, rollback_anchor=hw_anchor, now=NOW)["status"], "applied")
            # Tamper local generation's (release-meta.json, v11-tombstone-context.json) consistently -> hardware anchor MUST refuse!
            gen1_hw = st_hw / os.readlink(st_hw / "current")
            hw_meta_orig = (gen1_hw / "release-meta.json").read_bytes()
            hw_tctx_orig = (gen1_hw / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes()
            hw_tctx_bad = json.loads(hw_tctx_orig.decode("utf-8"))
            hw_tctx_bad["prior_goal_sha256"] = "b" * 64
            hw_tctx_bad_bytes = _TUF.jcs_bytes(hw_tctx_bad)
            hw_meta_bad = json.loads(hw_meta_orig.decode("utf-8"))
            hw_meta_bad["v11_tombstone_context_sha256"] = hashlib.sha256(hw_tctx_bad_bytes).hexdigest()
            (gen1_hw / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(hw_tctx_bad_bytes)
            (gen1_hw / "release-meta.json").write_bytes(_TUF.jcs_bytes(hw_meta_bad))
            with self.assertRaises(_DV.DeviceValidateError) as cm_m3:
                _DV.apply_v11_user_state(st_hw, rollback_anchor=hw_anchor, now=NOW)
            self.assertEqual(cm_m3.exception.code, "integrity_error")
            (gen1_hw / "release-meta.json").write_bytes(hw_meta_orig)
            (gen1_hw / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(hw_tctx_orig)

    def test_r6_dual_astra_and_fable_unconditional_hardening(self) -> None:
        """Unconditional home-independent regression tests for ALL Astra R6 (H1/M1/M2/M3/M4/L1) and Fable R6 (M1/M2/L1/L2/L3/L5) findings."""
        kr = _make_tuf_keyring()
        pol = _build_tar({"policy/promises.cf": (0o644, b"body common control {}\n")})
        tree_bytes = _build_tar({"skills/a/SKILL.md": (0o644, b"# skill a\n")})
        tree_sha = _sha256_pref(tree_bytes)
        b1 = b"r6-uncond-blob\n"
        b1_sha = _sha256_pref(b1)

        with tempfile.TemporaryDirectory(prefix="tendcf-r6-uncond-") as td:
            root = Path(td).resolve()

            # --- Fable R6 M2: Raw USTAR prescan rejects NUL-typeflag trailing-'/' directory bypass hiding V7 & GNU-L headers ---
            def _make_raw_tar_hdr(name: bytes, size: int, typeflag: bytes, *, magic: bytes = b"ustar\x00", version: bytes = b"00") -> bytes:
                hdr = bytearray(512)
                hdr[0 : len(name)] = name
                hdr[100:108] = b"0000644\x00"
                hdr[108:116] = b"0000000\x00"
                hdr[116:124] = b"0000000\x00"
                hdr[124:136] = f"{size:011o}\x00".encode("ascii")
                hdr[136:148] = b"00000000000\x00"
                hdr[148:156] = b"        "
                hdr[156:157] = typeflag
                hdr[257:263] = magic
                hdr[263:265] = version
                chk = sum(hdr)
                hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
                return bytes(hdr)

            # (a) V7 header hidden inside payload of NUL-typeflag `d/` member:
            hidden_v7_hdr = _make_raw_tar_hdr(b"d/hidden.txt", 4, b"0", magic=b"\x00" * 6, version=b"\x00\x00")
            hidden_payload = hidden_v7_hdr + (b"hi!\n" + b"\x00" * 508)
            outer_nul_dir = _make_raw_tar_hdr(b"d/", len(hidden_payload), b"\x00")
            evil_v7_tar = outer_nul_dir + hidden_payload + (b"\x00" * 1024)
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_fm2_v7:
                _V11S4._prescan_raw_ustar_tree_archive(evil_v7_tar)
            self.assertEqual(cm_fm2_v7.exception.code, "tar_unsafe")

            # (b) GNU 'L' long-name sequence hidden inside payload of NUL-typeflag `d/` member:
            long_name = b"d/" + (b"x" * 115) + b".txt\x00"
            gnu_l_hdr = _make_raw_tar_hdr(b"././@LongLink", len(long_name), b"L")
            gnu_l_data = long_name + b"\x00" * (512 - len(long_name))
            inner_reg = _make_raw_tar_hdr(b"d/trunc", 0, b"0")
            gnu_payload = gnu_l_hdr + gnu_l_data + inner_reg
            evil_gnu_tar = _make_raw_tar_hdr(b"d/", len(gnu_payload), b"\x00") + gnu_payload + (b"\x00" * 1024)
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_fm2_gnu:
                _V11S4._prescan_raw_ustar_tree_archive(evil_gnu_tar)
            self.assertEqual(cm_fm2_gnu.exception.code, "tar_unsafe")

            # --- Astra R6 M3: Empty replacement directory at configured path MUST NOT overwrite unresolved bind journal ---
            st_m3 = root / "st-m3"
            st_m3.mkdir(mode=0o700)
            st_m3_st = os.stat(st_m3)
            gens_orig = root / "gens-m3"
            gens_orig.mkdir(mode=0o755)
            gens_orig_st = os.stat(gens_orig)
            tmp_m3 = f".tendcf-generations-owner.tmp-{st_m3_st.st_dev}-{st_m3_st.st_ino}-111-abcdef012345"
            (st_m3 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).write_bytes(
                _TUF.jcs_bytes(
                    {
                        "schema_version": 1,
                        "generations_root": os.path.realpath(os.fspath(gens_orig)),
                        "generations_root_dev": gens_orig_st.st_dev,
                        "generations_root_ino": gens_orig_st.st_ino,
                        "tmp_name": tmp_m3,
                        "tmp_dev": gens_orig_st.st_dev,
                        "tmp_ino": 123456,
                        "state_dir_dev": st_m3_st.st_dev,
                        "state_dir_ino": st_m3_st.st_ino,
                    }
                )
            )
            os.chmod(st_m3 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME, 0o600)
            # Replace gens_orig with a brand-new EMPTY directory at the exact same pathname while keeping
            # the original directory alive so Linux ext4 cannot reuse its inode number!
            gens_orig_aside = root / "gens-m3-orig-aside"
            os.rename(gens_orig, gens_orig_aside)
            gens_orig.mkdir(mode=0o755)
            self.assertNotEqual(os.lstat(gens_orig).st_ino, gens_orig_st.st_ino)
            j_before = (st_m3 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).read_bytes()
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_m3_bind:
                _V11S4.bind_external_generations_root(st_m3, gens_orig, host_id="mac-m3", host_key=HOST_KEY)
            self.assertEqual(cm_m3_bind.exception.code, "generations_root_bind_incomplete")
            self.assertEqual((st_m3 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).read_bytes(), j_before)
            self.assertEqual(os.listdir(gens_orig), [])
            with self.assertRaises(_DV.DeviceValidateError) as cm_m3_init:
                _DV.init_device_state(
                    st_m3,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="mac-m3",
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    generations_root=gens_orig,
                    now=NOW,
                )
            self.assertEqual(cm_m3_init.exception.code, "generations_root_bind_incomplete")
            self.assertEqual((st_m3 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).read_bytes(), j_before)
            self.assertEqual(os.listdir(gens_orig), [])

            # --- Fable R6 M1: Root parent creation fchowns newly created ordinary-scope dirs, NOT privileged dirs ---
            fake_home = root / "fake-home"
            fake_home.mkdir(mode=0o755)
            fake_home_str = os.fspath(fake_home)
            ord_dest = os.fspath(fake_home / "newdir" / "sub" / "item.txt")
            fchown_calls: list[tuple[int, int]] = []
            _real_euid_r6 = os.geteuid()
            _real_fstat_r6 = os.fstat

            class _RootStatR6:
                def __init__(self, st: os.stat_result) -> None:
                    self._st = st
                    self.st_uid = 0

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._st, name)

            def _root_fstat_r6(fd: int) -> Any:
                st = _real_fstat_r6(fd)
                return _RootStatR6(st) if st.st_uid == _real_euid_r6 else st

            with mock.patch.object(_V11S4.os, "geteuid", return_value=0), mock.patch.object(
                _V11S4.os, "fstat", side_effect=_root_fstat_r6
            ), mock.patch.object(
                _V11S4.os, "fchown", side_effect=lambda fd, u, g: fchown_calls.append((u, g))
            ), mock.patch.object(
                _V11S4._V11C,
                "_is_safe_user_home_dir",
                side_effect=lambda p: _V11S4._V11C.darwin_norm_key(p) if p == fake_home_str else None,
            ):
                self.assertFalse(
                    _V11S4._V11C.is_privileged_path(
                        ord_dest, owner="alice", pw_dir_resolver=lambda _u: fake_home_str, extra_state_dirs=(os.fspath(st_m3),)
                    )
                )
                h_fm1 = _V11S4.open_parent_nofollow_verified(
                    ord_dest,
                    state_dir=st_m3,
                    owner="alice",
                    pw_dir_resolver=lambda _u: fake_home_str,
                    allow_privileged=True,
                    create_missing_parents=True,
                    parent_uid=501,
                    parent_gid=20,
                )
                os.close(h_fm1.dir_fd)
            self.assertEqual(fchown_calls, [(501, 20), (501, 20)])
            # Privileged surface (~/.ssh) MUST NOT be fchowned away from root:
            fchown_priv: list[tuple[int, int]] = []
            priv_dest = os.fspath(fake_home / ".ssh" / "sub" / "cfg")
            with mock.patch.object(_V11S4.os, "geteuid", return_value=0), mock.patch.object(
                _V11S4.os, "fstat", side_effect=_root_fstat_r6
            ), mock.patch.object(
                _V11S4.os, "fchown", side_effect=lambda fd, u, g: fchown_priv.append((u, g))
            ), mock.patch.object(
                _V11S4._V11C,
                "_is_safe_user_home_dir",
                side_effect=lambda p: _V11S4._V11C.darwin_norm_key(p) if p == fake_home_str else None,
            ):
                self.assertTrue(
                    _V11S4._V11C.is_privileged_path(
                        priv_dest, owner="alice", pw_dir_resolver=lambda _u: fake_home_str, extra_state_dirs=(os.fspath(st_m3),)
                    )
                )
                h_fm1p = _V11S4.open_parent_nofollow_verified(
                    priv_dest,
                    state_dir=st_m3,
                    owner="alice",
                    pw_dir_resolver=lambda _u: fake_home_str,
                    allow_privileged=True,
                    create_missing_parents=True,
                    parent_uid=501,
                    parent_gid=20,
                )
                os.close(h_fm1p.dir_fd)
            self.assertEqual(fchown_priv, [])

            # --- Astra R6 M1 + L1 + Fable R6 L2/L3: Home-independent active external artifact-tree + configure_device_consent + refresh + quarantine GC ---
            st_ext = root / "st-ext"
            gens_ext = root / "gens-ext"
            gens_ext.mkdir(mode=0o755)
            ext_home = root / "ext-home"
            ext_home.mkdir(mode=0o755)
            ext_sym_path = os.fspath(ext_home / "skill-a")
            ext_syms = {
                ext_sym_path: {
                    "state": "present",
                    "bundle": "dotfiles",
                    "owner": CUR_USER,
                    "group": CUR_GROUP,
                    "conflict_policy": "refuse",
                    "target": {"tree": "skills", "relpath": "skills/a/SKILL.md"},
                }
            }
            anc_ext = root / "anc-ext.json"
            _DV.init_device_state(
                st_ext,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-ext",
                host_key=HOST_KEY,
                max_schema_version=11,
                bootstrap_owner_keys=(OWNER_KEY,),
                generations_root=gens_ext,
                now=NOW,
            )
            g_ext = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"skills": {"state": "present", "sha256": tree_sha, "file_count": 1, "total_bytes": len(tree_bytes)}},
                symlinks=ext_syms,
                tier="managed",
                local_yes_required=False,
            )
            r1_ext = root / "rel1-ext"
            _write_v11_release_dir(
                r1_ext, kr=kr, version=1, host_id="mac-ext", policy_tar_bytes=pol, goal_doc=g_ext, trees={tree_sha: tree_bytes}
            )
            _DV.verify_and_apply_release(st_ext, release_source=r1_ext, now=NOW)
            # Fable R6 L3 + Astra R9 L2 / Fable R9 L1: Canonical quarantine files are swept cleanly by locked GC during apply!
            self.assertEqual(_DV.apply_v11_user_state(st_ext, now=NOW)["status"], "applied")
            self.assertEqual(list((st_ext / "quarantine" / "trees").glob("sha256-*.tar")), [])

            # Astra R6 M1: configure_device_consent MUST preserve `generations_root` & succeed with active external tree!
            _DV.configure_device_consent(st_ext, rollback_anchor_path=anc_ext, allow_same_fs_anchor=True)
            cfg_after_cc = _DV._load_device_config(st_ext)
            self.assertEqual(cfg_after_cc.generations_root, os.path.realpath(os.fspath(gens_ext)))

            # Provision approval store via propose on v2 (consented) & accept v2 -> verify apply_v11_user_state succeeds!
            g_ext2 = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"skills": {"state": "present", "sha256": tree_sha, "file_count": 1, "total_bytes": len(tree_bytes)}},
                symlinks=ext_syms,
                tier="consented",
                local_yes_required=True,
            )
            r2_ext = root / "rel2-ext"
            _write_v11_release_dir(
                r2_ext, kr=kr, version=2, host_id="mac-ext", policy_tar_bytes=pol, goal_doc=g_ext2, trees={tree_sha: tree_bytes}
            )
            p2_ext = _DV.propose_release(st_ext, release_source=r2_ext, allow_same_fs_anchor=True, now=NOW)
            rec2_ext = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": p2_ext["nonce"],
                    "approval_seq": 1,
                    "baseline_sha256": p2_ext["baseline_sha256"],
                    "proposed_sha256": p2_ext["proposed_sha256"],
                    "briefing_sha256": p2_ext["briefing_sha256"],
                    "verdict": "accept",
                    "ceremony_class": p2_ext["ceremony_class"],
                },
                SEED_OWNER,
            )
            _DV.accept_release(st_ext, release_source=r2_ext, record_bytes=rec2_ext, allow_same_fs_anchor=True, now=NOW)
            # Drop a stale unreferenced quarantine blob and verify GC sweeps it (Fable L3)!
            (st_ext / "quarantine" / "blobs").mkdir(parents=True, exist_ok=True)
            stale_q = st_ext / "quarantine" / "blobs" / ("sha256-" + "9" * 64)
            stale_q.write_bytes(b"stale-quarantine")
            app_ext = _DV.apply_v11_user_state(st_ext, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(app_ext["status"], "applied")
            self.assertFalse(stale_q.exists())
            self.assertEqual(_DV.doctor_device_state(st_ext, allow_same_fs_anchor=True, now=NOW)["status"], "ok")

            # --- Astra R6 L1 (unconditional): Same-target metadata refresh, candidate sidecar check, uncertain GC warning (Fable L2), & size cap ---
            r2_ext_ref = root / "rel2-ext-refresh"
            _write_v11_release_dir(
                r2_ext_ref, kr=kr, version=2, snapshot_version=3, timestamp_version=3,
                host_id="mac-ext", policy_tar_bytes=pol, goal_doc=g_ext2, trees={tree_sha: tree_bytes},
            )
            self.assertEqual(
                _DV.refresh_metadata_for_device(st_ext, release_source=r2_ext_ref, allow_same_fs_anchor=True, now=NOW)["status"],
                "refreshed",
            )
            self.assertEqual(_DV.apply_v11_user_state(st_ext, allow_same_fs_anchor=True, now=NOW)["status"], "applied")
            # Fable R6 L2: Uncertain retained/prepared generation skips GC safely while keeping apply-user `status: "applied"`!
            gen_ext_cur = st_ext / os.readlink(st_ext / "current")
            bogus_ext_prep = st_ext / "gen" / ".prepared-uncertain"
            shutil.copytree(gen_ext_cur, bogus_ext_prep)
            app_unc = _DV.apply_v11_user_state(st_ext, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(app_unc["status"], "applied")
            self.assertTrue(app_unc["gc_skipped_uncertain"])
            self.assertTrue(app_unc["gc"]["skipped"])
            shutil.rmtree(bogus_ext_prep)

            # --- Astra R6 M2: Unchanged identical redelivery MUST refuse mismatched tombstone pin BEFORE returning `unchanged` or writing outputs ---
            orig_ext_meta = (gen_ext_cur / "release-meta.json").read_bytes()
            orig_ext_tctx = (gen_ext_cur / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes()
            # Matching pin: identical redelivery returns `unchanged`:
            self.assertEqual(
                _DV.refresh_metadata_for_device(st_ext, release_source=r2_ext_ref, allow_same_fs_anchor=True, now=NOW)["status"],
                "unchanged",
            )
            # Tampered consistent local pair: identical redelivery MUST refuse BEFORE publishing projection_out!
            bad_ext_tctx = json.loads(orig_ext_tctx.decode("utf-8"))
            bad_ext_tctx["prior_goal_sha256"] = "c" * 64
            bad_ext_tctx_b = _TUF.jcs_bytes(bad_ext_tctx)
            bad_ext_meta = json.loads(orig_ext_meta.decode("utf-8"))
            bad_ext_meta["v11_tombstone_context_sha256"] = hashlib.sha256(bad_ext_tctx_b).hexdigest()
            (gen_ext_cur / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(bad_ext_tctx_b)
            (gen_ext_cur / "release-meta.json").write_bytes(_TUF.jcs_bytes(bad_ext_meta))
            proj_guard = root / "must-not-write-proj.json"
            with self.assertRaises(_DV.DeviceValidateError) as cm_m2_unch:
                _DV.refresh_metadata_for_device(
                    st_ext, release_source=r2_ext_ref, projection_out=proj_guard, allow_same_fs_anchor=True, now=NOW
                )
            self.assertEqual(cm_m2_unch.exception.code, "integrity_error")
            self.assertFalse(proj_guard.exists())
            (gen_ext_cur / "release-meta.json").write_bytes(orig_ext_meta)
            (gen_ext_cur / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(orig_ext_tctx)

            # --- Astra R6 H1: File witness caller-authority check (both store-dir pin AND state-instance pin) on apply-user & doctor ---
            # (a) Clone the entire enrolled state dir (store-dir path disagrees with witness pinned_store_dir_sha256):
            st_clone = root / "st-ext-clone"
            shutil.copytree(st_ext, st_clone, symlinks=True)
            os.chmod(st_clone, 0o700)
            with self.assertRaises(_DV.DeviceValidateError) as cm_h1_dir:
                _DV.apply_v11_user_state(st_clone, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(cm_h1_dir.exception.code, "anchor_authority_mismatch")
            doc_h1_dir = _DV.doctor_device_state(st_clone, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(doc_h1_dir["status"], "findings")
            self.assertTrue(
                any(f.get("kind") == "consent_witness_error" and f.get("code") == "anchor_authority_mismatch" for f in doc_h1_dir["findings"]),
                doc_h1_dir,
            )
            # (b) State-instance token disagrees on the SAME path:
            auth_tok_path = st_ext / "consent-authority.json"
            orig_auth_tok = auth_tok_path.read_bytes()
            bad_tok = json.loads(orig_auth_tok.decode("utf-8"))
            bad_tok["instance_id"] = "d" * 64
            auth_tok_path.write_bytes(_TUF.jcs_bytes(bad_tok))
            os.chmod(auth_tok_path, 0o600)
            with self.assertRaises(_DV.DeviceValidateError) as cm_h1_inst:
                _DV.apply_v11_user_state(st_ext, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(cm_h1_inst.exception.code, "anchor_authority_mismatch")
            doc_h1_inst = _DV.doctor_device_state(st_ext, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(doc_h1_inst["status"], "findings")
            self.assertTrue(
                any(f.get("kind") == "consent_witness_error" and f.get("code") == "anchor_authority_mismatch" for f in doc_h1_inst["findings"]),
                doc_h1_inst,
            )
            auth_tok_path.write_bytes(orig_auth_tok)
            os.chmod(auth_tok_path, 0o600)

            # --- Astra R6 M4: Exact recovery preview sizes the SAME witness (including v11 pins) BEFORE backups/store writes ---
            # Delete replay store, issue recovery challenge, then patch MAX_ANCHOR_FILE_BYTES to fall right between
            # the witness size WITHOUT v11 pins and WITH v11 pins -> preview MUST reject BEFORE creating any backups!
            shutil.rmtree(st_ext / "approval" / "replay-store")
            rchal_m4 = _DV.issue_recovery_nonce_for_device(st_ext, allow_same_fs_anchor=True, now=NOW)
            rec_m4 = _sign_approval_record(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": rchal_m4["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": rchal_m4["baseline_sha256"],
                    "briefing_sha256": rchal_m4["recovery_action_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                },
                SEED_OWNER,
            )
            # Compute exact serialized size strictly above BOTH existing anchor & unpinned recovery witness,
            # and strictly below the pinned recovery witness so preview MUST reject BEFORE backups/store writes!
            cur_anc_len = len(anc_ext.read_bytes())
            seen_preview_pins: list[tuple[str | None, str | None]] = []
            orig_build_rw = _DV._StrictFileRollbackAnchor.build_recovery_witness_doc

            def _sized_build_rw(self_anc: Any, *args: Any, **kwargs: Any) -> Any:
                seen_preview_pins.append(
                    (kwargs.get("pinned_v11_tombstone_context_sha256"), kwargs.get("pinned_prior_goal_sha256"))
                )
                # Compute exact unpinned vs pinned size using default cap, then enforce cap strictly between them:
                _ep_p, doc_p, _le_p = orig_build_rw(self_anc, *args, **kwargs)
                raw_p = _DV._AE.jcs_dumps({**doc_p, "consumed_ledger_established": True})
                unpinned_doc = {
                    k: v
                    for k, v in doc_p.items()
                    if k not in ("pinned_v11_tombstone_context_sha256", "pinned_prior_goal_sha256")
                }
                raw_u = _DV._AE.jcs_dumps({**unpinned_doc, "consumed_ledger_established": True})
                self.assertGreater(len(raw_p), len(raw_u) + 100)
                mid_cap = max(cur_anc_len, len(raw_u)) + 10
                self.assertLess(mid_cap, len(raw_p))
                with mock.patch.object(_DV._AE, "MAX_ANCHOR_FILE_BYTES", mid_cap):
                    return orig_build_rw(self_anc, *args, **kwargs)

            backups_before = sorted(p.name for p in anc_ext.parent.iterdir() if ".bak-" in p.name)
            with mock.patch.object(_DV._StrictFileRollbackAnchor, "build_recovery_witness_doc", _sized_build_rw):
                with self.assertRaises(_DV.DeviceValidateError) as cm_m4_cap:
                    _DV.recover_approval_store(st_ext, record_bytes=rec_m4, allow_same_fs_anchor=True, now=NOW)
                self.assertEqual(cm_m4_cap.exception.code, "anchor_size_cap_exceeded")
            self.assertEqual(len(seen_preview_pins), 1)
            self.assertIsNotNone(seen_preview_pins[0][0])
            backups_after = sorted(p.name for p in anc_ext.parent.iterdir() if ".bak-" in p.name)
            self.assertEqual(backups_before, backups_after, "Astra R6 M4: size refusal must precede anchor backup creation")
            self.assertFalse((st_ext / "approval" / "replay-store").exists())

            # --- Fable R6 L1 + L5: `run_v11_doctor` catches oversized file per entry AND reports missing_generation_target / claims / backups ---
            st_doc = root / "st-doc"
            st_doc.mkdir(mode=0o700)
            os.chmod(st_doc, 0o700)
            f_big = root / "big.bin"
            f_miss = root / "miss.bin"
            f_big.write_bytes(b"A" * 64)
            link_miss_gen = root / "link-miss-gen"
            link_miss_gen.symlink_to(f"{st_doc}/generations/sha256-{tree_sha.split(':', 1)[1]}/skills/a/MISSING.md")
            g_doc = _build_v11_goal(
                policy_tar_bytes=pol,
                trees={"skills": {"state": "present", "sha256": tree_sha, "file_count": 1, "total_bytes": len(tree_bytes)}},
                files={
                    os.fspath(f_big): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    },
                    os.fspath(f_miss): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    },
                },
                symlinks={
                    os.fspath(link_miss_gen): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"tree": "skills", "relpath": "skills/a/MISSING.md"},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            (st_doc / "claims").mkdir(mode=0o700)
            (st_doc / "claims" / "claim-1-aaaa").mkdir(mode=0o700)
            (st_doc / "backups").mkdir(mode=0o700)
            (st_doc / "backups" / "old.bak").write_bytes(b"bak")
            with mock.patch.object(_V11S4._V11C, "MAX_FILE_BLOB_BYTES", 16):
                rep_doc_l1 = _V11S4.run_v11_doctor(
                    st_doc, goal_doc=g_doc, pw_dir_resolver=lambda _u: os.fspath(root)
                )
            self.assertEqual(rep_doc_l1["status"], "findings")
            l1_codes = {f["code"] for f in rep_doc_l1["findings"]}
            self.assertIn("size_cap_exceeded", l1_codes)
            self.assertIn("missing_entry", l1_codes)
            self.assertIn("missing_generation_target", l1_codes)
            self.assertIn("interrupted_claim_slot", l1_codes)
            # Fable R7 N2: backups are surfaced in a non-failing `backups` field so converged devices keep status=='ok'!
            self.assertNotIn("leftover_backup", l1_codes)
            self.assertEqual(rep_doc_l1["backup_count"], 1)
            self.assertEqual([b["name"] for b in rep_doc_l1["backups"]], ["old.bak"])
            # Converged device with ONLY a backup file under <state_dir>/backups/ MUST return status=='ok':
            st_doc_ok = root / "st-doc-ok"
            st_doc_ok.mkdir(mode=0o700)
            os.chmod(st_doc_ok, 0o700)
            (st_doc_ok / "backups").mkdir(mode=0o700)
            (st_doc_ok / "backups" / "legit.bak").write_bytes(b"backup")
            g_doc_empty = _build_v11_goal(policy_tar_bytes=pol, tier="managed", local_yes_required=False)
            rep_doc_ok = _V11S4.run_v11_doctor(st_doc_ok, goal_doc=g_doc_empty)
            self.assertEqual(rep_doc_ok["status"], "ok")
            self.assertEqual(rep_doc_ok["finding_count"], 0)
            self.assertEqual(rep_doc_ok["backup_count"], 1)

    def test_r7_astra_and_fable_r8_hardening(self) -> None:
        """Unconditional regression tests for ALL Astra R7 (H1/M1/M2/M3/L1/L2/L3) & Fable R7 (N1/N2) fixes."""
        kr = _make_tuf_keyring()
        pol = _build_tar({"policy/promises.cf": (0o644, b"body common control {}\n")})
        tree_bytes = _build_tar({"skills/a/SKILL.md": (0o644, b"# skill a\n")})
        _tree_sha = _sha256_pref(tree_bytes)
        b1 = b"r8-blob-payload\n"
        b1_sha = _sha256_pref(b1)

        with tempfile.TemporaryDirectory(prefix="tendcf-r8-") as td:
            root = Path(td).resolve()

            # --- Astra R7 M3: 64-bit decimal-string fs_ids across 2^53 boundary + legacy int compat ---
            for v in (0, 42, (1 << 53) - 1, 1 << 53, (1 << 63) + 7, (1 << 64) - 1):
                enc = _TUF.encode_fs_id(v)
                self.assertIsInstance(enc, str)
                self.assertEqual(_TUF.decode_fs_id(enc), v)
                self.assertEqual(_TUF.decode_fs_id(v), v)
            for bad in (-1, 1 << 64, True, False, "01", "-5", "abc", 1.5, None):
                self.assertIsNone(_TUF.decode_fs_id(bad))
            with self.assertRaises(_TUF.ExternalGenerationsRootBindError):
                _TUF.encode_fs_id(1 << 64)

            st_m3 = root / "st-m3-wide"
            st_m3.mkdir(mode=0o700)
            os.chmod(st_m3, 0o700)
            gens_m3 = root / "gens-m3-wide"
            gens_m3.mkdir(mode=0o755)
            # Simulate wide 64-bit inode > 2^53 via os.fstat wrapper during bind:
            wide_ino = (1 << 53) + 98765
            real_fstat = os.fstat
            real_lstat = os.lstat

            class _WideStat:
                def __init__(self, st: os.stat_result, ino_override: int) -> None:
                    self._st = st
                    self.st_ino = ino_override

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._st, name)

            real_st_m3_ino = os.lstat(st_m3).st_ino
            real_gens_m3_ino = os.lstat(gens_m3).st_ino

            def _fake_fstat_wide(fd: int) -> Any:
                st = real_fstat(fd)
                if st.st_ino == real_gens_m3_ino:
                    return _WideStat(st, wide_ino)
                if st.st_ino == real_st_m3_ino:
                    return _WideStat(st, (1 << 53) + 11111)
                return st

            with mock.patch.object(_TUF.os, "fstat", side_effect=_fake_fstat_wide):
                owner_p = _V11S4.bind_external_generations_root(st_m3, gens_m3, host_id="mac-wide", host_key=HOST_KEY)
            owner_doc = json.loads(owner_p.read_text(encoding="utf-8"))
            self.assertEqual(owner_doc["state_dir_ino"], str((1 << 53) + 11111))
            self.assertIsInstance(owner_doc["state_dir_dev"], str)
            # Legacy integer owner marker MUST remain readable & verified against real fstat:
            gens_leg = root / "gens-m3-legacy"
            gens_leg.mkdir(mode=0o755)
            st_m3_real_st = os.lstat(st_m3)
            (gens_leg / _V11S4.GENERATIONS_OWNER_FILENAME).write_bytes(
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": "mac-wide",
                        "host_key": HOST_KEY,
                        "state_dir": os.path.realpath(os.fspath(st_m3)),
                        "state_dir_dev": st_m3_real_st.st_dev,
                        "state_dir_ino": st_m3_real_st.st_ino,
                    }
                ).encode("utf-8")
            )
            gleg_fd = os.open(os.fspath(gens_leg), _V11S4._O_DIR_NOFOLLOW)
            try:
                _V11S4.verify_external_generations_root_owner(
                    gleg_fd, st_m3, st_m3_real_st, generations_root=gens_leg, host_id="mac-wide", host_key=HOST_KEY
                )
            finally:
                os.close(gleg_fd)

            # --- Astra R7 H1 (= Fable R7 N1): Staged fchown + atomic no-replace publication, interruption, EEXIST, & swap ---
            fake_home = root / "fake-home-h1"
            fake_home.mkdir(mode=0o755)
            fake_home_str = os.fspath(fake_home)
            real_euid_r8 = os.geteuid()

            class _RootStatR8:
                def __init__(self, st: os.stat_result) -> None:
                    self._st = st
                    self.st_uid = 0

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._st, name)

            def _root_fstat_r8(fd: int) -> Any:
                st = real_fstat(fd)
                return _RootStatR8(st) if st.st_uid == real_euid_r8 else st

            # (a) Interruption before no-replace publish leaves ZERO directory under user home & cleans claims staging!
            dest_int = os.fspath(fake_home / "interrupted-dir" / "item.txt")
            with mock.patch.object(_V11S4.os, "geteuid", return_value=0), mock.patch.object(
                _V11S4.os, "fstat", side_effect=_root_fstat_r8
            ), mock.patch.object(
                _V11S4.os, "fchown", return_value=None
            ), mock.patch.object(
                _V11S4._V11C,
                "_is_safe_user_home_dir",
                side_effect=lambda p: _V11S4._V11C.darwin_norm_key(p) if p == fake_home_str else None,
            ), mock.patch.object(
                _V11S4, "_renameat_noreplace", return_value=(False, errno.EIO)
            ):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_int:
                    _V11S4.open_parent_nofollow_verified(
                        dest_int,
                        state_dir=st_m3,
                        owner="alice",
                        pw_dir_resolver=lambda _u: fake_home_str,
                        allow_privileged=True,
                        create_missing_parents=True,
                        parent_uid=501,
                        parent_gid=20,
                    )
                self.assertEqual(cm_int.exception.code, "io_error")
            self.assertFalse((fake_home / "interrupted-dir").exists())
            self.assertEqual(os.listdir(st_m3 / "parent-stage"), [])

            # (b) Competing destination (EEXIST during no-replace publish): opens competing dir WITHOUT fchowning it!
            competing = fake_home / "competing-dir"
            fchown_comp: list[tuple[int, int]] = []
            real_rename_nr = _V11S4._renameat_noreplace

            def _eexist_race(s_dfd: int, s_name: str, d_dfd: int, d_name: str) -> tuple[bool, int]:
                competing.mkdir(mode=0o755)
                return real_rename_nr(s_dfd, s_name, d_dfd, d_name)

            with mock.patch.object(_V11S4.os, "geteuid", return_value=0), mock.patch.object(
                _V11S4.os, "fstat", side_effect=_root_fstat_r8
            ), mock.patch.object(
                _V11S4.os, "fchown", side_effect=lambda fd, u, g: fchown_comp.append((real_fstat(fd).st_ino, u))
            ), mock.patch.object(
                _V11S4._V11C,
                "_is_safe_user_home_dir",
                side_effect=lambda p: _V11S4._V11C.darwin_norm_key(p) if p == fake_home_str else None,
            ), mock.patch.object(
                _V11S4, "_renameat_noreplace", side_effect=_eexist_race
            ):
                h_comp = _V11S4.open_parent_nofollow_verified(
                    os.fspath(competing / "item.txt"),
                    state_dir=st_m3,
                    owner="alice",
                    pw_dir_resolver=lambda _u: fake_home_str,
                    allow_privileged=True,
                    create_missing_parents=True,
                    parent_uid=501,
                    parent_gid=20,
                )
                comp_ino = real_fstat(h_comp.dir_fd).st_ino
                os.close(h_comp.dir_fd)
            self.assertEqual(comp_ino, os.lstat(competing).st_ino)
            # fchown was ONLY called on the staged dir (different inode), NEVER on the competing directory!
            self.assertTrue(all(ino != comp_ino for ino, _u in fchown_comp), fchown_comp)
            self.assertEqual(os.listdir(st_m3 / "parent-stage"), [])

            # (c) Post-publish identity disagreement (swapped dir immediately after publish): refuses cleanly!
            swapped_dir = fake_home / "swapped-dir"
            swapped_alt = fake_home / "swapped-alt"
            swapped_alt.mkdir(mode=0o755)

            def _swap_after_publish(s_dfd: int, s_name: str, d_dfd: int, d_name: str) -> tuple[bool, int]:
                ok, err = real_rename_nr(s_dfd, s_name, d_dfd, d_name)
                if ok:
                    os.rename(swapped_dir, fake_home / "swapped-published-away")
                    os.rename(swapped_alt, swapped_dir)
                return ok, err

            with mock.patch.object(_V11S4.os, "geteuid", return_value=0), mock.patch.object(
                _V11S4.os, "fstat", side_effect=_root_fstat_r8
            ), mock.patch.object(
                _V11S4.os, "fchown", return_value=None
            ), mock.patch.object(
                _V11S4._V11C,
                "_is_safe_user_home_dir",
                side_effect=lambda p: _V11S4._V11C.darwin_norm_key(p) if p == fake_home_str else None,
            ), mock.patch.object(
                _V11S4, "_renameat_noreplace", side_effect=_swap_after_publish
            ):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_swap:
                    _V11S4.open_parent_nofollow_verified(
                        os.fspath(swapped_dir / "item.txt"),
                        state_dir=st_m3,
                        owner="alice",
                        pw_dir_resolver=lambda _u: fake_home_str,
                        allow_privileged=True,
                        create_missing_parents=True,
                        parent_uid=501,
                        parent_gid=20,
                    )
                self.assertEqual(cm_swap.exception.code, "parent_symlink_escape")

            # --- Astra R7 M1 + R9 L2 / Fable R9 L1: Promotion reads pinned quarantine & leaves cleanup to locked GC ---
            st_q = root / "st-q-m1"
            st_q.mkdir(mode=0o700)
            os.chmod(st_q, 0o700)
            q_blobs = st_q / "quarantine" / "blobs"
            q_blobs.mkdir(parents=True, mode=0o700)
            os.chmod(st_q / "quarantine", 0o700)
            os.chmod(q_blobs, 0o700)
            b1_name = f"sha256-{b1_sha.split(':', 1)[1]}"
            q_file = q_blobs / b1_name
            q_file.write_bytes(b1)
            q_dir_st = os.lstat(q_blobs)
            q_file_st = os.lstat(q_file)
            q_exact = _V11S4.QuarantinedV11Release(
                blob_sources={b1_sha: (q_blobs, b1_name, len(b1))},
                tree_sources={},
                quarantine_blob_paths={b1_sha: os.fspath(q_file)},
                quarantine_tree_paths={},
                quarantine_blob_ids={b1_sha: (b1_name, q_dir_st.st_dev, q_dir_st.st_ino, q_file_st.st_dev, q_file_st.st_ino)},
                quarantine_tree_ids={},
            )
            _V11S4.stage_v11_release_content(st_q, q_exact)
            # Promotion never creates .qclaim-* sidecars or unlinks outside locked GC:
            self.assertTrue(q_file.exists())
            self.assertEqual([p.name for p in q_blobs.iterdir()], [b1_name])
            # Locked quarantine GC sweeps the canonical entry cleanly:
            gc_q_clean = _V11S4.gc_v11_content_store(st_q, keep_blob_shas={b1_sha}, keep_tree_shas=set(), sweep_quarantine=True)
            self.assertTrue(gc_q_clean["gc_complete"])
            self.assertFalse(q_file.exists())

            # --- Astra R7 L3: Quarantine tree GC preserves near-match filenames & reports unlink errors honestly ---
            q_trees = st_q / "quarantine" / "trees"
            q_trees.mkdir(parents=True, mode=0o700)
            os.chmod(q_trees, 0o700)
            near_match = q_trees / "sha256-not-a-digest.tar"
            near_match.write_bytes(b"keep-me")
            elig_tree = q_trees / ("sha256-" + "a" * 64 + ".tar")
            elig_tree.write_bytes(b"remove-me")
            real_unlink = os.unlink

            def _fail_elig_unlink(path: Any, *, dir_fd: int | None = None) -> None:
                if path == elig_tree.name:
                    raise PermissionError(errno.EACCES, "simulated unlink denial")
                if dir_fd is not None:
                    real_unlink(path, dir_fd=dir_fd)
                else:
                    real_unlink(path)

            with mock.patch.object(_V11S4.os, "unlink", side_effect=_fail_elig_unlink):
                gc_rep = _V11S4.gc_v11_content_store(st_q, keep_blob_shas=set(), keep_tree_shas=set(), sweep_quarantine=True)
            self.assertTrue(near_match.exists(), "Astra R7 L3: non-canonical near-match tree name must be preserved")
            self.assertTrue(elig_tree.exists())
            self.assertFalse(gc_rep["gc_complete"])
            self.assertEqual(len(gc_rep["quarantine_gc_errors"]), 1)
            self.assertIn(elig_tree.name, gc_rep["quarantine_gc_errors"][0]["path"])
            # Cleanup with real unlink removes ONLY the canonical eligible tree, STILL preserving near_match!
            gc_ok = _V11S4.gc_v11_content_store(st_q, keep_blob_shas=set(), keep_tree_shas=set(), sweep_quarantine=True)
            self.assertTrue(near_match.exists())
            self.assertFalse(elig_tree.exists())
            self.assertTrue(gc_ok["gc_complete"])

            # --- Astra R7 L2: Per-entry doctor OSError at lstat & watched-dir listdir becomes finding and continues! ---
            st_l2 = root / "st-l2"
            st_l2.mkdir(mode=0o700)
            os.chmod(st_l2, 0o700)
            l2_dir = root / "l2-dir"
            l2_dir.mkdir(mode=0o755)
            f_first = l2_dir / "a_err.txt"
            f_second = l2_dir / "z_missing.txt"
            f_first.write_bytes(b1)
            g_l2 = _build_v11_goal(
                policy_tar_bytes=pol,
                domain_coverage="comprehensive",
                files={
                    os.fspath(f_first): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    },
                    os.fspath(f_second): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    },
                },
                tier="managed",
                local_yes_required=False,
            )

            def _err_lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
                if path == "a_err.txt":
                    raise PermissionError(errno.EACCES, "simulated lstat permission denied")
                return real_lstat(path, dir_fd=dir_fd) if dir_fd is not None else real_lstat(path)

            real_listdir = os.listdir
            l2_dir_ino = os.lstat(l2_dir).st_ino

            def _err_listdir(path: Any = ".") -> list[str]:
                if isinstance(path, int) and os.fstat(path).st_ino == l2_dir_ino:
                    raise PermissionError(errno.EACCES, "simulated listdir permission denied")
                return real_listdir(path)

            with mock.patch.object(_V11S4.os, "lstat", side_effect=_err_lstat), mock.patch.object(
                _V11S4.os, "listdir", side_effect=_err_listdir
            ):
                rep_l2 = _V11S4.run_v11_doctor(st_l2, goal_doc=g_l2, pw_dir_resolver=lambda _u: os.fspath(root))
            self.assertEqual(rep_l2["status"], "findings")
            l2_pairs = {(f["code"], f["path"]) for f in rep_l2["findings"]}
            self.assertIn(("io_error", os.fspath(f_first)), l2_pairs)
            self.assertIn(("missing_entry", os.fspath(f_second)), l2_pairs)
            self.assertIn(("io_error", os.fspath(l2_dir)), l2_pairs)

            # --- Astra R7 L1: Unconditional candidate missing-sidecar + reader/writer context-size boundaries ---
            # Runs unconditionally even when account home is unrecognized!
            st_l1 = root / "st-l1-uncond"
            anc_l1 = root / "anc-l1.json"
            l1_dir = root / "l1-target"
            l1_dir.mkdir(mode=0o755)
            l1_long = os.fspath(l1_dir / (("l1_" * 30) + "file.txt"))
            with mock.patch.object(_V11S4, "default_pw_dir_resolver", side_effect=lambda _u: "/nonexistent/unrecognized-home"):
                _DV.init_device_state(
                    st_l1,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id="mac-l1",
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    bootstrap_owner_keys=(OWNER_KEY,),
                    rollback_anchor_path=anc_l1,
                    now=NOW,
                )
                g_l1_v1 = _build_v11_goal(
                    policy_tar_bytes=pol,
                    files={
                        l1_long: {
                            "state": "present",
                            "bundle": "dotfiles",
                            "owner": CUR_USER,
                            "group": CUR_GROUP,
                            "mode": "0644",
                            "conflict_policy": "refuse",
                            "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                        }
                    },
                    tier="consented",
                    local_yes_required=True,
                )
                r_l1_v1 = root / "rel-l1-v1"
                _write_v11_release_dir(
                    r_l1_v1, kr=kr, version=1, host_id="mac-l1", policy_tar_bytes=pol, goal_doc=g_l1_v1, blobs={b1_sha: b1}
                )
                p_l1_1 = _DV.propose_release(st_l1, release_source=r_l1_v1, allow_same_fs_anchor=True, now=NOW)
                rec_l1_1 = _sign_approval_record(
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": HOST_KEY,
                        "signer": OWNER_KEY,
                        "sig_alg": "ed25519",
                        "nonce": p_l1_1["nonce"],
                        "approval_seq": 1,
                        "proposed_sha256": p_l1_1["proposed_sha256"],
                        "briefing_sha256": p_l1_1["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": p_l1_1["ceremony_class"],
                    },
                    SEED_OWNER,
                )
                _DV.accept_release(
                    st_l1,
                    release_source=r_l1_v1,
                    record_bytes=rec_l1_1,
                    confirmed_domains=("device-trust", "dotfiles"),
                    allow_same_fs_anchor=True,
                    now=NOW,
                )
                gen_l1 = st_l1 / os.readlink(st_l1 / "current")
                orig_l1_tctx = (gen_l1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).read_bytes()
                cfg_l1 = _DV._load_device_config(st_l1)
                hwm_l1 = _DV._TUF.HighWaterMarkState.from_bytes((st_l1 / "hwm.json").read_bytes())
                g1_loaded = json.loads((gen_l1 / "goal.json").read_bytes().decode("utf-8"))
                # (1) Candidate verification with missing v11-tombstone-context.json fails closed:
                (gen_l1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).unlink()
                with self.assertRaises(_DV.DeviceValidateError) as cm_l1_cand:
                    _DV._verify_candidate_generation_dir(
                        st_l1,
                        cfg=cfg_l1,
                        hwm=hwm_l1,
                        rel_dir_name=gen_l1.name,
                        expected_gen_name=gen_l1.name,
                        expected_proposed_sha=_DV._AE.canonical_sha256(g1_loaded),
                    )
                self.assertEqual(cm_l1_cand.exception.code, "reconcile_ambiguous")
                (gen_l1 / _V11S4.TOMBSTONE_CONTEXT_FILENAME).write_bytes(orig_l1_tctx)
                # (2) Reader context-size boundary:
                with mock.patch.object(_DV, "MAX_TOMBSTONE_CONTEXT_BYTES", 32):
                    with self.assertRaises(_DV.DeviceValidateError) as cm_l1_rd:
                        _DV.verify_current_generation(st_l1, config=cfg_l1, hwm=hwm_l1, require_hwm_match=True)
                    self.assertEqual(cm_l1_rd.exception.code, "integrity_error")
                # (3) Writer context-size boundary:
                g_l1_v2 = _build_v11_goal(
                    policy_tar_bytes=pol,
                    files={l1_long: {"state": "absent"}},
                    tier="consented",
                    local_yes_required=True,
                )
                r_l1_v2 = root / "rel-l1-v2"
                _write_v11_release_dir(r_l1_v2, kr=kr, version=2, host_id="mac-l1", policy_tar_bytes=pol, goal_doc=g_l1_v2)
                with mock.patch.object(_DV, "MAX_TOMBSTONE_CONTEXT_BYTES", len(orig_l1_tctx) + 16):
                    p_l1_2 = _DV.propose_release(st_l1, release_source=r_l1_v2, allow_same_fs_anchor=True, now=NOW)
                    rec_l1_2 = _sign_approval_record(
                        {
                            "schema_version": 11,
                            "record_kind": "per-change",
                            "host": HOST_KEY,
                            "signer": OWNER_KEY,
                            "sig_alg": "ed25519",
                            "nonce": p_l1_2["nonce"],
                            "approval_seq": 2,
                            "baseline_sha256": p_l1_2["baseline_sha256"],
                            "proposed_sha256": p_l1_2["proposed_sha256"],
                            "briefing_sha256": p_l1_2["briefing_sha256"],
                            "verdict": "accept",
                            "ceremony_class": p_l1_2["ceremony_class"],
                        },
                        SEED_OWNER,
                    )
                    with self.assertRaises(_DV.DeviceValidateError) as cm_l1_wr:
                        _DV.accept_release(
                            st_l1, release_source=r_l1_v2, record_bytes=rec_l1_2, allow_same_fs_anchor=True, now=NOW
                        )
                    self.assertEqual(cm_l1_wr.exception.code, "tombstone_context_too_large")

    def test_r8_astra_and_fable_r9_hardening(self) -> None:
        """Unconditional regression tests for ALL Astra R8 (M1-M4/L1-L3) & Fable R8 (L1-L4) fixes."""
        pol = _build_tar({"policy/promises.cf": (0o644, b"body common control {}\n")})
        b1 = b"r9-blob-payload\n"
        b1_sha = _sha256_pref(b1)

        with tempfile.TemporaryDirectory(prefix="tendcf-r9-") as td:
            root = Path(td).resolve()

            # --- Astra R8 L2 / Fable R8 L3: Strict canonical fullmatch rejects trailing newline, whitespace, >20 digits ---
            for bad in ("17\n", "0\n", " 17", "17 ", "9" * 25, "1" + "0" * 20, "00", "01"):
                self.assertIsNone(_TUF.decode_fs_id(bad), f"must reject noncanonical {bad!r}")
            valid_tmp = ".tendcf-generations-owner.tmp-1-2-3-0123456789ab"
            self.assertIsNotNone(_TUF.GEN_BIND_TMP_NAME_RE.fullmatch(valid_tmp))
            self.assertIsNone(_TUF.GEN_BIND_TMP_NAME_RE.fullmatch(valid_tmp + "\n"))
            self.assertIs(_DV._GEN_BIND_TMP_NAME_RE, _TUF.GEN_BIND_TMP_NAME_RE)
            self.assertIs(_V11S4._GEN_BIND_TMP_NAME_RE, _TUF.GEN_BIND_TMP_NAME_RE)

            # --- Astra R8 M3 / Fable R8 L2: Regular-file fsync EROFS/EBADF propagates & Darwin F_FULLFSYNC runs ---
            st_sync = root / "st-sync"
            st_sync.mkdir(mode=0o700)
            os.chmod(st_sync, 0o700)
            gens_sync = root / "gens-sync"
            gens_sync.mkdir(mode=0o755)
            with mock.patch.object(_TUF.os, "fsync", side_effect=OSError(errno.EROFS, "simulated EROFS")):
                with self.assertRaises(OSError) as cm_erofs:
                    _V11S4.bind_external_generations_root(st_sync, gens_sync, host_id="mac-sync", host_key=HOST_KEY)
                self.assertEqual(cm_erofs.exception.errno, errno.EROFS)
            self.assertFalse((gens_sync / _V11S4.GENERATIONS_OWNER_FILENAME).exists())
            self.assertFalse((st_sync / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).exists())
            if sys.platform == "darwin":
                fullsync_calls: list[int] = []
                real_fcntl = _TUF.fcntl.fcntl

                def _spy_fcntl(fd: int, cmd: int, *a: Any, **kw: Any) -> Any:
                    if cmd == getattr(_TUF.fcntl, "F_FULLFSYNC", 51):
                        fullsync_calls.append(fd)
                    return real_fcntl(fd, cmd, *a, **kw)

                with mock.patch.object(_TUF.fcntl, "fcntl", side_effect=_spy_fcntl):
                    _V11S4.bind_external_generations_root(st_sync, gens_sync, host_id="mac-sync", host_key=HOST_KEY)
                self.assertGreaterEqual(len(fullsync_calls), 2)

            # --- Astra R8 M1 / Fable R8 L1: Parent-stage crash recovery (including post-fchown), preserve ambiguous, & dual-dir fsync ---
            st_ps = root / "st-ps"
            st_ps.mkdir(mode=0o700)
            os.chmod(st_ps, 0o700)
            pstage_dir = st_ps / "parent-stage"
            pstage_dir.mkdir(mode=0o700)
            os.chmod(pstage_dir, 0o700)
            crashed_empty = pstage_dir / "parent-stage-4242-0123456789abcdef"
            crashed_empty.mkdir(mode=0o755)
            # Simulate crashed empty dir already owned by target user (st_uid != euid):
            real_lstat = os.lstat

            class _OtherUidStat:
                def __init__(self, st: os.stat_result) -> None:
                    self._st = st
                    self.st_uid = st.st_uid + 1000

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._st, name)

            def _other_uid_lstat(path: Any, *, dir_fd: int | None = None) -> Any:
                st = real_lstat(path, dir_fd=dir_fd) if dir_fd is not None else real_lstat(path)
                if path == crashed_empty.name:
                    return _OtherUidStat(st)
                return st

            g_empty = _build_v11_goal(policy_tar_bytes=pol, tier="managed", local_yes_required=False)
            # Doctor surfaces residual parent-stage entry as a failing finding BEFORE recovery:
            doc_ps = _V11S4.run_v11_doctor(st_ps, goal_doc=g_empty)
            self.assertEqual(doc_ps["status"], "findings")
            self.assertTrue(any(f["code"] == "interrupted_parent_stage" for f in doc_ps["findings"]), doc_ps)
            # Reconcile recovers the empty post-fchown parent-stage dir cleanly on restart!
            with mock.patch.object(_V11S4.os, "lstat", side_effect=_other_uid_lstat):
                rep_ps = _V11S4.apply_v11_user_entries(st_ps, g_empty, staged_blobs={}, staged_trees={})
            self.assertIn(f"cleaned_parent_stage:{crashed_empty.name}", rep_ps["recovered_claims"])
            self.assertFalse(crashed_empty.exists())
            # Non-empty parent-stage dir MUST be preserved & refused:
            nonempty_ps = pstage_dir / "parent-stage-9999-fedcba9876543210"
            nonempty_ps.mkdir(mode=0o700)
            (nonempty_ps / "keep.txt").write_bytes(b"precious")
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_ne:
                _V11S4.apply_v11_user_entries(st_ps, g_empty, staged_blobs={}, staged_trees={})
            self.assertEqual(cm_ne.exception.code, "pending_claim_recovery_required")
            self.assertTrue((nonempty_ps / "keep.txt").is_file())
            shutil.rmtree(nonempty_ps)
            # Unexpected name in parent-stage/ MUST be preserved & refused:
            weird_ps = pstage_dir / "unexpected-name"
            weird_ps.mkdir(mode=0o700)
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_weird:
                _V11S4.apply_v11_user_entries(st_ps, g_empty, staged_blobs={}, staged_trees={})
            self.assertEqual(cm_weird.exception.code, "pending_claim_recovery_required")
            self.assertTrue(weird_ps.is_dir())
            weird_ps.rmdir()

            # Verify BOTH source (parent-stage) AND destination (cur_fd) dirs are fsynced on successful publish:
            fake_home_ps = root / "fake-home-ps"
            fake_home_ps.mkdir(mode=0o755)
            fake_home_ps_str = os.fspath(fake_home_ps)
            real_euid = os.geteuid()
            real_fstat = os.fstat
            pstage_ino = os.lstat(pstage_dir).st_ino
            home_ino = os.lstat(fake_home_ps).st_ino
            synced_inos_after_rename: list[int] = []
            rename_happened = [False]
            real_rename_nr = _V11S4._renameat_noreplace
            real_fsync_fn = _V11S4._fsync_fd

            class _RootStatR9:
                def __init__(self, st: os.stat_result) -> None:
                    self._st = st
                    self.st_uid = 0

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._st, name)

            def _root_fstat_r9(fd: int) -> Any:
                st = real_fstat(fd)
                return _RootStatR9(st) if st.st_uid == real_euid else st

            def _spy_rename(s_dfd: int, s_name: str, d_dfd: int, d_name: str) -> tuple[bool, int]:
                res = real_rename_nr(s_dfd, s_name, d_dfd, d_name)
                if res[0]:
                    rename_happened[0] = True
                return res

            def _spy_fsync(fd: int) -> None:
                if rename_happened[0]:
                    synced_inos_after_rename.append(real_fstat(fd).st_ino)
                real_fsync_fn(fd)

            with mock.patch.object(_V11S4.os, "geteuid", return_value=0), mock.patch.object(
                _V11S4.os, "fstat", side_effect=_root_fstat_r9
            ), mock.patch.object(_V11S4.os, "fchown", return_value=None), mock.patch.object(
                _V11S4._V11C,
                "_is_safe_user_home_dir",
                side_effect=lambda p: _V11S4._V11C.darwin_norm_key(p) if p == fake_home_ps_str else None,
            ), mock.patch.object(_V11S4, "_renameat_noreplace", side_effect=_spy_rename), mock.patch.object(
                _V11S4, "_fsync_fd", side_effect=_spy_fsync
            ):
                h_ps = _V11S4.open_parent_nofollow_verified(
                    os.fspath(fake_home_ps / "synced-child" / "leaf.txt"),
                    state_dir=st_ps,
                    owner="alice",
                    pw_dir_resolver=lambda _u: fake_home_ps_str,
                    allow_privileged=True,
                    create_missing_parents=True,
                    parent_uid=501,
                    parent_gid=20,
                )
                os.close(h_ps.dir_fd)
            self.assertIn(pstage_ino, synced_inos_after_rename)
            self.assertIn(home_ino, synced_inos_after_rename)

            # --- Astra R8 M2: Cross-filesystem refusal at FIRST missing parent for BOTH file & symlink, zero mutation ---
            exdev_home = root / "exdev-home"
            exdev_home.mkdir(mode=0o755)
            exdev_home_ino = os.lstat(exdev_home).st_ino

            class _DiffDevStat:
                def __init__(self, st: os.stat_result) -> None:
                    self._st = st
                    self.st_dev = st.st_dev + 77777

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._st, name)

            def _exdev_fstat(fd: int) -> Any:
                st = real_fstat(fd)
                return _DiffDevStat(st) if st.st_ino == exdev_home_ino else st

            blob_staged_path = st_ps / "blobs" / f"sha256-{b1_sha.split(':', 1)[1]}"
            blob_staged_path.parent.mkdir(mode=0o700, exist_ok=True)
            blob_staged_path.write_bytes(b1)
            g_exdev_file = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(exdev_home / "must-not-mkdir-f" / "sub" / "f.txt"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            g_exdev_sym = _build_v11_goal(
                policy_tar_bytes=pol,
                symlinks={
                    os.fspath(exdev_home / "must-not-mkdir-s" / "sub" / "lnk"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"dev_path": os.fspath(root)},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            with mock.patch.object(_V11S4.os, "fstat", side_effect=_exdev_fstat):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_ex_f:
                    _V11S4.apply_v11_user_entries(
                        st_ps,
                        g_exdev_file,
                        staged_blobs={b1_sha: os.fspath(blob_staged_path)},
                        staged_trees={},
                        create_missing_parents=True,
                    )
                self.assertEqual(cm_ex_f.exception.code, "cross_device_unsupported")
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_ex_s:
                    _V11S4.apply_v11_user_entries(
                        st_ps,
                        g_exdev_sym,
                        staged_blobs={},
                        staged_trees={},
                        create_missing_parents=True,
                    )
                self.assertEqual(cm_ex_s.exception.code, "cross_device_unsupported")
            self.assertEqual(os.listdir(exdev_home), [], "Astra R8 M2: destination must stay untouched on EXDEV")

            # --- Astra R8 M4: GC open-time EIO AND listdir EACCES record errors, set gc_complete=False, continue other GC ---
            st_gc = root / "st-gc-m4"
            st_gc.mkdir(mode=0o700)
            os.chmod(st_gc, 0o700)
            (st_gc / "trees").mkdir(mode=0o700)
            os.chmod(st_gc / "trees", 0o700)
            (st_gc / "blobs").mkdir(mode=0o700)
            os.chmod(st_gc / "blobs", 0o700)
            elig_blob = st_gc / "blobs" / ("sha256-" + "b" * 64)
            elig_blob.write_bytes(b"gc-me")
            real_open_sub = _V11S4._open_or_create_subdir_at_dfd

            def _eio_trees_open(parent_dfd: int, name: str, *a: Any, **kw: Any) -> Any:
                if name == "trees":
                    raise OSError(errno.EIO, "simulated EIO opening trees")
                return real_open_sub(parent_dfd, name, *a, **kw)

            with mock.patch.object(_V11S4, "_open_or_create_subdir_at_dfd", side_effect=_eio_trees_open):
                gc_eio = _V11S4.gc_v11_content_store(st_gc, keep_blob_shas=set(), keep_tree_shas=set())
            self.assertFalse(gc_eio["gc_complete"])
            self.assertTrue(any(e["path"] == "trees" for e in gc_eio["gc_errors"]), gc_eio)
            # Independent blob GC still completed!
            self.assertFalse(elig_blob.exists())
            self.assertIn(elig_blob.name, gc_eio["removed_blobs"])
            # Listdir error on trees/ also reports gc_complete=False instead of escaping:
            trees_ino = os.lstat(st_gc / "trees").st_ino
            real_listdir = os.listdir

            def _eacces_trees_listdir(path: Any = ".") -> list[str]:
                if isinstance(path, int) and real_fstat(path).st_ino == trees_ino:
                    raise PermissionError(errno.EACCES, "simulated trees listdir denied")
                return real_listdir(path)

            with mock.patch.object(_V11S4.os, "listdir", side_effect=_eacces_trees_listdir):
                gc_ld = _V11S4.gc_v11_content_store(st_gc, keep_blob_shas=set(), keep_tree_shas=set())
            self.assertFalse(gc_ld["gc_complete"])
            self.assertTrue(any(e["path"] == "trees" for e in gc_ld["gc_errors"]), gc_ld)

            # --- Astra R8 L1 + R9 L2 / Fable R9 L1: Promotion never unlinks or creates .qclaim-* files; locked GC sweeps canonical quarantine ---
            st_ql1 = root / "st-ql1"
            st_ql1.mkdir(mode=0o700)
            os.chmod(st_ql1, 0o700)
            qb_l1 = st_ql1 / "quarantine" / "blobs"
            qb_l1.mkdir(parents=True, mode=0o700)
            os.chmod(st_ql1 / "quarantine", 0o700)
            os.chmod(qb_l1, 0o700)
            bname_l1 = f"sha256-{b1_sha.split(':', 1)[1]}"
            qfile_l1 = qb_l1 / bname_l1
            qfile_l1.write_bytes(b1)
            qb_st = os.lstat(qb_l1)
            qf_st = os.lstat(qfile_l1)
            q_l1_obj = _V11S4.QuarantinedV11Release(
                blob_sources={b1_sha: (qb_l1, bname_l1, len(b1))},
                tree_sources={},
                quarantine_blob_paths={b1_sha: os.fspath(qfile_l1)},
                quarantine_tree_paths={},
                quarantine_blob_ids={b1_sha: (bname_l1, qb_st.st_dev, qb_st.st_ino, qf_st.st_dev, qf_st.st_ino)},
                quarantine_tree_ids={},
            )
            _V11S4.stage_v11_release_content(st_ql1, q_l1_obj)
            self.assertEqual([p.name for p in qb_l1.iterdir()], [bname_l1])
            gc_ql1 = _V11S4.gc_v11_content_store(st_ql1, keep_blob_shas={b1_sha}, keep_tree_shas=set(), sweep_quarantine=True)
            self.assertTrue(gc_ql1["gc_complete"])
            self.assertEqual([p.name for p in qb_l1.iterdir()], [])

            # --- Astra R8 L3: Comprehensive doctor skips vanished child (ENOENT) but reports child lstat/readlink OSError ---
            st_dl3 = root / "st-dl3"
            st_dl3.mkdir(mode=0o700)
            os.chmod(st_dl3, 0o700)
            comp_dir = root / "comp-dir-l3"
            comp_dir.mkdir(mode=0o755)
            f_decl = comp_dir / "declared.txt"
            f_decl.write_bytes(b1)
            f_vanish = comp_dir / "vanished.txt"
            f_vanish.write_bytes(b"vanish")
            f_err_lstat = comp_dir / "err_lstat.txt"
            f_err_lstat.write_bytes(b"err")
            s_err_rl = comp_dir / "err_readlink"
            s_err_rl.symlink_to("/tmp/some-target")
            g_dl3 = _build_v11_goal(
                policy_tar_bytes=pol,
                domain_coverage="comprehensive",
                files={
                    os.fspath(f_decl): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            real_readlink = os.readlink

            def _dl3_lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
                if path == "vanished.txt":
                    raise FileNotFoundError(errno.ENOENT, "vanished during scan")
                if path == "err_lstat.txt":
                    raise PermissionError(errno.EACCES, "child lstat denied")
                return real_lstat(path, dir_fd=dir_fd) if dir_fd is not None else real_lstat(path)

            def _dl3_readlink(path: Any, *, dir_fd: int | None = None) -> str:
                if path == "err_readlink":
                    raise PermissionError(errno.EACCES, "child readlink denied")
                return real_readlink(path, dir_fd=dir_fd) if dir_fd is not None else real_readlink(path)

            with mock.patch.object(_V11S4.os, "lstat", side_effect=_dl3_lstat), mock.patch.object(
                _V11S4.os, "readlink", side_effect=_dl3_readlink
            ):
                rep_dl3 = _V11S4.run_v11_doctor(st_dl3, goal_doc=g_dl3, pw_dir_resolver=lambda _u: os.fspath(root))
            self.assertEqual(rep_dl3["status"], "findings")
            dl3_pairs = {(f["code"], f["path"]) for f in rep_dl3["findings"]}
            self.assertNotIn(("io_error", os.fspath(f_vanish)), dl3_pairs)
            self.assertIn(("io_error", os.fspath(f_err_lstat)), dl3_pairs)
            self.assertIn(("io_error", os.fspath(s_err_rl)), dl3_pairs)

    def test_r9_astra_and_fable_r10_hardening(self) -> None:
        """Unconditional regression tests for ALL Astra R9 (M1-M3/L1-L3) & Fable R9 (L1) fixes."""
        pol = _build_tar({"policy/promises.cf": (0o644, b"body common control {}\n")})
        b1 = b"r10-blob-payload\n"
        b1_sha = _sha256_pref(b1)

        with tempfile.TemporaryDirectory(prefix="tendcf-r10-") as td:
            root = Path(td).resolve()

            # --- Astra R9 M1: Bind retry MUST re-attempt failed external-dir flush BEFORE removing journal ---
            st_m1 = root / "st-m1"
            st_m1.mkdir(mode=0o700)
            os.chmod(st_m1, 0o700)
            gens_m1 = root / "gens-m1"
            gens_m1.mkdir(mode=0o755)
            gens_m1_ino = os.lstat(gens_m1).st_ino
            real_dir_fsync = _V11S4._TUF._durable_fsync_dir_fd
            real_fstat = os.fstat
            fail_gens_post_pub = [True]
            gens_flush_attempts = [0]

            def _flaky_dir_fsync(fd: int) -> None:
                if real_fstat(fd).st_ino == gens_m1_ino and (gens_m1 / _V11S4.GENERATIONS_OWNER_FILENAME).exists():
                    gens_flush_attempts[0] += 1
                    if fail_gens_post_pub[0]:
                        raise OSError(errno.EIO, "simulated post-publish external dir flush EIO")
                real_dir_fsync(fd)

            with mock.patch.object(_V11S4._TUF, "_durable_fsync_dir_fd", side_effect=_flaky_dir_fsync):
                # 1st attempt: marker published, temp unlinked, external-dir flush fails -> journal MUST remain!
                with self.assertRaises(OSError) as cm_b1:
                    _V11S4.bind_external_generations_root(st_m1, gens_m1, host_id="mac-m1", host_key=HOST_KEY)
                self.assertEqual(cm_b1.exception.errno, errno.EIO)
                self.assertTrue((gens_m1 / _V11S4.GENERATIONS_OWNER_FILENAME).exists())
                self.assertTrue((st_m1 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).exists())
                self.assertEqual(os.listdir(gens_m1), [_V11S4.GENERATIONS_OWNER_FILENAME])
                # 2nd attempt with failure STILL active: MUST retry external-dir flush, fail again, & preserve journal!
                with self.assertRaises(OSError) as cm_b2:
                    _V11S4.bind_external_generations_root(st_m1, gens_m1, host_id="mac-m1", host_key=HOST_KEY)
                self.assertEqual(cm_b2.exception.errno, errno.EIO)
                self.assertTrue((st_m1 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).exists())
                self.assertEqual(gens_flush_attempts[0], 2)
                # 3rd attempt once flush recovers: flushes external dir, succeeds, & removes journal!
                fail_gens_post_pub[0] = False
                _V11S4.bind_external_generations_root(st_m1, gens_m1, host_id="mac-m1", host_key=HOST_KEY)
                self.assertFalse((st_m1 / _V11S4.GENERATIONS_BIND_JOURNAL_FILENAME).exists())
                self.assertEqual(gens_flush_attempts[0], 3)

            # --- Astra R9 M2 + R10 M1: Rename-aside before delete so mid-GC nested listdir EIO allows immediate re-promotion ---
            st_m2 = root / "st-m2"
            st_m2.mkdir(mode=0o700)
            os.chmod(st_m2, 0o700)
            m2_tree_bytes = _build_tar({"nested-sub/file.txt": (0o644, b"nested\n")})
            m2_tree_sha = _sha256_pref(m2_tree_bytes)
            m2_tree_hex = m2_tree_sha.split(":", 1)[1]
            m2_tree_name = f"sha256-{m2_tree_hex}.tar"
            m2_tree_src_dir = root / "m2-src-trees"
            m2_tree_src_dir.mkdir(mode=0o755)
            (m2_tree_src_dir / m2_tree_name).write_bytes(m2_tree_bytes)
            m2_manifest, _ = _V11S4._validate_tree_archive_stream(
                m2_tree_bytes,
                expected_sha256=m2_tree_sha,
                expected_file_count=1,
                expected_total_bytes=len(m2_tree_bytes),
                required_relpaths={"nested-sub/file.txt"},
                retain_payloads=False,
            )
            m2_q = _V11S4.QuarantinedV11Release(
                blob_sources={},
                tree_sources={m2_tree_sha: (m2_tree_src_dir, m2_tree_name, m2_manifest)},
                quarantine_blob_paths={},
                quarantine_tree_paths={},
            )
            _V11S4.stage_v11_release_content(st_m2, m2_q)
            stale_gen_name = f"sha256-{m2_tree_hex}"
            stale_gen_dir = st_m2 / "generations" / stale_gen_name
            stale_sub = stale_gen_dir / "nested-sub"
            self.assertTrue(stale_sub.is_dir())
            (st_m2 / "blobs").mkdir(mode=0o700, exist_ok=True)
            os.chmod(st_m2 / "blobs", 0o700)
            elig_blob_m2 = st_m2 / "blobs" / ("sha256-" + "f" * 64)
            elig_blob_m2.write_bytes(b"blob-ok")
            stale_sub_ino = os.lstat(stale_sub).st_ino
            real_listdir = os.listdir

            def _nested_eio_listdir(path: Any = ".") -> list[str]:
                if isinstance(path, int) and real_fstat(path).st_ino == stale_sub_ino:
                    raise OSError(errno.EIO, "simulated nested generation listdir EIO")
                return real_listdir(path)

            with mock.patch.object(_V11S4.os, "listdir", side_effect=_nested_eio_listdir):
                gc_m2 = _V11S4.gc_v11_content_store(st_m2, keep_blob_shas=set(), keep_tree_shas=set())
            self.assertFalse(gc_m2["gc_complete"])
            self.assertTrue(
                any(e["path"].startswith(f"generations/.gc-{stale_gen_name}-") for e in gc_m2["gc_errors"]), gc_m2
            )
            # Canonical path is ALREADY free (renamed aside to `.gc-sha256-...`)!
            self.assertFalse(stale_gen_dir.exists())
            gc_staged_left = [p for p in (st_m2 / "generations").iterdir() if p.name.startswith(f".gc-{stale_gen_name}-")]
            self.assertEqual(len(gc_staged_left), 1)
            self.assertFalse(elig_blob_m2.exists(), "independent blob GC must still complete")
            self.assertIn(elig_blob_m2.name, gc_m2["removed_blobs"])
            # Astra R10 M1: Immediately re-promoting the EXACT same authenticated digest BEFORE another GC MUST SUCCEED!
            _sb2, st2 = _V11S4.stage_v11_release_content(st_m2, m2_q)
            self.assertEqual(st2[m2_tree_sha], os.fspath(stale_gen_dir))
            self.assertEqual(stat.S_IMODE(os.lstat(stale_gen_dir).st_mode), 0o555)
            self.assertEqual((stale_gen_dir / "nested-sub" / "file.txt").read_bytes(), b"nested\n")
            # Follow-up GC keeping the active generation cleans up the leftover `.gc-sha256-...` staging dir cleanly!
            gc_m2_retry = _V11S4.gc_v11_content_store(st_m2, keep_blob_shas=set(), keep_tree_shas={m2_tree_sha})
            self.assertTrue(gc_m2_retry["gc_complete"], gc_m2_retry)
            self.assertTrue(stale_gen_dir.is_dir())
            self.assertEqual([p.name for p in (st_m2 / "generations").iterdir()], [stale_gen_name])
            # Restore write bits for TemporaryDirectory cleanup:
            os.chmod(stale_gen_dir, 0o755)
            os.chmod(stale_gen_dir / "nested-sub", 0o755)

            # --- Astra R10 L1: Legacy R9 `.qclaim-*` files are preserved AND surfaced in GC & doctor ---
            q_trees_r10 = st_m2 / "quarantine" / "trees"
            q_trees_r10.mkdir(parents=True, mode=0o700)
            os.chmod(st_m2 / "quarantine", 0o700)
            os.chmod(q_trees_r10, 0o700)
            leg_qc = q_trees_r10 / ".qclaim-4242-0123456789ab"
            leg_qc.write_bytes(b"legacy-r9-claim-bytes")
            gc_l1_r10 = _V11S4.gc_v11_content_store(
                st_m2, keep_blob_shas=set(), keep_tree_shas={m2_tree_sha}, sweep_quarantine=True
            )
            self.assertTrue(leg_qc.exists(), "Astra R10 L1: legacy R9 .qclaim-* must be preserved")
            self.assertEqual(leg_qc.read_bytes(), b"legacy-r9-claim-bytes")
            self.assertEqual(gc_l1_r10["preserved_quarantine_claims"], ["quarantine/trees/.qclaim-4242-0123456789ab"])
            g_doc_l1_r10 = _build_v11_goal(policy_tar_bytes=pol, tier="managed", local_yes_required=False)
            doc_l1_r10 = _V11S4.run_v11_doctor(st_m2, goal_doc=g_doc_l1_r10)
            self.assertEqual(doc_l1_r10["status"], "findings")
            self.assertTrue(
                any(
                    f["code"] == "legacy_quarantine_claim" and f["path"] == os.fspath(leg_qc)
                    for f in doc_l1_r10["findings"]
                ),
                doc_l1_r10,
            )

            # --- Astra R11 L1: fstat EIO on quarantine/blobs becomes io_error finding AND still reports quarantine/trees claim ---
            q_blobs_r11 = st_m2 / "quarantine" / "blobs"
            q_blobs_r11.mkdir(mode=0o700, exist_ok=True)
            os.chmod(q_blobs_r11, 0o700)
            q_blobs_r11_ino = os.lstat(q_blobs_r11).st_ino

            def _eio_qblobs_fstat(fd: int) -> os.stat_result:
                st = real_fstat(fd)
                if st.st_ino == q_blobs_r11_ino:
                    raise OSError(errno.EIO, "simulated quarantine/blobs fstat EIO")
                return st

            with mock.patch.object(_V11S4.os, "fstat", side_effect=_eio_qblobs_fstat):
                doc_r11_l1 = _V11S4.run_v11_doctor(st_m2, goal_doc=g_doc_l1_r10)
            self.assertEqual(doc_r11_l1["status"], "findings")
            r11_l1_pairs = {(f["code"], f["path"]) for f in doc_r11_l1["findings"]}
            self.assertIn(("io_error", os.fspath(q_blobs_r11)), r11_l1_pairs)
            self.assertIn(("legacy_quarantine_claim", os.fspath(leg_qc)), r11_l1_pairs)

            # --- Astra R11 M1: Two consecutive generations-dir flush failures preserve staged tree mode 0555 & bytes; 3rd succeeds ---
            st_r11_m1 = root / "st-r11-m1"
            st_r11_m1.mkdir(mode=0o700)
            os.chmod(st_r11_m1, 0o700)
            _V11S4.stage_v11_release_content(st_r11_m1, m2_q)
            gens_r11_dir = st_r11_m1 / "generations"
            gens_r11_ino = os.lstat(gens_r11_dir).st_ino
            real_stage4_fsync = _V11S4._fsync_fd
            fail_gens_sync = [True]
            gens_sync_calls = [0]

            def _flaky_gens_fsync(fd: int) -> None:
                if real_fstat(fd).st_ino == gens_r11_ino:
                    gens_sync_calls[0] += 1
                    if fail_gens_sync[0]:
                        raise OSError(errno.EIO, "simulated generations dir fsync EIO")
                real_stage4_fsync(fd)

            with mock.patch.object(_V11S4, "_fsync_fd", side_effect=_flaky_gens_fsync):
                # 1st GC: renames canonical tree aside, dir fsync fails -> MUST NOT chmod or delete staged tree!
                gc_r11_1 = _V11S4.gc_v11_content_store(st_r11_m1, keep_blob_shas=set(), keep_tree_shas=set())
                self.assertFalse(gc_r11_1["gc_complete"])
                self.assertEqual(gc_r11_1["removed_generations"], [])
                staged_r11 = [p for p in gens_r11_dir.iterdir() if p.name.startswith(f".gc-{stale_gen_name}-")]
                self.assertEqual(len(staged_r11), 1)
                self.assertEqual(stat.S_IMODE(os.lstat(staged_r11[0]).st_mode), 0o555)
                self.assertEqual((staged_r11[0] / "nested-sub" / "file.txt").read_bytes(), b"nested\n")
                # 2nd GC with fault STILL active: pre-retry dir fsync fails -> staged tree STILL untouched at 0555!
                gc_r11_2 = _V11S4.gc_v11_content_store(st_r11_m1, keep_blob_shas=set(), keep_tree_shas=set())
                self.assertFalse(gc_r11_2["gc_complete"])
                self.assertEqual(gc_r11_2["removed_generations"], [])
                self.assertEqual(gens_sync_calls[0], 2)
                self.assertEqual(stat.S_IMODE(os.lstat(staged_r11[0]).st_mode), 0o555)
                self.assertEqual((staged_r11[0] / "nested-sub" / "file.txt").read_bytes(), b"nested\n")
                # 3rd GC once flush recovers: flushes parent, deletes staged tree cleanly, reports gc_complete=True!
                fail_gens_sync[0] = False
                gc_r11_3 = _V11S4.gc_v11_content_store(st_r11_m1, keep_blob_shas=set(), keep_tree_shas=set())
                self.assertTrue(gc_r11_3["gc_complete"], gc_r11_3)
                self.assertEqual(gens_sync_calls[0], 3)
                self.assertEqual(os.listdir(gens_r11_dir), [])

            # --- Astra R12 M1: Darwin F_FULLFSYNC EIO at fcntl (with working os.fsync) MUST NOT fall back & delete staged tree ---
            if sys.platform == "darwin" and _V11S4._F_FULLFSYNC is not None:
                st_r12_m1 = root / "st-r12-m1"
                st_r12_m1.mkdir(mode=0o700)
                os.chmod(st_r12_m1, 0o700)
                _V11S4.stage_v11_release_content(st_r12_m1, m2_q)
                gens_r12_dir = st_r12_m1 / "generations"
                gens_r12_ino = os.lstat(gens_r12_dir).st_ino
                real_v11_fcntl = _V11S4.fcntl.fcntl
                fail_fullsync = [True]
                fullsync_hits = [0]

                def _eio_fullsync_fcntl(fd: int, cmd: int, *a: Any, **kw: Any) -> Any:
                    if cmd == _V11S4._F_FULLFSYNC and real_fstat(fd).st_ino == gens_r12_ino:
                        fullsync_hits[0] += 1
                        if fail_fullsync[0]:
                            raise OSError(errno.EIO, "simulated F_FULLFSYNC EIO")
                    return real_v11_fcntl(fd, cmd, *a, **kw)

                with mock.patch.object(_V11S4.fcntl, "fcntl", side_effect=_eio_fullsync_fcntl):
                    # 1st attempt: F_FULLFSYNC raises EIO (os.fsync untouched) -> staged tree MUST stay at 0555!
                    gc_r12_1 = _V11S4.gc_v11_content_store(st_r12_m1, keep_blob_shas=set(), keep_tree_shas=set())
                    self.assertFalse(gc_r12_1["gc_complete"])
                    self.assertEqual(gc_r12_1["removed_generations"], [])
                    staged_r12 = [p for p in gens_r12_dir.iterdir() if p.name.startswith(f".gc-{stale_gen_name}-")]
                    self.assertEqual(len(staged_r12), 1)
                    self.assertEqual(stat.S_IMODE(os.lstat(staged_r12[0]).st_mode), 0o555)
                    self.assertEqual((staged_r12[0] / "nested-sub" / "file.txt").read_bytes(), b"nested\n")
                    # 2nd attempt: pre-retry F_FULLFSYNC raises EIO -> staged tree STILL untouched at 0555!
                    gc_r12_2 = _V11S4.gc_v11_content_store(st_r12_m1, keep_blob_shas=set(), keep_tree_shas=set())
                    self.assertFalse(gc_r12_2["gc_complete"])
                    self.assertEqual(gc_r12_2["removed_generations"], [])
                    self.assertEqual(fullsync_hits[0], 2)
                    self.assertEqual(stat.S_IMODE(os.lstat(staged_r12[0]).st_mode), 0o555)
                    self.assertEqual((staged_r12[0] / "nested-sub" / "file.txt").read_bytes(), b"nested\n")
                    # 3rd attempt once fault clears -> deletes staged tree cleanly!
                    fail_fullsync[0] = False
                    gc_r12_3 = _V11S4.gc_v11_content_store(st_r12_m1, keep_blob_shas=set(), keep_tree_shas=set())
                    self.assertTrue(gc_r12_3["gc_complete"], gc_r12_3)
                    self.assertEqual(fullsync_hits[0], 3)
                    self.assertEqual(os.listdir(gens_r12_dir), [])

            # --- Astra R9 M3: Equal st_dev + distinct Linux mnt_id refuses BEFORE first mkdir for file AND symlink ---
            st_m3 = root / "st-m3"
            st_m3.mkdir(mode=0o700)
            os.chmod(st_m3, 0o700)
            (st_m3 / "blobs").mkdir(mode=0o700)
            os.chmod(st_m3 / "blobs", 0o700)
            b_staged = st_m3 / "blobs" / f"sha256-{b1_sha.split(':', 1)[1]}"
            b_staged.write_bytes(b1)
            mnt_home = root / "linux-bind-mnt-home"
            mnt_home.mkdir(mode=0o755)
            mnt_home_ino = os.lstat(mnt_home).st_ino
            st_m3_ino = os.lstat(st_m3).st_ino

            def _fake_linux_mnt(fd: int) -> int | None:
                ino = real_fstat(fd).st_ino
                if ino == st_m3_ino:
                    return 101
                if ino == mnt_home_ino:
                    return 202  # Same st_dev, distinct Linux mount ID!
                return 101

            g_mnt_file = _build_v11_goal(
                policy_tar_bytes=pol,
                files={
                    os.fspath(mnt_home / "no-mkdir-file" / "sub" / "a.txt"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            g_mnt_sym = _build_v11_goal(
                policy_tar_bytes=pol,
                symlinks={
                    os.fspath(mnt_home / "no-mkdir-sym" / "sub" / "lnk"): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "conflict_policy": "refuse",
                        "target": {"dev_path": os.fspath(root)},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            with mock.patch.object(_V11S4.sys, "platform", "linux"), mock.patch.object(
                _V11S4, "_read_linux_fd_mount_id", side_effect=_fake_linux_mnt
            ):
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_mf:
                    _V11S4.apply_v11_user_entries(
                        st_m3,
                        g_mnt_file,
                        staged_blobs={b1_sha: os.fspath(b_staged)},
                        staged_trees={},
                        create_missing_parents=True,
                    )
                self.assertEqual(cm_mf.exception.code, "cross_device_unsupported")
                with self.assertRaises(_V11S4.V11Stage4Error) as cm_ms:
                    _V11S4.apply_v11_user_entries(
                        st_m3,
                        g_mnt_sym,
                        staged_blobs={},
                        staged_trees={},
                        create_missing_parents=True,
                    )
                self.assertEqual(cm_ms.exception.code, "cross_device_unsupported")
            self.assertEqual(os.listdir(mnt_home), [], "Astra R9 M3: Linux mount mismatch must leave destination untouched")

            # --- Astra R9 L1: Legacy R8 `claims/.parent-stage-<pid>-<16hex>` recovers cleanly if empty, preserved if non-empty ---
            st_l1 = root / "st-l1-legacy-r8"
            st_l1.mkdir(mode=0o700)
            os.chmod(st_l1, 0o700)
            claims_l1 = st_l1 / "claims"
            claims_l1.mkdir(mode=0o700)
            os.chmod(claims_l1, 0o700)
            leg_empty = claims_l1 / ".parent-stage-7777-0123456789abcdef"
            leg_empty.mkdir(mode=0o755)
            g_empty = _build_v11_goal(policy_tar_bytes=pol, tier="managed", local_yes_required=False)
            rep_leg = _V11S4.apply_v11_user_entries(st_l1, g_empty, staged_blobs={}, staged_trees={})
            self.assertIn(f"cleaned_parent_stage:{leg_empty.name}", rep_leg["recovered_claims"])
            self.assertFalse(leg_empty.exists())
            leg_nonempty = claims_l1 / ".parent-stage-8888-fedcba9876543210"
            leg_nonempty.mkdir(mode=0o700)
            (leg_nonempty / "keep.bin").write_bytes(b"keep")
            with self.assertRaises(_V11S4.V11Stage4Error) as cm_lne:
                _V11S4.apply_v11_user_entries(st_l1, g_empty, staged_blobs={}, staged_trees={})
            self.assertEqual(cm_lne.exception.code, "pending_claim_recovery_required")
            self.assertTrue((leg_nonempty / "keep.bin").is_file())

            # --- Astra R9 L3: Comprehensive doctor reports open failure on watched dir AFTER declared entry passed ---
            st_l3 = root / "st-l3-doc"
            st_l3.mkdir(mode=0o700)
            os.chmod(st_l3, 0o700)
            wdir_l3 = root / "watched-l3"
            wdir_l3.mkdir(mode=0o755)
            f_ok_l3 = wdir_l3 / "ok.txt"
            f_ok_l3.write_bytes(b1)
            os.chmod(f_ok_l3, 0o644)
            g_l3 = _build_v11_goal(
                policy_tar_bytes=pol,
                domain_coverage="comprehensive",
                files={
                    os.fspath(f_ok_l3): {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": CUR_USER,
                        "group": CUR_GROUP,
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": b1_sha, "size_bytes": len(b1)}},
                    }
                },
                tier="managed",
                local_yes_required=False,
            )
            real_open_parent = _V11S4.open_parent_nofollow_verified

            def _fail_probe_open(dest_path: str, *a: Any, **kw: Any) -> Any:
                if dest_path.endswith("/.tendcf-doctor-probe"):
                    raise _V11S4.V11Stage4Error("simulated watched-dir open failure", code="io_error")
                return real_open_parent(dest_path, *a, **kw)

            with mock.patch.object(_V11S4, "open_parent_nofollow_verified", side_effect=_fail_probe_open):
                rep_l3 = _V11S4.run_v11_doctor(st_l3, goal_doc=g_l3, pw_dir_resolver=lambda _u: os.fspath(root))
            self.assertEqual(rep_l3["status"], "findings")
            self.assertTrue(
                any(
                    f["code"] == "io_error" and f["domain"] == "comprehensive" and f["path"] == os.fspath(wdir_l3)
                    for f in rep_l3["findings"]
                ),
                rep_l3,
            )


if __name__ == "__main__":
    unittest.main()
