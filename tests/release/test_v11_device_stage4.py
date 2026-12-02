"""Pure-stdlib isolated tests (`python3 -I -S -W error`) for Schema v11 Stage 4 device validator & read-only `doctor` (PR B2)."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any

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
SEED_HOST = bytes([0x41] * 32)
SEED_OWNER = bytes([0x42] * 32)
HOST_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_HOST).hex()
OWNER_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_OWNER).hex()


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

    snap_signed = {
        "_type": "snapshot",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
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
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=2)),
        "snapshot_meta": {
            "version": version,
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
                        "owner": "alice",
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
                        "owner": "alice",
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
                        "owner": "alice",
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
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha1, "size_bytes": len(file_v1)}},
                    }
                },
                symlinks={
                    s_alpha: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "skills", "relpath": "alpha"},
                    },
                    s_beta: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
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

            # 1. Propose v1: quarantines ONLY; active blobs/ and generations/ MUST NOT exist yet!
            prop1 = _DV.propose_release(
                state,
                release_source=rel1,
                confirmed_domains=["device-trust", "dotfiles"],
                allow_same_fs_anchor=True,
                now=NOW,
            )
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
            doc_cli_ok = subprocess.run(
                [sys.executable, "-I", "-S", os.fspath(REPO / "tools" / "tendcf_validate.py"), "doctor", "--state-dir", os.fspath(state)],
                capture_output=True,
                text=True,
                check=False,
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
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "overwrite",
                        "content": {"blob": {"sha256": bsha2, "size_bytes": len(file_v2)}},
                    }
                },
                symlinks={
                    s_alpha: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "skills", "relpath": "alpha"},
                    },
                },
                dev_symlinks={
                    s_dev: {
                        "state": "present",
                        "bundle": "dev-links",
                        "owner": "alice",
                        "group": "staff",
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

            # Propose v2 & verify ALL O-1, G-2, G-4, D5 briefing annotations!
            prop2 = _DV.propose_release(state, release_source=rel2, allow_same_fs_anchor=True, now=NOW)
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

            # Actuate v2: updates s_alpha under double-lock, creates s_dev, sweeps s_beta, GCs gen1 & blob1!
            app_u2 = _DV.apply_v11_user_state(state, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(app_u2["swept_links"], [s_beta])
            self.assertFalse(os.path.lexists(s_beta))
            self.assertEqual(os.readlink(s_alpha), f"{state}/generations/sha256-{tsha2.split(':', 1)[1]}/alpha")
            self.assertEqual(os.readlink(s_dev), os.fspath(dev_target))
            self.assertEqual(Path(f_dest).read_bytes(), file_v2)
            self.assertIn(f"sha256-{tsha1.split(':', 1)[1]}", app_u2["gc"]["removed_generations"])
            self.assertIn(f"sha256-{bsha1.split(':', 1)[1]}", app_u2["gc"]["removed_blobs"])
            self.assertFalse((state / "generations" / f"sha256-{tsha1.split(':', 1)[1]}").exists())

            # 6. Drift injection + Read-only `doctor` CLI (exit 1, ZERO disk/ledger mutation)!
            #    - mutate f_dest content (content_mismatch)
            #    - add undeclared symlink pointing into generations/ (extra_managed_link)
            Path(f_dest).write_bytes(b"drifted!\n")
            extra_link = skills_dir / "rogue-gen-link"
            extra_link.symlink_to(f"{state}/generations/sha256-{tsha2.split(':', 1)[1]}/alpha")
            ledger_snap = (state / "managed-links.tsv").read_bytes()

            doc_cli_fail = subprocess.run(
                [sys.executable, "-I", "-S", os.fspath(REPO / "tools" / "tendcf_validate.py"), "doctor", "--state-dir", os.fspath(state)],
                capture_output=True,
                text=True,
                check=False,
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
                    s1: {"state": "present", "owner": "alice", "conflict_policy": "refuse", "target": {"tree": "sk", "relpath": "s1"}},
                    s2: {"state": "present", "owner": "alice", "conflict_policy": "refuse", "target": {"tree": "sk", "relpath": "s2"}},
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
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha, "size_bytes": len(blob)}},
                    },
                    f_mode: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha, "size_bytes": len(blob)}},
                    },
                    f_hard: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": bsha, "size_bytes": len(blob)}},
                    },
                },
                symlinks={
                    s_wrong: {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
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
            # 1. Default max_schema_version=9 device refuses v11 release with version_above_ceiling (exit 3)!
            state9 = root / "state9"
            _DV.init_device_state(
                state9,
                bootstrap_root_bytes=kr["root_v1"],
                host_id="mac-v9",
                host_key=HOST_KEY,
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

            # 2. Isolated 4-file v9 verifier bundle (WITHOUT v11_contract.py or v11_device_stage4.py)
            #    MUST import cleanly under `python3 -I -S -W error`, validate v9, and fail closed on v11!
            bundle_dir = root / "four-file-v9"
            bundle_dir.mkdir()
            for fname in ("tendcf_validate.py", "approval_enforce.py", "projector.py", "tuf_release.py"):
                shutil.copy2(REPO / "tools" / fname, bundle_dir / fname)

            probe = (
                "import importlib.util, sys\n"
                "from pathlib import Path\n"
                "p = Path(sys.argv[1])\n"
                "spec = importlib.util.spec_from_file_location('_dv4', p / 'tendcf_validate.py')\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "sys.modules['_dv4'] = mod\n"
                "spec.loader.exec_module(mod)\n"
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
                [sys.executable, "-I", "-S", "-W", "error", "-c", probe, os.fspath(bundle_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("STANDALONE_V9_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
