"""U2a normative gate L1/L2 evidence: read-only drift, reconvergence-first, and zero host-secret disclosure.

Verifies the device-side clauses of `docs/architecture/master-implementation-plan-2026-12-10.md` §3.1
rows `L1 / L2`:
  (a) Live regular-file and managed-symlink drift stays strictly read-only across `doctor`,
      `get_device_status`, and `preview` (verified with root + per-entry `os.lstat` dev/ino/mode/
      digest/readlink snapshots), and `apply-user` reconverges the committed generation without
      adopting live host drift or advancing to an unconsented release.
  (b) Synthetic private host values / canary tokens placed in drifted managed files, drifted
      managed symlink targets, unmanaged extra files, and tested malformed device-side boundaries
      (`user_launchagent.py` `parse_device_config` / `check_state` across all malformed cases;
      `DeviceConfig.from_bytes` on malformed `rollback_anchor_path`, `generations_root`, unknown
      keys, non-JSON, and malformed `pilot_allowlist` payloads; `approval-record.json`; and
      `rollback-anchor.json`) are never leaked into JSON reports, `propose`/`preview` briefings,
      stdout/stderr, serialized refusal payloads (`code`, message, `details`), or device/anchor
      state trees. Pre-existing `DeviceConfig.from_bytes` error messages for invalid `host_id`
      and `created_at` (`tools/tendcf_validate.py`, `tools/tuf_release.py`) currently echo the
      rejected input value and are tracked as explicit exceptions for a separate redaction PR
      rather than claimed opaque here.

Compiler-side `L6` redaction and malformed fleet/lock/recipe sentinels are tested separately in
`compiler/tests/test_issue192_l6_redaction.py` and `compiler/tests/test_issue206_job_a_eligibility.py`.
Pure stdlib; runs under `python3 -I -S -B` with zero `compiler/` imports (`device-boundary-lint`).
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import pwd
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_U1 = _load("_l1l2_u1_helpers", REPO / "tests" / "release" / "test_v11_u1_doctor_and_gates.py")
_ULA = _load("_l1l2_user_launchagent", REPO / "deploy" / "darwin" / "user_launchagent.py")
_V11C = _load("_l1l2_v11_contract", REPO / "tools" / "v11_contract.py")

_H = _U1._H
_DV = _U1._DV
_TUF = _U1._TUF
_env = _U1._env
_per_change_record = _U1._per_change_record
NOW = _U1.NOW
HOST_ID = _U1.HOST_ID
HOST_KEY = _U1.HOST_KEY
OWNER_KEY = _U1.OWNER_KEY
CUR_USER = _U1.CUR_USER
CUR_GROUP = _U1.CUR_GROUP
DOMAINS = _U1.DOMAINS

DRIFT_SECRET = "tendcf-canary-value-alpha"
UNMANAGED_SECRET = "tendcf-canary-value-beta"
BOUNDARY_SECRET = "tendcf-canary-value-gamma"


def _validated_home_tmp_parent() -> Path:
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    if home.is_symlink() or not home.is_dir():
        raise RuntimeError(f"unexpected home dir: {home}")
    cache = home / ".cache"
    try:
        st = os.lstat(cache)
    except FileNotFoundError:
        os.mkdir(cache, 0o700)
        st = os.lstat(cache)
    if not os.path.isdir(cache) or cache.is_symlink() or st.st_uid != os.geteuid():
        raise RuntimeError(f"unsafe cache parent: {cache}")
    return cache


def _strict_tree_snapshot(root: Path) -> dict[str, tuple[Any, ...]]:
    """Capture root metadata plus every descendant via `os.lstat` (dev, ino, mode, size/digest/readlink)."""
    rst = os.lstat(root)
    snap: dict[str, tuple[Any, ...]] = {
        ".": ("root", rst.st_dev, rst.st_ino, stat.S_IMODE(rst.st_mode), rst.st_uid),
    }

    def _walk(cur: Path, prefix: str) -> None:
        for name in sorted(os.listdir(cur)):
            p = cur / name
            rel = f"{prefix}/{name}" if prefix else name
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                snap[rel] = ("l", st.st_dev, st.st_ino, os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                snap[rel] = ("d", st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode), st.st_uid)
                _walk(p, rel)
            elif stat.S_ISREG(st.st_mode):
                raw = p.read_bytes()
                snap[rel] = (
                    "f",
                    st.st_dev,
                    st.st_ino,
                    stat.S_IMODE(st.st_mode),
                    st.st_uid,
                    st.st_size,
                    hashlib.sha256(raw).hexdigest(),
                )
            else:
                snap[rel] = ("o", st.st_dev, st.st_ino, st.st_mode)

    _walk(root, "")
    return snap


def _serialize_error_surface(exc: BaseException, stdout_text: str, stderr_text: str) -> str:
    """Serialize full CLI-equivalent error payload (`code`, message, `details`) plus captured stdout/stderr."""
    payload = {
        "code": getattr(exc, "code", None),
        "error": str(exc),
        "details": getattr(exc, "details", None),
    }
    return json.dumps(payload, sort_keys=True, default=str) + "\n" + stdout_text + "\n" + stderr_text


def _write_signed_release(
    rel_dir: Path,
    *,
    kr: dict[str, Any],
    version: int,
    policy_tar_bytes: bytes,
    goal_doc: dict[str, Any],
    blobs: dict[str, bytes],
    tree_tars: dict[str, bytes] | None = None,
) -> Path:
    (rel_dir / "targets").mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(rel_dir / "root.json", kr["root_v1"], mode=0o644)
    goal_bytes = _TUF.jcs_bytes(goal_doc)
    _TUF.atomic_write_bytes(rel_dir / "targets" / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    _TUF.atomic_write_bytes(rel_dir / "targets" / f"{HOST_ID}.goal.json", goal_bytes, mode=0o644)
    targets_map: dict[str, dict[str, Any]] = {
        "targets/policy-tree.tar": {
            "hashes": {"sha256": hashlib.sha256(policy_tar_bytes).hexdigest()},
            "length": len(policy_tar_bytes),
        },
        f"targets/{HOST_ID}.goal.json": {
            "hashes": {"sha256": hashlib.sha256(goal_bytes).hexdigest()},
            "length": len(goal_bytes),
        },
    }
    if blobs:
        (rel_dir / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
        for pref_sha, raw in blobs.items():
            bhex = pref_sha.split(":", 1)[1]
            _TUF.atomic_write_bytes(rel_dir / "targets" / "blobs" / f"sha256-{bhex}", raw, mode=0o644)
            targets_map[f"targets/blobs/sha256-{bhex}"] = {"hashes": {"sha256": bhex}, "length": len(raw)}
    if tree_tars:
        (rel_dir / "targets" / "trees").mkdir(parents=True, exist_ok=True)
        for pref_sha, raw in tree_tars.items():
            thex = pref_sha.split(":", 1)[1]
            _TUF.atomic_write_bytes(rel_dir / "targets" / "trees" / f"sha256-{thex}.tar", raw, mode=0o644)
            targets_map[f"targets/trees/sha256-{thex}.tar"] = {"hashes": {"sha256": thex}, "length": len(raw)}

    tgt_signed = {
        "_type": "targets",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + _U1.datetime.timedelta(days=30)),
        "custom": {
            "release_number": version,
            "site_repo": "https://github.com/example/tendcf-l1-l2",
            "site_private_commit": "1" * 40,
            "site_private_tree": "2" * 40,
            "site_lock_sha256": "sha256:" + "3" * 64,
            "tendcf_rev": "4" * 40,
            "tendcf_tree": "5" * 40,
            "gate_tools_tendcf_rev": "4" * 40,
            "plugin_set": {"in_tree": [], "out_of_tree": [], "canonical_digest": "sha256:" + "6" * 64},
            "signer_backend": "ci-env-secret",
            "signer_path": "job-b-ci",
            "break_glass": False,
            "job_a_run_id": f"l1l2-a-{version}",
            "job_b_prime_run_id": f"l1l2-bp-{version}",
            "ceremony_marker_id": None,
        },
        "targets": targets_map,
    }
    tgt_bytes = _TUF.sign_tuf_metadata("targets", tgt_signed, [kr["targets_s"]])
    _TUF.atomic_write_bytes(rel_dir / "targets.json", tgt_bytes, mode=0o644)
    snap_signed = {
        "_type": "snapshot",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + _U1.datetime.timedelta(days=14)),
        "meta": {
            "targets.json": {
                "version": version,
                "hashes": {"sha256": hashlib.sha256(tgt_bytes).hexdigest()},
                "length": len(tgt_bytes),
            }
        },
    }
    snap_bytes = _TUF.sign_tuf_metadata("snapshot", snap_signed, [kr["snapshot_s"]])
    _TUF.atomic_write_bytes(rel_dir / "snapshot.json", snap_bytes, mode=0o644)
    ts_signed = {
        "_type": "timestamp",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(NOW + _U1.datetime.timedelta(days=2)),
        "snapshot_meta": {
            "version": version,
            "hashes": {"sha256": hashlib.sha256(snap_bytes).hexdigest()},
            "length": len(snap_bytes),
        },
    }
    ts_bytes = _TUF.sign_tuf_metadata("timestamp", ts_signed, [kr["timestamp_s"]])
    _TUF.atomic_write_bytes(rel_dir / "timestamp.json", ts_bytes, mode=0o644)
    return rel_dir


def _build_file_and_symlink_goal(
    *,
    policy_tar: bytes,
    files: dict[str, bytes],
    symlink_dest: str | None = None,
    tree_payload: bytes | None = None,
    conflict_policy: str = "refuse",
) -> tuple[dict[str, Any], dict[str, bytes], dict[str, bytes]]:
    entries: dict[str, Any] = {}
    blobs: dict[str, bytes] = {}
    for dest, raw in files.items():
        psha = _H._sha256_pref(raw)
        blobs[psha] = raw
        entries[dest] = {
            "state": "present",
            "bundle": "dotfiles",
            "owner": CUR_USER,
            "group": CUR_GROUP,
            "mode": "0644",
            "conflict_policy": conflict_policy,
            "content": {"blob": {"sha256": psha, "size_bytes": len(raw)}},
        }
    trees: dict[str, dict[str, Any]] | None = None
    symlinks: dict[str, dict[str, Any]] | None = None
    tree_tars: dict[str, bytes] = {}
    if symlink_dest is not None and tree_payload is not None:
        tree_tar = _H._build_tar({"payload.txt": (0o644, tree_payload)}, prefix="")
        tsha = _H._sha256_pref(tree_tar)
        tree_tars[tsha] = tree_tar
        trees = {
            "demo-tree": {
                "state": "present",
                "sha256": tsha,
                "file_count": 1,
                "total_bytes": len(tree_tar),
            }
        }
        symlinks = {
            symlink_dest: {
                "state": "present",
                "bundle": "dotfiles",
                "owner": CUR_USER,
                "group": CUR_GROUP,
                "conflict_policy": conflict_policy,
                "target": {"tree": "demo-tree", "relpath": "payload.txt"},
            }
        }
    return (
        _H._build_v11_goal(policy_tar_bytes=policy_tar, files=entries, trees=trees, symlinks=symlinks),
        blobs,
        tree_tars,
    )


def _tree_contains_secret(root: Path, secret: bytes) -> bool:
    for cur, _dirs, files in os.walk(root):
        for fname in files:
            p = Path(cur) / fname
            if p.is_symlink():
                if secret in os.readlink(p).encode("utf-8", errors="surrogateescape"):
                    return True
                continue
            if not p.is_file():
                continue
            if secret in p.read_bytes():
                return True
    return False


class TestL1L2U2aReadOnlyDriftAndDisclosure(unittest.TestCase):
    def test_l1_drift_is_readonly_and_reconvergence_precedes_adoption_without_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-l1-drift-", dir=_validated_home_tmp_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            state = root / "state"
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir(mode=0o700)
            dest = home / "managed.conf"
            link_dest = home / "managed.link"
            unmanaged = home / "local-private.conf"

            kr = _H._make_tuf_keyring()
            pol = _H._build_tar({"promises.cf": (0o644, b"# l1 policy\n")}, prefix="policy/")
            with _env():
                _DV.init_device_state(
                    state,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id=HOST_ID,
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    expected_supervisor="launchd",
                    bootstrap_owner_keys=(OWNER_KEY,),
                    rollback_anchor_path=anchor_dir / "rollback-anchor.json",
                    disallow_standing_grants=True,
                    require_briefing_sha256=True,
                    require_complete_display=True,
                    now=NOW,
                )
                g1, b1, t1 = _build_file_and_symlink_goal(
                    policy_tar=pol,
                    files={os.fspath(dest): b"committed-v1\n"},
                    symlink_dest=os.fspath(link_dest),
                    tree_payload=b"committed-tree-v1\n",
                    conflict_policy="overwrite",
                )
                rel1 = _write_signed_release(
                    root / "rel1", kr=kr, version=1, policy_tar_bytes=pol, goal_doc=g1, blobs=b1, tree_tars=t1
                )
                prop1 = _DV.propose_release(
                    state, release_source=rel1, confirmed_domains=DOMAINS, now=NOW, allow_same_fs_anchor=True
                )
                _DV.accept_release(
                    state,
                    release_source=rel1,
                    record_bytes=_per_change_record(prop1, seq=1, briefing=True, baseline=True),
                    confirmed_domains=DOMAINS,
                    now=NOW,
                    allow_same_fs_anchor=True,
                )
                res1 = _DV.apply_v11_user_state(state, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual(res1["status"], "applied")
                self.assertEqual(dest.read_bytes(), b"committed-v1\n")
                self.assertTrue(link_dest.is_symlink())
                committed_link_target = os.readlink(link_dest)
                self.assertEqual(link_dest.read_bytes(), b"committed-tree-v1\n")
                gen1_target = os.readlink(state / "current")

                # Introduce live regular-file drift AND managed-symlink retarget drift (pointing to a rogue
                # file containing a synthetic secret), plus an unmanaged local secret file.
                drifted_bytes = f"host-drifted={DRIFT_SECRET}\n".encode("utf-8")
                unmanaged_bytes = f"unmanaged={UNMANAGED_SECRET}\n".encode("utf-8")
                rogue_target = home / "rogue-link-target.conf"
                rogue_target.write_bytes(f"rogue-symlink-content={DRIFT_SECRET}\n".encode("utf-8"))
                dest.write_bytes(drifted_bytes)
                os.unlink(link_dest)
                os.symlink(os.fspath(rogue_target), link_dest)
                unmanaged.write_bytes(unmanaged_bytes)

                # Prepare a pending Release 2 adding managed-v2.conf to exercise preview + isolated propose under drift.
                dest2 = home / "managed-v2.conf"
                g2, b2, t2 = _build_file_and_symlink_goal(
                    policy_tar=pol,
                    files={os.fspath(dest): b"committed-v1\n", os.fspath(dest2): b"committed-v2\n"},
                    symlink_dest=os.fspath(link_dest),
                    tree_payload=b"committed-tree-v1\n",
                    conflict_policy="overwrite",
                )
                rel2 = _write_signed_release(
                    root / "rel2", kr=kr, version=2, policy_tar_bytes=pol, goal_doc=g2, blobs=b2, tree_tars=t2
                )

                before_state = _strict_tree_snapshot(state)
                before_anchor = _strict_tree_snapshot(anchor_dir)
                before_home = _strict_tree_snapshot(home)

                # 1. Read-only doctor reports BOTH file and symlink drift, mutates ZERO bytes/inodes, leaks ZERO secrets
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    doc_drift = _DV.doctor_device_state(state, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual(doc_drift["status"], "findings")
                self.assertEqual(doc_drift["halt_status"], "needs-reconverge")
                drift_by_path = {
                    f.get("path"): f.get("code") for f in doc_drift.get("findings", []) if isinstance(f, dict)
                }
                self.assertEqual(drift_by_path.get(os.fspath(dest)), "content_mismatch")
                self.assertEqual(drift_by_path.get(os.fspath(link_dest)), "target_mismatch")
                self.assertEqual(_strict_tree_snapshot(state), before_state)
                self.assertEqual(_strict_tree_snapshot(anchor_dir), before_anchor)
                self.assertEqual(_strict_tree_snapshot(home), before_home)
                doc_dump = json.dumps(doc_drift, sort_keys=True) + buf_out.getvalue() + buf_err.getvalue()
                self.assertNotIn(DRIFT_SECRET, doc_dump)
                self.assertNotIn(UNMANAGED_SECRET, doc_dump)

                # 2. Read-only get_device_status + preview_release reach Release 2, mutate ZERO bytes/inodes, leak ZERO secrets
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    st_cur = _DV.get_device_status(state, now=NOW, allow_same_fs_anchor=True)
                    prev2 = _DV.preview_release(state, release_source=rel2, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual(prev2["status"], "previewed")
                self.assertEqual(prev2["briefing"]["new_release_version"], 2)
                self.assertIs(prev2["persisted"], False)
                self.assertIs(prev2["preview_only"], True)
                self.assertEqual(_strict_tree_snapshot(state), before_state)
                self.assertEqual(_strict_tree_snapshot(anchor_dir), before_anchor)
                self.assertEqual(_strict_tree_snapshot(home), before_home)
                prev_dump = (
                    json.dumps({"s": st_cur, "p": prev2}, sort_keys=True, default=str)
                    + buf_out.getvalue()
                    + buf_err.getvalue()
                )
                self.assertNotIn(DRIFT_SECRET, prev_dump)
                self.assertNotIn(UNMANAGED_SECRET, prev_dump)

                # 3. Exercise propose_release under active live drift in an isolated state/anchor
                # (same drifted home) -> briefing/JSON/streams leak ZERO secrets and home is untouched.
                iso_state = root / "iso-state"
                iso_anchor_dir = root / "iso-anchor"
                iso_anchor_dir.mkdir(mode=0o700)
                _DV.init_device_state(
                    iso_state,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id=HOST_ID,
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    expected_supervisor="launchd",
                    bootstrap_owner_keys=(OWNER_KEY,),
                    rollback_anchor_path=iso_anchor_dir / "rollback-anchor.json",
                    disallow_standing_grants=True,
                    require_briefing_sha256=True,
                    require_complete_display=True,
                    now=NOW,
                )
                buf_out1, buf_err1 = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out1), redirect_stderr(buf_err1):
                    iso_prop1 = _DV.propose_release(
                        iso_state, release_source=rel1, confirmed_domains=DOMAINS, now=NOW, allow_same_fs_anchor=True
                    )
                self.assertEqual(iso_prop1["status"], "proposed")
                prop1_dump = (
                    json.dumps(iso_prop1, sort_keys=True, default=str)
                    + "\n"
                    + buf_out1.getvalue()
                    + "\n"
                    + buf_err1.getvalue()
                )
                self.assertNotIn(DRIFT_SECRET, prop1_dump)
                self.assertNotIn(UNMANAGED_SECRET, prop1_dump)
                for secret_bytes in (DRIFT_SECRET.encode("utf-8"), UNMANAGED_SECRET.encode("utf-8")):
                    self.assertFalse(_tree_contains_secret(iso_state, secret_bytes))
                    self.assertFalse(_tree_contains_secret(iso_anchor_dir, secret_bytes))
                _DV.accept_release(
                    iso_state,
                    release_source=rel1,
                    record_bytes=_per_change_record(iso_prop1, seq=1, briefing=True, baseline=True),
                    confirmed_domains=DOMAINS,
                    now=NOW,
                    allow_same_fs_anchor=True,
                )
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    prop2_drift = _DV.propose_release(
                        iso_state, release_source=rel2, now=NOW, allow_same_fs_anchor=True
                    )
                self.assertEqual(prop2_drift["status"], "proposed")
                self.assertEqual(prop2_drift["briefing"]["new_release_version"], 2)
                prop2_dump = (
                    json.dumps(prop2_drift, sort_keys=True, default=str)
                    + "\n"
                    + buf_out.getvalue()
                    + "\n"
                    + buf_err.getvalue()
                )
                self.assertNotIn(DRIFT_SECRET, prop2_dump)
                self.assertNotIn(UNMANAGED_SECRET, prop2_dump)
                for secret_bytes in (DRIFT_SECRET.encode("utf-8"), UNMANAGED_SECRET.encode("utf-8")):
                    self.assertFalse(_tree_contains_secret(iso_state, secret_bytes))
                    self.assertFalse(_tree_contains_secret(iso_anchor_dir, secret_bytes))
                self.assertEqual(_strict_tree_snapshot(home), before_home)

                # 4. Reconvergence restores committed Release 1 file + symlink (never adopts drift or Release 2) and leaks ZERO secrets
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    reconv = _DV.apply_v11_user_state(state, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual(reconv["status"], "applied")
                self.assertEqual(dest.read_bytes(), b"committed-v1\n")
                self.assertTrue(link_dest.is_symlink())
                self.assertEqual(os.readlink(link_dest), committed_link_target)
                self.assertEqual(link_dest.read_bytes(), b"committed-tree-v1\n")
                self.assertEqual(unmanaged.read_bytes(), unmanaged_bytes)
                self.assertEqual(os.readlink(state / "current"), gen1_target)
                self.assertFalse(os.path.lexists(dest2))
                reconv_dump = json.dumps(reconv, sort_keys=True) + buf_out.getvalue() + buf_err.getvalue()
                self.assertNotIn(DRIFT_SECRET, reconv_dump)
                self.assertNotIn(UNMANAGED_SECRET, reconv_dump)

                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    doc_after = _DV.doctor_device_state(state, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual((doc_after["status"], doc_after["halt_status"]), ("ok", None))
                after_dump = json.dumps(doc_after, sort_keys=True) + buf_out.getvalue() + buf_err.getvalue()
                self.assertNotIn(DRIFT_SECRET, after_dump)
                self.assertNotIn(UNMANAGED_SECRET, after_dump)
                for secret_bytes in (DRIFT_SECRET.encode("utf-8"), UNMANAGED_SECRET.encode("utf-8")):
                    self.assertFalse(_tree_contains_secret(state, secret_bytes))
                    self.assertFalse(_tree_contains_secret(anchor_dir, secret_bytes))

    def test_l1_refuse_policy_drift_refuses_without_adopting_or_leaking_secret(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tendcf-l1-refuse-", dir=_validated_home_tmp_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            state = root / "state"
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir(mode=0o700)
            dest = home / "refuse-managed.conf"
            kr = _H._make_tuf_keyring()
            pol = _H._build_tar({"promises.cf": (0o644, b"# l1 refuse policy\n")}, prefix="policy/")
            with _env():
                _DV.init_device_state(
                    state,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id=HOST_ID,
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    expected_supervisor="launchd",
                    bootstrap_owner_keys=(OWNER_KEY,),
                    rollback_anchor_path=anchor_dir / "rollback-anchor.json",
                    disallow_standing_grants=True,
                    require_briefing_sha256=True,
                    require_complete_display=True,
                    now=NOW,
                )
                g1, b1, t1 = _build_file_and_symlink_goal(
                    policy_tar=pol, files={os.fspath(dest): b"committed-refuse-v1\n"}, conflict_policy="refuse"
                )
                rel1 = _write_signed_release(
                    root / "rel1", kr=kr, version=1, policy_tar_bytes=pol, goal_doc=g1, blobs=b1, tree_tars=t1
                )
                prop1 = _DV.propose_release(
                    state, release_source=rel1, confirmed_domains=DOMAINS, now=NOW, allow_same_fs_anchor=True
                )
                _DV.accept_release(
                    state,
                    release_source=rel1,
                    record_bytes=_per_change_record(prop1, seq=1, briefing=True, baseline=True),
                    confirmed_domains=DOMAINS,
                    now=NOW,
                    allow_same_fs_anchor=True,
                )
                self.assertEqual(
                    _DV.apply_v11_user_state(state, now=NOW, allow_same_fs_anchor=True)["status"], "applied"
                )
                drifted = f"local-secret={DRIFT_SECRET}\n".encode("utf-8")
                dest.write_bytes(drifted)
                before_cur = (state / "current" / "goal.json").read_bytes()
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        _DV.apply_v11_user_state(state, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual(cm.exception.code, "unmanaged_target_conflict")
                err_surface = _serialize_error_surface(cm.exception, buf_out.getvalue(), buf_err.getvalue())
                self.assertNotIn(DRIFT_SECRET, err_surface)
                self.assertEqual(dest.read_bytes(), drifted)
                self.assertEqual((state / "current" / "goal.json").read_bytes(), before_cur)
                self.assertFalse(_tree_contains_secret(state, DRIFT_SECRET.encode("utf-8")))
                self.assertFalse(_tree_contains_secret(anchor_dir, DRIFT_SECRET.encode("utf-8")))

    def test_l2_device_and_launchagent_boundaries_never_leak_synthetic_secrets(self) -> None:
        # 1. Malformed device-config.json (including pilot_allowlist fields) containing synthetic secrets ->
        # user_launchagent.parse_device_config refuses opaquely on all 8 inputs, and DeviceConfig.from_bytes
        # refuses opaquely on the 6 tested opaque cases (malformed paths, unknown keys, non-JSON, and
        # malformed pilot_allowlist payloads via real PilotAllowlist.from_doc), checked across full serialized
        # error surfaces. The remaining 2 cases (`host_id` and `created_at`) have pre-existing value-echoing
        # errors in `tools/tendcf_validate.py` / `tools/tuf_release.py` and are tracked explicitly below as
        # `dv_opaque=False` exceptions pending a separate redaction PR (not claimed opaque here).
        ula_bad_configs = (
            (
                False,
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": f"bad/{BOUNDARY_SECRET}",
                        "host_key": HOST_KEY,
                        "max_schema_version": 11,
                        "created_at": "2026-12-18T00:00:00Z",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            ),
            (
                True,
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": HOST_ID,
                        "host_key": HOST_KEY,
                        "max_schema_version": 11,
                        "rollback_anchor_path": f"relative/{BOUNDARY_SECRET}",
                        "created_at": "2026-12-18T00:00:00Z",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            ),
            (
                True,
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": HOST_ID,
                        "host_key": HOST_KEY,
                        "max_schema_version": 11,
                        "generations_root": f"relative/{BOUNDARY_SECRET}",
                        "created_at": "2026-12-18T00:00:00Z",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            ),
            (
                False,
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": HOST_ID,
                        "host_key": HOST_KEY,
                        "max_schema_version": 11,
                        "created_at": f"not-a-timestamp-{BOUNDARY_SECRET}",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            ),
            (
                True,
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": HOST_ID,
                        "host_key": HOST_KEY,
                        "max_schema_version": 11,
                        "created_at": "2026-12-18T00:00:00Z",
                        "unknown_key": BOUNDARY_SECRET,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            ),
            (
                True,
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": HOST_ID,
                        "host_key": HOST_KEY,
                        "max_schema_version": 11,
                        "created_at": "2026-12-18T00:00:00Z",
                        "pilot_allowlist": {
                            "host_id": HOST_ID,
                            "owner_user": CUR_USER,
                            "allowed_domains": ["dotfiles"],
                            "allowed_kinds": ["file"],
                            "allowed_dest_prefixes": [".config/app"],
                            "unexpected_field": BOUNDARY_SECRET,
                        },
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            ),
            (
                True,
                json.dumps(
                    {
                        "schema_version": 1,
                        "host_id": HOST_ID,
                        "host_key": HOST_KEY,
                        "max_schema_version": 11,
                        "created_at": "2026-12-18T00:00:00Z",
                        "pilot_allowlist": BOUNDARY_SECRET,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            ),
            (True, f"not-json-{BOUNDARY_SECRET}".encode("utf-8")),
        )
        for dv_opaque, bad_raw in ula_bad_configs:
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                with self.assertRaises(_ULA.LaunchAgentError) as cm_ula:
                    _ULA.parse_device_config(bad_raw)
            self.assertEqual(cm_ula.exception.code, "device_config_invalid")
            self.assertNotIn(
                BOUNDARY_SECRET,
                _serialize_error_surface(cm_ula.exception, buf_out.getvalue(), buf_err.getvalue()),
            )
            if dv_opaque:
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    with self.assertRaises(_DV.DeviceValidateError) as cm_dv:
                        _DV.DeviceConfig.from_bytes(bad_raw)
                self.assertEqual(cm_dv.exception.code, "integrity_error")
                self.assertNotIn(
                    BOUNDARY_SECRET,
                    _serialize_error_surface(cm_dv.exception, buf_out.getvalue(), buf_err.getvalue()),
                )

        # 2. Malformed rollback-anchor.json and approval-record.json containing synthetic secrets -> refused opaquely
        with tempfile.TemporaryDirectory(prefix="tendcf-l2-anchor-", dir=_validated_home_tmp_parent()) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            state = root / "state"
            anchor_dir = root / "anchor"
            anchor_dir.mkdir(mode=0o700)
            anchor = anchor_dir / "rollback-anchor.json"
            home = root / "home"
            home.mkdir(mode=0o700)
            kr = _H._make_tuf_keyring()
            pol = _H._build_tar({"promises.cf": (0o644, b"# l2 policy\n")}, prefix="policy/")
            with _env():
                _DV.init_device_state(
                    state,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id=HOST_ID,
                    host_key=HOST_KEY,
                    max_schema_version=11,
                    expected_supervisor="launchd",
                    bootstrap_owner_keys=(OWNER_KEY,),
                    rollback_anchor_path=anchor,
                    disallow_standing_grants=True,
                    require_briefing_sha256=True,
                    require_complete_display=True,
                    now=NOW,
                )
                g1, b1, t1 = _build_file_and_symlink_goal(policy_tar=pol, files={os.fspath(home / "a.conf"): b"v1\n"})
                rel1 = _write_signed_release(
                    root / "rel1", kr=kr, version=1, policy_tar_bytes=pol, goal_doc=g1, blobs=b1, tree_tars=t1
                )
                prop1 = _DV.propose_release(
                    state, release_source=rel1, confirmed_domains=DOMAINS, now=NOW, allow_same_fs_anchor=True
                )
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    with self.assertRaises(_DV.DeviceValidateError) as cm_rec:
                        _DV.accept_release(
                            state,
                            release_source=rel1,
                            record_bytes=f'{{"verdict":"{BOUNDARY_SECRET}"}}'.encode("utf-8"),
                            confirmed_domains=DOMAINS,
                            now=NOW,
                            allow_same_fs_anchor=True,
                        )
                self.assertEqual(cm_rec.exception.code, "unsupported_schema_version")
                self.assertNotIn(
                    BOUNDARY_SECRET,
                    _serialize_error_surface(cm_rec.exception, buf_out.getvalue(), buf_err.getvalue()),
                )

                # Commit rel1 so doctor evaluates the active generation against the corrupt anchor
                prop1_ok = _DV.propose_release(
                    state, release_source=rel1, confirmed_domains=DOMAINS, now=NOW, allow_same_fs_anchor=True
                )
                _DV.accept_release(
                    state,
                    release_source=rel1,
                    record_bytes=_per_change_record(prop1_ok, seq=1, briefing=True, baseline=True),
                    confirmed_domains=DOMAINS,
                    now=NOW,
                    allow_same_fs_anchor=True,
                )
                self.assertEqual(
                    _DV.apply_v11_user_state(state, now=NOW, allow_same_fs_anchor=True)["status"], "applied"
                )
                self.assertIsNotNone(prop1)

                # Corrupt rollback-anchor.json containing synthetic secret -> doctor reports integrity without leaking secret
                anchor.write_text(f'{{"corrupt": "{BOUNDARY_SECRET}"}}\n', encoding="utf-8")
                os.chmod(anchor, 0o600)
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    doc = _DV.doctor_device_state(state, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual(doc["halt_status"], "integrity")
                self.assertNotIn(
                    BOUNDARY_SECRET,
                    json.dumps(doc, sort_keys=True) + buf_out.getvalue() + buf_err.getvalue(),
                )

                # Tampered device-config.json containing synthetic secret -> user_launchagent check_state stays opaque
                cfg_path = state / "device-config.json"
                cfg_path.write_text(f'{{"tampered": "{BOUNDARY_SECRET}"}}\n', encoding="utf-8")
                os.chmod(cfg_path, 0o600)
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    facts, findings = _ULA.check_state(os.fspath(state))
                ula_dump = (
                    json.dumps({"facts": facts, "findings": findings}, sort_keys=True)
                    + buf_out.getvalue()
                    + buf_err.getvalue()
                )
                self.assertIn("device_config_invalid", [f["code"] for f in findings])
                self.assertNotIn(BOUNDARY_SECRET, ula_dump)


if __name__ == "__main__":
    unittest.main()
