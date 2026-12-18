"""Pure-stdlib golden-state verification tests for Podman and Nix configs (frdminc/tendcf#164).

Runs cleanly under `python3 -I -S -m unittest discover -s tests/golden_state -v`
with zero third-party packages, zero root privileges, zero running Podman daemon,
and zero `nix` binary required.

Verifies:
  1. Schema v11 structural, canonical-JCS, digest, and projector contracts for
     representative Podman (user-scope + systemd Quadlet units) and Nix
     (user-scope dotfiles + NixOS passthrough boundary) fixtures.
  2. Real Stage 4 (`tools/v11_device_stage4.py`) hermetic convergence (TUF
     quarantine -> stage -> apply -> read-only doctor) of both Podman and Nix
     user-scope configs against native golden trees via `golden_state.py`.
  3. Discriminating negative tests proving every divergence class (missing,
     extra, same-size SHA-256 flip, size, mode, symlink target swap, symlink
     payload flip, file-vs-symlink type, owner/group, mtime, and FIFO) fails
     loudly with structured diagnostics.
"""

from __future__ import annotations

import copy
import datetime
import grp
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import stat
import sys
import tempfile
import unittest
from typing import Any

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"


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


_GS = _load("_tendcf_golden_state", HERE / "golden_state.py")
_V11C = _load("_tendcf_v11_contract", REPO / "tools" / "v11_contract.py")
_PROJ = _load("_tendcf_golden_projector", REPO / "tools" / "projector.py")
_TUF = _load("_tendcf_tuf_release", REPO / "tools" / "tuf_release.py")
_V11S4 = _load("_tendcf_golden_stage4", REPO / "tools" / "v11_device_stage4.py")
_SIGNER = _load("_tendcf_golden_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")

NOW = datetime.datetime(2026, 12, 18, 5, 0, 0, tzinfo=datetime.timezone.utc)
CUR_UID = os.geteuid()
CUR_GID = os.getegid()
CUR_USER = pwd.getpwuid(CUR_UID).pw_name
CUR_GROUP = grp.getgrgid(CUR_GID).gr_name


def _sha256_pref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _dir_has_uniform_st_dev(candidate: str) -> bool:
    """Return True iff newly created files and dirs under `candidate` share `st_dev`.

    Linux overlayfs assigns an anonymous `st_dev` to directories while regular
    files inherit the upper layer's `st_dev`, which trips Stage 4's strict
    same-filesystem guard (`_assert_same_mount`). Checking here lets the test
    run cleanly without `TMPDIR` overrides inside overlayfs containers while
    using the default system tempdir on ext4/APFS/tmpfs.
    """
    try:
        with tempfile.TemporaryDirectory(dir=candidate) as probe_dir:
            probe_file = Path(probe_dir) / "probe"
            probe_file.write_bytes(b"ok")
            return os.lstat(probe_dir).st_dev == os.lstat(probe_file).st_dev
    except OSError:
        return False


def _uniform_st_dev_tempdir() -> tempfile.TemporaryDirectory[str]:
    default_dir = tempfile.gettempdir()
    if _dir_has_uniform_st_dev(default_dir):
        return tempfile.TemporaryDirectory()
    if os.path.isdir("/dev/shm") and _dir_has_uniform_st_dev("/dev/shm"):
        return tempfile.TemporaryDirectory(dir="/dev/shm")
    return tempfile.TemporaryDirectory()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _val in pairs:
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)
    return dict(pairs)


def _load_fixture_json(rel: str) -> tuple[bytes, dict[str, Any]]:
    raw = (FIXTURES / rel).read_bytes()
    doc = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    return raw, doc


def _podman_fixture_payloads() -> tuple[dict[str, tuple[str, bytes]], dict[str, tuple[int, bytes]], bytes]:
    pod_dir = FIXTURES / "podman"
    files_map = {
        ".config/containers/containers.conf": ("0644", (pod_dir / "files" / "containers.conf").read_bytes()),
        ".config/containers/storage.conf": ("0644", (pod_dir / "files" / "storage.conf").read_bytes()),
        ".config/containers/registries.conf": ("0644", (pod_dir / "files" / "registries.conf").read_bytes()),
        ".config/containers/auth.json": ("0600", (pod_dir / "files" / "auth.json").read_bytes()),
    }
    quadlets_map = {
        "app-cache.container": (0o644, (pod_dir / "quadlets" / "app-cache.container").read_bytes()),
        "app-data.volume": (0o644, (pod_dir / "quadlets" / "app-data.volume").read_bytes()),
        "app-net.network": (0o644, (pod_dir / "quadlets" / "app-net.network").read_bytes()),
    }
    tree_tar = _GS.build_deterministic_ustar(quadlets_map)
    return files_map, quadlets_map, tree_tar


def _nix_fixture_payloads() -> tuple[dict[str, tuple[str, bytes]], dict[str, tuple[int, bytes]], bytes]:
    nix_dir = FIXTURES / "nix"
    files_map = {
        ".config/nix/nix.conf": ("0644", (nix_dir / "files" / "nix.conf").read_bytes()),
        ".local/bin/nix-env-check": ("0755", (nix_dir / "files" / "nix-env-check").read_bytes()),
    }
    profile_map = {
        "bin/profile-banner": (0o755, (nix_dir / "profile" / "bin" / "profile-banner").read_bytes()),
        "git/config": (0o644, (nix_dir / "profile" / "git" / "config").read_bytes()),
        "ripgrep/ripgreprc": (0o644, (nix_dir / "profile" / "ripgrep" / "ripgreprc").read_bytes()),
    }
    tree_tar = _GS.build_deterministic_ustar(profile_map)
    return files_map, profile_map, tree_tar


def _rebind_user_scope_goal(
    template_goal: dict[str, Any],
    *,
    domain_name: str,
    target_home: Path,
    owner: str,
    group: str,
    policy_tar_bytes: bytes,
) -> dict[str, Any]:
    """Rebind `/Users/operator` paths and `operator`/`staff` in a fixture goal for hermetic local apply."""
    goal = copy.deepcopy(template_goal)
    goal["domains"]["device-trust"]["entries"]["policy-tree"]["tree"]["sha256"] = _sha256_pref(
        policy_tar_bytes
    )
    old_prefix = "/Users/operator"
    new_prefix = os.fspath(target_home)

    dom_entries = goal["domains"][domain_name]["entries"]
    if "file" in dom_entries:
        rebound_files: dict[str, Any] = {}
        for fpath, body in dom_entries["file"].items():
            assert fpath.startswith(old_prefix + "/")
            new_path = new_prefix + fpath[len(old_prefix) :]
            new_body = copy.deepcopy(body)
            if new_body.get("state") == "present":
                new_body["owner"] = owner
                new_body["group"] = group
            rebound_files[new_path] = new_body
        dom_entries["file"] = rebound_files

    if "symlink" in dom_entries:
        rebound_syms: dict[str, Any] = {}
        for spath, body in dom_entries["symlink"].items():
            assert spath.startswith(old_prefix + "/")
            new_path = new_prefix + spath[len(old_prefix) :]
            new_body = copy.deepcopy(body)
            if new_body.get("state") == "present":
                new_body["owner"] = owner
                new_body["group"] = group
            rebound_syms[new_path] = new_body
        dom_entries["symlink"] = rebound_syms

    if "link-writer" in dom_entries:
        rebound_lw: dict[str, Any] = {}
        for lw_key, body in dom_entries["link-writer"].items():
            assert lw_key.startswith(old_prefix + "/")
            rebound_lw[new_prefix + lw_key[len(old_prefix) :]] = copy.deepcopy(body)
        dom_entries["link-writer"] = rebound_lw

    return goal


def _make_tuf_targets_and_release(
    release_dir: Path,
    *,
    host_id: str,
    goal_doc: dict[str, Any],
    policy_tar_bytes: bytes,
    blobs: dict[str, bytes],
    trees: dict[str, bytes],
) -> tuple[bytes, Any]:
    """Write a complete TUF-signed v11 release directory and return `(goal_raw, verified_targets)`."""
    def _mk_signer(seed_byte: int) -> tuple[Any, str]:
        seed = bytes([seed_byte] * 32)
        pub = _SIGNER.public_key_from_seed(seed)
        kid = "ed25519:" + pub.hex()
        return _TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid

    r1_s, r1_k = _mk_signer(21)
    r2_s, r2_k = _mk_signer(22)
    t_s, t_k = _mk_signer(23)
    s_s, s_k = _mk_signer(24)
    ts_s, ts_k = _mk_signer(25)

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

    (release_dir / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
    (release_dir / "targets" / "trees").mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(release_dir / "root.json", root_bytes, mode=0o644)

    goal_raw = _TUF.jcs_bytes(goal_doc)
    _TUF.atomic_write_bytes(release_dir / "targets" / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    _TUF.atomic_write_bytes(release_dir / "targets" / f"{host_id}.goal.json", goal_raw, mode=0o644)

    targets_map: dict[str, dict[str, Any]] = {
        "targets/policy-tree.tar": {
            "hashes": {"sha256": hashlib.sha256(policy_tar_bytes).hexdigest()},
            "length": len(policy_tar_bytes),
        },
        f"targets/{host_id}.goal.json": {
            "hashes": {"sha256": hashlib.sha256(goal_raw).hexdigest()},
            "length": len(goal_raw),
        },
    }
    for bsha, raw in blobs.items():
        bhex = bsha.split(":", 1)[1]
        _TUF.atomic_write_bytes(release_dir / "targets" / "blobs" / f"sha256-{bhex}", raw, mode=0o644)
        targets_map[f"targets/blobs/sha256-{bhex}"] = {"hashes": {"sha256": bhex}, "length": len(raw)}
    for tsha, raw in trees.items():
        thex = tsha.split(":", 1)[1]
        _TUF.atomic_write_bytes(release_dir / "targets" / "trees" / f"sha256-{thex}.tar", raw, mode=0o644)
        targets_map[f"targets/trees/sha256-{thex}.tar"] = {"hashes": {"sha256": thex}, "length": len(raw)}

    tgt_signed = {
        "_type": "targets",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": 1,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=30)),
        "custom": {
            "release_number": 1,
            "site_repo": "https://github.com/example/tendcf-golden-fixture",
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
            "job_a_run_id": "gha-run-1",
            "job_b_prime_run_id": "gha-bp-1",
            "ceremony_marker_id": None,
        },
        "targets": targets_map,
    }
    tgt_bytes = _TUF.sign_tuf_metadata("targets", tgt_signed, [t_s])
    _TUF.atomic_write_bytes(release_dir / "targets.json", tgt_bytes, mode=0o644)

    snap_signed = {
        "_type": "snapshot",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": 1,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=7)),
        "meta": {
            "targets.json": {
                "version": 1,
                "length": len(tgt_bytes),
                "hashes": {"sha256": hashlib.sha256(tgt_bytes).hexdigest()},
            }
        },
    }
    snap_bytes = _TUF.sign_tuf_metadata("snapshot", snap_signed, [s_s])
    _TUF.atomic_write_bytes(release_dir / "snapshot.json", snap_bytes, mode=0o644)

    ts_signed = {
        "_type": "timestamp",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": 1,
        "expires": _TUF.format_utc_timestamp(NOW + datetime.timedelta(days=1)),
        "snapshot_meta": {
            "version": 1,
            "length": len(snap_bytes),
            "hashes": {"sha256": hashlib.sha256(snap_bytes).hexdigest()},
        },
    }
    ts_bytes = _TUF.sign_tuf_metadata("timestamp", ts_signed, [ts_s])
    _TUF.atomic_write_bytes(release_dir / "timestamp.json", ts_bytes, mode=0o644)

    verified = _TUF.verify_tuf_release(
        trusted_root_bytes=root_bytes,
        timestamp_bytes=ts_bytes,
        snapshot_bytes=snap_bytes,
        targets_bytes=tgt_bytes,
        release_dir=release_dir,
        now=NOW,
    )
    return goal_raw, verified.targets


def _materialize_native_home(
    home_root: Path,
    store_root: Path,
    *,
    files: dict[str, tuple[str, bytes]],
    store_entries: dict[str, tuple[int, bytes]],
    symlinks: dict[str, str],
) -> None:
    """Materialize a native golden home and read-only store tree with exact modes."""
    for rel, (raw_mode, data) in sorted(store_entries.items()):
        store_path = store_root / rel
        store_path.parent.mkdir(parents=True, exist_ok=True)
        store_path.write_bytes(data)
        # Mirror Nix store / tendcf generation read-only normalization (0555 if owner-exec else 0444).
        os.chmod(store_path, 0o555 if (raw_mode & 0o100) else 0o444)

    for rel, (mode_str, data) in sorted(files.items()):
        dest = home_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        os.chmod(dest, int(mode_str, 8))

    for link_rel, store_rel in sorted(symlinks.items()):
        dest = home_root / link_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(os.fspath(store_root / store_rel), os.fspath(dest))


class TestSchemaV11FixtureContracts(unittest.TestCase):
    """Validate Schema v11 canonical bytes, structural rules, projector parity, and supervisor boundaries."""

    GOAL_FIXTURES = (
        "podman/goal-file-user-scope.json",
        "podman/goal-file-systemd-units.json",
        "nix/goal-file-user-scope.json",
        "nix/goal-file-nixos-passthrough.json",
    )

    def test_all_goal_fixtures_are_canonical_jcs_and_v11_valid(self) -> None:
        for rel in self.GOAL_FIXTURES:
            with self.subTest(fixture=rel):
                raw, doc = _load_fixture_json(rel)
                self.assertEqual(
                    _PROJ._jcs_dumps(doc),
                    raw,
                    f"{rel} must be canonical RFC 8785 JCS bytes with no trailing newline",
                )
                self.assertEqual(_V11C.validate_v11_goal_structure(doc), [])

    def test_fixture_digests_and_sizes_match_disk_sources(self) -> None:
        pod_files, pod_quadlets, pod_tar = _podman_fixture_payloads()
        _raw, pod_goal = _load_fixture_json("podman/goal-file-user-scope.json")
        pod_entries = pod_goal["domains"]["podman-user"]["entries"]

        self.assertEqual(
            pod_entries["artifact-tree"]["podman-quadlets"],
            {
                "file_count": len(pod_quadlets),
                "sha256": _sha256_pref(pod_tar),
                "state": "present",
                "total_bytes": len(pod_tar),
            },
        )
        for rel, (mode_str, raw_bytes) in pod_files.items():
            entry = pod_entries["file"][f"/Users/operator/{rel}"]
            self.assertEqual(entry["mode"], mode_str)
            self.assertEqual(entry["content"]["blob"]["sha256"], _sha256_pref(raw_bytes))
            self.assertEqual(entry["content"]["blob"]["size_bytes"], len(raw_bytes))

        nix_files, nix_profile, nix_tar = _nix_fixture_payloads()
        _raw, nix_goal = _load_fixture_json("nix/goal-file-user-scope.json")
        nix_entries = nix_goal["domains"]["nix-profile"]["entries"]

        self.assertEqual(
            nix_entries["artifact-tree"]["nix-home-profile"],
            {
                "file_count": len(nix_profile),
                "sha256": _sha256_pref(nix_tar),
                "state": "present",
                "total_bytes": len(nix_tar),
            },
        )
        for rel, (mode_str, raw_bytes) in nix_files.items():
            entry = nix_entries["file"][f"/Users/operator/{rel}"]
            self.assertEqual(entry["mode"], mode_str)
            self.assertEqual(entry["content"]["blob"]["sha256"], _sha256_pref(raw_bytes))
            self.assertEqual(entry["content"]["blob"]["size_bytes"], len(raw_bytes))

    def test_projector_accepts_all_four_fixtures_without_trust_leakage(self) -> None:
        staged_root = "/Users/operator/.local/state/tendcf"

        def _stage_maps(goal: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
            blobs: dict[str, str] = {}
            trees: dict[str, str] = {}
            for dom_name, dom in goal["domains"].items():
                if dom_name == "device-trust":
                    continue
                entries = dom.get("entries") or {}
                for fbody in (entries.get("file") or {}).values():
                    if fbody.get("state") == "present":
                        bsha = fbody["content"]["blob"]["sha256"]
                        blobs[bsha] = f"{staged_root}/blobs/sha256-{bsha.split(':', 1)[1]}"
                for tbody in (entries.get("artifact-tree") or {}).values():
                    tsha = tbody["sha256"]
                    trees[tsha] = f"{staged_root}/generations/sha256-{tsha.split(':', 1)[1]}"
            return blobs, trees

        # 1. Podman user-scope
        _, pod_user = _load_fixture_json("podman/goal-file-user-scope.json")
        b_pod, t_pod = _stage_maps(pod_user)
        proj_pod = _PROJ.project(pod_user, staged_blobs=b_pod, staged_trees=t_pod, staged_root=staged_root)
        self.assertEqual(_PROJ.check_projection(proj_pod, schema_version=11), [])
        self.assertNotIn(b"sha256:", proj_pod)
        self.assertNotIn(b"ed25519:", proj_pod)
        pod_vars = json.loads(proj_pod)["vars"]
        self.assertEqual(len(pod_vars["tendcf_file"]), 4)
        self.assertEqual(len(pod_vars["tendcf_symlink"]), 3)
        self.assertNotIn("tendcf_link_writer", pod_vars)

        # 2. Podman systemd Quadlet units
        _, pod_sys = _load_fixture_json("podman/goal-file-systemd-units.json")
        proj_sys = _PROJ.project(pod_sys)
        self.assertEqual(_PROJ.check_projection(proj_sys, schema_version=11), [])
        sys_vars = json.loads(proj_sys)["vars"]
        self.assertIn("podman-app-cache.service", sys_vars["tendcf_service"])
        self.assertIn("podman-info-ready", sys_vars["tendcf_interlock"])

        # 3. Nix user-scope
        _, nix_user = _load_fixture_json("nix/goal-file-user-scope.json")
        b_nix, t_nix = _stage_maps(nix_user)
        proj_nix = _PROJ.project(nix_user, staged_blobs=b_nix, staged_trees=t_nix, staged_root=staged_root)
        self.assertEqual(_PROJ.check_projection(proj_nix, schema_version=11), [])
        nix_vars = json.loads(proj_nix)["vars"]
        self.assertEqual(len(nix_vars["tendcf_file"]), 2)
        self.assertEqual(len(nix_vars["tendcf_symlink"]), 3)

        # 4. NixOS passthrough -> projects to empty vars (actuates nothing)
        _, nixos_pt = _load_fixture_json("nix/goal-file-nixos-passthrough.json")
        proj_pt = _PROJ.project(nixos_pt)
        self.assertEqual(proj_pt, b'{"vars":{}}')
        self.assertEqual(_PROJ.check_projection(proj_pt, schema_version=11), [])

    def test_v11_supervisor_boundaries_forbid_user_kinds_on_systemd_and_nixos(self) -> None:
        _, pod_sys = _load_fixture_json("podman/goal-file-systemd-units.json")
        _, pod_user = _load_fixture_json("podman/goal-file-user-scope.json")
        _, nixos_pt = _load_fixture_json("nix/goal-file-nixos-passthrough.json")

        # Schema v11 restricts artifact-tree/file/symlink/link-writer to launchd (Linux awaits v12+).
        bad_systemd = copy.deepcopy(pod_sys)
        bad_systemd["domains"]["podman-user"] = copy.deepcopy(pod_user["domains"]["podman-user"])
        sys_errs = _V11C.validate_v11_goal_structure(bad_systemd)
        self.assertTrue(sys_errs, "systemd supervisor must reject Schema v11 user-scope kinds")

        # NixOS passthrough boundary refuses both services and user-scope file/symlink entries.
        bad_nixos_user = copy.deepcopy(nixos_pt)
        bad_nixos_user["domains"]["podman-user"] = copy.deepcopy(pod_user["domains"]["podman-user"])
        self.assertTrue(_V11C.validate_v11_goal_structure(bad_nixos_user))

        bad_nixos_svc = copy.deepcopy(nixos_pt)
        bad_nixos_svc["domains"]["supervision"] = copy.deepcopy(pod_sys["domains"]["supervision"])
        self.assertTrue(_V11C.validate_v11_goal_structure(bad_nixos_svc))

    def test_hunk_privilege_classes_reflect_home_privileged_floor(self) -> None:
        _, pod_goal = _load_fixture_json("podman/goal-file-user-scope.json")
        _, nix_goal = _load_fixture_json("nix/goal-file-user-scope.json")
        empty_base = {"schema_version": 11, "host": pod_goal["host"], "domains": {}}

        pod_f = pod_goal["domains"]["podman-user"]["entries"]["file"]
        self.assertEqual(
            _V11C.derive_v11_hunk_class(
                "podman-user",
                "file",
                "/Users/operator/.config/containers/containers.conf",
                None,
                pod_f["/Users/operator/.config/containers/containers.conf"],
                empty_base,
                pod_goal,
            ),
            "ordinary",
        )

        nix_f = nix_goal["domains"]["nix-profile"]["entries"]["file"]
        self.assertEqual(
            _V11C.derive_v11_hunk_class(
                "nix-profile",
                "file",
                "/Users/operator/.config/nix/nix.conf",
                None,
                nix_f["/Users/operator/.config/nix/nix.conf"],
                empty_base,
                nix_goal,
            ),
            "ordinary",
        )
        # `.local/bin` and `.config/git` sit on the validator-held home privileged floor (D6).
        self.assertEqual(
            _V11C.derive_v11_hunk_class(
                "nix-profile",
                "file",
                "/Users/operator/.local/bin/nix-env-check",
                None,
                nix_f["/Users/operator/.local/bin/nix-env-check"],
                empty_base,
                nix_goal,
            ),
            "privileged",
        )
        nix_s = nix_goal["domains"]["nix-profile"]["entries"]["symlink"]
        self.assertEqual(
            _V11C.derive_v11_hunk_class(
                "nix-profile",
                "symlink",
                "/Users/operator/.config/git/config",
                None,
                nix_s["/Users/operator/.config/git/config"],
                empty_base,
                nix_goal,
            ),
            "privileged",
        )


class TestPodmanGoldenStateConvergence(unittest.TestCase):
    """Converge representative rootless Podman config via Stage 4 and verify golden-state match."""

    def test_podman_stage4_convergence_matches_native_golden_state(self) -> None:
        pod_files, pod_quadlets, pod_tar = _podman_fixture_payloads()
        _, template_goal = _load_fixture_json("podman/goal-file-user-scope.json")
        policy_tar = _GS.build_deterministic_ustar({"promises.cf": (0o644, b"# fixture policy\n")}, prefix="policy/")

        with _uniform_st_dev_tempdir() as td:
            root = Path(td).resolve()
            native_home = root / "native-home"
            native_store = root / "native-podman-store"
            target_home = root / "tendcf-home"
            state_dir = root / "tendcf-state"
            release_dir = root / "release-v1"
            for d in (native_home, native_store, target_home):
                d.mkdir(mode=0o755)
            state_dir.mkdir(mode=0o700)

            quadlet_symlinks = {
                f".config/containers/systemd/{name}": name for name in sorted(pod_quadlets)
            }
            _materialize_native_home(
                native_home,
                native_store,
                files=pod_files,
                store_entries=pod_quadlets,
                symlinks=quadlet_symlinks,
            )

            goal = _rebind_user_scope_goal(
                template_goal,
                domain_name="podman-user",
                target_home=target_home,
                owner=CUR_USER,
                group=CUR_GROUP,
                policy_tar_bytes=policy_tar,
            )
            self.assertEqual(_V11C.validate_v11_goal_structure(goal), [])

            blobs = {_sha256_pref(raw): raw for _mode, raw in pod_files.values()}
            tree_sha = _sha256_pref(pod_tar)
            trees = {tree_sha: pod_tar}

            goal_raw, verified = _make_tuf_targets_and_release(
                release_dir,
                host_id="podman-fixture",
                goal_doc=goal,
                policy_tar_bytes=policy_tar,
                blobs=blobs,
                trees=trees,
            )
            quarantined = _V11S4.verify_and_quarantine_v11_targets(
                state_dir, release_dir, goal, verified, goal_raw=goal_raw
            )
            staged_blobs, staged_trees = _V11S4.stage_v11_release_content(state_dir, quarantined)
            gen_dir = Path(staged_trees[tree_sha])

            report = _V11S4.apply_v11_user_entries(
                state_dir,
                goal,
                staged_blobs=staged_blobs,
                staged_trees=staged_trees,
                allow_privileged=True,
                now=NOW,
            )
            self.assertEqual(len(report["files_applied"]), 4)
            self.assertEqual(len(report["symlinks_applied"]), 3)

            doctor = _V11S4.run_v11_doctor(state_dir, goal_doc=goal)
            self.assertEqual(doctor["status"], "ok", f"doctor reported findings: {doctor}")
            self.assertEqual(doctor["findings"], [])

            # Compare native golden home vs tendcf-converged home (logical store prefix + payload SHA-256).
            def logical_owner(uid: int) -> str:
                return "operator" if uid == CUR_UID else f"uid:{uid}"

            def logical_group(gid: int) -> str:
                return "staff" if gid == CUR_GID else f"gid:{gid}"
            diff = _GS.compare_trees(
                native_home,
                target_home,
                golden_label="native-podman",
                target_label="tendcf-podman",
                owner_normalizer=logical_owner,
                group_normalizer=logical_group,
                golden_symlink_prefix_map={os.fspath(native_store): "<QUADLET_STORE>"},
                target_symlink_prefix_map={os.fspath(gen_dir): "<QUADLET_STORE>"},
                verify_symlink_target_content=True,
            )
            diff.assert_match()

            # Verify auth.json preserved private 0600 mode and regular configs preserved 0644 mode.
            golden_m = _GS.capture_golden_tree(
                native_home,
                root_label="native-podman",
                owner_normalizer=logical_owner,
                group_normalizer=logical_group,
                symlink_prefix_map={os.fspath(native_store): "<QUADLET_STORE>"},
                verify_symlink_target_content=True,
            )
            target_m = _GS.capture_golden_tree(
                target_home,
                root_label="tendcf-podman",
                owner_normalizer=logical_owner,
                group_normalizer=logical_group,
                symlink_prefix_map={os.fspath(gen_dir): "<QUADLET_STORE>"},
                verify_symlink_target_content=True,
            )
            self.assertEqual(target_m.entries[".config/containers/auth.json"].mode, 0o600)
            self.assertEqual(target_m.entries[".config/containers/containers.conf"].mode, 0o644)
            self.assertEqual(golden_m.tree_digest(), target_m.tree_digest())

            # Manifest deterministic JSON round-trip.
            reparsed = _GS.GoldenManifest.from_json(target_m.to_json())
            self.assertEqual(reparsed, target_m)

            # Exact raw os.readlink match when golden tree points at the same generation dir.
            exact_golden = root / "exact-podman-home"
            exact_golden.mkdir(mode=0o755)
            _materialize_native_home(
                exact_golden,
                gen_dir,
                files=pod_files,
                store_entries={},
                symlinks=quadlet_symlinks,
            )
            _GS.compare_trees(
                exact_golden,
                target_home,
                golden_label="exact-podman",
                target_label="tendcf-podman",
            ).assert_match()

            # Idempotent second convergence pass preserves golden state & doctor cleanliness.
            _V11S4.apply_v11_user_entries(
                state_dir,
                goal,
                staged_blobs=staged_blobs,
                staged_trees=staged_trees,
                allow_privileged=True,
                now=NOW,
            )
            _GS.compare_trees(exact_golden, target_home).assert_match()
            self.assertEqual(_V11S4.run_v11_doctor(state_dir, goal_doc=goal)["status"], "ok")

            # Co-writer link-writer claim (`thirdparty-*`) is accepted by doctor,
            # while golden-state comparison flags any unexpected extra file loudly.
            thirdparty_link = target_home / ".config" / "containers" / "systemd" / "thirdparty-sidecar.container"
            os.symlink("/usr/bin/true", os.fspath(thirdparty_link))
            self.assertEqual(_V11S4.run_v11_doctor(state_dir, goal_doc=goal)["status"], "ok")
            extra_diff = _GS.compare_trees(exact_golden, target_home)
            self.assertFalse(extra_diff.ok)
            self.assertEqual(
                [(i.kind, i.relpath) for i in extra_diff.items],
                [("extra", ".config/containers/systemd/thirdparty-sidecar.container")],
            )


class TestNixGoldenStateConvergence(unittest.TestCase):
    """Converge representative Nix user-scope dotfiles via Stage 4 and verify golden-state match."""

    def test_nix_stage4_convergence_matches_native_golden_state(self) -> None:
        nix_files, nix_profile, nix_tar = _nix_fixture_payloads()
        _, template_goal = _load_fixture_json("nix/goal-file-user-scope.json")
        policy_tar = _GS.build_deterministic_ustar({"promises.cf": (0o644, b"# fixture policy\n")}, prefix="policy/")

        with _uniform_st_dev_tempdir() as td:
            root = Path(td).resolve()
            native_home = root / "native-nix-home"
            native_nix_store = root / "nix-store-profile-gen1"
            target_home = root / "tendcf-nix-home"
            state_dir = root / "tendcf-state"
            release_dir = root / "release-v1"
            for d in (native_home, native_nix_store, target_home):
                d.mkdir(mode=0o755)
            state_dir.mkdir(mode=0o700)

            profile_symlinks = {
                ".config/git/config": "git/config",
                ".config/ripgrep/ripgreprc": "ripgrep/ripgreprc",
                ".local/bin/profile-banner": "bin/profile-banner",
            }
            _materialize_native_home(
                native_home,
                native_nix_store,
                files=nix_files,
                store_entries=nix_profile,
                symlinks=profile_symlinks,
            )

            goal = _rebind_user_scope_goal(
                template_goal,
                domain_name="nix-profile",
                target_home=target_home,
                owner=CUR_USER,
                group=CUR_GROUP,
                policy_tar_bytes=policy_tar,
            )
            self.assertEqual(_V11C.validate_v11_goal_structure(goal), [])

            blobs = {_sha256_pref(raw): raw for _mode, raw in nix_files.values()}
            tree_sha = _sha256_pref(nix_tar)
            trees = {tree_sha: nix_tar}

            goal_raw, verified = _make_tuf_targets_and_release(
                release_dir,
                host_id="nix-fixture",
                goal_doc=goal,
                policy_tar_bytes=policy_tar,
                blobs=blobs,
                trees=trees,
            )
            quarantined = _V11S4.verify_and_quarantine_v11_targets(
                state_dir, release_dir, goal, verified, goal_raw=goal_raw
            )
            staged_blobs, staged_trees = _V11S4.stage_v11_release_content(state_dir, quarantined)
            gen_dir = Path(staged_trees[tree_sha])

            report = _V11S4.apply_v11_user_entries(
                state_dir,
                goal,
                staged_blobs=staged_blobs,
                staged_trees=staged_trees,
                allow_privileged=True,
                now=NOW,
            )
            self.assertEqual(len(report["files_applied"]), 2)
            self.assertEqual(len(report["symlinks_applied"]), 3)

            doctor = _V11S4.run_v11_doctor(state_dir, goal_doc=goal)
            self.assertEqual(doctor["status"], "ok", f"doctor reported findings: {doctor}")
            self.assertEqual(doctor["findings"], [])

            # Verify immutable generation store mirrors Nix store read-only mode semantics (0444 / 0555).
            self.assertEqual(stat.S_IMODE(os.lstat(gen_dir / "git" / "config").st_mode), 0o444)
            self.assertEqual(stat.S_IMODE(os.lstat(gen_dir / "bin" / "profile-banner").st_mode), 0o555)
            # Also compare the extracted generation store itself against the native Nix store profile tree!
            _GS.compare_trees(
                native_nix_store,
                gen_dir,
                golden_label="native-nix-store-profile",
                target_label="tendcf-generation-tree",
                include_dirs=False,
            ).assert_match()

            # Compare native Nix home vs tendcf-converged home (normalized store prefix + payload SHA-256).
            diff = _GS.compare_trees(
                native_home,
                target_home,
                golden_label="native-nix-home",
                target_label="tendcf-nix-home",
                golden_symlink_prefix_map={os.fspath(native_nix_store): "<NIX_PROFILE>"},
                target_symlink_prefix_map={os.fspath(gen_dir): "<NIX_PROFILE>"},
                verify_symlink_target_content=True,
            )
            diff.assert_match()

            # Verify executable bit preservation on `.local/bin/nix-env-check`.
            self.assertEqual(stat.S_IMODE(os.lstat(target_home / ".local" / "bin" / "nix-env-check").st_mode), 0o755)

            # Fast-path mode: broad metadata everywhere + cryptographic SHA-256 strictly on critical globs.
            fast_golden = _GS.capture_golden_tree(
                native_home,
                root_label="native-nix-fast",
                hash_all=False,
                critical_globs=(".config/nix/*", ".local/bin/*"),
                symlink_prefix_map={os.fspath(native_nix_store): "<NIX_PROFILE>"},
            )
            fast_target = _GS.capture_golden_tree(
                target_home,
                root_label="tendcf-nix-fast",
                hash_all=False,
                critical_globs=(".config/nix/*", ".local/bin/*"),
                symlink_prefix_map={os.fspath(gen_dir): "<NIX_PROFILE>"},
            )
            self.assertIsNotNone(fast_target.entries[".config/nix/nix.conf"].sha256)
            self.assertIsNotNone(fast_target.entries[".local/bin/nix-env-check"].sha256)
            _GS.compare_manifests(fast_golden, fast_target).assert_match()


class TestGoldenStateComparatorDiscriminators(unittest.TestCase):
    """Negative tests proving every golden-state mismatch class fails loudly."""

    def _seed_pair(self, root: Path) -> tuple[Path, Path, Path]:
        store = root / "store"
        golden = root / "golden"
        target = root / "target"
        for d in (store, golden, target):
            d.mkdir(mode=0o755)
            os.chmod(d, 0o755)
        (store / "unit-a.container").write_bytes(b"[Container]\nImage=example/a:1\n")
        (store / "unit-b.container").write_bytes(b"[Container]\nImage=example/a:1\n")
        for base in (golden, target):
            cfg = base / ".config" / "containers"
            cfg.mkdir(parents=True, mode=0o755)
            os.chmod(base / ".config", 0o755)
            os.chmod(cfg, 0o755)
            (cfg / "containers.conf").write_bytes(b"netns = \"pasta\"\n")
            os.chmod(cfg / "containers.conf", 0o644)
            (cfg / "auth.json").write_bytes(b"{\"auths\":{}}\n")
            os.chmod(cfg / "auth.json", 0o600)
            os.symlink(os.fspath(store / "unit-a.container"), os.fspath(cfg / "app.container"))
        return golden, target, store

    def test_missing_file_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            (target / ".config" / "containers" / "containers.conf").unlink()
            diff = _GS.compare_trees(golden, target)
            self.assertFalse(diff.ok)
            self.assertEqual([(i.kind, i.relpath) for i in diff.items], [("missing", ".config/containers/containers.conf")])
            with self.assertRaises(_GS.GoldenMismatchError) as cm:
                diff.assert_match()
            self.assertIn("[missing]", str(cm.exception))

    def test_extra_unexpected_file_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            (target / ".config" / "containers" / "rogue.conf").write_bytes(b"extra\n")
            diff = _GS.compare_trees(golden, target)
            self.assertFalse(diff.ok)
            self.assertEqual([(i.kind, i.relpath) for i in diff.items], [("extra", ".config/containers/rogue.conf")])

    def test_same_size_flipped_byte_sha256_mismatch_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            f = target / ".config" / "containers" / "containers.conf"
            orig = f.read_bytes()
            flipped = b"netns = \"pastb\"\n"
            self.assertEqual(len(orig), len(flipped))
            f.write_bytes(flipped)
            os.chmod(f, 0o644)
            diff = _GS.compare_trees(golden, target)
            self.assertFalse(diff.ok)
            self.assertEqual([(i.kind, i.relpath) for i in diff.items], [("sha256_mismatch", ".config/containers/containers.conf")])

    def test_size_and_sha256_mismatch_both_reported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            f = target / ".config" / "containers" / "containers.conf"
            f.write_bytes(b"netns = \"pasta\"\nextra-line = true\n")
            os.chmod(f, 0o644)
            diff = _GS.compare_trees(golden, target)
            self.assertFalse(diff.ok)
            kinds = [i.kind for i in diff.items]
            self.assertIn("size_mismatch", kinds)
            self.assertIn("sha256_mismatch", kinds)

    def test_mode_drift_file_and_dir_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            os.chmod(target / ".config" / "containers" / "auth.json", 0o644)
            os.chmod(target / ".config" / "containers", 0o700)
            diff = _GS.compare_trees(golden, target)
            self.assertFalse(diff.ok)
            found = {(i.kind, i.relpath, i.expected, i.actual) for i in diff.items}
            self.assertIn(("mode_mismatch", ".config/containers/auth.json", "0600", "0644"), found)
            self.assertIn(("mode_mismatch", ".config/containers", "0755", "0700"), found)

    def test_symlink_target_swap_fails_even_with_identical_target_content(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, store = self._seed_pair(Path(td))
            link = target / ".config" / "containers" / "app.container"
            link.unlink()
            os.symlink(os.fspath(store / "unit-b.container"), os.fspath(link))
            diff = _GS.compare_trees(golden, target)
            self.assertFalse(diff.ok)
            self.assertEqual(
                [(i.kind, i.relpath) for i in diff.items],
                [("symlink_target_mismatch", ".config/containers/app.container")],
            )

    def test_symlink_target_content_mismatch_fails_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            golden, target, _store = self._seed_pair(root)
            alt_store = root / "alt-store"
            alt_store.mkdir(mode=0o755)
            (alt_store / "unit-a.container").write_bytes(b"[Container]\nImage=example/evil:1\n")
            link = target / ".config" / "containers" / "app.container"
            link.unlink()
            os.symlink(os.fspath(alt_store / "unit-a.container"), os.fspath(link))
            diff = _GS.compare_trees(
                golden,
                target,
                golden_symlink_prefix_map={os.fspath(root / "store"): "<STORE>"},
                target_symlink_prefix_map={os.fspath(alt_store): "<STORE>"},
                verify_symlink_target_content=True,
            )
            self.assertFalse(diff.ok)
            self.assertEqual(
                [(i.kind, i.relpath) for i in diff.items],
                [("symlink_content_sha256_mismatch", ".config/containers/app.container")],
            )

    def test_file_vs_symlink_type_mismatch_fails_without_following_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, store = self._seed_pair(Path(td))
            link = target / ".config" / "containers" / "app.container"
            payload = (store / "unit-a.container").read_bytes()
            link.unlink()
            link.write_bytes(payload)
            os.chmod(link, 0o644)
            diff = _GS.compare_trees(golden, target)
            self.assertFalse(diff.ok)
            self.assertEqual(
                [(i.kind, i.relpath, i.expected, i.actual) for i in diff.items],
                [("type_mismatch", ".config/containers/app.container", "symlink", "regular")],
            )

    def test_owner_and_group_mismatch_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            g_manifest = _GS.capture_golden_tree(
                golden,
                root_label="golden",
                owner_normalizer=lambda _uid: "operator",
                group_normalizer=lambda _gid: "staff",
            )
            t_manifest = _GS.capture_golden_tree(
                target,
                root_label="target",
                owner_normalizer=lambda _uid: "other-user",
                group_normalizer=lambda _gid: "other-group",
            )
            diff = _GS.compare_manifests(g_manifest, t_manifest)
            self.assertFalse(diff.ok)
            summary = diff.summary_by_kind()
            self.assertGreater(summary.get("owner_mismatch", 0), 0)
            self.assertGreater(summary.get("group_mismatch", 0), 0)

    def test_mtime_drift_and_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            g_file = golden / ".config" / "containers" / "containers.conf"
            t_file = target / ".config" / "containers" / "containers.conf"
            base_ns = 1_760_000_000_000_000_000
            for base in (golden, target):
                for rel in (
                    ".config",
                    ".config/containers",
                    ".config/containers/containers.conf",
                    ".config/containers/auth.json",
                ):
                    os.utime(base / rel, ns=(base_ns, base_ns))
                os.utime(base / ".config/containers/app.container", ns=(base_ns, base_ns), follow_symlinks=False)

            # Shift target mtime by 10 seconds -> compare_trees(check_mtime=True) auto-selects exact capture.
            os.utime(t_file, ns=(base_ns + 10_000_000_000, base_ns + 10_000_000_000))
            diff_default_exact = _GS.compare_trees(
                golden,
                target,
                check_mtime=True,
                mtime_tolerance_ns=1_000_000_000,
            )
            self.assertFalse(diff_default_exact.ok)
            self.assertEqual(
                [(i.kind, i.relpath) for i in diff_default_exact.items],
                [("mtime_mismatch", ".config/containers/containers.conf")],
            )
            with self.assertRaises(_GS.GoldenStateError):
                _GS.compare_trees(golden, target, mtime_mode="normalize", check_mtime=True)
            norm_g = _GS.capture_golden_tree(golden, mtime_mode="normalize")
            norm_t = _GS.capture_golden_tree(target, mtime_mode="normalize")
            diff_unavail = _GS.compare_manifests(norm_g, norm_t, check_mtime=True)
            self.assertFalse(diff_unavail.ok)
            self.assertGreater(diff_unavail.summary_by_kind().get("mtime_mismatch", 0), 0)

            diff_fail = _GS.compare_trees(
                golden,
                target,
                mtime_mode="exact",
                check_mtime=True,
                mtime_tolerance_ns=1_000_000_000,
            )
            self.assertFalse(diff_fail.ok)
            self.assertEqual(
                [(i.kind, i.relpath) for i in diff_fail.items],
                [("mtime_mismatch", ".config/containers/containers.conf")],
            )
            _GS.compare_trees(
                golden,
                target,
                mtime_mode="exact",
                check_mtime=True,
                mtime_tolerance_ns=30_000_000_000,
            ).assert_match()
            self.assertEqual(os.lstat(g_file).st_mtime_ns, base_ns)

    def test_fifo_and_symlinked_root_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fifo_tree = root / "fifo-tree"
            fifo_tree.mkdir(mode=0o755)
            os.mkfifo(os.fspath(fifo_tree / "pipe"))
            with self.assertRaises(_GS.UnsupportedFileTypeError):
                _GS.capture_golden_tree(fifo_tree)

            real_dir = root / "real"
            real_dir.mkdir(mode=0o755)
            sym_root = root / "sym-root"
            os.symlink(os.fspath(real_dir), os.fspath(sym_root))
            with self.assertRaises(_GS.GoldenStateError):
                _GS.capture_golden_tree(sym_root)

    def test_manifest_deserialization_rejects_malformed_inputs(self) -> None:
        valid_reg = {
            "relpath": "a.txt",
            "file_type": "regular",
            "mode": "0644",
            "owner": "op",
            "group": "staff",
            "size": 1,
            "sha256": "sha256:" + "0" * 64,
        }
        with self.assertRaises(_GS.GoldenStateError):
            _GS.GoldenManifest.from_json("{not valid json")
        with self.assertRaises(_GS.GoldenStateError):
            _GS.GoldenManifest.from_json(
                '{"schema_version": 1, "schema_version": 1, "root_label": "x", "entries": {}}'
            )
        # 5000-digit integer exceeds CPython's 4300-digit int-str limit; must raise GoldenStateError.
        with self.assertRaises(_GS.GoldenStateError):
            _GS.GoldenManifest.from_json(
                '{"schema_version": ' + ("9" * 5000) + ', "root_label": "x", "entries": {}}'
            )
        bad_manifests = [
            {1: "bad", "schema_version": 1, "root_label": "x", "entries": {}},
            {"schema_version": 1, "root_label": "x", "entries": {1: valid_reg, "a.txt": valid_reg}},
            {"schema_version": 99, "root_label": "x", "entries": {}},
            {"schema_version": True, "root_label": "x", "entries": {}},
            {"schema_version": 1, "entries": {}},  # missing root_label
            {"schema_version": 1, "root_label": "", "entries": {}},
            {"schema_version": 1, "root_label": "x", "entries": {}, "extra": 1},
            {"schema_version": 1, "root_label": "x", "entries": {"a": {**valid_reg, "relpath": "b"}}},
            {"schema_version": 1, "root_label": "x", "entries": {"/abs": {**valid_reg, "relpath": "/abs"}}},
            {"schema_version": 1, "root_label": "x", "entries": {"../up": {**valid_reg, "relpath": "../up"}}},
            {"schema_version": 1, "root_label": "x", "entries": {"": {**valid_reg, "relpath": ""}}},
        ]
        for raw in bad_manifests:
            with self.subTest(raw=raw), self.assertRaises(_GS.GoldenStateError):
                _GS.GoldenManifest.from_dict(raw)

        bad_entries = [
            {1: "bad", **valid_reg},
            {**valid_reg, "file_type": "fifo"},
            {**valid_reg, "size": True},
            {**valid_reg, "mtime_ns": False},
            {**valid_reg, "mode": "010000"},
            {**valid_reg, "mode": 0o10000},
            {**valid_reg, "sha256": "not-a-digest"},
            {**valid_reg, "unknown_field": 123},
            {k: v for k, v in valid_reg.items() if k != "size"},  # missing size on regular
            {k: v for k, v in valid_reg.items() if k != "owner"},  # missing required field
            {**valid_reg, "owner": 1000},
            {"relpath": "d", "file_type": "dir", "mode": "0755", "owner": "op", "group": "staff", "size": 0},
            {"relpath": "l", "file_type": "symlink", "mode": "0777", "owner": "op", "group": "staff"},  # missing target
            {
                "relpath": "l",
                "file_type": "symlink",
                "mode": "0777",
                "owner": "op",
                "group": "staff",
                "symlink_target": "/store/dir",
                "target_kind": "dir",
                "target_sha256": "sha256:" + "a" * 64,
            },
            {
                "relpath": "l",
                "file_type": "symlink",
                "mode": "0777",
                "owner": "op",
                "group": "staff",
                "symlink_target": "/store/file",
                "target_kind": "regular",
            },
        ]
        for raw_entry in bad_entries:
            with self.subTest(raw_entry=raw_entry), self.assertRaises(_GS.GoldenStateError):
                _GS.GoldenEntry.from_dict(raw_entry)

    def test_symlink_target_content_fails_closed_on_dangling_out_of_store_and_missing_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir(mode=0o755)
            (outside / "secret.txt").write_bytes(b"secret\n")
            store = root / "store"
            store.mkdir(mode=0o755)
            (store / "sub").mkdir(mode=0o755)
            (store / "real.txt").write_bytes(b"ok\n")

            # 1. Two identical dangling symlinks must NOT pass verify_symlink_target_content=True.
            g_dang = root / "g_dang"
            t_dang = root / "t_dang"
            for d in (g_dang, t_dang):
                d.mkdir(mode=0o755)
                os.symlink(os.fspath(store / "does-not-exist"), os.fspath(d / "broken"))
            with self.assertRaises(_GS.GoldenStateError):
                _GS.compare_trees(
                    g_dang,
                    t_dang,
                    golden_symlink_prefix_map={os.fspath(store): "<STORE>"},
                    target_symlink_prefix_map={os.fspath(store): "<STORE>"},
                    verify_symlink_target_content=True,
                )

            # 1b. Dangling link with non-existent intermediate component `store/missing/../real.txt`
            # must NOT collapse to `store/real.txt` under strict resolution.
            g_dotdot = root / "g_dotdot"
            t_dotdot = root / "t_dotdot"
            for d in (g_dotdot, t_dotdot):
                d.mkdir(mode=0o755)
                os.symlink(os.fspath(store / "missing" / ".." / "real.txt"), os.fspath(d / "broken_dotdot"))
            with self.assertRaises(_GS.GoldenStateError):
                _GS.compare_trees(
                    g_dotdot,
                    t_dotdot,
                    golden_symlink_prefix_map={os.fspath(store): "<STORE>"},
                    target_symlink_prefix_map={os.fspath(store): "<STORE>"},
                    verify_symlink_target_content=True,
                )

            # 1c. Trailing `/` or `/.` on a regular file target is unreachable (ENOTDIR) and must not normalize away.
            for label, suffix in (("trailing_slash", "/"), ("trailing_slash_dot", "/.")):
                with self.subTest(suffix=label):
                    g_suf = root / f"g_{label}"
                    t_suf = root / f"t_{label}"
                    for d in (g_suf, t_suf):
                        d.mkdir(mode=0o755)
                        os.symlink(os.fspath(store / "real.txt") + suffix, os.fspath(d / "broken_suf"))
                    with self.assertRaises(_GS.GoldenStateError):
                        _GS.compare_trees(
                            g_suf,
                            t_suf,
                            golden_symlink_prefix_map={os.fspath(store): "<STORE>"},
                            target_symlink_prefix_map={os.fspath(store): "<STORE>"},
                            verify_symlink_target_content=True,
                        )

            # 2. Symlink resolving outside allowed store roots fails closed.
            t_esc = root / "t_esc"
            t_esc.mkdir(mode=0o755)
            os.symlink(os.fspath(outside / "secret.txt"), os.fspath(t_esc / "escape"))
            with self.assertRaises(_GS.GoldenStateError):
                _GS.capture_golden_tree(
                    t_esc,
                    symlink_prefix_map={os.fspath(store): "<STORE>"},
                    verify_symlink_target_content=True,
                )

            # 3. Symlink to FIFO fails closed with UnsupportedFileTypeError.
            os.mkfifo(os.fspath(store / "fifo"))
            t_fifo = root / "t_fifo"
            t_fifo.mkdir(mode=0o755)
            os.symlink(os.fspath(store / "fifo"), os.fspath(t_fifo / "to_fifo"))
            with self.assertRaises(_GS.UnsupportedFileTypeError):
                _GS.capture_golden_tree(
                    t_fifo,
                    symlink_prefix_map={os.fspath(store): "<STORE>"},
                    verify_symlink_target_content=True,
                )

            # 4. Intentional directory symlink matches directory symlink and mismatches regular target.
            g_dir = root / "g_dir"
            t_dir = root / "t_dir"
            t_reg = root / "t_reg"
            for d in (g_dir, t_dir, t_reg):
                d.mkdir(mode=0o755)
                os.chmod(d, 0o755)
            os.symlink(os.fspath(store / "sub"), os.fspath(g_dir / "link"))
            os.symlink(os.fspath(store / "sub"), os.fspath(t_dir / "link"))
            os.symlink(os.fspath(store / "real.txt"), os.fspath(t_reg / "link"))
            _GS.compare_trees(
                g_dir,
                t_dir,
                golden_symlink_prefix_map={os.fspath(store): "<STORE>"},
                target_symlink_prefix_map={os.fspath(store): "<STORE>"},
                verify_symlink_target_content=True,
            ).assert_match()
            diff_kind = _GS.compare_trees(
                g_dir,
                t_reg,
                golden_symlink_prefix_map={os.fspath(store): "<STORE>"},
                target_symlink_prefix_map={os.fspath(store): "<STORE>"},
                verify_symlink_target_content=True,
            )
            self.assertFalse(diff_kind.ok)
            self.assertIn("symlink_target_kind_mismatch", diff_kind.summary_by_kind())

            # 5. Manifests without target_sha256/target_kind evidence fail check_symlink_target_content=True.
            m1 = _GS.capture_golden_tree(g_dir, verify_symlink_target_content=False)
            m2 = _GS.capture_golden_tree(t_dir, verify_symlink_target_content=False)
            diff_unver = _GS.compare_manifests(m1, m2, check_symlink_target_content=True)
            self.assertFalse(diff_unver.ok)
            self.assertIn("symlink_content_unverifiable", diff_unver.summary_by_kind())

    def test_pinned_dirfd_traversal_and_concurrent_replacement_fail_closed(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tree = root / "tree"
            sub = tree / "sub"
            sub.mkdir(parents=True, mode=0o755)
            f = sub / "data.txt"
            f.write_bytes(b"hello\n")

            # 1. Verify capture uses pinned dir_fd (int) for listdir and relative lstat/open.
            listdir_args: list[object] = []
            real_listdir = os.listdir

            def spy_listdir(arg):
                listdir_args.append(arg)
                return real_listdir(arg)

            with mock.patch("os.listdir", side_effect=spy_listdir):
                _GS.capture_golden_tree(tree)
            self.assertTrue(listdir_args)
            self.assertTrue(all(isinstance(a, int) for a in listdir_args), listdir_args)

            # 2. Simulate concurrent swap of file during read (inode/size replacement -> GoldenStateError).
            real_open = os.open

            def swap_on_file_open(path, flags, *args, **kwargs):
                if path == "data.txt" and kwargs.get("dir_fd") is not None:
                    # Atomically replace data.txt with a new inode before opening.
                    tmp_new = sub / "replacement.tmp"
                    tmp_new.write_bytes(b"swapped-payload\n")
                    os.replace(os.fspath(tmp_new), os.fspath(f))
                return real_open(path, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=swap_on_file_open):
                with self.assertRaises(_GS.GoldenStateError):
                    _GS.capture_golden_tree(tree)

            # 3. Simulate concurrent replacement of subdir with symlink before open -> GoldenStateError.
            outside = root / "outside"
            outside.mkdir(mode=0o755)
            tree2 = root / "tree2"
            sub2 = tree2 / "sub2"
            sub2.mkdir(parents=True, mode=0o755)

            def swap_dir_to_symlink(path, flags, *args, **kwargs):
                if path == "sub2" and kwargs.get("dir_fd") is not None:
                    sub2.rmdir()
                    os.symlink(os.fspath(outside), os.fspath(sub2))
                return real_open(path, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=swap_dir_to_symlink):
                with self.assertRaises(_GS.GoldenStateError):
                    _GS.capture_golden_tree(tree2)

            # 4. Simulate concurrent replacement of subdir AFTER open (during recursion) -> GoldenStateError.
            tree3 = root / "tree3"
            sub3 = tree3 / "sub3"
            sub3.mkdir(parents=True, mode=0o755)
            (sub3 / "inner.txt").write_bytes(b"inner\n")
            swapped_dir = {"done": False}

            def swap_dir_after_open(arg):
                names = real_listdir(arg)
                if not swapped_dir["done"] and "inner.txt" in names:
                    swapped_dir["done"] = True
                    moved = tree3 / "sub3.old"
                    os.rename(os.fspath(sub3), os.fspath(moved))
                    sub3.mkdir(mode=0o755)
                    os.chmod(sub3, 0o755)
                return names

            with mock.patch("os.listdir", side_effect=swap_dir_after_open):
                with self.assertRaises(_GS.GoldenStateError):
                    _GS.capture_golden_tree(tree3)

            # 5. Simulate concurrent replacement of symlink AFTER readlink (during payload verification).
            store4 = root / "store4"
            store4.mkdir(mode=0o755)
            (store4 / "a.txt").write_bytes(b"alpha\n")
            (store4 / "b.txt").write_bytes(b"beta\n")
            tree4 = root / "tree4"
            tree4.mkdir(mode=0o755)
            link4 = tree4 / "cfg.link"
            os.symlink(os.fspath(store4 / "a.txt"), os.fspath(link4))
            real_inspect = _GS._inspect_dereferenced_symlink_target

            def swap_link_during_payload(*args, **kwargs):
                res = real_inspect(*args, **kwargs)
                tmp_link = tree4 / "cfg.link.new"
                os.symlink(os.fspath(store4 / "b.txt"), os.fspath(tmp_link))
                os.replace(os.fspath(tmp_link), os.fspath(link4))
                return res

            with mock.patch.object(_GS, "_inspect_dereferenced_symlink_target", side_effect=swap_link_during_payload):
                with self.assertRaises(_GS.GoldenStateError):
                    _GS.capture_golden_tree(
                        tree4,
                        symlink_prefix_map={os.fspath(store4): "<STORE>"},
                        verify_symlink_target_content=True,
                    )

            # 6. Simulate external store ancestor rename (`store5/sub` replaced with another `sub` + different bytes)
            # during payload read: pinned parent_fd stays attached to old `sub`, so raw-target post-stat must catch it.
            store5 = root / "store5"
            sub5 = store5 / "sub"
            sub5.mkdir(parents=True, mode=0o755)
            (sub5 / "payload.txt").write_bytes(b"original-bytes\n")
            tree5 = root / "tree5"
            tree5.mkdir(mode=0o755)
            os.symlink(os.fspath(sub5 / "payload.txt"), os.fspath(tree5 / "p.link"))
            real_read = os.read
            swapped_ext = {"done": False}

            def swap_external_store_dir_during_read(fd, n):
                data = real_read(fd, n)
                if not swapped_ext["done"] and data == b"original-bytes\n":
                    swapped_ext["done"] = True
                    os.rename(os.fspath(sub5), os.fspath(store5 / "sub.old"))
                    sub5.mkdir(mode=0o755)
                    (sub5 / "payload.txt").write_bytes(b"replaced-bytes\n")
                return data

            with mock.patch("os.read", side_effect=swap_external_store_dir_during_read):
                with self.assertRaises(_GS.GoldenStateError):
                    _GS.capture_golden_tree(
                        tree5,
                        symlink_prefix_map={os.fspath(store5): "<STORE>"},
                        verify_symlink_target_content=True,
                    )

    def test_cli_capture_and_compare_exit_codes(self) -> None:
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as td:
            golden, target, _store = self._seed_pair(Path(td))
            buf_cap = io.StringIO()
            with contextlib.redirect_stdout(buf_cap):
                rc_cap = _GS.main(["capture", os.fspath(golden), "--label", "cli-golden"])
            self.assertEqual(rc_cap, 0)
            parsed = _GS.GoldenManifest.from_json(buf_cap.getvalue())
            self.assertEqual(parsed.root_label, "cli-golden")

            buf_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_ok):
                rc_ok = _GS.main(["compare", os.fspath(golden), os.fspath(target)])
            self.assertEqual(rc_ok, 0)
            self.assertIn("OK", buf_ok.getvalue())

            (target / ".config" / "containers" / "extra.conf").write_bytes(b"drift\n")
            buf_fail = io.StringIO()
            with contextlib.redirect_stdout(buf_fail):
                rc_fail = _GS.main(["compare", os.fspath(golden), os.fspath(target)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("[extra]", buf_fail.getvalue())

            missing = Path(td) / "does-not-exist"
            err_cap = io.StringIO()
            with contextlib.redirect_stderr(err_cap):
                rc_err_cap = _GS.main(["capture", os.fspath(missing)])
            self.assertEqual(rc_err_cap, 2)
            self.assertIn("ERROR:", err_cap.getvalue())

            err_cmp = io.StringIO()
            with contextlib.redirect_stderr(err_cmp):
                rc_err_cmp = _GS.main(["compare", os.fspath(missing), os.fspath(target)])
            self.assertEqual(rc_err_cmp, 2)
            self.assertIn("ERROR:", err_cmp.getvalue())


if __name__ == "__main__":
    unittest.main()
