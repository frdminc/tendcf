"""End-to-end Schema v11 release-pipeline contract & security tests (PR B3, frdminc/tendcf#156).

Runs under isolated pure-stdlib `python3 -I -S -W error` (matching CI).
Covers:
  1. End-to-end Schema v11 Job A -> Job B' -> Job B -> `tendcf_validate.py` Stage 4 dry-run
     (regular blob, 0-byte blob, deterministic USTAR artifact-tree, tree-bound symlink, link-writer).
  2. Gate 5 off-device v11 privilege classification: ordinary non-floor user path succeeds without
     ceremony marker (even when owner is absent from local `/etc/passwd`), while §9.8 floor paths
     and G-1 `artifact-tree` updates backing privileged symlinks require a ceremony marker.
  3. `v9 -> v11` header-only migration acceptance, semantic-diff refusal during migration, missing
     `--migration` refusal, and downward `v11 -> v9` refusal.
  4. Gate 3/4 security refusals: orphan blobs/trees (v11 & v9), symlinks / unexpected subdirs in
     `targets/`, content-addressed path/digest mismatch, unsafe or incomplete USTAR tree archives,
     policy-tree digest pin mismatch, cross-host private-value leak inside a v11 blob payload
     (without echoing the secret), and host `schema_ceiling: 9` refusal on v11 goals.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent.parent


def _load_tool(name: str, filename: str) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    path = REPO / "tools" / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_TUF = _load_tool("_v11rp_tuf", "tuf_release.py")
_RP = _load_tool("_v11rp_rp", "release_pipeline.py")
_DV = _load_tool("_v11rp_dv", "tendcf_validate.py")
_TEST_SIGNER_SPEC = importlib.util.spec_from_file_location(
    "_v11rp_ed_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py"
)
assert _TEST_SIGNER_SPEC is not None and _TEST_SIGNER_SPEC.loader is not None
_TEST_SIGNER = importlib.util.module_from_spec(_TEST_SIGNER_SPEC)
sys.modules["_v11rp_ed_signer"] = _TEST_SIGNER
_TEST_SIGNER_SPEC.loader.exec_module(_TEST_SIGNER)

NOW = datetime.datetime(2026, 12, 2, 16, 0, 0, tzinfo=datetime.timezone.utc)
SITE_REPO = "https://github.com/example/tendcf-v11-site"
TENDCF_URL = "https://github.com/frdminc/tendcf"
BASE_COMMIT = "1" * 40
HEAD_COMMIT = "2" * 40
MERGE_COMMIT = "3" * 40
HEAD_TREE = "4" * 40
HOST_KEY_A = "ed25519:" + ("a1" * 32)
HOST_KEY_B = "ed25519:" + ("b2" * 32)
OWNER_KEY = "ed25519:" + ("c3" * 32)


def _mk_signer(tag: int) -> tuple[Any, str]:
    seed = bytes([tag]) * 32
    pub = _TEST_SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _TEST_SIGNER.sign(s, msg)), kid


def _sign_jcs_doc(doc: dict[str, Any], signer_obj: Any) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    body["signer"] = signer_obj.keyid
    body["sig_alg"] = "ed25519"
    body["signature"] = signer_obj.sign(_TUF.jcs_bytes(body))
    return _TUF.jcs_bytes(body)


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_AUTHOR_NAME": "tendcf-test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "tendcf-test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-02T12:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-02T12:00:00Z",
    }
    res = subprocess.run(["git", "-C", os.fspath(repo), *args], capture_output=True, text=True, env=env, check=True)
    return res.stdout.strip()


def _init_tendcf_mirror(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "master")
    (repo / "README.md").write_text("tendcf v11 test mirror\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")
    rev = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    _git(repo, "remote", "add", "origin", TENDCF_URL)
    _git(repo, "update-ref", "refs/remotes/origin/master", rev)
    return rev, tree


def _build_ustar(
    entries: dict[str, tuple[int, bytes]],
    *,
    symlinks: dict[str, str] | None = None,
) -> bytes:
    """Build deterministic USTAR archive (matching v11_device_stage4 strict USTAR rules)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        dirs_added: set[str] = set()
        for rel in sorted(entries.keys()):
            parts = rel.split("/")
            for idx in range(1, len(parts)):
                drel = "/".join(parts[:idx])
                if drel not in dirs_added:
                    dti = tarfile.TarInfo(drel)
                    dti.type = tarfile.DIRTYPE
                    dti.mode = 0o755
                    dti.uid = 0
                    dti.gid = 0
                    dti.uname = ""
                    dti.gname = ""
                    dti.mtime = 0
                    tf.addfile(dti)
                    dirs_added.add(drel)
            mode, payload = entries[rel]
            ti = tarfile.TarInfo(rel)
            ti.type = tarfile.REGTYPE
            ti.size = len(payload)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(payload))
        for srel, starget in sorted((symlinks or {}).items()):
            sti = tarfile.TarInfo(srel)
            sti.type = tarfile.SYMTYPE
            sti.linkname = starget
            sti.mode = 0o777
            sti.uid = 0
            sti.gid = 0
            sti.uname = ""
            sti.gname = ""
            sti.mtime = 0
            tf.addfile(sti)
    return buf.getvalue()


def _build_v11_goal(
    *,
    host_key: str,
    policy_bytes: bytes,
    schema_version: int = 11,
    files: dict[str, dict[str, Any]] | None = None,
    symlinks: dict[str, dict[str, Any]] | None = None,
    trees: dict[str, dict[str, Any]] | None = None,
    link_writers: dict[str, dict[str, Any]] | None = None,
    domain_name: str = "dotfiles",
    domain_coverage: str = "comprehensive",
    tier: str = "operator",
    local_yes_required: bool = False,
) -> dict[str, Any]:
    goal: dict[str, Any] = {
        "schema_version": schema_version,
        "host": host_key,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        OWNER_KEY: {"role": "owner", "state": "present"},
                    },
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + ("d4" * 32),
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {
                            "sha256": _TUF.sha256_prefixed(policy_bytes),
                            "state": "present",
                        }
                    },
                    "supervisor": {
                        "host": {"name": "launchd", "state": "present"},
                    },
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": local_yes_required,
                            "state": "present",
                            "tier": tier,
                        }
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
                            "run_as": "alice",
                            "state": "present",
                            "unit": {
                                "launchd": {
                                    "domain": "system",
                                    "keep_alive": False,
                                    "run_at_load": False,
                                }
                            },
                            "working_dir": "/",
                        }
                    },
                    "unit-writer": {
                        "com.tendcf.demo.*": {"state": "present", "writer": "cfengine"},
                    },
                },
            },
        },
    }
    dom_entries: dict[str, Any] = {}
    if files:
        dom_entries["file"] = files
    if symlinks:
        dom_entries["symlink"] = symlinks
    if trees:
        dom_entries["artifact-tree"] = trees
    if link_writers:
        dom_entries["link-writer"] = link_writers
    if dom_entries:
        goal["domains"][domain_name] = {
            "coverage": domain_coverage,
            "entries": dom_entries,
        }
    return goal


class V11ReleasePipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root_s1, self.root_k1 = _mk_signer(0x11)
        self.root_s2, self.root_k2 = _mk_signer(0x12)
        self.tgt_s, self.tgt_k = _mk_signer(0x21)
        self.snap_s, self.snap_k = _mk_signer(0x22)
        self.ts_s, self.ts_k = _mk_signer(0x23)
        self.att_s, self.att_k = _mk_signer(0x31)
        self.cer_s, self.cer_k = _mk_signer(0x41)

        self.tuf_root_bytes = _TUF.build_root_metadata(
            version=1,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(self.root_k1, self.root_k2), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(self.tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
            },
            signers=(self.root_s1, self.root_s2),
        )
        self.base_tr_doc = {
            "schema_version": 1,
            "tendcf": {"url": TENDCF_URL, "branches": ["master"]},
            "external_import": {"without_ai": "require-human-ack"},
            "ceremony_keys": [self.cer_k],
            "attestation_keys": [self.att_k],
        }
        self.policy_bytes = _build_ustar({"policy/promises.cf": (0o644, b"# v11 policy\n")})

    def _lock_doc(self, rev: str, tree: str) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": TENDCF_URL,
                    "ref": "master",
                    "rev": rev,
                    "tree": tree,
                }
            },
        }

    def _write_bootstrap(self, path: Path, *, head_commit: str, rev: str, tree: str, run_id: str) -> Path:
        doc = {
            "schema_version": 1,
            "attestation_kind": "job-b-prime-first-release-bootstrap",
            "site_repo": SITE_REPO,
            "head_commit": head_commit,
            "job_b_prime_run_id": run_id,
            "tendcf_url": TENDCF_URL,
            "tendcf_branch": "master",
            "resolved_tendcf_rev": rev,
            "resolved_tendcf_tree": tree,
            "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
        }
        path.write_bytes(_sign_jcs_doc(doc, self.att_s))
        return path

    def _write_human_review(
        self,
        path: Path,
        *,
        head_commit: str,
        head_tree: str,
        job_a_run_id: str,
        job_b_prime_run_id: str,
        preview_sha256: str,
    ) -> Path:
        doc = {
            "schema_version": 1,
            "attestation_kind": "human-preview-approval",
            "site_repo": SITE_REPO,
            "head_commit": head_commit,
            "head_tree": head_tree,
            "job_a_run_id": job_a_run_id,
            "job_b_prime_run_id": job_b_prime_run_id,
            "preview_sha256": preview_sha256,
            "approved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
        }
        path.write_bytes(_sign_jcs_doc(doc, self.cer_s))
        return path

    def _write_ceremony_marker(
        self,
        path: Path,
        *,
        marker_id: str,
        head_commit: str,
        admits: dict[str, Any],
    ) -> Path:
        doc = {
            "schema_version": 1,
            "attestation_kind": "gate5-ceremony-marker",
            "marker_id": marker_id,
            "site_repo": SITE_REPO,
            "head_commit": head_commit,
            "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
            "admits": admits,
        }
        path.write_bytes(_sign_jcs_doc(doc, self.cer_s))
        return path

    def _write_job_a_v11(
        self,
        art_dir: Path,
        *,
        lock_bytes: bytes,
        goals: dict[str, dict[str, Any]],
        policy_bytes: bytes,
        blobs: dict[str, bytes] | None = None,
        trees: dict[str, bytes] | None = None,
        tendcf_rev: str,
        tendcf_tree: str,
        head_commit: str = HEAD_COMMIT,
        head_tree: str = HEAD_TREE,
        run_id: str = "gha-ja-v11-1",
    ) -> Path:
        tdir = art_dir / "targets"
        tdir.mkdir(parents=True, exist_ok=True)
        artifacts: dict[str, dict[str, Any]] = {}
        for slug, gdoc in sorted(goals.items()):
            gb = _TUF.jcs_bytes(gdoc)
            (tdir / f"{slug}.goal.json").write_bytes(gb)
            artifacts[f"targets/{slug}.goal.json"] = {
                "length": len(gb),
                "sha256": _TUF.sha256_prefixed(gb),
            }
        (tdir / "policy-tree.tar").write_bytes(policy_bytes)
        artifacts["targets/policy-tree.tar"] = {
            "length": len(policy_bytes),
            "sha256": _TUF.sha256_prefixed(policy_bytes),
        }
        if blobs:
            bdir = tdir / "blobs"
            bdir.mkdir(parents=True, exist_ok=True)
            for tpath, bbytes in sorted(blobs.items()):
                name = tpath.split("/")[-1]
                (bdir / name).write_bytes(bbytes)
                artifacts[tpath] = {
                    "length": len(bbytes),
                    "sha256": _TUF.sha256_prefixed(bbytes),
                }
        if trees:
            trdir = tdir / "trees"
            trdir.mkdir(parents=True, exist_ok=True)
            for tpath, tbytes in sorted(trees.items()):
                name = tpath.split("/")[-1]
                (trdir / name).write_bytes(tbytes)
                artifacts[tpath] = {
                    "length": len(tbytes),
                    "sha256": _TUF.sha256_prefixed(tbytes),
                }
        manifest = {
            "schema_version": 1,
            "artifact_kind": "job-a-manifest",
            "site_repo": SITE_REPO,
            "head_commit": head_commit,
            "head_tree": head_tree,
            "job_a_run_id": run_id,
            "site_lock_sha256": _TUF.sha256_prefixed(lock_bytes),
            "tendcf_rev": tendcf_rev,
            "tendcf_tree": tendcf_tree,
            "artifacts": artifacts,
        }
        mpath = art_dir / "job-a-manifest.json"
        mpath.write_bytes(_TUF.jcs_bytes(manifest))
        return mpath

    def test_e2e_v11_job_b_prime_job_b_and_device_stage4_with_zero_byte_blob_and_tree(self) -> None:
        """Full v11 Job A -> Job B' -> Job B -> tendcf_validate dry-run with regular blob, 0-byte blob, tree, symlink, link-writer."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rev, tree = _init_tendcf_mirror(d / "tendcf-git")
            tr_p = d / "site-trust-root.json"
            tr_p.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root_p = d / "tuf-root.json"
            tuf_root_p.write_bytes(self.tuf_root_bytes)
            lock_bytes = _TUF.jcs_bytes(self._lock_doc(rev, tree))
            lock_p = d / "site.lock"
            lock_p.write_bytes(lock_bytes)
            pl_p = d / "plugins.toml"
            pl_p.write_text(
                'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
                encoding="utf-8",
            )

            cfg_blob = b"theme = 'dark'\n"
            cfg_sha = _TUF.sha256_prefixed(cfg_blob)
            cfg_tpath = f"targets/blobs/sha256-{_TUF.sha256_hex(cfg_blob)}"

            empty_blob = b""
            empty_sha = _TUF.sha256_prefixed(empty_blob)
            empty_tpath = f"targets/blobs/sha256-{_TUF.sha256_hex(empty_blob)}"

            tree_tar = _build_ustar(
                {
                    "skills/demo/SKILL.md": (0o644, b"# Demo Skill\n"),
                    "skills/demo/helper.py": (0o755, b"print('ok')\n"),
                }
            )
            tree_sha = _TUF.sha256_prefixed(tree_tar)
            tree_tpath = f"targets/trees/sha256-{_TUF.sha256_hex(tree_tar)}.tar"

            goal = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                files={
                    "/Users/alice/.config/demo/settings.toml": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": cfg_sha, "size_bytes": len(cfg_blob)}},
                    },
                    "/Users/alice/.config/demo/marker": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "backup",
                        "content": {"blob": {"sha256": empty_sha, "size_bytes": 0}},
                    },
                },
                trees={
                    "ade-skills": {
                        "state": "present",
                        "sha256": tree_sha,
                        "file_count": 2,
                        "total_bytes": len(tree_tar),
                    }
                },
                symlinks={
                    "/Users/alice/.config/demo/skill-link": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "ade-skills", "relpath": "skills/demo/SKILL.md"},
                    }
                },
                link_writers={
                    "/Users/alice/.config/demo/co-*": {
                        "state": "present",
                        "writer": "paseo",
                    }
                },
            )

            ja1 = d / "ja-1"
            m1 = self._write_job_a_v11(
                ja1,
                lock_bytes=lock_bytes,
                goals={"mac-a": goal},
                policy_bytes=self.policy_bytes,
                blobs={cfg_tpath: cfg_blob, empty_tpath: empty_blob},
                trees={tree_tpath: tree_tar},
                tendcf_rev=rev,
                tendcf_tree=tree,
                run_id="gha-ja-v11-1",
            )
            bs1 = self._write_bootstrap(d / "bs1.json", head_commit=HEAD_COMMIT, rev=rev, tree=tree, run_id="gha-bp-v11-1")
            jbp_out = d / "jbp-1"
            eval1, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=BASE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-v11-1",
                expected_job_a_run_id="gha-ja-v11-1",
                expected_bootstrap_run_id="gha-bp-v11-1",
                gate_tools_tendcf_rev=rev,
                expected_gate_tools_tree=tree,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_dir=jbp_out,
                attestation_signer=self.att_s,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                host_ceilings={HOST_KEY_A: 11},
                require_host_ceilings=True,
                now=NOW,
            )
            self.assertEqual(eval1.preview_doc["hosts"]["targets/mac-a.goal.json"]["status"], "initial")

            hr1 = self._write_human_review(
                d / "hr1.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-ja-v11-1",
                job_b_prime_run_id="gha-bp-v11-1",
                preview_sha256=eval1.preview_sha256,
            )
            rel1 = d / "release-v1"
            ver1 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=MERGE_COMMIT,
                merged_tree=HEAD_TREE,
                gate_tools_tendcf_rev=rev,
                expected_gate_tools_tree=tree,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_release_dir=rel1,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                expected_base_commit=BASE_COMMIT,
                expected_job_a_run_id="gha-ja-v11-1",
                expected_job_b_prime_run_id="gha-bp-v11-1",
                expected_bootstrap_run_id="gha-bp-v11-1",
                approval_path=jbp_out / "job-b-prime-approval.json",
                human_review_path=hr1,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                host_ceilings={HOST_KEY_A: 11},
                require_host_ceilings=True,
                now=NOW,
            )
            self.assertEqual(ver1.targets.version, 1)
            self.assertIn(cfg_tpath, ver1.targets.targets)
            self.assertIn(empty_tpath, ver1.targets.targets)
            self.assertEqual(ver1.targets.targets[empty_tpath].length, 0)
            self.assertIn(tree_tpath, ver1.targets.targets)

            # Hand the exact Job B signed release straight to Stage 4 device validator (`tendcf_validate.py`)!
            state_dir = d / "device-state"
            _DV.init_device_state(
                state_dir,
                bootstrap_root_bytes=self.tuf_root_bytes,
                host_id="mac-a",
                host_key=HOST_KEY_A,
                expected_supervisor="launchd",
                now=NOW,
            )
            report = _DV.verify_and_apply_release(state_dir, release_source=rel1, dry_run=True, now=NOW)
            self.assertEqual(report["status"], "dry_run")
            self.assertEqual(report["new_version"], 1)
            self.assertTrue(report["would_change"])

    def test_v11_gate5_ordinary_vs_privileged_and_g1_tree_propagation(self) -> None:
        """Gate 5 classifies ordinary non-floor user files without local passwd entry, and requires ceremony marker on G-1 privileged tree updates."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rev, tree = _init_tendcf_mirror(d / "tendcf-git")
            tr_p = d / "site-trust-root.json"
            tr_p.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root_p = d / "tuf-root.json"
            tuf_root_p.write_bytes(self.tuf_root_bytes)
            lock_bytes = _TUF.jcs_bytes(self._lock_doc(rev, tree))
            lock_p = d / "site.lock"
            lock_p.write_bytes(lock_bytes)
            pl_p = d / "plugins.toml"
            pl_p.write_text(
                'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
                encoding="utf-8",
            )

            b1 = b"v1\n"
            b1_t = f"targets/blobs/sha256-{_TUF.sha256_hex(b1)}"
            t1 = _build_ustar({"skills/sec/SKILL.md": (0o644, b"v1\n")})
            t1_t = f"targets/trees/sha256-{_TUF.sha256_hex(t1)}.tar"

            g1 = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                files={
                    "/Users/nonexistent_ci_user/.config/app/conf.toml": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "nonexistent_ci_user",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _TUF.sha256_prefixed(b1), "size_bytes": len(b1)}},
                    }
                },
                trees={
                    "claude-skills": {
                        "state": "present",
                        "sha256": _TUF.sha256_prefixed(t1),
                        "file_count": 1,
                        "total_bytes": len(t1),
                    }
                },
                symlinks={
                    "/Users/nonexistent_ci_user/.claude/skills/sec": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "nonexistent_ci_user",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "claude-skills", "relpath": "skills/sec/SKILL.md"},
                    }
                },
            )
            ja1 = d / "ja-1"
            m1 = self._write_job_a_v11(
                ja1,
                lock_bytes=lock_bytes,
                goals={"mac-a": g1},
                policy_bytes=self.policy_bytes,
                blobs={b1_t: b1},
                trees={t1_t: t1},
                tendcf_rev=rev,
                tendcf_tree=tree,
                run_id="gha-ja-1",
            )
            bs1 = self._write_bootstrap(d / "bs1.json", head_commit=HEAD_COMMIT, rev=rev, tree=tree, run_id="gha-bp-1")
            eval1, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=BASE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-1",
                expected_job_a_run_id="gha-ja-1",
                expected_bootstrap_run_id="gha-bp-1",
                gate_tools_tendcf_rev=rev,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_dir=d / "jbp-1",
                attestation_signer=self.att_s,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                now=NOW,
            )
            hr1 = self._write_human_review(
                d / "hr1.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-ja-1",
                job_b_prime_run_id="gha-bp-1",
                preview_sha256=eval1.preview_sha256,
            )
            rel1 = d / "rel-1"
            ver1 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=MERGE_COMMIT,
                merged_tree=HEAD_TREE,
                gate_tools_tendcf_rev=rev,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_release_dir=rel1,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                expected_base_commit=BASE_COMMIT,
                expected_job_a_run_id="gha-ja-1",
                expected_job_b_prime_run_id="gha-bp-1",
                expected_bootstrap_run_id="gha-bp-1",
                approval_path=d / "jbp-1" / "job-b-prime-approval.json",
                human_review_path=hr1,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                now=NOW,
            )

            # A. Without authenticated host_v11_facts, Gate 5 conservatively fails closed to privileged (PR #161 H3)!
            b2 = b"v2-ordinary\n"
            b2_t = f"targets/blobs/sha256-{_TUF.sha256_hex(b2)}"
            g2_ord = copy.deepcopy(g1)
            g2_ord["domains"]["dotfiles"]["entries"]["file"]["/Users/nonexistent_ci_user/.config/app/conf.toml"]["content"]["blob"] = {
                "sha256": _TUF.sha256_prefixed(b2),
                "size_bytes": len(b2),
            }
            ja2_ord = d / "ja-2-ord"
            m2_ord = self._write_job_a_v11(
                ja2_ord,
                lock_bytes=lock_bytes,
                goals={"mac-a": g2_ord},
                policy_bytes=self.policy_bytes,
                blobs={b2_t: b2},
                trees={t1_t: t1},
                tendcf_rev=rev,
                tendcf_tree=tree,
                run_id="gha-ja-2-ord",
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "privileged_hunks_or_policy_tree_changed"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-2-nofacts",
                    expected_job_a_run_id="gha-ja-2-ord",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m2_ord,
                    artifacts_dir=ja2_ord,
                    output_dir=d / "jbp-2-nofacts",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    now=NOW,
                )

            # A2. With valid authenticated host_v11_facts (unique non-overlapping home with uid>=501 + explicit extra_state_dirs=[]),
            #     ordinary non-floor user file passes WITHOUT ceremony marker and binds v11_host_facts_sha256!
            good_facts = {
                HOST_KEY_A: {
                    "user_homes": {"nonexistent_ci_user": {"home": "/Users/nonexistent_ci_user", "uid": 501}},
                    "extra_state_dirs": [],
                }
            }
            eval2_ord, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=MERGE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-2-ord",
                expected_job_a_run_id="gha-ja-2-ord",
                gate_tools_tendcf_rev=rev,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                previous_site_lock_path=lock_p,
                manifest_path=m2_ord,
                artifacts_dir=ja2_ord,
                output_dir=d / "jbp-2-ord",
                attestation_signer=self.att_s,
                previous_release_version=1,
                previous_release_dir=rel1,
                previous_hwm=ver1.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                host_v11_facts=good_facts,
                now=NOW,
            )
            self.assertFalse(eval2_ord.privileged_hunks_present)
            self.assertEqual(eval2_ord.preview_doc["hosts"]["targets/mac-a.goal.json"]["ceremony_class"], "ordinary")
            self.assertIsNotNone(eval2_ord.preview_doc["v11_host_facts_sha256"])

            # A2b. PR #161 R2 H3: Identical username/home with low Darwin UID (<501, e.g. uid=499) MUST fail closed to privileged!
            low_uid_facts = {
                HOST_KEY_A: {
                    "user_homes": {"nonexistent_ci_user": {"home": "/Users/nonexistent_ci_user", "uid": 499}},
                    "extra_state_dirs": [],
                }
            }
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "privileged_hunks_or_policy_tree_changed"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-2-lowuid",
                    expected_job_a_run_id="gha-ja-2-ord",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m2_ord,
                    artifacts_dir=ja2_ord,
                    output_dir=d / "jbp-2-lowuid",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    host_v11_facts=low_uid_facts,
                    now=NOW,
                )

            # A3. Same path when its parent is a configured external generations_root / state_dir in extra_state_dirs -> privileged!
            state_dir_facts = {
                HOST_KEY_A: {
                    "user_homes": {"nonexistent_ci_user": {"home": "/Users/nonexistent_ci_user", "uid": 501}},
                    "extra_state_dirs": ["/Users/nonexistent_ci_user/.config/app"],
                }
            }
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "privileged_hunks_or_policy_tree_changed"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-2-extstate",
                    expected_job_a_run_id="gha-ja-2-ord",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m2_ord,
                    artifacts_dir=ja2_ord,
                    output_dir=d / "jbp-2-extstate",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    host_v11_facts=state_dir_facts,
                    now=NOW,
                )

            # A4. Overlapping user_homes (even when the overlapping account is low-UID system account!) -> fails closed to privileged!
            overlap_facts = {
                HOST_KEY_A: {
                    "user_homes": {
                        "nonexistent_ci_user": {"home": "/Users/nonexistent_ci_user", "uid": 501},
                        "svc_overlap": {"home": "/Users/nonexistent_ci_user/sub", "uid": 200},
                    },
                    "extra_state_dirs": [],
                }
            }
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "privileged_hunks_or_policy_tree_changed"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-2-overlap",
                    expected_job_a_run_id="gha-ja-2-ord",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m2_ord,
                    artifacts_dir=ja2_ord,
                    output_dir=d / "jbp-2-overlap",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    host_v11_facts=overlap_facts,
                    now=NOW,
                )

            # B. G-1 artifact-tree update backing privileged `.claude/skills` symlink MUST trigger privileged ceremony marker even with good_facts!
            t2 = _build_ustar({"skills/sec/SKILL.md": (0o644, b"v2-modified-skill\n")})
            t2_t = f"targets/trees/sha256-{_TUF.sha256_hex(t2)}.tar"
            g2_priv = copy.deepcopy(g1)
            g2_priv["domains"]["dotfiles"]["entries"]["artifact-tree"]["claude-skills"] = {
                "state": "present",
                "sha256": _TUF.sha256_prefixed(t2),
                "file_count": 1,
                "total_bytes": len(t2),
            }
            ja2_priv = d / "ja-2-priv"
            m2_priv = self._write_job_a_v11(
                ja2_priv,
                lock_bytes=lock_bytes,
                goals={"mac-a": g2_priv},
                policy_bytes=self.policy_bytes,
                blobs={b1_t: b1},
                trees={t2_t: t2},
                tendcf_rev=rev,
                tendcf_tree=tree,
                run_id="gha-ja-2-priv",
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "privileged_hunks_or_policy_tree_changed"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-2-priv",
                    expected_job_a_run_id="gha-ja-2-priv",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m2_priv,
                    artifacts_dir=ja2_priv,
                    output_dir=d / "jbp-2-priv",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    host_v11_facts=good_facts,
                    now=NOW,
                )

    def test_v9_to_v11_migration_and_downward_version_refusal(self) -> None:
        """Header-only v9 -> v11 migration succeeds with --migration + marker; semantic additions or downward v11 -> v9 fail closed."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rev, tree = _init_tendcf_mirror(d / "tendcf-git")
            tr_p = d / "site-trust-root.json"
            tr_p.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root_p = d / "tuf-root.json"
            tuf_root_p.write_bytes(self.tuf_root_bytes)
            lock_bytes = _TUF.jcs_bytes(self._lock_doc(rev, tree))
            lock_p = d / "site.lock"
            lock_p.write_bytes(lock_bytes)
            pl_p = d / "plugins.toml"
            pl_p.write_text(
                'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
                encoding="utf-8",
            )

            # Release v1 at schema_version=9
            g_v9 = _build_v11_goal(host_key=HOST_KEY_A, policy_bytes=self.policy_bytes, schema_version=9)
            ja1 = d / "ja-v9"
            m1 = self._write_job_a_v11(
                ja1,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_v9},
                policy_bytes=self.policy_bytes,
                tendcf_rev=rev,
                tendcf_tree=tree,
                run_id="gha-ja-v9",
            )
            bs1 = self._write_bootstrap(d / "bs1.json", head_commit=HEAD_COMMIT, rev=rev, tree=tree, run_id="gha-bp-v9")
            eval1, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=BASE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-v9",
                expected_job_a_run_id="gha-ja-v9",
                expected_bootstrap_run_id="gha-bp-v9",
                gate_tools_tendcf_rev=rev,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_dir=d / "jbp-v9",
                attestation_signer=self.att_s,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                now=NOW,
            )
            hr1 = self._write_human_review(
                d / "hr1.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-ja-v9",
                job_b_prime_run_id="gha-bp-v9",
                preview_sha256=eval1.preview_sha256,
            )
            rel1 = d / "rel-v9"
            ver1 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=MERGE_COMMIT,
                merged_tree=HEAD_TREE,
                gate_tools_tendcf_rev=rev,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                manifest_path=m1,
                artifacts_dir=ja1,
                output_release_dir=rel1,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                expected_base_commit=BASE_COMMIT,
                expected_job_a_run_id="gha-ja-v9",
                expected_job_b_prime_run_id="gha-bp-v9",
                expected_bootstrap_run_id="gha-bp-v9",
                approval_path=d / "jbp-v9" / "job-b-prime-approval.json",
                human_review_path=hr1,
                previous_release_version=0,
                first_release_bootstrap_path=bs1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                now=NOW,
            )

            # Release v2: header-only bump 9 -> 11
            g_v11 = copy.deepcopy(g_v9)
            g_v11["schema_version"] = 11
            ja2 = d / "ja-v11-mig"
            m2 = self._write_job_a_v11(
                ja2,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_v11},
                policy_bytes=self.policy_bytes,
                tendcf_rev=rev,
                tendcf_tree=tree,
                run_id="gha-ja-v11-mig",
            )
            # Without --migration -> REFUSED
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "without explicit --migration"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-mig",
                    expected_job_a_run_id="gha-ja-v11-mig",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m2,
                    artifacts_dir=ja2,
                    output_dir=d / "jbp-mig-nomark",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    migration=False,
                    now=NOW,
                )

            # With --migration + valid ceremony marker -> PASSES (probe expected preview hash via mismatch error)
            cm_probe = self._write_ceremony_marker(
                d / "cm-probe.json",
                marker_id="mig-probe",
                head_commit=HEAD_COMMIT,
                admits={"privileged_preview_sha256": "sha256:" + ("00" * 32)},
            )
            with self.assertRaises(_RP.ReleasePipelineError) as cm_err:
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-mig",
                    expected_job_a_run_id="gha-ja-v11-mig",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m2,
                    artifacts_dir=ja2,
                    output_dir=d / "jbp-mig-probe",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    ceremony_marker_path=cm_probe,
                    migration=True,
                    now=NOW,
                )
            msg = str(cm_err.exception)
            self.assertIn("expected sha256:", msg)
            preview_sha = "sha256:" + msg.split("expected sha256:", 1)[1].split(")", 1)[0]
            cm_ok = self._write_ceremony_marker(
                d / "cm-ok.json",
                marker_id="mig-v9-to-v11",
                head_commit=HEAD_COMMIT,
                admits={"privileged_preview_sha256": preview_sha},
            )
            eval2, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=MERGE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-mig",
                expected_job_a_run_id="gha-ja-v11-mig",
                gate_tools_tendcf_rev=rev,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                previous_site_lock_path=lock_p,
                manifest_path=m2,
                artifacts_dir=ja2,
                output_dir=d / "jbp-mig-ok",
                attestation_signer=self.att_s,
                previous_release_version=1,
                previous_release_dir=rel1,
                previous_hwm=ver1.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                ceremony_marker_path=cm_ok,
                migration=True,
                now=NOW,
            )
            self.assertTrue(eval2.preview_doc["migration"])
            self.assertEqual(eval2.preview_doc["hosts"]["targets/mac-a.goal.json"]["ceremony_class"], "baseline")

            # Sign release v2 at v11, then prove downward v11 -> v9 is REFUSED!
            hr2 = self._write_human_review(
                d / "hr2.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-ja-v11-mig",
                job_b_prime_run_id="gha-bp-mig",
                preview_sha256=eval2.preview_sha256,
            )
            rel2 = d / "rel-v11"
            ver2 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=MERGE_COMMIT,
                merged_tree=HEAD_TREE,
                gate_tools_tendcf_rev=rev,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock_p,
                previous_site_lock_path=lock_p,
                manifest_path=m2,
                artifacts_dir=ja2,
                output_release_dir=rel2,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                expected_base_commit=MERGE_COMMIT,
                expected_job_a_run_id="gha-ja-v11-mig",
                expected_job_b_prime_run_id="gha-bp-mig",
                approval_path=d / "jbp-mig-ok" / "job-b-prime-approval.json",
                human_review_path=hr2,
                previous_release_version=1,
                previous_release_dir=rel1,
                previous_hwm=ver1.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                pin_repos={"tendcf": d / "tendcf-git"},
                ceremony_marker_path=cm_ok,
                migration=True,
                now=NOW,
            )

            with self.assertRaisesRegex(_RP.ReleasePipelineError, "FORBIDS moving backwards"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-down",
                    expected_job_a_run_id="gha-ja-v9",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m1,
                    artifacts_dir=ja1,
                    output_dir=d / "jbp-down",
                    attestation_signer=self.att_s,
                    previous_release_version=2,
                    previous_release_dir=rel2,
                    previous_hwm=ver2.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    migration=True,
                    now=NOW,
                )

            # Migration sneaking in a v11 file entry during v9 -> v11 -> REFUSED!
            sneak_b = b"sneak\n"
            g_sneak = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                files={
                    "/Users/alice/.config/s": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _TUF.sha256_prefixed(sneak_b), "size_bytes": len(sneak_b)}},
                    }
                },
            )
            ja_sneak = d / "ja-sneak"
            m_sneak = self._write_job_a_v11(
                ja_sneak,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_sneak},
                policy_bytes=self.policy_bytes,
                blobs={f"targets/blobs/sha256-{_TUF.sha256_hex(sneak_b)}": sneak_b},
                tendcf_rev=rev,
                tendcf_tree=tree,
                run_id="gha-ja-sneak",
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "alters semantic domain/entry content"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-sneak",
                    expected_job_a_run_id="gha-ja-sneak",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    previous_site_lock_path=lock_p,
                    manifest_path=m_sneak,
                    artifacts_dir=ja_sneak,
                    output_dir=d / "jbp-sneak",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel1,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    migration=True,
                    now=NOW,
                )

    def test_v11_gate3_and_gate4_security_refusals(self) -> None:
        """Refuse orphan blobs, unsafe/incomplete tree archives, symlinks/subdirs in targets/, cross-host blob leaks, and ceiling=9."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rev, tree = _init_tendcf_mirror(d / "tendcf-git")
            tr_p = d / "site-trust-root.json"
            tr_p.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root_p = d / "tuf-root.json"
            tuf_root_p.write_bytes(self.tuf_root_bytes)
            lock_bytes = _TUF.jcs_bytes(self._lock_doc(rev, tree))
            lock_p = d / "site.lock"
            lock_p.write_bytes(lock_bytes)
            pl_p = d / "plugins.toml"
            pl_p.write_text(
                'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
                encoding="utf-8",
            )
            bs = self._write_bootstrap(d / "bs.json", head_commit=HEAD_COMMIT, rev=rev, tree=tree, run_id="gha-bp-sec")

            def _run_bp(ja_dir: Path, mpath: Path, **extra: Any) -> Any:
                return _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=BASE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-sec",
                    expected_job_a_run_id="gha-ja-v11-1",
                    expected_bootstrap_run_id="gha-bp-sec",
                    gate_tools_tendcf_rev=rev,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_p,
                    manifest_path=mpath,
                    artifacts_dir=ja_dir,
                    output_dir=ja_dir / "out",
                    attestation_signer=self.att_s,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs,
                    plugins_toml_path=pl_p,
                    pin_repos={"tendcf": d / "tendcf-git"},
                    now=NOW,
                    **extra,
                )

            # 1. Orphan unreferenced blob in v11 release -> REFUSED
            orphan = b"unreferenced\n"
            g_plain = _build_v11_goal(host_key=HOST_KEY_A, policy_bytes=self.policy_bytes)
            ja_orph = d / "ja-orph"
            m_orph = self._write_job_a_v11(
                ja_orph,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_plain},
                policy_bytes=self.policy_bytes,
                blobs={f"targets/blobs/sha256-{_TUF.sha256_hex(orphan)}": orphan},
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "orphan="):
                _run_bp(ja_orph, m_orph)

            # 2. Orphan blob in pure v9 release -> REFUSED
            g_v9 = _build_v11_goal(host_key=HOST_KEY_A, policy_bytes=self.policy_bytes, schema_version=9)
            ja_orph9 = d / "ja-orph9"
            m_orph9 = self._write_job_a_v11(
                ja_orph9,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_v9},
                policy_bytes=self.policy_bytes,
                blobs={f"targets/blobs/sha256-{_TUF.sha256_hex(orphan)}": orphan},
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "orphan="):
                _run_bp(ja_orph9, m_orph9)

            # 3. Tree archive containing symlink member -> REFUSED at Gate 3!
            bad_tar = _build_ustar({"a.txt": (0o644, b"ok\n")}, symlinks={"evil": "/etc/passwd"})
            g_badtar = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                trees={
                    "t": {
                        "state": "present",
                        "sha256": _TUF.sha256_prefixed(bad_tar),
                        "file_count": 1,
                        "total_bytes": len(bad_tar),
                    }
                },
                symlinks={
                    "/Users/alice/.config/l": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "t", "relpath": "a.txt"},
                    }
                },
            )
            ja_badtar = d / "ja-badtar"
            m_badtar = self._write_job_a_v11(
                ja_badtar,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_badtar},
                policy_bytes=self.policy_bytes,
                trees={f"targets/trees/sha256-{_TUF.sha256_hex(bad_tar)}.tar": bad_tar},
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "v11 tree archive.*failed validation"):
                _run_bp(ja_badtar, m_badtar)

            # 4. Tree archive missing symlink's required relpath -> REFUSED at Gate 3!
            ok_tar = _build_ustar({"present.txt": (0o644, b"hi\n")})
            g_misrel = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                trees={
                    "t": {
                        "state": "present",
                        "sha256": _TUF.sha256_prefixed(ok_tar),
                        "file_count": 1,
                        "total_bytes": len(ok_tar),
                    }
                },
                symlinks={
                    "/Users/alice/.config/l": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "t", "relpath": "does-not-exist.txt"},
                    }
                },
            )
            ja_misrel = d / "ja-misrel"
            m_misrel = self._write_job_a_v11(
                ja_misrel,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_misrel},
                policy_bytes=self.policy_bytes,
                trees={f"targets/trees/sha256-{_TUF.sha256_hex(ok_tar)}.tar": ok_tar},
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "v11 tree archive.*failed validation"):
                _run_bp(ja_misrel, m_misrel)

            # 5. Unexpected subdirectory in targets/ -> REFUSED!
            ja_subdir = d / "ja-subdir"
            m_subdir = self._write_job_a_v11(
                ja_subdir,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_plain},
                policy_bytes=self.policy_bytes,
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            (ja_subdir / "targets" / "evil").mkdir()
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "unexpected subdirectory"):
                _run_bp(ja_subdir, m_subdir)

            # 6. Cross-host private-value leak inside v11 file blob payload -> REFUSED without echoing secret!
            secret_b = "HOST-B-SUPER-SECRET-TOKEN-991"
            leaked_blob = f"endpoint = {secret_b}\n".encode("utf-8")
            g_a_leak = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                files={
                    "/Users/alice/.config/app.conf": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _TUF.sha256_prefixed(leaked_blob), "size_bytes": len(leaked_blob)}},
                    }
                },
            )
            g_b = _build_v11_goal(host_key=HOST_KEY_B, policy_bytes=self.policy_bytes)
            ja_leak = d / "ja-leak"
            m_leak = self._write_job_a_v11(
                ja_leak,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_a_leak, "mac-b": g_b},
                policy_bytes=self.policy_bytes,
                blobs={f"targets/blobs/sha256-{_TUF.sha256_hex(leaked_blob)}": leaked_blob},
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            with self.assertRaises(_RP.ReleasePipelineError) as leak_cm:
                _run_bp(
                    ja_leak,
                    m_leak,
                    host_private_values={HOST_KEY_A: ["a-only"], HOST_KEY_B: [secret_b]},
                )
            self.assertIn("cross-host isolation failure", str(leak_cm.exception))
            self.assertNotIn(secret_b, str(leak_cm.exception))

            # 7. Host schema_ceiling: 9 refuses v11 goal!
            ja_ceil = d / "ja-ceil"
            m_ceil = self._write_job_a_v11(
                ja_ceil,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_plain},
                policy_bytes=self.policy_bytes,
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "exceeds reported schema_ceiling 9"):
                _run_bp(ja_ceil, m_ceil, host_ceilings={HOST_KEY_A: 9}, require_host_ceilings=True)

            # 8. H4: Cross-host private-value leak inside regular artifact-tree member (spanning 65536-byte chunk boundary!)
            #    MUST be refused without echoing either secret or member name!
            secret_tree = "HOST-B-TREE-SECRET-BOUNDARY-773"
            member_name = "skills/hidden/secret-carrier-name.txt"
            # Place secret straddling the 65536-byte chunk boundary
            pad_len = 65536 - (len(secret_tree) // 2)
            payload_tree = (b"X" * pad_len) + secret_tree.encode("utf-8") + b"\n"
            leak_tar = _build_ustar({member_name: (0o644, payload_tree)})
            g_a_tree_leak = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                trees={
                    "shared-tree": {
                        "state": "present",
                        "sha256": _TUF.sha256_prefixed(leak_tar),
                        "file_count": 1,
                        "total_bytes": len(leak_tar),
                    }
                },
                symlinks={
                    "/Users/alice/.config/tree-link": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "conflict_policy": "refuse",
                        "target": {"tree": "shared-tree", "relpath": member_name},
                    }
                },
            )
            ja_tleak = d / "ja-tleak"
            m_tleak = self._write_job_a_v11(
                ja_tleak,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_a_tree_leak, "mac-b": g_b},
                policy_bytes=self.policy_bytes,
                trees={f"targets/trees/sha256-{_TUF.sha256_hex(leak_tar)}.tar": leak_tar},
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            with self.assertRaises(_RP.ReleasePipelineError) as tleak_cm:
                _run_bp(
                    ja_tleak,
                    m_tleak,
                    host_private_values={HOST_KEY_A: ["a-only"], HOST_KEY_B: [secret_tree]},
                )
            self.assertIn("cross-host isolation failure", str(tleak_cm.exception))
            self.assertNotIn(secret_tree, str(tleak_cm.exception))
            self.assertNotIn(member_name, str(tleak_cm.exception))

            # 9. PR #161 R2 H4: Sentinel in a second regular member's filename (empty payload) AND in a directory name
            #    MUST BOTH be refused without echoing either secret or member name!
            secret_fname = "HOST-B-FNAME-SENTINEL-819"
            secret_dname = "HOST-B-DIRNAME-SENTINEL-820"
            for label_tag, sec_val, tar_entries in (
                ("fname", secret_fname, {"public/ok.txt": (0o644, b"ok\n"), f"extra/{secret_fname}.txt": (0o644, b"")}),
                ("dname", secret_dname, {"public/ok.txt": (0o644, b"ok\n"), f"dir-{secret_dname}/empty.txt": (0o644, b"")}),
            ):
                t_name_leak = _build_ustar(tar_entries)
                g_nl = _build_v11_goal(
                    host_key=HOST_KEY_A,
                    policy_bytes=self.policy_bytes,
                    trees={
                        "shared-tree": {
                            "state": "present",
                            "sha256": _TUF.sha256_prefixed(t_name_leak),
                            "file_count": len(tar_entries),
                            "total_bytes": len(t_name_leak),
                        }
                    },
                    symlinks={
                        "/Users/alice/.config/tree-link": {
                            "state": "present",
                            "bundle": "dotfiles",
                            "owner": "alice",
                            "group": "staff",
                            "conflict_policy": "refuse",
                            "target": {"tree": "shared-tree", "relpath": "public/ok.txt"},
                        }
                    },
                )
                ja_nl = d / f"ja-nl-{label_tag}"
                m_nl = self._write_job_a_v11(
                    ja_nl,
                    lock_bytes=lock_bytes,
                    goals={"mac-a": g_nl, "mac-b": g_b},
                    policy_bytes=self.policy_bytes,
                    trees={f"targets/trees/sha256-{_TUF.sha256_hex(t_name_leak)}.tar": t_name_leak},
                    tendcf_rev=rev,
                    tendcf_tree=tree,
                )
                with self.assertRaises(_RP.ReleasePipelineError) as nl_cm:
                    _run_bp(
                        ja_nl,
                        m_nl,
                        host_private_values={HOST_KEY_A: ["a-only"], HOST_KEY_B: [sec_val]},
                    )
                self.assertIn("cross-host isolation failure", str(nl_cm.exception))
                self.assertNotIn(sec_val, str(nl_cm.exception))
                self.assertNotIn("empty.txt", str(nl_cm.exception))

            # 10. PR #161 R2 M3: Shared tree referenced by 3 hosts with 3 distinct private inventories is opened ONCE (not 6 times)!
            host_key_c = "ed25519:" + ("e3" * 32)
            shared_clean_tar = _build_ustar({"public/clean.txt": (0o644, b"clean shared content\n")})
            shared_tree_def = {
                "shared-tree": {
                    "state": "present",
                    "sha256": _TUF.sha256_prefixed(shared_clean_tar),
                    "file_count": 1,
                    "total_bytes": len(shared_clean_tar),
                }
            }
            shared_sym_def = {
                "/Users/alice/.config/tree-link": {
                    "state": "present",
                    "bundle": "dotfiles",
                    "owner": "alice",
                    "group": "staff",
                    "conflict_policy": "refuse",
                    "target": {"tree": "shared-tree", "relpath": "public/clean.txt"},
                }
            }
            g_s1 = _build_v11_goal(host_key=HOST_KEY_A, policy_bytes=self.policy_bytes, trees=shared_tree_def, symlinks=shared_sym_def)
            g_s2 = _build_v11_goal(host_key=HOST_KEY_B, policy_bytes=self.policy_bytes, trees=shared_tree_def, symlinks=shared_sym_def)
            g_s3 = _build_v11_goal(host_key=host_key_c, policy_bytes=self.policy_bytes, trees=shared_tree_def, symlinks=shared_sym_def)
            ja_s3 = d / "ja-shared-3"
            m_s3 = self._write_job_a_v11(
                ja_s3,
                lock_bytes=lock_bytes,
                goals={"mac-a": g_s1, "mac-b": g_s2, "mac-c": g_s3},
                policy_bytes=self.policy_bytes,
                trees={f"targets/trees/sha256-{_TUF.sha256_hex(shared_clean_tar)}.tar": shared_clean_tar},
                tendcf_rev=rev,
                tendcf_tree=tree,
            )
            orig_scan = _RP._scan_tree_archive_once_for_secrets
            scan_calls = 0

            def _counting_scan(*a: Any, **kw: Any) -> Any:
                nonlocal scan_calls
                scan_calls += 1
                return orig_scan(*a, **kw)

            _RP._scan_tree_archive_once_for_secrets = _counting_scan
            try:
                _run_bp(
                    ja_s3,
                    m_s3,
                    host_private_values={
                        HOST_KEY_A: ["priv-a-only"],
                        HOST_KEY_B: ["priv-b-only"],
                        host_key_c: ["priv-c-only"],
                    },
                )
                self.assertEqual(scan_calls, 1, "shared tree must be scanned exactly once across all 3 consuming hosts")
            finally:
                _RP._scan_tree_archive_once_for_secrets = orig_scan

    def test_r2_h1_pin_only_two_revision_upgrade_h2_v9_lint_m1_reserved10_m2_zero_reads_m3_symlink_output(self) -> None:
        """PR #161 R2 regressions: H1 two-revision pin-only carry-forward, H2 v9/v11 schema_lint CLI, M1 reserved v10 refusal, M2 zero-read budget gate, M3 symlink output dir refusal."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # --- M1: Reserved schema_version=10 MUST be refused in BOTH baseline (10->11) and proposed (9->10, 10->10) ---
            app_mod = _load_tool("_v11rp_app_m1", "approval_enforce.py")
            g9_base = _build_v11_goal(host_key=HOST_KEY_A, policy_bytes=self.policy_bytes, schema_version=9)
            g9_prop = copy.deepcopy(g9_base)
            g9_prop["domains"]["supervision"]["entries"]["service"]["com.tendcf.demo.main"]["command"] = ["/usr/bin/false"]
            g10_goal = copy.deepcopy(g9_base)
            g10_goal["schema_version"] = 10
            g11_goal = copy.deepcopy(g9_base)
            g11_goal["schema_version"] = 11

            d99 = app_mod.compute_authoritative_diff(g9_base, g9_prop, HOST_KEY_A)
            self.assertEqual(d99["schema_version"], 9)
            d911 = app_mod.compute_authoritative_diff(g9_base, g11_goal, HOST_KEY_A)
            self.assertEqual(d911["schema_version"], 11)
            self.assertEqual(d911["version_bump"], {"old": 9, "new": 11})
            for b_doc, p_doc in ((g10_goal, g11_goal), (g9_base, g10_goal), (g10_goal, g10_goal)):
                with self.assertRaises(app_mod.MalformedRecordError):
                    app_mod.compute_authoritative_diff(b_doc, p_doc, HOST_KEY_A)

            # --- M2: Over-budget v11 manifest refuses BEFORE reading any target bytes (0 reads!) ---
            tendcf_repo = d / "tendcf-two-rev"
            rev1, tree1 = _init_tendcf_mirror(tendcf_repo)
            # Create genuine second revision touching tools/ (triggering tools_changed=True!)
            (tendcf_repo / "tools").mkdir(exist_ok=True)
            (tendcf_repo / "tools" / "v11_bump_marker.py").write_text("# v11 bump\n", encoding="utf-8")
            _git(tendcf_repo, "add", "tools/v11_bump_marker.py")
            _git(tendcf_repo, "commit", "-m", "tools: v11 promotion")
            rev2 = _git(tendcf_repo, "rev-parse", "HEAD")
            tree2 = _git(tendcf_repo, "rev-parse", "HEAD^{tree}")
            _git(tendcf_repo, "update-ref", "refs/remotes/origin/master", rev2)

            lock1_bytes = _TUF.jcs_bytes(self._lock_doc(rev1, tree1))
            lock2_bytes = _TUF.jcs_bytes(self._lock_doc(rev2, tree2))

            b_a = b"a"
            b_b = b"b"
            g_two_blobs = _build_v11_goal(
                host_key=HOST_KEY_A,
                policy_bytes=self.policy_bytes,
                files={
                    "/Users/alice/.config/a": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _TUF.sha256_prefixed(b_a), "size_bytes": 1}},
                    },
                    "/Users/alice/.config/b": {
                        "state": "present",
                        "bundle": "dotfiles",
                        "owner": "alice",
                        "group": "staff",
                        "mode": "0644",
                        "conflict_policy": "refuse",
                        "content": {"blob": {"sha256": _TUF.sha256_prefixed(b_b), "size_bytes": 1}},
                    },
                },
            )
            ja_m2 = d / "ja-m2"
            m_m2 = self._write_job_a_v11(
                ja_m2,
                lock_bytes=lock2_bytes,
                goals={"mac-a": g_two_blobs},
                policy_bytes=self.policy_bytes,
                blobs={
                    f"targets/blobs/sha256-{_TUF.sha256_hex(b_a)}": b_a,
                    f"targets/blobs/sha256-{_TUF.sha256_hex(b_b)}": b_b,
                },
                tendcf_rev=rev2,
                tendcf_tree=tree2,
            )
            orig_cap = _RP.MAX_RELEASE_V11_TOTAL_BYTES
            orig_reader = _RP._TUF.read_file_in_dir_nofollow
            read_calls = 0

            def _counting_reader(*a: Any, **kw: Any) -> bytes:
                nonlocal read_calls
                read_calls += 1
                return orig_reader(*a, **kw)

            _RP.MAX_RELEASE_V11_TOTAL_BYTES = 1
            _RP._TUF.read_file_in_dir_nofollow = _counting_reader
            try:
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "MAX_RELEASE_V11_TOTAL_BYTES"):
                    _RP.load_and_verify_job_a_artifacts(
                        m_m2,
                        ja_m2,
                        expected_site_repo=SITE_REPO,
                        expected_head_commit=HEAD_COMMIT,
                        expected_head_tree=HEAD_TREE,
                        expected_site_lock_sha256=_TUF.sha256_prefixed(lock2_bytes),
                        expected_tendcf_rev=rev2,
                        expected_tendcf_tree=tree2,
                    )
                self.assertEqual(read_calls, 0, "over-budget manifest must read zero target files")
            finally:
                _RP.MAX_RELEASE_V11_TOTAL_BYTES = orig_cap
                _RP._TUF.read_file_in_dir_nofollow = orig_reader

            # --- M3: Job B refuses symlinked nested output directory (targets/blobs -> sibling) with zero writes to sibling! ---
            tr_p = d / "site-trust-root.json"
            tr_p.write_bytes(_TUF.jcs_bytes(self.base_tr_doc))
            tuf_root_p = d / "tuf-root.json"
            tuf_root_p.write_bytes(self.tuf_root_bytes)
            lock2_p = d / "site-lock-2.json"
            lock2_p.write_bytes(lock2_bytes)
            pl_p = d / "plugins.toml"
            pl_p.write_text(
                'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
                encoding="utf-8",
            )
            bs_m3 = self._write_bootstrap(d / "bs-m3.json", head_commit=HEAD_COMMIT, rev=rev2, tree=tree2, run_id="gha-bp-m3")
            eval_m3, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=BASE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-m3",
                expected_job_a_run_id="gha-ja-v11-1",
                expected_bootstrap_run_id="gha-bp-m3",
                gate_tools_tendcf_rev=rev2,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock2_p,
                manifest_path=m_m2,
                artifacts_dir=ja_m2,
                output_dir=d / "jbp-m3",
                attestation_signer=self.att_s,
                previous_release_version=0,
                first_release_bootstrap_path=bs_m3,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": tendcf_repo},
                now=NOW,
            )
            hr_m3 = self._write_human_review(
                d / "hr-m3.json",
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-ja-v11-1",
                job_b_prime_run_id="gha-bp-m3",
                preview_sha256=eval_m3.preview_sha256,
            )
            sibling_dir = d / "sibling-sentinel"
            sibling_dir.mkdir()
            bad_out = d / "rel-symlink-out"
            (bad_out / "targets").mkdir(parents=True)
            os.symlink(sibling_dir, bad_out / "targets" / "blobs")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "symlink or non-directory"):
                _RP.run_job_b(
                    site_repo=SITE_REPO,
                    approved_head_commit=HEAD_COMMIT,
                    merge_commit=MERGE_COMMIT,
                    merged_tree=HEAD_TREE,
                    gate_tools_tendcf_rev=rev2,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock2_p,
                    manifest_path=m_m2,
                    artifacts_dir=ja_m2,
                    output_release_dir=bad_out,
                    targets_signers=(self.tgt_s,),
                    snapshot_signers=(self.snap_s,),
                    timestamp_signers=(self.ts_s,),
                    expected_base_commit=BASE_COMMIT,
                    expected_job_a_run_id="gha-ja-v11-1",
                    expected_job_b_prime_run_id="gha-bp-m3",
                    expected_bootstrap_run_id="gha-bp-m3",
                    approval_path=d / "jbp-m3" / "job-b-prime-approval.json",
                    human_review_path=hr_m3,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs_m3,
                    plugins_toml_path=pl_p,
                    pin_repos={"tendcf": tendcf_repo},
                    now=NOW,
                )
            self.assertEqual(list(sibling_dir.iterdir()), [], "symlinked sibling directory must remain untouched")

            # --- H1: Genuine two-revision fleet promotion (v9@rev1 -> pin-only carry-forward rev1->rev2 -> v9->v11 migration@rev2) ---
            site_r1_dir = d / "site-r1-pub"
            site_r2_dir = d / "site-r2-cand"
            for sdir, lbytes in ((site_r1_dir, lock1_bytes), (site_r2_dir, lock2_bytes)):
                sdir.mkdir()
                (sdir / "services.yml").write_text("svc: v1\n", encoding="utf-8")
                (sdir / "site.lock").write_bytes(lbytes)
                (sdir / "plugins.toml").write_bytes(pl_p.read_bytes())
            site_r1_tree = _RP._compute_git_tree_oid_nofollow(site_r1_dir)
            site_r2_tree = _RP._compute_git_tree_oid_nofollow(site_r2_dir)

            lock1_p = d / "site-lock-1.json"
            lock1_p.write_bytes(lock1_bytes)
            ja_r1 = d / "ja-r1"
            m_r1 = self._write_job_a_v11(
                ja_r1,
                lock_bytes=lock1_bytes,
                goals={"mac-a": g9_base},
                policy_bytes=self.policy_bytes,
                tendcf_rev=rev1,
                tendcf_tree=tree1,
                head_tree=site_r1_tree,
                run_id="gha-ja-r1",
            )
            bs_r1 = self._write_bootstrap(d / "bs-r1.json", head_commit=HEAD_COMMIT, rev=rev1, tree=tree1, run_id="gha-bp-r1")
            eval_r1, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=BASE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=site_r1_tree,
                job_b_prime_run_id="gha-bp-r1",
                expected_job_a_run_id="gha-ja-r1",
                expected_bootstrap_run_id="gha-bp-r1",
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock1_p,
                manifest_path=m_r1,
                artifacts_dir=ja_r1,
                output_dir=d / "jbp-r1",
                attestation_signer=self.att_s,
                previous_release_version=0,
                first_release_bootstrap_path=bs_r1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": tendcf_repo},
                now=NOW,
            )
            hr_r1 = self._write_human_review(
                d / "hr-r1.json",
                head_commit=HEAD_COMMIT,
                head_tree=site_r1_tree,
                job_a_run_id="gha-ja-r1",
                job_b_prime_run_id="gha-bp-r1",
                preview_sha256=eval_r1.preview_sha256,
            )
            rel_r1 = d / "rel-r1"
            ver_r1 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=MERGE_COMMIT,
                merged_tree=site_r1_tree,
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock1_p,
                manifest_path=m_r1,
                artifacts_dir=ja_r1,
                output_release_dir=rel_r1,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                expected_base_commit=BASE_COMMIT,
                expected_job_a_run_id="gha-ja-r1",
                expected_job_b_prime_run_id="gha-bp-r1",
                expected_bootstrap_run_id="gha-bp-r1",
                approval_path=d / "jbp-r1" / "job-b-prime-approval.json",
                human_review_path=hr_r1,
                previous_release_version=0,
                first_release_bootstrap_path=bs_r1,
                plugins_toml_path=pl_p,
                pin_repos={"tendcf": tendcf_repo},
                now=NOW,
            )
            hwm_r1 = d / "hwm-r1.json"
            _TUF.save_high_water_mark(hwm_r1, ver_r1.next_high_water_mark)

            # Release 2: genuine two-revision pin-only carry-forward rev1 -> rev2 (tools/ changed!)
            ja_r2 = d / "ja-r2-pinonly"
            _RP.carry_forward_pin_only_job_a(
                previous_release_dir=rel_r1,
                trusted_tuf_root_path=tuf_root_p,
                previous_hwm_path=hwm_r1,
                site_lock_path=lock2_p,
                output_dir=ja_r2,
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                head_tree=site_r2_tree,
                job_a_run_id="gha-ja-r2-pin",
                now=NOW,
            )
            cm_r2 = self._write_ceremony_marker(
                d / "cm-r2.json",
                marker_id="pin-only-rev2",
                head_commit=HEAD_COMMIT,
                admits={"tools_bump_tendcf_rev": rev2},
            )
            eval_r2, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=MERGE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=site_r2_tree,
                job_b_prime_run_id="gha-bp-r2-pin",
                expected_job_a_run_id="gha-ja-r2-pin",
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock2_p,
                previous_site_lock_path=lock1_p,
                manifest_path=ja_r2 / "job-a-manifest.json",
                artifacts_dir=ja_r2,
                output_dir=d / "jbp-r2-pin",
                attestation_signer=self.att_s,
                previous_release_version=1,
                previous_release_dir=rel_r1,
                previous_hwm=ver_r1.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                site_root=site_r2_dir,
                previous_site_root=site_r1_dir,
                pin_repos={"tendcf": tendcf_repo},
                ceremony_marker_path=cm_r2,
                now=NOW,
            )
            self.assertEqual(eval_r2.preview_doc["hosts"]["targets/mac-a.goal.json"]["status"], "unchanged")
            hr_r2 = self._write_human_review(
                d / "hr-r2.json",
                head_commit=HEAD_COMMIT,
                head_tree=site_r2_tree,
                job_a_run_id="gha-ja-r2-pin",
                job_b_prime_run_id="gha-bp-r2-pin",
                preview_sha256=eval_r2.preview_sha256,
            )
            rel_r2 = d / "rel-r2"
            ver_r2 = _RP.run_job_b(
                site_repo=SITE_REPO,
                approved_head_commit=HEAD_COMMIT,
                merge_commit=MERGE_COMMIT,
                merged_tree=site_r2_tree,
                gate_tools_tendcf_rev=rev1,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock2_p,
                previous_site_lock_path=lock1_p,
                manifest_path=ja_r2 / "job-a-manifest.json",
                artifacts_dir=ja_r2,
                output_release_dir=rel_r2,
                targets_signers=(self.tgt_s,),
                snapshot_signers=(self.snap_s,),
                timestamp_signers=(self.ts_s,),
                expected_base_commit=MERGE_COMMIT,
                expected_job_a_run_id="gha-ja-r2-pin",
                expected_job_b_prime_run_id="gha-bp-r2-pin",
                approval_path=d / "jbp-r2-pin" / "job-b-prime-approval.json",
                human_review_path=hr_r2,
                previous_release_version=1,
                previous_release_dir=rel_r1,
                previous_hwm=ver_r1.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                site_root=site_r2_dir,
                previous_site_root=site_r1_dir,
                pin_repos={"tendcf": tendcf_repo},
                ceremony_marker_path=cm_r2,
                now=NOW,
            )
            self.assertEqual(ver_r2.targets.custom["tendcf_rev"], rev2)

            # Release 3: separate v9 -> v11 migration now running at gate_tools_tendcf_rev=rev2!
            ja_r3 = d / "ja-r3-mig"
            m_r3 = self._write_job_a_v11(
                ja_r3,
                lock_bytes=lock2_bytes,
                goals={"mac-a": g11_goal},
                policy_bytes=self.policy_bytes,
                tendcf_rev=rev2,
                tendcf_tree=tree2,
                run_id="gha-ja-r3-mig",
            )
            cm_r3_probe = self._write_ceremony_marker(
                d / "cm-r3-probe.json",
                marker_id="mig-r3-probe",
                head_commit=HEAD_COMMIT,
                admits={"privileged_preview_sha256": "sha256:" + ("00" * 32)},
            )
            with self.assertRaises(_RP.ReleasePipelineError) as r3_err:
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-r3-mig",
                    expected_job_a_run_id="gha-ja-r3-mig",
                    gate_tools_tendcf_rev=rev2,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock2_p,
                    previous_site_lock_path=lock2_p,
                    manifest_path=m_r3,
                    artifacts_dir=ja_r3,
                    output_dir=d / "jbp-r3-probe",
                    attestation_signer=self.att_s,
                    previous_release_version=2,
                    previous_release_dir=rel_r2,
                    previous_hwm=ver_r2.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    pin_repos={"tendcf": tendcf_repo},
                    ceremony_marker_path=cm_r3_probe,
                    migration=True,
                    now=NOW,
                )
            r3_prev_sha = "sha256:" + str(r3_err.exception).split("expected sha256:", 1)[1].split(")", 1)[0]
            cm_r3 = self._write_ceremony_marker(
                d / "cm-r3.json",
                marker_id="mig-r3-ok",
                head_commit=HEAD_COMMIT,
                admits={"privileged_preview_sha256": r3_prev_sha},
            )
            eval_r3, _ = _RP.run_job_b_prime(
                site_repo=SITE_REPO,
                base_commit=MERGE_COMMIT,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_b_prime_run_id="gha-bp-r3-mig",
                expected_job_a_run_id="gha-ja-r3-mig",
                gate_tools_tendcf_rev=rev2,
                base_trust_root_path=tr_p,
                trusted_tuf_root_path=tuf_root_p,
                site_lock_path=lock2_p,
                previous_site_lock_path=lock2_p,
                manifest_path=m_r3,
                artifacts_dir=ja_r3,
                output_dir=d / "jbp-r3-ok",
                attestation_signer=self.att_s,
                previous_release_version=2,
                previous_release_dir=rel_r2,
                previous_hwm=ver_r2.next_high_water_mark,
                plugins_toml_path=pl_p,
                previous_plugins_toml_path=pl_p,
                pin_repos={"tendcf": tendcf_repo},
                ceremony_marker_path=cm_r3,
                migration=True,
                now=NOW,
            )
            self.assertTrue(eval_r3.preview_doc["migration"])
            self.assertEqual(eval_r3.preview_doc["hosts"]["targets/mac-a.goal.json"]["ceremony_class"], "baseline")

            # --- PR #161 R2 + R3 regressions (H1-H3, M1-M3, L1):
            #     decide_job_a_mode (real parsed locks, Git trees, mode bits, dir symlinks, policy/ diff),
            #     trusted B'/B enforcement, older candidate rollback compat, no-follow prior staging,
            #     and separate mkdir-flush vs post-rename dir-fsync EIO tests! ---
            # 1. Create a compiler-only revision rev3 off rev2
            (tendcf_repo / "compiler").mkdir(exist_ok=True)
            (tendcf_repo / "compiler" / "tweak.py").write_text("# compiler-only change\n", encoding="utf-8")
            _git(tendcf_repo, "add", "compiler/tweak.py")
            _git(tendcf_repo, "commit", "-m", "compiler: minor tweak")
            rev3 = _git(tendcf_repo, "rev-parse", "HEAD")
            tree3 = _git(tendcf_repo, "rev-parse", "HEAD^{tree}")

            lock3_bytes = _TUF.jcs_bytes(self._lock_doc(rev3, tree3))

            def _init_site_git(path: Path, svc_text: str, lock_raw: bytes, *, exec_script: bool = False, link_target: str | None = None) -> tuple[str, str]:
                path.mkdir()
                _git(path, "init", "-b", "master")
                _git(path, "config", "user.email", "test@example.com")
                _git(path, "config", "user.name", "Test")
                (path / "services.yml").write_text(svc_text, encoding="utf-8")
                (path / "site.lock").write_bytes(lock_raw)
                (path / "plugins.toml").write_bytes(pl_p.read_bytes())
                script_p = path / "hook.sh"
                script_p.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
                os.chmod(script_p, 0o755 if exec_script else 0o644)
                if link_target is not None:
                    (path / "dir-a").mkdir(exist_ok=True)
                    (path / "dir-a" / "keep").write_text("a\n", encoding="utf-8")
                    (path / "dir-b").mkdir(exist_ok=True)
                    (path / "dir-b" / "keep").write_text("b\n", encoding="utf-8")
                    os.symlink(link_target, path / "active-dir")
                _git(path, "add", ".")
                _git(path, "commit", "-m", "site snapshot")
                return _git(path, "rev-parse", "HEAD"), _git(path, "rev-parse", "HEAD^{tree}")

            pub_site = d / "site-pub-a"
            head_site_lock_only = d / "site-head-lockonly"
            head_site_data_changed = d / "site-head-datachanged"
            head_site_rev3 = d / "site-head-rev3"
            _, pub_site_tree = _init_site_git(pub_site, "svc: v1\n", lock1_bytes)
            _, head_lockonly_tree = _init_site_git(head_site_lock_only, "svc: v1\n", lock2_bytes)
            _, head_datachanged_tree = _init_site_git(head_site_data_changed, "svc: v2\n", lock2_bytes)
            _init_site_git(head_site_rev3, "svc: v2\n", lock3_bytes)

            # Compiler-only pin bump (rev2 -> rev3) + site data change -> MUST compile normally!
            self.assertEqual(
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev2,
                    head_tendcf_rev=rev3,
                    published_site_dir=head_site_lock_only,
                    head_site_dir=head_site_rev3,
                ),
                "compile",
            )
            # Tools/schema bump (rev1 -> rev2) + site.lock-only change -> carry-forward-pin-only!
            self.assertEqual(
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev1,
                    head_tendcf_rev=rev2,
                    published_site_dir=pub_site,
                    head_site_dir=head_site_lock_only,
                    published_site_tree=pub_site_tree,
                    head_site_tree=head_lockonly_tree,
                ),
                "carry-forward-pin-only",
            )
            # Tools/schema bump (rev1 -> rev2) + site data change -> REFUSED (must split PRs)!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires a pin-only release"):
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev1,
                    head_tendcf_rev=rev2,
                    published_site_dir=pub_site,
                    head_site_dir=head_site_data_changed,
                    published_site_tree=pub_site_tree,
                    head_site_tree=head_datachanged_tree,
                )

            # --- R3 H1: Second input (foreign recipe descendant bump) inside site.lock alongside tendcf tools bump -> REFUSED in Job A AND trusted B'! ---
            acme_repo = d / "acme-recipe"
            acme_repo.mkdir()
            _git(acme_repo, "init", "-b", "main")
            _git(acme_repo, "config", "user.email", "test@example.com")
            _git(acme_repo, "config", "user.name", "Test")
            (acme_repo / "recipe.py").write_text("VALUE = 'svc-v1'\n", encoding="utf-8")
            _git(acme_repo, "add", ".")
            _git(acme_repo, "commit", "-m", "acme v1")
            acme_rev1 = _git(acme_repo, "rev-parse", "HEAD")
            acme_tree1 = _git(acme_repo, "rev-parse", "HEAD^{tree}")
            (acme_repo / "recipe.py").write_text("VALUE = 'svc-v2'\n", encoding="utf-8")
            _git(acme_repo, "add", "recipe.py")
            _git(acme_repo, "commit", "-m", "acme v2 descendant")
            acme_rev2 = _git(acme_repo, "rev-parse", "HEAD")
            acme_tree2 = _git(acme_repo, "rev-parse", "HEAD^{tree}")
            _git(acme_repo, "remote", "add", "origin", "https://github.com/acme/recipes.git")
            _git(acme_repo, "update-ref", "refs/remotes/origin/main", acme_rev2)

            lock_h1_prev_doc = self._lock_doc(rev1, tree1)
            lock_h1_prev_doc["inputs"]["acme"] = {
                "type": "git",
                "url": "https://github.com/acme/recipes.git",
                "ref": "main",
                "rev": acme_rev1,
                "tree": acme_tree1,
                "namespace": "acme",
            }
            lock_h1_cand_doc = self._lock_doc(rev2, tree2)
            lock_h1_cand_doc["inputs"]["acme"] = {
                "type": "git",
                "url": "https://github.com/acme/recipes.git",
                "ref": "main",
                "rev": acme_rev2,
                "tree": acme_tree2,
                "namespace": "acme",
            }
            site_h1_pub = d / "site-h1-pub"
            site_h1_cand = d / "site-h1-cand"
            _init_site_git(site_h1_pub, "svc: v1\n", _TUF.jcs_bytes(lock_h1_prev_doc))
            _init_site_git(site_h1_cand, "svc: v1\n", _TUF.jcs_bytes(lock_h1_cand_doc))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "all non-tendcf site.lock inputs"):
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev1,
                    head_tendcf_rev=rev2,
                    published_site_dir=site_h1_pub,
                    head_site_dir=site_h1_cand,
                )
            # Trusted B'/B boundary also refuses a tools bump with a second lockfile input added/changed!
            lock_r2_extra_doc = self._lock_doc(rev2, tree2)
            lock_r2_extra_doc["inputs"]["acme"] = {
                "type": "git",
                "url": "https://github.com/acme/recipes.git",
                "ref": "main",
                "rev": acme_rev2,
                "tree": acme_tree2,
                "namespace": "acme",
            }
            lock_r2_extra_p = d / "lock-r2-extra.json"
            lock_r2_extra_bytes = _TUF.jcs_bytes(lock_r2_extra_doc)
            lock_r2_extra_p.write_bytes(lock_r2_extra_bytes)
            site_r2_extra = d / "site-r2-extra"
            site_r2_extra.mkdir()
            (site_r2_extra / "services.yml").write_text("svc: v1\n", encoding="utf-8")
            (site_r2_extra / "site.lock").write_bytes(lock_r2_extra_bytes)
            (site_r2_extra / "plugins.toml").write_bytes(pl_p.read_bytes())
            ja_r2_extra = d / "ja-r2-extra"
            _RP.carry_forward_pin_only_job_a(
                previous_release_dir=rel_r1,
                trusted_tuf_root_path=tuf_root_p,
                previous_hwm_path=hwm_r1,
                site_lock_path=lock_r2_extra_p,
                output_dir=ja_r2_extra,
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-ja-r2-extra",
                now=NOW,
            )
            cm_r2_extra = self._write_ceremony_marker(
                d / "cm-r2-extra.json",
                marker_id="pin-only-extra",
                head_commit=HEAD_COMMIT,
                admits={
                    "tools_bump_tendcf_rev": rev2,
                    "recipe_overrides": [
                        {
                            "input": "acme",
                            "tree": acme_tree2,
                            "static_scan_status": "fail",
                            "ai_status": "unavailable",
                            "reason": "test override",
                        }
                    ],
                },
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "all non-tendcf site.lock inputs"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-r2-extra",
                    expected_job_a_run_id="gha-ja-r2-extra",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_r2_extra_p,
                    previous_site_lock_path=lock1_p,
                    manifest_path=ja_r2_extra / "job-a-manifest.json",
                    artifacts_dir=ja_r2_extra,
                    output_dir=d / "jbp-r2-extra",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_r1,
                    previous_hwm=ver_r1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    site_root=site_r2_extra,
                    previous_site_root=site_r1_dir,
                    pin_repos={"tendcf": tendcf_repo, "acme": acme_repo},
                    ceremony_marker_path=cm_r2_extra,
                    now=NOW,
                )

            # --- R3 H2: Unpublished merged site update B between published A and tendcf-only PR C -> REFUSED in Job A AND trusted B'! ---
            site_b_unpub = d / "site-b-unpub"
            site_c_cand = d / "site-c-cand"
            _, b_tree = _init_site_git(site_b_unpub, "svc: v2-unpublished\n", lock1_bytes)
            _, c_tree = _init_site_git(site_c_cand, "svc: v2-unpublished\n", lock2_bytes)
            # Even though C == PR base B outside site.lock, comparing against published A MUST refuse!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires a pin-only release"):
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev1,
                    head_tendcf_rev=rev2,
                    published_site_dir=pub_site,
                    head_site_dir=site_c_cand,
                    published_site_tree=pub_site_tree,
                    head_site_tree=c_tree,
                )
            # And trusted B' comparing previous_site_root=A vs site_root=C (bound to real tree c_tree) MUST refuse!
            ja_r2_h2 = d / "ja-r2-h2"
            _RP.carry_forward_pin_only_job_a(
                previous_release_dir=rel_r1,
                trusted_tuf_root_path=tuf_root_p,
                previous_hwm_path=hwm_r1,
                site_lock_path=lock2_p,
                output_dir=ja_r2_h2,
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                head_tree=c_tree,
                job_a_run_id="gha-ja-r2-h2",
                now=NOW,
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "requires a pin-only release"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=c_tree,
                    job_b_prime_run_id="gha-bp-r2-h2",
                    expected_job_a_run_id="gha-ja-r2-h2",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock2_p,
                    previous_site_lock_path=lock1_p,
                    manifest_path=ja_r2_h2 / "job-a-manifest.json",
                    artifacts_dir=ja_r2_h2,
                    output_dir=d / "jbp-r2-h2",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_r1,
                    previous_hwm=ver_r1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    site_root=site_c_cand,
                    previous_site_root=site_r1_dir,
                    pin_repos={"tendcf": tendcf_repo},
                    ceremony_marker_path=cm_r2,
                    now=NOW,
                )

            # --- R3 H3: Combined tendcf pin range spanning policy/ AND tools/ -> REFUSED in Job A AND trusted B'! ---
            (tendcf_repo / "policy").mkdir(exist_ok=True)
            (tendcf_repo / "policy" / "main.cf").write_text("# policy v2\n", encoding="utf-8")
            _git(tendcf_repo, "add", "policy/main.cf")
            _git(tendcf_repo, "commit", "-m", "policy: update bundle")
            (tendcf_repo / "tools" / "extra.txt").write_text("tools v3\n", encoding="utf-8")
            _git(tendcf_repo, "add", "tools/extra.txt")
            _git(tendcf_repo, "commit", "-m", "tools: update alongside policy")
            rev_pol_tools = _git(tendcf_repo, "rev-parse", "HEAD")
            tree_pol_tools = _git(tendcf_repo, "rev-parse", "HEAD^{tree}")
            _git(tendcf_repo, "update-ref", "refs/remotes/origin/master", rev_pol_tools)

            lock_pt_bytes = _TUF.jcs_bytes(self._lock_doc(rev_pol_tools, tree_pol_tools))
            lock_pt_p = d / "lock-pt.json"
            lock_pt_p.write_bytes(lock_pt_bytes)
            site_pt = d / "site-pt"
            _init_site_git(site_pt, "svc: v1\n", lock_pt_bytes)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "both tools/schema/release-template and policy/"):
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev1,
                    head_tendcf_rev=rev_pol_tools,
                    published_site_dir=pub_site,
                    head_site_dir=site_pt,
                )
            ja_pt = d / "ja-pt"
            _RP.carry_forward_pin_only_job_a(
                previous_release_dir=rel_r1,
                trusted_tuf_root_path=tuf_root_p,
                previous_hwm_path=hwm_r1,
                site_lock_path=lock_pt_p,
                output_dir=ja_pt,
                site_repo=SITE_REPO,
                head_commit=HEAD_COMMIT,
                head_tree=HEAD_TREE,
                job_a_run_id="gha-ja-pt",
                now=NOW,
            )
            cm_pt = self._write_ceremony_marker(
                d / "cm-pt.json",
                marker_id="pin-only-pt",
                head_commit=HEAD_COMMIT,
                admits={"tools_bump_tendcf_rev": rev_pol_tools},
            )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "both tools/schema/release-template and policy/"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=HEAD_TREE,
                    job_b_prime_run_id="gha-bp-pt",
                    expected_job_a_run_id="gha-ja-pt",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock_pt_p,
                    previous_site_lock_path=lock1_p,
                    manifest_path=ja_pt / "job-a-manifest.json",
                    artifacts_dir=ja_pt,
                    output_dir=d / "jbp-pt",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_r1,
                    previous_hwm=ver_r1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    site_root=site_pt,
                    previous_site_root=site_r1_dir,
                    pin_repos={"tendcf": tendcf_repo},
                    ceremony_marker_path=cm_pt,
                    now=NOW,
                )

            # --- R3 M2: Mode-only (0o644 -> 0o755) AND directory-symlink changes MUST be detected in both Git-tree and dir modes! ---
            site_mode_changed = d / "site-mode-changed"
            _init_site_git(site_mode_changed, "svc: v1\n", lock2_bytes, exec_script=True)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "hook.sh"):
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev1,
                    head_tendcf_rev=rev2,
                    published_site_dir=pub_site,
                    head_site_dir=site_mode_changed,
                )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "hook.sh"):
                _RP._verify_pin_only_site_dirs_equal(pub_site, site_mode_changed)

            site_dirlink_a = d / "site-dirlink-a"
            site_dirlink_b = d / "site-dirlink-b"
            _init_site_git(site_dirlink_a, "svc: v1\n", lock1_bytes, link_target="dir-a")
            _init_site_git(site_dirlink_b, "svc: v1\n", lock2_bytes, link_target="dir-b")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "active-dir"):
                _RP.decide_job_a_mode(
                    tendcf_repo=tendcf_repo,
                    prev_tendcf_rev=rev1,
                    head_tendcf_rev=rev2,
                    published_site_dir=site_dirlink_a,
                    head_site_dir=site_dirlink_b,
                )
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "active-dir"):
                _RP._verify_pin_only_site_dirs_equal(site_dirlink_a, site_dirlink_b)

            # --- R3 M1: Same-schema rollback against an actual older candidate executable lacking `decide-job-a-mode`! ---
            m1_ws = d / "m1-rollback-ws"
            (m1_ws / "prior-tools" / "tools").mkdir(parents=True)
            (m1_ws / "tendcf" / "tools").mkdir(parents=True)
            # Older candidate executable (like e0232bb) that crashes rc=2 if decide-job-a-mode is invoked on it!
            older_cand_py = m1_ws / "tendcf" / "tools" / "release_pipeline.py"
            older_cand_py.write_text(
                "import sys\n"
                "if len(sys.argv) > 1 and sys.argv[1] == 'decide-job-a-mode':\n"
                "    sys.stderr.write('error: invalid choice: decide-job-a-mode\\n')\n"
                "    sys.exit(2)\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            # Prior workflow tooling points to current tools/ (matching a real prior-tools checkout).
            for py_file in (REPO / "tools").glob("*.py"):
                (m1_ws / "prior-tools" / "tools" / py_file.name).write_bytes(py_file.read_bytes())
            # Selection chooses prior-tools (NEVER older candidate!), and running decide-job-a-mode succeeds cleanly!
            sel_proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    'import os\n'
                    'for cand in ("prior-tools/tools/release_pipeline.py", "tendcf/tools/release_pipeline.py"):\n'
                    '    if os.path.isfile(cand):\n'
                    '        txt = open(cand, encoding="utf-8").read()\n'
                    '        if "decide-job-a-mode" in txt and "--published-site-dir" in txt and "carry-forward-pin-only" in txt:\n'
                    '            print(cand)\n'
                    '            break\n',
                ],
                cwd=m1_ws,
                capture_output=True,
                text=True,
                check=True,
            )
            selected_tool = sel_proc.stdout.strip()
            self.assertEqual(selected_tool, "prior-tools/tools/release_pipeline.py")
            # Confirm invoking older candidate directly WOULD fail rc=2, while selected prior-tools succeeds for rev2 -> rev1 rollback!
            old_fail = subprocess.run(
                [sys.executable, "-I", "-S", str(older_cand_py), "decide-job-a-mode"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(old_fail.returncode, 2)
            rb_ok = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(m1_ws / selected_tool),
                    "decide-job-a-mode",
                    "--tendcf-repo",
                    str(tendcf_repo),
                    "--prev-tendcf-rev",
                    rev2,
                    "--head-tendcf-rev",
                    rev1,
                    "--published-site-dir",
                    str(head_site_lock_only),
                    "--head-site-dir",
                    str(pub_site),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(rb_ok.returncode, 0, rb_ok.stderr)
            self.assertEqual(rb_ok.stdout.strip(), "carry-forward-pin-only")

            # --- R3 M3: Pinned no-follow prior-release staging refuses out-of-tree symlinks & omits unlisted files (both Python API and exact workflow snippet)! ---
            m3_store = d / "m3-store"
            shutil.copytree(rel_r1, m3_store / "current")
            shutil.copy2(hwm_r1, m3_store / "hwm.json")
            # Unlisted regular file inside current/ MUST NOT be copied into stage!
            (m3_store / "current" / "unlisted-extra.txt").write_text("do-not-stage\n", encoding="utf-8")
            m3_ok_stage = d / "m3-stage-ok"
            m3_res = _RP.stage_prior_release_nofollow(m3_store, m3_ok_stage)
            self.assertEqual(m3_res["prev_tendcf_rev"], rev1)
            self.assertTrue((m3_ok_stage / "hwm.json").is_file())
            self.assertTrue((m3_ok_stage / "current" / "targets.json").is_file())
            self.assertFalse((m3_ok_stage / "current" / "unlisted-extra.txt").exists())

            # Stray symlink pointing to an out-of-tree sentinel -> REFUSED with ZERO sentinel bytes staged!
            sentinel = d / "out-of-tree-sentinel.txt"
            sentinel.write_text("TOP-SECRET-SENTINEL-BYTES\n", encoding="utf-8")
            os.symlink(sentinel, m3_store / "current" / "targets" / "leak.txt")
            m3_bad_stage = d / "m3-stage-bad"
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "symlink .* forbidden"):
                _RP.stage_prior_release_nofollow(m3_store, m3_bad_stage)
            self.assertFalse(m3_bad_stage.exists())

            # Also execute the EXACT inline Python staging snippet from deploy/ci/site-private-job-a.yml!
            ja_yml = (REPO / "deploy" / "ci" / "site-private-job-a.yml").read_text(encoding="utf-8")
            self.assertLess(ja_yml.index("prior-release-stage"), ja_yml.index("rm -rf release-store"))
            self.assertIn("decide-job-a-mode", ja_yml)
            self.assertIn("--published-site-dir", ja_yml)
            self.assertNotIn("shutil.copytree", ja_yml)
            self.assertNotIn("shutil.copy2", ja_yml)
            snippet_start = ja_yml.index("prior_meta=$(python3 -I -S -c '") + len("prior_meta=$(python3 -I -S -c '\n")
            snippet_end = ja_yml.index("\n          ')\n          IFS='|' read -r prev_tendcf_rev", snippet_start)
            wf_stage_code = "\n".join(
                line[10:] if line.startswith("          ") else line
                for line in ja_yml[snippet_start:snippet_end].splitlines()
            )
            wf_ws = d / "m3-wf-ws"
            wf_ws.mkdir()
            shutil.copytree(m3_store, wf_ws / "release-store", symlinks=True)
            wf_env = dict(os.environ, TENDCF_REV=rev2)
            wf_bad = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_stage_code],
                cwd=wf_ws,
                env=wf_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(wf_bad.returncode, 0)
            self.assertIn("symlink", wf_bad.stderr)
            self.assertFalse((wf_ws / "prior-release-stage").exists())
            # Remove the stray symlink and verify the exact workflow snippet succeeds and omits unlisted-extra.txt!
            (wf_ws / "release-store" / "current" / "targets" / "leak.txt").unlink()
            wf_good = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_stage_code],
                cwd=wf_ws,
                env=wf_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(wf_good.stdout.strip().split("|")[0], rev1)
            self.assertTrue((wf_ws / "prior-release-stage" / "current" / "targets.json").is_file())
            self.assertFalse((wf_ws / "prior-release-stage" / "current" / "unlisted-extra.txt").exists())

            rel_yml = (REPO / "deploy" / "ci" / "site-private-release.yml").read_text(encoding="utf-8")
            self.assertEqual(
                rel_yml.count('"--host-v11-facts" in open("gate-tools/tools/release_pipeline.py"'),
                2,
            )

            # --- R3 L1: Separate mkdir-flush EIO AND post-os.replace dir-fsync EIO tests! ---
            import errno as _errno

            orig_fsync = _RP._TUF._durable_fsync_fd

            # Case 1: Fresh targets/ dir -> EIO triggers on mkdir directory flush BEFORE os.replace!
            mkdir_dir = d / "fsync-mkdir-test"
            mkdir_calls = 0

            def _failing_all_dir_fsync(fd: int) -> None:
                nonlocal mkdir_calls
                st_fd = os.fstat(fd)
                if (st_fd.st_mode & 0o170000) == 0o040000:
                    mkdir_calls += 1
                    raise OSError(_errno.EIO, "simulated mkdir dir fsync EIO")
                return orig_fsync(fd)

            _RP._TUF._durable_fsync_fd = _failing_all_dir_fsync
            try:
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "after creating 'targets'"):
                    _RP._atomic_write_rel_nofollow(mkdir_dir, ("targets", "x.bin"), b"hello", label="fsync-mkdir")
                self.assertEqual(mkdir_calls, 1)
                self.assertFalse((mkdir_dir / "targets" / "x.bin").exists())
            finally:
                _RP._TUF._durable_fsync_fd = orig_fsync

            # Case 2: Precreated targets/ dir -> EIO triggers strictly on post-os.replace dir fsync,
            # and destination file EXISTS on disk when ReleasePipelineError is raised!
            rename_dir = d / "fsync-post-replace-test"
            (rename_dir / "targets").mkdir(parents=True)
            post_replace_dir_calls = 0
            file_fsync_calls = 0

            def _failing_post_replace_dir_fsync(fd: int) -> None:
                nonlocal post_replace_dir_calls, file_fsync_calls
                st_fd = os.fstat(fd)
                if (st_fd.st_mode & 0o170000) == 0o040000:
                    post_replace_dir_calls += 1
                    raise OSError(_errno.EIO, "simulated post-replace dir fsync EIO")
                file_fsync_calls += 1
                return orig_fsync(fd)

            _RP._TUF._durable_fsync_fd = _failing_post_replace_dir_fsync
            try:
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "atomic write failed.*simulated post-replace dir fsync EIO"):
                    _RP._atomic_write_rel_nofollow(rename_dir, ("targets", "x.bin"), b"hello", label="fsync-replace")
                self.assertEqual(file_fsync_calls, 1)
                self.assertEqual(post_replace_dir_calls, 1)
                self.assertTrue((rename_dir / "targets" / "x.bin").is_file())
                self.assertEqual((rename_dir / "targets" / "x.bin").read_bytes(), b"hello")
            finally:
                _RP._TUF._durable_fsync_fd = orig_fsync

            # --- PR #161 R4 regressions (H1-H3, M1-M3) ---
            # R4 H1: Real checked-in compiler-valid site.lock (`type: "git"`) MUST pass _verify_pin_only_site_locks,
            # while missing or non-"git" type MUST be refused!
            prod_lock_path = REPO / "docs" / "paper" / "evaluation" / "trace-exercise" / "artifacts" / "site.lock"
            prod_lock_raw = _TUF.jcs_bytes(json.loads(prod_lock_path.read_text(encoding="utf-8")))
            prod_lock_doc, _, _ = _RP._parse_site_lock_bytes(prod_lock_raw, label="prod site.lock")
            _RP._verify_pin_only_site_locks(prod_lock_doc, prod_lock_doc)
            bad_type_lock = copy.deepcopy(prod_lock_doc)
            bad_type_lock["inputs"]["tendcf"]["type"] = "tar"
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "type='git'"):
                _RP._parse_site_lock_bytes(_TUF.jcs_bytes(bad_type_lock), label="bad-type")
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "type='git'"):
                _RP._verify_pin_only_site_locks(prod_lock_doc, bad_type_lock)
            missing_type_lock = copy.deepcopy(prod_lock_doc)
            del missing_type_lock["inputs"]["tendcf"]["type"]
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "type='git'"):
                _RP._parse_site_lock_bytes(_TUF.jcs_bytes(missing_type_lock), label="missing-type")

            # R4 H3: Omitting or supplying a nonexistent --previous-site-lock on a tools-changing pin MUST refuse!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "--previous-site-lock matching the published release is required"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=site_r2_tree,
                    job_b_prime_run_id="gha-bp-r4-h3-omit",
                    expected_job_a_run_id="gha-ja-r2-pin",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock2_p,
                    previous_site_lock_path=None,
                    manifest_path=ja_r2 / "job-a-manifest.json",
                    artifacts_dir=ja_r2,
                    output_dir=d / "jbp-r4-h3-omit",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_r1,
                    previous_hwm=ver_r1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    site_root=site_r2_dir,
                    previous_site_root=site_r1_dir,
                    pin_repos={"tendcf": tendcf_repo},
                    ceremony_marker_path=cm_r2,
                    now=NOW,
                )
            with self.assertRaises(_RP.ReleasePipelineError):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=site_r2_tree,
                    job_b_prime_run_id="gha-bp-r4-h3-missing",
                    expected_job_a_run_id="gha-ja-r2-pin",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock2_p,
                    previous_site_lock_path=d / "nonexistent-prev.lock",
                    manifest_path=ja_r2 / "job-a-manifest.json",
                    artifacts_dir=ja_r2,
                    output_dir=d / "jbp-r4-h3-missing",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_r1,
                    previous_hwm=ver_r1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    site_root=site_r2_dir,
                    previous_site_root=site_r1_dir,
                    pin_repos={"tendcf": tendcf_repo},
                    ceremony_marker_path=cm_r2,
                    now=NOW,
                )

            # R4 M1: Two identical incomplete directories (even with valid locks copied in!) MUST be refused on Git tree OID mismatch,
            # and _compute_git_tree_oid_nofollow MUST match real `git rev-parse HEAD^{tree}` byte-for-byte (including sort order)!
            git_oid_repo = d / "git-oid-parity"
            git_oid_repo.mkdir()
            _git(git_oid_repo, "init", "-b", "master")
            _git(git_oid_repo, "config", "user.email", "test@example.com")
            _git(git_oid_repo, "config", "user.name", "Test")
            (git_oid_repo / "foo-bar").write_text("file before dir with dash\n", encoding="utf-8")
            # R5 L1: Group-execute-only (0o654, no owner execute bit) MUST index as 100644 matching Git!
            (git_oid_repo / "group-exec.txt").write_text("group exec only\n", encoding="utf-8")
            os.chmod(git_oid_repo / "group-exec.txt", 0o654)
            (git_oid_repo / "foo").mkdir()
            (git_oid_repo / "foo" / "baz.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            os.chmod(git_oid_repo / "foo" / "baz.sh", 0o755)
            os.symlink("foo/baz.sh", git_oid_repo / "link-to-baz")
            _git(git_oid_repo, "add", ".")
            _git(git_oid_repo, "commit", "-m", "tree parity")
            real_git_tree = _git(git_oid_repo, "rev-parse", "HEAD^{tree}")
            self.assertEqual(_RP._compute_git_tree_oid_nofollow(git_oid_repo), real_git_tree)
            snap_parity = _RP._snapshot_site_dir_strict(git_oid_repo)
            self.assertEqual(snap_parity["group-exec.txt"][1], 0o644)
            self.assertEqual(snap_parity["foo/baz.sh"][1], 0o755)

            inc_prev = d / "inc-prev-site"
            inc_cand = d / "inc-cand-site"
            inc_prev.mkdir()
            inc_cand.mkdir()
            (inc_prev / "site.lock").write_bytes(lock1_bytes)
            (inc_cand / "site.lock").write_bytes(lock2_bytes)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "site_private_tree"):
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=site_r2_tree,
                    job_b_prime_run_id="gha-bp-r4-m1-inc",
                    expected_job_a_run_id="gha-ja-r2-pin",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock2_p,
                    previous_site_lock_path=lock1_p,
                    manifest_path=ja_r2 / "job-a-manifest.json",
                    artifacts_dir=ja_r2,
                    output_dir=d / "jbp-r4-m1-inc",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_r1,
                    previous_hwm=ver_r1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    site_root=inc_cand,
                    previous_site_root=inc_prev,
                    pin_repos={"tendcf": tendcf_repo},
                    ceremony_marker_path=cm_r2,
                    now=NOW,
                )

            # R4 M2: Symlinked root directory AND entry type swap between lstat and open MUST be refused!
            sym_root = d / "sym-site-root"
            os.symlink(site_r1_dir, sym_root)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "symlink or non-directory"):
                _RP._snapshot_site_dir_strict(sym_root)
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "symlink or non-directory"):
                _RP._compute_git_tree_oid_nofollow(sym_root)

            # Entry type swap TOCTOU simulation: entry lstats as regular file, swapped to a symlink before descriptor-relative open!
            swap_dir = d / "swap-toctou-dir"
            swap_dir.mkdir()
            (swap_dir / "swap.txt").write_text("orig\n", encoding="utf-8")
            orig_os_open = os.open

            def _swap_before_open(path_arg: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                if path_arg == "swap.txt" and "dir_fd" in kwargs:
                    os.unlink("swap.txt", dir_fd=kwargs["dir_fd"])
                    os.symlink("/etc/hosts", "swap.txt", dir_fd=kwargs["dir_fd"])
                return orig_os_open(path_arg, flags, *args, **kwargs)

            os.open = _swap_before_open  # type: ignore[assignment]
            try:
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "swap.txt.*symlink"):
                    _RP._snapshot_site_dir_strict(swap_dir)
            finally:
                os.open = orig_os_open  # type: ignore[assignment]

            # R4 H2: Valid 17 MiB USTAR tree target (> 16 MiB metadata limit, <= 512 MiB tree limit) MUST stage cleanly
            # in BOTH stage_prior_release_nofollow AND the exact extracted workflow snippet, while > 16 MiB blob is refused!
            big_tree_dir = d / "r4-h2-store"
            shutil.copytree(rel_r1, big_tree_dir / "current")
            shutil.copy2(hwm_r1, big_tree_dir / "hwm.json")
            big_payload = b"A" * (17 * 1024 * 1024)
            big_tar = _build_ustar({"big.bin": (0o644, big_payload)})
            self.assertGreater(len(big_tar), 16 * 1024 * 1024)
            big_sha = hashlib.sha256(big_tar).hexdigest()
            big_tpath = f"targets/trees/sha256-{big_sha}.tar"
            (big_tree_dir / "current" / "targets" / "trees").mkdir(parents=True, exist_ok=True)
            (big_tree_dir / "current" / big_tpath).write_bytes(big_tar)
            tdoc_h2 = json.loads((big_tree_dir / "current" / "targets.json").read_text(encoding="utf-8"))
            tdoc_h2["signed"]["targets"][big_tpath] = {"length": len(big_tar), "hashes": {"sha256": big_sha}}
            (big_tree_dir / "current" / "targets.json").write_bytes(_TUF.jcs_bytes(tdoc_h2))

            h2_py_stage = d / "r4-h2-py-stage"
            h2_py_res = _RP.stage_prior_release_nofollow(big_tree_dir, h2_py_stage)
            self.assertIn(f"current/{big_tpath}", h2_py_res["staged_files"])
            self.assertEqual((h2_py_stage / "current" / big_tpath).stat().st_size, len(big_tar))

            h2_wf_ws = d / "r4-h2-wf-ws"
            h2_wf_ws.mkdir()
            shutil.copytree(big_tree_dir, h2_wf_ws / "release-store")
            h2_wf_run = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_stage_code],
                cwd=h2_wf_ws,
                env=wf_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(h2_wf_run.returncode, 0, h2_wf_run.stderr)
            self.assertEqual((h2_wf_ws / "prior-release-stage" / "current" / big_tpath).stat().st_size, len(big_tar))

            # Over-16-MiB blob target MUST be refused by both stagers!
            over_blob_dir = d / "r4-h2-overblob-store"
            shutil.copytree(rel_r1, over_blob_dir / "current")
            shutil.copy2(hwm_r1, over_blob_dir / "hwm.json")
            over_blob_sha = hashlib.sha256(big_payload).hexdigest()
            over_blob_tpath = f"targets/blobs/sha256-{over_blob_sha}"
            (over_blob_dir / "current" / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
            (over_blob_dir / "current" / over_blob_tpath).write_bytes(big_payload)
            tdoc_ob = json.loads((over_blob_dir / "current" / "targets.json").read_text(encoding="utf-8"))
            tdoc_ob["signed"]["targets"][over_blob_tpath] = {"length": len(big_payload), "hashes": {"sha256": over_blob_sha}}
            (over_blob_dir / "current" / "targets.json").write_bytes(_TUF.jcs_bytes(tdoc_ob))
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "target blob .* outside"):
                _RP.stage_prior_release_nofollow(over_blob_dir, d / "r4-h2-overblob-out")

            # R4 M3: FIFO at release-store/hwm.json with NO writer MUST fail immediately without blocking
            # (both Python CLI in a timeout-bounded subprocess AND extracted workflow snippet)!
            fifo_store = d / "r4-m3-fifo-store"
            shutil.copytree(rel_r1, fifo_store / "current")
            os.mkfifo(fifo_store / "hwm.json")
            fifo_py_run = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(REPO / "tools" / "release_pipeline.py"),
                    "stage-prior-release",
                    "--release-store",
                    str(fifo_store),
                    "--output-dir",
                    str(d / "r4-m3-fifo-out"),
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertNotEqual(fifo_py_run.returncode, 0)
            self.assertIn("not a regular file", fifo_py_run.stderr)
            self.assertFalse((d / "r4-m3-fifo-out").exists())

            fifo_wf_ws = d / "r4-m3-fifo-wf-ws"
            fifo_wf_ws.mkdir()
            shutil.copytree(rel_r1, fifo_wf_ws / "release-store" / "current")
            os.mkfifo(fifo_wf_ws / "release-store" / "hwm.json")
            fifo_wf_run = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_stage_code],
                cwd=fifo_wf_ws,
                env=wf_env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertNotEqual(fifo_wf_run.returncode, 0)
            self.assertFalse((fifo_wf_ws / "prior-release-stage").exists())

            # --- PR #161 R5 regressions (M1-M4, L2) ---
            # R5 M1: Single-pass Gate 5 authentication + comparison reads each site file ONCE (no second traversal)!
            # Mutating services.yml right after previous_site_root finishes traversal MUST cause refusal!
            mut_cand_dir = d / "r5-m1-mut-cand"
            shutil.copytree(site_r2_dir, mut_cand_dir)
            orig_single_pass = _RP._hash_site_tree_single_pass
            sp_calls: list[str] = []

            def _sp_mutate_after_prev(site_dir: Path, **kwargs: Any) -> Any:
                res = orig_single_pass(site_dir, **kwargs)
                sp_calls.append(kwargs.get("label", ""))
                if kwargs.get("label") == "--previous-site-root":
                    # Concurrent mutation to ordinary site file before candidate traversal!
                    (mut_cand_dir / "services.yml").write_text("svc: mutated-concurrently\n", encoding="utf-8")
                return res

            _RP._hash_site_tree_single_pass = _sp_mutate_after_prev
            try:
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "approved candidate head_tree"):
                    _RP.run_job_b_prime(
                        site_repo=SITE_REPO,
                        base_commit=MERGE_COMMIT,
                        head_commit=HEAD_COMMIT,
                        head_tree=site_r2_tree,
                        job_b_prime_run_id="gha-bp-r5-m1-mut",
                        expected_job_a_run_id="gha-ja-r2-pin",
                        gate_tools_tendcf_rev=rev1,
                        base_trust_root_path=tr_p,
                        trusted_tuf_root_path=tuf_root_p,
                        site_lock_path=lock2_p,
                        previous_site_lock_path=lock1_p,
                        manifest_path=ja_r2 / "job-a-manifest.json",
                        artifacts_dir=ja_r2,
                        output_dir=d / "jbp-r5-m1-mut",
                        attestation_signer=self.att_s,
                        previous_release_version=1,
                        previous_release_dir=rel_r1,
                        previous_hwm=ver_r1.next_high_water_mark,
                        plugins_toml_path=pl_p,
                        previous_plugins_toml_path=pl_p,
                        site_root=mut_cand_dir,
                        previous_site_root=site_r1_dir,
                        pin_repos={"tendcf": tendcf_repo},
                        ceremony_marker_path=cm_r2,
                        now=NOW,
                    )
                self.assertEqual(sp_calls, ["--previous-site-root", "--site-root"])
            finally:
                _RP._hash_site_tree_single_pass = orig_single_pass

            # Also verify clean Gate 5 pin-only pass does NOT invoke _verify_pin_only_site_dirs_equal (zero second read)!
            orig_verify_dirs = _RP._verify_pin_only_site_dirs_equal

            def _forbid_second_pass(*_args: Any, **_kwargs: Any) -> None:
                raise AssertionError("Gate 5 must not perform a second unauthenticated directory traversal (R5 M1)")

            _RP._verify_pin_only_site_dirs_equal = _forbid_second_pass
            try:
                _RP.run_job_b_prime(
                    site_repo=SITE_REPO,
                    base_commit=MERGE_COMMIT,
                    head_commit=HEAD_COMMIT,
                    head_tree=site_r2_tree,
                    job_b_prime_run_id="gha-bp-r5-m1-single",
                    expected_job_a_run_id="gha-ja-r2-pin",
                    gate_tools_tendcf_rev=rev1,
                    base_trust_root_path=tr_p,
                    trusted_tuf_root_path=tuf_root_p,
                    site_lock_path=lock2_p,
                    previous_site_lock_path=lock1_p,
                    manifest_path=ja_r2 / "job-a-manifest.json",
                    artifacts_dir=ja_r2,
                    output_dir=d / "jbp-r5-m1-single",
                    attestation_signer=self.att_s,
                    previous_release_version=1,
                    previous_release_dir=rel_r1,
                    previous_hwm=ver_r1.next_high_water_mark,
                    plugins_toml_path=pl_p,
                    previous_plugins_toml_path=pl_p,
                    site_root=site_r2_dir,
                    previous_site_root=site_r1_dir,
                    pin_repos={"tendcf": tendcf_repo},
                    ceremony_marker_path=cm_r2,
                    now=NOW,
                )
            finally:
                _RP._verify_pin_only_site_dirs_equal = orig_verify_dirs

            # R5 M2: Metadata budget debited BEFORE reading AND empty signed.targets refused in BOTH stagers!
            empty_tgt_store = d / "r5-m2-empty-store"
            shutil.copytree(rel_r1, empty_tgt_store / "current")
            shutil.copy2(hwm_r1, empty_tgt_store / "hwm.json")
            tdoc_empty = json.loads((empty_tgt_store / "current" / "targets.json").read_text(encoding="utf-8"))
            tdoc_empty["signed"]["targets"] = {}
            (empty_tgt_store / "current" / "targets.json").write_bytes(_TUF.jcs_bytes(tdoc_empty))
            # 1. Empty target map with tight 32-byte cap -> REFUSED with zero bytes staged!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "exceeds 32 bytes|budget"):
                _RP.stage_prior_release_nofollow(empty_tgt_store, d / "r5-m2-py-32", max_total_bytes=32)
            self.assertFalse((d / "r5-m2-py-32").exists())
            # 2. Empty target map even with full 2 GiB cap -> REFUSED!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "empty signed.targets"):
                _RP.stage_prior_release_nofollow(empty_tgt_store, d / "r5-m2-py-empty")
            self.assertFalse((d / "r5-m2-py-empty").exists())
            # 3. Workflow snippet with 32-byte cap and empty targets -> REFUSED with zero bytes staged!
            wf_32_code = wf_stage_code.replace("MAX_STAGE_TOTAL_BYTES = 2 * 1024 * 1024 * 1024", "MAX_STAGE_TOTAL_BYTES = 32")
            m2_wf_ws = d / "r5-m2-wf-ws"
            m2_wf_ws.mkdir()
            shutil.copytree(empty_tgt_store, m2_wf_ws / "release-store")
            m2_wf_32 = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_32_code],
                cwd=m2_wf_ws,
                env=wf_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(m2_wf_32.returncode, 0)
            self.assertFalse((m2_wf_ws / "prior-release-stage").exists())
            m2_wf_empty = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_stage_code],
                cwd=m2_wf_ws,
                env=wf_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(m2_wf_empty.returncode, 0)
            self.assertIn("empty signed.targets", m2_wf_empty.stderr)
            self.assertFalse((m2_wf_ws / "prior-release-stage").exists())

            # R5 M3: Post-rename parent-dir fsync EIO in stage_prior_release_nofollow MUST roll back published dir
            # so destination does not linger AND an immediate retry succeeds cleanly!
            m3_retry_stage = d / "r5-m3-retry-stage"
            orig_stage_fsync = _RP._TUF._durable_fsync_fd
            orig_os_rename = os.rename
            saw_stage_rename = False

            def _track_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
                nonlocal saw_stage_rename
                if dst == m3_retry_stage.name:
                    saw_stage_rename = True
                return orig_os_rename(src, dst, *args, **kwargs)

            injected_post_rename_eio = False

            def _fail_post_rename_parent_fsync(fd: int) -> None:
                nonlocal injected_post_rename_eio
                if saw_stage_rename and not injected_post_rename_eio:
                    injected_post_rename_eio = True
                    raise OSError(_errno.EIO, "simulated post-rename stage parent fsync EIO")
                return orig_stage_fsync(fd)

            os.rename = _track_rename  # type: ignore[assignment]
            _RP._TUF._durable_fsync_fd = _fail_post_rename_parent_fsync
            try:
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "durable directory fsync failed after publishing"):
                    _RP.stage_prior_release_nofollow(big_tree_dir, m3_retry_stage)
                self.assertTrue(saw_stage_rename and injected_post_rename_eio)
                self.assertFalse(m3_retry_stage.exists(), "un-durable post-rename stage must be rolled back")
            finally:
                os.rename = orig_os_rename  # type: ignore[assignment]
                _RP._TUF._durable_fsync_fd = orig_stage_fsync
            # Immediate retry after transient EIO MUST succeed cleanly!
            retry_ok = _RP.stage_prior_release_nofollow(big_tree_dir, m3_retry_stage)
            self.assertEqual(retry_ok["prev_tendcf_rev"], rev1)
            self.assertTrue((m3_retry_stage / "current" / "targets.json").is_file())

            # R5 M4: Direct evaluate_gates_3_to_5 MUST authenticate previous_site_lock_doc's canonical JCS digest!
            base_tr_obj, _ = _RP.load_trust_root_plugin_free(tr_p)
            lock1_doc_obj, _, lock1_sha_val = _RP.load_site_lock_plugin_free(lock1_p)
            lock2_doc_obj, _, lock2_sha_val = _RP.load_site_lock_plugin_free(lock2_p)
            for supplied_prev_sha in (lock1_sha_val, None):
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "previous_site_lock_doc canonical JCS SHA-256"):
                    _RP.evaluate_gates_3_to_5(
                        site_repo=SITE_REPO,
                        approved_head_commit=HEAD_COMMIT,
                        head_tree=site_r2_tree,
                        gate_tools_tendcf_rev=rev1,
                        base_trust_root=base_tr_obj,
                        trusted_tuf_root_bytes=tuf_root_p.read_bytes(),
                        site_lock_doc=lock2_doc_obj,
                        site_lock_sha256=lock2_sha_val,
                        manifest_path=ja_r2 / "job-a-manifest.json",
                        artifacts_dir=ja_r2,
                        previous_release_version=1,
                        previous_release_dir=rel_r1,
                        previous_hwm=ver_r1.next_high_water_mark,
                        plugins_toml_path=pl_p,
                        previous_plugins_toml_path=pl_p,
                        site_root=site_r2_dir,
                        previous_site_root=site_r1_dir,
                        pin_repos={"tendcf": tendcf_repo},
                        previous_site_lock_doc=lock2_doc_obj,  # WRONG doc paired with valid/None digest!
                        previous_site_lock_sha256=supplied_prev_sha,
                        ceremony_marker_path=cm_r2,
                        now=NOW,
                    )

            # R5 L2: Empty host (`targets/.goal.json`) and overlength host (`129` chars) MUST be refused by BOTH stagers!
            for bad_label, bad_goal_tpath in (
                ("empty-host", "targets/.goal.json"),
                ("overlength-host", f"targets/{'a' * 129}.goal.json"),
            ):
                bad_g_store = d / f"r5-l2-{bad_label}-store"
                shutil.copytree(rel_r1, bad_g_store / "current")
                shutil.copy2(hwm_r1, bad_g_store / "hwm.json")
                g_raw = b'{"schema_version":11}'
                g_sha = hashlib.sha256(g_raw).hexdigest()
                (bad_g_store / "current" / bad_goal_tpath).write_bytes(g_raw)
                tdoc_bg = json.loads((bad_g_store / "current" / "targets.json").read_text(encoding="utf-8"))
                tdoc_bg["signed"]["targets"][bad_goal_tpath] = {"length": len(g_raw), "hashes": {"sha256": g_sha}}
                (bad_g_store / "current" / "targets.json").write_bytes(_TUF.jcs_bytes(tdoc_bg))
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "outside canonical TUF grammar"):
                    _RP.stage_prior_release_nofollow(bad_g_store, d / f"r5-l2-{bad_label}-py-out")
                self.assertFalse((d / f"r5-l2-{bad_label}-py-out").exists())
                bg_wf_ws = d / f"r5-l2-{bad_label}-wf-ws"
                bg_wf_ws.mkdir()
                shutil.copytree(bad_g_store, bg_wf_ws / "release-store")
                bg_wf_run = subprocess.run(
                    [sys.executable, "-I", "-S", "-c", wf_stage_code],
                    cwd=bg_wf_ws,
                    env=wf_env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(bg_wf_run.returncode, 0)
                self.assertIn("outside canonical TUF grammar", bg_wf_run.stderr)
                self.assertFalse((bg_wf_ws / "prior-release-stage").exists())

            # --- PR #161 R6 regressions (M1, M2, L1, L2) ---
            # Build a small non-empty one-blob store with two numbered root metadata files for M1, M2, L1, L2!
            r6_store = d / "r6-oneblob-store"
            shutil.copytree(rel_r1, r6_store / "current")
            shutil.copy2(hwm_r1, r6_store / "hwm.json")
            (r6_store / "current" / "1.root.json").write_bytes(b'{"root":1}')
            (r6_store / "current" / "2.root.json").write_bytes(b'{"root":2}')
            r6_blob_bytes = b"r6-small-blob-payload"
            r6_blob_sha = hashlib.sha256(r6_blob_bytes).hexdigest()
            r6_blob_tpath = f"targets/blobs/sha256-{r6_blob_sha}"
            (r6_store / "current" / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
            (r6_store / "current" / r6_blob_tpath).write_bytes(r6_blob_bytes)
            tdoc_r6 = json.loads((r6_store / "current" / "targets.json").read_text(encoding="utf-8"))
            tdoc_r6["signed"]["targets"][r6_blob_tpath] = {"length": len(r6_blob_bytes), "hashes": {"sha256": r6_blob_sha}}
            (r6_store / "current" / "targets.json").write_bytes(_TUF.jcs_bytes(tdoc_r6))

            # R6 L1: Python API rejects max_total_bytes > MAX_PRIOR_STAGE_TOTAL_BYTES and accepts exact ceiling!
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "invalid max_total_bytes"):
                _RP.stage_prior_release_nofollow(
                    r6_store,
                    d / "r6-l1-overcap",
                    max_total_bytes=_RP.MAX_PRIOR_STAGE_TOTAL_BYTES + 1,
                )
            self.assertFalse((d / "r6-l1-overcap").exists())
            r6_max_stage = d / "r6-l1-exactcap"
            _RP.stage_prior_release_nofollow(
                r6_store,
                r6_max_stage,
                max_total_bytes=_RP.MAX_PRIOR_STAGE_TOTAL_BYTES,
            )
            self.assertTrue((r6_max_stage / "current" / r6_blob_tpath).is_file())

            # R6 L2: Non-empty release with 2 numbered roots + targets -> BOTH Python API AND inline workflow
            # snippet MUST accept exact measured total N and refuse N - 1 with a budget-specific error!
            exact_r6_bytes = sum(
                p.stat().st_size for p in r6_max_stage.rglob("*") if p.is_file()
            )
            r6_exact_py = d / "r6-l2-exact-py"
            _RP.stage_prior_release_nofollow(r6_store, r6_exact_py, max_total_bytes=exact_r6_bytes)
            self.assertTrue((r6_exact_py / "current" / r6_blob_tpath).is_file())
            with self.assertRaisesRegex(_RP.ReleasePipelineError, "exceed|budget"):
                _RP.stage_prior_release_nofollow(r6_store, d / "r6-l2-under-py", max_total_bytes=exact_r6_bytes - 1)
            self.assertFalse((d / "r6-l2-under-py").exists())

            wf_exact_code = wf_stage_code.replace(
                "MAX_STAGE_TOTAL_BYTES = 2 * 1024 * 1024 * 1024",
                f"MAX_STAGE_TOTAL_BYTES = {exact_r6_bytes}",
            )
            wf_under_code = wf_stage_code.replace(
                "MAX_STAGE_TOTAL_BYTES = 2 * 1024 * 1024 * 1024",
                f"MAX_STAGE_TOTAL_BYTES = {exact_r6_bytes - 1}",
            )
            self.assertNotEqual(wf_exact_code, wf_stage_code)
            r6_wf_exact_ws = d / "r6-l2-wf-exact"
            r6_wf_exact_ws.mkdir()
            shutil.copytree(r6_store, r6_wf_exact_ws / "release-store")
            r6_wf_exact_run = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_exact_code],
                cwd=r6_wf_exact_ws,
                env=wf_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r6_wf_exact_run.returncode, 0, r6_wf_exact_run.stderr)
            self.assertTrue((r6_wf_exact_ws / "prior-release-stage" / "current" / r6_blob_tpath).is_file())

            r6_wf_under_ws = d / "r6-l2-wf-under"
            r6_wf_under_ws.mkdir()
            shutil.copytree(r6_store, r6_wf_under_ws / "release-store")
            r6_wf_under_run = subprocess.run(
                [sys.executable, "-I", "-S", "-c", wf_under_code],
                cwd=r6_wf_under_ws,
                env=wf_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r6_wf_under_run.returncode, 0)
            self.assertRegex(r6_wf_under_run.stderr, "exceed|budget")
            self.assertNotIn("empty signed.targets", r6_wf_under_run.stderr)
            self.assertFalse((r6_wf_under_ws / "prior-release-stage").exists())

            # R6 M2: Bottom-up directory fsync coverage on EVERY nested directory (current/targets, current/targets/blobs,
            # current, stage root) AND failed nested directory flush prevents publication!
            r6_m2_stage = d / "r6-m2-flush-trace"
            flushed_dir_inodes: set[tuple[int, int]] = set()
            orig_r6_fsync = _RP._TUF._durable_fsync_fd

            def _record_dir_fsync(fd: int) -> None:
                st_fd = os.fstat(fd)
                if (st_fd.st_mode & 0o170000) == 0o040000:
                    flushed_dir_inodes.add((st_fd.st_dev, st_fd.st_ino))
                return orig_r6_fsync(fd)

            _RP._TUF._durable_fsync_fd = _record_dir_fsync
            try:
                _RP.stage_prior_release_nofollow(r6_store, r6_m2_stage)
            finally:
                _RP._TUF._durable_fsync_fd = orig_r6_fsync
            for expected_dir in (
                r6_m2_stage,
                r6_m2_stage / "current",
                r6_m2_stage / "current" / "targets",
                r6_m2_stage / "current" / "targets" / "blobs",
            ):
                st_d = expected_dir.stat()
                self.assertIn(
                    (st_d.st_dev, st_d.st_ino),
                    flushed_dir_inodes,
                    f"nested directory {expected_dir} must be durably flushed before publication (R6 M2)",
                )

            # Inject EIO specifically when flushing nested `blobs` directory -> MUST abort BEFORE publication!
            r6_m2_fail_stage = d / "r6-m2-nested-eio"
            orig_tree_fsync = _RP._durable_fsync_tree_dirs_under_fd

            def _fail_nested_blobs_fsync(dir_fd: int, *, label: str) -> None:
                if label.endswith("/blobs"):
                    raise _RP.ReleasePipelineError(f"REFUSED: durable directory fsync failed for {label}: simulated EIO")
                return orig_tree_fsync(dir_fd, label=label)

            _RP._durable_fsync_tree_dirs_under_fd = _fail_nested_blobs_fsync
            try:
                with self.assertRaisesRegex(_RP.ReleasePipelineError, "durable directory fsync failed.*/blobs"):
                    _RP.stage_prior_release_nofollow(r6_store, r6_m2_fail_stage)
                self.assertFalse(r6_m2_fail_stage.exists())
            finally:
                _RP._durable_fsync_tree_dirs_under_fd = orig_tree_fsync

            # R6 M1: Post-rename parent-flush EIO + concurrent cleanup unlink EIO on staged blob MUST NOT leave
            # a partially dismantled public stage, AND immediate retry MUST succeed cleanly!
            r6_m1_stage = d / "r6-m1-double-eio-stage"
            orig_m1_rename = os.rename
            orig_m1_unlink = os.unlink
            saw_m1_pub = False
            injected_m1_fsync = False
            injected_m1_unlink = False

            def _m1_track_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
                nonlocal saw_m1_pub
                if dst == r6_m1_stage.name:
                    saw_m1_pub = True
                return orig_m1_rename(src, dst, *args, **kwargs)

            def _m1_fail_first_post_pub_fsync(fd: int) -> None:
                nonlocal injected_m1_fsync
                if saw_m1_pub and not injected_m1_fsync:
                    injected_m1_fsync = True
                    raise OSError(_errno.EIO, "simulated post-pub parent fsync EIO")
                return orig_r6_fsync(fd)

            def _m1_fail_blob_unlink(path_arg: Any, *args: Any, **kwargs: Any) -> None:
                nonlocal injected_m1_unlink
                if saw_m1_pub and str(path_arg) == f"sha256-{r6_blob_sha}":
                    injected_m1_unlink = True
                    raise OSError(_errno.EIO, "simulated cleanup unlink EIO on blob")
                return orig_m1_unlink(path_arg, *args, **kwargs)

            os.rename = _m1_track_rename  # type: ignore[assignment]
            os.unlink = _m1_fail_blob_unlink  # type: ignore[assignment]
            _RP._TUF._durable_fsync_fd = _m1_fail_first_post_pub_fsync
            try:
                with self.assertRaises(_RP.ReleasePipelineError) as m1_l1_ctx:
                    _RP.stage_prior_release_nofollow(r6_store, r6_m1_stage)
                m1_l1_msg = str(m1_l1_ctx.exception)
                self.assertIn("durable directory fsync failed after publishing", m1_l1_msg)
                # PR #161 R7 L1: failed private cleanup MUST be reported with residual private path & unlink detail!
                self.assertIn("private cleanup incomplete at ", m1_l1_msg)
                self.assertIn("unlink ", m1_l1_msg)
                self.assertTrue(saw_m1_pub and injected_m1_fsync and injected_m1_unlink)
                # Public name MUST be completely absent (moved back to private sibling BEFORE unlink EIO)!
                self.assertFalse(r6_m1_stage.exists())
                # Residual private sibling MUST be named verbatim in the exception message.
                residual_priv = [p for p in d.iterdir() if p.name.startswith(".prior-stage-")]
                self.assertTrue(residual_priv, "expected residual private stage dir after simulated unlink EIO")
                self.assertTrue(any(str(p) in m1_l1_msg for p in residual_priv), m1_l1_msg)
            finally:
                os.rename = orig_m1_rename  # type: ignore[assignment]
                os.unlink = orig_m1_unlink  # type: ignore[assignment]
                _RP._TUF._durable_fsync_fd = orig_r6_fsync
            # Immediate retry MUST succeed cleanly!
            r6_m1_retry = _RP.stage_prior_release_nofollow(r6_store, r6_m1_stage)
            self.assertEqual(r6_m1_retry["prev_tendcf_rev"], rev1)
            self.assertTrue((r6_m1_stage / "current" / r6_blob_tpath).is_file())

            # PR #161 R7 M1 Probe A: Publication parent fsync EIO + Rollback parent fsync EIO -> MUST NOT unlink ANY
            # file from the private tree before rollback durability is confirmed!
            r7_m1a_parent = d / "r7-m1a-box"
            r7_m1a_parent.mkdir()
            r7_m1a_stage = r7_m1a_parent / "out"
            m1a_pub_seen = False
            m1a_parent_fsync_fails = 0
            m1a_unlinks: list[str] = []

            def _m1a_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
                nonlocal m1a_pub_seen
                if dst == r7_m1a_stage.name:
                    m1a_pub_seen = True
                return orig_m1_rename(src, dst, *args, **kwargs)

            def _m1a_fsync(fd: int) -> None:
                nonlocal m1a_parent_fsync_fails
                if m1a_pub_seen:
                    m1a_parent_fsync_fails += 1
                    raise OSError(_errno.EIO, f"simulated parent fsync EIO #{m1a_parent_fsync_fails}")
                return orig_r6_fsync(fd)

            def _m1a_unlink(path_arg: Any, *args: Any, **kwargs: Any) -> None:
                if m1a_pub_seen:
                    m1a_unlinks.append(str(path_arg))
                return orig_m1_unlink(path_arg, *args, **kwargs)

            os.rename = _m1a_rename  # type: ignore[assignment]
            os.unlink = _m1a_unlink  # type: ignore[assignment]
            _RP._TUF._durable_fsync_fd = _m1a_fsync
            try:
                with self.assertRaises(_RP.ReleasePipelineError) as m1a_ctx:
                    _RP.stage_prior_release_nofollow(r6_store, r7_m1a_stage)
                m1a_msg = str(m1a_ctx.exception)
                self.assertEqual(m1a_parent_fsync_fails, 2)
                self.assertEqual(m1a_unlinks, [], f"ZERO unlinks allowed before confirmed rollback flush: {m1a_unlinks}")
                self.assertFalse(r7_m1a_stage.exists())
                preserved_m1a = [p for p in r7_m1a_parent.iterdir() if p.name.startswith(".prior-stage-")]
                self.assertEqual(len(preserved_m1a), 1)
                self.assertTrue((preserved_m1a[0] / "current" / r6_blob_tpath).is_file())
                self.assertIn("rollback parent fsync failed", m1a_msg)
                self.assertIn("uncertain", m1a_msg)
                self.assertIn(str(preserved_m1a[0]), m1a_msg)
            finally:
                os.rename = orig_m1_rename  # type: ignore[assignment]
                os.unlink = orig_m1_unlink  # type: ignore[assignment]
                _RP._TUF._durable_fsync_fd = orig_r6_fsync

            # PR #161 R7 M1 Probe B: Publication parent fsync EIO + Rename-back EIO -> MUST NOT retry rename-back in
            # outer exception handler and MUST perform ZERO unlinks, preserving complete tree at uncertain public path!
            r7_m1b_parent = d / "r7-m1b-box"
            r7_m1b_parent.mkdir()
            r7_m1b_stage = r7_m1b_parent / "out"
            m1b_rename_calls = 0
            m1b_pub_seen = False
            m1b_unlinks: list[str] = []

            def _m1b_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
                nonlocal m1b_rename_calls, m1b_pub_seen
                if dst == r7_m1b_stage.name or src == r7_m1b_stage.name:
                    m1b_rename_calls += 1
                    if m1b_rename_calls == 1:
                        m1b_pub_seen = True
                        return orig_m1_rename(src, dst, *args, **kwargs)
                    raise OSError(_errno.EIO, f"simulated rename-back EIO #{m1b_rename_calls}")
                return orig_m1_rename(src, dst, *args, **kwargs)

            def _m1b_fsync(fd: int) -> None:
                if m1b_pub_seen:
                    raise OSError(_errno.EIO, "simulated post-pub parent fsync EIO")
                return orig_r6_fsync(fd)

            def _m1b_unlink(path_arg: Any, *args: Any, **kwargs: Any) -> None:
                if m1b_pub_seen:
                    m1b_unlinks.append(str(path_arg))
                return orig_m1_unlink(path_arg, *args, **kwargs)

            os.rename = _m1b_rename  # type: ignore[assignment]
            os.unlink = _m1b_unlink  # type: ignore[assignment]
            _RP._TUF._durable_fsync_fd = _m1b_fsync
            try:
                with self.assertRaises(_RP.ReleasePipelineError) as m1b_ctx:
                    _RP.stage_prior_release_nofollow(r6_store, r7_m1b_stage)
                m1b_msg = str(m1b_ctx.exception)
                # Exactly 2 rename attempts (1 publish + 1 failed rollback); outer handler MUST NOT retry!
                self.assertEqual(m1b_rename_calls, 2)
                self.assertEqual(m1b_unlinks, [], f"ZERO unlinks allowed when rename-back fails: {m1b_unlinks}")
                self.assertTrue((r7_m1b_stage / "current" / r6_blob_tpath).is_file())
                self.assertIn("rename-back failed", m1b_msg)
                self.assertIn("uncertain", m1b_msg)
                self.assertIn(str(r7_m1b_stage), m1b_msg)
            finally:
                os.rename = orig_m1_rename  # type: ignore[assignment]
                os.unlink = orig_m1_unlink  # type: ignore[assignment]
                _RP._TUF._durable_fsync_fd = orig_r6_fsync

            # PR #161 R7 M2: Missing-parent destination `existing/one/two/out` MUST durably flush EVERY newly created
            # ancestor's containing directory (`existing/`, `existing/one/`, and `existing/one/two/`) before returning!
            r7_m2_existing = d / "r7-m2-existing"
            r7_m2_existing.mkdir()
            r7_m2_stage = r7_m2_existing / "one" / "two" / "out"
            m2_flushed_inodes: set[tuple[int, int]] = set()

            def _m2_record_fsync(fd: int) -> None:
                st_fd = os.fstat(fd)
                if (st_fd.st_mode & 0o170000) == 0o040000:
                    m2_flushed_inodes.add((st_fd.st_dev, st_fd.st_ino))
                return orig_r6_fsync(fd)

            _RP._TUF._durable_fsync_fd = _m2_record_fsync
            try:
                _RP.stage_prior_release_nofollow(r6_store, r7_m2_stage)
            finally:
                _RP._TUF._durable_fsync_fd = orig_r6_fsync
            for expected_anc in (
                r7_m2_existing,
                r7_m2_existing / "one",
                r7_m2_existing / "one" / "two",
                r7_m2_stage,
                r7_m2_stage / "current",
                r7_m2_stage / "current" / "targets",
                r7_m2_stage / "current" / "targets" / "blobs",
            ):
                st_anc = expected_anc.stat()
                self.assertIn(
                    (st_anc.st_dev, st_anc.st_ino),
                    m2_flushed_inodes,
                    f"ancestor/stage directory {expected_anc} must be durably flushed (R7 M2)",
                )

            # PR #161 R7 M2 + R8 M1 negative + retry: EIO when flushing newly created ancestor `one/` after
            # `mkdir("two")` MUST fail closed BEFORE publication, remove `two/`, and retry MUST confirm a successful
            # flush of `one/`'s exact inode before returning success!
            r7_m2_fail_existing = d / "r7-m2-fail-existing"
            r7_m2_fail_existing.mkdir()
            r7_m2_fail_one = r7_m2_fail_existing / "one"
            r7_m2_fail_two = r7_m2_fail_one / "two"
            r7_m2_fail_stage = r7_m2_fail_two / "out"
            m2_one_fail_active = True
            m2_retry_ok_inodes: set[tuple[int, int]] = set()

            def _m2_fail_one_ancestor_fsync(fd: int) -> None:
                st_fd = os.fstat(fd)
                if m2_one_fail_active and r7_m2_fail_one.exists():
                    st_one = r7_m2_fail_one.stat()
                    if (st_fd.st_dev, st_fd.st_ino) == (st_one.st_dev, st_one.st_ino):
                        raise OSError(_errno.EIO, "simulated ancestor dir fsync EIO on one/")
                res = orig_r6_fsync(fd)
                if (st_fd.st_mode & 0o170000) == 0o040000:
                    m2_retry_ok_inodes.add((st_fd.st_dev, st_fd.st_ino))
                return res

            _RP._TUF._durable_fsync_fd = _m2_fail_one_ancestor_fsync
            try:
                with self.assertRaisesRegex(
                    _RP.ReleasePipelineError, "durable directory fsync failed after creating ancestor 'two'"
                ):
                    _RP.stage_prior_release_nofollow(r6_store, r7_m2_fail_stage)
                self.assertFalse(r7_m2_fail_two.exists(), "failed ancestor mkdir+flush must rmdir newly created two/")
                self.assertFalse(r7_m2_fail_stage.exists())
                # Clear EIO and retry: MUST record a successful flush of `one/`'s exact inode before success!
                m2_one_fail_active = False
                m2_retry_ok_inodes.clear()
                _RP.stage_prior_release_nofollow(r6_store, r7_m2_fail_stage)
                st_one_after = r7_m2_fail_one.stat()
                self.assertIn(
                    (st_one_after.st_dev, st_one_after.st_ino),
                    m2_retry_ok_inodes,
                    "retry after ancestor flush failure must durably flush one/ before reporting success (R8 M1)",
                )
            finally:
                _RP._TUF._durable_fsync_fd = orig_r6_fsync

            # PR #161 R8 M1 + R9 M1 Subtest 2: Even if rollback `rmdir("two")` ALSO fails leaving `two/` on disk,
            # the first call surfaces the unresolved cleanup, a retry while writable `one/` still fails base fsync
            # with EINVAL, ENOTSUP, or EIO MUST remain unpublished, and a healthy retry MUST durably flush `one/`!
            r8_m1_ret_existing = d / "r8-m1-retained-existing"
            r8_m1_ret_existing.mkdir()
            r8_m1_ret_one = r8_m1_ret_existing / "one"
            r8_m1_ret_two = r8_m1_ret_one / "two"
            r8_m1_ret_stage = r8_m1_ret_two / "out"
            orig_r8_rmdir = os.rmdir
            r8_ret_fail_errno: int | None = _errno.EIO
            r8_ret_rmdir_fail = True
            r8_ret_retry_ok_inodes: set[tuple[int, int]] = set()

            def _r8_fail_one_fsync(fd: int) -> None:
                st_fd = os.fstat(fd)
                if r8_ret_fail_errno is not None and r8_m1_ret_one.exists():
                    st_one = r8_m1_ret_one.stat()
                    if (st_fd.st_dev, st_fd.st_ino) == (st_one.st_dev, st_one.st_ino):
                        raise OSError(r8_ret_fail_errno, f"simulated ancestor base fsync err={r8_ret_fail_errno} on one/")
                res = orig_r6_fsync(fd)
                if (st_fd.st_mode & 0o170000) == 0o040000:
                    r8_ret_retry_ok_inodes.add((st_fd.st_dev, st_fd.st_ino))
                return res

            def _r8_fail_two_rmdir(path_arg: Any, *args: Any, **kwargs: Any) -> None:
                if r8_ret_rmdir_fail and str(path_arg) == "two":
                    raise OSError(_errno.EIO, "simulated rollback rmdir EIO on two/")
                return orig_r8_rmdir(path_arg, *args, **kwargs)

            _RP._TUF._durable_fsync_fd = _r8_fail_one_fsync
            os.rmdir = _r8_fail_two_rmdir  # type: ignore[assignment]
            try:
                with self.assertRaises(_RP.ReleasePipelineError) as r8_ret_ctx:
                    _RP.stage_prior_release_nofollow(r6_store, r8_m1_ret_stage)
                r8_ret_msg = str(r8_ret_ctx.exception)
                self.assertIn("rollback rmdir of newly created ancestor 'two' failed", r8_ret_msg)
                self.assertIn("uncertain", r8_ret_msg)
                self.assertTrue(r8_m1_ret_two.is_dir(), "two/ intentionally retained after simulated rmdir EIO")

                # PR #161 R9 M1: Retries while writable `one/` continues returning EINVAL, ENOTSUP, or EIO on base
                # fsync MUST fail closed and MUST NOT publish `out`!
                r8_ret_rmdir_fail = False
                for persistent_err in (_errno.EINVAL, _errno.ENOTSUP, _errno.EIO):
                    r8_ret_fail_errno = persistent_err
                    with self.assertRaisesRegex(
                        _RP.ReleasePipelineError,
                        "durable directory fsync failed for existing ancestor containing 'two'",
                    ):
                        _RP.stage_prior_release_nofollow(r6_store, r8_m1_ret_stage)
                    self.assertFalse(
                        r8_m1_ret_stage.exists(),
                        f"stage must remain unpublished when writable parent one/ returns errno {persistent_err} (R9 M1)",
                    )

                # Clear EIOs and retry: existing-ancestor flush MUST confirm `one/` before success!
                r8_ret_fail_errno = None
                r8_ret_retry_ok_inodes.clear()
                _RP.stage_prior_release_nofollow(r6_store, r8_m1_ret_stage)
                st_ret_one = r8_m1_ret_one.stat()
                self.assertIn(
                    (st_ret_one.st_dev, st_ret_one.st_ino),
                    r8_ret_retry_ok_inodes,
                    "retry with retained ancestor two/ must still durably flush one/ (R8 M1)",
                )
            finally:
                _RP._TUF._durable_fsync_fd = orig_r6_fsync
                os.rmdir = orig_r8_rmdir  # type: ignore[assignment]

            # PR #161 R8 L1 Subtest A: Pre-publication staging failure + cleanup unlink EIO MUST attach residual path
            # & cleanup cause to the original exception AND surface both on CLI stderr via `main()`.
            r8_l1_box = d / "r8-l1-prepub-box"
            r8_l1_box.mkdir()
            r8_l1_stage = r8_l1_box / "out"
            orig_r8_tree_fsync = _RP._durable_fsync_tree_dirs_under_fd

            def _r8_fail_blobs_tree_fsync(dir_fd: int, *, label: str) -> None:
                if label.endswith("/blobs"):
                    raise _RP.ReleasePipelineError(f"REFUSED: durable directory fsync failed for {label}: simulated EIO")
                return orig_r8_tree_fsync(dir_fd, label=label)

            def _r8_fail_prepub_blob_unlink(path_arg: Any, *args: Any, **kwargs: Any) -> None:
                if str(path_arg) == f"sha256-{r6_blob_sha}":
                    raise OSError(_errno.EIO, "simulated pre-pub cleanup unlink EIO")
                return orig_m1_unlink(path_arg, *args, **kwargs)

            _RP._durable_fsync_tree_dirs_under_fd = _r8_fail_blobs_tree_fsync
            os.unlink = _r8_fail_prepub_blob_unlink  # type: ignore[assignment]
            try:
                with self.assertRaises(_RP.ReleasePipelineError) as l1a_ctx:
                    _RP.stage_prior_release_nofollow(r6_store, r8_l1_stage)
                l1a_msg = str(l1a_ctx.exception)
                l1a_notes = getattr(l1a_ctx.exception, "__notes__", [])
                residual_l1a = [p for p in r8_l1_box.iterdir() if p.name.startswith(".prior-stage-")]
                self.assertEqual(len(residual_l1a), 1)
                self.assertIn("durable directory fsync failed", l1a_msg)
                self.assertIn("private cleanup incomplete at ", l1a_msg)
                self.assertIn(str(residual_l1a[0]), l1a_msg)
                self.assertIn("unlink ", l1a_msg)
                self.assertTrue(any(str(residual_l1a[0]) in n for n in l1a_notes), l1a_notes)

                # Verify CLI `main(["stage-prior-release", ...])` also prints residual path & cause to stderr!
                r8_l1_cli_box = d / "r8-l1-cli-box"
                r8_l1_cli_box.mkdir()
                r8_l1_cli_stage = r8_l1_cli_box / "out"
                buf_err = io.StringIO()
                orig_stderr = sys.stderr
                sys.stderr = buf_err
                try:
                    cli_rc = _RP.main(
                        [
                            "stage-prior-release",
                            "--release-store",
                            str(r6_store),
                            "--output-dir",
                            str(r8_l1_cli_stage),
                        ]
                    )
                finally:
                    sys.stderr = orig_stderr
                self.assertEqual(cli_rc, 1)
                cli_err = buf_err.getvalue()
                residual_cli = [p for p in r8_l1_cli_box.iterdir() if p.name.startswith(".prior-stage-")]
                self.assertEqual(len(residual_cli), 1)
                self.assertIn("durable directory fsync failed", cli_err)
                self.assertIn("private cleanup incomplete at ", cli_err)
                self.assertIn(str(residual_cli[0]), cli_err)
                self.assertIn("unlink ", cli_err)
            finally:
                _RP._durable_fsync_tree_dirs_under_fd = orig_r8_tree_fsync
                os.unlink = orig_m1_unlink  # type: ignore[assignment]

            # PR #161 R8 L1 Subtest B: KeyboardInterrupt during post-publication parent flush + rollback parent-flush
            # EIO MUST preserve KeyboardInterrupt cancellation semantics, perform ZERO unlinks, preserve complete
            # private tree, and attach the rollback failure & residual private path via exception `__notes__`!
            r8_l1_ki_box = d / "r8-l1-ki-box"
            r8_l1_ki_box.mkdir()
            r8_l1_ki_stage = r8_l1_ki_box / "out"
            ki_pub_seen = False
            ki_post_pub_fsyncs = 0
            ki_unlinks: list[str] = []

            def _ki_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
                nonlocal ki_pub_seen
                if dst == r8_l1_ki_stage.name:
                    ki_pub_seen = True
                return orig_m1_rename(src, dst, *args, **kwargs)

            def _ki_fsync(fd: int) -> None:
                nonlocal ki_post_pub_fsyncs
                if ki_pub_seen:
                    ki_post_pub_fsyncs += 1
                    if ki_post_pub_fsyncs == 1:
                        raise KeyboardInterrupt("simulated operator interrupt during publication flush")
                    raise OSError(_errno.EIO, "simulated rollback parent fsync EIO after interrupt")
                return orig_r6_fsync(fd)

            def _ki_unlink(path_arg: Any, *args: Any, **kwargs: Any) -> None:
                if ki_pub_seen:
                    ki_unlinks.append(str(path_arg))
                return orig_m1_unlink(path_arg, *args, **kwargs)

            os.rename = _ki_rename  # type: ignore[assignment]
            os.unlink = _ki_unlink  # type: ignore[assignment]
            _RP._TUF._durable_fsync_fd = _ki_fsync
            try:
                with self.assertRaises(KeyboardInterrupt) as ki_ctx:
                    _RP.stage_prior_release_nofollow(r6_store, r8_l1_ki_stage)
                self.assertEqual(ki_post_pub_fsyncs, 2)
                self.assertEqual(ki_unlinks, [], f"ZERO unlinks allowed on interrupted unconfirmed rollback: {ki_unlinks}")
                self.assertFalse(r8_l1_ki_stage.exists())
                preserved_ki = [p for p in r8_l1_ki_box.iterdir() if p.name.startswith(".prior-stage-")]
                self.assertEqual(len(preserved_ki), 1)
                self.assertTrue((preserved_ki[0] / "current" / r6_blob_tpath).is_file())
                ki_notes = getattr(ki_ctx.exception, "__notes__", [])
                self.assertTrue(
                    any(
                        "rollback parent fsync failed" in n
                        and "uncertain" in n
                        and str(preserved_ki[0]) in n
                        for n in ki_notes
                    ),
                    f"KeyboardInterrupt __notes__ must report rollback EIO & preserved path: {ki_notes}",
                )
            finally:
                os.rename = orig_m1_rename  # type: ignore[assignment]
                os.unlink = orig_m1_unlink  # type: ignore[assignment]
                _RP._TUF._durable_fsync_fd = orig_r6_fsync


if __name__ == "__main__":
    unittest.main()
