"""Comprehensive tests for Schema v11 user-scope compiler authoring, foreign composition, and Job A packaging (frdminc/tendcf#156 PR C)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from tendcf.cli import main as cli_main
from tendcf.compile import CompileError, HostSpec, compile_host
from tendcf.input_cache import cache_input_from_local_git_repo, read_verified_cached_foreign_input
from tendcf.lockfile import load_site_lock
from tendcf.release_job_a import ReleaseJobAError, compile_fleet_job_a
from tendcf.sitemodel import Schemas, SiteModel, load_document, validate_site_model
from tendcf.user_scope import (
    HostUser,
    UserScopeError,
    UserScopeSource,
    build_deterministic_artifact_tree_tar,
    parse_user_home_flag,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO_ROOT / "schema"

HOST_KEY_MAC = "ed25519:" + "11" * 32
HOST_KEY_CANARY = "ed25519:" + "22" * 32
HOST_KEY_LINUX = "ed25519:" + "33" * 32
OWNER_KEY = "ed25519:" + "aa" * 32
POLICY_SHA = "sha256:" + "bb" * 32
AGENT_SHA = "sha256:" + "cc" * 32


def _load_tool_module(name: str, filename: str) -> Any:
    path = REPO_ROOT / "tools" / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _device_trust(supervisor: str = "launchd") -> dict[str, Any]:
    return {
        "coverage": "comprehensive",
        "entries": {
            "policy-tree": {"tree": {"state": "present", "sha256": POLICY_SHA}},
            "trust-policy": {
                "consent": {
                    "state": "present",
                    "tier": "operator",
                    "local_yes_required": False,
                }
            },
            "agent": {
                "tendcf-agent": {
                    "state": "present",
                    "version": "2026-12-03.1",
                    "sha256": AGENT_SHA,
                }
            },
            "advisor-key": {
                OWNER_KEY: {"state": "present", "role": "owner"},
            },
            "supervisor": {
                "host": {"state": "present", "name": supervisor},
            },
        },
    }


def _write_minimal_base_site(site_dir: Path) -> None:
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "services.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 4
            domains:
              macos-launchd:
                description: Launchd services
            bundles:
              base:
                description: Base bundle
                domain: macos-launchd
            services: []
            """
        ),
        encoding="utf-8",
    )
    (site_dir / "roles.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            roles:
              workstation:
                description: Primary macOS workstation
                main: bigmac
                backups: [canary-mac]
                peers: [observer-mac]
            """
        ),
        encoding="utf-8",
    )
    (site_dir / "launchd-writers.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 2
            domain:
              description: Launchd writers
            writers:
              - prefix: com.tendcf.example.*
                writer: cfengine
            """
        ),
        encoding="utf-8",
    )


def _load_model(site_dir: Path, *, with_user_scope: bool = True) -> SiteModel:
    us_path = site_dir / "user-scope.yml"
    us_doc = load_document(us_path, tendcf_root=REPO_ROOT) if (with_user_scope and us_path.exists()) else None
    return SiteModel(
        services=load_document(site_dir / "services.yml", tendcf_root=REPO_ROOT),
        roles=load_document(site_dir / "roles.yml", tendcf_root=REPO_ROOT),
        launchd_writers=load_document(site_dir / "launchd-writers.yml", tendcf_root=REPO_ROOT),
        user_scope=us_doc,
        user_scope_root=site_dir if us_doc is not None else None,
    )


def _init_git_repo(repo_dir: Path) -> tuple[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo_dir.parent),
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, env=env, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, env=env, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "init"], check=True, env=env, capture_output=True)
    rev = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, env=env, capture_output=True, text=True).stdout.strip()
    tree = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD^{tree}"], check=True, env=env, capture_output=True, text=True).stdout.strip()
    return rev, tree


def test_portable_multi_host_user_scope_and_ustar_stage4_parity(tmp_path: Path) -> None:
    """Same user-scope.yml compiles cleanly for bigmac and canary-mac, passing v11_contract, v11_device_stage4 USTAR prescan, and projector."""
    site = tmp_path / "site"
    _write_minimal_base_site(site)

    # Create blobs (regular + 0-byte) and an artifact-tree directory.
    (site / "blobs").mkdir()
    helper_bytes = b"#!/bin/sh\nexec echo ok\n"
    (site / "blobs" / "mcp-lazy").write_bytes(helper_bytes)
    (site / "blobs" / "empty.txt").write_bytes(b"")

    tree_root = site / "trees" / "ade-skills"
    (tree_root / "skills" / "steps").mkdir(parents=True)
    (tree_root / "skills" / "steps" / "SKILL.md").write_text("# steps skill\n", encoding="utf-8")
    (tree_root / "bin").mkdir()
    bin_script = tree_root / "bin" / "tool"
    bin_script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    bin_script.chmod(0o755)

    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: User-scope files and skills
            bundles:
              ade-capsule:
                description: ADE State-1 capsule
                domain: user-files
            artifact_trees:
              - name: ade-skills
                domain: user-files
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                source_dir: trees/ade-skills
            files:
              - state: present
                domain: user-files
                bundle: ade-capsule
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                user: primary
                home_path: .local/libexec/ade/mcp-lazy
                mode: "0755"
                source: blobs/mcp-lazy
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: ade-capsule
                platforms: [macos]
                role: workstation
                user: primary
                home_path: .config/ade/empty.txt
                mode: "0644"
                source: blobs/empty.txt
                conflict_policy: backup
              - state: absent
                domain: user-files
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                user: primary
                home_path: .local/libexec/ade/retired
            symlinks:
              - state: present
                domain: user-files
                bundle: ade-capsule
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                user: primary
                home_path: .claude/skills/steps
                target:
                  tree: ade-skills
                  relpath: skills/steps
                conflict_policy: refuse
              - state: absent
                domain: user-files
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                user: primary
                home_path: .claude/skills/legacy-link
            link_writers:
              - domain: user-files
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                user: primary
                home_path: .claude/skills/paseo*
                writer: paseo
            """
        ),
        encoding="utf-8",
    )

    schemas = Schemas(SCHEMA_DIR)
    model = _load_model(site)
    assert validate_site_model(model, schemas) == []

    v11_contract = _load_tool_module("_test_v11_contract_prc", "v11_contract.py")
    v11_stage4 = _load_tool_module("_test_v11_stage4_prc", "v11_device_stage4.py")
    projector = _load_tool_module("_test_projector_prc", "projector.py")

    # Compile for bigmac (/Users/djbclark) AND canary-mac (/Users/admin).
    res_bigmac = compile_host(
        model,
        HostSpec(
            name="bigmac",
            platform="macos",
            supervisor="launchd",
            key=HOST_KEY_MAC,
            device_trust=_device_trust("launchd"),
            users={"primary": HostUser("djbclark", "staff", "/Users/djbclark")},
        ),
        schemas=schemas,
        tendcf_root=REPO_ROOT,
    )
    res_canary = compile_host(
        model,
        HostSpec(
            name="canary-mac",
            platform="macos",
            supervisor="launchd",
            key=HOST_KEY_CANARY,
            device_trust=_device_trust("launchd"),
            users={"primary": HostUser("admin", "staff", "/Users/admin")},
        ),
        schemas=schemas,
        tendcf_root=REPO_ROOT,
    )

    # Verify bigmac got the role-bound empty.txt while canary-mac (backup of workstation) got a diagnostic note.
    bm_entries = res_bigmac.goal_file["domains"]["user-files"]["entries"]
    cn_entries = res_canary.goal_file["domains"]["user-files"]["entries"]
    assert "/Users/djbclark/.local/libexec/ade/mcp-lazy" in bm_entries["file"]
    assert "/Users/djbclark/.config/ade/empty.txt" in bm_entries["file"]
    assert bm_entries["file"]["/Users/djbclark/.config/ade/empty.txt"]["content"]["blob"]["size_bytes"] == 0
    assert "/Users/admin/.local/libexec/ade/mcp-lazy" in cn_entries["file"]
    assert "/Users/admin/.config/ade/empty.txt" not in cn_entries["file"]
    assert any("backup/peer" in d for d in res_canary.diagnostics)
    assert cn_entries["file"]["/Users/admin/.local/libexec/ade/retired"] == {"state": "absent"}
    assert cn_entries["symlink"]["/Users/admin/.claude/skills/legacy-link"] == {"state": "absent"}
    assert cn_entries["link-writer"]["/Users/admin/.claude/skills/paseo*"] == {
        "state": "present",
        "writer": "paseo",
    }

    # Both hosts produce bit-for-bit identical artifact-tree USTAR tar bytes!
    assert len(res_bigmac.trees) == 1
    assert res_bigmac.trees == res_canary.trees
    (tree_rel, tree_bytes), = res_bigmac.trees.items()
    tree_entry = bm_entries["artifact-tree"]["ade-skills"]
    assert tree_rel == f"targets/trees/sha256-{tree_entry['sha256'].split(':', 1)[1]}.tar"

    # Cross-check against tools/v11_contract.py AND tools/v11_device_stage4.py raw USTAR prescan AND projector.py!
    for res in (res_bigmac, res_canary):
        assert v11_contract.validate_v11_goal_structure(res.goal_file) == []
        manifest, _ = v11_stage4._validate_tree_archive_stream(
            tree_bytes,
            expected_sha256=tree_entry["sha256"],
            expected_file_count=tree_entry["file_count"],
            expected_total_bytes=tree_entry["total_bytes"],
            required_relpaths=("skills/steps", "skills/steps/SKILL.md", "bin/tool"),
        )
        assert manifest.file_entries["bin/tool"][0] == 0o555 or (manifest.file_entries["bin/tool"][0] & 0o111)
        staged_blobs = {
            f"sha256:{rel.split('sha256-', 1)[1]}": f"/var/lib/tendcf/blobs/sha256-{rel.split('sha256-', 1)[1]}"
            for rel in res.blobs
        }
        staged_trees = {
            tree_entry["sha256"]: f"/var/lib/tendcf/generations/sha256-{tree_entry['sha256'].split(':', 1)[1]}"
        }
        projected = json.loads(
            projector.project(
                res.goal_file,
                staged_root="/var/lib/tendcf",
                staged_blobs=staged_blobs,
                staged_trees=staged_trees,
            )
        )
        assert "tendcf_file" in projected["vars"]
        assert "tendcf_symlink" in projected["vars"]
        assert "tendcf_link_writer" not in projected["vars"]


def test_darwin_first_refusal_and_conflict_proofs(tmp_path: Path) -> None:
    """Refuse non-macos/non-launchd hosts, platform mismatches, Darwin casefold collisions, nested paths, link-writer overlaps, bad relpaths, orphan trees, dev_path in comprehensive, and unsafe sources."""
    schemas = Schemas(SCHEMA_DIR)

    # 1. Non-macos/systemd host with selected user-scope entry -> refused fail-closed.
    site = tmp_path / "s1"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "a").write_bytes(b"hello")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: User files
            bundles:
              b1:
                description: B1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [linux]
                hosts: [linuxbox]
                path: /home/alice/.config/a
                owner: alice
                group: alice
                mode: "0644"
                source: blobs/a
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="darwin-first"):
        compile_host(
            _load_model(site),
            HostSpec("linuxbox", "linux", "systemd", HOST_KEY_LINUX, _device_trust("systemd")),
            schemas=schemas,
            tendcf_root=REPO_ROOT,
        )

    # 2. Platform mismatch when hosts: names mac host but platforms: [linux].
    with pytest.raises(CompileError, match="platforms"):
        compile_host(
            _load_model(site),
            HostSpec("linuxbox", "macos", "launchd", HOST_KEY_MAC, _device_trust("launchd")),
            schemas=schemas,
            tendcf_root=REPO_ROOT,
        )

    # 3. Conflict proofs: casefold collision, ancestor overlap, link-writer collision, dev_path in comprehensive, orphan tree, missing relpath.
    site2 = tmp_path / "s2"
    _write_minimal_base_site(site2)
    (site2 / "blobs").mkdir()
    (site2 / "blobs" / "f1").write_bytes(b"one")
    (site2 / "trees" / "t1").mkdir(parents=True)
    (site2 / "trees" / "t1" / "ok.txt").write_bytes(b"ok")
    (site2 / "trees" / "t2").mkdir(parents=True)
    (site2 / "trees" / "t2" / "unused.txt").write_bytes(b"unused")
    (site2 / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: User files
            bundles:
              b1:
                description: B1
                domain: user-files
            artifact_trees:
              - name: t1
                domain: user-files
                platforms: [macos]
                hosts: [mac]
                source_dir: trees/t1
              - name: t2
                domain: user-files
                platforms: [macos]
                hosts: [mac]
                source_dir: trees/t2
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/paseo-screen
                mode: "0644"
                source: blobs/f1
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .CLAUDE/Skills/Paseo-Screen
                mode: "0644"
                source: blobs/f1
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/paseo-screen/nested
                mode: "0644"
                source: blobs/f1
                conflict_policy: refuse
            symlinks:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/bad-rel
                target:
                  tree: t1
                  relpath: does/not/exist
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/dev-in-comp
                target:
                  dev_path: /Users/admin/src/dev
                conflict_policy: refuse
            link_writers:
              - domain: user-files
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/paseo*
                writer: paseo
              - domain: user-files
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/paseo-extra
                writer: third-party
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(CompileError) as exc_info:
        compile_host(
            _load_model(site2),
            HostSpec(
                "mac",
                "macos",
                "launchd",
                HOST_KEY_MAC,
                _device_trust("launchd"),
                users={"primary": HostUser("admin", "staff", "/Users/admin")},
            ),
            schemas=schemas,
            tendcf_root=REPO_ROOT,
        )
    joined = "\n".join(exc_info.value.findings)
    assert "conflicting user-scope destination" in joined
    assert "nested managed destination conflict" in joined
    assert "overlapping link-writer claims" in joined
    assert "link-writer collision" in joined
    assert "does not exist inside artifact_tree 't1'" in joined
    assert "forbids" in joined or "comprehensive domain" in joined
    assert "not referenced by any same-domain symlink" in joined

    # 4. Symlink inside source_dir and case-colliding members inside source_dir refused.
    bad_tree = tmp_path / "bad_tree"
    bad_tree.mkdir()
    (bad_tree / "good.txt").write_bytes(b"ok")
    (bad_tree / "link").symlink_to("good.txt")
    with pytest.raises(UserScopeError, match="symlink"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="test", root_dir=tmp_path),
            "bad_tree",
            label="test-tree",
        )

    # Memory source with case-colliding files (works identically on case-insensitive APFS!).
    with pytest.raises(UserScopeError, match="collides"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(
                label="mem",
                memory_files={
                    "t/Foo.txt": (0o644, b"a"),
                    "t/foo.txt": (0o644, b"b"),
                },
            ),
            "t",
            label="mem-tree",
        )


def test_foreign_pinned_and_override_user_scope_composition(tmp_path: Path) -> None:
    """Pinned foreign input with user-scope.yml ONLY (zero services.yml) composes cleanly via offline input_cache with zero TOCTOU, and dev --override-input marks build TAINTED."""
    schemas = Schemas(SCHEMA_DIR)

    # Create foreign Git repository `djbclark-ade` holding ONLY user-scope.yml + skills tree + blob!
    foreign_repo = tmp_path / "djbclark-ade"
    (foreign_repo / "trees" / "ade" / "skills" / "steps").mkdir(parents=True)
    (foreign_repo / "trees" / "ade" / "skills" / "steps" / "SKILL.md").write_text("# steps\n", encoding="utf-8")
    (foreign_repo / "blobs").mkdir()
    (foreign_repo / "blobs" / "helper").write_bytes(b"#!/bin/sh\necho helper\n")
    (foreign_repo / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              ade-capsule:
                description: Foreign placeholder (private site owns real coverage)
            bundles:
              capsule:
                description: ADE capsule bundle
                domain: ade-capsule
            artifact_trees:
              - name: ade-tree
                domain: ade-capsule
                platforms: [macos]
                role: workstation
                source_dir: trees/ade
            files:
              - state: present
                domain: ade-capsule
                bundle: capsule
                platforms: [macos]
                role: workstation
                user: primary
                home_path: .local/libexec/ade/helper
                mode: "0755"
                source: blobs/helper
                conflict_policy: refuse
            symlinks:
              - state: present
                domain: ade-capsule
                bundle: capsule
                platforms: [macos]
                role: workstation
                user: primary
                home_path: .claude/skills/steps
                target:
                  tree: ade-tree
                  relpath: skills/steps
                conflict_policy: refuse
            link_writers:
              - domain: ade-capsule
                platforms: [macos]
                role: workstation
                user: primary
                home_path: .claude/skills/paseo*
                writer: paseo
            """
        ),
        encoding="utf-8",
    )
    rev, tree = _init_git_repo(foreign_repo)

    # Private site declares domain coverage for `ade-capsule` in its own user-scope.yml.
    site = tmp_path / "site-private"
    _write_minimal_base_site(site)
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              ade-capsule:
                description: Private site opts into comprehensive ADE user-scope capsule
            bundles:
              site-local:
                description: Site local bundle
                domain: ade-capsule
            """
        ),
        encoding="utf-8",
    )
    site_lock_path = site / "site.lock"
    site_lock_doc = {
        "schema_version": 1,
        "inputs": {
            "tendcf": {
                "type": "git",
                "url": "https://github.com/frdminc/tendcf.git",
                "ref": "refs/heads/master",
                "rev": "a" * 40,
                "tree": "b" * 40,
            },
            "djbclark-ade": {
                "type": "git",
                "url": "https://github.com/djbclark/djbclark-ade.git",
                "ref": "refs/heads/main",
                "rev": rev,
                "tree": tree,
                "namespace": "ade",
            },
        },
    }
    site_lock_path.write_text(json.dumps(site_lock_doc, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    site_lock = load_site_lock(site_lock_path, schemas=schemas)

    # Stage into offline input cache and verify with read_verified_cached_foreign_input.
    cache_dir = tmp_path / "input-cache"
    cache_dir.mkdir(mode=0o700)
    cache_input_from_local_git_repo(
        input_cache_dir=cache_dir,
        locked=site_lock.foreign_by_namespace["ade"],
        repo_path=foreign_repo,
        site_root=site,
    )
    verified = read_verified_cached_foreign_input(cache_dir, site_lock.foreign_by_namespace["ade"])
    assert verified.services_path is None
    assert verified.user_scope_path is not None
    assert "blobs/helper" in verified.tree_files

    host = HostSpec(
        name="bigmac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY_MAC,
        device_trust=_device_trust("launchd"),
        users={"primary": HostUser("djbclark", "staff", "/Users/djbclark")},
    )
    res_pinned = compile_host(
        _load_model(site),
        host,
        schemas=schemas,
        tendcf_root=REPO_ROOT,
        site_lock=site_lock,
        input_cache=cache_dir,
        nofollow_input_cache=True,
    )
    res_pinned.assert_releasable()
    dom_entries = res_pinned.goal_file["domains"]["ade-capsule"]["entries"]
    assert "ade--ade-tree" in dom_entries["artifact-tree"]
    assert dom_entries["file"]["/Users/djbclark/.local/libexec/ade/helper"]["bundle"] == "ade--capsule"
    assert dom_entries["symlink"]["/Users/djbclark/.claude/skills/steps"]["target"] == {
        "tree": "ade--ade-tree",
        "relpath": "skills/steps",
    }
    assert len(res_pinned.blobs) == 1
    assert len(res_pinned.trees) == 1

    # Private site WITHOUT `ade-capsule` domain declared -> foreign input CANNOT unilaterally create/escalate domain!
    site_no_us = tmp_path / "site-no-us"
    _write_minimal_base_site(site_no_us)
    with pytest.raises(CompileError, match="undeclared user-scope domain 'ade-capsule'"):
        compile_host(
            _load_model(site_no_us, with_user_scope=False),
            host,
            schemas=schemas,
            tendcf_root=REPO_ROOT,
            site_lock=site_lock,
            input_cache=cache_dir,
            nofollow_input_cache=True,
        )

    # Dev --override-input composes the foreign user-scope.yml and marks build TAINTED!
    res_ov = compile_host(
        _load_model(site),
        host,
        schemas=schemas,
        overrides={"ade": foreign_repo},
        tendcf_root=REPO_ROOT,
        site_lock=site_lock,
    )
    assert res_ov.tainted is True
    assert res_ov.goal_file == res_pinned.goal_file


def test_cli_and_job_a_compile_fleet_end_to_end_with_dedup_artifacts(tmp_path: Path) -> None:
    """CLI `--user-home` + `--emit-artifacts` and Job A `compile_fleet_job_a` package deduplicated blobs/trees conforming to job-a-manifest.schema.json."""
    schemas = Schemas(SCHEMA_DIR)
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "tool.sh").write_bytes(b"#!/bin/sh\necho v11\n")
    (site / "trees" / "pack" / "skills" / "a").mkdir(parents=True)
    (site / "trees" / "pack" / "skills" / "a" / "SKILL.md").write_text("# skill a\n", encoding="utf-8")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: Shared user-scope capsule
            bundles:
              pack:
                description: Pack bundle
                domain: user-files
            artifact_trees:
              - name: pack-tree
                domain: user-files
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                source_dir: trees/pack
            files:
              - state: present
                domain: user-files
                bundle: pack
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                user: primary
                home_path: .local/bin/tool.sh
                mode: "0755"
                source: blobs/tool.sh
                conflict_policy: refuse
            symlinks:
              - state: present
                domain: user-files
                bundle: pack
                platforms: [macos]
                hosts: [bigmac, canary-mac]
                user: primary
                home_path: .claude/skills/a
                target:
                  tree: pack-tree
                  relpath: skills/a
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    trust_path = site / "trust-launchd.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")

    # 1. Test CLI `tendcf compile --user-home ... --emit-artifacts ... -o ...`
    cli_goal = tmp_path / "cli-out" / "bigmac.goal.json"
    cli_goal.parent.mkdir()
    cli_art = tmp_path / "cli-artifacts"
    rc = cli_main(
        [
            "compile",
            "--host", "bigmac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site),
            "--user-home", "primary=djbclark:staff:/Users/djbclark",
            "--emit-artifacts", str(cli_art),
            "-o", str(cli_goal),
        ]
    )
    assert rc == 0
    goal_doc = json.loads(cli_goal.read_bytes())
    blob_sha = goal_doc["domains"]["user-files"]["entries"]["file"]["/Users/djbclark/.local/bin/tool.sh"]["content"]["blob"]["sha256"].split(":", 1)[1]
    tree_sha = goal_doc["domains"]["user-files"]["entries"]["artifact-tree"]["pack-tree"]["sha256"].split(":", 1)[1]
    assert (cli_art / "targets" / "blobs" / f"sha256-{blob_sha}").read_bytes() == b"#!/bin/sh\necho v11\n"
    assert (cli_art / "targets" / "trees" / f"sha256-{tree_sha}.tar").is_file()

    # 2. Test Job A `compile_fleet_job_a` across 2 macOS hosts sharing the same blob & tree!
    site_lock_path = site / "site.lock"
    site_lock_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {
                        "type": "git",
                        "url": "https://github.com/frdminc/tendcf.git",
                        "ref": "refs/heads/master",
                        "rev": "a" * 40,
                        "tree": "b" * 40,
                    }
                },
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    fleet_path = tmp_path / "fleet.yml"
    fleet_path.write_text(
        textwrap.dedent(
            f"""\
            hosts:
              - host: bigmac
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_MAC}"
                device_trust: trust-launchd.json
                users:
                  primary:
                    owner: djbclark
                    group: staff
                    home: /Users/djbclark
              - host: canary-mac
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_CANARY}"
                device_trust: trust-launchd.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
            """
        ),
        encoding="utf-8",
    )
    job_a_out = tmp_path / "job-a-out"
    manifest = compile_fleet_job_a(
        site_dir=site,
        fleet_manifest_path=fleet_path,
        site_lock_path=site_lock_path,
        output_dir=job_a_out,
        site_repo="https://github.com/example/site-private",
        head_commit="c" * 40,
        head_tree="d" * 40,
        job_a_run_id="run-156-prc-1",
    )
    # Must validate against live Schema v11 job-a-manifest.schema.json!
    assert schemas.errors("job-a-manifest.schema.json", manifest) == []
    blob_target = f"targets/blobs/sha256-{blob_sha}"
    tree_target = f"targets/trees/sha256-{tree_sha}.tar"
    assert set(manifest["artifacts"].keys()) == {
        "targets/bigmac.goal.json",
        "targets/canary-mac.goal.json",
        "targets/policy-tree.tar",
        blob_target,
        tree_target,
    }
    assert (job_a_out / blob_target).read_bytes() == b"#!/bin/sh\necho v11\n"
    assert hashlib.sha256((job_a_out / tree_target).read_bytes()).hexdigest() == tree_sha


def test_parse_user_home_flag_rejects_malformed() -> None:
    slot, hu = parse_user_home_flag("djbclark:staff:/Users/djbclark")
    assert slot == "djbclark" and hu == HostUser("djbclark", "staff", "/Users/djbclark")
    slot2, hu2 = parse_user_home_flag("primary=admin:staff:/Users/admin")
    assert slot2 == "primary" and hu2 == HostUser("admin", "staff", "/Users/admin")
    with pytest.raises(UserScopeError):
        parse_user_home_flag("primary=admin:staff:~/admin")
    with pytest.raises(UserScopeError):
        parse_user_home_flag("primary=admin:staff:/Volumes/Disk/admin")
