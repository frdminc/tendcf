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
    MAX_RELEASE_V11_TOTAL_BYTES,
    MAX_TREE_MEMBERS,
    MAX_TREE_PATH_COMPONENTS,
    HostUser,
    PinnedOutputDir,
    ReleaseV11Budget,
    UserScopeError,
    UserScopeSource,
    build_deterministic_artifact_tree_tar,
    compile_user_scope,
    link_writer_conflicts_with_managed_path,
    link_writers_conflict,
    parse_user_home_flag,
    validate_canonical_abs_path,
    validate_link_writer_key,
    validate_rel_path,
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


def test_r2_h1_foreign_tree_origin_collision_and_domain_scoping(tmp_path: Path) -> None:
    """H1: cross-origin (domain, tree_name) collision refused before host selection, domain-scoped lookup, and runtime origin guard."""
    schemas = Schemas(SCHEMA_DIR)

    # Foreign `ade` declares tree `t` on `mac-a` and symlink referencing `t` on `mac-b`.
    foreign_repo = tmp_path / "foreign-ade"
    (foreign_repo / "trees" / "ft").mkdir(parents=True)
    (foreign_repo / "trees" / "ft" / "item.txt").write_text("from-foreign\n", encoding="utf-8")
    (foreign_repo / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: Foreign placeholder
            bundles:
              fb:
                description: Foreign bundle
                domain: user-files
            artifact_trees:
              - name: t
                domain: user-files
                platforms: [macos]
                hosts: [mac-a]
                source_dir: trees/ft
            symlinks:
              - state: present
                domain: user-files
                bundle: fb
                platforms: [macos]
                hosts: [mac-b]
                user: primary
                home_path: .claude/skills/from-foreign
                target:
                  tree: t
                  relpath: item.txt
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )

    # Private site declares a tree named `ade--t` on `mac-b` (same rendered name as foreign `ade` + `t`!).
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "trees" / "pt").mkdir(parents=True)
    (site / "trees" / "pt" / "item.txt").write_text("from-private\n", encoding="utf-8")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: Private user-files
            bundles:
              pb:
                description: Private bundle
                domain: user-files
            artifact_trees:
              - name: ade--t
                domain: user-files
                platforms: [macos]
                hosts: [mac-b]
                source_dir: trees/pt
            symlinks:
              - state: present
                domain: user-files
                bundle: pb
                platforms: [macos]
                hosts: [mac-b]
                user: primary
                home_path: .claude/skills/from-private
                target:
                  tree: ade--t
                  relpath: item.txt
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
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
                    },
                    "ade-in": {
                        "type": "git",
                        "url": "https://github.com/example/ade.git",
                        "ref": "refs/heads/main",
                        "rev": "c" * 40,
                        "tree": "d" * 40,
                        "namespace": "ade",
                    },
                },
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    site_lock = load_site_lock(site_lock_path, schemas=schemas)
    host_b = HostSpec(
        "mac-b",
        "macos",
        "launchd",
        HOST_KEY_MAC,
        _device_trust("launchd"),
        users={"primary": HostUser("admin", "staff", "/Users/admin")},
    )
    with pytest.raises(CompileError, match="collides with existing artifact_tree"):
        compile_host(
            _load_model(site),
            host_b,
            schemas=schemas,
            overrides={"ade": foreign_repo},
            tendcf_root=REPO_ROOT,
            site_lock=site_lock,
        )

    # Cross-domain foreign tree reference (tree in dom-a, symlink in dom-b) refused during composition.
    foreign_xdom = tmp_path / "foreign-xdom"
    (foreign_xdom / "trees" / "ft").mkdir(parents=True)
    (foreign_xdom / "trees" / "ft" / "item.txt").write_text("x\n", encoding="utf-8")
    (foreign_xdom / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              dom-a:
                description: Dom A
              dom-b:
                description: Dom B
            bundles:
              b-b:
                description: Bundle B
                domain: dom-b
            artifact_trees:
              - name: shared-t
                domain: dom-a
                platforms: [macos]
                hosts: [mac-b]
                source_dir: trees/ft
            symlinks:
              - state: present
                domain: dom-b
                bundle: b-b
                platforms: [macos]
                hosts: [mac-b]
                user: primary
                home_path: .claude/skills/xdom
                target:
                  tree: shared-t
                  relpath: item.txt
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    site_xdom = tmp_path / "site-xdom"
    _write_minimal_base_site(site_xdom)
    (site_xdom / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              dom-a:
                description: Dom A
              dom-b:
                description: Dom B
            bundles: {}
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="in domain 'dom-b'"):
        compile_host(
            _load_model(site_xdom),
            host_b,
            schemas=schemas,
            overrides={"ade": foreign_xdom},
            tendcf_root=REPO_ROOT,
            site_lock=site_lock,
        )

    # Direct runtime origin defense-in-depth inside compile_user_scope.
    model_p = _load_model(site)
    assert model_p.user_scope is not None
    tree_rec = model_p.user_scope.data["artifact_trees"][0]
    sym_rec = model_p.user_scope.data["symlinks"][0]
    _, errs = compile_user_scope(
        user_scope_doc=model_p.user_scope,
        roles_doc=model_p.roles,
        host_name="mac-b",
        host_platform="macos",
        host_supervisor="launchd",
        host_users={"primary": HostUser("admin", "staff", "/Users/admin")},
        default_source=UserScopeSource(label="private", root_dir=site),
        entry_origins={id(tree_rec): "private", id(sym_rec): "foreign:ade"},
    )
    assert any("different origin" in e for e in errs)


def test_r2_h2_override_and_explicit_user_scope_keep_pinned_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """H2: override & explicit `--user-scope` keep pinned dir_fds across content reads; symlinked roots/files refused."""
    import tendcf.cli as cli_mod
    import tendcf.compile as compile_mod

    schemas = Schemas(SCHEMA_DIR)

    # 1. Override directory renamed & swapped with decoy between read_foreign_inputs and compile_user_scope!
    ov_dir = tmp_path / "ov-live"
    ov_moved = tmp_path / "ov-moved"
    (ov_dir / "blobs").mkdir(parents=True)
    (ov_dir / "blobs" / "b").write_bytes(b"ORIGINAL-OVERRIDE-BYTES")
    (ov_dir / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: placeholder
            bundles:
              fb:
                description: Foreign bundle
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: fb
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .config/b
                mode: "0644"
                source: blobs/b
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "user-scope.yml").write_text(
        "contract_version: 1\ndomains:\n  user-files:\n    description: priv\nbundles: {}\n",
        encoding="utf-8",
    )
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
                    },
                    "ade-in": {
                        "type": "git",
                        "url": "https://github.com/example/ade.git",
                        "ref": "refs/heads/main",
                        "rev": "c" * 40,
                        "tree": "d" * 40,
                        "namespace": "ade",
                    },
                },
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    site_lock = load_site_lock(site_lock_path, schemas=schemas)

    real_compile_us = compile_mod.compile_user_scope
    swapped_ov = False

    def _swap_then_compile_us(*args: Any, **kwargs: Any) -> Any:
        nonlocal swapped_ov
        if not swapped_ov:
            swapped_ov = True
            ov_dir.rename(ov_moved)
            (ov_dir / "blobs").mkdir(parents=True)
            (ov_dir / "blobs" / "b").write_bytes(b"DECOY-ATTACKER-BYTES")
        return real_compile_us(*args, **kwargs)

    monkeypatch.setattr(compile_mod, "compile_user_scope", _swap_then_compile_us)
    res_ov = compile_host(
        _load_model(site),
        HostSpec(
            "mac",
            "macos",
            "launchd",
            HOST_KEY_MAC,
            _device_trust("launchd"),
            users={"primary": HostUser("admin", "staff", "/Users/admin")},
        ),
        schemas=schemas,
        overrides={"ade": ov_dir},
        tendcf_root=REPO_ROOT,
        site_lock=site_lock,
    )
    assert swapped_ov is True
    assert list(res_ov.blobs.values()) == [b"ORIGINAL-OVERRIDE-BYTES"]
    monkeypatch.setattr(compile_mod, "compile_user_scope", real_compile_us)

    # 2. Explicit `--user-scope`: symlinked file refused AND directory swap before compile_host still reads original!
    site_exp = tmp_path / "site-exp"
    _write_minimal_base_site(site_exp)
    trust_path = site_exp / "trust.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")

    exp_dir = tmp_path / "explicit-us"
    exp_moved = tmp_path / "explicit-us-moved"
    (exp_dir / "blobs").mkdir(parents=True)
    (exp_dir / "blobs" / "e").write_bytes(b"ORIGINAL-EXPLICIT-BYTES")
    exp_us = exp_dir / "custom-user-scope.yml"
    exp_us.write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: explicit
            bundles:
              eb:
                description: eb
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: eb
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .config/e
                mode: "0644"
                source: blobs/e
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    sym_us = tmp_path / "symlink-us.yml"
    sym_us.symlink_to(exp_us)
    rc_sym = cli_main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site_exp),
            "--user-scope", str(sym_us),
            "--user-home", "primary=admin:staff:/Users/admin",
        ]
    )
    assert rc_sym == 2

    real_cli_compile_host = cli_mod.compile_host
    swapped_exp = False

    def _swap_exp_then_compile_host(*args: Any, **kwargs: Any) -> Any:
        nonlocal swapped_exp
        if not swapped_exp:
            swapped_exp = True
            exp_dir.rename(exp_moved)
            (exp_dir / "blobs").mkdir(parents=True)
            (exp_dir / "blobs" / "e").write_bytes(b"DECOY-EXPLICIT-BYTES")
        return real_cli_compile_host(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "compile_host", _swap_exp_then_compile_host)
    art_out = tmp_path / "exp-arts"
    goal_out = tmp_path / "exp.goal.json"
    rc_exp = cli_main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site_exp),
            "--user-scope", str(exp_us),
            "--user-home", "primary=admin:staff:/Users/admin",
            "--emit-artifacts", str(art_out),
            "-o", str(goal_out),
        ]
    )
    assert rc_exp == 0
    assert swapped_exp is True
    orig_sha = hashlib.sha256(b"ORIGINAL-EXPLICIT-BYTES").hexdigest()
    assert (art_out / "targets" / "blobs" / f"sha256-{orig_sha}").read_bytes() == b"ORIGINAL-EXPLICIT-BYTES"

    # 3. Direct UserScopeSource fallback (root_fd=None) refuses a symlinked root_dir via O_NOFOLLOW.
    sym_root = tmp_path / "sym-root"
    sym_root.symlink_to(exp_moved)
    with pytest.raises(UserScopeError, match="cannot open source root"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="sym", root_dir=sym_root),
            "blobs",
            label="sym-test",
        )


def test_r2_h3_symlinked_artifact_output_dirs_refused_before_write(tmp_path: Path) -> None:
    """H3: preexisting symlinked targets/blobs or targets/trees refused before writing any bytes in CLI & Job A."""
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "tool.sh").write_bytes(b"hello-h3")
    (site / "trees" / "t").mkdir(parents=True)
    (site / "trees" / "t" / "a.txt").write_bytes(b"tree-h3")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: H3 test
            bundles:
              b1:
                description: b1
                domain: user-files
            artifact_trees:
              - name: t
                domain: user-files
                platforms: [macos]
                hosts: [mac]
                source_dir: trees/t
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .local/bin/tool.sh
                mode: "0755"
                source: blobs/tool.sh
                conflict_policy: refuse
            symlinks:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/a
                target:
                  tree: t
                  relpath: a.txt
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    trust_path = site / "trust.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")

    # 1. CLI --emit-artifacts with preexisting symlinked targets/blobs -> refused, escape_dir stays empty!
    escape_dir = tmp_path / "escape"
    escape_dir.mkdir()
    cli_art = tmp_path / "cli-art-bad"
    (cli_art / "targets").mkdir(parents=True)
    (cli_art / "targets" / "blobs").symlink_to(escape_dir)
    rc = cli_main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site),
            "--user-home", "primary=admin:staff:/Users/admin",
            "--emit-artifacts", str(cli_art),
            "-o", str(tmp_path / "out.goal.json"),
        ]
    )
    assert rc == 2
    assert list(escape_dir.iterdir()) == []

    # 2. Job A compile_fleet_job_a with preexisting symlinked targets/trees -> refused, escape_dir stays empty!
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
              - host: mac
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_MAC}"
                device_trust: trust.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
            """
        ),
        encoding="utf-8",
    )
    job_a_out = tmp_path / "job-a-bad"
    (job_a_out / "targets").mkdir(parents=True)
    (job_a_out / "targets" / "trees").symlink_to(escape_dir)
    with pytest.raises(ReleaseJobAError, match="cannot safely write targets/trees/"):
        compile_fleet_job_a(
            site_dir=site,
            fleet_manifest_path=fleet_path,
            site_lock_path=site_lock_path,
            output_dir=job_a_out,
            site_repo="https://github.com/example/site-private",
            head_commit="c" * 40,
            head_tree="d" * 40,
            job_a_run_id="run-h3",
        )
    assert list(escape_dir.iterdir()) == []


def test_r2_m1_unicode_14_repertoire_enforced_everywhere() -> None:
    """M1: NFC-stable unassigned scalar U+0378 refused across homes, paths, link-writers, and archive members."""
    bad = "\u0378"
    with pytest.raises(UserScopeError, match="U\\+0378"):
        HostUser("admin", "staff", f"/Users/admin{bad}")
    assert validate_canonical_abs_path(f"/Users/admin/{bad}", label="abs") is not None
    assert validate_rel_path(f"skills/{bad}", label="rel") is not None
    assert validate_link_writer_key(f"/Users/admin/.claude/{bad}*", label="lw") is not None
    with pytest.raises(UserScopeError, match="U\\+0378"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="mem", memory_files={f"t/{bad}.txt": (0o644, b"x")}),
            "t",
            label="u0378-tree",
        )


def test_r2_m2_wildcard_darwin_normalization_before_star_strip(tmp_path: Path) -> None:
    """M2: `/tmp*`, `/etc*`, `/var*` normalize BEFORE stripping `*` so `/tmpnotes`, `/etcetera`, `/variable` conflict."""
    assert link_writer_conflicts_with_managed_path("/tmp*", "/tmpnotes") is True
    assert link_writer_conflicts_with_managed_path("/etc*", "/etcetera") is True
    assert link_writer_conflicts_with_managed_path("/var*", "/variable") is True
    assert link_writer_conflicts_with_managed_path("/tmp/foo*", "/private/tmp/foobar") is True
    assert link_writers_conflict("/tmp*", "/tmpnotes*") is True
    assert link_writers_conflict("/etc*", "/etcetera") is True
    assert link_writers_conflict("/var*", "/variable*") is True

    # End-to-end compile_host check refusing `/tmp*` vs `/tmpnotes`!
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "f").write_bytes(b"x")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: M2 test
            bundles:
              b1:
                description: b1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                path: /tmpnotes
                owner: admin
                group: staff
                mode: "0644"
                source: blobs/f
                conflict_policy: refuse
            link_writers:
              - domain: user-files
                platforms: [macos]
                hosts: [mac]
                path: /tmp*
                writer: third-party
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="link-writer collision"):
        compile_host(
            _load_model(site),
            HostSpec("mac", "macos", "launchd", HOST_KEY_MAC, _device_trust("launchd")),
            schemas=Schemas(SCHEMA_DIR),
            tendcf_root=REPO_ROOT,
        )


def test_r2_m3_m6_ustar_limits_depth_64_and_bounded_scandir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M3 + M6: 65,536 member cap, exact 64-component depth parity with Stage 4 on disk & memory, and bounded scandir."""
    import tendcf.user_scope as us_mod

    assert MAX_TREE_MEMBERS == 65536
    assert MAX_TREE_PATH_COMPONENTS == 64

    v11_stage4 = _load_tool_module("_test_v11_stage4_m3", "v11_device_stage4.py")

    # 1. Exact 64 components (63 1-char dirs + 1-char file -> 127 UTF-8 bytes, fits USTAR prefix[155]/name[100]) passes BOTH compiler & Stage 4!
    parts_64 = [chr(ord("a") + (i % 26)) for i in range(63)] + ["f"]
    rel_64 = "/".join(parts_64)
    assert len(rel_64.split("/")) == 64
    tree_64 = tmp_path / "tree64"
    leaf_64 = tree_64 / Path(*parts_64)
    leaf_64.parent.mkdir(parents=True)
    leaf_64.write_bytes(b"ok64")

    built_disk_64 = build_deterministic_artifact_tree_tar(
        UserScopeSource(label="disk", root_dir=tmp_path), "tree64", label="d64"
    )
    built_mem_64 = build_deterministic_artifact_tree_tar(
        UserScopeSource(label="mem", memory_files={f"tree64/{rel_64}": (0o644, b"ok64")}),
        "tree64",
        label="m64",
    )
    assert built_disk_64.tar_bytes == built_mem_64.tar_bytes
    v11_stage4._validate_tree_archive_stream(
        built_disk_64.tar_bytes,
        expected_sha256=built_disk_64.sha256_prefixed,
        expected_file_count=built_disk_64.file_count,
        expected_total_bytes=built_disk_64.total_bytes,
        required_relpaths=(rel_64,),
    )

    # 2. 65 components refused on BOTH disk and memory!
    parts_65 = [chr(ord("a") + (i % 26)) for i in range(64)] + ["f"]
    rel_65 = "/".join(parts_65)
    tree_65 = tmp_path / "tree65"
    leaf_65 = tree_65 / Path(*parts_65)
    leaf_65.parent.mkdir(parents=True)
    leaf_65.write_bytes(b"too-deep")
    with pytest.raises(UserScopeError, match="64"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="disk", root_dir=tmp_path), "tree65", label="d65"
        )
    with pytest.raises(UserScopeError, match="64"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="mem", memory_files={f"tree65/{rel_65}": (0o644, b"too-deep")}),
            "tree65",
            label="m65",
        )

    # 3. Member budget exact boundary (N passes, N+1 refused) AND bounded scandir stops early without reading whole dir!
    monkeypatch.setattr(us_mod, "MAX_TREE_MEMBERS", 4)
    t_exact = tmp_path / "t_exact"
    (t_exact / "sub").mkdir(parents=True)
    (t_exact / "sub" / "f1").write_bytes(b"1")
    (t_exact / "f2").write_bytes(b"2")
    (t_exact / "f3").write_bytes(b"3")  # total = 1 dir + 3 files = 4 members
    built_4 = build_deterministic_artifact_tree_tar(
        UserScopeSource(label="disk", root_dir=tmp_path), "t_exact", label="exact4"
    )
    assert built_4.file_count == 3

    t_big = tmp_path / "t_big"
    t_big.mkdir()
    for i in range(40):
        (t_big / f"f{i:02d}.txt").write_bytes(b"x")

    yielded_count = 0
    real_scandir = os.scandir

    class _CountingScandir:
        def __init__(self, target: Any) -> None:
            self._cm = real_scandir(target)

        def __enter__(self) -> Any:
            self._it = self._cm.__enter__()
            return self

        def __exit__(self, *exc: Any) -> Any:
            return self._cm.__exit__(*exc)

        def __iter__(self) -> Any:
            return self

        def __next__(self) -> Any:
            nonlocal yielded_count
            item = next(self._it)
            yielded_count += 1
            return item

    monkeypatch.setattr(us_mod.os, "scandir", _CountingScandir)
    with pytest.raises(UserScopeError, match="exceeds maximum 4 entries"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="disk", root_dir=tmp_path), "t_big", label="big"
        )
    # Must stop right at budget + 1 (5 entries), NEVER enumerating all 40!
    assert yielded_count == 5


def test_r2_m4_job_a_aggregate_v11_budget_and_dedup(tmp_path: Path) -> None:
    """M4: Job A counts deduplicated unique v11 artifacts once against aggregate byte cap and refuses overflow before write."""
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    shared_blob = b"A" * 100
    extra_blob = b"B" * 200
    (site / "blobs" / "shared").write_bytes(shared_blob)
    (site / "blobs" / "extra").write_bytes(extra_blob)
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: M4 budget test
            bundles:
              b1:
                description: b1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac1, mac2]
                user: primary
                home_path: .config/shared
                mode: "0644"
                source: blobs/shared
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac2]
                user: primary
                home_path: .config/extra
                mode: "0644"
                source: blobs/extra
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    trust_path = site / "trust.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")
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
              - host: mac1
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_MAC}"
                device_trust: trust.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
              - host: mac2
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_CANARY}"
                device_trust: trust.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
            """
        ),
        encoding="utf-8",
    )

    # Exact deduplicated total = 100 + 200 = 300 bytes (shared counted once across mac1 + mac2) -> PASS!
    out_ok = tmp_path / "out-ok"
    manifest = compile_fleet_job_a(
        site_dir=site,
        fleet_manifest_path=fleet_path,
        site_lock_path=site_lock_path,
        output_dir=out_ok,
        site_repo="https://github.com/example/site-private",
        head_commit="c" * 40,
        head_tree="d" * 40,
        job_a_run_id="run-m4-ok",
        max_v11_total_bytes=300,
    )
    assert len(manifest["artifacts"]) == 5  # 2 goals + 2 unique blobs + policy-tree

    # Cap at 299 -> refused BEFORE writing extra_blob!
    out_fail = tmp_path / "out-fail"
    extra_sha = hashlib.sha256(extra_blob).hexdigest()
    with pytest.raises(ReleaseJobAError, match=r"job_a_compile_failed \(v11_budget_exceeded\) host=mac2"):
        compile_fleet_job_a(
            site_dir=site,
            fleet_manifest_path=fleet_path,
            site_lock_path=site_lock_path,
            output_dir=out_fail,
            site_repo="https://github.com/example/site-private",
            head_commit="c" * 40,
            head_tree="d" * 40,
            job_a_run_id="run-m4-fail",
            max_v11_total_bytes=299,
        )
    assert not (out_fail / "targets" / "blobs" / f"sha256-{extra_sha}").exists()


def test_r2_m5_cli_project_v11_and_no_artifacts_on_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M5: CLI `--project --emit-artifacts` projects v11 blobs/trees via dry-run staged maps and writes zero artifacts on refusal."""
    import tendcf.cli as cli_mod

    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "tool").write_bytes(b"#!/bin/sh\necho m5\n")
    (site / "trees" / "t").mkdir(parents=True)
    (site / "trees" / "t" / "a.txt").write_bytes(b"m5-tree")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: M5 test
            bundles:
              b1:
                description: b1
                domain: user-files
            artifact_trees:
              - name: t
                domain: user-files
                platforms: [macos]
                hosts: [mac]
                source_dir: trees/t
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .local/bin/tool
                mode: "0755"
                source: blobs/tool
                conflict_policy: refuse
            symlinks:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/a
                target:
                  tree: t
                  relpath: a.txt
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    trust_path = site / "trust.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")

    # 1. Real `--project --emit-artifacts -o` succeeds end-to-end!
    proj_out = tmp_path / "projected.json"
    art_out = tmp_path / "arts-ok"
    rc = cli_main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site),
            "--user-home", "primary=admin:staff:/Users/admin",
            "--project",
            "--emit-artifacts", str(art_out),
            "-o", str(proj_out),
        ]
    )
    assert rc == 0
    projected = json.loads(proj_out.read_bytes())
    assert "tendcf_file" in projected["vars"]
    assert "tendcf_symlink" in projected["vars"]
    assert list((art_out / "targets" / "blobs").iterdir())
    assert list((art_out / "targets" / "trees").iterdir())

    # 2. If projector refuses, ZERO files written to `--emit-artifacts` or `-o`!
    class _RefusingProjector:
        class ProjectionRefused(Exception):
            pass

        @classmethod
        def project(cls, *args: Any, **kwargs: Any) -> bytes:
            raise cls.ProjectionRefused("simulated projection refusal")

    monkeypatch.setattr(cli_mod, "load_projector", lambda _root: _RefusingProjector)
    art_refused = tmp_path / "arts-refused"
    out_refused = tmp_path / "out-refused.json"
    rc_ref = cli_main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site),
            "--user-home", "primary=admin:staff:/Users/admin",
            "--project",
            "--emit-artifacts", str(art_refused),
            "-o", str(out_refused),
        ]
    )
    assert rc_ref == 1
    assert not art_refused.exists()
    assert not out_refused.exists()


def test_r2_l1_lock_cli_user_scope_only_no_none_string(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """L1: `tendcf lock cache-input` and `tendcf lock verify` on user-scope-only input never print 'None' and emit user_scope_path."""
    foreign_repo = tmp_path / "foreign-us-only"
    (foreign_repo / "blobs").mkdir(parents=True)
    (foreign_repo / "blobs" / "h").write_bytes(b"ok")
    (foreign_repo / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: Foreign user-scope only
            bundles:
              b1:
                description: b1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .config/h
                mode: "0644"
                source: blobs/h
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    rev, tree = _init_git_repo(foreign_repo)

    site = tmp_path / "site"
    _write_minimal_base_site(site)
    lock_path = site / "site.lock"
    lock_path.write_text(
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
                    },
                    "ade-in": {
                        "type": "git",
                        "url": "https://github.com/example/ade.git",
                        "ref": "refs/heads/main",
                        "rev": rev,
                        "tree": tree,
                        "namespace": "ade",
                    },
                },
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)

    # 1. `lock cache-input --json`
    rc1 = cli_main(
        [
            "lock", "cache-input",
            "--site-lock", str(lock_path),
            "--input-cache", str(cache_dir),
            "--namespace", "ade",
            "--repo", str(foreign_repo),
            "--json",
        ]
    )
    assert rc1 == 0
    j1 = json.loads(capsys.readouterr().out)
    assert j1["services_path"] is None
    assert j1["user_scope_path"].endswith("user-scope.yml")

    # 2. `lock cache-input` (text)
    rc2 = cli_main(
        [
            "lock", "cache-input",
            "--site-lock", str(lock_path),
            "--input-cache", str(cache_dir),
            "--namespace", "ade",
            "--repo", str(foreign_repo),
        ]
    )
    assert rc2 == 0
    out2 = capsys.readouterr().out
    assert "user-scope.yml" in out2
    assert "None" not in out2

    # 3. `lock verify --json`
    rc3 = cli_main(
        [
            "lock", "verify",
            "--site-lock", str(lock_path),
            "--input-cache", str(cache_dir),
            "--json",
        ]
    )
    assert rc3 == 0
    j3 = json.loads(capsys.readouterr().out)
    assert j3["ok"] is True
    assert j3["verified"][0]["services_path"] is None
    assert j3["verified"][0]["user_scope_path"].endswith("user-scope.yml")

    # 4. `lock verify` (text)
    rc4 = cli_main(
        [
            "lock", "verify",
            "--site-lock", str(lock_path),
            "--input-cache", str(cache_dir),
        ]
    )
    assert rc4 == 0
    out4 = capsys.readouterr().out
    assert "user-scope.yml" in out4
    assert "None" not in out4


def test_r2_l2_checked_in_example_user_scope_is_runnable(tmp_path: Path) -> None:
    """L2: checked-in examples/user-scope.yml references real placeholder fixtures and compiles directly."""
    schemas = Schemas(SCHEMA_DIR)
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    ex_dir = REPO_ROOT / "examples"
    model = SiteModel(
        services=load_document(site / "services.yml", tendcf_root=REPO_ROOT),
        roles=load_document(site / "roles.yml", tendcf_root=REPO_ROOT),
        launchd_writers=load_document(site / "launchd-writers.yml", tendcf_root=REPO_ROOT),
        user_scope=load_document(ex_dir / "user-scope.yml", tendcf_root=REPO_ROOT),
        user_scope_root=ex_dir,
    )
    assert validate_site_model(model, schemas) == []
    res = compile_host(
        model,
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
    entries = res.goal_file["domains"]["user-files"]["entries"]
    assert "/Users/admin/.local/libexec/ade/mcp-lazy" in entries["file"]
    assert "/Users/admin/.claude/skills/steps" in entries["symlink"]
    assert len(res.blobs) == 1
    assert len(res.trees) == 1


def _open_fd_count() -> int:
    fd_dir = "/dev/fd" if os.path.isdir("/dev/fd") else "/proc/self/fd"
    return len(os.listdir(fd_dir))


def test_r3_m1_tree_packaging_preserves_open_fd_balance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3 M1: disk tree builds, early member-budget refusals, and depth probes leak zero directory descriptors."""
    import tendcf.user_scope as us_mod

    # Warm up once so any interpreter-level FDs are stable, then check exact balance.
    ex_src = UserScopeSource(label="examples", root_dir=REPO_ROOT / "examples")
    build_deterministic_artifact_tree_tar(ex_src, "trees/ade-skills", label="warmup")

    fd_before = _open_fd_count()
    for _ in range(10):
        build_deterministic_artifact_tree_tar(ex_src, "trees/ade-skills", label="loop")
    assert _open_fd_count() == fd_before

    # Depth-64 empty subdir probe (allowed) + depth-65 leaf refusal (refused) -> exact FD balance!
    parts_64_dir = [chr(ord("a") + (i % 26)) for i in range(64)]
    t64_empty = tmp_path / "t64_empty"
    (t64_empty / Path(*parts_64_dir)).mkdir(parents=True)
    (t64_empty / "ok.txt").write_bytes(b"ok")
    fd_before_probe = _open_fd_count()
    build_deterministic_artifact_tree_tar(
        UserScopeSource(label="d64e", root_dir=tmp_path), "t64_empty", label="d64e"
    )
    assert _open_fd_count() == fd_before_probe

    (t64_empty / Path(*parts_64_dir) / "too_deep.txt").write_bytes(b"x")
    with pytest.raises(UserScopeError, match="64"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="d65e", root_dir=tmp_path), "t64_empty", label="d65e"
        )
    assert _open_fd_count() == fd_before_probe

    # Early member-budget refusal -> exact FD balance!
    t_over = tmp_path / "t_over"
    t_over.mkdir()
    for i in range(12):
        (t_over / f"f{i:02d}.txt").write_bytes(b"x")
    monkeypatch.setattr(us_mod, "MAX_TREE_MEMBERS", 3)
    fd_before_over = _open_fd_count()
    with pytest.raises(UserScopeError, match="exceeds maximum 3 entries"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="over", root_dir=tmp_path), "t_over", label="over"
        )
    assert _open_fd_count() == fd_before_over


def test_r3_m2_job_a_incremental_budget_stops_reads_and_bounds_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3 M2: Job A bounds max_v11_total_bytes <= production ceiling, charges incrementally before retaining, never reads later sources, and never publishes the host goal."""
    import tendcf.user_scope as us_mod

    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "shared").write_bytes(b"S" * 100)
    (site / "blobs" / "over").write_bytes(b"O" * 200)
    (site / "blobs" / "never_read").write_bytes(b"N" * 50)
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: M2 incremental budget test
            bundles:
              b1:
                description: b1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac1, mac2]
                user: primary
                home_path: .config/shared
                mode: "0644"
                source: blobs/shared
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac2]
                user: primary
                home_path: .config/over
                mode: "0644"
                source: blobs/over
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac2]
                user: primary
                home_path: .config/never_read
                mode: "0644"
                source: blobs/never_read
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    trust_path = site / "trust.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")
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
              - host: mac1
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_MAC}"
                device_trust: trust.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
              - host: mac2
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_CANARY}"
                device_trust: trust.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
            """
        ),
        encoding="utf-8",
    )

    # 1. Bound checks: above production ceiling, negative, and bool all refused.
    for bad_cap in (MAX_RELEASE_V11_TOTAL_BYTES + 1, -1, True):
        with pytest.raises(ReleaseJobAError, match="invalid max_total_bytes"):
            compile_fleet_job_a(
                site_dir=site,
                fleet_manifest_path=fleet_path,
                site_lock_path=site_lock_path,
                output_dir=tmp_path / f"bad-{bad_cap}",
                site_repo="https://github.com/example/site-private",
                head_commit="c" * 40,
                head_tree="d" * 40,
                job_a_run_id="run-bad-cap",
                max_v11_total_bytes=bad_cap,  # type: ignore[arg-type]
            )

    # 2. Incremental charging: cap=250 -> mac1 (100B) succeeds; mac2 reads shared (deduped),
    #    then `over` (100+200=300 > 250) fails fast BEFORE reading `never_read` AND BEFORE writing `mac2.goal.json`!
    read_relpaths: list[str] = []
    real_read_blob = us_mod.read_confined_blob

    def _spy_read_blob(source: Any, relpath: str, **kwargs: Any) -> bytes:
        read_relpaths.append(relpath)
        return real_read_blob(source, relpath, **kwargs)

    monkeypatch.setattr(us_mod, "read_confined_blob", _spy_read_blob)
    out_dir = tmp_path / "out-inc"
    with pytest.raises(ReleaseJobAError, match=r"job_a_compile_failed \(v11_budget_exceeded\) host=mac2"):
        compile_fleet_job_a(
            site_dir=site,
            fleet_manifest_path=fleet_path,
            site_lock_path=site_lock_path,
            output_dir=out_dir,
            site_repo="https://github.com/example/site-private",
            head_commit="c" * 40,
            head_tree="d" * 40,
            job_a_run_id="run-inc",
            max_v11_total_bytes=250,
        )
    assert "blobs/over" in read_relpaths
    assert "blobs/never_read" not in read_relpaths
    assert not (out_dir / "targets" / "mac2.goal.json").exists()
    over_sha = hashlib.sha256(b"O" * 200).hexdigest()
    assert not (out_dir / "targets" / "blobs" / f"sha256-{over_sha}").exists()


def test_r3_m3_pinned_output_dir_refuses_split_package_on_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3 M3: replacing the output directory with a fresh real directory mid-batch is refused with zero split files in replacement."""
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "a").write_bytes(b"aaa")
    (site / "blobs" / "b").write_bytes(b"bbb")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: M3 swap test
            bundles:
              b1:
                description: b1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .config/a
                mode: "0644"
                source: blobs/a
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .config/b
                mode: "0644"
                source: blobs/b
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    trust_path = site / "trust.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")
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
              - host: mac
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_MAC}"
                device_trust: trust.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
            """
        ),
        encoding="utf-8",
    )

    real_write_rel = PinnedOutputDir.write_rel

    # 1. Job A output_dir moved aside and replaced by fresh directory after first write -> refused, replacement stays empty!
    job_a_out = tmp_path / "job-a-swap"
    job_a_moved = tmp_path / "job-a-moved"
    swapped_job_a = False

    def _swap_job_a(self: PinnedOutputDir, relpath: str, data: bytes, *, mode: int = 0o644) -> None:
        nonlocal swapped_job_a
        real_write_rel(self, relpath, data, mode=mode)
        if not swapped_job_a and self.root_dir == job_a_out:
            swapped_job_a = True
            job_a_out.rename(job_a_moved)
            job_a_out.mkdir()

    monkeypatch.setattr(PinnedOutputDir, "write_rel", _swap_job_a)
    with pytest.raises(ReleaseJobAError, match="changed identity"):
        compile_fleet_job_a(
            site_dir=site,
            fleet_manifest_path=fleet_path,
            site_lock_path=site_lock_path,
            output_dir=job_a_out,
            site_repo="https://github.com/example/site-private",
            head_commit="c" * 40,
            head_tree="d" * 40,
            job_a_run_id="run-swap",
        )
    assert swapped_job_a is True
    assert list(job_a_out.iterdir()) == []
    assert not (job_a_moved / "job-a-manifest.json").exists()

    # 2. CLI `--emit-artifacts` moved aside and replaced mid-batch -> rc == 2, replacement stays empty!
    cli_emit = tmp_path / "cli-swap"
    cli_moved = tmp_path / "cli-moved"
    swapped_cli = False

    def _swap_cli(self: PinnedOutputDir, relpath: str, data: bytes, *, mode: int = 0o644) -> None:
        nonlocal swapped_cli
        real_write_rel(self, relpath, data, mode=mode)
        if not swapped_cli and self.root_dir == cli_emit:
            swapped_cli = True
            cli_emit.rename(cli_moved)
            cli_emit.mkdir()

    monkeypatch.setattr(PinnedOutputDir, "write_rel", _swap_cli)
    rc = cli_main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site),
            "--user-home", "primary=admin:staff:/Users/admin",
            "--emit-artifacts", str(cli_emit),
            "-o", str(tmp_path / "swap.goal.json"),
        ]
    )
    assert rc == 2
    assert swapped_cli is True
    assert list(cli_emit.iterdir()) == []


def test_r3_l4_surrogate_and_non_utf8_names_raise_user_scope_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3 L4: surrogate-escaped / non-UTF-8 filenames produce UserScopeError refusal instead of uncaught UnicodeEncodeError."""
    import tendcf.user_scope as us_mod

    # 1. Common serializer with surrogate-containing file and directory names.
    with pytest.raises(UserScopeError, match="not valid UTF-8|disallowed codepoint"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="mem", memory_files={"t/bad\udc80.txt": (0o644, b"x")}),
            "t",
            label="surrogate-file",
        )
    with pytest.raises(UserScopeError, match="not valid UTF-8|disallowed codepoint"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="mem", memory_files={"t/dir\udc80/ok.txt": (0o644, b"x")}),
            "t",
            label="surrogate-dir",
        )

    # 2. Disk `_iter_dir_fd_names_bounded` via simulated surrogate DirEntry (runs on both macOS APFS and Linux).
    t_sim = tmp_path / "t_sim"
    t_sim.mkdir()
    (t_sim / "good.txt").write_bytes(b"ok")

    class _FakeEntry:
        name = "bad\udc80.txt"

    class _FakeScandir:
        def __init__(self, _fd: int) -> None:
            pass

        def __enter__(self) -> list[Any]:
            return [_FakeEntry()]

        def __exit__(self, *exc: Any) -> None:
            pass

    monkeypatch.setattr(us_mod.os, "scandir", _FakeScandir)
    with pytest.raises(UserScopeError, match="disallowed codepoint U\\+DC80"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="disk-sim", root_dir=tmp_path),
            "t_sim",
            label="disk-sim-tree",
        )
    monkeypatch.undo()

    # 3. Real POSIX non-UTF-8 bytes filename on filesystems that allow raw non-UTF-8 names (e.g., Linux ext4/tmpfs).
    t_posix = tmp_path / "t_posix"
    t_posix.mkdir()
    raw_bad_path = os.fsencode(t_posix) + b"/bad\x80.txt"
    created_raw = False
    try:
        fd_raw = os.open(raw_bad_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        os.write(fd_raw, b"raw")
        os.close(fd_raw)
        created_raw = True
    except OSError:
        created_raw = False
    if created_raw:
        with pytest.raises(UserScopeError, match="disallowed codepoint|not valid UTF-8"):
            build_deterministic_artifact_tree_tar(
                UserScopeSource(label="posix", root_dir=tmp_path),
                "t_posix",
                label="posix-tree",
            )


def test_r4_m1_duplicate_tree_declarations_retain_single_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4 M1: distinct tree IDs referencing identical content retain only one archive allocation and drop BuiltArtifactTree wrappers."""
    import gc
    import weakref
    import tendcf.user_scope as us_mod

    site = tmp_path / "site"
    _write_minimal_base_site(site)
    for tdir in ("t1", "t2", "t3"):
        (site / "trees" / tdir).mkdir(parents=True)
        (site / "trees" / tdir / "f.txt").write_bytes(b"same-tree-payload" * 16)
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: Duplicate tree content test
            bundles:
              b1:
                description: b1
                domain: user-files
            artifact_trees:
              - name: tree-a
                domain: user-files
                platforms: [macos]
                hosts: [mac]
                source_dir: trees/t1
              - name: tree-b
                domain: user-files
                platforms: [macos]
                hosts: [mac]
                source_dir: trees/t2
              - name: tree-c
                domain: user-files
                platforms: [macos]
                hosts: [mac]
                source_dir: trees/t3
            symlinks:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/a
                target:
                  tree: tree-a
                  relpath: f.txt
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/b
                target:
                  tree: tree-b
                  relpath: f.txt
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .claude/skills/c
                target:
                  tree: tree-c
                  relpath: f.txt
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )

    freed_ids: list[int] = []

    class _TrackableBytes(bytes):
        tag: int

        def __new__(cls, data: bytes, tag: int) -> _TrackableBytes:
            obj = super().__new__(cls, data)
            obj.tag = tag
            return obj

        def __del__(self) -> None:
            freed_ids.append(self.tag)

    weak_built: list[weakref.ref[Any]] = []
    mid_loop_snapshot: dict[str, Any] = {}
    real_build = us_mod.build_deterministic_artifact_tree_tar

    def _tracking_build(*args: Any, **kwargs: Any) -> Any:
        tag = len(weak_built)
        if tag == 2:
            # Inspect BEFORE building tree-c (while compile_user_scope is still mid-loop!):
            # Under the R3 retention bug, weak_built[0], weak_built[1], and buffer 1 were all
            # kept alive inside built_trees_by_dom until compile_user_scope returned.
            gc.collect()
            mid_loop_snapshot["built_0_alive"] = weak_built[0]() is not None
            mid_loop_snapshot["built_1_alive"] = weak_built[1]() is not None
            mid_loop_snapshot["freed_ids"] = list(freed_ids)
        res = real_build(*args, **kwargs)
        tb = _TrackableBytes(res.tar_bytes, tag)
        wrapped = us_mod.BuiltArtifactTree(
            sha256_prefixed=res.sha256_prefixed,
            sha256_hex=res.sha256_hex,
            tar_bytes=tb,
            file_count=res.file_count,
            total_bytes=res.total_bytes,
            member_paths=res.member_paths,
        )
        weak_built.append(weakref.ref(wrapped))
        return wrapped

    monkeypatch.setattr(us_mod, "build_deterministic_artifact_tree_tar", _tracking_build)
    # Budget allows exactly ONE 10 KiB USTAR archive (NOT three!).
    budget = ReleaseV11Budget(max_total_bytes=10240)
    res = compile_host(
        _load_model(site),
        HostSpec(
            "mac",
            "macos",
            "launchd",
            HOST_KEY_MAC,
            _device_trust("launchd"),
            users={"primary": HostUser("admin", "staff", "/Users/admin")},
        ),
        schemas=Schemas(SCHEMA_DIR),
        tendcf_root=REPO_ROOT,
        v11_budget=budget,
    )
    gc.collect()
    assert len(res.trees) == 1
    assert budget.total_bytes == 10240
    assert len(weak_built) == 3
    # Mid-loop proof (at entry to tree-c): wrappers 0 & 1 and duplicate buffer 1 already released; buffer 0 retained!
    assert mid_loop_snapshot["built_0_alive"] is False
    assert mid_loop_snapshot["built_1_alive"] is False
    assert 1 in mid_loop_snapshot["freed_ids"]
    assert 0 not in mid_loop_snapshot["freed_ids"]
    # Post-return proof: wrapper 2 and duplicate buffer 2 also released; unique buffer 0 still retained in res.trees!
    assert weak_built[2]() is None
    assert 2 in freed_ids
    assert 0 not in freed_ids


def test_r4_m2_pinned_output_dir_refuses_subdir_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4 M2: rotating `targets` or `targets/blobs` mid-batch is detected and refused with zero split files and balanced FDs."""
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    (site / "blobs").mkdir()
    (site / "blobs" / "a").write_bytes(b"aaa")
    (site / "blobs" / "b").write_bytes(b"bbb")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: Subdir rotation test
            bundles:
              b1:
                description: b1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .config/a
                mode: "0644"
                source: blobs/a
                conflict_policy: refuse
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [mac]
                user: primary
                home_path: .config/b
                mode: "0644"
                source: blobs/b
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    trust_path = site / "trust.json"
    trust_path.write_text(json.dumps(_device_trust("launchd")), encoding="utf-8")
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
              - host: mac
                platform: macos
                supervisor: launchd
                host_key: "{HOST_KEY_MAC}"
                device_trust: trust.json
                users:
                  primary:
                    owner: admin
                    group: staff
                    home: /Users/admin
            """
        ),
        encoding="utf-8",
    )

    real_write_rel = PinnedOutputDir.write_rel
    fd_before = _open_fd_count()

    # 1. Rotate `targets/` after goal write in Job A -> refused before manifest!
    job_a_out = tmp_path / "job-a-rot"
    rotated_targets = False

    def _rotate_targets(self: PinnedOutputDir, relpath: str, data: bytes, *, mode: int = 0o644) -> None:
        nonlocal rotated_targets
        real_write_rel(self, relpath, data, mode=mode)
        if not rotated_targets and self.root_dir == job_a_out and relpath == "targets/mac.goal.json":
            rotated_targets = True
            (job_a_out / "targets").rename(tmp_path / "targets-old")
            (job_a_out / "targets").mkdir()

    monkeypatch.setattr(PinnedOutputDir, "write_rel", _rotate_targets)
    with pytest.raises(ReleaseJobAError, match="output subdirectory 'targets'.*changed identity"):
        compile_fleet_job_a(
            site_dir=site,
            fleet_manifest_path=fleet_path,
            site_lock_path=site_lock_path,
            output_dir=job_a_out,
            site_repo="https://github.com/example/site-private",
            head_commit="c" * 40,
            head_tree="d" * 40,
            job_a_run_id="run-rot-targets",
        )
    assert rotated_targets is True
    assert list((job_a_out / "targets").iterdir()) == []
    assert not (job_a_out / "job-a-manifest.json").exists()

    # 2. Rotate `targets/blobs/` mid-batch in CLI `--emit-artifacts` -> rc == 2 and replacement empty!
    cli_emit = tmp_path / "cli-rot"
    rotated_blobs = False

    def _rotate_blobs(self: PinnedOutputDir, relpath: str, data: bytes, *, mode: int = 0o644) -> None:
        nonlocal rotated_blobs
        real_write_rel(self, relpath, data, mode=mode)
        if not rotated_blobs and self.root_dir == cli_emit and relpath.startswith("targets/blobs/"):
            rotated_blobs = True
            (cli_emit / "targets" / "blobs").rename(tmp_path / "blobs-old")
            (cli_emit / "targets" / "blobs").mkdir()

    monkeypatch.setattr(PinnedOutputDir, "write_rel", _rotate_blobs)
    rc = cli_main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY_MAC,
            "--device-trust", str(trust_path),
            "--site", str(site),
            "--user-home", "primary=admin:staff:/Users/admin",
            "--emit-artifacts", str(cli_emit),
            "-o", str(tmp_path / "rot.goal.json"),
        ]
    )
    assert rc == 2
    assert rotated_blobs is True
    assert list((cli_emit / "targets" / "blobs").iterdir()) == []
    assert _open_fd_count() == fd_before


def test_r4_m3_failed_compile_rolls_back_release_budget(tmp_path: Path) -> None:
    """R4 M3: failed host compilation rolls back its ReleaseV11Budget charges so retry emits identical artifacts while preserving prior hosts."""
    schemas = Schemas(SCHEMA_DIR)
    site = tmp_path / "site"
    _write_minimal_base_site(site)
    ex_dir = REPO_ROOT / "examples"

    # Prior successful host 1 using a separate blob so we verify earlier charges survive host 2's rollback!
    (site / "blobs").mkdir()
    (site / "blobs" / "host1").write_bytes(b"HOST1-ONLY")
    (site / "user-scope.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            domains:
              user-files:
                description: Host 1 file
            bundles:
              b1:
                description: b1
                domain: user-files
            files:
              - state: present
                domain: user-files
                bundle: b1
                platforms: [macos]
                hosts: [host1]
                user: primary
                home_path: .config/h1
                mode: "0644"
                source: blobs/host1
                conflict_policy: refuse
            """
        ),
        encoding="utf-8",
    )
    budget = ReleaseV11Budget()
    res1 = compile_host(
        _load_model(site),
        HostSpec(
            "host1",
            "macos",
            "launchd",
            HOST_KEY_CANARY,
            _device_trust("launchd"),
            users={"primary": HostUser("admin", "staff", "/Users/admin")},
        ),
        schemas=schemas,
        tendcf_root=REPO_ROOT,
        v11_budget=budget,
    )
    assert len(res1.blobs) == 1
    after_h1_total = budget.total_bytes
    after_h1_keys = dict(budget.seen_targets)

    # Host 2 (checked-in examples/user-scope.yml) FAILS because `users={}` omits `primary`!
    ex_model = SiteModel(
        services=load_document(site / "services.yml", tendcf_root=REPO_ROOT),
        roles=load_document(site / "roles.yml", tendcf_root=REPO_ROOT),
        launchd_writers=load_document(site / "launchd-writers.yml", tendcf_root=REPO_ROOT),
        user_scope=load_document(ex_dir / "user-scope.yml", tendcf_root=REPO_ROOT),
        user_scope_root=ex_dir,
    )
    with pytest.raises(CompileError, match="not declared in host"):
        compile_host(
            ex_model,
            HostSpec("mac", "macos", "launchd", HOST_KEY_MAC, _device_trust("launchd"), users={}),
            schemas=schemas,
            tendcf_root=REPO_ROOT,
            v11_budget=budget,
        )
    # Budget MUST be completely unchanged from after host 1!
    assert budget.total_bytes == after_h1_total
    assert budget.seen_targets == after_h1_keys

    # Retrying Host 2 with corrected `users` mapping yields BOTH the blob AND the tree!
    res2_retry = compile_host(
        ex_model,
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
        v11_budget=budget,
    )
    assert len(res2_retry.blobs) == 1
    assert len(res2_retry.trees) == 1

    # Also verify post-compile_user_scope failure (e.g. non-NFC host/schema error) rolls back!
    bad_budget = ReleaseV11Budget()
    bad_trust = _device_trust("launchd")
    bad_trust["entries"]["policy-tree"]["tree"]["sha256"] = "not-a-valid-sha256"
    with pytest.raises(CompileError, match="goal-file.schema.json"):
        compile_host(
            ex_model,
            HostSpec(
                "mac",
                "macos",
                "launchd",
                HOST_KEY_MAC,
                bad_trust,
                users={"primary": HostUser("admin", "staff", "/Users/admin")},
            ),
            schemas=schemas,
            tendcf_root=REPO_ROOT,
            v11_budget=bad_budget,
        )
    assert bad_budget.total_bytes == 0
    assert bad_budget.seen_targets == {}


def test_r4_l4_ustar_header_dominated_archive_rejected_before_serialization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4 L4: header-dominated archive exceeding max_archive_bytes is rejected before tarfile.open allocates an archive buffer."""
    import tendcf.user_scope as us_mod

    def _forbid_tar_open(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("tarfile.open must not be invoked when predicted USTAR size exceeds cap")

    monkeypatch.setattr(us_mod.tarfile, "open", _forbid_tar_open)

    # 20 empty regular files -> 20*512 + 1024 = 11264 -> padded to 20480 bytes (> 10240 cap).
    empty_20 = {f"t/f{i:02d}": (0o644, b"") for i in range(20)}
    with pytest.raises(UserScopeError, match="out of bounds"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="mem", memory_files=empty_20),
            "t",
            label="hdr-dom",
            max_archive_bytes=10240,
        )

    # Even 1 empty file with a 0-byte budget fails before tarfile.open!
    with pytest.raises(UserScopeError, match="out of bounds"):
        build_deterministic_artifact_tree_tar(
            UserScopeSource(label="mem", memory_files={"t/one": (0o644, b"")}),
            "t",
            label="zero-cap",
            max_archive_bytes=0,
        )
