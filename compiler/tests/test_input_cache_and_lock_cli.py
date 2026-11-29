"""Tests for Step 6b offline pinned foreign-input cache, `tendcf lock` CLI, and R6 L1/L2 fixes."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import cli as cli_mod
from tendcf.compile import CompileError, HostSpec, compile_host
from tendcf.input_cache import (
    InputCacheError,
    assert_isolated_input_cache_path,
    cache_input_from_local_git_repo,
    read_verified_cached_foreign_input,
    verify_and_read_tree_fd,
)
from tendcf.lockfile import load_site_lock, open_trusted_dir_fd
from tendcf.plugin_env import PluginEnvError, assert_isolated_plugin_env_path
from tendcf.plugin_manifest import PluginManifestError, TrustPolicy, compute_keyring_file_digests
from tendcf.plugin_wot import PluginTrustError, collect_keyring_files
from tendcf.sitemodel import Schemas, load_document, load_site_model

HOST_KEY = "ed25519:" + ("a" * 64)


def _tendcf_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "tendcf-test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "tendcf-test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(
    repo: Path,
    files: dict[str, tuple[bytes, int]],
    *,
    object_format: str | None = None,
    branch: str = "main",
) -> tuple[str, str]:
    """Create a real local git repository and return `(rev, tree)` of HEAD."""
    repo.mkdir(parents=True, exist_ok=True)
    init_args = ["init", "-b", branch]
    if object_format is not None:
        init_args.extend(["--object-format", object_format])
    _git(repo, *init_args)
    for rel, (content, mode) in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        os.chmod(p, mode)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    rev = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    return rev, tree


def _alice_services_yaml(
    *,
    host: str | None = "mac",
    role: str | None = None,
    label_prefix: str = "com.alice",
    service_name: str = "caddy",
    extra_helper: bool = True,
) -> bytes:
    placement = f"    role: {role}\n" if role is not None else f"    hosts: [{host}]\n"
    helper_block = ""
    if extra_helper:
        helper_block = (
            f"  - name: helper\n"
            f"    description: Foreign helper\n"
            f"    domain: supervision\n"
            f"    bundle: web\n"
            f"    platform: macos\n"
            f"{placement}"
            f"    runs_as: _www\n"
            f"    command: [/usr/local/bin/alice-helper]\n"
            f"    working_dir: /var/lib/alice-helper\n"
            f"    managed_by: cfengine\n"
            f"    depends_on: [{service_name}]\n"
            f"    launchd:\n"
            f"      label: {label_prefix}.helper\n"
            f"      domain: system\n"
            f"      run_at_load: true\n"
            f"      keep_alive: true\n"
        )
    text = (
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: Foreign supervision\n"
        "    comprehensive: true\n"
        "bundles:\n"
        "  web:\n"
        "    description: Foreign web bundle\n"
        "    domain: supervision\n"
        "services:\n"
        f"  - name: {service_name}\n"
        "    description: Foreign reverse proxy\n"
        "    domain: supervision\n"
        "    bundle: web\n"
        "    platform: macos\n"
        f"{placement}"
        "    runs_as: _www\n"
        "    command: [/usr/local/bin/alice-caddy, run]\n"
        "    working_dir: /var/lib/alice-caddy\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        f"      label: {label_prefix}.{service_name}\n"
        "      domain: system\n"
        "      run_at_load: true\n"
        "      keep_alive: true\n"
        + helper_block
    )
    return text.encode("utf-8")


def _write_private_site(site_dir: Path, *, require_alice: bool = True) -> None:
    site_dir.mkdir(parents=True, exist_ok=True)
    req_block = "    requires:\n      - service:alice.caddy\n" if require_alice else ""
    (site_dir / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: Private host supervision\n"
        "    comprehensive: true\n"
        "bundles:\n"
        "  core:\n"
        "    description: Private core services\n"
        "    domain: supervision\n"
        "services:\n"
        "  - name: local-proxy\n"
        "    description: Private proxy\n"
        "    domain: supervision\n"
        "    bundle: core\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        "    command: [/usr/local/bin/caddy, run]\n"
        "    working_dir: /var/lib/caddy\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.example.caddy\n"
        "      domain: system\n"
        "      run_at_load: true\n"
        "      keep_alive: true\n"
        f"{req_block}",
        encoding="utf-8",
    )
    (site_dir / "roles.yml").write_text(
        "contract_version: 1\nroles:\n  edge:\n    description: Edge host\n    main: mac\n",
        encoding="utf-8",
    )
    (site_dir / "launchd-writers.yml").write_text(
        "contract_version: 2\n"
        "domain:\n"
        "  description: Private launchd label namespace\n"
        "writers:\n"
        "  - prefix: com.example.*\n"
        "    writer: cfengine\n"
        "    repo: site-private\n"
        "  - prefix: com.alice.*\n"
        "    writer: cfengine\n"
        "    repo: site-shared\n"
        "  - prefix: com.bob.*\n"
        "    writer: cfengine\n"
        "    repo: site-shared\n"
        "  - label: org.tendcf.execd\n"
        "    writer: tendcf-install\n"
        "    repo: tendcf\n",
        encoding="utf-8",
    )
    shutil.copy2(_tendcf_root() / "compiler" / "examples" / "site" / "device-trust.json", site_dir / "device-trust.json")


def _write_canonical_lock(site_dir: Path, foreign: dict[str, dict[str, Any]]) -> Path:
    doc = {
        "schema_version": 1,
        "inputs": {
            "tendcf": {
                "type": "git",
                "url": "https://github.com/frdminc/tendcf",
                "ref": "master",
                "rev": "a" * 40,
                "tree": "b" * 40,
            },
            **foreign,
        },
    }
    lock_path = site_dir / "site.lock"
    lock_path.write_bytes(rfc8785.dumps(doc))
    return lock_path


# ---------------------------------------------------------------------------
# 1. PR #129 Round 6 nonblocking Low cleanups (R6 L1 & L2)
# ---------------------------------------------------------------------------


def test_r6_l1_staging_and_wot_refuse_case_colliding_keyring_filenames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.plugin_manifest as pm
    import tendcf.plugin_wot as pw

    site_dir = tmp_path / "r6-l1-site"
    kr_dir = site_dir / "plugins" / "keyring"
    kr_dir.mkdir(parents=True)
    anchor_file = kr_dir / "anchor.asc"
    anchor_file.write_bytes(b"KEY-BYTES")

    class _FakeEntry:
        def __init__(self, name: str, path: str) -> None:
            self.name = name
            self.path = path

    fake_entries = [
        _FakeEntry("Anchor.asc", str(anchor_file)),
        _FakeEntry("anchor.asc", str(anchor_file)),
    ]

    monkeypatch.setattr(pm.os, "scandir", lambda _p: fake_entries)
    with pytest.raises(PluginManifestError, match="case-colliding keyring filenames"):
        compute_keyring_file_digests(site_dir, "plugins/keyring")
    monkeypatch.undo()

    monkeypatch.setattr(pw.os, "scandir", lambda _p: fake_entries)
    with pytest.raises(PluginTrustError, match="case-colliding keyring filenames"):
        collect_keyring_files(kr_dir, TrustPolicy())
    monkeypatch.undo()


def test_r6_l2_symlink_checked_before_resolve_eloop_translated_and_ancestor_inode_independent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site_dir = tmp_path / "r6-l2-site"
    site_dir.mkdir()
    isolated_env = tmp_path / "r6-l2-env"
    isolated_env.mkdir()

    fd, canonical_site = open_trusted_dir_fd(site_dir, label="r6-l2 site")
    try:
        # 1. Symlink loop replacing site_dir MUST be rejected on lstat BEFORE resolve(),
        #    without leaking Python 3.11 RuntimeError!
        moved = tmp_path / "moved-r6-l2"
        site_dir.rename(moved)
        site_dir.symlink_to(site_dir)  # self-looping symlink!

        with pytest.raises(PluginEnvError, match="changed identity|symlink or directory replacement"):
            assert_isolated_plugin_env_path(
                isolated_env,
                tendcf_root=_tendcf_root(),
                site_root=canonical_site,
                site_root_fd=fd,
            )

        # Restore original directory to test RuntimeError translation during resolve() itself.
        site_dir.unlink()
        moved.rename(site_dir)

        orig_resolve = Path.resolve

        def _boom_resolve(self: Path, strict: bool = False) -> Path:
            if self == canonical_site and strict:
                raise RuntimeError("Symlink loop from ancestor")
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(Path, "resolve", _boom_resolve)
        with pytest.raises(PluginEnvError, match="could not be resolved|Symlink loop"):
            assert_isolated_plugin_env_path(
                isolated_env,
                tendcf_root=_tendcf_root(),
                site_root=canonical_site,
                site_root_fd=fd,
            )
        monkeypatch.undo()

        # 2. Independent ancestor-inode check: site_dir is intact, and plugin_env points inside
        #    site_dir via an alternate mount/symlinked parent sharing site_root_fd's inode!
        alias_parent = tmp_path / "alias-parent"
        alias_parent.symlink_to(site_dir)
        nested_inside = site_dir / "sneaky-env"
        nested_inside.mkdir()
        with pytest.raises(PluginEnvError, match="overlaps pinned site-private"):
            assert_isolated_plugin_env_path(
                alias_parent / "sneaky-env",
                tendcf_root=_tendcf_root(),
                site_root=canonical_site,
                site_root_fd=fd,
            )
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# 2. Pure-Python Git tree hash parity (real git SHA-1 + SHA-256 + sort edge cases)
# ---------------------------------------------------------------------------


def test_git_tree_hash_matches_real_git_sha1_and_sha256_with_tricky_names_and_modes(
    tmp_path: Path,
) -> None:
    files = {
        "services.yml": (_alice_services_yaml(), 0o644),
        # Git sort-order edge case: '-' (0x2D) < '/' (0x2F), so file `foo-bar` MUST sort
        # before directory `foo/` even though 'foo-bar' > 'foo' without trailing slash!
        "foo-bar": (b"dash file\n", 0o644),
        "foo/nested.txt": (b"nested content\n", 0o644),
        "scripts/check.sh": (b"#!/bin/sh\nexit 0\n", 0o755),
        "README.md": (b"# Alice recipes\n", 0o644),
    }

    # 1. Default SHA-1 (40-hex) repository + bare mirror
    repo_sha1 = tmp_path / "alice-sha1"
    rev1, tree1 = _init_git_repo(repo_sha1, files)
    assert len(rev1) == 40 and len(tree1) == 40

    bare_sha1 = tmp_path / "alice-sha1.git"
    _git(tmp_path, "clone", "--bare", str(repo_sha1), str(bare_sha1))

    lock_dir1 = tmp_path / "site1"
    lock_dir1.mkdir()
    lock_p1 = _write_canonical_lock(
        lock_dir1,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev1,
                "tree": tree1,
                "namespace": "alice",
            }
        },
    )
    lock1 = load_site_lock(lock_p1, schemas=Schemas(_tendcf_root() / "schema"))
    cache1 = tmp_path / "cache-sha1"
    verified1 = cache_input_from_local_git_repo(
        bare_sha1, lock1.foreign_by_namespace["alice"], cache1, verify_ref=True
    )
    assert verified1.tree == tree1
    assert verified1.services_bytes == files["services.yml"][0]
    assert (cache1 / tree1 / "scripts" / "check.sh").stat().st_mode & 0o777 == 0o700
    assert (cache1 / tree1 / "services.yml").stat().st_mode & 0o777 == 0o600

    # 2. SHA-256 (64-hex) git repository
    repo_sha256 = tmp_path / "alice-sha256"
    rev2, tree2 = _init_git_repo(repo_sha256, files, object_format="sha256")
    assert len(rev2) == 64 and len(tree2) == 64

    lock_dir2 = tmp_path / "site2"
    lock_dir2.mkdir()
    lock_p2 = _write_canonical_lock(
        lock_dir2,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev2,
                "tree": tree2,
                "namespace": "alice",
            }
        },
    )
    lock2 = load_site_lock(lock_p2, schemas=Schemas(_tendcf_root() / "schema"))
    cache2 = tmp_path / "cache-sha256"
    verified2 = cache_input_from_local_git_repo(
        repo_sha256, lock2.foreign_by_namespace["alice"], cache2, verify_ref=True
    )
    assert verified2.tree == tree2
    assert verified2.services_bytes == files["services.yml"][0]


# ---------------------------------------------------------------------------
# 3. Cache tampering, filesystem hardening, and provenance refusals
# ---------------------------------------------------------------------------


def test_cached_tree_tampering_and_filesystem_hardening_refusals(tmp_path: Path) -> None:
    files = {
        "services.yml": (_alice_services_yaml(), 0o644),
        "scripts/run.sh": (b"#!/bin/sh\necho hi\n", 0o755),
    }
    repo = tmp_path / "alice-repo"
    rev, tree = _init_git_repo(repo, files)

    lock_dir = tmp_path / "priv"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache"
    cache_input_from_local_git_repo(repo, locked, cache)

    # Control passes
    ok = read_verified_cached_foreign_input(cache, locked, nofollow_cache_root=True)
    assert ok.tree == tree

    # 1. Tamper a byte in services.yml -> refused
    svc = cache / tree / "services.yml"
    orig_bytes = svc.read_bytes()
    svc.write_bytes(orig_bytes + b"\n# tampered\n")
    with pytest.raises(InputCacheError, match="cached tree hash mismatch"):
        read_verified_cached_foreign_input(cache, locked)
    svc.write_bytes(orig_bytes)

    # 2. Flip executable bit on scripts/run.sh (100755 -> 100644) -> hash mismatch refused!
    run_sh = cache / tree / "scripts" / "run.sh"
    os.chmod(run_sh, 0o600)
    with pytest.raises(InputCacheError, match="cached tree hash mismatch"):
        read_verified_cached_foreign_input(cache, locked)
    os.chmod(run_sh, 0o700)

    # 3. Extra empty directory -> refused
    empty_d = cache / tree / "empty-dir"
    empty_d.mkdir()
    with pytest.raises(InputCacheError, match="empty directory"):
        read_verified_cached_foreign_input(cache, locked)
    empty_d.rmdir()

    # 4. Symlink inside cached tree -> refused
    sym = cache / tree / "escape.txt"
    sym.symlink_to("/etc/hosts")
    with pytest.raises(InputCacheError, match="symlink.*forbidden"):
        read_verified_cached_foreign_input(cache, locked)
    sym.unlink()

    # 5. `.git` inside cached tree -> refused
    dotgit = cache / tree / ".git"
    dotgit.mkdir()
    with pytest.raises(InputCacheError, match="forbidden '.git'"):
        read_verified_cached_foreign_input(cache, locked)
    dotgit.rmdir()

    # 6. FIFO inside cached tree -> refused without blocking
    fifo = cache / tree / "hang.fifo"
    os.mkfifo(fifo)
    with pytest.raises(InputCacheError, match="unsupported non-regular file"):
        read_verified_cached_foreign_input(cache, locked)
    fifo.unlink()

    # 7. Corrupt existing cache entry is atomically repaired by re-running cache_input_from_local_git_repo
    svc.write_bytes(b"corrupted")
    repaired = cache_input_from_local_git_repo(repo, locked, cache)
    assert repaired.services_bytes == orig_bytes
    assert read_verified_cached_foreign_input(cache, locked).services_bytes == orig_bytes

    # 8. Isolation check refuses symlinked cache root and cache overlapping site-private
    sym_cache = tmp_path / "sym-cache"
    sym_cache.symlink_to(cache)
    with pytest.raises(InputCacheError, match="must not be a symlink"):
        assert_isolated_input_cache_path(sym_cache, site_root=lock_dir)
    with pytest.raises(InputCacheError, match="overlaps site-private"):
        assert_isolated_input_cache_path(lock_dir / "inputs-inside", site_root=lock_dir)


def test_cache_input_provenance_verify_ref_and_symlink_repo_refusal(tmp_path: Path) -> None:
    repo = tmp_path / "alice-branches"
    rev_main, tree_main = _init_git_repo(
        repo, {"services.yml": (_alice_services_yaml(), 0o644)}, branch="main"
    )
    # Create an unrelated side branch commit NOT reachable from `main`.
    _git(repo, "checkout", "-b", "side")
    (repo / "extra.txt").write_text("side-only\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "side commit")
    rev_side = _git(repo, "rev-parse", "HEAD")
    tree_side = _git(repo, "rev-parse", "HEAD^{tree}")

    lock_dir = tmp_path / "priv"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev_side,
                "tree": tree_side,
                "namespace": "alice",
            }
        },
    )
    locked_side = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache-ref"

    # With verify_ref=True, rev_side is NOT an ancestor of `main` -> REFUSED!
    with pytest.raises(InputCacheError, match="NOT an ancestor of ref"):
        cache_input_from_local_git_repo(repo, locked_side, cache, verify_ref=True)

    # Repo containing a git symlink (mode 120000) -> REFUSED during tar extraction!
    sym_repo = tmp_path / "alice-sym-repo"
    sym_repo.mkdir()
    _git(sym_repo, "init", "-b", "main")
    (sym_repo / "services.yml").write_bytes(_alice_services_yaml())
    (sym_repo / "link.txt").symlink_to("services.yml")
    _git(sym_repo, "add", ".")
    _git(sym_repo, "commit", "-m", "with symlink")
    rev_sym = _git(sym_repo, "rev-parse", "HEAD")
    tree_sym = _git(sym_repo, "rev-parse", "HEAD^{tree}")
    lock_sym_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev_sym,
                "tree": tree_sym,
                "namespace": "alice",
            }
        },
    )
    locked_sym = load_site_lock(lock_sym_p).foreign_by_namespace["alice"]
    with pytest.raises(InputCacheError, match="unsupported Git tree entry|only 100644 and 100755"):
        cache_input_from_local_git_repo(sym_repo, locked_sym, cache)


# ---------------------------------------------------------------------------
# 4. End-to-end offline pinned compilation, releasability, mixed mode, and CLI
# ---------------------------------------------------------------------------


def test_end_to_end_lock_cli_and_releasable_offline_pinned_compile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ops = tmp_path / "tendcf-ops"
    priv = ops / "tendcf-private-djbclark"
    _write_private_site(priv, require_alice=True)

    alice_repo = tmp_path / "alice-repo"
    rev, tree = _init_git_repo(
        alice_repo,
        {
            "site/services.yml": (_alice_services_yaml(), 0o644),
            "site/roles.yml": (b"contract_version: 1\nroles: {}\n", 0o644),
        },
        branch="main",
    )
    _write_canonical_lock(
        priv,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    cache = tmp_path / "offline-cache"

    # 1. Before caching: `tendcf lock verify` fails with exit 1 AND `tendcf compile` refuses!
    rc_pre = cli_mod.main(
        [
            "lock", "verify",
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--input-cache", str(cache),
            "--json",
        ]
    )
    pre_out = json.loads(capsys.readouterr().out)
    assert rc_pre == 1
    assert pre_out["ok"] is False and len(pre_out["errors"]) == 1

    out_fail = tmp_path / "should-not-exist.json"
    rc_compile_missing = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--input-cache", str(cache),
            "--check-releasable",
            "-o", str(out_fail),
        ]
    )
    err_missing = capsys.readouterr().err
    assert rc_compile_missing == 1
    assert not out_fail.exists()
    assert "not cached" in err_missing or "unavailable" in err_missing

    # 2. Import pinned tree offline via `tendcf lock cache-input --verify-ref --json`
    rc_cache = cli_mod.main(
        [
            "lock", "cache-input",
            "--namespace", "alice",
            "--repo", str(alice_repo),
            "--verify-ref",
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--input-cache", str(cache),
            "--json",
        ]
    )
    cache_out = json.loads(capsys.readouterr().out)
    assert rc_cache == 0
    assert cache_out["ok"] is True
    assert cache_out["tree"] == tree
    assert cache_out["verify_ref"] is True
    assert len(cache_out["ignored_private_files"]) == 1

    # 3. `tendcf lock verify --json` now passes with exit 0!
    rc_ver = cli_mod.main(
        [
            "lock", "verify",
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--input-cache", str(cache),
            "--json",
        ]
    )
    ver_out = json.loads(capsys.readouterr().out)
    assert rc_ver == 0
    assert ver_out["ok"] is True
    assert ver_out["verified"][0]["namespace"] == "alice"
    assert ver_out["verified"][0]["tree"] == tree

    # 4. Release-mode compile (`--check-releasable`, NO `--allow-tainted`!) SUCCEEDS and writes goal file!
    out_goal = tmp_path / "releasable-goal.json"
    rc_compile = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--input-cache", str(cache),
            "--check-releasable",
            "-o", str(out_goal),
        ]
    )
    comp_err = capsys.readouterr().err
    assert rc_compile == 0
    assert "TAINTED" not in comp_err
    assert f"alice@{tree[:12]}" in comp_err
    assert "ignored private-only file(s)" in comp_err
    goal = json.loads(out_goal.read_bytes())
    assert set(goal["domains"]["supervision"]["entries"]["service"]) == {
        "com.example.caddy",
        "com.alice.caddy",
        "com.alice.helper",
    }

    # 5. Projection also passes cleanly on the pinned release compile!
    out_proj = tmp_path / "releasable-proj.json"
    rc_proj = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--input-cache", str(cache),
            "--check-releasable",
            "--project",
            "-o", str(out_proj),
        ]
    )
    capsys.readouterr()
    assert rc_proj == 0
    assert out_proj.is_file()

    # 6. Tamper cached file -> release compile refuses immediately!
    (cache / tree / "site" / "services.yml").write_bytes(b"corrupted: true\n")
    out_tampered = tmp_path / "tampered-goal.json"
    rc_tampered = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--input-cache", str(cache),
            "--check-releasable",
            "-o", str(out_tampered),
        ]
    )
    err_tampered = capsys.readouterr().err
    assert rc_tampered == 1
    assert not out_tampered.exists()
    assert "cached tree hash mismatch" in err_tampered


def test_mixed_pinned_and_dev_override_foreign_inputs_and_missing_cache_refusal(
    tmp_path: Path,
) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")

    priv = tmp_path / "priv-mixed"
    _write_private_site(priv, require_alice=True)

    # Alice binds via private role `edge` (`hosts` omitted -> avoids multi-foreign direct-host ambiguity)
    alice_yaml = _alice_services_yaml(host=None, role="edge", extra_helper=False)
    alice_repo = tmp_path / "alice-mixed-repo"
    rev_a, tree_a = _init_git_repo(alice_repo, {"services.yml": (alice_yaml, 0o644)})

    bob_override = tmp_path / "bob-dev-override"
    bob_override.mkdir()
    (bob_override / "services.yml").write_bytes(
        _alice_services_yaml(label_prefix="com.bob", service_name="metrics", extra_helper=False)
    )

    lock_p = _write_canonical_lock(
        priv,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev_a,
                "tree": tree_a,
                "namespace": "alice",
            },
            "bob": {
                "type": "git",
                "url": "https://github.com/bob/site-shared",
                "ref": "main",
                "rev": "c" * 40,
                "tree": "d" * 40,
                "namespace": "bob",
            },
        },
    )
    site_lock = load_site_lock(lock_p, schemas=schemas)
    cache = tmp_path / "mixed-cache"
    cache_input_from_local_git_repo(alice_repo, site_lock.foreign_by_namespace["alice"], cache)

    model = load_site_model(
        priv / "services.yml",
        priv / "roles.yml",
        priv / "launchd-writers.yml",
        tendcf_root=tendcf,
    )
    trust = load_document(priv / "device-trust.json", tendcf_root=tendcf).data
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=trust,
    )

    # 1. Mixed compile: alice loaded from verified offline cache, bob from dev override!
    res = compile_host(
        model,
        host,
        schemas=schemas,
        overrides={"bob": bob_override},
        tendcf_root=tendcf,
        site_lock=site_lock,
        input_cache=cache,
    )
    assert res.tainted is True
    assert res.pinned_inputs == (("alice", tree_a),)
    assert res.substituted_inputs == ("bob",)
    assert set(res.goal_file["domains"]["supervision"]["entries"]["service"]) == {
        "com.example.caddy",
        "com.alice.caddy",
        "com.bob.metrics",
    }

    # 2. Without input_cache, unoverridden pinned foreign input refuses fail-closed!
    with pytest.raises(CompileError, match="requires an offline input cache"):
        compile_host(
            model,
            host,
            schemas=schemas,
            overrides={"bob": bob_override},
            tendcf_root=tendcf,
            site_lock=site_lock,
            input_cache=None,
        )

    # 3. Without trusted Schemas, pinned foreign input refuses fail-closed!
    with pytest.raises(CompileError, match="requires trusted tendcf Schemas"):
        compile_host(
            model,
            host,
            schemas=None,
            tendcf_root=tendcf,
            site_lock=site_lock,
            input_cache=cache,
        )


# ---------------------------------------------------------------------------
# 5. PR #130 Round 1 frontier review regressions (H1, H2, M1, M2, M3, M4, M5)
# ---------------------------------------------------------------------------


def test_r1_h1_cache_root_replacement_during_staging_stays_pinned_to_original_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.input_cache as ic_mod

    priv = tmp_path / "site-private"
    priv.mkdir()
    alice_repo = tmp_path / "alice-h1"
    rev, tree = _init_git_repo(alice_repo, {"services.yml": (_alice_services_yaml(), 0o644)})
    lock_p = _write_canonical_lock(
        priv,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "live-cache"
    moved_cache = tmp_path / "moved-orig-cache"

    site_fd, site_canonical = open_trusted_dir_fd(priv, label="priv site")
    try:
        # 1. Kernel-inode disjointness rejects cache nested inside site_root_fd.
        nested_cache = priv / "nested-cache"
        nested_cache.mkdir()
        with pytest.raises(InputCacheError, match="overlaps site-private"):
            cache_input_from_local_git_repo(
                alice_repo, locked, nested_cache, site_root=site_canonical, site_root_fd=site_fd
            )

        # 2. Swap `cache` to a symlink -> `priv` RIGHT AFTER `_input_cache_lock` pins `cache_fd`
        #    and BEFORE `_write_blob_under_dir_fd` writes staged files!
        orig_write = ic_mod._write_blob_under_dir_fd
        swapped = {"done": False}

        def _swap_before_write(*args: Any, **kwargs: Any) -> Any:
            if not swapped["done"]:
                swapped["done"] = True
                cache.rename(moved_cache)
                cache.symlink_to(priv)
            return orig_write(*args, **kwargs)

        monkeypatch.setattr(ic_mod, "_write_blob_under_dir_fd", _swap_before_write)
        verified = cache_input_from_local_git_repo(
            alice_repo, locked, cache, site_root=site_canonical, site_root_fd=site_fd
        )
        assert swapped["done"] is True
        assert verified.tree == tree
        # ALL writes landed strictly inside the original moved_cache inode, NEVER inside site-private!
        assert (moved_cache / tree / "services.yml").is_file()
        assert not (priv / tree).exists()
        assert not any(p.name.startswith(".stage-") for p in priv.iterdir())
    finally:
        os.close(site_fd)


def test_r1_h2_partial_clone_missing_promised_object_fails_locally_without_fetching(
    tmp_path: Path,
) -> None:
    src = tmp_path / "src-repo"
    rev, tree = _init_git_repo(src, {"services.yml": (_alice_services_yaml(), 0o644)})
    _git(src, "config", "uploadpack.allowFilter", "true")

    partial = tmp_path / "partial-clone"
    _git(tmp_path, "clone", "--filter=blob:none", "--no-checkout", f"file://{src}", str(partial))
    missing_before = _git(partial, "rev-list", "--objects", "--all", "--missing=print")
    assert "?" in missing_before, f"expected promised missing blob in partial clone, got: {missing_before}"

    lock_dir = tmp_path / "priv-h2"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache-h2"

    with pytest.raises(InputCacheError, match="missing object|lazy fetching disabled"):
        cache_input_from_local_git_repo(partial, locked, cache)

    # Promised object MUST still be missing (zero transport fetches, zero repo mutation)!
    missing_after = _git(partial, "rev-list", "--objects", "--all", "--missing=print")
    assert missing_after == missing_before


def test_r1_m1_bounded_git_drains_heavy_stderr_and_enforces_monotonic_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys
    import tendcf.input_cache as ic_mod

    # 1. Heavy stderr (>256 KiB) alongside stdout drains concurrently with zero deadlock and bounded diagnostics.
    monkeypatch.setattr(ic_mod, "_offline_git_base_cmd", lambda _repo: [sys.executable, "-c"])
    rc, out, err = ic_mod._run_git_bounded(
        tmp_path,
        [
            "import sys; sys.stderr.buffer.write(b'E' * 262144); sys.stderr.buffer.flush(); "
            "sys.stdout.buffer.write(b'OK-STDOUT'); sys.stdout.buffer.flush()"
        ],
        label="stderr-drain-test",
        timeout=5.0,
    )
    assert rc == 0
    assert out == b"OK-STDOUT"
    assert len(err) == ic_mod.MAX_GIT_STDERR_BYTES

    # 2. Stalled process holding stdout open is killed cleanly within one monotonic deadline.
    with pytest.raises(InputCacheError, match="timed out"):
        ic_mod._run_git_bounded(
            tmp_path,
            ["import time; time.sleep(10)"],
            label="timeout-test",
            timeout=0.3,
        )


def test_r1_m2_export_ignore_gitattributes_repo_imports_cleanly_with_exact_tree_hash(
    tmp_path: Path,
) -> None:
    files = {
        ".gitattributes": (b"secret-ignored.txt export-ignore\nservices.yml export-ignore\n", 0o644),
        "secret-ignored.txt": (b"tracked even though export-ignore is set\n", 0o644),
        "services.yml": (_alice_services_yaml(), 0o644),
    }
    repo = tmp_path / "alice-export-ignore"
    rev, tree = _init_git_repo(repo, files)

    lock_dir = tmp_path / "priv-m2"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache-m2"

    verified = cache_input_from_local_git_repo(repo, locked, cache, verify_ref=True)
    assert verified.tree == tree
    assert (cache / tree / "secret-ignored.txt").read_bytes() == files["secret-ignored.txt"][0]
    assert verified.services_bytes == files["services.yml"][0]


def test_r1_m3_ambient_git_dir_and_replace_objects_cannot_redirect_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Genuine repo
    repo = tmp_path / "alice-genuine"
    rev_real, tree_real = _init_git_repo(repo, {"services.yml": (_alice_services_yaml(), 0o644)})

    # Create a second commit with different content, then install a `git replace` mapping rev_real -> rev_fake!
    (repo / "extra.txt").write_text("replaced-payload\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "second commit")
    rev_fake = _git(repo, "rev-parse", "HEAD")
    tree_fake = _git(repo, "rev-parse", "HEAD^{tree}")
    assert tree_fake != tree_real
    _git(repo, "replace", rev_real, rev_fake)

    # Also create an unrelated repo and poison ambient GIT_DIR pointing to it!
    decoy = tmp_path / "decoy-repo"
    _init_git_repo(decoy, {"services.yml": (b"decoy: true\n", 0o644)})
    monkeypatch.setenv("GIT_DIR", str(decoy / ".git"))

    lock_dir = tmp_path / "priv-m3"
    lock_dir.mkdir()
    # 1. Pinning the REAL rev + REAL tree succeeds despite poisoned GIT_DIR and git-replace!
    lock_real_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev_real,
                "tree": tree_real,
                "namespace": "alice",
            }
        },
    )
    locked_real = load_site_lock(lock_real_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache-m3"
    verified = cache_input_from_local_git_repo(repo, locked_real, cache, verify_ref=True)
    assert verified.tree == tree_real
    assert not (cache / tree_real / "extra.txt").exists()

    # 2. Pinning rev_real with tree_fake (which only matches via git-replace!) MUST BE REFUSED!
    lock_fake_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev_real,
                "tree": tree_fake,
                "namespace": "alice",
            }
        },
    )
    locked_fake = load_site_lock(lock_fake_p).foreign_by_namespace["alice"]
    with pytest.raises(InputCacheError, match="has tree"):
        cache_input_from_local_git_repo(repo, locked_fake, cache, verify_ref=True)


def test_r1_m4_streaming_entry_budget_enforced_on_disk_and_git_tree_including_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.input_cache as ic_mod

    # 3 directories (`d1`, `d2`, `d3`) + 3 files = 6 total entries (> cap of 5).
    files = {
        "services.yml": (_alice_services_yaml(), 0o644),
        "d1/a.txt": (b"a\n", 0o644),
        "d2/b.txt": (b"b\n", 0o644),
        "d3/c.txt": (b"c\n", 0o644),
    }
    repo = tmp_path / "alice-m4"
    rev, tree = _init_git_repo(repo, files)
    lock_dir = tmp_path / "priv-m4"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache-m4"
    # Stage while normal budget holds.
    cache_input_from_local_git_repo(repo, locked, cache)

    # Lower cap to 5 -> BOTH on-disk streaming verifier AND git ls-tree enumerator MUST refuse!
    monkeypatch.setattr(ic_mod, "MAX_CACHED_TREE_ENTRIES", 5)
    with pytest.raises(InputCacheError, match="total tree entries"):
        read_verified_cached_foreign_input(cache, locked)
    with pytest.raises(InputCacheError, match="total tree entries"):
        cache_input_from_local_git_repo(repo, locked, tmp_path / "cache-m4-b")


def test_r1_m5_git_mode_parity_uses_owner_exec_bit_s_ixusr_only(tmp_path: Path) -> None:
    files = {
        "services.yml": (_alice_services_yaml(), 0o644),
        "data.txt": (b"non-exec payload\n", 0o644),
        "exec.sh": (b"#!/bin/sh\nexit 0\n", 0o755),
    }
    repo = tmp_path / "alice-m5"
    rev, tree = _init_git_repo(repo, files)
    lock_dir = tmp_path / "priv-m5"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache-m5"
    cache_input_from_local_git_repo(repo, locked, cache)

    # 1. Mode 0o641 (other-execute only, owner-execute clear) MUST still hash as 100644!
    data_f = cache / tree / "data.txt"
    os.chmod(data_f, 0o641)
    assert read_verified_cached_foreign_input(cache, locked).tree == tree

    # 2. Mode 0o641 on a pinned 100755 file MUST fail hash verification (not treated as 100755)!
    exec_f = cache / tree / "exec.sh"
    os.chmod(exec_f, 0o641)
    with pytest.raises(InputCacheError, match="cached tree hash mismatch"):
        read_verified_cached_foreign_input(cache, locked)
    os.chmod(exec_f, 0o700)
    assert read_verified_cached_foreign_input(cache, locked).tree == tree


# ---------------------------------------------------------------------------
# 6. PR #130 Round 2 frontier review regressions (H1, H2, M1, M2, L1)
# ---------------------------------------------------------------------------


def test_r2_h1_explicit_site_lock_pins_parent_fd_and_ancestry_walk_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.input_cache as ic_mod
    import tendcf.lock_cli as lcli_mod

    priv = tmp_path / "priv-standalone-lock"
    priv.mkdir()
    moved_priv = tmp_path / "moved-standalone-lock"
    alice_repo = tmp_path / "alice-r2-h1"
    rev, tree = _init_git_repo(alice_repo, {"services.yml": (_alice_services_yaml(), 0o644)})
    lock_p = _write_canonical_lock(
        priv,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )

    # 1. Standalone `--site-lock`: rename `priv` -> `moved_priv` right after lock load,
    #    then point `--input-cache` inside `moved_priv`. Pinned `site_root_fd` MUST still
    #    detect kernel-inode overlap and REFUSE!
    orig_load_lock = lcli_mod.load_site_lock
    swapped = {"done": False}

    def _swap_after_lock(*args: Any, **kwargs: Any) -> Any:
        res = orig_load_lock(*args, **kwargs)
        if not swapped["done"]:
            swapped["done"] = True
            priv.rename(moved_priv)
        return res

    monkeypatch.setattr(lcli_mod, "load_site_lock", _swap_after_lock)
    cache_inside_moved = moved_priv / "sneaky-cache"
    rc = cli_mod.main(
        [
            "lock", "cache-input",
            "--namespace", "alice",
            "--repo", str(alice_repo),
            "--site-lock", str(lock_p),
            "--input-cache", str(cache_inside_moved),
        ]
    )
    err = capsys.readouterr().err
    assert swapped["done"] is True
    assert rc == 2
    assert "overlaps site-private" in err
    assert not cache_inside_moved.exists()
    monkeypatch.undo()

    # 2. `_walk_fd_ancestor_inodes` MUST fail closed if `os.open("..", ...)` fails!
    orig_open = os.open

    def _deny_dotdot(path: Any, *args: Any, **kwargs: Any) -> int:
        if path == ".." and "dir_fd" in kwargs:
            raise PermissionError("EACCES on parent")
        return orig_open(path, *args, **kwargs)

    d_fd, _ = open_trusted_dir_fd(moved_priv, label="moved priv")
    try:
        monkeypatch.setattr(ic_mod.os, "open", _deny_dotdot)
        with pytest.raises(InputCacheError, match="cannot verify directory ancestry"):
            ic_mod._walk_fd_ancestor_inodes(d_fd)
    finally:
        monkeypatch.undo()
        os.close(d_fd)


def test_r2_h2_corrupt_entry_repair_quarantines_without_recursive_deletion(
    tmp_path: Path,
) -> None:
    alice_repo = tmp_path / "alice-r2-h2"
    rev, tree = _init_git_repo(alice_repo, {"services.yml": (_alice_services_yaml(), 0o644)})
    lock_dir = tmp_path / "priv-r2-h2"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]
    cache = tmp_path / "cache-r2-h2"

    # Plant a corrupt entry containing an untrusted nested subtree (simulating a nested mount).
    cache.mkdir(mode=0o700)
    os.chmod(cache, 0o700)
    corrupt_dir = cache / tree / "nested-mount"
    corrupt_dir.mkdir(parents=True)
    precious = corrupt_dir / "precious.txt"
    precious.write_bytes(b"DO-NOT-DELETE")

    verified = cache_input_from_local_git_repo(alice_repo, locked, cache)
    assert verified.tree == tree
    assert (cache / tree / "services.yml").is_file()
    assert not (cache / tree / "nested-mount").exists()

    # Untrusted old entry MUST be quarantined intact under `.corrupt-*`, NOT recursively deleted!
    quarantined = [p for p in cache.iterdir() if p.name.startswith(f".corrupt-{tree[:12]}-")]
    assert len(quarantined) == 1
    assert (quarantined[0] / "nested-mount" / "precious.txt").read_bytes() == b"DO-NOT-DELETE"


def test_r2_m1_cache_creation_verifies_parent_before_mkdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.input_cache as ic_mod

    priv = tmp_path / "priv-r2-m1"
    priv.mkdir()
    alice_repo = tmp_path / "alice-r2-m1"
    rev, tree = _init_git_repo(alice_repo, {"services.yml": (_alice_services_yaml(), 0o644)})
    lock_p = _write_canonical_lock(
        priv,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]

    parent_dir = tmp_path / "parent-r2-m1"
    parent_dir.mkdir()
    moved_parent = tmp_path / "moved-parent-r2-m1"
    cache_target = parent_dir / "new-level-1" / "inputs"

    # Swap `parent_dir` -> symlink to `priv` RIGHT AFTER `assert_isolated_input_cache_path`
    # and BEFORE `_open_or_create_isolated_cache_dir_fd` calls `os.mkdir`!
    orig_assert = ic_mod.assert_isolated_input_cache_path
    swapped = {"done": False}

    def _swap_before_mkdir(*args: Any, **kwargs: Any) -> Path:
        res = orig_assert(*args, **kwargs)
        if not swapped["done"]:
            swapped["done"] = True
            parent_dir.rename(moved_parent)
            parent_dir.symlink_to(priv)
        return res

    site_fd, site_canonical = open_trusted_dir_fd(priv, label="priv-r2-m1")
    try:
        monkeypatch.setattr(ic_mod, "assert_isolated_input_cache_path", _swap_before_mkdir)
        with pytest.raises(InputCacheError, match="symlink|overlaps site-private"):
            cache_input_from_local_git_repo(
                alice_repo, locked, cache_target, site_root=site_canonical, site_root_fd=site_fd
            )
        assert swapped["done"] is True
        # ZERO directories created inside `priv`!
        assert not (priv / "new-level-1").exists()
    finally:
        monkeypatch.undo()
        os.close(site_fd)


def test_r2_m2_streaming_ls_tree_handles_long_shared_prefix_above_4mib(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.input_cache as ic_mod

    # Build 4,000 short filenames under a 1,100-byte shared directory prefix (~4.6 MiB raw ls-tree output,
    # well within MAX_CACHED_TREE_ENTRIES=4096 and MAX_CACHED_TREE_DEPTH=32!).
    prefix_parts = [f"seg{i:02d}_" + ("x" * 100) for i in range(10)]
    prefix = "/".join(prefix_parts)
    assert len(prefix) > 1050
    oid = "e" * 40
    records = [f"100644 blob {oid}\tservices.yml\x00".encode("ascii")]
    for idx in range(4000):
        records.append(f"100644 blob {oid}\t{prefix}/f{idx:04d}\x00".encode("ascii"))
    stream = b"".join(records)
    assert len(stream) > 4 * 1024 * 1024

    def _fake_run_git_bounded(*args: Any, on_stdout_chunk: Any = None, **kwargs: Any) -> tuple[int, bytes, bytes]:
        assert on_stdout_chunk is not None
        step = 65536
        for off in range(0, len(stream), step):
            on_stdout_chunk(stream[off : off + step])
        return 0, b"", b""

    monkeypatch.setattr(ic_mod, "_run_git_bounded", _fake_run_git_bounded)
    blobs = ic_mod._enumerate_raw_tree_blobs(
        tmp_path, "f" * 40, expected_hash_len=40, label="long-prefix-test"
    )
    assert len(blobs) == 4001

    # Single record exceeding MAX_LS_TREE_RECORD_BYTES is still refused immediately.
    huge_rec = f"100644 blob {oid}\t{'a' * (ic_mod.MAX_LS_TREE_RECORD_BYTES + 16)}\x00".encode("ascii")

    def _fake_huge(*args: Any, on_stdout_chunk: Any = None, **kwargs: Any) -> tuple[int, bytes, bytes]:
        on_stdout_chunk(huge_rec)
        return 0, b"", b""

    monkeypatch.setattr(ic_mod, "_run_git_bounded", _fake_huge)
    with pytest.raises(InputCacheError, match="ls-tree record exceeds"):
        ic_mod._enumerate_raw_tree_blobs(tmp_path, "f" * 40, expected_hash_len=40, label="huge-rec")


def test_r2_l1_cat_file_failure_does_not_leak_binary_stdout_in_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.input_cache as ic_mod

    monkeypatch.setattr(
        ic_mod,
        "_run_git_bounded",
        lambda *args, **kwargs: (1, b"SECRET-BINARY-BLOB-PAYLOAD-XYZ", b""),
    )
    with pytest.raises(InputCacheError) as exc_info:
        ic_mod._read_raw_git_blobs_batch(
            tmp_path, [(b"100644", b"a" * 40, ("services.yml",))], label="l1-test"
        )
    msg = str(exc_info.value)
    assert "exit 1" in msg and "<no stderr>" in msg
    assert "SECRET-BINARY-BLOB-PAYLOAD-XYZ" not in msg


# ---------------------------------------------------------------------------
# 7. PR #130 Round 3 frontier review regressions (H1, L1)
# ---------------------------------------------------------------------------


def test_r3_h1_stage_cleanup_preserves_preexisting_and_replaced_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.input_cache as ic_mod

    alice_repo = tmp_path / "alice-r3-h1"
    rev, tree = _init_git_repo(alice_repo, {"services.yml": (_alice_services_yaml(), 0o644)})
    lock_dir = tmp_path / "priv-r3-h1"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]

    # 1. Failed mkdir (EEXIST): pre-existing directory at stage_name MUST survive untouched!
    cache1 = tmp_path / "cache-r3-h1-eexist"
    cache1.mkdir(mode=0o700)
    os.chmod(cache1, 0o700)
    fixed_stage = f".stage-{tree[:12]}-deadbeef1234"
    preexisting = cache1 / fixed_stage
    preexisting.mkdir()
    (preexisting / "precious.txt").write_bytes(b"PREEXISTING-SURVIVES")

    monkeypatch.setattr(ic_mod.secrets, "token_hex", lambda _n: "deadbeef1234")
    with pytest.raises(InputCacheError, match="cannot create staging directory"):
        cache_input_from_local_git_repo(alice_repo, locked, cache1)
    assert (preexisting / "precious.txt").read_bytes() == b"PREEXISTING-SURVIVES"
    monkeypatch.undo()

    # 2. Replaced stage directory before cleanup: when an already-valid cache entry exists
    #    and stage_name is swapped to an unrelated real directory before cleanup runs,
    #    cleanup MUST detect the inode mismatch and leave the unrelated directory untouched!
    cache2 = tmp_path / "cache-r3-h1-replaced"
    cache_input_from_local_git_repo(alice_repo, locked, cache2)

    fixed_stage2 = f".stage-{tree[:12]}-cafebabe5678"
    moved_stage2 = tmp_path / "moved-stage2"
    unrelated_dir = tmp_path / "unrelated-occupant"
    unrelated_dir.mkdir()
    (unrelated_dir / "unrelated.txt").write_bytes(b"UNRELATED-SURVIVES")

    orig_verify = ic_mod._verify_existing_entry_in_fd
    swapped = {"done": False}

    def _swap_stage_before_existing_return(*args: Any, **kwargs: Any) -> Any:
        if not swapped["done"]:
            swapped["done"] = True
            (cache2 / fixed_stage2).rename(moved_stage2)
            unrelated_dir.rename(cache2 / fixed_stage2)
        return orig_verify(*args, **kwargs)

    monkeypatch.setattr(ic_mod.secrets, "token_hex", lambda _n: "cafebabe5678")
    monkeypatch.setattr(ic_mod, "_verify_existing_entry_in_fd", _swap_stage_before_existing_return)
    res = cache_input_from_local_git_repo(alice_repo, locked, cache2)
    assert swapped["done"] is True
    assert res.tree == tree
    # Unrelated replacement directory and its contents MUST survive completely untouched!
    assert (cache2 / fixed_stage2 / "unrelated.txt").read_bytes() == b"UNRELATED-SURVIVES"
    monkeypatch.undo()


def test_r3_l1_longest_supported_sha256_ls_tree_record_accepted_and_excess_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.input_cache as ic_mod

    # Exact longest supported tree shape: depth 32 (32 dirs + 1 leaf = 33 components of 255 bytes each)
    # -> 8,447-byte relative path + 77-byte SHA-256 ls-tree header = 8,524-byte record!
    assert ic_mod.MAX_TREE_RELPATH_BYTES == 8447
    assert ic_mod.MAX_LS_TREE_RECORD_BYTES == 8524

    sha256_oid = "a" * 64
    dirs = [f"d{i:02d}_" + ("x" * 251) for i in range(ic_mod.MAX_CACHED_TREE_DEPTH)]
    leaf = "f_" + ("y" * 253)
    assert all(len(d.encode("ascii")) == 255 for d in dirs)
    assert len(leaf.encode("ascii")) == 255
    longest_path = "/".join([*dirs, leaf])
    assert len(longest_path.encode("ascii")) == 8447

    longest_rec = f"100755 blob {sha256_oid}\t{longest_path}\x00".encode("ascii")
    assert len(longest_rec) - 1 == 8524  # excluding NUL terminator

    def _fake_longest(*args: Any, on_stdout_chunk: Any = None, **kwargs: Any) -> tuple[int, bytes, bytes]:
        on_stdout_chunk(longest_rec)
        return 0, b"", b""

    monkeypatch.setattr(ic_mod, "_run_git_bounded", _fake_longest)
    blobs = ic_mod._enumerate_raw_tree_blobs(
        tmp_path, "b" * 64, expected_hash_len=64, label="longest-supported-sha256"
    )
    assert len(blobs) == 1 and len(blobs[0][2]) == 33

    # One extra byte on a component (256 bytes -> record 8,525 bytes) MUST be refused!
    too_long_leaf = "f_" + ("y" * 254)
    too_long_rec = f"100755 blob {sha256_oid}\t{'/'.join([*dirs, too_long_leaf])}\x00".encode("ascii")
    assert len(too_long_rec) - 1 == 8525

    def _fake_too_long(*args: Any, on_stdout_chunk: Any = None, **kwargs: Any) -> tuple[int, bytes, bytes]:
        on_stdout_chunk(too_long_rec)
        return 0, b"", b""

    monkeypatch.setattr(ic_mod, "_run_git_bounded", _fake_too_long)
    with pytest.raises(InputCacheError, match="ls-tree record exceeds|exceeds 255 bytes"):
        ic_mod._enumerate_raw_tree_blobs(
            tmp_path, "b" * 64, expected_hash_len=64, label="too-long-sha256"
        )


# ---------------------------------------------------------------------------
# 8. PR #130 Round 4 frontier review regressions (H1 exclusive writer boundary)
# ---------------------------------------------------------------------------


def test_r4_h1_writer_enforces_private_owner_mode_and_acl_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil
    import sys

    import tendcf.input_cache as ic_mod

    alice_repo = tmp_path / "alice-r4-h1"
    rev, tree = _init_git_repo(alice_repo, {"services.yml": (_alice_services_yaml(), 0o644)})
    lock_dir = tmp_path / "priv-r4-h1"
    lock_dir.mkdir()
    lock_p = _write_canonical_lock(
        lock_dir,
        {
            "alice": {
                "type": "git",
                "url": "https://github.com/alice/site-shared",
                "ref": "main",
                "rev": rev,
                "tree": tree,
                "namespace": "alice",
            }
        },
    )
    locked = load_site_lock(lock_p).foreign_by_namespace["alice"]

    # 1. Non-private POSIX modes (group/other write or read) refused BEFORE creating lock or stage!
    for bad_mode in (0o770, 0o777, 0o755):
        bad_cache = tmp_path / f"cache-mode-{oct(bad_mode)}"
        bad_cache.mkdir()
        os.chmod(bad_cache, bad_mode)
        with pytest.raises(InputCacheError, match="non-private input cache path"):
            cache_input_from_local_git_repo(alice_repo, locked, bad_cache)
        assert list(bad_cache.iterdir()) == []

    # 2. Foreign UID owner refused BEFORE creating lock or stage!
    uid_cache = tmp_path / "cache-foreign-uid"
    uid_cache.mkdir(mode=0o700)
    os.chmod(uid_cache, 0o700)
    monkeypatch.setattr(ic_mod.os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(InputCacheError, match="owned by uid"):
        cache_input_from_local_git_repo(alice_repo, locked, uid_cache)
    monkeypatch.undo()
    assert list(uid_cache.iterdir()) == []

    # 3. Non-private pre-existing .cache.lock refused BEFORE creating any stage directory!
    lock_cache = tmp_path / "cache-bad-lock"
    lock_cache.mkdir(mode=0o700)
    os.chmod(lock_cache, 0o700)
    lock_file = lock_cache / ".cache.lock"
    lock_file.write_bytes(b"")
    os.chmod(lock_file, 0o644)
    with pytest.raises(InputCacheError, match="non-private input cache path"):
        cache_input_from_local_git_repo(alice_repo, locked, lock_cache)
    assert [p.name for p in lock_cache.iterdir()] == [".cache.lock"]

    # 4. Real OS ACL check (macOS extended ACL via chmod +a; Linux POSIX ACL via setfacl if available).
    acl_cache = tmp_path / "cache-os-acl"
    acl_cache.mkdir(mode=0o700)
    os.chmod(acl_cache, 0o700)
    if sys.platform == "darwin":
        subprocess.run(["chmod", "+a", "everyone allow list", str(acl_cache)], check=True)
        with pytest.raises(InputCacheError, match="extended ACL"):
            cache_input_from_local_git_repo(alice_repo, locked, acl_cache)
        assert list(acl_cache.iterdir()) == []
        subprocess.run(["chmod", "-N", str(acl_cache)], check=True)
        verified = cache_input_from_local_git_repo(alice_repo, locked, acl_cache)
        assert verified.tree == tree
    elif sys.platform.startswith("linux") and shutil.which("setfacl"):
        proc = subprocess.run(
            ["setfacl", "-m", "other::r-x", str(acl_cache)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            # Ensure POSIX mode bits stay 0700 while an extended/default ACL is present:
            # attach a default ACL so mode bits remain 0700 and ACL check specifically triggers!
            subprocess.run(["setfacl", "-b", str(acl_cache)], check=True)
            os.chmod(acl_cache, 0o700)
            proc_def = subprocess.run(
                ["setfacl", "-d", "-m", "other::rwx", str(acl_cache)],
                capture_output=True,
                text=True,
            )
            if proc_def.returncode == 0:
                with pytest.raises(InputCacheError, match="ACL attribute"):
                    cache_input_from_local_git_repo(alice_repo, locked, acl_cache)
                assert list(acl_cache.iterdir()) == []
                subprocess.run(["setfacl", "-b", str(acl_cache)], check=True)
                os.chmod(acl_cache, 0o700)
                verified = cache_input_from_local_git_repo(alice_repo, locked, acl_cache)
                assert verified.tree == tree


def test_r4_h1_linux_acl_xattr_verifier_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno
    import struct

    import tendcf.input_cache as ic_mod

    def _pack_acl(entries: list[tuple[int, int, int]], *, version: int = 2) -> bytes:
        buf = bytearray(struct.pack("<I", version))
        for tag, perm, ident in entries:
            buf.extend(struct.pack("<HHI", tag, perm, ident))
        return bytes(buf)

    # Minimal 3-entry 0700 POSIX access ACL (USER_OBJ=7, GROUP_OBJ=0, OTHER=0) -> accepted.
    minimal_0700 = _pack_acl([(0x01, 7, 0xFFFFFFFF), (0x04, 0, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF)])
    assert ic_mod._is_minimal_private_posix_acl_xattr(minimal_0700) is True

    # Non-zero GROUP_OBJ perm or extra ACL_USER/ACL_MASK -> rejected.
    group_read = _pack_acl([(0x01, 7, 0xFFFFFFFF), (0x04, 4, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF)])
    assert ic_mod._is_minimal_private_posix_acl_xattr(group_read) is False
    named_user = _pack_acl(
        [
            (0x01, 7, 0xFFFFFFFF),
            (0x02, 7, 1001),
            (0x04, 0, 0xFFFFFFFF),
            (0x10, 7, 0xFFFFFFFF),
            (0x20, 0, 0xFFFFFFFF),
        ]
    )
    assert ic_mod._is_minimal_private_posix_acl_xattr(named_user) is False

    # Exercise `_assert_no_linux_fd_acls` deterministically across platforms.
    fake_xattrs: dict[str, bytes] = {}
    extra_names: list[str] = []

    def _fake_getxattr(_fd: int, name: str) -> bytes:
        if name in fake_xattrs:
            return fake_xattrs[name]
        raise OSError(errno.ENODATA, "No data available")

    def _fake_listxattr(_fd: int) -> list[str]:
        return [*fake_xattrs.keys(), *extra_names]

    monkeypatch.setattr(ic_mod.os, "getxattr", _fake_getxattr, raising=False)
    monkeypatch.setattr(ic_mod.os, "listxattr", _fake_listxattr, raising=False)

    # Clean & minimal-0700 pass.
    ic_mod._assert_no_linux_fd_acls(0, tmp_path)
    fake_xattrs["system.posix_acl_access"] = minimal_0700
    ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Extended POSIX access ACL refused.
    fake_xattrs["system.posix_acl_access"] = named_user
    with pytest.raises(InputCacheError, match="system.posix_acl_access"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Default POSIX ACL refused even when access ACL is minimal.
    fake_xattrs["system.posix_acl_access"] = minimal_0700
    fake_xattrs["system.posix_acl_default"] = minimal_0700
    with pytest.raises(InputCacheError, match="system.posix_acl_default"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # NFSv4 ACL refused.
    fake_xattrs.clear()
    fake_xattrs["system.nfs4_acl"] = b"\x00\x00\x00\x01"
    with pytest.raises(InputCacheError, match="system.nfs4_acl"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Unrecognized system.*acl* xattr refused.
    fake_xattrs.clear()
    extra_names.append("system.custom_acl")
    with pytest.raises(InputCacheError, match="system.custom_acl"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)
    extra_names.clear()

    # Uniformly unsupported xattrs (all getxattr AND listxattr return EOPNOTSUPP) -> accepted.
    monkeypatch.setattr(
        ic_mod.os,
        "getxattr",
        lambda _fd, _name: (_ for _ in ()).throw(OSError(errno.EOPNOTSUPP, "Operation not supported")),
        raising=False,
    )
    monkeypatch.setattr(
        ic_mod.os,
        "listxattr",
        lambda _fd: (_ for _ in ()).throw(OSError(errno.EOPNOTSUPP, "Operation not supported")),
        raising=False,
    )
    ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Mixed result (R6 M1): successful minimal POSIX access ACL read followed by EOPNOTSUPP
    # on listxattr MUST fail closed (contradicts uniformly unsupported filesystem)!
    fake_xattrs.clear()
    fake_xattrs["system.posix_acl_access"] = minimal_0700
    monkeypatch.setattr(ic_mod.os, "getxattr", _fake_getxattr, raising=False)
    monkeypatch.setattr(
        ic_mod.os,
        "listxattr",
        lambda _fd: (_ for _ in ()).throw(OSError(errno.EOPNOTSUPP, "Operation not supported")),
        raising=False,
    )
    with pytest.raises(InputCacheError, match="cannot enumerate xattrs"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Mixed result (R6 M1): ENODATA on getxattr (lookup supported) followed by EOPNOTSUPP
    # on listxattr MUST also fail closed!
    fake_xattrs.clear()
    with pytest.raises(InputCacheError, match="cannot enumerate xattrs"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Listed known ACL attribute whose getxattr could not be validated MUST be refused (R5 M1)!
    monkeypatch.setattr(
        ic_mod.os,
        "getxattr",
        lambda _fd, _name: (_ for _ in ()).throw(OSError(errno.EOPNOTSUPP, "Operation not supported")),
        raising=False,
    )
    monkeypatch.setattr(
        ic_mod.os,
        "listxattr",
        lambda _fd: ["system.posix_acl_access"],
        raising=False,
    )
    with pytest.raises(InputCacheError, match="listed ACL attribute 'system.posix_acl_access' could not be validated"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # ENOSYS from getxattr (e.g. seccomp-filtered syscall) MUST fail closed (R5 M1)!
    monkeypatch.setattr(
        ic_mod.os,
        "getxattr",
        lambda _fd, _name: (_ for _ in ()).throw(OSError(errno.ENOSYS, "Function not implemented")),
        raising=False,
    )
    monkeypatch.setattr(ic_mod.os, "listxattr", lambda _fd: [], raising=False)
    with pytest.raises(InputCacheError, match="cannot inspect ACL xattr"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # ENOSYS from listxattr MUST fail closed (R5 M1)!
    monkeypatch.setattr(
        ic_mod.os,
        "getxattr",
        lambda _fd, _name: (_ for _ in ()).throw(OSError(errno.ENODATA, "No data available")),
        raising=False,
    )
    monkeypatch.setattr(
        ic_mod.os,
        "listxattr",
        lambda _fd: (_ for _ in ()).throw(OSError(errno.ENOSYS, "Function not implemented")),
        raising=False,
    )
    with pytest.raises(InputCacheError, match="cannot enumerate xattrs"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Unavailable os.listxattr API MUST fail closed (R5 M1)!
    monkeypatch.setattr(ic_mod.os, "listxattr", None, raising=False)
    with pytest.raises(InputCacheError, match="os.listxattr unavailable"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)

    # Unexpected OSError (EACCES) fails closed.
    monkeypatch.setattr(ic_mod.os, "listxattr", lambda _fd: [], raising=False)
    monkeypatch.setattr(
        ic_mod.os,
        "getxattr",
        lambda _fd, _name: (_ for _ in ()).throw(OSError(errno.EACCES, "Permission denied")),
        raising=False,
    )
    with pytest.raises(InputCacheError, match="cannot inspect ACL xattr"):
        ic_mod._assert_no_linux_fd_acls(0, tmp_path)
