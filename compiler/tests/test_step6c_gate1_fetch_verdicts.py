"""Step 6c tests: Site trust root, Gate 1 verification, opt-in HTTPS fetch, and D-b recipe verdicts."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf.cli import main as cli_main
from tendcf.import_verdict import (
    AIReviewRecord,
    CeremonyOverrideRecord,
    ImportVerdictError,
    ImportVerdictStore,
    find_verdicts_needing_ai_rescan,
    load_import_verdicts,
    record_recipe_verdict,
    save_import_verdicts,
    scan_nix_source,
    scan_recipe_tree_dir,
    validate_recipe_frontend,
    verify_recipe_verdict,
)
from tendcf.lock_fetch import (
    LockFetchError,
    _online_https_git_cmd,
    _online_https_git_env,
    fetch_locked_input_from_remote,
)
from tendcf.lockfile import load_site_lock
from tendcf.sitemodel import Schemas
from tendcf.trust_root import (
    DEFAULT_TRUST_ROOT,
    SiteTrustRoot,
    TrustRootError,
    canonicalize_git_https_url,
    fetch_github_branch_protection,
    find_and_load_site_trust_root,
    is_without_ai_lowered,
    load_site_trust_root,
    verify_branch_protection_snapshot,
    verify_gate1_pr_invariants,
    verify_gate1_tendcf_pin,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = Schemas(REPO_ROOT / "schema")
NIX_FIXTURES = REPO_ROOT / "tests" / "nix" / "fixtures"


def _write_jcs(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(rfc8785.dumps(data))
    return path


def _make_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _init_git_repo(
    repo: Path,
    files: dict[str, tuple[bytes, int]],
    *,
    branch: str = "main",
) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    subprocess.run(["git", "-C", str(repo), "init", "-b", branch], check=True, env=env, capture_output=True)
    for rel, (content, mode) in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        os.chmod(p, mode)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, env=env, capture_output=True)
    rev = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, env=env).strip()
    tree = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], text=True, env=env).strip()
    return rev, tree


def _alice_services_yaml() -> bytes:
    return (
        "schema_version: 4\n"
        "services:\n"
        "  caddy:\n"
        "    kind: web\n"
        "    command:\n"
        "      - /usr/bin/caddy\n"
        "      - run\n"
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# 1. Site trust root & Gate 1 invariants
# ---------------------------------------------------------------------------


def test_trust_root_canonical_loading_and_rejections(tmp_path: Path) -> None:
    # Default when site-trust-root.json absent
    empty_site = tmp_path / "empty-site"
    empty_site.mkdir()
    assert find_and_load_site_trust_root(empty_site, schemas=SCHEMAS) == DEFAULT_TRUST_ROOT

    # Valid canonical site-trust-root.json
    tr_path = _write_jcs(
        empty_site / "site-trust-root.json",
        {
            "schema_version": 1,
            "tendcf": {
                "url": "https://github.com/frdminc/tendcf",
                "branches": ["master", "release/1.x"],
            },
            "external_import": {"without_ai": "refuse"},
        },
    )
    loaded = find_and_load_site_trust_root(empty_site, schemas=SCHEMAS)
    assert loaded.tendcf_url == "https://github.com/frdminc/tendcf"
    assert loaded.tendcf_branches == ("master", "release/1.x")
    assert loaded.without_ai == "refuse"
    assert loaded.sha256 is not None

    # Trailing newline rejected
    bad_nl = tmp_path / "bad-nl.json"
    bad_nl.write_bytes(tr_path.read_bytes() + b"\n")
    with pytest.raises(TrustRootError, match="trailing newline"):
        load_site_trust_root(bad_nl, schemas=SCHEMAS)

    # Non-canonical formatting rejected
    bad_fmt = tmp_path / "bad-fmt.json"
    bad_fmt.write_text(
        '{"tendcf": {"branches": ["master"], "url": "https://github.com/frdminc/tendcf"}, "schema_version": 1}',
        encoding="utf-8",
    )
    with pytest.raises(TrustRootError, match="canonical RFC 8785"):
        load_site_trust_root(bad_fmt, schemas=SCHEMAS)

    # Symlink rejected
    sym = tmp_path / "sym-tr.json"
    sym.symlink_to(tr_path)
    with pytest.raises(TrustRootError, match="symlink|regular"):
        load_site_trust_root(sym, schemas=SCHEMAS)

    # URL canonicalization & dot-segment refusal
    assert canonicalize_git_https_url("https://GitHub.com:443/FRDMInc/TendCF.git") == "https://github.com/frdminc/tendcf"
    with pytest.raises(TrustRootError, match="\\.\\."):
        canonicalize_git_https_url("https://github.com/frdminc/../evil/tendcf")


def test_gate1_tendcf_pin_and_pr_base_vs_head_invariants(tmp_path: Path) -> None:
    rev1 = "a" * 40
    tree1 = "b" * 40
    rev2 = "c" * 40
    tree2 = "d" * 40

    base_lock_p = _write_jcs(
        tmp_path / "base-lock.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": rev1,
                    "tree": tree1,
                }
            },
        },
    )
    base_lock = load_site_lock(base_lock_p, schemas=SCHEMAS, enforce_exact_name=False)

    # Default trust root accepts master and refs/heads/master
    assert verify_gate1_tendcf_pin(base_lock.inputs["tendcf"], DEFAULT_TRUST_ROOT) == "master"

    # Fork URL refused outright
    fork_lock_p = _write_jcs(
        tmp_path / "fork-lock.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/attacker/tendcf",
                    "ref": "master",
                    "rev": rev1,
                    "tree": tree1,
                }
            },
        },
    )
    fork_lock = load_site_lock(fork_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    with pytest.raises(TrustRootError, match="does not match site trust-root"):
        verify_gate1_tendcf_pin(fork_lock.inputs["tendcf"], DEFAULT_TRUST_ROOT)

    # Tag ref or undeclared branch refused outright
    tag_lock_p = _write_jcs(
        tmp_path / "tag-lock.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "refs/tags/v1.0",
                    "rev": rev1,
                    "tree": tree1,
                }
            },
        },
    )
    tag_lock = load_site_lock(tag_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    with pytest.raises(TrustRootError, match="not an allowed protected branch"):
        verify_gate1_tendcf_pin(tag_lock.inputs["tendcf"], DEFAULT_TRUST_ROOT)

    # PR changing trust root to point at fork AND moving tendcf pin MUST be judged against
    # PROTECTED BASE trust root and REFUSED (never self-authorized by head trust root)!
    head_fork_tr = SiteTrustRoot(
        tendcf_url="https://github.com/attacker/tendcf",
        tendcf_branches=("master",),
        without_ai="warn",
    )
    with pytest.raises(TrustRootError, match="does not match site trust-root"):
        verify_gate1_pr_invariants(
            base_trust_root=DEFAULT_TRUST_ROOT,
            head_trust_root=head_fork_tr,
            base_lock=base_lock,
            head_lock=fork_lock,
        )

    # PR changing trust root (e.g., adding release/1.x) AND bumping tendcf rev on master in SAME PR -> REFUSED!
    head_expanded_tr = SiteTrustRoot(
        tendcf_url="https://github.com/frdminc/tendcf",
        tendcf_branches=("master", "release/1.x"),
        without_ai="warn",
    )
    moved_lock_p = _write_jcs(
        tmp_path / "moved-lock.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": rev2,
                    "tree": tree2,
                }
            },
        },
    )
    moved_lock = load_site_lock(moved_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    with pytest.raises(TrustRootError, match="changes the site trust-root declaration AND moves"):
        verify_gate1_pr_invariants(
            base_trust_root=DEFAULT_TRUST_ROOT,
            head_trust_root=head_expanded_tr,
            base_lock=base_lock,
            head_lock=moved_lock,
        )

    # PR changing ONLY trust root (without moving tendcf pin) succeeds Gate 1 and flags privileged changes!
    assert is_without_ai_lowered("require-human-ack", "warn") is True
    assert is_without_ai_lowered("warn", "refuse") is False
    branch, priv = verify_gate1_pr_invariants(
        base_trust_root=DEFAULT_TRUST_ROOT,
        head_trust_root=head_expanded_tr,
        base_lock=base_lock,
        head_lock=base_lock,
    )
    assert branch == "master"
    assert priv.trust_root_changed is True
    assert priv.without_ai_lowered is True
    assert priv.tendcf_pin_changed is False
    assert priv.requires_ceremony_marker is True


def test_branch_protection_four_rules_and_no_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    good_github_payload = {
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
        "enforce_admins": {"enabled": True},
    }
    res = verify_branch_protection_snapshot(
        good_github_payload, repo="frdminc/tendcf", branch="master"
    )
    assert res.ok is True
    assert res.missing == ()

    # Drop each of the four operator-ruled properties one at a time -> MUST FAIL!
    bad_cases = [
        ({**good_github_payload, "required_pull_request_reviews": None}, "required_review"),
        ({**good_github_payload, "allow_force_pushes": {"enabled": True}}, "no_force_push"),
        ({**good_github_payload, "allow_deletions": {"enabled": True}}, "no_deletion"),
        ({**good_github_payload, "enforce_admins": {"enabled": False}}, "no_admin_bypass"),
    ]
    for bad_payload, expected_missing in bad_cases:
        chk = verify_branch_protection_snapshot(
            bad_payload, repo="frdminc/tendcf", branch="master"
        )
        assert chk.ok is False
        assert expected_missing in chk.missing

    # Non-GitHub URL refused by online GitHub API checker
    with pytest.raises(TrustRootError, match="github.com URLs only"):
        fetch_github_branch_protection("https://forgejo.example.org/org/tendcf", "master")


# ---------------------------------------------------------------------------
# 2. Opt-in HTTPS-only network fetch & Gate 1 Rule 3 provenance
# ---------------------------------------------------------------------------


def test_online_fetch_blocks_non_https_and_forked_tendcf_before_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.lock_fetch as lf_mod

    called = {"fetch": False}

    def _boom(*args: Any, **kwargs: Any) -> None:
        called["fetch"] = True
        raise AssertionError("network fetch must NOT be reached")

    monkeypatch.setattr(lf_mod, "_run_https_fetch", _boom)

    rev = "1" * 40
    tree = "2" * 40
    cache_dir = tmp_path / "cache"

    # Forked tendcf pin refused BEFORE network!
    fork_lock_p = _write_jcs(
        tmp_path / "fork.lock.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/evil/tendcf",
                    "ref": "master",
                    "rev": rev,
                    "tree": tree,
                }
            },
        },
    )
    fork_locked = load_site_lock(fork_lock_p, enforce_exact_name=False).inputs["tendcf"]
    with pytest.raises(TrustRootError, match="does not match site trust-root"):
        fetch_locked_input_from_remote(fork_locked, cache_dir, trust_root=DEFAULT_TRUST_ROOT)
    assert called["fetch"] is False

    # Prove real git binary refuses file:// under our exact _online_https_git_env & cmd!
    src_repo = tmp_path / "src-local"
    _init_git_repo(src_repo, {"services.yml": (_alice_services_yaml(), 0o644)})
    bare = tmp_path / "bare-proto-test.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    env = _online_https_git_env(bare)
    cmd = _online_https_git_cmd(bare, f"file://{src_repo}", "+refs/heads/main:refs/remotes/tendcf/pinned-ref")
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    assert proc.returncode != 0
    assert "file" in proc.stderr.lower() or "protocol" in proc.stderr.lower()


def test_online_fetch_end_to_end_ancestry_and_cache_promotion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.lock_fetch as lf_mod

    # Build a real local git repository with two commits on main + one orphan branch commit.
    upstream = tmp_path / "upstream-alice"
    rev1, tree1 = _init_git_repo(upstream, {"services.yml": (_alice_services_yaml(), 0o644)}, branch="main")
    git_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    # Second commit on main so rev1 is a strict ancestor (not tip!)
    (upstream / "README.md").write_text("tip\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(upstream), "add", "-A"], check=True, env=git_env, capture_output=True)
    subprocess.run(["git", "-C", str(upstream), "commit", "-m", "second"], check=True, env=git_env, capture_output=True)
    tip_rev = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True, env=git_env).strip()

    # Orphan branch commit NOT an ancestor of main!
    subprocess.run(["git", "-C", str(upstream), "checkout", "--orphan", "sneaky"], check=True, env=git_env, capture_output=True)
    (upstream / "services.yml").write_bytes(_alice_services_yaml())
    subprocess.run(["git", "-C", str(upstream), "add", "-A"], check=True, env=git_env, capture_output=True)
    subprocess.run(["git", "-C", str(upstream), "commit", "-m", "orphan"], check=True, env=git_env, capture_output=True)
    orphan_rev = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True, env=git_env).strip()
    orphan_tree = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD^{tree}"], text=True, env=git_env).strip()

    # Redirect ONLY the network transport step to fetch from our local upstream fixture.
    def _local_transport(bare_repo: Path, _url: str, refspec: str, *, timeout: float, label: str) -> None:
        r = subprocess.run(
            ["git", "-C", str(bare_repo), "fetch", "--no-tags", str(upstream), refspec],
            capture_output=True,
            text=True,
            env=git_env,
        )
        if r.returncode != 0:
            raise LockFetchError(r.stderr)

    monkeypatch.setattr(lf_mod, "_run_https_fetch", _local_transport)

    # 1. Valid ancestor commit on main -> fetches, proves ancestry, caches in 0700 input_cache!
    lock_p = _write_jcs(
        tmp_path / "site.lock",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": rev1,
                    "tree": tree1,
                },
                "alice-shared": {
                    "type": "git",
                    "url": "https://github.com/alice/site-shared",
                    "ref": "main",
                    "rev": rev1,
                    "tree": tree1,
                    "namespace": "alice",
                },
            },
        },
    )
    site_lock = load_site_lock(lock_p, schemas=SCHEMAS)
    cache_dir = tmp_path / "fetched-cache"
    res = fetch_locked_input_from_remote(
        site_lock.foreign_by_namespace["alice"],
        cache_dir,
        trust_root=DEFAULT_TRUST_ROOT,
    )
    assert res.rev == rev1
    assert res.ref_tip_commit == tip_rev
    assert res.tree == tree1
    assert res.verified_cache is not None
    assert (cache_dir / tree1 / "services.yml").is_file()

    # 2. Orphan commit NOT reachable from main -> Gate 1 Rule 3 REFUSED!
    bad_lock_p = _write_jcs(
        tmp_path / "bad-orphan.lock",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": rev1,
                    "tree": tree1,
                },
                "alice-shared": {
                    "type": "git",
                    "url": "https://github.com/alice/site-shared",
                    "ref": "main",
                    "rev": orphan_rev,
                    "tree": orphan_tree,
                    "namespace": "alice",
                },
            },
        },
    )
    bad_locked = load_site_lock(bad_lock_p, schemas=SCHEMAS, enforce_exact_name=False).foreign_by_namespace["alice"]
    with pytest.raises(LockFetchError, match="not reachable|NOT an ancestor"):
        fetch_locked_input_from_remote(bad_locked, cache_dir, trust_root=DEFAULT_TRUST_ROOT)


# ---------------------------------------------------------------------------
# 3. D-b executable Nix/Guile recipe scanner & import verdicts
# ---------------------------------------------------------------------------


def test_guile_and_guix_unconditionally_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    recipe_dir = tmp_path / "guile-recipe"
    recipe_dir.mkdir()
    (recipe_dir / "recipe.scm").write_text("(list 1 2)\n", encoding="utf-8")

    for bad_fe in ("guile", "guix", "GUILE", "Guix"):
        with pytest.raises(ImportVerdictError, match="no sandbox design"):
            validate_recipe_frontend(bad_fe)
        with pytest.raises(ImportVerdictError, match="no sandbox design"):
            scan_recipe_tree_dir(recipe_dir, frontend=bad_fe)

    rc = cli_main(["recipe", "scan", str(recipe_dir), "--frontend", "guile"])
    assert rc == 2
    assert "no sandbox design" in capsys.readouterr().err

    rc2 = cli_main(["eval-nix", str(recipe_dir / "recipe.scm"), "--frontend", "guile"])
    assert rc2 == 1
    assert "no sandbox design" in capsys.readouterr().err


def test_nix_static_scanner_against_real_repo_fixtures_and_obfuscations(tmp_path: Path) -> None:
    # 1. Real repo positive fixture PASSES with 0 findings!
    pos_res = scan_recipe_tree_dir(NIX_FIXTURES / "positive")
    assert pos_res.ok is True
    assert pos_res.findings == ()
    assert set(pos_res.scanned_nix_files) == {"helper.nix", "recipe.nix"}
    assert len(pos_res.tree) == 40

    # 2. Every single hostile fixture in tests/nix/fixtures/negative/ MUST FAIL!
    neg_dir = NIX_FIXTURES / "negative"
    # Whole negative directory contains symlink escape-link -> dir-fd walker refuses immediately!
    with pytest.raises(ImportVerdictError, match="symlink"):
        scan_recipe_tree_dir(neg_dir)

    expected_hostile_files = [
        "exec.nix",
        "fetchtarball.nix",
        "fetchurl.nix",
        "ifd.nix",
        "nixpath-lookup.nix",
        "path-outside.nix",
        "read-absolute.nix",
        "read-relative.nix",
        "readdir-outside.nix",
    ]
    for fname in expected_hostile_files:
        text = (neg_dir / fname).read_text(encoding="utf-8")
        findings = scan_nix_source(text, fname)
        assert findings, f"hostile fixture {fname} MUST produce static scan findings"

    # 3. Comments do NOT false-positive, legitimate service paths allowed, obfuscations caught!
    benign = (
        "# builtins.exec derivation https://example.com /etc/passwd\n"
        "/* builtins.fetchurl ../outside <nixpkgs> */\n"
        '{\n  service = "caddy";\n  working_dir = "/var/lib/caddy";\n  data = builtins.readFile ./data.txt;\n}\n'
    )
    assert scan_nix_source(benign, "benign.nix") == []

    obfuscations = [
        'builtins."exec" ["/bin/sh"]',
        'builtins.${"fetch" + "url"} "x"',
        'builtins.getAttr "exec" builtins',
        '"hello ${builtins.exec ["/bin/id"]}"',
        "''multi\n${derivation { name = \"x\"; }}\n''",
        'import (./. + "/../secret.nix")',
        'builtins.readFile "/etc/passwd"',
        'builtins.readFile "../outside/secret.txt"',
    ]
    for idx, src in enumerate(obfuscations):
        assert scan_nix_source(src, f"obf{idx}.nix"), f"obfuscation {idx} ({src}) MUST be flagged"


def test_import_verdict_db_policy_matrix_and_rescan_trigger(tmp_path: Path) -> None:
    store_dir = _make_private_dir(tmp_path / "verdicts-dir")
    verdicts_file = store_dir / "import-verdicts.json"

    good_dir = tmp_path / "good-recipe"
    shutil.copytree(NIX_FIXTURES / "positive", good_dir)

    bad_dir = tmp_path / "bad-recipe"
    bad_dir.mkdir()
    (bad_dir / "recipe.nix").write_text('builtins.exec [ "/bin/echo" "1" ]\n', encoding="utf-8")

    # 1. Record clean recipe with AI accept -> verify passes locally AND in strict_release!
    empty_store = load_import_verdicts(verdicts_file, schemas=SCHEMAS, allow_missing=True)
    store1, v_good, warns = record_recipe_verdict(
        good_dir,
        empty_store,
        ai_status="accept",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Pure local Nix recipe.",
    )
    assert warns == ()
    save_import_verdicts(verdicts_file, store1, schemas=SCHEMAS)

    reloaded = load_import_verdicts(verdicts_file, schemas=SCHEMAS)
    chk = verify_recipe_verdict(good_dir, reloaded, strict_release=True)
    assert chk.accepted is True and chk.overridden is False and chk.needs_ai_rescan is False

    # 2. Tamper with recipe file -> digest mismatch REFUSED!
    (good_dir / "data.txt").write_text("tampered\n", encoding="utf-8")
    with pytest.raises(ImportVerdictError, match="no import verdict bound"):
        verify_recipe_verdict(good_dir, reloaded, strict_release=True)
    (good_dir / "data.txt").write_text((NIX_FIXTURES / "positive" / "data.txt").read_text(), encoding="utf-8")

    # 3. Failed static scan CANNOT be turned into pass by AI accept!
    store2, v_bad, _ = record_recipe_verdict(
        bad_dir,
        reloaded,
        ai_status="accept",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Mistakenly accepted.",
    )
    assert v_bad.static_scan_status == "fail"
    with pytest.raises(ImportVerdictError, match="failed D-b static scan"):
        verify_recipe_verdict(bad_dir, store2, without_ai="warn", strict_release=False)

    # 4. Hand-edited JSON claiming static_scan=pass on a hostile recipe -> LIVE re-scan catches & REFUSES!
    forged_verdict = v_bad.to_dict()
    forged_verdict["static_scan"] = {"status": "pass", "scanner_version": 1, "findings": []}
    forged_path = _write_jcs(
        store_dir / "forged.json",
        {"schema_version": 1, "verdicts": {v_bad.tree: forged_verdict}},
    )
    forged_store = load_import_verdicts(forged_path, schemas=SCHEMAS)
    with pytest.raises(ImportVerdictError, match="failed D-b static scan"):
        verify_recipe_verdict(bad_dir, forged_store)

    # 5. Bound ceremony override DOES override failed static scan (and surfaces overridden=True)!
    override = CeremonyOverrideRecord(
        marker_id="ceremony-2026-11-29-001",
        bound_tree=v_bad.tree,
        reason="Operator reviewed exec fixture for test.",
    )
    store_ov, _, _ = record_recipe_verdict(
        bad_dir,
        reloaded,
        ai_status="reject",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Rejected exec.",
        ceremony_override=override,
    )
    ov_chk = verify_recipe_verdict(bad_dir, store_ov, strict_release=True)
    assert ov_chk.accepted is True and ov_chk.overridden is True
    assert any("CEREMONY-OVERRIDE" in w for w in ov_chk.warnings)

    # 6. Rejecting AI review on clean static scan -> without_ai=warn NEVER overrides!
    store_rej, _, _ = record_recipe_verdict(
        good_dir,
        reloaded,
        ai_status="reject",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Suspicious logic.",
    )
    with pytest.raises(ImportVerdictError, match="rejecting AI review"):
        verify_recipe_verdict(good_dir, store_rej, without_ai="warn", strict_release=False)

    # 7. Unavailable AI + without_ai modes + Job B' strict_release + AI rescan trigger!
    with pytest.raises(ImportVerdictError, match="without_ai is 'refuse'"):
        record_recipe_verdict(
            good_dir,
            empty_store,
            ai_status="unavailable",
            ai_summary="Offline.",
            without_ai="refuse",
        )
    with pytest.raises(ImportVerdictError, match="--human-ack"):
        record_recipe_verdict(
            good_dir,
            empty_store,
            ai_status="unavailable",
            ai_summary="Offline.",
            without_ai="require-human-ack",
            human_ack=False,
        )
    store_noai, _, _ = record_recipe_verdict(
        good_dir,
        empty_store,
        ai_status="unavailable",
        ai_summary="Reviewed by hand, no AI.",
        without_ai="require-human-ack",
        human_ack=True,
    )
    # Local verify passes with needs_ai_rescan=True; strict_release (Job B') REFUSES!
    local_chk = verify_recipe_verdict(
        good_dir, store_noai, without_ai="require-human-ack", strict_release=False
    )
    assert local_chk.accepted is True and local_chk.needs_ai_rescan is True
    with pytest.raises(ImportVerdictError, match="strict release mode"):
        verify_recipe_verdict(good_dir, store_noai, without_ai="warn", strict_release=True)
    assert len(find_verdicts_needing_ai_rescan(store_noai)) == 1

    # Next AI-enabled import triggers rescan callback on prior unavailable entry!
    other_dir = tmp_path / "other-good"
    other_dir.mkdir()
    (other_dir / "recipe.nix").write_text('{ site = "other"; }\n', encoding="utf-8")
    rescanned_trees: list[str] = []

    def _rescan_cb(old_v: Any) -> AIReviewRecord:
        rescanned_trees.append(old_v.tree)
        return AIReviewRecord(
            status="accept",
            reviewer="codex/gpt-6.2-astra",
            summary="Rescanned cleanly with AI.",
            without_ai_mode=None,
            human_ack=False,
        )

    store_after_rescan, _, _ = record_recipe_verdict(
        other_dir,
        store_noai,
        ai_status="accept",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Clean.",
        rescan_pending_cb=_rescan_cb,
    )
    assert rescanned_trees == [v_good.tree]
    assert find_verdicts_needing_ai_rescan(store_after_rescan) == ()
    assert verify_recipe_verdict(good_dir, store_after_rescan, strict_release=True).accepted is True


def test_cli_recipe_lock_gate1_and_eval_nix_verdict_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    store_dir = _make_private_dir(tmp_path / "cli-verdicts")
    verdicts_file = store_dir / "import-verdicts.json"
    recipe_dir = tmp_path / "cli-pos-recipe"
    shutil.copytree(NIX_FIXTURES / "positive", recipe_dir)

    # 1. tendcf recipe scan --json
    assert cli_main(["recipe", "scan", str(recipe_dir), "--json"]) == 0
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["ok"] is True

    # 2. tendcf eval-nix --require-verdict without --verdicts -> REFUSED before launching nix!
    assert cli_main(["eval-nix", str(recipe_dir / "recipe.nix"), "--require-verdict"]) == 1
    assert "requires --verdicts" in capsys.readouterr().err

    # 3. tendcf recipe record -> verify
    rc_rec = cli_main(
        [
            "recipe",
            "record",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_file),
            "--ai-status",
            "accept",
            "--ai-reviewer",
            "codex/gpt-6.2-astra",
            "--ai-summary",
            "Verified clean.",
            "--json",
        ]
    )
    assert rc_rec == 0
    rec_out = json.loads(capsys.readouterr().out)
    assert rec_out["ok"] is True

    rc_ver = cli_main(
        [
            "recipe",
            "verify",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_file),
            "--strict-release",
            "--json",
        ]
    )
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["ok"] is True and ver_out["tree"] == scan_out["tree"]

    # 4. tendcf lock gate1 with branch protection snapshot
    site_dir = tmp_path / "gate1-site"
    site_dir.mkdir()
    _write_jcs(
        site_dir / "site.lock",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": "a" * 40,
                    "tree": "b" * 40,
                }
            },
        },
    )
    bp_file = _write_jcs(
        tmp_path / "bp.json",
        {
            "required_pull_request_reviews": {"required_approving_review_count": 1},
            "allow_force_pushes": {"enabled": False},
            "allow_deletions": {"enabled": False},
            "enforce_admins": {"enabled": True},
        },
    )
    rc_g1 = cli_main(
        [
            "lock",
            "gate1",
            "--site",
            str(site_dir),
            "--branch-protection-file",
            str(bp_file),
            "--json",
        ]
    )
    assert rc_g1 == 0
    g1_out = json.loads(capsys.readouterr().out)
    assert g1_out["ok"] is True
    assert g1_out["matched_tendcf_branch"] == "master"
    assert g1_out["branch_protection"]["no_admin_bypass"] is True

    # 5. Non-private parent dir for save_import_verdicts refused!
    pub_dir = tmp_path / "pub-verdicts"
    pub_dir.mkdir()
    os.chmod(pub_dir, 0o755)
    with pytest.raises(ImportVerdictError, match="non-private"):
        save_import_verdicts(pub_dir / "import-verdicts.json", ImportVerdictStore(verdicts={}), schemas=SCHEMAS)
