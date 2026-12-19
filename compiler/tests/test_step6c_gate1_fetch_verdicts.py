"""Step 6c tests: Site trust root, Gate 1 verification, opt-in HTTPS fetch, and D-b recipe verdicts."""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import sys
import threading
import time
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
    _contains_forbidden_uri_scheme,
    load_import_verdicts,
    record_recipe_verdict,
    save_import_verdicts,
    scan_nix_source,
    scan_recipe_tree_dir,
    update_import_verdicts_atomic,
    validate_recipe_frontend,
    verified_immutable_recipe_snapshot,
    verify_recipe_verdict,
)
from tendcf.lock_fetch import (
    LockFetchError,
    _online_https_git_cmd,
    _online_https_git_env,
    _run_bounded_process,
    fetch_locked_input_from_remote,
)
from tendcf.lockfile import load_site_lock
from tendcf.sitemodel import Schemas
from tendcf.trust_root import (
    DEFAULT_TRUST_ROOT,
    BranchProtectionCheck,
    SiteTrustRoot,
    TrustRootError,
    canonicalize_git_https_url,
    fetch_github_branch_protection,
    find_and_load_site_trust_root,
    load_site_trust_root,
    resolve_effective_without_ai,
    verify_branch_protection_envelope,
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


def _now_utc_str() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
# 1. Site trust root, Gate 1 invariants, branch protection, and H1-H5 / M6
# ---------------------------------------------------------------------------


def test_trust_root_canonical_loading_url_exactness_and_without_ai_floor(tmp_path: Path) -> None:
    empty_site = tmp_path / "empty-site"
    empty_site.mkdir()
    assert find_and_load_site_trust_root(empty_site, schemas=SCHEMAS) == DEFAULT_TRUST_ROOT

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
    assert loaded.tendcf_branches == ("master", "release/1.x")
    assert loaded.without_ai == "refuse"

    # Trailing newline, non-canonical JSON, and symlink rejected
    bad_nl = tmp_path / "bad-nl.json"
    bad_nl.write_bytes(tr_path.read_bytes() + b"\n")
    with pytest.raises(TrustRootError, match="trailing newline"):
        load_site_trust_root(bad_nl, schemas=SCHEMAS)

    bad_fmt = tmp_path / "bad-fmt.json"
    bad_fmt.write_text('{"tendcf":{"branches":["master"],"url":"https://github.com/frdminc/tendcf"},"schema_version":1}', encoding="utf-8")
    with pytest.raises(TrustRootError, match="canonical RFC 8785"):
        load_site_trust_root(bad_fmt, schemas=SCHEMAS)

    sym = tmp_path / "sym-tr.json"
    sym.symlink_to(tr_path)
    with pytest.raises(TrustRootError, match="symlink|regular"):
        load_site_trust_root(sym, schemas=SCHEMAS)

    # H5: GitHub folds case & .git alias; custom hosts preserve exact path and .git suffix!
    assert canonicalize_git_https_url("https://GitHub.com:443/FRDMInc/TendCF.git") == "https://github.com/frdminc/tendcf"
    assert canonicalize_git_https_url("https://git.example.org/Org/Repo.git") == "https://git.example.org/Org/Repo.git"
    assert canonicalize_git_https_url("https://git.example.org/Org/Repo.git") != canonicalize_git_https_url(
        "https://git.example.org/Org/Repo"
    )
    with pytest.raises(TrustRootError, match="\\.\\."):
        canonicalize_git_https_url("https://github.com/frdminc/../evil/tendcf")

    # M6: site without_ai policy is a non-weakenable floor; callers may only tighten!
    assert resolve_effective_without_ai(site_policy="require-human-ack", cli_override=None) == "require-human-ack"
    assert resolve_effective_without_ai(site_policy="require-human-ack", cli_override="refuse") == "refuse"
    with pytest.raises(TrustRootError, match="cannot weaken"):
        resolve_effective_without_ai(site_policy="refuse", cli_override="require-human-ack")
    with pytest.raises(TrustRootError, match="cannot weaken"):
        resolve_effective_without_ai(site_policy="require-human-ack", cli_override="warn")


def test_gate1_pr_invariants_h1_h4_absent_files_and_rollbacks(tmp_path: Path) -> None:
    rev1, tree1 = "a" * 40, "b" * 40
    rev2, tree2 = "c" * 40, "d" * 40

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
    base_lock = load_site_lock(base_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    moved_lock = load_site_lock(moved_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    fork_lock = load_site_lock(fork_lock_p, schemas=SCHEMAS, enforce_exact_name=False)

    assert verify_gate1_tendcf_pin(base_lock.inputs["tendcf"], DEFAULT_TRUST_ROOT) == "master"

    # H1: Adding site-trust-root.json (even matching DEFAULT_TRUST_ROOT) + moving tendcf pin -> REFUSED!
    with pytest.raises(TrustRootError, match="changes the site trust-root declaration AND moves"):
        verify_gate1_pr_invariants(
            base_trust_root=None,
            head_trust_root=DEFAULT_TRUST_ROOT,
            base_lock=base_lock,
            head_lock=moved_lock,
        )

    # H1: PR cannot self-authorize a fork by changing head_trust_root!
    head_fork_tr = SiteTrustRoot(tendcf_url="https://github.com/attacker/tendcf", tendcf_branches=("master",))
    with pytest.raises(TrustRootError, match="does not match site trust-root"):
        verify_gate1_pr_invariants(
            base_trust_root=None,
            head_trust_root=head_fork_tr,
            base_lock=base_lock,
            head_lock=fork_lock,
        )

    # H4: Changed rev WITHOUT descent proof -> requires_ceremony_marker is None (unresolved, NEVER False!)
    _, priv_unres = verify_gate1_pr_invariants(
        base_trust_root=None,
        head_trust_root=None,
        base_lock=base_lock,
        head_lock=moved_lock,
        release_lock=base_lock,
        descent_verified={},
    )
    assert priv_unres.unresolved_descent_pins == ("tendcf",)
    assert priv_unres.requires_ceremony_marker is None

    # H4: Proven rollback (descent_verified["tendcf"] == False) -> non_descendant_pins + requires_ceremony_marker=True!
    _, priv_rb = verify_gate1_pr_invariants(
        base_trust_root=None,
        head_trust_root=None,
        base_lock=base_lock,
        head_lock=moved_lock,
        release_lock=base_lock,
        descent_verified={"tendcf": False},
    )
    assert priv_rb.non_descendant_pins == ("tendcf",)
    assert priv_rb.requires_ceremony_marker is True

    # H4: Proven fast-forward (descent_verified["tendcf"] == True) -> requires_ceremony_marker=False!
    _, priv_ff = verify_gate1_pr_invariants(
        base_trust_root=None,
        head_trust_root=None,
        base_lock=base_lock,
        head_lock=moved_lock,
        release_lock=base_lock,
        descent_verified={"tendcf": True},
    )
    assert priv_ff.non_descendant_pins == ()
    assert priv_ff.unresolved_descent_pins == ()
    assert priv_ff.requires_ceremony_marker is False

    # A2: Three distinct revisions: release=v2, base=v1 (merged rollback), head=v1 (unchanged vs base!)
    # Even though head == base, descent vs previous release (v2) MUST flag non_descendant_pins!
    _, priv_3rev = verify_gate1_pr_invariants(
        base_trust_root=None,
        head_trust_root=None,
        base_lock=base_lock,
        head_lock=base_lock,
        release_lock=moved_lock,
        descent_verified={"tendcf": False},
    )
    assert priv_3rev.non_descendant_pins == ("tendcf",)
    assert priv_3rev.requires_ceremony_marker is True


def test_branch_protection_envelope_identity_freshness_and_full_allowlist_h3() -> None:
    tr = SiteTrustRoot(
        tendcf_url="https://github.com/frdminc/tendcf",
        tendcf_branches=("master", "release/1.x"),
    )
    now = datetime.datetime(2026, 11, 29, 1, 0, 0, tzinfo=datetime.timezone.utc)
    good_master = {
        "url": "https://api.github.com/repos/frdminc/tendcf/branches/master/protection",
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
        "enforce_admins": {"enabled": True},
    }
    good_rel = {
        "url": "https://api.github.com/repos/frdminc/tendcf/branches/release%2F1.x/protection",
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
        "enforce_admins": {"enabled": True},
    }
    envelope = {
        "schema_version": 1,
        "repo": "https://github.com/frdminc/tendcf",
        "run_id": "gh-run-46227364086",
        "checked_at": "2026-11-29T00:55:00Z",
        "branches": {"master": good_master, "release/1.x": good_rel},
    }
    res = verify_branch_protection_envelope(
        envelope, trust_root=tr, expected_run_id="gh-run-46227364086", now=now
    )
    assert set(res.keys()) == {"master", "release/1.x"}

    # A1: Matching repo, branch, and fresh time, but DIFFERENT trusted expected_run_id -> REFUSED!
    with pytest.raises(TrustRootError, match="does not match expected consuming run_id"):
        verify_branch_protection_envelope(
            envelope, trust_root=tr, expected_run_id="gh-run-99999999999", now=now
        )

    # Missing declared branch in allowlist -> REFUSED!
    with pytest.raises(TrustRootError, match="omits declared protected branch 'release/1.x'"):
        verify_branch_protection_envelope(
            {**envelope, "branches": {"master": good_master}}, trust_root=tr, now=now
        )

    # Wrong GitHub payload url (attributing master's protection to release/1.x) -> REFUSED!
    with pytest.raises(TrustRootError, match="does not match expected"):
        verify_branch_protection_envelope(
            {**envelope, "branches": {"master": good_master, "release/1.x": good_master}},
            trust_root=tr,
            now=now,
        )

    # Stale snapshot -> REFUSED!
    with pytest.raises(TrustRootError, match="stale"):
        verify_branch_protection_envelope(
            {**envelope, "checked_at": "2026-11-28T00:00:00Z"}, trust_root=tr, now=now
        )

    # Payload lacking repo/branch identity -> REFUSED!
    no_id_payload = {k: v for k, v in good_master.items() if k != "url"}
    with pytest.raises(TrustRootError, match="lacks repository/branch identity"):
        verify_branch_protection_snapshot(no_id_payload, repo="frdminc/tendcf", branch="master")

    # Non-GitHub URL refused on online GitHub API path
    with pytest.raises(TrustRootError, match="github.com URLs only"):
        fetch_github_branch_protection("https://forgejo.example.org/org/tendcf", "master")


# ---------------------------------------------------------------------------
# 2. Opt-in HTTPS-only fetch, rollback descent, process-group kill & storage cap (H4, H5, M1)
# ---------------------------------------------------------------------------


def test_online_fetch_flags_no_redirects_process_group_kill_and_storage_cap(
    tmp_path: Path,
) -> None:
    bare = tmp_path / "bare.git"
    bare.mkdir()
    cmd = _online_https_git_cmd(bare, "https://github.com/frdminc/tendcf", "+refs/heads/master:refs/remotes/tendcf/pinned-ref")
    # H5: unverified redirects disallowed!
    assert "http.followRedirects=false" in cmd
    assert "protocol.allow=never" in cmd
    assert "protocol.https.allow=always" in cmd
    assert _online_https_git_env(bare)["GIT_ALLOW_PROTOCOL"] == "https"

    # M1: timeout kills entire process group (including child helper subprocess)!
    pid_file = tmp_path / "child.pid"
    killer_script = (
        f"import subprocess, time, pathlib; "
        f"c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(c.pid)); "
        f"time.sleep(60)"
    )
    with pytest.raises(LockFetchError, match="timed out"):
        _run_bounded_process(
            [sys.executable, "-c", f"import sys; {killer_script}"],
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=0.4,
            label="pgid-timeout-test",
        )
    if pid_file.exists():
        child_pid = int(pid_file.read_text().strip())
        time.sleep(0.1)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

    # M1: pack storage cap terminates writer exceeding max_watch_bytes!
    watch_dir = tmp_path / "pack-watch"
    watch_dir.mkdir()
    bloat_script = (
        f"import pathlib, time; "
        f"pathlib.Path({str(watch_dir / 'pack.bin')!r}).write_bytes(b'X' * 65536); "
        f"time.sleep(5)"
    )
    with pytest.raises(LockFetchError, match="exceeded limit"):
        _run_bounded_process(
            [sys.executable, "-c", bloat_script],
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=5.0,
            label="pack-cap-test",
            watch_dir=watch_dir,
            max_watch_bytes=4096,
        )


def test_online_fetch_descent_and_full_gate1_pass_vs_partial_h2_h4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.lock_fetch as lf_mod

    upstream = tmp_path / "upstream-tendcf"
    rev1, tree1 = _init_git_repo(upstream, {"README.md": (b"v1\n", 0o644)}, branch="master")
    git_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    (upstream / "README.md").write_bytes(b"v2\n")
    subprocess.run(["git", "-C", str(upstream), "add", "-A"], check=True, env=git_env, capture_output=True)
    subprocess.run(["git", "-C", str(upstream), "commit", "-m", "v2"], check=True, env=git_env, capture_output=True)
    rev2 = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True, env=git_env).strip()
    tree2 = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD^{tree}"], text=True, env=git_env).strip()

    def _local_transport(bare_repo: Path, _url: str, refspec: str, *, timeout: float, label: str, max_repo_bytes: int = 0) -> None:
        r = subprocess.run(["git", "-C", str(bare_repo), "fetch", "--no-tags", str(upstream), refspec], capture_output=True, text=True, env=git_env)
        if r.returncode != 0:
            raise LockFetchError(r.stderr)

    monkeypatch.setattr(lf_mod, "_run_https_fetch", _local_transport)

    site_dir = tmp_path / "site-g1"
    lock_v1_p = _write_jcs(
        site_dir / "lock-v1.json",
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
    lock_v2_p = _write_jcs(
        site_dir / "lock-v2.json",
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
    bp_env_p = _write_jcs(
        tmp_path / "bp-env.json",
        {
            "schema_version": 1,
            "repo": "https://github.com/frdminc/tendcf",
            "run_id": "run-1",
            "checked_at": _now_utc_str(),
            "branches": {
                "master": {
                    "url": "https://api.github.com/repos/frdminc/tendcf/branches/master/protection",
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "allow_force_pushes": {"enabled": False},
                    "allow_deletions": {"enabled": False},
                    "enforce_admins": {"enabled": True},
                }
            },
        },
    )
    cache_dir = tmp_path / "g1-cache"

    # H2: Partial offline run WITHOUT --allow-partial REFUSES (exit 1)!
    rc_fail = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v2_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--input-cache",
            str(cache_dir),
        ]
    )
    assert rc_fail == 1
    assert "Gate 1 incomplete" in capsys.readouterr().err

    # H2: Partial run WITH --allow-partial returns status="partial", gate1_complete=False!
    rc_part = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v2_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--input-cache",
            str(cache_dir),
            "--allow-partial",
            "--json",
        ]
    )
    assert rc_part == 0
    part_out = json.loads(capsys.readouterr().out)
    assert part_out["status"] == "partial"
    assert part_out["gate1_complete"] is False
    assert part_out["privileged_changes"]["requires_ceremony_marker"] == "unresolved"

    # A1 + R3 A2: Offline branch protection envelope ALWAYS lacks cryptographic producer provenance;
    # without --expected-run-id both provenance and run_binding are incomplete!
    rc_no_run = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v2_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--base-is-previous-release",
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--branch-protection-file",
            str(bp_env_p),
            "--fetch",
            "--input-cache",
            str(cache_dir),
            "--allow-partial",
            "--json",
        ]
    )
    assert rc_no_run == 0
    no_run_out = json.loads(capsys.readouterr().out)
    assert no_run_out["status"] == "partial"
    assert no_run_out["branch_protection_source"] == "offline_snapshot_unauthenticated"
    assert "branch_protection_provenance" in no_run_out["incomplete_checks"]
    assert "branch_protection_run_binding" in no_run_out["incomplete_checks"]

    # R3 A2: Even WITH matching --expected-run-id, an offline JSON file refuses full pass
    # without --allow-partial (matching run_id is correlation, NOT producer provenance).
    rc_off_strict = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v2_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--base-is-previous-release",
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--branch-protection-file",
            str(bp_env_p),
            "--expected-run-id",
            "run-1",
            "--fetch",
            "--input-cache",
            str(cache_dir),
        ]
    )
    assert rc_off_strict == 1
    assert "branch_protection_provenance" in capsys.readouterr().err

    # With --allow-partial and matching --expected-run-id, run_binding clears while provenance stays partial.
    rc_off_part = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v2_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--base-is-previous-release",
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--branch-protection-file",
            str(bp_env_p),
            "--expected-run-id",
            "run-1",
            "--fetch",
            "--input-cache",
            str(cache_dir),
            "--allow-partial",
            "--json",
        ]
    )
    assert rc_off_part == 0
    off_part_out = json.loads(capsys.readouterr().out)
    assert off_part_out["status"] == "partial"
    assert off_part_out["gate1_complete"] is False
    assert off_part_out["incomplete_checks"] == ["branch_protection_provenance"]

    # R3 A2 + H2 + H4: Full Gate 1 fast-forward (v1 -> v2) WITH live online --check-branch-protection -> PASSED!
    monkeypatch.setattr(
        "tendcf.lock_cli.fetch_all_github_branch_protections",
        lambda tr: {
            "master": BranchProtectionCheck(
                repo="frdminc/tendcf",
                branch="master",
                required_review=True,
                no_force_push=True,
                no_deletion=True,
                no_admin_bypass=True,
                missing=(),
                checked_at=_now_utc_str(),
                run_id=None,
            )
        },
    )
    rc_pass = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v2_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--base-is-previous-release",
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--check-branch-protection",
            "--fetch",
            "--input-cache",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc_pass == 0
    pass_out = json.loads(capsys.readouterr().out)
    assert pass_out["status"] == "passed"
    assert pass_out["gate1_complete"] is True
    assert pass_out["incomplete_checks"] == []
    assert pass_out["branch_protection_source"] == "online_api"
    assert pass_out["release_baseline"] == "base_is_previous_release"
    assert pass_out["privileged_changes"]["requires_ceremony_marker"] is False

    # H4 + A2: Rollback (release=v2, base=v1, head=v1) proves non-descendant pin even when head == base!
    rc_rb = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v1_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--previous-release-lock",
            str(lock_v2_p),
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--check-branch-protection",
            "--fetch",
            "--input-cache",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc_rb == 0
    rb_out = json.loads(capsys.readouterr().out)
    assert rb_out["release_baseline"] == "previous_release_lock"
    assert rb_out["privileged_changes"]["non_descendant_pins"] == ["tendcf"]
    assert rb_out["privileged_changes"]["requires_ceremony_marker"] is True

    # R3 A4: --first-release distinguishes unauthenticated first-release bootstrap from missing prior release!
    rc_first_fail = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v1_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--first-release",
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--check-branch-protection",
            "--fetch",
            "--input-cache",
            str(cache_dir),
        ]
    )
    assert rc_first_fail == 1
    assert "first_release_bootstrap_attestation" in capsys.readouterr().err

    rc_first_part = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_v1_p),
            "--base-site-lock",
            str(lock_v1_p),
            "--first-release",
            "--base-trust-root-absent",
            "--head-trust-root-absent",
            "--check-branch-protection",
            "--fetch",
            "--input-cache",
            str(cache_dir),
            "--allow-partial",
            "--json",
        ]
    )
    assert rc_first_part == 0
    first_out = json.loads(capsys.readouterr().out)
    assert first_out["status"] == "partial"
    assert first_out["release_baseline"] == "first_release_unauthenticated"
    assert first_out["incomplete_checks"] == ["first_release_bootstrap_attestation"]
    assert first_out["privileged_changes"]["unresolved_descent_pins"] == []
    assert first_out["privileged_changes"]["requires_ceremony_marker"] is False

    # R3 A6: Unicode or whitespace in --expected-run-id returns clean exit 1 (no uncaught TypeError)!
    for bad_run_id in ("run-é", " run-1", "run-1 "):
        rc_bad_id = cli_main(
            [
                "lock",
                "gate1",
                "--site-lock",
                str(lock_v2_p),
                "--base-site-lock",
                str(lock_v1_p),
                "--base-is-previous-release",
                "--base-trust-root-absent",
                "--head-trust-root-absent",
                "--branch-protection-file",
                str(bp_env_p),
                "--expected-run-id",
                bad_run_id,
                "--allow-partial",
            ]
        )
        assert rc_bad_id == 1
        assert "REFUSED" in capsys.readouterr().err

    # A5: Missing old release commit (merge-base exit 128) -> is_descendant=None (unresolved, NOT False)!
    missing_rev = "f" * 40
    locked_v2 = load_site_lock(lock_v2_p, schemas=SCHEMAS, enforce_exact_name=False).inputs["tendcf"]
    res_err = fetch_locked_input_from_remote(
        locked_v2, cache_dir, trust_root=DEFAULT_TRUST_ROOT, previous_rev=missing_rev
    )
    assert res_err.is_descendant_of_previous is None


# ---------------------------------------------------------------------------
# 3. D-b Nix/Guile scanner, immutable snapshot, verdicts, and H6-H10 / M2-M6
# ---------------------------------------------------------------------------


def test_guile_refused_and_fail_closed_nix_scanner_h9_m5(tmp_path: Path) -> None:
    for bad_fe in ("guile", "guix"):
        with pytest.raises(ImportVerdictError, match="no sandbox design"):
            validate_recipe_frontend(bad_fe)

    # Real repo positive fixture PASSES!
    pos_res = scan_recipe_tree_dir(NIX_FIXTURES / "positive")
    assert pos_res.ok is True

    # Real repo negative fixtures ALL FAIL!
    with pytest.raises(ImportVerdictError, match="symlink"):
        scan_recipe_tree_dir(NIX_FIXTURES / "negative")
    for fname in (
        "exec.nix",
        "fetchtarball.nix",
        "fetchurl.nix",
        "ifd.nix",
        "nixpath-lookup.nix",
        "path-outside.nix",
        "read-absolute.nix",
        "read-relative.nix",
        "readdir-outside.nix",
    ):
        assert scan_nix_source((NIX_FIXTURES / "negative" / fname).read_text(encoding="utf-8"), fname)

    # H9: Non-.nix entrypoint and non-.nix transitive import target ARE scanned and flagged!
    sneaky_dir = tmp_path / "sneaky-non-nix"
    sneaky_dir.mkdir()
    (sneaky_dir / "payload.dat").write_text('builtins.exec [ "/bin/id" ]\n', encoding="utf-8")
    (sneaky_dir / "recipe.nix").write_text("import ./payload.dat\n", encoding="utf-8")
    sneaky_res = scan_recipe_tree_dir(sneaky_dir)
    assert sneaky_res.ok is False
    assert "payload.dat" in sneaky_res.scanned_nix_files
    assert any(f.file == "payload.dat" for f in sneaky_res.findings)

    # H9: Explicit non-.nix entrypoint scanned even if no .nix files exist!
    entry_dir = tmp_path / "non-nix-entry"
    entry_dir.mkdir()
    (entry_dir / "main.txt").write_text("builtins.unknownFutureEscape 1\n", encoding="utf-8")
    entry_res = scan_recipe_tree_dir(entry_dir, entry_relpath="main.txt")
    assert entry_res.ok is False
    assert any(f.rule == "disallowed-builtin" for f in entry_res.findings)

    # H9: Fail-closed on with builtins, dynamic import, variable readFile arg, unknown builtin, path arithmetic
    for idx, src in enumerate(
        [
            "with builtins; exec []",
            "builtins.unknownFutureBuiltin 1",
            "let p = ./data.txt; in builtins.readFile p",
            "let x = ./helper.nix; in import x",
            '"" + ./data.txt',
            '"${./data.txt}"',
            "builtins.path { path = ./data.txt; name = \"x\"; }",
        ]
    ):
        assert scan_nix_source(src, f"h9_{idx}.nix"), f"H9 case {idx} ({src}) MUST fail closed"

    # A4: First-class uses in Nix lists or as function args MUST be rejected; parenthesized app allowed!
    for idx, src in enumerate(
        [
            "[ import ./helper.nix ]",
            "[ builtins.readFile ./data.txt ]",
            "let f = foo import ./helper.nix; in f",
        ]
    ):
        a4_findings = scan_nix_source(src, f"a4_{idx}.nix")
        assert any(f.rule == "first-class-restricted-op" for f in a4_findings), f"A4 case {src}"
    # Parenthesized application inside a list is a real application, NOT two list elements!
    assert scan_nix_source("[ (import ./helper.nix) (builtins.readFile ./data.txt) ]", "a4_ok.nix") == []

    # A7: Dotted attribute chain (no URI) tokenizes in O(n) with zero quadratic backtracking!
    dotted = ".".join(["attr"] * 40_000)
    t_dot = time.monotonic()
    assert scan_nix_source(dotted, "dotted.nix") == []
    assert (time.monotonic() - t_dot) < 1.5

    # A8: Empty/no-.nix recipe tree without --entry MUST NOT pass static scan!
    no_nix_dir = tmp_path / "no-nix-tree"
    no_nix_dir.mkdir()
    (no_nix_dir / "readme.txt").write_text("just text\n", encoding="utf-8")
    empty_scan = scan_recipe_tree_dir(no_nix_dir)
    assert empty_scan.ok is False
    assert any(f.rule == "empty-recipe-tree" for f in empty_scan.findings)

    # M5: O(n) tokenizer handles large source rapidly and caps excessive tokens cleanly!
    many_idents = " ".join(["a"] * 260_000)
    t0 = time.monotonic()
    m5_findings = scan_nix_source(many_idents, "big.nix")
    assert (time.monotonic() - t0) < 5.0
    assert any(f.rule == "token-budget-exceeded" for f in m5_findings)


def test_h6_h7_h8_unauthenticated_override_strict_live_ai_and_immutable_snapshot(
    tmp_path: Path,
) -> None:
    store_dir = _make_private_dir(tmp_path / "verdicts-h678")
    verdicts_file = store_dir / "import-verdicts.json"

    good_dir = tmp_path / "good-h678"
    shutil.copytree(NIX_FIXTURES / "positive", good_dir)
    bad_dir = tmp_path / "bad-h678"
    bad_dir.mkdir()
    (bad_dir / "recipe.nix").write_text('builtins.exec [ "/bin/echo" "1" ]\n', encoding="utf-8")

    empty = load_import_verdicts(verdicts_file, schemas=SCHEMAS, allow_missing=True)
    store1, v_good, _ = record_recipe_verdict(
        good_dir,
        empty,
        ai_status="accept",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Pure local Nix recipe.",
    )
    save_import_verdicts(verdicts_file, store1, schemas=SCHEMAS)
    reloaded = load_import_verdicts(verdicts_file, schemas=SCHEMAS)

    # H7: strict_release (Job B') NEVER trusts stored advisory AI accept without live_ai_reviewer!
    with pytest.raises(ImportVerdictError, match="never trusts advisory stored AI verdicts"):
        verify_recipe_verdict(good_dir, reloaded, strict_release=True)

    # H7: strict_release succeeds ONLY when live_ai_reviewer returns accept on the verified scan
    # and its reviewer family is in the CI-fixed allowed_reviewer_families (E7)!
    live_chk = verify_recipe_verdict(
        good_dir,
        reloaded,
        strict_release=True,
        live_ai_reviewer=lambda scan: AIReviewRecord(
            status="accept",
            reviewer="codex/gpt-6.3-astra",
            summary=f"Live verified {scan.tree[:12]}",
            without_ai_mode=None,
            human_ack=False,
        ),
        allowed_reviewer_families=["openai"],
    )
    assert live_chk.accepted is True and live_chk.advisory_ai_verdict is False

    # A3: Clean static scan + recorded AI reject + fresh live AI accept MUST REFUSE without ceremony!
    store_rec_rej, _, _ = record_recipe_verdict(
        good_dir,
        reloaded,
        ai_status="reject",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Previously rejected.",
    )
    with pytest.raises(ImportVerdictError, match="recorded rejecting AI review"):
        verify_recipe_verdict(
            good_dir,
            store_rec_rej,
            strict_release=True,
            live_ai_reviewer=lambda scan: AIReviewRecord(
                status="accept",
                reviewer="codex/gpt-6.3-astra",
                summary=f"Fresh accept {scan.tree[:12]}",
                without_ai_mode=None,
                human_ack=False,
            ),
            allowed_reviewer_families=["openai"],
        )

    # H6: Self-asserted ceremony_override in JSON is IGNORED and REFUSED without independent verifier!
    bad_scan = scan_recipe_tree_dir(bad_dir)
    fake_ov = CeremonyOverrideRecord(
        marker_id="ceremony-2026-11-29-001",
        bound_tree=bad_scan.tree,
        reason="Self-asserted override.",
    )
    store_ov, _, _ = record_recipe_verdict(
        bad_dir,
        reloaded,
        ai_status="reject",
        ai_reviewer="codex/gpt-6.2-astra",
        ai_summary="Rejected exec.",
        ceremony_override=fake_ov,
    )
    with pytest.raises(ImportVerdictError, match="unauthenticated ceremony_override"):
        verify_recipe_verdict(bad_dir, store_ov)

    # H6: Only an explicit independent ceremony_verifier authenticating the exact tree passes!
    auth_chk = verify_recipe_verdict(
        bad_dir,
        store_ov,
        ceremony_verifier=lambda ov, tree: ov.marker_id == "ceremony-2026-11-29-001" and ov.bound_tree == tree,
    )
    assert auth_chk.accepted is True and auth_chk.overridden is True

    # H8: verified_immutable_recipe_snapshot yields read-only (0500/0400) copy unaffected by source mutation!
    with verified_immutable_recipe_snapshot(
        good_dir,
        entry_relpath="recipe.nix",
        store=reloaded,
        strict_release=False,
    ) as (snap_root, snap_entry, chk):
        assert chk.tree == v_good.tree
        orig_bytes = snap_entry.read_bytes()
        # Mutate the mutable source tree while snapshot is live -> snapshot bytes remain untouched!
        (good_dir / "recipe.nix").write_text('builtins.exec [ "/bin/evil" ]\n', encoding="utf-8")
        assert snap_entry.read_bytes() == orig_bytes
        assert (os.stat(snap_root).st_mode & 0o222) == 0
        assert (os.stat(snap_entry).st_mode & 0o222) == 0


def test_m2_m3_m4_m6_h10_cli_roundtrips_rescan_concurrency_and_strict_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    store_dir = _make_private_dir(tmp_path / "cli-store-m2346")
    verdicts_file = store_dir / "import-verdicts.json"

    r1 = tmp_path / "recipe-1"
    shutil.copytree(NIX_FIXTURES / "positive", r1)
    r2 = tmp_path / "recipe-2"
    r2.mkdir()
    (r2 / "recipe.nix").write_text('{ site = "two"; }\n', encoding="utf-8")

    # M2: Positive schema-validated CLI persistence round-trips for BOTH require-human-ack AND warn!
    tr_warn = _write_jcs(
        tmp_path / "tr-warn.json",
        {
            "schema_version": 1,
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
            "external_import": {"without_ai": "warn"},
        },
    )
    tr_refuse = _write_jcs(
        tmp_path / "tr-refuse.json",
        {
            "schema_version": 1,
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
            "external_import": {"without_ai": "refuse"},
        },
    )

    # M6: Site trust root with refuse forbids weakening via --without-ai warn!
    rc_weak = cli_main(
        [
            "recipe",
            "record",
            str(r1),
            "--verdicts",
            str(verdicts_file),
            "--trust-root",
            str(tr_refuse),
            "--without-ai",
            "warn",
            "--ai-status",
            "unavailable",
            "--ai-summary",
            "Offline.",
        ]
    )
    assert rc_weak == 2
    assert "cannot weaken" in capsys.readouterr().err

    # M2: warn round-trip through schema-enabled CLI (reviewer=null validates cleanly!)
    rc_warn = cli_main(
        [
            "recipe",
            "record",
            str(r1),
            "--verdicts",
            str(verdicts_file),
            "--trust-root",
            str(tr_warn),
            "--ai-status",
            "unavailable",
            "--ai-summary",
            "No AI reachable (warn mode).",
            "--json",
        ]
    )
    assert rc_warn == 0
    assert json.loads(capsys.readouterr().out)["verdict"]["ai_review"]["reviewer"] is None

    # M2: require-human-ack round-trip through schema-enabled CLI (explicit --default-trust-root)
    rc_ack = cli_main(
        [
            "recipe",
            "record",
            str(r1),
            "--verdicts",
            str(verdicts_file),
            "--default-trust-root",
            "--ai-status",
            "unavailable",
            "--human-ack",
            "--ai-summary",
            "Reviewed by hand, no AI.",
            "--json",
        ]
    )
    assert rc_ack == 0
    ack_out = json.loads(capsys.readouterr().out)
    assert ack_out["verdict"]["ai_review"]["human_ack"] is True
    r1_tree = ack_out["verdict"]["tree"]

    # A6: Active workspace site configured with refuse MUST be enforced when --trust-root/--site omitted!
    ops_root = tmp_path / "ops-a6"
    site_priv = ops_root / "tendcf-private-demo"
    _write_jcs(
        site_priv / "site-trust-root.json",
        {
            "schema_version": 1,
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
            "external_import": {"without_ai": "refuse"},
        },
    )
    monkeypatch.setenv("TENDCF_OPS_ROOT", str(ops_root))
    monkeypatch.setenv("TENDCF_SITE", "demo")
    rc_a6 = cli_main(
        [
            "recipe",
            "record",
            str(r1),
            "--verdicts",
            str(verdicts_file),
            "--ai-status",
            "unavailable",
            "--human-ack",
            "--ai-summary",
            "Should be refused by active workspace refuse floor.",
        ]
    )
    assert rc_a6 == 2
    assert "without_ai is 'refuse'" in capsys.readouterr().err
    monkeypatch.delenv("TENDCF_OPS_ROOT", raising=False)
    monkeypatch.delenv("TENDCF_SITE", raising=False)

    # A8: tendcf recipe record --entry scans a non-.nix entrypoint!
    non_nix_rec = tmp_path / "non-nix-rec"
    non_nix_rec.mkdir()
    (non_nix_rec / "main.txt").write_text('{ site = "non-nix"; }\n', encoding="utf-8")
    rc_entry = cli_main(
        [
            "recipe",
            "record",
            str(non_nix_rec),
            "--entry",
            "main.txt",
            "--verdicts",
            str(store_dir / "entry-verdicts.json"),
            "--default-trust-root",
            "--ai-status",
            "accept",
            "--ai-reviewer",
            "codex/gpt-6.2-astra",
            "--ai-summary",
            "Clean non-.nix entry.",
            "--json",
        ]
    )
    assert rc_entry == 0
    assert json.loads(capsys.readouterr().out)["verdict"]["static_scan"]["status"] == "pass"

    # M3: Recording r2 with AI present while r1 still lacks AI review returns exit 1 (rescan_required=True)!
    rc_inc = cli_main(
        [
            "recipe",
            "record",
            str(r2),
            "--verdicts",
            str(verdicts_file),
            "--default-trust-root",
            "--ai-status",
            "accept",
            "--ai-reviewer",
            "codex/gpt-6.2-astra",
            "--ai-summary",
            "Clean r2.",
            "--json",
        ]
    )
    assert rc_inc == 1
    inc_out = json.loads(capsys.readouterr().out)
    assert inc_out["ok"] is False
    assert inc_out["rescan_required"] is True
    assert inc_out["rescan_pending_trees"] == [r1_tree]

    # Re-recording r1 with AI clears all pending trees -> exit 0, ok=True!
    rc_done = cli_main(
        [
            "recipe",
            "record",
            str(r1),
            "--verdicts",
            str(verdicts_file),
            "--default-trust-root",
            "--ai-status",
            "accept",
            "--ai-reviewer",
            "codex/gpt-6.2-astra",
            "--ai-summary",
            "Rescanned r1 cleanly.",
            "--json",
        ]
    )
    assert rc_done == 0
    done_out = json.loads(capsys.readouterr().out)
    assert done_out["ok"] is True and done_out["rescan_pending_trees"] == []

    # H10: eval-nix --strict-release refuses $TENDCF_DIR BEFORE loading schemas or plugin!
    monkeypatch.setenv("TENDCF_DIR", str(tmp_path / "attacker-tendcf"))
    rc_env = cli_main(
        [
            "eval-nix",
            str(r1 / "recipe.nix"),
            "--verdicts",
            str(verdicts_file),
            "--strict-release",
        ]
    )
    assert rc_env == 1
    assert "TENDCF_DIR" in capsys.readouterr().err
    monkeypatch.delenv("TENDCF_DIR", raising=False)

    # M4: Concurrent flock-serialized updates preserve BOTH verdicts with zero lost updates!
    conc_file = store_dir / "concurrent-verdicts.json"
    errors: list[Exception] = []

    def _writer(target: Path, summary: str) -> None:
        try:
            def _mut(cur: ImportVerdictStore) -> tuple[ImportVerdictStore, None]:
                ns, _, _ = record_recipe_verdict(
                    target,
                    cur,
                    ai_status="accept",
                    ai_reviewer="codex/gpt-6.2-astra",
                    ai_summary=summary,
                )
                return ns, None

            update_import_verdicts_atomic(conc_file, _mut, schemas=SCHEMAS)
        except Exception as exc:  # noqa: BLE001  Forward worker failures to the parent test.
            errors.append(exc)

    t1 = threading.Thread(target=_writer, args=(r1, "t1"))
    t2 = threading.Thread(target=_writer, args=(r2, "t2"))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert errors == []
    final_store = load_import_verdicts(conc_file, schemas=SCHEMAS)
    assert len(final_store.verdicts) == 2


def test_round3_regressions_a1_a3_a4_a5_a6(tmp_path: Path) -> None:
    """Dedicated regressions for PR #131 Round 3 findings A1, A3, A4, A5, A6."""
    # R3 A1: Three-revision restoration where head == release but PR adds an input or restores a URL removed/changed on base.
    rel_lock_p = _write_jcs(
        tmp_path / "r3-rel.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "refs/heads/master",
                    "rev": "1" * 40,
                    "tree": "2" * 40,
                },
                "ext": {
                    "type": "git",
                    "url": "https://github.com/example/ext-a",
                    "ref": "refs/heads/main",
                    "rev": "3" * 40,
                    "tree": "4" * 40,
                },
            },
        },
    )
    base_removed_p = _write_jcs(
        tmp_path / "r3-base-removed.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "refs/heads/master",
                    "rev": "1" * 40,
                    "tree": "2" * 40,
                },
            },
        },
    )
    base_url_changed_p = _write_jcs(
        tmp_path / "r3-base-url.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "refs/heads/master",
                    "rev": "1" * 40,
                    "tree": "2" * 40,
                },
                "ext": {
                    "type": "git",
                    "url": "https://github.com/example/ext-b",
                    "ref": "refs/heads/main",
                    "rev": "3" * 40,
                    "tree": "4" * 40,
                },
            },
        },
    )
    rel_lock = load_site_lock(rel_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    base_removed = load_site_lock(base_removed_p, schemas=SCHEMAS, enforce_exact_name=False)
    base_url_changed = load_site_lock(base_url_changed_p, schemas=SCHEMAS, enforce_exact_name=False)

    # Head is identical to release_lock, yet PR restores removed foreign input `ext` relative to base!
    _, priv_restore_in = verify_gate1_pr_invariants(
        base_trust_root=None,
        head_trust_root=None,
        base_lock=base_removed,
        head_lock=rel_lock,
        release_lock=rel_lock,
        descent_verified={"tendcf": True, "ext": True},
    )
    assert priv_restore_in.added_inputs == ("ext",)
    assert priv_restore_in.requires_ceremony_marker is True

    # Head is identical to release_lock, yet PR restores `ext` URL from ext-b back to ext-a relative to base!
    _, priv_restore_url = verify_gate1_pr_invariants(
        base_trust_root=None,
        head_trust_root=None,
        base_lock=base_url_changed,
        head_lock=rel_lock,
        release_lock=rel_lock,
        descent_verified={"tendcf": True, "ext": True},
    )
    assert priv_restore_url.changed_urls == ("ext",)
    assert priv_restore_url.requires_ceremony_marker is True

    # R3 A4: first_release=True mutually exclusive with release_lock; distinguishes first release from missing.
    with pytest.raises(TrustRootError, match="mutually exclusive"):
        verify_gate1_pr_invariants(
            base_trust_root=None,
            head_trust_root=None,
            base_lock=base_removed,
            head_lock=base_removed,
            release_lock=base_removed,
            first_release=True,
        )
    _, priv_first = verify_gate1_pr_invariants(
        base_trust_root=None,
        head_trust_root=None,
        base_lock=base_removed,
        head_lock=base_removed,
        release_lock=None,
        first_release=True,
    )
    assert priv_first.unresolved_descent_pins == ()
    assert priv_first.requires_ceremony_marker is False

    # R3 A6: Unicode and whitespace run_id / expected_run_id raise TrustRootError (never TypeError)!
    now = datetime.datetime(2026, 11, 29, 12, 0, 0, tzinfo=datetime.timezone.utc)
    good_branch = {
        "url": "https://api.github.com/repos/frdminc/tendcf/branches/master/protection",
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
        "enforce_admins": {"enabled": True},
    }
    for bad_env_id in ("run-é", " run-1", "run-1 ", ""):
        with pytest.raises(TrustRootError, match="run_id"):
            verify_branch_protection_envelope(
                {
                    "schema_version": 1,
                    "repo": "https://github.com/frdminc/tendcf",
                    "run_id": bad_env_id,
                    "checked_at": "2026-11-29T11:55:00Z",
                    "branches": {"master": good_branch},
                },
                trust_root=DEFAULT_TRUST_ROOT,
                expected_run_id="run-1",
                now=now,
            )
    for bad_exp_id in ("run-é", " run-1", "run-1 ", ""):
        with pytest.raises(TrustRootError, match="expected_run_id"):
            verify_branch_protection_envelope(
                {
                    "schema_version": 1,
                    "repo": "https://github.com/frdminc/tendcf",
                    "run_id": "run-1",
                    "checked_at": "2026-11-29T11:55:00Z",
                    "branches": {"master": good_branch},
                },
                trust_root=DEFAULT_TRUST_ROOT,
                expected_run_id=bad_exp_id,
                now=now,
            )

    # R3 A3: Nix argument continuation after path literal (select-with-default, bare `or`, extra arg on readFile).
    for bad_import_expr in (
        "import ./marker . missing or ./evil.nix",
        'import ./marker . "missing" or ./evil.nix',
        "import ./marker /* comment */ . missing or ./evil.nix",
        "import ./marker or ./evil.nix",
    ):
        rules = {f.rule for f in scan_nix_source(bad_import_expr, "a3.nix")}
        assert "dynamic-import" in rules, f"failed to reject {bad_import_expr!r}: {rules}"

    # Full tree scan rejects select-with-default fallback targeting an unscanned non-.nix file!
    a3_tree = tmp_path / "a3-tree"
    a3_tree.mkdir()
    (a3_tree / "marker").write_text("{}\n", encoding="utf-8")
    (a3_tree / "evil.txt").write_text('builtins.exec ["sh"]\n', encoding="utf-8")
    (a3_tree / "recipe.nix").write_text("import ./marker . missing or ./evil.txt\n", encoding="utf-8")
    a3_res = scan_recipe_tree_dir(a3_tree)
    assert a3_res.ok is False
    assert any(f.rule == "dynamic-import" for f in a3_res.findings)

    for bad_fs_expr in (
        "builtins.readFile ./marker . missing or ./secret.txt",
        "builtins.readDir ./marker . missing or ./secret",
        "builtins.pathExists ./marker or ./secret",
        "builtins.readFile ./marker ./extra",
    ):
        rules = {f.rule for f in scan_nix_source(bad_fs_expr, "a3-fs.nix")}
        assert "unproven-fs-arg" in rules, f"failed to reject {bad_fs_expr!r}: {rules}"

    # Verify legitimate curried import calls, arithmetic/comparison infix ops, and readFile expressions scan cleanly!
    for ok_expr in (
        "{ a = import ./helper.nix { x = 1; }; }",
        "{ a = import ./helper.nix pkgs; }",
        "{ a = [ (import ./helper.nix) ]; }",
        "{ n = import ./count.nix * 2; }",
        "{ n = 2 * import ./count.nix; }",
        "{ n = import ./count.nix / 2; }",
        "{ n = import ./count.nix - 1; }",
        "{ b = import ./count.nix < 10 && import ./count.nix >= 1; }",
        "{ b = import ./count.nix <= 10 && import ./count.nix > 0; }",
        'let s = builtins.readFile ./data.txt; in { ok = s == "hi"; }',
        "if builtins.pathExists ./data.txt then 1 else 2",
    ):
        assert scan_nix_source(ok_expr, "a3-ok.nix") == [], f"unexpected finding on {ok_expr!r}"

    # Full tree scan follows ./count.nix under infix arithmetic (`import ./count.nix * 2`)!
    arith_ok_tree = tmp_path / "r4-arith-ok"
    arith_ok_tree.mkdir()
    (arith_ok_tree / "count.nix").write_text("3\n", encoding="utf-8")
    (arith_ok_tree / "recipe.nix").write_text("{ n = import ./count.nix * 2; }\n", encoding="utf-8")
    assert scan_recipe_tree_dir(arith_ok_tree).ok is True

    arith_bad_tree = tmp_path / "r4-arith-bad"
    arith_bad_tree.mkdir()
    (arith_bad_tree / "count.txt").write_text('builtins.exec ["sh"]\n', encoding="utf-8")
    (arith_bad_tree / "recipe.nix").write_text("{ n = import ./count.txt * 2; }\n", encoding="utf-8")
    arith_bad_res = scan_recipe_tree_dir(arith_bad_tree)
    assert arith_bad_res.ok is False
    assert any(f.file == "count.txt" and f.rule == "disallowed-builtin" for f in arith_bad_res.findings)

    # R3 A5 + R4 #2: Strictly O(n) string URI scan across contiguous nonmatching candidate runs (`git+a+`
    # without spaces, plus separator-heavy `git+1+...://`), verified via deterministic work-count scaling.
    small_contig = "git+a+" * 4_000
    large_contig = "git+a+" * 40_000
    w_small_c = [0]
    w_large_c = [0]
    assert _contains_forbidden_uri_scheme(small_contig, _work_counter=w_small_c) is False
    assert _contains_forbidden_uri_scheme(large_contig, _work_counter=w_large_c) is False
    assert w_small_c[0] <= 2 * len(small_contig)
    assert w_large_c[0] <= 2 * len(large_contig)
    assert w_large_c[0] <= 11 * w_small_c[0]

    small_seps = ("git+1+" * 20 + "://") * 200
    large_seps = ("git+1+" * 20 + "://") * 2_000
    w_small_s = [0]
    w_large_s = [0]
    assert _contains_forbidden_uri_scheme(small_seps, _work_counter=w_small_s) is False
    assert _contains_forbidden_uri_scheme(large_seps, _work_counter=w_large_s) is False
    assert w_small_s[0] <= 2 * len(small_seps)
    assert w_large_s[0] <= 2 * len(large_seps)
    assert w_large_s[0] <= 11 * w_small_s[0]

    assert scan_nix_source('{ msg = "' + large_contig + '"; }\n', "a5-linear.nix") == []

    for bad_uri_str in (
        '{ u = "https://example.com/x"; }',
        '{ u = "tarball+https://example.com/a.tgz"; }',
        '{ u = "git+ssh://git.example.com/repo"; }',
        '{ u = "git+' + ("a" * 30) + '://git.example.com/repo"; }',
    ):
        assert any(f.rule == "network-uri" for f in scan_nix_source(bad_uri_str, "a5-bad.nix"))

    for benign_str in (
        '{ u = "notgit+custom://example.com/x"; }',
        '{ u = "myhttps://example.com/x"; }',
    ):
        assert scan_nix_source(benign_str, "a5-ok.nix") == []


# ---------------------------------------------------------------------------
# 6. Issue #139: ephemeral fetch Git lifecycle, pgid reaping & cleanup error preservation
# ---------------------------------------------------------------------------


def _git_subcommand_from_argv(argv: list[str]) -> tuple[str, str | None]:
    """Return (executable_basename, git_subcommand_or_none) for a Trace2 child_start argv."""
    if not argv:
        return "", None
    # Local git-upload-pack can appear as a single shell-like token ("git-upload-pack '/path'").
    head = argv[0].split()[0]
    exe = os.path.basename(head)
    if exe != "git":
        return exe, None
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return exe, tok
    return exe, None


def test_issue139_fetch_disables_auto_maintenance_and_trace2_spawns_none(tmp_path: Path) -> None:
    from tendcf.input_cache import _offline_git_base_cmd
    from tendcf.lock_fetch import _NO_AUTO_MAINTENANCE_GIT_CONFIG, _init_ephemeral_bare_repo

    # Deliberately name the upstream path with "maintenance" to verify L2 (no false positive on paths).
    upstream = tmp_path / "maintenance-fixture"
    rev, tree = _init_git_repo(upstream, {"README.md": (b"hello\n", 0o644)}, branch="master")

    bare = tmp_path / "ephemeral" / "repo.git"
    bare.parent.mkdir(parents=True)
    _init_ephemeral_bare_repo(bare, hash_len=len(rev), timeout=30.0)

    # 1. Online fetch argv, offline verification argv, and bare repo config all disable auto-maintenance/gc.
    online_cmd = _online_https_git_cmd(
        bare,
        "https://github.com/frdminc/tendcf",
        "+refs/heads/master:refs/remotes/tendcf/pinned-ref",
    )
    for cfg in _NO_AUTO_MAINTENANCE_GIT_CONFIG:
        assert cfg in online_cmd

    offline_cmd = _offline_git_base_cmd(bare)
    for cfg in ("maintenance.auto=false", "maintenance.autoDetach=false", "gc.auto=0", "gc.autoDetach=false"):
        assert cfg in offline_cmd

    cfg_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CEILING_DIRECTORIES": str(bare.parent),
    }
    for key, expected in (
        ("maintenance.auto", "false"),
        ("maintenance.autoDetach", "false"),
        ("gc.auto", "0"),
        ("gc.autoDetach", "false"),
        ("fetch.writeCommitGraph", "false"),
    ):
        val = subprocess.check_output(
            ["git", "-C", str(bare), "config", "--local", "--get", key],
            text=True,
            env=cfg_env,
        ).strip()
        assert val == expected

    # 2. Deterministic Git Trace2 check: real local fetch using the hardened bare repo + config flags
    # must record actual transport/unpack children (positive control) and ZERO maintenance/gc subcommands.
    trace_path = tmp_path / "trace2.jsonl"
    fetch_env = {
        **_online_https_git_env(bare),
        "GIT_ALLOW_PROTOCOL": "file",
        "GIT_TRACE2_EVENT": str(trace_path),
    }
    local_cmd = [
        ("protocol.file.allow=always" if tok == "protocol.https.allow=always" else tok)
        for tok in online_cmd[:-2]
    ] + [str(upstream), "+refs/heads/master:refs/remotes/tendcf/pinned-ref"]
    rc, _out, err = _run_bounded_process(local_cmd, env=fetch_env, timeout=30.0, label="issue139-trace2-fetch")
    assert rc == 0, err.decode("utf-8", errors="replace")

    spawned_argvs = [
        json.loads(line).get("argv") or []
        for line in trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and json.loads(line).get("event") == "child_start"
    ]
    assert spawned_argvs, "Trace2 recorded zero child_start events"
    parsed = [_git_subcommand_from_argv([str(a) for a in argv]) for argv in spawned_argvs]
    observed_cmds = {sub or exe for exe, sub in parsed}
    expected_transport_cmds = {"git-upload-pack", "pack-objects", "index-pack", "unpack-objects", "rev-list"}
    assert observed_cmds & expected_transport_cmds, f"expected transport child in Trace2, got {parsed!r}"
    for exe, sub in parsed:
        assert sub not in ("maintenance", "gc"), f"unexpected maintenance/gc subcommand: {(exe, sub)!r}"
        assert exe not in ("git-maintenance", "git-gc"), f"unexpected maintenance/gc executable: {(exe, sub)!r}"

    # Expected commit and tree still resolve cleanly in the bare repo.
    got_rev = subprocess.check_output(
        ["git", "-C", str(bare), "rev-parse", "--verify", f"{rev}^{{commit}}"],
        text=True,
        env=cfg_env,
    ).strip()
    got_tree = subprocess.check_output(
        ["git", "-C", str(bare), "rev-parse", "--verify", f"{rev}^{{tree}}"],
        text=True,
        env=cfg_env,
    ).strip()
    assert got_rev == rev
    assert got_tree == tree


def _run_helper_lifetime_scenario(
    tmp_path: Path,
    *,
    inherit_stdio: bool,
    leader_exit_code: int,
    stderr_banner: bytes = b"",
) -> tuple[int, bytes, bytes]:
    """Run leader + lingering helper holding an AF_UNIX liveness socket; assert immediate EOF on return."""
    import socket

    # Keep AF_UNIX path short (<104 bytes on macOS).
    sock_dir = Path("/tmp") / f"tcf139-{os.getpid()}-{time.time_ns()}"
    sock_dir.mkdir(mode=0o700)
    sock_path = sock_dir / "live.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(sock_path))
        srv.listen(1)
        srv.settimeout(5.0)

        helper_code = (
            "import os, socket, sys, time; "
            f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
            f"s.connect({str(sock_path)!r}); "
            "s.sendall(b'READY'); "
            "os.write(int(sys.argv[1]), b'R'); "
            "time.sleep(60)"
        )
        stdio_args = "" if inherit_stdio else "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, "
        leader_code = (
            "import os, subprocess, sys; "
            "r, w = os.pipe(); "
            "os.set_inheritable(w, True); "
            f"subprocess.Popen([sys.executable, '-c', {helper_code!r}, str(w)], {stdio_args}close_fds=False); "
            "os.close(w); "
            "assert os.read(r, 1) == b'R'; "
            "os.close(r); "
            + (f"sys.stderr.buffer.write({stderr_banner!r}); sys.stderr.buffer.flush(); " if stderr_banner else "")
            + f"sys.exit({leader_exit_code})"
        )

        rc, out, err = _run_bounded_process(
            [sys.executable, "-c", leader_code],
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=5.0,
            label=f"issue139-helper-stdio-{inherit_stdio}",
        )
        # Immediate EOF check at the exact return boundary (zero grace window, no PID oracle).
        conn, _ = srv.accept()
        try:
            conn.settimeout(0.0)
            handshake = conn.recv(16)
            assert handshake == b"READY", f"unexpected handshake: {handshake!r}"
            eof = conn.recv(1)
            assert eof == b"", f"helper liveness socket still open at return: {eof!r}"
        finally:
            conn.close()
        return rc, out, err
    finally:
        srv.close()
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_issue139_bounded_process_reaps_helpers_across_stdio_modes_and_backends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import signal as signal_mod

    # R4 H1 proof: the caller process NEVER invokes os.killpg directly; all process-group
    # supervision runs inside the dedicated single-owner `_fetch_supervisor.py` process.
    def _forbid_host_killpg(pgid: int, sig: int) -> None:
        raise AssertionError(f"host process must not call os.killpg({pgid}, {sig})")

    with monkeypatch.context() as mp:
        mp.setattr(os, "killpg", _forbid_host_killpg)

        # M3: closed-stdio helper terminated before return, verified via immediate socket EOF.
        rc_closed, _out_c, _err_c = _run_helper_lifetime_scenario(
            tmp_path, inherit_stdio=False, leader_exit_code=0
        )
        assert rc_closed == 0

        # M2: helper inheriting stdout/stderr must NOT hide leader exit or turn status 42 into a timeout.
        t0 = time.monotonic()
        rc_inherited, _out_i, err_i = _run_helper_lifetime_scenario(
            tmp_path,
            inherit_stdio=True,
            leader_exit_code=42,
            stderr_banner=b"leader-status-42\n",
        )
        assert rc_inherited == 42
        assert b"leader-status-42\n" in err_i
        assert time.monotonic() - t0 < 4.0

        # Signal-terminated leader preserves its negative signal return code.
        rc_sig, _out_s, _err_s = _run_bounded_process(
            [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"],
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=10.0,
            label="issue139-signal-rc",
        )
        assert rc_sig == -signal_mod.SIGTERM

    # R4 H1: even when the caller has a custom SIGCHLD handler installed, the dedicated
    # single-threaded SIG_DFL supervisor still owns the Git child exclusively with zero race.
    prev_handler = signal_mod.getsignal(signal_mod.SIGCHLD)
    try:
        signal_mod.signal(signal_mod.SIGCHLD, lambda _s, _f: None)
        with monkeypatch.context() as mp:
            mp.setattr(os, "killpg", _forbid_host_killpg)
            rc_custom, _out_ch, err_ch = _run_helper_lifetime_scenario(
                tmp_path,
                inherit_stdio=True,
                leader_exit_code=19,
                stderr_banner=b"custom-sigchld-19\n",
            )
        assert rc_custom == 19
        assert b"custom-sigchld-19\n" in err_ch
    finally:
        signal_mod.signal(signal_mod.SIGCHLD, prev_handler)


def test_issue139_cleanup_failure_preserves_primary_error_and_distinguishes_success(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import errno as errno_mod
    import tendcf.lock_fetch as lf_mod
    from tendcf.input_cache import InputCacheError
    from tendcf.lockfile import LockedInput

    upstream = tmp_path / "upstream-cleanup"
    rev, tree = _init_git_repo(upstream, {"README.md": (b"v1\n", 0o644)}, branch="master")

    # Substitute ONLY the remote endpoint/protocol so production _run_https_fetch + git fetch run end-to-end (M4).
    real_online_cmd = lf_mod._online_https_git_cmd
    real_online_env = lf_mod._online_https_git_env

    def _local_online_cmd(bare_repo: Path, _url: str, refspec: str) -> list[str]:
        cmd = real_online_cmd(bare_repo, str(upstream), refspec)
        return [("protocol.file.allow=always" if tok == "protocol.https.allow=always" else tok) for tok in cmd]

    def _local_online_env(bare_repo: Path) -> dict[str, str]:
        return {**real_online_env(bare_repo), "GIT_ALLOW_PROTOCOL": "file"}

    monkeypatch.setattr(lf_mod, "_online_https_git_cmd", _local_online_cmd)
    monkeypatch.setattr(lf_mod, "_online_https_git_env", _local_online_env)
    cache_dir = _make_private_dir(tmp_path / "cache")

    good_locked = LockedInput(
        name="tendcf",
        type="git",
        namespace=None,
        url="https://github.com/frdminc/tendcf",
        ref="master",
        rev=rev,
        tree=tree,
    )
    wrong_tree = ("0" if tree[0] != "0" else "1") + tree[1:]
    bad_tree_locked = LockedInput(
        name="tendcf",
        type="git",
        namespace=None,
        url="https://github.com/frdminc/tendcf",
        ref="master",
        rev=rev,
        tree=wrong_tree,
    )

    # (a) Normal path succeeds via production _run_https_fetch, verifies commit+tree, and cleans up.
    seen_dirs: list[Path] = []
    real_cleanup = lf_mod._cleanup_ephemeral_dir

    def _tracking_cleanup(path: Path) -> None:
        seen_dirs.append(path)
        real_cleanup(path)

    monkeypatch.setattr(lf_mod, "_cleanup_ephemeral_dir", _tracking_cleanup)
    ok_res = fetch_locked_input_from_remote(good_locked, cache_dir)
    assert ok_res.rev == rev
    assert ok_res.tree == tree
    assert ok_res.verified_cache is None
    assert len(seen_dirs) == 1 and not seen_dirs[0].exists()

    # Helper to inject ENOTEMPTY on cleanup while still cleaning up on test teardown.
    leaked_dirs: list[Path] = []

    def _failing_cleanup(path: Path) -> None:
        leaked_dirs.append(path)
        raise OSError(errno_mod.ENOTEMPTY, "Directory not empty", "objects")

    monkeypatch.setattr(lf_mod, "_cleanup_ephemeral_dir", _failing_cleanup)
    try:
        # (b) Primary Gate 1 failure + cleanup failure -> reports BOTH primary error AND cleanup error.
        with pytest.raises(LockFetchError) as exc_info:
            fetch_locked_input_from_remote(bad_tree_locked, cache_dir)
        msg = str(exc_info.value)
        assert "Gate 1 REFUSED" in msg
        assert wrong_tree in msg
        assert "Directory not empty" in msg
        assert "objects" in msg
        assert isinstance(exc_info.value.__cause__, LockFetchError)
        assert "Gate 1 REFUSED" in str(exc_info.value.__cause__)

        # (c) M4: Real Git nonzero fetch failure (missing remote ref) through production _run_https_fetch +
        # CLI `tendcf lock fetch` + cleanup ENOTEMPTY -> exit 2 with BOTH real Git error and cleanup error.
        missing_ref_lock = _write_jcs(
            tmp_path / "site-missing-ref" / "site.lock",
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {
                        "type": "git",
                        "url": "https://github.com/frdminc/tendcf",
                        "ref": "master",
                        "rev": rev,
                        "tree": tree,
                    },
                    "alice": {
                        "type": "git",
                        "namespace": "alice",
                        "url": "https://github.com/example/alice",
                        "ref": "no-such-branch",
                        "rev": rev,
                        "tree": tree,
                    },
                },
            },
        )
        rc_real_fetch = cli_main(
            [
                "lock",
                "fetch",
                "--site-lock",
                str(missing_ref_lock),
                "--input",
                "alice",
                "--input-cache",
                str(cache_dir),
            ]
        )
        assert rc_real_fetch == 2
        real_fetch_err = capsys.readouterr().err
        assert "git fetch failed (exit 128)" in real_fetch_err
        assert "no-such-branch" in real_fetch_err
        assert "Directory not empty" in real_fetch_err

        # (d) Primary InputCacheError + cleanup failure -> preserves InputCacheError type and both details.
        foreign_locked = LockedInput(
            name="alice",
            type="git",
            namespace="alice",
            url="https://github.com/example/alice",
            ref="master",
            rev=rev,
            tree=tree,
        )

        def _failing_cache(*_a: Any, **_kw: Any) -> Any:
            raise InputCacheError("simulated cache promotion failure")

        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "cache_input_from_local_git_repo", _failing_cache)
            with pytest.raises(InputCacheError) as cache_err:
                fetch_locked_input_from_remote(foreign_locked, cache_dir)
            cmsg = str(cache_err.value)
            assert "simulated cache promotion failure" in cmsg
            assert "Directory not empty" in cmsg

        # (e) Successful fetch & verification + cleanup failure -> explicitly distinguishes success vs cleanup.
        with pytest.raises(LockFetchError) as ok_cleanup_err:
            fetch_locked_input_from_remote(good_locked, cache_dir)
        omsg = str(ok_cleanup_err.value)
        assert "succeeded" in omsg
        assert "temporary fetch directory cleanup failed" in omsg
        assert "Directory not empty" in omsg
        assert isinstance(ok_cleanup_err.value.__cause__, OSError)

        # (f) L1: KeyboardInterrupt + cleanup failure keeps KeyboardInterrupt semantics and attaches note.
        def _raise_kb_int(*_a: Any, **_kw: Any) -> None:
            raise KeyboardInterrupt("operator cancel")

        before_kb = len(leaked_dirs)
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_run_https_fetch", _raise_kb_int)
            with pytest.raises(KeyboardInterrupt) as kb_err:
                fetch_locked_input_from_remote(good_locked, cache_dir)
        notes = getattr(kb_err.value, "__notes__", [])
        assert len(leaked_dirs) == before_kb + 1
        assert any("Directory not empty" in n and str(leaked_dirs[-1]) in n for n in notes), notes
    finally:
        for d in leaked_dirs:
            if d.exists():
                shutil.rmtree(d)



def test_issue139_supervisor_unit_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic regressions for dedicated `_fetch_supervisor` + `lock_fetch` (R1–R4)."""
    import errno as errno_mod
    import select as select_mod
    import selectors as selectors_mod
    import signal as signal_mod
    import socket as socket_mod
    import tendcf._fetch_supervisor as sup_mod
    import tendcf.lock_fetch as lf_mod
    from tendcf.lockfile import LockedInput

    def _run_sup_direct(
        cmd: list[str],
        *,
        timeout: float = 5.0,
        label: str = "sup-unit",
        max_stdout_bytes: int = 65536,
        max_stderr_bytes: int = 65536,
    ) -> tuple[dict[str, Any], bytes, bytes]:
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        try:
            res = sup_mod.run_supervised(
                {
                    "cmd": cmd,
                    "env": {"PATH": os.environ.get("PATH", os.defpath)},
                    "timeout": timeout,
                    "label": label,
                    "max_stdout_bytes": max_stdout_bytes,
                    "max_stderr_bytes": max_stderr_bytes,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r,
                stdout_fd=out_w,
                stderr_fd=err_w,
            )
            os.close(out_w)
            out_w = -1
            os.close(err_w)
            err_w = -1
            out_data = os.read(out_r, 65536)
            err_data = os.read(err_r, 65536)
            return res, out_data, err_data
        finally:
            for fd in (in_r, in_w, out_r, out_w, err_r, err_w):
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    # --- 1. H2: kqueue backend works when waitid is absent; missing both fails BEFORE Popen ---
    if hasattr(select_mod, "kqueue") and hasattr(select_mod, "KQ_FILTER_PROC"):
        with monkeypatch.context() as mp:
            mp.delattr(os, "waitid", raising=False)
            assert sup_mod._select_supervision_backend("kqueue-check") == "kqueue"
            res_kq, _out_k, err_k = _run_sup_direct(
                [sys.executable, "-c", "import sys; sys.stderr.write('kq-17\\n'); sys.exit(17)"],
                label="sup-kqueue",
            )
            assert res_kq == {"ok": True, "rc": 17, "teardown_confirmed": True, "error": None}
            assert b"kq-17\n" in err_k

    spawned_no_backend = False

    def _forbid_popen(*_a: Any, **_kw: Any) -> Any:
        nonlocal spawned_no_backend
        spawned_no_backend = True
        raise AssertionError("Popen must not be called when supervision backend is missing")

    with monkeypatch.context() as mp:
        mp.delattr(os, "waitid", raising=False)
        mp.delattr(select_mod, "kqueue", raising=False)
        mp.setattr(sup_mod.subprocess, "Popen", _forbid_popen)
        res_none, _, _ = _run_sup_direct([sys.executable, "-c", "pass"], label="sup-no-backend")
    assert not spawned_no_backend
    assert res_none["ok"] is False and res_none["teardown_confirmed"] is True
    assert "no non-reaping process supervision primitive" in str(res_none["error"])

    # --- 2. R2 H2: always-ready noisy writer + advancing monotonic clock does NOT starve deadline ---
    clock_now = [100.0]

    def _advancing_monotonic() -> float:
        clock_now[0] += 0.2
        return clock_now[0]

    noisy_script = (
        "import sys\n"
        "chunk = b'X' * 65536\n"
        "while True:\n"
        "    try:\n"
        "        sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n"
        "    except BrokenPipeError:\n"
        "        break\n"
    )
    with monkeypatch.context() as mp:
        mp.setattr(sup_mod.time, "monotonic", _advancing_monotonic)
        res_noisy, _, _ = _run_sup_direct(
            [sys.executable, "-c", noisy_script],
            timeout=1.0,
            label="sup-bounded-drain",
            max_stdout_bytes=1024,
        )
    assert res_noisy["ok"] is False and "timed out" in str(res_noisy["error"])

    # --- 3. R3 M1: strict Darwin /bin/ps predicate rejects empty stdout, rc!=0, stderr, or live helper ---
    with monkeypatch.context() as mp:
        mp.setattr(sup_mod.sys, "platform", "darwin")

        def _fake_ps(rc: int, out: str, err: str) -> Any:
            return lambda *_a, **_kw: subprocess.CompletedProcess(["/bin/ps"], rc, out, err)

        mp.setattr(sup_mod.subprocess, "run", _fake_ps(0, "12345 Z\n", ""))
        assert sup_mod._darwin_pgid_has_only_zombie_leader(12345) is True
        mp.setattr(sup_mod.subprocess, "run", _fake_ps(1, "", "ps: error\n"))
        assert sup_mod._darwin_pgid_has_only_zombie_leader(12345) is False
        mp.setattr(sup_mod.subprocess, "run", _fake_ps(0, "", ""))
        assert sup_mod._darwin_pgid_has_only_zombie_leader(12345) is False
        mp.setattr(sup_mod.subprocess, "run", _fake_ps(0, "12345 Z\n", "ps: warn\n"))
        assert sup_mod._darwin_pgid_has_only_zombie_leader(12345) is False
        mp.setattr(sup_mod.subprocess, "run", _fake_ps(0, "12345 Z\n12346 S\n", ""))
        assert sup_mod._darwin_pgid_has_only_zombie_leader(12345) is False

    # --- 4. R2 M1: close_fds=True live helper + EPERM surfaces teardown_confirmed=False ---
    sock_dir = Path("/tmp") / f"tcf139-m1-{os.getpid()}-{time.time_ns()}"
    sock_dir.mkdir(mode=0o700)
    sock_path = sock_dir / "live.sock"
    helper_pid_file = tmp_path / "m1-closefds-helper.pid"
    srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    try:
        srv.bind(str(sock_path))
        srv.listen(1)
        srv.settimeout(5.0)
        helper_code = (
            "import os, pathlib, socket, time; "
            f"pathlib.Path({str(helper_pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8'); "
            f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
            f"s.connect({str(sock_path)!r}); s.sendall(b'READY'); time.sleep(60)"
        )
        leader_code = (
            "import subprocess, sys, time; "
            f"subprocess.Popen([sys.executable, '-c', {helper_code!r}], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True); "
            "time.sleep(0.15); sys.exit(0)"
        )
        with monkeypatch.context() as mp:
            mp.setattr(
                os,
                "killpg",
                lambda _pgid, _sig: (_ for _ in ()).throw(PermissionError(errno_mod.EPERM, "Operation not permitted")),
            )
            res_m1, _, _ = _run_sup_direct([sys.executable, "-c", leader_code], label="sup-closefds-eperm")
        assert res_m1["ok"] is False and res_m1["teardown_confirmed"] is False
        assert "failed to terminate process group" in str(res_m1["error"])
        conn, _ = srv.accept()
        try:
            assert conn.recv(16) == b"READY"
        finally:
            conn.close()
    finally:
        srv.close()
        if helper_pid_file.exists():
            try:
                os.kill(int(helper_pid_file.read_text(encoding="utf-8").strip()), signal_mod.SIGKILL)
            except OSError:
                pass
        shutil.rmtree(sock_dir, ignore_errors=True)

    # --- 5. R4 M1 + R3 M3: KeyboardInterrupt during live supervision without confirmed teardown retains td_path ---
    m3_retained: list[Path] = []
    m3_cleanup_called = False
    orig_mkdtemp = lf_mod.tempfile.mkdtemp
    orig_sel_cls = selectors_mod.DefaultSelector

    class _KbIntSelector(orig_sel_cls):  # type: ignore[misc, valid-type]
        def select(self, timeout: float | None = None) -> list[Any]:
            raise KeyboardInterrupt("operator interrupt during supervision")

    def _track_mkdtemp_m3(*args: Any, **kwargs: Any) -> str:
        d = orig_mkdtemp(*args, **kwargs)
        m3_retained.append(Path(d))
        return d

    def _forbid_cleanup_m3(_p: Path) -> None:
        nonlocal m3_cleanup_called
        m3_cleanup_called = True

    def _m3_fetch(_bare_repo: Path, *_a: Any, **_kw: Any) -> None:
        _run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=5.0,
            label="issue139-r4-m1-kbint",
        )

    dummy_locked = LockedInput(
        name="tendcf",
        type="git",
        namespace=None,
        url="https://github.com/frdminc/tendcf",
        ref="master",
        rev="a" * 40,
        tree="b" * 40,
    )
    try:
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod.tempfile, "mkdtemp", _track_mkdtemp_m3)
            mp.setattr(lf_mod, "_cleanup_ephemeral_dir", _forbid_cleanup_m3)
            mp.setattr(lf_mod, "_init_ephemeral_bare_repo", lambda *_a, **_kw: None)
            mp.setattr(lf_mod, "_run_https_fetch", _m3_fetch)
            mp.setattr(selectors_mod, "DefaultSelector", _KbIntSelector)
            mp.setattr(
                lf_mod.select,
                "select",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.EBADF, "Bad file descriptor")),
            )
            with pytest.raises(KeyboardInterrupt) as kb_err:
                fetch_locked_input_from_remote(dummy_locked, _make_private_dir(tmp_path / "r4m1-cache"))
            assert not m3_cleanup_called
            assert len(m3_retained) == 1 and m3_retained[0].exists()
            notes = getattr(kb_err.value, "__notes__", [])
            assert any(str(m3_retained[0]) in n and "retained" in n for n in notes), notes
    finally:
        for d in m3_retained:
            if d.exists():
                shutil.rmtree(d)

    # --- 6. R4 L1: partial registration + confirmed leader reap + separately held sentinel writer ---
    # Removing the direct sentinel check in `_abort_process_group` causes this test to FAIL!
    s_r, s_w = os.pipe()
    p_r, p_w = os.pipe()
    os.close(p_w)  # registered stdout hits EOF immediately; leader is already reaped (returncode=0)
    partial_sel = orig_sel_cls()
    try:
        os.set_blocking(s_r, False)
        os.set_blocking(p_r, False)
        partial_sel.register(p_r, selectors_mod.EVENT_READ, "out")
        reaped_leader = type("_ReapedProc", (), {"pid": os.getpid(), "returncode": 0})()
        unconf_partial, reason_partial = sup_mod._abort_process_group(
            reaped_leader,
            partial_sel,
            sentinel_r=s_r,
            sentinel_eof=False,
            label="r4-l1-partial-reg-sentinel",
            teardown_timeout=0.15,
        )
        assert unconf_partial is True
        assert reason_partial is not None and "sentinel" in reason_partial
    finally:
        partial_sel.close()
        os.close(p_r)
        os.close(s_r)
        os.close(s_w)

    # Sentinel read OSError is distinguishable from clean EOF (returns unconfirmed=True).
    r_err, w_err = os.pipe()
    os.close(w_err)
    os.close(r_err)
    reaped_leader2 = type("_ReapedProc2", (), {"pid": os.getpid(), "returncode": 0})()
    with monkeypatch.context() as mp:
        mp.setattr(sup_mod.select, "select", lambda r, w, x, t: (r, [], []))
        unconf_err, reason_err = sup_mod._abort_process_group(
            reaped_leader2, None, sentinel_r=r_err, sentinel_eof=False, label="r4-l1-read-err", teardown_timeout=0.5
        )
    assert unconf_err is True
    assert reason_err is not None and "read error" in reason_err

    # --- 7. R3 L1 + R4 M2: DefaultSelector setup failure closes supervisor's exact first pipe pair ---
    # Track ONLY the child spawned by run_supervised (never ps), and signal ONLY if returncode is None!
    opened_pipes: list[tuple[int, int]] = []
    real_pipe = os.pipe
    real_popen = subprocess.Popen
    real_killpg = os.killpg
    setup_children: list[subprocess.Popen[bytes]] = []

    def _rec_pipe_setup() -> tuple[int, int]:
        pair = real_pipe()
        opened_pipes.append(pair)
        return pair

    def _track_setup_child(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        setup_children.append(p)
        return p

    try:
        in_r2, in_w2 = os.pipe()
        out_r2, out_w2 = os.pipe()
        err_r2, err_w2 = os.pipe()
        try:
            with monkeypatch.context() as mp:
                mp.setattr(sup_mod.os, "pipe", _rec_pipe_setup)
                mp.setattr(sup_mod.subprocess, "Popen", _track_setup_child)
                mp.setattr(
                    sup_mod.selectors,
                    "DefaultSelector",
                    lambda: (_ for _ in ()).throw(OSError(errno_mod.EMFILE, "Too many open files")),
                )
                res_setup = sup_mod.run_supervised(
                    {
                        "cmd": [sys.executable, "-c", "import time; time.sleep(60)"],
                        "env": {"PATH": os.environ.get("PATH", os.defpath)},
                        "timeout": 5.0,
                        "label": "sup-setup-fail",
                        "max_stdout_bytes": 4096,
                        "max_stderr_bytes": 4096,
                        "watch_dir": None,
                        "max_watch_bytes": None,
                    },
                    stdin_fd=in_r2,
                    stdout_fd=out_w2,
                    stderr_fd=err_w2,
                )
            assert res_setup["ok"] is False
            assert len(setup_children) == 1 and setup_children[0].returncode is not None
            sr_s, sw_s = opened_pipes[0]
            for fd_s in (sr_s, sw_s):
                with pytest.raises(OSError) as fstat_err:
                    os.fstat(fd_s)
                assert fstat_err.value.errno == errno_mod.EBADF
        finally:
            for fd in (in_r2, in_w2, out_r2, out_w2, err_r2, err_w2):
                try:
                    os.close(fd)
                except OSError:
                    pass
    finally:
        for p in setup_children:
            if p.returncode is None:
                try:
                    real_killpg(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=5.0)
                except (OSError, subprocess.SubprocessError):
                    pass

    # --- 8. R2 M4: launch OSError closes both pipe ends EXACTLY once (no double-close) ---
    m4_pipes: list[tuple[int, int]] = []
    closed_fds: list[int] = []
    real_close = os.close

    def _rec_pipe_m4() -> tuple[int, int]:
        pair = real_pipe()
        m4_pipes.append(pair)
        return pair

    def _rec_close_m4(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    with monkeypatch.context() as mp:
        mp.setattr(lf_mod.os, "pipe", _rec_pipe_m4)
        mp.setattr(lf_mod.os, "close", _rec_close_m4)
        mp.setattr(
            lf_mod.subprocess,
            "Popen",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.ENOENT, "no python")),
        )
        with pytest.raises(LockFetchError, match="failed to launch fetch supervisor"):
            _run_bounded_process(
                ["git", "--version"],
                env={"PATH": os.environ.get("PATH", os.defpath)},
                timeout=5.0,
                label="issue139-m4-launch-fail",
            )
    sr_m4, sw_m4 = m4_pipes[0]
    assert closed_fds.count(sr_m4) == 1, f"status_r close count != 1: {closed_fds!r}"
    assert closed_fds.count(sw_m4) == 1, f"status_w close count != 1: {closed_fds!r}"


def test_issue139_r5_boundary_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R5 regressions: M1 full-pipe cancel, M2 startup/spawn interrupts, M3 dual-error preservation,
    M4 stderr read-error teardown (distinct from EAGAIN), and L1 strict status validation.
    """
    import errno as errno_mod
    import json as json_mod
    import selectors as selectors_mod
    import signal as signal_mod
    import socket as socket_mod
    import tendcf._fetch_supervisor as sup_mod
    import tendcf.lock_fetch as lf_mod
    from tendcf.lockfile import LockedInput

    real_pipe = os.pipe
    real_close = os.close
    real_popen = subprocess.Popen
    real_read = os.read
    real_killpg = os.killpg
    base_env = {"PATH": os.environ.get("PATH", os.defpath)}

    # --- 1. R5 M1: filled diagnostic stdout pipe does NOT stall cancellation or teardown confirmation ---
    # Launch the real `_fetch_supervisor.py` subprocess; child floods >256 KiB to stdout while
    # consumer intentionally NEVER reads stdout, then consumer closes stdin+stdout and asserts
    # prompt (<2s) `teardown_confirmed: true` on status_r and immediate death of child helper.
    m1_sock_dir = Path("/tmp") / f"tcf139-r5m1-{os.getpid()}-{time.time_ns()}"
    m1_sock_dir.mkdir(mode=0o700)
    m1_sock = m1_sock_dir / "flood.sock"
    m1_srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    m1_sup: subprocess.Popen[bytes] | None = None
    m1_sr, m1_sw = os.pipe()
    try:
        m1_srv.bind(str(m1_sock))
        m1_srv.listen(1)
        m1_srv.settimeout(5.0)
        flood_code = (
            "import socket, sys, time\n"
            f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect({str(m1_sock)!r})\n"
            "s.sendall(b'FLOOD')\n"
            "chunk = b'A' * 65536\n"
            "for _ in range(8):\n"
            "    try:\n"
            "        sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n"
            "    except BrokenPipeError:\n"
            "        break\n"
            "time.sleep(60)\n"
        )
        m1_sup = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                str(lf_mod._SUPERVISOR_SCRIPT),
                "--status-fd",
                str(m1_sw),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=base_env,
            pass_fds=(m1_sw,),
        )
        os.close(m1_sw)
        m1_sw = -1
        assert m1_sup.stdin is not None and m1_sup.stdout is not None and m1_sup.stderr is not None
        m1_cfg = {
            "cmd": [sys.executable, "-c", flood_code],
            "env": base_env,
            "timeout": 30.0,
            "label": "r5-m1-full-pipe",
            "max_stdout_bytes": 512 * 1024,
            "max_stderr_bytes": 65536,
            "watch_dir": None,
            "max_watch_bytes": None,
            "status_fd": m1_sw,
        }
        m1_sup.stdin.write((json_mod.dumps(m1_cfg) + "\n").encode("utf-8"))
        m1_sup.stdin.flush()
        conn, _ = m1_srv.accept()
        try:
            assert conn.recv(16) == b"FLOOD"
            # Let the child fill the kernel stdout pipe completely (consumer is NOT reading stdout!).
            time.sleep(0.2)
            t0 = time.monotonic()
            # Request cancel via stdin EOF ONLY (without even draining stdout first) to prove
            # supervisor loop is decoupled from host stdout backpressure!
            m1_sup.stdin.close()
            raw_status = b""
            while True:
                part = os.read(m1_sr, 65536)
                if not part:
                    break
                raw_status += part
            elapsed = time.monotonic() - t0
            verdict_m1 = json_mod.loads(raw_status.decode("utf-8"))
            assert elapsed < 2.5, f"full stdout pipe stalled cancel for {elapsed:.2f}s"
            assert verdict_m1["ok"] is False
            assert verdict_m1["teardown_confirmed"] is True
            assert "cancelled by caller" in str(verdict_m1["error"])
            conn.settimeout(2.0)
            assert conn.recv(16) == b""
        finally:
            conn.close()
        assert m1_sup.wait(timeout=3.0) == 1
    finally:
        m1_srv.close()
        if m1_sup is not None:
            for p_stream in (m1_sup.stdin, m1_sup.stdout, m1_sup.stderr):
                if p_stream is not None and not p_stream.closed:
                    try:
                        p_stream.close()
                    except OSError:
                        pass
            if m1_sup.returncode is None:
                m1_sup.kill()
                m1_sup.wait(timeout=3.0)
        for fd in (m1_sr, m1_sw):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        shutil.rmtree(m1_sock_dir, ignore_errors=True)

    # Also test host-side `_run_bounded_process` cancel under a filled stdout pipe:
    # host cancels via KeyboardInterrupt while child floods stdout -> prompt confirmed teardown!
    m1_host_state: dict[str, Any] = {"unconfirmed": False, "reason": None}
    orig_sel_cls = selectors_mod.DefaultSelector

    class _CancelAfterBytesSelector(orig_sel_cls):  # type: ignore[misc, valid-type]
        def __init__(self) -> None:
            super().__init__()
            self._calls = 0

        def select(self, timeout: float | None = None) -> list[Any]:
            self._calls += 1
            if self._calls == 1:
                time.sleep(0.15)
                raise KeyboardInterrupt("host cancel while stdout pipe filled")
            return super().select(timeout)

    flood_host_code = (
        "import sys, time\n"
        "chunk = b'B' * 65536\n"
        "for _ in range(8):\n"
        "    try:\n"
        "        sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n"
        "    except BrokenPipeError:\n"
        "        break\n"
        "time.sleep(60)\n"
    )
    with monkeypatch.context() as mp:
        mp.setattr(selectors_mod, "DefaultSelector", _CancelAfterBytesSelector)
        t0_h = time.monotonic()
        with pytest.raises(KeyboardInterrupt, match="host cancel while stdout pipe filled"):
            _run_bounded_process(
                [sys.executable, "-c", flood_host_code],
                env=base_env,
                timeout=30.0,
                label="r5-m1-host-cancel",
                max_stdout_bytes=512 * 1024,
                teardown_state=m1_host_state,
            )
        elapsed_h = time.monotonic() - t0_h
    assert elapsed_h < 2.5, f"host cancel stalled for {elapsed_h:.2f}s"
    assert m1_host_state["unconfirmed"] is False

    # --- 2. R5 M2a: interruption in json.dumps AND interruption right after Popen release all FDs & child ---
    m2a_pipes: list[tuple[int, int]] = []
    m2a_closed: list[int] = []
    m2a_spawned: list[subprocess.Popen[bytes]] = []

    def _rec_pipe_m2a() -> tuple[int, int]:
        pair = real_pipe()
        m2a_pipes.append(pair)
        return pair

    def _rec_close_m2a(fd: int) -> None:
        m2a_closed.append(fd)
        real_close(fd)

    def _rec_popen_m2a(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        m2a_spawned.append(p)
        return p

    # 2a-i: KeyboardInterrupt inside json.dumps releases both status pipe ends and spawns no child.
    m2a_state_i: dict[str, Any] = {"unconfirmed": False, "reason": None}
    with monkeypatch.context() as mp:
        mp.setattr(lf_mod.os, "pipe", _rec_pipe_m2a)
        mp.setattr(lf_mod.os, "close", _rec_close_m2a)
        mp.setattr(lf_mod.subprocess, "Popen", _rec_popen_m2a)
        mp.setattr(
            lf_mod.json,
            "dumps",
            lambda *_a, **_kw: (_ for _ in ()).throw(KeyboardInterrupt("interrupt in json.dumps")),
        )
        with pytest.raises(KeyboardInterrupt, match="interrupt in json.dumps"):
            _run_bounded_process(
                [sys.executable, "-c", "pass"],
                env=base_env,
                timeout=5.0,
                label="r5-m2-json-kbint",
                teardown_state=m2a_state_i,
            )
    sr_i, sw_i = m2a_pipes[0]
    assert m2a_closed.count(sr_i) == 1 and m2a_closed.count(sw_i) == 1
    assert not m2a_spawned
    assert m2a_state_i["unconfirmed"] is False
    for fd_chk in (sr_i, sw_i):
        with pytest.raises(OSError) as fstat_e:
            os.fstat(fd_chk)
        assert fstat_e.value.errno == errno_mod.EBADF

    # 2a-ii: KeyboardInterrupt right after Popen returns (before config line is written) cancels
    # supervisor cleanly via stdin EOF, reaps child, and closes all descriptors.
    m2a_pipes.clear()
    m2a_closed.clear()
    m2a_spawned.clear()
    m2a_state_ii: dict[str, Any] = {"unconfirmed": False, "reason": None}

    def _popen_fail_stdin_write(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        m2a_spawned.append(p)
        orig_stdin = p.stdin

        class _InterruptStdin:
            @property
            def closed(self) -> bool:
                return orig_stdin.closed if orig_stdin is not None else True

            def write(self, _data: bytes) -> int:
                raise KeyboardInterrupt("interrupt right after Popen")

            def flush(self) -> None:
                pass

            def close(self) -> None:
                if orig_stdin is not None and not orig_stdin.closed:
                    orig_stdin.close()

        p.stdin = _InterruptStdin()  # type: ignore[assignment]
        return p

    with monkeypatch.context() as mp:
        mp.setattr(lf_mod.os, "pipe", _rec_pipe_m2a)
        mp.setattr(lf_mod.os, "close", _rec_close_m2a)
        mp.setattr(lf_mod.subprocess, "Popen", _popen_fail_stdin_write)
        with pytest.raises(KeyboardInterrupt, match="interrupt right after Popen"):
            _run_bounded_process(
                [sys.executable, "-c", "pass"],
                env=base_env,
                timeout=5.0,
                label="r5-m2-post-popen-kbint",
                teardown_state=m2a_state_ii,
            )
    assert len(m2a_spawned) == 1
    assert m2a_spawned[0].returncode is not None
    sr_ii, sw_ii = m2a_pipes[0]
    assert m2a_closed.count(sr_ii) == 1 and m2a_closed.count(sw_ii) == 1
    assert m2a_state_ii["unconfirmed"] is False

    # --- 3. R5 M2b: SIGTERM delivered during supervisor's Popen handoff aborts the sessioned Git child ---
    m2b_children: list[subprocess.Popen[bytes]] = []
    in_r_b, in_w_b = os.pipe()
    out_r_b, out_w_b = os.pipe()
    err_r_b, err_w_b = os.pipe()
    try:
        def _popen_triggers_sigterm(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            m2b_children.append(p)
            # Simulate asynchronous SIGTERM arriving immediately after child spawn while `_defer_term` is active.
            sup_mod._on_sigterm(signal_mod.SIGTERM, None)
            return p

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod, "_term_requested", False)
            mp.setattr(sup_mod, "_defer_term", False)
            mp.setattr(sup_mod.subprocess, "Popen", _popen_triggers_sigterm)
            res_m2b = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "import time; time.sleep(60)"],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r5-m2b-sigterm-spawn",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r_b,
                stdout_fd=out_w_b,
                stderr_fd=err_w_b,
            )
        assert res_m2b["ok"] is False
        assert res_m2b["teardown_confirmed"] is True
        assert "SIGTERM" in str(res_m2b["error"])
        assert len(m2b_children) == 1 and m2b_children[0].returncode is not None
    finally:
        sup_mod._term_requested = False
        sup_mod._defer_term = False
        for p in m2b_children:
            if p.returncode is None:
                try:
                    real_killpg(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        for fd in (in_r_b, in_w_b, out_r_b, out_w_b, err_r_b, err_w_b):
            try:
                os.close(fd)
            except OSError:
                pass

    # --- 4. R5 M3: preserve BOTH primary cause and secondary abort failure (selector error + timeout) ---
    # 4a: selector error followed by abort exception preserves both reasons.
    m3a_children: list[subprocess.Popen[bytes]] = []
    in_r_3a, in_w_3a = os.pipe()
    out_r_3a, out_w_3a = os.pipe()
    err_r_3a, err_w_3a = os.pipe()
    try:
        class _BoomSelector(orig_sel_cls):  # type: ignore[misc, valid-type]
            def select(self, timeout: float | None = None) -> list[Any]:
                raise RuntimeError("primary selector boom")

        def _track_m3a(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            m3a_children.append(p)
            return p

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod.subprocess, "Popen", _track_m3a)
            mp.setattr(sup_mod.selectors, "DefaultSelector", _BoomSelector)
            mp.setattr(
                sup_mod,
                "_abort_process_group",
                lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("secondary abort boom")),
            )
            res_m3a = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "import time; time.sleep(60)"],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r5-m3-sel-and-abort",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r_3a,
                stdout_fd=out_w_3a,
                stderr_fd=err_w_3a,
            )
        assert res_m3a["ok"] is False and res_m3a["teardown_confirmed"] is False
        assert "primary selector boom" in str(res_m3a["error"])
        assert "secondary abort boom" in str(res_m3a["error"])
    finally:
        for p in m3a_children:
            if p.returncode is None:
                try:
                    real_killpg(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        for fd in (in_r_3a, in_w_3a, out_r_3a, out_w_3a, err_r_3a, err_w_3a):
            try:
                os.close(fd)
            except OSError:
                pass

    # 4b: timeout followed by failed teardown preserves BOTH timeout and teardown failure
    # in the supervisor status record AND in the fetch_locked_input_from_remote diagnostic.
    m3b_children: list[subprocess.Popen[bytes]] = []
    in_r_3b, in_w_3b = os.pipe()
    out_r_3b, out_w_3b = os.pipe()
    err_r_3b, err_w_3b = os.pipe()
    try:
        def _track_m3b(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            m3b_children.append(p)
            return p

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod.subprocess, "Popen", _track_m3b)
            mp.setattr(
                sup_mod,
                "_abort_process_group",
                lambda *_a, **_kw: (True, "killpg EPERM on live helper"),
            )
            res_m3b = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "import time; time.sleep(60)"],
                    "env": base_env,
                    "timeout": 0.1,
                    "label": "r5-m3-timeout-abort",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r_3b,
                stdout_fd=out_w_3b,
                stderr_fd=err_w_3b,
            )
        assert res_m3b["ok"] is False and res_m3b["teardown_confirmed"] is False
        assert "timed out after 0.1s" in str(res_m3b["error"])
        assert "killpg EPERM on live helper" in str(res_m3b["error"])
    finally:
        for p in m3b_children:
            if p.returncode is None:
                try:
                    real_killpg(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        for fd in (in_r_3b, in_w_3b, out_r_3b, out_w_3b, err_r_3b, err_w_3b):
            try:
                os.close(fd)
            except OSError:
                pass

    # Verify CLI-level LockFetchError preserves BOTH primary timeout and teardown error + retained dir.
    fake_m3_sup = tmp_path / "fake_m3_timeout_teardown_sup.py"
    fake_m3_sup.write_text(
        "import json, os, sys\n"
        "sfd = int(sys.argv[sys.argv.index('--status-fd') + 1])\n"
        "sys.stdin.readline()\n"
        "payload = {'ok': False, 'rc': None, 'teardown_confirmed': False, "
        "'error': 'r5-m3-cli: timed out after 0.1s; teardown error: killpg EPERM on live helper'}\n"
        "os.write(sfd, (json.dumps(payload) + '\\n').encode('utf-8'))\n"
        "os.close(sfd)\n",
        encoding="utf-8",
    )
    m3_retained: list[Path] = []
    orig_mkdtemp_m3 = lf_mod.tempfile.mkdtemp
    dummy_locked_r5 = LockedInput(
        name="tendcf",
        type="git",
        namespace=None,
        url="https://github.com/frdminc/tendcf",
        ref="master",
        rev="a" * 40,
        tree="b" * 40,
    )
    try:
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_SUPERVISOR_SCRIPT", fake_m3_sup)
            mp.setattr(
                lf_mod.tempfile,
                "mkdtemp",
                lambda *a, **kw: (m3_retained.append(Path(d := orig_mkdtemp_m3(*a, **kw))) or d),
            )
            mp.setattr(lf_mod, "_init_ephemeral_bare_repo", lambda *_a, **_kw: None)
            with pytest.raises(LockFetchError) as cli_m3_err:
                fetch_locked_input_from_remote(
                    dummy_locked_r5, _make_private_dir(tmp_path / "r5m3-cache"), timeout=5.0
                )
        msg_m3 = str(cli_m3_err.value)
        assert "timed out after 0.1s" in msg_m3
        assert "killpg EPERM on live helper" in msg_m3
        assert len(m3_retained) == 1 and str(m3_retained[0]) in msg_m3 and m3_retained[0].exists()
    finally:
        for d in m3_retained:
            if d.exists():
                shutil.rmtree(d)

    # --- 5. R5 M4: stderr read OSError triggers controlled teardown & fails (distinct from BlockingIOError) ---
    m4_err_fd: list[int] = []
    m4_err_reads = 0
    m4_eagain_seen = False
    m4_children: list[subprocess.Popen[bytes]] = []
    in_r_4, in_w_4 = os.pipe()
    out_r_4, out_w_4 = os.pipe()
    err_r_4, err_w_4 = os.pipe()
    try:
        def _track_m4(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            m4_children.append(p)
            assert p.stderr is not None
            m4_err_fd.append(p.stderr.fileno())
            return p

        def _faulty_stderr_read(fd: int, n: int) -> bytes:
            nonlocal m4_err_reads, m4_eagain_seen
            if m4_err_fd and fd == m4_err_fd[0]:
                m4_err_reads += 1
                if m4_err_reads == 1:
                    m4_eagain_seen = True
                    raise BlockingIOError(errno_mod.EAGAIN, "would block")
                if m4_err_reads == 2:
                    raise OSError(errno_mod.EIO, "simulated stderr transport I/O error")
            return real_read(fd, n)

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod.subprocess, "Popen", _track_m4)
            mp.setattr(sup_mod.os, "read", _faulty_stderr_read)
            res_m4 = sup_mod.run_supervised(
                {
                    "cmd": [
                        sys.executable,
                        "-c",
                        "import sys, time; sys.stderr.write('important git error\\n'); "
                        "sys.stderr.flush(); time.sleep(60)",
                    ],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r5-m4-stderr-read-err",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r_4,
                stdout_fd=out_w_4,
                stderr_fd=err_w_4,
            )
        assert m4_eagain_seen, "would-block path was not exercised before EIO"
        assert res_m4["ok"] is False
        assert res_m4["teardown_confirmed"] is True
        assert "failed reading err stream" in str(res_m4["error"])
        assert "simulated stderr transport I/O error" in str(res_m4["error"])
        assert len(m4_children) == 1 and m4_children[0].returncode is not None
    finally:
        for p in m4_children:
            if p.returncode is None:
                try:
                    real_killpg(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        for fd in (in_r_4, in_w_4, out_r_4, out_w_4, err_r_4, err_w_4):
            try:
                os.close(fd)
            except OSError:
                pass

    # --- 6. R5 L1: host rejects contradictory / non-literal success status records ---
    bad_records = [
        {"ok": True, "rc": 0, "teardown_confirmed": False, "error": None},
        {"ok": 1, "rc": 0, "teardown_confirmed": True, "error": None},
        {"ok": True, "rc": True, "teardown_confirmed": True, "error": None},
        {"ok": True, "rc": 0, "teardown_confirmed": 1, "error": None},
    ]
    for idx, bad_payload in enumerate(bad_records):
        fake_l1_sup = tmp_path / f"fake_l1_sup_{idx}.py"
        fake_l1_sup.write_text(
            "import json, os, sys\n"
            "sfd = int(sys.argv[sys.argv.index('--status-fd') + 1])\n"
            "sys.stdin.readline()\n"
            f"os.write(sfd, ({json_mod.dumps(bad_payload)!r} + '\\n').encode('utf-8'))\n"
            "os.close(sfd)\n",
            encoding="utf-8",
        )
        l1_state: dict[str, Any] = {"unconfirmed": False, "reason": None}
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_SUPERVISOR_SCRIPT", fake_l1_sup)
            with pytest.raises(LockFetchError) as l1_err:
                _run_bounded_process(
                    [sys.executable, "-c", "pass"],
                    env=base_env,
                    timeout=5.0,
                    label=f"r5-l1-bad-{idx}",
                    teardown_state=l1_state,
                )
        if bad_payload["teardown_confirmed"] is not True or isinstance(bad_payload["rc"], bool):
            assert l1_err.value.teardown_unconfirmed is True
            assert l1_state["unconfirmed"] is True


def test_issue139_r6_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R6 regressions: H1 post-reap SIGTERM never signals recycled PGID, M1 SIGINT spawn handoff
    & single foreground owner, M2 delayed-supervisor SIGTERM escalation without SIGKILL orphaning,
    and M3 host-facing write/registration errors & set_blocking failure.
    """
    import errno as errno_mod
    import selectors as selectors_mod
    import signal as signal_mod
    import socket as socket_mod
    import tendcf._fetch_supervisor as sup_mod
    import tendcf.lock_fetch as lf_mod

    real_popen = subprocess.Popen
    real_waitpid = os.waitpid
    real_killpg = os.killpg
    real_write = os.write
    real_set_blocking = os.set_blocking
    orig_sel_cls = selectors_mod.DefaultSelector
    base_env = {"PATH": os.environ.get("PATH", os.defpath)}

    # --- 1. R6 H1: post-reap SIGTERM after real final waitpid NEVER calls killpg again ---
    killpg_calls: list[tuple[int, int]] = []
    h1_children: list[subprocess.Popen[bytes]] = []
    in_r1, in_w1 = os.pipe()
    out_r1, out_w1 = os.pipe()
    err_r1, err_w1 = os.pipe()
    try:
        def _track_h1(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            if kwargs.get("start_new_session"):
                h1_children.append(p)
            return p

        def _record_killpg(pgid: int, sig: int) -> None:
            # Recording-only sink: never delivers a signal if a regression targets a reaped PGID.
            killpg_calls.append((pgid, sig))

        def _waitpid_sigterm_after_reap(pid: int, options: int) -> tuple[int, int]:
            waited_pid, status = real_waitpid(pid, options)
            if options == 0 and waited_pid == pid:
                # Invoke production signal handler immediately after kernel reap, before
                # run_supervised assigns proc.returncode or teardown_done!
                sup_mod._on_term_signal(signal_mod.SIGTERM, None)
            return waited_pid, status

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod, "_term_requested", False)
            mp.setattr(sup_mod, "_defer_term", False)
            mp.setattr(sup_mod.subprocess, "Popen", _track_h1)
            mp.setattr(sup_mod.os, "killpg", _record_killpg)
            mp.setattr(sup_mod.os, "waitpid", _waitpid_sigterm_after_reap)
            res_h1 = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "import sys; sys.exit(0)"],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r6-h1-post-reap-sigterm",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r1,
                stdout_fd=out_w1,
                stderr_fd=err_w1,
            )
        assert len(h1_children) == 1
        assert len(killpg_calls) == 1, f"expected only 1 pre-reap killpg, got {killpg_calls!r}"
        assert res_h1["ok"] is False
        assert res_h1["teardown_confirmed"] is False
        assert "SIGTERM" in str(res_h1["error"])
    finally:
        sup_mod._term_requested = False
        sup_mod._defer_term = False
        for fd in (in_r1, in_w1, out_r1, out_w1, err_r1, err_w1):
            try:
                os.close(fd)
            except OSError:
                pass

    # --- 2. R6 M1: SIGINT during spawn handoff & single foreground owner ---
    # 2a: SIGINT delivered via _on_term_signal during Popen handoff is deferred until proc is bound,
    # then kills and reaps the live child cleanly.
    m1a_children: list[subprocess.Popen[bytes]] = []
    in_r2a, in_w2a = os.pipe()
    out_r2a, out_w2a = os.pipe()
    err_r2a, err_w2a = os.pipe()
    try:
        def _popen_triggers_sigint(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            if kwargs.get("start_new_session"):
                m1a_children.append(p)
                sup_mod._on_term_signal(signal_mod.SIGINT, None)
            return p

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod, "_term_requested", False)
            mp.setattr(sup_mod, "_defer_term", False)
            mp.setattr(sup_mod.subprocess, "Popen", _popen_triggers_sigint)
            res_m1a = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "import time; time.sleep(60)"],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r6-m1a-sigint-deferred",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r2a,
                stdout_fd=out_w2a,
                stderr_fd=err_w2a,
            )
        assert res_m1a["ok"] is False
        assert res_m1a["teardown_confirmed"] is True
        assert "SIGINT" in str(res_m1a["error"])
        assert len(m1a_children) == 1 and m1a_children[0].returncode is not None
    finally:
        sup_mod._term_requested = False
        sup_mod._defer_term = False
        for p in m1a_children:
            if p.returncode is None:
                try:
                    real_killpg(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        for fd in (in_r2a, in_w2a, out_r2a, out_w2a, err_r2a, err_w2a):
            try:
                os.close(fd)
            except OSError:
                pass

    # 2b: Even if a raw KeyboardInterrupt unwinds Popen AFTER child creation before returning handle,
    # run_supervised NEVER reports teardown_confirmed=True while the child is alive!
    m1b_children: list[subprocess.Popen[bytes]] = []
    in_r2b, in_w2b = os.pipe()
    out_r2b, out_w2b = os.pipe()
    err_r2b, err_w2b = os.pipe()
    try:
        def _popen_raises_kbint_after_spawn(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            if kwargs.get("start_new_session"):
                m1b_children.append(p)
                raise KeyboardInterrupt("raw SIGINT before Popen returned")
            return p

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod, "_term_requested", False)
            mp.setattr(sup_mod, "_defer_term", False)
            mp.setattr(sup_mod.subprocess, "Popen", _popen_raises_kbint_after_spawn)
            res_m1b = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "import time; time.sleep(60)"],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r6-m1b-raw-kbint-after-spawn",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r2b,
                stdout_fd=out_w2b,
                stderr_fd=err_w2b,
            )
        assert len(m1b_children) == 1
        assert m1b_children[0].poll() is None, "probe child should still be alive"
        assert res_m1b["ok"] is False
        assert res_m1b["teardown_confirmed"] is False
    finally:
        for p in m1b_children:
            if p.returncode is None:
                try:
                    real_killpg(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        for fd in (in_r2b, in_w2b, out_r2b, out_w2b, err_r2b, err_w2b):
            try:
                os.close(fd)
            except OSError:
                pass

    # 2c: Host spawns supervisor in its own session (start_new_session=True) for single Ctrl-C owner.
    sup_popen_kwargs: list[dict[str, Any]] = []

    def _spy_host_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        sup_popen_kwargs.append(dict(kwargs))
        return real_popen(*args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(lf_mod.subprocess, "Popen", _spy_host_popen)
        rc_2c, _, _ = _run_bounded_process(
            [sys.executable, "-c", "pass"],
            env=base_env,
            timeout=5.0,
            label="r6-m1c-session-check",
        )
    assert rc_2c == 0
    assert sup_popen_kwargs and sup_popen_kwargs[0].get("start_new_session") is True

    # --- 3. R6 M2 + R7 H1/L1: identity-stable cancel mid-scan & zero numeric-PID signals from host ---
    # 3a: Long watch_dir scan checks stdin EOF cooperatively mid-scan without any host SIGTERM/SIGKILL.
    m2a_watch = tmp_path / "m2a-watch"
    m2a_watch.mkdir()
    for sub_i in range(4):
        sub_d = m2a_watch / f"d{sub_i}"
        sub_d.mkdir()
        for f_i in range(20):
            (sub_d / f"f{f_i}").write_bytes(b"x")
    m2a_sock_dir = Path("/tmp") / f"tcf139-r7h1a-{os.getpid()}-{time.time_ns()}"
    m2a_sock_dir.mkdir(mode=0o700)
    m2a_sock = m2a_sock_dir / "child.sock"
    m2a_srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    slow_scan_sup = tmp_path / "slow_scan_sup.py"
    slow_scan_sup.write_text(
        f"import sys; sys.path.insert(0, {str(Path(sup_mod.__file__).parent.parent)!r})\n"
        "import os, time, tendcf._fetch_supervisor as s\n"
        "real_scandir = os.scandir\n"
        "def slow_scandir(path):\n"
        "    time.sleep(0.05)\n"
        "    return real_scandir(path)\n"
        "s.os.scandir = slow_scandir\n"
        "raise SystemExit(s.main())\n",
        encoding="utf-8",
    )
    m2a_term_or_kill = False
    try:
        m2a_srv.bind(str(m2a_sock))
        m2a_srv.listen(1)
        m2a_srv.settimeout(5.0)
        child_2a = (
            "import socket, time; "
            f"c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect({str(m2a_sock)!r}); "
            "c.sendall(b'UP'); time.sleep(60)"
        )

        def _spy_no_pid_signals(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            orig_t, orig_k, orig_ss = p.terminate, p.kill, p.send_signal

            def _bad_sig(*_a: Any, **_kw: Any) -> None:
                nonlocal m2a_term_or_kill
                m2a_term_or_kill = True
                raise AssertionError("host must never signal supervisor by numeric PID")

            p.terminate = _bad_sig  # type: ignore[method-assign]
            p.kill = _bad_sig  # type: ignore[method-assign]
            p.send_signal = _bad_sig  # type: ignore[method-assign]
            _ = (orig_t, orig_k, orig_ss)
            return p

        class _CancelOnceChildReadySelector(orig_sel_cls):  # type: ignore[misc, valid-type]
            def __init__(self) -> None:
                super().__init__()
                self._triggered = False

            def select(self, timeout: float | None = None) -> list[Any]:
                if not self._triggered:
                    self._triggered = True
                    conn_a, _ = m2a_srv.accept()
                    try:
                        assert conn_a.recv(16) == b"UP"
                        time.sleep(0.08)
                    finally:
                        conn_a.close()
                    raise KeyboardInterrupt("cancel mid-scan via stdin EOF")
                return super().select(timeout)

        m2a_state: dict[str, Any] = {"unconfirmed": False, "reason": None}
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_SUPERVISOR_SCRIPT", slow_scan_sup)
            mp.setattr(lf_mod.subprocess, "Popen", _spy_no_pid_signals)
            mp.setattr(selectors_mod, "DefaultSelector", _CancelOnceChildReadySelector)
            t0_2a = time.monotonic()
            with pytest.raises(KeyboardInterrupt, match="cancel mid-scan via stdin EOF"):
                _run_bounded_process(
                    [sys.executable, "-c", child_2a],
                    env=base_env,
                    timeout=30.0,
                    label="r7-h1a-mid-scan-eof",
                    watch_dir=m2a_watch,
                    max_watch_bytes=1024 * 1024,
                    teardown_state=m2a_state,
                )
            elapsed_2a = time.monotonic() - t0_2a
        assert elapsed_2a < 3.0, f"mid-scan EOF cancel took too long: {elapsed_2a:.2f}s"
        assert m2a_term_or_kill is False
        assert m2a_state["unconfirmed"] is False
    finally:
        m2a_srv.close()
        shutil.rmtree(m2a_sock_dir, ignore_errors=True)

    # 3b: Delayed/unresponsive supervisor with deterministic readiness handshake AFTER installing
    # SIG_IGN (R7 L1) — host sends ZERO numeric-PID signals (no terminate, no kill, no os.kill)
    # and keeps the supervisor alive as owner with teardown_state['unconfirmed'] = True.
    m2b_sock_dir = Path("/tmp") / f"tcf139-r7h1b-{os.getpid()}-{time.time_ns()}"
    m2b_sock_dir.mkdir(mode=0o700)
    m2b_sock = m2b_sock_dir / "ready.sock"
    m2b_srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    unresponsive_sup = tmp_path / "unresponsive_sup.py"
    unresponsive_sup.write_text(
        "import signal, socket, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "sys.stdin.readline()\n"
        f"c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect({str(m2b_sock)!r})\n"
        "c.sendall(b'READY'); c.close()\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    m2b_procs: list[subprocess.Popen[bytes]] = []
    pid_signal_called = False

    def _wrap_unresponsive_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        m2b_procs.append(p)
        orig_wait = p.wait

        def _short_wait(timeout: float | None = None) -> int:
            return orig_wait(timeout=min(timeout, 0.1) if timeout is not None else 0.1)

        def _forbid_pid_sig(*_a: Any, **_kw: Any) -> None:
            nonlocal pid_signal_called
            pid_signal_called = True

        p.wait = _short_wait  # type: ignore[method-assign]
        p.kill = _forbid_pid_sig  # type: ignore[method-assign]
        p.terminate = _forbid_pid_sig  # type: ignore[method-assign]
        p.send_signal = _forbid_pid_sig  # type: ignore[method-assign]
        return p

    class _CancelAfterReadySelector(orig_sel_cls):  # type: ignore[misc, valid-type]
        def select(self, timeout: float | None = None) -> list[Any]:
            conn_b, _ = m2b_srv.accept()
            try:
                assert conn_b.recv(16) == b"READY"
            finally:
                conn_b.close()
            raise KeyboardInterrupt("cancel against delayed supervisor after READY")

    m2b_state: dict[str, Any] = {"unconfirmed": False, "reason": None}
    try:
        m2b_srv.bind(str(m2b_sock))
        m2b_srv.listen(1)
        m2b_srv.settimeout(5.0)
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_SUPERVISOR_SCRIPT", unresponsive_sup)
            mp.setattr(lf_mod.subprocess, "Popen", _wrap_unresponsive_popen)
            mp.setattr(selectors_mod, "DefaultSelector", _CancelAfterReadySelector)
            orig_mono = lf_mod.time.monotonic
            mono_t = [orig_mono()]

            def _fast_mono() -> float:
                mono_t[0] += 0.6
                return mono_t[0]

            mp.setattr(lf_mod.time, "monotonic", _fast_mono)
            with pytest.raises(KeyboardInterrupt, match="cancel against delayed supervisor after READY"):
                _run_bounded_process(
                    [sys.executable, "-c", "pass"],
                    env=base_env,
                    timeout=5.0,
                    label="r7-h1b-no-pid-signals",
                    teardown_state=m2b_state,
                )
        assert pid_signal_called is False, "host must never send numeric-PID signals to supervisor"
        assert m2b_state["unconfirmed"] is True
        assert len(m2b_procs) == 1 and m2b_procs[0].poll() is None
    finally:
        m2b_srv.close()
        for p in m2b_procs:
            if p.poll() is None:
                try:
                    os.kill(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    subprocess.Popen.wait(p, timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        shutil.rmtree(m2b_sock_dir, ignore_errors=True)

    # --- 3c. R7 M1: SIGTERM during entry to `_safe_abort` (cancel & timeout branches) STILL aborts Git ---
    for branch_mode in ("cancel", "timeout"):
        m1_r7_children: list[subprocess.Popen[bytes]] = []
        in_r7, in_w7 = os.pipe()
        out_r7, out_w7 = os.pipe()
        err_r7, err_w7 = os.pipe()
        injected = False
        orig_abort = sup_mod._abort_process_group
        try:
            def _track_r7m1(*args: Any, m1_r7_children=m1_r7_children, **kwargs: Any) -> subprocess.Popen[bytes]:
                p = real_popen(*args, **kwargs)
                if kwargs.get("start_new_session"):
                    m1_r7_children.append(p)
                return p

            def _trace_sigterm_before_safe_abort(frame: Any, event: str, _arg: Any) -> Any:
                nonlocal injected
                if (
                    not injected
                    and event == "call"
                    and frame.f_code.co_name == "_safe_abort"
                ):
                    injected = True
                    # Deliver SIGTERM right on entry to `_safe_abort`, BEFORE `_defer_term = True`!
                    # Because `teardown_done` is NOT set before abort runs, outer handler MUST still
                    # enter `_safe_abort` and terminate + reap the sessioned child.
                    sup_mod._on_term_signal(signal_mod.SIGTERM, None)
                return _trace_sigterm_before_safe_abort

            if branch_mode == "cancel":
                os.close(in_w7)
                in_w7 = -1

            with monkeypatch.context() as mp:
                mp.setattr(sup_mod, "_term_requested", False)
                mp.setattr(sup_mod, "_defer_term", False)
                mp.setattr(sup_mod.subprocess, "Popen", _track_r7m1)
                mp.setattr(sup_mod, "_abort_process_group", orig_abort)
                prev_trace = sys.gettrace()
                sys.settrace(_trace_sigterm_before_safe_abort)
                try:
                    res_r7m1 = sup_mod.run_supervised(
                        {
                            "cmd": [sys.executable, "-c", "import time; time.sleep(60)"],
                            "env": base_env,
                            "timeout": 0.05 if branch_mode == "timeout" else 5.0,
                            "label": f"r7-m1-sigterm-entry-{branch_mode}",
                            "max_stdout_bytes": 4096,
                            "max_stderr_bytes": 4096,
                            "watch_dir": None,
                            "max_watch_bytes": None,
                        },
                        stdin_fd=in_r7,
                        stdout_fd=out_w7,
                        stderr_fd=err_w7,
                    )
                finally:
                    sys.settrace(prev_trace)
            assert injected is True, f"trace hook did not fire for {branch_mode}"
            assert res_r7m1["ok"] is False
            assert res_r7m1["teardown_confirmed"] is True
            assert len(m1_r7_children) == 1 and m1_r7_children[0].returncode is not None
        finally:
            sup_mod._term_requested = False
            sup_mod._defer_term = False
            for p in m1_r7_children:
                if p.returncode is None:
                    try:
                        real_killpg(p.pid, signal_mod.SIGKILL)
                    except OSError:
                        pass
                    try:
                        p.wait(timeout=3.0)
                    except (OSError, subprocess.SubprocessError):
                        pass
            for fd in (in_r7, in_w7, out_r7, out_w7, err_r7, err_w7):
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    # --- 4. R6 M3: output-side write/registration errors + set_blocking failure ---
    # 4a: Astra's exact probe — real child writes diagnostic to stderr and exits 7; EIO on
    # supervisor's host-facing stderr write returns ok=False, rc=7, teardown_confirmed=True.
    in_r4a, in_w4a = os.pipe()
    out_r4a, out_w4a = os.pipe()
    err_r4a, err_w4a = os.pipe()
    try:
        def _eio_on_host_stderr(fd: int, data: Any) -> int:
            if fd == err_w4a:
                raise OSError(errno_mod.EIO, "simulated host stderr write EIO")
            return real_write(fd, data)

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod.os, "write", _eio_on_host_stderr)
            res_4a = sup_mod.run_supervised(
                {
                    "cmd": [
                        sys.executable,
                        "-c",
                        "import sys; sys.stderr.write('fatal: bad ref\\n'); sys.stderr.flush(); sys.exit(7)",
                    ],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r6-m3a-stderr-write-eio",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r4a,
                stdout_fd=out_w4a,
                stderr_fd=err_w4a,
            )
        assert res_4a["ok"] is False
        assert res_4a["rc"] == 7
        assert res_4a["teardown_confirmed"] is True
        assert "failed forwarding err diagnostics" in str(res_4a["error"])
        assert "simulated host stderr write EIO" in str(res_4a["error"])
        assert "child exit status 7" in str(res_4a["error"])
    finally:
        for fd in (in_r4a, in_w4a, out_r4a, out_w4a, err_r4a, err_w4a):
            try:
                os.close(fd)
            except OSError:
                pass

    # 4b: Selector EVENT_WRITE registration failure is reported (never silently dropped).
    in_r4b, in_w4b = os.pipe()
    out_r4b, out_w4b = os.pipe()
    err_r4b, err_w4b = os.pipe()
    try:
        class _FailWriteRegSelector(orig_sel_cls):  # type: ignore[misc, valid-type]
            def register(self, fileobj: Any, events: int, data: Any = None) -> Any:
                if events & selectors_mod.EVENT_WRITE:
                    raise OSError(errno_mod.ENOMEM, "simulated EVENT_WRITE register failure")
                return super().register(fileobj, events, data)

        def _eagain_on_host_stdout(fd: int, data: Any) -> int:
            if fd == out_w4b:
                raise BlockingIOError(errno_mod.EAGAIN, "stdout pipe full")
            return real_write(fd, data)

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod.selectors, "DefaultSelector", _FailWriteRegSelector)
            mp.setattr(sup_mod.os, "write", _eagain_on_host_stdout)
            res_4b = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "import sys; sys.stdout.write('hello\\n'); sys.exit(0)"],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r6-m3b-write-reg-fail",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r4b,
                stdout_fd=out_w4b,
                stderr_fd=err_w4b,
            )
        assert res_4b["ok"] is False
        assert res_4b["teardown_confirmed"] is True
        assert "simulated EVENT_WRITE register failure" in str(res_4b["error"])
    finally:
        for fd in (in_r4b, in_w4b, out_r4b, out_w4b, err_r4b, err_w4b):
            try:
                os.close(fd)
            except OSError:
                pass

    # 4c: Failing os.set_blocking on required output pipe aborts setup BEFORE Popen.
    in_r4c, in_w4c = os.pipe()
    out_r4c, out_w4c = os.pipe()
    err_r4c, err_w4c = os.pipe()
    spawned_4c = False
    try:
        def _fail_set_blocking(fd: int, blocking: bool) -> None:
            if fd == out_w4c:
                raise OSError(errno_mod.EINVAL, "cannot set non-blocking on stdout")
            real_set_blocking(fd, blocking)

        def _forbid_popen_4c(*_a: Any, **_kw: Any) -> Any:
            nonlocal spawned_4c
            spawned_4c = True
            raise AssertionError("Popen must not run when set_blocking fails")

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod.os, "set_blocking", _fail_set_blocking)
            mp.setattr(sup_mod.subprocess, "Popen", _forbid_popen_4c)
            res_4c = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", "pass"],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r6-m3c-setblocking-fail",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r4c,
                stdout_fd=out_w4c,
                stderr_fd=err_w4c,
            )
        assert not spawned_4c
        assert res_4c["ok"] is False and res_4c["teardown_confirmed"] is True
        assert "non-blocking" in str(res_4c["error"])
    finally:
        for fd in (in_r4c, in_w4c, out_r4c, out_w4c, err_r4c, err_w4c):
            try:
                os.close(fd)
            except OSError:
                pass


def test_issue139_r8_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R8 regressions: M1 interrupt during post-denial reap never clears unconfirmed teardown,
    and M2 post-reap final storage scan honors stdin EOF cancellation and deadline with teardown_confirmed=True.
    """
    import errno as errno_mod
    import selectors as selectors_mod
    import signal as signal_mod
    import socket as socket_mod
    import tendcf._fetch_supervisor as sup_mod
    import tendcf.lock_fetch as lf_mod
    from tendcf.lockfile import LockedInput

    real_popen = subprocess.Popen
    real_waitpid = os.waitpid
    orig_sel_cls = selectors_mod.DefaultSelector
    base_env = {"PATH": os.environ.get("PATH", os.defpath)}

    # --- 1. R8 M1 + R9 L1: SIGTERM during post-group-signal-denial reap preserves unconfirmed=True & denial cause ---
    # Use socket challenge-response (PING/PONG) to prove helper liveness post-return and release it
    # via connection close (identity-stable handle, never os.kill on a saved PID).
    m1_sock_dir = Path("/tmp") / f"tcf139-r8m1-{os.getpid()}-{time.time_ns()}"
    m1_sock_dir.mkdir(mode=0o700)
    m1_sock = m1_sock_dir / "helper.sock"
    m1_srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    m1_conn: socket_mod.socket | None = None
    in_r1, in_w1 = os.pipe()
    out_r1, out_w1 = os.pipe()
    err_r1, err_w1 = os.pipe()
    sigterm_injected = False
    try:
        m1_srv.bind(str(m1_sock))
        m1_srv.listen(1)
        m1_srv.settimeout(5.0)
        helper_code = (
            "import socket\n"
            f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect({str(m1_sock)!r})\n"
            "s.settimeout(10.0)\n"
            "s.sendall(b'READY')\n"
            "if s.recv(16) == b'PING':\n"
            "    s.sendall(b'PONG')\n"
            "    s.recv(16)\n"
            "s.close()\n"
        )
        leader_code = (
            "import subprocess, sys, time; "
            f"subprocess.Popen([sys.executable, '-c', {helper_code!r}], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True); "
            "time.sleep(0.15); sys.exit(0)"
        )

        def _waitpid_sigterm_on_first_wnohang(pid: int, options: int) -> tuple[int, int]:
            nonlocal sigterm_injected
            if options == os.WNOHANG and not sigterm_injected:
                sigterm_injected = True
                sup_mod._on_term_signal(signal_mod.SIGTERM, None)
            return real_waitpid(pid, options)

        with monkeypatch.context() as mp:
            mp.setattr(sup_mod, "_term_requested", False)
            mp.setattr(sup_mod, "_defer_term", False)
            mp.setattr(
                sup_mod.os,
                "killpg",
                lambda _pgid, _sig: (_ for _ in ()).throw(
                    PermissionError(errno_mod.EPERM, "simulated group denial")
                ),
            )
            mp.setattr(sup_mod.os, "waitpid", _waitpid_sigterm_on_first_wnohang)
            res_m1 = sup_mod.run_supervised(
                {
                    "cmd": [sys.executable, "-c", leader_code],
                    "env": base_env,
                    "timeout": 5.0,
                    "label": "r8-m1-denial-plus-sigterm",
                    "max_stdout_bytes": 4096,
                    "max_stderr_bytes": 4096,
                    "watch_dir": None,
                    "max_watch_bytes": None,
                },
                stdin_fd=in_r1,
                stdout_fd=out_w1,
                stderr_fd=err_w1,
            )
        assert sigterm_injected is True
        assert res_m1["ok"] is False
        assert res_m1["teardown_confirmed"] is False, (
            f"interrupt must never clear prior group-signal failure: {res_m1!r}"
        )
        assert "failed to terminate process group" in str(res_m1["error"])
        assert "SIGTERM" in str(res_m1["error"])
        m1_conn, _ = m1_srv.accept()
        m1_conn.settimeout(5.0)
        assert m1_conn.recv(16) == b"READY"
        m1_conn.sendall(b"PING")
        assert m1_conn.recv(16) == b"PONG"
    finally:
        sup_mod._term_requested = False
        sup_mod._defer_term = False
        if m1_conn is not None:
            try:
                m1_conn.close()
            except OSError:
                pass
        m1_srv.close()
        for fd in (in_r1, in_w1, out_r1, out_w1, err_r1, err_w1):
            try:
                os.close(fd)
            except OSError:
                pass
        shutil.rmtree(m1_sock_dir, ignore_errors=True)

    # Also verify host retention on the exact combined denial+SIGTERM unconfirmed status.
    fake_r8m1_sup = tmp_path / "fake_r8m1_sup.py"
    fake_r8m1_sup.write_text(
        "import json, os, sys\n"
        "sfd = int(sys.argv[sys.argv.index('--status-fd') + 1])\n"
        "sys.stdin.readline()\n"
        f"os.write(sfd, ({json.dumps(res_m1)!r} + '\\n').encode('utf-8'))\n"
        "os.close(sfd)\n",
        encoding="utf-8",
    )
    r8m1_retained: list[Path] = []
    orig_mkdtemp = lf_mod.tempfile.mkdtemp
    dummy_locked_r8 = LockedInput(
        name="tendcf",
        type="git",
        namespace=None,
        url="https://github.com/frdminc/tendcf",
        ref="master",
        rev="a" * 40,
        tree="b" * 40,
    )
    try:
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_SUPERVISOR_SCRIPT", fake_r8m1_sup)
            mp.setattr(
                lf_mod.tempfile,
                "mkdtemp",
                lambda *a, **kw: (r8m1_retained.append(Path(d := orig_mkdtemp(*a, **kw))) or d),
            )
            mp.setattr(lf_mod, "_init_ephemeral_bare_repo", lambda *_a, **_kw: None)
            with pytest.raises(LockFetchError) as ret_err:
                fetch_locked_input_from_remote(
                    dummy_locked_r8, _make_private_dir(tmp_path / "r8m1-cache"), timeout=5.0
                )
        assert ret_err.value.teardown_unconfirmed is True
        assert "failed to terminate process group" in str(ret_err.value)
        assert "SIGTERM" in str(ret_err.value)
        assert len(r8m1_retained) == 1 and r8m1_retained[0].exists()
    finally:
        for d in r8m1_retained:
            if d.exists():
                shutil.rmtree(d)

    # --- 2. R8 M2 + R9 M1/M2: post-reap final storage scan honors cancel_fd AND deadline (even on empty dir) ---
    # 2a: Real host + supervisor with slow post-reap scan (>6s if uninterrupted) and explicit
    # FINAL_SCAN handshake; records actual supervisor verdict to prove cancellation came from
    # the final scan's cancel_fd (not normal completion!).
    m2_watch = tmp_path / "r8m2-watch"
    m2_watch.mkdir()
    for sub_i in range(40):
        sub_d = m2_watch / f"s{sub_i}"
        sub_d.mkdir()
        (sub_d / "f").write_bytes(b"y")

    m2_sock_dir = Path("/tmp") / f"tcf139-r8m2-{os.getpid()}-{time.time_ns()}"
    m2_sock_dir.mkdir(mode=0o700)
    m2_sock = m2_sock_dir / "final_scan.sock"
    m2_verdict_file = tmp_path / "r8m2-verdict.json"
    m2_srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    final_scan_sup = tmp_path / "final_scan_sup.py"
    final_scan_sup.write_text(
        f"import sys; sys.path.insert(0, {str(Path(sup_mod.__file__).parent.parent)!r})\n"
        "import json, os, pathlib, socket, time, tendcf._fetch_supervisor as s\n"
        "real_waitpid = os.waitpid\n"
        "real_scandir = os.scandir\n"
        "real_run_supervised = s.run_supervised\n"
        "reaped = [False]\n"
        "notified = [False]\n"
        "def track_waitpid(pid, opts):\n"
        "    res = real_waitpid(pid, opts)\n"
        "    if opts == 0 and res[0] == pid:\n"
        "        reaped[0] = True\n"
        "    return res\n"
        "def slow_post_reap_scandir(path):\n"
        "    if reaped[0]:\n"
        "        if not notified[0]:\n"
        "            notified[0] = True\n"
        f"            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect({str(m2_sock)!r})\n"
        "            c.sendall(b'FINAL_SCAN'); c.close()\n"
        "        time.sleep(0.15)\n"
        "    return real_scandir(path)\n"
        "def recording_run_supervised(cfg, **kw):\n"
        "    res = real_run_supervised(cfg, **kw)\n"
        f"    pathlib.Path({str(m2_verdict_file)!r}).write_text(json.dumps(res), encoding='utf-8')\n"
        "    return res\n"
        "s.os.waitpid = track_waitpid\n"
        "s.os.scandir = slow_post_reap_scandir\n"
        "s.run_supervised = recording_run_supervised\n"
        "raise SystemExit(s.main())\n",
        encoding="utf-8",
    )
    m2_sup_procs: list[subprocess.Popen[bytes]] = []
    try:
        m2_srv.bind(str(m2_sock))
        m2_srv.listen(1)
        m2_srv.settimeout(5.0)

        def _track_m2_sup(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            p = real_popen(*args, **kwargs)
            m2_sup_procs.append(p)
            return p

        class _CancelAtFinalScanSelector(orig_sel_cls):  # type: ignore[misc, valid-type]
            def __init__(self) -> None:
                super().__init__()
                self._fired = False

            def select(self, timeout: float | None = None) -> list[Any]:
                if not self._fired:
                    self._fired = True
                    conn_f, _ = m2_srv.accept()
                    try:
                        assert conn_f.recv(16) == b"FINAL_SCAN"
                    finally:
                        conn_f.close()
                    raise KeyboardInterrupt("cancel at post-reap final scan")
                return super().select(timeout)

        m2_state: dict[str, Any] = {"unconfirmed": False, "reason": None}
        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_SUPERVISOR_SCRIPT", final_scan_sup)
            mp.setattr(lf_mod.subprocess, "Popen", _track_m2_sup)
            mp.setattr(selectors_mod, "DefaultSelector", _CancelAtFinalScanSelector)
            t0_m2 = time.monotonic()
            with pytest.raises(KeyboardInterrupt, match="cancel at post-reap final scan"):
                _run_bounded_process(
                    [sys.executable, "-c", "pass"],
                    env=base_env,
                    timeout=30.0,
                    label="r8-m2-post-reap-scan-cancel",
                    watch_dir=m2_watch,
                    max_watch_bytes=10 * 1024 * 1024,
                    teardown_state=m2_state,
                )
            elapsed_m2 = time.monotonic() - t0_m2
        assert elapsed_m2 < 2.5, f"post-reap final scan stalled cancel for {elapsed_m2:.2f}s"
        assert m2_state["unconfirmed"] is False
        assert len(m2_sup_procs) == 1 and m2_sup_procs[0].returncode is not None
        recorded_verdict = json.loads(m2_verdict_file.read_text(encoding="utf-8"))
        assert recorded_verdict["ok"] is False
        assert recorded_verdict["rc"] == 0
        assert recorded_verdict["teardown_confirmed"] is True
        assert "cancelled by caller" in str(recorded_verdict["error"])
    finally:
        m2_srv.close()
        for p in m2_sup_procs:
            if p.poll() is None:
                try:
                    os.kill(p.pid, signal_mod.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=3.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        shutil.rmtree(m2_sock_dir, ignore_errors=True)

    # 2b: R9 M1 + M2 mutation-proof empty-dir probes — inside the final scandir on an EMPTY
    # watch_dir (last directory!), separately (i) close the cancellation pipe and (ii) advance
    # a controlled monotonic clock past production's actual configured deadline. Removing
    # cancel_fd, deadline, or the trailing _check_interrupt() fails these checks directly.
    empty_watch = tmp_path / "r9m1-empty-watch"
    empty_watch.mkdir()
    real_scandir = os.scandir
    real_monotonic = time.monotonic

    for final_mode in ("cancel", "timeout"):
        in_r2e, in_w2e = os.pipe()
        out_r2e, out_w2e = os.pipe()
        err_r2e, err_w2e = os.pipe()
        reaped_e = [False]
        clock_offset = [0.0]
        triggered_e = False
        try:
            def _waitpid_mark_e(pid: int, opts: int, *, reaped_e=reaped_e) -> tuple[int, int]:
                r = real_waitpid(pid, opts)
                if opts == 0 and r[0] == pid:
                    reaped_e[0] = True
                return r

            def _controlled_mono_e(*, clock_offset=clock_offset) -> float:
                return real_monotonic() + clock_offset[0]

            def _scandir_trigger_on_final(path: Any, *, clock_offset=clock_offset, final_mode=final_mode, reaped_e=reaped_e) -> Any:
                nonlocal triggered_e, in_w2e
                it = real_scandir(path)
                if reaped_e[0] and not triggered_e:
                    triggered_e = True
                    if final_mode == "cancel":
                        os.close(in_w2e)
                        in_w2e = -1
                    else:
                        clock_offset[0] += 100.0
                return it

            with monkeypatch.context() as mp:
                mp.setattr(sup_mod.os, "waitpid", _waitpid_mark_e)
                mp.setattr(sup_mod.os, "scandir", _scandir_trigger_on_final)
                mp.setattr(sup_mod.time, "monotonic", _controlled_mono_e)
                res_e = sup_mod.run_supervised(
                    {
                        "cmd": [sys.executable, "-c", "pass"],
                        "env": base_env,
                        "timeout": 5.0,
                        "label": f"r9-m1-empty-final-{final_mode}",
                        "max_stdout_bytes": 4096,
                        "max_stderr_bytes": 4096,
                        "watch_dir": str(empty_watch),
                        "max_watch_bytes": 10 * 1024 * 1024,
                    },
                    stdin_fd=in_r2e,
                    stdout_fd=out_w2e,
                    stderr_fd=err_w2e,
                )
            assert triggered_e is True
            assert res_e["ok"] is False
            assert res_e["rc"] == 0
            assert res_e["teardown_confirmed"] is True
            expected_substr = "cancelled by caller" if final_mode == "cancel" else "timed out after 5.0s"
            assert expected_substr in str(res_e["error"]), res_e
        finally:
            for fd in (in_r2e, in_w2e, out_r2e, out_w2e, err_r2e, err_w2e):
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
