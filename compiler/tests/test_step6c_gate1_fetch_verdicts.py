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
    find_verdicts_needing_ai_rescan,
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
    is_without_ai_lowered,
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

    # H7: strict_release succeeds ONLY when live_ai_reviewer returns accept on the verified scan!
    live_chk = verify_recipe_verdict(
        good_dir,
        reloaded,
        strict_release=True,
        live_ai_reviewer=lambda scan: AIReviewRecord(
            status="accept",
            reviewer="job-b-prime/ai",
            summary=f"Live verified {scan.tree[:12]}",
            without_ai_mode=None,
            human_ack=False,
        ),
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
                reviewer="job-b-prime/ai",
                summary=f"Fresh accept {scan.tree[:12]}",
                without_ai_mode=None,
                human_ack=False,
            ),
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
        except Exception as exc:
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
    import select as select_mod
    import signal as signal_mod
    import tendcf.lock_fetch as lf_mod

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

    # H2 (Darwin Python 3.11 compatibility): exercise kqueue backend directly when waitid is absent.
    if hasattr(select_mod, "kqueue") and hasattr(select_mod, "KQ_FILTER_PROC"):
        with monkeypatch.context() as mp:
            mp.delattr(os, "waitid", raising=False)
            assert lf_mod._select_supervision_backend("kqueue-check") == "kqueue"
            rc_kq, _out_k, err_k = _run_helper_lifetime_scenario(
                tmp_path,
                inherit_stdio=True,
                leader_exit_code=17,
                stderr_banner=b"kqueue-leader-17\n",
            )
            assert rc_kq == 17
            assert b"kqueue-leader-17\n" in err_k

    # H2: when neither waitid nor kqueue is available, fail closed BEFORE spawning any process.
    spawned = False

    def _forbid_popen(*_a: Any, **_kw: Any) -> Any:
        nonlocal spawned
        spawned = True
        raise AssertionError("Popen must not be called when supervision is unavailable")

    with monkeypatch.context() as mp:
        mp.delattr(os, "waitid", raising=False)
        mp.delattr(select_mod, "kqueue", raising=False)
        mp.setattr(subprocess, "Popen", _forbid_popen)
        with pytest.raises(LockFetchError, match="no non-reaping process supervision primitive"):
            _run_bounded_process(
                [sys.executable, "-c", "pass"],
                env={"PATH": os.environ.get("PATH", os.defpath)},
                timeout=5.0,
                label="issue139-no-backend",
            )
    assert not spawned


def test_issue139_echild_sigchld_ign_and_killpg_failure_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno as errno_mod
    import signal as signal_mod
    import tendcf.lock_fetch as lf_mod
    from tendcf.lockfile import LockedInput

    # H1a: SIGCHLD == SIG_IGN fails closed BEFORE spawning.
    with monkeypatch.context() as mp:
        mp.setattr(signal_mod, "getsignal", lambda _sig: signal_mod.SIG_IGN)
        with pytest.raises(LockFetchError, match="SIGCHLD"):
            _run_bounded_process(
                [sys.executable, "-c", "pass"],
                env={"PATH": os.environ.get("PATH", os.defpath)},
                timeout=5.0,
                label="issue139-sigchld-ign",
            )

    # H1b: ECHILD during supervision fails closed with ZERO signals sent to the lost PID/PGID.
    real_popen = subprocess.Popen
    spawned_procs: list[subprocess.Popen[bytes]] = []
    sent_signals: list[tuple[str, int]] = []

    def _recording_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        spawned_procs.append(p)
        return p

    def _recording_killpg(pgid: int, sig: int) -> None:
        sent_signals.append(("killpg", pgid))

    def _raise_echild(*_args: Any, **_kwargs: Any) -> Any:
        raise ChildProcessError(errno_mod.ECHILD, "No child processes")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(subprocess, "Popen", _recording_popen)
            mp.setattr(os, "killpg", _recording_killpg)
            mp.setattr(lf_mod, "_select_supervision_backend", lambda _label: "waitid")
            mp.setattr(os, "waitid", _raise_echild, raising=False)
            with pytest.raises(LockFetchError, match="lost child process ownership") as echild_err:
                _run_bounded_process(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    timeout=5.0,
                    label="issue139-echild",
                )
            assert echild_err.value.teardown_unconfirmed is True
            assert sent_signals == [], f"must not signal lost PID/PGID, saw {sent_signals!r}"
    finally:
        for p in spawned_procs:
            try:
                os.killpg(p.pid, signal_mod.SIGKILL)
            except OSError:
                pass
            try:
                p.wait(timeout=5.0)
            except Exception:
                pass

    # M1: os.killpg PermissionError while a live helper holds the sentinel pipe surfaces
    # unconfirmed teardown AND causes fetch_locked_input_from_remote to skip deleting td_path.
    helper_pid_file = tmp_path / "m1-helper.pid"
    m1_script = (
        "import os, pathlib, subprocess, sys; "
        "r, w = os.pipe(); os.set_inheritable(w, True); "
        "c = subprocess.Popen([sys.executable, '-c', "
        "'import os, sys, time; os.write(int(sys.argv[1]), b\"R\"); time.sleep(60)', str(w)], "
        "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=False); "
        "os.close(w); assert os.read(r, 1) == b'R'; os.close(r); "
        f"pathlib.Path({str(helper_pid_file)!r}).write_text(str(c.pid), encoding='utf-8'); "
        "sys.exit(0)"
    )

    def _raise_eperm(_pgid: int, _sig: int) -> None:
        raise PermissionError(errno_mod.EPERM, "Operation not permitted")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(os, "killpg", _raise_eperm)
            with pytest.raises(LockFetchError, match="failed to terminate process group") as perm_err:
                _run_bounded_process(
                    [sys.executable, "-c", m1_script],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    timeout=5.0,
                    label="issue139-killpg-eperm",
                )
            assert perm_err.value.teardown_unconfirmed is True
    finally:
        if helper_pid_file.exists():
            hpid = int(helper_pid_file.read_text(encoding="utf-8").strip())
            try:
                os.kill(hpid, signal_mod.SIGKILL)
            except OSError:
                pass

    # Verify fetch_locked_input_from_remote retains td_path when teardown_unconfirmed=True.
    cleanup_called = False
    retained_dirs: list[Path] = []
    orig_mkdtemp = lf_mod.tempfile.mkdtemp

    def _track_mkdtemp(*args: Any, **kwargs: Any) -> str:
        d = orig_mkdtemp(*args, **kwargs)
        retained_dirs.append(Path(d))
        return d

    def _forbid_cleanup(_path: Path) -> None:
        nonlocal cleanup_called
        cleanup_called = True

    def _unconfirmed_fetch(*_a: Any, **_kw: Any) -> None:
        raise LockFetchError("simulated unconfirmed teardown", teardown_unconfirmed=True)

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
            mp.setattr(lf_mod.tempfile, "mkdtemp", _track_mkdtemp)
            mp.setattr(lf_mod, "_cleanup_ephemeral_dir", _forbid_cleanup)
            mp.setattr(lf_mod, "_run_https_fetch", _unconfirmed_fetch)
            with pytest.raises(LockFetchError, match="retained because child process teardown") as ret_err:
                fetch_locked_input_from_remote(dummy_locked, _make_private_dir(tmp_path / "m1-cache"))
            assert ret_err.value.teardown_unconfirmed is True
            assert not cleanup_called
            assert len(retained_dirs) == 1 and retained_dirs[0].exists()
    finally:
        for d in retained_dirs:
            if d.exists():
                shutil.rmtree(d)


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


def test_issue139_r2_supervision_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic regressions for PR #145 R2 findings H1, H2, M1, M2, M3, M4."""
    import errno as errno_mod
    import selectors as selectors_mod
    import signal as signal_mod
    import socket as socket_mod
    import tendcf.lock_fetch as lf_mod
    from tendcf.lockfile import LockedInput

    # --- R2 H1: direct-reap ECHILD must NOT trigger a second killpg in outer except ---
    killpg_calls: list[int] = []
    real_waitpid = os.waitpid
    real_killpg = os.killpg
    spawned_h1: list[subprocess.Popen[bytes]] = []
    real_popen = subprocess.Popen

    def _track_popen_h1(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        spawned_h1.append(p)
        return p

    def _rec_killpg_h1(pgid: int, sig: int) -> None:
        killpg_calls.append(pgid)
        try:
            real_killpg(pgid, sig)
        except OSError:
            pass

    def _echild_waitpid(pid: int, flags: int) -> tuple[int, int]:
        raise ChildProcessError(errno_mod.ECHILD, "No child processes")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(subprocess, "Popen", _track_popen_h1)
            mp.setattr(os, "killpg", _rec_killpg_h1)
            mp.setattr(os, "waitpid", _echild_waitpid)
            with pytest.raises(LockFetchError, match="lost child process ownership during reap") as h1_err:
                _run_bounded_process(
                    [sys.executable, "-c", "pass"],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    timeout=5.0,
                    label="issue139-r2-h1-reap-echild",
                )
            assert h1_err.value.teardown_unconfirmed is True
            # At most one killpg before direct reap; ZERO extra killpg after ECHILD!
            assert len(killpg_calls) == 1, f"expected 1 killpg before reap and 0 after ECHILD, got {killpg_calls!r}"
    finally:
        for p in spawned_h1:
            try:
                real_waitpid(p.pid, 0)
            except OSError:
                pass

    # --- R2 H2: always-ready stream + advancing clock must NOT starve deadline/supervision ---
    clock_now = [100.0]

    def _advancing_monotonic() -> float:
        clock_now[0] += 0.2
        return clock_now[0]

    noisy_script = (
        "import sys; "
        "chunk = b'X' * 65536\n"
        "while True:\n"
        "    try:\n"
        "        sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n"
        "    except BrokenPipeError:\n"
        "        break\n"
    )
    with monkeypatch.context() as mp:
        mp.setattr(lf_mod.time, "monotonic", _advancing_monotonic)
        with pytest.raises(LockFetchError, match="timed out"):
            _run_bounded_process(
                [sys.executable, "-c", noisy_script],
                env={"PATH": os.environ.get("PATH", os.defpath)},
                timeout=1.0,
                label="issue139-r2-h2-bounded-drain",
                max_stdout_bytes=1024,
            )

    # --- R2 M1: close_fds=True live helper + EPERM must NOT be accepted as harmless (even with all pipes EOF) ---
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
            f"s.connect({str(sock_path)!r}); "
            "s.sendall(b'READY'); "
            "time.sleep(60)"
        )
        # close_fds=True closes sentinel_w, stdout, stderr in the helper; all leader pipes hit EOF immediately!
        leader_code = (
            "import subprocess, sys; "
            f"subprocess.Popen([sys.executable, '-c', {helper_code!r}], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True); "
            "import time; time.sleep(0.15); sys.exit(0)"
        )

        def _raise_eperm(_pgid: int, _sig: int) -> None:
            raise PermissionError(errno_mod.EPERM, "Operation not permitted")

        with monkeypatch.context() as mp:
            mp.setattr(os, "killpg", _raise_eperm)
            with pytest.raises(LockFetchError, match="failed to terminate process group") as m1_err:
                _run_bounded_process(
                    [sys.executable, "-c", leader_code],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    timeout=5.0,
                    label="issue139-r2-m1-closefds-eperm",
                )
            assert m1_err.value.teardown_unconfirmed is True
        # Confirm the close_fds=True helper really was live via its socket witness.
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

    # --- R2 M2: KeyboardInterrupt DURING live supervision + unconfirmed abort retains td_path + note ---
    m2_retained: list[Path] = []
    m2_cleanup_called = False
    m2_spawned: list[subprocess.Popen[bytes]] = []
    orig_mkdtemp = lf_mod.tempfile.mkdtemp
    orig_selector_cls = selectors_mod.DefaultSelector

    class _InterruptingSelector(orig_selector_cls):  # type: ignore[misc, valid-type]
        def select(self, timeout: float | None = None) -> list[Any]:
            raise KeyboardInterrupt("cancel during supervision")

    def _track_mkdtemp_m2(*args: Any, **kwargs: Any) -> str:
        d = orig_mkdtemp(*args, **kwargs)
        m2_retained.append(Path(d))
        return d

    def _forbid_cleanup_m2(_p: Path) -> None:
        nonlocal m2_cleanup_called
        m2_cleanup_called = True

    def _track_popen_m2(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        m2_spawned.append(p)
        return p

    def _m2_fake_fetch(bare_repo: Path, *_a: Any, **_kw: Any) -> None:
        _run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=5.0,
            label="issue139-r2-m2-live-kbint",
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
            mp.setattr(lf_mod.tempfile, "mkdtemp", _track_mkdtemp_m2)
            mp.setattr(lf_mod, "_cleanup_ephemeral_dir", _forbid_cleanup_m2)
            mp.setattr(lf_mod, "_init_ephemeral_bare_repo", lambda *_a, **_kw: None)
            mp.setattr(lf_mod, "_run_https_fetch", _m2_fake_fetch)
            mp.setattr(subprocess, "Popen", _track_popen_m2)
            mp.setattr(selectors_mod, "DefaultSelector", _InterruptingSelector)
            mp.setattr(os, "killpg", lambda _pgid, _sig: (_ for _ in ()).throw(PermissionError(errno_mod.EPERM, "Operation not permitted")))
            mp.setattr(lf_mod, "_abort_process_group", lambda proc, sel, **kw: (True, "killpg EPERM"))
            with pytest.raises(KeyboardInterrupt) as m2_kb:
                fetch_locked_input_from_remote(dummy_locked, _make_private_dir(tmp_path / "m2-cache"))
            assert not m2_cleanup_called
            assert len(m2_retained) == 1 and m2_retained[0].exists()
            notes = getattr(m2_kb.value, "__notes__", [])
            assert any(str(m2_retained[0]) in n and "retained" in n for n in notes), notes
    finally:
        for p in m2_spawned:
            try:
                real_killpg(p.pid, signal_mod.SIGKILL)
            except OSError:
                pass
            try:
                p.wait(timeout=5.0)
            except Exception:
                pass
        for d in m2_retained:
            if d.exists():
                shutil.rmtree(d)

    # --- R2 M3: setup failure after Popen (DefaultSelector raises) terminates/reaps child & closes sentinel_r ---
    opened_pipes: list[tuple[int, int]] = []
    real_pipe = os.pipe

    def _rec_pipe() -> tuple[int, int]:
        pair = real_pipe()
        opened_pipes.append(pair)
        return pair

    m3_spawned: list[subprocess.Popen[bytes]] = []

    def _track_popen_m3(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        m3_spawned.append(p)
        return p

    with monkeypatch.context() as mp:
        mp.setattr(os, "pipe", _rec_pipe)
        mp.setattr(subprocess, "Popen", _track_popen_m3)
        mp.setattr(selectors_mod, "DefaultSelector", lambda: (_ for _ in ()).throw(OSError(errno_mod.EMFILE, "Too many open files")))
        with pytest.raises(OSError, match="Too many open files"):
            _run_bounded_process(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                env={"PATH": os.environ.get("PATH", os.defpath)},
                timeout=5.0,
                label="issue139-r2-m3-setup-fail",
            )
    assert len(m3_spawned) == 1 and m3_spawned[0].returncode is not None
    # R3 L1: capture the supervisor's FIRST os.pipe() pair (created before Popen's internal pipes!).
    sr_m3, sw_m3 = opened_pipes[0]
    for fd_m3 in (sr_m3, sw_m3):
        with pytest.raises(OSError) as fstat_err:
            os.fstat(fd_m3)
        assert fstat_err.value.errno == errno_mod.EBADF

    # --- R2 M4: Popen OSError closes sentinel_w and sentinel_r exactly ONCE (no double-close) ---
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
        mp.setattr(os, "pipe", _rec_pipe_m4)
        mp.setattr(os, "close", _rec_close_m4)
        mp.setattr(subprocess, "Popen", lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.ENOENT, "no git")))
        with pytest.raises(LockFetchError, match="failed to launch git"):
            _run_bounded_process(
                ["git", "--version"],
                env={"PATH": os.environ.get("PATH", os.defpath)},
                timeout=5.0,
                label="issue139-r2-m4-launch-fail",
            )
    sr_m4, sw_m4 = m4_pipes[0]
    assert closed_fds.count(sr_m4) == 1, f"sentinel_r close count != 1: {closed_fds!r}"
    assert closed_fds.count(sw_m4) == 1, f"sentinel_w close count != 1: {closed_fds!r}"


def test_issue139_r3_ownership_darwin_ps_kqueue_preexit_and_abort_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic regressions for PR #145 R3 findings H1, M1, M2, M3, M4."""
    import errno as errno_mod
    import selectors as selectors_mod
    import signal as signal_mod
    import socket as socket_mod
    import tendcf.lock_fetch as lf_mod
    from tendcf.lockfile import LockedInput

    real_popen = subprocess.Popen
    real_killpg = os.killpg
    real_waitpid = os.waitpid

    # --- R3 H1a: custom Python SIGCHLD handler (not SIG_DFL) fails closed before spawning ---
    spawned_h1a = False
    with monkeypatch.context() as mp:
        mp.setattr(signal_mod, "getsignal", lambda _sig: (lambda _s, _f: None))
        mp.setattr(subprocess, "Popen", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not spawn")))
        with pytest.raises(LockFetchError, match="SIG_DFL"):
            _run_bounded_process(
                [sys.executable, "-c", "pass"],
                env={"PATH": os.environ.get("PATH", os.defpath)},
                timeout=5.0,
                label="issue139-r3-h1-custom-sigchld",
            )
    assert not spawned_h1a

    # --- R3 H1b: competing reap between exit observation and signaling sends ZERO killpg ---
    h1b_kills: list[int] = []
    h1b_procs: list[subprocess.Popen[bytes]] = []
    waitid_calls = [0]
    real_waitid = getattr(os, "waitid", None)

    def _track_popen_h1b(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        h1b_procs.append(p)
        return p

    def _competing_waitid(idtype: int, pid: int, options: int) -> Any:
        waitid_calls[0] += 1
        if waitid_calls[0] == 1:
            # First call observes exit (simulating leader exit); immediately afterwards a competing
            # reaper collects the child before the pre-signal ownership re-check!
            return object()
        raise ChildProcessError(errno_mod.ECHILD, "No child processes")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(subprocess, "Popen", _track_popen_h1b)
            mp.setattr(lf_mod, "_select_supervision_backend", lambda _label: "waitid")
            mp.setattr(os, "waitid", _competing_waitid, raising=False)
            mp.setattr(os, "killpg", lambda pgid, _sig: h1b_kills.append(pgid))
            with pytest.raises(LockFetchError, match="lost child process ownership before signaling") as h1b_err:
                _run_bounded_process(
                    [sys.executable, "-c", "pass"],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    timeout=5.0,
                    label="issue139-r3-h1-competing-reap",
                )
            assert h1b_err.value.teardown_unconfirmed is True
            assert h1b_kills == [], f"must send ZERO killpg after competing reap, saw {h1b_kills!r}"
    finally:
        for p in h1b_procs:
            try:
                real_killpg(p.pid, signal_mod.SIGKILL)
            except OSError:
                pass
            try:
                real_waitpid(p.pid, 0)
            except OSError:
                pass
        _ = real_waitid

    # --- R3 M1: strict Darwin /bin/ps predicate rejects empty stdout, rc!=0, stderr, or live helper ---
    with monkeypatch.context() as mp:
        mp.setattr(lf_mod.sys, "platform", "darwin")

        def _fake_ps(rc: int, out: str, err: str) -> Any:
            return lambda *_a, **_kw: subprocess.CompletedProcess(["/bin/ps"], rc, out, err)

        mp.setattr(subprocess, "run", _fake_ps(0, "12345 Z\n", ""))
        assert lf_mod._darwin_pgid_has_only_zombie_leader(12345) is True

        mp.setattr(subprocess, "run", _fake_ps(1, "", "ps: cannot read proc table\n"))
        assert lf_mod._darwin_pgid_has_only_zombie_leader(12345) is False

        mp.setattr(subprocess, "run", _fake_ps(0, "", ""))
        assert lf_mod._darwin_pgid_has_only_zombie_leader(12345) is False

        mp.setattr(subprocess, "run", _fake_ps(0, "12345 Z\n", "ps: warning\n"))
        assert lf_mod._darwin_pgid_has_only_zombie_leader(12345) is False

        mp.setattr(subprocess, "run", _fake_ps(0, "12345 Z\n12346 S\n", ""))
        assert lf_mod._darwin_pgid_has_only_zombie_leader(12345) is False

    # --- R3 M2: kqueue pre_exited with close_fds=True live helper fails closed with 0 killpg ---
    sock_dir = Path("/tmp") / f"tcf139-r3m2-{os.getpid()}-{time.time_ns()}"
    sock_dir.mkdir(mode=0o700)
    sock_path = sock_dir / "live.sock"
    helper_pid_file = tmp_path / "r3m2-helper.pid"
    srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    m2_kills: list[int] = []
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

        class _PreExitedWatcher:
            def __init__(self, pid: int, backend: str) -> None:
                self.pid = pid
                self.backend = backend
                self.pre_exited = True
                # Let the leader actually exit so it becomes a zombie with live close_fds=True helper.
                time.sleep(0.25)

            def probe(self) -> bool:
                return True

            def close(self) -> None:
                pass

        with monkeypatch.context() as mp:
            mp.setattr(lf_mod, "_select_supervision_backend", lambda _label: "kqueue")
            mp.setattr(lf_mod, "_LeaderExitWatcher", _PreExitedWatcher)
            mp.setattr(os, "killpg", lambda pgid, _sig: m2_kills.append(pgid))
            with pytest.raises(LockFetchError, match="teardown unconfirmed") as m2_err:
                _run_bounded_process(
                    [sys.executable, "-c", leader_code],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    timeout=5.0,
                    label="issue139-r3-m2-preexited-helper",
                )
            assert m2_err.value.teardown_unconfirmed is True
            assert m2_kills == [], f"pre_exited path must not signal uncertain PGID, saw {m2_kills!r}"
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

    # --- R3 M3: REAL _abort_process_group raising EBADF during KeyboardInterrupt preserves KeyboardInterrupt + retains td_path ---
    m3_retained: list[Path] = []
    m3_cleanup_called = False
    m3_spawned: list[subprocess.Popen[bytes]] = []
    orig_mkdtemp = lf_mod.tempfile.mkdtemp
    orig_sel_cls = selectors_mod.DefaultSelector

    class _KbIntThenEbadfSelector(orig_sel_cls):  # type: ignore[misc, valid-type]
        def __init__(self) -> None:
            super().__init__()
            self._calls = 0

        def select(self, timeout: float | None = None) -> list[Any]:
            self._calls += 1
            if self._calls == 1:
                raise KeyboardInterrupt("operator interrupt during supervision")
            raise OSError(errno_mod.EBADF, "Bad file descriptor")

    def _track_mkdtemp_r3m3(*args: Any, **kwargs: Any) -> str:
        d = orig_mkdtemp(*args, **kwargs)
        m3_retained.append(Path(d))
        return d

    def _forbid_cleanup_r3m3(_p: Path) -> None:
        nonlocal m3_cleanup_called
        m3_cleanup_called = True

    def _track_popen_r3m3(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        m3_spawned.append(p)
        return p

    def _r3m3_fetch(bare_repo: Path, *_a: Any, **_kw: Any) -> None:
        _run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=5.0,
            label="issue139-r3-m3-real-abort-ebadf",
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
            mp.setattr(lf_mod.tempfile, "mkdtemp", _track_mkdtemp_r3m3)
            mp.setattr(lf_mod, "_cleanup_ephemeral_dir", _forbid_cleanup_r3m3)
            mp.setattr(lf_mod, "_init_ephemeral_bare_repo", lambda *_a, **_kw: None)
            mp.setattr(lf_mod, "_run_https_fetch", _r3m3_fetch)
            mp.setattr(subprocess, "Popen", _track_popen_r3m3)
            mp.setattr(selectors_mod, "DefaultSelector", _KbIntThenEbadfSelector)
            with pytest.raises(KeyboardInterrupt) as r3m3_kb:
                fetch_locked_input_from_remote(dummy_locked, _make_private_dir(tmp_path / "r3m3-cache"))
            assert not m3_cleanup_called
            assert len(m3_retained) == 1 and m3_retained[0].exists()
            notes = getattr(r3m3_kb.value, "__notes__", [])
            assert any(str(m3_retained[0]) in n and "retained" in n for n in notes), notes
    finally:
        for p in m3_spawned:
            try:
                real_killpg(p.pid, signal_mod.SIGKILL)
            except OSError:
                pass
            try:
                p.wait(timeout=5.0)
            except Exception:
                pass
        for d in m3_retained:
            if d.exists():
                shutil.rmtree(d)

    # --- R3 M4: partial registration (fails before sentinel_r) STILL checks sentinel_r independently ---
    class _FailSecondRegisterSelector(orig_sel_cls):  # type: ignore[misc, valid-type]
        def __init__(self) -> None:
            super().__init__()
            self._reg_count = 0

        def register(self, fileobj: Any, events: int, data: Any = None) -> Any:
            self._reg_count += 1
            if self._reg_count == 2:
                raise OSError(errno_mod.EMFILE, "simulated partial register failure")
            return super().register(fileobj, events, data)

    m4_state: dict[str, Any] = {"unconfirmed": False, "reason": None}
    m4_spawned: list[subprocess.Popen[bytes]] = []

    def _track_popen_r3m4(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        p = real_popen(*args, **kwargs)
        m4_spawned.append(p)
        return p

    # Hold sentinel_w open by mocking killpg to fail with EPERM during partial-registration abort,
    # proving abort checks sentinel_r even though sentinel_r was never registered on sel.
    try:
        with monkeypatch.context() as mp:
            mp.setattr(subprocess, "Popen", _track_popen_r3m4)
            mp.setattr(selectors_mod, "DefaultSelector", _FailSecondRegisterSelector)
            mp.setattr(os, "killpg", lambda _pgid, _sig: (_ for _ in ()).throw(PermissionError(errno_mod.EPERM, "Operation not permitted")))
            with pytest.raises(OSError, match="simulated partial register failure"):
                _run_bounded_process(
                    [sys.executable, "-c", "import time; time.sleep(60)"],
                    env={"PATH": os.environ.get("PATH", os.defpath)},
                    timeout=5.0,
                    label="issue139-r3-m4-partial-reg",
                    teardown_state=m4_state,
                )
            assert m4_state["unconfirmed"] is True
    finally:
        for p in m4_spawned:
            try:
                real_killpg(p.pid, signal_mod.SIGKILL)
            except OSError:
                pass
            try:
                p.wait(timeout=5.0)
            except Exception:
                pass

    # Also verify _abort_process_group treats sentinel read OSError as unconfirmed (distinct from EOF).
    r_err, w_err = os.pipe()
    os.close(w_err)
    os.close(r_err)
    fake_proc = type("_FakeProc", (), {"pid": os.getpid(), "returncode": 0})()
    with monkeypatch.context() as mp:
        mp.setattr(lf_mod.select, "select", lambda r, w, x, t: (r, [], []))
        unconf_err, reason_err = lf_mod._abort_process_group(
            fake_proc, None, sentinel_r=r_err, sentinel_eof=False, label="r3-m4-read-err", teardown_timeout=0.5
        )
    assert unconf_err is True
    assert reason_err is not None and "read error" in reason_err
