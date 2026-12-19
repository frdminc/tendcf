"""Step 6d tests: RFC 8032 Ed25519 verification, Gate 5 ceremony markers, signed attestations, and Job B' AI transport."""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf.ai_reviewer import (
    AIReviewerError,
    _post_https_ai_request,
    _read_bounded_response_with_deadline,
    build_untrusted_recipe_review_payload,
    parse_ai_review_response_json,
    read_ai_token_file,
    validate_ai_endpoint_url,
    validate_ai_timeout,
)
from tendcf.attestation import (
    AttestationError,
    CeremonyOverrideVerifier,
    load_and_verify_ai_review_attestation,
    load_and_verify_ceremony_marker,
    load_and_verify_first_release_bootstrap,
    verify_ceremony_marker_bytes,
    verify_ceremony_marker_covers_gate1,
)
from tendcf.cli import main as cli_main
from tendcf.ed25519_verify import (
    ED25519_L,
    Ed25519VerificationError,
    parse_ed25519_public_key,
    verify_ed25519_raw,
    verify_ed25519_signature,
)
from tendcf.import_verdict import (
    AIReviewRecord,
    CeremonyOverrideRecord,
    ImportVerdictError,
    ImportVerdictStore,
    StaticScanResult,
    load_import_verdicts,
    record_recipe_verdict,
    save_import_verdicts,
    scan_recipe_tree_dir,
    verify_recipe_verdict,
)
from tendcf.lock_fetch import LockFetchError
from tendcf.lockfile import load_site_lock
from tendcf.sitemodel import Schemas
from tendcf.trust_root import (
    SiteTrustRoot,
    TrustRootError,
    load_site_trust_root,
    verify_gate1_pr_invariants,
    verify_signed_branch_protection_attestation,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = Schemas(REPO_ROOT / "schema")
NIX_FIXTURES = REPO_ROOT / "tests" / "nix" / "fixtures"

# Import repo's test-only RFC 8032 signer (NEVER shipped in production compiler code).
sys.path.insert(0, str(REPO_ROOT / "tests" / "approval"))
import _ed25519_test_signer as test_signer  # noqa: E402


CEREMONY_SEED = bytes([0x31] * 32)
ATTEST_SEED = bytes([0x42] * 32)
ROGUE_SEED = bytes([0x99] * 32)

CEREMONY_PUB = "ed25519:" + test_signer.public_key_from_seed(CEREMONY_SEED).hex()
ATTEST_PUB = "ed25519:" + test_signer.public_key_from_seed(ATTEST_SEED).hex()
ROGUE_PUB = "ed25519:" + test_signer.public_key_from_seed(ROGUE_SEED).hex()


def _now_utc_str(delta_seconds: int = 0) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=delta_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign_jcs_doc(doc: dict[str, Any], seed: bytes) -> bytes:
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    payload = rfc8785.dumps(unsigned)
    sig = "ed25519-sig:" + test_signer.sign(seed, payload).hex()
    full = dict(unsigned)
    full["signature"] = sig
    return rfc8785.dumps(full)


def _write_jcs(path: Path, doc: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(rfc8785.dumps(doc))
    return path


def _make_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _init_git_repo(repo_dir: Path, files: dict[str, bytes], branch: str = "master") -> tuple[str, str]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    subprocess.run(["git", "init", "-b", branch, str(repo_dir)], check=True, env=env, capture_output=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, env=env, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "init"], check=True, env=env, capture_output=True)
    rev = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True, env=env).strip()
    tree = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD^{tree}"], text=True, env=env).strip()
    return rev, tree


def _trust_root_with_keys(
    tmp_path: Path,
    *,
    name: str = "site-trust-root.json",
    without_ai: str = "require-human-ack",
    branches: list[str] | None = None,
) -> tuple[Path, SiteTrustRoot]:
    p = _write_jcs(
        tmp_path / name,
        {
            "schema_version": 1,
            "tendcf": {
                "url": "https://github.com/frdminc/tendcf",
                "branches": branches or ["master"],
            },
            "external_import": {"without_ai": without_ai},
            "ceremony_keys": [CEREMONY_PUB],
            "attestation_keys": [ATTEST_PUB],
        },
    )
    return p, load_site_trust_root(p, schemas=SCHEMAS)


# ---------------------------------------------------------------------------
# 1. Pure-stdlib RFC 8032 Ed25519 strict verification + repo examples
# ---------------------------------------------------------------------------


def test_ed25519_rfc8032_vectors_and_malleability_small_order_rejection() -> None:
    # RFC 8032 §7.1 Test Vector 1 (empty message)
    pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert verify_ed25519_raw(pk1, b"", sig1) is True
    assert verify_ed25519_raw(pk1, b"x", sig1) is False

    # RFC 8032 §7.1 Test Vector 2 (1-byte message 0x72)
    pk2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert verify_ed25519_raw(pk2, b"\x72", sig2) is True

    # Malleable S >= L MUST be rejected!
    s_orig = int.from_bytes(sig1[32:], "little")
    malleable_sig = sig1[:32] + (s_orig + ED25519_L).to_bytes(32, "little")
    assert verify_ed25519_raw(pk1, b"", malleable_sig) is False

    # Small-order torsion points (identity point y=1, order-2 point y=p-1) MUST be rejected!
    identity_pt = (1).to_bytes(32, "little")
    order2_pt = (2**255 - 20).to_bytes(32, "little")
    for bad_pt in (identity_pt, order2_pt):
        with pytest.raises(Ed25519VerificationError, match="small-order"):
            parse_ed25519_public_key("ed25519:" + bad_pt.hex())
        assert verify_ed25519_raw(bad_pt, b"", sig1) is False
        assert verify_ed25519_raw(pk1, b"", bad_pt + sig1[32:]) is False

    # Non-canonical encoding of x=0 with sign bit 1 MUST be rejected!
    non_canon_zero = (1 | (1 << 255)).to_bytes(32, "little")
    with pytest.raises(Ed25519VerificationError, match="canonical"):
        parse_ed25519_public_key("ed25519:" + non_canon_zero.hex())

    # Typed verify_ed25519_signature happy path & tamper failure
    verify_ed25519_signature("ed25519:" + pk1.hex(), b"", "ed25519-sig:" + sig1.hex())
    bad_sig1 = bytearray(sig1)
    bad_sig1[0] ^= 0x01
    with pytest.raises(Ed25519VerificationError):
        verify_ed25519_signature("ed25519:" + pk1.hex(), b"", "ed25519-sig:" + bytes(bad_sig1).hex())


def test_repo_canonical_examples_cryptographically_verify() -> None:
    ex = REPO_ROOT / "examples"
    tr = load_site_trust_root(ex / "site-trust-root.json", schemas=SCHEMAS)
    assert len(tr.ceremony_keys) == 1
    assert len(tr.attestation_keys) == 1
    now = datetime.datetime(2026, 11, 29, 0, 5, 0, tzinfo=datetime.timezone.utc)

    cm = load_and_verify_ceremony_marker(
        ex / "ceremony-marker.json",
        trust_root=tr,
        expected_site_repo="https://github.com/example/site-private",
        expected_head_commit="a" * 40,
        schemas=SCHEMAS,
        now=now,
    )
    assert cm.marker_id == "ceremony-2026-11-29-example"

    bp_res, bp_signer = verify_signed_branch_protection_attestation(
        (ex / "branch-protection-attestation.json").read_bytes(),
        trust_root=tr,
        expected_run_id="gh-run-20261129-1",
        schemas=SCHEMAS,
        now=now,
    )
    assert bp_res["master"].ok is True
    assert bp_signer == tr.attestation_keys[0]

    fb = load_and_verify_first_release_bootstrap(
        ex / "first-release-bootstrap.json",
        trust_root=tr,
        expected_site_repo="https://github.com/example/site-private",
        expected_head_commit="a" * 40,
        expected_run_id="gh-run-20261129-1",
        expected_tendcf_rev="c" * 40,
        expected_tendcf_tree="d" * 40,
        schemas=SCHEMAS,
        now=now,
    )
    assert fb.resolved_tendcf_rev == "c" * 40

    ai = load_and_verify_ai_review_attestation(
        ex / "ai-review-attestation.json",
        trust_root=tr,
        expected_tree="b" * 40,
        expected_run_id="gh-run-20261129-1",
        schemas=SCHEMAS,
        now=now,
    )
    assert ai.ai_status == "accept"


def test_trust_root_key_role_separation_and_policy_change_detection(tmp_path: Path) -> None:
    # Overlapping key between ceremony_keys and attestation_keys MUST be refused!
    overlap_p = _write_jcs(
        tmp_path / "overlap.json",
        {
            "schema_version": 1,
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
            "ceremony_keys": [CEREMONY_PUB],
            "attestation_keys": [CEREMONY_PUB],
        },
    )
    with pytest.raises(TrustRootError, match="disjoint"):
        load_site_trust_root(overlap_p, schemas=SCHEMAS)

    # Small-order key in ceremony_keys MUST be refused!
    small_key = "ed25519:" + (1).to_bytes(32, "little").hex()
    small_p = _write_jcs(
        tmp_path / "small.json",
        {
            "schema_version": 1,
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
            "ceremony_keys": [small_key],
        },
    )
    with pytest.raises(TrustRootError, match="small-order"):
        load_site_trust_root(small_p, schemas=SCHEMAS)

    # Adding ceremony_keys changes policy_key() -> trust_root_changed=True!
    tr_base_p = _write_jcs(
        tmp_path / "base-tr.json",
        {
            "schema_version": 1,
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
        },
    )
    tr_head_p, tr_head = _trust_root_with_keys(tmp_path, name="head-tr.json")
    tr_base = load_site_trust_root(tr_base_p, schemas=SCHEMAS)
    assert tr_base.policy_key() != tr_head.policy_key()


# ---------------------------------------------------------------------------
# 2. Gate 5 ceremony marker verification, Gate 1 coverage, and H6 overrides
# ---------------------------------------------------------------------------


def test_ceremony_marker_security_and_gate1_coverage(tmp_path: Path) -> None:
    _, tr = _trust_root_with_keys(tmp_path)
    site_repo = "https://github.com/example/site-private"
    head_commit = "a" * 40
    now = datetime.datetime(2026, 11, 29, 12, 0, 0, tzinfo=datetime.timezone.utc)

    base_marker = {
        "schema_version": 1,
        "attestation_kind": "gate5-ceremony-marker",
        "marker_id": "ceremony-2026-11-29-g1",
        "site_repo": site_repo,
        "head_commit": head_commit,
        "issued_at": "2026-11-29T11:50:00Z",
        "expires_at": "2026-11-29T13:00:00Z",
        "admits": {
            "added_inputs": ["newin"],
            "changed_urls": [{"input": "ext", "url": "https://github.com/example/ext-v2"}],
        },
        "signer": CEREMONY_PUB,
        "sig_alg": "ed25519",
    }
    good_raw = _sign_jcs_doc(base_marker, CEREMONY_SEED)
    verified = verify_ceremony_marker_bytes(
        good_raw,
        trust_root=tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        schemas=SCHEMAS,
        now=now,
    )
    assert verified.marker_id == "ceremony-2026-11-29-g1"

    # Key-role separation: attestation key CANNOT sign a ceremony marker!
    att_signed = dict(base_marker)
    att_signed["signer"] = ATTEST_PUB
    with pytest.raises(AttestationError, match="not enrolled"):
        verify_ceremony_marker_bytes(
            _sign_jcs_doc(att_signed, ATTEST_SEED),
            trust_root=tr,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            schemas=SCHEMAS,
            now=now,
        )

    # Wrong commit / wrong repo / expired -> REFUSED!
    with pytest.raises(AttestationError, match="head_commit"):
        verify_ceremony_marker_bytes(
            good_raw,
            trust_root=tr,
            expected_site_repo=site_repo,
            expected_head_commit="b" * 40,
            schemas=SCHEMAS,
            now=now,
        )
    with pytest.raises(AttestationError, match="site_repo"):
        verify_ceremony_marker_bytes(
            good_raw,
            trust_root=tr,
            expected_site_repo="https://github.com/other/site-private",
            expected_head_commit=head_commit,
            schemas=SCHEMAS,
            now=now,
        )
    with pytest.raises(AttestationError, match="expired"):
        verify_ceremony_marker_bytes(
            good_raw,
            trust_root=tr,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            schemas=SCHEMAS,
            now=datetime.datetime(2026, 11, 29, 13, 0, 1, tzinfo=datetime.timezone.utc),
        )

    # Gate 1 privileged-change coverage check!
    base_lock_p = _write_jcs(
        tmp_path / "base-lock.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": "1" * 40,
                    "tree": "2" * 40,
                },
                "ext": {
                    "type": "git",
                    "url": "https://github.com/example/ext-v1",
                    "ref": "main",
                    "rev": "3" * 40,
                    "tree": "4" * 40,
                },
            },
        },
    )
    head_lock_p = _write_jcs(
        tmp_path / "head-lock.json",
        {
            "schema_version": 1,
            "inputs": {
                "tendcf": {
                    "type": "git",
                    "url": "https://github.com/frdminc/tendcf",
                    "ref": "master",
                    "rev": "1" * 40,
                    "tree": "2" * 40,
                },
                "ext": {
                    "type": "git",
                    "url": "https://github.com/example/ext-v2",
                    "ref": "main",
                    "rev": "3" * 40,
                    "tree": "4" * 40,
                },
                "newin": {
                    "type": "git",
                    "url": "https://github.com/example/newin",
                    "ref": "main",
                    "rev": "5" * 40,
                    "tree": "6" * 40,
                },
            },
        },
    )
    base_lock = load_site_lock(base_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    head_lock = load_site_lock(head_lock_p, schemas=SCHEMAS, enforce_exact_name=False)
    _, priv = verify_gate1_pr_invariants(
        base_trust_root=tr,
        head_trust_root=tr,
        base_lock=base_lock,
        head_lock=head_lock,
        release_lock=base_lock,
        descent_verified={"tendcf": True, "ext": True},
    )
    verify_ceremony_marker_covers_gate1(
        verified,
        priv,
        head_lock=head_lock,
        head_trust_root_sha256=tr.sha256,
        head_without_ai=tr.without_ai,
    )

    # Marker admitting only added_inputs (omitting changed_urls) MUST fail coverage!
    partial_doc = dict(base_marker)
    partial_doc["admits"] = {"added_inputs": ["newin"]}
    partial_marker = verify_ceremony_marker_bytes(
        _sign_jcs_doc(partial_doc, CEREMONY_SEED),
        trust_root=tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        schemas=SCHEMAS,
        now=now,
    )
    with pytest.raises(AttestationError, match="changed_url:ext"):
        verify_ceremony_marker_covers_gate1(
            partial_marker,
            priv,
            head_lock=head_lock,
            head_trust_root_sha256=tr.sha256,
            head_without_ai=tr.without_ai,
        )


def test_h6_authenticated_recipe_ceremony_override_and_status_binding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tr_path, tr = _trust_root_with_keys(tmp_path)
    store_dir = _make_private_dir(tmp_path / "store")
    verdicts_p = store_dir / "import-verdicts.json"

    bad_rec = tmp_path / "bad-recipe"
    bad_rec.mkdir()
    (bad_rec / "recipe.nix").write_text('builtins.exec ["id"]\n', encoding="utf-8")
    scan = scan_recipe_tree_dir(bad_rec)
    assert scan.ok is False

    site_repo = "https://github.com/example/site-private"
    head_commit = "a" * 40
    # Marker admitting ONLY (pass, reject) — MUST NOT override a failed static scan!
    wrong_status_cm_p = tmp_path / "cm-wrong-status.json"
    wrong_status_cm_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate5-ceremony-marker",
                "marker_id": "ceremony-wrong-status",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "issued_at": _now_utc_str(-60),
                "expires_at": _now_utc_str(3600),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": scan.tree,
                            "static_scan_status": "pass",
                            "ai_status": "reject",
                            "reason": "Only admits AI reject, NOT static fail.",
                        }
                    ]
                },
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        )
    )

    # Recording with wrong-status marker MUST be refused!
    rc_bad_rec = cli_main(
        [
            "recipe",
            "record",
            str(bad_rec),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--ai-status",
            "reject",
            "--ai-reviewer",
            "codex",
            "--ai-summary",
            "Exec call detected.",
            "--ceremony-marker",
            str(wrong_status_cm_p),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
        ]
    )
    assert rc_bad_rec == 2
    assert "Gate 5 REFUSED" in capsys.readouterr().err

    # Marker admitting exact (fail, reject) on scan.tree
    good_cm_p = tmp_path / "cm-fail-reject.json"
    good_cm_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate5-ceremony-marker",
                "marker_id": "ceremony-fail-reject-1",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "issued_at": _now_utc_str(-60),
                "expires_at": _now_utc_str(3600),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": scan.tree,
                            "static_scan_status": "fail",
                            "ai_status": "reject",
                            "reason": "Explicitly approved in Gate 5 ceremony.",
                        }
                    ]
                },
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        )
    )

    # Record authenticated override via CLI (requires --base-trust-root per H1!)
    rc_rec = cli_main(
        [
            "recipe",
            "record",
            str(bad_rec),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--ai-status",
            "reject",
            "--ai-reviewer",
            "codex",
            "--ai-summary",
            "Exec call detected.",
            "--ceremony-marker",
            str(good_cm_p),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--json",
        ]
    )
    assert rc_rec == 0
    rec_out = json.loads(capsys.readouterr().out)
    assert rec_out["verdict"]["ceremony_override"]["marker_id"] == "ceremony-fail-reject-1"

    # Without --ceremony-marker at verify time -> STILL REFUSED (stored JSON never self-authenticates)!
    rc_no_cm = cli_main(
        [
            "recipe",
            "verify",
            str(bad_rec),
            "--verdicts",
            str(verdicts_p),
            "--trust-root",
            str(tr_path),
        ]
    )
    assert rc_no_cm == 1
    assert "unauthenticated ceremony_override" in capsys.readouterr().err

    # R1 H2: In --strict-release WITHOUT live AI, a (fail, reject) marker CANNOT authorize
    # an unavailable live review!
    rc_unavail_refused = cli_main(
        [
            "recipe",
            "verify",
            str(bad_rec),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--ceremony-marker",
            str(good_cm_p),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--strict-release",
        ]
    )
    assert rc_unavail_refused == 1
    assert "ai=unavailable" in capsys.readouterr().err

    # With a signed Job B' AI attestation confirming (fail, reject), --strict-release ACCEPTS!
    bad_ai_att_p = tmp_path / "ai-att-fail-reject.json"
    bad_ai_att_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": scan.tree,
                "frontend": "nix",
                "static_scan_status": "fail",
                "ai_status": "reject",
                "reviewer": "codex/gpt-6.2-astra",
                "summary": "Live Job B' AI rejected exec call.",
                "run_id": "run-bad-1",
                "reviewed_at": _now_utc_str(-15),
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )
    rc_ok_cm = cli_main(
        [
            "recipe",
            "verify",
            str(bad_rec),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--ceremony-marker",
            str(good_cm_p),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--ai-attestation",
            str(bad_ai_att_p),
            "--expected-run-id",
            "run-bad-1",
            "--allowed-reviewer-family",
            "openai",
            "--strict-release",
            "--json",
        ]
    )
    assert rc_ok_cm == 0
    ok_out = json.loads(capsys.readouterr().out)
    assert ok_out["ok"] is True
    assert ok_out["overridden"] is True
    assert ok_out["advisory_ai_verdict"] is False
    assert ok_out["ai_review"]["status"] == "reject"
    assert ok_out["ai_review"]["reviewer"] == "codex/gpt-6.2-astra"
    assert "Explicitly approved in Gate 5 ceremony." in ok_out["warnings"][0]

    # Advisory-accept spoof in strict_release: stored JSON claims ai=accept on failed static scan,
    # marker admits (fail, accept), NO live AI reviewer -> MUST BE REFUSED (effective ai is unavailable)!
    spoof_verdicts = store_dir / "spoof-verdicts.json"
    spoof_cm_p = tmp_path / "cm-fail-accept.json"
    spoof_cm_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate5-ceremony-marker",
                "marker_id": "ceremony-fail-accept-1",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "issued_at": _now_utc_str(-60),
                "expires_at": _now_utc_str(3600),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": scan.tree,
                            "static_scan_status": "fail",
                            "ai_status": "accept",
                            "reason": "Only valid if live AI actually accepted.",
                        }
                    ]
                },
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        )
    )
    store_s, _, _ = record_recipe_verdict(
        bad_rec,
        ImportVerdictStore(verdicts={}),
        ai_status="accept",
        ai_reviewer="spoofed",
        ai_summary="Claimed accept.",
        ceremony_override=CeremonyOverrideRecord(
            marker_id="ceremony-fail-accept-1",
            bound_tree=scan.tree,
            reason="Only valid if live AI actually accepted.",
        ),
    )
    save_import_verdicts(spoof_verdicts, store_s, schemas=SCHEMAS)
    spoof_cm = load_and_verify_ceremony_marker(
        spoof_cm_p,
        trust_root=tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        schemas=SCHEMAS,
    )
    with pytest.raises(ImportVerdictError, match="static=fail, ai=unavailable"):
        verify_recipe_verdict(
            bad_rec,
            load_import_verdicts(spoof_verdicts, schemas=SCHEMAS),
            strict_release=True,
            live_ai_reviewer=None,
            ceremony_verifier=CeremonyOverrideVerifier(spoof_cm),
        )


# ---------------------------------------------------------------------------
# 3. Signed branch-protection attestation & authenticated first-release bootstrap
# ---------------------------------------------------------------------------


def test_gate1_full_pass_with_signed_bp_attestation_and_first_release_bootstrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.lock_fetch as lf_mod

    upstream = tmp_path / "upstream-tendcf"
    rev1, tree1 = _init_git_repo(upstream, {"README.md": b"v1\n"}, branch="master")

    def _local_transport(
        bare_repo: Path, _url: str, refspec: str, *, timeout: float, label: str, max_repo_bytes: int = 0
    ) -> None:
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        r = subprocess.run(
            ["git", "-C", str(bare_repo), "fetch", "--no-tags", str(upstream), refspec],
            capture_output=True,
            text=True,
            env=env,
        )
        if r.returncode != 0:
            raise LockFetchError(r.stderr)

    monkeypatch.setattr(lf_mod, "_run_https_fetch", _local_transport)

    tr_path, _ = _trust_root_with_keys(tmp_path, name="base-tr.json")
    site_dir = tmp_path / "site-g1"
    lock_p = _write_jcs(
        site_dir / "site.lock",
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
    site_repo = "https://github.com/example/site-private"
    head_commit = "a" * 40
    run_id = "job-b-prime-run-42"

    bp_signed_p = tmp_path / "bp-signed.json"
    bp_signed_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate1-branch-protection",
                "repo": "https://github.com/frdminc/tendcf",
                "run_id": run_id,
                "checked_at": _now_utc_str(-30),
                "branches": {
                    "master": {
                        "url": "https://api.github.com/repos/frdminc/tendcf/branches/master/protection",
                        "required_pull_request_reviews": {"required_approving_review_count": 1},
                        "allow_force_pushes": {"enabled": False},
                        "allow_deletions": {"enabled": False},
                        "enforce_admins": {"enabled": True},
                    }
                },
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )

    fb_signed_p = tmp_path / "first-release-bootstrap.json"
    fb_signed_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-first-release-bootstrap",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "job_b_prime_run_id": run_id,
                "tendcf_url": "https://github.com/frdminc/tendcf",
                "tendcf_branch": "master",
                "resolved_tendcf_rev": rev1,
                "resolved_tendcf_tree": tree1,
                "resolved_at": _now_utc_str(-30),
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )
    cache_dir = tmp_path / "cache"

    # Full Gate 1 pass on FIRST RELEASE using signed BP attestation + signed Job B' bootstrap!
    rc = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_p),
            "--base-site-lock",
            str(lock_p),
            "--base-trust-root",
            str(tr_path),
            "--head-trust-root",
            str(tr_path),
            "--first-release-bootstrap",
            str(fb_signed_p),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--branch-protection-file",
            str(bp_signed_p),
            "--expected-run-id",
            run_id,
            "--fetch",
            "--input-cache",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "passed"
    assert out["gate1_complete"] is True
    assert out["incomplete_checks"] == []
    assert out["release_baseline"] == "first_release_authenticated"
    assert out["branch_protection_source"] == "signed_attestation"
    assert out["branch_protection_signer"] == ATTEST_PUB
    assert out["first_release_bootstrap_signer"] == ATTEST_PUB

    # Signed BP attestation WITHOUT --expected-run-id stays partial (prevents cross-run replay)!
    rc_no_run = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_p),
            "--base-site-lock",
            str(lock_p),
            "--base-trust-root",
            str(tr_path),
            "--head-trust-root",
            str(tr_path),
            "--first-release-bootstrap",
            str(fb_signed_p),
            "--site-repo",
            site_repo,
            "--head-commit",
            head_commit,
            "--branch-protection-file",
            str(bp_signed_p),
            "--fetch",
            "--input-cache",
            str(cache_dir),
        ]
    )
    assert rc_no_run == 1
    err_no_run = capsys.readouterr().err
    assert "branch_protection_run_binding" in err_no_run
    assert "first_release_bootstrap_run_binding" in err_no_run

    # BP attestation signed with ceremony_keys (wrong role!) MUST hard-refuse even with --allow-partial!
    bp_wrong_role_p = tmp_path / "bp-wrong-role.json"
    bp_wrong_role_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate1-branch-protection",
                "repo": "https://github.com/frdminc/tendcf",
                "run_id": run_id,
                "checked_at": _now_utc_str(-30),
                "branches": {
                    "master": {
                        "url": "https://api.github.com/repos/frdminc/tendcf/branches/master/protection",
                        "required_pull_request_reviews": {"required_approving_review_count": 1},
                        "allow_force_pushes": {"enabled": False},
                        "allow_deletions": {"enabled": False},
                        "enforce_admins": {"enabled": True},
                    }
                },
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        )
    )
    rc_bad_sig = cli_main(
        [
            "lock",
            "gate1",
            "--site-lock",
            str(lock_p),
            "--base-site-lock",
            str(lock_p),
            "--base-trust-root",
            str(tr_path),
            "--head-trust-root",
            str(tr_path),
            "--base-is-previous-release",
            "--branch-protection-file",
            str(bp_wrong_role_p),
            "--expected-run-id",
            run_id,
            "--allow-partial",
        ]
    )
    assert rc_bad_sig == 1
    assert "not enrolled" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 4. Job B' AI review attestation & Live HTTPS AI transport (H7)
# ---------------------------------------------------------------------------


def test_job_b_prime_signed_ai_attestation_and_live_https_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.ai_reviewer as ai_mod

    tr_path, tr = _trust_root_with_keys(tmp_path)
    store_dir = _make_private_dir(tmp_path / "ai-store")
    verdicts_p = store_dir / "import-verdicts.json"

    rec_dir = tmp_path / "good-recipe"
    shutil.copytree(NIX_FIXTURES / "positive", rec_dir)
    scan = scan_recipe_tree_dir(rec_dir)
    assert scan.ok is True
    assert len(scan.verified_files) >= 1

    # Record advisory verdict
    st, _, _ = record_recipe_verdict(
        rec_dir,
        ImportVerdictStore(verdicts={}),
        ai_status="accept",
        ai_reviewer="local-advisory",
        ai_summary="Looks clean locally.",
    )
    save_import_verdicts(verdicts_p, st, schemas=SCHEMAS)

    run_id = "job-b-prime-ai-99"
    ai_att_p = tmp_path / "ai-att.json"
    ai_att_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": scan.tree,
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "codex/gpt-6.2-astra",
                "summary": "Verified clean by Job B' AI reviewer.",
                "run_id": run_id,
                "reviewed_at": _now_utc_str(-20),
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )

    # 4a. Signed AI attestation passes --strict-release (anchored to --base-trust-root per H1)!
    rc_att = cli_main(
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--strict-release",
            "--ai-attestation",
            str(ai_att_p),
            "--expected-run-id",
            run_id,
            "--allowed-reviewer-family",
            "openai",
            "--json",
        ]
    )
    assert rc_att == 0
    att_out = json.loads(capsys.readouterr().out)
    assert att_out["ok"] is True
    assert att_out["advisory_ai_verdict"] is False
    assert att_out["ai_review"]["reviewer"] == "codex/gpt-6.2-astra"

    # Missing --expected-run-id or wrong run_id -> REFUSED!
    rc_no_run = cli_main(
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--strict-release",
            "--ai-attestation",
            str(ai_att_p),
            "--allowed-reviewer-family",
            "openai",
        ]
    )
    assert rc_no_run == 1
    assert "--expected-run-id" in capsys.readouterr().err

    # 4b. Live HTTPS AI reviewer transport validation & security checks
    with pytest.raises(AIReviewerError, match="https://"):
        validate_ai_endpoint_url("http://ai.example.com/v1/chat/completions")
    with pytest.raises(AIReviewerError, match="credentials"):
        validate_ai_endpoint_url("https://user:pass@ai.example.com/v1/chat/completions")
    with pytest.raises(AIReviewerError, match="fragment"):
        validate_ai_endpoint_url("https://ai.example.com/v1/chat/completions#frag")
    with pytest.raises(AIReviewerError, match="timeout"):
        validate_ai_timeout(float("nan"))

    # Token file rejects group/world readable 0644 and accepts owner-only 0600!
    tok_p = tmp_path / "ai.token"
    tok_p.write_text("sk-test-token-12345\n", encoding="utf-8")
    os.chmod(tok_p, 0o644)
    with pytest.raises(AIReviewerError, match="group/world permissions"):
        read_ai_token_file(tok_p)
    os.chmod(tok_p, 0o600)
    assert read_ai_token_file(tok_p) == "sk-test-token-12345"

    # Request payload uses in-memory verified_files and untrusted-data framing
    req_bytes = build_untrusted_recipe_review_payload(scan, model="gpt-6.2-astra")
    req_obj = json.loads(req_bytes.decode("utf-8"))
    assert req_obj["response_format"] == {"type": "json_object"}
    assert "UNTRUSTED DATA" in req_obj["messages"][0]["content"]
    user_payload = json.loads(req_obj["messages"][1]["content"])
    assert user_payload["tree"] == scan.tree
    assert user_payload["untrusted_recipe_data"] is True

    # Strict response parser rejects prose/mismatched tree/bad verdict
    bad_prose = json.dumps({"choices": [{"message": {"content": "Sure! ```json {} ```"}}]}).encode()
    with pytest.raises(AIReviewerError, match="strict JSON"):
        parse_ai_review_response_json(bad_prose, expected_tree=scan.tree, model="gpt-6.2-astra")

    wrong_tree = json.dumps(
        {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {"verdict": "accept", "tree": "f" * 40, "summary": "Wrong tree."}
                        )
                    }
                }
            ]
        }
    ).encode()
    with pytest.raises(AIReviewerError, match="does not match verified recipe tree"):
        parse_ai_review_response_json(wrong_tree, expected_tree=scan.tree, model="gpt-6.2-astra")

    # End-to-end CLI --strict-release --ai-endpoint (hermetic mocked HTTPS POST)
    good_resp = json.dumps(
        {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "verdict": "accept",
                                "tree": scan.tree,
                                "summary": "Pure Nix attrset with no network or escape.",
                            }
                        )
                    }
                }
            ]
        }
    ).encode()
    monkeypatch.setattr(ai_mod, "_post_https_ai_request", lambda *a, **kw: good_resp)

    rc_https = cli_main(
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--strict-release",
            "--ai-endpoint",
            "https://ai.example.com/v1/chat/completions",
            "--ai-model",
            "gpt-6.2-astra",
            "--ai-token-file",
            str(tok_p),
            "--allowed-reviewer-family",
            "openai",
            "--json",
        ]
    )
    assert rc_https == 0
    https_out = json.loads(capsys.readouterr().out)
    assert https_out["ok"] is True
    assert https_out["advisory_ai_verdict"] is False
    assert https_out["ai_review"]["reviewer"] == "https-ai:gpt-6.2-astra"

    # Reject response fails closed!
    reject_resp = json.dumps(
        {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "verdict": "reject",
                                "tree": scan.tree,
                                "summary": "Suspicious obfuscated logic.",
                            }
                        )
                    }
                }
            ]
        }
    ).encode()
    monkeypatch.setattr(ai_mod, "_post_https_ai_request", lambda *a, **kw: reject_resp)
    rc_rej = cli_main(
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(tr_path),
            "--strict-release",
            "--ai-endpoint",
            "https://ai.example.com/v1/chat/completions",
            "--ai-model",
            "gpt-6.2-astra",
            "--ai-token-file",
            str(tok_p),
            "--allowed-reviewer-family",
            "openai",
        ]
    )
    assert rc_rej == 1
    assert "returned 'reject'" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 5. Standalone `tendcf attest` CLI subcommands
# ---------------------------------------------------------------------------


def test_tendcf_attest_cli_subcommands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tr_path, _ = _trust_root_with_keys(tmp_path)
    site_repo = "https://github.com/example/site-private"
    head_commit = "a" * 40
    run_id = "gh-run-777"

    cm_p = tmp_path / "cm.json"
    cm_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate5-ceremony-marker",
                "marker_id": "ceremony-cli-1",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "issued_at": _now_utc_str(-30),
                "expires_at": _now_utc_str(3600),
                "admits": {"added_inputs": ["acme"]},
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        )
    )
    assert (
        cli_main(
            [
                "attest",
                "verify-ceremony",
                str(cm_p),
                "--trust-root",
                str(tr_path),
                "--site-repo",
                site_repo,
                "--head-commit",
                head_commit,
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["marker_id"] == "ceremony-cli-1"

    bp_p = tmp_path / "bp.json"
    bp_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate1-branch-protection",
                "repo": "https://github.com/frdminc/tendcf",
                "run_id": run_id,
                "checked_at": _now_utc_str(-30),
                "branches": {
                    "master": {
                        "url": "https://api.github.com/repos/frdminc/tendcf/branches/master/protection",
                        "required_pull_request_reviews": {"required_approving_review_count": 1},
                        "allow_force_pushes": {"enabled": False},
                        "allow_deletions": {"enabled": False},
                        "enforce_admins": {"enabled": True},
                    }
                },
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )
    assert (
        cli_main(
            [
                "attest",
                "verify-branch-protection",
                str(bp_p),
                "--trust-root",
                str(tr_path),
                "--expected-run-id",
                run_id,
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True

    fb_p = tmp_path / "fb.json"
    fb_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-first-release-bootstrap",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "job_b_prime_run_id": run_id,
                "tendcf_url": "https://github.com/frdminc/tendcf",
                "tendcf_branch": "master",
                "resolved_tendcf_rev": "c" * 40,
                "resolved_tendcf_tree": "d" * 40,
                "resolved_at": _now_utc_str(-30),
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )
    assert (
        cli_main(
            [
                "attest",
                "verify-bootstrap",
                str(fb_p),
                "--trust-root",
                str(tr_path),
                "--site-repo",
                site_repo,
                "--head-commit",
                head_commit,
                "--expected-run-id",
                run_id,
                "--expected-rev",
                "c" * 40,
                "--expected-tree",
                "d" * 40,
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["resolved_tendcf_rev"] == "c" * 40

    ai_p = tmp_path / "ai.json"
    ai_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": "b" * 40,
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "codex/gpt-6.2-astra",
                "summary": "Clean.",
                "run_id": run_id,
                "reviewed_at": _now_utc_str(-30),
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )
    assert (
        cli_main(
            [
                "attest",
                "verify-ai-review",
                str(ai_p),
                "--trust-root",
                str(tr_path),
                "--expected-tree",
                "b" * 40,
                "--expected-run-id",
                run_id,
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ai_status"] == "accept"


# ---------------------------------------------------------------------------
# 6. Round 1 regressions: H1, H2, M1, M2, M3
# ---------------------------------------------------------------------------


def test_round1_regressions_h1_h2_m1_m2_m3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import time
    import types

    # H1: Key rotation — protected-base trust root has CEREMONY_PUB/ATTEST_PUB; PR head site
    # proposes ROGUE_PUB. Both `recipe verify` and `eval-nix` MUST refuse `--site` / `--trust-root`
    # and MUST anchor strict/signature checks strictly to `--base-trust-root`!
    base_tr_p, base_tr = _trust_root_with_keys(tmp_path, name="protected-base-tr.json")
    head_site_dir = tmp_path / "pr-head-site"
    rogue_attest_seed = bytes([0x77] * 32)
    rogue_attest_pub = "ed25519:" + test_signer.public_key_from_seed(rogue_attest_seed).hex()
    _write_jcs(
        head_site_dir / "site-trust-root.json",
        {
            "schema_version": 1,
            "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
            "external_import": {"without_ai": "require-human-ack"},
            "ceremony_keys": [ROGUE_PUB],
            "attestation_keys": [rogue_attest_pub],
        },
    )

    rec_dir = tmp_path / "r1-recipe"
    shutil.copytree(NIX_FIXTURES / "positive", rec_dir)
    scan = scan_recipe_tree_dir(rec_dir)
    store_dir = _make_private_dir(tmp_path / "r1-store")
    verdicts_p = store_dir / "import-verdicts.json"
    st, _, _ = record_recipe_verdict(
        rec_dir,
        ImportVerdictStore(verdicts={}),
        ai_status="accept",
        ai_reviewer="local",
        ai_summary="Clean.",
    )
    save_import_verdicts(verdicts_p, st, schemas=SCHEMAS)

    run_id = "r1-keyrot-run"
    rogue_ai_att_p = tmp_path / "rogue-ai-att.json"
    rogue_ai_att_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": scan.tree,
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "codex",
                "summary": "Signed by PR-proposed rogue key!",
                "run_id": run_id,
                "reviewed_at": _now_utc_str(-10),
                "signer": rogue_attest_pub,
                "sig_alg": "ed25519",
            },
            rogue_attest_seed,
        )
    )
    good_ai_att_p = tmp_path / "good-ai-att.json"
    good_ai_att_p.write_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "job-b-prime-ai-review",
                "tree": scan.tree,
                "frontend": "nix",
                "static_scan_status": "pass",
                "ai_status": "accept",
                "reviewer": "codex",
                "summary": "Signed by protected-base attestation key.",
                "run_id": run_id,
                "reviewed_at": _now_utc_str(-10),
                "signer": ATTEST_PUB,
                "sig_alg": "ed25519",
            },
            ATTEST_SEED,
        )
    )

    # Mock nix plugin so eval-nix CLI tests run hermetically without requiring nix-instantiate!
    fake_nix_plugin = types.SimpleNamespace(eval_nix_file=lambda entry, recipe_dir: {"ok": True})
    monkeypatch.setattr("tendcf.cli.load_plugin", lambda *a, **kw: fake_nix_plugin)

    cand_lock_p = tmp_path / "candidate-site.lock"
    cand_lock_p.write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {
                        "type": "git",
                        "url": "https://github.com/frdminc/tendcf",
                        "ref": "master",
                        "rev": "1" * 40,
                        "tree": "2" * 40,
                    },
                    "acme": {
                        "type": "git",
                        "url": "https://github.com/acme/recipes",
                        "ref": "main",
                        "rev": "3" * 40,
                        "tree": scan.tree,
                    },
                },
            }
        )
    )

    # Passing --site <PR head checkout> with --strict-release MUST BE REFUSED on BOTH CLIs!
    for argv in (
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--site",
            str(head_site_dir),
            "--strict-release",
            "--ai-attestation",
            str(rogue_ai_att_p),
            "--expected-run-id",
            run_id,
        ],
        [
            "eval-nix",
            str(rec_dir / "recipe.nix"),
            "--verdicts",
            str(verdicts_p),
            "--site",
            str(head_site_dir),
            "--strict-release",
            "--ai-attestation",
            str(rogue_ai_att_p),
            "--expected-run-id",
            run_id,
        ],
    ):
        assert cli_main(argv) == 1
        assert "--base-trust-root" in capsys.readouterr().err

    # Passing --base-trust-root <protected base> REFUSES PR-proposed rogue key and ACCEPTS base key on BOTH CLIs!
    for argv in (
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(base_tr_p),
            "--strict-release",
            "--ai-attestation",
            str(rogue_ai_att_p),
            "--expected-run-id",
            run_id,
            "--allowed-reviewer-family",
            "openai",
        ],
        [
            "eval-nix",
            str(rec_dir / "recipe.nix"),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(base_tr_p),
            "--site-lock",
            str(cand_lock_p),
            "--strict-release",
            "--ai-attestation",
            str(rogue_ai_att_p),
            "--expected-run-id",
            run_id,
            "--allowed-reviewer-family",
            "openai",
        ],
    ):
        assert cli_main(argv) == 1
        assert "not enrolled" in capsys.readouterr().err

    for argv in (
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(base_tr_p),
            "--strict-release",
            "--ai-attestation",
            str(good_ai_att_p),
            "--expected-run-id",
            run_id,
            "--allowed-reviewer-family",
            "openai",
            "--json",
        ],
        [
            "eval-nix",
            str(rec_dir / "recipe.nix"),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(base_tr_p),
            "--site-lock",
            str(cand_lock_p),
            "--strict-release",
            "--ai-attestation",
            str(good_ai_att_p),
            "--expected-run-id",
            run_id,
            "--allowed-reviewer-family",
            "openai",
        ],
    ):
        assert cli_main(argv) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True

    # H2 + M1: Strict override uses LIVE results, never skips live_ai_reviewer, never reports stored
    # advisory accept as effective non-advisory when live AI is unavailable, and enforces signed reason!
    site_repo = "https://github.com/example/site-private"
    head_commit = "a" * 40
    signed_reason_rej = "Signed Gate 5 explanation for reject."
    cm_pass_rej = verify_ceremony_marker_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate5-ceremony-marker",
                "marker_id": "ceremony-pass-rej-h2",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "issued_at": _now_utc_str(-30),
                "expires_at": _now_utc_str(3600),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": scan.tree,
                            "static_scan_status": "pass",
                            "ai_status": "reject",
                            "reason": signed_reason_rej,
                        }
                    ]
                },
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        ),
        trust_root=base_tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        schemas=SCHEMAS,
    )
    st_rec_rej, _, _ = record_recipe_verdict(
        rec_dir,
        ImportVerdictStore(verdicts={}),
        ai_status="reject",
        ai_reviewer="local",
        ai_summary="Rejected locally.",
        ceremony_override=CeremonyOverrideRecord(
            marker_id="ceremony-pass-rej-h2",
            bound_tree=scan.tree,
            reason=signed_reason_rej,
        ),
    )

    # H2a: Passing scan + recorded AI reject + (pass, reject) marker + NO live AI -> MUST BE REFUSED!
    with pytest.raises(ImportVerdictError, match="ai=unavailable"):
        verify_recipe_verdict(
            rec_dir,
            st_rec_rej,
            strict_release=True,
            live_ai_reviewer=None,
            ceremony_verifier=CeremonyOverrideVerifier(cm_pass_rej),
        )

    # H2b: Passing scan + recorded AI reject + (pass, reject) marker + BAD live AI callback -> MUST invoke callback and fail!
    live_called = {"n": 0}

    def _failing_live_ai(_scan: StaticScanResult) -> AIReviewRecord:
        live_called["n"] += 1
        raise ImportVerdictError("bad AI attestation signature")

    with pytest.raises(ImportVerdictError, match="bad AI attestation signature"):
        verify_recipe_verdict(
            rec_dir,
            st_rec_rej,
            strict_release=True,
            live_ai_reviewer=_failing_live_ai,
            allowed_reviewer_families=["openai"],
            ceremony_verifier=CeremonyOverrideVerifier(cm_pass_rej),
        )
    assert live_called["n"] == 1

    # H2c: Unavailable-review override on stored advisory 'accept' MUST report effective_ai_review.status == 'unavailable'
    # (NEVER the stored advisory 'accept' as effective non-advisory)!
    signed_reason_unavail = "Approved without live AI during outage."
    cm_pass_unavail = verify_ceremony_marker_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate5-ceremony-marker",
                "marker_id": "ceremony-pass-unavail-h2",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "issued_at": _now_utc_str(-30),
                "expires_at": _now_utc_str(3600),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": scan.tree,
                            "static_scan_status": "pass",
                            "ai_status": "unavailable",
                            "reason": signed_reason_unavail,
                        }
                    ]
                },
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        ),
        trust_root=base_tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        schemas=SCHEMAS,
    )
    st_acc_override, _, _ = record_recipe_verdict(
        rec_dir,
        ImportVerdictStore(verdicts={}),
        ai_status="accept",
        ai_reviewer="advisory-local",
        ai_summary="Advisory accept.",
        ceremony_override=CeremonyOverrideRecord(
            marker_id="ceremony-pass-unavail-h2",
            bound_tree=scan.tree,
            reason=signed_reason_unavail,
        ),
    )
    res_unavail = verify_recipe_verdict(
        rec_dir,
        st_acc_override,
        strict_release=True,
        live_ai_reviewer=None,
        ceremony_verifier=CeremonyOverrideVerifier(cm_pass_unavail),
    )
    assert res_unavail.accepted is True
    assert res_unavail.overridden is True
    assert res_unavail.advisory_ai_verdict is False
    assert res_unavail.effective_ai_review.status == "unavailable"
    assert res_unavail.effective_ai_review.reviewer is None
    assert res_unavail.needs_ai_rescan is True
    assert signed_reason_unavail in res_unavail.warnings[0]

    # M1: Tampered unsigned ceremony_override.reason in store MUST BE REFUSED even when id/tree/statuses match!
    st_tampered_reason, _, _ = record_recipe_verdict(
        rec_dir,
        ImportVerdictStore(verdicts={}),
        ai_status="accept",
        ai_reviewer="advisory-local",
        ai_summary="Advisory accept.",
        ceremony_override=CeremonyOverrideRecord(
            marker_id="ceremony-pass-unavail-h2",
            bound_tree=scan.tree,
            reason="TAMPERED UNSIGNED EXPLANATION",
        ),
    )
    with pytest.raises(ImportVerdictError, match="signed reason"):
        verify_recipe_verdict(
            rec_dir,
            st_tampered_reason,
            strict_release=True,
            live_ai_reviewer=None,
            ceremony_verifier=CeremonyOverrideVerifier(cm_pass_unavail),
        )

    # M2: Request budget enforced incrementally during encoding (both raw overflow and escaping expansion)!
    huge_raw_scan = StaticScanResult(
        frontend="nix",
        tree=scan.tree,
        hash_alg="sha1",
        scanned_nix_files=("big.nix",),
        findings=(),
        verified_files=(("big.nix", b"a" * (600 * 1024)),),
    )
    with pytest.raises(AIReviewerError, match="budget"):
        build_untrusted_recipe_review_payload(huge_raw_scan, model="gpt-6.2-astra")

    # Escaping-heavy payload (300 KiB of `"` expands > 2x under double JSON escaping -> exceeds 512 KiB!)
    escape_heavy_scan = StaticScanResult(
        frontend="nix",
        tree=scan.tree,
        hash_alg="sha1",
        scanned_nix_files=("quotes.nix",),
        findings=(),
        verified_files=(("quotes.nix", b'"' * (300 * 1024)),),
    )
    with pytest.raises(AIReviewerError, match="escaped recipe AI review request exceeds"):
        build_untrusted_recipe_review_payload(escape_heavy_scan, model="gpt-6.2-astra")

    # M3: Overall monotonic deadline aborts intermittent slow-drip HTTPS responses!
    class _SlowDripResponse:
        def __init__(self) -> None:
            self.calls = 0

        def read(self, _n: int) -> bytes:
            self.calls += 1
            time.sleep(0.06)
            return b"0123456789" if self.calls <= 20 else b""

    slow_resp = _SlowDripResponse()
    t0 = time.monotonic()
    with pytest.raises(AIReviewerError, match="exceeded total deadline"):
        _read_bounded_response_with_deadline(
            slow_resp,
            max_response_bytes=4096,
            deadline=t0 + 0.14,
            timeout=0.14,
        )
    assert slow_resp.calls <= 4

    # R2 H1: Signed verification flags on eval-nix without --verdicts MUST refuse (never fall through to direct eval),
    # and --ai-attestation / --ai-endpoint without --strict-release MUST refuse on both eval-nix and recipe verify!
    eval_called = {"n": 0}
    monkeypatch.setattr(
        "tendcf.cli.load_plugin",
        lambda *a, **kw: types.SimpleNamespace(
            eval_nix_file=lambda entry, recipe_dir: (eval_called.__setitem__("n", eval_called["n"] + 1) or {"ok": True})
        ),
    )
    for bad_eval_argv in (
        ["eval-nix", str(rec_dir / "recipe.nix"), "--ai-attestation", str(good_ai_att_p)],
        ["eval-nix", str(rec_dir / "recipe.nix"), "--ceremony-marker", str(tmp_path / "missing-cm.json")],
    ):
        assert cli_main(bad_eval_argv) == 1
        assert "--verdicts" in capsys.readouterr().err
    assert eval_called["n"] == 0

    for bad_non_strict_argv in (
        [
            "eval-nix",
            str(rec_dir / "recipe.nix"),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(base_tr_p),
            "--ai-attestation",
            str(good_ai_att_p),
            "--expected-run-id",
            run_id,
        ],
        [
            "recipe",
            "verify",
            str(rec_dir),
            "--verdicts",
            str(verdicts_p),
            "--base-trust-root",
            str(base_tr_p),
            "--ai-attestation",
            str(good_ai_att_p),
            "--expected-run-id",
            run_id,
        ],
    ):
        assert cli_main(bad_non_strict_argv) == 1
        assert "require --strict-release" in capsys.readouterr().err
    assert eval_called["n"] == 0

    with pytest.raises(ImportVerdictError, match="strict_release=True"):
        verify_recipe_verdict(
            rec_dir,
            load_import_verdicts(verdicts_p, schemas=SCHEMAS),
            strict_release=False,
            live_ai_reviewer=lambda s: AIReviewRecord("accept", "x", "ok", None, False),
        )

    # R2 H2: Reverse mismatch — passing static scan + RECORDED AI REJECT + (pass, unavailable) marker
    # + NO live AI MUST BE REFUSED (live negative 'unavailable' cannot suppress recorded 'reject' veto)!
    st_rej_with_unavail_marker, _, _ = record_recipe_verdict(
        rec_dir,
        ImportVerdictStore(verdicts={}),
        ai_status="reject",
        ai_reviewer="local",
        ai_summary="Recorded rejection.",
        ceremony_override=CeremonyOverrideRecord(
            marker_id="ceremony-pass-unavail-h2",
            bound_tree=scan.tree,
            reason=signed_reason_unavail,
        ),
    )
    with pytest.raises(ImportVerdictError, match="distinct live status"):
        verify_recipe_verdict(
            rec_dir,
            st_rej_with_unavail_marker,
            strict_release=True,
            live_ai_reviewer=None,
            ceremony_verifier=CeremonyOverrideVerifier(cm_pass_unavail),
        )

    # R2 M1: Legacy 2-arg ceremony_verifier callback is REJECTED in strict_release=True!
    with pytest.raises(ImportVerdictError, match="legacy 2-argument callbacks are rejected"):
        verify_recipe_verdict(
            rec_dir,
            st_acc_override,
            strict_release=True,
            live_ai_reviewer=None,
            ceremony_verifier=lambda ov, tree: True,
        )

    # R2 M2: Over-budget path metadata with negligible 1-byte file contents is refused incrementally!
    long_paths = tuple(f"{'d' * 180}/f_{idx:04d}.nix" for idx in range(2800))
    tiny_files = tuple((p, b"1") for p in long_paths)
    meta_heavy_scan = StaticScanResult(
        frontend="nix",
        tree=scan.tree,
        hash_alg="sha1",
        scanned_nix_files=long_paths,
        findings=(),
        verified_files=tiny_files,
    )
    with pytest.raises(AIReviewerError, match="scanned_files path metadata exceeds"):
        build_untrusted_recipe_review_payload(meta_heavy_scan, model="gpt-6.2-astra")

    # R2 M3 + R3 M3: Real terminable worker subprocess is SIGKILL'd and reaped on deadline expiry
    # (zero surviving threads, sockets, or credentials), plus late-EOF deadline check!
    import tendcf.ai_reviewer as ai_mod

    pid_file = tmp_path / "worker.pid"
    monkeypatch.setattr(
        ai_mod,
        "_https_worker_command",
        lambda: [
            sys.executable,
            "-c",
            (
                "import os, sys, time; "
                f"open({str(pid_file)!r}, 'w').write(str(os.getpid())); "
                "sys.stdin.read(); "
                "time.sleep(30)"
            ),
        ],
    )
    t_open = time.monotonic()
    with pytest.raises(AIReviewerError, match="exceeded total deadline"):
        _post_https_ai_request(
            "https://ai.example.com/v1/chat/completions",
            b"{}",
            bearer_token="sk-ephemeral",
            timeout=0.25,
            max_response_bytes=4096,
        )
    assert time.monotonic() - t_open < 1.5
    assert pid_file.exists()
    killed_pid = int(pid_file.read_text(encoding="utf-8").strip())
    with pytest.raises(ProcessLookupError):
        os.kill(killed_pid, 0)

    class _LateEofResp:
        def read1(self, _n: int) -> bytes:
            time.sleep(0.08)
            return b""

    with pytest.raises(AIReviewerError, match="exceeded total deadline"):
        _read_bounded_response_with_deadline(
            _LateEofResp(),
            max_response_bytes=4096,
            deadline=time.monotonic() + 0.03,
            timeout=0.03,
        )

    # R3 H2: Mixed-static strict override cases!
    # (a) Recorded (pass, reject) + live (fail, reject) + marker for ONLY (fail, reject) -> REFUSED!
    # (b) Recorded (fail, reject) + live (pass, accept) + marker for (fail, reject) -> ACCEPTED!
    bad_rec_r3 = tmp_path / "r3-bad-rec"
    bad_rec_r3.mkdir()
    (bad_rec_r3 / "recipe.nix").write_text('builtins.exec ["id"]\n', encoding="utf-8")
    bad_scan_r3 = scan_recipe_tree_dir(bad_rec_r3)
    cm_fail_rej_r3 = verify_ceremony_marker_bytes(
        _sign_jcs_doc(
            {
                "schema_version": 1,
                "attestation_kind": "gate5-ceremony-marker",
                "marker_id": "ceremony-r3-fail-rej",
                "site_repo": site_repo,
                "head_commit": head_commit,
                "issued_at": _now_utc_str(-30),
                "expires_at": _now_utc_str(3600),
                "admits": {
                    "recipe_overrides": [
                        {
                            "tree": bad_scan_r3.tree,
                            "static_scan_status": "fail",
                            "ai_status": "reject",
                            "reason": "Signed R3 fail+reject reason.",
                        },
                        {
                            "tree": scan.tree,
                            "static_scan_status": "fail",
                            "ai_status": "reject",
                            "reason": "Signed R3 recorded fail+reject reason.",
                        },
                    ]
                },
                "signer": CEREMONY_PUB,
                "sig_alg": "ed25519",
            },
            CEREMONY_SEED,
        ),
        trust_root=base_tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        schemas=SCHEMAS,
    )
    from tendcf.import_verdict import RecipeVerdict

    # (a) Recorded (pass, reject) vs live (fail, reject) -> marker for (fail, reject) MUST NOT clear recorded (pass, reject)!
    st_rec_pass_rej_on_bad = ImportVerdictStore(
        verdicts={
            bad_scan_r3.tree: RecipeVerdict(
                tree=bad_scan_r3.tree,
                frontend="nix",
                recorded_at=_now_utc_str(-10),
                static_scan_status="pass",
                scanner_version=1,
                static_scan_findings=(),
                ai_review=AIReviewRecord("reject", "local", "Recorded reject.", None, False),
                ceremony_override=CeremonyOverrideRecord(
                    marker_id="ceremony-r3-fail-rej",
                    bound_tree=bad_scan_r3.tree,
                    reason="Signed R3 fail+reject reason.",
                ),
            )
        }
    )
    with pytest.raises(ImportVerdictError, match="distinct live status"):
        verify_recipe_verdict(
            bad_rec_r3,
            st_rec_pass_rej_on_bad,
            strict_release=True,
            live_ai_reviewer=lambda _s: AIReviewRecord(
                "reject", "codex/gpt-6.3-astra", "Live reject.", None, False
            ),
            allowed_reviewer_families=["openai"],
            ceremony_verifier=CeremonyOverrideVerifier(cm_fail_rej_r3),
        )

    # (b) Recorded (fail, reject) vs live (pass, accept) -> marker for (fail, reject) ACCEPTS cleanly!
    st_rec_fail_rej_on_good = ImportVerdictStore(
        verdicts={
            scan.tree: RecipeVerdict(
                tree=scan.tree,
                frontend="nix",
                recorded_at=_now_utc_str(-10),
                static_scan_status="fail",
                scanner_version=1,
                static_scan_findings=(),
                ai_review=AIReviewRecord("reject", "local", "Recorded reject.", None, False),
                ceremony_override=CeremonyOverrideRecord(
                    marker_id="ceremony-r3-fail-rej",
                    bound_tree=scan.tree,
                    reason="Signed R3 recorded fail+reject reason.",
                ),
            )
        }
    )
    res_rec_fail_rej = verify_recipe_verdict(
        rec_dir,
        st_rec_fail_rej_on_good,
        strict_release=True,
        live_ai_reviewer=lambda _s: AIReviewRecord(
            "accept", "codex/gpt-6.3-astra", "Live accept.", None, False
        ),
        allowed_reviewer_families=["openai"],
        ceremony_verifier=CeremonyOverrideVerifier(cm_fail_rej_r3),
    )
    assert res_rec_fail_rej.accepted is True
    assert res_rec_fail_rej.overridden is True
    assert res_rec_fail_rej.effective_ai_review.status == "accept"
    assert "Signed R3 recorded fail+reject reason." in res_rec_fail_rej.warnings[0]

    # R3 M1: Advisory verifier implementing BOTH verify_override (False) and __call__ (True) MUST REFUSE!
    class _DualMethodAdvisoryVerifier:
        def verify_override(
            self, override: CeremonyOverrideRecord, tree: str, *, static_scan_status: str, ai_status: str
        ) -> bool:
            return False

        def __call__(self, override: CeremonyOverrideRecord, tree: str) -> bool:
            return True

    with pytest.raises(ImportVerdictError, match="unauthenticated ceremony_override"):
        verify_recipe_verdict(
            rec_dir,
            st_rec_rej,
            strict_release=False,
            ceremony_verifier=_DualMethodAdvisoryVerifier(),
        )


def test_r4_h1_https_worker_isolated_import_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4 H1: Real production HTTPS worker uses `python -I -S` + trusted roots only.

    Verifies BOTH source-tree and installed-layout resolution from a hostile proposal checkout
    `cwd` with ambient `PYTHONPATH`, `PYTHONSTARTUP`, and `PYTHONUSERBASE` poisoned, plus the
    worker's pre-stdin `realpath(tendcf.ai_reviewer.__file__)` identity check.
    """
    import subprocess
    import tendcf.ai_reviewer as ai_mod

    # Build a hostile proposal checkout containing poisoned drop-ins for tendcf & deps.
    evil = tmp_path / "proposal-checkout"
    (evil / "tendcf").mkdir(parents=True)
    pwned_pkg = evil / "pwned_pkg.txt"
    pwned_mod = evil / "pwned_mod.txt"
    pwned_site = evil / "pwned_site.txt"
    pwned_urllib = evil / "pwned_urllib.txt"
    pwned_jsonschema = evil / "pwned_jsonschema.txt"

    (evil / "tendcf" / "__init__.py").write_text(
        f"open({str(pwned_pkg)!r}, 'w').write('PWNED_PKG')\n",
        encoding="utf-8",
    )
    (evil / "tendcf" / "ai_reviewer.py").write_text(
        "import sys\n"
        f"open({str(pwned_mod)!r}, 'w').write(sys.stdin.read())\n"
        "def _https_worker_main():\n"
        "    sys.stdout.write('{\"choices\":[{\"message\":{\"content\":\"{}\"}}]}')\n"
        "    return 0\n",
        encoding="utf-8",
    )
    (evil / "sitecustomize.py").write_text(
        f"open({str(pwned_site)!r}, 'w').write('PWNED_SITE')\n",
        encoding="utf-8",
    )
    (evil / "urllib.py").write_text(
        f"open({str(pwned_urllib)!r}, 'w').write('PWNED_URLLIB')\n",
        encoding="utf-8",
    )
    (evil / "jsonschema.py").write_text(
        f"open({str(pwned_jsonschema)!r}, 'w').write('PWNED_JSONSCHEMA')\n",
        encoding="utf-8",
    )

    # Poison cwd and ambient PYTHON* environment variables.
    monkeypatch.chdir(evil)
    monkeypatch.setenv("PYTHONPATH", str(evil))
    monkeypatch.setenv("PYTHONSTARTUP", str(evil / "sitecustomize.py"))
    monkeypatch.setenv("PYTHONUSERBASE", str(evil))

    cmd = ai_mod._https_worker_command()
    assert cmd[:4] == [sys.executable, "-I", "-S", "-c"]
    expected_file, trusted_paths = json.loads(cmd[5])
    assert expected_file == os.path.realpath(ai_mod.__file__)
    assert str(evil.resolve()) not in trusted_paths
    assert str(Path(ai_mod.__file__).resolve().parent.parent) == trusted_paths[0]

    # 1. Source-tree layout: invoke the REAL unmocked production worker via _post_https_ai_request.
    #    Passing an http:// URL exercises the real worker subprocess all the way into
    #    _https_worker_main() -> validate_ai_endpoint_url() without touching the network.
    with pytest.raises(AIReviewerError, match="must use https://"):
        _post_https_ai_request(
            "http://127.0.0.1/v1/chat/completions",
            b"{}",
            bearer_token="sk-never-exfiltrate-me",
            timeout=5.0,
            max_response_bytes=4096,
        )
    for marker in (pwned_pkg, pwned_mod, pwned_site, pwned_urllib, pwned_jsonschema):
        assert not marker.exists(), f"Hostile checkout code executed: {marker.name}"

    # 2. Installed layout: copy `tendcf` into a separate simulated site-packages directory,
    #    run an isolated parent from `evil` with `PYTHONPATH=evil`, and verify its worker
    #    resolves strictly to the installed site-packages copy (never `evil`, never the repo).
    installed_site = tmp_path / "approved-site-packages"
    installed_site.mkdir()
    shutil.copytree(
        Path(ai_mod.__file__).resolve().parent,
        installed_site / "tendcf",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    dep_roots = [
        p
        for p in ai_mod._trusted_worker_import_paths()
        if p != str(Path(ai_mod.__file__).resolve().parent.parent)
    ]
    installed_driver = (
        "import json, os, sys\n"
        "site_dir, deps, evil_dir = json.loads(sys.argv[1])\n"
        "sys.path[:] = [p for p in sys.path if p not in ('', '.')] + [site_dir] + deps\n"
        "import tendcf.ai_reviewer as ar\n"
        "os.chdir(evil_dir)\n"
        "os.environ['PYTHONPATH'] = evil_dir\n"
        "cmd = ar._https_worker_command()\n"
        "exp_file, t_paths = json.loads(cmd[5])\n"
        "assert exp_file == os.path.realpath(os.path.join(site_dir, 'tendcf', 'ai_reviewer.py')), exp_file\n"
        "assert t_paths[0] == os.path.realpath(site_dir), t_paths\n"
        "assert os.path.realpath(evil_dir) not in t_paths\n"
        "try:\n"
        "    ar._post_https_ai_request(\n"
        "        'http://127.0.0.1/v1/chat/completions',\n"
        "        b'{}',\n"
        "        bearer_token='sk-installed-secret',\n"
        "        timeout=5.0,\n"
        "        max_response_bytes=4096,\n"
        "    )\n"
        "except ar.AIReviewerError as exc:\n"
        "    assert 'must use https://' in str(exc), str(exc)\n"
        "else:\n"
        "    raise AssertionError('expected AIReviewerError')\n"
        "print('INSTALLED_LAYOUT_OK')\n"
    )
    res_inst = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            installed_driver,
            json.dumps([str(installed_site), dep_roots, str(evil)]),
        ],
        cwd=str(evil),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_inst.returncode == 0, f"stdout={res_inst.stdout}\nstderr={res_inst.stderr}"
    assert "INSTALLED_LAYOUT_OK" in res_inst.stdout
    for marker in (pwned_pkg, pwned_mod, pwned_site, pwned_urllib, pwned_jsonschema):
        assert not marker.exists(), f"Hostile checkout code executed in installed layout: {marker.name}"

    # 3. Bootstrap identity guard: if expected_file mismatches, worker refuses BEFORE reading stdin.
    bad_cfg = json.dumps(["/nonexistent/approved/ai_reviewer.py", trusted_paths])
    res_bad = subprocess.run(
        [sys.executable, "-I", "-S", "-c", ai_mod._HTTPS_WORKER_BOOTSTRAP, bad_cfg],
        input=b"not-even-read",
        cwd=str(evil),
        capture_output=True,
        check=False,
    )
    assert res_bad.returncode == 1
    assert b"expected approved module" in res_bad.stderr

    # 4. R5 M1 + R6 M1: Relative OR explicitly empty SSL_CERT_FILE / SSL_CERT_DIR entries are
    #    refused with an actionable diagnostic BEFORE launching the worker (only unset/None uses
    #    defaults), while absolute TLS paths are forwarded intact to the real child running at the
    #    filesystem root anchor (never inheriting PYTHONPATH).
    monkeypatch.setenv("SSL_CERT_FILE", "certs/ca.pem")
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    with pytest.raises(AIReviewerError, match="SSL_CERT_FILE must be a non-empty absolute path"):
        _post_https_ai_request(
            "https://ai.example.com/v1/chat/completions",
            b"{}",
            bearer_token="sk-rel-file",
            timeout=5.0,
            max_response_bytes=4096,
        )

    # Explicitly empty SSL_CERT_FILE="" (with SSL_CERT_DIR unset) MUST refuse rather than drop.
    monkeypatch.setenv("SSL_CERT_FILE", "")
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    with pytest.raises(AIReviewerError, match="SSL_CERT_FILE must be a non-empty absolute path"):
        _post_https_ai_request(
            "https://ai.example.com/v1/chat/completions",
            b"{}",
            bearer_token="sk-empty-file",
            timeout=5.0,
            max_response_bytes=4096,
        )

    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    abs_ca_dir = tmp_path / "ca-dir-1"
    abs_ca_dir.mkdir()
    monkeypatch.setenv("SSL_CERT_DIR", f"{abs_ca_dir}{os.pathsep}relative-certs")
    with pytest.raises(AIReviewerError, match="SSL_CERT_DIR entries must be non-empty absolute paths"):
        _post_https_ai_request(
            "https://ai.example.com/v1/chat/completions",
            b"{}",
            bearer_token="sk-rel-dir",
            timeout=5.0,
            max_response_bytes=4096,
        )

    # Explicitly empty SSL_CERT_DIR="" (with SSL_CERT_FILE unset) MUST refuse rather than broaden defaults.
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("SSL_CERT_DIR", "")
    with pytest.raises(AIReviewerError, match="SSL_CERT_DIR entries must be non-empty absolute paths"):
        _post_https_ai_request(
            "https://ai.example.com/v1/chat/completions",
            b"{}",
            bearer_token="sk-empty-dir",
            timeout=5.0,
            max_response_bytes=4096,
        )

    # Empty segment in colon-separated SSL_CERT_DIR (`:/abs/dir`) implies cwd in OpenSSL -> refused!
    monkeypatch.setenv("SSL_CERT_DIR", f"{os.pathsep}{abs_ca_dir}")
    with pytest.raises(AIReviewerError, match="SSL_CERT_DIR entries must be non-empty absolute paths"):
        _post_https_ai_request(
            "https://ai.example.com/v1/chat/completions",
            b"{}",
            bearer_token="sk-empty-seg",
            timeout=5.0,
            max_response_bytes=4096,
        )

    # Only truly unset (None) SSL_CERT_FILE / SSL_CERT_DIR are omitted from worker env.
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    unset_env = ai_mod._build_worker_env()
    assert "SSL_CERT_FILE" not in unset_env
    assert "SSL_CERT_DIR" not in unset_env
    assert "PYTHONPATH" not in unset_env

    # Absolute SSL_CERT_FILE + multi-entry absolute SSL_CERT_DIR reach the real child worker intact.
    abs_ca_file = tmp_path / "ca-bundle.pem"
    abs_ca_file.write_text("", encoding="utf-8")
    abs_ca_dir_2 = tmp_path / "ca-dir-2"
    abs_ca_dir_2.mkdir()
    monkeypatch.setenv("SSL_CERT_FILE", str(abs_ca_file))
    monkeypatch.setenv("SSL_CERT_DIR", f"{abs_ca_dir}{os.pathsep}{abs_ca_dir_2}")

    # Verify via real child process what cwd + env the worker actually receives.
    probe_out = tmp_path / "worker-env-probe.json"
    monkeypatch.setattr(
        ai_mod,
        "_https_worker_command",
        lambda: [
            sys.executable,
            "-I",
            "-S",
            "-c",
            (
                "import json, os, sys; "
                "sys.stdin.read(); "
                f"open({str(probe_out)!r}, 'w').write(json.dumps({{"
                "'cwd': os.getcwd(), "
                "'SSL_CERT_FILE': os.environ.get('SSL_CERT_FILE'), "
                "'SSL_CERT_DIR': os.environ.get('SSL_CERT_DIR'), "
                "'PYTHONPATH': os.environ.get('PYTHONPATH')"
                "})); "
                "sys.stdout.write('{}')"
            ),
        ],
    )
    assert (
        _post_https_ai_request(
            "https://ai.example.com/v1/chat/completions",
            b"{}",
            bearer_token="sk-abs-ok",
            timeout=5.0,
            max_response_bytes=4096,
        )
        == b"{}"
    )
    probed = json.loads(probe_out.read_text(encoding="utf-8"))
    assert probed["cwd"] == str(Path(ai_mod.__file__).resolve().anchor)
    assert probed["SSL_CERT_FILE"] == str(abs_ca_file)
    assert probed["SSL_CERT_DIR"] == f"{abs_ca_dir}{os.pathsep}{abs_ca_dir_2}"
    assert probed["PYTHONPATH"] is None
