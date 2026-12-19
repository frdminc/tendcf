"""Strict D-b E7/E8 hardening tests on existing `import_verdict.py` + `attestation.py` + CLI.

Covers the three E7/E8 requirements layered onto the existing `job-b-prime-ai-review`
v2 attestation and `verified_immutable_recipe_snapshot(strict_release=True)` path
without introducing a duplicate signed format or schema bump:

  1. E7 CI-fixed reviewer-family allowlist (`allowed_reviewer_families` / `--allowed-reviewer-family`):
     canonical family validation, enforcement in `verify_ai_review_attestation_bytes`,
     `make_attested_ai_reviewer`, `verify_recipe_verdict`, `verified_immutable_recipe_snapshot`,
     and CLI (`tendcf recipe verify`, `tendcf eval-nix`), refusing advisory-mode silent ignore.
  2. E8 Hard refusal of caller `--human-ack` at release entry:
     library `human_ack=True` refusal, strict-mode refusal of `live_ai.human_ack` /
     `live_ai.without_ai_mode` and non-`AIReviewRecord` callback returns, and explicit
     CLI refusal of `--human-ack` on `tendcf eval-nix` and `tendcf recipe verify`.
  3. E8 Pre- and post-evaluation snapshot & source re-verification plus strict
     `evaluate_verified_recipe_snapshot(..., evaluator=...)` (`evaluator(...) is True`;
     Hold (a) "INCONCLUSIVE never passes").
"""

from __future__ import annotations

import datetime
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import import_verdict
from tendcf.attestation import (
    AttestationError,
    make_attested_ai_reviewer,
    verify_ai_review_attestation_bytes,
)
from tendcf.cli import main as cli_main
from tendcf.import_verdict import (
    AIReviewRecord,
    ImportVerdictError,
    ImportVerdictStore,
    StaticScanResult,
    evaluate_verified_recipe_snapshot,
    record_recipe_verdict,
    save_import_verdicts,
    scan_recipe_tree_dir,
    validate_allowed_reviewer_families,
    verified_immutable_recipe_snapshot,
    verify_recipe_verdict,
)
from tendcf.sitemodel import Schemas
from tendcf.trust_root import SiteTrustRoot, load_site_trust_root

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = Schemas(REPO_ROOT / "schema")

sys.path.insert(0, str(REPO_ROOT / "tests" / "approval"))
import _ed25519_test_signer as test_signer  # noqa: E402

CEREMONY_SEED = bytes([0x52] * 32)
CEREMONY_PUB = "ed25519:" + test_signer.public_key_from_seed(CEREMONY_SEED).hex()
ATTEST_SEED = bytes([0x53] * 32)
ATTEST_PUB = "ed25519:" + test_signer.public_key_from_seed(ATTEST_SEED).hex()


def _now_utc_str(delta_seconds: int = 0) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=delta_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign_jcs_doc(doc: dict[str, Any], seed: bytes) -> bytes:
    payload = {k: v for k, v in doc.items() if k != "signature"}
    sig = test_signer.sign(seed, rfc8785.dumps(payload))
    full = {**payload, "signature": "ed25519-sig:" + sig.hex()}
    return rfc8785.dumps(full)


def _make_trust_root(tmp_path: Path) -> tuple[SiteTrustRoot, Path]:
    tr_doc = {
        "schema_version": 1,
        "tendcf": {
            "url": "https://github.com/frdminc/tendcf.git",
            "branches": ["master"],
        },
        "external_import": {"without_ai": "refuse"},
        "ceremony_keys": [CEREMONY_PUB],
        "attestation_keys": [ATTEST_PUB],
    }
    tr_path = tmp_path / "base-trust-root.json"
    tr_path.write_bytes(rfc8785.dumps(tr_doc))
    tr = load_site_trust_root(tr_path, schemas=SCHEMAS)
    return tr, tr_path


def _make_clean_recipe(tmp_path: Path, name: str = "recipe-clean") -> tuple[Path, Path, ImportVerdictStore, str]:
    recipe_dir = tmp_path / name
    recipe_dir.mkdir(parents=True, exist_ok=True)
    (recipe_dir / "recipe.nix").write_text('{ services = {}; }\n', encoding="utf-8")
    scan = scan_recipe_tree_dir(recipe_dir, entry_relpath="recipe.nix")
    assert scan.ok is True
    store_dir = tmp_path / f"{name}-store"
    store_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(store_dir, 0o700)
    verdicts_path = store_dir / "import-verdicts.json"
    store = ImportVerdictStore(verdicts={})
    store, _, _ = record_recipe_verdict(
        recipe_dir,
        store,
        entry_relpath="recipe.nix",
        ai_status="accept",
        ai_reviewer="codex/gpt-6.3-astra",
        ai_summary="Clean pure Nix expression.",
        without_ai="refuse",
    )
    save_import_verdicts(verdicts_path, store, schemas=SCHEMAS)
    return recipe_dir, verdicts_path, store, scan.tree


def _write_v2_ai_attestation(
    path: Path,
    *,
    tree: str,
    reviewer: str,
    run_id: str = "gh-run-e7e8-001",
    entry_relpath: str = "recipe.nix",
    ai_status: str = "accept",
    static_scan_status: str = "pass",
) -> bytes:
    raw = _sign_jcs_doc(
        {
            "schema_version": 2,
            "attestation_kind": "job-b-prime-ai-review",
            "tree": tree,
            "entry_relpath": entry_relpath,
            "frontend": "nix",
            "static_scan_status": static_scan_status,
            "ai_status": ai_status,
            "reviewer": reviewer,
            "summary": "Verified clean pure Nix recipe.",
            "run_id": run_id,
            "reviewed_at": _now_utc_str(-10),
            "signer": ATTEST_PUB,
            "sig_alg": "ed25519",
        },
        ATTEST_SEED,
    )
    path.write_bytes(raw)
    return raw


# ---------------------------------------------------------------------------
# 1. E7: CI-fixed reviewer-family allowlist
# ---------------------------------------------------------------------------


def test_validate_allowed_reviewer_families_strict_canonical_validation() -> None:
    assert validate_allowed_reviewer_families(None) is None
    assert validate_allowed_reviewer_families(["openai", "anthropic"]) == frozenset({"openai", "anthropic"})
    assert validate_allowed_reviewer_families(("google", "xai")) == frozenset({"google", "xai"})

    # Rejects bare string, empty, duplicates, uppercase/mixed-case (L1), raw model IDs,
    # aliases, unknown, whitespace, non-ASCII
    for bad in (
        "openai",
        b"openai",
        [],
        set(),
        ["openai", "openai"],
        ["OpenAI"],
        ["OPENAI"],
        ("Google", "XAI"),
        ["gpt-6.3-astra"],
        ["claude"],
        ["gemini"],
        ["unknown-vendor"],
        [" openai"],
        ["openai\n"],
        ["opena\u0131"],
        [123],
    ):
        with pytest.raises(ImportVerdictError, match="REFUSED"):
            validate_allowed_reviewer_families(bad)  # type: ignore[arg-type]


def test_e7_attestation_and_strict_verdict_enforce_allowed_reviewer_families(tmp_path: Path) -> None:
    trust_root, _ = _make_trust_root(tmp_path)
    recipe_dir, _, store, tree = _make_clean_recipe(tmp_path)

    att_openai = tmp_path / "att-openai.json"
    raw_openai = _write_v2_ai_attestation(att_openai, tree=tree, reviewer="codex/gpt-6.3-astra")

    att_anthropic = tmp_path / "att-anthropic.json"
    raw_anthropic = _write_v2_ai_attestation(att_anthropic, tree=tree, reviewer="anthropic/claude-opus-5-5")

    att_ambiguous = tmp_path / "att-ambig.json"
    raw_ambiguous = _write_v2_ai_attestation(att_ambiguous, tree=tree, reviewer="openai/claude-opus")

    att_unknown = tmp_path / "att-unknown.json"
    raw_unknown = _write_v2_ai_attestation(att_unknown, tree=tree, reviewer="custom-local-llm-1")

    # Matching canonical family passes and records normalized reviewer_family.
    verified = verify_ai_review_attestation_bytes(
        raw_openai,
        trust_root=trust_root,
        expected_tree=tree,
        expected_run_id="gh-run-e7e8-001",
        expected_entry_relpath="recipe.nix",
        enforce_entry_relpath=True,
        allowed_reviewer_families=["openai"],
        schemas=SCHEMAS,
    )
    assert verified.reviewer_family == "openai"

    # Mismatched, ambiguous, and unknown families are all refused fail-closed.
    for raw_bad in (raw_anthropic, raw_ambiguous, raw_unknown):
        with pytest.raises(AttestationError, match="allowed_reviewer_families"):
            verify_ai_review_attestation_bytes(
                raw_bad,
                trust_root=trust_root,
                expected_tree=tree,
                expected_run_id="gh-run-e7e8-001",
                expected_entry_relpath="recipe.nix",
                enforce_entry_relpath=True,
                allowed_reviewer_families=["openai"],
                schemas=SCHEMAS,
            )

    # make_attested_ai_reviewer + verify_recipe_verdict enforces E7 end-to-end.
    ok_cb = make_attested_ai_reviewer(
        att_openai,
        trust_root=trust_root,
        expected_run_id="gh-run-e7e8-001",
        expected_entry_relpath="recipe.nix",
        enforce_entry_relpath=True,
        allowed_reviewer_families=["openai"],
        schemas=SCHEMAS,
    )
    chk = verify_recipe_verdict(
        recipe_dir,
        store,
        entry_relpath="recipe.nix",
        without_ai="refuse",
        strict_release=True,
        live_ai_reviewer=ok_cb,
        allowed_reviewer_families=["openai"],
    )
    assert chk.accepted is True

    # Non-attested live_ai_reviewer callback (simulating HTTPS --ai-endpoint) is ALSO gated by E7.
    def _unallowlisted_cb(_scan: StaticScanResult) -> AIReviewRecord:
        return AIReviewRecord(
            status="accept",
            reviewer="xai/grok-4",
            summary="Clean.",
            without_ai_mode=None,
            human_ack=False,
        )

    with pytest.raises(ImportVerdictError, match="allowed_reviewer_families"):
        verify_recipe_verdict(
            recipe_dir,
            store,
            entry_relpath="recipe.nix",
            without_ai="refuse",
            strict_release=True,
            live_ai_reviewer=_unallowlisted_cb,
            allowed_reviewer_families=["openai", "anthropic"],
        )

    # Advisory mode refuses allowed_reviewer_families rather than silently ignoring it.
    with pytest.raises(ImportVerdictError, match="strict_release=True"):
        verify_recipe_verdict(
            recipe_dir,
            store,
            entry_relpath="recipe.nix",
            strict_release=False,
            allowed_reviewer_families=["openai"],
        )


def test_e7_cli_recipe_verify_allowed_reviewer_family(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, tr_path = _make_trust_root(tmp_path)
    recipe_dir, verdicts_path, _, tree = _make_clean_recipe(tmp_path)
    att_openai = tmp_path / "att-openai.json"
    _write_v2_ai_attestation(att_openai, tree=tree, reviewer="codex/gpt-6.3-astra")

    # Matching --allowed-reviewer-family passes in --strict-release.
    rc_ok = cli_main(
        [
            "recipe",
            "verify",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--entry",
            "recipe.nix",
            "--strict-release",
            "--base-trust-root",
            str(tr_path),
            "--ai-attestation",
            str(att_openai),
            "--expected-run-id",
            "gh-run-e7e8-001",
            "--allowed-reviewer-family",
            "openai",
            "--json",
        ]
    )
    assert rc_ok == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True

    # Mismatching --allowed-reviewer-family refuses with exit 1.
    rc_bad = cli_main(
        [
            "recipe",
            "verify",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--entry",
            "recipe.nix",
            "--strict-release",
            "--base-trust-root",
            str(tr_path),
            "--ai-attestation",
            str(att_openai),
            "--expected-run-id",
            "gh-run-e7e8-001",
            "--allowed-reviewer-family",
            "anthropic",
        ]
    )
    assert rc_bad == 1
    assert "allowed_reviewer_families" in capsys.readouterr().err

    # --allowed-reviewer-family without --strict-release is refused fail-closed.
    rc_nonstrict = cli_main(
        [
            "recipe",
            "verify",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--entry",
            "recipe.nix",
            "--trust-root",
            str(tr_path),
            "--allowed-reviewer-family",
            "openai",
        ]
    )
    assert rc_nonstrict == 1
    assert "--strict-release" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 2. E8: Hard refusal of caller --human-ack at release entry
# ---------------------------------------------------------------------------


def test_e8_human_ack_hard_refused_in_library_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, tr_path = _make_trust_root(tmp_path)
    recipe_dir, verdicts_path, store, _ = _make_clean_recipe(tmp_path)

    # Library entrypoints hard-refuse human_ack=True.
    with pytest.raises(ImportVerdictError, match="human_ack is permanently forbidden"):
        verify_recipe_verdict(recipe_dir, store, entry_relpath="recipe.nix", human_ack=True)

    with pytest.raises(ImportVerdictError, match="human_ack is permanently forbidden"):
        with verified_immutable_recipe_snapshot(
            recipe_dir, entry_relpath="recipe.nix", store=store, human_ack=True
        ):
            pass  # pragma: no cover

    with pytest.raises(ImportVerdictError, match="human_ack is permanently forbidden"):
        evaluate_verified_recipe_snapshot(
            recipe_dir,
            entry_relpath="recipe.nix",
            store=store,
            evaluator=lambda *_args: True,
            human_ack=True,
        )

    # Strict release refuses live_ai_reviewer returning human_ack=True, without_ai_mode, or non-record.
    def _spoof_ack(_scan: StaticScanResult) -> AIReviewRecord:
        return AIReviewRecord(
            status="accept",
            reviewer="codex/gpt-6.3-astra",
            summary="Spoofed ack.",
            without_ai_mode=None,
            human_ack=True,
        )

    def _spoof_without_ai(_scan: StaticScanResult) -> AIReviewRecord:
        return AIReviewRecord(
            status="accept",
            reviewer="codex/gpt-6.3-astra",
            summary="Spoofed without_ai.",
            without_ai_mode="require-human-ack",
            human_ack=False,
        )

    with pytest.raises(ImportVerdictError, match="human_ack"):
        verify_recipe_verdict(
            recipe_dir,
            store,
            entry_relpath="recipe.nix",
            strict_release=True,
            live_ai_reviewer=_spoof_ack,
            allowed_reviewer_families=["openai"],
        )
    with pytest.raises(ImportVerdictError, match="without_ai_mode"):
        verify_recipe_verdict(
            recipe_dir,
            store,
            entry_relpath="recipe.nix",
            strict_release=True,
            live_ai_reviewer=_spoof_without_ai,
            allowed_reviewer_families=["openai"],
        )
    with pytest.raises(ImportVerdictError, match="non-AIReviewRecord"):
        verify_recipe_verdict(
            recipe_dir,
            store,
            entry_relpath="recipe.nix",
            strict_release=True,
            live_ai_reviewer=lambda _scan: None,  # type: ignore[arg-type, return-value]
            allowed_reviewer_families=["openai"],
        )

    # CLI release entrypoints (`eval-nix` and `recipe verify`) explicitly refuse --human-ack.
    for argv in (
        [
            "eval-nix",
            str(recipe_dir / "recipe.nix"),
            "--recipe-dir",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--strict-release",
            "--base-trust-root",
            str(tr_path),
            "--human-ack",
        ],
        [
            "eval-nix",
            str(recipe_dir / "recipe.nix"),
            "--human-ack",
        ],
        [
            "recipe",
            "verify",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--strict-release",
            "--base-trust-root",
            str(tr_path),
            "--human-ack",
        ],
        [
            "recipe",
            "verify",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--human-ack",
        ],
    ):
        rc = cli_main(argv)
        assert rc == 1
        err = capsys.readouterr().err
        assert "--human-ack is permanently forbidden" in err


# ---------------------------------------------------------------------------
# 3. E8: Pre/post snapshot & source re-verification + strict evaluator is True
# ---------------------------------------------------------------------------


def test_e8_pre_and_post_snapshot_and_source_reverification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_root, _ = _make_trust_root(tmp_path)
    recipe_dir, _, store, tree = _make_clean_recipe(tmp_path)
    att_path = tmp_path / "att.json"
    _write_v2_ai_attestation(att_path, tree=tree, reviewer="codex/gpt-6.3-astra")
    live_cb = make_attested_ai_reviewer(
        att_path,
        trust_root=trust_root,
        expected_run_id="gh-run-e7e8-001",
        expected_entry_relpath="recipe.nix",
        enforce_entry_relpath=True,
        allowed_reviewer_families=["openai"],
        schemas=SCHEMAS,
    )

    # 3a. Strict mode forbids verify_source_unchanged=False.
    with pytest.raises(ImportVerdictError, match="verify_source_unchanged=False"):
        with verified_immutable_recipe_snapshot(
            recipe_dir,
            entry_relpath="recipe.nix",
            store=store,
            strict_release=True,
            live_ai_reviewer=live_cb,
            verify_source_unchanged=False,
        ):
            pass  # pragma: no cover

    # 3b. Happy path: pre + post snapshot and post source re-verification succeed.
    seen: list[Path] = []
    with verified_immutable_recipe_snapshot(
        recipe_dir,
        entry_relpath="recipe.nix",
        store=store,
        strict_release=True,
        live_ai_reviewer=live_cb,
        allowed_reviewer_families=["openai"],
    ) as (snap_root, snap_entry, chk):
        assert chk.accepted is True
        assert snap_entry.read_text(encoding="utf-8") == "{ services = {}; }\n"
        seen.append(snap_root)
    assert len(seen) == 1
    assert not seen[0].exists()

    # 3c. Post-yield snapshot tampering is detected and refused on exit.
    with pytest.raises(ImportVerdictError, match="post-evaluation immutable snapshot digest changed"):
        with verified_immutable_recipe_snapshot(
            recipe_dir,
            entry_relpath="recipe.nix",
            store=store,
            strict_release=True,
            live_ai_reviewer=live_cb,
            allowed_reviewer_families=["openai"],
        ) as (snap_root, snap_entry, _chk):
            os.chmod(snap_root, 0o700)
            os.chmod(snap_entry, 0o600)
            snap_entry.write_text('{ services = { tampered = {}; }; }\n', encoding="utf-8")

    # 3d. Post-yield source mutation during strict_release=True is detected and refused!
    orig_src = (recipe_dir / "recipe.nix").read_text(encoding="utf-8")
    try:
        with pytest.raises(ImportVerdictError, match="source recipe directory changed"):
            with verified_immutable_recipe_snapshot(
                recipe_dir,
                entry_relpath="recipe.nix",
                store=store,
                strict_release=True,
                live_ai_reviewer=live_cb,
                allowed_reviewer_families=["openai"],
            ):
                (recipe_dir / "recipe.nix").write_text('{ services = { race = {}; }; }\n', encoding="utf-8")
    finally:
        (recipe_dir / "recipe.nix").write_text(orig_src, encoding="utf-8")

    # 3e. Explicit verify_source_unchanged=True also detects source mutation in non-strict mode.
    try:
        with pytest.raises(ImportVerdictError, match="source recipe directory changed"):
            with verified_immutable_recipe_snapshot(
                recipe_dir,
                entry_relpath="recipe.nix",
                store=store,
                strict_release=False,
                verify_source_unchanged=True,
            ):
                (recipe_dir / "recipe.nix").write_text('{ services = { race2 = {}; }; }\n', encoding="utf-8")
    finally:
        (recipe_dir / "recipe.nix").write_text(orig_src, encoding="utf-8")

    # 3f. Pre-yield snapshot mismatch refuses BEFORE yielding (evaluator never runs).
    real_materialize = import_verdict._materialize_readonly_snapshot
    yielded = False

    def _corrupt_materialize(
        snap_root: Path,
        files_map: dict[str, tuple[bytes, int]],
        dirs_list: list[str],
    ) -> None:
        tampered = {k: (v[0] + b"# drift\n", v[1]) for k, v in files_map.items()}
        real_materialize(snap_root, tampered, dirs_list)

    monkeypatch.setattr(import_verdict, "_materialize_readonly_snapshot", _corrupt_materialize)
    with pytest.raises(ImportVerdictError, match="pre-evaluation immutable snapshot mismatch"):
        with verified_immutable_recipe_snapshot(
            recipe_dir,
            entry_relpath="recipe.nix",
            store=store,
            strict_release=True,
            live_ai_reviewer=live_cb,
            allowed_reviewer_families=["openai"],
        ):
            yielded = True  # pragma: no cover
    assert yielded is False


@pytest.mark.parametrize(
    "bad_return",
    [None, False, 0, 1, "INCONCLUSIVE", "true", [], {}, ["ok"]],
)
def test_e8_evaluate_verified_recipe_snapshot_requires_strict_true(
    tmp_path: Path, bad_return: Any
) -> None:
    trust_root, _ = _make_trust_root(tmp_path)
    recipe_dir, _, store, tree = _make_clean_recipe(tmp_path)
    att_path = tmp_path / "att.json"
    _write_v2_ai_attestation(att_path, tree=tree, reviewer="codex/gpt-6.3-astra")
    live_cb = make_attested_ai_reviewer(
        att_path,
        trust_root=trust_root,
        expected_run_id="gh-run-e7e8-001",
        expected_entry_relpath="recipe.nix",
        enforce_entry_relpath=True,
        allowed_reviewer_families=["openai"],
        schemas=SCHEMAS,
    )

    with pytest.raises(ImportVerdictError, match="INCONCLUSIVE never passes"):
        evaluate_verified_recipe_snapshot(
            recipe_dir,
            entry_relpath="recipe.nix",
            store=store,
            strict_release=True,
            live_ai_reviewer=live_cb,
            allowed_reviewer_families=["openai"],
            evaluator=lambda _root, _entry, _chk: bad_return,
        )


def test_e8_evaluate_verified_recipe_snapshot_passes_only_on_explicit_true(tmp_path: Path) -> None:
    trust_root, _ = _make_trust_root(tmp_path)
    recipe_dir, _, store, tree = _make_clean_recipe(tmp_path)
    att_path = tmp_path / "att.json"
    _write_v2_ai_attestation(att_path, tree=tree, reviewer="codex/gpt-6.3-astra")
    live_cb = make_attested_ai_reviewer(
        att_path,
        trust_root=trust_root,
        expected_run_id="gh-run-e7e8-001",
        expected_entry_relpath="recipe.nix",
        enforce_entry_relpath=True,
        allowed_reviewer_families=["openai"],
        schemas=SCHEMAS,
    )

    res = evaluate_verified_recipe_snapshot(
        recipe_dir,
        entry_relpath="recipe.nix",
        store=store,
        strict_release=True,
        live_ai_reviewer=live_cb,
        allowed_reviewer_families=["openai"],
        evaluator=lambda _root, entry, _chk: entry.is_file(),
    )
    assert res.accepted is True
    assert res.tree == tree

    with pytest.raises(ImportVerdictError, match="callable"):
        evaluate_verified_recipe_snapshot(
            recipe_dir,
            entry_relpath="recipe.nix",
            store=store,
            evaluator="not-callable",  # type: ignore[arg-type]
        )


def test_e7_m1_l3_strict_requires_allowlist_and_eval_nix_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """M1/L3: strict_release with live AI MUST require allowed_reviewer_families (library + CLI),
    and eval-nix enforces --allowed-reviewer-family in strict mode and refuses it in non-strict mode."""
    from tendcf import cli as tendcf_cli

    trust_root, tr_path = _make_trust_root(tmp_path)
    recipe_dir, verdicts_path, store, tree = _make_clean_recipe(tmp_path)
    att_path = tmp_path / "att-openai.json"
    _write_v2_ai_attestation(att_path, tree=tree, reviewer="codex/gpt-6.3-astra")

    # 1. Library M1: strict_release=True + live_ai_reviewer WITHOUT allowed_reviewer_families -> REFUSED
    live_unknown = lambda _scan: AIReviewRecord(  # noqa: E731
        status="accept",
        reviewer="totally-unknown",
        summary="unfiltered",
        without_ai_mode=None,
        human_ack=False,
    )
    with pytest.raises(ImportVerdictError, match="allowed_reviewer_families"):
        verify_recipe_verdict(
            recipe_dir,
            store,
            entry_relpath="recipe.nix",
            strict_release=True,
            live_ai_reviewer=live_unknown,
        )

    # 2. CLI M1: recipe verify --strict-release --ai-attestation WITHOUT --allowed-reviewer-family -> REFUSED
    rc_missing = cli_main(
        [
            "recipe",
            "verify",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--strict-release",
            "--base-trust-root",
            str(tr_path),
            "--ai-attestation",
            str(att_path),
            "--expected-run-id",
            "gh-run-e7e8-001",
        ]
    )
    assert rc_missing == 1
    assert "--allowed-reviewer-family" in capsys.readouterr().err

    # 3. CLI L3: eval-nix --allowed-reviewer-family WITHOUT --strict-release -> REFUSED
    rc_nonstrict = cli_main(
        [
            "eval-nix",
            str(recipe_dir / "recipe.nix"),
            "--recipe-dir",
            str(recipe_dir),
            "--verdicts",
            str(verdicts_path),
            "--base-trust-root",
            str(tr_path),
            "--allowed-reviewer-family",
            "openai",
        ]
    )
    assert rc_nonstrict == 1
    assert "--strict-release" in capsys.readouterr().err

    # 4. CLI L3: eval-nix --strict-release --ai-attestation with matching vs mismatched --allowed-reviewer-family
    (tmp_path / "recipe-entrypoints.json").write_bytes(rfc8785.dumps({"acme": "recipe.nix"}))
    site_lock = tmp_path / "site.lock"
    site_lock.write_bytes(
        rfc8785.dumps(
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
                    "acme": {
                        "type": "git",
                        "url": "https://github.com/example/acme.git",
                        "ref": "refs/heads/main",
                        "rev": "c" * 40,
                        "tree": tree,
                        "namespace": "acme",
                    },
                },
            }
        )
    )

    class _StubNix:
        def eval_nix_file(self, path: Path, *, recipe_dir: Path | None = None) -> dict[str, object]:
            return {"evaluated": path.name}

    monkeypatch.setattr(tendcf_cli, "load_plugin", lambda *a, **kw: _StubNix())
    capsys.readouterr()

    # Missing --allowed-reviewer-family -> REFUSED (M1)
    assert (
        cli_main(
            [
                "eval-nix",
                str(recipe_dir / "recipe.nix"),
                "--recipe-dir",
                str(recipe_dir),
                "--strict-release",
                "--verdicts",
                str(verdicts_path),
                "--base-trust-root",
                str(tr_path),
                "--site-lock",
                str(site_lock),
                "--ai-attestation",
                str(att_path),
                "--expected-run-id",
                "gh-run-e7e8-001",
            ]
        )
        == 1
    )
    assert "--allowed-reviewer-family" in capsys.readouterr().err

    # Mismatched --allowed-reviewer-family anthropic -> REFUSED
    assert (
        cli_main(
            [
                "eval-nix",
                str(recipe_dir / "recipe.nix"),
                "--recipe-dir",
                str(recipe_dir),
                "--strict-release",
                "--verdicts",
                str(verdicts_path),
                "--base-trust-root",
                str(tr_path),
                "--site-lock",
                str(site_lock),
                "--ai-attestation",
                str(att_path),
                "--expected-run-id",
                "gh-run-e7e8-001",
                "--allowed-reviewer-family",
                "anthropic",
            ]
        )
        == 1
    )
    assert "allowed_reviewer_families" in capsys.readouterr().err

    # Matching --allowed-reviewer-family openai -> ACCEPTED
    rc_eval_ok = cli_main(
        [
            "eval-nix",
            str(recipe_dir / "recipe.nix"),
            "--recipe-dir",
            str(recipe_dir),
            "--strict-release",
            "--verdicts",
            str(verdicts_path),
            "--base-trust-root",
            str(tr_path),
            "--site-lock",
            str(site_lock),
            "--ai-attestation",
            str(att_path),
            "--expected-run-id",
            "gh-run-e7e8-001",
            "--allowed-reviewer-family",
            "openai",
        ]
    )
    out_eval = capsys.readouterr()
    assert rc_eval_ok == 0, out_eval.err
    assert json.loads(out_eval.out) == {"evaluated": "recipe.nix"}
