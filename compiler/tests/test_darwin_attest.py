"""Tests for Stage 10 nix-darwin Slice 4 isolated builder attestation and receipt verifier.

All Ed25519 signing seeds and synthetic digests are generated ephemerally at runtime
(zero static high-entropy key strings in this public repository).
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import darwin_attest as da
from tendcf import darwin_target as dt
from tendcf.ed25519_verify import ED25519_L

REPO_ROOT = Path(__file__).resolve().parents[2]
FLAKE_DATA = Path(__file__).resolve().parent / "data" / "darwin_target" / "flake"
DARWIN_REV = "3e25052b70811deed83a9ac706827c04d653c9d0"
STORE_PATH = "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system-26.11.20261001.3e25052"
PRIOR_STORE_PATH = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-darwin-system-26.11.20260930.0000001"

# Repo's test-only RFC 8032 Ed25519 signer (never shipped in production compiler modules).
sys.path.insert(0, str(REPO_ROOT / "tests" / "approval"))
import _ed25519_test_signer as test_signer  # noqa: E402


def _sha256_label(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _ephemeral_builder_identity() -> tuple[bytes, str]:
    seed = os.urandom(32)
    pub_id = "ed25519:" + test_signer.public_key_from_seed(seed).hex()
    return seed, pub_id


def _sign_attestation(doc: dict[str, Any], seed: bytes) -> dict[str, Any]:
    unsigned = {k: copy.deepcopy(v) for k, v in doc.items() if k != "signature"}
    payload = da.attestation_signing_payload(unsigned)
    sig_hex = test_signer.sign(seed, payload).hex()
    signed = dict(unsigned)
    signed["signature"] = "ed25519-sig:" + sig_hex
    return signed


def _now() -> datetime.datetime:
    return datetime.datetime(2026, 12, 18, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _sample_attestation_unsigned(
    pub_id: str,
    *,
    builder_id: str = "darwin-builder-1",
    host_id: str = "tendcf-darwin-spike",
    system_arch: str = "aarch64-darwin",
    config_attr: str = "tendcf-darwin-spike",
    flake_tree_sha256: str | None = None,
    flake_lock_sha256: str | None = None,
    evaluation_sha256: str | None = None,
    store_path: str = STORE_PATH,
    closure_nar_sha256: str | None = None,
    closure_path_count: int = 1482,
    unattested_casks: list[str] | None = None,
    issued_utc: str = "2026-12-18T11:30:00Z",
    expires_utc: str = "2026-12-19T11:30:00Z",
    cf_execd_enabled: bool = False,
    root_reevaluation_allowed: bool = False,
) -> dict[str, Any]:
    return {
        "attestation_kind": da.ATTESTATION_KIND,
        "attestation_version": da.ATTESTATION_VERSION,
        "sig_alg": "ed25519",
        "builder_id": builder_id,
        "builder_key_id": pub_id,
        "issued_utc": issued_utc,
        "expires_utc": expires_utc,
        "host_id": host_id,
        "system_arch": system_arch,
        "darwin_configuration_attr": config_attr,
        "flake_tree_sha256": flake_tree_sha256 or _sha256_label("flake-tree-v1"),
        "flake_lock_sha256": flake_lock_sha256 or _sha256_label("flake-lock-v1"),
        "evaluation_sha256": evaluation_sha256 or _sha256_label("evaluation-summary-v1"),
        "darwin_system_store_path": store_path,
        "closure_nar_sha256": closure_nar_sha256 or _sha256_label("closure-nar-v1"),
        "closure_path_count": closure_path_count,
        "cf_execd_enabled": cf_execd_enabled,
        "root_reevaluation_allowed": root_reevaluation_allowed,
        "homebrew_boundary": {
            "casks_excluded_from_closure": True,
            "unattested_casks": list(unattested_casks) if unattested_casks is not None else ["rectangle"],
        },
    }


def _expected_from_doc(doc: dict[str, Any]) -> da.ExpectedBinding:
    return da.ExpectedBinding(
        host_id=doc["host_id"],
        system_arch=doc["system_arch"],
        darwin_configuration_attr=doc["darwin_configuration_attr"],
        flake_tree_sha256=doc["flake_tree_sha256"],
        flake_lock_sha256=doc["flake_lock_sha256"],
        evaluation_sha256=doc["evaluation_sha256"],
        darwin_system_store_path=doc["darwin_system_store_path"],
        closure_nar_sha256=doc["closure_nar_sha256"],
        unattested_casks=tuple(doc["homebrew_boundary"]["unattested_casks"]),
    )


def _build_real_slice2_plan(tmp_path: Path, *, hash_len: int = 64, casks: list[str] | None = None) -> dict[str, Any]:
    flake_dir = tmp_path / f"flake-{hash_len}"
    flake_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(FLAKE_DATA / "flake.nix", flake_dir / "flake.nix")
    shutil.copy(FLAKE_DATA / "flake.lock", flake_dir / "flake.lock")

    source = dt.hash_flake_tree(flake_dir, hash_len=hash_len)
    assert source.flake_lock is not None
    lock_sha = dt.sha256_hex(source.flake_lock)

    target_doc = {
        "target_format": 1,
        "target_id": "tendcf-darwin-spike",
        "system": "aarch64-darwin",
        "darwin_configuration": "tendcf-darwin-spike",
        "flake": {"source_tree": source.tree_id, "lock_sha256": lock_sha},
    }
    cask_entries = [{"name": c} for c in (casks if casks is not None else ["rectangle"])]
    eval_doc = {
        "evaluation_format": 1,
        "evaluator": {"nix_version": "2.35.6", "nix_darwin_rev": DARWIN_REV},
        "selected": {"darwin_configuration": "tendcf-darwin-spike", "host_platform": "aarch64-darwin"},
        "flake": {"source_tree": source.tree_id, "lock_sha256": lock_sha},
        "mode": {"pure_eval": True, "lock_update": False},
        "system_closure": {"store_path": STORE_PATH},
        "homebrew_on_activation": {"auto_update": False, "upgrade": False, "cleanup": "none"},
        "families": {
            "system.defaults": [{"path": ["dock", "autohide"], "value": True}],
            "system.keyboard": [{"path": ["enableKeyMapping"], "value": True}],
            "launchd.agents": [
                {
                    "scope": "system-agent",
                    "attr": "nixos-drift-probe",
                    "label": "org.nixos.spike.drift-probe",
                    "program_arguments": ["/usr/bin/true"],
                    "run_at_load": False,
                }
            ],
            "homebrew.casks": cask_entries,
        },
    }
    sel = dt.Selection("tendcf-darwin-spike", "aarch64-darwin", "tendcf-darwin-spike")
    writers = [
        ("prefix", "org.nixos.", "nix-darwin"),
        ("label", "org.tendcf.execd", "tendcf-install"),
    ]
    plan = dt.build_plan(
        selection=sel,
        target_bytes=json.dumps(target_doc).encode("utf-8"),
        flake_dir=flake_dir,
        evaluation_bytes=json.dumps(eval_doc).encode("utf-8"),
        launchd_writers=writers,
    )
    assert plan["status"] == "preview", plan["diagnostics"]
    assert plan["launchd_ownership"] == "checked"
    return plan


def _sample_receipt(
    verified: da.VerifiedAttestation,
    *,
    status: str = "activated",
    build_succeeded: bool = True,
    profile_generation_id: int | None = 4,
    previous_generation_id: int = 3,
    repeat_activation: bool = False,
    activated_store_path: str | None = STORE_PATH,
    observed_closure_nar_sha256: str | None = None,
    managed_state_verdict: str = "clean",
    cf_execd_enabled: bool = False,
    root_reevaluation_performed: bool = False,
    homebrew_casks_attested: bool = False,
    recorded_utc: str = "2026-12-18T11:45:00Z",
    rollback: dict[str, Any] | None = None,
    interruption_stage: str | None = None,
    refusal_reason: str | None = None,
) -> dict[str, Any]:
    att = verified.attestation
    doc: dict[str, Any] = {
        "receipt_kind": da.RECEIPT_KIND,
        "receipt_version": da.RECEIPT_VERSION,
        "status": status,
        "host_id": att.host_id,
        "system_arch": att.system_arch,
        "darwin_configuration_attr": att.darwin_configuration_attr,
        "attestation_sha256": verified.attestation_sha256,
        "recorded_utc": recorded_utc,
        "build_succeeded": build_succeeded,
        "cf_execd_enabled": cf_execd_enabled,
        "root_reevaluation_performed": root_reevaluation_performed,
        "profile_generation_id": profile_generation_id,
        "previous_generation_id": previous_generation_id,
        "repeat_activation": repeat_activation,
        "activated_store_path": activated_store_path,
        "observed_closure_nar_sha256": (
            observed_closure_nar_sha256
            if observed_closure_nar_sha256 is not None
            else (att.closure_nar_sha256 if status != "refused" else None)
        ),
        "managed_state_verdict": managed_state_verdict,
        "homebrew_casks_attested": homebrew_casks_attested,
    }
    if rollback is not None:
        doc["rollback"] = rollback
    if interruption_stage is not None:
        doc["interruption_stage"] = interruption_stage
    if refusal_reason is not None:
        doc["refusal_reason"] = refusal_reason
    return doc


# --------------------------------------------------------------------------- #
# Positive verification tests


class TestValidAttestation:
    def test_valid_attestation_with_explicit_binding_arm64_and_x86_64(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        for arch in ("aarch64-darwin", "x86_64-darwin"):
            unsigned = _sample_attestation_unsigned(
                pub_id,
                system_arch=arch,
                unattested_casks=["karabiner-elements", "rectangle"],
            )
            signed_bytes = rfc8785.dumps(_sign_attestation(unsigned, seed))
            verified = da.verify_builder_attestation(
                signed_bytes,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(unsigned),
            )
            assert verified.attestation.system_arch == arch
            assert verified.attestation.cf_execd_enabled is False
            assert verified.attestation.root_reevaluation_allowed is False
            assert verified.attestation.homebrew_boundary.casks_excluded_from_closure is True
            assert verified.attestation.homebrew_boundary.unattested_casks == ("karabiner-elements", "rectangle")
            assert len(verified.attestation_sha256) == 64

    def test_valid_attestation_binds_real_slice2_darwin_target_plan(self, tmp_path: Path) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        plan = _build_real_slice2_plan(tmp_path, hash_len=64, casks=["karabiner-elements", "rectangle"])
        binding = plan["binding"]
        nar_digest = _sha256_label("built-closure-nar")
        unsigned = _sample_attestation_unsigned(
            pub_id,
            host_id=binding["target_id"],
            system_arch=binding["system"],
            config_attr=binding["darwin_configuration"],
            flake_tree_sha256=binding["flake_source_tree"],
            flake_lock_sha256=binding["flake_lock_sha256"],
            evaluation_sha256=binding["evaluation_sha256"],
            store_path=binding["system_closure"],
            closure_nar_sha256=nar_digest,
            unattested_casks=["karabiner-elements", "rectangle"],
        )
        signed = _sign_attestation(unsigned, seed)
        verified = da.verify_builder_attestation(
            rfc8785.dumps(signed),
            trusted_builder_keys={"darwin-builder-1": [pub_id]},
            now_utc="2026-12-18T12:00:00Z",
            expected_plan=plan,
            expected_closure_nar_sha256=nar_digest,
        )
        assert verified.plan_binding_sha256 == binding["binding_sha256"]
        assert verified.attestation.darwin_system_store_path == STORE_PATH

    def test_builder_key_rotation_accepts_secondary_enrolled_key(self) -> None:
        _, primary_pub = _ephemeral_builder_identity()
        secondary_seed, secondary_pub = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(secondary_pub, unattested_casks=[])
        signed = _sign_attestation(unsigned, secondary_seed)
        verified = da.verify_builder_attestation(
            signed,
            trusted_builder_keys={"darwin-builder-1": [primary_pub, secondary_pub]},
            now_utc=_now(),
            expected_binding=_expected_from_doc(unsigned),
        )
        assert verified.attestation.builder_key_id == secondary_pub

    def test_store_path_without_label_suffix_is_valid(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        bare_store = "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system"
        unsigned = _sample_attestation_unsigned(pub_id, store_path=bare_store)
        signed = _sign_attestation(unsigned, seed)
        verified = da.verify_builder_attestation(
            signed,
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc=_now(),
            expected_binding=_expected_from_doc(unsigned),
        )
        assert verified.attestation.darwin_system_store_path == bare_store


# --------------------------------------------------------------------------- #
# Adversarial negative tests on attestation verification


class TestAdversarialAttestationRefusals:
    def test_wrong_host_wrong_arch_wrong_config_attr_refused(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)
        base = _expected_from_doc(unsigned)

        with pytest.raises(da.DarwinAttestationError) as exc_host:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=da.ExpectedBinding(**{**base.__dict__, "host_id": "other-mac"}),
            )
        assert exc_host.value.code == "wrong-host-id"

        with pytest.raises(da.DarwinAttestationError) as exc_arch:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=da.ExpectedBinding(**{**base.__dict__, "system_arch": "x86_64-darwin"}),
            )
        assert exc_arch.value.code == "wrong-system-arch"

        with pytest.raises(da.DarwinAttestationError) as exc_cfg:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=da.ExpectedBinding(**{**base.__dict__, "darwin_configuration_attr": "other-cfg"}),
            )
        assert exc_cfg.value.code == "wrong-configuration-attr"

    def test_moved_flake_lock_and_moved_flake_tree_refused(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)
        base = _expected_from_doc(unsigned)

        with pytest.raises(da.DarwinAttestationError) as exc_lock:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=da.ExpectedBinding(
                    **{**base.__dict__, "flake_lock_sha256": _sha256_label("moved-lock")}
                ),
            )
        assert exc_lock.value.code == "flake-lock-mismatch"

        with pytest.raises(da.DarwinAttestationError) as exc_tree:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=da.ExpectedBinding(
                    **{**base.__dict__, "flake_tree_sha256": _sha256_label("moved-tree")}
                ),
            )
        assert exc_tree.value.code == "flake-tree-mismatch"

    def test_legacy_sha1_slice2_plan_and_refused_plan_rejected(self, tmp_path: Path) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        plan_sha1 = _build_real_slice2_plan(tmp_path, hash_len=40)
        unsigned = _sample_attestation_unsigned(pub_id, flake_lock_sha256=plan_sha1["binding"]["flake_lock_sha256"])
        signed = _sign_attestation(unsigned, seed)

        with pytest.raises(da.DarwinAttestationError) as exc:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_plan=plan_sha1,
            )
        assert exc.value.code == "plan-tree-not-sha256"

        refused_plan = dict(plan_sha1, status="refused", binding=None)
        with pytest.raises(da.DarwinAttestationError) as exc2:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_plan=refused_plan,
            )
        assert exc2.value.code == "plan-refused"

    @pytest.mark.parametrize(
        "bad_path",
        [
            "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system-a..b",
            "/nix/store/../../../etc/passwd",
            "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system-ok/bin/sh",
            "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system-ok ",
            "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system-ok\n",
            # Contains forbidden Nix base32 letter 'e'
            "/nix/store/e6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-darwin-system-ok",
            # Not a darwin-system derivation
            "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-bash-5.2",
        ],
    )
    def test_malformed_store_path_rejected(self, bad_path: str) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id, store_path=bad_path)
        signed = _sign_attestation(unsigned, seed)
        with pytest.raises(da.DarwinAttestationError) as exc:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=da.ExpectedBinding(
                    host_id=unsigned["host_id"],
                    system_arch=unsigned["system_arch"],
                    darwin_configuration_attr=unsigned["darwin_configuration_attr"],
                    flake_tree_sha256=unsigned["flake_tree_sha256"],
                    flake_lock_sha256=unsigned["flake_lock_sha256"],
                ),
            )
        assert exc.value.code in ("store-path-invalid", "json-control-char")

    def test_tampered_store_path_and_nar_digest_rejected(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)
        base = _expected_from_doc(unsigned)

        # Post-signing tamper invalidates signature.
        tampered = copy.deepcopy(signed)
        tampered["closure_nar_sha256"] = _sha256_label("tampered-nar")
        with pytest.raises(da.DarwinAttestationError) as exc_sig:
            da.verify_builder_attestation(
                tampered,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_sig.value.code == "signature-invalid"

        # Validly signed with different store path or NAR fails binding check.
        with pytest.raises(da.DarwinAttestationError) as exc_store:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=da.ExpectedBinding(**{**base.__dict__, "darwin_system_store_path": PRIOR_STORE_PATH}),
            )
        assert exc_store.value.code == "store-path-mismatch"

        with pytest.raises(da.DarwinAttestationError) as exc_nar:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
                expected_closure_nar_sha256=_sha256_label("different-measured-nar"),
            )
        assert exc_nar.value.code == "closure-nar-mismatch"

    def test_forged_malleable_unknown_key_and_cross_domain_signatures_rejected(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        rogue_seed, rogue_pub = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)
        base = _expected_from_doc(unsigned)

        # 1. Forged signature (flipped bit).
        sig_bytes = bytearray.fromhex(signed["signature"][len("ed25519-sig:") :])
        sig_bytes[0] ^= 0x01
        forged = dict(signed, signature="ed25519-sig:" + bytes(sig_bytes).hex())
        with pytest.raises(da.DarwinAttestationError) as exc_forged:
            da.verify_builder_attestation(
                forged,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_forged.value.code == "signature-invalid"

        # 2. Malleable Ed25519 scalar S' = S + L (strict RFC 8032 requires 0 <= S < L).
        orig_sig = bytes.fromhex(signed["signature"][len("ed25519-sig:") :])
        s_val = int.from_bytes(orig_sig[32:], "little")
        malleable_s = s_val + ED25519_L
        assert malleable_s < (1 << 256)
        malleable_sig = orig_sig[:32] + malleable_s.to_bytes(32, "little")
        malleable = dict(signed, signature="ed25519-sig:" + malleable_sig.hex())
        with pytest.raises(da.DarwinAttestationError) as exc_mal:
            da.verify_builder_attestation(
                malleable,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_mal.value.code == "signature-invalid"

        # 3. Unknown / unenrolled builder key.
        rogue_unsigned = _sample_attestation_unsigned(rogue_pub)
        rogue_signed = _sign_attestation(rogue_unsigned, rogue_seed)
        with pytest.raises(da.DarwinAttestationError) as exc_unknown:
            da.verify_builder_attestation(
                rogue_signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(rogue_unsigned),
            )
        assert exc_unknown.value.code == "key-not-trusted"

        # 4. Cross-builder key confusion: enrolled key for builder-2 cannot sign as builder-1.
        with pytest.raises(da.DarwinAttestationError) as exc_xbuilder:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-2": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_xbuilder.value.code == "key-not-trusted"

        # 5. Cross-domain signature: raw JCS signed without domain prefix must fail.
        raw_jcs_sig = test_signer.sign(seed, rfc8785.dumps(unsigned)).hex()
        no_prefix = dict(unsigned, signature="ed25519-sig:" + raw_jcs_sig)
        with pytest.raises(da.DarwinAttestationError) as exc_dom1:
            da.verify_builder_attestation(
                no_prefix,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_dom1.value.code == "signature-invalid"

        # 6. Cross-domain payload kind.
        wrong_kind = dict(unsigned, attestation_kind="gate5-ceremony-marker")
        wrong_kind_signed = _sign_attestation(wrong_kind, seed)
        with pytest.raises(da.DarwinAttestationError) as exc_dom2:
            da.verify_builder_attestation(
                wrong_kind_signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_dom2.value.code == "cross-domain-payload"

        # 7. Small-order torsion public key (identity point encoding 0x01 || 0x00*31) rejected in keyring.
        small_order_pub = "ed25519:" + (b"\x01" + b"\x00" * 31).hex()
        with pytest.raises(da.DarwinAttestationError) as exc_torsion:
            da.verify_builder_attestation(
                signed,
                trusted_builder_keys={"darwin-builder-1": small_order_pub},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_torsion.value.code == "keyring-malformed"

    def test_expired_future_skewed_and_excessive_ttl_attestations_rejected(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()

        # Expired (now == expires_utc is already expired).
        exp_doc = _sample_attestation_unsigned(
            pub_id, issued_utc="2026-12-18T10:00:00Z", expires_utc="2026-12-18T12:00:00Z"
        )
        with pytest.raises(da.DarwinAttestationError) as exc_exp:
            da.verify_builder_attestation(
                _sign_attestation(exp_doc, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(exp_doc),
            )
        assert exc_exp.value.code == "attestation-expired"

        # Future-skewed (> 60s ahead of now_utc).
        fut_doc = _sample_attestation_unsigned(
            pub_id, issued_utc="2026-12-18T12:05:00Z", expires_utc="2026-12-19T12:05:00Z"
        )
        with pytest.raises(da.DarwinAttestationError) as exc_fut:
            da.verify_builder_attestation(
                _sign_attestation(fut_doc, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(fut_doc),
            )
        assert exc_fut.value.code == "attestation-future-issued"

        # Excessive TTL (> 7 days).
        long_doc = _sample_attestation_unsigned(
            pub_id, issued_utc="2026-12-18T11:30:00Z", expires_utc="2027-01-18T11:30:00Z"
        )
        with pytest.raises(da.DarwinAttestationError) as exc_ttl:
            da.verify_builder_attestation(
                _sign_attestation(long_doc, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(long_doc),
            )
        assert exc_ttl.value.code == "attestation-ttl-exceeded"

        # Invalid calendar timestamp.
        bad_ts = _sample_attestation_unsigned(pub_id, issued_utc="2026-02-30T11:30:00Z")
        with pytest.raises(da.DarwinAttestationError) as exc_ts:
            da.verify_builder_attestation(
                _sign_attestation(bad_ts, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(bad_ts),
            )
        assert exc_ts.value.code == "timestamp-invalid"

    def test_strict_json_duplicate_keys_nan_unknown_fields_and_float_ints_rejected(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)
        base = _expected_from_doc(unsigned)

        # Duplicate JSON key in raw bytes.
        raw_dup = (
            '{"host_id":"a","host_id":"b",'
            + json.dumps(signed)[1:]
        ).encode("utf-8")
        with pytest.raises(da.DarwinAttestationError) as exc_dup:
            da.verify_builder_attestation(
                raw_dup,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_dup.value.code == "json-duplicate-key"

        # NaN constant in raw JSON.
        raw_nan = json.dumps(signed).replace("1482", "NaN").encode("utf-8")
        with pytest.raises(da.DarwinAttestationError) as exc_nan:
            da.verify_builder_attestation(
                raw_nan,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_nan.value.code == "json-malformed"

        # Unknown top-level field.
        extra_field = dict(unsigned, sneaky="value")
        with pytest.raises(da.DarwinAttestationError) as exc_extra:
            da.verify_builder_attestation(
                _sign_attestation(extra_field, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_extra.value.code == "attestation-malformed"

        # Float where int required (closure_path_count = 1482.0).
        float_count = dict(unsigned, closure_path_count=1482.0)
        with pytest.raises(da.DarwinAttestationError) as exc_float:
            da.verify_builder_attestation(
                _sign_attestation(float_count, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_float.value.code == "field-type-error"

        # Bool where int required (attestation_version = True).
        bool_ver = dict(unsigned, attestation_version=True)
        with pytest.raises(da.DarwinAttestationError) as exc_bool:
            da.verify_builder_attestation(
                _sign_attestation(bool_ver, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
            )
        assert exc_bool.value.code == "field-type-error"

    def test_homebrew_cask_elevation_and_plan_mismatch_refused(self, tmp_path: Path) -> None:
        seed, pub_id = _ephemeral_builder_identity()

        # 1. casks_excluded_from_closure = False
        elev1 = _sample_attestation_unsigned(pub_id)
        elev1["homebrew_boundary"]["casks_excluded_from_closure"] = False
        with pytest.raises(da.DarwinAttestationError) as exc1:
            da.verify_builder_attestation(
                _sign_attestation(elev1, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(elev1),
            )
        assert exc1.value.code == "homebrew-cask-elevation-refused"

        # 2. Extra attested_casks field in homebrew_boundary
        elev2 = _sample_attestation_unsigned(pub_id)
        elev2["homebrew_boundary"]["attested_casks"] = ["rectangle"]
        with pytest.raises(da.DarwinAttestationError) as exc2:
            da.verify_builder_attestation(
                _sign_attestation(elev2, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(elev2),
            )
        assert exc2.value.code == "homebrew-cask-elevation-refused"

        # 3. Attestation omits a cask declared in Slice 2 plan
        plan = _build_real_slice2_plan(tmp_path, hash_len=64, casks=["karabiner-elements", "rectangle"])
        binding = plan["binding"]
        omitted = _sample_attestation_unsigned(
            pub_id,
            flake_tree_sha256=binding["flake_source_tree"],
            flake_lock_sha256=binding["flake_lock_sha256"],
            evaluation_sha256=binding["evaluation_sha256"],
            unattested_casks=["rectangle"],
        )
        with pytest.raises(da.DarwinAttestationError) as exc3:
            da.verify_builder_attestation(
                _sign_attestation(omitted, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_plan=plan,
            )
        assert exc3.value.code == "homebrew-boundary-mismatch"

    def test_cf_execd_and_root_reevaluation_refused_in_attestation_and_runtime(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        clean_doc = _sample_attestation_unsigned(pub_id)
        clean_signed = _sign_attestation(clean_doc, seed)
        base = _expected_from_doc(clean_doc)

        # Runtime cf_execd_enabled=True
        with pytest.raises(da.DarwinAttestationError) as exc_rt_cf:
            da.verify_builder_attestation(
                clean_signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
                cf_execd_enabled=True,
            )
        assert exc_rt_cf.value.code == "cf-execd-violation"

        # Runtime root_reevaluation=True
        with pytest.raises(da.DarwinAttestationError) as exc_rt_root:
            da.verify_builder_attestation(
                clean_signed,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=base,
                root_reevaluation=True,
            )
        assert exc_rt_root.value.code == "root-reevaluation-violation"

        # Signed attestation with cf_execd_enabled=True
        bad_cf = _sample_attestation_unsigned(pub_id, cf_execd_enabled=True)
        with pytest.raises(da.DarwinAttestationError) as exc_doc_cf:
            da.verify_builder_attestation(
                _sign_attestation(bad_cf, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(bad_cf),
            )
        assert exc_doc_cf.value.code == "cf-execd-violation"

        # Signed attestation with root_reevaluation_allowed=True
        bad_root = _sample_attestation_unsigned(pub_id, root_reevaluation_allowed=True)
        with pytest.raises(da.DarwinAttestationError) as exc_doc_root:
            da.verify_builder_attestation(
                _sign_attestation(bad_root, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(bad_root),
            )
        assert exc_doc_root.value.code == "root-reevaluation-violation"


# --------------------------------------------------------------------------- #
# Post-activation receipt state machine tests


class TestActivationReceiptEvaluation:
    def _verified_fixture(self) -> da.VerifiedAttestation:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)
        return da.verify_builder_attestation(
            signed,
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc=_now(),
            expected_binding=_expected_from_doc(unsigned),
        )

    def test_valid_fresh_activation_certifies_success(self) -> None:
        verified = self._verified_fixture()
        receipt = _sample_receipt(verified, profile_generation_id=4, previous_generation_id=3)
        res = da.evaluate_activation_receipt(
            receipt,
            verified_attestation=verified,
            expected_generation_id=4,
            min_generation_id=4,
            now_utc=_now(),
        )
        assert res.status == "activated"
        assert res.certified_success is True
        assert res.rollback_verified is False
        assert res.requires_recovery is False
        assert res.diagnostics == ()

    def test_repeat_activation_idempotency_and_closure_change_guard(self) -> None:
        verified = self._verified_fixture()
        # Same generation & same store path -> certified idempotent repeat.
        repeat_ok = _sample_receipt(
            verified,
            profile_generation_id=4,
            previous_generation_id=4,
            repeat_activation=True,
        )
        res_ok = da.evaluate_activation_receipt(
            repeat_ok,
            verified_attestation=verified,
            min_generation_id=4,
            expected_previous_store_path=STORE_PATH,
            now_utc=_now(),
        )
        assert res_ok.status == "activated"
        assert res_ok.certified_success is True
        assert res_ok.repeat_activation is True

        # Disguising a closure change as repeat_activation=True must be refused.
        res_bad = da.evaluate_activation_receipt(
            repeat_ok,
            verified_attestation=verified,
            expected_previous_store_path=PRIOR_STORE_PATH,
            now_utc=_now(),
        )
        assert res_bad.status == "refused"
        assert res_bad.certified_success is False
        assert any(d.code == "repeat-activation-closure-changed" for d in res_bad.diagnostics)

        # Fresh activation (repeat_activation=False) with non-advancing generation is refused as stale.
        stale_fresh = _sample_receipt(
            verified,
            profile_generation_id=3,
            previous_generation_id=3,
            repeat_activation=False,
        )
        res_stale = da.evaluate_activation_receipt(stale_fresh, verified_attestation=verified, now_utc=_now())
        assert res_stale.status == "refused"
        assert res_stale.certified_success is False
        assert any(d.code == "stale-generation" for d in res_stale.diagnostics)

    def test_failed_build_drifted_state_and_mismatched_closure_never_certify_success(self) -> None:
        verified = self._verified_fixture()

        # Failed build
        failed_build = _sample_receipt(verified, build_succeeded=False)
        res_fb = da.evaluate_activation_receipt(failed_build, verified_attestation=verified, now_utc=_now())
        assert res_fb.status == "refused"
        assert res_fb.certified_success is False
        assert any(d.code == "build-failed" for d in res_fb.diagnostics)

        # Drifted managed state (e.g. LaunchAgent unregistered upstream nix-darwin#1926)
        drifted = _sample_receipt(verified, managed_state_verdict="drifted")
        res_dr = da.evaluate_activation_receipt(drifted, verified_attestation=verified, now_utc=_now())
        assert res_dr.status == "refused"
        assert res_dr.certified_success is False
        assert res_dr.profile_ahead_of_live_state is True
        assert any(d.code == "managed-state-not-clean" for d in res_dr.diagnostics)

        # Unverified managed state
        unver = _sample_receipt(verified, managed_state_verdict="unverified")
        res_unv = da.evaluate_activation_receipt(unver, verified_attestation=verified, now_utc=_now())
        assert res_unv.status == "refused"
        assert res_unv.certified_success is False

        # Mismatched store path and NAR digest
        bad_closure = _sample_receipt(
            verified,
            activated_store_path=PRIOR_STORE_PATH,
            observed_closure_nar_sha256=_sha256_label("wrong-nar"),
        )
        res_bc = da.evaluate_activation_receipt(bad_closure, verified_attestation=verified, now_utc=_now())
        assert res_bc.status == "refused"
        assert res_bc.certified_success is False
        codes = {d.code for d in res_bc.diagnostics}
        assert {"store-path-mismatch", "closure-nar-mismatch"} <= codes

        # Policy violations in receipt
        bad_policy = _sample_receipt(
            verified,
            cf_execd_enabled=True,
            root_reevaluation_performed=True,
            homebrew_casks_attested=True,
        )
        res_bp = da.evaluate_activation_receipt(bad_policy, verified_attestation=verified, now_utc=_now())
        assert res_bp.status == "refused"
        assert res_bp.certified_success is False
        pcodes = {d.code for d in res_bp.diagnostics}
        assert {
            "cf-execd-violation",
            "root-reevaluation-violation",
            "homebrew-cask-elevation-refused",
        } <= pcodes

    def test_interrupted_activation_refuses_success_and_flags_profile_ahead(self) -> None:
        verified = self._verified_fixture()
        interrupted = _sample_receipt(
            verified,
            status="interrupted",
            profile_generation_id=4,
            previous_generation_id=3,
            managed_state_verdict="drifted",
            interruption_stage="profile-updated-pre-activation",
        )
        res = da.evaluate_activation_receipt(interrupted, verified_attestation=verified, now_utc=_now())
        assert res.status == "interrupted"
        assert res.certified_success is False
        assert res.rollback_verified is False
        assert res.requires_recovery is True
        assert res.profile_ahead_of_live_state is True
        assert res.interruption_stage == "profile-updated-pre-activation"

    def test_explicit_rollback_verified_and_unverified_cases(self) -> None:
        verified = self._verified_fixture()
        prior_nar = _sha256_label("prior-closure-nar")
        rb_ok = _sample_receipt(
            verified,
            status="rolled_back",
            profile_generation_id=3,
            previous_generation_id=4,
            activated_store_path=PRIOR_STORE_PATH,
            observed_closure_nar_sha256=prior_nar,
            managed_state_verdict="clean",
            rollback={
                "target_generation_id": 3,
                "failed_generation_id": 4,
                "target_store_path": PRIOR_STORE_PATH,
                "target_closure_nar_sha256": prior_nar,
                "residual_notes": ["homebrew cleanup='none' retains installed casks"],
            },
        )
        res_ok = da.evaluate_activation_receipt(
            rb_ok,
            verified_attestation=verified,
            expected_rollback_store_path=PRIOR_STORE_PATH,
            expected_rollback_closure_nar_sha256=prior_nar,
            now_utc=_now(),
        )
        assert res_ok.status == "rolled_back"
        assert res_ok.certified_success is False
        assert res_ok.rollback_verified is True
        assert res_ok.requires_recovery is False
        assert res_ok.rollback is not None
        assert res_ok.rollback.residual_notes == ("homebrew cleanup='none' retains installed casks",)

        # Unverified rollback (post-rollback managed state is still drifted) -> refused!
        rb_drifted = copy.deepcopy(rb_ok)
        rb_drifted["managed_state_verdict"] = "drifted"
        res_dr = da.evaluate_activation_receipt(rb_drifted, verified_attestation=verified, now_utc=_now())
        assert res_dr.status == "refused"
        assert res_dr.rollback_verified is False
        assert res_dr.requires_recovery is True
        assert any(d.code == "rollback-unverified" for d in res_dr.diagnostics)

        # Rollback that did not actually move backward -> refused!
        rb_forward = copy.deepcopy(rb_ok)
        rb_forward["rollback"]["target_generation_id"] = 4
        rb_forward["profile_generation_id"] = 4
        res_fw = da.evaluate_activation_receipt(rb_forward, verified_attestation=verified, now_utc=_now())
        assert res_fw.status == "refused"
        assert res_fw.rollback_verified is False
        assert any(d.code == "rollback-not-backward" for d in res_fw.diagnostics)

    def test_refused_receipt_and_unverified_attestation_argument(self) -> None:
        verified = self._verified_fixture()
        refused = _sample_receipt(
            verified,
            status="refused",
            build_succeeded=False,
            profile_generation_id=None,
            previous_generation_id=3,
            activated_store_path=None,
            observed_closure_nar_sha256=None,
            managed_state_verdict="unverified",
            refusal_reason="owner approval missing",
        )
        res = da.evaluate_activation_receipt(refused, verified_attestation=verified, now_utc=_now())
        assert res.status == "refused"
        assert res.certified_success is False
        assert res.refusal_reason == "owner approval missing"

        with pytest.raises(da.DarwinAttestationError) as exc:
            da.evaluate_activation_receipt(refused, verified_attestation="not-verified")  # type: ignore[arg-type]
        assert exc.value.code == "attestation-unverified"


# --------------------------------------------------------------------------- #
# CLI exit-code & module invocation tests


class TestDarwinAttestCli:
    def test_cli_verify_attestation_and_receipt_exit_codes(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        plan = _build_real_slice2_plan(tmp_path, hash_len=64)
        binding = plan["binding"]
        nar = _sha256_label("cli-closure-nar")
        unsigned = _sample_attestation_unsigned(
            pub_id,
            host_id=binding["target_id"],
            system_arch=binding["system"],
            config_attr=binding["darwin_configuration"],
            flake_tree_sha256=binding["flake_source_tree"],
            flake_lock_sha256=binding["flake_lock_sha256"],
            evaluation_sha256=binding["evaluation_sha256"],
            store_path=binding["system_closure"],
            closure_nar_sha256=nar,
            unattested_casks=["rectangle"],
        )
        signed = _sign_attestation(unsigned, seed)

        att_path = tmp_path / "attestation.json"
        keyring_path = tmp_path / "keyring.json"
        plan_path = tmp_path / "plan.json"
        att_path.write_bytes(rfc8785.dumps(signed))
        keyring_path.write_text(
            json.dumps({"keyring_version": 1, "builders": {"darwin-builder-1": [pub_id]}}),
            encoding="utf-8",
        )
        plan_path.write_text(json.dumps(plan), encoding="utf-8")

        # 1. verify-attestation -> exit 0
        rc_ok = da.main(
            [
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--closure-nar-sha256",
                nar,
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_ok == 0
        out_ok = json.loads(capsys.readouterr().out)
        assert out_ok["status"] == "verified"

        # 2. verify-attestation with --cf-execd-enabled -> exit 1
        rc_cf = da.main(
            [
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--cf-execd-enabled",
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_cf == 1
        assert json.loads(capsys.readouterr().out)["code"] == "cf-execd-violation"

        # 3. verify-attestation missing file -> exit 2
        rc_io = da.main(
            [
                "verify-attestation",
                "--attestation",
                str(tmp_path / "missing.json"),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
            ]
        )
        assert rc_io == 2
        assert json.loads(capsys.readouterr().out)["code"] == "io-error"

        # 4. verify-receipt certified activated -> exit 0
        verified = da.verify_builder_attestation(
            signed,
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc="2026-12-18T12:00:00Z",
            expected_plan=plan,
        )
        rec_ok_path = tmp_path / "receipt-ok.json"
        rec_ok_path.write_text(json.dumps(_sample_receipt(verified)), encoding="utf-8")
        rc_rec_ok = da.main(
            [
                "verify-receipt",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--receipt",
                str(rec_ok_path),
                "--expected-generation-id",
                "4",
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_rec_ok == 0
        assert json.loads(capsys.readouterr().out)["certified_success"] is True

        # 5. verify-receipt interrupted -> exit 1
        rec_int_path = tmp_path / "receipt-int.json"
        rec_int_path.write_text(
            json.dumps(
                _sample_receipt(
                    verified,
                    status="interrupted",
                    managed_state_verdict="drifted",
                    interruption_stage="mid-activation",
                )
            ),
            encoding="utf-8",
        )
        rc_int = da.main(
            [
                "verify-receipt",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--receipt",
                str(rec_int_path),
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_int == 1
        assert json.loads(capsys.readouterr().out)["status"] == "interrupted"

        # 6. verify-receipt verified rollback: exit 1 by default, exit 0 with --allow-verified-rollback
        prior_nar = _sha256_label("cli-prior-nar")
        rec_rb_path = tmp_path / "receipt-rb.json"
        rec_rb_path.write_text(
            json.dumps(
                _sample_receipt(
                    verified,
                    status="rolled_back",
                    profile_generation_id=3,
                    previous_generation_id=4,
                    activated_store_path=PRIOR_STORE_PATH,
                    observed_closure_nar_sha256=prior_nar,
                    managed_state_verdict="clean",
                    rollback={
                        "target_generation_id": 3,
                        "failed_generation_id": 4,
                        "target_store_path": PRIOR_STORE_PATH,
                        "target_closure_nar_sha256": prior_nar,
                    },
                )
            ),
            encoding="utf-8",
        )
        rc_rb_default = da.main(
            [
                "verify-receipt",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--receipt",
                str(rec_rb_path),
                "--expected-rollback-store-path",
                PRIOR_STORE_PATH,
                "--expected-rollback-closure-nar-sha256",
                prior_nar,
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_rb_default == 1
        assert json.loads(capsys.readouterr().out)["rollback_verified"] is True

        # Unanchored rollback CLI must fail closed even with --allow-verified-rollback (N1).
        rc_rb_unanchored = da.main(
            [
                "verify-receipt",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--receipt",
                str(rec_rb_path),
                "--allow-verified-rollback",
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_rb_unanchored == 1
        out_rb_unanchored = json.loads(capsys.readouterr().out)
        assert out_rb_unanchored["rollback_verified"] is False
        assert out_rb_unanchored["requires_recovery"] is True
        assert any(d["code"] == "missing-rollback-anchor" for d in out_rb_unanchored["diagnostics"])

        rc_rb_allowed = da.main(
            [
                "verify-receipt",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--receipt",
                str(rec_rb_path),
                "--expected-rollback-store-path",
                PRIOR_STORE_PATH,
                "--expected-rollback-closure-nar-sha256",
                prior_nar,
                "--allow-verified-rollback",
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_rb_allowed == 0
        assert json.loads(capsys.readouterr().out)["rollback_verified"] is True

        # 7. Subprocess invocation via `python -m tendcf.darwin_attest`
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "tendcf.darwin_attest",
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout)["status"] == "verified"

        # 8. CLI explicit 5-flag binding (without --plan) -> exit 0, and --root-reevaluation -> exit 1
        rc_explicit = da.main(
            [
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--host-id",
                binding["target_id"],
                "--system-arch",
                binding["system"],
                "--darwin-configuration",
                binding["darwin_configuration"],
                "--flake-tree-sha256",
                binding["flake_source_tree"],
                "--flake-lock-sha256",
                binding["flake_lock_sha256"],
                "--store-path",
                binding["system_closure"],
                "--closure-nar-sha256",
                nar,
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_explicit == 0
        assert json.loads(capsys.readouterr().out)["status"] == "verified"

        rc_root = da.main(
            [
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--root-reevaluation",
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_root == 1
        assert json.loads(capsys.readouterr().out)["code"] == "root-reevaluation-violation"

        # 9. CLI --store-path mismatch alongside --plan -> exit 1
        rc_store = da.main(
            [
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--store-path",
                PRIOR_STORE_PATH,
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_store == 1
        assert json.loads(capsys.readouterr().out)["code"] == "store-path-mismatch"

    @pytest.mark.parametrize(
        ("plan_bytes", "expected_code"),
        [
            (b"{not valid json", "json-malformed"),
            (b'{"plan_format":1,"plan_format":1}', "json-duplicate-key"),
            (b"[1, 2, 3]", "json-malformed"),
            (b"\xef\xbb\xbf{}", "json-malformed"),
            (b'{"plan_format":1}', "plan-invalid"),
        ],
    )
    def test_cli_malformed_duplicate_key_and_invalid_plan_emit_structured_json_refusal(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        plan_bytes: bytes,
        expected_code: str,
    ) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)
        verified = da.verify_builder_attestation(
            signed,
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc=_now(),
            expected_binding=_expected_from_doc(unsigned),
        )

        att_path = tmp_path / "attestation.json"
        keyring_path = tmp_path / "keyring.json"
        plan_path = tmp_path / "bad-plan.json"
        receipt_path = tmp_path / "receipt.json"
        att_path.write_bytes(rfc8785.dumps(signed))
        keyring_path.write_text(
            json.dumps({"keyring_version": 1, "builders": {"darwin-builder-1": [pub_id]}}),
            encoding="utf-8",
        )
        plan_path.write_bytes(plan_bytes)
        receipt_path.write_text(json.dumps(_sample_receipt(verified)), encoding="utf-8")

        rc_att = da.main(
            [
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_att == 1
        out_att = json.loads(capsys.readouterr().out)
        assert out_att["status"] == "refused"
        assert out_att["code"] == expected_code

        rc_rec = da.main(
            [
                "verify-receipt",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--receipt",
                str(receipt_path),
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ]
        )
        assert rc_rec == 1
        out_rec = json.loads(capsys.readouterr().out)
        assert out_rec["status"] == "refused"
        assert out_rec["code"] == expected_code

    def test_cli_subprocess_malformed_plan_has_no_traceback(self, tmp_path: Path) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        signed = _sign_attestation(unsigned, seed)

        att_path = tmp_path / "attestation.json"
        keyring_path = tmp_path / "keyring.json"
        plan_path = tmp_path / "dup-plan.json"
        att_path.write_bytes(rfc8785.dumps(signed))
        keyring_path.write_text(
            json.dumps({"keyring_version": 1, "builders": {"darwin-builder-1": [pub_id]}}),
            encoding="utf-8",
        )
        plan_path.write_bytes(b'{"a":1,"a":2}')

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "tendcf.darwin_attest",
                "verify-attestation",
                "--attestation",
                str(att_path),
                "--keyring",
                str(keyring_path),
                "--plan",
                str(plan_path),
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1
        assert proc.stderr == ""
        payload = json.loads(proc.stdout)
        assert payload["status"] == "refused"
        assert payload["code"] == "json-duplicate-key"


class TestAdditionalBoundaryHardening:
    def test_json_bom_nul_non_nfc_control_and_in_memory_nan_rejected(self) -> None:
        with pytest.raises(da.DarwinAttestationError) as exc_bom:
            da.parse_strict_json_object(b"\xef\xbb\xbf{}", label="test")
        assert exc_bom.value.code == "json-malformed"

        with pytest.raises(da.DarwinAttestationError) as exc_nul:
            da.parse_strict_json_object(b'{"a":"\x00"}', label="test")
        assert exc_nul.value.code == "json-control-char"

        with pytest.raises(da.DarwinAttestationError) as exc_nfc:
            da.parse_strict_json_object({"a": "e\u0301"}, label="test")
        assert exc_nfc.value.code == "json-non-nfc"

        with pytest.raises(da.DarwinAttestationError) as exc_nan:
            da.parse_strict_json_object({"a": float("nan")}, label="test")
        assert exc_nan.value.code == "json-malformed"

        nested: dict[str, Any] = {}
        cur = nested
        for _ in range(da.MAX_JSON_DEPTH + 2):
            cur["a"] = {}
            cur = cur["a"]
        with pytest.raises(da.DarwinAttestationError) as exc_depth:
            da.parse_strict_json_object(nested, label="test")
        assert exc_depth.value.code == "json-depth-exceeded"

    def test_unsorted_duplicate_casks_unbound_call_and_non_inert_plan_rejected(self, tmp_path: Path) -> None:
        seed, pub_id = _ephemeral_builder_identity()

        unsorted = _sample_attestation_unsigned(pub_id, unattested_casks=["rectangle", "karabiner-elements"])
        with pytest.raises(da.DarwinAttestationError) as exc_unsorted:
            da.verify_builder_attestation(
                _sign_attestation(unsorted, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(unsorted),
            )
        assert exc_unsorted.value.code == "attestation-malformed"

        dup = _sample_attestation_unsigned(pub_id, unattested_casks=["rectangle", "rectangle"])
        with pytest.raises(da.DarwinAttestationError) as exc_dup:
            da.verify_builder_attestation(
                _sign_attestation(dup, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(dup),
            )
        assert exc_dup.value.code == "attestation-malformed"

        clean = _sample_attestation_unsigned(pub_id)
        with pytest.raises(da.DarwinAttestationError) as exc_unbound:
            da.verify_builder_attestation(
                _sign_attestation(clean, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
            )
        assert exc_unbound.value.code == "binding-required"

        plan = _build_real_slice2_plan(tmp_path, hash_len=64)
        plan["evaluation"]["summary"]["homebrew_on_activation"] = {
            "auto_update": False,
            "upgrade": True,
            "cleanup": "zap",
        }
        binding = plan["binding"]
        matched = _sample_attestation_unsigned(
            pub_id,
            flake_tree_sha256=binding["flake_source_tree"],
            flake_lock_sha256=binding["flake_lock_sha256"],
            evaluation_sha256=binding["evaluation_sha256"],
        )
        with pytest.raises(da.DarwinAttestationError) as exc_hb:
            da.verify_builder_attestation(
                _sign_attestation(matched, seed),
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_plan=plan,
            )
        assert exc_hb.value.code == "homebrew-activation-not-inert"

    def test_receipt_wrong_host_wrong_digest_and_timestamp_bounds(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        unsigned = _sample_attestation_unsigned(pub_id)
        verified = da.verify_builder_attestation(
            _sign_attestation(unsigned, seed),
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc=_now(),
            expected_binding=_expected_from_doc(unsigned),
        )

        bad_rec = _sample_receipt(verified, recorded_utc="2026-12-18T11:00:00Z")
        bad_rec["host_id"] = "wrong-mac"
        bad_rec["attestation_sha256"] = _sha256_label("other-attestation")
        res = da.evaluate_activation_receipt(bad_rec, verified_attestation=verified, now_utc=_now())
        assert res.status == "refused"
        assert res.certified_success is False
        codes = {d.code for d in res.diagnostics}
        assert {"wrong-host-id", "attestation-digest-mismatch", "receipt-predates-attestation"} <= codes

        future_rec = _sample_receipt(verified, recorded_utc="2026-12-18T12:10:00Z")
        res_fut = da.evaluate_activation_receipt(future_rec, verified_attestation=verified, now_utc=_now())
        assert res_fut.status == "refused"
        assert any(d.code == "receipt-future-timestamp" for d in res_fut.diagnostics)

        # Small-order R in Ed25519 signature rejected.
        signed = _sign_attestation(unsigned, seed)
        orig_sig = bytes.fromhex(signed["signature"][len("ed25519-sig:") :])
        small_order_r = (b"\x01" + b"\x00" * 31) + orig_sig[32:]
        bad_r = dict(signed, signature="ed25519-sig:" + small_order_r.hex())
        with pytest.raises(da.DarwinAttestationError) as exc_r:
            da.verify_builder_attestation(
                bad_r,
                trusted_builder_keys={"darwin-builder-1": pub_id},
                now_utc=_now(),
                expected_binding=_expected_from_doc(unsigned),
            )
        assert exc_r.value.code == "signature-invalid"

    def test_receipt_future_timestamp_enforced_when_now_utc_omitted(self) -> None:
        seed, pub_id = _ephemeral_builder_identity()
        now_real = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        issued_str = (now_real - datetime.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_str = (now_real + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        unsigned = _sample_attestation_unsigned(pub_id, issued_utc=issued_str, expires_utc=expires_str)
        verified = da.verify_builder_attestation(
            _sign_attestation(unsigned, seed),
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc=now_real,
            expected_binding=_expected_from_doc(unsigned),
        )

        # Far-future receipt must NEVER certify success when now_utc is omitted.
        far_future = (now_real + datetime.timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
        res_far = da.evaluate_activation_receipt(
            _sample_receipt(verified, recorded_utc=far_future),
            verified_attestation=verified,
        )
        assert res_far.status == "refused"
        assert res_far.certified_success is False
        assert any(d.code == "receipt-future-timestamp" for d in res_far.diagnostics)

        # Modest future skew (> 60s) must also fail closed when now_utc is omitted.
        skewed_future = (now_real + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        res_skew = da.evaluate_activation_receipt(
            _sample_receipt(verified, recorded_utc=skewed_future),
            verified_attestation=verified,
        )
        assert res_skew.status == "refused"
        assert res_skew.certified_success is False
        assert any(d.code == "receipt-future-timestamp" for d in res_skew.diagnostics)

        # Future-dated rollback receipt also fails closed when now_utc is omitted.
        prior_nar = _sha256_label("future-rb-prior-nar")
        res_rb_fut = da.evaluate_activation_receipt(
            _sample_receipt(
                verified,
                status="rolled_back",
                profile_generation_id=3,
                previous_generation_id=4,
                activated_store_path=PRIOR_STORE_PATH,
                observed_closure_nar_sha256=prior_nar,
                managed_state_verdict="clean",
                recorded_utc=skewed_future,
                rollback={
                    "target_generation_id": 3,
                    "failed_generation_id": 4,
                    "target_store_path": PRIOR_STORE_PATH,
                    "target_closure_nar_sha256": prior_nar,
                },
            ),
            verified_attestation=verified,
        )
        assert res_rb_fut.status == "refused"
        assert res_rb_fut.rollback_verified is False
        assert any(d.code == "receipt-future-timestamp" for d in res_rb_fut.diagnostics)

        # Valid recent receipt (>= issued_utc and <= current UTC) certifies cleanly without now_utc
        # when caller-anchored with min_generation_id (F3).
        recent_str = (now_real - datetime.timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        res_ok = da.evaluate_activation_receipt(
            _sample_receipt(verified, recorded_utc=recent_str),
            verified_attestation=verified,
            min_generation_id=4,
        )
        assert res_ok.status == "activated"
        assert res_ok.certified_success is True
        assert res_ok.diagnostics == ()

        # Explicit naive now_utc fails closed immediately.
        with pytest.raises(da.DarwinAttestationError) as exc_naive:
            da.evaluate_activation_receipt(
                _sample_receipt(verified, recorded_utc=recent_str),
                verified_attestation=verified,
                now_utc=datetime.datetime(2026, 12, 18, 12, 0, 0),
            )
        assert exc_naive.value.code == "timestamp-invalid"


def test_r1_f1_f2_f3_f4_f5_l1_l2_hardening(tmp_path: Path) -> None:
    seed, pub_id = _ephemeral_builder_identity()
    plan = _build_real_slice2_plan(tmp_path, hash_len=64, casks=["rectangle"])
    binding = plan["binding"]
    nar = _sha256_label("r1-closure-nar")
    unsigned = _sample_attestation_unsigned(
        pub_id,
        host_id=binding["target_id"],
        system_arch=binding["system"],
        config_attr=binding["darwin_configuration"],
        flake_tree_sha256=binding["flake_source_tree"],
        flake_lock_sha256=binding["flake_lock_sha256"],
        evaluation_sha256=binding["evaluation_sha256"],
        store_path=binding["system_closure"],
        closure_nar_sha256=nar,
        unattested_casks=["rectangle"],
    )
    signed = _sign_attestation(unsigned, seed)

    # F1a: Tampered plan binding_sha256 refused via recomputation
    bad_bsha_plan = copy.deepcopy(plan)
    bad_bsha_plan["binding"]["binding_sha256"] = "f" * 64
    with pytest.raises(da.DarwinAttestationError) as exc_f1a:
        da.verify_builder_attestation(
            signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=bad_bsha_plan
        )
    assert exc_f1a.value.code == "plan-binding-digest-mismatch"

    # F1b: Internally consistent plan with different evaluated result (recomputed evaluation_sha256
    # & binding_sha256) is refused by the builder-signed evaluation_sha256!
    alt_eval_plan = copy.deepcopy(plan)
    alt_eval_plan["evaluation"]["summary"]["families"]["system.defaults"][0]["value"] = False
    alt_summary = alt_eval_plan["evaluation"]["summary"]
    alt_typed_fams = {
        k: (
            [{**item, "value": dt.typed_value(item["value"])} for item in v]
            if k in ("system.defaults", "system.keyboard")
            else v
        )
        for k, v in alt_summary["families"].items()
    }
    alt_eval_sha = hashlib.sha256(
        dt.canonical_bytes({**alt_summary, "families": alt_typed_fams, "value_encoding": "typed-v1"})
    ).hexdigest()
    alt_eval_plan["evaluation"]["summary_sha256"] = alt_eval_sha
    alt_eval_plan["binding"]["evaluation_sha256"] = alt_eval_sha
    b_no_hash = {k: v for k, v in alt_eval_plan["binding"].items() if k != "binding_sha256"}
    alt_eval_plan["binding"]["binding_sha256"] = hashlib.sha256(rfc8785.dumps(b_no_hash)).hexdigest()
    with pytest.raises(da.DarwinAttestationError) as exc_f1b:
        da.verify_builder_attestation(
            signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=alt_eval_plan
        )
    assert exc_f1b.value.code == "evaluation-digest-mismatch"

    # F2: launchd_ownership != 'checked' refused; duplicate casks & missing homebrew_on_activation refused
    unchecked_plan = copy.deepcopy(plan)
    unchecked_plan["launchd_ownership"] = "not-checked"
    with pytest.raises(da.DarwinAttestationError) as exc_f2:
        da.verify_builder_attestation(
            signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=unchecked_plan
        )
    assert exc_f2.value.code == "launchd-ownership-not-checked"

    dup_cask_plan = copy.deepcopy(plan)
    dup_cask_plan["evaluation"]["summary"]["families"]["homebrew.casks"] = [
        {"name": "rectangle"},
        {"name": "rectangle"},
    ]
    with pytest.raises(da.DarwinAttestationError) as exc_l4a:
        da.verify_builder_attestation(
            signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=dup_cask_plan
        )
    assert exc_l4a.value.code == "plan-duplicate-cask"

    no_hb_plan = copy.deepcopy(plan)
    del no_hb_plan["evaluation"]["summary"]["homebrew_on_activation"]
    with pytest.raises(da.DarwinAttestationError) as exc_l4b:
        da.verify_builder_attestation(
            signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=no_hb_plan
        )
    assert exc_l4b.value.code == "homebrew-activation-not-inert"

    # F5 (P13): Same builder key enrolled under two different builders refused
    with pytest.raises(da.DarwinAttestationError) as exc_f5:
        da.normalize_trusted_builder_keys({"builder-a": pub_id, "builder-b": pub_id})
    assert exc_f5.value.code == "keyring-duplicate-key"

    verified = da.verify_builder_attestation(
        signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=plan
    )

    # L2: Hand-constructed VerifiedAttestation refused
    with pytest.raises(da.DarwinAttestationError) as exc_l2:
        da.VerifiedAttestation(
            attestation=verified.attestation,
            attestation_sha256="0" * 64,
            verified_at_utc="2026-12-18T12:00:00Z",
        )
    assert exc_l2.value.code == "attestation-unverified"

    # F3: Unanchored receipt (no min/expected_generation_id) and repeat without expected_previous_store_path refused
    res_no_anchor = da.evaluate_activation_receipt(
        _sample_receipt(verified), verified_attestation=verified, now_utc=_now()
    )
    assert res_no_anchor.certified_success is False
    assert any(d.code == "missing-generation-anchor" for d in res_no_anchor.diagnostics)

    res_rep_no_prev = da.evaluate_activation_receipt(
        _sample_receipt(verified, profile_generation_id=3, previous_generation_id=3, repeat_activation=True),
        verified_attestation=verified,
        min_generation_id=3,
        now_utc=_now(),
    )
    assert res_rep_no_prev.certified_success is False
    assert any(d.code == "missing-previous-store-path-anchor" for d in res_rep_no_prev.diagnostics)

    # L1: Receipt recorded after attestation expires_utc refused
    res_post_exp = da.evaluate_activation_receipt(
        _sample_receipt(verified, recorded_utc="2026-12-19T11:30:00Z"),
        verified_attestation=verified,
        min_generation_id=4,
        now_utc="2026-12-19T11:35:00Z",
    )
    assert res_post_exp.certified_success is False
    assert any(d.code == "receipt-after-attestation-expiry" for d in res_post_exp.diagnostics)

    # F4: requires_recovery=True on wrong active closure, cf_execd=true, root_reevaluation=true,
    # and refused receipt with mutated profile generation!
    res_wrong_closure = da.evaluate_activation_receipt(
        _sample_receipt(verified, activated_store_path=PRIOR_STORE_PATH),
        verified_attestation=verified,
        min_generation_id=4,
        now_utc=_now(),
    )
    assert res_wrong_closure.status == "refused"
    assert res_wrong_closure.requires_recovery is True

    res_cf = da.evaluate_activation_receipt(
        _sample_receipt(verified, cf_execd_enabled=True),
        verified_attestation=verified,
        min_generation_id=4,
        now_utc=_now(),
    )
    assert res_cf.requires_recovery is True

    res_re = da.evaluate_activation_receipt(
        _sample_receipt(verified, root_reevaluation_performed=True),
        verified_attestation=verified,
        min_generation_id=4,
        now_utc=_now(),
    )
    assert res_re.requires_recovery is True

    res_ref_mut = da.evaluate_activation_receipt(
        _sample_receipt(
            verified,
            status="refused",
            build_succeeded=False,
            profile_generation_id=9,
            previous_generation_id=3,
            activated_store_path=None,
            observed_closure_nar_sha256=None,
            refusal_reason="mutated",
        ),
        verified_attestation=verified,
        now_utc=_now(),
    )
    assert res_ref_mut.requires_recovery is True
    assert any(d.code == "refused-receipt-mutated-profile" for d in res_ref_mut.diagnostics)


def test_r2_n1_n2_m1_m3_hardening(tmp_path: Path) -> None:
    import dataclasses

    seed, pub_id = _ephemeral_builder_identity()
    plan = _build_real_slice2_plan(tmp_path, hash_len=64, casks=["rectangle"])
    binding = plan["binding"]
    nar = _sha256_label("r2-closure-nar")
    unsigned = _sample_attestation_unsigned(
        pub_id,
        host_id=binding["target_id"],
        system_arch=binding["system"],
        config_attr=binding["darwin_configuration"],
        flake_tree_sha256=binding["flake_source_tree"],
        flake_lock_sha256=binding["flake_lock_sha256"],
        evaluation_sha256=binding["evaluation_sha256"],
        store_path=binding["system_closure"],
        closure_nar_sha256=nar,
        unattested_casks=["rectangle"],
    )
    signed = _sign_attestation(unsigned, seed)

    # N2 (F1c): Tampering evaluation.summary.families.launchd.agents without touching digests MUST fail!
    tampered_agent_plan = copy.deepcopy(plan)
    tampered_agent_plan["evaluation"]["summary"]["families"]["launchd.agents"][0]["program_arguments"] = [
        "/bin/sh",
        "-c",
        "id",
    ]
    with pytest.raises(da.DarwinAttestationError) as exc_f1c:
        da.verify_builder_attestation(
            signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=tampered_agent_plan
        )
    assert exc_f1c.value.code == "plan-evaluation-digest-mismatch"

    # N2 (F1c2): Appending a system.defaults entry without touching digests MUST fail!
    tampered_defaults_plan = copy.deepcopy(plan)
    tampered_defaults_plan["evaluation"]["summary"]["families"]["system.defaults"].append(
        {"path": ["finder", "AppleShowAllFiles"], "value": True}
    )
    with pytest.raises(da.DarwinAttestationError) as exc_f1c2:
        da.verify_builder_attestation(
            signed,
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc=_now(),
            expected_plan=tampered_defaults_plan,
        )
    assert exc_f1c2.value.code == "plan-evaluation-digest-mismatch"

    # N2 (F1d): Missing evaluation.summary_sha256 MUST fail!
    missing_sum_sha_plan = copy.deepcopy(plan)
    del missing_sum_sha_plan["evaluation"]["summary_sha256"]
    with pytest.raises(da.DarwinAttestationError) as exc_f1d:
        da.verify_builder_attestation(
            signed,
            trusted_builder_keys={"darwin-builder-1": pub_id},
            now_utc=_now(),
            expected_plan=missing_sum_sha_plan,
        )
    assert exc_f1d.value.code == "plan-invalid"

    # M3 (F1e): Extra unexpected key in plan.binding MUST fail!
    extra_binding_plan = copy.deepcopy(plan)
    extra_binding_plan["binding"]["extra_unverified"] = "nope"
    with pytest.raises(da.DarwinAttestationError) as exc_m3:
        da.verify_builder_attestation(
            signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=extra_binding_plan
        )
    assert exc_m3.value.code == "plan-invalid"

    verified = da.verify_builder_attestation(
        signed, trusted_builder_keys={"darwin-builder-1": pub_id}, now_utc=_now(), expected_plan=plan
    )

    # M1 (L2b): dataclasses.replace(verified, ...) MUST fail closed!
    with pytest.raises(da.DarwinAttestationError) as exc_m1:
        dataclasses.replace(verified, attestation_sha256="0" * 64)
    assert exc_m1.value.code == "attestation-unverified"

    # N1 (F3g): Unanchored rolled_back receipt MUST NOT self-certify rollback_verified or clear requires_recovery!
    prior_nar = _sha256_label("r2-prior-nar")
    rb_receipt = _sample_receipt(
        verified,
        status="rolled_back",
        profile_generation_id=3,
        previous_generation_id=4,
        activated_store_path=PRIOR_STORE_PATH,
        observed_closure_nar_sha256=prior_nar,
        managed_state_verdict="clean",
        rollback={
            "target_generation_id": 3,
            "failed_generation_id": 4,
            "target_store_path": PRIOR_STORE_PATH,
            "target_closure_nar_sha256": prior_nar,
        },
    )
    res_unanchored = da.evaluate_activation_receipt(rb_receipt, verified_attestation=verified, now_utc=_now())
    assert res_unanchored.status == "refused"
    assert res_unanchored.rollback_verified is False
    assert res_unanchored.requires_recovery is True
    assert any(d.code == "missing-rollback-anchor" for d in res_unanchored.diagnostics)

    # Anchored with only one of the two rollback anchors STILL fails closed.
    res_half = da.evaluate_activation_receipt(
        rb_receipt,
        verified_attestation=verified,
        expected_rollback_store_path=PRIOR_STORE_PATH,
        now_utc=_now(),
    )
    assert res_half.status == "refused"
    assert res_half.rollback_verified is False
    assert res_half.requires_recovery is True
    assert any(d.code == "missing-rollback-anchor" for d in res_half.diagnostics)

    # Anchored with BOTH caller expectations certifies clean rollback.
    res_anchored = da.evaluate_activation_receipt(
        rb_receipt,
        verified_attestation=verified,
        expected_rollback_store_path=PRIOR_STORE_PATH,
        expected_rollback_closure_nar_sha256=prior_nar,
        now_utc=_now(),
    )
    assert res_anchored.status == "rolled_back"
    assert res_anchored.rollback_verified is True
    assert res_anchored.requires_recovery is False
