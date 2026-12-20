"""Pure-stdlib hermetic unit tests (`python3 -I -S -W error`) for Stage 15-16 TUF ceremony harness.

Covers `tools/tuf_ceremony.py` and `docs/architecture/stage15-tuf-ceremony-runbook.md`
(`§14.4`, `D41`, `D42`, `DC-20`):
  - Deterministic canonical RFC 8785 JCS root fingerprint & checksummed SAS computation.
  - `D41` first-run bootstrap: TOFU refusal on consented & strict default, constant-time
    fingerprint matching, 2-of-3 threshold enforcement, expiry checks, atomic `0o700`/`0o600`
    writes, and zero-file-written guarantees on refusal.
  - Chained `vN -> vN+1` 2-of-3 offline-root threshold rotation verification.
  - `D42` emergency restrictive metadata structural proof (key revocation, role removal,
    threshold tightening, expiry tightening, refusal of key additions / threshold drops /
    cross-role promotion / expiry extension / no-op).
  - Subprocess CLI smoke tests under `python3 -I -S -W error`.

All Ed25519 keys are generated ephemerally at runtime via `os.urandom(32)` (zero static secrets).
"""

from __future__ import annotations

import datetime
import errno
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent.parent


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_TEST_SIGNER = _load_mod("_tuf_ceremony_test_ed25519", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_TUF = _load_mod("_tuf_ceremony_test_release", REPO / "tools" / "tuf_release.py")
_CEREMONY = _load_mod("_tuf_ceremony_under_test", REPO / "tools" / "tuf_ceremony.py")

NOW = datetime.datetime(2026, 12, 18, 19, 0, 0, tzinfo=datetime.timezone.utc)
NOW_STR = "2026-12-18T19:00:00Z"


def _mk_ephemeral_signer():
    """Generate a fresh runtime-ephemeral Ed25519 test keypair via `os.urandom(32)`."""
    seed = os.urandom(32)
    pub = _TEST_SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _TEST_SIGNER.sign(s, msg)), kid


def _build_root_with_raw_signatures(
    *,
    version: int,
    expires: datetime.datetime,
    roles: dict,
    signatures: list[dict[str, str]],
) -> bytes:
    """Build canonical root JSON bytes with caller-controlled signatures (for negative tests)."""
    keys_map = {}
    roles_map = {}
    for rname, rspec in sorted(roles.items()):
        for kid in rspec.keyids:
            pub_raw = _TUF.parse_ed25519_keyid(kid, label=f"role {rname}")
            keys_map[kid] = {
                "keytype": "ed25519",
                "scheme": "ed25519",
                "keyval": {"public": pub_raw.hex()},
            }
        roles_map[rname] = {"keyids": sorted(rspec.keyids), "threshold": rspec.threshold}
    signed = {
        "_type": "root",
        "spec_version": _TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": _TUF.format_utc_timestamp(expires),
        "consistent_snapshot": True,
        "keys": keys_map,
        "roles": roles_map,
    }
    return _TUF.jcs_bytes({"signed": signed, "signatures": signatures})


class TufCeremonyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.r1_s, self.r1_k = _mk_ephemeral_signer()
        self.r2_s, self.r2_k = _mk_ephemeral_signer()
        self.r3_s, self.r3_k = _mk_ephemeral_signer()
        self.r4_s, self.r4_k = _mk_ephemeral_signer()
        self.r5_s, self.r5_k = _mk_ephemeral_signer()

        self.t1_s, self.t1_k = _mk_ephemeral_signer()
        self.t2_s, self.t2_k = _mk_ephemeral_signer()
        self.t3_s, self.t3_k = _mk_ephemeral_signer()
        self.snap_s, self.snap_k = _mk_ephemeral_signer()
        self.ts_s, self.ts_k = _mk_ephemeral_signer()
        self.em_s, self.em_k = _mk_ephemeral_signer()

        self.exp_v1 = NOW + datetime.timedelta(days=365)
        self.roles_v1 = {
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k, self.r3_k), threshold=2),
            "targets": _TUF.TufRoleSpec(keyids=(self.t1_k, self.t2_k), threshold=1),
            "snapshot": _TUF.TufRoleSpec(keyids=(self.snap_k,), threshold=1),
            "timestamp": _TUF.TufRoleSpec(keyids=(self.ts_k,), threshold=1),
        }
        self.root_v1 = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )

    # ------------------------------------------------------------------
    # 1. Deterministic Fingerprint & Checksummed SAS Tests
    # ------------------------------------------------------------------

    def test_fingerprint_deterministic_and_well_formed(self) -> None:
        fp1 = _CEREMONY.compute_root_fingerprint(self.root_v1, verify_signatures=True)
        fp2 = _CEREMONY.compute_root_fingerprint(self.root_v1, verify_signatures=True)
        self.assertEqual(fp1, fp2)

        expected_sha = hashlib.sha256(self.root_v1).hexdigest()
        self.assertEqual(fp1.sha256, expected_sha)
        self.assertEqual(fp1.sha256_prefixed, f"sha256:{expected_sha}")
        self.assertEqual(fp1.version, 1)
        self.assertEqual(fp1.root_threshold, 2)
        self.assertEqual(fp1.root_keyids, tuple(sorted((self.r1_k, self.r2_k, self.r3_k))))
        self.assertEqual(fp1.byte_length, len(self.root_v1))
        self.assertRegex(fp1.grouped_sha256, r"^[0-9A-F]{4}(?:-[0-9A-F]{4}){15}\Z")
        self.assertEqual(fp1.grouped_sha256.replace("-", "").lower(), expected_sha)
        self.assertRegex(
            fp1.sas,
            r"^TENDCF-ROOT-v1:[0-9A-F]{4}(?:-[0-9A-F]{4}){7}:[0-9A-F]{4}\Z",
        )

        # Different signature quorum produces different full canonical root fingerprint & SAS,
        # while signed_sha256 remains identical.
        root_v1_alt_sig = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r3_s),
        )
        fp_alt = _CEREMONY.compute_root_fingerprint(root_v1_alt_sig, verify_signatures=True)
        self.assertNotEqual(fp1.sha256, fp_alt.sha256)
        self.assertNotEqual(fp1.sas, fp_alt.sas)
        self.assertEqual(fp1.signed_sha256, fp_alt.signed_sha256)

    def test_fingerprint_rejects_non_canonical_json_and_low_threshold_when_verifying(self) -> None:
        pretty = json.dumps(json.loads(self.root_v1.decode("utf-8")), indent=2).encode("utf-8")
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
            _CEREMONY.compute_root_fingerprint(pretty)
        self.assertEqual(ctx.exception.code, "invalid_root")

        root_1of3 = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s,),
        )
        # Structure fingerprint succeeds without verify_signatures, but fails with verify_signatures=True.
        fp = _CEREMONY.compute_root_fingerprint(root_1of3, verify_signatures=False)
        self.assertEqual(fp.version, 1)
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx2:
            _CEREMONY.compute_root_fingerprint(root_1of3, verify_signatures=True)
        self.assertEqual(ctx2.exception.code, "threshold_not_met")

    def test_sas_checksum_catches_single_character_typo(self) -> None:
        fp = _CEREMONY.compute_root_fingerprint(self.root_v1)
        # Flip one hex character in the SAS body.
        prefix, body, check = fp.sas.split(":")
        flipped_first = "0" if body[0] != "0" else "1"
        corrupted_sas = f"{prefix}:{flipped_first}{body[1:]}:{check}"

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "trust-root"
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=corrupted_sas,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=out_dir,
                )
            self.assertIn(ctx.exception.code, ("invalid_fingerprint_format", "fingerprint_mismatch"))
            self.assertFalse(out_dir.exists())

            # Deterministic SAS check-group mismatch (guaranteed non-colliding body flip).
            fixed_sas = _CEREMONY._compute_sas_from_sha256_bytes(bytes(range(32)))
            f_pref, f_body, f_chk = fixed_sas.split(":")
            f_flip = "0" if f_body[0] != "0" else "1"
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_det:
                _CEREMONY._parse_expected_fingerprint(f"{f_pref}:{f_flip}{f_body[1:]}:{f_chk}")
            self.assertEqual(ctx_det.exception.code, "invalid_fingerprint_format")

    # ------------------------------------------------------------------
    # 2. D41 First-Run Trust-Root Bootstrap Tests
    # ------------------------------------------------------------------

    def test_d41_tofu_refused_with_zero_files_written(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nonexistent_dir = Path(td) / "not-created"
            existing_empty = Path(td) / "existing-empty"
            existing_empty.mkdir(mode=0o700)

            for bad_fp in (None, ""):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=bad_fp,
                        trust_tier="consented",
                        now_utc=NOW,
                        out_dir=nonexistent_dir,
                    )
                self.assertEqual(ctx.exception.code, "tofu_forbidden")
                self.assertFalse(nonexistent_dir.exists())

                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx2:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=bad_fp,
                        trust_tier="consented",
                        now_utc=NOW,
                        out_dir=existing_empty,
                    )
                self.assertEqual(ctx2.exception.code, "tofu_forbidden")
                self.assertEqual(list(existing_empty.iterdir()), [])

            # Even allow_unverified_tofu=True is unconditionally refused on consented devices.
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx3:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=None,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=nonexistent_dir,
                    allow_unverified_tofu=True,
                )
            self.assertEqual(ctx3.exception.code, "tofu_forbidden")
            self.assertFalse(nonexistent_dir.exists())

            # Default strict mode also refuses missing fingerprint on operator/managed tiers.
            for tier in ("operator", "managed"):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx4:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=None,
                        trust_tier=tier,
                        now_utc=NOW,
                        out_dir=nonexistent_dir,
                    )
                self.assertEqual(ctx4.exception.code, "tofu_forbidden")
                self.assertFalse(nonexistent_dir.exists())

    def test_d41_wrong_fingerprint_refused_with_zero_files_written(self) -> None:
        actual_fp = _CEREMONY.compute_root_fingerprint(self.root_v1)
        other_root = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r2_s, self.r3_s),
        )
        other_fp = _CEREMONY.compute_root_fingerprint(other_root)
        actual_sas_body = actual_fp.sas.split(":")[1]

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "trust"
            for wrong in (other_fp.sha256, other_fp.sha256_prefixed, other_fp.grouped_sha256, other_fp.sas):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=wrong,
                        trust_tier="consented",
                        now_utc=NOW,
                        out_dir=out_dir,
                    )
                self.assertEqual(ctx.exception.code, "fingerprint_mismatch")
                self.assertFalse(out_dir.exists())
                # D41 anti-TOFU-steering: error MUST NOT echo untrusted candidate SHA-256 or SAS.
                err_text = str(ctx.exception)
                self.assertNotIn(actual_fp.sha256, err_text.lower())
                self.assertNotIn(actual_fp.sha256[:16], err_text.lower())
                self.assertNotIn(actual_fp.sha256_prefixed, err_text.lower())
                self.assertNotIn(actual_fp.grouped_sha256, err_text.upper())
                self.assertNotIn(actual_fp.signed_sha256, err_text.lower())
                self.assertNotIn(actual_fp.sas, err_text.upper())
                self.assertNotIn(actual_sas_body, err_text.upper())

            # Weak truncated prefix is refused as invalid format.
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_short:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=actual_fp.sha256[:16],
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=out_dir,
                )
            self.assertEqual(ctx_short.exception.code, "invalid_fingerprint_format")
            self.assertFalse(out_dir.exists())

    def test_d41_offline_root_quorum_floor_refuses_1of1_and_1of3_enrollment(self) -> None:
        roles_1of1 = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k,), threshold=1),
        }
        roles_1of3 = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k, self.r3_k), threshold=1),
        }
        root_1of1 = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=roles_1of1,
            signers=(self.r1_s,),
        )
        root_1of3_declared = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=roles_1of3,
            signers=(self.r1_s,),
        )
        fp_1of1 = _CEREMONY.compute_root_fingerprint(root_1of1, verify_signatures=False)
        fp_1of3 = _CEREMONY.compute_root_fingerprint(root_1of3_declared, verify_signatures=False)

        # compute_root_fingerprint(..., verify_signatures=True) also enforces default floor (2).
        for weak_root in (root_1of1, root_1of3_declared):
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_fp:
                _CEREMONY.compute_root_fingerprint(weak_root, verify_signatures=True)
            self.assertEqual(ctx_fp.exception.code, "root_quorum_floor_violated")
            # Explicit relaxed min_root_threshold=1 allows lab fingerprint signature check.
            fp_ok = _CEREMONY.compute_root_fingerprint(
                weak_root, verify_signatures=True, min_root_threshold=1
            )
            self.assertEqual(fp_ok.root_threshold, 1)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "refused-quorum"
            # Default strict floor (>= 2) refuses self-signed 1-of-1 and 1-of-3 across ALL tiers.
            for tier in ("consented", "managed", "operator"):
                for weak_root, weak_fp in ((root_1of1, fp_1of1), (root_1of3_declared, fp_1of3)):
                    with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                        _CEREMONY.bootstrap_trust_root(
                            weak_root,
                            expected_fingerprint=weak_fp.sha256,
                            trust_tier=tier,
                            now_utc=NOW,
                            out_dir=out_dir,
                        )
                    self.assertEqual(ctx.exception.code, "root_quorum_floor_violated")
                    self.assertFalse(out_dir.exists())

            # Consented tier unconditionally refuses min_root_threshold < 2 (even on valid 2-of-3 root).
            valid_fp = _CEREMONY.compute_root_fingerprint(self.root_v1)
            for candidate, cand_fp in ((root_1of1, fp_1of1), (self.root_v1, valid_fp)):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_cons:
                    _CEREMONY.bootstrap_trust_root(
                        candidate,
                        expected_fingerprint=cand_fp.sha256,
                        trust_tier="consented",
                        now_utc=NOW,
                        out_dir=out_dir,
                        min_root_threshold=1,
                    )
                self.assertEqual(ctx_cons.exception.code, "root_quorum_floor_violated")
                self.assertFalse(out_dir.exists())

            # Invalid min_root_threshold values fail closed before touching disk.
            for bad_floor in (0, -2, True, False):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_bad:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=valid_fp.sha256,
                        trust_tier="operator",
                        now_utc=NOW,
                        out_dir=out_dir,
                        min_root_threshold=bad_floor,
                    )
                self.assertEqual(ctx_bad.exception.code, "root_quorum_floor_violated")
                self.assertFalse(out_dir.exists())

            # Non-consented explicit lab opt-in (min_root_threshold=1) permits 1-of-1 enrollment
            # and records min_root_threshold=1 in ceremony-receipt.json.
            lab_dir = Path(td) / "lab-1of1"
            lab_receipt = _CEREMONY.bootstrap_trust_root(
                root_1of1,
                expected_fingerprint=fp_1of1.sas,
                trust_tier="operator",
                now_utc=NOW,
                out_dir=lab_dir,
                min_root_threshold=1,
            )
            self.assertEqual(lab_receipt.min_root_threshold, 1)
            lab_doc = _TUF.parse_canonical_json_bytes(
                lab_receipt.receipt_path.read_bytes(), label="lab ceremony-receipt.json"
            )
            self.assertEqual(lab_doc["min_root_threshold"], 1)
            self.assertEqual(lab_doc["root_threshold"], 1)

            # Stricter floor (min_root_threshold=3) is allowed on consented: rejects 2-of-3, accepts 3-of-3.
            strict3_dir = Path(td) / "strict-3of3"
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_s3:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=valid_fp.sha256,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=strict3_dir,
                    min_root_threshold=3,
                )
            self.assertEqual(ctx_s3.exception.code, "root_quorum_floor_violated")
            self.assertFalse(strict3_dir.exists())

            roles_3of3 = {
                **self.roles_v1,
                "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k, self.r3_k), threshold=3),
            }
            root_3of3 = _TUF.build_root_metadata(
                version=1,
                expires=self.exp_v1,
                roles=roles_3of3,
                signers=(self.r1_s, self.r2_s, self.r3_s),
            )
            fp_3of3 = _CEREMONY.compute_root_fingerprint(root_3of3)
            rec_3of3 = _CEREMONY.bootstrap_trust_root(
                root_3of3,
                expected_fingerprint=fp_3of3.sha256,
                trust_tier="consented",
                now_utc=NOW,
                out_dir=strict3_dir,
                min_root_threshold=3,
            )
            self.assertEqual(rec_3of3.min_root_threshold, 3)

    def test_d41_one_of_three_and_duplicate_sig_refused_with_zero_files_written(self) -> None:
        root_1of3 = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s,),
        )
        fp_1of3 = _CEREMONY.compute_root_fingerprint(root_1of3)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "trust"
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                _CEREMONY.bootstrap_trust_root(
                    root_1of3,
                    expected_fingerprint=fp_1of3.sha256,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=out_dir,
                )
            self.assertEqual(ctx.exception.code, "threshold_not_met")
            self.assertFalse(out_dir.exists())

            # Duplicate signature from same key ID (double-counting attempt) is refused.
            doc_1of3 = json.loads(root_1of3.decode("utf-8"))
            sig_r1 = doc_1of3["signatures"][0]
            root_dup = _build_root_with_raw_signatures(
                version=1,
                expires=self.exp_v1,
                roles=self.roles_v1,
                signatures=[sig_r1, sig_r1],
            )
            dup_sha = hashlib.sha256(root_dup).hexdigest()
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_dup:
                _CEREMONY.bootstrap_trust_root(
                    root_dup,
                    expected_fingerprint=dup_sha,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=out_dir,
                )
            self.assertEqual(ctx_dup.exception.code, "duplicate_signature_keyid")
            self.assertFalse(out_dir.exists())

    def test_d41_expired_root_refused_with_zero_files_written(self) -> None:
        fp = _CEREMONY.compute_root_fingerprint(self.root_v1)
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "trust"
            # Exact expiry boundary (now == expires) and past expiry must both fail closed.
            for ts in (self.exp_v1, self.exp_v1 + datetime.timedelta(seconds=1)):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=fp.sha256,
                        trust_tier="consented",
                        now_utc=ts,
                        out_dir=out_dir,
                    )
                self.assertEqual(ctx.exception.code, "root_expired")
                self.assertFalse(out_dir.exists())

    def test_d41_valid_2of3_bootstrap_succeeds_with_0700_0600_perms_and_receipt(self) -> None:
        fp = _CEREMONY.compute_root_fingerprint(self.root_v1)
        variants = (
            ("sha256", fp.sha256),
            ("sha256", fp.sha256_prefixed),
            ("sha256", fp.grouped_sha256),
            ("sas", fp.sas),
        )
        with tempfile.TemporaryDirectory() as td:
            for idx, (expected_mode, fp_str) in enumerate(variants):
                out_dir = Path(td) / f"enrolled-{idx}"
                receipt = _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=fp_str,
                    trust_tier="consented",
                    now_utc=NOW_STR,
                    out_dir=out_dir,
                )
                self.assertEqual(receipt.trust_tier, "consented")
                self.assertTrue(receipt.fingerprint_verified)
                self.assertEqual(receipt.fingerprint_mode, expected_mode)
                self.assertEqual(receipt.min_root_threshold, 2)
                self.assertEqual(receipt.verified_signers, tuple(sorted((self.r1_k, self.r2_k))))

                self.assertEqual(stat.S_IMODE(os.lstat(out_dir).st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(os.lstat(receipt.root_path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.lstat(receipt.receipt_path).st_mode), 0o600)
                self.assertEqual(receipt.root_path.read_bytes(), self.root_v1)

                receipt_raw = receipt.receipt_path.read_bytes()
                receipt_doc = _TUF.parse_canonical_json_bytes(receipt_raw, label="ceremony-receipt.json")
                self.assertEqual(receipt_doc["schema_version"], 1)
                self.assertEqual(receipt_doc["min_root_threshold"], 2)
                self.assertEqual(receipt_doc["root_sha256"], fp.sha256)
                self.assertEqual(receipt_doc["root_sas"], fp.sas)
                self.assertEqual(receipt_doc["trust_tier"], "consented")
                self.assertTrue(receipt_doc["fingerprint_verified"])

                # Second bootstrap into same dir without overwrite=True must fail closed.
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_dup:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=fp_str,
                        trust_tier="consented",
                        now_utc=NOW,
                        out_dir=out_dir,
                    )
                self.assertEqual(ctx_dup.exception.code, "filesystem_error")

    def test_d41_bootstrap_rejects_symlinks_and_world_writable_dir(self) -> None:
        fp = _CEREMONY.compute_root_fingerprint(self.root_v1)
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = Path(td) / "link"
            os.symlink(real_dir, link_dir)

            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_sym:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=fp.sha256,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=link_dir,
                )
            self.assertEqual(ctx_sym.exception.code, "filesystem_error")

            # Symlinked root.json inside out_dir refused even with overwrite=True.
            victim = Path(td) / "victim.txt"
            victim.write_bytes(b"untouched")
            os.symlink(victim, real_dir / "root.json")
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_leaf:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=fp.sha256,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=real_dir,
                    overwrite=True,
                )
            self.assertEqual(ctx_leaf.exception.code, "filesystem_error")
            self.assertEqual(victim.read_bytes(), b"untouched")

            # Group/world-writable existing directory refused.
            wide_dir = Path(td) / "wide"
            wide_dir.mkdir()
            os.chmod(wide_dir, 0o777)
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_wide:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=fp.sha256,
                    trust_tier="consented",
                    now_utc=NOW,
                    out_dir=wide_dir,
                )
            self.assertEqual(ctx_wide.exception.code, "filesystem_error")

    # ------------------------------------------------------------------
    # 3. 2-of-3 Root Rotation Tests (`verify_root_rotation`)
    # ------------------------------------------------------------------

    def test_rotation_valid_single_compromised_key_swap(self) -> None:
        roles_v2 = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k, self.r4_k), threshold=2),
        }
        root_v2 = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1 + datetime.timedelta(days=180),
            roles=roles_v2,
            signers=(self.r1_s, self.r2_s, self.r4_s),
        )
        verdict = _CEREMONY.verify_root_rotation(self.root_v1, root_v2, now_utc=NOW)
        self.assertEqual(verdict.current_version, 1)
        self.assertEqual(verdict.next_version, 2)
        self.assertEqual(verdict.verified_by_current_signers, tuple(sorted((self.r1_k, self.r2_k))))
        self.assertEqual(
            verdict.verified_by_next_signers,
            tuple(sorted((self.r1_k, self.r2_k, self.r4_k))),
        )

    def test_rotation_from_expired_current_to_fresh_next_allowed(self) -> None:
        # TUF §5.3.10: rotating an expired current root to a fresh next root is valid recovery.
        roles_v2 = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k, self.r4_k), threshold=2),
        }
        future_now = self.exp_v1 + datetime.timedelta(days=1)
        root_v2 = _TUF.build_root_metadata(
            version=2,
            expires=future_now + datetime.timedelta(days=365),
            roles=roles_v2,
            signers=(self.r1_s, self.r2_s, self.r4_s),
        )
        verdict = _CEREMONY.verify_root_rotation(self.root_v1, root_v2, now_utc=future_now)
        self.assertEqual(verdict.next_version, 2)

    def test_rotation_rejects_rollback_equal_version_and_gap(self) -> None:
        root_v2 = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        root_v3 = _TUF.build_root_metadata(
            version=3,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )

        # Rollback (v2 -> v1)
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_rb:
            _CEREMONY.verify_root_rotation(root_v2, self.root_v1, now_utc=NOW)
        self.assertEqual(ctx_rb.exception.code, "invalid_version_transition")

        # Equal version (v1 -> v1)
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_eq:
            _CEREMONY.verify_root_rotation(self.root_v1, self.root_v1, now_utc=NOW)
        self.assertEqual(ctx_eq.exception.code, "invalid_version_transition")

        # Version gap (v1 -> v3)
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_gap:
            _CEREMONY.verify_root_rotation(self.root_v1, root_v3, now_utc=NOW)
        self.assertEqual(ctx_gap.exception.code, "invalid_version_transition")

    def test_rotation_rejects_insufficient_old_or_new_quorum_and_duplicate_sig(self) -> None:
        # Replace 2 root keys: {r1, r2, r3} -> {r1, r4, r5} (2-of-3).
        roles_v2 = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r4_k, self.r5_k), threshold=2),
        }

        # Valid: {r1, r2} satisfies old (2-of-3) AND {r1, r4} satisfies new (2-of-3).
        root_v2_ok = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_v2,
            signers=(self.r1_s, self.r2_s, self.r4_s),
        )
        verdict = _CEREMONY.verify_root_rotation(self.root_v1, root_v2_ok, now_utc=NOW)
        self.assertEqual(verdict.next_version, 2)

        # Insufficient old quorum: signed only by {r1, r4} -> only 1 old key (r1).
        root_v2_bad_old = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_v2,
            signers=(self.r1_s, self.r4_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_old:
            _CEREMONY.verify_root_rotation(self.root_v1, root_v2_bad_old, now_utc=NOW)
        self.assertEqual(ctx_old.exception.code, "rotation_quorum_failed")

        # Insufficient new quorum: signed only by {r1, r2} -> only 1 new key (r1).
        root_v2_bad_new = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_v2,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_new:
            _CEREMONY.verify_root_rotation(self.root_v1, root_v2_bad_new, now_utc=NOW)
        self.assertEqual(ctx_new.exception.code, "rotation_quorum_failed")

        # Duplicate signature from same key (r1 twice) refused.
        root_v2_single = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s,),
        )
        sig_r1 = json.loads(root_v2_single.decode("utf-8"))["signatures"][0]
        root_v2_dup = _build_root_with_raw_signatures(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signatures=[sig_r1, sig_r1],
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_dup:
            _CEREMONY.verify_root_rotation(self.root_v1, root_v2_dup, now_utc=NOW)
        self.assertEqual(ctx_dup.exception.code, "duplicate_signature_keyid")

        # Expired next root refused.
        root_v2_expired = _TUF.build_root_metadata(
            version=2,
            expires=NOW - datetime.timedelta(seconds=1),
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_exp:
            _CEREMONY.verify_root_rotation(self.root_v1, root_v2_expired, now_utc=NOW)
        self.assertEqual(ctx_exp.exception.code, "root_expired")

    def test_rotation_preserves_offline_root_quorum_floor(self) -> None:
        # Dropping root threshold from 2-of-3 to 1-of-3 or 1-of-1 MUST fail closed by default.
        for weak_keyids in ((self.r1_k,), (self.r1_k, self.r2_k, self.r3_k)):
            roles_v2_weak = {
                **self.roles_v1,
                "root": _TUF.TufRoleSpec(keyids=weak_keyids, threshold=1),
            }
            root_v2_weak = _TUF.build_root_metadata(
                version=2,
                expires=self.exp_v1,
                roles=roles_v2_weak,
                signers=(self.r1_s, self.r2_s),
            )
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                _CEREMONY.verify_root_rotation(self.root_v1, root_v2_weak, now_utc=NOW)
            self.assertEqual(ctx.exception.code, "root_quorum_floor_violated")

            # Explicit non-quorum opt-in (min_root_threshold=1) permits lab rotation.
            verdict_relaxed = _CEREMONY.verify_root_rotation(
                self.root_v1, root_v2_weak, now_utc=NOW, min_root_threshold=1
            )
            self.assertEqual(verdict_relaxed.next_version, 2)

        # A weak 1-of-3 current root anchor is also refused under default floor (2),
        # even when rotating upward to 2-of-3, unless min_root_threshold=1 is explicit.
        roles_v1_weak = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k, self.r3_k), threshold=1),
        }
        root_v1_weak = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=roles_v1_weak,
            signers=(self.r1_s,),
        )
        root_v2_strong = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_cur:
            _CEREMONY.verify_root_rotation(root_v1_weak, root_v2_strong, now_utc=NOW)
        self.assertEqual(ctx_cur.exception.code, "root_quorum_floor_violated")

        verdict_up = _CEREMONY.verify_root_rotation(
            root_v1_weak, root_v2_strong, now_utc=NOW, min_root_threshold=1
        )
        self.assertEqual(verdict_up.next_version, 2)

        # Invalid min_root_threshold fails closed.
        for bad_floor in (0, -1, True, False):
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_bad:
                _CEREMONY.verify_root_rotation(
                    self.root_v1, root_v2_strong, now_utc=NOW, min_root_threshold=bad_floor
                )
            self.assertEqual(ctx_bad.exception.code, "root_quorum_floor_violated")

    # ------------------------------------------------------------------
    # 4. D42 Emergency Restrictive Metadata Tests
    # ------------------------------------------------------------------

    def test_d42_revoking_compromised_targets_key_succeeds(self) -> None:
        # Shrink targets from (t1, t2) to (t2,) without adding any new key.
        roles_v2 = {
            **self.roles_v1,
            "targets": _TUF.TufRoleSpec(keyids=(self.t2_k,), threshold=1),
        }
        root_v2 = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_v2,
            signers=(self.r1_s, self.r2_s),
        )
        verdict = _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2, now_utc=NOW)
        self.assertTrue(verdict.strictly_restrictive)
        self.assertFalse(verdict.requires_owner_consent)
        self.assertEqual(verdict.delta.removed_role_keys, {"targets": (self.t1_k,)})
        self.assertEqual(verdict.delta.removed_key_entries, (self.t1_k,))
        self.assertEqual(verdict.delta.removed_roles, ())
        self.assertEqual(verdict.delta.raised_thresholds, {})
        self.assertFalse(verdict.delta.expiry_tightened)

    def test_d42_revoking_root_key_raising_threshold_removing_emergency_or_tightening_expiry(self) -> None:
        # (a) Revoke 1 compromised root key (2-of-3 -> 2-of-2).
        roles_revoke_root = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k), threshold=2),
        }
        root_v2_rr = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_revoke_root,
            signers=(self.r1_s, self.r2_s),
        )
        v_rr = _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_rr, now_utc=NOW)
        self.assertEqual(v_rr.delta.removed_role_keys, {"root": (self.r3_k,)})

        # (b) Raise targets threshold from 1-of-2 to 2-of-2.
        roles_raise_t = {
            **self.roles_v1,
            "targets": _TUF.TufRoleSpec(keyids=(self.t1_k, self.t2_k), threshold=2),
        }
        root_v2_rt = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_raise_t,
            signers=(self.r1_s, self.r2_s),
        )
        v_rt = _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_rt, now_utc=NOW)
        self.assertEqual(v_rt.delta.raised_thresholds, {"targets": (1, 2)})

        # (c) Tighten expiry strictly (next.expires < current.expires).
        shorter_exp = self.exp_v1 - datetime.timedelta(days=30)
        root_v2_exp = _TUF.build_root_metadata(
            version=2,
            expires=shorter_exp,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        v_exp = _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_exp, now_utc=NOW)
        self.assertTrue(v_exp.delta.expiry_tightened)

        # (d) Remove optional emergency role.
        roles_with_em = {
            **self.roles_v1,
            "emergency": _TUF.TufRoleSpec(keyids=(self.em_k,), threshold=1),
        }
        root_with_em = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=roles_with_em,
            signers=(self.r1_s, self.r2_s),
        )
        root_drop_em = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        v_em = _CEREMONY.verify_emergency_restriction(root_with_em, root_drop_em, now_utc=NOW)
        self.assertEqual(v_em.delta.removed_roles, ("emergency",))

    def test_d42_refuses_replacement_key_cross_role_promotion_threshold_drop_and_expiry_extend(self) -> None:
        # (a) Swapping compromised targets key t1 -> new replacement key t3 MUST fail closed.
        roles_replace_t = {
            **self.roles_v1,
            "targets": _TUF.TufRoleSpec(keyids=(self.t2_k, self.t3_k), threshold=1),
        }
        root_v2_replace = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_replace_t,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_rep:
            _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_replace, now_utc=NOW)
        self.assertEqual(ctx_rep.exception.code, "non_restrictive_change_requires_consent")

        # (b) Adding optional emergency role MUST fail closed.
        roles_add_em = {
            **self.roles_v1,
            "emergency": _TUF.TufRoleSpec(keyids=(self.em_k,), threshold=1),
        }
        root_v2_add_em = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_add_em,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_em:
            _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_add_em, now_utc=NOW)
        self.assertEqual(ctx_em.exception.code, "non_restrictive_change_requires_consent")

        # (c) Cross-role promotion: moving existing timestamp key into targets MUST fail closed.
        roles_promote = {
            **self.roles_v1,
            "targets": _TUF.TufRoleSpec(keyids=(self.t2_k, self.ts_k), threshold=1),
        }
        root_v2_promote = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_promote,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_prom:
            _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_promote, now_utc=NOW)
        self.assertEqual(ctx_prom.exception.code, "non_restrictive_change_requires_consent")

        # (d) Lowering root threshold (2-of-3 -> 1-of-2 while revoking r3) MUST fail closed:
        #     under default floor (2) it trips root_quorum_floor_violated; even under relaxed
        #     min_root_threshold=1 it still fails D42 non_restrictive_change_requires_consent.
        roles_drop_thresh = {
            **self.roles_v1,
            "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k), threshold=1),
        }
        root_v2_drop = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_drop_thresh,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_drop_floor:
            _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_drop, now_utc=NOW)
        self.assertEqual(ctx_drop_floor.exception.code, "root_quorum_floor_violated")

        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_drop_d42:
            _CEREMONY.verify_emergency_restriction(
                self.root_v1, root_v2_drop, now_utc=NOW, min_root_threshold=1
            )
        self.assertEqual(ctx_drop_d42.exception.code, "non_restrictive_change_requires_consent")

        # (d2) Lowering targets threshold (2-of-2 -> 1-of-2) while keeping root 2-of-3 MUST fail D42.
        roles_t2 = {
            **self.roles_v1,
            "targets": _TUF.TufRoleSpec(keyids=(self.t1_k, self.t2_k), threshold=2),
        }
        root_v1_t2 = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=roles_t2,
            signers=(self.r1_s, self.r2_s),
        )
        root_v2_t1 = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1 - datetime.timedelta(days=1),
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_drop_t:
            _CEREMONY.verify_emergency_restriction(root_v1_t2, root_v2_t1, now_utc=NOW)
        self.assertEqual(ctx_drop_t.exception.code, "non_restrictive_change_requires_consent")

        # (e) Extending expiry while revoking targets key MUST fail closed.
        roles_revoke_t = {
            **self.roles_v1,
            "targets": _TUF.TufRoleSpec(keyids=(self.t2_k,), threshold=1),
        }
        root_v2_ext_exp = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1 + datetime.timedelta(days=1),
            roles=roles_revoke_t,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_ext:
            _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_ext_exp, now_utc=NOW)
        self.assertEqual(ctx_ext.exception.code, "non_restrictive_change_requires_consent")

    def test_d42_noop_rotation_fails_closed(self) -> None:
        root_v2_noop = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
            _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_noop, now_utc=NOW)
        self.assertEqual(ctx.exception.code, "no_op_emergency_restriction")

    def test_d41_operator_explicit_tofu_overwrite_and_input_validation(self) -> None:
        fp = _CEREMONY.compute_root_fingerprint(self.root_v1)
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "op-trust"
            # Explicit opt-in TOFU allowed for operator tier (never for consented).
            receipt = _CEREMONY.bootstrap_trust_root(
                self.root_v1,
                expected_fingerprint=None,
                trust_tier="operator",
                now_utc=NOW,
                out_dir=out_dir,
                allow_unverified_tofu=True,
            )
            self.assertFalse(receipt.fingerprint_verified)
            self.assertEqual(receipt.fingerprint_mode, "tofu_non_consented")

            # Explicit overwrite=True replaces existing regular root.json & receipt.
            receipt2 = _CEREMONY.bootstrap_trust_root(
                self.root_v1,
                expected_fingerprint=fp.sas,
                trust_tier="operator",
                now_utc=NOW,
                out_dir=out_dir,
                overwrite=True,
            )
            self.assertTrue(receipt2.fingerprint_verified)
            self.assertEqual(receipt2.fingerprint_mode, "sas")

            # Naive datetime & invalid trust tier fail closed before touching disk.
            untouched = Path(td) / "untouched"
            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_ts:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=fp.sha256,
                    trust_tier="consented",
                    now_utc=datetime.datetime(2026, 12, 18, 19, 0, 0),
                    out_dir=untouched,
                )
            self.assertEqual(ctx_ts.exception.code, "invalid_timestamp")
            self.assertFalse(untouched.exists())

            with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_tier:
                _CEREMONY.bootstrap_trust_root(
                    self.root_v1,
                    expected_fingerprint=fp.sha256,
                    trust_tier="untrusted-tier",
                    now_utc=NOW,
                    out_dir=untouched,
                )
            self.assertEqual(ctx_tier.exception.code, "invalid_trust_tier")
            self.assertFalse(untouched.exists())

    def test_rotation_rejects_corrupted_second_signature_and_bad_current_root(self) -> None:
        # Build v2 signed by r1 and r2, then flip a bit in r2's signature so only 1 valid sig remains.
        root_v2_good = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        doc = json.loads(root_v2_good.decode("utf-8"))
        sigs = doc["signatures"]
        bad_sig = sigs[1]["sig"]
        flipped = ("0" if bad_sig[-1] != "0" else "1")
        sigs[1]["sig"] = bad_sig[:-1] + flipped
        root_v2_tampered = _TUF.jcs_bytes(doc)

        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_corrupt:
            _CEREMONY.verify_root_rotation(self.root_v1, root_v2_tampered, now_utc=NOW)
        self.assertEqual(ctx_corrupt.exception.code, "rotation_quorum_failed")

        # Insufficiently signed current root (1-of-3) is refused as a rotation anchor.
        root_v1_weak = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s,),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_weak:
            _CEREMONY.verify_root_rotation(root_v1_weak, root_v2_good, now_utc=NOW)
        self.assertEqual(ctx_weak.exception.code, "threshold_not_met")

    def test_d42_orphan_key_addition_or_orphan_only_removal_refused(self) -> None:
        # Add an unreferenced orphan key to signed.keys in v2 -> MUST fail closed as non-restrictive.
        doc_v1 = json.loads(self.root_v1.decode("utf-8"))
        orphan_pub_hex = self.t3_k.split(":", 1)[1]
        signed_with_orphan = dict(doc_v1["signed"])
        signed_with_orphan["version"] = 2
        signed_with_orphan["keys"] = {
            **doc_v1["signed"]["keys"],
            self.t3_k: {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": orphan_pub_hex}},
        }
        root_v2_add_orphan = _TUF.sign_tuf_metadata("root", signed_with_orphan, (self.r1_s, self.r2_s))
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_add:
            _CEREMONY.verify_emergency_restriction(self.root_v1, root_v2_add_orphan, now_utc=NOW)
        self.assertEqual(ctx_add.exception.code, "non_restrictive_change_requires_consent")

        # Conversely, removing ONLY an unreferenced orphan key without changing any role/threshold/expiry is a no-op.
        signed_v1_with_orphan = dict(signed_with_orphan)
        signed_v1_with_orphan["version"] = 1
        root_v1_orphan = _TUF.sign_tuf_metadata("root", signed_v1_with_orphan, (self.r1_s, self.r2_s))
        root_v2_drop_orphan_only = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_noop:
            _CEREMONY.verify_emergency_restriction(root_v1_orphan, root_v2_drop_orphan_only, now_utc=NOW)
        self.assertEqual(ctx_noop.exception.code, "no_op_emergency_restriction")

    # ------------------------------------------------------------------
    # 5. Isolated CLI End-to-End Tests (`python3 -I -S -W error`)
    # ------------------------------------------------------------------

    def test_cli_end_to_end_isolated(self) -> None:
        script = REPO / "tools" / "tuf_ceremony.py"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            r1_path = td_p / "1.root.json"
            r1_path.write_bytes(self.root_v1)

            # 1. fingerprint
            res_fp = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script), "fingerprint", "--root", os.fspath(r1_path), "--verify-signatures", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_fp.returncode, 0, msg=res_fp.stderr)
            fp_json = json.loads(res_fp.stdout)
            self.assertTrue(fp_json["ok"])
            self.assertEqual(fp_json["version"], 1)

            # 2. bootstrap via --expected-fingerprint-file (DC-20 machine-assisted)
            fp_file = td_p / "oob.fingerprint.txt"
            fp_file.write_text(fp_json["sas"] + "\n", encoding="utf-8")
            out_dir = td_p / "enrolled"
            res_bs = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "bootstrap",
                    "--root", os.fspath(r1_path),
                    "--expected-fingerprint-file", os.fspath(fp_file),
                    "--trust-tier", "consented",
                    "--now", NOW_STR,
                    "--out-dir", os.fspath(out_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bs.returncode, 0, msg=res_bs.stderr)
            bs_json = json.loads(res_bs.stdout)
            self.assertTrue(bs_json["ok"])
            self.assertEqual(bs_json["receipt"]["fingerprint_mode"], "sas")

            # 3. bootstrap TOFU refusal via CLI writes nothing
            refused_dir = td_p / "refused-tofu"
            res_tofu = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "bootstrap",
                    "--root", os.fspath(r1_path),
                    "--trust-tier", "consented",
                    "--now", NOW_STR,
                    "--out-dir", os.fspath(refused_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_tofu.returncode, 1)
            self.assertEqual(json.loads(res_tofu.stdout)["code"], "tofu_forbidden")
            self.assertFalse(refused_dir.exists())

            # 4. verify-rotation
            roles_v2_rot = {
                **self.roles_v1,
                "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k, self.r4_k), threshold=2),
            }
            r2_rot_path = td_p / "2.root.rot.json"
            r2_rot_path.write_bytes(
                _TUF.build_root_metadata(
                    version=2,
                    expires=self.exp_v1,
                    roles=roles_v2_rot,
                    signers=(self.r1_s, self.r2_s, self.r4_s),
                )
            )
            res_rot = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "verify-rotation",
                    "--current-root", os.fspath(r1_path),
                    "--next-root", os.fspath(r2_rot_path),
                    "--now", NOW_STR,
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_rot.returncode, 0, msg=res_rot.stderr)
            self.assertTrue(json.loads(res_rot.stdout)["ok"])

            # 5. verify-emergency-restriction refuses the key-adding rotation above
            res_em_fail = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "verify-emergency-restriction",
                    "--current-root", os.fspath(r1_path),
                    "--next-root", os.fspath(r2_rot_path),
                    "--now", NOW_STR,
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_em_fail.returncode, 1)
            self.assertEqual(
                json.loads(res_em_fail.stdout)["code"],
                "non_restrictive_change_requires_consent",
            )

            # 6. verify-emergency-restriction accepts strictly restrictive revocation
            roles_v2_em = {
                **self.roles_v1,
                "targets": _TUF.TufRoleSpec(keyids=(self.t2_k,), threshold=1),
            }
            r2_em_path = td_p / "2.root.em.json"
            r2_em_path.write_bytes(
                _TUF.build_root_metadata(
                    version=2,
                    expires=self.exp_v1,
                    roles=roles_v2_em,
                    signers=(self.r1_s, self.r2_s),
                )
            )
            res_em_ok = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "verify-emergency-restriction",
                    "--current-root", os.fspath(r1_path),
                    "--next-root", os.fspath(r2_em_path),
                    "--now", NOW_STR,
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_em_ok.returncode, 0, msg=res_em_ok.stderr)
            em_ok_json = json.loads(res_em_ok.stdout)
            self.assertTrue(em_ok_json["ok"])
            self.assertTrue(em_ok_json["strictly_restrictive"])
            self.assertFalse(em_ok_json["requires_owner_consent"])

            # 7. CLI fingerprint_mismatch must NEVER echo untrusted candidate SHA-256 or SAS
            mismatch_dir = td_p / "refused-mismatch"
            other_root = _TUF.build_root_metadata(
                version=1,
                expires=self.exp_v1,
                roles=self.roles_v1,
                signers=(self.r2_s, self.r3_s),
            )
            other_fp = _CEREMONY.compute_root_fingerprint(other_root)
            res_mm = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "bootstrap",
                    "--root", os.fspath(r1_path),
                    "--expected-fingerprint", other_fp.sas,
                    "--trust-tier", "consented",
                    "--now", NOW_STR,
                    "--out-dir", os.fspath(mismatch_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_mm.returncode, 1)
            self.assertEqual(json.loads(res_mm.stdout)["code"], "fingerprint_mismatch")
            self.assertFalse(mismatch_dir.exists())
            combined_mm = res_mm.stdout + "\n" + res_mm.stderr
            self.assertNotIn(fp_json["sha256"], combined_mm.lower())
            self.assertNotIn(fp_json["grouped_sha256"], combined_mm.upper())
            self.assertNotIn(fp_json["sas"], combined_mm.upper())

            # 8. CLI quorum floor refuses self-signed 1-of-1 root on bootstrap and 2->1 rotation
            roles_1of1 = {
                **self.roles_v1,
                "root": _TUF.TufRoleSpec(keyids=(self.r1_k,), threshold=1),
            }
            r1_1of1_bytes = _TUF.build_root_metadata(
                version=1,
                expires=self.exp_v1,
                roles=roles_1of1,
                signers=(self.r1_s,),
            )
            r1_1of1_fp = _CEREMONY.compute_root_fingerprint(r1_1of1_bytes)
            r1_1of1_path = td_p / "1.root.1of1.json"
            r1_1of1_path.write_bytes(r1_1of1_bytes)
            quorum_dir = td_p / "refused-quorum"
            res_q = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "bootstrap",
                    "--root", os.fspath(r1_1of1_path),
                    "--expected-fingerprint", r1_1of1_fp.sha256_prefixed,
                    "--trust-tier", "consented",
                    "--now", NOW_STR,
                    "--out-dir", os.fspath(quorum_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_q.returncode, 1)
            self.assertEqual(json.loads(res_q.stdout)["code"], "root_quorum_floor_violated")
            self.assertFalse(quorum_dir.exists())

            # Consented CLI also refuses --min-root-threshold 1
            res_q_relax = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "bootstrap",
                    "--root", os.fspath(r1_1of1_path),
                    "--expected-fingerprint", r1_1of1_fp.sha256_prefixed,
                    "--trust-tier", "consented",
                    "--min-root-threshold", "1",
                    "--now", NOW_STR,
                    "--out-dir", os.fspath(quorum_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_q_relax.returncode, 1)
            self.assertEqual(json.loads(res_q_relax.stdout)["code"], "root_quorum_floor_violated")
            self.assertFalse(quorum_dir.exists())

            # verify-rotation CLI refuses dropping 2-of-3 -> 1-of-2
            roles_v2_drop1 = {
                **self.roles_v1,
                "root": _TUF.TufRoleSpec(keyids=(self.r1_k, self.r2_k), threshold=1),
            }
            r2_drop1_path = td_p / "2.root.drop1.json"
            r2_drop1_path.write_bytes(
                _TUF.build_root_metadata(
                    version=2,
                    expires=self.exp_v1,
                    roles=roles_v2_drop1,
                    signers=(self.r1_s, self.r2_s),
                )
            )
            res_rot_drop = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-B", "-W", "error", os.fspath(script),
                    "verify-rotation",
                    "--current-root", os.fspath(r1_path),
                    "--next-root", os.fspath(r2_drop1_path),
                    "--now", NOW_STR,
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_rot_drop.returncode, 1)
            self.assertEqual(json.loads(res_rot_drop.stdout)["code"], "root_quorum_floor_violated")

    def test_r1_b2_failed_overwrite_never_modifies_pinned_root(self) -> None:
        # Prepare a second distinct valid root (v2) to attempt overwriting v1.
        root_v2 = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        fp1 = _CEREMONY.compute_root_fingerprint(self.root_v1)
        fp2 = _CEREMONY.compute_root_fingerprint(root_v2)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "trust-root"
            _CEREMONY.bootstrap_trust_root(
                self.root_v1,
                expected_fingerprint=fp1.sha256,
                trust_tier="consented",
                now_utc=NOW,
                out_dir=out_dir,
            )
            old_root = (out_dir / "root.json").read_bytes()
            old_receipt = (out_dir / "ceremony-receipt.json").read_bytes()

            real_replace = os.replace
            calls = {"count": 0}

            def failing_on_root_replace(src, dst, *args, **kwargs):
                calls["count"] += 1
                if dst == "root.json":
                    raise OSError(errno.EIO, "injected root replace failure")
                return real_replace(src, dst, *args, **kwargs)

            with mock.patch.object(os, "replace", side_effect=failing_on_root_replace):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx:
                    _CEREMONY.bootstrap_trust_root(
                        root_v2,
                        expected_fingerprint=fp2.sha256,
                        trust_tier="consented",
                        now_utc=NOW,
                        out_dir=out_dir,
                        overwrite=True,
                    )
            self.assertEqual(ctx.exception.code, "filesystem_error")
            self.assertGreaterEqual(calls["count"], 2)
            # Pinned root.json MUST be untouched, receipt restored, and zero temp files left behind.
            self.assertEqual((out_dir / "root.json").read_bytes(), old_root)
            self.assertEqual((out_dir / "ceremony-receipt.json").read_bytes(), old_receipt)
            self.assertEqual(sorted(os.listdir(out_dir)), ["ceremony-receipt.json", "root.json"])

            # First-run injected failure on root.json replace leaves no root.json, no receipt, no tmp.
            fresh_dir = Path(td) / "fresh-fail"
            with mock.patch.object(os, "replace", side_effect=failing_on_root_replace):
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx2:
                    _CEREMONY.bootstrap_trust_root(
                        self.root_v1,
                        expected_fingerprint=fp1.sha256,
                        trust_tier="consented",
                        now_utc=NOW,
                        out_dir=fresh_dir,
                    )
            self.assertEqual(ctx2.exception.code, "filesystem_error")
            self.assertFalse((fresh_dir / "root.json").exists())
            self.assertFalse((fresh_dir / "ceremony-receipt.json").exists())
            self.assertEqual(os.listdir(fresh_dir), [])

    def test_r1_b3_root_emergency_key_overlap_refused(self) -> None:
        # Root sharing R1 with roles.emergency MUST be refused everywhere.
        roles_overlap = {
            **self.roles_v1,
            "emergency": _TUF.TufRoleSpec(keyids=(self.r1_k,), threshold=1),
        }
        root_overlap_v1 = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=roles_overlap,
            signers=(self.r1_s, self.r2_s),
        )
        root_overlap_v2 = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=roles_overlap,
            signers=(self.r1_s, self.r2_s),
        )
        fp_ov = _CEREMONY.compute_root_fingerprint(root_overlap_v1, verify_signatures=False)

        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_fp:
            _CEREMONY.compute_root_fingerprint(root_overlap_v1, verify_signatures=True)
        self.assertEqual(ctx_fp.exception.code, "root_emergency_key_overlap")

        with tempfile.TemporaryDirectory() as td:
            for tier in ("consented", "managed", "operator"):
                out_dir = Path(td) / f"overlap-{tier}"
                with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_bs:
                    _CEREMONY.bootstrap_trust_root(
                        root_overlap_v1,
                        expected_fingerprint=fp_ov.sha256,
                        trust_tier=tier,
                        now_utc=NOW,
                        out_dir=out_dir,
                    )
                self.assertEqual(ctx_bs.exception.code, "root_emergency_key_overlap")
                self.assertFalse(out_dir.exists())

        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_rot_nxt:
            _CEREMONY.verify_root_rotation(self.root_v1, root_overlap_v2, now_utc=NOW)
        self.assertEqual(ctx_rot_nxt.exception.code, "root_emergency_key_overlap")

        root_clean_v2 = _TUF.build_root_metadata(
            version=2,
            expires=self.exp_v1,
            roles=self.roles_v1,
            signers=(self.r1_s, self.r2_s),
        )
        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_rot_cur:
            _CEREMONY.verify_root_rotation(root_overlap_v1, root_clean_v2, now_utc=NOW)
        self.assertEqual(ctx_rot_cur.exception.code, "root_emergency_key_overlap")

        with self.assertRaises(_CEREMONY.TufCeremonyError) as ctx_em:
            _CEREMONY.verify_emergency_restriction(root_overlap_v1, root_clean_v2, now_utc=NOW)
        self.assertEqual(ctx_em.exception.code, "root_emergency_key_overlap")

        # Distinct non-overlapping emergency key is accepted cleanly.
        _em_s, em_k = _mk_ephemeral_signer()
        roles_disjoint = {
            **self.roles_v1,
            "emergency": _TUF.TufRoleSpec(keyids=(em_k,), threshold=1),
        }
        root_disjoint_v1 = _TUF.build_root_metadata(
            version=1,
            expires=self.exp_v1,
            roles=roles_disjoint,
            signers=(self.r1_s, self.r2_s),
        )
        fp_ok = _CEREMONY.compute_root_fingerprint(root_disjoint_v1, verify_signatures=True)
        self.assertEqual(fp_ok.version, 1)


if __name__ == "__main__":
    unittest.main()
