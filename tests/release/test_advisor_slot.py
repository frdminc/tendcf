"""Hermetic pure-stdlib tests for Stage 16 consented-tier advisor slot adapter (`tools/advisor_slot.py`).

Run under strict bare-host isolation:
    python3 -I -S -W error -m unittest discover -s tests/release -p 'test_advisor_slot.py' -v

Generates all Ed25519 keys ephemerally at runtime via `secrets.token_bytes(32)`
(zero static secret literals).
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import unittest
from pathlib import Path
from typing import Any, Callable


REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


ADVISOR_SLOT = _load_module("_test_advisor_slot_mod", REPO_ROOT / "tools" / "advisor_slot.py")
TEST_SIGNER = _load_module(
    "_test_advisor_slot_ed25519", REPO_ROOT / "tests" / "approval" / "_ed25519_test_signer.py"
)


def _gen_ephemeral_keypair() -> tuple[bytes, str]:
    """Generate an ephemeral RFC 8032 Ed25519 seed and `ed25519:<64hex>` key_id at runtime."""
    seed = secrets.token_bytes(32)
    pub = TEST_SIGNER.public_key_from_seed(seed)
    return seed, "ed25519:" + pub.hex()


def _sign_response(payload_without_sig: dict[str, Any], seed: bytes) -> dict[str, Any]:
    """Sign a DC-5 advisor response using domain-separated RFC 8785 JCS bytes."""
    unsigned = {k: v for k, v in payload_without_sig.items() if k != "signature"}
    msg = ADVISOR_SLOT.response_signing_payload(unsigned)
    sig_raw = TEST_SIGNER.sign(seed, msg)
    signed = dict(unsigned)
    signed["signature"] = "ed25519-sig:" + sig_raw.hex()
    return signed


def _make_signed_response_bytes(
    offer: Any,
    *,
    seed: bytes,
    signer_id: str,
    verdict: str = "accept",
    issued_utc: str = "2026-12-18T12:00:00Z",
    expires_utc: str = "2026-12-18T12:15:00Z",
    sig_alg: str = "ed25519",
    overrides: dict[str, Any] | None = None,
    omit_fields: set[str] | None = None,
) -> bytes:
    body: dict[str, Any] = {
        "protocol_version": ADVISOR_SLOT.PROTOCOL_VERSION,
        "operation_kind": offer.operation_kind,
        "host_id": offer.host_id,
        "baseline_goal_sha256": offer.baseline_goal_sha256,
        "proposed_goal_sha256": offer.proposed_goal_sha256,
        "goal_diff_sha256": offer.goal_diff_sha256,
        "device_nonce": offer.device_nonce,
        "verdict": verdict,
        "issued_utc": issued_utc,
        "expires_utc": expires_utc,
        "signer": signer_id,
        "sig_alg": sig_alg,
    }
    if offer.briefing_sha256 is not None:
        body["briefing_sha256"] = offer.briefing_sha256
    if overrides:
        body.update(overrides)
    if omit_fields:
        for field in omit_fields:
            body.pop(field, None)
    signed = _sign_response(body, seed)
    return ADVISOR_SLOT.jcs_bytes(signed)


class _EphemeralUnixAdvisorServer:
    """Hermetic single-shot or multi-shot AF_UNIX advisor server for local socket tests."""

    def __init__(
        self,
        socket_path: Path,
        handler: Callable[[bytes, socket.socket], bytes | None],
        *,
        socket_mode: int = 0o600,
        max_connections: int = 1,
    ) -> None:
        self.socket_path = socket_path
        self._handler = handler
        self._max_connections = max_connections
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server_sock.bind(os.fspath(socket_path))
        os.chmod(socket_path, socket_mode)
        self._server_sock.listen(4)
        self._server_sock.settimeout(0.2)
        self.received_offers: list[bytes] = []
        self.errors: list[Exception] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()
        self._ready.wait(timeout=2.0)

    def _serve(self) -> None:
        self._ready.set()
        handled = 0
        try:
            while not self._stop.is_set() and handled < self._max_connections:
                try:
                    conn, _ = self._server_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                handled += 1
                with conn:
                    conn.settimeout(2.0)
                    chunks: list[bytes] = []
                    try:
                        while True:
                            buf = conn.recv(4096)
                            if not buf:
                                break
                            chunks.append(buf)
                            if b"\n" in buf:
                                break
                        raw_offer = b"".join(chunks).strip()
                        self.received_offers.append(raw_offer)
                        resp = self._handler(raw_offer, conn)
                        if resp is not None:
                            conn.sendall(resp)
                    except (OSError, ValueError, RuntimeError) as exc:  # pragma: no cover - test diagnostics
                        self.errors.append(exc)
        finally:
            try:
                self._server_sock.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._server_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3.0)


class AdvisorSlotTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.host_seed, self.host_id = _gen_ephemeral_keypair()
        self.advisor_seed, self.advisor_key_id = _gen_ephemeral_keypair()
        self.other_seed, self.other_key_id = _gen_ephemeral_keypair()
        self.revoked_seed, self.revoked_key_id = _gen_ephemeral_keypair()
        self.wrong_role_seed, self.wrong_role_key_id = _gen_ephemeral_keypair()
        self.other_host_seed, self.other_host_id = _gen_ephemeral_keypair()

        self.now_utc = "2026-12-18T12:05:00Z"
        self.issued_utc = "2026-12-18T12:00:00Z"
        self.expires_utc = "2026-12-18T12:15:00Z"

        self.registry = ADVISOR_SLOT.AdvisorKeyRegistry(
            [
                ADVISOR_SLOT.EnrolledAdvisorKey(
                    key_id=self.advisor_key_id,
                    role="advisor",
                    state="present",
                    host_id=self.host_id,
                ),
                ADVISOR_SLOT.EnrolledAdvisorKey(
                    key_id=self.revoked_key_id,
                    role="advisor",
                    state="revoked",
                    host_id=self.host_id,
                ),
                ADVISOR_SLOT.EnrolledAdvisorKey(
                    key_id=self.wrong_role_key_id,
                    role="covered-signer",
                    state="present",
                    host_id=self.host_id,
                ),
            ]
        )

        self.baseline_goal = {
            "schema_version": 11,
            "host": self.host_id,
            "domains": {
                "device-trust": {
                    "coverage": "comprehensive",
                    "entries": {
                        "advisor-key": {
                            self.advisor_key_id: {"state": "present", "role": "covered-signer"},
                            self.revoked_key_id: {"state": "absent", "role": "covered-signer"},
                            self.wrong_role_key_id: {"state": "present", "role": "owner"},
                        }
                    },
                }
            },
        }
        self.proposed_goal = {
            "schema_version": 11,
            "host": self.host_id,
            "domains": {
                "device-trust": self.baseline_goal["domains"]["device-trust"],
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {
                            "com.example.demo": {"state": "present"},
                        }
                    },
                },
            },
        }
        self.goal_diff = {
            "schema_version": 11,
            "host": self.host_id,
            "baseline_sha256": ADVISOR_SLOT.canonical_sha256(self.baseline_goal),
            "proposed_sha256": ADVISOR_SLOT.canonical_sha256(self.proposed_goal),
            "hunks": {
                "supervision": {
                    "service": {
                        "com.example.demo": {"new": {"state": "present"}},
                    }
                }
            },
        }
        self.briefing_bytes = b"Diff summary: add service com.example.demo\n"
        self.offer = ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
            baseline_goal=self.baseline_goal,
            proposed_goal=self.proposed_goal,
            goal_diff=self.goal_diff,
            host_id=self.host_id,
            expires_utc=self.expires_utc,
            operation_kind="install",
            briefing_bytes=self.briefing_bytes,
            require_briefing=True,
        )

    def _make_temp_socket_dir(self) -> Path:
        td = tempfile.TemporaryDirectory(prefix="tcf-adv-")
        self.addCleanup(td.cleanup)
        p = Path(td.name)
        os.chmod(p, 0o700)
        return p

    # ------------------------------------------------------------------
    # 1. AdmissionOffer canonical construction & prose/secret exclusion
    # ------------------------------------------------------------------

    def test_offer_contains_only_canonical_digests_never_prose_or_secrets(self) -> None:
        wire = self.offer.to_wire_dict()
        expected_keys = {
            "protocol_version",
            "operation_kind",
            "host_id",
            "baseline_goal_sha256",
            "proposed_goal_sha256",
            "goal_diff_sha256",
            "device_nonce",
            "expires_utc",
            "briefing_sha256",
        }
        self.assertEqual(set(wire), expected_keys)
        self.assertEqual(wire["baseline_goal_sha256"], ADVISOR_SLOT.canonical_sha256(self.baseline_goal))
        self.assertEqual(wire["proposed_goal_sha256"], ADVISOR_SLOT.canonical_sha256(self.proposed_goal))
        self.assertEqual(wire["goal_diff_sha256"], ADVISOR_SLOT.canonical_sha256(self.goal_diff))
        self.assertEqual(wire["briefing_sha256"], ADVISOR_SLOT.sha256_prefixed(self.briefing_bytes))
        raw = self.offer.to_wire_bytes()
        self.assertNotIn(b"Diff summary", raw)
        roundtrip = ADVISOR_SLOT.AdmissionOffer.from_wire_bytes(raw, require_briefing=True)
        self.assertEqual(roundtrip, self.offer)

    def test_offer_refuses_author_prose_secrets_and_mismatched_artifacts(self) -> None:
        base = self.offer.to_wire_dict()
        for forbidden_field in ("author_prose", "commit_message", "host_secret", "prompt", "private_key"):
            bad = dict(base)
            bad[forbidden_field] = "untrusted"
            with self.assertRaises(ADVISOR_SLOT.AdvisorOfferError):
                ADVISOR_SLOT.AdmissionOffer.from_wire_dict(bad)

        bad_diff = dict(self.goal_diff)
        bad_diff["proposed_sha256"] = "sha256:" + "0" * 64
        with self.assertRaises(ADVISOR_SLOT.AdvisorOfferError):
            ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
                baseline_goal=self.baseline_goal,
                proposed_goal=self.proposed_goal,
                goal_diff=bad_diff,
                host_id=self.host_id,
                expires_utc=self.expires_utc,
            )

        with self.assertRaises(ADVISOR_SLOT.AdvisorOfferError):
            ADVISOR_SLOT.AdmissionOffer(
                host_id=self.host_id,
                baseline_goal_sha256=self.offer.baseline_goal_sha256,
                proposed_goal_sha256=self.offer.proposed_goal_sha256,
                goal_diff_sha256=self.offer.goal_diff_sha256,
                device_nonce=ADVISOR_SLOT.generate_device_nonce(),
                expires_utc=self.expires_utc,
                briefing_sha256=None,
                require_briefing=True,
            )

    # ------------------------------------------------------------------
    # 2. Signed accept / reject / withdraw over Callable & Unix socket
    # ------------------------------------------------------------------

    def test_callable_transport_signed_accept_reject_withdraw(self) -> None:
        # accept
        def _accept_handler(offer_bytes: bytes) -> bytes:
            parsed = ADVISOR_SLOT.AdmissionOffer.from_wire_bytes(offer_bytes, require_briefing=True)
            return _make_signed_response_bytes(
                parsed,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="accept",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
            )

        client = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.CallableAdvisorTransport(_accept_handler),
            self.registry,
        )
        verdict = client.consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(verdict.decision, "accept")
        self.assertEqual(verdict.reason_code, "advisor_accepted")
        self.assertFalse(verdict.authorizes_apply)
        self.assertEqual(verdict.enforcement_authority, "tendcf-validate")
        self.assertIsNotNone(verdict.executor_handoff)
        self.assertFalse(verdict.executor_handoff["authorizes_apply"])
        self.assertEqual(verdict.executor_handoff["enforcement_authority"], "tendcf-validate")
        self.assertTrue(verdict.executor_handoff["all_or_nothing"])
        self.assertEqual(verdict.executor_handoff["briefing_sha256"], self.offer.briefing_sha256)

        # reject without rejected_hunks
        def _reject_plain(offer_bytes: bytes) -> bytes:
            parsed = ADVISOR_SLOT.AdmissionOffer.from_wire_bytes(offer_bytes, require_briefing=True)
            return _make_signed_response_bytes(
                parsed,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="reject",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
            )

        v_rej_plain = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.CallableAdvisorTransport(_reject_plain), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_rej_plain.decision, "reject")
        self.assertEqual(v_rej_plain.reason_code, "advisor_rejected")
        self.assertEqual(v_rej_plain.rejected_hunks, ())
        self.assertFalse(v_rej_plain.authorizes_apply)

        # reject with rejected_hunks annotation
        hunks = ["hunks/supervision/service/com.example.demo"]

        def _reject_hunks(offer_bytes: bytes) -> bytes:
            parsed = ADVISOR_SLOT.AdmissionOffer.from_wire_bytes(offer_bytes, require_briefing=True)
            return _make_signed_response_bytes(
                parsed,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="reject",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
                overrides={"rejected_hunks": hunks, "reason": "unexpected service unit"},
            )

        v_rej_hunks = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.CallableAdvisorTransport(_reject_hunks), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_rej_hunks.decision, "reject")
        self.assertEqual(v_rej_hunks.rejected_hunks, tuple(hunks))
        self.assertEqual(v_rej_hunks.reason, "unexpected service unit")
        self.assertFalse(v_rej_hunks.authorizes_apply)

        # withdraw
        def _withdraw(offer_bytes: bytes) -> bytes:
            parsed = ADVISOR_SLOT.AdmissionOffer.from_wire_bytes(offer_bytes, require_briefing=True)
            return _make_signed_response_bytes(
                parsed,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="withdraw",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
            )

        v_wd = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.CallableAdvisorTransport(_withdraw), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_wd.decision, "withdraw")
        self.assertEqual(v_wd.reason_code, "advisor_withdrawn")
        self.assertFalse(v_wd.authorizes_apply)
        self.assertIsNone(v_wd.executor_handoff)

    def test_unix_socket_transport_accept_reject_withdraw(self) -> None:
        sock_dir = self._make_temp_socket_dir()
        sock_path = sock_dir / "advisor.sock"
        verdicts_to_send = [
            ("accept", None),
            ("reject", {"rejected_hunks": ["hunks/supervision/service/com.example.demo"]}),
            ("withdraw", None),
        ]
        idx = {"n": 0}

        def _handler(raw_offer: bytes, _conn: socket.socket) -> bytes:
            parsed = ADVISOR_SLOT.AdmissionOffer.from_wire_bytes(raw_offer, require_briefing=True)
            verdict_kind, extra = verdicts_to_send[idx["n"]]
            idx["n"] += 1
            return _make_signed_response_bytes(
                parsed,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict=verdict_kind,
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
                overrides=extra,
            )

        server = _EphemeralUnixAdvisorServer(sock_path, _handler, max_connections=3)
        server.start()
        self.addCleanup(server.close)

        transport = ADVISOR_SLOT.UnixSocketAdvisorTransport(sock_path)
        client = ADVISOR_SLOT.AdvisorSlotClient(transport, self.registry, timeout_seconds=3.0)

        v1 = client.consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v1.decision, "accept")
        self.assertFalse(v1.authorizes_apply)

        v2 = client.consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v2.decision, "reject")
        self.assertEqual(v2.rejected_hunks, ("hunks/supervision/service/com.example.demo",))

        v3 = client.consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v3.decision, "withdraw")
        self.assertIsNone(v3.executor_handoff)
        self.assertEqual(server.errors, [])

    # ------------------------------------------------------------------
    # 3. §9.3 All-or-nothing accept & rejected_hunks bounds
    # ------------------------------------------------------------------

    def test_accept_partial_hunk_selection_refused_fail_closed(self) -> None:
        for partial_field, partial_val in (
            ("accepted_hunks", ["hunks/supervision/service/com.example.demo"]),
            ("rejected_hunks", ["hunks/supervision/service/com.example.demo"]),
            ("selected_hunks", ["hunks/supervision/service/com.example.demo"]),
            ("partial_hunks", ["hunks/supervision/service/com.example.demo"]),
            ("partial_accept", True),
            ("refused", ["hunks/supervision/service/com.example.demo"]),
            ("hunks", ["hunks/supervision/service/com.example.demo"]),
        ):
            raw = _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="accept",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
                overrides={partial_field: partial_val},
            )
            verdict = ADVISOR_SLOT.verify_advisor_response(
                raw, self.offer, self.registry, now_utc=self.now_utc
            )
            self.assertEqual(verdict.decision, "deny", msg=f"field={partial_field}")
            self.assertEqual(verdict.reason_code, "advisor_invalid_response", msg=f"field={partial_field}")
            self.assertIn("§9.3", verdict.detail)

    def test_withdraw_with_rejected_hunks_and_invalid_rejected_hunks_refused(self) -> None:
        bad_wd = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            verdict="withdraw",
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
            overrides={"rejected_hunks": ["hunks/supervision/service/com.example.demo"]},
        )
        v_wd = ADVISOR_SLOT.verify_advisor_response(
            bad_wd, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_wd.decision, "deny")
        self.assertEqual(v_wd.reason_code, "advisor_invalid_response")

        bad_hunk_cases = [
            [],
            ["hunks/a/b/c", "hunks/a/b/c"],  # duplicate
            [""],  # empty
            ["hunks/a/b/\nnewline"],  # control char
            [" leading-space"],  # whitespace padding
            ["hunks/x/" + ("a" * ADVISOR_SLOT.MAX_HUNK_PATH_LEN)],  # overlong
            [f"hunks/d/s/id-{i}" for i in range(ADVISOR_SLOT.MAX_REJECTED_HUNKS + 1)],  # too many
        ]
        for case in bad_hunk_cases:
            raw = _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="reject",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
                overrides={"rejected_hunks": case},
            )
            v = ADVISOR_SLOT.verify_advisor_response(
                raw, self.offer, self.registry, now_utc=self.now_utc
            )
            self.assertEqual(v.decision, "deny", msg=f"case_len={len(case)}")
            self.assertEqual(v.reason_code, "advisor_invalid_response")

    # ------------------------------------------------------------------
    # 4. Adversarial forgery, key trust, binding, freshness, JSON parse
    # ------------------------------------------------------------------

    def test_forged_signature_domain_separation_and_malleable_s_refused(self) -> None:
        valid_bytes = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            verdict="accept",
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        doc = json.loads(valid_bytes.decode("utf-8"))

        # 1) Bit-flipped signature
        sig_bytes = bytearray(bytes.fromhex(doc["signature"].split(":", 1)[1]))
        sig_bytes[0] ^= 0x01
        forged = dict(doc)
        forged["signature"] = "ed25519-sig:" + bytes(sig_bytes).hex()
        v_forged = ADVISOR_SLOT.verify_advisor_response(
            ADVISOR_SLOT.jcs_bytes(forged), self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_forged.decision, "deny")
        self.assertEqual(v_forged.reason_code, "advisor_signature_invalid")

        # 2) Non-canonical S >= L signature
        r_part = bytes(bytes.fromhex(doc["signature"].split(":", 1)[1])[:32])
        s_val = int.from_bytes(bytes.fromhex(doc["signature"].split(":", 1)[1])[32:], "little")
        s_plus_l = (s_val + TEST_SIGNER.ED25519_L).to_bytes(32, "little")
        malleable = dict(doc)
        malleable["signature"] = "ed25519-sig:" + (r_part + s_plus_l).hex()
        v_mall = ADVISOR_SLOT.verify_advisor_response(
            ADVISOR_SLOT.jcs_bytes(malleable), self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_mall.decision, "deny")
        self.assertEqual(v_mall.reason_code, "advisor_signature_invalid")

        # 3) Missing domain prefix (raw JCS signed directly)
        unsigned = {k: v for k, v in doc.items() if k != "signature"}
        raw_sig = TEST_SIGNER.sign(self.advisor_seed, ADVISOR_SLOT.jcs_bytes(unsigned))
        no_domain = dict(unsigned)
        no_domain["signature"] = "ed25519-sig:" + raw_sig.hex()
        v_nodom = ADVISOR_SLOT.verify_advisor_response(
            ADVISOR_SLOT.jcs_bytes(no_domain), self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_nodom.decision, "deny")
        self.assertEqual(v_nodom.reason_code, "advisor_signature_invalid")

        # 4) Wrong domain prefix (cross-protocol TUF prefix)
        tuf_sig = TEST_SIGNER.sign(
            self.advisor_seed, b"tendcf-tuf-targets-v1\x00" + ADVISOR_SLOT.jcs_bytes(unsigned)
        )
        wrong_dom = dict(unsigned)
        wrong_dom["signature"] = "ed25519-sig:" + tuf_sig.hex()
        v_wdom = ADVISOR_SLOT.verify_advisor_response(
            ADVISOR_SLOT.jcs_bytes(wrong_dom), self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_wdom.decision, "deny")
        self.assertEqual(v_wdom.reason_code, "advisor_signature_invalid")

    def test_unenrolled_revoked_wrong_role_host_key_and_wrong_host_scope_refused(self) -> None:
        # Unenrolled key
        raw_unenrolled = _make_signed_response_bytes(
            self.offer,
            seed=self.other_seed,
            signer_id=self.other_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_unen = ADVISOR_SLOT.verify_advisor_response(
            raw_unenrolled, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_unen.decision, "deny")
        self.assertEqual(v_unen.reason_code, "advisor_signature_invalid")

        # Revoked key
        raw_revoked = _make_signed_response_bytes(
            self.offer,
            seed=self.revoked_seed,
            signer_id=self.revoked_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_rev = ADVISOR_SLOT.verify_advisor_response(
            raw_revoked, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_rev.decision, "deny")
        self.assertEqual(v_rev.reason_code, "advisor_signature_invalid")

        # Mismatched key role (covered-signer instead of advisor)
        raw_role = _make_signed_response_bytes(
            self.offer,
            seed=self.wrong_role_seed,
            signer_id=self.wrong_role_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_role = ADVISOR_SLOT.verify_advisor_response(
            raw_role, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_role.decision, "deny")
        self.assertEqual(v_role.reason_code, "advisor_signature_invalid")

        # Device's own host key attempting to sign (Item 10)
        raw_host = _make_signed_response_bytes(
            self.offer,
            seed=self.host_seed,
            signer_id=self.host_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_host = ADVISOR_SLOT.verify_advisor_response(
            raw_host, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_host.decision, "deny")
        self.assertEqual(v_host.reason_code, "advisor_signature_invalid")

        with self.assertRaises(ValueError):
            ADVISOR_SLOT.EnrolledAdvisorKey(
                key_id=self.host_id, role="advisor", state="present", host_id=self.host_id
            )

        # Enrolled advisor key scoped to a different host_id
        other_host_reg = ADVISOR_SLOT.AdvisorKeyRegistry(
            [
                ADVISOR_SLOT.EnrolledAdvisorKey(
                    key_id=self.advisor_key_id,
                    role="advisor",
                    state="present",
                    host_id=self.other_host_id,
                )
            ]
        )
        raw_valid = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_scope = ADVISOR_SLOT.verify_advisor_response(
            raw_valid, self.offer, other_host_reg, now_utc=self.now_utc
        )
        self.assertEqual(v_scope.decision, "deny")
        self.assertEqual(v_scope.reason_code, "advisor_signature_invalid")

    def test_baseline_goal_file_registry_bridge(self) -> None:
        reg = ADVISOR_SLOT.AdvisorKeyRegistry.from_baseline_goal_file(
            self.baseline_goal,
            self.host_id,
            expected_baseline_sha256=self.offer.baseline_goal_sha256,
        )
        # B1 Design A: Present covered-signer -> advisor (passes)
        raw_ok = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_ok = ADVISOR_SLOT.verify_advisor_response(raw_ok, self.offer, reg, now_utc=self.now_utc)
        self.assertEqual(v_ok.decision, "accept")

        # Absent covered-signer tombstone -> refused
        raw_abs = _make_signed_response_bytes(
            self.offer,
            seed=self.revoked_seed,
            signer_id=self.revoked_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        self.assertEqual(
            ADVISOR_SLOT.verify_advisor_response(raw_abs, self.offer, reg, now_utc=self.now_utc).reason_code,
            "advisor_signature_invalid",
        )

        # B1 Design A: owner key MUST NEVER sign AI advisor-slot responses -> refused
        raw_owner = _make_signed_response_bytes(
            self.offer,
            seed=self.wrong_role_seed,
            signer_id=self.wrong_role_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        self.assertEqual(
            ADVISOR_SLOT.verify_advisor_response(raw_owner, self.offer, reg, now_utc=self.now_utc).reason_code,
            "advisor_signature_invalid",
        )

        # B3: mismatched expected_baseline_sha256 -> refused fail-closed
        wrong_sha = "sha256:" + ("0" * 64)
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.AdvisorKeyRegistry.from_baseline_goal_file(
                self.baseline_goal,
                self.host_id,
                expected_baseline_sha256=wrong_sha,
            )

    def test_offer_binding_mismatches_refused(self) -> None:
        alt_hash = "sha256:" + hashlib.sha256(b"tampered").hexdigest()
        mismatch_cases = [
            {"host_id": self.other_host_id},
            {"operation_kind": "revocation"},
            {"baseline_goal_sha256": alt_hash},
            {"proposed_goal_sha256": alt_hash},
            {"goal_diff_sha256": alt_hash},
            {"device_nonce": ADVISOR_SLOT.generate_device_nonce()},
            {"briefing_sha256": alt_hash},
        ]
        for overrides in mismatch_cases:
            raw = _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
                overrides=overrides,
            )
            v = ADVISOR_SLOT.verify_advisor_response(
                raw, self.offer, self.registry, now_utc=self.now_utc
            )
            self.assertEqual(v.decision, "deny", msg=f"overrides={overrides}")
            self.assertEqual(v.reason_code, "advisor_invalid_response")

        # Missing required briefing_sha256
        raw_no_brief = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
            omit_fields={"briefing_sha256"},
        )
        v_nb = ADVISOR_SLOT.verify_advisor_response(
            raw_no_brief, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_nb.decision, "deny")
        self.assertEqual(v_nb.reason_code, "advisor_invalid_response")

        # Unexpected briefing_sha256 when offer has none
        offer_no_brief = ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
            baseline_goal=self.baseline_goal,
            proposed_goal=self.proposed_goal,
            goal_diff=self.goal_diff,
            host_id=self.host_id,
            expires_utc=self.expires_utc,
            briefing_bytes=None,
            require_briefing=False,
        )
        raw_extra_brief = _make_signed_response_bytes(
            offer_no_brief,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
            overrides={"briefing_sha256": alt_hash},
        )
        v_eb = ADVISOR_SLOT.verify_advisor_response(
            raw_extra_brief, offer_no_brief, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_eb.decision, "deny")
        self.assertEqual(v_eb.reason_code, "advisor_invalid_response")

    def test_freshness_expiry_and_future_issued_refused(self) -> None:
        raw_valid = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        # Expired (now == expires_utc is exclusive upper bound)
        v_eq = ADVISOR_SLOT.verify_advisor_response(
            raw_valid, self.offer, self.registry, now_utc=self.expires_utc
        )
        self.assertEqual(v_eq.decision, "deny")
        self.assertEqual(v_eq.reason_code, "advisor_offer_expired")

        # Expired (now > expires_utc)
        v_past = ADVISOR_SLOT.verify_advisor_response(
            raw_valid, self.offer, self.registry, now_utc="2026-12-18T12:20:00Z"
        )
        self.assertEqual(v_past.decision, "deny")
        self.assertEqual(v_past.reason_code, "advisor_offer_expired")

        # Future issued_utc > now_utc
        v_future = ADVISOR_SLOT.verify_advisor_response(
            raw_valid, self.offer, self.registry, now_utc="2026-12-18T11:59:59Z"
        )
        self.assertEqual(v_future.decision, "deny")
        self.assertEqual(v_future.reason_code, "advisor_invalid_response")

        # Response extends expires_utc past offer.expires_utc
        raw_ext = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc="2026-12-18T12:30:00Z",
        )
        v_ext = ADVISOR_SLOT.verify_advisor_response(
            raw_ext, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_ext.decision, "deny")
        self.assertEqual(v_ext.reason_code, "advisor_invalid_response")

    def test_duplicate_json_keys_malformed_non_nfc_and_oversized_refused(self) -> None:
        valid_bytes = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        # Duplicate JSON key injection
        dup_bytes = valid_bytes[:-1] + b',"verdict":"reject"}'
        v_dup = ADVISOR_SLOT.verify_advisor_response(
            dup_bytes, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_dup.decision, "deny")
        self.assertEqual(v_dup.reason_code, "advisor_invalid_response")
        self.assertIn("duplicate JSON key", v_dup.detail)

        # Oversized payload
        v_big = ADVISOR_SLOT.verify_advisor_response(
            valid_bytes,
            self.offer,
            self.registry,
            now_utc=self.now_utc,
            max_response_bytes=len(valid_bytes) - 1,
        )
        self.assertEqual(v_big.decision, "deny")
        self.assertEqual(v_big.reason_code, "advisor_invalid_response")

        # Invalid UTF-8, invalid JSON, non-object JSON, non-NFC string, NaN/Inf/float
        nfd_reason = unicodedata.normalize("NFD", "café")
        non_nfc = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
            overrides={"reason": nfd_reason},
        )
        for bad_raw in (
            b"\xff\xfe",
            b"{not-json",
            b'["array"]',
            b'{"verdict":"accept","x":NaN}',
            b'{"verdict":"accept","x":Infinity}',
            b'{"verdict":"accept","x":1.5}',
            non_nfc,
        ):
            v = ADVISOR_SLOT.verify_advisor_response(
                bad_raw, self.offer, self.registry, now_utc=self.now_utc
            )
            self.assertEqual(v.decision, "deny")
            self.assertEqual(v.reason_code, "advisor_invalid_response")

    def test_unsupported_sig_alg_and_naive_now_utc_rejected(self) -> None:
        raw_bad_alg = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
            sig_alg="rsa-pss",
        )
        v_alg = ADVISOR_SLOT.verify_advisor_response(
            raw_bad_alg, self.offer, self.registry, now_utc=self.now_utc
        )
        self.assertEqual(v_alg.decision, "deny")
        self.assertEqual(v_alg.reason_code, "advisor_signature_invalid")

        raw_ok = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        aware_now = datetime.datetime(2026, 12, 18, 12, 5, 0, tzinfo=datetime.timezone.utc)
        self.assertEqual(
            ADVISOR_SLOT.verify_advisor_response(
                raw_ok, self.offer, self.registry, now_utc=aware_now
            ).decision,
            "accept",
        )
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.verify_advisor_response(
                raw_ok,
                self.offer,
                self.registry,
                now_utc=datetime.datetime(2026, 12, 18, 12, 5, 0),
            )

    def test_callable_transport_failure_modes_fail_closed(self) -> None:
        def _raise_timeout(_b: bytes) -> bytes:
            raise TimeoutError("simulated timeout")

        def _raise_conn(_b: bytes) -> bytes:
            raise ConnectionRefusedError("simulated disconnect")

        def _slow_sleep(_b: bytes) -> bytes:
            time.sleep(0.12)
            return b"{}"

        cases = [
            (_raise_timeout, 1.0, 4096, "advisor_timeout"),
            (_slow_sleep, 0.05, 4096, "advisor_timeout"),
            (_raise_conn, 1.0, 4096, "advisor_unavailable"),
            (lambda _b: b"", 1.0, 4096, "advisor_unavailable"),
            (lambda _b: b"x" * 2048, 1.0, 512, "advisor_invalid_response"),
        ]
        for fn, timeout_s, max_b, expected_code in cases:
            client = ADVISOR_SLOT.AdvisorSlotClient(
                ADVISOR_SLOT.CallableAdvisorTransport(fn),
                self.registry,
                timeout_seconds=timeout_s,
                max_response_bytes=max_b,
            )
            v = client.consult(self.offer, now_utc=self.now_utc)
            self.assertEqual(v.decision, "deny", msg=f"expected={expected_code}")
            self.assertEqual(v.reason_code, expected_code)

    # ------------------------------------------------------------------
    # 5. Availability, timeout, permissions, SO_PEERCRED, & D42 revocation
    # ------------------------------------------------------------------

    def test_slow_unix_socket_timeout_fails_closed(self) -> None:
        sock_dir = self._make_temp_socket_dir()
        sock_path = sock_dir / "slow.sock"
        release = threading.Event()

        def _slow_handler(_raw: bytes, _conn: socket.socket) -> bytes | None:
            release.wait(timeout=2.0)
            return None

        server = _EphemeralUnixAdvisorServer(sock_path, _slow_handler)
        server.start()
        self.addCleanup(release.set)
        self.addCleanup(server.close)

        client = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(sock_path),
            self.registry,
            timeout_seconds=0.15,
        )
        verdict = client.consult(self.offer, now_utc=self.now_utc)
        release.set()
        self.assertEqual(verdict.decision, "deny")
        self.assertEqual(verdict.reason_code, "advisor_timeout")
        self.assertFalse(verdict.authorizes_apply)

    def test_unix_socket_missing_eof_oversized_and_bad_permissions_fail_closed(self) -> None:
        sock_dir = self._make_temp_socket_dir()

        # Missing socket -> advisor_unavailable
        missing_client = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(sock_dir / "missing.sock"),
            self.registry,
        )
        v_missing = missing_client.consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_missing.decision, "deny")
        self.assertEqual(v_missing.reason_code, "advisor_unavailable")

        # Stale socket (connection refused) -> advisor_unavailable
        stale_path = sock_dir / "stale.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(os.fspath(stale_path))
            os.chmod(stale_path, 0o600)
        v_stale = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(stale_path), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_stale.decision, "deny")
        self.assertEqual(v_stale.reason_code, "advisor_unavailable")

        # Immediate EOF -> advisor_unavailable
        eof_path = sock_dir / "eof.sock"
        eof_server = _EphemeralUnixAdvisorServer(eof_path, lambda _raw, _c: None)
        eof_server.start()
        self.addCleanup(eof_server.close)
        v_eof = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(eof_path), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_eof.decision, "deny")
        self.assertEqual(v_eof.reason_code, "advisor_unavailable")

        # Oversized stream -> advisor_invalid_response
        big_path = sock_dir / "big.sock"
        big_server = _EphemeralUnixAdvisorServer(big_path, lambda _raw, _c: b"x" * 2048)
        big_server.start()
        self.addCleanup(big_server.close)
        v_big = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(big_path),
            self.registry,
            max_response_bytes=512,
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_big.decision, "deny")
        self.assertEqual(v_big.reason_code, "advisor_invalid_response")

        # Symlink socket refused
        sym_path = sock_dir / "sym.sock"
        os.symlink(stale_path, sym_path)
        v_sym = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(sym_path), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_sym.decision, "deny")
        self.assertEqual(v_sym.reason_code, "advisor_unavailable")

        # Permissive 0o755 parent directory refused
        open_dir = sock_dir / "open_dir"
        open_dir.mkdir(mode=0o755)
        os.chmod(open_dir, 0o755)
        open_sock = open_dir / "adv.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(os.fspath(open_sock))
            os.chmod(open_sock, 0o600)
        v_perm = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(open_sock), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_perm.decision, "deny")
        self.assertEqual(v_perm.reason_code, "advisor_unavailable")
        self.assertIn("0o700", v_perm.detail)

        # Permissive 0o644 socket mode refused
        perm_sock = sock_dir / "perm.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(os.fspath(perm_sock))
            os.chmod(perm_sock, 0o644)
        v_smode = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(perm_sock), self.registry
        ).consult(self.offer, now_utc=self.now_utc)
        self.assertEqual(v_smode.decision, "deny")
        self.assertEqual(v_smode.reason_code, "advisor_unavailable")

    def test_linux_so_peercred_verification(self) -> None:
        if not hasattr(socket, "SO_PEERCRED"):
            self.skipTest("SO_PEERCRED not available on this platform")
        s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with s1, s2:
            creds = ADVISOR_SLOT._verify_linux_peercred(
                s1, expected_uid=os.geteuid(), expected_gid=os.getegid()
            )
            self.assertIsNotNone(creds)
            self.assertEqual(creds[1], os.geteuid())
            with self.assertRaises(ADVISOR_SLOT.AdvisorUnavailableError):
                ADVISOR_SLOT._verify_linux_peercred(
                    s1, expected_uid=os.geteuid() + 1, expected_gid=None
                )

    def test_d42_revocation_path_vs_install_fail_closed(self) -> None:
        sock_dir = self._make_temp_socket_dir()
        missing_client = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.UnixSocketAdvisorTransport(sock_dir / "down.sock"),
            self.registry,
        )
        rev_offer = ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
            baseline_goal=self.baseline_goal,
            proposed_goal=self.proposed_goal,
            goal_diff=self.goal_diff,
            host_id=self.host_id,
            expires_utc=self.expires_utc,
            operation_kind="revocation",
        )

        # 1) Revocation WITHOUT explicit caller_asserted_restrictive_revocation=True -> fails closed!
        v_unflagged = missing_client.consult(rev_offer, now_utc=self.now_utc)
        self.assertEqual(v_unflagged.decision, "deny")
        self.assertEqual(v_unflagged.reason_code, "advisor_unavailable")

        # 2) Revocation with non-bool truthy flag -> fails closed!
        v_truthy = missing_client.consult(
            rev_offer,
            now_utc=self.now_utc,
            caller_asserted_restrictive_revocation="yes",  # type: ignore[arg-type]
        )
        self.assertEqual(v_truthy.decision, "deny")
        self.assertEqual(v_truthy.reason_code, "advisor_unavailable")

        # 3) Revocation WITH explicit caller_asserted_restrictive_revocation=True -> unverified handoff
        v_rev_ok = missing_client.consult(
            rev_offer, now_utc=self.now_utc, caller_asserted_restrictive_revocation=True
        )
        self.assertEqual(v_rev_ok.decision, "revocation_permitted")
        self.assertEqual(v_rev_ok.reason_code, "advisor_unavailable_revocation_permitted")
        self.assertFalse(v_rev_ok.authorizes_apply)
        self.assertEqual(v_rev_ok.enforcement_authority, "tendcf-validate")
        self.assertIsNotNone(v_rev_ok.executor_handoff)
        self.assertEqual(v_rev_ok.executor_handoff["underlying_failure_code"], "advisor_unavailable")
        self.assertTrue(v_rev_ok.executor_handoff["caller_asserted_restrictive_revocation"])
        self.assertFalse(v_rev_ok.executor_handoff["restrictive_revocation_verified_by_slot"])
        self.assertNotIn("verified_restrictive_revocation", v_rev_ok.executor_handoff)
        self.assertEqual(
            v_rev_ok.executor_handoff["status"],
            "unverified_caller_asserted_revocation_executor_must_recompute",
        )

        # 3b) B4: Already-expired revocation offer MUST NEVER become revocation_permitted!
        v_rev_exp = missing_client.consult(
            rev_offer, now_utc="2026-12-18T12:20:00Z", caller_asserted_restrictive_revocation=True
        )
        self.assertEqual(v_rev_exp.decision, "deny")
        self.assertEqual(v_rev_exp.reason_code, "advisor_offer_expired")
        self.assertIsNone(v_rev_exp.executor_handoff)

        # 4) Install EVEN WITH caller_asserted_restrictive_revocation=True -> MUST NEVER permit!
        v_inst = missing_client.consult(
            self.offer, now_utc=self.now_utc, caller_asserted_restrictive_revocation=True
        )
        self.assertEqual(v_inst.decision, "deny")
        self.assertEqual(v_inst.reason_code, "advisor_unavailable")
        self.assertIsNone(v_inst.executor_handoff)

    # ------------------------------------------------------------------
    # 6. Structural non-authorization invariant & CLI execution
    # ------------------------------------------------------------------

    def test_verdict_structurally_forbids_direct_authorization(self) -> None:
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.AdvisorVerdict(
                decision="accept",
                reason_code="advisor_accepted",
                detail="test",
                host_id=self.host_id,
                operation_kind="install",
                baseline_goal_sha256=self.offer.baseline_goal_sha256,
                proposed_goal_sha256=self.offer.proposed_goal_sha256,
                goal_diff_sha256=self.offer.goal_diff_sha256,
                device_nonce=self.offer.device_nonce,
                authorizes_apply=True,
            )

        with self.assertRaises(ValueError):
            ADVISOR_SLOT.AdvisorVerdict(
                decision="accept",
                reason_code="advisor_accepted",
                detail="test",
                host_id=self.host_id,
                operation_kind="install",
                baseline_goal_sha256=self.offer.baseline_goal_sha256,
                proposed_goal_sha256=self.offer.proposed_goal_sha256,
                goal_diff_sha256=self.offer.goal_diff_sha256,
                device_nonce=self.offer.device_nonce,
                enforcement_authority="advisor-plugin",
            )

    def test_cli_verify_response_and_consult_socket(self) -> None:
        td = self._make_temp_socket_dir()
        offer_path = td / "offer.json"
        keys_path = td / "keys.json"
        goal_path = td / "baseline-goal.json"
        resp_ok_path = td / "resp_ok.json"
        resp_bad_path = td / "resp_bad.json"
        rev_offer_path = td / "rev-offer.json"

        offer_path.write_bytes(self.offer.to_wire_bytes())
        goal_path.write_bytes(ADVISOR_SLOT.jcs_bytes(self.baseline_goal))
        rev_offer = ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
            baseline_goal=self.baseline_goal,
            proposed_goal=self.proposed_goal,
            goal_diff=self.goal_diff,
            host_id=self.host_id,
            expires_utc=self.expires_utc,
            operation_kind="revocation",
        )
        rev_offer_path.write_bytes(rev_offer.to_wire_bytes())
        keys_path.write_text(
            json.dumps(
                {
                    "keys": [
                        {
                            "key_id": self.advisor_key_id,
                            "role": "advisor",
                            "state": "present",
                            "host_id": self.host_id,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        ok_bytes = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            verdict="accept",
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        resp_ok_path.write_bytes(ok_bytes)
        bad_bytes = _make_signed_response_bytes(
            self.offer,
            seed=self.other_seed,
            signer_id=self.other_key_id,
            verdict="accept",
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        resp_bad_path.write_bytes(bad_bytes)

        cli = [sys.executable, "-I", "-S", "-B", "-W", "error", str(REPO_ROOT / "tools" / "advisor_slot.py")]

        # 1) verify-response accept (with explicit --allow-unanchored-key-file) -> exit 0
        r_ok = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(resp_ok_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--now-utc",
                self.now_utc,
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)
        out_ok = json.loads(r_ok.stdout)
        self.assertEqual(out_ok["decision"], "accept")
        self.assertFalse(out_ok["authorizes_apply"])
        self.assertEqual(out_ok["enforcement_authority"], "tendcf-validate")

        # 1a) B3: flat JSON --keys WITHOUT --allow-unanchored-key-file fails closed -> exit 2
        r_unanchored = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(resp_ok_path),
                "--keys",
                str(keys_path),
                "--now-utc",
                self.now_utc,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_unanchored.returncode, 2)

        # 1b) verify-response with --keys-from-goal-file -> exit 0
        r_goal = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(resp_ok_path),
                "--keys",
                str(goal_path),
                "--keys-from-goal-file",
                "--now-utc",
                self.now_utc,
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_goal.returncode, 0, msg=r_goal.stderr)
        self.assertEqual(json.loads(r_goal.stdout)["decision"], "accept")

        # 2) verify-response unenrolled key -> exit 1 (deny)
        r_bad = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(resp_bad_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--now-utc",
                self.now_utc,
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_bad.returncode, 1, msg=r_bad.stderr)
        out_bad = json.loads(r_bad.stdout)
        self.assertEqual(out_bad["decision"], "deny")
        self.assertEqual(out_bad["reason_code"], "advisor_signature_invalid")

        # 2b) verify-response oversized file -> exit 1 (deny, advisor_invalid_response)
        r_big = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(resp_ok_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--now-utc",
                self.now_utc,
                "--max-response-bytes",
                "64",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_big.returncode, 1, msg=r_big.stderr)
        out_big = json.loads(r_big.stdout)
        self.assertEqual(out_big["decision"], "deny")
        self.assertEqual(out_big["reason_code"], "advisor_invalid_response")

        # 3) consult-socket live accept -> exit 0
        sock_path = td / "cli.sock"
        server = _EphemeralUnixAdvisorServer(sock_path, lambda _raw, _c: ok_bytes)
        server.start()
        self.addCleanup(server.close)
        r_sock = subprocess.run(
            [
                *cli,
                "consult-socket",
                "--socket",
                str(sock_path),
                "--offer",
                str(offer_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--now-utc",
                self.now_utc,
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_sock.returncode, 0, msg=r_sock.stderr)
        out_sock = json.loads(r_sock.stdout)
        self.assertEqual(out_sock["decision"], "accept")
        self.assertFalse(out_sock["authorizes_apply"])

        # 3b) consult-socket missing socket on D42 caller-asserted restrictive revocation -> exit 5 (H5)
        r_rev = subprocess.run(
            [
                *cli,
                "consult-socket",
                "--socket",
                str(td / "no-such.sock"),
                "--offer",
                str(rev_offer_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--now-utc",
                self.now_utc,
                "--caller-asserted-restrictive-revocation",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_rev.returncode, 5, msg=r_rev.stderr)
        out_rev = json.loads(r_rev.stdout)
        self.assertEqual(out_rev["decision"], "revocation_permitted")
        self.assertEqual(out_rev["reason_code"], "advisor_unavailable_revocation_permitted")
        self.assertFalse(out_rev["executor_handoff"]["restrictive_revocation_verified_by_slot"])

        # 4) verify-response invalid --now-utc -> exit 2
        r_err = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(resp_ok_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--now-utc",
                "not-a-timestamp",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_err.returncode, 2)

        # 5) consult-socket invalid --now-utc -> exit 2
        r_sock_err = subprocess.run(
            [
                *cli,
                "consult-socket",
                "--socket",
                str(sock_path),
                "--offer",
                str(offer_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--now-utc",
                "not-a-timestamp",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_sock_err.returncode, 2)

    def test_consult_refreshes_verification_clock_when_now_utc_omitted(self) -> None:
        orig_coerce = ADVISOR_SLOT._coerce_now_utc
        self.addCleanup(setattr, ADVISOR_SLOT, "_coerce_now_utc", orig_coerce)

        clock = [datetime.datetime(2026, 12, 18, 12, 5, 0, tzinfo=datetime.timezone.utc)]

        def _fake_coerce(now_utc: datetime.datetime | str | None) -> datetime.datetime:
            if now_utc is None:
                return clock[0]
            return orig_coerce(now_utc)

        ADVISOR_SLOT._coerce_now_utc = _fake_coerce

        # 1) Advisor responds in a later UTC second -> accepted when now_utc is omitted.
        def _respond_later_second(_offer_bytes: bytes) -> bytes:
            clock[0] = datetime.datetime(2026, 12, 18, 12, 5, 2, tzinfo=datetime.timezone.utc)
            return _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="accept",
                issued_utc="2026-12-18T12:05:02Z",
                expires_utc=self.expires_utc,
            )

        client_later = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.CallableAdvisorTransport(_respond_later_second),
            self.registry,
        )
        v_later = client_later.consult(self.offer)
        self.assertEqual(v_later.decision, "accept", msg=v_later.detail)
        self.assertEqual(v_later.reason_code, "advisor_accepted")

        # 2) Response expires during transport wait -> denied against refreshed clock.
        clock[0] = datetime.datetime(2026, 12, 18, 12, 5, 0, tzinfo=datetime.timezone.utc)

        def _respond_expired_during_wait(_offer_bytes: bytes) -> bytes:
            clock[0] = datetime.datetime(2026, 12, 18, 12, 5, 3, tzinfo=datetime.timezone.utc)
            return _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="accept",
                issued_utc="2026-12-18T12:05:00Z",
                expires_utc="2026-12-18T12:05:02Z",
            )

        client_expired = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.CallableAdvisorTransport(_respond_expired_during_wait),
            self.registry,
        )
        v_expired = client_expired.consult(self.offer)
        self.assertEqual(v_expired.decision, "deny")
        self.assertEqual(v_expired.reason_code, "advisor_invalid_response")
        self.assertIn("expired", v_expired.detail)

        # 3) Offer expires during transport wait -> denied against refreshed clock.
        clock[0] = datetime.datetime(2026, 12, 18, 12, 14, 59, tzinfo=datetime.timezone.utc)

        def _respond_offer_expired_during_wait(_offer_bytes: bytes) -> bytes:
            clock[0] = datetime.datetime(2026, 12, 18, 12, 15, 1, tzinfo=datetime.timezone.utc)
            return _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="accept",
                issued_utc="2026-12-18T12:14:59Z",
                expires_utc=self.expires_utc,
            )

        client_offer_exp = ADVISOR_SLOT.AdvisorSlotClient(
            ADVISOR_SLOT.CallableAdvisorTransport(_respond_offer_expired_during_wait),
            self.registry,
        )
        v_offer_exp = client_offer_exp.consult(self.offer)
        self.assertEqual(v_offer_exp.decision, "deny")
        self.assertEqual(v_offer_exp.reason_code, "advisor_offer_expired")
        self.assertIn("expired", v_offer_exp.detail)

        # 4) Explicit now_utc stays deterministic and is NOT refreshed after transport wait.
        clock[0] = datetime.datetime(2026, 12, 18, 12, 5, 0, tzinfo=datetime.timezone.utc)
        v_explicit = client_later.consult(self.offer, now_utc="2026-12-18T12:05:00Z")
        self.assertEqual(v_explicit.decision, "deny")
        self.assertEqual(v_explicit.reason_code, "advisor_invalid_response")
        self.assertIn("future", v_explicit.detail)

        # 5) R2 N1: Revocation offer expiring while transport stalls/fails MUST return `deny`
        # (`advisor_offer_expired`, handoff=None), NEVER `revocation_permitted` for a dead nonce!
        rev_offer = ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
            baseline_goal=self.baseline_goal,
            proposed_goal=self.proposed_goal,
            goal_diff=self.goal_diff,
            host_id=self.host_id,
            expires_utc=self.expires_utc,
            operation_kind="revocation",
        )
        for exc_cls in (
            ADVISOR_SLOT.AdvisorTimeoutError,
            ADVISOR_SLOT.AdvisorUnavailableError,
            ADVISOR_SLOT.AdvisorResponseOversizedError,
        ):
            clock[0] = datetime.datetime(2026, 12, 18, 12, 14, 59, tzinfo=datetime.timezone.utc)

            def _stall_then_fail(_offer_bytes: bytes, _exc_cls: type[Exception] = exc_cls) -> bytes:
                clock[0] = datetime.datetime(2026, 12, 18, 12, 15, 2, tzinfo=datetime.timezone.utc)
                raise _exc_cls("simulated transport failure after offer expiry")

            client_n1 = ADVISOR_SLOT.AdvisorSlotClient(
                ADVISOR_SLOT.CallableAdvisorTransport(_stall_then_fail),
                self.registry,
            )
            v_n1 = client_n1.consult(
                rev_offer, caller_asserted_restrictive_revocation=True
            )
            self.assertEqual(v_n1.decision, "deny")
            self.assertEqual(v_n1.reason_code, "advisor_offer_expired")
            self.assertIsNone(v_n1.executor_handoff)

    def test_cli_consult_socket_omitted_now_utc_refreshes_clock_after_response(self) -> None:
        td = self._make_temp_socket_dir()
        offer_path = td / "live-offer.json"
        keys_path = td / "keys.json"
        sock_path = td / "live.sock"

        t_start = datetime.datetime.now(datetime.timezone.utc)
        offer_exp = (t_start + datetime.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
        live_offer = ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
            baseline_goal=self.baseline_goal,
            proposed_goal=self.proposed_goal,
            goal_diff=self.goal_diff,
            host_id=self.host_id,
            expires_utc=offer_exp,
            operation_kind="install",
            briefing_bytes=self.briefing_bytes,
            require_briefing=True,
        )
        offer_path.write_bytes(live_offer.to_wire_bytes())
        keys_path.write_text(
            json.dumps(
                {
                    "keys": [
                        {
                            "key_id": self.advisor_key_id,
                            "role": "advisor",
                            "state": "present",
                            "host_id": self.host_id,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        def _next_second_handler(_raw: bytes, _conn: socket.socket) -> bytes:
            received_sec = int(time.time())
            while int(time.time()) <= received_sec:
                time.sleep(0.05)
            sign_dt = datetime.datetime.now(datetime.timezone.utc)
            return _make_signed_response_bytes(
                live_offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="accept",
                issued_utc=sign_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                expires_utc=(sign_dt + datetime.timedelta(seconds=60)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            )

        server = _EphemeralUnixAdvisorServer(sock_path, _next_second_handler)
        server.start()
        self.addCleanup(server.close)

        cli = [sys.executable, "-I", "-S", "-B", "-W", "error", str(REPO_ROOT / "tools" / "advisor_slot.py")]
        r_live = subprocess.run(
            [
                *cli,
                "consult-socket",
                "--socket",
                str(sock_path),
                "--offer",
                str(offer_path),
                "--keys",
                str(keys_path),
                "--allow-unanchored-key-file",
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_live.returncode, 0, msg=f"stdout={r_live.stdout}\nstderr={r_live.stderr}")
        out_live = json.loads(r_live.stdout)
        self.assertEqual(out_live["decision"], "accept")
        self.assertEqual(out_live["reason_code"], "advisor_accepted")
        self.assertFalse(out_live["authorizes_apply"])

    def test_r1_hardening_b2_b3_h5_m6_m7_m8_m9_l10_l14(self) -> None:
        import copy as _copy
        import struct as _struct
        from unittest import mock

        cli = [sys.executable, "-I", "-S", "-B", "-W", "error", str(REPO_ROOT / "tools" / "advisor_slot.py")]

        # B2: Missing SO_PEERCRED on non-darwin fails closed when require_peercred=True
        s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with s1, s2:
            with mock.patch.object(ADVISOR_SLOT.socket, "SO_PEERCRED", None, create=True):
                with mock.patch.object(ADVISOR_SLOT.sys, "platform", "freebsd14"):
                    with self.assertRaises(ADVISOR_SLOT.AdvisorUnavailableError):
                        ADVISOR_SLOT._verify_peercred(
                            s1, expected_uid=os.geteuid(), expected_gid=None
                        )

        # B2: Darwin LOCAL_PEERCRED struct xucred verification (success + bad version + wrong UID/GID)
        class _FakeDarwinSock:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def getsockopt(self, level: int, optname: int, buflen: int) -> bytes:
                assert level == ADVISOR_SLOT._DARWIN_SOL_LOCAL
                assert optname == ADVISOR_SLOT._DARWIN_LOCAL_PEERCRED
                assert buflen == len(self._payload)
                return self._payload

        uid = 501
        gid = 20
        ok_xucred = _struct.pack(
            ADVISOR_SLOT._DARWIN_XUCRED_FMT, 0, uid, 1, gid, *([0] * 15)
        )
        with mock.patch.object(ADVISOR_SLOT.socket, "SO_PEERCRED", None, create=True):
            with mock.patch.object(ADVISOR_SLOT.sys, "platform", "darwin"):
                creds = ADVISOR_SLOT._verify_peercred(
                    _FakeDarwinSock(ok_xucred),  # type: ignore[arg-type]
                    expected_uid=uid,
                    expected_gid=gid,
                )
                self.assertEqual(creds, (-1, uid, gid))
                # Wrong version
                bad_ver = _struct.pack(
                    ADVISOR_SLOT._DARWIN_XUCRED_FMT, 1, uid, 1, gid, *([0] * 15)
                )
                with self.assertRaises(ADVISOR_SLOT.AdvisorUnavailableError):
                    ADVISOR_SLOT._verify_peercred(
                        _FakeDarwinSock(bad_ver),  # type: ignore[arg-type]
                        expected_uid=uid,
                        expected_gid=gid,
                    )
                # Wrong UID
                with self.assertRaises(ADVISOR_SLOT.AdvisorUnavailableError):
                    ADVISOR_SLOT._verify_peercred(
                        _FakeDarwinSock(ok_xucred),  # type: ignore[arg-type]
                        expected_uid=uid + 1,
                        expected_gid=gid,
                    )
                # Wrong GID
                with self.assertRaises(ADVISOR_SLOT.AdvisorUnavailableError):
                    ADVISOR_SLOT._verify_peercred(
                        _FakeDarwinSock(ok_xucred),  # type: ignore[arg-type]
                        expected_uid=uid,
                        expected_gid=gid + 1,
                    )

        # M6: Offer TTL > MAX_OFFER_TTL_SECONDS refused at construction and verification
        far_future = "9999-12-31T23:59:59Z"
        with self.assertRaises(ADVISOR_SLOT.AdvisorOfferError):
            ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
                baseline_goal=self.baseline_goal,
                proposed_goal=self.proposed_goal,
                goal_diff=self.goal_diff,
                host_id=self.host_id,
                expires_utc=far_future,
                now_utc=self.now_utc,
            )
        far_offer = ADVISOR_SLOT.AdmissionOffer.from_device_artifacts(
            baseline_goal=self.baseline_goal,
            proposed_goal=self.proposed_goal,
            goal_diff=self.goal_diff,
            host_id=self.host_id,
            expires_utc=far_future,
            operation_kind="revocation",
        )
        raw_far = _make_signed_response_bytes(
            far_offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_far = ADVISOR_SLOT.verify_advisor_response(
            raw_far,
            far_offer,
            self.registry,
            now_utc=self.now_utc,
            caller_asserted_restrictive_revocation=True,
        )
        self.assertEqual(v_far.decision, "deny")
        self.assertEqual(v_far.reason_code, "advisor_offer_ttl_exceeded")

        # M7: Unscoped EnrolledAdvisorKey (host_id=None or missing in dict) refused
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.EnrolledAdvisorKey(
                key_id=self.advisor_key_id,
                host_id=None,  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.AdvisorKeyRegistry.from_dict(
                {"keys": [{"key_id": self.advisor_key_id, "role": "advisor", "state": "present"}]}
            )

        # M8: Forbidden proposer/release signer refused even if enrolled
        raw_ok = _make_signed_response_bytes(
            self.offer,
            seed=self.advisor_seed,
            signer_id=self.advisor_key_id,
            issued_utc=self.issued_utc,
            expires_utc=self.expires_utc,
        )
        v_forb = ADVISOR_SLOT.verify_advisor_response(
            raw_ok,
            self.offer,
            self.registry,
            now_utc=self.now_utc,
            forbidden_signers=[self.advisor_key_id],
        )
        self.assertEqual(v_forb.decision, "deny")
        self.assertEqual(v_forb.reason_code, "advisor_signature_invalid")

        # M9: C1 control (\x85), BiDi RLO (\u202e), ZWSP (\u200b) refused in reason & rejected_hunks
        for bad_text in ("ok\x85next", "ok\u202ereversed", "ok\u200bzero"):
            raw_bad_reason = _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="accept",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
                overrides={"reason": bad_text},
            )
            v_m9 = ADVISOR_SLOT.verify_advisor_response(
                raw_bad_reason, self.offer, self.registry, now_utc=self.now_utc
            )
            self.assertEqual(v_m9.decision, "deny")
            self.assertEqual(v_m9.reason_code, "advisor_invalid_response")

        # L10: Invalid reason_code rejected structurally
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.AdvisorVerdict(
                decision="deny",
                reason_code="not_a_real_code",
                detail="x",
                host_id=self.host_id,
                operation_kind="install",
                baseline_goal_sha256=self.offer.baseline_goal_sha256,
                proposed_goal_sha256=self.offer.proposed_goal_sha256,
                goal_diff_sha256=self.offer.goal_diff_sha256,
                device_nonce=self.offer.device_nonce,
            )

        # L14: Boolean expected_uid/expected_gid refused
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.UnixSocketAdvisorTransport("/tmp/fake.sock", expected_uid=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ADVISOR_SLOT.UnixSocketAdvisorTransport("/tmp/fake.sock", expected_gid=False)  # type: ignore[arg-type]

        # H5 & B3 CLI: distinct exit codes for reject (3) and withdraw (4), plus goal digest mismatch (2)
        td = self._make_temp_socket_dir()
        offer_path = td / "offer.json"
        goal_path = td / "goal.json"
        wrong_goal_path = td / "wrong-goal.json"
        rej_path = td / "rej.json"
        wdr_path = td / "wdr.json"
        offer_path.write_bytes(self.offer.to_wire_bytes())
        goal_path.write_bytes(ADVISOR_SLOT.jcs_bytes(self.baseline_goal))
        wrong_goal = _copy.deepcopy(self.baseline_goal)
        wrong_goal["domains"]["device-trust"]["coverage"] = "not-yet-migrated"
        wrong_goal_path.write_bytes(ADVISOR_SLOT.jcs_bytes(wrong_goal))
        rej_path.write_bytes(
            _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="reject",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
                overrides={"rejected_hunks": ["domains/service/entries/nginx"]},
            )
        )
        wdr_path.write_bytes(
            _make_signed_response_bytes(
                self.offer,
                seed=self.advisor_seed,
                signer_id=self.advisor_key_id,
                verdict="withdraw",
                issued_utc=self.issued_utc,
                expires_utc=self.expires_utc,
            )
        )
        r_rej = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(rej_path),
                "--keys",
                str(goal_path),
                "--keys-from-goal-file",
                "--now-utc",
                self.now_utc,
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_rej.returncode, 3, msg=r_rej.stderr)
        r_wdr = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(wdr_path),
                "--keys",
                str(goal_path),
                "--keys-from-goal-file",
                "--now-utc",
                self.now_utc,
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_wdr.returncode, 4, msg=r_wdr.stderr)
        r_wrong_goal = subprocess.run(
            [
                *cli,
                "verify-response",
                "--offer",
                str(offer_path),
                "--response",
                str(rej_path),
                "--keys",
                str(wrong_goal_path),
                "--keys-from-goal-file",
                "--now-utc",
                self.now_utc,
                "--require-briefing",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_wrong_goal.returncode, 2)


if __name__ == "__main__":
    unittest.main()
