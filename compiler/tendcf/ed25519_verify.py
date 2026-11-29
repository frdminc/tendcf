"""Pure-stdlib RFC 8032 strict canonical Ed25519 verification for Step 6d attestations.

Public-input verification ONLY (no private-key signing code lives in production
compiler modules; test fixtures use `tests/approval/_ed25519_test_signer.py`).

Enforces the exact verification profile aligned with `tools/approval_enforce.py`,
libsodium, and `ed25519-dalek::verify_strict`:
  - `len(pubkey_bytes) == 32`, `len(sig_bytes) == 64`
  - `0 <= S < L` (non-malleable scalar)
  - Canonical public key `A` (`y < p`, reject `x == 0 && sign == 1`)
  - Reject small-order public key `A` (`[8]A == O`)
  - Canonical `R` (`y < p`, reject `x == 0 && sign == 1`)
  - Reject small-order `R` (`[8]R == O`)
  - Exact cofactorless equation `[S]B == R + [k]A`
  - Domain-separated RFC 8785 JCS signing payload with top-level `signature` removed.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Collection, Mapping
from typing import Any

import rfc8785

ED25519_P = 2**255 - 19
ED25519_L = 2**252 + 27742317777372353535851937790883648493
ED25519_D = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P
_SQRT_M1 = pow(2, (ED25519_P - 1) // 4, ED25519_P)

_Point = tuple[int, int, int, int]
_NEUTRAL_POINT: _Point = (0, 1, 1, 0)

ED25519_KEY_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
ED25519_SIG_RE = re.compile(r"^ed25519-sig:[0-9a-f]{128}\Z")


class Ed25519VerificationError(ValueError):
    """Ed25519 public key, signature, or signed JCS attestation failed verification."""


def _recover_x(y: int, sign: int) -> int | None:
    if y < 0 or y >= ED25519_P:
        return None
    u = (y * y - 1) % ED25519_P
    v = (ED25519_D * y * y + 1) % ED25519_P
    v3 = pow(v, 3, ED25519_P)
    v7 = (v3 * v3 % ED25519_P) * v % ED25519_P
    x = (
        (u * v3 % ED25519_P)
        * pow((u * v7) % ED25519_P, (ED25519_P - 5) // 8, ED25519_P)
    ) % ED25519_P
    vx2 = (v * x * x) % ED25519_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % ED25519_P:
        x = (x * _SQRT_M1) % ED25519_P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = ED25519_P - x
    return x


def decompress_ed25519_point(encoded: bytes) -> _Point | None:
    """Strictly decode a 32-byte canonical Edwards25519 point (RFC 8032 §5.1.3)."""
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 32:
        return None
    val = int.from_bytes(encoded, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= ED25519_P:
        return None
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % ED25519_P)


def _point_add(p1: _Point, p2: _Point) -> _Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % ED25519_P
    c = (2 * t1 * t2 * ED25519_D) % ED25519_P
    d = (2 * z1 * z2) % ED25519_P
    e = (b - a) % ED25519_P
    f = (d - c) % ED25519_P
    g = (d + c) % ED25519_P
    h = (b + a) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _point_mul(scalar: int, pt: _Point) -> _Point:
    acc = _NEUTRAL_POINT
    cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return acc


def _point_equal(p1: _Point, p2: _Point) -> bool:
    if (p1[0] * p2[2] - p2[0] * p1[2]) % ED25519_P != 0:
        return False
    if (p1[1] * p2[2] - p2[1] * p1[2]) % ED25519_P != 0:
        return False
    return True


_BASE_Y = (4 * pow(5, ED25519_P - 2, ED25519_P)) % ED25519_P
_BASE_X = _recover_x(_BASE_Y, 0)
assert _BASE_X is not None
_BASE_POINT: _Point = (_BASE_X, _BASE_Y, 1, (_BASE_X * _BASE_Y) % ED25519_P)


def verify_ed25519_raw(pubkey_bytes: bytes, msg_bytes: bytes, sig_bytes: bytes) -> bool:
    """Strictly verify RFC 8032 pure Ed25519 signature over raw bytes."""
    if (
        not isinstance(pubkey_bytes, (bytes, bytearray))
        or not isinstance(msg_bytes, (bytes, bytearray))
        or not isinstance(sig_bytes, (bytes, bytearray))
    ):
        return False
    if len(pubkey_bytes) != 32 or len(sig_bytes) != 64:
        return False

    r_bytes = bytes(sig_bytes[:32])
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= ED25519_L:
        return False

    pt_a = decompress_ed25519_point(bytes(pubkey_bytes))
    if pt_a is None:
        return False
    if _point_equal(_point_mul(8, pt_a), _NEUTRAL_POINT):
        return False

    pt_r = decompress_ed25519_point(r_bytes)
    if pt_r is None:
        return False
    if _point_equal(_point_mul(8, pt_r), _NEUTRAL_POINT):
        return False

    k = (
        int.from_bytes(
            hashlib.sha512(r_bytes + bytes(pubkey_bytes) + bytes(msg_bytes)).digest(),
            "little",
        )
        % ED25519_L
    )
    lhs = _point_mul(s, _BASE_POINT)
    rhs = _point_add(pt_r, _point_mul(k, pt_a))
    return _point_equal(lhs, rhs)


def parse_ed25519_public_key(key_id: Any, *, label: str = "Ed25519 public key") -> bytes:
    """Validate typed `ed25519:<64hex>` key string, canonical point, and non-small-order."""
    if not isinstance(key_id, str) or not ED25519_KEY_RE.match(key_id):
        raise Ed25519VerificationError(
            f"{label} must match 'ed25519:<64 lowercase hex>', got {key_id!r}"
        )
    raw = bytes.fromhex(key_id[len("ed25519:") :])
    pt = decompress_ed25519_point(raw)
    if pt is None:
        raise Ed25519VerificationError(f"{label} {key_id!r} is not a canonical Ed25519 curve point")
    if _point_equal(_point_mul(8, pt), _NEUTRAL_POINT):
        raise Ed25519VerificationError(f"{label} {key_id!r} is a forbidden small-order torsion point")
    return raw


def parse_ed25519_signature(sig_str: Any, *, label: str = "Ed25519 signature") -> bytes:
    """Validate typed `ed25519-sig:<128hex>` signature string."""
    if not isinstance(sig_str, str) or not ED25519_SIG_RE.match(sig_str):
        raise Ed25519VerificationError(
            f"{label} must match 'ed25519-sig:<128 lowercase hex>', got {sig_str!r}"
        )
    return bytes.fromhex(sig_str[len("ed25519-sig:") :])


def verify_ed25519_signature(
    key_id: str,
    message: bytes,
    sig_str: str,
    *,
    label: str = "Ed25519 signature",
) -> None:
    """Verify typed `ed25519:` key + `ed25519-sig:` over `message`, raising on any failure."""
    pub = parse_ed25519_public_key(key_id, label=f"{label} signer")
    sig = parse_ed25519_signature(sig_str, label=label)
    if not verify_ed25519_raw(pub, message, sig):
        raise Ed25519VerificationError(f"{label} cryptographic Ed25519 verification failed")


def signing_payload_jcs_bytes(doc: Mapping[str, Any]) -> bytes:
    """Return RFC 8785 JCS canonical UTF-8 bytes of `doc` with top-level `signature` removed."""
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    try:
        return rfc8785.dumps(unsigned)
    except Exception as exc:  # noqa: BLE001
        raise Ed25519VerificationError(
            f"signed object cannot be serialized as RFC 8785 JCS: {exc}"
        ) from exc


def verify_signed_jcs_object(
    doc: Mapping[str, Any],
    *,
    expected_kind: str,
    allowed_signers: Collection[str],
    label: str,
) -> str:
    """Verify domain tag, enrolled signer authorization, sig_alg, and Ed25519 signature over JCS bytes.

    Returns the verified `signer` key_id.
    """
    if not isinstance(doc, Mapping):
        raise Ed25519VerificationError(f"{label}: expected JSON object")

    kind = doc.get("attestation_kind")
    if not isinstance(kind, str) or not hmac.compare_digest(
        kind.encode("utf-8"), expected_kind.encode("utf-8")
    ):
        raise Ed25519VerificationError(
            f"{label}: attestation_kind {kind!r} does not match expected {expected_kind!r}"
        )

    sig_alg = doc.get("sig_alg")
    if sig_alg != "ed25519":
        raise Ed25519VerificationError(f"{label}: unsupported sig_alg {sig_alg!r} (expected 'ed25519')")

    signer = doc.get("signer")
    parse_ed25519_public_key(signer, label=f"{label} signer")
    assert isinstance(signer, str)

    if not allowed_signers:
        raise Ed25519VerificationError(
            f"{label}: REFUSED: protected-base site-trust-root.json enrolls no authorized keys "
            f"for {expected_kind!r}"
        )

    authorized = False
    signer_b = signer.encode("ascii")
    for cand in allowed_signers:
        if isinstance(cand, str) and cand.isascii() and hmac.compare_digest(signer_b, cand.encode("ascii")):
            authorized = True
            break
    if not authorized:
        raise Ed25519VerificationError(
            f"{label}: REFUSED: signer {signer!r} is not enrolled in protected-base trust root "
            f"for {expected_kind!r}"
        )

    signature = doc.get("signature")
    if not isinstance(signature, str):
        raise Ed25519VerificationError(f"{label}: missing signature string")

    payload = signing_payload_jcs_bytes(doc)
    verify_ed25519_signature(signer, payload, signature, label=label)
    return signer
