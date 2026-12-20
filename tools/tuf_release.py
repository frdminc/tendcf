#!/usr/bin/env python3
"""Pure-stdlib TUF-subset signing, verification, and high-water-mark engine (Step 6e).

Runs under `python3 -I -S` with zero third-party dependencies and zero imports from
`compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by `tools/device_boundary_lint.py`).

Implements `docs/paper/tendcf-architecture-guide.md` §9.11 and
`docs/architecture/change-process.md` §3/§6:
  - Canonical RFC 8785 JCS wire format (reusing `tools/projector.py`'s `jcs_dumps`).
  - Strict RFC 8032 Ed25519 public-input verification (reusing `tools/approval_enforce.py`).
  - Domain-separated per-role signing payloads (`tendcf-tuf-{root,targets,snapshot,timestamp}-v1\\x00`).
  - k-of-n threshold signatures (e.g. 2-of-3 offline root, 1-of-n online signers), rejecting
    duplicate keyids and enforcing root/online key separation.
  - In-band N -> N+1 root rotation requiring thresholds of BOTH old and new root keys.
  - Full TUF client verification (root -> timestamp -> snapshot -> targets -> target artifacts)
    with freeze/expiry rejection, rollback/replay rejection, emergency revocation check,
    symlink-safe target reads, and crash-safe durable `HighWaterMarkState`.
  - Constant-time production Ed25519 signing via `OpenSSLEd25519Signer` (`openssl pkeyutl
    -sign -rawin`) and pluggable `CommandSigner` for hardware tokens / HSMs / Unix-user signers
    (zero non-constant-time pure-Python private-key scalar multiplication in production).
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Protocol, Sequence


def _load_sibling_tool(module_name: str, filename: str) -> Any:
    tool_path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(module_name, tool_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling tool {tool_path}")
    mod = importlib.util.module_from_spec(spec)
    had_prev = spec.name in sys.modules
    prev = sys.modules.get(spec.name)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        if had_prev:
            sys.modules[spec.name] = prev  # type: ignore[assignment]
        elif sys.modules.get(spec.name) is mod:
            sys.modules.pop(spec.name, None)
        raise
    return mod


_PROJECTOR = _load_sibling_tool("_tendcf_tuf_projector", "projector.py")
_APPROVAL = _load_sibling_tool("_tendcf_tuf_approval", "approval_enforce.py")
_V11_CONTRACT_CACHE: Any | None = None
_V11_CONTRACT_LOCK = threading.Lock()

TUF_SPEC_VERSION = "1.0.31"
MAX_SAFE_INT = 2**53 - 1
MAX_METADATA_BYTES = 16 * 1024 * 1024
MAX_TARGET_BYTES = 1024 * 1024 * 1024
MAX_V11_BLOB_BYTES = 16 * 1024 * 1024
MAX_V11_TREE_BYTES = 512 * 1024 * 1024

TUF_ROLES_REQUIRED = ("root", "targets", "snapshot", "timestamp")
TUF_ROLES_ALLOWED = frozenset((*TUF_ROLES_REQUIRED, "emergency"))
ONLINE_ROLES = ("targets", "snapshot", "timestamp")

TUF_DOMAIN_PREFIX: dict[str, bytes] = {
    "root": b"tendcf-tuf-root-v1\x00",
    "targets": b"tendcf-tuf-targets-v1\x00",
    "snapshot": b"tendcf-tuf-snapshot-v1\x00",
    "timestamp": b"tendcf-tuf-timestamp-v1\x00",
}

ED25519_KEY_ID_RE = re.compile(r"^ed25519:([0-9a-f]{64})\Z")
ED25519_SIG_RE = re.compile(r"^ed25519-sig:([0-9a-f]{128})\Z")
RAW_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
PREFIXED_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
GIT_HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
UTC_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])Z\Z"
)
CONTENT_BLOB_TARGET_RE = re.compile(r"^targets/blobs/sha256-([0-9a-f]{64})\Z")
CONTENT_TREE_TARGET_RE = re.compile(r"^targets/trees/sha256-([0-9a-f]{64})\.tar\Z")
TARGET_PATH_RE = re.compile(
    r"^targets/(?:"
    r"policy-tree\.tar"
    r"|[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.goal\.json"
    r"|blobs/sha256-[0-9a-f]{64}"
    r"|trees/sha256-[0-9a-f]{64}\.tar"
    r")\Z"
)
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
MARKER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}\Z")
SIGNER_BACKENDS = frozenset({"ci-env-secret", "hardware-token", "unix-user"})
SIGNER_PATHS = frozenset(
    {
        "job-b-ci",
        "token-verify-job-b-prime",
        "token-local-rerun",
        "unix-user-local",
        "break-glass",
    }
)
BACKEND_ALLOWED_PATHS: dict[str, frozenset[str]] = {
    "ci-env-secret": frozenset({"job-b-ci", "break-glass"}),
    "hardware-token": frozenset({"token-verify-job-b-prime", "token-local-rerun", "break-glass"}),
    "unix-user": frozenset({"unix-user-local", "break-glass"}),
}
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class TufReleaseError(ValueError):
    """TUF metadata, signature, expiry, high-water mark, or target verification failed closed."""


class SignerBackend(Protocol):
    """Protocol for Ed25519 signing backends (OpenSSL PEM, hardware token, Unix user, or test)."""

    @property
    def keyid(self) -> str: ...

    def sign(self, message: bytes) -> str:
        """Sign `message` and return `'ed25519-sig:<128hex>'`."""
        ...


# ---------------------------------------------------------------------------
# Strict JSON, JCS, timestamp, and file I/O helpers
# ---------------------------------------------------------------------------


def jcs_bytes(obj: Any) -> bytes:
    """Serialize `obj` as canonical RFC 8785 JCS UTF-8 bytes using pure-stdlib `tools/projector.py`."""
    return bytes(_PROJECTOR._jcs_dumps(obj))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def parse_utc_timestamp(ts: Any, *, label: str) -> datetime.datetime:
    if not isinstance(ts, str) or not UTC_TS_RE.match(ts):
        raise TufReleaseError(f"REFUSED: {label} must be RFC 3339 UTC YYYY-MM-DDTHH:MM:SSZ (got {ts!r})")
    try:
        dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise TufReleaseError(f"REFUSED: {label} has invalid calendar date {ts!r}") from exc
    return dt.replace(tzinfo=datetime.timezone.utc)


def format_utc_timestamp(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_positive_int(val: Any, *, label: str, minimum: int = 1, maximum: int = MAX_SAFE_INT) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum or val > maximum:
        raise TufReleaseError(f"REFUSED: {label} must be an integer in [{minimum}, {maximum}] (got {val!r})")
    return val


def parse_canonical_json_bytes(raw: bytes, *, label: str) -> dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray)):
        raise TufReleaseError(f"REFUSED: {label} must be bytes")
    if len(raw) == 0 or len(raw) > MAX_METADATA_BYTES:
        raise TufReleaseError(f"REFUSED: {label} size {len(raw)} outside (0, {MAX_METADATA_BYTES}]")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TufReleaseError(f"REFUSED: {label} is not valid UTF-8: {exc}") from exc

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise TufReleaseError(f"REFUSED: {label} contains duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise TufReleaseError(f"REFUSED: {label} contains forbidden JSON constant {token!r}")

    try:
        doc = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_const,
        )
    except TufReleaseError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise TufReleaseError(f"REFUSED: {label} is not valid JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise TufReleaseError(f"REFUSED: {label} top-level value must be a JSON object")

    try:
        canonical = jcs_bytes(doc)
    except (ValueError, TypeError, RecursionError) as exc:
        raise TufReleaseError(f"REFUSED: {label} cannot be canonicalized as RFC 8785 JCS: {exc}") from exc
    if bytes(raw) != canonical:
        raise TufReleaseError(
            f"REFUSED: {label} is not canonical RFC 8785 JCS bytes"
        )
    return doc


def read_regular_file_nofollow(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular non-symlink file with bounded size via `O_NOFOLLOW | O_NONBLOCK`."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise TufReleaseError(f"REFUSED: cannot safely open {label} {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TufReleaseError(f"REFUSED: {label} {path} must be a regular file")
        if st.st_size > max_bytes:
            raise TufReleaseError(
                f"REFUSED: {label} {path} size {st.st_size} exceeds maximum {max_bytes} bytes"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise TufReleaseError(
                    f"REFUSED: {label} {path} exceeded maximum {max_bytes} bytes while reading"
                )
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_file_in_dir_nofollow(root_dir: Path, rel_parts: Sequence[str], *, max_bytes: int, label: str) -> bytes:
    """Open `rel_parts` strictly beneath `root_dir` via step-by-step `O_NOFOLLOW` dir-fds."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    if not rel_parts:
        raise TufReleaseError(f"REFUSED: empty path for {label}")
    for part in rel_parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
            raise TufReleaseError(f"REFUSED: unsafe path component {part!r} in {label}")
    cur_fd = os.open(os.fspath(root_dir), dir_flags)
    try:
        for part in rel_parts[:-1]:
            nxt = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        file_fd = os.open(rel_parts[-1], file_flags, dir_fd=cur_fd)
        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise TufReleaseError(f"REFUSED: {label} must be a regular file")
            if st.st_size > max_bytes:
                raise TufReleaseError(
                    f"REFUSED: {label} size {st.st_size} exceeds maximum {max_bytes} bytes"
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(file_fd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise TufReleaseError(
                        f"REFUSED: {label} exceeded maximum {max_bytes} bytes while reading"
                    )
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(file_fd)
    except TufReleaseError:
        raise
    except OSError as exc:
        raise TufReleaseError(f"REFUSED: cannot safely read {label}: {exc}") from exc
    finally:
        os.close(cur_fd)


def _durable_fsync_fd(fd: int) -> None:
    """Flush file or directory state to durable storage (`os.fsync` + Darwin `F_FULLFSYNC`)."""
    os.fsync(fd)
    fullsync = getattr(fcntl, "F_FULLFSYNC", None)
    if fullsync is not None:
        try:
            fcntl.fcntl(fd, fullsync)
        except OSError as exc:
            if exc.errno not in (
                errno.ENOTSUP,
                getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
                errno.EINVAL,
                errno.ENOTTY,
            ):
                raise


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    """Crash-safe atomic file write: temp alongside -> full-loop write -> fsync -> os.replace -> dir fsync."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=os.fspath(parent))
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write returning 0 bytes")
            written += n
        _durable_fsync_fd(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, os.fspath(path))
        dir_fd = os.open(os.fspath(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            _durable_fsync_fd(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Ed25519 key / signature helpers & constant-time production signers
# ---------------------------------------------------------------------------


def parse_ed25519_keyid(keyid: Any, *, label: str = "keyid") -> bytes:
    """Parse and strictly validate an `'ed25519:<64hex>'` keyid, rejecting non-canonical/small-order keys."""
    if not isinstance(keyid, str):
        raise TufReleaseError(f"REFUSED: {label} must be a string (got {type(keyid).__name__})")
    m = ED25519_KEY_ID_RE.match(keyid)
    if not m:
        raise TufReleaseError(f"REFUSED: {label} must match ed25519:<64 lowercase hex> (got {keyid!r})")
    raw = bytes.fromhex(m.group(1))
    pt = _APPROVAL.ed25519_decompress_point(raw)
    if pt is None:
        raise TufReleaseError(f"REFUSED: {label} {keyid!r} is not a valid canonical Ed25519 public key")
    # Reject small-order public keys ([8]A == O), matching approval_enforce.py's strict profile.
    if _APPROVAL._point_equal(_APPROVAL._point_mul(8, pt), _APPROVAL._NEUTRAL_POINT):
        raise TufReleaseError(f"REFUSED: {label} {keyid!r} is a forbidden small-order Ed25519 point")
    return raw


def parse_ed25519_sig(sig: Any, *, label: str = "signature") -> bytes:
    if not isinstance(sig, str):
        raise TufReleaseError(f"REFUSED: {label} must be a string (got {type(sig).__name__})")
    m = ED25519_SIG_RE.match(sig)
    if not m:
        raise TufReleaseError(f"REFUSED: {label} must match ed25519-sig:<128 lowercase hex>")
    return bytes.fromhex(m.group(1))


def tuf_signing_payload(role: str, signed_obj: Mapping[str, Any]) -> bytes:
    """Domain-separated signing payload for a TUF metadata role."""
    prefix = TUF_DOMAIN_PREFIX.get(role)
    if prefix is None:
        raise TufReleaseError(f"REFUSED: unknown TUF role {role!r}")
    return prefix + jcs_bytes(signed_obj)


def _check_owner_only_key_file(path: Path, *, label: str) -> None:
    try:
        st = os.lstat(os.fspath(path))
    except OSError as exc:
        raise TufReleaseError(f"REFUSED: cannot stat {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise TufReleaseError(f"REFUSED: {label} {path} must be a regular non-symlink file")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise TufReleaseError(f"REFUSED: {label} {path} must be owned by current UID")
    if st.st_mode & 0o077:
        raise TufReleaseError(
            f"REFUSED: {label} {path} has overly permissive mode {oct(st.st_mode & 0o777)}; "
            "require owner-only permissions (0600 or 0400)"
        )


def _find_openssl_ed25519() -> str:
    """Locate an OpenSSL binary supporting constant-time Ed25519 (`pkeyutl -sign -rawin`)."""
    candidates: list[str] = []
    env_bin = os.environ.get("TENDCF_OPENSSL_BIN")
    if env_bin:
        candidates.append(env_bin)
    found = shutil.which("openssl")
    if found:
        candidates.append(found)
    for fallback in ("/opt/homebrew/bin/openssl", "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/bin/openssl"):
        if os.path.isfile(fallback) and fallback not in candidates:
            candidates.append(fallback)
    for cand in candidates:
        try:
            r = subprocess.run([cand, "version"], capture_output=True, text=True, timeout=5, check=False)
            if r.returncode == 0 and "OpenSSL" in (r.stdout + r.stderr):
                return cand
        except OSError:
            continue
    raise TufReleaseError(
        "REFUSED: no OpenSSL 3+ binary found for constant-time Ed25519 signing "
        "(LibreSSL lacks pkeyutl -rawin Ed25519 support; install OpenSSL 3+ or set TENDCF_OPENSSL_BIN)"
    )


class OpenSSLEd25519Signer:
    """Constant-time production Ed25519 signer backed by OpenSSL `pkeyutl -sign -rawin`."""

    def __init__(self, pem_path: Path, *, openssl_bin: str | None = None) -> None:
        self._pem_path = Path(pem_path)
        _check_owner_only_key_file(self._pem_path, label="Ed25519 private key")
        self._openssl = openssl_bin or _find_openssl_ed25519()
        res = subprocess.run(
            [self._openssl, "pkey", "-in", os.fspath(self._pem_path), "-pubout", "-outform", "DER"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise TufReleaseError(f"REFUSED: OpenSSL failed to extract Ed25519 public key: {err}")
        der = res.stdout
        if len(der) != 44 or der[:12] != ED25519_SPKI_PREFIX:
            raise TufReleaseError(
                f"REFUSED: {self._pem_path} is not a valid Ed25519 key (unexpected SPKI DER length {len(der)})"
            )
        self._pub_raw = der[12:]
        self._keyid = "ed25519:" + self._pub_raw.hex()
        parse_ed25519_keyid(self._keyid, label="derived OpenSSL public key")

    @property
    def keyid(self) -> str:
        return self._keyid

    def sign(self, message: bytes) -> str:
        _check_owner_only_key_file(self._pem_path, label="Ed25519 private key")
        with tempfile.TemporaryDirectory(prefix="tendcf-sign-") as td:
            os.chmod(td, 0o700)
            in_p = Path(td) / "payload.bin"
            out_p = Path(td) / "sig.bin"
            atomic_write_bytes(in_p, message, mode=0o600)
            res = subprocess.run(
                [
                    self._openssl,
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    os.fspath(self._pem_path),
                    "-in",
                    os.fspath(in_p),
                    "-out",
                    os.fspath(out_p),
                ],
                capture_output=True,
                timeout=15,
                check=False,
            )
            if res.returncode != 0:
                err = res.stderr.decode("utf-8", errors="replace").strip()
                raise TufReleaseError(f"REFUSED: OpenSSL Ed25519 signing failed: {err}")
            sig_raw = out_p.read_bytes()
        if len(sig_raw) != 64 or not _APPROVAL.verify_ed25519(self._pub_raw, message, sig_raw):
            raise TufReleaseError("REFUSED: OpenSSL produced signature that failed strict RFC 8032 self-check")
        return "ed25519-sig:" + sig_raw.hex()


class CommandSigner:
    """Pluggable external signer for hardware tokens / HSMs / Unix-user signers."""

    def __init__(self, command: Sequence[str], *, keyid: str, timeout: float = 30.0) -> None:
        if not command:
            raise TufReleaseError("REFUSED: CommandSigner command must be non-empty")
        self._command = tuple(command)
        self._pub_raw = parse_ed25519_keyid(keyid, label="CommandSigner keyid")
        self._keyid = keyid
        self._timeout = float(timeout)

    @property
    def keyid(self) -> str:
        return self._keyid

    def sign(self, message: bytes) -> str:
        try:
            res = subprocess.run(
                list(self._command),
                input=message,
                capture_output=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise TufReleaseError(f"REFUSED: external signer command failed: {exc}") from exc
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise TufReleaseError(f"REFUSED: external signer exited {res.returncode}: {err[:200]}")
        sig_str = res.stdout.decode("utf-8", errors="replace").strip()
        sig_raw = parse_ed25519_sig(sig_str, label="external signer output")
        if not _APPROVAL.verify_ed25519(self._pub_raw, message, sig_raw):
            raise TufReleaseError(
                f"REFUSED: external signer signature for {self._keyid} failed strict RFC 8032 self-check"
            )
        return sig_str


class CallbackSigner:
    """In-memory signer wrapper (used by tests or programmatic callers) with strict self-verification."""

    def __init__(self, keyid: str, sign_fn: Callable[[bytes], bytes]) -> None:
        self._pub_raw = parse_ed25519_keyid(keyid, label="CallbackSigner keyid")
        self._keyid = keyid
        self._sign_fn = sign_fn

    @property
    def keyid(self) -> str:
        return self._keyid

    def sign(self, message: bytes) -> str:
        sig_raw = self._sign_fn(message)
        if not isinstance(sig_raw, (bytes, bytearray)) or len(sig_raw) != 64:
            raise TufReleaseError("REFUSED: CallbackSigner must return 64 raw signature bytes")
        if not _APPROVAL.verify_ed25519(self._pub_raw, message, bytes(sig_raw)):
            raise TufReleaseError(
                f"REFUSED: CallbackSigner signature for {self._keyid} failed strict RFC 8032 self-check"
            )
        return "ed25519-sig:" + bytes(sig_raw).hex()


# ---------------------------------------------------------------------------
# Parsed TUF structures & durable High-Water Mark
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TufRoleSpec:
    keyids: tuple[str, ...]
    threshold: int


@dataclasses.dataclass(frozen=True)
class VerifiedRoot:
    version: int
    expires: datetime.datetime
    keys: Mapping[str, bytes]
    roles: Mapping[str, TufRoleSpec]
    sha256: str
    raw_bytes: bytes
    chain_digests: Mapping[int, str] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class VerifiedMetaEntry:
    version: int
    length: int
    sha256: str


@dataclasses.dataclass(frozen=True)
class VerifiedTargetEntry:
    path: str
    length: int
    sha256: str


@dataclasses.dataclass(frozen=True)
class VerifiedTargets:
    version: int
    expires: datetime.datetime
    targets: Mapping[str, VerifiedTargetEntry]
    custom: Mapping[str, Any]
    sha256: str
    raw_bytes: bytes


@dataclasses.dataclass(frozen=True)
class HighWaterMarkState:
    root_version: int
    root_sha256: str
    timestamp_version: int
    timestamp_sha256: str
    snapshot_version: int
    snapshot_sha256: str
    targets_version: int
    targets_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "root_version": self.root_version,
            "root_sha256": self.root_sha256,
            "timestamp_version": self.timestamp_version,
            "timestamp_sha256": self.timestamp_sha256,
            "snapshot_version": self.snapshot_version,
            "snapshot_sha256": self.snapshot_sha256,
            "targets_version": self.targets_version,
            "targets_sha256": self.targets_sha256,
        }

    @classmethod
    def from_bytes(cls, raw: bytes) -> "HighWaterMarkState":
        doc = parse_canonical_json_bytes(raw, label="high-water-mark state")
        expected_keys = {
            "schema_version",
            "root_version",
            "root_sha256",
            "timestamp_version",
            "timestamp_sha256",
            "snapshot_version",
            "snapshot_sha256",
            "targets_version",
            "targets_sha256",
        }
        if set(doc.keys()) != expected_keys or doc["schema_version"] != 1:
            raise TufReleaseError("REFUSED: invalid high-water-mark state shape")
        for hf in ("root_sha256", "timestamp_sha256", "snapshot_sha256", "targets_sha256"):
            if not isinstance(doc[hf], str) or not RAW_SHA256_RE.match(doc[hf]):
                raise TufReleaseError(f"REFUSED: invalid high-water-mark digest {hf}")
        return cls(
            root_version=_check_positive_int(doc["root_version"], label="hwm.root_version"),
            root_sha256=doc["root_sha256"],
            timestamp_version=_check_positive_int(doc["timestamp_version"], label="hwm.timestamp_version"),
            timestamp_sha256=doc["timestamp_sha256"],
            snapshot_version=_check_positive_int(doc["snapshot_version"], label="hwm.snapshot_version"),
            snapshot_sha256=doc["snapshot_sha256"],
            targets_version=_check_positive_int(doc["targets_version"], label="hwm.targets_version"),
            targets_sha256=doc["targets_sha256"],
        )


@contextlib.contextmanager
def _lock_hwm_path(path: Path) -> Iterator[None]:
    """Interprocess exclusive `flock` guarding durable high-water-mark read/check/replace (`H11`)."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    lock_path = parent / f".{path.name}.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(lock_path), flags, 0o600)
    except OSError as exc:
        raise TufReleaseError(f"REFUSED: cannot open high-water-mark lock {lock_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TufReleaseError(f"REFUSED: high-water-mark lock {lock_path} must be a regular file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _check_hwm_transition(existing: HighWaterMarkState | None, new_state: HighWaterMarkState) -> None:
    if existing is None:
        return
    for role_name, old_v, old_sha, new_v, new_sha in (
        ("root", existing.root_version, existing.root_sha256, new_state.root_version, new_state.root_sha256),
        ("timestamp", existing.timestamp_version, existing.timestamp_sha256, new_state.timestamp_version, new_state.timestamp_sha256),
        ("snapshot", existing.snapshot_version, existing.snapshot_sha256, new_state.snapshot_version, new_state.snapshot_sha256),
        ("targets", existing.targets_version, existing.targets_sha256, new_state.targets_version, new_state.targets_sha256),
    ):
        if new_v < old_v:
            raise TufReleaseError(
                f"REFUSED: cannot regress durable high-water-mark {role_name} version (v{new_v} < v{old_v})"
            )
        if new_v == old_v and not hmac.compare_digest(new_sha, old_sha):
            raise TufReleaseError(
                f"REFUSED: durable high-water-mark same-version {role_name} v{new_v} digest mismatch (equivocation)"
            )


def load_high_water_mark(path: Path) -> HighWaterMarkState | None:
    if not path.exists():
        return None
    raw = read_regular_file_nofollow(path, max_bytes=65536, label="high-water-mark state")
    return HighWaterMarkState.from_bytes(raw)


def save_high_water_mark(
    path: Path,
    state: HighWaterMarkState,
    *,
    expected_previous: HighWaterMarkState | None = None,
    require_expected_match: bool = False,
) -> None:
    """Atomically advance durable HWM under interprocess `flock` with CAS & same-version digest checks (`H11`)."""
    with _lock_hwm_path(path):
        existing = load_high_water_mark(path)
        if (expected_previous is not None or require_expected_match) and existing != expected_previous:
            raise TufReleaseError(
                "REFUSED: durable high-water-mark changed concurrently since verification (CAS mismatch)"
            )
        _check_hwm_transition(existing, state)
        atomic_write_bytes(path, jcs_bytes(state.to_dict()), mode=0o600)


def verify_and_advance_high_water_mark(
    hwm_path: Path,
    *,
    trusted_root_bytes: bytes,
    timestamp_bytes: bytes,
    snapshot_bytes: bytes,
    targets_bytes: bytes,
    release_dir: Path | None = None,
    target_paths: Sequence[str] | None = None,
    root_updates: Sequence[bytes] = (),
    require_advance: bool = False,
    revoked_versions: Sequence[int] = (),
    now: datetime.datetime | None = None,
) -> VerifiedRelease:
    """Verify a TUF release and atomically advance `hwm_path` under a single exclusive `flock` (`H11`)."""
    with _lock_hwm_path(hwm_path):
        current_hwm = load_high_water_mark(hwm_path)
        verified = verify_tuf_release(
            trusted_root_bytes=trusted_root_bytes,
            timestamp_bytes=timestamp_bytes,
            snapshot_bytes=snapshot_bytes,
            targets_bytes=targets_bytes,
            release_dir=release_dir,
            target_paths=target_paths,
            root_updates=root_updates,
            high_water_mark=current_hwm,
            require_advance=require_advance,
            revoked_versions=revoked_versions,
            now=now,
        )
        _check_hwm_transition(current_hwm, verified.next_high_water_mark)
        atomic_write_bytes(hwm_path, jcs_bytes(verified.next_high_water_mark.to_dict()), mode=0o600)
        return verified


@dataclasses.dataclass(frozen=True)
class VerifiedRelease:
    root: VerifiedRoot
    timestamp_version: int
    timestamp_expires: datetime.datetime
    timestamp_sha256: str
    snapshot_version: int
    snapshot_expires: datetime.datetime
    snapshot_sha256: str
    targets: VerifiedTargets
    verified_target_paths: tuple[str, ...]
    next_high_water_mark: HighWaterMarkState
    target_bytes: Mapping[str, bytes] = dataclasses.field(default_factory=dict)


# ---------------------------------------------------------------------------
# Metadata structural validation & threshold signature verification
# ---------------------------------------------------------------------------


def _validate_envelope(doc: dict[str, Any], *, expected_type: str, label: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if set(doc.keys()) != {"signed", "signatures"}:
        raise TufReleaseError(f"REFUSED: {label} must have exact top-level keys 'signed' and 'signatures'")
    signed = doc["signed"]
    sigs = doc["signatures"]
    if not isinstance(signed, dict):
        raise TufReleaseError(f"REFUSED: {label}.signed must be a JSON object")
    if not isinstance(sigs, list) or len(sigs) == 0 or len(sigs) > 32:
        raise TufReleaseError(f"REFUSED: {label}.signatures must be a non-empty list (max 32)")
    if signed.get("_type") != expected_type:
        raise TufReleaseError(f"REFUSED: {label}.signed._type must be {expected_type!r}")
    if signed.get("spec_version") != TUF_SPEC_VERSION:
        raise TufReleaseError(f"REFUSED: {label}.signed.spec_version must be {TUF_SPEC_VERSION!r}")
    seen_keyids: set[str] = set()
    validated_sigs: list[dict[str, Any]] = []
    for i, entry in enumerate(sigs):
        if not isinstance(entry, dict) or set(entry.keys()) != {"keyid", "sig"}:
            raise TufReleaseError(f"REFUSED: {label}.signatures[{i}] must have exact keys 'keyid' and 'sig'")
        kid = entry["keyid"]
        parse_ed25519_keyid(kid, label=f"{label}.signatures[{i}].keyid")
        parse_ed25519_sig(entry["sig"], label=f"{label}.signatures[{i}].sig")
        if kid in seen_keyids:
            raise TufReleaseError(
                f"REFUSED: {label}.signatures contains duplicate keyid {kid!r} (double-counting forbidden)"
            )
        seen_keyids.add(kid)
        validated_sigs.append(entry)
    return signed, validated_sigs


def verify_role_signatures(
    role: str,
    signed_obj: Mapping[str, Any],
    signatures: Sequence[Mapping[str, Any]],
    *,
    keys: Mapping[str, bytes],
    role_spec: TufRoleSpec,
    label: str,
) -> tuple[str, ...]:
    """Verify threshold of distinct valid Ed25519 signatures for `role` over domain-separated JCS bytes."""
    payload = tuf_signing_payload(role, signed_obj)
    authorized = set(role_spec.keyids)
    valid_signers: list[str] = []
    for entry in signatures:
        kid = str(entry["keyid"])
        if kid not in authorized:
            continue
        pub_raw = keys.get(kid)
        if pub_raw is None:
            continue
        sig_raw = parse_ed25519_sig(entry["sig"], label=f"{label}.sig")
        if _APPROVAL.verify_ed25519(pub_raw, payload, sig_raw):
            valid_signers.append(kid)
    if len(valid_signers) < role_spec.threshold:
        raise TufReleaseError(
            f"REFUSED: {label} has {len(valid_signers)} valid {role!r} signature(s), "
            f"requires threshold {role_spec.threshold}"
        )
    return tuple(valid_signers)


def _parse_root_structure(raw: bytes, *, label: str) -> tuple[dict[str, Any], list[dict[str, Any]], VerifiedRoot]:
    doc = parse_canonical_json_bytes(raw, label=label)
    signed, sigs = _validate_envelope(doc, expected_type="root", label=label)
    expected_signed_keys = {
        "_type",
        "spec_version",
        "version",
        "expires",
        "consistent_snapshot",
        "keys",
        "roles",
    }
    if set(signed.keys()) != expected_signed_keys:
        raise TufReleaseError(f"REFUSED: {label}.signed has unexpected keys: {sorted(signed.keys())}")
    version = _check_positive_int(signed["version"], label=f"{label}.version")
    expires = parse_utc_timestamp(signed["expires"], label=f"{label}.expires")
    if signed["consistent_snapshot"] is not True:
        raise TufReleaseError(f"REFUSED: {label}.consistent_snapshot must be true")

    raw_keys = signed["keys"]
    if not isinstance(raw_keys, dict) or len(raw_keys) < 2 or len(raw_keys) > 64:
        raise TufReleaseError(f"REFUSED: {label}.keys must contain between 2 and 64 keys")
    parsed_keys: dict[str, bytes] = {}
    for kid, kobj in raw_keys.items():
        pub_raw = parse_ed25519_keyid(kid, label=f"{label}.keys[{kid!r}]")
        if not isinstance(kobj, dict) or set(kobj.keys()) != {"keytype", "scheme", "keyval"}:
            raise TufReleaseError(f"REFUSED: {label}.keys[{kid!r}] invalid structure")
        if kobj["keytype"] != "ed25519" or kobj["scheme"] != "ed25519":
            raise TufReleaseError(f"REFUSED: {label}.keys[{kid!r}] must use keytype/scheme 'ed25519'")
        keyval = kobj["keyval"]
        if not isinstance(keyval, dict) or set(keyval.keys()) != {"public"}:
            raise TufReleaseError(f"REFUSED: {label}.keys[{kid!r}].keyval must have exact key 'public'")
        pub_hex = keyval["public"]
        if not isinstance(pub_hex, str) or kid != f"ed25519:{pub_hex}":
            raise TufReleaseError(
                f"REFUSED: {label}.keys[{kid!r}] keyid must equal 'ed25519:' + keyval.public"
            )
        parsed_keys[kid] = pub_raw

    raw_roles = signed["roles"]
    if not isinstance(raw_roles, dict):
        raise TufReleaseError(f"REFUSED: {label}.roles must be a JSON object")
    role_names = set(raw_roles.keys())
    if not set(TUF_ROLES_REQUIRED).issubset(role_names) or not role_names.issubset(TUF_ROLES_ALLOWED):
        raise TufReleaseError(f"REFUSED: {label}.roles has invalid role set: {sorted(role_names)}")

    parsed_roles: dict[str, TufRoleSpec] = {}
    for rname, rspec in raw_roles.items():
        if not isinstance(rspec, dict) or set(rspec.keys()) != {"keyids", "threshold"}:
            raise TufReleaseError(f"REFUSED: {label}.roles.{rname} invalid structure")
        r_keyids = rspec["keyids"]
        if not isinstance(r_keyids, list) or not r_keyids or len(r_keyids) > 32:
            raise TufReleaseError(f"REFUSED: {label}.roles.{rname}.keyids must be non-empty (max 32)")
        if len(set(r_keyids)) != len(r_keyids):
            raise TufReleaseError(f"REFUSED: {label}.roles.{rname}.keyids contains duplicates")
        for rk in r_keyids:
            if not isinstance(rk, str) or rk not in parsed_keys:
                raise TufReleaseError(
                    f"REFUSED: {label}.roles.{rname}.keyids references undeclared key {rk!r}"
                )
        threshold = _check_positive_int(
            rspec["threshold"], label=f"{label}.roles.{rname}.threshold", minimum=1, maximum=len(r_keyids)
        )
        parsed_roles[rname] = TufRoleSpec(keyids=tuple(r_keyids), threshold=threshold)

    # Offline root keys MUST be disjoint from online role keys (targets/snapshot/timestamp).
    root_kids = set(parsed_roles["root"].keyids)
    for online_role in ONLINE_ROLES:
        overlap = sorted(root_kids.intersection(parsed_roles[online_role].keyids))
        if overlap:
            raise TufReleaseError(
                f"REFUSED: {label} root keys must be disjoint from online role {online_role!r} "
                f"(overlap: {overlap!r})"
            )

    verified = VerifiedRoot(
        version=version,
        expires=expires,
        keys=parsed_keys,
        roles=parsed_roles,
        sha256=sha256_hex(raw),
        raw_bytes=bytes(raw),
    )
    return signed, sigs, verified


def verify_root_chain(
    trusted_root_bytes: bytes,
    *,
    root_updates: Sequence[bytes] = (),
    now: datetime.datetime | None = None,
) -> VerifiedRoot:
    """Verify trusted local root.json and optional N -> N+1 in-band root rotations (TUF Spec §5.3)."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    signed, sigs, current = _parse_root_structure(trusted_root_bytes, label="trusted root.json")
    verify_role_signatures(
        "root",
        signed,
        sigs,
        keys=current.keys,
        role_spec=current.roles["root"],
        label="trusted root.json",
    )
    chain_digests: dict[int, str] = {current.version: current.sha256}

    for idx, upd_bytes in enumerate(root_updates, start=1):
        upd_label = f"root update #{idx}"
        upd_signed, upd_sigs, nxt = _parse_root_structure(upd_bytes, label=upd_label)
        if nxt.version != current.version + 1:
            raise TufReleaseError(
                f"REFUSED: {upd_label} version {nxt.version} must equal previous root version + 1 "
                f"({current.version + 1})"
            )
        # In-band rotation requires threshold of BOTH old root keys AND new root keys!
        verify_role_signatures(
            "root",
            upd_signed,
            upd_sigs,
            keys=current.keys,
            role_spec=current.roles["root"],
            label=f"{upd_label} (against prior root v{current.version})",
        )
        verify_role_signatures(
            "root",
            upd_signed,
            upd_sigs,
            keys=nxt.keys,
            role_spec=nxt.roles["root"],
            label=f"{upd_label} (against new root v{nxt.version})",
        )
        current = nxt
        chain_digests[current.version] = current.sha256

    if current_time >= current.expires:
        raise TufReleaseError(
            f"REFUSED: TUF root.json v{current.version} expired at {format_utc_timestamp(current.expires)} "
            f"(freeze/expiry protection)"
        )
    return dataclasses.replace(current, chain_digests=chain_digests)


def _parse_metafile_entry(obj: Any, *, label: str) -> VerifiedMetaEntry:
    if not isinstance(obj, dict) or set(obj.keys()) != {"version", "length", "hashes"}:
        raise TufReleaseError(f"REFUSED: {label} must have exact keys 'version', 'length', 'hashes'")
    version = _check_positive_int(obj["version"], label=f"{label}.version")
    length = _check_positive_int(obj["length"], label=f"{label}.length", minimum=1, maximum=64 * 1024 * 1024)
    hashes = obj["hashes"]
    if not isinstance(hashes, dict) or set(hashes.keys()) != {"sha256"}:
        raise TufReleaseError(f"REFUSED: {label}.hashes must have exact key 'sha256'")
    digest = hashes["sha256"]
    if not isinstance(digest, str) or not RAW_SHA256_RE.match(digest):
        raise TufReleaseError(f"REFUSED: {label}.hashes.sha256 invalid")
    return VerifiedMetaEntry(version=version, length=length, sha256=digest)


def _validate_targets_custom(custom: Any, *, targets_version: int, label: str) -> Mapping[str, Any]:
    required_keys = {
        "release_number",
        "site_repo",
        "site_private_commit",
        "site_private_tree",
        "site_lock_sha256",
        "tendcf_rev",
        "tendcf_tree",
        "gate_tools_tendcf_rev",
        "plugin_set",
        "signer_backend",
        "signer_path",
        "break_glass",
        "job_a_run_id",
        "job_b_prime_run_id",
        "ceremony_marker_id",
    }
    optional_keys = {"revoked_versions", "approved_head_commit"}
    if not isinstance(custom, dict):
        raise TufReleaseError(f"REFUSED: {label}.custom must be a JSON object")
    keys = set(custom.keys())
    if not required_keys.issubset(keys) or not keys.issubset(required_keys | optional_keys):
        raise TufReleaseError(f"REFUSED: {label}.custom has invalid keys: {sorted(keys)}")

    rel_num = _check_positive_int(custom["release_number"], label=f"{label}.custom.release_number")
    if rel_num != targets_version:
        raise TufReleaseError(
            f"REFUSED: {label}.custom.release_number ({rel_num}) must equal signed.version ({targets_version})"
        )
    site_repo = custom["site_repo"]
    if not isinstance(site_repo, str) or not site_repo.startswith("https://") or len(site_repo) > 512:
        raise TufReleaseError(f"REFUSED: {label}.custom.site_repo must be an https:// URL")
    for gf in ("site_private_commit", "site_private_tree", "tendcf_rev", "tendcf_tree", "gate_tools_tendcf_rev"):
        val = custom[gf]
        if not isinstance(val, str) or not GIT_HASH_RE.match(val):
            raise TufReleaseError(f"REFUSED: {label}.custom.{gf} must be a 40- or 64-hex git hash")
    ahc = custom.get("approved_head_commit")
    if ahc is not None and (not isinstance(ahc, str) or not GIT_HASH_RE.match(ahc)):
        raise TufReleaseError(f"REFUSED: {label}.custom.approved_head_commit must be null or 40/64-hex git hash")
    if not isinstance(custom["site_lock_sha256"], str) or not PREFIXED_SHA256_RE.match(custom["site_lock_sha256"]):
        raise TufReleaseError(f"REFUSED: {label}.custom.site_lock_sha256 must match sha256:<64hex>")

    backend = custom["signer_backend"]
    path = custom["signer_path"]
    break_glass = custom["break_glass"]
    if backend not in SIGNER_BACKENDS:
        raise TufReleaseError(f"REFUSED: {label}.custom.signer_backend {backend!r} unsupported")
    if path not in SIGNER_PATHS:
        raise TufReleaseError(f"REFUSED: {label}.custom.signer_path {path!r} unsupported")
    if path not in BACKEND_ALLOWED_PATHS[backend]:
        raise TufReleaseError(
            f"REFUSED: {label}.custom.signer_path {path!r} is incompatible with signer_backend {backend!r}"
        )
    if not isinstance(break_glass, bool):
        raise TufReleaseError(f"REFUSED: {label}.custom.break_glass must be boolean")
    if break_glass != (path == "break-glass"):
        raise TufReleaseError(
            f"REFUSED: {label}.custom.break_glass ({break_glass}) must match signer_path == 'break-glass' ({path!r})"
        )

    job_a_id = custom["job_a_run_id"]
    job_bp_id = custom["job_b_prime_run_id"]
    cm_id = custom["ceremony_marker_id"]
    if break_glass:
        if cm_id is None or not isinstance(cm_id, str) or not MARKER_ID_RE.match(cm_id):
            raise TufReleaseError(
                f"REFUSED: {label}.custom break_glass release requires non-null ceremony_marker_id"
            )
        for rid_name, rid_val in (("job_a_run_id", job_a_id), ("job_b_prime_run_id", job_bp_id)):
            if rid_val is not None and (not isinstance(rid_val, str) or not RUN_ID_RE.match(rid_val)):
                raise TufReleaseError(f"REFUSED: {label}.custom.{rid_name} invalid")
    else:
        for rid_name, rid_val in (("job_a_run_id", job_a_id), ("job_b_prime_run_id", job_bp_id)):
            if not isinstance(rid_val, str) or not RUN_ID_RE.match(rid_val):
                raise TufReleaseError(
                    f"REFUSED: {label}.custom.{rid_name} is required for non-break-glass release"
                )
        if cm_id is not None and (not isinstance(cm_id, str) or not MARKER_ID_RE.match(cm_id)):
            raise TufReleaseError(f"REFUSED: {label}.custom.ceremony_marker_id invalid")

    pset = custom["plugin_set"]
    if not isinstance(pset, dict) or not {"in_tree", "out_of_tree"}.issubset(set(pset.keys())) or not set(pset.keys()).issubset({"in_tree", "out_of_tree", "canonical_digest"}):
        raise TufReleaseError(
            f"REFUSED: {label}.custom.plugin_set must have keys 'in_tree', 'out_of_tree' (optional 'canonical_digest')"
        )
    if "canonical_digest" in pset and (not isinstance(pset["canonical_digest"], str) or not PREFIXED_SHA256_RE.match(pset["canonical_digest"])):
        raise TufReleaseError(f"REFUSED: {label}.custom.plugin_set.canonical_digest invalid")
    if not isinstance(pset["in_tree"], list) or not isinstance(pset["out_of_tree"], list):
        raise TufReleaseError(f"REFUSED: {label}.custom.plugin_set entries must be lists")

    revoked = custom.get("revoked_versions")
    if revoked is not None:
        if not isinstance(revoked, list) or len(revoked) > 1024:
            raise TufReleaseError(f"REFUSED: {label}.custom.revoked_versions must be a list")
        seen_rev: set[int] = set()
        for rv in revoked:
            iv = _check_positive_int(rv, label=f"{label}.custom.revoked_versions[]")
            if iv in seen_rev:
                raise TufReleaseError(f"REFUSED: {label}.custom.revoked_versions contains duplicate {iv}")
            seen_rev.add(iv)
        if targets_version in seen_rev:
            raise TufReleaseError(
                f"REFUSED: release version {targets_version} is revoked by revoked_versions"
            )
    return custom


def _validate_target_entry_bounds(tpath: str, raw_len: Any, raw_digest: Any) -> tuple[int, str]:
    """Validate target path, per-kind length caps, and content-addressed digest match (v11 G-8 / F-5)."""
    if not isinstance(tpath, str) or not TARGET_PATH_RE.match(tpath):
        raise TufReleaseError(f"REFUSED: invalid target path {tpath!r}")
    if not isinstance(raw_digest, str) or not RAW_SHA256_RE.match(raw_digest):
        raise TufReleaseError(f"REFUSED: targets[{tpath!r}].hashes.sha256 invalid")
    m_blob = CONTENT_BLOB_TARGET_RE.match(tpath)
    if m_blob is not None:
        tlen = _check_positive_int(
            raw_len, label=f"targets[{tpath!r}].length", minimum=0, maximum=MAX_V11_BLOB_BYTES
        )
        if not hmac.compare_digest(raw_digest, m_blob.group(1)):
            raise TufReleaseError(
                f"REFUSED: content-addressed blob {tpath!r} declares sha256 {raw_digest!r} != {m_blob.group(1)!r}"
            )
        return tlen, raw_digest
    m_tree = CONTENT_TREE_TARGET_RE.match(tpath)
    if m_tree is not None:
        tlen = _check_positive_int(
            raw_len, label=f"targets[{tpath!r}].length", minimum=1, maximum=MAX_V11_TREE_BYTES
        )
        if not hmac.compare_digest(raw_digest, m_tree.group(1)):
            raise TufReleaseError(
                f"REFUSED: content-addressed tree {tpath!r} declares sha256 {raw_digest!r} != {m_tree.group(1)!r}"
            )
        return tlen, raw_digest
    tlen = _check_positive_int(raw_len, label=f"targets[{tpath!r}].length", minimum=1, maximum=MAX_TARGET_BYTES)
    return tlen, raw_digest


def _get_v11_contract() -> Any:
    """Lazily load and cache sibling `v11_contract.py` only on Schema v11 paths (keeps standalone v9 bundles intact)."""
    global _V11_CONTRACT_CACHE
    cached = _V11_CONTRACT_CACHE
    if cached is not None:
        return cached
    with _V11_CONTRACT_LOCK:
        if _V11_CONTRACT_CACHE is None:
            try:
                _V11_CONTRACT_CACHE = _load_sibling_tool("_tendcf_tuf_v11_contract", "v11_contract.py")
            except TufReleaseError:
                raise
            except Exception as exc:
                raise TufReleaseError(
                    f"REFUSED: Schema v11 support requires sibling v11_contract.py: {exc}"
                ) from exc
        return _V11_CONTRACT_CACHE


def verify_v11_goal_targets(
    goal_doc: Mapping[str, Any],
    verified_targets: VerifiedTargets | Mapping[str, VerifiedTargetEntry],
    *,
    goal_raw: bytes | None = None,
) -> tuple[str, ...]:
    """Verify that every v11 blob, artifact-tree, policy-tree pin, and optional goal file is bound in `verified_targets`.

    Enforces (PR #159 Astra H4/M4, Fable L3):
      - Strict structural validation of `goal_doc` (`schema_version == 11` + `v11_contract.validate_v11_goal_structure`).
      - When `goal_raw` is supplied: strict parse, canonical JCS byte equality with `goal_doc`, and matching `*.goal.json` target.
      - Exact SHA-256 pin match between `targets/policy-tree.tar` and `device-trust/entries/policy-tree/tree/sha256`.
      - Exact SHA-256 and length match for every present `file.content.blob` and `artifact-tree`.

    Returns the sorted tuple of content-addressed blob/tree target paths required by `goal_doc`.
    """
    targets_map: Mapping[str, VerifiedTargetEntry] = (
        verified_targets.targets if isinstance(verified_targets, VerifiedTargets) else verified_targets
    )
    policy_entry = targets_map.get("targets/policy-tree.tar")
    if policy_entry is None or policy_entry.length < 1:
        raise TufReleaseError("REFUSED: TUF targets missing mandatory targets/policy-tree.tar")

    if not isinstance(goal_doc, dict):
        raise TufReleaseError("REFUSED: v11 goal_doc must be a JSON object")

    if goal_raw is not None:
        try:
            parsed_raw = _APPROVAL.parse_strict_json(goal_raw)
        except Exception as exc:  # noqa: BLE001
            raise TufReleaseError(f"REFUSED: goal_raw is not valid strict JSON: {exc}") from exc
        if jcs_bytes(parsed_raw) != goal_raw:
            raise TufReleaseError("REFUSED: goal_raw is not canonical RFC 8785 JCS bytes")
        if jcs_bytes(goal_doc) != goal_raw:
            raise TufReleaseError("REFUSED: goal_doc does not match canonical goal_raw bytes")
        goal_hex = sha256_hex(goal_raw)
        goal_len = len(goal_raw)
        if not any(
            tpath.endswith(".goal.json")
            and entry.length == goal_len
            and hmac.compare_digest(entry.sha256, goal_hex)
            for tpath, entry in targets_map.items()
        ):
            raise TufReleaseError(
                f"REFUSED: TUF targets has no *.goal.json matching goal bytes ({goal_len} bytes, sha256:{goal_hex})"
            )

    sv = goal_doc.get("schema_version")
    if not isinstance(sv, int) or isinstance(sv, bool) or sv != 11:
        raise TufReleaseError(f"REFUSED: verify_v11_goal_targets requires schema_version == 11, got {sv!r}")

    v11c = _get_v11_contract()
    v11_errors = v11c.validate_v11_goal_structure(goal_doc)
    if v11_errors:
        code, msg = v11_errors[0]
        raise TufReleaseError(f"REFUSED: v11 goal_doc failed structural validation ({code}): {msg}")

    domains = goal_doc["domains"]
    dt = domains.get("device-trust")
    dt_entries = dt.get("entries") if isinstance(dt, dict) else None
    pt_bucket = dt_entries.get("policy-tree") if isinstance(dt_entries, dict) else None
    pt_tree = pt_bucket.get("tree") if isinstance(pt_bucket, dict) else None
    pinned_policy_sha = pt_tree.get("sha256") if isinstance(pt_tree, dict) else None
    if not isinstance(pinned_policy_sha, str) or not PREFIXED_SHA256_RE.match(pinned_policy_sha):
        raise TufReleaseError("REFUSED: v11 goal device-trust/policy-tree/tree/sha256 missing or invalid")
    pinned_policy_hex = pinned_policy_sha.split(":", 1)[1]
    if not hmac.compare_digest(policy_entry.sha256, pinned_policy_hex):
        raise TufReleaseError(
            f"REFUSED: targets/policy-tree.tar sha256 {policy_entry.sha256!r} != goal device-trust pin {pinned_policy_hex!r}"
        )

    required: set[str] = set()
    for dom_name, dom in domains.items():
        if dom_name == "device-trust":
            continue
        entries = dom.get("entries")
        if entries is None:
            continue
        files = entries.get("file") or {}
        for fpath, fentry in files.items():
            if fentry["state"] != "present":
                continue
            blob = fentry["content"]["blob"]
            bhex = blob["sha256"].split(":", 1)[1]
            bsize = blob["size_bytes"]
            tkey = f"targets/blobs/sha256-{bhex}"
            tentry = targets_map.get(tkey)
            if tentry is None:
                raise TufReleaseError(f"REFUSED: {dom_name}/file/{fpath!r} requires missing TUF target {tkey!r}")
            if not hmac.compare_digest(tentry.sha256, bhex):
                raise TufReleaseError(
                    f"REFUSED: {dom_name}/file/{fpath!r} blob sha256 {bhex!r} != TUF target sha256 {tentry.sha256!r}"
                )
            if tentry.length != bsize:
                raise TufReleaseError(
                    f"REFUSED: {dom_name}/file/{fpath!r} size_bytes={bsize!r} != TUF length={tentry.length}"
                )
            required.add(tkey)

        trees = entries.get("artifact-tree") or {}
        for tid, tdoc in trees.items():
            thex = tdoc["sha256"].split(":", 1)[1]
            tsize = tdoc["total_bytes"]
            tkey = f"targets/trees/sha256-{thex}.tar"
            tentry = targets_map.get(tkey)
            if tentry is None:
                raise TufReleaseError(
                    f"REFUSED: {dom_name}/artifact-tree/{tid!r} requires missing TUF target {tkey!r}"
                )
            if not hmac.compare_digest(tentry.sha256, thex):
                raise TufReleaseError(
                    f"REFUSED: {dom_name}/artifact-tree/{tid!r} sha256 {thex!r} != TUF target sha256 {tentry.sha256!r}"
                )
            if tentry.length != tsize:
                raise TufReleaseError(
                    f"REFUSED: {dom_name}/artifact-tree/{tid!r} total_bytes={tsize!r} != TUF length={tentry.length}"
                )
            required.add(tkey)
    return tuple(sorted(required))


def verify_tuf_release(
    *,
    trusted_root_bytes: bytes,
    timestamp_bytes: bytes,
    snapshot_bytes: bytes,
    targets_bytes: bytes,
    release_dir: Path | None = None,
    target_paths: Sequence[str] | None = None,
    root_updates: Sequence[bytes] = (),
    high_water_mark: HighWaterMarkState | None = None,
    require_advance: bool = False,
    revoked_versions: Sequence[int] = (),
    allow_expired_online_metadata: bool = False,
    return_target_bytes: bool = False,
    now: datetime.datetime | None = None,
) -> VerifiedRelease:
    """Execute full TUF-subset client verification (TUF Spec §5.3–§5.7) with high-water-mark protection.

    `allow_expired_online_metadata=True` is strictly reserved for the publisher authenticating its
    own durable HWM-pinned last-published baseline (H6); it is REFUSED without `high_water_mark`
    and never weakens root expiry, signature verification, HWM digest pinning, or target hashes.
    """
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if allow_expired_online_metadata and high_water_mark is None:
        raise TufReleaseError(
            "REFUSED: allow_expired_online_metadata requires a durable high_water_mark binding"
        )

    # 1. Verify root chain (out-of-band trusted root + optional N->N+1 rotations) and H10 continuity.
    root = verify_root_chain(trusted_root_bytes, root_updates=root_updates, now=current_time)
    if high_water_mark is not None:
        if allow_expired_online_metadata:
            if root.version != high_water_mark.root_version or not hmac.compare_digest(
                root.sha256, high_water_mark.root_sha256
            ):
                raise TufReleaseError(
                    f"REFUSED: publisher expiry recovery requires exact durable HWM root match "
                    f"(got v{root.version}, hwm v{high_water_mark.root_version})"
                )
        if root.version < high_water_mark.root_version:
            raise TufReleaseError(
                f"REFUSED: root rollback detected (v{root.version} < hwm v{high_water_mark.root_version})"
            )
        chain_sha_at_hwm = root.chain_digests.get(high_water_mark.root_version)
        if chain_sha_at_hwm is None:
            raise TufReleaseError(
                f"REFUSED: root continuity failure — persisted trusted root v{high_water_mark.root_version} "
                "is absent from the verified root chain (resume from persisted root or supply full chain)"
            )
        if not hmac.compare_digest(chain_sha_at_hwm, high_water_mark.root_sha256):
            raise TufReleaseError(
                f"REFUSED: root continuity failure — verified root v{high_water_mark.root_version} "
                "digest does not match persisted high-water mark (alternate intermediate / equivocation)"
            )

    # 2. Verify timestamp.json.
    ts_doc = parse_canonical_json_bytes(timestamp_bytes, label="timestamp.json")
    ts_signed, ts_sigs = _validate_envelope(ts_doc, expected_type="timestamp", label="timestamp.json")
    if set(ts_signed.keys()) != {"_type", "spec_version", "version", "expires", "snapshot_meta"}:
        raise TufReleaseError("REFUSED: timestamp.json.signed has unexpected keys")
    verify_role_signatures(
        "timestamp",
        ts_signed,
        ts_sigs,
        keys=root.keys,
        role_spec=root.roles["timestamp"],
        label="timestamp.json",
    )
    ts_version = _check_positive_int(ts_signed["version"], label="timestamp.version")
    ts_expires = parse_utc_timestamp(ts_signed["expires"], label="timestamp.expires")
    if not allow_expired_online_metadata and current_time >= ts_expires:
        raise TufReleaseError(
            f"REFUSED: timestamp.json v{ts_version} expired at {format_utc_timestamp(ts_expires)} "
            "(freeze attack rejected)"
        )
    ts_sha = sha256_hex(timestamp_bytes)
    if high_water_mark is not None:
        if allow_expired_online_metadata and (
            ts_version != high_water_mark.timestamp_version
            or not hmac.compare_digest(ts_sha, high_water_mark.timestamp_sha256)
        ):
            raise TufReleaseError(
                f"REFUSED: publisher expiry recovery requires exact durable HWM timestamp match "
                f"(got v{ts_version}, hwm v{high_water_mark.timestamp_version})"
            )
        if ts_version < high_water_mark.timestamp_version:
            raise TufReleaseError(
                f"REFUSED: timestamp rollback detected (v{ts_version} < hwm v{high_water_mark.timestamp_version})"
            )
        if ts_version == high_water_mark.timestamp_version and not hmac.compare_digest(
            ts_sha, high_water_mark.timestamp_sha256
        ):
            raise TufReleaseError(
                f"REFUSED: timestamp v{ts_version} digest mismatch against high-water mark"
            )
    snap_meta = _parse_metafile_entry(ts_signed["snapshot_meta"], label="timestamp.snapshot_meta")

    # 3. Verify snapshot.json bytes against timestamp BEFORE parsing.
    if len(snapshot_bytes) != snap_meta.length:
        raise TufReleaseError(
            f"REFUSED: snapshot.json byte length {len(snapshot_bytes)} != timestamp.snapshot_meta.length {snap_meta.length}"
        )
    snap_sha = sha256_hex(snapshot_bytes)
    if not hmac.compare_digest(snap_sha, snap_meta.sha256):
        raise TufReleaseError("REFUSED: snapshot.json SHA-256 mismatch against timestamp.snapshot_meta")

    snap_doc = parse_canonical_json_bytes(snapshot_bytes, label="snapshot.json")
    snap_signed, snap_sigs = _validate_envelope(snap_doc, expected_type="snapshot", label="snapshot.json")
    if set(snap_signed.keys()) != {"_type", "spec_version", "version", "expires", "meta"}:
        raise TufReleaseError("REFUSED: snapshot.json.signed has unexpected keys")
    verify_role_signatures(
        "snapshot",
        snap_signed,
        snap_sigs,
        keys=root.keys,
        role_spec=root.roles["snapshot"],
        label="snapshot.json",
    )
    snap_version = _check_positive_int(snap_signed["version"], label="snapshot.version")
    if snap_version != snap_meta.version:
        raise TufReleaseError(
            f"REFUSED: snapshot.json version {snap_version} != timestamp.snapshot_meta.version {snap_meta.version}"
        )
    snap_expires = parse_utc_timestamp(snap_signed["expires"], label="snapshot.expires")
    if not allow_expired_online_metadata and current_time >= snap_expires:
        raise TufReleaseError(
            f"REFUSED: snapshot.json v{snap_version} expired at {format_utc_timestamp(snap_expires)}"
        )
    if high_water_mark is not None:
        if allow_expired_online_metadata and (
            snap_version != high_water_mark.snapshot_version
            or not hmac.compare_digest(snap_sha, high_water_mark.snapshot_sha256)
        ):
            raise TufReleaseError(
                f"REFUSED: publisher expiry recovery requires exact durable HWM snapshot match "
                f"(got v{snap_version}, hwm v{high_water_mark.snapshot_version})"
            )
        if snap_version < high_water_mark.snapshot_version:
            raise TufReleaseError(
                f"REFUSED: snapshot rollback detected (v{snap_version} < hwm v{high_water_mark.snapshot_version})"
            )
        if snap_version == high_water_mark.snapshot_version and not hmac.compare_digest(
            snap_sha, high_water_mark.snapshot_sha256
        ):
            raise TufReleaseError(
                f"REFUSED: snapshot v{snap_version} digest mismatch against high-water mark"
            )

    snap_meta_map = snap_signed["meta"]
    if not isinstance(snap_meta_map, dict) or set(snap_meta_map.keys()) != {"targets.json"}:
        raise TufReleaseError("REFUSED: snapshot.json.meta must contain exact key 'targets.json'")
    targets_meta = _parse_metafile_entry(snap_meta_map["targets.json"], label="snapshot.meta['targets.json']")

    # 4. Verify targets.json bytes against snapshot BEFORE parsing.
    if len(targets_bytes) != targets_meta.length:
        raise TufReleaseError(
            f"REFUSED: targets.json byte length {len(targets_bytes)} != snapshot.meta length {targets_meta.length}"
        )
    targets_sha = sha256_hex(targets_bytes)
    if not hmac.compare_digest(targets_sha, targets_meta.sha256):
        raise TufReleaseError("REFUSED: targets.json SHA-256 mismatch against snapshot.meta['targets.json']")

    tgt_doc = parse_canonical_json_bytes(targets_bytes, label="targets.json")
    tgt_signed, tgt_sigs = _validate_envelope(tgt_doc, expected_type="targets", label="targets.json")
    if set(tgt_signed.keys()) != {"_type", "spec_version", "version", "expires", "targets", "custom"}:
        raise TufReleaseError("REFUSED: targets.json.signed has unexpected keys")
    verify_role_signatures(
        "targets",
        tgt_signed,
        tgt_sigs,
        keys=root.keys,
        role_spec=root.roles["targets"],
        label="targets.json",
    )
    tgt_version = _check_positive_int(tgt_signed["version"], label="targets.version")
    if tgt_version != targets_meta.version:
        raise TufReleaseError(
            f"REFUSED: targets.json version {tgt_version} != snapshot.meta version {targets_meta.version}"
        )
    tgt_expires = parse_utc_timestamp(tgt_signed["expires"], label="targets.expires")
    if not allow_expired_online_metadata and current_time >= tgt_expires:
        raise TufReleaseError(
            f"REFUSED: targets.json v{tgt_version} expired at {format_utc_timestamp(tgt_expires)}"
        )
    if tgt_version in set(revoked_versions):
        raise TufReleaseError(f"REFUSED: release version {tgt_version} is revoked by emergency policy")
    if high_water_mark is not None:
        if allow_expired_online_metadata and (
            tgt_version != high_water_mark.targets_version
            or not hmac.compare_digest(targets_sha, high_water_mark.targets_sha256)
        ):
            raise TufReleaseError(
                f"REFUSED: publisher expiry recovery requires exact durable HWM targets match "
                f"(got v{tgt_version}, hwm v{high_water_mark.targets_version})"
            )
        if tgt_version < high_water_mark.targets_version:
            raise TufReleaseError(
                f"REFUSED: release rollback detected (targets v{tgt_version} < hwm v{high_water_mark.targets_version})"
            )
        if require_advance and tgt_version <= high_water_mark.targets_version:
            raise TufReleaseError(
                f"REFUSED: release version {tgt_version} must strictly exceed high-water mark "
                f"{high_water_mark.targets_version}"
            )
        if tgt_version == high_water_mark.targets_version and not hmac.compare_digest(
            targets_sha, high_water_mark.targets_sha256
        ):
            raise TufReleaseError(
                f"REFUSED: targets v{tgt_version} digest mismatch against high-water mark"
            )

    raw_targets = tgt_signed["targets"]
    if not isinstance(raw_targets, dict) or len(raw_targets) < 2 or len(raw_targets) > 4096:
        raise TufReleaseError("REFUSED: targets.json.targets must contain policy-tree.tar and >=1 host goal file")
    parsed_targets: dict[str, VerifiedTargetEntry] = {}
    has_policy_tar = False
    goal_count = 0
    for tpath, tentry in raw_targets.items():
        if not isinstance(tpath, str) or not TARGET_PATH_RE.match(tpath):
            raise TufReleaseError(f"REFUSED: invalid target path {tpath!r}")
        if not isinstance(tentry, dict) or set(tentry.keys()) != {"length", "hashes"}:
            raise TufReleaseError(f"REFUSED: targets[{tpath!r}] must have keys 'length' and 'hashes'")
        thashes = tentry["hashes"]
        if not isinstance(thashes, dict) or set(thashes.keys()) != {"sha256"}:
            raise TufReleaseError(f"REFUSED: targets[{tpath!r}].hashes must have exact key 'sha256'")
        tlen, tdigest = _validate_target_entry_bounds(tpath, tentry["length"], thashes["sha256"])
        parsed_targets[tpath] = VerifiedTargetEntry(path=tpath, length=tlen, sha256=tdigest)
        if tpath == "targets/policy-tree.tar":
            has_policy_tar = True
        elif tpath.endswith(".goal.json"):
            goal_count += 1
    if not has_policy_tar or goal_count < 1:
        raise TufReleaseError(
            "REFUSED: targets.json must include 'targets/policy-tree.tar' and at least one '*.goal.json'"
        )

    custom = _validate_targets_custom(tgt_signed["custom"], targets_version=tgt_version, label="targets.json")
    verified_targets = VerifiedTargets(
        version=tgt_version,
        expires=tgt_expires,
        targets=parsed_targets,
        custom=custom,
        sha256=targets_sha,
        raw_bytes=bytes(targets_bytes),
    )

    # 5. Verify on-disk target artifacts if release_dir was supplied (H5: optionally return exact verified bytes!).
    checked_paths: list[str] = []
    verified_bytes_map: dict[str, bytes] = {}
    if release_dir is not None:
        to_check = list(target_paths) if target_paths is not None else sorted(parsed_targets.keys())
        if not to_check:
            raise TufReleaseError("REFUSED: target_paths cannot be empty when verifying release_dir")
        for tpath in to_check:
            entry = parsed_targets.get(tpath)
            if entry is None:
                raise TufReleaseError(f"REFUSED: requested target {tpath!r} is not listed in targets.json")
            parts = tuple(tpath.split("/"))
            artifact_bytes = read_file_in_dir_nofollow(
                release_dir,
                parts,
                max_bytes=entry.length,
                label=f"target {tpath}",
            )
            if len(artifact_bytes) != entry.length:
                raise TufReleaseError(
                    f"REFUSED: target {tpath!r} length {len(artifact_bytes)} != signed length {entry.length}"
                )
            actual_sha = sha256_hex(artifact_bytes)
            if not hmac.compare_digest(actual_sha, entry.sha256):
                raise TufReleaseError(
                    f"REFUSED: target {tpath!r} SHA-256 {actual_sha} != signed SHA-256 {entry.sha256}"
                )
            checked_paths.append(tpath)
            if return_target_bytes:
                verified_bytes_map[tpath] = artifact_bytes

    next_hwm = HighWaterMarkState(
        root_version=root.version,
        root_sha256=root.sha256,
        timestamp_version=ts_version,
        timestamp_sha256=ts_sha,
        snapshot_version=snap_version,
        snapshot_sha256=snap_sha,
        targets_version=tgt_version,
        targets_sha256=targets_sha,
    )
    return VerifiedRelease(
        root=root,
        timestamp_version=ts_version,
        timestamp_expires=ts_expires,
        timestamp_sha256=ts_sha,
        snapshot_version=snap_version,
        snapshot_expires=snap_expires,
        snapshot_sha256=snap_sha,
        targets=verified_targets,
        verified_target_paths=tuple(checked_paths),
        next_high_water_mark=next_hwm,
        target_bytes=verified_bytes_map,
    )


# ---------------------------------------------------------------------------
# Metadata construction & signing
# ---------------------------------------------------------------------------


def sign_tuf_metadata(role: str, signed_obj: Mapping[str, Any], signers: Sequence[SignerBackend]) -> bytes:
    """Build canonical RFC 8785 JCS TUF metadata signed by every signer in `signers`."""
    if not signers:
        raise TufReleaseError(f"REFUSED: at least one signer is required for TUF role {role!r}")
    payload = tuf_signing_payload(role, signed_obj)
    seen: set[str] = set()
    signatures: list[dict[str, str]] = []
    for signer in signers:
        kid = signer.keyid
        parse_ed25519_keyid(kid, label=f"{role} signer keyid")
        if kid in seen:
            raise TufReleaseError(f"REFUSED: duplicate signer keyid {kid!r} for role {role!r}")
        seen.add(kid)
        sig = signer.sign(payload)
        signatures.append({"keyid": kid, "sig": sig})
    signatures.sort(key=lambda item: item["keyid"])
    return jcs_bytes({"signed": dict(signed_obj), "signatures": signatures})


def build_root_metadata(
    *,
    version: int,
    expires: datetime.datetime,
    roles: Mapping[str, TufRoleSpec],
    signers: Sequence[SignerBackend],
) -> bytes:
    """Build and sign a canonical TUF `root.json`."""
    _check_positive_int(version, label="root.version")
    keys_map: dict[str, dict[str, Any]] = {}
    roles_map: dict[str, dict[str, Any]] = {}
    for rname, rspec in sorted(roles.items()):
        if rname not in TUF_ROLES_ALLOWED:
            raise TufReleaseError(f"REFUSED: unknown TUF role {rname!r}")
        for kid in rspec.keyids:
            pub_raw = parse_ed25519_keyid(kid, label=f"root role {rname!r} keyid")
            keys_map[kid] = {
                "keytype": "ed25519",
                "scheme": "ed25519",
                "keyval": {"public": pub_raw.hex()},
            }
        roles_map[rname] = {"keyids": sorted(rspec.keyids), "threshold": rspec.threshold}
    signed = {
        "_type": "root",
        "spec_version": TUF_SPEC_VERSION,
        "version": version,
        "expires": format_utc_timestamp(expires),
        "consistent_snapshot": True,
        "keys": keys_map,
        "roles": roles_map,
    }
    raw = sign_tuf_metadata("root", signed, signers)
    _parse_root_structure(raw, label="built root.json")
    return raw


def build_and_sign_tuf_release(
    *,
    trusted_root_bytes: bytes,
    release_dir: Path,
    target_digests: Mapping[str, tuple[int, str]],
    custom: Mapping[str, Any],
    release_version: int,
    targets_signers: Sequence[SignerBackend],
    snapshot_signers: Sequence[SignerBackend],
    timestamp_signers: Sequence[SignerBackend],
    previous_hwm: HighWaterMarkState | None = None,
    targets_ttl_seconds: int = 7 * 24 * 3600,
    snapshot_ttl_seconds: int = 24 * 3600,
    timestamp_ttl_seconds: int = 6 * 3600,
    now: datetime.datetime | None = None,
) -> VerifiedRelease:
    """Sign `targets.json`, `snapshot.json`, `timestamp.json` into `release_dir` and self-verify."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    _check_positive_int(release_version, label="release_version")
    if previous_hwm is not None and release_version != previous_hwm.targets_version + 1:
        raise TufReleaseError(
            f"REFUSED: new release_version {release_version} must equal previous release + 1 "
            f"({previous_hwm.targets_version + 1})"
        )
    if targets_ttl_seconds < 60 or snapshot_ttl_seconds < 60 or timestamp_ttl_seconds < 60:
        raise TufReleaseError("REFUSED: TUF metadata TTLs must be at least 60 seconds")

    targets_map: dict[str, dict[str, Any]] = {}
    for tpath, (tlen, tsha) in sorted(target_digests.items()):
        raw_sha = tsha[len("sha256:"):] if isinstance(tsha, str) and tsha.startswith("sha256:") else tsha
        valid_len, valid_sha = _validate_target_entry_bounds(tpath, tlen, raw_sha)
        targets_map[tpath] = {
            "length": valid_len,
            "hashes": {"sha256": valid_sha},
        }

    custom_copy = dict(custom)
    custom_copy["release_number"] = release_version
    _validate_targets_custom(custom_copy, targets_version=release_version, label="targets.json")

    targets_signed = {
        "_type": "targets",
        "spec_version": TUF_SPEC_VERSION,
        "version": release_version,
        "expires": format_utc_timestamp(current_time + datetime.timedelta(seconds=targets_ttl_seconds)),
        "targets": targets_map,
        "custom": custom_copy,
    }
    targets_bytes = sign_tuf_metadata("targets", targets_signed, targets_signers)

    snap_version = (previous_hwm.snapshot_version + 1) if previous_hwm is not None else release_version
    snapshot_signed = {
        "_type": "snapshot",
        "spec_version": TUF_SPEC_VERSION,
        "version": snap_version,
        "expires": format_utc_timestamp(current_time + datetime.timedelta(seconds=snapshot_ttl_seconds)),
        "meta": {
            "targets.json": {
                "version": release_version,
                "length": len(targets_bytes),
                "hashes": {"sha256": sha256_hex(targets_bytes)},
            }
        },
    }
    snapshot_bytes = sign_tuf_metadata("snapshot", snapshot_signed, snapshot_signers)

    ts_version = (previous_hwm.timestamp_version + 1) if previous_hwm is not None else release_version
    timestamp_signed = {
        "_type": "timestamp",
        "spec_version": TUF_SPEC_VERSION,
        "version": ts_version,
        "expires": format_utc_timestamp(current_time + datetime.timedelta(seconds=timestamp_ttl_seconds)),
        "snapshot_meta": {
            "version": snap_version,
            "length": len(snapshot_bytes),
            "hashes": {"sha256": sha256_hex(snapshot_bytes)},
        },
    }
    timestamp_bytes = sign_tuf_metadata("timestamp", timestamp_signed, timestamp_signers)

    # Self-verify EVERYTHING (including every on-disk target artifact in release_dir!) BEFORE publishing metadata!
    verified = verify_tuf_release(
        trusted_root_bytes=trusted_root_bytes,
        timestamp_bytes=timestamp_bytes,
        snapshot_bytes=snapshot_bytes,
        targets_bytes=targets_bytes,
        release_dir=release_dir,
        high_water_mark=previous_hwm,
        require_advance=previous_hwm is not None,
        now=current_time,
    )

    # Atomic consistent-snapshot + current metadata writes.
    atomic_write_bytes(release_dir / f"{release_version}.targets.json", targets_bytes, mode=0o644)
    atomic_write_bytes(release_dir / "targets.json", targets_bytes, mode=0o644)
    atomic_write_bytes(release_dir / f"{snap_version}.snapshot.json", snapshot_bytes, mode=0o644)
    atomic_write_bytes(release_dir / "snapshot.json", snapshot_bytes, mode=0o644)
    atomic_write_bytes(release_dir / "timestamp.json", timestamp_bytes, mode=0o644)
    return verified


def refresh_online_metadata(
    *,
    trusted_root_bytes: bytes,
    release_dir: Path,
    hwm_path: Path,
    timestamp_signers: Sequence[SignerBackend],
    snapshot_signers: Sequence[SignerBackend] | None = None,
    snapshot_ttl_seconds: int = 24 * 3600,
    timestamp_ttl_seconds: int = 6 * 3600,
    root_updates: Sequence[bytes] = (),
    now: datetime.datetime | None = None,
) -> VerifiedRelease:
    """Refresh short-lived `timestamp.json` (and optionally `snapshot.json`) over an HWM-authenticated release (H6)."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if snapshot_ttl_seconds < 60 or timestamp_ttl_seconds < 60:
        raise TufReleaseError("REFUSED: TUF metadata TTLs must be at least 60 seconds")

    with _lock_hwm_path(hwm_path):
        prev_hwm = load_high_water_mark(hwm_path)
        if prev_hwm is None:
            raise TufReleaseError(f"REFUSED: refresh-timestamp requires existing durable HWM at {hwm_path}")
        ts_old = read_file_in_dir_nofollow(release_dir, ("timestamp.json",), max_bytes=MAX_METADATA_BYTES, label="timestamp.json")
        snap_old = read_file_in_dir_nofollow(release_dir, ("snapshot.json",), max_bytes=MAX_METADATA_BYTES, label="snapshot.json")
        tgt_old = read_file_in_dir_nofollow(release_dir, ("targets.json",), max_bytes=MAX_METADATA_BYTES, label="targets.json")
        prev_verified = verify_tuf_release(
            trusted_root_bytes=trusted_root_bytes,
            timestamp_bytes=ts_old,
            snapshot_bytes=snap_old,
            targets_bytes=tgt_old,
            release_dir=release_dir,
            root_updates=root_updates,
            high_water_mark=prev_hwm,
            allow_expired_online_metadata=True,
            now=current_time,
        )
        if snapshot_signers:
            new_snap_version = prev_hwm.snapshot_version + 1
            snapshot_signed = {
                "_type": "snapshot",
                "spec_version": TUF_SPEC_VERSION,
                "version": new_snap_version,
                "expires": format_utc_timestamp(current_time + datetime.timedelta(seconds=snapshot_ttl_seconds)),
                "meta": {
                    "targets.json": {
                        "version": prev_verified.targets.version,
                        "length": len(tgt_old),
                        "hashes": {"sha256": sha256_hex(tgt_old)},
                    }
                },
            }
            snap_bytes = sign_tuf_metadata("snapshot", snapshot_signed, snapshot_signers)
        else:
            new_snap_version = prev_verified.snapshot_version
            snap_bytes = snap_old

        new_ts_version = prev_hwm.timestamp_version + 1
        timestamp_signed = {
            "_type": "timestamp",
            "spec_version": TUF_SPEC_VERSION,
            "version": new_ts_version,
            "expires": format_utc_timestamp(current_time + datetime.timedelta(seconds=timestamp_ttl_seconds)),
            "snapshot_meta": {
                "version": new_snap_version,
                "length": len(snap_bytes),
                "hashes": {"sha256": sha256_hex(snap_bytes)},
            },
        }
        ts_bytes = sign_tuf_metadata("timestamp", timestamp_signed, timestamp_signers)

        # Strict client verification (allow_expired_online_metadata=False!) BEFORE publishing refreshed files.
        refreshed = verify_tuf_release(
            trusted_root_bytes=trusted_root_bytes,
            timestamp_bytes=ts_bytes,
            snapshot_bytes=snap_bytes,
            targets_bytes=tgt_old,
            release_dir=release_dir,
            root_updates=root_updates,
            high_water_mark=prev_hwm,
            allow_expired_online_metadata=False,
            now=current_time,
        )
        _check_hwm_transition(prev_hwm, refreshed.next_high_water_mark)
        if snapshot_signers:
            atomic_write_bytes(release_dir / f"{new_snap_version}.snapshot.json", snap_bytes, mode=0o644)
            atomic_write_bytes(release_dir / "snapshot.json", snap_bytes, mode=0o644)
        atomic_write_bytes(release_dir / "timestamp.json", ts_bytes, mode=0o644)
        atomic_write_bytes(hwm_path, jcs_bytes(refreshed.next_high_water_mark.to_dict()), mode=0o600)
        return refreshed


# ---------------------------------------------------------------------------
# Shared External `generations_root` Exclusive Binder (4-file v9 + Stage 4 v11)
# ---------------------------------------------------------------------------

GENERATIONS_OWNER_FILENAME = ".tendcf-generations-owner.json"
GENERATIONS_BIND_JOURNAL_FILENAME = ".generations-bind-journal.json"
GEN_BIND_TMP_NAME_RE = re.compile(r"\A\.tendcf-generations-owner\.tmp-[0-9]+-[0-9]+-[0-9]+-[0-9a-f]{12}\Z")
FS_ID_MAX = (1 << 64) - 1
_CANONICAL_UINT_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,19})\Z")

_BIND_O_DIR_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_BIND_O_FILE_NOFOLLOW = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NONBLOCK", 0)
)


class ExternalGenerationsRootBindError(ValueError):
    """Structured fail-closed error raised by the shared external generations_root binder."""

    def __init__(self, message: str, *, code: str = "integrity_error") -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


def encode_fs_id(val: int, *, label: str = "fs_id") -> str:
    """Encode an unsigned 64-bit filesystem identifier (`st_dev`/`st_ino`) as a canonical decimal string for JCS."""
    if not isinstance(val, int) or isinstance(val, bool) or val < 0 or val > FS_ID_MAX:
        raise ExternalGenerationsRootBindError(f"filesystem identifier {label} out of uint64 bounds: {val!r}", code="integrity_error")
    return str(val)


def decode_fs_id(raw: Any) -> int | None:
    """Decode an unsigned 64-bit filesystem identifier from canonical decimal string OR legacy JSON integer."""
    if isinstance(raw, str):
        if _CANONICAL_UINT_RE.fullmatch(raw) is None:
            return None
        val = int(raw, 10)
        return val if 0 <= val <= FS_ID_MAX else None
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw if 0 <= raw <= FS_ID_MAX else None
    return None


def _durable_fsync_dir_fd(fd: int) -> None:
    """Flush a directory descriptor durably (`_durable_fsync_fd`), tolerating only unsupported dir-fsync `EINVAL`/`ENOTSUP`."""
    try:
        _durable_fsync_fd(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP)):
            raise


def _bind_read_linux_fd_mount_id(fd: int) -> int | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def _bind_open_trusted_root_dfd(path: Path, *, label: str, require_private: bool = False) -> tuple[int, os.stat_result, int | None]:
    raw = os.fspath(path)
    if not raw.startswith("/") or "\x00" in raw:
        raise ExternalGenerationsRootBindError(f"invalid root path {raw!r} for {label}", code="invalid_path")
    parts = [p for p in raw.split("/") if p]
    cur_fd = os.open("/", _BIND_O_DIR_NOFOLLOW)
    try:
        for comp in parts:
            try:
                nxt_fd = os.open(comp, _BIND_O_DIR_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                raise ExternalGenerationsRootBindError(f"cannot safely open {label} ({raw!r}): {exc}", code="integrity_error") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ExternalGenerationsRootBindError(f"{label} ({raw!r}) is not a directory", code="integrity_error")
        if st.st_uid != os.geteuid() or (st.st_mode & 0o022):
            raise ExternalGenerationsRootBindError(
                f"{label} ({raw!r}) has untrusted owner or group/world write bits", code="integrity_error"
            )
        if require_private and (st.st_mode & 0o077):
            raise ExternalGenerationsRootBindError(
                f"{label} ({raw!r}) is not private (mode {oct(st.st_mode)})", code="integrity_error"
            )
        mnt_id = _bind_read_linux_fd_mount_id(cur_fd)
        if sys.platform.startswith("linux") and mnt_id is None:
            raise ExternalGenerationsRootBindError(
                f"{label} ({raw!r}) Linux mount identity unavailable (fail-closed)", code="integrity_error"
            )
        return cur_fd, st, mnt_id
    except BaseException:
        os.close(cur_fd)
        raise


def _bind_read_regular_file_at_dfd(parent_dfd: int, name: str, *, max_bytes: int, label: str) -> bytes:
    if "/" in name or name in ("", ".", ".."):
        raise ExternalGenerationsRootBindError(f"invalid filename {name!r} for {label}", code="invalid_path")
    fd = os.open(name, _BIND_O_FILE_NOFOLLOW, dir_fd=parent_dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ExternalGenerationsRootBindError(f"{label} is not a regular file", code="integrity_error")
        if st.st_size > max_bytes:
            raise ExternalGenerationsRootBindError(
                f"{label} size {st.st_size} exceeds {max_bytes}-byte cap", code="size_cap_exceeded"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ExternalGenerationsRootBindError(f"{label} exceeded {max_bytes}-byte cap while reading", code="size_cap_exceeded")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _bind_atomic_write_bytes_at_dfd(parent_dfd: int, name: str, data: bytes, *, mode: int = 0o600) -> None:
    if "/" in name or name in ("", ".", ".."):
        raise ExternalGenerationsRootBindError(f"invalid atomic write target {name!r}", code="invalid_path")
    tmp = f".tmp-{name}-{os.getpid()}-{secrets.token_hex(6)}"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp, wflags, mode, dir_fd=parent_dfd)
    try:
        view = memoryview(data)
        off = 0
        while off < len(view):
            n = os.write(fd, view[off:])
            if n <= 0:
                raise OSError(errno.EIO, "short write")
            off += n
        os.fchmod(fd, mode)
        _durable_fsync_fd(fd)
    except BaseException:
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(tmp, dir_fd=parent_dfd)
            except OSError:
                pass
        raise
    os.close(fd)
    try:
        os.replace(tmp, name, src_dir_fd=parent_dfd, dst_dir_fd=parent_dfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=parent_dfd)
        except OSError:
            pass
        raise
    _durable_fsync_dir_fd(parent_dfd)


def assert_no_state_gens_overlap(state_dir: Path, generations_root: Path) -> None:
    """Reject ancestor overlap between `state_dir` and external `generations_root` in BOTH directions."""
    s_real = Path(os.path.realpath(os.fspath(state_dir)))
    g_real = Path(os.path.realpath(os.fspath(generations_root)))
    if g_real == s_real or g_real.is_relative_to(s_real) or s_real.is_relative_to(g_real):
        raise ExternalGenerationsRootBindError(
            f"external generations_root {generations_root!r} overlaps state_dir {state_dir!r}",
            code="generations_root_overlap",
        )


def verify_external_generations_root_owner(
    gens_dfd: int,
    state_dir: Path,
    state_st: os.stat_result,
    *,
    generations_root: Path,
    host_id: str | None = None,
    host_key: str | None = None,
) -> None:
    """Verify external `generations_root` carries a valid owner binding matching this exact `state_dir`."""
    assert_no_state_gens_overlap(state_dir, generations_root)
    try:
        raw = _bind_read_regular_file_at_dfd(
            gens_dfd, GENERATIONS_OWNER_FILENAME, max_bytes=8192, label=f"{generations_root}/{GENERATIONS_OWNER_FILENAME}"
        )
    except (OSError, ExternalGenerationsRootBindError) as exc:
        raise ExternalGenerationsRootBindError(
            f"external generations_root {generations_root!r} missing valid {GENERATIONS_OWNER_FILENAME}: {exc}",
            code="generations_root_owner_mismatch",
        ) from exc
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ExternalGenerationsRootBindError(
            f"corrupt {GENERATIONS_OWNER_FILENAME} in {generations_root!r}",
            code="generations_root_owner_mismatch",
        ) from exc
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise ExternalGenerationsRootBindError(
            f"invalid {GENERATIONS_OWNER_FILENAME} schema in {generations_root!r}",
            code="generations_root_owner_mismatch",
        )
    owner_dev = decode_fs_id(doc.get("state_dir_dev"))
    owner_ino = decode_fs_id(doc.get("state_dir_ino"))
    owner_path = doc.get("state_dir")
    expected_real = os.path.realpath(os.fspath(state_dir))
    if (
        owner_dev is None
        or owner_ino is None
        or owner_dev != state_st.st_dev
        or owner_ino != state_st.st_ino
        or not isinstance(owner_path, str)
        or os.path.realpath(owner_path) != expected_real
        or (host_id is not None and doc.get("host_id") != host_id)
        or (host_key is not None and doc.get("host_key") != host_key)
    ):
        raise ExternalGenerationsRootBindError(
            f"external generations_root {generations_root!r} is bound to a different validator state",
            code="generations_root_owner_mismatch",
        )


def bind_external_generations_root(
    state_dir: Path,
    generations_root: Path,
    *,
    host_id: str,
    host_key: str,
) -> Path:
    """Atomically bind an empty external `generations_root` exclusively to one `state_dir` via journaled temp+link.

    Lives in `tuf_release.py` so BOTH the 4-file standalone v9 verifier bundle and Stage 4 v11 share one single
    canonical implementation (zero duplication) and serialize 64-bit `st_dev`/`st_ino` as canonical unsigned decimal
    strings for RFC 8785 JCS compatibility while reading legacy integer records compatibly.
    """
    assert_no_state_gens_overlap(state_dir, generations_root)
    state_dfd, state_st, _state_mnt = _bind_open_trusted_root_dfd(state_dir, label="state_dir")
    gens_dfd: int | None = None
    try:
        gens_dfd, gens_st, _gens_mnt = _bind_open_trusted_root_dfd(generations_root, label="generations_root")
        expected_gens_real = os.path.realpath(os.fspath(generations_root))
        _recovery_hint = (
            " (manual recovery: inspect the external generations_root and original directory for stale "
            f"{GENERATIONS_OWNER_FILENAME!r}/.tendcf-generations-owner.tmp-* files, resolve them, "
            f"then remove <state_dir>/{GENERATIONS_BIND_JOURNAL_FILENAME} before retrying)"
        )
        recorded_tmp_name: str | None = None
        recorded_tmp_dev: int | None = None
        recorded_tmp_ino: int | None = None
        journal_present = False
        try:
            os.lstat(GENERATIONS_BIND_JOURNAL_FILENAME, dir_fd=state_dfd)
            journal_present = True
        except FileNotFoundError:
            journal_present = False
        except OSError as exc:
            raise ExternalGenerationsRootBindError(
                f"unable to inspect {GENERATIONS_BIND_JOURNAL_FILENAME}: {exc}{_recovery_hint}",
                code="generations_root_bind_incomplete",
            ) from exc

        if journal_present:
            try:
                j_raw = _bind_read_regular_file_at_dfd(
                    state_dfd, GENERATIONS_BIND_JOURNAL_FILENAME, max_bytes=4096, label=GENERATIONS_BIND_JOURNAL_FILENAME
                )
                j_doc = json.loads(j_raw.decode("utf-8"))
            except (OSError, ValueError, ExternalGenerationsRootBindError) as exc:
                raise ExternalGenerationsRootBindError(
                    f"unresolved or unreadable {GENERATIONS_BIND_JOURNAL_FILENAME}: {exc}{_recovery_hint}",
                    code="generations_root_bind_incomplete",
                ) from exc
            j_sdev = decode_fs_id(j_doc.get("state_dir_dev")) if isinstance(j_doc, dict) else None
            j_sino = decode_fs_id(j_doc.get("state_dir_ino")) if isinstance(j_doc, dict) else None
            j_gdev = decode_fs_id(j_doc.get("generations_root_dev")) if isinstance(j_doc, dict) else None
            j_gino = decode_fs_id(j_doc.get("generations_root_ino")) if isinstance(j_doc, dict) else None
            j_tdev_raw = j_doc.get("tmp_dev") if isinstance(j_doc, dict) else None
            j_tino_raw = j_doc.get("tmp_ino") if isinstance(j_doc, dict) else None
            j_tdev = None if j_tdev_raw is None else decode_fs_id(j_tdev_raw)
            j_tino = None if j_tino_raw is None else decode_fs_id(j_tino_raw)
            if not (
                isinstance(j_doc, dict)
                and j_doc.get("schema_version") == 1
                and j_sdev == state_st.st_dev
                and j_sino == state_st.st_ino
                and j_gdev == gens_st.st_dev
                and j_gino == gens_st.st_ino
                and isinstance(j_doc.get("generations_root"), str)
                and os.path.realpath(j_doc["generations_root"]) == expected_gens_real
                and isinstance(j_doc.get("tmp_name"), str)
                and GEN_BIND_TMP_NAME_RE.fullmatch(j_doc["tmp_name"]) is not None
                and (j_tdev_raw is None or j_tdev is not None)
                and (j_tino_raw is None or j_tino is not None)
            ):
                raise ExternalGenerationsRootBindError(
                    f"unresolved {GENERATIONS_BIND_JOURNAL_FILENAME} disagrees with current external generations_root "
                    f"directory identity (refusing to overwrite journal or bind replacement directory){_recovery_hint}",
                    code="generations_root_bind_incomplete",
                )
            recorded_tmp_name = j_doc["tmp_name"]
            recorded_tmp_dev = j_tdev
            recorded_tmp_ino = j_tino

        entries = sorted(os.listdir(gens_dfd))
        unexpected = [e for e in entries if e != GENERATIONS_OWNER_FILENAME and e != recorded_tmp_name]
        if unexpected:
            raise ExternalGenerationsRootBindError(
                f"external generations_root {generations_root!r} is non-empty and cannot be bound exclusively",
                code="generations_root_not_empty",
            )

        payload = jcs_bytes(
            {
                "schema_version": 1,
                "host_id": host_id,
                "host_key": host_key,
                "state_dir": os.path.realpath(os.fspath(state_dir)),
                "state_dir_dev": encode_fs_id(state_st.st_dev, label="state_dir_dev"),
                "state_dir_ino": encode_fs_id(state_st.st_ino, label="state_dir_ino"),
            }
        )

        if GENERATIONS_OWNER_FILENAME in entries:
            verify_external_generations_root_owner(
                gens_dfd, state_dir, state_st, generations_root=generations_root, host_id=host_id, host_key=host_key
            )
            if recorded_tmp_name is not None and recorded_tmp_name in entries:
                ost = os.lstat(GENERATIONS_OWNER_FILENAME, dir_fd=gens_dfd)
                tst = os.lstat(recorded_tmp_name, dir_fd=gens_dfd)
                id_match = (
                    stat.S_ISREG(tst.st_mode)
                    and tst.st_uid == os.geteuid()
                    and tst.st_dev == ost.st_dev
                    and tst.st_ino == ost.st_ino
                    and (recorded_tmp_dev is None or tst.st_dev == recorded_tmp_dev)
                    and (recorded_tmp_ino is None or tst.st_ino == recorded_tmp_ino)
                )
                if not id_match:
                    raise ExternalGenerationsRootBindError(
                        f"recorded bind staging entry {recorded_tmp_name!r} does not match owner marker inode; preserving{_recovery_hint}",
                        code="generations_root_bind_incomplete",
                    )
                os.unlink(recorded_tmp_name, dir_fd=gens_dfd)
                _durable_fsync_dir_fd(gens_dfd)
            elif journal_present:
                # Astra R9 M1: Always complete the external-directory durability barrier before clearing an
                # outstanding recovery journal, even if the temporary name was already unlinked before failure!
                _durable_fsync_dir_fd(gens_dfd)
            try:
                os.unlink(GENERATIONS_BIND_JOURNAL_FILENAME, dir_fd=state_dfd)
                _durable_fsync_dir_fd(state_dfd)
            except FileNotFoundError:
                pass
            return generations_root / GENERATIONS_OWNER_FILENAME

        if recorded_tmp_name is not None and recorded_tmp_name in entries:
            if recorded_tmp_dev is None or recorded_tmp_ino is None:
                raise ExternalGenerationsRootBindError(
                    f"interrupted bind staging entry {recorded_tmp_name!r} lacks recorded object identity; preserving{_recovery_hint}",
                    code="generations_root_bind_incomplete",
                )
            tst = os.lstat(recorded_tmp_name, dir_fd=gens_dfd)
            if (
                not stat.S_ISREG(tst.st_mode)
                or tst.st_uid != os.geteuid()
                or tst.st_dev != recorded_tmp_dev
                or tst.st_ino != recorded_tmp_ino
            ):
                raise ExternalGenerationsRootBindError(
                    f"recorded bind staging entry {recorded_tmp_name!r} identity/owner mismatch; preserving{_recovery_hint}",
                    code="generations_root_bind_incomplete",
                )
            os.unlink(recorded_tmp_name, dir_fd=gens_dfd)
            _durable_fsync_dir_fd(gens_dfd)

        tmp_name = f".tendcf-generations-owner.tmp-{state_st.st_dev}-{state_st.st_ino}-{os.getpid()}-{secrets.token_hex(6)}"

        def _write_bind_journal(t_dev: int | None, t_ino: int | None) -> None:
            j_bytes = jcs_bytes(
                {
                    "schema_version": 1,
                    "generations_root": expected_gens_real,
                    "generations_root_dev": encode_fs_id(gens_st.st_dev, label="generations_root_dev"),
                    "generations_root_ino": encode_fs_id(gens_st.st_ino, label="generations_root_ino"),
                    "tmp_name": tmp_name,
                    "tmp_dev": None if t_dev is None else encode_fs_id(t_dev, label="tmp_dev"),
                    "tmp_ino": None if t_ino is None else encode_fs_id(t_ino, label="tmp_ino"),
                    "state_dir_dev": encode_fs_id(state_st.st_dev, label="state_dir_dev"),
                    "state_dir_ino": encode_fs_id(state_st.st_ino, label="state_dir_ino"),
                }
            )
            _bind_atomic_write_bytes_at_dfd(state_dfd, GENERATIONS_BIND_JOURNAL_FILENAME, j_bytes, mode=0o600)

        _write_bind_journal(None, None)

        wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        mfd = os.open(tmp_name, wflags, 0o644, dir_fd=gens_dfd)
        try:
            tmp_st = os.fstat(mfd)
            view = memoryview(payload)
            off = 0
            while off < len(view):
                n = os.write(mfd, view[off:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                off += n
            os.fchmod(mfd, 0o644)
            _durable_fsync_fd(mfd)
            _durable_fsync_dir_fd(gens_dfd)
            _write_bind_journal(tmp_st.st_dev, tmp_st.st_ino)
        except BaseException:
            try:
                os.close(mfd)
            finally:
                try:
                    os.unlink(tmp_name, dir_fd=gens_dfd)
                except OSError:
                    pass
            raise
        os.close(mfd)
        try:
            os.link(tmp_name, GENERATIONS_OWNER_FILENAME, src_dir_fd=gens_dfd, dst_dir_fd=gens_dfd)
        except FileExistsError as exc:
            try:
                os.unlink(tmp_name, dir_fd=gens_dfd)
            except OSError:
                pass
            raise ExternalGenerationsRootBindError(
                f"external generations_root {generations_root!r} was concurrently claimed by another state",
                code="generations_root_owner_mismatch",
            ) from exc
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=gens_dfd)
            except OSError:
                pass
            raise
        try:
            os.unlink(tmp_name, dir_fd=gens_dfd)
        except OSError:
            pass
        _durable_fsync_dir_fd(gens_dfd)
        try:
            os.unlink(GENERATIONS_BIND_JOURNAL_FILENAME, dir_fd=state_dfd)
            _durable_fsync_dir_fd(state_dfd)
        except FileNotFoundError:
            pass
        return generations_root / GENERATIONS_OWNER_FILENAME
    finally:
        if gens_dfd is not None:
            os.close(gens_dfd)
        os.close(state_dfd)


# ---------------------------------------------------------------------------
# Standalone CLI (`python3 -I -S tools/tuf_release.py verify|refresh-timestamp ...`)
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tuf_release.py",
        description="Pure-stdlib TUF-subset release verification, timestamp refresh, and high-water-mark CLI.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="Verify a signed TUF release directory against trusted root.json.")
    v.add_argument("--root", type=Path, required=True, help="Out-of-band trusted local root.json.")
    v.add_argument(
        "--root-update",
        type=Path,
        action="append",
        default=[],
        help="Optional sequential N->N+1 root.json update(s).",
    )
    v.add_argument("--release-dir", type=Path, required=True, help="Directory holding metadata + targets/.")
    v.add_argument("--target", action="append", default=None, help="Specific target path(s) to verify (default: all).")
    v.add_argument("--hwm", type=Path, default=None, help="Optional durable high-water-mark JSON file.")
    v.add_argument("--update-hwm", action="store_true", help="Atomically advance --hwm after verification passes.")
    v.add_argument("--require-advance", action="store_true", help="Require targets.version > hwm.targets_version.")
    v.add_argument("--now", default=None, help="Override UTC verification timestamp (testing).")
    v.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")

    rf = sub.add_parser("refresh-timestamp", help="Refresh timestamp.json (and optionally snapshot.json) for idle periods (H6).")
    rf.add_argument("--root", type=Path, required=True)
    rf.add_argument("--root-update", type=Path, action="append", default=[])
    rf.add_argument("--release-dir", type=Path, required=True)
    rf.add_argument("--hwm", type=Path, required=True)
    rf.add_argument("--timestamp-key-pem", type=Path, required=True)
    rf.add_argument("--snapshot-key-pem", type=Path, default=None)
    rf.add_argument("--now", default=None)
    rf.add_argument("--json", action="store_true", dest="as_json")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "refresh-timestamp":
        try:
            now_dt = parse_utc_timestamp(args.now, label="--now") if args.now else None
            root_bytes = read_regular_file_nofollow(args.root, max_bytes=MAX_METADATA_BYTES, label="--root")
            updates = [
                read_regular_file_nofollow(up, max_bytes=MAX_METADATA_BYTES, label=f"--root-update {up}")
                for up in args.root_update
            ]
            ts_signer = OpenSSLEd25519Signer(args.timestamp_key_pem)
            snap_signers = (OpenSSLEd25519Signer(args.snapshot_key_pem),) if args.snapshot_key_pem else None
            refreshed = refresh_online_metadata(
                trusted_root_bytes=root_bytes,
                release_dir=args.release_dir,
                hwm_path=args.hwm,
                timestamp_signers=(ts_signer,),
                snapshot_signers=snap_signers,
                root_updates=updates,
                now=now_dt,
            )
            summary = {
                "ok": True,
                "root_version": refreshed.root.version,
                "timestamp_version": refreshed.timestamp_version,
                "snapshot_version": refreshed.snapshot_version,
                "release_version": refreshed.targets.version,
            }
            if args.as_json:
                sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"tuf-release: refreshed timestamp v{refreshed.timestamp_version} "
                    f"(snapshot v{refreshed.snapshot_version}, release v{refreshed.targets.version})\n"
                )
            return 0
        except TufReleaseError as exc:
            sys.stderr.write(f"{exc}\n")
            return 1
    if args.cmd == "verify":
        try:
            now_dt = parse_utc_timestamp(args.now, label="--now") if args.now else None
            root_bytes = read_regular_file_nofollow(args.root, max_bytes=MAX_METADATA_BYTES, label="--root")
            updates = [
                read_regular_file_nofollow(up, max_bytes=MAX_METADATA_BYTES, label=f"--root-update {up}")
                for up in args.root_update
            ]
            rel_dir: Path = args.release_dir
            ts_bytes = read_file_in_dir_nofollow(rel_dir, ("timestamp.json",), max_bytes=MAX_METADATA_BYTES, label="timestamp.json")
            snap_bytes = read_file_in_dir_nofollow(rel_dir, ("snapshot.json",), max_bytes=MAX_METADATA_BYTES, label="snapshot.json")
            tgt_bytes = read_file_in_dir_nofollow(rel_dir, ("targets.json",), max_bytes=MAX_METADATA_BYTES, label="targets.json")
            if args.update_hwm:
                if args.hwm is None:
                    raise TufReleaseError("REFUSED: --update-hwm requires --hwm FILE")
                verified = verify_and_advance_high_water_mark(
                    args.hwm,
                    trusted_root_bytes=root_bytes,
                    timestamp_bytes=ts_bytes,
                    snapshot_bytes=snap_bytes,
                    targets_bytes=tgt_bytes,
                    release_dir=rel_dir,
                    target_paths=args.target,
                    root_updates=updates,
                    require_advance=args.require_advance,
                    now=now_dt,
                )
            else:
                hwm = load_high_water_mark(args.hwm) if args.hwm is not None else None
                verified = verify_tuf_release(
                    trusted_root_bytes=root_bytes,
                    timestamp_bytes=ts_bytes,
                    snapshot_bytes=snap_bytes,
                    targets_bytes=tgt_bytes,
                    release_dir=rel_dir,
                    target_paths=args.target,
                    root_updates=updates,
                    high_water_mark=hwm,
                    require_advance=args.require_advance,
                    now=now_dt,
                )
            summary = {
                "ok": True,
                "root_version": verified.root.version,
                "timestamp_version": verified.timestamp_version,
                "snapshot_version": verified.snapshot_version,
                "release_version": verified.targets.version,
                "targets_verified": list(verified.verified_target_paths),
                "signer_backend": verified.targets.custom["signer_backend"],
                "signer_path": verified.targets.custom["signer_path"],
                "break_glass": verified.targets.custom["break_glass"],
            }
            if args.as_json:
                sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"tuf-release: OK (release v{verified.targets.version}, "
                    f"root v{verified.root.version}, "
                    f"{len(verified.verified_target_paths)} target(s) verified)\n"
                )
            return 0
        except TufReleaseError as exc:
            sys.stderr.write(f"{exc}\n")
            return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
