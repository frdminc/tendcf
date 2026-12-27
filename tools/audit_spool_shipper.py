#!/usr/bin/env python3
"""Pure-stdlib Phase 2 Stage 7 offline JSONL audit spool shipper & archive receiver.

Runs under `python3 -I -S` with zero third-party packages, depending solely on
the Python standard library and sibling `tools/audit_log.py` (plus optional
sibling `tools/audit_index.py` when SQLite index handoff is configured). Passes
`tools/device_boundary_lint.py`.

Implements deterministic offline spool shipping and reconnect replay over the
frozen `append-ledger/v1` hash-chained JSONL format (`tools/audit_log.py`):

  - Device-side `SpoolShipper`:
    * Reads and fully verifies the device spool (`audit.jsonl`, plus optional
      `cursor.json`) via `audit_log.py` using strict `O_NOFOLLOW` regular-file
      descriptors under pinned `dir_fd`, refusing symlinks, path traversal,
      non-canonical JCS, redaction violations, or broken chains BEFORE shipping
      a single byte.
    * Maintains an atomic, crash-safe shipping checkpoint cursor
      (`shipper_state.json`, `0o600`, temp `O_EXCL` + `fsync` + `os.replace` +
      dir `fsync`) tracking `(last_shipped_seq, last_shipped_entry_hash)` so
      offline disconnects and mid-ship transport failures resume cleanly without
      losing or skipping records.
    * Packages verified entries into deterministic, size-bounded batch envelopes
      (`v`, `batch_id`, `device_id`, `src`, `seq_start`, `seq_end`,
      `entries_sha256`, `entries`) delivered over a pluggable `BatchTransport`
      (`LocalArchiveTransport` filesystem drop-box, direct receiver transport,
      or any injectable callable transport for future HTTP/SSH/ADB shipping).

  - Archive-side `ArchiveReceiver`:
    * Verifies every incoming batch envelope's `entries_sha256`, deterministic
      `batch_id`, device/source binding, and full `audit_log.py` hash-chain
      continuity against the archive stream BEFORE committing a single byte.
    * Commits new entries atomically to `<archive_root>/<device_id>/<src>/`
      (`YYYY-MM-DD.jsonl` via `O_APPEND | O_NOFOLLOW` + `fsync`, plus atomic
      `state.json` compatible with `tools/audit_log.py` and
      `tools/audit_index.py`).
    * Handles duplicate and overlapping reconnect batch replays idempotently
      (zero duplicate rows, zero corruption) and fails closed on tampered
      payloads, hash mismatches, broken chains, sequence gaps, equivocating
      replays, or mismatched device IDs (zero partial writes to archive or
      SQLite).
    * Optionally updates a fleet or device SQLite index via sibling
      `tools/audit_index.py` after durable archive commit.
"""

from __future__ import annotations

import abc
import argparse
import contextlib
import copy
import dataclasses
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class SpoolShipperError(Exception):
    """Base error for offline JSONL spool shipping and archive receiving."""


class SpoolSecurityError(SpoolShipperError):
    """Unsafe path, symlink, hardlink, traversal, FIFO, device, or mode violation."""


class SpoolVerificationError(SpoolShipperError):
    """Batch envelope, spool JSONL, state file, or hash chain failed verification."""


class BatchTransportError(SpoolShipperError):
    """Pluggable batch transport failed (offline, interrupted, invalid/rejected ack)."""


# ---------------------------------------------------------------------------
# Safe sibling module loaders (no sys.path mutation; device_boundary_lint clean)
# ---------------------------------------------------------------------------

def _load_sibling_module(filename: str, mod_name: str) -> Any:
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    sibling = Path(__file__).resolve().with_name(filename)
    try:
        st = os.lstat(sibling)
    except OSError as exc:
        raise SpoolSecurityError(f"missing sibling {filename} at {sibling}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SpoolSecurityError(f"refusing symlink or non-regular sibling: {sibling}")
    spec = importlib.util.spec_from_file_location(mod_name, sibling)
    if spec is None or spec.loader is None:
        raise SpoolSecurityError(f"unable to load sibling module {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    return mod


audit_log = _load_sibling_module("audit_log.py", "_tendcf_audit_log_sibling")
_SP = _load_sibling_module("_security_primitives.py", "_tendcf_security_primitives")


def _get_audit_index_module() -> Any:
    return _load_sibling_module("audit_index.py", "_tendcf_audit_index_sibling")


# ---------------------------------------------------------------------------
# Constants & regexes
# ---------------------------------------------------------------------------

BATCH_ENVELOPE_VERSION = 1
SHIPPER_STATE_VERSION = 1
DEFAULT_SRC: str = audit_log.DEFAULT_SRC
GENESIS_HASH: str = audit_log.GENESIS_PREV

DEFAULT_MAX_BATCH_ENTRIES = 100
DEFAULT_MAX_BATCH_BYTES = 1024 * 1024
MIN_BATCH_BYTES = 256
MAX_BATCH_ENVELOPE_BYTES = audit_log.MAX_BATCH_BYTES + 65536
DEFAULT_MAX_BATCHES_PER_RUN = 1000

SHIPPER_STATE_FILENAME = "shipper_state.json"
SHIPPER_LOCK_FILENAME = ".shipper.lock"
ARCHIVE_STATE_FILENAME = "state.json"
ARCHIVE_LOCK_FILENAME = ".sink.lock"
ARCHIVE_QUARANTINE_FILENAME = "quarantine.jsonl"

BATCH_ENVELOPE_REQUIRED_KEYS = frozenset(
    {"v", "batch_id", "device_id", "src", "seq_start", "seq_end", "entries_sha256", "entries"}
)
SHIPPER_STATE_REQUIRED_KEYS = frozenset(
    {"v", "device_id", "src", "last_shipped_seq", "last_shipped_entry_hash"}
)
SHIPPER_STATE_OPTIONAL_KEYS = frozenset({"last_batch_id", "updated_at"})

BATCH_FILENAME_RE = re.compile(
    r"^([a-z0-9][a-z0-9._-]{0,63})__([a-z0-9][a-z0-9_-]{0,62})__"
    r"([0-9]{12})-([0-9]{12})__([0-9a-f]{16})\.batch\.json\Z"
)
VALID_INDEX_SCOPES = frozenset({"fleet", "device"})


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class BatchEnvelope:
    """Deterministic, self-verifying batch of canonical `append-ledger/v1` entries."""

    v: int
    batch_id: str
    device_id: str
    src: str
    seq_start: int
    seq_end: int
    entries_sha256: str
    entries: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "batch_id": self.batch_id,
            "device_id": self.device_id,
            "src": self.src,
            "seq_start": self.seq_start,
            "seq_end": self.seq_end,
            "entries_sha256": self.entries_sha256,
            "entries": copy.deepcopy(list(self.entries)),
        }

    def to_bytes(self) -> bytes:
        return audit_log.jcs_dumps(self.to_dict()) + b"\n"

    def canonical_filename(self) -> str:
        hex_prefix = self.batch_id.split(":", 1)[1][:16]
        return (
            f"{self.device_id}__{self.src}__"
            f"{self.seq_start:012d}-{self.seq_end:012d}__{hex_prefix}.batch.json"
        )


@dataclasses.dataclass(frozen=True)
class BatchAck:
    """Acknowledgement returned by a `BatchTransport` after durable receipt."""

    ok: bool
    device_id: str
    src: str
    batch_id: str
    acked_seq: int
    acked_entry_hash: str
    accepted: int = 0
    duplicates: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": self.ok,
            "device_id": self.device_id,
            "src": self.src,
            "batch_id": self.batch_id,
            "acked_seq": self.acked_seq,
            "acked_entry_hash": self.acked_entry_hash,
            "accepted": self.accepted,
            "duplicates": self.duplicates,
        }
        if self.error is not None:
            out["error"] = self.error
        return out


@dataclasses.dataclass(frozen=True)
class ShipperState:
    """Durable device-side checkpoint cursor persisted in `shipper_state.json`."""

    v: int
    device_id: str
    src: str
    last_shipped_seq: int
    last_shipped_entry_hash: str
    last_batch_id: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "v": self.v,
            "device_id": self.device_id,
            "src": self.src,
            "last_shipped_seq": self.last_shipped_seq,
            "last_shipped_entry_hash": self.last_shipped_entry_hash,
        }
        if self.last_batch_id:
            out["last_batch_id"] = self.last_batch_id
        if self.updated_at:
            out["updated_at"] = self.updated_at
        return out


@dataclasses.dataclass(frozen=True)
class ShipRunResult:
    """Summary of one `SpoolShipper.ship()` execution."""

    ok: bool
    device_id: str
    src: str
    batches_sent: int
    entries_shipped: int
    duplicates: int
    remaining_entries: int
    last_shipped_seq: int
    last_shipped_entry_hash: str
    batch_ids: tuple[str, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": self.ok,
            "device_id": self.device_id,
            "src": self.src,
            "batches_sent": self.batches_sent,
            "entries_shipped": self.entries_shipped,
            "duplicates": self.duplicates,
            "remaining_entries": self.remaining_entries,
            "last_shipped_seq": self.last_shipped_seq,
            "last_shipped_entry_hash": self.last_shipped_entry_hash,
            "batch_ids": list(self.batch_ids),
        }
        if self.error is not None:
            out["error"] = self.error
        return out


@dataclasses.dataclass(frozen=True)
class ReceiveResult:
    """Summary of one `ArchiveReceiver.receive_batch()` commit."""

    ok: bool
    device_id: str
    src: str
    batch_id: str
    seq_start: int
    seq_end: int
    accepted: int
    duplicates: int
    last_seq: int
    last_h: str
    archive_stream_dir: str
    indexed: bool = False
    index_inserted: int = 0
    index_duplicates: int = 0

    def to_ack(self) -> BatchAck:
        return BatchAck(
            ok=self.ok,
            device_id=self.device_id,
            src=self.src,
            batch_id=self.batch_id,
            acked_seq=self.last_seq,
            acked_entry_hash=self.last_h,
            accepted=self.accepted,
            duplicates=self.duplicates,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "device_id": self.device_id,
            "src": self.src,
            "batch_id": self.batch_id,
            "seq_start": self.seq_start,
            "seq_end": self.seq_end,
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "last_seq": self.last_seq,
            "last_h": self.last_h,
            "archive_stream_dir": self.archive_stream_dir,
            "indexed": self.indexed,
            "index_inserted": self.index_inserted,
            "index_duplicates": self.index_duplicates,
        }


@dataclasses.dataclass(frozen=True)
class DrainResult:
    """Summary of `ArchiveReceiver.drain_dropbox()`."""

    ok: bool
    batches_processed: int
    accepted: int
    duplicates: int
    results: tuple[ReceiveResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "batches_processed": self.batches_processed,
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "results": [r.to_dict() for r in self.results],
        }


# ---------------------------------------------------------------------------
# Strict validation & filesystem security helpers
# ---------------------------------------------------------------------------

_is_exact_int = _SP.is_exact_int


def _validate_device_id(device_id: Any, *, field: str = "device_id") -> str:
    try:
        return audit_log._require_regex(device_id, audit_log.HOST_NAME_RE, field)
    except audit_log.AuditError as exc:
        raise SpoolVerificationError(str(exc)) from exc


def _validate_src(src: Any, *, field: str = "src") -> str:
    try:
        return audit_log._require_regex(src, audit_log.SRC_RE, field)
    except audit_log.AuditError as exc:
        raise SpoolVerificationError(str(exc)) from exc


def _validate_sha256(val: Any, *, field: str) -> str:
    try:
        return audit_log._require_regex(val, audit_log.SHA256_RE, field)
    except audit_log.AuditError as exc:
        raise SpoolVerificationError(str(exc)) from exc


def _normalize_abs_path(path: Path | str) -> Path:
    raw_str = os.fspath(path)
    if "\x00" in raw_str:
        raise SpoolSecurityError("path contains NUL byte")
    p = Path(raw_str)
    if any(part == ".." for part in p.parts):
        raise SpoolSecurityError(f"path traversal component '..' refused: {path}")
    abs_p = p if p.is_absolute() else (Path.cwd() / p)
    if any(part in ("..", "") for part in abs_p.parts[1:]):
        raise SpoolSecurityError(f"unnormalized path component refused: {path}")
    return abs_p


def _strict_batch_json_loads(raw: bytes | str) -> dict[str, Any]:
    """Parse a batch envelope JSON object strictly (bounded size, no dup keys/NaN/BOM)."""
    if isinstance(raw, bytes):
        if len(raw) > MAX_BATCH_ENVELOPE_BYTES:
            raise SpoolVerificationError(
                f"batch payload exceeds maximum allowed size ({MAX_BATCH_ENVELOPE_BYTES} bytes)"
            )
        if b"\x00" in raw or b"\r" in raw:
            raise SpoolVerificationError("batch payload contains NUL or CR byte")
        if raw.startswith(b"\xef\xbb\xbf"):
            raise SpoolVerificationError("UTF-8 BOM is forbidden in batch payload")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SpoolVerificationError("invalid UTF-8 in batch payload") from exc
    elif isinstance(raw, str):
        if len(raw.encode("utf-8", errors="surrogatepass")) > MAX_BATCH_ENVELOPE_BYTES:
            raise SpoolVerificationError(
                f"batch payload exceeds maximum allowed size ({MAX_BATCH_ENVELOPE_BYTES} bytes)"
            )
        if "\x00" in raw or "\r" in raw:
            raise SpoolVerificationError("batch payload contains NUL or CR")
        text = raw
    else:
        raise SpoolVerificationError(f"unsupported batch payload type: {type(raw).__name__}")

    try:
        audit_log._check_json_nesting_depth(text, max_depth=16)
        obj = json.loads(
            text,
            object_pairs_hook=audit_log._reject_duplicate_keys,
            parse_constant=audit_log._reject_nonfinite,
        )
    except audit_log.AuditValidationError as exc:
        raise SpoolVerificationError(str(exc)) from exc
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SpoolVerificationError(f"malformed batch JSON ({type(exc).__name__})") from exc
    if not isinstance(obj, dict):
        raise SpoolVerificationError("batch JSON root must be an object")
    return obj


def _verify_private_regular_stat(st: os.stat_result, label: str, *, require_private: bool = True) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise SpoolSecurityError(f"refusing non-regular file: {label}")
    if require_private:
        if st.st_uid != os.geteuid():
            raise SpoolSecurityError(
                f"{label} owned by uid {st.st_uid}, expected euid {os.geteuid()}"
            )
        mode_bits = stat.S_IMODE(st.st_mode)
        if mode_bits & 0o7177:
            raise SpoolSecurityError(
                f"{label} has unsafe permissions ({oct(mode_bits)}; require private non-executable <=0600)"
            )
        if st.st_nlink != 1:
            raise SpoolSecurityError(
                f"{label} has unexpected link count {st.st_nlink} (hardlinks refused)"
            )


def _fsync_regular_file_in_dir(dir_fd: int, name: str, *, require_private: bool = True) -> None:
    """Open `name` under `dir_fd` via `O_NOFOLLOW`, verify private descriptor, and `fsync` it."""
    try:
        fd, _ = audit_log._open_regular_in_dir(dir_fd, name, os.O_RDONLY)
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc
    try:
        st = os.fstat(fd)
        _verify_private_regular_stat(st, name, require_private=require_private)
        os.fsync(fd)
    finally:
        os.close(fd)


def _append_bytes_private_durable_in_dir(
    dir_fd: int, name: str, payload: bytes, *, mode: int = 0o600
) -> None:
    """Append `payload` durably via `O_APPEND | O_NOFOLLOW` after verifying private descriptor.

    Refuses hardlinks, foreign owners, or unsafe/executable modes BEFORE calling
    `fchmod` or writing any bytes.
    """
    if not payload:
        return
    if not payload.endswith(b"\n"):
        raise ValueError("payload must end with newline")
    try:
        fd, existed = audit_log._open_regular_in_dir(
            dir_fd, name, os.O_WRONLY | os.O_APPEND | os.O_CREAT, mode=mode
        )
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc
    try:
        st = os.fstat(fd)
        _verify_private_regular_stat(st, name, require_private=True)
        if not existed and stat.S_IMODE(st.st_mode) != mode:
            os.fchmod(fd, mode)
        audit_log._write_all(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    if not existed:
        audit_log._fsync_dir_fd(dir_fd)


@contextlib.contextmanager
def _open_dir_fd_checked(path: Path, *, require_private: bool = True) -> Iterator[int]:
    abs_p = _normalize_abs_path(path)
    try:
        with audit_log._open_dir_fd(abs_p, require_private=require_private) as dfd:
            yield dfd
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc
    except FileNotFoundError as exc:
        raise SpoolVerificationError(f"directory not found: {abs_p}") from exc


def _ensure_safe_dir(root: Path, rel: tuple[str, ...] = ()) -> Path:
    abs_root = _normalize_abs_path(root)
    try:
        return audit_log._ensure_safe_dir_chain(abs_root, rel, mode=0o700)
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc


def _read_regular_file_in_dir(
    dir_fd: int,
    name: str,
    *,
    max_bytes: int,
    require_private: bool = True,
) -> tuple[bytes, tuple[int, int]]:
    """Read a regular file inside pinned `dir_fd` via `O_NOFOLLOW`, returning `(bytes, (dev, ino))`."""
    try:
        fd, _ = audit_log._open_regular_in_dir(dir_fd, name, os.O_RDONLY)
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc
    try:
        st = os.fstat(fd)
        _verify_private_regular_stat(st, name, require_private=require_private)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SpoolVerificationError(
                    f"file {name} exceeds maximum safe read size ({max_bytes} bytes)"
                )
            chunks.append(chunk)
        return b"".join(chunks), (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def _write_bytes_atomic_in_dir(
    dir_fd: int, name: str, data: bytes, *, mode: int = 0o600
) -> None:
    """Atomically persist `data` to `name` under `dir_fd` (`0o600`, `O_EXCL`, `fsync`, `os.replace`)."""
    if not name or "/" in name or name in (".", "..") or "\x00" in name:
        raise SpoolSecurityError(f"unsafe leaf filename: {name!r}")
    try:
        st_existing = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        st_existing = None
    if st_existing is not None:
        if stat.S_ISLNK(st_existing.st_mode) or not stat.S_ISREG(st_existing.st_mode):
            raise SpoolSecurityError(f"refusing to replace symlink or non-regular target: {name}")

    tmp_name = f".{name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp_name, flags, mode, dir_fd=dir_fd)
    try:
        os.fchmod(fd, mode)
        audit_log._write_all(fd, data)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    else:
        os.close(fd)

    try:
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    audit_log._fsync_dir_fd(dir_fd)


@contextlib.contextmanager
def _exclusive_lock_checked(
    dir_fd: int, lock_name: str, *, require_private: bool = True
) -> Iterator[None]:
    try:
        fd, existed = audit_log._open_regular_in_dir(
            dir_fd, lock_name, os.O_RDWR | os.O_CREAT, mode=0o600
        )
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc
    try:
        st = os.fstat(fd)
        _verify_private_regular_stat(st, lock_name, require_private=require_private)
        if not existed and stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@contextlib.contextmanager
def _shared_lock_if_present_checked(
    dir_fd: int, lock_name: str, *, require_private: bool = True
) -> Iterator[None]:
    try:
        st_pre = os.lstat(lock_name, dir_fd=dir_fd)
    except FileNotFoundError:
        yield
        return
    if stat.S_ISLNK(st_pre.st_mode) or not stat.S_ISREG(st_pre.st_mode):
        raise SpoolSecurityError(f"refusing symlink or non-regular lock file: {lock_name}")
    try:
        fd, _ = audit_log._open_regular_in_dir(dir_fd, lock_name, os.O_RDONLY)
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc
    try:
        st = os.fstat(fd)
        _verify_private_regular_stat(st, lock_name, require_private=require_private)
        fcntl.flock(fd, fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.resolve(strict=False)
    rb = b.resolve(strict=False)
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _index_db_related_paths(index_db: Path) -> tuple[Path, ...]:
    abs_idx = _normalize_abs_path(index_db)
    idx_str = os.fspath(abs_idx)
    return (
        abs_idx,
        Path(f"{idx_str}-wal"),
        Path(f"{idx_str}-shm"),
        Path(f"{idx_str}-journal"),
        abs_idx.parent / f".{abs_idx.name}.lock",
        abs_idx.parent / ".index.lock",
    )


def _validate_index_disjoint(
    index_db: Path, disallowed_dirs: Sequence[tuple[str, Path]]
) -> None:
    related = _index_db_related_paths(index_db)
    for label, dir_path in disallowed_dirs:
        abs_dir = _normalize_abs_path(dir_path)
        for cand in related:
            if _paths_overlap(cand, abs_dir):
                raise SpoolSecurityError(
                    f"index_db or sidecar {cand} must be disjoint from {label} {abs_dir}"
                )


# ---------------------------------------------------------------------------
# Deterministic batch envelope construction & fail-closed validation
# ---------------------------------------------------------------------------

def compute_entries_sha256(canonical_lines: Sequence[bytes]) -> str:
    """Compute `"sha256:<hex>"` over canonical JCS JSONL lines (each terminated with `\\n`)."""
    h = hashlib.sha256()
    for line in canonical_lines:
        h.update(line)
        h.update(b"\n")
    return f"sha256:{h.hexdigest()}"


def compute_batch_id(
    *,
    v: int,
    device_id: str,
    src: str,
    seq_start: int,
    seq_end: int,
    entries_sha256: str,
) -> str:
    """Compute deterministic content-addressed `"sha256:<hex>"` batch identifier."""
    header = {
        "v": v,
        "device_id": device_id,
        "src": src,
        "seq_start": seq_start,
        "seq_end": seq_end,
        "entries_sha256": entries_sha256,
    }
    return f"sha256:{hashlib.sha256(audit_log.jcs_dumps(header)).hexdigest()}"


def build_batch_envelope(
    entries: Sequence[Mapping[str, Any]],
    *,
    device_id: str,
    src: str = DEFAULT_SRC,
) -> BatchEnvelope:
    """Validate and package a contiguous slice of `append-ledger/v1` entries into a `BatchEnvelope`."""
    dev = _validate_device_id(device_id, field="device_id")
    src_val = _validate_src(src, field="src")
    if not entries:
        raise SpoolVerificationError("cannot build empty batch envelope")
    if len(entries) > audit_log.MAX_BATCH_LINES:
        raise SpoolVerificationError(
            f"batch entry count {len(entries)} exceeds MAX_BATCH_LINES ({audit_log.MAX_BATCH_LINES})"
        )

    validated_entries: list[dict[str, Any]] = []
    canonical_lines: list[bytes] = []
    seq_start: int | None = None
    prev_h: str | None = None

    for idx, raw_entry in enumerate(entries):
        if not isinstance(raw_entry, Mapping):
            raise SpoolVerificationError(f"entry[{idx}] must be an object")
        entry = copy.deepcopy(dict(raw_entry))
        try:
            audit_log.validate_envelope(
                entry, expected_host=dev, expected_src=src_val, verify_hash=True
            )
            canonical = audit_log.jcs_dumps(entry)
        except audit_log.AuditError as exc:
            raise SpoolVerificationError(f"entry[{idx}] failed audit_log verification: {exc}") from exc

        if len(canonical) > audit_log.MAX_LINE_BYTES:
            raise SpoolVerificationError(f"entry[{idx}] exceeds MAX_LINE_BYTES")

        if idx == 0:
            seq_start = entry["seq"]
        else:
            assert seq_start is not None and prev_h is not None
            expected_seq = seq_start + idx
            if entry["seq"] != expected_seq:
                raise SpoolVerificationError(
                    f"batch sequence gap at index {idx}: expected seq {expected_seq}, got {entry['seq']}"
                )
            if not audit_log._safe_digest_equal(entry["prev"], prev_h):
                raise SpoolVerificationError(
                    f"batch hash chain broken at seq {entry['seq']}: prev disagrees with prior entry"
                )
        prev_h = entry["h"]
        validated_entries.append(entry)
        canonical_lines.append(canonical)

    assert seq_start is not None
    seq_end = validated_entries[-1]["seq"]
    entries_sha256 = compute_entries_sha256(canonical_lines)
    batch_id = compute_batch_id(
        v=BATCH_ENVELOPE_VERSION,
        device_id=dev,
        src=src_val,
        seq_start=seq_start,
        seq_end=seq_end,
        entries_sha256=entries_sha256,
    )
    envelope = BatchEnvelope(
        v=BATCH_ENVELOPE_VERSION,
        batch_id=batch_id,
        device_id=dev,
        src=src_val,
        seq_start=seq_start,
        seq_end=seq_end,
        entries_sha256=entries_sha256,
        entries=tuple(validated_entries),
    )
    if len(envelope.to_bytes()) > MAX_BATCH_ENVELOPE_BYTES:
        raise SpoolVerificationError(
            f"serialized batch envelope exceeds {MAX_BATCH_ENVELOPE_BYTES} bytes"
        )
    return envelope


def validate_batch_envelope(
    raw_input: BatchEnvelope | Mapping[str, Any] | bytes | str,
    *,
    expected_device_id: str | None = None,
    expected_src: str | None = None,
) -> tuple[BatchEnvelope, list[bytes]]:
    """Strictly verify a batch envelope and return `(BatchEnvelope, canonical_entry_lines)`."""
    if expected_device_id is not None:
        _validate_device_id(expected_device_id, field="expected_device_id")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    if isinstance(raw_input, BatchEnvelope):
        obj: dict[str, Any] = raw_input.to_dict()
    elif isinstance(raw_input, (bytes, str)):
        obj = _strict_batch_json_loads(raw_input)
    elif isinstance(raw_input, Mapping):
        obj = dict(raw_input)
    else:
        raise SpoolVerificationError(f"unsupported batch input type: {type(raw_input).__name__}")

    keys = set(obj.keys())
    extra = keys - BATCH_ENVELOPE_REQUIRED_KEYS
    missing = BATCH_ENVELOPE_REQUIRED_KEYS - keys
    if extra:
        raise SpoolVerificationError(f"batch envelope contains disallowed extra field(s): {sorted(extra)}")
    if missing:
        raise SpoolVerificationError(f"batch envelope missing required field(s): {sorted(missing)}")

    v = obj["v"]
    if not _is_exact_int(v) or v != BATCH_ENVELOPE_VERSION:
        raise SpoolVerificationError(f"unsupported batch envelope version: {v!r}")

    device_id = _validate_device_id(obj["device_id"], field="batch.device_id")
    src = _validate_src(obj["src"], field="batch.src")
    if expected_device_id is not None and device_id != expected_device_id:
        raise SpoolVerificationError(
            f"batch device_id {device_id!r} does not match expected {expected_device_id!r}"
        )
    if expected_src is not None and src != expected_src:
        raise SpoolVerificationError(
            f"batch src {src!r} does not match expected {expected_src!r}"
        )

    seq_start = obj["seq_start"]
    seq_end = obj["seq_end"]
    if not _is_exact_int(seq_start) or seq_start < 1 or seq_start > audit_log.MAX_SAFE_INT:
        raise SpoolVerificationError("batch seq_start must be a positive safe integer")
    if not _is_exact_int(seq_end) or seq_end < seq_start or seq_end > audit_log.MAX_SAFE_INT:
        raise SpoolVerificationError("batch seq_end must be >= seq_start and within safe integer range")

    claimed_entries_sha = _validate_sha256(obj["entries_sha256"], field="batch.entries_sha256")
    claimed_batch_id = _validate_sha256(obj["batch_id"], field="batch.batch_id")

    raw_entries = obj["entries"]
    if not isinstance(raw_entries, list) or not raw_entries:
        raise SpoolVerificationError("batch entries must be a non-empty list")
    if len(raw_entries) > audit_log.MAX_BATCH_LINES:
        raise SpoolVerificationError(
            f"batch entries count {len(raw_entries)} exceeds MAX_BATCH_LINES ({audit_log.MAX_BATCH_LINES})"
        )
    if seq_end - seq_start + 1 != len(raw_entries):
        raise SpoolVerificationError(
            f"batch seq range {seq_start}..{seq_end} disagrees with entries count {len(raw_entries)}"
        )

    validated_entries: list[dict[str, Any]] = []
    canonical_lines: list[bytes] = []
    prev_h: str | None = None

    for idx, item in enumerate(raw_entries):
        if not isinstance(item, Mapping):
            raise SpoolVerificationError(f"batch entry[{idx}] must be a JSON object")
        entry = copy.deepcopy(dict(item))
        try:
            audit_log.validate_envelope(
                entry, expected_host=device_id, expected_src=src, verify_hash=True
            )
            canonical = audit_log.jcs_dumps(entry)
        except audit_log.AuditError as exc:
            raise SpoolVerificationError(
                f"batch entry[{idx}] failed audit_log verification: {exc}"
            ) from exc

        if len(canonical) > audit_log.MAX_LINE_BYTES:
            raise SpoolVerificationError(f"batch entry[{idx}] exceeds MAX_LINE_BYTES")

        expected_seq = seq_start + idx
        if entry["seq"] != expected_seq:
            raise SpoolVerificationError(
                f"batch sequence discontinuity at index {idx}: expected seq {expected_seq}, got {entry['seq']}"
            )
        if idx > 0:
            assert prev_h is not None
            if not audit_log._safe_digest_equal(entry["prev"], prev_h):
                raise SpoolVerificationError(
                    f"batch hash chain broken at seq {entry['seq']}: prev does not match prior h"
                )
        prev_h = entry["h"]
        validated_entries.append(entry)
        canonical_lines.append(canonical)

    computed_entries_sha = compute_entries_sha256(canonical_lines)
    if not audit_log._safe_digest_equal(claimed_entries_sha, computed_entries_sha):
        raise SpoolVerificationError("batch entries_sha256 mismatch (tampered batch payload)")

    computed_batch_id = compute_batch_id(
        v=v,
        device_id=device_id,
        src=src,
        seq_start=seq_start,
        seq_end=seq_end,
        entries_sha256=computed_entries_sha,
    )
    if not audit_log._safe_digest_equal(claimed_batch_id, computed_batch_id):
        raise SpoolVerificationError("batch_id mismatch (header tampered or inconsistent)")

    envelope = BatchEnvelope(
        v=v,
        batch_id=computed_batch_id,
        device_id=device_id,
        src=src,
        seq_start=seq_start,
        seq_end=seq_end,
        entries_sha256=computed_entries_sha,
        entries=tuple(validated_entries),
    )
    return envelope, canonical_lines


# ---------------------------------------------------------------------------
# Spool verification (reads verified records before shipping a single byte)
# ---------------------------------------------------------------------------

def _validate_spool_cursor_if_present(
    spool_dfd: int,
    *,
    expected_device_id: str | None,
    expected_src: str | None,
    require_private: bool = True,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    try:
        os.lstat("cursor.json", dir_fd=spool_dfd)
    except FileNotFoundError:
        return None, expected_device_id, expected_src

    raw, _ = _read_regular_file_in_dir(
        spool_dfd,
        "cursor.json",
        max_bytes=audit_log.MAX_LINE_BYTES,
        require_private=require_private,
    )
    try:
        cursor = audit_log.strict_json_loads(raw.rstrip(b"\n"))
    except audit_log.AuditValidationError as exc:
        raise SpoolVerificationError(f"spool cursor.json corrupt: {exc}") from exc

    c_host = _validate_device_id(cursor.get("host"), field="cursor.host")
    c_src = _validate_src(cursor.get("src"), field="cursor.src")
    if expected_device_id is not None and c_host != expected_device_id:
        raise SpoolVerificationError(
            f"spool cursor.json host {c_host!r} disagrees with expected device_id {expected_device_id!r}"
        )
    if expected_src is not None and c_src != expected_src:
        raise SpoolVerificationError(
            f"spool cursor.json src {c_src!r} disagrees with expected src {expected_src!r}"
        )
    for key in ("local_seq", "acked_seq"):
        val = cursor.get(key)
        if not _is_exact_int(val) or val < 0 or val > audit_log.MAX_SAFE_INT:
            raise SpoolVerificationError(f"spool cursor.json invalid {key}")
    for key in ("local_h", "acked_h"):
        _validate_sha256(cursor.get(key), field=f"cursor.{key}")
    for key in ("local_offset", "acked_offset"):
        if key in cursor:
            val = cursor[key]
            if not _is_exact_int(val) or val < 0 or val > audit_log.MAX_SAFE_INT:
                raise SpoolVerificationError(f"spool cursor.json invalid {key}")

    local_seq = cursor["local_seq"]
    acked_seq = cursor["acked_seq"]
    if acked_seq > local_seq:
        raise SpoolVerificationError("spool cursor.json acked_seq exceeds local_seq")
    if "local_offset" in cursor and "acked_offset" in cursor:
        if cursor["acked_offset"] > cursor["local_offset"]:
            raise SpoolVerificationError("spool cursor.json acked_offset exceeds local_offset")

    if local_seq == 0:
        if cursor["local_h"] != GENESIS_HASH:
            raise SpoolVerificationError("spool cursor.json local_seq 0 must use genesis hash")
        if cursor.get("local_offset", 0) != 0:
            raise SpoolVerificationError("spool cursor.json local_seq 0 must have local_offset 0")
    else:
        if cursor["local_h"] == GENESIS_HASH:
            raise SpoolVerificationError("spool cursor.json positive local_seq cannot use genesis hash")
        if "local_offset" in cursor and cursor["local_offset"] == 0:
            raise SpoolVerificationError("spool cursor.json positive local_seq cannot have local_offset 0")

    if acked_seq == 0:
        if cursor["acked_h"] != GENESIS_HASH:
            raise SpoolVerificationError("spool cursor.json acked_seq 0 must use genesis hash")
        if cursor.get("acked_offset", 0) != 0:
            raise SpoolVerificationError("spool cursor.json acked_seq 0 must have acked_offset 0")
    else:
        if cursor["acked_h"] == GENESIS_HASH:
            raise SpoolVerificationError("spool cursor.json positive acked_seq cannot use genesis hash")
        if "acked_offset" in cursor and cursor["acked_offset"] == 0:
            raise SpoolVerificationError("spool cursor.json positive acked_seq cannot have acked_offset 0")

    return cursor, c_host, c_src


def load_verified_spool_entries(
    spool_dir: Path,
    *,
    expected_device_id: str | None = None,
    expected_src: str | None = None,
    require_private: bool = True,
) -> tuple[list[tuple[dict[str, Any], bytes]], str | None, str | None]:
    """Read and fully verify a device spool directory via `O_NOFOLLOW` + `audit_log.py`.

    Returns `(records, resolved_device_id, resolved_src)` where every record has
    passed strict JSON parsing, closed redaction/schema validation, canonical JCS
    byte-equality, cryptographic self-hash, and contiguous `seq`/`prev` chain
    verification from `seq == 1` through the snapshot end.
    """
    if expected_device_id is not None:
        _validate_device_id(expected_device_id, field="expected_device_id")
    if expected_src is not None:
        _validate_src(expected_src, field="expected_src")

    with _open_dir_fd_checked(spool_dir, require_private=require_private) as dfd:
        # Short shared lock to validate cursor.json and capture audit.jsonl snapshot bounds.
        with _shared_lock_if_present_checked(dfd, ".spool.lock", require_private=require_private):
            cursor, pinned_host, pinned_src = _validate_spool_cursor_if_present(
                dfd,
                expected_device_id=expected_device_id,
                expected_src=expected_src,
                require_private=require_private,
            )
            try:
                st_log = os.lstat("audit.jsonl", dir_fd=dfd)
                has_log = True
            except FileNotFoundError:
                st_log = None
                has_log = False

            if not has_log:
                if cursor is not None and cursor["local_seq"] > 0:
                    raise SpoolVerificationError(
                        f"spool audit.jsonl missing while cursor expects local_seq={cursor['local_seq']}"
                    )
                return [], pinned_host, pinned_src

            assert st_log is not None
            if stat.S_ISLNK(st_log.st_mode) or not stat.S_ISREG(st_log.st_mode):
                raise SpoolSecurityError("refusing symlink or non-regular audit.jsonl")
            if require_private:
                _verify_private_regular_stat(st_log, "audit.jsonl", require_private=True)
            log_snap = (st_log.st_dev, st_log.st_ino, st_log.st_size)

        # Open audit.jsonl via O_NOFOLLOW outside lock and verify inode + size bound.
        try:
            fd, _ = audit_log._open_regular_in_dir(dfd, "audit.jsonl", os.O_RDONLY)
        except audit_log.AuditFileSecurityError as exc:
            raise SpoolSecurityError(str(exc)) from exc

        records: list[tuple[dict[str, Any], bytes]] = []
        expected_seq = 1
        expected_prev = GENESIS_HASH

        with os.fdopen(fd, "rb") as fh:
            st_fd = os.fstat(fh.fileno())
            if require_private:
                _verify_private_regular_stat(st_fd, "audit.jsonl", require_private=True)
            if (st_fd.st_dev, st_fd.st_ino) != (log_snap[0], log_snap[1]):
                raise SpoolSecurityError("audit.jsonl identity changed during verification (TOCTOU)")
            if st_fd.st_size < log_snap[2]:
                raise SpoolVerificationError("audit.jsonl shrank during verification (truncation)")

            remaining = log_snap[2]
            end_offset = 0
            lineno = 0
            matched_local = cursor is None or cursor["local_seq"] == 0
            matched_acked = cursor is None or cursor["acked_seq"] == 0
            while remaining > 0:
                read_limit = min(remaining, audit_log.MAX_LINE_BYTES + 2)
                raw = fh.readline(read_limit)
                if not raw:
                    raise SpoolVerificationError("unexpected EOF reading audit.jsonl snapshot")
                lineno += 1
                remaining -= len(raw)
                end_offset += len(raw)
                if len(raw) > audit_log.MAX_LINE_BYTES + 1:
                    raise SpoolVerificationError(
                        f"audit.jsonl:{lineno} exceeds {audit_log.MAX_LINE_BYTES} bytes"
                    )
                if not raw.endswith(b"\n"):
                    raise SpoolVerificationError(
                        f"unterminated trailing line at audit.jsonl:{lineno} (partial write or truncation)"
                    )
                line = raw[:-1]
                if not line:
                    raise SpoolVerificationError(f"blank line at audit.jsonl:{lineno}")
                try:
                    obj = audit_log.strict_json_loads(line)
                    audit_log.validate_envelope(
                        obj, expected_host=pinned_host, expected_src=pinned_src, verify_hash=True
                    )
                    canonical = audit_log.jcs_dumps(obj)
                except audit_log.AuditError as exc:
                    raise SpoolVerificationError(f"audit.jsonl:{lineno} invalid: {exc}") from exc

                if line != canonical:
                    raise SpoolVerificationError(f"non-canonical JCS bytes at audit.jsonl:{lineno}")

                if pinned_host is None:
                    pinned_host = obj["host"]
                if pinned_src is None:
                    pinned_src = obj["src"]

                if obj["seq"] != expected_seq:
                    raise SpoolVerificationError(
                        f"spool chain sequence gap at line {lineno}: expected seq {expected_seq}, got {obj['seq']}"
                    )
                if not audit_log._safe_digest_equal(obj["prev"], expected_prev):
                    raise SpoolVerificationError(
                        f"spool hash chain broken at seq {obj['seq']}: prev disagrees with prior h"
                    )
                if cursor is not None:
                    if obj["seq"] == cursor["local_seq"]:
                        if not audit_log._safe_digest_equal(obj["h"], cursor["local_h"]):
                            raise SpoolVerificationError(
                                f"spool audit.jsonl hash mismatch at cursor local_seq={cursor['local_seq']}"
                            )
                        if "local_offset" in cursor and end_offset != cursor["local_offset"]:
                            raise SpoolVerificationError(
                                f"spool audit.jsonl offset mismatch at cursor local_seq={cursor['local_seq']}"
                            )
                        matched_local = True
                    if obj["seq"] == cursor["acked_seq"]:
                        if not audit_log._safe_digest_equal(obj["h"], cursor["acked_h"]):
                            raise SpoolVerificationError(
                                f"spool audit.jsonl hash mismatch at cursor acked_seq={cursor['acked_seq']}"
                            )
                        if "acked_offset" in cursor and end_offset != cursor["acked_offset"]:
                            raise SpoolVerificationError(
                                f"spool audit.jsonl offset mismatch at cursor acked_seq={cursor['acked_seq']}"
                            )
                        matched_acked = True
                expected_seq += 1
                expected_prev = obj["h"]
                records.append((obj, line))

        if cursor is not None:
            tip_seq = records[-1][0]["seq"] if records else 0
            if tip_seq < cursor["local_seq"]:
                raise SpoolVerificationError(
                    f"spool audit.jsonl truncated: tip seq {tip_seq} < cursor local_seq {cursor['local_seq']}"
                )
            if not matched_local:
                raise SpoolVerificationError(
                    f"spool audit.jsonl missing cursor local_seq={cursor['local_seq']}"
                )
            if not matched_acked:
                raise SpoolVerificationError(
                    f"spool audit.jsonl missing cursor acked_seq={cursor['acked_seq']}"
                )

        return records, pinned_host, pinned_src


# ---------------------------------------------------------------------------
# Shipper checkpoint cursor (`shipper_state.json`) helpers
# ---------------------------------------------------------------------------

def _parse_shipper_state(
    raw: bytes,
    *,
    expected_device_id: str | None = None,
    expected_src: str | None = None,
) -> ShipperState:
    try:
        obj = audit_log.strict_json_loads(raw.rstrip(b"\n"))
    except audit_log.AuditValidationError as exc:
        raise SpoolVerificationError(f"shipper_state.json corrupt: {exc}") from exc

    keys = set(obj.keys())
    allowed = SHIPPER_STATE_REQUIRED_KEYS | SHIPPER_STATE_OPTIONAL_KEYS
    extra = keys - allowed
    missing = SHIPPER_STATE_REQUIRED_KEYS - keys
    if extra:
        raise SpoolVerificationError(f"shipper_state.json has disallowed field(s): {sorted(extra)}")
    if missing:
        raise SpoolVerificationError(f"shipper_state.json missing field(s): {sorted(missing)}")

    v = obj["v"]
    if not _is_exact_int(v) or v != SHIPPER_STATE_VERSION:
        raise SpoolVerificationError(f"shipper_state.json unsupported version: {v!r}")

    device_id = _validate_device_id(obj["device_id"], field="shipper_state.device_id")
    src = _validate_src(obj["src"], field="shipper_state.src")
    if expected_device_id is not None and device_id != expected_device_id:
        raise SpoolVerificationError(
            f"shipper_state.json device_id {device_id!r} != expected {expected_device_id!r}"
        )
    if expected_src is not None and src != expected_src:
        raise SpoolVerificationError(
            f"shipper_state.json src {src!r} != expected {expected_src!r}"
        )

    last_seq = obj["last_shipped_seq"]
    if not _is_exact_int(last_seq) or last_seq < 0 or last_seq > audit_log.MAX_SAFE_INT:
        raise SpoolVerificationError("shipper_state.json invalid last_shipped_seq")
    last_h = _validate_sha256(obj["last_shipped_entry_hash"], field="shipper_state.last_shipped_entry_hash")
    if last_seq == 0 and last_h != GENESIS_HASH:
        raise SpoolVerificationError("shipper_state.json last_shipped_seq 0 must use genesis hash")
    if last_seq > 0 and last_h == GENESIS_HASH:
        raise SpoolVerificationError("shipper_state.json positive last_shipped_seq cannot use genesis hash")

    last_batch_id = obj.get("last_batch_id", "")
    if last_batch_id != "":
        _validate_sha256(last_batch_id, field="shipper_state.last_batch_id")

    updated_at = obj.get("updated_at", "")
    if updated_at != "":
        try:
            audit_log.parse_utc_timestamp(updated_at)
        except audit_log.AuditValidationError as exc:
            raise SpoolVerificationError(f"shipper_state.json invalid updated_at: {exc}") from exc

    return ShipperState(
        v=v,
        device_id=device_id,
        src=src,
        last_shipped_seq=last_seq,
        last_shipped_entry_hash=last_h,
        last_batch_id=last_batch_id,
        updated_at=updated_at,
    )


def _read_shipper_state_in_dir(
    dir_fd: int,
    *,
    expected_device_id: str | None = None,
    expected_src: str | None = None,
    require_private: bool = True,
) -> ShipperState | None:
    try:
        os.lstat(SHIPPER_STATE_FILENAME, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    raw, _ = _read_regular_file_in_dir(
        dir_fd,
        SHIPPER_STATE_FILENAME,
        max_bytes=audit_log.MAX_LINE_BYTES,
        require_private=require_private,
    )
    return _parse_shipper_state(
        raw, expected_device_id=expected_device_id, expected_src=expected_src
    )


def _write_shipper_state_in_dir(dir_fd: int, state: ShipperState) -> None:
    payload = audit_log.jcs_dumps(state.to_dict()) + b"\n"
    _write_bytes_atomic_in_dir(dir_fd, SHIPPER_STATE_FILENAME, payload, mode=0o600)


# ---------------------------------------------------------------------------
# Pluggable batch transports
# ---------------------------------------------------------------------------

class BatchTransport(abc.ABC):
    """Abstract pluggable transport delivering verified `BatchEnvelope`s."""

    @abc.abstractmethod
    def send_batch(self, envelope: BatchEnvelope) -> BatchAck:
        """Deliver one verified `BatchEnvelope` and return a `BatchAck` (or raise `BatchTransportError`)."""


ACK_ALLOWED_KEYS = frozenset(
    {"ok", "device_id", "src", "batch_id", "acked_seq", "acked_entry_hash", "accepted", "duplicates", "error"}
)
ACK_REQUIRED_KEYS = frozenset(
    {"ok", "device_id", "src", "batch_id", "acked_seq", "acked_entry_hash", "accepted", "duplicates"}
)


def _coerce_ack(raw: BatchAck | Mapping[str, Any], envelope: BatchEnvelope) -> BatchAck:
    """Strictly validate a transport ACK (both `BatchAck` instances and `Mapping`s)."""
    if isinstance(raw, BatchAck):
        ok = raw.ok
        device_id = raw.device_id
        src = raw.src
        batch_id = raw.batch_id
        acked_seq = raw.acked_seq
        acked_h = raw.acked_entry_hash
        accepted = raw.accepted
        duplicates = raw.duplicates
        err = raw.error
    elif isinstance(raw, Mapping):
        if not all(isinstance(k, str) for k in raw.keys()):
            raise BatchTransportError("transport ack contains non-string key")
        keys = set(raw.keys())
        extra = keys - ACK_ALLOWED_KEYS
        if extra:
            raise BatchTransportError(f"transport ack has unexpected field(s): {sorted(extra)}")
        ok = raw.get("ok")
        if type(ok) is not bool:
            raise BatchTransportError("transport ack missing boolean 'ok'")
        err = raw.get("error")
        if err is not None and not isinstance(err, str):
            raise BatchTransportError("transport ack invalid 'error'")
        if not ok:
            raise BatchTransportError(err or "transport rejected batch")
        missing = ACK_REQUIRED_KEYS - keys
        if missing:
            raise BatchTransportError(f"transport ack missing required field(s): {sorted(missing)}")
        device_id = raw["device_id"]
        src = raw["src"]
        batch_id = raw["batch_id"]
        acked_seq = raw["acked_seq"]
        acked_h = raw["acked_entry_hash"]
        accepted = raw["accepted"]
        duplicates = raw["duplicates"]
    else:
        raise BatchTransportError(f"transport returned non-mapping ack ({type(raw).__name__})")

    if type(ok) is not bool:
        raise BatchTransportError("transport ack 'ok' must be a boolean")
    if err is not None and not isinstance(err, str):
        raise BatchTransportError("transport ack invalid 'error'")
    if not ok:
        raise BatchTransportError(err or "transport rejected batch")

    if not isinstance(device_id, str) or device_id != envelope.device_id:
        raise BatchTransportError("transport ack device_id mismatch or invalid type")
    if not isinstance(src, str) or src != envelope.src:
        raise BatchTransportError("transport ack src mismatch or invalid type")
    if not isinstance(batch_id, str) or not audit_log.SHA256_RE.match(batch_id):
        raise BatchTransportError("transport ack invalid 'batch_id'")
    if not audit_log._safe_digest_equal(batch_id, envelope.batch_id):
        raise BatchTransportError("transport ack batch_id mismatch")

    if not _is_exact_int(acked_seq) or acked_seq < 1 or acked_seq > audit_log.MAX_SAFE_INT:
        raise BatchTransportError("transport ack invalid integer 'acked_seq'")
    if acked_seq < envelope.seq_end:
        raise BatchTransportError(
            f"transport acked_seq {acked_seq} < batch seq_end {envelope.seq_end}"
        )
    if not isinstance(acked_h, str) or not audit_log.SHA256_RE.match(acked_h):
        raise BatchTransportError("transport ack invalid 'acked_entry_hash'")

    if not _is_exact_int(accepted) or accepted < 0:
        raise BatchTransportError("transport ack invalid 'accepted'")
    if not _is_exact_int(duplicates) or duplicates < 0:
        raise BatchTransportError("transport ack invalid 'duplicates'")

    submitted = len(envelope.entries)
    if accepted + duplicates != submitted:
        raise BatchTransportError(
            f"transport ack counts (accepted={accepted}, duplicates={duplicates}) "
            f"disagree with submitted entries ({submitted})"
        )
    if acked_seq > envelope.seq_end and accepted != 0:
        raise BatchTransportError(
            f"transport ack reports accepted={accepted} while archive tip {acked_seq} > batch seq_end {envelope.seq_end}"
        )

    return BatchAck(
        ok=ok,
        device_id=device_id,
        src=src,
        batch_id=batch_id,
        acked_seq=acked_seq,
        acked_entry_hash=acked_h,
        accepted=accepted,
        duplicates=duplicates,
        error=err,
    )


class CallableBatchTransport(BatchTransport):
    """Wraps an injectable callable `(BatchEnvelope) -> BatchAck | Mapping` as a `BatchTransport`."""

    def __init__(self, fn: Callable[[BatchEnvelope], BatchAck | Mapping[str, Any]]) -> None:
        if not callable(fn):
            raise TypeError("transport callable must be callable")
        self._fn = fn

    def send_batch(self, envelope: BatchEnvelope) -> BatchAck:
        try:
            res = self._fn(envelope)
        except BatchTransportError:
            raise
        except (OSError, TimeoutError, RuntimeError, ValueError) as exc:
            raise BatchTransportError(f"callable transport failed: {exc}") from exc
        return _coerce_ack(res, envelope)


class LocalArchiveTransport(BatchTransport):
    """Filesystem drop-box transport (with optional immediate `ArchiveReceiver` handoff).

    Writes each verified `BatchEnvelope` atomically (`0o600`, `O_EXCL`, `fsync`,
    `os.replace`) into `dropbox_dir` under a deterministic filename so offline
    or deferred archive ingestion (`ArchiveReceiver.drain_dropbox`) and retries
    are crash-safe and idempotent.
    """

    def __init__(
        self,
        dropbox_dir: Path,
        *,
        receiver: ArchiveReceiver | None = None,
    ) -> None:
        self.dropbox_dir = _ensure_safe_dir(Path(dropbox_dir))
        self.receiver = receiver
        if receiver is not None and receiver.index_db is not None:
            _validate_index_disjoint(receiver.index_db, [("dropbox_dir", self.dropbox_dir)])

    def send_batch(self, envelope: BatchEnvelope) -> BatchAck:
        verified, _ = validate_batch_envelope(envelope)
        payload = verified.to_bytes()
        filename = verified.canonical_filename()

        try:
            with _open_dir_fd_checked(self.dropbox_dir, require_private=True) as dfd:
                try:
                    existing_bytes, _ = _read_regular_file_in_dir(
                        dfd, filename, max_bytes=MAX_BATCH_ENVELOPE_BYTES, require_private=True
                    )
                except FileNotFoundError:
                    _write_bytes_atomic_in_dir(dfd, filename, payload, mode=0o600)
                else:
                    if existing_bytes != payload:
                        raise BatchTransportError(
                            f"dropbox already contains conflicting batch file {filename}"
                        )
                    # Re-establish file and directory durability in case a prior rename
                    # succeeded before directory fsync completed.
                    _fsync_regular_file_in_dir(dfd, filename, require_private=True)
                    audit_log._fsync_dir_fd(dfd)
        except OSError as exc:
            raise BatchTransportError(f"failed writing batch to dropbox: {exc}") from exc

        if self.receiver is not None:
            try:
                res = self.receiver.receive_batch(verified)
            except SpoolShipperError as exc:
                raise BatchTransportError(f"archive receiver rejected batch: {exc}") from exc
            return res.to_ack()

        return BatchAck(
            ok=True,
            device_id=verified.device_id,
            src=verified.src,
            batch_id=verified.batch_id,
            acked_seq=verified.seq_end,
            acked_entry_hash=verified.entries[-1]["h"],
            accepted=len(verified.entries),
            duplicates=0,
        )


# ---------------------------------------------------------------------------
# Device-side offline spool shipper
# ---------------------------------------------------------------------------

class SpoolShipper:
    """Device-side offline JSONL spool shipper with crash-safe checkpoint cursor.

    Reads and fully verifies the device's hash-chained JSONL spool via
    `tools/audit_log.py` BEFORE packaging or shipping a single byte, slices
    unshipped records into deterministic size-bounded `BatchEnvelope`s, delivers
    them via a pluggable `BatchTransport` (or injectable callable), and advances
    `shipper_state.json` atomically (`0o600`, `fsync` + `os.replace`) ONLY after
    verified acknowledgement of each batch.
    """

    def __init__(
        self,
        spool_dir: Path,
        transport: BatchTransport | Callable[[BatchEnvelope], BatchAck | Mapping[str, Any]],
        *,
        device_id: str | None = None,
        src: str | None = None,
        state_dir: Path | None = None,
        max_batch_entries: int = DEFAULT_MAX_BATCH_ENTRIES,
        max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES,
        max_batches: int = DEFAULT_MAX_BATCHES_PER_RUN,
        require_private: bool = True,
    ) -> None:
        if device_id is not None:
            _validate_device_id(device_id, field="device_id")
        if src is not None:
            _validate_src(src, field="src")
        if not _is_exact_int(max_batch_entries) or max_batch_entries < 1 or max_batch_entries > audit_log.MAX_BATCH_LINES:
            raise ValueError(f"max_batch_entries must be 1..{audit_log.MAX_BATCH_LINES}")
        if not _is_exact_int(max_batch_bytes) or max_batch_bytes < MIN_BATCH_BYTES or max_batch_bytes > audit_log.MAX_BATCH_BYTES:
            raise ValueError(f"max_batch_bytes must be {MIN_BATCH_BYTES}..{audit_log.MAX_BATCH_BYTES}")
        if not _is_exact_int(max_batches) or max_batches < 1 or max_batches > 100000:
            raise ValueError("max_batches must be 1..100000")

        self.spool_dir = _normalize_abs_path(spool_dir)
        self.state_dir = _normalize_abs_path(state_dir) if state_dir is not None else self.spool_dir
        self.device_id = device_id
        self.src = src
        self.max_batch_entries = max_batch_entries
        self.max_batch_bytes = max_batch_bytes
        self.max_batches = max_batches
        self.require_private = require_private
        self.transport: BatchTransport = (
            transport if isinstance(transport, BatchTransport) else CallableBatchTransport(transport)
        )
        linked_receiver = getattr(self.transport, "_archive_receiver", None) or getattr(
            self.transport, "receiver", None
        )
        if linked_receiver is not None and getattr(linked_receiver, "index_db", None) is not None:
            _validate_index_disjoint(
                linked_receiver.index_db,
                [("spool_dir", self.spool_dir), ("state_dir", self.state_dir)],
            )

    @property
    def state_path(self) -> Path:
        return self.state_dir / SHIPPER_STATE_FILENAME

    def _slice_next_batch(
        self, pending: Sequence[tuple[dict[str, Any], bytes]]
    ) -> list[tuple[dict[str, Any], bytes]]:
        batch: list[tuple[dict[str, Any], bytes]] = []
        total_bytes = 0
        for rec, canonical in pending:
            line_bytes = len(canonical) + 1
            if line_bytes > self.max_batch_bytes:
                if not batch:
                    raise SpoolVerificationError(
                        f"spool record at seq {rec['seq']} ({line_bytes} bytes) exceeds "
                        f"max_batch_bytes ({self.max_batch_bytes})"
                    )
                break
            if (
                len(batch) >= self.max_batch_entries
                or total_bytes + line_bytes > self.max_batch_bytes
            ):
                break
            batch.append((rec, canonical))
            total_bytes += line_bytes
        return batch

    def _validate_state_against_records(
        self,
        state: ShipperState | None,
        records: Sequence[tuple[dict[str, Any], bytes]],
        device_id: str,
        src: str,
    ) -> ShipperState:
        if state is None:
            return ShipperState(
                v=SHIPPER_STATE_VERSION,
                device_id=device_id,
                src=src,
                last_shipped_seq=0,
                last_shipped_entry_hash=GENESIS_HASH,
            )
        if state.device_id != device_id or state.src != src:
            raise SpoolVerificationError(
                f"shipper_state.json ({state.device_id}/{state.src}) disagrees with spool ({device_id}/{src})"
            )
        tip_seq = records[-1][0]["seq"] if records else 0
        if state.last_shipped_seq > tip_seq:
            raise SpoolVerificationError(
                f"spool truncated below shipper checkpoint: tip seq {tip_seq} < last_shipped_seq {state.last_shipped_seq}"
            )
        if state.last_shipped_seq > 0:
            rec_at_cp = records[state.last_shipped_seq - 1][0]
            if not audit_log._safe_digest_equal(rec_at_cp["h"], state.last_shipped_entry_hash):
                raise SpoolVerificationError(
                    f"spool hash mismatch at shipper checkpoint seq={state.last_shipped_seq}"
                )
        return state

    def _state_dir_exists_checked(self) -> bool:
        try:
            st = os.lstat(self.state_dir)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SpoolSecurityError(f"refusing symlink or non-directory state_dir: {self.state_dir}")
        return True

    def status(self) -> dict[str, Any]:
        """Read-only status check: verifies spool chain and inspects `shipper_state.json`."""
        records, resolved_dev, resolved_src = load_verified_spool_entries(
            self.spool_dir,
            expected_device_id=self.device_id,
            expected_src=self.src,
            require_private=self.require_private,
        )
        eff_dev = resolved_dev or self.device_id
        eff_src = resolved_src or self.src or DEFAULT_SRC
        state: ShipperState | None = None
        if self._state_dir_exists_checked():
            with _open_dir_fd_checked(self.state_dir, require_private=self.require_private) as sdf:
                with _shared_lock_if_present_checked(
                    sdf, SHIPPER_LOCK_FILENAME, require_private=self.require_private
                ):
                    state = _read_shipper_state_in_dir(
                        sdf,
                        expected_device_id=eff_dev,
                        expected_src=eff_src if resolved_src is not None or self.src is not None else None,
                        require_private=self.require_private,
                    )
        if state is not None and eff_dev is None:
            eff_dev = state.device_id
        if state is not None and resolved_src is None and self.src is None:
            eff_src = state.src

        if eff_dev is not None:
            effective_state = self._validate_state_against_records(state, records, eff_dev, eff_src)
            last_shipped_seq = effective_state.last_shipped_seq
            last_shipped_hash = effective_state.last_shipped_entry_hash
        else:
            last_shipped_seq = 0
            last_shipped_hash = GENESIS_HASH

        tip_seq = records[-1][0]["seq"] if records else 0
        tip_h = records[-1][0]["h"] if records else GENESIS_HASH
        return {
            "ok": True,
            "device_id": eff_dev,
            "src": eff_src,
            "spool_dir": str(self.spool_dir),
            "state_path": str(self.state_path),
            "spool_tip_seq": tip_seq,
            "spool_tip_hash": tip_h,
            "last_shipped_seq": last_shipped_seq,
            "last_shipped_entry_hash": last_shipped_hash,
            "pending_entries": max(0, tip_seq - last_shipped_seq),
        }

    def ship(self) -> ShipRunResult:
        """Verify local spool completely, then ship unshipped records in bounded batches.

        Raises `SpoolSecurityError` or `SpoolVerificationError` fail-closed before
        shipping a single byte if the local spool or checkpoint is invalid.
        Returns `ShipRunResult(ok=False, error=...)` on transport failure without
        advancing the checkpoint past the last acknowledged batch.
        """
        # Step 1: Verify the ENTIRE local spool BEFORE touching the transport!
        records, resolved_dev, resolved_src = load_verified_spool_entries(
            self.spool_dir,
            expected_device_id=self.device_id,
            expected_src=self.src,
            require_private=self.require_private,
        )
        eff_dev = resolved_dev or self.device_id
        eff_src = resolved_src or self.src or DEFAULT_SRC

        if not records:
            # No entries yet; still validate any existing shipper_state.json fail-closed.
            if self._state_dir_exists_checked():
                with _open_dir_fd_checked(self.state_dir, require_private=self.require_private) as sdf:
                    with _shared_lock_if_present_checked(
                        sdf, SHIPPER_LOCK_FILENAME, require_private=self.require_private
                    ):
                        existing = _read_shipper_state_in_dir(
                            sdf,
                            expected_device_id=eff_dev,
                            expected_src=self.src,
                            require_private=self.require_private,
                        )
                if existing is not None:
                    eff_dev = existing.device_id
                    eff_src = existing.src
                    self._validate_state_against_records(existing, records, eff_dev, eff_src)
            return ShipRunResult(
                ok=True,
                device_id=eff_dev or "",
                src=eff_src,
                batches_sent=0,
                entries_shipped=0,
                duplicates=0,
                remaining_entries=0,
                last_shipped_seq=0,
                last_shipped_entry_hash=GENESIS_HASH,
            )

        assert eff_dev is not None
        tip_seq = records[-1][0]["seq"]

        # Step 2: Ensure state_dir safely & acquire exclusive shipper lock across shipping run.
        if self.state_dir != self.spool_dir:
            _ensure_safe_dir(self.state_dir)

        with _open_dir_fd_checked(self.state_dir, require_private=self.require_private) as sdf:
            with _exclusive_lock_checked(
                sdf, SHIPPER_LOCK_FILENAME, require_private=self.require_private
            ):
                raw_state = _read_shipper_state_in_dir(
                    sdf,
                    expected_device_id=eff_dev,
                    expected_src=eff_src,
                    require_private=self.require_private,
                )
                state = self._validate_state_against_records(raw_state, records, eff_dev, eff_src)

                batches_sent = 0
                total_shipped = 0
                total_duplicates = 0
                sent_batch_ids: list[str] = []

                for _ in range(self.max_batches):
                    if state.last_shipped_seq >= tip_seq:
                        return ShipRunResult(
                            ok=True,
                            device_id=eff_dev,
                            src=eff_src,
                            batches_sent=batches_sent,
                            entries_shipped=total_shipped,
                            duplicates=total_duplicates,
                            remaining_entries=0,
                            last_shipped_seq=state.last_shipped_seq,
                            last_shipped_entry_hash=state.last_shipped_entry_hash,
                            batch_ids=tuple(sent_batch_ids),
                        )

                    pending = records[state.last_shipped_seq :]
                    batch_slice = self._slice_next_batch(pending)
                    envelope = build_batch_envelope(
                        [rec for rec, _ in batch_slice],
                        device_id=eff_dev,
                        src=eff_src,
                    )

                    try:
                        ack = _coerce_ack(self.transport.send_batch(envelope), envelope)
                        if ack.acked_seq > tip_seq:
                            raise BatchTransportError(
                                f"transport acked_seq {ack.acked_seq} > local spool tip {tip_seq}"
                            )
                        expected_h = records[ack.acked_seq - 1][0]["h"]
                        if not audit_log._safe_digest_equal(ack.acked_entry_hash, expected_h):
                            raise BatchTransportError(
                                f"transport ack hash disagrees with local spool at seq {ack.acked_seq}"
                            )
                    except BatchTransportError as exc:
                        return ShipRunResult(
                            ok=False,
                            device_id=eff_dev,
                            src=eff_src,
                            batches_sent=batches_sent,
                            entries_shipped=total_shipped,
                            duplicates=total_duplicates,
                            remaining_entries=max(0, tip_seq - state.last_shipped_seq),
                            last_shipped_seq=state.last_shipped_seq,
                            last_shipped_entry_hash=state.last_shipped_entry_hash,
                            batch_ids=tuple(sent_batch_ids),
                            error=str(exc),
                        )

                    new_state = ShipperState(
                        v=SHIPPER_STATE_VERSION,
                        device_id=eff_dev,
                        src=eff_src,
                        last_shipped_seq=ack.acked_seq,
                        last_shipped_entry_hash=ack.acked_entry_hash,
                        last_batch_id=envelope.batch_id,
                        updated_at=audit_log.utc_now_str(),
                    )
                    _write_shipper_state_in_dir(sdf, new_state)
                    state = new_state
                    batches_sent += 1
                    total_shipped += ack.accepted
                    total_duplicates += ack.duplicates
                    sent_batch_ids.append(envelope.batch_id)

                rem = max(0, tip_seq - state.last_shipped_seq)
                return ShipRunResult(
                    ok=(rem == 0),
                    device_id=eff_dev,
                    src=eff_src,
                    batches_sent=batches_sent,
                    entries_shipped=total_shipped,
                    duplicates=total_duplicates,
                    remaining_entries=rem,
                    last_shipped_seq=state.last_shipped_seq,
                    last_shipped_entry_hash=state.last_shipped_entry_hash,
                    batch_ids=tuple(sent_batch_ids),
                    error=None if rem == 0 else "max_batches reached with remaining records",
                )


# ---------------------------------------------------------------------------
# Archive-side receiver & optional SQLite index handoff (`tools/audit_index.py`)
# ---------------------------------------------------------------------------

def _build_archive_quarantine_line(
    *,
    received_at: str,
    device_id: str,
    src: str,
    reason: str,
    expected_seq: int,
    expected_prev: str,
    raw_line: bytes,
) -> bytes:
    """Build a canonical `quarantine.jsonl` witness line matching `audit_log.AuditSink`."""
    entry: dict[str, Any] = {
        "received_at": received_at,
        "host": device_id,
        "src": src,
        "reason": reason,
        "expected_seq": expected_seq,
        "expected_prev": expected_prev,
        "raw_sha256": f"sha256:{hashlib.sha256(raw_line).hexdigest()}",
        "raw_len": len(raw_line),
    }
    return audit_log.jcs_dumps(entry) + b"\n"


def _inspect_quarantine_in_dir(
    dir_fd: int, *, require_private: bool = True
) -> tuple[bool, set[tuple[Any, ...]]]:
    """Inspect existing `quarantine.jsonl` under private descriptor check.

    Returns `(needs_trailing_newline, existing_recovery_witness_keys)` where each key
    uniquely identifies an already-logged `sink_partial_write_recovered` witness.
    """
    try:
        os.lstat(ARCHIVE_QUARANTINE_FILENAME, dir_fd=dir_fd)
    except FileNotFoundError:
        return False, set()

    try:
        fd, _ = audit_log._open_regular_in_dir(dir_fd, ARCHIVE_QUARANTINE_FILENAME, os.O_RDONLY)
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc

    witness_keys: set[tuple[Any, ...]] = set()
    needs_newline = False
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        _verify_private_regular_stat(st, ARCHIVE_QUARANTINE_FILENAME, require_private=require_private)
        while True:
            raw = fh.readline(audit_log.MAX_LINE_BYTES + 2)
            if not raw:
                break
            is_unterm = not raw.endswith(b"\n")
            if is_unterm:
                # Prior crash left a line without trailing '\n'; seal it before any new witness.
                needs_newline = True
                if len(raw) > audit_log.MAX_LINE_BYTES:
                    break
                line = raw
            else:
                line = raw[:-1]
            if not line:
                if is_unterm:
                    break
                continue
            try:
                obj = audit_log.strict_json_loads(line)
            except audit_log.AuditValidationError:
                # Torn fragment from an earlier interrupted witness append.
                if is_unterm:
                    break
                continue
            if (
                obj.get("reason") == "sink_partial_write_recovered"
                and isinstance(obj.get("host"), str)
                and isinstance(obj.get("src"), str)
                and _is_exact_int(obj.get("expected_seq"))
                and isinstance(obj.get("expected_prev"), str)
                and isinstance(obj.get("raw_sha256"), str)
                and _is_exact_int(obj.get("raw_len"))
            ):
                witness_keys.add(
                    (
                        obj["reason"],
                        obj["host"],
                        obj["src"],
                        obj["expected_seq"],
                        obj["expected_prev"],
                        obj["raw_sha256"],
                        obj["raw_len"],
                    )
                )
            if is_unterm:
                break
    return needs_newline, witness_keys


def _load_archive_stream_state_in_dir(
    dir_fd: int,
    *,
    device_id: str,
    src: str,
    require_private: bool = True,
    recover_unterminated: bool = False,
    now_ts: str | None = None,
) -> tuple[dict[str, Any], dict[int, tuple[dict[str, Any], bytes]], bool, list[str], list[str]]:
    """Verify existing committed archive JSONL & `state.json` under lock.

    Scans daily `.jsonl` files in strict chronological filename order (matching
    `tools/audit_index.py`), enforcing private descriptor checks and strict
    chain continuity without reordering out-of-order day files.

    When `recover_unterminated=True` (mutating path under exclusive `.sink.lock`),
    recovers interrupted partial trailing writes on daily `.jsonl` files using a
    retryable write-ahead witnessed protocol:
      0. Reject oversized unterminated tails (> `MAX_LINE_BYTES`) before sealing.
      1. Reconcile `quarantine.jsonl` (sealing any torn witness line and skipping
         already-recorded fragment witnesses) and durably append missing witnesses.
      2. Atomically persist per-pin `recovered_partials/<day>.<lineno>.json` (`0o600`).
      3. Re-establish data + dir durability for any recovered daily files ahead of
         `state.json`, then persist resynchronized `state.json` (`0o600`).
      4. Append `\\n` (`O_APPEND | O_NOFOLLOW` + private descriptor check + `fsync`).
    """
    try:
        os.lstat(ARCHIVE_STATE_FILENAME, dir_fd=dir_fd)
        has_state = True
    except FileNotFoundError:
        has_state = False

    raw_state: dict[str, Any] | None = None
    if has_state:
        raw_bytes, _ = _read_regular_file_in_dir(
            dir_fd,
            ARCHIVE_STATE_FILENAME,
            max_bytes=audit_log.MAX_LINE_BYTES,
            require_private=require_private,
        )
        try:
            raw_state = audit_log.strict_json_loads(raw_bytes.rstrip(b"\n"))
        except audit_log.AuditValidationError as exc:
            raise SpoolVerificationError(f"archive state.json corrupt: {exc}") from exc
        if raw_state.get("host") != device_id or raw_state.get("src") != src:
            raise SpoolVerificationError("archive state.json host/src mismatch")
        if (
            not _is_exact_int(raw_state.get("last_seq"))
            or raw_state["last_seq"] < 0
            or raw_state["last_seq"] > audit_log.MAX_SAFE_INT
        ):
            raise SpoolVerificationError("archive state.json invalid last_seq")
        _validate_sha256(raw_state.get("last_h"), field="archive.state.last_h")
        if raw_state["last_seq"] == 0 and raw_state["last_h"] != GENESIS_HASH:
            raise SpoolVerificationError("archive state.json last_seq 0 must use genesis hash")
        if raw_state["last_seq"] > 0 and raw_state["last_h"] == GENESIS_HASH:
            raise SpoolVerificationError("archive state.json positive last_seq cannot use genesis hash")

    try:
        recovered_partials = audit_log._load_recovered_partials_in_dir(
            dir_fd, raw_state, require_private=require_private
        )
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc
    except audit_log.AuditError as exc:
        raise SpoolVerificationError(f"archive recovered_partials invalid: {exc}") from exc

    # Verify quarantine.jsonl descriptor if present (refuse hardlinks / unsafe mode on read too).
    quarantine_needs_newline, existing_witness_keys = _inspect_quarantine_in_dir(
        dir_fd, require_private=require_private
    )

    try:
        existing_day_names = list(audit_log._iter_sink_day_names(dir_fd))
    except audit_log.AuditFileSecurityError as exc:
        raise SpoolSecurityError(str(exc)) from exc

    committed_list: list[tuple[dict[str, Any], bytes]] = []
    committed_days_by_seq: dict[int, str] = {}
    unterminated: list[tuple[str, int, bytes]] = []
    expected_seq = 1
    expected_prev = GENESIS_HASH

    for day_name in existing_day_names:
        try:
            dfd_file, _ = audit_log._open_regular_in_dir(dir_fd, day_name, os.O_RDONLY)
        except audit_log.AuditFileSecurityError as exc:
            raise SpoolSecurityError(str(exc)) from exc
        with os.fdopen(dfd_file, "rb") as fh:
            st_day = os.fstat(fh.fileno())
            _verify_private_regular_stat(st_day, day_name, require_private=require_private)
            lineno = 0
            while True:
                raw = fh.readline(audit_log.MAX_LINE_BYTES + 2)
                if not raw:
                    break
                lineno += 1
                if len(raw) > audit_log.MAX_LINE_BYTES + 1:
                    raise SpoolVerificationError(
                        f"archive {day_name}:{lineno} exceeds {audit_log.MAX_LINE_BYTES} bytes"
                    )
                if not raw.endswith(b"\n"):
                    if not recover_unterminated:
                        raise SpoolVerificationError(
                            f"unterminated trailing line at {day_name}:{lineno} (possible partial write)"
                        )
                    if len(raw) > audit_log.MAX_LINE_BYTES:
                        raise SpoolVerificationError(
                            f"unterminated trailing line at {day_name}:{lineno} exceeds "
                            f"MAX_LINE_BYTES ({audit_log.MAX_LINE_BYTES}); refusing to seal"
                        )
                    unterminated.append((day_name, lineno, raw))
                    break
                line = raw[:-1]
                if not line:
                    raise SpoolVerificationError(f"blank line at archive {day_name}:{lineno}")
                partial_spec = recovered_partials.get((day_name, lineno))
                if partial_spec is not None:
                    exp_sha, exp_len = partial_spec
                    act_sha = f"sha256:{hashlib.sha256(line).hexdigest()}"
                    if len(line) != exp_len or not audit_log._safe_digest_equal(act_sha, exp_sha):
                        raise SpoolVerificationError(
                            f"archive recovered partial line at {day_name}:{lineno} was modified"
                        )
                    continue
                try:
                    obj = audit_log.strict_json_loads(line)
                    audit_log.validate_envelope(
                        obj, expected_host=device_id, expected_src=src, verify_hash=True
                    )
                    canonical = audit_log.jcs_dumps(obj)
                except audit_log.AuditError as exc:
                    raise SpoolVerificationError(
                        f"archive committed JSONL invalid at {day_name}:{lineno}: {exc}"
                    ) from exc
                if line != canonical:
                    raise SpoolVerificationError(
                        f"non-canonical JCS bytes at archive {day_name}:{lineno}"
                    )
                if obj["seq"] != expected_seq:
                    raise SpoolVerificationError(
                        f"archive chronological chain sequence gap at {day_name}:{lineno}: "
                        f"expected seq {expected_seq}, got {obj['seq']}"
                    )
                if not audit_log._safe_digest_equal(obj["prev"], expected_prev):
                    raise SpoolVerificationError(
                        f"archive chronological hash chain broken at {day_name}:{lineno} seq {obj['seq']}"
                    )
                committed_list.append((obj, line))
                committed_days_by_seq[obj["seq"]] = day_name
                expected_seq += 1
                expected_prev = obj["h"]

    committed_by_seq = {rec["seq"]: (rec, raw) for rec, raw in committed_list}
    actual_seq = committed_list[-1][0]["seq"] if committed_list else 0
    actual_h = committed_list[-1][0]["h"] if committed_list else GENESIS_HASH
    persisted_last_seq = raw_state["last_seq"] if raw_state is not None else 0
    state_dirty = False
    unsynced_day_names: list[str] = []

    if actual_seq > persisted_last_seq:
        seen_days: set[str] = set()
        for seq_num in range(persisted_last_seq + 1, actual_seq + 1):
            dname = committed_days_by_seq[seq_num]
            if dname not in seen_days:
                seen_days.add(dname)
                unsynced_day_names.append(dname)

    if raw_state is None:
        state_obj: dict[str, Any] = {
            "host": device_id,
            "src": src,
            "last_seq": actual_seq,
            "last_h": actual_h,
            "last_ts": committed_list[-1][0]["ts"] if committed_list else "",
            "last_receive_ts": "",
            "last_heartbeat_ts": "",
            "last_heartbeat_receive_ts": "",
        }
        for rec, _ in reversed(committed_list):
            if rec["type"] == "heartbeat":
                state_obj["last_heartbeat_ts"] = rec["ts"]
                break
        state_dirty = actual_seq > 0
    else:
        state_obj = dict(raw_state)
        if actual_seq < state_obj["last_seq"]:
            raise SpoolVerificationError(
                f"archive log truncated: committed seq={actual_seq} < state last_seq={state_obj['last_seq']}"
            )
        if state_obj["last_seq"] > 0:
            rec_at_state = committed_by_seq.get(state_obj["last_seq"])
            if rec_at_state is None or not audit_log._safe_digest_equal(
                rec_at_state[0]["h"], state_obj["last_h"]
            ):
                raise SpoolVerificationError("archive state.json hash disagrees with committed log")
        if actual_seq > state_obj["last_seq"]:
            # Crash recovery: daily JSONL appended ahead of state.json; resynchronize verified tip.
            state_obj["last_seq"] = actual_seq
            state_obj["last_h"] = actual_h
            state_obj["last_ts"] = committed_list[-1][0]["ts"]
            for rec, _ in reversed(committed_list):
                if rec["type"] == "heartbeat":
                    state_obj["last_heartbeat_ts"] = rec["ts"]
                    break
            state_dirty = True

    if recover_unterminated and unterminated:
        eff_now = now_ts if now_ts is not None else audit_log.utc_now_str()
        partials_map = dict(recovered_partials)
        new_pins: list[tuple[str, dict[str, Any]]] = []
        reused_pins: list[str] = []
        new_witnesses: list[bytes] = []
        reused_witness = False
        exp_witness_seq = state_obj["last_seq"] + 1
        exp_witness_prev = state_obj["last_h"] if state_obj["last_seq"] > 0 else GENESIS_HASH
        for day_name, lineno, tail_bytes in unterminated:
            tail_sha = f"sha256:{hashlib.sha256(tail_bytes).hexdigest()}"
            tail_len = len(tail_bytes)
            existing_pin = partials_map.get((day_name, lineno))
            if existing_pin is not None:
                exp_sha, exp_len = existing_pin
                if exp_len != tail_len or not audit_log._safe_digest_equal(exp_sha, tail_sha):
                    raise SpoolVerificationError(
                        f"unterminated partial line at {day_name}:{lineno} disagrees with persisted pin"
                    )
                # Pin was already persisted before an earlier crash prior to '\n' seal;
                # re-establish its durability and directory fsync before sealing.
                reused_pins.append(f"{day_name}.{lineno}.json")
                reused_witness = True
                continue
            pin_entry = {
                "file": day_name,
                "line": lineno,
                "raw_sha256": tail_sha,
                "raw_len": tail_len,
            }
            new_pins.append((f"{day_name}.{lineno}.json", pin_entry))
            partials_map[(day_name, lineno)] = (tail_sha, tail_len)
            witness_key = (
                "sink_partial_write_recovered",
                device_id,
                src,
                exp_witness_seq,
                exp_witness_prev,
                tail_sha,
                tail_len,
            )
            if witness_key not in existing_witness_keys:
                existing_witness_keys.add(witness_key)
                new_witnesses.append(
                    _build_archive_quarantine_line(
                        received_at=eff_now,
                        device_id=device_id,
                        src=src,
                        reason="sink_partial_write_recovered",
                        expected_seq=exp_witness_seq,
                        expected_prev=exp_witness_prev,
                        raw_line=tail_bytes,
                    )
                )
            else:
                reused_witness = True
        try:
            if quarantine_needs_newline:
                _append_bytes_private_durable_in_dir(
                    dir_fd, ARCHIVE_QUARANTINE_FILENAME, b"\n", mode=0o600
                )
            if new_witnesses:
                _append_bytes_private_durable_in_dir(
                    dir_fd, ARCHIVE_QUARANTINE_FILENAME, b"".join(new_witnesses), mode=0o600
                )
            if reused_witness:
                # Re-establish quarantine.jsonl and stream dir durability if a prior attempt
                # crashed on fsync after writing the witness.
                try:
                    os.lstat(ARCHIVE_QUARANTINE_FILENAME, dir_fd=dir_fd)
                    has_q = True
                except FileNotFoundError:
                    has_q = False
                if has_q:
                    _fsync_regular_file_in_dir(
                        dir_fd, ARCHIVE_QUARANTINE_FILENAME, require_private=True
                    )
                audit_log._fsync_dir_fd(dir_fd)
            if new_pins or reused_pins:
                rp_dfd = audit_log._open_child_dir_fd(
                    dir_fd,
                    audit_log.RECOVERED_PARTIALS_DIR,
                    create=bool(new_pins),
                    require_private=True,
                )
                if rp_dfd is not None:
                    try:
                        for pin_name, pin_entry in new_pins:
                            audit_log._write_json_atomic_in_dir(rp_dfd, pin_name, pin_entry, mode=0o600)
                        for rpin_name in reused_pins:
                            try:
                                os.lstat(rpin_name, dir_fd=rp_dfd)
                            except FileNotFoundError:
                                continue
                            _fsync_regular_file_in_dir(rp_dfd, rpin_name, require_private=True)
                        audit_log._fsync_dir_fd(rp_dfd)
                    finally:
                        os.close(rp_dfd)
                audit_log._fsync_dir_fd(dir_fd)
            if state_dirty:
                for rec_day in unsynced_day_names:
                    _fsync_regular_file_in_dir(dir_fd, rec_day, require_private=True)
                audit_log._fsync_dir_fd(dir_fd)
                audit_log._write_json_atomic_in_dir(
                    dir_fd, ARCHIVE_STATE_FILENAME, state_obj, mode=0o600
                )
                state_dirty = False
                unsynced_day_names = []
            for day_name, _, _ in unterminated:
                _append_bytes_private_durable_in_dir(dir_fd, day_name, b"\n", mode=0o600)
        except audit_log.AuditFileSecurityError as exc:
            raise SpoolSecurityError(str(exc)) from exc
        except audit_log.AuditError as exc:
            raise SpoolVerificationError(f"archive partial-tail recovery failed: {exc}") from exc

    return state_obj, committed_by_seq, state_dirty, unsynced_day_names, existing_day_names


class ArchiveReceiver:
    """Fail-closed archive receiver with atomic JSONL commit and optional `audit_index.py` handoff.

    Stores committed streams under `<archive_root>/<device_id>/<src>/YYYY-MM-DD.jsonl`
    plus `state.json` and `.sink.lock`, directly compatible with `tools/audit_index.py`
    (`ingest_sink_stream`, `ingest_sink_root`, `rebuild`) and `tools/audit_log.py`
    (`verify_local_against_sink`, `check_host_liveness`).
    """

    def __init__(
        self,
        archive_root: Path,
        *,
        expected_device_id: str | None = None,
        expected_src: str | None = None,
        index_db: Path | None = None,
        index_scope: str = "fleet",
        fail_on_quarantine: bool = False,
        disallowed_index_dirs: Sequence[Path] = (),
    ) -> None:
        if expected_device_id is not None:
            _validate_device_id(expected_device_id, field="expected_device_id")
        if expected_src is not None:
            _validate_src(expected_src, field="expected_src")
        if index_scope not in VALID_INDEX_SCOPES:
            raise ValueError(f"index_scope must be one of {sorted(VALID_INDEX_SCOPES)}")
        if index_db is not None and index_scope == "device" and expected_device_id is None:
            raise ValueError("device-scope index_db requires expected_device_id")

        self.archive_root = _ensure_safe_dir(Path(archive_root))
        self.expected_device_id = expected_device_id
        self.expected_src = expected_src
        self.index_scope = index_scope
        self.fail_on_quarantine = fail_on_quarantine

        if index_db is not None:
            abs_idx = _normalize_abs_path(index_db)
            disallowed: list[tuple[str, Path]] = [("archive_root", self.archive_root)]
            for idx_i, extra_dir in enumerate(disallowed_index_dirs):
                disallowed.append((f"disallowed_dir[{idx_i}]", Path(extra_dir)))
            _validate_index_disjoint(abs_idx, disallowed)
            self.index_db: Path | None = abs_idx
        else:
            self.index_db = None

    def stream_dir_for(self, device_id: str, src: str = DEFAULT_SRC) -> Path:
        dev = _validate_device_id(device_id, field="device_id")
        src_val = _validate_src(src, field="src")
        return self.archive_root / dev / src_val

    def as_transport(self) -> BatchTransport:
        """Return a direct in-process `BatchTransport` backed by this receiver."""
        transport = CallableBatchTransport(lambda env: self.receive_batch(env).to_ack())
        transport._archive_receiver = self  # type: ignore[attr-defined]
        return transport

    def _sync_sqlite_index(self, stream_dir: Path, *, device_id: str, src: str) -> tuple[int, int]:
        assert self.index_db is not None
        audit_index = _get_audit_index_module()
        idx_host = self.expected_device_id if self.index_scope == "device" else None
        idx_src = self.expected_src if self.index_scope == "device" else None
        try:
            with audit_index.AuditIndex(
                self.index_db,
                scope=self.index_scope,
                host=idx_host,
                src=idx_src,
                create=True,
            ) as idx:
                res = idx.ingest_sink_stream(
                    stream_dir,
                    expected_host=device_id,
                    expected_src=src,
                    fail_on_quarantine=self.fail_on_quarantine,
                )
                return res.inserted, res.duplicates
        except audit_index.IndexFileSecurityError as exc:
            raise SpoolSecurityError(f"index handoff security error: {exc}") from exc
        except audit_index.AuditIndexError as exc:
            raise SpoolVerificationError(f"index handoff failed: {exc}") from exc

    def receive_batch(
        self,
        batch_input: BatchEnvelope | Mapping[str, Any] | bytes | str,
        *,
        receive_ts: str | None = None,
    ) -> ReceiveResult:
        """Verify and atomically commit one incoming `BatchEnvelope` (fail-closed, idempotent)."""
        # Step 1: Full verification BEFORE touching any archive or SQLite files.
        envelope, canonical_lines = validate_batch_envelope(
            batch_input,
            expected_device_id=self.expected_device_id,
            expected_src=self.expected_src,
        )
        now_ts = receive_ts if receive_ts is not None else audit_log.utc_now_str()
        try:
            audit_log.parse_utc_timestamp(now_ts)
        except audit_log.AuditValidationError as exc:
            raise SpoolVerificationError(f"invalid receive_ts: {exc}") from exc

        dev = envelope.device_id
        src = envelope.src
        dev_path = self.archive_root / dev
        stream_path = dev_path / src

        # Refuse symlinked or non-directory components via lstat (catches dangling symlinks too).
        for check_path in (dev_path, stream_path):
            try:
                st_c = os.lstat(check_path)
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st_c.st_mode) or not stat.S_ISDIR(st_c.st_mode):
                raise SpoolSecurityError(f"refusing symlink or non-directory archive path: {check_path}")

        # Pre-check against absent stream so a non-genesis gap creates zero directories/files.
        try:
            os.lstat(stream_path)
            stream_exists = True
        except FileNotFoundError:
            stream_exists = False
        if not stream_exists:
            if envelope.seq_start != 1:
                raise SpoolVerificationError(
                    f"sequence gap: empty archive for {dev}/{src} requires seq_start=1, got {envelope.seq_start}"
                )
            if not audit_log._safe_digest_equal(envelope.entries[0]["prev"], GENESIS_HASH):
                raise SpoolVerificationError("seq 1 must link from genesis hash")

        stream_dir = _ensure_safe_dir(self.archive_root, (dev, src))

        # Step 2: Acquire exclusive archive stream lock, verify chain continuity, commit atomically.
        with _open_dir_fd_checked(stream_dir, require_private=True) as dfd:
            with _exclusive_lock_checked(dfd, ARCHIVE_LOCK_FILENAME, require_private=True):
                (
                    state,
                    committed_by_seq,
                    state_dirty,
                    unsynced_day_names,
                    existing_day_names,
                ) = _load_archive_stream_state_in_dir(
                    dfd,
                    device_id=dev,
                    src=src,
                    require_private=True,
                    recover_unterminated=True,
                    now_ts=now_ts,
                )
                cur_seq = state["last_seq"]
                cur_h = state["last_h"]

                if envelope.seq_start > cur_seq + 1:
                    raise SpoolVerificationError(
                        f"sequence gap for {dev}/{src}: batch seq_start={envelope.seq_start} > archive last_seq+1 ({cur_seq + 1})"
                    )

                new_pairs: list[tuple[dict[str, Any], bytes]] = []
                dup_count = 0

                for entry, canon in zip(envelope.entries, canonical_lines, strict=True):
                    seq = entry["seq"]
                    if seq <= cur_seq:
                        existing = committed_by_seq.get(seq)
                        if existing is None:
                            raise SpoolVerificationError(
                                f"archive missing committed record at seq {seq}"
                            )
                        existing_rec, existing_canon = existing
                        if (
                            not audit_log._safe_digest_equal(entry["h"], existing_rec["h"])
                            or canon != existing_canon
                        ):
                            raise SpoolVerificationError(
                                f"equivocating/tampered replay at {dev}/{src} seq {seq}: hash or payload mismatch"
                            )
                        dup_count += 1
                    else:
                        if not new_pairs:
                            expected_prev = GENESIS_HASH if cur_seq == 0 else cur_h
                            if seq != cur_seq + 1:
                                raise SpoolVerificationError(
                                    f"sequence gap at boundary for {dev}/{src}: expected seq {cur_seq + 1}, got {seq}"
                                )
                            if not audit_log._safe_digest_equal(entry["prev"], expected_prev):
                                raise SpoolVerificationError(
                                    f"hash chain break at {dev}/{src} seq {seq}: prev disagrees with archive tip"
                                )
                        new_pairs.append((entry, canon))

                if new_pairs:
                    day_name = f"{now_ts[:10]}.jsonl"
                    min_allowed_days: list[str] = []
                    if existing_day_names:
                        min_allowed_days.append(existing_day_names[-1])
                    prev_rec_ts = state.get("last_receive_ts", "")
                    if isinstance(prev_rec_ts, str) and len(prev_rec_ts) >= 10:
                        min_allowed_days.append(f"{prev_rec_ts[:10]}.jsonl")
                    if min_allowed_days and day_name < max(min_allowed_days):
                        latest_day = max(min_allowed_days)
                        raise SpoolVerificationError(
                            f"receive date {now_ts[:10]} regresses before latest archive day "
                            f"{latest_day[:10]}; refusing out-of-order daily file"
                        )

                    if state_dirty:
                        # Re-establish data and directory durability for records recovered ahead of
                        # state.json before appending new records or advancing state.json.
                        for rec_day in unsynced_day_names:
                            _fsync_regular_file_in_dir(dfd, rec_day, require_private=True)
                        audit_log._fsync_dir_fd(dfd)

                    payload = b"".join(canon + b"\n" for _, canon in new_pairs)
                    try:
                        _append_bytes_private_durable_in_dir(dfd, day_name, payload, mode=0o600)
                    except audit_log.AuditFileSecurityError as exc:
                        raise SpoolSecurityError(str(exc)) from exc

                    last_entry = new_pairs[-1][0]
                    new_state = dict(state)
                    new_state["last_seq"] = last_entry["seq"]
                    new_state["last_h"] = last_entry["h"]
                    new_state["last_ts"] = last_entry["ts"]
                    new_state["last_receive_ts"] = now_ts
                    for rec, _ in reversed(new_pairs):
                        if rec["type"] == "heartbeat":
                            new_state["last_heartbeat_ts"] = rec["ts"]
                            new_state["last_heartbeat_receive_ts"] = now_ts
                            break
                    try:
                        audit_log._write_json_atomic_in_dir(
                            dfd, ARCHIVE_STATE_FILENAME, new_state, mode=0o600
                        )
                    except audit_log.AuditFileSecurityError as exc:
                        raise SpoolSecurityError(str(exc)) from exc
                    final_seq = new_state["last_seq"]
                    final_h = new_state["last_h"]
                else:
                    if state_dirty:
                        # Re-establish data and directory durability for recovered records BEFORE
                        # publishing state.json or acknowledging an all-duplicate retry.
                        for rec_day in unsynced_day_names:
                            _fsync_regular_file_in_dir(dfd, rec_day, require_private=True)
                        audit_log._fsync_dir_fd(dfd)
                        try:
                            audit_log._write_json_atomic_in_dir(
                                dfd, ARCHIVE_STATE_FILENAME, state, mode=0o600
                            )
                        except audit_log.AuditFileSecurityError as exc:
                            raise SpoolSecurityError(str(exc)) from exc
                    else:
                        # Re-establish stream directory durability in case a prior state.json
                        # rename succeeded before dir_fd fsync completed.
                        try:
                            os.lstat(ARCHIVE_STATE_FILENAME, dir_fd=dfd)
                            has_st = True
                        except FileNotFoundError:
                            has_st = False
                        if has_st:
                            _fsync_regular_file_in_dir(
                                dfd, ARCHIVE_STATE_FILENAME, require_private=True
                            )
                        audit_log._fsync_dir_fd(dfd)
                    final_seq = cur_seq
                    final_h = cur_h

        # Step 3: Optional SQLite index handoff OUTSIDE `.sink.lock` (avoids lock inversion).
        indexed = False
        idx_inserted = 0
        idx_dups = 0
        if self.index_db is not None:
            idx_inserted, idx_dups = self._sync_sqlite_index(stream_dir, device_id=dev, src=src)
            indexed = True

        return ReceiveResult(
            ok=True,
            device_id=dev,
            src=src,
            batch_id=envelope.batch_id,
            seq_start=envelope.seq_start,
            seq_end=envelope.seq_end,
            accepted=len(new_pairs),
            duplicates=dup_count,
            last_seq=final_seq,
            last_h=final_h,
            archive_stream_dir=str(stream_dir),
            indexed=indexed,
            index_inserted=idx_inserted,
            index_duplicates=idx_dups,
        )

    def receive_batch_file(
        self,
        batch_file: Path,
        *,
        require_private: bool = True,
        receive_ts: str | None = None,
    ) -> ReceiveResult:
        """Read one batch JSON file strictly via `O_NOFOLLOW` and pass to `receive_batch()`."""
        abs_file = _normalize_abs_path(batch_file)
        if self.index_db is not None:
            _validate_index_disjoint(self.index_db, [("batch_file", abs_file)])
        with _open_dir_fd_checked(abs_file.parent, require_private=require_private) as dfd:
            raw, _ = _read_regular_file_in_dir(
                dfd,
                abs_file.name,
                max_bytes=MAX_BATCH_ENVELOPE_BYTES,
                require_private=require_private,
            )
        return self.receive_batch(raw, receive_ts=receive_ts)

    def drain_dropbox(
        self,
        dropbox_dir: Path,
        *,
        delete_processed: bool = False,
        require_private: bool = True,
        receive_ts: str | None = None,
    ) -> DrainResult:
        """Deterministically discover, verify, and commit all `*.batch.json` files in a drop-box.

        Refuses symlinks or non-regular files in `dropbox_dir`. Processes batches
        sorted by `(device_id, src, seq_start, seq_end, filename)` so multi-batch
        offline backlogs replay in strict chain order. If `delete_processed=True`,
        unlinks each file ONLY after durable commit and verifying `(st_dev, st_ino)`.
        """
        abs_drop = _normalize_abs_path(dropbox_dir)
        if self.index_db is not None:
            _validate_index_disjoint(self.index_db, [("dropbox_dir", abs_drop)])
        discovered: list[tuple[tuple[str, str, int, int, str], str]] = []

        with _open_dir_fd_checked(abs_drop, require_private=require_private) as dfd:
            for name in sorted(os.listdir(dfd)):
                if name.startswith("."):
                    continue
                st = os.lstat(name, dir_fd=dfd)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise SpoolSecurityError(
                        f"refusing symlink or non-regular entry in dropbox: {name}"
                    )
                if not name.endswith(".batch.json"):
                    continue
                m = BATCH_FILENAME_RE.match(name)
                if m is not None:
                    sort_key = (m.group(1), m.group(2), int(m.group(3)), int(m.group(4)), name)
                else:
                    # Fallback for custom-named `.batch.json` files: peek envelope metadata safely.
                    raw_peek, _ = _read_regular_file_in_dir(
                        dfd, name, max_bytes=MAX_BATCH_ENVELOPE_BYTES, require_private=require_private
                    )
                    env_peek, _ = validate_batch_envelope(
                        raw_peek,
                        expected_device_id=self.expected_device_id,
                        expected_src=self.expected_src,
                    )
                    sort_key = (
                        env_peek.device_id,
                        env_peek.src,
                        env_peek.seq_start,
                        env_peek.seq_end,
                        name,
                    )
                discovered.append((sort_key, name))

        discovered.sort(key=lambda item: item[0])

        results: list[ReceiveResult] = []
        total_accepted = 0
        total_duplicates = 0

        for _, name in discovered:
            with _open_dir_fd_checked(abs_drop, require_private=require_private) as dfd:
                raw, file_id = _read_regular_file_in_dir(
                    dfd, name, max_bytes=MAX_BATCH_ENVELOPE_BYTES, require_private=require_private
                )
            res = self.receive_batch(raw, receive_ts=receive_ts)
            results.append(res)
            total_accepted += res.accepted
            total_duplicates += res.duplicates

            if delete_processed:
                with _open_dir_fd_checked(abs_drop, require_private=require_private) as dfd:
                    try:
                        st_now = os.lstat(name, dir_fd=dfd)
                    except FileNotFoundError:
                        continue
                    if (
                        not stat.S_ISLNK(st_now.st_mode)
                        and stat.S_ISREG(st_now.st_mode)
                        and (st_now.st_dev, st_now.st_ino) == file_id
                    ):
                        os.unlink(name, dir_fd=dfd)
                        audit_log._fsync_dir_fd(dfd)

        return DrainResult(
            ok=True,
            batches_processed=len(results),
            accepted=total_accepted,
            duplicates=total_duplicates,
            results=tuple(results),
        )


def inspect_archive_status(
    archive_root: Path,
    *,
    device_id: str | None = None,
    src: str | None = None,
    require_private: bool = True,
) -> dict[str, Any]:
    """Read-only inspection of verified archive stream watermarks under `archive_root`."""
    if device_id is not None:
        _validate_device_id(device_id, field="device_id")
    if src is not None:
        _validate_src(src, field="src")

    abs_root = _normalize_abs_path(archive_root)
    streams_info: list[dict[str, Any]] = []

    with _open_dir_fd_checked(abs_root, require_private=require_private) as rdfd:
        host_names = sorted(os.listdir(rdfd))
        for h_name in host_names:
            if h_name.startswith("."):
                continue
            st_h = os.lstat(h_name, dir_fd=rdfd)
            if stat.S_ISLNK(st_h.st_mode):
                raise SpoolSecurityError(f"refusing symlinked device directory in archive: {h_name}")
            if not stat.S_ISDIR(st_h.st_mode):
                continue
            _validate_device_id(h_name, field="archive.device_id")
            if device_id is not None and h_name != device_id:
                continue
            h_path = abs_root / h_name
            with _open_dir_fd_checked(h_path, require_private=require_private) as hdfd:
                for s_name in sorted(os.listdir(hdfd)):
                    if s_name.startswith("."):
                        continue
                    st_s = os.lstat(s_name, dir_fd=hdfd)
                    if stat.S_ISLNK(st_s.st_mode):
                        raise SpoolSecurityError(
                            f"refusing symlinked src directory in archive: {h_name}/{s_name}"
                        )
                    if not stat.S_ISDIR(st_s.st_mode):
                        continue
                    _validate_src(s_name, field="archive.src")
                    if src is not None and s_name != src:
                        continue
                    s_path = h_path / s_name
                    with _open_dir_fd_checked(s_path, require_private=require_private) as sdfd:
                        with _shared_lock_if_present_checked(
                            sdfd, ARCHIVE_LOCK_FILENAME, require_private=require_private
                        ):
                            state, committed_by_seq, _, _, _ = _load_archive_stream_state_in_dir(
                                sdfd,
                                device_id=h_name,
                                src=s_name,
                                require_private=require_private,
                                recover_unterminated=False,
                            )
                    streams_info.append(
                        {
                            "device_id": h_name,
                            "src": s_name,
                            "last_seq": state["last_seq"],
                            "last_h": state["last_h"],
                            "event_count": len(committed_by_seq),
                            "last_ts": state.get("last_ts", ""),
                            "last_receive_ts": state.get("last_receive_ts", ""),
                        }
                    )

    return {
        "ok": True,
        "archive_root": str(abs_root),
        "stream_count": len(streams_info),
        "streams": streams_info,
    }


# ---------------------------------------------------------------------------
# CLI (`ship | receive | status`)
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_spool_shipper.py",
        description="Pure-stdlib offline JSONL audit spool shipper and reconnect replay receiver.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ship = sub.add_parser("ship", help="Verify local spool and ship unshipped batches.")
    p_ship.add_argument("--spool-dir", required=True, help="Device spool directory containing audit.jsonl")
    p_ship.add_argument("--device-id", default=None, help="Optional pinned device/host identifier")
    p_ship.add_argument("--src", default=None, help="Optional pinned stream source (default: tendcf)")
    p_ship.add_argument("--state-dir", default=None, help="Optional directory for shipper_state.json")
    dest_grp = p_ship.add_mutually_exclusive_group(required=True)
    dest_grp.add_argument("--dropbox", default=None, help="LocalArchiveTransport drop-box directory")
    dest_grp.add_argument("--archive-dir", default=None, help="Direct ArchiveReceiver archive root directory")
    p_ship.add_argument("--index-db", default=None, help="Optional SQLite index DB path (with --archive-dir)")
    p_ship.add_argument(
        "--index-scope",
        choices=sorted(VALID_INDEX_SCOPES),
        default="fleet",
        help="SQLite index scope (default: fleet)",
    )
    p_ship.add_argument("--max-batch-entries", type=int, default=DEFAULT_MAX_BATCH_ENTRIES)
    p_ship.add_argument("--max-batch-bytes", type=int, default=DEFAULT_MAX_BATCH_BYTES)
    p_ship.add_argument("--max-batches", type=int, default=DEFAULT_MAX_BATCHES_PER_RUN)

    p_recv = sub.add_parser("receive", help="Verify and commit incoming batch envelope(s) to archive.")
    p_recv.add_argument("--archive-dir", required=True, help="Archive root directory (<archive>/<device>/<src>)")
    in_grp = p_recv.add_mutually_exclusive_group(required=True)
    in_grp.add_argument("--batch-file", default=None, help="Single batch envelope JSON file to receive")
    in_grp.add_argument("--dropbox", default=None, help="Drop-box directory of *.batch.json files to drain")
    p_recv.add_argument("--device-id", default=None, help="Optional pinned expected device_id")
    p_recv.add_argument("--src", default=None, help="Optional pinned expected src")
    p_recv.add_argument("--index-db", default=None, help="Optional SQLite index DB path for audit_index.py handoff")
    p_recv.add_argument(
        "--index-scope",
        choices=sorted(VALID_INDEX_SCOPES),
        default="fleet",
        help="SQLite index scope (default: fleet)",
    )
    p_recv.add_argument(
        "--delete-processed",
        action="store_true",
        help="Unlink processed drop-box batch files after durable commit (with --dropbox)",
    )

    p_status = sub.add_parser("status", help="Read-only status of local spool shipper and/or archive.")
    p_status.add_argument("--spool-dir", default=None, help="Device spool directory to inspect")
    p_status.add_argument("--state-dir", default=None, help="Optional shipper_state.json directory")
    p_status.add_argument("--archive-dir", default=None, help="Archive root directory to inspect")
    p_status.add_argument("--device-id", default=None, help="Optional device_id filter/pin")
    p_status.add_argument("--src", default=None, help="Optional src filter/pin")

    return parser


def _print_json(obj: Mapping[str, Any]) -> None:
    print(json.dumps(obj, sort_keys=True, indent=2))


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "ship":
            if args.index_db is not None and args.archive_dir is None:
                print("audit_spool_shipper: --index-db requires --archive-dir", file=sys.stderr)
                return 2
            if args.dropbox is not None:
                transport: BatchTransport = LocalArchiveTransport(Path(args.dropbox))
            else:
                assert args.archive_dir is not None
                disallowed_idx_dirs: list[Path] = [Path(args.spool_dir)]
                if args.state_dir is not None:
                    disallowed_idx_dirs.append(Path(args.state_dir))
                receiver = ArchiveReceiver(
                    Path(args.archive_dir),
                    expected_device_id=args.device_id,
                    expected_src=args.src,
                    index_db=Path(args.index_db) if args.index_db is not None else None,
                    index_scope=args.index_scope,
                    disallowed_index_dirs=disallowed_idx_dirs,
                )
                transport = receiver.as_transport()
            shipper = SpoolShipper(
                Path(args.spool_dir),
                transport,
                device_id=args.device_id,
                src=args.src,
                state_dir=Path(args.state_dir) if args.state_dir is not None else None,
                max_batch_entries=args.max_batch_entries,
                max_batch_bytes=args.max_batch_bytes,
                max_batches=args.max_batches,
            )
            result = shipper.ship()
            _print_json(result.to_dict())
            return 0 if result.ok else 1

        if args.command == "receive":
            if args.delete_processed and args.dropbox is None:
                print("audit_spool_shipper: --delete-processed requires --dropbox", file=sys.stderr)
                return 2
            disallowed_recv_dirs: list[Path] = []
            if args.dropbox is not None:
                disallowed_recv_dirs.append(Path(args.dropbox))
            receiver = ArchiveReceiver(
                Path(args.archive_dir),
                expected_device_id=args.device_id,
                expected_src=args.src,
                index_db=Path(args.index_db) if args.index_db is not None else None,
                index_scope=args.index_scope,
                disallowed_index_dirs=disallowed_recv_dirs,
            )
            if args.batch_file is not None:
                res = receiver.receive_batch_file(Path(args.batch_file))
                _print_json(res.to_dict())
                return 0
            assert args.dropbox is not None
            drain = receiver.drain_dropbox(
                Path(args.dropbox), delete_processed=args.delete_processed
            )
            _print_json(drain.to_dict())
            return 0

        if args.command == "status":
            if args.spool_dir is None and args.archive_dir is None:
                print(
                    "audit_spool_shipper: status requires at least one of --spool-dir or --archive-dir",
                    file=sys.stderr,
                )
                return 2
            out: dict[str, Any] = {"ok": True}
            if args.spool_dir is not None:
                noop = CallableBatchTransport(
                    lambda _env: (_ for _ in ()).throw(BatchTransportError("status is read-only"))
                )
                shipper = SpoolShipper(
                    Path(args.spool_dir),
                    noop,
                    device_id=args.device_id,
                    src=args.src,
                    state_dir=Path(args.state_dir) if args.state_dir is not None else None,
                )
                out["spool"] = shipper.status()
            if args.archive_dir is not None:
                out["archive"] = inspect_archive_status(
                    Path(args.archive_dir),
                    device_id=args.device_id,
                    src=args.src,
                )
            _print_json(out)
            return 0

        print(f"audit_spool_shipper: unknown command {args.command!r}", file=sys.stderr)
        return 2
    except (SpoolShipperError, ValueError, OSError) as exc:
        print(f"audit_spool_shipper: ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
