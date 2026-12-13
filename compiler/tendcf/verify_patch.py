"""Phase 1 `U1` non-weakening authoring verifier (`V1`-`V4`).

Decides whether a *candidate* Site Model patch may be handed from authoring to
the release pipeline.  Every gate fails closed and returns one of three
verdicts (`VERIFIED | FAILED | INCONCLUSIVE`); `INCONCLUSIVE` never passes.

  V1  both site trees are staged privately (descriptor-relative, symlink-free
      reads), parse and validate against the *pinned baseline* schemas, and every
      declared fleet host compiles deterministically (twice, byte-identical
      RFC 8785 Goal-File and identical v11 artifact inventory, with fleet-wide
      v11 budgets as in Job A) with positive coverage and no compiler-skipped
      service.
  V2  an independently supplied oracle affirmatively reproduces the target
      defect on `base` (exact key *and* a false expectation) and the candidate
      resolves it while the target entry still exists.
  V3  the keyed finding multiset does not grow anywhere in the fleet, and the
      authoritative diff shows no coverage retreat, entry deletion, interlock
      weakening, privilege-class or service-identity escalation, unrepresentable
      diff or unsupported version bump.
  V4  the base compiles to the exact previously approved Goal-File digest of
      every approved host, the baseline's own `verify_diff_matches_goals`
      accepts the diff, every changed coordinate *and* source file is inside the
      caller's approved scope, and the whole Job A output (Goal-Files, v11
      blobs/trees, policy tar, source identity) plus the Job B handoff digest
      match.  A `VERIFIED` verdict requires both the Job A manifest and the
      Job B handoff commitment; without them the verdict is `INCONCLUSIVE`.

Authority comes from a pinned *baseline snapshot*: its bytes are read once,
checked against the caller's pre-authoring digest, copied into a private
staging directory, and executed from verified bytes (no external bytecode, no
`sys.path` change, no content-blind caches).

Release handoff (issue #205): `verify_patch()` is only a gate when the proposer cannot choose its inputs or
its retry counter.  `run_trusted_verify_patch()` is the trusted caller's entry point: it takes every input from a
`TrustedVerifyPatchCustody`, takes the attempt number from a durable `VerifyAttemptLedger` (never from the caller),
and signs a receipt that `tools/release_pipeline.py` verifies before Job B' / Job B will sign a synthesized or
repaired release.

Output discipline (`L6`): a serialized `VerifyPatchResult` carries only closed
public enums (gate names, error codes, resource kinds), SHA-256 digests and
`opaque:<sha256[:16]>` tokens for every untrusted identifier.  Raw subprocess
output, file bytes, exception messages and host filesystem paths never reach a
diagnostic.
"""

from __future__ import annotations

import contextlib
import copy
import datetime
import enum
import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import sys
import tempfile
import threading
import types
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import rfc8785

from . import plugins as _plugins
from .compile import SUPERVISION_DOMAIN, HostSpec, _compose_foreign_inputs, compile_host
from .lockfile import LockfileError, load_site_lock, open_trusted_dir_fd, read_regular_file_from_dir_fd
from .plugins import PluginError, load_plugin
from .release_job_a import (
    ReleaseJobAError,
    _build_deterministic_policy_tar_bytes,
    _read_regular_file_pinned,
    _validate_confined_relpath,
    load_fleet_manifest,
)
from .sitemodel import Schemas, SiteModel, SiteModelError, validate_site_model
from .user_scope import (
    MAX_RELEASE_V11_TOTAL_BYTES,
    ReleaseV11Budget,
    _resolve_dest_and_owner,
    _select_entry_for_host,
)

__all__ = [
    "ApprovedCoordinate",
    "ApprovedDomainCoverage",
    "ERROR_CODES",
    "FindingKey",
    "GateResult",
    "MAX_RETRIES",
    "OracleRunResult",
    "RECEIPT_KIND",
    "TargetDefectSpec",
    "TrustedVerifyOutcome",
    "TrustedVerifyPatchCustody",
    "TypedDiagnostic",
    "VerifyAttemptLedger",
    "VerifyLedgerClaimMismatch",
    "VerifyLedgerError",
    "Verdict",
    "VerifyPatchResult",
    "oracle_fingerprint",
    "register_oracle",
    "run_trusted_verify_patch",
    "verify_patch",
]

MAX_RETRIES = 2

MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_GOAL_BYTES = 64 * 1024 * 1024
MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024
MAX_TREE_FILES = 20_000
MAX_TREE_BYTES = 512 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
MAX_FINDINGS = 100_000
MAX_FIELD_CHARS = 4096

ERROR_CODES = frozenset(
    {
        "E_BASELINE_SNAPSHOT_INVALID",
        "E_RETRY_BUDGET_EXCEEDED",
        "E_INTERNAL_ERROR",
        "E_V1_PARSE_FAILED",
        "E_V1_SCHEMA_INVALID",
        "E_V1_COMPILE_FAILED",
        "E_V1_EMPTY_COVERAGE",
        "E_V1_NONDETERMINISTIC",
        "E_V2_ORACLE_TIMEOUT",
        "E_V2_ORACLE_EMPTY",
        "E_V2_ORACLE_INVALID",
        "E_V2_BASE_NOT_REPRODUCED",
        "E_V2_DEFECT_UNRESOLVED",
        "E_V2_TARGET_DROPPED",
        "E_V3_FINDING_REGRESSION",
        "E_V3_COVERAGE_RETREAT",
        "E_V3_ENTRY_DELETED",
        "E_V3_INTERLOCK_WEAKENED",
        "E_V3_PRIVILEGE_ESCALATION",
        "E_V3_VERSION_BUMP_UNSUPPORTED",
        "E_V3_CONTEXT_INVALID",
        "E_V4_BASELINE_DIGEST_MISMATCH",
        "E_V4_DIFF_OUT_OF_SCOPE",
        "E_V4_DIFF_MISMATCH",
        "E_V4_JOB_A_MANIFEST_MISMATCH",
        "E_V4_JOB_B_HANDOFF_MISMATCH",
        "E_V4_TREE_DIGEST_FAILED",
    }
)

GATES = ("V1", "V2", "V3", "V4")
_GATE_LABELS = frozenset({"PRE", *GATES})

# Resource kinds that may appear verbatim in serialized output (closed public enum).
PUBLIC_KINDS = frozenset(
    {
        "service",
        "interlock",
        "unit-writer",
        "unit-package",
        "artifact-tree",
        "file",
        "symlink",
        "link-writer",
        "supervisor",
        "advisor-key",
        "agent",
        "policy-tree",
        "trust-policy",
        "source",
    }
)

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_.\[\]/-]{1,128}\Z")
_HEX_TREE_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")

# Coverage strength, strongest first.  Any transition to a lower rank (including
# a domain disappearing, i.e. becoming `undeclared`) is a retreat.
_COVERAGE_RANK = {"comprehensive": 3, "not-yet-migrated": 2, "deliberately-unmanaged": 1, "undeclared": 0}

TRUST_DOMAIN = "device-trust"
INTERLOCK_KIND = "interlock"
_ROOT_IDENTITIES = frozenset({"root", "0"})

_LOAD_LOCK = threading.Lock()
_SHARED_MODULE_NAMES = ("_tendcf_projector_jcs", "_tendcf_v11_contract")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
# O_NONBLOCK: opening a FIFO for reading must not wait for a writer; the descriptor type is
# checked with fstat before any read, so a special file is refused instead of hanging.
_FILE_FLAGS = os.O_RDONLY | _NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)


class Verdict(enum.StrEnum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"


def opaque(value: object) -> str:
    """`L6` token for an untrusted identifier: stable, short, and not reversible by reading it."""
    raw = value if isinstance(value, str) else repr(value)
    return "opaque:" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _opaque_or_none(value: str | None) -> str | None:
    return None if value is None else opaque(value)


@dataclass(frozen=True)
class TypedDiagnostic:
    """One diagnostic.  In-process attributes keep the raw coordinates for callers;
    `to_dict()` never emits them (only closed enums, digests and opaque tokens)."""

    gate: str
    code: str
    host: str | None = None
    domain: str | None = None
    kind: str | None = None
    entry_id: str | None = None
    rule_id: str | None = None
    digest: str | None = None

    def __post_init__(self) -> None:
        if self.gate not in _GATE_LABELS:
            raise ValueError("diagnostic gate outside the closed set")
        if self.code not in ERROR_CODES:
            raise ValueError("diagnostic code outside the closed L6 set")
        for name in ("host", "domain", "kind", "entry_id", "rule_id"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or len(value) > MAX_FIELD_CHARS):
                raise ValueError("diagnostic coordinate must be a bounded string")
        if self.digest is not None and not _SHA256_RE.match(self.digest):
            raise ValueError("diagnostic digest must be sha256:<64 hex>")

    def to_dict(self) -> dict[str, str]:
        out = {"gate": self.gate, "code": self.code}
        for name in ("host", "domain", "entry_id", "rule_id"):
            token = _opaque_or_none(getattr(self, name))
            if token is not None:
                out[name] = token
        if self.kind is not None:
            out["kind"] = self.kind if self.kind in PUBLIC_KINDS else opaque(self.kind)
        if self.digest is not None:
            out["digest"] = self.digest
        return out


@dataclass(frozen=True)
class GateResult:
    gate: str
    verdict: Verdict
    diagnostics: tuple[TypedDiagnostic, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "verdict": self.verdict.value,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


@dataclass(frozen=True)
class FindingKey:
    """Immutable multiset key: one finding of one rule at one coordinate."""

    rule_id: str
    host: str
    domain: str
    kind: str
    entry_id: str
    field: str | None = None


@dataclass(frozen=True)
class TargetDefectSpec:
    """The one defect the patch claims to fix."""

    rule_id: str
    host: str
    domain: str
    kind: str
    entry_id: str
    field: str | None = None

    def key(self) -> FindingKey:
        return FindingKey(self.rule_id, self.host, self.domain, self.kind, self.entry_id, self.field)


@dataclass(frozen=True)
class ApprovedCoordinate:
    """A coordinate the caller authorizes the patch to change; flags widen what may happen there.

    `allow_absent` never excuses the *target* defect entry: dropping it is not a repair."""

    host: str
    domain: str
    kind: str
    entry_id: str
    allow_absent: bool = False
    allow_privileged: bool = False
    allow_interlock_change: bool = False

    def coordinate(self) -> tuple[str, str, str, str]:
        return (self.host, self.domain, self.kind, self.entry_id)


@dataclass(frozen=True)
class ApprovedDomainCoverage:
    """A dedicated grant to change one domain's coverage on one host (entry grants never imply it)."""

    host: str
    domain: str
    allow_privileged: bool = False


@dataclass(frozen=True)
class OracleRunResult:
    """What an independent finding oracle observed on one side (`base` or `candidate`).

    `covered_hosts` must name every declared host the oracle actually evaluated, and
    `expected_satisfied` is the oracle's own independent verdict on the expected result.
    An oracle that evaluated nothing must say so (`covered_hosts` empty or
    `expected_satisfied=None`); that is `INCONCLUSIVE`, never a pass.
    """

    status: str
    findings: tuple[FindingKey, ...] = ()
    expected_satisfied: bool | None = None
    covered_hosts: frozenset[str] = frozenset()


OracleFn = Callable[[str, Mapping[str, dict[str, Any]]], "OracleRunResult | None"]


@dataclass(frozen=True)
class VerifyPatchResult:
    verdict: Verdict
    gates: tuple[GateResult, ...]
    digests: Mapping[str, Any] = field(default_factory=dict)
    attempt: int = 0
    # target_slug -> Ed25519 host key of every compiled candidate host (not serialized; the trusted
    # release handoff signs it so a receipt names each host's identity, not just a digest).
    candidate_host_keys: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for value in self._flat_digests():
            if not isinstance(value, str) or not _SHA256_RE.match(value):
                raise ValueError("digest must be sha256:<64 hex>")

    def _flat_digests(self) -> Iterable[str]:
        for value in self.digests.values():
            if isinstance(value, Mapping):
                yield from value.values()
            else:
                yield value

    @property
    def diagnostics(self) -> tuple[TypedDiagnostic, ...]:
        return tuple(d for g in self.gates for d in g.diagnostics)

    def to_dict(self) -> dict[str, Any]:
        digests: dict[str, Any] = {}
        for name in sorted(self.digests):
            value = self.digests[name]
            if isinstance(value, Mapping):
                digests[name] = {opaque(k): value[k] for k in sorted(value)}
            else:
                digests[name] = value
        return {
            "verdict": self.verdict.value,
            "attempt": self.attempt,
            "gates": [g.to_dict() for g in self.gates],
            "digests": digests,
        }

    def to_json_bytes(self) -> bytes:
        return rfc8785.dumps(self.to_dict())


class _GateStop(Exception):
    """Internal control flow: a gate cannot continue; carries only a typed diagnostic."""

    def __init__(self, verdict: Verdict, diagnostic: TypedDiagnostic) -> None:
        super().__init__(diagnostic.code)
        self.verdict = verdict
        self.diagnostic = diagnostic


class _BaselineSnapshotError(Exception):
    pass


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _stop(gate: str, verdict: Verdict, code: str, **coords: str | None) -> _GateStop:
    return _GateStop(verdict, TypedDiagnostic(gate=gate, code=code, **coords))


# --------------------------------------------------------------------------- filesystem helpers


def _rmtree_force(path: Path) -> None:
    """Remove a staging tree that was made read-only."""
    for dirpath, dirnames, _files in os.walk(path):
        with contextlib.suppress(OSError):
            os.chmod(dirpath, 0o700)
        for d in dirnames:
            with contextlib.suppress(OSError):
                os.chmod(os.path.join(dirpath, d), 0o700)
    shutil.rmtree(path, ignore_errors=True)


def _seal(path: Path) -> None:
    """Make a staged tree read-only (files 0400 plus their execute bits, directories 0500)."""
    for dirpath, _dirnames, files in os.walk(path, topdown=False):
        for name in files:
            p = os.path.join(dirpath, name)
            os.chmod(p, 0o400 | (os.stat(p).st_mode & 0o111))  # read-only; execute bits kept exactly
        os.chmod(dirpath, 0o500)


def _open_root_nofollow(path: Path | str) -> int:
    """Open `path` by walking from `/` with a no-follow directory open per component.

    Returns a descriptor the caller keeps for the whole traversal; a symlink anywhere on the path
    (ancestors included) or a `..` component is refused, so the claimed path policy cannot be
    bypassed between a pathname check and a later reopen.
    """
    raw = os.fspath(path)
    if "\x00" in raw or ".." in raw.split(os.sep):
        raise OSError("path contains a forbidden component")
    parts = [p for p in os.path.abspath(raw).split(os.sep) if p]
    fd = os.open(os.sep, _DIR_FLAGS)
    try:
        for part in parts:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_regular(dir_fd: int, name: str) -> int:
    """Non-blocking, no-follow open of `name` under `dir_fd`; the descriptor must be a regular file."""
    fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_fd_bounded(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        buf = os.read(fd, 1 << 20)
        if not buf:
            return b"".join(chunks)
        total += len(buf)
        if total > max_bytes:
            raise OSError("file too large")
        chunks.append(buf)


def _read_regular_nofollow(root_dir: Path, relpath: str, *, max_bytes: int) -> bytes:
    """Read a regular file strictly under `root_dir` (non-blocking, no-follow, bounded)."""
    parts = _validate_confined_relpath(relpath, label="verify-patch path").split("/")
    try:
        cur = os.open(os.fspath(root_dir), _DIR_FLAGS)
    except OSError as exc:
        raise ReleaseJobAError("cannot open root") from exc
    try:
        for part in parts[:-1]:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=cur)
            os.close(cur)
            cur = nxt
        fd = _open_regular(cur, parts[-1])
        try:
            return _read_fd_bounded(fd, max_bytes)
        finally:
            os.close(fd)
    except OSError as exc:
        raise ReleaseJobAError("cannot read file") from exc
    finally:
        os.close(cur)


def _hash_regular_file_pinned(
    root_dir: Path, relpath: str, *, max_bytes: int, expected_len: int | None = None
) -> tuple[int, str]:
    """Stream-hash a regular, non-symlink file strictly under `root_dir` via descriptor-relative opens.

    With `expected_len` (the manifest length, as Job B does) the opened descriptor must already be
    exactly that size.  At most `limit + 1` bytes are ever read, where `limit` is
    `min(expected_len, max_bytes)` (just `max_bytes` without `expected_len`): the one extra byte is a
    deliberate probe, so a file that grows past `limit` while it is read is refused as soon as that
    byte arrives instead of being consumed to the end.
    """
    parts = relpath.split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ReleaseJobAError("path outside root")
    try:
        cur = os.open(os.fspath(root_dir), _DIR_FLAGS)
    except OSError as exc:
        raise ReleaseJobAError("cannot open root") from exc
    try:
        for part in parts[:-1]:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=cur)
            os.close(cur)
            cur = nxt
        fd = _open_regular(cur, parts[-1])
        try:
            bound = max_bytes if expected_len is None else min(expected_len, max_bytes)
            if expected_len is not None and os.fstat(fd).st_size != expected_len:
                raise ReleaseJobAError("artifact size differs from the manifest")
            h = hashlib.sha256()
            total = 0
            while True:
                buf = os.read(fd, min(1 << 20, bound - total + 1))
                if not buf:
                    break
                total += len(buf)
                if total > bound:
                    raise ReleaseJobAError("artifact too large")
                h.update(buf)
            return total, "sha256:" + h.hexdigest()
        finally:
            os.close(fd)
    except OSError as exc:
        raise ReleaseJobAError("cannot read file") from exc
    finally:
        os.close(cur)


# --------------------------------------------------------------------------- staged source trees

# rel posix path -> (type 'f' | 'd' | 'l', execute flags, sha256 hex for files)
_Records = dict[str, tuple[str, int, str]]


def _exec_flags(mode: int) -> int:
    """Both execute facts a release depends on: bit 0 = git's owner execute bit (`100755` vs `100644`),
    bit 1 = ANY execute bit (Job A's artifact packager emits 0755 for it)."""
    return (1 if mode & stat.S_IXUSR else 0) | (2 if mode & 0o111 else 0)


def _records_digest(records: Mapping[str, tuple[str, int, str]]) -> str:
    """Length-prefixed framing: newline, NUL and any byte are legal in names."""
    h = hashlib.sha256()
    for rel in sorted(records, key=os.fsencode):
        typ, exe, sha = records[rel]
        name = os.fsencode(rel)
        h.update(struct.pack(">Q", len(name)) + name + typ.encode() + bytes([exe]) + bytes.fromhex(sha or "00" * 32))
    return "sha256:" + h.hexdigest()


def _write_all(fd: int, data: bytes) -> None:
    """Write every byte of `data`; a short write is continued, no progress is a refusal."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("no progress writing the staged copy")
        view = view[written:]


def _stage_tree(src: Path, dest: Path) -> _Records:
    """Copy `src` into the private directory `dest` and return its content records.

    Every read is descriptor-relative and `O_NOFOLLOW`; a symlink, special file, or
    oversize tree is refused.  A top-level `.git` is skipped (VCS metadata, not source).
    """
    records: _Records = {}
    counters = {"files": 0, "bytes": 0}

    def walk(dir_fd: int, rel: str, dest_dir: Path) -> None:
        ents: list[os.DirEntry[str]] = []
        with os.scandir(dir_fd) as it:
            for ent in it:
                if not rel and ent.name == ".git":
                    continue
                # Debit the budget when an entry is DISCOVERED, before it is retained: siblings that
                # stay pending while a subdirectory is walked can then never exceed the limit overall.
                counters["files"] += 1
                if counters["files"] > MAX_TREE_FILES:
                    raise _stop("PRE", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")
                ents.append(ent)
        ents.sort(key=lambda e: os.fsencode(e.name))
        for ent in ents:
            relpath = f"{rel}/{ent.name}" if rel else ent.name
            if ent.is_symlink():
                raise _stop("PRE", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")
            if ent.is_dir(follow_symlinks=False):
                child = os.open(ent.name, _DIR_FLAGS, dir_fd=dir_fd)
                try:
                    (dest_dir / ent.name).mkdir(mode=0o700)
                    records[relpath] = ("d", 0, "")
                    walk(child, relpath, dest_dir / ent.name)
                finally:
                    os.close(child)
            elif ent.is_file(follow_symlinks=False):
                fd = os.open(ent.name, _FILE_FLAGS, dir_fd=dir_fd)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise _stop("PRE", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")
                    exe = _exec_flags(st.st_mode)
                    h = hashlib.sha256()
                    out = os.open(dest_dir / ent.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    try:
                        while True:
                            buf = os.read(fd, 1 << 20)
                            if not buf:
                                break
                            counters["bytes"] += len(buf)
                            if counters["bytes"] > MAX_TREE_BYTES:
                                raise _stop("PRE", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")
                            h.update(buf)
                            _write_all(out, buf)
                    finally:
                        os.close(out)
                    if st.st_mode & 0o111:
                        # Keep every execute bit on the staged copy: git hashing reads the owner bit
                        # while the artifact packager (Job A) treats ANY execute bit as 0755 (both are
                        # also recorded, so a mode-only change of either kind is a source change).
                        os.chmod(dest_dir / ent.name, 0o600 | (st.st_mode & 0o111))
                    records[relpath] = ("f", exe, h.hexdigest())
                finally:
                    os.close(fd)
            else:
                raise _stop("PRE", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")

    try:
        root_fd = _open_root_nofollow(src)
    except OSError as exc:
        raise _stop("PRE", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED") from exc
    try:
        walk(root_fd, "", dest)
    except OSError as exc:
        raise _stop("PRE", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED") from exc
    finally:
        os.close(root_fd)
    _seal(dest)
    return records


def _rescan_records(root: Path) -> _Records:
    """Recompute content records of an already staged (sealed) tree."""
    records: _Records = {}
    for dirpath, dirnames, files in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        for d in dirnames:
            rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            records[rel] = ("l", 0, "") if os.path.islink(os.path.join(dirpath, d)) else ("d", 0, "")
        for name in files:
            p = os.path.join(dirpath, name)
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                records[rel] = ("l", 0, "")
                continue
            records[rel] = ("f", _exec_flags(st.st_mode), hashlib.sha256(Path(p).read_bytes()).hexdigest())
    return records


def _git_tree_id(root: Path, hex_len: int) -> str:
    """Git tree object id of a staged source tree (empty directories do not exist in git)."""
    algo = hashlib.sha1 if hex_len == 40 else hashlib.sha256

    def tree(path: Path) -> bytes | None:
        entries: list[tuple[bytes, bytes, bytes]] = []
        for ent in sorted(os.scandir(path), key=lambda e: os.fsencode(e.name)):
            name = os.fsencode(ent.name)
            if ent.is_dir(follow_symlinks=False):
                oid = tree(Path(ent.path))
                if oid is not None:
                    entries.append((name + b"/", b"40000", oid))
            else:
                data = Path(ent.path).read_bytes()
                oid = algo(b"blob %d\0" % len(data) + data).digest()
                mode = b"100755" if os.lstat(ent.path).st_mode & 0o100 else b"100644"
                entries.append((name, mode, oid))
        if not entries:
            return None
        entries.sort(key=lambda e: e[0])
        body = b"".join(mode + b" " + name.rstrip(b"/") + b"\0" + oid for name, mode, oid in entries)
        return algo(b"tree %d\0" % len(body) + body).digest()

    oid = tree(root)
    return (oid if oid is not None else algo(b"tree 0\0").digest()).hex()


# --------------------------------------------------------------------------- baseline snapshot


@dataclass(frozen=True)
class _Baseline:
    root: Path  # private staged copy of the verified snapshot bytes
    sha256: str
    schemas: Schemas
    enforce: types.ModuleType
    v11: types.ModuleType
    projector: types.ModuleType
    policy_tar_len: int
    policy_tar_sha256: str


_REQUIRED_TOOLS = ("approval_enforce.py", "v11_contract.py", "projector.py")
_SNAPSHOT_DIRS = ("schema", "plugins", "policy")
_REQUIRED_API = (
    "compute_authoritative_diff",
    "analyze_diff_classes",
    "verify_diff_matches_goals",
    "canonical_sha256",
    "EnforcementError",
)


@dataclass(frozen=True)
class _SnapshotMembers:
    files: Mapping[str, bytes]
    execs: frozenset[str]  # relative paths of files with an executable bit
    dirs: frozenset[str]  # every directory under the snapshot's content roots, empty ones included


def _read_snapshot_fd(root_fd: int) -> _SnapshotMembers:
    """Read every member exactly once through `root_fd` (no symlinks, bounded size, never blocking).

    The returned bytes are what is verified AND executed; executable bits and directories are
    kept because Job A's deterministic policy tar commits to both.
    """
    files: dict[str, bytes] = {}
    execs: set[str] = set()
    dirs: set[str] = set()
    total = 0

    def read_file(dir_fd: int, name: str, rel: str) -> None:
        nonlocal total
        try:
            fd = _open_regular(dir_fd, name)
        except OSError as exc:
            raise _BaselineSnapshotError("snapshot member unreadable or not a regular file") from exc
        try:
            if os.fstat(fd).st_mode & 0o111:
                execs.add(rel)
            chunks = []
            while True:
                buf = os.read(fd, 1 << 20)
                if not buf:
                    break
                total += len(buf)
                if total > MAX_SNAPSHOT_BYTES:
                    raise _BaselineSnapshotError("snapshot too large")
                chunks.append(buf)
            files[rel] = b"".join(chunks)
        except OSError as exc:
            raise _BaselineSnapshotError("snapshot member unreadable") from exc
        finally:
            os.close(fd)

    def walk(dir_fd: int, rel_dir: str) -> None:
        try:
            with os.scandir(dir_fd) as it:
                names = sorted((e.name for e in it), key=os.fsencode)
        except OSError as exc:
            raise _BaselineSnapshotError("unreadable snapshot directory") from exc
        # Job A's policy tar enumerates every `policy/` member (even an empty `__pycache__/`), so only
        # the Python tool/plugin subtrees may drop interpreter caches.
        in_policy = rel_dir == "policy" or rel_dir.startswith("policy/")
        for name in names:
            if not in_policy and (name == "__pycache__" or name.endswith(".pyc")):
                continue
            rel = f"{rel_dir}/{name}"
            try:
                st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except OSError as exc:
                raise _BaselineSnapshotError("snapshot member unreadable") from exc
            if stat.S_ISLNK(st.st_mode):
                raise _BaselineSnapshotError("symlink in snapshot")
            if stat.S_ISDIR(st.st_mode):
                dirs.add(rel)
                try:
                    child = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
                except OSError as exc:
                    raise _BaselineSnapshotError("snapshot directory unreadable") from exc
                try:
                    walk(child, rel)
                finally:
                    os.close(child)
            elif stat.S_ISREG(st.st_mode):
                read_file(dir_fd, name, rel)
            else:
                raise _BaselineSnapshotError("special file in snapshot")

    def open_child(parent_fd: int, name: str) -> int:
        try:
            return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            raise _BaselineSnapshotError("snapshot directory missing") from exc

    tools_fd = open_child(root_fd, "tools")
    try:
        for name in _REQUIRED_TOOLS:
            read_file(tools_fd, name, f"tools/{name}")
    finally:
        os.close(tools_fd)
    for top in _SNAPSHOT_DIRS:
        top_fd = open_child(root_fd, top)
        try:
            dirs.add(top)
            walk(top_fd, top)
        finally:
            os.close(top_fd)
    return _SnapshotMembers(files, frozenset(execs), frozenset(dirs))


def _members_digest(members: _SnapshotMembers) -> str:
    """Length-framed digest over file bytes, executable bits and directories."""
    h = hashlib.sha256()
    for rel in sorted(members.files, key=os.fsencode):
        name = rel.encode("utf-8")
        h.update(b"F" + struct.pack(">Q", len(name)) + name)
        h.update(hashlib.sha256(members.files[rel]).digest() + (b"\x01" if rel in members.execs else b"\x00"))
    for rel in sorted(members.dirs, key=os.fsencode):
        name = rel.encode("utf-8")
        h.update(b"D" + struct.pack(">Q", len(name)) + name)
    return "sha256:" + h.hexdigest()


def _snapshot_digest(root: Path) -> str:
    """The commitment a caller pins before authoring starts."""
    try:
        root_fd = _open_root_nofollow(root)
    except OSError as exc:
        raise _BaselineSnapshotError("snapshot path refused") from exc
    try:
        return _members_digest(_read_snapshot_fd(root_fd))
    finally:
        os.close(root_fd)


def _inside(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _exec_verified_module(name: str, path: Path, source: bytes) -> types.ModuleType:
    """Execute checked source bytes directly (never an external `.pyc`)."""
    module = types.ModuleType(name)
    module.__file__ = os.fspath(path)
    sys.modules[name] = module
    try:
        exec(compile(source, os.fspath(path), "exec", dont_inherit=True), module.__dict__)  # noqa: S102 - verified bytes
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _purge_plugin_caches(stage_root: Path) -> None:
    prefix = os.fspath(stage_root)
    for key in list(_plugins._LOADED_MODULES):
        if key[2].startswith(prefix):
            mod = _plugins._LOADED_MODULES.pop(key)
            sys.modules.pop(getattr(mod, "__name__", ""), None)


@contextlib.contextmanager
def _baseline_session(
    snapshot: Path, site_dirs: Iterable[Path], expected_sha256: str | None
) -> Iterator[_Baseline]:
    """Verify the snapshot against the pinned commitment, stage and load it; always clean up."""
    if expected_sha256 is None or not _SHA256_RE.match(expected_sha256):
        raise _BaselineSnapshotError("snapshot commitment missing or malformed")
    try:
        root_fd = _open_root_nofollow(snapshot)
    except OSError as exc:
        raise _BaselineSnapshotError("snapshot path refused") from exc
    try:
        members = _read_snapshot_fd(root_fd)
    finally:
        os.close(root_fd)
    root = Path(os.path.abspath(snapshot))  # symlink-free by construction (no-follow walk above)
    for site in site_dirs:
        site_abs = Path(os.path.abspath(site))
        if _inside(site_abs, root) or _inside(root, site_abs):
            raise _BaselineSnapshotError("site tree overlaps baseline snapshot")
    digest = _members_digest(members)
    if digest != expected_sha256:
        raise _BaselineSnapshotError("snapshot digest differs from the pinned commitment")

    stage = Path(tempfile.mkdtemp(prefix=f"tendcf-vp-baseline-{digest[7:19]}-"))
    unique = f"_tendcf_verify_patch_baseline_{digest[7:23]}_{os.urandom(4).hex()}"
    try:
        for rel in sorted(members.dirs):
            (stage / rel).mkdir(parents=True, exist_ok=True)
        (stage / "tools").mkdir(exist_ok=True)
        for rel, data in members.files.items():
            dest = stage / rel
            dest.write_bytes(data)
            if rel in members.execs:
                dest.chmod(0o700)
        _seal(stage)
        with _LOAD_LOCK:
            # Process-wide import state is saved AND restored inside this one critical section,
            # so overlapping sessions can never capture each other's temporary value.
            saved_flag = sys.dont_write_bytecode
            saved = {n: sys.modules.pop(n, None) for n in _SHARED_MODULE_NAMES}
            sys.dont_write_bytecode = True
            try:
                try:
                    enforce = _exec_verified_module(
                        unique, stage / "tools" / "approval_enforce.py", members.files["tools/approval_enforce.py"]
                    )
                    v11 = enforce._get_v11_contract()
                    projector = enforce._PROJECTOR
                    tools_dir = (stage / "tools").resolve()
                    for mod in (enforce, v11, projector):
                        if not _inside(Path(mod.__file__).resolve(), tools_dir):
                            raise _BaselineSnapshotError("module loaded from outside the staged snapshot")
                    for needed in _REQUIRED_API:
                        if not hasattr(enforce, needed):
                            raise _BaselineSnapshotError("snapshot tool lacks required API")
                    if (stage / "tools" / "__pycache__").exists():
                        raise _BaselineSnapshotError("bytecode produced while loading snapshot")
                except _BaselineSnapshotError:
                    raise
                except Exception as exc:  # noqa: BLE001 - snapshot code may raise anything; never leak it
                    raise _BaselineSnapshotError("snapshot tools failed to load") from exc
            finally:
                sys.dont_write_bytecode = saved_flag
                for name, prior in saved.items():
                    sys.modules.pop(name, None)
                    if prior is not None:
                        sys.modules[name] = prior
        try:
            schemas = Schemas(stage / "schema")
            tar_bytes = _build_deterministic_policy_tar_bytes(stage / "policy")
        except (SiteModelError, ReleaseJobAError) as exc:
            raise _BaselineSnapshotError("snapshot schemas or policy invalid") from exc
        yield _Baseline(
            root=stage,
            sha256=digest,
            schemas=schemas,
            enforce=enforce,
            v11=v11,
            projector=projector,
            policy_tar_len=len(tar_bytes),
            policy_tar_sha256=_sha(tar_bytes),
        )
    finally:
        sys.modules.pop(unique, None)
        _purge_plugin_caches(stage)
        _rmtree_force(stage)


# --------------------------------------------------------------------------- V1: compile


@dataclass(frozen=True)
class _CompiledHost:
    name: str
    slug: str
    key: str
    platform: str
    supervisor: str
    goal: dict[str, Any]
    canonical: bytes
    sha256: str
    inventory: Mapping[str, tuple[int, str]] = field(default_factory=dict)  # v11 blob/tree artifacts
    expected_resources: frozenset[tuple[str, str, str, str]] = frozenset()  # (domain, kind, entry_id, state)
    skipped_services: frozenset[str] = frozenset()


@dataclass(frozen=True)
class _CompiledSite:
    hosts: dict[str, _CompiledHost]
    lock_sha256: str | None


_Expected = tuple[str, str, str, str]  # (domain, kind, entry_id, state)


def _expected_user_scope(
    model: SiteModel, host_name: str, host_platform: str, host_users: Mapping[str, Any]
) -> set[_Expected]:
    """Artifact trees, files, symlinks (incl. explicit `absent` tombstones) and link-writers the compiler must render."""
    doc = model.user_scope
    data = doc.data if doc is not None and isinstance(doc.data, dict) else {}
    roles = model.roles.data.get("roles", {}) or {}
    expected: set[_Expected] = set()
    for key, kind in (
        ("artifact_trees", "artifact-tree"),
        ("files", "file"),
        ("symlinks", "symlink"),
        ("link_writers", "link-writer"),
    ):
        for rec in data.get(key) or []:
            if not isinstance(rec, dict):
                continue
            try:
                ok, _ = _select_entry_for_host(  # the compiler's own selection rule, not a copy of it
                    rec,
                    kind_label=kind.replace("-", "_"),
                    item_label="<entry>",
                    where="",
                    host_name=host_name,
                    host_platform=host_platform,
                    roles=roles,
                    roles_path=model.roles.path,
                    diagnostics=[],
                    errors=[],
                )
                state = rec.get("state") if kind in ("file", "symlink") else "present"
                if kind == "artifact-tree":  # keyed by its declared name, no destination to resolve
                    name = rec.get("name")
                    domain = rec.get("domain")
                    if ok and isinstance(name, str) and name and isinstance(domain, str):
                        expected.add((domain, kind, name, "present"))
                    continue
                dest, _owner, _group, derr = _resolve_dest_and_owner(
                    rec,
                    kind_label=kind,
                    where="",
                    host_name=host_name,
                    host_users=host_users,
                    need_owner_group=False,
                    is_link_writer=kind == "link-writer",
                )
            except (KeyError, TypeError, AttributeError, ValueError):
                continue  # malformed records are the compiler's and the schema's refusal, not ours
            domain = rec.get("domain")
            if ok and derr is None and dest is not None and isinstance(domain, str) and state in ("present", "absent"):
                expected.add((domain, kind, dest, state))
    return expected


def _expected_resources(
    model: SiteModel, host_name: str, host_platform: str, host_users: Mapping[str, Any]
) -> tuple[frozenset[_Expected], list[str]]:
    """(expected rendered resources, bound-but-skipped service names) for one host.

    Derived from the Site Model alone, so a compiler that silently skips a bound declaration is visible.
    Covers launchd services (entry id = `launchd.label`), the interlocks of their bundles, the site's
    unit-writers, and the host's user-scope artifact trees, files, symlinks and link-writers with their expected state.
    """
    roles = model.roles.data.get("roles", {}) or {}
    bundles = model.services.data.get("bundles", {}) or {}
    expected: set[_Expected] = set()
    skipped: list[str] = []
    used_bundles: set[str] = set()
    for record in model.services.data.get("services", []) or []:
        if not isinstance(record, dict):
            continue
        name = str(record.get("name", "<unnamed>"))
        raw_hosts = record.get("hosts")
        bound = isinstance(raw_hosts, list) and host_name in raw_hosts
        role = record.get("role")
        if isinstance(role, str) and isinstance(roles.get(role), dict) and roles[role].get("main") == host_name:
            bound = True
        if not bound:
            continue
        if record.get("managed_by") != "cfengine":
            skipped.append(name)
            continue
        launchd = record.get("launchd")
        label = launchd.get("label") if isinstance(launchd, dict) else None
        if isinstance(label, str) and label:
            expected.add((SUPERVISION_DOMAIN, "service", label, "present"))
        else:
            expected.add((SUPERVISION_DOMAIN, "service", f"<unlabelled:{name}>", "present"))  # fail closed
        if isinstance(record.get("bundle"), str):
            used_bundles.add(record["bundle"])
    if expected:  # a host with services also renders its bundles' interlocks and the site's unit-writers
        for bundle_id in sorted(used_bundles):
            bdef = bundles.get(bundle_id)
            for il in (bdef.get("interlocks") if isinstance(bdef, dict) else None) or []:
                if isinstance(il, dict) and isinstance(il.get("id"), str):
                    expected.add((SUPERVISION_DOMAIN, "interlock", il["id"], "present"))
        for w in model.launchd_writers.data.get("writers", []) or []:
            key = w.get("prefix", w.get("label")) if isinstance(w, dict) else None
            if isinstance(key, str) and key:
                expected.add((SUPERVISION_DOMAIN, "unit-writer", key, "present"))
    expected |= _expected_user_scope(model, host_name, host_platform, host_users)
    return frozenset(expected), skipped


def _compile_site(
    site_dir: Path,
    baseline: _Baseline,
    *,
    fleet_relpath: str,
    site_lock_relpath: str,
    records: Mapping[str, tuple[str, int, str]],
    input_cache: Path | None,
    max_v11_total_bytes: int,
) -> _CompiledSite:
    """Parse, validate and compile every declared host in two fleet-wide passes (as Job A does)."""
    schemas = baseline.schemas
    try:  # the configurable fleet/lock paths must stay inside the staged tree
        fleet_rel = _validate_confined_relpath(fleet_relpath, label="fleet manifest path")
        lock_rel = _validate_confined_relpath(site_lock_relpath, label="site.lock path")
    except ReleaseJobAError as exc:
        raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED") from exc
    site_fd: int | None = None
    try:
        try:
            site_fd, site_resolved = open_trusted_dir_fd(site_dir, label="verify-patch site_dir", nofollow=True)
            yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=baseline.root)
            entries = os.listdir(site_fd)
            us_doc = None
            if "user-scope.yml" in entries:
                us_path = site_resolved / "user-scope.yml"
                us_raw = read_regular_file_from_dir_fd(
                    site_fd, "user-scope.yml", display_path=us_path, label="Site Model user-scope.yml", max_bytes=None
                )
                us_doc = yaml_plugin.load_document_bytes(us_path, us_raw)
            elif any(e.lower() == "user-scope.yml" for e in entries):
                raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED")
            model = SiteModel(
                services=yaml_plugin.load_document(site_resolved / "services.yml"),
                roles=yaml_plugin.load_document(site_resolved / "roles.yml"),
                launchd_writers=yaml_plugin.load_document(site_resolved / "launchd-writers.yml"),
                user_scope=us_doc,
                user_scope_root=site_resolved,
                user_scope_dir_fd=site_fd,
            )
            fleet = load_fleet_manifest(site_resolved / fleet_rel)
            lock_sha: str | None = None
            site_lock = None
            lock_record = records.get(lock_rel)
            if lock_record is None and any(r.lower() == lock_rel.lower() for r in records):
                raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED")  # `SITE.LOCK` is not "no lock"
            if lock_record is not None:
                if lock_record[0] != "f":
                    raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED")
                lock_sha = "sha256:" + lock_record[2]  # the staging hash, not a second live read
                site_lock = load_site_lock(site_resolved / lock_rel, schemas=schemas)
        except _GateStop:
            raise
        except (PluginError, SiteModelError, LockfileError, ReleaseJobAError, OSError, ValueError) as exc:
            raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED") from exc
        if validate_site_model(model, schemas):
            raise _stop("V1", Verdict.FAILED, "E_V1_SCHEMA_INVALID")

        specs: dict[str, HostSpec] = {}
        for entry in fleet:
            try:
                trust_doc = json.loads(
                    _read_regular_file_pinned(
                        site_resolved, entry.device_trust_relpath, max_bytes=1024 * 1024, label="device_trust"
                    ).decode("utf-8")
                )
            except (ReleaseJobAError, ValueError) as exc:
                raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED", host=entry.host) from exc
            specs[entry.host] = HostSpec(
                name=entry.host,
                platform=entry.platform,
                supervisor=entry.supervisor,
                key=entry.host_key,
                device_trust=trust_doc,
                users=entry.users,
            )

        passes: list[dict[str, Any]] = []
        for _ in range(2):  # two independent compiles, each with ONE fleet-wide v11 budget (as Job A)
            budget = ReleaseV11Budget(max_v11_total_bytes)
            results: dict[str, Any] = {}
            for entry in fleet:
                try:
                    result = compile_host(
                        model,
                        specs[entry.host],
                        schemas,
                        overrides=None,
                        tendcf_root=baseline.root,
                        site_lock=site_lock,
                        input_cache=input_cache,
                        nofollow_input_cache=True,
                        v11_budget=budget,
                    )
                    result.assert_releasable()
                except Exception as exc:  # noqa: BLE001 - any compiler failure is one typed code, never its text
                    raise _stop("V1", Verdict.FAILED, "E_V1_COMPILE_FAILED", host=entry.host) from exc
                results[entry.host] = result
            passes.append(results)

        out: dict[str, _CompiledHost] = {}
        for entry in fleet:
            first, second = passes[0][entry.host], passes[1][entry.host]
            if first.canonical != second.canonical or first.blobs != second.blobs or first.trees != second.trees:
                raise _stop("V1", Verdict.FAILED, "E_V1_NONDETERMINISTIC", host=entry.host)
            goal = json.loads(first.canonical.decode("utf-8"))
            if rfc8785.dumps(goal) != first.canonical or len(first.canonical) > MAX_GOAL_BYTES:
                raise _stop("V1", Verdict.FAILED, "E_V1_NONDETERMINISTIC", host=entry.host)
            try:  # the SAME composed (private + pinned foreign) declarations the compiler selected from
                with contextlib.ExitStack() as fd_stack:
                    effective = _compose_foreign_inputs(
                        model,
                        specs[entry.host],
                        (),
                        site_lock,
                        schemas,
                        tendcf_root=baseline.root,
                        input_cache=input_cache,
                        nofollow_input_cache=True,
                        close_stack=fd_stack,
                    )[0]
                    expected_resources, skipped = _expected_resources(
                        effective, entry.host, entry.platform, specs[entry.host].users
                    )
            except Exception as exc:  # noqa: BLE001 - typed refusal, never the exception text
                raise _stop("V1", Verdict.FAILED, "E_V1_COMPILE_FAILED", host=entry.host) from exc
            inventory = {
                rel: (len(data), _sha(data)) for rel, data in sorted((*first.blobs.items(), *first.trees.items()))
            }
            out[entry.host] = _CompiledHost(
                name=entry.host,
                slug=entry.target_slug,
                key=entry.host_key,
                platform=entry.platform,
                supervisor=entry.supervisor,
                goal=goal,
                canonical=first.canonical,
                sha256=_sha(first.canonical),
                inventory=inventory,
                expected_resources=expected_resources,
                skipped_services=frozenset(skipped),
            )
        return _CompiledSite(hosts=out, lock_sha256=lock_sha)
    finally:
        if site_fd is not None:
            os.close(site_fd)


def _positive_coverage(compiled: Mapping[str, _CompiledHost]) -> list[TypedDiagnostic]:
    """Each host needs managed entries outside `device-trust`, and every expected resource identity must render."""
    bad: list[TypedDiagnostic] = []
    for name, ch in sorted(compiled.items()):
        domains = ch.goal.get("domains")
        managed = 0
        if isinstance(domains, dict):
            for dname, dom in domains.items():
                if dname == TRUST_DOMAIN or not isinstance(dom, dict):
                    continue
                if dom.get("coverage") == "undeclared":
                    continue
                for bucket in (dom.get("entries") or {}).values():
                    managed += len(bucket) if isinstance(bucket, dict) else 0
        if managed == 0:
            bad.append(TypedDiagnostic(gate="V1", code="E_V1_EMPTY_COVERAGE", host=name))
        for dom, kind, eid, want in sorted(ch.expected_resources):
            entry = _entry(ch.goal, dom, kind, eid)
            if not isinstance(entry, Mapping) or entry.get("state") != want:
                bad.append(
                    TypedDiagnostic(gate="V1", code="E_V1_EMPTY_COVERAGE", host=name, domain=dom, kind=kind, entry_id=eid)
                )
    return bad


def _skipped_service_gaps(
    base: Mapping[str, _CompiledHost], cand: Mapping[str, _CompiledHost]
) -> list[TypedDiagnostic]:
    """Services bound to a host that the compiler skipped (e.g. not `cfengine`-managed) and the base did not."""
    gaps: list[TypedDiagnostic] = []
    for name, ch in sorted(cand.items()):
        before = base[name].skipped_services if name in base else frozenset()
        for svc in sorted(ch.skipped_services - before):
            gaps.append(TypedDiagnostic(gate="V1", code="E_V1_EMPTY_COVERAGE", host=name, kind="service", entry_id=svc))
    return gaps


# --------------------------------------------------------------------------- V2: oracle


def _entry(goal: Mapping[str, Any], domain: str, kind: str, entry_id: str) -> Any:
    try:
        return goal["domains"][domain]["entries"][kind][entry_id]
    except (KeyError, TypeError):
        return None


def _valid_key(key: object, hosts: set[str]) -> bool:
    if not isinstance(key, FindingKey):
        return False
    if not isinstance(key.rule_id, str) or not _RULE_ID_RE.match(key.rule_id):
        return False
    if key.host not in hosts:
        return False
    for part in (key.domain, key.kind, key.entry_id):
        if not isinstance(part, str) or not part or len(part) > 1024 or "\x00" in part:
            return False
    return key.field is None or (isinstance(key.field, str) and bool(_FIELD_RE.match(key.field)))


def _run_oracle(oracle: OracleFn, side: str, compiled: Mapping[str, _CompiledHost]) -> OracleRunResult:
    """Run the oracle and classify its answer; anything but a well-formed `ok` stops V2."""
    goals = {name: copy.deepcopy(ch.goal) for name, ch in compiled.items()}
    try:
        res = oracle(side, goals)
    except TimeoutError as exc:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_TIMEOUT") from exc
    except Exception as exc:  # noqa: BLE001 - oracle text never reaches a diagnostic
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID") from exc
    if res is None:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_EMPTY")
    if not isinstance(res, OracleRunResult):
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if res.status == "timeout":
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_TIMEOUT")
    if res.status != "ok":
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if (
        not isinstance(res.expected_satisfied, bool)
        or not isinstance(res.covered_hosts, (set, frozenset))
        or not res.covered_hosts
    ):
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_EMPTY")
    hosts = set(compiled)
    if set(res.covered_hosts) != hosts:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if not isinstance(res.findings, (tuple, list)) or len(res.findings) > MAX_FINDINGS:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if not all(_valid_key(k, hosts) for k in res.findings):
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    # Our own immutable copy: an oracle that reuses and mutates one list or set between its `base`
    # and `candidate` calls must not be able to rewrite the result we already hold.
    return replace(res, findings=tuple(res.findings), covered_hosts=frozenset(res.covered_hosts))


def _key_diag(gate: str, code: str, key: FindingKey) -> TypedDiagnostic:
    return TypedDiagnostic(
        gate=gate, code=code, host=key.host, domain=key.domain, kind=key.kind, entry_id=key.entry_id, rule_id=key.rule_id
    )


# --------------------------------------------------------------------------- diff stage


@dataclass(frozen=True)
class _HostDiff:
    host: str
    diff: dict[str, Any] | None  # None: identical goal files (or an error)
    error: bool = False


def _compute_diffs(
    baseline: _Baseline, base: Mapping[str, _CompiledHost], cand: Mapping[str, _CompiledHost]
) -> dict[str, _HostDiff]:
    """Authoritative diffs.  Only byte-identical Goal-Files mean "no diff"; any refusal on
    unequal Goal-Files (including `empty_diff`: unequal hashes with no representable hunk) is an error."""
    enforce = baseline.enforce
    out: dict[str, _HostDiff] = {}
    for name in sorted(set(base) & set(cand)):
        b, c = base[name], cand[name]
        if b.sha256 == c.sha256:
            out[name] = _HostDiff(name, None)
            continue
        try:
            diff = enforce.compute_authoritative_diff(copy.deepcopy(b.goal), copy.deepcopy(c.goal), c.goal["host"])
        except Exception:  # noqa: BLE001 - baseline tool refusal or failure: typed, not narrated
            out[name] = _HostDiff(name, None, error=True)
            continue
        out[name] = _HostDiff(name, diff)
    return out


def _is_removal(hunk: Mapping[str, Any]) -> bool:
    old, new = hunk.get("old"), hunk.get("new")
    if old is None:
        return False
    if new is None:
        return True
    return (
        isinstance(new, Mapping)
        and new.get("state") == "absent"
        and not (isinstance(old, Mapping) and old.get("state") == "absent")
    )


def _hunks(diff: Mapping[str, Any]) -> Iterable[tuple[str, str, str, dict[str, Any]]]:
    for dom, kinds in sorted((diff.get("hunks") or {}).items()):
        for kind, ids in sorted(kinds.items()):
            for eid, hunk in sorted(ids.items()):
                yield dom, kind, eid, hunk


def _approved_index(approved: Iterable[ApprovedCoordinate]) -> dict[tuple[str, str, str, str], ApprovedCoordinate]:
    index: dict[tuple[str, str, str, str], ApprovedCoordinate] = {}
    for a in approved:
        prior = index.get(a.coordinate())
        index[a.coordinate()] = (
            a
            if prior is None
            else ApprovedCoordinate(
                *a.coordinate(),
                allow_absent=a.allow_absent or prior.allow_absent,
                allow_privileged=a.allow_privileged or prior.allow_privileged,
                allow_interlock_change=a.allow_interlock_change or prior.allow_interlock_change,
            )
        )
    return index


def _coverage_index(grants: Iterable[ApprovedDomainCoverage]) -> dict[tuple[str, str], ApprovedDomainCoverage]:
    index: dict[tuple[str, str], ApprovedDomainCoverage] = {}
    for g in grants:
        prior = index.get((g.host, g.domain))
        index[(g.host, g.domain)] = ApprovedDomainCoverage(
            g.host, g.domain, allow_privileged=g.allow_privileged or (prior is not None and prior.allow_privileged)
        )
    return index


def _interlock_bundles(goal: Mapping[str, Any]) -> set[Any]:
    """Bundles guarded by at least one present interlock in `goal`."""
    bundles: set[Any] = set()
    for dom in (goal.get("domains") or {}).values():
        for entry in ((dom or {}).get("entries") or {}).get(INTERLOCK_KIND, {}).values():
            if isinstance(entry, Mapping) and entry.get("state") == "present":
                bundles.add(entry.get("bundle"))
    return bundles


def _single_hunk_diff(diff: Mapping[str, Any], dom: str, kind: str, eid: str, hunk: Any) -> dict[str, Any]:
    sub = {k: v for k, v in diff.items() if k not in ("hunks", "coverage_changes")}
    sub["hunks"] = {dom: {kind: {eid: copy.deepcopy(hunk)}}}
    return sub


def _service_identity(entry: Any) -> tuple[Any, Any, bool] | None:
    """(run_as, launchd domain, is_root) of a present service entry, else None."""
    if not isinstance(entry, Mapping) or entry.get("state") == "absent":
        return None
    run_as = entry.get("run_as")
    unit = entry.get("unit") if isinstance(entry.get("unit"), Mapping) else {}
    launchd = unit.get("launchd") if isinstance(unit.get("launchd"), Mapping) else {}
    return run_as, launchd.get("domain"), str(run_as).lower() in _ROOT_IDENTITIES


def _service_privilege_change(old: Any, new: Any) -> bool:
    """True when a service starts running as root, or its execution identity / launchd domain changes."""
    new_id = _service_identity(new)
    if new_id is None:
        return False
    old_id = _service_identity(old)
    if old_id is None:
        return new_id[2]  # a brand-new service that runs as root
    return (new_id[2] and not old_id[2]) or (old_id[0], old_id[1]) != (new_id[0], new_id[1])


def _conservative_pw_dir_resolver(_owner: str) -> str | None:
    """Gate 5's fallback when no authenticated host facts exist: no home resolves, so home-path
    changes classify `privileged`.  Never the verifier host's own password database."""
    return None


@dataclass(frozen=True)
class _Gate5Context:
    """Per-host `(pw_dir_resolver, extra_state_dirs)`, resolved the way Gate 5 does (per target)."""

    resolvers: Mapping[str, Callable[[str], str | None]]
    fleet_resolver: Callable[[str], str | None] | None
    state_dirs: Mapping[str, tuple[str, ...]]
    fleet_state_dirs: tuple[str, ...]

    @classmethod
    def build(
        cls,
        pw_dir_resolver: Callable[[str], str | None] | None,
        pw_dir_resolvers: Mapping[str, Callable[[str], str | None]] | None,
        extra_state_dirs: Mapping[str, Collection[str]] | Collection[str] | None,
        valid_path: Callable[[Any], bool] | None = None,
    ) -> _Gate5Context:
        """`valid_path` is the baseline's own `is_valid_non_root_abs_path`, as Gate 5 uses; any supplied
        state dir that is not a list/tuple/set member passing it is a typed refusal (fail closed)."""

        def refuse() -> _GateStop:
            return _stop("V3", Verdict.FAILED, "E_V3_CONTEXT_INVALID")

        def clean(dirs: Any) -> tuple[str, ...]:
            # Only the top-level argument may be omitted (None); a supplied host must carry a collection.
            if not isinstance(dirs, (list, tuple, set, frozenset)):
                raise refuse()
            for d in dirs:
                if not isinstance(d, str) or valid_path is None or not valid_path(d):
                    raise refuse()
            return tuple(dict.fromkeys(sorted(dirs)))

        if pw_dir_resolver is not None and not callable(pw_dir_resolver):
            raise refuse()
        resolvers: dict[str, Callable[[str], str | None]] = {}
        if pw_dir_resolvers is not None:
            if not isinstance(pw_dir_resolvers, Mapping):
                raise refuse()
            for host, fn in pw_dir_resolvers.items():
                if not isinstance(host, str) or not callable(fn):
                    raise refuse()
                resolvers[host] = fn
        per_host: dict[str, tuple[str, ...]] = {}
        fleet: tuple[str, ...] = ()
        if isinstance(extra_state_dirs, Mapping):
            for host, dirs in extra_state_dirs.items():
                if not isinstance(host, str):
                    raise refuse()
                per_host[host] = clean(dirs)
        elif extra_state_dirs is not None:
            fleet = clean(extra_state_dirs)
        return cls(resolvers, pw_dir_resolver, per_host, fleet)

    def resolver_for(self, host: str) -> Callable[[str], str | None]:
        found = self.resolvers.get(host)
        if callable(found):
            return found
        return self.fleet_resolver if callable(self.fleet_resolver) else _conservative_pw_dir_resolver

    def state_dirs_for(self, host: str) -> tuple[str, ...]:
        return self.state_dirs.get(host, ()) + self.fleet_state_dirs


def _structural_checks(
    baseline: _Baseline,
    base: Mapping[str, _CompiledHost],
    cand: Mapping[str, _CompiledHost],
    diffs: Mapping[str, _HostDiff],
    approved: Mapping[tuple[str, str, str, str], ApprovedCoordinate],
    coverage_grants: Mapping[tuple[str, str], ApprovedDomainCoverage],
    gate5: _Gate5Context,
) -> tuple[list[TypedDiagnostic], list[TypedDiagnostic]]:
    """V3 structural non-weakening: returns (failures, inconclusives)."""
    enforce = baseline.enforce
    failures: list[TypedDiagnostic] = []
    inconclusive: list[TypedDiagnostic] = []
    for name, hd in sorted(diffs.items()):
        if hd.error:
            inconclusive.append(TypedDiagnostic(gate="V3", code="E_V4_DIFF_MISMATCH", host=name))
            continue
        diff = hd.diff
        if diff is None:
            continue
        pw_dir_resolver = gate5.resolver_for(name)
        extra_state_dirs = gate5.state_dirs_for(name)
        if "version_bump" in diff:
            inconclusive.append(TypedDiagnostic(gate="V3", code="E_V3_VERSION_BUMP_UNSUPPORTED", host=name))
            continue

        base_goal, cand_goal = base[name].goal, cand[name].goal
        bundles_with_interlocks = _interlock_bundles(base_goal)

        for dom, change in sorted((diff.get("coverage_changes") or {}).items()):
            old_rank = _COVERAGE_RANK.get(change["old"], -1)
            new_rank = _COVERAGE_RANK.get(change["new"], -1)
            if new_rank < old_rank:
                failures.append(TypedDiagnostic(gate="V3", code="E_V3_COVERAGE_RETREAT", host=name, domain=dom))
                continue
            try:
                sub = {k: v for k, v in diff.items() if k not in ("hunks", "coverage_changes")}
                sub["coverage_changes"] = {dom: dict(change)}
                cls, _ = enforce.analyze_diff_classes(
                    sub,
                    baseline_goal=base_goal,
                    proposed_goal=cand_goal,
                    pw_dir_resolver=pw_dir_resolver,
                    extra_state_dirs=extra_state_dirs,
                )
            except Exception:  # noqa: BLE001
                inconclusive.append(TypedDiagnostic(gate="V3", code="E_V4_DIFF_MISMATCH", host=name, domain=dom))
                continue
            grant = coverage_grants.get((name, dom))
            if cls == "privileged" and (grant is None or not grant.allow_privileged):
                failures.append(TypedDiagnostic(gate="V3", code="E_V3_PRIVILEGE_ESCALATION", host=name, domain=dom))

        for dom, kind, eid, hunk in _hunks(diff):
            grant = approved.get((name, dom, kind, eid))
            removal = _is_removal(hunk)
            old, new = hunk.get("old"), hunk.get("new")
            if kind == INTERLOCK_KIND and (removal or (old is not None and new is not None)):
                if grant is None or not grant.allow_interlock_change or (removal and not grant.allow_absent):
                    failures.append(
                        TypedDiagnostic(gate="V3", code="E_V3_INTERLOCK_WEAKENED", host=name, domain=dom, kind=kind, entry_id=eid)
                    )
            elif removal and (grant is None or not grant.allow_absent):
                failures.append(
                    TypedDiagnostic(gate="V3", code="E_V3_ENTRY_DELETED", host=name, domain=dom, kind=kind, entry_id=eid)
                )
            if (
                kind == "service"
                and isinstance(old, Mapping)
                and isinstance(new, Mapping)
                and old.get("bundle") in bundles_with_interlocks
                and old.get("bundle") != new.get("bundle")
                and (grant is None or not grant.allow_interlock_change)
            ):
                failures.append(
                    TypedDiagnostic(gate="V3", code="E_V3_INTERLOCK_WEAKENED", host=name, domain=dom, kind=kind, entry_id=eid)
                )
            privileged = dom == TRUST_DOMAIN or (kind == "service" and _service_privilege_change(old, new))
            try:
                cls, _ = enforce.analyze_diff_classes(
                    _single_hunk_diff(diff, dom, kind, eid, hunk),
                    baseline_goal=base_goal,
                    proposed_goal=cand_goal,
                    pw_dir_resolver=pw_dir_resolver,
                    extra_state_dirs=extra_state_dirs,
                )
            except Exception:  # noqa: BLE001
                inconclusive.append(
                    TypedDiagnostic(gate="V3", code="E_V4_DIFF_MISMATCH", host=name, domain=dom, kind=kind, entry_id=eid)
                )
                continue
            if (cls == "privileged" or privileged) and (grant is None or not grant.allow_privileged):
                failures.append(
                    TypedDiagnostic(gate="V3", code="E_V3_PRIVILEGE_ESCALATION", host=name, domain=dom, kind=kind, entry_id=eid)
                )
    return failures, inconclusive


# --------------------------------------------------------------------------- V4 helpers


def _disk_targets(out_dir: Path) -> set[str]:
    """Confined inventory of `targets/` (mirrors Job B): regular files, plus `blobs/` and `trees/` only."""
    found: set[str] = set()
    try:
        root_fd = os.open(os.fspath(out_dir), _DIR_FLAGS)
    except OSError as exc:
        raise ReleaseJobAError("cannot open Job A output") from exc
    try:
        try:
            t_fd = os.open("targets", _DIR_FLAGS, dir_fd=root_fd)
        except OSError as exc:
            raise ReleaseJobAError("cannot open targets/") from exc
        try:
            for name in sorted(os.listdir(t_fd)):
                st = os.lstat(name, dir_fd=t_fd)
                if stat.S_ISLNK(st.st_mode):
                    raise ReleaseJobAError("symlink in targets/")
                if stat.S_ISDIR(st.st_mode):
                    if name not in ("blobs", "trees"):
                        raise ReleaseJobAError("unexpected subdirectory in targets/")
                    sub_fd = os.open(name, _DIR_FLAGS, dir_fd=t_fd)
                    try:
                        for sub in sorted(os.listdir(sub_fd)):
                            if not stat.S_ISREG(os.lstat(sub, dir_fd=sub_fd).st_mode):
                                raise ReleaseJobAError("non-regular entry in targets/")
                            found.add(f"targets/{name}/{sub}")
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(st.st_mode):
                    found.add(f"targets/{name}")
                else:
                    raise ReleaseJobAError("non-regular entry in targets/")
        except OSError as exc:
            raise ReleaseJobAError("cannot list targets/") from exc
        finally:
            os.close(t_fd)
    finally:
        os.close(root_fd)
    return found


def _job_a_binding(
    cand: Mapping[str, _CompiledHost],
    *,
    baseline: _Baseline,
    manifest_path: Path | None,
    handoff_sha256: str | None,
    lock_sha256: str | None,
    head_tree_id: Callable[[int], str],
    expected_head_commit: str | None,
) -> tuple[list[TypedDiagnostic], list[TypedDiagnostic], str | None]:
    """Returns (failures, inconclusives, manifest_sha256).  Missing evidence is INCONCLUSIVE, never a pass."""
    mismatch = "E_V4_JOB_A_MANIFEST_MISMATCH"
    handoff = "E_V4_JOB_B_HANDOFF_MISMATCH"
    failures: list[TypedDiagnostic] = []
    inconclusive: list[TypedDiagnostic] = []
    if handoff_sha256 is None:
        inconclusive.append(TypedDiagnostic(gate="V4", code=handoff))
    elif not _SHA256_RE.match(handoff_sha256):
        failures.append(TypedDiagnostic(gate="V4", code=handoff))
    if manifest_path is None:
        inconclusive.append(TypedDiagnostic(gate="V4", code=mismatch))
        return failures, inconclusive, None
    try:
        manifest_path = Path(manifest_path)
        out_dir = manifest_path.parent.resolve(strict=True)
        raw = _read_regular_nofollow(out_dir, manifest_path.name, max_bytes=MAX_MANIFEST_BYTES)
    except (ReleaseJobAError, OSError, RuntimeError):
        inconclusive.append(TypedDiagnostic(gate="V4", code=mismatch))
        return failures, inconclusive, None
    manifest_sha = _sha(raw)
    try:
        doc = json.loads(raw.decode("utf-8"))
        canonical_ok = rfc8785.dumps(doc) == raw
        schema_ok = not baseline.schemas.errors("job-a-manifest.schema.json", doc)
    except (ValueError, SiteModelError):
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
        return failures, inconclusive, manifest_sha
    if not canonical_ok or not schema_ok or doc.get("artifact_kind") != "job-a-manifest":
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
        return failures, inconclusive, manifest_sha

    if handoff_sha256 is not None and _SHA256_RE.match(handoff_sha256) and handoff_sha256 != manifest_sha:
        failures.append(TypedDiagnostic(gate="V4", code=handoff, digest=manifest_sha))

    # Source identity: the manifest must describe the bytes that were actually compiled.
    head_tree = doc.get("head_tree")
    if not isinstance(head_tree, str) or not _HEX_TREE_RE.match(head_tree) or head_tree != head_tree_id(len(head_tree)):
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
    if lock_sha256 is None:
        inconclusive.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
    elif doc.get("site_lock_sha256") != lock_sha256:
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
    if expected_head_commit is not None and doc.get("head_commit") != expected_head_commit:
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))

    # Exact artifact inventory: Goal-Files, v11 blobs/trees, policy tar.  Nothing missing, nothing extra.
    expected: dict[str, tuple[int, str, str | None]] = {}  # rel -> (length, sha, host)
    for name, ch in sorted(cand.items()):
        expected[f"targets/{ch.slug}.goal.json"] = (len(ch.canonical), ch.sha256, name)
        for rel, (length, sha) in ch.inventory.items():
            expected[rel] = (length, sha, name)
    expected["targets/policy-tree.tar"] = (baseline.policy_tar_len, baseline.policy_tar_sha256, None)
    artifacts = doc.get("artifacts")
    artifacts = artifacts if isinstance(artifacts, Mapping) else {}
    for rel in sorted(set(artifacts) ^ set(expected)):
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha, entry_id=str(rel)))
    # The confined on-disk inventory must equal BOTH the declared and the expected members, so an
    # extra file under targets/ cannot ride along with an untouched manifest and handoff.
    try:
        disk = _disk_targets(out_dir)
    except ReleaseJobAError:
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
        disk = None
    if disk is not None:
        for rel in sorted(disk ^ (set(artifacts) | set(expected))):
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha, entry_id=rel))
    for rel, (length, sha, host) in sorted(expected.items()):
        art = artifacts.get(rel)
        if not isinstance(art, Mapping):
            continue  # already reported as membership mismatch
        if art.get("sha256") != sha or art.get("length") != length:
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, host=host, digest=manifest_sha, entry_id=rel))
            continue
        try:
            on_disk_len, on_disk_sha = _hash_regular_file_pinned(
                out_dir, rel, max_bytes=MAX_ARTIFACT_BYTES, expected_len=length
            )
        except ReleaseJobAError:
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, host=host, digest=manifest_sha, entry_id=rel))
            continue
        if on_disk_len != length or on_disk_sha != sha:
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, host=host, digest=manifest_sha, entry_id=rel))
    return failures, inconclusive, manifest_sha


# --------------------------------------------------------------------------- entry point


def _combine(gate: str, failures: list[TypedDiagnostic], inconclusive: list[TypedDiagnostic]) -> GateResult:
    def uniq(items: list[TypedDiagnostic]) -> tuple[TypedDiagnostic, ...]:
        seen: dict[tuple[tuple[str, str], ...], TypedDiagnostic] = {}
        for d in items:
            seen.setdefault(tuple(sorted(d.to_dict().items())), d)
        return tuple(seen[k] for k in sorted(seen))

    if failures:
        return GateResult(gate, Verdict.FAILED, uniq(failures + inconclusive))
    if inconclusive:
        return GateResult(gate, Verdict.INCONCLUSIVE, uniq(inconclusive))
    return GateResult(gate, Verdict.VERIFIED, ())


def _overall(gates: Iterable[GateResult]) -> Verdict:
    gates = tuple(gates)
    present = {g.gate for g in gates}
    if any(g.verdict is Verdict.FAILED for g in gates):
        return Verdict.FAILED
    if any(g.verdict is Verdict.INCONCLUSIVE for g in gates) or not set(GATES) <= present:
        return Verdict.INCONCLUSIVE
    return Verdict.VERIFIED


def _early(
    attempt: int, gate: str, verdict: Verdict, code: str, digests: Mapping[str, Any] | None = None
) -> VerifyPatchResult:
    return VerifyPatchResult(
        verdict=verdict,
        gates=(GateResult(gate, verdict, (TypedDiagnostic(gate=gate, code=code),)),),
        digests=dict(digests or {}),
        attempt=attempt,
    )


def verify_patch(
    *,
    baseline_tendcf_snapshot: Path,
    expected_baseline_snapshot_sha256: str | None,
    base_site_dir: Path,
    candidate_site_dir: Path,
    target: TargetDefectSpec,
    oracle: OracleFn,
    approved_coordinates: Iterable[ApprovedCoordinate],
    approved_baseline_goal_sha256: Mapping[str, str] | None = None,
    approved_baseline_goals: Mapping[str, Mapping[str, str]] | None = None,
    approved_coverage_changes: Iterable[ApprovedDomainCoverage] = (),
    approved_source_changes: Iterable[str] = (),
    approved_baseline_head_tree: str | None = None,
    job_a_manifest_path: Path | None = None,
    job_b_handoff_manifest_sha256: str | None = None,
    expected_head_commit: str | None = None,
    expected_candidate_tree_sha256: str | None = None,
    fleet_manifest_relpath: str = "fleet.yml",
    site_lock_relpath: str = "site.lock",
    input_cache: Path | None = None,
    max_v11_total_bytes: int = MAX_RELEASE_V11_TOTAL_BYTES,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    pw_dir_resolvers: Mapping[str, Callable[[str], str | None]] | None = None,
    extra_state_dirs: Mapping[str, Collection[str]] | Collection[str] | None = None,
    attempt: int = 0,
) -> VerifyPatchResult:
    """Run `V1`-`V4` and return a 3-valued verdict.  Never raises for an expected refusal.

    `expected_baseline_snapshot_sha256` is the caller's pre-authoring commitment to the baseline
    snapshot; without it nothing is checked and the verdict is `INCONCLUSIVE`.  Likewise
    `approved_baseline_head_tree` is the previously approved release's source-tree commitment (its
    git tree id): the staged base must equal it, or its source/identity comparison means nothing.
    `approved_baseline_goals` is the canonical, slug-keyed alternative to `approved_baseline_goal_sha256`
    (`{target_slug: {"host_key": ..., "sha256": ...}}`, exactly what the authenticated previous release
    yields): every compiled host must match its slug's digest AND Ed25519 host key, and the sets of slugs must
    be equal.  `VERIFIED` needs both `job_a_manifest_path` and `job_b_handoff_manifest_sha256`.  `attempt` is the caller's
    retry counter (0 = first try); more than `MAX_RETRIES` retries is `FAILED` before any work.

    Home-path classification follows Gate 5: `pw_dir_resolvers` maps a host to its authenticated
    resolver, `pw_dir_resolver` is an explicit fleet-wide fallback, and a host with neither resolves
    nothing (its home-path changes are `privileged`) -- never the verifier host's own passwd data.
    `extra_state_dirs` (per host, or one collection for every host) elevates paths under those dirs.
    """
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0 or attempt > MAX_RETRIES:
        return _early(0, "PRE", Verdict.FAILED, "E_RETRY_BUDGET_EXCEEDED")
    digests: dict[str, Any] = {}
    try:
        with contextlib.ExitStack() as stack:
            try:
                baseline = stack.enter_context(
                    _baseline_session(
                        baseline_tendcf_snapshot, (base_site_dir, candidate_site_dir), expected_baseline_snapshot_sha256
                    )
                )
            except _BaselineSnapshotError:
                return _early(attempt, "PRE", Verdict.INCONCLUSIVE, "E_BASELINE_SNAPSHOT_INVALID")
            digests["baseline_snapshot_sha256"] = baseline.sha256
            work = Path(tempfile.mkdtemp(prefix="tendcf-vp-work-"))
            stack.callback(_rmtree_force, work)
            return _verify(
                baseline=baseline,
                work=work,
                digests=digests,
                base_site_dir=Path(base_site_dir),
                candidate_site_dir=Path(candidate_site_dir),
                target=target,
                oracle=oracle,
                approved_coordinates=tuple(approved_coordinates),
                approved_coverage=tuple(approved_coverage_changes),
                approved_sources=frozenset(approved_source_changes),
                approved_baseline_head_tree=approved_baseline_head_tree,
                approved_baseline_goal_sha256=approved_baseline_goal_sha256 if approved_baseline_goal_sha256 is not None else {},
                approved_baseline_goals=approved_baseline_goals,
                job_a_manifest_path=job_a_manifest_path,
                job_b_handoff_manifest_sha256=job_b_handoff_manifest_sha256,
                expected_head_commit=expected_head_commit,
                expected_candidate_tree_sha256=expected_candidate_tree_sha256,
                fleet_manifest_relpath=fleet_manifest_relpath,
                site_lock_relpath=site_lock_relpath,
                input_cache=input_cache,
                max_v11_total_bytes=max_v11_total_bytes,
                gate5=_Gate5Context.build(
                    pw_dir_resolver, pw_dir_resolvers, extra_state_dirs, baseline.v11.is_valid_non_root_abs_path
                ),
                attempt=attempt,
            )
    except _GateStop as stop:
        gate = stop.diagnostic.gate
        return VerifyPatchResult(
            verdict=stop.verdict,
            gates=(GateResult(gate, stop.verdict, (stop.diagnostic,)),),
            digests=digests,
            attempt=attempt,
        )
    except _BaselineSnapshotError:
        return _early(attempt, "PRE", Verdict.INCONCLUSIVE, "E_BASELINE_SNAPSHOT_INVALID", digests)
    except Exception:  # noqa: BLE001 - an unexpected fault is INCONCLUSIVE, never VERIFIED and never narrated
        return _early(attempt, "PRE", Verdict.INCONCLUSIVE, "E_INTERNAL_ERROR", digests)


def _fleet_identity(ch: _CompiledHost) -> tuple[str, str, str, str]:
    return (ch.platform, ch.supervisor, ch.key, ch.slug)


def _verify(
    *,
    baseline: _Baseline,
    work: Path,
    digests: dict[str, Any],
    base_site_dir: Path,
    candidate_site_dir: Path,
    target: TargetDefectSpec,
    oracle: OracleFn,
    approved_coordinates: tuple[ApprovedCoordinate, ...],
    approved_coverage: tuple[ApprovedDomainCoverage, ...],
    approved_sources: frozenset[str],
    approved_baseline_head_tree: str | None,
    approved_baseline_goal_sha256: Mapping[str, str],
    approved_baseline_goals: Mapping[str, Mapping[str, str]] | None,
    job_a_manifest_path: Path | None,
    job_b_handoff_manifest_sha256: str | None,
    expected_head_commit: str | None,
    expected_candidate_tree_sha256: str | None,
    fleet_manifest_relpath: str,
    site_lock_relpath: str,
    input_cache: Path | None,
    max_v11_total_bytes: int,
    gate5: _Gate5Context,
    attempt: int,
) -> VerifyPatchResult:
    # ---- stage: every later step reads these immutable private copies, never the live trees
    base_stage, cand_stage = work / "base", work / "candidate"
    base_stage.mkdir(mode=0o700)
    cand_stage.mkdir(mode=0o700)
    base_records = _stage_tree(base_site_dir, base_stage)
    cand_records = _stage_tree(candidate_site_dir, cand_stage)
    tree_sha = _records_digest(cand_records)
    base_tree_sha = _records_digest(base_records)
    digests["candidate_tree_sha256"] = tree_sha
    digests["baseline_tree_sha256"] = base_tree_sha

    # ---- V1
    opts = {
        "fleet_relpath": fleet_manifest_relpath,
        "site_lock_relpath": site_lock_relpath,
        "input_cache": input_cache,
        "max_v11_total_bytes": max_v11_total_bytes,
    }
    base_site = _compile_site(base_stage, baseline, records=base_records, **opts)
    cand_site = _compile_site(cand_stage, baseline, records=cand_records, **opts)
    base, cand = base_site.hosts, cand_site.hosts
    digests["baseline_goal_sha256"] = {n: c.sha256 for n, c in base.items()}
    digests["candidate_goal_sha256"] = {n: c.sha256 for n, c in cand.items()}
    digests["baseline_goal_sha256_by_slug"] = {c.slug: c.sha256 for c in base.values()}
    digests["candidate_goal_sha256_by_slug"] = {c.slug: c.sha256 for c in cand.values()}
    v1_bad = _positive_coverage(base) + _positive_coverage(cand) + _skipped_service_gaps(base, cand)
    if not base or not cand:
        v1_bad.append(TypedDiagnostic(gate="V1", code="E_V1_EMPTY_COVERAGE"))
    v1 = _combine("V1", [], v1_bad)
    if v1.verdict is not Verdict.VERIFIED:
        return VerifyPatchResult(Verdict.INCONCLUSIVE, (v1,), digests, attempt)
    hosts = sorted(set(base) & set(cand))
    base_c = {h: base[h] for h in hosts}
    cand_c = {h: cand[h] for h in hosts}
    approved = _approved_index(approved_coordinates)
    coverage_grants = _coverage_index(approved_coverage)
    gates: list[GateResult] = [v1]

    # ---- V2
    v2_fail: list[TypedDiagnostic] = []
    v2_inc: list[TypedDiagnostic] = []
    base_res = cand_res = None
    try:
        base_res = _run_oracle(oracle, "base", base_c)
        cand_res = _run_oracle(oracle, "candidate", cand_c)
    except _GateStop as stop:
        v2_inc.append(stop.diagnostic)
    tkey = target.key()
    if target.host not in cand_c or target.host not in base_c:
        v2_inc.append(_key_diag("V2", "E_V2_BASE_NOT_REPRODUCED", tkey))
    elif base_res is not None and cand_res is not None:
        keyed = tkey in base_res.findings
        unsatisfied = base_res.expected_satisfied is False
        if keyed != unsatisfied:  # contradictory evidence: neither a reproduction nor a clean base
            v2_inc.append(_key_diag("V2", "E_V2_ORACLE_INVALID", tkey))
        elif not keyed:
            v2_inc.append(_key_diag("V2", "E_V2_BASE_NOT_REPRODUCED", tkey))
        else:
            if tkey in cand_res.findings or cand_res.expected_satisfied is not True:
                v2_fail.append(_key_diag("V2", "E_V2_DEFECT_UNRESOLVED", tkey))
            present = _entry(cand_c[target.host].goal, target.domain, target.kind, target.entry_id)
            if present is None or (isinstance(present, Mapping) and present.get("state") == "absent"):
                v2_fail.append(_key_diag("V2", "E_V2_TARGET_DROPPED", tkey))  # no grant excuses this
    gates.append(_combine("V2", v2_fail, v2_inc))

    # ---- V3
    v3_fail: list[TypedDiagnostic] = []
    v3_inc: list[TypedDiagnostic] = []
    if base_res is not None and cand_res is not None:
        bc, cc = Counter(base_res.findings), Counter(cand_res.findings)
        for key in sorted(cc, key=lambda k: (k.host, k.domain, k.kind, k.entry_id, k.rule_id, k.field or "")):
            if cc[key] > bc.get(key, 0):
                v3_fail.append(_key_diag("V3", "E_V3_FINDING_REGRESSION", key))
    else:
        v3_inc.append(TypedDiagnostic(gate="V3", code="E_V2_ORACLE_EMPTY"))
    diffs = _compute_diffs(baseline, base_c, cand_c)
    sf, si = _structural_checks(baseline, base_c, cand_c, diffs, approved, coverage_grants, gate5)
    v3_fail += sf
    v3_inc += si
    gates.append(_combine("V3", v3_fail, v3_inc))

    # ---- V4
    v4_fail: list[TypedDiagnostic] = []
    v4_inc: list[TypedDiagnostic] = []
    for name in sorted(set(base) ^ set(cand)):
        v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name))
    if approved_baseline_goals is not None:
        # canonical slug-keyed approval: translate to the compiled host names, checking host keys too
        by_slug = {c.slug: n for n, c in base.items()}
        approved_baseline_goal_sha256 = {}
        for slug in sorted(set(approved_baseline_goals) ^ set(by_slug)):
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_BASELINE_DIGEST_MISMATCH", host=slug))
        for slug, name in sorted(by_slug.items()):
            ident = approved_baseline_goals.get(slug)
            if not isinstance(ident, Mapping):
                continue  # reported above as a membership mismatch
            if ident.get("host_key") != base[name].key or not isinstance(ident.get("sha256"), str):
                v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_BASELINE_DIGEST_MISMATCH", host=name))
                continue
            approved_baseline_goal_sha256[name] = ident["sha256"]
    for name in sorted(set(approved_baseline_goal_sha256) ^ set(base)):  # exact approved host membership
        v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_BASELINE_DIGEST_MISMATCH", host=name))
    for name, bch in sorted(base.items()):
        if name in approved_baseline_goal_sha256 and approved_baseline_goal_sha256[name] != bch.sha256:
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_BASELINE_DIGEST_MISMATCH", host=name, digest=bch.sha256))
    for name in hosts:
        if _fleet_identity(base_c[name]) != _fleet_identity(cand_c[name]):  # includes target_slug
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name))
        hd = diffs[name]
        if hd.error:
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_MISMATCH", host=name))
            continue
        if hd.diff is None:
            continue
        try:
            baseline.enforce.verify_diff_matches_goals(
                copy.deepcopy(base_c[name].goal), copy.deepcopy(cand_c[name].goal), hd.diff, cand_c[name].goal["host"]
            )
        except Exception:  # noqa: BLE001
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_MISMATCH", host=name))
            continue
        if "version_bump" in hd.diff:
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name))
        for dom, kind, eid, _hunk in _hunks(hd.diff):
            if (name, dom, kind, eid) not in approved:
                v4_fail.append(
                    TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name, domain=dom, kind=kind, entry_id=eid)
                )
        for dom in sorted(hd.diff.get("coverage_changes") or {}):
            if (name, dom) not in coverage_grants:  # a dedicated grant, not any entry grant in the domain
                v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name, domain=dom))

    # The base source tree must be the previously approved release's tree: two trees can compile to
    # identical approved Goal-Files and still differ in source-only files or the release identity.
    if approved_baseline_head_tree is None:
        v4_inc.append(TypedDiagnostic(gate="V4", code="E_V4_BASELINE_DIGEST_MISMATCH", kind="source"))
    elif (
        not isinstance(approved_baseline_head_tree, str)
        or not _HEX_TREE_RE.match(approved_baseline_head_tree)
        or approved_baseline_head_tree != _git_tree_id(base_stage, len(approved_baseline_head_tree))
    ):
        v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_BASELINE_DIGEST_MISMATCH", kind="source"))

    # Source-level containment, independent of what the Goal-Files say.  Any change to a record that
    # is, or was, a file needs an approval; only pure directory records are exempt (git has no
    # directories), so a file can neither be replaced by a directory nor hide behind one.
    for rel in sorted(set(base_records) | set(cand_records)):
        before, after = base_records.get(rel), cand_records.get(rel)
        if before == after:
            continue
        if (before is not None and before[0] == "f") or (after is not None and after[0] == "f"):
            if rel not in approved_sources:
                v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", kind="source", entry_id=rel))

    jf, ji, manifest_sha = _job_a_binding(
        cand,
        baseline=baseline,
        manifest_path=job_a_manifest_path,
        handoff_sha256=job_b_handoff_manifest_sha256,
        lock_sha256=cand_site.lock_sha256,
        head_tree_id=lambda n: _git_tree_id(cand_stage, n),
        expected_head_commit=expected_head_commit,
    )
    v4_fail += jf
    v4_inc += ji
    if manifest_sha is not None:
        digests["job_a_manifest_sha256"] = manifest_sha
    if expected_candidate_tree_sha256 is not None and expected_candidate_tree_sha256 != tree_sha:
        v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_JOB_A_MANIFEST_MISMATCH", digest=tree_sha))
    gates.append(_combine("V4", v4_fail, v4_inc))

    # The staged inputs that were compiled must still be byte-for-byte what was hashed at staging.
    if _records_digest(_rescan_records(cand_stage)) != tree_sha or _records_digest(_rescan_records(base_stage)) != base_tree_sha:
        gates.append(
            GateResult("V4", Verdict.INCONCLUSIVE, (TypedDiagnostic(gate="V4", code="E_V4_TREE_DIGEST_FAILED", digest=tree_sha),))
        )

    digests["candidate_binding_sha256"] = _sha(
        rfc8785.dumps(
            {
                "baseline_snapshot": baseline.sha256,
                "baseline_goals": digests["baseline_goal_sha256"],
                "candidate_goals": digests["candidate_goal_sha256"],
                "candidate_tree": tree_sha,
                "job_a_manifest": manifest_sha,
                "job_b_handoff": job_b_handoff_manifest_sha256,
            }
        )
    )
    return VerifyPatchResult(
        _overall(gates), tuple(gates), digests, attempt, {c.slug: c.key for c in cand.values()}
    )


# --------------------------------------------------------------------------- trusted release handoff
#
# `verify_patch()` is a library: its verdict is only meaningful when the *proposer* cannot choose its
# inputs or its retry counter.  The pieces below give the trusted caller (the Job B' / Job B host, which
# is the only holder of the baseline snapshot, oracle, approved coordinates, expected handoff digest and
# attempt ledger) a single entry point that (a) takes the retry counter from a durable ledger it owns,
# (b) runs `V1`-`V4`, and (c) signs a receipt that `tools/release_pipeline.py` (stdlib-only, so it cannot
# import this module) verifies before it will sign a synthesized or repaired release.

RECEIPT_KIND = "verify-patch-receipt"
LEDGER_KIND = "verify-patch-attempt-ledger"
RECEIPT_SCHEMA_VERSION = 1
DEFAULT_RECEIPT_TTL_SECONDS = 3600
MAX_RECEIPT_TTL_SECONDS = 24 * 3600
MAX_LEDGER_BYTES = 1024 * 1024
_CHAIN_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_KEYID_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
_ED_P = 2**255 - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_NEUTRAL = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int) -> int | None:
    """RFC 8032 section 5.1.3 strict canonical x recovery (mirrors tools/approval_enforce.py)."""
    if y < 0 or y >= _ED_P:
        return None
    u = (y * y - 1) % _ED_P
    v = (_ED_D * y * y + 1) % _ED_P
    v3 = pow(v, 3, _ED_P)
    v7 = (v3 * v3 % _ED_P) * v % _ED_P
    x = (u * v3 % _ED_P) * pow((u * v7) % _ED_P, (_ED_P - 5) // 8, _ED_P) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 == (-u) % _ED_P and vx2 != u:
        x = (x * _ED_SQRT_M1) % _ED_P
    elif vx2 != u:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def is_strict_ed25519_keyid(keyid: Any) -> bool:
    """Same acceptance as `tools/tuf_release.parse_ed25519_keyid`: canonical lowercase hex, a valid canonical
    curve point, and not a small-order point (the pipeline refuses anything else at Job B')."""
    if not isinstance(keyid, str) or not _KEYID_RE.match(keyid):
        return False
    val = int.from_bytes(bytes.fromhex(keyid[len("ed25519:") :]), "little")
    y = val & ((1 << 255) - 1)
    x = _ed_recover_x(y, val >> 255)
    if x is None:
        return False
    point = (x, y, 1, (x * y) % _ED_P)
    acc = point
    for _ in range(3):  # [8]A == neutral  <=>  small order
        acc = _ed_add(acc, acc)
    return not ((acc[0] * _ED_NEUTRAL[2] - _ED_NEUTRAL[0] * acc[2]) % _ED_P == 0 and (acc[1] * _ED_NEUTRAL[2] - _ED_NEUTRAL[1] * acc[2]) % _ED_P == 0)
_TS_FMT = "%Y-%m-%dT%H:%M:%SZ"
_LEDGER_TOP_KEYS = frozenset({"schema_version", "ledger_kind", "chains"})
_LEDGER_CHAIN_KEYS = frozenset({"attempts_started", "receipts"})


class VerifyLedgerError(Exception):
    """The durable attempt ledger is missing, unsafe, full or malformed (always fail closed)."""


class VerifyLedgerClaimMismatch(VerifyLedgerError):
    """A caller claimed an attempt number different from the ledger's own count."""


def _canonical_sha(doc: Any) -> str:
    return _sha(rfc8785.dumps(doc))


# ---- oracle registry: the trusted process pins which callable an `oracle_id` names -------------------------

_ORACLES: dict[str, tuple[OracleFn, str]] = {}


def _const_fingerprint(value: Any) -> Any:
    """Type-tagged fingerprint of a code constant: no two constants of different types can share an encoding
    (`(1,)` vs `frozenset({1})`, `True` vs `1` vs `1.0`, `'x'` vs `b'x'`, a tuple vs a tag-shaped list)."""
    kind = type(value)  # exact types throughout the oracle digest: `isinstance` honours a spoofed `__class__`
    if kind is types.CodeType:
        return ["code", _code_fingerprint(value)]
    if kind is tuple:
        return ["tuple", [_const_fingerprint(v) for v in value]]
    if kind is frozenset:
        return ["frozenset", sorted((_const_fingerprint(v) for v in value), key=repr)]
    return f"{kind.__name__}:{value!r}"  # a STRING: never equal to a tagged list; the type name keeps scalars apart


def _code_fingerprint(code: types.CodeType) -> dict[str, Any]:
    return {
        "co_code": code.co_code.hex(),
        "consts": [_const_fingerprint(c) for c in code.co_consts],
        "names": list(code.co_names),
        "varnames": list(code.co_varnames),
        "argcount": code.co_argcount,
    }


def _simple_fingerprint(value: Any) -> Any:
    """Fingerprint of an EXACT immutable built-in value; anything else (list, dict, set, a subclass of a scalar
    or container that could carry extra mutable state) is refused, so a pinned oracle can't be reconfigured
    after registration."""
    kind = type(value)  # exact type, never isinstance: a subclass may hold state this digest cannot see
    # identity (`is`), never `in`/`==`: a type with a custom metaclass could answer `==` however it likes
    if kind is type(None) or kind is bool or kind is int or kind is float or kind is str or kind is bytes:
        return f"{kind.__name__}:{value!r}"
    if kind is tuple:
        return ["tuple", [_simple_fingerprint(v) for v in value]]
    if kind is frozenset:
        return ["frozenset", sorted((_simple_fingerprint(v) for v in value), key=repr)]
    raise ValueError("an oracle may only capture or default to simple immutable values")


def _kwdefaults_fingerprint(kwdefaults: Any) -> Any:
    """`__kwdefaults__` is a dict by construction; it is encoded here, never accepted as a value."""
    if kwdefaults is None:
        return []
    if type(kwdefaults) is not dict:
        raise ValueError("an oracle's keyword-only defaults must be a plain mapping")
    items = []
    for key, value in kwdefaults.items():
        if type(key) is not str:
            raise ValueError("an oracle's keyword-only default names must be exact strings")
        items.append([key, _simple_fingerprint(value)])
    return sorted(items, key=lambda kv: kv[0])


def oracle_fingerprint(fn: OracleFn) -> str:
    """Digest of an oracle's own bytecode, constants, positional AND keyword-only defaults and captured values.

    Only a plain Python function qualifies (not a bound method, `functools.partial`, class instance or
    builtin): everything that configures it must be visible to this digest, so every default and every
    closure cell has to be a simple immutable value.  Detects a label that no longer names the callable the
    trusted caller pinned (or an oracle that changed since it was pinned).  It does not cover helper
    functions or globals the oracle calls, and it is interpreter-version specific; it is not a defence
    against in-process monkeypatching by code that already runs inside the trusted caller."""
    # exact type, not `isinstance`: a proxy whose `__class__` property claims to be a function passes `isinstance`
    # while keeping hidden mutable state behind the attributes it delegates
    if type(fn) is not types.FunctionType or hasattr(fn, "__wrapped__"):
        raise ValueError("an oracle must be a plain function")
    code = fn.__code__
    cells = []
    for cell in fn.__closure__ or ():
        try:
            cells.append(_simple_fingerprint(cell.cell_contents))
        except ValueError as exc:
            raise ValueError("an oracle may only capture simple immutable values") from exc
    return _canonical_sha(
        {
            "module": fn.__module__,
            "qualname": fn.__qualname__,
            "code": _code_fingerprint(code),
            "closure": cells,
            # never truth-tested: a falsey tuple subclass must not skip validation (`_simple_fingerprint` is exact-type)
            "defaults": [] if fn.__defaults__ is None else _simple_fingerprint(fn.__defaults__),
            "kwdefaults": _kwdefaults_fingerprint(fn.__kwdefaults__),
        }
    )


def register_oracle(oracle_id: str, fn: OracleFn) -> str:
    """Pin `oracle_id` to `fn` in the trusted process; returns its fingerprint.  Ids are immutable."""
    if type(oracle_id) is not str or not _RULE_ID_RE.match(oracle_id):
        raise ValueError("oracle_id must be a short identifier")
    digest = oracle_fingerprint(fn)
    existing = _ORACLES.get(oracle_id)
    if existing is not None and existing[1] != digest:
        raise ValueError("oracle_id is already pinned to a different oracle")
    _ORACLES[oracle_id] = (fn, digest)
    return digest


def _pinned_oracle(oracle_id: str) -> tuple[OracleFn, str]:
    entry = _ORACLES.get(oracle_id)
    if entry is None:
        raise ValueError("oracle_id is not pinned in this process (register_oracle)")
    if oracle_fingerprint(entry[0]) != entry[1]:
        raise ValueError("pinned oracle no longer matches its fingerprint")
    return entry


def _canonical_extra_state_dirs(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, Mapping):
        return {str(h): sorted(str(d) for d in dirs) for h, dirs in sorted(value.items())}
    return sorted(str(d) for d in value)


@dataclass(frozen=True)
class TrustedVerifyPatchCustody:
    """Everything the proposer must not be able to choose, held by the trusted caller.

    `approved_baseline_goals` / `approved_baseline_head_tree` / `previous_release_version` must be derived by
    the caller from the *authenticated* previous release (`tools/release_pipeline.py`
    `derive_verify_patch_baseline`), never read from the proposer's tree.  Hosts are identified by their
    `target_slug` AND Ed25519 host key throughout (`{slug: {"host_key", "sha256"}}`).  Home directories are
    committed data (`host_home_dirs`, `fallback_home_dirs`), not callables, and the oracle is named by a
    pinned `oracle_id` (`register_oracle`).  There is deliberately no `attempt` field: the retry counter
    belongs to the ledger."""

    site_repo: str
    head_commit: str
    head_tree: str
    job_a_run_id: str
    site_lock_sha256: str
    previous_release_version: int
    baseline_tendcf_snapshot: Path
    expected_baseline_snapshot_sha256: str
    base_site_dir: Path
    candidate_site_dir: Path
    target: TargetDefectSpec
    oracle_id: str
    approved_coordinates: tuple[ApprovedCoordinate, ...]
    approved_baseline_goals: Mapping[str, Mapping[str, str]]
    approved_baseline_head_tree: str
    job_a_manifest_path: Path
    job_b_handoff_manifest_sha256: str
    proposer_key_ids: tuple[str, ...]
    approved_coverage_changes: tuple[ApprovedDomainCoverage, ...] = ()
    approved_source_changes: tuple[str, ...] = ()
    fleet_manifest_relpath: str = "fleet.yml"
    site_lock_relpath: str = "site.lock"
    input_cache: Path | None = None
    host_home_dirs: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    fallback_home_dirs: Mapping[str, str] = field(default_factory=dict)
    extra_state_dirs: Mapping[str, Collection[str]] | Collection[str] | None = None

    def __post_init__(self) -> None:
        keys = self.proposer_key_ids
        # a real, re-iterable collection (never a str/bytes or a single-use iterator), strictly validated and
        # duplicate-free: exactly what Job B' accepts, so a signed receipt is never unusable downstream
        if not isinstance(keys, (list, tuple, set, frozenset)) or not keys:
            raise ValueError("proposer_key_ids must be a non-empty list/tuple/set of canonical ed25519 key ids")
        if not all(is_strict_ed25519_keyid(k) for k in keys):
            raise ValueError("proposer_key_ids must be valid canonical ed25519:<64 hex> key ids (not small-order points)")
        if len(set(keys)) != len(keys):
            raise ValueError("proposer_key_ids contains duplicates")
        object.__setattr__(self, "proposer_key_ids", tuple(sorted(keys)))
        for ident in self.approved_baseline_goals.values():
            if not isinstance(ident, Mapping) or set(ident) != {"host_key", "sha256"}:
                raise ValueError("approved_baseline_goals entries must be {host_key, sha256}")

    def baseline_goals_doc(self) -> dict[str, dict[str, str]]:
        return {
            slug: {"host_key": self.approved_baseline_goals[slug]["host_key"], "sha256": self.approved_baseline_goals[slug]["sha256"]}
            for slug in sorted(self.approved_baseline_goals)
        }

    def chain_id(self) -> str:
        """Identity of one authoring chain: same repo, same authenticated baseline, same target defect.

        Candidates are deliberately *not* part of it, so retrying with a different candidate spends the
        same budget."""
        t = self.target
        return _canonical_sha(
            {
                "site_repo": self.site_repo,
                "previous_release_version": self.previous_release_version,
                "baseline_goals": self.baseline_goals_doc(),
                "baseline_head_tree": self.approved_baseline_head_tree,
                "target": [t.rule_id, t.host, t.domain, t.kind, t.entry_id, t.field],
            }
        )

    def commitment_sha256(self) -> str:
        """Digest of EVERY input the verification depends on (custody, oracle pin, home facts, scope).  The
        release gate compares it with the value the trusted caller expects, so a receipt issued over
        different coordinates/oracle/snapshot/path-classification facts is refused."""
        _, oracle_digest = _pinned_oracle(self.oracle_id)
        return _canonical_sha(
            {
                "chain_id": self.chain_id(),
                "baseline_snapshot_sha256": self.expected_baseline_snapshot_sha256,
                "oracle_id": self.oracle_id,
                "oracle_sha256": oracle_digest,
                "approved_coordinates": sorted(
                    [c.host, c.domain, c.kind, c.entry_id, c.allow_absent, c.allow_privileged, c.allow_interlock_change]
                    for c in self.approved_coordinates
                ),
                "approved_coverage_changes": sorted(
                    [c.host, c.domain, c.allow_privileged] for c in self.approved_coverage_changes
                ),
                "approved_source_changes": sorted(self.approved_source_changes),
                "job_b_handoff_manifest_sha256": self.job_b_handoff_manifest_sha256,
                "head_commit": self.head_commit,
                "head_tree": self.head_tree,
                "job_a_run_id": self.job_a_run_id,
                "site_lock_sha256": self.site_lock_sha256,
                "proposer_key_ids": list(self.proposer_key_ids),
                "fleet_manifest_relpath": self.fleet_manifest_relpath,
                "site_lock_relpath": self.site_lock_relpath,
                "input_cache": None if self.input_cache is None else os.fspath(self.input_cache),
                "host_home_dirs": {h: dict(sorted(m.items())) for h, m in sorted(self.host_home_dirs.items())},
                "fallback_home_dirs": dict(sorted(self.fallback_home_dirs.items())),
                "extra_state_dirs": _canonical_extra_state_dirs(self.extra_state_dirs),
            }
        )


# ---- the durable attempt ledger -------------------------------------------------------------------------


_LEDGER_ALIAS_MAX_HOPS = 8


def _close_fd_quietly(fd: int) -> None:
    """Release a descriptor on a cleanup path; a failing close never masks the original outcome."""
    try:
        os.close(fd)
    except OSError:
        pass


@contextlib.contextmanager
def _owned_fd(fd: int, message: str) -> Iterator[int]:
    """Own `fd` for the block.  An exception already in flight is preserved (the close is then best-effort);
    on a clean exit a failing `close` is a `VerifyLedgerError`, never silently discarded."""
    try:
        yield fd
    except BaseException:
        _close_fd_quietly(fd)
        raise
    try:
        os.close(fd)
    except OSError as exc:
        raise VerifyLedgerError(message) from exc


def _open_trusted_dir_chain(path: Path | str) -> int:
    """Open the ledger directory by walking the ORIGINAL path component by component from `/`, no-follow.

    No `realpath`: a symlink or writable ancestor anywhere in the path as written is seen, not erased.  The
    path must be absolute, name something below `/`, and contain no `..`.  The leaf must belong to the
    verifying account and be closed to group/other (`0o077`); every ancestor must belong to it or to root and
    not be group/other-writable (a sticky shared directory such as `/tmp` is allowed: others cannot rename or
    replace what is inside it).  The only symlinks admitted are root-owned system aliases (macOS `/var`,
    `/tmp`, `/etc`) that sit in a root-owned, not group/other-writable directory, in a NON-leaf position, at
    most `_LEDGER_ALIAS_MAX_HOPS` of them; every component they expand to is checked the same way.  An alias
    target may use `..` (Linux `/var/run -> ../run`): it is the real parent of an already-verified directory."""
    raw = os.fspath(path)
    if "\x00" in raw or not os.path.isabs(raw):
        raise VerifyLedgerError("ledger directory path must be absolute")
    comps = [c for c in raw.split(os.sep) if c not in ("", ".")]
    if not comps or ".." in comps:
        raise VerifyLedgerError("ledger directory must be a directory below / and its path may not contain '..'")
    pending = list(reversed(comps))
    euid = os.geteuid()
    hops = 0

    def check_ancestor(st: os.stat_result) -> None:
        if st.st_uid not in (0, euid) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            raise VerifyLedgerError("ledger path has an untrusted or writable ancestor")

    try:
        fd = os.open(os.sep, _DIR_FLAGS)
    except OSError as exc:
        raise VerifyLedgerError("ledger directory unavailable") from exc
    try:
        check_ancestor(os.fstat(fd))
        while pending:
            part = pending.pop()
            last = not pending
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR) or last:
                    raise
                # possibly a symlink: only an exact root-owned alias in a root-owned closed directory, never the leaf
                parent = os.fstat(fd)
                lst = os.lstat(part, dir_fd=fd)
                if not (stat.S_ISLNK(lst.st_mode) and lst.st_uid == 0 and parent.st_uid == 0 and not parent.st_mode & 0o022):
                    raise VerifyLedgerError("ledger path contains a symlink or a non-directory") from exc
                hops += 1
                target = os.readlink(part, dir_fd=fd)
                tparts = [c for c in target.split(os.sep) if c not in ("", ".")]
                if hops > _LEDGER_ALIAS_MAX_HOPS or "\x00" in target or not tparts:
                    raise VerifyLedgerError("ledger path alias is not acceptable") from exc
                pending.extend(reversed(tparts))
                if target.startswith(os.sep):
                    # Open the replacement BEFORE releasing the current descriptor: if this open fails the handlers
                    # below still own exactly one live `fd`, never a stale (possibly reused) number.
                    root_fd = os.open(os.sep, _DIR_FLAGS)
                    stale, fd = fd, root_fd
                    _close_fd_quietly(stale)
                continue
            stale, fd = fd, nxt
            _close_fd_quietly(stale)
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise VerifyLedgerError("ledger path component is not a directory")
            if last:
                if st.st_uid != euid or st.st_mode & 0o077:
                    raise VerifyLedgerError("ledger directory must be owned by the verifier and closed to group/other")
            else:
                check_ancestor(st)
        return fd
    except VerifyLedgerError:
        _close_fd_quietly(fd)
        raise
    except OSError as exc:
        _close_fd_quietly(fd)
        raise VerifyLedgerError("ledger directory unavailable") from exc


def _validate_receipts_map(receipts: Any, started: int) -> None:
    if not isinstance(receipts, dict) or len(receipts) > started:
        raise VerifyLedgerError("ledger malformed")
    seen: set[int] = set()
    for sha, attempt in receipts.items():
        if (
            not isinstance(sha, str)
            or not _SHA256_RE.match(sha)
            or isinstance(attempt, bool)
            or not isinstance(attempt, int)
            or not 0 <= attempt < started
            or attempt in seen  # exactly one receipt per reserved attempt
        ):
            raise VerifyLedgerError("ledger malformed")
        seen.add(attempt)


class VerifyAttemptLedger:
    """Durable, trusted retry counter (`<= MAX_RETRIES` retries = `MAX_RETRIES + 1` admitted runs per chain).

    The ledger lives in a directory owned by the verifying account and closed to group/other, below ancestors
    nobody else can write (checked, no-follow, on every use).  A run is *reserved* (counted, fsynced) before
    it starts, so a crash or a failed run can never refund an attempt.  The ledger must be explicitly
    `initialize()`d once; a missing ledger afterwards is a refusal, never a silent reset.  The file is also
    read by `tools/release_pipeline.py`, which refuses a receipt the ledger does not know or whose attempt
    number differs from the recorded one.  A ledger is capped at `MAX_LEDGER_BYTES`; an update that would
    exceed it is refused rather than evicting chains (eviction would refund attempts), so operators rotate
    ledgers (e.g. per previous release version, which changes every chain id)."""

    def __init__(self, path: Path | str) -> None:
        raw = os.fspath(path)
        self.path = Path(raw)
        name = self.path.name
        if name in ("", ".", "..") or "\x00" in raw or raw.endswith(os.sep) or raw.endswith(os.sep + "."):
            raise VerifyLedgerError("invalid ledger file name")

    @contextlib.contextmanager
    def _locked(self) -> Iterator[int]:
        dir_fd = _open_trusted_dir_chain(self.path.parent)
        with _owned_fd(dir_fd, "ledger directory could not be released"):
            try:
                lock_fd = os.open(
                    self.path.name + ".lock",
                    os.O_RDWR | os.O_CREAT | _NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=dir_fd,
                )
            except OSError as exc:
                raise VerifyLedgerError("ledger lock unavailable") from exc
            with _owned_fd(lock_fd, "ledger lock could not be released"):
                try:
                    st = os.fstat(lock_fd)
                except OSError as exc:
                    raise VerifyLedgerError("ledger lock unavailable") from exc
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                    raise VerifyLedgerError("ledger lock must be a private regular file")
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX)
                except OSError as exc:
                    raise VerifyLedgerError("ledger lock unavailable") from exc
                yield dir_fd

    def _load(self, dir_fd: int) -> dict[str, Any]:
        try:
            fd = os.open(self.path.name, _FILE_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError as exc:
            raise VerifyLedgerError("ledger missing (not initialized)") from exc
        except OSError as exc:
            raise VerifyLedgerError("ledger unreadable") from exc
        with _owned_fd(fd, "ledger could not be released"):
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                    raise VerifyLedgerError("ledger must be a private regular file owned by the verifier")
                raw = _read_fd_bounded(fd, MAX_LEDGER_BYTES)
            except (OSError, ReleaseJobAError) as exc:
                raise VerifyLedgerError("ledger unreadable") from exc
        try:
            doc = json.loads(raw.decode("utf-8"))
            canonical = rfc8785.dumps(doc) == raw
        except (ValueError, UnicodeDecodeError) as exc:
            raise VerifyLedgerError("ledger malformed") from exc
        if not canonical or not isinstance(doc, dict) or set(doc) != _LEDGER_TOP_KEYS:
            raise VerifyLedgerError("ledger malformed")
        chains = doc["chains"]
        if (
            isinstance(doc["schema_version"], bool)
            or doc["schema_version"] != 1
            or doc["ledger_kind"] != LEDGER_KIND
            or not isinstance(chains, dict)
        ):
            raise VerifyLedgerError("ledger malformed")
        for cid, rec in chains.items():
            if not _CHAIN_ID_RE.match(cid) or not isinstance(rec, dict) or set(rec) != _LEDGER_CHAIN_KEYS:
                raise VerifyLedgerError("ledger malformed")
            started = rec["attempts_started"]
            if isinstance(started, bool) or not isinstance(started, int) or not 0 <= started <= MAX_RETRIES + 1:
                raise VerifyLedgerError("ledger malformed")
            _validate_receipts_map(rec["receipts"], started)
        return doc

    def _write(self, dir_fd: int, doc: Mapping[str, Any], *, create_only: bool) -> None:
        data = rfc8785.dumps(doc)
        if len(data) > MAX_LEDGER_BYTES:
            raise VerifyLedgerError("ledger full (rotate it; chains are never evicted)")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        tmp = self.path.name if create_only else f".{self.path.name}.{os.urandom(8).hex()}.tmp"
        try:
            fd = os.open(tmp, flags, 0o600, dir_fd=dir_fd)  # O_EXCL: an existing file is never touched or removed
        except OSError as exc:
            raise VerifyLedgerError("ledger write failed") from exc
        try:
            try:
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            if not create_only:
                os.replace(tmp, self.path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dir_fd)  # only what this call created
            raise VerifyLedgerError("ledger write failed") from exc

    # ---- API
    def initialize(self) -> None:
        """Explicit first enrollment: create an empty ledger; refuses if one already exists."""
        with self._locked() as dir_fd:
            self._write(dir_fd, {"schema_version": 1, "ledger_kind": LEDGER_KIND, "chains": {}}, create_only=True)

    def attempts_started(self, chain_id: str) -> int:
        with self._locked() as dir_fd:
            return int(self._load(dir_fd)["chains"].get(chain_id, {}).get("attempts_started", 0))

    def reserve(self, chain_id: str, *, claimed_attempt: int | None = None) -> int | None:
        """Admit one more run: returns its 0-based attempt number, or `None` when the budget is spent.

        `claimed_attempt` is only ever *compared*, atomically under the same lock: a value that is not an int,
        or is not the ledger's own count, raises `VerifyLedgerClaimMismatch` and spends nothing."""
        if not isinstance(chain_id, str) or not _CHAIN_ID_RE.match(chain_id):
            raise VerifyLedgerError("invalid chain id")
        with self._locked() as dir_fd:
            doc = self._load(dir_fd)
            rec = doc["chains"].get(chain_id) or {"attempts_started": 0, "receipts": {}}
            attempt = rec["attempts_started"]
            if claimed_attempt is not None and (
                isinstance(claimed_attempt, bool) or not isinstance(claimed_attempt, int) or claimed_attempt != attempt
            ):
                raise VerifyLedgerClaimMismatch("claimed attempt differs from the ledger's count")
            if attempt > MAX_RETRIES:
                return None
            rec["attempts_started"] = attempt + 1
            doc["chains"][chain_id] = rec
            self._write(dir_fd, doc, create_only=False)
            return int(attempt)

    def record_receipt(self, chain_id: str, attempt: int, receipt_sha256: str) -> None:
        if (
            not isinstance(chain_id, str)
            or not _CHAIN_ID_RE.match(chain_id)
            or isinstance(attempt, bool)
            or not isinstance(attempt, int)
            or not isinstance(receipt_sha256, str)
            or not _SHA256_RE.match(receipt_sha256)
        ):
            raise VerifyLedgerError("invalid receipt record")
        with self._locked() as dir_fd:
            doc = self._load(dir_fd)
            rec = doc["chains"].get(chain_id)
            if rec is None or not 0 <= attempt < rec["attempts_started"]:
                raise VerifyLedgerError("receipt for an attempt that was never reserved")
            if attempt in rec["receipts"].values():
                raise VerifyLedgerError("a receipt is already recorded for this attempt")
            rec["receipts"][receipt_sha256] = attempt
            self._write(dir_fd, doc, create_only=False)


@dataclass(frozen=True)
class TrustedVerifyOutcome:
    result: VerifyPatchResult
    receipt: bytes | None = None
    receipt_sha256: str | None = None


def _refused(code: str, verdict: Verdict = Verdict.FAILED, attempt: int = 0) -> TrustedVerifyOutcome:
    return TrustedVerifyOutcome(_early(attempt, "PRE", verdict, code))


def _manifest_identity_matches(custody: TrustedVerifyPatchCustody) -> bool:
    """The Job A manifest the verifier just bound must say exactly what the receipt is about to claim."""
    try:
        manifest = Path(custody.job_a_manifest_path)
        raw = _read_regular_nofollow(manifest.parent.resolve(strict=True), manifest.name, max_bytes=MAX_MANIFEST_BYTES)
        doc = json.loads(raw.decode("utf-8"))
    except (ReleaseJobAError, OSError, RuntimeError, ValueError):
        return False
    return (
        isinstance(doc, dict)
        and _sha(raw) == custody.job_b_handoff_manifest_sha256
        and doc.get("site_repo") == custody.site_repo
        and doc.get("head_commit") == custody.head_commit
        and doc.get("head_tree") == custody.head_tree
        and doc.get("job_a_run_id") == custody.job_a_run_id
        and doc.get("site_lock_sha256") == custody.site_lock_sha256
    )


def _home_resolver(mapping: Mapping[str, str]) -> Callable[[str], str | None]:
    frozen = dict(mapping)
    return lambda user: frozen.get(user)


def run_trusted_verify_patch(
    custody: TrustedVerifyPatchCustody,
    *,
    ledger_path: Path | str,
    signer: Any,
    claimed_attempt: int | None = None,
    now: datetime.datetime | None = None,
    ttl_seconds: int = DEFAULT_RECEIPT_TTL_SECONDS,
) -> TrustedVerifyOutcome:
    """Run `V1`-`V4` with a ledger-owned retry counter and sign a receipt over the verdict.

    `claimed_attempt` exists only so a proposer-supplied count can be *rejected*: it is never used as the
    counter, and any value other than the ledger's own current count is refused atomically before any work.
    A receipt is issued for every verdict that ran (the release gate refuses all but `VERIFIED`); none is
    issued when the budget is spent, the ledger is unusable or the run itself could not complete.  A
    `VERIFIED` verdict is only returned when the Job A manifest it bound states exactly the release identity
    (`site_repo`, `head_commit`, `head_tree`, `job_a_run_id`, `site.lock` digest) the receipt will claim.
    """
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 60 <= ttl_seconds <= MAX_RECEIPT_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be within [60, {MAX_RECEIPT_TTL_SECONDS}]")
    oracle, oracle_digest = _pinned_oracle(custody.oracle_id)  # caller bug => raises before any attempt is spent
    commitment = custody.commitment_sha256()
    chain = custody.chain_id()
    try:
        attempt = VerifyAttemptLedger(ledger_path).reserve(chain, claimed_attempt=claimed_attempt)
    except VerifyLedgerClaimMismatch:
        return _refused("E_RETRY_BUDGET_EXCEEDED")
    except VerifyLedgerError:
        return _refused("E_INTERNAL_ERROR", Verdict.INCONCLUSIVE)
    if attempt is None:
        return _refused("E_RETRY_BUDGET_EXCEEDED")

    result = verify_patch(
        baseline_tendcf_snapshot=custody.baseline_tendcf_snapshot,
        expected_baseline_snapshot_sha256=custody.expected_baseline_snapshot_sha256,
        base_site_dir=custody.base_site_dir,
        candidate_site_dir=custody.candidate_site_dir,
        target=custody.target,
        oracle=oracle,
        approved_coordinates=custody.approved_coordinates,
        approved_baseline_goals=custody.baseline_goals_doc(),
        approved_coverage_changes=custody.approved_coverage_changes,
        approved_source_changes=custody.approved_source_changes,
        approved_baseline_head_tree=custody.approved_baseline_head_tree,
        job_a_manifest_path=custody.job_a_manifest_path,
        job_b_handoff_manifest_sha256=custody.job_b_handoff_manifest_sha256,
        expected_head_commit=custody.head_commit,
        fleet_manifest_relpath=custody.fleet_manifest_relpath,
        site_lock_relpath=custody.site_lock_relpath,
        input_cache=custody.input_cache,
        pw_dir_resolver=_home_resolver(custody.fallback_home_dirs) if custody.fallback_home_dirs else None,
        pw_dir_resolvers={h: _home_resolver(m) for h, m in custody.host_home_dirs.items()} or None,
        extra_state_dirs=custody.extra_state_dirs,
        attempt=attempt,
    )
    if result.attempt != attempt:  # e.g. an early refusal that reports attempt 0: the receipt carries the ledger's number
        result = replace(result, attempt=attempt)
    if result.verdict is Verdict.VERIFIED and not _manifest_identity_matches(custody):
        failed = GateResult("V4", Verdict.FAILED, (TypedDiagnostic(gate="V4", code="E_V4_JOB_A_MANIFEST_MISMATCH"),))
        result = replace(
            result, verdict=Verdict.FAILED, gates=tuple(g for g in result.gates if g.gate != "V4") + (failed,)
        )

    current = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    by_slug = result.digests.get("candidate_goal_sha256_by_slug") or {}
    body: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "attestation_kind": RECEIPT_KIND,
        "site_repo": custody.site_repo,
        "head_commit": custody.head_commit,
        "head_tree": custody.head_tree,
        "job_a_run_id": custody.job_a_run_id,
        "site_lock_sha256": custody.site_lock_sha256,
        "job_a_manifest_sha256": custody.job_b_handoff_manifest_sha256,
        "previous_release_version": custody.previous_release_version,
        "baseline_head_tree": custody.approved_baseline_head_tree,
        "baseline_goals": custody.baseline_goals_doc(),
        "candidate_goals": {
            slug: {"host_key": result.candidate_host_keys.get(slug, ""), "sha256": by_slug[slug]} for slug in sorted(by_slug)
        },
        "custody_sha256": commitment,
        "oracle_sha256": oracle_digest,
        "proposer_key_ids": list(custody.proposer_key_ids),
        "chain_id": chain,
        "attempt": attempt,
        "verdict": result.verdict.value,
        "gates": {g.gate: g.verdict.value for g in result.gates},
        "result_sha256": _sha(result.to_json_bytes()),
        "issued_at": current.strftime(_TS_FMT),
        "expires_at": (current + datetime.timedelta(seconds=ttl_seconds)).strftime(_TS_FMT),
        "signer": signer.keyid,
        "sig_alg": "ed25519",
    }
    signature = signer.sign(rfc8785.dumps(body))
    if not isinstance(signature, str):
        raise TypeError("signer.sign must return the signature string")
    body["signature"] = signature
    raw = rfc8785.dumps(body)
    receipt_sha = _sha(raw)
    try:
        VerifyAttemptLedger(ledger_path).record_receipt(chain, attempt, receipt_sha)
    except VerifyLedgerError:
        return TrustedVerifyOutcome(result)  # unrecorded receipts are never released
    return TrustedVerifyOutcome(result, raw, receipt_sha)
