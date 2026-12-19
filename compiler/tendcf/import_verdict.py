"""D-b executable Nix/Guile recipe static scanner, immutable snapshot evaluator, and advisory verdict store.

Implements Step 6c decision D-b (`docs/architecture/change-process.md` §2 rule 7,
§6 gate 2; `docs/architecture/plugin-layout.md` §4 "Frontend inputs are code"):

  - **No Guix/Guile frontend:** refuses `"guile"` / `"guix"` fail-closed until a
    sandbox design exists (`plugin-layout.md` §4 item 4).
  - **Whole-tree dir-fd digest + fail-closed Nix static scan + immutable snapshot
    (zero TOCTOU):** walks the complete `-I RECIPE_DIR` tree in one dir-fd pass
    (`O_DIRECTORY | O_NOFOLLOW`, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, refusing
    all symlinks and special files), hashes those exact bytes into the Git tree
    digest (40-hex SHA-1 or 64-hex SHA-256), scans all `.nix` files plus the
    explicit entrypoint and every statically resolved transitive `import` target
    regardless of filename extension using an explicit `builtins.*` allowlist
    and fail-closed syntax checks (`O(n)` tokenizer with hard token budget), and
    materializes a private read-only (`0500`/`0400`) snapshot for evaluation so
    concurrent edits to the mutable source tree cannot alter evaluated bytes.
  - **Advisory verdict enforcement (`H6`, `H7`):**
    - Recorded verdicts in canonical RFC 8785 `import-verdicts.json` are
      advisory: `verify_recipe_verdict` ALWAYS re-computes the dir-fd tree
      digest and re-runs the deterministic static scan live.
    - Self-asserted `ceremony_override` entries in JSON NEVER authenticate
      themselves: negative results (failed static scan or rejecting AI review)
      are unconditionally refused unless an independent Gate 5
      `ceremony_verifier` callback authenticates the override for that exact
      tree digest.
    - Under `strict_release=True` (Job B′), stored `"ai_review": {"status":
      "accept"}` is NEVER trusted: a fresh `live_ai_reviewer(live_scan)` run is
      required on the verified digest (else fail closed).
  - **Concurrent recording safety (`M4`):** `update_import_verdicts_atomic`
    serializes load-modify-save under an exclusive `flock` lock file inside a
    verified private `0700`/ACL-free parent directory.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import shutil
import stat
import tempfile
import threading
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785

from .input_cache import (
    MAX_CACHED_TREE_DEPTH,
    MAX_CACHED_TREE_ENTRIES,
    MAX_CACHED_TREE_FILE_BYTES,
    MAX_CACHED_TREE_TOTAL_BYTES,
    MAX_TREE_COMPONENT_BYTES,
    InputCacheError,
    _assert_private_writer_fd,
    _git_blob_digest,
    _git_tree_digest,
    _iter_dir_fd_names_bounded,
)
from .lockfile import (
    GIT_HASH_RE,
    LockfileError,
    _check_depth_and_nfc,
    _reject_duplicate_keys,
    open_trusted_child_dir_fd,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
)
from .sitemodel import Schemas
from .trust_root import DEFAULT_WITHOUT_AI, validate_without_ai_mode

VERDICTS_SCHEMA_VERSION = 1
MAX_VERDICTS_BYTES = 1 * 1024 * 1024
MAX_VERDICTS_DEPTH = 16

from . import _nix_static_scan as _NIX_SCAN  # byte-identical to tools/nix_static_scan.py (tested in CI)

STATIC_SCANNER_VERSION = _NIX_SCAN.STATIC_SCANNER_VERSION
MAX_FINDINGS_PER_SCAN = _NIX_SCAN.MAX_FINDINGS_PER_SCAN
MAX_TOKENS_PER_FILE = _NIX_SCAN.MAX_TOKENS_PER_FILE

_SUPPORTED_HASH_ALGS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256}

_ALLOWED_PURE_BUILTINS = _NIX_SCAN._ALLOWED_PURE_BUILTINS
_ALLOWED_STATIC_PATH_BUILTINS = _NIX_SCAN._ALLOWED_STATIC_PATH_BUILTINS
_FORBIDDEN_BARE_IDENTS = _NIX_SCAN._FORBIDDEN_BARE_IDENTS
_EXACT_URI_SCHEMES = _NIX_SCAN._EXACT_URI_SCHEMES
_SEARCH_PATH_RE = _NIX_SCAN._SEARCH_PATH_RE
_MARKER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}\Z")
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

_PATH_CHARS = _NIX_SCAN._PATH_CHARS
_IDENT_START_CHARS = _NIX_SCAN._IDENT_START_CHARS
_IDENT_CONT_CHARS = _NIX_SCAN._IDENT_CONT_CHARS
_DIGIT_CHARS = _NIX_SCAN._DIGIT_CHARS
_URI_SCHEME_CONT_CHARS = _NIX_SCAN._URI_SCHEME_CONT_CHARS
_URI_BODY_CHARS = _NIX_SCAN._URI_BODY_CHARS
_MAX_URI_SCHEME_LEN = _NIX_SCAN._MAX_URI_SCHEME_LEN
_EXPR_START_OPS = _NIX_SCAN._EXPR_START_OPS
_EXPR_START_KEYWORDS = _NIX_SCAN._EXPR_START_KEYWORDS
_SAFE_POST_PATH_OPS = _NIX_SCAN._SAFE_POST_PATH_OPS
_SAFE_POST_PATH_KEYWORDS = _NIX_SCAN._SAFE_POST_PATH_KEYWORDS

_is_word_char = _NIX_SCAN._is_word_char
_contains_forbidden_uri_scheme = _NIX_SCAN._contains_forbidden_uri_scheme
StaticScanFinding = _NIX_SCAN.StaticScanFinding
_NixTok = _NIX_SCAN._NixTok
_tokenize_nix = _NIX_SCAN._tokenize_nix
_is_safe_static_rel_path = _NIX_SCAN._is_safe_static_rel_path
_scan_nix_source_with_imports = _NIX_SCAN._scan_nix_source_with_imports
scan_nix_source = _NIX_SCAN.scan_nix_source
_resolve_static_import_relpath = _NIX_SCAN._resolve_static_import_relpath


class ImportVerdictError(LockfileError):
    """D-b recipe scan, verdict store, or verdict verification failed closed."""


@dataclass(frozen=True)
class StaticScanResult:
    frontend: str
    tree: str
    hash_alg: str
    scanned_nix_files: tuple[str, ...]
    findings: tuple[StaticScanFinding, ...]
    scanner_version: int = STATIC_SCANNER_VERSION
    verified_files: tuple[tuple[str, bytes], ...] = field(default=(), repr=False, compare=False)

    @property
    def ok(self) -> bool:
        return len(self.findings) == 0

    @property
    def status(self) -> str:
        return "pass" if self.ok else "fail"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "scanner_version": self.scanner_version,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class AIReviewRecord:
    status: str  # "accept" | "reject" | "unavailable"
    reviewer: str | None
    summary: str
    without_ai_mode: str | None
    human_ack: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reviewer": self.reviewer,
            "summary": self.summary,
            "without_ai_mode": self.without_ai_mode,
            "human_ack": self.human_ack,
        }


@dataclass(frozen=True)
class CeremonyOverrideRecord:
    marker_id: str
    bound_tree: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "marker_id": self.marker_id,
            "bound_tree": self.bound_tree,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class RecipeVerdict:
    frontend: str
    tree: str
    static_scan_status: str
    scanner_version: int
    static_scan_findings: tuple[StaticScanFinding, ...]
    ai_review: AIReviewRecord
    recorded_at: str
    input_name: str | None = None
    namespace: str | None = None
    ceremony_override: CeremonyOverrideRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "frontend": self.frontend,
            "tree": self.tree,
            "static_scan": {
                "status": self.static_scan_status,
                "scanner_version": self.scanner_version,
                "findings": [f.to_dict() for f in self.static_scan_findings],
            },
            "ai_review": self.ai_review.to_dict(),
            "recorded_at": self.recorded_at,
        }
        if self.input_name is not None:
            out["input_name"] = self.input_name
        if self.namespace is not None:
            out["namespace"] = self.namespace
        if self.ceremony_override is not None:
            out["ceremony_override"] = self.ceremony_override.to_dict()
        return out


@dataclass(frozen=True)
class ImportVerdictStore:
    verdicts: dict[str, RecipeVerdict]
    schema_version: int = VERDICTS_SCHEMA_VERSION
    path: Path | None = None
    sha256: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdicts": {k: self.verdicts[k].to_dict() for k in sorted(self.verdicts.keys())},
        }

    def canonical_bytes(self) -> bytes:
        return rfc8785.dumps(self.to_canonical_dict())


@dataclass(frozen=True)
class VerdictCheckResult:
    accepted: bool
    tree: str
    frontend: str
    live_scan: StaticScanResult
    verdict: RecipeVerdict
    effective_ai_review: AIReviewRecord
    advisory_ai_verdict: bool = True
    overridden: bool = False
    needs_ai_rescan: bool = False
    warnings: tuple[str, ...] = ()


def validate_recipe_frontend(frontend: str) -> str:
    """Enforce supported executable recipe frontends (Guix/Guile refused fail-closed)."""
    if not isinstance(frontend, str) or not frontend.strip():
        raise ImportVerdictError("recipe frontend must be a non-empty string")
    norm = frontend.strip().lower()
    if norm in ("guile", "guix"):
        raise ImportVerdictError(
            f"REFUSED: {norm!r} executable recipes have no sandbox design and are forbidden "
            "(docs/architecture/plugin-layout.md §4 item 4)"
        )
    if norm != "nix":
        raise ImportVerdictError(
            f"REFUSED: unsupported executable recipe frontend {frontend!r} (only 'nix' is permitted)"
        )
    return norm


def _normalize_reviewer_family(model_id: str | None) -> str:
    """Lazy import of canonical family normalizer to avoid `import_verdict <-> ai_reviewer` cycle."""
    from .prechange_review import normalize_model_family

    return normalize_model_family(model_id)


def validate_allowed_reviewer_families(
    allowed_reviewer_families: Iterable[str] | None,
    *,
    label: str = "allowed_reviewer_families",
) -> frozenset[str] | None:
    """Validate a CI-fixed canonical model-family allowlist for strict D-b AI review (`E7`).

    Returns ``None`` when omitted. When supplied, must be a non-empty iterable of
    strictly lowercase, duplicate-free, canonical ASCII model-family identifiers
    recognized by ``prechange_review.normalize_model_family`` (for example
    ``"openai"``, ``"anthropic"``, ``"google"``, ``"xai"``). Uppercase/mixed-case
    variants, duplicates, non-canonical aliases, raw model IDs, empty allowlists,
    bare strings, and unknown values fail closed.
    """
    if allowed_reviewer_families is None:
        return None
    if isinstance(allowed_reviewer_families, (str, bytes, bytearray)):
        raise ImportVerdictError(
            f"REFUSED: {label} must be an iterable of canonical family names, not a bare string"
        )
    families: set[str] = set()
    for raw in allowed_reviewer_families:
        if (
            not isinstance(raw, str)
            or not raw.isascii()
            or raw != raw.strip()
            or raw != raw.lower()
        ):
            raise ImportVerdictError(
                f"REFUSED: {label} contains invalid non-canonical family entry {raw!r} "
                "(must be strictly lowercase ASCII without surrounding whitespace)"
            )
        fam = _normalize_reviewer_family(raw)
        if fam == "unknown" or raw != fam:
            raise ImportVerdictError(
                f"REFUSED: {label} entry {raw!r} is not a canonical model family name "
                "(expected canonical family such as 'openai', 'anthropic', 'google', or 'xai')"
            )
        if fam in families:
            raise ImportVerdictError(
                f"REFUSED: {label} contains duplicate family entry {raw!r}"
            )
        families.add(fam)
    if not families:
        raise ImportVerdictError(
            f"REFUSED: {label} must not be empty when configured (fail-closed)"
        )
    return frozenset(families)


def _read_tree_and_scan_single_pass(
    recipe_dir: Path,
    *,
    frontend: str = "nix",
    hash_alg: str = "sha1",
    entry_relpath: str | None = None,
) -> tuple[StaticScanResult, dict[str, tuple[bytes, int]], list[str]]:
    """Single-pass dir-fd reader + Git tree hasher + transitive Nix scanner.

    Returns `(StaticScanResult, files_map {relpath: (raw_bytes, mode)}, sorted_dirs)`.
    Every file byte in `files_map` is the EXACT byte sequence hashed and scanned.
    """
    norm_fe = validate_recipe_frontend(frontend)
    if hash_alg not in _SUPPORTED_HASH_ALGS:
        raise ImportVerdictError(
            f"unsupported hash algorithm {hash_alg!r} (expected 'sha1' or 'sha256')"
        )
    hash_fn = _SUPPORTED_HASH_ALGS[hash_alg]

    root_fd, resolved_root = open_trusted_dir_fd(
        recipe_dir, label="recipe directory", nofollow=True
    )
    file_count = 0
    total_bytes = 0
    files_map: dict[str, tuple[bytes, int]] = {}
    dirs_list: list[str] = []

    def _walk(dir_fd: int, rel_prefix: str, depth: int) -> bytes:
        nonlocal file_count, total_bytes
        if depth > MAX_CACHED_TREE_DEPTH:
            raise ImportVerdictError(
                f"recipe directory {resolved_root}: exceeds maximum depth {MAX_CACHED_TREE_DEPTH}"
            )
        names = _iter_dir_fd_names_bounded(
            dir_fd,
            display_dir=resolved_root / rel_prefix if rel_prefix else resolved_root,
            label=f"recipe directory {resolved_root}",
            remaining_budget=MAX_CACHED_TREE_ENTRIES - file_count,
        )
        entries: list[tuple[bytes, bytes, bytes]] = []
        for name in names:
            if name in (".", "..") or "/" in name or "\x00" in name:
                raise ImportVerdictError(
                    f"recipe directory {resolved_root}: invalid entry name {name!r}"
                )
            name_b = os.fsencode(name)
            if len(name_b) > MAX_TREE_COMPONENT_BYTES:
                raise ImportVerdictError(
                    f"recipe directory {resolved_root}: filename {name!r} exceeds "
                    f"{MAX_TREE_COMPONENT_BYTES} bytes"
                )
            rel_path = f"{rel_prefix}/{name}" if rel_prefix else name
            disp = resolved_root / rel_path
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                raise ImportVerdictError(f"cannot stat recipe entry {disp}: {exc}") from exc

            if stat.S_ISLNK(st.st_mode):
                raise ImportVerdictError(
                    f"REFUSED: recipe tree contains symlink {disp} "
                    "(plugin-layout.md §4 item 1.1 refuses symlinks in recipe trees)"
                )

            if stat.S_ISDIR(st.st_mode):
                file_count += 1
                if file_count > MAX_CACHED_TREE_ENTRIES:
                    raise ImportVerdictError(
                        f"recipe directory {resolved_root}: exceeds {MAX_CACHED_TREE_ENTRIES} entries"
                    )
                dirs_list.append(rel_path)
                child_fd = open_trusted_child_dir_fd(
                    dir_fd,
                    name,
                    display_path=disp,
                    label=f"recipe subdirectory {rel_path}",
                    nofollow=True,
                )
                try:
                    sub_digest = _walk(child_fd, rel_path, depth + 1)
                finally:
                    os.close(child_fd)
                entries.append((b"40000", name_b, sub_digest))
            elif stat.S_ISREG(st.st_mode):
                file_count += 1
                if file_count > MAX_CACHED_TREE_ENTRIES:
                    raise ImportVerdictError(
                        f"recipe directory {resolved_root}: exceeds {MAX_CACHED_TREE_ENTRIES} entries"
                    )
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                try:
                    fd = os.open(name, flags, dir_fd=dir_fd)
                except OSError as exc:
                    raise ImportVerdictError(f"cannot open recipe file {disp}: {exc}") from exc
                try:
                    st_f = os.fstat(fd)
                    if not stat.S_ISREG(st_f.st_mode):
                        raise ImportVerdictError(f"recipe entry is not a regular file: {disp}")
                    if st_f.st_size > MAX_CACHED_TREE_FILE_BYTES:
                        raise ImportVerdictError(
                            f"recipe file {disp} exceeds {MAX_CACHED_TREE_FILE_BYTES} bytes"
                        )
                    chunks: list[bytes] = []
                    read_sz = 0
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        read_sz += len(chunk)
                        if read_sz > MAX_CACHED_TREE_FILE_BYTES:
                            raise ImportVerdictError(
                                f"recipe file {disp} grew past {MAX_CACHED_TREE_FILE_BYTES} bytes"
                            )
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                    is_exec = bool(st_f.st_mode & stat.S_IXUSR)
                    mode_b = b"100755" if is_exec else b"100644"
                finally:
                    os.close(fd)

                total_bytes += len(raw)
                if total_bytes > MAX_CACHED_TREE_TOTAL_BYTES:
                    raise ImportVerdictError(
                        f"recipe directory {resolved_root}: exceeds {MAX_CACHED_TREE_TOTAL_BYTES} bytes"
                    )
                entries.append((mode_b, name_b, _git_blob_digest(raw, hash_fn)))
                files_map[rel_path] = (raw, 0o500 if is_exec else 0o400)
            else:
                raise ImportVerdictError(
                    f"REFUSED: recipe tree contains unsupported non-regular entry {disp}"
                )
        return _git_tree_digest(entries, hash_fn)

    try:
        tree_hex = _walk(root_fd, "", 0).hex()
    except InputCacheError as exc:
        raise ImportVerdictError(str(exc)) from exc
    finally:
        os.close(root_fd)

    # Delegate to shared pure-stdlib `tools/nix_static_scan.py` (H4 parity across compiler & release gates).
    raw_bytes_only = {k: v[0] for k, v in files_map.items()}
    try:
        scanned_files, all_findings = _NIX_SCAN.scan_nix_files_map(
            raw_bytes_only, set(dirs_list), entry_relpath=entry_relpath
        )
    except ValueError as exc:
        raise ImportVerdictError(
            f"recipe entrypoint {entry_relpath!r} is not a regular file inside {resolved_root}"
        ) from exc

    scan_result = StaticScanResult(
        frontend=norm_fe,
        tree=tree_hex,
        hash_alg=hash_alg,
        scanned_nix_files=scanned_files,
        findings=all_findings,
        verified_files=tuple(sorted((k, v[0]) for k, v in files_map.items())),
    )
    return scan_result, files_map, sorted(dirs_list)


def scan_recipe_tree_dir(
    recipe_dir: Path,
    *,
    frontend: str = "nix",
    hash_alg: str = "sha1",
    entry_relpath: str | None = None,
) -> StaticScanResult:
    """Single-pass dir-fd Git tree hasher + fail-closed transitive Nix static scanner."""
    res, _, _ = _read_tree_and_scan_single_pass(
        recipe_dir, frontend=frontend, hash_alg=hash_alg, entry_relpath=entry_relpath
    )
    return res


# ---------------------------------------------------------------------------
# Canonical JCS import-verdicts store & flock-serialized RMW
# ---------------------------------------------------------------------------


def _parse_verdicts_bytes(
    raw: bytes,
    path: Path,
    *,
    schemas: Schemas | None = None,
) -> ImportVerdictStore:
    if len(raw) > MAX_VERDICTS_BYTES:
        raise ImportVerdictError(f"{path}: size {len(raw)} exceeds maximum {MAX_VERDICTS_BYTES}")
    if raw.endswith((b"\n", b"\r")):
        raise ImportVerdictError(
            f"{path}: canonical RFC 8785 import-verdicts store must not have a trailing newline"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ImportVerdictError(f"{path}: invalid UTF-8: {exc}") from exc
    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, LockfileError) as exc:
        raise ImportVerdictError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ImportVerdictError(f"{path}: root must be a JSON object")

    _check_depth_and_nfc(data, max_depth=MAX_VERDICTS_DEPTH, path=path)

    try:
        canonical = rfc8785.dumps(data)
    except Exception as exc:
        raise ImportVerdictError(f"{path}: cannot serialize canonical RFC 8785 JSON: {exc}") from exc
    if raw != canonical:
        raise ImportVerdictError(f"{path}: bytes are not canonical RFC 8785 (JCS) JSON")

    if schemas is not None:
        errs = schemas.errors("import-verdicts.schema.json", data)
        if errs:
            raise ImportVerdictError(f"{path}: " + "; ".join(errs))

    extra_top = sorted(set(data.keys()) - {"schema_version", "verdicts"})
    if extra_top:
        raise ImportVerdictError(f"{path}: unexpected top-level fields: {', '.join(extra_top)}")
    sv = data.get("schema_version")
    if isinstance(sv, bool) or sv != VERDICTS_SCHEMA_VERSION:
        raise ImportVerdictError(
            f"{path}: schema_version must be {VERDICTS_SCHEMA_VERSION}, got {sv!r}"
        )
    vmap = data.get("verdicts")
    if not isinstance(vmap, dict):
        raise ImportVerdictError(f"{path}: missing required 'verdicts' object")

    parsed: dict[str, RecipeVerdict] = {}
    for key, entry in vmap.items():
        if not isinstance(key, str) or not GIT_HASH_RE.match(key):
            raise ImportVerdictError(f"{path}: invalid verdict tree key {key!r}")
        if not isinstance(entry, dict):
            raise ImportVerdictError(f"{path}: verdict {key!r} must be an object")
        fe = entry.get("frontend")
        if fe != "nix":
            raise ImportVerdictError(f"{path}: verdict {key!r} frontend must be 'nix' (got {fe!r})")
        tree_val = entry.get("tree")
        if not isinstance(tree_val, str) or tree_val != key:
            raise ImportVerdictError(
                f"{path}: verdict {key!r} tree field {tree_val!r} does not match key"
            )
        scan_obj = entry.get("static_scan")
        if not isinstance(scan_obj, dict):
            raise ImportVerdictError(f"{path}: verdict {key!r} missing static_scan")
        scan_status = scan_obj.get("status")
        if scan_status not in ("pass", "fail"):
            raise ImportVerdictError(f"{path}: verdict {key!r} invalid static_scan.status")
        scanner_ver = scan_obj.get("scanner_version")
        if isinstance(scanner_ver, bool) or scanner_ver != STATIC_SCANNER_VERSION:
            raise ImportVerdictError(
                f"{path}: verdict {key!r} unsupported scanner_version {scanner_ver!r}"
            )
        raw_findings = scan_obj.get("findings")
        if not isinstance(raw_findings, list):
            raise ImportVerdictError(f"{path}: verdict {key!r} static_scan.findings must be a list")
        if scan_status == "pass" and raw_findings:
            raise ImportVerdictError(f"{path}: verdict {key!r} pass scan must have empty findings")
        if scan_status == "fail" and not raw_findings:
            raise ImportVerdictError(f"{path}: verdict {key!r} fail scan must have findings")
        findings_t: list[StaticScanFinding] = []
        for f in raw_findings:
            if not isinstance(f, dict):
                raise ImportVerdictError(f"{path}: verdict {key!r} invalid finding entry")
            ln = f.get("line")
            if isinstance(ln, bool) or not isinstance(ln, int) or ln < 1:
                raise ImportVerdictError(f"{path}: verdict {key!r} invalid finding line")
            findings_t.append(
                StaticScanFinding(
                    rule=str(f["rule"]),
                    file=str(f["file"]),
                    line=ln,
                    detail=str(f["detail"]),
                )
            )

        ai_obj = entry.get("ai_review")
        if not isinstance(ai_obj, dict):
            raise ImportVerdictError(f"{path}: verdict {key!r} missing ai_review")
        ai_status = ai_obj.get("status")
        if ai_status not in ("accept", "reject", "unavailable"):
            raise ImportVerdictError(f"{path}: verdict {key!r} invalid ai_review.status {ai_status!r}")
        ai_reviewer = ai_obj.get("reviewer")
        ai_summary = ai_obj.get("summary")
        ai_wmode = ai_obj.get("without_ai_mode")
        ai_ack = ai_obj.get("human_ack")
        if not isinstance(ai_summary, str) or not ai_summary:
            raise ImportVerdictError(f"{path}: verdict {key!r} ai_review.summary required")
        if not isinstance(ai_ack, bool):
            raise ImportVerdictError(f"{path}: verdict {key!r} ai_review.human_ack must be bool")
        if ai_status == "unavailable":
            if ai_reviewer is not None or ai_wmode not in ("require-human-ack", "warn"):
                raise ImportVerdictError(
                    f"{path}: verdict {key!r} unavailable ai_review requires reviewer=null "
                    "and without_ai_mode in ('require-human-ack', 'warn')"
                )
        else:
            if not isinstance(ai_reviewer, str) or not ai_reviewer or ai_wmode is not None or ai_ack:
                raise ImportVerdictError(
                    f"{path}: verdict {key!r} {ai_status} ai_review requires reviewer string, "
                    "without_ai_mode=null, human_ack=false"
                )

        override_rec: CeremonyOverrideRecord | None = None
        ov_obj = entry.get("ceremony_override")
        if ov_obj is not None:
            if not isinstance(ov_obj, dict):
                raise ImportVerdictError(f"{path}: verdict {key!r} invalid ceremony_override")
            mid = ov_obj.get("marker_id")
            btree = ov_obj.get("bound_tree")
            reason = ov_obj.get("reason")
            if not isinstance(mid, str) or not _MARKER_ID_RE.match(mid):
                raise ImportVerdictError(f"{path}: verdict {key!r} invalid ceremony_override.marker_id")
            if not isinstance(btree, str) or btree != key:
                raise ImportVerdictError(
                    f"{path}: verdict {key!r} ceremony_override.bound_tree {btree!r} does not match tree"
                )
            if not isinstance(reason, str) or not reason:
                raise ImportVerdictError(f"{path}: verdict {key!r} ceremony_override.reason required")
            override_rec = CeremonyOverrideRecord(marker_id=mid, bound_tree=btree, reason=reason)

        rec_at = entry.get("recorded_at")
        if not isinstance(rec_at, str) or not _RFC3339_UTC_RE.match(rec_at):
            raise ImportVerdictError(f"{path}: verdict {key!r} invalid recorded_at {rec_at!r}")

        parsed[key] = RecipeVerdict(
            frontend=fe,
            tree=tree_val,
            static_scan_status=scan_status,
            scanner_version=scanner_ver,
            static_scan_findings=tuple(findings_t),
            ai_review=AIReviewRecord(
                status=ai_status,
                reviewer=ai_reviewer,
                summary=ai_summary,
                without_ai_mode=ai_wmode,
                human_ack=ai_ack,
            ),
            recorded_at=rec_at,
            input_name=entry.get("input_name"),
            namespace=entry.get("namespace"),
            ceremony_override=override_rec,
        )

    return ImportVerdictStore(
        verdicts=parsed,
        schema_version=VERDICTS_SCHEMA_VERSION,
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def _load_import_verdicts_in_fd(
    parent_fd: int,
    parent_resolved: Path,
    filename: str,
    *,
    schemas: Schemas | None = None,
    allow_missing: bool = False,
) -> ImportVerdictStore:
    disp = parent_resolved / filename
    try:
        raw = read_regular_file_from_dir_fd(
            parent_fd,
            filename,
            display_path=disp,
            max_bytes=MAX_VERDICTS_BYTES,
            label="import verdicts store",
        )
    except LockfileError as exc:
        if allow_missing:
            try:
                os.lstat(filename, dir_fd=parent_fd)
            except FileNotFoundError:
                return ImportVerdictStore(verdicts={}, path=disp, sha256=None)
        raise ImportVerdictError(str(exc)) from exc
    return _parse_verdicts_bytes(raw, disp, schemas=schemas)


def load_import_verdicts(
    path: Path,
    *,
    schemas: Schemas | None = None,
    allow_missing: bool = False,
) -> ImportVerdictStore:
    """Load canonical `import-verdicts.json` via pinned parent dir-fd."""
    raw_path = Path(path)
    if "\x00" in str(raw_path):
        raise ImportVerdictError("verdicts path must not contain NUL bytes")
    parent_fd, parent_resolved = open_trusted_dir_fd(
        raw_path.parent, label="verdicts parent directory", nofollow=False
    )
    try:
        return _load_import_verdicts_in_fd(
            parent_fd, parent_resolved, raw_path.name, schemas=schemas, allow_missing=allow_missing
        )
    finally:
        os.close(parent_fd)


def _save_import_verdicts_in_fd(
    parent_fd: int,
    parent_resolved: Path,
    filename: str,
    store: ImportVerdictStore,
    *,
    schemas: Schemas | None = None,
) -> bytes:
    disp = parent_resolved / filename
    canonical = store.canonical_bytes()
    _parse_verdicts_bytes(canonical, disp, schemas=schemas)

    try:
        _assert_private_writer_fd(parent_fd, parent_resolved, expect_dir=True)
    except InputCacheError as exc:
        raise ImportVerdictError(str(exc)) from exc

    try:
        st_target = os.lstat(filename, dir_fd=parent_fd)
    except FileNotFoundError:
        st_target = None
    except OSError as exc:
        raise ImportVerdictError(f"cannot inspect {disp}: {exc}") from exc
    if st_target is not None and (stat.S_ISLNK(st_target.st_mode) or not stat.S_ISREG(st_target.st_mode)):
        raise ImportVerdictError(f"refusing non-regular/symlinked verdicts target {disp}")

    tmp_name = f".{filename}.tmp-{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
    try:
        view = memoryview(canonical)
        written = 0
        while written < len(view):
            written += os.write(tmp_fd, view[written:])
        os.fsync(tmp_fd)
    except BaseException:
        os.close(tmp_fd)
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    else:
        os.close(tmp_fd)
    try:
        os.rename(tmp_name, filename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    return canonical


_VERDICTS_THREAD_LOCK = threading.Lock()


@contextlib.contextmanager
def _verdicts_file_lock(path: Path) -> Iterator[tuple[int, Path, str]]:
    """Pin parent dir, verify exclusive `0700`/ACL-free boundary, and hold `.<name>.lock` via thread lock + `flock`."""
    raw_path = Path(path)
    if "\x00" in str(raw_path) or raw_path.name in ("", ".", ".."):
        raise ImportVerdictError(f"invalid verdicts file path: {path}")
    with _VERDICTS_THREAD_LOCK:
        parent_fd, parent_resolved = open_trusted_dir_fd(
            raw_path.parent, label="verdicts parent directory", nofollow=False
        )
        lock_fd: int | None = None
        try:
            try:
                _assert_private_writer_fd(parent_fd, parent_resolved, expect_dir=True)
            except InputCacheError as exc:
                raise ImportVerdictError(str(exc)) from exc
            lock_name = f".{raw_path.name}.lock"
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            for attempt in range(2):
                try:
                    lock_fd = os.open(lock_name, flags, 0o600, dir_fd=parent_fd)
                    break
                except FileNotFoundError:
                    if attempt == 0:
                        continue
                    raise
                except OSError as exc:
                    raise ImportVerdictError(
                        f"cannot open verdicts lock {parent_resolved / lock_name}: {exc}"
                    ) from exc
            assert lock_fd is not None
            try:
                _assert_private_writer_fd(lock_fd, parent_resolved / lock_name, expect_dir=False)
            except InputCacheError as exc:
                raise ImportVerdictError(str(exc)) from exc
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                _assert_private_writer_fd(parent_fd, parent_resolved, expect_dir=True)
            except InputCacheError as exc:
                raise ImportVerdictError(str(exc)) from exc
            yield parent_fd, parent_resolved, raw_path.name
        finally:
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
            os.close(parent_fd)


def save_import_verdicts(
    path: Path,
    store: ImportVerdictStore,
    *,
    schemas: Schemas | None = None,
) -> bytes:
    """Atomically write canonical RFC 8785 `import-verdicts.json` under exclusive `flock`."""
    with _verdicts_file_lock(path) as (parent_fd, parent_resolved, filename):
        return _save_import_verdicts_in_fd(
            parent_fd, parent_resolved, filename, store, schemas=schemas
        )


def update_import_verdicts_atomic(
    path: Path,
    mutator: Callable[[ImportVerdictStore], tuple[ImportVerdictStore, Any]],
    *,
    schemas: Schemas | None = None,
) -> tuple[ImportVerdictStore, Any]:
    """Serialize read-modify-write on `import-verdicts.json` under exclusive `flock` (`M4`)."""
    with _verdicts_file_lock(path) as (parent_fd, parent_resolved, filename):
        current = _load_import_verdicts_in_fd(
            parent_fd, parent_resolved, filename, schemas=schemas, allow_missing=True
        )
        new_store, extra = mutator(current)
        _save_import_verdicts_in_fd(
            parent_fd, parent_resolved, filename, new_store, schemas=schemas
        )
        return new_store, extra


def find_verdicts_needing_ai_rescan(store: ImportVerdictStore) -> tuple[RecipeVerdict, ...]:
    """Return all stored verdicts lacking an AI review (`plugin-layout.md` §4 item 5 trigger)."""
    return tuple(
        store.verdicts[k]
        for k in sorted(store.verdicts.keys())
        if store.verdicts[k].ai_review.status == "unavailable"
    )


def record_recipe_verdict(
    recipe_dir: Path,
    store: ImportVerdictStore,
    *,
    frontend: str = "nix",
    hash_alg: str = "sha1",
    entry_relpath: str | None = None,
    ai_status: str,
    ai_reviewer: str | None = None,
    ai_summary: str,
    without_ai: str = DEFAULT_WITHOUT_AI,
    human_ack: bool = False,
    ceremony_override: CeremonyOverrideRecord | None = None,
    input_name: str | None = None,
    namespace: str | None = None,
    recorded_at: str | None = None,
    rescan_pending_cb: Callable[[RecipeVerdict], AIReviewRecord | None] | None = None,
) -> tuple[ImportVerdictStore, RecipeVerdict, tuple[str, ...]]:
    """Scan `recipe_dir`, enforce D-b recording rules, update store, and trigger AI rescans."""
    validate_recipe_frontend(frontend)
    validate_without_ai_mode(without_ai)
    if ai_status not in ("accept", "reject", "unavailable"):
        raise ImportVerdictError(f"invalid ai_status {ai_status!r}")
    if not isinstance(ai_summary, str) or not ai_summary.strip():
        raise ImportVerdictError("ai_summary must be a non-empty string")

    live_scan = scan_recipe_tree_dir(
        recipe_dir, frontend=frontend, hash_alg=hash_alg, entry_relpath=entry_relpath
    )
    ts = recorded_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not _RFC3339_UTC_RE.match(ts):
        raise ImportVerdictError(f"invalid RFC 3339 UTC timestamp {ts!r}")

    if ceremony_override is not None:
        if not _MARKER_ID_RE.match(ceremony_override.marker_id):
            raise ImportVerdictError(
                f"invalid ceremony_override.marker_id {ceremony_override.marker_id!r}"
            )
        if not hmac.compare_digest(ceremony_override.bound_tree, live_scan.tree):
            raise ImportVerdictError(
                f"ceremony_override.bound_tree {ceremony_override.bound_tree!r} "
                f"does not match scanned recipe tree {live_scan.tree!r}"
            )

    warnings: list[str] = []
    if ai_status == "unavailable":
        if without_ai == "refuse":
            raise ImportVerdictError(
                "REFUSED: no AI reviewer reachable and external_import.without_ai is 'refuse' "
                "(plugin-layout.md §4 item 5)"
            )
        if without_ai == "require-human-ack" and not human_ack:
            raise ImportVerdictError(
                "REFUSED: no AI reviewer reachable and external_import.without_ai is "
                "'require-human-ack'; pass --human-ack after manual review "
                "(plugin-layout.md §4 item 5)"
            )
        if without_ai == "warn":
            warnings.append(
                f"WARNING: recording recipe tree {live_scan.tree[:12]} without AI review "
                "(external_import.without_ai=warn); next AI-enabled import will rescan"
            )
        ai_rec = AIReviewRecord(
            status="unavailable",
            reviewer=None,
            summary=ai_summary.strip(),
            without_ai_mode=without_ai,
            human_ack=bool(human_ack) if without_ai == "require-human-ack" else False,
        )
    else:
        if not isinstance(ai_reviewer, str) or not ai_reviewer.strip():
            raise ImportVerdictError(f"ai_reviewer is required when ai_status is {ai_status!r}")
        ai_rec = AIReviewRecord(
            status=ai_status,
            reviewer=ai_reviewer.strip(),
            summary=ai_summary.strip(),
            without_ai_mode=None,
            human_ack=False,
        )

    verdict = RecipeVerdict(
        frontend="nix",
        tree=live_scan.tree,
        static_scan_status=live_scan.status,
        scanner_version=live_scan.scanner_version,
        static_scan_findings=live_scan.findings,
        ai_review=ai_rec,
        recorded_at=ts,
        input_name=input_name,
        namespace=namespace,
        ceremony_override=ceremony_override,
    )

    updated = dict(store.verdicts)
    updated[verdict.tree] = verdict

    # Re-scan trigger (plugin-layout.md §4 item 5): when AI is present, re-scan prior
    # verdicts lacking an AI review!
    if ai_status in ("accept", "reject"):
        pending = [v for v in find_verdicts_needing_ai_rescan(store) if v.tree != verdict.tree]
        for old_v in pending:
            if rescan_pending_cb is not None:
                new_ai = rescan_pending_cb(old_v)
                if new_ai is not None:
                    updated[old_v.tree] = RecipeVerdict(
                        frontend=old_v.frontend,
                        tree=old_v.tree,
                        static_scan_status=old_v.static_scan_status,
                        scanner_version=old_v.scanner_version,
                        static_scan_findings=old_v.static_scan_findings,
                        ai_review=new_ai,
                        recorded_at=ts,
                        input_name=old_v.input_name,
                        namespace=old_v.namespace,
                        ceremony_override=old_v.ceremony_override,
                    )
                    continue
            warnings.append(
                f"AI-RESCAN-PENDING: prior verdict for tree {old_v.tree[:12]} lacks AI review "
                "and must be rescanned now that AI is present (plugin-layout.md §4 item 5)"
            )

    new_store = ImportVerdictStore(
        verdicts=updated,
        schema_version=VERDICTS_SCHEMA_VERSION,
        path=store.path,
        sha256=None,
    )
    return new_store, verdict, tuple(warnings)


def _evaluate_verdict_against_live_scan(
    live_scan: StaticScanResult,
    recipe_dir: Path,
    store: ImportVerdictStore,
    *,
    without_ai: str,
    strict_release: bool,
    live_ai_reviewer: Callable[[StaticScanResult], AIReviewRecord] | None = None,
    ceremony_verifier: Callable[[CeremonyOverrideRecord, str], bool] | None = None,
    allowed_reviewer_families: Iterable[str] | None = None,
    human_ack: bool = False,
) -> VerdictCheckResult:
    if human_ack:
        raise ImportVerdictError(
            "REFUSED: caller human_ack is permanently forbidden during recipe verification "
            "and release evaluation (E8)"
        )

    allowed_fams = validate_allowed_reviewer_families(allowed_reviewer_families)
    if not strict_release and allowed_fams is not None:
        raise ImportVerdictError(
            "REFUSED: allowed_reviewer_families is only enforced in strict_release=True mode; "
            "refusing to silently ignore CI-fixed reviewer allowlist in advisory mode"
        )

    verdict = store.verdicts.get(live_scan.tree)
    if verdict is None:
        raise ImportVerdictError(
            f"REFUSED: no import verdict bound to recipe tree digest {live_scan.tree} "
            f"for {recipe_dir} (decision D-b; run `tendcf recipe record` first)"
        )
    if not hmac.compare_digest(verdict.tree, live_scan.tree):
        raise ImportVerdictError(
            f"REFUSED: verdict tree digest mismatch ({verdict.tree} != {live_scan.tree})"
        )

    # R2 H1: Never silently ignore a configured live_ai_reviewer in non-strict advisory mode.
    if not strict_release and live_ai_reviewer is not None:
        raise ImportVerdictError(
            "REFUSED: live_ai_reviewer is only evaluated in strict_release=True mode; "
            "refusing to silently ignore live AI verification in advisory mode"
        )

    # H6 + Step 6d (R1 H2/M1, R2 H2/M1): ceremony_override NEVER authenticates itself!
    # Strict overrides REQUIRE the status- and signed-reason-aware `authenticated_reason`
    # contract (rejecting legacy 2-arg callbacks that cannot verify statuses or signed reasons).
    def _authenticate_override_for(
        *, static_status: str, ai_status: str, require_strict_contract: bool
    ) -> str | None:
        """Return authenticated explanation string if Gate 5 verifier authorizes override, else None."""
        if verdict.ceremony_override is None or ceremony_verifier is None:
            return None
        if not hmac.compare_digest(verdict.ceremony_override.bound_tree, live_scan.tree):
            return None
        auth_reason_fn = getattr(ceremony_verifier, "authenticated_reason", None)
        if callable(auth_reason_fn):
            res = auth_reason_fn(
                verdict.ceremony_override,
                live_scan.tree,
                static_scan_status=static_status,
                ai_status=ai_status,
            )
            return res if isinstance(res, str) else None
        if require_strict_contract:
            raise ImportVerdictError(
                "REFUSED: strict_release requires a status- and signed-reason-aware Gate 5 "
                "ceremony verifier (CeremonyOverrideVerifier); legacy 2-argument callbacks are "
                "rejected in strict mode"
            )
        verify_with_status = getattr(ceremony_verifier, "verify_override", None)
        if callable(verify_with_status):
            ok = (
                verify_with_status(
                    verdict.ceremony_override,
                    live_scan.tree,
                    static_scan_status=static_status,
                    ai_status=ai_status,
                )
                is True
            )
            return verdict.ceremony_override.reason if ok else None
        if ceremony_verifier(verdict.ceremony_override, live_scan.tree) is True:
            return verdict.ceremony_override.reason
        return None

    warnings: list[str] = []

    # 1. Strict release mode (Job B', H7 + R1 H2 + R2 H2/M1): ALWAYS derive live static and live AI
    # results independently, never skip a configured live_ai_reviewer, never report an advisory
    # stored 'accept' as effective non-advisory when live AI was unavailable, and require matching
    # Gate 5 authorization for EVERY applicable live negative AND recorded veto!
    if strict_release:
        live_static_status = "pass" if live_scan.ok else "fail"
        if live_ai_reviewer is not None:
            if allowed_fams is None:
                raise ImportVerdictError(
                    "REFUSED: strict release (Job B') with live_ai_reviewer requires an explicit "
                    "CI-fixed allowed_reviewer_families allowlist (E7); fail-closed"
                )
            live_ai = live_ai_reviewer(live_scan)
            if not isinstance(live_ai, AIReviewRecord):
                raise ImportVerdictError(
                    "REFUSED: strict release (Job B') live_ai_reviewer returned "
                    f"non-AIReviewRecord ({type(live_ai).__name__}); INCONCLUSIVE never passes"
                )
            if live_ai.human_ack or live_ai.without_ai_mode is not None:
                raise ImportVerdictError(
                    "REFUSED: strict release (Job B') forbids human_ack or without_ai_mode "
                    "bypasses on live AI review (E8)"
                )
            if live_ai.status == "accept":
                reviewer_fam = _normalize_reviewer_family(live_ai.reviewer)
                if reviewer_fam == "unknown" or reviewer_fam not in allowed_fams:
                    raise ImportVerdictError(
                        f"REFUSED: strict release (Job B') live AI reviewer {live_ai.reviewer!r} "
                        f"(family={reviewer_fam!r}) is not in CI-fixed allowed_reviewer_families "
                        f"{sorted(allowed_fams)!r} (E7)"
                    )
        else:
            live_ai = AIReviewRecord(
                status="unavailable",
                reviewer=None,
                summary="no live AI reviewer configured in strict release mode (Job B')",
                without_ai_mode=None,
                human_ack=False,
            )

        recorded_static_fail = verdict.static_scan_status != "pass"
        recorded_ai_reject = verdict.ai_review.status == "reject"

        if (
            live_static_status == "pass"
            and live_ai.status == "accept"
            and not recorded_static_fail
            and not recorded_ai_reject
        ):
            return VerdictCheckResult(
                accepted=True,
                tree=live_scan.tree,
                frontend="nix",
                live_scan=live_scan,
                verdict=verdict,
                effective_ai_review=live_ai,
                advisory_ai_verdict=False,
                overridden=False,
                needs_ai_rescan=False,
                warnings=tuple(warnings),
            )

        # R2 H2 + R3 H2: Collect the EXACT actual live pair (when negative/non-accept) AND the
        # EXACT actual recorded pair (when it contains a static failure or AI rejection veto).
        # Never mix live static with recorded AI (or vice versa): if the two pairs are distinct,
        # a single-admission-per-tree marker cannot authorize both and fails closed.
        required_pairs: set[tuple[str, str]] = set()
        if live_static_status != "pass" or live_ai.status != "accept":
            required_pairs.add((live_static_status, live_ai.status))
        if recorded_static_fail or recorded_ai_reject:
            required_pairs.add((verdict.static_scan_status, verdict.ai_review.status))

        ordered_pairs = sorted(required_pairs)
        signed_reason: str | None = None
        missing_pairs: list[tuple[str, str]] = []
        for req_s, req_a in ordered_pairs:
            reason_for_pair = _authenticate_override_for(
                static_status=req_s, ai_status=req_a, require_strict_contract=True
            )
            if reason_for_pair is None:
                missing_pairs.append((req_s, req_a))
            elif signed_reason is None:
                signed_reason = reason_for_pair

        if missing_pairs or signed_reason is None:
            pairs_desc = ", ".join(f"(static={s}, ai={a})" for s, a in (missing_pairs or ordered_pairs))
            unauth_note = (
                " (ceremony_override in JSON is ignored without an independent Gate 5 ceremony "
                f"verifier matching tree, signed reason, and ALL required statuses: {pairs_desc})"
                if verdict.ceremony_override is not None
                else ""
            )
            if len(ordered_pairs) > 1 and verdict.ceremony_override is not None:
                raise ImportVerdictError(
                    f"REFUSED: recipe tree {live_scan.tree} has distinct live status "
                    f"(static={live_static_status}, ai={live_ai.status}) and recorded veto "
                    f"(static={verdict.static_scan_status}, ai={verdict.ai_review.status}); "
                    f"uncovered required authorizations: {pairs_desc}{unauth_note}"
                )
            if live_static_status != "pass" or recorded_static_fail:
                rules = ", ".join(sorted({f.rule for f in live_scan.findings})) or "recorded-fail"
                raise ImportVerdictError(
                    f"REFUSED: recipe tree {live_scan.tree} failed D-b static scan ({rules}); "
                    "neither AI review nor without_ai can override a failed static scan"
                    f"{unauth_note}"
                )
            if recorded_ai_reject and live_ai.status == "accept":
                raise ImportVerdictError(
                    f"REFUSED: recipe tree {live_scan.tree} has a recorded rejecting AI review "
                    f"({verdict.ai_review.reviewer}: {verdict.ai_review.summary}); a matching digest "
                    f"on a recorded rejection stops evaluation without a ceremony override{unauth_note}"
                )
            if live_ai_reviewer is None:
                raise ImportVerdictError(
                    f"REFUSED: strict release mode (Job B') never trusts advisory stored AI verdicts "
                    f"for tree {live_scan.tree} and requires a live AI review on the verified digest "
                    f"(change-process.md §2 rule 7; plugin-layout.md §4 item 2.4){unauth_note}"
                )
            raise ImportVerdictError(
                f"REFUSED: strict release (Job B') live AI review returned {live_ai.status!r} "
                f"for recipe tree {live_scan.tree}: {live_ai.summary}{unauth_note}"
            )

        assert verdict.ceremony_override is not None
        cov_desc = ", ".join(f"static={s}, ai={a}" for s, a in ordered_pairs)
        warnings.append(
            f"CEREMONY-OVERRIDE authenticated ({verdict.ceremony_override.marker_id}) for Job B' "
            f"strict release ({cov_desc}) on tree {live_scan.tree[:12]}: "
            f"{signed_reason}"
        )
        return VerdictCheckResult(
            accepted=True,
            tree=live_scan.tree,
            frontend="nix",
            live_scan=live_scan,
            verdict=verdict,
            effective_ai_review=live_ai,
            advisory_ai_verdict=False,
            overridden=True,
            needs_ai_rescan=live_ai.status == "unavailable",
            warnings=tuple(warnings),
        )

    # 2. Local (non-Job-B') advisory verification path
    # 2a. Static scan gate (live scan is authoritative; recorded verdict is advisory!).
    if not live_scan.ok or verdict.static_scan_status != "pass":
        signed_reason = _authenticate_override_for(
            static_status="fail", ai_status=verdict.ai_review.status, require_strict_contract=False
        )
        if signed_reason is None:
            rules = ", ".join(sorted({f.rule for f in live_scan.findings})) or "recorded-fail"
            unauth_note = (
                " (unauthenticated ceremony_override in JSON is ignored without an independent "
                "Gate 5 ceremony verifier covering this exact tree, signed reason, and failure status)"
                if verdict.ceremony_override is not None
                else ""
            )
            raise ImportVerdictError(
                f"REFUSED: recipe tree {live_scan.tree} failed D-b static scan ({rules}); "
                "neither AI review nor without_ai can override a failed static scan"
                f"{unauth_note}"
            )
        assert verdict.ceremony_override is not None
        warnings.append(
            f"CEREMONY-OVERRIDE authenticated ({verdict.ceremony_override.marker_id}) for failed "
            f"static scan on tree {live_scan.tree[:12]}: {signed_reason}"
        )
        return VerdictCheckResult(
            accepted=True,
            tree=live_scan.tree,
            frontend="nix",
            live_scan=live_scan,
            verdict=verdict,
            effective_ai_review=verdict.ai_review,
            advisory_ai_verdict=True,
            overridden=True,
            needs_ai_rescan=verdict.ai_review.status == "unavailable",
            warnings=tuple(warnings),
        )

    # 2b. Recorded AI rejection on matching digest stops evaluation without Gate 5 override.
    ai = verdict.ai_review
    if ai.status == "reject":
        signed_reason = _authenticate_override_for(
            static_status="pass", ai_status="reject", require_strict_contract=False
        )
        if signed_reason is None:
            unauth_note = (
                " (unauthenticated ceremony_override in JSON is ignored without an independent "
                "Gate 5 ceremony verifier covering this exact tree, signed reason, and failure status)"
                if verdict.ceremony_override is not None
                else ""
            )
            raise ImportVerdictError(
                f"REFUSED: recipe tree {live_scan.tree} has a recorded rejecting AI review "
                f"({ai.reviewer}: {ai.summary}); a matching digest "
                f"on a recorded rejection stops evaluation without a ceremony override{unauth_note}"
            )
        assert verdict.ceremony_override is not None
        warnings.append(
            f"CEREMONY-OVERRIDE authenticated ({verdict.ceremony_override.marker_id}) for recorded "
            f"rejected AI review on tree {live_scan.tree[:12]}: {signed_reason}"
        )
        return VerdictCheckResult(
            accepted=True,
            tree=live_scan.tree,
            frontend="nix",
            live_scan=live_scan,
            verdict=verdict,
            effective_ai_review=ai,
            advisory_ai_verdict=True,
            overridden=True,
            needs_ai_rescan=False,
            warnings=tuple(warnings),
        )

    # 2c. Advisory AI accept
    if ai.status == "accept":
        return VerdictCheckResult(
            accepted=True,
            tree=live_scan.tree,
            frontend="nix",
            live_scan=live_scan,
            verdict=verdict,
            effective_ai_review=ai,
            advisory_ai_verdict=True,
            overridden=False,
            needs_ai_rescan=False,
            warnings=tuple(warnings),
        )

    # ai.status == "unavailable" (local mode governed by site without_ai floor)
    if without_ai == "refuse":
        raise ImportVerdictError(
            f"REFUSED: recipe tree {live_scan.tree} has no AI review and "
            "external_import.without_ai is 'refuse'"
        )
    if without_ai == "require-human-ack":
        if not ai.human_ack:
            raise ImportVerdictError(
                f"REFUSED: recipe tree {live_scan.tree} has no AI review and lacks "
                "explicit human acknowledgement (external_import.without_ai=require-human-ack)"
            )
        warnings.append(
            f"NO-AI-HUMAN-ACK: recipe tree {live_scan.tree[:12]} reviewed by hand without AI; "
            "next AI-enabled import must rescan"
        )
        return VerdictCheckResult(
            accepted=True,
            tree=live_scan.tree,
            frontend="nix",
            live_scan=live_scan,
            verdict=verdict,
            effective_ai_review=ai,
            advisory_ai_verdict=True,
            overridden=False,
            needs_ai_rescan=True,
            warnings=tuple(warnings),
        )

    warnings.append(
        f"WARNING: recipe tree {live_scan.tree[:12]} has no AI review "
        "(external_import.without_ai=warn); next AI-enabled import must rescan"
    )
    return VerdictCheckResult(
        accepted=True,
        tree=live_scan.tree,
        frontend="nix",
        live_scan=live_scan,
        verdict=verdict,
        effective_ai_review=ai,
        advisory_ai_verdict=True,
        overridden=False,
        needs_ai_rescan=True,
        warnings=tuple(warnings),
    )


def verify_recipe_verdict(
    recipe_dir: Path,
    store: ImportVerdictStore,
    *,
    frontend: str = "nix",
    hash_alg: str | None = None,
    entry_relpath: str | None = None,
    without_ai: str = DEFAULT_WITHOUT_AI,
    strict_release: bool = False,
    live_ai_reviewer: Callable[[StaticScanResult], AIReviewRecord] | None = None,
    ceremony_verifier: Callable[[CeremonyOverrideRecord, str], bool] | None = None,
    allowed_reviewer_families: Iterable[str] | None = None,
    human_ack: bool = False,
) -> VerdictCheckResult:
    """Verify `recipe_dir` against `store` live (re-digesting & re-scanning)."""
    if human_ack:
        raise ImportVerdictError(
            "REFUSED: caller human_ack is permanently forbidden during recipe verification "
            "and release evaluation (E8)"
        )
    validate_recipe_frontend(frontend)
    validate_without_ai_mode(without_ai)
    allowed_fams = validate_allowed_reviewer_families(allowed_reviewer_families)
    if not strict_release and allowed_fams is not None:
        raise ImportVerdictError(
            "REFUSED: allowed_reviewer_families is only enforced in strict_release=True mode; "
            "refusing to silently ignore CI-fixed reviewer allowlist in advisory mode"
        )

    chosen_alg = hash_alg
    if chosen_alg is None:
        live_sha1 = scan_recipe_tree_dir(
            recipe_dir, frontend=frontend, hash_alg="sha1", entry_relpath=entry_relpath
        )
        if live_sha1.tree in store.verdicts:
            live_scan = live_sha1
        elif any(len(k) == 64 for k in store.verdicts):
            live_sha256 = scan_recipe_tree_dir(
                recipe_dir, frontend=frontend, hash_alg="sha256", entry_relpath=entry_relpath
            )
            live_scan = live_sha256 if live_sha256.tree in store.verdicts else live_sha1
        else:
            live_scan = live_sha1
    else:
        live_scan = scan_recipe_tree_dir(
            recipe_dir, frontend=frontend, hash_alg=chosen_alg, entry_relpath=entry_relpath
        )

    return _evaluate_verdict_against_live_scan(
        live_scan,
        recipe_dir,
        store,
        without_ai=without_ai,
        strict_release=strict_release,
        live_ai_reviewer=live_ai_reviewer,
        ceremony_verifier=ceremony_verifier,
        allowed_reviewer_families=allowed_fams,
        human_ack=human_ack,
    )


def _materialize_readonly_snapshot(
    snap_root: Path,
    files_map: dict[str, tuple[bytes, int]],
    dirs_list: list[str],
) -> None:
    """Write exact verified bytes into private `snap_root` and lock permissions read-only (`0500`/`0400`)."""
    os.chmod(snap_root, 0o700)
    for rel_dir in dirs_list:
        dpath = snap_root / rel_dir
        dpath.mkdir(mode=0o700, parents=True, exist_ok=True)
    for rel_file, (raw, ro_mode) in files_map.items():
        fpath = snap_root / rel_file
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(fpath, flags, 0o600)
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fchmod(fd, ro_mode)
        finally:
            os.close(fd)
    # Lock subdirectories read-only bottom-up, then snap_root itself.
    for rel_dir in sorted(dirs_list, key=lambda p: p.count("/"), reverse=True):
        os.chmod(snap_root / rel_dir, 0o500)
    os.chmod(snap_root, 0o500)


def _cleanup_readonly_snapshot(snap_root: Path, dirs_list: list[str]) -> None:
    try:
        os.chmod(snap_root, 0o700)
    except OSError:
        pass
    for rel_dir in sorted(dirs_list, key=lambda p: p.count("/")):
        try:
            os.chmod(snap_root / rel_dir, 0o700)
        except OSError:
            pass
    shutil.rmtree(snap_root, ignore_errors=True)


@contextlib.contextmanager
def verified_immutable_recipe_snapshot(
    recipe_dir: Path,
    *,
    entry_relpath: str,
    store: ImportVerdictStore,
    frontend: str = "nix",
    hash_alg: str | None = None,
    without_ai: str = DEFAULT_WITHOUT_AI,
    strict_release: bool = False,
    live_ai_reviewer: Callable[[StaticScanResult], AIReviewRecord] | None = None,
    ceremony_verifier: Callable[[CeremonyOverrideRecord, str], bool] | None = None,
    allowed_reviewer_families: Iterable[str] | None = None,
    human_ack: bool = False,
    verify_source_unchanged: bool | None = None,
) -> Iterator[tuple[Path, Path, VerdictCheckResult]]:
    """Single-pass digest + scan + verify + private read-only snapshot with pre/post re-verification (`H8`, `E8`)."""
    if human_ack:
        raise ImportVerdictError(
            "REFUSED: caller human_ack is permanently forbidden during recipe verification "
            "and release evaluation (E8)"
        )
    if verify_source_unchanged is not None and not isinstance(verify_source_unchanged, bool):
        raise ImportVerdictError("verify_source_unchanged must be bool or None")
    if strict_release and verify_source_unchanged is False:
        raise ImportVerdictError(
            "REFUSED: strict_release=True forbids disabling post-evaluation source re-verification "
            "(verify_source_unchanged=False)"
        )
    validate_recipe_frontend(frontend)
    validate_without_ai_mode(without_ai)
    allowed_fams = validate_allowed_reviewer_families(allowed_reviewer_families)
    if not strict_release and allowed_fams is not None:
        raise ImportVerdictError(
            "REFUSED: allowed_reviewer_families is only enforced in strict_release=True mode; "
            "refusing to silently ignore CI-fixed reviewer allowlist in advisory mode"
        )

    chosen_alg = hash_alg
    if chosen_alg is None:
        live_sha1, files_map, dirs_list = _read_tree_and_scan_single_pass(
            recipe_dir, frontend=frontend, hash_alg="sha1", entry_relpath=entry_relpath
        )
        if live_sha1.tree in store.verdicts:
            live_scan = live_sha1
        elif any(len(k) == 64 for k in store.verdicts):
            live_sha256, files_map_256, dirs_list_256 = _read_tree_and_scan_single_pass(
                recipe_dir, frontend=frontend, hash_alg="sha256", entry_relpath=entry_relpath
            )
            if live_sha256.tree in store.verdicts:
                live_scan = live_sha256
                files_map = files_map_256
                dirs_list = dirs_list_256
            else:
                live_scan = live_sha1
        else:
            live_scan = live_sha1
    else:
        live_scan, files_map, dirs_list = _read_tree_and_scan_single_pass(
            recipe_dir, frontend=frontend, hash_alg=chosen_alg, entry_relpath=entry_relpath
        )

    check = _evaluate_verdict_against_live_scan(
        live_scan,
        recipe_dir,
        store,
        without_ai=without_ai,
        strict_release=strict_release,
        live_ai_reviewer=live_ai_reviewer,
        ceremony_verifier=ceremony_verifier,
        allowed_reviewer_families=allowed_fams,
        human_ack=human_ack,
    )

    effective_alg = "sha256" if len(live_scan.tree) == 64 else "sha1"
    check_source_post = True if strict_release else bool(verify_source_unchanged)
    norm_entry = posixpath.normpath(entry_relpath)
    snap_parent = Path(tempfile.mkdtemp(prefix="tendcf-recipe-snap-"))
    os.chmod(snap_parent, 0o700)
    snap_root = snap_parent / "tree"
    snap_root.mkdir(mode=0o700)
    try:
        _materialize_readonly_snapshot(snap_root, files_map, dirs_list)

        # Pre-yield snapshot re-verification: independently re-walk and re-digest the
        # materialized read-only snapshot via dir-fd before exposing it to any evaluator.
        pre_snap_scan, _, _ = _read_tree_and_scan_single_pass(
            snap_root, frontend=frontend, hash_alg=effective_alg, entry_relpath=entry_relpath
        )
        if not hmac.compare_digest(pre_snap_scan.tree, live_scan.tree) or pre_snap_scan.ok != live_scan.ok:
            raise ImportVerdictError(
                f"REFUSED: pre-evaluation immutable snapshot mismatch "
                f"(expected tree {live_scan.tree}, observed {pre_snap_scan.tree})"
            )

        yield snap_root, snap_root / norm_entry, check

        # Post-yield snapshot re-verification: prove the read-only snapshot stayed intact
        # throughout evaluation.
        post_snap_scan, _, _ = _read_tree_and_scan_single_pass(
            snap_root, frontend=frontend, hash_alg=effective_alg, entry_relpath=entry_relpath
        )
        if not hmac.compare_digest(post_snap_scan.tree, live_scan.tree):
            raise ImportVerdictError(
                f"REFUSED: post-evaluation immutable snapshot digest changed during evaluation "
                f"(expected {live_scan.tree}, observed {post_snap_scan.tree})"
            )

        # Post-yield source re-verification (mandatory in strict_release=True, opt-in in
        # local mode): detect concurrent mutation of the source recipe_dir during evaluation.
        if check_source_post:
            post_src_scan, _, _ = _read_tree_and_scan_single_pass(
                recipe_dir, frontend=frontend, hash_alg=effective_alg, entry_relpath=entry_relpath
            )
            if not hmac.compare_digest(post_src_scan.tree, live_scan.tree):
                raise ImportVerdictError(
                    f"REFUSED: source recipe directory changed during verified evaluation "
                    f"(expected {live_scan.tree}, observed {post_src_scan.tree}; E8 TOCTOU refusal)"
                )
    finally:
        _cleanup_readonly_snapshot(snap_root, dirs_list)
        shutil.rmtree(snap_parent, ignore_errors=True)


def evaluate_verified_recipe_snapshot(
    recipe_dir: Path,
    *,
    entry_relpath: str,
    store: ImportVerdictStore,
    evaluator: Callable[[Path, Path, VerdictCheckResult], Any],
    frontend: str = "nix",
    hash_alg: str | None = None,
    without_ai: str = DEFAULT_WITHOUT_AI,
    strict_release: bool = False,
    live_ai_reviewer: Callable[[StaticScanResult], AIReviewRecord] | None = None,
    ceremony_verifier: Callable[[CeremonyOverrideRecord, str], bool] | None = None,
    allowed_reviewer_families: Iterable[str] | None = None,
    human_ack: bool = False,
    verify_source_unchanged: bool | None = None,
) -> VerdictCheckResult:
    """Evaluate a verified read-only recipe snapshot with strict ``evaluator(...) is True`` admission (`E8`).

    Enforces Hold (a) ("INCONCLUSIVE never passes"): any return value from ``evaluator``
    other than exact ``True`` (including ``None``, ``False``, ``0``, ``1``, ``"INCONCLUSIVE"``,
    or containers) is refused fail-closed, and the result is returned only after both
    pre-evaluation and post-evaluation snapshot (and strict-mode source) re-verification succeed.
    """
    if not callable(evaluator):
        raise ImportVerdictError("REFUSED: evaluator must be callable")
    with verified_immutable_recipe_snapshot(
        recipe_dir,
        entry_relpath=entry_relpath,
        store=store,
        frontend=frontend,
        hash_alg=hash_alg,
        without_ai=without_ai,
        strict_release=strict_release,
        live_ai_reviewer=live_ai_reviewer,
        ceremony_verifier=ceremony_verifier,
        allowed_reviewer_families=allowed_reviewer_families,
        human_ack=human_ack,
        verify_source_unchanged=verify_source_unchanged,
    ) as (snap_root, snap_entry, check):
        eval_res = evaluator(snap_root, snap_entry, check)
        if eval_res is not True:
            raise ImportVerdictError(
                "REFUSED: recipe evaluator did not return explicit True "
                f"(got {type(eval_res).__name__}; INCONCLUSIVE never passes)"
            )
    return check
