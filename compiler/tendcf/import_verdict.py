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
from collections import deque
from collections.abc import Callable, Iterator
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
STATIC_SCANNER_VERSION = 1
MAX_VERDICTS_BYTES = 1 * 1024 * 1024
MAX_VERDICTS_DEPTH = 16
MAX_FINDINGS_PER_SCAN = 256
MAX_TOKENS_PER_FILE = 250_000

_SUPPORTED_HASH_ALGS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256}

# Explicit allowlist for `builtins.<name>` (fail closed on ANY unlisted builtin!).
_ALLOWED_PURE_BUILTINS = frozenset(
    {
        "abort",
        "add",
        "all",
        "any",
        "attrNames",
        "bitAnd",
        "bitOr",
        "bitXor",
        "catAttrs",
        "ceil",
        "compareVersions",
        "concatLists",
        "concatMap",
        "concatStringsSep",
        "deepSeq",
        "div",
        "elem",
        "elemAt",
        "filter",
        "floor",
        "foldl'",
        "fromJSON",
        "genList",
        "groupBy",
        "hasAttr",
        "hashString",
        "head",
        "isAttrs",
        "isBool",
        "isFloat",
        "isFunction",
        "isInt",
        "isList",
        "isNull",
        "isPath",
        "isString",
        "length",
        "lessThan",
        "listToAttrs",
        "map",
        "mapAttrs",
        "match",
        "mul",
        "parseDrvName",
        "partition",
        "removeAttrs",
        "replaceStrings",
        "seq",
        "sort",
        "split",
        "splitVersion",
        "stringLength",
        "sub",
        "substring",
        "tail",
        "throw",
        "toJSON",
        "toString",
        "trace",
        "tryEval",
        "typeOf",
        "zipAttrsWith",
    }
)
_ALLOWED_STATIC_PATH_BUILTINS = frozenset({"readFile", "readDir", "pathExists"})

_FORBIDDEN_BARE_IDENTS = frozenset(
    {
        # Exec / native code
        "exec",
        "importNative",
        "scopedImport",
        "wasm",
        # Network fetches
        "fetchurl",
        "fetchTarball",
        "fetchGit",
        "fetchTree",
        "fetchMercurial",
        "fetchClosure",
        "fetchFromGitHub",
        "fetchFromGitLab",
        "fetchgit",
        "fetchzip",
        "getFlake",
        # Derivations / IFD
        "derivation",
        "derivationStrict",
        "mkDerivation",
        "runCommand",
        "runCommandLocal",
        "runCommandCC",
        "writeText",
        "writeShellScript",
        "writeShellApplication",
        # Impure / outside-tree / reflection / path coercion
        "storePath",
        "findFile",
        "filterSource",
        "getEnv",
        "currentSystem",
        "currentTime",
        "nixPath",
        "toPath",
        "getAttr",
        "placeholder",
        "unsafeDiscardStringContext",
        "unsafeDiscardOutputDependency",
        "appendContext",
        "getContext",
        "hasContext",
        "fromTOML",
    }
)

_EXACT_URI_SCHEMES = frozenset(
    {"http", "https", "ftp", "ssh", "file", "tarball+http", "tarball+https"}
)
_SEARCH_PATH_RE = re.compile(r"<[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)*>")
_MARKER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}\Z")
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

_PATH_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-")
_IDENT_START_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_IDENT_CONT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_'-")
_DIGIT_CHARS = frozenset("0123456789")
_URI_SCHEME_CONT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_URI_BODY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789%/?:@&=+$,_.!~*'()-")
_MAX_URI_SCHEME_LEN = 24
_EXPR_START_OPS = frozenset(
    {
        "=",
        "(",
        "{",
        ";",
        ",",
        ":",
        "->",
        "//",
        "+",
        "-",
        "*",
        "/",
        "<",
        "<=",
        ">",
        ">=",
        "?",
        "!",
        "${",
        "&&",
        "||",
        "==",
        "!=",
    }
)
_EXPR_START_KEYWORDS = frozenset({"if", "in", "then", "else", "assert", "let", "rec", "inherit"})
_SAFE_POST_PATH_OPS = frozenset(
    {
        ")",
        "}",
        "]",
        ";",
        ",",
        "//",
        "*",
        "/",
        "-",
        "<",
        "<=",
        ">",
        ">=",
        "==",
        "!=",
        "&&",
        "||",
        "->",
        "?",
    }
)
_SAFE_POST_PATH_KEYWORDS = frozenset({"in", "then", "else"})


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _contains_forbidden_uri_scheme(value: str, *, _work_counter: list[int] | None = None) -> bool:
    """Strictly O(n) check for forbidden URI schemes inside decoded string literals (`A5`).

    Scans forward for `://` and inspects only the disjoint contiguous run of
    `_URI_SCHEME_CONT_CHARS` immediately before each separator (since `:` and `/` are
    excluded from `_URI_SCHEME_CONT_CHARS`, each character is visited at most O(1) times).
    """
    start = 0
    n = len(value)
    max_exact = max(len(s) for s in _EXACT_URI_SCHEMES)
    while start < n:
        sep = value.find("://", start)
        if sep == -1:
            if _work_counter is not None:
                _work_counter[0] += n - start
            return False
        if _work_counter is not None:
            _work_counter[0] += (sep + 3) - start
        start = sep + 3
        # 1. Fixed schemes at a word boundary.
        lo = max(0, sep - max_exact)
        tail = value[lo:sep].lower()
        for scheme in _EXACT_URI_SCHEMES:
            if tail.endswith(scheme):
                before_idx = sep - len(scheme) - 1
                if before_idx < 0 or not _is_word_char(value[before_idx]):
                    return True
        # 2. `git+<transport>://` where `<transport>` starts with `[a-z]` over disjoint scheme run.
        k = sep
        while k > 0 and value[k - 1] in _URI_SCHEME_CONT_CHARS:
            k -= 1
        if _work_counter is not None:
            _work_counter[0] += sep - k
        sub = value[k:sep].lower()
        pos = 0
        while True:
            g = sub.find("git+", pos)
            if g == -1:
                break
            abs_g = k + g
            if abs_g == 0 or not _is_word_char(value[abs_g - 1]):
                if g + 4 < len(sub) and "a" <= sub[g + 4] <= "z":
                    return True
            pos = g + 4
    return False


class ImportVerdictError(LockfileError):
    """D-b recipe scan, verdict store, or verdict verification failed closed."""


@dataclass(frozen=True)
class StaticScanFinding:
    rule: str
    file: str
    line: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "file": self.file,
            "line": self.line,
            "detail": self.detail,
        }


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


# ---------------------------------------------------------------------------
# Linear-time Nix tokenizer & fail-closed static scanner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _NixTok:
    kind: str  # IDENT | PATH | SEARCH_PATH | URI | STRING | OP | LBRACE | RBRACE
    value: str
    line: int
    in_interp: bool = False
    enclosing_bracket: str | None = None


def _tokenize_nix(text: str, relpath: str, findings: list[StaticScanFinding]) -> list[_NixTok]:
    """Strictly O(n) Nix tokenizer with bounded work & bracket-context tracking (`A4`, `A7`)."""
    tokens: list[_NixTok] = []
    n = len(text)
    i = 0
    line = 1
    steps = 0
    max_steps = max(16 * n, 64_000)
    # Stack of active string modes when inside `${ ... }`: (mode: "dbl" | "ind", brace_depth)
    interp_stack: list[tuple[str, int]] = []
    # Structural bracket stack for `[` (list), `(` (grouping), `{` (attrset)
    bracket_stack: list[str] = []

    def _add_finding(rule: str, ln: int, detail: str) -> None:
        if len(findings) < MAX_FINDINGS_PER_SCAN:
            findings.append(StaticScanFinding(rule=rule, file=relpath, line=ln, detail=detail[:500]))

    def _emit(kind: str, val: str, ln: int) -> bool:
        if len(tokens) >= MAX_TOKENS_PER_FILE:
            _add_finding(
                "token-budget-exceeded",
                ln,
                f"Nix source exceeds maximum token budget ({MAX_TOKENS_PER_FILE})",
            )
            return False
        enclosing = bracket_stack[-1] if bracket_stack else None
        tokens.append(_NixTok(kind, val, ln, in_interp=bool(interp_stack), enclosing_bracket=enclosing))
        return True

    def _scan_string_body(mode: str, start_idx: int, start_line: int) -> tuple[int, int, bool, bool]:
        nonlocal steps
        pos = start_idx
        ln = start_line
        buf: list[str] = []
        while pos < n:
            steps += 1
            if steps > max_steps:
                _add_finding("scan-work-budget-exceeded", ln, "Nix tokenizer exceeded linear work budget")
                return pos, ln, False, False
            ch = text[pos]
            if mode == "dbl":
                if ch == "\\":
                    if pos + 1 < n:
                        nxt = text[pos + 1]
                        if nxt == "\n":
                            ln += 1
                        buf.append(nxt)
                        pos += 2
                        continue
                    pos += 1
                    continue
                if ch == '"':
                    ok = _emit("STRING", "".join(buf), start_line)
                    return pos + 1, ln, False, ok
                if ch == "$" and pos + 1 < n and text[pos + 1] == "{":
                    ok = _emit("STRING", "".join(buf), start_line)
                    return pos + 2, ln, True, ok
                if ch == "\n":
                    ln += 1
                buf.append(ch)
                pos += 1
            else:
                if ch == "'" and pos + 1 < n and text[pos + 1] == "'":
                    if pos + 2 < n and text[pos + 2] == "'":
                        buf.append("''")
                        pos += 3
                        continue
                    if pos + 2 < n and text[pos + 2] == "$":
                        buf.append("$")
                        pos += 3
                        continue
                    if pos + 2 < n and text[pos + 2] == "\\":
                        if pos + 3 < n:
                            if text[pos + 3] == "\n":
                                ln += 1
                            buf.append(text[pos + 3])
                            pos += 4
                            continue
                        pos += 3
                        continue
                    ok = _emit("STRING", "".join(buf), start_line)
                    return pos + 2, ln, False, ok
                if ch == "$" and pos + 1 < n and text[pos + 1] == "{":
                    ok = _emit("STRING", "".join(buf), start_line)
                    return pos + 2, ln, True, ok
                if ch == "\n":
                    ln += 1
                buf.append(ch)
                pos += 1
        _add_finding("unclosed-string", start_line, f"unterminated Nix {mode} string literal")
        return pos, ln, False, False

    while i < n:
        steps += 1
        if steps > max_steps:
            _add_finding("scan-work-budget-exceeded", line, "Nix tokenizer exceeded linear work budget")
            break
        ch = text[i]

        if ch in " \t\r\n":
            if ch == "\n":
                line += 1
            i += 1
            continue

        if ch == "#":
            nl = text.find("\n", i + 1)
            if nl == -1:
                break
            i = nl
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start_ln = line
            end = text.find("*/", i + 2)
            if end == -1:
                _add_finding("unclosed-comment", start_ln, "unterminated /* block comment")
                break
            line += text.count("\n", i, end + 2)
            i = end + 2
            continue

        if ch == "}" and interp_stack:
            mode, depth = interp_stack[-1]
            if bracket_stack and bracket_stack[-1] == "{":
                bracket_stack.pop()
            if depth == 0:
                interp_stack.pop()
                if not _emit("RBRACE", "}", line):
                    break
                i, line, entered, ok = _scan_string_body(mode, i + 1, line)
                if not ok:
                    break
                if entered:
                    interp_stack.append((mode, 0))
                    if not _emit("LBRACE", "${", line):
                        break
                    bracket_stack.append("{")
                continue
            interp_stack[-1] = (mode, depth - 1)
            if not _emit("RBRACE", "}", line):
                break
            i += 1
            continue

        if ch == "{" and interp_stack:
            mode, depth = interp_stack[-1]
            interp_stack[-1] = (mode, depth + 1)
            if not _emit("LBRACE", "{", line):
                break
            bracket_stack.append("{")
            i += 1
            continue

        if ch == '"':
            i, line, entered, ok = _scan_string_body("dbl", i + 1, line)
            if not ok:
                break
            if entered:
                interp_stack.append(("dbl", 0))
                if not _emit("LBRACE", "${", line):
                    break
                bracket_stack.append("{")
            continue

        if ch == "'" and i + 1 < n and text[i + 1] == "'":
            i, line, entered, ok = _scan_string_body("ind", i + 2, line)
            if not ok:
                break
            if entered:
                interp_stack.append(("ind", 0))
                if not _emit("LBRACE", "${", line):
                    break
                bracket_stack.append("{")
            continue

        if ch == "<":
            if i + 1 < n and text[i + 1] == "=":
                if not _emit("OP", "<=", line):
                    break
                i += 2
                continue
            m = _SEARCH_PATH_RE.match(text, i)
            if m:
                if not _emit("SEARCH_PATH", m.group(0), line):
                    break
                i = m.end()
                continue
            if not _emit("OP", "<", line):
                break
            i += 1
            continue

        if ch == "~" and i + 1 < n and text[i + 1] == "/":
            j = i + 2
            while j < n and (text[j] == "/" or text[j] in _PATH_CHARS):
                j += 1
            if not _emit("PATH", text[i:j], line):
                break
            i = j
            continue

        # Path literals without fallback backtracking (`A7`):
        # - `//` is attrset update operator
        # - `/<pathchar>` is absolute path literal
        # - `./` or `../` is relative path literal
        if ch == "/":
            if i + 1 < n and text[i + 1] == "/":
                if not _emit("OP", "//", line):
                    break
                i += 2
                continue
            if i + 1 < n and text[i + 1] in _PATH_CHARS:
                j = i + 1
                while j < n and (text[j] == "/" or text[j] in _PATH_CHARS):
                    j += 1
                if not _emit("PATH", text[i:j], line):
                    break
                i = j
                continue
            if not _emit("OP", "/", line):
                break
            i += 1
            continue

        if ch == "." and (
            (i + 1 < n and text[i + 1] == "/")
            or (i + 2 < n and text[i + 1] == "." and text[i + 2] == "/")
        ):
            j = i + (2 if text[i + 1] == "/" else 3)
            while j < n and (text[j] == "/" or text[j] in _PATH_CHARS):
                j += 1
            if not _emit("PATH", text[i:j], line):
                break
            i = j
            continue

        if ch in _IDENT_START_CHARS:
            j = i + 1
            while j < n and text[j] in _IDENT_CONT_CHARS:
                j += 1
            # Bounded O(1) scheme lookahead (<= _MAX_URI_SCHEME_LEN chars) for bare URIs (`A7`).
            uri_end = -1
            if j + 2 < n and text[j : j + 3] == "://":
                k = j + 3
                while k < n and text[k] in _URI_BODY_CHARS:
                    k += 1
                if k > j + 3:
                    uri_end = k
            elif j < n and text[j] in "+." and (j - i) < _MAX_URI_SCHEME_LEN:
                s_end = j
                limit = min(n, i + _MAX_URI_SCHEME_LEN)
                while s_end < limit and text[s_end] in _URI_SCHEME_CONT_CHARS:
                    s_end += 1
                if s_end + 2 < n and text[s_end : s_end + 3] == "://":
                    k = s_end + 3
                    while k < n and text[k] in _URI_BODY_CHARS:
                        k += 1
                    if k > s_end + 3:
                        uri_end = k
            if uri_end != -1:
                if not _emit("URI", text[i:uri_end], line):
                    break
                i = uri_end
                continue

            if j < n and text[j] == "/" and j + 1 < n and text[j + 1] in _PATH_CHARS:
                k = j + 1
                while k < n and (text[k] == "/" or text[k] in _PATH_CHARS):
                    k += 1
                if not _emit("PATH", text[i:k], line):
                    break
                i = k
                continue
            if not _emit("IDENT", text[i:j], line):
                break
            i = j
            continue

        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            if not _emit("LBRACE", "${", line):
                break
            bracket_stack.append("{")
            i += 2
            continue

        # Multi-char operators (`->`, `&&`, `||`, `==`, `!=`, `>=`, `<=`)
        two = text[i : i + 2]
        if two in ("->", "&&", "||", "==", "!=", ">=", "<="):
            if not _emit("OP", two, line):
                break
            i += 2
            continue

        if ch in "([{":
            if not _emit("OP", ch, line):
                break
            bracket_stack.append(ch)
            i += 1
            continue

        if ch in ")]}":
            expected_open = {")": "(", "]": "[", "}": "{"}[ch]
            if bracket_stack and bracket_stack[-1] == expected_open:
                bracket_stack.pop()
            if not _emit("OP", ch, line):
                break
            i += 1
            continue

        if ch in _DIGIT_CHARS:
            j = i + 1
            while j < n and text[j] in _DIGIT_CHARS:
                j += 1
            if j < n and text[j] == "/" and j + 1 < n and text[j + 1] in _PATH_CHARS:
                k = j + 1
                while k < n and (text[k] == "/" or text[k] in _PATH_CHARS):
                    k += 1
                if not _emit("PATH", text[i:k], line):
                    break
                i = k
                continue
            if j + 1 < n and text[j] == "." and text[j + 1] in _DIGIT_CHARS:
                j += 2
                while j < n and text[j] in _DIGIT_CHARS:
                    j += 1
            if not _emit("NUM", text[i:j], line):
                break
            i = j
            continue

        if ch in ".+-*=;:?,@!>":
            if not _emit("OP", ch, line):
                break
            i += 1
            continue

        if not _emit("OTHER", ch, line):
            break
        i += 1

    return tokens


def _is_safe_static_rel_path(val: str) -> bool:
    if not val or val.startswith("/") or val.startswith("~/"):
        return False
    parts = val.split("/")
    return ".." not in parts


def _scan_nix_source_with_imports(
    text: str, relpath: str
) -> tuple[list[StaticScanFinding], list[tuple[int, str]]]:
    """Fail-closed static scan enforcing direct application context & returning `(findings, static_imports)`."""
    findings: list[StaticScanFinding] = []
    static_imports: list[tuple[int, str]] = []

    def _flag(rule: str, line: int, detail: str) -> None:
        if len(findings) < MAX_FINDINGS_PER_SCAN:
            findings.append(StaticScanFinding(rule=rule, file=relpath, line=line, detail=detail[:500]))

    if "\x00" in text:
        _flag("nul-byte", 1, "Nix source contains NUL byte")
        return findings, static_imports

    toks = _tokenize_nix(text, relpath, findings)
    nt = len(toks)

    def _is_direct_application_context(op_start_idx: int) -> bool:
        """Return True iff the restricted op at `op_start_idx` is in an application position, NOT a list element or arg (`A4`)."""
        op_tok = toks[op_start_idx]
        # Inside a bare `[ ... ]` list, `[ import ./x ]` is TWO list elements, NOT an application!
        # Callers must parenthesize: `[ (import ./x) ]` (enclosing_bracket == '(').
        if op_tok.enclosing_bracket == "[":
            return False
        if op_start_idx == 0:
            return True
        prev = toks[op_start_idx - 1]
        if prev.kind == "LBRACE":
            return True
        if prev.kind == "OP" and prev.value in _EXPR_START_OPS:
            return True
        if prev.kind == "IDENT" and prev.value in _EXPR_START_KEYWORDS:
            return True
        return False

    def _is_isolated_safe_path_at(pos: int, *, allow_curried_call: bool) -> bool:
        """Verify `toks[pos]` is a complete, unextended static relative path argument (`A3`).

        Uses a strict positive allowlist for `toks[pos + 1]` so Nix attribute selection
        with fallback (`./marker . missing or ./evil.nix`), bare `or` continuations,
        path interpolation (`${`), path arithmetic (`+`), or unknown continuations fail closed.
        """
        if pos >= nt or toks[pos].kind != "PATH":
            return False
        if not _is_safe_static_rel_path(toks[pos].value):
            return False
        if pos + 1 >= nt:
            return True
        nxt = toks[pos + 1]
        if nxt.kind == "RBRACE":
            return True
        if nxt.kind == "OP" and nxt.value in _SAFE_POST_PATH_OPS:
            return True
        if nxt.kind == "IDENT" and nxt.value in _SAFE_POST_PATH_KEYWORDS:
            return True
        if allow_curried_call:
            # In Nix grammar, `expr_app ::= expr_app expr_select` is left-associative and
            # ONLY `.`, `or`, or `${` can extend `expr_select` starting from a PATH literal.
            # Any other `expr_simple` start begins a separate second argument to `(import ./p)`.
            if nxt.kind in ("STRING", "NUM", "PATH"):
                return True
            if nxt.kind == "OP" and nxt.value in ("{", "(", "["):
                return True
            if nxt.kind == "IDENT" and nxt.value != "or":
                return True
        return False

    for idx, tok in enumerate(toks):
        if tok.kind == "SEARCH_PATH":
            _flag("nix-search-path", tok.line, f"forbidden Nix search path lookup {tok.value}")
            continue

        if tok.kind == "URI":
            _flag("network-uri", tok.line, f"forbidden URI literal {tok.value}")
            continue

        if tok.kind == "STRING":
            if _contains_forbidden_uri_scheme(tok.value):
                _flag("network-uri", tok.line, "forbidden URI scheme in string literal")
            if "/nix/store/" in tok.value:
                _flag("outside-store-path", tok.line, "forbidden /nix/store/ path reference in string")
            continue

        if tok.kind == "PATH":
            val = tok.value
            if val.startswith("/") or val.startswith("~/"):
                _flag("absolute-path", tok.line, f"forbidden absolute/home path literal {val}")
            elif ".." in val.split("/"):
                _flag("parent-path-escape", tok.line, f"forbidden parent-traversal path {val}")
            if tok.in_interp:
                _flag(
                    "path-in-interpolation",
                    tok.line,
                    f"forbidden path literal {val} inside string interpolation",
                )
            if (idx > 0 and toks[idx - 1].kind == "OP" and toks[idx - 1].value == "+") or (
                idx + 1 < nt
                and (
                    (toks[idx + 1].kind == "OP" and toks[idx + 1].value == "+")
                    or toks[idx + 1].kind == "LBRACE"
                )
            ):
                _flag(
                    "dynamic-path-concat",
                    tok.line,
                    f"forbidden dynamic path construction involving {val}",
                )
            continue

        if tok.kind == "IDENT":
            ident = tok.value

            if ident == "with" and idx + 1 < nt and toks[idx + 1].kind == "IDENT" and toks[idx + 1].value == "builtins":
                _flag("with-builtins", tok.line, "forbidden 'with builtins;' scope widening")
                continue

            if ident == "builtins":
                if idx + 2 < nt and toks[idx + 1].kind == "OP" and toks[idx + 1].value == ".":
                    nxt = toks[idx + 2]
                    if nxt.kind in ("STRING", "LBRACE"):
                        _flag(
                            "dynamic-builtins-access",
                            tok.line,
                            "forbidden dynamic or quoted attribute access on builtins",
                        )
                    elif nxt.kind != "IDENT":
                        _flag(
                            "disallowed-builtin",
                            tok.line,
                            f"unexpected token after builtins.: {nxt.value!r}",
                        )
                    else:
                        bname = nxt.value
                        if bname in _ALLOWED_STATIC_PATH_BUILTINS:
                            if not _is_direct_application_context(idx):
                                _flag(
                                    "first-class-restricted-op",
                                    tok.line,
                                    f"builtins.{bname} must be a direct function application, not a list element or first-class value",
                                )
                            elif not _is_isolated_safe_path_at(idx + 3, allow_curried_call=False):
                                _flag(
                                    "unproven-fs-arg",
                                    nxt.line,
                                    f"builtins.{bname} requires a direct static safe relative path literal",
                                )
                        elif bname not in _ALLOWED_PURE_BUILTINS:
                            _flag(
                                "disallowed-builtin",
                                nxt.line,
                                f"builtin builtins.{bname!r} is not on the D-b safe pure allowlist",
                            )
                else:
                    _flag(
                        "bare-builtins-ref",
                        tok.line,
                        "forbidden bare reference to builtins attrset (prevents reflection bypass)",
                    )
                continue

            if idx >= 2 and toks[idx - 1].kind == "OP" and toks[idx - 1].value == "." and toks[idx - 2].kind == "IDENT" and toks[idx - 2].value == "builtins":
                continue

            if ident == "import":
                if not _is_direct_application_context(idx):
                    _flag(
                        "first-class-restricted-op",
                        tok.line,
                        "import must be a direct function application, not a list element or first-class value",
                    )
                elif not _is_isolated_safe_path_at(idx + 1, allow_curried_call=True):
                    _flag(
                        "dynamic-import",
                        tok.line,
                        "import requires a direct static safe relative path literal",
                    )
                else:
                    static_imports.append((tok.line, toks[idx + 1].value))
                continue

            if ident in _ALLOWED_STATIC_PATH_BUILTINS:
                if not _is_direct_application_context(idx):
                    _flag(
                        "first-class-restricted-op",
                        tok.line,
                        f"{ident} must be a direct function application, not a list element or first-class value",
                    )
                elif not _is_isolated_safe_path_at(idx + 1, allow_curried_call=False):
                    _flag(
                        "unproven-fs-arg",
                        tok.line,
                        f"{ident} requires a direct static safe relative path literal",
                    )
                continue

            if ident in _FORBIDDEN_BARE_IDENTS:
                _flag("forbidden-primitive", tok.line, f"forbidden Nix primitive {ident!r}")
                continue

            if ident.startswith("fetch") and idx > 0 and toks[idx - 1].kind == "OP" and toks[idx - 1].value == ".":
                _flag("network-fetch", tok.line, f"forbidden fetch attribute {ident!r}")

    return findings, static_imports


def scan_nix_source(text: str, relpath: str) -> list[StaticScanFinding]:
    """Run deterministic D-b static scan over one Nix source file."""
    findings, _ = _scan_nix_source_with_imports(text, relpath)
    return findings


def _resolve_static_import_relpath(
    importer_rel: str,
    raw_import_path: str,
    file_bytes_map: dict[str, bytes],
    dir_set: set[str],
) -> str | None:
    """Resolve a relative Nix `import` literal inside the scanned tree (or None if missing/escaping)."""
    base_dir = posixpath.dirname(importer_rel)
    joined = posixpath.normpath(posixpath.join(base_dir, raw_import_path) if base_dir else raw_import_path)
    if joined in ("", ".", "..") or joined.startswith("../") or joined.startswith("/"):
        return None
    if joined in file_bytes_map:
        return joined
    if joined in dir_set:
        default_nix = posixpath.join(joined, "default.nix")
        if default_nix in file_bytes_map:
            return default_nix
    return None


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

    # Scan EVERY `.nix` file, PLUS explicit `entry_relpath`, PLUS every transitive static
    # `import` target regardless of filename extension (deque + deduped queued set, `A7`)!
    raw_bytes_only = {k: v[0] for k, v in files_map.items()}
    dir_set = set(dirs_list)
    initial_files = sorted(k for k in files_map if k.lower().endswith(".nix"))
    queue: deque[str] = deque(initial_files)
    queued: set[str] = set(initial_files)
    if entry_relpath is not None:
        norm_entry = posixpath.normpath(entry_relpath)
        if norm_entry not in files_map:
            raise ImportVerdictError(
                f"recipe entrypoint {entry_relpath!r} is not a regular file inside {resolved_root}"
            )
        if norm_entry not in queued:
            queue.appendleft(norm_entry)
            queued.add(norm_entry)

    scanned: set[str] = set()
    all_findings: list[StaticScanFinding] = []
    while queue:
        rel = queue.popleft()
        if rel in scanned:
            continue
        scanned.add(rel)
        raw = raw_bytes_only[rel]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            if len(all_findings) < MAX_FINDINGS_PER_SCAN:
                all_findings.append(
                    StaticScanFinding(
                        rule="invalid-nix-encoding",
                        file=rel,
                        line=1,
                        detail=f"invalid UTF-8 in Nix file: {exc}",
                    )
                )
            continue
        file_findings, imports = _scan_nix_source_with_imports(text, rel)
        for finding in file_findings:
            if len(all_findings) < MAX_FINDINGS_PER_SCAN:
                all_findings.append(finding)
        for imp_line, imp_raw in imports:
            target = _resolve_static_import_relpath(rel, imp_raw, raw_bytes_only, dir_set)
            if target is None:
                if len(all_findings) < MAX_FINDINGS_PER_SCAN:
                    all_findings.append(
                        StaticScanFinding(
                            rule="invalid-import-target",
                            file=rel,
                            line=imp_line,
                            detail=f"static import target {imp_raw!r} does not resolve inside recipe tree",
                        )
                    )
            elif target not in scanned and target not in queued:
                queue.append(target)
                queued.add(target)

    # A8: Reject empty executable scans — a tree with zero scanned Nix/entry files cannot pass!
    if not scanned:
        all_findings.append(
            StaticScanFinding(
                rule="empty-recipe-tree",
                file=".",
                line=1,
                detail="no .nix or executable entrypoint files found to scan in recipe tree",
            )
        )

    scan_result = StaticScanResult(
        frontend=norm_fe,
        tree=tree_hex,
        hash_alg=hash_alg,
        scanned_nix_files=tuple(sorted(scanned)),
        findings=tuple(all_findings),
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
) -> VerdictCheckResult:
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
            live_ai = live_ai_reviewer(live_scan)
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
) -> VerdictCheckResult:
    """Verify `recipe_dir` against `store` live (re-digesting & re-scanning)."""
    validate_recipe_frontend(frontend)
    validate_without_ai_mode(without_ai)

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
) -> Iterator[tuple[Path, Path, VerdictCheckResult]]:
    """Single-pass digest + scan + verify + private read-only snapshot for TOCTOU-free Nix evaluation (`H8`)."""
    validate_recipe_frontend(frontend)
    validate_without_ai_mode(without_ai)

    chosen_alg = hash_alg
    if chosen_alg is None:
        live_sha1, files_map, dirs_list = _read_tree_and_scan_single_pass(
            recipe_dir, frontend=frontend, hash_alg="sha1", entry_relpath=entry_relpath
        )
        if live_sha1.tree in store.verdicts:
            live_scan = live_sha1
        elif any(len(k) == 64 for k in store.verdicts):
            live_sha256, files_map, dirs_list = _read_tree_and_scan_single_pass(
                recipe_dir, frontend=frontend, hash_alg="sha256", entry_relpath=entry_relpath
            )
            live_scan = live_sha256 if live_sha256.tree in store.verdicts else live_sha1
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
    )

    norm_entry = posixpath.normpath(entry_relpath)
    snap_parent = Path(tempfile.mkdtemp(prefix="tendcf-recipe-snap-"))
    os.chmod(snap_parent, 0o700)
    snap_root = snap_parent / "tree"
    snap_root.mkdir(mode=0o700)
    try:
        _materialize_readonly_snapshot(snap_root, files_map, dirs_list)
        yield snap_root, snap_root / norm_entry, check
    finally:
        _cleanup_readonly_snapshot(snap_root, dirs_list)
        shutil.rmtree(snap_parent, ignore_errors=True)
