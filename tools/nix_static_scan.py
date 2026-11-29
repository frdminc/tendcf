#!/usr/bin/env python3
"""Shared pure-stdlib D-b executable Nix recipe static scanner (`plugin-layout.md` §4).

Pure stdlib (`python3 -I -S` compatible, zero `compiler/`/`plugins/`/`contrib/` imports).
Shared directly by BOTH:
  - `compiler/tendcf/import_verdict.py` (compile/import time)
  - `tools/release_pipeline.py` (plugin-free Job B′ preflight, Job B′, and Job B)

so every stage executes the EXACT same O(n) Nix tokenizer, explicit `builtins.*` allowlist,
direct-application context rules, path/URI checks, transitive `import` traversal regardless
of filename suffix, and Guix/Guile unconditional refusal.
"""

from __future__ import annotations

import posixpath
import re
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

STATIC_SCANNER_VERSION = 1
MAX_FINDINGS_PER_SCAN = 256
MAX_TOKENS_PER_FILE = 250_000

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


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _contains_forbidden_uri_scheme(value: str, *, _work_counter: list[int] | None = None) -> bool:
    """Strictly O(n) check for forbidden URI schemes inside decoded string literals (`A5`)."""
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
        lo = max(0, sep - max_exact)
        tail = value[lo:sep].lower()
        for scheme in _EXACT_URI_SCHEMES:
            if tail.endswith(scheme):
                before_idx = sep - len(scheme) - 1
                if before_idx < 0 or not _is_word_char(value[before_idx]):
                    return True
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
    interp_stack: list[tuple[str, int]] = []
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
        op_tok = toks[op_start_idx]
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
    file_bytes_map: Mapping[str, bytes],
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


def scan_nix_files_map(
    raw_bytes_only: Mapping[str, bytes],
    dir_set: set[str],
    *,
    entry_relpath: str | None = None,
) -> tuple[tuple[str, ...], tuple[StaticScanFinding, ...]]:
    """Run deterministic transitive D-b Nix static scan over an in-memory file map.

    Scans EVERY `.nix` file, PLUS explicit `entry_relpath` (regardless of suffix), PLUS every
    statically resolved transitive `import` target regardless of filename suffix.
    Raises `ValueError` if `entry_relpath` is supplied and missing from `raw_bytes_only`.
    """
    initial_files = sorted(k for k in raw_bytes_only if k.lower().endswith(".nix"))
    queue: deque[str] = deque(initial_files)
    queued: set[str] = set(initial_files)
    if entry_relpath is not None:
        norm_entry = posixpath.normpath(entry_relpath)
        if norm_entry not in raw_bytes_only:
            raise ValueError(f"recipe entrypoint {entry_relpath!r} is not a regular file inside recipe tree")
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

    if not scanned:
        all_findings.append(
            StaticScanFinding(
                rule="empty-recipe-tree",
                file=".",
                line=1,
                detail="no .nix or executable entrypoint files found to scan in recipe tree",
            )
        )

    return tuple(sorted(scanned)), tuple(all_findings)
