"""Static validator for the pilot Nix recipe subset (`E7`/`E8`, issue #206).

Job A must establish, BEFORE any Nix process exists, that every file the
evaluator can execute is in the immutable pilot recipe set. `validate_closure`
lexes the entry recipe with a real Nix tokenizer (comments stripped, string
literals distinguished from identifiers, paths and URIs) and follows every
`import <static relative path>` through the staged tree, so extensionless
imported files are checked exactly like `*.nix` files.

The subset is a POSITIVE grammar (everything not listed is refused, with fixed
reason codes only):

* `import` of exactly a static relative path literal (`import ./x`,
  `import (./x)`); extensionless files and directories (`default.nix`) are
  followed. Anything else is `recipe_dynamic_construct`.
* `builtins` only as `builtins.<name>` with `<name>` in `ALLOWED_BUILTINS`:
  pure data, math, string, list and attribute-set functions. `builtins.readFile`
  is allowed ONLY with a static relative path literal operand
  (`builtins.readFile ./model.json`, optionally parenthesised) naming a regular
  file of the staged tree. `path`, `readDir`, `pathExists`, `toFile`, `getEnv`,
  fetchers, `getFlake`, `importNative`, `exec`, `storePath`, `findFile`,
  `nixPath`, `scopedImport`, `derivation` and every other name are refused
  (`foreign_recipe_source` for known foreign sources, `recipe_builtin_not_allowed`
  for the rest). Bare `builtins`, `with builtins`, `builtins."x"`,
  `builtins.${...}` and `builtins.builtins` are refused.
* An interpolation `${...}` outside a string is allowed only in attribute-set
  KEY position (`{ "${k}" = v; }` / `{ ${k} = v; }`, i.e. directly after `{` or
  `;`), where it merely names an attribute; as an attribute SELECTION or
  has-attribute operand (`x.${k}`, `x ? ${k}`, `x."${k}"`, `x ? "${k}"`) it is refused.
  Inside a list `[ ... ]` adjacent tokens are separate elements, not an application,
  so `import` / `builtins.readFile` directly at list level (`[ import ./a.nix ]`) is
  refused; the application must be parenthesised (`[ (import ./a.nix) ]`). Application
  is left-associative, so `f import ./a.nix` hands `import` to `f`: `import` /
  `builtins.readFile` is accepted only where a callee can start (file start, or after a
  delimiter, operator or keyword such as `=`, `(`, `{`, `;`, `:`, `in`, `then`, `else`),
  never directly after an identifier, literal, `)`, `]` or `}`. The expression
  inside is lexed and checked like any other. Interpolation inside string
  literals is tokenized and checked the same way.
* `<NIX_PATH>` lookups, unquoted URIs, absolute and `~` paths, paths with
  interpolation, and paths whose lexical normalisation leaves the staged root
  (`recipe_path_escape`). `..` segments are allowed only when the path, joined
  to the importing file's directory and normalised, still stays strictly inside
  the staged root (the staged copy has no symlinks, so lexical and OS
  resolution agree): `nix/custom.nix` may `import ../site.nix`; `import
  ../../x` from `nix/` escapes and is refused.

Ordinary string values (including URLs) and comments are not inspected.
`restrict-eval`, an empty `allowed-uris` and an empty `NIX_PATH` remain the
mechanical enforcement; this is the early, auditable refusal.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass

MAX_CLOSURE_FILES = 512
MAX_NESTING = 200

FOREIGN = "foreign_recipe_source"
DYNAMIC = "recipe_dynamic_construct"
ESCAPE = "recipe_path_escape"
LEX = "recipe_lex_error"
UNRESOLVED = "recipe_import_unresolved"
TOO_BIG = "recipe_closure_too_large"
NOT_UTF8 = "recipe_not_utf8"
BUILTIN = "recipe_builtin_not_allowed"

DENIED_NAMES = frozenset(
    {
        "fetchurl", "fetchTarball", "fetchGit", "fetchTree", "fetchMercurial", "fetchClosure",
        "fetchzip", "fetchFromGitHub", "fetchFromGitLab", "getFlake", "importNative", "exec",
        "storePath", "findFile", "nixPath", "scopedImport", "derivation", "derivationStrict", "import",
    }
)
ALLOWED_BUILTINS = frozenset(
    {
        # arithmetic / bits
        "add", "sub", "mul", "div", "lessThan", "ceil", "floor", "bitAnd", "bitOr", "bitXor",
        # lists
        "all", "any", "concatLists", "concatMap", "elem", "elemAt", "filter", "foldl'", "genList",
        "genericClosure", "groupBy", "head", "tail", "length", "map", "partition", "sort", "zipAttrsWith",
        # attribute sets
        "attrNames", "attrValues", "catAttrs", "functionArgs", "getAttr", "hasAttr", "intersectAttrs",
        "listToAttrs", "mapAttrs", "removeAttrs",
        # strings / versions / hashing / (de)serialisation of values
        "baseNameOf", "dirOf", "compareVersions", "concatStringsSep", "hashString", "match", "parseDrvName",
        "replaceStrings", "split", "splitVersion", "stringLength", "substring", "toString", "fromJSON",
        "fromTOML", "toJSON",
        # type tests and control
        "isAttrs", "isBool", "isFloat", "isFunction", "isInt", "isList", "isNull", "isPath", "isString",
        "typeOf", "seq", "deepSeq", "tryEval", "throw",
        # static in-tree data read: the operand is checked separately (`_static_read_target`)
        "readFile",
    }
)
ALLOWED_DUNDER = frozenset({"__functor", "__toString", "__structuredAttrs", "__ignoreNulls"})

_PATHCH = r"[a-zA-Z0-9._+\-]"
_PATH_RE = re.compile(rf"{_PATHCH}*(?:/{_PATHCH}+)+/?")
_HPATH_RE = re.compile(rf"~(?:/{_PATHCH}+)+/?")
_DYNPATH_RE = re.compile(rf"(?:{_PATHCH}*/)+(?=\$\{{)")
_SPATH_RE = re.compile(rf"<{_PATHCH}+(?:/{_PATHCH}+)*>")
_URI_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+\-.]*:[a-zA-Z0-9%/?:@&=+$,\-_.!~*']+")
_ID_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_'\-]*")
_NUM_RE = re.compile(r"[0-9]+(?:\.[0-9]*)?(?:[eE][+\-]?[0-9]+)?")


class NixSubsetError(ValueError):
    """The recipe set is outside the pilot subset. `reason` is a fixed code; the text is never used."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Tok:
    kind: str  # id | path | str | istr (string with ${...}) | num | punct
    text: str = ""


def _lex_string(src: str, i: int, out_contexts: list[list[Tok]], depth: int) -> tuple[int, bool]:
    """`src[i] == '"'`; return `(index after the closing quote, interpolated)`, lexing `${...}` as nested expressions."""
    n = len(src)
    i += 1
    interpolated = False
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1, interpolated
        elif c == "$" and src.startswith("${", i):
            interpolated = True
            i = _lex_expr(src, i + 2, out_contexts, depth + 1, until_brace=True)
        else:
            i += 1
    raise NixSubsetError(LEX)


def _lex_indented(src: str, i: int, out_contexts: list[list[Tok]], depth: int) -> tuple[int, bool]:
    """`src[i:i+2] == "''"`; return `(index after the closing `''`, interpolated)`."""
    n = len(src)
    i += 2
    interpolated = False
    while i < n:
        if src.startswith("''", i):
            nxt = src[i + 2 : i + 3]
            if nxt == "$":
                i += 3
            elif nxt == "'":
                i += 3
            elif nxt == "\\":
                i += 4
            else:
                return i + 2, interpolated
        elif src.startswith("${", i):
            interpolated = True
            i = _lex_expr(src, i + 2, out_contexts, depth + 1, until_brace=True)
        else:
            i += 1
    raise NixSubsetError(LEX)


def _lex_expr(src: str, i: int, out_contexts: list[list[Tok]], depth: int, *, until_brace: bool) -> int:
    """Lex one expression context; append its token list to `out_contexts`.

    With `until_brace` the context ends at the unmatched `}` (returns the index
    after it); otherwise it ends at the end of `src`.
    """
    if depth > MAX_NESTING:
        raise NixSubsetError(LEX)
    toks: list[Tok] = []
    out_contexts.append(toks)
    n = len(src)
    braces = 0
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
        elif c == "#":
            j = src.find("\n", i)
            i = n if j < 0 else j + 1
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                raise NixSubsetError(LEX)
            i = j + 2
        elif c == '"':
            i, interp = _lex_string(src, i, out_contexts, depth)
            toks.append(Tok("istr" if interp else "str"))
        elif src.startswith("''", i):
            i, interp = _lex_indented(src, i, out_contexts, depth)
            toks.append(Tok("istr" if interp else "str"))
        elif src.startswith("${", i):
            toks.append(Tok("punct", "${"))
            i = _lex_expr(src, i + 2, out_contexts, depth + 1, until_brace=True)
            toks.append(Tok("punct", "}"))
        elif (c == "/" or c in "._+-" or c.isalnum()) and _DYNPATH_RE.match(src, i):
            raise NixSubsetError(DYNAMIC)  # path literal with `${...}` interpolation
        elif c == "<":
            m = _SPATH_RE.match(src, i)
            if m:
                raise NixSubsetError(FOREIGN)
            toks.append(Tok("punct", "<"))
            i += 1
        elif c == "~":
            raise NixSubsetError(ESCAPE)
        elif c == "{":
            braces += 1
            toks.append(Tok("punct", "{"))
            i += 1
        elif c == "}":
            if braces == 0:
                if until_brace:
                    return i + 1
                raise NixSubsetError(LEX)
            braces -= 1
            toks.append(Tok("punct", "}"))
            i += 1
        elif c in "[]();:,=@?!+*|&>":
            toks.append(Tok("punct", c))
            i += 1
        elif src.startswith("...", i):
            toks.append(Tok("punct", "..."))
            i += 3
        elif c == "." and not (_PATH_RE.match(src, i)):
            toks.append(Tok("punct", "."))
            i += 1
        elif c == "/" and not src.startswith("//", i) and _PATH_RE.match(src, i) is None:
            # absolute path literal `/x/y` is matched below; a lone `/` is division
            toks.append(Tok("punct", "/"))
            i += 1
        elif c == "/" and src.startswith("//", i):
            toks.append(Tok("punct", "//"))
            i += 2
        elif c == "/":
            raise NixSubsetError(ESCAPE)  # absolute path literal
        elif c == "-" and not (_PATH_RE.match(src, i)) and not _ID_RE.match(src, i):
            toks.append(Tok("punct", "-"))
            i += 1
        else:
            m_path = _PATH_RE.match(src, i)
            if m_path and (c.isalnum() or c in "._+-"):
                text = m_path.group(0)
                end = m_path.end()
                if src.startswith("${", end):
                    raise NixSubsetError(DYNAMIC)
                toks.append(Tok("path", text))
                i = end
                continue
            m_uri = _URI_RE.match(src, i)
            if m_uri:
                raise NixSubsetError(FOREIGN)
            m_id = _ID_RE.match(src, i)
            if m_id:
                toks.append(Tok("id", m_id.group(0)))
                i = m_id.end()
                continue
            m_num = _NUM_RE.match(src, i)
            if m_num:
                toks.append(Tok("num", m_num.group(0)))
                i = m_num.end()
                continue
            raise NixSubsetError(LEX)
    if until_brace:
        raise NixSubsetError(LEX)
    return i


def _normalise(importer_dir: str, literal: str) -> str:
    """Join a relative path literal against its file's directory; refuse leaving the tree."""
    if literal.startswith("/"):
        raise NixSubsetError(ESCAPE)
    joined = posixpath.normpath(posixpath.join(importer_dir, literal)) if importer_dir else posixpath.normpath(literal)
    if joined == ".." or joined.startswith("../") or joined.startswith("/"):
        raise NixSubsetError(ESCAPE)
    return "" if joined == "." else joined


def _static_operand(toks: list[Tok], start: int) -> str | None:
    """The path literal at `toks[start]`, or parenthesised `( path )`; `None` when the operand is anything else."""
    n = len(toks)
    if start < n and toks[start].kind == "path":
        return toks[start].text
    if (
        start + 2 < n
        and toks[start] == Tok("punct", "(")
        and toks[start + 1].kind == "path"
        and toks[start + 2] == Tok("punct", ")")
    ):
        return toks[start + 1].text
    return None


# Keywords after which an expression (and so a callee) starts; every other identifier ends an expression.
# `or` is deliberately absent: Nix also allows an attribute NAMED `or` (`a.or import ./x.nix` applies `a.or` to
# `import`), so the lexical token cannot tell the selection default from an attribute; `a.b or (import ./x.nix)`
# must be parenthesized.
_EXPR_START_KEYWORDS = frozenset({"in", "then", "else", "if", "with", "assert"})
_EXPR_END_PUNCT = frozenset({")", "]", "}"})


def _callee_start(prev: Tok | None) -> bool:
    """`True` when a token after `prev` can start an application chain (so it is the callee, not an argument).

    Application is left-associative: in `f import ./a.nix` the operand of `import`
    is NOT `./a.nix` (`f import` is applied to it), so `import` / `builtins.readFile`
    is accepted only at the start of the file or after a delimiter, operator or
    keyword, never straight after an expression token (identifier, literal,
    `)`, `]`, `}`).
    """
    if prev is None:
        return True
    if prev.kind == "punct":
        return prev.text not in _EXPR_END_PUNCT
    return prev.kind == "id" and prev.text in _EXPR_START_KEYWORDS


_OPENERS = {"(": ")", "[": "]", "{": "}", "${": "}"}
_CLOSERS = frozenset({")", "]", "}"})


def _innermost_brackets(toks: list[Tok]) -> list[str]:
    """For each token index, the innermost enclosing opener (`(`, `[`, `{`, `${`) or `""` at top level."""
    stack: list[str] = []
    out: list[str] = []
    for tok in toks:
        if tok.kind == "punct" and tok.text in _CLOSERS:
            out.append(stack[-1] if stack else "")
            if stack:
                stack.pop()
            continue
        out.append(stack[-1] if stack else "")
        if tok.kind == "punct" and tok.text in _OPENERS:
            stack.append(tok.text)
    return out


def _check_context(toks: list[Tok], importer_dir: str, imports: list[str], reads: list[str]) -> None:
    n = len(toks)
    enclosing = _innermost_brackets(toks)
    for idx, tok in enumerate(toks):
        nxt = toks[idx + 1] if idx + 1 < n else None
        prev = toks[idx - 1] if idx > 0 else None
        if tok.kind == "istr" and prev in (Tok("punct", "."), Tok("punct", "?")):
            # `x."${k}"` / `x ? "${k}"`: a dynamic attribute selector; declaration keys (`{ "${k}" = v; }`) are fine
            raise NixSubsetError(DYNAMIC)
        if tok == Tok("punct", "${"):
            # attribute-set KEY position only; `x.${k}` / `x ? ${k}` select dynamically
            if prev not in (Tok("punct", "{"), Tok("punct", ";")):
                raise NixSubsetError(DYNAMIC)
            continue
        if tok.kind == "path":
            _normalise(importer_dir, tok.text)  # refuses escapes and absolute paths
            continue
        if tok.kind != "id":
            continue
        name = tok.text
        if prev == Tok("punct", "."):
            continue  # attribute selection (`builtins.<name>` itself is checked at `builtins`)
        if name == "builtins":
            after = toks[idx + 2] if idx + 2 < n else None
            if nxt != Tok("punct", ".") or after is None or after.kind != "id":
                raise NixSubsetError(DYNAMIC)
            if after.text in DENIED_NAMES or after.text == "builtins":
                raise NixSubsetError(FOREIGN)
            if after.text not in ALLOWED_BUILTINS:
                raise NixSubsetError(BUILTIN)
            if after.text == "readFile":
                if enclosing[idx] == "[" or not _callee_start(prev):
                    raise NixSubsetError(DYNAMIC)  # list elements are not applications: `[ builtins.readFile ./a ]`
                target = _static_operand(toks, idx + 3)
                if target is None:
                    raise NixSubsetError(DYNAMIC)
                reads.append(_normalise(importer_dir, target))
            continue
        if name.startswith("__") and name not in ALLOWED_DUNDER:
            raise NixSubsetError(FOREIGN)
        if name == "import":
            if nxt == Tok("punct", "="):
                continue  # a binding named `import`
            if enclosing[idx] == "[" or not _callee_start(prev):
                # `[ import ./a.nix ]` keeps `import` as a value; `f import ./a.nix` passes it to `f`
                raise NixSubsetError(DYNAMIC)
            target = _static_operand(toks, idx + 1)
            if target is None:
                raise NixSubsetError(DYNAMIC)
            imports.append(_normalise(importer_dir, target))
            continue
        if name in DENIED_NAMES:
            if nxt == Tok("punct", "="):
                continue  # binding of a user-defined name
            raise NixSubsetError(FOREIGN)


def _imports_of(source: str, importer_dir: str) -> tuple[list[str], list[str]]:
    contexts: list[list[Tok]] = []
    _lex_expr(source, 0, contexts, 0, until_brace=False)
    imports: list[str] = []
    reads: list[str] = []
    for toks in contexts:
        _check_context(toks, importer_dir, imports, reads)
    return imports, reads


def validate_closure(
    entry: str,
    read: Callable[[str], bytes | None],
    is_dir: Callable[[str], bool],
    is_file: Callable[[str], bool] | None = None,
) -> dict[str, bytes]:
    """Validate the static import closure of `entry`; return `{relpath: bytes}` of every recipe file.

    `read(rel)` returns the staged bytes of a regular file (or `None`), and
    `is_dir(rel)` tells whether `rel` is a staged directory (imported as its
    `default.nix`); `is_file(rel)` (default: `read(rel) is not None`) tells whether a
    static `builtins.readFile` target is a regular file of the staged tree.
    Raises `NixSubsetError` with a fixed reason.
    """
    if is_file is None:
        def is_file(rel: str) -> bool:  # noqa: F811 - default implementation
            return read(rel) is not None

    closure: dict[str, bytes] = {}
    pending = [entry]
    while pending:
        rel = pending.pop()
        if rel in closure:
            continue
        if len(closure) >= MAX_CLOSURE_FILES:
            raise NixSubsetError(TOO_BIG)
        data = read(rel)
        if data is None:
            raise NixSubsetError(UNRESOLVED)
        try:
            source = data.decode("utf-8")
        except UnicodeDecodeError:
            raise NixSubsetError(NOT_UTF8) from None
        if "\x00" in source:
            raise NixSubsetError(NOT_UTF8)
        closure[rel] = data
        importer_dir = posixpath.dirname(rel)
        imports, reads = _imports_of(source, importer_dir)
        for data_target in reads:
            if not is_file(data_target):
                raise NixSubsetError(UNRESOLVED)
        for target in imports:
            if is_dir(target):
                target = posixpath.join(target, "default.nix") if target else "default.nix"
            if target not in closure:
                pending.append(target)
    return closure
