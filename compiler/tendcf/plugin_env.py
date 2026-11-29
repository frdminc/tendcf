"""Pre-install wheel verifier, isolated plugin environment, and non-deduplicating entry-point scanner (#47).

Implements `docs/architecture/plugin-layout.md` §4 (Activation steps 2–3, 6), the #46/#48
adversary security requirements, and Fable R1 hardening (H1, M1, M2, M4, M6, M9, L3, L5, L6):
1. Verify BEFORE installing, reading each wheel ONCE into memory (zero TOCTOU, M1):
   - Wheels only (PEP 427 `.whl`; sdists refused), filename/dist-info tied to METADATA `Name`/`Version`.
   - Refuses `.pth`, `sitecustomize.py`, `usercustomize.py`, `.egg-link`, `.data/`, symlinks,
     traversal, duplicate/case-colliding ZIP members, and any top-level `tendcf`/`nix2cf` stem
     (including `.pyc` / `.so` / `.abi3.so`, L6).
   - Full `.dist-info/RECORD` SHA-256 verification and PEP 508 environment-marker evaluation
     for `Requires-Dist` transitive closure completeness (L5).
2. Install strictly into an isolated plugin environment (never `sys.prefix`, `tendcf/`, `tools/`,
   or `site-private`), refusing to overwrite non-empty non-plugin-env directories (M2), refusing
   cross-wheel file/version/SHA-256 collisions (M9), extracting strictly from in-memory verified
   wheel bytes, storing verified wheel copies in a shared SHA-256 wheel cache (M6) plus per-env
   `.verified-wheels/`, and verifying the staged dir BEFORE atomic promotion.
3. At load/verify time (H1): anchor every extracted file in `plugin_env` byte-for-byte to the
   SHA-256-verified pinned wheels, refuse ANY unlisted file or directory (including `__pycache__`
   and `.pyc`), verify receipt `plugin_set_digest(site_root=...)`, and scan `*.dist-info`
   without deduplication (never `importlib.metadata`).
"""

from __future__ import annotations

import base64
import configparser
import contextlib
import csv
import email.parser
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import sys
import sysconfig
import tempfile
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .plugin_manifest import (
    ALLOWED_ENTRY_POINT_GROUPS,
    FORBIDDEN_EXTERNAL_DISTRIBUTIONS,
    PluginManifestError,
    PluginPin,
    PluginReleaseManifest,
    SitePluginsConfig,
    normalize_dist_name,
    parse_wheel_filename_parts,
    parse_wheel_filename_tags,
    plugin_env_mutation_lock,
    read_regular_file_bytes,
    validate_wheel_filename,
)
from .plugins import RESERVED_PLUGIN_NAMES

MAX_WHEEL_BYTES = 50 * 1024 * 1024
MAX_WHEEL_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_WHEEL_MEMBERS = 10_000

RECEIPT_FILENAME = ".tendcf-plugin-env.json"
RECEIPT_SCHEMA_VERSION = 1
VERIFIED_WHEELS_DIR = ".verified-wheels"

BASE_COMPILER_DISTRIBUTIONS: frozenset[str] = frozenset({"pyyaml", "jsonschema", "rfc8785"})

FORBIDDEN_TOPLEVEL_STEMS: frozenset[str] = frozenset({"tendcf", "nix2cf"})
FORBIDDEN_STARTUP_BASENAMES: frozenset[str] = frozenset({"sitecustomize.py", "usercustomize.py"})
FORBIDDEN_STARTUP_SUFFIXES: tuple[str, ...] = (".pth", ".egg-link")

FORBIDDEN_EP_GROUPS: frozenset[str] = frozenset({"tendcf.supervisors"})
PUBLIC_EP_GROUPS: frozenset[str] = frozenset(ALLOWED_ENTRY_POINT_GROUPS.values())

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_EXTRA_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_SPEC_ITEM_RE = re.compile(r"^\s*(===|==|!=|<=|>=|~=|<|>)\s*([^\s,;()]+)\s*$")
_PEP440_RE = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.VERBOSE | re.IGNORECASE,
)
_PEP440_PRE_MAP = {
    "a": 0,
    "alpha": 0,
    "b": 1,
    "beta": 1,
    "c": 2,
    "rc": 2,
    "pre": 2,
    "preview": 2,
}
_MARKER_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lparen>\() |
        (?P<rparen>\)) |
        (?P<op>===|==|!=|<=|>=|~=|<|>|not\s+in\b|in\b|and\b|or\b) |
        (?P<str>'[^']*'|"[^"]*") |
        (?P<ident>[A-Za-z_][A-Za-z0-9_.]*)
    )""",
    re.VERBOSE,
)


class PluginEnvError(Exception):
    """Wheel verification, isolated environment staging, or entry-point discovery failed closed."""


@dataclass(frozen=True)
class ParsedRequirement:
    raw: str
    distribution: str  # normalized distribution name
    extras: tuple[str, ...]  # normalized requested extras
    specifiers: tuple[tuple[str, str], ...]  # ((op, ver_str), ...)
    marker: str | None


@dataclass(frozen=True)
class VerifiedWheel:
    path: Path
    filename: str
    distribution: str
    normalized_distribution: str
    version: str
    sha256: str
    dist_info_dir: str
    requires_dist: tuple[ParsedRequirement, ...]
    ep_map: dict[str, dict[str, str]]  # group -> {name -> module:attr}
    raw_bytes: bytes
    member_bytes: dict[str, bytes]


@dataclass(frozen=True)
class DiscoveredEntryPoint:
    group: str
    name: str
    value: str  # module:attr
    distribution: str
    version: str
    dist_info_dir: str


def _record_sha256_b64(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _parse_entry_points_strict(text: str, *, context: str) -> dict[str, dict[str, str]]:
    """Parse PEP 621 / importlib `entry_points.txt` refusing duplicate sections or duplicate keys."""
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = lambda optionstr: optionstr  # type: ignore[assignment]
    try:
        parser.read_string(text, source=context)
    except configparser.Error as exc:
        raise PluginEnvError(f"{context}: invalid or duplicate entry_points.txt: {exc}") from exc
    out: dict[str, dict[str, str]] = {}
    for section in parser.sections():
        sec_map: dict[str, str] = {}
        for key, val in parser.items(section):
            k = key.strip()
            v = val.strip()
            if not k or not v:
                raise PluginEnvError(f"{context}: empty entry point in [{section}]")
            if k in sec_map:
                raise PluginEnvError(f"{context}: duplicate entry point {k!r} in [{section}]")
            sec_map[k] = v
        out[section.strip()] = sec_map
    return out


def _check_member_path(name: str, *, wheel_name: str) -> list[str]:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        raise PluginEnvError(f"wheel {wheel_name}: unsafe archive member path {name!r}")
    parts = [p for p in name.split("/") if p != ""]
    if not parts or any(p in (".", "..") for p in parts):
        raise PluginEnvError(f"wheel {wheel_name}: path traversal member {name!r}")
    if ":" in parts[0]:
        raise PluginEnvError(f"wheel {wheel_name}: drive-prefixed member {name!r}")

    # Refuse __pycache__ / .pyc / .pyo inside wheels so only verified source runs (H1).
    for part in parts:
        if part.lower() == "__pycache__":
            raise PluginEnvError(f"wheel {wheel_name}: precompiled __pycache__ entry refused: {name!r}")
    basename_lower = parts[-1].lower()
    if basename_lower.endswith((".pyc", ".pyo")):
        raise PluginEnvError(f"wheel {wheel_name}: precompiled bytecode file refused: {name!r}")
    if basename_lower in FORBIDDEN_STARTUP_BASENAMES or basename_lower.endswith(FORBIDDEN_STARTUP_SUFFIXES):
        raise PluginEnvError(
            f"wheel {wheel_name}: forbidden startup hook file {name!r} "
            "(.pth / sitecustomize.py / usercustomize.py / .egg-link are unconditionally refused)"
        )

    # L6 + N-5: forbid ANY top-level member whose stem before the first dot is `tendcf`, `nix2cf`,
    # or a Python standard library module name (prevents shadowing json/os/hashlib/etc.).
    top_lower = parts[0].lower()
    top_stem = top_lower.split(".", 1)[0]
    if top_stem in FORBIDDEN_TOPLEVEL_STEMS:
        raise PluginEnvError(
            f"wheel {wheel_name}: dependency-confusion attempt — forbidden top-level tendcf/nix2cf entry {name!r}"
        )
    if not top_lower.endswith(".dist-info") and not top_lower.endswith(".data"):
        if top_stem in sys.stdlib_module_names:
            raise PluginEnvError(
                f"wheel {wheel_name}: top-level member {name!r} shadows Python standard library module {top_stem!r} (refused)"
            )
    if top_lower.endswith(".dist-info"):
        dist_prefix = top_lower[: -len(".dist-info")].split("-", 1)[0]
        if normalize_dist_name(dist_prefix) in FORBIDDEN_EXTERNAL_DISTRIBUTIONS:
            raise PluginEnvError(
                f"wheel {wheel_name}: dependency-confusion attempt — forbidden dist-info {parts[0]!r}"
            )
    if top_lower.endswith(".data"):
        raise PluginEnvError(
            f"wheel {wheel_name}: .data/ wheel scheme entry refused ({name!r}); pure-wheel top-level layout required"
        )
    return parts


# --- PEP 440 version comparator & PEP 508 environment marker / Requires-Dist evaluator (L5) ---

def _pep508_env(*, extra: str = "") -> dict[str, str]:
    vi = sys.version_info
    py_ver = f"{vi.major}.{vi.minor}"
    py_full = f"{vi.major}.{vi.minor}.{vi.micro}"
    impl_ver = sys.implementation.version
    implementation_version = f"{impl_ver.major}.{impl_ver.minor}.{impl_ver.micro}"
    if impl_ver.releaselevel != "final":
        rl_map = {"alpha": "a", "beta": "b", "candidate": "rc"}
        rl_tag = rl_map.get(impl_ver.releaselevel, impl_ver.releaselevel[0])
        implementation_version += f"{rl_tag}{impl_ver.serial}"
    return {
        "os_name": os.name,
        "sys_platform": sys.platform,
        "platform_machine": platform.machine(),
        "platform_python_implementation": platform.python_implementation(),
        "platform_release": platform.release(),
        "platform_system": platform.system(),
        "platform_version": platform.version(),
        "python_version": py_ver,
        "python_full_version": py_full,
        "implementation_name": sys.implementation.name,
        "implementation_version": implementation_version,
        "extra": extra,
    }


def _parse_pep440(ver_str: str, *, context: str) -> tuple[int, tuple[int, ...], tuple[Any, ...], bool]:
    """Parse a PEP 440 version into (epoch, raw_release, cmp_key, has_local)."""
    m = _PEP440_RE.match(ver_str)
    if not m:
        raise PluginEnvError(f"{context}: invalid PEP 440 version {ver_str!r}")
    epoch = int(m.group("epoch") or 0)
    raw_release = tuple(int(p) for p in m.group("release").split("."))
    norm_rel_list = list(raw_release)
    while len(norm_rel_list) > 1 and norm_rel_list[-1] == 0:
        norm_rel_list.pop()
    norm_release = tuple(norm_rel_list)

    pre_l = m.group("pre_l")
    pre_n = int(m.group("pre_n") or 0) if pre_l is not None else None
    post_present = m.group("post") is not None
    if m.group("post_n1") is not None:
        post_n = int(m.group("post_n1"))
    elif m.group("post_l") is not None:
        post_n = int(m.group("post_n2") or 0)
    else:
        post_n = 0
    dev_present = m.group("dev") is not None
    dev_n = int(m.group("dev_n") or 0) if dev_present else 0
    local_raw = m.group("local")

    if pre_l is None and not post_present and dev_present:
        stage = (0, 0, 0)
    elif pre_l is not None:
        stage = (1, _PEP440_PRE_MAP[pre_l.lower()], pre_n or 0)
    else:
        stage = (2, 0, 0)

    post_key = (1, post_n) if post_present else (0, 0)
    dev_key = (0, dev_n) if dev_present else (1, 0)
    if local_raw is not None:
        local_parts = tuple(
            (0, int(tok)) if tok.isdigit() else (1, tok.lower())
            for tok in re.split(r"[-_.]", local_raw)
        )
        local_key: tuple[Any, ...] = (1, local_parts)
    else:
        local_key = (0, ())

    cmp_key = (epoch, norm_release, stage, post_key, dev_key, local_key)
    return epoch, raw_release, cmp_key, (local_raw is not None)


def _strip_local_key(cmp_key: tuple[Any, ...]) -> tuple[Any, ...]:
    return (*cmp_key[:5], (0, ()))


def _pep440_match_prefix(cand: str, prefix_spec: str, *, context: str) -> bool:
    """Match PEP 440 `== X.Y.*` wildcard prefix using zero-padded numeric release segments (R4 E).

    Per PEP 440, `.*` prefix matching is ONLY valid immediately after numeric release segments
    (`[N!]X(.Y)*.*`); pre-release, post-release, dev-release, and local suffixes before `.*` are
    invalid specifiers and MUST be refused.
    """
    prefix_body = prefix_spec[:-2].strip()
    if not prefix_body:
        raise PluginEnvError(f"{context}: invalid PEP 440 wildcard specifier {prefix_spec!r}")
    p_epoch, p_raw_rel, p_key, p_has_local = _parse_pep440(prefix_body, context=context)
    if p_has_local or p_key[2][0] != 2 or p_key[3][0] != 0 or p_key[4][0] != 1:
        raise PluginEnvError(
            f"{context}: invalid PEP 440 wildcard specifier {prefix_spec!r} "
            "(wildcard '.*' is only valid after numeric release segments, never pre/post/dev/local suffixes)"
        )
    c_epoch, c_raw_rel, _, _ = _parse_pep440(cand, context=context)
    if c_epoch != p_epoch:
        return False
    pad_len = len(p_raw_rel)
    c_padded = c_raw_rel + (0,) * max(0, pad_len - len(c_raw_rel))
    return c_padded[:pad_len] == p_raw_rel


def _pep440_spec_matches(candidate: str, op: str, spec_ver: str, *, context: str) -> bool:
    """Evaluate a PEP 440 version specifier `(op, spec_ver)` against `candidate`."""
    spec_s = spec_ver.strip()
    if op == "===":
        # PEP 440 arbitrary equality is case-insensitive.
        return candidate.strip().lower() == spec_s.lower()
    if op in ("==", "!=") and spec_s.endswith(".*"):
        matched = _pep440_match_prefix(candidate, spec_s, context=context)
        return matched if op == "==" else (not matched)
    if spec_s.endswith(".*"):
        raise PluginEnvError(f"{context}: wildcard '.*' is only allowed with '==' or '!=' (got {op}{spec_s!r})")

    c_epoch, _, c_key, _ = _parse_pep440(candidate, context=context)
    s_epoch, s_raw_rel, s_key, s_has_local = _parse_pep440(spec_s, context=context)

    if op == "~=":
        if len(s_raw_rel) < 2:
            raise PluginEnvError(f"{context}: compatible release '~=' requires at least two release segments ({spec_s!r})")
        if s_has_local:
            raise PluginEnvError(f"{context}: compatible release '~=' may not specify a local version ({spec_s!r})")
        if _strip_local_key(c_key) < _strip_local_key(s_key):
            return False
        prefix_str = f"{s_epoch}!{'.'.join(str(x) for x in s_raw_rel[:-1])}.*" if s_epoch else f"{'.'.join(str(x) for x in s_raw_rel[:-1])}.*"
        return _pep440_match_prefix(candidate, prefix_str, context=context)

    # PEP 440 exclusive ordered comparison same-release exclusions:
    # - `>V` must NOT match a post-release of V (when V is not itself a post-release).
    # - `<V` must NOT match a pre-release or dev-release of V (when V is final/non-dev).
    same_release = c_epoch == s_epoch and c_key[1] == s_key[1]
    if same_release and op == ">":
        if c_key[2] == s_key[2] and c_key[3][0] == 1 and s_key[3][0] == 0:
            return False
    if same_release and op == "<":
        if s_key[2] == (2, 0, 0) and s_key[3][0] == 0 and s_key[4][0] == 1 and c_key[2][0] in (0, 1):
            return False
        if s_key[4][0] == 1 and c_key[2] == s_key[2] and c_key[3] == s_key[3] and c_key[4][0] == 0:
            return False

    c_cmp = c_key if (op in ("==", "!=") and s_has_local) else _strip_local_key(c_key)
    s_cmp = s_key if (op in ("==", "!=") and s_has_local) else _strip_local_key(s_key)
    if op == "==":
        return c_cmp == s_cmp
    if op == "!=":
        return c_cmp != s_cmp
    if op == "<":
        return c_cmp < s_cmp
    if op == "<=":
        return c_cmp <= s_cmp
    if op == ">":
        return c_cmp > s_cmp
    if op == ">=":
        return c_cmp >= s_cmp
    raise PluginEnvError(f"{context}: unsupported PEP 440 operator {op!r}")


def _marker_is_active(expr: str, *, extra: str = "", context: str) -> bool:
    """Evaluate a PEP 508 marker expression with the given active `extra` (normalized)."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        if expr[pos].isspace():
            pos += 1
            continue
        m = _MARKER_TOKEN_RE.match(expr, pos)
        if not m:
            raise PluginEnvError(f"{context}: cannot parse PEP 508 marker {expr!r} at offset {pos}")
        kind = m.lastgroup or ""
        val = m.group(kind)
        # Preserve whitespace inside quoted string literals; normalize whitespace only for operators.
        tokens.append((kind, re.sub(r"\s+", " ", val) if kind == "op" else val))
        pos = m.end()

    norm_extra = normalize_dist_name(extra) if extra else ""
    env = _pep508_env(extra=norm_extra)
    idx = 0

    def parse_or() -> bool:
        nonlocal idx
        left = parse_and()
        while idx < len(tokens) and tokens[idx] == ("op", "or"):
            idx += 1
            right = parse_and()
            left = left or right
        return left

    def parse_and() -> bool:
        nonlocal idx
        left = parse_atom()
        while idx < len(tokens) and tokens[idx] == ("op", "and"):
            idx += 1
            right = parse_atom()
            left = left and right
        return left

    def resolve_val() -> tuple[str, int, bool]:
        """Return (value_str, ver_mode, is_extra_var) where ver_mode: 0=str, 1=soft_ver, 2=strict_ver."""
        nonlocal idx
        if idx >= len(tokens):
            raise PluginEnvError(f"{context}: unexpected end of PEP 508 marker {expr!r}")
        kind, val = tokens[idx]
        idx += 1
        if kind == "str":
            return val[1:-1], 0, False
        if kind == "ident":
            if val not in env:
                raise PluginEnvError(f"{context}: unknown PEP 508 marker variable {val!r}")
            if val in ("python_version", "python_full_version", "implementation_version"):
                ver_mode = 2
            elif val in ("platform_release", "platform_version"):
                ver_mode = 1
            else:
                ver_mode = 0
            return env[val], ver_mode, (val == "extra")
        raise PluginEnvError(f"{context}: unexpected token {val!r} in PEP 508 marker {expr!r}")

    def parse_atom() -> bool:
        nonlocal idx
        if idx >= len(tokens):
            raise PluginEnvError(f"{context}: unexpected end of PEP 508 marker {expr!r}")
        if tokens[idx][0] == "lparen":
            idx += 1
            val = parse_or()
            if idx >= len(tokens) or tokens[idx][0] != "rparen":
                raise PluginEnvError(f"{context}: unmatched '(' in PEP 508 marker {expr!r}")
            idx += 1
            return val
        lhs, lhs_ver, lhs_extra = resolve_val()
        if idx >= len(tokens) or tokens[idx][0] != "op":
            raise PluginEnvError(f"{context}: expected comparison operator in PEP 508 marker {expr!r}")
        op = tokens[idx][1]
        idx += 1
        rhs, rhs_ver, rhs_extra = resolve_val()
        if lhs_extra or rhs_extra:
            # PEP 685: normalize extra names before comparison when either side is `extra`.
            lhs_cmp = normalize_dist_name(lhs) if lhs else ""
            rhs_cmp = normalize_dist_name(rhs) if rhs else ""
        else:
            lhs_cmp, rhs_cmp = lhs, rhs
        if op == "in":
            return lhs_cmp in rhs_cmp
        if op == "not in":
            return lhs_cmp not in rhs_cmp
        ver_mode = max(lhs_ver, rhs_ver)
        if ver_mode > 0:
            try:
                if rhs_ver > lhs_ver:
                    flip = {"==": "==", "===": "===", "!=": "!=", "<": ">", "<=": ">=", ">": "<", ">=": "<="}
                    if op not in flip:
                        raise PluginEnvError(f"{context}: unsupported reversed version operator {op!r} in {expr!r}")
                    return _pep440_spec_matches(rhs, flip[op], lhs, context=context)
                return _pep440_spec_matches(lhs, op, rhs, context=context)
            except PluginEnvError:
                # For platform_release/platform_version (soft_ver == 1), fall back to string
                # comparison when OS strings are not PEP 440 versions (e.g. "6.8.0-45-generic").
                if ver_mode == 2:
                    raise
        if op in ("==", "==="):
            return lhs_cmp == rhs_cmp
        if op == "!=":
            return lhs_cmp != rhs_cmp
        if op == "<":
            return lhs_cmp < rhs_cmp
        if op == "<=":
            return lhs_cmp <= rhs_cmp
        if op == ">":
            return lhs_cmp > rhs_cmp
        if op == ">=":
            return lhs_cmp >= rhs_cmp
        raise PluginEnvError(f"{context}: unsupported operator {op!r} in PEP 508 marker {expr!r}")

    res = parse_or()
    if idx != len(tokens):
        raise PluginEnvError(f"{context}: trailing tokens in PEP 508 marker {expr!r}")
    return res


def _parse_requires_dist(headers: list[str], *, wheel_name: str) -> list[ParsedRequirement]:
    """Parse ALL `Requires-Dist` headers preserving extras, PEP 440 specifiers, and PEP 508 markers."""
    out: list[ParsedRequirement] = []
    ctx = f"wheel {wheel_name}"
    for raw in headers:
        req_part, sep, marker_part = raw.partition(";")
        marker: str | None = marker_part.strip() if sep and marker_part.strip() else None
        if marker is not None:
            # Validate marker syntax immediately during wheel verification (fail closed on bad markers).
            _marker_is_active(marker, extra="", context=ctx)

        s = req_part.strip()
        if "@" in s:
            raise PluginEnvError(
                f"{ctx}: direct URL requirement {raw!r} is refused in offline pinned plugin releases"
            )
        m = _REQ_NAME_RE.match(s)
        if not m:
            raise PluginEnvError(f"{ctx}: cannot parse Requires-Dist header {raw!r}")
        dist_name = normalize_dist_name(m.group(1))
        rest = s[m.end() :].strip()

        extras: list[str] = []
        if rest.startswith("["):
            close_idx = rest.find("]")
            if close_idx == -1:
                raise PluginEnvError(f"{ctx}: unclosed extras bracket in Requires-Dist {raw!r}")
            raw_extras = rest[1:close_idx].strip()
            if raw_extras:
                for ex in raw_extras.split(","):
                    ex_s = ex.strip()
                    if not _EXTRA_NAME_RE.match(ex_s):
                        raise PluginEnvError(f"{ctx}: invalid extra name {ex_s!r} in Requires-Dist {raw!r}")
                    norm_ex = normalize_dist_name(ex_s)
                    if norm_ex not in extras:
                        extras.append(norm_ex)
            rest = rest[close_idx + 1 :].strip()

        if rest.startswith("("):
            if not rest.endswith(")"):
                raise PluginEnvError(f"{ctx}: unclosed version specifier parentheses in Requires-Dist {raw!r}")
            rest = rest[1:-1].strip()

        specifiers: list[tuple[str, str]] = []
        if rest:
            items = rest.split(",")
            if len(items) > 1 and items[-1].strip() == "":
                items.pop()
            for item in items:
                item_s = item.strip()
                if not item_s:
                    raise PluginEnvError(f"{ctx}: empty version specifier clause in Requires-Dist {raw!r}")
                sm = _SPEC_ITEM_RE.match(item_s)
                if not sm:
                    raise PluginEnvError(f"{ctx}: invalid version specifier {item_s!r} in Requires-Dist {raw!r}")
                op, ver = sm.group(1), sm.group(2)
                # Validate specifier syntax immediately against dummy version "0.0.0".
                _pep440_spec_matches("0.0.0", op, ver, context=f"{ctx} Requires-Dist {raw!r}")
                specifiers.append((op, ver))

        out.append(
            ParsedRequirement(
                raw=raw,
                distribution=dist_name,
                extras=tuple(extras),
                specifiers=tuple(specifiers),
                marker=marker,
            )
        )
    return out


def _base_compiler_distribution_versions() -> dict[str, str]:
    """Read installed versions for `tendcf` and `BASE_COMPILER_DISTRIBUTIONS` without `importlib.metadata`."""
    versions: dict[str, str] = {}
    targets = BASE_COMPILER_DISTRIBUTIONS | {"tendcf"}
    # Scan real *.dist-info/METADATA in sys.path entries inside sys.prefix/sys.base_prefix.
    allowed_roots = (Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve())
    for raw_entry in sys.path:
        if not raw_entry:
            continue
        p = Path(raw_entry)
        if not p.is_dir():
            continue
        rp = p.resolve()
        if not any(rp == ar or rp.is_relative_to(ar) for ar in allowed_roots):
            continue
        try:
            entries = list(os.scandir(rp))
        except OSError:
            continue
        for ent in entries:
            if not ent.name.endswith(".dist-info") or not ent.is_dir(follow_symlinks=False):
                continue
            meta_p = Path(ent.path) / "METADATA"
            if not meta_p.is_file() or meta_p.is_symlink():
                continue
            try:
                msg = email.parser.Parser().parsestr(meta_p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            m_name = (msg.get("Name") or "").strip()
            m_ver = (msg.get("Version") or "").strip()
            if m_name and m_ver:
                norm_n = normalize_dist_name(m_name)
                if norm_n in targets and norm_n not in versions:
                    versions[norm_n] = m_ver
    # Fallback for editable/source checkout `tendcf` if no dist-info was present.
    if "tendcf" not in versions:
        try:
            from . import __version__ as tendcf_ver
            if isinstance(tendcf_ver, str) and tendcf_ver:
                versions["tendcf"] = tendcf_ver
        except Exception:
            pass
    return versions


def verify_wheel_bytes(
    raw_bytes: bytes,
    *,
    source_path: Path,
    expected_filename: str,
    expected_sha256: str,
    expected_distribution: str,
    expected_version: str,
    is_plugin_wheel: bool,
    expected_entry_point_group: str | None = None,
    expected_plugin_name: str | None = None,
    expected_entry_point: str | None = None,
) -> VerifiedWheel:
    """Cryptographically verify a `.whl` completely from in-memory bytes (zero TOCTOU, M1)."""
    try:
        validate_wheel_filename(expected_filename, label="expected wheel filename")
        fn_dist, fn_ver = parse_wheel_filename_parts(expected_filename)
    except PluginManifestError as exc:
        raise PluginEnvError(str(exc)) from exc

    norm_expected_dist = normalize_dist_name(expected_distribution)
    if norm_expected_dist in FORBIDDEN_EXTERNAL_DISTRIBUTIONS:
        raise PluginEnvError(f"refused external wheel for reserved distribution {expected_distribution!r}")
    if fn_dist != norm_expected_dist or fn_ver != expected_version:
        raise PluginEnvError(
            f"wheel filename {expected_filename!r} disagrees with distribution={expected_distribution!r} version={expected_version!r}"
        )

    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != expected_sha256:
        raise PluginEnvError(
            f"wheel {expected_filename} SHA-256 mismatch: got {actual_sha}, expected {expected_sha256}"
        )

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise PluginEnvError(f"wheel {expected_filename} is not a valid ZIP archive: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_WHEEL_MEMBERS:
            raise PluginEnvError(f"wheel {expected_filename} has too many archive members ({len(infos)})")

        seen_exact: set[str] = set()
        seen_lower: set[str] = set()
        total_uncompressed = 0
        dist_info_dirs: set[str] = set()
        file_bytes: dict[str, bytes] = {}

        for info in infos:
            member_name = info.filename
            if member_name in seen_exact:
                raise PluginEnvError(f"wheel {expected_filename}: duplicate ZIP entry {member_name!r}")
            seen_exact.add(member_name)
            lower_name = member_name.lower()
            if lower_name in seen_lower:
                raise PluginEnvError(
                    f"wheel {expected_filename}: case-colliding ZIP entry {member_name!r} (unsafe on APFS)"
                )
            seen_lower.add(lower_name)

            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                raise PluginEnvError(f"wheel {expected_filename}: symlink ZIP member refused: {member_name!r}")

            if info.is_dir():
                parts = _check_member_path(member_name.rstrip("/"), wheel_name=expected_filename)
                if parts[0].endswith(".dist-info"):
                    dist_info_dirs.add(parts[0])
                continue

            parts = _check_member_path(member_name, wheel_name=expected_filename)
            if parts[0].endswith(".dist-info"):
                dist_info_dirs.add(parts[0])

            if info.file_size > MAX_WHEEL_BYTES:
                raise PluginEnvError(
                    f"wheel {expected_filename}: member {member_name!r} uncompressed size "
                    f"({info.file_size} bytes) exceeds per-member limit ({MAX_WHEEL_BYTES} bytes)"
                )
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_WHEEL_UNCOMPRESSED_BYTES:
                raise PluginEnvError(
                    f"wheel {expected_filename}: uncompressed size exceeds {MAX_WHEEL_UNCOMPRESSED_BYTES} bytes"
                )
            try:
                data = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, OSError) as exc:
                raise PluginEnvError(
                    f"wheel {expected_filename}: failed to read member {member_name!r}: {exc}"
                ) from exc
            if len(data) != info.file_size:
                raise PluginEnvError(f"wheel {expected_filename}: member {member_name!r} size header mismatch")
            file_bytes[member_name] = data

    if len(dist_info_dirs) != 1:
        raise PluginEnvError(
            f"wheel {expected_filename}: expected exactly one .dist-info directory (found {sorted(dist_info_dirs)})"
        )
    dist_info = next(iter(dist_info_dirs))

    # Note 3: tie .dist-info directory name to METADATA Name and Version.
    di_stem = dist_info[: -len(".dist-info")]
    di_dist_raw, di_sep, di_ver = di_stem.rpartition("-")
    if not di_sep or normalize_dist_name(di_dist_raw) != norm_expected_dist or di_ver != expected_version:
        raise PluginEnvError(
            f"wheel {expected_filename}: dist-info dir {dist_info!r} does not match "
            f"distribution={expected_distribution!r} version={expected_version!r}"
        )

    metadata_key = f"{dist_info}/METADATA"
    wheel_meta_key = f"{dist_info}/WHEEL"
    record_key = f"{dist_info}/RECORD"
    for req_key in (metadata_key, wheel_meta_key, record_key):
        if req_key not in file_bytes:
            raise PluginEnvError(f"wheel {expected_filename}: missing required {req_key}")

    try:
        record_text = file_bytes[record_key].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PluginEnvError(f"wheel {expected_filename}: RECORD is not UTF-8: {exc}") from exc

    record_entries: dict[str, tuple[str, str]] = {}
    for row_num, row in enumerate(csv.reader(io.StringIO(record_text)), start=1):
        if not row:
            continue
        if len(row) != 3:
            raise PluginEnvError(f"wheel {expected_filename}: malformed RECORD row {row_num} ({row!r})")
        rec_path, rec_hash, rec_size = row
        if rec_path in record_entries:
            raise PluginEnvError(f"wheel {expected_filename}: duplicate RECORD entry {rec_path!r}")
        record_entries[rec_path] = (rec_hash, rec_size)

    for member_name, data in file_bytes.items():
        if member_name == record_key:
            continue
        if member_name not in record_entries:
            raise PluginEnvError(
                f"wheel {expected_filename}: archive member {member_name!r} is missing from RECORD"
            )
        rec_hash, rec_size = record_entries[member_name]
        if not rec_hash.startswith("sha256="):
            raise PluginEnvError(
                f"wheel {expected_filename}: RECORD entry {member_name!r} must use sha256= digest (got {rec_hash!r})"
            )
        if rec_hash != _record_sha256_b64(data):
            raise PluginEnvError(
                f"wheel {expected_filename}: RECORD SHA-256 mismatch for {member_name!r}"
            )
        if rec_size != str(len(data)):
            raise PluginEnvError(
                f"wheel {expected_filename}: RECORD byte length mismatch for {member_name!r}"
            )
    for rec_path in record_entries:
        if rec_path != record_key and rec_path not in file_bytes:
            raise PluginEnvError(
                f"wheel {expected_filename}: RECORD lists missing archive member {rec_path!r}"
            )

    try:
        meta_msg = email.parser.Parser().parsestr(file_bytes[metadata_key].decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise PluginEnvError(f"wheel {expected_filename}: METADATA is not UTF-8: {exc}") from exc

    meta_name = (meta_msg.get("Name") or "").strip()
    meta_ver = (meta_msg.get("Version") or "").strip()
    if normalize_dist_name(meta_name) != norm_expected_dist:
        raise PluginEnvError(
            f"wheel {expected_filename}: METADATA Name {meta_name!r} does not match expected {expected_distribution!r}"
        )
    if meta_ver != expected_version:
        raise PluginEnvError(
            f"wheel {expected_filename}: METADATA Version {meta_ver!r} does not match expected {expected_version!r}"
        )

    # M4: Verify PEP 425 wheel compatibility (filename tags, WHEEL Tag: headers, and METADATA Requires-Python).
    try:
        wheel_meta_text = file_bytes[wheel_meta_key].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PluginEnvError(f"wheel {expected_filename}: WHEEL is not UTF-8: {exc}") from exc
    _check_wheel_compatibility(
        expected_filename=expected_filename,
        wheel_meta_text=wheel_meta_text,
        requires_python=meta_msg.get("Requires-Python"),
    )

    req_headers = meta_msg.get_all("Requires-Dist") or []
    parsed_reqs = tuple(_parse_requires_dist(req_headers, wheel_name=expected_filename))

    ep_key = f"{dist_info}/entry_points.txt"
    parsed_eps: dict[str, dict[str, str]] = {}
    if ep_key in file_bytes:
        try:
            ep_text = file_bytes[ep_key].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PluginEnvError(f"wheel {expected_filename}: entry_points.txt is not UTF-8: {exc}") from exc
        parsed_eps = _parse_entry_points_strict(ep_text, context=f"{expected_filename}:{ep_key}")

    for forbidden_group in FORBIDDEN_EP_GROUPS:
        if forbidden_group in parsed_eps:
            raise PluginEnvError(
                f"wheel {expected_filename}: forbidden entry-point group [{forbidden_group}] "
                "(supervisor renderers are in-tree only)"
            )

    for grp in PUBLIC_EP_GROUPS:
        kind = "frontend" if grp == "tendcf.frontends" else "importer"
        for ep_name in parsed_eps.get(grp, {}):
            if ep_name in RESERVED_PLUGIN_NAMES.get(kind, frozenset()):
                raise PluginEnvError(
                    f"wheel {expected_filename}: entry point {ep_name!r} in [{grp}] claims reserved built-in name"
                )

    if is_plugin_wheel:
        assert expected_entry_point_group is not None
        assert expected_plugin_name is not None
        assert expected_entry_point is not None
        grp_eps = parsed_eps.get(expected_entry_point_group, {})
        if expected_plugin_name not in grp_eps:
            raise PluginEnvError(
                f"wheel {expected_filename}: missing entry point {expected_plugin_name!r} in "
                f"[{expected_entry_point_group}] (found: {sorted(grp_eps)})"
            )
        if grp_eps[expected_plugin_name] != expected_entry_point:
            raise PluginEnvError(
                f"wheel {expected_filename}: entry point {expected_plugin_name!r} is "
                f"{grp_eps[expected_plugin_name]!r}, expected {expected_entry_point!r}"
            )
    else:
        for grp in PUBLIC_EP_GROUPS:
            if grp in parsed_eps:
                raise PluginEnvError(
                    f"dependency wheel {expected_filename}: must not register tendcf entry points in [{grp}]"
                )

    return VerifiedWheel(
        path=source_path,
        filename=expected_filename,
        distribution=meta_name,
        normalized_distribution=norm_expected_dist,
        version=meta_ver,
        sha256=actual_sha,
        dist_info_dir=dist_info,
        requires_dist=parsed_reqs,
        ep_map=parsed_eps,
        raw_bytes=raw_bytes,
        member_bytes=file_bytes,
    )


def verify_wheel_artifact(
    wheel_path: Path,
    *,
    expected_filename: str,
    expected_sha256: str,
    expected_distribution: str,
    expected_version: str,
    is_plugin_wheel: bool,
    expected_entry_point_group: str | None = None,
    expected_plugin_name: str | None = None,
    expected_entry_point: str | None = None,
    allow_arbitrary_basename: bool = False,
) -> VerifiedWheel:
    """Read a `.whl` file ONCE via `O_NOFOLLOW` and verify it completely in memory."""
    if not allow_arbitrary_basename and wheel_path.name != expected_filename:
        raise PluginEnvError(
            f"wheel filename mismatch: got {wheel_path.name!r}, expected {expected_filename!r}"
        )
    try:
        raw_bytes = read_regular_file_bytes(
            wheel_path, max_bytes=MAX_WHEEL_BYTES, label=f"wheel {expected_filename}"
        )
    except PluginManifestError as exc:
        raise PluginEnvError(str(exc)) from exc
    return verify_wheel_bytes(
        raw_bytes,
        source_path=wheel_path.resolve(strict=True),
        expected_filename=expected_filename,
        expected_sha256=expected_sha256,
        expected_distribution=expected_distribution,
        expected_version=expected_version,
        is_plugin_wheel=is_plugin_wheel,
        expected_entry_point_group=expected_entry_point_group,
        expected_plugin_name=expected_plugin_name,
        expected_entry_point=expected_entry_point,
    )


def _detect_linux_libc() -> tuple[str, tuple[int, int]] | None:
    """Detect host Linux libc family ('glibc' or 'musl') and `(major, minor)` version using stdlib only."""
    # 1. Standard POSIX confstr for glibc (fast & exact on glibc Linux hosts).
    try:
        gnu_ver = os.confstr("CS_GNU_LIBC_VERSION")
        if gnu_ver:
            m = re.search(r"(\d+)\.(\d+)", gnu_ver)
            if m:
                return "glibc", (int(m.group(1)), int(m.group(2)))
    except (AttributeError, ValueError, OSError):
        pass
    # 2. Fallback to platform.libc_ver() for glibc.
    lib_name, lib_ver = platform.libc_ver()
    if lib_name.lower() == "glibc" and lib_ver:
        m = re.match(r"(\d+)\.(\d+)", lib_ver)
        if m:
            return "glibc", (int(m.group(1)), int(m.group(2)))
    # 3. Detect musl via dynamic linker ELF / subprocess-free inspection of /lib/ld-musl-*.so.1.
    try:
        for ent in os.scandir("/lib"):
            if ent.name.startswith("ld-musl-") and ent.name.endswith(".so.1"):
                # Read version string from musl libc binary if present, else fail closed if unparseable.
                data = Path(ent.path).read_bytes()
                m_musl = re.search(rb"musl libc[^\x00]{0,64}?Version\s+(\d+)\.(\d+)", data)
                if m_musl:
                    return "musl", (int(m_musl.group(1)), int(m_musl.group(2)))
                return None
    except OSError:
        pass
    return None


def _is_platform_tag_compatible(plat_tag: str) -> bool:
    """Return True if PEP 425 platform tag `plat_tag` matches the current host OS, CPU arch, and libc floor (R2 E)."""
    pt = plat_tag.lower()
    if pt == "any":
        return True
    machine = platform.machine().lower()
    if sys.platform == "darwin":
        m = re.match(r"^macosx_(\d+)_(\d+)_([a-z0-9_]+)\Z", pt)
        if not m:
            return False
        tag_maj, tag_min, tag_arch = int(m.group(1)), int(m.group(2)), m.group(3)
        mac_ver_str = platform.mac_ver()[0]
        host_maj = 0
        host_min = 0
        if mac_ver_str:
            parts = [int(x) for x in mac_ver_str.split(".") if x.isdigit()]
            host_maj = parts[0] if len(parts) >= 1 else 0
            host_min = parts[1] if len(parts) >= 2 else 0
            if (tag_maj, tag_min) > (host_maj, host_min):
                return False
        if tag_maj < 10:
            return False
        if tag_maj >= 11 and tag_min != 0:
            return False
        if tag_maj == 10 and not (4 <= tag_min <= 16):
            return False
        if machine == "arm64":
            if tag_maj == 10:
                return tag_arch == "universal2"
            return tag_arch in ("arm64", "universal2")
        if machine in ("x86_64", "amd64"):
            return tag_arch in ("x86_64", "universal2", "intel", "fat64", "fat3", "universal")
        return tag_arch == machine
    if sys.platform.startswith("linux"):
        if pt == f"linux_{machine}":
            return True
        host_libc = _detect_linux_libc()
        if host_libc is None:
            return False
        libc_family, host_ver = host_libc
        if libc_family == "glibc":
            if pt == f"manylinux1_{machine}":
                return host_ver >= (2, 5)
            if pt == f"manylinux2010_{machine}":
                return host_ver >= (2, 12)
            if pt == f"manylinux2014_{machine}":
                return host_ver >= (2, 17)
            m_ml = re.match(rf"^manylinux_(\d+)_(\d+)_{re.escape(machine)}\Z", pt)
            if m_ml:
                return host_ver >= (int(m_ml.group(1)), int(m_ml.group(2)))
            return False
        if libc_family == "musl":
            m_mu = re.match(rf"^musllinux_(\d+)_(\d+)_{re.escape(machine)}\Z", pt)
            if m_mu:
                return host_ver >= (int(m_mu.group(1)), int(m_mu.group(2)))
            return False
        return False
    if sys.platform == "win32":
        if machine in ("amd64", "x86_64"):
            return pt == "win_amd64"
        if machine in ("arm64", "aarch64"):
            return pt == "win_arm64"
        return pt == "win32"
    return False


def _is_python_abi_tag_compatible(py_tag: str, abi_tag: str) -> bool:
    """Return True if PEP 425 `(py_tag, abi_tag)` matches the running Python interpreter (exact PEP 425 / packaging.tags rules, R2 E, R3 #3)."""
    vi = sys.version_info
    pt = py_tag.lower()
    at = abi_tag.lower()
    impl_name = sys.implementation.name.lower()
    is_cpython = impl_name == "cpython"
    is_freethreaded = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
    cur_cp_abi = f"cp{vi.major}{vi.minor}{'t' if is_freethreaded else ''}"

    # 1. Generic `none` ABI tags (`py3`, `py30..py3<minor>`, exact `cp3<minor>`).
    if at == "none":
        if pt == f"py{vi.major}":
            return True
        m_py = re.match(r"^py(\d)(\d+)\Z", pt)
        if m_py:
            return int(m_py.group(1)) == vi.major and int(m_py.group(2)) <= vi.minor
        if is_cpython and pt == f"cp{vi.major}{vi.minor}":
            return True
        return False

    if not is_cpython:
        return False

    # 2. CPython `abi3` tags (non-freethreaded CPython 3.x: strictly `cp3<k>` with 2 <= k <= minor; NEVER bare `cp3`!).
    if at == "abi3":
        if vi.major != 3 or is_freethreaded:
            return False
        m_cp = re.match(r"^cp(\d)(\d+)\Z", pt)
        if m_cp:
            return int(m_cp.group(1)) == 3 and 2 <= int(m_cp.group(2)) <= vi.minor
        return False

    # 3. Exact CPython ABI tag (`cpXY` or `cpXYt`): requires exact matching `cpXY` Python tag.
    if at == cur_cp_abi:
        return pt == f"cp{vi.major}{vi.minor}"

    return False


def _is_wheel_tag_triple_compatible(py_tag: str, abi_tag: str, plat_tag: str) -> bool:
    """Validate a complete PEP 425 `(py_tag, abi_tag, plat_tag)` triple against `packaging.tags.sys_tags()` rules (R3 #3)."""
    pt = py_tag.lower()
    at = abi_tag.lower()
    pl = plat_tag.lower()

    if not _is_python_abi_tag_compatible(pt, at) or not _is_platform_tag_compatible(pl):
        return False

    if pl == "any":
        # Platform-independent `-any` wheels MUST use `none` ABI (NEVER `cpXY-cpXY-any` or `cpXY-abi3-any`!).
        return at == "none"

    return True


def _check_requires_python(requires_python: str | None, *, wheel_name: str) -> None:
    """Enforce METADATA `Requires-Python` PEP 440 specifier against the running interpreter (M4)."""
    if not requires_python or not requires_python.strip():
        return
    vi = sys.version_info
    cur_py = f"{vi.major}.{vi.minor}.{vi.micro}"
    ctx = f"wheel {wheel_name} Requires-Python {requires_python!r}"
    for clause in requires_python.split(","):
        c = clause.strip()
        if not c:
            raise PluginEnvError(f"{ctx}: empty specifier clause")
        sm = _SPEC_ITEM_RE.match(c)
        if not sm:
            raise PluginEnvError(f"{ctx}: invalid version specifier {c!r}")
        op, spec_ver = sm.group(1), sm.group(2)
        if not _pep440_spec_matches(cur_py, op, spec_ver, context=ctx):
            raise PluginEnvError(
                f"wheel {wheel_name} requires Python {requires_python!r}, incompatible with running Python {cur_py}"
            )


def _check_wheel_compatibility(
    *,
    expected_filename: str,
    wheel_meta_text: str,
    requires_python: str | None,
) -> None:
    """Validate PEP 427 `WHEEL` metadata, filename tag agreement, interpreter compatibility, and `Requires-Python` (M4)."""
    _check_requires_python(requires_python, wheel_name=expected_filename)

    wheel_msg = email.parser.Parser().parsestr(wheel_meta_text)
    wheel_ver = (wheel_msg.get("Wheel-Version") or "").strip()
    if not wheel_ver or not wheel_ver.startswith("1."):
        raise PluginEnvError(
            f"wheel {expected_filename}: unsupported or missing WHEEL Wheel-Version {wheel_ver!r} (expected 1.x)"
        )
    raw_tags = [t.strip() for t in (wheel_msg.get_all("Tag") or []) if t.strip()]
    if not raw_tags:
        raise PluginEnvError(f"wheel {expected_filename}: WHEEL metadata missing required Tag header(s)")

    wheel_tag_triples: set[tuple[str, str, str]] = set()
    for t in raw_tags:
        parts = t.split("-")
        if len(parts) != 3 or any(not p for p in parts):
            raise PluginEnvError(f"wheel {expected_filename}: malformed WHEEL Tag header {t!r}")
        wheel_tag_triples.add((parts[0], parts[1], parts[2]))

    try:
        fn_py, fn_abi, fn_plat = parse_wheel_filename_tags(expected_filename)
    except PluginManifestError as exc:
        raise PluginEnvError(str(exc)) from exc
    fn_triples = {(p, a, pl) for p in fn_py for a in fn_abi for pl in fn_plat}
    if fn_triples != wheel_tag_triples:
        raise PluginEnvError(
            f"wheel {expected_filename}: filename tags {sorted('-'.join(t) for t in fn_triples)} do not match "
            f"WHEEL Tag headers {sorted('-'.join(t) for t in wheel_tag_triples)}"
        )

    compatible = [
        tri
        for tri in sorted(fn_triples)
        if _is_wheel_tag_triple_compatible(tri[0], tri[1], tri[2])
    ]
    if not compatible:
        vi = sys.version_info
        raise PluginEnvError(
            f"wheel {expected_filename} tags {sorted('-'.join(t) for t in fn_triples)} are incompatible with "
            f"target interpreter ({sys.implementation.name} {vi.major}.{vi.minor}, {sys.platform}/{platform.machine()})"
        )


def validate_plugin_dependency_closure(
    plugin_whl: VerifiedWheel,
    dep_wheels: tuple[VerifiedWheel, ...],
) -> None:
    """Validate full transitive PEP 508/440 dependency & requested-extras closure on the current host (M3)."""
    by_dist: dict[str, VerifiedWheel] = {plugin_whl.normalized_distribution: plugin_whl}
    for dw in dep_wheels:
        if dw.normalized_distribution in by_dist:
            raise PluginEnvError(
                f"duplicate pinned distribution {dw.distribution!r} in plugin dependency closure"
            )
        by_dist[dw.normalized_distribution] = dw

    base_versions = _base_compiler_distribution_versions()
    available_versions: dict[str, str | None] = {
        **{d: base_versions.get(d) for d in (BASE_COMPILER_DISTRIBUTIONS | {"tendcf"})},
        **{d: w.version for d, w in by_dist.items()},
    }

    # Fixed-point traversal propagating requested extras (e.g. `helper[feature]`) and
    # validating ALL active PEP 440 version constraints across the full closure!
    queue: list[tuple[str, str]] = [(w.normalized_distribution, "") for w in (plugin_whl, *dep_wheels)]
    visited: set[tuple[str, str]] = set(queue)
    while queue:
        cur_dist, active_extra = queue.pop(0)
        whl = by_dist.get(cur_dist)
        if whl is None:
            continue
        for req in whl.requires_dist:
            if req.marker is not None:
                if not _marker_is_active(req.marker, extra=active_extra, context=f"wheel {whl.filename}"):
                    continue
            if req.distribution not in available_versions:
                extra_note = f" (for extra {active_extra!r})" if active_extra else ""
                raise PluginEnvError(
                    f"incomplete transitive dependency closure: wheel {whl.filename}{extra_note} requires "
                    f"{req.distribution!r} ({req.raw!r}), which is not pinned in plugin-release.json "
                    "dependencies[] (nor base compiler deps)"
                )
            avail_ver = available_versions[req.distribution]
            if req.specifiers:
                if avail_ver is None:
                    raise PluginEnvError(
                        f"cannot verify version constraint {req.raw!r} from wheel {whl.filename}: "
                        f"installed version of base distribution {req.distribution!r} is unknown"
                    )
                for op, spec_ver in req.specifiers:
                    if not _pep440_spec_matches(
                        avail_ver, op, spec_ver, context=f"wheel {whl.filename} Requires-Dist {req.raw!r}"
                    ):
                        raise PluginEnvError(
                            f"dependency version constraint mismatch: wheel {whl.filename} requires "
                            f"{req.raw!r}, but pinned/installed {req.distribution} is version {avail_ver!r}"
                        )
            for ex in req.extras:
                if req.distribution in by_dist:
                    key = (req.distribution, ex)
                    if key not in visited:
                        visited.add(key)
                        queue.append(key)
                else:
                    raise PluginEnvError(
                        f"wheel {whl.filename} requests optional extra {req.distribution}[{ex}] "
                        "on a base compiler distribution not pinned in plugin-release.json dependencies[]"
                    )


def _validate_config_closures(
    config: SitePluginsConfig,
    verified_by_fn_sha: dict[tuple[str, str], VerifiedWheel],
) -> None:
    """Re-validate every pinned out-of-tree plugin's entry point and dependency closure on the current host (M3, 4728881816)."""
    for pin in sorted(config.plugins, key=lambda p: (p.kind, p.name)):
        if pin.source != "out-of-tree":
            continue
        assert pin.wheel_filename and pin.wheel_sha256 and pin.entry_point_group and pin.entry_point
        p_whl = verified_by_fn_sha.get((pin.wheel_filename, pin.wheel_sha256))
        if p_whl is None:
            raise PluginEnvError(
                f"missing verified wheel for pinned plugin {pin.kind}/{pin.name} ({pin.wheel_filename})"
            )
        # Validate every pin's own entry-point expectations even when multiple pins share one wheel (4728881816).
        grp_eps = p_whl.ep_map.get(pin.entry_point_group, {})
        if pin.name not in grp_eps:
            raise PluginEnvError(
                f"wheel {p_whl.filename}: missing entry point {pin.name!r} in "
                f"[{pin.entry_point_group}] (found: {sorted(grp_eps)})"
            )
        if grp_eps[pin.name] != pin.entry_point:
            raise PluginEnvError(
                f"wheel {p_whl.filename}: entry point {pin.name!r} is "
                f"{grp_eps[pin.name]!r}, expected {pin.entry_point!r}"
            )
        dep_whls: list[VerifiedWheel] = []
        for dep in pin.dependencies:
            dw = verified_by_fn_sha.get((dep.filename, dep.sha256))
            if dw is None:
                raise PluginEnvError(
                    f"missing verified dependency wheel {dep.filename!r} for pinned plugin {pin.kind}/{pin.name}"
                )
            dep_whls.append(dw)
        validate_plugin_dependency_closure(p_whl, tuple(dep_whls))


def verify_release_wheels(
    manifest: PluginReleaseManifest,
    wheel_dir: Path,
) -> tuple[VerifiedWheel, tuple[VerifiedWheel, ...]]:
    """Verify the plugin wheel and full transitive dependency wheel closure BEFORE installation."""
    try:
        st_dir = os.lstat(wheel_dir)
    except OSError as exc:
        raise PluginEnvError(f"cannot inspect wheel directory {wheel_dir}: {exc}") from exc
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise PluginEnvError(f"wheel directory must be a real non-symlink directory: {wheel_dir}")
    resolved_dir = wheel_dir.resolve(strict=True)

    plugin_whl = verify_wheel_artifact(
        resolved_dir / manifest.wheel_filename,
        expected_filename=manifest.wheel_filename,
        expected_sha256=manifest.wheel_sha256,
        expected_distribution=manifest.distribution,
        expected_version=manifest.version,
        is_plugin_wheel=True,
        expected_entry_point_group=manifest.entry_point_group,
        expected_plugin_name=manifest.name,
        expected_entry_point=manifest.entry_point,
    )

    dep_wheels: list[VerifiedWheel] = []
    for dep in manifest.dependencies:
        dep_wheels.append(
            verify_wheel_artifact(
                resolved_dir / dep.filename,
                expected_filename=dep.filename,
                expected_sha256=dep.sha256,
                expected_distribution=dep.distribution,
                expected_version=dep.version,
                is_plugin_wheel=False,
            )
        )

    validate_plugin_dependency_closure(plugin_whl, tuple(dep_wheels))
    return plugin_whl, tuple(dep_wheels)


def assert_isolated_plugin_env_path(
    plugin_env: Path,
    *,
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
) -> Path:
    """Fail closed if `plugin_env` overlaps sys.prefix, gate/tools, tendcf checkout, or site-private."""
    if not str(plugin_env).strip() or "\x00" in str(plugin_env):
        raise PluginEnvError("plugin environment path must not be empty or contain NUL bytes")
    if ".." in plugin_env.parts:
        raise PluginEnvError(f"plugin environment path must not contain '..' segments: {plugin_env}")
    if plugin_env.is_symlink():
        raise PluginEnvError(f"plugin environment path must not be a symlink: {plugin_env}")

    resolved_env = plugin_env.resolve(strict=False)

    forbidden_roots: list[tuple[str, Path]] = [
        ("sys.prefix (active Python / gate environment)", Path(sys.prefix).resolve()),
        ("sys.base_prefix (base Python environment)", Path(sys.base_prefix).resolve()),
    ]
    if tendcf_root is not None:
        tr = tendcf_root.resolve()
        forbidden_roots.append(("tendcf checkout root", tr))
        forbidden_roots.append(("tendcf gate/tools directory", (tr / "tools").resolve()))
    if site_root is not None:
        if site_root_fd is not None:
            if not site_root.is_absolute() or ".." in site_root.parts:
                raise PluginEnvError(f"canonical site_root must be an absolute normalized path: {site_root}")
            try:
                st_fd = os.fstat(site_root_fd)
                st_live = os.lstat(site_root)
            except OSError as exc:
                raise PluginEnvError(
                    f"selected site directory {site_root} changed or became inaccessible during compile: {exc}"
                ) from exc
            if (
                stat.S_ISLNK(st_live.st_mode)
                or not stat.S_ISDIR(st_live.st_mode)
                or (st_live.st_dev, st_live.st_ino) != (st_fd.st_dev, st_fd.st_ino)
            ):
                raise PluginEnvError(
                    f"selected site directory {site_root} changed identity during compile "
                    "(symlink or directory replacement detected); refusing plugin activation"
                )
            try:
                live_resolved = site_root.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise PluginEnvError(
                    f"selected site directory {site_root} changed or could not be resolved during compile: {exc}"
                ) from exc
            if live_resolved != site_root:
                raise PluginEnvError(
                    f"selected site directory {site_root} changed identity during compile "
                    "(symlink or directory replacement detected); refusing plugin activation"
                )
            forbidden_roots.append(("site-private git checkout", site_root))
            fd_id = (st_fd.st_dev, st_fd.st_ino)
            for cand in (resolved_env, *resolved_env.parents):
                try:
                    st_c = os.lstat(cand)
                except OSError:
                    continue
                if (st_c.st_dev, st_c.st_ino) == fd_id:
                    raise PluginEnvError(
                        f"plugin environment {resolved_env} overlaps pinned site-private git checkout ({site_root}); "
                        "third-party plugins must install strictly into an isolated plugin environment"
                    )
        else:
            forbidden_roots.append(("site-private git checkout", site_root.resolve()))

    for label, forbidden in forbidden_roots:
        if (
            resolved_env == forbidden
            or resolved_env.is_relative_to(forbidden)
            or forbidden.is_relative_to(resolved_env)
        ):
            raise PluginEnvError(
                f"plugin environment {resolved_env} overlaps forbidden {label} ({forbidden}); "
                "third-party plugins must install strictly into an isolated plugin environment"
            )
    return resolved_env


def default_plugin_env_dir(state_dir: Path, site_slug: str, plugin_set_digest: str) -> Path:
    """Default XDG isolated plugin environment directory keyed by site slug and plugin_set_digest."""
    return state_dir / "plugin-envs" / site_slug / plugin_set_digest[:16]


def default_wheel_cache_dir(state_dir: Path) -> Path:
    """Shared content-addressed wheel cache keyed strictly by wheel SHA-256 (M6)."""
    return state_dir / "wheel-cache"


def _cached_wheel_filename(sha256: str, filename: str) -> str:
    return f"{sha256}-{filename}"


def _assert_safe_to_replace_env_dir(resolved_env: Path) -> None:
    """Refuse to overwrite/delete an existing non-empty directory that is not a tendcf plugin env (M2)."""
    if not resolved_env.exists():
        return
    if resolved_env.is_symlink() or not resolved_env.is_dir():
        raise PluginEnvError(f"refusing to replace non-directory or symlink path: {resolved_env}")
    try:
        entries = list(os.scandir(resolved_env))
    except OSError as exc:
        raise PluginEnvError(f"cannot inspect existing plugin environment {resolved_env}: {exc}") from exc
    if not entries:
        return
    receipt_path = resolved_env / RECEIPT_FILENAME
    if receipt_path.is_symlink() or not receipt_path.is_file():
        raise PluginEnvError(
            f"refusing to overwrite non-empty directory {resolved_env} that is not a tendcf plugin "
            f"environment (missing {RECEIPT_FILENAME})"
        )
    try:
        raw = read_regular_file_bytes(receipt_path, max_bytes=MAX_WHEEL_BYTES, label="existing plugin env receipt")
        data = json.loads(raw.decode("utf-8"))
    except (PluginManifestError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PluginEnvError(
            f"refusing to overwrite directory {resolved_env} with invalid {RECEIPT_FILENAME}: {exc}"
        ) from exc
    if not isinstance(data, dict) or data.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        raise PluginEnvError(
            f"refusing to overwrite directory {resolved_env}: unrecognized {RECEIPT_FILENAME} schema"
        )


def _extract_verified_wheel_bytes(wheel: VerifiedWheel, target_dir: Path) -> None:
    """Extract strictly from in-memory verified `wheel.member_bytes` refusing cross-wheel overwrites (M1, M9)."""
    for member, data in sorted(wheel.member_bytes.items()):
        parts = _check_member_path(member, wheel_name=wheel.filename)
        dest = target_dir.joinpath(*parts)
        resolved_dest = dest.resolve(strict=False)
        if not resolved_dest.is_relative_to(target_dir):
            raise PluginEnvError(f"wheel {wheel.filename}: member {member!r} escapes {target_dir}")
        if dest.exists() or dest.is_symlink():
            raise PluginEnvError(
                f"cross-wheel file collision while extracting {wheel.filename}: {member!r} already exists"
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def _collect_expected_pins_checked(
    config: SitePluginsConfig,
) -> list[tuple[str, str, str, str, bool, str | None, str | None, str | None]]:
    """Collect deduplicated wheel specs across all out-of-tree pins, refusing SHA-256/version conflicts (M9)."""
    # Maps for conflict detection across pins.
    by_filename: dict[str, str] = {}  # filename -> sha256
    by_dist: dict[str, tuple[str, str, str]] = {}  # norm_dist -> (version, sha256, filename)
    out: list[tuple[str, str, str, str, bool, str | None, str | None, str | None]] = []
    seen_key: set[tuple[str, str]] = set()  # (filename, sha256)

    def _register(
        dist: str,
        version: str,
        filename: str,
        sha256: str,
        is_plugin: bool,
        ep_group: str | None = None,
        plugin_name: str | None = None,
        ep_val: str | None = None,
    ) -> None:
        norm_d = normalize_dist_name(dist)
        if filename in by_filename and by_filename[filename] != sha256:
            raise PluginEnvError(
                f"cross-pin wheel collision: filename {filename!r} pinned with conflicting SHA-256 digests "
                f"({by_filename[filename]} vs {sha256})"
            )
        if norm_d in by_dist:
            prev_ver, prev_sha, prev_fn = by_dist[norm_d]
            if prev_ver != version or prev_sha != sha256:
                raise PluginEnvError(
                    f"cross-pin distribution conflict for {dist!r}: "
                    f"{prev_ver} ({prev_sha[:12]}, {prev_fn}) vs {version} ({sha256[:12]}, {filename})"
                )
        by_filename[filename] = sha256
        by_dist[norm_d] = (version, sha256, filename)
        if (filename, sha256) not in seen_key:
            seen_key.add((filename, sha256))
            out.append((dist, version, filename, sha256, is_plugin, ep_group, plugin_name, ep_val))

    for pin in sorted(config.plugins, key=lambda p: (p.kind, p.name)):
        if pin.source != "out-of-tree":
            continue
        assert pin.distribution and pin.version and pin.wheel_filename and pin.wheel_sha256 and pin.entry_point
        _register(
            pin.distribution,
            pin.version,
            pin.wheel_filename,
            pin.wheel_sha256,
            True,
            pin.entry_point_group,
            pin.name,
            pin.entry_point,
        )
        for dep in pin.dependencies:
            _register(dep.distribution, dep.version, dep.filename, dep.sha256, False)
    return out


_SITE_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


def _site_root_binding_sha256(site_root: Path | None, *, canonical: bool = False) -> str | None:
    if site_root is None:
        return None
    if canonical:
        if not site_root.is_absolute() or ".." in site_root.parts:
            raise PluginEnvError(f"canonical site_root must be an absolute normalized path: {site_root}")
        return hashlib.sha256(str(site_root).encode("utf-8")).hexdigest()
    return hashlib.sha256(str(site_root.resolve(strict=False)).encode("utf-8")).hexdigest()


def _parse_receipt_site_binding(receipt: Any, *, receipt_path: Path) -> str | None:
    """Extract and validate optional `site_root_sha256` from a plugin-env receipt; refuse malformed values (R4 D)."""
    if not isinstance(receipt, dict):
        raise PluginEnvError(f"invalid plugin env receipt object in {receipt_path}")
    if "site_root_sha256" not in receipt:
        return None
    val = receipt["site_root_sha256"]
    if not isinstance(val, str) or not _SITE_SHA256_RE.match(val):
        raise PluginEnvError(f"malformed site_root_sha256 in plugin env receipt {receipt_path}: {val!r}")
    return val


@contextlib.contextmanager
def staged_plugin_env_transaction(
    plugin_env: Path,
    *,
    config: SitePluginsConfig,
    verified_wheels: list[VerifiedWheel],
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    wheel_cache_dir: Path | None = None,
    wheel_search_dirs: list[Path] | None = None,
    claim_unbound_env: bool = False,
) -> Iterator[Path]:
    """Two-phase transactional staging with automatic rollback on caller failure (R2 G, R3 #6, R4 C/D).

    Holds Level-2 `plugin_env_mutation_lock(resolved_env)` through publication and rollback,
    enforces single-site ownership via `site_root_sha256` (refusing cross-site reuse, refusing
    `site_root=None` overwrites of a bound env, and refusing implicit takeover of legacy unbound
    receipts unless `claim_unbound_env=True`), swaps the verified stage live while retaining
    `backup_dir`, yields `resolved_env` so the caller can atomically publish `plugins.toml`,
    and restores `backup_dir` automatically if publishing `plugins.toml` fails!
    """
    resolved_env = assert_isolated_plugin_env_path(
        plugin_env, tendcf_root=tendcf_root, site_root=site_root
    )
    site_sha = _site_root_binding_sha256(site_root)
    with plugin_env_mutation_lock(resolved_env):
        _assert_safe_to_replace_env_dir(resolved_env)
        if resolved_env.is_dir():
            existing_receipt_path = resolved_env / RECEIPT_FILENAME
            if existing_receipt_path.is_file() and not existing_receipt_path.is_symlink():
                try:
                    existing_receipt = json.loads(
                        read_regular_file_bytes(
                            existing_receipt_path, max_bytes=MAX_WHEEL_BYTES, label="existing plugin env receipt"
                        ).decode("utf-8")
                    )
                except (PluginManifestError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise PluginEnvError(f"cannot inspect existing plugin env receipt {existing_receipt_path}: {exc}") from exc
                existing_site_sha = _parse_receipt_site_binding(
                    existing_receipt, receipt_path=existing_receipt_path
                )
                if existing_site_sha is not None:
                    if site_sha is None:
                        raise PluginEnvError(
                            f"plugin environment {resolved_env} is bound to a site (site_root_sha256={existing_site_sha[:12]}...); "
                            "refusing to overwrite without a matching site_root"
                        )
                    if existing_site_sha != site_sha:
                        raise PluginEnvError(
                            f"plugin environment {resolved_env} belongs to a different site (site_root_sha256 mismatch); "
                            "refusing cross-site reuse of an explicit --plugin-env"
                        )
                elif site_sha is not None and not claim_unbound_env:
                    raise PluginEnvError(
                        f"existing plugin environment {resolved_env} has a legacy unbound receipt without site_root_sha256; "
                        "refusing implicit takeover (migrate explicitly with `tendcf plugin restage --claim-unbound-env` "
                        "or remove the legacy directory)"
                    )
        resolved_env.parent.mkdir(parents=True, exist_ok=True)
        if resolved_env.parent.is_symlink():
            raise PluginEnvError(f"plugin environment parent must not be a symlink: {resolved_env.parent}")

        by_fn_sha: dict[tuple[str, str], VerifiedWheel] = {
            (w.filename, w.sha256): w for w in verified_wheels
        }

        existing_env_cache = resolved_env / VERIFIED_WHEELS_DIR
        specs = _collect_expected_pins_checked(config)

        all_needed: list[VerifiedWheel] = []
        for dist, version, filename, sha256, is_plugin, ep_group, plugin_name, ep_val in specs:
            if (filename, sha256) in by_fn_sha:
                all_needed.append(by_fn_sha[(filename, sha256)])
                continue

            found: VerifiedWheel | None = None
            candidates: list[tuple[Path, bool]] = []
            if existing_env_cache.is_dir() and not existing_env_cache.is_symlink():
                candidates.append((existing_env_cache / _cached_wheel_filename(sha256, filename), True))
                candidates.append((existing_env_cache / filename, False))
            if wheel_cache_dir is not None and wheel_cache_dir.is_dir() and not wheel_cache_dir.is_symlink():
                candidates.append((wheel_cache_dir / f"{sha256}.whl", True))
            for sdir in wheel_search_dirs or []:
                if sdir.is_dir() and not sdir.is_symlink():
                    candidates.append((sdir / filename, False))

            last_err: Exception | None = None
            for cand_path, allow_arb in candidates:
                if not cand_path.exists() and not cand_path.is_symlink():
                    continue
                try:
                    found = verify_wheel_artifact(
                        cand_path,
                        expected_filename=filename,
                        expected_sha256=sha256,
                        expected_distribution=dist,
                        expected_version=version,
                        is_plugin_wheel=is_plugin,
                        expected_entry_point_group=ep_group,
                        expected_plugin_name=plugin_name,
                        expected_entry_point=ep_val,
                        allow_arbitrary_basename=allow_arb,
                    )
                    break
                except PluginEnvError as exc:
                    last_err = exc
                    continue

            if found is None:
                if last_err is not None:
                    raise PluginEnvError(
                        f"no valid verified wheel found for {filename!r} (sha256={sha256[:12]}): {last_err}"
                    ) from last_err
                raise PluginEnvError(
                    f"missing verified wheel {filename!r} (sha256={sha256[:12]}) for {dist}=={version}; "
                    "supply --wheel-dir or re-stage from a populated wheel cache"
                )
            all_needed.append(found)

        if wheel_cache_dir is not None:
            if wheel_cache_dir.is_symlink():
                raise PluginEnvError(f"wheel cache directory must not be a symlink: {wheel_cache_dir}")
            wheel_cache_dir.mkdir(parents=True, exist_ok=True)
            for whl in all_needed:
                dest_cache = wheel_cache_dir / f"{whl.sha256}.whl"
                if dest_cache.is_symlink():
                    raise PluginEnvError(f"wheel cache entry must not be a symlink: {dest_cache}")
                need_write = True
                if dest_cache.exists():
                    try:
                        existing_bytes = read_regular_file_bytes(
                            dest_cache, max_bytes=MAX_WHEEL_BYTES, label=f"cached wheel {dest_cache.name}"
                        )
                        if hashlib.sha256(existing_bytes).hexdigest() == whl.sha256:
                            need_write = False
                    except PluginManifestError:
                        need_write = True
                if need_write:
                    fd, tmp_c = tempfile.mkstemp(prefix=".whl.", suffix=".tmp", dir=str(wheel_cache_dir))
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(whl.raw_bytes)
                            fh.flush()
                        os.chmod(tmp_c, 0o600)
                        os.replace(tmp_c, dest_cache)
                    except BaseException:
                        Path(tmp_c).unlink(missing_ok=True)
                        raise

        stage_dir = Path(tempfile.mkdtemp(prefix=".plugin-env-stage.", dir=str(resolved_env.parent)))
        os.chmod(stage_dir, 0o700)
        backup_dir: Path | None = None
        promoted = False
        try:
            stage_wheels_cache = stage_dir / VERIFIED_WHEELS_DIR
            stage_wheels_cache.mkdir(mode=0o700)
            seen_dist_infos: set[str] = set()
            receipt_wheels: list[dict[str, Any]] = []
            for whl in all_needed:
                if whl.dist_info_dir in seen_dist_infos:
                    raise PluginEnvError(
                        f"duplicate dist-info directory {whl.dist_info_dir!r} while staging plugin environment"
                    )
                seen_dist_infos.add(whl.dist_info_dir)
                _extract_verified_wheel_bytes(whl, stage_dir)
                (stage_wheels_cache / _cached_wheel_filename(whl.sha256, whl.filename)).write_bytes(whl.raw_bytes)
                receipt_wheels.append(
                    {
                        "filename": whl.filename,
                        "distribution": whl.distribution,
                        "normalized_distribution": whl.normalized_distribution,
                        "version": whl.version,
                        "sha256": whl.sha256,
                        "dist_info_dir": whl.dist_info_dir,
                    }
                )

            receipt: dict[str, Any] = {
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "plugin_set_digest": config.plugin_set_digest(site_root=site_root),
                "wheels": sorted(receipt_wheels, key=lambda w: (w["normalized_distribution"], w["version"])),
            }
            if site_sha is not None:
                receipt["site_root_sha256"] = site_sha
            (stage_dir / RECEIPT_FILENAME).write_text(
                json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )

            # M3 + 4728881816: Re-validate every pinned plugin's entry points and closure on this host BEFORE promoting!
            _validate_config_closures(config, {(w.filename, w.sha256): w for w in all_needed})

            # M9: Verify the staged directory end-to-end BEFORE swapping it live or writing plugins.toml!
            discover_env_entry_points(
                stage_dir,
                config=config,
                tendcf_root=tendcf_root,
                site_root=site_root,
                check_releasable=True,
            )

            if resolved_env.exists():
                backup_dir = Path(tempfile.mkdtemp(prefix=".plugin-env-old.", dir=str(resolved_env.parent)))
                backup_dir.rmdir()
                os.replace(resolved_env, backup_dir)
            os.replace(stage_dir, resolved_env)
            promoted = True

            yield resolved_env
        except BaseException:
            if promoted:
                failed_dir = Path(tempfile.mkdtemp(prefix=".plugin-env-failed.", dir=str(resolved_env.parent)))
                failed_dir.rmdir()
                try:
                    if resolved_env.exists():
                        os.replace(resolved_env, failed_dir)
                    if backup_dir is not None and backup_dir.exists():
                        os.replace(backup_dir, resolved_env)
                finally:
                    shutil.rmtree(failed_dir, ignore_errors=True)
            else:
                if backup_dir is not None and backup_dir.exists() and not resolved_env.exists():
                    os.replace(backup_dir, resolved_env)
                shutil.rmtree(stage_dir, ignore_errors=True)
            raise
        else:
            if backup_dir is not None and backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)


def stage_plugin_env(
    plugin_env: Path,
    *,
    config: SitePluginsConfig,
    verified_wheels: list[VerifiedWheel],
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    wheel_cache_dir: Path | None = None,
    wheel_search_dirs: list[Path] | None = None,
    claim_unbound_env: bool = False,
) -> Path:
    """Atomically populate an isolated plugin environment strictly from in-memory verified wheels (H1/M1/M2/M6/M9)."""
    with staged_plugin_env_transaction(
        plugin_env,
        config=config,
        verified_wheels=verified_wheels,
        tendcf_root=tendcf_root,
        site_root=site_root,
        wheel_cache_dir=wheel_cache_dir,
        wheel_search_dirs=wheel_search_dirs,
        claim_unbound_env=claim_unbound_env,
    ) as staged:
        return staged


def _verify_on_disk_dist_info_record(env_dir: Path, dist_info_path: Path) -> tuple[str, str]:
    """Re-verify every file listed in `<dist_info>/RECORD` against actual on-disk bytes."""
    metadata_path = dist_info_path / "METADATA"
    record_path = dist_info_path / "RECORD"
    if not metadata_path.is_file() or metadata_path.is_symlink():
        raise PluginEnvError(f"staged dist-info missing real METADATA: {dist_info_path}")
    if not record_path.is_file() or record_path.is_symlink():
        raise PluginEnvError(f"staged dist-info missing real RECORD: {dist_info_path}")

    try:
        meta_bytes = read_regular_file_bytes(metadata_path, max_bytes=MAX_WHEEL_BYTES, label="staged METADATA")
        meta_msg = email.parser.Parser().parsestr(meta_bytes.decode("utf-8"))
        rec_bytes = read_regular_file_bytes(record_path, max_bytes=MAX_WHEEL_BYTES, label="staged RECORD")
        rec_text = rec_bytes.decode("utf-8")
    except (PluginManifestError, UnicodeDecodeError) as exc:
        raise PluginEnvError(f"invalid staged dist-info in {dist_info_path}: {exc}") from exc

    dist_name = (meta_msg.get("Name") or "").strip()
    dist_ver = (meta_msg.get("Version") or "").strip()
    if not dist_name or not dist_ver:
        raise PluginEnvError(f"staged METADATA missing Name or Version: {metadata_path}")
    if normalize_dist_name(dist_name) in FORBIDDEN_EXTERNAL_DISTRIBUTIONS:
        raise PluginEnvError(
            f"dependency-confusion attempt in staged plugin env: forbidden distribution {dist_name!r}"
        )

    record_rel = f"{dist_info_path.name}/RECORD"
    for row_num, row in enumerate(csv.reader(io.StringIO(rec_text)), start=1):
        if not row:
            continue
        if len(row) != 3:
            raise PluginEnvError(f"malformed staged RECORD row {row_num} in {record_path}")
        rec_file, rec_hash, rec_size = row
        if rec_file == record_rel:
            continue
        parts = _check_member_path(rec_file, wheel_name=dist_info_path.name)
        disk_path = env_dir.joinpath(*parts)
        if disk_path.is_symlink() or not disk_path.is_file():
            raise PluginEnvError(f"staged file missing or symlinked: {disk_path}")
        resolved = disk_path.resolve(strict=True)
        if not resolved.is_relative_to(env_dir):
            raise PluginEnvError(f"staged file escapes plugin env: {disk_path}")
        try:
            data = read_regular_file_bytes(resolved, max_bytes=MAX_WHEEL_BYTES, label=f"staged file {rec_file}")
        except PluginManifestError as exc:
            raise PluginEnvError(str(exc)) from exc
        if not rec_hash.startswith("sha256=") or _record_sha256_b64(data) != rec_hash:
            raise PluginEnvError(
                f"tampered file detected in isolated plugin env: {rec_file} fails RECORD SHA-256 check"
            )
        if rec_size != str(len(data)):
            raise PluginEnvError(
                f"tampered file detected in isolated plugin env: {rec_file} fails RECORD byte length check"
            )
    return dist_name, dist_ver


def _discover_env_entry_points_and_wheels(
    plugin_env: Path,
    *,
    config: SitePluginsConfig,
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    keyring_site_root: Path | None = None,
    check_releasable: bool = False,
) -> tuple[dict[str, dict[str, DiscoveredEntryPoint]], dict[tuple[str, str], VerifiedWheel]]:
    """Internal implementation returning both discovered entry points and in-memory verified wheels."""
    resolved_env = assert_isolated_plugin_env_path(
        plugin_env, tendcf_root=tendcf_root, site_root=site_root, site_root_fd=site_root_fd
    )
    if not resolved_env.is_dir():
        raise PluginEnvError(f"isolated plugin environment does not exist: {resolved_env}")

    # Verify receipt matches current plugins.toml + keyring digest (M4).
    receipt_path = resolved_env / RECEIPT_FILENAME
    digest_root = keyring_site_root if keyring_site_root is not None else site_root
    try:
        receipt_bytes = read_regular_file_bytes(receipt_path, max_bytes=MAX_WHEEL_BYTES, label="plugin env receipt")
        receipt = json.loads(receipt_bytes.decode("utf-8"))
        expected_digest = config.plugin_set_digest(site_root=digest_root)
    except (PluginManifestError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PluginEnvError(f"invalid or missing plugin env receipt {receipt_path}: {exc}") from exc
    if not isinstance(receipt, dict) or receipt.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        raise PluginEnvError(f"unsupported plugin env receipt schema in {receipt_path}")
    if receipt.get("plugin_set_digest") != expected_digest:
        raise PluginEnvError(
            f"isolated plugin env receipt digest ({receipt.get('plugin_set_digest')}) does not match "
            f"current plugins.toml digest ({expected_digest}); re-stage with `tendcf plugin restage`"
        )
    expected_site_sha = _site_root_binding_sha256(site_root, canonical=(site_root_fd is not None))
    receipt_site_sha = _parse_receipt_site_binding(receipt, receipt_path=receipt_path)
    if expected_site_sha is not None:
        if receipt_site_sha is None:
            raise PluginEnvError(
                f"isolated plugin env {resolved_env} has an unbound legacy receipt without site_root_sha256; "
                "re-stage explicitly with `tendcf plugin restage --claim-unbound-env`"
            )
        if receipt_site_sha != expected_site_sha:
            raise PluginEnvError(
                f"isolated plugin env {resolved_env} belongs to a different site (site_root_sha256 mismatch); "
                "refusing cross-site reuse"
            )

    # H1.1: Anchor every pinned wheel to its SHA-256-verified `.verified-wheels/<sha256>-<filename>` archive
    # and build the exact allowlist of expected extracted files and their exact byte contents!
    specs = _collect_expected_pins_checked(config)
    expected_extracted_bytes: dict[str, bytes] = {}
    expected_cache_files: set[str] = set()
    pinned_dists: dict[str, tuple[str, str]] = {}
    verified_by_fn_sha: dict[tuple[str, str], VerifiedWheel] = {}

    cache_dir = resolved_env / VERIFIED_WHEELS_DIR
    if specs:
        if cache_dir.is_symlink() or not cache_dir.is_dir():
            raise PluginEnvError(
                f"isolated plugin env missing {VERIFIED_WHEELS_DIR}/ wheel anchor directory: {cache_dir}"
            )

    for dist, version, filename, sha256, is_plugin, ep_group, plugin_name, ep_val in specs:
        pinned_dists[normalize_dist_name(dist)] = (version, sha256)
        cached_name = _cached_wheel_filename(sha256, filename)
        expected_cache_files.add(cached_name)
        cached_path = cache_dir / cached_name
        whl = verify_wheel_artifact(
            cached_path,
            expected_filename=filename,
            expected_sha256=sha256,
            expected_distribution=dist,
            expected_version=version,
            is_plugin_wheel=is_plugin,
            expected_entry_point_group=ep_group,
            expected_plugin_name=plugin_name,
            expected_entry_point=ep_val,
            allow_arbitrary_basename=True,
        )
        verified_by_fn_sha[(filename, sha256)] = whl
        for member_rel, member_data in whl.member_bytes.items():
            if member_rel in expected_extracted_bytes:
                raise PluginEnvError(
                    f"cross-wheel file collision across pinned wheels for member {member_rel!r}"
                )
            expected_extracted_bytes[member_rel] = member_data

    # M3: Re-validate every pinned plugin's dependency closure on the current execution host/interpreter!
    _validate_config_closures(config, verified_by_fn_sha)

    # Build exact allowlist of expected directories for H1.2 tree sweep.
    expected_dirs: set[str] = set()
    for rel_file in expected_extracted_bytes:
        parts = rel_file.split("/")
        for i in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:i]))

    # H1.2: Full tree sweep refusing symlinks, __pycache__/.pyc, startup hooks, tendcf/nix2cf stems,
    # and (when anchored to pins) ANY unlisted file or directory!
    found_extracted_files: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(resolved_env, followlinks=False):
        dp = Path(dirpath)
        rel_dp = dp.relative_to(resolved_env)
        rel_dp_posix = "" if rel_dp == Path(".") else rel_dp.as_posix()

        for d in list(dirnames):
            cand = dp / d
            if cand.is_symlink():
                raise PluginEnvError(f"symlinked directory forbidden in isolated plugin env: {cand}")
            if d.lower() == "__pycache__":
                raise PluginEnvError(
                    f"forbidden __pycache__ directory in isolated plugin env: {cand} (bytecode execution refused)"
                )
            if dp == resolved_env:
                if d == VERIFIED_WHEELS_DIR:
                    continue
                if d.lower().split(".", 1)[0] in FORBIDDEN_TOPLEVEL_STEMS:
                    raise PluginEnvError(f"forbidden tendcf/nix2cf package in isolated plugin env: {cand}")
            if rel_dp_posix == VERIFIED_WHEELS_DIR:
                raise PluginEnvError(f"unexpected subdirectory inside {VERIFIED_WHEELS_DIR}: {cand}")
            rel_d = f"{rel_dp_posix}/{d}" if rel_dp_posix else d
            if specs or check_releasable:
                if rel_d not in expected_dirs:
                    raise PluginEnvError(
                        f"unlisted directory {rel_d!r} in isolated plugin env (not part of any pinned wheel)"
                    )

        for fn in filenames:
            cand = dp / fn
            if cand.is_symlink():
                raise PluginEnvError(f"symlinked file forbidden in isolated plugin env: {cand}")
            fn_lower = fn.lower()
            if fn_lower.endswith((".pyc", ".pyo")):
                raise PluginEnvError(f"forbidden bytecode file in isolated plugin env: {cand}")
            if fn_lower in FORBIDDEN_STARTUP_BASENAMES or fn_lower.endswith(FORBIDDEN_STARTUP_SUFFIXES):
                raise PluginEnvError(f"forbidden startup hook file in isolated plugin env: {cand}")
            if dp == resolved_env:
                if fn == RECEIPT_FILENAME:
                    continue
                if fn_lower.split(".", 1)[0] in FORBIDDEN_TOPLEVEL_STEMS:
                    raise PluginEnvError(f"forbidden tendcf/nix2cf module in isolated plugin env: {cand}")
            if rel_dp_posix == VERIFIED_WHEELS_DIR:
                if fn not in expected_cache_files:
                    raise PluginEnvError(f"unlisted file {fn!r} inside {VERIFIED_WHEELS_DIR}/")
                continue

            rel_f = f"{rel_dp_posix}/{fn}" if rel_dp_posix else fn
            found_extracted_files.add(rel_f)
            if specs or check_releasable:
                if rel_f not in expected_extracted_bytes:
                    raise PluginEnvError(
                        f"unlisted file {rel_f!r} in isolated plugin env (not part of any pinned wheel)"
                    )
                try:
                    disk_bytes = read_regular_file_bytes(cand, max_bytes=MAX_WHEEL_BYTES, label=f"staged file {rel_f}")
                except PluginManifestError as exc:
                    raise PluginEnvError(str(exc)) from exc
                if disk_bytes != expected_extracted_bytes[rel_f]:
                    raise PluginEnvError(
                        f"tampered file detected in isolated plugin env: {rel_f!r} differs from "
                        "SHA-256-verified pinned wheel bytes"
                    )

    missing_extracted = sorted(set(expected_extracted_bytes) - found_extracted_files)
    if missing_extracted:
        raise PluginEnvError(
            f"isolated plugin env is missing pinned wheel file(s): {missing_extracted[:5]}"
        )

    # Non-deduplicating scan of EVERY *.dist-info directory at top level of plugin_env.
    dist_info_entries = sorted(
        (
            Path(e.path)
            for e in os.scandir(resolved_env)
            if e.is_dir(follow_symlinks=False) and e.name.endswith(".dist-info")
        ),
        key=lambda p: p.name,
    )

    seen_norm_dists: dict[str, str] = {}
    discovered: dict[str, dict[str, DiscoveredEntryPoint]] = {grp: {} for grp in PUBLIC_EP_GROUPS}

    for di_path in dist_info_entries:
        dist_name, dist_ver = _verify_on_disk_dist_info_record(resolved_env, di_path)
        norm_dist = normalize_dist_name(dist_name)
        if norm_dist in seen_norm_dists:
            raise PluginEnvError(
                f"duplicate distribution {dist_name!r} in isolated plugin env "
                f"({seen_norm_dists[norm_dist]} and {di_path.name}) — refused without deduplication"
            )
        seen_norm_dists[norm_dist] = di_path.name

        if norm_dist in pinned_dists:
            pinned_ver, _ = pinned_dists[norm_dist]
            if dist_ver != pinned_ver:
                raise PluginEnvError(
                    f"staged distribution {dist_name!r} version {dist_ver!r} does not match pinned {pinned_ver!r}"
                )
        elif check_releasable:
            raise PluginEnvError(
                f"unpinned distribution {dist_name!r} ({di_path.name}) present in isolated plugin env "
                "(forbidden under --check-releasable)"
            )

        ep_file = di_path / "entry_points.txt"
        if not ep_file.exists():
            continue
        try:
            ep_bytes = read_regular_file_bytes(
                ep_file, max_bytes=MAX_WHEEL_BYTES, label=f"{di_path.name}/entry_points.txt"
            )
            ep_text = ep_bytes.decode("utf-8")
        except (PluginManifestError, UnicodeDecodeError) as exc:
            raise PluginEnvError(f"cannot read {ep_file}: {exc}") from exc
        parsed_eps = _parse_entry_points_strict(ep_text, context=str(ep_file))

        for forbidden_group in FORBIDDEN_EP_GROUPS:
            if forbidden_group in parsed_eps:
                raise PluginEnvError(
                    f"forbidden entry-point group [{forbidden_group}] in {di_path.name} "
                    "(supervisor renderers are in-tree only)"
                )

        for grp in PUBLIC_EP_GROUPS:
            kind = "frontend" if grp == "tendcf.frontends" else "importer"
            for ep_name, ep_val in parsed_eps.get(grp, {}).items():
                if ep_name in RESERVED_PLUGIN_NAMES.get(kind, frozenset()):
                    raise PluginEnvError(
                        f"entry point {ep_name!r} in [{grp}] from {dist_name!r} ({di_path.name}) "
                        "claims reserved built-in plugin name (impersonation refused)"
                    )
                if ep_name in discovered[grp]:
                    prior = discovered[grp][ep_name]
                    raise PluginEnvError(
                        f"duplicate entry point {ep_name!r} in [{grp}]: "
                        f"{prior.distribution!r} ({prior.dist_info_dir}) and {dist_name!r} ({di_path.name})"
                    )
                discovered[grp][ep_name] = DiscoveredEntryPoint(
                    group=grp,
                    name=ep_name,
                    value=ep_val,
                    distribution=dist_name,
                    version=dist_ver,
                    dist_info_dir=di_path.name,
                )

    return discovered, verified_by_fn_sha


def discover_env_entry_points(
    plugin_env: Path,
    *,
    config: SitePluginsConfig,
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    keyring_site_root: Path | None = None,
    check_releasable: bool = False,
) -> dict[str, dict[str, DiscoveredEntryPoint]]:
    """Anchor an isolated plugin env byte-for-byte to `plugins.toml` pins and scan `*.dist-info` (H1, M3, M4)."""
    discovered, _ = _discover_env_entry_points_and_wheels(
        plugin_env,
        config=config,
        tendcf_root=tendcf_root,
        site_root=site_root,
        site_root_fd=site_root_fd,
        keyring_site_root=keyring_site_root,
        check_releasable=check_releasable,
    )
    return discovered


def load_verified_plugin_closure(
    plugin_env: Path,
    *,
    kind: str,
    name: str,
    config: SitePluginsConfig,
    tendcf_root: Path | None = None,
    site_root: Path | None = None,
    site_root_fd: int | None = None,
    keyring_site_root: Path | None = None,
    check_releasable: bool = False,
) -> tuple[DiscoveredEntryPoint, tuple[VerifiedWheel, ...]]:
    """Verify `plugin_env` and return the entry point + in-memory verified wheel closure STRICTLY for `(kind, name)` (H2, H4)."""
    discovered, verified_by_fn_sha = _discover_env_entry_points_and_wheels(
        plugin_env,
        config=config,
        tendcf_root=tendcf_root,
        site_root=site_root,
        site_root_fd=site_root_fd,
        keyring_site_root=keyring_site_root,
        check_releasable=check_releasable,
    )
    pin = config.get_plugin(kind, name)
    if pin is None or pin.source != "out-of-tree":
        raise PluginEnvError(f"out-of-tree {kind} plugin {name!r} is not pinned in site-private plugins.toml")
    group = ALLOWED_ENTRY_POINT_GROUPS[kind]
    ep = discovered.get(group, {}).get(name)
    if ep is None:
        raise PluginEnvError(
            f"pinned out-of-tree {kind} plugin {name!r} not found in isolated plugin env {plugin_env} (group [{group}])"
        )
    assert pin.wheel_filename and pin.wheel_sha256
    p_whl = verified_by_fn_sha.get((pin.wheel_filename, pin.wheel_sha256))
    if p_whl is None:
        raise PluginEnvError(f"verified wheel missing for {kind}/{name!r}")
    closure: list[VerifiedWheel] = [p_whl]
    for dep in pin.dependencies:
        dw = verified_by_fn_sha.get((dep.filename, dep.sha256))
        if dw is None:
            raise PluginEnvError(f"verified dependency wheel {dep.filename!r} missing for {kind}/{name!r}")
        closure.append(dw)
    return ep, tuple(closure)


def materialize_verified_closure_snapshot(wheels: tuple[VerifiedWheel, ...], target_dir: Path) -> frozenset[str]:
    """Extract ONLY the in-memory verified wheels of one plugin closure into a private 0700 snapshot dir (H2, H4).

    Returns the frozenset of top-level Python module/package names present in this closure.
    """
    top_pkgs: set[str] = set()
    for whl in wheels:
        _extract_verified_wheel_bytes(whl, target_dir)
        for member in whl.member_bytes:
            top = member.split("/", 1)[0]
            if top.endswith(".dist-info") or top.endswith(".data"):
                continue
            stem = top.split(".", 1)[0]
            if stem:
                top_pkgs.add(stem)
    return frozenset(top_pkgs)
