# SPDX-FileCopyrightText: 2026 Freedom Included / Daniel Joseph Barnhart Clark
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure-stdlib shared security primitives for tendcf (`frdminc/tendcf#284`).

Single canonical source of truth for duplicated security-critical helpers
across `tools/` (and mirrored byte-identically as
`compiler/tendcf/_security_primitives.py`, verified by CI, to preserve
`docs/architecture/plugin-layout.md` §4's plugin-free `tools/` boundary and
`compiler/pyproject.toml`'s self-contained wheel packaging — matching the
`tools/nix_static_scan.py` <-> `compiler/tendcf/_nix_static_scan.py` pattern).

Runs cleanly under `python3 -I -S -W error` with zero third-party packages
and passes `tools/device_boundary_lint.py`.

Note on the 6-file AST-pinned device validator bundle
(`tendcf_validate.py`, `tuf_release.py`, `projector.py`, `approval_enforce.py`,
`v11_contract.py`, `v11_device_stage4.py`) and single-file standalone
installers (`projector.py`, `audit_log.py`):
  - Those files remain self-contained so `deploy/darwin/user_launchagent.py`'s
    `REVIEWED_SIBLING_MANIFEST`, `V11_DEVICE_TOOLS`, `VALIDATOR_TOOL_FILES`,
    legacy 4-file v9 verifier bundles, and single-file host installers keep
    their reviewed closure unchanged.
  - Parity tests assert exact equivalence between this module and
    `tools/v11_contract.py` for the `$HOME` privileged floor and Darwin
    canonicalization primitives.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any, NoReturn

# ---------------------------------------------------------------------------
# E9 / D6 / L2 privileged $HOME write-boundary floor (exact parity with
# `tools/v11_contract.py:HOME_PRIVILEGED_RELPATHS_FOLDED`).
# ---------------------------------------------------------------------------

HOME_PRIVILEGED_RELPATHS_FOLDED: tuple[str, ...] = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/claude.md",
    ".claude/hooks",
    ".claude/skills",
    ".claude/agents",
    ".claude/commands",
    ".claude/plugins",
    ".claude.json",
    ".agents/skills",
    ".gemini/skills",
    ".gemini/settings.json",
    ".codex/config.toml",
    ".local/bin",
    ".paseo",
    ".paseo/config.json",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".config/fish",
    ".ssh",
    ".gitconfig",
    ".config/git",
    "library/launchagents",
    ".config/systemd/user",
    ".local/state/tendcf",
    ".local/state/fiefd",
    ".config/gh",
    ".aws",
    ".npmrc",
    ".gnupg",
    ".cargo",
    "agents.md",
    "claude.md",
)

DARWIN_DATA_VOLUME_PREFIX: str = "/system/volumes/data"

_SIBLING_FILENAME_RE = re.compile(r"^[A-Za-z0-9_]+\.py\Z")


# ---------------------------------------------------------------------------
# Path normalization & $HOME privileged floor guard
# ---------------------------------------------------------------------------


def rel_hits_home_floor(rel_folded: str) -> bool:
    """Return True if a folded `$HOME`-relative path hits or straddles the E9/D6 floor.

    Matches exact `tools/v11_contract.py:_rel_hits_home_floor` semantics:
    an empty relative path (`$HOME` itself), an exact match, a descendant of a
    floor entry, or an ancestor of a floor entry all return True (fail closed).
    """
    if not rel_folded:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel_folded == hrel or rel_folded.startswith(hrel + "/") or hrel.startswith(rel_folded + "/"):
            return True
    return False


def canonical_casefold(text: str) -> str:
    """Full Unicode canonical caseless closure: ``toNFC(toCasefold(toNFD(text)))``.

    Closes APFS equivalence pairs like U+0390 vs U+03AA+U+0301 where plain
    ``NFC(text).casefold()`` leaves decomposed/reordered codepoints distinct
    (PR #159 Fable M3). Exact parity with ``tools/v11_contract.py``.
    """
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def darwin_norm_key(path: str) -> str:
    """Canonical Darwin comparison key matching ``tools/v11_contract.py``.

    Applies ``canonical_casefold``, strips the ``/System/Volumes/Data`` firmlink
    prefix when followed by ``/``, and maps ``/etc``, ``/var``, ``/tmp`` (and
    descendants) to ``/private/...``.
    """
    norm = canonical_casefold(path)
    if norm.startswith(DARWIN_DATA_VOLUME_PREFIX + "/"):
        norm = norm[len(DARWIN_DATA_VOLUME_PREFIX) :]
    for alias in ("/etc", "/var", "/tmp"):
        if norm == alias or norm.startswith(alias + "/"):
            return "/private" + norm
    return norm


# ---------------------------------------------------------------------------
# Strict JSON & scalar safety helpers
# ---------------------------------------------------------------------------


def is_exact_int(value: Any) -> bool:
    """Return True iff ``value`` is an exact ``int`` (rejects ``bool`` and ``int`` subclasses)."""
    return type(value) is int


def reject_json_constant(token: str) -> NoReturn:
    """``json.loads(..., parse_constant=...)`` hook rejecting NaN/Infinity/-Infinity."""
    raise ValueError(f"non-standard JSON constant {token!r} is forbidden")


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``json.loads(..., object_pairs_hook=...)`` hook refusing duplicate JSON object keys."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def has_c0_c1_surrogate_or_line_sep(text: str) -> bool:
    """Return True if ``text`` contains C0/C1 controls, DEL, UTF-16 surrogates, or U+2028/U+2029."""
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F) or (0xD800 <= cp <= 0xDFFF) or cp in (0x2028, 0x2029):
            return True
    return False


# ---------------------------------------------------------------------------
# Canonical SHA-256 helper
# ---------------------------------------------------------------------------


def canonical_sha256(doc: Any, jcs_dumps: Callable[[Any], bytes]) -> str:
    """Return ``sha256:<64 hex>`` digest of ``jcs_dumps(doc)``."""
    return "sha256:" + hashlib.sha256(jcs_dumps(doc)).hexdigest()


# ---------------------------------------------------------------------------
# Sibling-module loader (no sys.path mutation; device_boundary_lint clean)
# ---------------------------------------------------------------------------


def load_sibling_tool(
    anchor_file: str | os.PathLike[str],
    module_name: str,
    filename: str,
    *,
    use_cache: bool = True,
    require_regular: bool = False,
) -> Any:
    """Load a regular sibling Python module beside ``anchor_file`` without mutating ``sys.path``."""
    if not _SIBLING_FILENAME_RE.match(filename):
        raise ValueError(f"invalid sibling filename: {filename!r}")
    if use_cache:
        existing = sys.modules.get(module_name)
        if existing is not None:
            return existing
    tool_path = Path(anchor_file).resolve().with_name(filename)
    if require_regular:
        try:
            st = os.lstat(tool_path)
        except OSError as exc:
            raise RuntimeError(f"missing sibling tool {tool_path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"refusing symlink or non-regular sibling tool {tool_path}")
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
