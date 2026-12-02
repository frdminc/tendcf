#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["jsonschema>=4.21", "rfc3339-validator", "rfc8785"]
# ///
"""Staged Schema v11 contract linter (frdminc/tendcf#156).

Validates the staged Schema v11 family under `schema/v11/` and its canonical
fixtures under `examples/v11/` alongside the live v9 contract validated by
`tools/schema_lint.py` (§9.9 pre-build dual frontier review gate).

Checks:
  1. Draft 2020-12 meta-validity of every `schema/v11/*.schema.json`.
  2. Forbidden `$ref` check (`common.schema.json` defs carrying defaults/prose)
     and full `$`-anchored regex newline-guard check (reusing `schema_lint`
     when available, covering interior `$`, `patternProperties`, and `date-time`).
  3. Canonical RFC 8785 JCS bytes, no duplicate keys, NFC strings on every
     `examples/v11/*.json` and `examples/v11/broken/*/*.json`.
  4. Schema validation of all positive `examples/v11/` fixtures (selecting the
     baseline schema by its `schema_version` for migration cases).
  5. Trust-inexpressibility check using schema-valid trust and v11 state entries.
  6. v11 cross-file rules (all path identity checks use the Darwin comparison
     key: Unicode NFC + `.casefold()` + `/System/Volumes/Data` firmlink strip +
     `/etc`,`/var`,`/tmp` -> `/private/...`, and offline lint refuses unresolved
     `/System/Volumes/Data`, `/Volumes`, and `/.vol` aliases as well as unsafe
     Unicode format/invisible/noncharacter path codepoints):
     - `symlink.target.tree` resolves to a same-domain `artifact-tree`
     - every declared `artifact-tree` is referenced by >=1 same-domain `symlink`
     - strict cross-directory `link-writer` disjointness (no two `link-writer`
       keys overlap in the same dir or across ancestor/descendant levels; no
       `link-writer` matches a managed path or its ancestor; no managed path is
       an ancestor of a `link-writer` key)
     - no duplicate managed `file`/`symlink` path across kinds/domains (under
       Darwin comparison key), and no managed path is a proper ancestor of
       another managed path (component-ancestor set walk)
     - goal-file <-> `job-a-manifest.json` <-> `tuf-targets.json` consistency
       (content-addressed name == digest, manifest/TUF equality, goal-file exact
       bytes match, every referenced blob/tree present with exact length)
  7. v11 goal-file family rules:
     - full pinned `apply_diff` (pins `coverage_changes.old` to baseline, refuses
       retreat to `undeclared`/`deliberately-unmanaged` with surviving entries,
       refuses no-op hunks/coverage changes, refuses domain creation without
       coverage change) and `refused` path validation on reject records
     - `version_bump` migration validation (`old`/`new` match headers, `new > old`,
       header-only application)
     - v11 ceremony derivation: default-privileged outside `owner`'s home and
       for `owner == "root"`, D6 + L2 home-relative privileged floor (with
       proper-ancestor coverage), Darwin case-folded + `/private` normalization,
       G-1 `artifact-tree` privilege propagation, `conflict_policy: "overwrite"`
       elevation, and R1 standing-grant carve-out verification on
       `approval-application.json` (checked against an ordinary-only family pair)
  8. Exact sub-coded discriminator verification for all negative fixtures in
     `examples/v11/broken/README.md`.
"""

from __future__ import annotations

from bisect import bisect_right
import copy
import hashlib
import json
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import rfc8785
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource
except ImportError:  # pragma: no cover - allows pure-stdlib helper unit tests under python3 -I
    rfc8785 = None  # type: ignore[assignment]
    Draft202012Validator = None  # type: ignore[assignment]
    FormatChecker = None  # type: ignore[assignment]
    Registry = Any  # type: ignore[misc, assignment]
    Resource = None  # type: ignore[assignment]

REPO = Path(__file__).resolve().parent.parent
SCHEMA_DIR = REPO / "schema"
V11_SCHEMA_DIR = SCHEMA_DIR / "v11"
V11_EXAMPLE_DIR = REPO / "examples" / "v11"
V11_BROKEN_DIR = V11_EXAMPLE_DIR / "broken"

EXPECTED_V11_SCHEMAS = frozenset(
    {
        "goal-file.schema.json",
        "goal-diff.schema.json",
        "approval-record.schema.json",
        "job-a-manifest.schema.json",
        "tuf-targets.schema.json",
    }
)

V11_EXAMPLES: dict[str, str] = {
    "goal-file-baseline.json": "goal-file.schema.json",
    "goal-file.json": "goal-file.schema.json",
    "goal-diff.json": "goal-diff.schema.json",
    "approval-record.json": "approval-record.schema.json",
    "approval-record-reject.json": "approval-record.schema.json",
    "ordinary-goal-file-baseline.json": "goal-file.schema.json",
    "ordinary-goal-file.json": "goal-file.schema.json",
    "ordinary-goal-diff.json": "goal-diff.schema.json",
    "approval-enrollment.json": "approval-record.schema.json",
    "approval-application.json": "approval-record.schema.json",
    "approval-revocation.json": "approval-record.schema.json",
    "job-a-manifest.json": "job-a-manifest.schema.json",
    "tuf-targets.json": "tuf-targets.schema.json",
}

V11_FAMILY_FILES = frozenset(
    {
        "goal-file-baseline.json",
        "goal-file.json",
        "goal-diff.json",
        "approval-record.json",
        "approval-record-reject.json",
    }
)

V11_ORDINARY_FAMILY_FILES = frozenset(
    {
        "ordinary-goal-file-baseline.json",
        "ordinary-goal-file.json",
        "ordinary-goal-diff.json",
        "approval-enrollment.json",
        "approval-application.json",
        "approval-revocation.json",
    }
)

EXPECTED_V11_BROKEN = 48

FORBIDDEN_REFS = frozenset(
    {
        "../common.schema.json#/$defs/contract_version",
        "../common.schema.json#/$defs/domain_coverage",
        "../common.schema.json#/$defs/interlock",
        "common.schema.json#/$defs/contract_version",
        "common.schema.json#/$defs/domain_coverage",
        "common.schema.json#/$defs/interlock",
    }
)

# Validator-held home-relative privileged floor (D6 + fiefd/docs/04 §4.1 + PR #158 Fable L2).
# Stored lowercase for Darwin case-folded matching; on-device enforcement in PR B resolves
# the user's actual `pw_dir` via OS `pwd.getpwnam(user).pw_dir` (never `$HOME`) and verifies
# filesystem identity (`realpath` / `F_GETPATH` / `O_NOFOLLOW`).
# Any path OUTSIDE the entry's own `owner` home (or with `owner == "root"`) is privileged
# by default (PR #158 operator ruling Fable H5), so no system path can ever slip through.
HOME_PRIVILEGED_RELPATHS_FOLDED = (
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
)

VALIDATOR_STATE_RELPATHS_FOLDED = (
    ".local/state/tendcf",
    ".local/state/fiefd",
)

# Matches normalized (case-folded) user home paths `/users/<user>(/<rel>)?` or `/home/<user>(/<rel>)?`.
HOME_USER_RE = re.compile(r"^/(?:users|home)/([^/]+)(?:/(.*))?\Z")
CONTENT_BLOB_RE = re.compile(r"^targets/blobs/sha256-([0-9a-f]{64})\Z")
CONTENT_TREE_RE = re.compile(r"^targets/trees/sha256-([0-9a-f]{64})\.tar\Z")


@dataclass(frozen=True)
class V11Finding:
    rule: str
    message: str
    claims: frozenset[str] = frozenset()


SYSTEM_VALIDATOR_STATE_PATHS_FOLDED = (
    "/opt/tendcf",
    "/private/etc/tendcf",
)

HOME_ROOT_ANCESTORS_FOLDED = frozenset(
    {
        "/users",
        "/home",
        "/system",
        "/system/volumes",
        "/system/volumes/data",
    }
)

DARWIN_DATA_VOLUME_PREFIX = "/system/volumes/data"

DARWIN_UNRESOLVED_ALIAS_PREFIXES = (
    "/system/volumes/data",
    "/volumes",
    "/.vol",
)

# Pinned Unicode 14.0.0 safe-assigned repertoire (Astra R4 M1/L2, R5 M1/L2, Fable R4 L2/R5 L1).
# Generated from UCD 14.0.0 excluding Cn, Cc, Cf (all assigned format controls including U+0600..U+0605,
# U+06DD, U+070F, U+0890..U+0891, U+08E2, U+110BD, U+110CD, U+13430..U+1343F), Co, Cs, Zl, Zp, all 66
# noncharacters, non-ASCII Zs spaces (including U+1680), fillers (U+115F/U+1160/U+3164/U+FFA0/U+2800),
# CGJ (U+034F), Khmer inherent vowels (U+17B4..U+17B5), and variation selectors (U+180B..U+180F,
# U+FE00..U+FE0F, U+E0100..U+E01EF). By the Unicode Normalization & Case Folding Stability Policies,
# every accepted codepoint has permanently frozen NFC and .casefold() mappings across Python 3.11+ forever.
UNICODE_14_SAFE_RANGES: tuple[tuple[int, int], ...] = (
    (0x0020, 0x007E), (0x00A1, 0x00AC), (0x00AE, 0x034E), (0x0350, 0x0377), (0x037A, 0x037F), (0x0384, 0x038A),
    (0x038C, 0x038C), (0x038E, 0x03A1), (0x03A3, 0x052F), (0x0531, 0x0556), (0x0559, 0x058A), (0x058D, 0x058F),
    (0x0591, 0x05C7), (0x05D0, 0x05EA), (0x05EF, 0x05F4), (0x0606, 0x061B), (0x061D, 0x06DC), (0x06DE, 0x070D),
    (0x0710, 0x074A), (0x074D, 0x07B1), (0x07C0, 0x07FA), (0x07FD, 0x082D), (0x0830, 0x083E), (0x0840, 0x085B),
    (0x085E, 0x085E), (0x0860, 0x086A), (0x0870, 0x088E), (0x0898, 0x08E1), (0x08E3, 0x0983), (0x0985, 0x098C),
    (0x098F, 0x0990), (0x0993, 0x09A8), (0x09AA, 0x09B0), (0x09B2, 0x09B2), (0x09B6, 0x09B9), (0x09BC, 0x09C4),
    (0x09C7, 0x09C8), (0x09CB, 0x09CE), (0x09D7, 0x09D7), (0x09DC, 0x09DD), (0x09DF, 0x09E3), (0x09E6, 0x09FE),
    (0x0A01, 0x0A03), (0x0A05, 0x0A0A), (0x0A0F, 0x0A10), (0x0A13, 0x0A28), (0x0A2A, 0x0A30), (0x0A32, 0x0A33),
    (0x0A35, 0x0A36), (0x0A38, 0x0A39), (0x0A3C, 0x0A3C), (0x0A3E, 0x0A42), (0x0A47, 0x0A48), (0x0A4B, 0x0A4D),
    (0x0A51, 0x0A51), (0x0A59, 0x0A5C), (0x0A5E, 0x0A5E), (0x0A66, 0x0A76), (0x0A81, 0x0A83), (0x0A85, 0x0A8D),
    (0x0A8F, 0x0A91), (0x0A93, 0x0AA8), (0x0AAA, 0x0AB0), (0x0AB2, 0x0AB3), (0x0AB5, 0x0AB9), (0x0ABC, 0x0AC5),
    (0x0AC7, 0x0AC9), (0x0ACB, 0x0ACD), (0x0AD0, 0x0AD0), (0x0AE0, 0x0AE3), (0x0AE6, 0x0AF1), (0x0AF9, 0x0AFF),
    (0x0B01, 0x0B03), (0x0B05, 0x0B0C), (0x0B0F, 0x0B10), (0x0B13, 0x0B28), (0x0B2A, 0x0B30), (0x0B32, 0x0B33),
    (0x0B35, 0x0B39), (0x0B3C, 0x0B44), (0x0B47, 0x0B48), (0x0B4B, 0x0B4D), (0x0B55, 0x0B57), (0x0B5C, 0x0B5D),
    (0x0B5F, 0x0B63), (0x0B66, 0x0B77), (0x0B82, 0x0B83), (0x0B85, 0x0B8A), (0x0B8E, 0x0B90), (0x0B92, 0x0B95),
    (0x0B99, 0x0B9A), (0x0B9C, 0x0B9C), (0x0B9E, 0x0B9F), (0x0BA3, 0x0BA4), (0x0BA8, 0x0BAA), (0x0BAE, 0x0BB9),
    (0x0BBE, 0x0BC2), (0x0BC6, 0x0BC8), (0x0BCA, 0x0BCD), (0x0BD0, 0x0BD0), (0x0BD7, 0x0BD7), (0x0BE6, 0x0BFA),
    (0x0C00, 0x0C0C), (0x0C0E, 0x0C10), (0x0C12, 0x0C28), (0x0C2A, 0x0C39), (0x0C3C, 0x0C44), (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4D), (0x0C55, 0x0C56), (0x0C58, 0x0C5A), (0x0C5D, 0x0C5D), (0x0C60, 0x0C63), (0x0C66, 0x0C6F),
    (0x0C77, 0x0C8C), (0x0C8E, 0x0C90), (0x0C92, 0x0CA8), (0x0CAA, 0x0CB3), (0x0CB5, 0x0CB9), (0x0CBC, 0x0CC4),
    (0x0CC6, 0x0CC8), (0x0CCA, 0x0CCD), (0x0CD5, 0x0CD6), (0x0CDD, 0x0CDE), (0x0CE0, 0x0CE3), (0x0CE6, 0x0CEF),
    (0x0CF1, 0x0CF2), (0x0D00, 0x0D0C), (0x0D0E, 0x0D10), (0x0D12, 0x0D44), (0x0D46, 0x0D48), (0x0D4A, 0x0D4F),
    (0x0D54, 0x0D63), (0x0D66, 0x0D7F), (0x0D81, 0x0D83), (0x0D85, 0x0D96), (0x0D9A, 0x0DB1), (0x0DB3, 0x0DBB),
    (0x0DBD, 0x0DBD), (0x0DC0, 0x0DC6), (0x0DCA, 0x0DCA), (0x0DCF, 0x0DD4), (0x0DD6, 0x0DD6), (0x0DD8, 0x0DDF),
    (0x0DE6, 0x0DEF), (0x0DF2, 0x0DF4), (0x0E01, 0x0E3A), (0x0E3F, 0x0E5B), (0x0E81, 0x0E82), (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A), (0x0E8C, 0x0EA3), (0x0EA5, 0x0EA5), (0x0EA7, 0x0EBD), (0x0EC0, 0x0EC4), (0x0EC6, 0x0EC6),
    (0x0EC8, 0x0ECD), (0x0ED0, 0x0ED9), (0x0EDC, 0x0EDF), (0x0F00, 0x0F47), (0x0F49, 0x0F6C), (0x0F71, 0x0F97),
    (0x0F99, 0x0FBC), (0x0FBE, 0x0FCC), (0x0FCE, 0x0FDA), (0x1000, 0x10C5), (0x10C7, 0x10C7), (0x10CD, 0x10CD),
    (0x10D0, 0x115E), (0x1161, 0x1248), (0x124A, 0x124D), (0x1250, 0x1256), (0x1258, 0x1258), (0x125A, 0x125D),
    (0x1260, 0x1288), (0x128A, 0x128D), (0x1290, 0x12B0), (0x12B2, 0x12B5), (0x12B8, 0x12BE), (0x12C0, 0x12C0),
    (0x12C2, 0x12C5), (0x12C8, 0x12D6), (0x12D8, 0x1310), (0x1312, 0x1315), (0x1318, 0x135A), (0x135D, 0x137C),
    (0x1380, 0x1399), (0x13A0, 0x13F5), (0x13F8, 0x13FD), (0x1400, 0x167F), (0x1681, 0x169C), (0x16A0, 0x16F8),
    (0x1700, 0x1715), (0x171F, 0x1736), (0x1740, 0x1753), (0x1760, 0x176C), (0x176E, 0x1770), (0x1772, 0x1773),
    (0x1780, 0x17B3), (0x17B6, 0x17DD), (0x17E0, 0x17E9), (0x17F0, 0x17F9), (0x1800, 0x180A), (0x1810, 0x1819),
    (0x1820, 0x1878), (0x1880, 0x18AA), (0x18B0, 0x18F5), (0x1900, 0x191E), (0x1920, 0x192B), (0x1930, 0x193B),
    (0x1940, 0x1940), (0x1944, 0x196D), (0x1970, 0x1974), (0x1980, 0x19AB), (0x19B0, 0x19C9), (0x19D0, 0x19DA),
    (0x19DE, 0x1A1B), (0x1A1E, 0x1A5E), (0x1A60, 0x1A7C), (0x1A7F, 0x1A89), (0x1A90, 0x1A99), (0x1AA0, 0x1AAD),
    (0x1AB0, 0x1ACE), (0x1B00, 0x1B4C), (0x1B50, 0x1B7E), (0x1B80, 0x1BF3), (0x1BFC, 0x1C37), (0x1C3B, 0x1C49),
    (0x1C4D, 0x1C88), (0x1C90, 0x1CBA), (0x1CBD, 0x1CC7), (0x1CD0, 0x1CFA), (0x1D00, 0x1F15), (0x1F18, 0x1F1D),
    (0x1F20, 0x1F45), (0x1F48, 0x1F4D), (0x1F50, 0x1F57), (0x1F59, 0x1F59), (0x1F5B, 0x1F5B), (0x1F5D, 0x1F5D),
    (0x1F5F, 0x1F7D), (0x1F80, 0x1FB4), (0x1FB6, 0x1FC4), (0x1FC6, 0x1FD3), (0x1FD6, 0x1FDB), (0x1FDD, 0x1FEF),
    (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFE), (0x2010, 0x2027), (0x2030, 0x205E), (0x2070, 0x2071), (0x2074, 0x208E),
    (0x2090, 0x209C), (0x20A0, 0x20C0), (0x20D0, 0x20F0), (0x2100, 0x218B), (0x2190, 0x2426), (0x2440, 0x244A),
    (0x2460, 0x27FF), (0x2801, 0x2B73), (0x2B76, 0x2B95), (0x2B97, 0x2CF3), (0x2CF9, 0x2D25), (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D), (0x2D30, 0x2D67), (0x2D6F, 0x2D70), (0x2D7F, 0x2D96), (0x2DA0, 0x2DA6), (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6), (0x2DB8, 0x2DBE), (0x2DC0, 0x2DC6), (0x2DC8, 0x2DCE), (0x2DD0, 0x2DD6), (0x2DD8, 0x2DDE),
    (0x2DE0, 0x2E5D), (0x2E80, 0x2E99), (0x2E9B, 0x2EF3), (0x2F00, 0x2FD5), (0x2FF0, 0x2FFB), (0x3001, 0x303F),
    (0x3041, 0x3096), (0x3099, 0x30FF), (0x3105, 0x312F), (0x3131, 0x3163), (0x3165, 0x318E), (0x3190, 0x31E3),
    (0x31F0, 0x321E), (0x3220, 0xA48C), (0xA490, 0xA4C6), (0xA4D0, 0xA62B), (0xA640, 0xA6F7), (0xA700, 0xA7CA),
    (0xA7D0, 0xA7D1), (0xA7D3, 0xA7D3), (0xA7D5, 0xA7D9), (0xA7F2, 0xA82C), (0xA830, 0xA839), (0xA840, 0xA877),
    (0xA880, 0xA8C5), (0xA8CE, 0xA8D9), (0xA8E0, 0xA953), (0xA95F, 0xA97C), (0xA980, 0xA9CD), (0xA9CF, 0xA9D9),
    (0xA9DE, 0xA9FE), (0xAA00, 0xAA36), (0xAA40, 0xAA4D), (0xAA50, 0xAA59), (0xAA5C, 0xAAC2), (0xAADB, 0xAAF6),
    (0xAB01, 0xAB06), (0xAB09, 0xAB0E), (0xAB11, 0xAB16), (0xAB20, 0xAB26), (0xAB28, 0xAB2E), (0xAB30, 0xAB6B),
    (0xAB70, 0xABED), (0xABF0, 0xABF9), (0xAC00, 0xD7A3), (0xD7B0, 0xD7C6), (0xD7CB, 0xD7FB), (0xF900, 0xFA6D),
    (0xFA70, 0xFAD9), (0xFB00, 0xFB06), (0xFB13, 0xFB17), (0xFB1D, 0xFB36), (0xFB38, 0xFB3C), (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41), (0xFB43, 0xFB44), (0xFB46, 0xFBC2), (0xFBD3, 0xFD8F), (0xFD92, 0xFDC7), (0xFDCF, 0xFDCF),
    (0xFDF0, 0xFDFF), (0xFE10, 0xFE19), (0xFE20, 0xFE52), (0xFE54, 0xFE66), (0xFE68, 0xFE6B), (0xFE70, 0xFE74),
    (0xFE76, 0xFEFC), (0xFF01, 0xFF9F), (0xFFA1, 0xFFBE), (0xFFC2, 0xFFC7), (0xFFCA, 0xFFCF), (0xFFD2, 0xFFD7),
    (0xFFDA, 0xFFDC), (0xFFE0, 0xFFE6), (0xFFE8, 0xFFEE), (0xFFFC, 0xFFFD), (0x10000, 0x1000B), (0x1000D, 0x10026),
    (0x10028, 0x1003A), (0x1003C, 0x1003D), (0x1003F, 0x1004D), (0x10050, 0x1005D), (0x10080, 0x100FA), (0x10100, 0x10102),
    (0x10107, 0x10133), (0x10137, 0x1018E), (0x10190, 0x1019C), (0x101A0, 0x101A0), (0x101D0, 0x101FD), (0x10280, 0x1029C),
    (0x102A0, 0x102D0), (0x102E0, 0x102FB), (0x10300, 0x10323), (0x1032D, 0x1034A), (0x10350, 0x1037A), (0x10380, 0x1039D),
    (0x1039F, 0x103C3), (0x103C8, 0x103D5), (0x10400, 0x1049D), (0x104A0, 0x104A9), (0x104B0, 0x104D3), (0x104D8, 0x104FB),
    (0x10500, 0x10527), (0x10530, 0x10563), (0x1056F, 0x1057A), (0x1057C, 0x1058A), (0x1058C, 0x10592), (0x10594, 0x10595),
    (0x10597, 0x105A1), (0x105A3, 0x105B1), (0x105B3, 0x105B9), (0x105BB, 0x105BC), (0x10600, 0x10736), (0x10740, 0x10755),
    (0x10760, 0x10767), (0x10780, 0x10785), (0x10787, 0x107B0), (0x107B2, 0x107BA), (0x10800, 0x10805), (0x10808, 0x10808),
    (0x1080A, 0x10835), (0x10837, 0x10838), (0x1083C, 0x1083C), (0x1083F, 0x10855), (0x10857, 0x1089E), (0x108A7, 0x108AF),
    (0x108E0, 0x108F2), (0x108F4, 0x108F5), (0x108FB, 0x1091B), (0x1091F, 0x10939), (0x1093F, 0x1093F), (0x10980, 0x109B7),
    (0x109BC, 0x109CF), (0x109D2, 0x10A03), (0x10A05, 0x10A06), (0x10A0C, 0x10A13), (0x10A15, 0x10A17), (0x10A19, 0x10A35),
    (0x10A38, 0x10A3A), (0x10A3F, 0x10A48), (0x10A50, 0x10A58), (0x10A60, 0x10A9F), (0x10AC0, 0x10AE6), (0x10AEB, 0x10AF6),
    (0x10B00, 0x10B35), (0x10B39, 0x10B55), (0x10B58, 0x10B72), (0x10B78, 0x10B91), (0x10B99, 0x10B9C), (0x10BA9, 0x10BAF),
    (0x10C00, 0x10C48), (0x10C80, 0x10CB2), (0x10CC0, 0x10CF2), (0x10CFA, 0x10D27), (0x10D30, 0x10D39), (0x10E60, 0x10E7E),
    (0x10E80, 0x10EA9), (0x10EAB, 0x10EAD), (0x10EB0, 0x10EB1), (0x10F00, 0x10F27), (0x10F30, 0x10F59), (0x10F70, 0x10F89),
    (0x10FB0, 0x10FCB), (0x10FE0, 0x10FF6), (0x11000, 0x1104D), (0x11052, 0x11075), (0x1107F, 0x110BC), (0x110BE, 0x110C2),
    (0x110D0, 0x110E8), (0x110F0, 0x110F9), (0x11100, 0x11134), (0x11136, 0x11147), (0x11150, 0x11176), (0x11180, 0x111DF),
    (0x111E1, 0x111F4), (0x11200, 0x11211), (0x11213, 0x1123E), (0x11280, 0x11286), (0x11288, 0x11288), (0x1128A, 0x1128D),
    (0x1128F, 0x1129D), (0x1129F, 0x112A9), (0x112B0, 0x112EA), (0x112F0, 0x112F9), (0x11300, 0x11303), (0x11305, 0x1130C),
    (0x1130F, 0x11310), (0x11313, 0x11328), (0x1132A, 0x11330), (0x11332, 0x11333), (0x11335, 0x11339), (0x1133B, 0x11344),
    (0x11347, 0x11348), (0x1134B, 0x1134D), (0x11350, 0x11350), (0x11357, 0x11357), (0x1135D, 0x11363), (0x11366, 0x1136C),
    (0x11370, 0x11374), (0x11400, 0x1145B), (0x1145D, 0x11461), (0x11480, 0x114C7), (0x114D0, 0x114D9), (0x11580, 0x115B5),
    (0x115B8, 0x115DD), (0x11600, 0x11644), (0x11650, 0x11659), (0x11660, 0x1166C), (0x11680, 0x116B9), (0x116C0, 0x116C9),
    (0x11700, 0x1171A), (0x1171D, 0x1172B), (0x11730, 0x11746), (0x11800, 0x1183B), (0x118A0, 0x118F2), (0x118FF, 0x11906),
    (0x11909, 0x11909), (0x1190C, 0x11913), (0x11915, 0x11916), (0x11918, 0x11935), (0x11937, 0x11938), (0x1193B, 0x11946),
    (0x11950, 0x11959), (0x119A0, 0x119A7), (0x119AA, 0x119D7), (0x119DA, 0x119E4), (0x11A00, 0x11A47), (0x11A50, 0x11AA2),
    (0x11AB0, 0x11AF8), (0x11C00, 0x11C08), (0x11C0A, 0x11C36), (0x11C38, 0x11C45), (0x11C50, 0x11C6C), (0x11C70, 0x11C8F),
    (0x11C92, 0x11CA7), (0x11CA9, 0x11CB6), (0x11D00, 0x11D06), (0x11D08, 0x11D09), (0x11D0B, 0x11D36), (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D), (0x11D3F, 0x11D47), (0x11D50, 0x11D59), (0x11D60, 0x11D65), (0x11D67, 0x11D68), (0x11D6A, 0x11D8E),
    (0x11D90, 0x11D91), (0x11D93, 0x11D98), (0x11DA0, 0x11DA9), (0x11EE0, 0x11EF8), (0x11FB0, 0x11FB0), (0x11FC0, 0x11FF1),
    (0x11FFF, 0x12399), (0x12400, 0x1246E), (0x12470, 0x12474), (0x12480, 0x12543), (0x12F90, 0x12FF2), (0x13000, 0x1342E),
    (0x14400, 0x14646), (0x16800, 0x16A38), (0x16A40, 0x16A5E), (0x16A60, 0x16A69), (0x16A6E, 0x16ABE), (0x16AC0, 0x16AC9),
    (0x16AD0, 0x16AED), (0x16AF0, 0x16AF5), (0x16B00, 0x16B45), (0x16B50, 0x16B59), (0x16B5B, 0x16B61), (0x16B63, 0x16B77),
    (0x16B7D, 0x16B8F), (0x16E40, 0x16E9A), (0x16F00, 0x16F4A), (0x16F4F, 0x16F87), (0x16F8F, 0x16F9F), (0x16FE0, 0x16FE4),
    (0x16FF0, 0x16FF1), (0x17000, 0x187F7), (0x18800, 0x18CD5), (0x18D00, 0x18D08), (0x1AFF0, 0x1AFF3), (0x1AFF5, 0x1AFFB),
    (0x1AFFD, 0x1AFFE), (0x1B000, 0x1B122), (0x1B150, 0x1B152), (0x1B164, 0x1B167), (0x1B170, 0x1B2FB), (0x1BC00, 0x1BC6A),
    (0x1BC70, 0x1BC7C), (0x1BC80, 0x1BC88), (0x1BC90, 0x1BC99), (0x1BC9C, 0x1BC9F), (0x1CF00, 0x1CF2D), (0x1CF30, 0x1CF46),
    (0x1CF50, 0x1CFC3), (0x1D000, 0x1D0F5), (0x1D100, 0x1D126), (0x1D129, 0x1D172), (0x1D17B, 0x1D1EA), (0x1D200, 0x1D245),
    (0x1D2E0, 0x1D2F3), (0x1D300, 0x1D356), (0x1D360, 0x1D378), (0x1D400, 0x1D454), (0x1D456, 0x1D49C), (0x1D49E, 0x1D49F),
    (0x1D4A2, 0x1D4A2), (0x1D4A5, 0x1D4A6), (0x1D4A9, 0x1D4AC), (0x1D4AE, 0x1D4B9), (0x1D4BB, 0x1D4BB), (0x1D4BD, 0x1D4C3),
    (0x1D4C5, 0x1D505), (0x1D507, 0x1D50A), (0x1D50D, 0x1D514), (0x1D516, 0x1D51C), (0x1D51E, 0x1D539), (0x1D53B, 0x1D53E),
    (0x1D540, 0x1D544), (0x1D546, 0x1D546), (0x1D54A, 0x1D550), (0x1D552, 0x1D6A5), (0x1D6A8, 0x1D7CB), (0x1D7CE, 0x1DA8B),
    (0x1DA9B, 0x1DA9F), (0x1DAA1, 0x1DAAF), (0x1DF00, 0x1DF1E), (0x1E000, 0x1E006), (0x1E008, 0x1E018), (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024), (0x1E026, 0x1E02A), (0x1E100, 0x1E12C), (0x1E130, 0x1E13D), (0x1E140, 0x1E149), (0x1E14E, 0x1E14F),
    (0x1E290, 0x1E2AE), (0x1E2C0, 0x1E2F9), (0x1E2FF, 0x1E2FF), (0x1E7E0, 0x1E7E6), (0x1E7E8, 0x1E7EB), (0x1E7ED, 0x1E7EE),
    (0x1E7F0, 0x1E7FE), (0x1E800, 0x1E8C4), (0x1E8C7, 0x1E8D6), (0x1E900, 0x1E94B), (0x1E950, 0x1E959), (0x1E95E, 0x1E95F),
    (0x1EC71, 0x1ECB4), (0x1ED01, 0x1ED3D), (0x1EE00, 0x1EE03), (0x1EE05, 0x1EE1F), (0x1EE21, 0x1EE22), (0x1EE24, 0x1EE24),
    (0x1EE27, 0x1EE27), (0x1EE29, 0x1EE32), (0x1EE34, 0x1EE37), (0x1EE39, 0x1EE39), (0x1EE3B, 0x1EE3B), (0x1EE42, 0x1EE42),
    (0x1EE47, 0x1EE47), (0x1EE49, 0x1EE49), (0x1EE4B, 0x1EE4B), (0x1EE4D, 0x1EE4F), (0x1EE51, 0x1EE52), (0x1EE54, 0x1EE54),
    (0x1EE57, 0x1EE57), (0x1EE59, 0x1EE59), (0x1EE5B, 0x1EE5B), (0x1EE5D, 0x1EE5D), (0x1EE5F, 0x1EE5F), (0x1EE61, 0x1EE62),
    (0x1EE64, 0x1EE64), (0x1EE67, 0x1EE6A), (0x1EE6C, 0x1EE72), (0x1EE74, 0x1EE77), (0x1EE79, 0x1EE7C), (0x1EE7E, 0x1EE7E),
    (0x1EE80, 0x1EE89), (0x1EE8B, 0x1EE9B), (0x1EEA1, 0x1EEA3), (0x1EEA5, 0x1EEA9), (0x1EEAB, 0x1EEBB), (0x1EEF0, 0x1EEF1),
    (0x1F000, 0x1F02B), (0x1F030, 0x1F093), (0x1F0A0, 0x1F0AE), (0x1F0B1, 0x1F0BF), (0x1F0C1, 0x1F0CF), (0x1F0D1, 0x1F0F5),
    (0x1F100, 0x1F1AD), (0x1F1E6, 0x1F202), (0x1F210, 0x1F23B), (0x1F240, 0x1F248), (0x1F250, 0x1F251), (0x1F260, 0x1F265),
    (0x1F300, 0x1F6D7), (0x1F6DD, 0x1F6EC), (0x1F6F0, 0x1F6FC), (0x1F700, 0x1F773), (0x1F780, 0x1F7D8), (0x1F7E0, 0x1F7EB),
    (0x1F7F0, 0x1F7F0), (0x1F800, 0x1F80B), (0x1F810, 0x1F847), (0x1F850, 0x1F859), (0x1F860, 0x1F887), (0x1F890, 0x1F8AD),
    (0x1F8B0, 0x1F8B1), (0x1F900, 0x1FA53), (0x1FA60, 0x1FA6D), (0x1FA70, 0x1FA74), (0x1FA78, 0x1FA7C), (0x1FA80, 0x1FA86),
    (0x1FA90, 0x1FAAC), (0x1FAB0, 0x1FABA), (0x1FAC0, 0x1FAC5), (0x1FAD0, 0x1FAD9), (0x1FAE0, 0x1FAE7), (0x1FAF0, 0x1FAF6),
    (0x1FB00, 0x1FB92), (0x1FB94, 0x1FBCA), (0x1FBF0, 0x1FBF9), (0x20000, 0x2A6DF), (0x2A700, 0x2B738), (0x2B740, 0x2B81D),
    (0x2B820, 0x2CEA1), (0x2CEB0, 0x2EBE0), (0x2F800, 0x2FA1D), (0x30000, 0x3134A),
)
_UNICODE_14_SAFE_STARTS: tuple[int, ...] = tuple(lo for lo, _ in UNICODE_14_SAFE_RANGES)


def _find_unsafe_path_char(path: str) -> str | None:
    """Return the first codepoint outside the pinned Unicode 14.0.0 safe-assigned repertoire, else None."""
    for ch in path:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            continue
        idx = bisect_right(_UNICODE_14_SAFE_STARTS, cp) - 1
        if idx < 0 or cp > UNICODE_14_SAFE_RANGES[idx][1]:
            return f"U+{cp:04X} (outside Unicode 14.0 safe repertoire)"
    return None

def _is_darwin_unresolved_alias(path: str) -> bool:
    """True iff `path` uses an unresolved macOS firmlink, volume, or volfs prefix (`/System/Volumes/Data`, `/Volumes`, `/.vol`)."""
    norm = unicodedata.normalize("NFC", path).casefold()
    for pref in DARWIN_UNRESOLVED_ALIAS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def darwin_norm_key(path: str) -> str:
    """Canonical Darwin comparison key (NFC + casefold + strip /System/Volumes/Data + /etc,/var,/tmp -> /private/...)."""
    norm = unicodedata.normalize("NFC", path).casefold()
    if norm.startswith(DARWIN_DATA_VOLUME_PREFIX + "/"):
        norm = norm[len(DARWIN_DATA_VOLUME_PREFIX) :]
    for alias in ("/etc", "/var", "/tmp"):
        if norm == alias or norm.startswith(alias + "/"):
            return "/private" + norm
    return norm


def _proper_ancestors(norm_path: str) -> list[str]:
    """Return every non-root proper ancestor of a normalized path."""
    parts = norm_path.strip("/").split("/")
    out: list[str] = []
    cur = ""
    for part in parts[:-1]:
        cur = f"{cur}/{part}"
        out.append(cur)
    return out


def _is_at_or_under_rel(rel: str, targets: tuple[str, ...]) -> bool:
    for t in targets:
        if rel == t or rel.startswith(t + "/"):
            return True
    return False


def _is_validator_state_path(path: str) -> bool:
    """True iff `path` equals, sits inside, is a proper ancestor of any system/home validator state dir, or is an unresolved Darwin alias."""
    # Unresolved macOS aliases (`/Volumes/...`, `/.vol/...`, `/System/Volumes/Data`) fail closed to validator state (Fable R3 M1)
    if _is_darwin_unresolved_alias(path):
        return True
    norm = darwin_norm_key(path)
    if norm in HOME_ROOT_ANCESTORS_FOLDED:
        return True
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True
    m = HOME_USER_RE.match(norm)
    if not m:
        return False
    rel = m.group(2) or ""
    if not rel:
        return True
    for srel in VALIDATOR_STATE_RELPATHS_FOLDED:
        if rel == srel or rel.startswith(srel + "/") or srel.startswith(rel + "/"):
            return True
    return False


def _is_path_on_privileged_surface(path: str) -> bool:
    """True iff `path` lies outside any non-root user home OR hits/ancestors the home privileged floor."""
    norm = darwin_norm_key(path)
    m = HOME_USER_RE.match(norm)
    if not m:
        return True
    path_user, rel = m.group(1), m.group(2) or ""
    if path_user == "root" or not rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel == hrel or rel.startswith(hrel + "/") or hrel.startswith(rel + "/"):
            return True
    return False


def is_privileged_path(path: str, *, owner: str | None = None) -> bool:
    """Offline v11 privileged-path check (D6 + H5 + L2 + Darwin APFS folding).

    Default-privileged rule (PR #158 operator ruling Fable H5 + Astra R2 H2 / Fable R2 M1):
    - Missing `owner` (`owner is None`, e.g. ownerless first-adoption tombstones)
      fails closed to `privileged` because same-owner home scope cannot be established.
    - `owner == "root"` is ALWAYS privileged.
    - ANY path outside `/Users/<owner>/...` or `/home/<owner>/...` is privileged
      by default. This automatically covers `/etc`, `/private/etc`,
      `/Library/LaunchAgents`, `/Applications`, `/opt/homebrew`, `/usr/bin`,
      `/var/root`, `/Users`, `/home`, `/private`, and other users' homes.
    - Inside the owner's home, any path equal to, inside, OR a proper ancestor
      of any entry in `HOME_PRIVILEGED_RELPATHS_FOLDED` (including the home
      root itself) is privileged.
    """
    if owner is None or owner.casefold() == "root":
        return True
    norm = darwin_norm_key(path)
    m = HOME_USER_RE.match(norm)
    if not m:
        return True
    path_user, rel = m.group(1), m.group(2) or ""
    if path_user == "root" or path_user != owner.casefold():
        return True
    if not rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel == hrel or rel.startswith(hrel + "/") or hrel.startswith(rel + "/"):
            return True
    return False


def is_privileged_link_writer_key(lw_key: str) -> bool:
    """Return True iff a `link-writer` key (exact or prefix) can intersect any privileged surface (D4 R1 carve-out)."""
    if not lw_key.endswith("*"):
        return _is_path_on_privileged_surface(lw_key)
    norm_key = darwin_norm_key(lw_key)
    parent, _, base_prefix = norm_key.rpartition("/")
    prefix_no_star = base_prefix[:-1]
    if not parent:
        return True
    m = HOME_USER_RE.match(parent)
    if not m:
        return True
    path_user, parent_rel = m.group(1), m.group(2) or ""
    if path_user == "root":
        return True
    if parent_rel and _is_at_or_under_rel(parent_rel, HOME_PRIVILEGED_RELPATHS_FOLDED):
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        parts = hrel.split("/")
        cur_rel = ""
        for part in parts:
            if cur_rel == parent_rel and part.startswith(prefix_no_star):
                return True
            cur_rel = f"{cur_rel}/{part}" if cur_rel else part
    return False


def _link_writer_matches_path(lw_key: str, path: str) -> bool:
    """Return True iff `lw_key` matches `path` under Darwin comparison key."""
    n_lw = darwin_norm_key(lw_key)
    n_p = darwin_norm_key(path)
    if not n_lw.endswith("*"):
        return n_lw == n_p
    lw_parent, _, lw_base = n_lw.rpartition("/")
    p_parent, _, p_base = n_p.rpartition("/")
    if lw_parent != p_parent:
        return False
    return p_base.startswith(lw_base[:-1])


def _link_writers_overlap_same_dir(k1: str, k2: str) -> bool:
    """Return True iff two link-writer keys overlap in the same directory (Darwin comparison key)."""
    n1 = darwin_norm_key(k1)
    n2 = darwin_norm_key(k2)
    if n1 == n2:
        return True
    p1, _, b1 = n1.rpartition("/")
    p2, _, b2 = n2.rpartition("/")
    if p1 != p2:
        return False
    star1, star2 = b1.endswith("*"), b2.endswith("*")
    if not star1 and not star2:
        return b1 == b2
    if star1 and not star2:
        return b2.startswith(b1[:-1])
    if star2 and not star1:
        return b1.startswith(b2[:-1])
    pre1, pre2 = b1[:-1], b2[:-1]
    return pre1.startswith(pre2) or pre2.startswith(pre1)


def _link_writer_intersects_ancestor(lw_key: str, target_path_or_lw: str) -> bool:
    """Return True iff `lw_key` matches any proper ancestor of `target_path_or_lw`."""
    n_target = darwin_norm_key(target_path_or_lw)
    # Strip trailing `*` when computing parent directory chain of another link-writer key
    target_for_anc = n_target[:-1] if n_target.endswith("*") else n_target
    for anc in _proper_ancestors(target_for_anc):
        if _link_writer_matches_path(lw_key, anc):
            return True
    return False


def _link_writers_conflict(k1: str, k2: str) -> bool:
    """Return True iff two link-writer keys overlap in same dir OR cross-directory ancestor/descendant."""
    return (
        _link_writers_overlap_same_dir(k1, k2)
        or _link_writer_intersects_ancestor(k1, k2)
        or _link_writer_intersects_ancestor(k2, k1)
    )


def _link_writer_conflicts_with_managed_path(lw_key: str, managed_path: str) -> bool:
    """Strict cross-directory disjointness between a `link-writer` and a managed `file`/`symlink`.

    True iff:
    1. `lw_key` matches `managed_path` directly (same directory), OR
    2. `lw_key` matches a proper ancestor of `managed_path` (co-writer owns parent dir of our entry), OR
    3. `managed_path` is a proper ancestor of `lw_key` (co-writer writes inside a managed symlink/dir!).
    """
    if _link_writer_matches_path(lw_key, managed_path):
        return True
    if _link_writer_intersects_ancestor(lw_key, managed_path):
        return True
    n_m = darwin_norm_key(managed_path)
    n_lw = darwin_norm_key(lw_key)
    lw_for_anc = n_lw[:-1] if n_lw.endswith("*") else n_lw
    return n_m in _proper_ancestors(lw_for_anc)


def _parse_no_dupes(raw: bytes, label: str, out: list[V11Finding]) -> Any | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        out.append(V11Finding("parse", f"{label}: invalid UTF-8: {exc}"))
        return None

    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate key {k!r}")
            obj[k] = v
        return obj

    try:
        doc = json.loads(text, object_pairs_hook=_pairs)
    except ValueError as exc:
        rule = "duplicate-key parse" if "duplicate key" in str(exc) else "parse"
        out.append(V11Finding(rule, f"{label}: {exc}"))
        return None

    def _walk_nfc(node: Any, path: str) -> None:
        if isinstance(node, str):
            bad_ch = _find_unsafe_path_char(node)
            if bad_ch is not None:
                out.append(V11Finding("repertoire check", f"{label}: {path} contains {bad_ch}"))
            elif unicodedata.normalize("NFC", node) != node:
                out.append(V11Finding("NFC check", f"{label}: {path} is not NFC"))
        elif isinstance(node, dict):
            for k, v in node.items():
                bad_k = _find_unsafe_path_char(k)
                if bad_k is not None:
                    out.append(V11Finding("repertoire check", f"{label}: key {k!r} at {path} contains {bad_k}"))
                elif unicodedata.normalize("NFC", k) != k:
                    out.append(V11Finding("NFC check", f"{label}: key {k!r} at {path} is not NFC"))
                _walk_nfc(v, f"{path}/{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk_nfc(item, f"{path}[{idx}]")

    _walk_nfc(doc, "$")

    canonical = rfc8785.dumps(doc)
    if canonical != raw:
        out.append(V11Finding("JCS idempotence", f"{label}: bytes are not canonical RFC 8785 JCS"))
    return doc


def load_v11_schemas() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], Registry]:
    resources: list[tuple[str, Resource]] = []
    v9_schemas: dict[str, dict[str, Any]] = {}
    for sp in sorted(SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        v9_schemas[sp.name] = doc
        if "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc)))
    v11_schemas: dict[str, dict[str, Any]] = {}
    for sp in sorted(V11_SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        v11_schemas[sp.name] = doc
        if "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc)))
    return v11_schemas, v9_schemas, Registry().with_resources(resources)


def _check_v11_schema_meta(
    schemas: dict[str, dict[str, Any]],
    out: list[V11Finding],
    *,
    live_dollar_guard: Any | None = None,
    common_schema: dict[str, Any] | None = None,
) -> None:
    if set(schemas) != EXPECTED_V11_SCHEMAS:
        out.append(
            V11Finding(
                "pairing",
                f"schema/v11 set mismatch: got {sorted(schemas)}, expected {sorted(EXPECTED_V11_SCHEMAS)}",
            )
        )
    for name, doc in sorted(schemas.items()):
        try:
            Draft202012Validator.check_schema(doc)
        except Exception as exc:  # noqa: BLE001
            out.append(V11Finding("schema meta", f"schema/v11/{name}: invalid Draft 2020-12: {exc}"))

    def _walk_refs(node: Any, where: str) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref in FORBIDDEN_REFS:
                out.append(V11Finding("schema meta", f"schema/v11/goal-file.schema.json:{where}: forbidden $ref {ref!r}"))
            for k, v in node.items():
                _walk_refs(v, f"{where}/{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk_refs(item, f"{where}[{idx}]")

    if "goal-file.schema.json" in schemas:
        _walk_refs(schemas["goal-file.schema.json"], "$")

    if live_dollar_guard is not None:
        guard_schemas = dict(schemas)
        if common_schema is not None and "common.schema.json" not in guard_schemas:
            guard_schemas["common.schema.json"] = common_schema
        live_dollar_guard(guard_schemas)
    else:
        # Standalone fallback matching live schema_lint's $-anchor + date-time newline guard
        def _has_nl_guard(node: dict[str, Any]) -> bool:
            not_clause = node.get("not")
            if isinstance(not_clause, dict) and set(not_clause) == {"pattern"} and isinstance(not_clause["pattern"], str):
                try:
                    py_pat = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), not_clause["pattern"])
                    return re.search(py_pat, "\n") is not None
                except re.error:
                    return False
            return False

        def _walk_patterns(node: Any, sname: str, where: str) -> None:
            if isinstance(node, dict):
                pat = node.get("pattern")
                if isinstance(pat, str) and re.search(r"(?<!\\)\$", pat):
                    if not _has_nl_guard(node):
                        out.append(
                            V11Finding("schema meta", f"schema/v11/{sname}:{where}: $-pattern missing newline guard")
                        )
                if node.get("format") == "date-time" and not _has_nl_guard(node):
                    out.append(
                        V11Finding("schema meta", f"schema/v11/{sname}:{where}: format date-time missing newline guard")
                    )
                for k, v in node.items():
                    if k == "not":
                        continue
                    _walk_patterns(v, sname, f"{where}/{k}")
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _walk_patterns(item, sname, f"{where}[{idx}]")

        for name, doc in sorted(schemas.items()):
            _walk_patterns(doc, name, "$")


def _leaf_error_claims(err: Any) -> frozenset[str]:
    """Extract sharp claims for a single concrete leaf JSON Schema ValidationError."""
    tokens: set[str] = set()
    inst_path = "/" + "/".join(str(p) for p in err.absolute_path) if err.absolute_path else "/"
    tokens.add(f"path:{inst_path}")
    if isinstance(err.validator, str):
        tokens.add(err.validator)
    if err.schema is False:
        tokens.add("false")
    for part in err.schema_path:
        if isinstance(part, str) and part in (
            "allOf",
            "propertyNames",
            "patternProperties",
            "required",
            "pattern",
            "enum",
            "maximum",
            "minimum",
            "not",
        ):
            tokens.add(part)
    if err.validator == "required" and isinstance(err.validator_value, list) and isinstance(err.instance, dict):
        for req_key in err.validator_value:
            if req_key not in err.instance:
                tokens.add(f"missing:{req_key}")
    return frozenset(tokens)


def _expand_oneof_leaf_errors(err: Any) -> list[Any]:
    """Expand a `oneOf` ValidationError into the relevant branch's individual leaf errors (Astra R3 M2).

    Filters out non-matching tagged alternatives (`state: "present"` vs `"absent"`,
    `{tree, relpath}` vs `{dev_path}`) so each concrete field defect inside a
    single entry emits its own `V11Finding` and sibling defects cannot hide
    inside one enclosing `oneOf` claim set.
    """
    if err.validator != "oneOf" or not getattr(err, "context", None):
        return [err]
    inst = err.instance
    is_present = isinstance(inst, dict) and inst.get("state") == "present"
    is_absent = isinstance(inst, dict) and inst.get("state") == "absent"
    is_tree_target = (
        isinstance(inst, dict)
        and ("tree" in inst or "relpath" in inst)
        and "dev_path" not in inst
    )
    is_dev_target = (
        isinstance(inst, dict)
        and "dev_path" in inst
        and "tree" not in inst
        and "relpath" not in inst
    )

    kept: list[Any] = []
    for sub in err.context:
        sub_schema_path = "/".join(str(p) for p in sub.schema_path)
        if is_present and (
            (sub.validator == "const" and sub.validator_value == "absent")
            or (sub.validator == "additionalProperties" and "absent" in sub_schema_path)
            or (sub.schema_path and sub.schema_path[0] == 1 and sub.validator in ("const", "additionalProperties"))
        ):
            continue
        if is_absent and (
            (sub.validator == "const" and sub.validator_value == "present")
            or (sub.schema_path and sub.schema_path[0] == 0 and sub.validator in ("const", "required"))
        ):
            continue
        if is_tree_target and sub.schema_path and sub.schema_path[0] == 1:
            continue
        if is_dev_target and sub.schema_path and sub.schema_path[0] == 0:
            continue
        kept.extend(_expand_oneof_leaf_errors(sub))
    return kept if kept else [err]


def _validate_schema(
    doc: Any, schema_doc: dict[str, Any], schema_name: str, registry: Registry, label: str, out: list[V11Finding]
) -> None:
    validator = Draft202012Validator(schema_doc, registry=registry, format_checker=FormatChecker())
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        for leaf in _expand_oneof_leaf_errors(err):
            path = "/" + "/".join(str(p) for p in leaf.absolute_path) if leaf.absolute_path else "/"
            out.append(
                V11Finding("schema", f"{label} ({schema_name}) at {path}: {leaf.message}", claims=_leaf_error_claims(leaf))
            )


def check_v11_goal_cross_file(doc: dict[str, Any], label: str, out: list[V11Finding]) -> None:
    """Check v11 goal-file cross-entry invariants under Darwin comparison key."""
    domains: dict[str, Any] = doc.get("domains") or {}
    all_link_writers: list[tuple[str, str]] = []  # (domain, key)
    all_managed_paths: list[tuple[str, str, str]] = []  # (domain, kind, path)

    for dom_name, dom in domains.items():
        if dom_name == "device-trust":
            continue
        entries: dict[str, Any] = dom.get("entries") or {}
        trees: dict[str, Any] = entries.get("artifact-tree") or {}
        symlinks: dict[str, Any] = entries.get("symlink") or {}
        files: dict[str, Any] = entries.get("file") or {}
        link_writers: dict[str, Any] = entries.get("link-writer") or {}

        referenced_trees: set[str] = set()
        for sym_path, sym_entry in symlinks.items():
            all_managed_paths.append((dom_name, "symlink", sym_path))
            if sym_entry.get("state") == "present":
                target = sym_entry.get("target") or {}
                if "tree" in target:
                    tree_id = target["tree"]
                    if tree_id not in trees:
                        out.append(
                            V11Finding(
                                "goal cross-file (unknown-tree)",
                                f"{label}: {dom_name}/symlink/{sym_path} references unknown artifact-tree {tree_id!r}",
                            )
                        )
                    else:
                        referenced_trees.add(tree_id)

        for tree_id in trees:
            if tree_id not in referenced_trees:
                out.append(
                    V11Finding(
                        "goal cross-file (orphan-tree)",
                        f"{label}: {dom_name}/artifact-tree/{tree_id} is not referenced by any same-domain symlink",
                    )
                )

        for f_path in files:
            all_managed_paths.append((dom_name, "file", f_path))

        for lw_key in link_writers:
            all_link_writers.append((dom_name, lw_key))

    # 0. Refuse unresolved Darwin alias prefixes (`/System/Volumes/Data`, `/Volumes`, `/.vol`) and unsafe Unicode path chars
    for dom_m, kind_m, mpath in all_managed_paths:
        if _is_darwin_unresolved_alias(mpath):
            out.append(
                V11Finding(
                    "goal cross-file (darwin-alias)",
                    f"{label}: {dom_m}/{kind_m}/{mpath} uses unresolved Darwin alias prefix",
                )
            )
        bad_ch = _find_unsafe_path_char(mpath)
        if bad_ch is not None:
            out.append(
                V11Finding(
                    "goal cross-file (unsafe-path-char)",
                    f"{label}: {dom_m}/{kind_m}/{mpath} contains unsafe Unicode path character {bad_ch}",
                )
            )
    for dom_lw, lw_key in all_link_writers:
        if _is_darwin_unresolved_alias(lw_key):
            out.append(
                V11Finding(
                    "goal cross-file (darwin-alias)",
                    f"{label}: {dom_lw}/link-writer/{lw_key} uses unresolved Darwin alias prefix",
                )
            )
        bad_ch = _find_unsafe_path_char(lw_key)
        if bad_ch is not None:
            out.append(
                V11Finding(
                    "goal cross-file (unsafe-path-char)",
                    f"{label}: {dom_lw}/link-writer/{lw_key} contains unsafe Unicode path character {bad_ch}",
                )
            )
    for dom_name, dom in domains.items():
        if dom_name == "device-trust":
            continue
        for sym_path, sym_entry in ((dom.get("entries") or {}).get("symlink") or {}).items():
            if sym_entry.get("state") == "present":
                target = sym_entry.get("target") or {}
                for tfield in ("relpath", "dev_path"):
                    tval = target.get(tfield)
                    if isinstance(tval, str):
                        bad_ch = _find_unsafe_path_char(tval)
                        if bad_ch is not None:
                            out.append(
                                V11Finding(
                                    "goal cross-file (unsafe-path-char)",
                                    f"{label}: {dom_name}/symlink/{sym_path} target.{tfield} contains unsafe Unicode character {bad_ch}",
                                )
                            )

    # 1. Strict cross-directory link-writer disjointness (Darwin comparison key)
    for i, (d1, k1) in enumerate(all_link_writers):
        for d2, k2 in all_link_writers[i + 1 :]:
            if _link_writers_conflict(k1, k2):
                out.append(
                    V11Finding(
                        "goal cross-file (link-writer-overlap)",
                        f"{label}: overlapping/nested link-writer keys {d1}:{k1!r} and {d2}:{k2!r}",
                    )
                )

    # 2. Strict cross-directory disjointness between link-writers and managed file/symlink paths (D4 + F-1 + M1)
    for dom_m, kind_m, mpath in all_managed_paths:
        for dom_lw, lw_key in all_link_writers:
            if _link_writer_conflicts_with_managed_path(lw_key, mpath):
                out.append(
                    V11Finding(
                        "goal cross-file (link-writer-collision)",
                        f"{label}: {dom_m}/{kind_m}/{mpath} conflicts with link-writer {dom_lw}:{lw_key!r}",
                    )
                )

    # 3. No duplicate managed path across kinds/domains (Darwin comparison key)
    seen_norm: dict[str, tuple[str, str, str]] = {}
    for dom_m, kind_m, mpath in all_managed_paths:
        nk = darwin_norm_key(mpath)
        if nk in seen_norm:
            od, ok, orig = seen_norm[nk]
            out.append(
                V11Finding(
                    "goal cross-file (duplicate-path)",
                    f"{label}: duplicate/folded managed path {mpath!r} collides with {orig!r} ({od}/{ok} vs {dom_m}/{kind_m})",
                )
            )
        else:
            seen_norm[nk] = (dom_m, kind_m, mpath)

    # 4. Exact component-ancestor check against full folded destination set (no sort-order skip bug!)
    for nk, (dom_m, kind_m, mpath) in seen_norm.items():
        for anc in _proper_ancestors(nk):
            if anc in seen_norm:
                ad, ak, apath = seen_norm[anc]
                out.append(
                    V11Finding(
                        "goal cross-file (ancestor-overlap)",
                        f"{label}: managed path {apath!r} ({ad}/{ak}) is a proper ancestor of {mpath!r} ({dom_m}/{kind_m})",
                    )
                )


def _tree_backs_privileged_path(
    domain: str, tree_id: str, baseline: dict[str, Any], proposed: dict[str, Any]
) -> bool:
    """Consult G-1: True iff ANY baseline or proposed symlink in `domain` referencing `tree_id` is privileged."""
    for doc in (baseline, proposed):
        dom = (doc.get("domains") or {}).get(domain) or {}
        symlinks = (dom.get("entries") or {}).get("symlink") or {}
        for sym_path, sym_entry in symlinks.items():
            if sym_entry.get("state") == "present":
                target = sym_entry.get("target") or {}
                if target.get("tree") == tree_id:
                    if is_privileged_path(sym_path, owner=sym_entry.get("owner")):
                        return True
    return False


def derive_v11_hunk_class(
    domain: str,
    kind: str,
    entry_id: str,
    old_entry: dict[str, Any] | None,
    new_entry: dict[str, Any] | None,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
) -> str:
    """Derive ceremony class for a single v11 hunk (D4, D6, G-1, H5, L2, M7)."""
    if domain == "device-trust":
        return "privileged"
    if kind in ("file", "symlink"):
        # Fable M7: conflict_policy: "overwrite" elevates to privileged even on ordinary paths
        if (old_entry or {}).get("conflict_policy") == "overwrite" or (new_entry or {}).get("conflict_policy") == "overwrite":
            return "privileged"
        old_owner = (old_entry or {}).get("owner")
        new_owner = (new_entry or {}).get("owner")
        # Astra R2 H2 / Fable R2 M1: ownerless entries (e.g. first-adoption tombstones None -> absent)
        # cannot prove same-owner home scope under H5 -> fail closed to privileged.
        if old_owner is None and new_owner is None:
            return "privileged"
        if old_owner is not None and is_privileged_path(entry_id, owner=old_owner):
            return "privileged"
        if new_owner is not None and is_privileged_path(entry_id, owner=new_owner):
            return "privileged"
        return "ordinary"
    if kind == "link-writer":
        # Astra R2 H2 / Fable R2 M1: `link-writer` has no `owner` field -> fail closed to privileged under H5.
        return "privileged"
    if kind == "artifact-tree":
        return "privileged" if _tree_backs_privileged_path(domain, entry_id, baseline, proposed) else "ordinary"
    return "ordinary"


def is_v11_r1_carved_out(
    domain: str,
    kind: str,
    entry_id: str,
    old_entry: dict[str, Any] | None,
    new_entry: dict[str, Any] | None,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
) -> bool:
    """Return True iff a hunk is on the v11 R1 standing-grant carve-out (per-change owner only).

    Includes:
    - All `device-trust` kinds except `supervisor` (R1/R7)
    - `link-writer` claims intersecting privileged paths (D4)
    - `file`/`symlink` entries targeting validator state/generation dirs (D6)
    - Privileged `file` and `artifact-tree` content hunks (PR #158 operator ruling Fable M5)
    """
    if domain == "device-trust" and kind != "supervisor":
        return True
    if kind == "link-writer" and is_privileged_link_writer_key(entry_id):
        return True
    if kind in ("file", "symlink") and _is_validator_state_path(entry_id):
        return True
    if kind == "file" and derive_v11_hunk_class(domain, kind, entry_id, old_entry, new_entry, baseline, proposed) == "privileged":
        return True
    if kind == "artifact-tree" and _tree_backs_privileged_path(domain, entry_id, baseline, proposed):
        return True
    return False


def derive_v11_coverage_class(old: str, new: str) -> str:
    if "deliberately-unmanaged" in (old, new):
        return "privileged"
    if old == "comprehensive" and new != "comprehensive":
        return "privileged"
    return "ordinary"


def derive_v11_ceremony_class(
    diff: dict[str, Any], baseline: dict[str, Any], proposed: dict[str, Any]
) -> str:
    """Derive overall ceremony class for a validated v11 goal diff."""
    if "version_bump" in diff:
        return "baseline"
    for change in (diff.get("coverage_changes") or {}).values():
        if derive_v11_coverage_class(change["old"], change["new"]) == "privileged":
            return "privileged"
    for dom_name, kinds in (diff.get("hunks") or {}).items():
        for kind, ids in kinds.items():
            for entry_id, hunk in ids.items():
                if (
                    derive_v11_hunk_class(
                        dom_name, kind, entry_id, hunk.get("old"), hunk.get("new"), baseline, proposed
                    )
                    == "privileged"
                ):
                    return "privileged"
    return "ordinary"


def _apply_diff_v11(
    baseline: dict[str, Any], diff: dict[str, Any], label: str, out: list[V11Finding]
) -> dict[str, Any] | None:
    """Full pinned diff application matching live `schema_lint.apply_diff` (PR #158 Astra H1 / Fable H1)."""
    result = copy.deepcopy(baseline)
    base_domains: dict[str, Any] = baseline.get("domains") or {}
    domains: dict[str, Any] = result.setdefault("domains", {})
    cov_changes: dict[str, Any] = diff.get("coverage_changes") or {}
    ok = True

    # 1. Pin every coverage_changes.old to actual baseline coverage; refuse no-op old == new
    for dom_name, change in cov_changes.items():
        actual_old = base_domains[dom_name]["coverage"] if dom_name in base_domains else "undeclared"
        if change["old"] != actual_old:
            out.append(
                V11Finding(
                    "family (apply)",
                    f"{label}: coverage_changes/{dom_name} states old={change['old']!r}, baseline has {actual_old!r}",
                )
            )
            ok = False
        if change["old"] == change["new"]:
            out.append(
                V11Finding(
                    "family (apply)",
                    f"{label}: coverage_changes/{dom_name} is a no-op ({change['old']!r} -> {change['new']!r})",
                )
            )
            ok = False

    # 2. Apply entry hunks with strict old pinning and no-op refusal
    for dom_name, kinds in (diff.get("hunks") or {}).items():
        if dom_name not in domains and dom_name not in cov_changes:
            out.append(
                V11Finding(
                    "family (apply)",
                    f"{label}: hunks/{dom_name} creates undeclared domain without coverage_changes entry",
                )
            )
            ok = False
            continue
        dom = domains.setdefault(dom_name, {})
        entries = dom.setdefault("entries", {})
        for kind, ids in kinds.items():
            bucket = entries.setdefault(kind, {})
            for entry_id, hunk in ids.items():
                where = f"hunks/{dom_name}/{kind}/{entry_id}"
                has_old, has_new = "old" in hunk, "new" in hunk
                if has_old and has_new and hunk["old"] == hunk["new"]:
                    out.append(V11Finding("family (apply)", f"{label}: {where} is a no-op (old == new)"))
                    ok = False
                if has_old:
                    if entry_id not in bucket or bucket[entry_id] != hunk["old"]:
                        out.append(V11Finding("family (apply)", f"{label}: old mismatch at {where}"))
                        ok = False
                elif entry_id in bucket:
                    out.append(V11Finding("family (apply)", f"{label}: add hunk already exists at {where}"))
                    ok = False
                if has_new:
                    bucket[entry_id] = copy.deepcopy(hunk["new"])
                else:
                    bucket.pop(entry_id, None)
            if not bucket:
                entries.pop(kind, None)
        if not entries:
            dom.pop("entries", None)

    # 3. Apply coverage changes, refusing silent drop of surviving entries and empty declared domains
    for dom_name, change in cov_changes.items():
        new_cov = change["new"]
        if new_cov == "undeclared":
            if dom_name in domains and domains[dom_name].get("entries"):
                out.append(
                    V11Finding(
                        "family (apply)",
                        f"{label}: coverage_changes/{dom_name} retreats to undeclared while entries survive",
                    )
                )
                ok = False
            else:
                domains.pop(dom_name, None)
        elif new_cov == "deliberately-unmanaged":
            if dom_name in domains and domains[dom_name].get("entries"):
                out.append(
                    V11Finding(
                        "family (apply)",
                        f"{label}: coverage_changes/{dom_name} enters deliberately-unmanaged while entries survive",
                    )
                )
                ok = False
            domains.setdefault(dom_name, {})["coverage"] = new_cov
        elif dom_name in domains and domains[dom_name].get("entries"):
            domains[dom_name]["coverage"] = new_cov
        else:
            out.append(
                V11Finding(
                    "family (apply)",
                    f"{label}: coverage_changes/{dom_name} declares a domain no hunk populates",
                )
            )
            ok = False

    for dom_name, dom in domains.items():
        if "coverage" not in dom:
            out.append(
                V11Finding(
                    "family (apply)",
                    f"{label}: hunks create domain {dom_name!r} with no matching coverage_changes entry",
                )
            )
            ok = False

    return result if ok else None


def _check_refused_paths_v11(reject_rec: dict[str, Any], diff: dict[str, Any], out: list[V11Finding]) -> None:
    """Every `refused` annotation must name a real hunk, coverage change, or `version_bump` in `diff`."""
    hunks: dict[str, Any] = diff.get("hunks") or {}
    cov_changes: dict[str, Any] = diff.get("coverage_changes") or {}
    for ref_path in reject_rec.get("refused") or []:
        if ref_path == "version_bump" and "version_bump" in diff:
            continue
        parts = ref_path.split("/", 3)
        if parts[0] == "hunks" and len(parts) == 4:
            if parts[3] in ((hunks.get(parts[1]) or {}).get(parts[2]) or {}):
                continue
        elif parts[0] == "coverage_changes" and len(parts) == 2:
            if parts[1] in cov_changes:
                continue
        out.append(
            V11Finding(
                "family (refused)",
                f"approval-record-reject.json: refused path {ref_path!r} does not name a hunk or coverage change in goal-diff.json",
            )
        )


def check_v11_target_cross_file(
    tuf_doc: dict[str, Any],
    jam_doc: dict[str, Any],
    goal_doc: dict[str, Any],
    goal_raw: bytes,
    out: list[V11Finding],
) -> None:
    """Verify full goal-file <-> job-a-manifest <-> tuf-targets consistency (F-5 / G-8 / M2 / M4)."""
    tuf_targets: dict[str, Any] = (tuf_doc.get("signed") or {}).get("targets") or {}
    jam_artifacts: dict[str, Any] = jam_doc.get("artifacts") or {}

    # 1. Self-consistency of content-addressed target names in both documents
    for tpath, entry in tuf_targets.items():
        m = CONTENT_BLOB_RE.match(tpath) or CONTENT_TREE_RE.match(tpath)
        if m:
            want_hex = m.group(1)
            got_hex = (entry.get("hashes") or {}).get("sha256")
            if got_hex != want_hex:
                out.append(
                    V11Finding(
                        "v11 target cross-file (digest-mismatch)",
                        f"tuf-targets.json: target {tpath!r} declares sha256 {got_hex!r} != {want_hex!r}",
                    )
                )
    for tpath, entry in jam_artifacts.items():
        m = CONTENT_BLOB_RE.match(tpath) or CONTENT_TREE_RE.match(tpath)
        if m:
            want_sha = "sha256:" + m.group(1)
            got_sha = entry.get("sha256")
            if got_sha != want_sha:
                out.append(
                    V11Finding(
                        "v11 target cross-file (digest-mismatch)",
                        f"job-a-manifest.json: artifact {tpath!r} declares sha256 {got_sha!r} != {want_sha!r}",
                    )
                )

    # 2. Exact agreement between job-a-manifest.json and tuf-targets.json
    if set(tuf_targets) != set(jam_artifacts):
        out.append(
            V11Finding(
                "v11 target cross-file (manifest-tuf-mismatch)",
                f"target key sets disagree: tuf={sorted(tuf_targets)} vs job-a={sorted(jam_artifacts)}",
            )
        )
    else:
        for tpath in sorted(tuf_targets):
            t_len = tuf_targets[tpath].get("length")
            j_len = jam_artifacts[tpath].get("length")
            t_sha = "sha256:" + str((tuf_targets[tpath].get("hashes") or {}).get("sha256", ""))
            j_sha = jam_artifacts[tpath].get("sha256")
            if t_len != j_len or t_sha != j_sha:
                out.append(
                    V11Finding(
                        "v11 target cross-file (manifest-tuf-mismatch)",
                        f"target {tpath!r} disagrees between tuf-targets ({t_len}, {t_sha}) and job-a ({j_len}, {j_sha})",
                    )
                )

    # 3. Mandatory policy-tree archive must be present with non-zero length (Astra R2 M4 / tools/tuf_release.py:1337)
    policy_entry = tuf_targets.get("targets/policy-tree.tar")
    if not isinstance(policy_entry, dict) or not (
        isinstance(policy_entry.get("length"), int) and policy_entry["length"] >= 1
    ):
        out.append(
            V11Finding(
                "v11 target cross-file (missing-policy-tree)",
                "tuf-targets.json is missing mandatory targets/policy-tree.tar release archive",
            )
        )

    # 4. Proposed goal-file bytes must match a *.goal.json target in TUF targets
    goal_hex = hashlib.sha256(goal_raw).hexdigest()
    goal_len = len(goal_raw)
    goal_matched = any(
        tpath.endswith(".goal.json")
        and entry.get("length") == goal_len
        and (entry.get("hashes") or {}).get("sha256") == goal_hex
        for tpath, entry in tuf_targets.items()
    )
    if not goal_matched:
        out.append(
            V11Finding(
                "v11 target cross-file (missing-target)",
                f"tuf-targets.json has no *.goal.json entry matching goal-file.json ({goal_len} bytes, sha256:{goal_hex})",
            )
        )

    # 5. Every present file blob and artifact-tree in goal-file.json must exist with exact length
    for dom_name, dom in (goal_doc.get("domains") or {}).items():
        if dom_name == "device-trust":
            continue
        entries = dom.get("entries") or {}
        for fpath, fentry in (entries.get("file") or {}).items():
            if fentry.get("state") != "present":
                continue
            blob = fentry["content"]["blob"]
            bhex = blob["sha256"].split(":", 1)[1]
            tkey = f"targets/blobs/sha256-{bhex}"
            if tkey not in tuf_targets:
                out.append(
                    V11Finding(
                        "v11 target cross-file (missing-target)",
                        f"goal-file.json {dom_name}/file/{fpath} requires missing TUF target {tkey!r}",
                    )
                )
            elif tuf_targets[tkey].get("length") != blob["size_bytes"]:
                out.append(
                    V11Finding(
                        "v11 target cross-file (length-mismatch)",
                        f"goal-file.json {dom_name}/file/{fpath} size_bytes={blob['size_bytes']} != TUF length={tuf_targets[tkey].get('length')}",
                    )
                )
        for tid, tentry in (entries.get("artifact-tree") or {}).items():
            thex = tentry["sha256"].split(":", 1)[1]
            tkey = f"targets/trees/sha256-{thex}.tar"
            if tkey not in tuf_targets:
                out.append(
                    V11Finding(
                        "v11 target cross-file (missing-target)",
                        f"goal-file.json {dom_name}/artifact-tree/{tid} requires missing TUF target {tkey!r}",
                    )
                )
            elif tuf_targets[tkey].get("length") != tentry["total_bytes"]:
                out.append(
                    V11Finding(
                        "v11 target cross-file (length-mismatch)",
                        f"goal-file.json {dom_name}/artifact-tree/{tid} total_bytes={tentry['total_bytes']} != TUF length={tuf_targets[tkey].get('length')}",
                    )
                )


def _validate_version_bump(
    base: dict[str, Any], prop: dict[str, Any], diff: dict[str, Any], out: list[V11Finding]
) -> None:
    vb = diff["version_bump"]
    old_v, new_v = vb.get("old"), vb.get("new")
    if old_v != base.get("schema_version") or new_v != prop.get("schema_version"):
        out.append(
            V11Finding(
                "family (version-bump)",
                f"version_bump {old_v}->{new_v} disagrees with actual goal headers {base.get('schema_version')}->{prop.get('schema_version')}",
            )
        )
    if not (isinstance(old_v, int) and isinstance(new_v, int) and new_v > old_v):
        out.append(
            V11Finding(
                "family (version-bump)",
                f"version_bump must be strictly increasing (new > old), got {old_v}->{new_v}",
            )
        )
    base_body = {k: v for k, v in base.items() if k != "schema_version"}
    prop_body = {k: v for k, v in prop.items() if k != "schema_version"}
    if rfc8785.dumps(base_body) != rfc8785.dumps(prop_body):
        out.append(
            V11Finding(
                "family (version-bump)",
                "version_bump diff requires baseline and proposed to be identical outside schema_version",
            )
        )


def check_v11_family(
    loaded: dict[str, Any], raw_bytes: dict[str, bytes], out: list[V11Finding]
) -> None:
    base = loaded["goal-file-baseline.json"]
    prop = loaded["goal-file.json"]
    diff = loaded["goal-diff.json"]
    expected_host = base.get("host")
    for fname in (
        "goal-file.json",
        "goal-diff.json",
        "approval-record.json",
        "approval-record-reject.json",
    ):
        if fname in loaded and loaded[fname].get("host") != expected_host:
            out.append(V11Finding("family (host)", f"{fname}: host disagrees with goal-file-baseline.json"))

    # Assert exact approval event kind & verdict (Astra R2 M3)
    if "approval-record.json" in loaded:
        rec = loaded["approval-record.json"]
        if rec.get("record_kind") != "per-change" or rec.get("verdict") != "accept":
            out.append(
                V11Finding(
                    "family (event-kind)",
                    f"approval-record.json must be per-change accept, got ({rec.get('record_kind')!r}, {rec.get('verdict')!r})",
                    claims=frozenset({"approval-record.json"}),
                )
            )
    if "approval-record-reject.json" in loaded:
        rej = loaded["approval-record-reject.json"]
        if rej.get("record_kind") != "per-change" or rej.get("verdict") != "reject":
            out.append(
                V11Finding(
                    "family (event-kind)",
                    f"approval-record-reject.json must be per-change reject, got ({rej.get('record_kind')!r}, {rej.get('verdict')!r})",
                    claims=frozenset({"approval-record-reject.json"}),
                )
            )

    advisor = ((base.get("domains") or {}).get("device-trust") or {}).get("entries", {}).get("advisor-key", {})
    owner_keys = {k for k, v in advisor.items() if v.get("state") == "present" and v.get("role") == "owner"}
    for fname in ("approval-record.json", "approval-record-reject.json"):
        if fname in loaded:
            signer = loaded[fname].get("signer")
            if signer == expected_host or signer not in owner_keys:
                out.append(V11Finding("family (signer)", f"{fname}: signer {signer!r} must be a baseline owner key"))

    base_sha = "sha256:" + hashlib.sha256(raw_bytes["goal-file-baseline.json"]).hexdigest()
    prop_sha = "sha256:" + hashlib.sha256(raw_bytes["goal-file.json"]).hexdigest()
    if diff.get("baseline_sha256") != base_sha:
        out.append(V11Finding("family (hash)", "goal-diff.json baseline_sha256 mismatch"))
    if diff.get("proposed_sha256") != prop_sha:
        out.append(V11Finding("family (hash)", "goal-diff.json proposed_sha256 mismatch"))

    if "version_bump" in diff:
        _validate_version_bump(base, prop, diff, out)
    else:
        applied = _apply_diff_v11(base, diff, "goal-diff.json", out)
        if applied is not None and rfc8785.dumps(applied) != raw_bytes["goal-file.json"]:
            out.append(V11Finding("family (apply)", "applying goal-diff.json to baseline does not match goal-file.json"))
    if "approval-record-reject.json" in loaded:
        _check_refused_paths_v11(loaded["approval-record-reject.json"], diff, out)

    derived = derive_v11_ceremony_class(diff, base, prop)
    for rec_name in ("approval-record.json", "approval-record-reject.json"):
        rec = loaded[rec_name]
        if rec.get("baseline_sha256") != base_sha or rec.get("proposed_sha256") != prop_sha:
            out.append(V11Finding("family (hash)", f"{rec_name}: hash mismatch against goal files", claims=frozenset({rec_name})))
        if rec.get("ceremony_class") != derived:
            out.append(
                V11Finding(
                    "family (ceremony)",
                    f"{rec_name}: asserted ceremony_class {rec.get('ceremony_class')!r} != derived {derived!r}",
                    claims=frozenset({rec_name}),
                )
            )


def check_v11_standing_family(
    loaded: dict[str, Any], raw_bytes: dict[str, bytes], out: list[V11Finding]
) -> None:
    """Verify standing enrollment/application/revocation against the ordinary-only pair (Astra H3 / Fable H4 / M5)."""
    base = loaded["ordinary-goal-file-baseline.json"]
    prop = loaded["ordinary-goal-file.json"]
    diff = loaded["ordinary-goal-diff.json"]
    enroll = loaded["approval-enrollment.json"]
    app = loaded["approval-application.json"]
    rev = loaded.get("approval-revocation.json")

    # Assert exact standing approval event kinds & states (Astra R2 M3)
    if enroll.get("record_kind") != "standing-enrollment" or enroll.get("grant_state") != "active":
        out.append(
            V11Finding(
                "family (event-kind)",
                f"approval-enrollment.json must be active standing-enrollment, got ({enroll.get('record_kind')!r}, {enroll.get('grant_state')!r})",
                claims=frozenset({"approval-enrollment.json"}),
            )
        )
    if app.get("record_kind") != "standing-application":
        out.append(
            V11Finding(
                "family (event-kind)",
                f"approval-application.json must be standing-application, got {app.get('record_kind')!r}",
                claims=frozenset({"approval-application.json"}),
            )
        )
    if rev is not None and (rev.get("record_kind") != "standing-enrollment" or rev.get("grant_state") != "revoked"):
        out.append(
            V11Finding(
                "family (event-kind)",
                f"approval-revocation.json must be revoked standing-enrollment, got ({rev.get('record_kind')!r}, {rev.get('grant_state')!r})",
                claims=frozenset({"approval-revocation.json"}),
            )
        )

    expected_host = base.get("host")
    for fname, doc in (
        ("ordinary-goal-file.json", prop),
        ("ordinary-goal-diff.json", diff),
        ("approval-enrollment.json", enroll),
        ("approval-application.json", app),
    ):
        if doc.get("host") != expected_host:
            out.append(V11Finding("family (host)", f"{fname}: host disagrees with ordinary-goal-file-baseline.json"))
    if rev is not None and rev.get("host") != expected_host:
        out.append(V11Finding("family (host)", "approval-revocation.json: host disagrees with baseline"))

    advisor = ((base.get("domains") or {}).get("device-trust") or {}).get("entries", {}).get("advisor-key", {})
    owner_keys = {k for k, v in advisor.items() if v.get("state") == "present" and v.get("role") == "owner"}
    covered_keys = {k for k, v in advisor.items() if v.get("state") == "present" and v.get("role") == "covered-signer"}
    if enroll.get("signer") == expected_host or enroll.get("signer") not in owner_keys:
        out.append(V11Finding("family (signer)", "approval-enrollment.json: signer must be a baseline owner key"))
    if rev is not None and (rev.get("signer") == expected_host or rev.get("signer") not in owner_keys):
        out.append(V11Finding("family (signer)", "approval-revocation.json: signer must be a baseline owner key"))
    if app.get("signer") == expected_host or app.get("signer") not in covered_keys:
        out.append(V11Finding("family (signer)", "approval-application.json: signer must be a baseline covered-signer key"))
    if app.get("signer") not in (enroll.get("covered_signers") or []):
        out.append(V11Finding("family (signer)", "approval-application.json: signer not listed in enrollment covered_signers"))

    if (
        app.get("grant_id") != enroll.get("grant_id")
        or app.get("generation") != enroll.get("generation")
        or app.get("enrollment_nonce") != enroll.get("nonce")
    ):
        out.append(V11Finding("family (standing-grant)", "approval-application.json disagrees with enrollment grant_id/generation/nonce"))

    if rev is not None and (
        rev.get("grant_id") != enroll.get("grant_id")
        or not (
            isinstance(rev.get("generation"), int)
            and isinstance(enroll.get("generation"), int)
            and rev["generation"] > enroll["generation"]
        )
    ):
        out.append(
            V11Finding(
                "family (standing-grant)",
                "approval-revocation.json must share enrollment grant_id with strictly higher generation",
            )
        )

    base_sha = "sha256:" + hashlib.sha256(raw_bytes["ordinary-goal-file-baseline.json"]).hexdigest()
    prop_sha = "sha256:" + hashlib.sha256(raw_bytes["ordinary-goal-file.json"]).hexdigest()
    if diff.get("baseline_sha256") != base_sha or diff.get("proposed_sha256") != prop_sha:
        out.append(V11Finding("family (hash)", "ordinary-goal-diff.json hash mismatch"))
    if app.get("baseline_sha256") != base_sha or app.get("proposed_sha256") != prop_sha:
        out.append(V11Finding("family (hash)", "approval-application.json hash mismatch"))

    grant_class = enroll.get("class")
    if app.get("ceremony_class") != grant_class:
        out.append(
            V11Finding(
                "family (ceremony)",
                f"approval-application.json ceremony_class {app.get('ceremony_class')!r} != grant class {grant_class!r}",
                claims=frozenset({"approval-application.json"}),
            )
        )

    if "version_bump" in diff:
        # Astra R2 M5: allow an eligible `baseline` standing grant to cover a valid pure version_bump
        # (matching schema/v11/approval-record.schema.json:87), while refusing non-baseline grants.
        _validate_version_bump(base, prop, diff, out)
        derived = derive_v11_ceremony_class(diff, base, prop)
        if derived != grant_class:
            out.append(
                V11Finding(
                    "family (ceremony)",
                    f"approval-application.json: version_bump derives {derived!r} != grant class {grant_class!r}",
                    claims=frozenset({"approval-application.json"}),
                )
            )
        return

    applied = _apply_diff_v11(base, diff, "ordinary-goal-diff.json", out)
    if applied is not None and rfc8785.dumps(applied) != raw_bytes["ordinary-goal-file.json"]:
        out.append(V11Finding("family (apply)", "applying ordinary-goal-diff.json does not reproduce ordinary-goal-file.json"))

    # Every individual hunk & coverage change must derive grant_class AND not hit R1 carve-out!
    for dom_name, change in (diff.get("coverage_changes") or {}).items():
        c = derive_v11_coverage_class(change["old"], change["new"])
        if c != grant_class:
            out.append(
                V11Finding(
                    "family (ceremony)",
                    f"approval-application.json: coverage_changes/{dom_name} derives {c!r} != {grant_class!r}",
                    claims=frozenset({"approval-application.json"}),
                )
            )
    for dom_name, kinds in (diff.get("hunks") or {}).items():
        for kind, ids in kinds.items():
            for entry_id, hunk in ids.items():
                if is_v11_r1_carved_out(dom_name, kind, entry_id, hunk.get("old"), hunk.get("new"), base, prop):
                    out.append(
                        V11Finding(
                            "family (standing-r1-carveout)",
                            f"approval-application.json: {dom_name}/{kind}/{entry_id} is on the v11 R1 standing-grant carve-out",
                            claims=frozenset({"approval-application.json"}),
                        )
                    )
                hc = derive_v11_hunk_class(dom_name, kind, entry_id, hunk.get("old"), hunk.get("new"), base, prop)
                if hc != grant_class:
                    out.append(
                        V11Finding(
                            "family (ceremony)",
                            f"approval-application.json: {dom_name}/{kind}/{entry_id} derives {hc!r} != grant class {grant_class!r}",
                            claims=frozenset({"approval-application.json"}),
                        )
                    )


def _check_v11_trust_inexpressible(
    baseline: dict[str, Any], schemas: dict[str, dict[str, Any]], registry: Registry, out: list[V11Finding]
) -> None:
    """Measure trust/state kind isolation with REAL, schema-valid entries (Astra M4 / Fable M6)."""
    validator = Draft202012Validator(schemas["goal-file.schema.json"], registry=registry, format_checker=FormatChecker())
    real_trust_entries = baseline["domains"]["device-trust"]["entries"]
    for trust_kind, real_map in real_trust_entries.items():
        probe = copy.deepcopy(baseline)
        probe["domains"]["ade-capsule"]["entries"][trust_kind] = copy.deepcopy(real_map)
        if validator.is_valid(probe):
            out.append(V11Finding("schema meta", f"v11 state_entries admitted valid trust kind {trust_kind!r}"))
    real_state_entries = baseline["domains"]["ade-capsule"]["entries"]
    for state_kind in ("artifact-tree", "file", "symlink", "link-writer"):
        probe = copy.deepcopy(baseline)
        probe["domains"]["device-trust"]["entries"][state_kind] = copy.deepcopy(real_state_entries[state_kind])
        if validator.is_valid(probe):
            out.append(V11Finding("schema meta", f"v11 trust_domain admitted valid state kind {state_kind!r}"))


def _select_example_schema(
    fname: str,
    doc: Any,
    v11_schemas: dict[str, dict[str, Any]],
    v9_schemas: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Unified baseline schema dispatcher for both positive and negative loaders (Astra R2 M5 + R3 L3)."""
    if (
        isinstance(doc, dict)
        and fname in ("goal-file-baseline.json", "ordinary-goal-file-baseline.json")
        and doc.get("schema_version") == 9
    ):
        return v9_schemas["goal-file.schema.json"]
    return v11_schemas[V11_EXAMPLES[fname]]


def _read_v11_broken_readme(out: list[V11Finding]) -> dict[str, tuple[str, tuple[frozenset[str], ...]]]:
    readme = V11_BROKEN_DIR / "README.md"
    if not readme.is_file():
        out.append(V11Finding("pairing", "examples/v11/broken/README.md missing"))
        return {}
    declared: dict[str, tuple[str, tuple[frozenset[str], ...]]] = {}
    row_re = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|")
    for line in readme.read_text(encoding="utf-8").splitlines():
        m = row_re.match(line)
        if not m:
            continue
        case_name, raw_caught = m.group(1), m.group(2).strip()
        # Support one or more semicolon-separated claim-sets inside trailing `(...)`,
        # e.g. `schema (`path:/...`, `required`, `missing:blob`; `path:/...`, `additionalProperties`)`
        claims_m = re.search(r"\((`[^`]+`(?:(?:\s*,\s*|\s*;\s*)`[^`]+`)*)\)\s*$", raw_caught)
        if claims_m:
            groups = claims_m.group(1).split(";")
            claim_sets = tuple(frozenset(re.findall(r"`([^`]+)`", g)) for g in groups)
            rule_head = raw_caught[: claims_m.start()].strip()
        else:
            claim_sets = (frozenset(),)
            rule_head = raw_caught
        declared[case_name] = (rule_head, claim_sets)
    return declared


def _check_broken_case_findings(
    case_findings: list[V11Finding],
    want_rule: str,
    want_claims: frozenset[str] | tuple[frozenset[str], ...],
) -> bool:
    """Strict exact discriminator (Astra R2 M6 + R3 M2 + Fable R4 L1).

    Requires:
    - `case_findings` is non-empty,
    - EVERY finding matches `want_rule` AND at least one declared claim-set in `want_claims`, AND
    - EVERY declared claim-set in `want_claims` is matched by at least one finding.
    """
    if not case_findings:
        return False
    claim_sets = (want_claims,) if isinstance(want_claims, frozenset) else want_claims
    if not all(
        f.rule == want_rule and any(cs.issubset(f.claims) for cs in claim_sets)
        for f in case_findings
    ):
        return False
    return all(any(cs.issubset(f.claims) for f in case_findings) for cs in claim_sets)


def validate_v11_example_set(
    example_dir: Path,
    schemas: dict[str, dict[str, Any]],
    v9_schemas: dict[str, dict[str, Any]],
    registry: Registry,
    out: list[V11Finding],
    *,
    label_prefix: str = "examples/v11",
    run_trust_probe: bool = True,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Load and validate a positive v11 example directory using the unified baseline schema dispatcher."""
    loaded: dict[str, Any] = {}
    raw_bytes: dict[str, bytes] = {}
    on_disk_ex = {p.name for p in example_dir.glob("*.json")}
    if on_disk_ex != set(V11_EXAMPLES):
        out.append(
            V11Finding(
                "pairing",
                f"{label_prefix}/*.json mismatch: got {sorted(on_disk_ex)}, expected {sorted(V11_EXAMPLES)}",
            )
        )
        return loaded, raw_bytes

    for fname, sname in sorted(V11_EXAMPLES.items()):
        raw = (example_dir / fname).read_bytes()
        raw_bytes[fname] = raw
        doc = _parse_no_dupes(raw, f"{label_prefix}/{fname}", out)
        if doc is not None:
            loaded[fname] = doc
            sdoc = _select_example_schema(fname, doc, schemas, v9_schemas)
            _validate_schema(doc, sdoc, sname, registry, f"{label_prefix}/{fname}", out)

    if not out:
        for gf in (
            "goal-file-baseline.json",
            "goal-file.json",
            "ordinary-goal-file-baseline.json",
            "ordinary-goal-file.json",
        ):
            if loaded[gf].get("schema_version") == 11:
                check_v11_goal_cross_file(loaded[gf], f"{label_prefix}/{gf}", out)
        check_v11_family(loaded, raw_bytes, out)
        check_v11_standing_family(loaded, raw_bytes, out)
        check_v11_target_cross_file(
            loaded["tuf-targets.json"],
            loaded["job-a-manifest.json"],
            loaded["goal-file.json"],
            raw_bytes["goal-file.json"],
            out,
        )
        if run_trust_probe and loaded["goal-file-baseline.json"].get("schema_version") == 11:
            _check_v11_trust_inexpressible(loaded["goal-file-baseline.json"], schemas, registry, out)

    return loaded, raw_bytes


def run_v11_lint(*, live_dollar_guard: Any | None = None) -> tuple[list[V11Finding], int, int]:
    """Run full staged Schema v11 lint. Returns (findings, schema_count, negative_count)."""
    out: list[V11Finding] = []
    if not V11_SCHEMA_DIR.is_dir():
        out.append(V11Finding("pairing", "schema/v11/ directory missing"))
        return out, 0, 0

    schemas, v9_schemas, registry = load_v11_schemas()
    _check_v11_schema_meta(
        schemas,
        out,
        live_dollar_guard=live_dollar_guard,
        common_schema=v9_schemas.get("common.schema.json"),
    )

    loaded, raw_bytes = validate_v11_example_set(V11_EXAMPLE_DIR, schemas, v9_schemas, registry, out)
    if not loaded:
        return out, len(schemas), 0

    declared = _read_v11_broken_readme(out)
    on_disk_cases = {p.name for p in V11_BROKEN_DIR.iterdir() if p.is_dir()} if V11_BROKEN_DIR.is_dir() else set()
    if on_disk_cases != set(declared):
        out.append(
            V11Finding(
                "pairing",
                f"examples/v11/broken mismatch vs README: on_disk={sorted(on_disk_cases)}, declared={sorted(declared)}",
            )
        )
    if len(on_disk_cases) != EXPECTED_V11_BROKEN:
        out.append(
            V11Finding(
                "pairing",
                f"examples/v11/broken count {len(on_disk_cases)} != EXPECTED_V11_BROKEN {EXPECTED_V11_BROKEN}",
            )
        )

    caught = 0
    if not out:
        for case_name in sorted(on_disk_cases):
            want_rule, want_claims = declared[case_name]
            cdir = V11_BROKEN_DIR / case_name
            case_loaded = copy.deepcopy(loaded)
            case_raw = dict(raw_bytes)
            case_findings: list[V11Finding] = []
            overlaid = sorted(p.name for p in cdir.glob("*.json"))
            overlaid_set = set(overlaid)
            for fname in overlaid:
                if fname not in V11_EXAMPLES:
                    case_findings.append(V11Finding("pairing", f"{case_name}/{fname}: unknown example file"))
                    continue
                raw = (cdir / fname).read_bytes()
                case_raw[fname] = raw
                doc = _parse_no_dupes(raw, f"{case_name}/{fname}", case_findings)
                if doc is not None:
                    case_loaded[fname] = doc
                    sname = V11_EXAMPLES[fname]
                    sdoc = _select_example_schema(fname, doc, schemas, v9_schemas)
                    _validate_schema(doc, sdoc, sname, registry, f"{case_name}/{fname}", case_findings)

            if not case_findings:
                for gf in (
                    "goal-file.json",
                    "goal-file-baseline.json",
                    "ordinary-goal-file.json",
                    "ordinary-goal-file-baseline.json",
                ):
                    if gf in overlaid_set and case_loaded[gf].get("schema_version") == 11:
                        check_v11_goal_cross_file(case_loaded[gf], f"{case_name}/{gf}", case_findings)
                if overlaid_set & V11_FAMILY_FILES and (
                    V11_FAMILY_FILES.issubset(overlaid_set) or "goal-diff.json" in overlaid_set
                ):
                    check_v11_family(case_loaded, case_raw, case_findings)
                if overlaid_set & V11_ORDINARY_FAMILY_FILES and (
                    overlaid_set
                    & {
                        "approval-application.json",
                        "ordinary-goal-diff.json",
                        "approval-enrollment.json",
                        "approval-revocation.json",
                    }
                ):
                    check_v11_standing_family(case_loaded, case_raw, case_findings)
                if overlaid_set & {"tuf-targets.json", "job-a-manifest.json"}:
                    check_v11_target_cross_file(
                        case_loaded["tuf-targets.json"],
                        case_loaded["job-a-manifest.json"],
                        case_loaded["goal-file.json"],
                        case_raw["goal-file.json"],
                        case_findings,
                    )

            if not _check_broken_case_findings(case_findings, want_rule, want_claims):
                got = [(f.rule, sorted(f.claims), f.message) for f in case_findings]
                expected_sets = [sorted(cs) for cs in want_claims]
                out.append(
                    V11Finding(
                        "lint discriminator",
                        f"examples/v11/broken/{case_name}: expected ONLY ({want_rule!r}, {expected_sets!r}), got {got!r}",
                    )
                )
            else:
                caught += 1

    return out, len(schemas), caught


def main() -> int:
    v11_findings, n_schemas, n_broken = run_v11_lint()
    if v11_findings:
        for f in v11_findings:
            print(f"[{f.rule}] {f.message}", file=sys.stderr)
        print(f"schema-v11-lint: {len(v11_findings)} finding(s)")
        return 1
    print(f"schema-v11-lint: OK ({n_schemas} v11 schemas, {n_broken} v11 negative fixtures)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
