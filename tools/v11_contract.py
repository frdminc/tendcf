#!/usr/bin/env python3
"""Pure-stdlib shared Schema v11 contract primitives (frdminc/tendcf#156).

Single source of truth imported by `tools/approval_enforce.py`,
`tools/projector.py`, and `tools/schema_v11_lint.py`. Runs under
`python3 -I -S -W error` with zero third-party packages.

Implements:
  - Frozen Unicode 14.0.0 safe-assigned repertoire (`UNICODE_14_SAFE_RANGES`,
    706 sorted ranges) checked prior to NFC so every accepted string has
    identical NFC and `.casefold()` identity across Python 3.11+ and
    non-Python validators.
  - Canonical Darwin comparison key (`darwin_norm_key`) and unresolved macOS
    alias detection (`/System/Volumes/Data`, `/Volumes`, `/.vol`).
  - Validator-held privileged path floor (D6 + H5 + L2 + OS `pwd.getpwnam`
    support, never `$HOME`), G-1 `artifact-tree` privilege propagation,
    M7 `conflict_policy: "overwrite"` elevation, ownerless entry fail-closed
    derivation, and full v11 R1 standing-grant carve-out (including operator
    2026-12-02 `/steps` ruling adding all privileged `symlink` hunks).
  - Strict cross-directory `link-writer` disjointness and pure-stdlib v11
    goal-file structural & cross-entry validation (`validate_v11_goal_structure`).
"""

from __future__ import annotations

from bisect import bisect_right
import dataclasses
import hashlib
import json
import pwd
import re
import sys
import unicodedata
from typing import Any, Callable, Collection, Mapping, Sequence

_UCD_VERSION_PARTS = tuple(int(p) for p in unicodedata.unidata_version.split(".")[:2])
if _UCD_VERSION_PARTS < (14, 0):
    raise RuntimeError(
        f"Schema v11 requires Python Unicode database >= 14.0.0 (got {unicodedata.unidata_version!r})"
    )

MAX_SAFE_INT = 2**53 - 1
MAX_FILE_BLOB_BYTES = 16 * 1024 * 1024  # 16 MiB (D3 / O-3)
MAX_TREE_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_TREE_FILE_COUNT = 65536

V9_STATE_KINDS = frozenset({"service", "interlock", "unit-writer", "unit-package"})
V11_USER_KINDS = frozenset({"artifact-tree", "file", "symlink", "link-writer"})
V11_STATE_KINDS = V9_STATE_KINDS | V11_USER_KINDS
V11_REQUIRED_TRUST_KINDS = frozenset({"policy-tree", "trust-policy", "agent", "supervisor"})
V11_TRUST_KINDS = V11_REQUIRED_TRUST_KINDS | frozenset({"advisor-key"})
V11_SUPERVISORS = frozenset({"launchd", "systemd", "runit", "nixos"})
V11_TRUST_TIERS = frozenset({"operator", "managed", "consented"})
V11_ADVISOR_ROLES = frozenset({"owner", "covered-signer"})
V11_CONFLICT_POLICIES = frozenset({"refuse", "backup", "overwrite"})
V11_LINK_WRITERS = frozenset({"paseo", "homebrew", "mise", "apple", "third-party"})
V11_UNIT_WRITERS = frozenset(
    {"cfengine", "mise", "nix-darwin", "tendcf-install", "homebrew", "apple", "third-party"}
)
V11_LAUNCHD_DOMAINS = frozenset({"system", "user-gui", "user-background"})
V11_SYSTEMD_RESTARTS = frozenset({"no", "on-failure", "always"})
FORBIDDEN_HOME_USER_NAMES_FOLDED = frozenset(
    {"root", "shared", "guest", "deleted users", "nobody", "daemon"}
)

IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
RELEASE_STAMP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
UNIX_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]*\Z")
KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
EMBEDDED_TRUST_LITERAL_RE = re.compile(r"(?:ed25519|sha256):[0-9a-f]{64}", re.IGNORECASE)
FILE_MODE_RE = re.compile(r"^0[0-7]{3}\Z")
SERVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}\Z")
SERVICE_ARG_FORBIDDEN_RE = re.compile(r"[\u0000-\u001f\u007f\ufffe\uffff]")
SYSTEMD_CMD0_RE = re.compile(r'^/[^"\\$%\u0000-\u001f\u007f\ufffe\uffff]*[^/"\\$%\u0000-\u001f\u007f\ufffe\uffff]\Z')
SYSTEMD_ARG_RE = re.compile(r'^[^"\\$%\u0000-\u001f\u007f\ufffe\uffff]+\Z')
SYSTEMD_WORKDIR_RE = re.compile(r"^(?:/|(?:/[A-Za-z0-9._+@:-]+)+)\Z")
SYSTEMD_TARGET_RE = re.compile(r"^[a-z][a-z0-9-]*\.target\Z")
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*\Z")
INTERLOCK_CMD0_RE = re.compile(r"^/[A-Za-z0-9._+@:=,/-]+\Z")
INTERLOCK_ARG_RE = re.compile(r"^[A-Za-z0-9._+@:=,/-]+\Z")
DEFINES_CLASS_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")
UNIT_WRITER_ID_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9._-]*@?\.(?:service|socket|timer|path)|[A-Za-z0-9._-]+[.-]\*)"
    r"|[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+)\Z"
)
LAUNCHD_UNIT_WRITER_ID_RE = re.compile(
    r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+(?:\.\*)?\Z"
)
SYSTEMD_UNIT_WRITER_ID_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*@?\.(?:service|socket|timer|path)|[A-Za-z0-9._-]+[.-]\*)\Z"
)
RUNIT_UNIT_WRITER_ID_RE = re.compile(
    r"^[a-z][a-z0-9]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+\.\*\Z"
)
UNIT_PACKAGE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+\Z")
ABS_PATH_INCLUDING_ROOT_RE = re.compile(
    r"^(?:/|(?!.*/\.\.?(?:/|\Z))(?:/[^/\u0000-\u001f\u007f\ufffe\uffff]+)+)\Z"
)
NON_ROOT_ABS_PATH_RE = re.compile(
    r"^(?!.*/\.\.?(?:/|\Z))(?:/[^/\u0000-\u001f\u007f\ufffe\uffff]+)+\Z"
)
REL_PATH_RE = re.compile(
    r"^(?!.*(?:^|/)\.\.?(?:/|\Z))[^/\u0000-\u001f\u007f\ufffe\uffff]+(?:/[^/\u0000-\u001f\u007f\ufffe\uffff]+)*\Z"
)
LINK_WRITER_KEY_RE = re.compile(
    r"^(?!.*/\.\.?(?:/|\*|\Z))(?:/[^/*\u0000-\u001f\u007f\ufffe\uffff]+)+(?:\*)?\Z"
)
CONTENT_BLOB_RE = re.compile(r"^targets/blobs/sha256-([0-9a-f]{64})\Z")
CONTENT_TREE_RE = re.compile(r"^targets/trees/sha256-([0-9a-f]{64})\.tar\Z")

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

VALIDATOR_STATE_RELPATHS_FOLDED: tuple[str, ...] = (
    ".local/state/tendcf",
    ".local/state/fiefd",
)

SYSTEM_VALIDATOR_STATE_PATHS_FOLDED: tuple[str, ...] = (
    "/opt/tendcf",
    "/private/etc/tendcf",
)

HOME_ROOT_ANCESTORS_FOLDED: frozenset[str] = frozenset(
    {
        "/users",
        "/home",
        "/system",
        "/system/volumes",
        "/system/volumes/data",
    }
)

DARWIN_DATA_VOLUME_PREFIX = "/system/volumes/data"

DARWIN_UNRESOLVED_ALIAS_PREFIXES: tuple[str, ...] = (
    "/system/volumes/data",
    "/volumes",
    "/.vol",
)

HOME_USER_RE = re.compile(r"^/(?:users|home)/([^/]+)(?:/(.*))?\Z")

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


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def find_unsafe_path_char(text: str) -> str | None:
    """Return the first codepoint outside the pinned Unicode 14.0.0 safe-assigned repertoire, else None."""
    for ch in text:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            continue
        idx = bisect_right(_UNICODE_14_SAFE_STARTS, cp) - 1
        if idx < 0 or cp > UNICODE_14_SAFE_RANGES[idx][1]:
            return f"U+{cp:04X} (outside Unicode 14.0 safe repertoire)"
    return None


def check_v11_repertoire_and_nfc(node: Any, path: str = "$") -> tuple[str, str] | None:
    """Walk JSON value checking pinned Unicode 14.0.0 repertoire BEFORE NFC. Returns `(code, msg)` or None."""
    stack: list[tuple[Any, str]] = [(node, path)]
    while stack:
        cur, where = stack.pop()
        if isinstance(cur, str):
            bad = find_unsafe_path_char(cur)
            if bad is not None:
                return ("unsafe_unicode_repertoire", f"{where} contains {bad}")
            if unicodedata.normalize("NFC", cur) != cur:
                return ("non_nfc_string", f"{where} is not NFC-normalized")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str):
                    bad_k = find_unsafe_path_char(k)
                    if bad_k is not None:
                        return ("unsafe_unicode_repertoire", f"key {k!r} at {where} contains {bad_k}")
                    if unicodedata.normalize("NFC", k) != k:
                        return ("non_nfc_string", f"key {k!r} at {where} is not NFC-normalized")
                stack.append((v, f"{where}/{k}"))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                stack.append((item, f"{where}[{idx}]"))
    return None


def _canonical_casefold(text: str) -> str:
    """Full Unicode canonical caseless closure: toNFC(toCasefold(toNFD(text))).

    Closes APFS equivalence pairs like U+0390 vs U+03AA+U+0301 where plain
    `NFC(text).casefold()` leaves decomposed/reordered codepoints distinct
    (PR #159 Fable M3). Idempotent across all 1,112,064 Unicode scalar values.
    """
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def is_darwin_unresolved_alias(path: str) -> bool:
    """True iff `path` uses an unresolved macOS firmlink, volume, or volfs prefix (`/System/Volumes/Data`, `/Volumes`, `/.vol`)."""
    norm = _canonical_casefold(path)
    for pref in DARWIN_UNRESOLVED_ALIAS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def darwin_norm_key(path: str) -> str:
    """Canonical Darwin comparison key (canonical casefold + strip /System/Volumes/Data + /etc,/var,/tmp -> /private/...)."""
    norm = _canonical_casefold(path)
    if norm.startswith(DARWIN_DATA_VOLUME_PREFIX + "/"):
        norm = norm[len(DARWIN_DATA_VOLUME_PREFIX) :]
    for alias in ("/etc", "/var", "/tmp"):
        if norm == alias or norm.startswith(alias + "/"):
            return "/private" + norm
    return norm


def proper_ancestors(norm_path: str) -> list[str]:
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


def _is_safe_user_home_dir(pw_dir: Any) -> str | None:
    """Return canonical `darwin_norm_key(pw_dir)` iff `pw_dir` is an exact non-system, non-shared user home root (`/Users/<user>` or `/home/<user>`).

    Note for custom `pw_dir_resolver` callers: any injected resolver MUST also
    apply `default_os_pw_dir_resolver`'s cross-account overlap refusal (returning
    `None` for any user whose home directory shares, contains, or sits inside
    another account's home directory).
    """
    if not isinstance(pw_dir, str) or not NON_ROOT_ABS_PATH_RE.match(pw_dir) or is_darwin_unresolved_alias(pw_dir):
        return None
    norm_pw = darwin_norm_key(pw_dir)
    if norm_pw in HOME_ROOT_ANCESTORS_FOLDED:
        return None
    # PR #159 Fable N2: require exact two-segment `/users/<seg>` or `/home/<seg>` (reject nested homes
    # like `/Users/victim/nest` for BOTH OS and injected resolvers so nested homes always fail closed).
    parts = norm_pw.strip("/").split("/")
    if len(parts) != 2 or parts[0] not in ("users", "home"):
        return None
    home_top = parts[1]
    if not home_top or home_top in FORBIDDEN_HOME_USER_NAMES_FOLDED or home_top.startswith("_"):
        return None
    return norm_pw


def _min_human_uid() -> int:
    return 501 if sys.platform == "darwin" else 1000


def default_os_pw_dir_resolver(owner: str) -> str | None:
    """Resolve real non-system `owner` home dir from OS passwd DB (NEVER `$HOME`); fail closed on system/shared/overlapping homes."""
    if not isinstance(owner, str) or not is_valid_unix_name(owner):
        return None
    owner_cf = _canonical_casefold(owner)
    if owner_cf in FORBIDDEN_HOME_USER_NAMES_FOLDED or owner.startswith("_"):
        return None
    try:
        pw = pwd.getpwnam(owner)
    except KeyError:
        return None
    if pw.pw_uid == 0 or pw.pw_uid < _min_human_uid():
        return None
    norm_pw = _is_safe_user_home_dir(pw.pw_dir)
    if norm_pw is None:
        return None
    # On Darwin (where v11 is launchd-only), require exact `/Users/<owner>` unless isolated uniquely.
    # Also reject if ANY other passwd entry shares, contains, or sits inside `norm_pw` (PR #159 Fable H2).
    if sys.platform == "darwin" and norm_pw != f"/users/{owner_cf}":
        return None
    try:
        all_entries = pwd.getpwall()
    except OSError:
        return None
    for other in all_entries:
        if other.pw_name == pw.pw_name:
            continue
        other_dir = other.pw_dir
        if not isinstance(other_dir, str) or not other_dir.startswith("/") or other_dir == "/":
            continue
        norm_other = darwin_norm_key(other_dir.rstrip("/"))
        if (
            norm_other == norm_pw
            or norm_other.startswith(norm_pw + "/")
            or norm_pw.startswith(norm_other + "/")
        ):
            return None
    return pw.pw_dir


def _normalize_extra_state_dirs(extra_state_dirs: Collection[str]) -> tuple[str, ...]:
    out: list[str] = []
    for sd in extra_state_dirs:
        if isinstance(sd, str) and sd.startswith("/") and sd != "/":
            out.append(darwin_norm_key(sd.rstrip("/")))
    return tuple(out)


def is_validator_state_path(
    path: str,
    *,
    owner: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """True iff `path` equals, sits inside, is a proper ancestor of any system/home validator state dir, or is an unresolved Darwin alias."""
    if is_darwin_unresolved_alias(path):
        return True
    norm = darwin_norm_key(path)
    if norm in HOME_ROOT_ANCESTORS_FOLDED:
        return True
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_normalize_extra_state_dirs(extra_state_dirs)):
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True
    if pw_dir_resolver is not None and owner is not None:
        pw_dir = pw_dir_resolver(owner)
        norm_pw = _is_safe_user_home_dir(pw_dir)
        if norm_pw is not None:
            for srel in VALIDATOR_STATE_RELPATHS_FOLDED:
                full_s = f"{norm_pw}/{srel}"
                if norm == full_s or norm.startswith(full_s + "/") or full_s.startswith(norm + "/"):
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


def _rel_hits_home_floor(rel: str) -> bool:
    if not rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if rel == hrel or rel.startswith(hrel + "/") or hrel.startswith(rel + "/"):
            return True
    return False


def _is_path_on_privileged_surface(
    path: str,
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """True iff `path` lies outside any real non-root user home OR hits/ancestors the home privileged floor or extra state dirs."""
    if is_darwin_unresolved_alias(path):
        return True
    norm = darwin_norm_key(path)
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_normalize_extra_state_dirs(extra_state_dirs)):
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True
    m = HOME_USER_RE.match(norm)
    if not m:
        return True
    path_user, home_rel = m.group(1), m.group(2) or ""
    if path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user.startswith("_") or not home_rel:
        return True
    if pw_dir_resolver is not None:
        pw_dir = pw_dir_resolver(path_user)
        norm_pw = _is_safe_user_home_dir(pw_dir)
        if norm_pw is None:
            return True
        if norm == norm_pw or not norm.startswith(norm_pw + "/"):
            return True
        pw_rel = norm[len(norm_pw) + 1 :]
        if _rel_hits_home_floor(pw_rel):
            return True
    return _rel_hits_home_floor(home_rel)


def is_privileged_path(
    path: str,
    *,
    owner: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """v11 privileged-path check (D6 + H5 + L2 + Darwin APFS folding + optional OS `pw_dir` resolver)."""
    if owner is None or not isinstance(owner, str) or not is_valid_unix_name(owner):
        return True
    owner_cf = _canonical_casefold(owner)
    if owner_cf in FORBIDDEN_HOME_USER_NAMES_FOLDED or owner.startswith("_"):
        return True
    if is_darwin_unresolved_alias(path):
        return True
    norm = darwin_norm_key(path)
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_normalize_extra_state_dirs(extra_state_dirs)):
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return True

    if pw_dir_resolver is not None:
        pw_dir = pw_dir_resolver(owner)
        norm_pw = _is_safe_user_home_dir(pw_dir)
        if norm_pw is None:
            return True
        if norm == norm_pw or not norm.startswith(norm_pw + "/"):
            return True
        rel = norm[len(norm_pw) + 1 :]
        if _rel_hits_home_floor(rel):
            return True
        m_home = HOME_USER_RE.match(norm)
        if m_home and _rel_hits_home_floor(m_home.group(2) or ""):
            return True
        return False

    m = HOME_USER_RE.match(norm)
    if not m:
        return True
    path_user, rel = m.group(1), m.group(2) or ""
    if path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user != owner_cf:
        return True
    return _rel_hits_home_floor(rel)


def _parent_prefix_hits_relpaths(parent_rel: str, prefix_no_star: str, relpaths: Collection[str]) -> bool:
    if parent_rel and _is_at_or_under_rel(parent_rel, relpaths):
        return True
    for hrel in relpaths:
        parts = hrel.split("/")
        cur_rel = ""
        for part in parts:
            if cur_rel == parent_rel and part.startswith(prefix_no_star):
                return True
            cur_rel = f"{cur_rel}/{part}" if cur_rel else part
    return False


def _parent_prefix_hits_home_floor(parent_rel: str, prefix_no_star: str) -> bool:
    return _parent_prefix_hits_relpaths(parent_rel, prefix_no_star, HOME_PRIVILEGED_RELPATHS_FOLDED)


def is_validator_state_link_writer_key(
    lw_key: str,
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """Return True iff a `link-writer` key (exact or prefix) can intersect any validator state dir."""
    if is_darwin_unresolved_alias(lw_key):
        return True
    if not lw_key.endswith("*"):
        return is_validator_state_path(
            lw_key, owner=None, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
        )
    norm_key = darwin_norm_key(lw_key)
    parent, _, base_prefix = norm_key.rpartition("/")
    prefix_no_star = base_prefix[:-1]
    if not parent or parent in HOME_ROOT_ANCESTORS_FOLDED:
        return True
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_normalize_extra_state_dirs(extra_state_dirs)):
        if parent == sp or parent.startswith(sp + "/"):
            return True
        for anc in (*proper_ancestors(sp), sp):
            ap, _, ab = anc.rpartition("/")
            if ap == parent and ab.startswith(prefix_no_star):
                return True
    m = HOME_USER_RE.match(parent)
    if not m:
        return False
    path_user, home_parent_rel = m.group(1), m.group(2) or ""
    if pw_dir_resolver is not None:
        pw_dir = pw_dir_resolver(path_user)
        norm_pw = _is_safe_user_home_dir(pw_dir)
        if norm_pw is not None and (parent == norm_pw or parent.startswith(norm_pw + "/")):
            pw_parent_rel = "" if parent == norm_pw else parent[len(norm_pw) + 1 :]
            if _parent_prefix_hits_relpaths(pw_parent_rel, prefix_no_star, VALIDATOR_STATE_RELPATHS_FOLDED):
                return True
    return _parent_prefix_hits_relpaths(home_parent_rel, prefix_no_star, VALIDATOR_STATE_RELPATHS_FOLDED)


def is_privileged_link_writer_key(
    lw_key: str,
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """Return True iff a `link-writer` key (exact or prefix) can intersect any privileged surface (D4 R1 carve-out)."""
    if is_darwin_unresolved_alias(lw_key):
        return True
    if not lw_key.endswith("*"):
        return _is_path_on_privileged_surface(
            lw_key, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
        )
    norm_key = darwin_norm_key(lw_key)
    parent, _, base_prefix = norm_key.rpartition("/")
    prefix_no_star = base_prefix[:-1]
    if not parent:
        return True
    for sp in (*SYSTEM_VALIDATOR_STATE_PATHS_FOLDED, *_normalize_extra_state_dirs(extra_state_dirs)):
        if parent == sp or parent.startswith(sp + "/"):
            return True
        for anc in (*proper_ancestors(sp), sp):
            ap, _, ab = anc.rpartition("/")
            if ap == parent and ab.startswith(prefix_no_star):
                return True
    m = HOME_USER_RE.match(parent)
    if not m:
        return True
    path_user, home_parent_rel = m.group(1), m.group(2) or ""
    if path_user in FORBIDDEN_HOME_USER_NAMES_FOLDED or path_user.startswith("_"):
        return True
    if pw_dir_resolver is not None:
        pw_dir = pw_dir_resolver(path_user)
        norm_pw = _is_safe_user_home_dir(pw_dir)
        if norm_pw is None:
            return True
        if parent != norm_pw and not parent.startswith(norm_pw + "/"):
            return True
        pw_parent_rel = "" if parent == norm_pw else parent[len(norm_pw) + 1 :]
        if _parent_prefix_hits_home_floor(pw_parent_rel, prefix_no_star):
            return True
    return _parent_prefix_hits_home_floor(home_parent_rel, prefix_no_star)


def link_writer_matches_path(lw_key: str, path: str) -> bool:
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


def link_writers_overlap_same_dir(k1: str, k2: str) -> bool:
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


def link_writer_intersects_ancestor(lw_key: str, target_path_or_lw: str) -> bool:
    """Return True iff `lw_key` matches any proper ancestor of `target_path_or_lw`.

    The ancestors are the directory prefixes above the target's final component, and the
    final component never affects them, so no trailing `*` is stripped: for a managed
    `file`/`symlink` it is a literal filename character, and for a link-writer glob
    `dir/p*` (or `dir/*`) the matched children all sit under `dir`. Stripping it and then
    re-splitting on `/` would drop the immediate parent of a `dir/*` leaf (#189).
    """
    for anc in proper_ancestors(darwin_norm_key(target_path_or_lw)):
        if link_writer_matches_path(lw_key, anc):
            return True
    return False


def link_writers_conflict(k1: str, k2: str) -> bool:
    """Return True iff two link-writer keys overlap in same dir OR cross-directory ancestor/descendant."""
    return (
        link_writers_overlap_same_dir(k1, k2)
        or link_writer_intersects_ancestor(k1, k2)
        or link_writer_intersects_ancestor(k2, k1)
    )


def link_writer_conflicts_with_managed_path(lw_key: str, managed_path: str) -> bool:
    """Strict cross-directory disjointness between a `link-writer` and a managed `file`/`symlink`."""
    if link_writer_matches_path(lw_key, managed_path):
        return True
    if link_writer_intersects_ancestor(lw_key, managed_path):
        return True
    n_m = darwin_norm_key(managed_path)
    # A managed path equal to a proper ancestor of the link-writer key (its glob children all
    # sit under the key's parent directories): same no-strip rule as the helper above.
    return n_m in proper_ancestors(darwin_norm_key(lw_key))


def tree_backs_validator_state_path(
    domain: str,
    tree_id: str,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """True iff ANY baseline or proposed present symlink in `domain` referencing `tree_id` targets validator state."""
    for doc in (baseline, proposed):
        dom = (doc.get("domains") or {}).get(domain) or {}
        symlinks = (dom.get("entries") or {}).get("symlink") or {}
        for sym_path, sym_entry in symlinks.items():
            if isinstance(sym_entry, dict) and sym_entry.get("state") == "present":
                target = sym_entry.get("target") or {}
                if isinstance(target, dict) and target.get("tree") == tree_id:
                    own = sym_entry.get("owner") if isinstance(sym_entry.get("owner"), str) else None
                    if is_validator_state_path(
                        sym_path,
                        owner=own,
                        pw_dir_resolver=pw_dir_resolver,
                        extra_state_dirs=extra_state_dirs,
                    ) or (
                        own is not None
                        and is_validator_state_path(
                            sym_path,
                            owner=None,
                            pw_dir_resolver=pw_dir_resolver,
                            extra_state_dirs=extra_state_dirs,
                        )
                    ):
                        return True
    return False


def tree_backs_privileged_path(
    domain: str,
    tree_id: str,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """Consult G-1: True iff ANY baseline or proposed symlink in `domain` referencing `tree_id` is privileged."""
    for doc in (baseline, proposed):
        dom = (doc.get("domains") or {}).get(domain) or {}
        symlinks = (dom.get("entries") or {}).get("symlink") or {}
        for sym_path, sym_entry in symlinks.items():
            if isinstance(sym_entry, dict) and sym_entry.get("state") == "present":
                target = sym_entry.get("target") or {}
                if isinstance(target, dict) and target.get("tree") == tree_id:
                    if is_privileged_path(
                        sym_path,
                        owner=sym_entry.get("owner"),
                        pw_dir_resolver=pw_dir_resolver,
                        extra_state_dirs=extra_state_dirs,
                    ):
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
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> str:
    """Derive ceremony class for a single v11 hunk (D4, D6, G-1, H5, L2, M7, ownerless fail-closed)."""
    if domain == "device-trust":
        return "privileged"
    if kind in ("file", "symlink"):
        if (old_entry or {}).get("conflict_policy") == "overwrite" or (new_entry or {}).get(
            "conflict_policy"
        ) == "overwrite":
            return "privileged"
        old_owner = (old_entry or {}).get("owner")
        new_owner = (new_entry or {}).get("owner")
        if old_owner is None and new_owner is None:
            return "privileged"
        if old_owner is not None and is_privileged_path(
            entry_id, owner=old_owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
        ):
            return "privileged"
        if new_owner is not None and is_privileged_path(
            entry_id, owner=new_owner, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
        ):
            return "privileged"
        return "ordinary"
    if kind == "link-writer":
        return "privileged"
    if kind == "artifact-tree":
        return (
            "privileged"
            if tree_backs_privileged_path(
                domain,
                entry_id,
                baseline,
                proposed,
                pw_dir_resolver=pw_dir_resolver,
                extra_state_dirs=extra_state_dirs,
            )
            else "ordinary"
        )
    return "ordinary"


def is_v11_r1_carved_out(
    domain: str,
    kind: str,
    entry_id: str,
    old_entry: dict[str, Any] | None,
    new_entry: dict[str, Any] | None,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
    *,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> bool:
    """Return True iff a hunk is on the v11 R1 standing-grant carve-out (per-change owner only).

    Includes:
    - All `device-trust` kinds except `supervisor` (R1/R7)
    - `link-writer` claims intersecting privileged surfaces (D4)
    - `file`/`symlink` entries targeting validator state/generation dirs or their proper ancestors (D6)
    - Privileged `file`, `symlink`, and `artifact-tree` hunks (operator rulings 2026-12-01 M5 & 2026-12-02 `/steps`)
    """
    if domain == "device-trust" and kind != "supervisor":
        return True
    if kind == "link-writer" and is_privileged_link_writer_key(
        entry_id, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
    ):
        return True
    if kind in ("file", "symlink"):
        old_owner = (old_entry or {}).get("owner")
        new_owner = (new_entry or {}).get("owner")
        for own in (old_owner, new_owner, None):
            if is_validator_state_path(
                entry_id,
                owner=own,
                pw_dir_resolver=pw_dir_resolver,
                extra_state_dirs=extra_state_dirs,
            ):
                return True
        if (
            derive_v11_hunk_class(
                domain,
                kind,
                entry_id,
                old_entry,
                new_entry,
                baseline,
                proposed,
                pw_dir_resolver=pw_dir_resolver,
                extra_state_dirs=extra_state_dirs,
            )
            == "privileged"
        ):
            return True
    if kind == "artifact-tree" and tree_backs_privileged_path(
        domain,
        entry_id,
        baseline,
        proposed,
        pw_dir_resolver=pw_dir_resolver,
        extra_state_dirs=extra_state_dirs,
    ):
        return True
    return False


def is_valid_non_root_abs_path(val: Any) -> bool:
    return (
        isinstance(val, str)
        and 1 <= len(val) <= 1024
        and NON_ROOT_ABS_PATH_RE.match(val) is not None
        and find_unsafe_path_char(val) is None
    )


def is_valid_rel_path(val: Any) -> bool:
    return (
        isinstance(val, str)
        and 1 <= len(val) <= 1024
        and REL_PATH_RE.match(val) is not None
        and find_unsafe_path_char(val) is None
    )


def is_valid_link_writer_key(val: Any) -> bool:
    return (
        isinstance(val, str)
        and 1 <= len(val) <= 1024
        and LINK_WRITER_KEY_RE.match(val) is not None
        and find_unsafe_path_char(val) is None
    )


def is_valid_unix_name(val: Any) -> bool:
    return isinstance(val, str) and 1 <= len(val) <= 32 and UNIX_NAME_RE.match(val) is not None


def is_valid_identifier(val: Any) -> bool:
    return isinstance(val, str) and 1 <= len(val) <= 64 and IDENTIFIER_RE.match(val) is not None


def extract_supervisor_name(goal_file: Any) -> str | None:
    if not isinstance(goal_file, dict):
        return None
    domains = goal_file.get("domains")
    if not isinstance(domains, dict):
        return None
    dt = domains.get("device-trust")
    if not isinstance(dt, dict):
        return None
    entries = dt.get("entries")
    if not isinstance(entries, dict):
        return None
    sup_bucket = entries.get("supervisor")
    if not isinstance(sup_bucket, dict):
        return None
    sup = sup_bucket.get("host")
    if isinstance(sup, dict) and sup.get("state") == "present" and isinstance(sup.get("name"), str):
        return sup["name"]
    return None


def _validate_v11_trust_domain(dt: Any, errors: list[tuple[str, str]]) -> None:
    if not isinstance(dt, dict):
        errors.append(("invalid_trust_domain", "domains/device-trust must be an object"))
        return
    if set(dt) != {"coverage", "entries"}:
        errors.append(("invalid_trust_domain", f"domains/device-trust must have exact keys coverage, entries; got {sorted(dt)}"))
        return
    if dt.get("coverage") != "comprehensive":
        errors.append(("invalid_trust_coverage", f"domains/device-trust coverage must be 'comprehensive', got {dt.get('coverage')!r}"))
    entries = dt.get("entries")
    if not isinstance(entries, dict) or not entries:
        errors.append(("invalid_trust_entries", "domains/device-trust/entries must be a non-empty object"))
        return
    for kind_name in entries:
        if not isinstance(kind_name, str) or kind_name not in V11_TRUST_KINDS:
            errors.append(("invalid_trust_kind", f"device-trust forbids kind {kind_name!r}"))
    missing_req = V11_REQUIRED_TRUST_KINDS - set(entries)
    if missing_req:
        errors.append(("missing_trust_kinds", f"device-trust missing required kinds: {sorted(missing_req)}"))

    # PR #159 Astra L1: validate every PRESENT bucket (including explicit `null`, never skipping on `is not None`).
    if "policy-tree" in entries:
        pt = entries["policy-tree"]
        if not isinstance(pt, dict) or set(pt) != {"tree"}:
            errors.append(("invalid_policy_tree", "device-trust/policy-tree must contain exact key 'tree'"))
        else:
            t = pt["tree"]
            if (
                not isinstance(t, dict)
                or set(t) != {"state", "sha256"}
                or t.get("state") != "present"
                or not isinstance(t.get("sha256"), str)
                or not SHA256_RE.match(t["sha256"])
            ):
                errors.append(("invalid_policy_tree_entry", "device-trust/policy-tree/tree invalid"))

    local_yes_required = False
    if "trust-policy" in entries:
        tp = entries["trust-policy"]
        if not isinstance(tp, dict) or set(tp) != {"consent"}:
            errors.append(("invalid_trust_policy", "device-trust/trust-policy must contain exact key 'consent'"))
        else:
            c = tp["consent"]
            tier = c.get("tier") if isinstance(c, dict) else None
            if (
                not isinstance(c, dict)
                or set(c) != {"state", "tier", "local_yes_required"}
                or c.get("state") != "present"
                or not isinstance(tier, str)
                or tier not in V11_TRUST_TIERS
                or not isinstance(c.get("local_yes_required"), bool)
            ):
                errors.append(("invalid_trust_policy_entry", "device-trust/trust-policy/consent invalid"))
            else:
                local_yes_required = c["local_yes_required"]

    if "agent" in entries:
        ag = entries["agent"]
        if not isinstance(ag, dict) or set(ag) != {"tendcf-agent"}:
            errors.append(("invalid_agent_map", "device-trust/agent must contain exact key 'tendcf-agent'"))
        else:
            a = ag["tendcf-agent"]
            if (
                not isinstance(a, dict)
                or set(a) != {"state", "version", "sha256"}
                or a.get("state") != "present"
                or not isinstance(a.get("version"), str)
                or not RELEASE_STAMP_RE.match(a["version"])
                or not isinstance(a.get("sha256"), str)
                or not SHA256_RE.match(a["sha256"])
            ):
                errors.append(("invalid_agent_entry", "device-trust/agent/tendcf-agent invalid"))

    if "supervisor" in entries:
        sup = entries["supervisor"]
        if not isinstance(sup, dict) or set(sup) != {"host"}:
            errors.append(("invalid_supervisor_map", "device-trust/supervisor must contain exact key 'host'"))
        else:
            s = sup["host"]
            sname = s.get("name") if isinstance(s, dict) else None
            if (
                not isinstance(s, dict)
                or set(s) != {"state", "name"}
                or s.get("state") != "present"
                or not isinstance(sname, str)
                or sname not in V11_SUPERVISORS
            ):
                errors.append(("invalid_supervisor_entry", "device-trust/supervisor/host invalid"))

    has_present_owner = False
    if "advisor-key" in entries:
        ak = entries["advisor-key"]
        if not isinstance(ak, dict) or not ak:
            errors.append(("invalid_advisor_key_map", "device-trust/advisor-key must be a non-empty object"))
        else:
            for kid, entry in ak.items():
                if not isinstance(kid, str) or not KEY_ID_RE.match(kid):
                    errors.append(("invalid_advisor_key_id", f"invalid advisor-key id {kid!r}"))
                if not isinstance(entry, dict) or set(entry) != {"state", "role"}:
                    errors.append(("invalid_advisor_key_entry", f"advisor-key/{kid!r} invalid keys"))
                    continue
                st, role = entry.get("state"), entry.get("role")
                if not isinstance(st, str) or st not in ("present", "absent"):
                    errors.append(("invalid_advisor_key_state", f"advisor-key/{kid!r} invalid state {st!r}"))
                if not isinstance(role, str) or role not in V11_ADVISOR_ROLES:
                    errors.append(("invalid_advisor_key_role", f"advisor-key/{kid!r} invalid role {role!r}"))
                if st == "present" and role == "owner":
                    has_present_owner = True

    # PR #159 Astra M2 (schema/v11/goal-file.schema.json:1001-1052):
    # local_yes_required == true structurally requires at least one present owner advisor-key.
    if local_yes_required and not has_present_owner:
        errors.append(
            (
                "missing_required_owner_key",
                "device-trust/trust-policy/consent.local_yes_required=true requires at least one present owner advisor-key",
            )
        )


def _validate_service_unit(
    dom_name: str, eid: str, unit: Any, sup_name: str | None, errors: list[tuple[str, str]]
) -> str | None:
    if not isinstance(unit, dict) or len(unit) != 1:
        errors.append(("invalid_service_unit", f"{dom_name}/service/{eid!r} must carry single-key unit object"))
        return None
    flavour = next(iter(unit))
    body = unit[flavour]
    if flavour not in ("launchd", "systemd", "runit"):
        errors.append(("invalid_service_unit", f"{dom_name}/service/{eid!r} unknown unit flavour {flavour!r}"))
        return None
    if sup_name in ("launchd", "systemd", "runit") and flavour != sup_name:
        errors.append(("service_supervisor_mismatch", f"{dom_name}/service/{eid!r} unit {flavour!r} != supervisor {sup_name!r}"))
    if not isinstance(body, dict):
        errors.append(("invalid_service_unit", f"{dom_name}/service/{eid!r} unit/{flavour} must be an object"))
        return flavour
    if flavour == "launchd":
        dom_val = body.get("domain")
        if (
            set(body) != {"domain", "run_at_load", "keep_alive"}
            or not isinstance(dom_val, str)
            or dom_val not in V11_LAUNCHD_DOMAINS
            or not isinstance(body.get("run_at_load"), bool)
            or not isinstance(body.get("keep_alive"), bool)
        ):
            errors.append(("invalid_service_unit", f"{dom_name}/service/{eid!r} invalid launchd unit body"))
    elif flavour == "systemd":
        rst = body.get("restart")
        wb = body.get("wanted_by")
        if (
            set(body) != {"enabled", "restart", "wanted_by"}
            or not isinstance(body.get("enabled"), bool)
            or not isinstance(rst, str)
            or rst not in V11_SYSTEMD_RESTARTS
            or not isinstance(wb, str)
            or len(wb) > 64
            or not SYSTEMD_TARGET_RE.match(wb)
        ):
            errors.append(("invalid_service_unit", f"{dom_name}/service/{eid!r} invalid systemd unit body"))
    elif flavour == "runit":
        if set(body) != {"enabled"} or not isinstance(body.get("enabled"), bool):
            errors.append(("invalid_service_unit", f"{dom_name}/service/{eid!r} invalid runit unit body"))
    return flavour


def _validate_legacy_state_bucket(
    dom_name: str, kind_name: str, kbucket: dict[str, Any], sup_name: str | None, errors: list[tuple[str, str]]
) -> None:
    if sup_name == "nixos":
        errors.append(("nixos_forbids_unit_kind", f"nixos host forbids {kind_name!r} in domain {dom_name!r}"))
    if kind_name == "unit-package" and sup_name is not None and sup_name != "systemd":
        errors.append(("unit_package_requires_systemd", f"{dom_name}/unit-package requires systemd supervisor, got {sup_name!r}"))
    for eid, body in kbucket.items():
        if not isinstance(eid, str) or not eid:
            errors.append(("invalid_entry_id", f"{dom_name}/{kind_name}/{eid!r} invalid id"))
            continue
        if not isinstance(body, dict):
            errors.append(("invalid_entry_body", f"{dom_name}/{kind_name}/{eid!r} must be an object"))
            continue
        st = body.get("state")

        if kind_name == "interlock":
            # schema/v11/goal-file.schema.json:839-895 (present-only, full closed body)
            if not is_valid_identifier(eid):
                errors.append(("invalid_interlock_id", f"{dom_name}/interlock/{eid!r} invalid identifier"))
            req_keys = {"state", "bundle", "pre_action", "defines_class", "blocks", "report"}
            if set(body) != req_keys:
                errors.append(("invalid_interlock_entry", f"{dom_name}/interlock/{eid!r} must have exact keys {sorted(req_keys)}"))
                continue
            if st != "present":
                errors.append(("invalid_interlock_state", f"{dom_name}/interlock/{eid!r} must have state=present"))
            if not is_valid_identifier(body["bundle"]):
                errors.append(("invalid_interlock_bundle", f"{dom_name}/interlock/{eid!r} invalid bundle"))
            dc = body["defines_class"]
            if not isinstance(dc, str) or not DEFINES_CLASS_RE.match(dc):
                errors.append(("invalid_interlock_class", f"{dom_name}/interlock/{eid!r} invalid defines_class"))
            if body["blocks"] != "enclosing-bundle" or body["report"] is not True:
                errors.append(("invalid_interlock_consts", f"{dom_name}/interlock/{eid!r} blocks/report const mismatch"))
            pa = body["pre_action"]
            if not isinstance(pa, dict) or set(pa) != {"command", "expect_exit", "timeout_seconds"}:
                errors.append(("invalid_interlock_pre_action", f"{dom_name}/interlock/{eid!r} invalid pre_action keys"))
            else:
                cmd = pa["command"]
                if (
                    not isinstance(cmd, list)
                    or not cmd
                    or not isinstance(cmd[0], str)
                    or not INTERLOCK_CMD0_RE.match(cmd[0])
                    or any(not isinstance(arg, str) or not INTERLOCK_ARG_RE.match(arg) for arg in cmd[1:])
                ):
                    errors.append(("invalid_interlock_command", f"{dom_name}/interlock/{eid!r} invalid pre_action.command"))
                elif any(EMBEDDED_TRUST_LITERAL_RE.search(arg) for arg in cmd):
                    errors.append(("embedded_trust_literal", f"{dom_name}/interlock/{eid!r} pre_action.command embeds trust literal"))
                ex = pa["expect_exit"]
                if not _is_exact_int(ex) or ex < 0 or ex > 255:
                    errors.append(("invalid_interlock_exit", f"{dom_name}/interlock/{eid!r} invalid expect_exit"))
                ts = pa["timeout_seconds"]
                if not _is_exact_int(ts) or ts < 1 or ts > 3600:
                    errors.append(("invalid_interlock_timeout", f"{dom_name}/interlock/{eid!r} invalid timeout_seconds"))

        elif kind_name == "unit-writer":
            # schema/v11/goal-file.schema.json:220-238 (launchd), :330-346 (systemd), :443-459 (runit), :897-936
            if not UNIT_WRITER_ID_RE.match(eid):
                errors.append(("invalid_unit_writer_id", f"{dom_name}/unit-writer/{eid!r} invalid key"))
            w = body.get("writer")
            if (
                set(body) != {"state", "writer"}
                or st != "present"
                or not isinstance(w, str)
                or w not in V11_UNIT_WRITERS
            ):
                errors.append(("invalid_unit_writer_entry", f"{dom_name}/unit-writer/{eid!r} invalid state or writer"))
            else:
                if sup_name == "launchd":
                    if not LAUNCHD_UNIT_WRITER_ID_RE.match(eid):
                        errors.append(("invalid_unit_writer_id", f"{dom_name}/unit-writer/{eid!r} invalid launchd key"))
                    if eid.endswith("*") and w == "tendcf-install":
                        errors.append(("invalid_unit_writer_entry", f"{dom_name}/unit-writer/{eid!r} launchd prefix forbids tendcf-install"))
                elif sup_name == "systemd":
                    if not SYSTEMD_UNIT_WRITER_ID_RE.match(eid):
                        errors.append(("invalid_unit_writer_id", f"{dom_name}/unit-writer/{eid!r} invalid systemd key"))
                    if eid.endswith("*") and w != "cfengine":
                        errors.append(("invalid_unit_writer_entry", f"{dom_name}/unit-writer/{eid!r} systemd prefix requires writer=cfengine"))
                elif sup_name == "runit":
                    if not RUNIT_UNIT_WRITER_ID_RE.match(eid):
                        errors.append(("invalid_unit_writer_id", f"{dom_name}/unit-writer/{eid!r} invalid runit key"))
                    if w == "tendcf-install":
                        errors.append(("invalid_unit_writer_entry", f"{dom_name}/unit-writer/{eid!r} runit forbids tendcf-install"))

        elif kind_name == "unit-package":
            # schema/v11/goal-file.schema.json:937-966
            if not UNIT_PACKAGE_ID_RE.match(eid):
                errors.append(("invalid_unit_package_id", f"{dom_name}/unit-package/{eid!r} invalid binary package name"))
            if set(body) != {"state", "writer"} or st != "present" or body.get("writer") != "dpkg":
                errors.append(("invalid_unit_package_entry", f"{dom_name}/unit-package/{eid!r} requires state=present and writer=dpkg"))

        elif kind_name == "service":
            # schema/v11/goal-file.schema.json:609-828
            if not SERVICE_ID_RE.match(eid):
                errors.append(("invalid_service_id", f"{dom_name}/service/{eid!r} invalid service id"))
            if st == "absent":
                if set(body) != {"state"}:
                    errors.append(("invalid_tombstone", f"{dom_name}/service/{eid!r} absent tombstone carries extra fields"))
            elif st == "present":
                req_keys = {"state", "bundle", "run_as", "command", "working_dir", "unit"}
                extra_keys = set(body) - (req_keys | {"env"})
                missing_keys = req_keys - set(body)
                if missing_keys or extra_keys:
                    errors.append(("invalid_service_entry", f"{dom_name}/service/{eid!r} invalid keys"))
                    continue
                if not is_valid_identifier(body["bundle"]):
                    errors.append(("invalid_service_bundle", f"{dom_name}/service/{eid!r} invalid bundle"))
                if not is_valid_unix_name(body["run_as"]):
                    errors.append(("invalid_service_run_as", f"{dom_name}/service/{eid!r} invalid run_as"))
                flavour = _validate_service_unit(dom_name, eid, body["unit"], sup_name, errors)
                cmd = body["command"]
                if (
                    not isinstance(cmd, list)
                    or not cmd
                    or any(not isinstance(a, str) or not a or SERVICE_ARG_FORBIDDEN_RE.search(a) for a in cmd)
                ):
                    errors.append(("invalid_service_command", f"{dom_name}/service/{eid!r} invalid command"))
                else:
                    if flavour == "systemd":
                        if not SYSTEMD_CMD0_RE.match(cmd[0]) or any(not SYSTEMD_ARG_RE.match(a) for a in cmd[1:]):
                            errors.append(("invalid_service_command", f"{dom_name}/service/{eid!r} command violates systemd safe alphabet"))
                    if any(EMBEDDED_TRUST_LITERAL_RE.search(a) for a in cmd):
                        errors.append(("embedded_trust_literal", f"{dom_name}/service/{eid!r} command embeds trust literal"))
                wd = body["working_dir"]
                if not isinstance(wd, str) or len(wd) > 1024 or not ABS_PATH_INCLUDING_ROOT_RE.match(wd):
                    errors.append(("invalid_service_working_dir", f"{dom_name}/service/{eid!r} invalid working_dir"))
                else:
                    if flavour == "systemd" and not SYSTEMD_WORKDIR_RE.match(wd):
                        errors.append(("invalid_service_working_dir", f"{dom_name}/service/{eid!r} working_dir violates systemd safe alphabet"))
                    if EMBEDDED_TRUST_LITERAL_RE.search(wd):
                        errors.append(("embedded_trust_literal", f"{dom_name}/service/{eid!r} working_dir embeds trust literal"))
                if "env" in body:
                    env = body["env"]
                    if (
                        not isinstance(env, dict)
                        or not env
                        or any(
                            not isinstance(ek, str)
                            or not ENV_KEY_RE.match(ek)
                            or not isinstance(ev, str)
                            or not ENV_KEY_RE.match(ev)
                            for ek, ev in env.items()
                        )
                    ):
                        errors.append(("invalid_service_env", f"{dom_name}/service/{eid!r} invalid env map"))
            else:
                errors.append(("invalid_entry_state", f"{dom_name}/service/{eid!r} invalid state {st!r}"))


def validate_v11_goal_structure(goal_file: Any) -> list[tuple[str, str]]:
    """Pure-stdlib structural and cross-entry validator for Schema v11 goal files.

    Returns a list of `(code, message)` findings (empty iff valid). Enforces
    required v11 top-level, `device-trust`, legacy-kind, user-kind, and
    cross-entry invariants without requiring `jsonschema` on-device.
    """
    errors: list[tuple[str, str]] = []
    if not isinstance(goal_file, dict):
        errors.append(("invalid_goal_file", "goal file must be a JSON object"))
        return errors
    rep_err = check_v11_repertoire_and_nfc(goal_file)
    if rep_err is not None:
        errors.append(rep_err)

    # PR #159 Astra M2: enforce top-level closed keys, schema_version == 11, and host key format.
    if set(goal_file) != {"schema_version", "host", "domains"}:
        errors.append(
            (
                "invalid_goal_top_level_keys",
                f"v11 goal file must have exact top-level keys ['domains', 'host', 'schema_version'], got {sorted(goal_file)}",
            )
        )
    sv = goal_file.get("schema_version")
    if not _is_exact_int(sv) or sv != 11:
        errors.append(("invalid_goal_schema_version", f"v11 goal file schema_version must be 11, got {sv!r}"))
    host = goal_file.get("host")
    if not isinstance(host, str) or not KEY_ID_RE.match(host):
        errors.append(("invalid_goal_host", f"v11 goal file host must be ed25519:<64-hex>, got {host!r}"))

    domains = goal_file.get("domains")
    if not isinstance(domains, dict):
        errors.append(("invalid_goal_domains", "goal file domains must be an object"))
        return errors

    if "device-trust" not in domains:
        errors.append(("missing_trust_domain", "goal file must declare required domain 'device-trust'"))
    else:
        _validate_v11_trust_domain(domains["device-trust"], errors)

    sup_name = extract_supervisor_name(goal_file)
    if sup_name == "nixos":
        sup_dom = domains.get("supervision")
        if (
            not isinstance(sup_dom, dict)
            or sup_dom.get("coverage") != "deliberately-unmanaged"
            or "entries" in sup_dom
        ):
            errors.append(("nixos_supervision_invalid", "nixos host requires supervision domain with coverage=deliberately-unmanaged and no entries"))

    all_link_writers: list[tuple[str, str]] = []
    all_managed_paths: list[tuple[str, str, str]] = []

    for dom_name, dom in domains.items():
        if not isinstance(dom_name, str) or not isinstance(dom, dict):
            errors.append(("invalid_goal_domain", f"domain {dom_name!r} must be an object"))
            continue
        if dom_name == "device-trust":
            continue
        if not is_valid_identifier(dom_name):
            errors.append(("invalid_domain_name", f"domain name {dom_name!r} is not a valid identifier"))
        extra_dom = set(dom) - {"coverage", "entries"}
        if extra_dom:
            errors.append(("unexpected_domain_fields", f"domain {dom_name!r} has unexpected keys {sorted(extra_dom)}"))
        cov = dom.get("coverage")
        entries = dom.get("entries")
        if not isinstance(cov, str) or cov not in ("comprehensive", "not-yet-migrated", "deliberately-unmanaged"):
            errors.append(("invalid_domain_coverage", f"domain {dom_name!r} invalid coverage {cov!r}"))
        if cov == "deliberately-unmanaged" and "entries" in dom:
            errors.append(("entries_on_unmanaged", f"deliberately-unmanaged domain {dom_name!r} forbids entries"))
            continue
        if "entries" not in dom:
            continue
        if not isinstance(entries, dict) or not entries:
            errors.append(("invalid_domain_entries", f"domain {dom_name!r} entries must be a non-empty object"))
            continue

        for kind_name, kbucket in entries.items():
            if not isinstance(kind_name, str) or kind_name not in V11_STATE_KINDS:
                errors.append(("invalid_state_kind", f"domain {dom_name!r} forbids kind {kind_name!r}"))
                continue
            if kind_name in V11_USER_KINDS and sup_name != "launchd":
                errors.append(
                    (
                        "v11_non_launchd_kind",
                        f"v11 kind {kind_name!r} in domain {dom_name!r} requires launchd supervisor (got {sup_name!r})",
                    )
                )
            if not isinstance(kbucket, dict) or not kbucket:
                errors.append(("invalid_kind_bucket", f"domain {dom_name!r} kind {kind_name!r} must be a non-empty object"))
                continue
            if kind_name in V9_STATE_KINDS:
                _validate_legacy_state_bucket(dom_name, kind_name, kbucket, sup_name, errors)

        trees = entries.get("artifact-tree") if isinstance(entries.get("artifact-tree"), dict) else {}
        symlinks = entries.get("symlink") if isinstance(entries.get("symlink"), dict) else {}
        files = entries.get("file") if isinstance(entries.get("file"), dict) else {}
        link_writers = entries.get("link-writer") if isinstance(entries.get("link-writer"), dict) else {}

        # 1. Validate artifact-tree entries
        for tid, tbody in trees.items():
            if not is_valid_identifier(tid):
                errors.append(("invalid_tree_id", f"{dom_name}/artifact-tree/{tid!r} invalid identifier"))
            if not isinstance(tbody, dict) or set(tbody) != {"state", "sha256", "file_count", "total_bytes"}:
                errors.append(("invalid_tree_entry", f"{dom_name}/artifact-tree/{tid!r} invalid keys"))
                continue
            if tbody.get("state") != "present":
                errors.append(("invalid_tree_state", f"{dom_name}/artifact-tree/{tid!r} must have state=present"))
            if not isinstance(tbody.get("sha256"), str) or not SHA256_RE.match(tbody["sha256"]):
                errors.append(("invalid_tree_sha256", f"{dom_name}/artifact-tree/{tid!r} invalid sha256"))
            fc = tbody.get("file_count")
            if not _is_exact_int(fc) or fc < 1 or fc > MAX_TREE_FILE_COUNT:
                errors.append(("invalid_tree_file_count", f"{dom_name}/artifact-tree/{tid!r} file_count out of range"))
            tb = tbody.get("total_bytes")
            if not _is_exact_int(tb) or tb < 1 or tb > MAX_TREE_ARCHIVE_BYTES:
                errors.append(("invalid_tree_total_bytes", f"{dom_name}/artifact-tree/{tid!r} total_bytes out of range"))

        # 2. Validate file entries
        for fpath, fbody in files.items():
            if not is_valid_non_root_abs_path(fpath):
                errors.append(("invalid_file_path", f"{dom_name}/file/{fpath!r} invalid non-root abs path"))
            else:
                if EMBEDDED_TRUST_LITERAL_RE.search(fpath):
                    errors.append(("embedded_trust_literal", f"{dom_name}/file/{fpath!r} path embeds trust literal"))
                all_managed_paths.append((dom_name, "file", fpath))
            if not isinstance(fbody, dict):
                errors.append(("invalid_file_entry", f"{dom_name}/file/{fpath!r} must be an object"))
                continue
            st = fbody.get("state")
            if st == "absent":
                if set(fbody) != {"state"}:
                    errors.append(("invalid_tombstone", f"{dom_name}/file/{fpath!r} absent tombstone carries extra fields"))
            elif st == "present":
                req_keys = {"state", "bundle", "owner", "group", "mode", "content", "conflict_policy"}
                if set(fbody) != req_keys:
                    errors.append(("invalid_file_entry", f"{dom_name}/file/{fpath!r} must have exact keys {sorted(req_keys)}"))
                    continue
                if not is_valid_identifier(fbody["bundle"]):
                    errors.append(("invalid_file_bundle", f"{dom_name}/file/{fpath!r} invalid bundle"))
                if not is_valid_unix_name(fbody["owner"]) or not is_valid_unix_name(fbody["group"]):
                    errors.append(("invalid_file_owner_group", f"{dom_name}/file/{fpath!r} invalid owner/group"))
                if not isinstance(fbody["mode"], str) or not FILE_MODE_RE.match(fbody["mode"]):
                    errors.append(("invalid_file_mode", f"{dom_name}/file/{fpath!r} mode must match ^0[0-7]{{3}}$"))
                cp_val = fbody["conflict_policy"]
                if not isinstance(cp_val, str) or cp_val not in V11_CONFLICT_POLICIES:
                    errors.append(("invalid_conflict_policy", f"{dom_name}/file/{fpath!r} invalid conflict_policy"))
                content = fbody["content"]
                if not isinstance(content, dict) or set(content) != {"blob"}:
                    errors.append(("invalid_file_content", f"{dom_name}/file/{fpath!r} content must be blob-only"))
                else:
                    blob = content["blob"]
                    if not isinstance(blob, dict) or set(blob) != {"sha256", "size_bytes"}:
                        errors.append(("invalid_file_blob", f"{dom_name}/file/{fpath!r} invalid blob keys"))
                    else:
                        if not isinstance(blob["sha256"], str) or not SHA256_RE.match(blob["sha256"]):
                            errors.append(("invalid_file_blob_sha256", f"{dom_name}/file/{fpath!r} invalid blob sha256"))
                        sb = blob["size_bytes"]
                        if not _is_exact_int(sb) or sb < 0 or sb > MAX_FILE_BLOB_BYTES:
                            errors.append(("invalid_file_blob_size", f"{dom_name}/file/{fpath!r} blob size_bytes out of range"))
            else:
                errors.append(("invalid_file_state", f"{dom_name}/file/{fpath!r} invalid state {st!r}"))

        # 3. Validate symlink entries & tree references
        referenced_trees: set[str] = set()
        for spath, sbody in symlinks.items():
            if not is_valid_non_root_abs_path(spath):
                errors.append(("invalid_symlink_path", f"{dom_name}/symlink/{spath!r} invalid non-root abs path"))
            else:
                if EMBEDDED_TRUST_LITERAL_RE.search(spath):
                    errors.append(("embedded_trust_literal", f"{dom_name}/symlink/{spath!r} path embeds trust literal"))
                all_managed_paths.append((dom_name, "symlink", spath))
            if not isinstance(sbody, dict):
                errors.append(("invalid_symlink_entry", f"{dom_name}/symlink/{spath!r} must be an object"))
                continue
            st = sbody.get("state")
            if st == "absent":
                if set(sbody) != {"state"}:
                    errors.append(("invalid_tombstone", f"{dom_name}/symlink/{spath!r} absent tombstone carries extra fields"))
            elif st == "present":
                req_keys = {"state", "bundle", "owner", "group", "target", "conflict_policy"}
                if set(sbody) != req_keys:
                    errors.append(("invalid_symlink_entry", f"{dom_name}/symlink/{spath!r} must have exact keys {sorted(req_keys)}"))
                    continue
                if not is_valid_identifier(sbody["bundle"]):
                    errors.append(("invalid_symlink_bundle", f"{dom_name}/symlink/{spath!r} invalid bundle"))
                if not is_valid_unix_name(sbody["owner"]) or not is_valid_unix_name(sbody["group"]):
                    errors.append(("invalid_symlink_owner_group", f"{dom_name}/symlink/{spath!r} invalid owner/group"))
                scp_val = sbody["conflict_policy"]
                if not isinstance(scp_val, str) or scp_val not in V11_CONFLICT_POLICIES:
                    errors.append(("invalid_conflict_policy", f"{dom_name}/symlink/{spath!r} invalid conflict_policy"))
                target = sbody["target"]
                if not isinstance(target, dict):
                    errors.append(("invalid_symlink_target", f"{dom_name}/symlink/{spath!r} target must be an object"))
                elif set(target) == {"tree", "relpath"}:
                    tid = target["tree"]
                    if not is_valid_identifier(tid):
                        errors.append(("invalid_symlink_tree", f"{dom_name}/symlink/{spath!r} invalid tree id"))
                    elif tid not in trees:
                        errors.append(("unknown_artifact_tree", f"{dom_name}/symlink/{spath!r} references unknown tree {tid!r}"))
                    else:
                        referenced_trees.add(tid)
                    if not is_valid_rel_path(target["relpath"]):
                        errors.append(("invalid_symlink_relpath", f"{dom_name}/symlink/{spath!r} invalid relpath"))
                    elif EMBEDDED_TRUST_LITERAL_RE.search(target["relpath"]):
                        errors.append(("embedded_trust_literal", f"{dom_name}/symlink/{spath!r} relpath embeds trust literal"))
                elif set(target) == {"dev_path"}:
                    if cov == "comprehensive":
                        errors.append(("comprehensive_dev_path", f"comprehensive domain {dom_name!r} forbids dev_path on {spath!r}"))
                    if not is_valid_non_root_abs_path(target["dev_path"]):
                        errors.append(("invalid_symlink_dev_path", f"{dom_name}/symlink/{spath!r} invalid dev_path"))
                    elif EMBEDDED_TRUST_LITERAL_RE.search(target["dev_path"]):
                        errors.append(("embedded_trust_literal", f"{dom_name}/symlink/{spath!r} dev_path embeds trust literal"))
                else:
                    errors.append(("invalid_symlink_target", f"{dom_name}/symlink/{spath!r} target must be {{tree, relpath}} or {{dev_path}}"))
            else:
                errors.append(("invalid_symlink_state", f"{dom_name}/symlink/{spath!r} invalid state {st!r}"))

        for tid in trees:
            if tid not in referenced_trees:
                errors.append(("orphan_artifact_tree", f"{dom_name}/artifact-tree/{tid!r} not referenced by any same-domain symlink"))

        # 4. Validate link-writer entries
        for lw_key, lw_body in link_writers.items():
            if not is_valid_link_writer_key(lw_key):
                errors.append(("invalid_link_writer_key", f"{dom_name}/link-writer/{lw_key!r} invalid key"))
            else:
                all_link_writers.append((dom_name, lw_key))
            if not isinstance(lw_body, dict) or set(lw_body) != {"state", "writer"}:
                errors.append(("invalid_link_writer_entry", f"{dom_name}/link-writer/{lw_key!r} invalid keys"))
            else:
                lw_w = lw_body.get("writer")
                if lw_body.get("state") != "present" or not isinstance(lw_w, str) or lw_w not in V11_LINK_WRITERS:
                    errors.append(("invalid_link_writer_entry", f"{dom_name}/link-writer/{lw_key!r} invalid state or writer"))

    # 5. Cross-domain Darwin alias, link-writer disjointness, duplicate & ancestor-overlap invariants
    for dom_m, kind_m, mpath in all_managed_paths:
        if is_darwin_unresolved_alias(mpath):
            errors.append(("darwin_alias", f"{dom_m}/{kind_m}/{mpath!r} uses unresolved Darwin alias prefix"))
    for dom_lw, lw_key in all_link_writers:
        if is_darwin_unresolved_alias(lw_key):
            errors.append(("darwin_alias", f"{dom_lw}/link-writer/{lw_key!r} uses unresolved Darwin alias prefix"))

    for i, (d1, k1) in enumerate(all_link_writers):
        for d2, k2 in all_link_writers[i + 1 :]:
            if link_writers_conflict(k1, k2):
                errors.append(("link_writer_overlap", f"overlapping/nested link-writer keys {d1}:{k1!r} and {d2}:{k2!r}"))

    for dom_m, kind_m, mpath in all_managed_paths:
        for dom_lw, lw_key in all_link_writers:
            if link_writer_conflicts_with_managed_path(lw_key, mpath):
                errors.append(("link_writer_collision", f"{dom_m}/{kind_m}/{mpath!r} conflicts with link-writer {dom_lw}:{lw_key!r}"))

    seen_norm: dict[str, tuple[str, str, str]] = {}
    for dom_m, kind_m, mpath in all_managed_paths:
        nk = darwin_norm_key(mpath)
        if nk in seen_norm:
            od, ok, orig = seen_norm[nk]
            errors.append(("duplicate_managed_path", f"duplicate/folded managed path {mpath!r} collides with {orig!r} ({od}/{ok} vs {dom_m}/{kind_m})"))
        else:
            seen_norm[nk] = (dom_m, kind_m, mpath)

    for nk, (dom_m, kind_m, mpath) in seen_norm.items():
        for anc in proper_ancestors(nk):
            if anc in seen_norm:
                ad, ak, apath = seen_norm[anc]
                errors.append(("ancestor_overlap", f"managed path {apath!r} ({ad}/{ak}) is a proper ancestor of {mpath!r} ({dom_m}/{kind_m})"))

    return errors


# ---------------------------------------------------------------------------
# Display completeness (frdminc/tendcf#204; plan N6 / E10)
# ---------------------------------------------------------------------------
#
# One canonical, typed verdict on whether a Step 9 briefing shows the owner EVERYTHING that a signature over its
# `briefing_sha256` would authorize. The trusted renderer (`tendcf_validate.render_change_briefing` plus
# `v11_device_stage4.render_v11_briefing_annotations`) builds it from every display budget (hunk cap, initial-entry cap,
# coverage lines, re-adoption budgets, per-file / per-tree diff caps, binary / oversized / digest-only content), and the
# device validator reads the SAME object when it independently re-renders the briefing from the verified release and
# baseline. No caller-supplied or pre-rendered flag is ever consulted, so a briefing whose hash matches but whose display
# was abbreviated still refuses on a device that pins `require_complete_display`.

DISPLAY_GAP_SCOPES = frozenset({"hunks", "initial", "coverage", "readoption", "file", "tree"})

# Typed reason codes; each names the budget that was exceeded or the input that could not be rendered.
GAP_ENTRY_CAP = "entry_cap_exceeded"  # 32 hunks (scope hunks), 64 initial entries (initial), 32 coverage lines (coverage)
GAP_ENTRY_NON_RENDERABLE = "entry_non_renderable"  # a hunk / coverage / initial structure that could not be listed
GAP_READOPTION_OMITTED = "readoption_omitted"  # changed entries beyond the 64-entry / 32 KiB re-adoption budget
GAP_READOPTION_TRUNCATED = "readoption_truncated"  # a re-adoption value exceeded the 512-character bound
GAP_DIFF_LINES_CAP = "diff_lines_cap"  # a file diff cut at 200 lines
GAP_DIFF_BYTES_CAP = "diff_bytes_cap"  # a file diff cut at 16 KiB
GAP_DIFF_BUDGET_EXHAUSTED = "diff_budget_exhausted"  # the 128 KiB total diff budget truncated or omitted a diff
GAP_CONTENT_BINARY = "content_binary"  # non-UTF-8 content: digest only
GAP_CONTENT_OVERSIZED = "content_oversized"  # content over the diff input bound: digest only
GAP_CONTENT_DIGEST_ONLY = "content_digest_only"  # unequal content that produced no renderable diff lines

DISPLAY_GAP_CODES = frozenset(
    {
        GAP_ENTRY_CAP,
        GAP_ENTRY_NON_RENDERABLE,
        GAP_READOPTION_OMITTED,
        GAP_READOPTION_TRUNCATED,
        GAP_DIFF_LINES_CAP,
        GAP_DIFF_BYTES_CAP,
        GAP_DIFF_BUDGET_EXHAUSTED,
        GAP_CONTENT_BINARY,
        GAP_CONTENT_OVERSIZED,
        GAP_CONTENT_DIGEST_ONLY,
    }
)
# Codes meaning "shown, but cut short or left out by a budget" (the legacy `briefing_truncated` notion); the remaining
# codes mean "not renderable as text". Both make the display incomplete.
DISPLAY_GAP_TRUNCATION_CODES = frozenset(
    {
        GAP_ENTRY_CAP,
        GAP_READOPTION_OMITTED,
        GAP_READOPTION_TRUNCATED,
        GAP_DIFF_LINES_CAP,
        GAP_DIFF_BYTES_CAP,
        GAP_DIFF_BUDGET_EXHAUSTED,
    }
)
DISPLAY_GAP_MAX_COUNT = 2**31


class DisplayCompletenessError(ValueError):
    """Raised for a malformed `DisplayCompleteness` document or gap (fail closed; never treated as complete)."""


@dataclasses.dataclass(frozen=True)
class DisplayGap:
    code: str
    scope: str
    count: int

    def __post_init__(self) -> None:
        if self.code not in DISPLAY_GAP_CODES:
            raise DisplayCompletenessError(f"unknown display gap code {self.code!r}")
        if self.scope not in DISPLAY_GAP_SCOPES:
            raise DisplayCompletenessError(f"unknown display gap scope {self.scope!r}")
        if not _is_exact_int(self.count) or not (1 <= self.count <= DISPLAY_GAP_MAX_COUNT):
            raise DisplayCompletenessError(f"display gap count must be an integer in [1, {DISPLAY_GAP_MAX_COUNT}]")

    def to_doc(self) -> dict[str, Any]:
        return {"code": self.code, "count": self.count, "scope": self.scope}


@dataclasses.dataclass(frozen=True)
class DisplayCompleteness:
    """Canonical display-completeness verdict: complete iff there is no gap. `gaps` is sorted and unique per (code, scope)."""

    gaps: tuple[DisplayGap, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.gaps, tuple) or not all(isinstance(g, DisplayGap) for g in self.gaps):
            raise DisplayCompletenessError("gaps must be a tuple of DisplayGap")
        keys = [(g.code, g.scope) for g in self.gaps]
        if keys != sorted(set(keys)):
            raise DisplayCompletenessError("gaps must be sorted and unique per (code, scope); build with of()")

    @classmethod
    def of(cls, gaps: Any = ()) -> "DisplayCompleteness":
        """Aggregate `(code, scope, count)` triples or `DisplayGap`s into canonical form.

        Duplicate `(code, scope)` pairs are summed (capped at `DISPLAY_GAP_MAX_COUNT`). A zero, negative, non-integer or
        out-of-range count is NOT dropped: `DisplayGap` raises `DisplayCompletenessError` (fail closed).
        """
        totals: dict[tuple[str, str], int] = {}
        for item in gaps:
            gap = item if isinstance(item, DisplayGap) else DisplayGap(*item)
            totals[(gap.code, gap.scope)] = totals.get((gap.code, gap.scope), 0) + gap.count
        return cls(tuple(DisplayGap(c, s, min(n, DISPLAY_GAP_MAX_COUNT)) for (c, s), n in sorted(totals.items())))

    def merged(self, *others: "DisplayCompleteness") -> "DisplayCompleteness":
        return DisplayCompleteness.of([g for part in (self, *others) for g in part.gaps])

    @property
    def complete(self) -> bool:
        return not self.gaps

    @property
    def truncated(self) -> bool:
        """True iff any gap is a budget truncation / omission (the legacy `briefing_truncated` notion)."""
        return any(g.code in DISPLAY_GAP_TRUNCATION_CODES for g in self.gaps)

    def reason_codes(self) -> tuple[str, ...]:
        return tuple(f"{g.scope}:{g.code}" for g in self.gaps)

    def to_doc(self) -> dict[str, Any]:
        return {"complete": self.complete, "reasons": [g.to_doc() for g in self.gaps]}

    @classmethod
    def from_doc(cls, doc: Any) -> "DisplayCompleteness":
        """Strictly parse `to_doc()` output; any deviation (extra key, unknown code, `complete` disagreeing) raises."""
        if not isinstance(doc, dict) or set(doc.keys()) != {"complete", "reasons"}:
            raise DisplayCompletenessError("display_completeness must be an object with exactly complete, reasons")
        reasons = doc["reasons"]
        if type(doc["complete"]) is not bool:
            raise DisplayCompletenessError("display_completeness.complete must be a JSON boolean")
        if not isinstance(reasons, list):
            raise DisplayCompletenessError("display_completeness.reasons must be a list")
        gaps: list[DisplayGap] = []
        for r in reasons:
            if not isinstance(r, dict) or set(r.keys()) != {"code", "count", "scope"}:
                raise DisplayCompletenessError("display_completeness reason must have exactly code, count, scope")
            gaps.append(DisplayGap(r["code"], r["scope"], r["count"]))
        out = cls(tuple(gaps))
        if out.to_doc() != doc:
            raise DisplayCompletenessError("display_completeness document is not canonical or `complete` disagrees")
        return out


# ---------------------------------------------------------------------------
# Positive pilot destination allowlist (plan E1 / E9; U2a)
# ---------------------------------------------------------------------------
#
# A device that pins a `PilotAllowlist` (`device-config.json` `pilot_allowlist`) refuses, fail closed and before any durable
# write, every release whose goal can touch anything outside ONE owner's single bounded pilot scope: the host, the owner,
# the domains, the kinds and the home-relative destinations the allowlist names. It is device-pinned data, never a goal-file
# field, so it needs no schema bump (`schema_version` stays 11). Destinations are compared with the Darwin comparison key on
# EVERY platform (canonical casefold), so a case or Unicode variant of a validator-held home path can never slip through.
#
# Three destination lists keep three different kinds of authority apart (Round 2 of PR #213):
#   * `allowed_dest_prefixes`  - LITERAL owned paths/directories: managed `file` / `symlink` entries, `present` or `absent`.
#   * `allowed_writer_patterns` - direct-child globs `<dir>/<stem>*` usable ONLY by `link-writer` entries (a reservation of a
#     namespace for another writer); they never authorize a managed file or symlink, nor a nested subtree.
#   * `allowed_absent_prefixes` - LITERAL legacy/transition paths a `file` / `symlink` entry may only REMOVE (`state: "absent"`);
#     a present entry or a link-writer there is refused.
# The three lists may not overlap one another (an absent-only or writer path can never widen an owned destination).

PILOT_ALLOWLIST_REQUIRED_KEYS = ("allowed_dest_prefixes", "allowed_domains", "allowed_kinds", "host_id", "owner_user")
PILOT_ALLOWLIST_OPTIONAL_KEYS = ("allowed_absent_prefixes", "allowed_writer_patterns")
PILOT_ALLOWLIST_KEYS = tuple(sorted(PILOT_ALLOWLIST_REQUIRED_KEYS + PILOT_ALLOWLIST_OPTIONAL_KEYS))
PILOT_KIND_UNIVERSE: tuple[str, ...] = ("artifact-tree", "file", "link-writer", "symlink")
# Domains the pilot can never carry: `device-trust` is the trust root (it may only be present unchanged), `service` and
# `interlock` are privileged enforcement kinds' domains. A name here is refused in `allowed_domains` AND in any evaluated goal.
PILOT_RESERVED_DOMAINS: frozenset[str] = frozenset({"device-trust", "interlock", "service"})
PILOT_MAX_ALLOWLIST_BYTES = 16 * 1024
PILOT_MAX_PREFIXES = 64
PILOT_MAX_DOMAINS = 16
PILOT_MAX_VIOLATIONS = 64
PILOT_MAX_DETAIL_CHARS = 200
# Agent capability directories the single ADE capsule is the designated writer of (`.claude/skills/<leaf>`,
# `.claude/hooks/<leaf>`: see `deploy/darwin/state1-vm/ade_capsule_fixture.py`). They stay on the validator-held floor
# (`HOME_PRIVILEGED_RELPATHS_FOLDED`, still `privileged`: per-change owner consent and the R1 carve-out apply to every leaf),
# but an allowlist may name a LEAF strictly below one of them. The directory itself, any ancestor (`.claude`), and every other
# floor path stay refused. DECIDED (U2a Slice A): reversible by emptying this tuple (then no capsule destination under
# `.claude/skills` / `.claude/hooks` can be allowlisted).
PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED: tuple[str, ...] = (".claude/hooks", ".claude/skills")

PILOT_HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


class PilotAllowlistError(ValueError):
    """Raised for a malformed `PilotAllowlist` document (fail closed; never an empty or partial allowlist)."""


def _pilot_floor_hit(folded_rel: str) -> bool:
    """True iff `folded_rel` (a casefolded home-relative path) equals, is below or is an ancestor of the validator-held
    home floor, except that a path STRICTLY below a capsule surface directory is not a hit by that directory alone."""
    if not folded_rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if folded_rel == hrel or hrel.startswith(folded_rel + "/"):
            return True
        if folded_rel.startswith(hrel + "/") and hrel not in PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED:
            return True
    return False


def _pilot_glob_floor_hit(parent_rel: str, stem: str) -> bool:
    """Same as `_pilot_floor_hit` for the glob `<parent_rel>/<stem>*` (every possible match counts)."""
    if not parent_rel or not stem:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        cur = ""
        for part in hrel.split("/"):
            if cur == parent_rel and part.startswith(stem):
                return True
            cur = f"{cur}/{part}" if cur else part
        if parent_rel == hrel and hrel not in PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED:
            return True
        if parent_rel.startswith(hrel + "/") and hrel not in PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED:
            return True
    return False


def _pilot_split_pattern(pattern: str) -> tuple[str, str]:
    """Return `(folded_parent, folded_stem)` for a VALIDATED writer pattern `<parent>/<stem>*`."""
    parent, _, base = pattern[:-1].rpartition("/")
    return _canonical_casefold(parent), _canonical_casefold(base)


def pilot_prefix_problem(prefix: Any, *, writer: bool = False) -> str | None:
    """Return a short reason iff `prefix` is not an acceptable list entry, else None.

    `writer=False` checks a LITERAL path (`allowed_dest_prefixes` / `allowed_absent_prefixes`: no glob character at all);
    `writer=True` checks a direct-child writer pattern `<dir>/<stem>*` (`allowed_writer_patterns`)."""
    if not isinstance(prefix, str):
        return "not a string"
    if not 1 <= len(prefix) <= 512:
        return "length out of range"
    if find_unsafe_path_char(prefix) is not None or unicodedata.normalize("NFC", prefix) != prefix:
        return "unsafe or non-NFC characters"
    if "\\" in prefix or "~" in prefix:
        return "backslash or tilde"
    if prefix.startswith("/"):
        return "absolute path (prefixes are home-relative)"
    glob = prefix.endswith("*")
    body = prefix[:-1] if glob else prefix
    if "*" in body:
        return "glob character outside a final non-empty segment stem"
    if writer and not glob:
        return "a writer pattern must end in a glob '*'"
    if glob and not writer:
        return "a literal prefix may not hold a glob character (use allowed_writer_patterns)"
    if any(seg in ("", ".", "..") for seg in body.split("/")):
        return "empty, '.' or '..' segment"
    if glob and "/" not in body:
        return "glob needs a parent directory and a non-empty stem"
    if glob:
        parent, stem = _pilot_split_pattern(prefix)
        if _pilot_glob_floor_hit(parent, stem):
            return "glob can match a validator-held privileged home path (E9)"
    elif _pilot_floor_hit(_canonical_casefold(prefix)):
        return "equals, is below or is an ancestor of a validator-held privileged home path (E9)"
    return None


def _pilot_segment_covers(prefix: str, rel: str) -> bool:
    return rel == prefix or rel.startswith(prefix + "/")


def _pilot_literals_overlap(a: str, b: str) -> bool:
    return _pilot_segment_covers(a, b) or _pilot_segment_covers(b, a)


def _pilot_literal_overlaps_writer(literal: str, parent: str, stem: str) -> bool:
    """True iff an owned literal prefix and the direct-child glob `<parent>/<stem>*` can name the same path."""
    lparts, pparts = literal.split("/"), parent.split("/")
    if len(lparts) <= len(pparts):
        return pparts[: len(lparts)] == lparts  # the literal covers the glob's whole directory
    return lparts[: len(pparts)] == pparts and lparts[len(pparts)].startswith(stem)


def _pilot_writers_overlap(a: tuple[str, str], b: tuple[str, str]) -> bool:
    return a[0] == b[0] and (a[1].startswith(b[1]) or b[1].startswith(a[1]))


@dataclasses.dataclass(frozen=True)
class PilotAllowlist:
    """Frozen, strictly validated positive pilot allowlist (E1 / E9). All tuples are sorted and unique."""

    host_id: str
    owner_user: str
    allowed_domains: tuple[str, ...]
    allowed_kinds: tuple[str, ...]
    allowed_dest_prefixes: tuple[str, ...]
    allowed_absent_prefixes: tuple[str, ...] = ()
    allowed_writer_patterns: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.host_id, str) or not PILOT_HOST_ID_RE.match(self.host_id) or self.host_id in (".", ".."):
            raise PilotAllowlistError("host_id must be a non-empty host identifier")
        owner = self.owner_user
        if (
            not isinstance(owner, str)
            or not is_valid_unix_name(owner)
            or _canonical_casefold(owner) in FORBIDDEN_HOME_USER_NAMES_FOLDED
            or owner.startswith("_")
        ):
            raise PilotAllowlistError("owner_user must be a non-root, non-system local user name")
        for name, values, required in (
            ("allowed_domains", self.allowed_domains, True),
            ("allowed_kinds", self.allowed_kinds, True),
            ("allowed_dest_prefixes", self.allowed_dest_prefixes, True),
            ("allowed_absent_prefixes", self.allowed_absent_prefixes, False),
            ("allowed_writer_patterns", self.allowed_writer_patterns, False),
        ):
            if not isinstance(values, tuple) or not all(isinstance(v, str) for v in values):
                raise PilotAllowlistError(f"{name} must be a tuple of strings")
            if required and not values:
                raise PilotAllowlistError(f"{name} must be a non-empty tuple of strings")
            if list(values) != sorted(set(values)):
                raise PilotAllowlistError(f"{name} must be sorted and unique")
        if len(self.allowed_domains) > PILOT_MAX_DOMAINS:
            raise PilotAllowlistError(f"allowed_domains has more than {PILOT_MAX_DOMAINS} entries")
        for dom in self.allowed_domains:
            if not is_valid_identifier(dom):
                raise PilotAllowlistError(f"allowed_domains entry {dom!r} is not a valid domain identifier")
            if dom in PILOT_RESERVED_DOMAINS:
                raise PilotAllowlistError(f"allowed_domains may never name the reserved domain {dom!r}")
        for kind in self.allowed_kinds:
            if kind not in PILOT_KIND_UNIVERSE:
                raise PilotAllowlistError(f"allowed_kinds entry {kind!r} is outside {list(PILOT_KIND_UNIVERSE)}")
        if len(self.allowed_dest_prefixes) + len(self.allowed_absent_prefixes) + len(self.allowed_writer_patterns) > PILOT_MAX_PREFIXES:
            raise PilotAllowlistError(f"the destination lists hold more than {PILOT_MAX_PREFIXES} entries in total")
        literals: list[tuple[str, str]] = []  # (list name, folded literal)
        writers: list[tuple[str, str]] = []
        for name, values, writer in (
            ("allowed_dest_prefixes", self.allowed_dest_prefixes, False),
            ("allowed_absent_prefixes", self.allowed_absent_prefixes, False),
            ("allowed_writer_patterns", self.allowed_writer_patterns, True),
        ):
            seen: set[str] = set()
            for entry in values:
                problem = pilot_prefix_problem(entry, writer=writer)
                if problem is not None:
                    raise PilotAllowlistError(f"{name} entry {entry[:80]!r} refused: {problem}")
                fkey = _canonical_casefold(entry)
                if fkey in seen:
                    raise PilotAllowlistError(f"{name} holds two entries equal under the Darwin comparison key")
                seen.add(fkey)
                if writer:
                    writers.append(_pilot_split_pattern(entry))
                else:
                    literals.append((name, fkey))
        for i, (_na, fa) in enumerate(literals):
            for _nb, fb in literals[i + 1 :]:
                if _pilot_literals_overlap(fa, fb):
                    raise PilotAllowlistError("owned and removal-only destination prefixes overlap one another")
            for parent, stem in writers:
                if _pilot_literal_overlaps_writer(fa, parent, stem):
                    raise PilotAllowlistError("a writer pattern overlaps an owned or removal-only destination prefix")
        for i, wa in enumerate(writers):
            for wb in writers[i + 1 :]:
                if _pilot_writers_overlap(wa, wb):
                    raise PilotAllowlistError("two writer patterns overlap")
        if len(self.canonical_bytes()) > PILOT_MAX_ALLOWLIST_BYTES:
            raise PilotAllowlistError(f"the canonical allowlist exceeds {PILOT_MAX_ALLOWLIST_BYTES} bytes")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed_dest_prefixes": list(self.allowed_dest_prefixes),
            "allowed_domains": list(self.allowed_domains),
            "allowed_kinds": list(self.allowed_kinds),
            "host_id": self.host_id,
            "owner_user": self.owner_user,
        }
        if self.allowed_absent_prefixes:
            out["allowed_absent_prefixes"] = list(self.allowed_absent_prefixes)
        if self.allowed_writer_patterns:
            out["allowed_writer_patterns"] = list(self.allowed_writer_patterns)
        return out

    def canonical_bytes(self) -> bytes:
        """The canonical serialized form (sorted keys, no whitespace): the ONE payload the size budget applies to."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    @classmethod
    def from_doc(cls, doc: Any) -> "PilotAllowlist":
        """Strictly parse a decoded JSON document: exact keys, exact types, no coercion (fail closed)."""
        if (
            not isinstance(doc, dict)
            or not set(PILOT_ALLOWLIST_REQUIRED_KEYS) <= set(doc) <= set(PILOT_ALLOWLIST_KEYS)
        ):
            raise PilotAllowlistError(
                f"pilot allowlist must be an object with the keys {list(PILOT_ALLOWLIST_REQUIRED_KEYS)} "
                f"and optionally {list(PILOT_ALLOWLIST_OPTIONAL_KEYS)}"
            )
        for key in ("allowed_dest_prefixes", "allowed_domains", "allowed_kinds", *PILOT_ALLOWLIST_OPTIONAL_KEYS):
            if key in doc and not isinstance(doc[key], list):
                raise PilotAllowlistError(f"{key} must be a JSON array")
        return cls(
            host_id=doc["host_id"],
            owner_user=doc["owner_user"],
            allowed_domains=tuple(doc["allowed_domains"]),
            allowed_kinds=tuple(doc["allowed_kinds"]),
            allowed_dest_prefixes=tuple(doc["allowed_dest_prefixes"]),
            allowed_absent_prefixes=tuple(doc.get("allowed_absent_prefixes", ())),
            allowed_writer_patterns=tuple(doc.get("allowed_writer_patterns", ())),
        )

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> "PilotAllowlist":
        """Parse allowlist file bytes: bounded, strict UTF-8, duplicate keys and non-finite numbers refused."""
        if not isinstance(raw, (bytes, bytearray)) or not 2 <= len(raw) <= PILOT_MAX_ALLOWLIST_BYTES:
            raise PilotAllowlistError(f"pilot allowlist must be 2..{PILOT_MAX_ALLOWLIST_BYTES} bytes")

        def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for k, v in pairs:
                if k in out:
                    raise PilotAllowlistError("pilot allowlist holds a duplicate key")
                out[k] = v
            return out

        def _no_constant(_name: str) -> Any:
            raise PilotAllowlistError("pilot allowlist holds a non-finite number")

        try:
            doc = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_no_dupes, parse_constant=_no_constant)
        except PilotAllowlistError:
            raise
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise PilotAllowlistError("pilot allowlist is not valid UTF-8 JSON") from exc
        return cls.from_doc(doc)


@dataclasses.dataclass(frozen=True)
class PilotViolation:
    """One bounded, typed finding. `where` names the goal location; `detail` never carries content bytes."""

    code: str
    where: str
    detail: str = ""

    def to_doc(self) -> dict[str, str]:
        return {"code": self.code, "detail": self.detail, "where": self.where}


def _bounded(text: Any) -> str:
    s = text if isinstance(text, str) else repr(text)
    s = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in s)
    return s if len(s) <= PILOT_MAX_DETAIL_CHARS else s[: PILOT_MAX_DETAIL_CHARS - 3] + "..."


def _pilot_home_norm(pw_dir: Any) -> str | None:
    """Canonical comparison key of an owner's home iff it is an absolute, resolved, non-system directory with >= 2 segments.

    Production resolves homes with `default_os_pw_dir_resolver` (UID floor, Darwin `/Users/<owner>` correspondence,
    cross-account overlap refusal, exact two-segment home); an injected fixture resolver only needs a resolved directory."""
    if not isinstance(pw_dir, str) or not NON_ROOT_ABS_PATH_RE.match(pw_dir) or is_darwin_unresolved_alias(pw_dir):
        return None
    norm = darwin_norm_key(pw_dir)
    if norm in HOME_ROOT_ANCESTORS_FOLDED or len(norm.strip("/").split("/")) < 2:
        return None
    for sp in SYSTEM_VALIDATOR_STATE_PATHS_FOLDED:
        if norm == sp or norm.startswith(sp + "/") or sp.startswith(norm + "/"):
            return None
    return norm


def _pilot_canonical_json(value: Any) -> str | None:
    """Canonical JSON text of `value` (so `True` and `1`, `False` and `0` differ), or None when it has none."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return None


def validate_goal_against_pilot_allowlist(
    goal_doc: Any,
    allowlist: PilotAllowlist,
    *,
    host_id: str,
    host_key: str | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    baseline_goal_doc: Any | None = None,
    ledger_dests: Sequence[tuple[str, str, str]] | None = None,
    claim_dests: Sequence[tuple[str, str, str, str, str]] | None = None,
) -> list[PilotViolation]:
    """Evaluate EVERY domain and entry of `goal_doc` against `allowlist`; return bounded typed violations (empty iff in scope).

    Pure and deterministic. Absent tombstones are evaluated like present entries (a removal outside the allowlist is
    refused), a `link-writer` key is covered ONLY by `allowed_writer_patterns` and a managed `file` / `symlink` ONLY by
    `allowed_dest_prefixes` (or, for `state: "absent"`, `allowed_absent_prefixes`). When `baseline_goal_doc` is given,
    `device-trust` must be canonically identical to the baseline's (the pilot never changes trust).

    `ledger_dests` (`(dest_path, owner, domain)` of every managed-links ledger row) bounds the SWEEP: `apply-user` unlinks a
    ledger destination the active goal no longer declares, without that destination ever appearing in the goal. Each one is
    therefore evaluated as a REMOVAL (`state: "absent"`) of a SYMLINK under the same home / E9 floor / `allowed_dest_prefixes` /
    `allowed_absent_prefixes` rules; its recorded owner must be empty or the pinned `owner_user`, its `domain` must be in
    `allowed_domains` and `symlink` must be in `allowed_kinds` (`domain_not_allowed` / `kind_not_allowed`, fail closed on a
    missing domain).

    `claim_dests` (`(dest_path, owner, domain, expected_kind, entry_kind)` of every interrupted claim slot) bounds claim RECOVERY:
    reconciliation can RESTORE the claimed leaf at `dest_path`, which is a PRESENT write at a destination neither the active
    goal nor the ledger need name. Each is evaluated as a present write (`allowed_absent_prefixes` never authorizes it:
    `dest_absent_only`) with the same owner / domain checks, and its kind (`reg` -> `file`; `symlink` and
    `managed_gen_symlink` -> `symlink`; anything else fails closed) must be in `allowed_kinds`. So must the ACTUAL no-follow
    kind of the slot's `entry` leaf (`entry_kind`: `file` or `symlink`, as the read-only inspector observed it): recovery
    renames whatever sits there back into the home, so a slot recorded `reg` whose `entry` is a symlink (or the reverse) is
    refused as `kind_not_allowed` on either kind, and a missing/unknown `entry_kind` fails closed.
    """
    out: list[PilotViolation] = []

    def add(code: str, where: str, detail: str = "") -> None:
        if len(out) < PILOT_MAX_VIOLATIONS:
            out.append(PilotViolation(code, _bounded(where), _bounded(detail)))

    if not isinstance(allowlist, PilotAllowlist):
        return [PilotViolation("allowlist_invalid", "allowlist", "not a PilotAllowlist")]
    if allowlist.host_id != host_id:
        add("host_id_mismatch", "host_id", "the pinned allowlist names a different host")
    # `goal_doc=None` WITH a ledger and/or claim bound evaluates ONLY those bounds (a state with no readable active generation
    # still has a sweep ledger and interrupted claims that the allowlist must bound); without a bound it is a malformed goal.
    bounds_only = goal_doc is None and (ledger_dests is not None or claim_dests is not None)
    domains: Any
    if bounds_only:
        domains = {}
    else:
        if not isinstance(goal_doc, dict):
            add("goal_malformed", "goal", "goal is not an object")
            return out
        sv = goal_doc.get("schema_version")
        if not _is_exact_int(sv) or sv != 11:
            add("goal_not_v11", "schema_version", "the pilot only accepts schema_version 11 goals")
        if host_key is not None and goal_doc.get("host") != host_key:
            add("goal_host_mismatch", "host", "goal host differs from the device host key")
        domains = goal_doc.get("domains")
        if not isinstance(domains, dict):
            add("goal_malformed", "domains", "domains is not an object")
            return out

    resolver = pw_dir_resolver if pw_dir_resolver is not None else default_os_pw_dir_resolver
    home = _pilot_home_norm(resolver(allowlist.owner_user))
    if home is None:
        add("owner_home_unresolved", "owner_user", "owner home directory is not a resolvable non-system directory")
    dest_specs = [_canonical_casefold(p) for p in allowlist.allowed_dest_prefixes]
    absent_specs = [_canonical_casefold(p) for p in allowlist.allowed_absent_prefixes]
    writer_specs = [_pilot_split_pattern(p) for p in allowlist.allowed_writer_patterns]
    allowed_domains = frozenset(allowlist.allowed_domains)
    allowed_kinds = frozenset(allowlist.allowed_kinds)

    if bounds_only:
        pass
    elif "device-trust" not in domains:
        add("trust_domain_missing", "device-trust", "the goal carries no device-trust domain")
    elif baseline_goal_doc is not None:
        base_domains = baseline_goal_doc.get("domains") if isinstance(baseline_goal_doc, dict) else None
        base_trust = _pilot_canonical_json(base_domains.get("device-trust")) if isinstance(base_domains, dict) else None
        if base_trust is None or base_trust != _pilot_canonical_json(domains["device-trust"]):
            add("device_trust_changed", "device-trust", "the pilot never changes the trust root")

    def home_rel(path: str, where: str) -> str | None:
        if home is None:
            return None
        if is_darwin_unresolved_alias(path):
            add("dest_alias", where, "unresolved Darwin alias prefix")
            return None
        norm = darwin_norm_key(path)
        base = norm[:-1] if norm.endswith("*") else norm
        if not base.startswith(home + "/"):
            add("dest_outside_owner_home", where, "destination is not below the pinned owner's home")
            return None
        return norm[len(home) + 1 :]

    def covered(rel: str, specs: list[str]) -> bool:
        return any(_pilot_segment_covers(s, rel) for s in specs)

    def check_path(path: Any, where: str, state: str) -> None:
        """A managed `file` / `symlink` destination."""
        if not is_valid_non_root_abs_path(path) or unicodedata.normalize("NFC", path) != path:
            add("goal_malformed", where, "destination is not a valid NFC absolute path")
            return
        rel = home_rel(path, where)
        if rel is None:
            return
        if _pilot_floor_hit(rel):
            add("dest_privileged_home_path", where, "destination is on the validator-held privileged home floor (E9)")
        elif covered(rel, dest_specs):
            return
        elif covered(rel, absent_specs):
            if state != "absent":
                add("dest_absent_only", where, "a removal-only destination can only be removed, never present")
        else:
            add("dest_not_allowlisted", where, "destination is not below any allowed prefix")

    def check_writer(key: Any, where: str) -> None:
        """A `link-writer` reservation: only direct-child writer patterns cover it."""
        if not is_valid_link_writer_key(key) or unicodedata.normalize("NFC", key) != key:
            add("goal_malformed", where, "link-writer key is not a valid NFC absolute path or trailing glob")
            return
        rel = home_rel(key, where)
        if rel is None:
            return
        is_glob = rel.endswith("*")
        parent, _, base = (rel[:-1] if is_glob else rel).rpartition("/")
        if not parent or (is_glob and not base):
            add("link_writer_escape", where, "link-writer glob has no bounded parent and stem")
        elif is_glob and _pilot_glob_floor_hit(parent, base):
            add("dest_privileged_home_path", where, "link-writer glob can match the privileged home floor (E9)")
        elif not is_glob and _pilot_floor_hit(rel):
            add("dest_privileged_home_path", where, "destination is on the validator-held privileged home floor (E9)")
        elif not any(parent == wp and base.startswith(ws) for wp, ws in writer_specs):
            add("link_writer_escape", where, "link-writer is not covered by an allowed writer pattern")

    for dom_name, dom in domains.items():
        if dom_name == "device-trust":
            continue
        dwhere = f"domains/{dom_name}"
        # A coverage-only domain (no entries, e.g. `supervision: deliberately-unmanaged`) writes nothing, so it needs no allowance;
        # a reserved name is refused regardless, and any domain that carries entries must be allowed.
        has_entries = isinstance(dom, dict) and bool(dom.get("entries"))
        if (
            not isinstance(dom_name, str)
            or dom_name in PILOT_RESERVED_DOMAINS
            or (has_entries and dom_name not in allowed_domains)
        ):
            add("domain_not_allowed", dwhere, "domain is not in allowed_domains")
        if not isinstance(dom, dict):
            add("goal_malformed", dwhere, "domain is not an object")
            continue
        entries = dom.get("entries")
        if entries is None:
            continue
        if not isinstance(entries, dict):
            add("goal_malformed", dwhere, "entries is not an object")
            continue
        for kind, bucket in entries.items():
            kwhere = f"{dwhere}/{kind}"
            if not isinstance(kind, str) or kind not in allowed_kinds:
                add("kind_not_allowed", kwhere, "kind is not in allowed_kinds")
                continue
            if not isinstance(bucket, dict):
                add("goal_malformed", kwhere, "kind bucket is not an object")
                continue
            for key, body in bucket.items():
                ewhere = f"{kwhere}/{key}"
                if kind == "artifact-tree":
                    continue
                if kind == "link-writer":
                    check_writer(key, ewhere)
                    continue
                if not isinstance(body, dict):
                    add("goal_malformed", ewhere, "entry is not an object")
                    check_path(key, ewhere, "present")
                    continue
                state = body.get("state")
                if state not in ("present", "absent"):
                    add("goal_malformed", ewhere, "entry state is neither present nor absent")
                check_path(key, ewhere, "absent" if state == "absent" else "present")
                if state != "present":
                    continue
                if body.get("owner") != allowlist.owner_user:
                    add("owner_mismatch", ewhere, "entry owner is not the pinned owner_user")
                if kind == "symlink":
                    target = body.get("target")
                    if isinstance(target, dict) and "dev_path" in target:
                        add("symlink_dev_path_target", ewhere, "a mutable live-checkout dev_path target (E2)")
                    elif not (isinstance(target, dict) and set(target) == {"tree", "relpath"}):
                        add("goal_malformed", ewhere, "symlink target is not a {tree, relpath} object")
    for row_dest, row_owner, row_domain in ledger_dests or ():
        lwhere = f"managed-links/{row_dest}"
        check_path(row_dest, lwhere, "absent")
        if row_owner not in ("", allowlist.owner_user):
            add("owner_mismatch", lwhere, "ledger row owner is not the pinned owner_user")
        if "symlink" not in allowed_kinds:
            add("kind_not_allowed", lwhere, "a ledger sweep unlinks a symlink, which is not in allowed_kinds")
        if not isinstance(row_domain, str) or row_domain not in allowed_domains:
            add("domain_not_allowed", lwhere, "ledger row domain is not in allowed_domains")
    claim_kind_map = {"reg": "file", "symlink": "symlink", "managed_gen_symlink": "symlink"}
    for claim_row in claim_dests or ():
        claim_dest, claim_owner, claim_domain, claim_kind = claim_row[:4]
        claim_entry_kind = claim_row[4] if len(claim_row) > 4 else None
        cwhere = f"claims/{claim_dest}"
        check_path(claim_dest, cwhere, "present")
        if claim_owner not in ("", allowlist.owner_user):
            add("owner_mismatch", cwhere, "claim owner is not the pinned owner_user")
        if not isinstance(claim_domain, str) or claim_domain not in allowed_domains:
            add("domain_not_allowed", cwhere, "claim domain is not in allowed_domains")
        mapped_kind = claim_kind_map.get(claim_kind) if isinstance(claim_kind, str) else None
        if mapped_kind is None or mapped_kind not in allowed_kinds:
            add("kind_not_allowed", cwhere, "claim kind is missing or not in allowed_kinds")
        elif claim_entry_kind not in ("file", "symlink") or claim_entry_kind not in allowed_kinds:
            # the recorded kind passed: the object recovery would actually restore (the slot's `entry` leaf) must pass too
            add("kind_not_allowed", cwhere, "the claim's actual entry kind is missing or not in allowed_kinds")
    return out


# ---------------------------------------------------------------------------
# Delegated AI Decisions: Default-On Plain-English Safeguard Policy (2026-12-18)
# ---------------------------------------------------------------------------
#
# Operator rulings (2026-12-18, `fiefd` docs/06 §6 row 19 / PR #31):
#   1. Timing: fold delegated AI decisions + default-on safeguards into the U2 pilot now.
#   2. Design (Design A): distinct owner-enrolled AI `covered-signer` key via Schema v11
#      `standing-enrollment` / `standing-application`, device-pinned validator-enforced default-on
#      plain-English Safeguard Policy (4 categories), owner-signed per-category opt-out, persistent
#      `doctor` indicator. No schema bump (`schema_version` stays 11).
#   3. Floor: governance (enrolling/widening grants, turning safeguards off) and R1/R7
#      (`trust_or_policy_boundary`: `device-trust`, `policy-tree`, schema bumps) stay permanently
#      owner-authenticated and are NEVER AI self-approved; disabling `destructive_delete_or_overwrite`
#      or `privilege_or_persistence_surface` requires explicit R9 same-UID/root disclosure.

SAFEGUARD_TRUST_OR_POLICY = "trust_or_policy_boundary"
SAFEGUARD_DESTRUCTIVE = "destructive_delete_or_overwrite"
SAFEGUARD_PRIVILEGE_SURFACE = "privilege_or_persistence_surface"
SAFEGUARD_MASS_BLAST_RADIUS = "mass_blast_radius"

SAFEGUARD_CATEGORIES: tuple[str, ...] = (
    SAFEGUARD_DESTRUCTIVE,
    SAFEGUARD_MASS_BLAST_RADIUS,
    SAFEGUARD_PRIVILEGE_SURFACE,
    SAFEGUARD_TRUST_OR_POLICY,
)
SAFEGUARD_NON_OPTOUTABLE_CATEGORIES: frozenset[str] = frozenset({SAFEGUARD_TRUST_OR_POLICY})
SAFEGUARD_OPTOUTABLE_CATEGORIES: tuple[str, ...] = (
    SAFEGUARD_DESTRUCTIVE,
    SAFEGUARD_MASS_BLAST_RADIUS,
    SAFEGUARD_PRIVILEGE_SURFACE,
)
SAFEGUARD_R9_CATEGORIES: frozenset[str] = frozenset({SAFEGUARD_DESTRUCTIVE, SAFEGUARD_PRIVILEGE_SURFACE})

SAFEGUARD_DEFAULT_MAX_CHANGED_ENTRIES = 10
SAFEGUARD_DEFAULT_MAX_CHANGED_DOMAINS = 2
SAFEGUARD_MAX_CHANGED_ENTRIES_CAP = 1000
SAFEGUARD_MAX_CHANGED_DOMAINS_CAP = 64
SAFEGUARD_MAX_POLICY_BYTES = 4096
SAFEGUARD_MAX_TRIGGERS = 64
SAFEGUARD_POLICY_KEYS: tuple[str, ...] = (
    "disabled_categories",
    "max_changed_domains",
    "max_changed_entries",
    "r9_disclosure_acknowledged",
)
SAFEGUARD_R9_DISCLOSURE_TEXT = (
    "R9 DISCLOSURE: Disabling destructive or privilege/persistence safeguards allows an enrolled "
    "covered-signer (AI) key to delete/overwrite files or write startup, shell, hook, or root-equivalent "
    "surfaces. Code executed from an earlier approved change runs with full user/root privileges and can "
    "alter state, the validator, or trust files outside the approval protocol; later revocation or expiry "
    "stops only future approvals, never prior code or data loss."
)
SAFEGUARD_R9_DISCLOSURE_SHA256 = hashlib.sha256(SAFEGUARD_R9_DISCLOSURE_TEXT.encode("utf-8")).hexdigest()
SAFEGUARD_UPDATE_DOMAIN_SEP = "tendcf-safeguard-policy-update-v1\n"
SAFEGUARD_UPDATE_KIND = "safeguard-policy-update"
SAFEGUARD_UPDATE_MAX_BYTES = 16384
SAFEGUARD_UPDATE_BASE_KEYS: frozenset[str] = frozenset(
    {
        "host",
        "host_id",
        "issued_at",
        "kind",
        "nonce",
        "safeguard_policy",
        "sig_alg",
        "signature",
        "signer",
    }
)
SAFEGUARD_UPDATE_ALLOWED_KEYS: frozenset[str] = SAFEGUARD_UPDATE_BASE_KEYS | frozenset({"r9_disclosure_sha256"})

_COVERAGE_RANK: dict[str, int] = {
    "undeclared": 0,
    "deliberately-unmanaged": 1,
    "not-yet-migrated": 2,
    "comprehensive": 3,
}


class SafeguardPolicyError(ValueError):
    """Raised for a malformed or floor-violating `SafeguardPolicy` document (fail closed)."""


@dataclasses.dataclass(frozen=True)
class SafeguardPolicy:
    """Device-pinned delegated-decision Safeguard Policy (`device-config.json` `safeguard_policy`)."""

    disabled_categories: tuple[str, ...] = ()
    max_changed_entries: int = SAFEGUARD_DEFAULT_MAX_CHANGED_ENTRIES
    max_changed_domains: int = SAFEGUARD_DEFAULT_MAX_CHANGED_DOMAINS
    r9_disclosure_acknowledged: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.disabled_categories, tuple) or not all(
            isinstance(c, str) for c in self.disabled_categories
        ):
            raise SafeguardPolicyError("disabled_categories must be a tuple of strings")
        if list(self.disabled_categories) != sorted(set(self.disabled_categories)):
            raise SafeguardPolicyError("disabled_categories must be sorted and unique")
        for cat in self.disabled_categories:
            if cat in SAFEGUARD_NON_OPTOUTABLE_CATEGORIES:
                raise SafeguardPolicyError(
                    f"{cat!r} is part of the permanently owner-authenticated floor (R1/R7) and cannot be disabled"
                )
            if cat not in SAFEGUARD_OPTOUTABLE_CATEGORIES:
                raise SafeguardPolicyError(
                    f"unknown safeguard category {cat!r}; opt-outable categories are {list(SAFEGUARD_OPTOUTABLE_CATEGORIES)}"
                )
        if not _is_exact_int(self.max_changed_entries) or not 1 <= self.max_changed_entries <= SAFEGUARD_MAX_CHANGED_ENTRIES_CAP:
            raise SafeguardPolicyError(
                f"max_changed_entries must be an integer in 1..{SAFEGUARD_MAX_CHANGED_ENTRIES_CAP}"
            )
        if not _is_exact_int(self.max_changed_domains) or not 1 <= self.max_changed_domains <= SAFEGUARD_MAX_CHANGED_DOMAINS_CAP:
            raise SafeguardPolicyError(
                f"max_changed_domains must be an integer in 1..{SAFEGUARD_MAX_CHANGED_DOMAINS_CAP}"
            )
        if type(self.r9_disclosure_acknowledged) is not bool:
            raise SafeguardPolicyError("r9_disclosure_acknowledged must be a JSON boolean")
        r9_disabled = any(cat in SAFEGUARD_R9_CATEGORIES for cat in self.disabled_categories)
        if r9_disabled and not self.r9_disclosure_acknowledged:
            raise SafeguardPolicyError(
                "disabling destructive_delete_or_overwrite or privilege_or_persistence_surface requires "
                "explicit r9_disclosure_acknowledged=true"
            )
        if not r9_disabled and self.r9_disclosure_acknowledged:
            raise SafeguardPolicyError(
                "r9_disclosure_acknowledged must be false when no R9 safeguard category is disabled"
            )
        if len(self.canonical_bytes()) > SAFEGUARD_MAX_POLICY_BYTES:
            raise SafeguardPolicyError(f"canonical safeguard_policy exceeds {SAFEGUARD_MAX_POLICY_BYTES} bytes")

    @property
    def opt_out_active(self) -> bool:
        return bool(self.disabled_categories)

    @property
    def r9_disclosure_active(self) -> bool:
        return any(cat in SAFEGUARD_R9_CATEGORIES for cat in self.disabled_categories)

    def to_dict(self) -> dict[str, Any]:
        return {
            "disabled_categories": list(self.disabled_categories),
            "max_changed_domains": self.max_changed_domains,
            "max_changed_entries": self.max_changed_entries,
            "r9_disclosure_acknowledged": self.r9_disclosure_acknowledged,
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    def doctor_summary(self) -> dict[str, Any]:
        """Structured persistent indicator for `doctor` reports (never leaks host secrets)."""
        custom_limits = (
            self.max_changed_entries != SAFEGUARD_DEFAULT_MAX_CHANGED_ENTRIES
            or self.max_changed_domains != SAFEGUARD_DEFAULT_MAX_CHANGED_DOMAINS
        )
        if self.opt_out_active:
            cats = ", ".join(self.disabled_categories)
            r9_note = " (R9 same-UID/root disclosure acknowledged)" if self.r9_disclosure_active else ""
            indicator = f"SAFEGUARD OPT-OUT ACTIVE: owner disabled {cats}{r9_note}"
        elif custom_limits:
            indicator = (
                "All safeguard categories enabled; configured limits apply "
                f"(max_changed_entries={self.max_changed_entries}, max_changed_domains={self.max_changed_domains})"
            )
        else:
            indicator = "All default safeguards enforced"
        return {
            "enforced": True,
            "opt_out_active": self.opt_out_active,
            "disabled_categories": list(self.disabled_categories),
            "max_changed_entries": self.max_changed_entries,
            "max_changed_domains": self.max_changed_domains,
            "r9_disclosure_active": self.r9_disclosure_active,
            "indicator": indicator,
        }

    @classmethod
    def from_doc(cls, doc: Any) -> "SafeguardPolicy":
        if not isinstance(doc, dict) or set(doc.keys()) != set(SAFEGUARD_POLICY_KEYS):
            raise SafeguardPolicyError(f"safeguard_policy must be an object with exact keys {list(SAFEGUARD_POLICY_KEYS)}")
        disabled = doc["disabled_categories"]
        if not isinstance(disabled, list) or not all(isinstance(c, str) for c in disabled):
            raise SafeguardPolicyError("disabled_categories must be a JSON array of strings")
        return cls(
            disabled_categories=tuple(disabled),
            max_changed_entries=doc["max_changed_entries"],
            max_changed_domains=doc["max_changed_domains"],
            r9_disclosure_acknowledged=doc["r9_disclosure_acknowledged"],
        )

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> "SafeguardPolicy":
        if not isinstance(raw, (bytes, bytearray)) or not 2 <= len(raw) <= SAFEGUARD_MAX_POLICY_BYTES:
            raise SafeguardPolicyError(f"safeguard_policy must be 2..{SAFEGUARD_MAX_POLICY_BYTES} bytes")

        def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for k, v in pairs:
                if k in out:
                    raise SafeguardPolicyError("safeguard_policy holds a duplicate key")
                out[k] = v
            return out

        def _no_constant(_name: str) -> Any:
            raise SafeguardPolicyError("safeguard_policy holds a non-finite number")

        try:
            doc = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_no_dupes, parse_constant=_no_constant)
        except SafeguardPolicyError:
            raise
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise SafeguardPolicyError("safeguard_policy is not valid UTF-8 JSON") from exc
        return cls.from_doc(doc)


@dataclasses.dataclass(frozen=True)
class SafeguardTrigger:
    """One deterministic plain-English safeguard finding evaluated on the device."""

    category: str
    code: str
    where: str
    plain_english: str

    def to_doc(self) -> dict[str, str]:
        return {
            "category": self.category,
            "code": self.code,
            "where": self.where,
            "plain_english": self.plain_english,
        }


@dataclasses.dataclass(frozen=True)
class SafeguardEvaluation:
    blocking: tuple[SafeguardTrigger, ...]
    suppressed: tuple[SafeguardTrigger, ...]
    disabled_categories: tuple[str, ...]
    total_blocking_count: int = 0
    total_suppressed_count: int = 0

    def __post_init__(self) -> None:
        if self.total_blocking_count < len(self.blocking):
            object.__setattr__(self, "total_blocking_count", len(self.blocking))
        if self.total_suppressed_count < len(self.suppressed):
            object.__setattr__(self, "total_suppressed_count", len(self.suppressed))

    @property
    def blocking_truncated(self) -> bool:
        return self.total_blocking_count > len(self.blocking)

    @property
    def delegated_auto_apply_allowed(self) -> bool:
        return self.total_blocking_count == 0 and len(self.blocking) == 0

    def to_doc(self) -> dict[str, Any]:
        return {
            "delegated_auto_apply_allowed": self.delegated_auto_apply_allowed,
            "disabled_categories": list(self.disabled_categories),
            "blocking": [t.to_doc() for t in self.blocking],
            "suppressed": [t.to_doc() for t in self.suppressed],
            "total_blocking_count": self.total_blocking_count,
            "blocking_truncated": self.blocking_truncated,
        }


def canonical_safeguard_update_payload(doc: Mapping[str, Any]) -> bytes:
    """Return domain-separated canonical bytes signed by an authoritative owner key for a safeguard policy update."""
    if not isinstance(doc, Mapping):
        raise SafeguardPolicyError("safeguard policy update record must be an object")
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    body = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return SAFEGUARD_UPDATE_DOMAIN_SEP.encode("ascii") + body


def evaluate_safeguards(
    diff: Mapping[str, Any],
    *,
    policy: SafeguardPolicy | None = None,
    baseline_goal: Mapping[str, Any] | None = None,
    proposed_goal: Mapping[str, Any] | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    extra_state_dirs: Collection[str] = (),
) -> SafeguardEvaluation:
    """Deterministically evaluate default-on safeguards on a device-recomputed authoritative diff.

    `trust_or_policy_boundary` triggers are ALWAYS blocking (never suppressible, floor ruling #3),
    and are evaluated first so they can never be displaced by trigger-count caps.
    Triggers in opt-outable categories block unless explicitly listed in `policy.disabled_categories`.
    """
    if not isinstance(diff, Mapping):
        raise SafeguardPolicyError("authoritative diff must be a mapping")
    eff_policy = policy if policy is not None else SafeguardPolicy()
    disabled = set(eff_policy.disabled_categories) - SAFEGUARD_NON_OPTOUTABLE_CATEGORIES
    floor_blocking: list[SafeguardTrigger] = []
    opt_blocking: list[SafeguardTrigger] = []
    suppressed: list[SafeguardTrigger] = []
    total_floor_blocking = 0
    total_opt_blocking = 0
    total_suppressed = 0

    def record(category: str, code: str, where: str, plain_english: str) -> None:
        nonlocal total_floor_blocking, total_opt_blocking, total_suppressed
        trig = SafeguardTrigger(category=category, code=code, where=where, plain_english=plain_english)
        if category in SAFEGUARD_NON_OPTOUTABLE_CATEGORIES:
            total_floor_blocking += 1
            if len(floor_blocking) < SAFEGUARD_MAX_TRIGGERS:
                floor_blocking.append(trig)
        elif category in disabled:
            total_suppressed += 1
            if len(suppressed) < SAFEGUARD_MAX_TRIGGERS:
                suppressed.append(trig)
        else:
            total_opt_blocking += 1
            if len(opt_blocking) < SAFEGUARD_MAX_TRIGGERS:
                opt_blocking.append(trig)

    if "version_bump" in diff:
        vb = diff["version_bump"]
        if vb is not None:
            if not isinstance(vb, Mapping):
                raise SafeguardPolicyError("diff version_bump must be a mapping")
            record(
                SAFEGUARD_TRUST_OR_POLICY,
                "schema_version_bump",
                "$",
                "Changes the goal-file schema version (requires direct owner approval).",
            )

    cov_changes = diff.get("coverage_changes")
    if cov_changes is not None and not isinstance(cov_changes, Mapping):
        raise SafeguardPolicyError("diff coverage_changes must be a mapping")
    hunks = diff.get("hunks")
    if hunks is not None and not isinstance(hunks, Mapping):
        raise SafeguardPolicyError("diff hunks must be a mapping")

    changed_domains: set[str] = set()
    changed_entries = 0

    def _domain_order(mapping: Mapping[str, Any]) -> list[str]:
        keys = sorted(mapping.keys())
        if "device-trust" in keys:
            keys.remove("device-trust")
            keys.insert(0, "device-trust")
        return keys

    for dom_name in _domain_order(cov_changes or {}):
        cc = (cov_changes or {})[dom_name]
        if not isinstance(dom_name, str) or not isinstance(cc, Mapping):
            raise SafeguardPolicyError("malformed coverage_changes entry")
        changed_domains.add(dom_name)
        if dom_name == "device-trust":
            record(
                SAFEGUARD_TRUST_OR_POLICY,
                "device_trust_coverage_change",
                f"domains/{dom_name}",
                "Changes coverage of the device-trust domain (requires direct owner approval).",
            )
        old_rank = _COVERAGE_RANK.get(str(cc.get("old", "")), -1)
        new_rank = _COVERAGE_RANK.get(str(cc.get("new", "")), -1)
        if old_rank < 0 or new_rank < 0 or new_rank < old_rank:
            record(
                SAFEGUARD_DESTRUCTIVE,
                "coverage_retreat",
                f"domains/{dom_name}",
                f"Reduces management coverage for domain '{dom_name}' ({cc.get('old')} -> {cc.get('new')}).",
            )

    base_dict = dict(baseline_goal) if isinstance(baseline_goal, Mapping) else None
    prop_dict = dict(proposed_goal) if isinstance(proposed_goal, Mapping) else None

    for dom_name in _domain_order(hunks or {}):
        dom_hunks = (hunks or {})[dom_name]
        if not isinstance(dom_name, str) or not isinstance(dom_hunks, Mapping):
            raise SafeguardPolicyError("malformed domain hunks entry")
        changed_domains.add(dom_name)
        if dom_name == "device-trust":
            record(
                SAFEGUARD_TRUST_OR_POLICY,
                "device_trust_change",
                "domains/device-trust",
                "Modifies device trust-root keys, roles, or supervisor configuration (requires direct owner approval).",
            )
        for kind_name, kind_hunks in sorted(dom_hunks.items()):
            if not isinstance(kind_name, str) or not isinstance(kind_hunks, Mapping):
                raise SafeguardPolicyError("malformed kind hunks entry")
            for eid, hbody in sorted(kind_hunks.items()):
                if not isinstance(eid, str) or not isinstance(hbody, Mapping):
                    raise SafeguardPolicyError("malformed hunk entry")
                changed_entries += 1
                where = f"{dom_name}/{kind_name}/{eid}"
                old_obj = hbody.get("old")
                new_obj = hbody.get("new")

                if kind_name == "policy-tree":
                    record(
                        SAFEGUARD_TRUST_OR_POLICY,
                        "policy_tree_change",
                        where,
                        "Modifies the device policy tree (requires direct owner approval).",
                    )
                    continue

                if dom_name == "device-trust":
                    continue

                if new_obj is None or (isinstance(new_obj, Mapping) and new_obj.get("state") == "absent"):
                    record(
                        SAFEGUARD_DESTRUCTIVE,
                        "entry_removal",
                        where,
                        f"Deletes or removes managed {kind_name} entry '{eid}' in domain '{dom_name}'.",
                    )

                if kind_name in ("file", "symlink"):
                    if isinstance(new_obj, Mapping) and new_obj.get("conflict_policy") == "overwrite":
                        record(
                            SAFEGUARD_DESTRUCTIVE,
                            "conflict_overwrite",
                            where,
                            f"Overwrites existing {kind_name} at '{eid}' without conflict refusal.",
                        )
                    owners_to_check: list[str | None] = []
                    if isinstance(new_obj, Mapping) and new_obj.get("state") != "absent":
                        owners_to_check.append(new_obj.get("owner") if isinstance(new_obj.get("owner"), str) else None)
                    if isinstance(old_obj, Mapping) and old_obj.get("state") != "absent":
                        owners_to_check.append(old_obj.get("owner") if isinstance(old_obj.get("owner"), str) else None)
                    val_state_hit = any(
                        is_validator_state_path(
                            eid,
                            owner=own,
                            pw_dir_resolver=pw_dir_resolver,
                            extra_state_dirs=extra_state_dirs,
                        )
                        for own in (*owners_to_check, None)
                    )
                    if val_state_hit:
                        record(
                            SAFEGUARD_TRUST_OR_POLICY,
                            "validator_state_path",
                            where,
                            f"Targets validator state or trust storage path ('{eid}'; requires direct owner approval).",
                        )
                        continue
                    priv_hit = False
                    if not owners_to_check:
                        priv_hit = _is_path_on_privileged_surface(
                            eid, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
                        )
                    else:
                        for own in owners_to_check:
                            if is_privileged_path(
                                eid,
                                owner=own,
                                pw_dir_resolver=pw_dir_resolver,
                                extra_state_dirs=extra_state_dirs,
                            ):
                                priv_hit = True
                                break
                    if priv_hit:
                        record(
                            SAFEGUARD_PRIVILEGE_SURFACE,
                            "privileged_path",
                            where,
                            f"Touches a privileged system, credential, shell, hook, or startup path ('{eid}').",
                        )
                elif kind_name == "link-writer":
                    if is_validator_state_link_writer_key(
                        eid, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
                    ):
                        record(
                            SAFEGUARD_TRUST_OR_POLICY,
                            "validator_state_link_writer",
                            where,
                            f"Modifies a link-writer reservation intersecting validator state or trust storage ('{eid}'; requires direct owner approval).",
                        )
                    elif is_privileged_link_writer_key(
                        eid, pw_dir_resolver=pw_dir_resolver, extra_state_dirs=extra_state_dirs
                    ):
                        record(
                            SAFEGUARD_PRIVILEGE_SURFACE,
                            "privileged_link_writer",
                            where,
                            f"Modifies a link-writer reservation covering a privileged or startup surface ('{eid}').",
                        )
                elif kind_name == "artifact-tree":
                    if base_dict is None or prop_dict is None:
                        record(
                            SAFEGUARD_PRIVILEGE_SURFACE,
                            "artifact_tree_unverified_privilege",
                            where,
                            f"Modifies artifact-tree '{eid}' without baseline/proposed context to verify target privilege.",
                        )
                    elif tree_backs_validator_state_path(
                        dom_name,
                        eid,
                        base_dict,
                        prop_dict,
                        pw_dir_resolver=pw_dir_resolver,
                        extra_state_dirs=extra_state_dirs,
                    ):
                        record(
                            SAFEGUARD_TRUST_OR_POLICY,
                            "validator_state_artifact_tree",
                            where,
                            f"Modifies artifact-tree '{eid}' backing a validator state or trust storage symlink (requires direct owner approval).",
                        )
                    elif tree_backs_privileged_path(
                        dom_name,
                        eid,
                        base_dict,
                        prop_dict,
                        pw_dir_resolver=pw_dir_resolver,
                        extra_state_dirs=extra_state_dirs,
                    ):
                        record(
                            SAFEGUARD_PRIVILEGE_SURFACE,
                            "privileged_artifact_tree",
                            where,
                            f"Modifies artifact-tree '{eid}' backing a privileged or startup symlink.",
                        )
                else:
                    record(
                        SAFEGUARD_PRIVILEGE_SURFACE,
                        "privileged_kind",
                        where,
                        f"Modifies a privileged resource kind ('{kind_name}') in domain '{dom_name}'.",
                    )

    if changed_entries > eff_policy.max_changed_entries:
        record(
            SAFEGUARD_MASS_BLAST_RADIUS,
            "entry_count_exceeded",
            "$",
            f"Changes {changed_entries} entries in one release (limit: {eff_policy.max_changed_entries}).",
        )
    if len(changed_domains) > eff_policy.max_changed_domains:
        record(
            SAFEGUARD_MASS_BLAST_RADIUS,
            "domain_count_exceeded",
            "$",
            f"Changes {len(changed_domains)} domains in one release (limit: {eff_policy.max_changed_domains}).",
        )

    blocking = [*floor_blocking, *opt_blocking][:SAFEGUARD_MAX_TRIGGERS]
    return SafeguardEvaluation(
        blocking=tuple(blocking),
        suppressed=tuple(suppressed),
        disabled_categories=eff_policy.disabled_categories,
        total_blocking_count=total_floor_blocking + total_opt_blocking,
        total_suppressed_count=total_suppressed,
    )
