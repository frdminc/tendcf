"""Schema v11 user-scope Site Model authoring, conflict proofs, and artifact packager (frdminc/tendcf#156 PR C).

Compiles optional `user-scope.yml` (private + composed foreign inputs) into
Schema v11 goal-file domains (`artifact-tree`, `file`, `symlink`, `link-writer`)
and content-addressed release artifacts (`targets/blobs/sha256-<hex>` and
deterministic raw-USTAR `targets/trees/sha256-<hex>.tar`).

Security & correctness invariants:
  - Darwin-first State 1 gating: refuses any user-scope entry selected on a
    non-`macos` or non-`launchd` host rather than emitting partial maps.
  - Zero `$HOME` or `~` interpolation: per-host destinations resolve strictly
    from explicit host user inventory (`HostSpec.users` / `--user-home` /
    `fleet.yml users`) or literal canonical `abs_path`.
  - Exact Darwin comparison key parity with `tools/v11_contract.py`:
    `toNFC(toCasefold(toNFD(path)))`, `/System/Volumes/Data` firmlink strip,
    `/private/{etc,var,tmp}` alias normalization, forbidden `/System/Volumes/Data`,
    `/Volumes`, and `/.vol` prefixes, forbidden embedded `sha256:`/`ed25519:`
    trust literals, and full cross-domain disjointness across `file`, `symlink`,
    and `link-writer` entries (including proper ancestor/descendant overlap).
  - Zero-TOCTOU content packaging:
    - Pinned foreign inputs (`site.lock` + `input_cache`) read `source` blobs
      and `source_dir` trees exclusively from the single-pass Git-tree-verified
      in-memory snapshot (`UserScopeSource.memory_files`).
    - Local site and dev-override sources open every directory component with
      `O_DIRECTORY | O_NOFOLLOW` and every leaf with `O_RDONLY | O_NOFOLLOW |
      O_NONBLOCK` + `fstat(S_ISREG)`, capping blob size at 16 MiB and USTAR tree
      archives at 512 MiB / 65,536 files.
  - Byte-level USTAR parity with `tools/v11_device_stage4.py`:
    uncompressed `tarfile.USTAR_FORMAT` (zero PAX/GNU extensions), regular files
    and directories only, `uid=0/gid=0/mtime=0`, modes strictly `0o555` (dirs)
    and `0o755`/`0o644` (files, zero setuid/setgid/sticky/world-write), NFC and
    Darwin case-insensitive path uniqueness across all files and parent dirs,
    and compile-time verification that every `symlink.target.relpath` exists in
    its referenced `artifact-tree`.
"""

from __future__ import annotations

from bisect import bisect_right
import hashlib
import io
import os
import re
import secrets
import stat
import tarfile
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .sitemodel import Document

MAX_FILE_BLOB_BYTES = 16 * 1024 * 1024  # 16 MiB (D3 / O-3)
MAX_TREE_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_RELEASE_V11_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MiB aggregate cap for unique v11 content artifacts
MAX_TREE_FILE_COUNT = 65536
MAX_TREE_MEMBERS = 65536  # parity with tools/v11_device_stage4.py MAX_TAR_MEMBERS
MAX_TREE_PATH_COMPONENTS = 64  # parity with tools/v11_device_stage4.py MAX_TAR_DEPTH
MAX_TREE_DEPTH = MAX_TREE_PATH_COMPONENTS

RESERVED_USER_DOMAINS: frozenset[str] = frozenset({"device-trust", "supervision"})
VALID_LINK_WRITERS: frozenset[str] = frozenset({"paseo", "homebrew", "mise", "apple", "third-party"})
VALID_CONFLICT_POLICIES: frozenset[str] = frozenset({"refuse", "backup", "overwrite"})

IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
UNIX_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]*\Z")
FILE_MODE_RE = re.compile(r"^0[0-7]{3}\Z")
EMBEDDED_TRUST_LITERAL_RE = re.compile(r"(?:ed25519|sha256):[0-9a-f]{64}", re.IGNORECASE)
NON_ROOT_ABS_PATH_RE = re.compile(
    r"^(?!.*/\.\.?(?:/|\Z))(?:/[^/\u0000-\u001f\u007f\ufffe\uffff]+)+\Z"
)
REL_PATH_RE = re.compile(
    r"^(?!.*(?:^|/)\.\.?(?:/|\Z))[^/\u0000-\u001f\u007f\ufffe\uffff]+(?:/[^/\u0000-\u001f\u007f\ufffe\uffff]+)*\Z"
)
LINK_WRITER_KEY_RE = re.compile(
    r"^(?!.*/\.\.?(?:/|\*|\Z))(?:/[^/*\u0000-\u001f\u007f\ufffe\uffff]+)+(?:\*)?\Z"
)
REL_LINK_WRITER_KEY_RE = re.compile(
    r"^(?!.*(?:^|/)\.\.?(?:/|\*|\Z))[^/*\u0000-\u001f\u007f\ufffe\uffff]+(?:/[^/*\u0000-\u001f\u007f\ufffe\uffff]+)*(?:\*)?\Z"
)

# Frozen Unicode 14.0.0 safe-assigned repertoire (exact parity with tools/v11_contract.py).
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


def find_unsafe_path_char(text: str) -> str | None:
    """Return the first codepoint outside the frozen Unicode 14.0.0 safe-assigned repertoire, else None."""
    for ch in text:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            continue
        idx = bisect_right(_UNICODE_14_SAFE_STARTS, cp) - 1
        if idx < 0 or cp > UNICODE_14_SAFE_RANGES[idx][1]:
            return f"U+{cp:04X} (outside Unicode 14.0 safe repertoire)"
    return None

DARWIN_DATA_VOLUME_PREFIX = "/system/volumes/data"
DARWIN_UNRESOLVED_ALIAS_PREFIXES: tuple[str, ...] = (
    "/system/volumes/data",
    "/volumes",
    "/.vol",
)


class UserScopeError(ValueError):
    """User-scope inventory, content packaging, or compilation error."""


@dataclass(frozen=True)
class HostUser:
    """Explicit per-host user inventory entry (`owner`, `group`, canonical `home`)."""

    owner: str
    group: str
    home: str

    def __post_init__(self) -> None:
        if not isinstance(self.owner, str) or not (1 <= len(self.owner) <= 32) or not UNIX_NAME_RE.match(self.owner):
            raise UserScopeError(f"invalid host user owner {self.owner!r} (expected POSIX unix_name)")
        if not isinstance(self.group, str) or not (1 <= len(self.group) <= 32) or not UNIX_NAME_RE.match(self.group):
            raise UserScopeError(f"invalid host user group {self.group!r} (expected POSIX unix_name)")
        err = validate_canonical_abs_path(self.home, label=f"home for user {self.owner!r}")
        if err is not None:
            raise UserScopeError(err)


@dataclass(frozen=True)
class UserScopeSource:
    """Pinned zero-TOCTOU source reader for `file.source` blobs and `artifact_tree.source_dir` trees."""

    label: str
    root_dir: Path | None = None
    root_fd: int | None = None
    memory_files: Mapping[str, tuple[int, bytes]] | None = None
    base_rel_prefix: str = ""


@dataclass(frozen=True)
class BuiltArtifactTree:
    """Deterministic raw-USTAR archive built from a verified source directory."""

    sha256_prefixed: str
    sha256_hex: str
    tar_bytes: bytes
    file_count: int
    total_bytes: int
    member_paths: frozenset[str]  # every regular file and directory relpath inside archive


@dataclass(frozen=True)
class CompiledUserScope:
    """Compiled Schema v11 user-scope domains + deduplicated content-addressed release targets."""

    domains: dict[str, dict[str, Any]] = field(default_factory=dict)
    blobs: dict[str, bytes] = field(default_factory=dict)  # "targets/blobs/sha256-<hex>" -> bytes
    trees: dict[str, bytes] = field(default_factory=dict)  # "targets/trees/sha256-<hex>.tar" -> bytes
    diagnostics: list[str] = field(default_factory=list)


def canonical_casefold(text: str) -> str:
    """Full Unicode canonical caseless closure matching `tools/v11_contract.py`."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def is_darwin_unresolved_alias(path: str) -> bool:
    norm = canonical_casefold(path)
    for pref in DARWIN_UNRESOLVED_ALIAS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def darwin_norm_key(path: str) -> str:
    """Canonical Darwin comparison key matching `tools/v11_contract.py`."""
    norm = canonical_casefold(path)
    if norm.startswith(DARWIN_DATA_VOLUME_PREFIX + "/"):
        norm = norm[len(DARWIN_DATA_VOLUME_PREFIX) :]
    for alias in ("/etc", "/var", "/tmp"):
        if norm == alias or norm.startswith(alias + "/"):
            return "/private" + norm
    return norm


def proper_ancestors(norm_path: str) -> list[str]:
    parts = norm_path.strip("/").split("/")
    out: list[str] = []
    cur = ""
    for part in parts[:-1]:
        cur = f"{cur}/{part}"
        out.append(cur)
    return out


def validate_canonical_abs_path(path: Any, *, label: str) -> str | None:
    if not isinstance(path, str) or not (1 <= len(path) <= 1024):
        return f"{label}: invalid non-root absolute path {path!r}"
    if not NON_ROOT_ABS_PATH_RE.match(path):
        return f"{label}: path {path!r} is not a valid canonical non-root absolute path"
    unsafe = find_unsafe_path_char(path)
    if unsafe is not None:
        return f"{label}: path {path!r} contains disallowed codepoint {unsafe}"
    if unicodedata.normalize("NFC", path) != path:
        return f"{label}: path {path!r} is not NFC-normalized"
    if is_darwin_unresolved_alias(path):
        return f"{label}: path {path!r} uses an unresolved Darwin alias prefix (/System/Volumes/Data, /Volumes, /.vol)"
    if EMBEDDED_TRUST_LITERAL_RE.search(path):
        return f"{label}: path {path!r} embeds a trust literal (sha256:/ed25519:)"
    return None


def validate_rel_path(rel: Any, *, label: str) -> str | None:
    if not isinstance(rel, str) or not (1 <= len(rel) <= 1024):
        return f"{label}: invalid relative path {rel!r}"
    if not REL_PATH_RE.match(rel):
        return f"{label}: relative path {rel!r} is invalid"
    unsafe = find_unsafe_path_char(rel)
    if unsafe is not None:
        return f"{label}: relative path {rel!r} contains disallowed codepoint {unsafe}"
    if unicodedata.normalize("NFC", rel) != rel:
        return f"{label}: relative path {rel!r} is not NFC-normalized"
    if EMBEDDED_TRUST_LITERAL_RE.search(rel):
        return f"{label}: relative path {rel!r} embeds a trust literal (sha256:/ed25519:)"
    return None


def validate_link_writer_key(key: Any, *, label: str) -> str | None:
    if not isinstance(key, str) or not (1 <= len(key) <= 1024):
        return f"{label}: invalid link-writer key {key!r}"
    if not LINK_WRITER_KEY_RE.match(key):
        return f"{label}: link-writer key {key!r} is invalid"
    unsafe = find_unsafe_path_char(key)
    if unsafe is not None:
        return f"{label}: link-writer key {key!r} contains disallowed codepoint {unsafe}"
    if unicodedata.normalize("NFC", key) != key:
        return f"{label}: link-writer key {key!r} is not NFC-normalized"
    if is_darwin_unresolved_alias(key):
        return f"{label}: link-writer key {key!r} uses an unresolved Darwin alias prefix"
    return None


def _split_link_writer_key(key: str) -> tuple[str, str, bool]:
    """Return `(norm_dir, norm_base_or_prefix, is_prefix)` using Darwin comparison keys.

    Normalizes the complete key BEFORE stripping any trailing `*` so `/tmp*` stays
    `("/", "tmp", True)` (matching `/tmpnotes`, not `/private/tmp`) while `/tmp/foo*`
    normalizes to `("/private/tmp", "foo", True)` (exact parity with `tools/v11_contract.py`).
    """
    norm = darwin_norm_key(key)
    is_prefix = norm.endswith("*")
    if is_prefix:
        norm = norm[:-1]
    idx = norm.rfind("/")
    parent_dir = norm[:idx] if idx > 0 else "/"
    leaf = norm[idx + 1 :]
    return parent_dir, leaf, is_prefix


def link_writer_matches_path(lw_key: str, path: str) -> bool:
    """Return True iff `lw_key` matches `path` under Darwin comparison key (`tools/v11_contract.py` parity)."""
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
    # No trailing-`*` strip: ancestors are the directory prefixes above the final component
    # (a managed leaf `*` is a literal filename character; see `tools/v11_contract.py`, #189).
    for anc in proper_ancestors(darwin_norm_key(target_path_or_lw)):
        if link_writer_matches_path(lw_key, anc):
            return True
    return False


def link_writers_conflict(k1: str, k2: str) -> bool:
    """Exact same-dir + cross-directory overlap check matching `tools/v11_contract.py`."""
    return (
        _link_writers_overlap_same_dir(k1, k2)
        or _link_writer_intersects_ancestor(k1, k2)
        or _link_writer_intersects_ancestor(k2, k1)
    )


def link_writer_conflicts_with_managed_path(lw_key: str, managed_path: str) -> bool:
    """Strict cross-directory disjointness between a `link-writer` and a managed `file`/`symlink`."""
    if link_writer_matches_path(lw_key, managed_path):
        return True
    if _link_writer_intersects_ancestor(lw_key, managed_path):
        return True
    n_m = darwin_norm_key(managed_path)
    # A managed path equal to a proper ancestor of the link-writer key (its glob children all
    # sit under the key's parent directories): same no-strip rule as the helper above.
    return n_m in proper_ancestors(darwin_norm_key(lw_key))


def parse_user_home_flag(spec: str) -> tuple[str, HostUser]:
    """Parse `--user-home [slot=]owner:group:/abs/home` (zero defaults)."""
    if not isinstance(spec, str) or not spec.strip():
        raise UserScopeError("--user-home must not be empty")
    if "=" in spec:
        slot, rest = spec.split("=", 1)
    else:
        slot = ""
        rest = spec
    parts = rest.split(":", 2)
    if len(parts) != 3:
        raise UserScopeError(
            f"invalid --user-home {spec!r}: expected `[slot=]owner:group:/abs/home` "
            "(e.g. `primary=djbclark:staff:/Users/djbclark` or `djbclark:staff:/Users/djbclark`)"
        )
    owner, group, home = parts
    eff_slot = slot if slot else owner
    if not (1 <= len(eff_slot) <= 32) or not UNIX_NAME_RE.match(eff_slot):
        raise UserScopeError(f"invalid --user-home slot {eff_slot!r} in {spec!r}")
    return eff_slot, HostUser(owner=owner, group=group, home=home)


def parse_user_home_flags(specs: list[str] | None) -> dict[str, HostUser]:
    users: dict[str, HostUser] = {}
    for spec in specs or []:
        slot, hu = parse_user_home_flag(spec)
        if slot in users:
            raise UserScopeError(f"duplicate --user-home slot {slot!r} (refused rather than last-wins)")
        users[slot] = hu
    return users


def parse_host_users_mapping(raw_users: Any, *, label: str) -> dict[str, HostUser]:
    """Parse `fleet.hosts[i].users: {<slot>: {owner, group, home}}`."""
    if raw_users is None:
        return {}
    if not isinstance(raw_users, dict):
        raise UserScopeError(f"{label}: `users` must be a mapping of slot -> {{owner, group, home}}")
    out: dict[str, HostUser] = {}
    for slot, rec in raw_users.items():
        if not isinstance(slot, str) or not (1 <= len(slot) <= 32) or not UNIX_NAME_RE.match(slot):
            raise UserScopeError(f"{label}: invalid user slot {slot!r}")
        if not isinstance(rec, dict) or set(rec.keys()) != {"owner", "group", "home"}:
            raise UserScopeError(
                f"{label}.users.{slot}: must be a mapping with exact keys `owner`, `group`, `home`"
            )
        out[slot] = HostUser(owner=rec["owner"], group=rec["group"], home=rec["home"])
    return out


# ---------------------------------------------------------------------------
# Pinned zero-TOCTOU blob and deterministic raw-USTAR artifact-tree reading
# ---------------------------------------------------------------------------

def _normalize_source_relpath(base_prefix: str, relpath: str) -> str:
    if not base_prefix:
        return relpath
    return f"{base_prefix}/{relpath}"


def _open_confined_subpath_fd(root_fd: int, parts: tuple[str, ...], *, want_dir: bool, label: str) -> int:
    """Walk `parts` from pinned `root_fd` with `O_NOFOLLOW` on every component; return opened leaf fd."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd = os.dup(root_fd)
    try:
        for idx, comp in enumerate(parts):
            is_last = idx == len(parts) - 1
            if comp in ("", ".", "..") or "/" in comp or "\x00" in comp:
                raise UserScopeError(f"{label}: invalid path component {comp!r}")
            try:
                st = os.stat(comp, dir_fd=cur_fd, follow_symlinks=False)
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot inspect component {comp!r}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise UserScopeError(f"{label}: symlink component {comp!r} is forbidden inside confined source")
            if is_last and not want_dir:
                if not stat.S_ISREG(st.st_mode):
                    raise UserScopeError(f"{label}: source path is not a regular file")
                try:
                    leaf_fd = os.open(comp, file_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise UserScopeError(f"{label}: cannot open source regular file: {exc}") from exc
                try:
                    fst = os.fstat(leaf_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise UserScopeError(f"{label}: source path changed to non-regular file during open")
                except BaseException:
                    os.close(leaf_fd)
                    raise
                os.close(cur_fd)
                return leaf_fd
            if not stat.S_ISDIR(st.st_mode):
                raise UserScopeError(f"{label}: component {comp!r} is not a directory")
            try:
                nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot open directory component {comp!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except BaseException:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _read_fd_bounded(fd: int, *, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UserScopeError(f"{label}: exceeds maximum allowed size of {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


class _BudgetTransaction:
    """Nestable transaction staging newly charged `ReleaseV11Budget` keys for commit or rollback."""

    def __init__(self, budget: ReleaseV11Budget) -> None:
        self._budget = budget
        self._active = False
        self._start_total = 0
        self._added_keys: list[str] = []

    def __enter__(self) -> _BudgetTransaction:
        self._start_total = self._budget.total_bytes
        self._added_keys = []
        self._active = True
        self._budget._tx_stack.append(self)
        return self

    def rollback(self) -> None:
        if not self._active:
            return
        self._active = False
        if self._budget._tx_stack and self._budget._tx_stack[-1] is self:
            self._budget._tx_stack.pop()
        for key in reversed(self._added_keys):
            self._budget.seen_targets.pop(key, None)
        self._budget.total_bytes = self._start_total
        self._added_keys.clear()

    def commit(self) -> None:
        if not self._active:
            return
        self._active = False
        if self._budget._tx_stack and self._budget._tx_stack[-1] is self:
            self._budget._tx_stack.pop()
        if self._budget._tx_stack:
            self._budget._tx_stack[-1]._added_keys.extend(self._added_keys)
        self._added_keys.clear()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()


class ReleaseV11Budget:
    """Release-scoped deduplicated byte budget for Schema v11 content artifacts (blobs + USTAR trees).

    Charged incrementally during `compile_user_scope` BEFORE retaining each newly-discovered
    unique payload or reading subsequent source files, so an over-budget host fails fast
    without accumulating unbounded bytes or emitting a partial goal file. Supports nestable
    `transaction()` staging so failed host compilation rolls back its charges cleanly without
    perturbing earlier successful hosts.
    """

    def __init__(self, max_total_bytes: int = MAX_RELEASE_V11_TOTAL_BYTES) -> None:
        if (
            not isinstance(max_total_bytes, int)
            or isinstance(max_total_bytes, bool)
            or max_total_bytes < 0
            or max_total_bytes > MAX_RELEASE_V11_TOTAL_BYTES
        ):
            raise UserScopeError(
                f"invalid max_total_bytes {max_total_bytes!r}: must be an integer in [0, {MAX_RELEASE_V11_TOTAL_BYTES}]"
            )
        self.max_total_bytes: int = max_total_bytes
        self.total_bytes: int = 0
        self.seen_targets: dict[str, tuple[int, str]] = {}  # target_rel -> (length, sha256_prefixed)
        self._tx_stack: list[_BudgetTransaction] = []

    def transaction(self) -> _BudgetTransaction:
        """Return a nestable transaction context that commits on clean exit and rolls back on failure."""
        return _BudgetTransaction(self)

    def charge(self, target_rel: str, length: int, sha256_prefixed: str, *, label: str) -> bool:
        """Verify dedup or charge a new unique artifact against `max_total_bytes`.

        Returns True iff `target_rel` is newly charged (not previously seen in this release).
        Raises `UserScopeError` immediately on digest collision or budget overflow.
        """
        prev = self.seen_targets.get(target_rel)
        if prev is not None:
            if prev != (length, sha256_prefixed):
                raise UserScopeError(f"{label}: content-addressed collision on {target_rel}")
            return False
        if self.total_bytes + length > self.max_total_bytes:
            raise UserScopeError(
                f"{label}: aggregate v11 content size {self.total_bytes + length} bytes exceeds "
                f"maximum release budget {self.max_total_bytes} bytes (at {target_rel})"
            )
        self.seen_targets[target_rel] = (length, sha256_prefixed)
        self.total_bytes += length
        if self._tx_stack:
            self._tx_stack[-1]._added_keys.append(target_rel)
        return True


def read_confined_blob(
    source: UserScopeSource,
    relpath: str,
    *,
    label: str,
    max_bytes: int = MAX_FILE_BLOB_BYTES,
) -> bytes:
    """Read a regular file blob (0..16 MiB, or smaller `max_bytes` budget) strictly confined to `source`."""
    eff_max = min(MAX_FILE_BLOB_BYTES, max_bytes)
    err = validate_rel_path(relpath, label=label)
    if err is not None:
        raise UserScopeError(err)
    full_rel = _normalize_source_relpath(source.base_rel_prefix, relpath)

    if source.memory_files is not None:
        entry = source.memory_files.get(full_rel)
        if entry is None:
            raise UserScopeError(f"{label}: source blob {relpath!r} not found in verified {source.label}")
        _, raw = entry
        if len(raw) > eff_max:
            raise UserScopeError(
                f"{label}: source blob {relpath!r} ({len(raw)} bytes) exceeds {eff_max} bytes"
            )
        return raw

    parts = tuple(full_rel.split("/"))
    opened_root: int | None = None
    try:
        if source.root_fd is not None:
            rfd = source.root_fd
        elif source.root_dir is not None:
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                opened_root = os.open(source.root_dir, dir_flags)
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot open source root {source.root_dir}: {exc}") from exc
            rfd = opened_root
        else:
            raise UserScopeError(f"{label}: no source root configured for {source.label}")

        leaf_fd = _open_confined_subpath_fd(rfd, parts, want_dir=False, label=label)
        try:
            return _read_fd_bounded(leaf_fd, max_bytes=eff_max, label=label)
        finally:
            os.close(leaf_fd)
    finally:
        if opened_root is not None:
            os.close(opened_root)


def _atomic_write_leaf_under_fd(
    parent_fd: int,
    root_dir: Path,
    relpath: str,
    leaf: str,
    data: bytes,
    *,
    mode: int = 0o644,
) -> None:
    """Atomically write `data` to `leaf` inside pinned `parent_fd` with `O_NOFOLLOW`."""
    try:
        st_leaf = os.lstat(leaf, dir_fd=parent_fd)
    except FileNotFoundError:
        st_leaf = None
    if st_leaf is not None and (stat.S_ISLNK(st_leaf.st_mode) or stat.S_ISDIR(st_leaf.st_mode)):
        raise OSError(f"refused preexisting symlink or directory target {relpath!r} under {root_dir}")

    create_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    tmp_name: str | None = None
    tmp_fd = -1
    for _ in range(16):
        cand = f".{leaf}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        try:
            tmp_fd = os.open(cand, create_flags, 0o600, dir_fd=parent_fd)
            tmp_name = cand
            break
        except FileExistsError:
            continue
    if tmp_fd < 0 or tmp_name is None:
        raise OSError(f"unable to allocate unique temporary file for {relpath!r} under {root_dir}")

    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError("short write returning 0 bytes")
            written += n
        os.fchmod(tmp_fd, mode)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.rename(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = None
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
    except BaseException:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        raise


class PinnedOutputDir:
    """Single-batch output writer pinning the root and every created/used target subdirectory inode."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self._root_fd: int | None = None
        self._root_stat: os.stat_result | None = None
        self._dir_fds: dict[tuple[str, ...], tuple[int, os.stat_result]] = {}

    def __enter__(self) -> PinnedOutputDir:
        dir_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            st_root = os.lstat(self.root_dir)
        except FileNotFoundError:
            self.root_dir.mkdir(parents=True, exist_ok=True)
        else:
            if stat.S_ISLNK(st_root.st_mode):
                raise OSError(f"refused symlink output root directory: {self.root_dir}")
            if not stat.S_ISDIR(st_root.st_mode):
                raise OSError(f"refused non-directory output root: {self.root_dir}")

        fd = os.open(os.fspath(self.root_dir), dir_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISDIR(fst.st_mode):
                raise OSError(f"refused non-directory output root: {self.root_dir}")
        except BaseException:
            os.close(fd)
            raise
        self._root_fd = fd
        self._root_stat = fst
        self._dir_fds = {}
        return self

    @property
    def root_fd(self) -> int:
        """The open descriptor of the pinned root directory (valid only inside the `with` block; never close it)."""
        if self._root_fd is None:
            raise OSError("PinnedOutputDir is not open")
        return self._root_fd

    def _ensure_parent_fd(self, parent_parts: tuple[str, ...]) -> int:
        if self._root_fd is None:
            raise OSError("PinnedOutputDir is not open")
        if not parent_parts:
            return self._root_fd
        cached = self._dir_fds.get(parent_parts)
        if cached is not None:
            return cached[0]
        pfd = self._ensure_parent_fd(parent_parts[:-1])
        comp = parent_parts[-1]
        dir_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            child_fd = os.open(comp, dir_flags, dir_fd=pfd)
        except FileNotFoundError:
            try:
                os.mkdir(comp, 0o755, dir_fd=pfd)
            except FileExistsError:
                pass
            child_fd = os.open(comp, dir_flags, dir_fd=pfd)
        except OSError as exc:
            raise OSError(
                f"refused symlink or non-directory output component {comp!r} under {self.root_dir}: {exc}"
            ) from exc
        try:
            fst = os.fstat(child_fd)
            if not stat.S_ISDIR(fst.st_mode):
                raise OSError(f"refused non-directory output component {comp!r} under {self.root_dir}")
        except BaseException:
            os.close(child_fd)
            raise
        self._dir_fds[parent_parts] = (child_fd, fst)
        return child_fd

    def write_rel(self, relpath: str, data: bytes, *, mode: int = 0o644) -> None:
        if self._root_fd is None:
            raise OSError("PinnedOutputDir is not open")
        if not isinstance(relpath, str) or not relpath or relpath.startswith("/") or "\\" in relpath or "\x00" in relpath:
            raise OSError(f"refused invalid relative output path {relpath!r}")
        parts = relpath.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise OSError(f"refused unsafe output path traversal {relpath!r}")
        parent_fd = self._ensure_parent_fd(tuple(parts[:-1]))
        _atomic_write_leaf_under_fd(parent_fd, self.root_dir, relpath, parts[-1], data, mode=mode)

    def verify_root_unchanged(self) -> None:
        """Fail closed if `self.root_dir` or any pinned target subdirectory changed identity."""
        if self._root_fd is None or self._root_stat is None:
            raise OSError("PinnedOutputDir is not open")
        try:
            cur_st = os.lstat(self.root_dir)
        except OSError as exc:
            raise OSError(
                f"output directory {self.root_dir} is no longer accessible after batch write: {exc}"
            ) from exc
        if stat.S_ISLNK(cur_st.st_mode) or not stat.S_ISDIR(cur_st.st_mode):
            raise OSError(
                f"output directory {self.root_dir} was replaced by a symlink or non-directory during batch write"
            )
        if not os.path.samestat(cur_st, self._root_stat):
            raise OSError(
                f"output directory {self.root_dir} changed identity during batch write (refused split output)"
            )
        for prefix_parts in sorted(self._dir_fds.keys(), key=lambda t: (len(t), t)):
            _, expected_st = self._dir_fds[prefix_parts]
            parent_fd = self._root_fd if len(prefix_parts) == 1 else self._dir_fds[prefix_parts[:-1]][0]
            comp = prefix_parts[-1]
            rel_dir = "/".join(prefix_parts)
            try:
                sub_st = os.lstat(comp, dir_fd=parent_fd)
            except OSError as exc:
                raise OSError(
                    f"output subdirectory {rel_dir!r} under {self.root_dir} is no longer accessible after batch write: {exc}"
                ) from exc
            if stat.S_ISLNK(sub_st.st_mode) or not stat.S_ISDIR(sub_st.st_mode):
                raise OSError(
                    f"output subdirectory {rel_dir!r} under {self.root_dir} was replaced by a symlink or non-directory during batch write"
                )
            if not os.path.samestat(sub_st, expected_st):
                raise OSError(
                    f"output subdirectory {rel_dir!r} under {self.root_dir} changed identity during batch write (refused split output)"
                )

    def close(self) -> None:
        for fd, _ in list(self._dir_fds.values()):
            try:
                os.close(fd)
            except OSError:
                pass
        self._dir_fds.clear()
        if self._root_fd is not None:
            fd = self._root_fd
            self._root_fd = None
            os.close(fd)

    def __exit__(self, *exc: Any) -> None:
        self.close()


def atomic_write_rel_nofollow(
    root_dir: Path,
    relpath: str,
    data: bytes,
    *,
    mode: int = 0o644,
) -> None:
    """Atomically write a single `relpath` under `root_dir` strictly via pinned `dir_fd` with `O_NOFOLLOW`."""
    with PinnedOutputDir(root_dir) as pinned:
        pinned.write_rel(relpath, data, mode=mode)
        pinned.verify_root_unchanged()


def _utf8_sort_key(text: str, *, label: str) -> bytes:
    """Return UTF-8 sort bytes, converting surrogate-escaped POSIX names into `UserScopeError`."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise UserScopeError(
            f"{label}: path {text!r} is not valid UTF-8 (contains unencodable surrogate codepoints)"
        ) from exc


def _iter_dir_fd_names_bounded(cur_fd: int, *, label: str, remaining_budget: int) -> list[str]:
    """Enumerate directory names from `cur_fd` via `os.scandir`, aborting before exceeding `remaining_budget`."""
    names: list[str] = []
    dup_fd = os.dup(cur_fd)
    try:
        with os.scandir(dup_fd) as it:
            for entry in it:
                if len(names) >= remaining_budget:
                    raise UserScopeError(
                        f"{label}: source_dir exceeds maximum {MAX_TREE_MEMBERS} entries"
                    )
                name = entry.name
                unsafe = find_unsafe_path_char(name)
                if unsafe is not None:
                    raise UserScopeError(
                        f"{label}: directory entry {name!r} contains disallowed codepoint {unsafe}"
                    )
                names.append(name)
    except UserScopeError:
        raise
    except OSError as exc:
        raise UserScopeError(f"{label}: cannot list directory: {exc}") from exc
    finally:
        os.close(dup_fd)
    names.sort(key=lambda s: _utf8_sort_key(s, label=label))
    return names


def _check_ustar_name_fits(arcname: str, *, label: str) -> None:
    """Verify `arcname` fits POSIX USTAR `prefix[155]` + `name[100]` without PAX/GNU extensions."""
    enc = arcname.encode("utf-8")
    if len(enc) <= 100:
        return
    # USTAR splits at a '/' boundary so prefix <= 155 bytes and name <= 100 bytes.
    split_ok = False
    for idx, b in enumerate(enc):
        if b == ord("/") and 1 <= idx <= 155 and 1 <= (len(enc) - idx - 1) <= 100:
            split_ok = True
            break
    if not split_ok:
        raise UserScopeError(
            f"{label}: archive member path {arcname!r} ({len(enc)} UTF-8 bytes) exceeds POSIX USTAR "
            "prefix[155]/name[100] limits (PAX/GNU extended headers are forbidden in Schema v11 artifact-trees)"
        )


class _BoundedBytesIO(io.BytesIO):
    """BytesIO writer that refuses writes exceeding `max_bytes` before allocating oversized buffers."""

    def __init__(self, *, max_bytes: int, label: str) -> None:
        super().__init__()
        self._max_bytes = max_bytes
        self._label = label

    def write(self, b: Any) -> int:
        view = memoryview(b)
        if self.tell() + view.nbytes > self._max_bytes:
            raise UserScopeError(
                f"{self._label}: serialized USTAR archive exceeds maximum {self._max_bytes} bytes"
            )
        return super().write(view)


def _predict_ustar_archive_bytes(dir_count: int, file_sizes: Iterable[int]) -> int:
    """Compute the exact byte length of a `tarfile.USTAR_FORMAT` archive (including 10 KiB record padding)."""
    raw = (dir_count * 512) + sum(512 + ((sz + 511) // 512) * 512 for sz in file_sizes) + 1024
    rem = raw % tarfile.RECORDSIZE
    return raw + (tarfile.RECORDSIZE - rem) if rem else raw


def _build_ustar_from_entries(
    files: dict[str, tuple[int, bytes]],
    dirs: set[str],
    *,
    label: str,
    max_archive_bytes: int = MAX_TREE_ARCHIVE_BYTES,
) -> BuiltArtifactTree:
    """Serialize validated `(files, dirs)` into deterministic uncompressed POSIX USTAR tar bytes."""
    eff_max_archive = min(MAX_TREE_ARCHIVE_BYTES, max_archive_bytes)
    if not files:
        raise UserScopeError(f"{label}: artifact-tree source directory contains 0 regular files (min 1 required)")
    if len(files) > MAX_TREE_FILE_COUNT:
        raise UserScopeError(f"{label}: artifact-tree has {len(files)} files (max {MAX_TREE_FILE_COUNT})")

    # Unified Darwin normalized namespace check across ALL files and ALL explicit+implicit parent directories!
    seen_norm: dict[str, tuple[str, str]] = {}  # norm_key -> ("file"|"dir", exact_spelling)
    all_dirs: set[str] = set()

    def _register_dir_chain(drel: str) -> None:
        err = validate_rel_path(drel, label=f"{label} directory {drel!r}")
        if err is not None:
            raise UserScopeError(err)
        parts = drel.split("/")
        if len(parts) > MAX_TREE_PATH_COMPONENTS:
            raise UserScopeError(
                f"{label}: directory path {drel!r} has {len(parts)} components (max {MAX_TREE_PATH_COMPONENTS})"
            )
        for i in range(1, len(parts) + 1):
            sub = "/".join(parts[:i])
            _check_ustar_name_fits(sub, label=label)
            nkey = darwin_norm_key("/" + sub)
            prev = seen_norm.get(nkey)
            if prev is not None:
                prev_kind, prev_spell = prev
                if prev_kind != "dir":
                    raise UserScopeError(
                        f"{label}: directory {sub!r} collides with file {prev_spell!r} under Darwin normalization"
                    )
                if prev_spell != sub:
                    raise UserScopeError(
                        f"{label}: case-variant directory collision {sub!r} vs {prev_spell!r} under Darwin normalization"
                    )
            else:
                seen_norm[nkey] = ("dir", sub)
            all_dirs.add(sub)

    for drel in sorted(dirs, key=lambda s: _utf8_sort_key(s, label=label)):
        _register_dir_chain(drel)

    sanitized_files: dict[str, tuple[int, bytes]] = {}
    for frel in sorted(files.keys(), key=lambda s: _utf8_sort_key(s, label=label)):
        err = validate_rel_path(frel, label=f"{label} file {frel!r}")
        if err is not None:
            raise UserScopeError(err)
        fparts = frel.split("/")
        if len(fparts) > MAX_TREE_PATH_COMPONENTS:
            raise UserScopeError(
                f"{label}: file path {frel!r} has {len(fparts)} components (max {MAX_TREE_PATH_COMPONENTS})"
            )
        _check_ustar_name_fits(frel, label=label)
        if "/" in frel:
            _register_dir_chain(frel.rsplit("/", 1)[0])
        nkey = darwin_norm_key("/" + frel)
        prev = seen_norm.get(nkey)
        if prev is not None:
            prev_kind, prev_spell = prev
            raise UserScopeError(
                f"{label}: file {frel!r} collides with {prev_kind} {prev_spell!r} under Darwin normalization"
            )
        seen_norm[nkey] = ("file", frel)
        raw_mode, payload = files[frel]
        # Strip setuid/setgid/sticky/world-write; preserve only executable vs non-executable (0o755 vs 0o644).
        eff_mode = 0o755 if (raw_mode & 0o111) else 0o644
        sanitized_files[frel] = (eff_mode, payload)

    total_members = len(all_dirs) + len(sanitized_files)
    if total_members > MAX_TREE_MEMBERS:
        raise UserScopeError(f"{label}: artifact-tree has {total_members} members (max {MAX_TREE_MEMBERS})")

    predicted_bytes = _predict_ustar_archive_bytes(
        len(all_dirs), (len(payload) for _, payload in sanitized_files.values())
    )
    if predicted_bytes < 1024 or predicted_bytes > eff_max_archive:
        raise UserScopeError(
            f"{label}: serialized USTAR archive length {predicted_bytes} is out of bounds [1024, {eff_max_archive}]"
        )

    buf = _BoundedBytesIO(max_bytes=eff_max_archive, label=label)
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        # Emit all directories sorted by UTF-8 bytes, then all regular files sorted by UTF-8 bytes.
        for drel in sorted(all_dirs, key=lambda s: _utf8_sort_key(s, label=label)):
            ti = tarfile.TarInfo(name=drel)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o555
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            ti.size = 0
            try:
                tf.addfile(ti)
            except ValueError as exc:
                raise UserScopeError(f"{label}: cannot serialize USTAR directory header {drel!r}: {exc}") from exc
        for frel in sorted(sanitized_files.keys(), key=lambda s: _utf8_sort_key(s, label=label)):
            eff_mode, payload = sanitized_files[frel]
            ti = tarfile.TarInfo(name=frel)
            ti.type = tarfile.REGTYPE
            ti.mode = eff_mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            ti.size = len(payload)
            try:
                tf.addfile(ti, io.BytesIO(payload))
            except ValueError as exc:
                raise UserScopeError(f"{label}: cannot serialize USTAR file header {frel!r}: {exc}") from exc

    tar_bytes = buf.getvalue()
    if len(tar_bytes) < 1024 or (len(tar_bytes) % 512) != 0 or len(tar_bytes) > eff_max_archive:
        raise UserScopeError(
            f"{label}: serialized USTAR archive length {len(tar_bytes)} is out of bounds [1024, {eff_max_archive}]"
        )
    sha_hex = hashlib.sha256(tar_bytes).hexdigest()
    member_paths = frozenset(all_dirs | set(sanitized_files.keys()))
    return BuiltArtifactTree(
        sha256_prefixed=f"sha256:{sha_hex}",
        sha256_hex=sha_hex,
        tar_bytes=tar_bytes,
        file_count=len(sanitized_files),
        total_bytes=len(tar_bytes),
        member_paths=member_paths,
    )


def build_deterministic_artifact_tree_tar(
    source: UserScopeSource,
    source_dir_rel: str,
    *,
    label: str,
    max_archive_bytes: int = MAX_TREE_ARCHIVE_BYTES,
) -> BuiltArtifactTree:
    """Read `source_dir_rel` confined to `source` and build a deterministic raw-USTAR archive."""
    eff_max_archive = min(MAX_TREE_ARCHIVE_BYTES, max_archive_bytes)
    err = validate_rel_path(source_dir_rel, label=label)
    if err is not None:
        raise UserScopeError(err)
    full_rel = _normalize_source_relpath(source.base_rel_prefix, source_dir_rel)

    if source.memory_files is not None:
        prefix = full_rel + "/"
        files: dict[str, tuple[int, bytes]] = {}
        dirs: set[str] = set()
        total_payload = 0
        for mrel, (mode_int, payload) in sorted(source.memory_files.items()):
            if mrel == full_rel:
                raise UserScopeError(f"{label}: source_dir {source_dir_rel!r} is a regular file, not a directory")
            if not mrel.startswith(prefix):
                continue
            sub_rel = mrel[len(prefix) :]
            if not sub_rel:
                continue
            total_payload += len(payload)
            if total_payload > eff_max_archive:
                raise UserScopeError(
                    f"{label}: artifact-tree payload exceeds maximum {eff_max_archive} bytes"
                )
            files[sub_rel] = (mode_int, payload)
            if "/" in sub_rel:
                dirs.add(sub_rel.rsplit("/", 1)[0])
        if not files:
            raise UserScopeError(
                f"{label}: source_dir {source_dir_rel!r} has no regular files inside verified {source.label}"
            )
        return _build_ustar_from_entries(files, dirs, label=label, max_archive_bytes=eff_max_archive)

    # Disk-backed anchored O_NOFOLLOW walk.
    parts = tuple(full_rel.split("/"))
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    opened_root: int | None = None
    try:
        if source.root_fd is not None:
            rfd = source.root_fd
        elif source.root_dir is not None:
            try:
                opened_root = os.open(source.root_dir, dir_flags)
            except OSError as exc:
                raise UserScopeError(f"{label}: cannot open source root {source.root_dir}: {exc}") from exc
            rfd = opened_root
        else:
            raise UserScopeError(f"{label}: no source root configured for {source.label}")

        tree_fd = _open_confined_subpath_fd(rfd, parts, want_dir=True, label=label)
        try:
            files_disk: dict[str, tuple[int, bytes]] = {}
            dirs_disk: set[str] = set()
            total_payload = 0
            member_budget = 0

            def _walk(cur_fd: int, rel_prefix: str, depth: int) -> None:
                nonlocal total_payload, member_budget
                dir_label = f"{label} ({rel_prefix or '.'})"
                if depth >= MAX_TREE_PATH_COMPONENTS:
                    # Directory itself is at component depth 64; any child inside it would be 65 components.
                    probe_dup = os.dup(cur_fd)
                    try:
                        with os.scandir(probe_dup) as it:
                            for _ in it:
                                raise UserScopeError(
                                    f"{label}: source_dir exceeds maximum path depth {MAX_TREE_PATH_COMPONENTS} components"
                                )
                    except UserScopeError:
                        raise
                    except OSError as exc:
                        raise UserScopeError(f"{dir_label}: cannot list directory: {exc}") from exc
                    finally:
                        os.close(probe_dup)
                    return
                remaining = MAX_TREE_MEMBERS - member_budget
                names = _iter_dir_fd_names_bounded(cur_fd, label=dir_label, remaining_budget=remaining)
                member_budget += len(names)
                for name in names:
                    sub_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    try:
                        st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError as exc:
                        raise UserScopeError(f"{label}: cannot lstat {sub_rel!r}: {exc}") from exc
                    if stat.S_ISLNK(st.st_mode):
                        raise UserScopeError(
                            f"{label}: symlink {sub_rel!r} is forbidden inside artifact-tree source_dir"
                        )
                    if stat.S_ISDIR(st.st_mode):
                        dirs_disk.add(sub_rel)
                        try:
                            sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                        except OSError as exc:
                            raise UserScopeError(f"{label}: cannot open subdir {sub_rel!r}: {exc}") from exc
                        try:
                            _walk(sub_fd, sub_rel, depth + 1)
                        finally:
                            os.close(sub_fd)
                    elif stat.S_ISREG(st.st_mode):
                        if len(files_disk) >= MAX_TREE_FILE_COUNT:
                            raise UserScopeError(f"{label}: source_dir exceeds {MAX_TREE_FILE_COUNT} regular files")
                        try:
                            ffd = os.open(name, file_flags, dir_fd=cur_fd)
                        except OSError as exc:
                            raise UserScopeError(f"{label}: cannot open file {sub_rel!r}: {exc}") from exc
                        try:
                            fst = os.fstat(ffd)
                            if not stat.S_ISREG(fst.st_mode):
                                raise UserScopeError(f"{label}: {sub_rel!r} changed to non-regular file during open")
                            rem = eff_max_archive - total_payload
                            raw = _read_fd_bounded(ffd, max_bytes=rem, label=f"{label}:{sub_rel}")
                            total_payload += len(raw)
                            files_disk[sub_rel] = (fst.st_mode & 0o7777, raw)
                        finally:
                            os.close(ffd)
                    else:
                        raise UserScopeError(
                            f"{label}: non-regular entry {sub_rel!r} is forbidden inside artifact-tree source_dir"
                        )

            _walk(tree_fd, "", 0)
            return _build_ustar_from_entries(
                files_disk, dirs_disk, label=label, max_archive_bytes=eff_max_archive
            )
        finally:
            os.close(tree_fd)
    finally:
        if opened_root is not None:
            os.close(opened_root)


# ---------------------------------------------------------------------------
# Site Model selection, conflict proofs, and Schema v11 goal-file rendering
# ---------------------------------------------------------------------------

def _coverage(domain_cfg: dict[str, Any]) -> str:
    if domain_cfg.get("comprehensive", True):
        return "comprehensive"
    return str(domain_cfg["opt_out_reason"])


def _select_entry_for_host(
    record: dict[str, Any],
    *,
    kind_label: str,
    item_label: str,
    where: str,
    host_name: str,
    host_platform: str,
    roles: Mapping[str, Any],
    roles_path: Path,
    diagnostics: list[str],
    errors: list[str],
) -> tuple[bool, str | None]:
    """Apply `hosts:`/`role:`/`platforms:` selection matching `select_services` + R7."""
    reason: str | None = None
    raw_hosts = record.get("hosts")
    if raw_hosts is None:
        hosts: list[str] = []
    elif isinstance(raw_hosts, list) and all(isinstance(h, str) for h in raw_hosts):
        hosts = raw_hosts
    else:
        errors.append(f"{where}: {kind_label} {item_label} has invalid `hosts` {raw_hosts!r}")
        return False, None

    if host_name in hosts:
        reason = "hosts"

    role = record.get("role")
    if role is not None:
        if not isinstance(role, str) or not role:
            errors.append(f"{where}: {kind_label} {item_label} has invalid `role` {role!r}")
            return False, None
        if role not in roles:
            errors.append(
                f"{where}: {kind_label} {item_label} binds role {role!r}, which {roles_path} does not declare"
            )
            return False, None
        role_def = roles[role]
        if role_def.get("main") == host_name:
            reason = reason or f"role:{role}"
        elif host_name in (role_def.get("backups") or []) or host_name in (role_def.get("peers") or []):
            diagnostics.append(
                f"{where}: {kind_label} {item_label}: host {host_name!r} is a backup/peer "
                f"of role {role!r}; not rendered (only `main` receives role-bound entries)"
            )

    if reason is None:
        if not hosts and role is None:
            diagnostics.append(
                f"{where}: {kind_label} {item_label} has neither `hosts` nor `role`; "
                "it is declared on no host and is not rendered"
            )
        return False, None

    platforms = record.get("platforms")
    if not isinstance(platforms, list) or not platforms:
        errors.append(f"{where}: {kind_label} {item_label} missing non-empty `platforms` list")
        return False, None
    if host_platform not in platforms:
        errors.append(
            f"{where}: {kind_label} {item_label} is declared on host {host_name!r} (via {reason}) "
            f"with platforms {platforms!r}, but host platform is {host_platform!r}. "
            "Resolution: fix `platforms:` or `hosts:`/the role assignment so they agree"
        )
        return False, None

    return True, reason


def _resolve_dest_and_owner(
    record: dict[str, Any],
    *,
    kind_label: str,
    where: str,
    host_name: str,
    host_users: Mapping[str, HostUser],
    need_owner_group: bool,
    is_link_writer: bool = False,
) -> tuple[str | None, str | None, str | None, str | None]:
    """Return `(resolved_path, owner, group, error_or_none)` without `$HOME` or `~` interpolation."""
    has_path = "path" in record
    has_home = "home_path" in record
    if has_path == has_home:
        return None, None, None, f"{where}: {kind_label} must declare exactly one of `path` or `home_path`"

    owner: str | None = None
    group: str | None = None
    resolved_path: str

    if has_home:
        slot = record.get("user")
        if not isinstance(slot, str) or not slot:
            return None, None, None, f"{where}: {kind_label} with `home_path` requires `user`"
        hu = host_users.get(slot)
        if hu is None:
            known = sorted(host_users.keys())
            return (
                None,
                None,
                None,
                f"{where}: {kind_label} references user slot {slot!r}, which is not declared in host "
                f"{host_name!r} user inventory (known: {known}). "
                f"Resolution: pass `--user-home {slot}=<owner>:<group>:/Users/<owner>` or declare `users.{slot}` in fleet.yml",
            )
        rel = record["home_path"]
        if is_link_writer:
            if (
                not isinstance(rel, str)
                or not (1 <= len(rel) <= 1024)
                or not REL_LINK_WRITER_KEY_RE.match(rel)
            ):
                return None, None, None, f"{where}: invalid link-writer home_path {rel!r}"
            unsafe_lw = find_unsafe_path_char(rel)
            if unsafe_lw is not None:
                return None, None, None, f"{where}: link-writer home_path {rel!r} contains disallowed codepoint {unsafe_lw}"
            if unicodedata.normalize("NFC", rel) != rel:
                return None, None, None, f"{where}: link-writer home_path {rel!r} is not NFC-normalized"
        else:
            rerr = validate_rel_path(rel, label=f"{where} home_path")
            if rerr is not None:
                return None, None, None, rerr
        resolved_path = f"{hu.home}/{rel}"
        owner, group = hu.owner, hu.group
    else:
        resolved_path = record["path"]
        if need_owner_group:
            if "user" in record:
                slot = record["user"]
                hu = host_users.get(slot)
                if hu is None:
                    known = sorted(host_users.keys())
                    return (
                        None,
                        None,
                        None,
                        f"{where}: {kind_label} references user slot {slot!r}, which is not declared in host "
                        f"{host_name!r} user inventory (known: {known}). "
                        f"Resolution: pass `--user-home {slot}=<owner>:<group>:/Users/<owner>` or declare `users.{slot}` in fleet.yml",
                    )
                owner, group = hu.owner, hu.group
            else:
                owner = record.get("owner")
                group = record.get("group")
                if not isinstance(owner, str) or not UNIX_NAME_RE.match(owner):
                    return None, None, None, f"{where}: invalid owner {owner!r}"
                if not isinstance(group, str) or not UNIX_NAME_RE.match(group):
                    return None, None, None, f"{where}: invalid group {group!r}"

    if is_link_writer:
        kerr = validate_link_writer_key(resolved_path, label=f"{where} link-writer")
        if kerr is not None:
            return None, None, None, kerr
    else:
        perr = validate_canonical_abs_path(resolved_path, label=f"{where} {kind_label}")
        if perr is not None:
            return None, None, None, perr

    return resolved_path, owner, group, None


def compile_user_scope(
    *,
    user_scope_doc: Document,
    roles_doc: Document,
    host_name: str,
    host_platform: str,
    host_supervisor: str,
    host_users: Mapping[str, HostUser],
    default_source: UserScopeSource | None,
    entry_sources: Mapping[int, UserScopeSource] | None = None,
    entry_origins: Mapping[int, str] | None = None,
    budget: ReleaseV11Budget | None = None,
) -> tuple[CompiledUserScope, list[str]]:
    """Select, validate, conflict-check, package, and render Schema v11 user-scope domains."""
    data = user_scope_doc.data if isinstance(user_scope_doc.data, dict) else {}
    roles: Mapping[str, Any] = roles_doc.data.get("roles", {}) if isinstance(roles_doc.data, dict) else {}
    site_domains: Mapping[str, Any] = data.get("domains") or {}
    bundles: Mapping[str, Any] = data.get("bundles") or {}
    sources_map = entry_sources or {}
    origins_map = entry_origins or {}

    diagnostics: list[str] = []
    errors: list[str] = []

    for dname in sorted(site_domains.keys()):
        if dname in RESERVED_USER_DOMAINS:
            errors.append(
                f"{user_scope_doc.path}: user-scope domain {dname!r} is reserved; "
                "declare user-scope resources under a distinct domain identifier (e.g. 'user-files')"
            )

    raw_trees = data.get("artifact_trees") or []
    raw_files = data.get("files") or []
    raw_symlinks = data.get("symlinks") or []
    raw_link_writers = data.get("link_writers") or []

    sel_trees: list[tuple[dict[str, Any], str, UserScopeSource | None]] = []
    sel_files: list[tuple[dict[str, Any], str, UserScopeSource | None]] = []
    sel_symlinks: list[tuple[dict[str, Any], str, UserScopeSource | None]] = []
    sel_link_writers: list[tuple[dict[str, Any], str]] = []

    for rec in raw_trees:
        where = user_scope_doc.where(rec)
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="artifact_tree",
            item_label=repr(rec.get("name", "<unnamed>")),
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_trees.append((rec, where, sources_map.get(id(rec), default_source)))

    for rec in raw_files:
        where = user_scope_doc.where(rec)
        lbl = repr(rec.get("path") or rec.get("home_path") or "<unnamed>")
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="file",
            item_label=lbl,
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_files.append((rec, where, sources_map.get(id(rec), default_source)))

    for rec in raw_symlinks:
        where = user_scope_doc.where(rec)
        lbl = repr(rec.get("path") or rec.get("home_path") or "<unnamed>")
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="symlink",
            item_label=lbl,
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_symlinks.append((rec, where, sources_map.get(id(rec), default_source)))

    for rec in raw_link_writers:
        where = user_scope_doc.where(rec)
        lbl = repr(rec.get("path") or rec.get("home_path") or "<unnamed>")
        ok, _ = _select_entry_for_host(
            rec,
            kind_label="link_writer",
            item_label=lbl,
            where=where,
            host_name=host_name,
            host_platform=host_platform,
            roles=roles,
            roles_path=roles_doc.path,
            diagnostics=diagnostics,
            errors=errors,
        )
        if ok:
            sel_link_writers.append((rec, where))

    has_any_selected = bool(sel_trees or sel_files or sel_symlinks or sel_link_writers)
    if not has_any_selected:
        return CompiledUserScope(diagnostics=diagnostics), errors

    # Darwin-first State 1 hard refusal (Schema v11 goal-file top-level allOf admits launchd only).
    if host_platform != "macos" or host_supervisor != "launchd":
        sample_locs = [w for _, w, _ in sel_trees[:2]] + [w for _, w, _ in sel_files[:2]] + [w for _, w, _ in sel_symlinks[:2]] + [w for _, w in sel_link_writers[:2]]
        errors.append(
            f"host {host_name!r} is {host_platform}/{host_supervisor}: Schema v11 user-scope entries "
            f"(artifact-tree/file/symlink/link-writer) are darwin-first (`macos`/`launchd` only in State 1; "
            f"selected at {', '.join(sample_locs[:4])}). "
            "Resolution: restrict `platforms:` to ['macos'] or wait for State 2"
        )
        return CompiledUserScope(diagnostics=diagnostics), errors

    # Helper to validate domain + coverage and return coverage string.
    domain_buckets: dict[str, dict[str, dict[str, Any]]] = {}
    domain_coverages: dict[str, str] = {}

    def _require_domain(dom: str, *, where: str, item_label: str) -> str | None:
        if dom in RESERVED_USER_DOMAINS:
            errors.append(f"{where}: {item_label} cannot target reserved domain {dom!r}")
            return None
        if dom not in site_domains:
            errors.append(
                f"{where}: {item_label} references undeclared user-scope domain {dom!r}. "
                f"Resolution: declare domain {dom!r} under `domains:` in private user-scope.yml"
            )
            return None
        cov = _coverage(site_domains[dom])
        if cov == "deliberately-unmanaged":
            errors.append(
                f"{where}: domain {dom!r} is deliberately-unmanaged but {item_label} targets it; "
                "the goal file makes entries in a deliberately-unmanaged domain unrepresentable"
            )
            return None
        domain_coverages[dom] = cov
        domain_buckets.setdefault(dom, {})
        return cov

    def _require_bundle(bundle: str, dom: str, *, where: str, item_label: str) -> bool:
        if bundle not in bundles:
            errors.append(f"{where}: {item_label} references undeclared bundle {bundle!r}")
            return False
        bdom = bundles[bundle].get("domain")
        if bdom != dom:
            errors.append(
                f"{where}: {item_label} is in domain {dom!r} but its bundle {bundle!r} belongs to domain {bdom!r}. "
                "Resolution: a bundle and its members share one domain"
            )
            return False
        return True

    compiled_blobs: dict[str, bytes] = {}
    compiled_trees: dict[str, bytes] = {}
    tree_members_by_digest: dict[str, frozenset[str]] = {}
    built_trees_by_dom: dict[tuple[str, str], tuple[str, str, str]] = {}  # (dom, tname) -> (tkey, where, tree_origin)

    budget_tx = budget.transaction() if budget is not None else None
    if budget_tx is not None:
        budget_tx.__enter__()
    try:
        # 1. Build artifact-trees first so symlink target.relpath can be verified against real archive members.
        for rec, where, src in sel_trees:
            tname = rec["name"]
            dom = rec["domain"]
            tree_origin = origins_map.get(id(rec), "private")
            cov = _require_domain(dom, where=where, item_label=f"artifact_tree {tname!r}")
            if cov is None:
                continue
            if (dom, tname) in built_trees_by_dom:
                prev_where = built_trees_by_dom[(dom, tname)][1]
                errors.append(
                    f"{where}: duplicate artifact_tree name {tname!r} in domain {dom!r} "
                    f"(already declared at {prev_where})"
                )
                continue
            if src is None:
                errors.append(f"{where}: artifact_tree {tname!r} has no source root to read {rec['source_dir']!r}")
                continue
            try:
                built = build_deterministic_artifact_tree_tar(
                    src,
                    rec["source_dir"],
                    label=f"{where} artifact_tree {tname!r}",
                    max_archive_bytes=(budget.max_total_bytes if budget is not None else MAX_TREE_ARCHIVE_BYTES),
                )
            except UserScopeError as exc:
                errors.append(str(exc))
                if budget is not None:
                    return CompiledUserScope(diagnostics=diagnostics), errors
                continue
            tkey = f"targets/trees/sha256-{built.sha256_hex}.tar"
            if budget is not None:
                try:
                    is_new = budget.charge(
                        tkey, built.total_bytes, built.sha256_prefixed, label=f"{where} artifact_tree {tname!r}"
                    )
                except UserScopeError as exc:
                    errors.append(str(exc))
                    return CompiledUserScope(diagnostics=diagnostics), errors
                if is_new:
                    compiled_trees[tkey] = built.tar_bytes
            else:
                prev_bytes = compiled_trees.get(tkey)
                if prev_bytes is not None and prev_bytes != built.tar_bytes:
                    errors.append(f"{where}: SHA-256 collision on artifact-tree target {tkey}")
                    continue
                if prev_bytes is None:
                    compiled_trees[tkey] = built.tar_bytes
            tree_members_by_digest.setdefault(tkey, built.member_paths)
            built_trees_by_dom[(dom, tname)] = (tkey, where, tree_origin)
            domain_buckets[dom].setdefault("artifact-tree", {})[tname] = {
                "state": "present",
                "sha256": built.sha256_prefixed,
                "file_count": built.file_count,
                "total_bytes": built.total_bytes,
            }
            del built

        # Track all managed destinations and link-writers for global Darwin-key conflict proofs.
        managed_records: list[tuple[str, str, str, str, str]] = []  # (norm_key, raw_path, dom, kind, where)
        link_writer_records: list[tuple[str, str, str]] = []  # (raw_key, dom, where)

        # 2. Compile file entries (present + absent tombstones).
        for rec, where, src in sel_files:
            state = rec["state"]
            dom = rec["domain"]
            cov = _require_domain(dom, where=where, item_label=f"file ({where})")
            if cov is None:
                continue
            dest, owner, group, derr = _resolve_dest_and_owner(
                rec,
                kind_label="file",
                where=where,
                host_name=host_name,
                host_users=host_users,
                need_owner_group=(state == "present"),
            )
            if derr is not None:
                errors.append(derr)
                continue
            assert dest is not None
            managed_records.append((darwin_norm_key(dest), dest, dom, "file", where))

            if state == "absent":
                domain_buckets[dom].setdefault("file", {})[dest] = {"state": "absent"}
                continue

            bundle = rec["bundle"]
            if not _require_bundle(bundle, dom, where=where, item_label=f"file {dest!r}"):
                continue
            mode = rec["mode"]
            if not isinstance(mode, str) or not FILE_MODE_RE.match(mode):
                errors.append(f"{where}: file {dest!r} mode {mode!r} must match ^0[0-7]{{3}}$")
                continue
            cp = rec["conflict_policy"]
            if cp not in VALID_CONFLICT_POLICIES:
                errors.append(f"{where}: file {dest!r} invalid conflict_policy {cp!r}")
                continue
            if src is None:
                errors.append(f"{where}: file {dest!r} has no source root to read {rec['source']!r}")
                continue
            try:
                raw_blob = read_confined_blob(
                    src,
                    rec["source"],
                    label=f"{where} file {dest!r}",
                    max_bytes=(budget.max_total_bytes if budget is not None else MAX_FILE_BLOB_BYTES),
                )
            except UserScopeError as exc:
                errors.append(str(exc))
                if budget is not None:
                    return CompiledUserScope(diagnostics=diagnostics), errors
                continue
            blob_hex = hashlib.sha256(raw_blob).hexdigest()
            bkey = f"targets/blobs/sha256-{blob_hex}"
            if budget is not None:
                try:
                    is_new = budget.charge(
                        bkey, len(raw_blob), f"sha256:{blob_hex}", label=f"{where} file {dest!r}"
                    )
                except UserScopeError as exc:
                    errors.append(str(exc))
                    return CompiledUserScope(diagnostics=diagnostics), errors
                if is_new:
                    compiled_blobs[bkey] = raw_blob
            else:
                prev_b = compiled_blobs.get(bkey)
                if prev_b is not None and prev_b != raw_blob:
                    errors.append(f"{where}: SHA-256 collision on blob target {bkey}")
                    continue
                if prev_b is None:
                    compiled_blobs[bkey] = raw_blob
            assert owner is not None and group is not None
            domain_buckets[dom].setdefault("file", {})[dest] = {
                "state": "present",
                "bundle": bundle,
                "owner": owner,
                "group": group,
                "mode": mode,
                "content": {
                    "blob": {
                        "sha256": f"sha256:{blob_hex}",
                        "size_bytes": len(raw_blob),
                    }
                },
                "conflict_policy": cp,
            }

        # 3. Compile symlink entries (present + absent tombstones) & verify tree references + relpath membership.
        referenced_trees: set[tuple[str, str]] = set()
        for rec, where, _ in sel_symlinks:
            state = rec["state"]
            dom = rec["domain"]
            cov = _require_domain(dom, where=where, item_label=f"symlink ({where})")
            if cov is None:
                continue
            dest, owner, group, derr = _resolve_dest_and_owner(
                rec,
                kind_label="symlink",
                where=where,
                host_name=host_name,
                host_users=host_users,
                need_owner_group=(state == "present"),
            )
            if derr is not None:
                errors.append(derr)
                continue
            assert dest is not None
            managed_records.append((darwin_norm_key(dest), dest, dom, "symlink", where))

            if state == "absent":
                domain_buckets[dom].setdefault("symlink", {})[dest] = {"state": "absent"}
                continue

            bundle = rec["bundle"]
            if not _require_bundle(bundle, dom, where=where, item_label=f"symlink {dest!r}"):
                continue
            cp = rec["conflict_policy"]
            if cp not in VALID_CONFLICT_POLICIES:
                errors.append(f"{where}: symlink {dest!r} invalid conflict_policy {cp!r}")
                continue
            target = rec["target"]
            rendered_target: dict[str, Any]
            if "tree" in target:
                tid = target["tree"]
                relpath = target["relpath"]
                rerr = validate_rel_path(relpath, label=f"{where} symlink {dest!r} target.relpath")
                if rerr is not None:
                    errors.append(rerr)
                    continue
                built_entry = built_trees_by_dom.get((dom, tid))
                if built_entry is None:
                    errors.append(
                        f"{where}: symlink {dest!r} references artifact_tree {tid!r}, which is not selected "
                        f"for host {host_name!r} in domain {dom!r}"
                    )
                    continue
                built_tkey, built_where, built_origin = built_entry
                sym_origin = origins_map.get(id(rec), "private")
                if built_origin != sym_origin:
                    errors.append(
                        f"{where}: symlink {dest!r} (origin {sym_origin!r}) cannot bind artifact_tree {tid!r} "
                        f"in domain {dom!r} from different origin {built_origin!r} ({built_where})"
                    )
                    continue
                if relpath not in tree_members_by_digest[built_tkey]:
                    errors.append(
                        f"{where}: symlink {dest!r} references relpath {relpath!r}, which does not exist "
                        f"inside artifact_tree {tid!r}"
                    )
                    continue
                referenced_trees.add((dom, tid))
                rendered_target = {"tree": tid, "relpath": relpath}
            elif "dev_path" in target:
                if cov == "comprehensive":
                    errors.append(
                        f"{where}: symlink {dest!r} uses `dev_path` inside comprehensive domain {dom!r}. "
                        "Resolution: bind `target` to `{tree, relpath}` or declare the domain `not-yet-migrated`"
                    )
                    continue
                dev_path = target["dev_path"]
                dperr = validate_canonical_abs_path(dev_path, label=f"{where} symlink {dest!r} target.dev_path")
                if dperr is not None:
                    errors.append(dperr)
                    continue
                rendered_target = {"dev_path": dev_path}
            else:
                errors.append(f"{where}: symlink {dest!r} invalid target {target!r}")
                continue

            assert owner is not None and group is not None
            domain_buckets[dom].setdefault("symlink", {})[dest] = {
                "state": "present",
                "bundle": bundle,
                "owner": owner,
                "group": group,
                "target": rendered_target,
                "conflict_policy": cp,
            }

        # Refuse orphan artifact-trees (goal-file v11 contract requires >= 1 referencing same-domain symlink).
        for (dom, tid), (_, twhere, _) in sorted(built_trees_by_dom.items()):
            if (dom, tid) not in referenced_trees:
                errors.append(
                    f"{twhere}: artifact_tree {tid!r} in domain {dom!r} is selected for host {host_name!r} "
                    "but not referenced by any same-domain symlink"
                )

        # 4. Compile link-writer entries.
        for rec, where in sel_link_writers:
            dom = rec["domain"]
            cov = _require_domain(dom, where=where, item_label=f"link_writer ({where})")
            if cov is None:
                continue
            lw_key, _, _, kerr = _resolve_dest_and_owner(
                rec,
                kind_label="link_writer",
                where=where,
                host_name=host_name,
                host_users=host_users,
                need_owner_group=False,
                is_link_writer=True,
            )
            if kerr is not None:
                errors.append(kerr)
                continue
            assert lw_key is not None
            writer = rec["writer"]
            if writer not in VALID_LINK_WRITERS:
                errors.append(f"{where}: link_writer {lw_key!r} invalid writer {writer!r}")
                continue
            link_writer_records.append((lw_key, dom, where))
            domain_buckets[dom].setdefault("link-writer", {})[lw_key] = {
                "state": "present",
                "writer": writer,
            }

        # 5. Global Darwin-identity conflict proofs with exact source locations!
        # 5a. Duplicate managed destinations (same or cross kind/domain, case-insensitive Darwin key).
        by_norm: dict[str, list[tuple[str, str, str, str]]] = {}
        for nkey, raw_p, dom, kind, where in managed_records:
            by_norm.setdefault(nkey, []).append((raw_p, dom, kind, where))
        for nkey, occs in sorted(by_norm.items()):
            if len(occs) > 1:
                details = ", ".join(f"{k} {rp!r} in domain {dm!r} ({wh})" for rp, dm, k, wh in occs)
                errors.append(
                    f"conflicting user-scope destination {nkey!r} on host {host_name!r}: {details}. "
                    "Resolution: keep a single writer for each destination path"
                )

        # 5b. Proper ancestor/descendant overlap among managed destinations.
        for nkey, occs in sorted(by_norm.items()):
            rp, dm, k, wh = occs[0]
            for anc in proper_ancestors(nkey):
                anc_occs = by_norm.get(anc)
                if anc_occs is not None:
                    arp, adm, ak, awh = anc_occs[0]
                    errors.append(
                        f"nested managed destination conflict on host {host_name!r}: "
                        f"{ak} {arp!r} in domain {adm!r} ({awh}) is an ancestor of "
                        f"{k} {rp!r} in domain {dm!r} ({wh}). "
                        "Resolution: remove one of the overlapping paths"
                    )

        # 5c. Pairwise link-writer overlap (exact, prefix, ancestor/descendant).
        for i, (k1, d1, w1) in enumerate(link_writer_records):
            for k2, d2, w2 in link_writer_records[i + 1 :]:
                if link_writers_conflict(k1, k2):
                    errors.append(
                        f"overlapping link-writer claims on host {host_name!r}: "
                        f"{k1!r} in domain {d1!r} ({w1}) conflicts with {k2!r} in domain {d2!r} ({w2}). "
                        "Resolution: narrow or remove one of the overlapping link-writer claims"
                    )

        # 5d. Link-writer vs managed destination (file/symlink) disjointness.
        for lw_key, lw_dom, lw_where in link_writer_records:
            for _, raw_p, m_dom, m_kind, m_where in managed_records:
                if link_writer_conflicts_with_managed_path(lw_key, raw_p):
                    errors.append(
                        f"link-writer collision on host {host_name!r}: "
                        f"link-writer {lw_key!r} in domain {lw_dom!r} ({lw_where}) overlaps "
                        f"{m_kind} {raw_p!r} in domain {m_dom!r} ({m_where}). "
                        "Resolution: rename the managed entry or adjust the link-writer claim so they are disjoint"
                    )

        rendered_domains: dict[str, dict[str, Any]] = {}
        for dom in sorted(domain_buckets.keys()):
            entries = domain_buckets[dom]
            if not entries:
                continue
            rendered_domains[dom] = {
                "coverage": domain_coverages[dom],
                "entries": entries,
            }

        if errors:
            if budget_tx is not None:
                budget_tx.rollback()
            return CompiledUserScope(diagnostics=diagnostics), errors

        if budget_tx is not None:
            budget_tx.commit()
        return (
            CompiledUserScope(
                domains=rendered_domains,
                blobs=compiled_blobs,
                trees=compiled_trees,
                diagnostics=diagnostics,
            ),
            errors,
        )
    finally:
        if budget_tx is not None:
            budget_tx.rollback()
