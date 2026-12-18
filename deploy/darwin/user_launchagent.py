#!/usr/bin/env -S python3 -I -S
"""User-scope `LaunchAgent` installer, pre-first-write inspector and unattended runner (U2a / U2b).

`docs/architecture/architecture-DEFINITIVE-v3.md` §12 erratum item 6 (operator-absent mode) and
`docs/architecture/master-implementation-plan-2026-12-10.md` §3 / §3.1 (row `LaunchAgent`).

Scope and non-goals
-------------------
* NON-ROOT USER `LaunchAgent` ONLY. Every subcommand refuses `os.geteuid() == 0` (or a real uid of 0). The only plist
  directory is `<account home>/Library/LaunchAgents` (the account home comes from the password database, never from
  `$HOME`); `/Library/LaunchAgents` and `/Library/LaunchDaemons` are never written. The VM-only root `launchd` units in
  `deploy/darwin/tendcf-install.sh` are a different thing and untouched.
* Pure Python 3 stdlib, no third-party imports, and it runs under `python3 -I -S` (no environment, no user site).
  It avoids syntax newer than Python 3.8 so the system interpreter on macOS can run it.
* Schema stays `v11`: nothing here changes a schema, goal file, release format or validator behavior.

Subcommands
-----------
`digest`    print the SHA-256 pins of the interpreter, wrapper and validator bundle (operator copies them).
`render`    run every install check and print the plist to stdout; writes nothing.
`install`   run every install check, publish the plist atomically (serialized, rolled back on any later failure), write
            an `installed` record, optionally `launchctl bootstrap` (darwin only, default directory only, never implied).
`uninstall` optionally `launchctl bootout` (session type taken from the installed plist), then remove the plist and
            verify it is gone. Never touches `--state-dir`.
`inspect`   strictly read-only structured `U2a` audit artifact (`u2a_ready`, `findings`). Writes nothing.
`run-once`  what the plist runs: re-verify, stage the verified source bytes, then Step A (committed-generation
            `apply-user`) and optional Step B (non-persisting `preview` of a pending release, halting at `needs-owner`).

What is pinned (and why more than one file)
-------------------------------------------
`tools/tendcf_validate.py` loads its siblings by file path with `importlib`. A digest of the entry script alone would
leave that code unpinned, so the pin is the entry script's SHA-256 (`--expected-validator-sha256`) AND a bundle digest
over every module reachable through the loader graph (`--expected-bundle-sha256`). The loader graph is discovered with
`ast` (never a regex) and compared EXACTLY against the reviewed `REVIEWED_SIBLING_MANIFEST` below: a non-literal
loader call, an unknown loader form, or any added or removed edge refuses until the manifest is reviewed and updated.
At `run-once` the entry script and every sibling are read once through pinned descriptors, hashed, and written to a
private `0700` staging directory `<record dir>/.stages/stage-<hex>` (this tool's own namespace: only stage directories
below `.stages` are ever cleaned, and only after every one of them verifies as ours and holds only (a subset of) the
exact staged basenames of the reviewed bundle; the verified identities are re-checked while removing and an incomplete
removal is an `integrity_failure`; anything else in the record dir or in `.stages` is never touched); the validator runs
from that source-only copy with `python -I -S -B`, so neither a
stale `__pycache__/*.pyc` nor a swap between hash and exec can change the executed bytes. The interpreter itself is
pinned by resolved regular-file path (and optionally by digest) and must equal `sys.executable` and the plist's
`ProgramArguments[0]`; the macOS `/usr/bin/python3` shim is refused.

Directories and evidence files
------------------------------
This tool writes only below its own account directory `<home>/.local/state/tendcf-launchagent` (install lock, default
record dir `records/`, staging) and the plist; it never writes into the validator's `--state-dir` (canonically
`~/.local/state/tendcf`). The state dir must be disjoint from the record dir, the account directory and the LaunchAgents
dir (the plist destination, default `<home>/Library/LaunchAgents` or `--launchagents-dir`), and the LaunchAgents dir from
the record dir and the account directory (either direction of containment is `path_overlap`); the state and record dirs
must be below the account home. Disjointness is judged by name AND by filesystem identity (`st_dev`, `st_ino` of every
existing ancestor, with not-yet-existing suffixes compared NFC-normalized and case-folded; an existing directory counts as
the same object however deep each spelling reaches it, so a firmlink or bind alias at a different depth is caught), so a
case variant on a case-insensitive volume or any other alias is refused. Every verb checks BOTH the default LaunchAgents
dir and the effective `--launchagents-dir`, so `install` and `run-once` never disagree. `render`, `install` and `run-once` check this before they create a
directory, take a lock or publish anything. The plist sets `Umask` 077 (`plist_not_canonical` otherwise), `install` pre-creates
`launchd.out.log` / `launchd.err.log` as `0600`, and `inspect`/`run-once` require every existing evidence and log file to
be a regular, user-owned, single-link, exactly-`0600` file with no non-deny ACL.

Rollback anchor: the EFFECTIVE anchor (`--rollback-anchor`, the `rollback_anchor_path` pin of `device-config.json` and the
system locator `/etc/tendcf/rollback-anchor.path`, which the validator always reads when it exists; every present source
must agree) is checked read-only with the validator's own rules: strictly outside the state dir, a user-owned `0700`
parent that is on a different `st_dev` than the state dir, and an existing anchor a regular file of mode exactly `0600`. The
locator's own directory is opened without following a link (ancestors above it are resolved, so `/etc` -> `/private/etc`
is fine) and a JSON locator rejects duplicate keys and non-finite constants. An unreadable, invalid or conflicting locator
fails closed. The environment sources (`TENDCF_ROLLBACK_ANCHOR`,
`TENDCF_ANCHOR_LOCATOR_FILE`) are NOT consulted because the validator runs with a scrubbed environment, and the check is
not a substitute for the validator's own refusal at run time.

Residual risks stated plainly (see also the report): a same-UID process that can rewrite the pinned files can also
rewrite this wrapper and the plist, so the digests detect swaps and accidents but are not a defence against a
same-UID attacker who controls the wrapper; the interpreter binary has a hash-then-exec window (it cannot be staged);
the invocation record is a user-writable file, so it is evidence of behavior, not tamper-proof; the preview state
comparison is a metadata comparison before and after the child and does not prove no transient write happened.
"""

from __future__ import annotations

import argparse
import ast
from bisect import bisect_right
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import json
import math
import os
import pathlib
import plistlib
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

DEFAULT_LABEL = "org.tendcf.user-converge"
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,126}[a-z0-9]\Z")
SESSION_TYPES = ("Aqua", "Background")
DEFAULT_SESSION_TYPE = "Aqua"
DEFAULT_INTERVAL = 900
MIN_INTERVAL = 60
MAX_INTERVAL = 86400
PLIST_ENV_PATH = "/usr/bin:/bin"
PLIST_MODES = (0o600, 0o644)
DEFAULT_PLIST_MODE = 0o600
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_PLIST_BYTES = 64 * 1024
MAX_DEVICE_CONFIG_BYTES = 64 * 1024
MAX_CHILD_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_RECORD_LINE_BYTES = 4096
RECORD_ROTATE_BYTES = 8 * 1024 * 1024
MAX_RECORD_ARCHIVES = 8
MAX_SNAPSHOT_ENTRIES = 20000
MAX_SNAPSHOT_DEPTH = 64
DEFAULT_CHILD_TIMEOUT = 900.0
LOCK_TIMEOUT_SECONDS = 30.0
RECORD_FILE = "invocations.jsonl"
LOG_OUT = "launchd.out.log"
LOG_ERR = "launchd.err.log"
RECORD_DIR_FILES = (LOG_OUT, LOG_ERR, RECORD_FILE)
STAGES_DIR = ".stages"
PLIST_UMASK = 0o077
ACCOUNT_DIR_REL = "/.local/state/tendcf-launchagent"
RECORD_LOCK = ".record.lock"
RUN_LOCK = ".run.lock"
ACCOUNT_LOCK = "launchagent-install.lock"
RECORD_SCHEMA = "tendcf-launchagent-record/1"
INSPECTION_SCHEMA = "tendcf-u2a-launchagent-inspection/1"
LAUNCHCTL = "/bin/launchctl"
SYSCTL = "/usr/sbin/sysctl"
PIN_NAMES = (
    "disallow_simulated_anchor",  # N1
    "disallow_standing_grants",  # E4
    "require_briefing_sha256",  # N2
    "require_complete_display",  # N6 / E10
)
REQUIRED_DEVICE_SCHEMA = 11
REQUIRED_SUPERVISOR = "launchd"
# Mirrors `tools/tendcf_validate.py` `ALLOWED_DEVICE_MAX_SCHEMA_VERSIONS` / `ALLOWED_SUPERVISORS` / `HOST_ID_RE`.
ALLOWED_DEVICE_MAX_SCHEMA_VERSIONS = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 11})
ALLOWED_SUPERVISORS = frozenset({"launchd", "systemd", "runit", "nixos"})
HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ED25519_KEY_ID_RE = re.compile(r"^ed25519:([0-9a-f]{64})\Z")
UTC_TS_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])Z\Z"
)
DEVICE_CONFIG_KEYS = frozenset(
    {
        "schema_version",
        "host_id",
        "host_key",
        "max_schema_version",
        "created_at",
        "expected_supervisor",
        "bootstrap_owner_keys",
        "rollback_anchor_path",
        "generations_root",
        "disallow_simulated_anchor",
        "disallow_standing_grants",
        "require_briefing_sha256",
        "require_complete_display",
        "pilot_allowlist",
        "safeguard_policy",
    }
)
DEVICE_CONFIG_REQUIRED = frozenset({"schema_version", "host_id", "host_key", "max_schema_version", "created_at"})
# Parity constants mirroring `tools/v11_contract.py` (`PilotAllowlist` / E1 / E9 floor).
PILOT_ALLOWLIST_REQUIRED_KEYS = frozenset({"allowed_dest_prefixes", "allowed_domains", "allowed_kinds", "host_id", "owner_user"})
PILOT_ALLOWLIST_OPTIONAL_KEYS = frozenset({"allowed_absent_prefixes", "allowed_writer_patterns"})
PILOT_ALLOWLIST_KEYS = PILOT_ALLOWLIST_REQUIRED_KEYS | PILOT_ALLOWLIST_OPTIONAL_KEYS
PILOT_KIND_UNIVERSE = frozenset({"artifact-tree", "file", "link-writer", "symlink"})
PILOT_RESERVED_DOMAINS = frozenset({"device-trust", "interlock", "service"})
PILOT_MAX_ALLOWLIST_BYTES = 16 * 1024
PILOT_MAX_PREFIXES = 64
PILOT_MAX_DOMAINS = 16
PILOT_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
PILOT_UNIX_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]*\Z")
FORBIDDEN_HOME_USER_NAMES_FOLDED = frozenset({"root", "shared", "guest", "deleted users", "nobody", "daemon"})
PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED = (".claude/hooks", ".claude/skills")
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
    ".config/gh",
    ".aws",
    ".npmrc",
    ".gnupg",
    ".cargo",
    "agents.md",
    "claude.md",
)
# Parity constants mirroring `tools/v11_contract.py` (`SafeguardPolicy` / 2026-12-18 delegated-decisions Design A).
SAFEGUARD_TRUST_OR_POLICY = "trust_or_policy_boundary"
SAFEGUARD_DESTRUCTIVE = "destructive_delete_or_overwrite"
SAFEGUARD_PRIVILEGE_SURFACE = "privilege_or_persistence_surface"
SAFEGUARD_MASS_BLAST_RADIUS = "mass_blast_radius"
SAFEGUARD_NON_OPTOUTABLE_CATEGORIES = frozenset({SAFEGUARD_TRUST_OR_POLICY})
SAFEGUARD_OPTOUTABLE_CATEGORIES = (
    SAFEGUARD_DESTRUCTIVE,
    SAFEGUARD_MASS_BLAST_RADIUS,
    SAFEGUARD_PRIVILEGE_SURFACE,
)
SAFEGUARD_R9_CATEGORIES = frozenset({SAFEGUARD_DESTRUCTIVE, SAFEGUARD_PRIVILEGE_SURFACE})
SAFEGUARD_DEFAULT_MAX_CHANGED_ENTRIES = 10
SAFEGUARD_DEFAULT_MAX_CHANGED_DOMAINS = 2
SAFEGUARD_MAX_CHANGED_ENTRIES_CAP = 1000
SAFEGUARD_MAX_CHANGED_DOMAINS_CAP = 64
SAFEGUARD_MAX_POLICY_BYTES = 4096
SAFEGUARD_POLICY_KEYS = (
    "disabled_categories",
    "max_changed_domains",
    "max_changed_entries",
    "r9_disclosure_acknowledged",
)
# Exact mirror of `tools/v11_contract.py` `UNICODE_14_SAFE_RANGES` (tested for equality in test_user_launchagent.py).
UNICODE_14_SAFE_RANGES: Tuple[Tuple[int, int], ...] = (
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
_UNICODE_14_SAFE_STARTS: Tuple[int, ...] = tuple(lo for lo, _ in UNICODE_14_SAFE_RANGES)
VALIDATOR_ENTRY_NAME = "tendcf_validate.py"
# The reviewed loader graph of the validator bundle: module -> exactly the sibling modules it loads by file path.
# Any difference found by the `ast` scan (added edge, removed edge, non-literal call, unknown loader form) refuses.
REVIEWED_SIBLING_MANIFEST: Dict[str, Tuple[str, ...]] = {
    "tendcf_validate.py": ("approval_enforce.py", "projector.py", "tuf_release.py", "v11_contract.py", "v11_device_stage4.py"),
    "tuf_release.py": ("approval_enforce.py", "projector.py", "v11_contract.py"),
    "projector.py": ("v11_contract.py",),
    "approval_enforce.py": ("projector.py", "v11_contract.py"),
    "v11_contract.py": (),
    "v11_device_stage4.py": ("tuf_release.py", "v11_contract.py"),
}
LOADER_HELPERS = frozenset({"_load_sibling_tool", "_load_sibling"})
FORBIDDEN_LOADER_CALLS = frozenset(
    {
        "import_module",
        "__import__",
        "exec",
        "eval",
        "run_path",
        "run_module",
        "SourceFileLoader",
        "SourcelessFileLoader",
        "ExtensionFileLoader",
        "spec_from_loader",
        "load_source",
        "load_module",
    }
)
SHIM_PYTHONS = frozenset({"/usr/bin/python3", "/usr/bin/python"})
SIBLING_NAME_RE = re.compile(r"^[a-z0-9_]+\.py\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
STATE_ID_RE = re.compile(r"^[0-9]{1,20}:[0-9]{1,20}\Z")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
STATUS_RE = re.compile(r"^[a-z0-9_]{1,48}\Z")
STAGE_RE = re.compile(r"^stage-[0-9a-f]{16}\Z")
STAGE_FILE_RE = re.compile(r"^[a-z0-9_]+\.py\Z")
# A stage directory may hold only (a subset of) the exact files `_stage_validator` writes: the reviewed validator bundle.
STAGE_FILE_NAMES = frozenset(REVIEWED_SIBLING_MANIFEST)
ARCHIVE_RE = re.compile(r"^invocations\.jsonl\.[0-9]{8}T[0-9]{6}Z\.[0-9a-f]{8}\Z")
FORBIDDEN_ENV_MARKER = b"TENDCF_ALLOW_SIMULATED_ANCHOR"
# `apply-user` prints a JSON status object only when it ran its activation: `applied`, or `incomplete` (activated, sweep not
# complete). Those are the actuating outcomes. A parsed object carrying one of the NON_ACTUATING statuses declares that
# nothing was activated. Every other parsed status (including an empty object) is unknown: the effect is INCONCLUSIVE.
APPLY_ACTUATING_STATUSES = frozenset({"applied", "incomplete"})
APPLY_NON_ACTUATING_STATUSES = frozenset({"refused", "busy"})
PREVIEW_OWNER_STATUS = "previewed"
PREVIEW_NO_ACTION_STATUSES = ("already_applied", "metadata_refresh_only")

_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

# Darwin `<sys/acl.h>`: `ACL_TYPE_EXTENDED`, entry tags and `acl_get_entry` ids (mirrors tools/tendcf_validate.py).
_DARWIN_ACL_TYPE_EXTENDED = 0x00000100
_DARWIN_ACL_EXTENDED_ALLOW = 1
_DARWIN_ACL_EXTENDED_DENY = 2
_DARWIN_ACL_FIRST_ENTRY = 0
_DARWIN_ACL_NEXT_ENTRY = -1
_DARWIN_ACL_LAST_ENTRY = -2
_DARWIN_ACL_MAX_ENTRIES = 128


class LaunchAgentError(Exception):
    """A fail-closed refusal with a short machine-readable `code` (no raw file or process output)."""

    def __init__(self, code: str, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


# --------------------------------------------------------------------------------------------------------------------
# Environment seams (tests patch these functions, never `$HOME`).
# --------------------------------------------------------------------------------------------------------------------


def _account_home() -> str:
    """The account home of the effective user from the password database (never `$HOME`)."""
    return pwd.getpwuid(os.geteuid()).pw_dir


def _account_user() -> str:
    """The account username of the effective user from the password database."""
    return pwd.getpwuid(os.geteuid()).pw_name


def _refuse_root() -> None:
    if os.geteuid() == 0 or os.getuid() == 0:
        raise LaunchAgentError(
            "euid_root", "REFUSED: user-scope LaunchAgent only; refusing to run as root (never root launchd)", 1
        )


def _detail(exc: BaseException) -> str:
    """A short finding detail: the refusal text without its `REFUSED: ` prefix (the caller adds its own)."""
    text = str(exc)
    return (text[len("REFUSED: ") :] if text.startswith("REFUSED: ") else text)[:200]


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------------------------------------------------
# Darwin extended-ACL guard (a no-op elsewhere): POSIX mode and owner do not bound ACL grants.
# --------------------------------------------------------------------------------------------------------------------


def _darwin_fd_acl_tags(fd: int) -> Optional[List[int]]:
    """Entry tags of the extended ACL on an open descriptor, or `None` when it carries no ACL. Seam for tests.

    `acl_get_fd_np` returning NULL is "no ACL" only with `ENOENT`; any other errno, missing symbol, NULL entry, tag
    failure, oversized ACL, or an enumeration that cannot be proven complete raises (fail closed).
    """
    import ctypes

    def _closed(msg: str) -> LaunchAgentError:
        return LaunchAgentError("acl_probe_failed", "REFUSED: cannot establish that a path object has no third-party ACL grant: %s" % msg)

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        get_fd = getattr(libc, "acl_get_fd_np", None)
        get_entry = getattr(libc, "acl_get_entry", None)
        get_tag = getattr(libc, "acl_get_tag_type", None)
        free = getattr(libc, "acl_free", None)
    except (OSError, ImportError) as exc:
        raise _closed("libc unavailable (%s)" % exc) from None
    if get_fd is None or get_entry is None or get_tag is None or free is None:
        raise _closed("ACL libc symbols are unavailable")
    get_fd.argtypes = [ctypes.c_int, ctypes.c_int]
    get_fd.restype = ctypes.c_void_p
    get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    get_entry.restype = ctypes.c_int
    get_tag.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    get_tag.restype = ctypes.c_int
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_int
    ctypes.set_errno(0)
    acl = get_fd(fd, _DARWIN_ACL_TYPE_EXTENDED)
    if not acl:
        err = ctypes.get_errno()
        if err == errno.ENOENT:
            return None
        raise _closed("acl_get_fd_np failed (errno %d)" % err)
    try:
        tags: List[int] = []
        last_seen: Optional[int] = None
        entry_id = _DARWIN_ACL_FIRST_ENTRY
        while True:
            entry = ctypes.c_void_p()
            ctypes.set_errno(0)
            rc = get_entry(acl, entry_id, ctypes.byref(entry))
            if rc == 0:
                if not entry.value:
                    raise _closed("acl_get_entry returned a NULL entry")
                if len(tags) >= _DARWIN_ACL_MAX_ENTRIES:
                    raise _closed("ACL has more than %d entries" % _DARWIN_ACL_MAX_ENTRIES)
                tag = ctypes.c_int(-1)
                if get_tag(entry.value, ctypes.byref(tag)) != 0:
                    raise _closed("acl_get_tag_type failed")
                tags.append(tag.value)
                last_seen = entry.value
                entry_id = _DARWIN_ACL_NEXT_ENTRY
                continue
            err = ctypes.get_errno()
            if rc == -1 and err == errno.EINVAL:
                break
            raise _closed("acl_get_entry failed (rc %d, errno %d)" % (rc, err))
        if not tags:
            # An allocated ACL with no entries: the first `ACL_FIRST_ENTRY` call above already ended with the
            # documented "no more entries" error. `ACL_LAST_ENTRY` is deliberately NOT probed here: on an empty ACL
            # Darwin computes `count - 1 == -1`, whose range check need not reject it, so the probe could report a
            # bogus success and cause a false refusal. An empty ACL grants nobody anything.
            return tags
        last_entry = ctypes.c_void_p()
        ctypes.set_errno(0)
        last_rc = get_entry(acl, _DARWIN_ACL_LAST_ENTRY, ctypes.byref(last_entry))
        if not (last_rc == 0 and last_entry.value == last_seen):
            raise _closed("ACL enumeration ended before the last entry")
        return tags
    finally:
        free(acl)


def _acl_guard(fd: int, what: str) -> None:
    """On darwin refuse an object whose extended ACL could grant anyone access beyond the owner (deny-only is fine)."""
    if sys.platform != "darwin":
        return
    tags = _darwin_fd_acl_tags(fd)
    if tags is None:
        return
    for tag in tags:
        if tag != _DARWIN_ACL_EXTENDED_DENY:
            kind = "allow entry" if tag == _DARWIN_ACL_EXTENDED_ALLOW else "unknown entry tag %d" % tag
            raise LaunchAgentError("acl_unsafe", "REFUSED: %s has an extended ACL that is not deny-only (%s)" % (what, kind))


# --------------------------------------------------------------------------------------------------------------------
# No-follow path walking.
# --------------------------------------------------------------------------------------------------------------------


def _split_abs(path: str, what: str) -> List[str]:
    """Split a normalized absolute path (no `.`, `..`, empty or trailing component); `/` yields `[]`."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or len(path) > 1024:
        raise LaunchAgentError("path_invalid", "REFUSED: %s must be an absolute path" % what)
    if path == "/":
        return []
    parts = path.split("/")[1:]
    if any(p in ("", ".", "..") for p in parts):
        raise LaunchAgentError("path_invalid", "REFUSED: %s must be a normalized absolute path (no trailing or doubled slash)" % what)
    return parts


def _check_dir_stat(st: os.stat_result, *, immediate: bool, what: str) -> None:
    """Ancestor policy: owned by the user or root; not group/world writable unless it is a sticky non-immediate dir."""
    if not stat.S_ISDIR(st.st_mode):
        raise LaunchAgentError("path_unsafe", "REFUSED: %s: component is not a directory" % what)
    if st.st_uid not in (0, os.geteuid()):
        raise LaunchAgentError("path_unsafe", "REFUSED: %s: directory owned by another user" % what)
    if st.st_mode & 0o022:
        if immediate or not (st.st_mode & stat.S_ISVTX):
            raise LaunchAgentError("path_unsafe", "REFUSED: %s: directory is group/world writable" % what)


def _check_dir_fd(fd: int, *, immediate: bool, what: str) -> None:
    _check_dir_stat(os.fstat(fd), immediate=immediate, what=what)
    _acl_guard(fd, what)


def _walk(path: str, *, leaf_flags: int, what: str, create_below: Optional[str] = None) -> Tuple[int, os.stat_result]:
    """Open `path` component by component with `O_NOFOLLOW`, applying the ancestor policy and ACL guard to every directory.

    With `create_below`, missing directory levels strictly below that (existing) base are created `0700`. Returns the
    leaf fd and its fstat. Any symlink component (including a symlinked leaf) is refused.
    """
    parts = _split_abs(path, what)
    if not parts:
        raise LaunchAgentError("path_invalid", "REFUSED: %s must not be the filesystem root" % what)
    base = _split_abs(create_below, "base") if create_below is not None else None
    fd = os.open("/", _DIR_FLAGS)
    try:
        for i, comp in enumerate(parts):
            last = i == len(parts) - 1
            _check_dir_fd(fd, immediate=last, what=what)
            flags = (leaf_flags if last else _DIR_FLAGS) | os.O_NOFOLLOW
            try:
                try:
                    nfd = os.open(comp, flags, dir_fd=fd)
                except FileNotFoundError:
                    if base is None or i < len(base) or parts[: len(base)] != base:
                        raise
                    try:
                        os.mkdir(comp, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                    nfd = os.open(comp, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise LaunchAgentError("path_symlink", "REFUSED: %s: symlink or non-directory component" % what) from None
                if exc.errno == errno.ENOENT:
                    raise LaunchAgentError("path_missing", "REFUSED: %s: path does not exist" % what) from None
                raise LaunchAgentError("path_unsafe", "REFUSED: %s: cannot open (errno %d)" % (what, exc.errno)) from None
            os.close(fd)
            fd = nfd
        st = os.fstat(fd)
        _acl_guard(fd, what)
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _open_chain(path: str, *, leaf_flags: int, what: str) -> Tuple[int, os.stat_result]:
    return _walk(path, leaf_flags=leaf_flags, what=what)


def _read_fd(fd: int, cap: int, what: str) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise LaunchAgentError("file_too_large", "REFUSED: %s exceeds the size cap" % what)
        chunks.append(chunk)
    return b"".join(chunks)


def _write_all(fd: int, data: bytes) -> None:
    """Write every byte, looping over short writes; a non-positive count is a failure (never silently truncate)."""
    view = memoryview(data)
    off = 0
    while off < len(view):
        n = os.write(fd, view[off:])
        if n <= 0:
            raise LaunchAgentError("write_failed", "REFUSED: short or failed write")
        off += n


def _user_can_execute(st: os.stat_result) -> bool:
    """POSIX single-class precedence: owner, else (effective or supplementary) group, else other. Fails closed."""
    if st.st_uid == os.geteuid():
        return bool(st.st_mode & 0o100)
    try:
        in_group = st.st_gid == os.getegid() or st.st_gid in os.getgroups()
    except OSError:
        return False
    if in_group:
        return bool(st.st_mode & 0o010)
    return bool(st.st_mode & 0o001)


def _check_regular_fd(
    fd: int,
    st: os.stat_result,
    *,
    what: str,
    executable: bool = False,
    private: bool = False,
    single_link: bool = True,
    user_only: bool = False,
    exact_mode: Optional[int] = None,
) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise LaunchAgentError("file_not_regular", "REFUSED: %s is not a regular file" % what)
    if st.st_uid not in ((os.geteuid(),) if user_only else (0, os.geteuid())):
        raise LaunchAgentError("file_unsafe", "REFUSED: %s is owned by another user" % what)
    if st.st_mode & 0o022:
        raise LaunchAgentError("file_unsafe", "REFUSED: %s is group/world writable" % what)
    if private and st.st_mode & 0o077:
        raise LaunchAgentError("file_unsafe", "REFUSED: %s must be owner-only" % what)
    if exact_mode is not None and stat.S_IMODE(st.st_mode) != exact_mode:
        raise LaunchAgentError("file_unsafe", "REFUSED: %s must have mode exactly %04o" % (what, exact_mode))
    if single_link and st.st_nlink != 1:
        raise LaunchAgentError("file_unsafe", "REFUSED: %s has more than one hard link" % what)
    if executable and not _user_can_execute(st):
        raise LaunchAgentError("file_unsafe", "REFUSED: %s is not executable by this user" % what)
    _acl_guard(fd, what)


def _read_regular_st(
    path: str,
    *,
    cap: int,
    what: str,
    executable: bool = False,
    private: bool = False,
    single_link: bool = True,
    user_only: bool = False,
) -> Tuple[bytes, os.stat_result]:
    """Single no-follow open of a regular file: returns its bytes and the `fstat` of the SAME descriptor."""
    fd, st = _open_chain(path, leaf_flags=_FILE_FLAGS, what=what)
    try:
        _check_regular_fd(fd, st, what=what, executable=executable, private=private, single_link=single_link, user_only=user_only)
        return _read_fd(fd, cap, what), st
    finally:
        os.close(fd)


def _read_regular(path: str, *, cap: int, what: str, executable: bool = False, private: bool = False, single_link: bool = True) -> bytes:
    return _read_regular_st(path, cap=cap, what=what, executable=executable, private=private, single_link=single_link)[0]


def _read_regular_at(dir_fd: int, name: str, *, cap: int, what: str, user_only: bool = False) -> Tuple[bytes, os.stat_result]:
    """Read a regular file by name relative to a pinned directory fd (no-follow, single open); `user_only` also refuses a root-owned file."""
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise LaunchAgentError("file_unreadable", "REFUSED: cannot open %s (errno %d)" % (what, exc.errno)) from None
    try:
        st = os.fstat(fd)
        _check_regular_fd(fd, st, what=what, user_only=user_only)
        return _read_fd(fd, cap, what), st
    finally:
        os.close(fd)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _real_path_equals(path: str, what: str) -> None:
    """Require the path be its own `realpath` (no symlink anywhere), the 'exact resolved path' rule."""
    if os.path.realpath(path) != path:
        raise LaunchAgentError("path_symlink", "REFUSED: %s must be a resolved path (no symlinks); use %s" % (what, os.path.realpath(path)))


def _fsync(fd: int) -> None:
    os.fsync(fd)


# --------------------------------------------------------------------------------------------------------------------
# Locks (private `flock` files).
# --------------------------------------------------------------------------------------------------------------------


def _flock_file(dir_fd: int, name: str, *, wait_seconds: Optional[float]) -> Optional[int]:
    """Open (creating `0600`) and exclusively `flock` a private lock file; `wait_seconds=None` is a try-lock (None if busy)."""
    try:
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0), 0o600, dir_fd=dir_fd)
    except OSError as exc:
        raise LaunchAgentError("lock_unwritable", "REFUSED: cannot open lock file (errno %d)" % exc.errno) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            raise LaunchAgentError("lock_unsafe", "REFUSED: lock file is not a private (0600) regular file")
        _acl_guard(fd, "lock file")
        deadline = time.monotonic() + (wait_seconds or 0.0)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                    raise LaunchAgentError("lock_unwritable", "REFUSED: cannot lock (errno %d)" % exc.errno) from None
            if wait_seconds is None:
                os.close(fd)
                return None
            if time.monotonic() >= deadline:
                raise LaunchAgentError("lock_timeout", "REFUSED: another install or uninstall holds the lock")
            time.sleep(0.05)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


def account_state_dir(home: str) -> str:
    """This tool's own per-account directory (install lock, default record dir): a sibling of, never inside, the
    validator's `~/.local/state/tendcf` state directory, which this tool must not write to."""
    return home + ACCOUNT_DIR_REL


@contextlib.contextmanager
def _account_lock(home: str) -> Iterator[None]:
    """Serialize install and uninstall per account on `launchagent-install.lock` (the private dir is created if absent).

    Uninstall takes it too, so an uninstall can never interleave with a first install that is still publishing.
    """
    dfd = ensure_private_dir(account_state_dir(home), create_below=home, what="account state dir")
    try:
        lfd = _flock_file(dfd, ACCOUNT_LOCK, wait_seconds=LOCK_TIMEOUT_SECONDS)
        try:
            yield
        finally:
            if lfd is not None:
                os.close(lfd)
    finally:
        os.close(dfd)


# --------------------------------------------------------------------------------------------------------------------
# Job description, plist render and strict parse.
# --------------------------------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class JobParams:
    label: str
    python: str
    wrapper: str
    state_dir: str
    record_dir: str
    validator_path: str
    validator_sha256: str
    bundle_sha256: str
    python_sha256: Optional[str] = None
    pending_release_dir: Optional[str] = None
    rollback_anchor: Optional[str] = None
    interval: int = DEFAULT_INTERVAL
    session_type: str = DEFAULT_SESSION_TYPE


def validate_label(label: Any) -> str:
    if (
        not isinstance(label, str)
        or not LABEL_RE.match(label)
        or ".." in label
        or "." not in label
        or ".-" in label
        or "-." in label
    ):
        raise LaunchAgentError("label_invalid", "REFUSED: label must be a reverse-DNS name matching %s" % LABEL_RE.pattern, 2)
    return label


def validate_interval(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not MIN_INTERVAL <= value <= MAX_INTERVAL:
        raise LaunchAgentError("interval_invalid", "REFUSED: StartInterval must be an integer in [%d, %d]" % (MIN_INTERVAL, MAX_INTERVAL), 2)
    return value


def validate_params(p: JobParams) -> None:
    validate_label(p.label)
    validate_interval(p.interval)
    if p.session_type not in SESSION_TYPES:
        raise LaunchAgentError("session_type_invalid", "REFUSED: session type must be one of %s" % (SESSION_TYPES,), 2)
    for name in ("validator_sha256", "bundle_sha256"):
        if not SHA256_RE.match(getattr(p, name)):
            raise LaunchAgentError("digest_invalid", "REFUSED: %s must be 64 lowercase hex characters" % name, 2)
    if p.python_sha256 is not None and not SHA256_RE.match(p.python_sha256):
        raise LaunchAgentError("digest_invalid", "REFUSED: python_sha256 must be 64 lowercase hex characters", 2)
    for name in ("python", "wrapper", "state_dir", "record_dir", "validator_path"):
        _split_abs(getattr(p, name), name)
    for name in ("pending_release_dir", "rollback_anchor"):
        if getattr(p, name) is not None:
            _split_abs(getattr(p, name), name)
    if p.python in SHIM_PYTHONS:
        raise LaunchAgentError("python_shim", "REFUSED: %s is the macOS developer-tools trampoline; pin the resolved interpreter binary" % p.python, 2)
    if os.path.basename(p.validator_path) != VALIDATOR_ENTRY_NAME:
        raise LaunchAgentError("validator_name_unexpected", "REFUSED: the validator entry script must be named %s" % VALIDATOR_ENTRY_NAME, 2)


def _job_args(p: JobParams) -> List[str]:
    args = [
        "--label", p.label,
        "--python", p.python,
        "--state-dir", p.state_dir,
        "--record-dir", p.record_dir,
        "--validator-path", p.validator_path,
        "--expected-validator-sha256", p.validator_sha256,
        "--expected-bundle-sha256", p.bundle_sha256,
    ]  # fmt: skip
    if p.python_sha256 is not None:
        args += ["--expected-python-sha256", p.python_sha256]
    if p.pending_release_dir is not None:
        args += ["--pending-release-dir", p.pending_release_dir]
    if p.rollback_anchor is not None:
        args += ["--rollback-anchor", p.rollback_anchor]
    return args


def log_paths(record_dir: str) -> Tuple[str, str]:
    return record_dir + "/launchd.out.log", record_dir + "/launchd.err.log"


def render_plist(p: JobParams) -> bytes:
    validate_params(p)
    out_path, err_path = log_paths(p.record_dir)
    doc: Dict[str, Any] = {
        "Label": p.label,
        "ProgramArguments": [p.python, "-I", "-S", p.wrapper, "run-once"] + _job_args(p),
        "StartInterval": p.interval,
        "RunAtLoad": True,
        "LimitLoadToSessionType": p.session_type,
        "EnvironmentVariables": {"PATH": PLIST_ENV_PATH},
        "StandardOutPath": out_path,
        "StandardErrorPath": err_path,
        # launchd applies the job umask before it opens the Standard*Path files, so first-launch logs are created 0600.
        "Umask": PLIST_UMASK,
    }
    return plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=True)


_OPTION_FIELDS = {
    "--label": "label",
    "--python": "python",
    "--state-dir": "state_dir",
    "--record-dir": "record_dir",
    "--validator-path": "validator_path",
    "--expected-validator-sha256": "validator_sha256",
    "--expected-bundle-sha256": "bundle_sha256",
    "--expected-python-sha256": "python_sha256",
    "--pending-release-dir": "pending_release_dir",
    "--rollback-anchor": "rollback_anchor",
}
_REQUIRED_FIELDS = ("label", "python", "state_dir", "record_dir", "validator_path", "validator_sha256", "bundle_sha256")


def params_from_plist(doc: Any) -> JobParams:
    """Strictly rebuild `JobParams` from a parsed plist; anything unexpected is a refusal."""
    if not isinstance(doc, dict):
        raise LaunchAgentError("plist_unparseable", "REFUSED: plist root is not a dictionary")
    pa = doc.get("ProgramArguments")
    if (
        not isinstance(pa, list)
        or len(pa) < 5
        or not all(isinstance(x, str) for x in pa)
        or pa[1:3] != ["-I", "-S"]
        or pa[4] != "run-once"
    ):
        raise LaunchAgentError("plist_not_canonical", "REFUSED: ProgramArguments are not the canonical run-once invocation")
    rest = pa[5:]
    if len(rest) % 2:
        raise LaunchAgentError("plist_not_canonical", "REFUSED: ProgramArguments option/value pairs are unbalanced")
    fields: Dict[str, str] = {}
    for i in range(0, len(rest), 2):
        field = _OPTION_FIELDS.get(rest[i])
        if field is None or field in fields:
            raise LaunchAgentError("plist_not_canonical", "REFUSED: unknown or repeated ProgramArguments option")
        fields[field] = rest[i + 1]
    if any(f not in fields for f in _REQUIRED_FIELDS):
        raise LaunchAgentError("plist_not_canonical", "REFUSED: ProgramArguments lack a required pin")
    if fields["python"] != pa[0]:
        raise LaunchAgentError("plist_not_canonical", "REFUSED: --python differs from ProgramArguments[0]")
    umask = doc.get("Umask")
    if isinstance(umask, bool) or not isinstance(umask, int) or umask != PLIST_UMASK:
        raise LaunchAgentError("plist_not_canonical", "REFUSED: plist Umask must be the integer %d (octal 077)" % PLIST_UMASK)
    interval = doc.get("StartInterval")
    session = doc.get("LimitLoadToSessionType")
    params = JobParams(
        wrapper=pa[3],
        interval=interval if isinstance(interval, int) and not isinstance(interval, bool) else -1,
        session_type=session if isinstance(session, str) else "",
        **fields,
    )
    validate_params(params)
    return params


# --------------------------------------------------------------------------------------------------------------------
# Artifact (interpreter, wrapper, validator bundle) checks: AST loader graph + reviewed manifest.
# --------------------------------------------------------------------------------------------------------------------

_SCAN_CACHE: Dict[str, frozenset] = {}


LOADER_MODULES = frozenset({"importlib", "importlib.util", "importlib.machinery", "importlib.abc", "runpy", "imp", "pkgutil", "zipimport"})
SPEC_CALL = "spec_from_file_location"
_RESERVED_LOADER_NAMES = FORBIDDEN_LOADER_CALLS | {SPEC_CALL} | LOADER_HELPERS


class _Scope:
    """One function (or lambda) body: parameter names, single-assignment path bindings and pending loader calls."""

    def __init__(self, node: ast.AST, params: List[str]) -> None:
        self.node = node
        self.name = getattr(node, "name", None)
        self.params = params
        self.binds: Dict[str, Tuple[str, str]] = {}
        self.stores: Dict[str, int] = {}
        self.specs: List[ast.Call] = []


def _is_file_path_base(node: ast.AST) -> bool:
    """`Path(__file__).resolve()` exactly (the only base the reviewed sibling loaders use)."""
    if not (isinstance(node, ast.Call) and not node.args and not node.keywords and isinstance(node.func, ast.Attribute) and node.func.attr == "resolve"):
        return False
    inner = node.func.value
    return (
        isinstance(inner, ast.Call)
        and not inner.keywords
        and isinstance(inner.func, ast.Name)
        and inner.func.id == "Path"
        and len(inner.args) == 1
        and isinstance(inner.args[0], ast.Name)
        and inner.args[0].id == "__file__"
    )


class _LoaderScan(ast.NodeVisitor):
    """Find the sibling modules a validator-tree module loads by file path; refuse every form that cannot be bound exactly.

    The only accepted loader is `importlib.util.spec_from_file_location(<name>, <p>)` (two positional arguments, imported
    as `import importlib.util` with no alias) where `<p>` is a local variable assigned exactly once, in the same
    function, from `Path(__file__).resolve().with_name(<literal>.py)` (that literal is the edge), or, inside a reviewed
    `_load_sibling*` helper, from `with_name(<its second parameter>)` (the edges are then its literal call sites).
    Aliased imports, aliased helpers, other loader modules and any other shape of path argument refuse.
    """

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.direct: Set[str] = set()
        self._scopes: List[_Scope] = []
        self._call_funcs: Set[int] = set()

    def _bad(self, node: ast.AST, why: str) -> LaunchAgentError:
        return LaunchAgentError("validator_siblings_unresolved", "REFUSED: %s line %s: %s" % (self.filename, getattr(node, "lineno", "?"), why))

    # --- scopes -------------------------------------------------------------------------------------------------------
    @staticmethod
    def _param_names(args: ast.arguments) -> List[str]:
        names = [a.arg for a in list(getattr(args, "posonlyargs", [])) + list(args.args) + list(args.kwonlyargs)]
        names += [a.arg for a in (args.vararg, args.kwarg) if a is not None]
        return names

    @staticmethod
    def _enclosing_exprs(node: ast.AST, args: ast.arguments) -> List[ast.AST]:
        """The expressions Python evaluates in the ENCLOSING scope when a function or lambda is defined: decorators,
        parameter defaults and annotations, and the return annotation (a walrus there rebinds an enclosing name)."""
        exprs: List[ast.AST] = list(getattr(node, "decorator_list", []))
        exprs += list(args.defaults) + [d for d in args.kw_defaults if d is not None]
        all_args = list(getattr(args, "posonlyargs", [])) + list(args.args) + list(args.kwonlyargs)
        all_args += [a for a in (args.vararg, args.kwarg) if a is not None]
        exprs += [a.annotation for a in all_args if getattr(a, "annotation", None) is not None]
        returns = getattr(node, "returns", None)
        if returns is not None:
            exprs.append(returns)
        exprs += list(getattr(node, "type_params", []))
        return exprs

    def _enter(self, node: ast.AST, args: ast.arguments, body: Sequence[ast.AST]) -> None:
        for expr in self._enclosing_exprs(node, args):
            self.visit(expr)  # evaluated (and its bindings counted) in the enclosing scope, before the new scope exists
        params = self._param_names(args)
        scope = _Scope(node, params)
        for name in params:
            scope.stores[name] = scope.stores.get(name, 0) + 1
        self._scopes.append(scope)
        for child in body:
            self.visit(child)
        self._scopes.pop()
        self._resolve(scope)

    def _store(self, name: str) -> None:
        """Count one more binding (any form) of `name` in the innermost function scope."""
        if self._scopes:
            scope = self._scopes[-1]
            scope.stores[name] = scope.stores.get(name, 0) + 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._store(node.name)
        self._enter(node, node.args, node.body)

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._store(node.name)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._store(node.name)
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            self._store(name)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        # A `nonlocal` rebinds a name of SOME enclosing function (however many levels up): count it against every open
        # scope (an over-approximation only ever refuses more) so a nested rebinding of a helper parameter or of a path
        # local cannot hide from the single-binding checks.
        for name in node.names:
            for scope in self._scopes:
                scope.stores[name] = scope.stores.get(name, 0) + 1

    def visit_MatchAs(self, node: Any) -> None:  # `match` captures (Python >= 3.10 only; never called on older parsers)
        if getattr(node, "name", None):
            self._store(node.name)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node: Any) -> None:
        if getattr(node, "rest", None):
            self._store(node.rest)
        self.generic_visit(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._enter(node, node.args, [node.body])

    def _helper_param(self, scope: _Scope) -> Optional[str]:
        if scope.name in LOADER_HELPERS and len(scope.params) >= 2:
            return scope.params[1]
        return None

    def _resolve(self, scope: _Scope) -> None:
        helper_param = self._helper_param(scope)
        if helper_param is not None and scope.stores.get(helper_param, 0) != 1:
            # The edges of a helper are its literal call sites ONLY while its filename parameter reaches `with_name` unchanged.
            raise self._bad(scope.node, "a reviewed loader helper rebinds its filename parameter")
        for call in scope.specs:
            arg = call.args[1]
            kind = scope.binds.get(arg.id) if isinstance(arg, ast.Name) else None
            if kind is None or scope.stores.get(arg.id, 0) != 1 or arg.id in scope.params:
                raise self._bad(call, "spec_from_file_location path is not a single local with_name binding")
            if kind[0] == "param" and self._helper_param(scope) is None:
                raise self._bad(call, "spec_from_file_location binds a parameter outside a reviewed loader helper")

    # --- imports and names --------------------------------------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            top = alias.name.split(".")[0]
            if alias.name in LOADER_MODULES or top in ("runpy", "imp", "importlib", "pkgutil", "zipimport"):
                if alias.name != "importlib.util" or alias.asname is not None:
                    raise self._bad(node, "only a plain `import importlib.util` is a reviewed loader import")
            self._store(alias.asname or top)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if node.level == 0 and (mod in LOADER_MODULES or mod.split(".")[0] in ("runpy", "imp", "importlib", "pkgutil", "zipimport")):
            raise self._bad(node, "`from %s import ...` is not a reviewed loader import" % mod)
        for alias in node.names:
            if alias.name in _RESERVED_LOADER_NAMES or alias.name in LOADER_MODULES:
                raise self._bad(node, "importing the loader name %s is not reviewed" % alias.name)
            self._store(alias.asname or alias.name)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value in _RESERVED_LOADER_NAMES:
            raise self._bad(node, "string form of a loader name (dynamic lookup) is not reviewed")

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._store(node.id)
        if isinstance(node.ctx, ast.Load) and node.id in _RESERVED_LOADER_NAMES and id(node) not in self._call_funcs:
            raise self._bad(node, "loader name %s used other than as a direct call (alias or indirection)" % node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in _RESERVED_LOADER_NAMES and id(node) not in self._call_funcs:
            raise self._bad(node, "loader name %s used other than as a direct call (alias or indirection)" % node.attr)
        self.generic_visit(node)

    # --- bindings -----------------------------------------------------------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:
        value = node.value
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr == "with_name"
            and _is_file_path_base(value.func.value)
            and len(value.args) == 1
            and not value.keywords
            and self._scopes
        ):
            scope = self._scopes[-1]
            arg = value.args[0]
            lit = self._literal(arg)
            if lit is not None:
                scope.binds[node.targets[0].id] = ("lit", lit)
            elif isinstance(arg, ast.Name) and arg.id == self._helper_param(scope):
                scope.binds[node.targets[0].id] = ("param", arg.id)
        self.generic_visit(node)

    @staticmethod
    def _literal(node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    # --- calls --------------------------------------------------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        self._call_funcs.add(id(func))
        name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else None)
        scope = self._scopes[-1] if self._scopes else None
        if name in LOADER_HELPERS:
            if not isinstance(func, ast.Name):
                raise self._bad(node, "loader helper called through an attribute")
            lit = self._literal(node.args[1]) if len(node.args) == 2 and not node.keywords else None
            if lit is None or not SIBLING_NAME_RE.match(lit):
                raise self._bad(node, "non-literal sibling loader call")
            self.direct.add(lit)
        elif name == "with_name":
            lit = self._literal(node.args[0]) if len(node.args) == 1 and not node.keywords else None
            if lit is not None:
                if not SIBLING_NAME_RE.match(lit):
                    # Never omit an edge: a literal outside the reviewed basename grammar is itself a refusal.
                    raise self._bad(node, "with_name literal is not a reviewed sibling basename")
                self.direct.add(lit)
            else:
                arg = node.args[0] if len(node.args) == 1 and not node.keywords else None
                helper_param = self._helper_param(scope) if scope is not None else None
                if not (isinstance(arg, ast.Name) and helper_param is not None and arg.id == helper_param):
                    raise self._bad(node, "non-literal with_name outside a reviewed loader helper")
        elif name == SPEC_CALL:
            if not (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "util"
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id == "importlib"
            ):
                raise self._bad(node, "spec_from_file_location must be called as importlib.util.spec_from_file_location")
            if scope is None:
                raise self._bad(node, "module-level spec_from_file_location")
            if len(node.args) != 2 or node.keywords:
                raise self._bad(node, "spec_from_file_location must take exactly two positional arguments")
            scope.specs.append(node)
        elif name in FORBIDDEN_LOADER_CALLS:
            raise self._bad(node, "unreviewed dynamic loader form %s" % name)
        self.generic_visit(node)

    def finish(self) -> Set[str]:
        return self.direct


def scan_loader_edges(source: bytes, filename: str) -> frozenset:
    """The literal sibling module names this source loads by file path (cached by content hash)."""
    key = _sha256(source) + ":" + filename
    cached = _SCAN_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        tree = ast.parse(source, filename=filename)
        scan = _LoaderScan(filename)
        scan.visit(tree)
        edges = frozenset(scan.finish())
    except LaunchAgentError:
        raise
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise LaunchAgentError("validator_siblings_unresolved", "REFUSED: %s cannot be parsed for loader edges" % filename) from None
    _SCAN_CACHE[key] = edges
    return edges


def validator_bundle(validator_path: str) -> Dict[str, Any]:
    """Hash the entry script and every sibling module in its loader graph; return digests, the bundle digest and the bytes.

    Every file is read exactly once through its own no-follow descriptor; the returned `files` are the very bytes that were
    hashed, so staging them removes the hash-then-exec window for the validator tree.
    """
    _real_path_equals(validator_path, "validator path")
    entry = os.path.basename(validator_path)
    if entry != VALIDATOR_ENTRY_NAME:
        raise LaunchAgentError("validator_name_unexpected", "REFUSED: the validator entry script must be named %s" % VALIDATOR_ENTRY_NAME)
    script = _read_regular(validator_path, cap=MAX_FILE_BYTES, what="validator script")
    directory = os.path.dirname(validator_path)
    manifest = REVIEWED_SIBLING_MANIFEST
    direct = scan_loader_edges(script, entry)
    if not direct or direct != frozenset(manifest[entry]):
        raise LaunchAgentError("validator_siblings_unresolved", "REFUSED: the validator's loader graph differs from the reviewed manifest")
    files: Dict[str, bytes] = {}
    queue = sorted(direct)
    while queue:
        name = queue.pop()
        if name in files:
            continue
        if not SIBLING_NAME_RE.match(name) or name == entry or name not in manifest:
            raise LaunchAgentError("validator_siblings_unresolved", "REFUSED: unreviewed sibling module in the loader graph")
        data = _read_regular(directory + "/" + name, cap=MAX_FILE_BYTES, what="validator sibling %s" % name)
        edges = scan_loader_edges(data, name)
        if edges != frozenset(manifest[name]):
            raise LaunchAgentError("validator_siblings_unresolved", "REFUSED: sibling %s loader graph differs from the reviewed manifest" % name)
        files[name] = data
        queue.extend(sorted(edges - set(files)))
    names = sorted(files)
    siblings = {n: _sha256(files[n]) for n in names}
    manifest_text = "".join("%s %s\n" % (n, siblings[n]) for n in names).encode("ascii")
    return {
        "validator_sha256": _sha256(script),
        "siblings": siblings,
        "bundle_sha256": _sha256(manifest_text),
        "entry": entry,
        "files": dict(files, **{entry: script}),
    }


def check_artifacts(p: JobParams) -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
    """Verify interpreter, wrapper and validator bundle against the pinned digests; return facts and findings.

    `facts["_files"]` holds the verified validator-tree bytes (private; callers drop it before reporting).
    """
    facts: Dict[str, Any] = {"python": p.python, "wrapper": {"path": p.wrapper}, "validator": {"path": p.validator_path}}
    findings: List[Dict[str, str]] = []

    def add(code: str, exc: LaunchAgentError) -> None:
        findings.append({"code": exc.code if exc.code.startswith("acl_") else code, "detail": _detail(exc)})

    try:
        _real_path_equals(p.python, "python path")
        if p.python in SHIM_PYTHONS:
            raise LaunchAgentError("python_shim", "REFUSED: %s is the macOS developer-tools trampoline" % p.python)
        py = _read_regular(p.python, cap=MAX_FILE_BYTES, what="python interpreter", executable=True, single_link=False)
        facts["python_sha256"] = _sha256(py)
        if p.python_sha256 is not None and facts["python_sha256"] != p.python_sha256:
            findings.append({"code": "python_digest_mismatch", "detail": "interpreter digest differs from the pin"})
    except LaunchAgentError as exc:
        add("python_unsafe", exc)
    try:
        _real_path_equals(p.wrapper, "wrapper path")
        wrapper = _read_regular(p.wrapper, cap=MAX_FILE_BYTES, what="wrapper script")
        facts["wrapper"]["sha256"] = _sha256(wrapper)
    except LaunchAgentError as exc:
        add("wrapper_unsafe", exc)
    try:
        info = validator_bundle(p.validator_path)
        facts["validator"].update({"sha256": info["validator_sha256"], "bundle_sha256": info["bundle_sha256"], "siblings": sorted(info["siblings"])})
        facts["_files"] = info["files"]
        if info["validator_sha256"] != p.validator_sha256:
            findings.append({"code": "validator_digest_mismatch", "detail": "validator script digest differs from the pin"})
        if info["bundle_sha256"] != p.bundle_sha256:
            findings.append({"code": "validator_bundle_digest_mismatch", "detail": "validator sibling bundle digest differs from the pin"})
    except LaunchAgentError as exc:
        add("validator_siblings_unresolved" if exc.code == "validator_siblings_unresolved" else "validator_unsafe", exc)
    return facts, findings


# --------------------------------------------------------------------------------------------------------------------
# Device-config parity with `DeviceConfig.from_bytes` (tools/tendcf_validate.py) and the state directory (read-only).
# --------------------------------------------------------------------------------------------------------------------

_ED_P = 2**255 - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_NEUTRAL = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y < 0 or y >= _ED_P:
        return None
    u = (y * y - 1) % _ED_P
    v = (_ED_D * y * y + 1) % _ED_P
    v3 = pow(v, 3, _ED_P)
    v7 = (v3 * v3 % _ED_P) * v % _ED_P
    x = (u * v3 % _ED_P) * pow((u * v7) % _ED_P, (_ED_P - 5) // 8, _ED_P) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _ED_P:
        x = (x * _ED_SQRT_M1) % _ED_P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


def _ed_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed25519_key_ok(raw: bytes) -> bool:
    """Canonical, on-curve, non-small-order Ed25519 public key (mirrors `tuf_release.parse_ed25519_keyid`)."""
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    x = _ed_recover_x(y, val >> 255)
    if x is None:
        return False
    pt = (x, y, 1, (x * y) % _ED_P)
    acc = pt
    for _ in range(3):  # [8]A
        acc = _ed_add(acc, acc)
    return (acc[0] * _ED_NEUTRAL[2] - _ED_NEUTRAL[0] * acc[2]) % _ED_P != 0 or (acc[1] * _ED_NEUTRAL[2] - _ED_NEUTRAL[1] * acc[2]) % _ED_P != 0


def _valid_key(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    m = ED25519_KEY_ID_RE.match(value)
    return bool(m) and _ed25519_key_ok(bytes.fromhex(m.group(1)))


def _no_dup_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError("forbidden JSON constant")


def _bad_config(why: str) -> LaunchAgentError:
    return LaunchAgentError("device_config_invalid", "REFUSED: device-config.json %s" % why)


def parse_device_config(raw: bytes) -> Dict[str, Any]:
    """Validate `device-config.json` against the same contract as `DeviceConfig.from_bytes`; return the document.

    Canonical JSON (RFC 8785 for this key/type set), no duplicate keys, no non-finite constants, exact key set, valid
    `host_id` / `host_key` / `created_at`, supported `max_schema_version`, and the optional-field rules. The wrapper
    is only ever stricter than the validator (for example it rejects a boolean `schema_version`).
    """
    if not isinstance(raw, (bytes, bytearray)) or not 0 < len(raw) <= MAX_DEVICE_CONFIG_BYTES:
        raise _bad_config("has an unacceptable size")
    try:
        doc = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_no_dup_pairs, parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise _bad_config("is not strict JSON") from None
    if not isinstance(doc, dict):
        raise _bad_config("root is not an object")
    try:
        canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeEncodeError, RecursionError):
        raise _bad_config("cannot be canonicalized") from None
    if canonical != bytes(raw):
        raise _bad_config("is not canonical JSON")
    if not DEVICE_CONFIG_REQUIRED.issubset(doc) or not set(doc).issubset(DEVICE_CONFIG_KEYS):
        raise _bad_config("has an invalid key set")
    if isinstance(doc["schema_version"], bool) or doc["schema_version"] != 1 or not isinstance(doc["schema_version"], int):
        raise _bad_config("has an unsupported schema_version")
    host_id = doc["host_id"]
    if not isinstance(host_id, str) or not HOST_ID_RE.match(host_id) or host_id in (".", ".."):
        raise _bad_config("has an invalid host_id")
    if not _valid_key(doc["host_key"]):
        raise _bad_config("has an invalid host_key")
    msv = doc["max_schema_version"]
    if isinstance(msv, bool) or not isinstance(msv, int) or msv not in ALLOWED_DEVICE_MAX_SCHEMA_VERSIONS:
        raise _bad_config("has an unsupported max_schema_version")
    sup = doc.get("expected_supervisor")
    if sup is not None and (not isinstance(sup, str) or sup not in ALLOWED_SUPERVISORS):
        raise _bad_config("has an invalid expected_supervisor")
    boot = doc.get("bootstrap_owner_keys")
    if boot is not None:
        if not isinstance(boot, list) or not boot:
            raise _bad_config("has an invalid bootstrap_owner_keys")
        seen: Set[str] = set()
        for k in boot:
            if not _valid_key(k) or k == doc["host_key"] or k in seen:
                raise _bad_config("has an invalid bootstrap_owner_keys entry")
            seen.add(k)
    anchor = doc.get("rollback_anchor_path")
    if anchor is not None and (not isinstance(anchor, str) or not anchor.startswith("/") or "\x00" in anchor):
        raise _bad_config("has an invalid rollback_anchor_path")
    gens = doc.get("generations_root")
    if gens is not None and (not isinstance(gens, str) or not gens.startswith("/") or gens == "/" or "\x00" in gens):
        raise _bad_config("has an invalid generations_root")
    for flag in PIN_NAMES:
        if flag in doc and not isinstance(doc[flag], bool):
            raise _bad_config("has a non-boolean %s" % flag)
    if doc.get("require_complete_display") is True and msv < 11:
        raise _bad_config("pins require_complete_display below schema 11")
    if "pilot_allowlist" in doc:
        if msv < 11:
            raise _bad_config("pins pilot_allowlist below schema 11")
        _validate_pilot_allowlist_doc(doc["pilot_allowlist"], expected_host_id=host_id)
    if "safeguard_policy" in doc:
        if msv < 11:
            raise _bad_config("pins safeguard_policy below schema 11")
        _validate_safeguard_policy_doc(
            doc["safeguard_policy"],
            disallow_standing_grants=doc.get("disallow_standing_grants") is True,
        )
    created = doc["created_at"]
    if not isinstance(created, str) or not UTC_TS_RE.match(created):
        raise _bad_config("has an invalid created_at")
    try:
        datetime.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")  # same call as the validator: year 0000 is refused
    except ValueError:
        raise _bad_config("has an invalid created_at calendar date") from None
    return doc


def _pilot_canonical_casefold(text: str) -> str:
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def _pilot_floor_hit(folded_rel: str) -> bool:
    if not folded_rel:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        if folded_rel == hrel or hrel.startswith(folded_rel + "/"):
            return True
        if folded_rel.startswith(hrel + "/") and hrel not in PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED:
            return True
    return False


def _pilot_glob_floor_hit(parent_rel: str, stem: str) -> bool:
    if not parent_rel or not stem:
        return True
    for hrel in HOME_PRIVILEGED_RELPATHS_FOLDED:
        cur = ""
        for part in hrel.split("/"):
            if cur == parent_rel and part.startswith(stem):
                return True
            cur = (cur + "/" + part) if cur else part
        if parent_rel == hrel and hrel not in PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED:
            return True
        if parent_rel.startswith(hrel + "/") and hrel not in PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED:
            return True
    return False


def _has_unsafe_path_char(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            continue
        idx = bisect_right(_UNICODE_14_SAFE_STARTS, cp) - 1
        if idx < 0 or cp > UNICODE_14_SAFE_RANGES[idx][1]:
            return True
    return False


def _pilot_prefix_valid(entry: Any, *, writer: bool) -> bool:
    if not isinstance(entry, str) or not 1 <= len(entry) <= 512:
        return False
    if _has_unsafe_path_char(entry) or unicodedata.normalize("NFC", entry) != entry:
        return False
    if "\\" in entry or "~" in entry or entry.startswith("/"):
        return False
    glob = entry.endswith("*")
    body = entry[:-1] if glob else entry
    if "*" in body or (writer and not glob) or (glob and not writer):
        return False
    if any(seg in ("", ".", "..") for seg in body.split("/")):
        return False
    if glob and "/" not in body:
        return False
    if glob:
        parent, _, stem = body.rpartition("/")
        if _pilot_glob_floor_hit(_pilot_canonical_casefold(parent), _pilot_canonical_casefold(stem)):
            return False
    elif _pilot_floor_hit(_pilot_canonical_casefold(entry)):
        return False
    return True


def _validate_pilot_allowlist_doc(pa: Any, *, expected_host_id: str) -> None:
    """Validate `device-config.pilot_allowlist` in parity with `v11_contract.PilotAllowlist.from_doc`."""
    if not isinstance(pa, dict):
        raise _bad_config("has a non-object pilot_allowlist")
    keys = set(pa)
    if not PILOT_ALLOWLIST_REQUIRED_KEYS.issubset(keys) or not keys.issubset(PILOT_ALLOWLIST_KEYS):
        raise _bad_config("has an invalid pilot_allowlist key set")
    if pa["host_id"] != expected_host_id:
        raise _bad_config("has pilot_allowlist.host_id differing from device-config.host_id")
    owner = pa["owner_user"]
    if (
        not isinstance(owner, str)
        or not 1 <= len(owner) <= 32
        or not PILOT_UNIX_NAME_RE.match(owner)
        or _pilot_canonical_casefold(owner) in FORBIDDEN_HOME_USER_NAMES_FOLDED
        or owner.startswith("_")
    ):
        raise _bad_config("has an invalid pilot_allowlist.owner_user")
    for name, required in (
        ("allowed_domains", True),
        ("allowed_kinds", True),
        ("allowed_dest_prefixes", True),
        ("allowed_absent_prefixes", False),
        ("allowed_writer_patterns", False),
    ):
        if name not in pa:
            continue
        vals = pa[name]
        if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
            raise _bad_config("has a malformed pilot_allowlist.%s" % name)
        if required and not vals:
            raise _bad_config("has an empty pilot_allowlist.%s" % name)
        if vals != sorted(set(vals)):
            raise _bad_config("has unsorted or duplicate entries in pilot_allowlist.%s" % name)
    if len(pa["allowed_domains"]) > PILOT_MAX_DOMAINS:
        raise _bad_config("exceeds pilot_allowlist.allowed_domains limit")
    for dom in pa["allowed_domains"]:
        if not 1 <= len(dom) <= 64 or not PILOT_IDENTIFIER_RE.match(dom) or dom in PILOT_RESERVED_DOMAINS:
            raise _bad_config("has an invalid or reserved domain in pilot_allowlist.allowed_domains")
    for kind in pa["allowed_kinds"]:
        if kind not in PILOT_KIND_UNIVERSE:
            raise _bad_config("has a disallowed kind in pilot_allowlist.allowed_kinds")
    dests = pa["allowed_dest_prefixes"]
    absents = pa.get("allowed_absent_prefixes", [])
    writers_raw = pa.get("allowed_writer_patterns", [])
    if len(dests) + len(absents) + len(writers_raw) > PILOT_MAX_PREFIXES:
        raise _bad_config("exceeds pilot_allowlist destination entry limit")
    literals: List[str] = []
    writers: List[Tuple[str, str]] = []
    for name, vals, is_writer in (
        ("allowed_dest_prefixes", dests, False),
        ("allowed_absent_prefixes", absents, False),
        ("allowed_writer_patterns", writers_raw, True),
    ):
        seen_folded: Set[str] = set()
        for entry in vals:
            if not _pilot_prefix_valid(entry, writer=is_writer):
                raise _bad_config("has an invalid or E9-forbidden entry in pilot_allowlist.%s" % name)
            fkey = _pilot_canonical_casefold(entry)
            if fkey in seen_folded:
                raise _bad_config("has Darwin-duplicate entries in pilot_allowlist.%s" % name)
            seen_folded.add(fkey)
            if is_writer:
                parent, _, base = entry[:-1].rpartition("/")
                writers.append((_pilot_canonical_casefold(parent), _pilot_canonical_casefold(base)))
            else:
                literals.append(fkey)
    for i, fa in enumerate(literals):
        for fb in literals[i + 1 :]:
            if fa == fb or fb.startswith(fa + "/") or fa.startswith(fb + "/"):
                raise _bad_config("has overlapping destination prefixes in pilot_allowlist")
        lparts = fa.split("/")
        for wparent, wstem in writers:
            pparts = wparent.split("/")
            if len(lparts) <= len(pparts):
                if pparts[: len(lparts)] == lparts:
                    raise _bad_config("has pilot_allowlist writer pattern overlapping a destination prefix")
            elif lparts[: len(pparts)] == pparts and lparts[len(pparts)].startswith(wstem):
                raise _bad_config("has pilot_allowlist writer pattern overlapping a destination prefix")
    for i, (pa_p, pa_s) in enumerate(writers):
        for pb_p, pb_s in writers[i + 1 :]:
            if pa_p == pb_p and (pa_s.startswith(pb_s) or pb_s.startswith(pa_s)):
                raise _bad_config("has overlapping writer patterns in pilot_allowlist")
    pa_bytes = _pilot_allowlist_canonical_bytes(pa)
    if len(pa_bytes) > PILOT_MAX_ALLOWLIST_BYTES:
        raise _bad_config("exceeds pilot_allowlist byte limit")


def _pilot_allowlist_canonical_bytes(pa: Dict[str, Any]) -> bytes:
    """Canonical serialized bytes matching `v11_contract.PilotAllowlist.canonical_bytes()` (omits empty optional lists)."""
    pa_canonical_doc: Dict[str, Any] = {
        "allowed_dest_prefixes": list(pa["allowed_dest_prefixes"]),
        "allowed_domains": list(pa["allowed_domains"]),
        "allowed_kinds": list(pa["allowed_kinds"]),
        "host_id": pa["host_id"],
        "owner_user": pa["owner_user"],
    }
    absents = pa.get("allowed_absent_prefixes", [])
    writers_raw = pa.get("allowed_writer_patterns", [])
    if absents:
        pa_canonical_doc["allowed_absent_prefixes"] = list(absents)
    if writers_raw:
        pa_canonical_doc["allowed_writer_patterns"] = list(writers_raw)
    return json.dumps(pa_canonical_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _safeguard_policy_canonical_bytes(sp: Dict[str, Any]) -> bytes:
    """Canonical serialized bytes matching `v11_contract.SafeguardPolicy.canonical_bytes()`."""
    return json.dumps(
        {
            "disabled_categories": list(sp["disabled_categories"]),
            "max_changed_domains": sp["max_changed_domains"],
            "max_changed_entries": sp["max_changed_entries"],
            "r9_disclosure_acknowledged": sp["r9_disclosure_acknowledged"],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _validate_safeguard_policy_doc(sp: Any, *, disallow_standing_grants: bool) -> None:
    """Validate `device-config.safeguard_policy` in parity with `v11_contract.SafeguardPolicy.from_doc`."""
    if not isinstance(sp, dict) or set(sp) != set(SAFEGUARD_POLICY_KEYS):
        raise _bad_config("has an invalid safeguard_policy key set")
    disabled = sp["disabled_categories"]
    if not isinstance(disabled, list) or not all(isinstance(c, str) for c in disabled):
        raise _bad_config("has a malformed safeguard_policy.disabled_categories")
    if disabled != sorted(set(disabled)):
        raise _bad_config("has unsorted or duplicate entries in safeguard_policy.disabled_categories")
    for cat in disabled:
        if cat in SAFEGUARD_NON_OPTOUTABLE_CATEGORIES:
            raise _bad_config("attempts to disable non-opt-outable R1/R7 safeguard category %s" % cat)
        if cat not in SAFEGUARD_OPTOUTABLE_CATEGORIES:
            raise _bad_config("has an unknown safeguard_policy category")
    max_entries = sp["max_changed_entries"]
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= SAFEGUARD_MAX_CHANGED_ENTRIES_CAP:
        raise _bad_config("has an out-of-range safeguard_policy.max_changed_entries")
    max_domains = sp["max_changed_domains"]
    if isinstance(max_domains, bool) or not isinstance(max_domains, int) or not 1 <= max_domains <= SAFEGUARD_MAX_CHANGED_DOMAINS_CAP:
        raise _bad_config("has an out-of-range safeguard_policy.max_changed_domains")
    r9_ack = sp["r9_disclosure_acknowledged"]
    if type(r9_ack) is not bool:
        raise _bad_config("has a non-boolean safeguard_policy.r9_disclosure_acknowledged")
    r9_disabled = any(cat in SAFEGUARD_R9_CATEGORIES for cat in disabled)
    if r9_disabled and not r9_ack:
        raise _bad_config("disables an R9 safeguard category without r9_disclosure_acknowledged=true")
    if not r9_disabled and r9_ack:
        raise _bad_config("sets r9_disclosure_acknowledged=true while no R9 safeguard category is disabled")
    if len(_safeguard_policy_canonical_bytes(sp)) > SAFEGUARD_MAX_POLICY_BYTES:
        raise _bad_config("exceeds safeguard_policy byte limit")
    if disallow_standing_grants and disabled:
        raise _bad_config("disables safeguard categories while disallow_standing_grants is true")


def _committed_markers_fd(fd: int) -> List[str]:
    """Names of committed-generation markers present in a pinned state dir: `current`, `hwm.json`, a non-empty `gen/`."""
    found: List[str] = []
    try:
        for name in ("current", "hwm.json"):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
                found.append(name)
            except FileNotFoundError:
                pass
        try:
            gfd = os.open("gen", _DIR_FLAGS, dir_fd=fd)
        except FileNotFoundError:
            gfd = -1
        except OSError:
            found.append("gen")  # present but not a plain directory: treat as committed (conservative)
            gfd = -1
        if gfd >= 0:
            try:
                if os.listdir(gfd):
                    found.append("gen")
            finally:
                os.close(gfd)
    except OSError as exc:
        raise LaunchAgentError("state_dir_unsafe", "REFUSED: cannot inspect the state dir (errno %d)" % exc.errno) from None
    return sorted(found)


def committed_markers(state_dir: str) -> List[str]:
    fd, _st = _open_chain(state_dir, leaf_flags=_DIR_FLAGS, what="state dir")
    try:
        return _committed_markers_fd(fd)
    finally:
        os.close(fd)


def check_state(state_dir: str) -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
    """Read-only state facts through ONE pinned directory descriptor (mode, config, markers all from the same inode)."""
    facts: Dict[str, Any] = {"path": state_dir}
    findings: List[Dict[str, str]] = []

    def unsafe(exc: LaunchAgentError) -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
        findings.append({"code": "state_dir_unsafe", "detail": _detail(exc)})
        facts["committed_generation_present"] = None
        facts["pins"] = {n: False for n in PIN_NAMES}
        facts["consent_mode"] = None
        facts["safeguard_policy_present"] = False
        facts["safeguard_policy_sha256"] = None
        facts["safeguard_policy_opt_out_active"] = False
        facts["safeguard_policy_disabled_categories"] = []
        facts["safeguard_policy_r9_disclosure_active"] = False
        return facts, findings

    try:
        fd, st = _open_chain(state_dir, leaf_flags=_DIR_FLAGS, what="state dir")
    except LaunchAgentError as exc:
        return unsafe(exc)
    try:
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            return unsafe(LaunchAgentError("state_dir_unsafe", "REFUSED: state dir must be owned by the user with mode exactly 0700"))
        facts.update({"dev": st.st_dev, "ino": st.st_ino})
        cfg: Dict[str, Any] = {}
        try:
            # The validator loads its config only when the file's uid equals the effective uid (a root-owned `0644` file is refused).
            raw, _cst = _read_regular_at(fd, "device-config.json", cap=MAX_DEVICE_CONFIG_BYTES, what="device-config.json", user_only=True)
            cfg = parse_device_config(raw)
        except LaunchAgentError as exc:
            findings.append({"code": "device_config_invalid" if exc.code == "device_config_invalid" else "device_config_unreadable", "detail": _detail(exc)})
        pins = {n: cfg.get(n) is True for n in PIN_NAMES}
        facts["pins"] = pins
        sp = cfg.get("safeguard_policy")
        if isinstance(sp, dict):
            sp_canonical = _safeguard_policy_canonical_bytes(sp)
            sp_disabled = list(sp.get("disabled_categories", ()))
            facts["safeguard_policy_present"] = True
            facts["safeguard_policy_sha256"] = _sha256(sp_canonical)
            facts["safeguard_policy_opt_out_active"] = bool(sp_disabled)
            facts["safeguard_policy_disabled_categories"] = sp_disabled
            facts["safeguard_policy_r9_disclosure_active"] = any(c in SAFEGUARD_R9_CATEGORIES for c in sp_disabled)
        else:
            facts["safeguard_policy_present"] = False
            facts["safeguard_policy_sha256"] = None
            facts["safeguard_policy_opt_out_active"] = False
            facts["safeguard_policy_disabled_categories"] = []
            facts["safeguard_policy_r9_disclosure_active"] = False
        if pins["disallow_standing_grants"]:
            facts["consent_mode"] = "strict_per_change"
        elif facts["safeguard_policy_present"]:
            facts["consent_mode"] = "delegated_safeguards"
        else:
            facts["consent_mode"] = None
        for n in PIN_NAMES:
            if n == "disallow_standing_grants":
                # Code name kept as `pin_disallow_standing_grants_missing` for continuity; it now means
                # neither consent-mode pin (`disallow_standing_grants=true` nor `safeguard_policy`) is present.
                if not pins[n] and not facts["safeguard_policy_present"]:
                    findings.append(
                        {
                            "code": "pin_disallow_standing_grants_missing",
                            "detail": "device-config.json must pin disallow_standing_grants=true (strict per-change) or pin safeguard_policy (delegated AI mode)",
                        }
                    )
            elif not pins[n]:
                findings.append({"code": "pin_%s_missing" % n, "detail": "device-config.json does not pin %s to true" % n})
        pa = cfg.get("pilot_allowlist")
        if isinstance(pa, dict):
            pa_canonical = _pilot_allowlist_canonical_bytes(pa)
            facts["pilot_allowlist_present"] = True
            facts["pilot_allowlist_sha256"] = _sha256(pa_canonical)
            facts["pilot_allowlist_owner_user"] = pa.get("owner_user")
            facts["pilot_allowlist_domains"] = list(pa.get("allowed_domains", ()))
            facts["pilot_allowlist_kinds"] = list(pa.get("allowed_kinds", ()))
            if pa.get("owner_user") != _account_user():
                findings.append({"code": "pilot_allowlist_owner_mismatch", "detail": "device-config.json pilot_allowlist.owner_user differs from the current user"})
        else:
            facts["pilot_allowlist_present"] = False
            facts["pilot_allowlist_sha256"] = None
            facts["pilot_allowlist_owner_user"] = None
            facts["pilot_allowlist_domains"] = None
            facts["pilot_allowlist_kinds"] = None
            findings.append({"code": "pin_pilot_allowlist_missing", "detail": "device-config.json does not pin pilot_allowlist (E1/E9)"})
        msv = cfg.get("max_schema_version")
        facts["max_schema_version"] = msv if isinstance(msv, int) and not isinstance(msv, bool) else None
        if facts["max_schema_version"] != REQUIRED_DEVICE_SCHEMA:
            findings.append({"code": "max_schema_version_not_11", "detail": "device-config.json max_schema_version must be exactly %d" % REQUIRED_DEVICE_SCHEMA})
        sup = cfg.get("expected_supervisor")
        facts["expected_supervisor"] = sup if isinstance(sup, str) else None
        if sup != REQUIRED_SUPERVISOR:
            findings.append({"code": "supervisor_mismatch", "detail": "device-config.json expected_supervisor must be %s" % REQUIRED_SUPERVISOR})
        gens = cfg.get("generations_root")
        facts["generations_root"] = gens.rstrip("/") if isinstance(gens, str) else None
        pinned_anchor = cfg.get("rollback_anchor_path")
        facts["rollback_anchor_path"] = pinned_anchor if isinstance(pinned_anchor, str) else None
        host_key = cfg.get("host_key")
        facts["host_key"] = host_key if isinstance(host_key, str) else None
        try:
            markers = _committed_markers_fd(fd)
        except LaunchAgentError as exc:
            findings.append({"code": "state_dir_unsafe", "detail": _detail(exc)})
            markers = ["unreadable"]
        facts["committed_markers"] = markers
        facts["committed_generation_present"] = bool(markers)
        return facts, findings
    finally:
        os.close(fd)


# --------------------------------------------------------------------------------------------------------------------
# Private directories and the invocation record.
# --------------------------------------------------------------------------------------------------------------------


def ensure_private_dir(path: str, *, create_below: Optional[str], what: str) -> int:
    """Open (creating `0700` levels strictly below `create_below`) a private directory; return its fd.

    The leaf must be owned by the user with mode exactly `0700`; every directory on the way is prefix-checked again.
    """
    fd, st = _walk(path, leaf_flags=_DIR_FLAGS, what=what, create_below=create_below)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        os.close(fd)
        raise LaunchAgentError("dir_not_private", "REFUSED: %s must be owned by the user with mode 0700" % what)
    return fd


class RecordWriter:
    """Appends one bounded JSON line per event to `<record_dir>/invocations.jsonl` (`0600`, `O_NOFOLLOW`, locked rotation)."""

    def __init__(self, record_dir: str, home: str) -> None:
        self.record_dir = record_dir
        self.home = home
        self.dir_fd = ensure_private_dir(record_dir, create_below=home, what="record dir")

    def close(self) -> None:
        os.close(self.dir_fd)

    def _open_validated(self, *, create: bool, excl: bool = False) -> int:
        """Open the record file without blocking and validate the DESCRIPTOR (regular, ours, exactly 0600, one link)."""
        flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0)
        if create:
            flags |= os.O_CREAT
        if excl:
            flags |= os.O_EXCL
        try:
            fd = os.open(RECORD_FILE, flags, 0o600, dir_fd=self.dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ENXIO, errno.ELOOP, errno.EEXIST):
                raise LaunchAgentError("record_unsafe", "REFUSED: invocation record is not a private regular file") from None
            raise LaunchAgentError("record_unwritable", "REFUSED: cannot open invocation record (errno %d)" % exc.errno) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
                raise LaunchAgentError("record_unsafe", "REFUSED: invocation record is not a private regular file")
            _acl_guard(fd, "invocation record")
        except BaseException:
            os.close(fd)
            raise
        return fd

    def write(self, fields: Dict[str, Any]) -> None:
        line = (json.dumps(fields, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(line) > MAX_RECORD_LINE_BYTES:
            raise LaunchAgentError("record_too_large", "REFUSED: invocation record line exceeds its bound")
        lock = _flock_file(self.dir_fd, RECORD_LOCK, wait_seconds=LOCK_TIMEOUT_SECONDS)
        try:
            fd = self._open_validated(create=True)
            try:
                if os.fstat(fd).st_size >= RECORD_ROTATE_BYTES:
                    ident = os.fstat(fd)
                    os.close(fd)
                    fd = -1
                    self._rotate(ident)
                    fd = self._open_validated(create=True, excl=True)
                eof = os.fstat(fd).st_size  # under the record lock: nobody else appends between here and the write
                try:
                    _write_all(fd, line)
                    os.fsync(fd)
                except BaseException as exc:
                    self._undo_append(fd, eof, exc)
                    raise
            finally:
                if fd >= 0:
                    os.close(fd)
        finally:
            if lock is not None:
                os.close(lock)

    @staticmethod
    def _undo_append(fd: int, eof: int, cause: BaseException) -> None:
        """A failed append (a partial write, or a line that was written but not provably synced) is cut back to the EOF seen
        under the lock, so a fragment can never corrupt the next append and a never-confirmed line is never left behind.

        If the cut-back itself fails the record file is in an unknown state: report that it needs repair (the caller treats
        the evidence as uncertain) instead of the original error.
        """
        try:
            os.ftruncate(fd, eof)
            os.fsync(fd)
        except OSError as exc:
            raise LaunchAgentError(
                "record_repair_needed",
                "REFUSED: the invocation record append failed (%s) and could not be undone (errno %d); the record file needs repair and its evidence is uncertain" % (type(cause).__name__, exc.errno),
            ) from None

    def _rotate(self, ident: os.stat_result) -> None:
        """Move the (already validated) record to a collision-free archive name; verify it is the same inode."""
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        for _ in range(8):
            archive = "%s.%s.%s" % (RECORD_FILE, stamp, os.urandom(4).hex())
            try:
                os.link(RECORD_FILE, archive, src_dir_fd=self.dir_fd, dst_dir_fd=self.dir_fd)
            except FileExistsError:
                continue
            except OSError as exc:
                raise LaunchAgentError("record_unwritable", "REFUSED: cannot rotate invocation record (errno %d)" % exc.errno) from None
            moved = os.stat(archive, dir_fd=self.dir_fd, follow_symlinks=False)
            if (moved.st_dev, moved.st_ino) != (ident.st_dev, ident.st_ino):
                raise LaunchAgentError("record_unsafe", "REFUSED: invocation record was replaced during rotation")
            try:
                os.unlink(RECORD_FILE, dir_fd=self.dir_fd)
            except OSError as exc:
                # The archive is a second link to the live inode: drop it, or the next write would refuse the live file for having
                # two links and rotation could never be retried. But ONLY while BOTH names are still confirmed to be that inode: if
                # the live name is gone, replaced or cannot be checked (a same-account process may have raced us; the record lock
                # binds cooperating writers only), the archive may be the sole remaining link to the history, so it is preserved
                # and repair is reported. (The check and the unlink are two steps: that residual window is not closable here.)
                want = (ident.st_dev, ident.st_ino)
                try:
                    confirmed = all(
                        (st.st_dev, st.st_ino) == want
                        for st in (os.stat(RECORD_FILE, dir_fd=self.dir_fd, follow_symlinks=False), os.stat(archive, dir_fd=self.dir_fd, follow_symlinks=False))
                    )
                except OSError:
                    confirmed = False
                if not confirmed:
                    raise LaunchAgentError(
                        "record_repair_needed",
                        "REFUSED: record rotation failed (errno %d) and the live record name no longer verifiably holds the archived inode; the archive %s was preserved and the record file needs repair" % (exc.errno, archive),
                    ) from None
                try:
                    os.unlink(archive, dir_fd=self.dir_fd)
                except OSError:
                    raise LaunchAgentError("record_repair_needed", "REFUSED: record rotation failed (errno %d) and its archive link could not be removed; the record file needs repair" % exc.errno) from None
                raise LaunchAgentError("record_unwritable", "REFUSED: cannot rotate invocation record (errno %d)" % exc.errno) from None
            os.fsync(self.dir_fd)
            self._prune_archives()
            return
        raise LaunchAgentError("record_unwritable", "REFUSED: cannot choose a collision-free archive name")

    def _prune_archives(self) -> None:
        try:
            names = sorted(n for n in os.listdir(self.dir_fd) if ARCHIVE_RE.match(n))
            for old in names[:-MAX_RECORD_ARCHIVES]:
                st = os.stat(old, dir_fd=self.dir_fd, follow_symlinks=False)
                if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid():
                    os.unlink(old, dir_fd=self.dir_fd)
        except OSError:
            pass  # best-effort retention; never lose the live record because pruning failed


# --------------------------------------------------------------------------------------------------------------------
# LaunchAgents directory, atomic plist publication, rollback and removal under a held directory fd.
# --------------------------------------------------------------------------------------------------------------------


def launchagents_dir_for(home: str, override: Optional[str]) -> str:
    return override if override is not None else home + "/Library/LaunchAgents"


def _la_dir_leaf_ok(fd: int, st: os.stat_result) -> None:
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise LaunchAgentError("path_unsafe", "REFUSED: LaunchAgents dir must be owned by the user and not group/world writable")
    _acl_guard(fd, "LaunchAgents dir")


def _open_launchagents_dir(path: str, home: str, *, create: bool) -> int:
    """Open the LaunchAgents dir (creating missing `0700` levels only below the home); never follows a symlink."""
    fd, st = _walk(path, leaf_flags=_DIR_FLAGS, what="LaunchAgents dir", create_below=home if create and path.startswith(home + "/") else None)
    try:
        _la_dir_leaf_ok(fd, st)
    except BaseException:
        os.close(fd)
        raise
    return fd


@dataclasses.dataclass
class Publication:
    """What an install put on disk, so a later failure can restore exactly the prior state (only this install's inode)."""

    dev: int
    ino: int
    prior: Optional[bytes]
    prior_mode: Optional[int]


def _read_prior_plist(dir_fd: int, filename: str) -> Optional[Tuple[bytes, int]]:
    try:
        fd = os.open(filename, _FILE_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise LaunchAgentError("plist_unsafe", "REFUSED: existing plist path is a symlink or cannot be opened (errno %d)" % exc.errno) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise LaunchAgentError("plist_unsafe", "REFUSED: existing plist is not a regular file owned by the user")
        return _read_fd(fd, MAX_PLIST_BYTES, "existing plist"), stat.S_IMODE(st.st_mode)
    finally:
        os.close(fd)


def _write_tmp(dir_fd: int, filename: str, data: bytes, mode: int) -> Tuple[str, os.stat_result]:
    tmp = ".%s.%s.tmp" % (filename, os.urandom(6).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        try:
            _acl_guard(fd, "new plist")
            _write_all(fd, data)
            os.fchmod(fd, mode)
            os.fsync(fd)
            st = os.fstat(fd)
        finally:
            os.close(fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise
    return tmp, st


def write_plist_atomic(dir_fd: int, filename: str, data: bytes, mode: int, *, replace: bool) -> Publication:
    """Publish `data` as `filename` atomically; refuses to clobber unless `replace`; returns what rollback needs."""
    if mode not in PLIST_MODES:
        raise LaunchAgentError("plist_mode_invalid", "REFUSED: plist mode must be 0600 or 0644", 2)
    prior = _read_prior_plist(dir_fd, filename)
    if prior is not None and not replace:
        raise LaunchAgentError("plist_exists", "REFUSED: plist already exists; pass --replace to overwrite it")
    tmp, st = _write_tmp(dir_fd, filename, data, mode)
    # Everything needed to undo the publication exists BEFORE it happens, so any later failure can be rolled back.
    pub = Publication(st.st_dev, st.st_ino, prior[0] if prior else None, prior[1] if prior else None)
    try:
        if prior is None:
            try:
                os.link(tmp, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except FileExistsError:
                raise LaunchAgentError("plist_exists", "REFUSED: plist appeared concurrently; pass --replace to overwrite it") from None
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.ENOSYS, errno.EMLINK):
                    raise
                # No atomic no-clobber primitive here, and `os.replace` would overwrite a plist that appeared after the read
                # above (the account lock only excludes callers that take it). Without `--replace` that is refused; an explicit
                # `--replace` has asked for overwriting, so it still publishes (rollback removes only our own inode).
                if not replace:
                    raise LaunchAgentError(
                        "plist_publish_unsupported",
                        "REFUSED: this filesystem offers no atomic no-clobber publication (hard links are unsupported, errno %d); pass --replace to publish anyway; nothing was installed" % exc.errno,
                    ) from None
                os.replace(tmp, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                tmp = ""
        else:
            os.replace(tmp, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp = ""
    finally:
        if tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dir_fd)
    try:
        _fsync(dir_fd)
    except BaseException as exc:
        # Published but not provably durable: never leave a job eligible for the next login that has no install record.
        try:
            restore_publication(dir_fd, filename, pub)
        except (LaunchAgentError, OSError) as rb:
            raise LaunchAgentError(
                "rollback_failed",
                "REFUSED: directory sync failed (%s) and the rollback could not be verified (%s)" % (type(exc).__name__, getattr(rb, "code", type(rb).__name__)),
            ) from None
        raise
    return pub


def restore_publication(dir_fd: int, filename: str, pub: Publication) -> None:
    """Undo `write_plist_atomic`: unlink only OUR inode, or put the prior bytes back; verify; raise if it cannot be proven."""
    try:
        cur: Optional[os.stat_result] = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        cur = None
    if cur is not None and (cur.st_dev, cur.st_ino) != (pub.dev, pub.ino):
        raise LaunchAgentError("rollback_foreign", "REFUSED: the plist was replaced by another process; leaving it untouched")
    if pub.prior is None:
        if cur is not None:
            os.unlink(filename, dir_fd=dir_fd)
    else:
        # The captured mode is restored exactly (an owned `0400` plist is a legal replacement target), not coerced to a default.
        tmp, _st = _write_tmp(dir_fd, filename, pub.prior, pub.prior_mode if pub.prior_mode is not None else DEFAULT_PLIST_MODE)
        try:
            os.replace(tmp, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dir_fd)
            raise
    _fsync(dir_fd)
    now = _read_prior_plist(dir_fd, filename)
    if (pub.prior is None and now is not None) or (pub.prior is not None and (now is None or now[0] != pub.prior or now[1] != pub.prior_mode)):
        raise LaunchAgentError("rollback_unverified", "REFUSED: could not verify the plist (bytes and mode) was restored")


def _remove_plist(la_dir: str, filename: str, home: str) -> bool:
    """Remove the plist and VERIFY it is gone. `False` only when it (or its directory) genuinely does not exist."""
    try:
        dir_fd = _open_launchagents_dir(la_dir, home, create=False)
    except LaunchAgentError as exc:
        if exc.code == "path_missing":
            return False
        raise
    try:
        try:
            st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise LaunchAgentError("plist_unsafe", "REFUSED: plist is not a regular file owned by the user; not removing")
        os.unlink(filename, dir_fd=dir_fd)
        os.fsync(dir_fd)
        try:
            os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return True
        raise LaunchAgentError("plist_remove_unverified", "REFUSED: the plist is still present after removal")
    finally:
        os.close(dir_fd)


def _preflight_removal(la_dir: str, filename: str, home: str) -> None:
    """Read-only: the checks `_remove_plist` will make, so a refusal comes BEFORE any `launchctl bootout`.

    A genuinely absent directory or plist passes (an explicit `--session-type` may still stop a loaded job); an unsafe
    directory, or a plist that is not a regular file owned by the user, raises.
    """
    try:
        dir_fd = _open_launchagents_dir(la_dir, home, create=False)
    except LaunchAgentError as exc:
        if exc.code == "path_missing":
            return
        raise
    try:
        try:
            st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise LaunchAgentError("plist_unsafe", "REFUSED: plist is not a regular file owned by the user; not removing")
    finally:
        os.close(dir_fd)


def _installed_session_type(la_dir: str, filename: str, home: str) -> Optional[str]:
    """`LimitLoadToSessionType` of the installed plist, or `None` when it is absent or unreadable."""
    try:
        raw, _st = _read_regular_st(la_dir + "/" + filename, cap=MAX_PLIST_BYTES, what="plist", user_only=True)
        doc = plistlib.loads(raw)
    except (LaunchAgentError, ValueError, OSError, plistlib.InvalidFileException):
        return None
    except Exception:  # noqa: BLE001 - plistlib raises many types for malformed input
        return None
    sess = doc.get("LimitLoadToSessionType") if isinstance(doc, dict) else None
    return sess if sess in SESSION_TYPES else None


# --------------------------------------------------------------------------------------------------------------------
# Job path checks shared by install preflight and inspect (read-only).
# --------------------------------------------------------------------------------------------------------------------


def _check_release_dir(path: str) -> None:
    fd, st = _open_chain(path, leaf_flags=_DIR_FLAGS, what="pending release dir")
    os.close(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise LaunchAgentError("path_unsafe", "REFUSED: pending release dir must be owned by the user and not group/world writable")


def _device_id(st: os.stat_result) -> int:
    """Filesystem identity used for the rollback-domain independence check (a seam for hermetic tests)."""
    return st.st_dev


def _normalize_anchor_path(path: str) -> str:
    """The validator's `_normalize_anchor_cmp_path`: real parent directory plus the final name."""
    parent, name = os.path.split(path)
    return os.path.join(os.path.realpath(parent or "/"), name)


# The validator ALWAYS inspects this system-wide locator when it exists (alongside `--rollback-anchor` and the device-config
# pin), so the effective-anchor check must too. It is a module constant (read at call time) so tests can point it elsewhere.
SYSTEM_ANCHOR_LOCATOR = "/etc/tendcf/rollback-anchor.path"
MAX_LOCATOR_BYTES = 4096


def _locator_invalid(why: str) -> LaunchAgentError:
    return LaunchAgentError("rollback_anchor_locator_invalid", "REFUSED: the system rollback-anchor locator %s" % why)


def _read_anchor_locator(locator: str, host_key: Optional[str]) -> Optional[str]:
    """Read-only mirror of the validator's `_read_anchor_locator_file` for the system locator; `None` if absent or no entry for this host.

    Absent (a genuine ENOENT for the file or for its directory; any other lookup failure is NOT absence) is no source. Present, it must be a regular, single-open file owned by root or this user, not
    group/world writable, at most 4096 bytes of strict UTF-8, holding either one absolute path or (when it starts with `{`)
    a JSON object mapping `host_key` to an absolute path. Anything else, or an unreadable locator, fails closed.
    """
    parent, name = os.path.split(locator)
    # Resolve only the ancestors ABOVE the locator's own directory (so a platform alias such as `/etc` -> `/private/etc` is
    # fine), then open that final directory without following a link: a symlinked `/etc/tendcf` is refused, as the validator does.
    grand, pname = os.path.split(parent or "/")
    real_parent = os.path.join(os.path.realpath(grand or "/"), pname) if pname else "/"
    try:
        pfd, _pst = _open_chain(real_parent, leaf_flags=_DIR_FLAGS, what="anchor locator dir")
    except LaunchAgentError as exc:
        if exc.code == "path_missing":
            return None  # ENOENT only: no such directory, so no locator. EACCES, ENOTDIR, ELOOP and the rest fail closed.
        raise _locator_invalid("directory cannot be opened safely") from None
    try:
        try:
            fd = os.open(name, _FILE_FLAGS, dir_fd=pfd)
        except FileNotFoundError:
            return None
        except OSError:
            raise _locator_invalid("cannot be opened (a symlink or an unreadable file)") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise _locator_invalid("is not a regular file")
            if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
                raise _locator_invalid("has an unsafe owner or mode")
            _acl_guard(fd, "anchor locator")
            raw = os.read(fd, MAX_LOCATOR_BYTES + 1)
        except OSError:
            raise _locator_invalid("cannot be read") from None
        finally:
            os.close(fd)
    finally:
        os.close(pfd)
    if len(raw) > MAX_LOCATOR_BYTES:
        raise _locator_invalid("exceeds %d bytes" % MAX_LOCATOR_BYTES)
    try:
        text = raw.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        raise _locator_invalid("is not valid UTF-8") from None
    if not text:
        raise _locator_invalid("is empty")
    if text.startswith("{"):
        try:
            mapping = json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            raise _locator_invalid("is not valid JSON, or has a duplicate key or a non-finite constant") from None
        if not isinstance(mapping, dict):
            raise _locator_invalid("JSON is not an object")
        if host_key is None:
            raise _locator_invalid("is host-keyed but this host's key is unknown (device-config.json is unreadable)")
        entry = mapping.get(host_key)
        if entry is None:
            return None
        if not isinstance(entry, str) or not entry.startswith("/") or "\x00" in entry:
            raise _locator_invalid("holds an invalid path for this host")
        return str(pathlib.PurePosixPath(entry))
    if not text.startswith("/") or "\x00" in text or "\n" in text:
        raise _locator_invalid("must contain a single absolute path")
    return str(pathlib.PurePosixPath(text))


def _check_rollback_anchor(cli_path: Optional[str], pinned_path: Optional[str], state_dir: str, host_key: Optional[str] = None) -> None:
    """Read-only check of the EFFECTIVE rollback anchor against the validator's own non-mutating rules.

    The effective anchor is the one every source names: `--rollback-anchor` (`cli_path`), the `rollback_anchor_path` pin of
    `device-config.json` (`pinned_path`) and the system locator `SYSTEM_ANCHOR_LOCATOR` (always consulted when present, even
    if the other two are absent; `host_key` selects the entry of a host-keyed JSON locator). All present sources must name
    the same file. The anchor must be strictly outside the state dir, its parent a private (`0700`, user-owned) directory
    that is on a different filesystem (`st_dev`) than the state dir, and an existing anchor a regular file of mode exactly
    `0600`. At least one source must name an anchor (the pinned `disallow_simulated_anchor` forbids a simulated one); a valid
    system locator alone is enough. Nothing is created or changed. (The `TENDCF_ROLLBACK_ANCHOR` / `TENDCF_ANCHOR_LOCATOR_FILE` environment sources
    are not consulted: the wrapper runs the validator with a scrubbed environment.)
    """
    locator = SYSTEM_ANCHOR_LOCATOR
    if locator == state_dir or locator.startswith(state_dir + "/"):
        raise LaunchAgentError("rollback_anchor_unsafe", "REFUSED: the anchor locator file must live strictly outside the state dir")
    located = _read_anchor_locator(locator, host_key)
    candidates = [c for c in (cli_path, pinned_path, located) if c is not None]
    if not candidates:
        # Every accepted job pins `disallow_simulated_anchor`, so the validator refuses an apply with no independent anchor
        # source at all (`rollback_anchor_unavailable`); a profile certified without one could never actuate.
        raise LaunchAgentError(
            "rollback_anchor_unavailable",
            "REFUSED: no rollback anchor is configured (--rollback-anchor, the device-config.json pin and the system locator all name none) and simulated anchors are disallowed",
        )
    if len({_normalize_anchor_path(c) for c in candidates}) > 1:
        raise LaunchAgentError("rollback_anchor_conflict", "REFUSED: the rollback anchors named by --rollback-anchor, device-config.json and the system locator differ")
    path = candidates[0]
    _split_abs(path, "rollback anchor")
    if path == state_dir or path.startswith(state_dir + "/"):
        raise LaunchAgentError("rollback_anchor_unsafe", "REFUSED: the rollback anchor must be strictly outside the state dir")
    parent = os.path.dirname(path) or "/"
    if parent == "/":
        raise LaunchAgentError("rollback_anchor_unsafe", "REFUSED: the rollback anchor must live in a dedicated private subdirectory")
    pfd, pst = _open_chain(parent, leaf_flags=_DIR_FLAGS, what="rollback anchor parent")
    try:
        if pst.st_uid != os.geteuid() or stat.S_IMODE(pst.st_mode) != 0o700:
            raise LaunchAgentError("rollback_anchor_unsafe", "REFUSED: the rollback anchor's directory must be owned by the user with mode 0700")
        try:
            sfd, sst = _open_chain(state_dir, leaf_flags=_DIR_FLAGS, what="state dir")
        except LaunchAgentError:
            raise LaunchAgentError("rollback_anchor_unsafe", "REFUSED: cannot establish the state dir's filesystem for the rollback-domain check") from None
        os.close(sfd)
        if _device_id(pst) == _device_id(sst):
            raise LaunchAgentError("rollback_anchor_same_domain", "REFUSED: the rollback anchor shares a filesystem (st_dev) with the state dir; an independent volume is required")
        try:
            fd = os.open(os.path.basename(path), _FILE_FLAGS, dir_fd=pfd)
        except FileNotFoundError:
            return  # not created yet: the validator owns first creation
        except OSError:
            raise LaunchAgentError("rollback_anchor_unsafe", "REFUSED: the rollback anchor is a symlink or cannot be opened") from None
        try:
            _check_regular_fd(fd, os.fstat(fd), what="rollback anchor", user_only=True, private=True, exact_mode=0o600)
        finally:
            os.close(fd)
    finally:
        os.close(pfd)


def _check_record_dir(record_dir: str) -> None:
    """Read-only: the runner needs a private user-owned dir whose evidence and launchd log files pass the runner's own checks.

    Each existing file is opened without blocking and without following links and judged on the DESCRIPTOR with the exact
    predicate `RecordWriter` applies (regular, ours, mode exactly `0600`, one link, no non-deny ACL), so `inspect` cannot
    report ready for a job whose first run would refuse its own evidence.
    """
    fd, st = _open_chain(record_dir, leaf_flags=_DIR_FLAGS, what="record dir")
    try:
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise LaunchAgentError("dir_not_private", "REFUSED: record dir must be owned by the user with mode 0700")
        for name in RECORD_DIR_FILES:
            try:
                ffd = os.open(name, _FILE_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                continue
            except OSError:
                raise LaunchAgentError("launchd_log_unsafe", "REFUSED: %s is a link, a special file or cannot be opened" % name) from None
            try:
                lst = os.fstat(ffd)
                if not stat.S_ISREG(lst.st_mode) or lst.st_uid != os.geteuid() or stat.S_IMODE(lst.st_mode) != 0o600 or lst.st_nlink != 1:
                    raise LaunchAgentError("launchd_log_unsafe", "REFUSED: %s is not a private (0600) regular file" % name)
                _acl_guard(ffd, name)
            finally:
                os.close(ffd)
    finally:
        os.close(fd)


def _paths_overlap(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _open_dir_component(parent_fd: int, name: str) -> int:
    """The one lookup the identity walk performs (a test seam: a case-insensitive volume is modelled by patching this)."""
    return os.open(name, _DIR_FLAGS | os.O_NOFOLLOW, dir_fd=parent_fd)


def _fold_name(name: str) -> str:
    """A name that has no directory entry yet is compared NFC-normalized and case-folded (APFS volumes are case-insensitive)."""
    return unicodedata.normalize("NFC", name).casefold()


def _identity_chain(path: str, what: str) -> List[Tuple[Any, ...]]:
    """The filesystem identity of every component of `path`, walked from `/` with `O_NOFOLLOW` and no policy applied.

    A component that exists contributes `("id", st_dev, st_ino)`, so two spellings of one directory (a case variant on a
    case-insensitive volume, a bind or firmlink alias) produce the same element. Once a component is missing, it and every
    later component contribute a case-folded `("name", ...)` element (nothing can exist below a missing directory).
    Nothing is created. A symlink, a non-directory or an unreadable component fails closed.
    """
    parts = _split_abs(path, what)
    chain: List[Tuple[Any, ...]] = []
    fd = os.open("/", _DIR_FLAGS)
    try:
        st = os.fstat(fd)
        chain.append(("id", st.st_dev, st.st_ino))
        missing = False
        for comp in parts:
            if missing:
                chain.append(("name", _fold_name(comp)))
                continue
            try:
                nfd = _open_dir_component(fd, comp)
            except FileNotFoundError:
                missing = True
                chain.append(("name", _fold_name(comp)))
                continue
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise LaunchAgentError("path_symlink", "REFUSED: %s: symlink or non-directory component" % what) from None
                raise LaunchAgentError("path_unsafe", "REFUSED: %s: cannot establish the directory identity (errno %d)" % (what, exc.errno)) from None
            os.close(fd)
            fd = nfd
            st = os.fstat(fd)
            chain.append(("id", st.st_dev, st.st_ino))
    finally:
        os.close(fd)
    return chain


def _split_chain(chain: Sequence[Tuple[Any, ...]]) -> Tuple[List[Tuple[Any, ...]], List[Tuple[Any, ...]]]:
    """An identity chain as (existing-directory identities, missing-name suffix); the first part is never empty (`/`)."""
    n = 0
    while n < len(chain) and chain[n][0] == "id":
        n += 1
    return list(chain[:n]), list(chain[n:])


def _chains_overlap(a: Sequence[Tuple[Any, ...]], b: Sequence[Tuple[Any, ...]]) -> bool:
    """Equal or nested by filesystem identity, whatever depth each spelling reaches the directory at.

    An existing directory is the same object however it was reached (a firmlink such as `/Users` versus
    `/System/Volumes/Data/Users`, or a bind mount, appears at different depths), so a chain whose directories all exist
    overlaps another chain if its deepest directory appears ANYWHERE on the other chain's existing prefix. Chains that end
    in missing names compare their missing suffixes only when they hang below the very same existing directory.
    """
    a_ids, a_tail = _split_chain(a)
    b_ids, b_tail = _split_chain(b)
    if not a_tail and a_ids[-1] in b_ids:
        return True
    if not b_tail and b_ids[-1] in a_ids:
        return True
    if a_ids[-1] == b_ids[-1]:
        m = min(len(a_tail), len(b_tail))
        return a_tail[:m] == b_tail[:m]
    return False


MAX_PROTECTED_SUBTREE_DIRS = 50000  # existing directories enumerated below one protected root before failing closed
MAX_PROTECTED_SUBTREE_DEPTH = 32
MAX_IDENTITY_SCAN_ENTRIES = 500000  # TOTAL directory entries (files, links and directories alike) visited per root before failing closed


def _unverifiable(what: str, why: str) -> LaunchAgentError:
    return LaunchAgentError("path_identity_unverifiable", "REFUSED: %s: the subtree cannot be enumerated to prove disjointness (%s)" % (what, why))


def _scan_subtree(fd: int, depth: int, ids: Set[Tuple[int, int]], what: str, budget: List[int]) -> None:
    """Add the `(st_dev, st_ino)` of every directory below `fd` (symlinks never followed); fail closed past the caps.

    Entries are STREAMED (`scandir`, never a materialized name list) and EVERY entry visited, whatever its type, is charged
    against the shared `budget`, so a huge flat directory costs a bounded amount of memory and metadata work.
    """
    if depth >= MAX_PROTECTED_SUBTREE_DEPTH:
        raise _unverifiable(what, "nested deeper than %d levels" % MAX_PROTECTED_SUBTREE_DEPTH)
    with os.scandir(fd) as it:
        for entry in it:
            budget[0] -= 1
            if budget[0] < 0:
                raise _unverifiable(what, "more than %d directory entries" % MAX_IDENTITY_SCAN_ENTRIES)
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                st = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue  # removed while scanning: nothing left to alias
            if not stat.S_ISDIR(st.st_mode):
                continue
            key = (st.st_dev, st.st_ino)
            if key in ids:
                continue
            ids.add(key)
            if len(ids) > MAX_PROTECTED_SUBTREE_DIRS:
                raise _unverifiable(what, "more than %d directories" % MAX_PROTECTED_SUBTREE_DIRS)
            cfd = os.open(entry.name, _DIR_FLAGS, dir_fd=fd)
            try:
                _scan_subtree(cfd, depth + 1, ids, what, budget)
            finally:
                os.close(cfd)


def _descendant_dir_ids(path: str, what: str) -> Set[Tuple[int, int]]:
    """The identities of an EXISTING directory and of every directory below it (read-only, no policy, capped, fail closed).

    This is what catches an alias of an existing CHILD of a protected root (a bind mount or firmlink whose chain never
    visits the root itself): the other path's ancestor identities are tested against this set.
    """
    ids: Set[Tuple[int, int]] = set()
    fd = os.open("/", _DIR_FLAGS)
    try:
        for comp in _split_abs(path, what):
            nfd = _open_dir_component(fd, comp)
            os.close(fd)
            fd = nfd
        st = os.fstat(fd)
        ids.add((st.st_dev, st.st_ino))
        _scan_subtree(fd, 0, ids, what, [MAX_IDENTITY_SCAN_ENTRIES])
    except OSError as exc:
        raise _unverifiable(what, "errno %s" % exc.errno) from None
    finally:
        os.close(fd)
    return ids


def check_path_policy(p: JobParams, home: str, la_dir: Optional[str] = None) -> List[Dict[str, str]]:
    """Home containment, and the dirs this tool writes are pairwise disjoint (nested either way) by NAME and by IDENTITY.

    The name test is a string comparison; the identity test walks each path (read-only, nothing created) so that a case
    variant on a case-insensitive volume, or any other alias of an existing directory, cannot slip past it. The record dir
    may live inside the account directory (the default layout), but the state dir may not overlap the record dir, the
    account directory or the LaunchAgents dir, and the LaunchAgents dir may not overlap the record dir either. Both the
    default LaunchAgents dir and the effective one (`la_dir`, when it differs) are checked, by every verb. Runs before any mkdir, lock or publication.
    """
    findings: List[Dict[str, str]] = []
    for must in (p.state_dir, p.record_dir):
        if not must.startswith(home + "/"):
            findings.append({"code": "path_outside_home", "detail": "state or record dir is outside the account home"})
            break
    account = account_state_dir(home)
    pairs: List[Tuple[str, str, str, str]] = [
        ("record", p.record_dir, "state", p.state_dir),
        ("account", account, "state", p.state_dir),
    ]
    # Every verb checks the DEFAULT LaunchAgents dir as well as the effective one, so `install` and `run-once` (which only
    # knows the default) can never disagree about whether a layout is disjoint.
    la_dirs = [launchagents_dir_for(home, None)]
    if la_dir is not None and la_dir not in la_dirs:
        la_dirs.append(la_dir)
    for la in la_dirs:
        pairs += [("LaunchAgents", la, "state", p.state_dir), ("LaunchAgents", la, "record", p.record_dir), ("LaunchAgents", la, "account", account)]
    chains: Dict[str, Optional[List[Tuple[Any, ...]]]] = {}
    subtrees: Dict[str, Optional[Set[Tuple[int, int]]]] = {}

    def subtree_of(path: str) -> Optional[Set[Tuple[int, int]]]:
        if path not in subtrees:
            try:
                subtrees[path] = _descendant_dir_ids(path, "path")
            except LaunchAgentError as exc:
                subtrees[path] = None
                findings.append({"code": exc.code, "detail": _detail(exc)})  # unreadable or over-cap subtree: fail closed
        return subtrees[path]

    def chain_of(path: str) -> Optional[List[Tuple[Any, ...]]]:
        if path not in chains:
            try:
                chains[path] = _identity_chain(path, "path")
            except LaunchAgentError as exc:
                chains[path] = None
                findings.append({"code": exc.code, "detail": _detail(exc)})  # path_symlink / path_unsafe / path_invalid: fail closed
        return chains[path]

    for name_a, path_a, name_b, path_b in pairs:
        detail = "the %s dir and the %s dir must be disjoint (nested or aliased paths are refused)" % (name_a, name_b)
        if _paths_overlap(path_a, path_b):
            findings.append({"code": "path_overlap", "detail": detail})
            continue
        ca, cb = chain_of(path_a), chain_of(path_b)
        if ca is None or cb is None:
            continue
        if _chains_overlap(ca, cb):
            findings.append({"code": "path_overlap", "detail": detail + " [same filesystem object]"})
            continue
        # An alias of an existing CHILD of one root reaches the child without ever visiting the root: compare each path's
        # ancestor identities with the other root's descendant directories (a missing root has no descendants).
        for root_chain, root_path, other_chain in ((ca, path_a, cb), (cb, path_b, ca)):
            if any(c[0] == "name" for c in root_chain):
                continue
            below = subtree_of(root_path)
            if below is not None and any((c[1], c[2]) in below for c in other_chain if c[0] == "id"):
                findings.append({"code": "path_overlap", "detail": detail + " [aliases a directory below it]"})
                break
    return findings


def _raise_first(findings: Sequence[Dict[str, str]]) -> None:
    if findings:
        raise LaunchAgentError(findings[0]["code"], "REFUSED: %s" % findings[0]["detail"])


def check_job_paths(p: JobParams, home: str, *, record_must_exist: bool, state_facts: Optional[Dict[str, Any]] = None, la_dir: Optional[str] = None) -> List[Dict[str, str]]:
    findings = check_path_policy(p, home, la_dir)
    try:
        _check_record_dir(p.record_dir)
    except LaunchAgentError as exc:
        if not (exc.code == "path_missing" and not record_must_exist):
            findings.append({"code": "record_dir_unsafe", "detail": _detail(exc)})
    if p.pending_release_dir is not None:
        try:
            _check_release_dir(p.pending_release_dir)
        except LaunchAgentError as exc:
            findings.append({"code": "pending_release_unsafe", "detail": _detail(exc)})
    pinned = (state_facts or {}).get("rollback_anchor_path")
    try:
        _check_rollback_anchor(p.rollback_anchor, pinned, p.state_dir, (state_facts or {}).get("host_key"))
    except LaunchAgentError as exc:
        findings.append({"code": exc.code if exc.code.startswith("rollback_anchor_") else "rollback_anchor_unsafe", "detail": _detail(exc)})
    return findings


# --------------------------------------------------------------------------------------------------------------------
# Inspect (strictly read-only).
# --------------------------------------------------------------------------------------------------------------------


def inspect_job(
    label: str,
    *,
    home: str,
    launchagents_override: Optional[str] = None,
    expected_validator_sha256: Optional[str] = None,
    expected_bundle_sha256: Optional[str] = None,
    expected_wrapper_sha256: Optional[str] = None,
    expected_python_sha256: Optional[str] = None,
    expected_plist_sha256: Optional[str] = None,
    expected_state_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the canonical `U2a` inspection report. Writes nothing and spawns nothing.

    The `expected_*` arguments bind the audit to values the operator retained independently of the installed job.
    """
    validate_label(label)
    la_dir = launchagents_dir_for(home, launchagents_override)
    plist_path = la_dir + "/" + label + ".plist"
    findings: List[Dict[str, str]] = []
    report: Dict[str, Any] = {
        "schema": INSPECTION_SCHEMA,
        "label": label,
        "plist_path": plist_path,
        "euid_nonroot": os.geteuid() != 0,
        "root_launchd": False,
    }
    if launchagents_override is not None and la_dir != launchagents_dir_for(home, None):
        findings.append({"code": "launchagents_dir_override", "detail": "plist directory is not <home>/Library/LaunchAgents"})
    try:
        lfd, lst = _open_chain(la_dir, leaf_flags=_DIR_FLAGS, what="LaunchAgents dir")
        try:
            _la_dir_leaf_ok(lfd, lst)
        finally:
            os.close(lfd)
    except LaunchAgentError as exc:
        findings.append({"code": "launchagents_dir_unsafe", "detail": _detail(exc)})
    params: Optional[JobParams] = None
    raw: Optional[bytes] = None
    try:
        raw, st = _read_regular_st(plist_path, cap=MAX_PLIST_BYTES, what="plist", user_only=True)
        mode = stat.S_IMODE(st.st_mode)
        report["plist_mode"] = "%04o" % mode
        report["plist_sha256"] = _sha256(raw)
        if mode not in PLIST_MODES:
            findings.append({"code": "plist_unsafe", "detail": "plist mode must be 0600 or 0644"})
    except LaunchAgentError as exc:
        findings.append({"code": "plist_unsafe", "detail": _detail(exc)})
    if raw is not None:
        if expected_plist_sha256 is not None and expected_plist_sha256 != report["plist_sha256"]:
            findings.append({"code": "expected_plist_digest_mismatch", "detail": "operator-supplied plist digest differs from the installed plist"})
        if FORBIDDEN_ENV_MARKER in raw:
            findings.append({"code": "simulated_anchor_env_in_plist", "detail": "plist mentions TENDCF_ALLOW_SIMULATED_ANCHOR"})
        doc: Any = None
        try:
            doc = plistlib.loads(raw)
        except Exception:  # noqa: BLE001 - plistlib raises many types for malformed (or empty) input
            findings.append({"code": "plist_unparseable", "detail": "plist is empty or not valid XML property-list data"})
        if doc is not None:
            if isinstance(doc, dict):
                env = doc.get("EnvironmentVariables")
                report["environment_keys"] = sorted(env) if isinstance(env, dict) else []
                if env != {"PATH": PLIST_ENV_PATH}:
                    findings.append({"code": "environment_not_minimal", "detail": "EnvironmentVariables must be exactly PATH=/usr/bin:/bin"})
                if doc.get("Label") != label:
                    findings.append({"code": "plist_label_mismatch", "detail": "plist Label differs from the file name"})
            try:
                params = params_from_plist(doc)
                if render_plist(params) != raw:
                    findings.append({"code": "plist_not_canonical", "detail": "plist is not byte-identical to the canonical render of its own parameters"})
                report.update(
                    {
                        "start_interval": params.interval,
                        "limit_load_to_session_type": params.session_type,
                        "run_at_load": bool(doc.get("RunAtLoad")) if isinstance(doc, dict) else False,
                        "pending_release_dir": params.pending_release_dir,
                        "rollback_anchor": params.rollback_anchor,
                        "record_dir": params.record_dir,
                    }
                )
            except LaunchAgentError as exc:
                findings.append({"code": exc.code if exc.code.startswith("plist_") else "plist_not_canonical", "detail": _detail(exc)})
    if params is not None:
        facts, art_findings = check_artifacts(params)
        facts.pop("_files", None)
        findings.extend(art_findings)
        report["python"] = facts["python"]
        report["python_sha256"] = facts.get("python_sha256")
        report["wrapper"] = facts["wrapper"]
        report["validator"] = facts["validator"]
        report["pinned"] = {"validator_sha256": params.validator_sha256, "bundle_sha256": params.bundle_sha256}
        for exp, actual, code in (
            (expected_validator_sha256, params.validator_sha256, "expected_validator_digest_mismatch"),
            (expected_bundle_sha256, params.bundle_sha256, "expected_bundle_digest_mismatch"),
            (expected_wrapper_sha256, facts["wrapper"].get("sha256"), "expected_wrapper_digest_mismatch"),
            (expected_python_sha256, facts.get("python_sha256"), "expected_python_digest_mismatch"),
        ):
            if exp is not None and exp != actual:
                findings.append({"code": code, "detail": "operator-supplied expectation differs from the installed value"})
        state_facts, state_findings = check_state(params.state_dir)
        findings.extend(state_findings)
        report["state_dir"] = {k: state_facts.get(k) for k in ("path", "dev", "ino")}
        if expected_state_id is not None:
            dev, ino = state_facts.get("dev"), state_facts.get("ino")
            if dev is None or ino is None or not STATE_ID_RE.match(expected_state_id) or expected_state_id != "%d:%d" % (dev, ino):
                findings.append({"code": "expected_state_id_mismatch", "detail": "operator-supplied state dir identity is malformed or differs from the installed state dir"})
        report["pins"] = state_facts["pins"]
        report["consent_mode"] = state_facts.get("consent_mode")
        report["safeguard_policy_present"] = state_facts.get("safeguard_policy_present", False)
        report["safeguard_policy_sha256"] = state_facts.get("safeguard_policy_sha256")
        report["safeguard_policy_opt_out_active"] = state_facts.get("safeguard_policy_opt_out_active", False)
        report["safeguard_policy_disabled_categories"] = state_facts.get("safeguard_policy_disabled_categories", [])
        report["safeguard_policy_r9_disclosure_active"] = state_facts.get("safeguard_policy_r9_disclosure_active", False)
        report["pilot_allowlist_present"] = state_facts.get("pilot_allowlist_present", False)
        report["pilot_allowlist_sha256"] = state_facts.get("pilot_allowlist_sha256")
        report["pilot_allowlist_owner_user"] = state_facts.get("pilot_allowlist_owner_user")
        report["pilot_allowlist_domains"] = state_facts.get("pilot_allowlist_domains")
        report["pilot_allowlist_kinds"] = state_facts.get("pilot_allowlist_kinds")
        report["max_schema_version"] = state_facts.get("max_schema_version")
        report["expected_supervisor"] = state_facts.get("expected_supervisor")
        report["committed_generation_present"] = state_facts.get("committed_generation_present")
        report["committed_markers"] = state_facts.get("committed_markers", [])
        if state_facts.get("committed_generation_present") is not False:
            findings.append({"code": "committed_generation_present", "detail": "a generation is committed (or unreadable); U2a requires none before the first actuation"})
        findings.extend(check_job_paths(params, home, record_must_exist=True, state_facts=state_facts, la_dir=la_dir))
    else:
        report["committed_generation_present"] = None
        report["pins"] = {n: False for n in PIN_NAMES}
        report["consent_mode"] = None
        report["safeguard_policy_present"] = False
        report["safeguard_policy_sha256"] = None
        report["safeguard_policy_opt_out_active"] = False
        report["safeguard_policy_disabled_categories"] = []
        report["safeguard_policy_r9_disclosure_active"] = False
        report["pilot_allowlist_present"] = False
        report["pilot_allowlist_sha256"] = None
        report["pilot_allowlist_owner_user"] = None
        report["pilot_allowlist_domains"] = None
        report["pilot_allowlist_kinds"] = None
    uniq: Dict[Tuple[str, str], Dict[str, str]] = {}
    for f in findings:
        uniq[(f["code"], f["detail"])] = f
    findings = [uniq[k] for k in sorted(uniq)]
    non_committed = [f for f in findings if f["code"] != "committed_generation_present"]
    report["findings"] = findings
    report["installed_job_consistent"] = not non_committed and params is not None
    report["u2a_ready"] = not findings and params is not None
    return report


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


# --------------------------------------------------------------------------------------------------------------------
# Child process handling for `run-once`.
# --------------------------------------------------------------------------------------------------------------------


def child_env(home: str) -> Dict[str, str]:
    """The only environment a validator child receives: no `TENDCF_*`, no secrets, no caller `TMPDIR`.

    `PYTHONDONTWRITEBYTECODE` is belt and braces next to `-B` (`-I` ignores `PYTHON*` variables anyway).
    """
    return {"PATH": PLIST_ENV_PATH, "HOME": home, "PYTHONDONTWRITEBYTECODE": "1"}


def _parse_json_object(data: bytes) -> Optional[Dict[str, Any]]:
    try:
        # Duplicate keys are ambiguous evidence (last-key-wins would let a conflicting field decide): refuse them.
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_dup_pairs, parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _run_child(argv: List[str], env: Dict[str, str], timeout: float) -> Dict[str, Any]:
    """Run one validator invocation; stdout/stderr are read through pipes with a hard per-stream cap, never spooled to disk.

    Returns typed results only (never raw output). On timeout or overflow the whole process group is killed.
    """
    proc = subprocess.Popen(  # noqa: S603 - argv is built from verified pins, never a shell string
        argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, start_new_session=True
    )
    bufs: Dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    timed_out = False
    overflow = False
    sel = selectors.DefaultSelector()
    deadline = time.monotonic() + timeout

    def kill() -> None:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)

    try:
        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                kill()
                break
            for key, _ev in sel.select(min(remaining, 0.5)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = bufs[key.data]
                if len(buf) + len(chunk) > MAX_CHILD_OUTPUT_BYTES:
                    overflow = True
                    kill()
                    sel.unregister(key.fileobj)
                else:
                    buf.extend(chunk)
            if overflow:
                break
        try:
            rc = proc.wait(timeout=max(1.0, deadline - time.monotonic()) if not (timed_out or overflow) else 10.0)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill()
            try:
                rc = proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                rc = None  # unkillable child: report an unknown exit status rather than block the runner
    finally:
        kill()  # reap any grandchildren still in the process group
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            with contextlib.suppress(OSError):
                stream.close()
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            proc.wait(timeout=5)
    out = None if overflow else _parse_json_object(bytes(bufs["stdout"]))
    err = None if overflow else _parse_json_object(bytes(bufs["stderr"]))
    return {"exit_code": rc, "timed_out": timed_out, "overflow": overflow, "stdout": out, "stderr": err}


def _typed_token(value: Any, pattern: "re.Pattern[str]") -> Optional[str]:
    return value if isinstance(value, str) and pattern.match(value) else None


def _snapshot_entry(dfd: int, name: str, st: os.stat_result) -> Tuple[Any, ...]:
    if stat.S_ISDIR(st.st_mode):
        return ("d", stat.S_IMODE(st.st_mode), st.st_uid, st.st_ino)
    if stat.S_ISLNK(st.st_mode):
        return ("l", os.readlink(name, dir_fd=dfd))
    if stat.S_ISREG(st.st_mode):
        return ("f", stat.S_IMODE(st.st_mode), st.st_uid, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    return ("o", st.st_mode, st.st_ino)


STATE_ROOT_LABEL = "state"
# Root metadata lives under TUPLE keys `(ROOT_META_KEY, label)`; every directory entry lives under a STRING key
# `"<label>:<path>"`. The two key spaces are disjoint by type, so an entry literally named `@root` (or anything else a
# state dir may contain) can never collide with, and so can never hide a change to, the root's own metadata.
ROOT_META_KEY = "@root-meta"
LOCK_ABSENT = ("lock", "absent")


def _lock_identity(st: os.stat_result) -> Tuple[Any, ...]:
    """Everything that distinguishes one `lock` file from another (no timestamps: the flock file may be touched)."""
    return ("lock", st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink, st.st_size)


def _valid_empty_lock(entry: Tuple[Any, ...]) -> bool:
    """A lock identity that is a regular, empty, `0600`, single-link file owned by this user (a validly created flock file)."""
    if len(entry) != 8 or entry[0] != "lock" or entry[1] == "absent":
        return False
    _tag, _dev, _ino, mode, uid, _gid, nlink, size = entry
    return stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o600 and uid == os.geteuid() and nlink == 1 and size == 0


def _snapshot_dir(dfd: int, prefix: str, snap: Dict[Any, Tuple[Any, ...]], counter: List[int], depth: int, *, is_state_root: bool) -> bool:
    if depth > MAX_SNAPSHOT_DEPTH:
        return False
    lock_seen = False
    with os.scandir(dfd) as it:
        for entry in it:
            counter[0] += 1
            if counter[0] > MAX_SNAPSHOT_ENTRIES:
                return False
            name = entry.name
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if is_state_root and name == "lock" and stat.S_ISREG(st.st_mode):
                lock_seen = True
                snap[prefix + name] = _lock_identity(st)
                continue
            if is_state_root and name == "lock":
                lock_seen = True
            snap[prefix + name] = _snapshot_entry(dfd, name, st)
            if stat.S_ISDIR(st.st_mode):
                cfd = os.open(name, _DIR_FLAGS, dir_fd=dfd)
                try:
                    if not _snapshot_dir(cfd, prefix + name + "/", snap, counter, depth + 1, is_state_root=False):
                        return False
                finally:
                    os.close(cfd)
    if is_state_root and not lock_seen:
        snap[prefix + "lock"] = LOCK_ABSENT
    return True


def snapshot_state(roots: Sequence[Tuple[str, str]]) -> Optional[Dict[Any, Tuple[Any, ...]]]:
    """Streaming, no-follow, descriptor-based metadata snapshot of the given `(label, path)` roots; `None` if inconclusive.

    The first root must be the state dir (its `lock` file keeps its full identity, see `snapshots_compatible_for_preview`).
    Every opened root contributes its own `(st_dev, st_ino, st_mode, st_uid, st_gid)` so a change to the root itself shows.
    Other roots may be absent. Entries are counted as they stream, so an oversized tree is cut off without materializing it.
    """
    snap: Dict[Any, Tuple[Any, ...]] = {}
    counter = [0]
    try:
        for index, (label, path) in enumerate(roots):
            try:
                fd, rst = _open_chain(path, leaf_flags=_DIR_FLAGS, what="snapshot root")
            except LaunchAgentError as exc:
                if exc.code == "path_missing" and index > 0:
                    snap[(ROOT_META_KEY, label)] = ("absent",)
                    continue
                return None
            try:
                snap[(ROOT_META_KEY, label)] = ("root", rst.st_dev, rst.st_ino, rst.st_mode, rst.st_uid, rst.st_gid)
                if not _snapshot_dir(fd, label + ":", snap, counter, 0, is_state_root=index == 0):
                    return None
            finally:
                os.close(fd)
    except OSError:
        return None
    return snap


def snapshots_compatible_for_preview(before: Optional[Dict[Any, Tuple[Any, ...]]], after: Optional[Dict[Any, Tuple[Any, ...]]]) -> Optional[bool]:
    """Directional comparison for the non-persisting `preview`: `None` if either snapshot is inconclusive.

    Everything must be identical, with exactly one allowed transition: the validator's flock file `<state>/lock` may go
    from absent to a valid empty `0600` file owned by this user (first creation). A deleted lock, a replaced lock inode, a
    non-empty or re-moded lock, or a lock that was present before and differs after is a change.
    """
    if before is None or after is None:
        return None
    if set(before) != set(after):
        return False
    for key, was in before.items():
        now = after[key]
        if was == now:
            continue
        if key == STATE_ROOT_LABEL + ":lock" and was == LOCK_ABSENT and _valid_empty_lock(now):
            continue
        return False
    return True


def boot_epoch() -> Optional[int]:
    """Kernel boot time (epoch seconds) on darwin, to correlate a record with a restart; `None` elsewhere."""
    if sys.platform != "darwin":
        return None
    try:
        r = subprocess.run([SYSCTL, "-n", "kern.boottime"], capture_output=True, text=True, timeout=5, env={"PATH": PLIST_ENV_PATH}, check=False)
        m = re.search(r"sec\s*=\s*(\d+)", r.stdout)
        return int(m.group(1)) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def trigger_kind(label: str) -> Tuple[str, Dict[str, bool]]:
    """`scheduled` only when launchd started us: `XPC_SERVICE_NAME == label` AND parent pid is launchd (1)."""
    xpc = os.environ.get("XPC_SERVICE_NAME") == label
    ppid1 = os.getppid() == 1
    return ("scheduled" if xpc and ppid1 else "manual"), {"xpc_service_name_matches": xpc, "ppid_is_launchd": ppid1}


# --------------------------------------------------------------------------------------------------------------------
# Staging of the verified validator bytes (source-only, private, removed after the run).
# --------------------------------------------------------------------------------------------------------------------


def _open_stages_root(record_fd: int, *, create: bool) -> Optional[int]:
    """Open `<record dir>/.stages` (this tool's own `0700` staging namespace); `None` if absent and not creating."""
    if create:
        try:
            os.mkdir(STAGES_DIR, 0o700, dir_fd=record_fd)
        except FileExistsError:
            pass
    try:
        fd = os.open(STAGES_DIR, _DIR_FLAGS, dir_fd=record_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise LaunchAgentError("stage_unsafe", "REFUSED: the staging namespace is a link or not a directory") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise LaunchAgentError("stage_unsafe", "REFUSED: the staging namespace is not a private directory")
        _acl_guard(fd, "staging namespace")
    except BaseException:
        os.close(fd)
        raise
    return fd


StageInventory = Tuple[Tuple[int, int], Dict[str, Tuple[int, int]]]


def _scan_stage(stages_fd: int, name: str) -> StageInventory:
    """Inventory one stage directory this tool made; refuse (deleting nothing) anything else.

    The directory must be private and ours, and may hold only regular, single-link, ours files whose names are a subset of
    the exact staged basenames (`STAGE_FILE_NAMES`; a partially written stage is fine). Returns the directory identity and
    each file's `(st_dev, st_ino)`, which the removal re-verifies.
    """
    try:
        sfd = os.open(name, _DIR_FLAGS, dir_fd=stages_fd)
    except OSError:
        raise LaunchAgentError("stage_unexpected_entry", "REFUSED: a stage entry is not a plain directory; nothing was deleted") from None
    try:
        st = os.fstat(sfd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise LaunchAgentError("stage_unexpected_entry", "REFUSED: a stage directory is not private and ours; nothing was deleted")
        files: Dict[str, Tuple[int, int]] = {}
        for entry in os.listdir(sfd):
            est = os.stat(entry, dir_fd=sfd, follow_symlinks=False)
            if (
                not STAGE_FILE_RE.match(entry)
                or entry not in STAGE_FILE_NAMES
                or not stat.S_ISREG(est.st_mode)
                or est.st_uid != os.geteuid()
                or est.st_nlink != 1
            ):
                raise LaunchAgentError("stage_unexpected_entry", "REFUSED: a stage directory holds an unexpected entry; nothing was deleted")
            files[entry] = (est.st_dev, est.st_ino)
        return (st.st_dev, st.st_ino), files
    finally:
        os.close(sfd)


def _remove_stage(stages_fd: int, name: str, inventory: StageInventory) -> None:
    """Remove one inventoried stage directory. Every identity is re-verified, and ANY failure raises (never a silent partial clean)."""
    (dev, ino), files = inventory
    try:
        sfd = os.open(name, _DIR_FLAGS, dir_fd=stages_fd)
    except OSError:
        raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a stage directory changed or vanished before its removal") from None
    try:
        st = os.fstat(sfd)
        if (st.st_dev, st.st_ino) != (dev, ino):
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a stage directory was replaced before its removal; nothing more was deleted")
        entries = os.listdir(sfd)
        if set(entries) != set(files):  # a recorded file that is gone (or an extra one) means this is not the stage we recorded
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: the stage directory does not hold exactly the recorded files; nothing was deleted")

        def verify(entry: str) -> None:
            try:
                est = os.stat(entry, dir_fd=sfd, follow_symlinks=False)
            except OSError:
                raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a staged file vanished during removal") from None
            if (est.st_dev, est.st_ino) != files[entry] or not stat.S_ISREG(est.st_mode):
                raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a staged file changed during removal; nothing more was deleted")

        for entry in entries:  # verify EVERY entry before the first unlink, so a replaced file costs the genuine ones nothing ...
            verify(entry)
        for entry in entries:
            verify(entry)  # ... and again immediately before each unlink, so the per-file window is not widened by the loop
            try:
                os.unlink(entry, dir_fd=sfd)
            except OSError:
                raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a staged file could not be removed") from None
        if os.listdir(sfd):
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a stage directory was not empty after its files were removed")
        try:
            dst = os.stat(name, dir_fd=stages_fd, follow_symlinks=False)
        except OSError:
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a stage directory vanished before its removal") from None
        if (dst.st_dev, dst.st_ino) != (dev, ino):
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a stage directory was replaced before its removal")
        try:
            os.rmdir(name, dir_fd=stages_fd)
        except OSError:
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: a stage directory could not be removed") from None
    finally:
        os.close(sfd)


def _clean_stale_stages(record_fd: int) -> None:
    """Remove leftover `stage-<hex>` dirs, but only inside the owned `.stages` namespace and only after EVERY one is verified.

    Entries of `.stages` that do not look like stages are left alone; a stage with unexpected content (any name outside the
    staged basenames) aborts before any unlink. The identities verified in the first pass are verified again during the
    removal, and an incomplete removal raises. Unrelated files or directories anywhere else in the record dir are never
    inspected or removed.
    """
    sroot = _open_stages_root(record_fd, create=False)
    if sroot is None:
        return
    try:
        stale = [n for n in os.listdir(sroot) if STAGE_RE.match(n)]
        inventories = {n: _scan_stage(sroot, n) for n in stale}
        for name in stale:
            _remove_stage(sroot, name, inventories[name])
    finally:
        os.close(sroot)


class StageRecord(NamedTuple):
    """What this invocation created, frozen at creation time: the discard verifies it BEFORE deleting anything."""

    rel: str  # `.stages/stage-<16 hex>`, the path component of the staged validator
    name: str
    root_ident: Tuple[int, int]  # `(st_dev, st_ino)` of `.stages`
    dir_ident: Tuple[int, int]  # ... of the new stage directory
    files: Dict[str, Tuple[int, int]]  # ... of every staged file written into it


def _stage_validator(record_fd: int, files: Dict[str, bytes]) -> StageRecord:
    """Write the exact verified bytes into a fresh private directory below `<record dir>/.stages`; return its frozen identities."""
    sroot = _open_stages_root(record_fd, create=True)
    if sroot is None:
        raise LaunchAgentError("stage_unsafe", "REFUSED: cannot open the staging namespace")
    created: Dict[str, Tuple[int, int]] = {}
    dir_ident = (0, 0)
    try:
        rst = os.fstat(sroot)
        name = "stage-" + os.urandom(8).hex()
        os.mkdir(name, 0o700, dir_fd=sroot)
        try:
            sfd = os.open(name, _DIR_FLAGS, dir_fd=sroot)
            try:
                st = os.fstat(sfd)
                if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
                    raise LaunchAgentError("stage_unsafe", "REFUSED: staging directory is not private")
                dir_ident = (st.st_dev, st.st_ino)  # captured from our own descriptor, before anything else can fail
                _acl_guard(sfd, "staging dir")
                for fname, data in files.items():
                    fd = os.open(fname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC, 0o400, dir_fd=sfd)
                    try:
                        fst = os.fstat(fd)
                        created[fname] = (fst.st_dev, fst.st_ino)
                        _acl_guard(fd, "staged file")
                        _write_all(fd, data)
                    finally:
                        os.close(fd)
            finally:
                os.close(sfd)
        except BaseException:
            # Clean up ONLY what this call created, by the identities it captured; never inventory whatever occupies the name now
            # (a replacement could then authorize its own deletion). Anything whose origin is unproven is preserved; the next
            # run's stale discovery deals with a genuine leftover.
            with contextlib.suppress(LaunchAgentError, OSError):  # never mask the original failure
                _remove_stage(sroot, name, (dir_ident, dict(created)))
            raise
    finally:
        os.close(sroot)
    return StageRecord(STAGES_DIR + "/" + name, name, (rst.st_dev, rst.st_ino), dir_ident, created)


def _discard_stage(record_fd: int, stage: StageRecord) -> None:
    """Remove the stage THIS invocation created, and only that object.

    A missing, moved or replaced `.stages` root, stage directory or staged file is a failure (never a silent success, and a
    different directory or file that now sits at the same name is never deleted): the namespace, the directory and every
    staged file must still have the identities recorded when they were created, checked BEFORE anything is unlinked. Only
    the initial stale-stage discovery may treat a missing `.stages` as "nothing to clean".
    """
    sroot = _open_stages_root(record_fd, create=False)
    if sroot is None:
        raise LaunchAgentError("stage_cleanup_failed", "REFUSED: the staging root vanished before this run's stage was removed")
    try:
        rst = os.fstat(sroot)
        if (rst.st_dev, rst.st_ino) != stage.root_ident:
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: the staging root is not the one this run created; nothing was deleted")
        try:
            os.stat(stage.name, dir_fd=sroot, follow_symlinks=False)
        except FileNotFoundError:
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: this run's stage directory vanished before its removal") from None
        try:
            inventory = _scan_stage(sroot, stage.name)
        except LaunchAgentError as exc:
            if exc.code == "stage_unexpected_entry":
                raise LaunchAgentError("stage_cleanup_failed", "REFUSED: what sits at this run's stage name is not that stage; nothing was deleted") from None
            raise
        if inventory[0] != stage.dir_ident or inventory[1] != stage.files:
            raise LaunchAgentError("stage_cleanup_failed", "REFUSED: this run's stage directory or its files were replaced; nothing was deleted")
        _remove_stage(sroot, stage.name, (stage.dir_ident, stage.files))
    finally:
        os.close(sroot)


# --------------------------------------------------------------------------------------------------------------------
# Subcommands.
# --------------------------------------------------------------------------------------------------------------------


def _resolved_running_python() -> str:
    return os.path.realpath(sys.executable)


def _params_from_args(args: argparse.Namespace, *, home: str, wrapper: Optional[str] = None) -> JobParams:
    wrapper_path = wrapper if wrapper is not None else getattr(args, "wrapper_path", None) or os.path.realpath(os.path.abspath(__file__))
    record_dir = args.record_dir or account_state_dir(home) + "/records"
    running = _resolved_running_python()
    requested = getattr(args, "python", None) or running
    if requested != running and os.path.realpath(requested) != running:
        raise LaunchAgentError(
            "python_mismatch", "REFUSED: --python must resolve to the interpreter running this tool (%s) so the pin is the real binary" % running, 2
        )
    python = running  # always pin the resolved binary, never a symlink path
    return JobParams(
        label=args.label,
        python=python,
        wrapper=wrapper_path,
        state_dir=args.state_dir,
        record_dir=record_dir,
        validator_path=args.validator_path,
        validator_sha256=args.expected_validator_sha256,
        bundle_sha256=args.expected_bundle_sha256,
        python_sha256=args.expected_python_sha256,
        pending_release_dir=args.pending_release_dir,
        rollback_anchor=args.rollback_anchor,
        interval=args.interval if hasattr(args, "interval") else DEFAULT_INTERVAL,
        session_type=args.session_type if hasattr(args, "session_type") else DEFAULT_SESSION_TYPE,
    )


def _blocking(findings: Sequence[Dict[str, str]], *, allow_committed: bool) -> List[Dict[str, str]]:
    return [f for f in findings if not (allow_committed and f["code"] == "committed_generation_present")]


def _preflight_launchagents(la_dir: str, home: str, filename: str, *, override: bool, replace: bool, plist_mode: int) -> None:
    """Read-only checks of the plist destination (run before ANY write): mode, directory safety, existing plist."""
    if plist_mode not in PLIST_MODES:
        raise LaunchAgentError("plist_mode_invalid", "REFUSED: plist mode must be 0600 or 0644", 2)
    _split_abs(la_dir, "LaunchAgents dir")
    try:
        fd = _open_launchagents_dir(la_dir, home, create=False)
    except LaunchAgentError as exc:
        if exc.code == "path_missing" and not override:
            return  # the default directory will be created `0700` below the home
        raise
    try:
        if _read_prior_plist(fd, filename) is not None and not replace:
            raise LaunchAgentError("plist_exists", "REFUSED: plist already exists; pass --replace to overwrite it")
    finally:
        os.close(fd)


def _install_checks(p: JobParams, *, home: str, allow_committed: bool, la_dir: str) -> Dict[str, Any]:
    validate_params(p)
    _raise_first(check_path_policy(p, home, la_dir))
    facts, findings = check_artifacts(p)
    facts.pop("_files", None)
    state_facts, state_findings = check_state(p.state_dir)
    findings += state_findings
    if state_facts.get("committed_generation_present") is not False:
        findings.append({"code": "committed_generation_present", "detail": "a generation is committed (or unreadable); install refused without --allow-committed"})
    findings += check_job_paths(p, home, record_must_exist=False, state_facts=state_facts, la_dir=la_dir)
    bad = _blocking(findings, allow_committed=allow_committed)
    if bad:
        raise LaunchAgentError(bad[0]["code"], "REFUSED: %s (%d blocking finding(s): %s)" % (bad[0]["detail"], len(bad), ",".join(sorted({f["code"] for f in bad}))))
    facts["state"] = state_facts
    return facts


def cmd_digest(args: argparse.Namespace) -> int:
    _refuse_root()
    running = _resolved_running_python()
    requested = args.python or running
    if requested != running and os.path.realpath(requested) != running:
        raise LaunchAgentError("python_mismatch", "REFUSED: --python must resolve to the interpreter running this tool (%s)" % running, 2)
    python = running
    if python in SHIM_PYTHONS:
        raise LaunchAgentError("python_shim", "REFUSED: %s is the macOS developer-tools trampoline; use the resolved interpreter binary" % python, 2)
    info = validator_bundle(args.validator_path)
    _real_path_equals(python, "python path")
    out: Dict[str, Any] = {
        "validator_path": args.validator_path,
        "validator_sha256": info["validator_sha256"],
        "bundle_sha256": info["bundle_sha256"],
        "siblings": info["siblings"],
        "python": python,
        "python_sha256": _sha256(_read_regular(python, cap=MAX_FILE_BYTES, what="python interpreter", executable=True, single_link=False)),
    }
    wrapper = os.path.realpath(os.path.abspath(__file__))
    out["wrapper"] = wrapper
    out["wrapper_sha256"] = _sha256(_read_regular(wrapper, cap=MAX_FILE_BYTES, what="wrapper script"))
    print(canonical_json(out))
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    p = _params_from_args(args, home=home)
    la_dir = launchagents_dir_for(home, args.launchagents_dir)
    _install_checks(p, home=home, allow_committed=args.allow_committed, la_dir=la_dir)
    # The same read-only destination checks `install` makes (directory safety); an existing plist is not an error for a preview.
    _preflight_launchagents(la_dir, home, p.label + ".plist", override=args.launchagents_dir is not None, replace=True, plist_mode=DEFAULT_PLIST_MODE)
    sys.stdout.write(render_plist(p).decode("utf-8"))
    return 0


LAUNCHCTL_TIMEOUT_SECONDS = 60


def _launchctl(argv: List[str]) -> Optional[int]:
    """Run `launchctl`; the exit code, or `None` when it did not finish in time (what launchd did is then UNKNOWN)."""
    if sys.platform != "darwin":
        raise LaunchAgentError("not_darwin", "REFUSED: launchctl actions are only available on darwin", 2)
    try:
        r = subprocess.run([LAUNCHCTL] + argv, env={"PATH": PLIST_ENV_PATH}, stdin=subprocess.DEVNULL, capture_output=True, timeout=LAUNCHCTL_TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return None
    return r.returncode


def _domain(session_type: str) -> str:
    return ("gui/%d" if session_type == "Aqua" else "user/%d") % os.geteuid()


def cmd_install(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    if args.bootstrap:
        if sys.platform != "darwin":
            raise LaunchAgentError("not_darwin", "REFUSED: --bootstrap is only available on darwin", 2)
        if args.launchagents_dir is not None:
            raise LaunchAgentError("bootstrap_requires_default_dir", "REFUSED: --bootstrap is never combined with --launchagents-dir", 2)
    p = _params_from_args(args, home=home)
    la_dir = launchagents_dir_for(home, args.launchagents_dir)
    filename = p.label + ".plist"
    # Preflight (no writes at all): every refusal below leaves the account untouched.
    _install_checks(p, home=home, allow_committed=args.allow_committed, la_dir=la_dir)
    _preflight_launchagents(la_dir, home, filename, override=args.launchagents_dir is not None, replace=args.replace, plist_mode=args.plist_mode)
    data = render_plist(p)
    with _account_lock(home):
        facts = _install_checks(p, home=home, allow_committed=args.allow_committed, la_dir=la_dir)  # again, now serialized
        _preflight_launchagents(la_dir, home, filename, override=args.launchagents_dir is not None, replace=args.replace, plist_mode=args.plist_mode)
        writer = RecordWriter(p.record_dir, home)
        try:
            return _install_locked(args, p, home, la_dir, filename, data, facts, writer)
        finally:
            writer.close()


def _precreate_logs(record_fd: int) -> None:
    """Create the two launchd log files `0600` if absent, so launchd never creates them with another mode at first launch.

    (The plist also carries `Umask` 077; this is the belt to that brace.) An existing file is left as it is: its mode is
    judged by the same checks `inspect` and `run-once` apply, never silently changed.
    """
    for name in (LOG_OUT, LOG_ERR):
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0), 0o600, dir_fd=record_fd)
        except FileExistsError:
            continue
        except OSError as exc:
            raise LaunchAgentError("launchd_log_unsafe", "REFUSED: cannot create %s (errno %d)" % (name, exc.errno)) from None
        try:
            os.fchmod(fd, 0o600)  # independent of the process umask
            _acl_guard(fd, name)
        finally:
            os.close(fd)


def _install_locked(args: argparse.Namespace, p: JobParams, home: str, la_dir: str, filename: str, data: bytes, facts: Dict[str, Any], writer: RecordWriter) -> int:
    out_path, err_path = log_paths(p.record_dir)
    _precreate_logs(writer.dir_fd)
    dir_fd = _open_launchagents_dir(la_dir, home, create=args.launchagents_dir is None)
    try:
        pub = write_plist_atomic(dir_fd, filename, data, args.plist_mode, replace=args.replace)
        try:
            report = inspect_job(
                p.label,
                home=home,
                launchagents_override=args.launchagents_dir,
                expected_validator_sha256=p.validator_sha256,
                expected_bundle_sha256=p.bundle_sha256,
                expected_plist_sha256=_sha256(data),
            )
            gate = [f for f in report["findings"] if f["code"] != "launchagents_dir_override" and not (args.allow_committed and f["code"] == "committed_generation_present")]
            if gate or report.get("plist_sha256") is None:
                raise LaunchAgentError("post_install_inspect_failed", "REFUSED: post-install inspection failed (%s); previous state restored" % ",".join(sorted({f["code"] for f in report["findings"]})))
            # The identities the record carries come from the post-install audit; they must be the very ones that were checked.
            audit_wrapper = (report.get("wrapper") or {}).get("sha256")
            audit_state = report.get("state_dir") or {}
            if (
                audit_wrapper is None
                or audit_wrapper != facts["wrapper"].get("sha256")
                or audit_state.get("dev") is None
                or (audit_state.get("dev"), audit_state.get("ino")) != (facts["state"].get("dev"), facts["state"].get("ino"))
            ):
                raise LaunchAgentError("post_install_identity_changed", "REFUSED: the wrapper or the state dir changed between preflight and the post-install audit; previous state restored")
            record = {
                "schema": RECORD_SCHEMA,
                "ts": _utc_now(),
                "event": "installed",
                "label": p.label,
                "trigger": "manual",
                "actuated": False,
                "nonce_issued": False,
                "touch_id_prompted": False,
                "consent_method": "none",
                "committed_generation_present": report["committed_generation_present"],
                "plist_sha256": report["plist_sha256"],
                "validator_sha256": p.validator_sha256,
                "bundle_sha256": p.bundle_sha256,
                "wrapper_sha256": audit_wrapper,
                "state_dir_dev": audit_state.get("dev"),
                "state_dir_ino": audit_state.get("ino"),
                "pins": report["pins"],
                **_safeguard_audit_fields(report, observed_at="post_install_audit"),
                "launchagents_dir_override": args.launchagents_dir is not None,
            }
            writer.write(record)
        except BaseException as exc:
            try:
                restore_publication(dir_fd, filename, pub)
            except (LaunchAgentError, OSError) as rb:
                raise LaunchAgentError(
                    "rollback_failed", "REFUSED: install failed (%s) and the rollback could not be verified (%s)" % (getattr(exc, "code", type(exc).__name__), getattr(rb, "code", type(rb).__name__))
                ) from None
            raise
    finally:
        os.close(dir_fd)
    result: Dict[str, Any] = {"status": "installed", "plist_path": report["plist_path"], "plist_sha256": report["plist_sha256"], "bootstrapped": False, "stdout_log": out_path, "stderr_log": err_path}
    if args.bootstrap:
        again = committed_markers(p.state_dir)
        if again and not args.allow_committed:
            raise LaunchAgentError("committed_generation_present", "REFUSED: a generation was committed before bootstrap (plist installed, not loaded)")
        rc = _launchctl(["bootstrap", _domain(p.session_type), report["plist_path"]])
        writer.write({**record, "ts": _utc_now(), "event": "bootstrapped" if rc == 0 else "bootstrap_failed", "launchctl_exit_code": rc, "loaded_state": "loaded" if rc == 0 else "unknown"})
        if rc is None:
            raise LaunchAgentError(
                "bootstrap_timeout",
                "REFUSED: launchctl bootstrap did not finish in %d s; the plist remains installed and the load state of the label is UNKNOWN" % LAUNCHCTL_TIMEOUT_SECONDS,
            )
        if rc != 0:
            raise LaunchAgentError(
                "bootstrap_failed",
                "REFUSED: launchctl bootstrap exited %d; the plist remains installed and the load state of the label is UNKNOWN (an older job may still be loaded)" % rc,
            )
        result["bootstrapped"] = True
    print(canonical_json(result))
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    validate_label(args.label)
    la_dir = launchagents_dir_for(home, args.launchagents_dir)
    if args.launchagents_dir is not None:
        _split_abs(la_dir, "LaunchAgents dir")
    filename = args.label + ".plist"
    if args.bootout and sys.platform != "darwin":
        raise LaunchAgentError("not_darwin", "REFUSED: --bootout is only available on darwin", 2)
    with _account_lock(home):
        if args.bootout:
            sess = _installed_session_type(la_dir, filename, home) or args.session_type
            if sess is None:
                raise LaunchAgentError("session_type_unknown", "REFUSED: no readable installed plist; pass --session-type for --bootout", 2)
            _preflight_removal(la_dir, filename, home)  # an unsafe destination is refused BEFORE the job is stopped
            rc = _launchctl(["bootout", "%s/%s" % (_domain(sess), args.label)])
            if rc is None:
                raise LaunchAgentError(
                    "bootout_unconfirmed", "REFUSED: launchctl bootout did not finish in %d s; whether the job stopped is UNCONFIRMED; plist left in place" % LAUNCHCTL_TIMEOUT_SECONDS
                )
            if rc != 0:
                raise LaunchAgentError("bootout_failed", "REFUSED: launchctl bootout exited %d; plist left in place" % rc)
        removed = _remove_plist(la_dir, filename, home)
    print(canonical_json({"status": "uninstalled" if removed else "absent", "label": args.label, "plist_removed": removed, "state_dir_touched": False}))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    _refuse_root()
    home = _account_home()
    report = inspect_job(
        args.label,
        home=home,
        launchagents_override=args.launchagents_dir,
        expected_validator_sha256=args.expected_validator_sha256,
        expected_bundle_sha256=args.expected_bundle_sha256,
        expected_wrapper_sha256=args.expected_wrapper_sha256,
        expected_python_sha256=args.expected_python_sha256,
        expected_plist_sha256=args.expected_plist_sha256,
        expected_state_id=args.expected_state_id,
    )
    print(canonical_json(report))
    return 0 if report["u2a_ready"] else 1


def _safeguard_audit_fields(src: Optional[Dict[str, Any]], *, observed_at: Optional[str]) -> Dict[str, Any]:
    """Bounded consent-mode and SafeguardPolicy summary for invocation audit records.

    When `src` is None (before state preflight succeeds), every field stays `None` so unverified state is recorded
    as unknown rather than claimed. When `src` comes from verified post-install inspection or run-once preflight,
    `consent_policy_observation` labels the stage at which these fields were observed.
    """
    if src is None:
        return {
            "consent_mode": None,
            "safeguard_policy_present": None,
            "safeguard_policy_sha256": None,
            "safeguard_policy_opt_out_active": None,
            "safeguard_policy_disabled_categories": None,
            "safeguard_policy_r9_disclosure_active": None,
            "consent_policy_observation": None,
        }
    disabled = src.get("safeguard_policy_disabled_categories")
    return {
        "consent_mode": src.get("consent_mode"),
        "safeguard_policy_present": bool(src.get("safeguard_policy_present", False)),
        "safeguard_policy_sha256": src.get("safeguard_policy_sha256"),
        "safeguard_policy_opt_out_active": bool(src.get("safeguard_policy_opt_out_active", False)),
        "safeguard_policy_disabled_categories": list(disabled) if isinstance(disabled, list) else [],
        "safeguard_policy_r9_disclosure_active": bool(src.get("safeguard_policy_r9_disclosure_active", False)),
        "consent_policy_observation": observed_at,
    }


def _base_record(p: JobParams, trigger: str, trig_facts: Dict[str, bool]) -> Dict[str, Any]:
    return {
        "schema": RECORD_SCHEMA,
        "label": p.label,
        "trigger": trigger,
        "boot_epoch": boot_epoch(),
        "validator_sha256": p.validator_sha256,
        "actuated": False,
        "nonce_issued": False,
        "touch_id_prompted": False,
        "consent_method": "none",
        **_safeguard_audit_fields(None, observed_at=None),
        **trig_facts,
    }


def cmd_run_once(args: argparse.Namespace) -> int:
    _refuse_root()
    if not math.isfinite(args.child_timeout) or args.child_timeout <= 0:
        raise LaunchAgentError("child_timeout_invalid", "REFUSED: --child-timeout must be a finite number greater than zero", 2)
    home = _account_home()
    p = _params_from_args(args, home=home)
    validate_params(p)
    _raise_first(check_path_policy(p, home, launchagents_dir_for(home, None)))  # before ANY write: no record dir, record or lock outside the home
    writer = RecordWriter(p.record_dir, home)
    trigger, trig_facts = trigger_kind(p.label)
    base = _base_record(p, trigger, trig_facts)
    runlock = _flock_file(writer.dir_fd, RUN_LOCK, wait_seconds=None)
    try:
        if runlock is None:
            writer.write({**base, "ts": _utc_now(), "event": "skipped_concurrent_run", "halt_status": None, "status": None, "exit_code": None})
            return 0
        return _run_locked(args, p, home, writer, base)
    finally:
        if runlock is not None:
            os.close(runlock)
        writer.close()


def _run_locked(args: argparse.Namespace, p: JobParams, home: str, writer: RecordWriter, base: Dict[str, Any]) -> int:
    facts, findings = check_artifacts(p)
    files = facts.pop("_files", None)
    state_facts, state_findings = check_state(p.state_dir)
    findings += state_findings
    if _resolved_running_python() != p.python:
        findings.append({"code": "python_executable_mismatch", "detail": "sys.executable differs from the pinned interpreter path"})
    findings += check_job_paths(p, home, record_must_exist=True, state_facts=state_facts, la_dir=launchagents_dir_for(home, None))
    if findings or files is None:
        writer.write({**base, "ts": _utc_now(), "event": "integrity_failure", "halt_status": "integrity", "status": "refused", "exit_code": None, "finding_codes": sorted({f["code"] for f in findings})[:16]})
        return 1
    env = child_env(home)
    base["pins_verified"] = True
    base.update(_safeguard_audit_fields(state_facts, observed_at="preflight"))
    base["state_dir_dev"] = state_facts.get("dev")
    base["state_dir_ino"] = state_facts.get("ino")
    try:
        _clean_stale_stages(writer.dir_fd)  # only after every path and artifact check passed
    except (LaunchAgentError, OSError) as exc:
        code = exc.code if isinstance(exc, LaunchAgentError) else "stage_cleanup_failed"
        writer.write({**base, "ts": _utc_now(), "event": "integrity_failure", "halt_status": "integrity", "status": "refused", "exit_code": None, "finding_codes": [code]})
        return 1
    stage = _stage_validator(writer.dir_fd, files)
    try:
        staged = "%s/%s/%s" % (p.record_dir, stage.rel, os.path.basename(p.validator_path))
        interp = [p.python, "-I", "-S", "-B"]
        rc_total, actuated = _step_a(p, state_facts, interp, staged, env, writer, base, args.child_timeout)
        if p.pending_release_dir is not None:
            rc_b = _step_b(p, state_facts, interp, staged, env, writer, base, args.child_timeout)
            rc_total = rc_total or rc_b
    except BaseException:
        with contextlib.suppress(LaunchAgentError, OSError):  # never mask the original failure
            _discard_stage(writer.dir_fd, stage)
        raise
    try:
        _discard_stage(writer.dir_fd, stage)
    except (LaunchAgentError, OSError) as exc:
        code = exc.code if isinstance(exc, LaunchAgentError) else "stage_cleanup_failed"
        # The child already ran: carry its proven actuation outcome (`None` when it was inconclusive) forward, so this record
        # cannot contradict the apply_user record written earlier in the same run.
        writer.write({**base, "ts": _utc_now(), "event": "integrity_failure", "halt_status": "integrity", "status": "refused", "actuated": actuated, "exit_code": None, "finding_codes": [code]})
        return 1
    return rc_total


def _step_a(p: JobParams, state_facts: Dict[str, Any], interp: List[str], staged: str, env: Dict[str, str], writer: RecordWriter, base: Dict[str, Any], timeout: float) -> Tuple[int, Optional[bool]]:
    """Run Step A; returns (exit code, actuation outcome: True / False / None = inconclusive)."""
    if not state_facts.get("committed_markers"):
        writer.write({**base, "ts": _utc_now(), "event": "no_committed_generation", "mode": "apply-user", "committed_generation_present": False, "generation_id": None, "status": None, "exit_code": None, "halt_status": None})
        return 0, False  # no child ran
    argv = interp + [staged, "apply-user", "--state-dir", p.state_dir]
    if p.rollback_anchor:
        argv += ["--rollback-anchor", p.rollback_anchor]
    res = _run_child(argv, env, timeout)
    doc = res["stdout"]
    err = res["stderr"]
    status = _typed_token(doc.get("status"), STATUS_RE) if doc else None
    gen = _typed_token(doc.get("generation"), SAFE_TOKEN_RE) if doc else None
    rc = res["exit_code"]
    # The child ran. Its effects are only knowable from parsed, unambiguous output with a KNOWN status: an unparseable,
    # ambiguous (duplicate keys), overflowed, timed-out or unrecognized-status run is INCONCLUSIVE (`None`), never a claim
    # of "no actuation".
    actuated: Optional[bool] = None
    if doc is not None and not res["overflow"] and not res["timed_out"]:
        if status in APPLY_ACTUATING_STATUSES:
            actuated = True
        elif status in APPLY_NON_ACTUATING_STATUSES:
            actuated = False  # a known non-actuating outcome; empty, missing or unrecognized statuses stay `None`
    rec: Dict[str, Any] = {
        **base,
        "ts": _utc_now(),
        "mode": "apply-user",
        "committed_generation_present": True,
        "actuated": actuated,
        "exit_code": rc,
        "timed_out": res["timed_out"],
        "output_overflow": res["overflow"],
        "refusal_code": _typed_token(err.get("code"), STATUS_RE) if err else None,
        "generation_id": gen,
        "halt_status": None,
    }
    if rc == 0 and (res["timed_out"] or res["overflow"] or status != "applied" or gen is None):
        # Success must be proved by the validator's own shape: parsed JSON, `applied`, and a generation id.
        rec.update({"event": "apply_user_contract_violation", "halt_status": "integrity", "status": status if status is not None else "unparsed"})
        writer.write(rec)
        return 1, actuated
    rec.update({"event": "apply_user", "status": status if status is not None else ("refused" if rc not in (0, None) else "unparsed")})
    writer.write(rec)
    return (0 if rc == 0 else 1), actuated


def _step_b(p: JobParams, state_facts: Dict[str, Any], interp: List[str], staged: str, env: Dict[str, str], writer: RecordWriter, base: Dict[str, Any], timeout: float) -> int:
    release = p.pending_release_dir or ""
    try:
        _check_release_dir(release)
    except LaunchAgentError as exc:
        writer.write({**base, "ts": _utc_now(), "event": "pending_release_unsafe", "mode": "preview", "halt_status": "integrity", "status": "refused", "exit_code": None, "refusal_code": exc.code})
        return 1
    roots = [(STATE_ROOT_LABEL, p.state_dir)]
    if state_facts.get("generations_root"):
        roots.append(("generations", state_facts["generations_root"]))
    before = snapshot_state(roots)
    argv = interp + [staged, "preview", "--state-dir", p.state_dir, "--release-dir", release]
    if p.rollback_anchor:
        argv += ["--rollback-anchor", p.rollback_anchor]
    res = _run_child(argv, env, timeout)
    after = snapshot_state(roots)
    rc = res["exit_code"]
    doc = res["stdout"]
    err = res["stderr"]
    unchanged = snapshots_compatible_for_preview(before, after)
    nonce_issued: Optional[bool] = None
    if doc is not None and "nonce" in doc:
        nonce_issued = doc["nonce"] is not None
    status = _typed_token(doc.get("status"), STATUS_RE) if doc else None
    rec: Dict[str, Any] = {
        **base,
        "ts": _utc_now(),
        "mode": "preview",
        "exit_code": rc,
        "timed_out": res["timed_out"],
        "output_overflow": res["overflow"],
        "committed_generation_present": None,
        "generation_id": None,
        "state_unchanged_verified": unchanged,
        "nonce_issued": nonce_issued,
        "status": status,
        "briefing_sha256": _typed_token(doc.get("briefing_sha256"), SHA256_RE) if doc else None,
    }
    if unchanged is not True:
        # An inconclusive or failed comparison is an integrity event whatever the child said or how it exited.
        rec.update({"event": "preview_contract_violation", "halt_status": "integrity"})
        writer.write(rec)
        return 1
    if rc == 0 and (doc is None or res["timed_out"] or res["overflow"]):
        # Exit 0 without one unambiguous JSON object (unparseable, duplicate keys, overflow): the contract is broken.
        rec.update({"event": "preview_contract_violation", "halt_status": "integrity"})
        writer.write(rec)
        return 1
    if rc != 0 or doc is None or res["timed_out"] or res["overflow"]:
        rec.update({"event": "preview_refused", "status": "refused", "refusal_code": _typed_token(err.get("code"), STATUS_RE) if err else None, "halt_status": None})
        writer.write(rec)
        return 1
    contract_ok = nonce_issued is False and doc.get("persisted") is False and doc.get("preview_only") is True
    if not contract_ok or (status != PREVIEW_OWNER_STATUS and status not in PREVIEW_NO_ACTION_STATUSES):
        rec.update({"event": "preview_contract_violation", "halt_status": "integrity"})
        writer.write(rec)
        return 1
    if status == PREVIEW_OWNER_STATUS:
        rec.update({"event": "preview_halt_needs_owner", "halt_status": "needs-owner"})
    else:
        rec.update({"event": "preview_no_owner_action", "halt_status": None})
    writer.write(rec)
    return 0


# --------------------------------------------------------------------------------------------------------------------
# CLI.
# --------------------------------------------------------------------------------------------------------------------


def _positive_finite_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("not a number") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return value


def _add_job_args(sp: argparse.ArgumentParser, *, run: bool = False) -> None:
    sp.add_argument("--label", default=DEFAULT_LABEL)
    sp.add_argument("--state-dir", required=True)
    sp.add_argument("--record-dir", default=None, help="default: <home>/.local/state/tendcf-launchagent/records (mode 0700); must be disjoint from --state-dir")
    sp.add_argument("--validator-path", required=True, help="resolved path of tendcf_validate.py (siblings are pinned too)")
    sp.add_argument("--expected-validator-sha256", required=True)
    sp.add_argument("--expected-bundle-sha256", required=True, help="digest over the validator's sibling modules (see `digest`)")
    sp.add_argument("--expected-python-sha256", default=None)
    sp.add_argument("--pending-release-dir", default=None, help="enable Step B: non-persisting preview of this release dir")
    sp.add_argument("--rollback-anchor", default=None)
    sp.add_argument("--python", default=None, help="resolved interpreter path; must equal the interpreter running this tool (default)")
    if run:
        sp.add_argument("--child-timeout", type=_positive_finite_float, default=DEFAULT_CHILD_TIMEOUT)
        sp.add_argument("--wrapper-path", default=None, help=argparse.SUPPRESS)
    else:
        sp.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)
        sp.add_argument(
            "--session-type",
            choices=SESSION_TYPES,
            default=DEFAULT_SESSION_TYPE,
            help="Aqua: runs in the user's GUI login session (gui/<uid>), so it starts after login and needs no GUI of its own;"
            " Background: user/<uid> domain, also usable without a GUI login",
        )
        sp.add_argument("--allow-committed", action="store_true", help="install even though a generation is already committed (never for U2a)")
        sp.add_argument("--launchagents-dir", default=None, help="test seam; never combined with --bootstrap, and `inspect` reports launchagents_dir_override")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="user_launchagent", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("digest", help="print the SHA-256 pins")
    sp.add_argument("--validator-path", required=True)
    sp.add_argument("--python", default=None)
    sp.set_defaults(func=cmd_digest)
    sp = sub.add_parser("render", help="run the read-only install checks (including the LaunchAgents directory's safety) and print the plist")
    _add_job_args(sp)
    sp.set_defaults(func=cmd_render)
    sp = sub.add_parser("install", help="install the user LaunchAgent plist")
    _add_job_args(sp)
    sp.add_argument("--plist-mode", type=lambda s: int(s, 8), default=DEFAULT_PLIST_MODE, help="octal; 0600 (default) or 0644")
    sp.add_argument("--replace", action="store_true")
    sp.add_argument("--bootstrap", action="store_true", help="darwin only: launchctl bootstrap after a clean post-install inspection")
    sp.set_defaults(func=cmd_install)
    sp = sub.add_parser("uninstall", help="remove the plist (never touches the state dir)")
    sp.add_argument("--label", default=DEFAULT_LABEL)
    sp.add_argument("--launchagents-dir", default=None)
    sp.add_argument("--bootout", action="store_true", help="darwin only: launchctl bootout first (session type read from the installed plist)")
    sp.add_argument("--session-type", choices=SESSION_TYPES, default=None, help="only used with --bootout when no readable installed plist exists")
    sp.set_defaults(func=cmd_uninstall)
    sp = sub.add_parser("inspect", help="strictly read-only U2a audit artifact")
    sp.add_argument("--label", default=DEFAULT_LABEL)
    sp.add_argument("--launchagents-dir", default=None)
    sp.add_argument("--expected-validator-sha256", default=None)
    sp.add_argument("--expected-bundle-sha256", default=None)
    sp.add_argument("--expected-wrapper-sha256", default=None)
    sp.add_argument("--expected-python-sha256", default=None)
    sp.add_argument("--expected-plist-sha256", default=None, help="independently retained digest of the plist this job must be")
    sp.add_argument("--expected-state-id", default=None, help="independently retained '<st_dev>:<st_ino>' of the state dir")
    sp.set_defaults(func=cmd_inspect)
    sp = sub.add_parser("run-once", help="what the LaunchAgent runs")
    _add_job_args(sp, run=True)
    sp.set_defaults(func=cmd_run_once)
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_parser()
    try:
        args = ap.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    try:
        return int(args.func(args))
    except LaunchAgentError as exc:
        print(canonical_json({"status": "refused", "code": exc.code, "error": str(exc)}), file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(canonical_json({"status": "refused", "code": "os_error", "error": "REFUSED: operating-system error (errno %s)" % exc.errno}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
