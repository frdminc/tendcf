"""Read-only drift observer for the nix-darwin target (State 2 slice 3).

Compares what a Slice 2 preview expected with what bounded read-only probes
see. It reuses the preview's parsed and bound values (the plan dict that
`darwin_target.build_plan` makes) and refuses to observe against a refused
plan. It is not authorization: the preview stays an unattested claim
(`approval: none`), and a drift result names no approval, release or consent.

Each item is `matching`, `drifted` or `unverified`, with a reason:

* `drifted`: the probe established the state and it differs (unset included);
* `unverified`: the probe could not establish state (error, timeout, no GUI
  session, unsupported mapping, wrong identity, unparseable output). It is
  never counted as clean and never triggers anything.

The overall `state` is `clean` only when every item and the generation are
`matching`; `drifted` wins over `unverified`. Generation (the active closure)
and each family are compared independently: an equal generation says nothing
about live values, and a drifted value says nothing about the generation.

Initial coverage follows the disposable VM spike (macOS 27.2, nix-darwin
3e25052b): `system.defaults` dock.autohide as a boolean; `system.keyboard`
userKeyMapping via `hidutil` (the other keyboard options only produce that
mapping and are reported as derived); launchd agent plist content plus GUI
registration for the explicit uid; Homebrew installed casks with auto-update
off. Everything else returns a reason.

Identity: the selected user's home comes from the account database; `--home`
is only an assertion that must equal it (otherwise the command is refused
before any probe). Per-user reads need the observer to be that user. Homebrew
runs only for a managed cask, as that unprivileged user, on a host of the target's
machine type, from a launch path every component of which is owned by root or that
user (see `darwin_probes.brew_executable_trusted`). A LaunchAgents plist is read once
through a descriptor chain, capped, and a symlink leaf is followed only into
`/nix/store`, each hop opened from a pinned store root with every directory `O_NOFOLLOW`
(see `_read_leaf`). A `defaults` preference is one typed `export` of the user's domain
for any host. Values of type boolean, integer and float are shown; strings, lists and
attrs appear only as a SHA-256, so owner data is not echoed.
Plist bytes (the agent file, the preference export) are decoded only after their XML is
checked against the plist grammar (`_validate_plist_xml`: one `plist` root holding one value, no
attribute but `version="1.0"`, empty booleans); a document that is not a plist is `unparseable-*`,
never a comparison. Each probe runs under a dedicated single-owner supervisor
(`darwin_probes.run_bounded`, `_probe_supervisor.py`), which alone starts, signals and reaps it; if
the supervisor fails, answers late or answers outside its protocol, or reports a lost child status
(`reaped-elsewhere`), the probed items are `unverified` (`probe-error:<reason>`), never exit 0 and
so never "registered".
Limits: a generation match is a match of link text, not proof the closure exists; a
launchctl absence is recognised only in the one captured native form (exit 113); the
preference read cannot see ByHost, managed or global overrides.
"""

from __future__ import annotations

import datetime
import errno
import hashlib
import json
import os
import plistlib
import re
import stat
from dataclasses import dataclass
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import rfc8785

from .darwin_probes import (
    BREW_BY_SYSTEM,
    DEFAULTS,
    HIDUTIL,
    LAUNCHCTL,
    ProbeResult,
    account_home,
    run_probe,
)
from .darwin_target import DarwinTargetError

DRIFT_FORMAT = 1
GENERATION_LINK = "/run/current-system"
SYSTEM_AGENT_DIR = "/Library/LaunchAgents"
MAX_PLIST_BYTES = 1024 * 1024
STORE_ROOT = "/nix/store"  # the only place a LaunchAgents plist symlink may point (explicit store-link policy)
MAX_LINK_HOPS = 4
SYSTEM_PROFILE_DIR = "/nix/var/nix/profiles"
HID_MAX = 2**64 - 1  # HID usage values are 64-bit unsigned; wider is not a HID value
_STORE_ENTRY = re.compile(r"[0-9a-df-np-sv-z]{32}-[A-Za-z0-9._+-]{1,128}\Z")
_PATH_PART = re.compile(r"[A-Za-z0-9._+@-]{1,255}\Z")
_CLOSURE_RE = re.compile(r"/nix/store/[0-9a-df-np-sv-z]{32}-darwin-system-[A-Za-z0-9._+-]{1,128}\Z")
_PROFILE_NAME = re.compile(r"system(-[0-9]{1,9}-link)?\Z")
_CASK_TOKEN = re.compile(r"[a-z0-9][a-z0-9@._+-]{0,127}\Z")

# (nix-darwin path under system.defaults) -> (domain, key, type); only what the VM spike proved.
SUPPORTED_DEFAULTS: dict[tuple[str, ...], tuple[str, str, str]] = {
    ("dock", "autohide"): ("com.apple.dock", "autohide", "boolean"),
}
_HID_RECORD = re.compile(r"([0-9a-f]{1,16}) +UserKeyMapping +(\(null\)|\()")
_HID_DST = re.compile(r"HIDKeyboardModifierMappingDst = ([0-9]{1,20});")
_HID_SRC = re.compile(r"HIDKeyboardModifierMappingSrc = ([0-9]{1,20});")
HID_SCOPE_NOTE = "agreement across observed registry records only; not proof of a particular physical keyboard"

Runner = Callable[[list[str]], ProbeResult]


def _show(value: Any) -> Any:
    """Plain scalars as themselves; anything that could carry owner data as a digest only."""
    if isinstance(value, (bool, int, float)) and not (isinstance(value, int) and abs(value) > 2**53 - 1):
        return value
    try:
        return {"sha256": hashlib.sha256(rfc8785.dumps(value)).hexdigest()}
    except (rfc8785.CanonicalizationError, ValueError, RecursionError):
        return {"unrepresentable": True}  # never an abort of the whole report


def _item(item_id: str, status: str, reason: str, expected: Any = None, observed: Any = None) -> dict[str, Any]:
    out: dict[str, Any] = {"id": item_id, "status": status, "reason": reason}
    if expected is not None:
        out["expected"] = _show(expected)
    if observed is not None:
        out["observed"] = _show(observed)
    return out


def _probe_failure(result: ProbeResult) -> str:
    return f"probe-error:{result.error or 'exit-' + str(result.returncode)}"


def _text(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


_PLIST_VALUE_TAGS = frozenset({"string", "integer", "real", "date", "data", "true", "false", "array", "dict"})
_PLIST_TEXT_TAGS = frozenset({"string", "integer", "real", "date", "data", "key"})  # text only, no children
_PLIST_EMPTY_TAGS = frozenset({"true", "false"})  # neither text nor children
_PLIST_MAX_DEPTH = 64
_XML_SPACE = " \t\r\n"


class _PlistShapeError(Exception):
    """The XML is not a plist of the documented grammar."""


def _validate_plist_xml(raw: bytes) -> None:
    """Refuse XML that is not exactly `<plist>` holding one value, with values nested only as the
    format allows. CPython's plist parser silently skips an element it does not know, so a document
    whose root is `<not-a-plist>` (or that carries unknown elements, stray text, a key without a
    value, a value without a key, or repeated keys) would still produce a dictionary, and that
    dictionary must not be treated as the file's authoritative content.

    Grammar: plist := one value; dict := (key value)*, keys unique; array := value*;
    string, integer, real, date, data, key := text only; true, false := EMPTY (no content at all,
    whitespace included); whitespace only between container children. No element has an attribute
    except `plist version="1.0"` (the one attribute Apple's PropertyList-1.0 DTD declares).
    CDATA is allowed only in text elements. Entity declarations and skipped references are refused.
    """
    import xml.parsers.expat as expat

    stack: list[dict[str, Any]] = []
    seen_root = False

    def start(name: str, attrs: Any) -> None:
        nonlocal seen_root
        # Apple's PropertyList-1.0 DTD declares one attribute in the whole format: `version` on `plist`.
        if attrs and not (name == "plist" and not stack and set(attrs) == {"version"} and attrs["version"] == "1.0"):
            raise _PlistShapeError("undeclared attribute")
        if not stack:
            if name != "plist" or seen_root:
                raise _PlistShapeError("root is not plist")
            seen_root = True
            stack.append({"tag": "plist", "children": 0})
            return
        if len(stack) >= _PLIST_MAX_DEPTH:
            raise _PlistShapeError("nested too deeply")
        parent = stack[-1]
        ptag = parent["tag"]
        if ptag == "dict":
            expected_key = parent["want_key"]
            if (name == "key") != expected_key or (name != "key" and name not in _PLIST_VALUE_TAGS):
                raise _PlistShapeError("dict child out of order")
        elif ptag in ("plist", "array"):
            if name not in _PLIST_VALUE_TAGS or (ptag == "plist" and parent["children"]):
                raise _PlistShapeError("unexpected element")
        else:
            raise _PlistShapeError("element inside a leaf")
        entry: dict[str, Any] = {"tag": name, "text": []}
        if name == "dict":
            entry.update(want_key=True, keys=set())
        elif name in ("array", "plist"):
            entry["children"] = 0
        stack.append(entry)

    def end(name: str) -> None:
        entry = stack.pop()
        if entry["tag"] == "dict" and not entry["want_key"]:
            raise _PlistShapeError("key without value")
        if entry["tag"] == "plist" and entry["children"] != 1:
            raise _PlistShapeError("plist needs exactly one value")
        if not stack:
            return
        parent = stack[-1]
        if parent["tag"] == "dict":
            if entry["tag"] == "key":
                key = "".join(entry["text"])
                if key in parent["keys"]:
                    raise _PlistShapeError("duplicate key")
                parent["keys"].add(key)
                parent["want_key"] = False
            else:
                parent["want_key"] = True
        else:
            parent["children"] += 1

    def chars(text: str) -> None:
        if not stack:
            if text.strip(_XML_SPACE):
                raise _PlistShapeError("text outside the root")
            return
        top = stack[-1]
        if top["tag"] in _PLIST_TEXT_TAGS:
            top["text"].append(text)
        elif top["tag"] in _PLIST_EMPTY_TAGS:  # EMPTY content: not even whitespace
            raise _PlistShapeError("content inside an empty element")
        elif text.strip(_XML_SPACE):  # a container: indentation between children is fine
            raise _PlistShapeError("stray text")

    def reject_empty_markup(*_args: Any) -> None:
        """Comments and processing instructions are content inside EMPTY elements."""
        if stack and stack[-1]["tag"] in _PLIST_EMPTY_TAGS:
            raise _PlistShapeError("content inside an empty element")

    def start_cdata() -> None:
        if not stack or stack[-1]["tag"] not in _PLIST_TEXT_TAGS:
            raise _PlistShapeError("CDATA outside a text element")

    def entity(*_args: Any) -> None:
        raise _PlistShapeError("entity declarations are not supported")

    def skipped_entity(_entity_name: str, _is_parameter_entity: int) -> None:
        raise _PlistShapeError("undefined entity reference")

    parser = expat.ParserCreate()
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.EntityDeclHandler = entity
    parser.SkippedEntityHandler = skipped_entity
    parser.CommentHandler = reject_empty_markup
    parser.ProcessingInstructionHandler = reject_empty_markup
    parser.StartCdataSectionHandler = start_cdata
    try:
        parser.Parse(raw, True)
    except expat.ExpatError as exc:
        raise _PlistShapeError("not well-formed XML") from exc
    if not seen_root or stack:
        raise _PlistShapeError("no complete plist")


def _decode_plist(raw: bytes) -> Any:
    """The one decode boundary for plist bytes: binary plists go to `plistlib` (their structure is
    checked by the binary reader); XML is first checked against the plist grammar
    (`_validate_plist_xml`) and only then decoded, as XML, never by format sniffing. Whatever the
    parser or the shape check raises (an unparseable date reaches a bare AttributeError in
    CPython's XML handler) is "not a plist", never an escape from the observation and never a
    definitive result. Returns the parsed value or None."""
    try:
        if raw.startswith(b"bplist00"):
            return plistlib.loads(raw, fmt=plistlib.FMT_BINARY)
        _validate_plist_xml(raw)
        return plistlib.loads(raw, fmt=plistlib.FMT_XML)
    except Exception:  # noqa: BLE001 - the decode boundary; callers report `unparseable-*`
        return None


_PLIST_TYPE = (
    (bool, "boolean"),  # before int: a bool is an int in Python
    (int, "integer"),
    (float, "float"),
    (str, "string"),
    (list, "array"),
    (dict, "dictionary"),
    (datetime.datetime, "date"),
    (bytes, "data"),
)


def _plist_type(value: Any) -> str | None:
    for py, name in _PLIST_TYPE:
        if isinstance(value, py):
            return name
    return None


def _defaults(expected: list[dict[str, Any]], runner: Runner, identity_ok: bool) -> list[dict[str, Any]]:
    """One typed preference per item: a single `defaults export <domain> -` of the observing
    user's own domain, whose plist carries each value with its type.

    There is deliberately no separate type read and value read: three reads cannot show that the
    middle one saw the same value. The export is the one observation, so nothing is certified from
    a mixture. Absence of the key from a successfully exported, well-formed domain is the
    established "unset"; a failed, oversized or malformed export is unverified. The export covers
    the user's domain for any host (not a ByHost scope) and is read through cfprefsd as `defaults`
    sees it; it is not a claim about managed or global overrides.
    """
    out = []
    exported: dict[str, tuple[Any, str | None]] = {}  # domain -> (parsed dict or None, unverified reason)
    for entry in expected:
        path = tuple(entry["path"])
        ident = "system.defaults." + ".".join(path)
        mapping = SUPPORTED_DEFAULTS.get(path)
        if mapping is None:
            out.append(_item(ident, "unverified", "unsupported-mapping"))
            continue
        if not identity_ok:
            out.append(_item(ident, "unverified", "identity-mismatch"))
            continue
        domain, key, want_type = mapping
        if entry["type"] != want_type:
            out.append(_item(ident, "unverified", "expected-type-unsupported"))
            continue
        if domain not in exported:
            res = runner([DEFAULTS, "export", domain, "-"])
            if not res.ok:
                exported[domain] = (None, _probe_failure(res))
            else:
                data = _decode_plist(res.stdout)
                exported[domain] = (data, "") if isinstance(data, dict) else (None, "unparseable-export")
        data, why = exported[domain]
        if data is None:
            out.append(_item(ident, "unverified", why))
            continue
        if key not in data:
            out.append(_item(ident, "drifted", "unset", entry["value"]))
            continue
        value = data[key]
        observed_type = _plist_type(value)
        if observed_type is None:
            out.append(_item(ident, "unverified", "unrecognized-type"))
        elif observed_type != want_type:
            out.append(_item(ident, "drifted", "type-differs", entry["type"], observed_type))
        else:
            same = value == entry["value"]
            out.append(_item(ident, "matching" if same else "drifted", "equal" if same else "value-differs", entry["value"], value))
    return out


class HidParseError(Exception):
    """`reason` is the unverified reason code: empty-output or unparseable-output."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason


@dataclass(frozen=True)
class HidTable:
    populated: tuple[tuple[tuple[int, int], ...], ...]  # one sorted pair tuple per populated record
    empty: int  # records whose mapping is an explicit empty array
    null: int  # records with no value ("(null)": other registry entries)

    def counts(self) -> dict[str, int]:
        return {"populated": len(self.populated), "empty": self.empty, "null": self.null}


def parse_hidutil_table(raw: bytes) -> HidTable:
    """Strict parse of `hidutil property --get UserKeyMapping` as captured on macOS 27.2:
    a `RegistryID  Key  Value` header, then one record per registry entry, each
    `<hex id>   UserKeyMapping   (null)` or a parenthesised block of zero or more
    `{ Dst = N; Src = N; }` mappings. Empty output is unknown, not an empty mapping;
    anything else off-format (header, key, duplicate id, extra line, partial block,
    no records, the old flat form) is refused whole."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HidParseError("unparseable-output", "not UTF-8") from exc
    if not text.strip():
        raise HidParseError("empty-output")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0].split() != ["RegistryID", "Key", "Value"] or "\r" in text:
        raise HidParseError("unparseable-output", "missing RegistryID table header")
    populated: list[tuple[tuple[int, int], ...]] = []
    empty = null = 0
    seen: set[str] = set()
    i, n = 1, len(lines)
    while i < n:
        m = _HID_RECORD.fullmatch(lines[i])
        if m is None or m.group(1) in seen:
            raise HidParseError("unparseable-output", f"bad or duplicate record at line {i + 1}")
        seen.add(m.group(1))
        i += 1
        if m.group(2) == "(null)":
            null += 1
            continue
        pairs: list[tuple[int, int]] = []
        while True:
            if i >= n:
                raise HidParseError("unparseable-output", "unterminated mapping block")
            line = lines[i].strip()
            if line == ")":
                i += 1
                break
            if line != "{" or i + 3 >= n or lines[i + 3].strip() != "}":
                raise HidParseError("unparseable-output", f"bad mapping block at line {i + 1}")
            fields = [lines[i + 1].strip(), lines[i + 2].strip()]
            dst = [_HID_DST.fullmatch(f) for f in fields]
            src = [_HID_SRC.fullmatch(f) for f in fields]
            if sorted(bool(x) for x in dst) != [False, True] or sorted(bool(x) for x in src) != [False, True]:
                raise HidParseError("unparseable-output", f"mapping needs exactly one Dst and one Src at line {i + 1}")
            d = next(x for x in dst if x)
            c = next(x for x in src if x)
            src_n, dst_n = int(c.group(1)), int(d.group(1))
            if src_n > HID_MAX or dst_n > HID_MAX:
                raise HidParseError("unparseable-output", f"value out of the 64-bit HID range at line {i + 1}")
            pairs.append((src_n, dst_n))
            i += 4
        if pairs:
            populated.append(tuple(sorted(pairs)))
        else:
            empty += 1
    if not seen:
        raise HidParseError("unparseable-output", "no records")
    return HidTable(tuple(populated), empty, null)


def _pairs_text(pairs: list[tuple[int, int]]) -> list[list[str]]:
    return [[str(src), str(dst)] for src, dst in pairs]


def _keyboard(expected: list[dict[str, Any]], runner: Runner, identity_ok: bool) -> list[dict[str, Any]]:
    out = []
    for entry in expected:
        ident = "system.keyboard." + ".".join(entry["path"])
        if tuple(entry["path"]) != ("userKeyMapping",):
            out.append(_item(ident, "unverified", "derived-without-userKeyMapping"))
            continue
        if not identity_ok:
            out.append(_item(ident, "unverified", "identity-mismatch"))
            continue
        want = sorted(
            (m["HIDKeyboardModifierMappingSrc"], m["HIDKeyboardModifierMappingDst"])
            for m in entry["value"]
            if isinstance(m, dict) and set(m) == {"HIDKeyboardModifierMappingSrc", "HIDKeyboardModifierMappingDst"}
        )
        if len(want) != len(entry["value"]):
            out.append(_item(ident, "unverified", "expected-mapping-unsupported"))
            continue
        res = runner([HIDUTIL, "property", "--get", "UserKeyMapping"])
        if not res.ok:
            out.append(_item(ident, "unverified", _probe_failure(res)))
            continue
        try:
            table = parse_hidutil_table(res.stdout)
        except HidParseError as exc:
            out.append(_item(ident, "unverified", exc.reason))
            continue
        extra = {"scope": "observed-registry-records", "records": table.counts(), "note": HID_SCOPE_NOTE}
        if table.populated and (table.empty or len(set(table.populated)) > 1):
            out.append(_item(ident, "unverified", "heterogeneous-records") | extra)  # never a union
            continue
        got = list(table.populated[0]) if table.populated else []  # all-null or all-empty table: empty
        same = got == want
        # Shown as decimal strings: the full 64-bit HID range is not an RFC 8785 number.
        out.append(
            _item(ident, "matching" if same else "drifted", "equal" if same else "mapping-differs", _pairs_text(want), _pairs_text(got))
            | extra
        )
    # The other keyboard options only produce userKeyMapping: they share its observation.
    mapping = next((i for i in out if i["id"] == "system.keyboard.userKeyMapping"), None)
    if mapping is not None:
        for i in out:
            if i["reason"] == "derived-without-userKeyMapping":
                i["status"], i["reason"] = mapping["status"], "covered-by-userKeyMapping"
    return out


def _store_link_ok(target: str) -> bool:
    """The explicit store-link policy: an absolute `/nix/store/<hash>-<name>[/plain/parts]`, no `..`."""
    prefix = STORE_ROOT + "/"
    if "\x00" in target or not target.startswith(prefix):
        return False
    parts = target[len(prefix) :].split("/")
    return bool(_STORE_ENTRY.fullmatch(parts[0])) and all(_PATH_PART.fullmatch(x) and x not in (".", "..") for x in parts[1:])


def _read_capped(fd: int, cap: int) -> bytes | None:
    """Read at most `cap` bytes from an open descriptor; None as soon as more exist."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, cap + 1 - total))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > cap:
            return None
        chunks.append(chunk)


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_store_parent(target: str, uid: int) -> tuple[int, str] | str:
    """Open the directory holding `target` by walking down from a pinned store root.

    `target` already passed `_store_link_ok`. The store root is opened once (followed as given, like
    the home); every further directory is opened relative to the previous descriptor with
    `O_NOFOLLOW`, so a symlinked store sub-directory is refused, never resolved by the OS. Each
    directory below the root must be owned by root or `uid` and not group- or world-writable (the
    root itself is skipped: nix keeps it group-writable and sticky). Returns `(fd, leaf name)` or
    an unverified reason. The caller owns the descriptor.
    """
    parts = target[len(STORE_ROOT) + 1 :].split("/")
    try:
        fd = os.open(STORE_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return "probe-error:plist-store-root"
    try:
        for part in parts[:-1]:
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                return "probe-error:plist-store-path-not-plain" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "probe-error:plist-store-open"
            os.close(fd)
            fd = nxt
            st = os.fstat(fd)
            if st.st_uid not in (0, uid) or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return "probe-error:plist-store-dir-owner-or-mode"
        keep, fd = fd, -1
        return keep, parts[-1]
    finally:
        if fd != -1:
            os.close(fd)


def _read_leaf(dirfd: int, name: str, uid: int) -> tuple[bytes | None, str]:
    """Inspect `name` in `dirfd`; follow a symlink only under the store-link policy; read once.

    A link leaf (at most `MAX_LINK_HOPS` hops) must name an absolute `/nix/store/...` path, and
    each hop is opened from a pinned store root (`_open_store_parent`) with every directory
    `O_NOFOLLOW`. Absence is "missing" only for the first name in the observed directory. A store
    target that has disappeared, or a leaf that vanishes between the inspection and the open, is
    an observation that changed under us and is unverified, never drift.
    """
    held: list[int] = []
    try:
        cur_fd, cur_name, via_store = dirfd, name, False
        st = None
        for _ in range(MAX_LINK_HOPS + 1):
            try:
                st = os.stat(cur_name, dir_fd=cur_fd, follow_symlinks=False)
            except FileNotFoundError:
                return (None, "probe-error:plist-link-target-missing") if via_store else (None, "plist-missing")
            except OSError:
                return None, "probe-error:plist-stat"
            if not stat.S_ISLNK(st.st_mode):
                break
            try:
                target = os.readlink(cur_name, dir_fd=cur_fd)
            except OSError:
                return None, "probe-error:plist-readlink"
            if not _store_link_ok(target):
                return None, "probe-error:plist-link-not-in-store"
            opened = _open_store_parent(target, uid)
            if isinstance(opened, str):
                return None, opened
            cur_fd, cur_name = opened
            held.append(cur_fd)
            via_store = True
        else:
            return None, "probe-error:plist-link-chain-too-long"
        if not stat.S_ISREG(st.st_mode):
            return None, "probe-error:plist-not-a-regular-file"  # never opened: a FIFO or device is not read
        try:
            fd = os.open(cur_name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
        except OSError:  # vanished or replaced after the inspection: the identity is uncertain
            return None, "probe-error:plist-changed-during-read"
        try:
            opened_st = os.fstat(fd)
            if not stat.S_ISREG(opened_st.st_mode) or (opened_st.st_dev, opened_st.st_ino) != (st.st_dev, st.st_ino):
                return None, "probe-error:plist-changed-during-read"
            if via_store and (opened_st.st_uid not in (0, uid) or opened_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
                return None, "probe-error:plist-store-file-owner-or-mode"
            try:
                raw = _read_capped(fd, MAX_PLIST_BYTES)
            except OSError:
                return None, "probe-error:plist-read"
            if raw is None:
                return None, "probe-error:plist-too-large"
            return raw, ""
        finally:
            os.close(fd)
    finally:
        for h in held:
            os.close(h)


def _read_plist(root: str, parts: tuple[str, ...], name: str, uid: int) -> tuple[bytes | None, str]:
    """Read `<root>/<parts...>/<name>` through one descriptor chain, never by pathname twice.

    `root` is followed as given (the account database's home, or the system
    directory); every further directory component must be a plain directory
    (`O_NOFOLLOW`), the leaf may be a symlink only under the store-link policy
    (`_store_link_ok`, at most `MAX_LINK_HOPS` hops, owner root or `uid`, not
    group/world-writable), the opened descriptor must be the regular file that
    was inspected, and at most `MAX_PLIST_BYTES` are read from it.
    """
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for part in parts:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            finally:
                os.close(fd)
            fd = nxt
    except FileNotFoundError:
        return None, "plist-missing"
    except OSError as exc:
        return None, "probe-error:plist-path-not-plain" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "probe-error:plist-open"
    try:
        return _read_leaf(fd, name, uid)
    finally:
        os.close(fd)


def _plist_problems(data: dict[Any, Any], agent: Mapping[str, Any], raw: bytes) -> list[str]:
    problems = []
    if not (type(data.get("Label")) is str and data["Label"] == agent["label"]):
        problems.append("label-differs")
    if "program_arguments" in agent:
        got, want = data.get("ProgramArguments"), agent["program_arguments"]
        if not (isinstance(got, list) and len(got) == len(want) and all(type(g) is type(w) and g == w for g, w in zip(got, want, strict=False))):
            problems.append("program-arguments-differ")
    if "run_at_load" in agent:
        want_load = agent["run_at_load"] is True
        if "RunAtLoad" in data:
            present = data["RunAtLoad"]
            if type(present) is not bool:  # "false" and 0 are not the boolean false
                problems.append("run-at-load-type-differs")
            elif present != want_load:
                problems.append("run-at-load-differs")
        elif want_load:  # absent means launchd's default, false
            problems.append("run-at-load-differs")
    if "plist_sha256" in agent and hashlib.sha256(raw).hexdigest() != agent["plist_sha256"]:
        problems.append("plist-digest-differs")
    return problems


# `launchctl print gui/<uid>/<label>` for a label not loaded in an existing GUI domain, captured
# verbatim on the intended guest (macOS 27.2, tests/data/darwin_drift/launchctl-print-absent.*):
# exit 113, empty stdout, stderr exactly these two lines, ending in a newline.
LAUNCHCTL_ABSENT_EXIT = 113


def _registration(reg: ProbeResult, uid: int, label: str) -> tuple[str, str]:
    """`launchctl print gui/<uid>/<label>`. Absence is recognised only as the whole of launchctl's
    own verdict for this exact uid and label: the supported exit status, an empty stdout and the
    exact two-line stderr. A missing GUI domain is the same shape for the domain and stays unverified.
    Every other failure (permission, another label or uid, an extra or reordered line, another
    exit status, an unknown variant) is unverified, never drift."""
    if reg.ok:
        return "matching", "registered"
    if reg.error is None and reg.returncode is not None and reg.stdout == b"":
        if reg.returncode == LAUNCHCTL_ABSENT_EXIT and reg.stderr == (
            f'Bad request.\nCould not find service "{label}" in domain for user gui: {uid}\n'.encode()
        ):
            return "drifted", "not-registered"
        if reg.stderr == f"Bad request.\nCould not find domain for user gui: {uid}\n".encode():
            return "unverified", "no-gui-session"
    return "unverified", _probe_failure(reg)


def _agents(
    expected: list[dict[str, Any]],
    runner: Runner,
    user_unverified: str | None,
    uid: int,
    home: str | None,
    system_dir: Path,
) -> list[dict[str, Any]]:
    out = []
    for agent in expected:
        label = agent["label"]
        base = f"launchd.agents:{agent['scope']}:{label}"
        if agent["scope"] == "user-agent" and (user_unverified is not None or home is None):
            why = user_unverified or "account-home-undetermined"
            out += [_item(f"{base}:plist", "unverified", why), _item(f"{base}:registration", "unverified", why)]
            continue
        if agent["scope"] == "system-agent":
            raw, why = _read_plist(str(system_dir), (), f"{label}.plist", uid)
        else:
            raw, why = _read_plist(str(home), ("Library", "LaunchAgents"), f"{label}.plist", uid)
        if raw is None:
            out.append(_item(f"{base}:plist", "drifted" if why == "plist-missing" else "unverified", why))
        else:
            data = _decode_plist(raw)
            if not isinstance(data, dict):
                out.append(_item(f"{base}:plist", "unverified", "unparseable-plist"))
            else:
                problems = _plist_problems(data, agent, raw)
                out.append(
                    _item(f"{base}:plist", "drifted", ",".join(problems))
                    if problems
                    else _item(f"{base}:plist", "matching", "equal")
                )
        status, reason = _registration(runner([LAUNCHCTL, "print", f"gui/{uid}/{label}"]), uid, label)
        out.append(_item(f"{base}:registration", status, reason))
    return out


def _inventory(raw: bytes) -> set[str] | None:
    """The whole of a successful `brew list --cask` stdout, or None if any of it is not one.

    One cask token per line (a valid empty inventory is empty output); anything
    else, a blank or repeated line, a diagnostic, invalid UTF-8, is malformed
    and never compared."""
    text = _text(raw)
    if text is None:
        return None
    if text == "":
        return set()
    if not text.endswith("\n"):
        return None
    tokens = text[:-1].split("\n")
    if not all(_CASK_TOKEN.fullmatch(t) for t in tokens) or len(set(tokens)) != len(tokens):
        return None
    return set(tokens)


def _casks(
    expected: list[dict[str, Any]], runner: Runner, system: str, *, identity_ok: bool, euid: int
) -> list[dict[str, Any]]:
    """Homebrew cask inventory, only when a managed cask exists and the observer is the
    intended, unprivileged user. Otherwise no Homebrew process starts."""
    if not expected:
        return []
    if not identity_ok:
        return [_item(f"homebrew.casks.{c['name']}", "unverified", "identity-mismatch") for c in expected]
    if euid == 0:
        return [_item(f"homebrew.casks.{c['name']}", "unverified", "privileged-brew-refused") for c in expected]
    res = runner([BREW_BY_SYSTEM[system], "list", "--cask"])
    if not res.ok:
        return [_item(f"homebrew.casks.{c['name']}", "unverified", _probe_failure(res)) for c in expected]
    installed = _inventory(res.stdout)
    if installed is None:
        return [_item(f"homebrew.casks.{c['name']}", "unverified", "malformed-inventory") for c in expected]
    return [
        _item(f"homebrew.casks.{c['name']}", "matching", "installed")
        if c["name"] in installed
        else _item(f"homebrew.casks.{c['name']}", "drifted", "cask-missing")
        for c in expected
    ]


def _unrecognized_link(text: str) -> dict[str, Any]:
    raw = text.encode("utf-8", "surrogateescape")
    return {
        **_item("generation", "unverified", "closure-link-unrecognized"),
        "observed": {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)},  # the text itself is never copied
    }


def _next_link_path(current: str, text: str) -> str | None:
    """Where link text read from `current` points, or None for an unsupported spelling.

    An absolute text is itself (normalised only); a relative text is resolved against the
    directory containing the link just read, and only a bare sibling name is supported (no `/`,
    `.`, `..`)."""
    if not text or "\x00" in text:
        return None
    if text.startswith("/"):
        return text if os.path.normpath(text) == text else None
    if "/" in text or text in (".", ".."):
        return None
    return os.path.join(os.path.dirname(current), text)


def _generation(closure: str, link: str) -> dict[str, Any]:
    """The active closure, as the terminal link text says. The recognised layouts are the link
    naming a store closure directly, or naming a `system`/`system-N-link` entry of the system
    profile directory (absolutely, or as a bare sibling name relative to the directory of the link
    that names it) whose own link finally names the closure. Any other text is hashed, not shown.

    A match here is a match of the link's spelling to the expected closure path; it does not
    show that the closure exists or is complete in the store."""
    current = link
    try:
        text = os.readlink(current)
    except FileNotFoundError:
        return _item("generation", "unverified", "no-active-generation-link")
    except OSError:
        return _item("generation", "unverified", "probe-error:readlink")
    for _ in range(MAX_LINK_HOPS):
        step = _next_link_path(current, text)
        if step is None:
            return _unrecognized_link(text)
        if _CLOSURE_RE.fullmatch(step):
            same = step == closure
            return {
                **_item("generation", "matching" if same else "drifted", "equal" if same else "closure-differs"),
                "expected": closure,
                "observed": step,
                "basis": "link-text",
            }
        if not (os.path.dirname(step) == SYSTEM_PROFILE_DIR and _PROFILE_NAME.fullmatch(os.path.basename(step))):
            return _unrecognized_link(text)
        current = step
        try:
            text = os.readlink(current)
        except FileNotFoundError:
            return _item("generation", "unverified", "no-active-generation-link")
        except OSError:
            return _item("generation", "unverified", "probe-error:readlink")
    return _unrecognized_link(text)


def observe_drift(
    plan: Mapping[str, Any],
    *,
    uid: int,
    home: str | Path,
    runner: Runner | None = None,
    euid: int | None = None,
    generation_link: str = GENERATION_LINK,
    system_agent_dir: Path = Path(SYSTEM_AGENT_DIR),
    account_home_lookup: Callable[[int], str | None] | None = None,
) -> dict[str, Any]:
    if plan.get("status") != "preview" or plan.get("binding") is None:
        raise DarwinTargetError("the target plan is refused; there is nothing to observe against")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise DarwinTargetError("--uid must be a non-negative integer")
    observer = os.geteuid() if euid is None else euid
    identity_ok = uid == observer  # per-user reads need the user's own session
    # The selected user's home comes from the account database; --home is only an assertion about it.
    account = (account_home_lookup or account_home)(uid)
    supplied = home if isinstance(home, str) else str(home)
    if account is not None and supplied != account:
        raise DarwinTargetError(
            f"--home {supplied!r} is not the account-database home of uid {uid}; refused before any per-user read"
        )
    user_unverified = None if identity_ok else "identity-mismatch"
    if runner is None:
        def runner(argv: list[str]) -> ProbeResult:  # the default probe, bound to the intended user
            return run_probe(argv, expected_uid=uid)
    audit: list[dict[str, object]] = []

    def logged(argv: list[str]) -> ProbeResult:
        res = runner(argv)
        audit.append(res.audit())
        return res

    fam = plan["evaluation"]["summary"]["families"]
    binding = plan["binding"]
    families = {
        "system.defaults": _defaults(fam["system.defaults"], logged, identity_ok),
        "system.keyboard": _keyboard(fam["system.keyboard"], logged, identity_ok),
        "launchd.agents": _agents(fam["launchd.agents"], logged, user_unverified, uid, account, system_agent_dir),
        "homebrew.casks": _casks(fam["homebrew.casks"], logged, binding["system"], identity_ok=identity_ok, euid=observer),
    }
    generation = _generation(binding["system_closure"], generation_link)
    items = [generation, *(i for v in families.values() for i in v)]
    counts = {s: sum(1 for i in items if i["status"] == s) for s in ("matching", "drifted", "unverified")}
    state = "drifted" if counts["drifted"] else "unverified" if counts["unverified"] else "clean"
    return {
        "drift_format": DRIFT_FORMAT,
        "kind": "tendcf.darwin-target-drift",
        "state": state,
        "approval": "none",
        "preview_provenance": plan["evaluation"]["provenance"],
        "binding_sha256": binding["binding_sha256"],
        "target": {k: binding[k] for k in ("target_id", "system", "darwin_configuration")},
        "identity": {
            "uid": uid,
            "observer_is_that_user": identity_ok,
            "home": "account-database" if account is not None else "undetermined",
        },
        "generation": generation,
        "families": families,
        "counts": counts,
        "probes": audit,
    }


def render_drift_summary(report: Mapping[str, Any]) -> str:
    c = report["counts"]
    lines = [
        f"tendcf darwin-target drift: {report['state'].upper()} "
        f"({c['matching']} matching, {c['drifted']} drifted, {c['unverified']} unverified; read-only, not an approval)",
        f"target {report['target']['target_id']}  binding {report['binding_sha256']}",
    ]
    for item in [report["generation"], *(i for v in report["families"].values() for i in v)]:
        lines.append(f"  {item['status']:<10} {item['id']}  [{item['reason']}]")
    return "\n".join(lines) + "\n"


def report_json(report: Mapping[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"
