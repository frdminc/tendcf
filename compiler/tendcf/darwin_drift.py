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
off. Everything else returns a reason. Values of type boolean, integer and
float are shown; strings, lists and attrs appear only as a SHA-256, so owner
data is not echoed.
"""

from __future__ import annotations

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
    run_probe,
)
from .darwin_target import DarwinTargetError

DRIFT_FORMAT = 1
GENERATION_LINK = "/run/current-system"
SYSTEM_AGENT_DIR = "/Library/LaunchAgents"
MAX_PLIST_BYTES = 1024 * 1024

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
    if isinstance(value, (bool, int, float)):
        return value
    return {"sha256": hashlib.sha256(rfc8785.dumps(value)).hexdigest()}


def _item(item_id: str, status: str, reason: str, expected: Any = None, observed: Any = None) -> dict[str, Any]:
    out: dict[str, Any] = {"id": item_id, "status": status, "reason": reason}
    if expected is not None:
        out["expected"] = _show(expected)
    if observed is not None:
        out["observed"] = _show(observed)
    return out


def _probe_failure(result: ProbeResult) -> str:
    return f"probe-error:{result.error or 'exit-' + str(result.returncode)}"


def _defaults(expected: list[dict[str, Any]], runner: Runner, identity_ok: bool) -> list[dict[str, Any]]:
    out = []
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
        typ = runner([DEFAULTS, "read-type", domain, key])
        if not typ.ok:
            unset = typ.error is None and b"does not exist" in typ.stderr
            out.append(
                _item(ident, "drifted", "unset", entry["value"])
                if unset
                else _item(ident, "unverified", _probe_failure(typ))
            )
            continue
        observed_type = typ.stdout.decode("utf-8", "replace").strip().removeprefix("Type is ")
        if observed_type != want_type:
            out.append(_item(ident, "drifted", "type-differs", entry["type"], observed_type))
            continue
        val = runner([DEFAULTS, "read", domain, key])
        text = val.stdout.decode("utf-8", "replace").strip().lower()
        if not val.ok:
            out.append(_item(ident, "unverified", _probe_failure(val)))
        elif text not in ("0", "1", "true", "false"):
            out.append(_item(ident, "unverified", "unparseable-output"))
        else:
            observed = text in ("1", "true")
            same = observed == entry["value"]
            out.append(_item(ident, "matching" if same else "drifted", "equal" if same else "value-differs", entry["value"], observed))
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
            pairs.append((int(c.group(1)), int(d.group(1))))
            i += 4
        if pairs:
            populated.append(tuple(sorted(pairs)))
        else:
            empty += 1
    if not seen:
        raise HidParseError("unparseable-output", "no records")
    return HidTable(tuple(populated), empty, null)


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
        out.append(_item(ident, "matching" if same else "drifted", "equal" if same else "mapping-differs", want, got) | extra)
    # The other keyboard options only produce userKeyMapping: they share its observation.
    mapping = next((i for i in out if i["id"] == "system.keyboard.userKeyMapping"), None)
    if mapping is not None:
        for i in out:
            if i["reason"] == "derived-without-userKeyMapping":
                i["status"], i["reason"] = mapping["status"], "covered-by-userKeyMapping"
    return out


def _read_plist(path: Path) -> tuple[bytes | None, str]:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None, "plist-missing"
    except OSError:
        return None, "probe-error:plist-stat"
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_PLIST_BYTES:
        return None, "probe-error:plist-not-a-bounded-regular-file"
    try:
        return path.read_bytes(), ""
    except OSError:
        return None, "probe-error:plist-read"


def _agents(
    expected: list[dict[str, Any]], runner: Runner, identity_ok: bool, uid: int, home: Path, system_dir: Path
) -> list[dict[str, Any]]:
    out = []
    for agent in expected:
        label = agent["label"]
        base = f"launchd.agents:{agent['scope']}:{label}"
        if not identity_ok and agent["scope"] == "user-agent":
            out += [_item(f"{base}:plist", "unverified", "identity-mismatch"), _item(f"{base}:registration", "unverified", "identity-mismatch")]
            continue
        directory = system_dir if agent["scope"] == "system-agent" else home / "Library" / "LaunchAgents"
        raw, why = _read_plist(directory / f"{label}.plist")
        if raw is None:
            status = "drifted" if why == "plist-missing" else "unverified"
            out.append(_item(f"{base}:plist", status, why))
        else:
            try:
                data = plistlib.loads(raw)
            except (plistlib.InvalidFileException, ValueError, OSError):
                data = None
            problems = []
            if not isinstance(data, dict):
                out.append(_item(f"{base}:plist", "unverified", "unparseable-plist"))
            else:
                if data.get("Label") != label:
                    problems.append("label-differs")
                if "program_arguments" in agent and data.get("ProgramArguments") != agent["program_arguments"]:
                    problems.append("program-arguments-differ")
                if "run_at_load" in agent and bool(data.get("RunAtLoad", False)) != agent["run_at_load"]:
                    problems.append("run-at-load-differs")
                if "plist_sha256" in agent and hashlib.sha256(raw).hexdigest() != agent["plist_sha256"]:
                    problems.append("plist-digest-differs")
                out.append(
                    _item(f"{base}:plist", "drifted", ",".join(problems))
                    if problems
                    else _item(f"{base}:plist", "matching", "equal")
                )
        reg = runner([LAUNCHCTL, "print", f"gui/{uid}/{label}"])
        blob = (reg.stdout + reg.stderr).decode("utf-8", "replace")
        if reg.ok:
            out.append(_item(f"{base}:registration", "matching", "registered"))
        elif reg.error is None and "Could not find service" in blob:
            out.append(_item(f"{base}:registration", "drifted", "not-registered"))
        elif reg.error is None and ("Could not find domain" in blob or "Bad request" in blob):
            out.append(_item(f"{base}:registration", "unverified", "no-gui-session"))
        else:
            out.append(_item(f"{base}:registration", "unverified", _probe_failure(reg)))
    return out


def _casks(expected: list[dict[str, Any]], runner: Runner, system: str) -> list[dict[str, Any]]:
    res = runner([BREW_BY_SYSTEM[system], "list", "--cask"])
    if not res.ok:
        return [_item(f"homebrew.casks.{c['name']}", "unverified", _probe_failure(res)) for c in expected]
    installed = {line.strip() for line in res.stdout.decode("utf-8", "replace").splitlines() if line.strip()}
    return [
        _item(f"homebrew.casks.{c['name']}", "matching", "installed")
        if c["name"] in installed
        else _item(f"homebrew.casks.{c['name']}", "drifted", "cask-missing")
        for c in expected
    ]


def _generation(closure: str, link: str) -> dict[str, Any]:
    try:
        active = os.readlink(link)
    except FileNotFoundError:
        return _item("generation", "unverified", "no-active-generation-link")
    except OSError:
        return _item("generation", "unverified", "probe-error:readlink")
    same = active == closure
    return {**_item("generation", "matching" if same else "drifted", "equal" if same else "closure-differs"), "expected": closure, "observed": active}


def observe_drift(
    plan: Mapping[str, Any],
    *,
    uid: int,
    home: Path,
    runner: Runner = run_probe,
    euid: int | None = None,
    generation_link: str = GENERATION_LINK,
    system_agent_dir: Path = Path(SYSTEM_AGENT_DIR),
) -> dict[str, Any]:
    if plan.get("status") != "preview" or plan.get("binding") is None:
        raise DarwinTargetError("the target plan is refused; there is nothing to observe against")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise DarwinTargetError("--uid must be a non-negative integer")
    identity_ok = uid == (os.geteuid() if euid is None else euid)  # per-user reads need the user's own session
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
        "launchd.agents": _agents(fam["launchd.agents"], logged, identity_ok, uid, Path(home), system_agent_dir),
        "homebrew.casks": _casks(fam["homebrew.casks"], logged, binding["system"]),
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
        "identity": {"uid": uid, "observer_is_that_user": identity_ok},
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
