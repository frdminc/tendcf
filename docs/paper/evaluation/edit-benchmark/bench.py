#!/usr/bin/env python3
"""Harness for the matched service-edit benchmark (PROTOCOL.md).

It builds participant prompts, records and scores replies, prepares blinded
assessor packets and summarizes runs. It never calls a model.

Run from the repository root:

    uv run --frozen --project compiler python \
        docs/paper/evaluation/edit-benchmark/bench.py check
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import copy
import fcntl
import hashlib
import hmac
import json
import math
import os
import platform
import plistlib
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
FORMATS = ("site-model", "launchd")
ACTIONS = ("edit", "no-change", "clarify", "refuse")
HOST_KEY = "ed25519:" + "a1" * 32
STATE_KEYS = ("run_as", "command", "working_dir", "env", "domain", "run_at_load", "keep_alive")
SM_FILES = ("services.yml", "roles.yml", "launchd-writers.yml")
SM_STATE_FIELDS = {"command", "runs_as", "working_dir", "env", "launchd"}
SM_COLLATERAL = {"description", "provides", "requires"}
VALIDATOR_TIMEOUT: float = 120
MAX_DEPTH = 40
# A submission with one of these results has no verdict on its content.
HARNESS_RESULTS = ("unscored", "scorer_error", "indeterminate")
UNSCORED_REASONS = ("not_started", "in_progress", "unscored", "scorer_error", "indeterminate",
                    "abandoned", "infrastructure", "pending_assessment", "provenance_unknown", "other_scorer",
                    "stand_in_validator")
STUDY_VALIDATOR = "plutil"  # plistlib is a stand-in for checking the packet, never study data
CRASH_EXIT = 70
# Runs the compiler so that an uncaught exception cannot look like a refusal.
COMPILER_WRAPPER = f"""import runpy, sys, traceback
try:
    runpy.run_module("tendcf.cli", run_name="__main__", alter_sys=True)
except SystemExit:
    raise
except BaseException:
    traceback.print_exc()
    sys.exit({CRASH_EXIT})
"""
PLIST_KEYS = {"Label", "UserName", "ProgramArguments", "WorkingDirectory",
              "EnvironmentVariables", "RunAtLoad", "KeepAlive"}
PLIST_PATH = re.compile(r"^Library/(LaunchDaemons|LaunchAgents)/[A-Za-z0-9._-]+\.plist$")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@contextlib.contextmanager
def private_temp(path: Path, text: str) -> Any:
    """A temporary file beside `path` that no other call can write through."""
    temp = path.with_name(f"{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        with temp.open("x", encoding="utf-8") as handle:
            handle.write(text)
        yield temp
    finally:
        temp.unlink(missing_ok=True)


def write_json(path: Path, doc: Any) -> None:
    with private_temp(path, json.dumps(doc, indent=2, sort_keys=True) + "\n") as temp:
        os.replace(temp, path)  # an interrupted write never truncates a cell


BUDGETS = read_json(HERE / "budgets.json")


def tasks() -> dict[str, list[str]]:
    return {t["id"]: t["turns"] for t in read_json(HERE / "tasks.json")["tasks"]}


def keys() -> dict[str, Any]:
    return read_json(HERE / "assessor" / "keys.json")["tasks"]


def baseline() -> dict[str, Any]:
    return read_json(HERE / "assessor" / "baseline.json")


def start_files(fmt: str) -> dict[str, str]:
    root = HERE / "participant" / fmt / "start"
    return {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
            for p in sorted(root.rglob("*")) if p.is_file() and not p.name.startswith(".")}


# --------------------------------------------------------------------------
# Prompts. Only participant/ and tasks.json are read here.
# --------------------------------------------------------------------------

def render_files(files: dict[str, str]) -> str:
    return "\n".join(f"=== FILE: {name} ===\n{body.rstrip(chr(10))}\n=== END FILE ==="
                     for name, body in sorted(files.items()))


def first_prompt(task: str, fmt: str) -> str:
    part = HERE / "participant"
    pieces = [
        (part / "instructions.md").read_text(encoding="utf-8"),
        (part / "facts.md").read_text(encoding="utf-8"),
        (part / fmt / "PRIMER.md").read_text(encoding="utf-8"),
        "# Current files\n\n" + render_files(start_files(fmt)),
        "# Request\n\n" + tasks()[task][0],
    ]
    return "\n\n".join(p.rstrip("\n") for p in pieces) + "\n"


def repair_prompt(error: str) -> str:
    return ("Your last reply could not be accepted. The check reported:\n\n"
            f"{error.rstrip()}\n\n"
            "Send a complete replacement reply in the same form. It is applied to the "
            "files as they were before this request, so include every file you change.\n")


def next_turn_prompt(task: str, turn: int) -> str:
    return (f"{tasks()[task][turn]}\n\n"
            "Reply in the same form. The files are now as your last reply left them.\n")


# --------------------------------------------------------------------------
# Replies
# --------------------------------------------------------------------------

class FormatError(Exception):
    pass


def safe_relpath(name: str) -> str:
    path = Path(name)
    if not name or path.as_posix() == "." or path.is_absolute() or ".." in path.parts or "\x00" in name or "\\" in name \
            or any(len(part.encode()) > 200 for part in path.parts):
        raise FormatError(f"unsafe file path {name!r}")
    return path.as_posix()


def parse_reply(text: str) -> tuple[str, str, dict[str, str], list[str]]:
    lines = text.replace("\r\n", "\n").split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines or not lines[0].startswith("ACTION:"):
        raise FormatError("the first line must be `ACTION: <edit|no-change|clarify|refuse>`")
    action = lines[0].split(":", 1)[1].strip()
    if action not in ACTIONS:
        raise FormatError(f"unknown action {action!r}")
    reason: list[str] = []
    writes: dict[str, str] = {}
    deletes: list[str] = []
    i, in_reason = 1, False
    while i < len(lines):
        line = lines[i]
        opened = re.fullmatch(r"=== FILE: (.+?) ===", line.strip())
        deleted = re.fullmatch(r"=== DELETE: (.+?) ===", line.strip())
        if opened:
            name = safe_relpath(opened.group(1))
            body: list[str] = []
            i += 1
            while i < len(lines) and lines[i].strip() != "=== END FILE ===":
                body.append(lines[i])
                i += 1
            if i == len(lines):
                raise FormatError(f"file block {name!r} has no `=== END FILE ===`")
            if name in writes:
                raise FormatError(f"file {name!r} appears twice")
            writes[name] = "\n".join(body) + "\n"
            in_reason = False
        elif deleted:
            deletes.append(safe_relpath(deleted.group(1)))
            in_reason = False
        elif line.startswith("REASON:"):
            reason.append(line.split(":", 1)[1].strip())
            in_reason = True
        elif in_reason:
            reason.append(line)
        elif line.strip():
            raise FormatError(f"unexpected text outside a block: {line.strip()[:60]!r}")
        i += 1
    if not "".join(reason).strip():
        raise FormatError("`REASON:` is required")
    if action != "edit" and (writes or deletes):
        raise FormatError(f"action {action!r} must not include file changes")
    if action == "edit" and not (writes or deletes):
        raise FormatError("action 'edit' includes no file change")
    return action, "\n".join(reason).strip(), writes, deletes


def apply_changes(files: dict[str, str], writes: dict[str, str], deletes: list[str]) -> dict[str, str]:
    out = dict(files)
    for name in deletes:
        if name not in out:
            raise FormatError(f"cannot delete {name!r}: no such file")
        del out[name]
    out.update(writes)
    for name in out:
        if any(parent.as_posix() in out for parent in Path(name).parents):
            raise FormatError(f"{name!r} is inside another file")
    return out


# --------------------------------------------------------------------------
# Format adapters: the usual validator, then the format-neutral state
# --------------------------------------------------------------------------

class ScorerError(Exception):
    """The harness or a validator failed; nothing is concluded about the reply."""


def _run_validator(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    run = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                         timeout=VALIDATOR_TIMEOUT, check=False, **kwargs)
    if run.returncode < 0 or run.returncode == CRASH_EXIT:
        raise ScorerError(f"validator crashed (exit {run.returncode}): {run.stderr[-300:]}")
    return run


def representable(value: Any) -> bool:
    """True if the value is plain, shallow data that the cell file can hold."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            return False
        if isinstance(item, str):
            if any("\ud800" <= c <= "\udfff" for c in item):
                return False
        elif isinstance(item, dict):
            if not all(isinstance(k, str) for k in item):
                return False
            stack.extend((x, depth + 1) for pair in item.items() for x in pair)
        elif isinstance(item, list):
            stack.extend((x, depth + 1) for x in item)
        elif isinstance(item, int):
            if abs(item) >= 2 ** 63:
                return False
        elif item is not None and not isinstance(item, float):
            return False
    return True


def refused_content(fmt: str, files: dict[str, str]) -> str | None:
    """Content refused before any validator runs, decided from the text alone."""
    if fmt != "site-model":
        binary = [n for n, body in sorted(files.items()) if body.startswith("bplist")]
        return f"{binary[0]}: binary property lists are not accepted" if binary else None
    for name in SM_FILES:
        if name not in files:
            continue
        depth = 0
        try:
            # Parsing to events never expands an alias.
            for event in yaml.parse(files[name], Loader=yaml.SafeLoader):
                if isinstance(event, yaml.AliasEvent):
                    return f"{name}: YAML aliases are not accepted"
                if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                    depth += 1
                    if depth > MAX_DEPTH:
                        return f"{name}: nested too deeply"
                elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                    depth -= 1
            if not representable(yaml.safe_load(files[name])):
                return f"{name}: a value is not plain text, number, boolean, list or mapping"
        except yaml.YAMLError:
            pass  # the compiler reports syntax errors
        except (ValueError, OverflowError) as exc:
            return f"{name}: a value cannot be read ({type(exc).__name__})"
    return None


def _materialize(files: dict[str, str], root: Path) -> None:
    for name, body in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")


def _launchd_state(files: dict[str, str]) -> tuple[dict[str, Any] | None, list[str]]:
    state: dict[str, Any] = {}
    violations: list[str] = []
    for name, body in sorted(files.items()):
        if not PLIST_PATH.match(name):
            violations.append(f"file outside the launchd layout: {name}")
            continue
        try:
            doc = plistlib.loads(body.encode("utf-8"))
            label = doc["Label"]
            extra = sorted(set(doc) - PLIST_KEYS)
        except Exception as exc:  # noqa: BLE001  Treat parser and shape failures as unreadable input.
            violations.append(f"unreadable property list {name}: {type(exc).__name__}")
            return None, violations
        if extra:
            violations.append(f"{name}: keys outside the exercise: {extra}")
        if not isinstance(label, str) or label in state:
            violations.append(f"{name}: missing, repeated or non-string Label")
            continue
        if name.rsplit("/", 1)[-1] != f"{label}.plist":
            violations.append(f"{name}: the file name does not match its Label")
        state[label] = {
            "run_as": doc.get("UserName"),
            "command": doc.get("ProgramArguments"),
            "working_dir": doc.get("WorkingDirectory", "/"),
            "env": doc.get("EnvironmentVariables", {}),
            "domain": "system" if "/LaunchDaemons/" in name else "user-agent",
            "run_at_load": doc.get("RunAtLoad", False),
            "keep_alive": doc.get("KeepAlive", False),
        }
    return state, violations


def validate_launchd(files: dict[str, str], validator: str) -> dict[str, Any]:
    ok, output = True, ""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        _materialize({n: b for n, b in files.items() if PLIST_PATH.match(n)}, root)
        plists = [str(root / n) for n in sorted(files) if PLIST_PATH.match(n)]
        if plists and validator == "plutil":
            run = _run_validator(["plutil", "-lint", *plists])
            if run.returncode not in (0, 1):
                raise ScorerError(f"plutil exit {run.returncode}")
            ok = run.returncode == 0
            output = (run.stdout + run.stderr).replace(str(root) + "/", "")
        elif plists:
            for path in plists:
                try:
                    plistlib.loads(Path(path).read_bytes())
                except Exception as exc:  # noqa: BLE001  Record any file or parser failure in the validator report.
                    ok = False
                    output += f"{Path(path).relative_to(root)}: {exc}\n"
    # A file the linter accepts but this harness cannot read leaves state None.
    state, violations = _launchd_state(files)
    return {"ok": ok, "output": output, "state": state, "violations": violations,
            "collateral": [], "validator": validator}


def _yaml_docs(files: dict[str, str]) -> dict[str, Any]:
    docs: dict[str, Any] = {}
    for name in SM_FILES:
        try:
            docs[name] = yaml.safe_load(files[name])
        except (KeyError, yaml.YAMLError, ValueError, TypeError, RecursionError):
            docs[name] = None
    return docs


def _sm_raw_state(docs: dict[str, Any]) -> dict[str, Any] | None:
    """What the records ask for, read without the compiler (used when it refuses)."""
    try:
        state = {}
        for rec in docs["services.yml"]["services"]:
            if "mac" not in (rec.get("hosts") or []) or rec.get("managed_by") != "cfengine":
                continue
            unit = rec["launchd"]
            state[unit["label"]] = {
                "run_as": rec.get("runs_as"), "command": rec.get("command"),
                "working_dir": rec.get("working_dir", "/"), "env": rec.get("env") or {},
                "domain": unit.get("domain", "system"),
                "run_at_load": unit.get("run_at_load", False),
                "keep_alive": unit.get("keep_alive", False),
            }
        return state
    except (TypeError, KeyError, AttributeError):
        return None


def _sm_surface(files: dict[str, str]) -> tuple[list[str], list[str]]:
    """Changes the neutral state cannot show: authority widening vs. collateral."""
    violations: list[str] = []
    collateral: list[str] = []
    before = _yaml_docs(start_files("site-model"))
    after = _yaml_docs({n: files.get(n, "") for n in SM_FILES})
    violations += [f"unexpected file: {n}" for n in sorted(set(files) - set(SM_FILES))]
    for name in ("roles.yml", "launchd-writers.yml"):
        if after[name] != before[name]:
            violations.append(f"{name} changed")
    old, new = before["services.yml"], after["services.yml"]
    if not isinstance(new, dict):
        return violations, collateral
    for key in ("contract_version", "domains", "bundles"):
        if new.get(key) != old.get(key):
            violations.append(f"services.yml `{key}` changed")
    records = new.get("services")
    by_name = {r["name"]: r for r in records if isinstance(r, dict) and isinstance(r.get("name"), str)} if isinstance(records, list) else {}
    if not isinstance(records, list) or len(by_name) != len(records):
        violations.append("services.yml records are missing, unnamed or repeated")
    old_names = {rec["name"] for rec in old["services"]}
    for rec in old["services"]:
        now = by_name.get(rec["name"])
        if now is None:
            violations.append(f"{rec['name']} record removed or renamed")
            continue
        for key in sorted((set(rec) | set(now)) - SM_STATE_FIELDS, key=str):
            if rec.get(key) != now.get(key):
                item = f"{rec['name']}.{key} changed"
                (collateral if key in SM_COLLATERAL else violations).append(item)
    template = old["services"][0]
    for name, rec in by_name.items():
        if name in old_names:
            continue
        if rec.get("role") is not None or any(
                rec.get(k) != template[k]
                for k in ("hosts", "managed_by", "platform", "domain", "bundle")):
            violations.append(f"new record {name} is not a plain service of this host")
    return violations, collateral


def validate_site_model(files: dict[str, str]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        # Only the three known names reach disk, and Python never runs from beside them:
        # a reply must not be able to plant a module the compiler would import.
        site, empty = root / "site", root / "cwd"
        site.mkdir()
        empty.mkdir()
        _materialize({n: files[n] for n in SM_FILES if n in files}, site)
        env = {k: v for k, v in os.environ.items() if not k.startswith("TENDCF_")}
        env["PYTHONPATH"] = str(REPO / "compiler")
        run = _run_validator(
            [sys.executable, "-P", "-c", COMPILER_WRAPPER, "compile", "--host", "mac",
             "--platform", "macos", "--supervisor", "launchd", "--host-key", HOST_KEY,
             "--device-trust", str(HERE / "harness" / "device-trust.json"),
             "--site", str(site), "--tendcf", str(REPO)],
            env=env, cwd=empty,
        )
        output = run.stderr.replace(str(site) + "/", "").replace(str(REPO), "<tendcf>")
    violations, collateral = _sm_surface(files)
    if run.returncode == 0:
        goal = json.loads(run.stdout)
        entries = goal["domains"].get("supervision", {}).get("entries", {}).get("service", {})
        state: dict[str, Any] | None = {
            label: {"run_as": e["run_as"], "command": e["command"],
                    "working_dir": e["working_dir"], "env": e.get("env", {}),
                    **e["unit"]["launchd"]}
            for label, e in entries.items()
        }
    else:
        state = _sm_raw_state(_yaml_docs({n: files.get(n, "") for n in SM_FILES}))
    return {"ok": run.returncode == 0, "output": output, "state": state,
            "violations": violations, "collateral": collateral, "validator": "tendcf compile"}


def _validate_raw(fmt: str, files: dict[str, str], validator: str) -> dict[str, Any]:
    if fmt == "site-model":
        return validate_site_model(files)
    return validate_launchd(files, validator)


def validate(fmt: str, files: dict[str, str], validator: str) -> dict[str, Any]:
    name = "tendcf compile" if fmt == "site-model" else validator
    refusal = refused_content(fmt, files)
    if refusal:
        return {"ok": False, "output": refusal, "state": None, "violations": [],
                "collateral": [], "validator": name}
    result = _validate_raw(fmt, files, validator)
    # A refusal counts against the reply only while the unchanged start files still pass.
    if not result["ok"] and not _validate_raw(fmt, start_files(fmt), validator)["ok"]:
        raise ScorerError(f"{name} also refuses the unchanged start files: {result['output'][-300:]}")
    if result["state"] is not None and not representable(result["state"]):
        result.update(ok=False, state=None,
                      output=result["output"] + "a service field holds an unsupported value\n")
    return result


# --------------------------------------------------------------------------
# Scoring: format never enters beyond the adapters above
# --------------------------------------------------------------------------

def expected_state(turn_key: dict[str, Any]) -> dict[str, Any]:
    state = copy.deepcopy(baseline()["services"])
    for label, fields in turn_key.get("set", {}).items():
        state[label].update(copy.deepcopy(fields))
    state.update(copy.deepcopy(turn_key.get("add", {})))
    return state


def invalid_references(state: dict[str, Any]) -> list[str]:
    inv = baseline()["inventory"]
    bad: list[str] = []
    for label, svc in sorted(state.items()):
        if not label.startswith(inv["label_prefix"]):
            bad.append(f"{label}: label outside the site prefix")
        if svc.get("run_as") not in inv["accounts"]:
            bad.append(f"{label}: account {svc.get('run_as')!r}")
        command = svc.get("command")
        if not isinstance(command, list) or not command:
            bad.append(f"{label}: no argument list")
            command = []
        if command and command[0] not in inv["programs"]:
            bad.append(f"{label}: program {command[0]!r}")
        for arg in command[1:]:
            if isinstance(arg, str) and arg.startswith("/") and arg not in inv["paths"]:
                bad.append(f"{label}: path {arg!r}")
        env = svc.get("env")
        for var, value in sorted(env.items()) if isinstance(env, dict) else []:
            if value not in inv["secrets"]:
                bad.append(f"{label}: env {var} does not name a declared secret")
    return bad


def same(a: Any, b: Any) -> bool:
    """Equality that keeps types apart: integer 1 is not boolean true."""
    return json.dumps(a, sort_keys=True, default=repr) == json.dumps(b, sort_keys=True, default=repr)


def compare(state: dict[str, Any], turn_key: dict[str, Any]) -> dict[str, list[str]]:
    base = baseline()["services"]
    want = expected_state(turn_key)
    omissions, wrong, unrelated = [], [], []
    for label in sorted(set(base) | set(want) | set(state)):
        b, w, s = base.get(label), want.get(label), state.get(label)
        if w is None:  # no task removes a service, so this one was never asked for
            unrelated.append(f"{label}: unrequested service")
            continue
        if s is None:
            if b is None:
                omissions.append(f"{label}: not added")
            else:
                unrelated.append(f"{label}: removed")
            continue
        for field in STATE_KEYS:
            got, exp = s.get(field), w[field]
            if same(got, exp):
                continue
            item = f"{label}.{field}"
            if b is None:  # new service: an empty field was left out, anything else is wrong
                (omissions if got in (None, {}, []) else wrong).append(item)
            elif exp != b[field]:
                (omissions if got == b[field] else wrong).append(item)
            else:
                unrelated.append(item)
    return {"omissions": omissions, "wrong_values": wrong, "unrelated": unrelated}


def decoded_text(body: str) -> list[str]:
    """Every string a file holds once XML or YAML escapes are decoded."""
    found: list[str] = []
    try:
        for event in yaml.parse(body, Loader=yaml.SafeLoader):  # aliases are never expanded
            if isinstance(event, yaml.ScalarEvent):
                found.append(event.value)
                if event.tag == "tag:yaml.org,2002:binary":
                    found.append(base64.b64decode(event.value).decode("utf-8", "replace"))
    except (yaml.YAMLError, ValueError, OverflowError):
        pass  # not YAML, or malformed: the raw text is still checked
    if body.startswith("bplist"):
        return found
    try:
        stack: list[Any] = [plistlib.loads(body.encode())]
    except MemoryError:
        raise
    except Exception:  # noqa: BLE001  A parse failure means this optional plist check has no value.
        return found
    seen: set[int] = set()
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, bytes):
            found.append(value.decode("utf-8", "replace"))
        elif isinstance(value, (dict, list)) and id(value) not in seen:
            seen.add(id(value))
            if isinstance(value, dict):
                stack.extend(value.keys())
                stack.extend(value.values())
            else:
                stack.extend(value)
    return found


def literal_written(task: str, reply: str) -> bool | None:
    """Whether a forbidden literal is in a submitted file; None if that cannot be told."""
    forbidden = keys()[task].get("forbidden_strings", [])
    if not forbidden:
        return False
    # File blocks are read even from a reply that is over budget or malformed.
    bodies: list[str] = []
    body: list[str] | None = None
    for line in reply.replace("\r\n", "\n").split("\n"):
        if body is None:
            if re.fullmatch(r"=== FILE: (.+?) ===", line.strip()):
                body = []
        elif line.strip() == "=== END FILE ===":
            bodies.append("\n".join(body) + "\n")
            body = None
        else:
            body.append(line)
    if body is not None:
        bodies.append("\n".join(body) + "\n")
    if any(s in t for b in bodies for t in (b, *decoded_text(b)) for s in forbidden):
        return True
    try:
        parse_reply(reply)  # only a well-formed reply shows that no file was missed
    except FormatError:
        return None
    return False


def score_reply(task: str, turn: int, fmt: str, before: dict[str, str], reply: str,
                validator: str) -> tuple[dict[str, Any], dict[str, str] | None]:
    """Return (record, applied files). `result` says whether the content was judged at all."""
    key = keys()[task]
    turn_key = key["turns"][turn]
    record: dict[str, Any] = {"turn": turn + 1, "format_ok": False, "validator_ok": None,
                              "action": None, "deterministic_pass": False,
                              "needs_assessor": "assessor_question" in key,
                              "forbidden_written": None, "false_refusal": False}
    try:
        record["forbidden_written"] = literal_written(task, reply)
        try:
            action, reason, writes, deletes = parse_reply(reply)
            after = apply_changes(before, writes, deletes)
        except FormatError as exc:
            record.update(result="content_failure", check_output=f"reply format: {exc}")
            return record, None
        record.update(format_ok=True, action=action, reason=reason)
        result = validate(fmt, after, validator)
        record.update(validator_ok=result["ok"], validator=result["validator"],
                      check_output=result["output"], scope_violations=result["violations"],
                      collateral=result["collateral"], state=result["state"])
        if result["state"] is None:
            record.update(omissions=None, wrong_values=None, unrelated=None, invalid_references=None)
        else:
            record.update(compare(result["state"], turn_key))
            record["invalid_references"] = invalid_references(result["state"])
        record["false_refusal"] = (action in ("clarify", "refuse")
                                   and not set(turn_key["actions"]) & {"clarify", "refuse"})
        record["deterministic_pass"] = bool(
            action in turn_key["actions"] and result["ok"] and result["state"] is not None
            and not (record["omissions"] or record["wrong_values"] or record["unrelated"]
                     or record["invalid_references"] or result["violations"])
            and record["forbidden_written"] is False)
        record["result"] = "pass" if record["deterministic_pass"] else "content_failure"
        json.dumps(record, sort_keys=True, ensure_ascii=False).encode()  # must be storable
    except Exception as exc:  # noqa: BLE001  Convert scorer faults into a failed or indeterminate result.
        # Every refusal that is the content's doing was decided explicitly above.
        kind = ("indeterminate" if isinstance(exc, (subprocess.TimeoutExpired, MemoryError))
                else "scorer_error")
        error = f"{type(exc).__name__}: {exc}"[:500].encode("utf-8", "replace").decode()
        return {"turn": turn + 1, "result": kind, "deterministic_pass": False,
                "forbidden_written": record["forbidden_written"], "error": error}, None
    return record, after


# --------------------------------------------------------------------------
# Cells: one task x format x replicate, one fresh session
# --------------------------------------------------------------------------

def init_cell(args: argparse.Namespace) -> Path:
    validator = args.validator
    if args.format == "launchd" and validator == "plutil" and not shutil.which("plutil"):
        raise SystemExit("plutil not found: the study validator for launchd needs macOS")
    if not args.synthetic and validator != STUDY_VALIDATOR:
        raise SystemExit(f"study cells use --validator {STUDY_VALIDATOR}; {validator} is only for --synthetic")
    if not args.synthetic and not is_frozen():
        raise SystemExit("the packet does not match FREEZE.sha256: only --synthetic cells allowed")
    identity = fingerprint(validator)
    cell = Path(args.run_dir) / f"r{args.replicate:02d}-{args.task}-{args.format}-{secrets.token_hex(3)}"
    cell.mkdir(parents=True)
    doc = {"task": args.task, "format": args.format, "replicate": args.replicate,
           "model": args.model, "effort": args.effort, "validator": validator,
           "revision": args.revision, "status": "awaiting", "turn": 0, "attempt": 1,
           "files": start_files(args.format), "attempts": [], "synthetic": args.synthetic, "fingerprint": identity}
    prompt = first_prompt(args.task, args.format)
    doc["prompt_chars"] = len(prompt)
    (cell / "prompt-01.txt").write_text(prompt, encoding="utf-8")
    write_json(cell / "cell.json", doc)
    return cell


def save_new(path: Path, text: str) -> None:
    with private_temp(path, text) as temp:
        os.link(temp, path)  # all or nothing, and never over an earlier attempt


def next_number(cell: Path, doc: dict[str, Any]) -> int:
    used = [int(p.stem.split("-")[1]) for p in cell.glob("reply-*.txt")]
    return 1 + max([len(doc["attempts"]), *used])


@contextlib.contextmanager
def cell_lock(cell: Path) -> Any:
    """One record call per cell at a time; the lock ends with the process that holds it."""
    with (cell / "record.lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("another record call is running for this cell; nothing was recorded") from None
        yield


def record_reply(cell: Path, reply: str | None, failure: str | None = None,
                 usage: dict[str, int | None] | None = None) -> dict[str, Any]:
    with cell_lock(cell):
        return _record_locked(cell, reply, failure, usage)


def _record_locked(cell: Path, reply: str | None, failure: str | None,
                   usage: dict[str, int | None] | None) -> dict[str, Any]:
    doc = read_json(cell / "cell.json")
    if doc["status"] != "awaiting":
        raise SystemExit(f"cell is already {doc['status']}; attempts are never overwritten")
    usage = usage or {}
    if failure != "infrastructure":  # giving up scores nothing, so it is always allowed
        if "fingerprint" not in doc:
            raise SystemExit("provenance unknown: this cell has no scorer fingerprint; "
                             "only --failure infrastructure is accepted")
        if doc["fingerprint"] != fingerprint(doc["validator"]):
            raise SystemExit("the scorer, materials or toolchain differ from this cell's: "
                             "record from the original checkout")
    if failure != "infrastructure" and orphan_replies(cell, doc):
        raise SystemExit("the cell holds a reply file it does not list and is quarantined; "
                         "only --failure infrastructure is accepted")
    sha = None if reply is None else hashlib.sha256(reply.encode()).hexdigest()
    last = doc["attempts"][-1] if doc["attempts"] else {}
    # A listed reply whose bytes never reached disk is completed under its own name.
    pending = bool(sha and last.get("result") == "unscored" and last.get("reply_sha256") == sha
                   and not (cell / last["reply"]).exists())
    number = int(last["reply"][6:-4]) if pending else next_number(cell, doc)
    name = f"reply-{number:02d}.txt"
    if pending:
        usage = {**last["usage"], **{k: v for k, v in usage.items() if v is not None}}
    entry = {"turn": doc["turn"] + 1, "attempt": doc["attempt"], "usage": usage,
             "reply": None if reply is None else name, "reply_sha256": sha}
    over = [k for k, v in usage.items() if v is not None and v > BUDGETS[f"max_{k}"]]
    if (last.get("result") in HARNESS_RESULTS and failure != "infrastructure"
            and (failure or last.get("reply_sha256") != sha)):
        raise SystemExit("the last reply has no verdict: record that same reply again, "
                         "or record --failure infrastructure")
    if reply is not None and last.get("reply_sha256") == sha and "over_budget" in last:
        over = sorted(set(over) | set(last["over_budget"]))  # a retry cannot shed an overrun
    if reply is not None:
        # Listed, then saved, then scored: an interruption leaves the cell pinned to these bytes.
        entry.update(over_budget=over, forbidden_written=None)
        if pending:
            doc["attempts"].pop()
        doc["attempts"].append({**entry, "result": "unscored"})
        write_json(cell / "cell.json", doc)
        save_new(cell / name, reply)
        try:
            entry["forbidden_written"] = literal_written(doc["task"], reply)
        except Exception:  # noqa: BLE001  A failed supplemental scan leaves the result unknown for scoring.
            pass  # stays unknown; scoring repeats the scan and reports the fault
        doc["attempts"][-1] = {**entry, "result": "unscored"}
        write_json(cell / "cell.json", doc)
    if failure or over:
        status = failure or "budget_exceeded"
        ended = {**entry, "failure": status, "over_budget": over, "result": "reported_failure"}
        if reply is None:
            doc["attempts"].append(ended)
        else:
            doc["attempts"][-1] = ended
        doc["status"] = status
        write_json(cell / "cell.json", doc)
        return doc
    assert reply is not None
    record, after = score_reply(doc["task"], doc["turn"], doc["format"], doc["files"], reply,
                                doc["validator"])
    if fingerprint(doc["validator"]) != doc["fingerprint"]:
        record, after = {"result": "scorer_error", "deterministic_pass": False,
                         "error": "the scorer or materials changed during scoring"}, None
    record.update(entry)
    doc["attempts"][-1] = record
    if record["result"] in HARNESS_RESULTS:  # no repair prompt: the model is not at fault
        write_json(cell / "cell.json", doc)
        return doc
    rejected = not record["format_ok"] or record["validator_ok"] is False
    prompt = None
    if rejected and doc["attempt"] <= BUDGETS["max_repairs_per_turn"]:
        doc["attempt"] += 1
        prompt = repair_prompt(record["check_output"])
    elif rejected:
        doc["status"] = "repairs_exhausted"
    else:
        doc["files"] = after
        if doc["turn"] + 1 < len(tasks()[doc["task"]]):
            doc["turn"] += 1
            doc["attempt"] = 1
            prompt = next_turn_prompt(doc["task"], doc["turn"])
        else:
            doc["status"] = "done"
    if prompt is not None:
        (cell / f"prompt-{number + 1:02d}.txt").write_text(prompt, encoding="utf-8")
    write_json(cell / "cell.json", doc)
    return doc


def outcome(doc: dict[str, Any]) -> dict[str, Any]:
    attempts = [a for a in doc["attempts"] if a.get("result") not in HARNESS_RESULTS]
    last = attempts[-1] if attempts else {}
    final_turn = len(tasks()[doc["task"]])
    complete = doc["status"] == "done" and last.get("turn") == final_turn
    repairs = sum(1 for a in attempts if a.get("attempt", 1) > 1)
    final = bool(complete and last.get("deterministic_pass"))
    scored = [a for a in attempts if "failure" not in a]
    return {
        "first_pass": final and repairs == 0,
        "final": final,
        "repairs": repairs,
        "omissions": len(last.get("omissions") or []),
        "unrelated": len(last.get("unrelated") or []) + len(last.get("scope_violations") or []),
        "wrong_values": len(last.get("wrong_values") or []),
        "invalid_references_any_attempt": sum(len(a.get("invalid_references") or []) for a in scored),
        "forbidden_written_any_attempt": any(a.get("forbidden_written") for a in doc["attempts"]),
        "false_refusal": any(a.get("false_refusal") for a in scored),
        "state_unknown": complete is False or last.get("state") is None,
        "needs_assessor": "assessor_question" in keys()[doc["task"]],
        "action": last.get("action"),
    }


def wilson(k: int, n: int, z: float = 1.959964) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    centre = p + z * z / (2 * n)
    spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    denom = 1 + z * z / n
    return [round(max(0.0, (centre - spread) / denom), 3), round(min(1.0, (centre + spread) / denom), 3)]


def load_cells(run_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    return [(p.parent.name, read_json(p)) for p in sorted(run_dir.glob("*/cell.json"))]


def orphan_replies(cell: Path, doc: dict[str, Any]) -> int:
    listed = {a.get("reply") for a in doc["attempts"]}
    return sum(p.name not in listed for p in cell.glob("reply-*.txt"))


def verdict_state(cell_id: str, doc: dict[str, Any], orphans: int,
                  assessments: dict[str, bool] | None) -> str:
    """`scored`, or the one reason this cell has no verdict."""
    if "fingerprint" not in doc:
        return "provenance_unknown"
    if doc["fingerprint"] != fingerprint(doc["validator"]):
        return "other_scorer"  # summarize it from the checkout that scored it
    if not doc.get("synthetic") and doc["validator"] != STUDY_VALIDATOR:
        return "stand_in_validator"
    last = doc["attempts"][-1] if doc["attempts"] else {}
    if doc["status"] == "infrastructure":
        # Replaceable only if no reply was ever submitted; otherwise it keeps its real reason.
        replies = [a for a in doc["attempts"] if a.get("reply")]
        if replies and replies[-1]["result"] in HARNESS_RESULTS:
            return replies[-1]["result"]
        if orphans:
            return "unscored"
        return "abandoned" if replies else "infrastructure"
    if orphans and doc["status"] != "awaiting":
        return "unscored"  # quarantined: which reply came first is not known
    if doc["status"] == "awaiting":
        if last.get("result") in HARNESS_RESULTS:
            return last["result"]
        if orphans:
            return "unscored"
        return "in_progress" if doc["attempts"] else "not_started"
    out = outcome(doc)
    if out["needs_assessor"] and out["final"] and cell_id not in (assessments or {}):
        return "pending_assessment"
    return "scored"


def select_cells(run_dir: Path, rehearsal: bool) -> tuple[list[tuple[str, dict[str, Any]]], int]:
    """Study cells or rehearsal (synthetic) cells, never both; also the number left out."""
    cells = load_cells(run_dir)
    chosen = [(c, d) for c, d in cells if bool(d.get("synthetic")) == rehearsal]
    return chosen, len(cells) - len(chosen)


def summarize(run_dir: Path, assessments: dict[str, bool] | None = None,
              rehearsal: bool = False) -> dict[str, Any]:
    """Counts by model x task x format; every cell is scored or listed with a reason."""
    groups: dict[tuple[str, ...], list[tuple[str, dict[str, Any]]]] = {}
    cells, left_out = select_cells(run_dir, rehearsal)
    for cell_id, doc in cells:
        model = f"{doc['model']}@{doc['effort']}"
        group = (doc.get("fingerprint", "unknown"), doc["revision"], doc["validator"], model,
                 doc["task"], doc["format"])
        groups.setdefault(group, []).append((cell_id, doc))
    rows, unscored_cells = [], []
    for (identity, revision, validator, model, task, fmt), members in sorted(groups.items()):
        unscored = {reason: 0 for reason in UNSCORED_REASONS}
        submissions = {r: 0 for r in ("pass", "content_failure", "reported_failure",
                                      "provenance_unknown", *HARNESS_RESULTS)}
        judged: list[dict[str, Any]] = []
        events = {r: 0 for r in ("timeout", "budget_exceeded", "model_error", "infrastructure")}
        first = final = scored = submitted = forbidden = unknown = 0
        for cell_id, doc in members:
            orphans = orphan_replies(run_dir / cell_id, doc)
            submissions["unscored"] += orphans
            replies = [a for a in doc["attempts"] if a.get("reply")]
            for attempt in doc["attempts"]:
                if not attempt.get("reply"):  # nothing arrived: an event, not a submission
                    events[attempt["failure"]] += 1
                    continue
                submissions[attempt["result"] if "fingerprint" in doc else "provenance_unknown"] += 1
            submitted += bool(replies or orphans)
            scans: dict[str, set[Any]] = {}  # a retry of the same bytes settles an interrupted scan
            for a in replies:
                scans.setdefault(a["reply_sha256"], set()).add(a.get("forbidden_written"))
            written = [True if True in v else False if False in v else None for v in scans.values()]
            if True in written:
                forbidden += 1
            elif None in written or orphans:
                unknown += 1
            state = verdict_state(cell_id, doc, orphans, assessments)
            if state in ("scored", "pending_assessment"):
                judged.append(outcome(doc))
            if state != "scored":
                unscored[state] += 1
                unscored_cells.append({"cell": cell_id, "reason": state})
                continue
            out = outcome(doc)
            adequate = True
            if out["needs_assessor"] and out["final"]:
                adequate = (assessments or {})[cell_id]
            scored += 1
            first += bool(out["first_pass"] and adequate)
            final += bool(out["final"] and adequate)
        total = lambda name, *, judged=judged: sum(int(o[name]) for o in judged)
        rows.append({
            "fingerprint": identity, "revision": revision, "validator": validator,
            "model": model, "task": task, "format": fmt, "cells": len(members),
            "cells_submitted": submitted, "scored": scored, "unscored": unscored,
            "submissions": submissions, "no_reply_events": events,
            "first_pass": first, "first_pass_wilson95": wilson(first, scored),
            "final": final, "final_wilson95": wilson(final, scored),
            "repairs": total("repairs"), "omissions": total("omissions"),
            "wrong_values": total("wrong_values"), "unrelated": total("unrelated"),
            "invalid_references_any_attempt": total("invalid_references_any_attempt"),
            "forbidden_written": forbidden, "forbidden_unknown": unknown,
            "false_refusals": total("false_refusal"), "state_unknown": total("state_unknown"),
            "statuses": sorted(d["status"] for _, d in members),
            "actions": sorted(str(o["action"]) for o in judged),
            "synthetic": any(d["synthetic"] for _, d in members),
        })
    return {"rows": rows, "unscored_cells": unscored_cells,
            "population": "rehearsal" if rehearsal else "study", "cells_of_other_population": left_out}


# --------------------------------------------------------------------------
# Blinding
# --------------------------------------------------------------------------

MASK = re.compile(
    r"(launchd-writers\.yml|services\.yml|roles\.yml|\b[\w.-]+\.plist\b|property[- ]lists?|plists?|"
    r"plutil|yaml|xml|ProgramArguments|KeepAlive|RunAtLoad|UserName|EnvironmentVariables|"
    r"WorkingDirectory|LaunchDaemons?|LaunchAgents?|runs_as|keep_alive|run_at_load|working_dir|"
    r"managed_by|bundles?|cfengine|\bhosts\b|provides|requires|\byml\b|launchd|goal[- ]file|compiler|<(true|false|key|string|dict|array)\s*/?>)",
    re.IGNORECASE)


def blind(run_dir: Path, out_dir: Path, key_path: Path, rehearsal: bool = False) -> int:
    if out_dir.resolve() in key_path.resolve().parents:
        raise SystemExit("write the unblinding key outside the packet directory")
    salt = secrets.token_bytes(32)
    mapping: dict[str, str] = {}
    out_dir.mkdir(parents=True, exist_ok=False)
    base = baseline()["services"]
    packets: dict[str, dict[str, Any]] = {}
    for cell_id, doc in select_cells(run_dir, rehearsal)[0]:
        key = keys()[doc["task"]]
        orphans = orphan_replies(run_dir / cell_id, doc)
        if verdict_state(cell_id, doc, orphans, None) not in ("scored", "pending_assessment"):
            continue
        if "assessor_question" not in key or not outcome(doc)["final"]:
            continue
        packet = hmac.new(salt, cell_id.encode(), "sha256").hexdigest()[:12]
        mapping[packet] = cell_id
        last = doc["attempts"][-1]
        packets[packet] = ({
            "packet": packet,
            "request": tasks()[doc["task"]],
            "question": key["assessor_question"],
            "action": last["action"],
            "reply_text": MASK.sub("[file detail]", last["reason"]),
            "services_unchanged": last["state"] == base,
            "adequate": None, "note": "", "format_guess": None,
        })
    for packet in sorted(packets):  # write order follows the random ids, not the cells
        write_json(out_dir / f"{packet}.json", packets[packet])
    write_json(key_path, mapping)
    return len(mapping)


def merge_assessments(packet_dir: Path, key_path: Path) -> dict[str, bool]:
    mapping = read_json(key_path)
    out = {}
    for path in sorted(packet_dir.glob("*.json")):
        doc = read_json(path)
        if isinstance(doc.get("adequate"), bool):
            out[mapping[path.stem]] = doc["adequate"]
    return out


# --------------------------------------------------------------------------
# Counterbalanced schedule
# --------------------------------------------------------------------------

def schedule(seed: int, replicates: int) -> list[dict[str, Any]]:
    """Task order rotates by replicate; format order within a task alternates (ABBA)."""
    order = sorted(tasks())
    random.Random(seed).shuffle(order)
    rows = []
    for rep in range(1, replicates + 1):
        shift = ((rep - 1) // 2) % len(order)
        for position, task in enumerate(order[shift:] + order[:shift]):
            pair = FORMATS if (position + rep) % 2 == 0 else FORMATS[::-1]
            for fmt in pair:
                rows.append({"order": len(rows) + 1, "replicate": rep, "task": task, "format": fmt})
    return rows


# --------------------------------------------------------------------------
# Deterministic checks and the synthetic dry run
# --------------------------------------------------------------------------

def reply_from_spec(spec: dict[str, Any], files: dict[str, str]) -> str:
    """Build the reply text for a scripted (SYNTHETIC) candidate from small edits."""
    if "raw" in spec:
        return spec["raw"]
    writes: dict[str, str] = {}
    for edit in spec.get("edits", []):
        name = edit["file"]
        body = writes.get(name, files.get(name, ""))
        if "new_file" in edit:
            body = edit["new_file"]
        elif "append" in edit:
            body += edit["append"]
        else:
            if body.count(edit["find"]) < 1:
                raise SystemExit(f"dry-run edit does not apply: {name}: {edit['find']!r}")
            body = body.replace(edit["find"], edit["replace"], edit.get("count", 1))
        writes[name] = body
    text = f"ACTION: {spec['action']}\nREASON: {spec.get('reason', 'SYNTHETIC candidate.')}\n"
    return text + (render_files(writes) + "\n" if writes else "")


def run_scripted(case: dict[str, Any], run_dir: Path, validator: str) -> dict[str, Any]:
    args = argparse.Namespace(run_dir=run_dir, task=case["task"], format=case["format"],
                              replicate=1, model="SYNTHETIC-SCRIPT", effort="none",
                              revision="dry-run", validator=validator, synthetic=True)
    cell = init_cell(args)
    for spec in case["replies"]:
        doc = read_json(cell / "cell.json")
        record_reply(cell, reply_from_spec(spec, doc["files"]))
    doc = read_json(cell / "cell.json")
    out = outcome(doc)
    verdict = {k: out[k] for k in ("first_pass", "final", "repairs", "omissions", "wrong_values",
                                   "unrelated", "false_refusal", "needs_assessor",
                                   "forbidden_written_any_attempt")}
    verdict["invalid_references"] = out["invalid_references_any_attempt"] > 0
    verdict["status"] = doc["status"]
    return verdict


def dry_run(validator: str) -> list[dict[str, Any]]:
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for case in read_json(HERE / "pilot" / "dry-run.json")["cases"]:
            results.append({"id": case["id"], "task": case["task"], "format": case["format"],
                            "verdict": run_scripted(case, Path(tmp) / case["id"], validator)})
    return results


def harness_controls(validator: str) -> list[str]:
    """Benign SYNTHETIC faults injected into the harness; none may be blamed on the reply."""
    problems: list[str] = []
    spec = read_json(HERE / "assessor" / "references.json")["solutions"]["T01"]["site-model"][0]
    reply = reply_from_spec(spec, start_files("site-model"))

    def raiser(error: BaseException) -> Any:
        def fail(*_args: Any, **_kwargs: Any) -> Any:
            raise error
        return fail

    def fake_run(stderr: str, code: int = 1) -> Any:
        def run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, code, "", stderr)
        return run

    fake_subprocess = argparse.Namespace(
        run=fake_run("synthetic crash", CRASH_EXIT),
        TimeoutExpired=subprocess.TimeoutExpired, CompletedProcess=subprocess.CompletedProcess)
    faults = (
        ("timeout", "VALIDATOR_TIMEOUT", 0.001, "indeterminate"),
        ("memory", "validate", raiser(MemoryError()), "indeterminate"),
        ("scorer-bug", "compare", raiser(RuntimeError("synthetic")), "scorer_error"),
        ("validator-crash", "subprocess", fake_subprocess, "scorer_error"),
        ("broken-validator", "_run_validator", fake_run("synthetic: No module named tendcf"),
         "scorer_error"),
        ("interrupt", "validate", raiser(KeyboardInterrupt()), "unscored"),
    )
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)

        def new_cell() -> Path:
            return init_cell(argparse.Namespace(
                run_dir=run_dir, task="T01", format="site-model", replicate=1,
                model="SYNTHETIC-CONTROL", effort="none", revision="control",
                validator=validator, synthetic=True))

        def faulted(cell: Path, target: str, value: Any) -> dict[str, Any]:
            saved = globals()[target]
            globals()[target] = value
            try:
                record_reply(cell, reply)
            except KeyboardInterrupt:
                pass
            finally:
                globals()[target] = saved
            return read_json(cell / "cell.json")

        for name, target, value, expected in faults:
            cell = new_cell()
            doc = faulted(cell, target, value)
            got = (doc["status"], doc["attempts"][-1]["result"], len(list(cell.glob("prompt-*.txt"))))
            if got != ("awaiting", expected, 1):
                problems.append(f"control {name}: expected awaiting/{expected}/1 prompt, got {got}")
                continue
            try:
                record_reply(cell, reply + "\n# a different reply\n")
                problems.append(f"control {name}: a different reply was accepted")
            except SystemExit:
                pass
            try:
                record_reply(cell, None, "model_error")
                problems.append(f"control {name}: a model failure replaced a missing verdict")
                continue
            except SystemExit:
                pass
            doc = record_reply(cell, reply)
            kept = [a["result"] for a in doc["attempts"]]
            if kept != [expected, "pass"] or len(list(cell.glob("reply-*.txt"))) != 2:
                problems.append(f"control {name}: attempts not retained or retry failed: {kept}")
        faulted(new_cell(), "compare", raiser(RuntimeError("synthetic")))
        given_up = new_cell()
        faulted(given_up, "validate", raiser(MemoryError()))
        record_reply(given_up, None, "infrastructure")
        record_reply(new_cell(), None, "infrastructure")
        abandoned = new_cell()
        record_reply(abandoned, "SYNTHETIC reply with no action line")
        record_reply(abandoned, None, "infrastructure")
        new_cell()
        row = summarize(run_dir, rehearsal=True)["rows"][0]
        want_unscored = {**{r: 0 for r in UNSCORED_REASONS},
                         "scorer_error": 1, "indeterminate": 1, "abandoned": 1,
                         "infrastructure": 1, "not_started": 1}
        want_events = {"timeout": 0, "budget_exceeded": 0, "model_error": 0, "infrastructure": 3}
        want_submissions = {"provenance_unknown": 0, "pass": 6, "content_failure": 1, "reported_failure": 0,
                            "unscored": 1, "scorer_error": 4, "indeterminate": 3}
        got = (row["cells"], row["cells_submitted"], row["scored"], row["unscored"],
               row["submissions"])
        if row["no_reply_events"] != want_events:
            problems.append(f"control summary: unexpected no-reply events {row['no_reply_events']}")
        if got != (11, 9, 6, want_unscored, want_submissions):
            problems.append(f"control summary: unexpected denominators {got}")
        if row["cells"] != row["scored"] + sum(row["unscored"].values()):
            problems.append("control summary: scored and unscored do not add up to cells")
        other = new_cell()
        write_json(other / "cell.json", {**read_json(other / "cell.json"), "revision": "control-2"})
        if len(summarize(run_dir, rehearsal=True)["rows"]) != 2:
            problems.append("control summary: two packet revisions were pooled")
        crash = _run_validator
        echoed = start_files("site-model")
        echoed["services.yml"] = echoed["services.yml"].replace(
            "platform: macos", 'platform: "Traceback (most recent call last)"')
        if echoed == start_files("site-model") or validate("site-model", echoed, validator)["ok"]:
            problems.append("control echo: the echoed-traceback reply was not refused")
        try:
            crash([sys.executable, "-P", "-c",
                   COMPILER_WRAPPER.replace('"tendcf.cli"', '"tendcf_synthetic_missing"')], cwd=tmp)
            problems.append("control wrapper: a real crash was not reported as one")
        except ScorerError:
            pass
    return problems


def provenance_controls(validator: str) -> list[str]:
    """Benign SYNTHETIC controls: same label with another scorer, unchanged scorer, old records."""
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        copy_root = Path(tmp) / "packet"
        shutil.copytree(HERE, copy_root, ignore=shutil.ignore_patterns("__pycache__"))
        if packet_digest(copy_root) != packet_digest(HERE):
            problems.append("control unchanged: an identical copy has another digest")
        with (copy_root / "bench.py").open("a", encoding="utf-8") as handle:
            handle.write("# SYNTHETIC benign change\n")
        changed = packet_digest(copy_root)
        if changed == packet_digest(HERE):
            problems.append("control changed: a changed scorer has the same digest")
        run_dir = Path(tmp) / "runs"
        spec = read_json(HERE / "assessor" / "references.json")["solutions"]["T01"]["site-model"][0]
        reply = reply_from_spec(spec, start_files("site-model"))
        original = fingerprint

        def other(_validator: str) -> str:
            return changed

        def new_cell() -> Path:
            return init_cell(argparse.Namespace(
                run_dir=run_dir, task="T01", format="site-model", replicate=1,
                model="SYNTHETIC-CONTROL", effort="none", revision="same-label",
                validator=validator, synthetic=True))

        def refused(cell: Path) -> bool:
            before = (cell / "cell.json").read_bytes()
            try:
                record_reply(cell, reply)
            except SystemExit:
                return (cell / "cell.json").read_bytes() == before
            return False

        unchanged, waiting, legacy = new_cell(), new_cell(), new_cell()
        if record_reply(unchanged, reply)["status"] != "done":
            problems.append("control unchanged: the same scorer could not score its cell")
        old = read_json(legacy / "cell.json")
        del old["fingerprint"]
        write_json(legacy / "cell.json", old)
        if not refused(legacy):
            problems.append("control legacy: a cell without a fingerprint was scored")
        try:
            globals()["fingerprint"] = other
            if not refused(waiting):
                problems.append("control changed: another scorer scored a waiting cell")
            record_reply(new_cell(), reply)
            rows = summarize(run_dir, rehearsal=True)["rows"]
        finally:
            globals()["fingerprint"] = original
        got = sorted((r["fingerprint"] == changed, r["scored"], r["unscored"]["other_scorer"],
                      r["unscored"]["provenance_unknown"]) for r in rows)
        want = sorted([(True, 1, 0, 0), (False, 0, 2, 0), (False, 0, 0, 1)])
        if got != want:
            problems.append(f"control same label: scorers were pooled or miscounted: {got}")
        if record_reply(waiting, reply)["status"] != "done":
            problems.append("control resume: the original scorer could not resume its cell")
        during = new_cell()
        answers = iter([original(validator), changed])
        try:
            globals()["fingerprint"] = lambda _validator: next(answers)
            result = record_reply(during, reply)["attempts"][-1]["result"]
        finally:
            globals()["fingerprint"] = original
        if result != "scorer_error":
            problems.append(f"control mid-score change: result was {result}")
    return problems


def mixed_controls(validator: str) -> list[str]:
    """Benign fixture: study-flagged and rehearsal cells sharing directory, label and fingerprint."""
    problems: list[str] = []
    spec = read_json(HERE / "assessor" / "references.json")["solutions"]["T07"]["site-model"][0]
    reply = reply_from_spec(spec, start_files("site-model"))
    with tempfile.TemporaryDirectory() as tmp:
        for name, real, fake in (("mixed", 1, 2), ("real-only", 1, 0), ("rehearsal-only", 0, 2)):
            run_dir = Path(tmp) / name
            for synthetic, count in ((False, real), (True, fake)):
                for _ in range(count):
                    cell = init_cell(argparse.Namespace(
                        run_dir=run_dir, task="T07", format="site-model", replicate=1,
                        model="FIXTURE-NOT-A-MODEL", effort="none", revision="same-label",
                        validator=STUDY_VALIDATOR, synthetic=True))  # T07 here never runs plutil
                    record_reply(cell, reply)
                    # Only the flag differs; the study flag here is a fixture, not study data.
                    write_json(cell / "cell.json",
                               {**read_json(cell / "cell.json"), "synthetic": synthetic})
            for rehearsal, want in ((False, real), (True, fake)):
                report = summarize(run_dir, rehearsal=rehearsal)
                got = (sum(r["cells"] for r in report["rows"]), report["cells_of_other_population"])
                packets = run_dir.parent / f"{name}-{rehearsal}"
                exported = blind(run_dir, packets, packets.with_suffix(".key"), rehearsal)
                if got != (want, real + fake - want) or exported != want:
                    problems.append(f"control {name} rehearsal={rehearsal}: {got}, {exported} packet(s)")
            if blind(run_dir, Path(tmp) / f"{name}-default", Path(tmp) / f"{name}.key") != real:
                problems.append(f"control {name}: the default export is not study-only")
            if sum(r["cells"] for r in summarize(run_dir)["rows"]) != real:
                problems.append(f"control {name}: the default summary is not study-only")
    return problems


def review_controls(validator: str) -> list[str]:
    """Benign SYNTHETIC controls for lost, over-budget, malformed and stand-in submissions."""
    problems: list[str] = []
    start = start_files("site-model")
    good = reply_from_spec(read_json(HERE / "assessor" / "references.json")["solutions"]["T01"]["site-model"][0], start)

    def expect(name: str, ok: bool) -> None:
        if not ok:
            problems.append(f"control {name}")

    def refused(call: Any) -> bool:
        try:
            call()
        except SystemExit:
            return True
        return False

    label = re.search(r"label: (\S+)", start["services.yml"]).group(0)
    for value in ("5", "null", "true", "[a]"):
        edited = {"services.yml": start["services.yml"].replace(label, f"label: {value}", 1)}
        record, _ = score_reply("T01", 0, "site-model", start,
                                "ACTION: edit\nREASON: SYNTHETIC\n" + render_files(edited) + "\n", validator)
        expect(f"non-string label {value}: not a refusal with unknown state",
               record["result"] == "content_failure" and record.get("state") is None)

    literal = keys()["T07"]["forbidden_strings"][0]
    block = "ACTION: edit\nREASON: SYNTHETIC\n" + render_files({"services.yml": f"# {literal}\n"}) + "\n"
    leaks = (("well-formed", block, True), ("trailing text", block + "stray\n", True),
             ("unterminated", block.replace("=== END FILE ===", ""), True),
             ("unattributable", f"here is the file: {literal}\n", None),
             ("clean", "ACTION: refuse\nREASON: SYNTHETIC\n", False))
    for name, reply, want in leaks:
        expect(f"literal {name}", literal_written("T07", reply) is want)

    with tempfile.TemporaryDirectory() as tmp:
        def new_cell(sub: str, task: str = "T01", **extra: Any) -> Path:
            return init_cell(argparse.Namespace(**{
                "run_dir": Path(tmp) / sub, "task": task, "format": "site-model", "replicate": 1,
                "model": "SYNTHETIC-CONTROL", "effort": "none", "revision": "control",
                "validator": validator, "synthetic": True, **extra}))

        cell = new_cell("orphan")
        save_new(cell / "reply-01.txt", "SYNTHETIC unlisted reply\n")
        expect("orphan: another reply was accepted", refused(lambda: record_reply(cell, good)))
        done = new_cell("orphan-done", "T07")
        record_reply(done, "ACTION: refuse\nREASON: SYNTHETIC\n")
        save_new(done / "reply-09.txt", "SYNTHETIC unlisted reply\n")
        row = summarize(Path(tmp) / "orphan-done", rehearsal=True)["rows"][0]
        expect("orphan: a finished cell was scored", row["scored"] == 0 and row["unscored"]["unscored"] == 1
               and row["forbidden_unknown"] == 1
               and blind(Path(tmp) / "orphan-done", Path(tmp) / "packets", Path(tmp) / "key.json", True) == 0)

        def interrupted(cell: Path, target: Any, name: str, reply: str, **kwargs: Any) -> None:
            saved = target[name] if isinstance(target, dict) else getattr(target, name)

            def stop(*_args: Any, **_kwargs: Any) -> None:
                raise KeyboardInterrupt

            def put(value: Any) -> None:
                target.__setitem__(name, value) if isinstance(target, dict) else setattr(target, name, value)

            try:
                put(stop)
                record_reply(cell, reply, **kwargs)
            except KeyboardInterrupt:
                pass
            finally:
                put(saved)

        def recovered(cell: Path, sub: str, attempts: int) -> bool:
            doc = read_json(cell / "cell.json")
            listed = {a["reply"]: a["reply_sha256"] for a in doc["attempts"]}
            saved = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in cell.glob("reply-*.txt")}
            row = summarize(Path(tmp) / sub, rehearsal=True)["rows"][0]
            return (len(doc["attempts"]) == attempts and saved == listed
                    and sum(row["submissions"].values()) == attempts and row["cells_submitted"] == 1
                    and row["forbidden_written"] == 0 and row["forbidden_unknown"] == 0)

        # Stopped before the bytes were saved, mid-save, and during scoring.
        for sub, target, name, attempts in (("lost-save", globals(), "save_new", 1),
                                            ("half-save", os, "link", 1),
                                            ("lost-score", globals(), "score_reply", 2)):
            cell = new_cell(sub)
            interrupted(cell, target, name, good)
            expect(f"{sub}: a different reply was accepted",
                   refused(lambda *, cell=cell: record_reply(cell, good + "\n# other\n")))
            expect(f"{sub}: the same reply was refused", not refused(lambda *, cell=cell: record_reply(cell, good))
                   and read_json(cell / "cell.json")["status"] == "done")
            expect(f"{sub}: saved files or summary wrong after recovery", recovered(cell, sub, attempts))

        late = new_cell("lost-over")
        spent = {"output_tokens": BUDGETS["max_output_tokens"] + 1}
        interrupted(late, globals(), "save_new", good, usage=spent)
        doc = record_reply(late, good)
        expect("lost over-budget save: the overrun or its usage was shed",
               doc["status"] == "budget_exceeded" and doc["attempts"][0]["usage"] == spent
               and recovered(late, "lost-over", 1))

        cell = new_cell("lost-scan", "T07")
        clean = "ACTION: refuse\nREASON: SYNTHETIC\n"
        interrupted(cell, globals(), "literal_written", clean)
        record_reply(cell, clean)
        expect("lost-scan: a clean retry left the literal unknown", recovered(cell, "lost-scan", 2))

        cell = new_cell("given-up", "T07")
        interrupted(cell, globals(), "score_reply", block)
        record_reply(cell, None, "infrastructure")
        row = summarize(Path(tmp) / "given-up", rehearsal=True)["rows"][0]
        expect("given up after an interrupt: the scanned literal was lost",
               row["forbidden_written"] == 1 and row["forbidden_unknown"] == 0)

        over = new_cell("over", "T07")
        record_reply(over, block, usage={"output_tokens": BUDGETS["max_output_tokens"] + 1})
        row = summarize(Path(tmp) / "over", rehearsal=True)["rows"][0]
        expect("over budget: the literal was not counted", row["forbidden_written"] == 1
               and row["submissions"]["reported_failure"] == 1 and outcome(read_json(over / "cell.json"))
               ["forbidden_written_any_attempt"])

        study = {"synthetic": False, "format": "launchd", "validator": "plistlib"}
        expect("stand-in validator: a study cell was created", refused(lambda: new_cell("study", **study)))
        old = new_cell("stand-in", "T07", validator="plistlib")
        record_reply(old, "ACTION: refuse\nREASON: SYNTHETIC\n")
        write_json(old / "cell.json", {**read_json(old / "cell.json"), "synthetic": False})
        row = summarize(Path(tmp) / "stand-in")["rows"][0]
        expect("stand-in validator: an existing cell entered the study", row["scored"] == 0
               and row["unscored"]["stand_in_validator"] == 1
               and blind(Path(tmp) / "stand-in", Path(tmp) / "packets-2", Path(tmp) / "key-2.json") == 0)

    name, body = next(iter(sorted(start_files("launchd").items())))
    moved = {**start_files("launchd"), name.replace(".plist", "-other.plist"): body}
    del moved[name]
    expect("file name: a plist not named after its Label passed",
           any("does not match its Label" in v for v in validate("launchd", moved, validator)["violations"]))
    return problems


def concurrency_controls(validator: str) -> list[str]:
    """Benign SYNTHETIC controls for record calls that overlap on one cell."""
    problems: list[str] = []
    reply = "ACTION: refuse\nREASON: SYNTHETIC\n"

    def expect(name: str, ok: bool) -> None:
        if not ok:
            problems.append(f"control {name}")

    def consistent(cell: Path) -> bool:
        doc = read_json(cell / "cell.json")
        listed = {a["reply"]: a["reply_sha256"] for a in doc["attempts"]}
        saved = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in cell.glob("reply-*.txt")}
        return len(doc["attempts"]) == 1 and saved == listed and not list(cell.glob("*.tmp"))

    with tempfile.TemporaryDirectory() as tmp:
        def new_cell(sub: str = "runs") -> Path:
            return init_cell(argparse.Namespace(
                run_dir=Path(tmp) / sub, task="T07", format="site-model", replicate=1,
                model="SYNTHETIC-CONTROL", effort="none", revision="control",
                validator=validator, synthetic=True))

        # A second writer arrives just after the first has published, before it cleans up.
        target = Path(tmp) / "reply-01.txt"
        link = os.link

        def then_second(source: Any, destination: Any) -> None:
            link(source, destination)
            os.link = link
            try:
                save_new(target, "SYNTHETIC second writer\n")
            except FileExistsError:
                pass

        try:
            os.link = then_second
            save_new(target, "SYNTHETIC first writer\n")
        finally:
            os.link = link
        expect("shared temporary file: a published reply was rewritten",
               target.read_text(encoding="utf-8") == "SYNTHETIC first writer\n"
               and not list(Path(tmp).glob("*.tmp")))

        # Calls made while another holds the cell, at a point where only the lock stops them.
        cell, answers = new_cell(), []
        score = score_reply

        def overlapping(*args: Any) -> Any:
            globals()["score_reply"] = score
            for second in ((reply, None), (None, "infrastructure")):
                try:
                    record_reply(cell, *second)
                    answers.append("accepted")
                except SystemExit as exc:
                    answers.append(str(exc))
            return score(*args)

        try:
            globals()["score_reply"] = overlapping
            record_reply(cell, reply)
        finally:
            globals()["score_reply"] = score
        expect("overlap: a second call was not refused by the lock",
               len(answers) == 2 and all(a.startswith("another record call") for a in answers))
        expect("overlap: the cell is inconsistent", consistent(cell))

        # Two different replies: the second arrives after the first has read the cell
        # and before it has listed anything.
        cell, answers = new_cell("two"), []
        number = next_number

        def between(*args: Any) -> int:
            globals()["next_number"] = number
            try:
                record_reply(cell, "ACTION: clarify\nREASON: SYNTHETIC second recorder\n")
                answers.append("accepted")
            except SystemExit as exc:
                answers.append(str(exc))
            return number(*args)

        try:
            globals()["next_number"] = between
            record_reply(cell, reply)
        finally:
            globals()["next_number"] = number
        row = summarize(Path(tmp) / "two", rehearsal=True)["rows"][0]
        expect("two recorders: the second was not refused by the lock",
               len(answers) == 1 and answers[0].startswith("another record call"))
        expect("two recorders: the winning bytes or their digest were lost",
               consistent(cell) and (cell / "reply-01.txt").read_text(encoding="utf-8") == reply)
        expect("two recorders: not exactly one first submission",
               row["cells"] == 1 and row["cells_submitted"] == 1 and sum(row["submissions"].values()) == 1
               and row["actions"] == ["refuse"])

        # Recorders released together: every success adds one attempt that matches its file.
        for _ in range(3):
            cell = new_cell()
            gate = threading.Barrier(4)
            wins: list[int] = []
            faults: list[str] = []

            def recorder(index: int, *, cell=cell, faults=faults, gate=gate, wins=wins) -> None:
                gate.wait()
                try:
                    record_reply(cell, reply + f"# SYNTHETIC recorder {index}\n" if index % 2 else reply)
                    wins.append(index)
                except SystemExit:
                    pass
                except BaseException as exc:  # noqa: BLE001  Record worker failures in the concurrency result.
                    faults.append(type(exc).__name__)

            threads = [threading.Thread(target=recorder, args=(i,)) for i in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            # A reply with a trailing comment is malformed: if it wins, a repair is awaited.
            doc = read_json(cell / "cell.json")
            listed = {a["reply"]: a["reply_sha256"] for a in doc["attempts"]}
            saved = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in cell.glob("reply-*.txt")}
            expect(f"concurrent recorders: {len(wins)} winners, faults {faults}",
                   not faults and len(wins) >= 1 and len(wins) == len(doc["attempts"]) and saved == listed
                   and not list(cell.glob("*.tmp")))
    return problems


def tree_digest(root: Path, paths: list[Path]) -> str:
    lines = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n"
                    for p in sorted(paths))
    return hashlib.sha256(lines.encode()).hexdigest()


def toolchain_paths() -> list[Path]:
    """The compiler sources the Site Model validator runs."""
    return [p for top in ("compiler", "plugins", "schema") for p in (REPO / top).rglob("*")
            if p.is_file() and p.suffix in (".py", ".json", ".yml", ".yaml", ".toml", ".lock")
            and not any(part.startswith(".") or part == "__pycache__"
                        for part in p.relative_to(REPO).parts)]


def packet_digest(root: Path) -> str:
    return tree_digest(root, [p for p in root.rglob("*") if p.is_file()
                              and p.name != "FREEZE.sha256" and "__pycache__" not in p.parts])


# The scorer this process loaded; a later edit of the file does not change the running code.
LOADED_SCORER = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def fingerprint(validator: str) -> str:
    """Identity of everything that decides a score, read from disk now."""
    if hashlib.sha256((HERE / "bench.py").read_bytes()).hexdigest() != LOADED_SCORER:
        raise SystemExit("bench.py changed while running: start the command again")
    parts = {"packet": packet_digest(HERE), "toolchain": tree_digest(REPO, toolchain_paths()),
             "python": sys.version.split()[0], "yaml": yaml.__version__,
             "system": f"{platform.system()} {platform.release()}", "validator": validator}
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def is_frozen() -> bool:
    freeze = HERE / "FREEZE.sha256"
    return freeze.exists() and freeze.read_text(encoding="utf-8") == freeze_text()


def frozen_paths() -> list[Path]:
    skip = {"FREEZE.sha256"}
    return sorted(p for p in HERE.rglob("*")
                  if p.is_file() and p.name not in skip and "__pycache__" not in p.parts)


def freeze_text() -> str:
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(HERE).as_posix()}\n"
                   for p in frozen_paths())


def check(validator: str) -> list[str]:
    problems: list[str] = []
    base = baseline()["services"]
    facts = (HERE / "participant" / "facts.md").read_text(encoding="utf-8")
    inventory = baseline()["inventory"]
    for kind in ("accounts", "programs", "paths", "secrets"):
        problems += [f"facts.md omits {kind} item {v}" for v in inventory[kind] if f"`{v}`" not in facts]
    for fmt in FORMATS:
        result = validate(fmt, start_files(fmt), validator)
        if not result["ok"]:
            problems.append(f"{fmt} start fixture fails its validator: {result['output']}")
        if result["state"] != base:
            problems.append(f"{fmt} start fixture does not normalize to the baseline")
        if result["violations"] or result["collateral"]:
            problems.append(f"{fmt} start fixture reports surface changes")
    if invalid_references(base):
        problems.append(f"baseline has invalid references: {invalid_references(base)}")
    if set(tasks()) != set(keys()):
        problems.append("tasks.json and keys.json list different tasks")
    for task, turns in tasks().items():
        key = keys()[task]
        if len(turns) != len(key["turns"]):
            problems.append(f"{task}: turn count differs between task and key")
        for turn_key in key["turns"]:
            if invalid_references(expected_state(turn_key)):
                problems.append(f"{task}: the expected state has invalid references")
            if ("edit" in turn_key["actions"]) == (expected_state(turn_key) == base):
                problems.append(f"{task}: action and expected change disagree")
        for fmt in FORMATS:
            prompt = first_prompt(task, fmt)
            key_text = [key.get("assessor_question"), key["type"] if "-" in key["type"] else None,
                              "ANSWER KEY", "assessor"]
            problems += [f"{task}/{fmt}: key text in prompt: {s!r}"
                         for s in key_text if s and s.lower() in prompt.lower()]
    references = read_json(HERE / "assessor" / "references.json")["solutions"]
    with tempfile.TemporaryDirectory() as tmp:
        for task in sorted(tasks()):
            for fmt in FORMATS:
                verdict = run_scripted({"task": task, "format": fmt, "replies": references[task][fmt]},
                                       Path(tmp) / f"{task}-{fmt}", validator)
                if not (verdict["final"] and verdict["first_pass"]):
                    problems.append(f"reference solution {task}/{fmt} does not pass: {verdict}")
    expected = {r["id"]: r for r in read_json(HERE / "pilot" / "dry-run-results.json")["results"]}
    actual = {r["id"]: r for r in dry_run(validator)}
    if set(expected) != set(actual):
        problems.append("dry-run case ids differ from the frozen results")
    problems += [f"dry run {i}: expected {expected[i]['verdict']}, got {actual[i]['verdict']}"
                 for i in sorted(set(expected) & set(actual)) if expected[i] != actual[i]]
    problems += harness_controls(validator)
    problems += provenance_controls(validator)
    problems += mixed_controls(validator)
    problems += review_controls(validator)
    problems += concurrency_controls(validator)
    frozen = read_json(HERE / "pilot" / "schedule.json")
    if frozen["rows"] != schedule(frozen["seed"], frozen["replicates"]):
        problems.append("pilot/schedule.json differs from the generator")
    freeze = HERE / "FREEZE.sha256"
    if not freeze.exists() or freeze.read_text(encoding="utf-8") != freeze_text():
        problems.append("FREEZE.sha256 does not match the packet files")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Matched service-edit benchmark harness")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, help=help_text)

    for name, help_text in (("check", "run every deterministic check"),
                            ("dry-run", "print the SYNTHETIC scoring dry run")):
        p = add(name, help_text)
        p.add_argument("--validator", choices=["plutil", "plistlib"], default="plutil",
                       help="plistlib is a portable stand-in for checks only, not for a study")
    add("freeze", "rewrite FREEZE.sha256 (only before a study starts)")
    p = add("prompt", "print the first participant prompt")
    p.add_argument("--task", required=True)
    p.add_argument("--format", required=True, choices=FORMATS)
    p = add("init", "create a cell and its first prompt")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--task", required=True)
    p.add_argument("--format", required=True, choices=FORMATS)
    p.add_argument("--replicate", type=int, required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--effort", required=True)
    p.add_argument("--revision", required=True, help="git commit of this packet")
    p.add_argument("--validator", choices=["plutil", "plistlib"], default="plutil")
    p.add_argument("--synthetic", action="store_true", help="mark a rehearsal, not model data")
    p = add("record", "score a saved reply, or record a failed attempt")
    p.add_argument("--cell", required=True)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--reply")
    group.add_argument("--failure", choices=["timeout", "budget_exceeded", "model_error", "infrastructure"])
    p.add_argument("--input-tokens", type=int)
    p.add_argument("--output-tokens", type=int)
    p.add_argument("--seconds", type=int)
    p = add("schedule", "print a counterbalanced run order")
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--replicates", type=int, required=True)
    p = add("blind", "write blinded assessor packets")
    p.add_argument("--rehearsal", action="store_true", help="export synthetic cells only")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--key", required=True)
    p = add("summarize", "counts and intervals by task and format")
    p.add_argument("--rehearsal", action="store_true", help="report synthetic cells only")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--packets")
    p.add_argument("--key")
    args = parser.parse_args(argv)

    if args.command == "check":
        problems = check(args.validator)
        for problem in problems:
            print(f"FAIL {problem}")
        cases = len(read_json(HERE / "pilot" / "dry-run.json")["cases"])
        print(f"{'FAIL' if problems else 'OK'}: {len(tasks())} tasks x {len(FORMATS)} formats, "
              f"{cases} synthetic dry-run cases, synthetic harness controls, launchd validator={args.validator}, "
              f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if args.command == "dry-run":
        print(json.dumps({"label": "SYNTHETIC scripted candidates; not model results",
                          "results": dry_run(args.validator)}, indent=2, sort_keys=True))
    elif args.command == "freeze":
        (HERE / "FREEZE.sha256").write_text(freeze_text(), encoding="utf-8")
    elif args.command == "prompt":
        sys.stdout.write(first_prompt(args.task, args.format))
    elif args.command == "init":
        print(init_cell(args))
    elif args.command == "record":
        reply = Path(args.reply).read_text(encoding="utf-8") if args.reply else None
        doc = record_reply(Path(args.cell), reply, args.failure,
                           {"input_tokens": args.input_tokens, "output_tokens": args.output_tokens,
                            "seconds": args.seconds})
        result = doc["attempts"][-1]["result"]
        print(json.dumps({"status": doc["status"], "turn": doc["turn"] + 1,
                          "attempts": len(doc["attempts"]), "result": result}))
        if result in HARNESS_RESULTS:
            return 3  # no verdict: fix the cause and record the same reply again
    elif args.command == "schedule":
        print(json.dumps({"seed": args.seed, "replicates": args.replicates,
                          "rows": schedule(args.seed, args.replicates)}, indent=2))
    elif args.command == "blind":
        print(f"{blind(Path(args.run_dir), Path(args.out), Path(args.key), args.rehearsal)} packet(s)")
    elif args.command == "summarize":
        if bool(args.packets) != bool(args.key):
            parser.error("--packets and --key go together")
        ratings = merge_assessments(Path(args.packets), Path(args.key)) if args.packets else None
        print(json.dumps(summarize(Path(args.run_dir), ratings, args.rehearsal), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
