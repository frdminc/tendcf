#!/usr/bin/env python3
"""Independent observer: report what is on disk, trusting no agent report.

It runs as its own process and imports nothing from tendcf or from the actor
that makes the changes. It only reads. The replay store is parsed as raw JSON
and re-hashed against the anchor here, so its report does not depend on
tools/approval_enforce.py's loader.

    observe.py --resource PATH [--resource PATH ...] --counter PATH
               [--store-dir DIR --anchor FILE]

Prints one JSON object.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import stat
import sys
from pathlib import Path
from typing import Any


def observe_file(path: Path) -> dict[str, Any]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {"exists": False}
    result: dict[str, Any] = {
        "exists": True,
        "regular": stat.S_ISREG(info.st_mode),
        "mode": oct(stat.S_IMODE(info.st_mode)),
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "inode": info.st_ino,
    }
    if stat.S_ISREG(info.st_mode):
        try:
            data = path.read_bytes()
        except PermissionError:
            result["sha256"] = None
            result["unreadable"] = True
            return result
        result["sha256"] = hashlib.sha256(data).hexdigest()
        if path.suffix == ".plist":
            try:
                result["plist"] = plistlib.loads(data)
            except Exception as exc:  # noqa: BLE001  The observer records the parser’s error type in the snapshot.
                result["plist_error"] = type(exc).__name__
    return result


def observe_counter(path: Path) -> dict[str, Any]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return {"count": 0, "entries": []}
    return {"count": len(lines), "entries": [json.loads(line) for line in lines]}


def observe_store(store_dir: Path, anchor: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    try:
        pinned = json.loads(anchor.read_bytes())
    except (OSError, ValueError) as exc:
        return {"anchor_error": type(exc).__name__}
    generation = pinned.get("store_generation")
    result["anchor_generation"] = generation
    versions = sorted(p.name for p in store_dir.glob("replay-store.v*.json"))
    result["version_files"] = versions
    target = store_dir / f"replay-store.v{generation}.json"
    try:
        raw = target.read_bytes()
    except OSError as exc:
        result["store_error"] = type(exc).__name__
        return result
    result["anchor_digest_matches"] = (
        hashlib.sha256(raw).hexdigest() == pinned.get("store_sha256")
    )
    doc = json.loads(raw)
    pending = doc.get("pending_actuation")
    result.update(
        {
            "applied_baseline_sha256": doc.get("applied_baseline_sha256"),
            "pending_actuation": None
            if pending is None
            else {
                "actuation_id": pending.get("actuation_id"),
                "proposed_sha256": pending.get("proposed_sha256"),
            },
            "approval_seq": doc.get("approval_seq"),
            "outstanding_nonces": len(doc.get("outstanding_nonces", {})),
            "persisted_rejects": sorted(doc.get("persisted_rejects", {})),
            "voided": doc.get("voided"),
        }
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="report on-disk state as JSON")
    parser.add_argument("--resource", action="append", default=[], type=Path)
    parser.add_argument("--counter", required=True, type=Path)
    parser.add_argument("--calls", type=Path, help="log of every supervisor call")
    parser.add_argument("--loaded-dir", type=Path, help="stub's loaded-service markers")
    parser.add_argument("--store-dir", type=Path)
    parser.add_argument("--anchor", type=Path)
    args = parser.parse_args()
    report: dict[str, Any] = {
        "resources": {p.name: observe_file(p) for p in args.resource},
        "reload_counter": observe_counter(args.counter),
    }
    if args.calls:
        report["supervisor_calls"] = observe_counter(args.calls)
    if args.loaded_dir:
        report["loaded_markers"] = sorted(p.name for p in args.loaded_dir.iterdir())
    if args.store_dir and args.anchor:
        report["store"] = observe_store(args.store_dir, args.anchor)
    json.dump(report, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
