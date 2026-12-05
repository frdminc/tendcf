"""`tendcf darwin-target` (read-only nix-darwin target and plan preview).

`plan` reads three things from disk, a target document, the committed flake
source directory and an already-evaluated native evaluation record, and prints
a preview. It has no flag that evaluates Nix, fetches inputs, updates a lock,
selects a host for the caller or activates anything, and it starts no process.

Exit status: 0 preview with no diagnostics, 1 refused (diagnostics listed),
2 an input could not be read or parsed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .darwin_target import (
    SYSTEMS,
    DarwinTargetError,
    Selection,
    build_plan,
    parse_launchd_writers,
    read_file_bytes,
    render_summary,
)
from .darwin_drift import observe_drift, render_drift_summary, report_json
from .plugins import in_tree_tendcf_for_file
from .sitemodel import Schemas, SiteModelError, load_document


def _tendcf_root(explicit: str | None) -> Path | None:
    if explicit:
        return Path(explicit).expanduser().resolve(strict=False)
    env = os.environ.get("TENDCF_DIR")
    if env:
        return Path(env).expanduser().resolve(strict=False)
    return in_tree_tendcf_for_file(Path(__file__))


def _load_launchd_writers(path: str, tendcf: str | None) -> list[tuple[str, str, str]]:
    root = _tendcf_root(tendcf)
    if root is None or not (root / "schema").is_dir():
        raise DarwinTargetError("--launchd-writers needs a tendcf checkout holding schema/ (--tendcf)")
    try:
        document = load_document(Path(path), tendcf_root=root)
        problems = Schemas(root / "schema").errors("launchd-writers.schema.json", document.data)
    except (SiteModelError, OSError) as exc:
        raise DarwinTargetError(f"cannot load launchd-writers {path}: {exc}") from exc
    if problems:
        raise DarwinTargetError("launchd-writers does not match its schema: " + "; ".join(problems[:5]))
    return parse_launchd_writers(document.data)


def cmd_darwin_target_plan(args: argparse.Namespace) -> int:
    try:
        selection = Selection(
            target_id=args.target_id,
            system=args.system,
            darwin_configuration=args.darwin_configuration,
        )
        target_bytes = read_file_bytes(Path(args.target), label="target document")
        evaluation_bytes = read_file_bytes(Path(args.evaluation), label="evaluation record")
        writers = _load_launchd_writers(args.launchd_writers, args.tendcf) if args.launchd_writers else None
        plan = build_plan(
            selection=selection,
            target_bytes=target_bytes,
            flake_dir=Path(args.flake_dir),
            evaluation_bytes=evaluation_bytes,
            launchd_writers=writers,
        )
    except DarwinTargetError as exc:
        print(f"tendcf darwin-target plan: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(plan, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render_summary(plan))
    return 0 if plan["status"] == "preview" else 1


def cmd_darwin_target_drift(args: argparse.Namespace) -> int:
    """Exit 0 clean, 1 drifted, 3 unverified (a probe could not establish state), 2 input error or refused plan."""
    try:
        plan = build_plan(
            selection=Selection(args.target_id, args.system, args.darwin_configuration),
            target_bytes=read_file_bytes(Path(args.target), label="target document"),
            flake_dir=Path(args.flake_dir),
            evaluation_bytes=read_file_bytes(Path(args.evaluation), label="evaluation record"),
        )
        report = observe_drift(plan, uid=args.uid, home=Path(args.home))
    except DarwinTargetError as exc:
        print(f"tendcf darwin-target drift: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(report_json(report) if args.json else render_drift_summary(report))
    return {"clean": 0, "drifted": 1, "unverified": 3}[report["state"]]


def register_darwin_target_subparser(subparsers: argparse._SubParsersAction) -> None:
    dt = subparsers.add_parser(
        "darwin-target",
        help="read-only nix-darwin target preview (never evaluates, fetches or activates)",
    )
    dsub = dt.add_subparsers(dest="darwin_target_command", required=True)

    pl = dsub.add_parser(
        "plan",
        help="bind one explicit target to a committed flake and an already-evaluated record, then print a preview",
    )
    pl.add_argument("--target-id", dest="target_id", required=True, help="explicit target identity; no default")
    pl.add_argument("--system", required=True, choices=list(SYSTEMS), help="explicit Nix system; no default")
    pl.add_argument(
        "--darwin-configuration",
        dest="darwin_configuration",
        required=True,
        help="explicit darwinConfigurations key; never chosen from the host name or the flake",
    )
    pl.add_argument("--target", required=True, help="target document (JSON): identity, system, key, source tree, lock digest")
    pl.add_argument(
        "--flake-dir",
        dest="flake_dir",
        required=True,
        help="the committed flake source directory (no .git); its Git tree id is computed here and must match the target",
    )
    pl.add_argument(
        "--evaluation",
        required=True,
        help="already-evaluated native evaluation record (JSON); read, never produced, by this command",
    )
    pl.add_argument(
        "--launchd-writers",
        dest="launchd_writers",
        help="site launchd-writers file: also diagnose labels owned by another writer",
    )
    pl.add_argument("--tendcf", help="tendcf checkout holding schema/ (only with --launchd-writers)")
    pl.add_argument("--json", action="store_true", help="emit the machine-readable plan")
    pl.set_defaults(func=cmd_darwin_target_plan)

    dr = dsub.add_parser(
        "drift",
        help="read-only drift check of expected vs live state; never repairs, applies, updates or fetches",
    )
    for flag, kw in (
        ("--target-id", dict(dest="target_id")),
        ("--system", dict(choices=list(SYSTEMS))),
        ("--darwin-configuration", dict(dest="darwin_configuration")),
        ("--target", {}),
        ("--flake-dir", dict(dest="flake_dir")),
        ("--evaluation", {}),
        ("--home", dict(help="home directory of --uid, for its LaunchAgents")),
    ):
        dr.add_argument(flag, required=True, **kw)
    dr.add_argument("--uid", required=True, type=int, help="explicit user id whose GUI domain and preferences are observed")
    dr.add_argument("--json", action="store_true", help="emit the machine-readable report")
    dr.set_defaults(func=cmd_darwin_target_drift)
