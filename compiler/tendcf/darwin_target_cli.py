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
import sys
from pathlib import Path

from .darwin_target import (
    SYSTEMS,
    DarwinTargetError,
    Selection,
    build_plan,
    parse_data_document,
    parse_launchd_writers,
    read_file_bytes,
    render_summary,
)
from .plugins import in_tree_tendcf_for_file
from .sitemodel import Schemas, SiteModelError


class StoreOnce(argparse.Action):
    """Store a value once. A second, different value for the same option is an
    error, never "the last one wins": a selector the target document is
    compared against must be the one the caller actually meant."""

    def __call__(self, parser, namespace, values, option_string=None):
        previous = getattr(namespace, self.dest, None)
        if previous is not None and previous != values:
            parser.error(f"argument {option_string}: conflicting values {previous!r} and {values!r}")
        setattr(namespace, self.dest, values)


def _own_tendcf_root(explicit: str | None) -> Path:
    """The tendcf checkout this running compiler sits in, the only schema source.

    The writers file is data: it is read through the bounded regular-file
    reader and parsed in memory by this module's own safe parser, and checked
    against the `schema/` of the running compiler's own checkout. Neither the
    environment nor another checkout can supply code or a different schema;
    `--tendcf` is accepted only as an assertion that it names the same one.
    """
    own = in_tree_tendcf_for_file(Path(__file__))
    if own is None or not (own / "schema").is_dir():
        raise DarwinTargetError("--launchd-writers needs this compiler to run from a tendcf checkout holding schema/")
    if explicit is not None:
        try:
            supplied = Path(explicit).expanduser().resolve(strict=False)
        except (RuntimeError, OSError) as exc:
            raise DarwinTargetError(f"cannot resolve --tendcf {explicit!r}: {exc}") from exc
        if supplied != own:
            raise DarwinTargetError(f"--tendcf {explicit} is not this compiler's own checkout ({own}); refused")
    return own


def _load_launchd_writers(path: str, tendcf: str | None) -> list[tuple[str, str, str]]:
    root = _own_tendcf_root(tendcf)
    raw = read_file_bytes(Path(path), label="launchd-writers file")
    data = parse_data_document(raw, label="launchd-writers file")
    try:
        problems = Schemas(root / "schema").errors("launchd-writers.schema.json", data)
    except (SiteModelError, OSError) as exc:
        raise DarwinTargetError(f"cannot check launchd-writers {path} against the schema: {exc}") from exc
    if problems:
        raise DarwinTargetError("launchd-writers does not match its schema: " + "; ".join(problems[:5]))
    return parse_launchd_writers(data)


def cmd_darwin_target_plan(args: argparse.Namespace) -> int:
    try:
        if args.flake_dir == "":
            raise DarwinTargetError("--flake-dir must not be empty")
        selection = Selection(
            target_id=args.target_id,
            system=args.system,
            darwin_configuration=args.darwin_configuration,
        )
        target_bytes = read_file_bytes(Path(args.target), label="target document")
        evaluation_bytes = read_file_bytes(Path(args.evaluation), label="evaluation record")
        if args.tendcf is not None and args.launchd_writers is None:
            raise DarwinTargetError("--tendcf is only meaningful with --launchd-writers")
        # An empty supplied path is an error from the reader, never "option absent".
        writers = (
            _load_launchd_writers(args.launchd_writers, args.tendcf) if args.launchd_writers is not None else None
        )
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
    pl.add_argument("--target-id", dest="target_id", action=StoreOnce, required=True, help="explicit target identity; no default")
    pl.add_argument("--system", action=StoreOnce, required=True, choices=list(SYSTEMS), help="explicit Nix system; no default")
    pl.add_argument(
        "--darwin-configuration",
        dest="darwin_configuration",
        action=StoreOnce,
        required=True,
        help="explicit darwinConfigurations key; never chosen from the host name or the flake",
    )
    pl.add_argument("--target", action=StoreOnce, required=True, help="target document (JSON): identity, system, key, source tree, lock digest")
    pl.add_argument(
        "--flake-dir",
        dest="flake_dir",
        action=StoreOnce,
        required=True,
        help="the committed flake source directory (no .git); its Git tree id is computed here and must match the target",
    )
    pl.add_argument(
        "--evaluation",
        action=StoreOnce,
        required=True,
        help="already-evaluated native evaluation record (JSON); read, never produced, by this command",
    )
    pl.add_argument(
        "--launchd-writers",
        dest="launchd_writers",
        action=StoreOnce,
        help="site launchd-writers file: also diagnose labels owned by another writer",
    )
    pl.add_argument("--tendcf", action=StoreOnce, help="assert the compiler's own tendcf checkout (only with --launchd-writers); another checkout is refused")
    pl.add_argument("--json", action="store_true", help="emit the machine-readable plan")
    pl.set_defaults(func=cmd_darwin_target_plan)
