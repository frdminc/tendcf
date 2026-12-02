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
     and `$`-anchored regex newline-guard check (reusing `schema_lint` rules).
  3. Canonical RFC 8785 JCS bytes, no duplicate keys, NFC strings on every
     `examples/v11/*.json` and `examples/v11/broken/*/*.json`.
  4. Schema validation of all positive `examples/v11/` fixtures.
  5. Trust-inexpressibility check (device-trust kinds cannot appear inside
     `state_entries`, and v11 state kinds cannot appear inside `device-trust`).
  6. v11 cross-file rules:
     - `symlink.target.tree` resolves to a same-domain `artifact-tree`
     - every declared `artifact-tree` is referenced by >=1 same-domain `symlink`
     - no two `link-writer` keys overlap (exact or prefix, across all domains)
     - no `file` or `symlink` key (present or absent) matches any `link-writer`
       key across any domain (D4 + F-1 `paseo*` vs `paseo-screen`)
     - no duplicate destination `abs_path` across `file`/`symlink` or domains,
       and no managed path is a proper ancestor of another managed path
     - content-addressed TUF target paths (`targets/blobs/sha256-<hex>` and
       `targets/trees/sha256-<hex>.tar`) match their declared `sha256` digest
  7. v11 goal-file family rules (baseline/proposed hashes, diff application,
     host agreement, signer roles, and v11 ceremony derivation including D6
     validator-held privileged path floor + G-1 `artifact-tree` privilege
     propagation + D4 privileged `link-writer` derivation).
  8. Exact discriminator verification for all 27 negative fixtures declared in
     `examples/v11/broken/README.md`.
"""

from __future__ import annotations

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

EXPECTED_V11_BROKEN = 27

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

# Validator-held privileged path floor (D6 + fiefd/docs/04 §4.1).
# NOTE: On-device enforcement in PR B resolves the user's home directory strictly
# from OS passwd (`pwd.getpwnam(user).pw_dir`), never `$HOME`. For offline
# cross-platform schema_lint fixtures, home prefixes match `/Users/<user>/...`,
# `/home/<user>/...`, and `/var/root/...`.
SYSTEM_PRIVILEGED_PREFIXES = (
    "/etc",
    "/Library/LaunchDaemons",
    "/opt/tendcf",
    "/usr/local",
    "/System",
    "/Library/Security",
    "/var/root",
)

HOME_PRIVILEGED_RELPATHS = (
    ".claude/settings.json",
    ".claude/hooks",
    ".claude/skills",
    ".agents/skills",
    ".gemini/skills",
    ".claude/agents",
    ".claude/commands",
    ".local/bin",
    ".paseo",
    ".paseo/config.json",
    ".zshrc",
    ".bashrc",
    ".profile",
    ".zprofile",
    ".bash_profile",
    ".zshenv",
    ".ssh",
    ".gitconfig",
    ".config/git",
    "Library/LaunchAgents",
    ".config/systemd/user",
    ".local/state/tendcf",
    ".local/state/fiefd",
)

HOME_ROOT_RE = re.compile(r"^(?:/Users/[^/]+|/home/[^/]+|/var/root)(?:/(.*))?\Z")
CONTENT_BLOB_RE = re.compile(r"^targets/blobs/sha256-([0-9a-f]{64})\Z")
CONTENT_TREE_RE = re.compile(r"^targets/trees/sha256-([0-9a-f]{64})\.tar\Z")


@dataclass(frozen=True)
class V11Finding:
    rule: str
    message: str
    claims: frozenset[str] = frozenset()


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
            if unicodedata.normalize("NFC", node) != node:
                out.append(V11Finding("NFC check", f"{label}: {path} is not NFC"))
        elif isinstance(node, dict):
            for k, v in node.items():
                if unicodedata.normalize("NFC", k) != k:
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


def load_v11_schemas() -> tuple[dict[str, dict[str, Any]], Registry]:
    resources: list[tuple[str, Resource]] = []
    # Register shared v9 schemas (common.schema.json, site-lock, ceremony-marker, etc.)
    for sp in sorted(SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        if "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc)))
    v11_schemas: dict[str, dict[str, Any]] = {}
    for sp in sorted(V11_SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        v11_schemas[sp.name] = doc
        if "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc)))
    return v11_schemas, Registry().with_resources(resources)


def _check_v11_schema_meta(schemas: dict[str, dict[str, Any]], out: list[V11Finding]) -> None:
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

    # Check forbidden refs in v11 goal-file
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

    # Check $-anchored patterns carry sibling `not: {pattern: "\\n"}`
    def _walk_patterns(node: Any, sname: str, where: str) -> None:
        if isinstance(node, dict):
            pat = node.get("pattern")
            if isinstance(pat, str) and pat.endswith("$"):
                not_clause = node.get("not")
                ok_guard = False
                if isinstance(not_clause, dict) and set(not_clause) == {"pattern"} and isinstance(not_clause["pattern"], str):
                    try:
                        # Handle JSON-escaped \uXXXX inside schema pattern strings
                        py_pat = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), not_clause["pattern"])
                        ok_guard = re.search(py_pat, "\n") is not None
                    except re.error:
                        ok_guard = False
                if not ok_guard:
                    out.append(
                        V11Finding(
                            "schema meta",
                            f"schema/v11/{sname}:{where}: $-anchored pattern missing newline-matching sibling not:{{pattern:...}}",
                        )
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


def _collect_err_claims(err: Any) -> frozenset[str]:
    tokens: set[str] = set()
    if isinstance(err.validator, str):
        tokens.add(err.validator)
    if err.schema is False:
        tokens.add("false")
    for part in err.schema_path:
        if isinstance(part, str):
            tokens.add(part)
    for sub in getattr(err, "context", ()) or ():
        tokens |= _collect_err_claims(sub)
    return frozenset(tokens)


def _validate_schema(
    doc: Any, schema_name: str, schemas: dict[str, dict[str, Any]], registry: Registry, label: str, out: list[V11Finding]
) -> None:
    validator = Draft202012Validator(schemas[schema_name], registry=registry, format_checker=FormatChecker())
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        path = "/" + "/".join(str(p) for p in err.absolute_path) if err.absolute_path else "/"
        out.append(
            V11Finding("schema", f"{label} ({schema_name}) at {path}: {err.message}", claims=_collect_err_claims(err))
        )


def _link_writer_matches_path(lw_key: str, path: str) -> bool:
    """Return True iff `lw_key` (exact or `<dir>/<prefix>*`) matches canonical `path`."""
    if not lw_key.endswith("*"):
        return lw_key == path
    lw_parent, _, lw_base = lw_key.rpartition("/")
    p_parent, _, p_base = path.rpartition("/")
    if lw_parent != p_parent:
        return False
    prefix = lw_base[:-1]
    return p_base.startswith(prefix)


def _link_writers_overlap(k1: str, k2: str) -> bool:
    """Return True iff two distinct link-writer keys can match a common path."""
    if k1 == k2:
        return True
    p1, _, b1 = k1.rpartition("/")
    p2, _, b2 = k2.rpartition("/")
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


def _is_at_or_under_privileged(path: str) -> bool:
    """Return True iff `path` equals or sits inside a privileged root/path (excluding proper ancestors)."""
    for prefix in SYSTEM_PRIVILEGED_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return True
    m = HOME_ROOT_RE.match(path)
    if m:
        rel = m.group(1) or ""
        if rel:
            for hrel in HOME_PRIVILEGED_RELPATHS:
                if rel == hrel or rel.startswith(hrel + "/"):
                    return True
    return False


def is_privileged_path(path: str) -> bool:
    """Offline v11 privileged-path check (D6 + fiefd/docs/04 §4.1).

    Returns True if `path` equals, sits inside, OR is a proper ancestor of any
    validator-held privileged path (closing symlink-ancestor substitution, e.g.
    replacing `~/.claude` or `~/.local` with a symlink).
    """
    if _is_at_or_under_privileged(path):
        return True
    for prefix in SYSTEM_PRIVILEGED_PREFIXES:
        if prefix.startswith(path + "/"):
            return True
    m = HOME_ROOT_RE.match(path)
    if m:
        rel = m.group(1) or ""
        if not rel:
            return True
        for hrel in HOME_PRIVILEGED_RELPATHS:
            if hrel.startswith(rel + "/"):
                return True
    return False


def is_privileged_link_writer_key(lw_key: str) -> bool:
    """Return True iff a `link-writer` key (exact or prefix) can intersect any privileged path."""
    if not lw_key.endswith("*"):
        return is_privileged_path(lw_key)
    parent, _, base_prefix = lw_key.rpartition("/")
    if parent and _is_at_or_under_privileged(parent):
        return True
    prefix_no_star = base_prefix[:-1]

    def _prefix_hits_target(target_abs: str) -> bool:
        parts = target_abs.strip("/").split("/")
        cur = ""
        for part in parts:
            if cur == (parent or ""):
                if part.startswith(prefix_no_star):
                    return True
            cur = f"{cur}/{part}"
        return False

    for sys_pref in SYSTEM_PRIVILEGED_PREFIXES:
        if _prefix_hits_target(sys_pref):
            return True
    m = HOME_ROOT_RE.match(parent or "/")
    if m:
        parent_rel = m.group(1) or ""
        for hrel in HOME_PRIVILEGED_RELPATHS:
            parts = hrel.split("/")
            cur_rel = ""
            for part in parts:
                if cur_rel == parent_rel and part.startswith(prefix_no_star):
                    return True
                cur_rel = f"{cur_rel}/{part}" if cur_rel else part
    return False


def check_v11_goal_cross_file(doc: dict[str, Any], label: str, out: list[V11Finding]) -> None:
    """Check v11 goal-file cross-entry invariants (D2, D4, F-1, disjoint paths)."""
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
                                "goal cross-file",
                                f"{label}: {dom_name}/symlink/{sym_path} references unknown artifact-tree {tree_id!r}",
                            )
                        )
                    else:
                        referenced_trees.add(tree_id)

        for tree_id in trees:
            if tree_id not in referenced_trees:
                out.append(
                    V11Finding(
                        "goal cross-file",
                        f"{label}: {dom_name}/artifact-tree/{tree_id} is not referenced by any same-domain symlink",
                    )
                )

        for f_path in files:
            all_managed_paths.append((dom_name, "file", f_path))

        for lw_key in link_writers:
            all_link_writers.append((dom_name, lw_key))

    # 1. No two link-writer keys overlap (across all domains)
    for i, (d1, k1) in enumerate(all_link_writers):
        for d2, k2 in all_link_writers[i + 1 :]:
            if _link_writers_overlap(k1, k2):
                out.append(
                    V11Finding(
                        "goal cross-file",
                        f"{label}: overlapping link-writer keys {d1}:{k1!r} and {d2}:{k2!r}",
                    )
                )

    # 2. No file/symlink path matches any link-writer key across any domain (D4 + F-1)
    for dom_m, kind_m, mpath in all_managed_paths:
        for dom_lw, lw_key in all_link_writers:
            if _link_writer_matches_path(lw_key, mpath):
                out.append(
                    V11Finding(
                        "goal cross-file",
                        f"{label}: {dom_m}/{kind_m}/{mpath} collides with link-writer {dom_lw}:{lw_key!r}",
                    )
                )

    # 3. No duplicate managed path across kinds/domains, and no proper ancestor overlap
    seen_paths: dict[str, tuple[str, str]] = {}
    for dom_m, kind_m, mpath in all_managed_paths:
        if mpath in seen_paths:
            od, ok = seen_paths[mpath]
            out.append(
                V11Finding(
                    "goal cross-file",
                    f"{label}: duplicate managed path {mpath!r} in {od}/{ok} and {dom_m}/{kind_m}",
                )
            )
        else:
            seen_paths[mpath] = (dom_m, kind_m)

    sorted_paths = sorted(seen_paths)
    for i, p1 in enumerate(sorted_paths):
        prefix = p1 + "/"
        for p2 in sorted_paths[i + 1 :]:
            if p2.startswith(prefix):
                out.append(
                    V11Finding(
                        "goal cross-file",
                        f"{label}: managed path {p1!r} is a proper ancestor of {p2!r}",
                    )
                )
            else:
                break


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
                if target.get("tree") == tree_id and is_privileged_path(sym_path):
                    return True
    return False


def derive_v11_ceremony_class(
    diff: dict[str, Any], baseline: dict[str, Any], proposed: dict[str, Any]
) -> str:
    """Derive v11 ceremony class including D6 privileged paths & G-1 artifact-tree propagation."""
    if "version_bump" in diff:
        return "baseline"
    hunks: dict[str, Any] = diff.get("hunks") or {}
    if "device-trust" in hunks:
        return "privileged"
    for change in (diff.get("coverage_changes") or {}).values():
        old, new = change.get("old"), change.get("new")
        if "deliberately-unmanaged" in (old, new):
            return "privileged"
        if old == "comprehensive" and new != "comprehensive":
            return "privileged"
    for dom_name, kinds in hunks.items():
        for kind, ids in kinds.items():
            for entry_id in ids:
                if kind in ("file", "symlink") and is_privileged_path(entry_id):
                    return "privileged"
                if kind == "link-writer" and is_privileged_link_writer_key(entry_id):
                    return "privileged"
                if kind == "artifact-tree" and _tree_backs_privileged_path(dom_name, entry_id, baseline, proposed):
                    return "privileged"
    return "ordinary"


def _apply_diff_v11(baseline: dict[str, Any], diff: dict[str, Any], label: str, out: list[V11Finding]) -> dict[str, Any] | None:
    result = copy.deepcopy(baseline)
    domains = result.setdefault("domains", {})
    ok = True
    for dom_name, kinds in (diff.get("hunks") or {}).items():
        dom = domains.setdefault(dom_name, {})
        entries = dom.setdefault("entries", {})
        for kind, ids in kinds.items():
            bucket = entries.setdefault(kind, {})
            for entry_id, hunk in ids.items():
                has_old, has_new = "old" in hunk, "new" in hunk
                if has_old:
                    if bucket.get(entry_id) != hunk["old"]:
                        out.append(V11Finding("family (apply)", f"{label}: old mismatch at {dom_name}/{kind}/{entry_id}"))
                        ok = False
                elif entry_id in bucket:
                    out.append(V11Finding("family (apply)", f"{label}: add hunk already exists at {dom_name}/{kind}/{entry_id}"))
                    ok = False
                if has_new:
                    bucket[entry_id] = copy.deepcopy(hunk["new"])
                else:
                    bucket.pop(entry_id, None)
            if not bucket:
                entries.pop(kind, None)
        if not entries:
            dom.pop("entries", None)
    for dom_name, change in (diff.get("coverage_changes") or {}).items():
        if change["new"] == "undeclared":
            domains.pop(dom_name, None)
        else:
            domains.setdefault(dom_name, {})["coverage"] = change["new"]
    return result if ok else None


def check_v11_target_cross_file(doc: dict[str, Any], kind: str, label: str, out: list[V11Finding]) -> None:
    """Verify content-addressed blob/tree target names match their declared SHA-256 (F-5 / G-8)."""
    if kind == "tuf-targets.json":
        targets = (doc.get("signed") or {}).get("targets") or {}
        for tpath, entry in targets.items():
            m_blob = CONTENT_BLOB_RE.match(tpath)
            m_tree = CONTENT_TREE_RE.match(tpath)
            if m_blob or m_tree:
                want_hex = (m_blob or m_tree).group(1)
                got_hex = (entry.get("hashes") or {}).get("sha256")
                if got_hex != want_hex:
                    out.append(
                        V11Finding(
                            "v11 target cross-file",
                            f"{label}: content-addressed target {tpath!r} declares sha256 {got_hex!r} != {want_hex!r}",
                        )
                    )
    elif kind == "job-a-manifest.json":
        artifacts = doc.get("artifacts") or {}
        for tpath, entry in artifacts.items():
            m_blob = CONTENT_BLOB_RE.match(tpath)
            m_tree = CONTENT_TREE_RE.match(tpath)
            if m_blob or m_tree:
                want_sha = "sha256:" + (m_blob or m_tree).group(1)
                got_sha = entry.get("sha256")
                if got_sha != want_sha:
                    out.append(
                        V11Finding(
                            "v11 target cross-file",
                            f"{label}: content-addressed artifact {tpath!r} declares sha256 {got_sha!r} != {want_sha!r}",
                        )
                    )


def check_v11_family(loaded: dict[str, Any], raw_bytes: dict[str, bytes], out: list[V11Finding]) -> None:
    base = loaded["goal-file-baseline.json"]
    prop = loaded["goal-file.json"]
    diff = loaded["goal-diff.json"]
    expected_host = base.get("host")
    for fname in (
        "goal-file.json",
        "goal-diff.json",
        "approval-record.json",
        "approval-record-reject.json",
        "approval-enrollment.json",
        "approval-application.json",
        "approval-revocation.json",
    ):
        if fname in loaded and loaded[fname].get("host") != expected_host:
            out.append(V11Finding("family (host)", f"{fname}: host disagrees with goal-file-baseline.json"))

    # Signer role checks against baseline trust root
    advisor = ((base.get("domains") or {}).get("device-trust") or {}).get("entries", {}).get("advisor-key", {})
    owner_keys = {k for k, v in advisor.items() if v.get("state") == "present" and v.get("role") == "owner"}
    covered_keys = {k for k, v in advisor.items() if v.get("state") == "present" and v.get("role") == "covered-signer"}
    for fname in ("approval-record.json", "approval-record-reject.json", "approval-enrollment.json", "approval-revocation.json"):
        if fname in loaded:
            signer = loaded[fname].get("signer")
            if signer == expected_host or signer not in owner_keys:
                out.append(V11Finding("family (signer)", f"{fname}: signer {signer!r} must be a baseline owner key"))
    if "approval-application.json" in loaded:
        signer = loaded["approval-application.json"].get("signer")
        if signer == expected_host or signer not in covered_keys:
            out.append(V11Finding("family (signer)", f"approval-application.json: signer {signer!r} must be a baseline covered-signer key"))

    base_sha = "sha256:" + hashlib.sha256(raw_bytes["goal-file-baseline.json"]).hexdigest()
    prop_sha = "sha256:" + hashlib.sha256(raw_bytes["goal-file.json"]).hexdigest()
    if diff.get("baseline_sha256") != base_sha:
        out.append(V11Finding("family (hash)", f"goal-diff.json baseline_sha256 mismatch"))
    if diff.get("proposed_sha256") != prop_sha:
        out.append(V11Finding("family (hash)", f"goal-diff.json proposed_sha256 mismatch"))
    applied = _apply_diff_v11(base, diff, "goal-diff.json", out)
    if applied is not None and rfc8785.dumps(applied) != raw_bytes["goal-file.json"]:
        out.append(V11Finding("family (apply)", "applying goal-diff.json to baseline does not match goal-file.json"))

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


def _check_v11_trust_inexpressible(
    baseline: dict[str, Any], schemas: dict[str, dict[str, Any]], registry: Registry, out: list[V11Finding]
) -> None:
    validator = Draft202012Validator(schemas["goal-file.schema.json"], registry=registry, format_checker=FormatChecker())
    # 1. Trust kinds in ordinary domain must be rejected
    for trust_kind in ("policy-tree", "trust-policy", "advisor-key", "agent", "supervisor"):
        probe = copy.deepcopy(baseline)
        probe["domains"]["ade-capsule"]["entries"][trust_kind] = {"x": {"state": "present"}}
        if validator.is_valid(probe):
            out.append(V11Finding("schema meta", f"v11 state_entries admitted trust kind {trust_kind!r}"))
    # 2. v11 state kinds in device-trust must be rejected
    for state_kind in ("artifact-tree", "file", "symlink", "link-writer"):
        probe = copy.deepcopy(baseline)
        probe["domains"]["device-trust"]["entries"][state_kind] = {"x": {"state": "present"}}
        if validator.is_valid(probe):
            out.append(V11Finding("schema meta", f"v11 trust_domain admitted state kind {state_kind!r}"))


def _read_v11_broken_readme(out: list[V11Finding]) -> dict[str, tuple[str, str | None]]:
    readme = V11_BROKEN_DIR / "README.md"
    if not readme.is_file():
        out.append(V11Finding("pairing", "examples/v11/broken/README.md missing"))
        return {}
    declared: dict[str, tuple[str, str | None]] = {}
    row_re = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|")
    for line in readme.read_text(encoding="utf-8").splitlines():
        m = row_re.match(line)
        if not m:
            continue
        case_name, raw_caught = m.group(1), m.group(2).strip()
        claim_m = re.search(r"\(`([^`]+)`\)", raw_caught)
        claim = claim_m.group(1) if claim_m else None
        rule_head = re.sub(r"\s*\(`[^`]+`\)\s*$", "", raw_caught).strip()
        declared[case_name] = (rule_head, claim)
    return declared


def run_v11_lint() -> tuple[list[V11Finding], int, int]:
    """Run full staged Schema v11 lint. Returns (findings, schema_count, negative_count)."""
    out: list[V11Finding] = []
    if not V11_SCHEMA_DIR.is_dir():
        out.append(V11Finding("pairing", "schema/v11/ directory missing"))
        return out, 0, 0

    schemas, registry = load_v11_schemas()
    _check_v11_schema_meta(schemas, out)

    # Check positive examples pairing + canonical bytes + schema + cross-file + family
    on_disk_ex = {p.name for p in V11_EXAMPLE_DIR.glob("*.json")}
    if on_disk_ex != set(V11_EXAMPLES):
        out.append(
            V11Finding(
                "pairing",
                f"examples/v11/*.json mismatch: got {sorted(on_disk_ex)}, expected {sorted(V11_EXAMPLES)}",
            )
        )
        return out, len(schemas), 0

    loaded: dict[str, Any] = {}
    raw_bytes: dict[str, bytes] = {}
    for fname, sname in sorted(V11_EXAMPLES.items()):
        raw = (V11_EXAMPLE_DIR / fname).read_bytes()
        raw_bytes[fname] = raw
        doc = _parse_no_dupes(raw, f"examples/v11/{fname}", out)
        if doc is not None:
            loaded[fname] = doc
            _validate_schema(doc, sname, schemas, registry, f"examples/v11/{fname}", out)

    if not out:
        check_v11_goal_cross_file(loaded["goal-file-baseline.json"], "examples/v11/goal-file-baseline.json", out)
        check_v11_goal_cross_file(loaded["goal-file.json"], "examples/v11/goal-file.json", out)
        check_v11_family(loaded, raw_bytes, out)
        check_v11_target_cross_file(loaded["tuf-targets.json"], "tuf-targets.json", "examples/v11/tuf-targets.json", out)
        check_v11_target_cross_file(loaded["job-a-manifest.json"], "job-a-manifest.json", "examples/v11/job-a-manifest.json", out)
        _check_v11_trust_inexpressible(loaded["goal-file-baseline.json"], schemas, registry, out)

    # Negative fixtures with exact discriminator verification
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
            want_rule, want_claim = declared[case_name]
            cdir = V11_BROKEN_DIR / case_name
            case_loaded = copy.deepcopy(loaded)
            case_raw = dict(raw_bytes)
            case_findings: list[V11Finding] = []
            overlaid = sorted(p.name for p in cdir.glob("*.json"))
            for fname in overlaid:
                if fname not in V11_EXAMPLES:
                    case_findings.append(V11Finding("pairing", f"{case_name}/{fname}: unknown example file"))
                    continue
                raw = (cdir / fname).read_bytes()
                case_raw[fname] = raw
                doc = _parse_no_dupes(raw, f"{case_name}/{fname}", case_findings)
                if doc is not None:
                    case_loaded[fname] = doc
                    _validate_schema(doc, V11_EXAMPLES[fname], schemas, registry, f"{case_name}/{fname}", case_findings)

            if not case_findings:
                if "goal-file.json" in overlaid:
                    check_v11_goal_cross_file(case_loaded["goal-file.json"], f"{case_name}/goal-file.json", case_findings)
                if "goal-file-baseline.json" in overlaid:
                    check_v11_goal_cross_file(
                        case_loaded["goal-file-baseline.json"], f"{case_name}/goal-file-baseline.json", case_findings
                    )
                if V11_FAMILY_FILES.issubset(set(overlaid)):
                    check_v11_family(case_loaded, case_raw, case_findings)
                for tf in ("tuf-targets.json", "job-a-manifest.json"):
                    if tf in overlaid:
                        check_v11_target_cross_file(case_loaded[tf], tf, f"{case_name}/{tf}", case_findings)

            matched = [
                f
                for f in case_findings
                if f.rule == want_rule and (want_claim is None or want_claim in f.claims)
            ]
            if not matched:
                got = [(f.rule, sorted(f.claims), f.message) for f in case_findings]
                out.append(
                    V11Finding(
                        "lint discriminator",
                        f"examples/v11/broken/{case_name}: expected ({want_rule!r}, {want_claim!r}), got {got!r}",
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
