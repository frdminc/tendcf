#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml", "jsonschema>=4.21", "rfc3339-validator", "rfc8785"]
# ///
"""Lint the tendcf Site Model and goal-file contracts.

Six layers, cheapest first:

  1. every schema/*.schema.json is itself a valid JSON Schema 2020-12;
  2. every schema is paired with an example and every example with a
     schema, derived from the filesystem — a new schema with no fixture
     is a finding, not a convention someone has to remember. Examples are
     bilingual: `.yml` for the Site Model, `.json` for the goal-file
     family, whose canonical form IS JSON (reconciliation §13);
  3. every goal-file-family `.json` fixture is canonical bytes — parsed
     with duplicate keys refused, every string NFC, and byte-identical to
     its own JCS (RFC 8785) re-serialization. This layer runs on bytes,
     before the parse, because a canonicalization violation is invisible
     after one: `json.loads` last-wins on duplicate keys and turns `15.0`
     into a number that reads as `15` (reconciliation §2.1, §13);
  4. every happy-path examples/*.{yml,json} instance validates against its
     schema;
  5. cross-file rules JSON Schema cannot express on its own — domain and
     bundle references resolve, service names are unique, launchd labels
     fall under a declared writer prefix, no writer prefix nests inside
     another; on the goal-file side, every interlock's bundle is used by
     at least one service, comprehensive-domain services fall under a
     `cfengine`-writer unit-writer key (an exact name, a template, or a
     prefix; no two keys overlap), every `supervision` tombstone falls
     under one too (the adapters' teardown checks neither), no unit id is
     present in one domain and a tombstone in another, and
     goal-file.schema.json
     itself never `$ref`s a def whose defaults would reintroduce
     ignore-unknown (reconciliation §13, Grok 8.6). Across the goal-file
     family: the diff's two hashes name the two goal-file fixtures,
     applying its hunks to the baseline reproduces the proposed file byte
     for byte, and the approval record's asserted ceremony class equals
     the one the validator derives (§11);
  6. each of the two hundred forty-six deliberately broken fixtures in examples/broken/
     and the six byte-class fixtures in examples/broken-bytes/ is caught
     BY THE LAYER IT NAMES. A lint that only accepts good input is not a
     check; a negative harness that accepts any objection at all is barely
     one, because a fixture that rewrites a file another layer reads makes
     that layer object by construction. Each case declares its rule class
     in examples/broken/README.md's "Caught by" column, read back at run
     time, and passes only if that class fired (reconciliation §13).

Layers 3 and 5 are the point. Layers 1-2 and 4 catch a broken or unpaired
schema; 3 and 5 are what keep a parses-fine-but-wrong document out of a
render (map §0 rule 6: prefer machine-checkable to conventional). Layer 6
is why we believe them.

What this does NOT yet do: projector goldens (reconciliation §13 —
`project(goal-file.json)` byte-equal to a checked-in `host_specific.json`,
and a projection carrying any top-level key but `vars` as a negative).
That layer needs an actual projector implementation, which does not exist
yet; it is the one part of §18 item 5 still open.

Exit 0 clean, 1 findings, 2 cannot read/parse.
Run from repo root:  tools/schema_lint.py
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import itertools
import json
import re
import sys
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urljoin, urlsplit

import rfc8785
import yaml
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO = Path(__file__).resolve().parent.parent
SCHEMA_DIR = REPO / "schema"
EXAMPLE_DIR = REPO / "examples"
BROKEN_DIR = EXAMPLE_DIR / "broken"
BYTE_CLASS_DIR = EXAMPLE_DIR / "broken-bytes"
PROJECTION_DIR = EXAMPLE_DIR / "broken-projection"
GOLDEN = EXAMPLE_DIR / "host_specific.json"
PROJECTOR = Path(__file__).resolve().with_name("projector.py")


def _load_security_primitives() -> Any:
    mod_name = "_tendcf_security_primitives"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    sp_path = Path(__file__).resolve().with_name("_security_primitives.py")
    if not sp_path.is_file() or sp_path.is_symlink():
        raise RuntimeError(f"security primitives missing or symlink: {sp_path}")
    spec = importlib.util.spec_from_file_location(mod_name, sp_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {sp_path.name} as a module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    return mod


_SP = _load_security_primitives()
EXPECTED_BROKEN = 284
EXPECTED_BYTE_CLASS = 6
EXPECTED_PROJECTION = 38

# example file -> schema file. report-rows.yml is a sequence of rows, each
# validated individually against the row schema. The goal-file family is
# JSON because that IS its canonical wire form (reconciliation §13);
# everything else here is YAML authoring shape.
EXAMPLES: dict[str, tuple[str, bool]] = {
    "services.yml": ("services.schema.json", False),
    "roles.yml": ("roles.schema.json", False),
    "launchd-writers.yml": ("launchd-writers.schema.json", False),
    "user-scope.yml": ("user-scope.schema.json", False),
    "site-lock.json": ("site-lock.schema.json", False),
    "site-trust-root.json": ("site-trust-root.schema.json", False),
    "import-verdicts.json": ("import-verdicts.schema.json", False),
    "ceremony-marker.json": ("ceremony-marker.schema.json", False),
    "branch-protection-attestation.json": ("branch-protection-attestation.schema.json", False),
    "first-release-bootstrap.json": ("first-release-bootstrap.schema.json", False),
    "ai-review-attestation.json": ("ai-review-attestation.schema.json", False),
    "job-a-manifest.json": ("job-a-manifest.schema.json", False),
    "job-b-prime-approval.json": ("job-b-prime-approval.schema.json", False),
    "tuf-root.json": ("tuf-root.schema.json", False),
    "tuf-targets.json": ("tuf-targets.schema.json", False),
    "tuf-snapshot.json": ("tuf-snapshot.schema.json", False),
    "tuf-timestamp.json": ("tuf-timestamp.schema.json", False),
    "doctor-report.yml": ("doctor-report.schema.json", False),
    "report-rows.yml": ("report-row.schema.json", True),
    "audit-envelopes.yml": ("audit-envelope.schema.json", True),
    "goal-file.json": ("goal-file.schema.json", False),
    "goal-file-baseline.json": ("goal-file.schema.json", False),
    "goal-diff.json": ("goal-diff.schema.json", False),
    "approval-record.json": ("approval-record.schema.json", False),
    "approval-record-reject.json": ("approval-record.schema.json", False),
    # The two standing kinds (v7, issue 64). Schema-checked examples only:
    # they are NOT in APPROVAL_RECORDS. An enrollment carries no hashes, so
    # the per-record hash rules cannot apply to it, and registering the
    # application would need every whole-family overlay (FAMILY_FILES) and
    # every ceremony case to overlay it too, or its asserted class would
    # fire the exclusive `family (ceremony)` claim. No enforcement logic is
    # added for them. They are still canonical-bytes checked and held to the
    # family's one host.
    "approval-enrollment.json": ("approval-record.schema.json", False),
    "approval-application.json": ("approval-record.schema.json", False),
    # A revocation has its own minimal shape (grant_state revoked: scope
    # members forbidden), so it needs its own positive example.
    "approval-revocation.json": ("approval-record.schema.json", False),
}

# Every approval-record example, held to the signer-role rules of
# check_approval_roles(). The per-change pair is also in APPROVAL_RECORDS.
APPROVAL_EXAMPLES = (
    "approval-record.json",
    "approval-record-reject.json",
    "approval-enrollment.json",
    "approval-application.json",
    "approval-revocation.json",
)

# Fixtures that are PRODUCED, not authored, so no schema pairs with them.
# examples/host_specific.json is the projector golden: its correctness is
# "project(goal-file.json) emits exactly these bytes", checked by
# check_projector_golden(), not "it conforms to a shape". Writing a schema
# for it would be a second, weaker statement of the mapping that
# projector-reconciliation-2026-08-16.md already fixes — and one that could
# drift from the projector while still passing, which is the two-spellings
# defect the corpus keeps refusing. The pairing rail still holds for
# everything else; this list is checked for existence and for overlap with
# EXAMPLES so it cannot quietly widen.
OUTPUT_ONLY_EXAMPLES = frozenset({"host_specific.json"})

# Canonical JSON fixtures that are site-wide rather than per-host goal-file
# family artifacts. They still pass Layer 3 (canonical JCS bytes, NFC, no
# duplicate keys), Layer 4 (schema), and Layer 5 (cross-file), and are excluded
# only from the per-host `host` agreement check in `check_goal_file_family()`.
SITE_WIDE_JSON_EXAMPLES = frozenset(
    {
        "site-lock.json",
        "site-trust-root.json",
        "import-verdicts.json",
        "ceremony-marker.json",
        "branch-protection-attestation.json",
        "first-release-bootstrap.json",
        "ai-review-attestation.json",
        "job-a-manifest.json",
        "job-b-prime-approval.json",
        "tuf-root.json",
        "tuf-targets.json",
        "tuf-snapshot.json",
        "tuf-timestamp.json",
    }
)

# Both answers to one ceremony, held to the same rules. §11 requires a
# reject-with-annotations fixture, and one accept fixture cannot supply it:
# `refused` is present iff the verdict is reject, so the schema's
# refused-iff-reject `if/then` has no instance to exercise either branch
# against while every record in the corpus says accept. The pair differs in
# `verdict`, `refused`, and `signature` and in nothing else — deliberately,
# so that what a reviewer's choice changes is exactly what differs here.
APPROVAL_RECORDS = ("approval-record.json", "approval-record-reject.json")

# Both goal files, held to the same schema and the same cross-entry rails.
# The baseline is not a lesser artifact: it is the device's currently
# approved state, the thing §7's privileged regions are derived against,
# and the left-hand side of the diff. A rail the proposed file passes and
# the baseline does not would mean the device already approved something
# the lint would refuse today.
GOAL_FILES = ("goal-file.json", "goal-file-baseline.json")

# The whole goal-file family: proposed file, baseline, diff and both approval
# records. A case overlaying all of them pairs them itself.
FAMILY_FILES = frozenset((*GOAL_FILES, "goal-diff.json", *APPROVAL_RECORDS))

# Defs the goal-file schema must never $ref: each carries a default, an
# optional field, or required prose that would reintroduce a second
# spelling of one meaning or an ignore-unknown reading (reconciliation
# §15 C-1, §13 Grok 8.6).
GOAL_FILE_FORBIDDEN_REFS = {
    "common.schema.json#/$defs/contract_version",
    "common.schema.json#/$defs/domain_coverage",
    "common.schema.json#/$defs/interlock",
}

# Schemas that hold only shared $defs and describe no document of their own,
# so they have no fixture. Everything NOT listed here must be paired — see
# check_pairing(). The allowlist is what makes the guide's "every schema is
# paired with an example" claim machine-checkable rather than a convention.
DEFINITION_ONLY_SCHEMAS = {"common.schema.json"}

# The rule class every finding carries. A negative fixture declares which
# class must catch it (examples/broken/README.md's "Caught by" column, read
# back at run time), so a case can no longer pass on a finding from some
# other layer that happens to fire at the same time. Without this, deleting
# a rule stays green as long as *something* still objects to the fixture —
# and every fixture that rewrites a file the family layer reads makes
# something else object by construction.
#
# These strings are the README's vocabulary, not a parallel one: whatever
# is written here is what the table must say. Heads listed in
# DETAILED_RULE_HEADS carry their parenthetical into the class, because
# `family` alone would let a hash case pass on a ceremony finding. A backticked
# token after either head is a claim checked against the evidence of the
# findings of that class (check_declared_claim): for `schema` the keyword or
# def under test, for `family (ceremony)` the approval record that must carry
# the finding. Bare words beside one are prose and are not checked.
RULE_SCHEMA = "schema"
RULE_SCHEMA_META = "schema meta"
RULE_PAIRING = "pairing"
RULE_DISCRIMINATOR = "lint discriminator"
RULE_CROSS_FILE = "cross-file"
RULE_GOAL_CROSS_FILE = "goal cross-file"
RULE_FAMILY_HASH = "family (hash)"
RULE_FAMILY_APPLY = "family (apply)"
RULE_FAMILY_CEREMONY = "family (ceremony)"
RULE_FAMILY_HOST = "family (host)"
RULE_FAMILY_REFUSED = "family (refused)"
RULE_JCS = "JCS idempotence"
RULE_DUPLICATE_KEY = "duplicate-key parse"
RULE_NFC = "NFC check"
RULE_PARSE = "parse"
RULE_HARNESS = "harness"
RULE_APPROVAL_ROLES = "approval roles"
# One class, not two. A golden that no longer matches and a projection that
# violates an N-series invariant are the same defect seen from two sides —
# the bytes reaching $(sys.workdir)/data/host_specific.json are not the bytes
# the ceremony approved. Splitting them would buy a second class that only
# ever fires from one call site, and would need its own fixture to satisfy
# check_class_coverage() when the golden's "fixture" is the golden itself.
RULE_PROJECTION = "projection"

RULE_CLASSES = frozenset(
    {
        RULE_SCHEMA,
        RULE_SCHEMA_META,
        RULE_PAIRING,
        RULE_DISCRIMINATOR,
        RULE_CROSS_FILE,
        RULE_GOAL_CROSS_FILE,
        RULE_FAMILY_HASH,
        RULE_FAMILY_APPLY,
        RULE_FAMILY_CEREMONY,
        RULE_FAMILY_HOST,
        RULE_FAMILY_REFUSED,
        RULE_JCS,
        RULE_DUPLICATE_KEY,
        RULE_NFC,
        RULE_PARSE,
        RULE_HARNESS,
        RULE_PROJECTION,
        RULE_APPROVAL_ROLES,
    }
)

DETAILED_RULE_HEADS = frozenset({"family"})

# The classes no negative fixture can declare, and why — checked by
# check_class_coverage(), which requires every OTHER class to have at least
# one case. All three are about the corpus's shape rather than a document's
# content, and the negative harness's unit is a document overlay held in
# memory: an overlay cannot unpair a schema, delete a fixture from disk, or
# break the harness that is running it. Expressing them would need a second
# fixture mechanism that replaces whole directories, which is a larger thing
# than the coverage it would buy. Naming them here keeps the exemption
# explicit and reviewable rather than implicit in a check that never runs.
CLASSES_WITHOUT_FIXTURES = frozenset({RULE_PAIRING, RULE_SCHEMA_META, RULE_HARNESS})

# The reserved privileged region. Named once here because two checks key on
# it and a second spelling of the domain name would be exactly the defect
# check_trust_inexpressible() exists to catch.
TRUST_DOMAIN = "device-trust"
# Installer-owned scheduler units reserved exclusively for `tendcf-install`
# (issue #102): no other unit-writer may cover them (case-insensitively on
# launchd for APFS safety), and no service or tombstone entry may target them.
# On systemd, bare `tendcf-execd` (systemctl implicitly appends `.service`) and
# same-stem companion units (`.timer`, `.socket`, `.path`, which default `Unit=`
# to `tendcf-execd.service`) are reserved alongside `tendcf-execd.service`.
RESERVED_LAUNCHD_UNIT = "org.tendcf.execd"
RESERVED_SYSTEMD_UNIT = "tendcf-execd.service"
RESERVED_SYSTEMD_COMPANION_UNITS = (
    "tendcf-execd.timer",
    "tendcf-execd.socket",
    "tendcf-execd.path",
)
RESERVED_SYSTEMD_SERVICE_IDS = frozenset(
    {
        RESERVED_SYSTEMD_UNIT,
        "tendcf-execd",
        *RESERVED_SYSTEMD_COMPANION_UNITS,
    }
)


def _is_reserved_systemd_service_id(service_id: str) -> bool:
    """True if `service_id` targets tendcf-execd.service (explicit, suffixless, or same-stem companion)."""
    return service_id in RESERVED_SYSTEMD_SERVICE_IDS


def _systemd_writer_reserved_target(key: str) -> str | None:
    """Return the first reserved systemd unit covered by unit-writer `key`, if any."""
    for unit in (RESERVED_SYSTEMD_UNIT, *RESERVED_SYSTEMD_COMPANION_UNITS):
        if unit_key_covers(key, unit):
            return unit
    return None


class Finding(NamedTuple):
    rule: str
    msg: str
    # What the validator actually objected with — keywords, `if/then` style
    # branch locators, and the $defs names the failure passed through. Carried
    # on the finding because the jsonschema error is long gone by the time
    # check_declared_class() compares it to the README's parenthetical.
    evidence: frozenset[str] = frozenset()


findings: list[Finding] = []
PRINT_FINDINGS = True


def fail(msg: str, *, rule: str, evidence: frozenset[str] = frozenset()) -> None:
    """Record a finding under the rule class that produced it.

    `rule` is keyword-only and required rather than defaulted, so a new
    check cannot be added without deciding which class it belongs to —
    a default would make the declaration a convention someone has to
    remember, which is the failure mode check_pairing() already names.
    """
    if rule not in RULE_CLASSES:
        die(f"internal: fail() called with unknown rule class {rule!r}")
    findings.append(Finding(rule, msg, evidence))
    if PRINT_FINDINGS:
        print(f"schema-lint: FAIL: {msg}")


@contextmanager
def capture_findings(*, silent: bool = True):
    global findings, PRINT_FINDINGS
    prev_findings, prev_print = findings, PRINT_FINDINGS
    findings = []
    PRINT_FINDINGS = not silent
    try:
        yield findings
    finally:
        findings = prev_findings
        PRINT_FINDINGS = prev_print


def die(msg: str) -> None:
    print(f"schema-lint: ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def load_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        die(f"cannot read {path.relative_to(REPO)}: {exc}")


def load_any(path: Path) -> Any:
    """Load a fixture by extension: raw JSON for `.json`, YAML otherwise.

    The goal-file family's canonical form is JSON (reconciliation §13);
    everything else here is authored as YAML. `json.loads` is used
    directly for `.json` rather than routing through `yaml.safe_load`, so
    a `.json` fixture that happens to be invalid YAML (arbitrary UTF-8 in
    a string, e.g.) still loads correctly.
    """
    if path.suffix == ".json":
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            die(f"cannot read {path.relative_to(REPO)}: {exc}")
    return load_yaml(path)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`object_pairs_hook` that refuses I-JSON's silent last-wins.

    Python's default keeps the last of a repeated key and says nothing, so
    a duplicate is not merely legal-but-odd input — it is a second document
    hiding inside the first, and whichever of the two the signer canonicalized
    is unknowable after the parse (reconciliation §2.1).
    """
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)
    return dict(pairs)


def _non_nfc_strings(node: Any, path: str = "") -> list[str]:
    """Every key or string value not already in NFC, as a pointer list.

    JCS does not normalize — RFC 8785 takes NFC as an input precondition and
    passes anything else straight through, so idempotence cannot see this
    class at all. It is checked here because §2.1 says the lint checks it.
    """
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}/{key}"
            if not unicodedata.is_normalized("NFC", key):
                found.append(f"{here} (key)")
            found.extend(_non_nfc_strings(value, here))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            found.extend(_non_nfc_strings(value, f"{path}/{i}"))
    elif isinstance(node, str) and not unicodedata.is_normalized("NFC", node):
        found.append(path or "<root>")
    return found


def check_canonical_bytes(raw: bytes, label: str) -> Any | None:
    """The byte layer: is `raw` already the canonical form of what it says?

    Run before the parse and reported in terms of bytes, because that is the
    only place three of these violations exist. The pretty-printed twin of a
    canonical file, a trailing newline, and `15.0` where the schema wants
    `15` all parse to exactly the document the happy path parses to — the
    fixture IS the canonicalization test (§13), and after `json.loads` there
    is nothing left to test. Returns the parsed document, or None if the
    bytes do not parse at all.
    """
    try:
        doc = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        # Ordered before the ValueError below because JSONDecodeError is one:
        # bytes that are not JSON at all and bytes that are two documents in
        # a trench coat arrive through the same `except`, and they are not
        # the same finding.
        fail(f"{label}: not JSON: {exc}", rule=RULE_PARSE)
        return None
    except ValueError as exc:  # _reject_duplicate_keys
        fail(f"{label}: not canonical JSON: {exc}", rule=RULE_DUPLICATE_KEY)
        return None

    for pointer in _non_nfc_strings(doc):
        fail(f"{label}: {pointer} is not NFC-normalized", rule=RULE_NFC)

    canonical = rfc8785.dumps(doc)
    if canonical != raw:
        # "These bytes are not their own canonical form" is true but leaves a
        # human diffing 1.4 kB of one-line JSON, so name the class where the
        # class is cheap to name. The `.json` fixtures are consciously exempt
        # from the newline-at-EOF convention (§13) — hence the first branch.
        why = (
            "leading or trailing whitespace, which JCS emits neither of"
            if raw.strip() != raw
            else "member order, insignificant whitespace, or a number "
            "spelling JCS collapses"
        )
        fail(
            f"{label}: bytes are not their own JCS canonical form — {why}",
            rule=RULE_JCS,
        )
    return doc


def check_family_canonical_bytes() -> None:
    """Every `.json` fixture on disk is canonical bytes, checked as bytes.

    F9: that sentence had gone false. It iterated EXAMPLES alone, and
    OUTPUT_ONLY_EXAMPLES had since removed `host_specific.json` from that set
    for a pairing reason — it is a produced artifact with no authored schema
    instance — which is nothing to do with its bytes. The induction the
    sentence rests on was gone with it.

    Repaired by restoring the claim rather than narrowing it: the union is
    iterated, so "every `.json` fixture on disk" is again literally what runs.
    Being output-only is a statement about where a file comes from, never a
    licence for it to be non-canonical.
    """
    for name in sorted(set(EXAMPLES) | OUTPUT_ONLY_EXAMPLES):
        if not name.endswith(".json"):
            continue
        path = EXAMPLE_DIR / name
        if not path.exists():
            continue  # load_happy_examples() reports the missing fixture
        try:
            raw = path.read_bytes()
        except OSError as exc:
            die(f"cannot read examples/{name}: {exc}")
        check_canonical_bytes(raw, f"examples/{name}")


BROKEN_README = BROKEN_DIR / "README.md"

# | 13 | `13-schema-version-bump` | `schema_version: 10`, one above the current 9 | schema (`const`) |
_README_ROW = re.compile(r"^\|\s*\d+\s*\|\s*`([^`]+)`\s*\|.*\|\s*(.+?)\s*\|\s*$")


# A backticked token inside a `schema (...)` parenthetical. Backticks are the
# notation for "this is a machine-checkable claim"; bare words beside one —
# the "pattern" in ``schema (`abs_path` pattern)``, the "def" in
# ``schema (`absent` def)`` — are prose that makes the row read as English.
_CLAIM = re.compile(r"`([^`]+)`")

# Populated by read_declared_classes(); consumed by check_declared_class().
claims: dict[str, frozenset[str]] = {}


def read_declared_classes() -> dict[str, str]:
    """Each fixture's declared rule class, read from examples/broken/README.md.

    That table is already where a reader looks to find out what catches a
    given case, and a table only a reader consults drifts from the code the
    day someone changes a rule. Reading it back makes the "Caught by" column
    load-bearing: a wrong cell is a lint failure, and so is a fixture with no
    row or a row with no fixture. It also means the declarations live next to
    the fixtures they describe rather than in a second list inside this file,
    which would be the same drift with an extra step.
    """
    if not BROKEN_README.is_file():
        fail(
            "examples/broken/README.md is missing — the negative fixtures "
            "declare nothing, so nothing can be checked against them",
            rule=RULE_HARNESS,
        )
        return {}
    declared: dict[str, str] = {}
    for line in BROKEN_README.read_text().splitlines():
        row = _README_ROW.match(line)
        if row is None:
            continue
        case, raw_cell = row.group(1), row.group(2)
        cell = raw_cell.replace("`", "")
        head = cell.split(" (", 1)[0]
        claimed = raw_cell
        if head in DETAILED_RULE_HEADS:
            # The class is the head and its parenthetical, backticked or not.
            # Only a backticked tail AFTER the closing parenthesis
            # (``family (ceremony) `approval-record` ``) is a claim; it is cut
            # before the membership test and kept as the claim.
            close = raw_cell.find(")")
            if close < 0:
                rule = cell
            else:
                head_part, claimed = raw_cell[: close + 1], raw_cell[close + 1 :]
                rule = " ".join(head_part.replace("`", "").split())
                if head_part.count("`") % 2:
                    # The class itself was backticked and its closing tick
                    # follows the parenthesis; it is not the start of a claim.
                    claimed = claimed.replace("`", "", 1)
        else:
            rule = head
        if head in (RULE_SCHEMA, *DETAILED_RULE_HEADS):
            claims[case] = frozenset(_CLAIM.findall(claimed))
        if rule not in RULE_CLASSES:
            fail(
                f"examples/broken/README.md: {case} is declared {raw_cell!r} "
                f"(class tested: {rule!r}), which "
                f"names no rule class this lint can emit ({sorted(RULE_CLASSES)})",
                rule=RULE_HARNESS,
            )
            continue
        if case in declared:
            fail(
                f"examples/broken/README.md: {case} has more than one row",
                rule=RULE_HARNESS,
            )
        declared[case] = rule
    return declared


def check_declared_class(
    label: str,
    case: str,
    declared: dict[str, str],
    found: list[Finding],
    overlays: frozenset[str] = frozenset(),
) -> bool:
    """Did the class this case declares actually fire?

    "Something objected" is the weaker claim the harness used to make, and
    it is weak in a way that matters: a fixture that rewrites a file another
    layer reads makes that layer object by construction, so a case could go
    on passing after the rule it exists to test was deleted.
    """
    want = declared.get(case)
    if want is None:
        fail(
            f"{label}: has no row in examples/broken/README.md — every fixture "
            "declares the class that must catch it",
            rule=RULE_HARNESS,
        )
        return False
    fired = sorted({finding.rule for finding in found})
    if want not in fired:
        fail(
            f"{label}: declares {want!r}, but the finding(s) came from {fired} — "
            "the rule this case exists to test did not fire",
            rule=RULE_HARNESS,
        )
        return False
    # A case that overlays no goal-file.json leaves the family's hashes and
    # applied result to its own fixtures, so a second `family (...)` finding
    # is a stale fixture, not noise by construction (52 and 53 carried a stale
    # baseline_sha256 for exactly that reason). A case that overlays
    # goal-file.json but not the rest of the family is exempt: the happy diff
    # and records no longer pair it. A case that overlays the whole family
    # (FAMILY_FILES) supplies both sides of every pairing itself, so it is
    # held to the same rule as one that overlays none (case 109).
    if want.startswith("family (") and (
        "goal-file.json" not in overlays or FAMILY_FILES <= overlays
    ):
        extra = sorted(
            {f.rule for f in found if f.rule.startswith("family (")} - {want}
        )
        if extra:
            fail(
                f"{label}: declares {want!r} but {extra} fired too, and the case "
                "overlays no goal-file.json or the whole family — an "
                "undeclared second family finding is a stale fixture",
                rule=RULE_HARNESS,
            )
            return False
    return check_declared_claim(label, case, want, found)


def check_declared_claim(
    label: str, case: str, want_rule: str, found: list[Finding]
) -> bool:
    """Is the backticked claim in the "Caught by" cell supported by what fired?

    The claim is read from a `schema (...)` parenthetical or from the backticked
    tail of a `family (...)` cell, and is compared with the evidence of the
    findings of the class the cell declares. For a `family (ceremony)` finding
    that evidence is the name of the approval record it was raised on, which is
    what lets a case say *which* of its accept/reject pair must carry it.

    The "Caught by" head has been executable since dddd31b; the parenthetical
    beside it was still prose, so `schema (`const`)` could sit on a case the
    `const` rule no longer touches and nothing would notice. It is the more
    specific half of the claim and was the unchecked one.

    Checked as *supported*, not as exhaustive: a cell naming one of several
    true causes passes, because on a failing `oneOf` every branch failed and
    picking the readable branch is the point. A cell naming something the
    validator never objected with does not pass.

    The limit that buys, measured rather than guessed: on case 24, swapping
    ``schema (`abs_path` pattern)`` for ``schema (`absent` pattern)`` stays
    green, because the service entry is a `oneOf` over present/absent and the
    absent branch really did fail too. Three other swaps do go red —
    `required`->`minLength`, `if/then`->`if/else`,
    `propertyNames`->`additionalProperties`. So this catches a cell that names
    a rule the validator never reached; it does not catch a cell that names
    the wrong sibling branch of a `oneOf` it did reach. Tightening that would
    mean ranking branch failures by relevance, which is a judgement the error
    does not carry.

    F6 narrowed the evidence sets those measurements were taken over, and the
    numbers moved a lot: case 43 from 5 admissible tokens to 2, case 34 from
    5 to 2, case 5 from 4 to 3, cases 24 and 27 from 10 each to 7. What the
    remaining width is made of is now almost entirely the `oneOf` looseness
    above — a service entry is a oneOf over present/absent, so both branches'
    causes are honestly reportable — rather than ancestor container defs that
    were on the path by construction.
    """
    want = claims.get(case)
    if want_rule == RULE_FAMILY_CEREMONY and not want:
        # Required for this class, not optional decoration. A ceremony finding
        # is raised on one of two records, and with no claim neither the
        # "supported" test nor the exclusivity test below runs, so the row
        # would pass whichever record fired (or both).
        fail(
            f"{label}: a `family (ceremony)` row must name, in a backticked "
            "tail, the record that carries the finding "
            "(`approval-record` or `approval-record-reject`)",
            rule=RULE_HARNESS,
        )
        return False
    if not want:
        return True
    evidence: set[str] = set()
    for finding in found:
        if finding.rule == want_rule:
            evidence |= finding.evidence
    unsupported = sorted(want - evidence)
    if unsupported:
        if want_rule == RULE_SCHEMA:
            fail(
                f"{label}: declares {', '.join(repr(u) for u in unsupported)}, "
                f"which the validator never objected with — it reported "
                f"{sorted(evidence) or 'nothing'}",
                rule=RULE_HARNESS,
            )
        else:
            fail(
                f"{label}: declares {sorted(want)}, but no {want_rule!r} finding "
                f"carried {', '.join(repr(u) for u in unsupported)} — that class "
                f"reported {sorted(evidence) or 'nothing'}",
                rule=RULE_HARNESS,
            )
        return False
    # A record claim is exclusive. The `schema` claim is only "supported"
    # (a failing oneOf honestly reports every branch), but a ceremony finding
    # sits on exactly the records whose asserted class differs from the
    # derived one: a derivation returning a value NEITHER record asserts
    # mismatches both, and a "supported" claim would stay green.
    if want_rule == RULE_FAMILY_CEREMONY and evidence != want:
        fail(
            f"{label}: declares {sorted(want)}, but the {want_rule!r} finding "
            f"fired on {sorted(evidence)} — the mirror record must stay silent",
            rule=RULE_HARNESS,
        )
        return False
    return True


def check_claim_selftest() -> None:
    """Pin check_declared_claim's own guards, which no corpus case can.

    A corpus case that went red on a guard would be a red lint, so a guard
    that fires only on a defect the corpus cannot contain is pinned here by
    feeding it the defect: a `family (ceremony)` row with no claim (F1), and
    a ceremony finding raised on both records, which the exclusivity test
    must refuse even though the claim is supported (F4). The control row
    keeps the test from passing because the function always says no.
    """
    case = "selftest"
    both = [
        Finding(RULE_FAMILY_CEREMONY, "a", frozenset({"approval-record"})),
        Finding(RULE_FAMILY_CEREMONY, "b", frozenset({"approval-record-reject"})),
    ]
    one = [both[0]]
    saved = dict(claims)
    try:
        for label, claim, found, expect in (
            ("control: one record, claimed", {"approval-record"}, one, True),
            ("ceremony row with no claim", set(), one, False),
            ("ceremony finding on both records", {"approval-record"}, both, False),
            ("claim names the silent record", {"approval-record-reject"}, one, False),
        ):
            claims[case] = frozenset(claim)
            with capture_findings(silent=True) as inner:
                got = check_declared_claim(label, case, RULE_FAMILY_CEREMONY, found)
            if got != expect or bool(inner) == expect:
                fail(
                    f"claim self-test {label!r}: check_declared_claim returned "
                    f"{got}, expected {expect}",
                    rule=RULE_HARNESS,
                )
    finally:
        claims.clear()
        claims.update(saved)


def check_class_coverage(declared: dict[str, str]) -> None:
    """Every rule class this lint can emit has at least one fixture behind it.

    The declarations make each case name its class; this asks the question
    from the other end. A class with no case is a layer whose rules could all
    be deleted without a red lint — the same hole the harness was targeted to
    close, one level up. Exemptions are CLASSES_WITHOUT_FIXTURES, and they
    are named there with their reason.
    """
    covered = set(declared.values())
    for rule in sorted(RULE_CLASSES - covered - CLASSES_WITHOUT_FIXTURES):
        fail(
            f"rule class {rule!r} has no negative fixture — every class this "
            "lint can emit needs at least one case, or an entry in "
            "CLASSES_WITHOUT_FIXTURES saying why it cannot have one",
            rule=RULE_HARNESS,
        )
    # The exemption list is the escape hatch, so it is held to being the
    # smallest one that works. Adding a covered class to it would otherwise
    # be the silent way to retire this check one class at a time — the same
    # move, one level up, that the declarations exist to stop.
    for rule in sorted(CLASSES_WITHOUT_FIXTURES & covered):
        fail(
            f"rule class {rule!r} is listed in CLASSES_WITHOUT_FIXTURES but "
            "does have a fixture — drop it from the exemption list",
            rule=RULE_HARNESS,
        )


def check_declaration_coverage(declared: dict[str, str], on_disk: set[str]) -> None:
    """A README row naming no fixture is a case someone deleted quietly."""
    for case in sorted(set(declared) - on_disk):
        fail(
            f"examples/broken/README.md: row {case!r} names no fixture on disk",
            rule=RULE_HARNESS,
        )


def check_byte_class_fixtures(declared: dict[str, str]) -> int:
    """Each examples/broken-bytes fixture must be refused at the byte layer.

    Deliberately narrower than check_negative_fixtures(): only the byte
    layer runs, so a case another layer would also reject still proves what
    it claims to prove. Four of the five need that narrowness for a blunter
    reason — run 44, 45, 46 and 48 through every other layer in this file
    and they produce zero findings between them, because each parses to
    exactly the document the happy path parses to. Nothing downstream of
    the parse can see them at all. The NFD path (47) is the one that does
    reach downstream, and only as an unexplained hash disagreement between
    the goal file and the diff that names it; the byte layer is what turns
    that into "this string is not NFC", which is why §2.1 puts NFC in the
    lint rather than leaving it to canonicalization.
    """
    if not BYTE_CLASS_DIR.is_dir():
        fail(
            "examples/broken-bytes/ is missing — the byte-class fixtures are gone",
            rule=RULE_HARNESS,
        )
        return 0
    cases = sorted(itertools.chain(BYTE_CLASS_DIR.glob("*.json"), BYTE_CLASS_DIR.glob("*.json.invalid")))
    if len(cases) != EXPECTED_BYTE_CLASS:
        fail(
            f"examples/broken-bytes/: expected {EXPECTED_BYTE_CLASS} cases, "
            f"found {len(cases)}", rule=RULE_HARNESS
        )
    caught = 0
    for case in cases:
        label = f"examples/broken-bytes/{case.name}"
        with capture_findings(silent=True) as case_findings:
            check_canonical_bytes(case.read_bytes(), label)
        if not case_findings:
            fail(
                f"{label}: was not caught (the byte layer accepted it)",
                rule=RULE_HARNESS,
            )
        elif check_declared_class(label, case.name, declared, case_findings):
            caught += 1
    return caught


def load_projector() -> Any | None:
    """Import tools/projector.py as a module.

    Not a package import: both files are `uv run --script` entry points with
    their own PEP-723 metadata, and tools/ is deliberately not importable. The
    projector is loaded by path so this lint runs the SAME code a device
    would, rather than a copy of its rules restated here — a restatement
    would be the second spelling that projector-reconciliation §9 (R22)
    names as the cost of a second implementation site.
    """
    if not PROJECTOR.is_file():
        fail(
            "tools/projector.py is missing — the projector goldens of §13 have "
            "nothing to invoke",
            rule=RULE_HARNESS,
        )
        return None
    spec = importlib.util.spec_from_file_location("tendcf_projector", PROJECTOR)
    if spec is None or spec.loader is None:  # pragma: no cover - import plumbing
        fail(f"cannot load {PROJECTOR.name} as a module", rule=RULE_HARNESS)
        return None
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - report, don't crash the lint
        fail(f"tools/projector.py failed to import: {exc}", rule=RULE_HARNESS)
        return None
    return module


def check_projector_golden(projector: Any, loaded: dict[str, Any]) -> bool:
    """project(goal-file.json) must be byte-equal to the checked-in golden.

    This is §13's "CI invokes the agent's own projector" made real; on Linux
    and macOS that projector is this one, promoted to `tendcf-validate`
    (architecture-DEFINITIVE-v3.md D45). The
    comparison is on BYTES, not on parsed equality: the projection is
    hash-bound on the approval record, so a reordering or a respelling that
    parses the same is still a different artifact from the one consented to.
    """
    goal = loaded.get("goal-file.json")
    if goal is None:
        return False
    if not GOLDEN.is_file():
        fail(
            "examples/host_specific.json is missing — there is no golden to "
            "compare the projection against",
            rule=RULE_HARNESS,
        )
        return False
    try:
        produced = projector.project(goal)
    except Exception as exc:  # noqa: BLE001 - a refusal here is a finding
        fail(
            f"project(examples/goal-file.json) raised {type(exc).__name__}: {exc}",
            rule=RULE_PROJECTION,
        )
        return False
    expected = GOLDEN.read_bytes()
    if produced != expected:
        fail(
            "project(examples/goal-file.json) does not match "
            f"examples/host_specific.json ({len(produced)} bytes produced, "
            f"{len(expected)} expected)",
            rule=RULE_PROJECTION,
        )
        return False
    stray = projector.validate_projection(expected)
    if stray:
        fail(
            f"examples/host_specific.json is itself refused: {stray[0]}",
            rule=RULE_PROJECTION,
        )
        return False
    return True


def check_projection_fixtures(projector: Any, declared: dict[str, str]) -> int:
    """Each examples/broken-projection/*.json must be refused as a projection.

    Raw bytes, like the byte-class fixtures and for the same reason: several
    of the N-series invariants (pretty-printing, a trailing newline, a float
    spelling) are invisible after a parse, so a fixture that went through
    json.loads first would prove nothing about them.

    Note what is NOT here. N-1 (structure must not change when only `state`
    flips) and N-11 (two runs agree) are properties of the projector over
    TWO inputs, not shapes a single projection can have, so they are checked
    in check_projector_properties() instead of pretending to be fixtures.
    """
    if not PROJECTION_DIR.is_dir():
        fail(
            "examples/broken-projection/ is missing — the projection "
            "negatives are gone",
            rule=RULE_HARNESS,
        )
        return 0
    cases = sorted(itertools.chain(PROJECTION_DIR.glob("*.json"), PROJECTION_DIR.glob("*.json.invalid")))
    if len(cases) != EXPECTED_PROJECTION:
        fail(
            f"examples/broken-projection/: expected {EXPECTED_PROJECTION} "
            f"cases, found {len(cases)}",
            rule=RULE_HARNESS,
        )
    caught = 0
    for case in cases:
        label = f"examples/broken-projection/{case.name}"
        with capture_findings(silent=True) as case_findings:
            for msg in projector.validate_projection(case.read_bytes()):
                fail(f"{label}: {msg}", rule=RULE_PROJECTION)
        if not case_findings:
            fail(
                f"{label}: was not caught (validate_projection accepted it)",
                rule=RULE_HARNESS,
            )
        elif check_declared_class(label, case.name, declared, case_findings):
            caught += 1
    return caught


def check_projector_properties(projector: Any, loaded: dict[str, Any]) -> None:
    """N-1 and N-11: the two invariants no single fixture can express.

    N-1 is the R21 tripwire made mechanical. Flipping one entry's `state`
    must change exactly that value and NOTHING ELSE — not the key structure,
    and not any other leaf. A projector that grew a tombstone branch would
    move the entry to a different container and fail here. N-11 is purity:
    same bytes in, same bytes out. Both are properties over two runs, which
    is precisely why they are checked and not fixtured — see
    check_projection_fixtures().

    F4: this compared _shape(), which erased every leaf value and reduced a
    list to its length, so a `state` branch could rewrite argv ORDER and the
    check saw two identical shapes. `goal-file.schema.json:101` calls that
    order semantic — "An array because order is meaning" — so a permutation
    is a different command, and N-1's whole subject is a value deciding
    output. The golden cannot cover the gap either: the example's only absent
    entry is `state`-only, so it has no argv to permute. The comparison is
    now the exact set of differing pointers, which must be the one `state`.
    """
    goal = loaded.get("goal-file.json")
    if goal is None:
        return

    try:
        if projector.project(goal) != projector.project(goal):
            fail(
                "project() is not deterministic — two runs over identical "
                "bytes disagreed",
                rule=RULE_PROJECTION,
            )
    except Exception as exc:  # noqa: BLE001
        fail(f"project() raised on the determinism check: {exc}", rule=RULE_PROJECTION)
        return

    services = (
        goal.get("domains", {})
        .get("supervision", {})
        .get("entries", {})
        .get("service", {})
    )
    present = sorted(
        eid for eid, body in services.items() if body.get("state") == "present"
    )
    if not present:
        fail(
            "goal-file.json has no present service — N-1 cannot be checked, "
            "so the tripwire is unguarded",
            rule=RULE_HARNESS,
        )
        return

    # N-1 state-flip tripwire on the v9 projection path (projector v11 runs
    # strict schema-valid tombstone validation before projection, which refuses
    # a synthetic absent service carrying present-only keys) PLUS a schema-valid
    # v11 scalar-flip N-1 tripwire on the live v11 goal file itself.
    v9_goal = copy.deepcopy(goal)
    v9_goal["schema_version"] = 9
    flipped_v9 = copy.deepcopy(v9_goal)
    target = present[0]
    flipped_v9["domains"]["supervision"]["entries"]["service"][target]["state"] = "absent"
    flipped_v11 = copy.deepcopy(goal)
    v11_svc = flipped_v11["domains"]["supervision"]["entries"]["service"][target]
    v11_svc["unit"]["launchd"]["keep_alive"] = not bool(v11_svc["unit"]["launchd"]["keep_alive"])
    try:
        before = json.loads(projector.project(v9_goal))
        after = json.loads(projector.project(flipped_v9))
        before_v11 = json.loads(projector.project(goal))
        after_v11 = json.loads(projector.project(flipped_v11))
    except Exception as exc:  # noqa: BLE001
        fail(f"project() raised on the N-1 flip: {exc}", rule=RULE_PROJECTION)
        return

    # N-8, the one N-series rule a fixture cannot express: expressing it as a
    # file means checking in a 5 MiB file. It is a property of the checker
    # over synthesised bytes instead, which is the same reason N-1 and N-11
    # are here. F8 listed this flag() site as unguarded; it is guarded now.
    oversized = b'{"vars":{"tendcf_service":{"x":{"pad":"'
    oversized += b"p" * projector.MAX_PROJECTION_BYTES + b'"}}}}'
    if not any("N-8" in f for f in projector.validate_projection(oversized)):
        fail(
            f"{len(oversized)} bytes of projection did not trip N-8 — past "
            f"{projector.MAX_PROJECTION_BYTES} CFEngine truncates the read and "
            "the whole CMDB load fails, so the ceiling is a refusal (E-9)",
            rule=RULE_PROJECTION,
        )

    container = projector.container_name("service")
    permitted = f"vars/{container}/{target}/state"
    differing = sorted(_differing_pointers(before, after))
    if differing != [permitted]:
        unexpected = [p for p in differing if p != permitted]
        detail = (
            f"it also changed {', '.join(unexpected)}"
            if unexpected
            else f"it did not change {permitted} at all"
        )
        fail(
            f"flipping {target} to absent must change {permitted} and nothing "
            f"else — {detail}. A value decided output beyond its own key, "
            "which is R21's tripwire (N-1)",
            rule=RULE_PROJECTION,
        )
    permitted_v11 = f"vars/{container}/{target}/unit/launchd/keep_alive"
    differing_v11 = sorted(_differing_pointers(before_v11, after_v11))
    if differing_v11 != [permitted_v11]:
        fail(
            f"v11 N-1 flip on {target} must change ONLY {permitted_v11}, got {differing_v11!r}",
            rule=RULE_PROJECTION,
        )

    # Issue #54: shell metacharacters proven inert in launchd ProgramArguments/
    # WorkingDirectory (XML-escaped by RenderHTMLContent, no shell) and systemd
    # ExecStart (double-quoted, no shell) must remain accepted and preserved
    # verbatim by project(), while control characters, bad interlock_argv
    # (leading backtick), and systemd quote breakout are refused.
    inert_args = ["/bin/echo", ";", "|", "&&", "`echo hi`", "<", ">", "&", "'s'"]
    launchd_meta = copy.deepcopy(goal)
    svc_meta = launchd_meta["domains"]["supervision"]["entries"]["service"][target]
    svc_meta["command"] = [*inert_args, '"q"']
    svc_meta["working_dir"] = "/tmp/dir;a|b&&c`d`<e>f"
    try:
        projected_launchd = json.loads(projector.project(launchd_meta))
    except Exception as exc:  # noqa: BLE001
        fail(
            f"project() refused inert metacharacters in launchd service: {exc}",
            rule=RULE_PROJECTION,
        )
    else:
        got_svc = projected_launchd["vars"][container][target]
        if got_svc["command"] != [*inert_args, '"q"'] or got_svc["working_dir"] != "/tmp/dir;a|b&&c`d`<e>f":
            fail(
                "project() altered inert metacharacters in launchd service",
                rule=RULE_PROJECTION,
            )

    systemd_meta = {
        "domains": {
            "supervision": {
                "entries": {
                    "service": {
                        "tendcf.meta.service": {
                            "bundle": "meta",
                            "command": inert_args,
                            "run_as": "nobody",
                            "state": "present",
                            "unit": {
                                "systemd": {
                                    "enabled": False,
                                    "restart": "no",
                                    "wanted_by": "multi-user.target",
                                }
                            },
                            "working_dir": "/",
                        }
                    }
                }
            }
        }
    }
    try:
        projected_systemd = json.loads(projector.project(systemd_meta))
    except Exception as exc:  # noqa: BLE001
        fail(
            f"project() refused inert metacharacters in systemd service: {exc}",
            rule=RULE_PROJECTION,
        )
    else:
        if projected_systemd["vars"][container]["tendcf.meta.service"]["command"] != inert_args:
            fail(
                "project() altered inert metacharacters in systemd service",
                rule=RULE_PROJECTION,
            )

    # Issue #54 R1: negative property assertions covering projector hardening
    # beyond single-fault fixtures (interlock argv & pre_action shape, systemd
    # command[0] prefixes/trailing slash/relative path, systemd arg hazards,
    # systemd working_dir/run_as/restart/wanted_by, and non-\n control chars +
    # XML 1.0 noncharacters U+FFFE/U+FFFF in both values and keys).
    def assert_refused(label: str, doc: dict[str, Any]) -> None:
        try:
            projector.project(doc)
        except projector.ProjectionRefused:
            return
        fail(
            f"project() unexpectedly accepted {label} (issue #54)",
            rule=RULE_PROJECTION,
        )

    def make_interlock_goal(pre_action: Any) -> dict[str, Any]:
        return {
            "domains": {
                "supervision": {
                    "entries": {
                        "interlock": {
                            "guard-one": {
                                "blocks": "enclosing-bundle",
                                "bundle": "meta",
                                "defines_class": "guard_ok",
                                "pre_action": pre_action,
                                "report": True,
                                "state": "present",
                            }
                        }
                    }
                }
            }
        }

    for il_label, bad_pa in (
        ("relative interlock command[0]", {"command": ["true"], "expect_exit": 0, "timeout_seconds": 5}),
        ("whitespace in interlock arg", {"command": ["/usr/bin/true", "a b"], "expect_exit": 0, "timeout_seconds": 5}),
        ("non-dict pre_action", ["not-a-dict"]),
        ("missing pre_action.command", {"expect_exit": 0, "timeout_seconds": 5}),
    ):
        assert_refused(il_label, make_interlock_goal(bad_pa))

    def make_systemd_goal(**overrides: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "bundle": "meta",
            "command": ["/usr/bin/sleep", "1"],
            "run_as": "nobody",
            "state": "present",
            "unit": {
                "systemd": {
                    "enabled": False,
                    "restart": "no",
                    "wanted_by": "multi-user.target",
                }
            },
            "working_dir": "/",
        }
        for k, v in overrides.items():
            if k in ("enabled", "restart", "wanted_by"):
                entry["unit"]["systemd"][k] = v
            else:
                entry[k] = v
        return {"domains": {"supervision": {"entries": {"service": {"tendcf.meta.service": entry}}}}}

    for sd_label, ov in (
        ("systemd command backslash", {"command": ["/usr/bin/sleep", "a\\b"]}),
        ("systemd command $", {"command": ["/usr/bin/sleep", "$HOME"]}),
        ("systemd command %", {"command": ["/usr/bin/sleep", "%n"]}),
        ("systemd command[0] leading |", {"command": ["|/usr/bin/id"]}),
        ("systemd command[0] leading +", {"command": ["+/usr/bin/id"]}),
        ("systemd command[0] leading !", {"command": ["!/usr/bin/id"]}),
        ("systemd command[0] leading ;", {"command": [";/usr/bin/id"]}),
        ("systemd command[0] trailing /", {"command": ["/usr/bin/"]}),
        ("systemd command[0] bare /", {"command": ["/"]}),
        ("systemd command[0] relative", {"command": ["sleep", "1"]}),
        ("systemd working_dir trailing \\", {"working_dir": "/srv\\"}),
        ("systemd working_dir % specifier", {"working_dir": "/srv/%u"}),
        ("systemd run_as trailing \\", {"run_as": "nobody\\"}),
        ("systemd run_as numeric 0", {"run_as": "0"}),
        ("systemd run_as %u", {"run_as": "%u"}),
        ("systemd restart trailing \\", {"restart": "always\\"}),
        ("systemd wanted_by trailing \\", {"wanted_by": "multi-user.target\\"}),
        ("systemd wanted_by whitespace/%n", {"wanted_by": "multi-user.target %n"}),
    ):
        assert_refused(sd_label, make_systemd_goal(**ov))

    for cc_label, bad_ch in (
        ("BEL \\x07 in launchd command", "\x07"),
        ("CR \\r in launchd command", "\r"),
        ("DEL \\x7f in launchd command", "\x7f"),
        ("U+FFFE nonchar in launchd command", "\ufffe"),
        ("U+FFFF nonchar in launchd command", "\uffff"),
    ):
        g_cc = copy.deepcopy(goal)
        g_cc["domains"]["supervision"]["entries"]["service"][target]["command"] = [
            "/bin/echo",
            f"x{bad_ch}y",
        ]
        assert_refused(cc_label, g_cc)

    for key_label, bad_ch in (
        ("BEL \\x07 in key", "\x07"),
        ("U+FFFE nonchar in key", "\ufffe"),
    ):
        g_k = copy.deepcopy(goal)
        g_k["domains"]["supervision"]["entries"]["service"][target][f"k{bad_ch}"] = "v"
        assert_refused(key_label, g_k)


def _differing_pointers(before: Any, after: Any, path: str = "") -> list[str]:
    """Every pointer at which two documents disagree.

    Deliberately reports the pointer rather than a diff of values: N-1's
    question is *where* a value reached, not what it became, and a message
    naming a path is one a reader can go look at. A container whose type or
    length changed is reported at the container, not exploded into a pointer
    per child, so a moved entry reads as one finding.
    """
    here = path or "<root>"
    if type(before) is not type(after):
        return [here]
    if isinstance(before, dict):
        if before.keys() != after.keys():
            return [here]
        out: list[str] = []
        for key in before:
            out += _differing_pointers(
                before[key], after[key], f"{path}/{key}" if path else key
            )
        return out
    if isinstance(before, list):
        if len(before) != len(after):
            return [here]
        out = []
        for i, (b, a) in enumerate(zip(before, after, strict=False)):
            out += _differing_pointers(b, a, f"{path}/{i}" if path else str(i))
        return out
    return [] if before == after else [here]


def load_schemas() -> tuple[dict[str, dict], Registry]:
    schemas: dict[str, dict] = {}
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        try:
            schemas[path.name] = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            die(f"cannot read {path.relative_to(REPO)}: {exc}")

    registry: Registry = Registry()
    for name, schema in schemas.items():
        if "$id" not in schema:
            die(f"schema/{name} has no $id — relative $refs cannot resolve without one")
        registry = registry.with_resource(
            schema["$id"], Resource.from_contents(schema)
        )
    return schemas, registry


def check_schemas_valid(schemas: dict[str, dict]) -> None:
    for name, schema in schemas.items():
        try:
            Draft202012Validator.check_schema(schema)
        except Exception as exc:  # noqa: BLE001 - surface whatever it says
            fail(
                f"schema/{name} is not a valid JSON Schema 2020-12: {exc}",
                rule=RULE_SCHEMA_META,
            )


def check_pairing(schemas: dict[str, dict]) -> None:
    """Every schema has a fixture and every fixture a schema, from the disk.

    EXAMPLES alone cannot enforce this: a schema nobody adds to it is simply
    never looked at, so the pairing rule would hold only as long as whoever
    added the schema remembered. Reading both directories closes that.
    """
    on_disk_schemas = {p.name for p in SCHEMA_DIR.glob("*.schema.json")}
    on_disk_examples = {p.name for p in EXAMPLE_DIR.glob("*.yml")} | {
        p.name for p in EXAMPLE_DIR.glob("*.json")
    }
    paired_schemas = {schema_name for schema_name, _ in EXAMPLES.values()}

    for name in sorted(on_disk_schemas - paired_schemas - DEFINITION_ONLY_SCHEMAS):
        fail(
            f"schema/{name} has no example: add one to examples/ and register the "
            "pair in EXAMPLES, or list it in DEFINITION_ONLY_SCHEMAS if it holds "
            "only shared $defs", rule=RULE_PAIRING
        )
    for name in sorted(paired_schemas - on_disk_schemas):
        fail(
            f"EXAMPLES pairs against schema/{name}, which does not exist",
            rule=RULE_PAIRING,
        )
    for name in sorted(on_disk_examples - set(EXAMPLES) - OUTPUT_ONLY_EXAMPLES):
        fail(
            f"examples/{name} is paired with no schema — register it in EXAMPLES, "
            "or list it in OUTPUT_ONLY_EXAMPLES if it is a produced artifact "
            "rather than an authored instance",
            rule=RULE_PAIRING,
        )
    for name in sorted(OUTPUT_ONLY_EXAMPLES - on_disk_examples):
        fail(
            f"OUTPUT_ONLY_EXAMPLES names examples/{name}, which does not exist",
            rule=RULE_PAIRING,
        )
    for name in sorted(OUTPUT_ONLY_EXAMPLES & set(EXAMPLES)):
        fail(
            f"examples/{name} is both output-only and paired in EXAMPLES — "
            "one or the other",
            rule=RULE_PAIRING,
        )
    for name in sorted(DEFINITION_ONLY_SCHEMAS - on_disk_schemas):
        fail(
            f"DEFINITION_ONLY_SCHEMAS names schema/{name}, which does not exist",
            rule=RULE_PAIRING,
        )
    for name in sorted(DEFINITION_ONLY_SCHEMAS & paired_schemas):
        fail(
            f"schema/{name} is both definition-only and paired with an example",
            rule=RULE_PAIRING,
        )


BRANCH_LOCATORS = {"then": "if/then", "else": "if/else", "not": "if/not"}

# Keywords that, appearing as a step in a schema_path, name the RULE being
# applied rather than a way of navigating into a subschema. `propertyNames` is
# the case that forces this: a bad domain key reports
# `pattern` at `['properties','domains','propertyNames','pattern']`, so the
# rule a reader would name is one step above the keyword jsonschema hands
# back. `properties` and `additionalProperties` are deliberately absent —
# they are navigation on nearly every path, and admitting them would let a
# cell claim `additionalProperties` for almost any failure.
#
# F6(b): `items` was here and belongs with them, not with `contains`. It says
# only "this went through an array", which is navigation into a subschema and
# not a rule that rejected anything — ``schema (`items`)`` passed on case 5,
# whose actual cause is a macOS service missing its required `launchd` block.
# `prefixItems` and `contains` stay: those DO reject (a tuple position's
# schema, an at-least-one-match requirement) rather than merely descend.
APPLICATORS = frozenset(
    {
        "propertyNames",
        "patternProperties",
        "contains",
        "prefixItems",
        "dependentSchemas",
        "dependentRequired",
        "unevaluatedProperties",
        "unevaluatedItems",
    }
)


def _refs_along(root: Any, path: list[Any]) -> set[str]:
    """The `$defs` names a failure passed through, read off the RAW schema.

    jsonschema resolves `$ref` before reporting, so an error that is really
    "this violates the `abs_path` definition" arrives naming only `pattern`,
    and one that is really "a tombstone may carry nothing but `state`"
    arrives naming only `additionalProperties`. Those keywords are true and
    useless: they are what D16(a) rules out, a message that cannot be
    resolved without a human going and reading the schema.

    The names are still in the schema document, so walk that alongside the
    error's schema_path and return the INNERMOST `$ref` stepped through —
    the definition that actually carries the failing keyword. This is what
    lets examples/broken/README.md keep saying `abs_path` — a claim a reader
    can act on — instead of degrading to `pattern` to stay checkable.

    F6(a): this collected every name stepped through, so every ancestor
    container def was claimable too. Case 43 (`timeout_seconds: 30.5`)
    admitted `state_domain`, `state_entries` and `interlock_map` alongside
    the `type` that actually fired, and ``schema (`state_domain`)`` passed —
    a cell saying nothing whatever about why a float was rejected. An
    ancestor is on the path by construction, so admitting it is the same
    objection APPLICATORS raises against `properties`: true of nearly
    everything, and therefore evidence for nothing.

    Sub-errors keep their own innermost def, because collect() calls this
    once per error with that error's own path. A failing `oneOf` therefore
    still offers each branch's definition, which is the documented looseness
    check_declared_claim() relies on.
    """
    node, last = root, None
    if not isinstance(root, dict):
        return set()
    for step in path:
        if isinstance(node, dict) and "$ref" in node:
            target = node["$ref"]
            # Only local `#/$defs/...` refs resolve here; a cross-document ref
            # would need the registry, and no cell names one.
            if target.startswith("#/$defs/"):
                last = target.rsplit("/", 1)[-1]
                node = root.get("$defs", {}).get(last, node)
        try:
            node = node[step]
        except (KeyError, IndexError, TypeError):
            return {last} if last else set()
    if isinstance(node, dict) and node.get("$ref", "").startswith("#/$defs/"):
        last = node["$ref"].rsplit("/", 1)[-1]
    return {last} if last else set()


def schema_evidence(error: Any, root: Any) -> frozenset[str]:
    """Everything the README's parenthetical is allowed to claim about `error`.

    Includes the sub-errors of a failing `oneOf`: when a oneOf fails, every
    branch failed, so naming any branch's cause is honest. That is deliberate
    looseness, and it is the reason a cell is checked for being *supported*
    rather than for being the single best description.
    """
    found: set[str] = set()

    def collect(err: Any, prefix: list[Any]) -> None:
        full = prefix + list(err.schema_path)
        if err.validator is not None:
            found.add(str(err.validator))
        for step in full:
            if isinstance(step, str) and step in BRANCH_LOCATORS:
                found.add(BRANCH_LOCATORS[step])
            if isinstance(step, str) and step in APPLICATORS:
                found.add(step)
        found.update(_refs_along(root, full))
        for sub in err.context or []:
            collect(sub, full)

    collect(error, [])
    return frozenset(found)


def error_location(error: Any) -> str:
    """Where a schema violation is, in whichever coordinate space still has it.

    jsonschema drops the instance path for a boolean subschema: `descend()`
    short-circuits on `schema is False` and yields the error without
    appending the property it descended through, so a violation that is
    genuinely about one field arrives with `error.path == []`. Case 57
    measures it — `refused` under the `else` branch of
    approval-record.schema.json's refused-iff-reject rule reports
    `path=[]`, `schema_path=['else', 'properties']` — and the finding then
    named the offending value but nowhere at all.

    `error.schema_path` survives that, so it is added when the instance
    path is empty. Added, not substituted, and labelled: an instance path
    and a schema path are different coordinate spaces, and a reader who
    took `else/properties` for a field name in the document would be worse
    off than with the bare `<root>` this replaces. `<root>` alone remains
    the answer when both are empty.
    """
    where = "/".join(str(p) for p in error.path)
    if where:
        return where
    schema_where = "/".join(str(p) for p in error.schema_path)
    return f"<root> (schema {schema_where})" if schema_where else "<root>"


def validate(instance: Any, schema: dict, registry: Registry, label: str) -> None:
    validator = Draft202012Validator(
        schema, registry=registry, format_checker=FormatChecker()
    )
    for error in sorted(validator.iter_errors(instance), key=lambda e: list(e.path)):
        fail(
            f"{label}: {error_location(error)}: {error.message}",
            rule=RULE_SCHEMA,
            evidence=schema_evidence(error, schema),
        )


# row_type -> the $defs branch of report-row.schema.json that describes it.
ROW_TYPES = {
    "promise_outcome": "promise_outcome",
    "domain_coverage": "domain_coverage_row",
    "device_convergence": "device_convergence",
}


def validate_row(row: Any, schema: dict, registry: Registry, label: str) -> None:
    """Validate one reporting row against the branch its row_type names.

    Validating against the bare oneOf works but reports only "is not valid
    under any of the given schemas", which is the kind of error D16(a) rules
    out for the compiler — resolution needs a human, so the message has to
    say what is wrong and where. Discriminating first buys a field pointer.
    """
    row_type = row.get("row_type") if isinstance(row, dict) else None
    branch = ROW_TYPES.get(row_type)
    if branch is None:
        fail(
            f"{label}: row_type {row_type!r} is not one of {sorted(ROW_TYPES)}",
            rule=RULE_DISCRIMINATOR,
        )
        return
    validate(
        row,
        {"$ref": f"{schema['$id']}#/$defs/{branch}"},
        registry,
        f"{label} ({row_type})",
    )


def load_happy_examples() -> dict[str, Any]:
    loaded: dict[str, Any] = {}
    for example_name in EXAMPLES:
        path = EXAMPLE_DIR / example_name
        if not path.exists():
            fail(
                f"examples/{example_name} is missing — the schema has no fixture",
                rule=RULE_PAIRING,
            )
            continue
        loaded[example_name] = load_any(path)
    return loaded


def validate_loaded(
    loaded: dict[str, Any],
    schemas: dict[str, dict],
    registry: Registry,
    *,
    label_prefix: str = "examples",
) -> None:
    for example_name, (schema_name, is_sequence) in EXAMPLES.items():
        if example_name not in loaded:
            continue
        data = loaded[example_name]
        schema = schemas.get(schema_name)
        label = f"{label_prefix}/{example_name}"
        if schema is None:
            fail(
                f"schema/{schema_name} is missing (needed by {label})",
                rule=RULE_PAIRING,
            )
            continue
        if is_sequence:
            if not isinstance(data, list):
                fail(f"{label}: expected a sequence of rows", rule=RULE_SCHEMA)
                continue
            for i, row in enumerate(data):
                if schema_name == "report-row.schema.json":
                    validate_row(row, schema, registry, f"{label}[{i}]")
                else:
                    validate(row, schema, registry, f"{label}[{i}]")
        else:
            validate(data, schema, registry, label)
    check_cross_file(loaded)
    for goal_file in GOAL_FILES:
        check_goal_file_cross_file(loaded, goal_file)
    # Every layer runs over every case, including the family layer over a
    # case that rewrites the goal file it reads. That used to be gated: the
    # family layer stood down whenever `goal-file.json` was the overlaid
    # file, because otherwise its hash disagreement — inevitable, and about
    # nothing the case claims — would let cases 13-43 pass on the wrong
    # rule, leaving every §10 schema rule deletable without a red lint. The
    # gate bought that at the price of an asymmetry: an overlaid BASELINE
    # did not stand the layer down (52 and 53 need it live), so a schema
    # negative written as a broken baseline would have been masked exactly
    # the way 13-43 would have been.
    #
    # Declared classes make the gate unnecessary in both directions. A case
    # now has to be caught by the class it names, so the family layer's
    # noise on a schema case is noise the assertion ignores, and there is no
    # longer a file whose position in the family makes it the wrong place to
    # write a negative.
    check_goal_file_family(loaded)
    check_approval_roles(loaded)


def check_approval_roles(loaded: dict[str, Any]) -> None:
    """Who may sign what, read off the examples (operator ruling R5, PR 75).

    JSON Schema cannot compare two members of one document, let alone two
    documents, so the signer-role rules that CAN be checked statically are
    checked here, against the baseline's trust entries (the device's current
    trust root): the host key never signs or is covered; per-change records
    and enrollments are signed by an `owner` key; an application is signed by
    a `covered-signer` key that the grant names (in developer mode the grant
    is the source of trust, but an owner key is never an application signer
    or a covered signer in either mode; the application's `enrollment_nonce`
    names the grant's enrollment, R10); an active
    enrollment lists its covered signers in ascending byte order, each a
    `covered-signer` key unless developer mode is on, and never an owner
    key or the host. Replay, generation and precedence are device state and
    stay enforcement-time rules (approval-record.schema.json).
    """
    baseline = loaded.get("goal-file-baseline.json")
    try:
        advisor = baseline["domains"]["device-trust"]["entries"]["advisor-key"]
    except (KeyError, TypeError):
        return  # no readable trust root: the schema layers already object
    if not isinstance(advisor, dict):
        return
    role_of = {
        key: entry.get("role")
        for key, entry in advisor.items()
        if isinstance(entry, dict) and entry.get("state") == "present"
    }
    docs = {
        name: loaded[name]
        for name in APPROVAL_EXAMPLES
        if isinstance(loaded.get(name), dict)
    }

    def key_ok(value: Any) -> bool:
        return isinstance(value, str) and re.fullmatch(r"ed25519:[0-9a-f]{64}", value) is not None

    # A record the schema already refuses (missing or malformed key, empty
    # covered_signers) is the schema layer's finding, not a second one here.
    def usable(rec: dict[str, Any]) -> bool:
        covered = rec.get("covered_signers")
        grant = rec.get("grant_id")
        return (
            key_ok(rec.get("signer"))
            and key_ok(rec.get("host"))
            and (grant is None or (isinstance(grant, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", grant) is not None))
            and (covered is None or (isinstance(covered, list) and bool(covered) and all(key_ok(k) for k in covered)))
        )

    enrollment = docs.get("approval-enrollment.json") or {}
    enrollment = enrollment if usable(enrollment) else {}
    for name, rec in docs.items():
        if not usable(rec):
            continue
        label = name.removesuffix(".json")
        kind, signer, host = rec.get("record_kind"), rec.get("signer"), rec.get("host")
        if signer == host:
            fail(
                f"{label}: signer is the device's own host key — the software "
                "the gate constrains holds that key, so it never signs consent",
                rule=RULE_APPROVAL_ROLES,
            )
            continue
        if kind in ("per-change", "standing-enrollment"):
            if role_of.get(signer) != "owner":
                fail(
                    f"{label}: a {kind} record is signed by an `owner` key of "
                    f"the trust root; {signer!r} is "
                    f"{role_of.get(signer, 'not an entry')!r}",
                    rule=RULE_APPROVAL_ROLES,
                )
        elif kind == "standing-application":
            grant = (
                enrollment
                if enrollment.get("grant_id") == rec.get("grant_id")
                and enrollment.get("grant_state") == "active"
                else None
            )
            if grant is None:
                if not enrollment:
                    continue  # the enrollment is malformed: the schema layer's finding
                fail(
                    f"{label}: grant_id {rec.get('grant_id')!r} names no active "
                    "enrollment among the examples — an application is checked "
                    "against the grant it relies on",
                    rule=RULE_APPROVAL_ROLES,
                )
                continue
            developer = grant.get("developer_mode") is True
            if role_of.get(signer) == "owner":
                fail(
                    f"{label}: an application is never signed by an `owner` "
                    "key, in developer mode or out of it",
                    rule=RULE_APPROVAL_ROLES,
                )
            elif not developer and role_of.get(signer) != "covered-signer":
                fail(
                    f"{label}: an application is signed by a `covered-signer` "
                    f"key of the trust root; {signer!r} is "
                    f"{role_of.get(signer, 'not an entry')!r}",
                    rule=RULE_APPROVAL_ROLES,
                )
            if signer not in (grant.get("covered_signers") or []) and role_of.get(signer) != "owner":
                fail(
                    f"{label}: signer {signer!r} is not in the grant's covered_signers",
                    rule=RULE_APPROVAL_ROLES,
                )
            bound, issued = rec.get("enrollment_nonce"), grant.get("nonce")
            if (
                isinstance(bound, str)
                and isinstance(issued, str)
                and re.fullmatch(r"[^\n]{1,128}", bound) is not None
                and bound != issued
            ):
                fail(
                    f"{label}: enrollment_nonce does not name the grant's "
                    "enrollment (R10): an application is bound to the "
                    "enrollment instance it relies on",
                    rule=RULE_APPROVAL_ROLES,
                )
        if kind == "standing-enrollment" and rec.get("grant_state") == "active":
            covered = rec.get("covered_signers") or []
            if host in covered:
                fail(
                    f"{label}: the host key is listed in covered_signers",
                    rule=RULE_APPROVAL_ROLES,
                )
            if covered != sorted(covered):
                fail(
                    f"{label}: covered_signers is not in ascending byte order — "
                    "one grant, one spelling",
                    rule=RULE_APPROVAL_ROLES,
                )
            for key in covered:
                if role_of.get(key) == "owner":
                    fail(
                        f"{label}: covered signer {key!r} is an `owner` key of "
                        "the trust root; an owner key is never covered, in "
                        "developer mode or out of it",
                        rule=RULE_APPROVAL_ROLES,
                    )
            if rec.get("developer_mode") is False:
                for key in covered:
                    if key != host and role_of.get(key) not in ("covered-signer", "owner"):
                        fail(
                            f"{label}: covered signer {key!r} is "
                            f"{role_of.get(key, 'not an entry')!r} in the trust "
                            "root; outside developer mode it must be a "
                            "`covered-signer` entry",
                            rule=RULE_APPROVAL_ROLES,
                        )


def check_negative_fixtures(
    happy: dict[str, Any],
    schemas: dict[str, dict],
    registry: Registry,
    declared: dict[str, str],
) -> int:
    """Each examples/broken/<case>/ overlay must be rejected, by its own rule.

    Overlay files replace the happy-path document of the same name; the rest
    of the Site Model stays as in examples/. Silence on the expected failures
    — a negative fixture that the lint accepts is the finding, and so is one
    caught by a class other than the one its README row declares.
    """
    if not BROKEN_DIR.is_dir():
        fail(
            f"examples/broken/ is missing — all {EXPECTED_BROKEN} negatives are gone",
            rule=RULE_HARNESS,
        )
        return 0
    cases = sorted(p for p in BROKEN_DIR.iterdir() if p.is_dir())
    if len(cases) != EXPECTED_BROKEN:
        fail(
            f"examples/broken/: expected {EXPECTED_BROKEN} cases, found {len(cases)}",
            rule=RULE_HARNESS,
        )
    caught = 0
    for case in cases:
        overlays = sorted(case.glob("*.yml")) + sorted(case.glob("*.json"))
        if not overlays:
            fail(
                f"examples/broken/{case.name}: no overlay .yml/.json",
                rule=RULE_HARNESS,
            )
            continue
        loaded = {name: copy.deepcopy(doc) for name, doc in happy.items()}
        for overlay in overlays:
            if overlay.name not in EXAMPLES:
                fail(
                    f"examples/broken/{case.name}: {overlay.name} is not a Site Model file",
                    rule=RULE_HARNESS,
                )
                continue
            loaded[overlay.name] = load_any(overlay)
        label = f"examples/broken/{case.name}"
        with capture_findings(silent=True) as case_findings:
            validate_loaded(loaded, schemas, registry, label_prefix=label)
        if not case_findings:
            fail(
                f"{label}: was not caught "
                "(lint accepted a deliberately broken fixture)",
                rule=RULE_HARNESS,
            )
        elif check_declared_class(
            label,
            case.name,
            declared,
            case_findings,
            frozenset(overlay.name for overlay in overlays),
        ):
            caught += 1
    return caught


def check_cross_file(loaded: dict[str, Any]) -> None:
    services_doc = loaded.get("services.yml") or {}
    roles_doc = loaded.get("roles.yml") or {}
    writers_doc = loaded.get("launchd-writers.yml") or {}

    domains = set((services_doc.get("domains") or {}).keys())
    bundles: dict[str, dict] = services_doc.get("bundles") or {}
    services: list[dict] = services_doc.get("services") or []
    roles = set((roles_doc.get("roles") or {}).keys())

    # --- launchd writer prefixes and exact labels --------------------------
    writer_keys: list[str] = []
    seen_writer_keys: set[str] = set()
    for writer in writers_doc.get("writers") or []:
        if not isinstance(writer, dict):
            continue
        has_prefix = "prefix" in writer
        has_label = "label" in writer
        if has_prefix == has_label:
            continue  # schema catches missing or both-present
        key = writer["prefix"] if has_prefix else writer["label"]
        if not isinstance(key, str) or not key:
            continue
        if key in seen_writer_keys:
            fail(
                f"launchd-writers: {key!r} declared twice — one writer per prefix or exact label",
                rule=RULE_CROSS_FILE,
            )
        seen_writer_keys.add(key)
        writer_keys.append(key)
        w_writer = writer.get("writer")
        if has_prefix and w_writer == "tendcf-install":
            pass  # schema oneOf already forbids writer: tendcf-install on prefix
        elif unit_key_covers(key.lower(), RESERVED_LAUNCHD_UNIT) and not (
            has_label and key == RESERVED_LAUNCHD_UNIT and w_writer == "tendcf-install"
        ):
            fail(
                f"launchd-writers: {key!r} (writer {w_writer!r}) covers "
                f"{RESERVED_LAUNCHD_UNIT!r} (case-insensitively), which is reserved "
                f"exclusively for exact label {RESERVED_LAUNCHD_UNIT!r} with writer 'tendcf-install'",
                rule=RULE_CROSS_FILE,
            )
        elif has_label and w_writer == "tendcf-install" and key != RESERVED_LAUNCHD_UNIT:
            fail(
                f"launchd-writers: exact label {key!r} carries writer 'tendcf-install', "
                "which names exactly one launchd label, org.tendcf.execd",
                rule=RULE_CROSS_FILE,
            )

    # Overlapping prefixes or an exact label under a prefix puts two writers
    # over one namespace, which is the hazard this file exists to remove.
    for index, first in enumerate(writer_keys):
        for second in writer_keys[index + 1 :]:
            if first != second and unit_keys_overlap(first, second):
                fail(
                    f"launchd-writers: {first!r} and {second!r} overlap — "
                    "two writers over one label namespace",
                    rule=RULE_CROSS_FILE,
                )

    # --- bundles -----------------------------------------------------------
    interlock_ids: set[str] = set()
    for bundle_name, bundle in bundles.items():
        domain = bundle.get("domain")
        if domain not in domains:
            fail(
                f"services: bundle {bundle_name} names unknown domain {domain!r}",
                rule=RULE_CROSS_FILE,
            )
        for interlock in bundle.get("interlocks") or []:
            iid = interlock.get("id")
            if iid in interlock_ids:
                fail(
                    f"services: interlock id {iid!r} declared twice",
                    rule=RULE_CROSS_FILE,
                )
            interlock_ids.add(iid)

    # --- services ----------------------------------------------------------
    names: set[str] = set()
    for service in services:
        name = service.get("name", "<unnamed>")
        if name in names:
            fail(
                f"services: service name {name!r} declared twice",
                rule=RULE_CROSS_FILE,
            )
        names.add(name)

        if service.get("domain") not in domains:
            fail(
                f"services: {name} names unknown domain {service.get('domain')!r}",
                rule=RULE_CROSS_FILE,
            )
        if service.get("bundle") not in bundles:
            fail(
                f"services: {name} names unknown bundle {service.get('bundle')!r}",
                rule=RULE_CROSS_FILE,
            )

        role = service.get("role")
        if role is not None and role not in roles:
            fail(
                f"services: {name} names unknown role {role!r} (roles.yml)",
                rule=RULE_CROSS_FILE,
            )

        launchd_cfg = service.get("launchd")
        label = launchd_cfg.get("label") if isinstance(launchd_cfg, dict) else None
        if isinstance(label, str):
            if label.lower() == RESERVED_LAUNCHD_UNIT or _is_reserved_systemd_service_id(label):
                fail(
                    f"services: {name} launchd label {label!r} targets reserved "
                    "installer-owned unit (owned exclusively by 'tendcf-install') "
                    "and cannot be declared as a service",
                    rule=RULE_CROSS_FILE,
                )
            else:
                matched = [k for k in writer_keys if unit_key_covers(k, label)]
                if not matched:
                    fail(
                        f"services: {name} launchd label {label!r} falls under no declared "
                        "writer prefix or exact label (launchd-writers.yml) — this is the two-writers rail",
                        rule=RULE_CROSS_FILE,
                    )
        launchd_domain = launchd_cfg.get("domain") if isinstance(launchd_cfg, dict) else None
        if launchd_domain in ("user-gui", "user-background") and service.get("runs_as") == "root":
            fail(
                f"services: {name} sets launchd.domain {launchd_domain!r} with runs_as 'root' — "
                "root cf-agent skips user-* domains and non-root cf-agent refuses run_as 'root', "
                "so the entry can never converge",
                rule=RULE_CROSS_FILE,
            )

        systemd_cfg = service.get("systemd")
        systemd_unit = systemd_cfg.get("unit") if isinstance(systemd_cfg, dict) else None
        if isinstance(systemd_unit, str) and (
            _is_reserved_systemd_service_id(systemd_unit)
            or systemd_unit.lower() == RESERVED_LAUNCHD_UNIT
        ):
            fail(
                f"services: {name} systemd unit {systemd_unit!r} targets reserved "
                "installer-owned unit (owned exclusively by 'tendcf-install') "
                "and cannot be declared as a service",
                rule=RULE_CROSS_FILE,
            )

    for service in services:
        for target in service.get("depends_on") or []:
            if target not in names:
                fail(
                    f"services: {service.get('name')} depends_on unknown service {target!r}",
                    rule=RULE_CROSS_FILE,
                )

    # --- roles -------------------------------------------------------------
    for role_name, role in (roles_doc.get("roles") or {}).items():
        main = role.get("main")
        backups = role.get("backups") or []
        peers = role.get("peers") or []
        if main in backups:
            fail(
                f"roles: {role_name} lists its main host {main!r} as its own backup",
                rule=RULE_CROSS_FILE,
            )
        overlap = set(backups) & set(peers)
        if overlap:
            fail(
                f"roles: {role_name} lists {sorted(overlap)} as both backup and peer — "
                "a peer is explicitly not a candidate for main", rule=RULE_CROSS_FILE
            )

    # --- site.lock (site-lock.json) ----------------------------------------
    site_lock = loaded.get("site-lock.json")
    if isinstance(site_lock, dict):
        lock_inputs = site_lock.get("inputs")
        if isinstance(lock_inputs, dict):
            seen_ns: dict[str, str] = {}
            for input_name, entry in sorted(lock_inputs.items()):
                if not isinstance(entry, dict):
                    continue
                url = entry.get("url")
                if isinstance(url, str):
                    url_err = _site_lock_url_error(url)
                    if url_err is not None:
                        fail(
                            f"site-lock: input {input_name!r} invalid url {url!r}: {url_err}",
                            rule=RULE_CROSS_FILE,
                        )
                ref = entry.get("ref")
                if isinstance(ref, str):
                    ref_err = _site_lock_ref_error(ref)
                    if ref_err is not None:
                        fail(
                            f"site-lock: input {input_name!r} invalid ref {ref!r}: {ref_err}",
                            rule=RULE_CROSS_FILE,
                        )
                rev = entry.get("rev")
                tree = entry.get("tree")
                if (
                    isinstance(rev, str)
                    and isinstance(tree, str)
                    and len(rev) in (40, 64)
                    and len(tree) in (40, 64)
                    and len(rev) != len(tree)
                ):
                    fail(
                        f"site-lock: input {input_name!r} mixes rev ({len(rev)} hex) "
                        f"and tree ({len(tree)} hex) hash lengths",
                        rule=RULE_CROSS_FILE,
                    )
                ns = entry.get("namespace")
                if isinstance(ns, str):
                    if ns in seen_ns:
                        fail(
                            f"site-lock: duplicate namespace {ns!r} declared by inputs "
                            f"{seen_ns[ns]!r} and {input_name!r}",
                            rule=RULE_CROSS_FILE,
                        )
                    else:
                        seen_ns[ns] = input_name

    # --- site-trust-root.json ----------------------------------------------
    trust_root = loaded.get("site-trust-root.json")
    if isinstance(trust_root, dict):
        tr_tendcf = trust_root.get("tendcf")
        if isinstance(tr_tendcf, dict):
            tr_url = tr_tendcf.get("url")
            if isinstance(tr_url, str):
                url_err = _site_lock_url_error(tr_url)
                if url_err is not None:
                    fail(
                        f"site-trust-root: invalid tendcf.url {tr_url!r}: {url_err}",
                        rule=RULE_CROSS_FILE,
                    )
            tr_branches = tr_tendcf.get("branches")
            if isinstance(tr_branches, list):
                for br in tr_branches:
                    if isinstance(br, str):
                        ref_err = _site_lock_ref_error(br)
                        if ref_err is not None:
                            fail(
                                f"site-trust-root: invalid tendcf branch {br!r}: {ref_err}",
                                rule=RULE_CROSS_FILE,
                            )
        c_keys = trust_root.get("ceremony_keys")
        a_keys = trust_root.get("attestation_keys")
        if isinstance(c_keys, list) and isinstance(a_keys, list):
            overlap = sorted(set(k for k in c_keys if isinstance(k, str)) & set(k for k in a_keys if isinstance(k, str)))
            if overlap:
                fail(
                    f"site-trust-root: ceremony_keys and attestation_keys must be disjoint (overlap: {overlap!r})",
                    rule=RULE_CROSS_FILE,
                )

    # --- ceremony-marker.json -----------------------------------------------
    ceremony_doc = loaded.get("ceremony-marker.json")
    if isinstance(ceremony_doc, dict):
        cm_repo = ceremony_doc.get("site_repo")
        if isinstance(cm_repo, str):
            url_err = _site_lock_url_error(cm_repo)
            if url_err is not None:
                fail(
                    f"ceremony-marker: invalid site_repo {cm_repo!r}: {url_err}",
                    rule=RULE_CROSS_FILE,
                )
        cm_issued = ceremony_doc.get("issued_at")
        cm_expires = ceremony_doc.get("expires_at")
        if isinstance(cm_issued, str) and isinstance(cm_expires, str) and cm_expires <= cm_issued:
            fail(
                f"ceremony-marker: expires_at {cm_expires!r} must be strictly after issued_at {cm_issued!r}",
                rule=RULE_CROSS_FILE,
            )

    # --- branch-protection-attestation.json ---------------------------------
    bp_doc = loaded.get("branch-protection-attestation.json")
    if isinstance(bp_doc, dict):
        bp_repo = bp_doc.get("repo")
        if isinstance(bp_repo, str):
            url_err = _site_lock_url_error(bp_repo)
            if url_err is not None:
                fail(
                    f"branch-protection-attestation: invalid repo {bp_repo!r}: {url_err}",
                    rule=RULE_CROSS_FILE,
                )

    # --- first-release-bootstrap.json ---------------------------------------
    fb_doc = loaded.get("first-release-bootstrap.json")
    if isinstance(fb_doc, dict):
        for fld in ("site_repo", "tendcf_url"):
            val = fb_doc.get(fld)
            if isinstance(val, str):
                url_err = _site_lock_url_error(val)
                if url_err is not None:
                    fail(
                        f"first-release-bootstrap: invalid {fld} {val!r}: {url_err}",
                        rule=RULE_CROSS_FILE,
                    )
        fb_branch = fb_doc.get("tendcf_branch")
        if isinstance(fb_branch, str):
            ref_err = _site_lock_ref_error(fb_branch)
            if ref_err is not None:
                fail(
                    f"first-release-bootstrap: invalid tendcf_branch {fb_branch!r}: {ref_err}",
                    rule=RULE_CROSS_FILE,
                )

    # --- import-verdicts.json ----------------------------------------------
    verdicts_doc = loaded.get("import-verdicts.json")
    if isinstance(verdicts_doc, dict):
        vmap = verdicts_doc.get("verdicts")
        if isinstance(vmap, dict):
            for key, entry in sorted(vmap.items()):
                if not isinstance(entry, dict):
                    continue
                tree_val = entry.get("tree")
                if isinstance(tree_val, str) and tree_val != key:
                    fail(
                        f"import-verdicts: key {key!r} does not match entry.tree {tree_val!r}",
                        rule=RULE_CROSS_FILE,
                    )
                override = entry.get("ceremony_override")
                if isinstance(override, dict):
                    bound_tree = override.get("bound_tree")
                    if isinstance(bound_tree, str) and bound_tree != key:
                        fail(
                            f"import-verdicts: entry {key!r} ceremony_override.bound_tree "
                            f"{bound_tree!r} does not match entry tree",
                            rule=RULE_CROSS_FILE,
                        )

    # --- job-a-manifest.json -----------------------------------------------
    jam_doc = loaded.get("job-a-manifest.json")
    if isinstance(jam_doc, dict):
        jam_repo = jam_doc.get("site_repo")
        if isinstance(jam_repo, str):
            url_err = _site_lock_url_error(jam_repo)
            if url_err is not None:
                fail(f"job-a-manifest: invalid site_repo {jam_repo!r}: {url_err}", rule=RULE_CROSS_FILE)
        arts = jam_doc.get("artifacts")
        if isinstance(arts, dict):
            if "targets/policy-tree.tar" not in arts:
                fail("job-a-manifest: missing required artifact 'targets/policy-tree.tar'", rule=RULE_CROSS_FILE)
            if not any(k.endswith(".goal.json") for k in arts):
                fail("job-a-manifest: must include at least one '*.goal.json' artifact", rule=RULE_CROSS_FILE)

    # --- job-b-prime-approval.json -----------------------------------------
    jbp_doc = loaded.get("job-b-prime-approval.json")
    if isinstance(jbp_doc, dict):
        jbp_repo = jbp_doc.get("site_repo")
        if isinstance(jbp_repo, str):
            url_err = _site_lock_url_error(jbp_repo)
            if url_err is not None:
                fail(f"job-b-prime-approval: invalid site_repo {jbp_repo!r}: {url_err}", rule=RULE_CROSS_FILE)
        jbp_issued = jbp_doc.get("issued_at")
        jbp_expires = jbp_doc.get("expires_at")
        if isinstance(jbp_issued, str) and isinstance(jbp_expires, str) and jbp_expires <= jbp_issued:
            fail(
                f"job-b-prime-approval: expires_at {jbp_expires!r} must be strictly after issued_at {jbp_issued!r}",
                rule=RULE_CROSS_FILE,
            )

    def _check_unique_tuf_sig_keyids(doc: dict[str, Any], label: str) -> None:
        sigs = doc.get("signatures")
        if isinstance(sigs, list):
            seen: set[str] = set()
            for entry in sigs:
                if isinstance(entry, dict) and isinstance(entry.get("keyid"), str):
                    kid = entry["keyid"]
                    if kid in seen:
                        fail(f"{label}: duplicate signature keyid {kid!r}", rule=RULE_CROSS_FILE)
                    seen.add(kid)

    # --- tuf-root.json -----------------------------------------------------
    tuf_root_doc = loaded.get("tuf-root.json")
    if isinstance(tuf_root_doc, dict):
        _check_unique_tuf_sig_keyids(tuf_root_doc, "tuf-root")
        signed = tuf_root_doc.get("signed")
        if isinstance(signed, dict):
            keys_map = signed.get("keys")
            roles_map = signed.get("roles")
            if isinstance(keys_map, dict):
                for kid, kobj in sorted(keys_map.items()):
                    if isinstance(kobj, dict) and isinstance(kobj.get("keyval"), dict):
                        pub = kobj["keyval"].get("public")
                        if isinstance(pub, str) and kid != f"ed25519:{pub}":
                            fail(
                                f"tuf-root: keyid {kid!r} must equal 'ed25519:' + keyval.public",
                                rule=RULE_CROSS_FILE,
                            )
            if isinstance(roles_map, dict) and isinstance(keys_map, dict):
                for rname, rspec in sorted(roles_map.items()):
                    if not isinstance(rspec, dict):
                        continue
                    rkids = rspec.get("keyids")
                    rthresh = rspec.get("threshold")
                    if isinstance(rkids, list):
                        for rk in rkids:
                            if isinstance(rk, str) and rk not in keys_map:
                                fail(
                                    f"tuf-root: role {rname!r} references undeclared keyid {rk!r}",
                                    rule=RULE_CROSS_FILE,
                                )
                        if isinstance(rthresh, int) and not isinstance(rthresh, bool) and rthresh > len(rkids):
                            fail(
                                f"tuf-root: role {rname!r} threshold {rthresh} exceeds len(keyids) {len(rkids)}",
                                rule=RULE_CROSS_FILE,
                            )
                root_spec = roles_map.get("root")
                root_kids = set(root_spec.get("keyids", ())) if isinstance(root_spec, dict) else set()
                for online_role in ("targets", "snapshot", "timestamp"):
                    ospec = roles_map.get(online_role)
                    if isinstance(ospec, dict):
                        overlap = sorted(root_kids.intersection(ospec.get("keyids", ())))
                        if overlap:
                            fail(
                                f"tuf-root: root keys must be disjoint from {online_role!r} (overlap: {overlap!r})",
                                rule=RULE_CROSS_FILE,
                            )

    # --- tuf-targets.json --------------------------------------------------
    tuf_tgt_doc = loaded.get("tuf-targets.json")
    if isinstance(tuf_tgt_doc, dict):
        _check_unique_tuf_sig_keyids(tuf_tgt_doc, "tuf-targets")
        signed = tuf_tgt_doc.get("signed")
        if isinstance(signed, dict):
            tmap = signed.get("targets")
            if isinstance(tmap, dict):
                if "targets/policy-tree.tar" not in tmap:
                    fail("tuf-targets: missing required target 'targets/policy-tree.tar'", rule=RULE_CROSS_FILE)
                if not any(k.endswith(".goal.json") for k in tmap):
                    fail("tuf-targets: must include at least one '*.goal.json' target", rule=RULE_CROSS_FILE)
            custom = signed.get("custom")
            if isinstance(custom, dict):
                if custom.get("release_number") != signed.get("version"):
                    fail(
                        f"tuf-targets: custom.release_number ({custom.get('release_number')!r}) "
                        f"must equal signed.version ({signed.get('version')!r})",
                        rule=RULE_CROSS_FILE,
                    )
                srepo = custom.get("site_repo")
                if isinstance(srepo, str):
                    url_err = _site_lock_url_error(srepo)
                    if url_err is not None:
                        fail(f"tuf-targets: invalid custom.site_repo {srepo!r}: {url_err}", rule=RULE_CROSS_FILE)
                backend = custom.get("signer_backend")
                spath = custom.get("signer_path")
                bg = custom.get("break_glass")
                allowed_paths = {
                    "ci-env-secret": {"job-b-ci", "break-glass"},
                    "hardware-token": {"token-verify-job-b-prime", "token-local-rerun", "break-glass"},
                    "unix-user": {"unix-user-local", "break-glass"},
                }
                if isinstance(backend, str) and isinstance(spath, str) and backend in allowed_paths:
                    if spath not in allowed_paths[backend]:
                        fail(
                            f"tuf-targets: signer_path {spath!r} incompatible with signer_backend {backend!r}",
                            rule=RULE_CROSS_FILE,
                        )
                if isinstance(bg, bool) and isinstance(spath, str) and bg != (spath == "break-glass"):
                    fail(
                        f"tuf-targets: break_glass ({bg}) must match signer_path == 'break-glass' ({spath!r})",
                        rule=RULE_CROSS_FILE,
                    )
                if bg is True:
                    if custom.get("ceremony_marker_id") is None:
                        fail("tuf-targets: break_glass release requires non-null ceremony_marker_id", rule=RULE_CROSS_FILE)
                elif bg is False:
                    if custom.get("job_a_run_id") is None or custom.get("job_b_prime_run_id") is None:
                        fail(
                            "tuf-targets: non-break-glass release requires non-null job_a_run_id and job_b_prime_run_id",
                            rule=RULE_CROSS_FILE,
                        )

    # --- tuf-snapshot.json & tuf-timestamp.json ----------------------------
    for tname in ("tuf-snapshot.json", "tuf-timestamp.json"):
        tdoc = loaded.get(tname)
        if isinstance(tdoc, dict):
            _check_unique_tuf_sig_keyids(tdoc, tname[:-5])


_SITE_LOCK_URL_RE = re.compile(
    r"^https://[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*"
    r"(?::[1-9][0-9]{0,4})?"
    r"/(?:[^\s/?#\u0000-\u001f\u007f\ufffe\uffff]+)"
    r"(?:/[^\s/?#\u0000-\u001f\u007f\ufffe\uffff]+)*\Z"
)
_SITE_LOCK_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z"
)
_SITE_LOCK_REF_FORBIDDEN_RE = re.compile(r"[\s~^:?*\[\\\u0000-\u001f\u007f\ufffe\uffff]")


def _site_lock_url_error(url: str) -> str | None:
    """Validate HTTPS repository URL authority/port/path (mirrors compiler/tendcf/lockfile.py)."""
    if not url.startswith("https://") or len(url) < 10 or len(url) > 2048:
        return "must be an https:// URL (10..2048 chars)"
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) in (0x7F, 0xFFFE, 0xFFFF) for ch in url):
        return "contains whitespace or control/noncharacter code points"
    if not _SITE_LOCK_URL_RE.match(url):
        return "violates strict HTTPS authority/port/path grammar (no userinfo, empty/zero-padded port, query, fragment, or '//')"
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "malformed URL syntax"
    if parsed.scheme != "https":
        return "scheme must be https"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return "userinfo is forbidden in repository URLs"
    if parsed.query or parsed.fragment or "?" in url or "#" in url:
        return "query and fragment are forbidden in repository URLs"
    try:
        port = parsed.port
    except ValueError:
        return "invalid port number"
    if port is not None and not (1 <= port <= 65535):
        return "port must be in 1..65535"
    host = parsed.hostname
    if not host or len(host) > 253 or not _SITE_LOCK_HOST_RE.match(host):
        return "invalid hostname authority"
    if not parsed.path.startswith("/") or parsed.path == "/" or "//" in parsed.path:
        return "path must contain non-empty repository path segments without '//'"
    segments = parsed.path.lstrip("/").split("/")
    if any(not seg or seg in (".", "..") for seg in segments):
        return "path must not contain empty, '.', or '..' segments"
    return None


def _site_lock_ref_error(ref: str) -> str | None:
    """Validate Git refname per `git check-ref-format` (mirrors compiler/tendcf/lockfile.py)."""
    if not ref or len(ref) > 256:
        return "must be 1..256 chars"
    if _SITE_LOCK_REF_FORBIDDEN_RE.search(ref):
        return "contains forbidden git ref characters"
    if ref == "@" or ref.startswith("-") or ref.startswith("/") or ref.endswith("/") or ref.endswith("."):
        return "violates git ref boundary rules"
    if ".." in ref or "//" in ref or "@{" in ref:
        return "contains forbidden git ref sequence ('..', '//', or '@{')"
    for part in ref.split("/"):
        if not part or part.startswith(".") or part.endswith(".lock"):
            return f"invalid git ref component {part!r}"
    return None


# A template key (`getty@.service`) names the instances of one template.
# schema-v5-dpkg-reconciliation-2026-11-02.md §2.2(1).
# `\Z`, not `$`: Python's `$` matches before a trailing newline (issue #55).
UNIT_TEMPLATE = re.compile(r"^(.+@)\.(service|socket|timer|path)\Z")


def unit_key_covers(key: str, name: str) -> bool:
    """Does the unit-writer `key` cover the unit named `name`?

    A prefix key covers every name that starts with it; an exact key covers
    that name; a template key also covers the instances of its template
    (`getty@.service` covers `getty@tty1.service`, never `getty@.service`
    spelled with an empty instance). Not interchangeable with
    unit_keys_overlap(): this one matches a service against a claim, that
    one compares two claims.
    """
    if key.endswith("*"):
        return name.startswith(key[:-1])
    if name == key:
        return True
    template = UNIT_TEMPLATE.match(key)
    if template:
        anchor, suffix = template.group(1), "." + template.group(2)
        return (
            name.startswith(anchor)
            and name.endswith(suffix)
            and len(name) > len(anchor) + len(suffix)
        )
    return False


def unit_keys_overlap(a: str, b: str) -> bool:
    """Do two unit-writer claims name a common unit by their literal text?

    Two prefixes overlap when one is a prefix of the other; a prefix and an
    exact key when the key starts with the prefix; two exact keys only when
    equal. `foo.service` and `foo.service.*` are disjoint: the star stands
    for text after the dot, and the exact name ends at `service`. Literal
    overlap says nothing about aliases, package contents or layered
    configuration; that is the device's job (§3).
    """
    a_star, b_star = a.endswith("*"), b.endswith("*")
    if a_star and b_star:
        return a[:-1].startswith(b[:-1]) or b[:-1].startswith(a[:-1])
    if a_star:
        return b.startswith(a[:-1])
    if b_star:
        return unit_keys_overlap(b, a)
    return a == b


def check_unit_claim_selftest() -> None:
    """Pin unit_key_covers and unit_keys_overlap against the §2.2(2) table.

    There is no tests/**/*.py harness for the lint, so the truth table of the
    spec lives here, run before any fixture. Both directions of every pair.
    """
    overlap_table = (
        ("foo.service", "foo.service.*", False),
        ("foo.*", "foo.bar.*", True),
        ("foo-*", "foo-bar.service", True),
        ("foo-*", "foo-w@.service", True),
        ("fo-*", "foo@.service", False),
        ("foo.service", "foo.socket", False),
        ("foo@.service", "foo@.socket", False),
        ("foo@.service", "foo.service", False),
        ("tendcf.canary.*", "tendcf-execd.service", False),
        ("org.tendcf.*", "org.tendcf.execd", True),
        ("com.tendcf.example.*", "org.tendcf.execd", False),
        ("org.tendcf.execd", "org.tendcf.execd", True),
        ("org.tendcf.execd", "org.tendcf.other", False),
    )
    for a, b, want in overlap_table:
        for x, y in ((a, b), (b, a)):
            if unit_keys_overlap(x, y) != want:
                fail(
                    f"unit-claim self-test: unit_keys_overlap({x!r}, {y!r}) "
                    f"is not {want}",
                    rule=RULE_HARNESS,
                )
    covers_table = (
        ("tendcf-w@.service", "tendcf-w@1.service", True),
        ("tendcf-w@.service", "tendcf-w@.service", True),
        ("tendcf-w@.service", "tendcf-w@.socket", False),
        ("tendcf-w@.service", "tendcf-w@1.socket", False),
        ("getty@.service", "getty@tty1.service", True),
        ("foo.service", "foo.service", True),
        ("foo.service", "foo.service.x", False),
        ("foo.*", "foo.service", True),
        ("foo.service.*", "foo.service", False),
        ("foo-*", "foo-w@1.service", True),
        ("org.tendcf.execd", "org.tendcf.execd", True),
        ("org.tendcf.execd", "org.tendcf.execd.sub", False),
        ("org.tendcf.*", "org.tendcf.execd", True),
        ("tendcf-*", "tendcf-execd.service", True),
        ("tendcf-*", "tendcf-execd.timer", True),
        ("tendcf-execd.*", "tendcf-execd.service", True),
        ("tendcf-execd.timer", "tendcf-execd.timer", True),
        ("tendcf.canary.*", "tendcf-execd.service", False),
        ("com.tendcf.example.*", "com.tendcf.example.tailscaled", True),
        ("getty@.service\n", "getty@tty1.service", False),
        ("getty@.service", "getty@tty1.service\n", False),
    )
    for key, name, want in covers_table:
        if unit_key_covers(key, name) != want:
            fail(
                f"unit-claim self-test: unit_key_covers({key!r}, {name!r}) is not {want}",
                rule=RULE_HARNESS,
            )


def check_goal_file_cross_file(loaded: dict[str, Any], name: str) -> None:
    """Cross-entry rules goal-file.schema.json cannot express alone.

    The goal file has no separate Site Model to check against — domain,
    bundle, and writer-prefix facts all live inside the one document, at
    its map-of-maps shape, so this mirrors check_cross_file()'s Site
    Model rules rather than sharing code with it (reconciliation §13).
    """
    goal_file = loaded.get(name)
    if not isinstance(goal_file, dict):
        return
    label = name.removesuffix(".json")
    domains: dict[str, Any] = goal_file.get("domains") or {}

    # (domain, key, writer) for every unit-writer entry, the present and
    # absent service ids each domain declares, and every unit-package id.
    keys: list[tuple[str, str, str | None]] = []
    seen_keys: set[str] = set()
    seen_packages: dict[str, str] = {}
    service_ids_by_domain: dict[str, list[str]] = {}
    tombstones_by_domain: dict[str, list[str]] = {}
    bundles_in_use: set[str] = set()

    for domain_name, domain in domains.items():
        if not isinstance(domain, dict):
            continue
        entries = domain.get("entries") or {}
        for service_id, service in (entries.get("service") or {}).items():
            if not isinstance(service, dict):
                continue
            if service.get("state") == "present":
                service_ids_by_domain.setdefault(domain_name, []).append(service_id)
                bundle = service.get("bundle")
                if bundle:
                    bundles_in_use.add(bundle)
            elif service.get("state") == "absent":
                tombstones_by_domain.setdefault(domain_name, []).append(service_id)
        for key, writer_entry in (entries.get("unit-writer") or {}).items():
            if key in seen_keys:
                fail(
                    f"{label}: unit-writer key {key!r} declared twice",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            seen_keys.add(key)
            writer = writer_entry.get("writer") if isinstance(writer_entry, dict) else None
            keys.append((domain_name, key, writer))
        # Package ids are unique across domains (§2.2(3)), on the model of
        # the unit-writer duplicate rule above. Not covered by that rule: a
        # package id and a unit name never collide in the key space.
        for package in entries.get("unit-package") or {}:
            if package in seen_packages:
                fail(
                    f"{label}: unit-package {package!r} declared in both "
                    f"{seen_packages[package]!r} and {domain_name!r}",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            seen_packages.setdefault(package, domain_name)

    # --- every interlock's bundle is used by >= 1 present service ----------
    for domain_name, domain in domains.items():
        if not isinstance(domain, dict):
            continue
        entries = domain.get("entries") or {}
        for interlock_id, interlock in (entries.get("interlock") or {}).items():
            bundle = interlock.get("bundle") if isinstance(interlock, dict) else None
            if bundle not in bundles_in_use:
                fail(
                    f"{label}: domains/{domain_name}/entries/interlock/{interlock_id} "
                    f"bundle {bundle!r} is used by no present service",
                    rule=RULE_GOAL_CROSS_FILE,
                )

    # --- no two unit-writer keys overlap (one unit-name namespace) ---------
    # §2.2(1): literal overlap, not startswith. An exact name beside a prefix
    # that merely shares its stem (`foo.service` / `foo.service.*`) is fine;
    # an exact name or template under a prefix (`tendcf.canary.service` under
    # `tendcf.canary.*`, `foo-w@.service` under `foo-*`) is two writers over
    # one namespace. Equal keys are the duplicate rule's, reported once there.
    all_keys = [k for _, k, _ in keys]
    for index, first in enumerate(all_keys):
        for second in all_keys[index + 1 :]:
            if first != second and unit_keys_overlap(first, second):
                fail(
                    f"{label}: unit-writer keys {first!r} and {second!r} overlap — "
                    "two writers over one namespace",
                    rule=RULE_GOAL_CROSS_FILE,
                )

    # --- comprehensive-domain services fall under a cfengine writer --------
    for domain_name, domain in domains.items():
        if not isinstance(domain, dict) or domain.get("coverage") != "comprehensive":
            continue
        domain_keys = [(k, w) for d, k, w in keys if d == domain_name]
        for service_id in service_ids_by_domain.get(domain_name, []):
            matched = [(k, w) for k, w in domain_keys if unit_key_covers(k, service_id)]
            if not matched:
                fail(
                    f"{label}: domains/{domain_name}/entries/service/{service_id} "
                    "falls under no declared unit-writer key — the two-writers rail, "
                    "applied to the goal file", rule=RULE_GOAL_CROSS_FILE
                )
            elif not any(w == "cfengine" for _, w in matched):
                fail(
                    f"{label}: domains/{domain_name}/entries/service/{service_id} "
                    "falls under a unit-writer key whose writer is not cfengine",
                    rule=RULE_GOAL_CROSS_FILE,
                )

    # --- a tombstone in the projecting domain falls under a cfengine writer --
    # (schema-v5-dpkg-reconciliation-2026-11-02.md §2.2(4), S0.) Any coverage:
    # `not-yet-migrated` admits entries too, and the adapter does not look at
    # coverage. `supervision` is the one projecting domain
    # (tools/projector.py PROJECTING_DOMAIN); the adapter's teardown checks
    # neither coverage nor writer, so a `state: absent` here is an actuated
    # removal of whatever the id names. launchd has no existence gate at all:
    # a plist is a plain file whoever wrote it, so this rule is the only
    # guard on that path (policy/tendcf_services.cf's `isplain` is systemd
    # only). A cfengine claim is necessary, not sufficient: see the doc's §7
    # item 3 (a vendor fragment behind the removed file).
    supervision_keys = [(k, w) for d, k, w in keys if d == "supervision"]
    for service_id in tombstones_by_domain.get("supervision", []):
        matched = [(k, w) for k, w in supervision_keys if unit_key_covers(k, service_id)]
        if not any(w == "cfengine" for _, w in matched):
            fail(
                f"{label}: domains/supervision/entries/service/{service_id} is a "
                "tombstone under no cfengine unit-writer key — a tombstone "
                "removes what its id names, and only a unit this writer rendered "
                "may be removed",
                rule=RULE_GOAL_CROSS_FILE,
            )

    # --- one unit identity is not present in one domain and absent in another --
    # (§1 R5, §3.1.) The detector judges one unit namespace per host (R3c), so
    # a present entry in one domain and a tombstone for the same id in
    # another contradict each other, and neither the same-domain coverage
    # rules above nor the schema sees across domains. Identity is the id
    # spelling: no lint can know aliases.
    for service_id in sorted({i for ids in service_ids_by_domain.values() for i in ids}):
        present_in = [d for d, ids in service_ids_by_domain.items() if service_id in ids]
        absent_in = [d for d, ids in tombstones_by_domain.items() if service_id in ids]
        if present_in and absent_in:
            fail(
                f"{label}: service {service_id!r} is present in domain "
                f"{present_in[0]!r} and a tombstone in domain {absent_in[0]!r} — "
                "one unit, two contradictory states",
                rule=RULE_GOAL_CROSS_FILE,
            )

    # --- the device's own host key is never a trust-root entry --------------
    # advisor_key_map (goal-file.schema.json): the software the gate
    # constrains holds that key, so it must never be an owner or covered key.
    own_key = goal_file.get("host")
    advisor_map = (
        ((domains.get("device-trust") or {}).get("entries") or {}).get("advisor-key")
    )
    if isinstance(own_key, str) and isinstance(advisor_map, dict) and own_key in advisor_map:
        fail(
            f"{label}: the device's own host key {own_key!r} is an `advisor-key` "
            "entry — the software the gate constrains must not hold trust-root authority",
            rule=RULE_GOAL_CROSS_FILE,
        )

    # --- reserved installer-owned service/tombstone ids (all supervisors) ---
    # Enforced unconditionally across every supervisor (launchd, systemd,
    # runit, nixos, or missing/unknown) and every domain so no service or
    # tombstone entry can target tendcf's own installer-owned scheduler units.
    for domain_name, ids in service_ids_by_domain.items():
        for service_id in ids:
            if service_id.lower() == RESERVED_LAUNCHD_UNIT:
                fail(
                    f"{label}: domains/{domain_name}/entries/service/{service_id} "
                    f"targets {RESERVED_LAUNCHD_UNIT!r} (case-insensitively), which is "
                    "reserved exclusively for 'tendcf-install' and cannot be managed as a service",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            elif _is_reserved_systemd_service_id(service_id):
                fail(
                    f"{label}: domains/{domain_name}/entries/service/{service_id} "
                    f"targets reserved systemd installer unit ({RESERVED_SYSTEMD_UNIT!r} / "
                    "bare stem or companion unit), which is reserved exclusively for "
                    "'tendcf-install' and cannot be managed as a service",
                    rule=RULE_GOAL_CROSS_FILE,
                )
    for domain_name, ids in tombstones_by_domain.items():
        for service_id in ids:
            if service_id.lower() == RESERVED_LAUNCHD_UNIT:
                fail(
                    f"{label}: domains/{domain_name}/entries/service/{service_id} "
                    f"tombstones {RESERVED_LAUNCHD_UNIT!r} (case-insensitively), which is "
                    "reserved exclusively for 'tendcf-install' and cannot be removed by cfengine",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            elif _is_reserved_systemd_service_id(service_id):
                fail(
                    f"{label}: domains/{domain_name}/entries/service/{service_id} "
                    f"tombstones reserved systemd installer unit ({RESERVED_SYSTEMD_UNIT!r} / "
                    "bare stem or companion unit), which is reserved exclusively for "
                    "'tendcf-install' and cannot be removed by cfengine",
                    rule=RULE_GOAL_CROSS_FILE,
                )

    # --- launchd user-* domains cannot pair with run_as: "root" -------------
    # Root cf-agent skips user-gui/user-background entries (Q1) and non-root
    # cf-agent refuses run_as != running user (including "root"), so the
    # combination can never converge on any host.
    for domain_name, domain in domains.items():
        if not isinstance(domain, dict):
            continue
        entries = domain.get("entries") or {}
        for service_id, service in (entries.get("service") or {}).items():
            if not isinstance(service, dict) or service.get("state") != "present":
                continue
            unit = service.get("unit")
            launchd_unit = unit.get("launchd") if isinstance(unit, dict) else None
            ld_domain = launchd_unit.get("domain") if isinstance(launchd_unit, dict) else None
            if ld_domain in ("user-gui", "user-background") and service.get("run_as") == "root":
                fail(
                    f"{label}: domains/{domain_name}/entries/service/{service_id} "
                    f"sets unit.launchd.domain {ld_domain!r} with run_as 'root' — "
                    "root cf-agent skips user-* domains and non-root cf-agent refuses "
                    "run_as 'root', so the entry can never converge",
                    rule=RULE_GOAL_CROSS_FILE,
                )

    # --- `tendcf-install` names tendcf's own unit and nothing else ----------
    # §2.2(5), extended to launchd in schema v8 (issue #99). Runit and launchd
    # `.*` prefixes reject `tendcf-install` in schema (goal-file.schema.json
    # allOf), and this rule does not duplicate those rejections, so the schema
    # and cross-file cases discriminate.
    supervisor = (
        ((domains.get("device-trust") or {}).get("entries") or {})
        .get("supervisor", {})
        .get("host", {})
        .get("name")
    )
    if supervisor == "systemd":
        for domain_name, key, writer in keys:
            if key.endswith("*") and writer != "cfengine":
                continue  # schema if/then already forbids non-cfengine systemd prefixes
            reserved_target = _systemd_writer_reserved_target(key)
            if reserved_target is not None and not (
                key == RESERVED_SYSTEMD_UNIT and writer == "tendcf-install"
            ):
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    f"(writer {writer!r}) covers {reserved_target!r}, "
                    f"which is reserved exclusively for exact unit {RESERVED_SYSTEMD_UNIT!r} "
                    "with writer 'tendcf-install'",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            elif unit_key_covers(key.lower(), RESERVED_LAUNCHD_UNIT):
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    f"(writer {writer!r}) covers {RESERVED_LAUNCHD_UNIT!r} (case-insensitively), "
                    "which is reserved exclusively for 'tendcf-install'",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            elif writer == "tendcf-install" and key != RESERVED_SYSTEMD_UNIT:
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    "carries writer 'tendcf-install', which names exactly one "
                    "unit, tendcf-execd.service",
                    rule=RULE_GOAL_CROSS_FILE,
                )
    elif supervisor == "launchd":
        for domain_name, key, writer in keys:
            if key.endswith("*") and writer == "tendcf-install":
                continue  # schema if/then already forbids tendcf-install on launchd prefixes
            if unit_key_covers(key.lower(), RESERVED_LAUNCHD_UNIT) and not (
                key == RESERVED_LAUNCHD_UNIT and writer == "tendcf-install"
            ):
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    f"(writer {writer!r}) covers {RESERVED_LAUNCHD_UNIT!r} (case-insensitively), "
                    f"which is reserved exclusively for exact label {RESERVED_LAUNCHD_UNIT!r} "
                    "with writer 'tendcf-install'",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            elif _systemd_writer_reserved_target(key) is not None:
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    f"(writer {writer!r}) covers reserved systemd installer unit "
                    f"{_systemd_writer_reserved_target(key)!r}",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            elif writer == "tendcf-install" and key != RESERVED_LAUNCHD_UNIT:
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    "carries writer 'tendcf-install', which names exactly one "
                    "launchd label, org.tendcf.execd",
                    rule=RULE_GOAL_CROSS_FILE,
                )
    else:
        for domain_name, key, writer in keys:
            if unit_key_covers(key.lower(), RESERVED_LAUNCHD_UNIT):
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    f"(writer {writer!r}) covers {RESERVED_LAUNCHD_UNIT!r} (case-insensitively), "
                    "which is reserved exclusively for 'tendcf-install' on launchd hosts",
                    rule=RULE_GOAL_CROSS_FILE,
                )
            elif _systemd_writer_reserved_target(key) is not None:
                fail(
                    f"{label}: domains/{domain_name}/entries/unit-writer/{key} "
                    f"(writer {writer!r}) covers reserved systemd installer unit "
                    f"{_systemd_writer_reserved_target(key)!r}, which is reserved exclusively "
                    "for 'tendcf-install' on systemd hosts",
                    rule=RULE_GOAL_CROSS_FILE,
                )


def canonical_sha256(doc: Any) -> str:
    """The content address of a goal file: sha256 over its JCS bytes.

    Taken over the canonical serialization of the loaded document rather
    than over the file as it sits on disk, so this holds for a negative
    fixture's overlay too. That the happy fixtures' disk bytes already ARE
    those bytes is layer 3's claim, checked separately.
    """
    return _SP.canonical_sha256(doc, rfc8785.dumps)


def derive_ceremony_class(diff: dict[str, Any]) -> str:
    """The validator's derivation, never the approver's assertion (§11).

    `ceremony_class` is in the approval record so the approver states what
    they believed they were signing; it is derived here so a mismatch
    between belief and structure is a refusal rather than a silent
    downgrade. Privileged iff any hunk falls under `device-trust` or any
    coverage transition touches `deliberately-unmanaged` or leaves
    `comprehensive` (§4.3's one uniform rule).

    §7 wants the derivation done against the baseline's structure, and this
    reads the diff's own stated `old`. That holds only in composition: it is
    apply_diff() pinning every stated `old` to what the baseline actually
    says that stops a lying `old` from buying a downgrade here, and both run
    inside check_goal_file_family(). Lifting this function out on its own
    would quietly drop that.
    """
    if "version_bump" in diff:
        return "baseline"  # a migration; first adoption has no diff at all
    if "device-trust" in (diff.get("hunks") or {}):
        return "privileged"
    for change in (diff.get("coverage_changes") or {}).values():
        old, new = change.get("old"), change.get("new")
        if "deliberately-unmanaged" in (old, new):
            return "privileged"
        if old == "comprehensive" and new != "comprehensive":
            return "privileged"
    return "ordinary"


def apply_diff(baseline: Any, diff: dict[str, Any], label: str) -> Any | None:
    """Apply a goal diff to a baseline goal file, or report why it will not.

    The diff carries no operation field — presence of `old`/`new` IS the
    operation (§11) — so applying one is the only way to find out whether
    it says what it claims. Both present is a replace, which is what a
    tombstone transition looks like since removal is a state (§6); `new`
    alone is an add; `old` alone is the bare entry deletion that means
    "stop managing", the case §6 singles out as the real smuggling hazard.
    Returns None once anything has been reported, because a result derived
    from an already-wrong application would only produce a second, less
    informative finding downstream. Two limits worth stating: the domain is
    non-migration diffs — `version_bump` is a header change (§5) this does
    not apply, and cannot reach today because `schema_version` is a `const`
    — and the returned document aliases the diff's `new` objects, so it is
    safe to serialize and not safe to mutate.
    """
    result = copy.deepcopy(baseline)
    baseline_domains: dict[str, Any] = baseline.get("domains") or {}
    domains: dict[str, Any] = result.setdefault("domains", {})
    ok = True

    for domain_name, kinds in (diff.get("hunks") or {}).items():
        domain = domains.setdefault(domain_name, {})
        entries = domain.setdefault("entries", {})
        for kind, ids in kinds.items():
            bucket = entries.setdefault(kind, {})
            for entry_id, hunk in ids.items():
                where = f"hunks/{domain_name}/{kind}/{entry_id}"
                if hunk.get("old") == hunk.get("new") and "old" in hunk:
                    # Not merely redundant. §11 says an empty diff is not a
                    # document at all; a hunk that changes nothing is that
                    # same nothing, smuggled past the check as volume. What
                    # it costs is attention, and attention is the scarce
                    # thing an approval ceremony spends (§16 iv).
                    fail(
                        f"{label}: {where} states the same entry as `old` and "
                        "`new` — a hunk that changes nothing is padding for the "
                        "hunks that do", rule=RULE_FAMILY_APPLY
                    )
                    ok = False
                if "old" in hunk:
                    if bucket.get(entry_id) != hunk["old"]:
                        fail(
                            f"{label}: {where} `old` is not the baseline's entry",
                            rule=RULE_FAMILY_APPLY,
                        )
                        ok = False
                elif entry_id in bucket:
                    fail(
                        f"{label}: {where} has no `old`, so it is an add, but the "
                        "baseline already carries that entry", rule=RULE_FAMILY_APPLY
                    )
                    ok = False
                if "new" in hunk:
                    bucket[entry_id] = hunk["new"]
                else:
                    bucket.pop(entry_id, None)
            if not bucket:
                del entries[kind]
        if not entries:
            del domain["entries"]

    for domain_name, change in (diff.get("coverage_changes") or {}).items():
        stated_old = change.get("old")
        if stated_old == change.get("new"):
            # §9.7 makes coverage a distinct reviewable section precisely so
            # it cannot be lost in entry noise. A transition to where it
            # already was is entry noise wearing that section's clothes.
            fail(
                f"{label}: coverage_changes/{domain_name} states {stated_old!r} "
                "on both sides — that is not a transition", rule=RULE_FAMILY_APPLY
            )
            ok = False
        # A domain absent from the map is undeclared — the third silence
        # class, and the reason a first appearance is a reviewable coverage
        # change rather than entry noise (§4.1).
        actual_old = (baseline_domains.get(domain_name) or {}).get(
            "coverage", "undeclared"
        )
        if actual_old != stated_old:
            fail(
                f"{label}: coverage_changes/{domain_name} claims old "
                f"{stated_old!r}, but the baseline has {actual_old!r}",
                rule=RULE_FAMILY_APPLY,
            )
            ok = False
        if change.get("new") == "undeclared":
            leftover = (domains.get(domain_name) or {}).get("entries") or {}
            if leftover:
                fail(
                    f"{label}: coverage_changes/{domain_name} retreats to "
                    "undeclared while its entries survive — a domain leaves the "
                    "map only once the hunks have deleted everything under it",
                    rule=RULE_FAMILY_APPLY,
                )
                ok = False
            domains.pop(domain_name, None)
        elif domain_name in domains:
            domains[domain_name]["coverage"] = change.get("new")
        else:
            fail(
                f"{label}: coverage_changes/{domain_name} declares a domain no "
                "hunk populates — a declared domain with no entries is not a "
                "document the schema admits", rule=RULE_FAMILY_APPLY
            )
            ok = False

    for domain_name, domain in domains.items():
        if "coverage" not in domain:
            fail(
                f"{label}: hunks create domain {domain_name} with no matching "
                "coverage_changes entry — its first appearance is unreviewed",
                rule=RULE_FAMILY_APPLY,
            )
            ok = False

    return result if ok else None


def check_refused_paths(
    diff: dict[str, Any], record: dict[str, Any], label: str
) -> None:
    """Every `refused` annotation names something the diff actually proposes.

    §11 makes `refused` annotation only — it does not change what was
    refused, which is all of it (§9.3's all-or-nothing rule) — but it exists
    for a purpose: telling the proposer what to re-render. A key-path that
    resolves to no hunk and no coverage change tells them to re-render
    nothing, which is the one thing an annotation must not do. It is also the
    shape a stale record takes after the diff it answers has moved on.

    The two reviewable sections are the two addressable ones: a hunk at
    `hunks/<domain>/<kind>/<id>`, and a coverage transition at
    `coverage_changes/<domain>` — a distinct section precisely so it cannot
    be lost in entry noise (§9.7), and so refusable on its own. The id is
    taken as the remainder rather than the next segment, so an id carrying a
    `/` addresses correctly.
    """
    hunks: dict[str, Any] = diff.get("hunks") or {}
    coverage: dict[str, Any] = diff.get("coverage_changes") or {}
    for path in record.get("refused") or []:
        parts = path.split("/", 3)
        if parts[0] == "hunks" and len(parts) == 4:
            if parts[3] in ((hunks.get(parts[1]) or {}).get(parts[2]) or {}):
                continue
        elif parts[0] == "coverage_changes" and len(parts) == 2:
            if parts[1] in coverage:
                continue
        fail(
            f"{label}: refused path {path!r} names no hunk and no coverage "
            "change in the diff — an annotation that tells the proposer to "
            "re-render nothing",
            rule=RULE_FAMILY_REFUSED,
        )


def check_goal_file_family(loaded: dict[str, Any]) -> None:
    """The family fixtures must describe one another exactly.

    Each of these is a rule the running system holds and the fixture set
    would otherwise only gesture at: the two hashes are what §9.1's
    cross-check compares, applying the hunks is what makes the diff an
    honest report of the pair rather than prose beside it, and the ceremony
    class is derived, never taken on the approver's word (§11).
    """
    goal = loaded.get("goal-file.json")
    baseline = loaded.get("goal-file-baseline.json")
    diff = loaded.get("goal-diff.json")
    records = {
        name: loaded[name]
        for name in APPROVAL_RECORDS
        if isinstance(loaded.get(name), dict)
    }
    if not all(isinstance(doc, dict) for doc in (goal, baseline, diff)) or not records:
        return

    goal_hash = canonical_sha256(goal)
    baseline_hash = canonical_sha256(baseline)

    if diff.get("baseline_sha256") != baseline_hash:
        fail(
            "goal-diff: baseline_sha256 is not H(examples/goal-file-baseline.json) "
            f"— expected {baseline_hash}", rule=RULE_FAMILY_HASH
        )
    if diff.get("proposed_sha256") != goal_hash:
        fail(
            "goal-diff: proposed_sha256 is not H(examples/goal-file.json) "
            f"— expected {goal_hash}", rule=RULE_FAMILY_HASH
        )

    # One host across the family. A record signed for one device against a
    # diff computed for another is DC-2's per-target validity, defeated.
    hosts = {
        name: doc.get("host")
        for name, doc in loaded.items()
        if name.endswith(".json")
        and name not in SITE_WIDE_JSON_EXAMPLES
        and isinstance(doc, dict)
    }
    if len(set(hosts.values())) > 1:
        fail(
            f"goal-file family: fixtures disagree on host: {hosts}",
            rule=RULE_FAMILY_HOST,
        )

    applied = apply_diff(baseline, diff, "goal-diff")
    if applied is not None and rfc8785.dumps(applied) != rfc8785.dumps(goal):
        fail(
            "goal-diff: applying the hunks to examples/goal-file-baseline.json "
            "does not reproduce examples/goal-file.json — the diff is not a "
            "complete report of the change between the pair", rule=RULE_FAMILY_APPLY
        )

    # Every record in the family answers this same diff, so every record is
    # held to these rules — the reject is not a lesser fixture that may drift
    # while the accept stays honest. A record whose hashes no longer name the
    # pair is the §9.1 cross-check failing, whichever way its verdict went.
    derived = derive_ceremony_class(diff)
    for name, record in records.items():
        label = name.removesuffix(".json")
        if record.get("proposed_sha256") != diff.get("proposed_sha256"):
            fail(
                f"{label}: proposed_sha256 does not match the diff's",
                rule=RULE_FAMILY_HASH,
            )
        if "baseline_sha256" not in record:
            fail(
                f"{label}: no baseline_sha256, but a goal-diff exists — only "
                "first adoption has no baseline, and first adoption has no diff (§11)",
                rule=RULE_FAMILY_HASH,
            )
        elif record.get("baseline_sha256") != diff.get("baseline_sha256"):
            fail(
                f"{label}: baseline_sha256 does not match the diff's",
                rule=RULE_FAMILY_HASH,
            )

        if record.get("ceremony_class") != derived:
            fail(
                f"{label}: ceremony_class {record.get('ceremony_class')!r} is "
                f"asserted, but the validator derives {derived!r} from the diff",
                rule=RULE_FAMILY_CEREMONY,
                evidence=frozenset({label}),
            )

        check_refused_paths(diff, record, label)


def check_goal_file_forbidden_refs(schemas: dict[str, dict]) -> None:
    """goal-file.schema.json must restate, never `$ref`, the forbidden defs.

    A future edit that `$ref`s `contract_version` (or `domain_coverage` /
    `interlock`) silently readopts that def's default or optional field —
    exactly the second-spelling-of-one-meaning hazard the goal file exists
    to close (reconciliation §13, Grok 8.6; §15 C-1).
    """
    schema = schemas.get("goal-file.schema.json")
    if schema is None:
        return
    base_id = schema.get("$id")
    if not isinstance(base_id, str) or not base_id:
        base_id = "https://github.com/frdminc/tendcf/schema/goal-file.schema.json"

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                resolved = urljoin(base_id, ref)
                normalized = resolved.split("/schema/")[-1]
                if normalized in GOAL_FILE_FORBIDDEN_REFS:
                    fail(
                        f"schema/goal-file.schema.json: $ref {ref!r} reuses a def "
                        "the goal file must restate instead of referencing",
                        rule=RULE_SCHEMA_META,
                    )
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(schema)


def _has_unescaped_dollar_anchor(pattern: str) -> bool:
    """True iff `pattern` contains an unescaped `$` outside a `[...]` class.

    In Python's `re`, an unescaped `$` end anchor matches both end-of-string
    and just before a trailing `\\n`, whereas JSON Schema's ECMA-262 `$`
    matches end-of-string only (issue #55).
    """
    escaped = False
    in_class = False
    class_start = -1
    for i, ch in enumerate(pattern):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_class:
            # A literal `]` right after `[` or `[^` does not close the class.
            if ch == "]" and not (
                i == class_start + 1
                or (i == class_start + 2 and pattern[class_start + 1] == "^")
            ):
                in_class = False
            continue
        if ch == "[":
            in_class = True
            class_start = i
            continue
        if ch == "$":
            return True
    return False


def _node_forbids_newline(
    node: Any,
    doc_name: str,
    root: dict[str, Any],
    schemas: dict[str, dict],
    visited: set[tuple[str, str]] | None = None,
) -> bool:
    """True iff schema object `node` (or its `$ref` target) unambiguously forbids `\\n`.

    Only a pure-pattern `not` clause (keys subset of `pattern`, `description`,
    `$comment`) whose regex matches `\\n` counts — rejecting vacuous
    multi-keyword `not` clauses like `{"pattern": "\\n", "minLength": 100}`
    while accepting both `{"pattern": "\\n"}` and wider character-class bans
    like `{"pattern": "[\\u0000-\\u001f\\u007f\\ufffe\\uffff]"}` (issue #55 R1).
    """
    if not isinstance(node, dict):
        return False
    not_clause = node.get("not")
    if isinstance(not_clause, dict) and set(not_clause.keys()) <= {
        "pattern",
        "description",
        "$comment",
    }:
        not_pat = not_clause.get("pattern")
        if isinstance(not_pat, str):
            try:
                if re.search(not_pat, "\n") is not None:
                    return True
            except re.error:
                pass
    ref = node.get("$ref")
    if isinstance(ref, str) and "#/$defs/" in ref:
        doc_part, def_name = ref.split("#/$defs/", 1)
        target_doc = doc_name if not doc_part else doc_part.split("/")[-1]
        target_root = root if not doc_part else schemas.get(target_doc)
        seen = set() if visited is None else visited
        key = (target_doc, def_name)
        if key in seen:
            return False
        seen.add(key)
        if isinstance(target_root, dict):
            target = (target_root.get("$defs") or {}).get(def_name)
            return _node_forbids_newline(target, target_doc, target_root, schemas, seen)
    return False


def check_schema_dollar_newline_guards(schemas: dict[str, dict]) -> None:
    """Every `$`-anchored `pattern`, `patternProperties` key, and `format: date-time` must forbid `\\n`.

    Python's `jsonschema` evaluates JSON Schema `pattern` with Python `re`,
    where `$` matches before a trailing `\\n` (unlike ECMA-262 `$`), and
    certain `format: "date-time"` validators also tolerate trailing newlines.
    Requiring a pure-pattern newline-excluding `not` clause beside every
    `$`-anchored `pattern` (and on the sibling `propertyNames` of any
    `$`-anchored `patternProperties` key, and on every `format: "date-time"`),
    and forbidding `$`-anchored patterns nested inside an enclosing `not`
    (De Morgan inversion), makes the invariant machine-checked so no future PR
    can reintroduce the trailing-newline bypass (issue #55).
    """
    for name, schema in sorted(schemas.items()):

        def walk(node: Any, pointer: str, in_not: bool = False, *, name=name, schema=schema) -> None:
            if isinstance(node, dict):
                pat = node.get("pattern")
                if isinstance(pat, str) and _has_unescaped_dollar_anchor(pat):
                    if in_not:
                        fail(
                            f"schema/{name}:{pointer or '<root>'}: `$`-anchored "
                            f"pattern {pat!r} is nested inside `not` — Python `re` "
                            "`$` matches before a trailing newline, inverting `not` "
                            "(issue #55)",
                            rule=RULE_SCHEMA_META,
                        )
                    elif not _node_forbids_newline(node, name, schema, schemas):
                        fail(
                            f"schema/{name}:{pointer or '<root>'}: `$`-anchored "
                            f"pattern {pat!r} lacks sibling "
                            '`"not": { "pattern": "\\\\n" }` guard — Python `re` '
                            "`$` matches before a trailing newline (issue #55)",
                            rule=RULE_SCHEMA_META,
                        )
                if node.get("format") == "date-time":
                    if in_not or not _node_forbids_newline(node, name, schema, schemas):
                        fail(
                            f"schema/{name}:{pointer or '<root>'}: "
                            '`format: "date-time"` lacks sibling '
                            '`"not": { "pattern": "\\\\n" }` guard (or is nested '
                            "inside `not`) (issue #55)",
                            rule=RULE_SCHEMA_META,
                        )
                pat_props = node.get("patternProperties")
                if isinstance(pat_props, dict):
                    for key_pat, sub in pat_props.items():
                        sub_ptr = f"{pointer}/patternProperties[{key_pat!r}]"
                        if isinstance(key_pat, str) and _has_unescaped_dollar_anchor(
                            key_pat
                        ):
                            if in_not:
                                fail(
                                    f"schema/{name}:{sub_ptr}: `$`-anchored "
                                    f"patternProperties key {key_pat!r} is nested "
                                    "inside `not` (issue #55)",
                                    rule=RULE_SCHEMA_META,
                                )
                            elif not _node_forbids_newline(
                                node.get("propertyNames"), name, schema, schemas
                            ):
                                fail(
                                    f"schema/{name}:{sub_ptr}: `$`-anchored "
                                    f"patternProperties key {key_pat!r} lacks a "
                                    'sibling `propertyNames` with `"not": '
                                    '{ "pattern": "\\\\n" }` (issue #55)',
                                    rule=RULE_SCHEMA_META,
                                )
                        walk(sub, sub_ptr, in_not=in_not)
                for key, value in node.items():
                    if key == "patternProperties":
                        continue
                    walk(value, f"{pointer}/{key}", in_not=(in_not or key == "not"))
            elif isinstance(node, list):
                for i, value in enumerate(node):
                    walk(value, f"{pointer}[{i}]", in_not=in_not)

        walk(schema, "")


def check_dollar_newline_selftest() -> None:
    """Pin check_schema_dollar_newline_guards() against becoming a no-op (issue #55)."""
    cases = (
        (
            "unguarded $ pattern refused",
            {"x.schema.json": {"type": "string", "pattern": "^[a-z]+$"}},
            True,
        ),
        (
            "guarded $ pattern accepted",
            {
                "x.schema.json": {
                    "type": "string",
                    "pattern": "^[a-z]+$",
                    "not": {"pattern": r"\n"},
                }
            },
            False,
        ),
        (
            "guarded $ pattern via control-char class accepted",
            {
                "x.schema.json": {
                    "type": "string",
                    "pattern": "^[a-z]+$",
                    "not": {"pattern": r"[\u0000-\u001f\u007f\ufffe\uffff]"},
                }
            },
            False,
        ),
        (
            "character-class [$] without end anchor accepted",
            {"x.schema.json": {"type": "string", "pattern": "^[^$]+"}},
            False,
        ),
        (
            "character-class [$] WITH end anchor refused when unguarded",
            {"x.schema.json": {"type": "string", "pattern": "^[^$]+$"}},
            True,
        ),
        (
            "escaped literal \\$ without anchor accepted",
            {"x.schema.json": {"type": "string", "pattern": r"^\$foo"}},
            False,
        ),
        (
            "unguarded patternProperties $ refused",
            {
                "x.schema.json": {
                    "type": "object",
                    "patternProperties": {r"\*$": {"type": "object"}},
                }
            },
            True,
        ),
        (
            "patternProperties $ with guarded propertyNames accepted",
            {
                "x.schema.json": {
                    "type": "object",
                    "propertyNames": {"pattern": r"^[a-z]+\*$", "not": {"pattern": r"\n"}},
                    "patternProperties": {r"\*$": {"type": "object"}},
                }
            },
            False,
        ),
        (
            "nested $defs/x/items unguarded $ refused",
            {
                "x.schema.json": {
                    "$defs": {
                        "x": {
                            "type": "array",
                            "items": {"type": "string", "pattern": "^[a-z]+$"},
                        }
                    }
                }
            },
            True,
        ),
        (
            "nested allOf[0]/then/properties/y unguarded $ refused",
            {
                "x.schema.json": {
                    "allOf": [
                        {
                            "then": {
                                "properties": {
                                    "y": {"type": "string", "pattern": "^[a-z]+$"}
                                }
                            }
                        }
                    ]
                }
            },
            True,
        ),
        (
            "guard via $ref accepted",
            {
                "x.schema.json": {
                    "type": "object",
                    "propertyNames": {"$ref": "#/$defs/key"},
                    "patternProperties": {r"\*$": {"type": "object"}},
                    "$defs": {
                        "key": {
                            "type": "string",
                            "pattern": r"^[a-z]+\*$",
                            "not": {"pattern": r"\n"},
                        }
                    },
                }
            },
            False,
        ),
        (
            "cyclic $ref refused without RecursionError",
            {
                "x.schema.json": {
                    "$defs": {
                        "a": {"pattern": "^[a-z]+$", "$ref": "#/$defs/b"},
                        "b": {"$ref": "#/$defs/a"},
                    }
                }
            },
            True,
        ),
        (
            "vacuous multi-keyword not refused",
            {
                "x.schema.json": {
                    "type": "string",
                    "pattern": "^[a-z]+$",
                    "not": {"pattern": r"\n", "minLength": 100},
                }
            },
            True,
        ),
        (
            "$ pattern nested inside enclosing not refused",
            {
                "x.schema.json": {
                    "type": "string",
                    "not": {"pattern": "^foo$"},
                }
            },
            True,
        ),
        (
            "format date-time without newline guard refused",
            {"x.schema.json": {"type": "string", "format": "date-time"}},
            True,
        ),
        (
            "format date-time with newline guard accepted",
            {
                "x.schema.json": {
                    "type": "string",
                    "format": "date-time",
                    "not": {"pattern": r"\n"},
                }
            },
            False,
        ),
    )
    for label, synth, want_finding in cases:
        with capture_findings(silent=True) as inner:
            check_schema_dollar_newline_guards(synth)
        if bool(inner) != want_finding:
            fail(
                f"dollar-newline self-test {label!r}: got {len(inner)} finding(s), "
                f"expected {'at least 1' if want_finding else '0'}",
                rule=RULE_HARNESS,
            )


def check_trust_inexpressible(
    loaded: dict[str, Any], schemas: dict[str, dict], registry: Registry
) -> None:
    """`trust_domain`'s "structurally inexpressible outside this domain", measured.

    The validator's privilege derivation is positional — "any hunk under
    `device-trust`", and in v1 nothing else (reconciliation §7) — so trust
    content is privileged by WHERE IT SITS, never by what it says. F7
    measured how little the bytes carry on their own: of the corpus's five
    trust bodies, `trust-policy`'s `{"local_yes_required", "state", "tier"}`
    has nothing in it that a legal service body could not also have. Position
    is therefore the whole of the enforcement, and the schema's promise that
    misfiled trust content is "inert, not covert" holds only while no
    ordinary domain can spell a trust kind or accept a trust body.

    That promise was prose, tested nowhere, and it is true today by a
    mechanism one edit away from silent removal: `state_entries` closes its
    kind set with `additionalProperties: false`. A future kind added to that
    set, or that `false` relaxed, reopens the region without touching a word
    of `trust_domain` — and the failure is silent, because nothing downstream
    re-derives it.

    A property rather than fixtures because it must extend itself to a sixth
    trust kind that does not exist yet. Fixtures would pin the five spellings
    someone thought to write down, which is the coverage that decays.
    """
    goal = loaded.get("goal-file.json")
    schema = schemas.get("goal-file.schema.json")
    if goal is None or schema is None:
        return

    domains = goal.get("domains", {})
    trust = domains.get(TRUST_DOMAIN, {}).get("entries", {})
    hosts = sorted(
        name
        for name, domain in domains.items()
        if name != TRUST_DOMAIN and domain.get("entries")
    )
    if not trust or not hosts:
        fail(
            f"goal-file.json carries no {TRUST_DOMAIN} entries, or no ordinary "
            "domain with entries to smuggle them into — the inexpressibility "
            "claim cannot be checked, so the enforcement trick is unguarded",
            rule=RULE_HARNESS,
        )
        return
    host = hosts[0]

    def admitted(candidate: Any) -> bool:
        validator = Draft202012Validator(
            schema, registry=registry, format_checker=FormatChecker()
        )
        return not any(validator.iter_errors(candidate))

    for kind, entries in sorted(trust.items()):
        smuggled = copy.deepcopy(goal)
        smuggled["domains"][host]["entries"][kind] = copy.deepcopy(entries)
        if admitted(smuggled):
            fail(
                f"the trust kind {kind!r} is admitted under domains/{host} — "
                f"privilege is derived from position ({TRUST_DOMAIN}) and from "
                "nothing in the entry, so a trust kind spellable elsewhere is "
                "trust content the validator never classifies as privileged",
                rule=RULE_SCHEMA,
            )

        # The body alone, wearing an id the host kind already admits, so a
        # refusal can only be about the body. A fresh id would leave the two
        # possible causes tangled and the measurement would prove less than
        # it appeared to.
        for body in entries.values():
            for host_kind, host_entries in sorted(
                goal["domains"][host]["entries"].items()
            ):
                if not host_entries:
                    continue
                host_id = sorted(host_entries)[0]
                smuggled = copy.deepcopy(goal)
                smuggled["domains"][host]["entries"][host_kind][host_id] = copy.deepcopy(
                    body
                )
                if admitted(smuggled):
                    fail(
                        f"a {kind!r} body is admitted as domains/{host}/entries/"
                        f"{host_kind}/{host_id} — the body carries no marker of "
                        "its own (F7), so an ordinary kind whose shape it fits "
                        "makes misfiled trust content live rather than inert",
                        rule=RULE_SCHEMA,
                    )

    # The whole domain under a second name. Refused by the same closed kind
    # set rather than by the name, which is why it is checked separately: a
    # relaxation shows up here first if the kind loop is ever narrowed.
    renamed = copy.deepcopy(goal)
    renamed["domains"][f"{host}-trust"] = copy.deepcopy(domains[TRUST_DOMAIN])
    if admitted(renamed):
        fail(
            f"the {TRUST_DOMAIN} domain is admitted verbatim as "
            f"domains/{host}-trust — a second, unprivileged copy of the region "
            "the validator and agent read their own configuration from",
            rule=RULE_SCHEMA,
        )


V9_COMPAT_GOAL_SCHEMA = SCHEMA_DIR / "compat" / "goal-file-v9.schema.json"


def _load_v9_compat_goal_schema(registry: Registry) -> tuple[dict[str, Any] | None, Registry]:
    """Load exact pinned historical v9 goal-file schema for keyless Gate 3 v9 candidate validation (PR #161 H2)."""
    if not V9_COMPAT_GOAL_SCHEMA.is_file():
        return None, registry
    doc = json.loads(V9_COMPAT_GOAL_SCHEMA.read_text(encoding="utf-8"))
    if "$id" in doc:
        registry = registry.with_resource(doc["$id"], Resource.from_contents(doc))
    return doc, registry


def check_single_goal_file(
    path: Path, schemas: dict[str, dict], registry: Registry
) -> None:
    """Validate an external candidate goal file (Gate 3/4): canonical JCS + exact version-dispatched schema (v9 or v11) + cross-entry + projector."""
    label = str(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        fail(f"{label}: cannot read goal file: {exc}", rule=RULE_PARSE)
        return
    check_canonical_bytes(raw, label)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"{label}: cannot parse JSON: {exc}", rule=RULE_PARSE)
        return
    if not isinstance(doc, dict):
        fail(f"{label}: <root>: goal file must be a JSON object", rule=RULE_SCHEMA)
        return
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or not isinstance(sv, int) or sv not in (9, 11):
        fail(
            f"{label}: schema_version: unsupported schema_version {sv!r} (supported: 9, 11)",
            rule=RULE_SCHEMA,
        )
        return
    if sv == 9:
        v9_schema, eff_registry = _load_v9_compat_goal_schema(registry)
        if v9_schema is None:
            fail(
                f"{label}: missing pinned v9 compatibility schema {V9_COMPAT_GOAL_SCHEMA}",
                rule=RULE_SCHEMA_META,
            )
            return
        target_schema = v9_schema
    else:
        target_schema = schemas["goal-file.schema.json"]
        eff_registry = registry

    validator = Draft202012Validator(
        target_schema,
        registry=eff_registry,
        format_checker=FormatChecker(),
    )
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in err.path) or "<root>"
        fail(f"{label}: {where}: {err.message}", rule=RULE_SCHEMA)
    if findings:
        return
    check_goal_file_cross_file({"goal-file.json": doc}, "goal-file.json")
    if findings:
        return
    if sv == 11:
        v11_mod = _load_v11_lint()
        if v11_mod is not None:
            v11_out: list[Any] = []
            v11_mod.check_v11_goal_cross_file(doc, label, v11_out)
            for vf in v11_out:
                fail(f"[v11] {vf.message}", rule=RULE_CROSS_FILE)
            if findings:
                return
    projector = load_projector()
    if projector is not None:
        try:
            staged_blobs: dict[str, str] = {}
            staged_trees: dict[str, str] = {}
            if sv == 11:
                for dom_name, dom in (doc.get("domains") or {}).items():
                    if dom_name == TRUST_DOMAIN or not isinstance(dom, dict):
                        continue
                    entries = dom.get("entries") or {}
                    for fbody in (entries.get("file") or {}).values():
                        if isinstance(fbody, dict) and fbody.get("state") == "present":
                            bsha = (fbody.get("content") or {}).get("blob", {}).get("sha256")
                            if isinstance(bsha, str) and bsha.startswith("sha256:"):
                                staged_blobs[bsha] = f"/var/db/tendcf/blobs/sha256-{bsha.split(':', 1)[1]}"
                    for tbody in (entries.get("artifact-tree") or {}).values():
                        if isinstance(tbody, dict) and tbody.get("state") == "present":
                            tsha = tbody.get("sha256")
                            if isinstance(tsha, str) and tsha.startswith("sha256:"):
                                staged_trees[tsha] = f"/var/db/tendcf/generations/sha256-{tsha.split(':', 1)[1]}"
            if staged_blobs or staged_trees:
                projector.project(
                    doc,
                    staged_blobs=staged_blobs,
                    staged_trees=staged_trees,
                    staged_root="/var/db/tendcf",
                )
            else:
                projector.project(doc)
        except Exception as exc:  # noqa: BLE001
            fail(f"{label}: projector failed: {exc}", rule=RULE_PROJECTION)


def _load_v11_lint() -> Any | None:
    v11_path = Path(__file__).resolve().with_name("schema_v11_lint.py")
    if not v11_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("schema_v11_lint", v11_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["schema_v11_lint"] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--schemas-only",
        action="store_true",
        help="check schema validity only; skip fixtures and cross-file rules",
    )
    parser.add_argument(
        "--check-goal-file",
        dest="check_goal_files",
        action="append",
        default=[],
        help="validate one or more candidate goal files (canonical JCS, goal-file schema, cross-entry, projector)",
    )
    args = parser.parse_args()

    schemas, registry = load_schemas()
    if not schemas:
        die("no schemas found in schema/")

    check_schemas_valid(schemas)
    check_goal_file_forbidden_refs(schemas)
    check_schema_dollar_newline_guards(schemas)
    v9_compat, _ = _load_v9_compat_goal_schema(registry)
    if v9_compat is not None:
        compat_map = {"compat/goal-file-v9.schema.json": v9_compat}
        if "common.schema.json" in schemas:
            compat_map["common.schema.json"] = schemas["common.schema.json"]
        check_schemas_valid({"compat/goal-file-v9.schema.json": v9_compat})
        check_goal_file_forbidden_refs({"goal-file.schema.json": v9_compat})
        check_schema_dollar_newline_guards(compat_map)
    if args.check_goal_files:
        for gf in args.check_goal_files:
            check_single_goal_file(Path(gf), schemas, registry)
        if findings:
            print(f"schema-lint: {len(findings)} finding(s)")
            return 1
        print(f"schema-lint: OK ({len(args.check_goal_files)} goal file(s) validated)")
        return 0
    caught = byte_caught = projection_caught = 0
    v11_caught = 0
    v11_mod = _load_v11_lint()
    if not args.schemas_only:
        check_pairing(schemas)
        check_family_canonical_bytes()
        loaded = load_happy_examples()
        validate_loaded(loaded, schemas, registry)
        if not findings:
            check_trust_inexpressible(loaded, schemas, registry)
            declared = read_declared_classes()
            check_claim_selftest()
            check_unit_claim_selftest()
            check_dollar_newline_selftest()
            caught = check_negative_fixtures(loaded, schemas, registry, declared)
            byte_caught = check_byte_class_fixtures(declared)
            projector = load_projector()
            if projector is not None:
                check_projector_golden(projector, loaded)
                check_projector_properties(projector, loaded)
                projection_caught = check_projection_fixtures(projector, declared)
            on_disk: set[str] = set()
            if BROKEN_DIR.is_dir():
                on_disk |= {p.name for p in BROKEN_DIR.iterdir() if p.is_dir()}
            if BYTE_CLASS_DIR.is_dir():
                on_disk |= {p.name for p in itertools.chain(BYTE_CLASS_DIR.glob("*.json"), BYTE_CLASS_DIR.glob("*.json.invalid"))}
            if PROJECTION_DIR.is_dir():
                on_disk |= {p.name for p in itertools.chain(PROJECTION_DIR.glob("*.json"), PROJECTION_DIR.glob("*.json.invalid"))}
            check_declaration_coverage(declared, on_disk)
            check_class_coverage(declared)
        if v11_mod is not None:
            v11_findings, _v11_schemas_count, v11_caught = v11_mod.run_v11_lint(
                live_dollar_guard=check_schema_dollar_newline_guards
            )
            for vf in v11_findings:
                fail(f"[v11] {vf.message}", rule=RULE_SCHEMA)

    if findings:
        print(f"schema-lint: {len(findings)} finding(s)")
        return 1
    extra = f", {caught} negative fixtures" if caught else ""
    if byte_caught:
        extra += f", {byte_caught} byte-class fixtures"
    if projection_caught:
        extra += f", {projection_caught} projection fixtures"
    if v11_caught:
        extra += f", {v11_caught} v11 user-scope negative fixtures"
    print(f"schema-lint: OK ({len(schemas)} schemas{extra})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
