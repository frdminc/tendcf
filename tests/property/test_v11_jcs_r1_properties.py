"""Phase 1 U1 pinned, derandomized `hypothesis` property suite (suites 1-3).

Suite 1: RFC 8785 JCS. `tools/projector.py`'s pure-stdlib encoder (called
         through `_stdlib_jcs_dumps` directly, never only through the wrapper
         that delegates to `rfc8785` when installed) vs the independent
         `rfc8785` reference, plus `tools/approval_enforce.py`'s `jcs_dumps`,
         `jcs_equal`, `canonical_sha256` and `parse_strict_json` refusals.
Suite 2: v11 hunk class derivation (`derive_v11_hunk_class`) and
         `compute_authoritative_diff` + `analyze_diff_classes` vs the
         independent oracle in `tests/property/v11_oracle.py`.
Suite 3: v11 R1 carve-out (`is_v11_r1_carved_out`, `check_standing_carve_out`)
         vs the same oracle.

Run (needs `hypothesis` and `rfc8785`, which the locked compiler environment
provides; `tools/` itself has zero required third-party dependencies and runs
on the Python stdlib alone: `tools/projector.py` only optionally delegates to
`rfc8785` when it happens to be installed, which is why Suite 1 also tests
`_stdlib_jcs_dumps` directly, not only the wrapper):

    cd compiler && uv run --locked pytest tests ../tests/property

Every test is derandomized (`derandomize=True`, `database=None`,
`deadline=None`): the same code under test gives the same examples, so a
failure is reproducible and a green run is not luck. Nothing here weakens a
property to make it pass: a counterexample is a finding.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import sys
import unicodedata
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from hypothesis import assume, event, example, given, settings
from hypothesis import strategies as st

REPO = Path(__file__).resolve().parents[2]
MAX_SAFE_INT = 2**53 - 1


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


PROJ = _load("_tendcf_prop_projector", REPO / "tools" / "projector.py")
AE = _load("_tendcf_prop_approval_enforce", REPO / "tools" / "approval_enforce.py")
V11C = _load("_tendcf_prop_v11_contract", REPO / "tools" / "v11_contract.py")
ORACLE = _load("_tendcf_prop_v11_oracle", Path(__file__).resolve().with_name("v11_oracle.py"))

HOST = "ed25519:" + "11" * 32


# ---------------------------------------------------------------------------
# Suite 1: RFC 8785 JCS canonicalization vs the independent reference
# ---------------------------------------------------------------------------

SPECIAL_FLOATS = [
    -0.0,
    0.0,
    5e-324,
    2.2250738585072014e-308,
    1e-7,
    1e-6,
    1.5e-7,
    0.000001,
    0.1,
    0.1 + 0.2,
    4.5,
    333333333.3333333,
    9007199254740992.0,
    9007199254740993.0,
    1e20,
    1e21,
    1e22,
    1e23,
    295147905179352830000.0,
    9.999999999999997e22,
    999999999999999700000.0,
    1.7976931348623157e308,
    -1.7976931348623157e308,
]
SPECIAL_STRINGS = [
    "",
    "\ue000",  # BMP, UTF-16 code unit 0xE000
    "\U00010000",  # astral, UTF-16 surrogate pair D800 DC00
    "\U0010ffff",
    "\ud7ff",
    "\uffff",
    '"\\/',
    "\x00\x01\x07\x08\x09\x0a\x0b\x0c\x0d\x1f\x7f",
    "\u2028\u2029",
    "e\u0301",
    "\u00e9",
    "a\x00b",
]

json_text = st.one_of(
    st.sampled_from(SPECIAL_STRINGS),
    st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=6),
)
json_ints = st.one_of(
    st.integers(min_value=-MAX_SAFE_INT, max_value=MAX_SAFE_INT),
    st.sampled_from([0, 1, -1, MAX_SAFE_INT, -MAX_SAFE_INT, 2**31, -(2**31), 2**32, 10**15]),
)
json_floats = st.one_of(
    st.sampled_from(SPECIAL_FLOATS),
    st.floats(allow_nan=False, allow_infinity=False),
    st.floats(min_value=-1e25, max_value=1e25, allow_nan=False, allow_infinity=False),
)
json_leaves = st.one_of(st.none(), st.booleans(), json_ints, json_floats, json_text)
json_trees = st.recursive(
    json_leaves,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(json_text, children, max_size=4),
    ),
    max_leaves=14,
)


small_trees = st.recursive(json_leaves, lambda c: st.lists(c, max_size=3), max_leaves=4)


def _expect_refusal(fn: Any, value: Any) -> None:
    with pytest.raises(ValueError):
        fn(value)


@settings(derandomize=True, database=None, deadline=None, max_examples=200)
@given(json_trees)
@example({"\ue000": 1, "\U00010000": 2})
@example({"\U00010000": 1, "\ue000": 2, "a": [-0.0, 1e-6, 1e-7, 1e20, 1e21]})
@example([-0.0, 5e-324, 1.7976931348623157e308, MAX_SAFE_INT, -MAX_SAFE_INT])
@example({"\x00": "\x1f\x7f\u2028", '"': '\\"', "": []})
def test_stdlib_jcs_is_byte_identical_to_rfc8785(doc: Any) -> None:
    ref = rfc8785.dumps(doc)
    assert PROJ._stdlib_jcs_dumps(doc) == ref
    # The wrapper (rfc8785 when importable) and approval_enforce's pure-stdlib path agree too.
    assert PROJ._jcs_dumps(doc) == ref
    assert AE.jcs_dumps(doc) == ref
    assert AE.canonical_sha256(doc) == "sha256:" + hashlib.sha256(ref).hexdigest()


def _parse_number_as_json_double(token: str) -> int | float:
    """Parse int tokens beyond the safe range as floats, the I-JSON reading of a JCS number."""
    n = int(token)
    return n if abs(n) <= MAX_SAFE_INT else float(token)


@settings(derandomize=True, database=None, deadline=None, max_examples=120)
@given(json_trees)
@example({"\ue000": 1, "\U00010000": 2})
@example([-0.0, 1e20, 1e21, 1e-6, 1e-7])
def test_canonical_bytes_are_idempotent_under_reparse(doc: Any) -> None:
    once = PROJ._stdlib_jcs_dumps(doc)
    reparsed = json.loads(once.decode("utf-8"), parse_int=_parse_number_as_json_double)
    twice = PROJ._stdlib_jcs_dumps(reparsed)
    assert twice == once
    assert rfc8785.dumps(reparsed) == once


class _WireObject(list):
    """A parsed JSON object that keeps wire order and duplicate keys."""


def _utf16_key(key: str) -> bytes:
    return key.encode("utf-16-be")


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(json_trees)
@example({"\ue000": 1, "\U00010000": 2, "\uffff": 3, "\ud7ff": 4})
def test_object_keys_are_sorted_by_utf16_code_units_at_every_depth(doc: Any) -> None:
    out = PROJ._stdlib_jcs_dumps(doc)

    def check(node: Any) -> None:
        if isinstance(node, _WireObject):
            keys = [k for k, _ in node]
            assert keys == sorted(keys, key=_utf16_key)
            assert len(set(keys)) == len(keys)
            for _, child in node:
                check(child)
        elif isinstance(node, list):
            for child in node:
                check(child)

    # The pairs hook keeps the on-the-wire order, so this reads the canonical bytes themselves.
    check(json.loads(out.decode("utf-8"), object_pairs_hook=_WireObject, parse_int=_parse_number_as_json_double))


def test_utf16_surrogate_pair_key_order_trap_is_not_codepoint_order() -> None:
    doc = {"\ue000": 1, "\U00010000": 2}
    # UTF-16: U+10000 is D800 DC00 and sorts BEFORE U+E000; codepoint/UTF-8 order is the reverse.
    expected = '{"\U00010000":2,"\ue000":1}'.encode()
    assert sorted(doc) == ["\ue000", "\U00010000"]
    assert PROJ._stdlib_jcs_dumps(doc) == expected
    assert rfc8785.dumps(doc) == expected
    assert AE.jcs_dumps(doc) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (-0.0, b"0"),
        (0.0, b"0"),
        (1e-6, b"0.000001"),
        (1e-7, b"1e-7"),
        (4.5, b"4.5"),
        (0.1 + 0.2, b"0.30000000000000004"),
        (333333333.3333333, b"333333333.3333333"),
        (1e20, b"100000000000000000000"),
        (1e21, b"1e+21"),
        (1e22, b"1e+22"),
        (9007199254740992.0, b"9007199254740992"),
        (5e-324, b"5e-324"),
        (1.7976931348623157e308, b"1.7976931348623157e+308"),
        (MAX_SAFE_INT, b"9007199254740991"),
        (-MAX_SAFE_INT, b"-9007199254740991"),
    ],
)
def test_rfc8785_number_vectors_are_byte_exact(value: float | int, expected: bytes) -> None:
    assert PROJ._stdlib_jcs_dumps(value) == expected
    assert rfc8785.dumps(value) == expected


NONFINITE = [float("nan"), float("inf"), float("-inf")]


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(st.sampled_from(NONFINITE), small_trees, st.integers(min_value=0, max_value=2))
@example(float("nan"), None, 0)
@example(float("inf"), {"a": [1]}, 1)
@example(float("-inf"), [], 2)
def test_non_finite_floats_are_refused_everywhere(bad: float, rest: Any, where: int) -> None:
    doc = [bad, rest] if where == 0 else {"k": [rest, bad]} if where == 1 else {"z": {"y": bad}, "x": rest}
    assert not math.isfinite(bad)
    _expect_refusal(PROJ._stdlib_jcs_dumps, doc)
    _expect_refusal(rfc8785.dumps, doc)
    with pytest.raises(AE.MalformedRecordError) as exc:
        AE.jcs_dumps(doc)
    assert exc.value.code == "jcs_unrepresentable"
    with pytest.raises(AE.MalformedRecordError):
        AE.canonical_sha256(doc)


NON_STRING_KEYS = st.one_of(
    st.integers(min_value=-5, max_value=5),
    st.none(),
    st.booleans(),
    st.floats(allow_nan=False, allow_infinity=False),
    st.tuples(st.integers(min_value=0, max_value=3)),
    st.binary(max_size=3),
)


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(NON_STRING_KEYS, small_trees, st.booleans())
@example(1, None, False)
@example(None, {"a": 1}, True)
def test_non_string_object_keys_are_refused_everywhere(key: Any, value: Any, nested: bool) -> None:
    doc: Any = {"ok": 1, key: value}
    if nested:
        doc = [{"wrap": doc}]
    _expect_refusal(PROJ._stdlib_jcs_dumps, doc)
    _expect_refusal(rfc8785.dumps, doc)
    with pytest.raises(AE.MalformedRecordError):
        AE.jcs_dumps(doc)


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(
    st.one_of(
        st.integers(min_value=MAX_SAFE_INT + 1, max_value=10**30),
        st.integers(min_value=-(10**30), max_value=-MAX_SAFE_INT - 1),
    )
)
@example(MAX_SAFE_INT + 1)
@example(-MAX_SAFE_INT - 1)
def test_integers_outside_the_safe_range_are_refused(n: int) -> None:
    for doc in (n, [n], {"k": n}):
        _expect_refusal(PROJ._stdlib_jcs_dumps, doc)
        _expect_refusal(rfc8785.dumps, doc)
        with pytest.raises(AE.MalformedRecordError):
            AE.jcs_dumps(doc)


@settings(derandomize=True, database=None, deadline=None, max_examples=60)
@given(st.integers(min_value=0xD800, max_value=0xDFFF), st.booleans())
@example(0xD800, True)
@example(0xDFFF, False)
def test_lone_surrogates_are_refused_in_values_and_keys(code: int, as_key: bool) -> None:
    lone = "a" + chr(code)
    doc = {lone: 1} if as_key else [lone]
    _expect_refusal(PROJ._stdlib_jcs_dumps, doc)
    _expect_refusal(rfc8785.dumps, doc)
    with pytest.raises(AE.MalformedRecordError):
        AE.jcs_dumps(doc)


nfc_text = json_text.filter(lambda s: unicodedata.is_normalized("NFC", s))


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(nfc_text, json_trees, json_trees)
@example("k", 1, 2)
@example("\ue000", [], {})
@example("\U00010000", None, False)
def test_duplicate_keys_are_refused_by_the_strict_parser(key: str, first: Any, second: Any) -> None:
    def enc(v: Any) -> str:
        return json.dumps(v, ensure_ascii=False, allow_nan=False)

    dup = "{" + enc(key) + ":" + enc(first) + "," + enc(key) + ":" + enc(second) + "}"
    with pytest.raises(AE.MalformedRecordError):
        AE.parse_strict_json(dup)
    with pytest.raises(AE.MalformedRecordError):
        AE.parse_strict_json(dup.encode("utf-8"))


@settings(derandomize=True, database=None, deadline=None, max_examples=60)
@given(st.sampled_from(["NaN", "Infinity", "-Infinity"]), st.booleans())
@example("NaN", False)
@example("-Infinity", True)
def test_non_finite_constants_are_refused_by_the_strict_parser(token: str, as_key_sibling: bool) -> None:
    text = '{"a":' + token + "}" if as_key_sibling else "[" + token + "]"
    with pytest.raises(AE.MalformedRecordError):
        AE.parse_strict_json(text)


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(
    st.tuples(
        st.text(alphabet="abc xyz", max_size=3),
        st.sampled_from(["e\u0301", "a\u030a", "A\u0300", "o\u0308", "\u1100\u1161", "a\u0323\u0302"]),
        st.text(alphabet="abc", max_size=3),
    ).map("".join),
    st.booleans(),
)
@example("e\u0301", False)
@example("a\u030a", True)
def test_non_nfc_strings_are_refused_by_the_strict_parser(text: str, in_key: bool) -> None:
    assume(not unicodedata.is_normalized("NFC", text))
    doc = {text: 1} if in_key else {"k": text}
    raw = json.dumps(doc, ensure_ascii=False)
    with pytest.raises(AE.MalformedRecordError) as exc:
        AE.parse_strict_json(raw)
    assert exc.value.code == "non_nfc_string"


nfc_trees = st.recursive(
    st.one_of(st.none(), st.booleans(), json_ints, json_floats, nfc_text),
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(nfc_text, children, max_size=3),
    ),
    max_leaves=10,
)


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(nfc_trees)
@example({"\ue000": [1, 2.5], "\U00010000": None})
def test_strict_parse_then_canonicalize_matches_reference(doc: Any) -> None:
    raw = json.dumps(doc, ensure_ascii=False, allow_nan=False)
    parsed = AE.parse_strict_json(raw)
    assert AE.jcs_dumps(parsed) == rfc8785.dumps(doc)
    assert AE.canonical_sha256(parsed) == AE.canonical_sha256(doc)


@settings(derandomize=True, database=None, deadline=None, max_examples=120)
@given(json_trees, json_trees)
@example(True, 1)
@example(False, 0)
@example(0, False)
@example(1.0, 1)
@example(-0.0, 0)
def test_jcs_equal_is_type_preserving_and_matches_reference_bytes(a: Any, b: Any) -> None:
    assert AE.jcs_equal(a, a)
    assert AE.jcs_equal(a, b) == (rfc8785.dumps(a) == rfc8785.dumps(b))


# ---------------------------------------------------------------------------
# Shared strategies for suites 2 and 3
# ---------------------------------------------------------------------------

SYSTEM_PATHS = [
    "/etc/hosts",
    "/private/etc/tendcf/policy.json",
    "/opt/tendcf/bin/tendcf",
    "/opt",
    "/private",
    "/private/etc",
    "/Library/LaunchDaemons/com.example.plist",
    "/usr/local/bin/tool",
    "/opt/homebrew/bin/brew",
    "/tmp/scratch",
    "/var/root/.zshrc",
    "/srv/data/file",
    "/System/Volumes/Data/Users/alice/docs/a",
    "/System/Volumes/Data",
    "/Volumes/External/a",
    "/.vol/1/2",
    "/Users",
    "/home",
    "/Users/alice",
    "/Users/Shared/x",
    "/Users/root/x",
]
HOME_SEGMENTS = [
    ".claude",
    "skills",
    "hooks",
    "settings.json",
    "settings.local.json",
    "CLAUDE.md",
    "agents",
    "commands",
    "plugins",
    ".agents",
    ".gemini",
    ".codex",
    "config.toml",
    ".local",
    "bin",
    "state",
    "tendcf",
    "fiefd",
    ".paseo",
    "config.json",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".ssh",
    ".gitconfig",
    ".config",
    "fish",
    "git",
    "systemd",
    "user",
    "Library",
    "LaunchAgents",
    "Documents",
    "notes.txt",
    "src",
    "caf\u00e9",
    "cafe\u0301",
    ".claude.json",
    "x",
]
OWNERS = ["alice"] * 6 + ["bob", "root", "nobody", "_svc", "Alice", "carol", "daemon", "shared"]
HOME_USERS = ["alice", "bob", "Alice", "ALICE", "root", "_svc", "Shared", "carol"]
EXTRA_DIR_CHOICES = [
    "/srv/state",
    "/Users/alice/proj/state",
    "/Users/alice/.claude/skills/x/",
    "/opt/tendcf/sub",
    "/home/bob/state",
]

CONFUSABLES = {"s": ["S", "\u017f"], "k": ["K", "\u212a"], "i": ["I"], "l": ["L"], "a": ["A"]}


@st.composite
def case_variant(draw: Any, text: str, nfc_stable: bool = False) -> str:
    """Re-spell `text` with upper-case and casefold-equivalent codepoints (APFS sees one name).

    One integer draw picks, per character, whether to keep it or swap in a variant; a
    second picks the swap style. `nfc_stable=True` keeps only variants that survive NFC
    (the Kelvin sign U+212A does not), because a goal file refuses non-NFC strings first.
    """
    mask = draw(st.integers(min_value=0, max_value=(1 << len(text)) - 1))
    style = draw(st.integers(min_value=0, max_value=1))
    out: list[str] = []
    for idx, ch in enumerate(text):
        if not (mask >> idx) & 1:
            out.append(ch)
            continue
        alts = [ch.upper(), *CONFUSABLES.get(ch.lower(), [])]
        if nfc_stable:
            alts = [a for a in alts if unicodedata.is_normalized("NFC", a)]
        out.append(alts[(idx + style) % len(alts)] if alts else ch)
    return "".join(out)


@st.composite
def home_paths(draw: Any) -> str:
    root = draw(st.sampled_from(["Users", "users", "USERS", "home", "Home"]))
    user = draw(st.sampled_from(HOME_USERS))
    segs = draw(st.lists(st.sampled_from(HOME_SEGMENTS), max_size=5))
    path = "/" + "/".join([root, user, *segs])
    return draw(case_variant(path)) if draw(st.booleans()) else path


BENIGN_SEGMENTS = ["Documents", "notes.txt", "src", "proj", "x", "caf\u00e9", "Pictures", "a.txt", "Music"]


@st.composite
def benign_home_paths(draw: Any) -> str:
    """Paths inside alice's home that avoid the privileged floor: the `ordinary` outcome."""
    segs = draw(st.lists(st.sampled_from(BENIGN_SEGMENTS), min_size=1, max_size=3))
    path = "/Users/alice/" + "/".join(segs)
    return draw(case_variant(path)) if draw(st.booleans()) else path


entry_paths = st.one_of(
    home_paths(),
    benign_home_paths(),
    benign_home_paths(),
    st.sampled_from(SYSTEM_PATHS).flatmap(case_variant),
)


@st.composite
def link_writer_keys(draw: Any) -> str:
    base = draw(entry_paths)
    if draw(st.booleans()):
        return base
    head, _, leaf = base.rpartition("/")
    if not head or not leaf:
        return base
    cut = draw(st.integers(min_value=1, max_value=len(leaf)))
    return f"{head}/{leaf[:cut]}*"


owners = st.sampled_from(OWNERS)
conflict_policies = st.sampled_from(["refuse", "refuse", "backup", "overwrite"])


@st.composite
def file_entries(draw: Any) -> dict[str, Any]:
    if draw(st.integers(min_value=0, max_value=4)) == 0:
        return {"state": "absent"}
    entry: dict[str, Any] = {
        "state": "present",
        "bundle": "user-docs",
        "group": "staff",
        "mode": "0644",
        "content": {"blob": {"sha256": "sha256:" + "aa" * 32, "size_bytes": 3}},
        "conflict_policy": draw(conflict_policies),
    }
    if draw(st.integers(min_value=0, max_value=9)) != 0:
        entry["owner"] = draw(owners)
    return entry


@st.composite
def symlink_entries(draw: Any, tree: str = "t1") -> dict[str, Any]:
    if draw(st.integers(min_value=0, max_value=4)) == 0:
        return {"state": "absent"}
    target = (
        {"tree": tree, "relpath": "readme.md"}
        if draw(st.booleans())
        else {"dev_path": "/Users/alice/src/dev"}
    )
    entry: dict[str, Any] = {
        "state": "present",
        "bundle": "user-docs",
        "group": "staff",
        "target": target,
        "conflict_policy": draw(conflict_policies),
    }
    if draw(st.integers(min_value=0, max_value=9)) != 0:
        entry["owner"] = draw(owners)
    return entry


def _tree(sha_byte: str) -> dict[str, Any]:
    return {"state": "present", "sha256": "sha256:" + sha_byte * 32, "file_count": 2, "total_bytes": 10}


@st.composite
def goal_docs(draw: Any, domain: str) -> dict[str, Any]:
    """A loosely-shaped goal document: the hunk-level functions only read `symlink` entries."""
    if draw(st.integers(min_value=0, max_value=5)) == 0:
        return {}
    syms = draw(st.dictionaries(entry_paths, symlink_entries(), max_size=3))
    entries: dict[str, Any] = {"artifact-tree": {"t1": _tree("11")}}
    if syms:
        entries["symlink"] = syms
    return {"domains": {domain: {"coverage": "comprehensive", "entries": entries}}}


OTHER_KINDS = ["service", "interlock", "unit-writer", "unit-package", "supervisor", "agent", "policy-tree", "trust-policy", "advisor-key"]
DOMAINS = ["docs", "user-files", "device-trust", "supervision"]


def _alice_owned(entry: dict[str, Any]) -> dict[str, Any]:
    if entry["state"] == "absent":
        return entry
    return {**entry, "owner": "alice", "conflict_policy": "refuse"}


@st.composite
def hunks(draw: Any) -> dict[str, Any]:
    kind = draw(st.sampled_from(["file", "symlink", "file", "symlink", "artifact-tree", "link-writer", *OTHER_KINDS]))
    domain = draw(st.sampled_from(DOMAINS))
    ordinary_lane = kind in ("file", "symlink") and draw(st.integers(min_value=0, max_value=2)) == 0
    if kind in ("file", "symlink"):
        make = file_entries() if kind == "file" else symlink_entries()
        entry_id = draw(entry_paths)
        if ordinary_lane:
            # alice's own non-floor path with alice-owned, non-overwrite entries: the `ordinary` outcome.
            entry_id = draw(benign_home_paths())
            make = make.map(_alice_owned)
    elif kind == "artifact-tree":
        entry_id, make = "t1", st.sampled_from([_tree("11"), _tree("22")])
    elif kind == "link-writer":
        entry_id, make = draw(link_writer_keys()), st.just({"state": "present", "writer": "paseo"})
    else:
        entry_id, make = "thing", st.just({"state": "present"})
    shape = draw(st.sampled_from(["add", "delete", "update", "update"]))
    old = None if shape == "add" else draw(make)
    new = None if shape == "delete" else draw(make)
    if shape == "update" and old is not None and old.get("state") == "present" and draw(st.booleans()):
        # Same principal, one field changed: the usual real-world edit.
        new = {**old, "conflict_policy": "backup"} if ordinary_lane else {**old, "bundle": "other"}
    if shape == "add" and kind in ("file", "symlink") and not ordinary_lane and draw(st.integers(min_value=0, max_value=3)) == 0:
        new = {"state": "absent"}  # first-adoption (ownerless) tombstone
    return {
        "domain": domain,
        "kind": kind,
        "entry_id": entry_id,
        "old": old,
        "new": new,
        "baseline": draw(goal_docs(domain)),
        "proposed": draw(goal_docs(domain)),
    }


def _fake_users(owner: str) -> str | None:
    return f"/Users/{owner}"


def _fake_linux(owner: str) -> str | None:
    return f"/home/{owner}"


def _fake_nested(owner: str) -> str | None:
    return "/Users/alice/nest" if owner == "alice" else f"/Users/{owner}"


def _fake_unknown(owner: str) -> str | None:
    return f"/Users/{owner}" if owner == "alice" else None


def _fake_shared_home(owner: str) -> str | None:
    return "/Users/alice"  # every account resolves to alice's home


RESOLVERS = {
    "none": None,
    "users": _fake_users,
    "linux": _fake_linux,
    "nested": _fake_nested,
    "unknown": _fake_unknown,
    "shared-home": _fake_shared_home,
}
resolver_names = st.sampled_from(sorted(RESOLVERS))
extra_dirs = st.lists(st.sampled_from(EXTRA_DIR_CHOICES), max_size=2).map(tuple)


def _args(h: dict[str, Any]) -> tuple[Any, ...]:
    return (h["domain"], h["kind"], h["entry_id"], h["old"], h["new"], h["baseline"], h["proposed"])


# ---------------------------------------------------------------------------
# Suite 2a: v11 hunk class derivation vs the independent oracle
# ---------------------------------------------------------------------------

_ADD_TOMBSTONE = {
    "domain": "user-files",
    "kind": "file",
    "entry_id": "/Users/alice/Documents/notes.txt",
    "old": None,
    "new": {"state": "absent"},
    "baseline": {},
    "proposed": {},
}
_UPPER_SKILLS = {
    "domain": "user-files",
    "kind": "file",
    "entry_id": "/USERS/ALICE/.CLAUDE/SKILLS/Review/SKILL.md",
    "old": None,
    "new": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
    "baseline": {},
    "proposed": {},
}
_LONG_S = {
    "domain": "user-files",
    "kind": "symlink",
    "entry_id": "/Users/alice/.\u017fsh/config",
    "old": None,
    "new": {"state": "present", "owner": "alice", "conflict_policy": "refuse"},
    "baseline": {},
    "proposed": {},
}


@settings(derandomize=True, database=None, deadline=None, max_examples=120)
@given(hunks(), resolver_names, extra_dirs)
@example(_ADD_TOMBSTONE, "none", ())
@example(_ADD_TOMBSTONE, "users", ())
@example(_UPPER_SKILLS, "none", ())
@example(_UPPER_SKILLS, "users", ())
@example(_LONG_S, "none", ())
def test_hunk_class_matches_the_reference_oracle(h: dict[str, Any], rname: str, extra: tuple[str, ...]) -> None:
    resolver = RESOLVERS[rname]
    got = V11C.derive_v11_hunk_class(*_args(h), pw_dir_resolver=resolver, extra_state_dirs=extra)
    assert got == ORACLE.hunk_class(*_args(h), resolver=resolver, extra=extra), (rname, h)
    assert got in ("ordinary", "privileged")
    event(f"kind={h['kind']} class={got}")


FLOOR_PATHS = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/CLAUDE.md",
    ".claude/hooks/pre.sh",
    ".claude/skills/review/SKILL.md",
    ".claude/agents/a.md",
    ".claude/commands/c.md",
    ".claude/plugins/p",
    ".claude.json",
    ".agents/skills/s",
    ".gemini/skills/s",
    ".gemini/settings.json",
    ".codex/config.toml",
    ".local/bin/tool",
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
    ".config/fish/config.fish",
    ".ssh/config",
    ".gitconfig",
    ".config/git/ignore",
    "Library/LaunchAgents/com.x.plist",
    ".config/systemd/user/x.service",
    ".local/state/tendcf/baseline.json",
    ".local/state/fiefd/x",
    # proper ancestors of the floor
    ".claude",
    ".local",
    ".config",
    "Library",
    ".local/state",
]


@st.composite
def floor_paths_for_alice(draw: Any) -> str:
    rel = draw(st.sampled_from(FLOOR_PATHS))
    path = "/Users/alice/" + rel
    # Case folding and casefold-equivalent codepoints; keep what APFS would treat as the same name.
    return draw(case_variant(path))


@settings(derandomize=True, database=None, deadline=None, max_examples=150)
@given(
    floor_paths_for_alice(),
    st.sampled_from(["file", "symlink"]),
    st.sampled_from(["none", "users"]),
    st.sampled_from(["present", "tombstone"]),
)
@example("/Users/alice/.claude/skills", "file", "none", "present")
@example("/Users/alice/.CLAUDE/SKILLS", "file", "users", "present")
@example("/Users/alice/.claude/skills/e\u0301/x", "symlink", "none", "present")
@example("/Users/alice/.\u017fsh", "file", "none", "tombstone")
def test_privileged_floor_paths_are_never_ordinary(path: str, kind: str, rname: str, shape: str) -> None:
    resolver = RESOLVERS[rname]
    present = {"state": "present", "owner": "alice", "conflict_policy": "refuse"}
    if shape == "present":
        old, new = None, present
    else:
        old, new = present, {"state": "absent"}  # present -> absent inherits old.owner
    cls = V11C.derive_v11_hunk_class("user-files", kind, path, old, new, {}, {}, pw_dir_resolver=resolver)
    assert cls == "privileged", path
    assert V11C.is_v11_r1_carved_out("user-files", kind, path, old, new, {}, {}, pw_dir_resolver=resolver)


# Every independently specified home-floor entry, checked directly (not by sampling). This is a
# behavioural guarantee: each path the oracle lists must stay privileged and R1-carved-out in
# production. Some entries are also covered by a listed parent through descendant matching (for
# example `.paseo/config.json` under `.paseo`), so the behaviour alone cannot prove production still
# lists every entry; the table-membership test below pins that separately and exactly.
HOME_FLOOR_RELS = sorted("/".join(segs) for segs in ORACLE.HOME_FLOOR)


@pytest.mark.parametrize("rel", HOME_FLOOR_RELS)
@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_every_home_floor_entry_is_privileged_and_r1_carved_out(rel: str, kind: str) -> None:
    path = f"/Users/alice/{rel}"
    # Matching non-root owner, non-overwrite policy: nothing but the floor itself can elevate this.
    new = {"state": "present", "owner": "alice", "conflict_policy": "refuse"}
    args = ("user-files", kind, path, None, new, {}, {})
    assert ORACLE.hunk_class(*args, resolver=_fake_users) == "privileged", rel
    assert ORACLE.r1_carved_out(*args, resolver=_fake_users) is True, rel
    assert V11C.derive_v11_hunk_class(*args, pw_dir_resolver=_fake_users) == "privileged", rel
    assert V11C.is_v11_r1_carved_out(*args, pw_dir_resolver=_fake_users) is True, rel


# E9 (operator ruling, 2026-12-13): seven more validator-held privileged home paths. Each is asserted
# directly (exact, descendant where it is a directory entry, mixed case) against the oracle AND production,
# on both the macOS (`/Users`) and Linux (`/home`) home layouts, with a matching non-root owner and a
# non-overwrite policy so nothing but the floor itself can make the hunk privileged.
E9_PATHS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (".config/gh", ("hosts.yml", "config.yml")),
    (".aws", ("credentials", "config")),
    (".npmrc", ()),
    (".gnupg", ("pubring.kbx", "private-keys-v1.d/k.key")),
    (".cargo", ("config.toml", "bin/cargo")),
    ("AGENTS.md", ()),
    ("CLAUDE.md", ()),
)


def _e9_variants() -> list[str]:
    out: list[str] = []
    for rel, kids in E9_PATHS:
        out.append(rel)
        out.append(rel.upper())
        out.append(rel.lower())
        out.append(rel.title())
        out.extend(f"{rel}/{k}" for k in kids)
        out.extend(f"{rel.upper()}/{k.upper()}" for k in kids)
    return sorted(set(out))


@pytest.mark.parametrize("resolver", [_fake_users, _fake_linux], ids=["users", "linux-home"])
@pytest.mark.parametrize("kind", ["file", "symlink"])
@pytest.mark.parametrize("rel", _e9_variants())
def test_e9_seven_paths_are_privileged_and_r1_carved_out(rel: str, kind: str, resolver) -> None:
    home = resolver("alice")
    path = f"{home}/{rel}"
    new = {"state": "present", "owner": "alice", "conflict_policy": "refuse"}
    args = ("user-files", kind, path, None, new, {}, {})
    assert ORACLE.hunk_class(*args, resolver=resolver) == "privileged", path
    assert ORACLE.r1_carved_out(*args, resolver=resolver) is True, path
    assert V11C.derive_v11_hunk_class(*args, pw_dir_resolver=resolver) == "privileged", path
    assert V11C.is_v11_r1_carved_out(*args, pw_dir_resolver=resolver) is True, path


def test_e9_seven_paths_are_in_both_tables() -> None:
    for rel in (".config/gh", ".aws", ".npmrc", ".gnupg", ".cargo", "agents.md", "claude.md"):
        assert rel in V11C.HOME_PRIVILEGED_RELPATHS_FOLDED, rel
        assert rel in HOME_FLOOR_RELS, rel
    assert len(V11C.HOME_PRIVILEGED_RELPATHS_FOLDED) == len(set(V11C.HOME_PRIVILEGED_RELPATHS_FOLDED))


@pytest.mark.parametrize("rel", ["AGENTS.md.bak", "CLAUDE.md.orig", ".npmrc.d/x", ".awsx/y", ".cargo-cache/z", "Documents/AGENTS.md"])
def test_e9_lookalikes_stay_ordinary(rel: str) -> None:
    new = {"state": "present", "owner": "alice", "conflict_policy": "refuse"}
    args = ("user-files", "file", f"/Users/alice/{rel}", None, new, {}, {})
    assert ORACLE.hunk_class(*args, resolver=_fake_users) != "privileged", rel
    assert V11C.derive_v11_hunk_class(*args, pw_dir_resolver=_fake_users) != "privileged", rel


def test_production_home_floor_table_lists_exactly_the_oracle_entries() -> None:
    # Compares the two independently written tables directly; the oracle never imports production.
    assert {ORACLE.fold(rel) for rel in HOME_FLOOR_RELS} == set(V11C.HOME_PRIVILEGED_RELPATHS_FOLDED)


def test_home_floor_oracle_lists_the_shell_startup_files() -> None:
    # Guard the oracle's own data: the five startup files the generators once omitted.
    for name in (".zshenv", ".zlogin", ".zlogout", ".bash_profile", ".bash_login"):
        assert name in HOME_FLOOR_RELS


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(entry_paths, st.sampled_from(["file", "symlink"]), st.sampled_from(["old", "new", "both"]), resolver_names)
@example("/Users/alice/Documents/notes.txt", "file", "old", "users")
@example("/Users/alice/Documents/notes.txt", "symlink", "new", "none")
def test_conflict_policy_overwrite_is_always_privileged(path: str, kind: str, side: str, rname: str) -> None:
    resolver = RESOLVERS[rname]
    ow = {"state": "present", "owner": "alice", "conflict_policy": "overwrite"}
    ok = {"state": "present", "owner": "alice", "conflict_policy": "refuse"}
    old = ow if side in ("old", "both") else ok
    new = ow if side in ("new", "both") else ok
    assert V11C.derive_v11_hunk_class("user-files", kind, path, old, new, {}, {}, pw_dir_resolver=resolver) == "privileged"
    assert V11C.is_v11_r1_carved_out("user-files", kind, path, old, new, {}, {}, pw_dir_resolver=resolver)


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(entry_paths, st.sampled_from(["file", "symlink"]), resolver_names, st.sampled_from(["tombstone", "present-ownerless", "delete-ownerless"]))
@example("/Users/alice/Documents/notes.txt", "file", "users", "tombstone")
@example("/Users/alice/Documents/notes.txt", "symlink", "none", "tombstone")
def test_ownerless_hunks_fail_closed_to_privileged(path: str, kind: str, rname: str, shape: str) -> None:
    resolver = RESOLVERS[rname]
    if shape == "tombstone":
        old, new = None, {"state": "absent"}
    elif shape == "present-ownerless":
        old, new = None, {"state": "present", "conflict_policy": "refuse"}
    else:
        old, new = {"state": "absent"}, None
    assert V11C.derive_v11_hunk_class("user-files", kind, path, old, new, {}, {}, pw_dir_resolver=resolver) == "privileged"
    assert V11C.is_v11_r1_carved_out("user-files", kind, path, old, new, {}, {}, pw_dir_resolver=resolver)


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(st.sampled_from(["file", "symlink", "service", "agent", "artifact-tree", "supervisor"]), entry_paths, resolver_names)
@example("file", "/Users/alice/Documents/notes.txt", "users")
@example("artifact-tree", "t1", "none")
def test_device_trust_hunks_are_always_privileged(kind: str, entry_id: str, rname: str) -> None:
    resolver = RESOLVERS[rname]
    assert V11C.derive_v11_hunk_class("device-trust", kind, entry_id, None, {"state": "present"}, {}, {}, pw_dir_resolver=resolver) == "privileged"


# ---------------------------------------------------------------------------
# Suite 3: v11 R1 carve-outs vs the independent oracle
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=120)
@given(hunks(), resolver_names, extra_dirs)
@example(_ADD_TOMBSTONE, "none", ())
@example(_UPPER_SKILLS, "users", ())
@example(_LONG_S, "none", ())
def test_r1_carve_out_matches_the_reference_oracle_and_covers_every_privileged_hunk(h: dict[str, Any], rname: str, extra: tuple[str, ...]) -> None:
    resolver = RESOLVERS[rname]
    got = V11C.is_v11_r1_carved_out(*_args(h), pw_dir_resolver=resolver, extra_state_dirs=extra)
    assert got is ORACLE.r1_carved_out(*_args(h), resolver=resolver, extra=extra), (rname, h)
    event(f"kind={h['kind']} carved_out={got}")
    # R1 must be a superset of privileged for file/symlink/artifact-tree (2026-12-02 /steps ruling)
    # and must cover every device-trust kind except `supervisor` (R1/R7).
    cls = V11C.derive_v11_hunk_class(*_args(h), pw_dir_resolver=resolver, extra_state_dirs=extra)
    if h["kind"] in ("file", "symlink", "artifact-tree") and cls == "privileged":
        assert got, h
    if h["domain"] == "device-trust" and h["kind"] != "supervisor":
        assert got, h
    if not got:
        assert cls == "ordinary" or h["kind"] == "link-writer" or h["domain"] == "device-trust"


@settings(derandomize=True, database=None, deadline=None, max_examples=150)
@given(link_writer_keys(), resolver_names, extra_dirs)
@example("/Users/alice/.claude/skills/paseo*", "none", ())
@example("/Users/alice/.CLAUDE/SKILLS/paseo*", "users", ())
@example("/Users/alice/.claude/ski*", "none", ())
@example("/Users/alice/.cl*", "users", ())
@example("/Users/alice/.z*", "none", ())
@example("/Users/alice/Documents/x*", "users", ())
@example("/Users/alice/.\u017fs*", "none", ())
@example("/Users/a*", "none", ())
@example("/Us*", "none", ())
@example("/opt/tend*", "none", ())
@example("/tmp*", "none", ())
def test_link_writer_privilege_matches_the_reference_oracle(key: str, rname: str, extra: tuple[str, ...]) -> None:
    resolver = RESOLVERS[rname]
    got = V11C.is_privileged_link_writer_key(key, pw_dir_resolver=resolver, extra_state_dirs=extra)
    assert got is ORACLE.link_writer_privileged(key, resolver, extra), (rname, key)
    event(f"glob={key.endswith('*')} privileged={got}")
    carved = V11C.is_v11_r1_carved_out("user-files", "link-writer", key, None, {"state": "present", "writer": "paseo"}, {}, {}, pw_dir_resolver=resolver, extra_state_dirs=extra)
    assert carved is got


CARVED_OUT_DEVICE_TRUST_KINDS = ["policy-tree", "trust-policy", "agent", "advisor-key", "supervisor", "service", "unit-writer", "file", "artifact-tree"]


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(st.sampled_from(CARVED_OUT_DEVICE_TRUST_KINDS), resolver_names)
@example("agent", "none")
@example("supervisor", "none")
def test_device_trust_r1_carve_out_excludes_only_supervisor(kind: str, rname: str) -> None:
    carved = V11C.is_v11_r1_carved_out("device-trust", kind, "thing", None, {"state": "present"}, {}, {}, pw_dir_resolver=RESOLVERS[rname])
    assert carved is (kind != "supervisor")


# ---------------------------------------------------------------------------
# Suite 2b/3b: authoritative diff + analyze_diff_classes + check_standing_carve_out
# on real, structurally valid v11 goal-file pairs
# ---------------------------------------------------------------------------

KEY_OWNER = "ed25519:" + "22" * 32
KEY_COVERED = "ed25519:" + "33" * 32
TRUST_DOMAIN = {
    "coverage": "comprehensive",
    "entries": {
        "advisor-key": {
            KEY_OWNER: {"role": "owner", "state": "present"},
            KEY_COVERED: {"role": "covered-signer", "state": "present"},
        },
        "agent": {"tendcf-agent": {"sha256": "sha256:" + "d4" * 32, "state": "present", "version": "ops-v1.0.0"}},
        "policy-tree": {"tree": {"sha256": "sha256:" + "c3" * 32, "state": "present"}},
        "supervisor": {"host": {"name": "launchd", "state": "present"}},
        "trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}},
    },
}

# Mutually non-overlapping canonical paths: every subset is a valid goal file.
POOL_PATHS = [
    "/Users/alice/Documents/notes.txt",
    "/Users/alice/src/proj/readme.md",
    "/Users/alice/Caf\u00e9/menu.txt",
    "/Users/alice/.claude/skills/review/SKILL.md",
    "/Users/alice/.zshrc",
    "/Users/alice/.local/state/tendcf/x",
    "/Users/bob/Documents/b.txt",
    "/etc/hosts",
    "/opt/tendcf/bin/x",
]
GOAL_OWNERS = st.sampled_from(["alice", "bob", "root", "nobody", "_svc"])  # all valid unix names
POOL_LINK_WRITERS = [
    "/Users/alice/.claude/skills/paseo*",
    "/Users/alice/.local/bin/mise*",
    "/Users/alice/Library/LaunchAgents/com.vendor.*",
    "/Users/alice/Documents/vendor-sync*",
]


@st.composite
def user_domains(draw: Any, benign: bool = False) -> dict[str, Any] | None:
    """A `user-files` domain; `benign=True` keeps to alice's non-floor paths so diffs stay `ordinary`."""
    coverage = draw(st.sampled_from(["comprehensive", "not-yet-migrated", "deliberately-unmanaged", None]))
    if coverage is None:
        return None
    if coverage == "deliberately-unmanaged":
        return {"coverage": coverage}
    files: dict[str, Any] = {}
    symlinks: dict[str, Any] = {}
    uses_tree = False
    for path in POOL_PATHS[:3] if benign else POOL_PATHS:
        choice = draw(st.sampled_from(["none", "none", "file", "symlink"]))
        if choice == "none":
            continue
        spelled = draw(case_variant(path, nfc_stable=True)) if draw(st.booleans()) else path
        if choice == "file":
            files[spelled] = draw(file_entries())
            if files[spelled].get("state") == "present":
                files[spelled]["owner"] = "alice" if benign else draw(GOAL_OWNERS)
                if benign:
                    files[spelled]["conflict_policy"] = draw(st.sampled_from(["refuse", "backup"]))
            continue
        entry = draw(symlink_entries())
        if entry["state"] == "present":
            entry["owner"] = "alice" if benign else draw(GOAL_OWNERS)
            if benign:
                entry["conflict_policy"] = draw(st.sampled_from(["refuse", "backup"]))
            if "tree" in entry["target"] or coverage == "comprehensive":
                entry["target"] = {"tree": "t1", "relpath": "readme.md"}
                uses_tree = True
        symlinks[spelled] = entry
    link_writers = {
        draw(case_variant(key, nfc_stable=True)) if draw(st.booleans()) else key: {"state": "present", "writer": draw(st.sampled_from(["paseo", "homebrew", "mise", "third-party"]))}
        for key in ([] if benign else POOL_LINK_WRITERS)
        if draw(st.booleans())
    }
    entries: dict[str, Any] = {}
    if uses_tree:
        entries["artifact-tree"] = {"t1": _tree(draw(st.sampled_from(["11", "22"])))}
    if files:
        entries["file"] = files
    if symlinks:
        entries["symlink"] = symlinks
    if link_writers:
        entries["link-writer"] = link_writers
    dom: dict[str, Any] = {"coverage": coverage}
    if entries:
        dom["entries"] = entries
    return dom


@st.composite
def goal_files(draw: Any, benign: bool = False) -> dict[str, Any]:
    domains: dict[str, Any] = {"device-trust": TRUST_DOMAIN}
    dom = draw(user_domains(benign=benign))
    if dom is not None:
        domains["user-files"] = dom
    goal = {"schema_version": 11, "host": HOST, "domains": domains}
    errors = V11C.validate_v11_goal_structure(goal)
    assert errors == [], errors  # the strategy builds only valid goal files, never filters
    return goal


goal_pairs = st.one_of(
    st.tuples(goal_files(), goal_files()),
    st.tuples(goal_files(benign=True), goal_files(benign=True)),
    st.tuples(goal_files(benign=True), goal_files()),
).filter(lambda p: p[0] != p[1])


def _expected_diff(base: dict[str, Any], prop: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    hunks_out: dict[str, Any] = {}
    cov_out: dict[str, Any] = {}
    for dom in sorted(set(base["domains"]) | set(prop["domains"])):
        od, nd = base["domains"].get(dom), prop["domains"].get(dom)
        oc = od["coverage"] if od else "undeclared"
        nc = nd["coverage"] if nd else "undeclared"
        if oc != nc:
            cov_out[dom] = {"old": oc, "new": nc}
        oe = (od or {}).get("entries") or {}
        ne = (nd or {}).get("entries") or {}
        for kind in sorted(set(oe) | set(ne)):
            ob, nb = oe.get(kind) or {}, ne.get(kind) or {}
            for eid in sorted(set(ob) | set(nb)):
                if eid in ob and eid in nb:
                    if ob[eid] != nb[eid]:
                        hunks_out.setdefault(dom, {}).setdefault(kind, {})[eid] = {"old": ob[eid], "new": nb[eid]}
                elif eid in nb:
                    hunks_out.setdefault(dom, {}).setdefault(kind, {})[eid] = {"new": nb[eid]}
                else:
                    hunks_out.setdefault(dom, {}).setdefault(kind, {})[eid] = {"old": ob[eid]}
    return hunks_out, cov_out


def _flat(hunks_doc: dict[str, Any]) -> list[tuple[str, str, str, dict[str, Any]]]:
    return [(d, k, e, h) for d, ks in hunks_doc.items() for k, es in ks.items() for e, h in es.items()]


PAIR_RESOLVERS = st.sampled_from(["users", "linux", "nested", "unknown", "shared-home"])

def _with_cov(cov: str | None) -> dict[str, Any]:
    doms: dict[str, Any] = {"device-trust": TRUST_DOMAIN}
    if cov is not None:
        doms["user-files"] = {"coverage": cov}
    return {"schema_version": 11, "host": HOST, "domains": doms}


@settings(derandomize=True, database=None, deadline=None, max_examples=60)
@given(goal_pairs, PAIR_RESOLVERS, extra_dirs)
@example((_with_cov("comprehensive"), _with_cov("not-yet-migrated")), "users", ())
@example((_with_cov("comprehensive"), _with_cov(None)), "users", ())
@example((_with_cov("not-yet-migrated"), _with_cov(None)), "users", ())
@example((_with_cov(None), _with_cov("comprehensive")), "users", ())
@example((_with_cov("not-yet-migrated"), _with_cov("deliberately-unmanaged")), "users", ())
@example((_with_cov("deliberately-unmanaged"), _with_cov("comprehensive")), "users", ())
def test_authoritative_diff_and_class_aggregation_match_the_reference(pair: tuple[dict[str, Any], dict[str, Any]], rname: str, extra: tuple[str, ...]) -> None:
    base, prop = pair
    resolver = RESOLVERS[rname]
    diff = AE.compute_authoritative_diff(base, prop, HOST)
    exp_hunks, exp_cov = _expected_diff(base, prop)
    assert diff.get("hunks", {}) == exp_hunks
    assert diff.get("coverage_changes", {}) == exp_cov

    overall, per_item = AE.analyze_diff_classes(diff, baseline_goal=base, proposed_goal=prop, pw_dir_resolver=resolver, extra_state_dirs=extra)
    expected_items = {
        ORACLE.hunk_class(d, k, e, h.get("old"), h.get("new"), base, prop, resolver, extra) for d, k, e, h in _flat(exp_hunks)
    } | {ORACLE.coverage_class(c["old"], c["new"]) for c in exp_cov.values()}
    assert per_item == expected_items
    assert overall == ("privileged" if "privileged" in expected_items else "ordinary")
    event(f"overall={overall} hunks={bool(exp_hunks)} coverage_changes={bool(exp_cov)}")

    # R1 gate: refused exactly when some hunk is carved out by the oracle.
    expected_carved = any(
        ORACLE.r1_carved_out(d, k, e, h.get("old"), h.get("new"), base, prop, resolver, extra) for d, k, e, h in _flat(exp_hunks)
    )
    try:
        AE.check_standing_carve_out(diff, baseline_goal=base, proposed_goal=prop, pw_dir_resolver=resolver, extra_state_dirs=extra)
    except AE.ScopeError as exc:
        assert expected_carved and exc.code == "carve_out_v11_r1", exc.code
    else:
        assert not expected_carved


@settings(derandomize=True, database=None, deadline=None, max_examples=50)
@given(goal_pairs, PAIR_RESOLVERS, st.data())
def test_worst_class_aggregation_is_monotone_over_sub_diffs(pair: tuple[dict[str, Any], dict[str, Any]], rname: str, data: st.DataObject) -> None:
    base, prop = pair
    resolver = RESOLVERS[rname]
    diff = AE.compute_authoritative_diff(base, prop, HOST)
    full_overall, full_items = AE.analyze_diff_classes(diff, baseline_goal=base, proposed_goal=prop, pw_dir_resolver=resolver)
    flat = _flat(diff.get("hunks", {}))
    cov = sorted(diff.get("coverage_changes", {}))
    parts: list[tuple[str, Any]] = [("h", h) for h in flat] + [("c", c) for c in cov]
    keep = data.draw(st.lists(st.booleans(), min_size=len(parts), max_size=len(parts)))
    chosen = [p for p, k in zip(parts, keep, strict=True) if k]
    assume(chosen)
    sub: dict[str, Any] = {k: v for k, v in diff.items() if k not in ("hunks", "coverage_changes")}
    for tag, part in chosen:
        if tag == "h":
            d, k, e, h = part
            sub.setdefault("hunks", {}).setdefault(d, {}).setdefault(k, {})[e] = h
        else:
            sub.setdefault("coverage_changes", {})[part] = diff["coverage_changes"][part]
    sub_overall, sub_items = AE.analyze_diff_classes(sub, baseline_goal=base, proposed_goal=prop, pw_dir_resolver=resolver)
    rank = AE.CEREMONY_RANK
    assert sub_items <= full_items
    assert rank[sub_overall] <= rank[full_overall]
    if sub_overall == "privileged":
        assert full_overall == "privileged"


@settings(derandomize=True, database=None, deadline=None, max_examples=40)
@given(goal_files())
@example(_with_cov("comprehensive"))
def test_identical_goal_files_have_no_authoritative_diff(goal: dict[str, Any]) -> None:
    with pytest.raises(AE.ScopeError) as exc:
        AE.compute_authoritative_diff(goal, json.loads(json.dumps(goal)), HOST)
    assert exc.value.code == "empty_diff"


COVERAGE_VALUES = ["comprehensive", "not-yet-migrated", "deliberately-unmanaged", "undeclared"]


@settings(derandomize=True, database=None, deadline=None, max_examples=60)
@given(st.sampled_from(COVERAGE_VALUES), st.sampled_from(COVERAGE_VALUES))
@example("comprehensive", "not-yet-migrated")
@example("comprehensive", "undeclared")
@example("deliberately-unmanaged", "comprehensive")
def test_coverage_transition_class_and_device_trust_gate(old: str, new: str) -> None:
    assume(old != new)
    assert AE.derive_coverage_change_class(old, new) == ORACLE.coverage_class(old, new)
    diff = {"schema_version": 11, "coverage_changes": {"device-trust": {"old": old, "new": new}}}
    with pytest.raises(AE.ScopeError) as exc:
        AE.check_standing_carve_out(diff, baseline_goal={}, proposed_goal={})
    assert exc.value.code == "carve_out_device_trust"


# ---------------------------------------------------------------------------
# Tripwire: nothing in this module may run non-derandomized or with a database
# ---------------------------------------------------------------------------


def test_every_property_here_is_derandomized_without_database_or_deadline() -> None:
    checked = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_"):
            continue
        cfg = getattr(fn, "_hypothesis_internal_use_settings", None)
        if cfg is None or not hasattr(fn, "hypothesis"):
            continue
        checked += 1
        assert cfg.derandomize is True, name
        assert cfg.database is None, name
        assert cfg.deadline is None, name
        assert cfg.max_examples >= 40, name
    assert checked >= 20
