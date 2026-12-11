"""Phase 1 U1 pinned, derandomized `hypothesis` property suite (suite 4).

Single-writer / path-normalization / `link-writer` collision parity between
`tools/v11_contract.py` (the validator the device runs) and
`compiler/tendcf/user_scope.py` (the compiler that authors goal files), both
checked against the independent oracle in `tests/property/v11_oracle.py`:

* `darwin_norm_key`, `proper_ancestors`, `is_darwin_unresolved_alias` agree
  across tools, compiler and oracle on arbitrary home-relative and system paths,
  under case folding, NFC/NFD re-spelling and casefold-equivalent codepoints.
* `link_writer_matches_path`, `link_writers_conflict` and
  `link_writer_conflicts_with_managed_path` agree across all three, are
  invariant under re-spelling, and (for conflicts) symmetric.
* `compile_user_scope` is deterministic and reports a `link-writer collision`
  / `overlapping link-writer claims` finding exactly when the oracle sees one,
  and the tools-side `validate_v11_goal_structure` reports the same collisions
  on the same inputs.

`hypothesis` is a dev-group dependency of the locked compiler environment only;
`tools/` stays pure stdlib. All tests are derandomized (`derandomize=True`,
`database=None`, `deadline=None`).
"""

from __future__ import annotations

import importlib.util
import sys
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from hypothesis import assume, event, example, given, settings
from hypothesis import strategies as st

from tendcf import user_scope as US
from tendcf.sitemodel import Document
from tendcf.user_scope import HostUser, compile_user_scope

REPO_ROOT = Path(__file__).resolve().parents[2]
HOST_KEY = "ed25519:" + "11" * 32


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


V11C = _load("_tendcf_cprop_v11_contract", REPO_ROOT / "tools" / "v11_contract.py")
ORACLE = _load("_tendcf_cprop_v11_oracle", REPO_ROOT / "tests" / "property" / "v11_oracle.py")

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Small alphabet on purpose: collisions, ancestry and prefix overlaps must be common.
NFC_SEGMENTS = [
    "Users", "users", "alice", "Alice", "ALICE", ".claude", ".CLAUDE", "skills", "SKILLS",
    "paseo", "Paseo", "PASEO", "paseo-extra", "pas", "p", "a", "A", "b",
    "tmp", "TMP", "etc", "var", "private", "caf\u00e9", "CAF\u00c9", "\u017fk", "sk", "x", "X",
    "\u0390", "\u03aa\u0301",  # same APFS name only under the full NFD->casefold->NFC closure
]  # fmt: skip
NFD_SEGMENTS = ["cafe\u0301", "CAFE\u0301", "A\u030a"]  # canonically equal to NFC spellings
CONFUSABLE = {"s": ["S", "\u017f"], "k": ["K", "\u212a"], "a": ["A"], "p": ["P"], "e": ["E"]}

nfc_path_tails = st.lists(st.sampled_from(NFC_SEGMENTS), min_size=1, max_size=4)
any_path_tails = st.lists(st.sampled_from([*NFC_SEGMENTS, *NFD_SEGMENTS]), min_size=1, max_size=4)
alias_prefixes = st.sampled_from([[], [], [], ["System", "Volumes", "Data"], ["system", "volumes", "data"], ["Volumes"], [".vol"]])


@st.composite
def abs_paths(draw: Any, nfc_only: bool = False) -> str:
    tail = draw(nfc_path_tails if nfc_only else any_path_tails)
    prefix = [] if nfc_only else draw(alias_prefixes)
    return "/" + "/".join([*prefix, *tail])


@st.composite
def _maybe_glob(draw: Any, paths: st.SearchStrategy[str]) -> str:
    """Return the path unchanged, or as a `dir/<prefix>*` glob whose prefix is a valid one.

    A prefix made only of dots (`.*`, `..*`) is refused by the link-writer key grammar
    (it could match `..`), so such a cut keeps the full leaf as an exact key instead.
    """
    base = draw(paths)
    if not draw(st.booleans()):
        return base
    head, _, leaf = base.rpartition("/")
    prefix = leaf[: draw(st.integers(min_value=1, max_value=len(leaf)))]
    return base if prefix.strip(".") == "" else f"{head}/{prefix}*"


@st.composite
def link_writer_keys(draw: Any, nfc_only: bool = False) -> str:
    return draw(_maybe_glob(abs_paths(nfc_only=nfc_only)))


@st.composite
def managed_paths(draw: Any, nfc_only: bool = False) -> str:
    """A managed destination: a literal path, never a glob.

    Unlike a link-writer key, a managed path's final component may legitimately contain
    `*` as an ordinary filename character (the goal-file schema admits it): a lone `*`
    leaf, a `foo*` leaf, or a trailing `*` on an existing leaf. These are literal names,
    so they get their own strategy instead of the glob-prefix cut `_maybe_glob` applies
    to link-writer keys.
    """
    base = draw(abs_paths(nfc_only=nfc_only))
    shape = draw(st.integers(min_value=0, max_value=5))
    if shape == 0:
        return base + "/*"
    if shape == 1:
        return base + "/foo*"
    if shape == 2:
        return base + "*"
    return base


def issue_189_hit(lw_key: str, managed: str) -> bool:
    """The exact input class of the tracked production bug frdminc/tendcf#189.

    `tools/v11_contract.py:link_writer_intersects_ancestor` and
    `compiler/tendcf/user_scope.py` strip one trailing `*` from the target before
    listing ancestors, even when the target is a managed path. For a managed path whose
    final component is exactly `*`, the following slash strip drops the immediate parent
    directory from the ancestor search, so a link-writer that matches only that parent
    is missed. The oracle (and the spec) keeps that level. Only this predicate is
    excluded from the live parity properties; every other literal-`*` case stays live.
    """
    segs = ORACLE.key_segs(managed)
    if len(segs) < 2 or segs[-1] != "*":
        return False
    return ORACLE.lw_matches(lw_key, "/" + "/".join(segs[:-1]))


@st.composite
def respell(draw: Any, text: str, nfc_only: bool = False) -> str:
    """An APFS-equivalent spelling: NFC/NFD, upper case, casefold-equivalent codepoints.

    `nfc_only=True` yields only spellings a goal file may carry (NFC-stable): no NFD
    form and no Kelvin sign U+212A, which NFC rewrites to `K`.
    """
    form = draw(st.sampled_from(["NFC", "same"] if nfc_only else ["NFC", "NFD", "same"]))
    out = unicodedata.normalize(form, text) if form != "same" else text
    mask = draw(st.integers(min_value=0, max_value=(1 << len(out)) - 1))
    chars: list[str] = []
    for idx, ch in enumerate(out):
        if (mask >> idx) & 1 and ch != "*" and ch != "/":
            alts = [ch.upper(), *CONFUSABLE.get(ch.lower(), [])]
            if nfc_only:
                alts = [a for a in alts if unicodedata.is_normalized("NFC", a)]
            chars.append(alts[idx % len(alts)] if alts else ch)
        else:
            chars.append(ch)
    return "".join(chars)


def with_respelling(strategy: st.SearchStrategy[str]) -> st.SearchStrategy[tuple[str, str]]:
    """Pairs `(text, an APFS-equivalent respelling of text)`; examples can pass plain tuples."""
    return strategy.flatmap(lambda text: st.tuples(st.just(text), respell(text)))


def with_respellings(strategy: st.SearchStrategy[list[str]]) -> st.SearchStrategy[tuple[list[str], list[str]]]:
    """Lists and an NFC-stable respelling of each item (the compiler refuses non-NFC spellings outright)."""
    return strategy.flatmap(
        lambda items: st.tuples(st.just(items), st.tuples(*[respell(i, nfc_only=True) for i in items]).map(list))
    )


# ---------------------------------------------------------------------------
# Path-normalization parity: tools == compiler == oracle
# ---------------------------------------------------------------------------


@settings(derandomize=True, database=None, deadline=None, max_examples=150)
@given(abs_paths())
@example("/Users/alice/.claude/skills")
@example("/USERS/ALICE/.CLAUDE/SKILLS")
@example("/Users/alice/.claude/skills/cafe\u0301")
@example("/Users/alice/.claude/skills/caf\u00e9")
@example("/System/Volumes/Data/tmp/x")
@example("/tmp")
@example("/tmp*")
@example("/etc/hosts")
@example("/private/etc/hosts")
@example("/var")
@example("/Users/alice/\u0390")
@example("/Users/alice/\u03aa\u0301")
def test_darwin_norm_key_and_ancestors_agree_across_tools_compiler_and_oracle(path: str) -> None:
    key = V11C.darwin_norm_key(path)
    assert key == US.darwin_norm_key(path) == ORACLE.norm_key(path)
    assert V11C.darwin_norm_key(key) == key  # idempotent
    assert US.canonical_casefold(path) == V11C._canonical_casefold(path)
    assert V11C.is_darwin_unresolved_alias(path) is US.is_darwin_unresolved_alias(path) is ORACLE.unresolved_alias(path)
    assert V11C.proper_ancestors(key) == US.proper_ancestors(key)
    assert V11C.proper_ancestors(key) == ORACLE._proper_ancestor_paths(ORACLE.key_segs(path))


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(with_respelling(abs_paths()))
@example(("/Users/alice/.claude/skills/caf\u00e9", "/USERS/ALICE/.CLAUDE/SKILLS/cafe\u0301"))
@example(("/Users/alice/.\u017fsh", "/users/alice/.ssh"))
def test_darwin_norm_key_is_invariant_under_apfs_respelling(pair: tuple[str, str]) -> None:
    path, other = pair
    assert V11C.darwin_norm_key(other) == V11C.darwin_norm_key(path)
    assert US.darwin_norm_key(other) == US.darwin_norm_key(path)


# ---------------------------------------------------------------------------
# link-writer primitives: tools == compiler == oracle, symmetric, respelling-invariant
# ---------------------------------------------------------------------------

PASEO = "/Users/alice/.claude/skills/paseo*"


@settings(derandomize=True, database=None, deadline=None, max_examples=150)
@given(link_writer_keys(), st.one_of(abs_paths(), managed_paths()))
@example(PASEO, "/Users/alice/.claude/skills/paseo-extra")
@example(PASEO, "/Users/alice/.claude/skills/paseo-extra/SKILL.md")
@example("/Users/alice/dir/foo*", "/Users/alice/dir/*")
@example("/Users/alice", "/Users/alice/dir/*")
@example("/Users/alice/di*", "/Users/alice/dir/foo*")
@example("/Users/alice/dir/foo*", "/Users/alice/dir/foo*")
@example("/Users/alice/dir/f*", "/Users/alice/dir/foo*")
@example("/Users/alice/other", "/Users/alice/dir/*")
@example(PASEO, "/Users/alice/.claude/skills")
@example(PASEO, "/Users/alice/.claude/skills/pas")
@example(PASEO, "/Users/alice/.CLAUDE/SKILLS/PASEO-X")
@example(PASEO, "/Users/alice/.claude/skills/caf\u00e9")
@example("/tmp*", "/tmpnotes")
@example("/tmp*", "/private/tmp")
@example("/tmp/foo*", "/private/tmp/foobar")
@example("/etc*", "/etcetera")
@example("/Users/alice/.claude/skills/caf\u00e9*", "/Users/alice/.CLAUDE/SKILLS/cafe\u0301-notes")
@example("/Users/alice/.claude/skills/\u03aa\u0301*", "/Users/alice/.claude/skills/\u0390x")
@example("/Users/alice/.claude/skills/\u0390*", "/Users/alice/.claude/skills/\u03aa\u0301x")
def test_link_writer_vs_managed_path_agrees_across_tools_compiler_and_oracle(lw: str, managed: str) -> None:
    # Tracked production bug frdminc/tendcf#189 (literal `*` leaf vs its immediate parent): see
    # `issue_189_hit`. Pinned by the strict-xfail test below, so only that exact class is excluded here.
    assume(not issue_189_hit(lw, managed))
    expected = ORACLE.lw_conflicts_with_managed(lw, managed)
    assert V11C.link_writer_conflicts_with_managed_path(lw, managed) is expected
    assert US.link_writer_conflicts_with_managed_path(lw, managed) is expected
    matches = ORACLE.lw_matches(lw, managed)
    assert V11C.link_writer_matches_path(lw, managed) is matches
    assert US.link_writer_matches_path(lw, managed) is matches
    event(f"conflict={expected} direct_match={matches}")
    if matches:
        assert expected  # a direct match is always a collision


@settings(derandomize=True, database=None, deadline=None, max_examples=150)
@given(link_writer_keys(), link_writer_keys())
@example(PASEO, "/Users/alice/.claude/skills/paseo-extra")
@example(PASEO, "/Users/alice/.claude/skills/pas*")
@example("/Users/alice/.claude/skills/pas*", PASEO)
@example("/Users/alice/.claude/skills*", PASEO)
@example("/tmp*", "/tmpnotes*")
@example("/var*", "/variable*")
def test_link_writer_pair_conflicts_agree_and_are_symmetric(k1: str, k2: str) -> None:
    expected = ORACLE.lw_conflict(k1, k2)
    assert V11C.link_writers_conflict(k1, k2) is expected
    assert US.link_writers_conflict(k1, k2) is expected
    assert V11C.link_writers_conflict(k2, k1) is expected
    assert US.link_writers_conflict(k2, k1) is expected
    assert V11C.link_writers_overlap_same_dir(k1, k2) is ORACLE.lw_same_dir_overlap(k1, k2)
    if k1 == k2:
        assert expected


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(with_respelling(link_writer_keys()), with_respelling(st.one_of(abs_paths(), managed_paths())))
@example((PASEO, "/USERS/ALICE/.CLAUDE/SKILLS/PASEO*"), ("/Users/alice/.claude/skills/paseo-extra", "/users/alice/.claude/skills/PASEO-EXTRA"))
@example((PASEO, PASEO), ("/Users/alice/.claude/skills/caf\u00e9", "/Users/alice/.claude/skills/cafe\u0301"))
def test_link_writer_collision_is_invariant_under_apfs_respelling(
    lw_pair: tuple[str, str], managed_pair: tuple[str, str]
) -> None:
    (lw, lw2), (managed, managed2) = lw_pair, managed_pair
    assume(not issue_189_hit(lw, managed))  # frdminc/tendcf#189, see `issue_189_hit`
    want = V11C.link_writer_conflicts_with_managed_path(lw, managed)
    assert V11C.link_writer_conflicts_with_managed_path(lw2, managed2) is want
    assert US.link_writer_conflicts_with_managed_path(lw2, managed2) is want
    assert V11C.link_writer_matches_path(lw2, managed2) is V11C.link_writer_matches_path(lw, managed)


# ---------------------------------------------------------------------------
# Path / key validators: the compiler accepts exactly what the validator will accept
# ---------------------------------------------------------------------------

weird_segment = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=4)
weird_paths = st.lists(weird_segment, min_size=0, max_size=4).map(lambda segs: "/" + "/".join(segs))


def _tools_accepts_path(path: str) -> bool:
    return (
        V11C.is_valid_non_root_abs_path(path)
        and unicodedata.normalize("NFC", path) == path
        and not V11C.is_darwin_unresolved_alias(path)
        and V11C.EMBEDDED_TRUST_LITERAL_RE.search(path) is None
    )


def _tools_accepts_key(key: str) -> bool:
    return (
        V11C.is_valid_link_writer_key(key)
        and unicodedata.normalize("NFC", key) == key
        and not V11C.is_darwin_unresolved_alias(key)
    )


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(st.one_of(weird_paths, abs_paths()))
@example("/Users/alice/.claude/skills/")
@example("/Users/alice//skills")
@example("/Users/alice/./skills")
@example("/Users/alice/../bob")
@example("/")
@example("//")
@example("/Users/alice/.claude/skills/cafe\u0301")
@example("/Users/alice/\u0378")
@example("/Volumes/x")
def test_compiler_path_validator_accepts_exactly_what_the_tools_validator_accepts(path: str) -> None:
    assert (US.validate_canonical_abs_path(path, label="p") is None) is _tools_accepts_path(path)


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(st.one_of(weird_paths, link_writer_keys(), weird_paths.map(lambda p: p + "*")))
@example("/Users/alice/.claude/skills/paseo*")
@example("/Users/alice/.claude/skills/*")
@example("/Users/alice/.claude/skills/pa*seo*")
@example("/Users/alice/.claude/skills/paseo/")
@example("/Users/alice/.claude/skills/cafe\u0301*")
@example("*")
@example("/*")
def test_compiler_link_writer_key_validator_accepts_exactly_what_the_tools_validator_accepts(key: str) -> None:
    assert (US.validate_link_writer_key(key, label="k") is None) is _tools_accepts_key(key)


# ---------------------------------------------------------------------------
# compile_user_scope: deterministic, rejects every colliding managed path + link-writer
# ---------------------------------------------------------------------------

KNOWN_FINDINGS = (
    "link-writer collision",
    "overlapping link-writer claims",
    "conflicting user-scope destination",
    "nested managed destination conflict",
)
USER = {"primary": HostUser("admin", "staff", "/Users/admin")}
ROOTS = ["/Users/admin", "/tmp", "/etc", "/var", "/private/tmp", "/Users/admin/.claude/skills"]
TRUST_DOMAIN = {
    "coverage": "comprehensive",
    "entries": {
        "advisor-key": {
            "ed25519:" + "22" * 32: {"role": "owner", "state": "present"},
            "ed25519:" + "33" * 32: {"role": "covered-signer", "state": "present"},
        },
        "agent": {"tendcf-agent": {"sha256": "sha256:" + "d4" * 32, "state": "present", "version": "ops-v1.0.0"}},
        "policy-tree": {"tree": {"sha256": "sha256:" + "c3" * 32, "state": "present"}},
        "supervisor": {"host": {"name": "launchd", "state": "present"}},
        "trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}},
    },
}


@st.composite
def rooted_nfc_paths(draw: Any) -> str:
    root = draw(st.sampled_from(ROOTS))
    return root + "/" + "/".join(draw(nfc_path_tails))


@st.composite
def rooted_lw_keys(draw: Any) -> str:
    return draw(_maybe_glob(rooted_nfc_paths()))


@st.composite
def rooted_managed_paths(draw: Any) -> str:
    """A rooted managed destination, possibly with a literal-`*` final component."""
    base = draw(rooted_nfc_paths())
    return base + draw(st.sampled_from(["", "", "", "/*", "/foo*", "*"]))


def _doc(name: str, data: dict[str, Any]) -> Document:
    return Document(path=Path(name), data=data)


def _compile(files: list[str], lws: list[str]) -> tuple[Any, list[str]]:
    scope = _doc(
        "user-scope.yml",
        {
            "contract_version": 1,
            "domains": {"user-files": {"description": "d"}},
            "bundles": {},
            "files": [
                {"state": "absent", "domain": "user-files", "hosts": ["mac"], "platforms": ["macos"], "path": f}
                for f in files
            ],
            "link_writers": [
                {"domain": "user-files", "hosts": ["mac"], "platforms": ["macos"], "path": k, "writer": "paseo"}
                for k in lws
            ],
        },
    )
    return compile_user_scope(
        user_scope_doc=scope,
        roles_doc=_doc("roles.yml", {"contract_version": 1, "roles": {}}),
        host_name="mac",
        host_platform="macos",
        host_supervisor="launchd",
        host_users=USER,
        default_source=None,
    )


def _as_goal(files: list[str], lws: list[str]) -> dict[str, Any]:
    entries: dict[str, Any] = {}
    if files:
        entries["file"] = {f: {"state": "absent"} for f in files}
    if lws:
        entries["link-writer"] = {k: {"state": "present", "writer": "paseo"} for k in lws}
    dom: dict[str, Any] = {"coverage": "comprehensive"}
    if entries:
        dom["entries"] = entries
    return {"schema_version": 11, "host": HOST_KEY, "domains": {"device-trust": TRUST_DOMAIN, "user-files": dom}}


@settings(derandomize=True, database=None, deadline=None, max_examples=120)
@given(
    st.lists(rooted_managed_paths(), min_size=1, max_size=3, unique_by=ORACLE.norm_key),
    st.lists(rooted_lw_keys(), min_size=1, max_size=3, unique_by=ORACLE.norm_key),
)
@example(["/Users/admin/dir/foo*"], ["/Users/admin/di*"])
@example(["/Users/admin/dir/*"], ["/Users/admin"])
@example(["/Users/admin/dir/*"], ["/Users/admin/other"])
@example(["/Users/admin/.claude/skills/paseo-extra"], ["/Users/admin/.claude/skills/paseo*"])
@example(["/Users/admin/.claude/skills/paseo-extra/SKILL.md"], ["/Users/admin/.claude/skills/paseo*"])
@example(["/Users/admin/.claude/skills"], ["/Users/admin/.claude/skills/paseo*"])
@example(["/Users/admin/.CLAUDE/SKILLS/Paseo-x"], ["/Users/admin/.claude/skills/paseo*"])
@example(["/Users/admin/.claude/skills/\u017fk"], ["/Users/admin/.claude/skills/SK*"])
@example(["/Users/admin/.claude/skills/pas"], ["/Users/admin/.claude/skills/paseo*"])
@example(["/private/tmp/foobar"], ["/tmp/foo*"])
@example(["/tmpnotes"], ["/tmp*"])
@example(["/Users/admin/.claude/skills/\u0390x"], ["/Users/admin/.claude/skills/\u03aa\u0301*"])
def test_compile_user_scope_rejects_exactly_the_colliding_link_writers_deterministically(
    files: list[str], lws: list[str]
) -> None:
    # frdminc/tendcf#189 (see `issue_189_hit`) is pinned by its own strict-xfail test below.
    assume(not any(issue_189_hit(k, f) for k in lws for f in files))
    # `unique_by` keeps folded spellings distinct: duplicate destinations are a separate finding.
    want_collision = any(ORACLE.lw_conflicts_with_managed(k, f) for k in lws for f in files)
    want_overlap = any(ORACLE.lw_conflict(a, b) for i, a in enumerate(lws) for b in lws[i + 1 :])

    event(f"collision={want_collision} overlap={want_overlap}")
    result, errors = _compile(files, lws)
    joined = "\n".join(errors)
    assert ("link-writer collision" in joined) is want_collision, errors
    assert ("overlapping link-writer claims" in joined) is want_overlap, errors
    for line in errors:
        assert any(known in line for known in KNOWN_FINDINGS), line  # no unexpected failure mode

    # Accepted entries survive compilation. `compile_user_scope` returns no domains at all once any
    # finding exists (even a nested-destination one on non-colliding inputs), so the retained-entries
    # check is exact only on the error-free path; the error path must drop everything, never a subset.
    if errors:
        assert result.domains == {}, result.domains
    else:
        assert not want_collision and not want_overlap
        entries = result.domains["user-files"]["entries"]
        assert set(entries["file"]) == set(files), entries
        assert set(entries["link-writer"]) == set(lws), entries
        assert all(v == {"state": "absent"} for v in entries["file"].values()), entries
        assert all(v == {"state": "present", "writer": "paseo"} for v in entries["link-writer"].values()), entries

    # Deterministic: the same inputs give the same compiled domains, findings and order.
    result2, errors2 = _compile(files, lws)
    assert errors2 == errors
    assert result2.domains == result.domains
    assert result2.diagnostics == result.diagnostics

    # Compiler/validator parity: the device-side validator sees the same collisions on the same entries.
    codes = {code for code, _ in V11C.validate_v11_goal_structure(_as_goal(files, lws))}
    assert ("link_writer_collision" in codes) is want_collision, codes
    assert ("link_writer_overlap" in codes) is want_overlap, codes


@settings(derandomize=True, database=None, deadline=None, max_examples=100)
@given(
    with_respellings(st.lists(rooted_managed_paths(), min_size=1, max_size=3, unique_by=ORACLE.norm_key)),
    with_respellings(st.lists(rooted_lw_keys(), min_size=1, max_size=2, unique_by=ORACLE.norm_key)),
)
@example(
    (["/Users/admin/.claude/skills/paseo-extra"], ["/Users/admin/.CLAUDE/skills/PASEO-extra"]),
    (["/Users/admin/.claude/skills/paseo*"], ["/Users/admin/.claude/SKILLS/Paseo*"]),
)
def test_compile_user_scope_collision_verdict_is_invariant_under_nfc_stable_respelling(
    file_pair: tuple[list[str], list[str]], lw_pair: tuple[list[str], list[str]]
) -> None:
    (files, files2), (lws, lws2) = file_pair, lw_pair
    assume(not any(issue_189_hit(k, f) for k in lws for f in files))  # frdminc/tendcf#189
    assert all(unicodedata.is_normalized("NFC", spelled) for spelled in (*files2, *lws2))
    _, errors = _compile(files, lws)
    _, errors2 = _compile(files2, lws2)
    for phrase in ("link-writer collision", "overlapping link-writer claims"):
        assert (phrase in "\n".join(errors)) is (phrase in "\n".join(errors2)), (errors, errors2)


def test_compile_user_scope_refuses_non_nfc_link_writer_spellings() -> None:
    _, errors = _compile([], ["/Users/admin/.claude/skills/cafe\u0301*"])
    assert any("NFC" in e for e in errors), errors


# ---------------------------------------------------------------------------
# Tracked production bug frdminc/tendcf#189: literal `*` leaf vs its immediate parent
# ---------------------------------------------------------------------------

ISSUE_189_MANAGED = "/Users/alice/dir/*"
ISSUE_189_LW_KEYS = ["/Users/alice/dir", "/Users/alice/di*"]


@pytest.mark.parametrize("lw_key", ISSUE_189_LW_KEYS)
def test_issue_189_oracle_keeps_the_immediate_parent_of_a_literal_star_leaf(lw_key: str) -> None:
    """The spec verdict, never weakened: a link-writer matching the immediate parent collides."""
    assert issue_189_hit(lw_key, ISSUE_189_MANAGED)
    assert ORACLE.lw_matches(lw_key, "/Users/alice/dir")
    assert ORACLE.lw_conflicts_with_managed(lw_key, ISSUE_189_MANAGED) is True
    assert ORACLE.lw_ancestor_hit(lw_key, ISSUE_189_MANAGED) is True


class _Issue189MissingCollision(AssertionError):
    """Raised only for the known #189 result: production reports no collision where the oracle does."""


_ISSUE_189_XFAIL_REASON = (
    "Tracked production bug frdminc/tendcf#189: tools/v11_contract.py:679 & "
    "compiler/tendcf/user_scope.py:415 strip trailing '*' from managed paths, dropping immediate parent"
)


def _require_issue_189_collision(reported: bool, where: str) -> None:
    if not reported:
        raise _Issue189MissingCollision(f"#189: {where} reports no link-writer collision")


@pytest.mark.xfail(strict=True, raises=_Issue189MissingCollision, reason=_ISSUE_189_XFAIL_REASON)
@pytest.mark.parametrize("lw_key", ISSUE_189_LW_KEYS)
@pytest.mark.parametrize("impl", [V11C, US], ids=["tools", "compiler"])
def test_issue_189_production_matches_the_oracle_on_a_literal_star_leaf(impl: Any, lw_key: str) -> None:
    # Strict: this XPASSes (and so fails CI) the moment #189 is fixed; then drop the xfail
    # and the `issue_189_hit` filters above so the whole input space runs live.
    got = impl.link_writer_conflicts_with_managed_path(lw_key, ISSUE_189_MANAGED)
    assert isinstance(got, bool), got  # a TypeError or non-bool is a different bug: fails CI
    _require_issue_189_collision(got, impl.__name__)


@pytest.mark.xfail(strict=True, raises=_Issue189MissingCollision, reason=_ISSUE_189_XFAIL_REASON)
@pytest.mark.parametrize("lw_key", ["/Users/admin/dir", "/Users/admin/di*"])
def test_issue_189_end_to_end_compile_reports_the_collision(lw_key: str) -> None:
    files, lws = ["/Users/admin/dir/*"], [lw_key]
    assert ORACLE.lw_conflicts_with_managed(lw_key, files[0]) is True
    _, errors = _compile(files, lws)
    # Plain assert (not the sentinel): any finding other than the collision itself is a different
    # failure that must fail CI, never XFAIL as #189.
    assert all("link-writer collision" in e for e in errors), errors
    _require_issue_189_collision(bool(errors), f"compile_user_scope ({errors})")


@pytest.mark.xfail(strict=True, raises=_Issue189MissingCollision, reason=_ISSUE_189_XFAIL_REASON)
@pytest.mark.parametrize("lw_key", ["/Users/admin/dir", "/Users/admin/di*"])
def test_issue_189_end_to_end_goal_validation_reports_the_collision(lw_key: str) -> None:
    files, lws = ["/Users/admin/dir/*"], [lw_key]
    assert ORACLE.lw_conflicts_with_managed(lw_key, files[0]) is True
    codes = {code for code, _ in V11C.validate_v11_goal_structure(_as_goal(files, lws))}
    # Plain assert (not the sentinel): an unrelated validation code is a different failure, not #189.
    assert codes <= {"link_writer_collision"}, codes
    _require_issue_189_collision("link_writer_collision" in codes, f"validate_v11_goal_structure ({sorted(codes)})")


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
        assert cfg.max_examples >= 100, name
    assert checked >= 8


@pytest.mark.parametrize("path", ["/Users/alice/.claude/skills/", "/Users/alice//x", "/"])
def test_trailing_slash_and_empty_segment_paths_are_refused_by_both_validators(path: str) -> None:
    assert US.validate_canonical_abs_path(path, label="p") is not None
    assert not V11C.is_valid_non_root_abs_path(path)
