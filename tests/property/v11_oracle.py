"""Independent reference oracle for the Schema v11 path, privilege, R1 and link-writer contract.

Written from the specification (`docs/architecture/architecture-DEFINITIVE-v3.md`,
erratum 2026-12-01 and the 2026-12-02 `/steps` ruling) and the module
docstrings, NOT by reading the control flow of `tools/v11_contract.py` or
`compiler/tendcf/user_scope.py`. It deliberately uses a different
representation: every path becomes a tuple of folded *segments*, every prefix
test is a tuple-prefix test, and a `link-writer` glob is judged by exhaustively
trying witness child names instead of by string surgery.

Pure stdlib, no `hypothesis`: the property tests import it by file path.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Collection
from typing import Any

Segs = tuple[str, ...]
Resolver = Callable[[str], str | None] | None

# --- Spec data (pinned, deliberately re-stated here, never imported) -------------

FORBIDDEN_USERS: frozenset[str] = frozenset(
    {"root", "shared", "guest", "deleted users", "nobody", "daemon"}
)

HOME_FLOOR: tuple[Segs, ...] = tuple(
    tuple(p.split("/"))
    for p in (
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/claude.md",
        ".claude/hooks",
        ".claude/skills",
        ".claude/agents",
        ".claude/commands",
        ".claude/plugins",
        ".claude.json",
        ".agents/skills",
        ".gemini/skills",
        ".gemini/settings.json",
        ".codex/config.toml",
        ".local/bin",
        ".paseo",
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
        ".config/fish",
        ".ssh",
        ".gitconfig",
        ".config/git",
        "library/launchagents",
        ".config/systemd/user",
        ".local/state/tendcf",
        ".local/state/fiefd",
        ".config/gh",
        ".aws",
        ".npmrc",
        ".gnupg",
        ".cargo",
        "agents.md",
        "claude.md",
    )
)

VALIDATOR_STATE_IN_HOME: tuple[Segs, ...] = (
    (".local", "state", "tendcf"),
    (".local", "state", "fiefd"),
)
VALIDATOR_STATE_SYSTEM: tuple[Segs, ...] = (("opt", "tendcf"), ("private", "etc", "tendcf"))
HOME_ROOT_ANCESTORS: frozenset[Segs] = frozenset(
    {("users",), ("home",), ("system",), ("system", "volumes"), ("system", "volumes", "data")}
)

_UNIX_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


# --- Folding and segments --------------------------------------------------------


def fold(text: str) -> str:
    """Full canonical caseless closure `toNFC(toCasefold(toNFD(x)))` (spec formula)."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).casefold())


def raw_segs(path: str) -> Segs:
    assert path.startswith("/"), path
    return tuple(path.split("/")[1:])


def unresolved_alias(path: str) -> bool:
    s = raw_segs(fold(path))
    return s[:3] == ("system", "volumes", "data") or s[:1] in (("volumes",), (".vol",))


def key_segs(path: str) -> Segs:
    """Segments of the Darwin comparison key (firmlink strip, then /etc|/var|/tmp aliasing)."""
    s = raw_segs(fold(path))
    if s[:3] == ("system", "volumes", "data") and len(s) > 3:
        s = s[3:]
    if s[:1] in (("etc",), ("var",), ("tmp",)):
        s = ("private", *s)
    return s


def norm_key(path: str) -> str:
    return "/" + "/".join(key_segs(path))


def is_prefix(a: Segs, b: Segs) -> bool:
    return b[: len(a)] == a


def related(a: Segs, b: Segs) -> bool:
    """`a` equals, sits under, or is a proper ancestor of `b`."""
    return is_prefix(a, b) or is_prefix(b, a)


# --- Privilege oracle ------------------------------------------------------------


def _valid_owner(owner: Any) -> bool:
    return isinstance(owner, str) and _UNIX_NAME.fullmatch(owner) is not None


def _extra_dirs(extra: Collection[str]) -> list[Segs]:
    out: list[Segs] = []
    for d in extra:
        if isinstance(d, str) and d.startswith("/") and d != "/":
            out.append(key_segs(d.rstrip("/")))
    return out


def _safe_home(pw_dir: Any) -> Segs | None:
    """An exact non-system `/users/<u>` or `/home/<u>` (folded), else None."""
    if not isinstance(pw_dir, str) or not pw_dir.startswith("/"):
        return None
    parts = pw_dir.split("/")[1:]
    if any(p in ("", ".", "..") for p in parts):
        return None
    if any(ord(c) < 0x20 or ord(c) in (0x7F, 0xFFFE, 0xFFFF) for c in pw_dir):
        return None
    if unresolved_alias(pw_dir):
        return None
    s = key_segs(pw_dir)
    if len(s) != 2 or s[0] not in ("users", "home"):
        return None
    if s[1] in FORBIDDEN_USERS or s[1].startswith("_"):
        return None
    return s


def _floor_hit(rel: Segs) -> bool:
    return not rel or any(related(f, rel) for f in HOME_FLOOR)


def _system_hit(s: Segs, extra: Collection[str]) -> bool:
    return any(related(a, s) for a in (*VALIDATOR_STATE_SYSTEM, *_extra_dirs(extra)))


def privileged_surface(path: str, resolver: Resolver = None, extra: Collection[str] = ()) -> bool:
    """True iff `path` is outside any real user home, or at/above/inside the privileged floor."""
    if unresolved_alias(path):
        return True
    s = key_segs(path)
    if _system_hit(s, extra):
        return True
    if len(s) < 2 or s[0] not in ("users", "home"):
        return True
    user, rel = s[1], s[2:]
    if user in FORBIDDEN_USERS or user.startswith("_") or not rel:
        return True
    if resolver is not None:
        home = _safe_home(resolver(user))
        if home is None or not is_prefix(home, s) or len(s) == len(home):
            return True
        if _floor_hit(s[len(home) :]):
            return True
    return _floor_hit(rel)


def path_privileged(
    path: str, owner: Any, resolver: Resolver = None, extra: Collection[str] = ()
) -> bool:
    """Privilege of a managed `file`/`symlink` destination for a given `owner` (D6/H5/L2)."""
    if not _valid_owner(owner):
        return True
    ofold = fold(owner)
    if ofold in FORBIDDEN_USERS or owner.startswith("_"):
        return True
    if unresolved_alias(path):
        return True
    s = key_segs(path)
    if _system_hit(s, extra):
        return True
    if resolver is not None:
        home = _safe_home(resolver(owner))
        if home is None or not is_prefix(home, s) or len(s) == len(home):
            return True
        if _floor_hit(s[len(home) :]):
            return True
        # Defence in depth in the contract: the path's own `/users|/home/<u>/` remainder is
        # floor-checked too. For a two-segment home this is the same remainder.
        return len(s) >= 2 and s[0] in ("users", "home") and _floor_hit(s[2:])
    if len(s) < 2 or s[0] not in ("users", "home"):
        return True
    if s[1] in FORBIDDEN_USERS or s[1] != ofold:
        return True
    return _floor_hit(s[2:])


def validator_state_path(
    path: str, owner: Any, resolver: Resolver = None, extra: Collection[str] = ()
) -> bool:
    """True iff `path` is a validator state/generation dir, one of its ancestors, or an alias (D6)."""
    if unresolved_alias(path):
        return True
    s = key_segs(path)
    if s in HOME_ROOT_ANCESTORS:
        return True
    if _system_hit(s, extra):
        return True
    if resolver is not None and owner is not None:
        home = _safe_home(resolver(owner))
        if home is not None and any(related((*home, *v), s) for v in VALIDATOR_STATE_IN_HOME):
            return True
    if len(s) < 2 or s[0] not in ("users", "home"):
        return False
    rel = s[2:]
    return not rel or any(related(v, rel) for v in VALIDATOR_STATE_IN_HOME)


def link_writer_privileged(key: str, resolver: Resolver = None, extra: Collection[str] = ()) -> bool:
    """True iff some path the `link-writer` key can match lies on a privileged surface.

    An exact key is its own path. A prefix glob `dir/<prefix>*` is judged by witness
    enumeration: every child name that could change the verdict is either a name that
    appears in some anchor path or a generic name, so a finite candidate set decides
    existence.
    """
    if unresolved_alias(key):
        return True
    ks = key_segs(key)
    leaf = ks[-1]
    if not leaf.endswith("*"):
        return privileged_surface(key, resolver, extra)
    prefix = leaf[:-1]
    dir_segs = ks[:-1]
    names: set[str] = {prefix, prefix + "zz"}
    anchors: list[Segs] = [
        *HOME_FLOOR,
        *VALIDATOR_STATE_IN_HOME,
        *VALIDATOR_STATE_SYSTEM,
        *_extra_dirs(extra),
        *((u,) for u in FORBIDDEN_USERS),
        ("users",),
        ("home",),
        ("system", "volumes", "data"),
        ("volumes",),
        (".vol",),
    ]
    for anchor in anchors:
        names.update(seg for seg in anchor if seg.startswith(prefix))
    for name in names:
        candidate = "/" + "/".join((*dir_segs, name))
        if privileged_surface(candidate, resolver, extra):
            return True
    return False


# --- Hunk classes ----------------------------------------------------------------


def tree_backs_privileged(
    domain: str,
    tree_id: str,
    docs: tuple[dict[str, Any], dict[str, Any]],
    resolver: Resolver = None,
    extra: Collection[str] = (),
) -> bool:
    for doc in docs:
        entries = ((doc.get("domains") or {}).get(domain) or {}).get("entries") or {}
        for sym_path, sym in (entries.get("symlink") or {}).items():
            if not isinstance(sym, dict) or sym.get("state") != "present":
                continue
            target = sym.get("target")
            if isinstance(target, dict) and target.get("tree") == tree_id:
                if path_privileged(sym_path, sym.get("owner"), resolver, extra):
                    return True
    return False


def hunk_class(
    domain: str,
    kind: str,
    entry_id: str,
    old: dict[str, Any] | None,
    new: dict[str, Any] | None,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
    resolver: Resolver = None,
    extra: Collection[str] = (),
) -> str:
    if domain == "device-trust":
        return "privileged"
    if kind in ("file", "symlink"):
        o, n = old or {}, new or {}
        if "overwrite" in (o.get("conflict_policy"), n.get("conflict_policy")):
            return "privileged"
        owners = [x for x in (o.get("owner"), n.get("owner")) if x is not None]
        if not owners:
            return "privileged"  # ownerless (first-adoption tombstone or ownerless entry)
        if any(path_privileged(entry_id, owner, resolver, extra) for owner in owners):
            return "privileged"
        return "ordinary"
    if kind == "link-writer":
        return "privileged"
    if kind == "artifact-tree":
        backed = tree_backs_privileged(domain, entry_id, (baseline, proposed), resolver, extra)
        return "privileged" if backed else "ordinary"
    return "ordinary"


def r1_carved_out(
    domain: str,
    kind: str,
    entry_id: str,
    old: dict[str, Any] | None,
    new: dict[str, Any] | None,
    baseline: dict[str, Any],
    proposed: dict[str, Any],
    resolver: Resolver = None,
    extra: Collection[str] = (),
) -> bool:
    if domain == "device-trust" and kind != "supervisor":
        return True
    if kind == "link-writer":
        return link_writer_privileged(entry_id, resolver, extra)
    if kind in ("file", "symlink"):
        owners = [(old or {}).get("owner"), (new or {}).get("owner"), None]
        if any(validator_state_path(entry_id, o, resolver, extra) for o in owners):
            return True
        return hunk_class(domain, kind, entry_id, old, new, baseline, proposed, resolver, extra) == "privileged"
    if kind == "artifact-tree":
        return tree_backs_privileged(domain, entry_id, (baseline, proposed), resolver, extra)
    return False


def coverage_class(old: str, new: str) -> str:
    """Architecture section 9.7 table: privileged iff it touches `deliberately-unmanaged` or leaves `comprehensive`."""
    if "deliberately-unmanaged" in (old, new):
        return "privileged"
    return "privileged" if old == "comprehensive" and new != "comprehensive" else "ordinary"


# --- link-writer oracle ----------------------------------------------------------


def _split_key(key: str) -> tuple[Segs, str, bool]:
    ks = key_segs(key)
    leaf = ks[-1]
    glob = leaf.endswith("*")
    return ks[:-1], (leaf[:-1] if glob else leaf), glob


def lw_matches(lw_key: str, path: str) -> bool:
    ldir, lleaf, lglob = _split_key(lw_key)
    ps = key_segs(path)
    if ps[:-1] != ldir:
        return False
    return ps[-1].startswith(lleaf) if lglob else ps[-1] == lleaf


def _proper_ancestor_paths(s: Segs) -> list[str]:
    return ["/" + "/".join(s[:i]) for i in range(1, len(s))]


def _anchor_target(path_or_key: str) -> Segs:
    """Segments of the key with one trailing `*` removed (the glob's literal head)."""
    s = key_segs(path_or_key)
    if s[-1].endswith("*"):
        s = (*s[:-1], s[-1][:-1])
    return s


def lw_ancestor_hit(lw_key: str, target: str) -> bool:
    """`lw_key` matches some proper ancestor of `target` (or of its glob head)."""
    return any(lw_matches(lw_key, anc) for anc in _proper_ancestor_paths(_anchor_target(target)))


def lw_same_dir_overlap(k1: str, k2: str) -> bool:
    d1, l1, g1 = _split_key(k1)
    d2, l2, g2 = _split_key(k2)
    if (d1, l1, g1) == (d2, l2, g2):
        return True
    if d1 != d2:
        return False
    if not g1 and not g2:
        return l1 == l2
    if g1 and not g2:
        return l2.startswith(l1)
    if g2 and not g1:
        return l1.startswith(l2)
    return l1.startswith(l2) or l2.startswith(l1)


def lw_conflict(k1: str, k2: str) -> bool:
    return lw_same_dir_overlap(k1, k2) or lw_ancestor_hit(k1, k2) or lw_ancestor_hit(k2, k1)


def lw_conflicts_with_managed(lw_key: str, managed: str) -> bool:
    if lw_matches(lw_key, managed) or lw_ancestor_hit(lw_key, managed):
        return True
    head = _anchor_target(lw_key)
    m = key_segs(managed)
    return len(m) < len(head) and is_prefix(m, head)
