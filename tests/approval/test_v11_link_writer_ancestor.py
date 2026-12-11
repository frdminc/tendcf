"""Pure-stdlib unit tests (`python3 -I -S -W error`) for the `link-writer` ancestor rule in tools/v11_contract.py (issue #189).

A managed `file`/`symlink` path may end in a literal `*` (an ordinary filename character), and a
`link-writer` glob `dir/*` or `dir/p*` matches children of `dir`. In both cases the proper
ancestors are the directory prefixes above the final component, so a link-writer that matches the
immediate parent directory must collide. Stripping the trailing `*` and then re-splitting on `/`
used to drop that immediate parent (#189).
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]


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


V11C = _load("_tendcf_v11_contract", REPO / "tools" / "v11_contract.py")

DIR = "/Users/alice/dir"
STAR_LEAF = "/Users/alice/dir/*"


class TestLinkWriterAncestorIssue189(unittest.TestCase):
    def test_literal_star_leaf_managed_path_collides_with_immediate_parent(self) -> None:
        for lw in (DIR, "/Users/alice/di*", "/Users/alice/dir*"):
            with self.subTest(lw=lw):
                self.assertTrue(V11C.link_writer_intersects_ancestor(lw, STAR_LEAF))
                self.assertTrue(V11C.link_writer_conflicts_with_managed_path(lw, STAR_LEAF))

    def test_literal_star_leaf_managed_path_collides_with_farther_ancestors(self) -> None:
        for lw in ("/Users/alice", "/Users/ali*", "/Users*"):
            with self.subTest(lw=lw):
                self.assertTrue(V11C.link_writer_conflicts_with_managed_path(lw, STAR_LEAF))

    def test_foo_star_leaf_managed_path_collides_with_immediate_parent(self) -> None:
        for lw in (DIR, "/Users/alice/di*"):
            with self.subTest(lw=lw):
                self.assertTrue(V11C.link_writer_conflicts_with_managed_path(lw, "/Users/alice/dir/foo*"))

    def test_unrelated_link_writers_do_not_collide_with_a_star_leaf(self) -> None:
        for lw in ("/Users/alice/other", "/Users/alice/dirx", "/Users/alice/dir/foo*", "/Users/bob/dir"):
            with self.subTest(lw=lw):
                self.assertFalse(V11C.link_writer_conflicts_with_managed_path(lw, STAR_LEAF))

    def test_direct_match_of_a_star_leaf_is_unchanged(self) -> None:
        self.assertTrue(V11C.link_writer_conflicts_with_managed_path(STAR_LEAF, STAR_LEAF))
        self.assertTrue(V11C.link_writer_conflicts_with_managed_path("/Users/alice/dir/foo*", "/Users/alice/dir/foo*"))
        self.assertTrue(V11C.link_writer_conflicts_with_managed_path("/Users/alice/dir/f*", "/Users/alice/dir/foo*"))

    def test_ancestor_helper_is_strict(self) -> None:
        # A glob never intersects its own directory's ancestors through itself, and a managed path is not its own ancestor.
        self.assertFalse(V11C.link_writer_intersects_ancestor(STAR_LEAF, STAR_LEAF))
        self.assertFalse(V11C.link_writer_intersects_ancestor(DIR, DIR))
        self.assertFalse(V11C.link_writer_intersects_ancestor("/Users/alice/dir/foo*", STAR_LEAF))

    def test_managed_path_that_is_the_parent_of_a_glob_leaf_collides(self) -> None:
        # The mirror case: a managed file named `dir` sits above everything `dir/*` and `dir/p*` can match.
        for lw in (STAR_LEAF, "/Users/alice/dir/p*", "/Users/alice/dir/pa*"):
            with self.subTest(lw=lw):
                self.assertTrue(V11C.link_writer_conflicts_with_managed_path(lw, DIR))
                self.assertTrue(V11C.link_writer_conflicts_with_managed_path(lw, "/Users/alice"))
        self.assertFalse(V11C.link_writer_conflicts_with_managed_path(STAR_LEAF, "/Users/alice/other"))

    def test_link_writer_pair_conflicts_across_directories(self) -> None:
        for a, b in ((DIR, STAR_LEAF), (DIR, "/Users/alice/dir/p*"), ("/Users/alice", STAR_LEAF)):
            with self.subTest(a=a, b=b):
                self.assertTrue(V11C.link_writers_conflict(a, b))
                self.assertTrue(V11C.link_writers_conflict(b, a))
        for a, b in (("/Users/alice/other", STAR_LEAF), (STAR_LEAF, "/Users/alice/dirx")):
            with self.subTest(a=a, b=b):
                self.assertFalse(V11C.link_writers_conflict(a, b))
                self.assertFalse(V11C.link_writers_conflict(b, a))


if __name__ == "__main__":
    unittest.main()
