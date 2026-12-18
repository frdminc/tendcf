"""Hermetic pure-stdlib tests (`python3 -I -S -W error`) for #204 (plan N6 / E10): one canonical display-completeness verdict.

The trusted briefing renderer and the device validator share ONE typed verdict (`v11_contract.DisplayCompleteness`).
These tests pin every display budget boundary (32 hunks / 33 hunks; 64 initial entries; 32 coverage lines; 64 re-adoption
entries and the 512-character value bound; 200 diff lines; 16 KiB per file; 128 KiB total; binary / oversized / digest-only
content), the strict wire form of the verdict, the device-pinned `require_complete_display` refusal at BOTH boundaries
(propose / preview before any nonce exists, and accept on the device, recomputed from the verified release and the device's
own baseline), and the adversarial case of a validly signed approval whose `briefing_sha256` matches an abbreviated
briefing.

Fixtures (TUF keyring, v11 goal/release builders, `_Device`, signer) are reused from `test_v11_device_stage4.py` and
`test_v11_u1_doctor_and_gates.py`.
"""

from __future__ import annotations

import copy
import dataclasses
import importlib.util
import io
import json
import contextlib
import fcntl
import functools
import os
import hashlib
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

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


_U = _load("_dc204_u1_gates_mod", REPO / "tests" / "release" / "test_v11_u1_doctor_and_gates.py")
_H = _U._H
_DV = _U._DV
_V11S4 = _U._V11S4
_AE = _U._AE
NOW = _U.NOW
HOST_KEY = _U.HOST_KEY
CUR_USER = _U.CUR_USER
CUR_GROUP = _U.CUR_GROUP
_env = _U._env
_tmp_root = _U._tmp_root
_per_change_record = _U._per_change_record
_Device = _U._Device
_V11C = _V11S4._V11C  # the module the stage-4 renderer builds its verdict with
_DC = _V11C.DisplayCompleteness


def _contract() -> Any:
    """The v11 contract module instance the validator itself uses (isinstance checks need this exact instance)."""
    return _DV._get_v11_contract()


def _sha(raw: bytes) -> str:
    return _H._sha256_pref(raw)


def _strict_snapshot(root: Path) -> dict[str, tuple[Any, ...]]:
    """Identity-exact snapshot of a tree: `(st_dev, st_ino, st_size, sha256)` per file, `(st_dev, st_ino, mode)` per directory.

    Unlike a content-only snapshot, an atomic rewrite of a byte-identical file (new inode), a re-created lock file or an
    abandoned-staging cleanup is a visible change. mtimes are excluded.
    """
    out: dict[str, tuple[Any, ...]] = {}
    if not os.path.lexists(root):
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", st.st_dev, st.st_ino, os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode))
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", st.st_dev, st.st_ino, st.st_size, stat.S_IMODE(st.st_mode), hashlib.sha256(p.read_bytes()).hexdigest())
            else:
                out[rel] = ("special", st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))
    return out


def _core_snapshot(state: Path, anchor: Path | None = None) -> dict[str, tuple[Any, ...]]:
    """Identity-exact snapshot of EVERYTHING a display-incomplete refusal must leave alone.

    The whole device directory that contains `state` (so the state directory with its approval store, `lock`,
    `consent-enrolled.json`, HWM, `current`, generations, `staging/`, `quarantine/`, `rejects/` and config, the independent
    rollback-anchor directory, and every external output parent such as `projection_out` / `policy_symlink` / the home
    directory) plus the anchor's own directory when it lives elsewhere.
    """
    snap = {f"device:{k}": v for k, v in _strict_snapshot(state.parent).items()}
    if anchor is not None:
        snap.update({f"anchor:{k}": v for k, v in _strict_snapshot(anchor.parent).items()})
    return snap


# ---------------------------------------------------------------------------
# 1. The canonical verdict type
# ---------------------------------------------------------------------------


class TestDisplayCompletenessType(unittest.TestCase):
    def test_empty_is_complete_and_canonical_doc_roundtrips(self) -> None:
        dc = _DC.of(())
        self.assertTrue(dc.complete)
        self.assertFalse(dc.truncated)
        self.assertEqual(dc.to_doc(), {"complete": True, "reasons": []})
        self.assertEqual(_DC.from_doc(dc.to_doc()), dc)

    def test_of_aggregates_sorts_and_merges(self) -> None:
        a = _DC.of([("entry_cap_exceeded", "hunks", 2), ("diff_lines_cap", "file", 1), ("entry_cap_exceeded", "hunks", 3)])
        self.assertFalse(a.complete)
        self.assertEqual(
            a.to_doc()["reasons"],
            [
                {"code": "diff_lines_cap", "count": 1, "scope": "file"},
                {"code": "entry_cap_exceeded", "count": 5, "scope": "hunks"},
            ],
        )
        b = _DC.of([("content_binary", "tree", 4)])
        m = a.merged(b)
        self.assertEqual(m.reason_codes(), ("tree:content_binary", "file:diff_lines_cap", "hunks:entry_cap_exceeded"))
        # merging is order independent (canonical form)
        self.assertEqual(m, b.merged(a))
        self.assertEqual(_DC.from_doc(m.to_doc()), m)

    def test_truncated_flag_is_a_pure_function_of_the_gap_classes(self) -> None:
        for code in _V11C.DISPLAY_GAP_TRUNCATION_CODES:
            self.assertTrue(_DC.of([(code, "file", 1)]).truncated, code)
        for code in (
            _V11C.GAP_CONTENT_BINARY,
            _V11C.GAP_CONTENT_OVERSIZED,
            _V11C.GAP_CONTENT_DIGEST_ONLY,
            _V11C.GAP_ENTRY_NON_RENDERABLE,
        ):
            dc = _DC.of([(code, "file", 1)])
            self.assertFalse(dc.truncated, code)
            self.assertFalse(dc.complete, code)  # non-renderable still makes the display incomplete
        self.assertTrue(_V11C.DISPLAY_GAP_TRUNCATION_CODES < _V11C.DISPLAY_GAP_CODES)

    def test_every_documented_code_and_scope_constructs(self) -> None:
        for code in sorted(_V11C.DISPLAY_GAP_CODES):
            for scope in sorted(_V11C.DISPLAY_GAP_SCOPES):
                self.assertFalse(_DC.of([(code, scope, 1)]).complete)

    def test_malformed_gaps_and_documents_fail_closed(self) -> None:
        for bad in (
            ("nope", "file", 1),
            ("diff_lines_cap", "nope", 1),
            ("diff_lines_cap", "file", 0),
            ("diff_lines_cap", "file", -1),
            ("diff_lines_cap", "file", True),
            ("diff_lines_cap", "file", 1.0),
            ("diff_lines_cap", "file", "1"),
            ("diff_lines_cap", "file", 2**31 + 1),
        ):
            with self.assertRaises(_V11C.DisplayCompletenessError, msg=repr(bad)):
                _DC.of([bad])
        good = _DC.of([("diff_bytes_cap", "file", 2)]).to_doc()
        for mutate in (
            lambda d: d.update(complete=True),  # contradicts the reasons
            lambda d: d.update(complete=1),  # not a JSON boolean
            lambda d: d.update(extra=1),
            lambda d: d.pop("complete"),
            lambda d: d.update(reasons="x"),
            lambda d: d["reasons"][0].update(extra=1),
            lambda d: d["reasons"][0].update(code="unknown"),
            lambda d: d["reasons"][0].update(count=True),
            lambda d: d["reasons"].append(copy.deepcopy(d["reasons"][0])),  # duplicate (code, scope)
        ):
            doc = copy.deepcopy(good)
            mutate(doc)
            with self.assertRaises(_V11C.DisplayCompletenessError, msg=repr(doc)):
                _DC.from_doc(doc)
        with self.assertRaises(_V11C.DisplayCompletenessError):
            _DC.from_doc(None)
        # an empty reasons list may never be flagged incomplete
        with self.assertRaises(_V11C.DisplayCompletenessError):
            _DC.from_doc({"complete": False, "reasons": []})
        # non-canonical (unsorted) construction is refused rather than silently reordered
        with self.assertRaises(_V11C.DisplayCompletenessError):
            _DC((_V11C.DisplayGap("entry_cap_exceeded", "hunks", 1), _V11C.DisplayGap("diff_lines_cap", "file", 1)))


# ---------------------------------------------------------------------------
# 2. Bounded unified diff: every cap names its typed gap (200 lines / 16 KiB / 128 KiB / binary / oversized)
# ---------------------------------------------------------------------------


def _lines(n: int, width: int = 1) -> bytes:
    return b"".join(b"x" * width + b"\n" for _ in range(n))


class TestBoundedDiffGapCodes(unittest.TestCase):
    ex = staticmethod(_V11S4._format_unified_diff_bounded_ex)

    def test_200_line_boundary(self) -> None:
        # unified diff of b"" -> N added lines is `---`, `+++`, one `@@` header and N `+` lines: N + 3 lines in total.
        text, used, gap = self.ex(b"", _lines(197), label="f.txt", budget_remaining=1 << 20)
        self.assertIsNone(gap)
        self.assertEqual(len(text.split("\n")), 200)
        self.assertNotIn("<diff truncated>", text)
        text2, _used2, gap2 = self.ex(b"", _lines(198), label="f.txt", budget_remaining=1 << 20)
        self.assertEqual(gap2, _V11C.GAP_DIFF_LINES_CAP)
        self.assertIn("<diff truncated>", text2)

    def test_per_file_16_kib_boundary(self) -> None:
        cap = _V11S4.MAX_DIFF_BYTES_PER_FILE
        self.assertEqual(cap, 16 * 1024)
        # One long added line: output size is linear in its width, so find the exact fitting width.
        lo, hi = 1, cap
        while lo < hi:
            mid = (lo + hi + 1) // 2
            _t, _u, g = self.ex(b"", b"y" * mid + b"\n", label="f.txt", budget_remaining=1 << 20)
            if g is None:
                lo = mid
            else:
                hi = mid - 1
        _t, used, gap = self.ex(b"", b"y" * lo + b"\n", label="f.txt", budget_remaining=1 << 20)
        self.assertIsNone(gap)
        self.assertEqual(used, cap)  # fills the cap exactly, one byte more truncates
        _t2, _u2, gap2 = self.ex(b"", b"y" * (lo + 1) + b"\n", label="f.txt", budget_remaining=1 << 20)
        self.assertEqual(gap2, _V11C.GAP_DIFF_BYTES_CAP)

    def test_total_budget_exhaustion_is_a_distinct_gap_for_truncation_and_omission(self) -> None:
        big = b"".join(b"line %04d\n" % i for i in range(150))
        text, _u, gap = self.ex(b"", big, label="f.txt", budget_remaining=300)  # smaller than the 16 KiB per-file cap
        self.assertEqual(gap, _V11C.GAP_DIFF_BUDGET_EXHAUSTED)
        self.assertTrue(text)
        self.assertEqual(self.ex(b"", big, label="f.txt", budget_remaining=0), ("", 0, _V11C.GAP_DIFF_BUDGET_EXHAUSTED))
        # budget exactly equal to the per-file cap: the per-file cap is the binding limit
        _t, _u, gap_eq = self.ex(b"", b"y" * 20000 + b"\n", label="f.txt", budget_remaining=_V11S4.MAX_DIFF_BYTES_PER_FILE)
        self.assertEqual(gap_eq, _V11C.GAP_DIFF_BYTES_CAP)

    def test_non_renderable_inputs_are_typed(self) -> None:
        # binary (not UTF-8): digest only
        text, _u, gap = self.ex(b"a\n", b"\xff\xfe\x00bin", label="b.bin", budget_remaining=4096)
        self.assertEqual(gap, _V11C.GAP_CONTENT_BINARY)
        self.assertTrue(text.startswith("binary b.bin:"))
        # oversized (> MAX_DIFF_INPUT_BYTES): digest only
        text2, _u2, gap2 = self.ex(b"a\n", b"z" * (_V11S4.MAX_DIFF_INPUT_BYTES + 1), label="big.txt", budget_remaining=4096)
        self.assertEqual(gap2, _V11C.GAP_CONTENT_OVERSIZED)
        self.assertTrue(text2.startswith("large-file big.txt:"))
        # ... and exactly at the bound is still diffed as text
        _t3, _u3, gap3 = self.ex(b"", b"z" * (_V11S4.MAX_DIFF_INPUT_BYTES), label="edge.txt", budget_remaining=1 << 20)
        self.assertNotEqual(gap3, _V11C.GAP_CONTENT_OVERSIZED)
        # a digest-only message that does not fit the remaining budget is an omission, not a silent drop
        self.assertEqual(
            self.ex(b"a\n", b"\xff\xfe\x00bin", label="b.bin", budget_remaining=10),
            ("", 0, _V11C.GAP_DIFF_BUDGET_EXHAUSTED),
        )

    def test_identical_inputs_have_no_gap_and_legacy_view_is_unchanged(self) -> None:
        self.assertEqual(self.ex(b"same\n", b"same\n", label="f", budget_remaining=100), ("", 0, None))
        legacy = _V11S4._format_unified_diff_bounded
        self.assertEqual(legacy(b"a\n", b"\xff\xfe\x00bin", label="b.bin", budget_remaining=4096)[2], False)
        self.assertEqual(legacy(b"", _lines(198), label="f.txt", budget_remaining=1 << 20)[2], True)
        self.assertEqual(legacy(b"", _lines(5), label="f.txt", budget_remaining=0), ("", 0, True))


# ---------------------------------------------------------------------------
# 3. Stage-4 annotations carry the verdict (files, trees, merged extra gaps)
# ---------------------------------------------------------------------------


class TestStage4AnnotationVerdict(unittest.TestCase):
    def setUp(self) -> None:
        td, self.root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        (self.state / "blobs").mkdir(mode=0o700)
        (self.state / "trees").mkdir(mode=0o700)
        self.home = self.root / "home"
        self.home.mkdir()
        self.pol = _H._build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")

    def _file_entry(self, raw: bytes) -> dict[str, Any]:
        sha = _sha(raw)
        (self.state / "blobs" / f"sha256-{sha.split(':', 1)[1]}").write_bytes(raw)
        return {
            "state": "present",
            "bundle": "dotfiles",
            "owner": CUR_USER,
            "group": CUR_GROUP,
            "mode": "0644",
            "conflict_policy": "refuse",
            "content": {"blob": {"sha256": sha, "size_bytes": len(raw)}},
        }

    def _render(self, files: dict[str, bytes] | None = None, trees: dict[str, bytes] | None = None, **kw: Any) -> Any:
        fentries = {os.fspath(self.home / name): self._file_entry(raw) for name, raw in (files or {}).items()}
        tentries: dict[str, Any] = {}
        for tid, tar in (trees or {}).items():
            tsha = _sha(tar)
            (self.state / "trees" / f"sha256-{tsha.split(':', 1)[1]}.tar").write_bytes(tar)
            tentries[tid] = {"state": "present", "sha256": tsha, "file_count": 1, "total_bytes": len(tar)}
        goal = _H._build_v11_goal(policy_tar_bytes=self.pol, files=fentries or None, trees=tentries or None)
        return _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=None, proposed_goal=goal, diff=None, ledger_rows=[], **kw
        )

    def test_small_text_change_is_complete(self) -> None:
        ann, summary = self._render(files={"a.txt": b"hello\n"})
        self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []})
        self.assertFalse(ann["briefing_truncated"])
        self.assertFalse(any("briefing-incomplete" in ln for ln in summary), summary)

    def test_file_diff_lines_cap_boundary(self) -> None:
        ann_ok, _ = self._render(files={"ok.txt": _lines(197)})
        self.assertTrue(_DC.from_doc(ann_ok["display_completeness"]).complete, ann_ok["display_completeness"])
        ann_cut, summary = self._render(files={"cut.txt": _lines(198)})
        dc = _DC.from_doc(ann_cut["display_completeness"])
        self.assertEqual(dc.reason_codes(), ("file:diff_lines_cap",))
        self.assertTrue(ann_cut["briefing_truncated"])
        self.assertEqual(ann_cut["briefing_truncated"], dc.truncated)  # derived from the one object
        self.assertTrue(any("briefing-incomplete" in ln and "file:diff_lines_cap" in ln for ln in summary), summary)

    def test_file_diff_bytes_cap(self) -> None:
        ann, _ = self._render(files={"wide.txt": b"y" * 20000 + b"\n"})
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:diff_bytes_cap",))

    def test_binary_and_oversized_files_are_incomplete(self) -> None:
        ann_b, _ = self._render(files={"bin.dat": b"\xff\xfe\x00\x01 binary"})
        dc_b = _DC.from_doc(ann_b["display_completeness"])
        self.assertEqual(dc_b.reason_codes(), ("file:content_binary",))
        self.assertFalse(ann_b["briefing_truncated"])  # not a budget truncation, but still incomplete
        ann_o, _ = self._render(files={"huge.txt": b"z" * (_V11S4.MAX_DIFF_INPUT_BYTES + 1)})
        self.assertEqual(_DC.from_doc(ann_o["display_completeness"]).reason_codes(), ("file:content_oversized",))

    def test_first_adoption_content_in_a_not_yet_migrated_domain_is_rendered_and_gapped(self) -> None:
        # stage4 renders every proposed domain's file content on first adoption (not only the managed ones).
        goal = lambda raw: _H._build_v11_goal(  # noqa: E731
            policy_tar_bytes=self.pol,
            files={os.fspath(self.home / "nym.dat"): self._file_entry(raw)},
            domain_coverage="not-yet-migrated",
        )
        ok = _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=None, proposed_goal=goal(b"text\n"), diff=None, ledger_rows=[]
        )[0]
        self.assertEqual(ok["display_completeness"], {"complete": True, "reasons": []})
        self.assertIn("nym.dat", json.dumps(ok["file_diffs"]))
        ann = _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=None, proposed_goal=goal(b"\xff\xfe\x00 binary"), diff=None, ledger_rows=[]
        )[0]
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:content_binary",))

    def test_128_kib_total_budget_boundary_with_real_constants(self) -> None:
        self.assertEqual(_V11S4.MAX_BRIEFING_TOTAL_DIFF_BYTES, 128 * 1024)
        # 190 lines of 100 bytes: the 16 KiB per-file byte cap binds before the 200-line cap. Each diff uses at most
        # 16 KiB, so while at least 16 KiB of the shared 128 KiB budget remain the per-file cap is the binding limit (the
        # first eight files); the ninth is cut by what is left of the shared budget, and later ones by an empty budget.
        def body(i: int) -> bytes:
            return b"".join(b"%03d %s\n" % (i * 1000 + j, b"y" * 94) for j in range(190))

        def reasons(n: int) -> tuple[dict[str, int], Any]:
            ann, _ = self._render(files={f"w{i}.txt": body(i) for i in range(n)})
            doc = _DC.from_doc(ann["display_completeness"]).to_doc()["reasons"]
            return {r["code"]: r["count"] for r in doc}, ann

        r8, _ = reasons(8)
        self.assertEqual(r8, {"diff_bytes_cap": 8})
        r9, ann9 = reasons(9)
        self.assertEqual(r9, {"diff_bytes_cap": 8, "diff_budget_exhausted": 1})
        self.assertEqual(ann9["file_diff_stats"]["omitted"], 0)  # truncated, not omitted
        self.assertTrue(ann9["briefing_truncated"])
        r10, ann10 = reasons(10)
        self.assertEqual(r10["diff_bytes_cap"], 8)
        self.assertEqual(r10["diff_budget_exhausted"], 2)
        self.assertEqual(sum(r10.values()), 10)  # every changed file is accounted for, none silently dropped
        self.assertEqual(ann10["file_diff_stats"]["total_changed"], 10)

    def test_file_omitted_entirely_by_an_exhausted_budget_is_a_gap(self) -> None:
        files = {f"m{i}.txt": b"".join(b"line %03d of file %d\n" % (j, i) for j in range(40)) for i in range(4)}
        with mock.patch.object(_V11S4, "MAX_BRIEFING_TOTAL_DIFF_BYTES", 400):
            ann, _ = self._render(files=files)
        stats = ann["file_diff_stats"]
        self.assertEqual(stats["total_changed"], 4)
        self.assertGreater(stats["omitted"], 0)  # whole files are left out of the display ...
        dc = _DC.from_doc(ann["display_completeness"])
        file_gaps = sum(g["count"] for g in dc.to_doc()["reasons"] if g["scope"] == "file")
        self.assertEqual(file_gaps, stats["omitted"] + stats["partial_truncated"])  # ... and each one is accounted for
        self.assertIn("file:diff_budget_exhausted", dc.reason_codes())

    def test_tree_dir_and_mode_change_messages_omitted_by_budget_are_gaps(self) -> None:
        t_old = _H._build_tar({"bin/tool.sh": (0o645, b"#!/bin/sh\necho hi\n")})
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            ti_f = tarfile.TarInfo(name="bin/tool.sh")
            ti_f.mode = 0o745  # content-identical, normalized mode 0444 -> 0555
            ti_f.size = len(b"#!/bin/sh\necho hi\n")
            tf.addfile(ti_f, io.BytesIO(b"#!/bin/sh\necho hi\n"))
            ti_d = tarfile.TarInfo(name="empty-dir/")
            ti_d.type = tarfile.DIRTYPE
            ti_d.mode = 0o755
            tf.addfile(ti_d)
        t_new = buf.getvalue()
        entries = {}
        for tid, tar in (("old", t_old), ("new", t_new)):
            tsha = _sha(tar)
            (self.state / "trees" / f"sha256-{tsha.split(':', 1)[1]}.tar").write_bytes(tar)
            entries[tid] = {"state": "present", "sha256": tsha, "file_count": 1, "total_bytes": len(tar)}
        g_old = _H._build_v11_goal(policy_tar_bytes=self.pol, trees={"sk": entries["old"]})
        g_new = _H._build_v11_goal(policy_tar_bytes=self.pol, trees={"sk": entries["new"]})
        diff = {"hunks": {"dotfiles": {"artifact-tree": {"sk": {"old": entries["old"], "new": entries["new"]}}}}}
        ann, _ = _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=g_old, proposed_goal=g_new, diff=diff, ledger_rows=[]
        )
        self.assertTrue(_DC.from_doc(ann["display_completeness"]).complete)  # both changes shown with the full budget
        with mock.patch.object(_V11S4, "MAX_BRIEFING_TOTAL_DIFF_BYTES", 8):
            ann2, _ = _V11S4.render_v11_briefing_annotations(
                self.state, baseline_goal=g_old, proposed_goal=g_new, diff=diff, ledger_rows=[]
            )
        stats = ann2["tree_diff_stats"]["dotfiles/sk"]
        self.assertEqual((stats["total_changed"], stats["displayed"], stats["omitted"]), (2, 0, 2))
        self.assertEqual(
            _DC.from_doc(ann2["display_completeness"]).to_doc()["reasons"],
            [{"code": "diff_budget_exhausted", "count": 2, "scope": "tree"}],
        )

    def test_tree_budget_omission_oversized_member_and_clean_tree(self) -> None:
        clean = _H._build_tar({"a.txt": (0o644, b"ok\n")})
        ann_c, _ = self._render(trees={"sk": clean})
        self.assertTrue(_DC.from_doc(ann_c["display_completeness"]).complete)
        big = _H._build_tar({f"f{i:02d}.txt": (0o644, (f"val-{i}\n" * 20).encode()) for i in range(6)})
        with mock.patch.object(_V11S4, "MAX_BRIEFING_TOTAL_DIFF_BYTES", 250):
            ann_t, _ = self._render(trees={"sk2": big})
        dc_t = _DC.from_doc(ann_t["display_completeness"])
        self.assertIn("tree:diff_budget_exhausted", dc_t.reason_codes())
        tstats = ann_t["tree_diff_stats"]["dotfiles/sk2"]
        self.assertTrue(tstats["truncated"])
        self.assertGreater(tstats["omitted"], 0)  # at least one member is left out entirely ...
        tree_gaps = sum(g["count"] for g in dc_t.to_doc()["reasons"] if g["scope"] == "tree")
        # ... and every omitted or partially shown member is accounted for in the verdict
        self.assertEqual(tree_gaps, tstats["omitted"] + tstats["partial_truncated"])
        huge = _H._build_tar({"huge.bin": (0o644, b"q" * (_V11S4.MAX_DIFF_INPUT_BYTES + 1))})
        ann_h, _ = self._render(trees={"sk3": huge})
        self.assertEqual(_DC.from_doc(ann_h["display_completeness"]).reason_codes(), ("tree:content_oversized",))

    def test_extra_renderer_gaps_merge_into_the_single_verdict(self) -> None:
        ann, summary = self._render(
            files={"a.txt": b"hello\n"},
            extra_display_gaps=(("entry_cap_exceeded", "hunks", 1), ("readoption_omitted", "readoption", 3)),
        )
        dc = _DC.from_doc(ann["display_completeness"])
        self.assertEqual(dc.reason_codes(), ("hunks:entry_cap_exceeded", "readoption:readoption_omitted"))
        self.assertTrue(ann["briefing_truncated"])
        self.assertTrue(any("briefing-incomplete" in ln for ln in summary), summary)


def _mk_tar(members: list[tuple[str, str, int, bytes]]) -> bytes:
    """USTAR archive of `(name, "file"|"dir", mode, data)` members (directories carry no data)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, kind, mode, data in members:
            ti = tarfile.TarInfo(name=name)
            ti.mode = mode
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class TestStage4FidelityRound2(unittest.TestCase):
    """Round-2 review items: dir<->file tree replacement, zero-byte files, digest-only collisions, malformed buckets."""

    def setUp(self) -> None:
        td, self.root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        (self.state / "blobs").mkdir(mode=0o700)
        (self.state / "trees").mkdir(mode=0o700)
        self.home = self.root / "home"
        self.home.mkdir()
        self.pol = _H._build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")

    # -- files -------------------------------------------------------------------------------------------------------
    def _file_entry(self, raw: bytes | None) -> dict[str, Any]:
        if raw is None:
            return {"state": "absent"}
        sha = _sha(raw)
        (self.state / "blobs" / f"sha256-{sha.split(':', 1)[1]}").write_bytes(raw)
        return {
            "state": "present",
            "bundle": "dotfiles",
            "owner": CUR_USER,
            "group": CUR_GROUP,
            "mode": "0644",
            "conflict_policy": "refuse",
            "content": {"blob": {"sha256": sha, "size_bytes": len(raw)}},
        }

    def _file_change(self, old: bytes | None, new: bytes | None) -> tuple[dict[str, Any], list[str]]:
        path = os.fspath(self.home / "target.txt")
        old_e, new_e = self._file_entry(old), self._file_entry(new)
        g_old = _H._build_v11_goal(policy_tar_bytes=self.pol, files={path: old_e} if old is not None else None)
        g_new = _H._build_v11_goal(policy_tar_bytes=self.pol, files={path: new_e} if new is not None else None)
        diff = {"hunks": {"dotfiles": {"file": {path: {"old": old_e, "new": new_e}}}}}
        return _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=g_old, proposed_goal=g_new, diff=diff, ledger_rows=[]
        )

    def test_zero_byte_file_add_and_remove_are_complete(self) -> None:
        for label, old, new in (("add", None, b""), ("remove", b"", None)):
            ann, summary = self._file_change(old, new)
            self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []}, label)
            self.assertTrue(any("0B" in line or "file-diff" in line for line in summary), (label, summary))
            self.assertIn("0B sha256:e3b0c44298fc", "".join(ann["file_diffs"].values()), label)

    def test_zero_byte_file_in_a_tree_add_and_remove_are_complete(self) -> None:
        with_empty = _mk_tar([("keep.txt", "file", 0o644, b"k\n"), ("empty", "file", 0o644, b"")])
        without = _mk_tar([("keep.txt", "file", 0o644, b"k\n")])
        for label, old_t, new_t in (("add", without, with_empty), ("remove", with_empty, without)):
            ann, _ = self._tree_change(old_t, new_t)
            self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []}, label)
            self.assertEqual(ann["tree_diff_stats"]["dotfiles/sk"]["total_changed"], 1, label)

    def test_non_empty_line_collisions_stay_digest_only(self) -> None:
        # `b"foo\r\n"` renders as `foo<CRLF>\n`: it collides with a literal `foo<CRLF>` line, so the line diff is empty
        ann, _ = self._file_change(b"foo\r\n", b"foo<CRLF>\n")
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:content_digest_only",))
        # ... and an empty -> empty-line-equivalent non-empty pair is never mistaken for the zero-byte rule
        ann2, _ = self._file_change(b"", b"\n")
        self.assertTrue(_DC.from_doc(ann2["display_completeness"]).complete)  # a real `+` line is shown

    def test_mixed_edit_with_a_hidden_colliding_line_is_never_complete_in_files(self) -> None:
        # Round 3: a REAL `foo\r\n` line and a LITERAL `foo<CRLF>` line render identically; with another line also changed
        # the line diff is non-empty, so the colliding line used to be shown as unchanged under `complete=True`.
        ann, _ = self._file_change(b"foo\r\nbar\n", b"foo<CRLF>\nbaz\n")
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:content_digest_only",))
        self.assertIn("baz", "".join(ann["file_diffs"].values()))  # the ordinary change is still displayed
        # same for a bare CR vs a literal `<CR>` marker line
        ann_cr, _ = self._file_change(b"foo\rbar\n", b"foo<CR>\nbaz\n")
        self.assertEqual(_DC.from_doc(ann_cr["display_completeness"]).reason_codes(), ("file:content_digest_only",))
        # a mixed edit without any collision stays complete
        ann_ok, _ = self._file_change(b"foo\r\nbar\n", b"foo\r\nbaz\n")
        self.assertTrue(_DC.from_doc(ann_ok["display_completeness"]).complete)

    def test_mixed_edit_with_a_hidden_colliding_line_is_never_complete_in_trees(self) -> None:
        old_t = _mk_tar([("a.txt", "file", 0o644, b"foo\r\nbar\n")])
        new_t = _mk_tar([("a.txt", "file", 0o644, b"foo<CRLF>\nbaz\n")])
        ann, _ = self._tree_change(old_t, new_t)
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("tree:content_digest_only",))
        ok_new = _mk_tar([("a.txt", "file", 0o644, b"foo\r\nbaz\n")])
        ann_ok, _ = self._tree_change(old_t, ok_new)
        self.assertTrue(_DC.from_doc(ann_ok["display_completeness"]).complete)

    def test_direct_stage4_malformed_leaves_and_null_buckets_are_non_renderable(self) -> None:
        # Round 3: an EMPTY leaf `{}` (neither `old` nor `new`) used to be skipped through the equal-digest fast path.
        goal = _H._build_v11_goal(policy_tar_bytes=self.pol)

        def verdict(hunks: Any) -> tuple[str, ...]:
            ann, _ = _V11S4.render_v11_briefing_annotations(
                self.state, baseline_goal=goal, proposed_goal=goal, diff={"hunks": hunks}, ledger_rows=[]
            )
            return _DC.from_doc(ann["display_completeness"]).reason_codes()

        self.assertEqual(verdict({"dotfiles": {"file": {"/h/f": {}}}}), ("file:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"artifact-tree": {"t": {}}}}), ("tree:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"file": None}}), ("file:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"artifact-tree": None}}), ("tree:entry_non_renderable",))
        # an ABSENT bucket key (and a present-but-empty bucket) is still "no hunks of this kind"
        self.assertEqual(verdict({"dotfiles": {}}), ())
        self.assertEqual(verdict({"dotfiles": {"file": {}, "artifact-tree": {}}}), ())
        # a wrapper that carries no real entry on either side is malformed, never "unchanged" (Round 4)
        self.assertEqual(verdict({"dotfiles": {"file": {"/h/f": {"old": None, "new": None}}}}), ("file:entry_non_renderable",))

    def test_direct_stage4_old_new_wrappers_must_wrap_a_real_entry(self) -> None:
        goal = _H._build_v11_goal(policy_tar_bytes=self.pol)
        real_file = self._file_entry(b"x\n")
        tar = _mk_tar([("a.txt", "file", 0o644, b"x\n")])
        tsha = _sha(tar)
        (self.state / "trees" / f"sha256-{tsha.split(':', 1)[1]}.tar").write_bytes(tar)
        real_tree = {"state": "present", "sha256": tsha, "file_count": 1, "total_bytes": len(tar)}

        def verdict(bucket: str, leaf: Any) -> tuple[str, ...]:
            ann, _ = _V11S4.render_v11_briefing_annotations(
                self.state, baseline_goal=goal, proposed_goal=goal, diff={"hunks": {"dotfiles": {bucket: {"i": leaf}}}},
                ledger_rows=[],
            )
            return _DC.from_doc(ann["display_completeness"]).reason_codes()

        for bucket, scope, real in (("file", "file", real_file), ("artifact-tree", "tree", real_tree)):
            bad = f"{scope}:entry_non_renderable"
            for leaf in (
                {"old": None},
                {"new": None},
                {"old": None, "new": None},
                {"new": "bad"},
                {"old": ["x"], "new": None},
                {"old": real, "new": 7},
                {"new": {"state": "present"}},  # a `present` entry with no sha256 at all
                {"new": {"state": "present", "sha256": ""}},
            ):
                with self.subTest(bucket=bucket, leaf=repr(leaf)[:40]):
                    self.assertEqual(verdict(bucket, leaf), (bad,))
            # real adds, removes and edits keep working: the ABSENT key (or an explicit None) is the missing side
            with self.subTest(bucket=bucket, kind="add"):
                self.assertEqual(verdict(bucket, {"new": real}), ())
                self.assertEqual(verdict(bucket, {"old": None, "new": real}), ())
            with self.subTest(bucket=bucket, kind="remove"):
                self.assertEqual(verdict(bucket, {"old": real}), ())
                self.assertEqual(verdict(bucket, {"old": real, "new": None}), ())

    def test_coverage_only_update_never_reinventories_retained_files(self) -> None:
        """Round 4: `compute_authoritative_diff` omits `hunks` for a coverage-only change; with a real baseline that is an UPDATE
        with no entry changes, not a first adoption, so an unchanged binary blob in another domain must not block it."""
        binary = b"\xff\xfe\x00 retained binary"
        path = os.fspath(self.home / "keep.bin")
        goal = _H._build_v11_goal(policy_tar_bytes=self.pol, files={path: self._file_entry(binary)})
        cov = {"coverage_changes": {"dotfiles": {"old": "not-yet-migrated", "new": "comprehensive"}}}

        def verdict(baseline: Any, diff: Any) -> tuple[str, ...]:
            ann, _ = _V11S4.render_v11_briefing_annotations(
                self.state, baseline_goal=baseline, proposed_goal=goal, diff=diff, ledger_rows=[]
            )
            return _DC.from_doc(ann["display_completeness"]).reason_codes()

        self.assertEqual(verdict(goal, cov), ())  # an update: nothing changed in any entry
        self.assertEqual(verdict(goal, {"coverage_changes": cov["coverage_changes"], "hunks": {}}), ())
        # control: FIRST adoption (no baseline) inventories the same binary file and refuses to call it complete
        self.assertEqual(verdict(None, None), ("file:content_binary",))

    def _real_entries(self) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        goal = _H._build_v11_goal(policy_tar_bytes=self.pol)
        real_file = self._file_entry(b"x\n")
        tar = _mk_tar([("a.txt", "file", 0o644, b"x\n")])
        tsha = _sha(tar)
        (self.state / "trees" / f"sha256-{tsha.split(':', 1)[1]}.tar").write_bytes(tar)
        return goal, real_file, {"state": "present", "sha256": tsha, "file_count": 1, "total_bytes": len(tar)}

    def test_direct_stage4_hunk_sides_need_an_explicit_contract_valid_state(self) -> None:
        """Round 5: a Mapping side is only renderable with `state` `present` (+ sha256) or, for a `file`, `absent`; `{}` and an
        unrecognized state used to derive no digest on either side and so read as "unchanged" (`complete=True`)."""
        goal, real_file, real_tree = self._real_entries()

        def verdict(bucket: str, leaf: Any) -> tuple[str, ...]:
            ann, _ = _V11S4.render_v11_briefing_annotations(
                self.state, baseline_goal=goal, proposed_goal=goal, diff={"hunks": {"dotfiles": {bucket: {"i": leaf}}}},
                ledger_rows=[],
            )
            return _DC.from_doc(ann["display_completeness"]).reason_codes()

        for bucket, scope, real in (("file", "file", real_file), ("artifact-tree", "tree", real_tree)):
            bad = f"{scope}:entry_non_renderable"
            for leaf in (
                {"new": {}},
                {"old": {}, "new": {"state": "bogus"}},
                {"new": {"state": "bogus"}},
                {"old": real, "new": {}},
                {"new": {"state": None}},
                {"new": {"state": ["present"]}},
            ):
                with self.subTest(bucket=bucket, leaf=repr(leaf)[:48]):
                    self.assertEqual(verdict(bucket, leaf), (bad,))
            with self.subTest(bucket=bucket, kind="valid"):
                self.assertEqual(verdict(bucket, {"new": real}), ())
        # `v11_contract.validate_goal_entries`: a file may be a tombstone, an artifact-tree is only ever `present`
        self.assertEqual(verdict("file", {"old": real_file, "new": {"state": "absent"}}), ())
        self.assertEqual(verdict("file", {"old": {"state": "absent"}, "new": real_file}), ())
        self.assertEqual(verdict("artifact-tree", {"old": real_tree, "new": {"state": "absent"}}), ("tree:entry_non_renderable",))

    def test_malformed_present_hunks_is_never_read_as_no_change(self) -> None:
        goal, _rf, _rt = self._real_entries()
        for bad in ("bad", None, ["x"], 7, True):
            with self.subTest(hunks=repr(bad)):
                ann, _ = _V11S4.render_v11_briefing_annotations(
                    self.state, baseline_goal=goal, proposed_goal=goal, diff={"hunks": bad}, ledger_rows=[]
                )
                self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("hunks:entry_non_renderable",))
        ann, _ = _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=goal, proposed_goal=goal, diff={"hunks": {}}, ledger_rows=[]
        )
        self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []})  # an EMPTY mapping is zero hunks

    def _bump(self, baseline: Any, proposed: Any, old: int, new: int) -> tuple[dict[str, Any], list[str]]:
        # `compute_authoritative_diff` carries NEITHER hunks NOR coverage_changes on a `version_bump`
        return _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=baseline, proposed_goal=proposed,
            diff={"version_bump": {"old": old, "new": new}}, ledger_rows=[],
        )

    def test_version_bump_from_a_legacy_goal_inventories_every_proposed_entry(self) -> None:
        """Round 5 (`v9 -> v11` re-adoption): the diff has no `hunks`, yet none of the proposed v11 entries was ever displayed,
        so ALL of them are inventoried exactly as at first adoption (a binary blob must not pass under the pin)."""
        text_p, bin_p = os.fspath(self.home / "a.txt"), os.fspath(self.home / "b.bin")
        text_e, bin_e = self._file_entry(b"hello\n"), self._file_entry(b"\xff\xfe\x00 binary")
        tar = _mk_tar([("t.txt", "file", 0o644, b"tree text\n")])
        tsha = _sha(tar)
        (self.state / "trees" / f"sha256-{tsha.split(':', 1)[1]}.tar").write_bytes(tar)
        tree_e = {"state": "present", "sha256": tsha, "file_count": 1, "total_bytes": len(tar)}
        legacy = {"schema_version": 9, "host": HOST_KEY, "domains": {}}
        clean = _H._build_v11_goal(policy_tar_bytes=self.pol, files={text_p: text_e}, trees={"sk": tree_e})
        dirty = _H._build_v11_goal(policy_tar_bytes=self.pol, files={text_p: text_e, bin_p: bin_e})
        ann, _ = self._bump(legacy, clean, 9, 11)
        self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []})
        self.assertEqual([k for k in ann["file_diffs"] if k.endswith("a.txt")], [f"dotfiles/{text_p}"])
        self.assertIn("hello", ann["file_diffs"][f"dotfiles/{text_p}"])
        self.assertIn("tree text", json.dumps(ann["tree_diffs"]))
        ann, _ = self._bump(legacy, dirty, 9, 11)
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:content_binary",))
        self.assertIn(f"dotfiles/{text_p}", ann["file_diffs"])  # the clean sibling is still shown
        # a legacy baseline that already lists the same binary entry must NOT hide it: nothing of it was ever shown under v11
        legacy_with_bin = {
            "schema_version": 9, "host": HOST_KEY,
            "domains": {"dotfiles": {"coverage": "comprehensive", "entries": {"file": {bin_p: bin_e}}}},
        }
        ann, _ = self._bump(legacy_with_bin, dirty, 9, 11)
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:content_binary",))
        # a baseline with no usable schema_version is never treated as a v11 baseline
        ann, _ = self._bump({"domains": {}}, dirty, 9, 11)
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:content_binary",))

    def test_version_bump_between_v11_goals_pairs_entries_and_ignores_retained_unchanged_ones(self) -> None:
        """Round 5 (`v11 -> v12+`): the baseline already holds v11 entries, so an unchanged retained binary does not block a
        pure schema bump, while an added, modified or removed entry is still rendered and counted."""
        keep_p, add_p, mod_p, gone_p = (os.fspath(self.home / n) for n in ("keep.bin", "add.txt", "mod.txt", "gone.txt"))
        keep, mod_old, mod_new = self._file_entry(b"\xff\xfe\x00 retained"), self._file_entry(b"old\n"), self._file_entry(b"new\n")
        add, gone = self._file_entry(b"added\n"), self._file_entry(b"gone\n")
        base = _H._build_v11_goal(policy_tar_bytes=self.pol, files={keep_p: keep, mod_p: mod_old, gone_p: gone})
        prop = _H._build_v11_goal(policy_tar_bytes=self.pol, files={keep_p: keep, mod_p: mod_new, add_p: add})
        ann, _ = self._bump(base, prop, 11, 12)
        self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []})
        self.assertEqual(
            sorted(k.rsplit("/", 1)[1] for k in ann["file_diffs"]), ["add.txt", "gone.txt", "mod.txt"], ann["file_diffs"].keys()
        )
        self.assertNotIn("keep.bin", "".join(ann["file_diffs"]))
        # pure schema bump: nothing changed at all
        ann, _ = self._bump(base, base, 11, 12)
        self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []})
        self.assertEqual(ann["file_diffs"], {})
        # an ADDED binary is still a gap, and so is REMOVING one (its old bytes cannot be shown)
        added_bin = _H._build_v11_goal(
            policy_tar_bytes=self.pol, files={keep_p: keep, os.fspath(self.home / "new.bin"): self._file_entry(b"\xff\x00 new")}
        )
        ann, _ = self._bump(base, added_bin, 11, 12)
        self.assertIn("file:content_binary", _DC.from_doc(ann["display_completeness"]).reason_codes())
        only_text = _H._build_v11_goal(policy_tar_bytes=self.pol, files={mod_p: mod_old, gone_p: gone})
        ann, _ = self._bump(base, only_text, 11, 12)
        self.assertEqual(_DC.from_doc(ann["display_completeness"]).reason_codes(), ("file:content_binary",))

    # -- trees -------------------------------------------------------------------------------------------------------
    def _tree_change(self, old_tar: bytes, new_tar: bytes) -> tuple[dict[str, Any], list[str]]:
        entries = {}
        for tid, tar in (("old", old_tar), ("new", new_tar)):
            tsha = _sha(tar)
            (self.state / "trees" / f"sha256-{tsha.split(':', 1)[1]}.tar").write_bytes(tar)
            entries[tid] = {"state": "present", "sha256": tsha, "file_count": 1, "total_bytes": len(tar)}
        g_old = _H._build_v11_goal(policy_tar_bytes=self.pol, trees={"sk": entries["old"]})
        g_new = _H._build_v11_goal(policy_tar_bytes=self.pol, trees={"sk": entries["new"]})
        diff = {"hunks": {"dotfiles": {"artifact-tree": {"sk": {"old": entries["old"], "new": entries["new"]}}}}}
        return _V11S4.render_v11_briefing_annotations(
            self.state, baseline_goal=g_old, proposed_goal=g_new, diff=diff, ledger_rows=[]
        )

    def _kind_change(self, payload: bytes) -> tuple[tuple[dict[str, Any], list[str]], tuple[dict[str, Any], list[str]]]:
        as_dir = _mk_tar([("keep.txt", "file", 0o644, b"k\n"), ("foo", "dir", 0o755, b"")])
        as_file = _mk_tar([("keep.txt", "file", 0o644, b"k\n"), ("foo", "file", 0o755, payload)])
        return self._tree_change(as_dir, as_file), self._tree_change(as_file, as_dir)

    def test_dir_to_file_and_file_to_dir_show_the_file_content(self) -> None:
        d2f, f2d = self._kind_change(b"#!/bin/sh\necho smuggled\n")
        for label, (ann, _summary), header in (
            ("dir->file", d2f, "# kind-change sk/foo: dir(0o555) -> file(0o555)"),  # modes are normalized to 0o444/0o555
            ("file->dir", f2d, "# kind-change sk/foo: file(0o555) -> dir(0o555)"),
        ):
            self.assertEqual(ann["display_completeness"], {"complete": True, "reasons": []}, label)
            shown = ann["tree_diffs"]["dotfiles/sk"]["foo"]
            self.assertIn(header, shown, label)
            self.assertIn("echo smuggled", shown, label)  # the file side's bytes are actually displayed
            self.assertEqual(ann["tree_diff_stats"]["dotfiles/sk"]["total_changed"], 1, label)

    def test_dir_to_file_and_file_to_dir_record_typed_gaps_for_binary_and_oversized_content(self) -> None:
        for label, payload, reason in (
            ("binary", b"\xff\xfe\x00 binary", "tree:content_binary"),
            ("oversized", b"q" * (_V11S4.MAX_DIFF_INPUT_BYTES + 1), "tree:content_oversized"),
            ("long", _lines(300), "tree:diff_lines_cap"),
        ):
            (d2f, _s1), (f2d, _s2) = self._kind_change(payload)
            self.assertEqual(_DC.from_doc(d2f["display_completeness"]).reason_codes(), (reason,), f"{label} dir->file")
            self.assertEqual(_DC.from_doc(f2d["display_completeness"]).reason_codes(), (reason,), f"{label} file->dir")

    def test_pure_directory_changes_still_use_the_one_line_form_and_stay_complete(self) -> None:
        base = _mk_tar([("keep.txt", "file", 0o644, b"k\n")])
        with_dir = _mk_tar([("keep.txt", "file", 0o644, b"k\n"), ("newdir", "dir", 0o755, b"")])
        for label, old_t, new_t in (("absent->dir", base, with_dir), ("dir->absent", with_dir, base)):
            ann, _ = self._tree_change(old_t, new_t)
            self.assertTrue(_DC.from_doc(ann["display_completeness"]).complete, label)
            self.assertIn("dir-change sk/newdir", ann["tree_diffs"]["dotfiles/sk"]["newdir"], label)

    def test_kind_change_header_omitted_by_an_exhausted_budget_is_a_gap(self) -> None:
        (d2f, _s), _other = self._kind_change(b"payload\n")
        self.assertTrue(_DC.from_doc(d2f["display_completeness"]).complete)
        with mock.patch.object(_V11S4, "MAX_BRIEFING_TOTAL_DIFF_BYTES", 8):
            (tight, _s2), _o2 = self._kind_change(b"payload\n")
        self.assertFalse(_DC.from_doc(tight["display_completeness"]).complete)

    # -- malformed diff buckets --------------------------------------------------------------------------------------
    def test_malformed_outer_buckets_record_non_renderable_gaps_instead_of_raising(self) -> None:
        goal = _H._build_v11_goal(policy_tar_bytes=self.pol)

        def verdict(hunks: Any) -> tuple[str, ...]:
            ann, _ = _V11S4.render_v11_briefing_annotations(
                self.state, baseline_goal=goal, proposed_goal=goal, diff={"hunks": hunks}, ledger_rows=[]
            )
            return _DC.from_doc(ann["display_completeness"]).reason_codes()

        self.assertEqual(verdict({"dotfiles": "oops"}), ("hunks:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"file": ["x"]}}), ("file:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"file": "x"}}), ("file:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"artifact-tree": ["x"]}}), ("tree:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"artifact-tree": {"t": "oops"}}}), ("tree:entry_non_renderable",))
        self.assertEqual(verdict({"dotfiles": {"file": {"/h/f": "oops"}}}), ("file:entry_non_renderable",))
        # a PRESENT-but-null bucket is malformed (Round 3); only an ABSENT bucket key means "no hunks of this kind"
        self.assertEqual(
            verdict({"dotfiles": {"file": None, "artifact-tree": None}}),
            ("file:entry_non_renderable", "tree:entry_non_renderable"),
        )
        self.assertEqual(verdict({"dotfiles": {}}), ())


# ---------------------------------------------------------------------------
# 4. Renderer budgets (hunk cap, coverage, initial entries, re-adoption) via the real renderer on a minimal release
# ---------------------------------------------------------------------------


def _goal_v10(
    *, domains: dict[str, Any] | None = None, extra_top: dict[str, Any] | None = None, schema_version: int = 10
) -> dict[str, Any]:
    doms: dict[str, Any] = {
        "device-trust": {
            "coverage": "comprehensive",
            "entries": {"trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}}},
        }
    }
    doms.update(domains or {})
    g: dict[str, Any] = {"schema_version": schema_version, "host": HOST_KEY, "domains": doms}
    g.update(extra_top or {})
    return g


def _stub_vc(goal: dict[str, Any], *, pinned: bool = True) -> Any:
    cfg = types.SimpleNamespace(host_id="mac-dc204", host_key=HOST_KEY, require_complete_display=pinned)
    return types.SimpleNamespace(
        cfg=cfg,
        goal_doc=goal,
        prev_hwm=None,
        rel_ver=2,
        tgt_sha="a" * 64,
        policy_sha="sha256:" + "b" * 64,
        proj_sha="sha256:" + "c" * 64,
        state_dir=None,
        v11_quarantined=None,
    )


def _render_ex(vc: Any, *, baseline: dict[str, Any] | None, diff: dict[str, Any] | None, **kw: Any) -> Any:
    return _DV._render_change_briefing_ex(vc, baseline_goal=baseline, diff=diff, ceremony_class="ordinary", **kw)


def _hunk_diff(n: int) -> dict[str, Any]:
    return {
        "hunks": {"dotfiles": {"file": {f"/h/f{i:03d}": {"old": {"state": "absent"}, "new": {"state": "absent"}} for i in range(n)}}}
    }


class TestRendererBudgets(unittest.TestCase):
    def _verdict(self, n: int | dict[str, Any], baseline_goal: Any = None) -> tuple[Any, list[str]]:
        diff = _hunk_diff(n) if isinstance(n, int) else n
        goal = _goal_v10()
        base = goal if baseline_goal is None else baseline_goal
        doc, sha, dc = _render_ex(_stub_vc(goal), baseline=base, diff=diff)
        self.assertTrue(sha.startswith("sha256:"))
        return dc, doc["summary"]

    def test_hunk_cap_32_accepted_33_refused(self) -> None:
        self.assertEqual(_DV.BRIEFING_MAX_HUNK_LINES, 32)  # the cap is kept
        dc32, summary32 = self._verdict(32)
        self.assertTrue(dc32.complete, dc32.reason_codes())
        self.assertFalse(any("more hunk(s)" in ln for ln in summary32))
        dc33, summary33 = self._verdict(33)
        self.assertEqual(dc33.to_doc()["reasons"], [{"code": "entry_cap_exceeded", "count": 1, "scope": "hunks"}])
        self.assertTrue(any("1 more hunk(s)" in ln for ln in summary33), summary33)
        dc40, _ = self._verdict(40)
        self.assertEqual(dc40.to_doc()["reasons"], [{"code": "entry_cap_exceeded", "count": 8, "scope": "hunks"}])

    def test_unparseable_hunk_structure_is_non_renderable(self) -> None:
        for diff in (
            {"hunks": "oops"},
            {"hunks": {"dotfiles": "oops"}},
            {"hunks": {"dotfiles": {"file": "oops"}}},
        ):
            dc, _ = self._verdict(diff)
            self.assertEqual(dc.reason_codes(), ("hunks:entry_non_renderable",), diff)

    def test_coverage_changes_are_listed_and_capped_at_32(self) -> None:
        def cov(n: int) -> dict[str, Any]:
            return {"coverage_changes": {f"dom{i:03d}": {"old": "not-yet-migrated", "new": "comprehensive"} for i in range(n)}}

        dc1, summary1 = self._verdict(cov(1))
        self.assertTrue(dc1.complete)
        self.assertIn("  - [coverage] dom000: not-yet-migrated -> comprehensive", summary1)
        dc32, _ = self._verdict(cov(32))
        self.assertTrue(dc32.complete)
        dc33, summary33 = self._verdict(cov(33))
        self.assertEqual(dc33.to_doc()["reasons"], [{"code": "entry_cap_exceeded", "count": 1, "scope": "coverage"}])
        self.assertTrue(any("1 more coverage change(s)" in ln for ln in summary33), summary33)
        bad, _ = self._verdict({"coverage_changes": {"d": {"old": "x"}}})
        self.assertEqual(bad.reason_codes(), ("coverage:entry_non_renderable",))
        bad2, _ = self._verdict({"coverage_changes": ["x"]})
        self.assertEqual(bad2.reason_codes(), ("coverage:entry_non_renderable",))

    def test_hunks_and_coverage_gaps_combine_in_one_verdict(self) -> None:
        diff = _hunk_diff(33)
        diff["coverage_changes"] = {f"dom{i:03d}": {"old": "a", "new": "b"} for i in range(33)}
        dc, _ = self._verdict(diff)
        self.assertEqual(dc.reason_codes(), ("coverage:entry_cap_exceeded", "hunks:entry_cap_exceeded"))

    def _first_adoption(self, n_entries: int) -> Any:
        files = {f"/h/f{i:03d}": {"state": "absent"} for i in range(n_entries)}
        goal = _goal_v10(domains={"dotfiles": {"coverage": "comprehensive", "entries": {"file": files}}})
        return _render_ex(_stub_vc(goal), baseline=None, diff=None)

    def test_initial_adoption_entry_cap_64(self) -> None:
        self.assertEqual(_DV.BRIEFING_MAX_INITIAL_ENTRY_LINES, 64)
        # the `device-trust` trust-policy entry also counts as one initial entry line
        _doc, _sha, dc63 = self._first_adoption(63)
        self.assertTrue(dc63.complete, dc63.reason_codes())
        _doc, _sha, dc64 = self._first_adoption(64)
        self.assertEqual(dc64.to_doc()["reasons"], [{"code": "entry_cap_exceeded", "count": 1, "scope": "initial"}])

    def _readoption(self, n_changed: int, *, value: Any = "v") -> Any:
        old = _goal_v10(
            schema_version=9,
            domains={"dotfiles": {"coverage": "comprehensive", "entries": {"file": {f"/h/f{i:03d}": {"state": "absent"} for i in range(n_changed)}}}},
        )
        new = _goal_v10(
            schema_version=10,
            domains={
                "dotfiles": {
                    "coverage": "comprehensive",
                    "entries": {"file": {f"/h/f{i:03d}": {"state": "absent", "note": value} for i in range(n_changed)}},
                }
            },
        )
        diff = {"version_bump": {"old": 9, "new": 10}}
        return _render_ex(_stub_vc(new), baseline=old, diff=diff, is_readoption=True)

    def test_readoption_entry_budget_boundary_and_value_bound(self) -> None:
        # device-trust is identical in both goals, so only the dotfiles entries are changed entries
        _d, _s, dc64 = self._readoption(64)
        self.assertTrue(dc64.complete, dc64.reason_codes())
        doc65, _s, dc65 = self._readoption(65)
        self.assertEqual(dc65.to_doc()["reasons"], [{"code": "readoption_omitted", "count": 1, "scope": "readoption"}])
        self.assertTrue(doc65["readoption_scope"]["truncated"])  # the structured flag still exists and agrees
        _d, _s, dc_val_ok = self._readoption(1, value="v" * 400)
        self.assertTrue(dc_val_ok.complete)
        doc_val, _s, dc_val = self._readoption(1, value="v" * 600)
        self.assertEqual(dc_val.to_doc()["reasons"], [{"code": "readoption_truncated", "count": 1, "scope": "readoption"}])
        self.assertTrue(doc_val["readoption_scope"]["truncated"])

    def test_readoption_value_bound_is_exactly_512_serialized_characters(self) -> None:
        # the bound applies to the JSON-serialized value: a string of n characters serializes to n + 2 (the quotes)
        _d, _s, dc512 = self._readoption(1, value="v" * 510)
        self.assertTrue(dc512.complete, dc512.reason_codes())
        doc513, _s, dc513 = self._readoption(1, value="v" * 511)
        self.assertEqual(dc513.to_doc()["reasons"], [{"code": "readoption_truncated", "count": 1, "scope": "readoption"}])
        shown = doc513["readoption_scope"]["entry_changes"][0]["changed_fields"]["note"]["new"]
        self.assertEqual((shown["truncated"], shown["length"], len(shown["preview"])), (True, 513, 512))

    def test_readoption_summary_lines_abbreviate_but_the_bound_structured_scope_carries_the_values(self) -> None:
        # `summary_lines` shorten values to 120 chars; the verdict is a statement about the structured `readoption_scope`,
        # which is the document `briefing_sha256` binds and which still carries the full (<= 512 char) value.
        doc, _s, dc = self._readoption(1, value="v" * 300)
        self.assertTrue(dc.complete)
        line = next(ln for ln in doc["summary"] if "[readoption-modify]" in ln)
        self.assertIn("...", line)
        self.assertNotIn("v" * 200, line)
        self.assertEqual(doc["readoption_scope"]["entry_changes"][0]["changed_fields"]["note"]["new"], "v" * 300)

    def test_readoption_32_kib_budget_omits_and_is_flagged(self) -> None:
        # many sizeable entries exhaust the 32 KiB budget before the 64-entry cap
        doc, _s, dc = self._readoption(60, value="w" * 500)
        self.assertGreater(doc["readoption_scope"]["omitted_entry_changes"], 0)
        self.assertIn("readoption:readoption_omitted", dc.reason_codes())

    # Digest produced by the PRE-PR (origin/master @ 4c7def0) `render_change_briefing` for exactly this diff and stub.
    PRE_PR_COVERAGE_DIGEST = "sha256:9f6a2e6476c4c57efa7620115206b8b4f0112615892acc64ed0fa24a83f3c823"

    def _coverage_only_change(self, *, pinned: bool) -> tuple[dict[str, Any], str, Any]:
        entries = {"file": {"/h/a": {"state": "absent"}}}
        base = _goal_v10(domains={"dotfiles": {"coverage": "not-yet-migrated", "entries": entries}})
        new = _goal_v10(domains={"dotfiles": {"coverage": "comprehensive", "entries": entries}})
        diff = {"hunks": {}, "coverage_changes": {"dotfiles": {"old": "not-yet-migrated", "new": "comprehensive"}}}
        return _render_ex(_stub_vc(new, pinned=pinned), baseline=base, diff=diff)

    def test_pre_v11_briefing_with_a_coverage_change_keeps_its_exact_pre_pr_digest(self) -> None:
        doc, sha, dc = self._coverage_only_change(pinned=False)
        self.assertEqual(sha, self.PRE_PR_COVERAGE_DIGEST)
        self.assertIsNone(dc)
        self.assertFalse(any("[coverage]" in ln for ln in doc["summary"]), doc["summary"])
        self.assertEqual(doc["summary"][-1], "Authoritative diff: 0 hunk(s), 1 coverage change(s)")

    def test_pinned_pre_v11_device_lists_the_coverage_change_so_its_verdict_is_honest(self) -> None:
        doc, sha, dc = self._coverage_only_change(pinned=True)
        self.assertTrue(dc.complete)
        self.assertIn("  - [coverage] dotfiles: not-yet-migrated -> comprehensive", doc["summary"])
        self.assertNotEqual(sha, self.PRE_PR_COVERAGE_DIGEST)  # a new pin has no historical digests to preserve

    def test_malformed_leaf_hunks_of_every_kind_are_non_renderable(self) -> None:
        for kind in ("file", "symlink", "package", "service", "trust-policy"):
            for leaf in ("oops", ["x"], 7, {}):
                diff = {"hunks": {"dotfiles": {kind: {"id": leaf}}}}
                for sv in (9,):
                    goal = _goal_v10(schema_version=sv)
                    _doc, _sha, dc = _render_ex(_stub_vc(goal), baseline=goal, diff=diff)
                    self.assertEqual(dc.reason_codes(), ("hunks:entry_non_renderable",), (kind, leaf, sv))
        # well-formed leaves of any kind stay complete
        ok = {"hunks": {"dotfiles": {"symlink": {"id": {"old": {"state": "absent"}, "new": {"state": "absent"}}}}}}
        _doc, _sha, dc_ok = _render_ex(_stub_vc(_goal_v10()), baseline=_goal_v10(), diff=ok)
        self.assertTrue(dc_ok.complete)

    def test_first_adoption_inventories_populated_not_yet_migrated_domains(self) -> None:
        def adoption(n_nym: int, n_managed: int = 1, *, nym_entries: bool = True) -> Any:
            doms: dict[str, Any] = {
                "dotfiles": {
                    "coverage": "comprehensive",
                    "entries": {"file": {f"/h/m{i:03d}": {"state": "absent"} for i in range(n_managed)}},
                },
                "later": {"coverage": "not-yet-migrated"},
                "waived": {"coverage": "deliberately-unmanaged"},
            }
            if nym_entries:
                doms["later"]["entries"] = {"file": {f"/h/n{i:03d}": {"state": "absent"} for i in range(n_nym)}}
            return _render_ex(_stub_vc(_goal_v10(domains=doms)), baseline=None, diff=None)

        doc, _sha, dc = adoption(3)
        scope = doc["initial_scope"]
        self.assertEqual(scope["managed_domains"], ["device-trust", "dotfiles"])  # confirmation semantics unchanged
        self.assertEqual(scope["not_yet_migrated_domains"], ["later"])
        self.assertEqual(sorted(scope["domains"]), ["device-trust", "dotfiles", "later"])
        self.assertEqual(sorted(scope["domains"]["later"]["entries"]["file"]), ["/h/n000", "/h/n001", "/h/n002"])
        self.assertIn("  + [initial] later/file:/h/n000", doc["summary"])
        self.assertTrue(dc.complete, dc.reason_codes())
        # they count against the same 64-entry initial cap (device-trust trust-policy 1 + dotfiles 1 + n)
        _d, _s, dc_edge = adoption(62)
        self.assertTrue(dc_edge.complete, dc_edge.reason_codes())
        _d, _s, dc_over = adoption(63)
        self.assertEqual(dc_over.to_doc()["reasons"], [{"code": "entry_cap_exceeded", "count": 1, "scope": "initial"}])
        # a not-yet-migrated domain WITHOUT entries is not inventoried (and does not change the legacy briefing shape)
        doc_none, _s, _dc = adoption(0, nym_entries=False)
        self.assertNotIn("later", doc_none["initial_scope"]["domains"])

    def test_unpinned_pre_v11_first_adoption_keeps_its_historical_digest(self) -> None:
        # Round 3: the digests below were generated by the UNMODIFIED `origin/master` renderer (`git archive origin/master
        # tools`) for exactly this goal, so an unpinned v9/v10 first adoption of a goal with a populated `not-yet-migrated`
        # domain must still produce those bytes; only pinned devices and v11+ goals inventory the extra domain.
        host = "mac-dc204-key"

        def goal(sv: int) -> dict[str, Any]:
            return {
                "schema_version": sv,
                "host": host,
                "domains": {
                    "device-trust": {
                        "coverage": "comprehensive",
                        "entries": {"trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}}},
                    },
                    "dotfiles": {"coverage": "comprehensive", "entries": {"file": {"/h/m000": {"state": "absent"}}}},
                    "later": {
                        "coverage": "not-yet-migrated",
                        "entries": {"file": {"/h/n000": {"state": "absent"}, "/h/n001": {"state": "absent"}}},
                    },
                    "waived": {"coverage": "deliberately-unmanaged"},
                },
            }

        golden = {
            9: "sha256:4048d5107511654e1d6063738bb65493ad6282d90734447c06d25bda6c92a8bc",
            10: "sha256:9f1612f077a8d9d647930397a6c59822d37f8665a520151e647d45db2e22f85a",
        }
        for sv, want in golden.items():
            vc = _stub_vc(goal(sv), pinned=False)
            vc.cfg.host_key = host
            doc, sha, dc = _render_ex(vc, baseline=None, diff=None)
            self.assertEqual(sha, want, f"v{sv} unpinned first-adoption digest drifted from origin/master")
            self.assertIsNone(dc)
            self.assertEqual(sorted(doc["initial_scope"]["domains"]), ["device-trust", "dotfiles"])
            self.assertNotIn("later/file", "".join(doc["summary"]))
            # a pinned pre-v11 device inventories the populated not-yet-migrated domain (and so changes the digest)
            pvc = _stub_vc(goal(sv), pinned=True)
            pvc.cfg.host_key = host
            pdoc, psha, _pdc = _render_ex(pvc, baseline=None, diff=None)
            self.assertNotEqual(psha, want)
            self.assertEqual(sorted(pdoc["initial_scope"]["domains"]), ["device-trust", "dotfiles", "later"])

    def test_verdict_is_embedded_in_the_hashed_briefing_for_v11_only(self) -> None:
        # schema < 11: no new key, digest of legacy briefings unchanged by this feature
        doc, _sha, _dc = _render_ex(_stub_vc(_goal_v10(), pinned=True), baseline=_goal_v10(), diff=_hunk_diff(1))
        self.assertNotIn("display_completeness", json.dumps(doc))
        # unpinned + schema < 11: the verdict is not even computed
        _doc, _sha, dc_none = _render_ex(_stub_vc(_goal_v10(), pinned=False), baseline=_goal_v10(), diff=_hunk_diff(40))
        self.assertIsNone(dc_none)


# ---------------------------------------------------------------------------
# 5. The gate helper
# ---------------------------------------------------------------------------


class TestRequireCompleteDisplayGate(unittest.TestCase):
    def _cfg(self, pinned: bool) -> Any:
        return types.SimpleNamespace(require_complete_display=pinned)

    def test_unpinned_device_never_refuses(self) -> None:
        bad = _contract().DisplayCompleteness.of([("entry_cap_exceeded", "hunks", 9)])
        for verdict in (bad, None, "garbage"):
            _DV._require_complete_display(self._cfg(False), verdict, what="x")

    def test_pinned_device_refuses_incomplete_missing_and_foreign_verdicts(self) -> None:
        c = _contract()
        _DV._require_complete_display(self._cfg(True), c.DisplayCompleteness.of(()), what="x")
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV._require_complete_display(
                self._cfg(True), c.DisplayCompleteness.of([("entry_cap_exceeded", "hunks", 1)]), what="propose"
            )
        self.assertEqual(cm.exception.code, "display_incomplete")
        self.assertEqual(cm.exception.details, {"display_incomplete_reasons": ["hunks:entry_cap_exceeded"]})
        self.assertIn("hunks:entry_cap_exceeded", str(cm.exception))
        for foreign in (None, {"complete": True, "reasons": []}, True, "complete"):
            with self.assertRaises(_DV.DeviceValidateError) as cm2:
                _DV._require_complete_display(self._cfg(True), foreign, what="accept")
            self.assertEqual(cm2.exception.code, "display_incomplete", repr(foreign))


# ---------------------------------------------------------------------------
# 6. The device-pinned flag (`require_complete_display`)
# ---------------------------------------------------------------------------


class TestDeviceConfigPin(unittest.TestCase):
    def _init(self, root: Path, **kw: Any) -> dict[str, Any]:
        kr = _H._make_tuf_keyring()
        kw.setdefault("max_schema_version", 11)
        return _DV.init_device_state(
            root / "state",
            bootstrap_root_bytes=kr["root_v1"],
            host_id="mac-dc204",
            host_key=HOST_KEY,
            expected_supervisor="launchd",
            now=NOW,
            **kw,
        )

    def test_flag_roundtrips_and_is_reported_only_when_set(self) -> None:
        with _env():
            td, root = _tmp_root()
            self.addCleanup(td.cleanup)
            rep = self._init(root, require_complete_display=True, rollback_anchor_path=root / "anchor.json")
            self.assertIs(rep.get("require_complete_display"), True)
            raw = (root / "state" / "device-config.json").read_bytes()
            cfg = _DV.DeviceConfig.from_bytes(raw)
            self.assertTrue(cfg.require_complete_display)
            self.assertEqual(json.loads(raw)["require_complete_display"], True)
            td2, root2 = _tmp_root()
            self.addCleanup(td2.cleanup)
            rep2 = self._init(root2, rollback_anchor_path=root2 / "anchor.json")
            self.assertNotIn("require_complete_display", rep2)
            cfg2 = _DV.DeviceConfig.from_bytes((root2 / "state" / "device-config.json").read_bytes())
            self.assertFalse(cfg2.require_complete_display)
            self.assertNotIn("require_complete_display", cfg2.to_dict())

    def test_flag_needs_a_v11_capable_device(self) -> None:
        with _env():
            td, root = _tmp_root()
            self.addCleanup(td.cleanup)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                self._init(root, max_schema_version=9, require_complete_display=True)
            self.assertEqual(cm.exception.code, "usage_error")
            self.assertFalse((root / "state" / "device-config.json").exists())
        # a tampered config pinning the flag on a pre-v11 device is an integrity error, not a silent no-op
        cfg = _DV.DeviceConfig(
            host_id="mac-dc204", host_key=HOST_KEY, max_schema_version=9, expected_supervisor=None,
            created_at="2026-12-02T16:00:00Z", require_complete_display=True,
        )
        with self.assertRaises(_DV.DeviceValidateError) as cm2:
            _DV.DeviceConfig.from_bytes(_H._TUF.jcs_bytes(cfg.to_dict()))
        self.assertEqual(cm2.exception.code, "integrity_error")

    def test_non_boolean_flag_is_an_integrity_error(self) -> None:
        cfg = _DV.DeviceConfig(
            host_id="mac-dc204", host_key=HOST_KEY, max_schema_version=11, expected_supervisor=None,
            created_at="2026-12-02T16:00:00Z",
        ).to_dict()
        for bad in (1, "true", None, []):
            cfg["require_complete_display"] = bad
            with self.assertRaises(_DV.DeviceValidateError, msg=repr(bad)):
                _DV.DeviceConfig.from_bytes(_H._TUF.jcs_bytes(cfg))

    def test_cli_exposes_the_switch_on_init_and_bootstrap_preview(self) -> None:
        src = (REPO / "tools" / "tendcf_validate.py").read_text(encoding="utf-8")
        self.assertEqual(src.count('"--require-complete-display"'), 2)
        self.assertIn("require_complete_display=bool(args.require_complete_display)", src)


# ---------------------------------------------------------------------------
# 7. End to end: BOTH boundaries on a real v11 device (propose / preview before approval; accept on the device)
# ---------------------------------------------------------------------------


class _MultiFileDevice(_Device):
    """A `_Device` whose goal manages `N_FILES` files (one hunk per file when `release2` rewrites them all)."""

    N_FILES = 1

    def goal(self, content: bytes) -> dict[str, Any]:
        files: dict[str, Any] = {}
        for i in range(self.N_FILES):
            raw = self._file_content(content, i)
            files[os.fspath(self.home / f"f{i:03d}.txt")] = {
                "state": "present",
                "bundle": "dotfiles",
                "owner": CUR_USER,
                "group": CUR_GROUP,
                "mode": "0644",
                "conflict_policy": "refuse",
                "content": {"blob": {"sha256": _sha(raw), "size_bytes": len(raw)}},
            }
        goal = _H._build_v11_goal(policy_tar_bytes=self.pol, files=files)
        goal["domains"]["device-trust"]["entries"]["advisor-key"][_U.ADVISOR_KEY] = {
            "role": "covered-signer",
            "state": "present",
        }
        return goal

    @staticmethod
    def _file_content(content: bytes, i: int) -> bytes:
        return content + b"file %d\n" % i

    def _release(self, rel_dir: Path, version: int, content: bytes) -> Path:
        _H._write_v11_release_dir(
            rel_dir,
            kr=self.kr,
            version=version,
            host_id=_U.HOST_ID,
            policy_tar_bytes=self.pol,
            goal_doc=self.goal(content),
            blobs={_sha(self._file_content(content, i)): self._file_content(content, i) for i in range(self.N_FILES)},
        )
        return rel_dir


def _device_cls(n_files: int) -> type[_MultiFileDevice]:
    return type(f"_Device{n_files}", (_MultiFileDevice,), {"N_FILES": n_files})


class _E2EBase(unittest.TestCase):
    def _device(self, n_files: int, flags: dict[str, bool] | None) -> _MultiFileDevice:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        with _env():
            return _device_cls(n_files)(root, anchor=anchor_dir / "anchor.json", flags=flags, same_fs=True, apply=False)

    kw: dict[str, Any] = {"allow_same_fs_anchor": True, "now": NOW}

    def propose(self, dev: Any, rel: Path, **extra: Any) -> dict[str, Any]:
        return _DV.propose_release(dev.state, release_source=rel, **self.kw, **extra)


class TestPilotProposeBoundary(_E2EBase):
    PIN = {"require_complete_display": True}

    def test_unpinned_device_proposes_even_33_hunks_and_reports_the_gap(self) -> None:
        dev = self._device(33, None)
        with _env():
            rel2 = dev.release2(b"v2\n")
            prop = self.propose(dev, rel2)
            self.assertEqual(prop["status"], "proposed")
            dc = _DC.from_doc(prop["briefing"]["v11_briefing"]["display_completeness"])
            self.assertEqual(dc.to_doc()["reasons"], [{"code": "entry_cap_exceeded", "count": 1, "scope": "hunks"}])

    def test_pinned_device_32_hunks_accepted_33_hunks_refused_before_any_nonce(self) -> None:
        dev32 = self._device(32, self.PIN)
        with _env():
            prop32 = self.propose(dev32, dev32.release2(b"v2\n"))
            self.assertEqual(prop32["status"], "proposed")
            self.assertIsNotNone(prop32["nonce"])
            self.assertEqual(prop32["briefing"]["v11_briefing"]["display_completeness"], {"complete": True, "reasons": []})
        dev33 = self._device(33, self.PIN)
        with _env():
            rel2 = dev33.release2(b"v2\n")
            before = _core_snapshot(dev33.state, dev33.anchor)
            for call in (
                lambda: self.propose(dev33, rel2),
                lambda: _DV.preview_release(dev33.state, release_source=rel2, **self.kw),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    call()
                self.assertEqual(cm.exception.code, "display_incomplete")
                self.assertIn("hunks:entry_cap_exceeded", str(cm.exception))
            # refused before any nonce was issued: the approval store, HWM and active generation are untouched
            self.assertEqual(_core_snapshot(dev33.state, dev33.anchor), before)

    def test_pinned_device_refuses_truncated_binary_and_oversized_file_content(self) -> None:
        dev = self._device(1, self.PIN)
        cases = {
            "lines": (_lines(300), "file:diff_lines_cap"),
            "bytes": (b"y" * 20000 + b"\n", "file:diff_bytes_cap"),
            "binary": (b"\xff\xfe\x00 not utf-8", "file:content_binary"),
            "oversized": (b"z" * (_V11S4.MAX_DIFF_INPUT_BYTES + 1), "file:content_oversized"),
        }
        with _env():
            for name, (content, reason) in cases.items():
                rel2 = dev.release2(content)
                with self.assertRaises(_DV.DeviceValidateError, msg=name) as cm:
                    self.propose(dev, rel2)
                self.assertEqual(cm.exception.code, "display_incomplete", name)
                self.assertIn(reason, str(cm.exception), name)
                shutil.rmtree(dev.root / "rel2")
            # a small ordinary text change still proposes on the same pinned device
            ok = self.propose(dev, dev.release2(b"small change\n"))
            self.assertEqual(ok["status"], "proposed")

    def test_first_adoption_on_a_pinned_device_is_checked_too(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        # Build a device that is initialised but has no baseline yet: 65 files > the 64-entry initial display cap.
        cls = _device_cls(65)
        kr = _H._make_tuf_keyring()
        with _env():
            state = root / "state"
            home = root / "home"
            home.mkdir(mode=0o755)
            _DV.init_device_state(
                state, bootstrap_root_bytes=kr["root_v1"], host_id=_U.HOST_ID, host_key=HOST_KEY, max_schema_version=11,
                expected_supervisor="launchd", bootstrap_owner_keys=(_U.OWNER_KEY,), rollback_anchor_path=anchor_dir / "a.json",
                now=NOW, require_complete_display=True,
            )
            dev = cls.__new__(cls)  # reuse only the goal/release builders, not the committed-device constructor
            dev.root, dev.kr, dev.state, dev.home = root, kr, state, home
            dev.pol = _H._build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")
            rel1 = dev._release(root / "rel1", 1, b"v1\n")
            anchor = anchor_dir / "a.json"
            before = _core_snapshot(state, anchor)
            self.assertFalse((state / "approval").exists())
            for call in (
                lambda: _DV.propose_release(
                    state, release_source=rel1, confirmed_domains=_U.DOMAINS, allow_same_fs_anchor=True, now=NOW
                ),
                lambda: _DV.preview_release(state, release_source=rel1, allow_same_fs_anchor=True, now=NOW),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    call()
                self.assertEqual(cm.exception.code, "display_incomplete")
                self.assertIn("initial:entry_cap_exceeded", str(cm.exception))
            # Zero-write refusal: the approval store was NOT provisioned, no enrollment marker, no external rollback-anchor
            # witness, no quarantine copy and no rejects entry exist.
            self.assertFalse((state / "approval").exists())
            self.assertFalse((state / "consent-enrolled.json").exists())
            for sub in ("quarantine", "rejects"):  # may pre-exist as empty directories; must hold nothing
                self.assertEqual(list((state / sub).rglob("*")) if (state / sub).exists() else [], [], sub)
            self.assertFalse(anchor.exists())
            self.assertEqual(_core_snapshot(state, anchor), before)


class TestPilotAcceptBoundary(_E2EBase):
    """Device-side acceptance recomputes the verdict itself; a matching signed `briefing_sha256` is not enough."""

    def _obtain_incomplete_proposal(self, n_files: int, flags: dict[str, bool] | None) -> tuple[_MultiFileDevice, Path, dict[str, Any]]:
        dev = self._device(n_files, flags)
        rel2 = dev.release2(b"v2\n")
        prop = self.propose(dev, rel2)
        return dev, rel2, prop

    def test_adversarial_signed_matching_briefing_over_33_hunks_is_refused_on_a_pinned_device(self) -> None:
        with _env():
            # The proposal (nonce + briefing digest) came from a path that did not apply the pin (e.g. an older or
            # unpinned renderer); the owner then signed it. The device is pinned (N6/E10) when it is asked to accept.
            dev, rel2, prop = self._obtain_incomplete_proposal(33, None)
            dc = _DC.from_doc(prop["briefing"]["v11_briefing"]["display_completeness"])
            self.assertFalse(dc.complete)
            record = _per_change_record(prop, seq=2, briefing=True)
            dev.rewrite_config(require_complete_display=True)
            before = _core_snapshot(dev.state, dev.anchor)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.accept_release(dev.state, release_source=rel2, record_bytes=record, **self.kw)
            self.assertEqual(cm.exception.code, "display_incomplete")  # NOT briefing_sha256_mismatch: the digest matches
            self.assertIn("hunks:entry_cap_exceeded", str(cm.exception))
            self.assertEqual(_core_snapshot(dev.state, dev.anchor), before)  # nonce unconsumed, nothing activated

    def test_control_same_signed_proposal_applies_on_an_unpinned_device(self) -> None:
        with _env():
            dev, rel2, prop = self._obtain_incomplete_proposal(33, None)
            res = _DV.accept_release(dev.state, release_source=rel2, record_bytes=_per_change_record(prop, seq=2, briefing=True), **self.kw)
            self.assertEqual(res["decision"], "applied", res)

    def test_adversarial_truncated_file_diff_is_refused_on_accept(self) -> None:
        with _env():
            dev = self._device(1, None)
            rel2 = dev.release2(_lines(300))
            prop = self.propose(dev, rel2)
            self.assertFalse(_DC.from_doc(prop["briefing"]["v11_briefing"]["display_completeness"]).complete)
            record = _per_change_record(prop, seq=2, briefing=True)
            dev.rewrite_config(require_complete_display=True)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.accept_release(dev.state, release_source=rel2, record_bytes=record, **self.kw)
            self.assertEqual(cm.exception.code, "display_incomplete")
            self.assertIn("file:diff_lines_cap", str(cm.exception))

    def test_complete_32_hunk_release_applies_on_a_pinned_device(self) -> None:
        with _env():
            dev = self._device(32, {"require_complete_display": True})
            rel2 = dev.release2(b"v2\n")
            prop = self.propose(dev, rel2)
            res = _DV.accept_release(dev.state, release_source=rel2, record_bytes=_per_change_record(prop, seq=2, briefing=True), **self.kw)
            self.assertEqual(res["decision"], "applied", res)

    def test_rejecting_an_incomplete_briefing_is_still_allowed(self) -> None:
        with _env():
            dev, rel2, prop = self._obtain_incomplete_proposal(33, None)
            dev.rewrite_config(require_complete_display=True)
            res = _DV.accept_release(
                dev.state,
                release_source=rel2,
                record_bytes=_per_change_record(prop, seq=2, briefing=True, verdict="reject", refused=["dotfiles"]),
                **self.kw,
            )
            self.assertEqual(res["decision"], "rejected", res)


# ---------------------------------------------------------------------------
# 8. Standing applications, the three hold gates, push-only apply, apply-user (round-2 review)
# ---------------------------------------------------------------------------


def _enroll_grant(dev: Any, mode: str, *, grant_id: str = "g-204", hold_seconds: int = 30) -> str:
    extra: dict[str, Any] = {"hold_seconds": hold_seconds} if mode == "hold-window" else {}
    kw = {"allow_same_fs_anchor": True, "now": NOW}
    nonce = _DV.issue_enrollment_nonce_for_device(
        dev.state, grant_id=grant_id, mode=mode, covered_signers=[_U.ADVISOR_KEY], grant_class="ordinary",
        developer_mode=False, ceremony_level="ordinary", not_after="2027-06-01T00:00:00Z", **extra, **kw,
    )["nonce"]
    rec: dict[str, Any] = {
        "schema_version": 11, "record_kind": "standing-enrollment", "host": HOST_KEY, "signer": _U.OWNER_KEY,
        "sig_alg": "ed25519", "grant_id": grant_id, "generation": 1, "grant_state": "active", "nonce": nonce,
        "mode": mode, "covered_signers": [_U.ADVISOR_KEY], "class": "ordinary", "developer_mode": False,
        "not_after": "2027-06-01T00:00:00Z", **extra,
    }
    _DV.enroll_standing_grant(dev.state, record_bytes=_H._sign_approval_record(rec, _U.SEED_OWNER), **kw)
    # 2026-12-18 Design A F3: unpinned v11 devices allowing standing grants enforce the default 10-entry
    # mass_blast_radius safeguard automatically at runtime. These display-completeness tests build 32/33-file
    # diffs specifically to exercise the 32-hunk display cap, so pin a 64-entry limit (with all 4 safeguards
    # still enforced and zero opt-outs) when no custom safeguard_policy is already pinned.
    cfg_cur = _DV._load_device_config_if_present(dev.state)
    if cfg_cur is not None and cfg_cur.safeguard_policy is None:
        dev.rewrite_config(
            safeguard_policy={
                "disabled_categories": [],
                "max_changed_domains": 2,
                "max_changed_entries": 64,
                "r9_disclosure_acknowledged": False,
            }
        )
    return nonce


def _standing_application(dev: Any, nonce: str, content: bytes, *, grant_id: str = "g-204", seq: int = 1) -> bytes:
    return _H._sign_approval_record(
        {
            "schema_version": 11, "record_kind": "standing-application", "host": HOST_KEY, "signer": _U.ADVISOR_KEY,
            "sig_alg": "ed25519", "grant_id": grant_id, "generation": 1, "application_seq": seq,
            "enrollment_nonce": nonce, "baseline_sha256": _AE.canonical_sha256(dev.goal(dev.content_v1)),
            "proposed_sha256": _AE.canonical_sha256(dev.goal(content)), "ceremony_class": "ordinary",
        },
        _U.SEED_ADVISOR,
    )


@contextlib.contextmanager
def _no_carve_out() -> Any:
    """The fixture's home is outside a resolvable `/home/<user>`, so every file hunk is `privileged` and R1-carved out
    of standing grants. That classification is orthogonal to the display gate under test: neutralise it so the
    ordinary standing/hold paths actually run (on every loaded copy of the contract module)."""
    mods = {id(m): m for m in (_DV._get_v11_contract(), _DV._AE._get_v11_contract())}.values()
    with contextlib.ExitStack() as stack:
        for m in mods:
            stack.enter_context(mock.patch.object(m, "is_privileged_path", return_value=False))
            stack.enter_context(mock.patch.object(m, "is_v11_r1_carved_out", return_value=False))
        yield


class TestStandingAndHoldGates(_E2EBase):
    """`require_complete_display` is pinned INDEPENDENTLY of E4 (standing grants stay allowed on these devices)."""

    PIN = {"require_complete_display": True}

    def _setup(self, n_files: int, mode: str, flags: dict[str, bool] | None) -> tuple[Any, Path, str]:
        dev = self._device(n_files, flags)
        nonce = _enroll_grant(dev, mode)
        return dev, dev.release2(b"v2\n"), nonce

    def _accept(self, dev: Any, rel: Path, nonce: str) -> dict[str, Any]:
        return _DV.accept_release(
            dev.state, release_source=rel, record_bytes=_standing_application(dev, nonce, b"v2\n"), **self.kw
        )

    def test_immediate_standing_approval_is_refused_before_anything_advances(self) -> None:
        with _env(), _no_carve_out():
            dev, rel2, nonce = self._setup(33, "standing-approval", self.PIN)
            self.assertFalse(_DV._load_device_config_if_present(dev.state).disallow_standing_grants)  # not E4
            before = _core_snapshot(dev.state, dev.anchor)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                self._accept(dev, rel2, nonce)
            self.assertEqual(cm.exception.code, "display_incomplete")
            self.assertIn("hunks:entry_cap_exceeded", str(cm.exception))
            # application mark, pending holds, external witness, HWM and active generation are byte-identical
            self.assertEqual(_core_snapshot(dev.state, dev.anchor), before)

    def test_unconfirmed_hold_window_creation_is_refused_before_a_hold_exists(self) -> None:
        with _env(), _no_carve_out():
            dev, rel2, nonce = self._setup(33, "hold-window", self.PIN)
            before = _core_snapshot(dev.state, dev.anchor)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                self._accept(dev, rel2, nonce)
            self.assertEqual(cm.exception.code, "display_incomplete")
            self.assertEqual(_core_snapshot(dev.state, dev.anchor), before)

    def test_unpinned_controls_take_both_standing_paths_with_the_same_incomplete_release(self) -> None:
        with _env(), _no_carve_out():
            dev, rel2, nonce = self._setup(33, "hold-window", None)
            before = _core_snapshot(dev.state, dev.anchor)
            res = self._accept(dev, rel2, nonce)
            self.assertIn("hold_id", res, res)
            self.assertNotEqual(_core_snapshot(dev.state, dev.anchor), before)  # a pending hold really was created
        with _env(), _no_carve_out():
            dev2, rel2b, nonce2 = self._setup(33, "standing-approval", None)
            res2 = self._accept(dev2, rel2b, nonce2)
            self.assertEqual(res2.get("decision"), "applied", res2)

    def test_complete_release_still_takes_both_standing_paths_on_a_pinned_device(self) -> None:
        with _env(), _no_carve_out():
            dev, rel2, nonce = self._setup(32, "standing-approval", self.PIN)
            res = self._accept(dev, rel2, nonce)
            self.assertEqual(res.get("decision"), "applied", res)
            ev = _active_meta(dev).display_complete_briefing_sha256
            self.assertIsNotNone(ev, "a standing approval under the pin must record display evidence")
            self.assertEqual(dev.apply()["status"], "applied")
        with _env(), _no_carve_out():
            dev2, rel2b, nonce2 = self._setup(32, "hold-window", self.PIN)
            res2 = self._accept(dev2, rel2b, nonce2)
            self.assertIn("hold_id", res2, res2)

    def test_completed_hold_on_a_pinned_device_records_display_evidence(self) -> None:
        with _env(), _no_carve_out():
            dev, rel2, nonce = self._setup(32, "hold-window", self.PIN)
            hold_id = self._accept(dev, rel2, nonce)["hold_id"]
            shown = _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **self.kw)
            self.assertEqual(shown["briefing"]["v11_briefing"]["display_completeness"], {"complete": True, "reasons": []})
            _DV.confirm_hold_display_for_device(
                dev.state, release_source=rel2, briefing_sha256=shown["briefing_sha256"], hold_id=hold_id,
                now_mono=100.0, boot_epoch="boot-1", **self.kw,
            )
            done = _DV.complete_hold_for_device(
                dev.state, release_source=rel2, hold_id=hold_id, projection_out=dev.root / "proj.json",
                now_mono=135.0, boot_epoch="boot-1", **self.kw,
            )
            self.assertEqual(done["status"], "applied", done)
            self.assertIsNotNone(_active_meta(dev).display_complete_briefing_sha256)
            self.assertEqual(dev.apply()["status"], "applied")

    def test_hold_show_confirm_and_complete_each_refuse_an_incomplete_display(self) -> None:
        # The hold was created while the device was unpinned; the owner then pins `require_complete_display`.
        with _env(), _no_carve_out():
            dev, rel2, nonce = self._setup(33, "hold-window", None)
            res = self._accept(dev, rel2, nonce)
            hold_id = res["hold_id"]
            shown = _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **self.kw)
            briefing_sha = shown["briefing_sha256"]
            dev.rewrite_config(require_complete_display=True)
            before = _core_snapshot(dev.state, dev.anchor)
            calls = {
                "hold-show": lambda: _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **self.kw),
                "hold-confirm": lambda: _DV.confirm_hold_display_for_device(
                    dev.state, release_source=rel2, briefing_sha256=briefing_sha, hold_id=hold_id, **self.kw
                ),
                "hold-complete": lambda: _DV.complete_hold_for_device(dev.state, release_source=rel2, hold_id=hold_id, **self.kw),
            }
            for label, call in calls.items():
                with self.assertRaises(_DV.DeviceValidateError, msg=label) as cm:
                    call()
                self.assertEqual(cm.exception.code, "display_incomplete", label)
                self.assertIn("hunks:entry_cap_exceeded", str(cm.exception), label)
            self.assertEqual(_core_snapshot(dev.state, dev.anchor), before)


class TestZeroWriteRefusalsRound3(_E2EBase):
    """Round 3: a display-incomplete refusal on a pinned device writes NOTHING: no lock file, staging, store, quarantine or output.

    Every case is run twice, `warm` (an ordinary initialised device) and `cold` (the lock file is absent, an abandoned
    staging directory is waiting to be reclaimed and `quarantine/` does not exist), with an identity-exact snapshot
    (`st_dev`, `st_ino`, size, sha256) of the whole device directory, anchor directory and output parents.
    """

    PIN = {"require_complete_display": True}

    def _cold(self, dev: Any) -> None:
        staging = dev.state / "staging"
        staging.mkdir(mode=0o700, exist_ok=True)
        os.chmod(staging, 0o700)  # a non-private `staging/` is never cleaned, which would make the assertions below vacuous
        stale = staging / "tendcf-apply-abandoned"
        stale.mkdir(mode=0o700)
        (stale / ".active.lock").write_bytes(b"")
        (stale / "payload").write_bytes(b"stale\n")
        os.unlink(dev.state / "lock")
        shutil.rmtree(dev.state / "quarantine", ignore_errors=True)

    def _refused(self, dev: Any, call: Any, *, cold: bool, label: str) -> None:
        if cold:
            self._cold(dev)
        else:
            shutil.rmtree(dev.state / "quarantine", ignore_errors=True)
        before = _core_snapshot(dev.state, dev.anchor)
        with self.assertRaises(_DV.DeviceValidateError, msg=label) as cm:
            call()
        self.assertEqual(cm.exception.code, "display_incomplete", f"{label}: {cm.exception}")
        self.assertIn("hunks:entry_cap_exceeded", str(cm.exception), label)
        after = _core_snapshot(dev.state, dev.anchor)
        self.assertEqual(after, before, f"{label}: refusal wrote {sorted(set(after) ^ set(before))}")
        if cold:
            self.assertFalse(os.path.lexists(dev.state / "lock"), f"{label}: the lock file was re-created")
            self.assertTrue((dev.state / "staging" / "tendcf-apply-abandoned" / "payload").exists(), label)
        self.assertFalse(os.path.lexists(dev.state / "quarantine"), f"{label}: quarantine was written")

    def test_propose_refusal_writes_nothing(self) -> None:
        for cold in (False, True):
            with _env():
                dev = self._device(33, self.PIN)
                rel2 = dev.release2(b"v2\n")
                self._refused(dev, functools.partial(self.propose, dev, rel2), cold=cold, label=f"propose cold={cold}")

    def test_per_change_accept_refusal_writes_nothing(self) -> None:
        for cold in (False, True):
            with _env():
                dev = self._device(33, None)
                rel2 = dev.release2(b"v2\n")
                prop = self.propose(dev, rel2)
                record = _per_change_record(prop, seq=2, briefing=True)
                dev.rewrite_config(require_complete_display=True)
                (dev.root / "out").mkdir(mode=0o700)
                proj, pol = dev.root / "out" / "proj.json", dev.root / "out" / "policy-link"
                self._refused(
                    dev,
                    functools.partial(
                        _DV.accept_release,
                        dev.state,
                        release_source=rel2,
                        record_bytes=record,
                        projection_out=proj,
                        policy_symlink=pol,
                        **self.kw,
                    ),
                    cold=cold,
                    label=f"accept cold={cold}",
                )
                self.assertEqual(os.listdir(dev.root / "out"), [], "an external output parent lock/file was created")

    def test_standing_accept_refusal_writes_nothing(self) -> None:
        for mode in ("standing-approval", "hold-window"):
            for cold in (False, True):
                with _env(), _no_carve_out():
                    dev = self._device(33, self.PIN)
                    nonce = _enroll_grant(dev, mode)
                    rel2 = dev.release2(b"v2\n")
                    rec = _standing_application(dev, nonce, b"v2\n")
                    (dev.root / "out").mkdir(mode=0o700)
                    proj = dev.root / "out" / "proj.json"
                    self._refused(
                        dev,
                        functools.partial(
                            _DV.accept_release, dev.state, release_source=rel2, record_bytes=rec, projection_out=proj, **self.kw
                        ),
                        cold=cold,
                        label=f"standing {mode} cold={cold}",
                    )
                    self.assertEqual(os.listdir(dev.root / "out"), [])

    def test_hold_confirm_and_complete_refusals_write_nothing(self) -> None:
        for cold in (False, True):
            with _env(), _no_carve_out():
                dev = self._device(33, None)
                nonce = _enroll_grant(dev, "hold-window")
                rel2 = dev.release2(b"v2\n")
                hold_id = _DV.accept_release(
                    dev.state, release_source=rel2, record_bytes=_standing_application(dev, nonce, b"v2\n"), **self.kw
                )["hold_id"]
                briefing_sha = _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **self.kw)["briefing_sha256"]
                dev.rewrite_config(require_complete_display=True)
                (dev.root / "out").mkdir(mode=0o700)
                proj = dev.root / "out" / "proj.json"
                self._refused(
                    dev,
                    functools.partial(
                        _DV.confirm_hold_display_for_device,
                        dev.state,
                        release_source=rel2,
                        briefing_sha256=briefing_sha,
                        hold_id=hold_id,
                        **self.kw,
                    ),
                    cold=cold,
                    label=f"hold-confirm cold={cold}",
                )
                self._refused(
                    dev,
                    functools.partial(
                        _DV.complete_hold_for_device,
                        dev.state,
                        release_source=rel2,
                        hold_id=hold_id,
                        projection_out=proj,
                        **self.kw,
                    ),
                    cold=False,
                    label=f"hold-complete cold={cold}",
                )
                self.assertEqual(os.listdir(dev.root / "out"), [])

    def test_per_change_reject_on_a_pinned_device_writes_no_quarantine(self) -> None:
        with _env():
            dev = self._device(33, None)
            rel2 = dev.release2(b"v2\n")
            prop = self.propose(dev, rel2)
            dev.rewrite_config(require_complete_display=True)
            shutil.rmtree(dev.state / "quarantine", ignore_errors=True)
            res = _DV.accept_release(
                dev.state,
                release_source=rel2,
                record_bytes=_per_change_record(prop, seq=2, briefing=True, verdict="reject", refused=["dotfiles"]),
                **self.kw,
            )
            self.assertEqual(res["decision"], "rejected", res)
            self.assertFalse(os.path.lexists(dev.state / "quarantine"), "a rejected release was quarantined")

    def test_a_config_that_becomes_pinned_after_the_pre_lock_read_suppresses_quarantine_writes(self) -> None:
        # TOCTOU: `cfg_pre` (read before the lock) says unpinned, the LOCKED config says pinned.
        with _env():
            dev = self._device(2, None)
            rel2 = dev.release2(b"v2\n")
            cfg_pre = _DV._load_device_config_if_present(dev.state)
            self.assertFalse(cfg_pre.require_complete_display)
            dev.rewrite_config(require_complete_display=True)
            shutil.rmtree(dev.state / "quarantine", ignore_errors=True)
            vc = _DV._verify_release_under_lock(
                dev.state, cfg_pre=cfg_pre, release_dir=rel2, revoked_versions=(), current_time=NOW,
                enforce_push_only_consent=False, write_quarantine=True,
            )
            self.assertTrue(vc.cfg.require_complete_display)
            self.assertFalse(os.path.lexists(dev.state / "quarantine"), "verification quarantined under a pinned locked config")
            # ... and the unpinned control still quarantines
            dev.rewrite_config(require_complete_display=False)
            _DV._verify_release_under_lock(
                dev.state, cfg_pre=cfg_pre, release_dir=rel2, revoked_versions=(), current_time=NOW,
                enforce_push_only_consent=False, write_quarantine=True,
            )
            self.assertTrue(os.path.lexists(dev.state / "quarantine"))

    # -- Round 4: contended / invalid lock files, clock_fn, TOCTOU ------------------------------------------------------
    def _plant_stale_staging(self, dev: Any) -> Path:
        # `staging/` itself must be private (`0o700`) or the cleanup refuses to touch it: `mkdir(parents=True, mode=...)` would
        # create the PARENT with the default mode and make every "the stale dir survived" assertion vacuous.
        staging = dev.state / "staging"
        staging.mkdir(mode=0o700, exist_ok=True)
        os.chmod(staging, 0o700)
        stale = staging / "tendcf-apply-abandoned"
        stale.mkdir(mode=0o700)
        (stale / ".active.lock").write_bytes(b"")
        (stale / "payload").write_bytes(b"stale\n")
        return stale

    def test_the_planted_stale_staging_is_reclaimable_so_survival_assertions_are_not_vacuous(self) -> None:
        with _env(), _no_carve_out():
            dev, _calls, _out = self._round4_fixture()
            stale = self._plant_stale_staging(dev)
            self.assertTrue(_DV._cleanup_abandoned_staging(dev.state / "staging", nonblocking=True))
            self.assertFalse(os.path.lexists(stale), "the cleanup did not reclaim the planted dir: the fixture proves nothing")

    @contextlib.contextmanager
    def _hold_exclusive_state_lock(self, dev: Any) -> Any:
        fd = os.open(dev.state / "lock", os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _calls(
        self, dev: Any, rel2: Path, record: bytes, hold_id: str, briefing_sha: str, out: Path, *, is_bundle: bool = False
    ) -> dict[str, Any]:
        proj, pol = out / "proj.json", out / "policy-link"
        b = {"is_bundle": True} if is_bundle else {}
        return {
            "propose": functools.partial(self.propose, dev, rel2, lock_timeout=0.3, **b),
            "accept": functools.partial(
                _DV.accept_release, dev.state, release_source=rel2, record_bytes=record, projection_out=proj,
                policy_symlink=pol, lock_timeout=0.3, **b, **self.kw,
            ),
            "hold-confirm": functools.partial(
                _DV.confirm_hold_display_for_device, dev.state, release_source=rel2, briefing_sha256=briefing_sha,
                hold_id=hold_id, lock_timeout=0.3, **b, **self.kw,
            ),
            "hold-complete": functools.partial(
                _DV.complete_hold_for_device, dev.state, release_source=rel2, hold_id=hold_id, projection_out=proj,
                lock_timeout=0.3, **b, **self.kw,
            ),
        }

    def _round4_fixture(self, *, pin: bool = True, bundle: bool = False) -> tuple[Any, dict[str, Any], Path]:
        """A pinned 33-hunk device plus a per-change record and a pending hold, each call bounded to 0.3 s of lock wait."""
        dev = self._device(33, None)
        nonce = _enroll_grant(dev, "hold-window")
        rel2 = dev.release2(b"v2\n")
        prop = self.propose(dev, rel2)
        record = _per_change_record(prop, seq=2, briefing=True)
        hold_id = _DV.accept_release(
            dev.state, release_source=rel2, record_bytes=_standing_application(dev, nonce, b"v2\n"), **self.kw
        )["hold_id"]
        briefing_sha = _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **self.kw)["briefing_sha256"]
        if pin:
            dev.rewrite_config(require_complete_display=True)
        out = dev.root / "out"
        out.mkdir(mode=0o700)
        shutil.rmtree(dev.state / "quarantine", ignore_errors=True)
        shutil.rmtree(dev.state / "staging", ignore_errors=True)  # Round 5: the fixture starts with NO staging dir / .coord.lock
        source = rel2
        if bundle:
            source = dev.root / "release.bundle"
            source.write_bytes(_DV.bundle_host_release(rel2, host_id=_U.HOST_ID))
        self.round5_release = rel2
        return dev, self._calls(dev, source, record, hold_id, briefing_sha, out, is_bundle=bundle), out

    def test_malformed_approval_record_on_a_pinned_device_keeps_its_structured_error(self) -> None:
        """Round 4: the preflight parses the record outside the locked path's `_map_enforcement_error`; it must not leak the
        raw `EnforcementError` (API) or turn into `internal_error` (CLI)."""
        with _env(), _no_carve_out():
            dev = self._device(1, self.PIN)
            rel2 = dev.release2(b"v2\n")
            cfg = _DV._load_device_config_if_present(dev.state)
            self.assertTrue(cfg.require_complete_display and not cfg.disallow_standing_grants)
            for label, record in (("not json", b"{not json"), ("wrong shape", b'{"record_kind": 7}'), ("empty", b"")):
                with self.subTest(label):
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        _DV.accept_release(dev.state, release_source=rel2, record_bytes=record, **self.kw)
                    self.assertNotIn(cm.exception.code, ("display_incomplete", "internal_error"), cm.exception)
            # the CLI boundary reports the same structured code, never `internal_error`
            bad = dev.root / "bad-record.json"
            bad.write_bytes(b"{not json")
            api_code = None
            with self.assertRaises(_DV.DeviceValidateError) as cm2:
                _DV.accept_release(dev.state, release_source=rel2, record_bytes=b"{not json", **self.kw)
            api_code = cm2.exception.code
            cli_env = {k: v for k, v in os.environ.items() if not k.startswith("TENDCF_") or k == "TENDCF_OPENSSL_BIN"}
            cli_env.update({"TENDCF_ALLOW_TEST_CLOCK": "1", "TENDCF_ALLOW_SIMULATED_ANCHOR": "1", "PYTHONDONTWRITEBYTECODE": "1"})
            proc = subprocess.run(
                [sys.executable, "-I", "-S", os.fspath(REPO / "tools" / "tendcf_validate.py"), "accept",
                 "--state-dir", os.fspath(dev.state), "--release-dir", os.fspath(rel2), "--record", os.fspath(bad),
                 "--rollback-anchor", os.fspath(dev.anchor), "--now", NOW.strftime("%Y-%m-%dT%H:%M:%SZ")],
                capture_output=True, text=True, env=cli_env, check=False, timeout=180,
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            doc = json.loads(proc.stderr.strip().splitlines()[-1])
            self.assertEqual(doc["code"], api_code, proc.stderr)
            self.assertNotEqual(doc["code"], "internal_error", proc.stderr)

    @staticmethod
    def _recording_stage(real: Any, modes: list[bool], *a: Any, **k: Any) -> Any:
        modes.append(bool(k.get("read_only")))
        return real(*a, **k)

    def test_a_contended_state_lock_refuses_read_only_and_never_falls_through_to_cleanup(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, out = self._round4_fixture()
            stale = self._plant_stale_staging(dev)
            for name, call in calls.items():
                with self.subTest(call=name), self._hold_exclusive_state_lock(dev):
                    before = _core_snapshot(dev.state, dev.anchor)
                    real_stage = _DV._staged_release_dir
                    staged_modes: list[bool] = []
                    spy_stage = functools.partial(self._recording_stage, real_stage, staged_modes)

                    with mock.patch.object(_DV, "_staged_release_dir", spy_stage):
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            call()
                    # the refusal came from the read-only preflight: no mutating staging directory was ever created
                    self.assertNotIn(False, staged_modes, f"{name} created durable staging while the lock was busy")
                    self.assertEqual(cm.exception.code, "lock_timeout", f"{name}: {cm.exception}")
                    self.assertEqual(cm.exception.exit_code, _DV.EXIT_LOCK_TIMEOUT, f"{name}: lock refusals exit with 4")
                    self.assertEqual(_core_snapshot(dev.state, dev.anchor), before, f"{name} wrote while the lock was busy")
                    self.assertTrue((stale / "payload").exists(), f"{name} deleted the stale staging")
                    self.assertEqual(os.listdir(out), [], f"{name} created output locks")
                    self.assertFalse(os.path.lexists(dev.state / "quarantine"), name)

    def test_an_invalid_lock_file_is_an_integrity_error_never_an_unlocked_decision(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, out = self._round4_fixture()
            decoy = dev.state / "lock-decoy"
            decoy.write_bytes(b"")
            os.unlink(dev.state / "lock")
            os.symlink(decoy, dev.state / "lock")  # `O_NOFOLLOW` refuses it
            for name, call in calls.items():
                with self.subTest(call=name):
                    before = _core_snapshot(dev.state, dev.anchor)
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        call()
                    self.assertEqual(cm.exception.code, "integrity_error", f"{name}: {cm.exception}")
                    self.assertNotEqual(cm.exception.code, "display_incomplete", name)
                    self.assertEqual(_core_snapshot(dev.state, dev.anchor), before, f"{name} wrote around an invalid lock")
                    self.assertEqual(os.listdir(out), [], name)
            os.unlink(dev.state / "lock")
            os.mkdir(dev.state / "lock", 0o700)  # a directory is not a regular file either
            with self.assertRaises(_DV.DeviceValidateError) as cm2:
                calls["propose"]()
            self.assertEqual(cm2.exception.code, "integrity_error", cm2.exception)

    def test_clock_fn_reaches_the_preflight_on_accept_hold_confirm_and_hold_complete(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, _out = self._round4_fixture()
            clock = lambda: NOW  # noqa: E731
            for name, kind in (("accept", "accept"), ("hold-confirm", "hold-confirm"), ("hold-complete", "hold-complete")):
                with self.subTest(call=name):
                    kw = {k: v for k, v in calls[name].keywords.items() if k != "now"}
                    call = functools.partial(calls[name].func, *calls[name].args, **kw, clock_fn=clock)
                    with mock.patch.object(
                        _DV, "_pinned_display_preflight_readonly", wraps=_DV._pinned_display_preflight_readonly
                    ) as spy:
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            call()
                    self.assertEqual(cm.exception.code, "display_incomplete", f"{name}: {cm.exception}")
                    spy.assert_called_once()
                    self.assertEqual(spy.call_args.kwargs["kind"], kind)
                    self.assertIs(spy.call_args.kwargs["clock_fn"], clock, f"{name} dropped clock_fn")

    def test_the_locked_gate_decides_before_cleanup_and_output_locks(self) -> None:
        """TOCTOU: even if the read-only preflight were bypassed (the device became pinned or the release changed after it),
        the decision under the exclusive lock still precedes abandoned-staging cleanup and the output locks."""
        with _env(), _no_carve_out():
            dev, calls, out = self._round4_fixture()
            stale = self._plant_stale_staging(dev)
            with mock.patch.object(_DV, "_pinned_display_preflight_readonly", lambda *a, **k: None):
                for name, call in calls.items():
                    with self.subTest(call=name):
                        before = _strict_snapshot(dev.state / "staging")
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            call()
                        self.assertEqual(cm.exception.code, "display_incomplete", f"{name}: {cm.exception}")
                        self.assertTrue((stale / "payload").exists(), f"{name}: cleanup ran before the locked gate")
                        self.assertEqual(os.listdir(out), [], f"{name}: output locks were taken before the locked gate")
                        self.assertFalse(os.path.lexists(dev.state / "quarantine"), name)
                        # the live staging copy of the refused call was removed again; nothing else changed
                        self.assertEqual(sorted(set(os.listdir(dev.state / "staging")) - {".coord.lock"}), ["tendcf-apply-abandoned"], name)
                        del before

    # -- Round 5: the pin is re-read under the exclusive lock; one off-state staged candidate; no durable staging artifact ----
    @contextlib.contextmanager
    def _flip_pin_after_preflight(self, dev: Any, *, mutate: Any | None = None) -> Any:
        """The device was UNPINNED when the shared preflight looked, and is pinned by the time the exclusive lock is taken."""
        real = _DV._pinned_display_preflight_readonly
        seen: list[Any] = []

        def preflight_then_flip(*a: Any, **k: Any) -> Any:
            seen.append((a, k))
            out = real(*a, **k)  # the device is unpinned here: no decision, no refusal
            dev.rewrite_config(require_complete_display=True)
            if mutate is not None:
                mutate()
            return out

        with mock.patch.object(_DV, "_pinned_display_preflight_readonly", preflight_then_flip):
            yield seen

    def test_a_pin_turned_on_between_staging_and_the_exclusive_lock_still_refuses_before_any_durable_write(self) -> None:
        for planted in (False, True):
            for bundle in (False, True):
                with _env(), _no_carve_out():
                    dev, calls, out = self._round4_fixture(pin=False, bundle=bundle)
                    stale = self._plant_stale_staging(dev) if planted else None
                    for name, call in calls.items():
                        label = f"{name} planted={planted} bundle={bundle}"
                        with self.subTest(label):
                            dev.rewrite_config(require_complete_display=False)
                            self.assertEqual(os.path.lexists(dev.state / "staging" / ".coord.lock"), False, label)
                            before = _core_snapshot(dev.state, dev.anchor)  # includes `.coord.lock` and `staging/` when present
                            with self._flip_pin_after_preflight(dev) as seen:
                                with self.assertRaises(_DV.DeviceValidateError) as cm:
                                    call()
                            self.assertEqual(len(seen), 1, f"{label}: the preflight did not run")
                            self.assertEqual(cm.exception.code, "display_incomplete", f"{label}: {cm.exception}")
                            dev.rewrite_config(require_complete_display=True)  # the flip itself is the only legitimate change
                            after = _core_snapshot(dev.state, dev.anchor)
                            changed = sorted(k for k in set(after) | set(before) if after.get(k) != before.get(k))
                            self.assertEqual([k for k in changed if "device-config" not in k], [], f"{label}: durable writes {changed}")
                            self.assertEqual(os.listdir(out), [], f"{label}: output locks were created")
                            self.assertFalse(os.path.lexists(dev.state / "quarantine"), label)
                            if planted:
                                self.assertTrue((stale / "payload").exists(), f"{label}: the stale staging was reclaimed")
                            else:
                                self.assertFalse(os.path.lexists(dev.state / "staging"), f"{label}: a staging dir appeared")

    def test_the_gate_decides_on_the_one_staged_candidate_not_on_a_second_read_of_the_bundle_path(self) -> None:
        """A bundle path whose content is swapped after the preflight cannot change what is decided or verified: the candidate
        is staged once (off-state), and preflight, locked gate and locked verification all use that same directory."""
        for name in ("propose", "accept", "hold-confirm", "hold-complete"):
            with self.subTest(call=name):
                self._check_one_staged_candidate(name)

    def _check_one_staged_candidate(self, name: str) -> None:
        with _env(), _no_carve_out():
            dev, calls, out = self._round4_fixture(pin=False, bundle=True)
            bundle_path = calls[name].keywords.get("release_source") or calls[name].args[1]
            real_stage = _DV._staged_release_dir
            stages: list[dict[str, Any]] = []
            dirs: dict[str, Path] = {}

            def spy_stage(*a: Any, **k: Any) -> Any:
                stages.append(dict(k))
                return real_stage(*a, **k)

            real_decide = _DV._pinned_display_decide

            def spy_decide(abs_state: Path, **k: Any) -> Any:
                dirs.setdefault("decide", k["release_dir"])
                return real_decide(abs_state, **k)

            def swap() -> None:
                Path(bundle_path).write_bytes(b"not a bundle any more")

            hostile_tmp = dev.state / "tmp-inside-state"
            hostile_tmp.mkdir(mode=0o700)
            with mock.patch.object(_DV, "_staged_release_dir", spy_stage), mock.patch.object(
                _DV, "_pinned_display_decide", spy_decide
            ), mock.patch.dict(os.environ, {"TMPDIR": os.fspath(hostile_tmp)}), mock.patch.object(
                tempfile, "tempdir", os.fspath(hostile_tmp)  # `tempfile` caches its default dir after the first use
            ), self._flip_pin_after_preflight(
                dev, mutate=swap
            ) as seen:
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    calls[name]()
            # even with `TMPDIR` pointing INSIDE the state dir the candidate is staged outside it
            self.assertFalse(Path(dirs["decide"]).resolve().is_relative_to(dev.state.resolve()), dirs["decide"])
            self.assertEqual(os.listdir(hostile_tmp), [], name)
            self.assertEqual(cm.exception.code, "display_incomplete", f"{name}: {cm.exception}")
            self.assertEqual(len(stages), 1, f"{name} staged the candidate more than once")
            self.assertTrue(stages[0].get("off_state") and stages[0].get("read_only"), stages)
            self.assertIs(seen[0][1]["release_dir"], dirs["decide"], f"{name}: preflight and locked gate saw different dirs")
            self.assertEqual(os.listdir(out), [], name)
            self.assertFalse(os.path.lexists(dev.state / "staging"), name)

    def test_a_refusal_under_the_exclusive_lock_on_a_cold_state_dir_creates_only_the_lock_file(self) -> None:
        """Documents the one durable effect that cannot be avoided: taking the EXCLUSIVE lock (the thing that serializes
        against a concurrent pin) creates and `fchmod`s an absent `<state_dir>/lock`. Nothing else is written."""
        with _env(), _no_carve_out():
            dev, calls, out = self._round4_fixture(pin=False)
            for name, call in calls.items():
                with self.subTest(call=name):
                    dev.rewrite_config(require_complete_display=False)
                    if os.path.lexists(dev.state / "lock"):
                        os.unlink(dev.state / "lock")
                    before = _core_snapshot(dev.state, dev.anchor)
                    with self._flip_pin_after_preflight(dev):
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            call()
                    self.assertEqual(cm.exception.code, "display_incomplete", f"{name}: {cm.exception}")
                    dev.rewrite_config(require_complete_display=True)
                    after = _core_snapshot(dev.state, dev.anchor)
                    changed = sorted(k for k in set(after) | set(before) if after.get(k) != before.get(k) and "device-config" not in k)
                    self.assertEqual(changed, ["device:state/lock"], f"{name}: {changed}")
                    self.assertEqual(stat.S_IMODE(os.stat(dev.state / "lock").st_mode), 0o600)
                    self.assertEqual(os.listdir(out), [], name)


class TestOffStateStagingRound6(_E2EBase):
    """Round 6 (#204): trusted off-state staging parent selection, fd-pinned chmod, and the off-state namespace lifecycle."""

    def _scratch(self) -> Path:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        return root

    def _state(self) -> Path:
        state = self._scratch() / "state"
        state.mkdir(mode=0o700)
        return state

    @contextlib.contextmanager
    def _temp_env(self, tmpdir: Path | None, fallbacks: tuple[str, ...] = ()) -> Any:
        env = {"TMPDIR": os.fspath(tmpdir)} if tmpdir is not None else {}
        with mock.patch.dict(os.environ, env), mock.patch.object(_DV, "_TEMP_PARENT_FALLBACKS", fallbacks):
            if tmpdir is None:
                os.environ.pop("TMPDIR", None)
            yield

    # -- (a) / (b) / (c) parent selection ---------------------------------------------------------------------------------
    def test_a_foreign_owned_tmpdir_is_skipped_for_the_trusted_fallback(self) -> None:
        if os.getuid() == 0:
            self.skipTest("the fixture directory must be owned by a non-root uid to be 'foreign'")
        root = self._scratch()
        mine = root / "tmp-a"
        mine.mkdir(mode=0o700)
        state = self._state()
        euid = os.geteuid()
        # `mine` is owned by the real euid; pretending to be another uid makes it foreign-owned (the fallback `trusted`
        # is foreign too, so give the fallback root's real /tmp instead when it is root-owned and sticky).
        st = os.stat("/tmp")
        if st.st_uid != 0 or not st.st_mode & stat.S_ISVTX:
            self.skipTest("/tmp is not a root-owned sticky directory on this host")
        with self._temp_env(mine, ("/tmp",)), mock.patch("os.geteuid", return_value=euid + 4242):
            self.assertEqual(_DV._preview_temp_parent(state), Path(os.path.realpath("/tmp")))

    def test_euid_zero_rejects_a_user_owned_tmpdir_kept_across_sudo(self) -> None:
        if os.getuid() == 0:
            self.skipTest("the fixture directory must be owned by a non-root uid to be untrusted under euid 0")
        root = self._scratch()
        user_tmp = root / "T"
        user_tmp.mkdir(mode=0o700)
        st = os.stat("/tmp")
        if st.st_uid != 0 or not st.st_mode & stat.S_ISVTX:
            self.skipTest("/tmp is not a root-owned sticky directory on this host")
        state = self._state()
        with self._temp_env(user_tmp, ("/tmp",)), mock.patch("os.geteuid", return_value=0):
            self.assertEqual(_DV._preview_temp_parent(state), Path(os.path.realpath("/tmp")))
        # a root caller with ONLY the user-owned directory available fails closed
        with self._temp_env(user_tmp, ()), mock.patch("os.geteuid", return_value=0):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV._preview_temp_parent(state)
            self.assertEqual(cm.exception.code, "io_error")

    def test_non_sticky_world_writable_and_replaceable_ancestors_are_skipped_and_all_untrusted_fails_closed(self) -> None:
        root = self._scratch()
        state = self._state()
        open_dir = root / "open"
        open_dir.mkdir()
        os.chmod(open_dir, 0o777)  # world-writable, NOT sticky: anyone could rename entries in it
        replaceable_parent = root / "replaceable"
        replaceable_parent.mkdir()
        leaf = replaceable_parent / "leaf"
        leaf.mkdir(mode=0o700)
        os.chmod(replaceable_parent, 0o777)  # the leaf is private but its parent can be renamed over by anyone
        for label, bad in (("0o777", open_dir), ("replaceable ancestor", leaf)):
            with self.subTest(label):
                with self._temp_env(bad, (os.fspath(open_dir), os.fspath(leaf))):
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        _DV._preview_temp_parent(state)
                    self.assertEqual(cm.exception.code, "io_error")
                    with self.assertRaises(_DV.DeviceValidateError) as cm2:
                        _DV._offstate_staging_root(state)
                    self.assertEqual(cm2.exception.code, "io_error")
        # the untrusted candidate is skipped (not fatal) when a trusted one follows it
        good = root / "good"
        good.mkdir(mode=0o700)
        with self._temp_env(open_dir, (os.fspath(good),)):
            self.assertEqual(_DV._preview_temp_parent(state), good.resolve())

    def test_a_read_only_tmpdir_is_skipped(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root bypasses mode bits")
        root = self._scratch()
        state = self._state()
        ro = root / "ro"
        ro.mkdir()
        os.chmod(ro, 0o500)
        self.addCleanup(os.chmod, ro, 0o700)
        with self._temp_env(ro, ()):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV._preview_temp_parent(state)
            self.assertEqual(cm.exception.code, "io_error")

    def test_a_symlinked_leaf_and_a_tmpdir_inside_state_are_refused(self) -> None:
        root = self._scratch()
        state = self._state()
        inside = state / "tmp"
        inside.mkdir(mode=0o700)
        real = root / "real"
        real.mkdir(mode=0o700)
        link = root / "link"
        link.symlink_to(inside)
        with self._temp_env(inside, ()):
            with self.assertRaises(_DV.DeviceValidateError):
                _DV._preview_temp_parent(state)
        with self._temp_env(link, ()):  # a symlink resolving INTO the state dir
            with self.assertRaises(_DV.DeviceValidateError):
                _DV._preview_temp_parent(state)
        link2 = root / "link2"
        link2.symlink_to(real)
        with self._temp_env(link2, ()):  # a symlink to a trusted private dir is followed once, deliberately
            self.assertEqual(_DV._preview_temp_parent(state), real.resolve())
        self.assertEqual(os.listdir(inside), [])

    def test_trusted_parents_are_accepted(self) -> None:
        root = self._scratch()
        state = self._state()
        own = root / "own"
        own.mkdir(mode=0o700)
        sticky = root / "sticky"
        sticky.mkdir()
        os.chmod(sticky, 0o1777)
        for label, parent in (("own 0o700 TMPDIR", own), ("own sticky 0o1777 dir", sticky)):
            with self.subTest(label), self._temp_env(parent, ()):
                self.assertEqual(_DV._preview_temp_parent(state), parent.resolve())
                ns = _DV._offstate_staging_root(state)
                self.assertEqual(ns.parent, parent.resolve())
                st = os.lstat(ns)
                self.assertTrue(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid())
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
        st = os.stat("/tmp")
        if st.st_uid == 0 and st.st_mode & stat.S_ISVTX:
            with self._temp_env(None, ("/tmp",)):
                self.assertEqual(_DV._preview_temp_parent(state), Path(os.path.realpath("/tmp")))

    def test_pinned_chmod_refuses_symlinks_and_foreign_owners_and_never_touches_the_target(self) -> None:
        root = self._scratch()
        target = root / "target"
        target.mkdir()
        os.chmod(target, 0o755)
        link = root / "link"
        link.symlink_to(target)
        with self.assertRaises(_DV.DeviceValidateError):
            _DV._pin_chmod_owned_dir_0700(link, label="t")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o755)
        with mock.patch("os.geteuid", return_value=os.geteuid() + 4242):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV._pin_chmod_owned_dir_0700(target, label="t")
            self.assertEqual(cm.exception.code, "integrity_error")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o755)
        _DV._pin_chmod_owned_dir_0700(target, label="t")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o700)
        plain = root / "file"
        plain.write_bytes(b"")
        with self.assertRaises(_DV.DeviceValidateError):
            _DV._pin_chmod_owned_dir_0700(plain, label="t")

    def test_an_intermediate_symlink_swapped_in_after_resolution_is_refused_not_followed(self) -> None:
        """Round 7: `realpath` said `<root>/race/tmp`; an attacker then makes `race` a symlink to a trusted directory. A single
        `open(path, O_NOFOLLOW)` follows it (only the LAST component is protected); the forward walk must refuse."""
        root = self._scratch()
        state = self._state()
        target = root / "target"
        (target / "tmp").mkdir(parents=True, mode=0o700)
        os.chmod(target, 0o700)
        fake_parent = root / "race" / "tmp"
        (root / "race").symlink_to(target)  # what the swap leaves behind
        real_realpath = os.path.realpath

        def fake_realpath(path: Any, *a: Any, **k: Any) -> str:
            if os.fspath(path) == os.fspath(fake_parent):
                return os.fspath(fake_parent)  # resolution happened BEFORE the swap
            return real_realpath(path, *a, **k)

        self.assertTrue(os.path.isdir(fake_parent), "fixture: the path resolves through the symlink")
        with self._temp_env(fake_parent, ()), mock.patch("os.path.realpath", fake_realpath):
            self.assertIsNone(_DV._open_verified_temp_parent(os.fspath(fake_parent), state))
            with self.assertRaises(_DV.DeviceValidateError):
                _DV._preview_temp_parent(state)
            with self.assertRaises(_DV.DeviceValidateError):
                _DV._offstate_staging_root(state)
        self.assertEqual(os.listdir(target / "tmp"), [], "something was created through the swapped symlink")
        # the same layout with a real intermediate directory is accepted (the walk, not the layout, decides)
        plain = root / "plain" / "tmp"
        plain.mkdir(parents=True, mode=0o700)
        os.chmod(plain.parent, 0o700)
        with self._temp_env(plain, ()):
            self.assertEqual(_DV._preview_temp_parent(state), plain.resolve())

    # -- disjointness from every protected directory ------------------------------------------------------------------------
    def test_a_state_dir_named_like_the_namespace_is_never_selected_or_touched(self) -> None:
        root = self._scratch()
        tmp = root / "T"
        tmp.mkdir(mode=0o700)
        state = tmp / self._ns_name(0)  # a valid private euid-owned dir whose name collides with the namespace
        state.mkdir(mode=0o700)
        (state / "sentinel").write_bytes(b"state\n")
        before = _strict_snapshot(state)
        with self._temp_env(tmp, ()):
            ns = _DV._offstate_staging_root(state)
        self.assertEqual(ns, tmp.resolve() / self._ns_name(1))
        self.assertEqual(_strict_snapshot(state), before)
        self.assertEqual(os.listdir(state), ["sentinel"])

    def test_namespace_candidates_equal_to_ancestor_of_or_inside_a_protected_dir_are_skipped(self) -> None:
        root = self._scratch()
        state = self._state()
        tmp = root / "T"
        tmp.mkdir(mode=0o700)
        out = tmp / self._ns_name(0)  # an (absent) output parent that IS the first candidate
        inner = tmp / self._ns_name(1) / "inner"  # a protected dir INSIDE the second candidate (so the candidate is its ancestor)
        inner.parent.mkdir(mode=0o700)
        inner.mkdir(mode=0o700)
        with self._temp_env(tmp, ()):
            ns = _DV._offstate_staging_root(state, [out, inner])
        self.assertEqual(ns, tmp.resolve() / self._ns_name(2))
        self.assertFalse(os.path.lexists(out), "an absent protected path was created as the namespace")
        self.assertEqual(os.listdir(inner.parent), ["inner"])
        self.assertEqual(os.listdir(inner), [])

    def test_a_temp_parent_whose_identity_matches_a_protected_dir_is_rejected_whatever_its_spelling(self) -> None:
        root = self._scratch()
        state = self._state()
        tmp = root / "T"
        sub = tmp / "sub"
        sub.mkdir(parents=True, mode=0o700)
        os.chmod(tmp, 0o700)
        for label, cand in (("equal", tmp), ("inside", sub)):
            with self.subTest(label):
                st = os.stat(tmp)
                self.assertIsNone(
                    _DV._open_verified_temp_parent(os.fspath(cand), state, _DV._ProtectedProfile([], {(st.st_dev, st.st_ino)}, set()))
                )
        pfd_ok = _DV._open_verified_temp_parent(os.fspath(sub), state, _DV._ProtectedProfile([], set(), set()))
        self.assertIsNotNone(pfd_ok)
        os.close(pfd_ok[0])

    def test_namespace_identity_match_skips_even_when_the_spelling_differs(self) -> None:
        root = self._scratch()
        tmp = root / "T"
        tmp.mkdir(mode=0o700)
        pre = tmp / self._ns_name(0)
        pre.mkdir(mode=0o700)
        st = os.stat(pre)
        pfd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, pfd)
        self.assertEqual(_DV._ensure_offstate_ns_in(pfd, tmp, _DV._ProtectedProfile([], {(st.st_dev, st.st_ino)}, set())), self._ns_name(1))
        self.assertEqual(_DV._ensure_offstate_ns_in(pfd, tmp, _DV._ProtectedProfile([], set(), {(st.st_dev, st.st_ino)})), self._ns_name(1))
        self.assertEqual(_DV._ensure_offstate_ns_in(pfd, tmp, _DV._ProtectedProfile([], set(), set())), self._ns_name(0))

    def test_a_tmpdir_equal_to_the_anchor_or_an_output_parent_is_never_written_on_a_refusal(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, out = self._round4_fixture_for_lifecycle(pin=True)
            anchor_dir = dev.anchor.parent
            for label, tmpdir in (("anchor parent", anchor_dir), ("output parent", out)):
                with self.subTest(label):
                    before = (_strict_snapshot(dev.state), _strict_snapshot(anchor_dir), _strict_snapshot(out))
                    with self._temp_env(tmpdir, ()), mock.patch.object(_DV, "_TEMP_PARENT_FALLBACKS", ("/tmp",)):
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            calls["accept"]()
                    self.assertEqual(cm.exception.code, "display_incomplete", str(cm.exception))
                    self.assertEqual((_strict_snapshot(dev.state), _strict_snapshot(anchor_dir), _strict_snapshot(out)), before)
            # TMPDIR that is an ANCESTOR of all of them is fine: a disjoint namespace is created beside them
            before = (_strict_snapshot(dev.state), _strict_snapshot(anchor_dir), _strict_snapshot(out))
            with self._temp_env(dev.root, ()):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    calls["accept"]()
            self.assertEqual(cm.exception.code, "display_incomplete", str(cm.exception))
            self.assertEqual((_strict_snapshot(dev.state), _strict_snapshot(anchor_dir), _strict_snapshot(out)), before)
            self.assertEqual(os.listdir(dev.root / self._ns_name(0)), [".coord.lock"])

    def test_a_failing_pinned_anchor_discovery_propagates_before_any_staging_location_is_chosen(self) -> None:
        """Round 8: a valid env anchor plus an invalid second locator must refuse BEFORE the valid anchor's parent can be
        selected as the temp parent (which would write the namespace and `.coord.lock` into it)."""
        with _env(), _no_carve_out():
            dev, calls, _out = self._round4_fixture_for_lifecycle(pin=False)
            valid_dir = dev.root / "valid-anchor"
            valid_dir.mkdir(mode=0o700)
            env = {
                "TENDCF_ROLLBACK_ANCHOR": os.fspath(valid_dir / "anchor.json"),
                "TENDCF_ANCHOR_LOCATOR_FILE": os.fspath(dev.root / "missing-locator"),
            }
            for name in ("propose", "accept"):
                with self.subTest(call=name):
                    before = _strict_snapshot(valid_dir)
                    with mock.patch.dict(os.environ, env), self._temp_env(valid_dir, ("/tmp",)):
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            calls[name]()
                    self.assertIn("locator", str(cm.exception).lower(), str(cm.exception))
                    self.assertEqual(os.listdir(valid_dir), [], f"{name}: the valid anchor's parent was written")
                    self.assertEqual(_strict_snapshot(valid_dir), before)

    def test_generations_root_is_a_protected_directory_for_off_state_staging(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, _out = self._round4_fixture_for_lifecycle(pin=False)
            gens = dev.root / "gens"
            gens.mkdir(mode=0o700)
            cfg = dataclasses.replace(_DV._load_device_config(dev.state), generations_root=gens)
            seen: list[Any] = []
            real = _DV._offstate_staging_root

            def spy(abs_state: Path, protected: Any = ()) -> Path:
                seen.extend(protected)
                return real(abs_state, protected)

            bundle = calls["propose"].keywords.get("release_source") or calls["propose"].args[1]
            with mock.patch.object(_DV, "_offstate_staging_root", spy):
                with _DV._staged_release_dir(
                    dev.state, release_source=Path(bundle), is_bundle=True, read_only=True, lock_timeout=5,
                    off_state=True, bootstrap_config=cfg,
                ):
                    pass
            self.assertIn(gens, [Path(p) for p in seen if p is not None])

    def test_absent_case_or_normalisation_aliases_of_protected_paths_are_skipped_before_mkdir(self) -> None:
        root = self._scratch()
        state = self._state()
        tmp = root / "T"
        tmp.mkdir(mode=0o700)
        euid = os.geteuid()
        alias0 = tmp / f"TENDCF-OFFSTATE-V1-UID{euid}"  # absent; equals candidate 0 on a case-insensitive volume
        alias1 = tmp / f"TendCF-Offstate-v1-uid{euid}-1" / "anchor"  # absent descendant: candidate 1 is its first missing ancestor
        with self._temp_env(tmp, ()):
            profile = _DV._protected_profile(state, [alias0, alias1])
            self.assertEqual(len(profile.absent), 2, profile.absent)
            ns = _DV._offstate_staging_root(state, [alias0, alias1])
        self.assertEqual(ns, tmp.resolve() / self._ns_name(2))
        self.assertEqual(sorted(os.listdir(tmp)), [self._ns_name(2)], "a skipped alias candidate was created")

    def test_a_temp_parent_aliasing_an_absent_protected_path_is_rejected(self) -> None:
        root = self._scratch()
        state = self._state()
        real = root / "T" / "sub"
        real.mkdir(parents=True, mode=0o700)
        os.chmod(root / "T", 0o700)
        absent = root / "t"  # differs only by case from the existing `T` (an alias on a case-insensitive volume)
        profile = _DV._protected_profile(state, [absent])
        for cand in (root / "T", real):
            with self.subTest(cand=cand):
                self.assertIsNone(_DV._open_verified_temp_parent(os.fspath(cand), state, profile))
        other = root / "U"
        other.mkdir(mode=0o700)
        ok = _DV._open_verified_temp_parent(os.fspath(other), state, profile)
        self.assertIsNotNone(ok)
        os.close(ok[0])

    def test_a_non_owned_leaf_is_not_writable_by_owner_bits_when_the_effective_access_probe_is_unavailable(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root passes the fallback")
        st = os.stat("/")
        if st.st_uid == os.geteuid() or stat.S_IMODE(st.st_mode) & 0o003 == 0o003:
            self.skipTest("needs a non-owned leaf without world write")
        state = self._state()
        self.assertIsNone(_DV._open_verified_temp_parent("/", state))  # real effective-id probe: not writable
        with mock.patch.object(os, "supports_effective_ids", set()):
            self.assertIsNone(_DV._open_verified_temp_parent("/", state), "owner bits of a root-owned 0o755 dir were trusted")
        sticky = self._scratch() / "w"
        sticky.mkdir()
        os.chmod(sticky, 0o1777)
        with mock.patch.object(os, "supports_effective_ids", set()):
            ok = _DV._open_verified_temp_parent(os.fspath(sticky), state)
        self.assertIsNotNone(ok)
        os.close(ok[0])

    @staticmethod
    def _fake_dir_stat(*, uid: int, gid: int, mode: int) -> os.stat_result:
        return os.stat_result((stat.S_IFDIR | mode, 1, 1, 2, uid, gid, 4096, 0, 0, 0))

    def test_leaf_writability_fallback_applies_exactly_one_posix_permission_class(self) -> None:
        """Round 9: with no effective-id probe a non-owner is judged by the GROUP bits when `st_gid` is its effective or a
        supplementary gid, by the OTHER bits otherwise; unreadable groups fail closed."""
        if os.geteuid() == 0:
            self.skipTest("root passes the fallback")
        euid = os.geteuid()
        foreign_uid = euid + 4242
        egid, supp, other_gid = 4101, 4102, 4103
        sticky_gr_rx = 0o1757  # group r-x, other rwx
        sticky_gr_rwx = 0o1775  # group rwx, other r-x

        def writable(gid: int, mode: int, *, groups: Any = (supp,)) -> bool:
            st = self._fake_dir_stat(uid=foreign_uid, gid=gid, mode=mode)
            with mock.patch.object(os, "supports_effective_ids", set()), mock.patch("os.getegid", return_value=egid), mock.patch(
                "os.getgroups", return_value=list(groups)
            ):
                return _DV._leaf_is_writable(-1, st)

        self.assertFalse(writable(egid, sticky_gr_rx), "effective-gid match: group r-x must win over other rwx")
        self.assertFalse(writable(supp, sticky_gr_rx), "supplementary-gid match: group r-x must win over other rwx")
        self.assertTrue(writable(egid, sticky_gr_rwx), "effective-gid match with group rwx")
        self.assertTrue(writable(supp, sticky_gr_rwx), "supplementary-gid match with group rwx")
        self.assertFalse(writable(other_gid, sticky_gr_rwx), "non-matching group: other r-x is not writable")
        self.assertTrue(writable(other_gid, sticky_gr_rx), "non-matching group: other rwx is writable")
        # the owner is judged by the owner bits, never by group/other
        own = self._fake_dir_stat(uid=euid, gid=egid, mode=0o700)
        with mock.patch.object(os, "supports_effective_ids", set()):
            self.assertTrue(_DV._leaf_is_writable(-1, own))
            self.assertFalse(_DV._leaf_is_writable(-1, self._fake_dir_stat(uid=euid, gid=egid, mode=0o577)))
        # unreadable groups fail closed for a non-owner, whatever the other bits say
        for exc in (OSError(1, "no"), AttributeError("no getgroups")):
            with self.subTest(exc=type(exc).__name__):
                st = self._fake_dir_stat(uid=foreign_uid, gid=other_gid, mode=0o1777)
                with mock.patch.object(os, "supports_effective_ids", set()), mock.patch("os.getgroups", side_effect=exc):
                    self.assertFalse(_DV._leaf_is_writable(-1, st))

    def test_a_group_rx_sticky_parent_falls_through_to_the_next_candidate_when_probe_is_unavailable(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root passes the fallback")
        root = self._scratch()
        state = self._state()
        usable = root / "usable"
        usable.mkdir(mode=0o700)
        bad = root / "bad"
        bad.mkdir()
        os.chmod(bad, 0o1757)
        bad_ino = os.stat(bad).st_ino
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> Any:
            st = real_fstat(fd)
            if st.st_ino == bad_ino:  # make `bad` look like a root-owned directory the caller reaches through its group
                lst = list(st)
                lst[4] = 0
                lst[5] = os.getegid()
                return os.stat_result(lst)
            return st

        with self._temp_env(bad, (os.fspath(usable),)), mock.patch.object(os, "supports_effective_ids", set()), mock.patch(
            "os.fstat", fake_fstat
        ):
            self.assertIsNone(_DV._open_verified_temp_parent(os.fspath(bad), state))
            self.assertEqual(_DV._preview_temp_parent(state), usable.resolve())

    # -- adopted namespace must be exactly 0o700 and ACL-clean ---------------------------------------------------------------
    def test_an_existing_namespace_with_a_third_party_acl_or_mode_0500_is_skipped_unmodified(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root bypasses mode bits")
        root = self._scratch()
        state = self._state()
        tmp = root / "T"
        tmp.mkdir(mode=0o700)
        acl_ns = tmp / self._ns_name(0)
        acl_ns.mkdir(mode=0o700)
        acl_ino = os.stat(acl_ns).st_ino
        ro_ns = tmp / self._ns_name(1)
        ro_ns.mkdir(mode=0o700)
        (ro_ns / "keep").write_bytes(b"k")
        os.chmod(ro_ns, 0o500)
        self.addCleanup(os.chmod, ro_ns, 0o700)
        real_acl = _DV._assert_dir_fd_no_third_party_acl

        def fake_acl(fd: int, *, label: str) -> None:
            if label == "off-state staging namespace" and os.fstat(fd).st_ino == acl_ino:
                raise _DV.DeviceValidateError("REFUSED: allow ACL", code="unsafe_simulate_json_path")
            real_acl(fd, label=label)

        with self._temp_env(tmp, ()), mock.patch.object(_DV, "_assert_dir_fd_no_third_party_acl", fake_acl):
            ns = _DV._offstate_staging_root(state)
        self.assertEqual(ns, tmp.resolve() / self._ns_name(2))
        self.assertEqual(os.listdir(acl_ns), [])
        self.assertEqual(stat.S_IMODE(os.stat(acl_ns).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(ro_ns).st_mode), 0o500)

    # -- namespace squatting ----------------------------------------------------------------------------------------------
    def _ns_name(self, i: int = 0) -> str:
        return f"{_DV._OFFSTATE_NS_PREFIX}{os.geteuid()}" + (f"-{i}" if i else "")

    def test_a_squatted_namespace_name_is_skipped_never_adopted_or_modified(self) -> None:
        root = self._scratch()
        state = self._state()
        parent = root / "parent"
        parent.mkdir(mode=0o700)
        victim = root / "victim"
        victim.mkdir(mode=0o700)  # private and euid-owned: ONLY O_NOFOLLOW stops it being adopted as the namespace
        (parent / self._ns_name(0)).symlink_to(victim)  # symlink squat
        (parent / self._ns_name(1)).write_bytes(b"squat")  # regular-file squat
        loose = parent / self._ns_name(2)  # euid-owned but not private
        loose.mkdir()
        os.chmod(loose, 0o755)
        foreign = parent / self._ns_name(3)  # a directory that is "owned by another uid"
        foreign.mkdir(mode=0o700)
        foreign_ino = os.stat(foreign).st_ino
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> Any:
            st = real_fstat(fd)
            if st.st_ino == foreign_ino:
                lst = list(st)
                lst[4] = st.st_uid + 4242
                return os.stat_result(lst)
            return st

        with self._temp_env(parent, ()), mock.patch("os.fstat", fake_fstat):
            ns = _DV._offstate_staging_root(state)
        self.assertEqual(ns, parent.resolve() / self._ns_name(4))
        self.assertEqual(stat.S_IMODE(os.stat(ns).st_mode), 0o700)
        self.assertEqual(os.listdir(victim), [])
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(loose).st_mode), 0o755)
        self.assertEqual(os.listdir(loose), [])
        self.assertEqual(os.listdir(foreign), [])
        # an existing private euid-owned namespace is ADOPTED (idempotent), not re-created
        with self._temp_env(parent, ()), mock.patch("os.fstat", fake_fstat):
            self.assertEqual(_DV._offstate_staging_root(state), ns)

    def test_every_probe_squatted_moves_to_the_next_parent_then_fails_closed(self) -> None:
        root = self._scratch()
        state = self._state()
        p1, p2 = root / "p1", root / "p2"
        p1.mkdir(mode=0o700)
        p2.mkdir(mode=0o700)
        for i in range(_DV._OFFSTATE_NS_MAX_PROBES):
            (p1 / self._ns_name(i)).write_bytes(b"squat")
        with self._temp_env(p1, (os.fspath(p2),)):
            self.assertEqual(_DV._offstate_staging_root(state), p2.resolve() / self._ns_name(0))
        shutil.rmtree(p2 / self._ns_name(0))
        for i in range(_DV._OFFSTATE_NS_MAX_PROBES):
            (p2 / self._ns_name(i)).write_bytes(b"squat")
        with self._temp_env(p1, (os.fspath(p2),)):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV._offstate_staging_root(state)
            self.assertEqual(cm.exception.code, "io_error")

    # -- lifecycle through the real entry points --------------------------------------------------------------------------
    def _lifecycle_fixture(self) -> tuple[Any, Any, Path, Path]:
        dev, calls, out = self._round4_fixture_for_lifecycle()
        parent = dev.root / "tmpparent"
        parent.mkdir(mode=0o700)
        return dev, calls, out, parent

    def _round4_fixture_for_lifecycle(self, *, pin: bool = False) -> tuple[Any, dict[str, Any], Path]:
        return TestZeroWriteRefusalsRound3._round4_fixture(self, pin=pin, bundle=True)  # type: ignore[arg-type]

    _calls = TestZeroWriteRefusalsRound3._calls
    _plant_stale_staging = TestZeroWriteRefusalsRound3._plant_stale_staging

    @staticmethod
    def _plant_off_state_dir(ns: Path, name: str, *, lock: bool = True) -> Path:
        d = ns / name
        d.mkdir(mode=0o700)
        if lock:
            (d / ".active.lock").write_bytes(b"")
        (d / "payload").write_bytes(b"unpacked bundle bytes\n")
        return d

    def _ensure_ns(self, dev: Any, parent: Path) -> Path:
        with self._temp_env(parent, ()):
            return _DV._offstate_staging_root(dev.state)

    def test_an_interrupted_off_state_bundle_is_reclaimed_by_the_next_run(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, _out, parent = self._lifecycle_fixture()
            ns = self._ensure_ns(dev, parent)
            dead = self._plant_off_state_dir(ns, "tendcf-apply-killed")  # what SIGKILL leaves: dir + unlocked `.active.lock`
            dead_nolock = self._plant_off_state_dir(ns, "tendcf-apply-killed-early", lock=False)
            legacy = self._plant_stale_staging(dev)
            with self._temp_env(parent, ()):
                calls["propose"]()
            self.assertFalse(os.path.lexists(dead), "the abandoned off-state bundle survived the next run")
            self.assertFalse(os.path.lexists(dead_nolock))
            self.assertEqual(sorted(os.listdir(ns)), [".coord.lock"], os.listdir(ns))
            # the legacy state-side cleanup still runs after the locked gate on success
            self.assertFalse(os.path.lexists(legacy), "legacy <state_dir>/staging/ cleanup no longer runs")

    def test_a_live_off_state_candidate_is_preserved_while_an_abandoned_sibling_is_reclaimed(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, _out, parent = self._lifecycle_fixture()
            ns = self._ensure_ns(dev, parent)
            live = self._plant_off_state_dir(ns, "tendcf-apply-live")
            dead = self._plant_off_state_dir(ns, "tendcf-apply-dead")
            fd = os.open(live / ".active.lock", os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self._temp_env(parent, ()):
                    calls["propose"]()
                self.assertTrue(os.path.lexists(live / "payload"), "a live concurrent off-state candidate was reclaimed")
                self.assertFalse(os.path.lexists(dead), "the abandoned sibling was not reclaimed")
            finally:
                os.close(fd)

    def test_off_state_run_under_a_squatted_namespace_name_succeeds_without_hijack(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, out, parent = self._lifecycle_fixture()
            victim = dev.root / "victim"
            victim.mkdir(mode=0o700)
            (parent / self._ns_name(0)).symlink_to(victim)
            with self._temp_env(parent, ()):
                calls["propose"]()  # must not fail and must not write through the symlink
            self.assertEqual(os.listdir(victim), [])
            self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o700)
            self.assertTrue(os.path.isdir(parent / self._ns_name(1)))
            self.assertFalse(os.path.lexists(dev.state / "staging"))

    def test_a_refusal_with_all_candidates_untrusted_fails_closed_before_touching_the_state_dir(self) -> None:
        with _env(), _no_carve_out():
            dev, calls, out, _parent = self._lifecycle_fixture()
            open_dir = dev.root / "open"
            open_dir.mkdir()
            os.chmod(open_dir, 0o777)
            before = _core_snapshot(dev.state, dev.anchor)
            with self._temp_env(open_dir, (os.fspath(open_dir),)):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    calls["propose"]()
            self.assertEqual(cm.exception.code, "io_error")
            self.assertEqual(os.listdir(open_dir), [])
            after = _core_snapshot(dev.state, dev.anchor)
            changed = sorted(k for k in set(after) | set(before) if after.get(k) != before.get(k) and k != "device:open")
            self.assertEqual([k for k in changed if not k.startswith("device:open")], [], changed)


def _tamper_active_meta(dev: Any, **changes: Any) -> None:
    """Rewrite the ACTIVE generation's `release-meta.json` (an out-of-band edit of device state); `None` deletes a key."""
    path = (dev.state / "current").resolve() / "release-meta.json"
    doc = json.loads(path.read_bytes())
    for key, value in changes.items():
        if value is None:
            doc.pop(key, None)
        else:
            doc[key] = value
    os.chmod(path, 0o600)
    path.write_bytes(_H._TUF.jcs_bytes(doc))
    os.chmod(path, 0o400)


FORGED_SHA = "sha256:" + "ab" * 32


def _run_cmd(dev: Any, out: Path, **kw: Any) -> tuple[int, dict[str, Any]]:
    return _DV.run_converge(
        dev.state,
        projection_out=out,
        command=[sys.executable, "-I", "-S", "-c", "import sys; sys.exit(0)"],
        allow_same_fs_anchor=True,
        verified_policy_env_contract=True,
        **kw,
    )


class TestAuthenticatedEvidenceRound3(_E2EBase):
    """Round 3: `release-meta.json` alone is never evidence. The digest must reproduce the receipt committed in the
    anchor-attested tombstone context, at EVERY actuating entry point (`apply-user`, `run`) and in `doctor`."""

    PIN = {"require_complete_display": True}

    def _assert_actuation_refused(self, dev: Any, code: str, reason: str) -> None:
        out = dev.root / "run-proj.json"
        with self.assertRaises(_DV.DeviceValidateError, msg="apply-user") as cm:
            dev.apply()
        self.assertEqual(cm.exception.code, code, f"apply-user: {cm.exception}")
        self.assertEqual(cm.exception.details["display_incomplete_reasons"], [reason])
        self.assertFalse(any(dev.home.glob("f*.txt")), "apply-user actuated")
        before = (_strict_snapshot(dev.state), _strict_snapshot(dev.anchor.parent))
        with self.assertRaises(_DV.DeviceValidateError, msg="run") as cmr:
            _run_cmd(dev, out)
        self.assertEqual(cmr.exception.code, code, f"run: {cmr.exception}")
        self.assertEqual(cmr.exception.details["display_incomplete_reasons"], [reason])
        self.assertFalse(os.path.lexists(out), "run published projection_out before refusing")
        self.assertEqual(
            (_strict_snapshot(dev.state), _strict_snapshot(dev.anchor.parent)), before, "run wrote state before refusing"
        )
        rep = dev.doctor()
        self.assertEqual(rep["status"], "findings", rep)
        self.assertTrue(
            any(f.get("kind") == "consent_witness_error" and f.get("code") == code for f in rep["findings"]), rep["findings"]
        )
        self.assertEqual(rep["halt_status"], "needs-owner" if code == "display_incomplete" else "integrity", rep)

    def test_missing_evidence_on_a_pre_pin_generation_is_needs_owner_everywhere(self) -> None:
        with _env():
            dev = self._device(2, None)
            dev.rewrite_config(require_complete_display=True)
            self._assert_actuation_refused(dev, "display_incomplete", "generation:display_evidence_missing")

    def test_forged_digest_on_a_pre_pin_generation_is_an_integrity_failure_everywhere(self) -> None:
        with _env():
            dev = self._device(2, None)
            dev.rewrite_config(require_complete_display=True)
            _tamper_active_meta(dev, display_complete_briefing_sha256=FORGED_SHA)
            self._assert_actuation_refused(dev, "integrity_error", "generation:display_evidence_unbound")

    def test_forged_digest_on_a_pin_accepted_generation_is_an_integrity_failure_everywhere(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            real = _active_meta(dev).display_complete_briefing_sha256
            self.assertNotEqual(real, FORGED_SHA)
            _tamper_active_meta(dev, display_complete_briefing_sha256=FORGED_SHA)
            self._assert_actuation_refused(dev, "integrity_error", "generation:display_evidence_mismatch")

    def test_stripped_evidence_on_a_pin_accepted_generation_is_an_integrity_failure(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            _tamper_active_meta(dev, display_complete_briefing_sha256=None)
            self._assert_actuation_refused(dev, "integrity_error", "generation:display_evidence_stripped")

    def test_cross_generation_swapped_digest_is_refused(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            gen1 = _active_meta(dev).display_complete_briefing_sha256
            rel2 = dev.release2(b"v2\n")
            prop = self.propose(dev, rel2)
            res = _DV.accept_release(dev.state, release_source=rel2, record_bytes=_per_change_record(prop, seq=2, briefing=True), **self.kw)
            self.assertEqual(res["decision"], "applied", res)
            gen2 = _active_meta(dev).display_complete_briefing_sha256
            self.assertNotEqual(gen1, gen2)
            self.assertEqual(dev.apply()["status"], "applied")  # the genuine generation 2 actuates
            _tamper_active_meta(dev, display_complete_briefing_sha256=gen1)
            self._assert_actuation_refused_noapply(dev)

    def _assert_actuation_refused_noapply(self, dev: Any) -> None:
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            dev.apply()
        self.assertEqual(cm.exception.code, "integrity_error")
        self.assertEqual(cm.exception.details["display_incomplete_reasons"], ["generation:display_evidence_mismatch"])
        with self.assertRaises(_DV.DeviceValidateError) as cmr:
            _run_cmd(dev, dev.root / "run-proj2.json")
        self.assertEqual(cmr.exception.code, "integrity_error")

    def test_doctor_without_an_approval_store_still_refuses_missing_and_forged_evidence(self) -> None:
        """The no-store `doctor` branch (a device that never enrolled consent) must not skip the evidence check."""
        for tamper, code, halt in (
            (None, "display_incomplete", "needs-owner"),
            ({"display_complete_briefing_sha256": FORGED_SHA}, "integrity_error", "integrity"),
        ):
            with self.subTest(code=code), _env():
                dev = self._device(2, None)
                dev.rewrite_config(require_complete_display=True)
                if tamper:
                    _tamper_active_meta(dev, **tamper)
                with contextlib.ExitStack() as stack:
                    for name, value in (
                        ("_is_approval_store_present", False),
                        ("_goal_requires_local_consent", False),
                        ("_verify_consent_enrolled_marker", None),
                        ("_inspect_independent_witness_state", "absent"),
                        ("_require_n1_consent_provisioned", None),
                    ):
                        stack.enter_context(mock.patch.object(_DV, name, return_value=value))
                    rep = dev.doctor()
                self.assertEqual(rep["status"], "findings", rep)
                self.assertTrue(
                    any(f.get("kind") == "consent_witness_error" and f.get("code") == code for f in rep["findings"]),
                    rep["findings"],
                )
                self.assertEqual(rep["halt_status"], halt, rep)

    def test_commit_refuses_a_tombstone_context_whose_receipt_is_not_the_generations(self) -> None:
        """`_commit_verified_generation_locked` is self-contained: it never persists a ctx/meta receipt pair that disagrees."""
        with _env():
            dev = self._device(1, self.PIN)
            rel2 = dev.release2(b"v2\n")
            prop = self.propose(dev, rel2)
            real = _DV._compute_v11_tombstone_context_for_vc

            def forged(*a: Any, **k: Any) -> Any:
                ctx_bytes, _sha, prior = real(*a, **k)
                doc = json.loads(ctx_bytes)
                doc["display_receipt_sha256"] = FORGED_SHA
                forged_bytes = _H._TUF.jcs_bytes(doc)
                return forged_bytes, _H._TUF.sha256_hex(forged_bytes), prior

            current_before = os.readlink(dev.state / "current")
            with mock.patch.object(_DV, "_compute_v11_tombstone_context_for_vc", forged):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.accept_release(
                        dev.state, release_source=rel2, record_bytes=_per_change_record(prop, seq=2, briefing=True), **self.kw
                    )
            self.assertEqual(cm.exception.code, "integrity_error", cm.exception)
            self.assertIn("not bound to the tombstone context", str(cm.exception))
            self.assertEqual(os.readlink(dev.state / "current"), current_before, "a refused commit switched generations")

    def test_genuine_pin_accepted_generation_actuates_via_apply_user_run_and_doctor(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            self.assertEqual(dev.apply()["status"], "applied")
            rep = dev.doctor()
            self.assertEqual(rep["status"], "ok", rep)
            self.assertIsNone(rep["halt_status"])
            out = dev.root / "run-proj.json"
            rc, report = _run_cmd(dev, out)
            self.assertEqual((rc, report.get("status")), (0, "ok"), report)
            self.assertTrue(os.path.lexists(out))

    def test_unpinned_device_ignores_evidence_state(self) -> None:
        with _env():
            dev = self._device(2, None)
            _tamper_active_meta(dev, display_complete_briefing_sha256=FORGED_SHA)
            self.assertEqual(dev.apply()["status"], "applied")  # evidence is only demanded of a pinned device

    def test_refresh_never_launders_tampered_or_missing_evidence(self) -> None:
        with _env():
            for label, tamper in (
                ("forged", {"display_complete_briefing_sha256": FORGED_SHA}),
                ("stripped", {"display_complete_briefing_sha256": None}),
            ):
                dev = self._device(2, self.PIN)
                before_gen = (dev.state / "current").resolve().name
                _tamper_active_meta(dev, **tamper)
                ref = dev.root / "rel-refresh"
                _H._write_v11_release_dir(
                    ref, kr=dev.kr, version=2, host_id=_U.HOST_ID, policy_tar_bytes=dev.pol, goal_doc=dev.goal(dev.content_v1),
                    blobs={_sha(dev._file_content(dev.content_v1, i)): dev._file_content(dev.content_v1, i) for i in range(dev.N_FILES)},
                )
                with self.assertRaises(_DV.DeviceValidateError, msg=label) as cm:
                    _DV.refresh_metadata_for_device(dev.state, release_source=ref, **self.kw)
                self.assertEqual(cm.exception.code, "integrity_error", f"{label}: {cm.exception}")
                self.assertEqual((dev.state / "current").resolve().name, before_gen, label)

    def test_valid_refresh_carries_authenticated_evidence_and_the_new_generation_still_actuates(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            ev = _active_meta(dev).display_complete_briefing_sha256
            ref = dev.root / "rel-refresh"
            _H._write_v11_release_dir(
                ref, kr=dev.kr, version=2, host_id=_U.HOST_ID, policy_tar_bytes=dev.pol, goal_doc=dev.goal(dev.content_v1),
                blobs={_sha(dev._file_content(dev.content_v1, i)): dev._file_content(dev.content_v1, i) for i in range(dev.N_FILES)},
            )
            out = _DV.refresh_metadata_for_device(dev.state, release_source=ref, **self.kw)
            self.assertEqual(out["status"], "metadata_advanced", out)
            self.assertEqual(_active_meta(dev).display_complete_briefing_sha256, ev)
            self.assertEqual(dev.apply()["status"], "applied")  # the receipt is re-bound to the NEW generation's context

    def test_refresh_of_a_pre_pin_generation_stays_unevidenced_and_still_refuses_actuation(self) -> None:
        with _env():
            dev = self._device(2, None)
            dev.rewrite_config(require_complete_display=True)
            ref = dev.root / "rel-refresh"
            _H._write_v11_release_dir(
                ref, kr=dev.kr, version=2, host_id=_U.HOST_ID, policy_tar_bytes=dev.pol, goal_doc=dev.goal(dev.content_v1),
                blobs={_sha(dev._file_content(dev.content_v1, i)): dev._file_content(dev.content_v1, i) for i in range(dev.N_FILES)},
            )
            out = _DV.refresh_metadata_for_device(dev.state, release_source=ref, **self.kw)
            self.assertEqual(out["status"], "metadata_advanced", out)
            self.assertIsNone(_active_meta(dev).display_complete_briefing_sha256)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.apply()
            self.assertEqual(cm.exception.code, "display_incomplete")

    def test_recovery_flow_new_release_under_the_pin_restores_actuation(self) -> None:
        with _env():
            dev = self._device(2, None)
            dev.rewrite_config(require_complete_display=True)
            with self.assertRaises(_DV.DeviceValidateError):
                dev.apply()
            # identical goal+policy: propose is a no-op, exactly as the remediation text says
            same = dev.root / "rel-same"
            _H._write_v11_release_dir(
                same, kr=dev.kr, version=2, host_id=_U.HOST_ID, policy_tar_bytes=dev.pol, goal_doc=dev.goal(dev.content_v1),
                blobs={_sha(dev._file_content(dev.content_v1, i)): dev._file_content(dev.content_v1, i) for i in range(dev.N_FILES)},
            )
            noop = self.propose(dev, same)
            self.assertIn(noop["status"], ("already_applied", "metadata_refresh_only"), noop)
            self.assertIsNone(noop.get("nonce"))
            try:
                dev.apply()
            except _DV.DeviceValidateError as exc:
                self.assertIn("identical release is a no-op", str(exc))
            # a NEW release (changed goal) proposed and accepted under the pin records evidence
            rel3 = dev.release2(b"v3\n")
            prop = self.propose(dev, rel3)
            res = _DV.accept_release(dev.state, release_source=rel3, record_bytes=_per_change_record(prop, seq=2, briefing=True), **self.kw)
            self.assertEqual(res["decision"], "applied", res)
            self.assertEqual(dev.apply()["status"], "applied")

    def test_hold_completion_persists_the_digest_of_the_binding_the_owner_confirmed(self) -> None:
        # R8 `hold-confirm` stored a binding over the v1-format briefing digest (no `briefing_format_version` tag); completing
        # that hold must record THAT digest, not the freshly rendered v2 one, and the generation must still authenticate.
        with _env(), _no_carve_out():
            dev = self._device(32, self.PIN)
            nonce = _enroll_grant(dev, "hold-window")
            rel2 = dev.release2(b"v2\n")
            hold_id = _DV.accept_release(
                dev.state, release_source=rel2, record_bytes=_standing_application(dev, nonce, b"v2\n"), **self.kw
            )["hold_id"]
            shown = _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **self.kw)
            v2_sha = shown["briefing_sha256"]
            real_build = _DV._build_hold_display_binding
            seen: dict[str, str] = {}

            def legacy_binding(vc: Any, *, briefing_sha256: str, briefing_format_version: int = 2, include_format_version: Any = None) -> Any:
                if briefing_format_version == 2 and include_format_version is None and not seen:
                    diff = _DV._AE.compute_authoritative_diff(vc.prior_goal_doc, vc.goal_doc, vc.cfg.host_key)
                    cc, _c = _DV._AE.analyze_diff_classes(
                        diff, baseline_goal=vc.prior_goal_doc, proposed_goal=vc.goal_doc,
                        pw_dir_resolver=_DV._default_pw_dir_resolver,
                        extra_state_dirs=_DV._state_dir_extra_paths(dev.state, vc.cfg),
                    )
                    _d, v1_sha = _DV.render_change_briefing(
                        vc, baseline_goal=vc.prior_goal_doc, diff=diff, ceremony_class=cc, briefing_format_version=1
                    )
                    seen["v1"] = v1_sha
                    return real_build(vc, briefing_sha256=v1_sha, briefing_format_version=1, include_format_version=False)
                return real_build(
                    vc, briefing_sha256=briefing_sha256, briefing_format_version=briefing_format_version,
                    include_format_version=include_format_version,
                )

            with mock.patch.object(_DV, "_build_hold_display_binding", legacy_binding):
                _DV.confirm_hold_display_for_device(
                    dev.state, release_source=rel2, briefing_sha256=v2_sha, hold_id=hold_id, now_mono=100.0, boot_epoch="boot-1", **self.kw,
                )
            self.assertIn("v1", seen)
            self.assertNotEqual(seen["v1"], v2_sha)
            done = _DV.complete_hold_for_device(
                dev.state, release_source=rel2, hold_id=hold_id, projection_out=dev.root / "proj.json",
                now_mono=135.0, boot_epoch="boot-1", **self.kw,
            )
            self.assertEqual(done["status"], "applied", done)
            self.assertEqual(_active_meta(dev).display_complete_briefing_sha256, seen["v1"])
            self.assertEqual(dev.apply()["status"], "applied")

    def test_hold_completion_with_a_current_binding_persists_the_v2_digest(self) -> None:
        with _env(), _no_carve_out():
            dev = self._device(32, self.PIN)
            nonce = _enroll_grant(dev, "hold-window")
            rel2 = dev.release2(b"v2\n")
            hold_id = _DV.accept_release(
                dev.state, release_source=rel2, record_bytes=_standing_application(dev, nonce, b"v2\n"), **self.kw
            )["hold_id"]
            v2_sha = _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **self.kw)["briefing_sha256"]
            _DV.confirm_hold_display_for_device(
                dev.state, release_source=rel2, briefing_sha256=v2_sha, hold_id=hold_id, now_mono=100.0, boot_epoch="boot-1", **self.kw,
            )
            done = _DV.complete_hold_for_device(
                dev.state, release_source=rel2, hold_id=hold_id, projection_out=dev.root / "proj.json",
                now_mono=135.0, boot_epoch="boot-1", **self.kw,
            )
            self.assertEqual(done["status"], "applied", done)
            self.assertEqual(_active_meta(dev).display_complete_briefing_sha256, v2_sha)
            self.assertEqual(dev.apply()["status"], "applied")


def _active_meta(dev: Any) -> Any:
    """The `GenerationMeta` of the committed active generation (`<state>/current` -> generation dir)."""
    gen = (dev.state / "current").resolve()
    return _DV.GenerationMeta.from_bytes((gen / "release-meta.json").read_bytes())


class TestLegacyGenerationClassificationRound4(unittest.TestCase):
    """Round 4: a `schema_version < 11` active generation on a pinned device is classified identically by `run` and `doctor`:
    no evidence is `display_incomplete` (and the remediation names the v11 prerequisite), a planted digest is an integrity
    failure (it can never be authenticated against a v11 tombstone context)."""

    def _legacy_device(self, schema_version: int) -> tuple[Path, Path]:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        kr = _H._make_tuf_keyring()
        pol = _H._build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
        self._kr, self._pol = kr, pol
        state, anchor = root / "state", root / "anchor.json"
        _DV.init_device_state(
            state, bootstrap_root_bytes=kr["root_v1"], host_id="mac-legacy", host_key=HOST_KEY, max_schema_version=11,
            expected_supervisor="launchd", bootstrap_owner_keys=(_H.OWNER_KEY,), rollback_anchor_path=anchor, now=NOW,
        )
        goal = {
            "schema_version": schema_version,
            "host": HOST_KEY,
            "domains": {
                "device-trust": {
                    "coverage": "comprehensive",
                    "entries": {
                        "advisor-key": {_H.OWNER_KEY: {"role": "owner", "state": "present"}},
                        "agent": {"tendcf-agent": {"sha256": "sha256:" + "d" * 64, "state": "present", "version": "ops-v1.0.0"}},
                        "policy-tree": {"tree": {"sha256": _H._sha256_pref(pol), "state": "present"}},
                        "supervisor": {"host": {"name": "launchd", "state": "present"}},
                        "trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}},
                    },
                },
            },
        }
        rel = root / "rel-legacy"
        _H._write_v11_release_dir(rel, kr=kr, version=1, host_id="mac-legacy", policy_tar_bytes=pol, goal_doc=goal)
        kw = {"allow_same_fs_anchor": True, "now": NOW}
        domains = ["device-trust"]
        prop = _DV.propose_release(state, release_source=rel, confirmed_domains=domains, **kw)
        record = _H._sign_approval_record(
            {
                "schema_version": schema_version, "record_kind": "per-change", "host": HOST_KEY, "signer": _H.OWNER_KEY,
                "sig_alg": "ed25519", "nonce": prop["nonce"], "approval_seq": 1, "proposed_sha256": prop["proposed_sha256"],
                "verdict": "accept", "ceremony_class": "baseline",
            },
            _H.SEED_OWNER,
        )
        _DV.accept_release(state, release_source=rel, record_bytes=record, confirmed_domains=domains, **kw)
        _Device.rewrite_config(types.SimpleNamespace(state=state), require_complete_display=True)
        return state, anchor

    def _active_meta_path(self, state: Path) -> Path:
        return (state / "current").resolve() / "release-meta.json"

    def _classify(self, state: Path, anchor: Path) -> dict[str, Any]:
        with self.assertRaises(_DV.DeviceValidateError, msg="run") as cm:
            _DV.run_converge(
                state, projection_out=state.parent / "run-proj.json", rollback_anchor_path=anchor,
                command=[sys.executable, "-I", "-S", "-c", "import sys; sys.exit(0)"],
                allow_same_fs_anchor=True, verified_policy_env_contract=True,
            )
        rep = _DV.doctor_device_state(state, rollback_anchor_path=anchor, allow_same_fs_anchor=True, now=NOW)
        finding_codes = [f["code"] for f in rep["findings"] if f.get("kind") == "consent_witness_error"]
        self.assertFalse(os.path.lexists(state.parent / "run-proj.json"))
        return {"run": cm.exception, "doctor_codes": finding_codes, "halt": rep["halt_status"]}

    def test_unevidenced_legacy_generation_is_display_incomplete_in_run_and_doctor_with_the_v11_prerequisite(self) -> None:
        for sv in (9,):
            with self.subTest(schema_version=sv), _env():
                state, anchor = self._legacy_device(sv)
                got = self._classify(state, anchor)
                self.assertEqual(got["run"].code, "display_incomplete", got["run"])
                self.assertEqual(got["run"].details["display_incomplete_reasons"], ["generation:display_evidence_missing"])
                self.assertIn(f"schema_version {sv} goal", str(got["run"]))
                self.assertIn("schema_version >= 11", str(got["run"]))
                self.assertIn("display_incomplete", got["doctor_codes"])
                self.assertEqual(got["halt"], "needs-owner")

    def test_forged_digest_on_a_legacy_generation_is_an_integrity_error_in_run_and_doctor(self) -> None:
        for sv in (9,):
            with self.subTest(schema_version=sv), _env():
                state, anchor = self._legacy_device(sv)
                _tamper_active_meta(types.SimpleNamespace(state=state), display_complete_briefing_sha256=FORGED_SHA)
                got = self._classify(state, anchor)
                self.assertEqual(got["run"].code, "integrity_error", got["run"])
                self.assertEqual(got["run"].details["display_incomplete_reasons"], ["generation:display_evidence_unauthenticated"])
                self.assertIn("integrity_error", got["doctor_codes"])
                self.assertEqual(got["halt"], "integrity")

    def test_v9_to_v11_readoption_on_a_pinned_device_inventories_the_whole_v11_goal(self) -> None:
        """Round 5: the exact recovery path the missing-evidence error prescribes. `compute_authoritative_diff` carries no
        `hunks` on a `version_bump`, so the renderer must inventory every proposed v11 entry itself: a binary file is refused
        with `file:content_binary`, a clean text file is rendered in `file_diffs` and the release is accepted."""
        with _env():
            state, anchor = self._legacy_device(9)
            home = state.parent / "home"
            home.mkdir()
            kw = {"allow_same_fs_anchor": True, "now": NOW}
            domains = ["device-trust", "dotfiles"]
            path = os.fspath(home / "f.dat")

            def release(label: str, raw: bytes) -> Path:
                entry = {
                    "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "mode": "0644",
                    "conflict_policy": "refuse", "content": {"blob": {"sha256": _sha(raw), "size_bytes": len(raw)}},
                }
                goal = _H._build_v11_goal(policy_tar_bytes=self._pol, files={path: entry})
                rel = state.parent / f"rel-v11-{label}"
                _H._write_v11_release_dir(
                    rel, kr=self._kr, version=2, host_id="mac-legacy", policy_tar_bytes=self._pol, goal_doc=goal,
                    blobs={_sha(raw): raw},
                )
                return rel

            rel_bin = release("binary", b"\xff\xfe\x00 binary")
            before = _core_snapshot(state, anchor)
            for call in (
                lambda: _DV.propose_release(state, release_source=rel_bin, is_readoption=True, confirmed_domains=domains, **kw),
                lambda: _DV.preview_release(state, release_source=rel_bin, is_readoption=True, confirmed_domains=domains, **kw),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    call()
                self.assertEqual(cm.exception.code, "display_incomplete", cm.exception)
                self.assertIn("file:content_binary", str(cm.exception))
            self.assertEqual(_core_snapshot(state, anchor), before, "the refused re-adoption wrote something")

            rel_txt = release("text", b"hello readoption\n")
            prop = _DV.propose_release(state, release_source=rel_txt, is_readoption=True, confirmed_domains=domains, **kw)
            v11 = prop["briefing"]["v11_briefing"]
            self.assertEqual(v11["display_completeness"], {"complete": True, "reasons": []})
            self.assertIn("hello readoption", v11["file_diffs"][f"dotfiles/{path}"])
            record = _per_change_record(prop, seq=2, briefing=True)
            res = _DV.accept_release(
                state, release_source=rel_txt, record_bytes=record, is_readoption=True, confirmed_domains=domains, **kw
            )
            self.assertEqual(res["status"], "applied", res)

    def test_the_v11_prerequisite_is_only_named_for_a_legacy_active_generation(self) -> None:
        legacy = _DV._display_evidence_missing_error(active_schema_version=9)
        self.assertIn("schema_version >= 11", str(legacy))
        self.assertIn("schema_version 9 goal", str(legacy))
        for v11 in (_DV._display_evidence_missing_error(), _DV._display_evidence_missing_error(active_schema_version=11)):
            self.assertNotIn("schema_version >= 11", str(v11))
            self.assertIn("changed goal or policy", str(v11))


class TestPushOnlyAndApplyUser(_E2EBase):
    """The pin holds on the actuation routes too: push-only apply and `apply-user` (`require_complete_display`)."""

    PIN = {"require_complete_display": True}

    def test_push_only_commit_is_refused_on_a_pinned_device_with_an_unactuated_destination(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            rel = dev._release(dev.root / "rel-push", 2, b"push\n")
            before = _core_snapshot(dev.state, dev.anchor)
            proj, pol = dev.root / "proj.json", dev.root / "policy-link"
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(
                    dev.state, release_source=rel, projection_out=proj, policy_symlink=pol, record_rejects=False, **self.kw
                )
            self.assertEqual(cm.exception.code, "consent_required")
            self.assertIn("require_complete_display", str(cm.exception))
            self.assertEqual(_core_snapshot(dev.state, dev.anchor), before)
            self.assertFalse(os.path.lexists(proj) or os.path.lexists(pol))
            self.assertFalse(any(dev.home.glob("f*.txt")), "a push-only refusal actuated the destination")

    def _fresh_push_only(self, root: Path, kr: dict[str, Any], **pin: bool) -> tuple[Path, Path, Path, Path]:
        """A not-yet-consent-enrolled device plus a signed operator-tier push-only release for it."""
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        state = root / "state"
        _DV.init_device_state(
            state, bootstrap_root_bytes=kr["root_v1"], host_id=_U.HOST_ID, host_key=_U.HOST_KEY, max_schema_version=11,
            expected_supervisor="launchd", bootstrap_owner_keys=(_U.OWNER_KEY,),
            rollback_anchor_path=anchor_dir / "anchor.json", now=NOW, **pin,
        )
        pol = _H._build_tar({"promises.cf": (0o644, b"# policy\n")}, prefix="policy/")
        content = b"push-only\n"
        dest = root / "pushed" / "config.txt"
        goal = _H._build_v11_goal(
            policy_tar_bytes=pol, tier="operator", local_yes_required=False,
            files={os.fspath(dest): {
                "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "mode": "0644",
                "conflict_policy": "refuse", "content": {"blob": {"sha256": _sha(content), "size_bytes": len(content)}},
            }},
        )
        rel = root / "rel"
        _H._write_v11_release_dir(
            rel, kr=kr, version=1, host_id=_U.HOST_ID, policy_tar_bytes=pol, goal_doc=goal, blobs={_sha(content): content}
        )
        return state, rel, anchor_dir, dest

    def test_push_only_on_a_not_yet_enrolled_pinned_device_is_refused_before_staging(self) -> None:
        kr = _H._make_tuf_keyring()
        with _env():
            td, root = _tmp_root()
            self.addCleanup(td.cleanup)
            state, rel, anchor_dir, dest = self._fresh_push_only(root, kr, require_complete_display=True)
            before = _core_snapshot(state, anchor_dir / "anchor.json")
            proj, pol = root / "proj.json", root / "policy-link"
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(
                    state, release_source=rel, projection_out=proj, policy_symlink=pol, record_rejects=False, **self.kw
                )
            self.assertEqual(cm.exception.code, "consent_required")
            self.assertIn("require_complete_display", str(cm.exception))
            self.assertEqual(_core_snapshot(state, anchor_dir / "anchor.json"), before)
            self.assertFalse(os.path.lexists(proj) or os.path.lexists(pol) or os.path.lexists(dest))
            self.assertFalse(os.path.lexists(state / "current"), "a generation was committed")
            # dry run is verify-only and stays allowed
            dry = _DV.verify_and_apply_release(
                state, release_source=rel, dry_run=True, projection_out=proj, policy_symlink=pol, **self.kw
            )
            self.assertEqual(dry["status"], "dry_run", dry)

    def test_unpinned_control_commits_the_same_push_only_release(self) -> None:
        kr = _H._make_tuf_keyring()
        with _env():
            td, root = _tmp_root()
            self.addCleanup(td.cleanup)
            state, rel, _anchor_dir, _dest = self._fresh_push_only(root, kr)
            res = _DV.verify_and_apply_release(
                state, release_source=rel, projection_out=root / "proj.json", policy_symlink=root / "policy-link", **self.kw
            )
            self.assertEqual(res["status"], "applied", res)

    def test_accepted_generation_under_the_pin_records_evidence_and_applies(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            self.assertIsNotNone(_active_meta(dev).display_complete_briefing_sha256)
            self.assertTrue(_AE.SHA256_RE.match(_active_meta(dev).display_complete_briefing_sha256))
            self.assertEqual(dev.apply()["status"], "applied")
            self.assertTrue((dev.home / "f000.txt").exists())

    def test_unpinned_generation_carries_no_display_evidence(self) -> None:
        with _env():
            dev = self._device(2, None)
            self.assertIsNone(_active_meta(dev).display_complete_briefing_sha256)

    def test_apply_user_refuses_a_pre_pin_active_generation_and_leaves_the_destination_unactuated(self) -> None:
        with _env():
            dev = self._device(2, None)  # accepted while unpinned: no evidence in the active generation
            dev.rewrite_config(require_complete_display=True)
            before = _core_snapshot(dev.state, dev.anchor)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.apply()
            self.assertEqual(cm.exception.code, "display_incomplete")
            self.assertEqual(cm.exception.details["display_incomplete_reasons"], ["generation:display_evidence_missing"])
            self.assertEqual(_core_snapshot(dev.state, dev.anchor), before)
            self.assertFalse(any(dev.home.glob("f*.txt")), "apply-user actuated a generation without display evidence")

    def test_metadata_refresh_carries_the_evidence_forward(self) -> None:
        with _env():
            dev = self._device(2, self.PIN)
            ev = _active_meta(dev).display_complete_briefing_sha256
            self.assertIsNotNone(ev)
            ref = dev.root / "rel-refresh"
            _H._write_v11_release_dir(
                ref, kr=dev.kr, version=2, host_id=_U.HOST_ID, policy_tar_bytes=dev.pol,
                goal_doc=dev.goal(dev.content_v1),
                blobs={_sha(dev._file_content(dev.content_v1, i)): dev._file_content(dev.content_v1, i) for i in range(dev.N_FILES)},
            )
            out = _DV.refresh_metadata_for_device(dev.state, release_source=ref, **self.kw)
            self.assertEqual(out["status"], "metadata_advanced", out)
            self.assertEqual(_active_meta(dev).release_version, 2, "the refresh must commit a NEW generation")
            self.assertEqual(_active_meta(dev).display_complete_briefing_sha256, ev)
            self.assertEqual(dev.apply()["status"], "applied")


class TestBootstrapCliAndConsentConfig(_E2EBase):
    """The pin on the bootstrap preview, the real CLI entry point, and `configure-consent` (which must not drop it)."""

    def _first_adoption_release(self, root: Path, kr: dict[str, Any], n_files: int) -> Path:
        pol = _H._build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")
        files: dict[str, Any] = {}
        blobs: dict[str, bytes] = {}
        for i in range(n_files):
            raw = b"first adoption %d\n" % i
            blobs[_sha(raw)] = raw
            files[os.fspath(root / "home" / f"f{i:03d}.txt")] = {
                "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "mode": "0644",
                "conflict_policy": "refuse", "content": {"blob": {"sha256": _sha(raw), "size_bytes": len(raw)}},
            }
        rel = root / f"rel-{n_files}"
        _H._write_v11_release_dir(
            rel, kr=kr, version=1, host_id=_U.HOST_ID, policy_tar_bytes=pol,
            goal_doc=_H._build_v11_goal(policy_tar_bytes=pol, files=files), blobs=blobs,
        )
        return rel

    def _root(self) -> tuple[Path, dict[str, Any], Path]:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        return root, _H._make_tuf_keyring(), anchor_dir / "anchor.json"

    def _bootstrap_kw(self, kr: dict[str, Any], anchor: Path, **extra: Any) -> dict[str, Any]:
        return dict(
            bootstrap_root_bytes=kr["root_v1"], host_id=_U.HOST_ID, host_key=HOST_KEY, max_schema_version=11,
            expected_supervisor="launchd", bootstrap_owner_keys=(_U.OWNER_KEY,), confirmed_domains=_U.DOMAINS,
            rollback_anchor_path=anchor, allow_same_fs_anchor=True, now=NOW, **extra,
        )

    def test_bootstrap_preview_applies_the_pin_to_a_first_adoption_that_is_not_fully_shown(self) -> None:
        with _env():
            root, kr, anchor = self._root()
            big = self._first_adoption_release(root, kr, 65)
            small = self._first_adoption_release(root, kr, 3)
            state = root / "fresh-state"
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.preview_release(state, release_source=big, **self._bootstrap_kw(kr, anchor, require_complete_display=True))
            self.assertEqual(cm.exception.code, "display_incomplete")
            self.assertIn("initial:entry_cap_exceeded", str(cm.exception))
            self.assertFalse(state.exists(), "a refused bootstrap preview created the state dir")
            # controls: the same 65-entry release previews unpinned (and reports the gap); a 3-entry one previews pinned
            rep_big = _DV.preview_release(state, release_source=big, **self._bootstrap_kw(kr, anchor))
            self.assertFalse(_DC.from_doc(rep_big["briefing"]["v11_briefing"]["display_completeness"]).complete)
            rep_small = _DV.preview_release(
                state, release_source=small, **self._bootstrap_kw(kr, anchor, require_complete_display=True)
            )
            self.assertEqual(rep_small["briefing"]["v11_briefing"]["display_completeness"], {"complete": True, "reasons": []})
            self.assertFalse(state.exists())

    def test_pin_without_a_trusted_bootstrap_root_is_a_usage_error(self) -> None:
        with _env():
            dev = self._device(1, None)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.preview_release(dev.state, release_source=dev.release2(b"v2\n"), require_complete_display=True, **self.kw)
            self.assertEqual(cm.exception.code, "usage_error")
            self.assertIn("bootstrap", str(cm.exception))

    def _cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        run_env = {k: v for k, v in os.environ.items() if not k.startswith("TENDCF_") or k == "TENDCF_OPENSSL_BIN"}
        run_env.update({"TENDCF_ALLOW_TEST_CLOCK": "1", "TENDCF_ALLOW_SIMULATED_ANCHOR": "1", "PYTHONDONTWRITEBYTECODE": "1"})
        return subprocess.run(
            [sys.executable, "-I", "-S", os.fspath(REPO / "tools" / "tendcf_validate.py"), *args],
            capture_output=True, text=True, env=run_env, check=False, timeout=180,
        )

    def test_real_cli_main_pins_on_init_and_refuses_on_preview(self) -> None:
        root, kr, anchor = self._root()
        root_json = root / "root.json"
        root_json.write_bytes(kr["root_v1"])
        state = root / "state"
        now = "2026-12-02T16:00:00Z"
        init = self._cli(
            "init", "--state-dir", os.fspath(state), "--bootstrap-root", os.fspath(root_json), "--host-id", _U.HOST_ID,
            "--host-key", HOST_KEY, "--max-schema-version", "11", "--expected-supervisor", "launchd",
            "--bootstrap-owner-key", _U.OWNER_KEY, "--rollback-anchor", os.fspath(anchor),
            "--require-complete-display", "--now", now,
        )
        self.assertEqual(init.returncode, 0, init.stdout + init.stderr)
        with _env():
            cfg = _DV._load_device_config_if_present(state)
        self.assertTrue(cfg.require_complete_display)
        self.assertFalse(cfg.disallow_simulated_anchor or cfg.disallow_standing_grants or cfg.require_briefing_sha256)
        big = self._first_adoption_release(root, kr, 65)
        small = self._first_adoption_release(root, kr, 3)
        common = ("--state-dir", os.fspath(state), "--rollback-anchor", os.fspath(anchor), "--now", now,
                  "--confirmed-domain", "device-trust", "--confirmed-domain", "dotfiles")
        refused = self._cli("preview", "--release-dir", os.fspath(big), *common)
        self.assertNotEqual(refused.returncode, 0, refused.stdout)
        self.assertIn("display_incomplete", refused.stderr)
        ok = self._cli("preview", "--release-dir", os.fspath(small), *common)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["briefing"]["v11_briefing"]["display_completeness"], {"complete": True, "reasons": []})
        # the CLI bootstrap preview takes the same switch
        fresh = root / "fresh-state"
        boot = self._cli(
            "preview", "--release-dir", os.fspath(big), "--bootstrap-root", os.fspath(root_json), "--host-id", _U.HOST_ID,
            "--host-key", HOST_KEY, "--max-schema-version", "11", "--expected-supervisor", "launchd",
            "--bootstrap-owner-key", _U.OWNER_KEY, "--require-complete-display",
            "--state-dir", os.fspath(fresh), "--rollback-anchor", os.fspath(anchor), "--now", now,
            "--confirmed-domain", "device-trust", "--confirmed-domain", "dotfiles",
        )
        self.assertNotEqual(boot.returncode, 0, boot.stdout)
        self.assertIn("display_incomplete", boot.stderr)
        self.assertFalse(fresh.exists())

    def test_configure_consent_preserves_the_pin(self) -> None:
        with _env():
            root, kr, anchor = self._root()
            state = root / "state"
            _DV.init_device_state(
                state, bootstrap_root_bytes=kr["root_v1"], host_id=_U.HOST_ID, host_key=HOST_KEY, max_schema_version=11,
                expected_supervisor="launchd", now=NOW, require_complete_display=True,
            )
            self.assertTrue(_DV._load_device_config_if_present(state).require_complete_display)
            _DV.configure_device_consent(
                state, rollback_anchor_path=anchor, bootstrap_owner_keys=(_U.OWNER_KEY,), allow_same_fs_anchor=True
            )
            cfg = _DV._load_device_config_if_present(state)
            self.assertTrue(cfg.require_complete_display)
            self.assertEqual(tuple(cfg.bootstrap_owner_keys), (_U.OWNER_KEY,))


if __name__ == "__main__":
    unittest.main()
