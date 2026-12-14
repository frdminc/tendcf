"""E1 / E9 (U2a): the device-pinned positive pilot destination allowlist (`v11_contract.PilotAllowlist`).

Two layers:

* pure contract tests (schema, E9 floor, goal evaluation; no filesystem), and
* device tests that drive the real `tendcf_validate` entry points on a pinned device and assert fail-closed refusal with ZERO
  durable writes (byte-exact snapshots of the state dir, anchor and home).

`schema_version` stays v11: every rule here is device-pinned `DeviceConfig` data. Synthetic names only.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import fcntl
import hashlib
import importlib.util
import json
import os
import pwd
import shutil
import stat
import sys
import unittest
from pathlib import Path
from typing import Any, Sequence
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


_U1 = _load("_pilot_allowlist_u1_helpers", REPO / "tests" / "release" / "test_v11_u1_doctor_and_gates.py")
_H = _U1._H
_DV = _U1._DV
_Device = _U1._Device
_env = _U1._env
_tmp_root = _U1._tmp_root
_per_change_record = _U1._per_change_record
NOW = _U1.NOW
HOST_ID = _U1.HOST_ID
HOST_KEY = _U1.HOST_KEY
CUR_USER = _U1.CUR_USER
CUR_GROUP = _U1.CUR_GROUP
VC = _DV._get_v11_contract()

FORGED_CODE = "invalid_signature"  # `accept` of a well-formed reject whose Ed25519 signature does not verify
PURE_OWNER = "pilotuser"
# the real reclaimer (`_reclaim_abandoned_staging_locked`) only removes `tendcf-apply-*` slots, so a refusal test that plants any
# other name could not tell "the refusal never reached the reclaimer" from "the reclaimer ignored it"
ABANDONED_SLOT = "tendcf-apply-abandoned"
PURE_HOME = "/Users/pilotuser"


def _resolver(mapping: dict[str, str]) -> Any:
    return lambda name: mapping.get(name)


def _pa_doc(**over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "host_id": HOST_ID,
        "owner_user": PURE_OWNER,
        "allowed_domains": ["ade-user"],
        "allowed_kinds": ["artifact-tree", "file", "link-writer", "symlink"],
        # owned `file` / `symlink` destinations (literal), `link-writer` reservations (direct-child globs), and legacy paths
        # that may only be REMOVED (`state: absent`): three disjoint lists (Round 2: a glob never covers a managed leaf).
        "allowed_dest_prefixes": [".claude/skills/steps", ".config/ade-capsule", ".local/libexec/ade"],
        "allowed_writer_patterns": [".claude/skills/paseo*"],
        "allowed_absent_prefixes": [".claude/skills/legacy-ade"],
    }
    doc.update(over)
    return doc


def _pa(**over: Any) -> Any:
    return VC.PilotAllowlist.from_doc(_pa_doc(**over))


def _snapshot(root: Path) -> dict[str, tuple[Any, ...]]:
    """Byte-exact structural snapshot (kind, mode, size, digest / link target); excludes mtimes."""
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
                out[rel] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode))
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_size, hashlib.sha256(p.read_bytes()).hexdigest())
            else:
                out[rel] = ("special", stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode))  # a FIFO must never be opened
    return out


# ---------------------------------------------------------------------------
# 1. Pure contract: schema
# ---------------------------------------------------------------------------


class TestPilotAllowlistSchema(unittest.TestCase):
    def assertRefused(self, doc: Any, needle: str = "") -> None:
        with self.assertRaises(ValueError) as cm:
            VC.PilotAllowlist.from_doc(doc)
        self.assertIn(needle, str(cm.exception))

    def test_valid_document_round_trips_canonically(self) -> None:
        pa = _pa()
        self.assertEqual(pa.to_dict(), _pa_doc())
        raw = json.dumps(pa.to_dict(), sort_keys=True).encode()
        self.assertEqual(VC.PilotAllowlist.from_json_bytes(raw), pa)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            pa.host_id = "x"  # frozen

    def test_exact_keys_only(self) -> None:
        for key in VC.PILOT_ALLOWLIST_REQUIRED_KEYS:
            missing = _pa_doc()
            del missing[key]
            self.assertRefused(missing)
        # the two optional lists may be omitted: they default to empty and are omitted again from the canonical document
        for key in VC.PILOT_ALLOWLIST_OPTIONAL_KEYS:
            lean = _pa_doc()
            del lean[key]
            self.assertNotIn(key, VC.PilotAllowlist.from_doc(lean).to_dict())
        bare = _pa_doc()
        del bare["allowed_writer_patterns"], bare["allowed_absent_prefixes"]
        self.assertEqual(VC.PilotAllowlist.from_doc(bare).to_dict(), bare)
        self.assertRefused(dict(_pa_doc(), extra=[]))
        self.assertRefused([])
        self.assertRefused(None)

    def test_empty_and_malformed_lists_are_refused(self) -> None:
        for key in ("allowed_domains", "allowed_kinds", "allowed_dest_prefixes"):
            self.assertRefused(_pa_doc(**{key: []}))
            self.assertRefused(_pa_doc(**{key: "x"}))
            self.assertRefused(_pa_doc(**{key: [1]}))
        for key in VC.PILOT_ALLOWLIST_OPTIONAL_KEYS:
            self.assertRefused(_pa_doc(**{key: "x"}))
            self.assertRefused(_pa_doc(**{key: [1]}))
        # canonical form: sorted and unique
        self.assertRefused(_pa_doc(allowed_kinds=["file", "artifact-tree"]))
        self.assertRefused(_pa_doc(allowed_kinds=["file", "file"]))

    def test_owner_must_be_a_non_root_unix_name(self) -> None:
        for bad in ("root", "", "_www", "a b", "UPPER-", "x" * 64, 0, None, "a/b", "~"):
            self.assertRefused(_pa_doc(owner_user=bad))

    def test_host_id_must_be_a_valid_id(self) -> None:
        for bad in ("", " x", "a/b", None, 3):
            self.assertRefused(_pa_doc(host_id=bad))

    def test_excluded_and_reserved_domains_and_kinds(self) -> None:
        for dom in ("service", "interlock", "device-trust"):
            self.assertRefused(_pa_doc(allowed_domains=[dom]))
        for kind in ("service", "interlock", "unit-writer", "unit-package", "bogus"):
            self.assertRefused(_pa_doc(allowed_kinds=[kind]))

    def test_prefix_syntax(self) -> None:
        bad = [
            "", ".", "..", "../x", "a/../b", "a/./b", "a//b", "/abs", "/", "a/", "~", "~/x", "a\\b", "a/b/*/c", "*", "*x",
            "a/b*c/d", "x" * 513, "a\x00b", "é/x", "a b\n", 5, None,
        ]
        for prefix in bad:
            self.assertRefused(_pa_doc(allowed_dest_prefixes=[prefix]))
            self.assertRefused(_pa_doc(allowed_absent_prefixes=[prefix]))
        # a writer pattern is a direct-child glob: one trailing `*` after a parent directory, nothing else
        for pattern in ("", ".", "..", "a/../b*", "a//b*", "/abs/x*", "a/", "x*", "*", "a/*/c*", "a/b*c*", "a/b**", "a/b", "e\u0301/x*", 5, None):
            self.assertRefused(_pa_doc(allowed_writer_patterns=[pattern]))
        # the entry cap is the TOTAL across the three lists
        self.assertRefused(_pa_doc(allowed_dest_prefixes=[f"p{i:02d}" for i in range(65)]))
        self.assertRefused(
            _pa_doc(
                allowed_dest_prefixes=[f"p{i:02d}" for i in range(30)],
                allowed_absent_prefixes=[f"q{i:02d}" for i in range(30)],
                allowed_writer_patterns=[f"w{i:02d}/x*" for i in range(5)],
            )
        )
        # two prefixes equal under the Darwin fold are one prefix
        self.assertRefused(_pa_doc(allowed_dest_prefixes=[".config/Ade", ".config/ade"]))
        self.assertRefused(_pa_doc(allowed_absent_prefixes=[".claude/skills/Legacy", ".claude/skills/legacy"]))
        self.assertRefused(_pa_doc(allowed_writer_patterns=[".claude/skills/Paseo*", ".claude/skills/paseo*"]))

    def test_every_e9_path_variant_and_ancestor_is_refused(self) -> None:
        floor = sorted(VC.HOME_PRIVILEGED_RELPATHS_FOLDED)
        self.assertTrue(floor)
        capsule = set(VC.PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED)
        for p in floor:
            variants = {p, p.upper(), p.title(), "/".join(seg.capitalize() for seg in p.split("/"))}
            for v in variants:
                self.assertIsNotNone(VC.pilot_prefix_problem(v), v)
                if p not in capsule:
                    self.assertIsNotNone(VC.pilot_prefix_problem(v + "/child"), v)
                    self.assertIsNotNone(VC.pilot_prefix_problem(v + "*"), v)
                    self.assertIsNotNone(VC.pilot_prefix_problem(v + "/x*", writer=True), v)
            parent = p.rpartition("/")[0]
            if parent:
                self.assertIsNotNone(VC.pilot_prefix_problem(parent), f"ancestor {parent} of {p}")
                self.assertIsNotNone(VC.pilot_prefix_problem(parent.upper()), f"ancestor {parent} of {p}")
        # a glob (writer pattern) that can match a floor path is refused too; a literal prefix never holds a glob at all
        self.assertIsNotNone(VC.pilot_prefix_problem(".ss*"))
        self.assertIsNotNone(VC.pilot_prefix_problem(".config/g*"))
        self.assertIsNotNone(VC.pilot_prefix_problem(".z*"))
        for pattern in (".config/g*", ".local/bin/x*", ".claude/sett*", ".ssh/id*"):
            self.assertIsNotNone(VC.pilot_prefix_problem(pattern, writer=True), pattern)
        # the same floor applies to the absent-only list and the owned list through the schema
        for key in ("allowed_dest_prefixes", "allowed_absent_prefixes"):
            for floor_path in (".ssh/authorized_keys", ".zshrc", ".claude/settings.json", ".claude/skills", ".claude/hooks", ".claude"):
                with self.assertRaises(ValueError, msg=f"{key} {floor_path}"):
                    VC.PilotAllowlist.from_doc(_pa_doc(**{key: [floor_path]}))
        for floor_pattern in (".ssh/id*", ".config/g*"):
            with self.assertRaises(ValueError, msg=floor_pattern):
                VC.PilotAllowlist.from_doc(_pa_doc(allowed_writer_patterns=[floor_pattern]))

    def test_capsule_surface_leaves_are_allowed_but_never_the_directory_itself(self) -> None:
        for ok in (".claude/skills/steps", ".claude/hooks/ade-guard", ".Claude/Skills/Steps"):
            self.assertIsNone(VC.pilot_prefix_problem(ok), ok)
        self.assertIsNone(VC.pilot_prefix_problem(".claude/skills/paseo*", writer=True))
        self.assertIsNotNone(VC.pilot_prefix_problem(".claude/skills/paseo*"))  # a glob is never a literal owned prefix
        # PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED is EXACTLY these two directories: leaves strictly below them may be allowlisted
        # (while the goal stays E9 `privileged`), the directories themselves, `.claude` and every other floor path may not
        self.assertEqual(tuple(VC.PILOT_CAPSULE_SURFACE_RELPATHS_FOLDED), (".claude/hooks", ".claude/skills"))
        for bad in (".claude/skills", ".claude/hooks", ".claude", ".claude/settings.json", ".claude/settings.json/x"):
            self.assertIsNotNone(VC.pilot_prefix_problem(bad), bad)
        # the exemption is for the two directories ONLY: leaves of other floor paths stay refused
        for bad in (".local/bin/ade-capsule-entry", ".ssh/config", ".aws/x", ".config/gh/hosts.yml", ".zshrc/x"):
            self.assertIsNotNone(VC.pilot_prefix_problem(bad), bad)

    def test_json_reader_is_strict_and_bounded(self) -> None:
        good = json.dumps(_pa_doc()).encode()
        VC.PilotAllowlist.from_json_bytes(good)
        for raw in (
            b"",
            b"[]",
            b"\xff\xfe",
            b'{"host_id": "a", "host_id": "b"}',
            good.replace(b'"mac-u1"', b"NaN"),
            b" " * (VC.PILOT_MAX_ALLOWLIST_BYTES + 1) + good,
            b"\xef\xbb\xbf" + good,
        ):
            with self.assertRaises(ValueError):
                VC.PilotAllowlist.from_json_bytes(raw)


# ---------------------------------------------------------------------------
# 2. Pure contract: goal evaluation
# ---------------------------------------------------------------------------


def _claim(dest: str, owner: str, domain: str, kind: Any, entry: str | None = None) -> tuple[Any, ...]:
    """A pending-claim bound row `(dest, owner, domain, expected_kind, entry_kind)`; the entry kind defaults to the matching one."""
    return (dest, owner, domain, kind, entry if entry is not None else ("file" if kind == "reg" else "symlink"))


def _file(owner: str = PURE_OWNER, **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "state": "present", "bundle": "b", "owner": owner, "group": "staff", "mode": "0644", "conflict_policy": "refuse",
        "content": {"blob": {"sha256": "sha256:" + "a" * 64, "size_bytes": 1}},
    }
    body.update(extra)
    return body


def _goal(domain: str = "ade-user", **kinds: dict[str, Any]) -> dict[str, Any]:
    goal = _H._build_v11_goal(policy_tar_bytes=b"x")
    goal["domains"].pop("dotfiles")
    goal["domains"][domain] = {"coverage": "comprehensive", "entries": {k: v for k, v in kinds.items() if v}}
    return goal


def _codes(goal: Any, pa: Any | None = None, **kw: Any) -> list[str]:
    kw.setdefault("pw_dir_resolver", _resolver({PURE_OWNER: PURE_HOME}))
    kw.setdefault("host_id", HOST_ID)
    out = VC.validate_goal_against_pilot_allowlist(goal, pa or _pa(), **kw)
    return [v.code for v in out]


H = PURE_HOME


class TestPilotGoalEvaluation(unittest.TestCase):
    def test_in_scope_goal_installs_updates_and_removes(self) -> None:
        link = {"state": "present", "bundle": "b", "owner": PURE_OWNER, "group": "staff", "conflict_policy": "refuse",
                "target": {"tree": "steps", "relpath": "x"}}
        goal = _goal(
            **{
                "artifact-tree": {"steps": {"state": "present"}},
                "file": {f"{H}/.local/libexec/ade/pre-tool-hook": _file(), f"{H}/.config/ade-capsule/old": {"state": "absent"}},
                "symlink": {f"{H}/.claude/skills/steps": link, f"{H}/.claude/skills/legacy-ade/old": {"state": "absent"}},
                "link-writer": {f"{H}/.claude/skills/paseo*": {"state": "present", "writer": "third-party"}},
            }
        )
        self.assertEqual(_codes(goal), [])
        # the Darwin fold applies on every platform: a case-variant home and path is the same location
        goal2 = _goal(file={"/USERS/PILOTUSER/.Config/ADE-Capsule/x": _file()})
        self.assertEqual(_codes(goal2), [])

    def test_coverage_only_domains_need_no_allowance(self) -> None:
        goal = _goal(file={f"{H}/.config/ade-capsule/x": _file()})
        goal["domains"]["supervision"] = {"coverage": "deliberately-unmanaged"}
        self.assertEqual(_codes(goal), [])
        goal["domains"]["supervision"] = {"coverage": "comprehensive", "entries": {"file": {f"{H}/.config/ade-capsule/y": _file()}}}
        self.assertIn("domain_not_allowed", _codes(goal))

    def test_out_of_allowlist_destination_present_and_absent(self) -> None:
        for body in (_file(), {"state": "absent"}):
            self.assertEqual(_codes(_goal(file={f"{H}/Documents/notes.txt": body})), ["dest_not_allowlisted"])
        # a sibling that merely shares a string prefix is outside (segment prefixes only)
        self.assertEqual(_codes(_goal(file={f"{H}/.config/ade-capsule-evil/x": _file()})), ["dest_not_allowlisted"])

    def test_outside_owner_home_and_aliases(self) -> None:
        self.assertEqual(_codes(_goal(file={"/Users/other/.config/ade-capsule/x": _file()})), ["dest_outside_owner_home"])
        self.assertEqual(_codes(_goal(file={"/etc/ade/x": _file()})), ["dest_outside_owner_home"])
        self.assertEqual(_codes(_goal(file={H: _file()})), ["dest_outside_owner_home"])

    def test_e9_paths_are_refused_even_with_case_variants(self) -> None:
        for rel in (".ssh/authorized_keys", ".SSH/id", ".zshrc", ".local/bin/tool", ".claude/settings.json", ".Claude/Settings.JSON",
                    ".claude/skills", ".config/gh/hosts.yml", "Library/LaunchAgents/x.plist", "CLAUDE.md"):
            for body in (_file(), {"state": "absent"}):
                self.assertEqual(_codes(_goal(file={f"{H}/{rel}": body})), ["dest_privileged_home_path"], rel)

    def test_domain_and_kind_gates(self) -> None:
        self.assertEqual(_codes(_goal(domain="other", file={f"{H}/.config/ade-capsule/x": _file()})), ["domain_not_allowed"])
        self.assertIn("domain_not_allowed", _codes(_goal(domain="service", file={f"{H}/.config/ade-capsule/x": _file()})))
        self.assertIn("domain_not_allowed", _codes(_goal(domain="interlock", file={f"{H}/.config/ade-capsule/x": _file()})))
        self.assertEqual(_codes(_goal(service={"svc": {"state": "present"}})), ["kind_not_allowed"])
        self.assertEqual(_codes(_goal(interlock={"i": {"state": "present"}})), ["kind_not_allowed"])
        self.assertEqual(_codes(_goal(**{"unit-writer": {"u": {"state": "present"}}})), ["kind_not_allowed"])
        narrow = _pa(allowed_kinds=["file"])
        self.assertEqual(_codes(_goal(symlink={f"{H}/.claude/skills/steps": {"state": "absent"}}), narrow), ["kind_not_allowed"])

    def test_ledger_rows_are_bounded_by_domain_and_symlink_kind_too(self) -> None:
        """A ledger sweep unlinks a SYMLINK of the row's domain: path and owner alone do not bound it (Round 6)."""
        dest = f"{H}/.config/ade-capsule/old.lnk"
        both = _pa(allowed_kinds=["file", "symlink"])
        row = (dest, PURE_OWNER, "ade-user")
        self.assertEqual(_codes(_goal(), both, ledger_dests=[row]), [])
        self.assertEqual(_codes(_goal(), both, ledger_dests=[(dest, "", "ade-user")]), [])
        # (a) a file-only pin cannot authorize a symlink sweep
        self.assertEqual(_codes(_goal(), _pa(allowed_kinds=["file"]), ledger_dests=[row]), ["kind_not_allowed"])
        # (b) a row recorded for a domain outside allowed_domains
        self.assertEqual(_codes(_goal(), both, ledger_dests=[(dest, PURE_OWNER, "other")]), ["domain_not_allowed"])
        self.assertEqual(_codes(_goal(), both, ledger_dests=[(dest, PURE_OWNER, "")]), ["domain_not_allowed"])  # fail closed
        # and both defects, plus the path rules, still apply independently
        codes = _codes(_goal(), _pa(allowed_kinds=["file"]), ledger_dests=[(f"{H}/Documents/x", "someoneelse", "other")])
        self.assertEqual(sorted(codes), ["dest_not_allowlisted", "domain_not_allowed", "kind_not_allowed", "owner_mismatch"])

    def test_pending_claims_are_a_present_write_bounded_like_one(self) -> None:
        """Reconciliation RESTORES a claimed leaf: it is a PRESENT write, so a removal-only prefix never authorizes it."""
        both = _pa(allowed_kinds=["file", "symlink"])
        ok = f"{H}/.config/ade-capsule/x"
        for kind in ("reg", "symlink", "managed_gen_symlink"):
            self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(ok, PURE_OWNER, "ade-user", kind)]), [], kind)
        self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(ok, "", "ade-user", "reg")]), [])
        out = f"{H}/Documents/x"
        floor = f"{H}/.ssh/authorized_keys"
        removal_only = f"{H}/.claude/skills/legacy-ade/x"
        self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(out, PURE_OWNER, "ade-user", "reg")]), ["dest_not_allowlisted"])
        self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(floor, PURE_OWNER, "ade-user", "reg")]), ["dest_privileged_home_path"])
        self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(removal_only, PURE_OWNER, "ade-user", "reg")]), ["dest_absent_only"])
        self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(ok, "someoneelse", "ade-user", "reg")]), ["owner_mismatch"])
        self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(ok, PURE_OWNER, "other", "reg")]), ["domain_not_allowed"])
        self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(ok, PURE_OWNER, "", "reg")]), ["domain_not_allowed"])
        # the claim's kind must be allowed, and a missing or unknown kind fails closed
        self.assertEqual(_codes(_goal(), _pa(allowed_kinds=["file"]), claim_dests=[_claim(ok, PURE_OWNER, "ade-user", "symlink")]), ["kind_not_allowed"])
        self.assertEqual(_codes(_goal(), _pa(allowed_kinds=["symlink"]), claim_dests=[_claim(ok, PURE_OWNER, "ade-user", "reg")]), ["kind_not_allowed"])
        for bad in ("", None, "dir"):
            self.assertEqual(_codes(_goal(), both, claim_dests=[_claim(ok, PURE_OWNER, "ade-user", bad)]), ["kind_not_allowed"], bad)

    def test_a_claims_actual_entry_kind_is_bounded_independently_of_its_recorded_kind(self) -> None:
        """Round 7 (Astra High #1): recovery renames whatever `entry` IS back into the home, so the ACTUAL kind must be allowed
        too; a `reg` slot whose entry is a symlink (or the reverse) is refused whichever kind the pin allows."""
        ok = f"{H}/.config/ade-capsule/x"
        both = _pa(allowed_kinds=["file", "symlink"])
        file_only = _pa(allowed_kinds=["file"])
        link_only = _pa(allowed_kinds=["symlink"])
        row = lambda kind, entry: (ok, PURE_OWNER, "ade-user", kind, entry)  # noqa: E731
        # recorded `reg`, actual symlink: a file-only pin must refuse (the recorded kind alone would have passed)
        self.assertEqual(_codes(_goal(), file_only, claim_dests=[row("reg", "symlink")]), ["kind_not_allowed"])
        # recorded `symlink`, actual regular file: a symlink-only pin must refuse
        self.assertEqual(_codes(_goal(), link_only, claim_dests=[row("symlink", "file")]), ["kind_not_allowed"])
        self.assertEqual(_codes(_goal(), link_only, claim_dests=[row("managed_gen_symlink", "file")]), ["kind_not_allowed"])
        # matching kinds are fine; a pin allowing both accepts a mismatched pair (nothing outside the pin is restored)
        self.assertEqual(_codes(_goal(), file_only, claim_dests=[row("reg", "file")]), [])
        self.assertEqual(_codes(_goal(), link_only, claim_dests=[row("symlink", "symlink")]), [])
        self.assertEqual(_codes(_goal(), both, claim_dests=[row("reg", "symlink")]), [])
        # a missing, unknown or 4-tuple (no entry kind) row fails closed
        for bad in ("", None, "dir", "fifo"):
            self.assertEqual(_codes(_goal(), both, claim_dests=[row("reg", bad)]), ["kind_not_allowed"], bad)
        self.assertEqual(_codes(_goal(), both, claim_dests=[(ok, PURE_OWNER, "ade-user", "reg")]), ["kind_not_allowed"])

    def test_bounds_only_evaluation_needs_no_goal_but_never_accepts_a_missing_one_alone(self) -> None:
        both = _pa(allowed_kinds=["file", "symlink"])
        self.assertEqual(_codes(None, both, ledger_dests=[]), [])
        self.assertEqual(_codes(None, both, claim_dests=[]), [])
        self.assertEqual(_codes(None, both, claim_dests=[_claim(f"{H}/Documents/x", PURE_OWNER, "ade-user", "reg")]), ["dest_not_allowlisted"])
        self.assertEqual(_codes(None, both), ["goal_malformed"])

    def test_owner_and_symlink_target_rules(self) -> None:
        self.assertEqual(_codes(_goal(file={f"{H}/.config/ade-capsule/x": _file(owner="someoneelse")})), ["owner_mismatch"])
        link = {"state": "present", "bundle": "b", "owner": PURE_OWNER, "group": "staff", "conflict_policy": "refuse",
                "target": {"dev_path": "/Users/pilotuser/src/checkout"}}
        self.assertEqual(_codes(_goal(symlink={f"{H}/.claude/skills/steps": link})), ["symlink_dev_path_target"])

    def test_link_writer_glob_and_root_escape(self) -> None:
        ok = {"state": "present", "writer": "third-party"}
        # a bare `<dir>/*` (no stem) is not a valid link-writer key at all
        for key in (f"{H}/*", f"{H}/.claude/skills/*", f"{H}/.config/*"):
            self.assertEqual(_codes(_goal(**{"link-writer": {key: ok}})), ["goal_malformed"], key)
        for key in (f"{H}/.claude/skills/pa*", f"{H}/.claude/skills/s*",
                    f"{H}/.config/ade-capsule*", f"{H}/.config/ade*"):
            self.assertEqual(_codes(_goal(**{"link-writer": {key: ok}})), ["link_writer_escape"], key)
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/.ssh/id*": ok}})), ["dest_privileged_home_path"])
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/.config/g*": ok}})), ["dest_privileged_home_path"])
        self.assertEqual(_codes(_goal(**{"link-writer": {"/Users/other/x*": ok}})), ["dest_outside_owner_home"])
        for key in (f"{H}/.claude/skills/paseo*", f"{H}/.claude/skills/paseo-x*"):
            self.assertEqual(_codes(_goal(**{"link-writer": {key: ok}})), [], key)
        # only a WRITER pattern covers a link-writer: an owned-prefix subtree is not a writer reservation
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/.config/ade-capsule/sub*": ok}})), ["link_writer_escape"])
        # a non-glob link-writer key is an exact reservation, covered only by a writer pattern as well
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/Documents/x": ok}})), ["link_writer_escape"])

    def test_host_trust_and_schema_gates(self) -> None:
        goal = _goal(file={f"{H}/.config/ade-capsule/x": _file()})
        self.assertEqual(_codes(goal, host_id="other-host"), ["host_id_mismatch"])
        self.assertEqual(_codes(goal, host_key="ed25519:" + "0" * 64), ["goal_host_mismatch"])
        self.assertEqual(_codes(goal, host_key=HOST_KEY), [])
        old = copy.deepcopy(goal)
        self.assertEqual(_codes(goal, baseline_goal_doc=old), [])
        goal["domains"]["device-trust"]["entries"]["advisor-key"]["ed25519:" + "9" * 64] = {"role": "owner", "state": "present"}
        self.assertEqual(_codes(goal, baseline_goal_doc=old), ["device_trust_changed"])
        goal["domains"].pop("device-trust")
        self.assertEqual(_codes(goal), ["trust_domain_missing"])
        v10 = _goal(file={f"{H}/.config/ade-capsule/x": _file()})
        v10["schema_version"] = 10
        self.assertIn("goal_not_v11", _codes(v10))
        self.assertEqual(_codes(_goal(file={f"{H}/.config/ade-capsule/x": _file()}), pw_dir_resolver=_resolver({})), ["owner_home_unresolved"])
        for bad_home in ("/", "/Users", "/home", "relative/home", "/Users/pilotuser/../x", "/opt/tendcf", "/private/etc/tendcf/home"):
            self.assertEqual(
                _codes(_goal(file={f"{H}/.config/ade-capsule/x": _file()}), pw_dir_resolver=_resolver({PURE_OWNER: bad_home})),
                ["owner_home_unresolved"],
                bad_home,
            )

    def test_garbage_never_raises_and_findings_are_bounded(self) -> None:
        for goal in (None, [], "x", {}, {"schema_version": 11}, {"schema_version": 11, "domains": []}):
            self.assertTrue(_codes(goal))
        weird = _goal(file={f"{H}/.config/ade-capsule/x": "not-an-object"})
        self.assertIn("goal_malformed", _codes(weird))
        weird = _goal(file={f"{H}/.config/ade-capsule/x": _file()})
        weird["domains"]["ade-user"]["entries"]["file"] = []
        self.assertIn("goal_malformed", _codes(weird))
        huge = _goal(file={f"{H}/Documents/{'d' * 300}{i}": _file() for i in range(500)})
        out = VC.validate_goal_against_pilot_allowlist(
            huge, _pa(), host_id=HOST_ID, pw_dir_resolver=_resolver({PURE_OWNER: PURE_HOME})
        )
        self.assertEqual(len(out), VC.PILOT_MAX_VIOLATIONS)
        for v in out:
            self.assertLessEqual(len(v.where), VC.PILOT_MAX_DETAIL_CHARS)
            self.assertLessEqual(len(v.detail), VC.PILOT_MAX_DETAIL_CHARS)
            self.assertEqual(set(v.to_doc()), {"code", "where", "detail"})

    def test_not_a_pilot_allowlist_is_refused(self) -> None:
        out = VC.validate_goal_against_pilot_allowlist({}, {"host_id": "x"}, host_id=HOST_ID)
        self.assertEqual([v.code for v in out], ["allowlist_invalid"])


# ---------------------------------------------------------------------------
# 3. Device config round-trip
# ---------------------------------------------------------------------------


class _PilotDeviceCase(unittest.TestCase):
    """A committed v11 device whose `config.txt` lives in a private temp home that the pinned owner resolves to."""

    def setUp(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("the pilot lifecycle needs a non-root owner_user")
        self.td, self.root = _tmp_root()
        self.addCleanup(self.td.cleanup)
        self.home = self.root / "home"
        self.anchor_dir = self.root / "anchor_domain"
        self.anchor_dir.mkdir(mode=0o700)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(_env())
        for seam in ("_default_pw_dir_resolver", "_pilot_default_pw_dir_resolver"):
            stack.enter_context(
                mock.patch.object(_DV, seam, lambda name: os.fspath(self.home) if name == CUR_USER else None)
            )
        # `ordinary` classification needs the REAL /Users/<u> or /home/<u> home; the N2/N6 suites pin it the same way.
        stack.enter_context(mock.patch.object(_DV._AE, "analyze_diff_classes", return_value=("ordinary", {"ordinary"})))

    def pa(self, **over: Any) -> Any:
        doc = {
            "host_id": HOST_ID,
            "owner_user": CUR_USER,
            "allowed_domains": ["dotfiles"],
            "allowed_kinds": ["file"],
            "allowed_dest_prefixes": ["config.txt"],
        }
        doc.update(over)
        return VC.PilotAllowlist.from_doc(doc)

    def device(self, pa: Any | None, **flags: bool) -> Any:
        extra: dict[str, Any] = dict(flags)
        if pa is not None:
            extra["pilot_allowlist"] = pa
        return _Device(self.root, anchor=self.anchor_dir / "anchor.json", flags=extra, same_fs=True)

    def release(
        self, dev: Any, name: str, version: int, *, files: dict[str, bytes | None] | None = None, policy: str = "refuse",
        trust: Any | None = None, **kinds: Any,
    ) -> Path:
        blobs: dict[str, bytes] = {}
        entries: dict[str, Any] = {}
        for path, content in (files or {}).items():
            if content is None:
                entries[path] = {"state": "absent"}
                continue
            sha = _H._sha256_pref(content)
            blobs[sha] = content
            entries[path] = {
                "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "mode": "0644",
                "conflict_policy": policy, "content": {"blob": {"sha256": sha, "size_bytes": len(content)}},
            }
        goal = _H._build_v11_goal(policy_tar_bytes=dev.pol, files=entries or None, **kinds)
        # the pilot never changes the trust root: carry the SAME device-trust domain as the committed generation
        goal["domains"]["device-trust"] = copy.deepcopy(dev.goal(b"x")["domains"]["device-trust"])
        if trust is not None:
            trust(goal["domains"]["device-trust"])  # a SIGNED release that changes the trust root (must be refused)
        rel = self.root / name
        _H._write_v11_release_dir(
            rel, kr=dev.kr, version=version, host_id=HOST_ID, policy_tar_bytes=dev.pol, goal_doc=goal, blobs=blobs
        )
        return rel

    def world(self, dev: Any) -> dict[str, dict[str, tuple[Any, ...]]]:
        """Byte-exact snapshot of EVERYTHING a refusal could touch: the state dir (incl. `<state>/lock`, `staging/`,
        `quarantine/`, `rejects/`), the home, the anchor directory and the whole private root, which holds the release
        directories, `projection_out.parent` and `policy_out.parent`."""
        return {
            "state": _snapshot(dev.state),
            "home": _snapshot(self.home),
            "anchor": _snapshot(self.anchor_dir),
            "root": _snapshot(self.root),
            "lock_present": {"lock": (os.path.lexists(dev.state / "lock"),)},
        }

    def cold(self, dev: Any) -> None:
        """A cold `state_dir`: the fresh missing `<state>/lock` a refusing path must never create or `fchmod`."""
        with contextlib.suppress(FileNotFoundError):
            os.unlink(dev.state / "lock")
        self.assertFalse(os.path.lexists(dev.state / "lock"))

    def plant_abandoned_staging(self, dev: Any) -> None:
        """An abandoned unpack slot a mutating path would reclaim: it must survive every refusal untouched."""
        slot = dev.state / "staging" / ABANDONED_SLOT
        slot.mkdir(parents=True, mode=0o700, exist_ok=True)
        (slot / "leftover.bin").write_bytes(b"abandoned\n")
        os.chmod(dev.state / "staging", 0o700)

    @contextlib.contextmanager
    def no_durable_machinery(self) -> Any:
        """Fail loudly if a pilot refusal reaches the exclusive state lock, the output locks or the staging cleanup."""
        def boom(name: str) -> Any:
            def _f(*a: Any, **k: Any) -> Any:
                raise AssertionError(f"{name} was reached before the pilot refusal")
            return _f
        with contextlib.ExitStack() as st:
            for name in ("_acquire_state_lock", "_acquire_output_locks", "_cleanup_abandoned_staging"):
                st.enter_context(mock.patch.object(_DV, name, boom(name)))
            yield

    def kw(self, **extra: Any) -> dict[str, Any]:
        return dict({"allow_same_fs_anchor": True, "now": NOW}, **extra)


class TestPilotDeviceConfig(_PilotDeviceCase):
    def test_config_round_trips_and_is_absent_when_unset(self) -> None:
        plain = self.device(None)
        cfg_doc = json.loads((plain.state / "device-config.json").read_text())
        self.assertNotIn("pilot_allowlist", cfg_doc)
        self.assertIsNone(_DV._load_device_config(plain.state).pilot_allowlist)

    def test_init_pins_reloads_and_reports(self) -> None:
        dev = self.device(self.pa())
        cfg_doc = json.loads((dev.state / "device-config.json").read_text())
        self.assertEqual(cfg_doc["pilot_allowlist"], self.pa().to_dict())
        self.assertEqual(_DV._load_device_config(dev.state).pilot_allowlist, self.pa())

    def test_reload_refuses_tampered_or_mismatched_pins(self) -> None:
        dev = self.device(self.pa())
        good = self.pa().to_dict()
        for bad in (
            dict(good, host_id="some-other-host"),
            dict(good, owner_user="root"),
            dict(good, allowed_dest_prefixes=[".ssh"]),
            dict(good, extra=1),
            "text",
            [],
        ):
            dev.rewrite_config(pilot_allowlist=bad)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV._load_device_config(dev.state)
            self.assertEqual(cm.exception.code, "integrity_error")
        dev.rewrite_config(pilot_allowlist=good, max_schema_version=10)
        with self.assertRaises(_DV.DeviceValidateError):
            _DV._load_device_config(dev.state)

    def test_init_refuses_a_pin_that_needs_v11_or_names_another_host(self) -> None:
        for kw in ({"max_schema_version": 10}, {"host_id": "other-host"}):
            with self.subTest(kw=kw):
                kr = _H._make_tuf_keyring()
                args: dict[str, Any] = dict(
                    bootstrap_root_bytes=kr["root_v1"], host_id=HOST_ID, host_key=HOST_KEY, max_schema_version=11,
                    expected_supervisor="launchd", bootstrap_owner_keys=(_U1.OWNER_KEY,), now=NOW,
                    rollback_anchor_path=self.anchor_dir / "a2.json", pilot_allowlist=self.pa(),
                )
                args.update(kw)
                state = self.root / "state-x"
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.init_device_state(state, **args)
                self.assertEqual(cm.exception.exit_code, _DV.EXIT_USAGE)
                self.assertFalse(state.exists() and any(state.iterdir()))

    def test_cli_pilot_allowlist_reader_is_bounded_and_strict(self) -> None:
        good = self.root / "pa.json"
        good.write_bytes(json.dumps(self.pa().to_dict()).encode())
        self.assertEqual(_DV._read_cli_pilot_allowlist(good), self.pa())
        self.assertIsNone(_DV._read_cli_pilot_allowlist(None))
        bad = self.root / "bad.json"
        bad.write_bytes(b'{"host_id": "x"}')
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV._read_cli_pilot_allowlist(bad)
        self.assertEqual(cm.exception.code, "usage_error")
        big = self.root / "big.json"
        big.write_bytes(b" " * (VC.PILOT_MAX_ALLOWLIST_BYTES + 10))
        with self.assertRaises(_DV.DeviceValidateError):
            _DV._read_cli_pilot_allowlist(big)
        link = self.root / "link.json"
        link.symlink_to(good)
        with self.assertRaises(_DV.DeviceValidateError):
            _DV._read_cli_pilot_allowlist(link)


# ---------------------------------------------------------------------------
# 4. Device lifecycle and refusals
# ---------------------------------------------------------------------------


class TestPilotLifecycle(_PilotDeviceCase):
    def test_install_update_and_signed_absent_removal_pass_under_the_pin(self) -> None:
        dev = self.device(self.pa())  # init -> propose -> accept -> apply-user, all pinned
        self.assertEqual(dev.dest.read_bytes(), dev.content_v1)
        self.assertEqual(dev.doctor()["status"], "ok")
        # content-only update
        rel2 = self.release(dev, "rel2", 2, files={os.fspath(dev.dest): b"line1\nline2\nline3\n"}, policy="overwrite")
        prop2 = _DV.propose_release(dev.state, release_source=rel2, **self.kw())
        res2 = _DV.accept_release(
            dev.state, release_source=rel2, record_bytes=_per_change_record(prop2, seq=2, briefing=True), **self.kw()
        )
        self.assertEqual(res2["decision"], "applied", res2)
        dev.apply()
        self.assertEqual(dev.dest.read_bytes(), b"line1\nline2\nline3\n")
        # signed `state: absent` removal of the same in-scope path
        rel3 = self.release(dev, "rel3", 3, files={os.fspath(dev.dest): None})
        prop3 = _DV.propose_release(dev.state, release_source=rel3, **self.kw())
        res3 = _DV.accept_release(
            dev.state, release_source=rel3, record_bytes=_per_change_record(prop3, seq=3, briefing=True), **self.kw()
        )
        self.assertEqual(res3["decision"], "applied", res3)
        dev.apply()
        self.assertFalse(dev.dest.exists())
        self.assertEqual(dev.doctor()["status"], "ok")

    def test_preview_run_and_dry_run_push_pass_for_in_scope_state(self) -> None:
        dev = self.device(self.pa())
        rel2 = dev.release2()
        prev = _DV.preview_release(dev.state, release_source=rel2, **self.kw())
        self.assertIsNone(prev["nonce"])
        marker = self.root / "converge-ran.marker"  # inside the private fixture root, never outside it
        rc, rep = _DV.run_converge(
            dev.state, projection_out=self.root / "proj.json", verified_policy_env_contract=True, allow_same_fs_anchor=True,
            command=[sys.executable, "-I", "-S", "-c", "import sys; open(sys.argv[1], 'w').write('ran')", os.fspath(marker)],
        )
        self.assertEqual(rc, 0, rep)
        # `locked_skip` also returns 0: only the marker proves the command really ran
        self.assertNotEqual(rep.get("status"), "locked_skip", rep)
        self.assertTrue(marker.exists(), f"the pinned run never executed its command: {rep}")

    def test_status_quo_is_unchanged_for_an_unpinned_device(self) -> None:
        dev = self.device(None)
        outside = self.release(dev, "relx", 2, files={os.fspath(self.home / "elsewhere.txt"): b"x\n"})
        prop = _DV.propose_release(dev.state, release_source=outside, **self.kw())
        self.assertIsNotNone(prop["nonce"])


class TestPilotRefusals(_PilotDeviceCase):
    """Every entry point refuses an out-of-scope release with the typed code and ZERO durable writes."""

    def out_of_scope_releases(self, dev: Any) -> dict[str, Path]:
        home = self.home
        return {
            "dest_not_allowlisted": self.release(dev, "r-out", 2, files={os.fspath(home / "elsewhere.txt"): b"x\n"}),
            "case_variant_e9": self.release(dev, "r-e9", 3, files={os.fspath(home / ".SSH" / "authorized_keys"): b"x\n"}),
            "absent_outside": self.release(dev, "r-abs", 4, files={os.fspath(home / "elsewhere.txt"): None}),
            "outside_home": self.release(dev, "r-home", 5, files={os.fspath(self.root / "outside.txt"): b"x\n"}),
            "kind": self.release(
                dev, "r-kind", 6,
                symlinks={os.fspath(home / "config.txt.lnk"): {"state": "absent"}},
            ),
            "link_writer": self.release(
                dev, "r-lw", 7, link_writers={os.fspath(home / "conf*"): {"state": "present", "writer": "third-party"}}
            ),
        }

    def assertPilotRefusal(self, call: Any, dev: Any, before: Any) -> None:
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            call()
        self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
        self.assertTrue(cm.exception.details["pilot_allowlist_violations"])
        self.assertLessEqual(len(cm.exception.details["pilot_allowlist_violations"]), VC.PILOT_MAX_VIOLATIONS)
        self.assertEqual(self.world(dev), before, "a refusal wrote bytes")

    def test_preview_propose_and_push_refuse_every_out_of_scope_release_with_zero_writes(self) -> None:
        dev = self.device(self.pa())
        for label, rel in self.out_of_scope_releases(dev).items():
            before = self.world(dev)
            with self.subTest(label=label):
                self.assertPilotRefusal(lambda rel=rel: _DV.preview_release(dev.state, release_source=rel, **self.kw()), dev, before)
                self.assertPilotRefusal(lambda rel=rel: _DV.propose_release(dev.state, release_source=rel, **self.kw()), dev, before)
                self.assertPilotRefusal(
                    lambda rel=rel: _DV.verify_and_apply_release(
                        dev.state, release_source=rel, dry_run=True, projection_out=self.root / "proj.json", **self.kw()
                    ),
                    dev,
                    before,
                )
                # push-only `apply` (not a dry run) is refused outright on a pinned device, with zero writes as well
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.verify_and_apply_release(
                        dev.state, release_source=rel, dry_run=False, projection_out=self.root / "proj.json", **self.kw()
                    )
                self.assertEqual(cm.exception.code, "consent_required")
                self.assertEqual(self.world(dev), before, "push-only apply wrote bytes")
                self.assertFalse((self.root / "proj.json").exists())

    def test_the_locked_recheck_refuses_even_with_the_preflight_bypassed(self) -> None:
        dev = self.device(self.pa())
        rel = self.out_of_scope_releases(dev)["dest_not_allowlisted"]
        before = self.world(dev)
        # bypass EVERY pre-lock layer (unverified preflight, read-only verified preflight, locked pre-cleanup gate): the
        # verification under the exclusive lock must still refuse on its own (the lock file already exists on this device)
        with contextlib.ExitStack() as bypass:
            bypass.enter_context(mock.patch.object(_DV, "_pilot_preflight_staged_release", return_value=None))
            bypass.enter_context(mock.patch.object(_DV, "_pinned_display_preflight_readonly", return_value=None))
            bypass.enter_context(mock.patch.object(_DV, "_pinned_display_decide_if_pinned", return_value=None))
            self.assertPilotRefusal(lambda: _DV.propose_release(dev.state, release_source=rel, **self.kw()), dev, before)
            self.assertPilotRefusal(
                lambda: _DV.verify_and_apply_release(dev.state, release_source=rel, dry_run=True, **self.kw()), dev, before
            )

    def test_accept_and_hold_paths_refuse_a_release_proposed_before_the_pin(self) -> None:
        dev = self.device(None)
        rels = self.out_of_scope_releases(dev)
        prop = _DV.propose_release(dev.state, release_source=rels["dest_not_allowlisted"], **self.kw())
        before_cfg = _DV._load_device_config(dev.state)
        dev.rewrite_config(pilot_allowlist=self.pa().to_dict())
        self.assertNotEqual(before_cfg.pilot_allowlist, _DV._load_device_config(dev.state).pilot_allowlist)
        rel = rels["dest_not_allowlisted"]
        before = self.world(dev)
        record = _per_change_record(prop, seq=2, briefing=True)
        self.assertPilotRefusal(lambda: _DV.accept_release(dev.state, release_source=rel, record_bytes=record, **self.kw()), dev, before)
        self.assertPilotRefusal(lambda: _DV.render_hold_briefing_for_device(dev.state, release_source=rel, **self.kw()), dev, before)
        self.assertPilotRefusal(
            lambda: _DV.confirm_hold_display_for_device(
                dev.state, release_source=rel, briefing_sha256="sha256:" + "0" * 64, hold_id="h-1", **self.kw()
            ),
            dev,
            before,
        )
        self.assertPilotRefusal(
            lambda: _DV.complete_hold_for_device(dev.state, release_source=rel, hold_id="h-1", **self.kw()), dev, before
        )

    def test_a_reject_verdict_stays_allowed_for_an_out_of_scope_release(self) -> None:
        dev = self.device(None)
        rel = self.out_of_scope_releases(dev)["dest_not_allowlisted"]
        prop = _DV.propose_release(dev.state, release_source=rel, **self.kw())
        dev.rewrite_config(pilot_allowlist=self.pa().to_dict())
        record = _per_change_record(prop, seq=2, briefing=False, verdict="reject", refused=["dotfiles"])
        res = _DV.accept_release(dev.state, release_source=rel, record_bytes=record, **self.kw())
        self.assertEqual(res.get("decision"), "rejected", res)
        # the exemption is for reject records only: the SAME release with an accept record is still refused
        prop2 = dict(prop)
        before = self.world(dev)
        self.assertPilotRefusal(
            lambda: _DV.accept_release(
                dev.state, release_source=rel, record_bytes=_per_change_record(prop2, seq=3, briefing=True), **self.kw()
            ),
            dev,
            before,
        )

    def test_a_generation_accepted_before_the_pin_never_actuates_or_converges(self) -> None:
        dev = self.device(None)
        rel2 = dev.release2()
        prop2 = _DV.propose_release(dev.state, release_source=rel2, **self.kw())
        _DV.accept_release(
            dev.state, release_source=rel2, record_bytes=_per_change_record(prop2, seq=2, briefing=True), **self.kw()
        )
        # pin an allowlist that does NOT cover the active generation's destination
        dev.rewrite_config(pilot_allowlist=self.pa(allowed_dest_prefixes=["other.txt"]).to_dict())
        before = self.world(dev)
        self.assertPilotRefusal(lambda: dev.apply(), dev, before)
        self.assertPilotRefusal(
            lambda: _DV.run_converge(
                dev.state, projection_out=self.root / "proj.json", command=[sys.executable, "-I", "-S", "-c", "pass"], verified_policy_env_contract=True, allow_same_fs_anchor=True
            ),
            dev,
            before,
        )
        self.assertFalse((self.root / "proj.json").exists())
        # doctor reports it as a typed INTEGRITY-class finding (an owner could still accept a change under per-change consent,
        # so "needs-owner" would present the wrong resolution), read-only
        rep = dev.doctor()
        self.assertEqual(self.world(dev), before, "doctor wrote bytes")
        kinds = [f.get("kind") for f in rep.get("consent_findings", [])] or [
            f.get("kind") for f in rep.get("findings", [])
        ]
        self.assertIn("pilot_allowlist_violation", kinds, rep)
        self.assertEqual(rep["halt_status"], "integrity", rep)
        self.assertNotEqual(rep["status"], "ok")

    def test_actuation_runs_only_as_the_pinned_non_root_owner(self) -> None:
        dev = self.device(self.pa())
        before = self.world(dev)
        with mock.patch.object(_DV, "_pilot_effective_user_name", return_value="someoneelse"):
            self.assertPilotRefusal(lambda: dev.apply(), dev, before)
            self.assertPilotRefusal(
                lambda: _DV.run_converge(
                    dev.state, projection_out=self.root / "proj.json", command=[sys.executable, "-I", "-S", "-c", "pass"], verified_policy_env_contract=True, allow_same_fs_anchor=True
                ),
                dev,
                before,
            )
        cfg = _DV._load_device_config(dev.state)
        with mock.patch.object(_DV.os, "geteuid", return_value=0), mock.patch.object(
            _DV, "_pilot_effective_user_name", return_value=CUR_USER
        ):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV._require_pilot_effective_user(cfg, what="test")
            self.assertEqual(cm.exception.code, "pilot_allowlist_violation")
        _DV._require_pilot_effective_user(None, what="unpinned")

    def test_wrong_host_or_owner_pin_is_refused_everywhere(self) -> None:
        dev = self.device(self.pa())
        for over in ({"owner_user": "nobodyelse"},):
            dev.rewrite_config(pilot_allowlist=self.pa(**over).to_dict())
            rel2 = dev.release2()
            before = self.world(dev)
            with self.subTest(over=over):
                self.assertPilotRefusal(lambda: dev.apply(), dev, before)
                self.assertPilotRefusal(
                    lambda rel2=rel2: _DV.verify_and_apply_release(dev.state, release_source=rel2, dry_run=True, **self.kw()),
                    dev,
                    before,
                )

    def test_pin_survives_other_flags_and_the_pilot_code_classifies_as_an_integrity_halt(self) -> None:
        dev = self.device(self.pa(), disallow_standing_grants=True, require_briefing_sha256=True, require_complete_display=True)
        cfg = _DV._load_device_config(dev.state)
        self.assertTrue(cfg.disallow_standing_grants and cfg.require_briefing_sha256 and cfg.require_complete_display)
        self.assertEqual(cfg.pilot_allowlist, self.pa())
        self.assertIn("pilot_allowlist_violation", _U1._V11S4._DOCTOR_INTEGRITY_CODES)
        self.assertNotIn("pilot_allowlist_violation", _U1._V11S4._DOCTOR_OWNER_CODES)
        self.assertEqual(_U1._V11S4.classify_doctor_finding_code("pilot_allowlist_violation"), "integrity")
        self.assertIn("pilot_allowlist_violation", _DV._REJECTION_LOG_EXEMPT_CODES)


# ---------------------------------------------------------------------------
# 5. Round 2: three disjoint lists (owned / writer / removal-only), hardening, bounds
# ---------------------------------------------------------------------------


def _link(**extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "state": "present", "bundle": "b", "owner": PURE_OWNER, "group": "staff", "conflict_policy": "refuse",
        "target": {"tree": "steps", "relpath": "x"},
    }
    body.update(extra)
    return body


WRITER_OK = {"state": "present", "writer": "third-party"}


class TestPilotThreeLists(unittest.TestCase):
    def test_a_writer_glob_never_covers_a_managed_file_or_symlink(self) -> None:
        """A goal that omits the `paseo*` link-writer cannot place a managed leaf at `paseo-foo` or below it."""
        for rel in (".claude/skills/paseo-foo", ".claude/skills/paseo-foo/a/b", ".claude/skills/paseo", ".claude/skills/paseox/y"):
            for label, kind, body in (
                ("file", "file", _file()),
                ("symlink", "symlink", _link()),
                ("absent file", "file", {"state": "absent"}),
                ("absent symlink", "symlink", {"state": "absent"}),
            ):
                with self.subTest(rel=rel, label=label):
                    self.assertEqual(_codes(_goal(**{kind: {f"{H}/{rel}": body}})), ["dest_not_allowlisted"])
        # the reservation itself (the one thing the writer pattern covers) stays in scope
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/.claude/skills/paseo*": WRITER_OK}})), [])
        # ... and it covers ONLY link-writers: the same key space is closed to a managed leaf even next to a reservation
        mixed = _goal(**{"link-writer": {f"{H}/.claude/skills/paseo*": WRITER_OK}, "file": {f"{H}/.claude/skills/paseo-foo": _file()}})
        self.assertEqual(_codes(mixed), ["dest_not_allowlisted"])

    def test_removal_only_paths_accept_only_state_absent(self) -> None:
        legacy = f"{H}/.claude/skills/legacy-ade"
        for kind in ("file", "symlink"):
            self.assertEqual(_codes(_goal(**{kind: {legacy: {"state": "absent"}}})), [], kind)
            self.assertEqual(_codes(_goal(**{kind: {legacy + "/sub": {"state": "absent"}}})), [], kind)
        self.assertEqual(_codes(_goal(file={legacy: _file()})), ["dest_absent_only"])
        self.assertEqual(_codes(_goal(file={legacy + "/sub": _file()})), ["dest_absent_only"])
        self.assertEqual(_codes(_goal(symlink={legacy: _link()})), ["dest_absent_only"])
        # a link-writer reservation can never ride on a removal-only path
        for key in (legacy, legacy + "*", f"{H}/.claude/skills/legacy*", legacy + "/x*"):
            self.assertEqual(_codes(_goal(**{"link-writer": {key: WRITER_OK}})), ["link_writer_escape"], key)
        # an owned (present-capable) path is still a normal destination
        self.assertEqual(_codes(_goal(file={f"{H}/.config/ade-capsule/x": _file()})), [])

    def test_overlap_between_the_three_lists_is_refused(self) -> None:
        refused = {
            "absent == owned": {"allowed_absent_prefixes": [".config/ade-capsule"]},
            "absent below owned": {"allowed_absent_prefixes": [".config/ade-capsule/old"]},
            "owned below absent": {"allowed_dest_prefixes": [".claude/skills/legacy-ade/live", ".config/ade-capsule"]},
            "absent case variant of owned": {"allowed_absent_prefixes": [".Config/ADE-Capsule"]},
            "writer covers an owned leaf": {"allowed_dest_prefixes": [".claude/skills/paseo-foo", ".config/ade-capsule"]},
            "writer covers an absent leaf": {"allowed_absent_prefixes": [".claude/skills/paseo-old"]},
            "owned directory holds the writer glob": {"allowed_dest_prefixes": [".claude/skills", ".config/ade-capsule"]},
            "nested writers": {"allowed_writer_patterns": [".claude/skills/paseo*", ".claude/skills/paseo-x*"]},
            "case-variant writers": {"allowed_writer_patterns": [".claude/skills/PASEO*", ".claude/skills/paseo*"]},
        }
        for label, over in refused.items():
            with self.subTest(label), self.assertRaises(ValueError):
                _pa(**over)
        # disjoint lists are fine, and the optional lists round-trip canonically
        ok = _pa(allowed_writer_patterns=[".claude/skills/paseo*", ".claude/skills/zeta*"])
        self.assertEqual(VC.PilotAllowlist.from_doc(ok.to_dict()), ok)

    def test_every_construction_path_enforces_the_cross_list_rules(self) -> None:
        with self.assertRaises(ValueError):
            VC.PilotAllowlist(
                host_id=HOST_ID, owner_user=PURE_OWNER, allowed_domains=("ade-user",), allowed_kinds=("file",),
                allowed_dest_prefixes=(".config/ade",), allowed_absent_prefixes=(".config/ade/old",),
            )
        with self.assertRaises(ValueError):
            VC.PilotAllowlist(
                host_id=HOST_ID, owner_user=PURE_OWNER, allowed_domains=("ade-user",), allowed_kinds=("file",),
                allowed_dest_prefixes=(".claude/skills/paseo-a",), allowed_writer_patterns=(".claude/skills/paseo*",),
            )
        raw = json.dumps(_pa_doc(allowed_absent_prefixes=[".config/ade-capsule/old"]), sort_keys=True).encode()
        with self.assertRaises(ValueError):
            VC.PilotAllowlist.from_json_bytes(raw)


class TestPilotGoalHardening(unittest.TestCase):
    def test_destination_paths_must_be_canonical_nfc_absolute(self) -> None:
        bad = (
            f"{H}/.config/ade-capsule/../x", f"{H}/.config/ade-capsule/./x", f"{H}//.config/ade-capsule/x",
            f"{H}/.config/ade-capsule/x/", "relative/x", "", "/", f"{H}/.config/ade-capsule/é", f"{H}/.config/ade-capsule/x\x00",
        )
        for key in bad:
            for kind, body in (("file", _file()), ("file", {"state": "absent"}), ("symlink", _link())):
                with self.subTest(key=key, kind=kind):
                    self.assertIn("goal_malformed", _codes(_goal(**{kind: {key: body}})))
        # NFC is the accepted form of the same name
        self.assertEqual(_codes(_goal(file={f"{H}/.config/ade-capsule/é": _file()})), [])

    def test_link_writer_keys_must_be_valid_single_trailing_globs(self) -> None:
        for key in (
            f"{H}/.claude/skills/paseo*a*", f"{H}/.claude/skills/*aseo*", f"{H}/.claude/skills/paseo**", f"{H}/.claude/skills/pa*/x",
            f"{H}/.claude/skills/../paseo*", f"{H}/.claude/skills//paseo*", f"{H}/.claude/skills/paseo*/", f"{H}/.claude/skills/paséo*",
            "relative/paseo*", "",
        ):
            with self.subTest(key=key):
                self.assertIn("goal_malformed", _codes(_goal(**{"link-writer": {key: WRITER_OK}})))

    def test_entry_state_and_symlink_target_shape_are_enforced(self) -> None:
        path = f"{H}/.config/ade-capsule/x"
        for state in (None, "", "Present", "present ", "removed", 1, True, [], {}):
            with self.subTest(state=state):
                body = _file()
                body["state"] = state
                self.assertIn("goal_malformed", _codes(_goal(file={path: body})))
        body = _file()
        del body["state"]
        self.assertIn("goal_malformed", _codes(_goal(file={path: body})))
        link_path = f"{H}/.claude/skills/steps"
        for target in (None, "steps", [], {}, {"tree": "steps"}, {"relpath": "x"}, {"tree": "steps", "relpath": "x", "extra": 1}):
            with self.subTest(target=target):
                self.assertIn("goal_malformed", _codes(_goal(symlink={link_path: _link(target=target)})))
        self.assertEqual(_codes(_goal(symlink={link_path: _link(target={"tree": "steps", "relpath": "x"})})), [])
        # a `dev_path` target keeps its own, specific refusal (E2)
        self.assertEqual(
            _codes(_goal(symlink={link_path: _link(target={"dev_path": f"{H}/src/checkout"})})), ["symlink_dev_path_target"]
        )

    def test_device_trust_is_compared_canonically_not_by_python_equality(self) -> None:
        goal = _goal(file={f"{H}/.config/ade-capsule/x": _file()})
        base = copy.deepcopy(goal)
        base["domains"]["device-trust"]["marker"] = True
        goal["domains"]["device-trust"]["marker"] = 1  # `True == 1` in Python, but they are different JSON values
        self.assertEqual(base["domains"]["device-trust"]["marker"], goal["domains"]["device-trust"]["marker"])
        self.assertEqual(_codes(goal, baseline_goal_doc=base), ["device_trust_changed"])
        goal["domains"]["device-trust"]["marker"] = True
        self.assertEqual(_codes(goal, baseline_goal_doc=base), [])
        # key order is not a difference; a changed or removed value is
        reordered = copy.deepcopy(goal)
        reordered["domains"]["device-trust"] = dict(reversed(list(goal["domains"]["device-trust"].items())))
        self.assertEqual(_codes(reordered, baseline_goal_doc=goal), [])
        base2 = copy.deepcopy(goal)
        base2["domains"].pop("device-trust")
        self.assertEqual(_codes(goal, baseline_goal_doc=base2), ["device_trust_changed"])


class TestPilotBounds(unittest.TestCase):
    def _many_domains(self, n: int) -> list[str]:
        return sorted(f"dom{i:02d}" for i in range(n))

    def test_the_domain_cap_holds_on_every_construction_path(self) -> None:
        ok = self._many_domains(VC.PILOT_MAX_DOMAINS)
        over = self._many_domains(VC.PILOT_MAX_DOMAINS + 1)
        self.assertEqual(len(VC.PilotAllowlist.from_doc(_pa_doc(allowed_domains=ok)).allowed_domains), VC.PILOT_MAX_DOMAINS)
        with self.assertRaises(ValueError):
            VC.PilotAllowlist.from_doc(_pa_doc(allowed_domains=over))
        with self.assertRaises(ValueError):
            VC.PilotAllowlist(
                host_id=HOST_ID, owner_user=PURE_OWNER, allowed_domains=tuple(over), allowed_kinds=("file",),
                allowed_dest_prefixes=(".config/ade",),
            )
        with self.assertRaises(ValueError):
            VC.PilotAllowlist.from_json_bytes(json.dumps(_pa_doc(allowed_domains=over)).encode())

    def test_the_canonical_byte_budget_holds_on_every_construction_path(self) -> None:
        deep = "/".join(["b" * 60] * 5)  # ~305 bytes per prefix, well under the 512-char entry cap
        big = [f"a{i:02d}/{deep}" for i in range(VC.PILOT_MAX_PREFIXES)]
        self.assertGreater(sum(len(x) for x in big), VC.PILOT_MAX_ALLOWLIST_BYTES)
        with self.assertRaises(ValueError):
            VC.PilotAllowlist.from_doc(_pa_doc(allowed_dest_prefixes=big, allowed_writer_patterns=[], allowed_absent_prefixes=[]))
        with self.assertRaises(ValueError):
            VC.PilotAllowlist(
                host_id=HOST_ID, owner_user=PURE_OWNER, allowed_domains=("ade-user",), allowed_kinds=("file",),
                allowed_dest_prefixes=tuple(sorted(big)),
            )
        with self.assertRaises(ValueError):
            VC.PilotAllowlist.from_json_bytes(json.dumps(_pa_doc(allowed_dest_prefixes=big)).encode())
        # the same budget counts the two optional lists: a document that fits only without them is refused with them
        half = big[:30]
        self.assertTrue(VC.PilotAllowlist.from_doc(_pa_doc(allowed_dest_prefixes=half, allowed_writer_patterns=[], allowed_absent_prefixes=[])))
        with self.assertRaises(ValueError):
            VC.PilotAllowlist.from_doc(
                _pa_doc(allowed_dest_prefixes=half, allowed_absent_prefixes=[f"z{i:02d}/{deep}" for i in range(30)], allowed_writer_patterns=[])
            )


def _pw(name: str, uid: int, home: str) -> Any:
    return pwd.struct_passwd((name, "x", uid, 20, "", home, "/bin/sh"))


class TestPilotStrictOwnerHomeResolver(unittest.TestCase):
    """The production resolver is the strict `v11_contract` one: UID floor, exact home, no shared / overlapping homes."""

    OWNER_HOME = "/Users/pilotx" if sys.platform == "darwin" else "/home/pilotx"
    FLOOR = 501 if sys.platform == "darwin" else 1000

    def resolve(self, entries: list[Any], owner: str = "pilotx") -> str | None:
        by_name = {e.pw_name: e for e in entries}

        def getpwnam(name: str) -> Any:
            if name not in by_name:
                raise KeyError(name)
            return by_name[name]

        with mock.patch.object(VC.pwd, "getpwnam", getpwnam), mock.patch.object(VC.pwd, "getpwall", lambda: list(entries)):
            return VC.default_os_pw_dir_resolver(owner)

    def test_a_unique_human_home_resolves(self) -> None:
        self.assertEqual(self.resolve([_pw("pilotx", self.FLOOR + 1, self.OWNER_HOME)]), self.OWNER_HOME)

    def test_a_shared_home_is_refused(self) -> None:
        entries = [_pw("pilotx", self.FLOOR + 1, self.OWNER_HOME), _pw("other", self.FLOOR + 2, self.OWNER_HOME)]
        self.assertIsNone(self.resolve(entries))
        nested = [_pw("pilotx", self.FLOOR + 1, self.OWNER_HOME), _pw("svc", self.FLOOR + 2, self.OWNER_HOME + "/sub")]
        self.assertIsNone(self.resolve(nested))

    def test_a_system_uid_below_the_floor_is_refused(self) -> None:
        self.assertIsNone(self.resolve([_pw("pilotx", self.FLOOR - 1, self.OWNER_HOME)]))
        self.assertIsNone(self.resolve([_pw("pilotx", 0, self.OWNER_HOME)]))

    def test_the_production_seam_delegates_to_the_strict_resolver_and_a_goal_check_uses_it(self) -> None:
        seen: list[str] = []

        def strict(owner: str) -> str | None:
            seen.append(owner)
            return None  # an unresolvable owner home: the goal is refused, never evaluated against `$HOME` or `pwd.pw_dir`

        # a SYNTHETIC non-root owner: the resolver is mocked, so no real account is needed (and `root` is not a valid owner_user,
        # so the real `CUR_USER` would raise `PilotAllowlistError` when this suite runs as root)
        pa = VC.PilotAllowlist.from_doc(_pa_doc(owner_user=PURE_OWNER))
        cfg = mock.Mock(pilot_allowlist=pa, host_id=HOST_ID, host_key=HOST_KEY)
        goal = _goal(file={f"{H}/.config/ade-capsule/x": _file()})
        with mock.patch.object(_DV, "_pilot_default_pw_dir_resolver", strict):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV._require_pilot_allowlist_goal(cfg, goal, what="test")
        self.assertEqual(cm.exception.code, "pilot_allowlist_violation")
        self.assertEqual(seen, [PURE_OWNER])
        self.assertIn("owner_home_unresolved", str(cm.exception))
        # an explicitly injected resolver still wins (fixtures), and the real seam calls the contract resolver
        with mock.patch.object(VC, "default_os_pw_dir_resolver", lambda owner: "/Users/pilotuser" if owner == "pilotuser" else None):
            self.assertEqual(_DV._pilot_default_pw_dir_resolver("pilotuser"), "/Users/pilotuser")
            self.assertIsNone(_DV._pilot_default_pw_dir_resolver("nobody-else"))


class TestPilotZeroWriteRefusalsEverywhere(_PilotDeviceCase):
    """Every `pilot_allowlist_violation` refusal path performs ZERO durable writes, BEFORE any lock or cleanup."""

    def setUp(self) -> None:
        super().setUp()
        self.out = self.root / "outputs"
        self.out.mkdir(mode=0o700)
        self.proj, self.pol = self.out / "proj.json", self.out / "policy"
        self.dev: Any = None

    def pinned(self) -> None:
        self.dev = self.device(self.pa())

    def trust_changed(self, name: str = "r-trust", version: int = 2) -> Path:
        def mutate(trust: dict[str, Any]) -> None:
            trust["entries"].setdefault("advisor-key", {})["ed25519:" + "9" * 64] = {"role": "owner", "state": "present"}

        return self.release(self.dev, name, version, files={os.fspath(self.dev.dest): b"line1\nline2\nline3\n"}, policy="overwrite", trust=mutate)

    def out_of_scope(self) -> Path:
        return self.release(self.dev, "r-out", 3, files={os.fspath(self.home / "elsewhere.txt"): b"x\n"})

    def sources(self) -> dict[str, tuple[Path | bytes, bool]]:
        """Directory and per-host bundle inputs of both a signed `device_trust_changed` and an out-of-scope release."""
        out: dict[str, tuple[Path | bytes, bool]] = {}
        for label, rel in (("trust", self.trust_changed()), ("scope", self.out_of_scope())):
            out[f"{label}/dir"] = (rel, False)
            out[f"{label}/bundle"] = (_DV.bundle_host_release(rel, host_id=HOST_ID), True)
        return out

    def calls(self, src: Path | bytes, is_bundle: bool, **extra: Any) -> dict[str, Any]:
        d = self.dev
        base = dict(release_source=src, is_bundle=is_bundle, **self.kw(**extra))
        outs = dict(projection_out=self.proj, policy_symlink=self.pol)
        record = b"{}"
        return {
            "preview": lambda: _DV.preview_release(d.state, **base),
            "propose": lambda: _DV.propose_release(d.state, **base),
            "verify dry-run": lambda: _DV.verify_and_apply_release(d.state, dry_run=True, **outs, **base),
            "refresh": lambda: _DV.refresh_metadata_for_device(d.state, **outs, **base),
            "accept": lambda: _DV.accept_release(d.state, record_bytes=record, **outs, **base),
            "hold-show": lambda: _DV.render_hold_briefing_for_device(d.state, **base),
            "hold-confirm": lambda: _DV.confirm_hold_display_for_device(
                d.state, briefing_sha256="sha256:" + "0" * 64, hold_id="h-1", **base
            ),
            "hold-complete": lambda: _DV.complete_hold_for_device(d.state, hold_id="h-1", **outs, **base),
        }

    def assertRefusedWithZeroWrites(self, call: Any, before: Any, label: str) -> Any:
        with self.assertRaises(_DV.DeviceValidateError, msg=label) as cm:
            call()
        self.assertEqual(cm.exception.code, "pilot_allowlist_violation", f"{label}: {cm.exception}")
        self.assertEqual(self.world(self.dev), before, f"{label}: a refusal wrote bytes")
        return cm.exception

    def test_every_release_path_refuses_before_any_lock_cleanup_or_write(self) -> None:
        self.pinned()
        self.plant_abandoned_staging(self.dev)
        sources = self.sources()
        for cold in (False, True):
            if cold:
                self.cold(self.dev)
            for src_label, (src, is_bundle) in sources.items():
                calls = self.calls(src, is_bundle)
                before = self.world(self.dev)
                for name, call in calls.items():
                    label = f"{'cold ' if cold else ''}{src_label} {name}"
                    with self.subTest(label), self.no_durable_machinery():
                        self.assertRefusedWithZeroWrites(call, before, label)
                self.assertFalse(self.proj.exists() or self.pol.exists() or os.path.lexists(self.pol))
                self.assertTrue((self.dev.state / "staging" / ABANDONED_SLOT / "leftover.bin").exists())

    def test_the_verified_read_only_preflight_alone_refuses_before_any_lock(self) -> None:
        """Layer check: with the unverified staged-release preflight bypassed, the verified read-only preflight (shared lock,
        committed baseline) still refuses a scope violation AND a signed `device-trust` change BEFORE any exclusive lock,
        output lock or staging cleanup (`no_durable_machinery` fails the test if any of them is reached)."""
        self.pinned()
        self.plant_abandoned_staging(self.dev)
        for cold in (False, True):
            if cold:
                self.cold(self.dev)
            for src_label, rel in (("trust", self.trust_changed(f"t-{cold}", 10)), ("scope", self.release(self.dev, f"s-{cold}", 11, files={os.fspath(self.home / "elsewhere.txt"): b"x\n"}))):
                calls = self.calls(rel, False)
                before = self.world(self.dev)
                for name in ("preview", "propose", "refresh", "accept", "hold-show", "hold-confirm", "hold-complete"):
                    label = f"{'cold ' if cold else ''}{src_label} {name}"
                    with self.subTest(label), mock.patch.object(_DV, "_pilot_preflight_staged_release", return_value=None), self.no_durable_machinery():
                        if cold and name in ("preview", "hold-show"):
                            # these read-only commands never tolerate a missing lock file (they refuse an uninitialised lock
                            # as `integrity_error`, with zero writes) - their own pre-existing contract, not a pilot decision
                            with self.assertRaises(_DV.DeviceValidateError) as cm:
                                calls[name]()
                            self.assertEqual(cm.exception.code, "integrity_error", label)
                            self.assertEqual(self.world(self.dev), before, f"{label}: a refusal wrote bytes")
                            continue
                        self.assertRefusedWithZeroWrites(calls[name], before, label)

    def test_a_signed_device_trust_change_is_refused_with_the_typed_finding(self) -> None:
        self.pinned()
        rel = self.trust_changed()
        before = self.world(self.dev)
        err = self.assertRefusedWithZeroWrites(
            lambda: _DV.propose_release(self.dev.state, release_source=rel, **self.kw()), before, "propose"
        )
        codes = {v["code"] for v in err.details["pilot_allowlist_violations"]}
        self.assertIn("device_trust_changed", codes)

    def test_the_unverified_preflight_is_baseline_aware(self) -> None:
        self.pinned()
        rel = self.trust_changed()
        cfg = _DV._load_device_config(self.dev.state)
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV._pilot_preflight_staged_release(cfg, rel, self.dev.state)
        self.assertIn("device_trust_changed", str(cm.exception))
        # without a state dir there is no baseline to compare against: it only checks scope (never weakens the verified path)
        _DV._pilot_preflight_staged_release(cfg, rel)

    def test_push_only_apply_is_refused_outright_on_a_pinned_device(self) -> None:
        self.pinned()
        rel = self.dev.release2()
        before = self.world(self.dev)
        with self.no_durable_machinery():
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(self.dev.state, release_source=rel, dry_run=False, **self.kw())
        self.assertEqual(cm.exception.code, "consent_required")
        self.assertEqual(self.world(self.dev), before)

    def test_a_pilot_refusal_is_never_written_to_the_rejection_log(self) -> None:
        self.pinned()
        self.assertIn("pilot_allowlist_violation", _DV._REJECTION_LOG_EXEMPT_CODES)
        rel = self.out_of_scope()
        before = self.world(self.dev)
        with mock.patch.object(_DV, "_pilot_preflight_staged_release", return_value=None), mock.patch.object(
            _DV, "_pinned_display_preflight_readonly", return_value=None
        ), mock.patch.object(_DV, "_pinned_display_decide_if_pinned", return_value=None):
            self.assertRefusedWithZeroWrites(
                lambda: _DV.verify_and_apply_release(self.dev.state, release_source=rel, dry_run=True, **self.kw()), before, "dry-run"
            )
        # (the byte-exact `world` snapshot above already covers `rejects/`; a rejection record would have changed it)

    def test_apply_user_and_run_refuse_a_pre_pin_generation_before_any_lock_cold_or_warm(self) -> None:
        dev = self.device(None)
        rel2 = dev.release2()
        prop = _DV.propose_release(dev.state, release_source=rel2, **self.kw())
        _DV.accept_release(dev.state, release_source=rel2, record_bytes=_per_change_record(prop, seq=2, briefing=True), **self.kw())
        dev.rewrite_config(pilot_allowlist=self.pa(allowed_dest_prefixes=["other.txt"]).to_dict())
        self.plant_abandoned_staging(dev)
        run = lambda: _DV.run_converge(  # noqa: E731
            dev.state, projection_out=self.out / "run-proj.json", command=[sys.executable, "-I", "-S", "-c", "pass"],
            verified_policy_env_contract=True, allow_same_fs_anchor=True,
        )
        for cold in (False, True):
            if cold:
                self.cold(dev)
            before = self.world(dev)
            for label, call in (("apply-user", dev.apply), ("run", run)):
                with self.subTest(f"{'cold ' if cold else ''}{label}"), self.no_durable_machinery():
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        call()
                    self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
                    self.assertEqual(self.world(dev), before, f"{label}: a refusal wrote bytes")
        self.assertFalse((self.out / "run-proj.json").exists())

    def test_the_effective_user_is_checked_before_any_lock(self) -> None:
        self.pinned()
        self.cold(self.dev)
        before = self.world(self.dev)
        run = lambda: _DV.run_converge(  # noqa: E731
            self.dev.state, projection_out=self.out / "run-proj.json", command=[sys.executable, "-I", "-S", "-c", "pass"],
            verified_policy_env_contract=True, allow_same_fs_anchor=True,
        )
        with mock.patch.object(_DV, "_pilot_effective_user_name", return_value="someoneelse"), self.no_durable_machinery():
            for label, call in (("apply-user", self.dev.apply), ("run", run)):
                with self.subTest(label):
                    self.assertRefusedWithZeroWrites(call, before, label)

    def test_a_reject_of_an_out_of_scope_release_writes_no_quarantine_on_an_allowlist_only_device(self) -> None:
        """No premature quarantine on a per-change reject: the reject record is only authenticated AFTER verification."""
        dev = self.device(None)
        rel = self.release(dev, "r-q", 2, files={os.fspath(self.home / "elsewhere.txt"): b"x\n"})
        prop = _DV.propose_release(dev.state, release_source=rel, **self.kw())
        dev.rewrite_config(pilot_allowlist=self.pa().to_dict())  # allowlist ONLY: require_complete_display stays False
        self.assertFalse(_DV._load_device_config(dev.state).require_complete_display)
        quarantine = dev.state / "quarantine"

        def clear_quarantine() -> None:
            if quarantine.exists():
                for child in quarantine.iterdir():
                    shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
            self.assertEqual(_snapshot(quarantine), {})

        valid = _per_change_record(prop, seq=2, briefing=False, verdict="reject", refused=["dotfiles"])
        doc = json.loads(valid)
        sig = doc["signature"]
        doc["signature"] = sig[:-1] + ("0" if sig[-1] != "0" else "1")  # a well-formed but INVALID signature
        forged = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        # each record's exact decision (a bare `except: pass` would let an early unrelated refusal or an accidental success hide
        # a premature quarantine write): a valid reject is a clean `rejected` decision, a forged one is refused as a bad
        # approval signature (never admitted), an accept of the out-of-scope release is the typed pilot refusal.
        cases = (
            ("valid reject", valid, None, "rejected"),
            ("forged reject", forged, FORGED_CODE, None),
            ("accept", _per_change_record(prop, seq=3, briefing=True), "pilot_allowlist_violation", None),
        )
        for label, record, code, decision in cases:
            clear_quarantine()
            with self.subTest(label):
                if code is None:
                    res = _DV.accept_release(dev.state, release_source=rel, record_bytes=record, **self.kw())
                    self.assertEqual(res.get("decision"), decision, res)
                else:
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        _DV.accept_release(dev.state, release_source=rel, record_bytes=record, **self.kw())
                    self.assertEqual(cm.exception.code, code, str(cm.exception))
                self.assertEqual(_snapshot(quarantine), {}, f"{label}: quarantine was written")

    # --- Round 3: lock contention and the mutable directory input -------------------------------------------------------

    def prepin_device(self) -> Any:
        """A device whose ACTIVE generation (accepted before the pin) is outside the allowlist it then pins."""
        dev = self.device(None)
        rel2 = dev.release2()
        prop = _DV.propose_release(dev.state, release_source=rel2, **self.kw())
        _DV.accept_release(dev.state, release_source=rel2, record_bytes=_per_change_record(prop, seq=2, briefing=True), **self.kw())
        dev.rewrite_config(pilot_allowlist=self.pa(allowed_dest_prefixes=["other.txt"]).to_dict())
        self.plant_abandoned_staging(dev)
        os.chmod(dev.state / "lock", 0o640)  # an exclusive acquisition would `fchmod` it back to 0600: a visible write
        return dev

    @contextlib.contextmanager
    def held_state_lock(self, dev: Any) -> Any:
        fd = os.open(dev.state / "lock", os.O_RDWR | os.O_CLOEXEC)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield fd
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def holder_releases_after_first_probe(self, fd: int) -> Any:
        """The state-lock holder lets go exactly between the read-only probe and any exclusive acquisition."""
        real = _DV._acquire_state_lock_readonly
        seen: list[int] = []

        @contextlib.contextmanager
        def flaky(state_dir: Path, *, allow_absent: bool = False) -> Any:
            if allow_absent and not seen:
                seen.append(1)
                yield False  # this probe still saw the holder ...
                fcntl.flock(fd, fcntl.LOCK_UN)  # ... which has released by the time the caller moves on
                return
            with real(state_dir, allow_absent=allow_absent) as value:
                yield value

        with mock.patch.object(_DV, "_acquire_state_lock_readonly", flaky):
            yield

    def run_call(self, dev: Any) -> Any:
        return _DV.run_converge(
            dev.state, projection_out=self.out / "run-proj.json", command=[sys.executable, "-I", "-S", "-c", "pass"],
            verified_policy_env_contract=True, allow_same_fs_anchor=True,
        )

    def test_a_contended_state_lock_never_falls_through_to_a_creating_acquisition(self) -> None:
        """Sustained contention AND a holder that releases between the probe and the acquisition: a pinned device with an
        out-of-scope ACTIVE generation never reaches the creating/`fchmod`ing exclusive lock or an output lock, and the
        state lock keeps its bytes and mode."""
        dev = self.prepin_device()
        before = self.world(dev)
        lock_st = os.lstat(dev.state / "lock")
        apply_kw = dict(now=NOW, lock_timeout=0.3, **dev._anc_kw())
        # (a) sustained contention
        with self.held_state_lock(dev), self.no_durable_machinery():
            rc, rep = self.run_call(dev)
            self.assertEqual((rc, rep["status"]), (0, "locked_skip"), rep)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.apply_v11_user_state(dev.state, **apply_kw)
            self.assertEqual(cm.exception.code, "lock_timeout", str(cm.exception))
        self.assertEqual(self.world(dev), before)
        # (b) the holder releases between the first read-only probe and the exclusive acquisition
        with self.held_state_lock(dev) as fd, self.holder_releases_after_first_probe(fd), self.no_durable_machinery():
            rc, rep = self.run_call(dev)  # non-blocking caller: reports its locked-skip on the contended probe
            self.assertEqual((rc, rep["status"]), (0, "locked_skip"), rep)
        self.assertEqual(self.world(dev), before)
        with self.held_state_lock(dev) as fd, self.holder_releases_after_first_probe(fd), self.no_durable_machinery():
            with self.assertRaises(_DV.DeviceValidateError) as cm:  # blocking caller: re-probes read-only, then decides
                _DV.apply_v11_user_state(dev.state, **apply_kw)
            self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
        self.assertEqual(self.world(dev), before)
        after = os.lstat(dev.state / "lock")
        self.assertEqual((after.st_ino, stat.S_IMODE(after.st_mode), after.st_size), (lock_st.st_ino, 0o640, lock_st.st_size))
        self.assertEqual(list(self.out.iterdir()), [], "an output lock (or anything else) was created next to the outputs")
        # an UNPINNED device keeps the long-standing contention behaviour (the non-blocking acquisition reports locked_skip)
        dev.rewrite_config(pilot_allowlist=None)
        with self.held_state_lock(dev):
            rc, rep = self.run_call(dev)
        self.assertEqual((rc, rep["status"]), (0, "locked_skip"), rep)

    # --- Round 5: the managed-links ledger SWEEP is bounded by the pin too --------------------------------------------------

    @staticmethod
    def gen_bound_target(dev: Any, name: str) -> str:
        """A symlink target `is_target_inside_generations_root` accepts: `<state>/generations/sha256-<64 hex>/<name>`."""
        return os.fspath(dev.state / "generations" / ("sha256-" + "d" * 64) / name)

    def plant_ledger(self, dev: Any, dests: Sequence[Path], *, owner: str = CUR_USER, domain: str = "dotfiles") -> bytes:
        """Ledger rows (and the live symlinks they name) that only the LEDGER knows: the active goal never declares them."""
        s4 = _DV._get_v11_stage4()
        rows = []
        for dest in dests:
            dest.parent.mkdir(parents=True, exist_ok=True)
            target = self.gen_bound_target(dev, dest.name)
            if not os.path.lexists(dest):
                os.symlink(target, dest)
            rows.append(
                s4.ManagedLinkRow(
                    dest_path=os.fspath(dest), domain=domain, tree_id="t-old", tree_sha256="sha256:" + "d" * 64,
                    relpath=dest.name, expected_target=target, owner=owner,
                )
            )
        ledger = s4.write_managed_links_ledger(dev.state, rows)
        os.chmod(ledger, 0o600)
        return ledger.read_bytes()

    def ledger_device(self) -> Any:
        self.dev = self.device(
            self.pa(allowed_kinds=["file", "symlink"], allowed_dest_prefixes=["config.txt", "links"], allowed_absent_prefixes=["legacy"])
        )
        os.chmod(self.dev.state / "lock", 0o640)  # an exclusive acquisition would `fchmod` it back to 0600: a visible write
        self.plant_abandoned_staging(self.dev)
        return self.dev

    def test_a_ledger_sweep_destination_outside_the_pin_is_refused_and_never_unlinked(self) -> None:
        """`apply-user` unlinks a ledger destination the active goal no longer declares. An in-scope goal therefore does not
        bound it: every ledger destination is checked as a REMOVAL (E9 floor, owner home, `allowed_dest_prefixes` /
        `allowed_absent_prefixes`) before the lock (read-only) AND under it, and `doctor` reports it as `integrity`."""
        dev = self.ledger_device()
        outside = self.home / "elsewhere.lnk"
        floor = self.home / ".ssh" / "authorized_keys"  # the validator-held privileged floor (E9)
        for label, dests in (("outside the allowlist", [outside]), ("on the E9 floor", [floor]), ("mixed", [self.home / "links" / "ok.lnk", outside])):
            ledger_bytes = self.plant_ledger(dev, dests)
            before = self.world(dev)
            with self.subTest(f"{label}: refused before any lock"), self.no_durable_machinery():
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    dev.apply()
                self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
                wheres = [v["where"] for v in cm.exception.details["pilot_allowlist_violations"]]
                self.assertTrue(any(w.startswith("managed-links/") for w in wheres), wheres)
                self.assertEqual(self.world(dev), before, "a refusal wrote bytes")
                self.assertTrue(all(os.path.islink(d) for d in dests), "a ledger destination was unlinked")
                self.assertEqual((dev.state / "managed-links.tsv").read_bytes(), ledger_bytes)
            with self.subTest(f"{label}: refused again under the exclusive lock (pre-lock layer bypassed)"):
                os.chmod(dev.state / "lock", 0o600)
                before_locked = self.world(dev)
                with mock.patch.object(_DV, "_pilot_active_generation_preflight_readonly", return_value=True):
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        dev.apply()
                self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
                self.assertEqual(self.world(dev), before_locked, "the locked refusal wrote bytes")
                self.assertTrue(all(os.path.islink(d) for d in dests), "a ledger destination was unlinked")
                os.chmod(dev.state / "lock", 0o640)
            with self.subTest(f"{label}: doctor reports it, read-only"):
                before_doc = self.world(dev)
                rep = dev.doctor()
                self.assertEqual(self.world(dev), before_doc, "doctor wrote bytes")
                kinds = [f.get("kind") for f in rep.get("consent_findings", [])] or [f.get("kind") for f in rep.get("findings", [])]
                self.assertIn("pilot_allowlist_violation", kinds, rep)
                self.assertEqual(rep["halt_status"], "integrity", rep)
            for d in dests:
                d.unlink()
        # a ledger that cannot be read cannot bound the sweep: refused as `ledger_unreadable`, zero writes
        (dev.state / "managed-links.tsv").write_bytes(b"not\ta\tvalid\tledger\n")
        os.chmod(dev.state / "managed-links.tsv", 0o600)
        before = self.world(dev)
        with self.no_durable_machinery():
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.apply()
        self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
        self.assertIn("ledger_unreadable", str(cm.exception))
        self.assertEqual(self.world(dev), before)

    def test_an_in_scope_ledger_sweep_still_runs_and_a_foreign_owner_row_is_refused(self) -> None:
        dev = self.ledger_device()
        in_owned = self.home / "links" / "old.lnk"  # allowed_dest_prefixes
        in_absent = self.home / "legacy" / "old.lnk"  # allowed_absent_prefixes (removal-only)
        self.plant_ledger(dev, [in_owned, in_absent])
        # real generation-bound symlinks (into the generations root) that ONLY the ledger knows
        for d in (in_owned, in_absent):
            self.assertTrue(os.path.islink(d))
            self.assertTrue(os.readlink(d).startswith(os.fspath(dev.state / "generations") + os.sep), os.readlink(d))
        os.chmod(dev.state / "lock", 0o600)
        res = dev.apply()
        self.assertEqual(res["status"], "applied", res)
        # the in-scope sweep REALLY ran: both links were unlinked and recorded, not skipped
        for d in (in_owned, in_absent):
            self.assertFalse(os.path.lexists(d), f"{d} survived the in-scope sweep: {res}")
        self.assertEqual(sorted(res["swept_links"]), sorted(os.fspath(d) for d in (in_owned, in_absent)), res)
        # a row recorded for ANOTHER owner could unlink under that owner's authority: refused even inside the allowed prefix
        self.plant_ledger(dev, [in_owned], owner="someoneelse")
        before = self.world(dev)
        with self.no_durable_machinery():
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.apply()
        self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
        self.assertIn("owner_mismatch", str(cm.exception))
        self.assertEqual(self.world(dev), before)
        # an UNPINNED device does not consult the ledger against any pin
        dev.rewrite_config(pilot_allowlist=None)
        self.plant_ledger(dev, [self.home / "elsewhere.lnk"])
        self.assertEqual(dev.apply()["status"], "applied")

    def assert_ledger_row_refused(self, pin_over: dict[str, Any], row_domain: str, code: str) -> None:
        dev = self.device(self.pa(allowed_dest_prefixes=["config.txt", "links"], **pin_over))
        os.chmod(dev.state / "lock", 0o640)
        self.plant_abandoned_staging(dev)
        dest = self.home / "links" / "old.lnk"
        ledger_bytes = self.plant_ledger(dev, [dest], domain=row_domain)
        before = self.world(dev)
        with self.no_durable_machinery():
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.apply()
        self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
        self.assertEqual({v["code"] for v in cm.exception.details["pilot_allowlist_violations"]}, {code})
        self.assertEqual(self.world(dev), before, "a refusal wrote bytes")
        self.assertTrue(os.path.islink(dest), "the ledger destination was unlinked")
        self.assertEqual((dev.state / "managed-links.tsv").read_bytes(), ledger_bytes)
        # the same refusal under the exclusive lock (pre-lock layer bypassed), still with zero effect
        os.chmod(dev.state / "lock", 0o600)
        before_locked = self.world(dev)
        with mock.patch.object(_DV, "_pilot_active_generation_preflight_readonly", return_value=True):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.apply()
        self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
        self.assertEqual({v["code"] for v in cm.exception.details["pilot_allowlist_violations"]}, {code})
        self.assertEqual(self.world(dev), before_locked, "the locked refusal wrote bytes")
        self.assertTrue(os.path.islink(dest))
        rep = dev.doctor()
        self.assertEqual(rep["halt_status"], "integrity", rep)
        self.assertIn("pilot_allowlist_violation", [f.get("kind") for f in rep["findings"]], rep)

    def test_a_symlink_ledger_row_is_refused_by_a_file_only_pin(self) -> None:
        """E1 `allowed_kinds`: a file-only pin cannot authorize the sweep's UNLINK of a symlink, even inside an allowed prefix."""
        self.assert_ledger_row_refused({"allowed_kinds": ["file"]}, "dotfiles", "kind_not_allowed")

    def test_a_ledger_row_of_a_domain_outside_the_pin_is_refused(self) -> None:
        """E1 `allowed_domains`: a row recorded for a domain the pin does not allow is refused even for an allowed path/owner."""
        self.assert_ledger_row_refused({"allowed_kinds": ["file", "symlink"]}, "other-domain", "domain_not_allowed")

    # --- Round 6: interrupted-claim RECOVERY is bounded by the pin too -------------------------------------------------------

    def plant_claim(
        self, dev: Any, dest: Path, *, slot: str = "claim-0001", kind: str = "managed_gen_symlink",
        intent: str = "sweep_managed_symlink", domain: str = "dotfiles", owner: str | None = CUR_USER,
        entry_as: str | None = None,
    ) -> Path:
        """An interrupted `claims/<slot>/{entry,meta.json}` (the `claimed` shape) naming `dest` as its restore destination.

        `entry_as` ("file" | "symlink" | "dir" | "fifo") makes the ACTUAL `entry` leaf differ from the recorded `expected_kind`
        (the identity-conflict shape); `owner=None` serializes the JSON `null` Stage 4 writes for ownerless rows."""
        claims = dev.state / "claims"
        claims.mkdir(mode=0o700, exist_ok=True)
        os.chmod(claims, 0o700)
        slot_dir = claims / slot
        slot_dir.mkdir(mode=0o700)
        os.chmod(slot_dir, 0o700)
        target: str | None = None if kind == "reg" else self.gen_bound_target(dev, dest.name)
        actual = entry_as or ("file" if kind == "reg" else "symlink")
        if actual == "file":
            (slot_dir / "entry").write_bytes(b"claimed\n")
        elif actual == "symlink":
            os.symlink(target or self.gen_bound_target(dev, dest.name), slot_dir / "entry")
        elif actual == "dir":
            os.mkdir(slot_dir / "entry", 0o700)
        elif actual == "fifo":
            os.mkfifo(slot_dir / "entry", 0o600)
        else:
            raise AssertionError(actual)
        st = os.lstat(slot_dir / "entry")
        meta = {
            "schema_version": 2, "dest_path": os.fspath(dest), "expected_kind": kind, "removal_intent": intent, "domain": domain,
            "owner": owner, "allow_privileged": True, "expected_dev": st.st_dev, "expected_ino": st.st_ino, "expected_target": target,
        }
        (slot_dir / "meta.json").write_text(json.dumps(meta))
        os.chmod(slot_dir / "meta.json", 0o600)
        return slot_dir

    def claim_device(self) -> Any:
        self.dev = self.device(
            self.pa(allowed_kinds=["file", "symlink"], allowed_dest_prefixes=["config.txt", "links"], allowed_absent_prefixes=["legacy"])
        )
        os.chmod(self.dev.state / "lock", 0o640)  # an exclusive acquisition would `fchmod` it back to 0600: a visible write
        self.plant_abandoned_staging(self.dev)
        return self.dev

    def assert_claim_refused(self, dev: Any, slot_dir: Path, dest: Path, codes: set[str], label: str) -> None:
        """Refused before any lock AND under the exclusive lock, with zero writes, the claim + its backing entry preserved,
        the destination never created, and `doctor` reporting `integrity` (read-only)."""
        before = self.world(dev)
        with self.subTest(f"{label}: refused before any lock"), self.no_durable_machinery():
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.apply()
            self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
            self.assertEqual({v["code"] for v in cm.exception.details["pilot_allowlist_violations"]}, codes, str(cm.exception))
            self.assertEqual(self.world(dev), before, "a refusal wrote bytes")
            self.assertTrue(os.path.lexists(slot_dir / "entry") and (slot_dir / "meta.json").is_file(), "the claim was disturbed")
            self.assertFalse(os.path.lexists(dest), "a claim was restored at the refused destination")
        with self.subTest(f"{label}: refused again under the exclusive lock (pre-lock layer bypassed)"):
            os.chmod(dev.state / "lock", 0o600)
            before_locked = self.world(dev)
            with mock.patch.object(_DV, "_pilot_active_generation_preflight_readonly", return_value=True):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    dev.apply()
            self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
            self.assertEqual({v["code"] for v in cm.exception.details["pilot_allowlist_violations"]}, codes, str(cm.exception))
            self.assertEqual(self.world(dev), before_locked, "the locked refusal wrote bytes")
            self.assertTrue(os.path.lexists(slot_dir / "entry") and (slot_dir / "meta.json").is_file())
            self.assertFalse(os.path.lexists(dest))
            os.chmod(dev.state / "lock", 0o640)
        with self.subTest(f"{label}: doctor reports it, read-only"):
            before_doc = self.world(dev)
            rep = dev.doctor()
            self.assertEqual(self.world(dev), before_doc, "doctor wrote bytes")
            self.assertEqual(rep["halt_status"], "integrity", rep)
            pilot = [f for f in rep["findings"] if f.get("kind") == "pilot_allowlist_violation"]
            self.assertTrue(pilot, rep)
            doctor_codes = {v["code"] for f in pilot for v in f.get("pilot_allowlist_violations", [])}
            self.assertTrue(codes <= doctor_codes, f"doctor lost or mislabelled the nested reason: expected {codes} within {doctor_codes}")

    def test_an_interrupted_claim_outside_the_pin_is_never_restored(self) -> None:
        """Stage 4 reconciles interrupted claims BEFORE the sweep and may RESTORE a claimed leaf at its recorded destination,
        a destination neither the active goal nor the ledger names. Every pending claim is therefore bounded as a PRESENT
        write: a removal-only prefix does not authorize it, and owner / E9 floor / home / domain / kind all apply."""
        dev = self.claim_device()
        cases = (
            ("outside the allowlist", self.home / "elsewhere.lnk", {}, {"dest_not_allowlisted"}),
            ("on the E9 floor", self.home / ".ssh" / "authorized_keys", {"kind": "reg", "intent": "tombstone_file"}, {"dest_privileged_home_path"}),
            ("removal-only prefix (a restore is a present write)", self.home / "legacy" / "old.lnk", {}, {"dest_absent_only"}),
            ("foreign owner", self.home / "links" / "x.lnk", {"owner": "someoneelse"}, {"owner_mismatch"}),
            ("foreign domain", self.home / "links" / "x.lnk", {"domain": "other-domain"}, {"domain_not_allowed"}),
            ("outside the owner's home", Path("/etc/ade-pilot-claim.lnk"), {}, {"dest_outside_owner_home"}),
        )
        for label, dest, over, codes in cases:
            slot_dir = self.plant_claim(dev, dest, **over)
            self.assert_claim_refused(dev, slot_dir, dest, codes, label)
            shutil.rmtree(dev.state / "claims")
        # a file-only pin cannot authorize restoring a SYMLINK claim, even inside an allowed prefix
        dev.rewrite_config(pilot_allowlist=self.pa(allowed_kinds=["file"], allowed_dest_prefixes=["config.txt", "links"]).to_dict())
        dest = self.home / "links" / "x.lnk"
        slot_dir = self.plant_claim(dev, dest)
        self.assert_claim_refused(dev, slot_dir, dest, {"kind_not_allowed"}, "file-only pin")

    def test_an_unreadable_or_malformed_claim_is_refused_as_claim_unreadable(self) -> None:
        dev = self.claim_device()
        dest = self.home / "links" / "x.lnk"
        for label, damage in (
            ("corrupt meta.json", lambda sd: (sd / "meta.json").write_text("{not json")),
            ("legacy meta schema", lambda sd: (sd / "meta.json").write_text(json.dumps({"schema_version": 1}))),
            ("incomplete slot (extra child)", lambda sd: (sd / "extra").write_text("x")),
            ("non-string owner", lambda sd: (sd / "meta.json").write_text(
                json.dumps({**json.loads((sd / "meta.json").read_text()), "owner": 7}))),
            ("unexpected claims/ child", lambda sd: (sd.parent / "stray").write_text("x")),
        ):
            slot_dir = self.plant_claim(dev, dest)
            damage(slot_dir)
            self.assert_claim_refused(dev, slot_dir, dest, {"claim_unreadable"}, label)
            shutil.rmtree(dev.state / "claims")

    def test_the_actual_claim_entry_kind_is_bounded_not_just_the_recorded_one(self) -> None:
        """Round 7 (Astra High #1): recovery renames whatever `entry` IS back into the home. A slot recorded `reg` whose entry
        is a symlink (or the reverse) must be refused on the ACTUAL kind BEFORE recovery, and a directory / FIFO entry is
        `claim_unreadable`; the slot stays intact and the destination stays absent."""
        dev = self.claim_device()
        dest = self.home / "links" / "x.lnk"
        cases = (
            ("recorded reg, actual symlink, file-only pin", {"kind": "reg", "entry_as": "symlink"}, ["file"], {"kind_not_allowed"}),
            ("directory entry", {"kind": "reg", "entry_as": "dir"}, ["file", "symlink"], {"claim_unreadable"}),
            ("FIFO entry", {"kind": "managed_gen_symlink", "entry_as": "fifo"}, ["file", "symlink"], {"claim_unreadable"}),
        )
        for label, plant_kw, kinds, codes in cases:
            # (the reverse, a `symlink` slot with a regular-file entry under a symlink-only pin, is covered by the pure contract
            # test: this device's own goal needs `file`, so a symlink-only pin is not constructible here)
            dev.rewrite_config(
                pilot_allowlist=self.pa(allowed_kinds=kinds, allowed_dest_prefixes=["config.txt", "links"], allowed_absent_prefixes=["legacy"]).to_dict()
            )
            os.chmod(dev.state / "lock", 0o640)
            slot_dir = self.plant_claim(dev, dest, **plant_kw)
            self.assert_claim_refused(dev, slot_dir, dest, codes, label)
            if "kind_not_allowed" in codes:
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    dev.apply()
                self.assertTrue(
                    any(v["where"].startswith("claims/") and v["code"] == "kind_not_allowed" for v in cm.exception.details["pilot_allowlist_violations"]),
                    "the refusal must come from the CLAIM bound, not only from the goal",
                )
            shutil.rmtree(dev.state / "claims")
        # the same shapes are accepted by a pin that allows both kinds only where the object really is one of them
        dev.rewrite_config(pilot_allowlist=self.pa(allowed_kinds=["file", "symlink"], allowed_dest_prefixes=["config.txt", "links"]).to_dict())
        s4 = _DV._get_v11_stage4()
        self.plant_claim(dev, dest, kind="reg", entry_as="symlink")
        claims, unreadable = s4.inspect_pending_claims_readonly(dev.state)
        self.assertEqual((unreadable, [(c.expected_kind, c.entry_kind) for c in claims]), ([], [("reg", "symlink")]))

    def test_a_null_claim_owner_is_a_legacy_ownerless_row_not_an_unreadable_claim(self) -> None:
        """Round 7 (Neon Medium #1): Stage 4 serializes `"owner": null` for 6-column legacy ledger rows and ownerless
        tombstones. null == "" (accepted when in scope, refused when outside the pin); int / bool / list / dict stay unreadable."""
        dev = self.claim_device()
        s4 = _DV._get_v11_stage4()
        dest = self.home / "links" / "x.lnk"
        dest.parent.mkdir(parents=True, exist_ok=True)
        slot_dir = self.plant_claim(dev, dest, owner=None)
        self.assertIsNone(json.loads((slot_dir / "meta.json").read_text())["owner"])
        claims, unreadable = s4.inspect_pending_claims_readonly(dev.state)
        self.assertEqual((unreadable, [c.owner for c in claims]), ([], [""]))
        os.chmod(dev.state / "lock", 0o600)
        res = dev.apply()  # in scope: restored, exactly as an owned claim is
        self.assertEqual((res["status"], res["recovered_claims"]), ("applied", [f"restored:{dest}"]), res)
        self.assertTrue(os.path.islink(dest))
        os.unlink(dest)
        os.chmod(dev.state / "lock", 0o640)
        outside = self.home / "elsewhere.lnk"
        slot_dir = self.plant_claim(dev, outside, owner=None)
        self.assert_claim_refused(dev, slot_dir, outside, {"dest_not_allowlisted"}, "out-of-scope null-owner claim")
        shutil.rmtree(dev.state / "claims")
        for bad in (7, True, ["x"], {"a": 1}):
            slot_dir = self.plant_claim(dev, dest, owner=bad)  # type: ignore[arg-type]
            claims, unreadable = s4.inspect_pending_claims_readonly(dev.state)
            self.assertEqual(claims, [], bad)
            self.assertTrue(unreadable, bad)
            shutil.rmtree(dev.state / "claims")

    def test_deeply_nested_claim_metadata_is_claim_unreadable_not_an_internal_error(self) -> None:
        """Round 7 (Astra Low #3): `json.loads` can raise `RecursionError` on deep nesting well inside the 8192-byte cap; it
        must normalize to the typed claim error, never leak `internal_error`. Whether CPython's C scanner overflows at this
        depth varies by version (3.13 parses 4000 levels fine), so the real file is planted AND `json.loads` is made to
        overflow deterministically on it."""
        dev = self.claim_device()
        s4 = _DV._get_v11_stage4()
        dest = self.home / "links" / "x.lnk"
        slot_dir = self.plant_claim(dev, dest)
        deep = "[" * 4000 + "]" * 4000
        self.assertLess(len(deep), 8192)
        (slot_dir / "meta.json").write_text(deep)
        real_loads = json.loads

        def overflowing_loads(text: Any, *a: Any, **kw: Any) -> Any:
            if isinstance(text, str) and text.startswith("[" * 100):
                raise RecursionError("maximum recursion depth exceeded while decoding a JSON array")
            return real_loads(text, *a, **kw)

        with mock.patch.object(json, "loads", overflowing_loads):
            slot_fd = os.open(slot_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(s4.V11Stage4Error) as cm:
                    s4._load_claim_slot_meta(slot_fd, slot_dir.name)
            finally:
                os.close(slot_fd)
            self.assertEqual(cm.exception.code, "pending_claim_recovery_required")
            claims, unreadable = s4.inspect_pending_claims_readonly(dev.state)
            self.assertEqual(claims, [])
            self.assertEqual(len(unreadable), 1, unreadable)
            self.assert_claim_refused(dev, slot_dir, dest, {"claim_unreadable"}, "deeply nested meta.json")

    def test_doctor_evaluates_the_ledger_and_the_claims_independently(self) -> None:
        """Round 7 (Astra Medium #2 / Neon Low #2): ONE doctor invocation reports an unreadable inventory AND a readable
        out-of-scope entry of the other inventory (neither hides the other), as `integrity`."""
        dev = self.claim_device()
        outside = self.home / "elsewhere.lnk"
        for label, plant_bad, plant_out, bad_code, where in (
            ("corrupt ledger + out-of-scope pending claim", self.plant_corrupt_ledger,
             lambda: self.plant_claim(dev, outside), "ledger_unreadable", "claims/"),
            ("unreadable claim + out-of-scope ledger row", self.plant_corrupt_claim,
             lambda: self.plant_ledger(dev, [outside]), "claim_unreadable", "managed-links/"),
        ):
            with self.subTest(label):
                plant_out()
                plant_bad(dev)
                before = self.world(dev)
                rep = dev.doctor()
                self.assertEqual(self.world(dev), before, "doctor wrote bytes")
                self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
                pilot = [f for f in rep["findings"] if f.get("kind") == "pilot_allowlist_violation"]
                self.assertEqual(len(pilot), 1, rep)
                pairs = {(v["code"], v["where"]) for v in pilot[0]["pilot_allowlist_violations"]}
                self.assertTrue(any(c == bad_code for c, _ in pairs), pairs)
                self.assertTrue(
                    any(c == "dest_not_allowlisted" and w.startswith(where) for c, w in pairs),
                    f"the readable out-of-scope {where!r} entry was hidden by the unreadable inventory: {pairs}",
                )
                shutil.rmtree(dev.state / "claims", ignore_errors=True)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(dev.state / "managed-links.tsv")
                if os.path.lexists(outside):
                    os.unlink(outside)

    def test_an_in_scope_interrupted_claim_is_still_restored(self) -> None:
        """The gate only refuses what the pin does not cover: an in-scope claim recovers exactly as before."""
        dev = self.claim_device()
        dest = self.home / "links" / "x.lnk"
        dest.parent.mkdir(parents=True, exist_ok=True)
        slot_dir = self.plant_claim(dev, dest)
        os.chmod(dev.state / "lock", 0o600)
        res = dev.apply()
        self.assertEqual(res["status"], "applied", res)
        self.assertEqual(res["recovered_claims"], [f"restored:{dest}"], res)
        self.assertTrue(os.path.islink(dest))
        self.assertFalse(os.path.lexists(slot_dir))

    def test_the_claim_inspector_is_strictly_read_only_and_only_enoent_is_absence(self) -> None:
        dev = self.claim_device()
        s4 = _DV._get_v11_stage4()
        before = self.world(dev)
        self.assertEqual(s4.inspect_pending_claims_readonly(dev.state), ([], []))  # no claims/ directory: verifiably none
        self.assertEqual(self.world(dev), before)
        self.assertFalse(os.path.lexists(dev.state / "claims"), "the inspector created claims/")
        dest = self.home / "links" / "x.lnk"
        slot_dir = self.plant_claim(dev, dest)
        self.plant_claim(dev, dest, slot="claim-0002", kind="reg", intent="tombstone_file")
        os.mkdir(dev.state / "claims" / "claim-empty", 0o700)  # provably empty: recovers without touching a destination
        before = self.world(dev)
        claims, unreadable = s4.inspect_pending_claims_readonly(dev.state)
        self.assertEqual(unreadable, [])
        self.assertEqual(
            [(c.slot, c.dest_path, c.owner, c.domain, c.expected_kind, c.removal_intent, c.entry_kind) for c in claims],
            [
                ("claim-0001", os.fspath(dest), CUR_USER, "dotfiles", "managed_gen_symlink", "sweep_managed_symlink", "symlink"),
                ("claim-0002", os.fspath(dest), CUR_USER, "dotfiles", "reg", "tombstone_file", "file"),
            ],
        )
        self.assertEqual(self.world(dev), before, "the inspector wrote bytes")
        # an I/O-level defect on `claims/` is NOT absence: a non-directory `claims` is reported, never read as "none"
        shutil.rmtree(dev.state / "claims")
        (dev.state / "claims").write_text("x")
        claims, unreadable = s4.inspect_pending_claims_readonly(dev.state)
        self.assertEqual(claims, [])
        self.assertTrue(unreadable, "a non-directory claims/ was treated as no claims")
        self.assertTrue(slot_dir.parent.exists())

    def test_the_ledger_reader_has_no_lexists_shortcut(self) -> None:
        dev = self.claim_device()
        s4 = _DV._get_v11_stage4()
        with mock.patch.object(os.path, "lexists", side_effect=AssertionError("lexists shortcut used")):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(dev.state / "managed-links.tsv")
            self.assertEqual(s4.read_managed_links_ledger(dev.state), [])  # ENOENT on the pinned open is the only absence
            (dev.state / "managed-links.tsv").symlink_to(self.home / "nowhere")  # a symlinked ledger is NOT "absent"
            with self.assertRaises((s4.V11Stage4Error, OSError)):
                s4.read_managed_links_ledger(dev.state)
            # a state dir that does not exist yet (a bootstrap preview) holds no ledger; a SYMLINKED one is never "absent"
            self.assertEqual(s4.read_managed_links_ledger(self.root / "no-such-state"), [])
            link = self.root / "state-link"
            link.symlink_to(dev.state)
            with self.assertRaises((s4.V11Stage4Error, OSError)):
                s4.read_managed_links_ledger(link)

    def test_claims_and_ledger_are_checked_before_the_missing_generation_early_returns(self) -> None:
        """With no `hwm.json` (or an unverifiable generation) there is no goal to evaluate, but the ledger and an interrupted
        claim still bound what `apply-user` could do: the read-only preflight refuses them instead of returning "no decision"."""
        dev = self.claim_device()
        outside = self.home / "elsewhere.lnk"
        self.plant_claim(dev, outside)
        kw = dict(what="actuation of the active generation", check_ledger=True, pw_dir_resolver=lambda name: os.fspath(self.home))
        hwm = dev.state / "hwm.json"
        saved = hwm.read_bytes()
        for label, mutate in (
            ("no hwm.json", lambda: hwm.unlink()),
            ("corrupt hwm.json", lambda: hwm.write_bytes(b"{garbage")),
        ):
            with self.subTest(label):
                mutate()
                before = self.world(dev)
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV._pilot_active_generation_preflight_readonly(dev.state, **kw)
                self.assertEqual(cm.exception.code, "pilot_allowlist_violation", str(cm.exception))
                self.assertEqual({v["code"] for v in cm.exception.details["pilot_allowlist_violations"]}, {"dest_not_allowlisted"})
                self.assertEqual(self.world(dev), before)
                # the non-sweeping caller (`run`) never consults claims or the ledger: still "no decision here"
                self.assertTrue(_DV._pilot_active_generation_preflight_readonly(dev.state, what="run", pw_dir_resolver=kw["pw_dir_resolver"]))
                hwm.write_bytes(saved)
        shutil.rmtree(dev.state / "claims")
        (dev.state / "managed-links.tsv").write_bytes(b"bad\n")
        os.chmod(dev.state / "managed-links.tsv", 0o600)
        hwm.unlink()
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            _DV._pilot_active_generation_preflight_readonly(dev.state, **kw)
        self.assertIn("ledger_unreadable", str(cm.exception))

    def test_doctor_keeps_every_finding_when_stage4_cannot_read_the_ledger_or_a_claim(self) -> None:
        """An unreadable ledger / claim makes Stage-4 `run_v11_doctor` raise. The pinned doctor must still report the pilot
        finding AND every finding it collected earlier, as an `integrity` report with an explicit skipped-checks marker."""
        dev = self.claim_device()
        # a coexisting finding collected BEFORE Stage 4 runs: the pin no longer covers the active generation
        dev.rewrite_config(pilot_allowlist=self.pa(allowed_kinds=["file", "symlink"], allowed_dest_prefixes=["other.txt"]).to_dict())
        for label, plant, code, stage_raises in (
            ("unreadable ledger", self.plant_corrupt_ledger, "ledger_unreadable", True),  # Stage 4 raises `ledger_corrupt`
            ("unreadable claim", self.plant_corrupt_claim, "claim_unreadable", False),  # Stage 4 reports its own claim finding
        ):
            with self.subTest(label):
                plant(dev)
                before = self.world(dev)
                rep = dev.doctor()
                self.assertEqual(self.world(dev), before, "doctor wrote bytes")
                self.assertEqual(rep["halt_status"], "integrity", rep)
                self.assertEqual(rep["status"], "findings", rep)
                self.assertEqual(rep["finding_count"], len(rep["findings"]))
                blob = json.dumps(rep["findings"])
                self.assertIn("pilot_allowlist_violation", blob)
                self.assertIn(code, blob)  # the nested typed pilot code survives
                self.assertIn("dest_not_allowlisted", blob)  # ... and so does the coexisting finding collected earlier
                kinds = [f.get("kind") for f in rep["findings"]]
                if stage_raises:
                    self.assertIn("doctor_stage_error", kinds, rep)
                    self.assertIn("SKIPPED", json.dumps(rep["findings"]))
                else:
                    self.assertNotIn("doctor_stage_error", kinds, rep)
                    self.assertGreaterEqual(len(rep["findings"]), 2, rep)  # the pilot finding PLUS Stage 4's own claim finding
                shutil.rmtree(dev.state / "claims", ignore_errors=True)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(dev.state / "managed-links.tsv")

    def test_an_unpinned_device_keeps_the_plain_ledger_corrupt_refusal(self) -> None:
        """The typed pilot refusal only exists on a pinned device: an unpinned one keeps `ledger_corrupt` (apply AND doctor)."""
        dev = self.claim_device()
        dev.rewrite_config(pilot_allowlist=None)
        self.plant_corrupt_ledger(dev)
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            dev.apply()
        self.assertEqual(cm.exception.code, "ledger_corrupt", str(cm.exception))
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            dev.doctor()
        self.assertEqual(cm.exception.code, "ledger_corrupt", str(cm.exception))

    def plant_corrupt_ledger(self, dev: Any) -> None:
        (dev.state / "managed-links.tsv").write_bytes(b"not\ta\tvalid\tledger\n")
        os.chmod(dev.state / "managed-links.tsv", 0o600)

    def plant_corrupt_claim(self, dev: Any) -> None:
        slot_dir = self.plant_claim(dev, self.home / "links" / "x.lnk")
        (slot_dir / "meta.json").write_text("{not json")

    # --- Round 4: the BASELINE probe of a contended lock ------------------------------------------------------------------

    def test_a_contended_baseline_never_lets_a_signed_trust_change_reach_the_creating_lock(self) -> None:
        """`device_trust_changed` is only decidable against the committed baseline. While `<state>/lock` is held the unverified
        staged preflight sees no baseline, so the verified read-only preflight must decide it (bounded shared re-probe,
        never `O_CREAT`/`fchmod`) BEFORE the creating exclusive acquisition: sustained contention is a typed `lock_timeout`, a
        holder that releases between the probe and the acquisition is a typed `pilot_allowlist_violation`, and in both cases
        a pre-existing 0640 lock keeps its inode, mode and size and nothing else is written."""
        self.pinned()
        lock_path = self.dev.state / "lock"
        os.chmod(lock_path, 0o640)  # an exclusive acquisition would `fchmod` it back to 0600: a visible write
        self.plant_abandoned_staging(self.dev)
        rel = self.trust_changed()
        sources = {"dir": (rel, False), "bundle": (_DV.bundle_host_release(rel, host_id=HOST_ID), True)}
        names = ("verify dry-run", "propose", "accept", "refresh", "hold-confirm", "hold-complete")
        before = self.world(self.dev)
        lock0 = os.lstat(lock_path)

        def assertLockUntouched(label: str) -> None:
            now = os.lstat(lock_path)
            self.assertEqual(
                (now.st_ino, stat.S_IMODE(now.st_mode), now.st_size), (lock0.st_ino, 0o640, lock0.st_size), f"{label}: lock changed"
            )
            self.assertEqual(self.world(self.dev), before, f"{label}: a refusal wrote bytes")
            self.assertFalse(self.proj.exists() or os.path.lexists(self.pol), f"{label}: an output appeared")

        for src_label, (src, is_bundle) in sources.items():
            calls = self.calls(src, is_bundle, lock_timeout=0.3)
            for name in names:
                label = f"{src_label} {name}"
                with self.subTest(f"{label} (sustained contention)"):
                    with self.held_state_lock(self.dev), self.no_durable_machinery():
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            calls[name]()
                    self.assertEqual(cm.exception.code, "lock_timeout", f"{label}: {cm.exception}")
                    assertLockUntouched(label)
                with self.subTest(f"{label} (holder releases after the first probe)"):
                    with self.held_state_lock(self.dev) as fd, self.holder_releases_after_first_probe(fd), self.no_durable_machinery():
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            calls[name]()
                    self.assertEqual(cm.exception.code, "pilot_allowlist_violation", f"{label}: {cm.exception}")
                    self.assertIn("device_trust_changed", str(cm.exception))
                    assertLockUntouched(label)

    def test_a_directory_release_is_decided_and_verified_on_one_immutable_candidate(self) -> None:
        """A directory input is a mutable, unserialized input: it is snapshotted ONCE (off-state) on a pinned device, so a
        different signed release published into it after the decision cannot make the final verification refuse AFTER the
        abandoned-staging cleanup."""
        self.pinned()
        dev = self.dev
        in_scope = self.release(dev, "r-in", 2, files={os.fspath(dev.dest): b"line1\nline2\nline3\n"}, policy="overwrite")
        out_scope = self.release(dev, "r-swap", 3, files={os.fspath(self.home / "elsewhere.txt"): b"x\n"})
        self.plant_abandoned_staging(dev)
        real_cleanup = _DV._cleanup_abandoned_staging
        swaps: list[str] = []

        def swap_then_cleanup(*a: Any, **k: Any) -> Any:
            if not swaps:  # the publication lands after the locked gate, before the final verification
                swaps.append("swapped")
                shutil.rmtree(in_scope)
                shutil.copytree(out_scope, in_scope)
            return real_cleanup(*a, **k)

        with mock.patch.object(_DV, "_cleanup_abandoned_staging", swap_then_cleanup):
            prop = _DV.propose_release(dev.state, release_source=in_scope, **self.kw())
        self.assertEqual(swaps, ["swapped"], "the cleanup hook never ran, so the window was not exercised")
        self.assertIsNotNone(prop["nonce"])
        # the successful path DID reclaim the abandoned slot (so its survival in every refusal test is meaningful)
        self.assertFalse((dev.state / "staging" / ABANDONED_SLOT).exists(), "the reclaimer did not remove the abandoned slot")
        # the swapped-in release itself is still refused on a fresh read
        before = self.world(dev)
        self.assertRefusedWithZeroWrites(
            lambda: _DV.propose_release(dev.state, release_source=in_scope, **self.kw()), before, "published release"
        )

    def test_a_cold_state_dir_refusal_of_a_directory_release_creates_no_lock(self) -> None:
        self.pinned()
        rel = self.out_of_scope()
        self.cold(self.dev)
        before = self.world(self.dev)
        with self.no_durable_machinery():
            self.assertRefusedWithZeroWrites(
                lambda: _DV.propose_release(self.dev.state, release_source=rel, **self.kw()), before, "cold propose (dir)"
            )
        self.assertFalse(os.path.lexists(self.dev.state / "lock"))


if __name__ == "__main__":
    unittest.main()
