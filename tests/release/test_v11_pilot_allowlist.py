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
import hashlib
import importlib.util
import json
import os
import stat
import sys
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

PURE_OWNER = "pilotuser"
PURE_HOME = "/Users/pilotuser"


def _resolver(mapping: dict[str, str]) -> Any:
    return lambda name: mapping.get(name)


def _pa_doc(**over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "host_id": HOST_ID,
        "owner_user": PURE_OWNER,
        "allowed_domains": ["ade-user"],
        "allowed_kinds": ["artifact-tree", "file", "link-writer", "symlink"],
        "allowed_dest_prefixes": [".claude/skills/paseo*", ".claude/skills/steps", ".config/ade-capsule", ".local/libexec/ade"],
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
            else:
                out[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_size, hashlib.sha256(p.read_bytes()).hexdigest())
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
        for key in _pa_doc():
            missing = _pa_doc()
            del missing[key]
            self.assertRefused(missing)
        self.assertRefused(dict(_pa_doc(), extra=[]))
        self.assertRefused([])
        self.assertRefused(None)

    def test_empty_and_malformed_lists_are_refused(self) -> None:
        for key in ("allowed_domains", "allowed_kinds", "allowed_dest_prefixes"):
            self.assertRefused(_pa_doc(**{key: []}))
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
        self.assertRefused(_pa_doc(allowed_dest_prefixes=[f"p{i}" for i in range(65)]))
        # two prefixes equal under the Darwin fold are one prefix
        self.assertRefused(_pa_doc(allowed_dest_prefixes=[".config/Ade", ".config/ade"]))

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
            parent = p.rpartition("/")[0]
            if parent:
                self.assertIsNotNone(VC.pilot_prefix_problem(parent), f"ancestor {parent} of {p}")
                self.assertIsNotNone(VC.pilot_prefix_problem(parent.upper()), f"ancestor {parent} of {p}")
        # a glob that can match a floor path is refused too
        self.assertIsNotNone(VC.pilot_prefix_problem(".ss*"))
        self.assertIsNotNone(VC.pilot_prefix_problem(".config/g*"))
        self.assertIsNotNone(VC.pilot_prefix_problem(".z*"))

    def test_capsule_surface_leaves_are_allowed_but_never_the_directory_itself(self) -> None:
        for ok in (".claude/skills/steps", ".claude/hooks/ade-guard", ".Claude/Skills/Steps", ".claude/skills/paseo*"):
            self.assertIsNone(VC.pilot_prefix_problem(ok), ok)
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
                "symlink": {f"{H}/.claude/skills/steps": link, f"{H}/.claude/skills/paseo-old": {"state": "absent"}},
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

    def test_owner_and_symlink_target_rules(self) -> None:
        self.assertEqual(_codes(_goal(file={f"{H}/.config/ade-capsule/x": _file(owner="someoneelse")})), ["owner_mismatch"])
        link = {"state": "present", "bundle": "b", "owner": PURE_OWNER, "group": "staff", "conflict_policy": "refuse",
                "target": {"dev_path": "/Users/pilotuser/src/checkout"}}
        self.assertEqual(_codes(_goal(symlink={f"{H}/.claude/skills/steps": link})), ["symlink_dev_path_target"])

    def test_link_writer_glob_and_root_escape(self) -> None:
        ok = {"state": "present", "writer": "third-party"}
        for key in (f"{H}/*", f"{H}/.claude/skills/*", f"{H}/.claude/skills/pa*", f"{H}/.claude/skills/s*", f"{H}/.config/*",
                    f"{H}/.config/ade-capsule*", f"{H}/.config/ade*"):
            self.assertEqual(_codes(_goal(**{"link-writer": {key: ok}})), ["link_writer_escape"], key)
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/.ssh/id*": ok}})), ["dest_privileged_home_path"])
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/.config/g*": ok}})), ["dest_privileged_home_path"])
        self.assertEqual(_codes(_goal(**{"link-writer": {"/Users/other/x*": ok}})), ["dest_outside_owner_home"])
        for key in (f"{H}/.claude/skills/paseo*", f"{H}/.claude/skills/paseo-x*", f"{H}/.config/ade-capsule/sub*"):
            self.assertEqual(_codes(_goal(**{"link-writer": {key: ok}})), [], key)
        # a non-glob link-writer key is a plain path
        self.assertEqual(_codes(_goal(**{"link-writer": {f"{H}/Documents/x": ok}})), ["dest_not_allowlisted"])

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
        stack.enter_context(
            mock.patch.object(_DV, "_default_pw_dir_resolver", lambda name: os.fspath(self.home) if name == CUR_USER else None)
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
        self, dev: Any, name: str, version: int, *, files: dict[str, bytes | None] | None = None, policy: str = "refuse", **kinds: Any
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
        rel = self.root / name
        _H._write_v11_release_dir(
            rel, kr=dev.kr, version=version, host_id=HOST_ID, policy_tar_bytes=dev.pol, goal_doc=goal, blobs=blobs
        )
        return rel

    def world(self, dev: Any) -> dict[str, dict[str, tuple[Any, ...]]]:
        return {"state": _snapshot(dev.state), "home": _snapshot(self.home), "anchor": _snapshot(self.anchor_dir)}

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
        rc, rep = _DV.run_converge(
            dev.state, projection_out=self.root / "proj.json", command=[sys.executable, "-I", "-S", "-c", "pass"], verified_policy_env_contract=True, allow_same_fs_anchor=True
        )
        self.assertEqual(rc, 0, rep)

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
                for dry in (True, False):
                    self.assertPilotRefusal(
                        lambda rel=rel, dry=dry: _DV.verify_and_apply_release(
                            dev.state, release_source=rel, dry_run=dry, projection_out=self.root / "proj.json", **self.kw()
                        ),
                        dev,
                        before,
                    )
                self.assertFalse((self.root / "proj.json").exists())

    def test_the_locked_recheck_refuses_even_with_the_preflight_bypassed(self) -> None:
        dev = self.device(self.pa())
        rel = self.out_of_scope_releases(dev)["dest_not_allowlisted"]
        before = self.world(dev)
        with mock.patch.object(_DV, "_pilot_preflight_staged_release", return_value=None):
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
        # doctor reports it as a typed owner-class finding, read-only
        rep = dev.doctor()
        self.assertEqual(self.world(dev), before, "doctor wrote bytes")
        kinds = [f.get("kind") for f in rep.get("consent_findings", [])] or [
            f.get("kind") for f in rep.get("findings", [])
        ]
        self.assertIn("pilot_allowlist_violation", kinds, rep)
        self.assertEqual(rep["halt_status"], "needs-owner", rep)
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
            before = self.world(dev)
            with self.subTest(over=over):
                self.assertPilotRefusal(lambda: dev.apply(), dev, before)
                self.assertPilotRefusal(
                    lambda: _DV.verify_and_apply_release(dev.state, release_source=dev.release2(), dry_run=True, **self.kw()),
                    dev,
                    self.world(dev),
                )

    def test_pin_survives_other_flags_and_pilot_codes_classify_as_owner_halts(self) -> None:
        dev = self.device(self.pa(), disallow_standing_grants=True, require_briefing_sha256=True, require_complete_display=True)
        cfg = _DV._load_device_config(dev.state)
        self.assertTrue(cfg.disallow_standing_grants and cfg.require_briefing_sha256 and cfg.require_complete_display)
        self.assertEqual(cfg.pilot_allowlist, self.pa())
        self.assertIn("pilot_allowlist_violation", _U1._V11S4._DOCTOR_OWNER_CODES)
        self.assertIn("pilot_allowlist_violation", _DV._REJECTION_LOG_EXEMPT_CODES)


if __name__ == "__main__":
    unittest.main()
