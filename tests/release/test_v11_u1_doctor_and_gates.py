"""Hermetic pure-stdlib tests (`python3 -I -S -W error`) for slice U1-2.

Covers, against the real validator code (no mocks of the code under test):
  * the read-only `doctor` 5-value display halt enum (`halt_status`) and `schema/doctor-report.schema.json`;
  * `N1`: device-pinned production refusal of `TENDCF_ALLOW_SIMULATED_ANCHOR` / `allow_same_fs_anchor`;
  * `E4`: device-side refusal of every `standing-*` and hold path;
  * `N2`: device-pinned mandatory `briefing_sha256` on every v11 per-change accept (including `ordinary`).

Fixtures (TUF keyring, v11 goal/release builders, signer) are reused from `test_v11_device_stage4.py`.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterator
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


# Reuse the shared fixture helpers (and the exact same module instances of tendcf_validate/stage4/TUF/approval_enforce).
_H = _load("_u1_doctor_gates_helpers", REPO / "tests" / "release" / "test_v11_device_stage4.py")
_DV = _H._DV
_V11S4 = _H._V11S4
_TUF = _H._TUF
_AE = _H._AE
_SIGNER = _H._SIGNER
NOW = _H.NOW
HOST_KEY = _H.HOST_KEY
OWNER_KEY = _H.OWNER_KEY
SEED_OWNER = _H.SEED_OWNER
SEED_ADVISOR = bytes([0x53] * 32)
ADVISOR_KEY = "ed25519:" + _SIGNER.public_key_from_seed(SEED_ADVISOR).hex()
CUR_USER = _H.CUR_USER
CUR_GROUP = _H.CUR_GROUP

SCHEMA_PATH = REPO / "schema" / "doctor-report.schema.json"
VALIDATOR_PY = REPO / "tools" / "tendcf_validate.py"
EXPECTED_HALT = ("self-clearing", "needs-reconverge", "needs-owner", "needs-release", "integrity")
HOST_ID = "mac-u1"
DOMAINS = ["device-trust", "dotfiles"]


# ---------------------------------------------------------------------------
# Tiny JSON-Schema (draft 2020-12 subset) validator: stdlib only, enough for schema/doctor-report.schema.json.
# ---------------------------------------------------------------------------


def _schema_errors(root: dict[str, Any], inst: Any, schema: dict[str, Any] | None = None, at: str = "$") -> list[str]:
    sch = root if schema is None else schema
    errs: list[str] = []
    if "$ref" in sch:
        ref = sch["$ref"]
        assert ref.startswith("#/"), ref
        node: Any = root
        for part in ref[2:].split("/"):
            node = node[part]
        errs += _schema_errors(root, inst, node, at)
    types = {
        "object": dict,
        "array": list,
        "string": str,
        "null": type(None),
        "integer": int,
        "boolean": bool,
    }

    def _is(t: str, v: Any) -> bool:
        if t == "integer":
            return isinstance(v, int) and not isinstance(v, bool)
        if t == "boolean":
            return isinstance(v, bool)
        return isinstance(v, types[t]) and not (t in ("object", "array", "string") and isinstance(v, bool))

    if "type" in sch:
        wanted = sch["type"] if isinstance(sch["type"], list) else [sch["type"]]
        if not any(_is(t, inst) for t in wanted):
            return errs + [f"{at}: type {type(inst).__name__} not in {wanted}"]
    if "const" in sch and inst != sch["const"]:
        errs.append(f"{at}: {inst!r} != const {sch['const']!r}")
    if "enum" in sch and inst not in sch["enum"]:
        errs.append(f"{at}: {inst!r} not in enum")
    if isinstance(inst, str) and "minLength" in sch and len(inst) < sch["minLength"]:
        errs.append(f"{at}: shorter than minLength")
    if isinstance(inst, int) and not isinstance(inst, bool) and "minimum" in sch and inst < sch["minimum"]:
        errs.append(f"{at}: below minimum")
    if isinstance(inst, list):
        if "minItems" in sch and len(inst) < sch["minItems"]:
            errs.append(f"{at}: fewer than minItems")
        if "maxItems" in sch and len(inst) > sch["maxItems"]:
            errs.append(f"{at}: more than maxItems")
        if "items" in sch:
            for i, item in enumerate(inst):
                errs += _schema_errors(root, item, sch["items"], f"{at}[{i}]")
    if isinstance(inst, dict):
        for req in sch.get("required", []):
            if req not in inst:
                errs.append(f"{at}: missing required {req!r}")
        props = sch.get("properties", {})
        for k, sub in props.items():
            if k in inst:
                errs += _schema_errors(root, inst[k], sub, f"{at}.{k}")
        if sch.get("additionalProperties") is False:
            for k in inst:
                if k not in props:
                    errs.append(f"{at}: unexpected property {k!r}")
    if "oneOf" in sch:
        ok = sum(1 for sub in sch["oneOf"] if not _schema_errors(root, inst, sub, at))
        if ok != 1:
            errs.append(f"{at}: matched {ok} oneOf branches (need exactly 1)")
    if "allOf" in sch:
        for sub in sch["allOf"]:
            errs += _schema_errors(root, inst, sub, at)
    if "if" in sch:
        if not _schema_errors(root, inst, sch["if"], at):
            if "then" in sch:
                errs += _schema_errors(root, inst, sch["then"], at)
        elif "else" in sch:
            errs += _schema_errors(root, inst, sch["else"], at)
    return errs


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


def _snapshot(root: Path) -> dict[str, tuple[Any, ...]]:
    """Byte-exact structural snapshot (kind, mode, size, content digest / link target); excludes mtimes."""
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


def _independent_tmp_parent(ref: Path) -> Path | None:
    """A writable directory on a DIFFERENT filesystem (`st_dev`) than `ref`, or `None` if the host has none."""
    ref_dev = os.stat(ref).st_dev
    for cand in ("/dev/shm", f"/run/user/{os.getuid()}", "/var/tmp", "/tmp"):
        if os.path.isdir(cand) and os.access(cand, os.W_OK | os.X_OK) and os.stat(cand).st_dev != ref_dev:
            return Path(cand)
    return None


@contextlib.contextmanager
def _env(**overrides: str | None) -> Iterator[None]:
    """Hermetic env: no ambient anchor pins; `overrides` set (str) or removed (None)."""
    # Host pollution guard: besides the env pins, the validator ALWAYS inspects the system locator `/etc/tendcf/rollback-anchor.path`
    # when present, so point that default at a path that cannot exist for the duration of the block.
    with mock.patch.dict(os.environ), mock.patch.object(
        _DV, "DEFAULT_ANCHOR_LOCATOR_FILE", Path("/nonexistent-tendcf-u1-test/rollback-anchor.path")
    ):
        for k in ("TENDCF_ROLLBACK_ANCHOR", "TENDCF_ANCHOR_LOCATOR_FILE", "TENDCF_ALLOW_SIMULATED_ANCHOR"):
            os.environ.pop(k, None)
        for k, v in overrides.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield


def _per_change_record(
    prop: dict[str, Any], *, seq: int, briefing: bool, baseline: bool = False, verdict: str = "accept",
    refused: list[str] | None = None,
) -> bytes:
    rec: dict[str, Any] = {
        "schema_version": 11,
        "record_kind": "per-change",
        "host": HOST_KEY,
        "signer": OWNER_KEY,
        "sig_alg": "ed25519",
        "nonce": prop["nonce"],
        "approval_seq": seq,
        "proposed_sha256": prop["proposed_sha256"],
        "verdict": verdict,
        "ceremony_class": prop.get("ceremony_class", "baseline"),
    }
    if baseline:
        rec["ceremony_class"] = "baseline"
    else:
        rec["baseline_sha256"] = prop.get("baseline_sha256")
    if briefing:
        rec["briefing_sha256"] = prop["briefing_sha256"]
    if refused is not None:
        rec["refused"] = refused
    return _H._sign_approval_record(rec, SEED_OWNER)


class _Device:
    """A committed (init -> propose -> accept -> apply-user) v11 device in a private temp root."""

    def __init__(
        self,
        root: Path,
        *,
        anchor: Path,
        flags: dict[str, bool] | None = None,
        same_fs: bool,
        apply: bool = True,
    ) -> None:
        self.root = root
        self.same_fs = same_fs
        self.kr = _H._make_tuf_keyring()
        self.pol = _H._build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")
        self.state = root / "state"
        self.home = root / "home"
        self.home.mkdir(mode=0o755)
        self.anchor = anchor
        self.dest = self.home / "config.txt"
        self.flags = dict(flags or {})
        _DV.init_device_state(
            self.state,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id=HOST_ID,
            host_key=HOST_KEY,
            max_schema_version=11,
            expected_supervisor="launchd",
            bootstrap_owner_keys=(OWNER_KEY,),
            rollback_anchor_path=anchor,
            now=NOW,
            **self.flags,
        )
        self.content_v1 = b"line1\nline2\n"
        self.rel1 = self._release(root / "rel1", 1, self.content_v1)
        self.prop1 = _DV.propose_release(
            self.state, release_source=self.rel1, confirmed_domains=DOMAINS, now=NOW, **self._anc_kw()
        )
        _DV.accept_release(
            self.state,
            release_source=self.rel1,
            record_bytes=_per_change_record(self.prop1, seq=1, briefing=True, baseline=True),
            confirmed_domains=DOMAINS,
            now=NOW,
            **self._anc_kw(),
        )
        if apply:
            self.apply()

    def _anc_kw(self) -> dict[str, Any]:
        return {"allow_same_fs_anchor": True} if self.same_fs else {}

    def goal(self, content: bytes) -> dict[str, Any]:
        sha = _H._sha256_pref(content)
        goal = _H._build_v11_goal(
            policy_tar_bytes=self.pol,
            files={
                os.fspath(self.dest): {
                    "state": "present",
                    "bundle": "dotfiles",
                    "owner": CUR_USER,
                    "group": CUR_GROUP,
                    "mode": "0644",
                    "conflict_policy": "refuse",
                    "content": {"blob": {"sha256": sha, "size_bytes": len(content)}},
                }
            },
        )
        # A covered signer (for standing/hold tests); a per-change fixture never uses it.
        goal["domains"]["device-trust"]["entries"]["advisor-key"][ADVISOR_KEY] = {
            "role": "covered-signer",
            "state": "present",
        }
        return goal

    def _release(self, rel_dir: Path, version: int, content: bytes) -> Path:
        _H._write_v11_release_dir(
            rel_dir,
            kr=self.kr,
            version=version,
            host_id=HOST_ID,
            policy_tar_bytes=self.pol,
            goal_doc=self.goal(content),
            blobs={_H._sha256_pref(content): content},
        )
        return rel_dir

    def release2(self, content: bytes = b"line1\nline2\nline3\n") -> Path:
        return self._release(self.root / "rel2", 2, content)

    def apply(self) -> dict[str, Any]:
        return _DV.apply_v11_user_state(self.state, now=NOW, **self._anc_kw())

    def doctor(self, **kw: Any) -> dict[str, Any]:
        kw.setdefault("now", NOW)
        return _DV.doctor_device_state(self.state, **self._anc_kw(), **kw)

    def rewrite_config(self, **changes: Any) -> None:
        """Rewrite `device-config.json` (simulating an out-of-band/volume change) in canonical form, mode 0600."""
        cfg_path = self.state / "device-config.json"
        doc = json.loads(cfg_path.read_text(encoding="utf-8"))
        for k, v in changes.items():
            if v is None:
                doc.pop(k, None)
            else:
                doc[k] = v
        cfg_path.write_bytes(_TUF.jcs_bytes(doc))
        os.chmod(cfg_path, 0o600)


def _tmp_root() -> tuple[tempfile.TemporaryDirectory[str], Path]:
    td = tempfile.TemporaryDirectory(prefix="tendcf-u1-doctor-")
    root = Path(td.name).resolve()
    os.chmod(root, 0o700)
    return td, root


# ---------------------------------------------------------------------------
# 1a. Pure classifier
# ---------------------------------------------------------------------------


class TestHaltClassifier(unittest.TestCase):
    classify = staticmethod(_V11S4.classify_doctor_halt_status)

    def test_constant_is_exactly_the_five_values_in_severity_order(self) -> None:
        self.assertEqual(_V11S4.DOCTOR_HALT_STATUSES, EXPECTED_HALT)
        self.assertEqual(len(set(EXPECTED_HALT)), 5)
        for v in EXPECTED_HALT:
            self.assertEqual(v, v.lower())
            self.assertNotIn("_", v)

    def test_clean_ok_is_none_and_only_then(self) -> None:
        self.assertIsNone(self.classify("ok", []))
        # A tuple is not a `list`: a malformed stage result, never "no findings".
        self.assertEqual(self.classify("ok", ()), "integrity")  # type: ignore[arg-type]
        self.assertEqual(self.classify("findings", ({"code": "missing_entry"},)), "integrity")  # type: ignore[arg-type]
        # Non-ok without findings is inconsistent -> fail closed, never None.
        for status in ("findings", "busy", "refused", "", "weird"):
            self.assertEqual(self.classify(status, []), "integrity", status)
        # `ok` WITH findings is self-contradictory: fail closed to integrity, NOT the (mild) class of the finding.
        self.assertEqual(self.classify("ok", [{"code": "missing_entry"}]), "integrity")
        self.assertEqual(self.classify("ok", [{"code": "state_busy"}]), "integrity")

    def test_each_code_class(self) -> None:
        cases = {
            "self-clearing": ["state_busy"],
            "needs-reconverge": [
                "missing_entry", "content_mismatch", "mode_mismatch", "ownership_mismatch", "type_mismatch",
                "hardlinked_entry", "target_mismatch", "tombstone_present", "extra_managed_link",
                "orphaned_managed_link", "missing_parent", "interrupted_claim_slot", "interrupted_parent_stage",
            ],
            "needs-owner": ["consent_required", "approval_required", "pending_owner_consent", "pending_release_needs_owner"],
            "needs-release": ["tuf_expired", "metadata_expired"],
            "integrity": [
                "missing_generation_target", "generation_not_traversable", "legacy_quarantine_claim", "io_error",
                "parent_symlink_escape", "ledger_corrupt", "approval_store_lost", "rollback_anchor_unavailable",
                "rollback_anchor_same_domain", "simulated_anchor_disallowed", "standing_grant_present",
                "approval_baseline_mismatch", "approval_hwm_mismatch", "pending_actuation_unreconciled",
                "approval_provisioning_incomplete", "tombstone_context_mismatch", "integrity_error",
            ],
        }
        for want, codes in cases.items():
            for code in codes:
                self.assertEqual(self.classify("findings", [{"code": code}]), want, code)

    def test_fail_closed_for_unknown_inconclusive_missing_and_malformed(self) -> None:
        bad_items: list[Any] = [
            {"code": "INCONCLUSIVE"},
            {"code": "inconclusive"},
            {"code": "totally_new_code"},
            {"code": ""},
            {"code": None},
            {"code": 7},
            {"code": ["missing_entry"]},
            {"detail": "no code at all"},
            {},
            "missing_entry",
            None,
            ["code"],
        ]
        for item in bad_items:
            self.assertEqual(self.classify("findings", [item]), "integrity", repr(item))
            self.assertEqual(self.classify("ok", [item]), "integrity", repr(item))
        # A non-sequence findings value is itself an integrity failure.
        self.assertEqual(self.classify("findings", None), "integrity")  # type: ignore[arg-type]
        self.assertEqual(self.classify("ok", "x"), "integrity")  # type: ignore[arg-type]
        # An unknown code mixed with a mild one still escalates.
        self.assertEqual(self.classify("findings", [{"code": "state_busy"}, {"code": "INCONCLUSIVE"}]), "integrity")

    def test_unknown_status_with_mild_findings_and_a_broken_classifier_fail_closed(self) -> None:
        mild = [{"code": "state_busy"}]
        for bad_status in ("INCONCLUSIVE", "error", "", None, "OK", "applied"):
            with self.subTest(status=bad_status):
                self.assertEqual(_V11S4.classify_doctor_halt_status(bad_status, mild), "integrity")  # type: ignore[arg-type]
        # The three real statuses still classify by finding.
        for good in ("findings", "busy"):
            self.assertEqual(_V11S4.classify_doctor_halt_status(good, mild), "self-clearing")
        # `_doctor_halt_status` (tendcf_validate side): a broken/missing classifier is an integrity failure, never `None`,
        # except for a provably clean report (which needs no classifier).
        with mock.patch.object(_DV, "_get_v11_stage4", side_effect=RuntimeError("stage4 corrupt")):
            self.assertEqual(_DV._doctor_halt_status("findings", mild), "integrity")
            self.assertEqual(_DV._doctor_halt_status("ok", None), "integrity")  # type: ignore[arg-type]
            self.assertEqual(_DV._doctor_halt_status("ok", ""), "integrity")  # type: ignore[arg-type]
            self.assertEqual(_DV._doctor_halt_status("ok", [{"code": "state_busy"}]), "integrity")
            self.assertIsNone(_DV._doctor_halt_status("ok", []))

    def test_severity_lattice_highest_wins_in_every_order(self) -> None:
        by_class = {
            "self-clearing": {"code": "state_busy"},
            "needs-reconverge": {"code": "missing_entry"},
            "needs-owner": {"code": "consent_required"},
            "needs-release": {"code": "tuf_expired"},
            "integrity": {"code": "io_error"},
        }
        import itertools

        for r in range(1, 6):
            for combo in itertools.combinations(EXPECTED_HALT, r):
                expect = max(combo, key=EXPECTED_HALT.index)
                for perm in itertools.permutations(combo):
                    self.assertEqual(self.classify("findings", [by_class[c] for c in perm]), expect, perm)

    def test_every_stage4_code_is_explicitly_mapped_not_defaulted(self) -> None:
        src = (REPO / "tools" / "v11_device_stage4.py").read_text(encoding="utf-8")
        emitted = set(re.findall(r'code="([a-z_0-9]+)"', src)) | set(re.findall(r'"code": "([a-z_0-9]+)"', src))
        explicit = (
            _V11S4._DOCTOR_SELF_CLEARING_CODES
            | _V11S4._DOCTOR_RECONVERGE_CODES
            | _V11S4._DOCTOR_OWNER_CODES
            | _V11S4._DOCTOR_RELEASE_CODES
            | _V11S4._DOCTOR_INTEGRITY_CODES
        )
        self.assertTrue(emitted)
        self.assertEqual(sorted(emitted - explicit), [], "stage4 emits codes with no explicit halt class")
        # The five sets are pairwise disjoint (no code can be silently double-classified).
        sets = [
            _V11S4._DOCTOR_SELF_CLEARING_CODES, _V11S4._DOCTOR_RECONVERGE_CODES, _V11S4._DOCTOR_OWNER_CODES,
            _V11S4._DOCTOR_RELEASE_CODES, _V11S4._DOCTOR_INTEGRITY_CODES,
        ]
        for i, a in enumerate(sets):
            for b in sets[i + 1:]:
                self.assertEqual(a & b, frozenset())


# ---------------------------------------------------------------------------
# 1b. Schema contract
# ---------------------------------------------------------------------------


class TestDoctorReportSchema(unittest.TestCase):
    def test_enum_in_schema_matches_code(self) -> None:
        sch = _load_schema()
        self.assertEqual(tuple(sch["$defs"]["halt_status_value"]["enum"]), _V11S4.DOCTOR_HALT_STATUSES)

    def test_validator_accepts_and_rejects_the_contract(self) -> None:
        sch = _load_schema()
        ok = {"status": "ok", "halt_status": None, "finding_count": 0, "findings": []}
        self.assertEqual(_schema_errors(sch, ok), [])
        busy = {
            "status": "busy", "halt_status": "self-clearing", "finding_count": 1,
            "findings": [{"code": "state_busy", "domain": "device-trust", "path": "/s", "detail": "x"}],
        }
        self.assertEqual(_schema_errors(sch, busy), [])
        refusal = {"status": "refused", "code": "no_active_generation", "error": "REFUSED", "halt_status": "integrity"}
        self.assertEqual(_schema_errors(sch, refusal), [])
        bad = [
            {**ok, "halt_status": "integrity"},  # ok must be null
            {**ok, "halt_status": "ok"},
            {**busy, "halt_status": None},  # non-ok must not be null
            {**busy, "halt_status": "self_clearing"},  # wrong spelling
            {**busy, "halt_status": "Needs-Owner"},
            {**busy, "findings": [], "finding_count": 0},  # non-ok without findings
            {k: v for k, v in busy.items() if k != "halt_status"},
            {**ok, "extra": 1},
            {**refusal, "halt_status": None},
            {k: v for k, v in refusal.items() if k != "halt_status"},
            {**busy, "findings": [{"detail": "no code"}]},
        ]
        for inst in bad:
            self.assertNotEqual(_schema_errors(sch, inst), [], inst)


# ---------------------------------------------------------------------------
# 1c. run_v11_doctor (real filesystem, minimal state)
# ---------------------------------------------------------------------------


class TestRunV11DoctorHaltStatus(unittest.TestCase):
    def setUp(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.root = root
        self.state = root / "state"
        self.state.mkdir(mode=0o700)
        self.home = root / "home"
        self.home.mkdir(mode=0o755)
        self.blob = b"hello\n"
        self.dest = self.home / "a.txt"
        pol = _H._build_tar({"promises.cf": (0o644, b"# ok\n")}, prefix="policy/")
        self.goal = _H._build_v11_goal(
            policy_tar_bytes=pol,
            files={
                os.fspath(self.dest): {
                    "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "mode": "0644",
                    "conflict_policy": "refuse",
                    "content": {"blob": {"sha256": _H._sha256_pref(self.blob), "size_bytes": len(self.blob)}},
                }
            },
        )

    def _run(self) -> dict[str, Any]:
        return _V11S4.run_v11_doctor(self.state, goal_doc=self.goal, pw_dir_resolver=lambda _u: os.fspath(self.root))

    def test_ok_missing_drift_and_interrupted_slot(self) -> None:
        sch = _load_schema()
        rep = self._run()
        self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "needs-reconverge"), rep)
        self.assertEqual([f["code"] for f in rep["findings"]], ["missing_entry"])
        self.assertEqual(_schema_errors(sch, rep), [])

        self.dest.write_bytes(self.blob)
        os.chmod(self.dest, 0o644)
        rep = self._run()
        self.assertEqual((rep["status"], rep["halt_status"], rep["finding_count"]), ("ok", None, 0), rep)
        self.assertEqual(_schema_errors(sch, rep), [])

        os.chmod(self.dest, 0o600)
        rep = self._run()
        self.assertEqual(rep["halt_status"], "needs-reconverge")
        self.assertIn("mode_mismatch", [f["code"] for f in rep["findings"]])
        os.chmod(self.dest, 0o644)
        self.dest.write_bytes(b"tampered\n")
        os.chmod(self.dest, 0o644)
        rep = self._run()
        self.assertIn("content_mismatch", [f["code"] for f in rep["findings"]])
        self.assertEqual(rep["halt_status"], "needs-reconverge")
        self.dest.write_bytes(self.blob)

        (self.state / "claims").mkdir(mode=0o700)
        (self.state / "claims" / "claim-1-aaaa").mkdir(mode=0o700)
        rep = self._run()
        self.assertIn("interrupted_claim_slot", [f["code"] for f in rep["findings"]])
        self.assertEqual(rep["halt_status"], "needs-reconverge")

    def _resolver(self) -> Any:
        return lambda _u: os.fspath(self.root)

    def _reconcile(self) -> tuple[list[str], list[dict[str, str]]]:
        """The REAL reconciliation, run against the same state (mutates: removes what it recovers). Returns its result."""
        return _V11S4._reconcile_interrupted_claims(
            self.state, self.goal, tombstone_entries_map={}, prev_by_norm={}, staged_trees={}, generations_root=None,
            pw_dir_resolver=self._resolver(), allow_privileged=True,
            extra_state_dirs=(os.fspath(self.state), os.path.realpath(os.fspath(self.state))),
        )

    def _claim_meta(self, entry: Path | None = None, **over: Any) -> bytes:
        st = os.lstat(entry) if entry is not None else None
        meta: dict[str, Any] = {
            "schema_version": 2, "dest_path": os.fspath(self.dest), "expected_kind": "reg",
            "removal_intent": "tombstone_file", "domain": "dotfiles",
            "expected_dev": st.st_dev if st else 1, "expected_ino": st.st_ino if st else 2,
            "owner": CUR_USER, "expected_target": None, "allow_privileged": True,
        }
        meta.update(over)
        return json.dumps(meta).encode("utf-8")

    def test_doctor_diagnosis_matches_what_reconciliation_actually_does_for_claims_and_parent_stage(self) -> None:
        """Every `needs-reconverge` interruption genuinely reconciles; every one reconciliation refuses is `integrity`."""
        sch = _load_schema()
        self.dest.write_bytes(self.blob)
        os.chmod(self.dest, 0o644)
        claims = self.state / "claims"
        pstage = self.state / "parent-stage"
        stage_name = "parent-stage-123-0123456789abcdef"

        def mk_claim(name: str, **kw: Any) -> Any:
            def populate() -> None:
                slot = claims / name
                slot.mkdir(parents=True, mode=0o700)
                if kw.get("entry"):
                    (slot / "entry").write_bytes(b"x")
                if "meta" in kw:
                    meta = kw["meta"]
                    (slot / "meta.json").write_bytes(meta() if callable(meta) else meta)
                if kw.get("tmp_meta"):
                    (slot / ".tmp-meta.json-1").write_bytes(b"{}")
                if kw.get("extra_file"):
                    (slot / "extra").write_bytes(b"x")
                if kw.get("extra_dir"):
                    (slot / "extra-dir").mkdir(mode=0o700)
                if kw.get("meta_dir"):
                    (slot / "meta.json").mkdir(mode=0o700)
                if kw.get("meta_symlink"):
                    (slot / "meta.json").symlink_to("/etc/hostname")
                if kw.get("vacate_dest"):
                    self.dest.unlink()
            return populate

        def restorable_meta(**over: Any) -> Any:
            return lambda: self._claim_meta(claims / "claim-valid" / "entry", **over)

        def mk_stage(kind: str) -> Any:
            def populate() -> None:
                pstage.mkdir(mode=0o700, exist_ok=True)
                if kind == "empty_dir":
                    (pstage / stage_name).mkdir(mode=0o700)
                elif kind == "nonempty_dir":
                    (pstage / stage_name).mkdir(mode=0o700)
                    (pstage / stage_name / "leftover").write_bytes(b"x")
                elif kind == "bad_name":
                    (pstage / "unexpected-name").mkdir(mode=0o700)
                elif kind == "file":
                    (pstage / stage_name).write_bytes(b"x")
            return populate

        # outcome: "clean" (reconciliation recovers it with no conflict), "refused" (raises, slot preserved) or
        # "conflict" (restores but reports an identity conflict, which aborts `apply` with `claim_identity_conflict`).
        PCR = "pending_claim_recovery_required"
        ICS = "interrupted_claim_slot"
        cases = [
            ("claim-empty", mk_claim("claim-1-empty"), ICS, "needs-reconverge", "clean"),
            ("claim-preclaim", mk_claim("claim-2-pre", meta=b"{}", tmp_meta=True), ICS, "needs-reconverge", "clean"),
            ("claim-restorable", mk_claim("claim-valid", entry=True, meta=restorable_meta(), vacate_dest=True),
             ICS, "needs-reconverge", "clean"),
            ("claim-stale-identity", mk_claim("claim-valid", entry=True, meta=restorable_meta(expected_ino=987654321),
                                              vacate_dest=True), PCR, "integrity", "conflict"),
            ("claim-stale-device", mk_claim("claim-valid", entry=True, meta=restorable_meta(expected_dev=987654321),
                                            vacate_dest=True), PCR, "integrity", "conflict"),
            ("claim-wrong-kind", mk_claim("claim-valid", entry=True, meta=restorable_meta(expected_kind="symlink"),
                                          vacate_dest=True), PCR, "integrity", "conflict"),
            ("claim-occupied-destination", mk_claim("claim-valid", entry=True, meta=restorable_meta()), PCR, "integrity", "refused"),
            ("claim-extra-file", mk_claim("claim-valid", entry=True, meta=restorable_meta(), vacate_dest=True, extra_file=True),
             PCR, "integrity", "refused"),
            ("claim-extra-dir", mk_claim("claim-valid", entry=True, meta=restorable_meta(), vacate_dest=True, extra_dir=True),
             PCR, "integrity", "refused"),
            ("claim-tmp-meta-beside-entry", mk_claim("claim-valid", entry=True, meta=restorable_meta(), vacate_dest=True,
                                                     tmp_meta=True), PCR, "integrity", "refused"),
            ("preclaim-meta-is-a-directory", mk_claim("claim-8-metadir", meta_dir=True), PCR, "integrity", "refused"),
            ("preclaim-meta-is-a-symlink", mk_claim("claim-9-metalink", meta_symlink=True), PCR, "integrity", "refused"),
            ("claimed-meta-is-a-directory", mk_claim("claim-a-metadir2", entry=True, meta_dir=True), PCR, "integrity", "refused"),
            ("claim-missing-meta", mk_claim("claim-3-nometa", entry=True), PCR, "integrity", "refused"),
            ("claim-corrupt-meta", mk_claim("claim-4-bad", entry=True, meta=b"{not json"), PCR, "integrity", "refused"),
            ("claim-legacy-meta", mk_claim("claim-5-old", entry=True, meta=self._claim_meta(schema_version=1)), PCR, "integrity", "refused"),
            ("claim-bad-fields", mk_claim("claim-6-fields", entry=True, meta=self._claim_meta(expected_kind="bogus")),
             PCR, "integrity", "refused"),
            ("not-a-claim-name", mk_claim("not-a-claim"), PCR, "integrity", "refused"),
            ("stage-empty-dir", mk_stage("empty_dir"), "interrupted_parent_stage", "needs-reconverge", "clean"),
            ("stage-nonempty-dir", mk_stage("nonempty_dir"), PCR, "integrity", "refused"),
            ("stage-unexpected-name", mk_stage("bad_name"), PCR, "integrity", "refused"),
            ("stage-regular-file", mk_stage("file"), PCR, "integrity", "refused"),
        ]
        for label, populate, code, halt, outcome in cases:
            with self.subTest(case=label):
                for d in (claims, pstage):
                    shutil.rmtree(d, ignore_errors=True)
                self.dest.write_bytes(self.blob)
                os.chmod(self.dest, 0o644)
                populate()
                rep = self._run()
                interruption = [f["code"] for f in rep["findings"] if f["code"] in (
                    "interrupted_claim_slot", "interrupted_parent_stage", "pending_claim_recovery_required")]
                self.assertEqual(interruption, [code], rep)
                self.assertEqual(rep["halt_status"], halt, rep)
                self.assertEqual(_schema_errors(sch, rep), [])
                # The real reconciliation must agree with the diagnosis.
                leftovers_before = {d.name: _snapshot(d) for d in (claims, pstage) if d.exists()}
                if outcome == "refused":
                    with self.assertRaises(_V11S4.V11Stage4Error) as cm:
                        self._reconcile()
                    self.assertEqual(cm.exception.code, PCR, label)
                    leftovers_after = {d.name: _snapshot(d) for d in (claims, pstage) if d.exists()}
                    self.assertEqual(leftovers_after, leftovers_before, "a refused interruption was not preserved byte-for-byte")
                else:
                    _recovered, conflicts = self._reconcile()
                    self.assertFalse(
                        [n for d in (claims, pstage) if d.exists() for n in os.listdir(d)],
                        "reconciliation left the interruption behind")
                    if outcome == "clean":
                        self.assertEqual(conflicts, [], label)
                    else:
                        # `apply` aborts on this with `claim_identity_conflict` (an integrity halt), matching the diagnosis.
                        self.assertEqual([c["reason"] for c in conflicts], ["claim_identity_mismatch"], label)
        for d in (claims, pstage):
            shutil.rmtree(d, ignore_errors=True)

    def test_claim_whose_destination_parent_is_on_another_device_is_unrecoverable(self) -> None:
        """`renameat` cannot restore across a device or Linux mount boundary (EXDEV), so doctor must not call it routine."""
        self.dest.write_bytes(self.blob)
        os.chmod(self.dest, 0o644)
        slot = self.state / "claims" / "claim-valid"
        slot.mkdir(parents=True, mode=0o700)
        (slot / "entry").write_bytes(b"x")
        (slot / "meta.json").write_bytes(self._claim_meta(slot / "entry"))
        self.dest.unlink()
        self.assertEqual(self._run()["halt_status"], "needs-reconverge")  # baseline: same device is recoverable
        real_open, real_fstat, real_rec = _V11S4.open_parent_nofollow_verified, os.fstat, _V11S4._doctor_claim_slot_recoverable
        real_mnt = _V11S4._read_linux_fd_mount_id
        opened: list[int] = []
        inside = [False]

        def recording_open(*a: Any, **kw: Any) -> Any:
            ph = real_open(*a, **kw)
            if inside[0]:
                opened.append(ph.dir_fd)
            return ph

        def other_device_fstat(fd: Any, *a: Any, **kw: Any) -> Any:
            st = real_fstat(fd, *a, **kw)
            if inside[0] and fd in opened:
                vals = list(st)
                vals[2] = st.st_dev + 1  # st_dev index in the os.stat_result sequence
                return os.stat_result(vals)
            return st

        dest_mount_checks: list[int] = []

        def other_mount_id(fd: int) -> int | None:
            mid = real_mnt(fd)
            if inside[0] and fd in opened and mid is not None:
                dest_mount_checks.append(fd)  # proves the destination-parent comparison itself was reached
                return mid + 1  # same st_dev, different mount: a bind-mount boundary
            return mid

        def scoped_recoverable(*a: Any, **kw: Any) -> bool:
            inside[0] = True
            try:
                return real_rec(*a, **kw)
            finally:
                inside[0] = False

        cases = [("distinct st_dev", mock.patch.object(_V11S4.os, "fstat", other_device_fstat))]
        probe_fd = os.open(os.fspath(self.state), os.O_RDONLY | os.O_DIRECTORY)
        try:
            has_mnt_id = real_mnt(probe_fd) is not None
        finally:
            os.close(probe_fd)
        if has_mnt_id:
            cases.append(("same st_dev, distinct mnt_id", mock.patch.object(_V11S4, "_read_linux_fd_mount_id", other_mount_id)))
        for label, boundary in cases:
            with self.subTest(boundary=label):
                opened.clear()  # a closed fd number from an earlier subtest may be recycled for another directory
                dest_mount_checks.clear()
                with mock.patch.object(_V11S4, "open_parent_nofollow_verified", recording_open), \
                        mock.patch.object(_V11S4, "_doctor_claim_slot_recoverable", scoped_recoverable), boundary:
                    rep = self._run()
                self.assertEqual(rep["halt_status"], "integrity", rep)
                self.assertIn("pending_claim_recovery_required", [f["code"] for f in rep["findings"]])
                if label.endswith("distinct mnt_id"):
                    self.assertGreaterEqual(len(dest_mount_checks), 1, "the destination-parent mount comparison was never reached")
        self.assertEqual(self._run()["halt_status"], "needs-reconverge")  # unpatched: still routine
        shutil.rmtree(self.state / "claims", ignore_errors=True)

    def test_legacy_quarantine_claim_and_symlink_drift_escalate_to_integrity(self) -> None:
        self.dest.write_bytes(self.blob)
        os.chmod(self.dest, 0o644)
        qdir = self.state / "quarantine" / "blobs"
        qdir.mkdir(parents=True, mode=0o700)
        os.chmod(self.state / "quarantine", 0o700)
        (qdir / ".qclaim-12345-0123456789ab").write_bytes(b"")
        rep = self._run()
        self.assertIn("legacy_quarantine_claim", [f["code"] for f in rep["findings"]])
        self.assertEqual(rep["halt_status"], "integrity", rep)
        # integrity outranks a simultaneous reconverge finding.
        self.dest.unlink()
        rep = self._run()
        self.assertEqual({f["code"] for f in rep["findings"]} >= {"missing_entry", "legacy_quarantine_claim"}, True)
        self.assertEqual(rep["halt_status"], "integrity")


# ---------------------------------------------------------------------------
# 1d. doctor_device_state end to end (all five values) + CLI
# ---------------------------------------------------------------------------


class TestDoctorDeviceHaltStatus(unittest.TestCase):
    def setUp(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.root = root
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        with _env():  # hermetic: no ambient anchor pins / system locator while the fixture is built
            self.dev = _Device(root, anchor=anchor_dir / "anchor.json", same_fs=True)

    def test_all_five_values_through_the_real_doctor(self) -> None:
        sch = _load_schema()
        dev = self.dev
        with _env():
            # ok
            rep = dev.doctor()
            self.assertEqual((rep["status"], rep["halt_status"], rep["finding_count"]), ("ok", None, 0), rep)
            self.assertEqual(_schema_errors(sch, rep), [])

            # self-clearing: the state lock is held by someone else.
            lock_fd = os.open(dev.state / "lock", os.O_RDWR)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                busy = dev.doctor()
            finally:
                os.close(lock_fd)
            self.assertEqual((busy["status"], busy["halt_status"]), ("busy", "self-clearing"), busy)
            self.assertEqual(_schema_errors(sch, busy), [])
            self.assertEqual(dev.doctor()["status"], "ok")  # self-clearing: next run is clean again

            # needs-reconverge: live drift on an intact committed generation.
            good = dev.dest.read_bytes()
            dev.dest.write_bytes(b"drifted\n")
            os.chmod(dev.dest, 0o644)
            drift = dev.doctor()
            self.assertEqual((drift["status"], drift["halt_status"]), ("findings", "needs-reconverge"), drift)
            self.assertEqual(_schema_errors(sch, drift), [])
            dev.dest.write_bytes(good)
            os.chmod(dev.dest, 0o644)
            self.assertEqual(dev.doctor()["status"], "ok")
            os.chmod(dev.dest, 0o600)
            self.assertEqual(dev.doctor()["halt_status"], "needs-reconverge")  # mode drift
            os.chmod(dev.dest, 0o644)
            dev.dest.unlink()
            self.assertEqual(dev.doctor()["halt_status"], "needs-reconverge")  # missing entry
            self.assertEqual(dev.apply()["status"], "applied")  # re-convergence clears it
            self.assertEqual(dev.doctor()["halt_status"], None)

            # needs-release: persisted TUF targets metadata expired (targets valid 30d, root 365d).
            expired = dev.doctor(now=NOW + datetime.timedelta(days=31))
            self.assertEqual((expired["status"], expired["halt_status"]), ("findings", "needs-release"), expired)
            self.assertEqual([f["code"] for f in expired["findings"]], ["tuf_expired"])
            self.assertEqual(_schema_errors(sch, expired), [])
            both = dev.doctor(now=NOW + datetime.timedelta(days=400))
            self.assertEqual([f["code"] for f in both["findings"]], ["tuf_expired", "tuf_expired"])
            self.assertEqual(both["halt_status"], "needs-release")
            # Not yet expired one second before the targets expiry.
            edge = dev.doctor(now=NOW + datetime.timedelta(days=30, seconds=-1))
            self.assertEqual(edge["halt_status"], None, edge)

            # lattice on a real report: needs-release outranks needs-reconverge.
            dev.dest.write_bytes(b"drifted again\n")
            os.chmod(dev.dest, 0o644)
            mixed = dev.doctor(now=NOW + datetime.timedelta(days=31))
            self.assertEqual({f["code"] for f in mixed["findings"]}, {"tuf_expired", "content_mismatch"})
            self.assertEqual(mixed["halt_status"], "needs-release")
            dev.dest.write_bytes(good)
            os.chmod(dev.dest, 0o644)

            # integrity: approval replay-store lost (witness still enrolled) -> consent_witness_error finding.
            shutil.rmtree(dev.state / "approval" / "replay-store")
            lost = dev.doctor()
            self.assertEqual((lost["status"], lost["halt_status"]), ("findings", "integrity"), lost)
            self.assertTrue(any(f.get("kind") == "consent_witness_error" for f in lost["findings"]), lost)
            self.assertEqual(_schema_errors(sch, lost), [])
            # integrity outranks every other class even when they co-occur.
            dev.dest.write_bytes(b"drift under lost store\n")
            os.chmod(dev.dest, 0o644)
            combo = dev.doctor(now=NOW + datetime.timedelta(days=31))
            codes = {f["code"] for f in combo["findings"]}
            self.assertTrue({"tuf_expired", "content_mismatch"} <= codes, codes)
            self.assertEqual(combo["halt_status"], "integrity")

    def test_needs_owner_when_consent_required_but_no_store_or_witness(self) -> None:
        dev = self.dev
        with _env():
            self.assertEqual(dev.doctor()["halt_status"], None)
            shutil.rmtree(dev.state / "approval")
            (dev.state / "consent-enrolled.json").unlink()
            dev.anchor.unlink()
            rep = dev.doctor()
            self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "needs-owner"), rep)
            self.assertEqual([f["code"] for f in rep["findings"]], ["consent_required"])
            self.assertEqual(_schema_errors(_load_schema(), rep), [])

    def test_missing_witness_anchor_is_integrity_not_a_pass(self) -> None:
        dev = self.dev
        with _env():
            saved = dev.anchor.read_bytes()
            dev.anchor.unlink()
            rep = dev.doctor()
            self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
            dev.anchor.write_bytes(saved)
            os.chmod(dev.anchor, 0o600)
            self.assertEqual(dev.doctor()["halt_status"], None)

    def test_corrupt_ledger_is_a_top_level_error_that_still_maps_to_integrity(self) -> None:
        dev = self.dev
        with _env():
            (dev.state / "managed-links.tsv").write_bytes(b"\x00not a ledger\n")
            os.chmod(dev.state / "managed-links.tsv", 0o600)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                dev.doctor()
            self.assertEqual(_V11S4.classify_doctor_halt_status("findings", [{"code": cm.exception.code}]), "integrity")
            cli = self._cli(
                "doctor", "--state-dir", os.fspath(dev.state), "--now", "2026-12-02T16:00:00Z",
                TENDCF_ALLOW_SIMULATED_ANCHOR="1",
            )
            self.assertNotEqual(cli.returncode, 0)
            err = json.loads(cli.stderr.strip().splitlines()[-1])
            self.assertEqual(err["status"], "refused")
            self.assertEqual(err["halt_status"], "integrity")
            self.assertEqual(_schema_errors(_load_schema(), err), [])

    def _cli(self, *args: str, clock: bool = True, **env: str) -> subprocess.CompletedProcess[str]:
        run_env = {k: v for k, v in os.environ.items() if not k.startswith("TENDCF_")}
        run_env.update(env)
        if clock:
            run_env["TENDCF_ALLOW_TEST_CLOCK"] = "1"  # gates the CLI `--now` override (test-only)
        run_env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-I", "-S", os.fspath(VALIDATOR_PY), *args],
            capture_output=True, text=True, env=run_env, check=False, timeout=120,
        )

    def test_cli_json_carries_halt_status_on_success_failure_and_refusal(self) -> None:
        sch = _load_schema()
        dev = self.dev
        sim = {"TENDCF_ALLOW_SIMULATED_ANCHOR": "1"}
        ok = self._cli("doctor", "--state-dir", os.fspath(dev.state), "--now", "2026-12-02T16:00:00Z", **sim)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        ok_doc = json.loads(ok.stdout)
        self.assertIsNone(ok_doc["halt_status"])
        self.assertEqual(_schema_errors(sch, ok_doc), [])

        late = self._cli("doctor", "--state-dir", os.fspath(dev.state), "--now", "2027-02-01T00:00:00Z", **sim)
        self.assertEqual(late.returncode, _DV.EXIT_REFUSED, late.stderr)
        late_doc = json.loads(late.stdout)
        self.assertEqual(late_doc["halt_status"], "needs-release")
        self.assertEqual(_schema_errors(sch, late_doc), [])

        # Without the simulation opt-in the same-filesystem anchor makes doctor itself report integrity (a finding).
        no_sim = self._cli("doctor", "--state-dir", os.fspath(dev.state), "--now", "2026-12-02T16:00:00Z")
        self.assertEqual(no_sim.returncode, _DV.EXIT_REFUSED, no_sim.stderr)
        no_sim_doc = json.loads(no_sim.stdout)
        self.assertEqual(no_sim_doc["halt_status"], "integrity")
        self.assertIn("rollback_anchor_same_domain", [f["code"] for f in no_sim_doc["findings"]])

        # Top-level refusal (no active committed generation) still carries the enum on stderr JSON.
        fresh_td, fresh_root = _tmp_root()
        self.addCleanup(fresh_td.cleanup)
        kr = _H._make_tuf_keyring()
        _DV.init_device_state(
            fresh_root / "state", bootstrap_root_bytes=kr["root_v1"], host_id=HOST_ID, host_key=HOST_KEY,
            max_schema_version=11, expected_supervisor="launchd", bootstrap_owner_keys=(OWNER_KEY,), now=NOW,
        )
        refused = self._cli("doctor", "--state-dir", os.fspath(fresh_root / "state"))
        self.assertNotEqual(refused.returncode, 0)
        err_doc = json.loads(refused.stderr.strip().splitlines()[-1])
        self.assertEqual(err_doc["code"], "no_active_generation")
        self.assertEqual(err_doc["halt_status"], "integrity")
        self.assertEqual(_schema_errors(sch, err_doc), [])


    def test_cli_now_override_without_the_test_clock_gate_is_a_usage_refusal_with_integrity(self) -> None:
        sch = _load_schema()
        proc = self._cli(
            "doctor", "--state-dir", os.fspath(self.dev.state), "--now", "2026-12-02T16:00:00Z",
            clock=False, TENDCF_ALLOW_SIMULATED_ANCHOR="1",
        )
        self.assertEqual(proc.returncode, _DV.EXIT_USAGE, proc.stdout + proc.stderr)
        doc = json.loads(proc.stderr.strip().splitlines()[-1])
        self.assertEqual((doc["code"], doc["halt_status"]), ("usage_error", "integrity"), doc)
        self.assertEqual(_schema_errors(sch, doc), [], doc)


# ---------------------------------------------------------------------------
# 2. N1: device-pinned refusal of the simulated anchor
# ---------------------------------------------------------------------------


class TestN1PinnedProductionAnchor(unittest.TestCase):
    def setUp(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.root = root
        self.kr = _H._make_tuf_keyring()
        self.indep_parent = _independent_tmp_parent(root)

    def _init_kw(self, state: Path, anchor: Path | None, **flags: bool) -> dict[str, Any]:
        return dict(
            state_dir=state, bootstrap_root_bytes=self.kr["root_v1"], host_id=HOST_ID, host_key=HOST_KEY,
            max_schema_version=11, expected_supervisor="launchd", bootstrap_owner_keys=(OWNER_KEY,),
            rollback_anchor_path=anchor, now=NOW, **flags,
        )

    def _indep_anchor(self) -> Path:
        if self.indep_parent is None:
            self.skipTest("no writable directory on an independent filesystem on this host")
        d = Path(tempfile.mkdtemp(prefix="tendcf-u1-anchor-", dir=self.indep_parent))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        os.chmod(d, 0o700)
        return d / "anchor.json"

    def test_init_refuses_unmounted_missing_or_same_fs_anchor_before_any_write_even_with_env_opt_in(self) -> None:
        dom = self.root / "anchor_domain"
        dom.mkdir(mode=0o700)
        mnt = self.root / "Volumes" / "B1"  # stale, unmounted mountpoint directory on the SAME filesystem
        mnt.mkdir(parents=True, mode=0o700)
        cases = {
            "same_fs_dir": dom / "anchor.json",
            "stale_mountpoint": mnt / "tendcf" / "anchor.json",
            "missing_volume": self.root / "Volumes" / "B2" / "anchor.json",
        }
        before_root = _snapshot(self.root)
        for label, anchor in cases.items():
            state = self.root / f"state_{label}"
            with _env(TENDCF_ALLOW_SIMULATED_ANCHOR="1"):
                with self.assertRaises(_DV.DeviceValidateError, msg=label) as cm:
                    _DV.init_device_state(**self._init_kw(state, anchor, disallow_simulated_anchor=True))
            self.assertEqual(cm.exception.code, "rollback_anchor_same_domain", label)
            self.assertFalse(os.path.lexists(state), f"{label}: state_dir created before refusal")
            self.assertEqual(_snapshot(self.root), before_root, f"{label}: bytes written before refusal")

    def test_init_with_pin_but_no_anchor_configured_is_refused_before_any_write(self) -> None:
        state = self.root / "state_noanchor"
        with _env():
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.init_device_state(**self._init_kw(state, None, disallow_simulated_anchor=True))
        self.assertEqual(cm.exception.code, "rollback_anchor_unavailable")
        self.assertFalse(os.path.lexists(state))

    def test_init_persists_flags_and_config_parsing_is_strict(self) -> None:
        anchor = self._indep_anchor()
        state = self.root / "state_flags"
        with _env():
            rep = _DV.init_device_state(
                **self._init_kw(
                    state, anchor, disallow_simulated_anchor=True, disallow_standing_grants=True,
                    require_briefing_sha256=True,
                )
            )
        self.assertEqual(rep["status"], "initialized")
        raw = (state / "device-config.json").read_bytes()
        doc = json.loads(raw)
        for k in ("disallow_simulated_anchor", "disallow_standing_grants", "require_briefing_sha256"):
            self.assertIs(doc[k], True)
            self.assertIs(rep[k], True)
        cfg = _DV.DeviceConfig.from_bytes(raw)
        self.assertTrue(cfg.disallow_simulated_anchor and cfg.disallow_standing_grants and cfg.require_briefing_sha256)
        self.assertEqual(cfg.to_dict(), doc)  # canonical round trip

        # A plain device omits the keys entirely (legacy v1 configs stay valid) and defaults every flag to False.
        plain = {k: v for k, v in doc.items() if not k.startswith(("disallow_", "require_"))}
        plain_cfg = _DV.DeviceConfig.from_bytes(_TUF.jcs_bytes(plain))
        self.assertFalse(plain_cfg.disallow_simulated_anchor or plain_cfg.disallow_standing_grants or plain_cfg.require_briefing_sha256)
        self.assertNotIn("disallow_simulated_anchor", plain_cfg.to_dict())
        # Non-bool values (including truthy ints/strings) are refused as integrity_error, never coerced.
        for flag in ("disallow_simulated_anchor", "disallow_standing_grants", "require_briefing_sha256"):
            for bad in (1, 0, "true", "false", None, [], {}):
                with self.assertRaises(_DV.DeviceValidateError, msg=(flag, bad)) as cm:
                    _DV.DeviceConfig.from_bytes(_TUF.jcs_bytes({**doc, flag: bad}))
                self.assertEqual(cm.exception.code, "integrity_error")
        # Unknown keys remain refused.
        with self.assertRaises(_DV.DeviceValidateError):
            _DV.DeviceConfig.from_bytes(_TUF.jcs_bytes({**doc, "disallow_everything": True}))

    def test_pinned_device_works_on_independent_anchor_and_refuses_the_simulation_kwarg(self) -> None:
        anchor = self._indep_anchor()
        with _env():
            dev = _Device(self.root, anchor=anchor, flags={"disallow_simulated_anchor": True}, same_fs=False)
            rep = dev.doctor()
            self.assertEqual((rep["status"], rep["halt_status"]), ("ok", None), rep)
            rel2 = dev.release2()
            before = _snapshot(dev.state)
            for call in (
                lambda: _DV.propose_release(dev.state, release_source=rel2, allow_same_fs_anchor=True, now=NOW),
                lambda: _DV.preview_release(dev.state, release_source=rel2, allow_same_fs_anchor=True, now=NOW),
                lambda: _DV.apply_v11_user_state(dev.state, allow_same_fs_anchor=True, now=NOW),
            ):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    call()
                self.assertEqual(cm.exception.code, "simulated_anchor_disallowed")
            self.assertEqual(_snapshot(dev.state), before)
            # doctor with the kwarg surfaces it as an integrity finding rather than passing.
            doc = _DV.doctor_device_state(dev.state, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual((doc["status"], doc["halt_status"]), ("findings", "integrity"), doc)
            self.assertIn("simulated_anchor_disallowed", [f["code"] for f in doc["findings"]])

    def test_missing_b1_volume_with_env_opt_in_is_integrity_before_any_write(self) -> None:
        anchor = self._indep_anchor()
        with _env():
            dev = _Device(self.root, anchor=anchor, flags={"disallow_simulated_anchor": True}, same_fs=False)
            rel2 = dev.release2()
            stale = self.root / "Volumes" / "B1"  # the volume vanished: its mountpoint dir is on the state volume
            stale.mkdir(parents=True, mode=0o700)
            dev.rewrite_config(rollback_anchor_path=os.fspath(stale / "anchor.json"))
            watched = {"state": dev.state, "home": dev.home, "volumes": self.root / "Volumes"}
            before = {k: _snapshot(v) for k, v in watched.items()}
            with _env(TENDCF_ALLOW_SIMULATED_ANCHOR="1"):
                refusals: list[str] = []
                calls = (
                    lambda: _DV.propose_release(dev.state, release_source=rel2, now=NOW),
                    lambda: _DV.preview_release(dev.state, release_source=rel2, now=NOW),
                    lambda: _DV.accept_release(
                        dev.state, release_source=rel2,
                        record_bytes=_per_change_record(dev.prop1, seq=2, briefing=False), now=NOW),
                    lambda: _DV.apply_v11_user_state(dev.state, now=NOW),
                    lambda: _DV.refresh_metadata_for_device(dev.state, release_source=rel2, now=NOW),
                    lambda: _DV.verify_and_apply_release(
                        dev.state, release_source=rel2, projection_out=self.root / "proj.json",
                        policy_symlink=self.root / "policy", now=NOW),
                    lambda: _DV.configure_device_consent(dev.state, bootstrap_owner_keys=[OWNER_KEY]),
                    lambda: _DV.invalidate_nonces_for_device(dev.state, all_nonces=True, now=NOW),
                    lambda: _DV.issue_recovery_nonce_for_device(dev.state, now=NOW),
                    lambda: _DV.recover_approval_store(dev.state, record_bytes=b"{}", now=NOW),
                    lambda: _DV.reconcile_device_actuation(dev.state),
                    lambda: _DV.run_converge(dev.state, projection_out=self.root / "proj.json", command=["/bin/true"]),
                )
                # The refusal must come BEFORE the state lock (which creates/fchmods `<state_dir>/lock`) is ever taken.
                with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("state lock taken before N1 refusal")):
                    for call in calls:
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            call()
                        refusals.append(cm.exception.code)
                self.assertEqual(refusals, ["rollback_anchor_same_domain"] * len(calls))
                after = {k: _snapshot(v) for k, v in watched.items()}
                self.assertEqual(after, before, "a refusal wrote bytes")
                # doctor: integrity finding, not an exception and not a pass (and read-only: nothing is written).
                rep = dev.doctor()
                self.assertEqual({k: _snapshot(v) for k, v in watched.items()}, before, "doctor wrote bytes")
                self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
                self.assertIn("rollback_anchor_same_domain", [f["code"] for f in rep["findings"]])
                self.assertEqual(_schema_errors(_load_schema(), rep), [])

    def test_unpinned_test_device_keeps_the_simulation_opt_in(self) -> None:
        dom = self.root / "anchor_domain"
        dom.mkdir(mode=0o700)
        with _env():
            # same-fs anchor, no kwarg, no env -> refused (baseline behavior).
            dev = _Device(self.root, anchor=dom / "anchor.json", same_fs=True)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.apply_v11_user_state(dev.state, now=NOW)
            self.assertEqual(cm.exception.code, "rollback_anchor_same_domain")
        with _env(TENDCF_ALLOW_SIMULATED_ANCHOR="1"):
            # env opt-in alone is honored on a non-pinned (test) device.
            self.assertEqual(_DV.apply_v11_user_state(dev.state, now=NOW)["status"], "applied")
            rep = _DV.doctor_device_state(dev.state, now=NOW)
            self.assertEqual((rep["status"], rep["halt_status"]), ("ok", None), rep)


# ---------------------------------------------------------------------------
# 3. E4: device-side standing-* refusal
# ---------------------------------------------------------------------------


def _enrollment_record(nonce: str, *, grant_id: str = "g-e4", state: str = "active", generation: int = 1) -> bytes:
    rec: dict[str, Any] = {
        "schema_version": 11, "record_kind": "standing-enrollment", "host": HOST_KEY, "signer": OWNER_KEY,
        "sig_alg": "ed25519", "grant_id": grant_id, "generation": generation, "grant_state": state,
    }
    if state == "active":
        rec.update(
            {
                "nonce": nonce, "mode": "hold-window", "covered_signers": [ADVISOR_KEY], "class": "ordinary",
                "developer_mode": False, "hold_seconds": 30, "not_after": "2027-06-01T00:00:00Z",
            }
        )
    return _H._sign_approval_record(rec, SEED_OWNER)


class TestE4StandingGrantRefusal(unittest.TestCase):
    def setUp(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.root = root
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        self.anchor = anchor_dir / "anchor.json"

    def _standing_application_record(self) -> bytes:
        return _H._sign_approval_record(
            {
                "schema_version": 9, "record_kind": "standing-application", "host": HOST_KEY, "signer": ADVISOR_KEY,
                "sig_alg": "ed25519", "grant_id": "g-e4", "generation": 1, "application_seq": 1,
                "enrollment_nonce": "n" * 32, "baseline_sha256": _AE.canonical_sha256({"a": 1}),
                "proposed_sha256": _AE.canonical_sha256({"b": 2}), "ceremony_class": "ordinary",
            },
            SEED_ADVISOR,
        )

    def test_every_standing_and_hold_path_is_refused_before_the_store_is_touched(self) -> None:
        with _env():
            dev = _Device(self.root, anchor=self.anchor, flags={"disallow_standing_grants": True}, same_fs=True)
            rel2 = dev.release2()
            kw: dict[str, Any] = {"allow_same_fs_anchor": True, "now": NOW}
            before = {"state": _snapshot(dev.state), "anchor": _snapshot(self.anchor.parent), "home": _snapshot(dev.home)}
            calls = {
                "enroll-nonce": lambda: _DV.issue_enrollment_nonce_for_device(
                    dev.state, grant_id="g-e4", mode="hold-window", covered_signers=[ADVISOR_KEY], grant_class="ordinary",
                    developer_mode=False, ceremony_level="ordinary", hold_seconds=30, not_after="2027-06-01T00:00:00Z", **kw),
                "enroll": lambda: _DV.enroll_standing_grant(dev.state, record_bytes=_enrollment_record("n" * 32), **kw),
                "enroll-revoke": lambda: _DV.enroll_standing_grant(
                    dev.state, record_bytes=_enrollment_record("", state="revoked"), **kw),
                "accept-standing-application": lambda: _DV.accept_release(
                    dev.state, release_source=rel2, record_bytes=self._standing_application_record(), **kw),
                "hold-show": lambda: _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **kw),
                "hold-confirm": lambda: _DV.confirm_hold_display_for_device(
                    dev.state, release_source=rel2, briefing_sha256="sha256:" + "0" * 64, hold_id="h" * 8, **kw),
                "hold-complete": lambda: _DV.complete_hold_for_device(dev.state, release_source=rel2, **kw),
            }
            # The refusal must come BEFORE the approval store is opened (no anchor/witness/store I/O at all).
            with mock.patch.object(_DV, "_open_approval_store", side_effect=AssertionError("approval store opened before E4 refusal")):
                for label, call in calls.items():
                    with self.assertRaises(_DV.DeviceValidateError, msg=label) as cm:
                        call()
                    self.assertEqual(cm.exception.code, "standing_grants_disallowed", label)
            after = {"state": _snapshot(dev.state), "anchor": _snapshot(self.anchor.parent), "home": _snapshot(dev.home)}
            self.assertEqual(after, before, "a standing/hold refusal mutated state")
            # Per-change consent still works end to end on the same device.
            prop2 = _DV.propose_release(dev.state, release_source=rel2, allow_same_fs_anchor=True, now=NOW)
            res = _DV.accept_release(
                dev.state, release_source=rel2, record_bytes=_per_change_record(prop2, seq=2, briefing=True), **kw)
            self.assertEqual(res["decision"], "applied", res)

    def test_unpinned_device_is_not_blocked_by_the_e4_gate(self) -> None:
        with _env():
            dev = _Device(self.root, anchor=self.anchor, same_fs=True)
            nonce = _DV.issue_enrollment_nonce_for_device(
                dev.state, grant_id="g-e4", mode="hold-window", covered_signers=[ADVISOR_KEY], grant_class="ordinary",
                developer_mode=False, ceremony_level="ordinary", hold_seconds=30, not_after="2027-06-01T00:00:00Z",
                allow_same_fs_anchor=True, now=NOW)
            self.assertTrue(nonce["nonce"])

    def test_tampered_store_with_an_active_standing_grant_is_integrity_in_doctor(self) -> None:
        with _env():
            dev = _Device(self.root, anchor=self.anchor, same_fs=True)
            self.assertEqual(dev.doctor()["halt_status"], None)
            n = _DV.issue_enrollment_nonce_for_device(
                dev.state, grant_id="g-e4", mode="hold-window", covered_signers=[ADVISOR_KEY], grant_class="ordinary",
                developer_mode=False, ceremony_level="ordinary", hold_seconds=30, not_after="2027-06-01T00:00:00Z",
                allow_same_fs_anchor=True, now=NOW)
            _DV.enroll_standing_grant(
                dev.state, record_bytes=_enrollment_record(n["nonce"]), allow_same_fs_anchor=True, now=NOW)
            # Still clean on a device that does not pin E4 (the grant is legitimate there).
            self.assertEqual(dev.doctor()["halt_status"], None)
            # The device is now pinned to E4 (the store was populated out of band relative to that policy).
            dev.rewrite_config(disallow_standing_grants=True)
            rep = dev.doctor()
            self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
            self.assertIn("standing_grant_present", [f["code"] for f in rep["findings"]])
            self.assertEqual(_schema_errors(_load_schema(), rep), [])


# ---------------------------------------------------------------------------
# 4. N2: device-pinned mandatory briefing_sha256
# ---------------------------------------------------------------------------


class TestN2RequireBriefingSha256(unittest.TestCase):
    def _device(self, flags: dict[str, bool] | None) -> _Device:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        # `ordinary` classification requires the destination under the owner's REAL `/Users/<u>` or `/home/<u>` home, which a
        # hermetic temp dir can never be (the stage-4 suite only exercises `ordinary` on macOS, so it is skipped here). The
        # N2 requirement under test depends only on the record kind, the device pin and the missing digest, not on how the
        # class was derived, so pin the device validator's classifier to `ordinary` for the whole test.
        patcher = mock.patch.object(_DV._AE, "analyze_diff_classes", return_value=("ordinary", {"ordinary"}))
        patcher.start()
        self.addCleanup(patcher.stop)
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        with _env():
            return _Device(root, anchor=anchor_dir / "anchor.json", flags=flags, same_fs=True)

    def test_pinned_device_requires_briefing_on_ordinary_accepts(self) -> None:
        dev = self._device({"require_briefing_sha256": True})
        with _env():
            rel2 = dev.release2()
            prop2 = _DV.propose_release(dev.state, release_source=rel2, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(prop2["ceremony_class"], "ordinary")
            kw: dict[str, Any] = {"allow_same_fs_anchor": True, "now": NOW}
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.accept_release(
                    dev.state, release_source=rel2, record_bytes=_per_change_record(prop2, seq=2, briefing=False), **kw)
            self.assertEqual(cm.exception.code, "missing_briefing_sha256")
            # A wrong digest is still refused by the shared verification path.
            wrong = dict(prop2, briefing_sha256="sha256:" + "0" * 64)
            with self.assertRaises(_DV.DeviceValidateError) as cm2:
                _DV.accept_release(
                    dev.state, release_source=rel2, record_bytes=_per_change_record(wrong, seq=2, briefing=True), **kw)
            self.assertEqual(cm2.exception.code, "briefing_sha256_mismatch")
            res = _DV.accept_release(
                dev.state, release_source=rel2, record_bytes=_per_change_record(prop2, seq=2, briefing=True), **kw)
            self.assertEqual(res["decision"], "applied", res)

    def test_reject_verdict_without_briefing_is_not_blocked_by_the_pin(self) -> None:
        dev = self._device({"require_briefing_sha256": True})
        with _env():
            rel2 = dev.release2()
            prop2 = _DV.propose_release(dev.state, release_source=rel2, allow_same_fs_anchor=True, now=NOW)
            res = _DV.accept_release(
                dev.state, release_source=rel2,
                record_bytes=_per_change_record(prop2, seq=2, briefing=False, verdict="reject", refused=["dotfiles"]),
                allow_same_fs_anchor=True, now=NOW)
            self.assertNotEqual(res.get("decision"), "applied", res)
            self.assertEqual(res.get("decision"), "rejected", res)

    def test_unpinned_device_still_treats_briefing_as_optional_for_ordinary(self) -> None:
        dev = self._device(None)
        with _env():
            rel2 = dev.release2()
            prop2 = _DV.propose_release(dev.state, release_source=rel2, allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(prop2["ceremony_class"], "ordinary")
            res = _DV.accept_release(
                dev.state, release_source=rel2, record_bytes=_per_change_record(prop2, seq=2, briefing=False),
                allow_same_fs_anchor=True, now=NOW)
            self.assertEqual(res["decision"], "applied", res)


# ---------------------------------------------------------------------------
# 5. Seat 1 / CodeRabbit round-2 regressions
# ---------------------------------------------------------------------------

def _force_schema_version(version: int) -> Any:
    """Patch `verify_current_generation` so the active generation reports `schema_version=version` (simulates a v9/v10 install)."""
    real = _DV.verify_current_generation

    class _Forced(dict):  # type: ignore[type-arg]
        """Real content/hash (so baseline parity still matches) but `.get("schema_version")` reports the forced version."""

        def get(self, key: Any, default: Any = None) -> Any:
            return version if key == "schema_version" else super().get(key, default)

    def wrapped(*a: Any, **k: Any) -> Any:
        cur = real(*a, **k)
        if cur is None:
            return cur
        name, meta, goal_doc, gb, pb = cur
        return name, meta, _Forced(goal_doc), gb, pb

    return mock.patch.object(_DV, "verify_current_generation", side_effect=wrapped)


class TestRound2Regressions(unittest.TestCase):
    def setUp(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.root = root
        self.kr = _H._make_tuf_keyring()
        self.indep_parent = _independent_tmp_parent(root)
        anchor_dir = root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        self.same_fs_anchor = anchor_dir / "anchor.json"

    def _indep_dir(self) -> Path:
        if self.indep_parent is None:
            self.skipTest("no writable directory on an independent filesystem on this host")
        d = Path(tempfile.mkdtemp(prefix="tendcf-u1-anchor-", dir=self.indep_parent))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        os.chmod(d, 0o700)
        return d

    def _init(self, state: Path, anchor: Path | None, **flags: bool) -> dict[str, Any]:
        return _DV.init_device_state(
            state, bootstrap_root_bytes=self.kr["root_v1"], host_id=HOST_ID, host_key=HOST_KEY, max_schema_version=11,
            expected_supervisor="launchd", bootstrap_owner_keys=(OWNER_KEY,), rollback_anchor_path=anchor, now=NOW, **flags,
        )

    # -- P1-2: configure_device_consent ------------------------------------------------------------------------------

    def test_configure_consent_preserves_all_pinned_flags_and_provisions_on_an_independent_anchor(self) -> None:
        anchor = self._indep_dir() / "anchor.json"
        with _env():
            state = self.root / "state"
            self._init(state, anchor, disallow_simulated_anchor=True, disallow_standing_grants=True, require_briefing_sha256=True)
            rep = _DV.configure_device_consent(state, bootstrap_owner_keys=[OWNER_KEY])
            self.assertEqual(rep["status"], "configured", rep)
            doc = json.loads((state / "device-config.json").read_text(encoding="utf-8"))
            for flag in ("disallow_simulated_anchor", "disallow_standing_grants", "require_briefing_sha256"):
                self.assertIs(doc.get(flag), True, (flag, doc))

    def test_configure_consent_enforces_n1_with_zero_writes_including_the_external_pin_removed_path(self) -> None:
        indep = self._indep_dir() / "anchor.json"
        state = self.root / "state"
        with _env(TENDCF_ROLLBACK_ANCHOR=os.fspath(indep)):
            # Initialised against an EXTERNALLY pinned anchor: device-config.json carries no rollback_anchor_path.
            self._init(state, None, disallow_simulated_anchor=True)
        self.assertNotIn("rollback_anchor_path", json.loads((state / "device-config.json").read_text(encoding="utf-8")))
        with _env():  # the external pin is now gone
            before = _snapshot(state)
            with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("state lock taken before N1 refusal")):
                for kwargs, code in (
                    ({"bootstrap_owner_keys": [OWNER_KEY], "allow_same_fs_anchor": True}, "simulated_anchor_disallowed"),
                    ({"bootstrap_owner_keys": [OWNER_KEY]}, "rollback_anchor_unavailable"),
                    ({"rollback_anchor_path": self.same_fs_anchor, "allow_same_fs_anchor": True}, "simulated_anchor_disallowed"),
                    ({"rollback_anchor_path": self.same_fs_anchor}, "rollback_anchor_same_domain"),
                ):
                    with self.assertRaises(_DV.DeviceValidateError, msg=str(kwargs)) as cm:
                        _DV.configure_device_consent(state, **kwargs)
                    self.assertEqual(cm.exception.code, code, kwargs)
            self.assertEqual(_snapshot(state), before, "a configure-consent refusal wrote bytes")
            # Defence in depth: even if the pre-lock gate were bypassed, the under-lock path must STILL enforce N1
            # (it used to skip the anchor resolution entirely when neither a configured path nor an external pin existed).
            cfg_before = (state / "device-config.json").read_bytes()
            with mock.patch.object(_DV, "_gate_device_policy", return_value=None):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.configure_device_consent(state, bootstrap_owner_keys=[OWNER_KEY], allow_same_fs_anchor=True)
                self.assertEqual(cm.exception.code, "simulated_anchor_disallowed")
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.configure_device_consent(state, bootstrap_owner_keys=[OWNER_KEY])
                self.assertEqual(cm.exception.code, "rollback_anchor_unavailable")
            self.assertEqual((state / "device-config.json").read_bytes(), cfg_before)

    # -- CodeRabbit 1: private anchor directory vanished while its volume stayed mounted ----------------------------------

    def test_vanished_private_anchor_dir_fails_closed_before_any_write_but_configure_consent_can_provision_it(self) -> None:
        indep = self._indep_dir()
        anchor = indep / "private" / "anchor.json"  # the private directory does not exist yet (fresh B1 volume)
        state = self.root / "state"
        with _env():
            self._init(state, anchor, disallow_simulated_anchor=True)
            before = _snapshot(state)
            with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("state lock taken")):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV._gate_device_policy(state)
                self.assertEqual(cm.exception.code, "rollback_anchor_unavailable")
            self.assertEqual(_snapshot(state), before)
            # `configure-consent` is the step that creates the private directory: it must still work from this state.
            rep = _DV.configure_device_consent(state, bootstrap_owner_keys=[OWNER_KEY])
            self.assertEqual(rep["status"], "configured", rep)
            self.assertTrue(anchor.parent.is_dir())
            self.assertEqual(stat.S_IMODE(anchor.parent.stat().st_mode), 0o700)
            _DV._gate_device_policy(state)  # now accepted
            # ... and when the private directory later vanishes (volume still mounted) every protected entrypoint refuses.
            shutil.rmtree(anchor.parent)
            before = _snapshot(state)
            with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("state lock taken")):
                for call in (
                    lambda: _DV.propose_release(state, release_source=self.root / "nope", now=NOW),
                    lambda: _DV.apply_v11_user_state(state, now=NOW),
                    lambda: _DV.reconcile_device_actuation(state),
                ):
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        call()
                    self.assertEqual(cm.exception.code, "rollback_anchor_unavailable")
            self.assertEqual(_snapshot(state), before, "a refusal wrote bytes")

    # -- P1-3: doctor on pre-v11 generations ------------------------------------------------------------------------------

    def test_doctor_on_a_pre_v11_generation_still_enforces_n1_and_e4(self) -> None:
        # N1: the independent volume disappears (config now points at a stale same-filesystem mountpoint).
        anchor = self._indep_dir() / "anchor.json"
        with _env():
            dev = _Device(self.root, anchor=anchor, flags={"disallow_simulated_anchor": True}, same_fs=False)
            with _force_schema_version(10):
                clean = dev.doctor()
                self.assertEqual((clean["status"], clean["halt_status"], clean["schema_version"]), ("ok", None, 10), clean)
                stale = self.root / "Volumes" / "B1"
                stale.mkdir(parents=True, mode=0o700)
                dev.rewrite_config(rollback_anchor_path=os.fspath(stale / "anchor.json"))
                with _env(TENDCF_ALLOW_SIMULATED_ANCHOR="1"):
                    rep = dev.doctor()
                self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
                self.assertIn("rollback_anchor_same_domain", [f["code"] for f in rep["findings"]])
                self.assertEqual(_schema_errors(_load_schema(), rep), [])
        # E4: a live standing grant in the store of an E4-pinned pre-v11 device.
        td2, root2 = _tmp_root()
        self.addCleanup(td2.cleanup)
        adir = root2 / "anchor_domain"
        adir.mkdir(mode=0o700)
        with _env():
            dev2 = _Device(root2, anchor=adir / "anchor.json", same_fs=True)
            nonce = _DV.issue_enrollment_nonce_for_device(
                dev2.state, grant_id="g-e4", mode="hold-window", covered_signers=[ADVISOR_KEY], grant_class="ordinary",
                developer_mode=False, ceremony_level="ordinary", hold_seconds=30, not_after="2027-06-01T00:00:00Z",
                allow_same_fs_anchor=True, now=NOW)
            _DV.enroll_standing_grant(
                dev2.state, record_bytes=_enrollment_record(nonce["nonce"]), allow_same_fs_anchor=True, now=NOW)
            with _force_schema_version(10):
                self.assertEqual(dev2.doctor()["halt_status"], None)
                dev2.rewrite_config(disallow_standing_grants=True)
                rep2 = dev2.doctor()
            self.assertEqual((rep2["status"], rep2["halt_status"]), ("findings", "integrity"), rep2)
            self.assertIn("standing_grant_present", [f["code"] for f in rep2["findings"]])

    # -- P2-2 / P3: E4 store-state enforcement ----------------------------------------------------------------------------

    def _device_with_active_grant_then_pinned(self) -> _Device:
        with _env():
            dev = _Device(self.root, anchor=self.same_fs_anchor, same_fs=True)
            nonce = _DV.issue_enrollment_nonce_for_device(
                dev.state, grant_id="g-e4", mode="hold-window", covered_signers=[ADVISOR_KEY], grant_class="ordinary",
                developer_mode=False, ceremony_level="ordinary", hold_seconds=30, not_after="2027-06-01T00:00:00Z",
                allow_same_fs_anchor=True, now=NOW)
            _DV.enroll_standing_grant(
                dev.state, record_bytes=_enrollment_record(nonce["nonce"]), allow_same_fs_anchor=True, now=NOW)
        return dev

    def test_apply_status_and_reconcile_refuse_or_flag_standing_state_on_an_e4_pinned_device(self) -> None:
        dev = self._device_with_active_grant_then_pinned()
        with _env():
            # Legitimate on a device that does not pin E4.
            self.assertEqual(_DV.get_device_status(dev.state, now=NOW, allow_same_fs_anchor=True)["status"], "ok")
            dev.rewrite_config(disallow_standing_grants=True)
            home_before = _snapshot(dev.home)
            watched_before = {"state": _snapshot(dev.state), "anchor": _snapshot(self.same_fs_anchor.parent)}
            # The refusal must be a read-only PREFLIGHT: neither the writable state lock (O_CREAT + fchmod) nor the writable
            # approval-store lock may be taken, and not one byte under state_dir / the anchor domain may change.
            with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("writable state lock taken")), \
                    mock.patch.object(_AE.ReplayStore, "locked", side_effect=AssertionError("writable store lock taken")):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.apply_v11_user_state(dev.state, now=NOW, allow_same_fs_anchor=True)
                self.assertEqual(cm.exception.code, "standing_grant_present")
                with self.assertRaises(_DV.DeviceValidateError) as cm2:
                    _DV.reconcile_device_actuation(dev.state, allow_same_fs_anchor=True)
                self.assertEqual(cm2.exception.code, "standing_grant_present")
            self.assertEqual(_snapshot(dev.home), home_before, "apply-user actuated despite tampered standing state")
            self.assertEqual(
                {"state": _snapshot(dev.state), "anchor": _snapshot(self.same_fs_anchor.parent)},
                watched_before, "an E4 refusal wrote bytes under state_dir or the anchor domain",
            )
            st = _DV.get_device_status(dev.state, now=NOW, allow_same_fs_anchor=True)
            self.assertEqual(st["status"], "standing_grant_present", st)
            self.assertIs(st["integrity_verified"], False)
            self.assertTrue(st["approval_store"]["standing_state_problems"])

    def test_doctor_flags_pending_holds_alone_as_standing_grant_present_integrity(self) -> None:
        with _env():
            dev = _Device(self.root, anchor=self.same_fs_anchor, flags={"disallow_standing_grants": True}, same_fs=True)
            self.assertEqual((dev.doctor()["status"], dev.doctor()["halt_status"]), ("ok", None))
            real = _DV._check_approval_parity

            def with_hold(*a: Any, **k: Any) -> Any:
                snap = dict(real(*a, **k))
                snap["pending_holds"] = {"hold-1": {"grant_id": "g-e4"}}
                return snap

            with mock.patch.object(_DV, "_check_approval_parity", side_effect=with_hold):
                rep = dev.doctor()
            self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
            codes = [f["code"] for f in rep["findings"]]
            self.assertIn("standing_grant_present", codes)
            self.assertIn("pending hold", " ".join(f["detail"] for f in rep["findings"]))
            self.assertEqual(_schema_errors(_load_schema(), rep), [])

    def test_standing_hold_entrypoints_recheck_e4_under_the_lock(self) -> None:
        # Simulate the TOCTOU window: the pre-lock gate sees an unpinned device, the pin lands before the config is loaded.
        with _env():
            dev = _Device(self.root, anchor=self.same_fs_anchor, same_fs=True)
            rel2 = dev.release2()
            real_gate = _DV._gate_device_policy

            def gate_then_pin(*a: Any, **k: Any) -> Any:
                out = real_gate(*a, **k)
                dev.rewrite_config(disallow_standing_grants=True)
                return out

            kw: dict[str, Any] = {"allow_same_fs_anchor": True, "now": NOW}
            calls = {
                "enroll-nonce": lambda: _DV.issue_enrollment_nonce_for_device(
                    dev.state, grant_id="g-e4", mode="hold-window", covered_signers=[ADVISOR_KEY], grant_class="ordinary",
                    developer_mode=False, ceremony_level="ordinary", hold_seconds=30, not_after="2027-06-01T00:00:00Z", **kw),
                "enroll": lambda: _DV.enroll_standing_grant(dev.state, record_bytes=_enrollment_record("n" * 32), **kw),
                "hold-show": lambda: _DV.render_hold_briefing_for_device(dev.state, release_source=rel2, **kw),
                "hold-confirm": lambda: _DV.confirm_hold_display_for_device(
                    dev.state, release_source=rel2, briefing_sha256="sha256:" + "0" * 64, hold_id="h" * 8, **kw),
                "hold-complete": lambda: _DV.complete_hold_for_device(dev.state, release_source=rel2, **kw),
            }
            for label, call in calls.items():
                dev.rewrite_config(disallow_standing_grants=None)  # reset to unpinned before each racing call
                with mock.patch.object(_DV, "_gate_device_policy", side_effect=gate_then_pin):
                    with self.assertRaises(_DV.DeviceValidateError, msg=label) as cm:
                        call()
                self.assertEqual(cm.exception.code, "standing_grants_disallowed", label)


# ---------------------------------------------------------------------------
# 6. Seat 2 (Astra) round-3 regressions
# ---------------------------------------------------------------------------

class TestRound3Regressions(unittest.TestCase):
    def setUp(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.root = root
        self.kr = _H._make_tuf_keyring()
        self.indep_parent = _independent_tmp_parent(root)
        self.same_fs_anchor_dir = root / "anchor_domain"
        self.same_fs_anchor_dir.mkdir(mode=0o700)

    def _indep_anchor(self) -> Path:
        if self.indep_parent is None:
            self.skipTest("no writable directory on an independent filesystem on this host")
        d = Path(tempfile.mkdtemp(prefix="tendcf-u1-anchor-", dir=self.indep_parent))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        os.chmod(d, 0o700)
        return d / "anchor.json"

    def _init_kw(self, state: Path, anchor: Path | None, **extra: Any) -> dict[str, Any]:
        return dict(
            state_dir=state, bootstrap_root_bytes=self.kr["root_v1"], host_id=HOST_ID, host_key=HOST_KEY, max_schema_version=11,
            expected_supervisor="launchd", bootstrap_owner_keys=(OWNER_KEY,), rollback_anchor_path=anchor, now=NOW, **extra,
        )

    # -- P1: push-only before consent provisioning on an N1-pinned device ---------------------------------------------------

    def _push_only_release(self, rel_dir: Path) -> Path:
        pol = _H._build_tar({"promises.cf": (0o644, b"# policy\n")}, prefix="policy/")
        content = b"push-only\n"
        dest = self.root / "pushed" / "config.txt"
        goal = _H._build_v11_goal(
            policy_tar_bytes=pol, tier="operator", local_yes_required=False,
            files={
                os.fspath(dest): {
                    "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "mode": "0644",
                    "conflict_policy": "refuse",
                    "content": {"blob": {"sha256": _H._sha256_pref(content), "size_bytes": len(content)}},
                }
            },
        )
        _H._write_v11_release_dir(
            rel_dir, kr=self.kr, version=1, host_id=HOST_ID, policy_tar_bytes=pol, goal_doc=goal,
            blobs={_H._sha256_pref(content): content})
        return rel_dir

    def test_n1_pinned_device_refuses_a_signed_push_only_goal_before_consent_provisioning(self) -> None:
        anchor = self._indep_anchor()
        rel = self._push_only_release(self.root / "rel")
        proj, pol_link = self.root / "proj.json", self.root / "policy-link"
        with _env():
            # Positive control: the SAME signed push-only goal applies on an unpinned device (the fixture is valid).
            ctl_state = self.root / "ctl-state"
            _DV.init_device_state(**self._init_kw(ctl_state, None))
            ctl = _DV.verify_and_apply_release(
                ctl_state, release_source=rel, projection_out=self.root / "ctl-proj.json",
                policy_symlink=self.root / "ctl-policy", now=NOW)
            self.assertEqual(ctl["status"], "applied", ctl)

            state = self.root / "state"
            _DV.init_device_state(**self._init_kw(state, anchor, disallow_simulated_anchor=True))
            before = _snapshot(state)
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                _DV.verify_and_apply_release(
                    state, release_source=rel, projection_out=proj, policy_symlink=pol_link, now=NOW, record_rejects=False)
            self.assertEqual(cm.exception.code, "consent_required")
            self.assertEqual(_snapshot(state), before, "a refused push-only apply wrote bytes under state_dir")
            self.assertFalse(os.path.lexists(proj) or os.path.lexists(pol_link), "projection/policy were published")
            self.assertFalse(os.path.lexists(state / "current"), "a generation was committed")
            # A dry run (verify only) stays non-actuating and allowed.
            dry = _DV.verify_and_apply_release(
                state, release_source=rel, dry_run=True, projection_out=proj, policy_symlink=pol_link, now=NOW)
            self.assertEqual(dry["status"], "dry_run", dry)
            self.assertFalse(os.path.lexists(state / "current"))

    def test_n1_consent_provisioned_predicate(self) -> None:
        pinned = _DV.DeviceConfig(
            host_id=HOST_ID, host_key=HOST_KEY, max_schema_version=11, expected_supervisor="launchd",
            created_at="2026-12-02T16:00:00Z", disallow_simulated_anchor=True)
        plain = _DV.DeviceConfig(
            host_id=HOST_ID, host_key=HOST_KEY, max_schema_version=11, expected_supervisor="launchd",
            created_at="2026-12-02T16:00:00Z")
        for present, enrolled in ((False, False), (True, False), (False, True)):
            with self.assertRaises(_DV.DeviceValidateError, msg=(present, enrolled)) as cm:
                _DV._require_n1_consent_provisioned(pinned, approval_present=present, consent_enrolled=enrolled, what="x")
            self.assertEqual(cm.exception.code, "consent_required")
            _DV._require_n1_consent_provisioned(plain, approval_present=present, consent_enrolled=enrolled, what="x")
        _DV._require_n1_consent_provisioned(pinned, approval_present=True, consent_enrolled=True, what="x")

    # -- P2: repeated init zero-write ------------------------------------------------------------------------------------

    def test_repeated_init_is_refused_before_any_write_even_when_the_pinned_volume_vanished(self) -> None:
        anchor = self._indep_anchor()
        with _env():
            dev = _Device(self.root, anchor=anchor, flags={"disallow_simulated_anchor": True}, same_fs=False)
            gens = self.root / "never-created-gens"
            stale = self.root / "Volumes" / "B1"
            stale.mkdir(parents=True, mode=0o700)
            watched = {"state": dev.state, "volumes": self.root / "Volumes"}
            for volume_gone in (False, True):
                if volume_gone:
                    dev.rewrite_config(rollback_anchor_path=os.fspath(stale / "anchor.json"))
                before = {k: _snapshot(v) for k, v in watched.items()}
                variants = (
                    self._init_kw(dev.state, anchor, disallow_simulated_anchor=True),
                    self._init_kw(dev.state, anchor),  # omits the existing N1 pin
                    self._init_kw(dev.state, stale / "anchor.json", disallow_simulated_anchor=True),
                    self._init_kw(dev.state, None, generations_root=gens),
                )
                with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("state lock taken")), \
                        _env(TENDCF_ALLOW_SIMULATED_ANCHOR="1"):
                    for kw in variants:
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            _DV.init_device_state(**kw)
                        self.assertEqual(cm.exception.code, "already_initialized", (volume_gone, kw))
                self.assertEqual({k: _snapshot(v) for k, v in watched.items()}, before, "a repeated init wrote bytes")
                self.assertFalse(gens.exists(), "a repeated init created generations/")

    # -- P2: doctor merge fails closed on malformed stage results -------------------------------------------------------------

    def test_doctor_fails_closed_on_malformed_or_contradictory_stage_results(self) -> None:
        sch = _load_schema()
        with _env():
            dev = _Device(self.root, anchor=self.same_fs_anchor_dir / "anchor.json", same_fs=True)

            class _Stage:
                def __init__(self, result: Any) -> None:
                    self.result = result

                def __getattr__(self, name: str) -> Any:
                    return getattr(_V11S4, name)

                def run_v11_doctor(self, *a: Any, **k: Any) -> Any:
                    return self.result

            mild = [{"code": "missing_entry", "domain": "dotfiles", "path": "/x", "detail": "d"}]
            bad_results: dict[str, dict[str, Any]] = {
                "unknown-status-null-findings": {"status": "weird", "findings": None},
                "ok-missing-findings": {"status": "ok"},
                "ok-null-findings": {"status": "ok", "findings": None},
                "ok-empty-string": {"status": "ok", "findings": ""},
                "ok-with-findings": {"status": "ok", "findings": mild},
                "findings-tuple": {"status": "findings", "findings": tuple(mild)},
                "findings-empty": {"status": "findings", "findings": []},
                "missing-status": {"findings": mild},
                "unknown-status-with-findings": {"status": "INCONCLUSIVE", "findings": mild},
            }
            for label, result in bad_results.items():
                with self.subTest(case=label), mock.patch.object(_DV, "_get_v11_stage4", return_value=_Stage(result)):
                    rep = dev.doctor()
                    self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), (label, rep))
                    self.assertEqual(rep["finding_count"], len(rep["findings"]))
                    self.assertIn("doctor_stage_result_invalid", [f.get("kind") for f in rep["findings"]])
                    self.assertEqual(_schema_errors(sch, rep), [], label)
            # A well-formed stage result still passes straight through.
            with mock.patch.object(_DV, "_get_v11_stage4", return_value=_Stage({"status": "ok", "findings": []})):
                rep = dev.doctor()
                self.assertEqual((rep["status"], rep["halt_status"]), ("ok", None), rep)
            with mock.patch.object(_DV, "_get_v11_stage4", return_value=_Stage({"status": "findings", "findings": mild})):
                rep = dev.doctor()
                self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "needs-reconverge"), rep)

    # -- P2: busy doctor must not mask a missing B1 volume ------------------------------------------------------------------

    def test_busy_doctor_does_not_mask_a_missing_b1_volume(self) -> None:
        sch = _load_schema()
        anchor = self._indep_anchor()
        with _env():
            dev = _Device(self.root, anchor=anchor, flags={"disallow_simulated_anchor": True}, same_fs=False)
            lock_fd = os.open(dev.state / "lock", os.O_RDWR)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                healthy = dev.doctor()
                self.assertEqual((healthy["status"], healthy["halt_status"]), ("busy", "self-clearing"), healthy)
                self.assertEqual(_schema_errors(sch, healthy), [])
                stale = self.root / "Volumes" / "B1"
                stale.mkdir(parents=True, mode=0o700)
                dev.rewrite_config(rollback_anchor_path=os.fspath(stale / "anchor.json"))
                before = _snapshot(dev.state)
                with _env(TENDCF_ALLOW_SIMULATED_ANCHOR="1"):
                    masked = dev.doctor()
                self.assertEqual((masked["status"], masked["halt_status"]), ("busy", "integrity"), masked)
                codes = [f["code"] for f in masked["findings"]]
                self.assertIn("state_busy", codes)
                self.assertIn("rollback_anchor_same_domain", codes)
                self.assertEqual(masked["finding_count"], len(masked["findings"]))
                self.assertEqual(_schema_errors(sch, masked), [])
                self.assertEqual(_snapshot(dev.state), before, "busy doctor wrote bytes")
            finally:
                os.close(lock_fd)

    # -- P2: freshness bound to the authenticated targets bytes ---------------------------------------------------------------

    def test_freshness_is_bound_to_the_authenticated_targets_bytes(self) -> None:
        sch = _load_schema()
        with _env():
            dev = _Device(self.root, anchor=self.same_fs_anchor_dir / "anchor.json", same_fs=True)
            late = datetime.datetime(2027, 3, 1, tzinfo=datetime.timezone.utc)
            honest = dev.doctor(now=late)
            self.assertIn("tuf_expired", [f["code"] for f in honest["findings"]])
            self.assertEqual(honest["halt_status"], "needs-release")
            real_verify = _DV.verify_current_generation

            def verify_then_swap(*a: Any, **k: Any) -> Any:
                cur = real_verify(*a, **k)
                tgt = dev.state / "gen" / cur[0] / "targets.json"
                doc = json.loads(tgt.read_text(encoding="utf-8"))
                doc["signed"]["expires"] = "2099-01-01T00:00:00Z"  # would hide the expiry if it were trusted
                mode = stat.S_IMODE(tgt.stat().st_mode)
                tgt.write_bytes(_TUF.jcs_bytes(doc))
                os.chmod(tgt, mode)
                return cur

            with mock.patch.object(_DV, "verify_current_generation", side_effect=verify_then_swap):
                rep = dev.doctor(now=late)
            self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
            self.assertNotIn("tuf_expired", [f["code"] for f in rep["findings"]])
            self.assertIn("tuf_freshness_error", [f.get("kind") for f in rep["findings"]])
            self.assertEqual(_schema_errors(sch, rep), [])

    # -- P3: doctor argparse errors keep the JSON contract -------------------------------------------------------------------

    def test_doctor_cli_argument_errors_are_structured_integrity_refusals(self) -> None:
        sch = _load_schema()
        env = {k: v for k, v in os.environ.items() if not k.startswith("TENDCF_")}
        for args in (("doctor",), ("doctor", "--bogus", "--state-dir", "/nonexistent"), ("doctor", "--now")):
            with self.subTest(args=args):
                proc = subprocess.run(
                    [sys.executable, "-I", "-S", os.fspath(VALIDATOR_PY), *args],
                    capture_output=True, text=True, env=env, check=False, timeout=60)
                self.assertEqual(proc.returncode, _DV.EXIT_USAGE, proc.stdout + proc.stderr)
                doc = json.loads(proc.stderr.strip().splitlines()[-1])
                self.assertEqual((doc["status"], doc["code"], doc["halt_status"]), ("refused", "usage_error", "integrity"), doc)
                self.assertEqual(_schema_errors(sch, doc), [], doc)
        # Other subcommands keep argparse's own behaviour (no JSON envelope is promised there).
        other = subprocess.run(
            [sys.executable, "-I", "-S", os.fspath(VALIDATOR_PY), "status"],
            capture_output=True, text=True, env=env, check=False, timeout=60)
        self.assertEqual(other.returncode, _DV.EXIT_USAGE)
        self.assertIn("required: --state-dir", other.stderr)


# ---------------------------------------------------------------------------
# 7. Seat 1 round-2 (Neon) regressions
# ---------------------------------------------------------------------------

class TestRound5Regressions(unittest.TestCase):
    def setUp(self) -> None:
        td, root = _tmp_root()
        self.addCleanup(td.cleanup)
        self.root = root
        self.kr = _H._make_tuf_keyring()
        self.indep_parent = _independent_tmp_parent(root)

    def _indep_anchor(self) -> Path:
        if self.indep_parent is None:
            self.skipTest("no writable directory on an independent filesystem on this host")
        d = Path(tempfile.mkdtemp(prefix="tendcf-u1-anchor-", dir=self.indep_parent))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        os.chmod(d, 0o700)
        return d / "anchor.json"

    def _pinned_device(self, sub: str) -> tuple[_Device, Path]:
        """A committed N1-pinned device in its own sub-root with an independent-volume anchor."""
        anchor = self._indep_anchor()
        root = self.root / sub
        root.mkdir(mode=0o700)
        return _Device(root, anchor=anchor, flags={"disallow_simulated_anchor": True}, same_fs=False), anchor

    # -- P1: recover-nonce --reestablish-anchor must not deadlock on a vanished private anchor directory -----------------

    def test_recovery_nonce_reestablish_anchor_can_recreate_the_private_dir_but_only_on_a_real_independent_volume(self) -> None:
        with _env():
            dev, anchor = self._pinned_device("vanished")
            shutil.rmtree(anchor.parent)  # the private dir vanished; its independent volume (the parent) is still mounted
            before = _snapshot(dev.state)
            with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("state lock taken")):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.issue_recovery_nonce_for_device(dev.state, now=NOW)
                self.assertEqual(cm.exception.code, "rollback_anchor_unavailable")
            self.assertEqual(_snapshot(dev.state), before, "a refused recovery nonce wrote bytes")
            self.assertFalse(anchor.parent.exists())
            rep = _DV.issue_recovery_nonce_for_device(
                dev.state, reestablish_anchor=True, recovery_owner_keys=[OWNER_KEY], now=NOW)
            self.assertTrue(rep.get("nonce"), rep)
            self.assertTrue(anchor.parent.is_dir())
            self.assertEqual(stat.S_IMODE(anchor.parent.stat().st_mode), 0o700)

        with _env():
            dev2, anchor2 = self._pinned_device("unmounted")
            stale = self.root / "unmounted" / "Volumes" / "B1"  # unmounted: the mountpoint dir lives on the state volume
            stale.mkdir(parents=True, mode=0o700)
            dev2.rewrite_config(rollback_anchor_path=os.fspath(stale / "anchor.json"))
            before2 = {"state": _snapshot(dev2.state), "volumes": _snapshot(stale.parent)}
            with _env(TENDCF_ALLOW_SIMULATED_ANCHOR="1"), \
                    mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("state lock taken")):
                for call in (
                    lambda: _DV.issue_recovery_nonce_for_device(
                        dev2.state, reestablish_anchor=True, recovery_owner_keys=[OWNER_KEY], now=NOW),
                    lambda: _DV.issue_recovery_nonce_for_device(
                        dev2.state, reestablish_anchor=True, recovery_owner_keys=[OWNER_KEY],
                        allow_same_fs_anchor=True, now=NOW),
                ):
                    with self.assertRaises(_DV.DeviceValidateError) as cm2:
                        call()
                    self.assertIn(cm2.exception.code, ("rollback_anchor_same_domain", "simulated_anchor_disallowed"))
            self.assertEqual({"state": _snapshot(dev2.state), "volumes": _snapshot(stale.parent)}, before2)

    # -- P2: run_converge enforces E4 store state -----------------------------------------------------------------------------

    def _device_with_grant_then_e4_pinned(self) -> _Device:
        anchor_dir = self.root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        dev = _Device(self.root, anchor=anchor_dir / "anchor.json", same_fs=True)
        nonce = _DV.issue_enrollment_nonce_for_device(
            dev.state, grant_id="g-e4", mode="hold-window", covered_signers=[ADVISOR_KEY], grant_class="ordinary",
            developer_mode=False, ceremony_level="ordinary", hold_seconds=30, not_after="2027-06-01T00:00:00Z",
            allow_same_fs_anchor=True, now=NOW)
        _DV.enroll_standing_grant(
            dev.state, record_bytes=_enrollment_record(nonce["nonce"]), allow_same_fs_anchor=True, now=NOW)
        dev.rewrite_config(disallow_standing_grants=True)
        return dev

    def test_run_converge_refuses_standing_state_on_an_e4_pinned_device_with_zero_writes_and_under_the_lock(self) -> None:
        with _env():
            dev = self._device_with_grant_then_e4_pinned()
            kw: dict[str, Any] = {
                "projection_out": self.root / "proj.json", "command": ["/bin/true"], "allow_same_fs_anchor": True}
            before = _snapshot(dev.state)
            with mock.patch.object(_DV, "_acquire_state_lock", side_effect=AssertionError("writable state lock taken")), \
                    mock.patch.object(_AE.ReplayStore, "locked", side_effect=AssertionError("writable store lock taken")):
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.run_converge(dev.state, **kw)
                self.assertEqual(cm.exception.code, "standing_grant_present")
            self.assertEqual(_snapshot(dev.state), before, "run refusal wrote bytes")
            self.assertFalse((self.root / "proj.json").exists())
            # Defence in depth: with the read-only preflight bypassed the under-lock check must still refuse.
            with mock.patch.object(_DV, "_preflight_no_standing_state_readonly", return_value=None):
                with self.assertRaises(_DV.DeviceValidateError) as cm2:
                    _DV.run_converge(dev.state, **kw)
                self.assertEqual(cm2.exception.code, "standing_grant_present")
            self.assertFalse((self.root / "proj.json").exists())

    # -- P2: unlocked doctor parity with apply-user / run / busy doctor ---------------------------------------------------------

    def test_unlocked_doctor_surfaces_vanished_anchor_dir_and_missing_consent_provisioning_on_n1_devices(self) -> None:
        sch = _load_schema()
        with _env():
            dev, anchor = self._pinned_device("doc-vanished")
            self.assertEqual(dev.doctor()["halt_status"], None)
            shutil.rmtree(anchor.parent)
            rep = dev.doctor()
            self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "integrity"), rep)
            self.assertIn("rollback_anchor_unavailable", [f["code"] for f in rep["findings"]])
            self.assertEqual(_schema_errors(sch, rep), [])

        # (b) a committed push-only generation with NO provisioned approval store, then the device is pinned to N1.
        with _env():
            state = self.root / "pushonly-state"
            anchor_b = self._indep_anchor()
            _DV.init_device_state(
                state_dir=state, bootstrap_root_bytes=self.kr["root_v1"], host_id=HOST_ID, host_key=HOST_KEY,
                max_schema_version=11, expected_supervisor="launchd", bootstrap_owner_keys=(OWNER_KEY,), now=NOW)
            pol = _H._build_tar({"promises.cf": (0o644, b"# policy\n")}, prefix="policy/")
            content = b"push-only\n"
            dest = self.root / "pushed" / "config.txt"
            goal = _H._build_v11_goal(
                policy_tar_bytes=pol, tier="operator", local_yes_required=False,
                files={os.fspath(dest): {
                    "state": "present", "bundle": "dotfiles", "owner": CUR_USER, "group": CUR_GROUP, "mode": "0644",
                    "conflict_policy": "refuse",
                    "content": {"blob": {"sha256": _H._sha256_pref(content), "size_bytes": len(content)}}}},
            )
            rel = self.root / "rel-push"
            _H._write_v11_release_dir(
                rel, kr=self.kr, version=1, host_id=HOST_ID, policy_tar_bytes=pol, goal_doc=goal,
                blobs={_H._sha256_pref(content): content})
            applied = _DV.verify_and_apply_release(
                state, release_source=rel, projection_out=self.root / "p.json", policy_symlink=self.root / "pol", now=NOW)
            self.assertEqual(applied["status"], "applied", applied)
            plain = _DV.doctor_device_state(state, now=NOW)
            self.assertNotIn("consent_required", [f["code"] for f in plain["findings"]])
            cfg_path = state / "device-config.json"
            doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            doc.update(disallow_simulated_anchor=True, rollback_anchor_path=os.fspath(anchor_b))
            cfg_path.write_bytes(_TUF.jcs_bytes(doc))
            os.chmod(cfg_path, 0o600)
            rep = _DV.doctor_device_state(state, now=NOW)
            self.assertEqual((rep["status"], rep["halt_status"]), ("findings", "needs-owner"), rep)
            self.assertIn("consent_required", [f["code"] for f in rep["findings"]])
            self.assertEqual(_schema_errors(sch, rep), [])


if __name__ == "__main__":
    unittest.main()
