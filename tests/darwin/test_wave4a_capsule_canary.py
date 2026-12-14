"""Hermetic unit tests for the Wave 4a standalone ADE capsule canary (`state1_vm.py check --wave4a-capsule`).

Pure stdlib (`python3 -B -I -m unittest discover -s tests/darwin -v`).

Two layers:

* `Wave4aFakeWorld` drives `run_wave4a_capsule_steps` (`w1`-`w5`) and `run_wave4a_post_reboot_step` (`w6`)
  through the real `check` command. Guest commands that are plain POSIX utilities and the guest snapshot/flip
  programs run FOR REAL against a throwaway sandbox home; only `tendcf_validate.py` is replaced by a compact
  simulator (`_SimValidator`) that implements the user-scope lifecycle the steps depend on. The negative tests
  flip one simulator knob at a time and require the matching step to fail closed and later steps to skip.
* `Wave4aPackTests` exercise the production packer (`wave4a_capsule_pack`): allowlist/PEM/digest handling,
  cleanup on every error path including `BaseException`, and (when `uv` exists) a full real build with real
  `tendcf compile` negative collision proofs and real TUF signing.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pwd
import grp
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
VMDIR = REPO / "deploy" / "darwin" / "state1-vm"
if str(VMDIR) not in sys.path:
    sys.path.insert(0, str(VMDIR))

import state1_vm as drv
import v11_canary_pack as v11pack
import wave4a_capsule_pack as w4a
from test_state1_vm import Base, FakeWorld


def _load_contract():
    """The REAL `tools/v11_contract.py`: the simulator enforces the production allowlist schema and goal evaluation."""
    name = "_wave4a_sim_v11_contract"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO / "tools" / "v11_contract.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


VC = _load_contract()

OLD_HOME = "/Users/admin"
STAGE_DIR = "/var/tmp/tendcf-v11-stage.w4axyz"
LEDGER_HEADER = "# tendcf-managed-links-v1\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------------------------ fake pack


def _make_fake_pack(tmpdir: Path) -> w4a.Wave4aCapsulePack:
    workdir = tmpdir / "host-wave4a-pack"
    workdir.mkdir(mode=0o700)
    specs: dict[str, v11pack.ReleasePackSpec] = {}
    for name in ("rel1", "rel2", "rel3", w4a.TAMPERED_RELEASE_NAME, w4a.INCOMPLETE_RELEASE_NAME):
        rel_dir = workdir / name
        rel_dir.mkdir(mode=0o700)
        body = f'{{"signed":{{"release":"{name}"}}}}'.encode()
        (rel_dir / "targets.json").write_bytes(body)
        specs[name] = v11pack.ReleasePackSpec(
            rel_dir=rel_dir, expected_files={"targets.json": (len(body), _sha(body))}
        )
    stage_tar_gz = v11pack.pack_stage_tar_gz(
        root_json_bytes=b'{"signed":{"_type":"root"}}',
        release_specs=specs,
        tools_dir=v11pack.TOOLS_DIR,
    )

    def _fake_sign(fields):
        rec = dict(fields)
        rec["signature"] = "ed25519-sig:" + "ab" * 64
        return json.dumps(rec, sort_keys=True).encode("utf-8")

    proofs = tuple(
        w4a.CollisionProof(label=label, returncode=1, expected_substring=expected, stderr_excerpt=expected)
        for label, expected in w4a.COLLISION_CASES
    )
    return w4a.Wave4aCapsulePack(
        workdir=workdir,
        host_id=w4a.CAPSULE_HOST_ID,
        host_key="ed25519:" + "11" * 32,
        owner_key="ed25519:" + "aa" * 32,
        policy_sha256="sha256:" + "dd" * 32,
        rel_confirmed_domains=("ade-user", "device-trust"),
        rel1_tree_sha256="sha256:" + "21" * 32,
        rel2_tree_sha256="sha256:" + "22" * 32,
        rel1_blob_sha256="sha256:" + _sha(w4a.HELPER_V1_BYTES),
        rel2_blob_sha256="sha256:" + _sha(w4a.HELPER_V2_BYTES),
        expiry_probe_now="2999-01-01T00:00:00Z",
        collision_proofs=proofs,
        has_tampered_release=True,
        stage_tar_gz=stage_tar_gz,
        _sign_fn=_fake_sign,
        has_incomplete_release=True,
    )


# ------------------------------------------------------------------------------------- validator simulator


class _Refused(Exception):
    def __init__(self, code: str, halt: str | None = None, rc: int = 1, details: dict | None = None):
        super().__init__(code)
        self.code, self.halt, self.rc, self.details = code, halt, rc, details


class _SimValidator:
    """Compact stand-in for `tendcf_validate.py` over a real sandbox filesystem.

    It implements only what the Wave 4a steps depend on: init, verify, apply --dry-run, propose, accept
    (including the interruption boundary), apply-user, doctor (halt_status classification), reconcile and
    enroll-nonce, with N2/E4 pins, single-use nonces and approval_seq, and a monotonic HWM.
    """

    def __init__(self, world: "Wave4aFakeWorld", pack: w4a.Wave4aCapsulePack) -> None:
        self.w = world
        self.pack = pack
        self.rel = {
            "rel1": dict(
                version=1, tree=pack.rel1_tree_sha256, helper=w4a.HELPER_V1_BYTES, skill=w4a.SKILL_V1_BYTES,
                hook=w4a.HOOK_V1_BYTES, policy="refuse",
            ),
            "rel2": dict(
                version=2, tree=pack.rel2_tree_sha256, helper=w4a.HELPER_V2_BYTES, skill=w4a.SKILL_V2_BYTES,
                hook=w4a.HOOK_V2_BYTES, policy="overwrite",
            ),
            "rel3": dict(version=3, tree=None, helper=None, skill=None, hook=None, policy="overwrite"),
            # the oversize-helper release: its complete briefing cannot be displayed (N6/E10)
            w4a.INCOMPLETE_RELEASE_NAME: dict(
                version=4, tree=pack.rel1_tree_sha256, helper=w4a.HELPER_OVERSIZE_BYTES, skill=w4a.SKILL_V1_BYTES,
                hook=w4a.HOOK_V1_BYTES, policy="refuse", incomplete=True,
            ),
        }

    # ---- plumbing
    @staticmethod
    def _opt(args: list[str], name: str) -> str | None:
        return args[args.index(name) + 1] if name in args else None

    @staticmethod
    def _write(path: Path, data: bytes, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() or path.is_symlink():
            os.chmod(path, 0o600) if path.exists() and not path.is_symlink() else None
            path.unlink()
        path.write_bytes(data)
        os.chmod(path, mode)

    def _state(self, args: list[str]) -> Path:
        s = self._opt(args, "--state-dir")
        assert s, args
        return Path(s)

    def _load(self, st: Path) -> dict:
        p = st / "sim-state.json"
        return json.loads(p.read_text()) if p.exists() else {}

    def _save(self, st: Path, d: dict) -> None:
        (st / "sim-state.json").write_text(json.dumps(d))

    def _hwm(self, st: Path) -> int:
        p = st / "hwm.json"
        return int(json.loads(p.read_text())["targets_version"]) if p.exists() else 0

    def _bump_anchor(self, st: Path) -> None:
        anchor = Path(w4a.CAPSULE_ANCHOR_PATH) if st == Path(w4a.CAPSULE_STATE_DIR) else Path(w4a.CAPSULE_SCRATCH_ANCHOR_PATH)
        n = int(anchor.read_text() or "0") + 1 if anchor.exists() else 1
        self._write(anchor, str(n).encode(), 0o600)

    def _gen(self, tree: str) -> Path:
        return Path(w4a.CAPSULE_STATE_DIR) / "generations" / f"sha256-{tree.split(':', 1)[1]}"

    def _ledger_rows(self, st: Path) -> list[list[str]]:
        p = st / "managed-links.tsv"
        if not p.exists():
            return []
        rows = []
        for line in p.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) not in (6, 7):
                raise _Refused("ledger_corrupt", "integrity")
            rows.append(cols)
        return rows

    def _pinned(self, st: Path) -> bool:
        """The production gates run on a PINNED device only (W1 installs the allowlist on the live capsule state)."""
        cfg = json.loads((st / "device-config.json").read_text())
        return bool(cfg.get("pilot_allowlist")) and not self.w.pilot_not_enforced

    @staticmethod
    def _ledger_unreadable_violation() -> dict:
        return {"code": "ledger_unreadable", "where": "managed-links.tsv", "detail": "V11Stage4Error: ledger_corrupt"}

    def _ledger_for_apply(self, st: Path) -> None:
        """Production order: a pinned device refuses an unreadable ledger as a typed `pilot_allowlist_violation` (nested
        `ledger_unreadable`) BEFORE Stage 4 can raise `ledger_corrupt`; an unpinned device keeps `ledger_corrupt`."""
        try:
            self._ledger_rows(st)
        except _Refused:
            if not self._pinned(st):
                raise
            raise _Refused(
                "pilot_allowlist_violation", "integrity", details={"pilot_allowlist_violations": [self._ledger_unreadable_violation()]}
            ) from None

    def _integrity(self, st: Path) -> None:
        blobs = st / "blobs"
        if blobs.is_dir():
            for b in blobs.iterdir():
                if b.name != f"sha256-{_sha(b.read_bytes())}":
                    raise _Refused("integrity_error", "integrity")

    # ---- dispatch
    def run(self, args: list[str], env: dict[str, str], *, interrupt: bool = False) -> drv.Result:
        try:
            out = self._dispatch(args, env, interrupt)
        except _Refused as e:
            err = {"status": "refused", "code": e.code}
            if e.halt:
                err["halt_status"] = e.halt
            if e.details:
                err["details"] = e.details
            return drv.Result(e.rc, "", json.dumps(err))
        if isinstance(out, drv.Result):
            return out
        return drv.Result(0, json.dumps(out))

    def _dispatch(self, args: list[str], env: dict[str, str], interrupt: bool):
        cmd = args[0]
        if cmd == "init":
            return self._init(args)
        if cmd == "verify" or (cmd == "apply" and "--dry-run" in args):
            return self._dry_run(args)
        if cmd == "propose":
            return self._propose(args)
        if cmd == "accept":
            return self._accept(args, interrupt)
        if cmd == "apply-user":
            return self._apply_user(args)
        if cmd == "doctor":
            return self._doctor(args, env)
        if cmd == "reconcile":
            return self._reconcile(args)
        if cmd == "enroll-nonce":
            st = self._state(args)
            if json.loads((st / "device-config.json").read_text())["disallow_standing_grants"] and not self.w.e4_not_enforced:
                raise _Refused("standing_grants_disallowed")
            return {"status": "enrolled"}
        raise _Refused("unknown_subcommand", rc=2)

    def _init(self, args: list[str]) -> dict:
        st = self._state(args)
        if st.exists():
            raise _Refused("state_dir_exists")
        # E1/E9: the allowlist file is parsed with the PRODUCTION strict parser BEFORE any write (an E9 prefix, a root owner,
        # an excluded kind/domain... is a usage refusal and leaves nothing behind).
        pilot_doc = None
        pilot_path = self._opt(args, "--pilot-allowlist")
        if pilot_path is not None and not self.w.pilot_pin_dropped:
            try:
                pa = VC.PilotAllowlist.from_json_bytes(self.w.stage_files[pilot_path])
            except (ValueError, KeyError):
                raise _Refused("usage_error", rc=2) from None
            if pa.host_id != self._opt(args, "--host-id"):
                raise _Refused("usage_error", rc=2)
            pilot_doc = pa.to_dict()
        st.mkdir(parents=True, mode=0o700)
        cfg = {
            "require_briefing_sha256": "--require-briefing-sha256" in args,
            "disallow_standing_grants": "--disallow-standing-grants" in args,
            "require_complete_display": "--require-complete-display" in args and not self.w.complete_display_pin_dropped,
            "max_schema_version": int(self._opt(args, "--max-schema-version")),
            "expected_supervisor": self._opt(args, "--expected-supervisor"),
        }
        if pilot_doc is not None:
            cfg["pilot_allowlist"] = pilot_doc
        (st / "device-config.json").write_text(json.dumps(cfg))
        for sub in ("gen", "rejects", "roots", "staging"):
            (st / sub).mkdir()
        self._write(st / "trusted-root.json", b'{"signed":{"_type":"root"}}', 0o600)
        self._write(st / "roots" / "1.root.json", b'{"signed":{"_type":"root","version":1}}', 0o600)
        anchor = self._opt(args, "--rollback-anchor")
        self._write(Path(anchor), b"0", 0o600)
        return {"status": "initialized", **cfg}

    def _release_goal(self, name: str) -> dict:
        """The goal the signed release `name` declares for the capsule domain (destinations and kinds only)."""
        home = w4a.CAPSULE_HOME
        who = w4a.CAPSULE_USER
        cap = w4a.cap

        def present(**extra) -> dict:
            return dict({"state": "present", "bundle": w4a.BUNDLE_ID, "owner": who, "group": "staff"}, **extra)

        files: dict = {}
        symlinks: dict = {}
        entries: dict = {"file": files, "symlink": symlinks, "link-writer": {f"{home}/{cap.PASEO_PREFIX_REL}": {"state": "present", "writer": "paseo"}}}
        if name == "rel3":
            files[f"{home}/{cap.HELPER_REL}"] = {"state": "absent"}
            for rel in (cap.SKILL_LINK_REL, cap.HOOK_LINK_REL):
                symlinks[f"{home}/{rel}"] = {"state": "absent"}
        else:
            entries["artifact-tree"] = {w4a.TREE_ID: {"state": "present"}}
            files[f"{home}/{cap.HELPER_REL}"] = present(mode="0755")
            symlinks[f"{home}/{cap.SKILL_LINK_REL}"] = present(target={"tree": w4a.TREE_ID, "relpath": w4a.SKILL_RELPATH})
            symlinks[f"{home}/{cap.HOOK_LINK_REL}"] = present(target={"tree": w4a.TREE_ID, "relpath": w4a.HOOK_RELPATH})
        for rel in (cap.LEGACY_SKILL_LINK_REL, cap.LEGACY_HOOK_LINK_REL):
            symlinks[f"{home}/{rel}"] = {"state": "absent"}
        return {
            "schema_version": 11,
            "host": self.pack.host_key,
            "domains": {
                "device-trust": {"coverage": "comprehensive", "entries": {}},
                w4a.DOMAIN_ID: {"coverage": "comprehensive", "entries": {k: v for k, v in entries.items() if v}},
            },
        }

    def _device_gates(self, st: Path, name: str) -> None:
        """Fail closed BEFORE any write: the E1/E9 allowlist (production evaluator) and the N6/E10 complete-display pin."""
        cfg = json.loads((st / "device-config.json").read_text())
        if cfg.get("pilot_allowlist") and not self.w.pilot_not_enforced:
            pa = VC.PilotAllowlist.from_doc(cfg["pilot_allowlist"])
            found = VC.validate_goal_against_pilot_allowlist(
                self._release_goal(name), pa, host_id=self.pack.host_id, host_key=self.pack.host_key,
                pw_dir_resolver=lambda user: w4a.CAPSULE_HOME if user == w4a.CAPSULE_USER else None,
            )
            if found:
                raise _Refused("pilot_allowlist_violation")
        if cfg.get("require_complete_display") and self.rel[name].get("incomplete") and not self.w.complete_display_not_enforced:
            raise _Refused("display_incomplete")

    def _dry_run(self, args: list[str]) -> dict:
        st = self._state(args)
        if not (st / "device-config.json").exists():
            raise _Refused("state_dir_uninitialized")
        if self.w.dry_run_mutates_live:
            Path(w4a.CAPSULE_STATE_DIR).mkdir(parents=True, exist_ok=True)
        name = Path(self._opt(args, "--release-dir")).name
        return {"status": "dry_run", "new_version": self.rel[name]["version"], "would_change": []}

    def _propose(self, args: list[str]) -> dict:
        st = self._state(args)
        name = Path(self._opt(args, "--release-dir")).name
        if name == w4a.TAMPERED_RELEASE_NAME:
            raise _Refused("blob_digest_mismatch")
        self._device_gates(st, name)
        if self._load(st).get("pending"):
            raise _Refused("pending_actuation_unreconciled", "integrity")
        d = self._load(st)
        nonce = uuid.uuid4().hex
        rel = self.rel[name]
        (st / "quarantine" / "blobs").mkdir(parents=True, exist_ok=True)
        (st / "quarantine" / "trees").mkdir(parents=True, exist_ok=True)
        prop = {
            "status": "proposed",
            "nonce": nonce,
            "briefing_sha256": "sha256:" + _sha(nonce.encode()),
            "proposed_sha256": "sha256:" + _sha(f"{name}:{nonce}".encode()),
            "ceremony_class": "baseline" if name == "rel1" else "privileged",
            "baseline_sha256": None if name == "rel1" else "sha256:" + _sha(f"base:{self._hwm(st)}".encode()),
            "new_version": rel["version"],
        }
        d.setdefault("proposals", {})[nonce] = {"release": name, **prop}
        self._save(st, d)
        self._bump_anchor(st)
        return prop

    def _check_record(self, st: Path, rec: dict) -> dict:
        d = self._load(st)
        cfg = json.loads((st / "device-config.json").read_text())
        prop = d.get("proposals", {}).get(rec.get("nonce"))
        if prop is None or prop.get("consumed"):
            raise _Refused("unknown_or_consumed_nonce")
        if cfg["require_briefing_sha256"] and not self.w.n2_not_enforced:
            if "briefing_sha256" not in rec:
                raise _Refused("missing_briefing_sha256")
            if rec["briefing_sha256"] != prop["briefing_sha256"]:
                raise _Refused("briefing_sha256_mismatch")
        if int(rec["approval_seq"]) <= int(d.get("last_seq", 0)):
            raise _Refused("stale_approval_seq")
        return d

    def _accept(self, args: list[str], interrupt: bool):
        st = self._state(args)
        if self._load(st).get("pending"):
            raise _Refused("pending_actuation_unreconciled", "integrity")
        rec = json.loads(self.w.stage_files[self._opt(args, "--record")])
        self._device_gates(st, Path(self._opt(args, "--release-dir")).name)
        d = self._check_record(st, rec)
        prop = d["proposals"][rec["nonce"]]
        d["last_seq"] = int(rec["approval_seq"])
        prop["consumed"] = True
        name = prop["release"]
        if interrupt:
            if self.w.interrupt_commits_hwm:
                self._commit(st, name)
                self._save(st, d)
                return drv.Result(0, json.dumps({"status": "applied", "decision": "applied"}))
            if self.w.interrupt_recreates_legacy and not os.path.lexists(w4a.CAPSULE_LEGACY_SKILL_LINK):
                os.symlink(w4a.CAPSULE_LEGACY_TARGET, w4a.CAPSULE_LEGACY_SKILL_LINK)
            prepared = st / "gen" / ".prepared-x"
            prepared.mkdir()
            (prepared / "release-meta.json").write_text("{}")
            d["pending"] = True
            self._save(st, d)
            self._bump_anchor(st)
            return drv.Result(73)
        self._commit(st, name)
        self._save(st, d)
        self._bump_anchor(st)
        return {"status": "applied", "decision": "applied"}

    def _commit(self, st: Path, name: str) -> None:
        rel = self.rel[name]
        if rel["tree"] is not None:
            for blob_bytes in (rel["helper"],):
                p = st / "blobs" / f"sha256-{_sha(blob_bytes)}"
                self._write(p, blob_bytes, 0o444)
            gen = self._gen(rel["tree"])
            self._write(gen / w4a.SKILL_MEMBER, rel["skill"], 0o444)
            self._write(gen / w4a.HOOK_RELPATH, rel["hook"], 0o444)
        (st / "hwm.json").write_text(json.dumps({"targets_version": rel["version"]}))
        gen_active = st / "gen" / f"{rel['version']}-x"
        gen_active.mkdir(exist_ok=True)
        self._write(gen_active / "targets.json", f'{{"signed":{{"version":{rel["version"]}}}}}'.encode(), 0o600)
        cur = st / "current"
        if cur.is_symlink():
            cur.unlink()
        os.symlink(f"gen/{rel['version']}-x", cur)

    def _reconcile(self, args: list[str]) -> dict:
        st = self._state(args)
        d = self._load(st)
        if not d.get("pending"):
            return {"status": "nothing_pending"}
        for p in (st / "gen").glob(".prepared-*"):
            shutil.rmtree(p)
        if self.w.reconcile_recreates_legacy and not os.path.lexists(w4a.CAPSULE_LEGACY_HOOK_LINK):
            os.symlink(w4a.CAPSULE_LEGACY_TARGET, w4a.CAPSULE_LEGACY_HOOK_LINK)
        d["pending"] = False
        self._save(st, d)
        return {"status": "aborted", "applied_on_device": False}

    # ---- apply-user
    def _desired_links(self, rel: dict) -> list[tuple[str, str]]:
        gen = self._gen(rel["tree"])
        return [
            (w4a.CAPSULE_SKILL_LINK, f"{gen}/{w4a.SKILL_RELPATH}"),
            (w4a.CAPSULE_HOOK_LINK, f"{gen}/{w4a.HOOK_RELPATH}"),
        ]

    def _apply_user(self, args: list[str]) -> dict:
        st = self._state(args)
        if self._load(st).get("pending"):
            raise _Refused("pending_actuation_unreconciled", "integrity")
        self._ledger_for_apply(st)
        self._integrity(st)
        version = self._hwm(st)
        name = f"rel{version}"
        rel = self.rel[name]
        helper = Path(w4a.CAPSULE_HELPER_PATH)
        in_gens = str(Path(w4a.CAPSULE_STATE_DIR) / "generations")
        removed: list[str] = []
        if rel["tree"] is None:
            for p in (helper, *map(Path, w4a.CAPSULE_MANAGED_LINKS), *map(Path, w4a.CAPSULE_LEGACY_LINKS)):
                if p == helper and self.w.tombstone_leaves_helper:
                    continue
                if p.is_symlink() or p.exists():
                    p.unlink()
                    removed.append(str(p))
            (st / "managed-links.tsv").write_text(LEDGER_HEADER)
            return {"status": "applied", "tombstones_removed": removed}
        # conflict scan first: nothing is touched when any declared path is not safely ours
        for dest, want in self._desired_links(rel):
            p = Path(dest)
            if p.is_symlink():
                tgt = os.readlink(p)
                if tgt != want and not tgt.startswith(in_gens):
                    raise _Refused("unmanaged_target_conflict")
            elif p.exists():
                raise _Refused("unmanaged_target_conflict")
        if helper.exists() and not helper.is_symlink():
            mode = helper.stat().st_mode & 0o7777
            content_differs = helper.read_bytes() != rel["helper"]
            if rel["policy"] == "refuse" and (content_differs or (mode & 0o022)):
                raise _Refused("unmanaged_target_conflict")
        for legacy in map(Path, w4a.CAPSULE_LEGACY_LINKS):
            if legacy.is_symlink() and not self.w.tombstone_leaves_legacy:
                legacy.unlink()
                removed.append(str(legacy))
        self._write(helper, rel["helper"], 0o755)
        if self.w.hardlink_helper:
            os.link(helper, str(helper) + ".stage")
        for dest, want in self._desired_links(rel):
            p = Path(dest)
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.is_symlink():
                p.unlink()
            os.symlink(want, p)
        rows = [
            "\t".join([dest, w4a.DOMAIN_ID, w4a.TREE_ID, rel["tree"], relpath, want, w4a.CAPSULE_USER])
            for (dest, want), relpath in zip(self._desired_links(rel), (w4a.SKILL_RELPATH, w4a.HOOK_RELPATH), strict=True)
        ]
        (st / "managed-links.tsv").write_text(LEDGER_HEADER + "\n".join(rows) + "\n")
        if self.w.apply_touches_unmanaged:
            Path(w4a.CAPSULE_UNMANAGED_FILE).write_bytes(b"clobbered\n")
        return {"status": "applied", "files_applied": 1, "tombstones_removed": removed}

    # ---- doctor
    def _doctor(self, args: list[str], env: dict[str, str]):
        st = self._state(args)
        now = self._opt(args, "--now")
        if now is not None and env.get("TENDCF_ALLOW_TEST_CLOCK") != "1" and not self.w.now_ignores_optin:
            raise _Refused("usage_error", rc=2)
        try:
            self._ledger_rows(st)
        except _Refused:
            if not self._pinned(st):
                raise
            # a pinned doctor keeps the typed pilot finding AND an explicit stage-error / skipped-checks marker (never one alone)
            kept = [
                {"kind": "pilot_allowlist_violation", "code": "pilot_allowlist_violation",
                 "pilot_allowlist_violations": [self._ledger_unreadable_violation()]},
                {"kind": "doctor_stage_error", "code": "integrity_error", "detail": "dependent checks were SKIPPED"},
            ]
            return drv.Result(
                1, json.dumps({"status": "findings", "finding_count": len(kept), "findings": kept, "halt_status": "integrity"})
            )
        self._integrity(st)
        findings: list[dict] = []
        halt: str | None = None
        if self._load(st).get("pending"):
            findings.append({"code": "pending_actuation_unreconciled", "kind": "consent_witness_error"})
            halt = "integrity"
        version = self._hwm(st)
        helper = Path(w4a.CAPSULE_HELPER_PATH)
        if version in (1, 2) and not findings:
            rel = self.rel[f"rel{version}"]
            for dest, want in self._desired_links(rel):
                p = Path(dest)
                if p.is_symlink():
                    if os.readlink(p) != want or not os.path.exists(p):
                        findings.append({"code": "target_mismatch"})
                elif p.exists():
                    findings.append({"code": "type_mismatch"})
                else:
                    findings.append({"code": "target_mismatch"})
            if helper.exists() and (helper.stat().st_mode & 0o7777) != 0o755:
                findings.append({"code": "mode_mismatch"})
                if self.w.doctor_mutates:
                    os.chmod(helper, 0o755)
            if findings:
                halt = "needs-reconverge"
                if self.w.doctor_halt_swap:
                    halt = self.w.doctor_halt_swap
        if now is not None and now > "2030":
            findings = [{"code": "tuf_expired", "role": "root"}, {"code": "tuf_expired", "role": "targets"}]
            halt = "needs-release"
        if findings and version == 2 and self.w.doctor_mutates_target:
            self._poke(st, self.w.doctor_mutates_target)
        if findings and version == 2 and self.w.doctor_repairs_mode_at_hwm2 and helper.exists():
            os.chmod(helper, 0o755)
        if findings:
            return drv.Result(
                1,
                json.dumps({"status": "findings", "finding_count": len(findings), "findings": findings, "halt_status": halt}),
            )
        if self.w.rebooted and self.w.post_reboot_doctor_mutates:
            self._poke(st, self.w.post_reboot_doctor_mutates)
        halt_clean = self.w.clean_halt_status
        return {"status": "ok", "finding_count": 0, "findings": [], "halt_status": halt_clean}

    def _poke(self, st: Path, what: str) -> None:
        """Mutate one read-only input in place (a faulty `doctor`), keeping its mode."""
        gen = self._gen(self.rel["rel2"]["tree"])
        target = {
            "blob": st / "blobs" / f"sha256-{_sha(w4a.HELPER_V2_BYTES)}",
            "tree": gen / w4a.SKILL_MEMBER,
            "root": st / "trusted-root.json",
            "targets": st / "current" / "targets.json",
        }[what]
        mode = target.stat().st_mode & 0o7777
        os.chmod(target, 0o600)
        with open(target, "ab") as fh:
            fh.write(b"x")
        os.chmod(target, mode)


# ------------------------------------------------------------------------------------------ fake world


class Wave4aFakeWorld(FakeWorld):
    """`FakeWorld` plus a sandboxed non-root capsule guest (real POSIX utilities, simulated validator)."""

    def __init__(self, pack: w4a.Wave4aCapsulePack) -> None:
        super().__init__()
        self.pack = pack
        self.sim = _SimValidator(self, pack)
        self.stage_files: dict[str, bytes] = {}
        self.w4a_stage_bundles: list[bytes] = []
        self.w4a_stage_removed = False
        self.sudo_calls: list[list[str]] = []
        self.validator_calls: list[list[str]] = []
        # fault-injection knobs
        self.dry_run_mutates_live = False
        self.hardlink_helper = False
        self.doctor_halt_swap: str | None = None
        self.clean_halt_status: str | None = None
        self.doctor_mutates = False
        self.doctor_repairs_mode_at_hwm2 = False
        self.doctor_mutates_target: str | None = None
        self.now_ignores_optin = False
        self.interrupt_recreates_legacy = False
        self.reconcile_recreates_legacy = False
        self.post_reboot_doctor_mutates: str | None = None
        self.all_remote: list[list[str]] = []
        self.validator_full: list[list[str]] = []
        self.apply_touches_unmanaged = False
        self.tombstone_leaves_helper = False
        self.tombstone_leaves_legacy = False
        self.n2_not_enforced = False
        self.e4_not_enforced = False
        self.complete_display_not_enforced = False
        self.pilot_not_enforced = False
        self.complete_display_pin_dropped = False
        self.pilot_pin_dropped = False
        self.interrupt_commits_hwm = False
        self.stage_rm_fail = False
        self.post_reboot_drift = False

    def _real(self, r: list[str], stdin: bytes | None) -> drv.Result:
        argv = [sys.executable if a == drv.GUEST_PYTHON else a for a in r]
        if argv[0] not in ("/bin/sh", "/usr/bin/env") and argv[0].startswith(("/bin/", "/usr/bin/")):
            argv[0] = os.path.basename(argv[0])
        proc = subprocess.run(
            argv, input=stdin, capture_output=True, timeout=60,
            env={"PATH": os.environ.get("PATH", ""), "HOME": str(Path(w4a.CAPSULE_HOME))},
        )
        return drv.Result(proc.returncode, proc.stdout.decode(), proc.stderr.decode())

    def _ssh(self, argv, stdin, env):
        data = self._input_bytes
        r = shlex.split(argv[-1])
        self.all_remote.append(r)
        if r and r[0] == "sudo" and any("tendcf_validate" in t or "wave4a" in t or w4a.CAPSULE_HOME in t for t in r):
            self.sudo_calls.append(r)
        if r == ["/bin/sh", "-c", drv.V11_STAGE_UPLOAD_SH]:
            assert data is not None
            self.w4a_stage_bundles.append(data)
            return drv.Result(0, STAGE_DIR + "\n")
        if r[:3] == ["/bin/sh", "-c", drv.WRITE_GUEST_USER_FILE_SH] and len(r) == 5:
            assert data is not None
            if r[4].startswith(STAGE_DIR):
                self.stage_files[r[4]] = data
                return drv.Result(0, "")
            return self._real(r, data)
        if r == ["/bin/rm", "-rf", STAGE_DIR]:
            if self.stage_rm_fail:
                return drv.Result(1, "", "rm: permission denied\n")
            self.w4a_stage_removed = True
            return drv.Result(0, "")
        if r[:2] == ["/bin/sh", "-c"] and STAGE_DIR in r:
            return drv.Result(0 if self.w4a_stage_removed else 1, "")
        if r[:2] == ["/usr/bin/env", "TENDCF_ALLOW_SIMULATED_ANCHOR=1"]:
            self.validator_full.append(list(r))
            rest = r[2:]
            env_extra: dict[str, str] = {}
            while rest and "=" in rest[0] and not rest[0].startswith("/"):
                k, _, v = rest.pop(0).partition("=")
                env_extra[k] = v
            assert rest[0] == drv.GUEST_PYTHON and rest[1:5] == ["-I", "-S", "-W", "error"], rest[:6]
            tail = rest[5:]
            self.validator_calls.append(tail)
            if tail[0] == "-c":
                assert tail[1] == drv.WAVE4A_INTERRUPTER_PY
                stage, state, *vargs = tail[2:]
                assert stage == STAGE_DIR and state == w4a.CAPSULE_STATE_DIR
                return self.sim.run(vargs, env_extra, interrupt=True)
            assert tail[0] == f"{STAGE_DIR}/tools/tendcf_validate.py", tail[0]
            if self.post_reboot_drift and self.rebooted and tail[1] == "doctor":
                os.chmod(w4a.CAPSULE_HELPER_PATH, 0o700) if Path(w4a.CAPSULE_HELPER_PATH).exists() else None
                Path(w4a.CAPSULE_HELPER_PATH).parent.mkdir(parents=True, exist_ok=True)
                Path(w4a.CAPSULE_HELPER_PATH).write_bytes(b"drift\n")
            return self.sim.run(tail[1:], env_extra)
        # Everything that touches the sandboxed capsule home (or is one of the fixed guest programs) runs for
        # real; every other guest command (image properties, daemons, reboot) stays with `FakeWorld`.
        if r and (r[0] == drv.GUEST_PYTHON or any(w4a.CAPSULE_HOME in tok for tok in r)):
            return self._real(r, data)
        return super()._ssh(argv, stdin, env)


class _SandboxMixin:
    """Redirect the capsule's guest constants (`/Users/admin`, `admin:staff`) into a throwaway sandbox."""

    def start_sandbox(self) -> Path:
        home = Path(tempfile.mkdtemp(prefix="w4a-home-"))
        self.addCleanup(self._rm_sandbox, home)
        user = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for name, value in list(vars(w4a).items()):
            if not name.startswith("CAPSULE_"):
                continue
            if isinstance(value, str) and OLD_HOME in value:
                stack.enter_context(mock.patch.object(w4a, name, value.replace(OLD_HOME, str(home))))
            elif isinstance(value, tuple) and value and all(isinstance(v, str) for v in value):
                if any(OLD_HOME in v for v in value):
                    stack.enter_context(
                        mock.patch.object(w4a, name, tuple(v.replace(OLD_HOME, str(home)) for v in value))
                    )
        stack.enter_context(mock.patch.object(w4a, "CAPSULE_USER", user))
        stack.enter_context(mock.patch.object(w4a, "CAPSULE_GROUP", group))
        # FakeWorld's `sshd -T` simulation shells out to `/usr/bin/printf`, which exists on macOS but not on
        # every Linux host the hermetic suite runs on; resolve it from PATH when the absolute path is absent.
        real_run = drv.RealRunner.run

        def _run(runner_self, argv, *a, **k):
            if argv and argv[0] == "/usr/bin/printf" and not os.path.exists("/usr/bin/printf"):
                argv = ["printf", *argv[1:]]
            return real_run(runner_self, argv, *a, **k)

        stack.enter_context(mock.patch.object(drv.RealRunner, "run", _run))
        return home

    @staticmethod
    def _rm_sandbox(home: Path) -> None:
        subprocess.run(["chmod", "-R", "u+rwX", str(home)], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)


ALL_STEPS = ("w1", "w2", "w3", "w4", "w5", "w6")


def _mentions_validator(cmd: list[str]) -> bool:
    return any("tendcf_validate" in tok for tok in cmd)


def _assert_validator_isolation(
    tc: unittest.TestCase, cmds: list[list[str]], *, expiry_probe: str, bare_now_calls: int | None = 1
) -> list[list[str]]:
    """Assert on EVERY validator invocation; return the calls that carry the test-clock opt-in.

    `bare_now_calls` is the exact number of `--now` calls WITHOUT the opt-in (the production refusal probe).
    """
    isolated = ["/usr/bin/env", "TENDCF_ALLOW_SIMULATED_ANCHOR=1"]
    clock_calls: list[list[str]] = []
    for cmd in cmds:
        tc.assertNotIn("sudo", cmd, cmd)
        tc.assertEqual(cmd[:2], isolated, cmd)
        rest = list(cmd[2:])
        env_tokens: list[str] = []
        while rest and "=" in rest[0] and not rest[0].startswith("/"):
            env_tokens.append(rest.pop(0))
        tc.assertLessEqual(set(env_tokens), {"TENDCF_ALLOW_TEST_CLOCK=1"}, cmd)
        tc.assertEqual(rest[:5], [drv.GUEST_PYTHON, "-I", "-S", "-W", "error"], cmd)
        tail = rest[5:]
        if tail[0] == "-c":
            tc.assertEqual(tail[1], drv.WAVE4A_INTERRUPTER_PY, cmd)
            tc.assertEqual(tail[2:4], [STAGE_DIR, w4a.CAPSULE_STATE_DIR], cmd)
        else:
            tc.assertEqual(tail[0], f"{STAGE_DIR}/tools/tendcf_validate.py", cmd)
        if env_tokens:
            tc.assertIn("doctor", tail, cmd)
            tc.assertIn("--now", tail, cmd)
            tc.assertEqual(tail[tail.index("--now") + 1], expiry_probe, cmd)
            clock_calls.append(cmd)
    # `--now` calls WITHOUT the opt-in must carry no clock env (the production refusal probe)
    bare = [cmd for cmd in cmds if "--now" in cmd and cmd not in clock_calls]
    for cmd in bare:
        tc.assertFalse(any(t.startswith("TENDCF_ALLOW_TEST_CLOCK") for t in cmd), cmd)
    if bare_now_calls is not None:
        tc.assertEqual(len(bare), bare_now_calls, f"expected exactly {bare_now_calls} bare --now probe(s): {bare}")
    return clock_calls


class Wave4aCapsuleCanaryTests(_SandboxMixin, Base):
    def _run(self, mutate_world=None, *, pack_builder=None, pack_error: str | None = None, extra_args=()):
        self.start_sandbox()
        case_dir = Path(tempfile.mkdtemp(dir=self.tmp, prefix="case-"))
        pack = _make_fake_pack(case_dir)
        self.world = Wave4aFakeWorld(pack)
        if mutate_world is not None:
            mutate_world(self.world)
        self.ctx = self.make_ctx(case_dir / "state")
        self.make_golden()
        if pack_builder is not None:
            self.ctx.wave4a_pack_builder = pack_builder
        elif pack_error is not None:
            def _fail():
                raise w4a.Wave4aCapsulePackError(pack_error)
            self.ctx.wave4a_pack_builder = _fail
        else:
            self.ctx.wave4a_pack_builder = lambda: pack
        rc, summary = self.run_cmd("check", "--wave4a-capsule", *extra_args)
        return rc, summary, self.world, pack

    def _assert_fails_at(self, summary, sid: str, needle: str) -> None:
        steps = self.steps(summary)
        self.assertEqual(steps[sid]["status"], "fail", json.dumps(steps.get(sid)))
        self.assertIn(needle, steps[sid]["evidence"])
        idx = ALL_STEPS.index(sid)
        for later in ALL_STEPS[idx + 1:]:
            self.assertEqual(steps[later]["status"], "skip", (later, steps[later]))

    # ---- happy path
    def test_happy_path_w1_through_w6_zero_sudo_and_host_cleanup(self):
        rc, summary, world, pack = self._run()
        self.assertEqual(rc, 0, json.dumps(summary, indent=2))
        self.assertTrue(summary["ok"])
        self.assertTrue(summary.get("wave4a_capsule"))
        self.assertEqual(summary["wave4a_policy_sha256"], pack.policy_sha256)
        self.assertEqual(summary["wave4a_collision_proofs"], [label for label, _ in w4a.COLLISION_CASES])
        steps = self.steps(summary)
        for sid in (*ALL_STEPS, "10", "10a", "11"):
            self.assertEqual(steps[sid]["status"], "pass", (sid, steps[sid]))
        self.assertEqual(world.sudo_calls, [], "wave4a validator calls must never use sudo")
        self.assertTrue(world.validator_calls)
        self.assertTrue(world.w4a_stage_removed)
        self.assertFalse(pack.workdir.exists(), "host ephemeral keypack dir must be cleaned up")
        self.assertEqual(len(world.w4a_stage_bundles), 1)
        with tarfile.open(fileobj=io.BytesIO(world.w4a_stage_bundles[0]), mode="r:gz") as tf:
            names = tf.getnames()
        self.assertFalse(any(n.endswith(".pem") or "/keys/" in n for n in names))
        for tool in v11pack.V11_DEVICE_TOOLS:
            self.assertIn(f"tools/{tool}", names)
        for rel in ("rel1", "rel2", "rel3", w4a.TAMPERED_RELEASE_NAME, w4a.INCOMPLETE_RELEASE_NAME):
            self.assertIn(f"releases/{rel}/targets.json", names)
        # the 5 fault fixtures and the expiry probe all exercised: every halt_status value of the enum except
        # the two a clean capsule cannot reach on its own is asserted by the steps themselves
        self.assertIn("needs-release", steps["w4"]["evidence"])
        self.assertIn("needs-reconverge", steps["w4"]["evidence"])
        self.assertIn("integrity", steps["w4"]["evidence"])

    def test_every_validator_call_runs_isolated_with_exact_env_and_no_sudo(self):
        rc, summary, world, _pack = self._run()
        self.assertEqual(rc, 0, json.dumps(summary, indent=2))
        # scan EVERY guest command independently of the recorder's own prefix filter
        scanned = [c for c in world.all_remote if _mentions_validator(c)]
        self.assertGreater(len(scanned), 0, "the validator was never invoked")
        self.assertEqual(len(scanned), len(world.validator_full), "a validator call escaped the recorder")
        clock_calls = _assert_validator_isolation(self, scanned, expiry_probe=world.pack.expiry_probe_now)
        self.assertEqual(len(clock_calls), 1, "the test clock opt-in must appear on exactly one call")
        for cmd in world.all_remote:
            if cmd and cmd[0] == "sudo":
                self.assertFalse(any(w4a.CAPSULE_HOME in t or "tendcf_validate" in t for t in cmd), cmd)

    def test_isolation_assertions_catch_an_unprefixed_sudo_or_extra_env_call(self):
        good = [
            "/usr/bin/env", "TENDCF_ALLOW_SIMULATED_ANCHOR=1", drv.GUEST_PYTHON, "-I", "-S", "-W", "error",
            f"{STAGE_DIR}/tools/tendcf_validate.py", "doctor", "--state-dir", w4a.CAPSULE_STATE_DIR,
        ]
        bad_calls = {
            "no-env-prefix": [drv.GUEST_PYTHON, "-I", "-S", "-W", "error", f"{STAGE_DIR}/tools/tendcf_validate.py", "doctor"],
            "sudo": ["sudo", *good],
            "extra-env": [*good[:2], "TENDCF_EVIL=1", *good[2:]],
            "wrong-interpreter-flags": [*good[:3], "-W", "error", *good[7:]],
            "clock-on-wrong-call": [*good[:2], "TENDCF_ALLOW_TEST_CLOCK=1", *good[2:]],
        }
        for label, cmd in bad_calls.items():
            with self.subTest(label):
                with self.assertRaises(AssertionError):
                    _assert_validator_isolation(
                        self, [good, cmd], expiry_probe="2999-01-01T00:00:00Z", bare_now_calls=None
                    )

    def test_isolation_assertions_require_exactly_one_bare_now_probe(self):
        probe = "2999-01-01T00:00:00Z"
        base = [
            "/usr/bin/env", "TENDCF_ALLOW_SIMULATED_ANCHOR=1", drv.GUEST_PYTHON, "-I", "-S", "-W", "error",
            f"{STAGE_DIR}/tools/tendcf_validate.py", "doctor", "--state-dir", w4a.CAPSULE_STATE_DIR,
        ]
        bare = [*base, "--now", probe]
        clocked = [*base[:2], "TENDCF_ALLOW_TEST_CLOCK=1", *base[2:], "--now", probe]
        _assert_validator_isolation(self, [base, clocked, bare], expiry_probe=probe)  # exactly one: passes
        for label, cmds in {"none": [base, clocked], "duplicate": [base, clocked, bare, bare]}.items():
            with self.subTest(label):
                with self.assertRaises(AssertionError):
                    _assert_validator_isolation(self, cmds, expiry_probe=probe)

    # ---- preflight
    def test_combined_with_v11_user_scope_is_refused_before_any_clone(self):
        rc, summary, world, _pack = self._run(extra_args=("--v11-user-scope",))
        self.assertEqual(rc, 2)
        self.assertFalse(any("clone" in call[0] for call in world.calls))
        self.assertIn("mutually exclusive", json.dumps(summary))

    def test_pack_build_error_is_a_preflight_refusal(self):
        rc, summary, world, _pack = self._run(pack_error="synthetic compile failure")
        self.assertEqual(rc, 2)
        self.assertFalse(any("clone" in call[0] for call in world.calls))
        self.assertIn("synthetic compile failure", json.dumps(summary))

    def test_pack_build_timeout_is_normalized_to_refusal(self):
        def _timeout():
            raise subprocess.TimeoutExpired(cmd=["uv", "run"], timeout=180)

        rc, summary, world, _pack = self._run(pack_builder=_timeout)
        self.assertEqual(rc, 2)
        self.assertFalse(any("clone" in call[0] for call in world.calls))
        self.assertIn("timed out", summary["steps"][0]["evidence"])

    def test_host_cleanup_failure_surfaces_and_still_deletes_vm(self):
        self.start_sandbox()
        pack = _make_fake_pack(Path(tempfile.mkdtemp(dir=self.tmp)))

        def _failing_cleanup():
            raise w4a.Wave4aCapsulePackError(f"failed to remove host ephemeral keypack dir {pack.workdir}: EACCES")

        pack.cleanup = _failing_cleanup  # type: ignore[method-assign]
        rc, summary, _w, _p = self._run(pack_builder=lambda: pack)
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["wave4a-cleanup"]["status"], "fail")
        self.assertEqual(steps["11"]["status"], "pass")

    def test_interrupted_during_pack_build_exits_130_and_records_residual_dir(self):
        created: list[Path] = []
        orig = tempfile.mkdtemp

        def _track(*a, **k):
            d = orig(*a, **k)
            if k.get("prefix") == "tendcf-wave4a-capsule-host-":
                created.append(Path(d))
            return d

        def _interrupt_cli(argv, *, env, **kw):
            raise drv.Interrupted("SIGTERM")

        def _fail_remove(workdir: Path) -> None:
            raise v11pack.V11CanaryPackError(f"failed to remove host ephemeral keypack dir {workdir}: EACCES")

        try:
            with (
                mock.patch.object(w4a.tempfile, "mkdtemp", side_effect=_track),
                mock.patch.object(w4a._v11, "_remove_host_workdir", side_effect=_fail_remove),
            ):
                rc, summary, world, _p = self._run(
                    pack_builder=lambda: w4a.build_wave4a_capsule_pack(collision_cli_runner=_interrupt_cli)
                )
            self.assertEqual(rc, 130)
            self.assertFalse(any("clone" in call[0] for call in world.calls))
            steps = self.steps(summary)
            self.assertEqual(steps["interrupted"]["status"], "fail")
            self.assertEqual(steps["wave4a-cleanup"]["status"], "fail")
            self.assertEqual(len(created), 1)
            self.assertIn(str(created[0]), steps["wave4a-cleanup"]["evidence"])
        except w4a.Wave4aCapsulePackError:
            raise
        finally:
            for d in created:
                shutil.rmtree(d, ignore_errors=True)

    # ---- negative: each knob must fail exactly its step and skip the rest
    def test_dry_run_that_creates_live_state_fails_w1(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "dry_run_mutates_live", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w1", "live capsule state dir")

    def test_n2_not_enforced_fails_w1(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "n2_not_enforced", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w1", "N2 missing briefing_sha256")

    def test_e4_not_enforced_fails_w1(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "e4_not_enforced", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w1", "E4 enroll-nonce")

    def test_complete_display_not_enforced_fails_w1(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "complete_display_not_enforced", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w1", "N6 incomplete display propose")

    def test_pilot_allowlist_not_enforced_fails_w1(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "pilot_not_enforced", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w1", "E1/E9 omitted destination")

    def test_missing_complete_display_pin_or_allowlist_fails_w1(self):
        for knob in ("complete_display_pin_dropped", "pilot_pin_dropped"):
            with self.subTest(knob=knob):
                rc, summary, *_ = self._run(lambda w, k=knob: setattr(w, k, True))
                self.assertEqual(rc, 1)
                self._assert_fails_at(summary, "w1", "live init did not pin N2/E4/N6/E1+E9")

    def test_w1_pins_three_flags_plus_the_allowlist_file_and_runs_all_three_display_negatives(self):
        rc, summary, world, pack = self._run()
        self.assertEqual(rc, 0, json.dumps(summary, indent=2))
        steps = self.steps(summary)
        # Real U2a pins all FOUR boolean flags (N1+E4+N2+N6) plus the allowlist; this single-volume VM pins THREE (N2+E4+N6, N1
        # omitted because it runs with TENDCF_ALLOW_SIMULATED_ANCHOR=1) plus `--pilot-allowlist`.
        self.assertIn("N2+E4+N6 plus the E1/E9 allowlist (3 boolean pins", steps["w1"]["evidence"])
        inits = [c for c in world.validator_calls if c[1] == "init" and w4a.CAPSULE_STATE_DIR in c]
        self.assertEqual(len(inits), 1)
        live = inits[0]
        for flag in ("--require-briefing-sha256", "--disallow-standing-grants", "--require-complete-display", "--pilot-allowlist"):
            self.assertIn(flag, live)
        self.assertNotIn("--disallow-simulated-anchor", live)  # N1 is deliberately omitted on the single-volume VM
        allow_path = live[live.index("--pilot-allowlist") + 1]
        self.assertTrue(allow_path.endswith("/wave4a_allowlist.json"), allow_path)
        self.assertEqual(
            VC.PilotAllowlist.from_json_bytes(world.stage_files[allow_path]).to_dict(), w4a.capsule_pilot_allowlist_doc()
        )
        # the three distinct display-gate negatives, in order, each a signed record against the PINNED live device
        recs = {
            name: json.loads(world.stage_files[f"{STAGE_DIR}/{name}.json"])
            for name in ("rec-n2-missing", "rec-n2-wrong", "rec-n6-incomplete")
        }
        self.assertNotIn("briefing_sha256", recs["rec-n2-missing"])
        self.assertEqual(recs["rec-n2-wrong"]["briefing_sha256"], "sha256:" + "0" * 64)
        digest = recs["rec-n6-incomplete"]["briefing_sha256"]
        self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")
        self.assertNotEqual(digest, recs["rec-n2-wrong"]["briefing_sha256"])
        accepts = [c for c in world.validator_calls if c[1] == "accept"]
        order = [Path(c[c.index("--record") + 1]).name for c in accepts[:3]]
        self.assertEqual(order, ["rec-n2-missing.json", "rec-n2-wrong.json", "rec-n6-incomplete.json"])
        self.assertTrue(accepts[2][accepts[2].index("--release-dir") + 1].endswith(w4a.INCOMPLETE_RELEASE_NAME))
        # the four pilot negatives and the three E9 allowlists ran on isolated scratch state, never on the live capsule
        scratch_proposes = [c for c in world.validator_calls if c[1] == "propose" and w4a.CAPSULE_SCRATCH_STATE_DIR in c]
        self.assertGreaterEqual(len(scratch_proposes), 5)  # 1 incomplete-display fixture + 4 pilot negatives
        self.assertFalse(any(w4a.CAPSULE_STATE_DIR in c and "pilot_allowlist_violation" in c for c in world.validator_calls))

    def test_capsule_allowlist_covers_every_release_goal_and_each_negative_allowlist_refuses_its_release(self):
        pack = _make_fake_pack(Path(tempfile.mkdtemp(dir=self.tmp if hasattr(self, "tmp") else None)))
        self.addCleanup(shutil.rmtree, pack.workdir.parent, True)
        sim = _SimValidator(Wave4aFakeWorld(pack), pack)
        resolver = lambda user: w4a.CAPSULE_HOME if user == w4a.CAPSULE_USER else None  # noqa: E731

        def found(doc, release):
            return [
                v.code
                for v in VC.validate_goal_against_pilot_allowlist(
                    sim._release_goal(release), VC.PilotAllowlist.from_doc(doc),
                    host_id=pack.host_id, host_key=pack.host_key, pw_dir_resolver=resolver,
                )
            ]

        good = w4a.capsule_pilot_allowlist_doc()
        for release in ("rel1", "rel2", "rel3", w4a.INCOMPLETE_RELEASE_NAME):
            self.assertEqual(found(good, release), [], release)
        self.assertIn("dest_not_allowlisted", found(w4a.capsule_pilot_allowlist_doc(drop_prefix=w4a.cap.HOOK_LINK_REL), "rel1"))
        self.assertIn("kind_not_allowed", found(w4a.capsule_pilot_allowlist_doc(drop_kind="symlink"), "rel1"))
        self.assertIn("owner_mismatch", found(w4a.capsule_pilot_allowlist_doc(owner="pilotother"), "rel1"))
        self.assertIn("dest_not_allowlisted", found(w4a.capsule_pilot_allowlist_doc(drop_prefix=w4a.cap.HELPER_REL), "rel3"))
        self.assertIn("link_writer_escape", found(w4a.capsule_pilot_allowlist_doc(drop_prefix=w4a.cap.PASEO_PREFIX_REL), "rel1"))
        # the E9 allowlists the guest probe feeds to `init` are refused by the production parser
        for prefix in (".ssh", ".claude", ".SSH/authorized_keys"):
            bad = w4a.capsule_pilot_allowlist_doc()
            bad["allowed_dest_prefixes"] = sorted([*bad["allowed_dest_prefixes"], prefix])
            with self.assertRaises(ValueError):
                VC.PilotAllowlist.from_doc(bad)

    def test_hardlinked_staging_nlink_not_one_fails_w2(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "hardlink_helper", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w2", "st_nlink=2")

    def test_wrong_clean_halt_status_fails_w2(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "clean_halt_status", "self-clearing"))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w2", "doctor not clean")

    def test_wrong_findings_halt_status_fails_w2_mode_probe(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "doctor_halt_swap", "needs-owner"))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w2", "halt_status")

    def test_doctor_that_mutates_fails_w2(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "doctor_mutates", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w2", "read-only doctor")

    def test_apply_touching_unmanaged_neighbor_fails_w2(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "apply_touches_unmanaged", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w2", "unmanaged neighbor")

    def test_tombstone_leaving_legacy_link_fails_w2(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "tombstone_leaves_legacy", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w2", "legacy link")

    def test_honoring_now_without_clock_optin_fails_w4(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "now_ignores_optin", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w4", "must exit 2")

    def test_doctor_that_repairs_the_0777_mode_in_w4_fails_w4(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "doctor_repairs_mode_at_hwm2", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w4", "read-only doctor")

    def test_doctor_mutating_a_tracked_input_fails_w4_for_each_input(self):
        for target in ("blob", "tree", "root", "targets"):
            with self.subTest(target=target):
                rc, summary, *_ = self._run(lambda w, t=target: setattr(w, "doctor_mutates_target", t))
                self.assertEqual(rc, 1)
                self._assert_fails_at(summary, "w4", "read-only doctor")

    def test_legacy_link_reappearing_during_interrupted_accept_fails_w3(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "interrupt_recreates_legacy", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w3", "legacy-ade-skill")

    def test_legacy_link_reappearing_before_reconcile_completes_fails_w3(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "reconcile_recreates_legacy", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w3", "legacy-ade-hook")

    def test_post_reboot_doctor_mutating_tuf_metadata_fails_w6(self):
        for target in ("root", "targets"):
            with self.subTest(target=target):
                rc, summary, *_ = self._run(lambda w, t=target: setattr(w, "post_reboot_doctor_mutates", t))
                self.assertEqual(rc, 1)
                steps = self.steps(summary)
                self.assertEqual(steps["w6"]["status"], "fail", steps["w6"])
                self.assertIn("read-only", steps["w6"]["evidence"])
                for sid in ("w1", "w2", "w3", "w4", "w5"):
                    self.assertEqual(steps[sid]["status"], "pass", (sid, steps[sid]))

    def test_interruption_that_commits_hwm_fails_w3(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "interrupt_commits_hwm", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w3", "must exit 73")

    def test_tombstone_leaving_managed_helper_fails_w5(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "tombstone_leaves_helper", True))
        self.assertEqual(rc, 1)
        self._assert_fails_at(summary, "w5", "left")

    def test_post_reboot_drift_fails_w6(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "post_reboot_drift", True))
        self.assertEqual(rc, 1)
        self.assertEqual(self.steps(summary)["w6"]["status"], "fail")

    def test_guest_stage_removal_failure_fails_w6(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "stage_rm_fail", True))
        self.assertEqual(rc, 1)
        self.assertEqual(self.steps(summary)["w6"]["status"], "fail")
        self.assertIn("failed to remove guest wave4a stage dir", self.steps(summary)["w6"]["evidence"])

    def test_reboot_failure_skips_w6(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "reboot_changes_uuid", False))
        self.assertEqual(rc, 1)
        steps = self.steps(summary)
        self.assertEqual(steps["10"]["status"], "fail")
        self.assertEqual(steps["w6"]["status"], "skip")
        self.assertIn("step 10 failed", steps["w6"]["evidence"])

    def test_pre_reboot_failure_skips_w6_with_its_own_reason(self):
        rc, summary, *_ = self._run(lambda w: setattr(w, "hardlink_helper", True))
        self.assertEqual(rc, 1)
        self.assertIn("pre-reboot wave4a steps failed", self.steps(summary)["w6"]["evidence"])


class Wave4aGuestProgramTests(unittest.TestCase):
    """The fixed guest programs run for real (pure stdlib, `-I -S`)."""

    def _py(self, code: str, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", "-S", "-c", code, *args], capture_output=True, text=True)

    def test_snapshot_reports_kinds_modes_nlink_digest_and_none_for_absent(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "f"
            f.write_bytes(b"abc")
            os.chmod(f, 0o640)
            os.link(f, Path(td) / "g")
            os.symlink("/nonexistent", Path(td) / "l")
            r = self._py(drv.WAVE4A_SNAPSHOT_PY, str(f), str(Path(td) / "l"), str(Path(td) / "none"), td)
            self.assertEqual(r.returncode, 0, r.stderr)
            doc = json.loads(r.stdout)
            self.assertEqual(doc[str(f)]["nlink"], 2)
            self.assertEqual(doc[str(f)]["mode"], "640")
            self.assertEqual(doc[str(f)]["sha256"], _sha(b"abc"))
            self.assertEqual(doc[str(Path(td) / "l")], {"kind": "link", "target": "/nonexistent"})
            self.assertIsNone(doc[str(Path(td) / "none")])
            self.assertEqual(doc[td]["kind"], "dir")

    def test_tree_snapshot_is_recursive_no_follow_and_sees_nested_and_added_files(self):
        """The scratch zero-write proof must catch a rewritten nested file under `staging`/`quarantine` and an UNLISTED file
        anywhere under the scratch root (a shallow dir-mode check cannot), and must never follow links out of the tree."""
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_bytes(b"not part of the scratch tree")
            scratch = Path(td) / "scratch"
            (scratch / "staging" / "slot").mkdir(parents=True)
            (scratch / "quarantine" / "q1").mkdir(parents=True)
            nested = scratch / "staging" / "slot" / "unpack.bin"
            nested.write_bytes(b"one")
            quarantined = scratch / "quarantine" / "q1" / "goal.json"
            quarantined.write_bytes(b"{}")
            os.symlink(outside, scratch / "escape")
            anchor = Path(td) / "anchor.json"
            anchor.write_bytes(b"{}")

            def snap():
                r = self._py(drv.WAVE4A_TREE_SNAPSHOT_PY, str(scratch), str(anchor))
                self.assertEqual(r.returncode, 0, r.stderr)
                return json.loads(r.stdout)

            base = snap()
            self.assertEqual(base[str(nested)]["kind"], "file")
            self.assertEqual((base[str(nested)]["size"], base[str(nested)]["sha256"]), (3, _sha(b"one")))
            self.assertEqual(base[str(scratch / "staging" / "slot")]["kind"], "dir")
            link0 = base[str(scratch / "escape")]
            self.assertEqual((link0["kind"], link0["target"]), ("link", str(outside)))
            # every entry (links and special files included) carries its file type, mode and NUMERIC uid/gid
            lst = os.lstat(scratch / "escape")
            self.assertEqual(
                (link0["ftype"], link0["mode"], link0["uid"], link0["gid"]),
                (format(stat.S_IFMT(lst.st_mode), "o"), format(stat.S_IMODE(lst.st_mode), "o"), lst.st_uid, lst.st_gid),
            )
            for meta_key in ("ftype", "mode", "uid", "gid", "owner", "group"):
                for path, entry in base.items():
                    self.assertIn(meta_key, entry, f"{path}: manifest entry lacks {meta_key}")
            self.assertFalse([k for k in base if k.startswith(f"{scratch}/escape/")], "a link was followed out of the tree")
            self.assertEqual(snap(), base, "the manifest is deterministic for an unchanged tree")

            for label, mutate, undo in (
                ("rewritten nested staging file", lambda: nested.write_bytes(b"two"), lambda: nested.write_bytes(b"one")),
                ("rewritten nested quarantine file", lambda: quarantined.write_bytes(b'{"x":1}'), lambda: quarantined.write_bytes(b"{}")),
                ("mode change", lambda: os.chmod(nested, 0o600), lambda: os.chmod(nested, 0o644)),
                ("unlisted file under the scratch root", lambda: (scratch / "approval-1.json").write_bytes(b"x"), lambda: (scratch / "approval-1.json").unlink()),
                ("new nested directory", lambda: (scratch / "rejects").mkdir(), lambda: (scratch / "rejects").rmdir()),
                ("retargeted link", lambda: (os.unlink(scratch / "escape"), os.symlink(scratch, scratch / "escape")), lambda: (os.unlink(scratch / "escape"), os.symlink(outside, scratch / "escape"))),
                ("changed anchor", lambda: anchor.write_bytes(b'{"a":1}'), lambda: anchor.write_bytes(b"{}")),
                ("new special file (fifo)", lambda: os.mkfifo(scratch / "pipe"), lambda: (scratch / "pipe").unlink()),
            ):
                nested.chmod(0o644)  # a known baseline for the mode case (the snapshot above captured the default 0o644)
                before = snap()
                mutate()
                after = snap()
                self.assertNotEqual(before, after, f"{label}: the manifest did not change")
                with self.assertRaises(drv.StepFail, msg=label):
                    drv.wave4a_assert_same(before, after, label=label)
                undo()
                self.assertEqual(snap(), before, f"{label}: undo should restore the manifest")

    def test_tree_snapshot_records_symlink_and_special_file_metadata(self):
        """A symlink's or special file's own ownership, mode and type are evidence too (not just a regular file's)."""
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td) / "scratch"
            scratch.mkdir()
            link = scratch / "link"
            os.symlink("target", link)
            fifo = scratch / "pipe"
            os.mkfifo(fifo, 0o600)

            def snap():
                r = self._py(drv.WAVE4A_TREE_SNAPSHOT_PY, str(scratch))
                self.assertEqual(r.returncode, 0, r.stderr)
                return json.loads(r.stdout)

            base = snap()
            me = os.geteuid()
            # a setgid temp dir (BSD/macOS semantics, or a setgid parent) gives new entries the PARENT's group, not the egid:
            # the expected group is whatever the link really got
            orig_gid = os.lstat(link).st_gid
            self.assertEqual((base[str(link)]["uid"], base[str(link)]["gid"]), (me, orig_gid))
            self.assertEqual(base[str(link)]["ftype"], format(stat.S_IFLNK, "o"))
            self.assertEqual((base[str(fifo)]["kind"], base[str(fifo)]["ftype"]), ("other", format(stat.S_IFIFO, "o")))
            self.assertEqual(base[str(fifo)]["mode"], "600")
            # a special file's mode change alters the manifest and fails the zero-write comparison
            os.chmod(fifo, 0o640)
            moved = snap()
            self.assertNotEqual(moved, base)
            with self.assertRaises(drv.StepFail):
                drv.wave4a_assert_same(base, moved, label="fifo mode")
            os.chmod(fifo, 0o600)
            self.assertEqual(snap(), base)
            # a retyped entry (fifo -> regular file with the same name and mode) alters it too
            fifo.unlink()
            fifo.write_bytes(b"")
            os.chmod(fifo, 0o600)
            self.assertNotEqual(snap(), base)
            fifo.unlink()
            os.mkfifo(fifo, 0o600)
            self.assertEqual(snap(), base)
            # a symlink's OWN ownership: only checkable where the user can hand a link to another group of theirs
            permitted = {os.getegid(), *os.getgroups()}
            others = [g for g in permitted if g != orig_gid]
            if others and orig_gid in permitted:  # restoring the original group must itself be permitted
                os.lchown(link, -1, others[0])
                changed = snap()
                self.assertEqual(changed[str(link)]["gid"], others[0])
                self.assertNotEqual(changed, base, "a link whose ownership alone changed left the manifest identical")
                with self.assertRaises(drv.StepFail):
                    drv.wave4a_assert_same(base, changed, label="link ownership")
                os.lchown(link, -1, orig_gid)  # restoring the ORIGINAL group (permitted: it is one of the user's own)
                self.assertEqual(snap(), base)

    def test_flip_is_self_inverse_and_preserves_mode(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "blob"
            f.write_bytes(b"0123456789")
            os.chmod(f, 0o444)
            self.assertEqual(self._py(drv.WAVE4A_FLIP_PY, str(f)).returncode, 0)
            self.assertNotEqual(f.read_bytes(), b"0123456789")
            self.assertEqual(f.stat().st_mode & 0o7777, 0o444)
            self.assertEqual(self._py(drv.WAVE4A_FLIP_PY, str(f)).returncode, 0)
            self.assertEqual(f.read_bytes(), b"0123456789")


# -------------------------------------------------------------------------------------- production packer


def _tools_dir(root: Path) -> Path:
    tools = root / "tools"
    tools.mkdir()
    for tool in w4a.WAVE4A_DEVICE_TOOLS:
        (tools / tool).write_bytes(b"# pure stdlib tool\n")
    return tools


class Wave4aPackTests(unittest.TestCase):
    def test_packer_allowlist_symlink_pem_and_digest_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tools = _tools_dir(root)
            rel_dir = root / "rel1"
            (rel_dir / "targets").mkdir(parents=True)
            body = b'{"schema_version":11}'
            (rel_dir / "targets" / "canary-mac.goal.json").write_bytes(body)
            (rel_dir / "job-a-manifest.json").write_bytes(b'{"unsigned":true}')
            spec = v11pack.ReleasePackSpec(
                rel_dir=rel_dir,
                expected_files={"targets/canary-mac.goal.json": (len(body), _sha(body))},
            )
            archive = v11pack.pack_stage_tar_gz(
                root_json_bytes=b"{}", release_specs={"rel1": spec}, tools_dir=tools
            )
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
                names = set(tf.getnames())
            self.assertIn("releases/rel1/targets/canary-mac.goal.json", names)
            self.assertNotIn("releases/rel1/job-a-manifest.json", names)
            for tool in w4a.WAVE4A_DEVICE_TOOLS:
                self.assertIn(f"tools/{tool}", names)

            pem_like = (
                b"-----" + b"BEGIN " + b"PRIVATE" + b" KEY" + b"-----\nFIXTURE\n"
                b"-----" + b"END " + b"PRIVATE" + b" KEY" + b"-----\n"
            )
            (rel_dir / "targets" / "innocuous.json").write_bytes(pem_like)
            bad = v11pack.ReleasePackSpec(
                rel_dir=rel_dir, expected_files={"targets/innocuous.json": (len(pem_like), _sha(pem_like))}
            )
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack.pack_stage_tar_gz(root_json_bytes=b"{}", release_specs={"rel1": bad}, tools_dir=tools)
            wrong = v11pack.ReleasePackSpec(
                rel_dir=rel_dir, expected_files={"targets/canary-mac.goal.json": (len(body), "0" * 64)}
            )
            with self.assertRaises(v11pack.V11CanaryPackError):
                v11pack.pack_stage_tar_gz(root_json_bytes=b"{}", release_specs={"rel1": wrong}, tools_dir=tools)

    def test_flip_one_bit_changes_digest_not_length(self):
        data = b"payload-bytes"
        flipped = w4a.flip_one_bit(data)
        self.assertEqual(len(flipped), len(data))
        self.assertNotEqual(_sha(flipped), _sha(data))
        self.assertEqual(w4a.flip_one_bit(flipped), data)
        with self.assertRaises(w4a.Wave4aCapsulePackError):
            w4a.flip_one_bit(b"")

    def test_collision_proof_requires_nonzero_rc_empty_stdout_and_expected_text(self):
        host = w4a.cap.CapsuleHost(host_key="ed25519:" + "11" * 32, owner="admin", group="staff", home=OLD_HOME)
        for label, expected in w4a.COLLISION_CASES:
            for bad in ((0, "", expected), (1, "unexpected stdout", expected), (1, "", "an unrelated failure")):
                with tempfile.TemporaryDirectory() as td:
                    with self.assertRaises(w4a.Wave4aCapsulePackError, msg=(label, bad)):
                        w4a.prove_compile_time_collisions(
                            Path(td),
                            host=host,
                            owner_key="ed25519:" + "aa" * 32,
                            policy_sha="sha256:" + "dd" * 32,
                            cli_runner=lambda argv, *, env, _b=bad, **kw: _b,
                        )

    def test_cleanup_on_error_exception_and_base_exception(self):
        created: list[Path] = []
        orig = tempfile.mkdtemp

        def _track(*a, **k):
            d = orig(*a, **k)
            if k.get("prefix") == "tendcf-wave4a-capsule-host-":
                created.append(Path(d))
            return d

        def _ok_cli(argv, *, env, **kw):
            return 1, "", "link-writer collision; conflicting user-scope destination"

        try:
            for exc in (RuntimeError("boom"), KeyboardInterrupt(), drv.Interrupted("SIGTERM")):
                def _compile(_exc=exc, **kwargs):
                    raise _exc

                with mock.patch.object(w4a.tempfile, "mkdtemp", side_effect=_track):
                    try:
                        w4a.build_wave4a_capsule_pack(compile_runner=_compile, collision_cli_runner=_ok_cli)
                    except BaseException as e:  # noqa: BLE001 - asserting the exact type below
                        if isinstance(exc, RuntimeError):
                            continue_ok = isinstance(e, w4a.Wave4aCapsulePackError) or isinstance(e, RuntimeError)
                        else:
                            continue_ok = type(e) is type(exc)
                        self.assertTrue(continue_ok, (exc, e))
                    else:
                        self.fail(f"{exc!r} was swallowed")
            self.assertEqual(len(created), 3)
            for d in created:
                self.assertFalse(d.exists(), f"{d} must be removed on every error path")
        except w4a.Wave4aCapsulePackError as e:
            # OpenSSL Ed25519 is not available in this environment: nothing to assert about key cleanup.
            if "OpenSSL" in str(e):
                self.skipTest(str(e))
            raise
        finally:
            for d in created:
                shutil.rmtree(d, ignore_errors=True)

    def test_accepted_collision_fails_the_build_instead_of_skipping(self):
        try:
            v11pack._load_tool_module("_tendcf_canary_tuf", "tuf_release.py")._find_openssl_ed25519()
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"prerequisite missing: OpenSSL 3+ Ed25519 ({exc})")
        created: list[Path] = []
        orig = tempfile.mkdtemp

        def _track(*a, **k):
            d = orig(*a, **k)
            if k.get("prefix") == "tendcf-wave4a-capsule-host-":
                created.append(Path(d))
            return d

        accepted = lambda argv, *, env, **kw: (0, "goal bytes", "")  # noqa: E731 - compiler accepted a collision
        try:
            with mock.patch.object(w4a.tempfile, "mkdtemp", side_effect=_track):
                with self.assertRaises(w4a.Wave4aCapsulePackError) as cm:
                    w4a.build_wave4a_capsule_pack(collision_cli_runner=accepted)
            self.assertIn("collision proof", str(cm.exception))
            self.assertEqual(len(created), 1)
            self.assertFalse(created[0].exists(), "keypack dir must be removed when the proof fails")
        finally:
            for d in created:
                shutil.rmtree(d, ignore_errors=True)

    def test_real_build_setup_propagates_build_errors_instead_of_skipping(self):
        with mock.patch.object(w4a, "build_wave4a_capsule_pack", side_effect=w4a.Wave4aCapsulePackError("signing failed")):
            try:
                Wave4aRealBuildTests.setUpClass.__func__(Wave4aRealBuildTests)
            except unittest.SkipTest as skip:
                self.assertIn("prerequisite missing", str(skip))
                self.skipTest(str(skip))
            except w4a.Wave4aCapsulePackError as err:
                self.assertIn("signing failed", str(err))
            else:
                self.fail("a build error must propagate out of setUpClass")


# A skip needs a SPECIFIC network/offline availability cause. "Failed to download" alone is not one: it also
# prefixes hash/checksum failures, which are integrity defects and must never be masked as an environment skip.
_UV_OFFLINE_MARKERS = (
    "dns error", "could not resolve", "temporary failure in name resolution", "network is unreachable",
    "connection refused", "connection reset", "connection timed out", "operation timed out",
    "network connectivity is disabled", "wasn't found in the cache", "offline mode",
)
_UV_INTEGRITY_MARKERS = ("hash", "checksum", "integrity", "digest", "mismatch", "sha256", "sha512")
_UV_BROKEN_PROJECT_MARKERS = (
    "modulenotfounderror", "importerror", "syntaxerror", "traceback", "lockfile", "uv.lock", "needs to be updated",
    "failed to parse", "invalid pyproject", "no `project` table", "build backend",
)


def _openssl_major(version_text: str) -> int | None:
    """Major version of `openssl version` output; `None` for LibreSSL or anything that is not OpenSSL N.x."""
    found = re.match(r"\s*OpenSSL\s+(\d+)\.", version_text)
    return int(found.group(1)) if found else None


def _classify_uv_probe(returncode: int, stderr: str) -> str:
    """`ok`, `skip` (uv/offline wheels unavailable) or `fail` (the repo's own project is broken or unknown)."""
    if returncode == 0:
        return "ok"
    low = stderr.lower()
    if any(marker in low for marker in _UV_BROKEN_PROJECT_MARKERS):
        return "fail"  # a broken import or lockfile is a repo defect, never an environment limitation
    if any(marker in low for marker in _UV_INTEGRITY_MARKERS):
        return "fail"  # wheel hash / checksum / integrity failures are never an offline skip, even when nested
    if any(marker in low for marker in _UV_OFFLINE_MARKERS):
        return "skip"
    return "fail"  # unknown failures are not silently skipped


def _real_build_prerequisites() -> None:
    """Skip ONLY when an environment prerequisite is missing; repo defects and build failures never skip."""
    # Repository code is loaded OUTSIDE any skip handler: a missing or broken module is a failure.
    tuf = v11pack._load_tool_module("_tendcf_canary_tuf", "tuf_release.py")
    try:
        openssl_bin = str(tuf._find_openssl_ed25519())
    except tuf.TufReleaseError as exc:  # ONLY "no usable OpenSSL found" skips; a renamed/broken helper errors
        raise unittest.SkipTest(f"prerequisite missing: OpenSSL ({exc})") from exc
    uv_bin = shutil.which("uv")
    if not uv_bin:
        raise unittest.SkipTest("prerequisite missing: uv is not on PATH")
    if not shutil.which("git"):
        raise unittest.SkipTest("prerequisite missing: git is not on PATH")
    version = subprocess.run([openssl_bin, "version"], capture_output=True, text=True, check=False)
    major = _openssl_major(version.stdout)
    if major is None or major < 3:
        raise unittest.SkipTest(f"prerequisite missing: OpenSSL 3+ required, found {version.stdout.strip()!r}")
    genkey = subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", "ED25519"], capture_output=True, check=False
    )
    if genkey.returncode != 0:
        raise unittest.SkipTest("prerequisite missing: this OpenSSL cannot generate Ed25519 keys")
    env = {k: v for k, v in os.environ.items() if k != "TENDCF_DIR"}
    probe = subprocess.run(
        [uv_bin, "--project", str(v11pack.COMPILER_DIR), "run", "--locked", "python", "-c",
         "import tendcf, yaml, rfc8785"],
        capture_output=True, text=True, env=env, timeout=600, check=False,
    )
    verdict = _classify_uv_probe(probe.returncode, probe.stderr)
    if verdict == "skip":
        raise unittest.SkipTest(f"prerequisite missing: compiler wheels unavailable offline: {probe.stderr.strip()[-200:]}")
    if verdict == "fail":
        raise AssertionError(f"locked compiler project is broken (not an environment skip): {probe.stderr.strip()[-400:]}")


class Wave4aPrerequisiteProbeTests(unittest.TestCase):
    def test_openssl_major_rejects_1_1_1_and_libressl(self):
        self.assertEqual(_openssl_major("OpenSSL 3.6.5 29 Jan 2026 (Library: OpenSSL 3.6.5)"), 3)
        self.assertEqual(_openssl_major("OpenSSL 1.1.1w  11 Sep 2023"), 1)
        self.assertIsNone(_openssl_major("LibreSSL 3.3.6"))
        self.assertIsNone(_openssl_major(""))

    def test_uv_probe_classification_separates_environment_from_repo_defects(self):
        self.assertEqual(_classify_uv_probe(0, ""), "ok")
        self.assertEqual(_classify_uv_probe(1, "error: Failed to download `pyyaml`: dns error"), "skip")
        self.assertEqual(
            _classify_uv_probe(1, "error: Network connectivity is disabled, but the requested data wasn't found in the cache"),
            "skip",
        )
        self.assertEqual(
            _classify_uv_probe(
                1,
                "error: Failed to download `pyyaml==6.0`\n  Caused by: Hash mismatch for `pyyaml`: expected sha256:aa, got sha256:bb",
            ),
            "fail",
        )
        self.assertEqual(_classify_uv_probe(1, "error: Failed to download `x`: checksum failed"), "fail")
        self.assertEqual(_classify_uv_probe(1, "error: Failed to download `x`"), "fail")  # no specific cause
        # the generic request wrapper is not an offline cause by itself: only a specific cause beneath it skips
        wrapper = "error sending request for url (https://pypi.org/simple/pyyaml/)"
        self.assertEqual(_classify_uv_probe(1, wrapper), "fail")
        self.assertEqual(_classify_uv_probe(1, wrapper + "\n  Caused by: invalid peer certificate: UnknownIssuer"), "fail")
        self.assertEqual(
            _classify_uv_probe(1, wrapper + "\n  Caused by: dns error: failed to lookup address information"), "skip"
        )
        self.assertEqual(_classify_uv_probe(1, "ModuleNotFoundError: No module named 'tendcf'"), "fail")
        self.assertEqual(_classify_uv_probe(1, "error: The lockfile at `uv.lock` needs to be updated"), "fail")
        self.assertEqual(_classify_uv_probe(1, "Traceback ... dns error"), "fail")  # defect wins over noise
        self.assertEqual(_classify_uv_probe(2, "something unexpected"), "fail")

    def test_unexpected_openssl_helper_errors_propagate_instead_of_skipping(self):
        real = v11pack._load_tool_module("_tendcf_canary_tuf", "tuf_release.py")
        for exc in (AttributeError("helper renamed"), RuntimeError("helper broke")):
            with self.subTest(exc=type(exc).__name__):
                fake = mock.Mock(wraps=real)
                fake.TufReleaseError = real.TufReleaseError
                fake._find_openssl_ed25519.side_effect = exc
                with mock.patch.object(v11pack, "_load_tool_module", return_value=fake):
                    with self.assertRaises(type(exc)):
                        _real_build_prerequisites()

    def test_missing_openssl_is_the_only_helper_failure_that_skips(self):
        real = v11pack._load_tool_module("_tendcf_canary_tuf", "tuf_release.py")
        fake = mock.Mock(wraps=real)
        fake.TufReleaseError = real.TufReleaseError
        fake._find_openssl_ed25519.side_effect = real.TufReleaseError("no OpenSSL with Ed25519 found")
        with mock.patch.object(v11pack, "_load_tool_module", return_value=fake):
            with self.assertRaises(unittest.SkipTest):
                _real_build_prerequisites()

    def test_broken_prerequisite_inputs_fail_instead_of_skipping(self):
        # a repo module that fails to load must surface as an error, not a SkipTest
        with mock.patch.object(v11pack, "_load_tool_module", side_effect=v11pack.V11CanaryPackError("broken tuf_release")):
            with self.assertRaises(v11pack.V11CanaryPackError):
                _real_build_prerequisites()


class Wave4aRealBuildTests(unittest.TestCase):
    """The real packer: real negative `tendcf compile` proofs, real compile, production Job B' / Job B signing.

    Any build or validation error is a TEST FAILURE: `setUpClass` skips only when a prerequisite is missing.
    """

    pack: w4a.Wave4aCapsulePack
    job_b_calls: list[dict]
    job_b_prime_calls: list[dict]

    @classmethod
    def setUpClass(cls) -> None:
        _real_build_prerequisites()
        rp = v11pack._load_tool_module("_tendcf_wave4a_release_pipeline", "release_pipeline.py")
        cls.job_b_calls, cls.job_b_prime_calls = [], []
        real_b, real_bp = rp.run_job_b, rp.run_job_b_prime

        def spy_b(**kw):
            cls.job_b_calls.append(dict(kw))
            return real_b(**kw)

        def spy_bp(**kw):
            cls.job_b_prime_calls.append(dict(kw))
            return real_bp(**kw)

        patches = [
            mock.patch.object(rp, "run_job_b", spy_b),
            mock.patch.object(rp, "run_job_b_prime", spy_bp),
        ]
        for p in patches:
            p.start()
        try:
            cls.pack = w4a.build_wave4a_capsule_pack()
        finally:
            for p in patches:
                p.stop()

    @classmethod
    def tearDownClass(cls) -> None:
        pack = getattr(cls, "pack", None)
        if pack is not None and pack.workdir.exists():
            pack.cleanup()

    def test_signing_goes_through_production_job_b_prime_and_job_b(self):
        # rel1-rel3 plus the N6/E10 `rel4-incomplete` negative fixture, which chains after rel3
        self.assertEqual(len(self.job_b_calls), 4)
        self.assertGreaterEqual(len(self.job_b_prime_calls), 4)
        for n, call in enumerate(self.job_b_calls, start=1):
            self.assertFalse(call.get("break_glass", False), "canary releases must not be break-glass")
            self.assertIsNotNone(call["approval_path"])
            self.assertIsNotNone(call["human_review_path"])
            self.assertEqual(call["previous_release_version"], n - 1)
            if n > 1:
                self.assertIsNotNone(call["previous_hwm"])
        with tarfile.open(fileobj=io.BytesIO(self.pack.stage_tar_gz), mode="r:gz") as tf:
            for n in (1, 2, 3, 4):
                rel_name = w4a.INCOMPLETE_RELEASE_NAME if n == 4 else f"rel{n}"
                doc = json.loads(tf.extractfile(f"releases/{rel_name}/targets.json").read())
                custom = json.dumps(doc)
                self.assertIn(f"canary-wave4a-bp-rel{n}", custom)
                self.assertIn(f"canary-wave4a-rel{n}", custom)
                self.assertIn('"break_glass": false', custom)

    def test_collision_proofs_are_real_compiler_refusals(self):
        labels = [p.label for p in self.pack.collision_proofs]
        self.assertEqual(labels, [label for label, _ in w4a.COLLISION_CASES])
        for proof in self.pack.collision_proofs:
            self.assertNotEqual(proof.returncode, 0)
            self.assertIn(proof.expected_substring, proof.stderr_excerpt)

    def test_stage_bundle_contents_and_key_hygiene(self):
        with tarfile.open(fileobj=io.BytesIO(self.pack.stage_tar_gz), mode="r:gz") as tf:
            names = tf.getnames()
            self.assertFalse(any(n.endswith(".pem") for n in names))
            for tool in w4a.WAVE4A_DEVICE_TOOLS:
                self.assertIn(f"tools/{tool}", names)
            self.assertIn("root.json", names)
            for rel in ("rel1", "rel2", "rel3", w4a.TAMPERED_RELEASE_NAME):
                self.assertTrue(any(n.startswith(f"releases/{rel}/") for n in names), rel)
            for member in tf.getmembers():
                self.assertTrue(member.isreg() or member.isdir(), member.name)
                if member.isreg():
                    data = tf.extractfile(member).read()
                    self.assertNotIn(b"PRIVATE" + b" KEY", data, member.name)
        self.assertEqual(self.pack.rel_confirmed_domains, ("ade-user", "device-trust"))
        self.assertTrue(self.pack.has_tampered_release)
        self.assertNotEqual(self.pack.rel1_tree_sha256, self.pack.rel2_tree_sha256)

    def test_tampered_release_differs_from_rel2_in_exactly_one_blob(self):
        with tarfile.open(fileobj=io.BytesIO(self.pack.stage_tar_gz), mode="r:gz") as tf:
            files = {m.name: tf.extractfile(m).read() for m in tf.getmembers() if m.isreg()}
        good = {n[len("releases/rel2/"):]: d for n, d in files.items() if n.startswith("releases/rel2/")}
        bad = {
            n[len(f"releases/{w4a.TAMPERED_RELEASE_NAME}/"):]: d
            for n, d in files.items()
            if n.startswith(f"releases/{w4a.TAMPERED_RELEASE_NAME}/")
        }
        diff = [n for n in good if n in bad and good[n] != bad[n]]
        self.assertEqual(len(diff), 1, diff)
        self.assertEqual(len(good[diff[0]]), len(bad[diff[0]]))

    def test_owner_signature_is_host_only_and_covers_fields(self):
        rec = self.pack.sign_approval_record(
            {
                "schema_version": 11, "record_kind": "per-change", "host": self.pack.host_key,
                "signer": self.pack.owner_key, "sig_alg": "ed25519", "nonce": "n", "approval_seq": 1,
                "proposed_sha256": "sha256:" + "00" * 32, "verdict": "accept", "ceremony_class": "baseline",
                "briefing_sha256": "sha256:" + "11" * 32,
            }
        )
        doc = json.loads(rec)
        self.assertEqual(doc["signer"], self.pack.owner_key)
        self.assertIn("signature", doc)


if __name__ == "__main__":
    unittest.main()
