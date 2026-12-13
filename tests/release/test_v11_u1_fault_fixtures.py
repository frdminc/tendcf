# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure-stdlib isolated tests (`python3 -I -S -W error`) for the five named `U1` fault-injection fixtures
and the `N5` uncommitted-pre-activation auto-revert vs committed `apply-user` boundary (Phase 1 `U1-3`).

Every fixture starts from a real committed, converged, `doctor`-clean Schema v11 ADE-capsule-shaped baseline
(a managed regular file `mcp-lazy` plus two managed tree symlinks `.claude/skills/steps` and
`.claude/hooks/ade-guard`, and the `managed-links.tsv` ledger), injects exactly one fault, and asserts the
exact fail-closed behavior of the real `tools/tendcf_validate.py` entry points (`propose_release`,
`accept_release`, `apply_v11_user_state`, `doctor_device_state`, `reconcile_device_actuation`).

Hermetic: ephemeral Ed25519 test keys, synthetic goals, a throwaway state dir and home under a temp dir, and
`allow_same_fs_anchor=True` (disposable-test-only rollback anchor). Never touches a real host.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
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


# The stage-4 suite already owns the (large) signed-release builders; reuse them verbatim instead of forking them.
_S4 = _load("_u1ff_stage4_tests", REPO / "tests" / "release" / "test_v11_device_stage4.py")
_DV = _S4._DV
_TUF = _S4._TUF
NOW = _S4.NOW

HOST_ID = "canary-mac"
BUNDLE = "ade"
TREE = "ade-capsule-tree"
CONFIRMED = ["device-trust", "dotfiles"]
OWNER_SEED = _S4.SEED_OWNER

FILE_REL = ".local/libexec/ade/mcp-lazy"
EXTRA_REL = ".local/libexec/ade/pre-tool-hook"
STEPS_REL = ".claude/skills/steps"
HOOK_REL = ".claude/hooks/ade-guard"
STEPS_RELPATH = "skills/steps"
HOOK_RELPATH = "hooks/ade-guard.sh"
FILE_V1 = b"#!/bin/sh\necho mcp-lazy-v1\n"
FILE_V2 = b"#!/bin/sh\necho mcp-lazy-v2\n"
EXTRA_V2 = b"#!/bin/sh\necho pre-tool-hook-v2\n"
TREE_FILES_V1 = {
    f"{STEPS_RELPATH}/SKILL.md": (0o644, b"# steps v1\n"),
    HOOK_RELPATH: (0o755, b"#!/bin/sh\necho ade-guard-v1\nexit 0\n"),
}
TREE_FILES_V2 = {
    f"{STEPS_RELPATH}/SKILL.md": (0o644, b"# steps v2\n"),
    HOOK_RELPATH: (0o755, b"#!/bin/sh\necho ade-guard-v2\nexit 0\n"),
}
FILE_MODE = "0755"
VALIDATE = REPO / "tools" / "tendcf_validate.py"


def _sha(data: bytes) -> str:
    return _S4._sha256_pref(data)


def _hex(sha: str) -> str:
    return sha.split(":", 1)[1]


def _snapshot(*roots: Path) -> dict[str, tuple[Any, ...]]:
    """Content+metadata snapshot (no mtimes) of every path under `roots`, for exact zero-mutation checks."""
    snap: dict[str, tuple[Any, ...]] = {}
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            for name in sorted(dirnames) + sorted(filenames):
                p = os.path.join(dirpath, name)
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    snap[p] = ("link", os.readlink(p))
                elif stat.S_ISREG(st.st_mode):
                    with open(p, "rb") as fh:
                        digest = hashlib.sha256(fh.read()).hexdigest()
                    snap[p] = ("file", stat.S_IMODE(st.st_mode), st.st_ino, digest)
                elif stat.S_ISDIR(st.st_mode):
                    snap[p] = ("dir", stat.S_IMODE(st.st_mode), st.st_ino)
                else:
                    snap[p] = ("other", st.st_mode)
    return snap


class CapsuleEnv:
    """A converged, committed v11 ADE-capsule baseline (Release 1) in a throwaway state dir and home."""

    def __init__(self, td: str) -> None:
        self.root = Path(td).resolve()
        self.state = self.root / "state"
        self.anchor = self.root / "anchor.json"
        self.home = self.root / "home"
        self.kr = _S4._make_tuf_keyring()
        self.pol = _S4._build_tar({"promises.cf": (0o644, b"# policy\n")}, prefix="policy/")
        for rel in (".local/libexec/ade", ".claude/skills", ".claude/hooks"):
            (self.home / rel).mkdir(parents=True)
        _DV.init_device_state(
            self.state,
            bootstrap_root_bytes=self.kr["root_v1"],
            host_id=HOST_ID,
            host_key=_S4.HOST_KEY,
            max_schema_version=11,
            expected_supervisor="launchd",
            bootstrap_owner_keys=(_S4.OWNER_KEY,),
            rollback_anchor_path=self.anchor,
            now=NOW,
        )
        self.file_path = self.dest(FILE_REL)
        self.extra_path = self.dest(EXTRA_REL)
        self.steps_path = self.dest(STEPS_REL)
        self.hook_path = self.dest(HOOK_REL)
        self.approval_seq = 0
        self.tree_v1 = _S4._build_tar(TREE_FILES_V1)
        self.tree_v2 = _S4._build_tar(TREE_FILES_V2)
        self.tsha1 = _sha(self.tree_v1)
        self.tsha2 = _sha(self.tree_v2)
        self.rel1 = self.release(1, file_bytes=FILE_V1, tree_bytes=self.tree_v1, tree_n=2, policy="refuse")
        self.accept(self.rel1)
        self.apply()

    # -- paths ---------------------------------------------------------------------------------------------
    def dest(self, rel: str) -> str:
        return os.fspath(self.home / rel)

    def gen_link_target(self, tsha: str, relpath: str) -> str:
        return f"{self.state}/generations/sha256-{_hex(tsha)}/{relpath}"

    # -- release builders ------------------------------------------------------------------------------------
    def goal(
        self,
        *,
        file_bytes: bytes,
        tree_bytes: bytes,
        tree_n: int,
        policy: str,
        extra_bytes: bytes | None = None,
        extra_policy: str = "refuse",
    ) -> dict[str, Any]:
        ent = {"owner": _S4.CUR_USER, "group": _S4.CUR_GROUP}
        files = {
            self.file_path: {
                "state": "present",
                "bundle": BUNDLE,
                "mode": FILE_MODE,
                "conflict_policy": policy,
                "content": {"blob": {"sha256": _sha(file_bytes), "size_bytes": len(file_bytes)}},
                **ent,
            }
        }
        if extra_bytes is not None:
            files[self.extra_path] = {
                "state": "present",
                "bundle": BUNDLE,
                "mode": "0644",
                "conflict_policy": extra_policy,
                "content": {"blob": {"sha256": _sha(extra_bytes), "size_bytes": len(extra_bytes)}},
                **ent,
            }
        symlinks = {
            self.steps_path: {
                "state": "present",
                "bundle": BUNDLE,
                "conflict_policy": "refuse",
                "target": {"tree": TREE, "relpath": STEPS_RELPATH},
                **ent,
            },
            self.hook_path: {
                "state": "present",
                "bundle": BUNDLE,
                "conflict_policy": "refuse",
                "target": {"tree": TREE, "relpath": HOOK_RELPATH},
                **ent,
            },
        }
        return _S4._build_v11_goal(
            policy_tar_bytes=self.pol,
            trees={TREE: {"state": "present", "sha256": _sha(tree_bytes), "file_count": tree_n, "total_bytes": len(tree_bytes)}},
            files=files,
            symlinks=symlinks,
        )

    def release(
        self,
        version: int,
        *,
        file_bytes: bytes,
        tree_bytes: bytes,
        tree_n: int = 2,
        policy: str = "refuse",
        extra_bytes: bytes | None = None,
        extra_policy: str = "refuse",
        name: str | None = None,
        mutate_goal: Any = None,
    ) -> Path:
        goal = self.goal(
            file_bytes=file_bytes,
            tree_bytes=tree_bytes,
            tree_n=tree_n,
            policy=policy,
            extra_bytes=extra_bytes,
            extra_policy=extra_policy,
        )
        if mutate_goal is not None:
            mutate_goal(goal)
        blobs = {_sha(file_bytes): file_bytes}
        if extra_bytes is not None:
            blobs[_sha(extra_bytes)] = extra_bytes
        rdir = self.root / (name or f"rel{version}")
        _S4._write_v11_release_dir(
            rdir,
            kr=self.kr,
            version=version,
            host_id=HOST_ID,
            policy_tar_bytes=self.pol,
            goal_doc=goal,
            blobs=blobs,
            trees={_sha(tree_bytes): tree_bytes},
        )
        return rdir

    # -- consent -----------------------------------------------------------------------------------------------
    def propose(self, rel: Path) -> dict[str, Any]:
        return _DV.propose_release(
            self.state, release_source=rel, confirmed_domains=CONFIRMED, allow_same_fs_anchor=True, now=NOW
        )

    def record(self, prop: dict[str, Any], *, seq: int | None = None) -> bytes:
        seq = self.approval_seq + 1 if seq is None else seq
        fields: dict[str, Any] = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": _S4.HOST_KEY,
            "signer": _S4.OWNER_KEY,
            "sig_alg": "ed25519",
            "nonce": prop["nonce"],
            "approval_seq": seq,
            "proposed_sha256": prop["proposed_sha256"],
            "briefing_sha256": prop["briefing_sha256"],
            "verdict": "accept",
            "ceremony_class": prop["ceremony_class"],
        }
        if seq > 1:
            fields["baseline_sha256"] = prop["baseline_sha256"]
        return _S4._sign_approval_record(fields, OWNER_SEED)

    def accept(self, rel: Path, **hooks: Any) -> dict[str, Any]:
        prop = self.propose(rel)
        rec = self.record(prop)
        res = _DV.accept_release(
            self.state,
            release_source=rel,
            record_bytes=rec,
            confirmed_domains=CONFIRMED,
            allow_same_fs_anchor=True,
            now=NOW,
            **hooks,
        )
        self.approval_seq += 1
        return res

    def accept_prepared(self, rel: Path, prop: dict[str, Any], rec: bytes, **hooks: Any) -> dict[str, Any]:
        return _DV.accept_release(
            self.state,
            release_source=rel,
            record_bytes=rec,
            confirmed_domains=CONFIRMED,
            allow_same_fs_anchor=True,
            now=NOW,
            **hooks,
        )

    # -- actuation / audit -------------------------------------------------------------------------------------
    def apply(self) -> dict[str, Any]:
        return _DV.apply_v11_user_state(self.state, allow_same_fs_anchor=True, now=NOW)

    def doctor(self) -> dict[str, Any]:
        return _DV.doctor_device_state(self.state, allow_same_fs_anchor=True)

    def hwm(self) -> Any:
        return _TUF.HighWaterMarkState.from_bytes((self.state / "hwm.json").read_bytes())

    def current(self) -> str:
        return os.readlink(self.state / "current")

    def ledger(self) -> bytes:
        return (self.state / "managed-links.tsv").read_bytes()

    def snap(self) -> dict[str, tuple[Any, ...]]:
        return _snapshot(self.state, self.home)


def content_view(snap: dict[str, tuple[Any, ...]], under: Path) -> dict[str, tuple[Any, ...]]:
    """The part of a snapshot below `under`, with inode numbers dropped (a repair may legitimately re-create a file)."""
    prefix = os.fspath(under)
    out: dict[str, tuple[Any, ...]] = {}
    for path, meta in snap.items():
        if path == prefix or path.startswith(prefix + "/"):
            out[path] = meta[:2] + meta[3:] if meta[0] == "file" else (meta[:2] if meta[0] == "dir" else meta)
    return out


def codes(doc: dict[str, Any]) -> set[str]:
    return {str(f.get("code") or f.get("kind")) for f in doc["findings"]}


class _Base(unittest.TestCase):
    """Builds the converged baseline once per test and offers exact-refusal / zero-mutation helpers."""

    env: CapsuleEnv

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.reset_env("env0")

    def reset_env(self, name: str) -> None:
        """(Re)build a fresh converged Release-1 baseline in its own subdirectory and record its pristine state."""
        root = Path(self._td.name) / name
        root.mkdir(mode=0o700)
        os.chmod(root, 0o700)  # the rollback anchor's parent must be an owned private directory
        self.env = CapsuleEnv(os.fspath(root))
        self.pristine = self.env.snap()
        self.pristine_ledger = self.env.ledger()
        self.pristine_hwm = self.hwm_bytes()
        self.pristine_current = self.env.current()
        self.pristine_store = self.store_listing()
        self.assert_clean()

    def store_listing(self) -> dict[str, list[str]]:
        """Directory listings of the generation stores (a leaked prepared generation shows up here)."""
        state = self.env.state
        return {name: sorted(os.listdir(state / name)) for name in ("gen", "generations", "blobs", "trees")}

    # -- assertions ----------------------------------------------------------------------------------------
    def assert_clean(self) -> None:
        doc = self.env.doctor()
        self.assertEqual((doc["status"], doc["finding_count"]), ("ok", 0), doc)

    def assert_unchanged(
        self, before: dict[str, tuple[Any, ...]], msg: str = "", *, allow_under: tuple[Path, ...] = ()
    ) -> None:
        after = self.env.snap()
        if allow_under:
            prefixes = tuple(os.fspath(p) + "/" for p in allow_under)
            before = {k: v for k, v in before.items() if not k.startswith(prefixes)}
            after = {k: v for k, v in after.items() if not k.startswith(prefixes)}
        if after != before:
            added = sorted(set(after) - set(before))
            removed = sorted(set(before) - set(after))
            changed = sorted(k for k in set(before) & set(after) if before[k] != after[k])
            self.fail(f"disk mutated {msg}: added={added} removed={removed} changed={changed}")

    def refused(
        self,
        fn: Any,
        code: str,
        *,
        snap: dict[str, tuple[Any, ...]] | None = None,
        allow_under: tuple[Path, ...] = (),
    ) -> Any:
        before = self.env.snap() if snap is None else snap
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            fn()
        self.assertEqual(cm.exception.code, code, str(cm.exception))
        self.assert_unchanged(before, f"after refused {code}", allow_under=allow_under)
        return cm.exception

    def doctor_codes(self, *, expect_codes: set[str]) -> dict[str, Any]:
        """Run read-only `doctor`, assert exact finding codes, and assert it mutated nothing."""
        before = self.env.snap()
        doc = self.env.doctor()
        self.assertEqual(doc["status"], "findings", doc)
        self.assertEqual(codes(doc), expect_codes, doc)
        self.assertEqual(doc["finding_count"], len(doc["findings"]))
        self.assert_unchanged(before, "by read-only doctor")
        return doc

    def cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-S", os.fspath(VALIDATE), *args],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "TENDCF_ALLOW_SIMULATED_ANCHOR": "1"},
        )

    @staticmethod
    def flip_bit(path: Path | str) -> None:
        """Flip one bit in place, preserving size and mode (an involution: flip twice to restore)."""
        mode = stat.S_IMODE(os.stat(path).st_mode)
        raw = bytearray(Path(path).read_bytes())
        raw[len(raw) // 2] ^= 0x01
        os.chmod(path, 0o600)
        Path(path).write_bytes(bytes(raw))
        os.chmod(path, mode)

    def hwm_bytes(self) -> bytes:
        return (self.env.state / "hwm.json").read_bytes()


class TestFixture1ManagedLinksLedgerCorruption(_Base):
    """Fixture 1: `managed-links.tsv` corruption must fail closed and never be silently wiped or rewritten."""

    def _corruptions(self) -> dict[str, bytes]:
        good = self.pristine_ledger
        rows = good.decode("utf-8").splitlines()
        first = rows[1].split("\t")
        def with_cols(cols: list[str]) -> bytes:
            return ("\n".join([rows[0], "\t".join(cols), *rows[2:]]) + "\n").encode("utf-8")

        return {
            "five_columns": with_cols(first[:5]),
            "eight_columns": with_cols(first + ["extra"]),
            "relative_dest_path": with_cols(["relative/dest", *first[1:]]),
            "nul_in_dest_path": with_cols([first[0] + "\x00x", *first[1:]]),
            "malformed_tree_sha256": with_cols([*first[:3], "sha256:zz", *first[4:]]),
            "non_utf8_bytes": good + b"\xff\xfe\tbroken\n",
        }

    def test_malformed_rows_fail_closed_in_doctor_and_apply_user_and_are_never_rewritten(self) -> None:
        env = self.env
        for name, bad in self._corruptions().items():
            with self.subTest(corruption=name):
                (env.state / "managed-links.tsv").write_bytes(bad)
                before = env.snap()
                hwm0 = self.hwm_bytes()
                self.refused(env.doctor, "ledger_corrupt", snap=before)
                self.refused(env.apply, "ledger_corrupt", snap=before)
                # The corrupt ledger is neither wiped nor "repaired" behind the owner's back; HWM never moves.
                self.assertEqual(env.ledger(), bad)
                self.assertEqual(self.hwm_bytes(), hwm0)
                cli = self.cli("doctor", "--state-dir", os.fspath(env.state))
                self.assertNotEqual(cli.returncode, 0, cli.stdout + cli.stderr)
                self.assertIn("ledger_corrupt", cli.stdout + cli.stderr)
                self.assert_unchanged(before, "after CLI doctor")
                # Owner restores the pristine ledger: everything is clean again, byte-for-byte.
                (env.state / "managed-links.tsv").write_bytes(self.pristine_ledger)
                self.assert_clean()
                self.assertEqual(env.snap(), self.pristine)

    def test_symlink_planted_in_place_of_ledger_is_refused_and_never_followed_or_replaced(self) -> None:
        env = self.env
        decoy = env.root / "decoy-ledger.tsv"
        decoy.write_bytes(self.pristine_ledger)  # a perfectly valid-looking ledger elsewhere
        os.chmod(decoy, 0o600)
        ledger = env.state / "managed-links.tsv"
        os.unlink(ledger)
        os.symlink(decoy, ledger)
        before = env.snap()
        for fn in (env.doctor, env.apply):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                fn()
            self.assertIn("symbolic links", str(cm.exception))
            self.assert_unchanged(before, "after refused symlink ledger")
        self.assertTrue(os.path.islink(ledger))
        self.assertEqual(decoy.read_bytes(), self.pristine_ledger)
        os.unlink(ledger)
        ledger.write_bytes(self.pristine_ledger)
        os.chmod(ledger, 0o600)
        self.assert_clean()

    def test_absent_empty_or_comment_mangled_ledger_is_tolerated_but_apply_user_rebuilds_it_exactly(self) -> None:
        # By design an absent/empty ledger reads as "no rows" and `#` lines are comments; the ledger is derived
        # state that the next `apply-user` rewrites canonically from the signed generation. Assert that exact
        # self-heal (and that `doctor` stays read-only) instead of leaving it unspecified.
        env = self.env
        ledger = env.state / "managed-links.tsv"
        variants = {
            "absent": None,
            "empty": b"",
            "header_replaced": self.pristine_ledger.replace(b"# tendcf-managed-links-v1", b"# tampered header", 1),
        }
        for name, content in variants.items():
            with self.subTest(variant=name):
                if content is None:
                    os.unlink(ledger)
                else:
                    ledger.write_bytes(content)
                before = env.snap()
                doc = env.doctor()
                self.assertEqual(doc["status"], "ok", doc)
                self.assert_unchanged(before, "by read-only doctor")
                self.assertEqual(env.apply()["status"], "applied")
                self.assertEqual(env.ledger(), self.pristine_ledger)
                self.assert_clean()

    @unittest.expectedFailure
    def test_gap_doctor_should_flag_truncated_final_ledger_row(self) -> None:
        # KNOWN GAP (reported in u1-3-fault-fixtures-report.md): `read_managed_links_ledger` accepts 6 or 7 columns
        # (tools/v11_device_stage4.py:2612) so a final row torn mid-`expected_target` (owner column and newline
        # lost) parses as a valid legacy 6-column row; `doctor` neither compares ledger rows with the generation's
        # declared links nor flags the truncation. Remove `expectedFailure` when doctor cross-checks the ledger.
        env = self.env
        (env.state / "managed-links.tsv").write_bytes(self.pristine_ledger[:-60])
        self.assertEqual(env.doctor()["status"], "findings")


class TestFixture2BrokenOrRedirectedManagedSymlink(_Base):
    """Fixture 2: a managed symlink that is redirected, dangling, or replaced is detected read-only; repair is exact."""

    def _declared_target(self) -> str:
        return self.env.gen_link_target(self.env.tsha1, STEPS_RELPATH)

    def _plant(self, kind: str) -> None:
        env = self.env
        dest = env.steps_path
        if os.path.islink(dest) or os.path.isfile(dest):
            os.unlink(dest)
        elif os.path.isdir(dest):
            os.rmdir(dest)
        if kind == "outside_tree":
            outside = env.root / "evil"
            outside.mkdir(exist_ok=True)
            os.symlink(outside, dest)
        elif kind == "sibling_live_checkout":
            checkout = env.root / "checkout" / "skills" / "steps"
            checkout.mkdir(parents=True, exist_ok=True)
            os.symlink(checkout, dest)
        elif kind == "dangling_inside_generations":
            os.symlink(env.gen_link_target("sha256:" + "0" * 64, STEPS_RELPATH), dest)
        elif kind == "other_generation_member":
            os.symlink(env.gen_link_target(env.tsha1, HOOK_RELPATH), dest)
        elif kind == "regular_file":
            Path(dest).write_bytes(b"not a symlink\n")
        elif kind == "directory":
            os.mkdir(dest)
            Path(dest, "keep.txt").write_bytes(b"operator data\n")
        else:  # pragma: no cover
            raise AssertionError(kind)

    def _restore(self) -> None:
        dest = self.env.steps_path
        if os.path.islink(dest) or os.path.isfile(dest):
            os.unlink(dest)
        elif os.path.isdir(dest):
            for child in os.listdir(dest):
                os.unlink(os.path.join(dest, child))
            os.rmdir(dest)
        os.symlink(self._declared_target(), dest)

    def test_redirected_dangling_and_replaced_links_are_detected_read_only_and_repair_is_exact_or_refused(self) -> None:
        env = self.env
        # (kind, doctor code, apply-user outcome). `apply-user` repairs only a link the validator itself could own
        # (a target inside `<state>/generations/`); a link the operator pointed elsewhere, or a real file/dir, is
        # refused (`unmanaged_target_conflict`) and left byte-for-byte untouched, never clobbered.
        cases = [
            ("outside_tree", "target_mismatch", "refused"),
            ("sibling_live_checkout", "target_mismatch", "refused"),
            ("dangling_inside_generations", "target_mismatch", "repaired"),
            ("other_generation_member", "target_mismatch", "repaired"),
            ("regular_file", "type_mismatch", "refused"),
            ("directory", "type_mismatch", "refused"),
        ]
        for kind, doctor_code, outcome in cases:
            with self.subTest(kind=kind):
                self._plant(kind)
                planted = env.snap()
                doc = self.doctor_codes(expect_codes={doctor_code})
                self.assertEqual([f["path"] for f in doc["findings"]], [env.steps_path])
                self.assertEqual(env.ledger(), self.pristine_ledger)
                if outcome == "refused":
                    self.refused(env.apply, "unmanaged_target_conflict", snap=planted)
                    self.assertEqual(env.ledger(), self.pristine_ledger)
                    self.assertEqual(self.hwm_bytes(), self.pristine_hwm)
                    self._restore()
                else:
                    res = env.apply()
                    self.assertEqual(res["status"], "applied")
                    self.assertEqual(os.readlink(env.steps_path), self._declared_target())
                self.assert_clean()
                self.assertEqual(os.readlink(env.steps_path), self._declared_target())
                self.assertEqual(content_view(env.snap(), env.home), content_view(self.pristine, env.home))

    def test_cli_doctor_exits_nonzero_on_redirected_link_without_touching_it(self) -> None:
        self._plant("outside_tree")
        before = self.env.snap()
        res = self.cli("doctor", "--state-dir", os.fspath(self.env.state))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertEqual(json.loads(res.stdout)["status"], "findings")
        self.assertEqual({f["code"] for f in json.loads(res.stdout)["findings"]}, {"target_mismatch"})
        self.assert_unchanged(before, "by CLI doctor")


class TestFixture3OccupiedDestinationCollision(_Base):
    """Fixture 3: an occupied, newly declared destination is refused (or backed up) without losing the occupant."""

    def _release_with_new_entries(self, *, extra_policy: str, extra_link: bool = False) -> Path:
        env = self.env
        loose = env.dest(".claude/skills/loose")

        def mutate(goal: dict[str, Any]) -> None:
            if extra_link:
                goal["domains"]["dotfiles"]["entries"]["symlink"][loose] = {
                    "state": "present",
                    "bundle": BUNDLE,
                    "owner": _S4.CUR_USER,
                    "group": _S4.CUR_GROUP,
                    "conflict_policy": extra_policy,
                    "target": {"tree": TREE, "relpath": STEPS_RELPATH},
                }

        return env.release(
            2,
            file_bytes=FILE_V1,
            tree_bytes=env.tree_v1,
            extra_bytes=None if extra_link else EXTRA_V2,
            extra_policy=extra_policy,
            mutate_goal=mutate,
        )

    def _occupy(self, dest: str, kind: str) -> None:
        if kind == "regular_file":
            Path(dest).write_bytes(b"UNMANAGED OPERATOR DATA\n")
            os.chmod(dest, 0o600)
        elif kind == "directory":
            os.mkdir(dest)
            Path(dest, "keep.txt").write_bytes(b"keep\n")
        elif kind == "foreign_symlink":
            os.symlink("/usr/bin/true", dest)
        elif kind == "dangling_symlink":
            os.symlink(self.env.root / "no-such-target", dest)
        else:  # pragma: no cover
            raise AssertionError(kind)

    def test_refuse_policy_never_touches_the_occupant_or_advances_the_ledger(self) -> None:
        for n, kind in enumerate(("regular_file", "directory", "foreign_symlink", "dangling_symlink")):
            with self.subTest(occupant=kind):
                if n:
                    self.reset_env(f"env-{kind}")
                env = self.env
                self._occupy(env.extra_path, kind)
                env.accept(self._release_with_new_entries(extra_policy="refuse"))
                self.assertEqual(env.hwm().targets_version, 2)
                occupied = env.snap()
                err = self.refused(env.apply, "unmanaged_target_conflict", snap=occupied)
                self.assertIn(env.extra_path, str(err))
                self.assertEqual(env.ledger(), self.pristine_ledger)
                self.assertEqual(env.hwm().targets_version, 2, "committed HWM must not rewind on an apply-user refusal")
                self.doctor_codes(
                    expect_codes={"content_mismatch", "mode_mismatch"} if kind == "regular_file" else {"type_mismatch"}
                )
                # Owner clears the blocker; the retry converges with no new consent.
                self._clear(env.extra_path)
                self.assertEqual(env.apply()["status"], "applied")
                self.assert_clean()

    def test_refuse_policy_on_new_symlink_destination_leaves_ledger_and_occupant_untouched(self) -> None:
        env = self.env
        loose = env.dest(".claude/skills/loose")
        self._occupy(loose, "regular_file")
        env.accept(self._release_with_new_entries(extra_policy="refuse", extra_link=True))
        occupied = env.snap()
        self.refused(env.apply, "unmanaged_target_conflict", snap=occupied)
        self.assertEqual(Path(loose).read_bytes(), b"UNMANAGED OPERATOR DATA\n")
        self.assertEqual(env.ledger(), self.pristine_ledger)
        os.unlink(loose)
        self.assertEqual(env.apply()["status"], "applied")
        self.assert_clean()
        self.assertEqual(os.readlink(loose), env.gen_link_target(env.tsha1, STEPS_RELPATH))

    def test_backup_policy_preserves_occupant_bytes_in_state_backups_and_overwrite_refuses_directories(self) -> None:
        env = self.env
        occupant = b"UNMANAGED OPERATOR DATA\n"
        Path(env.extra_path).write_bytes(occupant)
        env.accept(self._release_with_new_entries(extra_policy="backup"))
        res = env.apply()
        self.assertEqual(res["status"], "applied")
        self.assertEqual(len(res["backups_created"]), 1)
        backup = Path(res["backups_created"][0]["backup"])
        self.assertTrue(os.fspath(backup).startswith(os.fspath(env.state / "backups") + "/"), backup)
        self.assertEqual(backup.read_bytes(), occupant, "backup must hold the exact displaced occupant bytes")
        self.assertEqual(Path(env.extra_path).read_bytes(), EXTRA_V2)
        doc = env.doctor()  # a backup alone never fails a converged device but is surfaced
        self.assertEqual((doc["status"], doc["backup_count"]), ("ok", 1), doc)

    def test_overwrite_policy_replaces_files_by_design_without_backup_but_refuses_a_directory(self) -> None:
        env = self.env
        os.mkdir(env.extra_path)
        Path(env.extra_path, "keep.txt").write_bytes(b"keep\n")
        env.accept(self._release_with_new_entries(extra_policy="overwrite"))
        occupied = env.snap()
        self.refused(env.apply, "overwrite_refuses_directory", snap=occupied)
        self.assertEqual(Path(env.extra_path, "keep.txt").read_bytes(), b"keep\n")
        self.assertEqual(env.hwm().targets_version, 2)
        Path(env.extra_path, "keep.txt").unlink()
        os.rmdir(env.extra_path)
        Path(env.extra_path).write_bytes(b"to be replaced\n")
        res = env.apply()
        self.assertEqual((res["status"], res["backups_created"]), ("applied", []))
        self.assertEqual(Path(env.extra_path).read_bytes(), EXTRA_V2)

    # -- helpers -------------------------------------------------------------------------------------------
    @staticmethod
    def _clear(path: str) -> None:
        if os.path.isdir(path) and not os.path.islink(path):
            for child in os.listdir(path):
                os.unlink(os.path.join(path, child))
            os.rmdir(path)
        else:
            os.unlink(path)


class TestFixture4WrongFileOrDirectoryMode(_Base):
    """Fixture 4: wrong live modes are detected read-only; unsafe writable modes are refused rather than trusted."""

    def test_ordinary_mode_drift_is_reported_read_only_and_repaired_to_the_exact_declared_mode(self) -> None:
        env = self.env
        for live_mode in (0o644, 0o400, 0o700, 0o555):
            with self.subTest(live_mode=oct(live_mode)):
                os.chmod(env.file_path, live_mode)
                doc = self.doctor_codes(expect_codes={"mode_mismatch"})
                self.assertEqual([f["path"] for f in doc["findings"]], [env.file_path])
                self.assertIn(f"live mode {oct(live_mode)}", doc["findings"][0]["detail"])
                self.assertEqual(env.apply()["status"], "applied")
                self.assertEqual(stat.S_IMODE(os.stat(env.file_path).st_mode), 0o755)
                self.assert_clean()
                self.assertEqual(Path(env.file_path).read_bytes(), FILE_V1)
                self.assertEqual(content_view(env.snap(), env.home), content_view(self.pristine, env.home))

    def test_group_or_world_writable_managed_file_is_flagged_and_refused_never_silently_chmodded(self) -> None:
        env = self.env
        for live_mode in (0o777, 0o775, 0o757):
            with self.subTest(live_mode=oct(live_mode)):
                os.chmod(env.file_path, live_mode)
                self.doctor_codes(expect_codes={"mode_mismatch"})
                # Someone other than the owner could have written those bytes: refuse instead of trusting them.
                self.refused(env.apply, "unmanaged_target_conflict")
                self.assertEqual(stat.S_IMODE(os.stat(env.file_path).st_mode), live_mode)
                self.assertEqual(env.ledger(), self.pristine_ledger)
                os.chmod(env.file_path, 0o755)  # the owner reviews and restores
                self.assert_clean()

    def test_unsafe_state_dir_mode_is_refused_by_every_entry_point_before_any_mutation(self) -> None:
        env = self.env
        rel2 = env.release(2, file_bytes=FILE_V2, tree_bytes=env.tree_v2, policy="overwrite")
        for unsafe in (0o770, 0o707, 0o777):
            with self.subTest(state_mode=oct(unsafe)):
                os.chmod(env.state, unsafe)
                try:
                    before = env.snap()
                    for fn in (env.doctor, env.apply, lambda: env.propose(rel2)):
                        with self.assertRaises(_DV.DeviceValidateError) as cm:
                            fn()
                        self.assertEqual(cm.exception.code, "integrity_error")
                        self.assertIn("unsafe group/world write bits", str(cm.exception))
                        self.assert_unchanged(before, "after unsafe state_dir refusal")
                    cli = self.cli("doctor", "--state-dir", os.fspath(env.state))
                    self.assertNotEqual(cli.returncode, 0)
                    self.assertIn("unsafe group/world write bits", cli.stdout + cli.stderr)
                finally:
                    os.chmod(env.state, 0o700)
                self.assert_clean()

    @unittest.expectedFailure
    def test_gap_group_or_world_writable_destination_parent_dir_should_be_refused(self) -> None:
        # OPEN QUESTION / KNOWN GAP (reported in u1-3-fault-fixtures-report.md): only `<state_dir>` is checked for
        # group/world write bits. A 0777 destination parent (`~/.local/libexec/ade`) is accepted by `doctor` (ok)
        # and `apply-user`. The brief for this slice expected a fail-closed refusal; no normative text was found
        # that mandates it, so this is recorded as an expected failure for the lead to rule on, not as an invariant.
        env = self.env
        parent = os.path.dirname(env.file_path)
        os.chmod(parent, 0o777)
        try:
            doc = env.doctor()
            self.assertEqual(doc["status"], "findings")
        finally:
            os.chmod(parent, 0o755)


class TestFixture5StagingDigestMismatch(_Base):
    """Fixture 5: any blob/tree digest mismatch is refused before actuation; live files and links stay untouched."""

    def _rel2(self) -> Path:
        env = self.env
        return env.release(2, file_bytes=FILE_V2, tree_bytes=env.tree_v2, policy="overwrite")

    def test_tampered_release_source_blob_or_tree_is_refused_by_propose_and_accept(self) -> None:
        env = self.env
        rel = self._rel2()
        blob = rel / "targets" / "blobs" / f"sha256-{_hex(_sha(FILE_V2))}"
        tree = rel / "targets" / "trees" / f"sha256-{_hex(env.tsha2)}.tar"
        for label, victim, code in (("blob", blob, "blob_digest_mismatch"), ("tree", tree, "tree_digest_mismatch")):
            with self.subTest(tampered=label):
                self.flip_bit(victim)
                before = env.snap()
                # `propose` may park already-verified siblings in `quarantine/` (untrusted staging, never active);
                # nothing else on disk (active blobs/generations/current/HWM/ledger/live files) may move.
                quarantine = (env.state / "quarantine",)
                self.refused(lambda: env.propose(rel), code, snap=before, allow_under=quarantine)
                self.refused(lambda: env.accept(rel), code, snap=before, allow_under=quarantine)
                self.assertEqual(self.hwm_bytes(), self.pristine_hwm)
                self.assertEqual(env.ledger(), self.pristine_ledger)
                self.assertEqual(content_view(env.snap(), env.home), content_view(self.pristine, env.home))
                self.flip_bit(victim)  # restore (involution) so the other variant starts from a valid release
        # With the release restored the very same directory proposes and accepts cleanly.
        self.assertEqual(env.accept(rel)["status"], "applied")

    def test_tampered_quarantine_copy_is_never_consumed_the_active_store_is_rebuilt_from_the_verified_source(self) -> None:
        env = self.env
        rel = self._rel2()
        prop = env.propose(rel)
        rec = env.record(prop)
        q_blob = env.state / "quarantine" / "blobs" / f"sha256-{_hex(_sha(FILE_V2))}"
        q_tree = env.state / "quarantine" / "trees" / f"sha256-{_hex(env.tsha2)}.tar"
        self.assertTrue(q_blob.is_file() and q_tree.is_file())
        self.flip_bit(q_blob)
        self.flip_bit(q_tree)
        res = env.accept_prepared(rel, prop, rec)
        self.assertEqual(res["status"], "applied")
        active_blob = env.state / "blobs" / f"sha256-{_hex(_sha(FILE_V2))}"
        self.assertEqual(active_blob.read_bytes(), FILE_V2)
        self.assertEqual(env.apply()["status"], "applied")
        self.assertEqual(Path(env.file_path).read_bytes(), FILE_V2)
        self.assertEqual(Path(env.steps_path, "SKILL.md").read_bytes(), TREE_FILES_V2[f"{STEPS_RELPATH}/SKILL.md"][1])
        self.assert_clean()

    def test_tampered_active_blob_or_generation_member_after_consent_is_refused_before_any_actuation(self) -> None:
        env = self.env
        env.accept(self._rel2())
        self.assertEqual(env.hwm().targets_version, 2)
        v1_view = content_view(env.snap(), env.home)
        victims = {
            "blob": (env.state / "blobs" / f"sha256-{_hex(_sha(FILE_V2))}", "digest tampered"),
            "tree_member": (
                env.state / "generations" / f"sha256-{_hex(env.tsha2)}" / STEPS_RELPATH / "SKILL.md",
                "generation_tampered",
            ),
        }
        for label, (victim, needle) in victims.items():
            with self.subTest(tampered=label):
                self.flip_bit(victim)
                before = env.snap()
                exc = self.refused(env.apply, "integrity_error", snap=before)
                self.assertIn(needle, str(exc))
                # Release 2 is already consented (HWM 2) but nothing live moved: files/links still Release 1.
                self.assertEqual(env.hwm().targets_version, 2)
                self.assertEqual(content_view(env.snap(), env.home), v1_view)
                self.assertEqual(os.readlink(env.steps_path), env.gen_link_target(env.tsha1, STEPS_RELPATH))
                self.flip_bit(victim)
        self.assertEqual(env.apply()["status"], "applied")
        self.assertEqual(Path(env.file_path).read_bytes(), FILE_V2)
        self.assert_clean()

    def test_tampered_active_store_is_a_doctor_integrity_error_with_zero_mutation(self) -> None:
        env = self.env
        victims = (
            (env.state / "blobs" / f"sha256-{_hex(_sha(FILE_V1))}", "digest tampered"),
            (
                env.state / "generations" / f"sha256-{_hex(env.tsha1)}" / HOOK_RELPATH,
                "generation_tampered",
            ),
        )
        for victim, needle in victims:
            with self.subTest(victim=victim.name):
                self.flip_bit(victim)
                before = env.snap()
                for fn in (env.doctor, env.apply):
                    exc = self.refused(fn, "integrity_error", snap=before)
                    self.assertIn(needle, str(exc))
                cli = self.cli("doctor", "--state-dir", os.fspath(env.state))
                self.assertNotEqual(cli.returncode, 0)
                self.assert_unchanged(before, "after CLI doctor")
                self.flip_bit(victim)
                self.assert_clean()


class Injected(RuntimeError):
    """Simulated crash / power loss raised from inside a validator hook."""


def _inject() -> None:
    raise Injected("simulated interruption")


class TestN5UncommittedPreActivationVersusCommittedApplyUser(_Base):
    """`N5`: an uncommitted pre-activation transaction auto-reverts; a committed one rolls forward and never rewinds.

    The validator's boundary, as exercised through its real hooks (`accept_release(..., <hook>=raise)` then a fresh
    call into the real entry points, which models a restart because every entry point re-reads durable state):

    * `before_replace_hook`, `before_anchor_hook`: nothing durable exists yet (no HWM move, no `device_tx`, no
      prepared generation): the failure is a pure no-op and the *same* signed record can be retried.
    * `before_apply_hook`: the `device_tx` intent is durable but the commit has not started: staging is cleared
      at once, HWM/`current`/live files stay on the previous release, `doctor`/`apply-user`/`propose` refuse until
      `reconcile` ABORTS the intent, and the consumed nonce needs a fresh proposal.
    * `after_hwm_hook`, `after_gen_rename_hook`: the HWM already advanced (the commit point): recovery only
      rolls FORWARD (`reconcile` promotes the verified prepared generation); the HWM can never be rewound.
    * `after_current_swap_hook`, `before_publish_hook`: `current` already points at the new generation; `reconcile`
      promotes, then `apply-user` actuates the live files/links.
    """

    def _rel2(self) -> tuple[Path, dict[str, Any], bytes]:
        env = self.env
        rel = env.release(2, file_bytes=FILE_V2, tree_bytes=env.tree_v2, policy="overwrite")
        prop = env.propose(rel)
        return rel, prop, env.record(prop)

    def assert_still_release1(self) -> None:
        env = self.env
        self.assertEqual(self.hwm_bytes(), self.pristine_hwm, "HWM must not have advanced")
        self.assertEqual(env.hwm().targets_version, 1)
        self.assertEqual(env.current(), self.pristine_current)
        self.assertEqual(self.store_listing(), self.pristine_store, "no prepared/next generation may survive")
        self.assertEqual(content_view(env.snap(), env.home), content_view(self.pristine, env.home))
        self.assertEqual(Path(env.file_path).read_bytes(), FILE_V1)
        self.assertEqual(os.readlink(env.steps_path), env.gen_link_target(env.tsha1, STEPS_RELPATH))
        self.assertEqual(env.ledger(), self.pristine_ledger)

    def reconcile(self) -> dict[str, Any]:
        return _DV.reconcile_device_actuation(self.env.state, applied="auto", allow_same_fs_anchor=True)

    def test_hooks_before_any_durable_state_are_pure_noops_and_the_same_record_is_retryable(self) -> None:
        env = self.env
        rel, prop, rec = self._rel2()
        for hook in ("before_replace_hook", "before_anchor_hook"):
            with self.subTest(hook=hook):
                with self.assertRaises(Injected):
                    env.accept_prepared(rel, prop, rec, **{hook: _inject})
                self.assert_still_release1()
                self.assert_clean()
                self.assertEqual(self.reconcile()["status"], "none")
        # The nonce/record were never consumed: the very same signed record now commits Release 2.
        self.assertEqual(env.accept_prepared(rel, prop, rec)["status"], "applied")
        env.approval_seq += 1
        self.assertEqual(env.hwm().targets_version, 2)
        self.assertEqual(env.apply()["status"], "applied")
        self.assertEqual(Path(env.file_path).read_bytes(), FILE_V2)
        self.assert_clean()

    def test_before_apply_hook_intent_is_aborted_by_reconcile_staging_is_cleared_and_hwm_never_moves(self) -> None:
        env = self.env
        rel, prop, rec = self._rel2()
        with self.assertRaises(Injected):
            env.accept_prepared(rel, prop, rec, before_apply_hook=_inject)
        # Uncommitted: the prepared generation was cleared at once; Release 1 is untouched.
        self.assert_still_release1()
        # ...but the durable intent makes every read-only/mutating entry point refuse until it is reconciled.
        doc = env.doctor()
        self.assertEqual((doc["status"], codes(doc)), ("findings", {"pending_actuation_unreconciled"}), doc)
        for fn in (env.apply, lambda: env.propose(rel)):
            with self.assertRaises(_DV.DeviceValidateError) as cm:
                fn()
            self.assertEqual(cm.exception.code, "pending_actuation_unreconciled")
        # Restart: a fresh process reconciles through the real CLI (auto = inspect device vs anchored intent).
        cli = self.cli("reconcile", "--state-dir", os.fspath(env.state), "--applied", "auto")
        self.assertEqual(cli.returncode, 0, cli.stdout + cli.stderr)
        out = json.loads(cli.stdout)
        self.assertEqual((out["status"], out["applied_on_device"]), ("aborted", False), out)
        self.assert_still_release1()
        self.assert_clean()
        # The aborted attempt consumed its single-use nonce: the old record can never be replayed...
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            env.accept_prepared(rel, prop, rec)
        self.assertEqual(cm.exception.code, "unknown_or_consumed_nonce")
        # ...and so did the aborted attempt's approval sequence number (2): a fresh proposal signed with the same
        # sequence is stale, while the next sequence (3) commits the same release without rewinding anything.
        fresh = env.propose(rel)
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            env.accept_prepared(rel, fresh, env.record(fresh, seq=2))
        self.assertEqual(cm.exception.code, "stale_approval_seq")
        self.assert_still_release1()
        self.assertEqual(env.accept_prepared(rel, fresh, env.record(fresh, seq=3))["status"], "applied")
        self.assertEqual(env.hwm().targets_version, 2)
        self.assertEqual(env.apply()["status"], "applied")
        self.assert_clean()

    def test_hooks_after_the_hwm_advance_only_roll_forward_and_the_hwm_never_rewinds(self) -> None:
        for n, hook in enumerate(("after_hwm_hook", "after_gen_rename_hook")):
            with self.subTest(hook=hook):
                if n:
                    self.reset_env(f"env-{hook}")
                env = self.env
                rel, prop, rec = self._rel2()
                with self.assertRaises(Injected):
                    env.accept_prepared(rel, prop, rec, **{hook: _inject})
                # Committed: the durable HWM is already v2, while `current` and the live files still say v1.
                self.assertEqual(env.hwm().targets_version, 2)
                self.assertEqual(env.current(), self.pristine_current)
                self.assertEqual(Path(env.file_path).read_bytes(), FILE_V1)
                # Every entry point fails closed on the HWM/current split; none can rewind or paper over it.
                for fn in (env.doctor, env.apply):
                    with self.assertRaises(_DV.DeviceValidateError) as cm:
                        fn()
                    self.assertEqual(cm.exception.code, "integrity_error")
                    self.assertIn("mismatches durable HWM v2", str(cm.exception))
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    env.propose(rel)
                self.assertEqual(cm.exception.code, "pending_actuation_unreconciled")
                cli = self.cli("doctor", "--state-dir", os.fspath(env.state))
                self.assertEqual(cli.returncode, 1, cli.stdout + cli.stderr)
                self.assertEqual(env.hwm().targets_version, 2)
                # Recovery rolls FORWARD to the verified prepared generation (never back to Release 1).
                rec_out = self.reconcile()
                self.assertEqual(rec_out["status"], "promoted", rec_out)
                self.assertTrue(rec_out["applied_on_device"])
                self.assertEqual(env.hwm().targets_version, 2)
                self.assertTrue(env.current().startswith("gen/2-"), env.current())
                # The same release can never be re-consented; apply-user then converges with no key or consent.
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    env.accept_prepared(rel, prop, rec)
                self.assertEqual(cm.exception.code, "empty_diff")
                self.assertEqual(env.apply()["status"], "applied")
                self.assertEqual(Path(env.file_path).read_bytes(), FILE_V2)
                self.assert_clean()
                self.assertEqual(env.hwm().targets_version, 2)

    def test_hooks_after_the_current_swap_reconcile_promotes_then_apply_user_converges(self) -> None:
        for n, hook in enumerate(("after_current_swap_hook", "before_publish_hook")):
            with self.subTest(hook=hook):
                if n:
                    self.reset_env(f"env-{hook}")
                env = self.env
                rel, prop, rec = self._rel2()
                with self.assertRaises(Injected):
                    env.accept_prepared(rel, prop, rec, **{hook: _inject})
                self.assertEqual(env.hwm().targets_version, 2)
                self.assertTrue(env.current().startswith("gen/2-"), env.current())
                self.assertEqual(Path(env.file_path).read_bytes(), FILE_V1, "live files are only actuated by apply-user")
                self.assertEqual(os.readlink(env.steps_path), env.gen_link_target(env.tsha1, STEPS_RELPATH))
                doc = env.doctor()
                self.assertEqual(
                    codes(doc),
                    {"pending_actuation_unreconciled", "content_mismatch", "target_mismatch"},
                    doc,
                )
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    env.apply()
                self.assertEqual(cm.exception.code, "pending_actuation_unreconciled")
                rec_out = self.reconcile()
                self.assertEqual((rec_out["status"], rec_out["applied_on_device"]), ("promoted", True), rec_out)
                self.assertEqual(env.hwm().targets_version, 2)
                self.assertEqual(env.apply()["status"], "applied")
                self.assertEqual(Path(env.file_path).read_bytes(), FILE_V2)
                self.assert_clean()

    def test_committed_apply_user_fault_never_rewinds_hwm_and_converges_without_new_consent(self) -> None:
        env = self.env
        # Release 2 (committed) updates mcp-lazy and adds a second file whose destination is occupied.
        rel = env.release(
            2, file_bytes=FILE_V2, tree_bytes=env.tree_v2, policy="overwrite", extra_bytes=EXTRA_V2, extra_policy="refuse"
        )
        self.assertEqual(env.accept(rel)["status"], "applied")
        self.assertEqual((env.hwm().targets_version, env.current().startswith("gen/2-")), (2, True))
        occupant = b"UNMANAGED OPERATOR DATA\n"
        Path(env.extra_path).write_bytes(occupant)
        os.chmod(env.extra_path, 0o600)
        # An interrupted exclusive claim slot left behind by a crashed earlier apply-user.
        claims = env.state / "claims"
        claims.mkdir(mode=0o700)
        slot = claims / "claim-preclaim-tmp"
        slot.mkdir(mode=0o700)
        (slot / ".tmp-meta.json-999-abcdef").write_bytes(b"partial")
        consent_surface = {
            name: (env.state / name).read_bytes() for name in ("hwm.json", "consent-authority.json", "consent-enrolled.json")
        }
        anchor_bytes = env.anchor.read_bytes()

        # `doctor` is read-only and reports BOTH the incomplete convergence and the interrupted slot.
        doc = self.doctor_codes(
            expect_codes={
                "content_mismatch",
                "mode_mismatch",
                "target_mismatch",
                "interrupted_claim_slot",
            }
        )
        self.assertEqual({f["path"] for f in doc["findings"] if f["code"] == "interrupted_claim_slot"}, {os.fspath(slot)})
        self.assertTrue(slot.exists())

        # apply-user: recovers the claim slot first (D5 order), updates mcp-lazy, then refuses on the occupant.
        with self.assertRaises(_DV.DeviceValidateError) as cm:
            env.apply()
        self.assertEqual(cm.exception.code, "unmanaged_target_conflict")
        self.assertIn(env.extra_path, str(cm.exception))
        self.assertFalse(slot.exists(), "interrupted claim slot must be swept before the refused entry")
        self.assertEqual(Path(env.file_path).read_bytes(), FILE_V2)
        self.assertEqual(Path(env.extra_path).read_bytes(), occupant)
        self.assertEqual(os.readlink(env.steps_path), env.gen_link_target(env.tsha1, STEPS_RELPATH), "links not yet moved")
        self.assertEqual(env.hwm().targets_version, 2, "a committed release is never rewound to Release 1")
        self.assertTrue(env.current().startswith("gen/2-"))
        self.doctor_codes(expect_codes={"mode_mismatch", "content_mismatch", "target_mismatch"})

        # Owner removes the blocker. Re-running apply-user alone (no key, no consent, no anchor write) converges.
        os.unlink(env.extra_path)
        self.assertEqual(env.apply()["status"], "applied")
        self.assertEqual(Path(env.extra_path).read_bytes(), EXTRA_V2)
        self.assertEqual(os.readlink(env.steps_path), env.gen_link_target(env.tsha2, STEPS_RELPATH))
        self.assert_clean()
        self.assertEqual(env.hwm().targets_version, 2)
        for name, content in consent_surface.items():
            self.assertEqual((env.state / name).read_bytes(), content, f"apply-user must not touch {name}")
        self.assertEqual(env.anchor.read_bytes(), anchor_bytes)


if __name__ == "__main__":
    unittest.main()
