"""Phase 2 Stage 8: Initial B13 Public-Docs-Only Clean-Machine Rehearsal Harness (`tendcf-Eval` Seed).

Implements Operator Ruling `2026-11-14 B13 item 5` and
`docs/architecture/master-implementation-plan-2026-12-10.md` (Phase 2 Stage 8 / Paper 5).

Runs cleanly under BOTH (after one-time `(cd compiler && uv sync --locked)`):
  - Pure-stdlib isolated unittest: `python3 -I -S -B -W error -m unittest discover -s tests/rehearsal -v`
  - Locked compiler pytest: `(cd compiler && PYTHONDONTWRITEBYTECODE=1 uv run --locked --offline --no-sync pytest -p no:cacheprovider -c pyproject.toml ../tests/rehearsal -v)`

Every rehearsal test runs inside a fresh scrubbed `TemporaryDirectory` with allowlisted `HOME`,
`XDG_*`, `TMPDIR`, `GNUPGHOME`, and `PYTHONDONTWRITEBYTECODE=1`, zero `TENDCF_*` or ambient
credential leakage, ephemeral throwaway Ed25519 keys, and zero writes outside the temp workspace.
"""

from __future__ import annotations

import contextlib
import datetime
import grp
import hashlib
import importlib.util
import io
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO / "schema"
DOCTOR_SCHEMA_PATH = SCHEMA_DIR / "doctor-report.schema.json"
POLICY_DIR = REPO / "policy"
EXAMPLE_SITE_DIR = REPO / "compiler" / "examples" / "site"

NOW = datetime.datetime(2026, 12, 18, 15, 0, 0, tzinfo=datetime.timezone.utc)
SITE_REPO_URL = "https://github.com/example/tendcf-rehearsal-site"
TENDCF_REPO_URL = "https://github.com/frdminc/tendcf"

CUR_UID = os.geteuid()
CUR_GID = os.getegid()
CUR_USER = pwd.getpwuid(CUR_UID).pw_name
CUR_GROUP = grp.getgrgid(CUR_GID).gr_name

KEY_PUBLIC_DOCS: tuple[str, ...] = (
    "README.md",
    "docs/paper/tendcf-architecture-guide.md",
    "docs/architecture/architecture-DEFINITIVE-v3.md",
    "docs/architecture/change-process.md",
    "docs/advisor/tendcf-change-review/SKILL.md",
)

EXPECTED_PUBLIC_IN_TREE_PATHS: tuple[str, ...] = (
    "tools/schema_lint.py",
    "tools/projector.py",
    "tools/tuf_release.py",
    "tools/release_pipeline.py",
    "tools/tendcf_validate.py",
    "tools/v11_device_stage4.py",
    "tools/approval_enforce.py",
    "tools/device_boundary_lint.py",
    "tools/xref_lint.py",
    "compiler/tendcf/release_job_a.py",
    "compiler/examples/site/services.yml",
    "compiler/examples/site/roles.yml",
    "compiler/examples/site/launchd-writers.yml",
    "compiler/examples/site/device-trust.json",
    "schema/goal-file.schema.json",
    "schema/doctor-report.schema.json",
    "schema/job-a-manifest.schema.json",
    "tests/rehearsal/README.md",
)


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_SIGNER = _load_module("_b13_ed25519_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
_PROJECTOR = _load_module("_b13_projector", REPO / "tools" / "projector.py")
_TUF = _load_module("_b13_tuf", REPO / "tools" / "tuf_release.py")
_AE = _load_module("_b13_ae", REPO / "tools" / "approval_enforce.py")
_RP = _load_module("_b13_rp", REPO / "tools" / "release_pipeline.py")
_V11S4 = _load_module("_b13_v11s4", REPO / "tools" / "v11_device_stage4.py")
_DV = _load_module("_b13_dv", REPO / "tools" / "tendcf_validate.py")


# ---------------------------------------------------------------------------
# Scrubbed clean-machine helpers & ephemeral key generation
# ---------------------------------------------------------------------------


def _ephemeral_keypair(seed: bytes | None = None) -> tuple[bytes, str]:
    raw_seed = secrets.token_bytes(32) if seed is None else seed
    pub = _SIGNER.public_key_from_seed(raw_seed)
    return raw_seed, "ed25519:" + pub.hex()


def _ephemeral_tuf_signer(seed: bytes | None = None) -> tuple[Any, str]:
    raw_seed, kid = _ephemeral_keypair(seed)
    return _TUF.CallbackSigner(kid, lambda msg, s=raw_seed: _SIGNER.sign(s, msg)), kid


def _make_tuf_keyring(*, deterministic: bool = False) -> dict[str, Any]:
    seeds = (
        (bytes([0x11]) * 32, bytes([0x12]) * 32, bytes([0x13]) * 32, bytes([0x21]) * 32, bytes([0x22]) * 32, bytes([0x23]) * 32)
        if deterministic
        else (None, None, None, None, None, None)
    )
    r1, r1k = _ephemeral_tuf_signer(seeds[0])
    r2, r2k = _ephemeral_tuf_signer(seeds[1])
    r3, r3k = _ephemeral_tuf_signer(seeds[2])
    ts, tsk = _ephemeral_tuf_signer(seeds[3])
    sn, snk = _ephemeral_tuf_signer(seeds[4])
    tg, tgk = _ephemeral_tuf_signer(seeds[5])
    roles = {
        "root": _TUF.TufRoleSpec(keyids=(r1k, r2k, r3k), threshold=2),
        "timestamp": _TUF.TufRoleSpec(keyids=(tsk,), threshold=1),
        "snapshot": _TUF.TufRoleSpec(keyids=(snk,), threshold=1),
        "targets": _TUF.TufRoleSpec(keyids=(tgk,), threshold=1),
    }
    root_v1 = _TUF.build_root_metadata(
        version=1,
        expires=NOW + datetime.timedelta(days=365),
        roles=roles,
        signers=(r1, r2),
    )
    return {
        "r1": r1,
        "r2": r2,
        "r3": r3,
        "ts": ts,
        "sn": sn,
        "tg": tg,
        "root_v1": root_v1,
    }


def _sign_jcs_attestation(doc: dict[str, Any], signer_obj: Any) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    body["signer"] = signer_obj.keyid
    body["sig_alg"] = "ed25519"
    body["signature"] = signer_obj.sign(_TUF.jcs_bytes(body))
    return _TUF.jcs_bytes(body)


def _sign_approval_record(seed: bytes, record: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    payload = _AE.jcs_dumps(unsigned)
    sig_hex = _SIGNER.sign(seed, payload).hex()
    return _AE.jcs_dumps({**unsigned, "signature": f"ed25519-sig:{sig_hex}"})


def _scrubbed_env(ws_root: Path, *, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a strictly allowlisted clean-machine env isolated inside `ws_root` (zero `TENDCF_*` leakage)."""
    iso_home = ws_root / "iso-home"
    iso_cfg = ws_root / "iso-xdg" / "config"
    iso_cache = ws_root / "iso-xdg" / "cache"
    iso_data = ws_root / "iso-xdg" / "data"
    iso_tmp = ws_root / "iso-tmp"
    iso_gnupg = ws_root / "iso-gnupg"
    for d in (iso_home, iso_cfg, iso_cache, iso_data, iso_tmp, iso_gnupg):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(iso_gnupg, 0o700)
    os.chmod(iso_tmp, 0o700)

    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.fspath(iso_home),
        "XDG_CONFIG_HOME": os.fspath(iso_cfg),
        "XDG_CACHE_HOME": os.fspath(iso_cache),
        "XDG_DATA_HOME": os.fspath(iso_data),
        "TMPDIR": os.fspath(iso_tmp),
        "GNUPGHOME": os.fspath(iso_gnupg),
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
    }
    if extra:
        env.update(extra)
    return env


@contextlib.contextmanager
def _isolated_validator_env(ws_root: Path) -> Iterator[None]:
    """Run in-process validator and Job B'/Job B helpers under a strict allowlisted env and pinned temp dir."""
    nonexistent_locator = ws_root / "nonexistent-host-locator" / "rollback-anchor.path"
    allowlisted = _scrubbed_env(ws_root)
    with (
        mock.patch.dict(os.environ, allowlisted, clear=True),
        mock.patch.object(tempfile, "tempdir", allowlisted["TMPDIR"]),
        mock.patch.object(_DV, "DEFAULT_ANCHOR_LOCATOR_FILE", nonexistent_locator),
    ):
        yield


def _same_dev_temp_parent() -> str | None:
    """Return a writable temp parent where new dirs and regular files share `st_dev` (handles overlayfs containers)."""
    candidates: list[str] = []
    default_tmp = tempfile.gettempdir()
    for cand in (default_tmp, "/dev/shm", "/var/tmp", "/tmp"):
        if cand and cand not in candidates and os.path.isdir(cand) and os.access(cand, os.W_OK | os.X_OK):
            candidates.append(cand)
    for cand in candidates:
        probe_dir = Path(tempfile.mkdtemp(prefix="tendcf-b13-probe-", dir=cand))
        try:
            probe_file = probe_dir / "probe"
            probe_file.write_bytes(b"ok")
            if os.stat(probe_dir).st_dev == os.stat(probe_file).st_dev:
                return cand
        except OSError:
            continue
        finally:
            shutil.rmtree(probe_dir, ignore_errors=True)
    return None


@contextlib.contextmanager
def _rehearsal_tempdir(prefix: str) -> Iterator[Path]:
    """Create a private `0700` temp workspace on a single-`st_dev` filesystem."""
    parent = _same_dev_temp_parent()
    with tempfile.TemporaryDirectory(prefix=prefix, dir=parent) as td:
        root = Path(td).resolve()
        os.chmod(root, 0o700)
        yield root


_VERIFIED_COMPILER_CMD: list[str] | None = None


def _is_in_tree_tendcf_path(origin: Path) -> bool:
    expected_pkg = (REPO / "compiler" / "tendcf").resolve()
    try:
        origin.resolve().relative_to(expected_pkg)
        return True
    except ValueError:
        return False


def _resolve_compiler_command(ws_root: Path) -> tuple[list[str], dict[str, str]]:
    """Resolve the pre-provisioned in-tree `tendcf` compiler CLI command (fail-closed, zero writes)."""
    global _VERIFIED_COMPILER_CMD
    if _VERIFIED_COMPILER_CMD is not None:
        return list(_VERIFIED_COMPILER_CMD), {}

    candidates: list[str] = [sys.executable]
    venv_py = REPO / "compiler" / ".venv" / "bin" / "python"
    if venv_py.is_file() and os.access(venv_py, os.X_OK):
        venv_str = os.fspath(venv_py)
        if venv_str not in candidates:
            candidates.append(venv_str)

    for py_exe in candidates:
        probe = subprocess.run(
            [
                py_exe,
                "-B",
                "-c",
                "import pathlib, tendcf; print(pathlib.Path(tendcf.__file__).resolve())",
            ],
            cwd=os.fspath(REPO),
            env=_scrubbed_env(ws_root),
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if probe.returncode == 0 and probe.stdout.strip():
            origin = Path(probe.stdout.strip().splitlines()[-1])
            if _is_in_tree_tendcf_path(origin):
                _VERIFIED_COMPILER_CMD = [py_exe, "-B", "-m", "tendcf.cli"]
                return list(_VERIFIED_COMPILER_CMD), {}

    raise AssertionError(
        "in-tree tendcf compiler environment is not provisioned "
        "(provision once with `(cd compiler && uv sync --locked)`, then run offline with "
        "`python3 -I -S -B -W error -m unittest discover -s tests/rehearsal -v` or "
        "`(cd compiler && PYTHONDONTWRITEBYTECODE=1 uv run --locked --offline --no-sync pytest "
        "-p no:cacheprovider -c pyproject.toml ../tests/rehearsal -v)`; "
        "for docs-only checks without a compiler env, select "
        "`-k test_key_public_docs_exist_and_have_no_private_leakage`)"
    )


def _run_compiler(
    ws_root: Path,
    args: list[str],
    *,
    extra_env: Mapping[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    cmd_prefix, resolver_env = _resolve_compiler_command(ws_root)
    merged_extra = dict(resolver_env)
    if extra_env:
        merged_extra.update(extra_env)
    env = _scrubbed_env(ws_root, extra=merged_extra)
    return subprocess.run(
        [*cmd_prefix, *args],
        cwd=os.fspath(REPO),
        env=env,
        capture_output=True,
        text=True,
        check=check,
        timeout=60,
    )


def _deterministic_policy_tar_sha256(policy_dir: Path) -> str:
    """Pure-stdlib deterministic USTAR digest matching `release_job_a._build_deterministic_policy_tar_bytes`."""
    entries: list[tuple[str, bool, int, bytes | None]] = []

    def _walk(cur: Path, prefix: str) -> None:
        for name in sorted(os.listdir(cur)):
            full = cur / name
            st = os.lstat(full)
            rel = f"{prefix}/{name}" if prefix else name
            if stat.S_ISDIR(st.st_mode):
                entries.append((rel, True, 0o755, None))
                _walk(full, rel)
            elif stat.S_ISREG(st.st_mode):
                mode = 0o755 if (st.st_mode & 0o111) else 0o644
                entries.append((rel, False, mode, full.read_bytes()))
            else:
                raise AssertionError(f"unexpected non-regular entry in policy/: {full}")

    _walk(policy_dir, "")
    entries.sort(key=lambda item: item[0])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for rel, is_dir, mode, data in entries:
            info = tarfile.TarInfo(name=f"policy/{rel}")
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.mode = mode
            if is_dir:
                info.type = tarfile.DIRTYPE
                info.size = 0
                tf.addfile(info)
            else:
                assert data is not None
                info.type = tarfile.REGTYPE
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return "sha256:" + hashlib.sha256(buf.getvalue()).hexdigest()


def _init_clean_git_mirror(ws_root: Path, repo_dir: Path) -> tuple[str, str]:
    """Create a minimal clean local git mirror of `tendcf` for Job B'/Job B `site.lock` pin verification."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    git_env = _scrubbed_env(
        ws_root,
        extra={
            "GIT_AUTHOR_NAME": "tendcf-rehearsal",
            "GIT_AUTHOR_EMAIL": "rehearsal@example.invalid",
            "GIT_COMMITTER_NAME": "tendcf-rehearsal",
            "GIT_COMMITTER_EMAIL": "rehearsal@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-18T12:00:00Z",
            "GIT_COMMITTER_DATE": "2026-12-18T12:00:00Z",
            "GIT_CONFIG_NOSYSTEM": "1",
        },
    )

    def _git(*gargs: str) -> str:
        res = subprocess.run(
            ["git", "-C", os.fspath(repo_dir), *gargs],
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return res.stdout.strip()

    _git("init", "-b", "master")
    (repo_dir / "README.md").write_text("tendcf clean-machine rehearsal mirror\n", encoding="utf-8")
    _git("add", "README.md")
    _git("commit", "-m", "rehearsal baseline")
    rev = _git("rev-parse", "HEAD")
    tree = _git("rev-parse", "HEAD^{tree}")
    _git("remote", "add", "origin", TENDCF_REPO_URL)
    _git("update-ref", "refs/remotes/origin/master", rev)
    return rev, tree


def _snapshot_fs(
    root: Path,
    *,
    ignore_relpaths: frozenset[str] = frozenset(),
) -> dict[str, tuple[Any, ...]]:
    """Complete filesystem snapshot (root + descendants: kind, mode, uid, gid, dev, ino, size, mtime_ns, digest/target).

    Distinguishes missing vs empty root and fails closed on walk errors.
    """
    if not os.path.lexists(root):
        return {"__root__": ("missing",)}

    st_root = os.lstat(root)
    if stat.S_ISLNK(st_root.st_mode):
        return {
            "__root__": (
                "link",
                stat.S_IMODE(st_root.st_mode),
                st_root.st_uid,
                st_root.st_gid,
                st_root.st_dev,
                st_root.st_ino,
                st_root.st_mtime_ns,
                os.readlink(root),
            )
        }
    if not stat.S_ISDIR(st_root.st_mode):
        return {
            "__root__": (
                "file",
                stat.S_IMODE(st_root.st_mode),
                st_root.st_uid,
                st_root.st_gid,
                st_root.st_dev,
                st_root.st_ino,
                st_root.st_size,
                st_root.st_mtime_ns,
                hashlib.sha256(root.read_bytes()).hexdigest(),
            )
        }

    out: dict[str, tuple[Any, ...]] = {
        "__root__": (
            "dir",
            stat.S_IMODE(st_root.st_mode),
            st_root.st_uid,
            st_root.st_gid,
            st_root.st_dev,
            st_root.st_ino,
            None if ignore_relpaths else st_root.st_mtime_ns,
        )
    }

    def _raise_walk_error(exc: OSError) -> None:
        raise exc

    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_walk_error):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            if rel in ignore_relpaths:
                continue
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = (
                    "link",
                    stat.S_IMODE(st.st_mode),
                    st.st_uid,
                    st.st_gid,
                    st.st_dev,
                    st.st_ino,
                    st.st_mtime_ns,
                    os.readlink(p),
                )
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = (
                    "dir",
                    stat.S_IMODE(st.st_mode),
                    st.st_uid,
                    st.st_gid,
                    st.st_dev,
                    st.st_ino,
                    st.st_mtime_ns,
                )
            else:
                out[rel] = (
                    "file",
                    stat.S_IMODE(st.st_mode),
                    st.st_uid,
                    st.st_gid,
                    st.st_dev,
                    st.st_ino,
                    st.st_size,
                    st.st_mtime_ns,
                    hashlib.sha256(p.read_bytes()).hexdigest(),
                )
    return out


def _assert_only_allowed_state_bookkeeping(
    test_case: unittest.TestCase,
    before: dict[str, tuple[Any, ...]],
    after: dict[str, tuple[Any, ...]],
    *,
    allowed_added_exact: Mapping[str, str] | None = None,
    allowed_added_prefixes: tuple[tuple[str, str], ...] = (),
    allowed_dir_mtime_only: frozenset[str] = frozenset(),
) -> list[str]:
    """Assert `after` has zero removals, zero unexpected additions (with exact entry kinds), and zero committed mutations.

    `allowed_added_exact` maps relative path -> expected snapshot kind (`"file"` or `"dir"`).
    `allowed_added_prefixes` is a tuple of `(prefix, expected_kind)` pairs.
    Returns the sorted list of newly added relative paths under `state_dir`.
    """
    exact_map = {} if allowed_added_exact is None else dict(allowed_added_exact)
    removed = sorted(set(before) - set(after))
    test_case.assertEqual(removed, [], f"unexpected removed state entries: {removed}")

    added = sorted(set(after) - set(before))
    for rel in added:
        actual_kind = after[rel][0]
        if rel in exact_map:
            test_case.assertEqual(
                actual_kind,
                exact_map[rel],
                f"unexpected kind for allowed entry {rel!r}: got {actual_kind!r}, want {exact_map[rel]!r}",
            )
            continue
        matched_kinds = [kind for pref, kind in allowed_added_prefixes if rel.startswith(pref)]
        if matched_kinds:
            test_case.assertIn(
                actual_kind,
                matched_kinds,
                f"unexpected kind for allowed prefix entry {rel!r}: got {actual_kind!r}, want one of {matched_kinds!r}",
            )
            continue
        test_case.fail(f"unexpected added state entry {rel!r} (kind={actual_kind!r})")

    for key in sorted(set(before) & set(after)):
        if before[key] == after[key]:
            continue
        # Only explicitly allowed parent directories may change `mtime_ns` (never kind/mode/uid/gid/dev/ino).
        if (
            key in allowed_dir_mtime_only
            and before[key][0] == "dir"
            and after[key][0] == "dir"
            and before[key][:6] == after[key][:6]
        ):
            continue
        test_case.fail(f"unexpected mutation of existing state entry {key!r}: {before[key]!r} -> {after[key]!r}")
    return added


def _scan_tree_for_sentinel(root: Path, sentinel: str) -> list[str]:
    """Return relative paths under `root` where `sentinel` appears in file contents or link targets."""
    hits: list[str] = []
    if not os.path.lexists(root):
        return hits
    sentinel_bytes = sentinel.encode("utf-8")

    def _raise_err(exc: OSError) -> None:
        raise exc

    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_err):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                if sentinel in os.readlink(p):
                    hits.append(rel)
            elif stat.S_ISREG(st.st_mode):
                if sentinel_bytes in p.read_bytes():
                    hits.append(rel)
    return hits


def _schema_errors(root: dict[str, Any], inst: Any, schema: dict[str, Any] | None = None, at: str = "$") -> list[str]:
    """Pure-stdlib JSON-Schema (draft 2020-12 subset) validator sufficient for `schema/doctor-report.schema.json`."""
    sch = root if schema is None else schema
    errs: list[str] = []
    if "$ref" in sch:
        ref = sch["$ref"]
        assert ref.startswith("#/"), ref
        node: Any = root
        for part in ref[2:].split("/"):
            node = node[part]
        errs += _schema_errors(root, inst, node, at)

    type_map = {
        "object": dict,
        "array": list,
        "string": str,
        "null": type(None),
        "integer": int,
        "boolean": bool,
    }

    def _matches_type(tname: str, val: Any) -> bool:
        if tname == "integer":
            return isinstance(val, int) and not isinstance(val, bool)
        if tname == "boolean":
            return isinstance(val, bool)
        return isinstance(val, type_map[tname]) and not (tname in ("object", "array", "string") and isinstance(val, bool))

    if "type" in sch:
        wanted = sch["type"] if isinstance(sch["type"], list) else [sch["type"]]
        if not any(_matches_type(t, inst) for t in wanted):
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
            for idx, item in enumerate(inst):
                errs += _schema_errors(root, item, sch["items"], f"{at}[{idx}]")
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
        matched = sum(1 for sub in sch["oneOf"] if not _schema_errors(root, inst, sub, at))
        if matched != 1:
            errs.append(f"{at}: matched {matched} oneOf branches (need 1)")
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


def _project_v11_goal(goal_doc: dict[str, Any], *, staged_root: str) -> bytes:
    """Project a Schema v11 goal file with canonical staged blob/tree paths under `staged_root`."""
    root = staged_root.rstrip("/")
    staged_blobs: dict[str, str] = {}
    staged_trees: dict[str, str] = {}
    for dom_name, dom_body in (goal_doc.get("domains") or {}).items():
        if dom_name == "device-trust" or not isinstance(dom_body, dict):
            continue
        entries = dom_body.get("entries") or {}
        for fbody in (entries.get("file") or {}).values():
            if isinstance(fbody, dict) and fbody.get("state") == "present":
                bsha = fbody["content"]["blob"]["sha256"]
                bhex = bsha.split(":", 1)[1]
                staged_blobs[bsha] = f"{root}/blobs/sha256-{bhex}"
        for tbody in (entries.get("artifact-tree") or {}).values():
            if isinstance(tbody, dict) and tbody.get("state") == "present":
                tsha = tbody["sha256"]
                thex = tsha.split(":", 1)[1]
                staged_trees[tsha] = f"{root}/generations/sha256-{thex}"
    return _PROJECTOR.project(
        goal_doc,
        staged_blobs=staged_blobs,
        staged_trees=staged_trees,
        staged_root=root,
    )


def _write_synthetic_site(
    site_dir: Path,
    *,
    owner_key: str,
    policy_sha: str,
    host_slug: str,
    host_key: str,
    user_owner: str,
    user_group: str,
    user_home: str,
    tendcf_rev: str,
    tendcf_tree: str,
    settings_content: bytes = b"mode = 'rehearsal-v1'\n",
    skill_content: bytes = b"# Rehearsal Skill v1\n",
    absent_entries: bool = False,
) -> dict[str, Path]:
    """Author a complete, self-contained synthetic Schema v11 Site Model inside `site_dir`."""
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "blobs").mkdir(exist_ok=True)
    (site_dir / "blobs" / "settings.toml").write_bytes(settings_content)

    tree_root = site_dir / "trees" / "rehearsal-pack"
    (tree_root / "skills" / "demo").mkdir(parents=True, exist_ok=True)
    (tree_root / "skills" / "demo" / "SKILL.md").write_bytes(skill_content)
    (tree_root / "bin").mkdir(exist_ok=True)
    helper = tree_root / "bin" / "check.sh"
    helper.write_bytes(b"#!/bin/sh\necho rehearsal-ok\n")
    helper.chmod(0o755)

    (site_dir / "services.yml").write_text(
        textwrap.dedent(
            f"""\
            contract_version: 4
            domains:
              rehearsal-launchd:
                description: Synthetic launchd services for clean-machine rehearsal
            bundles:
              demo-bundle:
                description: Rehearsal demo service bundle
                domain: rehearsal-launchd
                interlocks:
                  - id: rehearsal-ready
                    description: Synthetic pre-action interlock for rehearsal verification
                    pre_action:
                      command: ["/usr/bin/true"]
                      expect_exit: 0
                      timeout_seconds: 10
                    defines_class: rehearsal_ready
                    blocks: enclosing-bundle
                    report: true
            services:
              - name: demo-worker
                description: Synthetic rehearsal service
                domain: rehearsal-launchd
                bundle: demo-bundle
                platform: macos
                hosts: [{host_slug}]
                runs_as: {user_owner}
                command: ["/usr/bin/true", "--rehearsal"]
                managed_by: cfengine
                launchd:
                  label: com.tendcf.rehearsal.demo
                  run_at_load: false
                  keep_alive: false
            """
        ),
        encoding="utf-8",
    )
    (site_dir / "roles.yml").write_text(
        textwrap.dedent(
            f"""\
            contract_version: 1
            roles:
              workstation:
                description: Synthetic rehearsal workstation role
                main: {host_slug}
                backups: []
                peers: []
            """
        ),
        encoding="utf-8",
    )
    (site_dir / "launchd-writers.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 2
            domain:
              description: Synthetic launchd unit-writer claims
            writers:
              - prefix: com.tendcf.rehearsal.*
                writer: cfengine
            """
        ),
        encoding="utf-8",
    )

    if absent_entries:
        user_scope_yaml = textwrap.dedent(
            f"""\
            contract_version: 1
            domains:
              rehearsal-files:
                description: Synthetic user-scope dotfiles and skills
            bundles:
              rehearsal-capsule:
                description: Synthetic user-scope capsule
                domain: rehearsal-files
            artifact_trees: []
            files:
              - state: absent
                domain: rehearsal-files
                platforms: [macos]
                hosts: [{host_slug}]
                user: primary
                home_path: .config/rehearsal/settings.toml
            symlinks:
              - state: absent
                domain: rehearsal-files
                platforms: [macos]
                hosts: [{host_slug}]
                user: primary
                home_path: .config/rehearsal/skill-doc
            link_writers:
              - domain: rehearsal-files
                platforms: [macos]
                hosts: [{host_slug}]
                user: primary
                home_path: .config/rehearsal/co-*
                writer: paseo
            """
        )
    else:
        user_scope_yaml = textwrap.dedent(
            f"""\
            contract_version: 1
            domains:
              rehearsal-files:
                description: Synthetic user-scope dotfiles and skills
            bundles:
              rehearsal-capsule:
                description: Synthetic user-scope capsule
                domain: rehearsal-files
            artifact_trees:
              - name: rehearsal-pack
                domain: rehearsal-files
                platforms: [macos]
                hosts: [{host_slug}]
                source_dir: trees/rehearsal-pack
            files:
              - state: present
                domain: rehearsal-files
                bundle: rehearsal-capsule
                platforms: [macos]
                hosts: [{host_slug}]
                user: primary
                home_path: .config/rehearsal/settings.toml
                mode: "0644"
                source: blobs/settings.toml
                conflict_policy: refuse
            symlinks:
              - state: present
                domain: rehearsal-files
                bundle: rehearsal-capsule
                platforms: [macos]
                hosts: [{host_slug}]
                user: primary
                home_path: .config/rehearsal/skill-doc
                target:
                  tree: rehearsal-pack
                  relpath: skills/demo/SKILL.md
                conflict_policy: refuse
            link_writers:
              - domain: rehearsal-files
                platforms: [macos]
                hosts: [{host_slug}]
                user: primary
                home_path: .config/rehearsal/co-*
                writer: paseo
            """
        )
    (site_dir / "user-scope.yml").write_text(user_scope_yaml, encoding="utf-8")

    device_trust = {
        "coverage": "comprehensive",
        "entries": {
            "advisor-key": {
                owner_key: {"role": "owner", "state": "present"},
            },
            "agent": {
                "tendcf-agent": {
                    "sha256": "sha256:" + ("d4" * 32),
                    "state": "present",
                    "version": "ops-v1.0.0",
                }
            },
            "policy-tree": {
                "tree": {
                    "sha256": policy_sha,
                    "state": "present",
                }
            },
            "supervisor": {
                "host": {"name": "launchd", "state": "present"},
            },
            "trust-policy": {
                "consent": {
                    "local_yes_required": True,
                    "state": "present",
                    "tier": "consented",
                }
            },
        },
    }
    trust_path = site_dir / "device-trust.json"
    trust_path.write_bytes(_TUF.jcs_bytes(device_trust))

    lock_doc = {
        "schema_version": 1,
        "inputs": {
            "tendcf": {
                "type": "git",
                "url": TENDCF_REPO_URL,
                "ref": "master",
                "rev": tendcf_rev,
                "tree": tendcf_tree,
            }
        },
    }
    lock_path = site_dir / "site.lock"
    lock_path.write_bytes(_TUF.jcs_bytes(lock_doc))

    fleet_path = site_dir / "fleet.yml"
    fleet_path.write_text(
        textwrap.dedent(
            f"""\
            hosts:
              - host: {host_slug}
                platform: macos
                supervisor: launchd
                host_key: "{host_key}"
                device_trust: device-trust.json
                users:
                  primary:
                    owner: {user_owner}
                    group: {user_group}
                    home: "{user_home}"
            """
        ),
        encoding="utf-8",
    )

    plugins_path = site_dir / "plugins.toml"
    plugins_path.write_text(
        'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
        encoding="utf-8",
    )

    return {
        "trust": trust_path,
        "lock": lock_path,
        "fleet": fleet_path,
        "plugins": plugins_path,
    }


PRIVATE_LEAKAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private macOS user home path", re.compile(r"/Users/(?!Shared\b|<)[A-Za-z0-9._-]+")),
    ("private Linux user home path", re.compile(r"/home/(?!<)[A-Za-z0-9._-]+")),
    ("private Tailscale domain", re.compile(r"\b[A-Za-z0-9-]+\.ts\.net\b|tailscale\.net")),
    ("private CGNAT/Tailscale IP", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b")),
    (
        "private RFC1918 IP",
        re.compile(r"\b(?:192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b"),
    ),
    ("private key material", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "hardcoded provider bearer token",
        re.compile(
            r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,})"
        ),
    ),
    (
        "HTTP Authorization bearer header",
        re.compile(r"\bAuthorization\s*:\s*Bearer\s+(?!<)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE),
    ),
    ("concrete private operator site repo", re.compile(r"\b(?:tendcf-private-djbclark|site-djbclark)\b")),
)


def _iter_non_fenced_lines(markdown_text: str) -> Iterator[tuple[int, str]]:
    """Yield `(1-based lineno, line)` outside ``` and ~~~ fenced code blocks."""
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(markdown_text.splitlines(), start=1):
        stripped = line.lstrip()
        if fence_char is None:
            m = re.match(r"^(`{3,}|~{3,})", stripped)
            if m:
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                continue
            yield lineno, line
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char).strip() == "":
                fence_char = None
                fence_len = 0


def _strip_inline_code_spans(line: str) -> str:
    """Replace inline backtick code spans with spaces so link regexes ignore code examples."""
    return re.sub(r"(`+)([^`]*?)\1", lambda m: " " * len(m.group(0)), line)


def _github_heading_slug(raw_heading: str) -> str:
    """Compute a GitHub-Flavored Markdown heading slug for fragment verification."""
    text = raw_heading.strip()
    text = re.sub(r"\s+#+\s*$", "", text)
    # Unwrap markdown links `[label](target)` -> `label`.
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    # Strip inline code and emphasis markers.
    text = text.replace("`", "").replace("*", "").replace("_", "_")
    text = text.lower()
    # Keep unicode word characters, digits, hyphens, and spaces (matching GitHub slugger).
    cleaned_chars: list[str] = []
    for ch in text:
        if ch.isalnum() or ch in (" ", "-", "_"):
            cleaned_chars.append(ch)
    slug = "".join(cleaned_chars).strip()
    return slug.replace(" ", "-")


def _markdown_heading_slugs(markdown_text: str) -> set[str]:
    """Return all valid GitHub heading slugs and explicit HTML anchor IDs in `markdown_text`."""
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    for _, line in _iter_non_fenced_lines(markdown_text):
        m = re.match(r"^\s{0,3}#{1,6}\s+(.+?)\s*$", line)
        if m:
            base = _github_heading_slug(m.group(1))
            if base:
                idx = counts.get(base, 0)
                slug = base if idx == 0 else f"{base}-{idx}"
                counts[base] = idx + 1
                slugs.add(slug)
        for anchor_m in re.finditer(r"""<a\s+[^>]*(?:id|name)=["']([^"']+)["']""", line, re.IGNORECASE):
            slugs.add(anchor_m.group(1).strip().lower())
    return slugs


def _clean_link_target(raw_target: str) -> str:
    target = raw_target.strip()
    if target.startswith("<") and ">" in target:
        target = target[1 : target.index(">")].strip()
    else:
        target = target.split()[0] if target else ""
    return target


def _normalize_ref_label(label: str) -> str:
    return re.sub(r"\s+", " ", label.strip()).lower()


def _extract_markdown_links_and_refs(
    markdown_text: str,
) -> tuple[list[tuple[int, str]], set[str], list[tuple[int, str]]]:
    """Extract inline/reference link targets, defined reference labels, and explicit `[text][ref]` usages.

    Supports both single-line `[label]: target` and multi-line indented `[label]:\\n    target` definitions.
    """
    targets: list[tuple[int, str]] = []
    defined_labels: set[str] = set()
    ref_usages: list[tuple[int, str]] = []

    ref_def_inline_re = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s*(\S+)")
    ref_def_header_re = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s*$")
    inline_re = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
    ref_use_re = re.compile(r"(?<!!)\[([^\]]+)\]\[([^\]]*)\]")

    non_fenced = list(_iter_non_fenced_lines(markdown_text))
    i = 0
    while i < len(non_fenced):
        lineno, line = non_fenced[i]
        m_inline_def = ref_def_inline_re.match(line)
        if m_inline_def:
            defined_labels.add(_normalize_ref_label(m_inline_def.group(1)))
            cleaned = _clean_link_target(m_inline_def.group(2))
            if cleaned and not cleaned.startswith(("http://", "https://", "mailto:", "file://", "data:", "javascript:")):
                targets.append((lineno, cleaned))
            i += 1
            continue

        m_hdr_def = ref_def_header_re.match(line)
        if m_hdr_def and i + 1 < len(non_fenced):
            next_lineno, next_line = non_fenced[i + 1]
            m_dest = re.match(r"^\s+(\S+)", next_line)
            if m_dest and next_lineno == lineno + 1:
                defined_labels.add(_normalize_ref_label(m_hdr_def.group(1)))
                cleaned = _clean_link_target(m_dest.group(1))
                if cleaned and not cleaned.startswith(
                    ("http://", "https://", "mailto:", "file://", "data:", "javascript:")
                ):
                    targets.append((next_lineno, cleaned))
                i += 2
                continue

        scrubbed_line = _strip_inline_code_spans(line)
        for m in inline_re.finditer(scrubbed_line):
            cleaned = _clean_link_target(m.group(1))
            if not cleaned or cleaned.startswith(("http://", "https://", "mailto:", "file://", "data:", "javascript:")):
                continue
            targets.append((lineno, cleaned))
        for m in ref_use_re.finditer(scrubbed_line):
            raw_label = m.group(2) if m.group(2).strip() else m.group(1)
            norm = _normalize_ref_label(raw_label)
            if norm:
                ref_usages.append((lineno, norm))
        i += 1

    return targets, defined_labels, ref_usages


def _validate_markdown_links(
    doc_path: Path,
    text: str,
    *,
    repo_root: Path,
    slug_cache: dict[Path, set[str]] | None = None,
) -> list[str]:
    """Validate relative paths, repo confinement, fragments, and reference labels without echoing link target text."""
    cache = {} if slug_cache is None else slug_cache
    resolved_root = repo_root.resolve()
    resolved_doc = doc_path.resolve()
    try:
        doc_label = os.fspath(resolved_doc.relative_to(resolved_root))
    except ValueError:
        doc_label = doc_path.name
    if resolved_doc not in cache:
        cache[resolved_doc] = _markdown_heading_slugs(text)

    targets, defined_labels, ref_usages = _extract_markdown_links_and_refs(text)
    errors: list[str] = []
    for lineno, norm_label in ref_usages:
        if norm_label not in defined_labels:
            errors.append(f"{doc_label}:{lineno}: undefined markdown reference label")

    for lineno, raw_target in targets:
        if raw_target.startswith("#"):
            frag = raw_target[1:].strip().lower()
            if not frag or frag not in cache[resolved_doc]:
                errors.append(f"{doc_label}:{lineno}: dangling same-page anchor")
            continue
        path_part, _, frag_part = raw_target.partition("#")
        # Strip query string if present before filesystem lookup (never echo query parameters in diagnostics).
        path_no_query = path_part.split("?", 1)[0]
        resolved = (doc_path.parent / path_no_query).resolve()
        try:
            resolved.relative_to(resolved_root)
        except ValueError:
            errors.append(f"{doc_label}:{lineno}: relative link escapes repo root")
            continue
        if not resolved.exists():
            errors.append(f"{doc_label}:{lineno}: dangling relative link target")
            continue
        if frag_part and resolved.is_file() and resolved.suffix.lower() == ".md":
            if resolved not in cache:
                cache[resolved] = _markdown_heading_slugs(resolved.read_text(encoding="utf-8"))
            if frag_part.strip().lower() not in cache[resolved]:
                errors.append(f"{doc_label}:{lineno}: dangling cross-file heading anchor")
    return errors


def _scan_doc_for_private_leakage(rel_doc: str, text: str) -> list[str]:
    """Scan `text` for tested private-leakage patterns, reporting only location and category (never secret text)."""
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pat in PRIVATE_LEAKAGE_PATTERNS:
            if pat.search(line) is not None:
                findings.append(f"{rel_doc}:{lineno}: matched forbidden pattern ({label})")
    return findings


# ---------------------------------------------------------------------------
# 1. Public Docs Completeness & Reachability
# ---------------------------------------------------------------------------


class TestPublicDocsCompletenessAndReachability(unittest.TestCase):
    """Verify public docs exist, pass tested private-leakage checks, and point to real in-tree targets/anchors."""

    def test_key_public_docs_exist_and_have_no_private_leakage(self) -> None:
        for rel_doc in KEY_PUBLIC_DOCS:
            doc_path = REPO / rel_doc
            self.assertTrue(doc_path.is_file(), f"missing key public doc: {rel_doc}")
            text = doc_path.read_text(encoding="utf-8")
            self.assertGreater(len(text.strip()), 200, f"unexpectedly short public doc: {rel_doc}")
            findings = _scan_doc_for_private_leakage(rel_doc, text)
            self.assertEqual(findings, [], "\n".join(findings))

    def test_public_docs_relative_links_and_referenced_tools_exist(self) -> None:
        for rel_path in EXPECTED_PUBLIC_IN_TREE_PATHS:
            target = REPO / rel_path
            self.assertTrue(target.exists(), f"missing documented in-tree path: {rel_path}")

        docs_to_check = (*KEY_PUBLIC_DOCS, "tests/rehearsal/README.md")
        slug_cache: dict[Path, set[str]] = {}
        for rel_doc in docs_to_check:
            doc_path = REPO / rel_doc
            text = doc_path.read_text(encoding="utf-8")
            errors = _validate_markdown_links(doc_path, text, repo_root=REPO, slug_cache=slug_cache)
            self.assertEqual(errors, [], "\n".join(errors))

    def test_markdown_link_and_leakage_scanners_reject_negative_fixtures(self) -> None:
        """Negative self-tests proving link/fragment/reference checks and redacted leakage scans catch real errors."""
        with _rehearsal_tempdir("tendcf-b13-doc-lint-") as ws:
            target_md = ws / "target.md"
            target_md.write_text("# Target Doc\n\n## 13. Build Order\n\nBody.\n", encoding="utf-8")

            good_md = ws / "good.md"
            good_md.write_text(
                "# Good Doc\n\n"
                "## Local Section\n\n"
                "See [local](#local-section), [cross](target.md#13-build-order), [ref][r1], and [multi][r2].\n\n"
                "[r1]: target.md#target-doc\n"
                "[r2]:\n"
                "    target.md#13-build-order\n",
                encoding="utf-8",
            )
            self.assertEqual(_validate_markdown_links(good_md, good_md.read_text(encoding="utf-8"), repo_root=ws), [])

            ghp_secret = "ghp_" + ("AbCdEfGhIjKlMnOpQrSt" * 1)
            bad_md = ws / "bad.md"
            bad_md.write_text(
                "# Bad Doc\n\n"
                f"1. [missing file](./nope.md?token={ghp_secret})\n"
                "2. [bad cross anchor](target.md#nonexistent-heading)\n"
                "3. [bad local anchor](#no-such-local-heading)\n"
                "4. [dangling ref][dead]\n"
                "5. [bad ref anchor][dead-frag]\n"
                "6. [multi-line ref][dead-multi]\n"
                "7. [manual][undefined-ref-label]\n\n"
                "[dead]: ./missing-ref-target.md\n"
                "[dead-frag]: target.md#missing-ref-anchor\n"
                "[dead-multi]:\n"
                "    ./missing-multiline-target.md\n",
                encoding="utf-8",
            )
            bad_text = bad_md.read_text(encoding="utf-8")
            errs = _validate_markdown_links(bad_md, bad_text, repo_root=ws)
            self.assertEqual(len(errs), 7, errs)
            joined = "\n".join(errs)
            self.assertIn("bad.md:3: dangling relative link target", joined)
            self.assertIn("bad.md:4: dangling cross-file heading anchor", joined)
            self.assertIn("bad.md:5: dangling same-page anchor", joined)
            self.assertIn("bad.md:9: undefined markdown reference label", joined)
            self.assertIn("bad.md:11: dangling relative link target", joined)
            self.assertIn("bad.md:12: dangling cross-file heading anchor", joined)
            self.assertIn("bad.md:14: dangling relative link target", joined)
            # Combined redaction check: neither the link check nor the leakage scan may echo the secret token.
            self.assertNotIn(ghp_secret, joined)
            combined_leak_hits = _scan_doc_for_private_leakage("bad.md", bad_text)
            self.assertEqual(len(combined_leak_hits), 1, combined_leak_hits)
            self.assertIn("bad.md:3", combined_leak_hits[0])
            self.assertNotIn(ghp_secret, combined_leak_hits[0])

            bearer_secret = "SYNTHETIC-BEARER-TOKEN-991827"
            leaky_text = (
                "line 1 clean\n"
                "private lan 172.16.42.9\n"
                f"Authorization: Bearer {bearer_secret}\n"
            )
            leak_hits = _scan_doc_for_private_leakage("synthetic.md", leaky_text)
            self.assertEqual(len(leak_hits), 2, leak_hits)
            leak_joined = "\n".join(leak_hits)
            self.assertIn("synthetic.md:2", leak_joined)
            self.assertIn("RFC1918", leak_joined)
            self.assertIn("synthetic.md:3", leak_joined)
            self.assertIn("Authorization bearer", leak_joined)
            self.assertNotIn("172.16.42.9", leak_joined)
            self.assertNotIn(bearer_secret, leak_joined)

    def test_isolated_validator_env_strips_ambient_credentials_in_process_and_children(self) -> None:
        """Verify `_isolated_validator_env` drops ambient secrets and pins `tempfile` inside `ws`."""
        with _rehearsal_tempdir("tendcf-b13-env-") as ws:
            synthetic_vars = {
                "TENDCF_SYNTHETIC_CANARY": "canary-tendcf-value",
                "GITHUB_TOKEN": "ghp_syntheticCanaryToken0123456789",
                "AWS_SECRET_ACCESS_KEY": "synthetic-aws-secret-value",
            }
            orig_tempdir = tempfile.tempdir
            with mock.patch.dict(os.environ, synthetic_vars, clear=False):
                with _isolated_validator_env(ws):
                    for key in synthetic_vars:
                        self.assertNotIn(key, os.environ)
                    self.assertEqual(os.environ.get("PYTHONDONTWRITEBYTECODE"), "1")
                    self.assertTrue(Path(os.environ["HOME"]).resolve().is_relative_to(ws))
                    self.assertTrue(Path(os.environ["TMPDIR"]).resolve().is_relative_to(ws))
                    self.assertTrue(Path(tempfile.gettempdir()).resolve().is_relative_to(ws))
                    fd, probe_tmp = tempfile.mkstemp(prefix="iso-probe-")
                    os.close(fd)
                    try:
                        self.assertTrue(Path(probe_tmp).resolve().is_relative_to(ws))
                    finally:
                        os.unlink(probe_tmp)
                    child = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            "import json, os, tempfile; print(json.dumps({k: os.environ.get(k) for k in "
                            "('TENDCF_SYNTHETIC_CANARY','GITHUB_TOKEN','AWS_SECRET_ACCESS_KEY',"
                            "'PYTHONDONTWRITEBYTECODE','HOME','TMPDIR')} | {'gettempdir': tempfile.gettempdir()}))",
                        ],
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=15,
                    )
                    seen = json.loads(child.stdout)
                    for key in synthetic_vars:
                        self.assertIsNone(seen[key])
                    self.assertEqual(seen["PYTHONDONTWRITEBYTECODE"], "1")
                    self.assertTrue(Path(seen["HOME"]).resolve().is_relative_to(ws))
                    self.assertTrue(Path(seen["TMPDIR"]).resolve().is_relative_to(ws))
                    self.assertTrue(Path(seen["gettempdir"]).resolve().is_relative_to(ws))
            self.assertEqual(tempfile.tempdir, orig_tempdir)

    def test_public_example_site_compiles_unaided_in_scrubbed_env(self) -> None:
        """The public `compiler/examples/site/` compiles cleanly from scratch in a scrubbed environment."""
        with _rehearsal_tempdir("tendcf-b13-example-") as ws:
            with _isolated_validator_env(ws):
                site_copy = ws / "site"
                shutil.copytree(EXAMPLE_SITE_DIR, site_copy)
                goal_out = ws / "mac.goal.json"
                _, host_key = _ephemeral_keypair()

                res = _run_compiler(
                    ws,
                    [
                        "compile",
                        "--host", "mac",
                        "--platform", "macos",
                        "--supervisor", "launchd",
                        "--host-key", host_key,
                        "--device-trust", os.fspath(site_copy / "device-trust.json"),
                        "--site", os.fspath(site_copy),
                        "-o", os.fspath(goal_out),
                    ],
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                goal_bytes = goal_out.read_bytes()
                goal_doc = _TUF.parse_canonical_json_bytes(goal_bytes, label="example goal")
                self.assertEqual(goal_doc["schema_version"], 11)
                self.assertEqual(goal_doc["host"], host_key)
                self.assertIn("supervision", goal_doc["domains"])

                projected = _PROJECTOR.project(goal_doc)
                self.assertEqual(_PROJECTOR.validate_projection(projected), [])
                proj_doc = json.loads(projected.decode("utf-8"))
                self.assertIn("tendcf_service", proj_doc["vars"])
                self.assertNotIn("device-trust", projected.decode("utf-8"))


# ---------------------------------------------------------------------------
# 2. Full Clean-Machine End-to-End Lifecycle Rehearsal
# ---------------------------------------------------------------------------


class TestCleanMachineEndToEndLifecycle(unittest.TestCase):
    """Exercise author -> compile -> Job A -> Job B' -> Job B -> preview -> consent -> converge -> doctor -> tombstone."""

    def test_full_b13_clean_machine_lifecycle_and_tombstone_removal(self) -> None:
        with _rehearsal_tempdir("tendcf-b13-e2e-") as ws:
            with _isolated_validator_env(ws):
                # 1. Generate fresh ephemeral throwaway keys (zero real host keys).
                kr = _make_tuf_keyring(deterministic=False)
                owner_seed, owner_key = _ephemeral_keypair()
                _, host_key = _ephemeral_keypair()
                att_signer, att_key = _ephemeral_tuf_signer()
                cer_signer, cer_key = _ephemeral_tuf_signer()

                rev, tree = _init_clean_git_mirror(ws, ws / "tendcf-mirror")
                policy_sha = _deterministic_policy_tar_sha256(POLICY_DIR)

                sandbox_home = ws / "sandbox-home"
                sandbox_home.mkdir(mode=0o755)
                host_slug = "rehearsal-mac"

                site_dir = ws / "site"
                paths = _write_synthetic_site(
                    site_dir,
                    owner_key=owner_key,
                    policy_sha=policy_sha,
                    host_slug=host_slug,
                    host_key=host_key,
                    user_owner=CUR_USER,
                    user_group=CUR_GROUP,
                    user_home=os.fspath(sandbox_home),
                    tendcf_rev=rev,
                    tendcf_tree=tree,
                )

                trust_root_path = ws / "site-trust-root.json"
                trust_root_path.write_bytes(
                    _TUF.jcs_bytes(
                        {
                            "schema_version": 1,
                            "tendcf": {"url": TENDCF_REPO_URL, "branches": ["master"]},
                            "external_import": {"without_ai": "require-human-ack"},
                            "ceremony_keys": [cer_key],
                            "attestation_keys": [att_key],
                        }
                    )
                )
                tuf_root_path = ws / "tuf-root.json"
                tuf_root_path.write_bytes(kr["root_v1"])

                # 2. Standalone `tendcf compile` in scrubbed env.
                standalone_goal = ws / "standalone.goal.json"
                standalone_art = ws / "standalone-artifacts"
                _run_compiler(
                    ws,
                    [
                        "compile",
                        "--host", host_slug,
                        "--platform", "macos",
                        "--supervisor", "launchd",
                        "--host-key", host_key,
                        "--device-trust", os.fspath(paths["trust"]),
                        "--site", os.fspath(site_dir),
                        "--user-home", f"primary={CUR_USER}:{CUR_GROUP}:{os.fspath(sandbox_home)}",
                        "--emit-artifacts", os.fspath(standalone_art),
                        "-o", os.fspath(standalone_goal),
                    ],
                )
                standalone_bytes = standalone_goal.read_bytes()
                standalone_doc = _TUF.parse_canonical_json_bytes(standalone_bytes, label="standalone goal")
                self.assertEqual(standalone_doc["schema_version"], 11)

                # 3. Job A (`tendcf release compile-fleet`) in scrubbed env (zero secrets).
                base_commit = "1" * 40
                head_commit_1 = "2" * 40
                head_tree_1 = "3" * 40
                merge_commit_1 = "4" * 40
                ja1_dir = ws / "job-a-v1"
                _run_compiler(
                    ws,
                    [
                        "release", "compile-fleet",
                        "--site", os.fspath(site_dir),
                        "--fleet", os.fspath(paths["fleet"]),
                        "--site-lock", os.fspath(paths["lock"]),
                        "--output-dir", os.fspath(ja1_dir),
                        "--site-repo", SITE_REPO_URL,
                        "--head-commit", head_commit_1,
                        "--head-tree", head_tree_1,
                        "--job-a-run-id", "rehearsal-ja-1",
                    ],
                )
                ja1_goal_bytes = (ja1_dir / "targets" / f"{host_slug}.goal.json").read_bytes()
                self.assertEqual(ja1_goal_bytes, standalone_bytes)
                ja1_policy_bytes = (ja1_dir / "targets" / "policy-tree.tar").read_bytes()
                self.assertEqual(_TUF.sha256_prefixed(ja1_policy_bytes), policy_sha)

                # 4. Job B' -> Human preview approval -> Job B TUF signing (Release v1).
                bs1_path = ws / "bootstrap-v1.json"
                bs1_path.write_bytes(
                    _sign_jcs_attestation(
                        {
                            "schema_version": 1,
                            "attestation_kind": "job-b-prime-first-release-bootstrap",
                            "site_repo": SITE_REPO_URL,
                            "head_commit": head_commit_1,
                            "job_b_prime_run_id": "rehearsal-bp-1",
                            "tendcf_url": TENDCF_REPO_URL,
                            "tendcf_branch": "master",
                            "resolved_tendcf_rev": rev,
                            "resolved_tendcf_tree": tree,
                            "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                        },
                        att_signer,
                    )
                )
                jbp1_out = ws / "jbp-v1"
                eval1, _ = _RP.run_job_b_prime(
                    site_repo=SITE_REPO_URL,
                    base_commit=base_commit,
                    head_commit=head_commit_1,
                    head_tree=head_tree_1,
                    job_b_prime_run_id="rehearsal-bp-1",
                    expected_job_a_run_id="rehearsal-ja-1",
                    expected_bootstrap_run_id="rehearsal-bp-1",
                    gate_tools_tendcf_rev=rev,
                    expected_gate_tools_tree=tree,
                    base_trust_root_path=trust_root_path,
                    trusted_tuf_root_path=tuf_root_path,
                    site_lock_path=paths["lock"],
                    manifest_path=ja1_dir / "job-a-manifest.json",
                    artifacts_dir=ja1_dir,
                    output_dir=jbp1_out,
                    attestation_signer=att_signer,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1_path,
                    plugins_toml_path=paths["plugins"],
                    pin_repos={"tendcf": ws / "tendcf-mirror"},
                    host_ceilings={host_key: 11},
                    require_host_ceilings=True,
                    now=NOW,
                )
                self.assertEqual(eval1.preview_doc["hosts"][f"targets/{host_slug}.goal.json"]["status"], "initial")

                hr1_path = ws / "human-review-v1.json"
                hr1_path.write_bytes(
                    _sign_jcs_attestation(
                        {
                            "schema_version": 1,
                            "attestation_kind": "human-preview-approval",
                            "site_repo": SITE_REPO_URL,
                            "head_commit": head_commit_1,
                            "head_tree": head_tree_1,
                            "job_a_run_id": "rehearsal-ja-1",
                            "job_b_prime_run_id": "rehearsal-bp-1",
                            "preview_sha256": eval1.preview_sha256,
                            "approved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                        },
                        cer_signer,
                    )
                )
                rel1_dir = ws / "release-v1"
                ver1 = _RP.run_job_b(
                    site_repo=SITE_REPO_URL,
                    approved_head_commit=head_commit_1,
                    merge_commit=merge_commit_1,
                    merged_tree=head_tree_1,
                    gate_tools_tendcf_rev=rev,
                    expected_gate_tools_tree=tree,
                    base_trust_root_path=trust_root_path,
                    trusted_tuf_root_path=tuf_root_path,
                    site_lock_path=paths["lock"],
                    manifest_path=ja1_dir / "job-a-manifest.json",
                    artifacts_dir=ja1_dir,
                    output_release_dir=rel1_dir,
                    targets_signers=(kr["tg"],),
                    snapshot_signers=(kr["sn"],),
                    timestamp_signers=(kr["ts"],),
                    expected_base_commit=base_commit,
                    expected_job_a_run_id="rehearsal-ja-1",
                    expected_job_b_prime_run_id="rehearsal-bp-1",
                    expected_bootstrap_run_id="rehearsal-bp-1",
                    approval_path=jbp1_out / "job-b-prime-approval.json",
                    human_review_path=hr1_path,
                    previous_release_version=0,
                    first_release_bootstrap_path=bs1_path,
                    plugins_toml_path=paths["plugins"],
                    pin_repos={"tendcf": ws / "tendcf-mirror"},
                    host_ceilings={host_key: 11},
                    require_host_ceilings=True,
                    now=NOW,
                )
                self.assertEqual(ver1.targets.version, 1)

                # 5. Initialize clean device state & isolated rollback anchor.
                state_dir = ws / "device-state"
                anchor_dir = ws / "rollback-anchor"
                anchor_dir.mkdir(mode=0o700)
                anchor_path = anchor_dir / "anchor.json"
                _DV.init_device_state(
                    state_dir,
                    bootstrap_root_bytes=kr["root_v1"],
                    host_id=host_slug,
                    host_key=host_key,
                    max_schema_version=11,
                    expected_supervisor="launchd",
                    bootstrap_owner_keys=(owner_key,),
                    rollback_anchor_path=anchor_path,
                    now=NOW,
                )

                # 6. Non-persisting Step-9 preview (zero observed writes to state_dir, anchor_dir, or sandbox_home).
                confirmed_domains = ("device-trust", "rehearsal-files", "supervision")
                before_preview_state = _snapshot_fs(state_dir)
                before_preview_anchor = _snapshot_fs(anchor_dir)
                before_preview_home = _snapshot_fs(sandbox_home)
                preview1 = _DV.preview_release(
                    state_dir,
                    release_source=rel1_dir,
                    confirmed_domains=confirmed_domains,
                    allow_same_fs_anchor=True,
                    now=NOW,
                )
                self.assertIs(preview1["persisted"], False)
                self.assertIs(preview1["preview_only"], True)
                self.assertIsNone(preview1["nonce"])
                self.assertTrue(preview1["is_first_adoption"])
                self.assertEqual(_snapshot_fs(state_dir), before_preview_state)
                self.assertEqual(_snapshot_fs(anchor_dir), before_preview_anchor)
                self.assertEqual(_snapshot_fs(sandbox_home), before_preview_home)

                # 7. Non-persisting CLI dry-run preview (isolating host `/etc/tendcf/rollback-anchor.path` in the test
                # child while preserving production R5 H3 locator checks) + consented push-only refusal + projector check.
                cli_env = _scrubbed_env(
                    ws,
                    extra={
                        "TENDCF_ALLOW_SIMULATED_ANCHOR": "1",
                        "TENDCF_ALLOW_TEST_CLOCK": "1",
                    },
                )
                cli_nonexistent_locator = ws / "nonexistent-cli-locator" / "rollback-anchor.path"
                cli_bootstrap = (
                    "import importlib.util, pathlib, sys; "
                    "spec = importlib.util.spec_from_file_location('_cli_dv', sys.argv[1]); "
                    "mod = importlib.util.module_from_spec(spec); "
                    "sys.modules['_cli_dv'] = mod; "
                    "spec.loader.exec_module(mod); "
                    "mod.DEFAULT_ANCHOR_LOCATOR_FILE = pathlib.Path(sys.argv[2]); "
                    "raise SystemExit(mod.main(sys.argv[3:]))"
                )
                cli_prev = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-B",
                        "-c",
                        cli_bootstrap,
                        os.fspath(REPO / "tools" / "tendcf_validate.py"),
                        os.fspath(cli_nonexistent_locator),
                        "preview",
                        "--state-dir",
                        os.fspath(state_dir),
                        "--release-dir",
                        os.fspath(rel1_dir),
                        "--now",
                        _TUF.format_utc_timestamp(NOW),
                        *[arg for dom in confirmed_domains for arg in ("--confirmed-domain", dom)],
                    ],
                    env=cli_env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(cli_prev.returncode, 0, cli_prev.stderr)
                self.assertEqual(json.loads(cli_prev.stdout), preview1)
                self.assertEqual(_snapshot_fs(state_dir), before_preview_state)
                self.assertEqual(_snapshot_fs(anchor_dir), before_preview_anchor)
                self.assertEqual(_snapshot_fs(sandbox_home), before_preview_home)

                # Step 6 push-only dry-run MUST still refuse a `consented` release fail-closed.
                dry_state = ws / "dry-run-state"
                shutil.copytree(state_dir, dry_state)
                before_dry_state = _snapshot_fs(dry_state, ignore_relpaths=frozenset({"lock"}))
                with self.assertRaises(_DV.DeviceValidateError) as dry_cm:
                    _DV.verify_and_apply_release(
                        dry_state,
                        release_source=rel1_dir,
                        dry_run=True,
                        allow_same_fs_anchor=True,
                        now=NOW,
                    )
                self.assertEqual(dry_cm.exception.code, "consent_required")
                self.assertEqual(_snapshot_fs(dry_state, ignore_relpaths=frozenset({"lock"})), before_dry_state)

                projected_v1 = _project_v11_goal(standalone_doc, staged_root=os.fspath(state_dir))
                self.assertEqual(_PROJECTOR.validate_projection(projected_v1, schema_version=11), [])
                self.assertEqual(_TUF.sha256_hex(projected_v1), preview1["projection_sha256"])
                self.assertNotIn(b"device-trust", projected_v1)

                # 8. Step-9 propose + owner-signed accept (binding briefing_sha256 & confirmed_domains).
                prop1 = _DV.propose_release(
                    state_dir,
                    release_source=rel1_dir,
                    confirmed_domains=confirmed_domains,
                    allow_same_fs_anchor=True,
                    now=NOW,
                )
                self.assertEqual(prop1["briefing_sha256"], preview1["briefing_sha256"])
                self.assertEqual(prop1["proposed_sha256"], preview1["proposed_sha256"])
                rec1 = _sign_approval_record(
                    owner_seed,
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": host_key,
                        "signer": owner_key,
                        "sig_alg": "ed25519",
                        "proposed_sha256": prop1["proposed_sha256"],
                        "nonce": prop1["nonce"],
                        "approval_seq": 1,
                        "briefing_sha256": prop1["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": "baseline",
                    },
                )
                proj_out = ws / "host_specific.json"
                pol_link = ws / "policy-active"
                acc1 = _DV.accept_release(
                    state_dir,
                    release_source=rel1_dir,
                    record_bytes=rec1,
                    projection_out=proj_out,
                    policy_symlink=pol_link,
                    confirmed_domains=confirmed_domains,
                    allow_same_fs_anchor=True,
                    now=NOW,
                )
                self.assertEqual(acc1["status"], "applied")
                self.assertEqual(proj_out.read_bytes(), projected_v1)
                self.assertNotIn(b"device-trust", proj_out.read_bytes())
                self.assertTrue((pol_link / "tendcf_services.cf").is_file())

                # 9. Stage 4 user-scope convergence inside isolated sandbox_home.
                apply1 = _DV.apply_v11_user_state(state_dir, allow_same_fs_anchor=True, now=NOW)
                self.assertEqual(apply1["status"], "applied")

                managed_file = sandbox_home / ".config" / "rehearsal" / "settings.toml"
                managed_link = sandbox_home / ".config" / "rehearsal" / "skill-doc"
                self.assertTrue(managed_file.is_file() and not managed_file.is_symlink())
                self.assertEqual(managed_file.read_bytes(), b"mode = 'rehearsal-v1'\n")
                self.assertEqual(stat.S_IMODE(managed_file.stat().st_mode), 0o644)
                self.assertTrue(managed_link.is_symlink())
                expected_tree_sha = standalone_doc["domains"]["rehearsal-files"]["entries"]["artifact-tree"]["rehearsal-pack"]["sha256"]
                expected_tree_hex = expected_tree_sha.split(":", 1)[1]
                expected_gen_dir = state_dir / "generations" / f"sha256-{expected_tree_hex}"
                expected_skill_file = expected_gen_dir / "skills" / "demo" / "SKILL.md"
                expected_bin_file = expected_gen_dir / "bin" / "check.sh"
                link_target = os.readlink(managed_link)
                self.assertEqual(Path(link_target).resolve(), expected_skill_file.resolve())
                self.assertEqual(managed_link.read_bytes(), b"# Rehearsal Skill v1\n")
                self.assertEqual(stat.S_IMODE(expected_gen_dir.stat().st_mode), 0o555)
                self.assertEqual(stat.S_IMODE(expected_skill_file.stat().st_mode), 0o444)
                self.assertEqual(stat.S_IMODE(expected_bin_file.stat().st_mode), 0o555)

                ledger_path = state_dir / "managed-links.tsv"
                self.assertTrue(ledger_path.is_file())
                self.assertEqual(stat.S_IMODE(ledger_path.stat().st_mode), 0o600)
                ledger_rows = _V11S4.read_managed_links_ledger(state_dir)
                self.assertEqual(len(ledger_rows), 1)
                self.assertEqual(ledger_rows[0].dest_path, os.fspath(managed_link))
                self.assertEqual(ledger_rows[0].tree_sha256, expected_tree_sha)
                self.assertEqual(ledger_rows[0].expected_target, link_target)

                # 10. Read-only `doctor` (clean, schema-valid, byte-exact zero mutation).
                snap_state_1 = _snapshot_fs(state_dir)
                snap_anchor_1 = _snapshot_fs(anchor_dir)
                snap_home_1 = _snapshot_fs(sandbox_home)
                doc1 = _DV.doctor_device_state(state_dir, allow_same_fs_anchor=True, now=NOW)
                self.assertEqual(doc1["status"], "ok")
                self.assertIsNone(doc1["halt_status"])
                self.assertEqual(doc1["findings"], [])
                doctor_schema = json.loads(DOCTOR_SCHEMA_PATH.read_text(encoding="utf-8"))
                self.assertEqual(_schema_errors(doctor_schema, doc1), [])
                self.assertEqual(_snapshot_fs(state_dir), snap_state_1)
                self.assertEqual(_snapshot_fs(anchor_dir), snap_anchor_1)
                self.assertEqual(_snapshot_fs(sandbox_home), snap_home_1)

                # 11. Release v2: signed `state: "absent"` tombstone removal across Job A -> Job B' -> Job B -> device.
                paths_v2 = _write_synthetic_site(
                    site_dir,
                    owner_key=owner_key,
                    policy_sha=policy_sha,
                    host_slug=host_slug,
                    host_key=host_key,
                    user_owner=CUR_USER,
                    user_group=CUR_GROUP,
                    user_home=os.fspath(sandbox_home),
                    tendcf_rev=rev,
                    tendcf_tree=tree,
                    absent_entries=True,
                )
                head_commit_2 = "5" * 40
                head_tree_2 = "6" * 40
                merge_commit_2 = "7" * 40
                ja2_dir = ws / "job-a-v2"
                _run_compiler(
                    ws,
                    [
                        "release", "compile-fleet",
                        "--site", os.fspath(site_dir),
                        "--fleet", os.fspath(paths_v2["fleet"]),
                        "--site-lock", os.fspath(paths_v2["lock"]),
                        "--output-dir", os.fspath(ja2_dir),
                        "--site-repo", SITE_REPO_URL,
                        "--head-commit", head_commit_2,
                        "--head-tree", head_tree_2,
                        "--job-a-run-id", "rehearsal-ja-2",
                    ],
                )

                # Obtain authoritative privileged_preview_sha256 via Gate 5 probe (temp sandbox home is privileged).
                cm_probe = ws / "cm-v2-probe.json"
                cm_probe.write_bytes(
                    _sign_jcs_attestation(
                        {
                            "schema_version": 1,
                            "attestation_kind": "gate5-ceremony-marker",
                            "marker_id": "rehearsal-absent-probe",
                            "site_repo": SITE_REPO_URL,
                            "head_commit": head_commit_2,
                            "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                            "admits": {"privileged_preview_sha256": "sha256:" + ("00" * 32)},
                        },
                        cer_signer,
                    )
                )
                with self.assertRaises(_RP.ReleasePipelineError) as probe_err:
                    _RP.run_job_b_prime(
                        site_repo=SITE_REPO_URL,
                        base_commit=merge_commit_1,
                        head_commit=head_commit_2,
                        head_tree=head_tree_2,
                        job_b_prime_run_id="rehearsal-bp-2-probe",
                        expected_job_a_run_id="rehearsal-ja-2",
                        gate_tools_tendcf_rev=rev,
                        expected_gate_tools_tree=tree,
                        base_trust_root_path=trust_root_path,
                        trusted_tuf_root_path=tuf_root_path,
                        site_lock_path=paths_v2["lock"],
                        previous_site_lock_path=paths["lock"],
                        manifest_path=ja2_dir / "job-a-manifest.json",
                        artifacts_dir=ja2_dir,
                        output_dir=ws / "jbp-v2-probe",
                        attestation_signer=att_signer,
                        previous_release_version=1,
                        previous_release_dir=rel1_dir,
                        previous_hwm=ver1.next_high_water_mark,
                        plugins_toml_path=paths_v2["plugins"],
                        previous_plugins_toml_path=paths["plugins"],
                        pin_repos={"tendcf": ws / "tendcf-mirror"},
                        host_ceilings={host_key: 11},
                        require_host_ceilings=True,
                        ceremony_marker_path=cm_probe,
                        now=NOW,
                    )
                probe_msg = str(probe_err.exception)
                self.assertIn("expected sha256:", probe_msg)
                expected_priv_sha = "sha256:" + probe_msg.split("expected sha256:", 1)[1].split(")", 1)[0]

                cm_v2 = ws / "cm-v2-ok.json"
                cm_v2.write_bytes(
                    _sign_jcs_attestation(
                        {
                            "schema_version": 1,
                            "attestation_kind": "gate5-ceremony-marker",
                            "marker_id": "rehearsal-absent-v2",
                            "site_repo": SITE_REPO_URL,
                            "head_commit": head_commit_2,
                            "issued_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                            "admits": {"privileged_preview_sha256": expected_priv_sha},
                        },
                        cer_signer,
                    )
                )
                jbp2_out = ws / "jbp-v2"
                eval2, _ = _RP.run_job_b_prime(
                    site_repo=SITE_REPO_URL,
                    base_commit=merge_commit_1,
                    head_commit=head_commit_2,
                    head_tree=head_tree_2,
                    job_b_prime_run_id="rehearsal-bp-2",
                    expected_job_a_run_id="rehearsal-ja-2",
                    gate_tools_tendcf_rev=rev,
                    expected_gate_tools_tree=tree,
                    base_trust_root_path=trust_root_path,
                    trusted_tuf_root_path=tuf_root_path,
                    site_lock_path=paths_v2["lock"],
                    previous_site_lock_path=paths["lock"],
                    manifest_path=ja2_dir / "job-a-manifest.json",
                    artifacts_dir=ja2_dir,
                    output_dir=jbp2_out,
                    attestation_signer=att_signer,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=paths_v2["plugins"],
                    previous_plugins_toml_path=paths["plugins"],
                    pin_repos={"tendcf": ws / "tendcf-mirror"},
                    host_ceilings={host_key: 11},
                    require_host_ceilings=True,
                    ceremony_marker_path=cm_v2,
                    now=NOW,
                )
                hr2_path = ws / "human-review-v2.json"
                hr2_path.write_bytes(
                    _sign_jcs_attestation(
                        {
                            "schema_version": 1,
                            "attestation_kind": "human-preview-approval",
                            "site_repo": SITE_REPO_URL,
                            "head_commit": head_commit_2,
                            "head_tree": head_tree_2,
                            "job_a_run_id": "rehearsal-ja-2",
                            "job_b_prime_run_id": "rehearsal-bp-2",
                            "preview_sha256": eval2.preview_sha256,
                            "approved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                            "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                        },
                        cer_signer,
                    )
                )
                rel2_dir = ws / "release-v2"
                ver2 = _RP.run_job_b(
                    site_repo=SITE_REPO_URL,
                    approved_head_commit=head_commit_2,
                    merge_commit=merge_commit_2,
                    merged_tree=head_tree_2,
                    gate_tools_tendcf_rev=rev,
                    expected_gate_tools_tree=tree,
                    base_trust_root_path=trust_root_path,
                    trusted_tuf_root_path=tuf_root_path,
                    site_lock_path=paths_v2["lock"],
                    previous_site_lock_path=paths["lock"],
                    manifest_path=ja2_dir / "job-a-manifest.json",
                    artifacts_dir=ja2_dir,
                    output_release_dir=rel2_dir,
                    targets_signers=(kr["tg"],),
                    snapshot_signers=(kr["sn"],),
                    timestamp_signers=(kr["ts"],),
                    expected_base_commit=merge_commit_1,
                    expected_job_a_run_id="rehearsal-ja-2",
                    expected_job_b_prime_run_id="rehearsal-bp-2",
                    approval_path=jbp2_out / "job-b-prime-approval.json",
                    human_review_path=hr2_path,
                    previous_release_version=1,
                    previous_release_dir=rel1_dir,
                    previous_hwm=ver1.next_high_water_mark,
                    plugins_toml_path=paths_v2["plugins"],
                    previous_plugins_toml_path=paths["plugins"],
                    pin_repos={"tendcf": ws / "tendcf-mirror"},
                    host_ceilings={host_key: 11},
                    require_host_ceilings=True,
                    ceremony_marker_path=cm_v2,
                    now=NOW,
                )
                self.assertEqual(ver2.targets.version, 2)

                # Non-persisting preview -> propose -> owner-signed accept -> Stage 4 tombstone removal -> doctor.
                t2 = NOW + datetime.timedelta(minutes=5)
                snap_before_p2 = (_snapshot_fs(state_dir), _snapshot_fs(anchor_dir), _snapshot_fs(sandbox_home))
                preview2 = _DV.preview_release(state_dir, release_source=rel2_dir, allow_same_fs_anchor=True, now=t2)
                self.assertIs(preview2["persisted"], False)
                self.assertEqual(
                    (_snapshot_fs(state_dir), _snapshot_fs(anchor_dir), _snapshot_fs(sandbox_home)),
                    snap_before_p2,
                )

                prop2 = _DV.propose_release(state_dir, release_source=rel2_dir, allow_same_fs_anchor=True, now=t2)
                self.assertEqual(prop2["briefing_sha256"], preview2["briefing_sha256"])
                rec2 = _sign_approval_record(
                    owner_seed,
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": host_key,
                        "signer": owner_key,
                        "sig_alg": "ed25519",
                        "baseline_sha256": prop2["baseline_sha256"],
                        "proposed_sha256": prop2["proposed_sha256"],
                        "nonce": prop2["nonce"],
                        "approval_seq": 2,
                        "briefing_sha256": prop2["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": prop2["ceremony_class"],
                    },
                )
                acc2 = _DV.accept_release(
                    state_dir,
                    release_source=rel2_dir,
                    record_bytes=rec2,
                    projection_out=proj_out,
                    policy_symlink=pol_link,
                    allow_same_fs_anchor=True,
                    now=t2,
                )
                self.assertEqual(acc2["status"], "applied")

                apply2 = _DV.apply_v11_user_state(state_dir, allow_same_fs_anchor=True, now=t2)
                self.assertEqual(apply2["status"], "applied")
                self.assertFalse(os.path.lexists(managed_file))
                self.assertFalse(os.path.lexists(managed_link))
                self.assertEqual(_V11S4.read_managed_links_ledger(state_dir), [])

                snap_state_2 = _snapshot_fs(state_dir)
                snap_anchor_2 = _snapshot_fs(anchor_dir)
                snap_home_2 = _snapshot_fs(sandbox_home)
                doc2 = _DV.doctor_device_state(state_dir, allow_same_fs_anchor=True, now=t2)
                self.assertEqual(doc2["status"], "ok")
                self.assertIsNone(doc2["halt_status"])
                self.assertEqual(doc2["findings"], [])
                self.assertEqual(_schema_errors(doctor_schema, doc2), [])
                self.assertEqual(_snapshot_fs(state_dir), snap_state_2)
                self.assertEqual(_snapshot_fs(anchor_dir), snap_anchor_2)
                self.assertEqual(_snapshot_fs(sandbox_home), snap_home_2)


# ---------------------------------------------------------------------------
# 3. Adversarial Fail-Closed Rehearsal Checks
# ---------------------------------------------------------------------------


class TestAdversarialFailClosedRehearsal(unittest.TestCase):
    """Verify tampered releases, unconsented/rejected changes, and sibling/private leakage fail closed."""

    def _build_signed_v1_fixture(
        self, ws: Path, *, settings_content: bytes = b"v1 = true\n"
    ) -> dict[str, Any]:
        kr = _make_tuf_keyring(deterministic=False)
        owner_seed, owner_key = _ephemeral_keypair()
        _, host_key = _ephemeral_keypair()
        att_signer, att_key = _ephemeral_tuf_signer()
        cer_signer, cer_key = _ephemeral_tuf_signer()
        rev, tree = _init_clean_git_mirror(ws, ws / "tendcf-mirror")
        policy_sha = _deterministic_policy_tar_sha256(POLICY_DIR)
        sandbox_home = ws / "sandbox-home"
        sandbox_home.mkdir(mode=0o755)
        host_slug = "rehearsal-mac"
        site_dir = ws / "site"
        paths = _write_synthetic_site(
            site_dir,
            owner_key=owner_key,
            policy_sha=policy_sha,
            host_slug=host_slug,
            host_key=host_key,
            user_owner=CUR_USER,
            user_group=CUR_GROUP,
            user_home=os.fspath(sandbox_home),
            tendcf_rev=rev,
            tendcf_tree=tree,
            settings_content=settings_content,
        )
        trust_root_path = ws / "site-trust-root.json"
        trust_root_path.write_bytes(
            _TUF.jcs_bytes(
                {
                    "schema_version": 1,
                    "tendcf": {"url": TENDCF_REPO_URL, "branches": ["master"]},
                    "external_import": {"without_ai": "require-human-ack"},
                    "ceremony_keys": [cer_key],
                    "attestation_keys": [att_key],
                }
            )
        )
        tuf_root_path = ws / "tuf-root.json"
        tuf_root_path.write_bytes(kr["root_v1"])

        ja_dir = ws / "job-a-v1"
        _run_compiler(
            ws,
            [
                "release", "compile-fleet",
                "--site", os.fspath(site_dir),
                "--fleet", os.fspath(paths["fleet"]),
                "--site-lock", os.fspath(paths["lock"]),
                "--output-dir", os.fspath(ja_dir),
                "--site-repo", SITE_REPO_URL,
                "--head-commit", "2" * 40,
                "--head-tree", "3" * 40,
                "--job-a-run-id", "adv-ja-1",
            ],
        )
        bs_path = ws / "bs1.json"
        bs_path.write_bytes(
            _sign_jcs_attestation(
                {
                    "schema_version": 1,
                    "attestation_kind": "job-b-prime-first-release-bootstrap",
                    "site_repo": SITE_REPO_URL,
                    "head_commit": "2" * 40,
                    "job_b_prime_run_id": "adv-bp-1",
                    "tendcf_url": TENDCF_REPO_URL,
                    "tendcf_branch": "master",
                    "resolved_tendcf_rev": rev,
                    "resolved_tendcf_tree": tree,
                    "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                },
                att_signer,
            )
        )
        jbp_out = ws / "jbp-v1"
        ev, _ = _RP.run_job_b_prime(
            site_repo=SITE_REPO_URL,
            base_commit="1" * 40,
            head_commit="2" * 40,
            head_tree="3" * 40,
            job_b_prime_run_id="adv-bp-1",
            expected_job_a_run_id="adv-ja-1",
            expected_bootstrap_run_id="adv-bp-1",
            gate_tools_tendcf_rev=rev,
            expected_gate_tools_tree=tree,
            base_trust_root_path=trust_root_path,
            trusted_tuf_root_path=tuf_root_path,
            site_lock_path=paths["lock"],
            manifest_path=ja_dir / "job-a-manifest.json",
            artifacts_dir=ja_dir,
            output_dir=jbp_out,
            attestation_signer=att_signer,
            previous_release_version=0,
            first_release_bootstrap_path=bs_path,
            plugins_toml_path=paths["plugins"],
            pin_repos={"tendcf": ws / "tendcf-mirror"},
            now=NOW,
        )
        hr_path = ws / "hr1.json"
        hr_path.write_bytes(
            _sign_jcs_attestation(
                {
                    "schema_version": 1,
                    "attestation_kind": "human-preview-approval",
                    "site_repo": SITE_REPO_URL,
                    "head_commit": "2" * 40,
                    "head_tree": "3" * 40,
                    "job_a_run_id": "adv-ja-1",
                    "job_b_prime_run_id": "adv-bp-1",
                    "preview_sha256": ev.preview_sha256,
                    "approved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=1)),
                    "expires_at": _TUF.format_utc_timestamp(NOW + datetime.timedelta(hours=12)),
                },
                cer_signer,
            )
        )
        rel_dir = ws / "release-v1"
        ver1 = _RP.run_job_b(
            site_repo=SITE_REPO_URL,
            approved_head_commit="2" * 40,
            merge_commit="4" * 40,
            merged_tree="3" * 40,
            gate_tools_tendcf_rev=rev,
            expected_gate_tools_tree=tree,
            base_trust_root_path=trust_root_path,
            trusted_tuf_root_path=tuf_root_path,
            site_lock_path=paths["lock"],
            manifest_path=ja_dir / "job-a-manifest.json",
            artifacts_dir=ja_dir,
            output_release_dir=rel_dir,
            targets_signers=(kr["tg"],),
            snapshot_signers=(kr["sn"],),
            timestamp_signers=(kr["ts"],),
            expected_base_commit="1" * 40,
            expected_job_a_run_id="adv-ja-1",
            expected_job_b_prime_run_id="adv-bp-1",
            expected_bootstrap_run_id="adv-bp-1",
            approval_path=jbp_out / "job-b-prime-approval.json",
            human_review_path=hr_path,
            previous_release_version=0,
            first_release_bootstrap_path=bs_path,
            plugins_toml_path=paths["plugins"],
            pin_repos={"tendcf": ws / "tendcf-mirror"},
            now=NOW,
        )
        state_dir = ws / "device-state"
        anchor_dir = ws / "anchor"
        anchor_dir.mkdir(mode=0o700)
        anchor_path = anchor_dir / "anchor.json"
        _DV.init_device_state(
            state_dir,
            bootstrap_root_bytes=kr["root_v1"],
            host_id=host_slug,
            host_key=host_key,
            max_schema_version=11,
            expected_supervisor="launchd",
            bootstrap_owner_keys=(owner_key,),
            rollback_anchor_path=anchor_path,
            now=NOW,
        )
        return {
            "kr": kr,
            "owner_seed": owner_seed,
            "owner_key": owner_key,
            "host_key": host_key,
            "host_slug": host_slug,
            "att_signer": att_signer,
            "cer_signer": cer_signer,
            "rev": rev,
            "tree": tree,
            "policy_sha": policy_sha,
            "sandbox_home": sandbox_home,
            "site_dir": site_dir,
            "paths": paths,
            "trust_root_path": trust_root_path,
            "tuf_root_path": tuf_root_path,
            "rel_dir": rel_dir,
            "ver1": ver1,
            "state_dir": state_dir,
            "anchor_dir": anchor_dir,
        }

    def test_tampered_release_refused_before_any_state_write(self) -> None:
        """Tampering with goal file, content-addressed blob, or TUF timestamp signature fails closed with specific diagnostics."""
        with _rehearsal_tempdir("tendcf-b13-tamper-") as ws:
            with _isolated_validator_env(ws):
                fx = self._build_signed_v1_fixture(ws)
                state_dir: Path = fx["state_dir"]
                anchor_dir: Path = fx["anchor_dir"]
                sandbox_home: Path = fx["sandbox_home"]
                rel_dir: Path = fx["rel_dir"]

                # Positive control: untampered release previews cleanly with zero state or anchor mutation.
                before = (_snapshot_fs(state_dir), _snapshot_fs(anchor_dir), _snapshot_fs(sandbox_home))
                good_prev = _DV.preview_release(state_dir, release_source=rel_dir, allow_same_fs_anchor=True, now=NOW)
                self.assertIs(good_prev["persisted"], False)
                self.assertIs(good_prev["preview_only"], True)
                self.assertEqual((_snapshot_fs(state_dir), _snapshot_fs(anchor_dir), _snapshot_fs(sandbox_home)), before)

                # Prepare three distinct tampered copies of the signed release:
                # 1) tampered goal bytes (fails TUF target digest/length verification),
                # 2) tampered content-addressed blob bytes (fails blob digest/length verification),
                # 3) tampered `timestamp.json` Ed25519 signature (reaches real signature verification before any hash check).
                t_goal = ws / "tampered-goal"
                shutil.copytree(rel_dir, t_goal)
                (t_goal / "targets" / f"{fx['host_slug']}.goal.json").write_bytes(b'{"tampered":true}')

                t_blob = ws / "tampered-blob"
                shutil.copytree(rel_dir, t_blob)
                blob_files = list((t_blob / "targets" / "blobs").iterdir())
                self.assertTrue(blob_files)
                blob_files[0].write_bytes(b"corrupted-blob-bytes\n")

                t_sig = ws / "tampered-timestamp-sig"
                shutil.copytree(rel_dir, t_sig)
                ts_doc = json.loads((t_sig / "timestamp.json").read_text(encoding="utf-8"))
                orig_sig = ts_doc["signatures"][0]["sig"]
                ts_doc["signatures"][0]["sig"] = ("0" if orig_sig[0] != "0" else "1") + orig_sig[1:]
                (t_sig / "timestamp.json").write_bytes(_TUF.jcs_bytes(ts_doc))

                cases: tuple[tuple[str, Path, str, tuple[str, ...]], ...] = (
                    ("goal", t_goal, "tuf_error", (f"{fx['host_slug']}.goal.json", "length")),
                    ("blob", t_blob, "blob_read_error", ("targets/blobs/", "exceeds maximum")),
                    ("timestamp_signature", t_sig, "tuf_error", ("timestamp.json", "signature")),
                )

                # First prove non-persisting `preview_release` refuses every tampered release with exact zero writes.
                for label, bad_rel, expected_code, expected_terms in cases:
                    with self.subTest(preview_tamper=label):
                        with self.assertRaises(_DV.DeviceValidateError) as prev_cm:
                            _DV.preview_release(state_dir, release_source=bad_rel, allow_same_fs_anchor=True, now=NOW)
                        self.assertEqual(prev_cm.exception.code, expected_code)
                        msg_low = str(prev_cm.exception).lower()
                        for term in expected_terms:
                            self.assertIn(term.lower(), msg_low, f"{label}: {prev_cm.exception}")
                        self.assertEqual(
                            (_snapshot_fs(state_dir), _snapshot_fs(anchor_dir), _snapshot_fs(sandbox_home)),
                            before,
                        )

                # Next prove `propose_release` also refuses every tampered release with zero committed state,
                # HWM, approval, anchor, or host-home mutation (allowing only lock files & empty quarantine dirs).
                allowed_propose_entries = {
                    "lock": "file",
                    "staging/.coord.lock": "file",
                    "quarantine": "dir",
                    "quarantine/blobs": "dir",
                    "quarantine/trees": "dir",
                }
                for label, bad_rel, expected_code, expected_terms in cases:
                    with self.subTest(propose_tamper=label):
                        with self.assertRaises(_DV.DeviceValidateError) as prop_cm:
                            _DV.propose_release(state_dir, release_source=bad_rel, allow_same_fs_anchor=True, now=NOW)
                        self.assertEqual(prop_cm.exception.code, expected_code)
                        msg_low = str(prop_cm.exception).lower()
                        for term in expected_terms:
                            self.assertIn(term.lower(), msg_low, f"{label}: {prop_cm.exception}")
                        _assert_only_allowed_state_bookkeeping(
                            self,
                            before[0],
                            _snapshot_fs(state_dir),
                            allowed_added_exact=allowed_propose_entries,
                            allowed_dir_mtime_only=frozenset({"__root__", "staging"}),
                        )
                        self.assertFalse(os.path.lexists(state_dir / "current"))
                        self.assertFalse(os.path.lexists(state_dir / "hwm.json"))
                        self.assertFalse(os.path.lexists(state_dir / "approval"))
                        self.assertEqual(_snapshot_fs(anchor_dir), before[1])
                        self.assertEqual(_snapshot_fs(sandbox_home), before[2])

    def test_unconsented_and_owner_refused_changes_halt_with_zero_host_mutation(self) -> None:
        """Unconsented apply refuses before any write, and an explicit owner `reject` leaves host state untouched."""
        with _rehearsal_tempdir("tendcf-b13-refuse-") as ws:
            with _isolated_validator_env(ws):
                fx = self._build_signed_v1_fixture(ws, settings_content=b"version = 1\n")
                state_dir: Path = fx["state_dir"]
                anchor_dir: Path = fx["anchor_dir"]
                sandbox_home: Path = fx["sandbox_home"]
                rel1_dir: Path = fx["rel_dir"]

                # A. Push-only apply on a `consented` device refuses BEFORE any committed state, anchor, or host mutation
                # (only coordination locks, uncommitted quarantine staging, and `rejects/` audit records may be written).
                before_state = _snapshot_fs(state_dir)
                before_anchor = _snapshot_fs(anchor_dir)
                before_home = _snapshot_fs(sandbox_home)
                with self.assertRaises(_DV.DeviceValidateError) as cm:
                    _DV.verify_and_apply_release(
                        state_dir,
                        release_source=rel1_dir,
                        projection_out=ws / "unused-proj.json",
                        allow_same_fs_anchor=True,
                        now=NOW,
                    )
                self.assertEqual(cm.exception.code, "consent_required")
                self.assertFalse(os.path.lexists(ws / "unused-proj.json"))
                added_unconsented = _assert_only_allowed_state_bookkeeping(
                    self,
                    before_state,
                    _snapshot_fs(state_dir),
                    allowed_added_exact={
                        "lock": "file",
                        "staging/.coord.lock": "file",
                        "quarantine": "dir",
                        "quarantine/blobs": "dir",
                        "quarantine/trees": "dir",
                    },
                    allowed_added_prefixes=(
                        ("quarantine/blobs/", "file"),
                        ("quarantine/trees/", "file"),
                        ("rejects/reject-", "file"),
                    ),
                    allowed_dir_mtime_only=frozenset({"__root__", "staging", "rejects"}),
                )
                self.assertTrue(any(p.startswith("rejects/reject-") for p in added_unconsented))
                self.assertFalse(os.path.lexists(state_dir / "current"))
                self.assertFalse(os.path.lexists(state_dir / "hwm.json"))
                self.assertEqual(_snapshot_fs(anchor_dir), before_anchor)
                self.assertEqual(_snapshot_fs(sandbox_home), before_home)

                # B. Adopt v1 with owner consent and converge v1 to sandbox_home.
                domains = ("device-trust", "rehearsal-files", "supervision")
                p1 = _DV.propose_release(state_dir, release_source=rel1_dir, confirmed_domains=domains, allow_same_fs_anchor=True, now=NOW)
                r1 = _sign_approval_record(
                    fx["owner_seed"],
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": fx["host_key"],
                        "signer": fx["owner_key"],
                        "sig_alg": "ed25519",
                        "proposed_sha256": p1["proposed_sha256"],
                        "nonce": p1["nonce"],
                        "approval_seq": 1,
                        "briefing_sha256": p1["briefing_sha256"],
                        "verdict": "accept",
                        "ceremony_class": "baseline",
                    },
                )
                _DV.accept_release(state_dir, release_source=rel1_dir, record_bytes=r1, confirmed_domains=domains, allow_same_fs_anchor=True, now=NOW)
                _DV.apply_v11_user_state(state_dir, allow_same_fs_anchor=True, now=NOW)
                managed_file = sandbox_home / ".config" / "rehearsal" / "settings.toml"
                self.assertEqual(managed_file.read_bytes(), b"version = 1\n")

                # C. Cut signed v2 release, propose it, then owner explicitly signs `verdict: "reject"`.
                v2_content = b"version = 2-unwanted\n"
                paths_v2 = _write_synthetic_site(
                    fx["site_dir"],
                    owner_key=fx["owner_key"],
                    policy_sha=fx["policy_sha"],
                    host_slug=fx["host_slug"],
                    host_key=fx["host_key"],
                    user_owner=CUR_USER,
                    user_group=CUR_GROUP,
                    user_home=os.fspath(sandbox_home),
                    tendcf_rev=fx["rev"],
                    tendcf_tree=fx["tree"],
                    settings_content=v2_content,
                )
                ja2_dir = ws / "job-a-v2"
                _run_compiler(
                    ws,
                    [
                        "release", "compile-fleet",
                        "--site", os.fspath(fx["site_dir"]),
                        "--fleet", os.fspath(paths_v2["fleet"]),
                        "--site-lock", os.fspath(paths_v2["lock"]),
                        "--output-dir", os.fspath(ja2_dir),
                        "--site-repo", SITE_REPO_URL,
                        "--head-commit", "5" * 40,
                        "--head-tree", "6" * 40,
                        "--job-a-run-id", "adv-ja-2",
                    ],
                )
                # Sign v2 directly via TUF using the exact Job A artifacts for clean consent-refusal check.
                rel2_dir = ws / "release-v2"
                shutil.copytree(ja2_dir / "targets", rel2_dir / "targets")
                _TUF.atomic_write_bytes(rel2_dir / "root.json", fx["kr"]["root_v1"], mode=0o644)
                ja2_manifest = json.loads((ja2_dir / "job-a-manifest.json").read_text(encoding="utf-8"))
                target_digests = {
                    tpath: (meta["length"], meta["sha256"].split(":", 1)[1])
                    for tpath, meta in ja2_manifest["artifacts"].items()
                }
                _TUF.build_and_sign_tuf_release(
                    trusted_root_bytes=fx["kr"]["root_v1"],
                    release_dir=rel2_dir,
                    target_digests=target_digests,
                    custom={
                        "release_number": 2,
                        "site_repo": SITE_REPO_URL,
                        "site_private_commit": "5" * 40,
                        "site_private_tree": "6" * 40,
                        "site_lock_sha256": ja2_manifest["site_lock_sha256"],
                        "tendcf_rev": fx["rev"],
                        "tendcf_tree": fx["tree"],
                        "gate_tools_tendcf_rev": fx["rev"],
                        "plugin_set": {
                            "in_tree": [],
                            "out_of_tree": [],
                            "canonical_digest": "sha256:" + ("6" * 64),
                        },
                        "signer_backend": "ci-env-secret",
                        "signer_path": "job-b-ci",
                        "break_glass": False,
                        "job_a_run_id": "adv-ja-2",
                        "job_b_prime_run_id": "adv-bp-2",
                        "ceremony_marker_id": None,
                    },
                    release_version=2,
                    targets_signers=(fx["kr"]["tg"],),
                    snapshot_signers=(fx["kr"]["sn"],),
                    timestamp_signers=(fx["kr"]["ts"],),
                    now=NOW,
                )

                t2 = NOW + datetime.timedelta(minutes=2)
                snap_current_before_reject = _snapshot_fs(state_dir / "current")
                snap_hwm_before_reject = _snapshot_fs(state_dir / "hwm.json")
                anchor_before_reject = json.loads((anchor_dir / "anchor.json").read_text(encoding="utf-8"))
                snap_home_before_reject = _snapshot_fs(sandbox_home)
                p2 = _DV.propose_release(state_dir, release_source=rel2_dir, allow_same_fs_anchor=True, now=t2)
                rej_rec = _sign_approval_record(
                    fx["owner_seed"],
                    {
                        "schema_version": 11,
                        "record_kind": "per-change",
                        "host": fx["host_key"],
                        "signer": fx["owner_key"],
                        "sig_alg": "ed25519",
                        "baseline_sha256": p2["baseline_sha256"],
                        "proposed_sha256": p2["proposed_sha256"],
                        "nonce": p2["nonce"],
                        "approval_seq": 2,
                        "briefing_sha256": p2["briefing_sha256"],
                        "verdict": "reject",
                        "refused": ["owner rejected v2 in clean rehearsal"],
                        "ceremony_class": p2["ceremony_class"],
                    },
                )
                rej_out = _DV.accept_release(state_dir, release_source=rel2_dir, record_bytes=rej_rec, allow_same_fs_anchor=True, now=t2)
                self.assertEqual(rej_out["status"], "rejected")
                self.assertEqual(_snapshot_fs(state_dir / "current"), snap_current_before_reject)
                self.assertEqual(_snapshot_fs(state_dir / "hwm.json"), snap_hwm_before_reject)
                self.assertEqual(_snapshot_fs(sandbox_home), snap_home_before_reject)
                self.assertEqual(managed_file.read_bytes(), b"version = 1\n")
                # Intended monotonic replay-anchor bookkeeping advances store_generation to persist the rejection.
                anchor_after_reject = json.loads((anchor_dir / "anchor.json").read_text(encoding="utf-8"))
                self.assertGreater(anchor_after_reject["store_generation"], anchor_before_reject["store_generation"])
                doc_after_reject = _DV.doctor_device_state(state_dir, allow_same_fs_anchor=True, now=t2)
                self.assertEqual(doc_after_reject["status"], "ok")
                self.assertEqual(doc_after_reject["findings"], [])
                with self.assertRaises(_DV.DeviceValidateError) as replay_cm:
                    _DV.accept_release(state_dir, release_source=rel2_dir, record_bytes=rej_rec, allow_same_fs_anchor=True, now=t2)
                self.assertEqual(replay_cm.exception.code, "unknown_or_consumed_nonce")

    def test_sibling_checkout_and_private_path_leakage_refused(self) -> None:
        """Refuse `$TENDCF_DIR` override, sibling-checkout path/symlink escapes, and cross-host private leaks."""
        with _rehearsal_tempdir("tendcf-b13-leak-") as ws:
            with _isolated_validator_env(ws):
                rev, tree = _init_clean_git_mirror(ws, ws / "tendcf-mirror")
                policy_sha = _deterministic_policy_tar_sha256(POLICY_DIR)
                _, owner_key = _ephemeral_keypair()
                _, host_key_a = _ephemeral_keypair()
                _, host_key_b = _ephemeral_keypair()

                sandbox_home = ws / "sandbox-home"
                sandbox_home.mkdir(mode=0o755)
                site_dir = ws / "site"
                paths = _write_synthetic_site(
                    site_dir,
                    owner_key=owner_key,
                    policy_sha=policy_sha,
                    host_slug="rehearsal-mac",
                    host_key=host_key_a,
                    user_owner=CUR_USER,
                    user_group=CUR_GROUP,
                    user_home=os.fspath(sandbox_home),
                    tendcf_rev=rev,
                    tendcf_tree=tree,
                )

                # 1. Ambient `$TENDCF_DIR` override pointing at a sibling checkout is refused by Job A.
                sibling_checkout = ws / "sibling-tendcf"
                sibling_checkout.mkdir()
                ja_override_out = ws / "ja-override"
                res_env = _run_compiler(
                    ws,
                    [
                        "release", "compile-fleet",
                        "--site", os.fspath(site_dir),
                        "--fleet", os.fspath(paths["fleet"]),
                        "--site-lock", os.fspath(paths["lock"]),
                        "--output-dir", os.fspath(ja_override_out),
                        "--site-repo", SITE_REPO_URL,
                        "--head-commit", "2" * 40,
                        "--head-tree", "3" * 40,
                        "--job-a-run-id", "leak-env-1",
                    ],
                    extra_env={"TENDCF_DIR": os.fspath(sibling_checkout)},
                    check=False,
                )
                self.assertEqual(res_env.returncode, 1, res_env.stderr)
                self.assertEqual(res_env.stdout, "")
                self.assertIn("REFUSED", res_env.stderr)
                self.assertIn("forbids $TENDCF_DIR override", res_env.stderr)
                self.assertEqual(_snapshot_fs(ja_override_out), {"__root__": ("missing",)})

                # 2. Sibling private checkout symlink & traversal escape inside `user-scope.yml` refused without leaking secret bytes.
                sibling_private = ws / "tendcf-private-sibling"
                sibling_private.mkdir()
                sibling_sentinel = "sibling-private-sentinel"
                sentinel_file = sibling_private / "sentinel.txt"
                sentinel_file.write_text(sibling_sentinel + "\n", encoding="utf-8")

                # 2a. Symlink inside site/blobs pointing to sibling private checkout -> refused cleanly, sentinel never echoed or written.
                blob_path = site_dir / "blobs" / "settings.toml"
                blob_path.unlink()
                blob_path.symlink_to(sentinel_file)
                ja_sym_out = ws / "ja-sym"
                res_sym = _run_compiler(
                    ws,
                    [
                        "release", "compile-fleet",
                        "--site", os.fspath(site_dir),
                        "--fleet", os.fspath(paths["fleet"]),
                        "--site-lock", os.fspath(paths["lock"]),
                        "--output-dir", os.fspath(ja_sym_out),
                        "--site-repo", SITE_REPO_URL,
                        "--head-commit", "2" * 40,
                        "--head-tree", "3" * 40,
                        "--job-a-run-id", "leak-sym-1",
                    ],
                    check=False,
                )
                self.assertEqual(res_sym.returncode, 1, res_sym.stderr)
                self.assertEqual(res_sym.stdout, "")
                self.assertIn("REFUSED: job_a_compile_failed (compile_error)", res_sym.stderr)
                self.assertNotIn(sibling_sentinel, res_sym.stderr + res_sym.stdout)
                self.assertFalse(os.path.lexists(ja_sym_out / "job-a-manifest.json"))
                self.assertEqual(_scan_tree_for_sentinel(ja_sym_out, sibling_sentinel), [])

                # Also confirm standalone `tendcf compile` identifies the exact symlink confinement refusal (not an unrelated crash).
                standalone_sym_goal = ws / "standalone-sym.goal.json"
                res_sym_direct = _run_compiler(
                    ws,
                    [
                        "compile",
                        "--host", "rehearsal-mac",
                        "--platform", "macos",
                        "--supervisor", "launchd",
                        "--host-key", host_key_a,
                        "--device-trust", os.fspath(paths["trust"]),
                        "--site", os.fspath(site_dir),
                        "--user-home", f"primary={CUR_USER}:{CUR_GROUP}:{os.fspath(sandbox_home)}",
                        "-o", os.fspath(standalone_sym_goal),
                    ],
                    check=False,
                )
                self.assertEqual(res_sym_direct.returncode, 1, res_sym_direct.stderr)
                self.assertEqual(res_sym_direct.stdout, "")
                self.assertIn("symlink component", res_sym_direct.stderr.lower())
                self.assertNotIn(sibling_sentinel, res_sym_direct.stderr + res_sym_direct.stdout)
                self.assertFalse(os.path.lexists(standalone_sym_goal))

                # 2b. Relative `../` traversal to sibling private checkout -> refused cleanly, sentinel never echoed or written.
                blob_path.unlink()
                blob_path.write_bytes(b"clean = true\n")
                us_text = (site_dir / "user-scope.yml").read_text(encoding="utf-8")
                (site_dir / "user-scope.yml").write_text(
                    us_text.replace("source: blobs/settings.toml", "source: ../tendcf-private-sibling/sentinel.txt"),
                    encoding="utf-8",
                )
                ja_trav_out = ws / "ja-trav"
                res_trav = _run_compiler(
                    ws,
                    [
                        "release", "compile-fleet",
                        "--site", os.fspath(site_dir),
                        "--fleet", os.fspath(paths["fleet"]),
                        "--site-lock", os.fspath(paths["lock"]),
                        "--output-dir", os.fspath(ja_trav_out),
                        "--site-repo", SITE_REPO_URL,
                        "--head-commit", "2" * 40,
                        "--head-tree", "3" * 40,
                        "--job-a-run-id", "leak-trav-1",
                    ],
                    check=False,
                )
                self.assertEqual(res_trav.returncode, 1, res_trav.stderr)
                self.assertEqual(res_trav.stdout, "")
                self.assertIn("REFUSED: Site Model schema validation failed", res_trav.stderr)
                self.assertIn("site-model#user_scope: /files/0: schema_violation", res_trav.stderr)
                self.assertNotIn(sibling_sentinel, res_trav.stderr + res_trav.stdout)
                self.assertFalse(os.path.lexists(ja_trav_out / "job-a-manifest.json"))
                self.assertEqual(_scan_tree_for_sentinel(ja_trav_out, sibling_sentinel), [])

                # 3. Cross-host private-value leakage inside a v11 blob refused by Gate 4 (`M1`) without echoing or writing secret.
                kr = _make_tuf_keyring(deterministic=False)
                att_signer, att_key = _ephemeral_tuf_signer()
                _, cer_key = _ephemeral_tuf_signer()
                tr_p = ws / "site-trust-root.json"
                tr_p.write_bytes(
                    _TUF.jcs_bytes(
                        {
                            "schema_version": 1,
                            "tendcf": {"url": TENDCF_REPO_URL, "branches": ["master"]},
                            "external_import": {"without_ai": "require-human-ack"},
                            "ceremony_keys": [cer_key],
                            "attestation_keys": [att_key],
                        }
                    )
                )
                tuf_root_p = ws / "tuf-root.json"
                tuf_root_p.write_bytes(kr["root_v1"])

                host_b_secret = "SYNTHETIC-HOST-B-SECRET-TOKEN-4482"
                leaked_blob = f"token = '{host_b_secret}'\n".encode("utf-8")
                site_leak = ws / "site-leak"
                paths_leak = _write_synthetic_site(
                    site_leak,
                    owner_key=owner_key,
                    policy_sha=policy_sha,
                    host_slug="host-a",
                    host_key=host_key_a,
                    user_owner=CUR_USER,
                    user_group=CUR_GROUP,
                    user_home=os.fspath(sandbox_home),
                    tendcf_rev=rev,
                    tendcf_tree=tree,
                    settings_content=leaked_blob,
                )
                # Add a second host `host-b` to fleet.yml (preserving 2-space list indentation under `hosts:`).
                host_b_yaml = (
                    f"  - host: host-b\n"
                    f"    platform: macos\n"
                    f"    supervisor: launchd\n"
                    f'    host_key: "{host_key_b}"\n'
                    f"    device_trust: device-trust.json\n"
                    f"    users:\n"
                    f"      primary:\n"
                    f"        owner: {CUR_USER}\n"
                    f"        group: {CUR_GROUP}\n"
                    f'        home: "{os.fspath(sandbox_home)}"\n'
                )
                (site_leak / "fleet.yml").write_text(
                    (site_leak / "fleet.yml").read_text(encoding="utf-8") + host_b_yaml,
                    encoding="utf-8",
                )
                ja_leak = ws / "ja-cross-leak"
                _run_compiler(
                    ws,
                    [
                        "release", "compile-fleet",
                        "--site", os.fspath(site_leak),
                        "--fleet", os.fspath(paths_leak["fleet"]),
                        "--site-lock", os.fspath(paths_leak["lock"]),
                        "--output-dir", os.fspath(ja_leak),
                        "--site-repo", SITE_REPO_URL,
                        "--head-commit", "2" * 40,
                        "--head-tree", "3" * 40,
                        "--job-a-run-id", "leak-m1-1",
                    ],
                )
                bs_leak = ws / "bs-leak.json"
                bs_leak.write_bytes(
                    _sign_jcs_attestation(
                        {
                            "schema_version": 1,
                            "attestation_kind": "job-b-prime-first-release-bootstrap",
                            "site_repo": SITE_REPO_URL,
                            "head_commit": "2" * 40,
                            "job_b_prime_run_id": "leak-bp-1",
                            "tendcf_url": TENDCF_REPO_URL,
                            "tendcf_branch": "master",
                            "resolved_tendcf_rev": rev,
                            "resolved_tendcf_tree": tree,
                            "resolved_at": _TUF.format_utc_timestamp(NOW - datetime.timedelta(minutes=2)),
                        },
                        att_signer,
                    )
                )
                jbp_leak_out = ws / "jbp-leak"
                cap_stdout = io.StringIO()
                cap_stderr = io.StringIO()
                with (
                    contextlib.redirect_stdout(cap_stdout),
                    contextlib.redirect_stderr(cap_stderr),
                    self.assertRaises(_RP.ReleasePipelineError) as leak_err,
                ):
                    _RP.run_job_b_prime(
                        site_repo=SITE_REPO_URL,
                        base_commit="1" * 40,
                        head_commit="2" * 40,
                        head_tree="3" * 40,
                        job_b_prime_run_id="leak-bp-1",
                        expected_job_a_run_id="leak-m1-1",
                        expected_bootstrap_run_id="leak-bp-1",
                        gate_tools_tendcf_rev=rev,
                        expected_gate_tools_tree=tree,
                        base_trust_root_path=tr_p,
                        trusted_tuf_root_path=tuf_root_p,
                        site_lock_path=paths_leak["lock"],
                        manifest_path=ja_leak / "job-a-manifest.json",
                        artifacts_dir=ja_leak,
                        output_dir=jbp_leak_out,
                        attestation_signer=att_signer,
                        previous_release_version=0,
                        first_release_bootstrap_path=bs_leak,
                        plugins_toml_path=paths_leak["plugins"],
                        pin_repos={"tendcf": ws / "tendcf-mirror"},
                        host_private_values={host_key_a: ["host-a-only-val"], host_key_b: [host_b_secret]},
                        now=NOW,
                    )
                self.assertIn("cross-host isolation failure", str(leak_err.exception))
                self.assertNotIn(host_b_secret, str(leak_err.exception))
                self.assertNotIn(host_b_secret, cap_stdout.getvalue())
                self.assertNotIn(host_b_secret, cap_stderr.getvalue())
                self.assertEqual(_scan_tree_for_sentinel(jbp_leak_out, host_b_secret), [])


# ---------------------------------------------------------------------------
# 4. Reproducibility Across Two Distinct Clean Workspaces
# ---------------------------------------------------------------------------


class TestCleanMachineReproducibility(unittest.TestCase):
    """Compiling twice in two distinct clean temp workspaces yields byte-identical goals, artifacts, and projections."""

    def test_two_clean_workspaces_produce_byte_identical_v11_goals_and_projections(self) -> None:
        _, owner_key = _ephemeral_keypair(bytes([0x71]) * 32)
        _, host_key = _ephemeral_keypair(bytes([0x72]) * 32)
        policy_sha = _deterministic_policy_tar_sha256(POLICY_DIR)
        logical_target_home = "/Users/rehearsal"
        tendcf_rev = "a" * 40
        tendcf_tree = "b" * 40
        settings_bytes = b"mode = 'rehearsal-v1'\n"
        expected_blob_hex = hashlib.sha256(settings_bytes).hexdigest()
        expected_blob_rel = f"targets/blobs/sha256-{expected_blob_hex}"

        outputs: list[dict[str, bytes]] = []
        for label in ("workspace-alpha", "workspace-beta"):
            with _rehearsal_tempdir(f"tendcf-b13-repro-{label}-") as ws:
                with _isolated_validator_env(ws):
                    site_dir = ws / "site"
                    paths = _write_synthetic_site(
                        site_dir,
                        owner_key=owner_key,
                        policy_sha=policy_sha,
                        host_slug="rehearsal-mac",
                        host_key=host_key,
                        user_owner="rehearsal",
                        user_group="staff",
                        user_home=logical_target_home,
                        tendcf_rev=tendcf_rev,
                        tendcf_tree=tendcf_tree,
                        settings_content=settings_bytes,
                    )
                    ja_out = ws / "job-a"
                    _run_compiler(
                        ws,
                        [
                            "release", "compile-fleet",
                            "--site", os.fspath(site_dir),
                            "--fleet", os.fspath(paths["fleet"]),
                            "--site-lock", os.fspath(paths["lock"]),
                            "--output-dir", os.fspath(ja_out),
                            "--site-repo", SITE_REPO_URL,
                            "--head-commit", "c" * 40,
                            "--head-tree", "d" * 40,
                            "--job-a-run-id", "repro-run-1",
                        ],
                    )
                    manifest_bytes = (ja_out / "job-a-manifest.json").read_bytes()
                    manifest = _TUF.parse_canonical_json_bytes(manifest_bytes, label="repro manifest")
                    goal_rel = "targets/rehearsal-mac.goal.json"
                    policy_rel = "targets/policy-tree.tar"
                    goal_bytes = (ja_out / goal_rel).read_bytes()
                    goal_doc = _TUF.parse_canonical_json_bytes(goal_bytes, label="repro goal")
                    self.assertEqual(goal_doc["schema_version"], 11)
                    tree_entries = goal_doc["domains"]["rehearsal-files"]["entries"]["artifact-tree"]
                    self.assertEqual(set(tree_entries.keys()), {"rehearsal-pack"})
                    expected_tree_sha = tree_entries["rehearsal-pack"]["sha256"]
                    expected_tree_rel = f"targets/trees/sha256-{expected_tree_sha.split(':', 1)[1]}.tar"

                    # Independently verify the expected artifact set against both manifest and on-disk files.
                    expected_artifacts = {goal_rel, policy_rel, expected_blob_rel, expected_tree_rel}
                    self.assertEqual(set(manifest["artifacts"].keys()), expected_artifacts)
                    self.assertEqual(manifest["artifacts"][policy_rel]["sha256"], policy_sha)
                    self.assertEqual(manifest["artifacts"][expected_blob_rel]["sha256"], f"sha256:{expected_blob_hex}")

                    def _raise_walk_err(exc: OSError) -> None:
                        raise exc

                    actual_disk_files: set[str] = set()
                    for dirpath, dirnames, filenames in os.walk(ja_out, onerror=_raise_walk_err):
                        dirnames.sort()
                        for dname in dirnames:
                            dpath = Path(dirpath) / dname
                            self.assertFalse(dpath.is_symlink(), f"unexpected dir symlink in Job A output: {dpath}")
                        for fname in sorted(filenames):
                            fpath = Path(dirpath) / fname
                            self.assertFalse(fpath.is_symlink(), f"unexpected symlink in Job A output: {fpath}")
                            actual_disk_files.add(fpath.relative_to(ja_out).as_posix())
                    self.assertEqual(actual_disk_files, {"job-a-manifest.json"} | expected_artifacts)

                    # Independently verify the emitted artifact-tree tar digest and exact fixture members.
                    tree_tar_bytes = (ja_out / expected_tree_rel).read_bytes()
                    self.assertEqual(_TUF.sha256_prefixed(tree_tar_bytes), expected_tree_sha)
                    self.assertEqual(manifest["artifacts"][expected_tree_rel]["sha256"], expected_tree_sha)
                    with tarfile.open(fileobj=io.BytesIO(tree_tar_bytes), mode="r:") as tf:
                        tar_files: dict[str, bytes] = {}
                        for member in tf.getmembers():
                            if member.isfile():
                                extracted = tf.extractfile(member)
                                self.assertIsNotNone(extracted)
                                assert extracted is not None
                                tar_files[member.name.lstrip("./")] = extracted.read()
                    self.assertEqual(
                        tar_files,
                        {
                            "bin/check.sh": b"#!/bin/sh\necho rehearsal-ok\n",
                            "skills/demo/SKILL.md": b"# Rehearsal Skill v1\n",
                        },
                    )

                    proj_bytes = _project_v11_goal(goal_doc, staged_root="/var/db/tendcf")
                    self.assertEqual(_PROJECTOR.validate_projection(proj_bytes, schema_version=11), [])

                    captured: dict[str, bytes] = {"projection": proj_bytes}
                    for rel_file in sorted(actual_disk_files):
                        captured[rel_file] = (ja_out / rel_file).read_bytes()
                    outputs.append(captured)

        self.assertEqual(set(outputs[0].keys()), set(outputs[1].keys()))
        for key in sorted(outputs[0].keys()):
            self.assertEqual(outputs[0][key], outputs[1][key], f"non-deterministic artifact bytes for {key}")


if __name__ == "__main__":
    unittest.main()
