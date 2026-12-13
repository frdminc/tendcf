"""Job A release-compilation runner and deterministic policy-tree packager (Step 6e).

Implements the untrusted, zero-secret compile half of the two-job release split
(`docs/architecture/change-process.md` §3/§6, `docs/architecture/plugin-layout.md` §4):
  - Runs strictly in release mode (refuses `--override-input`, `--tendcf`, and `$TENDCF_DIR`).
  - Compiles every host declared in the site's fleet manifest using pinned inputs only.
  - Packages `policy/` into a deterministic, bit-for-bit reproducible POSIX ustar tarball
    (`targets/policy-tree.tar`, `mtime=0`, `uid=0`, `gid=0`, sorted POSIX paths, refusing
    symlinks and non-regular files).
  - Emits canonical RFC 8785 JCS `targets/<slug>.goal.json` files and unsigned
    `job-a-manifest.json` conforming to `schema/job-a-manifest.schema.json`.
  - Holds ZERO signing keys, computes ZERO reviewed preview diffs, and signs NOTHING.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785
import yaml

from .compile import SUPERVISORS, CompileError, HostSpec, compile_host
from .input_cache import InputCacheError, assert_isolated_input_cache_path
from .lockfile import LockfileError, load_site_lock, open_trusted_dir_fd, read_regular_file_from_dir_fd
from .plugins import PluginError, in_tree_tendcf_for_file, load_plugin
from .sitemodel import SITE_FILES, Document, Schemas, SiteModel, SiteModelError, validate_site_model
from .user_scope import (
    MAX_RELEASE_V11_TOTAL_BYTES,
    HostUser,
    PinnedOutputDir,
    ReleaseV11Budget,
    UserScopeError,
    atomic_write_rel_nofollow,
    parse_host_users_mapping,
)

GIT_HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
TARGET_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ED25519_KEY_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
DEFAULT_NIX_ENTRY = "site.nix"


class ReleaseJobAError(ValueError):
    """Job A release compilation or deterministic packaging failed closed."""


@dataclass(frozen=True)
class FleetHostEntry:
    host: str
    platform: str
    supervisor: str
    host_key: str
    device_trust_relpath: str
    target_slug: str
    users: Mapping[str, HostUser] = field(default_factory=dict)


def _validate_confined_relpath(raw_path: Any, *, label: str) -> str:
    if not isinstance(raw_path, str) or not raw_path or raw_path.startswith("/") or "\\" in raw_path or "\x00" in raw_path:
        raise ReleaseJobAError(f"REFUSED: {label} must be a relative POSIX path confined inside site_dir (got {raw_path!r})")
    parts = raw_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ReleaseJobAError(f"REFUSED: {label} contains forbidden path traversal segment ({raw_path!r})")
    return "/".join(parts)


def _read_regular_file_pinned(root_dir: Path, relpath: str, *, max_bytes: int, label: str) -> bytes:
    """Read a regular non-symlink file strictly under `root_dir` via step-by-step pinned `O_NOFOLLOW` dir-fds (`M2`)."""
    clean_rel = _validate_confined_relpath(relpath, label=label)
    parts = clean_rel.split("/")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cur_fd = os.open(os.fspath(root_dir), dir_flags)
    except OSError as exc:
        raise ReleaseJobAError(f"REFUSED: cannot safely open root directory {root_dir} for {label}: {exc}") from exc
    try:
        for part in parts[:-1]:
            nxt = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        file_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ReleaseJobAError(f"REFUSED: {label} ({clean_rel}) must be a regular file")
            if st.st_size > max_bytes:
                raise ReleaseJobAError(f"REFUSED: {label} ({clean_rel}) exceeds maximum {max_bytes} bytes")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(file_fd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise ReleaseJobAError(f"REFUSED: {label} ({clean_rel}) exceeded {max_bytes} bytes while reading")
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(file_fd)
    except ReleaseJobAError:
        raise
    except OSError as exc:
        raise ReleaseJobAError(f"REFUSED: cannot safely read {label} ({clean_rel}) under {root_dir}: {exc}") from exc
    finally:
        os.close(cur_fd)


def _build_deterministic_policy_tar_bytes(policy_dir: Path) -> bytes:
    """Package `policy_dir` into deterministic ustar tarball bytes via pinned dir-fds (`M2`)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(os.fspath(policy_dir), dir_flags)
    except OSError as exc:
        raise ReleaseJobAError(f"REFUSED: cannot safely open policy directory {policy_dir}: {exc}") from exc

    # Collect (posix_rel, is_dir, mode, bytes_or_none) strictly through pinned dir-fds.
    entries: list[tuple[str, bool, int, bytes | None]] = []

    def _walk_fd(dir_fd: int, rel_prefix: str) -> None:
        names = sorted(os.listdir(dir_fd))
        for name in names:
            if name in (".", "..") or "\x00" in name or "/" in name:
                raise ReleaseJobAError(f"REFUSED: unsafe filename {name!r} under policy/")
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise ReleaseJobAError(f"REFUSED: symlink forbidden inside policy/: {rel}")
            if stat.S_ISDIR(st.st_mode):
                entries.append((rel, True, 0o755, None))
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                except OSError as exc:
                    raise ReleaseJobAError(f"REFUSED: cannot safely open policy subdir {rel}: {exc}") from exc
                try:
                    _walk_fd(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                try:
                    file_fd = os.open(name, file_flags, dir_fd=dir_fd)
                except OSError as exc:
                    raise ReleaseJobAError(f"REFUSED: cannot safely open policy file {rel}: {exc}") from exc
                try:
                    fst = os.fstat(file_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise ReleaseJobAError(f"REFUSED: {rel} changed to non-regular file during tar")
                    mode = 0o755 if (fst.st_mode & 0o111) else 0o644
                    chunks: list[bytes] = []
                    while True:
                        chunk = os.read(file_fd, 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    data = b"".join(chunks)
                finally:
                    os.close(file_fd)
                entries.append((rel, False, mode, data))
            else:
                raise ReleaseJobAError(f"REFUSED: non-regular entry forbidden inside policy/: {rel}")

    try:
        _walk_fd(root_fd, "")
    finally:
        os.close(root_fd)

    if not any(not is_dir for _, is_dir, _, _ in entries):
        raise ReleaseJobAError(f"REFUSED: policy directory {policy_dir} contains no regular files")

    entries.sort(key=lambda item: item[0])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for rel, is_dir, mode, data in entries:
            arcname = f"policy/{rel}"
            info = tarfile.TarInfo(name=arcname)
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

    return buf.getvalue()


def build_deterministic_policy_tar(policy_dir: Path, out_path: Path) -> tuple[int, str]:
    """Package `policy_dir` into a deterministic ustar tarball (`targets/policy-tree.tar`) via pinned dir-fds (`M2`)."""
    tar_bytes = _build_deterministic_policy_tar_bytes(policy_dir)
    try:
        atomic_write_rel_nofollow(out_path.parent, out_path.name, tar_bytes, mode=0o644)
    except OSError as exc:
        raise ReleaseJobAError(f"REFUSED: cannot safely write policy tarball {out_path}: {exc}") from exc
    return len(tar_bytes), "sha256:" + hashlib.sha256(tar_bytes).hexdigest()


def load_fleet_manifest(path: Path) -> tuple[FleetHostEntry, ...]:
    """Load fleet host specification JSON/YAML (`hosts: [{host, platform, supervisor, host_key, device_trust, target_slug?}]`)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ReleaseJobAError(f"REFUSED: cannot read fleet manifest {path}: {exc}") from exc
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ReleaseJobAError(f"REFUSED: cannot parse fleet manifest {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("hosts"), list) or not doc["hosts"]:
        raise ReleaseJobAError("REFUSED: fleet manifest must contain a non-empty 'hosts' list")

    _base_dir = path.resolve().parent
    entries: list[FleetHostEntry] = []
    seen_hosts: set[str] = set()
    seen_keys: set[str] = set()
    seen_slugs: set[str] = set()
    for idx, item in enumerate(doc["hosts"]):
        if not isinstance(item, dict):
            raise ReleaseJobAError(f"REFUSED: fleet.hosts[{idx}] must be an object")
        host = item.get("host")
        platform = item.get("platform")
        supervisor = item.get("supervisor")
        host_key = item.get("host_key")
        trust_raw = item.get("device_trust")
        slug_raw = item.get("target_slug")
        if not isinstance(host, str) or not host:
            raise ReleaseJobAError(f"REFUSED: fleet.hosts[{idx}].host invalid")
        if not isinstance(platform, str) or not platform:
            raise ReleaseJobAError(f"REFUSED: fleet.hosts[{idx}].platform invalid")
        if supervisor not in SUPERVISORS:
            raise ReleaseJobAError(f"REFUSED: fleet.hosts[{idx}].supervisor {supervisor!r} unsupported")
        if not isinstance(host_key, str) or not ED25519_KEY_RE.match(host_key):
            raise ReleaseJobAError(f"REFUSED: fleet.hosts[{idx}].host_key must match ed25519:<64hex>")
        trust_rel = _validate_confined_relpath(trust_raw, label=f"fleet.hosts[{idx}].device_trust")
        slug = slug_raw if isinstance(slug_raw, str) and slug_raw else host
        if not TARGET_SLUG_RE.match(slug):
            raise ReleaseJobAError(f"REFUSED: fleet.hosts[{idx}] invalid target_slug {slug!r}")
        if host in seen_hosts or host_key in seen_keys or slug in seen_slugs:
            raise ReleaseJobAError(
                f"REFUSED: fleet manifest duplicate host/host_key/target_slug ({host!r}, {slug!r})"
            )
        seen_hosts.add(host)
        seen_keys.add(host_key)
        seen_slugs.add(slug)
        try:
            host_users = parse_host_users_mapping(
                item.get("users"), label=f"fleet.hosts[{idx}] ({host!r})"
            )
        except UserScopeError as exc:
            raise ReleaseJobAError(f"REFUSED: {exc}") from exc
        entries.append(
            FleetHostEntry(
                host=host,
                platform=platform,
                supervisor=supervisor,
                host_key=host_key,
                device_trust_relpath=trust_rel,
                target_slug=slug,
                users=host_users,
            )
        )
    entries.sort(key=lambda e: e.target_slug)
    return tuple(entries)


def _exception_chain(exc: BaseException | None) -> list[BaseException]:
    """`exc` plus its `__cause__`/`__context__` ancestors (bounded, cycle-safe)."""
    chain: list[BaseException] = []
    while exc is not None and exc not in chain and len(chain) < 8:
        chain.append(exc)
        exc = exc.__cause__ or exc.__context__
    return chain


def _site_dir_failure_reason(site_dir: Path, exc: BaseException | None = None) -> str:
    """Classify why `site_dir` could not be opened (`L6`).

    Reads only exception classes and `lstat` results; returns a fixed opaque
    sub-reason, never the path or any exception text.
    """
    if any(isinstance(e, PermissionError) for e in _exception_chain(exc)):
        return "permission_denied"
    try:
        st = os.lstat(site_dir)
    except FileNotFoundError:
        return "missing_site_dir"
    except PermissionError:
        return "permission_denied"
    except OSError:
        return "os_error"
    if stat.S_ISLNK(st.st_mode):
        return "symlink_site_dir"
    if not stat.S_ISDIR(st.st_mode):
        return "site_dir_not_directory"
    return "site_dir_open_failed"


def _load_failure_reason(exc: BaseException) -> str:
    """Fixed opaque sub-reason for a Site Model load failure after the dir opened (`L6`).

    Reads only the exception class, never its text (which can carry private
    paths or input bytes).
    """
    if isinstance(exc, PluginError):
        return "plugin_load_failed"
    if isinstance(exc, LockfileError):
        return "lockfile_error"
    if isinstance(exc, SiteModelError):
        return "site_model_error"
    if isinstance(exc, OSError):
        return "os_error"
    return "load_failed"


def _compile_failure_reason(exc: BaseException) -> str:
    """Fixed opaque `L6` reason for a per-host compile-stage failure.

    The whole `__cause__`/`__context__` chain is classified by class and, for
    the v11 aggregate budget only, by the fixed phrase tendcf itself raises
    (`compile_host` flattens that error into a `CompileError` message). Messages
    are inspected, never echoed.
    """
    chain = _exception_chain(exc)
    # `CompileError` carries only message strings (no chained cause), so the v11
    # budget phrase is matched in every link; a recipe that forges the phrase can
    # only pick between two fixed reason codes.
    if any("aggregate v11 content size" in str(err) for err in chain):
        return "v11_budget_exceeded"
    if any(isinstance(err, UserScopeError) for err in chain):
        return "user_scope_error"
    if any(isinstance(err, InputCacheError) for err in chain):
        return "input_cache_error"
    if any(isinstance(err, LockfileError) for err in chain):
        return "lockfile_error"
    if any(isinstance(err, SiteModelError) for err in chain):
        return "site_model_error"
    if any(isinstance(err, CompileError) for err in chain):
        return "compile_error"
    return "value_error"


def _load_yaml_site_model(site_resolved: Path, site_fd: int, tendcf_root: Path) -> SiteModel:
    yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=tendcf_root)
    us_doc = None
    site_entries = os.listdir(site_fd)
    if "user-scope.yml" in site_entries:
        us_path = site_resolved / "user-scope.yml"
        us_raw = read_regular_file_from_dir_fd(
            site_fd,
            "user-scope.yml",
            display_path=us_path,
            label="Site Model user-scope.yml",
            max_bytes=None,
        )
        us_doc = yaml_plugin.load_document_bytes(us_path, us_raw)
    else:
        for dent in site_entries:
            if dent.lower() == "user-scope.yml":
                # L6: neither the private site path nor the found name is echoed.
                raise ReleaseJobAError("REFUSED: yaml_site_model_load_failed (user_scope_wrong_casing)")
    return SiteModel(
        services=yaml_plugin.load_document(site_resolved / "services.yml"),
        roles=yaml_plugin.load_document(site_resolved / "roles.yml"),
        launchd_writers=yaml_plugin.load_document(site_resolved / "launchd-writers.yml"),
        user_scope=us_doc,
        user_scope_root=site_resolved,
        user_scope_dir_fd=site_fd,
    )


def _load_nix_site_model(
    site_dir: Path,
    site_fd: int,
    tendcf_root: Path,
    nix_entry: str | Path,
    nix_instantiate: str | Path,
) -> SiteModel:
    try:
        relpath = _validate_confined_relpath(
            str(nix_entry) if isinstance(nix_entry, Path) else nix_entry, label="--nix-entry"
        )
    except ReleaseJobAError:
        raise ReleaseJobAError("REFUSED: nix_entry_invalid") from None
    entry = site_dir / relpath
    plugin = load_plugin("frontend", "nix", tendcf_root=tendcf_root)
    try:
        value = plugin.eval_nix_file(entry, recipe_dir=site_dir, nix_instantiate=nix_instantiate)
    except plugin.NixEvalError as exc:
        # L6: evaluator diagnostics can contain private paths or input bytes.
        status = f" (exit {exc.returncode})" if exc.returncode is not None else ""
        raise ReleaseJobAError(f"REFUSED: {exc.code}{status}") from None

    # Evaluator stdout can also contain private input bytes, including in keys.
    if not isinstance(value, dict):
        raise ReleaseJobAError("REFUSED: nix_site_model_invalid (expected_object)")
    if SITE_FILES.keys() - value.keys():
        raise ReleaseJobAError("REFUSED: nix_site_model_invalid (missing_sections)")
    if value.keys() - (SITE_FILES.keys() | {"user_scope"}):
        raise ReleaseJobAError("REFUSED: nix_site_model_invalid (unknown_sections)")

    documents = {}
    for section, data in value.items():
        if not isinstance(data, dict):
            raise ReleaseJobAError("REFUSED: nix_site_model_invalid (expected_section_object)")
        # Evaluation supplies no source positions. Use a relative section label
        # for diagnostics and the explicit user_scope_root for content reads.
        documents[section] = Document(path=Path(f"{relpath}#{section}"), data=data)
    return SiteModel(**documents, user_scope_root=site_dir, user_scope_dir_fd=site_fd)


def compile_fleet_job_a(
    *,
    site_dir: Path,
    fleet_manifest_path: Path,
    site_lock_path: Path,
    output_dir: Path,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str,
    input_cache_dir: Path | None = None,
    max_v11_total_bytes: int = MAX_RELEASE_V11_TOTAL_BYTES,
    frontend: str = "yaml",
    nix_entry: str | Path = DEFAULT_NIX_ENTRY,
    nix_instantiate: str | Path | None = None,
) -> dict[str, Any]:
    """Run release-mode Job A fleet compilation and emit `targets/*` + canonical `job-a-manifest.json`."""
    try:
        v11_budget = ReleaseV11Budget(max_v11_total_bytes)
    except UserScopeError as exc:
        raise ReleaseJobAError(f"REFUSED: {exc}") from exc
    if frontend not in ("yaml", "nix"):
        raise ReleaseJobAError(f"REFUSED: unsupported Job A frontend {frontend!r}")
    if frontend == "nix" and nix_instantiate is None:
        raise ReleaseJobAError("REFUSED: --frontend nix requires an explicit --nix-instantiate")
    if frontend == "yaml" and (nix_instantiate is not None or str(nix_entry) != DEFAULT_NIX_ENTRY):
        raise ReleaseJobAError("REFUSED: --nix-instantiate and custom --nix-entry require --frontend nix")
    if "TENDCF_DIR" in os.environ:
        raise ReleaseJobAError(
            "REFUSED: Job A release compilation forbids $TENDCF_DIR override (D46 Activation step 7 / F9)"
        )
    if not site_repo.startswith("https://"):
        raise ReleaseJobAError(f"REFUSED: --site-repo must be an https:// URL (got {site_repo!r})")
    if not GIT_HASH_RE.match(head_commit) or not GIT_HASH_RE.match(head_tree):
        raise ReleaseJobAError("REFUSED: --head-commit and --head-tree must be 40- or 64-hex git hashes")
    if not RUN_ID_RE.match(job_a_run_id):
        raise ReleaseJobAError(f"REFUSED: invalid --job-a-run-id {job_a_run_id!r}")

    tendcf_root = in_tree_tendcf_for_file(__file__)
    if tendcf_root is None:
        raise ReleaseJobAError("REFUSED: Job A must run from an in-tree tendcf checkout containing schema/ and policy/")
    try:
        schemas = Schemas(tendcf_root / "schema")
    except SiteModelError as exc:
        raise ReleaseJobAError(f"REFUSED: cannot load schemas from {tendcf_root / 'schema'}: {exc}") from exc

    try:
        site_lock_raw = site_lock_path.read_bytes()
        site_lock = load_site_lock(site_lock_path, schemas=schemas)
    except (OSError, LockfileError) as exc:
        raise ReleaseJobAError(f"REFUSED: cannot load canonical site.lock: {exc}") from exc
    if "tendcf" not in site_lock.inputs:
        raise ReleaseJobAError("REFUSED: site.lock missing required 'tendcf' pin")
    site_lock_sha256 = "sha256:" + hashlib.sha256(site_lock_raw).hexdigest()
    tendcf_pin = site_lock.inputs["tendcf"]

    if input_cache_dir is not None:
        try:
            assert_isolated_input_cache_path(input_cache_dir)
        except InputCacheError as exc:
            raise ReleaseJobAError(f"REFUSED: invalid --input-cache: {exc}") from exc

    site_fd: int | None = None
    try:
        load_code = f"{frontend}_site_model_load_failed"
        try:
            site_fd, site_resolved = open_trusted_dir_fd(
                site_dir, label="Job A site_dir", nofollow=(frontend == "nix")
            )
        except (PluginError, SiteModelError, LockfileError, OSError) as open_exc:
            raise ReleaseJobAError(
                f"REFUSED: {load_code} ({_site_dir_failure_reason(site_dir, open_exc)})"
            ) from None
        try:
            if frontend == "nix":
                model = _load_nix_site_model(
                    site_resolved, site_fd, tendcf_root, nix_entry, nix_instantiate
                )
            else:
                model = _load_yaml_site_model(site_resolved, site_fd, tendcf_root)
        except (PluginError, SiteModelError, LockfileError, OSError) as exc:
            # L6: these can carry private paths or recipe bytes; emit a fixed sub-reason.
            raise ReleaseJobAError(f"REFUSED: {load_code} ({_load_failure_reason(exc)})") from None

        problems = validate_site_model(model, schemas, opaque=True)
        if problems:
            raise ReleaseJobAError(f"REFUSED: Site Model schema validation failed: {'; '.join(problems[:5])}")

        fleet = load_fleet_manifest(fleet_manifest_path)

        artifacts: dict[str, dict[str, Any]] = {}
        try:
            with PinnedOutputDir(output_dir) as pinned_out:
                for entry in fleet:
                    try:
                        trust_bytes = _read_regular_file_pinned(
                            site_dir,
                            entry.device_trust_relpath,
                            max_bytes=1024 * 1024,
                            label=f"device_trust for host {entry.host!r}",
                        )
                        trust_doc = json.loads(trust_bytes.decode("utf-8"))
                    except Exception:  # noqa: BLE001
                        # L6: read errors carry private paths and the raw host name; decode
                        # and parse errors can echo private bytes. Name only the validated slug.
                        raise ReleaseJobAError(
                            f"REFUSED: device_trust_invalid (host={entry.target_slug})"
                        ) from None
                    host_spec = HostSpec(
                        name=entry.host,
                        platform=entry.platform,
                        supervisor=entry.supervisor,
                        key=entry.host_key,
                        device_trust=trust_doc,
                        users=entry.users,
                    )
                    try:
                        result = compile_host(
                            model,
                            host_spec,
                            schemas,
                            overrides=None,
                            tendcf_root=tendcf_root,
                            site_lock=site_lock,
                            input_cache=input_cache_dir,
                            nofollow_input_cache=True,
                            v11_budget=v11_budget,
                        )
                        result.assert_releasable()
                    except (CompileError, SiteModelError, LockfileError, InputCacheError, ValueError) as exc:
                        # L6: compile exceptions can carry recipe-derived names, paths and
                        # values. Emit a fixed reason plus the validated target slug only.
                        raise ReleaseJobAError(
                            f"REFUSED: job_a_compile_failed ({_compile_failure_reason(exc)}) "
                            f"host={entry.target_slug}"
                        ) from None

                    goal_bytes = result.canonical
                    rel_path = f"targets/{entry.target_slug}.goal.json"
                    try:
                        pinned_out.write_rel(rel_path, goal_bytes, mode=0o644)
                    except OSError as exc:
                        raise ReleaseJobAError(
                            f"REFUSED: cannot safely write {rel_path} under {output_dir}: {exc}"
                        ) from exc
                    artifacts[rel_path] = {
                        "length": len(goal_bytes),
                        "sha256": "sha256:" + hashlib.sha256(goal_bytes).hexdigest(),
                    }
                    for content_rel, content_bytes in (
                        *sorted(result.blobs.items()),
                        *sorted(result.trees.items()),
                    ):
                        c_len = len(content_bytes)
                        c_sha = "sha256:" + hashlib.sha256(content_bytes).hexdigest()
                        try:
                            pinned_out.write_rel(content_rel, content_bytes, mode=0o644)
                        except OSError as exc:
                            raise ReleaseJobAError(
                                f"REFUSED: cannot safely write {content_rel} under {output_dir}: {exc}"
                            ) from exc
                        artifacts[content_rel] = {
                            "length": c_len,
                            "sha256": c_sha,
                        }

                # Package deterministic policy-tree.tar from verified in-tree policy/.
                policy_bytes = _build_deterministic_policy_tar_bytes(tendcf_root / "policy")
                try:
                    pinned_out.write_rel("targets/policy-tree.tar", policy_bytes, mode=0o644)
                except OSError as exc:
                    raise ReleaseJobAError(
                        f"REFUSED: cannot safely write targets/policy-tree.tar under {output_dir}: {exc}"
                    ) from exc
                policy_len = len(policy_bytes)
                policy_sha = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()
                artifacts["targets/policy-tree.tar"] = {
                    "length": policy_len,
                    "sha256": policy_sha,
                }

                manifest = {
                    "schema_version": 1,
                    "artifact_kind": "job-a-manifest",
                    "site_repo": site_repo,
                    "head_commit": head_commit,
                    "head_tree": head_tree,
                    "job_a_run_id": job_a_run_id,
                    "site_lock_sha256": site_lock_sha256,
                    "tendcf_rev": tendcf_pin.rev,
                    "tendcf_tree": tendcf_pin.tree,
                    "artifacts": artifacts,
                }
                manifest_bytes = rfc8785.dumps(manifest)
                try:
                    pinned_out.verify_root_unchanged()
                    pinned_out.write_rel("job-a-manifest.json", manifest_bytes, mode=0o644)
                    pinned_out.verify_root_unchanged()
                except OSError as exc:
                    raise ReleaseJobAError(
                        f"REFUSED: cannot safely finalize job-a-manifest.json under {output_dir}: {exc}"
                    ) from exc
        except OSError as exc:
            raise ReleaseJobAError(
                f"REFUSED: cannot safely open output directory {output_dir}: {exc}"
            ) from exc
    finally:
        if site_fd is not None:
            os.close(site_fd)

    return manifest


def cmd_release_compile_fleet(args: argparse.Namespace) -> int:
    try:
        manifest = compile_fleet_job_a(
            site_dir=Path(args.site),
            fleet_manifest_path=Path(args.fleet),
            site_lock_path=Path(args.site_lock),
            output_dir=Path(args.output_dir),
            site_repo=args.site_repo,
            head_commit=args.head_commit,
            head_tree=args.head_tree,
            job_a_run_id=args.job_a_run_id,
            input_cache_dir=Path(args.input_cache) if args.input_cache else None,
            frontend=args.frontend,
            nix_entry=args.nix_entry,
            nix_instantiate=args.nix_instantiate,
        )
    except ReleaseJobAError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1

    if args.as_json:
        sys.stdout.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(
            f"release compile-fleet: OK ({len(manifest['artifacts'])} artifact(s) written to {args.output_dir})\n"
        )
    return 0


def register_release_subparser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    rel = subparsers.add_parser(
        "release",
        help="Job A throwaway release compilation (zero secrets, zero signing)",
    )
    rel_sub = rel.add_subparsers(dest="release_cmd", required=True)

    cf = rel_sub.add_parser(
        "compile-fleet",
        help="Compile all fleet hosts in strict release mode and emit targets/* + job-a-manifest.json",
    )
    _configure_compile_fleet_parser(cf)


def register_release_job_a_subparser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser("release-job-a", help="Compile all fleet hosts in strict release mode")
    _configure_compile_fleet_parser(parser)


def _configure_compile_fleet_parser(cf: argparse.ArgumentParser) -> None:
    cf.add_argument("--site", required=True, help="Site-private directory holding the Site Model inputs")
    cf.add_argument("--frontend", choices=("yaml", "nix"), default="yaml", help="Site Model frontend (default: yaml)")
    cf.add_argument("--nix-entry", default=DEFAULT_NIX_ENTRY, help="Nix entry path relative to --site (default: site.nix)")
    cf.add_argument("--nix-instantiate", help="Absolute path to the pinned executable (required for --frontend nix)")
    cf.add_argument("--fleet", required=True, help="Fleet manifest YAML/JSON listing hosts to compile")
    cf.add_argument("--site-lock", dest="site_lock", required=True, help="Canonical site.lock path")
    cf.add_argument("--output-dir", dest="output_dir", required=True, help="Output directory for targets/ and job-a-manifest.json")
    cf.add_argument("--site-repo", dest="site_repo", required=True, help="Canonical HTTPS URL of site-private repo")
    cf.add_argument("--head-commit", dest="head_commit", required=True, help="Git commit hash being compiled")
    cf.add_argument("--head-tree", dest="head_tree", required=True, help="Git tree hash being compiled")
    cf.add_argument("--job-a-run-id", dest="job_a_run_id", required=True, help="CI run identifier for Job A")
    cf.add_argument("--input-cache", dest="input_cache", default=None, help="Offline verified input cache directory")
    cf.add_argument("--json", action="store_true", dest="as_json", help="Emit job-a-manifest JSON to stdout")
    cf.set_defaults(func=cmd_release_compile_fleet)
