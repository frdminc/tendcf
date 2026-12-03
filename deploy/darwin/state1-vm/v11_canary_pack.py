#!/usr/bin/env python3
"""Host-side Schema v11 user-scope canary release builder and signer (frdminc/tendcf#156 PR D).

Pure-stdlib module (compatible with `python3 -I`) used by `state1_vm.py check --v11-user-scope`.

Security boundary:
  - Generates fresh ephemeral Ed25519 keypairs via OpenSSL 3+ inside a host-only `0700`
    temporary directory (`root1`, `root2`, `root3`, `targets`, `snapshot`, `timestamp`,
    `host`, `owner`).
  - Compiles three real Schema v11 releases from real `user-scope.yml` Site Models via
    `tendcf release compile-fleet` (Job A, zero signing keys) and signs them with
    `tools/tuf_release.py` (`OpenSSLEd25519Signer`, 2-of-3 offline root, monotonic release
    versions 1 -> 2 -> 3).
  - Packages ONLY the 6 pure-stdlib device tools, `root.json` (public keys only), and
    `releases/rel{1,2,3}/` into the guest stage tarball. Private PEM keys NEVER leave
    the host directory and NEVER enter the guest.
  - Signs per-change owner approval records on the host (`sign_approval_record`) after
    reading back each `propose` briefing hash and single-use nonce from the guest.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
POLICY_DIR = REPO_ROOT / "policy"
COMPILER_DIR = REPO_ROOT / "compiler"

V11_DEVICE_TOOLS: tuple[str, ...] = (
    "tendcf_validate.py",
    "v11_device_stage4.py",
    "v11_contract.py",
    "approval_enforce.py",
    "tuf_release.py",
    "projector.py",
)

CANARY_HOST_ID = "canary-mac"
CANARY_USER = "admin"
CANARY_GROUP = "staff"
CANARY_HOME = "/Users/admin"
CANARY_STATE_DIR = f"{CANARY_HOME}/.local/state/tendcf-v11-canary"
CANARY_ANCHOR_PATH = f"{CANARY_HOME}/.local/state/tendcf-v11-canary-anchor.json"
CANARY_DEV_SKILL_DIR = f"{CANARY_HOME}/dev-local-skill"

CANARY_LEGACY_LINK = f"{CANARY_HOME}/.claude/skills/legacy-old"
CANARY_UNMANAGED_FILE = f"{CANARY_HOME}/.claude/skills/unmanaged-note.txt"
CANARY_UNMANAGED_BYTES = b"unmanaged regular file preserved across G-6 tombstone\n"
CANARY_PASEO_LINK = f"{CANARY_HOME}/.claude/skills/paseo-demo"

CANARY_FILE_PATH = f"{CANARY_HOME}/.local/libexec/ade/mcp-lazy"
CANARY_FILE_V1_BYTES = b"#!/bin/sh\necho mcp-lazy-v1\n"
CANARY_FILE_V2_BYTES = b"#!/bin/sh\necho mcp-lazy-v2\n"
CANARY_SKILL_STEPS = f"{CANARY_HOME}/.claude/skills/steps"
CANARY_SKILL_LOOSE = f"{CANARY_HOME}/.claude/skills/loose"
CANARY_SKILL_DEV = f"{CANARY_HOME}/.claude/skills/dev-local"
CANARY_ROGUE_LINK = f"{CANARY_HOME}/.claude/skills/rogue-gen-link"
CANARY_TREE_STEPS_V1 = b"# steps skill v1\n"
CANARY_TREE_STEPS_V2 = b"# steps skill v2\n"
CANARY_TREE_LOOSE_V1 = b"# loose skill v1\n"

_SITE_REPO = "https://github.com/frdminc/tendcf-canary-site.git"
_AGENT_SHA = "sha256:" + "cc" * 32


class V11CanaryPackError(RuntimeError):
    """Host-side Schema v11 canary pack generation or signing failed."""


def _load_tool_module(module_name: str, filename: str) -> Any:
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    tool_path = TOOLS_DIR / filename
    if not tool_path.is_file():
        raise V11CanaryPackError(f"missing device tool {tool_path}")
    spec = importlib.util.spec_from_file_location(module_name, tool_path)
    if spec is None or spec.loader is None:
        raise V11CanaryPackError(f"unable to load device tool {tool_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return mod


def build_deterministic_policy_tar_bytes(policy_dir: Path = POLICY_DIR) -> bytes:
    """Compute exact deterministic USTAR bytes for `policy/`, matching `release_job_a.py`."""
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(os.fspath(policy_dir), dir_flags)
    except OSError as exc:
        raise V11CanaryPackError(f"cannot open policy dir {policy_dir}: {exc}") from exc

    entries: list[tuple[str, bool, int, bytes | None]] = []

    def _walk(dir_fd: int, prefix: str) -> None:
        for name in sorted(os.listdir(dir_fd)):
            if name in (".", "..") or "\x00" in name or "/" in name:
                raise V11CanaryPackError(f"unsafe filename in policy/: {name!r}")
            rel = f"{prefix}/{name}" if prefix else name
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise V11CanaryPackError(f"symlink forbidden inside policy/: {rel}")
            if stat.S_ISDIR(st.st_mode):
                entries.append((rel, True, 0o755, None))
                sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                try:
                    _walk(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                file_fd = os.open(name, file_flags, dir_fd=dir_fd)
                try:
                    fst = os.fstat(file_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise V11CanaryPackError(f"policy entry {rel} changed during read")
                    mode = 0o755 if (fst.st_mode & 0o111) else 0o644
                    chunks: list[bytes] = []
                    while True:
                        chunk = os.read(file_fd, 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    entries.append((rel, False, mode, b"".join(chunks)))
                finally:
                    os.close(file_fd)
            else:
                raise V11CanaryPackError(f"non-regular entry in policy/: {rel}")

    try:
        _walk(root_fd, "")
    finally:
        os.close(root_fd)

    if not any(not is_dir for _, is_dir, _, _ in entries):
        raise V11CanaryPackError(f"policy dir {policy_dir} has no regular files")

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
    return buf.getvalue()


def _generate_ed25519_pem(openssl_bin: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(
        os.fspath(dest),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    os.close(fd)
    res = subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", os.fspath(dest)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if res.returncode != 0:
        raise V11CanaryPackError(
            f"openssl genpkey ED25519 failed (rc {res.returncode}): {(res.stderr or res.stdout).strip()}"
        )
    os.chmod(dest, 0o600)


def _device_trust_doc(*, owner_key: str, policy_sha: str) -> dict[str, Any]:
    return {
        "coverage": "comprehensive",
        "entries": {
            "policy-tree": {"tree": {"state": "present", "sha256": policy_sha}},
            "trust-policy": {
                "consent": {
                    "state": "present",
                    "tier": "operator",
                    "local_yes_required": False,
                }
            },
            "agent": {
                "tendcf-agent": {
                    "state": "present",
                    "version": "2026-12-03.1",
                    "sha256": _AGENT_SHA,
                }
            },
            "advisor-key": {
                owner_key: {"state": "present", "role": "owner"},
            },
            "supervisor": {
                "host": {"state": "present", "name": "launchd"},
            },
        },
    }


def _write_base_site(
    site_dir: Path,
    *,
    owner_key: str,
    host_key: str,
    policy_sha: str,
    user_scope_yaml: str,
) -> tuple[Path, Path]:
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "services.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 4
            domains:
              macos-launchd:
                description: Launchd services
            bundles:
              base:
                description: Base bundle
                domain: macos-launchd
            services: []
            """
        ),
        encoding="utf-8",
    )
    (site_dir / "roles.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 1
            roles:
              canary:
                description: State-1 macOS v11 user-scope canary
                main: canary-mac
            """
        ),
        encoding="utf-8",
    )
    (site_dir / "launchd-writers.yml").write_text(
        textwrap.dedent(
            """\
            contract_version: 2
            domain:
              description: Launchd writers
            writers:
              - prefix: com.tendcf.canary.*
                writer: cfengine
            """
        ),
        encoding="utf-8",
    )
    (site_dir / "device-trust.json").write_text(
        json.dumps(_device_trust_doc(owner_key=owner_key, policy_sha=policy_sha), sort_keys=True),
        encoding="utf-8",
    )
    (site_dir / "user-scope.yml").write_text(user_scope_yaml, encoding="utf-8")

    site_lock = site_dir / "site.lock"
    site_lock.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {
                        "type": "git",
                        "url": "https://github.com/frdminc/tendcf.git",
                        "ref": "refs/heads/master",
                        "rev": "a" * 40,
                        "tree": "b" * 40,
                    }
                },
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    fleet_path = site_dir / "fleet.yml"
    fleet_path.write_text(
        textwrap.dedent(
            f"""\
            hosts:
              - host: {CANARY_HOST_ID}
                platform: macos
                supervisor: launchd
                host_key: "{host_key}"
                device_trust: device-trust.json
                users:
                  primary:
                    owner: {CANARY_USER}
                    group: {CANARY_GROUP}
                    home: {CANARY_HOME}
            """
        ),
        encoding="utf-8",
    )
    return site_lock, fleet_path


def _default_compile_fleet_runner(
    *,
    site_dir: Path,
    fleet_path: Path,
    site_lock_path: Path,
    output_dir: Path,
    head_commit: str,
    head_tree: str,
    job_a_run_id: str,
) -> None:
    uv_bin = shutil.which("uv")
    if not uv_bin:
        raise V11CanaryPackError("uv binary not found on PATH; required to invoke tendcf release compile-fleet")
    env = {k: v for k, v in os.environ.items() if k != "TENDCF_DIR"}
    cmd = [
        uv_bin,
        "--project",
        os.fspath(COMPILER_DIR),
        "run",
        "--locked",
        "python",
        "-m",
        "tendcf.cli",
        "release",
        "compile-fleet",
        "--site",
        os.fspath(site_dir),
        "--fleet",
        os.fspath(fleet_path),
        "--site-lock",
        os.fspath(site_lock_path),
        "--output-dir",
        os.fspath(output_dir),
        "--site-repo",
        _SITE_REPO,
        "--head-commit",
        head_commit,
        "--head-tree",
        head_tree,
        "--job-a-run-id",
        job_a_run_id,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env, check=False)
    if res.returncode != 0:
        raise V11CanaryPackError(
            f"tendcf release compile-fleet failed for {job_a_run_id} (rc {res.returncode}): "
            f"{(res.stderr or res.stdout).strip()[:600]}"
        )


def _write_release_sites(
    sites_root: Path,
    *,
    owner_key: str,
    host_key: str,
    policy_sha: str,
) -> list[tuple[int, Path, Path, Path, str, str]]:
    """Create the three progressive real `user-scope.yml` site directories for Releases 1, 2, 3."""
    specs: list[tuple[int, Path, Path, Path, str, str]] = []

    # Release 1: G-6 legacy symlink tombstone migration + paseo* co-writer claim.
    r1_dir = sites_root / "site-rel1"
    r1_us = textwrap.dedent(
        """\
        contract_version: 1
        domains:
          ade-user:
            description: Comprehensive ADE user-scope files and skill symlinks
        bundles:
          ade-capsule:
            description: ADE user-scope capsule
            domain: ade-user
        symlinks:
          - state: absent
            domain: ade-user
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/legacy-old
            description: G-6 release 1 legacy ADE symlink tombstone
        link_writers:
          - domain: ade-user
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/paseo*
            writer: paseo
            note: Co-writer links managed by Paseo
        """
    )
    r1_lock, r1_fleet = _write_base_site(
        r1_dir, owner_key=owner_key, host_key=host_key, policy_sha=policy_sha, user_scope_yaml=r1_us
    )
    specs.append((1, r1_dir, r1_lock, r1_fleet, "1" * 40, "a1" * 20))

    # Release 2: Enforcing §9.8 privileged adoption — executable file + artifact-tree + 2 symlinks + link-writer.
    r2_dir = sites_root / "site-rel2"
    (r2_dir / "blobs").mkdir(parents=True, exist_ok=True)
    (r2_dir / "blobs" / "mcp-lazy.sh").write_bytes(CANARY_FILE_V1_BYTES)
    (r2_dir / "trees" / "ade-skills" / "steps").mkdir(parents=True, exist_ok=True)
    (r2_dir / "trees" / "ade-skills" / "steps" / "SKILL.md").write_bytes(CANARY_TREE_STEPS_V1)
    (r2_dir / "trees" / "ade-skills" / "loose").mkdir(parents=True, exist_ok=True)
    (r2_dir / "trees" / "ade-skills" / "loose" / "SKILL.md").write_bytes(CANARY_TREE_LOOSE_V1)
    r2_us = textwrap.dedent(
        """\
        contract_version: 1
        domains:
          ade-user:
            description: Comprehensive ADE user-scope files and skill symlinks
        bundles:
          ade-capsule:
            description: ADE user-scope capsule
            domain: ade-user
        artifact_trees:
          - name: ade-skills
            domain: ade-user
            platforms: [macos]
            hosts: [canary-mac]
            source_dir: trees/ade-skills
        files:
          - state: present
            domain: ade-user
            bundle: ade-capsule
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .local/libexec/ade/mcp-lazy
            mode: "0755"
            source: blobs/mcp-lazy.sh
            conflict_policy: refuse
        symlinks:
          - state: present
            domain: ade-user
            bundle: ade-capsule
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/steps
            target:
              tree: ade-skills
              relpath: steps
            conflict_policy: refuse
          - state: present
            domain: ade-user
            bundle: ade-capsule
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/loose
            target:
              tree: ade-skills
              relpath: loose
            conflict_policy: refuse
        link_writers:
          - domain: ade-user
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/paseo*
            writer: paseo
            note: Co-writer links managed by Paseo
        """
    )
    r2_lock, r2_fleet = _write_base_site(
        r2_dir, owner_key=owner_key, host_key=host_key, policy_sha=policy_sha, user_scope_yaml=r2_us
    )
    specs.append((2, r2_dir, r2_lock, r2_fleet, "2" * 40, "a2" * 20))

    # Release 3: File update + tree update + D5 stale-link sweep (drop `loose`) + G-4 `dev_path` link.
    r3_dir = sites_root / "site-rel3"
    (r3_dir / "blobs").mkdir(parents=True, exist_ok=True)
    (r3_dir / "blobs" / "mcp-lazy.sh").write_bytes(CANARY_FILE_V2_BYTES)
    (r3_dir / "trees" / "ade-skills" / "steps").mkdir(parents=True, exist_ok=True)
    (r3_dir / "trees" / "ade-skills" / "steps" / "SKILL.md").write_bytes(CANARY_TREE_STEPS_V2)
    r3_us = textwrap.dedent(
        f"""\
        contract_version: 1
        domains:
          ade-user:
            description: Comprehensive ADE user-scope files and skill symlinks
          ade-dev-links:
            description: Unmigrated developer links (G-4 content not bound)
            comprehensive: false
            opt_out_reason: not-yet-migrated
        bundles:
          ade-capsule:
            description: ADE user-scope capsule
            domain: ade-user
          ade-dev:
            description: Unmigrated dev-path bundle
            domain: ade-dev-links
        artifact_trees:
          - name: ade-skills
            domain: ade-user
            platforms: [macos]
            hosts: [canary-mac]
            source_dir: trees/ade-skills
        files:
          - state: present
            domain: ade-user
            bundle: ade-capsule
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .local/libexec/ade/mcp-lazy
            mode: "0755"
            source: blobs/mcp-lazy.sh
            conflict_policy: overwrite
        symlinks:
          - state: present
            domain: ade-user
            bundle: ade-capsule
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/steps
            target:
              tree: ade-skills
              relpath: steps
            conflict_policy: refuse
          - state: present
            domain: ade-dev-links
            bundle: ade-dev
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/dev-local
            target:
              dev_path: {CANARY_DEV_SKILL_DIR}
            conflict_policy: refuse
        link_writers:
          - domain: ade-user
            platforms: [macos]
            hosts: [canary-mac]
            user: primary
            home_path: .claude/skills/paseo*
            writer: paseo
            note: Co-writer links managed by Paseo
        """
    )
    r3_lock, r3_fleet = _write_base_site(
        r3_dir, owner_key=owner_key, host_key=host_key, policy_sha=policy_sha, user_scope_yaml=r3_us
    )
    specs.append((3, r3_dir, r3_lock, r3_fleet, "3" * 40, "a3" * 20))
    return specs


@dataclass
class V11CanaryPack:
    """Host-side compiled & signed Schema v11 canary pack with host-only owner signer."""

    workdir: Path
    host_id: str
    host_key: str
    owner_key: str
    policy_sha256: str
    rel1_confirmed_domains: tuple[str, ...]
    rel2_tree_sha256: str
    rel3_tree_sha256: str
    rel2_blob_sha256: str
    rel3_blob_sha256: str
    stage_tar_gz: bytes
    _sign_fn: Callable[[Mapping[str, Any]], bytes]

    def sign_approval_record(self, fields: Mapping[str, Any]) -> bytes:
        """Sign an approval record strictly on the host using the ephemeral owner key."""
        return self._sign_fn(fields)

    def cleanup(self) -> None:
        shutil.rmtree(self.workdir, ignore_errors=True)


def _pack_stage_tar_gz(
    *,
    root_json_bytes: bytes,
    release_dirs: Mapping[str, Path],
) -> bytes:
    """Pack ONLY the 6 pure-stdlib tools, public root.json, and signed releases (NEVER any private keys)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:

        def _add_bytes(arcname: str, data: bytes, mode: int) -> None:
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))

        for tool_name in V11_DEVICE_TOOLS:
            tool_path = TOOLS_DIR / tool_name
            if not tool_path.is_file():
                raise V11CanaryPackError(f"missing device tool {tool_path}")
            _add_bytes(f"tools/{tool_name}", tool_path.read_bytes(), 0o755 if tool_name == "tendcf_validate.py" else 0o644)

        _add_bytes("root.json", root_json_bytes, 0o644)

        for rel_name, rel_dir in sorted(release_dirs.items()):
            for path in sorted(rel_dir.rglob("*")):
                if path.is_symlink():
                    raise V11CanaryPackError(f"refusing symlink in release dir: {path}")
                if not path.is_file():
                    continue
                rel = path.relative_to(rel_dir).as_posix()
                rel_lower = rel.lower()
                if rel_lower.endswith((".pem", ".key")) or "keys" in rel_lower.split("/"):
                    raise V11CanaryPackError(f"refusing potential key file in release bundle: {rel}")
                _add_bytes(f"releases/{rel_name}/{rel}", path.read_bytes(), 0o644)

    return buf.getvalue()


def build_v11_canary_pack(
    *,
    compile_runner: Callable[..., None] | None = None,
    now: datetime.datetime | None = None,
) -> V11CanaryPack:
    """Build 3 real compiled & TUF-signed Schema v11 releases on the host with ephemeral keys."""
    tuf_mod = _load_tool_module("_tendcf_canary_tuf", "tuf_release.py")
    approval_mod = _load_tool_module("_tendcf_canary_approval", "approval_enforce.py")

    workdir = Path(tempfile.mkdtemp(prefix="tendcf-v11-canary-host-"))
    os.chmod(workdir, 0o700)
    try:
        openssl_bin = tuf_mod._find_openssl_ed25519()
        keys_dir = workdir / "keys"
        keys_dir.mkdir(mode=0o700)

        signers: dict[str, Any] = {}
        for role_key in ("root1", "root2", "root3", "targets", "snapshot", "timestamp", "host", "owner"):
            pem_path = keys_dir / f"{role_key}.pem"
            _generate_ed25519_pem(openssl_bin, pem_path)
            signers[role_key] = tuf_mod.OpenSSLEd25519Signer(pem_path, openssl_bin=openssl_bin)

        current_time = now or datetime.datetime.now(datetime.timezone.utc)
        root_bytes = tuf_mod.build_root_metadata(
            version=1,
            expires=current_time + datetime.timedelta(days=365),
            roles={
                "root": tuf_mod.TufRoleSpec(
                    keyids=(signers["root1"].keyid, signers["root2"].keyid, signers["root3"].keyid),
                    threshold=2,
                ),
                "targets": tuf_mod.TufRoleSpec(keyids=(signers["targets"].keyid,), threshold=1),
                "snapshot": tuf_mod.TufRoleSpec(keyids=(signers["snapshot"].keyid,), threshold=1),
                "timestamp": tuf_mod.TufRoleSpec(keyids=(signers["timestamp"].keyid,), threshold=1),
            },
            signers=(signers["root1"], signers["root2"]),
        )

        policy_tar = build_deterministic_policy_tar_bytes(POLICY_DIR)
        policy_sha = "sha256:" + hashlib.sha256(policy_tar).hexdigest()

        runner = compile_runner or _default_compile_fleet_runner
        sites_root = workdir / "sites"
        releases_root = workdir / "releases"
        releases_root.mkdir(mode=0o700)

        specs = _write_release_sites(
            sites_root,
            owner_key=signers["owner"].keyid,
            host_key=signers["host"].keyid,
            policy_sha=policy_sha,
        )

        prev_hwm = None
        release_dirs: dict[str, Path] = {}
        rel1_confirmed_domains: tuple[str, ...] = ()
        rel2_tree_sha = ""
        rel3_tree_sha = ""
        rel2_blob_sha = ""
        rel3_blob_sha = ""

        for rel_ver, site_dir, site_lock_path, fleet_path, head_commit, head_tree in specs:
            rel_name = f"rel{rel_ver}"
            rel_out = releases_root / rel_name
            rel_out.mkdir(mode=0o700)
            job_a_run_id = f"canary-v11-rel{rel_ver}"
            runner(
                site_dir=site_dir,
                fleet_path=fleet_path,
                site_lock_path=site_lock_path,
                output_dir=rel_out,
                head_commit=head_commit,
                head_tree=head_tree,
                job_a_run_id=job_a_run_id,
            )

            manifest_path = rel_out / "job-a-manifest.json"
            if not manifest_path.is_file():
                raise V11CanaryPackError(f"compile-fleet did not emit {manifest_path}")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            artifacts = manifest.get("artifacts")
            if not isinstance(artifacts, dict):
                raise V11CanaryPackError(f"job-a-manifest.json missing artifacts map for {rel_name}")
            pol_entry = artifacts.get("targets/policy-tree.tar")
            if not isinstance(pol_entry, dict) or pol_entry.get("sha256") != policy_sha:
                raise V11CanaryPackError(
                    f"policy-tree.tar sha256 mismatch for {rel_name}: "
                    f"manifest={pol_entry!r}, expected={policy_sha!r}"
                )

            target_digests: dict[str, tuple[int, str]] = {}
            for tpath, meta in sorted(artifacts.items()):
                target_digests[tpath] = (int(meta["length"]), str(meta["sha256"]))

            goal_path = rel_out / "targets" / f"{CANARY_HOST_ID}.goal.json"
            goal_doc = json.loads(goal_path.read_text(encoding="utf-8"))
            if rel_ver == 1:
                rel1_confirmed_domains = tuple(
                    sorted(
                        dom
                        for dom, body in goal_doc.get("domains", {}).items()
                        if isinstance(body, dict) and body.get("coverage") == "comprehensive"
                    )
                )
            elif rel_ver == 2:
                entries = goal_doc["domains"]["ade-user"]["entries"]
                rel2_tree_sha = str(entries["artifact-tree"]["ade-skills"]["sha256"])
                rel2_blob_sha = str(entries["file"][CANARY_FILE_PATH]["content"]["blob"]["sha256"])
            elif rel_ver == 3:
                entries = goal_doc["domains"]["ade-user"]["entries"]
                rel3_tree_sha = str(entries["artifact-tree"]["ade-skills"]["sha256"])
                rel3_blob_sha = str(entries["file"][CANARY_FILE_PATH]["content"]["blob"]["sha256"])

            custom = {
                "site_repo": manifest["site_repo"],
                "site_private_commit": manifest["head_commit"],
                "site_private_tree": manifest["head_tree"],
                "site_lock_sha256": manifest["site_lock_sha256"],
                "tendcf_rev": manifest["tendcf_rev"],
                "tendcf_tree": manifest["tendcf_tree"],
                "gate_tools_tendcf_rev": manifest["tendcf_rev"],
                "plugin_set": {"in_tree": ["yaml"], "out_of_tree": []},
                "signer_backend": "unix-user",
                "signer_path": "unix-user-local",
                "break_glass": False,
                "job_a_run_id": manifest["job_a_run_id"],
                "job_b_prime_run_id": f"canary-v11-sign-rel{rel_ver}",
                "ceremony_marker_id": None,
            }
            verified = tuf_mod.build_and_sign_tuf_release(
                trusted_root_bytes=root_bytes,
                release_dir=rel_out,
                target_digests=target_digests,
                custom=custom,
                release_version=rel_ver,
                targets_signers=(signers["targets"],),
                snapshot_signers=(signers["snapshot"],),
                timestamp_signers=(signers["timestamp"],),
                previous_hwm=prev_hwm,
                now=current_time,
            )
            prev_hwm = verified.next_high_water_mark
            release_dirs[rel_name] = rel_out

        stage_tar_gz = _pack_stage_tar_gz(root_json_bytes=root_bytes, release_dirs=release_dirs)
        owner_signer = signers["owner"]

        def _sign_approval(fields: Mapping[str, Any]) -> bytes:
            rec = dict(fields)
            rec.pop("signature", None)
            payload = approval_mod.signing_payload_bytes(rec)
            rec["signature"] = owner_signer.sign(payload)
            return bytes(tuf_mod.jcs_bytes(rec))

        return V11CanaryPack(
            workdir=workdir,
            host_id=CANARY_HOST_ID,
            host_key=signers["host"].keyid,
            owner_key=signers["owner"].keyid,
            policy_sha256=policy_sha,
            rel1_confirmed_domains=rel1_confirmed_domains,
            rel2_tree_sha256=rel2_tree_sha,
            rel3_tree_sha256=rel3_tree_sha,
            rel2_blob_sha256=rel2_blob_sha,
            rel3_blob_sha256=rel3_blob_sha,
            stage_tar_gz=stage_tar_gz,
            _sign_fn=_sign_approval,
        )
    except BaseException:
        shutil.rmtree(workdir, ignore_errors=True)
        raise
