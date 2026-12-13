#!/usr/bin/env python3
"""Host-side standalone `djbclark-ade` capsule canary release builder and signer (Phase 1 `U1`, Prototype `Wave 4a`).

Pure-stdlib module (compatible with `python3 -I`) used by `state1_vm.py check --wave4a-capsule`.

It reuses the capsule authoring fixture (`ade_capsule_fixture.py`, `U0-3`) and the packaging/security
patterns of `v11_canary_pack.py` and builds, on the host only:

  * a compile-time destination/prefix collision proof: a real host-side negative `tendcf compile`
    over deliberately colliding capsule declarations must be refused by the compiler before any
    release is packaged;
  * three real, monotonic Schema v11 releases compiled by Job A (`tendcf release compile-fleet`,
    zero signing keys) and TUF-signed by Job B (`tools/tuf_release.py`, 2-of-3 offline root):

      rel1  capsule install: one tree (read-only skill + hook payload), one executable helper copied
            from a digest-verified blob, two tree-bound symlinks, the `paseo*` link-writer
            reservation, and `state: absent` tombstones for the two retired legacy ADE links;
      rel2  capsule update: updated tree payload and helper bytes (new content digests, same declared
            destinations) under the same tombstones and reservation;
      rel3  separately signed `state: absent` removal of the helper and both symlinks (the legacy
            tombstones and the `paseo*` reservation stay), leaving every unmanaged file alone;

  * an optional deterministic tampered-target fixture (`rel2-tampered`): the signed `rel2` bytes with
    exactly one bit flipped in the helper blob, so staging-digest verification must refuse it. It
    carries only the already-public signed metadata, never any key material;
  * one guest stage tarball packed from an explicit allowlist only (the 6 pure-stdlib device tools,
    `root.json` with public keys only, signed release metadata and targets) through pinned directory
    descriptors with full digest/length verification and a private-key PEM marker scan: no private key
    ever enters the guest under any name.

Security boundary:
  - Fresh ephemeral Ed25519 keypairs (`root1..3`, `targets`, `snapshot`, `timestamp`, `host`, `owner`) are
    generated with OpenSSL 3+ inside a host-only `0700` temporary directory that is removed on every exit
    path (errors, `BaseException`/interrupts included); a cleanup failure is surfaced, never swallowed.
  - `sign_approval_record` signs per-change owner approval records on the host; the private owner key never
    leaves the host.

All fixture content is synthetic: host `canary-mac`, user `admin:staff`, home `/Users/admin`, generated keys.
No private site content, real keys or real hosts appear here.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

HERE = Path(__file__).resolve().parent


def _load_sibling(module_name: str, filename: str) -> Any:
    """Return the already-imported sibling module, else load it by path (no `sys.path` change)."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, HERE / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {filename} next to wave4a_capsule_pack.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod  # dataclasses in the loaded module resolve their module via sys.modules
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return mod


_v11 = _load_sibling("v11_canary_pack", "v11_canary_pack.py")
cap = _load_sibling("ade_capsule_fixture", "ade_capsule_fixture.py")

REPO_ROOT = _v11.REPO_ROOT
TOOLS_DIR = _v11.TOOLS_DIR
COMPILER_DIR = _v11.COMPILER_DIR
POLICY_DIR = _v11.POLICY_DIR
WAVE4A_DEVICE_TOOLS: tuple[str, ...] = tuple(_v11.V11_DEVICE_TOOLS)

CAPSULE_HOST_ID = cap.HOST_ID
CAPSULE_USER = "admin"
CAPSULE_GROUP = "staff"
CAPSULE_HOME = "/Users/admin"
CAPSULE_STATE_DIR = f"{CAPSULE_HOME}/.local/state/tendcf-wave4a-capsule"
CAPSULE_ANCHOR_PATH = f"{CAPSULE_HOME}/.local/state/tendcf-wave4a-capsule-anchor.json"
CAPSULE_SCRATCH_STATE_DIR = f"{CAPSULE_HOME}/.local/state/tendcf-wave4a-scratch"
CAPSULE_SCRATCH_ANCHOR_PATH = f"{CAPSULE_HOME}/.local/state/tendcf-wave4a-scratch-anchor.json"
CAPSULE_ROGUE_TARGET = "/var/tmp/wave4a-redirected-target"
CAPSULE_LEGACY_TARGET = "/var/tmp/legacy-ade-target"

# Home-relative destinations come from the single capsule declaration (`ade_capsule_fixture`).
CAPSULE_HELPER_PATH = f"{CAPSULE_HOME}/{cap.HELPER_REL}"
CAPSULE_SKILL_LINK = f"{CAPSULE_HOME}/{cap.SKILL_LINK_REL}"
CAPSULE_HOOK_LINK = f"{CAPSULE_HOME}/{cap.HOOK_LINK_REL}"
CAPSULE_LEGACY_SKILL_LINK = f"{CAPSULE_HOME}/{cap.LEGACY_SKILL_LINK_REL}"
CAPSULE_LEGACY_HOOK_LINK = f"{CAPSULE_HOME}/{cap.LEGACY_HOOK_LINK_REL}"
CAPSULE_UNMANAGED_FILE = f"{CAPSULE_HOME}/{cap.UNMANAGED_REL}"
CAPSULE_UNMANAGED_BYTES = cap.UNMANAGED_BYTES
CAPSULE_PASEO_LINK = f"{CAPSULE_HOME}/{cap.PASEO_SAMPLE_REL}"
CAPSULE_STILL_IMPERATIVE_LINK = f"{CAPSULE_HOME}/{cap.STILL_IMPERATIVE_REL}"
CAPSULE_PARENT_DIRS: tuple[str, ...] = (
    f"{CAPSULE_HOME}/.claude/skills",
    f"{CAPSULE_HOME}/.claude/hooks",
)
CAPSULE_MANAGED_LINKS: tuple[str, ...] = (CAPSULE_SKILL_LINK, CAPSULE_HOOK_LINK)
CAPSULE_LEGACY_LINKS: tuple[str, ...] = (CAPSULE_LEGACY_SKILL_LINK, CAPSULE_LEGACY_HOOK_LINK)

TREE_ID = cap.TREE_NAME
SKILL_RELPATH = cap.SKILL_RELPATH
HOOK_RELPATH = cap.HOOK_RELPATH
SKILL_MEMBER = cap.SKILL_MEMBER
BUNDLE_ID = cap.BUNDLE
DOMAIN_ID = cap.DOMAIN

# Payload bytes: release 1 uses the fixture's own bytes; release 2 is a deliberate, content-distinct update.
SKILL_V1_BYTES = cap.SKILL_BYTES
HOOK_V1_BYTES = cap.HOOK_TREE_BYTES
HELPER_V1_BYTES = cap.HELPER_BYTES
SKILL_V2_BYTES = b"# steps\n\nSingle-writer ADE capsule skill, release 2 update (read-only).\n"
HOOK_V2_BYTES = b"#!/bin/sh\n# ade-guard hook payload release 2 (read-only tree member)\necho ade-guard-ok\nexit 0\n"
HELPER_V2_BYTES = b"#!/bin/sh\n# standalone ADE pre-tool hook helper, release 2\nexit 0\n"
HELPER_MODE = "0755"
# The 5 values that `doctor` may display as `halt_status` for a non-clean report (`None` only when clean).
HALT_STATUS_VALUES: tuple[str, ...] = (
    "self-clearing",
    "needs-reconverge",
    "needs-owner",
    "needs-release",
    "integrity",
)

# Compile-time collision proof: (label, refusal substring the compiler must print on stderr).
COLLISION_CASES: tuple[tuple[str, str], ...] = (
    ("link-writer-prefix-collision", "link-writer collision"),
    ("duplicate-destination", "conflicting user-scope destination"),
)

_ROLE_KEYS = ("root1", "root2", "root3", "targets", "snapshot", "timestamp", "host", "owner")
_RELEASE_NAMES = ("rel1", "rel2", "rel3")
TAMPERED_RELEASE_NAME = "rel2-tampered"


class Wave4aCapsulePackError(_v11.V11CanaryPackError):
    """Host-side Wave 4a capsule pack generation, collision proof, packaging, signing, or cleanup failed."""


@dataclass(frozen=True)
class CollisionProof:
    """One host-side negative `tendcf compile`: the compiler refused the colliding declaration."""

    label: str
    returncode: int
    expected_substring: str
    stderr_excerpt: str


@dataclass
class Wave4aCapsulePack:
    """Host-side compiled & signed capsule canary pack with a host-only owner signer."""

    workdir: Path
    host_id: str
    host_key: str
    owner_key: str
    policy_sha256: str
    rel_confirmed_domains: tuple[str, ...]
    rel1_tree_sha256: str
    rel2_tree_sha256: str
    rel1_blob_sha256: str
    rel2_blob_sha256: str
    expiry_probe_now: str
    collision_proofs: tuple[CollisionProof, ...]
    has_tampered_release: bool
    stage_tar_gz: bytes
    _sign_fn: Callable[[Mapping[str, Any]], bytes]

    def sign_approval_record(self, fields: Mapping[str, Any]) -> bytes:
        """Sign an approval record strictly on the host using the ephemeral owner key."""
        return self._sign_fn(fields)

    def cleanup(self) -> None:
        _v11._remove_host_workdir(self.workdir)


def _clean_cli_env(home: Path) -> dict[str, str]:
    """Hermetic CLI env free of the operator's TENDCF_*/XDG_* variables (`TENDCF_DIR` etc.)."""
    drop = {"TENDCF_DIR", "TENDCF_OPS_ROOT", "TENDCF_SITE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"}
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env["HOME"] = os.fspath(home)
    return env


def _default_tendcf_cli_runner(
    argv: list[str], *, env: Mapping[str, str], timeout: float = 180
) -> tuple[int, str, str]:
    """Run `tendcf <argv>` through the locked compiler project via `uv`; return `(rc, stdout, stderr)`."""
    uv_bin = shutil.which("uv")
    if not uv_bin:
        raise Wave4aCapsulePackError("uv binary not found on PATH; required to invoke tendcf compile")
    cmd = [uv_bin, "--project", os.fspath(COMPILER_DIR), "run", "--locked", "python", "-m", "tendcf.cli", *argv]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=dict(env), check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise Wave4aCapsulePackError(f"tendcf {argv[0]} failed: {exc}") from exc
    return res.returncode, res.stdout, res.stderr


def _legacy_tombstones_yaml(host_id: str) -> str:
    """`symlinks:` entries releasing the two retired legacy ADE links (kept byte-identical in every release)."""
    legacy_rels = (cap.LEGACY_SKILL_LINK_REL, cap.LEGACY_HOOK_LINK_REL)
    _, links = cap._tombstones_yaml(legacy_rels, kind_by_rel=dict.fromkeys(legacy_rels, "symlinks"), host_id=host_id)
    return links.split("symlinks:\n", 1)[1]


def _merge_legacy_tombstones(user_scope: Path, host_id: str) -> None:
    """Prepend the legacy tombstones to the release's single `symlinks:` list (the capsule keeps one list)."""
    text = user_scope.read_text(encoding="utf-8")
    if text.count("\nsymlinks:\n") != 1:
        raise Wave4aCapsulePackError("expected exactly one symlinks: section in the capsule user-scope.yml")
    merged = text.replace("\nsymlinks:\n", "\nsymlinks:\n" + _legacy_tombstones_yaml(host_id), 1)
    user_scope.write_text(merged, encoding="utf-8")


def _allow_helper_update(user_scope: Path) -> None:
    """Release 2 updates the helper's bytes in place, so only its `files:` entry moves to `overwrite`.

    The validator refuses to replace a differing regular file under `conflict_policy: refuse` even when that file
    is its own previous managed content (`unmanaged_target_conflict`); the two symlink entries keep `refuse`.
    """
    text = user_scope.read_text(encoding="utf-8")
    head, sep, tail = text.partition("\nsymlinks:\n")
    if not sep or head.count("conflict_policy: refuse") != 1:
        raise Wave4aCapsulePackError("expected exactly one refuse-policy file entry ahead of symlinks:")
    user_scope.write_text(head.replace("conflict_policy: refuse", "conflict_policy: overwrite") + sep + tail, encoding="utf-8")


def _write_payload(private_dir: Path, *, skill: bytes, hook: bytes, helper: bytes) -> None:
    """Write the release tree sources and helper blob (the fixture's layout, caller-chosen bytes)."""
    skill_dir = private_dir / cap.TREE_SOURCE_REL / "skills" / "steps"
    hook_dir = private_dir / cap.TREE_SOURCE_REL / "hooks"
    skill_dir.mkdir(parents=True, exist_ok=True)
    hook_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_bytes(skill)
    hook_path = hook_dir / "ade-guard.sh"
    hook_path.write_bytes(hook)
    hook_path.chmod(0o755)
    (private_dir / "blobs").mkdir(parents=True, exist_ok=True)
    (private_dir / cap.HELPER_BLOB_REL).write_bytes(helper)


def _prepare_release_site(ws: Any, release: int) -> None:
    """Rewrite the workspace's private site for capsule release `release` (1, 2 or 3 of this canary)."""
    host_id = ws.host.host_id
    if release == 1:
        cap.select_release(ws, 2)
        _merge_legacy_tombstones(ws.private_dir / "user-scope.yml", host_id)
    elif release == 2:
        cap.select_release(ws, 2)
        _merge_legacy_tombstones(ws.private_dir / "user-scope.yml", host_id)
        _allow_helper_update(ws.private_dir / "user-scope.yml")
        _write_payload(ws.private_dir, skill=SKILL_V2_BYTES, hook=HOOK_V2_BYTES, helper=HELPER_V2_BYTES)
    elif release == 3:
        cap.select_release(ws, 3)
        _merge_legacy_tombstones(ws.private_dir / "user-scope.yml", host_id)
    else:  # pragma: no cover - internal misuse
        raise Wave4aCapsulePackError(f"unknown capsule canary release {release!r}")


def _compile_args(ws: Any) -> list[str]:
    """Arguments of one real host-side `tendcf compile` of the workspace's selected site (releasable check on)."""
    return [
        "compile",
        "--host",
        ws.host.host_id,
        "--platform",
        "macos",
        "--supervisor",
        "launchd",
        "--host-key",
        ws.host.host_key,
        "--device-trust",
        os.fspath(ws.device_trust_path),
        "--ops-root",
        os.fspath(ws.ops_root),
        "--site-name",
        ws.site,
        "--check-releasable",
        "--user-home",
        ws.host.user_home_flag(),
        "--input-cache",
        os.fspath(ws.input_cache),
    ]


def _extra_symlink_yaml(host_id: str, home_path: str, target_lines: str) -> str:
    return (
        "  - state: present\n"
        f"    domain: {DOMAIN_ID}\n"
        f"    bundle: {BUNDLE_ID}\n"
        "    platforms: [macos]\n"
        f"    hosts: [{host_id}]\n"
        "    user: primary\n"
        f"    home_path: {home_path}\n"
        f"    target:\n{target_lines}\n"
        "    conflict_policy: refuse\n"
    )


def _inject_collision(user_scope: Path, label: str, host_id: str) -> None:
    """Splice one deliberately colliding symlink entry in front of `link_writers:` (a real Site Model error)."""
    text = user_scope.read_text(encoding="utf-8")
    if label == "link-writer-prefix-collision":
        # A managed link under the co-writer's `paseo*` basename reservation.
        rogue = _extra_symlink_yaml(
            host_id,
            ".claude/skills/paseo-steps",
            f"      tree: {TREE_ID}\n      relpath: {SKILL_RELPATH}",
        )
    elif label == "duplicate-destination":
        # A second entry for an already-declared destination.
        rogue = _extra_symlink_yaml(
            host_id,
            cap.SKILL_LINK_REL,
            f"      tree: {TREE_ID}\n      relpath: {HOOK_RELPATH}",
        )
    else:  # pragma: no cover - internal misuse
        raise Wave4aCapsulePackError(f"unknown collision case {label!r}")
    if text.count("link_writers:\n") != 1:
        raise Wave4aCapsulePackError("expected exactly one link_writers: section to splice a collision before")
    user_scope.write_text(text.replace("link_writers:\n", rogue + "link_writers:\n", 1), encoding="utf-8")


def prove_compile_time_collisions(
    proof_root: Path,
    *,
    host: Any,
    owner_key: str,
    policy_sha: str,
    cli_runner: Callable[..., tuple[int, str, str]] | None = None,
) -> tuple[CollisionProof, ...]:
    """Run a real negative `tendcf compile` for each colliding declaration and require compile-time refusal.

    Each case is a fresh private-site workspace whose Release-1-shaped capsule gained exactly one colliding
    entry. The compiler must exit non-zero, print nothing on stdout (no goal bytes), and name the collision on
    stderr. Anything else (an accepted collision, goal bytes, or a different refusal) fails the pack build.
    """
    runner = cli_runner or _default_tendcf_cli_runner
    proofs: list[CollisionProof] = []
    for label, expected in COLLISION_CASES:
        case_root = proof_root / label
        case_root.mkdir(parents=True)
        cli_home = case_root / "cli-home"
        cli_home.mkdir()
        ws = cap.build_ops_workspace(
            case_root / "ops", host=host, owner_key=owner_key, policy_sha=policy_sha, with_public=False
        )
        _prepare_release_site(ws, 1)
        _inject_collision(ws.private_dir / "user-scope.yml", label, ws.host.host_id)
        try:
            rc, out, err = runner(_compile_args(ws), env=_clean_cli_env(cli_home))
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise Wave4aCapsulePackError(f"collision proof {label!r} could not run: {exc}") from exc
        if rc == 0 or out != "" or expected not in err:
            raise Wave4aCapsulePackError(
                f"compile-time collision proof {label!r} failed: expected refusal containing {expected!r}, got "
                f"rc={rc}, stdout bytes={len(out)}, stderr={err.strip()[:300]!r}"
            )
        # Keep the line that carries the refusal text (uv may print environment-setup noise ahead of it).
        excerpt = next((ln.strip() for ln in err.splitlines() if expected in ln), expected)[:300]
        proofs.append(
            CollisionProof(label=label, returncode=rc, expected_substring=expected, stderr_excerpt=excerpt)
        )
    return tuple(proofs)


def _format_ts(tuf_mod: Any, when: datetime.datetime) -> str:
    return str(tuf_mod.format_utc_timestamp(when))


def build_wave4a_capsule_pack(
    *,
    compile_runner: Callable[..., None] | None = None,
    collision_cli_runner: Callable[..., tuple[int, str, str]] | None = None,
    now: datetime.datetime | None = None,
    account: tuple[str, str, str] | None = None,
) -> Wave4aCapsulePack:
    """Build the collision proof and 3 real compiled & TUF-signed Schema v11 capsule releases on the host.

    `account` is `(owner, group, home)` and defaults to the disposable-guest `admin:staff:/Users/admin`; a
    host-local rehearsal may pass another account. The default compile runner is the same Job A runner the
    v11 canary uses (`tendcf release compile-fleet`).
    """
    tuf_mod = _v11._load_tool_module("_tendcf_canary_tuf", "tuf_release.py")
    approval_mod = _v11._load_tool_module("_tendcf_canary_approval", "approval_enforce.py")
    owner_name, group_name, home_path = account or (CAPSULE_USER, CAPSULE_GROUP, CAPSULE_HOME)

    workdir = Path(tempfile.mkdtemp(prefix="tendcf-wave4a-capsule-host-"))
    os.chmod(workdir, 0o700)
    try:
        try:
            openssl_bin = tuf_mod._find_openssl_ed25519()
        except Exception as exc:
            raise Wave4aCapsulePackError(f"OpenSSL 3+ Ed25519 lookup failed: {exc}") from exc

        keys_dir = workdir / "keys"
        keys_dir.mkdir(mode=0o700)
        signers: dict[str, Any] = {}
        for role_key in _ROLE_KEYS:
            pem_path = keys_dir / f"{role_key}.pem"
            _v11._generate_ed25519_pem(openssl_bin, pem_path)
            try:
                signers[role_key] = tuf_mod.OpenSSLEd25519Signer(pem_path, openssl_bin=openssl_bin)
            except Exception as exc:
                raise Wave4aCapsulePackError(f"failed to initialize signer {role_key}: {exc}") from exc

        current_time = now or datetime.datetime.now(datetime.timezone.utc)
        try:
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
        except Exception as exc:
            raise Wave4aCapsulePackError(f"failed to build TUF root metadata: {exc}") from exc

        policy_tar = _v11.build_deterministic_policy_tar_bytes(POLICY_DIR)
        policy_sha = "sha256:" + hashlib.sha256(policy_tar).hexdigest()

        host = cap.CapsuleHost(
            host_key=signers["host"].keyid, owner=owner_name, group=group_name, home=home_path
        )
        collision_proofs = prove_compile_time_collisions(
            workdir / "collision-proof",
            host=host,
            owner_key=signers["owner"].keyid,
            policy_sha=policy_sha,
            cli_runner=collision_cli_runner,
        )

        ws = cap.build_ops_workspace(
            workdir / "ops",
            host=host,
            owner_key=signers["owner"].keyid,
            policy_sha=policy_sha,
            with_public=False,
        )
        runner = compile_runner or _v11._default_compile_fleet_runner
        releases_root = workdir / "releases"
        releases_root.mkdir(mode=0o700)

        prev_hwm = None
        release_specs: dict[str, Any] = {}
        confirmed_domains: tuple[str, ...] = ()
        tree_sha: dict[int, str] = {}
        blob_sha: dict[int, str] = {}
        helper_abs = host.abs_path(cap.HELPER_REL)

        for rel_ver in (1, 2, 3):
            rel_name = f"rel{rel_ver}"
            _prepare_release_site(ws, rel_ver)
            rel_out = releases_root / rel_name
            rel_out.mkdir(mode=0o700)
            job_a_run_id = f"canary-wave4a-rel{rel_ver}"
            try:
                runner(
                    site_dir=ws.private_dir,
                    fleet_path=ws.fleet_path,
                    site_lock_path=ws.site_lock_path,
                    output_dir=rel_out,
                    head_commit=f"{rel_ver}" * 40,
                    head_tree=f"a{rel_ver}" * 20,
                    job_a_run_id=job_a_run_id,
                )
            except _v11.V11CanaryPackError:
                raise
            except (subprocess.TimeoutExpired, OSError, RuntimeError, ValueError) as exc:
                raise Wave4aCapsulePackError(f"compile runner failed for {job_a_run_id}: {exc}") from exc

            manifest_path = rel_out / "job-a-manifest.json"
            if not manifest_path.is_file():
                raise Wave4aCapsulePackError(f"compile-fleet did not emit {manifest_path}")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            artifacts = manifest.get("artifacts")
            if not isinstance(artifacts, dict):
                raise Wave4aCapsulePackError(f"job-a-manifest.json missing artifacts map for {rel_name}")
            pol_entry = artifacts.get("targets/policy-tree.tar")
            if not isinstance(pol_entry, dict) or pol_entry.get("sha256") != policy_sha:
                raise Wave4aCapsulePackError(
                    f"policy-tree.tar sha256 mismatch for {rel_name}: manifest={pol_entry!r}, expected={policy_sha!r}"
                )
            target_digests: dict[str, tuple[int, str]] = {}
            for tpath, meta in sorted(artifacts.items()):
                target_digests[tpath] = (int(meta["length"]), str(meta["sha256"]))

            goal_path = rel_out / "targets" / f"{host.host_id}.goal.json"
            goal_doc = json.loads(goal_path.read_text(encoding="utf-8"))
            if rel_ver == 1:
                confirmed_domains = tuple(
                    sorted(
                        dom
                        for dom, body in goal_doc.get("domains", {}).items()
                        if isinstance(body, dict) and body.get("coverage") == "comprehensive"
                    )
                )
            try:
                entries = goal_doc["domains"][DOMAIN_ID]["entries"]
                if rel_ver in (1, 2):
                    tree_sha[rel_ver] = str(entries["artifact-tree"][TREE_ID]["sha256"])
                    blob_sha[rel_ver] = str(entries["file"][helper_abs]["content"]["blob"]["sha256"])
                else:
                    # Release 3 is pure signed tombstones: no tree, no blob, every capsule entry absent.
                    if "artifact-tree" in entries and entries["artifact-tree"]:
                        raise Wave4aCapsulePackError("release 3 must not declare any artifact-tree")
                    if entries["file"][helper_abs].get("state") != "absent":
                        raise Wave4aCapsulePackError("release 3 must tombstone the helper file")
                    for link in (cap.SKILL_LINK_REL, cap.HOOK_LINK_REL):
                        if entries["symlink"][host.abs_path(link)].get("state") != "absent":
                            raise Wave4aCapsulePackError(f"release 3 must tombstone {link}")
            except (KeyError, TypeError) as exc:
                raise Wave4aCapsulePackError(f"unexpected compiled goal shape for {rel_name}: {exc!r}") from exc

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
                "job_b_prime_run_id": f"canary-wave4a-sign-rel{rel_ver}",
                "ceremony_marker_id": None,
            }
            try:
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
            except Exception as exc:
                raise Wave4aCapsulePackError(f"failed to TUF-sign {rel_name}: {exc}") from exc

            hwm = verified.next_high_water_mark
            prev_hwm = hwm
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                rel_dfd = os.open(os.fspath(rel_out), dir_flags)
            except OSError as exc:
                raise Wave4aCapsulePackError(f"cannot open signed release dir {rel_out}: {exc}") from exc
            try:
                ts_bytes = _v11._read_regular_file_pinned(rel_dfd, "timestamp.json", label=f"{rel_name}/timestamp.json")
                snap_bytes = _v11._read_regular_file_pinned(rel_dfd, "snapshot.json", label=f"{rel_name}/snapshot.json")
                tgt_bytes = _v11._read_regular_file_pinned(rel_dfd, "targets.json", label=f"{rel_name}/targets.json")
            finally:
                os.close(rel_dfd)
            for fname, raw_b, want_sha in (
                ("timestamp.json", ts_bytes, hwm.timestamp_sha256),
                ("snapshot.json", snap_bytes, hwm.snapshot_sha256),
                ("targets.json", tgt_bytes, hwm.targets_sha256),
            ):
                want_hex = want_sha[len("sha256:") :] if want_sha.startswith("sha256:") else want_sha
                got_hex = hashlib.sha256(raw_b).hexdigest()
                if got_hex != want_hex:
                    raise Wave4aCapsulePackError(
                        f"signed metadata digest mismatch for {rel_name}/{fname}: got {got_hex}, expected {want_hex}"
                    )
            expected_files: dict[str, tuple[int, str]] = {
                "timestamp.json": (len(ts_bytes), hwm.timestamp_sha256),
                "snapshot.json": (len(snap_bytes), hwm.snapshot_sha256),
                f"{hwm.snapshot_version}.snapshot.json": (len(snap_bytes), hwm.snapshot_sha256),
                "targets.json": (len(tgt_bytes), hwm.targets_sha256),
                f"{rel_ver}.targets.json": (len(tgt_bytes), hwm.targets_sha256),
            }
            for tpath in verified.verified_target_paths:
                t_len, t_sha = target_digests[tpath]
                expected_files[tpath] = (t_len, t_sha)
            release_specs[rel_name] = _v11.ReleasePackSpec(rel_dir=rel_out, expected_files=expected_files)

        # Tampered-target fixture: signed `rel2` bytes with exactly one bit of the helper blob flipped.
        tampered_spec = _build_tampered_release(
            releases_root, release_specs["rel2"], blob_sha256=blob_sha[2]
        )
        release_specs[TAMPERED_RELEASE_NAME] = tampered_spec

        stage_tar_gz = _v11.pack_stage_tar_gz(
            root_json_bytes=root_bytes,
            release_specs=release_specs,
            tools_dir=TOOLS_DIR,
        )
        owner_signer = signers["owner"]

        def _sign_approval(fields: Mapping[str, Any]) -> bytes:
            rec = dict(fields)
            rec.pop("signature", None)
            payload = approval_mod.signing_payload_bytes(rec)
            rec["signature"] = owner_signer.sign(payload)
            return bytes(tuf_mod.jcs_bytes(rec))

        return Wave4aCapsulePack(
            workdir=workdir,
            host_id=host.host_id,
            host_key=signers["host"].keyid,
            owner_key=signers["owner"].keyid,
            policy_sha256=policy_sha,
            rel_confirmed_domains=confirmed_domains,
            rel1_tree_sha256=tree_sha[1],
            rel2_tree_sha256=tree_sha[2],
            rel1_blob_sha256=blob_sha[1],
            rel2_blob_sha256=blob_sha[2],
            expiry_probe_now=_format_ts(tuf_mod, current_time + datetime.timedelta(days=1000)),
            collision_proofs=collision_proofs,
            has_tampered_release=True,
            stage_tar_gz=stage_tar_gz,
            _sign_fn=_sign_approval,
        )
    except BaseException as exc:
        cleanup_err: Exception | None = None
        try:
            _v11._remove_host_workdir(workdir)
        except Exception as c_exc:  # noqa: BLE001  Keep cleanup failures alongside the primary pack error.
            cleanup_err = c_exc
        if cleanup_err is not None:
            if isinstance(exc, _v11.V11CanaryPackError):
                raise Wave4aCapsulePackError(f"{exc}; {cleanup_err}") from exc
            if isinstance(exc, Exception):
                raise Wave4aCapsulePackError(f"wave4a capsule pack build failed: {exc}; {cleanup_err}") from exc
            # BaseException (e.g. state1_vm.Interrupted / KeyboardInterrupt): preserve type and attach the residual path.
            try:
                exc.v11_cleanup_error = str(cleanup_err)
            except AttributeError:
                pass
        raise


def flip_one_bit(data: bytes) -> bytes:
    """Return `data` with the lowest bit of its middle byte flipped (same length, different digest)."""
    if not data:
        raise Wave4aCapsulePackError("cannot flip a bit of empty content")
    buf = bytearray(data)
    buf[len(buf) // 2] ^= 0x01
    return bytes(buf)


def _build_tampered_release(releases_root: Path, rel2: Any, *, blob_sha256: str) -> Any:
    """Copy the signed `rel2` directory and corrupt exactly its helper blob; return the matching pack spec.

    The signed metadata is left untouched, so the staged blob no longer matches the digest `targets.json`
    commits to. The spec records the tampered file's own digest (not the signed one) so the packer can
    verify that exactly the intended corrupted bytes are shipped, and no other file differs from `rel2`.
    """
    blob_hex = blob_sha256.split(":", 1)[1] if blob_sha256.startswith("sha256:") else blob_sha256
    blob_rel = f"targets/blobs/sha256-{blob_hex}"
    if blob_rel not in rel2.expected_files:
        raise Wave4aCapsulePackError(f"rel2 has no signed helper blob target {blob_rel}")
    dest = releases_root / TAMPERED_RELEASE_NAME
    # Copy only the signed allowlist so no unsigned extra file (e.g. job-a-manifest.json) rides along.
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    src_dfd = os.open(os.fspath(rel2.rel_dir), dir_flags)
    expected: dict[str, tuple[int, str]] = {}
    try:
        for rel_posix, (want_len, want_sha) in sorted(rel2.expected_files.items()):
            data = _v11._read_regular_file_pinned(src_dfd, rel_posix, label=f"rel2/{rel_posix}")
            if rel_posix == blob_rel:
                data = flip_one_bit(data)
            target = dest / rel_posix
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            if rel_posix == blob_rel:
                expected[rel_posix] = (len(data), hashlib.sha256(data).hexdigest())
            else:
                expected[rel_posix] = (want_len, want_sha)
    finally:
        os.close(src_dfd)
    return _v11.ReleasePackSpec(rel_dir=dest, expected_files=expected)
