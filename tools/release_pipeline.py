#!/usr/bin/env python3
"""Plugin-free Job B' and Job B release gate & TUF signing pipeline (Step 6e).

Runs under `python3 -I -S` with zero third-party dependencies and zero imports from
`compiler/`, `plugins/`, `contrib/`, or `tendcf` (enforced by `tools/device_boundary_lint.py`).

Implements `docs/architecture/change-process.md` §3/§6/§8 and
`docs/architecture/plugin-layout.md` §4 ("Gates 3 to 6 run apart from plugin code" and
"Signed is what was reviewed"):
  1. `preflight` (Job B' pre-Job-A): evaluates Gate 1 trust-root anchor + Job A hold rules
     (added input, changed URL, trust-root change, `without_ai` lowering, plugin-set change)
     from protected-base definitions before throwaway Job A is allowed to run.
  2. `job-b-prime` (PR gate, plugin-free, no signing keys): re-hashes every Job A target
     artifact, runs Gates 3–5 (canonical JCS + schema checks, projector + cross-host
     isolation check, authoritative per-host diffs via `tools/approval_enforce.py`, ceiling,
     migration, tools-bump byte-identity, backward-schema-bump refusal, and Gate 5 ceremony
     marker verification), derives `plugin_set` independently from `plugins.toml` via stdlib
     `tomllib`, and emits signed `job-b-prime-approval.json` + canonical `preview.json`.
  3. `job-b` (protected merge signing, plugin-free): verifies `job-b-prime-approval.json`
     binding (`merged_tree == approved head_tree`, `job_a_run_id`, `site_lock_sha256`,
     `job_a_manifest_sha256`, `previous_release_version`, `gate_tools_tendcf_rev`), RE-RUNS
     Gates 3–5 independently to confirm `preview_sha256` and `derived_plugin_set` match the
     approved record (or enforces explicit `--break-glass` ceremony marker), and signs TUF
     `targets.json`, `snapshot.json`, `timestamp.json` via `tools/tuf_release.py`.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hmac
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence


def _load_sibling_tool(module_name: str, filename: str) -> Any:
    tool_path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(module_name, tool_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling tool {tool_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    return mod


_PROJECTOR = _load_sibling_tool("_tendcf_rp_projector", "projector.py")
_APPROVAL = _load_sibling_tool("_tendcf_rp_approval", "approval_enforce.py")
_TUF = _load_sibling_tool("_tendcf_rp_tuf", "tuf_release.py")

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TARGET_BYTES = 1024 * 1024 * 1024
WITHOUT_AI_STRICTNESS: dict[str, int] = {
    "warn": 0,
    "require-human-ack": 1,
    "refuse": 2,
}
FORBIDDEN_EXTERNAL_DISTS = frozenset({"tendcf", "nix2cf"})
PLUGIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}\Z")
PLUGIN_DIST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
PLUGIN_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,63}\Z")
RAW_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


class ReleasePipelineError(ValueError):
    """Job B' or Job B release gate failed closed."""


# ---------------------------------------------------------------------------
# Pure-stdlib trust-root, site.lock, plugins.toml, and ceremony-marker loaders
# ---------------------------------------------------------------------------


def load_trust_root_plugin_free(path: Path) -> tuple[dict[str, Any], bytes]:
    """Load and strictly validate canonical `site-trust-root.json` without importing `tendcf`."""
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="site-trust-root.json")
        doc = _TUF.parse_canonical_json_bytes(raw, label="site-trust-root.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if doc.get("schema_version") != 1:
        raise ReleasePipelineError("REFUSED: site-trust-root.json schema_version must be 1")
    tendcf = doc.get("tendcf")
    if not isinstance(tendcf, dict):
        raise ReleasePipelineError("REFUSED: site-trust-root.json missing tendcf object")
    url = tendcf.get("url")
    branches = tendcf.get("branches")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ReleasePipelineError(f"REFUSED: site-trust-root.json invalid tendcf.url {url!r}")
    if not isinstance(branches, list) or not branches or not all(isinstance(b, str) and b for b in branches):
        raise ReleasePipelineError("REFUSED: site-trust-root.json tendcf.branches must be non-empty strings")
    ext = doc.get("external_import")
    if not isinstance(ext, dict) or ext.get("without_ai") not in WITHOUT_AI_STRICTNESS:
        raise ReleasePipelineError("REFUSED: site-trust-root.json invalid external_import.without_ai")
    ckeys = doc.get("ceremony_keys", [])
    akeys = doc.get("attestation_keys", [])
    if not isinstance(ckeys, list) or not isinstance(akeys, list):
        raise ReleasePipelineError("REFUSED: site-trust-root.json key lists must be arrays")
    for k in (*ckeys, *akeys):
        try:
            _TUF.parse_ed25519_keyid(k, label="site-trust-root key")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
    overlap = sorted(set(ckeys).intersection(akeys))
    if overlap:
        raise ReleasePipelineError(
            f"REFUSED: site-trust-root ceremony_keys and attestation_keys must be disjoint (overlap: {overlap!r})"
        )
    return doc, raw


def load_site_lock_plugin_free(path: Path) -> tuple[dict[str, Any], bytes, str]:
    """Load canonical `site.lock` and return `(doc, raw_bytes, sha256_prefixed)`."""
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="site.lock")
        doc = _TUF.parse_canonical_json_bytes(raw, label="site.lock")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if doc.get("schema_version") != 1 or not isinstance(doc.get("inputs"), dict):
        raise ReleasePipelineError("REFUSED: site.lock must have schema_version=1 and inputs object")
    inputs = doc["inputs"]
    if "tendcf" not in inputs or not isinstance(inputs["tendcf"], dict):
        raise ReleasePipelineError("REFUSED: site.lock missing required 'tendcf' input")
    for name, entry in inputs.items():
        if not isinstance(entry, dict):
            raise ReleasePipelineError(f"REFUSED: site.lock input {name!r} must be an object")
        for fld in ("url", "ref", "rev", "tree"):
            val = entry.get(fld)
            if not isinstance(val, str) or not val:
                raise ReleasePipelineError(f"REFUSED: site.lock input {name!r} missing {fld}")
        if not _TUF.GIT_HASH_RE.match(entry["rev"]) or not _TUF.GIT_HASH_RE.match(entry["tree"]):
            raise ReleasePipelineError(f"REFUSED: site.lock input {name!r} has invalid rev/tree hash")
    return doc, raw, _TUF.sha256_prefixed(raw)


def derive_plugin_set_plugin_free(plugins_toml_path: Path | None) -> tuple[dict[str, Any], str]:
    """Derive canonical `{in_tree, out_of_tree}` plugin set directly from `plugins.toml` (`tomllib`).

    Never installs or imports `tendcf` or any plugin (`docs/architecture/plugin-layout.md` §4 item 8).
    """
    if plugins_toml_path is None or not plugins_toml_path.exists():
        empty = {"in_tree": [], "out_of_tree": []}
        return empty, _TUF.sha256_prefixed(_TUF.jcs_bytes(empty))
    try:
        raw = _TUF.read_regular_file_nofollow(plugins_toml_path, max_bytes=1024 * 1024, label="plugins.toml")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    try:
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ReleasePipelineError(f"REFUSED: invalid plugins.toml: {exc}") from exc

    raw_plugins = parsed.get("plugins", [])
    if not isinstance(raw_plugins, list):
        raise ReleasePipelineError("REFUSED: plugins.toml [[plugins]] must be an array of tables")

    in_tree: list[str] = []
    out_of_tree: list[dict[str, str]] = []
    seen_names: set[str] = set()
    for idx, item in enumerate(raw_plugins):
        if not isinstance(item, dict):
            raise ReleasePipelineError(f"REFUSED: plugins.toml plugins[{idx}] must be a table")
        name = item.get("name")
        source = item.get("source")
        if not isinstance(name, str) or not PLUGIN_NAME_RE.match(name):
            raise ReleasePipelineError(f"REFUSED: plugins.toml plugins[{idx}] invalid name {name!r}")
        if name in seen_names:
            raise ReleasePipelineError(f"REFUSED: plugins.toml duplicate plugin name {name!r}")
        seen_names.add(name)
        if source in ("in-tree", "contrib"):
            in_tree.append(name)
        elif source == "out-of-tree":
            dist = item.get("distribution")
            ver = item.get("version")
            sha = item.get("sha256")
            if not isinstance(dist, str) or not PLUGIN_DIST_RE.match(dist):
                raise ReleasePipelineError(f"REFUSED: plugins.toml {name!r} invalid distribution {dist!r}")
            if dist.lower() in FORBIDDEN_EXTERNAL_DISTS:
                raise ReleasePipelineError(
                    f"REFUSED: plugins.toml {name!r} forbids external distribution {dist!r}"
                )
            if not isinstance(ver, str) or not PLUGIN_VER_RE.match(ver):
                raise ReleasePipelineError(f"REFUSED: plugins.toml {name!r} invalid version {ver!r}")
            if not isinstance(sha, str):
                raise ReleasePipelineError(f"REFUSED: plugins.toml {name!r} missing sha256")
            raw_sha = sha[len("sha256:"):] if sha.startswith("sha256:") else sha
            if not RAW_SHA256_RE.match(raw_sha):
                raise ReleasePipelineError(f"REFUSED: plugins.toml {name!r} invalid sha256 {sha!r}")
            out_of_tree.append(
                {
                    "name": name,
                    "distribution": dist,
                    "version": ver,
                    "sha256": f"sha256:{raw_sha}",
                }
            )
        else:
            raise ReleasePipelineError(f"REFUSED: plugins.toml {name!r} unknown source {source!r}")

    in_tree.sort()
    out_of_tree.sort(key=lambda e: (e["name"], e["distribution"], e["version"]))
    pset = {"in_tree": in_tree, "out_of_tree": out_of_tree}
    return pset, _TUF.sha256_prefixed(_TUF.jcs_bytes(pset))


def _verify_signed_attestation_jcs(
    raw: bytes,
    *,
    expected_kind: str,
    allowed_signers: Sequence[str],
    label: str,
) -> dict[str, Any]:
    """Verify a Step 6d/6e signed JCS attestation (matching `compiler/tendcf/ed25519_verify.py`)."""
    try:
        doc = _TUF.parse_canonical_json_bytes(raw, label=label)
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if doc.get("schema_version") != 1:
        raise ReleasePipelineError(f"REFUSED: {label} schema_version must be 1")
    kind = doc.get("attestation_kind")
    if not isinstance(kind, str) or not hmac.compare_digest(kind, expected_kind):
        raise ReleasePipelineError(f"REFUSED: {label} attestation_kind {kind!r} != {expected_kind!r}")
    if doc.get("sig_alg") != "ed25519":
        raise ReleasePipelineError(f"REFUSED: {label} sig_alg must be 'ed25519'")
    signer = doc.get("signer")
    try:
        pub_raw = _TUF.parse_ed25519_keyid(signer, label=f"{label} signer")
        sig_raw = _TUF.parse_ed25519_sig(doc.get("signature"), label=f"{label} signature")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if not allowed_signers:
        raise ReleasePipelineError(
            f"REFUSED: protected-base site-trust-root enrolls no authorized keys for {expected_kind!r}"
        )
    if not any(isinstance(k, str) and hmac.compare_digest(k, signer) for k in allowed_signers):
        raise ReleasePipelineError(
            f"REFUSED: {label} signer {signer!r} is not enrolled in protected-base trust root"
        )
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    payload = _TUF.jcs_bytes(unsigned)
    if not _APPROVAL.verify_ed25519(pub_raw, payload, sig_raw):
        raise ReleasePipelineError(f"REFUSED: {label} cryptographic Ed25519 verification failed")
    return doc


def verify_ceremony_marker_plugin_free(
    path: Path,
    *,
    base_trust_root: Mapping[str, Any],
    expected_site_repo: str,
    expected_head_commit: str,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify Gate 5 `ceremony-marker.json` strictly against protected-base `ceremony_keys`."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="ceremony-marker.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind="gate5-ceremony-marker",
        allowed_signers=base_trust_root.get("ceremony_keys", ()),
        label="ceremony-marker.json",
    )
    marker_id = doc.get("marker_id")
    if not isinstance(marker_id, str) or not _TUF.MARKER_ID_RE.match(marker_id):
        raise ReleasePipelineError("REFUSED: ceremony-marker.json invalid marker_id")
    if doc.get("site_repo") != expected_site_repo:
        raise ReleasePipelineError(
            f"REFUSED: ceremony-marker site_repo {doc.get('site_repo')!r} != {expected_site_repo!r}"
        )
    if doc.get("head_commit") != expected_head_commit:
        raise ReleasePipelineError(
            f"REFUSED: ceremony-marker head_commit {doc.get('head_commit')!r} != {expected_head_commit!r}"
        )
    try:
        issued = _TUF.parse_utc_timestamp(doc.get("issued_at"), label="ceremony-marker.issued_at")
        expires = _TUF.parse_utc_timestamp(doc.get("expires_at"), label="ceremony-marker.expires_at")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if expires <= issued:
        raise ReleasePipelineError("REFUSED: ceremony-marker expires_at must be strictly after issued_at")
    if current_time < issued:
        raise ReleasePipelineError("REFUSED: ceremony-marker is not yet valid (issued_at in the future)")
    if current_time >= expires:
        raise ReleasePipelineError("REFUSED: ceremony-marker has expired")
    admits = doc.get("admits")
    if not isinstance(admits, dict) or not admits:
        raise ReleasePipelineError("REFUSED: ceremony-marker admits must be a non-empty object")
    return doc


def sign_job_b_prime_approval(
    unsigned_doc: Mapping[str, Any],
    signer: _TUF.SignerBackend,
) -> bytes:
    """Sign canonical `job-b-prime-approval.json` under an enrolled `attestation_keys` signer."""
    body = {k: v for k, v in unsigned_doc.items() if k != "signature"}
    body["signer"] = signer.keyid
    body["sig_alg"] = "ed25519"
    payload = _TUF.jcs_bytes(body)
    sig = signer.sign(payload)
    body["signature"] = sig
    return _TUF.jcs_bytes(body)


def verify_job_b_prime_approval_bytes(
    raw: bytes,
    *,
    base_trust_root: Mapping[str, Any],
    expected_site_repo: str,
    expected_head_commit: str,
    expected_merged_tree: str,
    expected_job_a_run_id: str,
    expected_site_lock_sha256: str,
    expected_job_a_manifest_sha256: str,
    expected_previous_release_version: int,
    expected_gate_tools_tendcf_rev: str,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify signed `job-b-prime-approval.json` binding against merge-time state (`change-process.md` §6)."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    doc = _verify_signed_attestation_jcs(
        raw,
        expected_kind="job-b-prime-approval",
        allowed_signers=base_trust_root.get("attestation_keys", ()),
        label="job-b-prime-approval.json",
    )
    required_keys = {
        "schema_version",
        "attestation_kind",
        "site_repo",
        "head_commit",
        "head_tree",
        "job_a_run_id",
        "job_b_prime_run_id",
        "site_lock_sha256",
        "job_a_manifest_sha256",
        "previous_release_version",
        "gate_tools_tendcf_rev",
        "derived_plugin_set",
        "preview_sha256",
        "privileged_hunks_present",
        "ceremony_marker_id",
        "migration",
        "issued_at",
        "expires_at",
        "signer",
        "sig_alg",
        "signature",
    }
    if set(doc.keys()) != required_keys:
        raise ReleasePipelineError(f"REFUSED: job-b-prime-approval has unexpected keys: {sorted(doc.keys())}")
    try:
        issued = _TUF.parse_utc_timestamp(doc["issued_at"], label="approval.issued_at")
        expires = _TUF.parse_utc_timestamp(doc["expires_at"], label="approval.expires_at")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    if expires <= issued:
        raise ReleasePipelineError("REFUSED: job-b-prime-approval expires_at <= issued_at")
    if current_time < issued or current_time >= expires:
        raise ReleasePipelineError("REFUSED: job-b-prime-approval expired or not yet valid")

    checks = (
        ("site_repo", doc["site_repo"], expected_site_repo),
        ("head_commit", doc["head_commit"], expected_head_commit),
        ("head_tree (vs merged_tree)", doc["head_tree"], expected_merged_tree),
        ("job_a_run_id", doc["job_a_run_id"], expected_job_a_run_id),
        ("site_lock_sha256", doc["site_lock_sha256"], expected_site_lock_sha256),
        ("job_a_manifest_sha256", doc["job_a_manifest_sha256"], expected_job_a_manifest_sha256),
        ("previous_release_version", doc["previous_release_version"], expected_previous_release_version),
        ("gate_tools_tendcf_rev", doc["gate_tools_tendcf_rev"], expected_gate_tools_tendcf_rev),
    )
    for field_name, actual, expected in checks:
        if actual != expected:
            raise ReleasePipelineError(
                f"REFUSED: job-b-prime-approval {field_name} mismatch ({actual!r} != {expected!r}); "
                "approval does not carry — re-run gates and re-review"
            )
    return doc


# ---------------------------------------------------------------------------
# Job A manifest & target artifact verification
# ---------------------------------------------------------------------------


def load_and_verify_job_a_artifacts(
    manifest_path: Path,
    artifacts_dir: Path,
    *,
    expected_site_repo: str,
    expected_head_commit: str,
    expected_head_tree: str,
    expected_site_lock_sha256: str,
    expected_tendcf_rev: str,
    expected_tendcf_tree: str,
) -> tuple[dict[str, Any], str, dict[str, bytes]]:
    """Verify `job-a-manifest.json` and independently re-hash every file under `artifacts_dir/targets/`."""
    try:
        raw_manifest = _TUF.read_regular_file_nofollow(
            manifest_path, max_bytes=MAX_FILE_BYTES, label="job-a-manifest.json"
        )
        manifest = _TUF.parse_canonical_json_bytes(raw_manifest, label="job-a-manifest.json")
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc

    expected_keys = {
        "schema_version",
        "artifact_kind",
        "site_repo",
        "head_commit",
        "head_tree",
        "job_a_run_id",
        "site_lock_sha256",
        "tendcf_rev",
        "tendcf_tree",
        "artifacts",
    }
    if set(manifest.keys()) != expected_keys or manifest["schema_version"] != 1 or manifest["artifact_kind"] != "job-a-manifest":
        raise ReleasePipelineError("REFUSED: job-a-manifest.json invalid structure")

    for k, expected in (
        ("site_repo", expected_site_repo),
        ("head_commit", expected_head_commit),
        ("head_tree", expected_head_tree),
        ("site_lock_sha256", expected_site_lock_sha256),
        ("tendcf_rev", expected_tendcf_rev),
        ("tendcf_tree", expected_tendcf_tree),
    ):
        if manifest[k] != expected:
            raise ReleasePipelineError(
                f"REFUSED: job-a-manifest {k} ({manifest[k]!r}) does not match expected ({expected!r})"
            )
    if not isinstance(manifest["job_a_run_id"], str) or not _TUF.RUN_ID_RE.match(manifest["job_a_run_id"]):
        raise ReleasePipelineError("REFUSED: job-a-manifest invalid job_a_run_id")

    art_map = manifest["artifacts"]
    if not isinstance(art_map, dict) or len(art_map) < 2:
        raise ReleasePipelineError("REFUSED: job-a-manifest.artifacts must contain policy-tree.tar and >=1 goal file")

    # Refuse unexpected/extra files inside artifacts_dir/targets/ (no unmanifested stowaways).
    targets_subdir = artifacts_dir / "targets"
    try:
        st_sub = os.lstat(os.fspath(targets_subdir))
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: missing targets/ directory in {artifacts_dir}: {exc}") from exc
    if stat.S_ISLNK(st_sub.st_mode) or not stat.S_ISDIR(st_sub.st_mode):
        raise ReleasePipelineError(f"REFUSED: {targets_subdir} must be a real non-symlink directory")
    disk_entries = sorted(os.listdir(os.fspath(targets_subdir)))
    disk_paths = {f"targets/{name}" for name in disk_entries}
    manifest_paths = set(art_map.keys())
    if disk_paths != manifest_paths:
        extra = sorted(disk_paths - manifest_paths)
        missing = sorted(manifest_paths - disk_paths)
        raise ReleasePipelineError(
            f"REFUSED: Job A targets/ mismatch against manifest (extra={extra!r}, missing={missing!r})"
        )

    loaded_bytes: dict[str, bytes] = {}
    has_policy = False
    goal_count = 0
    for tpath, entry in sorted(art_map.items()):
        if not isinstance(tpath, str) or not _TUF.TARGET_PATH_RE.match(tpath):
            raise ReleasePipelineError(f"REFUSED: invalid target path {tpath!r} in job-a-manifest")
        if not isinstance(entry, dict) or set(entry.keys()) != {"length", "sha256"}:
            raise ReleasePipelineError(f"REFUSED: invalid artifact entry for {tpath!r}")
        expected_len = entry["length"]
        expected_sha = entry["sha256"]
        if isinstance(expected_len, bool) or not isinstance(expected_len, int) or expected_len < 1 or expected_len > MAX_TARGET_BYTES:
            raise ReleasePipelineError(f"REFUSED: invalid length for {tpath!r}")
        if not isinstance(expected_sha, str) or not _TUF.PREFIXED_SHA256_RE.match(expected_sha):
            raise ReleasePipelineError(f"REFUSED: invalid sha256 for {tpath!r}")
        try:
            data = _TUF.read_file_in_dir_nofollow(
                artifacts_dir, tuple(tpath.split("/")), max_bytes=expected_len, label=f"Job A artifact {tpath}"
            )
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        if len(data) != expected_len:
            raise ReleasePipelineError(f"REFUSED: Job A artifact {tpath!r} length {len(data)} != {expected_len}")
        actual_sha = _TUF.sha256_prefixed(data)
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise ReleasePipelineError(
                f"REFUSED: Job A artifact {tpath!r} SHA-256 {actual_sha} != manifest {expected_sha}"
            )
        loaded_bytes[tpath] = data
        if tpath == "targets/policy-tree.tar":
            has_policy = True
        elif tpath.endswith(".goal.json"):
            goal_count += 1

    if not has_policy or goal_count < 1:
        raise ReleasePipelineError(
            "REFUSED: job-a-manifest must include 'targets/policy-tree.tar' and >=1 '*.goal.json'"
        )
    return manifest, _TUF.sha256_prefixed(raw_manifest), loaded_bytes


# ---------------------------------------------------------------------------
# Gate 1 + Pre-Job-A Hold Check (`preflight`)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PreflightResult:
    ok: bool
    hold_triggers: tuple[str, ...]
    added_inputs: tuple[str, ...]
    changed_urls: tuple[tuple[str, str], ...]
    trust_root_changed: bool
    trust_root_head_sha256: str | None
    without_ai_lowered_to: str | None
    plugin_set_changed: bool
    derived_plugin_set: Mapping[str, Any]
    plugin_set_sha256: str
    ceremony_marker_id: str | None


def run_job_b_prime_preflight(
    *,
    site_repo: str,
    head_commit: str,
    base_trust_root_path: Path,
    head_trust_root_path: Path | None,
    base_site_lock_path: Path | None,
    head_site_lock_path: Path,
    base_plugins_toml_path: Path | None = None,
    head_plugins_toml_path: Path | None = None,
    ceremony_marker_path: Path | None = None,
    now: datetime.datetime | None = None,
) -> PreflightResult:
    """Plugin-free Job B' preflight: Gate 1 trust-root anchor + Job A hold enforcement."""
    base_tr, base_tr_raw = load_trust_root_plugin_free(base_trust_root_path)
    head_lock, _, _ = load_site_lock_plugin_free(head_site_lock_path)
    base_lock = load_site_lock_plugin_free(base_site_lock_path)[0] if (base_site_lock_path and base_site_lock_path.exists()) else None

    # 1. Gate 1 hard refusal (NEVER held for marker): tendcf pin MUST match protected-base trust root.
    head_tendcf = head_lock["inputs"]["tendcf"]
    if head_tendcf["url"] != base_tr["tendcf"]["url"]:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 tendcf url {head_tendcf['url']!r} != protected-base trust root "
            f"{base_tr['tendcf']['url']!r} (a ceremony marker never admits a tendcf fork)"
        )
    if head_tendcf["ref"] not in base_tr["tendcf"]["branches"]:
        raise ReleasePipelineError(
            f"REFUSED: Gate 1 tendcf ref {head_tendcf['ref']!r} not in protected-base trust root branches "
            f"{base_tr['tendcf']['branches']!r}"
        )

    # 2. Trust-root change detection (and hard refusal if combined with moving tendcf pin!).
    trust_root_changed = False
    trust_root_head_sha: str | None = None
    without_ai_lowered_to: str | None = None
    if head_trust_root_path is not None and head_trust_root_path.exists():
        head_tr, head_tr_raw = load_trust_root_plugin_free(head_trust_root_path)
        if head_tr_raw != base_tr_raw:
            trust_root_changed = True
            trust_root_head_sha = _TUF.sha256_prefixed(head_tr_raw)
            base_wai = WITHOUT_AI_STRICTNESS[base_tr["external_import"]["without_ai"]]
            head_wai = WITHOUT_AI_STRICTNESS[head_tr["external_import"]["without_ai"]]
            if head_wai < base_wai:
                without_ai_lowered_to = head_tr["external_import"]["without_ai"]
    elif head_trust_root_path is not None and not head_trust_root_path.exists():
        trust_root_changed = True
        trust_root_head_sha = "absent"

    if trust_root_changed and base_lock is not None:
        base_tendcf = base_lock["inputs"]["tendcf"]
        if (head_tendcf["rev"], head_tendcf["tree"]) != (base_tendcf["rev"], base_tendcf["tree"]):
            raise ReleasePipelineError(
                "REFUSED: Gate 1 forbids changing site-trust-root.json and moving the tendcf pin "
                "in the same pull request (change-process.md §2 rule 6)"
            )

    # 3. Added inputs & changed URLs vs base site.lock.
    added_inputs: list[str] = []
    changed_urls: list[tuple[str, str]] = []
    if base_lock is not None:
        base_inputs = base_lock["inputs"]
        for name, entry in sorted(head_lock["inputs"].items()):
            if name not in base_inputs:
                added_inputs.append(name)
            elif entry["url"] != base_inputs[name]["url"]:
                changed_urls.append((name, entry["url"]))

    # 4. Plugin-free plugin-set derivation & change detection.
    base_pset, base_pset_sha = derive_plugin_set_plugin_free(base_plugins_toml_path)
    head_pset, head_pset_sha = derive_plugin_set_plugin_free(head_plugins_toml_path)
    plugin_set_changed = head_pset_sha != base_pset_sha

    hold_triggers: list[str] = []
    if added_inputs:
        hold_triggers.append(f"added_inputs={added_inputs}")
    if changed_urls:
        hold_triggers.append(f"changed_urls={[n for n, _ in changed_urls]}")
    if trust_root_changed:
        hold_triggers.append("trust_root_changed")
    if without_ai_lowered_to is not None:
        hold_triggers.append(f"without_ai_lowered_to={without_ai_lowered_to}")
    if plugin_set_changed:
        hold_triggers.append("plugin_set_changed")

    marker_id: str | None = None
    if hold_triggers:
        if ceremony_marker_path is None:
            raise ReleasePipelineError(
                "REFUSED: Job A HELD — privileged preflight change(s) require a Gate 5 ceremony marker "
                f"before throwaway Job A may compile: {', '.join(hold_triggers)}"
            )
        cm = verify_ceremony_marker_plugin_free(
            ceremony_marker_path,
            base_trust_root=base_tr,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            now=now,
        )
        admits = cm["admits"]
        if added_inputs:
            admitted_added = set(admits.get("added_inputs", ()))
            missing_added = [n for n in added_inputs if n not in admitted_added]
            if missing_added:
                raise ReleasePipelineError(
                    f"REFUSED: ceremony marker {cm['marker_id']!r} does not admit added_inputs {missing_added!r}"
                )
        if changed_urls:
            admitted_urls = {
                (e["input"], e["url"]) for e in admits.get("changed_urls", ()) if isinstance(e, dict)
            }
            missing_urls = [pair for pair in changed_urls if pair not in admitted_urls]
            if missing_urls:
                raise ReleasePipelineError(
                    f"REFUSED: ceremony marker {cm['marker_id']!r} does not admit changed_urls {missing_urls!r}"
                )
        if trust_root_changed and admits.get("trust_root_change_sha256") != trust_root_head_sha:
            raise ReleasePipelineError(
                f"REFUSED: ceremony marker {cm['marker_id']!r} trust_root_change_sha256 mismatch"
            )
        if without_ai_lowered_to is not None and admits.get("without_ai_lowered_to") != without_ai_lowered_to:
            raise ReleasePipelineError(
                f"REFUSED: ceremony marker {cm['marker_id']!r} does not admit without_ai_lowered_to={without_ai_lowered_to!r}"
            )
        if plugin_set_changed and admits.get("plugin_set_sha256") != head_pset_sha:
            raise ReleasePipelineError(
                f"REFUSED: ceremony marker {cm['marker_id']!r} plugin_set_sha256 mismatch "
                f"(expected {head_pset_sha})"
            )
        marker_id = str(cm["marker_id"])

    return PreflightResult(
        ok=True,
        hold_triggers=tuple(hold_triggers),
        added_inputs=tuple(added_inputs),
        changed_urls=tuple(changed_urls),
        trust_root_changed=trust_root_changed,
        trust_root_head_sha256=trust_root_head_sha,
        without_ai_lowered_to=without_ai_lowered_to,
        plugin_set_changed=plugin_set_changed,
        derived_plugin_set=head_pset,
        plugin_set_sha256=head_pset_sha,
        ceremony_marker_id=marker_id,
    )


# ---------------------------------------------------------------------------
# Plugin-Free Gates 3, 4, and 5 (shared by Job B' and Job B!)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class GateEvaluationResult:
    manifest: Mapping[str, Any]
    manifest_sha256: str
    artifacts: Mapping[str, bytes]
    derived_plugin_set: Mapping[str, Any]
    plugin_set_sha256: str
    preview_doc: Mapping[str, Any]
    preview_bytes: bytes
    preview_sha256: str
    privileged_hunks_present: bool
    ceremony_marker_id: str | None


def _load_previous_goal_and_policy(
    previous_release_dir: Path | None,
    *,
    previous_release_version: int,
) -> tuple[dict[str, dict[str, Any]], str | None]:
    """Load previous release's goal files and policy-tree SHA-256 (empty for first release v0)."""
    if previous_release_version == 0:
        if previous_release_dir is not None:
            raise ReleasePipelineError(
                "REFUSED: --previous-release-dir cannot be combined with --previous-release-version 0"
            )
        return {}, None
    if previous_release_dir is None:
        raise ReleasePipelineError(
            f"REFUSED: previous_release_version={previous_release_version} requires --previous-release-dir"
        )
    targets_dir = previous_release_dir / "targets"
    try:
        st = os.lstat(os.fspath(targets_dir))
    except OSError as exc:
        raise ReleasePipelineError(f"REFUSED: cannot open previous release targets/: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ReleasePipelineError("REFUSED: previous release targets/ must be a non-symlink directory")
    prev_goals: dict[str, dict[str, Any]] = {}
    prev_policy_sha: str | None = None
    for name in sorted(os.listdir(os.fspath(targets_dir))):
        tpath = f"targets/{name}"
        if not _TUF.TARGET_PATH_RE.match(tpath):
            raise ReleasePipelineError(f"REFUSED: unexpected file {tpath!r} in previous release targets/")
        try:
            data = _TUF.read_file_in_dir_nofollow(
                previous_release_dir, ("targets", name), max_bytes=MAX_TARGET_BYTES, label=f"previous {tpath}"
            )
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        if name == "policy-tree.tar":
            prev_policy_sha = _TUF.sha256_prefixed(data)
        elif name.endswith(".goal.json"):
            try:
                prev_goals[tpath] = _TUF.parse_canonical_json_bytes(data, label=f"previous {tpath}")
            except _TUF.TufReleaseError as exc:
                raise ReleasePipelineError(str(exc)) from exc
    if prev_policy_sha is None:
        raise ReleasePipelineError("REFUSED: previous release missing targets/policy-tree.tar")
    return prev_goals, prev_policy_sha


def _check_cross_host_isolation(
    goals_by_path: Mapping[str, Mapping[str, Any]],
    projections_by_path: Mapping[str, bytes],
) -> None:
    """Gate 4 cross-host leak check (`plugin-layout.md` §4 item 4): host A's host key must never appear in host B."""
    host_identities: dict[str, str] = {}
    for tpath, goal in sorted(goals_by_path.items()):
        host_key = goal.get("host")
        if not isinstance(host_key, str) or not _TUF.ED25519_KEY_ID_RE.match(host_key):
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath} missing valid ed25519 host key")
        host_identities[tpath] = host_key

    for target_path, proj_bytes in sorted(projections_by_path.items()):
        proj_text = proj_bytes.decode("utf-8")
        goal_text = _TUF.jcs_bytes(goals_by_path[target_path]).decode("utf-8")
        for other_path, other_key in sorted(host_identities.items()):
            if other_path == target_path:
                continue
            if other_key in proj_text or other_key in goal_text:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 4 cross-host isolation failure — {other_path}'s host key "
                    f"({other_key}) leaked into {target_path}"
                )


def evaluate_gates_3_to_5(
    *,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    base_trust_root: Mapping[str, Any],
    site_lock_doc: Mapping[str, Any],
    site_lock_sha256: str,
    manifest_path: Path,
    artifacts_dir: Path,
    previous_release_version: int,
    previous_release_dir: Path | None,
    plugins_toml_path: Path | None,
    previous_plugins_toml_path: Path | None = None,
    ceremony_marker_path: Path | None = None,
    host_ceilings: Mapping[str, int] | None = None,
    migration: bool = False,
    tools_changed: bool = False,
    workflow_or_signer_change_sha256: str | None = None,
    non_descendant_pins: Sequence[tuple[str, str, str]] = (),
    break_glass: bool = False,
    goal_validator: Callable[[str, Path], None] | None = None,
    now: datetime.datetime | None = None,
) -> GateEvaluationResult:
    """Execute plugin-free Gates 3, 4, and 5 over Job A's artifacts and return canonical preview."""
    tendcf_in = site_lock_doc["inputs"]["tendcf"]
    manifest, manifest_sha256, artifacts = load_and_verify_job_a_artifacts(
        manifest_path,
        artifacts_dir,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        expected_head_tree=head_tree,
        expected_site_lock_sha256=site_lock_sha256,
        expected_tendcf_rev=tendcf_in["rev"],
        expected_tendcf_tree=tendcf_in["tree"],
    )

    derived_pset, pset_sha256 = derive_plugin_set_plugin_free(plugins_toml_path)
    prev_pset_sha = (
        derive_plugin_set_plugin_free(previous_plugins_toml_path)[1]
        if previous_plugins_toml_path is not None
        else None
    )
    plugin_set_changed = prev_pset_sha is not None and pset_sha256 != prev_pset_sha

    prev_goals, prev_policy_sha = _load_previous_goal_and_policy(
        previous_release_dir, previous_release_version=previous_release_version
    )

    # Gate 3 + Gate 4: canonical JCS goal files, schema_version/ceiling, projector + cross-host check.
    goals_by_path: dict[str, dict[str, Any]] = {}
    projections_by_path: dict[str, bytes] = {}
    for tpath, raw_bytes in sorted(artifacts.items()):
        if not tpath.endswith(".goal.json"):
            continue
        try:
            goal_doc = _TUF.parse_canonical_json_bytes(raw_bytes, label=f"Gate 3 {tpath}")
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath}: {exc}") from exc
        sv = goal_doc.get("schema_version")
        if isinstance(sv, bool) or not isinstance(sv, int) or sv < 1:
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath} invalid schema_version {sv!r}")
        if sv != _APPROVAL.SUPPORTED_SCHEMA_VERSION:
            raise ReleasePipelineError(
                f"REFUSED: Gate 3 {tpath} schema_version {sv} != supported {_APPROVAL.SUPPORTED_SCHEMA_VERSION}"
            )
        host_key = goal_doc.get("host")
        if not isinstance(host_key, str) or not _TUF.ED25519_KEY_ID_RE.match(host_key):
            raise ReleasePipelineError(f"REFUSED: Gate 3 {tpath} missing valid ed25519 host key")

        # Gate 5 schema ceiling check (nobody gets stranded, guide §7).
        if host_ceilings is not None:
            ceiling = host_ceilings.get(host_key, host_ceilings.get(tpath))
            if ceiling is not None and sv > ceiling:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 host {host_key!r} ({tpath}) goal schema_version {sv} "
                    f"exceeds reported schema_ceiling {ceiling}"
                )

        # Gate 3 external schema_lint validation (when configured for full Gate 3 schema + cross-entry check).
        if goal_validator is not None:
            goal_validator(tpath, artifacts_dir / Path(*tpath.split("/")))

        # Gate 4: project with pure-stdlib reference projector.
        try:
            projected = _PROJECTOR.project(goal_doc)
            proj_bytes = bytes(projected) if isinstance(projected, (bytes, bytearray)) else _TUF.jcs_bytes(projected)
        except Exception as exc:  # noqa: BLE001
            raise ReleasePipelineError(f"REFUSED: Gate 4 projector failed on {tpath}: {exc}") from exc

        goals_by_path[tpath] = goal_doc
        projections_by_path[tpath] = proj_bytes

    _check_cross_host_isolation(goals_by_path, projections_by_path)

    # Gate 5: authoritative per-host diffs + policy-tree diff + all privileged-change checks.
    policy_sha = _TUF.sha256_prefixed(artifacts["targets/policy-tree.tar"])
    policy_tree_changed = prev_policy_sha is not None and not hmac.compare_digest(policy_sha, prev_policy_sha)

    per_host_previews: dict[str, dict[str, Any]] = {}
    any_goal_changed = False
    privileged_hunks_present = policy_tree_changed

    for tpath, goal_doc in sorted(goals_by_path.items()):
        prev_goal = prev_goals.get(tpath)
        if prev_goal is not None:
            prev_sv = prev_goal.get("schema_version")
            curr_sv = goal_doc.get("schema_version")
            if isinstance(prev_sv, int) and isinstance(curr_sv, int) and curr_sv < prev_sv:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 FORBIDS moving backwards across a schema_version bump "
                    f"on {tpath} ({prev_sv} -> {curr_sv}; roll forward instead)"
                )
            byte_identical = _TUF.jcs_bytes(prev_goal) == _TUF.jcs_bytes(goal_doc)
            if byte_identical:
                per_host_previews[tpath] = {
                    "status": "unchanged",
                    "ceremony_class": "ordinary",
                    "hunk_count": 0,
                    "diff_sha256": None,
                    "goal_sha256": _TUF.sha256_prefixed(artifacts[tpath]),
                    "projection_sha256": _TUF.sha256_prefixed(projections_by_path[tpath]),
                }
            else:
                any_goal_changed = True
                try:
                    diff_doc = _APPROVAL.compute_authoritative_diff(prev_goal, goal_doc, goal_doc["host"])
                    ceremony_class, _ = _APPROVAL.analyze_diff_classes(diff_doc)
                except Exception as exc:  # noqa: BLE001
                    raise ReleasePipelineError(
                        f"REFUSED: Gate 5 authoritative diff failed on {tpath}: {exc}"
                    ) from exc
                hunks_map = diff_doc.get("hunks", {})
                cov_map = diff_doc.get("coverage_changes", {})
                hunk_count = (
                    sum(len(ids) for kinds in hunks_map.values() for ids in kinds.values())
                    + len(cov_map)
                )
                if ceremony_class in ("privileged", "baseline"):
                    privileged_hunks_present = True
                if migration and hunk_count > 0:
                    raise ReleasePipelineError(
                        f"REFUSED: Gate 5 migration release has non-empty semantic diff ({hunk_count} hunk(s)) on {tpath}"
                    )
                per_host_previews[tpath] = {
                    "status": "changed",
                    "ceremony_class": ceremony_class,
                    "hunk_count": hunk_count,
                    "diff_sha256": _TUF.sha256_prefixed(_TUF.jcs_bytes(diff_doc)),
                    "goal_sha256": _TUF.sha256_prefixed(artifacts[tpath]),
                    "projection_sha256": _TUF.sha256_prefixed(projections_by_path[tpath]),
                }
        else:
            if previous_release_version > 0:
                any_goal_changed = True
                privileged_hunks_present = True
            if migration and previous_release_version > 0:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 migration release cannot add new host {tpath}"
                )
            per_host_previews[tpath] = {
                "status": "initial" if previous_release_version == 0 else "added",
                "ceremony_class": "baseline",
                "hunk_count": 0,
                "diff_sha256": None,
                "goal_sha256": _TUF.sha256_prefixed(artifacts[tpath]),
                "projection_sha256": _TUF.sha256_prefixed(projections_by_path[tpath]),
            }

    removed_hosts = sorted(set(prev_goals.keys()) - set(goals_by_path.keys()))
    if removed_hosts:
        any_goal_changed = True
        privileged_hunks_present = True
        if migration:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 migration release cannot remove hosts {removed_hosts!r}"
            )

    # Gate 5 tools-bump byte-identity rule (change-process.md §6, operator ruling 18).
    if tools_changed and previous_release_version > 0 and (any_goal_changed or policy_tree_changed):
        raise ReleasePipelineError(
            "REFUSED: Gate 5 tools/schema/projector tendcf bump MUST ship as a pin-only release "
            "with byte-identical goal files and unchanged policy-tree.tar"
        )

    preview_doc: dict[str, Any] = {
        "schema_version": 1,
        "preview_kind": "job-b-prime-preview",
        "site_repo": site_repo,
        "head_commit": head_commit,
        "head_tree": head_tree,
        "previous_release_version": previous_release_version,
        "site_lock_sha256": site_lock_sha256,
        "job_a_manifest_sha256": manifest_sha256,
        "derived_plugin_set": derived_pset,
        "policy_tree_sha256": policy_sha,
        "policy_tree_changed": policy_tree_changed,
        "removed_hosts": removed_hosts,
        "hosts": per_host_previews,
    }
    preview_bytes = _TUF.jcs_bytes(preview_doc)
    preview_sha256 = _TUF.sha256_prefixed(preview_bytes)

    # Gate 5 ceremony marker requirements across ALL privileged changes.
    needs_marker = (
        privileged_hunks_present
        or tools_changed
        or plugin_set_changed
        or workflow_or_signer_change_sha256 is not None
        or bool(non_descendant_pins)
        or break_glass
    )
    marker_id: str | None = None
    if needs_marker:
        if ceremony_marker_path is None:
            reasons: list[str] = []
            if privileged_hunks_present:
                reasons.append("privileged_hunks_or_policy_tree_changed")
            if tools_changed:
                reasons.append("tools_bump")
            if plugin_set_changed:
                reasons.append("plugin_set_changed")
            if workflow_or_signer_change_sha256 is not None:
                reasons.append("workflow_or_signer_change")
            if non_descendant_pins:
                reasons.append("non_descendant_pins")
            if break_glass:
                reasons.append("break_glass")
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 requires a verified ceremony marker for: {', '.join(reasons)}"
            )
        cm = verify_ceremony_marker_plugin_free(
            ceremony_marker_path,
            base_trust_root=base_trust_root,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            now=now,
        )
        admits = cm["admits"]
        if privileged_hunks_present and admits.get("privileged_preview_sha256") != preview_sha256:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {cm['marker_id']!r} privileged_preview_sha256 mismatch "
                f"(expected {preview_sha256})"
            )
        if tools_changed and admits.get("tools_bump_tendcf_rev") != tendcf_in["rev"]:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {cm['marker_id']!r} tools_bump_tendcf_rev mismatch "
                f"(expected {tendcf_in['rev']})"
            )
        if plugin_set_changed and admits.get("plugin_set_sha256") != pset_sha256:
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {cm['marker_id']!r} plugin_set_sha256 mismatch"
            )
        if (
            workflow_or_signer_change_sha256 is not None
            and admits.get("workflow_or_signer_change_sha256") != workflow_or_signer_change_sha256
        ):
            raise ReleasePipelineError(
                f"REFUSED: Gate 5 ceremony marker {cm['marker_id']!r} workflow_or_signer_change_sha256 mismatch"
            )
        if non_descendant_pins:
            admitted_nd = {
                (e["input"], e["rev"], e["tree"])
                for e in admits.get("non_descendant_pins", ())
                if isinstance(e, dict)
            }
            missing_nd = [p for p in non_descendant_pins if p not in admitted_nd]
            if missing_nd:
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 ceremony marker {cm['marker_id']!r} missing non_descendant_pins {missing_nd!r}"
                )
        if break_glass:
            bg = admits.get("break_glass")
            if not isinstance(bg, dict) or bg.get("enabled") is not True or not isinstance(bg.get("reason"), str) or not bg["reason"].strip():
                raise ReleasePipelineError(
                    f"REFUSED: Gate 5 break-glass release requires ceremony marker admitting break_glass.enabled=true"
                )
        marker_id = str(cm["marker_id"])
    elif ceremony_marker_path is not None:
        # Even when optional, if supplied we still verify it strictly.
        cm = verify_ceremony_marker_plugin_free(
            ceremony_marker_path,
            base_trust_root=base_trust_root,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            now=now,
        )
        marker_id = str(cm["marker_id"])

    return GateEvaluationResult(
        manifest=manifest,
        manifest_sha256=manifest_sha256,
        artifacts=artifacts,
        derived_plugin_set=derived_pset,
        plugin_set_sha256=pset_sha256,
        preview_doc=preview_doc,
        preview_bytes=preview_bytes,
        preview_sha256=preview_sha256,
        privileged_hunks_present=privileged_hunks_present,
        ceremony_marker_id=marker_id,
    )


# ---------------------------------------------------------------------------
# Job B' (produce preview + signed approval) & Job B (verify + TUF sign)
# ---------------------------------------------------------------------------


def make_schema_lint_goal_validator(schema_lint_path: Path) -> Callable[[str, Path], None]:
    """Build a Gate 3 `goal_validator` that invokes `tools/schema_lint.py --check-goal-file`."""
    resolved = schema_lint_path.resolve()

    def _validate(tpath: str, file_path: Path) -> None:
        res = subprocess.run(
            [os.fspath(resolved), "--check-goal-file", os.fspath(file_path)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if res.returncode != 0:
            detail = (res.stdout + "\n" + res.stderr).strip()[:400]
            raise ReleasePipelineError(f"REFUSED: Gate 3 schema_lint failed on {tpath}: {detail}")

    return _validate


def run_job_b_prime(
    *,
    site_repo: str,
    head_commit: str,
    head_tree: str,
    job_b_prime_run_id: str,
    gate_tools_tendcf_rev: str,
    base_trust_root_path: Path,
    site_lock_path: Path,
    manifest_path: Path,
    artifacts_dir: Path,
    output_dir: Path,
    attestation_signer: _TUF.SignerBackend,
    previous_release_version: int = 0,
    previous_release_dir: Path | None = None,
    plugins_toml_path: Path | None = None,
    previous_plugins_toml_path: Path | None = None,
    ceremony_marker_path: Path | None = None,
    host_ceilings: Mapping[str, int] | None = None,
    migration: bool = False,
    tools_changed: bool = False,
    workflow_or_signer_change_sha256: str | None = None,
    non_descendant_pins: Sequence[tuple[str, str, str]] = (),
    approval_ttl_seconds: int = 24 * 3600,
    goal_validator: Callable[[str, Path], None] | None = None,
    now: datetime.datetime | None = None,
) -> tuple[GateEvaluationResult, bytes]:
    """Run plugin-free Job B': evaluate Gates 3–5, write `preview.json` and signed `job-b-prime-approval.json`."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if not _TUF.RUN_ID_RE.match(job_b_prime_run_id):
        raise ReleasePipelineError(f"REFUSED: invalid job_b_prime_run_id {job_b_prime_run_id!r}")
    if not _TUF.GIT_HASH_RE.match(gate_tools_tendcf_rev):
        raise ReleasePipelineError(f"REFUSED: invalid gate_tools_tendcf_rev {gate_tools_tendcf_rev!r}")
    if approval_ttl_seconds < 60:
        raise ReleasePipelineError("REFUSED: approval_ttl_seconds must be >= 60")

    base_tr, _ = load_trust_root_plugin_free(base_trust_root_path)
    if attestation_signer.keyid not in base_tr.get("attestation_keys", ()):
        raise ReleasePipelineError(
            f"REFUSED: attestation signer {attestation_signer.keyid!r} is not enrolled in "
            "protected-base site-trust-root.json attestation_keys"
        )
    site_lock_doc, _, site_lock_sha256 = load_site_lock_plugin_free(site_lock_path)

    eval_res = evaluate_gates_3_to_5(
        site_repo=site_repo,
        head_commit=head_commit,
        head_tree=head_tree,
        base_trust_root=base_tr,
        site_lock_doc=site_lock_doc,
        site_lock_sha256=site_lock_sha256,
        manifest_path=manifest_path,
        artifacts_dir=artifacts_dir,
        previous_release_version=previous_release_version,
        previous_release_dir=previous_release_dir,
        plugins_toml_path=plugins_toml_path,
        previous_plugins_toml_path=previous_plugins_toml_path,
        ceremony_marker_path=ceremony_marker_path,
        host_ceilings=host_ceilings,
        migration=migration,
        tools_changed=tools_changed,
        workflow_or_signer_change_sha256=workflow_or_signer_change_sha256,
        non_descendant_pins=non_descendant_pins,
        break_glass=False,
        goal_validator=goal_validator,
        now=current_time,
    )

    unsigned_approval = {
        "schema_version": 1,
        "attestation_kind": "job-b-prime-approval",
        "site_repo": site_repo,
        "head_commit": head_commit,
        "head_tree": head_tree,
        "job_a_run_id": eval_res.manifest["job_a_run_id"],
        "job_b_prime_run_id": job_b_prime_run_id,
        "site_lock_sha256": site_lock_sha256,
        "job_a_manifest_sha256": eval_res.manifest_sha256,
        "previous_release_version": previous_release_version,
        "gate_tools_tendcf_rev": gate_tools_tendcf_rev,
        "derived_plugin_set": eval_res.derived_plugin_set,
        "preview_sha256": eval_res.preview_sha256,
        "privileged_hunks_present": eval_res.privileged_hunks_present,
        "ceremony_marker_id": eval_res.ceremony_marker_id,
        "migration": migration,
        "issued_at": _TUF.format_utc_timestamp(current_time),
        "expires_at": _TUF.format_utc_timestamp(current_time + datetime.timedelta(seconds=approval_ttl_seconds)),
    }
    approval_bytes = sign_job_b_prime_approval(unsigned_approval, attestation_signer)
    # Self-verify signed approval before writing.
    verify_job_b_prime_approval_bytes(
        approval_bytes,
        base_trust_root=base_tr,
        expected_site_repo=site_repo,
        expected_head_commit=head_commit,
        expected_merged_tree=head_tree,
        expected_job_a_run_id=eval_res.manifest["job_a_run_id"],
        expected_site_lock_sha256=site_lock_sha256,
        expected_job_a_manifest_sha256=eval_res.manifest_sha256,
        expected_previous_release_version=previous_release_version,
        expected_gate_tools_tendcf_rev=gate_tools_tendcf_rev,
        now=current_time,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(output_dir / "preview.json", eval_res.preview_bytes, mode=0o644)
    _TUF.atomic_write_bytes(output_dir / "job-b-prime-approval.json", approval_bytes, mode=0o644)
    return eval_res, approval_bytes


def run_job_b(
    *,
    site_repo: str,
    head_commit: str,
    merged_tree: str,
    gate_tools_tendcf_rev: str,
    base_trust_root_path: Path,
    trusted_tuf_root_path: Path,
    site_lock_path: Path,
    manifest_path: Path,
    artifacts_dir: Path,
    output_release_dir: Path,
    targets_signers: Sequence[_TUF.SignerBackend],
    snapshot_signers: Sequence[_TUF.SignerBackend],
    timestamp_signers: Sequence[_TUF.SignerBackend],
    signer_backend: str = "ci-env-secret",
    signer_path: str = "job-b-ci",
    approval_path: Path | None = None,
    previous_release_version: int = 0,
    previous_release_dir: Path | None = None,
    previous_hwm: _TUF.HighWaterMarkState | None = None,
    plugins_toml_path: Path | None = None,
    previous_plugins_toml_path: Path | None = None,
    ceremony_marker_path: Path | None = None,
    host_ceilings: Mapping[str, int] | None = None,
    migration: bool = False,
    tools_changed: bool = False,
    workflow_or_signer_change_sha256: str | None = None,
    non_descendant_pins: Sequence[tuple[str, str, str]] = (),
    break_glass: bool = False,
    goal_validator: Callable[[str, Path], None] | None = None,
    now: datetime.datetime | None = None,
) -> _TUF.VerifiedRelease:
    """Run protected plugin-free Job B: verify approval binding, re-run Gates 3–5, and sign TUF release."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if not _TUF.GIT_HASH_RE.match(gate_tools_tendcf_rev):
        raise ReleasePipelineError(f"REFUSED: invalid gate_tools_tendcf_rev {gate_tools_tendcf_rev!r}")
    if previous_hwm is not None and previous_hwm.targets_version != previous_release_version:
        raise ReleasePipelineError(
            f"REFUSED: previous_hwm.targets_version ({previous_hwm.targets_version}) != "
            f"previous_release_version ({previous_release_version})"
        )

    base_tr, _ = load_trust_root_plugin_free(base_trust_root_path)
    site_lock_doc, _, site_lock_sha256 = load_site_lock_plugin_free(site_lock_path)
    try:
        trusted_root_bytes = _TUF.read_regular_file_nofollow(
            trusted_tuf_root_path, max_bytes=MAX_FILE_BYTES, label="trusted TUF root.json"
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc

    # Re-run Gates 3–5 independently inside Job B (never blindly trust Job B'!).
    eval_res = evaluate_gates_3_to_5(
        site_repo=site_repo,
        head_commit=head_commit,
        head_tree=merged_tree,
        base_trust_root=base_tr,
        site_lock_doc=site_lock_doc,
        site_lock_sha256=site_lock_sha256,
        manifest_path=manifest_path,
        artifacts_dir=artifacts_dir,
        previous_release_version=previous_release_version,
        previous_release_dir=previous_release_dir,
        plugins_toml_path=plugins_toml_path,
        previous_plugins_toml_path=previous_plugins_toml_path,
        ceremony_marker_path=ceremony_marker_path,
        host_ceilings=host_ceilings,
        migration=migration,
        tools_changed=tools_changed,
        workflow_or_signer_change_sha256=workflow_or_signer_change_sha256,
        non_descendant_pins=non_descendant_pins,
        break_glass=break_glass,
        goal_validator=goal_validator,
        now=current_time,
    )

    job_b_prime_run_id: str | None = None
    if not break_glass:
        if approval_path is None:
            raise ReleasePipelineError(
                "REFUSED: non-break-glass Job B signing requires signed job-b-prime-approval.json "
                "('Signed is what was reviewed')"
            )
        try:
            approval_raw = _TUF.read_regular_file_nofollow(
                approval_path, max_bytes=MAX_FILE_BYTES, label="job-b-prime-approval.json"
            )
        except _TUF.TufReleaseError as exc:
            raise ReleasePipelineError(str(exc)) from exc
        approval = verify_job_b_prime_approval_bytes(
            approval_raw,
            base_trust_root=base_tr,
            expected_site_repo=site_repo,
            expected_head_commit=head_commit,
            expected_merged_tree=merged_tree,
            expected_job_a_run_id=eval_res.manifest["job_a_run_id"],
            expected_site_lock_sha256=site_lock_sha256,
            expected_job_a_manifest_sha256=eval_res.manifest_sha256,
            expected_previous_release_version=previous_release_version,
            expected_gate_tools_tendcf_rev=gate_tools_tendcf_rev,
            now=current_time,
        )
        # Re-check recomputed preview digest, plugin set, ceremony marker, and migration flag!
        if approval["preview_sha256"] != eval_res.preview_sha256:
            raise ReleasePipelineError(
                f"REFUSED: Job B recomputed preview_sha256 ({eval_res.preview_sha256}) != "
                f"approved ({approval['preview_sha256']}); approval does not carry"
            )
        if approval["derived_plugin_set"] != eval_res.derived_plugin_set:
            raise ReleasePipelineError(
                "REFUSED: Job B recomputed derived_plugin_set != approved derived_plugin_set"
            )
        if approval["ceremony_marker_id"] != eval_res.ceremony_marker_id:
            raise ReleasePipelineError(
                f"REFUSED: Job B ceremony_marker_id ({eval_res.ceremony_marker_id!r}) != "
                f"approved ({approval['ceremony_marker_id']!r})"
            )
        if approval["migration"] != migration:
            raise ReleasePipelineError("REFUSED: Job B migration flag != approved migration flag")
        job_b_prime_run_id = str(approval["job_b_prime_run_id"])
    else:
        if signer_path != "break-glass":
            raise ReleasePipelineError("REFUSED: break_glass=True requires signer_path='break-glass'")

    # Stage verified artifacts into output_release_dir/targets/ atomically.
    out_targets_dir = output_release_dir / "targets"
    out_targets_dir.mkdir(parents=True, exist_ok=True)
    target_digests: dict[str, tuple[int, str]] = {}
    for tpath, data in sorted(eval_res.artifacts.items()):
        rel_name = tpath.split("/", 1)[1]
        _TUF.atomic_write_bytes(out_targets_dir / rel_name, data, mode=0o644)
        target_digests[tpath] = (len(data), _TUF.sha256_hex(data))

    tendcf_in = site_lock_doc["inputs"]["tendcf"]
    next_version = previous_release_version + 1
    custom = {
        "release_number": next_version,
        "site_repo": site_repo,
        "site_private_commit": head_commit,
        "site_private_tree": merged_tree,
        "site_lock_sha256": site_lock_sha256,
        "tendcf_rev": tendcf_in["rev"],
        "tendcf_tree": tendcf_in["tree"],
        "gate_tools_tendcf_rev": gate_tools_tendcf_rev,
        "plugin_set": eval_res.derived_plugin_set,
        "signer_backend": signer_backend,
        "signer_path": signer_path,
        "break_glass": break_glass,
        "job_a_run_id": None if break_glass else eval_res.manifest["job_a_run_id"],
        "job_b_prime_run_id": None if break_glass else job_b_prime_run_id,
        "ceremony_marker_id": eval_res.ceremony_marker_id,
    }
    try:
        verified = _TUF.build_and_sign_tuf_release(
            trusted_root_bytes=trusted_root_bytes,
            release_dir=output_release_dir,
            target_digests=target_digests,
            custom=custom,
            release_version=next_version,
            targets_signers=targets_signers,
            snapshot_signers=snapshot_signers,
            timestamp_signers=timestamp_signers,
            previous_hwm=previous_hwm,
            now=current_time,
        )
    except _TUF.TufReleaseError as exc:
        raise ReleasePipelineError(str(exc)) from exc
    return verified


# ---------------------------------------------------------------------------
# CLI (`python3 -I -S tools/release_pipeline.py preflight|job-b-prime|job-b`)
# ---------------------------------------------------------------------------


def _load_ceilings_file(path: Path | None) -> dict[str, int] | None:
    if path is None:
        return None
    try:
        raw = _TUF.read_regular_file_nofollow(path, max_bytes=1024 * 1024, label="--host-ceilings")
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ReleasePipelineError(f"REFUSED: invalid --host-ceilings file: {exc}") from exc
    if not isinstance(doc, dict) or not all(isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) for k, v in doc.items()):
        raise ReleasePipelineError("REFUSED: --host-ceilings must be a JSON object mapping host -> integer ceiling")
    return doc


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="release_pipeline.py",
        description="Plugin-free Job B' and Job B release gate & TUF signing pipeline (Step 6e).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    pf = sub.add_parser("preflight", help="Job B' pre-Job-A Gate 1 trust-root + hold check.")
    pf.add_argument("--site-repo", required=True)
    pf.add_argument("--head-commit", required=True)
    pf.add_argument("--base-trust-root", type=Path, required=True)
    pf.add_argument("--head-trust-root", type=Path, default=None)
    pf.add_argument("--base-site-lock", type=Path, default=None)
    pf.add_argument("--head-site-lock", type=Path, required=True)
    pf.add_argument("--base-plugins-toml", type=Path, default=None)
    pf.add_argument("--head-plugins-toml", type=Path, default=None)
    pf.add_argument("--ceremony-marker", type=Path, default=None)
    pf.add_argument("--now", default=None)
    pf.add_argument("--json", action="store_true", dest="as_json")

    bp = sub.add_parser("job-b-prime", help="Plugin-free Job B' Gates 3-5 + signed approval record.")
    bp.add_argument("--site-repo", required=True)
    bp.add_argument("--head-commit", required=True)
    bp.add_argument("--head-tree", required=True)
    bp.add_argument("--job-b-prime-run-id", required=True)
    bp.add_argument("--gate-tools-tendcf-rev", required=True)
    bp.add_argument("--base-trust-root", type=Path, required=True)
    bp.add_argument("--site-lock", type=Path, required=True)
    bp.add_argument("--manifest", type=Path, required=True)
    bp.add_argument("--artifacts-dir", type=Path, required=True)
    bp.add_argument("--output-dir", type=Path, required=True)
    bp.add_argument("--attestation-key-pem", type=Path, required=True)
    bp.add_argument("--previous-release-version", type=int, default=0)
    bp.add_argument("--previous-release-dir", type=Path, default=None)
    bp.add_argument("--plugins-toml", type=Path, default=None)
    bp.add_argument("--previous-plugins-toml", type=Path, default=None)
    bp.add_argument("--ceremony-marker", type=Path, default=None)
    bp.add_argument("--host-ceilings", type=Path, default=None)
    bp.add_argument("--migration", action="store_true")
    bp.add_argument("--tools-changed", action="store_true")
    bp.add_argument("--workflow-or-signer-change-sha256", default=None)
    bp.add_argument("--schema-lint-bin", type=Path, default=None)
    bp.add_argument("--now", default=None)
    bp.add_argument("--json", action="store_true", dest="as_json")

    jb = sub.add_parser("job-b", help="Protected plugin-free Job B merge verification + TUF release signing.")
    jb.add_argument("--site-repo", required=True)
    jb.add_argument("--head-commit", required=True)
    jb.add_argument("--merged-tree", required=True)
    jb.add_argument("--gate-tools-tendcf-rev", required=True)
    jb.add_argument("--base-trust-root", type=Path, required=True)
    jb.add_argument("--tuf-root", type=Path, required=True)
    jb.add_argument("--site-lock", type=Path, required=True)
    jb.add_argument("--manifest", type=Path, required=True)
    jb.add_argument("--artifacts-dir", type=Path, required=True)
    jb.add_argument("--output-release-dir", type=Path, required=True)
    jb.add_argument("--approval", type=Path, default=None)
    jb.add_argument("--targets-key-pem", type=Path, required=True)
    jb.add_argument("--snapshot-key-pem", type=Path, required=True)
    jb.add_argument("--timestamp-key-pem", type=Path, required=True)
    jb.add_argument("--signer-backend", default="ci-env-secret", choices=sorted(_TUF.SIGNER_BACKENDS))
    jb.add_argument("--signer-path", default="job-b-ci", choices=sorted(_TUF.SIGNER_PATHS))
    jb.add_argument("--previous-release-version", type=int, default=0)
    jb.add_argument("--previous-release-dir", type=Path, default=None)
    jb.add_argument("--previous-hwm", type=Path, default=None)
    jb.add_argument("--write-hwm", type=Path, default=None)
    jb.add_argument("--plugins-toml", type=Path, default=None)
    jb.add_argument("--previous-plugins-toml", type=Path, default=None)
    jb.add_argument("--ceremony-marker", type=Path, default=None)
    jb.add_argument("--host-ceilings", type=Path, default=None)
    jb.add_argument("--migration", action="store_true")
    jb.add_argument("--tools-changed", action="store_true")
    jb.add_argument("--workflow-or-signer-change-sha256", default=None)
    jb.add_argument("--schema-lint-bin", type=Path, default=None)
    jb.add_argument("--break-glass", action="store_true")
    jb.add_argument("--now", default=None)
    jb.add_argument("--json", action="store_true", dest="as_json")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        now_dt = _TUF.parse_utc_timestamp(args.now, label="--now") if getattr(args, "now", None) else None
        if args.cmd == "preflight":
            res = run_job_b_prime_preflight(
                site_repo=args.site_repo,
                head_commit=args.head_commit,
                base_trust_root_path=args.base_trust_root,
                head_trust_root_path=args.head_trust_root,
                base_site_lock_path=args.base_site_lock,
                head_site_lock_path=args.head_site_lock,
                base_plugins_toml_path=args.base_plugins_toml,
                head_plugins_toml_path=args.head_plugins_toml,
                ceremony_marker_path=args.ceremony_marker,
                now=now_dt,
            )
            payload = {
                "ok": res.ok,
                "hold_triggers": list(res.hold_triggers),
                "plugin_set_sha256": res.plugin_set_sha256,
                "ceremony_marker_id": res.ceremony_marker_id,
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"preflight: OK (hold_triggers={len(res.hold_triggers)})\n")
            return 0

        if args.cmd == "job-b-prime":
            att_signer = _TUF.OpenSSLEd25519Signer(args.attestation_key_pem)
            eval_res, _ = run_job_b_prime(
                site_repo=args.site_repo,
                head_commit=args.head_commit,
                head_tree=args.head_tree,
                job_b_prime_run_id=args.job_b_prime_run_id,
                gate_tools_tendcf_rev=args.gate_tools_tendcf_rev,
                base_trust_root_path=args.base_trust_root,
                site_lock_path=args.site_lock,
                manifest_path=args.manifest,
                artifacts_dir=args.artifacts_dir,
                output_dir=args.output_dir,
                attestation_signer=att_signer,
                previous_release_version=args.previous_release_version,
                previous_release_dir=args.previous_release_dir,
                plugins_toml_path=args.plugins_toml,
                previous_plugins_toml_path=args.previous_plugins_toml,
                ceremony_marker_path=args.ceremony_marker,
                host_ceilings=_load_ceilings_file(args.host_ceilings),
                migration=args.migration,
                tools_changed=args.tools_changed,
                workflow_or_signer_change_sha256=args.workflow_or_signer_change_sha256,
                goal_validator=make_schema_lint_goal_validator(args.schema_lint_bin) if args.schema_lint_bin else None,
                now=now_dt,
            )
            payload = {
                "ok": True,
                "preview_sha256": eval_res.preview_sha256,
                "plugin_set_sha256": eval_res.plugin_set_sha256,
                "privileged_hunks_present": eval_res.privileged_hunks_present,
                "ceremony_marker_id": eval_res.ceremony_marker_id,
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(f"job-b-prime: OK (preview={eval_res.preview_sha256})\n")
            return 0

        if args.cmd == "job-b":
            t_signer = _TUF.OpenSSLEd25519Signer(args.targets_key_pem)
            s_signer = _TUF.OpenSSLEd25519Signer(args.snapshot_key_pem)
            ts_signer = _TUF.OpenSSLEd25519Signer(args.timestamp_key_pem)
            prev_hwm = _TUF.load_high_water_mark(args.previous_hwm) if args.previous_hwm else None
            verified = run_job_b(
                site_repo=args.site_repo,
                head_commit=args.head_commit,
                merged_tree=args.merged_tree,
                gate_tools_tendcf_rev=args.gate_tools_tendcf_rev,
                base_trust_root_path=args.base_trust_root,
                trusted_tuf_root_path=args.tuf_root,
                site_lock_path=args.site_lock,
                manifest_path=args.manifest,
                artifacts_dir=args.artifacts_dir,
                output_release_dir=args.output_release_dir,
                targets_signers=(t_signer,),
                snapshot_signers=(s_signer,),
                timestamp_signers=(ts_signer,),
                signer_backend=args.signer_backend,
                signer_path=args.signer_path,
                approval_path=args.approval,
                previous_release_version=args.previous_release_version,
                previous_release_dir=args.previous_release_dir,
                previous_hwm=prev_hwm,
                plugins_toml_path=args.plugins_toml,
                previous_plugins_toml_path=args.previous_plugins_toml,
                ceremony_marker_path=args.ceremony_marker,
                host_ceilings=_load_ceilings_file(args.host_ceilings),
                migration=args.migration,
                tools_changed=args.tools_changed,
                workflow_or_signer_change_sha256=args.workflow_or_signer_change_sha256,
                break_glass=args.break_glass,
                goal_validator=make_schema_lint_goal_validator(args.schema_lint_bin) if args.schema_lint_bin else None,
                now=now_dt,
            )
            if args.write_hwm is not None:
                _TUF.save_high_water_mark(args.write_hwm, verified.next_high_water_mark)
            payload = {
                "ok": True,
                "release_version": verified.targets.version,
                "targets_verified": list(verified.verified_target_paths),
                "signer_backend": verified.targets.custom["signer_backend"],
                "signer_path": verified.targets.custom["signer_path"],
                "break_glass": verified.targets.custom["break_glass"],
            }
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"job-b: OK (signed release v{verified.targets.version}, "
                    f"{len(verified.verified_target_paths)} target(s))\n"
                )
            return 0
    except (ReleasePipelineError, _TUF.TufReleaseError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
