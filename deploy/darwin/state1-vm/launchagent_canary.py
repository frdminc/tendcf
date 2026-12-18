#!/usr/bin/env python3
"""Live macOS Tart VM scheduled-LaunchAgent canary (master plan §3.1 LaunchAgent row).

Exercises `deploy/darwin/user_launchagent.py` inside an ephemeral APFS CoW clone of
`state1-golden` (never mutating `state1-golden`, `TART_NO_AUTO_PRUNE=1`, pinned Ed25519
SSH host/client keys, guaranteed cleanup) with:
  - A REAL second internal APFS volume inside the guest (`/Volumes/TendcfLaAnchor`)
    so all FOUR `U2a` boolean pins (`disallow_simulated_anchor`, `disallow_standing_grants`,
    `require_briefing_sha256`, `require_complete_display`) + `--pilot-allowlist` are active;
  - `user_launchagent.py install --bootstrap --session-type Background --interval 60`
    installed BEFORE any generation is committed (`u2a_ready == True`, zero findings),
    confirming the scheduled `launchd` firing records `no_committed_generation`;
  - Owner-consented Release 1 (`propose` -> host-side Ed25519 sign -> `accept` ->
    `apply-user`), followed by deliberate drift of the managed file;
  - A REAL macOS guest reboot (`kern.bootsessionuuid` changes) followed by waiting for
    macOS `launchd` (`trigger == "scheduled"`, `ppid_is_launchd == True`,
    `xpc_service_name_matches == True`, new `boot_epoch`) to reconverge Release 1 on its
    own without any manual invocation;
  - Absent-owner pending Release 2 staged via `--pending-release-dir` without owner
    consent, confirming a scheduled `launchd` run records `preview_halt_needs_owner`
    (`halt_status == "needs-owner"`, `state_unchanged_verified == True`,
    `nonce_issued == False`, `touch_id_prompted == False`) with zero state/file mutation;
  - Clean `uninstall --bootout`, proving the plist is removed and `state_dir` is intact.

Private TUF and owner signing keys stay strictly on the host and never enter the guest.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import re
import sys
import tarfile
from pathlib import Path
from typing import Any, Sequence

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
USER_LAUNCHAGENT_SCRIPT = REPO_ROOT / "deploy" / "darwin" / "user_launchagent.py"

CANARY_HOST_ID = "mac-la-canary"
CANARY_LABEL = "org.tendcf.user-converge"
CANARY_ANCHOR_VOL = "TendcfLaAnchor"
CANARY_DOMAIN = "ade-user"
CANARY_REL_PREFIX = ".config/ade-capsule"
CANARY_REL_FILE = ".config/ade-capsule/la-canary.txt"
REL1_BYTES = b"tendcf-launchagent-canary-release-1\n"
REL2_BYTES = b"tendcf-launchagent-canary-release-2\n"

GUEST_USER = "admin"
GUEST_GROUP = "staff"
GUEST_HOME = "/Users/admin"
GUEST_LIBEXEC = f"{GUEST_HOME}/.local/libexec/tendcf-la-canary"
GUEST_STATE_DIR = f"{GUEST_HOME}/.local/state/tendcf-la-canary"
GUEST_RECORD_DIR = f"{GUEST_HOME}/.local/state/tendcf-launchagent/records"
GUEST_SHARE_DIR = f"{GUEST_HOME}/.local/share/tendcf-la-canary"
GUEST_ANCHOR_DIR = f"/Volumes/{CANARY_ANCHOR_VOL}/tendcf-anchor"
GUEST_ANCHOR_FILE = f"{GUEST_ANCHOR_DIR}/rollback-anchor.json"
GUEST_DEST_FILE = f"{GUEST_HOME}/{CANARY_REL_FILE}"
GUEST_PYTHON_CANDIDATES = (
    "/Library/Frameworks/Python.framework/Versions/3.14/bin/python3",
    "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3",
)

# Exact reviewed sibling set from deploy/darwin/user_launchagent.py REVIEWED_SIBLING_MANIFEST
VALIDATOR_TOOL_FILES = (
    "tendcf_validate.py",
    "approval_enforce.py",
    "projector.py",
    "tuf_release.py",
    "v11_contract.py",
    "v11_device_stage4.py",
)

_HOST_SEED = bytes([0x71] * 32)
_OWNER_SEED = bytes([0x72] * 32)
_ROOT_SEED = bytes([0x73] * 32)
_TARGETS_SEED = bytes([0x74] * 32)
_SNAPSHOT_SEED = bytes([0x75] * 32)
_TIMESTAMP_SEED = bytes([0x76] * 32)


class LaunchAgentCanaryError(RuntimeError):
    """Fail-closed canary error."""


def _load_mod(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise LaunchAgentCanaryError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_crypto_stack() -> tuple[Any, Any, Any]:
    signer = _load_mod("_la_canary_signer", REPO_ROOT / "tests" / "approval" / "_ed25519_test_signer.py")
    tuf = _load_mod("_la_canary_tuf", TOOLS_DIR / "tuf_release.py")
    ae = _load_mod("_la_canary_ae", TOOLS_DIR / "approval_enforce.py")
    return signer, tuf, ae


def _build_tar(files: dict[str, tuple[int, bytes]], *, prefix: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        seen_dirs: set[str] = set()
        for rel in sorted(files):
            parts = rel.split("/")
            for i in range(1, len(parts)):
                drel = "/".join(parts[:i])
                if drel not in seen_dirs:
                    seen_dirs.add(drel)
                    di = tarfile.TarInfo(name=f"{prefix}{drel}")
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    di.uid = 0
                    di.gid = 0
                    di.mtime = 0
                    tf.addfile(di)
            mode, data = files[rel]
            fi = tarfile.TarInfo(name=f"{prefix}{rel}")
            fi.type = tarfile.REGTYPE
            fi.mode = mode
            fi.uid = 0
            fi.gid = 0
            fi.mtime = 0
            fi.size = len(data)
            tf.addfile(fi, io.BytesIO(data))
    return buf.getvalue()


def _sha256_pref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


@dataclasses.dataclass(frozen=True)
class LaunchAgentCanaryPack:
    host_id: str
    host_key: str
    owner_key: str
    owner_seed: bytes
    root_v1_bytes: bytes
    pilot_allowlist_bytes: bytes
    rel1_tar_bytes: bytes
    rel2_tar_bytes: bytes
    rel1_goal_sha256: str
    rel2_goal_sha256: str


def _make_tuf_keyring(signer: Any, tuf: Any, now: datetime.datetime) -> dict[str, Any]:
    def mk_signer(seed: bytes) -> tuple[Any, str]:
        pub = signer.public_key_from_seed(seed)
        kid = "ed25519:" + pub.hex()
        return tuf.CallbackSigner(kid, lambda msg, s=seed: signer.sign(s, msg)), kid

    r1_s, r1_k = mk_signer(_ROOT_SEED)
    r2_s, r2_k = mk_signer(bytes([0x77] * 32))
    t_s, t_k = mk_signer(_TARGETS_SEED)
    s_s, s_k = mk_signer(_SNAPSHOT_SEED)
    ts_s, ts_k = mk_signer(_TIMESTAMP_SEED)
    root_signed = {
        "_type": "root",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": 1,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=365)),
        "consistent_snapshot": True,
        "keys": {
            k: {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": k.split(":", 1)[1]}}
            for k in (r1_k, r2_k, t_k, s_k, ts_k)
        },
        "roles": {
            "root": {"keyids": [r1_k, r2_k], "threshold": 2},
            "targets": {"keyids": [t_k], "threshold": 1},
            "snapshot": {"keyids": [s_k], "threshold": 1},
            "timestamp": {"keyids": [ts_k], "threshold": 1},
        },
    }
    root_v1 = tuf.sign_tuf_metadata("root", root_signed, [r1_s, r2_s])
    return {
        "root_v1": root_v1,
        "targets_s": t_s,
        "snapshot_s": s_s,
        "timestamp_s": ts_s,
    }


def _build_goal_doc(
    *,
    host_key: str,
    owner_key: str,
    policy_tar_bytes: bytes,
    dest_path: str,
    content: bytes,
    user: str,
    group: str,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    bsha = _sha256_pref(content)
    goal = {
        "schema_version": 11,
        "host": host_key,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        owner_key: {"role": "owner", "state": "present"},
                    },
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "d" * 64,
                            "state": "present",
                            "version": "la-canary-v1.0.0",
                        }
                    },
                    "policy-tree": {"tree": {"sha256": _sha256_pref(policy_tar_bytes), "state": "present"}},
                    "supervisor": {"host": {"name": "launchd", "state": "present"}},
                    "trust-policy": {"consent": {"local_yes_required": True, "state": "present", "tier": "consented"}},
                },
            },
            "supervision": {"coverage": "deliberately-unmanaged"},
            CANARY_DOMAIN: {
                "coverage": "comprehensive",
                "entries": {
                    "file": {
                        dest_path: {
                            "state": "present",
                            "bundle": CANARY_DOMAIN,
                            "owner": user,
                            "group": group,
                            "mode": "0644",
                            "conflict_policy": "overwrite",
                            "content": {"blob": {"sha256": bsha, "size_bytes": len(content)}},
                        }
                    }
                },
            },
        },
    }
    return goal, {bsha: content}


def _build_release_tar(
    *,
    tuf: Any,
    kr: dict[str, Any],
    now: datetime.datetime,
    version: int,
    host_id: str,
    policy_tar_bytes: bytes,
    goal_doc: dict[str, Any],
    blobs: dict[str, bytes],
) -> bytes:
    goal_bytes = tuf.jcs_bytes(goal_doc)
    files: dict[str, tuple[int, bytes]] = {
        "root.json": (0o644, kr["root_v1"]),
        "targets/policy-tree.tar": (0o644, policy_tar_bytes),
        f"targets/{host_id}.goal.json": (0o644, goal_bytes),
    }
    targets_map: dict[str, dict[str, Any]] = {
        "targets/policy-tree.tar": {
            "hashes": {"sha256": hashlib.sha256(policy_tar_bytes).hexdigest()},
            "length": len(policy_tar_bytes),
        },
        f"targets/{host_id}.goal.json": {
            "hashes": {"sha256": hashlib.sha256(goal_bytes).hexdigest()},
            "length": len(goal_bytes),
        },
    }
    for bsha, raw in blobs.items():
        bhex = bsha.split(":", 1)[1]
        tkey = f"targets/blobs/sha256-{bhex}"
        files[tkey] = (0o644, raw)
        targets_map[tkey] = {"hashes": {"sha256": bhex}, "length": len(raw)}

    tgt_signed = {
        "_type": "targets",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": version,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=30)),
        "custom": {
            "release_number": version,
            "site_repo": "https://github.com/example/tendcf-la-canary",
            "site_private_commit": "1" * 40,
            "site_private_tree": "2" * 40,
            "site_lock_sha256": "sha256:" + "3" * 64,
            "tendcf_rev": "4" * 40,
            "tendcf_tree": "5" * 40,
            "gate_tools_tendcf_rev": "4" * 40,
            "plugin_set": {"in_tree": [], "out_of_tree": [], "canonical_digest": "sha256:" + "6" * 64},
            "signer_backend": "ci-env-secret",
            "signer_path": "job-b-ci",
            "break_glass": False,
            "job_a_run_id": f"la-canary-a-{version}",
            "job_b_prime_run_id": f"la-canary-bp-{version}",
            "ceremony_marker_id": None,
        },
        "targets": targets_map,
    }
    tgt_bytes = tuf.sign_tuf_metadata("targets", tgt_signed, [kr["targets_s"]])
    files["targets.json"] = (0o644, tgt_bytes)

    snap_signed = {
        "_type": "snapshot",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": version,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=14)),
        "meta": {
            "targets.json": {
                "version": version,
                "hashes": {"sha256": hashlib.sha256(tgt_bytes).hexdigest()},
                "length": len(tgt_bytes),
            }
        },
    }
    snap_bytes = tuf.sign_tuf_metadata("snapshot", snap_signed, [kr["snapshot_s"]])
    files["snapshot.json"] = (0o644, snap_bytes)

    ts_signed = {
        "_type": "timestamp",
        "spec_version": tuf.TUF_SPEC_VERSION,
        "version": version,
        "expires": tuf.format_utc_timestamp(now + datetime.timedelta(days=2)),
        "snapshot_meta": {
            "version": version,
            "hashes": {"sha256": hashlib.sha256(snap_bytes).hexdigest()},
            "length": len(snap_bytes),
        },
    }
    ts_bytes = tuf.sign_tuf_metadata("timestamp", ts_signed, [kr["timestamp_s"]])
    files["timestamp.json"] = (0o644, ts_bytes)
    return _build_tar(files)


def build_launchagent_canary_pack(
    *,
    now: datetime.datetime | None = None,
    guest_user: str = GUEST_USER,
    guest_group: str = GUEST_GROUP,
    guest_home: str = GUEST_HOME,
) -> LaunchAgentCanaryPack:
    """Build deterministic signed Release 1 & Release 2 tars + pilot allowlist on the host (keys never leave host)."""
    signer, tuf, ae = _load_crypto_stack()
    ts = (now or datetime.datetime.now(datetime.timezone.utc)).replace(microsecond=0)
    host_key = "ed25519:" + signer.public_key_from_seed(_HOST_SEED).hex()
    owner_key = "ed25519:" + signer.public_key_from_seed(_OWNER_SEED).hex()
    kr = _make_tuf_keyring(signer, tuf, ts)
    pol = _build_tar({"promises.cf": (0o644, b"# launchagent vm canary policy\n")}, prefix="policy/")
    dest_file = f"{guest_home.rstrip('/')}/{CANARY_REL_FILE}"

    g1, b1 = _build_goal_doc(
        host_key=host_key,
        owner_key=owner_key,
        policy_tar_bytes=pol,
        dest_path=dest_file,
        content=REL1_BYTES,
        user=guest_user,
        group=guest_group,
    )
    g2, b2 = _build_goal_doc(
        host_key=host_key,
        owner_key=owner_key,
        policy_tar_bytes=pol,
        dest_path=dest_file,
        content=REL2_BYTES,
        user=guest_user,
        group=guest_group,
    )
    rel1_tar = _build_release_tar(
        tuf=tuf, kr=kr, now=ts, version=1, host_id=CANARY_HOST_ID, policy_tar_bytes=pol, goal_doc=g1, blobs=b1
    )
    rel2_tar = _build_release_tar(
        tuf=tuf, kr=kr, now=ts, version=2, host_id=CANARY_HOST_ID, policy_tar_bytes=pol, goal_doc=g2, blobs=b2
    )
    pilot_allowlist = {
        "host_id": CANARY_HOST_ID,
        "owner_user": guest_user,
        "allowed_domains": [CANARY_DOMAIN],
        "allowed_kinds": ["artifact-tree", "file", "link-writer", "symlink"],
        "allowed_dest_prefixes": [CANARY_REL_PREFIX],
    }
    return LaunchAgentCanaryPack(
        host_id=CANARY_HOST_ID,
        host_key=host_key,
        owner_key=owner_key,
        owner_seed=_OWNER_SEED,
        root_v1_bytes=kr["root_v1"],
        pilot_allowlist_bytes=tuf.jcs_bytes(pilot_allowlist),
        rel1_tar_bytes=rel1_tar,
        rel2_tar_bytes=rel2_tar,
        rel1_goal_sha256=ae.canonical_sha256(g1),
        rel2_goal_sha256=ae.canonical_sha256(g2),
    )


def sign_baseline_approval_on_host(pack: LaunchAgentCanaryPack, prop: dict[str, Any], *, seq: int = 1) -> bytes:
    """Sign a Schema v11 per-change baseline approval record on the host using the ephemeral owner key."""
    signer, _tuf, ae = _load_crypto_stack()
    body: dict[str, Any] = {
        "schema_version": 11,
        "record_kind": "per-change",
        "host": pack.host_key,
        "signer": pack.owner_key,
        "sig_alg": "ed25519",
        "proposed_sha256": prop["proposed_sha256"],
        "nonce": prop["nonce"],
        "approval_seq": seq,
        "briefing_sha256": prop["briefing_sha256"],
        "verdict": "accept",
        "ceremony_class": "baseline",
    }
    payload = ae.jcs_dumps(body)
    sig_hex = signer.sign(_OWNER_SEED, payload).hex()
    return ae.jcs_dumps({**body, "signature": f"ed25519-sig:{sig_hex}"})


def parse_jsonl_records(text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        doc = json.loads(s)
        if not isinstance(doc, dict):
            raise LaunchAgentCanaryError("invocations.jsonl contains non-object row")
        records.append(doc)
    return records


def _is_scheduled_launchd_record(rec: dict[str, Any], *, label: str = CANARY_LABEL) -> bool:
    return (
        rec.get("label") == label
        and rec.get("trigger") == "scheduled"
        and rec.get("xpc_service_name_matches") is True
        and rec.get("ppid_is_launchd") is True
        and rec.get("pins_verified") is True
    )


def _valid_boot_epoch(val: Any) -> bool:
    return (type(val) is int and val > 0) or (isinstance(val, str) and bool(val))


def parse_sysctl_boottime(raw: str) -> int:
    """Parse macOS `sysctl -n kern.boottime` output (`{ sec = <int>, usec = ... }`) into positive Unix seconds."""
    m = re.search(r"\bsec\s*=\s*(\d+)\b", raw)
    if not m:
        raise LaunchAgentCanaryError(f"cannot parse kern.boottime sec from {raw!r}")
    val = int(m.group(1))
    if val <= 0:
        raise LaunchAgentCanaryError(f"non-positive kern.boottime sec: {val}")
    return val


def find_pre_consent_scheduled_record(
    records: Sequence[dict[str, Any]],
    *,
    label: str = CANARY_LABEL,
    expected_boot_epoch: int | str | None = None,
    strict: bool = True,
) -> dict[str, Any] | None:
    """Find a fresh scheduled launchd record proving zero actuation before first owner consent.

    When `strict=True`, any contradictory or contract-violating row in `records` raises `LaunchAgentCanaryError`
    so a later good tick can never mask an earlier violation.
    """
    matched: dict[str, Any] | None = None
    for rec in records:
        ok = (
            _is_scheduled_launchd_record(rec, label=label)
            and rec.get("event") == "no_committed_generation"
            and rec.get("committed_generation_present") is False
            and rec.get("actuated") is False
            and rec.get("nonce_issued") is False
            and rec.get("touch_id_prompted") is False
            and rec.get("consent_method") == "none"
            and (
                expected_boot_epoch is None
                or (type(rec.get("boot_epoch")) is type(expected_boot_epoch) and rec.get("boot_epoch") == expected_boot_epoch)
            )
        )
        if not ok:
            if strict:
                raise LaunchAgentCanaryError(f"contradictory pre-consent invocation record: {rec!r}")
            continue
        if matched is None:
            matched = rec
    return matched


def find_post_reboot_reconverge_record(
    records: Sequence[dict[str, Any]],
    *,
    pre_boot_epoch: int | str,
    expected_boot_epoch: int | str | None = None,
    expected_generation: str | None = None,
    label: str = CANARY_LABEL,
    strict: bool = True,
) -> dict[str, Any] | None:
    """Find a fresh scheduled post-reboot launchd record proving apply-user reconvergence on the new boot epoch."""
    if not _valid_boot_epoch(pre_boot_epoch):
        raise LaunchAgentCanaryError("pre_boot_epoch must be a positive int or non-empty str")
    if expected_boot_epoch is not None and not _valid_boot_epoch(expected_boot_epoch):
        raise LaunchAgentCanaryError("expected_boot_epoch must be a positive int or non-empty str")
    matched: dict[str, Any] | None = None
    for rec in records:
        be = rec.get("boot_epoch")
        ok = (
            _is_scheduled_launchd_record(rec, label=label)
            and _valid_boot_epoch(be)
            and type(be) is type(pre_boot_epoch)
            and be != pre_boot_epoch
            and (
                expected_boot_epoch is None
                or (type(be) is type(expected_boot_epoch) and be == expected_boot_epoch)
            )
            and (expected_generation is None or rec.get("generation_id") == expected_generation)
            and rec.get("event") == "apply_user"
            and rec.get("mode") == "apply-user"
            and rec.get("status") == "applied"
            and rec.get("actuated") is True
            and rec.get("exit_code") == 0
            and rec.get("committed_generation_present") is True
            and rec.get("nonce_issued") is False
            and rec.get("touch_id_prompted") is False
            and rec.get("consent_method") == "none"
        )
        if not ok:
            if strict:
                raise LaunchAgentCanaryError(f"contradictory post-reboot invocation record: {rec!r}")
            continue
        if matched is None:
            matched = rec
    return matched


def _is_valid_install_lifecycle_record(
    rec: dict[str, Any],
    *,
    event: str,
    label: str,
    committed_generation_present: bool,
    expected_plist_sha256: str | None = None,
) -> bool:
    if (
        rec.get("event") != event
        or rec.get("label") != label
        or rec.get("trigger") != "manual"
        or rec.get("actuated") is not False
        or rec.get("nonce_issued") is not False
        or rec.get("touch_id_prompted") is not False
        or rec.get("consent_method") != "none"
        or rec.get("committed_generation_present") is not committed_generation_present
    ):
        return False
    psha = rec.get("plist_sha256")
    if not isinstance(psha, str) or len(psha) != 64:
        return False
    if expected_plist_sha256 is not None and psha != expected_plist_sha256:
        return False
    if event == "bootstrapped":
        return rec.get("launchctl_exit_code") == 0 and rec.get("loaded_state") == "loaded"
    return event == "installed"


def extract_post_install_invocations(
    records: Sequence[dict[str, Any]],
    *,
    label: str = CANARY_LABEL,
    committed_generation_present: bool,
    expected_plist_sha256: str | None = None,
) -> list[dict[str, Any]]:
    """Validate and set aside the exact manual `installed` + `bootstrapped` lifecycle rows from `install --bootstrap`.

    Retains EVERY other row in order (including scheduled ticks interleaved between `installed` and `bootstrapped`
    when `RunAtLoad=True` fires concurrently). Raises `LaunchAgentCanaryError` if either expected lifecycle row is
    missing, duplicated, or fails validation (e.g. `bootstrap_failed`, wrong `plist_sha256`, or `actuated=True`).
    """
    seen_installed = 0
    seen_bootstrapped = 0
    invocations: list[dict[str, Any]] = []
    for rec in records:
        ev = rec.get("event")
        if ev == "installed":
            if seen_installed > 0 or not _is_valid_install_lifecycle_record(
                rec,
                event="installed",
                label=label,
                committed_generation_present=committed_generation_present,
                expected_plist_sha256=expected_plist_sha256,
            ):
                raise LaunchAgentCanaryError(f"unexpected or invalid installed lifecycle record: {rec!r}")
            seen_installed += 1
        elif ev == "bootstrapped":
            if seen_bootstrapped > 0 or not _is_valid_install_lifecycle_record(
                rec,
                event="bootstrapped",
                label=label,
                committed_generation_present=committed_generation_present,
                expected_plist_sha256=expected_plist_sha256,
            ):
                raise LaunchAgentCanaryError(f"unexpected or invalid bootstrapped lifecycle record: {rec!r}")
            seen_bootstrapped += 1
        else:
            invocations.append(rec)
    if seen_installed != 1 or seen_bootstrapped != 1:
        raise LaunchAgentCanaryError(
            f"expected exactly 1 installed and 1 bootstrapped lifecycle record after install --bootstrap "
            f"(got installed={seen_installed}, bootstrapped={seen_bootstrapped})"
        )
    return invocations


def find_absent_owner_halt_record(
    records: Sequence[dict[str, Any]],
    *,
    label: str = CANARY_LABEL,
    expected_boot_epoch: int | str | None = None,
    expected_generation: str | None = None,
    strict: bool = True,
) -> dict[str, Any] | None:
    """Find a fresh scheduled launchd record proving absent-owner pending-release preview halts at needs-owner.

    On a committed device with `--pending-release-dir`, each scheduled tick legitimately executes Step A
    (`apply_user` on the committed generation) immediately before Step B (`preview_halt_needs_owner`).
    When `strict=True`, valid Step A `apply_user` rows for the expected boot/generation are permitted while
    ANY contradictory `apply_user` or `preview` row (such as `preview_contract_violation`, `nonce_issued=True`,
    or wrong `boot_epoch`) raises `LaunchAgentCanaryError`.
    """
    matched: dict[str, Any] | None = None
    for rec in records:
        be = rec.get("boot_epoch")
        boot_ok = expected_boot_epoch is None or (type(be) is type(expected_boot_epoch) and be == expected_boot_epoch)
        step_a_ok = (
            _is_scheduled_launchd_record(rec, label=label)
            and boot_ok
            and rec.get("event") == "apply_user"
            and rec.get("mode") == "apply-user"
            and rec.get("status") == "applied"
            and rec.get("actuated") is True
            and rec.get("exit_code") == 0
            and rec.get("committed_generation_present") is True
            and (expected_generation is None or rec.get("generation_id") == expected_generation)
            and rec.get("nonce_issued") is False
            and rec.get("touch_id_prompted") is False
            and rec.get("consent_method") == "none"
        )
        if step_a_ok:
            continue
        ok = (
            _is_scheduled_launchd_record(rec, label=label)
            and boot_ok
            and rec.get("event") == "preview_halt_needs_owner"
            and rec.get("mode") == "preview"
            and rec.get("status") == "previewed"
            and rec.get("actuated") is False
            and rec.get("halt_status") == "needs-owner"
            and rec.get("state_unchanged_verified") is True
            and rec.get("nonce_issued") is False
            and rec.get("touch_id_prompted") is False
            and rec.get("consent_method") == "none"
            and rec.get("exit_code") == 0
        )
        if not ok:
            if strict:
                raise LaunchAgentCanaryError(f"contradictory absent-owner preview invocation record: {rec!r}")
            continue
        if matched is None:
            matched = rec
    return matched


def _guest_file_sha256_size(s1: Any, ctx: Any, target: Any, remote_path: str) -> tuple[int, str]:
    """Read exact raw file byte length and SHA-256 inside the guest (immune to SSH text-mode CRLF folding)."""
    code = (
        "import hashlib, pathlib, sys; "
        "b = pathlib.Path(sys.argv[1]).read_bytes(); "
        "print(len(b), hashlib.sha256(b).hexdigest())"
    )
    r = s1.rssh(ctx, target, ["/usr/bin/python3", "-c", code, remote_path], timeout=30)
    if r.rc != 0:
        raise LaunchAgentCanaryError(f"failed to hash guest file {remote_path} (rc {r.rc}): {r.stderr.strip()}")
    parts = r.stdout.strip().split()
    if len(parts) != 2 or not parts[0].isdigit() or len(parts[1]) != 64:
        raise LaunchAgentCanaryError(f"unexpected guest hash output for {remote_path}: {r.stdout!r}")
    return int(parts[0]), parts[1]


def _guest_path_state(s1: Any, ctx: Any, target: Any, remote_path: str) -> str:
    """Inspect a guest path via `os.lstat`: returns `'present'` or `'absent'` (ENOENT only); fails closed on any error."""
    code = (
        "import errno, os, sys\n"
        "try:\n"
        "    os.lstat(sys.argv[1])\n"
        "    print('present')\n"
        "except OSError as exc:\n"
        "    if exc.errno == errno.ENOENT:\n"
        "        print('absent')\n"
        "    else:\n"
        "        print(f'ERR:{exc.errno}:{exc}', file=sys.stderr)\n"
        "        sys.exit(2)\n"
    )
    r = s1.rssh(ctx, target, ["/usr/bin/python3", "-c", code, remote_path], timeout=30)
    out = r.stdout.strip()
    if r.rc != 0 or out not in ("present", "absent"):
        raise LaunchAgentCanaryError(f"failed to lstat guest path {remote_path} (rc {r.rc}): {r.stdout!r} {r.stderr!r}")
    return out


def _assert_launchd_job_absent(s1: Any, ctx: Any, target: Any, domain_target: str) -> None:
    """Verify via guest-side `launchctl print` that `domain_target` is explicitly not found (never accept SSH/probe errors)."""
    code = (
        "import json, subprocess, sys\n"
        "p = subprocess.run(['/bin/launchctl', 'print', sys.argv[1]], capture_output=True, text=True)\n"
        "print(json.dumps({'rc': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}))\n"
    )
    r = s1.rssh(ctx, target, ["/usr/bin/python3", "-c", code, domain_target], timeout=30)
    if r.rc != 0:
        raise LaunchAgentCanaryError(
            f"launchctl print probe transport failed for {domain_target} (ssh rc {r.rc}): {r.stderr.strip()}"
        )
    try:
        doc = json.loads(r.stdout)
    except ValueError as exc:
        raise LaunchAgentCanaryError(f"launchctl print probe returned non-JSON for {domain_target}: {r.stdout!r}") from exc
    lc_rc = doc.get("rc")
    lc_out = str(doc.get("stdout", ""))
    lc_err = str(doc.get("stderr", ""))
    if lc_rc == 0:
        raise LaunchAgentCanaryError(f"launchd job {domain_target} is still loaded")
    label_part = domain_target.rsplit("/", 1)[-1]
    exact_re = re.compile(rf'Could not find service "{re.escape(label_part)}"(?:\s|$)')
    exact_line_hit = any(
        exact_re.search(line) is not None
        for stream in (lc_err, lc_out)
        for line in stream.splitlines()
    )
    if lc_rc != 113 or not exact_line_hit:
        raise LaunchAgentCanaryError(
            f"launchctl print for {domain_target} failed without explicit service-not-found evidence "
            f"(rc={lc_rc}, stderr={lc_err.strip()!r}, stdout={lc_out.strip()!r})"
        )


def _read_guest_boot_identity(s1: Any, ctx: Any, target: Any) -> tuple[str, int]:
    """Read guest `(kern.bootsessionuuid, kern.boottime_sec)` with explicit rc checks."""
    r_uuid = s1.rssh(ctx, target, ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], timeout=30)
    if r_uuid.rc != 0 or not r_uuid.stdout.strip():
        raise LaunchAgentCanaryError(
            f"failed to read kern.bootsessionuuid (rc {r_uuid.rc}): {r_uuid.stdout!r} {r_uuid.stderr!r}"
        )
    r_bt = s1.rssh(ctx, target, ["/usr/sbin/sysctl", "-n", "kern.boottime"], timeout=30)
    if r_bt.rc != 0 or not r_bt.stdout.strip():
        raise LaunchAgentCanaryError(
            f"failed to read kern.boottime (rc {r_bt.rc}): {r_bt.stdout!r} {r_bt.stderr!r}"
        )
    return r_uuid.stdout.strip(), parse_sysctl_boottime(r_bt.stdout)


def _upload_bytes(s1: Any, ctx: Any, target: Any, remote_path: str, payload: bytes, *, mode: int = 0o600) -> None:
    b64 = base64.b64encode(payload).decode("ascii")
    code = (
        "import base64, os, pathlib, sys; "
        "p = pathlib.Path(sys.argv[1]); "
        "p.parent.mkdir(parents=True, exist_ok=True); "
        "p.write_bytes(base64.b64decode(sys.stdin.read())); "
        "os.chmod(p, int(sys.argv[2], 8))"
    )
    r = s1.rssh(ctx, target, ["/usr/bin/python3", "-c", code, remote_path, f"{mode:o}"], input_text=b64, timeout=60)
    if r.rc != 0:
        raise LaunchAgentCanaryError(f"upload failed for {remote_path} (rc {r.rc}): {r.stderr.strip()}")


def _upload_and_extract_tar(s1: Any, ctx: Any, target: Any, dest_dir: str, tar_bytes: bytes) -> None:
    b64 = base64.b64encode(tar_bytes).decode("ascii")
    code = (
        "import base64, io, os, pathlib, sys, tarfile; "
        "d = pathlib.Path(sys.argv[1]); "
        "d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o700); "
        "raw = base64.b64decode(sys.stdin.read()); "
        "tf = tarfile.open(fileobj=io.BytesIO(raw), mode='r:'); "
        "tf.extractall(d, filter='data'); tf.close()"
    )
    r = s1.rssh(ctx, target, ["/usr/bin/python3", "-c", code, dest_dir], input_text=b64, timeout=60)
    if r.rc != 0:
        raise LaunchAgentCanaryError(f"tar upload failed for {dest_dir} (rc {r.rc}): {r.stderr.strip()}")


def _read_guest_invocations(s1: Any, ctx: Any, target: Any, *, allow_missing: bool = False) -> list[dict[str, Any]]:
    """Read guest `invocations.jsonl` with explicit ENOENT-only absence handling; fails closed on any read/SSH error."""
    path = f"{GUEST_RECORD_DIR}/invocations.jsonl"
    code = (
        "import errno, pathlib, sys\n"
        "try:\n"
        "    data = pathlib.Path(sys.argv[1]).read_text(encoding='utf-8')\n"
        "except OSError as exc:\n"
        "    if exc.errno == errno.ENOENT and sys.argv[2] == '1':\n"
        "        sys.exit(0)\n"
        "    print(f'ERR:{exc.errno}:{exc}', file=sys.stderr)\n"
        "    sys.exit(2)\n"
        "sys.stdout.write(data)\n"
    )
    r = s1.rssh(ctx, target, ["/usr/bin/python3", "-c", code, path, "1" if allow_missing else "0"], timeout=30)
    if r.rc != 0:
        raise LaunchAgentCanaryError(f"failed to read guest invocations {path} (rc {r.rc}): {r.stderr.strip()}")
    return parse_jsonl_records(r.stdout)


def run_live_canary(*, state_dir: Path | None = None, image_path: Path | None = None) -> dict[str, Any]:
    """Run the full live macOS Tart VM scheduled-LaunchAgent canary against state1-golden."""
    sys.path.insert(0, os.fspath(THIS_DIR))
    import state1_vm as s1  # noqa: PLC0415
    import vmssh  # noqa: PLC0415

    for fname in VALIDATOR_TOOL_FILES:
        if not (TOOLS_DIR / fname).is_file():
            raise LaunchAgentCanaryError(f"missing validator tool file: {TOOLS_DIR / fname}")
    if not USER_LAUNCHAGENT_SCRIPT.is_file():
        raise LaunchAgentCanaryError(f"missing {USER_LAUNCHAGENT_SCRIPT}")

    ctx = s1.Ctx(state_dir=state_dir or s1.DEFAULT_STATE_DIR)
    image = s1.load_image(image_path or s1.DEFAULT_IMAGE_JSON)
    golden = image["golden_name"]
    clone = f"state1-la-{ctx.run_id}"
    pack = build_launchagent_canary_pack()
    steps: list[dict[str, Any]] = []
    vm = s1.Vm(ctx, clone)
    cloned = False

    with s1.driver_lock(ctx), s1.signals_to_exception():
        vms = s1.local_vms(ctx)
        if golden not in vms:
            raise LaunchAgentCanaryError(f"{golden} does not exist; run `state1_vm.py golden` first")
        if vms[golden].get("Running"):
            raise LaunchAgentCanaryError(f"{golden} is running; stop it before running launchagent_canary")
        not_ours, _owner_note = s1.check_owner_refusal(ctx, golden)
        if not_ours:
            raise LaunchAgentCanaryError(not_ours)
        identity = s1.golden_usable(ctx, golden)
        s1.assert_vm_cap(ctx)
        if clone in vms:
            raise LaunchAgentCanaryError(f"clone VM {clone!r} already exists; refusing to overwrite or delete unrelated VM")

        # Arm cleanup AFTER refusing any pre-existing collision and BEFORE calling clone_vm under driver_lock,
        # so an interrupted clone always cleans up our partial VM without ever touching an unrelated VM.
        cloned = True
        try:
            rc_clone = s1.clone_vm(ctx, golden, clone, 600)
            if rc_clone.rc != 0:
                raise LaunchAgentCanaryError(f"tart clone failed (rc {rc_clone.rc}): {rc_clone.stderr.strip()}")
            vm.start()

            def _wait_ssh() -> vmssh.Target | None:
                ip = ctx.run(["tart", "ip", "--wait", "5", clone], timeout=40).stdout.strip()
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    return None
                cand = vmssh.Target(ip, str(ctx.state_dir / "known_hosts"), identity=str(identity), no_agent=True)
                probe = s1.rssh(ctx, cand, ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], timeout=30)
                return cand if probe.rc == 0 and probe.stdout.strip() else None

            target_box: dict[str, Any] = {}

            def _ssh_ready() -> bool:
                cand = _wait_ssh()
                if cand is not None:
                    target_box["t"] = cand
                    return True
                return False

            if not s1.wait_until(ctx, _ssh_ready, 240, 5):
                raise LaunchAgentCanaryError("cloned VM did not come up on SSH within 240s")
            t = target_box["t"]

            pre_boot_uuid, pre_boot_epoch_sys = _read_guest_boot_identity(s1, ctx, t)
            steps.append(
                {
                    "step": "boot",
                    "status": "pass",
                    "pre_boot_uuid_len": len(pre_boot_uuid),
                    "pre_boot_epoch": pre_boot_epoch_sys,
                }
            )

            # Step la1: Create real second internal APFS volume inside the disposable guest + upload tools + 4-pin init + LaunchAgent install
            setup_vol_py = (
                "import os, plistlib, subprocess; "
                "df = subprocess.check_output(['/bin/df', '-P', '/Users/admin'], text=True).splitlines()[-1].split()[0]; "
                "info = plistlib.loads(subprocess.check_output(['/usr/sbin/diskutil', 'info', '-plist', df])); "
                "cont = info['APFSContainerReference']; "
                f"subprocess.check_call(['sudo', '-n', '/usr/sbin/diskutil', 'apfs', 'addVolume', cont, 'APFS', '{CANARY_ANCHOR_VOL}', '-quota', '256m']); "
                f"subprocess.check_call(['sudo', '-n', '/bin/chmod', '0755', '/Volumes/{CANARY_ANCHOR_VOL}']); "
                f"subprocess.check_call(['sudo', '-n', '/usr/bin/tmutil', 'addexclusion', '-v', '/Volumes/{CANARY_ANCHOR_VOL}']); "
                f"subprocess.check_call(['sudo', '-n', '/usr/bin/touch', '/Volumes/{CANARY_ANCHOR_VOL}/.metadata_never_index']); "
                f"subprocess.check_call(['sudo', '-n', '/bin/mkdir', '-p', '{GUEST_ANCHOR_DIR}']); "
                f"subprocess.check_call(['sudo', '-n', '/usr/sbin/chown', '{GUEST_USER}:{GUEST_GROUP}', '{GUEST_ANCHOR_DIR}']); "
                f"subprocess.check_call(['sudo', '-n', '/bin/chmod', '0700', '{GUEST_ANCHOR_DIR}']); "
                "print(cont)"
            )
            r_vol = s1.rssh(ctx, t, ["/usr/bin/python3", "-c", setup_vol_py], timeout=120)
            if r_vol.rc != 0:
                raise LaunchAgentCanaryError(f"guest APFS anchor volume setup failed: {r_vol.stderr.strip()}")
            guest_container = r_vol.stdout.strip().splitlines()[-1]

            # Find signed python.org interpreter in guest
            find_py = (
                "import os; "
                f"cands = {list(GUEST_PYTHON_CANDIDATES)!r}; "
                "found = [os.path.realpath(c) for c in cands if os.path.exists(c)]; "
                "assert found, 'no python.org interpreter in guest'; print(found[0])"
            )
            r_py = s1.rssh(ctx, t, ["/usr/bin/python3", "-c", find_py], timeout=30)
            if r_py.rc != 0:
                raise LaunchAgentCanaryError(f"failed to resolve guest python.org interpreter: {r_py.stderr.strip()}")
            guest_python = r_py.stdout.strip()

            # Create 0700 private libexec/share dirs and upload reviewed tools + wrapper
            r_mk = s1.rssh(
                ctx,
                t,
                [
                    "/bin/mkdir",
                    "-p",
                    "-m",
                    "0700",
                    f"{GUEST_HOME}/.local",
                    f"{GUEST_HOME}/.local/libexec",
                    GUEST_LIBEXEC,
                    f"{GUEST_HOME}/.local/state",
                    GUEST_SHARE_DIR,
                ],
                timeout=30,
            )
            if r_mk.rc != 0:
                raise LaunchAgentCanaryError(f"guest mkdir failed: {r_mk.stderr.strip()}")
            s1.rssh(ctx, t, ["/bin/chmod", "0700", f"{GUEST_HOME}/.local", f"{GUEST_HOME}/.local/libexec", GUEST_LIBEXEC, f"{GUEST_HOME}/.local/state", GUEST_SHARE_DIR], timeout=30)
            # Pre-create ~/.config (0755) matching a real user home so R20/H3 does not refuse creating a privileged-ancestor parent.
            r_cfg = s1.rssh(ctx, t, ["/bin/mkdir", "-p", "-m", "0755", f"{GUEST_HOME}/.config"], timeout=30)
            if r_cfg.rc != 0:
                raise LaunchAgentCanaryError(f"guest mkdir .config failed: {r_cfg.stderr.strip()}")

            _upload_bytes(s1, ctx, t, f"{GUEST_LIBEXEC}/user_launchagent.py", USER_LAUNCHAGENT_SCRIPT.read_bytes(), mode=0o700)
            for fname in VALIDATOR_TOOL_FILES:
                _upload_bytes(s1, ctx, t, f"{GUEST_LIBEXEC}/{fname}", (TOOLS_DIR / fname).read_bytes(), mode=0o600)
            _upload_bytes(s1, ctx, t, f"{GUEST_SHARE_DIR}/root.json", pack.root_v1_bytes, mode=0o600)
            _upload_bytes(s1, ctx, t, f"{GUEST_SHARE_DIR}/pilot-allowlist.json", pack.pilot_allowlist_bytes, mode=0o600)
            _upload_and_extract_tar(s1, ctx, t, f"{GUEST_SHARE_DIR}/rel1", pack.rel1_tar_bytes)
            _upload_and_extract_tar(s1, ctx, t, f"{GUEST_SHARE_DIR}/rel2", pack.rel2_tar_bytes)

            # Initialize 4-pin + pilot-allowlist state_dir (NO committed generation yet!)
            validator_remote = f"{GUEST_LIBEXEC}/tendcf_validate.py"
            wrapper_remote = f"{GUEST_LIBEXEC}/user_launchagent.py"
            r_init = s1.rssh(
                ctx,
                t,
                [
                    guest_python,
                    "-I",
                    "-S",
                    validator_remote,
                    "init",
                    "--state-dir",
                    GUEST_STATE_DIR,
                    "--bootstrap-root",
                    f"{GUEST_SHARE_DIR}/root.json",
                    "--host-id",
                    pack.host_id,
                    "--host-key",
                    pack.host_key,
                    "--max-schema-version",
                    "11",
                    "--expected-supervisor",
                    "launchd",
                    "--bootstrap-owner-key",
                    pack.owner_key,
                    "--rollback-anchor",
                    GUEST_ANCHOR_FILE,
                    "--disallow-simulated-anchor",
                    "--disallow-standing-grants",
                    "--require-briefing-sha256",
                    "--require-complete-display",
                    "--pilot-allowlist",
                    f"{GUEST_SHARE_DIR}/pilot-allowlist.json",
                ],
                timeout=60,
            )
            if r_init.rc != 0:
                raise LaunchAgentCanaryError(f"guest 4-pin init failed: {r_init.stderr.strip()} {r_init.stdout.strip()}")

            # Compute pins via `user_launchagent.py digest`
            r_dig = s1.rssh(
                ctx,
                t,
                [guest_python, "-I", "-S", wrapper_remote, "digest", "--validator-path", validator_remote],
                timeout=60,
            )
            if r_dig.rc != 0:
                raise LaunchAgentCanaryError(f"digest failed: {r_dig.stderr.strip()}")
            dig = json.loads(r_dig.stdout)

            # Capture invocation cursor BEFORE install --bootstrap so lifecycle rows are validated cleanly.
            la1_cursor = len(_read_guest_invocations(s1, ctx, t, allow_missing=True))
            # Install + bootstrap Background LaunchAgent BEFORE any generation is committed!
            r_inst = s1.rssh(
                ctx,
                t,
                [
                    guest_python,
                    "-I",
                    "-S",
                    wrapper_remote,
                    "install",
                    "--bootstrap",
                    "--session-type",
                    "Background",
                    "--interval",
                    "60",
                    "--state-dir",
                    GUEST_STATE_DIR,
                    "--record-dir",
                    GUEST_RECORD_DIR,
                    "--validator-path",
                    validator_remote,
                    "--expected-validator-sha256",
                    dig["validator_sha256"],
                    "--expected-bundle-sha256",
                    dig["bundle_sha256"],
                    "--expected-python-sha256",
                    dig["python_sha256"],
                    "--rollback-anchor",
                    GUEST_ANCHOR_FILE,
                ],
                timeout=60,
            )
            if r_inst.rc != 0:
                raise LaunchAgentCanaryError(f"LaunchAgent install --bootstrap failed: {r_inst.stderr.strip()} {r_inst.stdout.strip()}")
            inst_doc = json.loads(r_inst.stdout)

            # Read-only U2a inspect check (must report u2a_ready == True, findings == [])
            r_insp = s1.rssh(
                ctx,
                t,
                [
                    guest_python,
                    "-I",
                    "-S",
                    wrapper_remote,
                    "inspect",
                    "--expected-validator-sha256",
                    dig["validator_sha256"],
                    "--expected-bundle-sha256",
                    dig["bundle_sha256"],
                    "--expected-wrapper-sha256",
                    dig["wrapper_sha256"],
                    "--expected-python-sha256",
                    dig["python_sha256"],
                    "--expected-plist-sha256",
                    inst_doc["plist_sha256"],
                ],
                timeout=60,
            )
            if r_insp.rc != 0:
                raise LaunchAgentCanaryError(f"inspect failed (rc {r_insp.rc}): {r_insp.stderr.strip()} {r_insp.stdout.strip()}")
            insp_doc = json.loads(r_insp.stdout)
            if not insp_doc.get("u2a_ready") or insp_doc.get("findings"):
                raise LaunchAgentCanaryError(f"inspect not u2a_ready: {insp_doc}")

            # Wait for real launchd scheduled pre-consent invocation (`no_committed_generation`)
            pre_rec_box: dict[str, Any] = {}

            def _wait_pre_consent() -> bool:
                raw_recs = _read_guest_invocations(s1, ctx, t, allow_missing=False)[la1_cursor:]
                recs = extract_post_install_invocations(
                    raw_recs,
                    label=CANARY_LABEL,
                    committed_generation_present=False,
                    expected_plist_sha256=inst_doc["plist_sha256"],
                )
                hit = find_pre_consent_scheduled_record(recs, expected_boot_epoch=pre_boot_epoch_sys, strict=True)
                if hit is not None:
                    pre_rec_box["rec"] = hit
                    return True
                return False

            if not s1.wait_until(ctx, _wait_pre_consent, 120, 3):
                recs = _read_guest_invocations(s1, ctx, t, allow_missing=False)[la1_cursor:]
                raise LaunchAgentCanaryError(f"did not observe scheduled pre-consent no_committed_generation record; saw: {recs}")
            pre_boot_epoch = pre_rec_box["rec"]["boot_epoch"]
            steps.append(
                {
                    "step": "la1_u2a_install_and_pre_consent_scheduled",
                    "status": "pass",
                    "guest_container": guest_container,
                    "u2a_ready": True,
                    "trigger": pre_rec_box["rec"]["trigger"],
                    "event": pre_rec_box["rec"]["event"],
                }
            )

            # Step la2: Owner-consented Release 1 commit (private owner key stays on host!) + deliberate drift
            r_prop1 = s1.rssh(
                ctx,
                t,
                [
                    guest_python,
                    "-I",
                    "-S",
                    validator_remote,
                    "propose",
                    "--state-dir",
                    GUEST_STATE_DIR,
                    "--release-dir",
                    f"{GUEST_SHARE_DIR}/rel1",
                    "--confirmed-domain",
                    "device-trust",
                    "--confirmed-domain",
                    CANARY_DOMAIN,
                ],
                timeout=60,
            )
            if r_prop1.rc != 0:
                raise LaunchAgentCanaryError(f"propose rel1 failed: {r_prop1.stderr.strip()} {r_prop1.stdout.strip()}")
            prop1 = json.loads(r_prop1.stdout)
            rec1_bytes = sign_baseline_approval_on_host(pack, prop1, seq=1)
            _upload_bytes(s1, ctx, t, f"{GUEST_SHARE_DIR}/approval-rel1.json", rec1_bytes, mode=0o600)

            r_acc1 = s1.rssh(
                ctx,
                t,
                [
                    guest_python,
                    "-I",
                    "-S",
                    validator_remote,
                    "accept",
                    "--state-dir",
                    GUEST_STATE_DIR,
                    "--release-dir",
                    f"{GUEST_SHARE_DIR}/rel1",
                    "--record",
                    f"{GUEST_SHARE_DIR}/approval-rel1.json",
                    "--confirmed-domain",
                    "device-trust",
                    "--confirmed-domain",
                    CANARY_DOMAIN,
                    "--display-confirmed",
                    "--briefing-sha256",
                    str(prop1["briefing_sha256"]),
                ],
                timeout=60,
            )
            if r_acc1.rc != 0:
                raise LaunchAgentCanaryError(f"accept rel1 failed: {r_acc1.stderr.strip()} {r_acc1.stdout.strip()}")

            r_app1 = s1.rssh(
                ctx,
                t,
                [guest_python, "-I", "-S", validator_remote, "apply-user", "--state-dir", GUEST_STATE_DIR],
                timeout=60,
            )
            if r_app1.rc != 0:
                raise LaunchAgentCanaryError(f"apply-user rel1 failed: {r_app1.stderr.strip()}")
            app1_doc = json.loads(r_app1.stdout)
            rel1_generation = app1_doc.get("generation")
            if not isinstance(rel1_generation, str) or not rel1_generation:
                raise LaunchAgentCanaryError(f"apply-user rel1 missing generation id: {app1_doc!r}")
            expected_rel1_digest = (len(REL1_BYTES), hashlib.sha256(REL1_BYTES).hexdigest())
            if _guest_file_sha256_size(s1, ctx, t, GUEST_DEST_FILE) != expected_rel1_digest:
                raise LaunchAgentCanaryError("rel1 dest raw digest mismatch after apply-user")

            # Unload ONLY the in-memory pre-consent job (leaving the installed plist untouched on disk) BEFORE
            # deleting GUEST_DEST_FILE so a pre-reboot 60s tick cannot repair the file before shutdown.
            r_pre_uid = s1.rssh(ctx, t, ["/usr/bin/id", "-u"], timeout=30)
            if r_pre_uid.rc != 0 or not r_pre_uid.stdout.strip().isdigit():
                raise LaunchAgentCanaryError(f"failed to resolve pre-reboot uid: {r_pre_uid.stdout!r}")
            pre_target = f"user/{r_pre_uid.stdout.strip()}/{CANARY_LABEL}"
            r_bo_pre = s1.rssh(ctx, t, ["/bin/launchctl", "bootout", pre_target], timeout=30)
            if r_bo_pre.rc != 0:
                raise LaunchAgentCanaryError(
                    f"pre-reboot launchctl bootout {pre_target} failed (rc {r_bo_pre.rc}): "
                    f"{r_bo_pre.stderr.strip()} {r_bo_pre.stdout.strip()}"
                )
            _assert_launchd_job_absent(s1, ctx, t, pre_target)

            # Deliberately delete managed file right before reboot to prove post-reboot scheduled reconvergence restores it!
            r_rm = s1.rssh(ctx, t, ["/bin/rm", "-f", GUEST_DEST_FILE], timeout=30)
            if r_rm.rc != 0:
                raise LaunchAgentCanaryError("failed to remove dest file for drift check")
            if _guest_path_state(s1, ctx, t, GUEST_DEST_FILE) != "absent":
                raise LaunchAgentCanaryError("dest file still present after rm -f before reboot")
            steps.append({"step": "la2_rel1_consented_and_drifted", "status": "pass", "generation": rel1_generation})

            # Step la3: REAL guest reboot + wait for scheduler-started launchd reconvergence (NO manual run-once!)
            s1.rssh(ctx, t, ["sudo", "-n", "shutdown", "-r", "now"], timeout=60)
            restarts = 0
            post_t_box: dict[str, Any] = {}

            def _wait_reboot_back() -> bool:
                nonlocal restarts
                if not vm.alive():
                    if restarts >= s1.VM_RESTARTS_MAX:
                        raise LaunchAgentCanaryError("VM exited too many times during reboot")
                    restarts += 1
                    vm.start()
                cand = _wait_ssh()
                if cand is None:
                    return False
                r_u = s1.rssh(ctx, cand, ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], timeout=30)
                if r_u.rc != 0:
                    return False
                cur_uuid = r_u.stdout.strip()
                if cur_uuid and cur_uuid != pre_boot_uuid:
                    post_t_box["t"] = cand
                    post_t_box["uuid"] = cur_uuid
                    return True
                return False

            if not s1.wait_until(ctx, _wait_reboot_back, 420, 5):
                raise LaunchAgentCanaryError("VM did not return with a new kern.bootsessionuuid after reboot")
            t = post_t_box["t"]
            post_boot_uuid, post_boot_epoch_sys = _read_guest_boot_identity(s1, ctx, t)
            if post_boot_uuid == pre_boot_uuid or post_boot_epoch_sys == pre_boot_epoch_sys:
                raise LaunchAgentCanaryError(
                    f"reboot identity did not advance: uuid={post_boot_uuid!r} epoch={post_boot_epoch_sys!r}"
                )

            # Prove ENOENT on the NEW boot BEFORE bootstrapping the LaunchAgent so a pre-reboot tick cannot mask a no-op!
            if _guest_path_state(s1, ctx, t, GUEST_DEST_FILE) != "absent":
                raise LaunchAgentCanaryError("managed file already existed on new boot before LaunchAgent bootstrap")

            # `state1-golden` runs headlessly with `admin`'s console password rotated and `/etc/kcpassword`
            # invalidated (`deploy/darwin/state1-vm/README.md`), so no Aqua `gui/501` session starts on boot
            # and macOS `launchd` does not auto-load `~/Library/LaunchAgents/*.plist` into `user/501` over SSH.
            # Re-bootstrap ONLY the already-installed plist into `user/501` (NEVER invoke `run-once` or
            # `apply-user`), then verify `launchd` itself schedules and executes the post-reboot reconvergence.
            r_uid = s1.rssh(ctx, t, ["/usr/bin/id", "-u"], timeout=30)
            if r_uid.rc != 0 or not r_uid.stdout.strip().isdigit():
                raise LaunchAgentCanaryError(f"failed to resolve post-reboot uid: {r_uid.stdout!r} {r_uid.stderr!r}")
            guest_uid = r_uid.stdout.strip()
            la3_cursor = len(_read_guest_invocations(s1, ctx, t))
            plist_remote = f"{GUEST_HOME}/Library/LaunchAgents/{CANARY_LABEL}.plist"
            r_reboot_bs = s1.rssh(
                ctx,
                t,
                [
                    "/bin/launchctl",
                    "bootstrap",
                    f"user/{guest_uid}",
                    plist_remote,
                ],
                timeout=30,
            )
            if r_reboot_bs.rc != 0:
                raise LaunchAgentCanaryError(
                    f"post-reboot launchctl bootstrap user/{guest_uid} failed: "
                    f"{r_reboot_bs.stderr.strip()} {r_reboot_bs.stdout.strip()}"
                )

            post_rec_box: dict[str, Any] = {}

            def _wait_post_reboot_reconverge() -> bool:
                recs = _read_guest_invocations(s1, ctx, t)[la3_cursor:]
                hit = find_post_reboot_reconverge_record(
                    recs,
                    pre_boot_epoch=pre_boot_epoch,
                    expected_boot_epoch=post_boot_epoch_sys,
                    expected_generation=rel1_generation,
                    strict=True,
                )
                if hit is not None:
                    post_rec_box["rec"] = hit
                    return True
                return False

            if not s1.wait_until(ctx, _wait_post_reboot_reconverge, 120, 5):
                recs = _read_guest_invocations(s1, ctx, t)[la3_cursor:]
                err_log = s1.rssh(ctx, t, ["/bin/cat", f"{GUEST_RECORD_DIR}/launchd.err.log"], timeout=15).stdout[-1000:]
                out_log = s1.rssh(ctx, t, ["/bin/cat", f"{GUEST_RECORD_DIR}/launchd.out.log"], timeout=15).stdout[-500:]
                lc_user = s1.rssh(ctx, t, ["/bin/launchctl", "print", f"user/{guest_uid}/{CANARY_LABEL}"], timeout=15)
                lc_dom = s1.rssh(ctx, t, ["/bin/launchctl", "print", f"user/{guest_uid}"], timeout=15)
                vol_ls = s1.rssh(ctx, t, ["/bin/ls", "-ld", os.path.dirname(GUEST_ANCHOR_DIR), GUEST_ANCHOR_DIR], timeout=15)
                raise LaunchAgentCanaryError(
                    f"did not observe scheduled post-reboot apply_user record within 120s; "
                    f"saw={recs[-3:]} err_log={err_log!r} out_log={out_log!r} "
                    f"lc_user_rc={lc_user.rc} lc_user={lc_user.stdout[:400]!r} lc_user_err={lc_user.stderr[:200]!r} "
                    f"lc_dom_has_label={CANARY_LABEL in lc_dom.stdout} vol={vol_ls.stdout.strip()!r} vol_err={vol_ls.stderr.strip()!r}"
                )
            if _guest_file_sha256_size(s1, ctx, t, GUEST_DEST_FILE) != expected_rel1_digest:
                raise LaunchAgentCanaryError("post-reboot scheduled reconvergence did not restore exact rel1 bytes")
            r_doc = s1.rssh(
                ctx,
                t,
                [guest_python, "-I", "-S", validator_remote, "doctor", "--state-dir", GUEST_STATE_DIR],
                timeout=60,
            )
            if r_doc.rc != 0:
                raise LaunchAgentCanaryError(f"post-reboot doctor not clean: {r_doc.stdout} {r_doc.stderr}")
            steps.append(
                {
                    "step": "la3_post_reboot_scheduled_reconverge",
                    "status": "pass",
                    "trigger": post_rec_box["rec"]["trigger"],
                    "boot_epoch_changed": True,
                    "headless_post_reboot_rebootstrap": True,
                    "generation": rel1_generation,
                    "event": post_rec_box["rec"]["event"],
                    "actuated": post_rec_box["rec"]["actuated"],
                }
            )

            # Step la4: Absent-owner pending Release 2 -> scheduled preview halts at `needs-owner` with ZERO writes!
            hwm_before_digest = _guest_file_sha256_size(s1, ctx, t, f"{GUEST_STATE_DIR}/hwm.json")

            r_bo4 = s1.rssh(
                ctx,
                t,
                [guest_python, "-I", "-S", wrapper_remote, "uninstall", "--bootout"],
                timeout=60,
            )
            if r_bo4.rc != 0:
                raise LaunchAgentCanaryError(f"pre-la4 uninstall --bootout failed: {r_bo4.stderr.strip()} {r_bo4.stdout.strip()}")

            la4_cursor = len(_read_guest_invocations(s1, ctx, t, allow_missing=False))
            r_inst2 = s1.rssh(
                ctx,
                t,
                [
                    guest_python,
                    "-I",
                    "-S",
                    wrapper_remote,
                    "install",
                    "--bootstrap",
                    "--allow-committed",
                    "--session-type",
                    "Background",
                    "--interval",
                    "60",
                    "--state-dir",
                    GUEST_STATE_DIR,
                    "--record-dir",
                    GUEST_RECORD_DIR,
                    "--validator-path",
                    validator_remote,
                    "--expected-validator-sha256",
                    dig["validator_sha256"],
                    "--expected-bundle-sha256",
                    dig["bundle_sha256"],
                    "--expected-python-sha256",
                    dig["python_sha256"],
                    "--rollback-anchor",
                    GUEST_ANCHOR_FILE,
                    "--pending-release-dir",
                    f"{GUEST_SHARE_DIR}/rel2",
                ],
                timeout=60,
            )
            if r_inst2.rc != 0:
                raise LaunchAgentCanaryError(
                    f"LaunchAgent install --replace with --pending-release-dir failed: {r_inst2.stderr.strip()} {r_inst2.stdout.strip()}"
                )
            inst2_doc = json.loads(r_inst2.stdout)

            halt_rec_box: dict[str, Any] = {}

            def _wait_absent_owner_halt() -> bool:
                raw_recs = _read_guest_invocations(s1, ctx, t, allow_missing=False)[la4_cursor:]
                recs = extract_post_install_invocations(
                    raw_recs,
                    label=CANARY_LABEL,
                    committed_generation_present=True,
                    expected_plist_sha256=inst2_doc["plist_sha256"],
                )
                hit = find_absent_owner_halt_record(
                    recs,
                    expected_boot_epoch=post_boot_epoch_sys,
                    expected_generation=rel1_generation,
                    strict=True,
                )
                if hit is not None:
                    halt_rec_box["rec"] = hit
                    return True
                return False

            if not s1.wait_until(ctx, _wait_absent_owner_halt, 180, 5):
                recs = _read_guest_invocations(s1, ctx, t, allow_missing=False)[la4_cursor:]
                err_log = s1.rssh(ctx, t, ["/bin/cat", f"{GUEST_RECORD_DIR}/launchd.err.log"], timeout=15).stdout[-1000:]
                raise LaunchAgentCanaryError(
                    f"did not observe scheduled preview_halt_needs_owner record within 180s; "
                    f"saw={recs[-3:]} err_log={err_log!r}"
                )
            # Confirm Release 2 was NOT applied and hwm.json did NOT advance (raw byte SHA-256 + rc checks)!
            if _guest_file_sha256_size(s1, ctx, t, GUEST_DEST_FILE) != expected_rel1_digest:
                raise LaunchAgentCanaryError("absent-owner pending release unexpectedly modified dest file!")
            if _guest_file_sha256_size(s1, ctx, t, f"{GUEST_STATE_DIR}/hwm.json") != hwm_before_digest:
                raise LaunchAgentCanaryError("absent-owner pending release unexpectedly mutated hwm.json!")
            steps.append(
                {
                    "step": "la4_absent_owner_needs_owner_halt",
                    "status": "pass",
                    "trigger": halt_rec_box["rec"]["trigger"],
                    "event": halt_rec_box["rec"]["event"],
                    "halt_status": halt_rec_box["rec"]["halt_status"],
                    "state_unchanged_verified": halt_rec_box["rec"]["state_unchanged_verified"],
                    "nonce_issued": halt_rec_box["rec"]["nonce_issued"],
                }
            )

            # Step la5: Clean uninstall --bootout leaves plist gone, job unloaded, and state_dir intact
            r_un = s1.rssh(
                ctx,
                t,
                [guest_python, "-I", "-S", wrapper_remote, "uninstall", "--bootout"],
                timeout=60,
            )
            if r_un.rc != 0:
                raise LaunchAgentCanaryError(f"uninstall --bootout failed: {r_un.stderr.strip()}")
            un_doc = json.loads(r_un.stdout)
            if un_doc.get("plist_removed") is not True:
                raise LaunchAgentCanaryError(f"uninstall did not report plist_removed=true: {un_doc!r}")
            if _guest_path_state(s1, ctx, t, plist_remote) != "absent":
                raise LaunchAgentCanaryError(f"plist still exists on disk after uninstall: {plist_remote}")
            _assert_launchd_job_absent(s1, ctx, t, f"user/{guest_uid}/{CANARY_LABEL}")
            r_doc_end = s1.rssh(
                ctx,
                t,
                [guest_python, "-I", "-S", validator_remote, "doctor", "--state-dir", GUEST_STATE_DIR],
                timeout=60,
            )
            if r_doc_end.rc != 0:
                raise LaunchAgentCanaryError(f"post-uninstall doctor failed: {r_doc_end.stdout} {r_doc_end.stderr}")
            steps.append({"step": "la5_uninstall_bootout_clean", "status": "pass", "plist_removed": True, "job_absent": True})

            return {
                "status": "pass",
                "run_id": ctx.run_id,
                "golden": golden,
                "clone": clone,
                "steps": steps,
            }
        finally:
            if cloned:
                s1.remove_vm(ctx, clone, vm.proc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="launchagent_canary", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="Run live macOS Tart VM scheduled-LaunchAgent canary against state1-golden")
    p_run.add_argument("--state-dir", type=Path, default=None)
    p_run.add_argument("--image", type=Path, default=None)
    p_run.add_argument("--summary", type=Path, default=None)
    args = ap.parse_args(argv)
    if args.cmd == "run":
        result = run_live_canary(state_dir=args.state_dir, image_path=args.image)
        out = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.summary is not None:
            args.summary.write_text(out, encoding="utf-8")
        else:
            sys.stdout.write(out)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
