"""Stateful `hypothesis` FSM suite for Design A `SafeguardPolicy` & standing grants.

Exercises realistic and adversarial interleaved sequences over the real
pure-stdlib validator stack (`tools/tendcf_validate.py`, `tools/v11_contract.py`,
`tools/approval_enforce.py`, `tools/tuf_release.py`) paired against an
independent pure-Python reference oracle (`DesignASafeguardOracle`):

  1. `DesignASafeguardDeviceFSM` (pinned, derandomized, bounded runtime < 20s):
     - Starts from both unpinned F3 default-on (`safeguard_policy=None`) and
       explicitly pinned default-on `SafeguardPolicy()` v11 devices.
     - `safeguard-policy-update`: owner vs AI `covered-signer` vs device
       `host_key` vs attacker (non-owner ALWAYS fails closed as
       `owner_key_required`), all opt-outable category subsets, non-opt-outable
       `trust_or_policy_boundary` refusal even when owner-signed, R9 disclosure
       hash enforcement (valid / missing / wrong / unexpected), custom blast
       radius limits, consumed/expired nonce replay refusal, and
       `disallow_standing_grants=true` opt-out refusal.
     - `standing-enrollment`: active enrollments across all four modes
       (`standing-approval`, `hold-window`, `wait-for-user`, `standing-refusal`),
       `ordinary` and `privileged` classes, `covered_signers`, short/long expiry,
       generation monotonicity, Option B zero-write redelivery, same-gen
       equivocation/widening refusal, owner terminal revocation permanence, and
       AI `covered-signer` enroll/widen/revoke refusal (`signer_not_owner`).
     - `standing-application`: ordinary in-grant single/multi-entry/multi-domain
       updates, destructive delete (`state: "absent"`), destructive overwrite
       (`conflict_policy: "overwrite"`), all seven `E9` validator-held privileged
       home paths, `R1`/`R7` `device-trust` (`advisor-key`, `policy-tree`,
       `trust-policy`), `validator_state_path`, mass-blast-radius (entry and
       domain limits), covering `standing-refusal` precedence, and
       `observed_expiry_recorded` preserving `last_seen_utc` only.
     - `hold-window` intake -> policy tightening -> `complete_hold_for_device`
       re-evaluation halt with zero durable writes (or dead-hold pruning on
       baseline change / revocation / expiry / refusal).
     - `disallow_standing_grants=true` toggling/pinning (including verifying
       `DeviceConfig.from_bytes` rejects `disallow_standing_grants=true` with
       non-empty `disabled_categories`, standing paths fail closed with
       `standing_grants_disallowed`, and `doctor` flags `standing_grant_present`
       when live standing state already existed).
     - Owner `per-change` `accept` escalation after `safeguard_halt_needs_owner`
       (and restoring deleted ordinary files so destructive transitions stay
       reachable).
     - Simulated restarts/reloads, monotonic UTC clock advances, backward UTC
       clock rollback refusal, and full `doctor_device_state` checks.
  2. Targeted deterministic boundary tests:
     - `device-trust/supervisor` (`launchd -> systemd`, no `V11_USER_KINDS`)
       hitting the permanent `trust_or_policy_boundary` floor inside
       `tendcf_validate.accept_release` even when all three optional safeguards
       are opted out.
     - Every one of the seven `E9` privileged home paths refused even when all
       three optional safeguards are opted out.
     - `disallow_standing_grants=true` + non-empty `disabled_categories`
       refused by `DeviceConfig.from_bytes` and `apply_safeguard_policy_update`.
     - Derandomization tripwire verifying pinned Hypothesis settings.

Run (uses `hypothesis` from `compiler/uv.lock` dev dependencies; `tools/` stays pure stdlib):

    cd compiler && PYTHONDONTWRITEBYTECODE=1 uv run --locked -- python -B -m pytest -p no:cacheprovider -c pyproject.toml ../tests/property/test_design_a_safeguard_fsm.py -v
"""

from __future__ import annotations

import atexit
import contextlib
import copy
import dataclasses
import datetime
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, precondition, rule

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


# Load `tendcf_validate` once and reuse its exact sibling module instances so
# dataclass identity (`isinstance(..., SafeguardPolicy)`) never splits.
_SIGNER = _load("_design_a_fsm_ed25519_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")
DV = _load("_design_a_fsm_tendcf_validate", REPO / "tools" / "tendcf_validate.py")
TUF = DV._TUF
AE = DV._AE
V11C = DV._get_v11_contract()


# ---------------------------------------------------------------------------
# Deterministic synthetic test keys & constants (zero real/private secrets)
# ---------------------------------------------------------------------------

HOST_ID = "mac-design-a-fsm"
OWNER_USER = "alice"
OWNER_HOME = "/home/alice"
BASE_DOMAINS = ["device-trust", "dotfiles"]
T_BASE = datetime.datetime(2026, 12, 2, 16, 0, 0, tzinfo=datetime.timezone.utc)
MAX_FSM_CLOCK_OFFSET = datetime.timedelta(hours=36)

SEED_HOST = bytes([0x41]) * 32
SEED_OWNER = bytes([0x42]) * 32
SEED_OWNER2 = bytes([0x43]) * 32
SEED_COVERED = bytes([0x53]) * 32
SEED_COVERED2 = bytes([0x54]) * 32
SEED_ATTACKER = bytes([0x65]) * 32

HOST_KEY = AE.key_id_from_pubkey(_SIGNER.public_key_from_seed(SEED_HOST))
OWNER_KEY = AE.key_id_from_pubkey(_SIGNER.public_key_from_seed(SEED_OWNER))
OWNER2_KEY = AE.key_id_from_pubkey(_SIGNER.public_key_from_seed(SEED_OWNER2))
COVERED_KEY = AE.key_id_from_pubkey(_SIGNER.public_key_from_seed(SEED_COVERED))
COVERED2_KEY = AE.key_id_from_pubkey(_SIGNER.public_key_from_seed(SEED_COVERED2))
ATTACKER_KEY = AE.key_id_from_pubkey(_SIGNER.public_key_from_seed(SEED_ATTACKER))

KEY_TO_SEED: dict[str, bytes] = {
    HOST_KEY: SEED_HOST,
    OWNER_KEY: SEED_OWNER,
    OWNER2_KEY: SEED_OWNER2,
    COVERED_KEY: SEED_COVERED,
    COVERED2_KEY: SEED_COVERED2,
    ATTACKER_KEY: SEED_ATTACKER,
}

# Independent copies of Design A constants (never read from V11C in the oracle).
REF_DESTRUCTIVE = "destructive_delete_or_overwrite"
REF_MASS_BLAST = "mass_blast_radius"
REF_PRIVILEGE = "privilege_or_persistence_surface"
REF_TRUST_FLOOR = "trust_or_policy_boundary"
REF_OPTOUTABLE = (REF_DESTRUCTIVE, REF_MASS_BLAST, REF_PRIVILEGE)
REF_R9_CATS = frozenset({REF_DESTRUCTIVE, REF_PRIVILEGE})
REF_DEFAULT_MAX_ENTRIES = 10
REF_DEFAULT_MAX_DOMAINS = 2
REF_R9_TEXT = (
    "R9 DISCLOSURE: Disabling destructive or privilege/persistence safeguards allows an enrolled "
    "covered-signer (AI) key to delete/overwrite files or write startup, shell, hook, or root-equivalent "
    "surfaces. Code executed from an earlier approved change runs with full user/root privileges and can "
    "alter state, the validator, or trust files outside the approval protocol; later revocation or expiry "
    "stops only future approvals, never prior code or data loss."
)
REF_R9_SHA256 = hashlib.sha256(REF_R9_TEXT.encode("utf-8")).hexdigest()
REF_UPDATE_KIND = "safeguard-policy-update"
REF_UPDATE_DOMAIN_SEP = b"tendcf-safeguard-policy-update-v1\n"
REF_NONCE_TTL_SECONDS = 900
REF_MAX_OUTSTANDING_SG_NONCES = 16
REF_MODE_RANK = {
    "standing-approval": 1,
    "hold-window": 2,
    "wait-for-user": 3,
    "standing-refusal": 4,
}

GRANT_IDS = ("grant-sg-a", "grant-sg-b")
STANDING_MODES = ("standing-approval", "hold-window", "wait-for-user", "standing-refusal")

E9_PATHS: tuple[str, ...] = (
    "/home/alice/.config/gh/hosts.yml",
    "/home/alice/.aws/credentials",
    "/home/alice/.npmrc",
    "/home/alice/.gnupg/gpg.conf",
    "/home/alice/.cargo/config.toml",
    "/home/alice/AGENTS.md",
    "/home/alice/CLAUDE.md",
)
APP_PATH = "/home/alice/app.conf"
EXTRA1_PATH = "/home/alice/extra1.conf"
EXTRA2_PATH = "/home/alice/extra2.conf"
OVERWRITE_PATH = "/home/alice/over.conf"
NOTES_PATH = "/home/alice/notes/n1.txt"
MISC_PATH = "/home/alice/misc/m1.txt"
VALIDATOR_STATE_PROBE = "/home/alice/.local/state/tendcf/probe"

ALL_CAT_SUBSETS: tuple[tuple[str, ...], ...] = (
    (),
    (REF_DESTRUCTIVE,),
    (REF_MASS_BLAST,),
    (REF_PRIVILEGE,),
    tuple(sorted((REF_DESTRUCTIVE, REF_MASS_BLAST))),
    tuple(sorted((REF_DESTRUCTIVE, REF_PRIVILEGE))),
    tuple(sorted((REF_MASS_BLAST, REF_PRIVILEGE))),
    tuple(sorted(REF_OPTOUTABLE)),
)

APP_SCENARIOS: tuple[str, ...] = (
    "ordinary_single",
    "ordinary_multi_entries",
    "ordinary_multi_domains",
    "destructive_delete",
    "destructive_overwrite",
    "e9_path",
    "r1_advisor_key",
    "r1_policy_tree",
    "r1_trust_policy",
    "validator_state_path",
)


# ---------------------------------------------------------------------------
# Hermetic environment, snapshot & module-level cached TUF/signing fixtures
# ---------------------------------------------------------------------------


def _sha256_pref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _fmt_utc(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mk_tuf_signer(seed_byte: int) -> tuple[Any, str]:
    seed = bytes([seed_byte] * 32)
    pub = _SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid


def _build_tar(files: dict[str, tuple[int, bytes]], *, prefix: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        seen_dirs: set[str] = set()
        for rel in sorted(files.keys()):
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


def _make_tuf_keyring() -> dict[str, Any]:
    r1_s, r1_k = _mk_tuf_signer(11)
    r2_s, r2_k = _mk_tuf_signer(12)
    t_s, t_k = _mk_tuf_signer(13)
    s_s, s_k = _mk_tuf_signer(14)
    ts_s, ts_k = _mk_tuf_signer(15)
    root_signed = {
        "_type": "root",
        "spec_version": TUF.TUF_SPEC_VERSION,
        "version": 1,
        "expires": TUF.format_utc_timestamp(T_BASE + datetime.timedelta(days=365)),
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
    return {
        "root_v1": TUF.sign_tuf_metadata("root", root_signed, [r1_s, r2_s]),
        "targets_s": t_s,
        "snapshot_s": s_s,
        "timestamp_s": ts_s,
    }


_TMP_BASE_DIR: str | None = (
    "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK | os.X_OK) else None
)


def _fast_tempdir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    """Use `/dev/shm` (`tmpfs`) when available so real kernel `fsync` avoids overlayfs stalls."""
    return tempfile.TemporaryDirectory(prefix=prefix, dir=_TMP_BASE_DIR)


_CACHE_TMP = _fast_tempdir("tendcf-design-a-fsm-cache-")
atexit.register(_CACHE_TMP.cleanup)
_CACHE_ROOT = Path(_CACHE_TMP.name)
_KR = _make_tuf_keyring()
_POLICY_V1 = _build_tar({"promises.cf": (0o644, b"# policy v1\n")}, prefix="policy/")
_POLICY_V2 = _build_tar({"promises.cf": (0o644, b"# policy v2\n")}, prefix="policy/")
_RELEASE_DIR_CACHE: dict[tuple[int, str, str], Path] = {}
_SIGN_CACHE: dict[tuple[str, bytes, bytes], bytes] = {}


def _cached_sign_approval(rec: dict[str, Any], seed: bytes) -> bytes:
    body = {k: v for k, v in rec.items() if k != "signature"}
    payload = AE.jcs_dumps(body)
    key = ("approval", seed, payload)
    hit = _SIGN_CACHE.get(key)
    if hit is not None:
        return hit
    signed = dict(body)
    signed["signature"] = "ed25519-sig:" + _SIGNER.sign(seed, payload).hex()
    raw = AE.jcs_dumps(signed)
    if len(_SIGN_CACHE) < 4096:
        _SIGN_CACHE[key] = raw
    return raw


def _cached_sign_safeguard_update(doc: dict[str, Any], seed: bytes) -> bytes:
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    body = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload = REF_UPDATE_DOMAIN_SEP + body
    key = ("safeguard", seed, payload)
    hit = _SIGN_CACHE.get(key)
    if hit is not None:
        return hit
    signed = {**unsigned, "signature": "ed25519-sig:" + _SIGNER.sign(seed, payload).hex()}
    raw = TUF.jcs_bytes(signed)
    if len(_SIGN_CACHE) < 4096:
        _SIGN_CACHE[key] = raw
    return raw


def _get_or_build_release_dir(
    *,
    version: int,
    goal_doc: dict[str, Any],
    policy_tar_bytes: bytes,
    blobs: dict[str, bytes],
) -> Path:
    goal_sha = AE.canonical_sha256(goal_doc)
    pol_sha = _sha256_pref(policy_tar_bytes)
    cache_key = (version, goal_sha, pol_sha)
    cached = _RELEASE_DIR_CACHE.get(cache_key)
    if cached is not None and cached.is_dir():
        return cached

    rel_name = f"rel-v{version}-{goal_sha.split(':', 1)[1][:12]}-{pol_sha.split(':', 1)[1][:8]}"
    rel_dir = _CACHE_ROOT / rel_name
    if rel_dir.exists():
        shutil.rmtree(rel_dir)
    (rel_dir / "targets").mkdir(parents=True, exist_ok=True)
    TUF.atomic_write_bytes(rel_dir / "root.json", _KR["root_v1"], mode=0o644)

    goal_bytes = TUF.jcs_bytes(goal_doc)
    TUF.atomic_write_bytes(rel_dir / "targets" / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    TUF.atomic_write_bytes(rel_dir / "targets" / f"{HOST_ID}.goal.json", goal_bytes, mode=0o644)

    targets_map: dict[str, dict[str, Any]] = {
        "targets/policy-tree.tar": {
            "hashes": {"sha256": hashlib.sha256(policy_tar_bytes).hexdigest()},
            "length": len(policy_tar_bytes),
        },
        f"targets/{HOST_ID}.goal.json": {
            "hashes": {"sha256": hashlib.sha256(goal_bytes).hexdigest()},
            "length": len(goal_bytes),
        },
    }
    if blobs:
        (rel_dir / "targets" / "blobs").mkdir(parents=True, exist_ok=True)
        for bsha, raw in sorted(blobs.items()):
            bhex = bsha.split(":", 1)[1]
            TUF.atomic_write_bytes(rel_dir / "targets" / "blobs" / f"sha256-{bhex}", raw, mode=0o644)
            targets_map[f"targets/blobs/sha256-{bhex}"] = {
                "hashes": {"sha256": bhex},
                "length": len(raw),
            }

    tgt_signed = {
        "_type": "targets",
        "spec_version": TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": TUF.format_utc_timestamp(T_BASE + datetime.timedelta(days=30)),
        "custom": {
            "release_number": version,
            "site_repo": "https://github.com/example/tendcf-private-home",
            "site_private_commit": "1" * 40,
            "site_private_tree": "2" * 40,
            "site_lock_sha256": "sha256:" + "3" * 64,
            "tendcf_rev": "4" * 40,
            "tendcf_tree": "5" * 40,
            "gate_tools_tendcf_rev": "4" * 40,
            "plugin_set": {
                "in_tree": [],
                "out_of_tree": [],
                "canonical_digest": "sha256:" + "6" * 64,
            },
            "signer_backend": "ci-env-secret",
            "signer_path": "job-b-ci",
            "break_glass": False,
            "job_a_run_id": f"gha-run-{version}",
            "job_b_prime_run_id": f"gha-bp-{version}",
            "ceremony_marker_id": None,
        },
        "targets": targets_map,
    }
    tgt_bytes = TUF.sign_tuf_metadata("targets", tgt_signed, [_KR["targets_s"]])
    TUF.atomic_write_bytes(rel_dir / "targets.json", tgt_bytes, mode=0o644)

    snap_signed = {
        "_type": "snapshot",
        "spec_version": TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": TUF.format_utc_timestamp(T_BASE + datetime.timedelta(days=14)),
        "meta": {
            "targets.json": {
                "version": version,
                "hashes": {"sha256": hashlib.sha256(tgt_bytes).hexdigest()},
                "length": len(tgt_bytes),
            }
        },
    }
    snap_bytes = TUF.sign_tuf_metadata("snapshot", snap_signed, [_KR["snapshot_s"]])
    TUF.atomic_write_bytes(rel_dir / "snapshot.json", snap_bytes, mode=0o644)

    ts_signed = {
        "_type": "timestamp",
        "spec_version": TUF.TUF_SPEC_VERSION,
        "version": version,
        "expires": TUF.format_utc_timestamp(T_BASE + datetime.timedelta(days=2)),
        "snapshot_meta": {
            "version": version,
            "hashes": {"sha256": hashlib.sha256(snap_bytes).hexdigest()},
            "length": len(snap_bytes),
        },
    }
    ts_bytes = TUF.sign_tuf_metadata("timestamp", ts_signed, [_KR["timestamp_s"]])
    TUF.atomic_write_bytes(rel_dir / "timestamp.json", ts_bytes, mode=0o644)

    _RELEASE_DIR_CACHE[cache_key] = rel_dir
    return rel_dir


def _file_entry(content: bytes, *, conflict_policy: str = "refuse") -> tuple[dict[str, Any], dict[str, bytes]]:
    sha = _sha256_pref(content)
    return (
        {
            "state": "present",
            "bundle": "dotfiles",
            "owner": OWNER_USER,
            "group": OWNER_USER,
            "mode": "0644",
            "conflict_policy": conflict_policy,
            "content": {"blob": {"sha256": sha, "size_bytes": len(content)}},
        },
        {sha: content},
    )


def _base_v1_goal() -> tuple[dict[str, Any], dict[str, bytes]]:
    app_ent, blobs = _file_entry(b"app-rev-0\n")
    goal = {
        "schema_version": 11,
        "host": HOST_KEY,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        OWNER_KEY: {"role": "owner", "state": "present"},
                        OWNER2_KEY: {"role": "owner", "state": "present"},
                        COVERED_KEY: {"role": "covered-signer", "state": "present"},
                        COVERED2_KEY: {"role": "covered-signer", "state": "present"},
                    },
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "d" * 64,
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {
                            "sha256": _sha256_pref(_POLICY_V1),
                            "state": "present",
                        }
                    },
                    "supervisor": {"host": {"name": "launchd", "state": "present"}},
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": True,
                            "state": "present",
                            "tier": "consented",
                        }
                    },
                },
            },
            "supervision": {"coverage": "deliberately-unmanaged"},
            "dotfiles": {
                "coverage": "comprehensive",
                "entries": {"file": {APP_PATH: app_ent}},
            },
        },
    }
    return goal, blobs


_V1_GOAL, _V1_BLOBS = _base_v1_goal()
_V1_REL_DIR = _get_or_build_release_dir(
    version=1,
    goal_doc=_V1_GOAL,
    policy_tar_bytes=_POLICY_V1,
    blobs=_V1_BLOBS,
)


@contextlib.contextmanager
def _hermetic_env() -> Iterator[None]:
    """Isolate ambient anchor env/locator, resolve only synthetic `alice` home,
    and memoize `tuf_release._get_v11_contract()` (including stage4's sibling copy)
    to the exact real `V11C` module so `-B` runs do not re-compile `v11_contract.py`
    twice per release verification."""
    s4_tuf = DV._get_v11_stage4()._TUF
    with (
        mock.patch.dict(os.environ),
        mock.patch.object(DV, "DEFAULT_ANCHOR_LOCATOR_FILE", Path("/nonexistent-tendcf-design-a-fsm/anchor.path")),
        mock.patch.object(DV, "_default_pw_dir_resolver", side_effect=lambda u: OWNER_HOME if u == OWNER_USER else None),
        mock.patch.object(TUF, "_get_v11_contract", return_value=V11C),
        mock.patch.object(s4_tuf, "_get_v11_contract", return_value=V11C),
    ):
        for k in ("TENDCF_ROLLBACK_ANCHOR", "TENDCF_ANCHOR_LOCATOR_FILE", "TENDCF_ALLOW_SIMULATED_ANCHOR"):
            os.environ.pop(k, None)
        yield


def _snapshot_tree(root: Path, *, ignore_lock: bool = True) -> dict[str, tuple[Any, ...]]:
    """Byte-exact structural snapshot (kind, mode, size, sha256 / link target); excludes mtimes."""
    out: dict[str, tuple[Any, ...]] = {}
    if not os.path.lexists(root):
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            if ignore_lock and rel == "lock":
                continue
            st_info = os.lstat(p)
            if stat.S_ISLNK(st_info.st_mode):
                out[rel] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st_info.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st_info.st_mode))
            else:
                out[rel] = (
                    "file",
                    stat.S_IMODE(st_info.st_mode),
                    st_info.st_size,
                    hashlib.sha256(p.read_bytes()).hexdigest(),
                )
    return out


def _snapshot_durable(state_dir: Path, anchor_dir: Path) -> dict[str, dict[str, tuple[Any, ...]]]:
    return {
        "state": _snapshot_tree(state_dir, ignore_lock=True),
        "anchor": _snapshot_tree(anchor_dir, ignore_lock=False),
    }


def _policy_dict(
    disabled_categories: tuple[str, ...] = (),
    *,
    max_changed_entries: int = REF_DEFAULT_MAX_ENTRIES,
    max_changed_domains: int = REF_DEFAULT_MAX_DOMAINS,
    r9_ack: bool | None = None,
) -> dict[str, Any]:
    cats = sorted(disabled_categories)
    if r9_ack is None:
        r9_ack = any(c in REF_R9_CATS for c in cats)
    return {
        "disabled_categories": cats,
        "max_changed_domains": max_changed_domains,
        "max_changed_entries": max_changed_entries,
        "r9_disclosure_acknowledged": r9_ack,
    }


def _ref_doctor_summary(policy: dict[str, Any]) -> dict[str, Any]:
    """Independent reference implementation of `SafeguardPolicy.doctor_summary()`."""
    disabled = list(policy["disabled_categories"])
    max_entries = int(policy["max_changed_entries"])
    max_domains = int(policy["max_changed_domains"])
    opt_out_active = bool(disabled)
    r9_active = any(c in REF_R9_CATS for c in disabled)
    custom_limits = (max_entries != REF_DEFAULT_MAX_ENTRIES or max_domains != REF_DEFAULT_MAX_DOMAINS)
    if opt_out_active:
        cats_text = ", ".join(disabled)
        r9_note = " (R9 same-UID/root disclosure acknowledged)" if r9_active else ""
        indicator = f"SAFEGUARD OPT-OUT ACTIVE: owner disabled {cats_text}{r9_note}"
    elif custom_limits:
        indicator = (
            "All safeguard categories enabled; configured limits apply "
            f"(max_changed_entries={max_entries}, max_changed_domains={max_domains})"
        )
    else:
        indicator = "All default safeguards enforced"
    return {
        "enforced": True,
        "opt_out_active": opt_out_active,
        "disabled_categories": disabled,
        "max_changed_entries": max_entries,
        "max_changed_domains": max_domains,
        "r9_disclosure_active": r9_active,
        "indicator": indicator,
    }


def _build_proposal(
    *,
    baseline_goal: dict[str, Any],
    baseline_policy_tar: bytes,
    baseline_blobs: dict[str, bytes],
    scenario: str,
    rev: int,
    e9_idx: int = 0,
) -> tuple[dict[str, Any], bytes, dict[str, bytes], str, bool, set[str], int, int]:
    """Construct a valid v11 proposal for `scenario` from `baseline_goal`.

    Returns `(proposed_goal, policy_tar, blobs, derived_class, carved_out,
    trigger_categories, changed_entries, changed_domains)`.
    """
    prop = copy.deepcopy(baseline_goal)
    pol_tar = baseline_policy_tar
    blobs = dict(baseline_blobs)
    dot_files = prop["domains"]["dotfiles"].setdefault("entries", {}).setdefault("file", {})

    if scenario == "ordinary_single":
        ent, nb = _file_entry(f"app-rev-{rev}\n".encode("ascii"))
        dot_files[APP_PATH] = ent
        blobs.update(nb)
        return prop, pol_tar, blobs, "ordinary", False, set(), 1, 1

    if scenario == "ordinary_multi_entries":
        e0, b0 = _file_entry(f"app-m-{rev}\n".encode("ascii"))
        e1, b1 = _file_entry(f"e1-m-{rev}\n".encode("ascii"))
        e2, b2 = _file_entry(f"e2-m-{rev}\n".encode("ascii"))
        dot_files[APP_PATH] = e0
        dot_files[EXTRA1_PATH] = e1
        dot_files[EXTRA2_PATH] = e2
        blobs.update(b0)
        blobs.update(b1)
        blobs.update(b2)
        return prop, pol_tar, blobs, "ordinary", False, set(), 3, 1

    if scenario == "ordinary_multi_domains":
        e0, b0 = _file_entry(f"app-d-{rev}\n".encode("ascii"))
        e_n, b_n = _file_entry(f"note-d-{rev}\n".encode("ascii"))
        e_m, b_m = _file_entry(f"misc-d-{rev}\n".encode("ascii"))
        dot_files[APP_PATH] = e0
        prop["domains"]["notes"] = {"coverage": "comprehensive", "entries": {"file": {NOTES_PATH: e_n}}}
        prop["domains"]["misc"] = {"coverage": "comprehensive", "entries": {"file": {MISC_PATH: e_m}}}
        blobs.update(b0)
        blobs.update(b_n)
        blobs.update(b_m)
        return prop, pol_tar, blobs, "ordinary", False, set(), 3, 3

    if scenario == "destructive_delete":
        assert dot_files.get(APP_PATH, {}).get("state") == "present"
        dot_files[APP_PATH] = {"state": "absent"}
        return prop, pol_tar, blobs, "ordinary", False, {REF_DESTRUCTIVE}, 1, 1

    if scenario == "destructive_overwrite":
        ent, nb = _file_entry(f"over-rev-{rev}\n".encode("ascii"), conflict_policy="overwrite")
        dot_files[OVERWRITE_PATH] = ent
        blobs.update(nb)
        return prop, pol_tar, blobs, "privileged", True, {REF_DESTRUCTIVE}, 1, 1

    if scenario == "e9_path":
        target = E9_PATHS[e9_idx % len(E9_PATHS)]
        ent, nb = _file_entry(f"e9-rev-{rev}\n".encode("ascii"))
        dot_files[target] = ent
        blobs.update(nb)
        return prop, pol_tar, blobs, "privileged", True, {REF_PRIVILEGE}, 1, 1

    if scenario == "validator_state_path":
        ent, nb = _file_entry(f"vs-rev-{rev}\n".encode("ascii"))
        dot_files[VALIDATOR_STATE_PROBE] = ent
        blobs.update(nb)
        return prop, pol_tar, blobs, "privileged", True, {REF_TRUST_FLOOR}, 1, 1

    if scenario == "r1_advisor_key":
        adv = prop["domains"]["device-trust"]["entries"]["advisor-key"]
        adv[ATTACKER_KEY] = {"role": "covered-signer", "state": "present"}
        return prop, pol_tar, blobs, "privileged", True, {REF_TRUST_FLOOR}, 1, 1

    if scenario == "r1_policy_tree":
        pol_tar = _POLICY_V2 if baseline_policy_tar == _POLICY_V1 else _POLICY_V1
        prop["domains"]["device-trust"]["entries"]["policy-tree"]["tree"]["sha256"] = _sha256_pref(pol_tar)
        return prop, pol_tar, blobs, "privileged", True, {REF_TRUST_FLOOR}, 1, 1

    if scenario == "r1_trust_policy":
        tp = prop["domains"]["device-trust"]["entries"]["trust-policy"]["consent"]
        tp["tier"] = "managed" if tp["tier"] == "consented" else "consented"
        return prop, pol_tar, blobs, "privileged", True, {REF_TRUST_FLOOR}, 1, 1

    raise ValueError(f"unknown scenario: {scenario!r}")


# ---------------------------------------------------------------------------
# Independent pure-Python reference oracle
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class _OracleOutcome:
    ok: bool
    error_code: str | None = None
    decision: str | None = None
    observed_expired: bool = False
    mutates_durable: bool = False


@dataclasses.dataclass
class _OracleGrant:
    grant_id: str
    generation: int
    grant_state: str  # "active" | "revoked"
    tombstoned: bool
    enrollment_nonce: str | None
    active_payload: bytes | None
    scope: dict[str, Any] | None
    application_seq_mark: int = 0


@dataclasses.dataclass
class _OracleHold:
    hold_id: str
    grant_id: str
    generation: int
    enrollment_nonce: str
    signer: str
    ceremony_class: str
    baseline_sha256: str
    proposed_sha256: str
    hold_seconds: int
    first_shown_mono: float
    boot_epoch: str
    release_version: int
    goal_doc: dict[str, Any]
    trigger_categories: frozenset[str]
    changed_entries: int
    changed_domains: int


class DesignASafeguardOracle:
    """Pure-Python independent model of Design A safeguards & standing-grant governance."""

    def __init__(self, *, start_pinned: bool, initial_baseline_sha: str, initial_roles: dict[str, str]) -> None:
        self.owner_keys = {OWNER_KEY, OWNER2_KEY}
        self.covered_keys = {COVERED_KEY, COVERED2_KEY}
        self.host_key = HOST_KEY
        self.pinned_policy: dict[str, Any] | None = _policy_dict() if start_pinned else None
        self.disallow_standing_grants: bool = False
        self.sg_nonces: dict[str, dict[str, datetime.datetime]] = {}
        self.enrollment_nonces: dict[str, dict[str, Any]] = {}
        self.grants: dict[str, _OracleGrant] = {}
        self.pending_holds: dict[str, _OracleHold] = {}
        self.last_seen_utc: datetime.datetime | None = None
        self.approval_seq: int = 1
        self.baseline_sha: str = initial_baseline_sha
        self.applied_hwm: int = 1
        self.roles: dict[str, str] = dict(initial_roles)

    def effective_policy(self) -> dict[str, Any] | None:
        if self.pinned_policy is not None:
            return copy.deepcopy(self.pinned_policy)
        if not self.disallow_standing_grants:
            return _policy_dict()
        return None

    def expected_doctor_summary(self) -> dict[str, Any] | None:
        eff = self.effective_policy()
        return _ref_doctor_summary(eff) if eff is not None else None

    def expected_standing_grant_findings(self) -> bool:
        if not self.disallow_standing_grants:
            return False
        if any(not g.tombstoned for g in self.grants.values()):
            return True
        return bool(self.pending_holds)

    def _is_expired(self, not_after: datetime.datetime | None, now_dt: datetime.datetime) -> bool:
        return not_after is not None and now_dt >= not_after

    def _any_active_grant_expired(self, now_dt: datetime.datetime) -> bool:
        for g in self.grants.values():
            if g.grant_state == "active" and not g.tombstoned and g.scope is not None:
                if self._is_expired(g.scope.get("not_after"), now_dt):
                    return True
        return False

    def _advance_utc(self, now_dt: datetime.datetime) -> None:
        if self.last_seen_utc is None or now_dt > self.last_seen_utc:
            self.last_seen_utc = now_dt

    def _safeguard_blocks(
        self,
        *,
        trigger_categories: set[str] | frozenset[str],
        changed_entries: int,
        changed_domains: int,
    ) -> bool:
        eff = self.effective_policy()
        if eff is None:
            return False
        disabled = set(eff["disabled_categories"]) - {REF_TRUST_FLOOR}
        for cat in trigger_categories:
            if cat == REF_TRUST_FLOOR:
                return True
            if cat not in disabled:
                return True
        if REF_MASS_BLAST not in disabled:
            if changed_entries > eff["max_changed_entries"] or changed_domains > eff["max_changed_domains"]:
                return True
        return False

    def _covering_precedence(
        self, *, signer: str, derived_class: str, now_dt: datetime.datetime
    ) -> tuple[str | None, int | None, bool]:
        winning_mode: str | None = None
        winning_rank = 0
        longest_hold: int | None = None
        observed_expired = False
        for g in self.grants.values():
            if g.grant_state != "active" or g.tombstoned or g.scope is None:
                continue
            if self._is_expired(g.scope.get("not_after"), now_dt):
                observed_expired = True
                continue
            if g.scope["class"] != derived_class:
                continue
            if signer not in g.scope["covered_signers"]:
                continue
            mode = g.scope["mode"]
            if not g.scope["developer_mode"] and mode in ("standing-approval", "hold-window"):
                if self.roles.get(signer) != "covered-signer":
                    continue
            rank = REF_MODE_RANK[mode]
            if rank > winning_rank:
                winning_rank = rank
                winning_mode = mode
            if mode == "hold-window":
                hs = int(g.scope["hold_seconds"])
                longest_hold = hs if longest_hold is None else max(longest_hold, hs)
        return winning_mode, longest_hold, observed_expired

    def update_safeguards(
        self,
        *,
        signer: str,
        nonce: str,
        issued_at: datetime.datetime,
        now_dt: datetime.datetime,
        disabled_categories: tuple[str, ...],
        max_changed_entries: int,
        max_changed_domains: int,
        r9_ack: bool,
        r9_sha: str | None,
    ) -> _OracleOutcome:
        # Match `apply_safeguard_policy_update` check order.
        if (
            list(disabled_categories) != sorted(set(disabled_categories))
            or any(c not in REF_OPTOUTABLE for c in disabled_categories)
        ):
            return _OracleOutcome(False, "invalid_safeguard_policy")
        r9_active = any(c in REF_R9_CATS for c in disabled_categories)
        if r9_active != r9_ack:
            return _OracleOutcome(False, "invalid_safeguard_policy")
        if r9_active:
            if not isinstance(r9_sha, str) or r9_sha != REF_R9_SHA256:
                return _OracleOutcome(False, "r9_disclosure_required")
        elif r9_sha is not None:
            return _OracleOutcome(False, "malformed_record")
        if self.disallow_standing_grants and disabled_categories:
            return _OracleOutcome(False, "standing_grants_disallowed")
        if signer == self.host_key or signer not in self.owner_keys:
            return _OracleOutcome(False, "owner_key_required")
        skew = datetime.timedelta(seconds=300)
        if issued_at > now_dt + skew:
            return _OracleOutcome(False, "clock_skew")
        entry = self.sg_nonces.get(nonce)
        if entry is None or entry["expires_at"] <= now_dt:
            return _OracleOutcome(False, "nonce_unknown_or_expired")
        if issued_at < entry["issued_at"] - skew:
            return _OracleOutcome(False, "clock_skew")
        # Valid: consume matched nonce and prune expired nonces.
        self.sg_nonces = {
            k: v for k, v in self.sg_nonces.items() if k != nonce and v["expires_at"] > now_dt
        }
        self.pinned_policy = _policy_dict(
            disabled_categories,
            max_changed_entries=max_changed_entries,
            max_changed_domains=max_changed_domains,
            r9_ack=r9_ack,
        )
        return _OracleOutcome(True, decision="safeguard_policy_updated", mutates_durable=True)

    def enroll(
        self,
        *,
        signer: str,
        grant_id: str,
        generation: int,
        grant_state: str,
        now_dt: datetime.datetime,
        nonce: str | None = None,
        scope: dict[str, Any] | None = None,
        payload_bytes: bytes | None = None,
    ) -> _OracleOutcome:
        if self.disallow_standing_grants:
            return _OracleOutcome(False, "standing_grants_disallowed")
        if self.last_seen_utc is not None and now_dt < self.last_seen_utc:
            return _OracleOutcome(False, "utc_clock_rollback")
        if self.roles.get(signer) != "owner":
            return _OracleOutcome(False, "signer_not_owner")
        if grant_state == "revoked":
            existing = self.grants.get(grant_id)
            prev_mark = existing.application_seq_mark if existing else 0
            prev_gen = existing.generation if existing else 0
            self.grants[grant_id] = _OracleGrant(
                grant_id=grant_id,
                generation=max(prev_gen, generation),
                grant_state="revoked",
                tombstoned=True,
                enrollment_nonce=None,
                active_payload=None,
                scope=None,
                application_seq_mark=prev_mark,
            )
            self.pending_holds = {
                h: v for h, v in self.pending_holds.items() if v.grant_id != grant_id
            }
            self._advance_utc(now_dt)
            return _OracleOutcome(True, decision="revoked", mutates_durable=True)

        assert scope is not None and nonce is not None and payload_bytes is not None
        if self._is_expired(scope.get("not_after"), now_dt):
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "enrollment_expired", observed_expired=True, mutates_durable=True)
        existing = self.grants.get(grant_id)
        if existing is not None and (existing.tombstoned or existing.grant_state == "revoked"):
            return _OracleOutcome(False, "grant_tombstoned")
        if existing is not None and generation == existing.generation:
            if existing.active_payload == payload_bytes:
                return _OracleOutcome(True, decision="idempotent_active", mutates_durable=False)
            return _OracleOutcome(False, "enrollment_equivocation")
        if existing is not None and generation < existing.generation:
            return _OracleOutcome(False, "stale_generation")
        bound = self.enrollment_nonces.get(nonce)
        if bound is None:
            return _OracleOutcome(False, "unknown_or_consumed_nonce")
        if now_dt >= bound["expires_at"]:
            self.enrollment_nonces.pop(nonce, None)
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "nonce_expired", mutates_durable=True)
        self.enrollment_nonces.pop(nonce, None)
        self.grants[grant_id] = _OracleGrant(
            grant_id=grant_id,
            generation=generation,
            grant_state="active",
            tombstoned=False,
            enrollment_nonce=nonce,
            active_payload=payload_bytes,
            scope=copy.deepcopy(scope),
            application_seq_mark=existing.application_seq_mark if existing else 0,
        )
        self._advance_utc(now_dt)
        return _OracleOutcome(True, decision="active", mutates_durable=True)

    def standing_application(
        self,
        *,
        signer: str,
        grant_id: str,
        generation: int,
        app_seq: int,
        enonce: str,
        proposed_sha: str,
        derived_class: str,
        carved_out: bool,
        is_device_trust_carveout: bool,
        trigger_categories: set[str],
        changed_entries: int,
        changed_domains: int,
        now_dt: datetime.datetime,
        hold_meta: dict[str, Any] | None = None,
        release_version: int | None = None,
    ) -> _OracleOutcome:
        if self.disallow_standing_grants:
            return _OracleOutcome(False, "standing_grants_disallowed")
        if self.last_seen_utc is not None and now_dt < self.last_seen_utc:
            return _OracleOutcome(False, "utc_clock_rollback")
        if is_device_trust_carveout:
            return _OracleOutcome(False, "carve_out_device_trust")
        if carved_out:
            return _OracleOutcome(False, "carve_out_v11_r1")
        if self.roles.get(signer) == "owner":
            return _OracleOutcome(False, "owner_cannot_sign_application")
        grant = self.grants.get(grant_id)
        if grant is None:
            return _OracleOutcome(False, "unknown_grant")
        if grant.tombstoned or grant.grant_state != "active" or grant.scope is None:
            return _OracleOutcome(False, "grant_revoked")
        if generation != grant.generation:
            return _OracleOutcome(False, "generation_mismatch")
        if enonce != grant.enrollment_nonce:
            return _OracleOutcome(False, "enrollment_nonce_mismatch")
        if self._is_expired(grant.scope.get("not_after"), now_dt):
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "grant_expired", observed_expired=True, mutates_durable=True)
        if grant.scope["class"] != derived_class:
            return _OracleOutcome(False, "grant_class_mismatch")
        if signer not in grant.scope["covered_signers"]:
            return _OracleOutcome(False, "signer_not_covered")
        if not grant.scope["developer_mode"] and self.roles.get(signer) != "covered-signer":
            return _OracleOutcome(False, "signer_not_covered_signer_role")

        eff_mode, eff_hold_s, obs_exp = self._covering_precedence(
            signer=signer, derived_class=derived_class, now_dt=now_dt
        )
        if eff_mode == "standing-refusal":
            if obs_exp:
                self._advance_utc(now_dt)
            return _OracleOutcome(False, "standing_refusal", observed_expired=obs_exp, mutates_durable=obs_exp)
        if eff_mode == "hold-window" and proposed_sha in self.pending_holds:
            if obs_exp:
                self._advance_utc(now_dt)
            return _OracleOutcome(False, "duplicate_pending_hold", observed_expired=obs_exp, mutates_durable=obs_exp)
        if app_seq <= grant.application_seq_mark:
            if obs_exp:
                self._advance_utc(now_dt)
            return _OracleOutcome(False, "stale_application_seq", observed_expired=obs_exp, mutates_durable=obs_exp)
        if eff_mode == "wait-for-user":
            if obs_exp:
                self._advance_utc(now_dt)
            return _OracleOutcome(True, decision="parked", observed_expired=obs_exp, mutates_durable=obs_exp)

        if obs_exp:
            self._advance_utc(now_dt)
        if self._safeguard_blocks(
            trigger_categories=trigger_categories,
            changed_entries=changed_entries,
            changed_domains=changed_domains,
        ):
            code = "safeguard_halt_needs_owner_expiry_recorded" if obs_exp else "safeguard_halt_needs_owner"
            return _OracleOutcome(False, code, observed_expired=obs_exp, mutates_durable=obs_exp)

        grant.application_seq_mark = app_seq
        self._advance_utc(now_dt)
        if eff_mode == "hold-window":
            assert eff_hold_s is not None and hold_meta is not None
            hid = f"{grant_id}:{generation}:{app_seq}"
            self.pending_holds[proposed_sha] = _OracleHold(
                hold_id=hid,
                grant_id=grant_id,
                generation=generation,
                enrollment_nonce=enonce,
                signer=signer,
                ceremony_class=derived_class,
                baseline_sha256=self.baseline_sha,
                proposed_sha256=proposed_sha,
                hold_seconds=eff_hold_s,
                first_shown_mono=float(hold_meta["now_mono"]),
                boot_epoch=str(hold_meta["boot_epoch"]),
                release_version=int(hold_meta["release_version"]),
                goal_doc=copy.deepcopy(hold_meta["goal_doc"]),
                trigger_categories=frozenset(trigger_categories),
                changed_entries=changed_entries,
                changed_domains=changed_domains,
            )
            return _OracleOutcome(True, decision="held", observed_expired=obs_exp, mutates_durable=True)

        self.baseline_sha = proposed_sha
        if release_version is not None:
            self.applied_hwm = max(self.applied_hwm, release_version)
        return _OracleOutcome(True, decision="applied", observed_expired=obs_exp, mutates_durable=True)

    def complete_hold(
        self,
        *,
        proposed_sha: str,
        now_dt: datetime.datetime,
        now_mono: float,
        boot_epoch: str,
    ) -> _OracleOutcome:
        if self.disallow_standing_grants:
            return _OracleOutcome(False, "standing_grants_disallowed")
        hold = self.pending_holds.get(proposed_sha)
        assert hold is not None
        if hold.release_version < self.applied_hwm:
            return _OracleOutcome(False, "tuf_error", mutates_durable=False)
        if self.last_seen_utc is not None and now_dt < self.last_seen_utc:
            return _OracleOutcome(False, "utc_clock_rollback")
        # Note: `DV.complete_hold_for_device` enforces TUF anti-rollback (checked above) and
        # display binding (`hold_display_mismatch`) before `ApprovalEnforcer`'s
        # `baseline_changed_during_hold` check (`tools/approval_enforce.py:4843`).
        if hold.baseline_sha256 != self.baseline_sha:
            self.pending_holds.pop(proposed_sha, None)
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "baseline_changed_during_hold", mutates_durable=True)
        grant = self.grants.get(hold.grant_id)
        if grant is None or grant.tombstoned or grant.grant_state != "active" or grant.scope is None:
            self.pending_holds.pop(proposed_sha, None)
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "grant_inactive_at_hold_apply", mutates_durable=True)
        if grant.generation != hold.generation:
            self.pending_holds.pop(proposed_sha, None)
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "generation_changed_during_hold", mutates_durable=True)
        if grant.enrollment_nonce != hold.enrollment_nonce:
            self.pending_holds.pop(proposed_sha, None)
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "enrollment_nonce_changed_during_hold", mutates_durable=True)
        if self._is_expired(grant.scope.get("not_after"), now_dt):
            self.pending_holds.pop(proposed_sha, None)
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "grant_expired_at_hold_apply", observed_expired=True, mutates_durable=True)
        eff_mode, eff_hold_s, obs_exp = self._covering_precedence(
            signer=hold.signer, derived_class=hold.ceremony_class, now_dt=now_dt
        )
        if eff_mode == "standing-refusal":
            self.pending_holds.pop(proposed_sha, None)
            self._advance_utc(now_dt)
            return _OracleOutcome(False, "standing_refusal_at_hold_apply", observed_expired=obs_exp, mutates_durable=True)
        if eff_mode == "wait-for-user":
            if obs_exp:
                self._advance_utc(now_dt)
            return _OracleOutcome(True, decision="parked", observed_expired=obs_exp, mutates_durable=obs_exp)
        req_hold = max(hold.hold_seconds, eff_hold_s or 0)
        if not (now_mono - hold.first_shown_mono >= req_hold):
            if obs_exp:
                self._advance_utc(now_dt)
            return _OracleOutcome(False, "hold_window_not_elapsed", observed_expired=obs_exp, mutates_durable=obs_exp)
        if obs_exp:
            self._advance_utc(now_dt)
        if self._safeguard_blocks(
            trigger_categories=hold.trigger_categories,
            changed_entries=hold.changed_entries,
            changed_domains=hold.changed_domains,
        ):
            code = "safeguard_halt_needs_owner_expiry_recorded" if obs_exp else "safeguard_halt_needs_owner"
            return _OracleOutcome(False, code, observed_expired=obs_exp, mutates_durable=obs_exp)
        self.pending_holds.pop(proposed_sha, None)
        self.baseline_sha = proposed_sha
        self.applied_hwm = max(self.applied_hwm, hold.release_version)
        self._advance_utc(now_dt)
        return _OracleOutcome(True, decision="applied", observed_expired=obs_exp, mutates_durable=True)


# ---------------------------------------------------------------------------
# Stateful Hypothesis FSM over real `tendcf_validate.py`
# ---------------------------------------------------------------------------


_BOOTSTRAPPED_TEMPLATES: dict[bool, tuple[Path, Path, Path, Path]] = {}


def _get_live_dirs_from_template(start_pinned: bool) -> tuple[Path, Path]:
    """Bootstrap real v1 device once per `start_pinned` mode, then restore cleanly per example."""
    entry = _BOOTSTRAPPED_TEMPLATES.get(start_pinned)
    mode = "pinned" if start_pinned else "unpinned"
    if entry is None:
        live_root = _CACHE_ROOT / f"live-{mode}"
        tpl_root = _CACHE_ROOT / f"tpl-{mode}"
        live_state = live_root / "state"
        live_anchor_dir = live_root / "anchor"
        live_anchor = live_anchor_dir / "witness.json"
        live_anchor_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        with _hermetic_env():
            eff_init_pol = V11C.SafeguardPolicy() if start_pinned else None
            DV.init_device_state(
                live_state,
                bootstrap_root_bytes=_KR["root_v1"],
                host_id=HOST_ID,
                host_key=HOST_KEY,
                max_schema_version=11,
                expected_supervisor="launchd",
                bootstrap_owner_keys=(OWNER_KEY, OWNER2_KEY),
                rollback_anchor_path=live_anchor,
                now=T_BASE,
                safeguard_policy=eff_init_pol,
                require_briefing_sha256=True,
            )
            prop1 = DV.propose_release(
                live_state,
                release_source=_V1_REL_DIR,
                confirmed_domains=BASE_DOMAINS,
                now=T_BASE,
                allow_same_fs_anchor=True,
            )
            rec1 = _cached_sign_approval(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "nonce": prop1["nonce"],
                    "approval_seq": 1,
                    "proposed_sha256": prop1["proposed_sha256"],
                    "verdict": "accept",
                    "ceremony_class": "baseline",
                    "briefing_sha256": prop1["briefing_sha256"],
                },
                SEED_OWNER,
            )
            acc1 = DV.accept_release(
                live_state,
                release_source=_V1_REL_DIR,
                record_bytes=rec1,
                confirmed_domains=BASE_DOMAINS,
                now=T_BASE,
                allow_same_fs_anchor=True,
            )
            assert acc1["status"] == "applied"
        tpl_state = tpl_root / "state"
        tpl_anchor_dir = tpl_root / "anchor"
        tpl_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        shutil.copytree(live_state, tpl_state, symlinks=True)
        shutil.copytree(live_anchor_dir, tpl_anchor_dir, symlinks=True)
        _BOOTSTRAPPED_TEMPLATES[start_pinned] = (live_state, live_anchor, tpl_state, tpl_anchor_dir)
        return live_state, live_anchor

    live_state, live_anchor, tpl_state, tpl_anchor_dir = entry
    if live_state.exists():
        shutil.rmtree(live_state)
    if live_anchor.parent.exists():
        shutil.rmtree(live_anchor.parent)
    shutil.copytree(tpl_state, live_state, symlinks=True)
    shutil.copytree(tpl_anchor_dir, live_anchor.parent, symlinks=True)
    return live_state, live_anchor


class DesignASafeguardDeviceFSM(RuleBasedStateMachine):
    """Interleaved Design A `SafeguardPolicy` + standing-grant FSM against real validator code."""

    def __init__(self) -> None:
        super().__init__()
        self.state: Path = Path()
        self.anchor: Path = Path()
        self._initialized = False
        self.now_utc: datetime.datetime = T_BASE
        self.now_mono: float = 100.0
        self.boot_epoch: str = "boot-design-a-1"
        self.rel_version: int = 1
        self.rev: int = 0
        self.baseline_goal: dict[str, Any] = copy.deepcopy(_V1_GOAL)
        self.baseline_policy_tar: bytes = _POLICY_V1
        self.baseline_blobs: dict[str, bytes] = dict(_V1_BLOBS)
        self.oracle = DesignASafeguardOracle(
            start_pinned=False,
            initial_baseline_sha=AE.canonical_sha256(_V1_GOAL),
            initial_roles={
                OWNER_KEY: "owner",
                OWNER2_KEY: "owner",
                COVERED_KEY: "covered-signer",
                COVERED2_KEY: "covered-signer",
            },
        )
        self.sg_nonce_pool: list[str] = []
        self.consumed_sg_nonces: list[str] = []
        self.pending_escalations: list[tuple[str, dict[str, Any], bytes, dict[str, bytes], Path]] = []
        self.pending_hold_rel_dirs: dict[str, Path] = {}
        self.captured_enrollments: list[tuple[bytes, str, int, dict[str, Any], bytes]] = []
        self.saw_safeguard_halt: bool = False
        self.saw_owner_key_required: bool = False
        self.saw_owner_override: bool = False

    def teardown(self) -> None:
        if self._initialized:
            if self.state.exists():
                shutil.rmtree(self.state)
            if self.anchor.parent.exists():
                shutil.rmtree(self.anchor.parent)

    @initialize(start_pinned=st.booleans())
    def init_device(self, start_pinned: bool) -> None:
        self.state, self.anchor = _get_live_dirs_from_template(start_pinned)
        self.oracle.pinned_policy = _policy_dict() if start_pinned else None
        self._initialized = True

    def _read_cfg_and_store_readonly(self) -> tuple[Any, dict[str, Any]]:
        cfg = DV.DeviceConfig.from_bytes((self.state / "device-config.json").read_bytes())
        store = DV._open_approval_store(
            self.state,
            cfg,
            create_if_missing=False,
            allow_same_fs_anchor=True,
        )
        snap = store.inspect_readonly(allow_voided=False, require_private=True)
        return cfg, snap

    def _assert_durable_unchanged_except_clock(
        self,
        before_snap: dict[str, dict[str, tuple[Any, ...]]],
        before_store: dict[str, Any],
    ) -> None:
        after_snap = _snapshot_durable(self.state, self.anchor.parent)
        # On `observed_expiry_recorded`, config/hwm/current/gen/blobs/nonces/rejects stay byte-identical;
        # only `approval/`, `consent-authority.json` (R23 H3+H5 witness token rotation), and `anchor`
        # advance to durably persist `last_seen_utc`.
        for rel in set(before_snap["state"]) | set(after_snap["state"]):
            if rel.startswith("approval/") or rel in ("approval", "consent-authority.json"):
                continue
            assert after_snap["state"].get(rel) == before_snap["state"].get(rel), f"unexpected change at {rel}"
        ca_doc = json.loads((self.state / "consent-authority.json").read_text(encoding="utf-8"))
        assert ca_doc["schema_version"] == 1 and ca_doc["host_key"] == HOST_KEY
        assert isinstance(ca_doc.get("instance_id"), str) and len(ca_doc["instance_id"]) == 64
        _, after_store = self._read_cfg_and_store_readonly()
        assert after_store["grants"] == before_store["grants"]
        assert after_store["pending_holds"] == before_store["pending_holds"]
        assert after_store["pending_actuation"] == before_store["pending_actuation"]
        assert after_store["approval_seq"] == before_store["approval_seq"]
        assert after_store["applied_baseline_sha256"] == before_store["applied_baseline_sha256"]
        assert after_store["last_seen_utc"] == _fmt_utc(self.now_utc)

    def _next_release_version(self) -> int:
        self.rel_version += 1
        return self.rel_version

    # ------------------------------------------------------------------
    # Rule 1: Issue safeguard update challenge nonce
    # ------------------------------------------------------------------

    @precondition(lambda self: self._initialized and len(self.sg_nonce_pool) < 6)
    @rule()
    def issue_sg_nonce(self) -> None:
        with _hermetic_env():
            live = {k: v for k, v in self.oracle.sg_nonces.items() if v["expires_at"] > self.now_utc}
            if len(live) >= REF_MAX_OUTSTANDING_SG_NONCES:
                return
            rep = DV.issue_safeguard_update_nonce(self.state, now=self.now_utc, allow_same_fs_anchor=True)
            nonce = str(rep["nonce"])
            assert rep["r9_disclosure_sha256"] == REF_R9_SHA256
            assert set(rep["authorized_owners"]) == self.oracle.owner_keys
            self.oracle.sg_nonces[nonce] = {
                "issued_at": self.now_utc,
                "expires_at": self.now_utc + datetime.timedelta(seconds=REF_NONCE_TTL_SECONDS),
            }
            self.sg_nonce_pool.append(nonce)

    # ------------------------------------------------------------------
    # Rule 2: Apply `safeguard-policy-update` (owner vs AI vs host vs attacker)
    # ------------------------------------------------------------------

    @precondition(lambda self: self._initialized)
    @rule(
        cat_choice=st.sampled_from(((), (REF_DESTRUCTIVE,), (REF_MASS_BLAST,), (REF_PRIVILEGE,), tuple(sorted(REF_OPTOUTABLE)), (REF_TRUST_FLOOR,))),
        max_entries=st.sampled_from([1, 2, 10, 25]),
        max_domains=st.sampled_from([1, 2, 4]),
        signer=st.sampled_from([OWNER_KEY, OWNER_KEY, OWNER2_KEY, COVERED_KEY, HOST_KEY, ATTACKER_KEY]),
        r9_mode=st.sampled_from(["match", "match", "match", "omit", "wrong", "extra"]),
        nonce_mode=st.sampled_from(["fresh", "fresh", "fresh", "replayed"]),
        flip_r9_ack=st.sampled_from([False, False, False, False, True]),
    )
    def update_safeguard_policy(
        self,
        cat_choice: tuple[str, ...],
        max_entries: int,
        max_domains: int,
        signer: str,
        r9_mode: str,
        nonce_mode: str,
        flip_r9_ack: bool,
    ) -> None:
        if not self.sg_nonce_pool and (nonce_mode == "fresh" or not self.consumed_sg_nonces):
            self.issue_sg_nonce()
        if nonce_mode == "replayed" and self.consumed_sg_nonces:
            nonce = self.consumed_sg_nonces[-1]
        elif self.sg_nonce_pool:
            nonce = self.sg_nonce_pool[-1]
        else:
            nonce = self.consumed_sg_nonces[-1]

        r9_needed = any(c in REF_R9_CATS for c in cat_choice)
        r9_ack = (not r9_needed) if flip_r9_ack else r9_needed
        r9_sha: str | None = None
        if r9_mode == "match" and r9_ack:
            r9_sha = REF_R9_SHA256
        elif r9_mode == "wrong" and r9_ack:
            r9_sha = "00" * 32
        elif r9_mode == "extra" and not r9_ack:
            r9_sha = REF_R9_SHA256

        doc: dict[str, Any] = {
            "kind": REF_UPDATE_KIND,
            "host_id": HOST_ID,
            "host": HOST_KEY,
            "nonce": nonce,
            "signer": signer,
            "sig_alg": "ed25519",
            "issued_at": _fmt_utc(self.now_utc),
            "safeguard_policy": {
                "disabled_categories": list(cat_choice),
                "max_changed_entries": max_entries,
                "max_changed_domains": max_domains,
                "r9_disclosure_acknowledged": r9_ack,
            },
        }
        if r9_sha is not None:
            doc["r9_disclosure_sha256"] = r9_sha
        raw = _cached_sign_safeguard_update(doc, KEY_TO_SEED[signer])

        before_snap = _snapshot_durable(self.state, self.anchor.parent)
        expected = self.oracle.update_safeguards(
            signer=signer,
            nonce=nonce,
            issued_at=self.now_utc,
            now_dt=self.now_utc,
            disabled_categories=cat_choice,
            max_changed_entries=max_entries,
            max_changed_domains=max_domains,
            r9_ack=r9_ack,
            r9_sha=r9_sha,
        )

        with _hermetic_env():
            if expected.ok:
                rep = DV.apply_safeguard_policy_update(
                    self.state,
                    record_bytes=raw,
                    now=self.now_utc,
                    allow_same_fs_anchor=True,
                )
                assert rep["status"] == "safeguard_policy_updated"
                assert signer in self.oracle.owner_keys
                assert rep["doctor_summary"] == self.oracle.expected_doctor_summary()
                if nonce in self.sg_nonce_pool:
                    self.sg_nonce_pool.remove(nonce)
                self.consumed_sg_nonces.append(nonce)
                # Drop any nonces pruned due to expiry.
                self.sg_nonce_pool = [n for n in self.sg_nonce_pool if n in self.oracle.sg_nonces]
            else:
                with pytest.raises(DV.DeviceValidateError) as exc:
                    DV.apply_safeguard_policy_update(
                        self.state,
                        record_bytes=raw,
                        now=self.now_utc,
                        allow_same_fs_anchor=True,
                    )
                assert exc.value.code == expected.error_code
                if exc.value.code == "owner_key_required":
                    self.saw_owner_key_required = True
                # Every safeguard-policy refusal leaves durable state byte-for-byte unchanged.
                assert _snapshot_durable(self.state, self.anchor.parent) == before_snap

    # ------------------------------------------------------------------
    # Rule 3: Standing enrollment (active / widening attempt / Option B / revoke)
    # ------------------------------------------------------------------

    @precondition(lambda self: self._initialized)
    @rule(
        grant_id=st.sampled_from(GRANT_IDS),
        mode=st.sampled_from(STANDING_MODES),
        grant_class=st.sampled_from(["ordinary", "ordinary", "privileged"]),
        signer_choice=st.sampled_from(["c1", "c2", "both"]),
        expiry_s=st.sampled_from([600, 3600]),
        gen_mode=st.sampled_from(["next", "next", "next", "same_equivocate", "stale"]),
        actor=st.sampled_from([OWNER_KEY, OWNER_KEY, OWNER2_KEY, COVERED_KEY, ATTACKER_KEY]),
    )
    def enroll_standing_grant(
        self,
        grant_id: str,
        mode: str,
        grant_class: str,
        signer_choice: str,
        expiry_s: int,
        gen_mode: str,
        actor: str,
    ) -> None:
        covered = (
            [COVERED_KEY]
            if signer_choice == "c1"
            else [COVERED2_KEY]
            if signer_choice == "c2"
            else sorted([COVERED_KEY, COVERED2_KEY])
        )
        hold_seconds = 30 if mode == "hold-window" else None
        not_after_dt = self.now_utc + datetime.timedelta(seconds=expiry_s)
        not_after_s = _fmt_utc(not_after_dt)

        existing = self.oracle.grants.get(grant_id)
        if gen_mode == "next":
            generation = (existing.generation if existing else 0) + 1
        elif gen_mode == "same_equivocate":
            generation = existing.generation if existing else 1
        else:
            generation = max(1, (existing.generation if existing else 1) - 1)

        before_snap = _snapshot_durable(self.state, self.anchor.parent)
        with _hermetic_env():
            if self.oracle.disallow_standing_grants:
                with pytest.raises(DV.DeviceValidateError) as exc_dis:
                    DV.issue_enrollment_nonce_for_device(
                        self.state,
                        grant_id=grant_id,
                        mode=mode,
                        covered_signers=covered,
                        grant_class=grant_class,
                        developer_mode=False,
                        ceremony_level="privileged",
                        hold_seconds=hold_seconds,
                        not_after=not_after_s,
                        now=self.now_utc,
                        allow_same_fs_anchor=True,
                    )
                assert exc_dis.value.code == "standing_grants_disallowed"
                assert _snapshot_durable(self.state, self.anchor.parent) == before_snap
                return

            en = DV.issue_enrollment_nonce_for_device(
                self.state,
                grant_id=grant_id,
                mode=mode,
                covered_signers=covered,
                grant_class=grant_class,
                developer_mode=False,
                ceremony_level="privileged",
                hold_seconds=hold_seconds,
                not_after=not_after_s,
                now=self.now_utc,
                allow_same_fs_anchor=True,
            )
            nonce = str(en["nonce"])
            self.oracle.enrollment_nonces[nonce] = {
                "expires_at": self.now_utc + datetime.timedelta(seconds=AE.DEFAULT_NONCE_TTL_SECONDS),
            }

            rec: dict[str, Any] = {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": actor,
                "sig_alg": "ed25519",
                "grant_id": grant_id,
                "generation": generation,
                "grant_state": "active",
                "nonce": nonce,
                "mode": mode,
                "covered_signers": covered,
                "class": grant_class,
                "developer_mode": False,
                "not_after": not_after_s,
            }
            if hold_seconds is not None:
                rec["hold_seconds"] = hold_seconds
            raw = _cached_sign_approval(rec, KEY_TO_SEED[actor])
            payload_bytes = AE.jcs_dumps(rec)
            scope = {
                "grant_id": grant_id,
                "mode": mode,
                "covered_signers": covered,
                "class": grant_class,
                "developer_mode": False,
                "hold_seconds": hold_seconds,
                "not_after": not_after_dt,
            }

            before_enroll_snap = _snapshot_durable(self.state, self.anchor.parent)
            expected = self.oracle.enroll(
                signer=actor,
                grant_id=grant_id,
                generation=generation,
                grant_state="active",
                now_dt=self.now_utc,
                nonce=nonce,
                scope=scope,
                payload_bytes=payload_bytes,
            )
            if expected.ok:
                rep = DV.enroll_standing_grant(
                    self.state,
                    record_bytes=raw,
                    record_rejects=False,
                    now=self.now_utc,
                    allow_same_fs_anchor=True,
                )
                assert rep["grant_state"] == "active"
                assert rep["grant_id"] == grant_id
                assert rep["generation"] == generation
                assert actor in self.oracle.owner_keys
                self.captured_enrollments.append((raw, grant_id, generation, scope, payload_bytes))
            else:
                with pytest.raises(DV.DeviceValidateError) as exc:
                    DV.enroll_standing_grant(
                        self.state,
                        record_bytes=raw,
                        record_rejects=False,
                        now=self.now_utc,
                        allow_same_fs_anchor=True,
                    )
                assert exc.value.code == expected.error_code
                assert _snapshot_durable(self.state, self.anchor.parent) == before_enroll_snap

    @precondition(lambda self: self._initialized and bool(self.captured_enrollments))
    @rule(idx=st.integers(min_value=0, max_value=50))
    def redeliver_active_enrollment(self, idx: int) -> None:
        raw, grant_id, generation, scope, payload_bytes = self.captured_enrollments[idx % len(self.captured_enrollments)]
        before_snap = _snapshot_durable(self.state, self.anchor.parent)
        rec = json.loads(raw.decode("utf-8"))
        expected = self.oracle.enroll(
            signer=rec["signer"],
            grant_id=grant_id,
            generation=generation,
            grant_state="active",
            now_dt=self.now_utc,
            nonce=rec["nonce"],
            scope=scope,
            payload_bytes=payload_bytes,
        )
        with _hermetic_env():
            if expected.ok:
                rep = DV.enroll_standing_grant(
                    self.state,
                    record_bytes=raw,
                    record_rejects=False,
                    now=self.now_utc,
                    allow_same_fs_anchor=True,
                )
                assert rep["grant_state"] == "active"
                assert _snapshot_durable(self.state, self.anchor.parent) == before_snap
            else:
                with pytest.raises(DV.DeviceValidateError) as exc:
                    DV.enroll_standing_grant(
                        self.state,
                        record_bytes=raw,
                        record_rejects=False,
                        now=self.now_utc,
                        allow_same_fs_anchor=True,
                    )
                assert exc.value.code == expected.error_code
                assert _snapshot_durable(self.state, self.anchor.parent) == before_snap

    @precondition(lambda self: self._initialized)
    @rule(
        grant_id=st.sampled_from(GRANT_IDS),
        generation=st.sampled_from([1, 2, 5]),
        actor=st.sampled_from([OWNER_KEY, OWNER2_KEY, COVERED_KEY, ATTACKER_KEY]),
    )
    def revoke_standing_grant(self, grant_id: str, generation: int, actor: str) -> None:
        raw = _cached_sign_approval(
            {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": actor,
                "sig_alg": "ed25519",
                "grant_id": grant_id,
                "generation": generation,
                "grant_state": "revoked",
            },
            KEY_TO_SEED[actor],
        )
        before_snap = _snapshot_durable(self.state, self.anchor.parent)
        expected = self.oracle.enroll(
            signer=actor,
            grant_id=grant_id,
            generation=generation,
            grant_state="revoked",
            now_dt=self.now_utc,
        )
        with _hermetic_env():
            if expected.ok:
                rep = DV.enroll_standing_grant(
                    self.state,
                    record_bytes=raw,
                    record_rejects=False,
                    now=self.now_utc,
                    allow_same_fs_anchor=True,
                )
                assert rep["grant_state"] == "revoked"
                assert actor in self.oracle.owner_keys
                self.pending_hold_rel_dirs = {
                    h: p for h, p in self.pending_hold_rel_dirs.items() if h in self.oracle.pending_holds
                }
            else:
                with pytest.raises(DV.DeviceValidateError) as exc:
                    DV.enroll_standing_grant(
                        self.state,
                        record_bytes=raw,
                        record_rejects=False,
                        now=self.now_utc,
                        allow_same_fs_anchor=True,
                    )
                assert exc.value.code == expected.error_code
                assert _snapshot_durable(self.state, self.anchor.parent) == before_snap

    # ------------------------------------------------------------------
    # Rule 4: Standing application across ordinary, destructive, E9, R1/R7, mass blast
    # ------------------------------------------------------------------

    @precondition(
        lambda self: self._initialized
        and any(g.grant_state == "active" and not g.tombstoned for g in self.oracle.grants.values())
    )
    @rule(
        grant_idx=st.integers(min_value=0, max_value=10),
        scenario=st.sampled_from(APP_SCENARIOS),
        signer=st.sampled_from([COVERED_KEY, COVERED2_KEY, OWNER_KEY, ATTACKER_KEY]),
        e9_idx=st.integers(min_value=0, max_value=len(E9_PATHS) - 1),
    )
    def standing_application(
        self,
        grant_idx: int,
        scenario: str,
        signer: str,
        e9_idx: int,
    ) -> None:
        dot_files = self.baseline_goal["domains"]["dotfiles"].get("entries", {}).get("file", {})
        if scenario == "destructive_delete" and dot_files.get(APP_PATH, {}).get("state") != "present":
            scenario = "ordinary_single"

        active_grants = [
            g for _, g in sorted(self.oracle.grants.items()) if g.grant_state == "active" and not g.tombstoned
        ]
        grant = active_grants[grant_idx % len(active_grants)]
        assert grant.enrollment_nonce is not None

        base_sha = AE.canonical_sha256(self.baseline_goal)
        chosen: tuple[dict[str, Any], bytes, dict[str, bytes], str, bool, set[str], int, int, str] | None = None
        for slot in range(1, 10):
            cand = _build_proposal(
                baseline_goal=self.baseline_goal,
                baseline_policy_tar=self.baseline_policy_tar,
                baseline_blobs=self.baseline_blobs,
                scenario=scenario,
                rev=slot,
                e9_idx=e9_idx,
            )
            cand_sha = AE.canonical_sha256(cand[0])
            if cand_sha != base_sha and cand_sha not in self.oracle.pending_holds:
                chosen = (*cand, cand_sha)
                break
        assert chosen is not None
        prop_goal, prop_pol, prop_blobs, derived_class, carved_out, trig_cats, ch_entries, ch_domains, prop_sha = chosen
        rel_ver = self._next_release_version()
        rel_dir = _get_or_build_release_dir(
            version=rel_ver,
            goal_doc=prop_goal,
            policy_tar_bytes=prop_pol,
            blobs=prop_blobs,
        )
        app_seq = grant.application_seq_mark + 1
        app_raw = _cached_sign_approval(
            {
                "schema_version": 11,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": signer,
                "sig_alg": "ed25519",
                "grant_id": grant.grant_id,
                "generation": grant.generation,
                "application_seq": app_seq,
                "enrollment_nonce": grant.enrollment_nonce,
                "baseline_sha256": base_sha,
                "proposed_sha256": prop_sha,
                "ceremony_class": derived_class,
            },
            KEY_TO_SEED[signer],
        )

        # Peek at whether a hold would be confirmed before mutating the oracle.
        will_hold_check = (
            not self.oracle.disallow_standing_grants
            and not carved_out
            and self.oracle.roles.get(signer) == "covered-signer"
            and grant.scope is not None
            and not self.oracle._is_expired(grant.scope.get("not_after"), self.now_utc)
            and grant.scope["class"] == derived_class
            and signer in grant.scope["covered_signers"]
        )
        brief_sha: str | None = None
        display_confirmed = False
        if will_hold_check:
            eff_m, _, _ = self.oracle._covering_precedence(
                signer=signer, derived_class=derived_class, now_dt=self.now_utc
            )
            if eff_m == "hold-window":
                with _hermetic_env():
                    prev = DV.preview_release(self.state, release_source=rel_dir, now=self.now_utc, allow_same_fs_anchor=True)
                brief_sha = str(prev["briefing_sha256"])
                display_confirmed = True

        before_snap = _snapshot_durable(self.state, self.anchor.parent)
        _, before_store = self._read_cfg_and_store_readonly()

        is_dt_carveout = scenario in ("r1_advisor_key", "r1_policy_tree", "r1_trust_policy")
        expected = self.oracle.standing_application(
            signer=signer,
            grant_id=grant.grant_id,
            generation=grant.generation,
            app_seq=app_seq,
            enonce=grant.enrollment_nonce,
            proposed_sha=prop_sha,
            derived_class=derived_class,
            carved_out=carved_out,
            is_device_trust_carveout=is_dt_carveout,
            trigger_categories=trig_cats,
            changed_entries=ch_entries,
            changed_domains=ch_domains,
            now_dt=self.now_utc,
            hold_meta={
                "now_mono": self.now_mono,
                "boot_epoch": self.boot_epoch,
                "release_version": rel_ver,
                "goal_doc": prop_goal,
            }
            if display_confirmed
            else None,
            release_version=rel_ver,
        )

        with _hermetic_env():
            accept_kw: dict[str, Any] = {
                "release_source": rel_dir,
                "record_bytes": app_raw,
                "record_rejects": False,
                "now": self.now_utc,
                "allow_same_fs_anchor": True,
            }
            if display_confirmed:
                accept_kw["display_confirmed"] = True
                accept_kw["briefing_sha256"] = brief_sha
                accept_kw["now_mono"] = self.now_mono
                accept_kw["boot_epoch"] = self.boot_epoch

            if expected.ok:
                # For safeguard halts we keep record_rejects=True below; here it must succeed.
                rep = DV.accept_release(self.state, **accept_kw)
                assert rep["decision"] == expected.decision
                if expected.decision == "applied":
                    assert not carved_out
                    assert not is_dt_carveout
                    self.baseline_goal = prop_goal
                    self.baseline_policy_tar = prop_pol
                    self.baseline_blobs = prop_blobs
                    self.pending_escalations.clear()
                elif expected.decision == "held":
                    self.pending_hold_rel_dirs[prop_sha] = rel_dir
                elif expected.decision == "parked" and not expected.observed_expired:
                    assert _snapshot_durable(self.state, self.anchor.parent) == before_snap
                elif expected.decision == "parked" and expected.observed_expired:
                    self._assert_durable_unchanged_except_clock(before_snap, before_store)
            else:
                if expected.error_code in ("safeguard_halt_needs_owner", "safeguard_halt_needs_owner_expiry_recorded"):
                    # Safeguard halts are exempt from rejects/ even with default record_rejects=True.
                    accept_kw["record_rejects"] = True
                with pytest.raises(DV.DeviceValidateError) as exc:
                    DV.accept_release(self.state, **accept_kw)
                assert exc.value.code == expected.error_code
                if exc.value.code in ("safeguard_halt_needs_owner", "safeguard_halt_needs_owner_expiry_recorded"):
                    self.saw_safeguard_halt = True
                    self.pending_escalations.append((base_sha, prop_goal, prop_pol, prop_blobs, rel_dir))
                    if len(self.pending_escalations) > 4:
                        self.pending_escalations.pop(0)
                if expected.observed_expired:
                    self._assert_durable_unchanged_except_clock(before_snap, before_store)
                else:
                    assert _snapshot_durable(self.state, self.anchor.parent) == before_snap

    # ------------------------------------------------------------------
    # Rule 4b: Valid standing application driven from a live active grant
    # ------------------------------------------------------------------

    @precondition(
        lambda self: self._initialized
        and any(
            g.grant_state == "active"
            and not g.tombstoned
            and g.scope is not None
            and not self.oracle._is_expired(g.scope.get("not_after"), self.now_utc)
            for g in self.oracle.grants.values()
        )
    )
    @rule(
        grant_idx=st.integers(min_value=0, max_value=10),
        signer_idx=st.integers(min_value=0, max_value=3),
        scen_idx=st.integers(min_value=0, max_value=10),
        e9_idx=st.integers(min_value=0, max_value=len(E9_PATHS) - 1),
    )
    def standing_application_live(
        self,
        grant_idx: int,
        signer_idx: int,
        scen_idx: int,
        e9_idx: int,
    ) -> None:
        live = [
            g
            for _, g in sorted(self.oracle.grants.items())
            if g.grant_state == "active"
            and not g.tombstoned
            and g.scope is not None
            and not self.oracle._is_expired(g.scope.get("not_after"), self.now_utc)
        ]
        grant = live[grant_idx % len(live)]
        assert grant.scope is not None
        active_list = [
            g for _, g in sorted(self.oracle.grants.items()) if g.grant_state == "active" and not g.tombstoned
        ]
        active_pos = active_list.index(grant)
        signer = grant.scope["covered_signers"][signer_idx % len(grant.scope["covered_signers"])]
        if grant.scope["class"] == "ordinary":
            pool = ("ordinary_single", "ordinary_multi_entries", "ordinary_multi_domains", "destructive_delete")
        else:
            pool = (
                "destructive_overwrite",
                "e9_path",
                "r1_advisor_key",
                "r1_policy_tree",
                "r1_trust_policy",
                "validator_state_path",
            )
        scenario = pool[scen_idx % len(pool)]
        self.standing_application(active_pos, scenario, signer, e9_idx)

    # ------------------------------------------------------------------
    # Rule 5: Complete pending hold (tests tightening after hold creation)
    # ------------------------------------------------------------------

    @precondition(lambda self: self._initialized and bool(self.oracle.pending_holds))
    @rule(advance_mono_s=st.sampled_from([10.0, 45.0]))
    def complete_pending_hold(self, advance_mono_s: float) -> None:
        prop_sha = sorted(self.oracle.pending_holds)[0]
        hold = self.oracle.pending_holds[prop_sha]
        self.now_mono += advance_mono_s
        rel_dir = self.pending_hold_rel_dirs[prop_sha]
        before_snap = _snapshot_durable(self.state, self.anchor.parent)
        _, before_store = self._read_cfg_and_store_readonly()
        expected = self.oracle.complete_hold(
            proposed_sha=prop_sha,
            now_dt=self.now_utc,
            now_mono=self.now_mono,
            boot_epoch=self.boot_epoch,
        )
        with _hermetic_env():
            if expected.ok:
                rep = DV.complete_hold_for_device(
                    self.state,
                    release_source=rel_dir,
                    hold_id=hold.hold_id,
                    record_rejects=False,
                    now=self.now_utc,
                    now_mono=self.now_mono,
                    boot_epoch=self.boot_epoch,
                    allow_same_fs_anchor=True,
                )
                assert rep["decision"] == expected.decision
                if expected.decision == "applied":
                    self.baseline_goal = copy.deepcopy(hold.goal_doc)
                    self.pending_escalations.clear()
                elif expected.decision == "parked" and not expected.observed_expired:
                    assert _snapshot_durable(self.state, self.anchor.parent) == before_snap
                elif expected.decision == "parked" and expected.observed_expired:
                    self._assert_durable_unchanged_except_clock(before_snap, before_store)
            else:
                with pytest.raises(DV.DeviceValidateError) as exc:
                    DV.complete_hold_for_device(
                        self.state,
                        release_source=rel_dir,
                        hold_id=hold.hold_id,
                        record_rejects=False,
                        now=self.now_utc,
                        now_mono=self.now_mono,
                        boot_epoch=self.boot_epoch,
                        allow_same_fs_anchor=True,
                    )
                assert exc.value.code == expected.error_code
                if expected.error_code in ("safeguard_halt_needs_owner", "safeguard_halt_needs_owner_expiry_recorded"):
                    self.saw_safeguard_halt = True
                if not expected.mutates_durable:
                    assert _snapshot_durable(self.state, self.anchor.parent) == before_snap
                elif expected.error_code == "safeguard_halt_needs_owner_expiry_recorded":
                    self._assert_durable_unchanged_except_clock(before_snap, before_store)
        if prop_sha not in self.oracle.pending_holds:
            self.pending_hold_rel_dirs.pop(prop_sha, None)

    # ------------------------------------------------------------------
    # Rule 6: Owner `per-change` accept escalation (after safeguard halt)
    # ------------------------------------------------------------------

    @precondition(
        lambda self: self._initialized
        and any(b == self.oracle.baseline_sha for b, _, _, _, _ in self.pending_escalations)
    )
    @rule(owner_key=st.sampled_from([OWNER_KEY, OWNER2_KEY]))
    def owner_escalate_accept(self, owner_key: str) -> None:
        self.pending_escalations = [
            item for item in self.pending_escalations if item[0] == self.oracle.baseline_sha
        ]
        _base_sha, prop_goal, prop_pol, prop_blobs, rel_dir = self.pending_escalations.pop(0)
        with _hermetic_env():
            prop = DV.propose_release(
                self.state,
                release_source=rel_dir,
                now=self.now_utc,
                allow_same_fs_anchor=True,
            )
            next_seq = self.oracle.approval_seq + 1
            rec = _cached_sign_approval(
                {
                    "schema_version": 11,
                    "record_kind": "per-change",
                    "host": HOST_KEY,
                    "signer": owner_key,
                    "sig_alg": "ed25519",
                    "nonce": prop["nonce"],
                    "approval_seq": next_seq,
                    "baseline_sha256": prop["baseline_sha256"],
                    "proposed_sha256": prop["proposed_sha256"],
                    "verdict": "accept",
                    "ceremony_class": prop["ceremony_class"],
                    "briefing_sha256": prop["briefing_sha256"],
                },
                KEY_TO_SEED[owner_key],
            )
            acc = DV.accept_release(
                self.state,
                release_source=rel_dir,
                record_bytes=rec,
                now=self.now_utc,
                allow_same_fs_anchor=True,
            )
            assert acc["status"] == "applied"
            self.saw_owner_override = True
            prop_sha = AE.canonical_sha256(prop_goal)
            self.oracle.approval_seq = next_seq
            self.oracle.baseline_sha = prop_sha
            self.oracle.applied_hwm = max(self.oracle.applied_hwm, int(prop["timestamp_version"]))
            self.oracle.pending_holds.pop(prop_sha, None)
            self.pending_hold_rel_dirs.pop(prop_sha, None)
            self.oracle._advance_utc(self.now_utc)
            self.baseline_goal = prop_goal
            self.baseline_policy_tar = prop_pol
            self.baseline_blobs = prop_blobs
            self.pending_escalations.clear()

    # ------------------------------------------------------------------
    # Rule 7: Toggle / pin `disallow_standing_grants=true`
    # ------------------------------------------------------------------

    @precondition(lambda self: self._initialized)
    @rule(target_disallow=st.booleans())
    def toggle_disallow_standing_grants(self, target_disallow: bool) -> None:
        cfg_path = self.state / "device-config.json"
        raw_before = cfg_path.read_bytes()
        cfg = DV.DeviceConfig.from_bytes(raw_before)
        if target_disallow and cfg.safeguard_policy is not None and cfg.safeguard_policy.disabled_categories:
            # Verify `DeviceConfig.from_bytes` refuses the invalid combination and leaves disk intact.
            bad_doc = cfg.to_dict()
            bad_doc["disallow_standing_grants"] = True
            with pytest.raises(DV.DeviceValidateError) as exc:
                DV.DeviceConfig.from_bytes(TUF.jcs_bytes(bad_doc))
            assert exc.value.code == "integrity_error"
            assert cfg_path.read_bytes() == raw_before
            return
        new_cfg = dataclasses.replace(cfg, disallow_standing_grants=target_disallow)
        TUF.atomic_write_bytes(cfg_path, TUF.jcs_bytes(new_cfg.to_dict()), mode=0o600)
        self.oracle.disallow_standing_grants = target_disallow

    # ------------------------------------------------------------------
    # Rule 8: Simulated restart/reload, monotonic clock advance & doctor check
    # ------------------------------------------------------------------

    @precondition(lambda self: self._initialized)
    @rule(delta_s=st.sampled_from([0, 60, 300, 901, 1200]))
    def restart_advance_clock_and_doctor(self, delta_s: int) -> None:
        if delta_s > 0 and (self.now_utc + datetime.timedelta(seconds=delta_s)) <= T_BASE + MAX_FSM_CLOCK_OFFSET:
            self.now_utc = self.now_utc + datetime.timedelta(seconds=delta_s)
            self.now_mono += float(delta_s)

        # Re-read durable state from disk (simulated process restart/reload).
        cfg, snap = self._read_cfg_and_store_readonly()
        assert cfg.disallow_standing_grants == self.oracle.disallow_standing_grants
        assert snap["applied_baseline_sha256"] == self.oracle.baseline_sha

        with _hermetic_env():
            doc = DV.doctor_device_state(
                self.state,
                pw_dir_resolver=lambda u: OWNER_HOME if u == OWNER_USER else None,
                now=self.now_utc,
                allow_same_fs_anchor=True,
            )
        exp_summary = self.oracle.expected_doctor_summary()
        if exp_summary is None:
            assert "safeguard_policy" not in doc
        else:
            assert doc["safeguard_policy"] == exp_summary
        if self.oracle.expected_standing_grant_findings():
            assert doc["status"] == "findings"
            assert any(f.get("code") == "standing_grant_present" for f in doc.get("findings", []))

        # Verify backward UTC clock refusal if a durable watermark exists.
        if self.oracle.last_seen_utc is not None:
            back_dt = self.oracle.last_seen_utc - datetime.timedelta(seconds=1)
            before_snap = _snapshot_durable(self.state, self.anchor.parent)
            rev_raw = _cached_sign_approval(
                {
                    "schema_version": 11,
                    "record_kind": "standing-enrollment",
                    "host": HOST_KEY,
                    "signer": OWNER_KEY,
                    "sig_alg": "ed25519",
                    "grant_id": "clock-probe",
                    "generation": 1,
                    "grant_state": "revoked",
                },
                SEED_OWNER,
            )
            with _hermetic_env():
                expected_code = (
                    "standing_grants_disallowed" if self.oracle.disallow_standing_grants else "utc_clock_rollback"
                )
                with pytest.raises(DV.DeviceValidateError) as exc:
                    DV.enroll_standing_grant(
                        self.state,
                        record_bytes=rev_raw,
                        record_rejects=False,
                        now=back_dt,
                        allow_same_fs_anchor=True,
                    )
                assert exc.value.code == expected_code
            assert _snapshot_durable(self.state, self.anchor.parent) == before_snap

    # ------------------------------------------------------------------
    # Global invariants checked after EVERY step
    # ------------------------------------------------------------------

    @invariant()
    def safeguard_policy_and_standing_state_match_oracle(self) -> None:
        if not self._initialized:
            return
        cfg, snap = self._read_cfg_and_store_readonly()
        assert cfg.disallow_standing_grants == self.oracle.disallow_standing_grants

        eff = DV._effective_safeguard_policy(cfg, schema_version=11)
        exp_summary = self.oracle.expected_doctor_summary()
        if exp_summary is None:
            assert eff is None
        else:
            assert eff is not None
            assert eff.doctor_summary() == exp_summary

        assert snap["applied_baseline_sha256"] == self.oracle.baseline_sha
        assert snap["approval_seq"] == self.oracle.approval_seq
        assert set(snap["grants"].keys()) == set(self.oracle.grants.keys())
        for gid, og in self.oracle.grants.items():
            sg = snap["grants"][gid]
            assert sg["generation"] == og.generation
            assert sg["grant_state"] == og.grant_state
            assert bool(sg.get("tombstoned")) == og.tombstoned
            assert sg["application_seq_mark"] == og.application_seq_mark
            if og.grant_state == "active":
                assert og.scope is not None
                assert sg["scope"]["mode"] == og.scope["mode"]
                assert sg["scope"]["class"] == og.scope["class"]
                assert sg["scope"]["covered_signers"] == og.scope["covered_signers"]
        assert set(snap["pending_holds"].keys()) == set(self.oracle.pending_holds.keys())
        assert set(self.pending_hold_rel_dirs.keys()) == set(self.oracle.pending_holds.keys())
        hwm_doc = json.loads((self.state / "hwm.json").read_text(encoding="utf-8"))
        assert hwm_doc["timestamp_version"] == self.oracle.applied_hwm


DesignASafeguardDeviceFSM.TestCase.settings = settings(
    derandomize=True,
    database=None,
    deadline=None,
    max_examples=12,
    stateful_step_count=10,
)
TestDesignASafeguardFSM = DesignASafeguardDeviceFSM.TestCase


# ---------------------------------------------------------------------------
# Targeted deterministic boundary tests + derandomization tripwire
# ---------------------------------------------------------------------------


def test_supervisor_change_hits_permanent_floor_even_with_all_optouts() -> None:
    """`device-trust/supervisor` bypasses R1 carve-out and MUST hit `trust_or_policy_boundary` floor."""
    with _fast_tempdir("tendcf-design-a-sup-") as td, _hermetic_env():
        root = Path(td)
        state = root / "state"
        anchor = root / "anchor" / "witness.json"
        anchor.parent.mkdir(mode=0o700)
        DV.init_device_state(
            state,
            bootstrap_root_bytes=_KR["root_v1"],
            host_id=HOST_ID,
            host_key=HOST_KEY,
            max_schema_version=11,
            expected_supervisor=None,
            bootstrap_owner_keys=(OWNER_KEY,),
            rollback_anchor_path=anchor,
            now=T_BASE,
            safeguard_policy=V11C.SafeguardPolicy(),
            require_briefing_sha256=True,
        )
        base_goal = {
            "schema_version": 11,
            "host": HOST_KEY,
            "domains": {
                "device-trust": {
                    "coverage": "comprehensive",
                    "entries": {
                        "advisor-key": {
                            OWNER_KEY: {"role": "owner", "state": "present"},
                            COVERED_KEY: {"role": "covered-signer", "state": "present"},
                        },
                        "agent": {
                            "tendcf-agent": {
                                "sha256": "sha256:" + "d" * 64,
                                "state": "present",
                                "version": "ops-v1.0.0",
                            }
                        },
                        "policy-tree": {"tree": {"sha256": _sha256_pref(_POLICY_V1), "state": "present"}},
                        "supervisor": {"host": {"name": "launchd", "state": "present"}},
                        "trust-policy": {
                            "consent": {"local_yes_required": True, "state": "present", "tier": "consented"}
                        },
                    },
                },
                "supervision": {"coverage": "deliberately-unmanaged"},
                "dotfiles": {"coverage": "deliberately-unmanaged"},
            },
        }
        rel1 = _get_or_build_release_dir(version=1, goal_doc=base_goal, policy_tar_bytes=_POLICY_V1, blobs={})
        p1 = DV.propose_release(
            state,
            release_source=rel1,
            confirmed_domains=["device-trust"],
            now=T_BASE,
            allow_same_fs_anchor=True,
        )
        acc1 = _cached_sign_approval(
            {
                "schema_version": 11,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "nonce": p1["nonce"],
                "approval_seq": 1,
                "proposed_sha256": p1["proposed_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
                "briefing_sha256": p1["briefing_sha256"],
            },
            SEED_OWNER,
        )
        assert DV.accept_release(
            state,
            release_source=rel1,
            record_bytes=acc1,
            confirmed_domains=["device-trust"],
            now=T_BASE,
            allow_same_fs_anchor=True,
        )["status"] == "applied"

        # Disable ALL three opt-outable categories via owner-signed update.
        sn = DV.issue_safeguard_update_nonce(state, now=T_BASE, allow_same_fs_anchor=True)["nonce"]
        all_off = _cached_sign_safeguard_update(
            {
                "kind": REF_UPDATE_KIND,
                "host_id": HOST_ID,
                "host": HOST_KEY,
                "nonce": sn,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "issued_at": _fmt_utc(T_BASE),
                "safeguard_policy": _policy_dict(tuple(sorted(REF_OPTOUTABLE))),
                "r9_disclosure_sha256": REF_R9_SHA256,
            },
            SEED_OWNER,
        )
        upd = DV.apply_safeguard_policy_update(state, record_bytes=all_off, now=T_BASE, allow_same_fs_anchor=True)
        assert upd["doctor_summary"] == _ref_doctor_summary(_policy_dict(tuple(sorted(REF_OPTOUTABLE))))

        # Enroll a privileged standing grant for COVERED_KEY.
        not_after = _fmt_utc(T_BASE + datetime.timedelta(hours=12))
        en = DV.issue_enrollment_nonce_for_device(
            state,
            grant_id="priv-sup-test",
            mode="standing-approval",
            covered_signers=(COVERED_KEY,),
            grant_class="privileged",
            developer_mode=False,
            ceremony_level="privileged",
            not_after=not_after,
            now=T_BASE,
            allow_same_fs_anchor=True,
        )["nonce"]
        en_rec = _cached_sign_approval(
            {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "nonce": en,
                "grant_id": "priv-sup-test",
                "grant_state": "active",
                "generation": 1,
                "mode": "standing-approval",
                "covered_signers": [COVERED_KEY],
                "class": "privileged",
                "developer_mode": False,
                "not_after": not_after,
            },
            SEED_OWNER,
        )
        assert DV.enroll_standing_grant(state, record_bytes=en_rec, now=T_BASE, allow_same_fs_anchor=True)["grant_state"] == "active"

        prop_goal = copy.deepcopy(base_goal)
        prop_goal["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = "systemd"
        rel2 = _get_or_build_release_dir(version=2, goal_doc=prop_goal, policy_tar_bytes=_POLICY_V1, blobs={})
        snap_before = _snapshot_durable(state, anchor.parent)
        app = _cached_sign_approval(
            {
                "schema_version": 11,
                "record_kind": "standing-application",
                "host": HOST_KEY,
                "signer": COVERED_KEY,
                "sig_alg": "ed25519",
                "grant_id": "priv-sup-test",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": en,
                "baseline_sha256": AE.canonical_sha256(base_goal),
                "proposed_sha256": AE.canonical_sha256(prop_goal),
                "ceremony_class": "privileged",
            },
            SEED_COVERED,
        )
        with pytest.raises(DV.DeviceValidateError) as exc:
            DV.accept_release(state, release_source=rel2, record_bytes=app, now=T_BASE, allow_same_fs_anchor=True)
        assert exc.value.code == "safeguard_halt_needs_owner"
        blocking = exc.value.details["safeguard_evaluation"]["blocking"]
        assert blocking and all(b["category"] == REF_TRUST_FLOOR for b in blocking)
        assert {b["code"] for b in blocking} == {"device_trust_change"}
        assert _snapshot_durable(state, anchor.parent) == snap_before


def test_all_seven_e9_paths_blocked_under_all_optouts() -> None:
    """Every E9 path fails closed in `check_standing_carve_out` even with all three opt-outs active."""
    base_goal, base_blobs = _base_v1_goal()
    with _fast_tempdir("tendcf-design-a-e9-") as td, _hermetic_env():
        root = Path(td)
        state = root / "state"
        anchor = root / "anchor" / "witness.json"
        anchor.parent.mkdir(mode=0o700)
        DV.init_device_state(
            state,
            bootstrap_root_bytes=_KR["root_v1"],
            host_id=HOST_ID,
            host_key=HOST_KEY,
            max_schema_version=11,
            expected_supervisor="launchd",
            bootstrap_owner_keys=(OWNER_KEY,),
            rollback_anchor_path=anchor,
            now=T_BASE,
            safeguard_policy=V11C.SafeguardPolicy(),
            require_briefing_sha256=True,
        )
        p1 = DV.propose_release(
            state,
            release_source=_V1_REL_DIR,
            confirmed_domains=BASE_DOMAINS,
            now=T_BASE,
            allow_same_fs_anchor=True,
        )
        acc1 = _cached_sign_approval(
            {
                "schema_version": 11,
                "record_kind": "per-change",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "nonce": p1["nonce"],
                "approval_seq": 1,
                "proposed_sha256": p1["proposed_sha256"],
                "verdict": "accept",
                "ceremony_class": "baseline",
                "briefing_sha256": p1["briefing_sha256"],
            },
            SEED_OWNER,
        )
        assert DV.accept_release(
            state,
            release_source=_V1_REL_DIR,
            record_bytes=acc1,
            confirmed_domains=BASE_DOMAINS,
            now=T_BASE,
            allow_same_fs_anchor=True,
        )["status"] == "applied"

        sn = DV.issue_safeguard_update_nonce(state, now=T_BASE, allow_same_fs_anchor=True)["nonce"]
        all_off = _cached_sign_safeguard_update(
            {
                "kind": REF_UPDATE_KIND,
                "host_id": HOST_ID,
                "host": HOST_KEY,
                "nonce": sn,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "issued_at": _fmt_utc(T_BASE),
                "safeguard_policy": _policy_dict(tuple(sorted(REF_OPTOUTABLE))),
                "r9_disclosure_sha256": REF_R9_SHA256,
            },
            SEED_OWNER,
        )
        DV.apply_safeguard_policy_update(state, record_bytes=all_off, now=T_BASE, allow_same_fs_anchor=True)

        not_after = _fmt_utc(T_BASE + datetime.timedelta(hours=12))
        en = DV.issue_enrollment_nonce_for_device(
            state,
            grant_id="priv-e9-test",
            mode="standing-approval",
            covered_signers=(COVERED_KEY,),
            grant_class="privileged",
            developer_mode=False,
            ceremony_level="privileged",
            not_after=not_after,
            now=T_BASE,
            allow_same_fs_anchor=True,
        )["nonce"]
        en_rec = _cached_sign_approval(
            {
                "schema_version": 11,
                "record_kind": "standing-enrollment",
                "host": HOST_KEY,
                "signer": OWNER_KEY,
                "sig_alg": "ed25519",
                "nonce": en,
                "grant_id": "priv-e9-test",
                "grant_state": "active",
                "generation": 1,
                "mode": "standing-approval",
                "covered_signers": [COVERED_KEY],
                "class": "privileged",
                "developer_mode": False,
                "not_after": not_after,
            },
            SEED_OWNER,
        )
        DV.enroll_standing_grant(state, record_bytes=en_rec, now=T_BASE, allow_same_fs_anchor=True)

        for idx in range(len(E9_PATHS)):
            prop_goal, prop_pol, prop_blobs, dclass, carved, _, _, _ = _build_proposal(
                baseline_goal=base_goal,
                baseline_policy_tar=_POLICY_V1,
                baseline_blobs=base_blobs,
                scenario="e9_path",
                rev=idx + 1,
                e9_idx=idx,
            )
            assert dclass == "privileged" and carved is True
            rel = _get_or_build_release_dir(
                version=idx + 2,
                goal_doc=prop_goal,
                policy_tar_bytes=prop_pol,
                blobs=prop_blobs,
            )
            snap_before = _snapshot_durable(state, anchor.parent)
            app = _cached_sign_approval(
                {
                    "schema_version": 11,
                    "record_kind": "standing-application",
                    "host": HOST_KEY,
                    "signer": COVERED_KEY,
                    "sig_alg": "ed25519",
                    "grant_id": "priv-e9-test",
                    "generation": 1,
                    "application_seq": 1,
                    "enrollment_nonce": en,
                    "baseline_sha256": AE.canonical_sha256(base_goal),
                    "proposed_sha256": AE.canonical_sha256(prop_goal),
                    "ceremony_class": "privileged",
                },
                SEED_COVERED,
            )
            with pytest.raises(DV.DeviceValidateError) as exc:
                DV.accept_release(
                    state,
                    release_source=rel,
                    record_bytes=app,
                    record_rejects=False,
                    now=T_BASE,
                    allow_same_fs_anchor=True,
                )
            assert exc.value.code == "carve_out_v11_r1"
            assert _snapshot_durable(state, anchor.parent) == snap_before


def test_interleaved_design_a_end_to_end_sequence() -> None:
    """Deterministic interleaved sequence hitting every Design A safeguard & standing-grant transition."""
    fsm = DesignASafeguardDeviceFSM()
    try:
        fsm.init_device(start_pinned=False)
        fsm.safeguard_policy_and_standing_state_match_oracle()

        # 1. AI covered-signer and host key cannot modify SafeguardPolicy (`owner_key_required`, zero writes).
        fsm.issue_sg_nonce()
        for bad_signer in (COVERED_KEY, HOST_KEY, ATTACKER_KEY):
            fsm.update_safeguard_policy((REF_DESTRUCTIVE,), 10, 2, bad_signer, "match", "fresh", False)
            fsm.safeguard_policy_and_standing_state_match_oracle()
        # Missing R9 disclosure & non-opt-outable trust floor fail closed even for owner.
        fsm.update_safeguard_policy((REF_DESTRUCTIVE,), 10, 2, OWNER_KEY, "omit", "fresh", False)
        fsm.update_safeguard_policy((REF_TRUST_FLOOR,), 10, 2, OWNER_KEY, "match", "fresh", False)
        fsm.safeguard_policy_and_standing_state_match_oracle()

        # 2. Owner enrolls ordinary standing-approval; AI cannot enroll/widen/revoke.
        fsm.enroll_standing_grant("grant-sg-a", "standing-approval", "ordinary", "c1", 3600, "next", COVERED_KEY)
        fsm.revoke_standing_grant("grant-sg-a", 1, COVERED_KEY)
        fsm.enroll_standing_grant("grant-sg-a", "standing-approval", "ordinary", "c1", 3600, "next", OWNER_KEY)
        fsm.enroll_standing_grant("grant-sg-a", "standing-approval", "ordinary", "both", 3600, "same_equivocate", OWNER_KEY)
        fsm.enroll_standing_grant("grant-sg-a", "standing-approval", "ordinary", "both", 3600, "next", COVERED_KEY)
        fsm.safeguard_policy_and_standing_state_match_oracle()

        # 3. Ordinary in-grant auto-applies; destructive delete halts (`safeguard_halt_needs_owner`); owner overrides.
        fsm.standing_application(0, "ordinary_single", COVERED_KEY, 0)
        fsm.standing_application(0, "destructive_delete", COVERED_KEY, 0)
        assert fsm.saw_safeguard_halt is True
        fsm.owner_escalate_accept(OWNER2_KEY)
        assert fsm.saw_owner_override is True
        fsm.safeguard_policy_and_standing_state_match_oracle()

        # 4. Restore app.conf via ordinary standing-app, enroll short-lived grant, advance past expiry, verify
        #    `safeguard_halt_needs_owner_expiry_recorded` + `utc_clock_rollback` across simulated restart/doctor.
        fsm.standing_application(0, "ordinary_single", COVERED_KEY, 0)
        fsm.enroll_standing_grant("grant-sg-b", "standing-refusal", "ordinary", "c2", 600, "next", OWNER_KEY)
        fsm.restart_advance_clock_and_doctor(901)
        fsm.standing_application(0, "destructive_delete", COVERED_KEY, 0)
        fsm.safeguard_policy_and_standing_state_match_oracle()

        # 5. Old nonce from step 1 is now expired (+901s) -> `nonce_unknown_or_expired`. Issue a fresh nonce,
        #    opt out of all 3 opt-outable categories with valid R9 disclosure; replay fails closed.
        fsm.update_safeguard_policy(tuple(sorted(REF_OPTOUTABLE)), 10, 2, OWNER_KEY, "match", "fresh", False)
        assert fsm.oracle.effective_policy()["disabled_categories"] == []
        fsm.issue_sg_nonce()
        fsm.update_safeguard_policy(tuple(sorted(REF_OPTOUTABLE)), 10, 2, OWNER_KEY, "match", "fresh", False)
        assert fsm.oracle.effective_policy()["disabled_categories"] == sorted(REF_OPTOUTABLE)
        fsm.update_safeguard_policy((), 10, 2, OWNER_KEY, "match", "replayed", False)
        fsm.restart_advance_clock_and_doctor(0)
        # With all 3 opt-outs active: destructive delete & mass blast auto-apply, yet R1/R7 & overwrite/VS fail closed!
        fsm.standing_application(0, "destructive_delete", COVERED_KEY, 0)
        fsm.standing_application(0, "ordinary_multi_domains", COVERED_KEY, 0)
        for blocked in ("r1_advisor_key", "r1_policy_tree", "r1_trust_policy", "destructive_overwrite", "validator_state_path"):
            fsm.standing_application(0, blocked, COVERED_KEY, 0)
        fsm.safeguard_policy_and_standing_state_match_oracle()

        # 6. `disallow_standing_grants=true` rejects non-empty disabled_categories; once defaults re-enabled,
        #    pinning True blocks enroll/standing-app/opt-out and doctor surfaces `standing_grant_present`.
        fsm.toggle_disallow_standing_grants(True)  # refuses invalid combination; disk unchanged
        assert fsm.oracle.disallow_standing_grants is False
        fsm.update_safeguard_policy((), 10, 2, OWNER_KEY, "match", "fresh", False)
        fsm.toggle_disallow_standing_grants(True)
        assert fsm.oracle.disallow_standing_grants is True
        fsm.enroll_standing_grant("grant-sg-a", "standing-approval", "ordinary", "c1", 3600, "next", OWNER_KEY)
        fsm.standing_application(0, "ordinary_single", COVERED_KEY, 0)
        fsm.update_safeguard_policy((REF_MASS_BLAST,), 10, 2, OWNER_KEY, "match", "fresh", False)
        fsm.restart_advance_clock_and_doctor(0)  # asserts `standing_grant_present`
        fsm.safeguard_policy_and_standing_state_match_oracle()

        # 7. Flip back, test hold-window intake -> policy tightening -> halt on complete_hold_for_device, then revoke permanently.
        fsm.toggle_disallow_standing_grants(False)
        fsm.enroll_standing_grant("grant-sg-b", "hold-window", "ordinary", "c1", 3600, "next", OWNER_KEY)
        fsm.standing_application(0, "ordinary_multi_entries", COVERED_KEY, 0)
        fsm.update_safeguard_policy((), 1, 2, OWNER_KEY, "match", "fresh", False)
        fsm.complete_pending_hold(45.0)
        fsm.revoke_standing_grant("grant-sg-b", 5, OWNER_KEY)
        fsm.enroll_standing_grant("grant-sg-b", "standing-approval", "ordinary", "c1", 3600, "next", OWNER_KEY)
        fsm.safeguard_policy_and_standing_state_match_oracle()
    finally:
        fsm.teardown()


def test_complete_pending_hold_after_policy_tree_change_reuses_hold_release_dir() -> None:
    """Completing a `_POLICY_V1` hold after baseline switches to `_POLICY_V2` reuses the hold's release dir."""
    fsm = DesignASafeguardDeviceFSM()
    try:
        fsm.init_device(start_pinned=False)
        assert fsm.baseline_policy_tar == _POLICY_V1

        fsm.enroll_standing_grant("grant-sg-hold", "hold-window", "ordinary", "c1", 3600, "next", OWNER_KEY)
        # `ordinary_multi_entries` adds hold-only blobs absent from `fsm.baseline_blobs` and pins `_POLICY_V1`.
        fsm.standing_application(0, "ordinary_multi_entries", COVERED_KEY, 0)
        assert len(fsm.oracle.pending_holds) == 1
        hold_prop_sha = next(iter(fsm.oracle.pending_holds))
        hold = fsm.oracle.pending_holds[hold_prop_sha]
        assert hold.goal_doc["domains"]["device-trust"]["entries"]["policy-tree"]["tree"]["sha256"] == _sha256_pref(
            _POLICY_V1
        )
        hold_rel_dir = fsm.pending_hold_rel_dirs[hold_prop_sha]
        assert hold_rel_dir.is_dir()

        # Owner escalates and accepts an `r1_policy_tree` change switching baseline from `_POLICY_V1` to `_POLICY_V2`
        # and advancing TUF `hwm` past `hold.release_version`.
        base_sha = AE.canonical_sha256(fsm.baseline_goal)
        v2_goal, v2_pol, v2_blobs, *_ = _build_proposal(
            baseline_goal=fsm.baseline_goal,
            baseline_policy_tar=fsm.baseline_policy_tar,
            baseline_blobs=fsm.baseline_blobs,
            scenario="r1_policy_tree",
            rev=1,
        )
        assert v2_pol == _POLICY_V2
        v2_ver = fsm._next_release_version()
        v2_rel_dir = _get_or_build_release_dir(
            version=v2_ver,
            goal_doc=v2_goal,
            policy_tar_bytes=v2_pol,
            blobs=v2_blobs,
        )
        fsm.pending_escalations.append((base_sha, v2_goal, v2_pol, v2_blobs, v2_rel_dir))
        fsm.owner_escalate_accept(OWNER_KEY)
        assert fsm.baseline_policy_tar == _POLICY_V2
        assert fsm.oracle.applied_hwm == v2_ver
        assert hold.release_version < fsm.oracle.applied_hwm
        assert fsm.pending_hold_rel_dirs[hold_prop_sha] == hold_rel_dir

        # Reusing `hold_rel_dir` (`_POLICY_V1` + hold blobs) avoids `tuf_v11_target_error` and instead hits
        # TUF anti-rollback (`tuf_error`: "timestamp rollback detected") before display binding / baseline checks,
        # leaving durable state untouched and retaining the pending hold until revoked.
        before_snap = _snapshot_durable(fsm.state, fsm.anchor.parent)
        with _hermetic_env(), pytest.raises(DV.DeviceValidateError) as exc:
            DV.complete_hold_for_device(
                fsm.state,
                release_source=hold_rel_dir,
                hold_id=hold.hold_id,
                record_rejects=False,
                now=fsm.now_utc,
                now_mono=fsm.now_mono + 45.0,
                boot_epoch=fsm.boot_epoch,
                allow_same_fs_anchor=True,
            )
        assert exc.value.code == "tuf_error"
        assert exc.value.code != "tuf_v11_target_error"
        assert "timestamp rollback detected" in str(exc.value)
        assert _snapshot_durable(fsm.state, fsm.anchor.parent) == before_snap

        fsm.complete_pending_hold(45.0)
        assert hold_prop_sha in fsm.oracle.pending_holds
        assert fsm.pending_hold_rel_dirs[hold_prop_sha] == hold_rel_dir
        assert fsm.oracle.baseline_sha == AE.canonical_sha256(v2_goal)
        fsm.safeguard_policy_and_standing_state_match_oracle()

        fsm.revoke_standing_grant("grant-sg-hold", 2, OWNER_KEY)
        assert fsm.oracle.pending_holds == {}
        assert fsm.pending_hold_rel_dirs == {}
        fsm.safeguard_policy_and_standing_state_match_oracle()
    finally:
        fsm.teardown()


def test_every_state_machine_here_is_derandomized_without_database_or_deadline() -> None:
    """Tripwire matching `test_approval_sequence_fsm.py`: pinned, deterministic CI execution."""
    cfg = DesignASafeguardDeviceFSM.TestCase.settings
    assert cfg.derandomize is True
    assert cfg.database is None
    assert cfg.deadline is None
    assert cfg.max_examples >= 12
    assert cfg.stateful_step_count >= 10
