"""Pure-stdlib contract and negative-case tests for Stage 6 Android Schema v12 prep (Refs #1).

Runnable hermetically with zero third-party packages:
    python3 -I -S -B -W error -m unittest discover -s tests/android -v

Live repository checks (touching live repo files/code):
1. Prep-PR zero-schema-edit boundary (live schemas remain at v11 / services v4;
   runit renderer stub remains fail-closed) and existing `examples/`
   `android-termux-services` fixture compatibility.
2. Live `v11` fail-closed ceiling dispatch against `tools/tendcf_validate.py`
   (`code == "version_above_ceiling"`, exit 3).
3. Spec-to-model JSON Schema drift check against `docs/architecture/stage6-android-v12-spec.md`.

Reference-model contract checks (self-contained Python model — not live enforcement):
4. Proposed Schema v12 Android `profile` contract on `runit` services (`present`
   and `absent` tombstones) and `runit` interlocks, anti-DPC/MDM guard,
   off-Android `launchd`/`systemd`/`nixos` prohibitions, `run_as` profile
   consistency, and two-step profile-move anti-orphaning rules.
5. Proposed Schema v12 `device-trust/agent` identifier contract, default-deny
   `R1` carve-out (`supervisor` only inside `device-trust`), Branch A2 P-256
   exclusion, reserved `v10` exclusion, and monotonic `v12 > v11` checks.
6. Unreachable-profile outcome mapping (`not_kept` -> `error`, `complete=False`),
   Android 17 cross-profile loopback/unspecified IP prohibition (`X-android-06`),
   strict calendar `not_after` parsing (`#76` item 17), and Developer Mode vs.
   contributor dev build boundaries (`Smaller 1`, `R6`, narrow `ignore-revoke`).
"""

from __future__ import annotations

import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_DOC_PATH = REPO_ROOT / "docs" / "architecture" / "stage6-android-v12-spec.md"

ANDROID_TARGET_USERS: frozenset[str] = frozenset({"owner", "work", "private"})
ANDROID_WORK_PROFILE_OWNERS: frozenset[str] = frozenset({"island", "insular", "none"})
WORK_PROFILE_ACTIVE_OWNERS: frozenset[str] = frozenset({"island", "insular"})
FORBIDDEN_DPC_MDM_FIELDS: frozenset[str] = frozenset(
    {
        "dpc",
        "dpc_component",
        "dpc_slot",
        "device_owner",
        "profile_owner",
        "mdm",
        "mdm_enrollment",
        "mdm_server",
        "android_user_id",
        "user_id",
    }
)
V12_SUPERVISORS: frozenset[str] = frozenset({"launchd", "systemd", "runit", "nixos"})
V12_AGENT_IDS: frozenset[str] = frozenset({"tendcf-validate", "tendcf-agent"})
V12_ALLOWED_SIG_ALGS: frozenset[str] = frozenset({"ed25519"})
RESERVED_SCHEMA_VERSIONS: frozenset[int] = frozenset({10})
DARWIN_ONLY_USER_SCOPE_KINDS: frozenset[str] = frozenset(
    {"artifact-tree", "file", "symlink", "link-writer"}
)
# Matches live `tools/approval_enforce.py`: default-deny over `device-trust` (only `supervisor` is grantable).
ALLOWED_STANDING_DEVICE_TRUST_KINDS: frozenset[str] = frozenset({"supervisor"})
V11_R1_NON_TRUST_KINDS: frozenset[str] = frozenset({"link-writer"})
# Mirrors live `tools/v11_contract.py` validator-state prefixes (system + user state dirs).
VALIDATOR_STATE_PATH_PREFIXES: tuple[str, ...] = (
    "/opt/tendcf",
    "/etc/tendcf",
    "/private/etc/tendcf",
)
VALIDATOR_USER_STATE_MARKERS: tuple[str, ...] = (
    "/.local/state/tendcf",
    "/.local/state/fiefd",
)
UNREACHABLE_PROFILE_REASONS: frozenset[str] = frozenset(
    {
        "profile_paused",
        "profile_locked",
        "shell_refused_by_owner",
        "shizuku_privilege_unavailable",
        "profile_absent",
    }
)
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ED25519_KEY_RE = re.compile(r"^ed25519:[0-9a-f]{64}$")
RELEASE_STAMP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
TERMUX_SERVICE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
USER0_ANDROID_UID_RE = re.compile(r"^u0_a[0-9]+$")
UTC_RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
)

HOST_KEY = "ed25519:" + ("11" * 32)
OWNER_KEY = "ed25519:" + ("22" * 32)
COVERED_KEY = "ed25519:" + ("33" * 32)
POLICY_SHA = "sha256:" + ("aa" * 32)
VALIDATE_SHA = "sha256:" + ("bb" * 32)
AGENT_SHA = "sha256:" + ("cc" * 32)


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name!r} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_clean_str(value: Any) -> bool:
    return isinstance(value, str) and "\n" not in value and "\r" not in value and "\x00" not in value


def validate_v12_android_profile(profile: Any) -> list[tuple[str, str]]:
    """Reference pure-stdlib validator for proposed v12 `#/$defs/android_profile`."""
    errors: list[tuple[str, str]] = []
    if not isinstance(profile, dict):
        return [("invalid_profile_type", "profile must be a JSON object")]

    keys = set(profile.keys())
    forbidden_hit = sorted(keys & FORBIDDEN_DPC_MDM_FIELDS)
    if forbidden_hit:
        errors.append(
            (
                "forbidden_dpc_or_mdm_field",
                f"DPC/MDM/raw-UID fields are forbidden by B3 sub 3: {forbidden_hit}",
            )
        )
    extra = sorted(keys - {"target_user", "work_profile_owner"} - FORBIDDEN_DPC_MDM_FIELDS)
    if extra:
        errors.append(("unexpected_profile_fields", f"unexpected profile keys: {extra}"))

    for req in ("target_user", "work_profile_owner"):
        if req not in profile:
            errors.append(("missing_profile_field", f"profile missing required key {req!r}"))

    if errors:
        return errors

    target_user = profile["target_user"]
    owner_app = profile["work_profile_owner"]

    if not _is_clean_str(target_user) or target_user not in ANDROID_TARGET_USERS:
        errors.append(("invalid_target_user", f"unknown target_user {target_user!r}"))
    if not _is_clean_str(owner_app) or owner_app not in ANDROID_WORK_PROFILE_OWNERS:
        errors.append(("invalid_work_profile_owner", f"unknown work_profile_owner {owner_app!r}"))
    if errors:
        return errors

    if target_user == "work":
        if owner_app not in WORK_PROFILE_ACTIVE_OWNERS:
            errors.append(
                (
                    "invalid_work_profile_owner",
                    f"target_user='work' requires work_profile_owner in island|insular, got {owner_app!r}",
                )
            )
    else:
        if owner_app != "none":
            errors.append(
                (
                    "unexpected_work_profile_owner",
                    f"target_user={target_user!r} requires work_profile_owner='none', got {owner_app!r}",
                )
            )

    return errors


def validate_v12_agent_map(agent_map: Any, *, supervisor: str) -> list[tuple[str, str]]:
    """Reference pure-stdlib validator for proposed v12 `device-trust/agent`."""
    errors: list[tuple[str, str]] = []
    if supervisor not in V12_SUPERVISORS:
        return [("invalid_supervisor", f"unknown supervisor {supervisor!r}")]
    if not isinstance(agent_map, dict) or not agent_map:
        return [("invalid_agent_map", "device-trust/agent must be a non-empty object")]

    keys = set(agent_map.keys())
    unknown = sorted(keys - V12_AGENT_IDS)
    if unknown:
        errors.append(("unknown_agent_id", f"unknown device-trust/agent id(s): {unknown}"))

    if supervisor == "runit":
        missing = sorted(V12_AGENT_IDS - keys)
        if missing:
            errors.append(
                (
                    "missing_android_agent_entries",
                    f"runit (Android) requires both tendcf-validate and tendcf-agent; missing {missing}",
                )
            )
    else:
        if "tendcf-agent" in keys:
            errors.append(
                (
                    "forbidden_android_agent_on_host",
                    f"supervisor {supervisor!r} forbids Android-only tendcf-agent (D45)",
                )
            )
        if "tendcf-validate" not in keys:
            errors.append(
                (
                    "missing_validator_agent_entry",
                    f"supervisor {supervisor!r} requires device-trust/agent/tendcf-validate",
                )
            )

    for agent_id, entry in agent_map.items():
        if not isinstance(entry, dict):
            errors.append(("invalid_agent_entry", f"agent {agent_id!r} must be an object"))
            continue
        if set(entry.keys()) != {"state", "version", "sha256"}:
            errors.append(("invalid_agent_entry_keys", f"agent {agent_id!r} unexpected keys"))
            continue
        if entry["state"] != "present":
            errors.append(("invalid_agent_state", f"agent {agent_id!r} must have state='present'"))
        version = entry["version"]
        if not _is_clean_str(version) or not RELEASE_STAMP_RE.match(version):
            errors.append(("invalid_agent_version", f"agent {agent_id!r} bad version {version!r}"))
        digest = entry["sha256"]
        if not _is_clean_str(digest) or not SHA256_RE.match(digest):
            errors.append(("invalid_agent_sha256", f"agent {agent_id!r} bad sha256 {digest!r}"))

    return errors


def validate_v12_goal_contract(goal_doc: dict[str, Any]) -> list[tuple[str, str]]:
    """Reference pure-stdlib contract validator for proposed Schema v12 goal files."""
    errors: list[tuple[str, str]] = []
    if set(goal_doc.keys()) != {"schema_version", "host", "domains"}:
        return [("invalid_top_level_keys", "goal file requires exact keys schema_version, host, domains")]

    sv = goal_doc["schema_version"]
    if not _is_exact_int(sv) or sv != 12:
        return [("invalid_goal_schema_version", f"v12 goal requires schema_version == 12, got {sv!r}")]

    host = goal_doc["host"]
    if not _is_clean_str(host) or not ED25519_KEY_RE.match(host):
        errors.append(("invalid_host_key", f"invalid ed25519 host key {host!r}"))

    domains = goal_doc["domains"]
    if not isinstance(domains, dict) or "device-trust" not in domains:
        return [("missing_device_trust", "domains.device-trust is required")]

    dt = domains["device-trust"]
    dt_entries = dt.get("entries") if isinstance(dt, dict) else None
    if not isinstance(dt, dict) or dt.get("coverage") != "comprehensive" or not isinstance(dt_entries, dict):
        return [("invalid_device_trust", "domains.device-trust must be comprehensive with entries")]

    sup_map = dt_entries.get("supervisor")
    sup_host = sup_map.get("host") if isinstance(sup_map, dict) else None
    sup_name = sup_host.get("name") if isinstance(sup_host, dict) else None
    if not isinstance(sup_name, str) or sup_name not in V12_SUPERVISORS:
        return [("invalid_supervisor", f"invalid supervisor {sup_name!r}")]

    errors.extend(validate_v12_agent_map(dt_entries.get("agent"), supervisor=sup_name))

    for dom_name, dom_obj in domains.items():
        if dom_name == "device-trust":
            continue
        if not isinstance(dom_obj, dict):
            errors.append(("invalid_domain", f"domain {dom_name!r} must be an object"))
            continue
        entries = dom_obj.get("entries")
        if not isinstance(entries, dict):
            continue

        if sup_name != "launchd":
            for darwin_kind in sorted(set(entries.keys()) & DARWIN_ONLY_USER_SCOPE_KINDS):
                errors.append(
                    (
                        "darwin_only_kind_on_non_launchd",
                        f"{dom_name}/{darwin_kind} is launchd-only in v12 (forbidden on {sup_name})",
                    )
                )

        if sup_name == "nixos" and "service" in entries:
            errors.append(
                (
                    "service_forbidden_on_nixos",
                    f"{dom_name}/service is structurally forbidden on nixos (v11/v12 service: false)",
                )
            )

        interlocks = entries.get("interlock")
        if isinstance(interlocks, dict):
            for il_id, il in interlocks.items():
                if not isinstance(il, dict):
                    errors.append(("invalid_interlock", f"{dom_name}/interlock/{il_id!r} must be an object"))
                    continue
                if il.get("state") != "present":
                    errors.append(
                        (
                            "invalid_interlock_state",
                            f"{dom_name}/interlock/{il_id!r} must have state='present' (interlock_entry is present-only)",
                        )
                    )
                    continue
                if sup_name == "runit":
                    if "profile" not in il:
                        errors.append(
                            (
                                "missing_android_profile",
                                f"{dom_name}/interlock/{il_id!r} on runit requires explicit profile",
                            )
                        )
                    else:
                        errors.extend(validate_v12_android_profile(il["profile"]))
                else:
                    if "profile" in il:
                        errors.append(
                            (
                                "profile_forbidden_for_supervisor",
                                f"{dom_name}/interlock/{il_id!r} forbids Android profile on {sup_name}",
                            )
                        )

        services = entries.get("service")
        if isinstance(services, dict) and sup_name != "nixos":
            for svc_id, svc in services.items():
                if not isinstance(svc, dict):
                    errors.append(("invalid_service", f"{dom_name}/service/{svc_id!r} must be an object"))
                    continue
                svc_forbidden = sorted(set(svc.keys()) & FORBIDDEN_DPC_MDM_FIELDS)
                if svc_forbidden:
                    errors.append(
                        (
                            "forbidden_dpc_or_mdm_field",
                            f"{dom_name}/service/{svc_id!r} carries forbidden DPC/MDM keys {svc_forbidden}",
                        )
                    )
                state = svc.get("state")
                if state == "absent":
                    if sup_name == "runit":
                        if "profile" not in svc:
                            errors.append(
                                (
                                    "missing_android_profile",
                                    f"{dom_name}/service/{svc_id!r} tombstone on runit requires explicit profile",
                                )
                            )
                        else:
                            errors.extend(validate_v12_android_profile(svc["profile"]))
                        extra = sorted(
                            set(svc.keys()) - {"state", "profile"} - FORBIDDEN_DPC_MDM_FIELDS
                        )
                        if extra:
                            errors.append(
                                (
                                    "tombstone_unexpected_fields",
                                    f"{dom_name}/service/{svc_id!r} runit tombstone allows only 'state' and 'profile'; unexpected {extra}",
                                )
                            )
                    else:
                        if "profile" in svc:
                            errors.append(
                                (
                                    "profile_forbidden_for_supervisor",
                                    f"{dom_name}/service/{svc_id!r} tombstone forbids Android profile on {sup_name}",
                                )
                            )
                        extra = sorted(
                            set(svc.keys()) - {"state", "profile"} - FORBIDDEN_DPC_MDM_FIELDS
                        )
                        if extra:
                            errors.append(
                                (
                                    "tombstone_unexpected_fields",
                                    f"{dom_name}/service/{svc_id!r} tombstone must carry only 'state'; unexpected {extra}",
                                )
                            )
                    continue
                if state != "present":
                    errors.append(("invalid_service_state", f"{dom_name}/service/{svc_id!r} bad state {state!r}"))
                    continue

                if sup_name == "runit":
                    if "profile" not in svc:
                        errors.append(
                            (
                                "missing_android_profile",
                                f"{dom_name}/service/{svc_id!r} on runit requires explicit profile",
                            )
                        )
                    else:
                        prof_errs = validate_v12_android_profile(svc["profile"])
                        errors.extend(prof_errs)
                        run_as = svc.get("run_as")
                        if (
                            not prof_errs
                            and isinstance(run_as, str)
                            and USER0_ANDROID_UID_RE.match(run_as)
                            and svc["profile"]["target_user"] != "owner"
                        ):
                            errors.append(
                                (
                                    "inconsistent_run_as_for_profile",
                                    f"{dom_name}/service/{svc_id!r} pairs user-0 run_as {run_as!r} "
                                    f"with target_user={svc['profile']['target_user']!r}",
                                )
                            )
                    unit = svc.get("unit")
                    if not isinstance(unit, dict) or set(unit.keys()) != {"runit"}:
                        errors.append(
                            ("invalid_runit_unit", f"{dom_name}/service/{svc_id!r} requires unit.runit")
                        )
                else:
                    if "profile" in svc:
                        errors.append(
                            (
                                "profile_forbidden_for_supervisor",
                                f"{dom_name}/service/{svc_id!r} forbids Android profile on {sup_name}",
                            )
                        )

    return errors


def validate_v12_profile_transition(
    baseline_entry: dict[str, Any] | None,
    proposed_entry: dict[str, Any],
    *,
    old_tombstone_converged: bool = False,
    prior_unconverged_profile: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Enforce the two-step profile-move identity rule so an old-profile service is never silently orphaned."""
    if baseline_entry is None:
        if prior_unconverged_profile is not None and proposed_entry.get("profile") != prior_unconverged_profile:
            return False, "profile_tombstone_not_converged"
        return True, "ok"
    old_state = baseline_entry.get("state")
    new_state = proposed_entry.get("state")
    old_prof = baseline_entry.get("profile")
    new_prof = proposed_entry.get("profile")
    if old_prof == new_prof:
        return True, "ok"
    if old_state == "present":
        return False, "profile_change_requires_two_step_tombstone"
    if old_state == "absent" and new_state == "absent":
        return False, "profile_change_requires_two_step_tombstone"
    if old_state == "absent" and new_state == "present":
        if not old_tombstone_converged:
            return False, "profile_tombstone_not_converged"
        return True, "ok"
    return False, "invalid_profile_transition"


def validate_v12_monotonic_upgrade(
    *,
    baseline_version: Any,
    proposed_version: Any,
    approval_version: Any,
    device_ceiling: int,
) -> tuple[bool, str]:
    """Validate D1 monotonic upgrade, reserved v10 exclusion, ceiling dispatch, and approval floor == ceiling."""
    for label, val in (
        ("baseline_version", baseline_version),
        ("proposed_version", proposed_version),
        ("approval_version", approval_version),
    ):
        if not _is_exact_int(val) or val < 1:
            return False, f"invalid_{label}"

    if baseline_version in RESERVED_SCHEMA_VERSIONS or proposed_version in RESERVED_SCHEMA_VERSIONS:
        return False, "reserved_schema_version"
    if proposed_version > device_ceiling:
        return False, "version_above_ceiling"
    if proposed_version <= baseline_version:
        return False, "non_monotonic_version_bump"
    if approval_version != device_ceiling:
        return False, "approval_version_mismatch"
    return True, "ok"


def validate_v12_sig_alg(sig_alg: Any) -> tuple[bool, str]:
    """2026-12-18 ruling: v12 keeps pure Ed25519; Branch A2 P-256 stays deferred."""
    if not _is_clean_str(sig_alg) or sig_alg not in V12_ALLOWED_SIG_ALGS:
        return False, "unsupported_sig_alg"
    return True, "ok"


def validate_standing_grant_target_hunk(
    domain: str,
    kind: str,
    *,
    target_path: str | None = None,
) -> tuple[bool, str]:
    """Default-deny R1/R7 carve-out matching live `approval_enforce.py` (only `device-trust/supervisor` grantable;
    illustrative non-trust check covers `link-writer` and live `v11_contract` validator-state paths)."""
    if domain == "device-trust":
        if kind in ALLOWED_STANDING_DEVICE_TRUST_KINDS:
            return True, "grantable"
        return False, "r1_carveout_requires_per_change_owner"
    if kind in V11_R1_NON_TRUST_KINDS:
        return False, "r1_carveout_requires_per_change_owner"
    if target_path is not None:
        norm = target_path.strip().lower()
        if any(norm == pref or norm.startswith(pref + "/") for pref in VALIDATOR_STATE_PATH_PREFIXES):
            return False, "r1_carveout_requires_per_change_owner"
        if any(norm.endswith(m) or (m + "/") in norm for m in VALIDATOR_USER_STATE_MARKERS):
            return False, "r1_carveout_requires_per_change_owner"
    return True, "grantable"


def map_profile_reachability_outcome(
    *,
    profile: dict[str, str],
    reachable: bool,
    mode: str,
    unreachable_reason: str | None = None,
    blocked_by_interlock: str | None = None,
) -> dict[str, Any]:
    """Map Android profile reachability to CFEngine outcome and v1 report-row fields."""
    profile_errors = validate_v12_android_profile(profile)
    if profile_errors:
        raise ValueError(f"invalid profile: {profile_errors[0][0]}")
    if mode not in {"enforce", "audit"}:
        raise ValueError(f"invalid mode: {mode!r}")

    if blocked_by_interlock is not None:
        if not _is_clean_str(blocked_by_interlock) or not IDENTIFIER_RE.match(blocked_by_interlock):
            raise ValueError(f"invalid interlock id: {blocked_by_interlock!r}")
        return {
            "cfengine_outcome": "blocked_by_interlock",
            "report_outcome": "n-a",
            "blocked_by_interlock": blocked_by_interlock,
            "device_convergence_complete": False,
        }

    if not reachable:
        if unreachable_reason not in UNREACHABLE_PROFILE_REASONS:
            raise ValueError(f"unknown unreachable_reason: {unreachable_reason!r}")
        return {
            "cfengine_outcome": "not_kept",
            "report_outcome": "error",
            "unreachable_reason": unreachable_reason,
            "device_convergence_complete": False,
        }

    return {
        "cfengine_outcome": "kept",
        "report_outcome": "success" if mode == "enforce" else "compliant",
        "device_convergence_complete": True,
    }


def _parse_strict_utc_rfc3339(ts: Any) -> datetime.datetime | None:
    """Strict RFC 3339 UTC calendar parser (#76 item 17): rejects impossible dates like Feb 30."""
    if not _is_clean_str(ts) or not UTC_RFC3339_RE.match(ts):
        return None
    try:
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return None


def _is_loopback_or_unspecified_host(endpoint: str) -> bool:
    raw = endpoint.strip().lower()
    if not raw:
        return False
    # Check raw (unbracketed or bracketed) IP literals BEFORE urlsplit, because urlsplit("dummy://::1")
    # returns an empty hostname for unbracketed IPv6 literals.
    raw_candidate = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    try:
        direct_addr = ipaddress.ip_address(raw_candidate)
    except ValueError:
        direct_addr = None
    if direct_addr is not None:
        if direct_addr.is_loopback or direct_addr.is_unspecified:
            return True
        if isinstance(direct_addr, ipaddress.IPv6Address) and direct_addr.ipv4_mapped is not None:
            if direct_addr.ipv4_mapped.is_loopback or direct_addr.ipv4_mapped.is_unspecified:
                return True
        return False

    parsed = urlsplit(raw if "://" in raw else f"dummy://{raw}")
    host = (parsed.hostname or "").strip().rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    # Reject IPv4 shorthand forms such as 127.1 or 0.0 that some resolvers map to loopback/unspecified.
    if re.fullmatch(r"(?:127|0)(?:\.[0-9]{1,3}){1,3}", host):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        if addr.ipv4_mapped.is_loopback or addr.ipv4_mapped.is_unspecified:
            return True
    return False


def validate_cross_profile_channel(channel: str, endpoint: str) -> tuple[bool, str]:
    """Enforce Android 17 X-android-06: never use cross-profile loopback or unspecified-bind sockets."""
    if channel in {"tcp", "http", "loopback"} or _is_loopback_or_unspecified_host(endpoint):
        return False, "cross_profile_loopback_forbidden"
    if channel not in {"shizuku-binder", "owner-app-api"}:
        return False, "unsupported_cross_profile_channel"
    return True, "ok"


def validate_developer_mode_enrollment(
    *,
    build_flavour: str,
    publishable: bool,
    developer_mode: bool,
    grant_class: str,
    ceremony_level: str,
    not_after: str | None,
    persistent_indicator: bool,
    revoked: bool,
    ignore_revoke: bool,
    now: datetime.datetime,
) -> tuple[bool, str]:
    """Validate Smaller 1 + R6 + #76 item 17 + android-shizukutendcf.md items 1–5 boundaries."""
    if build_flavour not in {"public", "contributor-dev"}:
        return False, "unknown_build_flavour"
    if build_flavour == "contributor-dev" and publishable:
        return False, "contributor_dev_build_never_publishable"
    if build_flavour == "public" and ignore_revoke:
        return False, "public_build_forbids_ignore_revoke"
    if ignore_revoke and (not developer_mode or grant_class != "ordinary"):
        return False, "ignore_revoke_scope_violation"

    parsed_not_after: datetime.datetime | None = None
    if not_after is not None:
        parsed_not_after = _parse_strict_utc_rfc3339(not_after)
        if parsed_not_after is None:
            return False, "invalid_not_after_timestamp"

    if developer_mode:
        if grant_class != "ordinary":
            return False, "r6_developer_mode_ordinary_only"
        if ceremony_level not in {"privileged", "baseline"}:
            return False, "r6_developer_mode_requires_privileged_ceremony"
        if parsed_not_after is None:
            return False, "r6_developer_mode_requires_not_after"
        if not persistent_indicator:
            return False, "smaller1_requires_persistent_indicator"

    if parsed_not_after is not None and parsed_not_after <= now:
        return False, "grant_expired"

    if revoked and not (build_flavour == "contributor-dev" and ignore_revoke):
        return False, "grant_revoked"
    return True, "allowed"


def _sample_v12_android_goal(
    *,
    target_user: str = "work",
    work_profile_owner: str = "island",
) -> dict[str, Any]:
    svc_entry: dict[str, Any] = {
        "bundle": "phone-sync",
        "command": ["/data/data/com.termux/files/usr/bin/python3", "-m", "tendcf_sync"],
        "profile": {
            "target_user": target_user,
            "work_profile_owner": work_profile_owner,
        },
        "state": "present",
        "unit": {"runit": {"enabled": True}},
        "working_dir": "/data/data/com.termux/files/home",
    }
    if target_user == "owner":
        svc_entry["run_as"] = "u0_a200"
    return {
        "domains": {
            "android-termux-services": {
                "coverage": "not-yet-migrated",
                "entries": {
                    "service": {
                        "com.tendcf.android.sync": svc_entry,
                    },
                    "unit-writer": {
                        "com.tendcf.android.*": {"state": "present", "writer": "cfengine"}
                    },
                },
            },
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        OWNER_KEY: {"role": "owner", "state": "present"},
                        COVERED_KEY: {"role": "covered-signer", "state": "present"},
                    },
                    "agent": {
                        "tendcf-agent": {
                            "sha256": AGENT_SHA,
                            "state": "present",
                            "version": "ops-v1.2.0",
                        },
                        "tendcf-validate": {
                            "sha256": VALIDATE_SHA,
                            "state": "present",
                            "version": "ops-v1.2.0",
                        },
                    },
                    "policy-tree": {
                        "tree": {"sha256": POLICY_SHA, "state": "present"}
                    },
                    "supervisor": {
                        "host": {"name": "runit", "state": "present"}
                    },
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": True,
                            "state": "present",
                            "tier": "consented",
                        }
                    },
                },
            },
        },
        "host": HOST_KEY,
        "schema_version": 12,
    }


def _sample_v12_launchd_goal() -> dict[str, Any]:
    return {
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        OWNER_KEY: {"role": "owner", "state": "present"}
                    },
                    "agent": {
                        "tendcf-validate": {
                            "sha256": VALIDATE_SHA,
                            "state": "present",
                            "version": "ops-v1.2.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {"sha256": POLICY_SHA, "state": "present"}
                    },
                    "supervisor": {
                        "host": {"name": "launchd", "state": "present"}
                    },
                    "trust-policy": {
                        "consent": {
                            "local_yes_required": True,
                            "state": "present",
                            "tier": "consented",
                        }
                    },
                },
            },
            "supervision": {
                "coverage": "comprehensive",
                "entries": {
                    "service": {
                        "com.tendcf.caddy.main": {
                            "bundle": "caddy",
                            "command": ["/opt/homebrew/bin/caddy", "run"],
                            "run_as": "caddy",
                            "state": "present",
                            "unit": {
                                "launchd": {
                                    "domain": "system",
                                    "keep_alive": True,
                                    "run_at_load": True,
                                }
                            },
                            "working_dir": "/",
                        }
                    },
                    "unit-writer": {
                        "com.tendcf.caddy.*": {"state": "present", "writer": "cfengine"}
                    },
                },
            },
        },
        "host": HOST_KEY,
        "schema_version": 12,
    }


class PrepBoundaryAndFixtureCompatibilityTests(unittest.TestCase):
    """Ensure zero schema edits in this prep PR and full compatibility with existing fixtures."""

    def test_live_schemas_remain_untouched_at_v11_and_services_v4(self) -> None:
        for schema_name in (
            "goal-file.schema.json",
            "goal-diff.schema.json",
            "approval-record.schema.json",
        ):
            doc = json.loads((REPO_ROOT / "schema" / schema_name).read_text(encoding="utf-8"))
            self.assertEqual(
                doc["properties"]["schema_version"]["const"],
                11,
                f"{schema_name} must remain at v11 in Stage 6 prep PR",
            )

        services_schema = json.loads(
            (REPO_ROOT / "schema" / "services.schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(services_schema["properties"]["contract_version"]["const"], 4)
        svc_props = services_schema["$defs"]["service"]["properties"]
        self.assertIn("android", svc_props["platform"]["enum"])
        self.assertEqual(
            svc_props["termux"]["properties"]["service_name"]["pattern"],
            "^[A-Za-z0-9._-]+$",
        )
        self.assertEqual(svc_props["termux"]["required"], ["service_name"])
        self.assertFalse(svc_props["termux"]["additionalProperties"])

    def test_existing_android_termux_services_examples_compatible(self) -> None:
        services_yml = (REPO_ROOT / "examples" / "services.yml").read_text(encoding="utf-8")
        self.assertRegex(services_yml, r"(?m)^contract_version:\s*4\s*$")
        match = re.search(
            r"(?ms)^  android-termux-services:\n(?P<body>(?:    .*\n)+)",
            services_yml,
        )
        self.assertIsNotNone(match, "examples/services.yml must preserve android-termux-services")
        assert match is not None
        block = match.group("body")
        self.assertIn("comprehensive: false", block)
        self.assertIn("opt_out_reason: not-yet-migrated", block)

        report_rows_yml = (REPO_ROOT / "examples" / "report-rows.yml").read_text(encoding="utf-8")
        self.assertIn("domain: android-termux-services", report_rows_yml)
        self.assertIn("entry: tendcf-agent", report_rows_yml)
        self.assertRegex("tendcf-agent", TERMUX_SERVICE_RE)
        self.assertRegex("android-termux-services", IDENTIFIER_RE)

    def test_runit_renderer_stub_remains_fail_closed(self) -> None:
        runit_mod = _load_module(
            "_android_contract_runit_renderer",
            REPO_ROOT / "plugins" / "supervisors" / "runit" / "renderer.py",
        )
        self.assertEqual(runit_mod.SUPERVISOR_NAME, "runit")
        self.assertFalse(runit_mod.RENDERED)
        unit_id, entry, errs = runit_mod.render_service_entry(
            {"name": "tendcf-sync", "termux": {"service_name": "tendcf-sync"}},
            bundle="phone-sync",
            where="examples/services.yml:1",
            schema_version=11,
        )
        self.assertIsNone(unit_id)
        self.assertIsNone(entry)
        self.assertEqual(len(errs), 1)
        self.assertIn("not built", errs[0])

    def test_spec_json_schema_block_matches_reference_model_constants(self) -> None:
        """Cross-check §2.2 JSON Schema block in stage6-android-v12-spec.md against Python model constants."""
        spec_text = SPEC_DOC_PATH.read_text(encoding="utf-8")
        m = re.search(r"```json\n(.*?)\n```", spec_text, re.DOTALL)
        self.assertIsNotNone(m, "stage6-android-v12-spec.md missing ```json schema block")
        assert m is not None
        parsed = json.loads(m.group(1))
        self.assertEqual(set(parsed.keys()), {"android_profile", "android_service_absent"})

        ap = parsed["android_profile"]
        self.assertEqual(set(ap["properties"]["target_user"]["enum"]), ANDROID_TARGET_USERS)
        self.assertEqual(
            set(ap["properties"]["work_profile_owner"]["enum"]), ANDROID_WORK_PROFILE_OWNERS
        )
        self.assertEqual(set(ap["required"]), {"target_user", "work_profile_owner"})
        self.assertIs(ap["additionalProperties"], False)

        absent = parsed["android_service_absent"]
        self.assertEqual(absent["properties"]["state"]["const"], "absent")
        self.assertEqual(set(absent["required"]), {"state", "profile"})
        self.assertIs(absent["additionalProperties"], False)


class V12AndroidProfileContractTests(unittest.TestCase):
    """Positive and negative cases for proposed Schema v12 Android `profile` rules."""

    def test_valid_profile_combinations_accepted(self) -> None:
        valid_pairs = (
            ("owner", "none"),
            ("private", "none"),
            ("work", "island"),
            ("work", "insular"),
        )
        for target_user, owner_app in valid_pairs:
            with self.subTest(target_user=target_user, work_profile_owner=owner_app):
                goal = _sample_v12_android_goal(
                    target_user=target_user,
                    work_profile_owner=owner_app,
                )
                self.assertEqual(validate_v12_goal_contract(goal), [])

    def test_work_profile_requires_island_or_insular(self) -> None:
        for bad_owner in ("none", "", "dhizuku", "mdm", "work", "ISLAND", "island\n", None, True):
            with self.subTest(work_profile_owner=bad_owner):
                errs = validate_v12_android_profile(
                    {"target_user": "work", "work_profile_owner": bad_owner}
                )
                self.assertTrue(errs)
                self.assertEqual(errs[0][0], "invalid_work_profile_owner")

    def test_owner_and_private_profiles_require_none_owner(self) -> None:
        for target_user in ("owner", "private"):
            for bad_owner in ("island", "insular"):
                with self.subTest(target_user=target_user, work_profile_owner=bad_owner):
                    errs = validate_v12_android_profile(
                        {"target_user": target_user, "work_profile_owner": bad_owner}
                    )
                    self.assertTrue(errs)
                    self.assertEqual(errs[0][0], "unexpected_work_profile_owner")

    def test_unknown_target_user_missing_and_bad_types_rejected(self) -> None:
        for bad_profile in (
            None,
            "owner",
            ["owner", "none"],
            {},
            {"target_user": "owner"},
            {"work_profile_owner": "none"},
            {"target_user": "guest", "work_profile_owner": "none"},
            {"target_user": "0", "work_profile_owner": "none"},
            {"target_user": 0, "work_profile_owner": "none"},
            {"target_user": "owner\n", "work_profile_owner": "none"},
            {"target_user": "OWNER", "work_profile_owner": "none"},
            {"target_user": "owner", "work_profile_owner": "none", "extra": 1},
        ):
            with self.subTest(profile=bad_profile):
                self.assertTrue(validate_v12_android_profile(bad_profile))

    def test_dpc_and_mdm_fields_explicitly_rejected(self) -> None:
        for forbidden_key in sorted(FORBIDDEN_DPC_MDM_FIELDS):
            with self.subTest(where="profile", key=forbidden_key):
                prof = {"target_user": "work", "work_profile_owner": "island", forbidden_key: True}
                errs = validate_v12_android_profile(prof)
                self.assertTrue(errs)
                self.assertEqual(errs[0][0], "forbidden_dpc_or_mdm_field")

            with self.subTest(where="service", key=forbidden_key):
                goal = _sample_v12_android_goal()
                svc = goal["domains"]["android-termux-services"]["entries"]["service"][
                    "com.tendcf.android.sync"
                ]
                svc[forbidden_key] = "com.example.dpc/.AdminReceiver"
                errs = validate_v12_goal_contract(goal)
                self.assertIn("forbidden_dpc_or_mdm_field", [code for code, _ in errs])

    def test_profile_required_on_runit_present_service(self) -> None:
        goal_missing = _sample_v12_android_goal()
        del goal_missing["domains"]["android-termux-services"]["entries"]["service"][
            "com.tendcf.android.sync"
        ]["profile"]
        errs = validate_v12_goal_contract(goal_missing)
        self.assertIn("missing_android_profile", [code for code, _ in errs])

    def test_profile_targeted_absent_tombstones_accepted_on_runit(self) -> None:
        valid_pairs = (
            ("owner", "none"),
            ("private", "none"),
            ("work", "island"),
            ("work", "insular"),
        )
        for target_user, owner_app in valid_pairs:
            tombstone = {
                "state": "absent",
                "profile": {
                    "target_user": target_user,
                    "work_profile_owner": owner_app,
                },
            }
            with self.subTest(
                mode="with_present_sibling",
                target_user=target_user,
                work_profile_owner=owner_app,
            ):
                goal = _sample_v12_android_goal()
                goal["domains"]["android-termux-services"]["entries"]["service"][
                    "com.tendcf.android.old"
                ] = copy.deepcopy(tombstone)
                self.assertEqual(validate_v12_goal_contract(goal), [])

            with self.subTest(
                mode="first_adoption_tombstone_only",
                target_user=target_user,
                work_profile_owner=owner_app,
            ):
                goal = _sample_v12_android_goal()
                goal["domains"]["android-termux-services"]["entries"]["service"] = {
                    "com.tendcf.android.old": copy.deepcopy(tombstone)
                }
                self.assertEqual(validate_v12_goal_contract(goal), [])

    def test_runit_absent_tombstone_rejects_missing_profile_stale_body_and_invalid_profile(
        self,
    ) -> None:
        # Missing profile on runit tombstone is rejected (cannot target --user N)
        for mode in ("with_present_sibling", "first_adoption_tombstone_only"):
            with self.subTest(case="missing_profile", mode=mode):
                goal = _sample_v12_android_goal()
                if mode == "first_adoption_tombstone_only":
                    goal["domains"]["android-termux-services"]["entries"]["service"] = {
                        "com.tendcf.android.old": {"state": "absent"}
                    }
                else:
                    goal["domains"]["android-termux-services"]["entries"]["service"][
                        "com.tendcf.android.old"
                    ] = {"state": "absent"}
                errs = validate_v12_goal_contract(goal)
                self.assertIn("missing_android_profile", [code for code, _ in errs])

        # Stale present-only body fields remain forbidden on profile-bearing runit tombstones
        base_goal = _sample_v12_android_goal()
        base_goal["domains"]["android-termux-services"]["entries"]["service"][
            "com.tendcf.android.old"
        ] = {
            "state": "absent",
            "profile": {"target_user": "work", "work_profile_owner": "island"},
        }
        self.assertEqual(validate_v12_goal_contract(base_goal), [])

        stale_fields: dict[str, Any] = {
            "bundle": "phone-sync",
            "command": ["/data/data/com.termux/files/usr/bin/true"],
            "run_as": "u0_a200",
            "working_dir": "/data/data/com.termux/files/home",
            "unit": {"runit": {"enabled": True}},
            "env": {"FOO": "BAR"},
        }
        for stale_key, stale_val in stale_fields.items():
            with self.subTest(case="stale_body_field", key=stale_key):
                bad_goal = copy.deepcopy(base_goal)
                bad_goal["domains"]["android-termux-services"]["entries"]["service"][
                    "com.tendcf.android.old"
                ][stale_key] = stale_val
                errs = validate_v12_goal_contract(bad_goal)
                self.assertIn("tombstone_unexpected_fields", [code for code, _ in errs])

        # Invalid profile values on runit tombstones are rejected
        bad_profiles: list[tuple[Any, str]] = [
            ({"target_user": "work", "work_profile_owner": "none"}, "invalid_work_profile_owner"),
            (
                {"target_user": "owner", "work_profile_owner": "island"},
                "unexpected_work_profile_owner",
            ),
            (
                {"target_user": "private", "work_profile_owner": "insular"},
                "unexpected_work_profile_owner",
            ),
            ({"target_user": "guest", "work_profile_owner": "none"}, "invalid_target_user"),
            ({"target_user": "work"}, "missing_profile_field"),
            ("work", "invalid_profile_type"),
            (
                {"target_user": "work", "work_profile_owner": "island", "dpc": True},
                "forbidden_dpc_or_mdm_field",
            ),
        ]
        for bad_prof, expected_code in bad_profiles:
            with self.subTest(case="invalid_tombstone_profile", profile=bad_prof):
                bad_goal = copy.deepcopy(base_goal)
                bad_goal["domains"]["android-termux-services"]["entries"]["service"][
                    "com.tendcf.android.old"
                ]["profile"] = bad_prof
                errs = validate_v12_goal_contract(bad_goal)
                self.assertIn(expected_code, [code for code, _ in errs])

        # DPC/MDM fields directly on a runit tombstone are rejected
        bad_dpc_goal = copy.deepcopy(base_goal)
        bad_dpc_goal["domains"]["android-termux-services"]["entries"]["service"][
            "com.tendcf.android.old"
        ]["android_user_id"] = 10
        errs = validate_v12_goal_contract(bad_dpc_goal)
        self.assertIn("forbidden_dpc_or_mdm_field", [code for code, _ in errs])

    def test_profile_forbidden_on_non_runit_supervisors(self) -> None:
        for sup in ("launchd", "systemd"):
            with self.subTest(supervisor=sup):
                goal = _sample_v12_launchd_goal()
                if sup == "systemd":
                    goal["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = (
                        "systemd"
                    )
                    goal["domains"]["supervision"]["entries"]["service"]["com.tendcf.caddy.main"][
                        "unit"
                    ] = {
                        "systemd": {
                            "enabled": True,
                            "restart": "on-failure",
                            "wanted_by": "multi-user.target",
                        }
                    }
                self.assertEqual(validate_v12_goal_contract(goal), [])

                # Off-Android tombstones remain single-field {"state": "absent"}
                goal_tombstone = copy.deepcopy(goal)
                goal_tombstone["domains"]["supervision"]["entries"]["service"][
                    "com.tendcf.caddy.old"
                ] = {"state": "absent"}
                self.assertEqual(validate_v12_goal_contract(goal_tombstone), [])

                # Profile forbidden on off-Android present service
                bad_present = copy.deepcopy(goal)
                bad_present["domains"]["supervision"]["entries"]["service"][
                    "com.tendcf.caddy.main"
                ]["profile"] = {
                    "target_user": "owner",
                    "work_profile_owner": "none",
                }
                errs = validate_v12_goal_contract(bad_present)
                self.assertIn("profile_forbidden_for_supervisor", [code for code, _ in errs])

                # Profile forbidden on off-Android absent tombstone
                bad_tombstone = copy.deepcopy(goal_tombstone)
                bad_tombstone["domains"]["supervision"]["entries"]["service"][
                    "com.tendcf.caddy.old"
                ]["profile"] = {
                    "target_user": "owner",
                    "work_profile_owner": "none",
                }
                errs = validate_v12_goal_contract(bad_tombstone)
                self.assertIn("profile_forbidden_for_supervisor", [code for code, _ in errs])

                # Stale body fields forbidden on off-Android absent tombstone
                bad_stale = copy.deepcopy(goal_tombstone)
                bad_stale["domains"]["supervision"]["entries"]["service"][
                    "com.tendcf.caddy.old"
                ]["bundle"] = "caddy"
                errs = validate_v12_goal_contract(bad_stale)
                self.assertIn("tombstone_unexpected_fields", [code for code, _ in errs])

    def test_nixos_forbids_service_entries_and_non_object_supervisor_coded(self) -> None:
        nixos_goal = _sample_v12_launchd_goal()
        nixos_goal["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = "nixos"
        errs = validate_v12_goal_contract(nixos_goal)
        self.assertIn("service_forbidden_on_nixos", [code for code, _ in errs])

        # NixOS goal with zero service entries is valid
        nixos_clean = copy.deepcopy(nixos_goal)
        del nixos_clean["domains"]["supervision"]["entries"]["service"]
        self.assertEqual(validate_v12_goal_contract(nixos_clean), [])

        # Non-object supervisor returns coded error (never AttributeError)
        for bad_sup in (None, "runit", [], {"host": "runit"}, {"host": {"name": 123}}):
            with self.subTest(supervisor=bad_sup):
                bad_goal = _sample_v12_android_goal()
                bad_goal["domains"]["device-trust"]["entries"]["supervisor"] = bad_sup
                errs = validate_v12_goal_contract(bad_goal)
                self.assertEqual(errs[0][0], "invalid_supervisor")

    def test_runit_interlock_requires_profile_and_off_android_forbids_it(self) -> None:
        goal = _sample_v12_android_goal(target_user="owner", work_profile_owner="none")
        goal["domains"]["android-termux-services"]["entries"]["interlock"] = {
            "wait-for-net": {
                "state": "present",
                "profile": {"target_user": "owner", "work_profile_owner": "none"},
            }
        }
        self.assertEqual(validate_v12_goal_contract(goal), [])

        missing = copy.deepcopy(goal)
        del missing["domains"]["android-termux-services"]["entries"]["interlock"]["wait-for-net"][
            "profile"
        ]
        self.assertIn("missing_android_profile", [c for c, _ in validate_v12_goal_contract(missing)])

        launchd_goal = _sample_v12_launchd_goal()
        launchd_goal["domains"]["supervision"]["entries"]["interlock"] = {
            "wait-for-net": {
                "state": "present",
                "profile": {"target_user": "owner", "work_profile_owner": "none"},
            }
        }
        self.assertIn(
            "profile_forbidden_for_supervisor",
            [c for c, _ in validate_v12_goal_contract(launchd_goal)],
        )

    def test_user0_run_as_rejected_on_non_owner_profile(self) -> None:
        for target_user, owner_app in (("work", "island"), ("private", "none")):
            with self.subTest(target_user=target_user):
                bad = _sample_v12_android_goal(
                    target_user=target_user, work_profile_owner=owner_app
                )
                bad["domains"]["android-termux-services"]["entries"]["service"][
                    "com.tendcf.android.sync"
                ]["run_as"] = "u0_a200"
                self.assertIn(
                    "inconsistent_run_as_for_profile",
                    [c for c, _ in validate_v12_goal_contract(bad)],
                )

    def test_two_step_profile_move_prevents_silent_orphaning(self) -> None:
        owner_prof = {"target_user": "owner", "work_profile_owner": "none"}
        work_prof = {"target_user": "work", "work_profile_owner": "island"}
        present_owner = {"state": "present", "profile": owner_prof}
        present_work = {"state": "present", "profile": work_prof}
        absent_owner = {"state": "absent", "profile": owner_prof}
        absent_work = {"state": "absent", "profile": work_prof}

        # Direct one-step present -> present profile change is refused
        self.assertEqual(
            validate_v12_profile_transition(present_owner, present_work),
            (False, "profile_change_requires_two_step_tombstone"),
        )
        # Replacing an absent tombstone with a different profile tombstone is refused
        self.assertEqual(
            validate_v12_profile_transition(absent_owner, absent_work),
            (False, "profile_change_requires_two_step_tombstone"),
        )
        # Step 1: present -> absent with SAME profile is allowed
        self.assertEqual(
            validate_v12_profile_transition(present_owner, absent_owner),
            (True, "ok"),
        )
        # Step 2 before Step 1 converges (e.g. old profile paused/not_kept) is refused
        self.assertEqual(
            validate_v12_profile_transition(
                absent_owner, present_work, old_tombstone_converged=False
            ),
            (False, "profile_tombstone_not_converged"),
        )
        # Step 2 AFTER Step 1 converges (kept) is allowed
        self.assertEqual(
            validate_v12_profile_transition(
                absent_owner, present_work, old_tombstone_converged=True
            ),
            (True, "ok"),
        )
        # Deleting an unconverged tombstone (baseline_entry=None) must NOT bypass anti-orphaning
        # when the authoritative §3.3 store still tracks an unconverged prior profile!
        self.assertEqual(
            validate_v12_profile_transition(
                None,
                present_work,
                prior_unconverged_profile={"target_user": "owner", "work_profile_owner": "none"},
            ),
            (False, "profile_tombstone_not_converged"),
        )

    def test_v11_user_scope_kinds_remain_forbidden_on_runit_in_v12(self) -> None:
        for darwin_kind in sorted(DARWIN_ONLY_USER_SCOPE_KINDS):
            with self.subTest(kind=darwin_kind):
                goal = _sample_v12_android_goal()
                goal["domains"]["android-termux-services"]["entries"][darwin_kind] = {
                    "/data/data/com.termux/files/home/x": {"state": "absent"}
                }
                errs = validate_v12_goal_contract(goal)
                self.assertIn("darwin_only_kind_on_non_launchd", [code for code, _ in errs])


class V12AgentIdentifierAndTrustSplitTests(unittest.TestCase):
    """Verify v12 `device-trust/agent` ids, R1 carve-out, Ed25519-only v12, and X-android-06."""

    def test_runit_requires_both_tendcf_validate_and_tendcf_agent(self) -> None:
        goal = _sample_v12_android_goal()
        self.assertEqual(validate_v12_goal_contract(goal), [])

        for missing_id in ("tendcf-validate", "tendcf-agent"):
            with self.subTest(missing_id=missing_id):
                broken = _sample_v12_android_goal()
                del broken["domains"]["device-trust"]["entries"]["agent"][missing_id]
                errs = validate_v12_goal_contract(broken)
                self.assertIn("missing_android_agent_entries", [code for code, _ in errs])

        with_unknown = _sample_v12_android_goal()
        with_unknown["domains"]["device-trust"]["entries"]["agent"]["shizuku-dpc"] = {
            "sha256": AGENT_SHA,
            "state": "present",
            "version": "ops-v1.2.0",
        }
        errs = validate_v12_goal_contract(with_unknown)
        self.assertIn("unknown_agent_id", [code for code, _ in errs])

    def test_non_android_supervisors_require_only_tendcf_validate(self) -> None:
        for sup in ("launchd", "systemd", "nixos"):
            with self.subTest(supervisor=sup):
                ok_map = {
                    "tendcf-validate": {
                        "sha256": VALIDATE_SHA,
                        "state": "present",
                        "version": "ops-v1.2.0",
                    }
                }
                self.assertEqual(validate_v12_agent_map(ok_map, supervisor=sup), [])

                legacy_only = {
                    "tendcf-agent": {
                        "sha256": AGENT_SHA,
                        "state": "present",
                        "version": "ops-v1.2.0",
                    }
                }
                errs = validate_v12_agent_map(legacy_only, supervisor=sup)
                codes = [code for code, _ in errs]
                self.assertIn("forbidden_android_agent_on_host", codes)
                self.assertIn("missing_validator_agent_entry", codes)

    def test_agent_updates_remain_on_r1_standing_grant_carveout(self) -> None:
        # Default-deny over device-trust: ONLY supervisor is grantable; unknown & v11 kinds are refused.
        for kind in (
            "agent",
            "advisor-key",
            "trust-policy",
            "policy-tree",
            "clock",
            "replay-state",
            "validator-state",
            "unknown-kind",
        ):
            with self.subTest(device_trust_kind=kind):
                ok, reason = validate_standing_grant_target_hunk("device-trust", kind)
                self.assertFalse(ok)
                self.assertEqual(reason, "r1_carveout_requires_per_change_owner")

        self.assertEqual(
            validate_standing_grant_target_hunk("device-trust", "supervisor"),
            (True, "grantable"),
        )
        # v11 R1 non-trust extensions: link-writer and live v11_contract validator-state paths remain carved out.
        self.assertEqual(
            validate_standing_grant_target_hunk("dotfiles", "link-writer"),
            (False, "r1_carveout_requires_per_change_owner"),
        )
        for live_state_path in (
            "/opt/tendcf/device-config.json",
            "/private/etc/tendcf/device-config.json",
            "/etc/tendcf/device-config.json",
            "/Users/alice/.local/state/tendcf/device-config.json",
            "/Users/alice/.local/state/fiefd/device-config.json",
        ):
            with self.subTest(state_path=live_state_path):
                self.assertEqual(
                    validate_standing_grant_target_hunk("dotfiles", "file", target_path=live_state_path),
                    (False, "r1_carveout_requires_per_change_owner"),
                )

        ok_ordinary, reason_ordinary = validate_standing_grant_target_hunk(
            "android-termux-services", "service"
        )
        self.assertTrue(ok_ordinary)
        self.assertEqual(reason_ordinary, "grantable")

    def test_v12_excludes_p256_branch_a2_sig_alg(self) -> None:
        self.assertEqual(validate_v12_sig_alg("ed25519"), (True, "ok"))
        for deferred_alg in ("ecdsa-p256", "p256", "es256", "ed25519\n", "", None):
            with self.subTest(sig_alg=deferred_alg):
                self.assertEqual(validate_v12_sig_alg(deferred_alg), (False, "unsupported_sig_alg"))

    def test_cross_profile_loopback_endpoints_rejected(self) -> None:
        self.assertEqual(
            validate_cross_profile_channel("shizuku-binder", "binder://shizukuplus/user/10"),
            (True, "ok"),
        )
        self.assertEqual(
            validate_cross_profile_channel("owner-app-api", "content://com.oasisfeng.island/api"),
            (True, "ok"),
        )
        for bad_channel, bad_ep in (
            ("tcp", "127.0.0.1:15555"),
            ("http", "http://localhost:8080"),
            ("loopback", "[::1]:15555"),
            ("shizuku-binder", "::1"),
            ("shizuku-binder", "::"),
            ("shizuku-binder", "127.0.0.1:15555"),
            ("shizuku-binder", "0.0.0.0:15555"),
            ("shizuku-binder", "127.1:15555"),
            ("shizuku-binder", "[0:0:0:0:0:0:0:1]:15555"),
            ("shizuku-binder", "[::ffff:127.0.0.1]:15555"),
            ("owner-app-api", "http://LOCALHOST/rpc"),
        ):
            with self.subTest(channel=bad_channel, endpoint=bad_ep):
                ok, reason = validate_cross_profile_channel(bad_channel, bad_ep)
                self.assertFalse(ok)
                self.assertEqual(reason, "cross_profile_loopback_forbidden")


class UnreachableProfileOutcomeTests(unittest.TestCase):
    """Unreachable profile MUST report not_kept (never silently skipped or falsely kept)."""

    def test_unreachable_profile_maps_to_not_kept_and_error_never_kept_or_na(self) -> None:
        work_profile = {"target_user": "work", "work_profile_owner": "island"}
        private_profile = {"target_user": "private", "work_profile_owner": "none"}

        for prof in (work_profile, private_profile):
            for mode in ("enforce", "audit"):
                for reason in sorted(UNREACHABLE_PROFILE_REASONS):
                    with self.subTest(profile=prof["target_user"], mode=mode, reason=reason):
                        res = map_profile_reachability_outcome(
                            profile=prof,
                            reachable=False,
                            mode=mode,
                            unreachable_reason=reason,
                        )
                        self.assertEqual(res["cfengine_outcome"], "not_kept")
                        self.assertEqual(res["report_outcome"], "error")
                        self.assertNotIn(
                            res["report_outcome"],
                            {"success", "repaired", "compliant", "n-a"},
                        )
                        self.assertFalse(res["device_convergence_complete"])

    def test_reachable_profile_and_interlock_na_remain_distinct(self) -> None:
        profile = {"target_user": "work", "work_profile_owner": "insular"}
        enforce_ok = map_profile_reachability_outcome(
            profile=profile, reachable=True, mode="enforce"
        )
        self.assertEqual(enforce_ok["cfengine_outcome"], "kept")
        self.assertEqual(enforce_ok["report_outcome"], "success")
        self.assertTrue(enforce_ok["device_convergence_complete"])

        audit_ok = map_profile_reachability_outcome(
            profile=profile, reachable=True, mode="audit"
        )
        self.assertEqual(audit_ok["cfengine_outcome"], "kept")
        self.assertEqual(audit_ok["report_outcome"], "compliant")
        self.assertTrue(audit_ok["device_convergence_complete"])

        blocked = map_profile_reachability_outcome(
            profile=profile,
            reachable=False,
            mode="enforce",
            blocked_by_interlock="tailscale-authenticated-before-lockdown",
        )
        self.assertEqual(blocked["report_outcome"], "n-a")
        self.assertEqual(
            blocked["blocked_by_interlock"], "tailscale-authenticated-before-lockdown"
        )
        self.assertFalse(blocked["device_convergence_complete"])


class MonotonicVersionAndCeilingDispatchTests(unittest.TestCase):
    """Live v11 validator ceiling refusal (`version_above_ceiling`) + monotonic D1 checks."""

    def test_live_v11_validator_refuses_v12_goal_with_version_above_ceiling(self) -> None:
        dv = _load_module("_android_contract_dv", REPO_ROOT / "tools" / "tendcf_validate.py")
        self.assertEqual(dv.MAX_SUPPORTED_GOAL_SCHEMA_VERSION, 11)

        v12_goal = _sample_v12_android_goal(target_user="work", work_profile_owner="island")
        canonical_bytes = json.dumps(
            v12_goal, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

        for ceiling in (11, None):
            with self.subTest(max_schema_version=ceiling):
                with self.assertRaises(dv.DeviceValidateError) as ctx:
                    dv.validate_device_goal_file(
                        canonical_bytes,
                        expected_host_key=HOST_KEY,
                        policy_tar_bytes=b"",
                        max_schema_version=ceiling,
                    )
                self.assertEqual(ctx.exception.code, "version_above_ceiling")
                self.assertEqual(ctx.exception.exit_code, dv.EXIT_VERSION_ABOVE_CEILING)
                self.assertEqual(ctx.exception.exit_code, 3)

    def test_monotonic_version_bump_from_v11_to_v12_and_refusals(self) -> None:
        self.assertEqual(
            validate_v12_monotonic_upgrade(
                baseline_version=11,
                proposed_version=12,
                approval_version=12,
                device_ceiling=12,
            ),
            (True, "ok"),
        )
        # v11 device ceiling refuses v12 distinctly
        self.assertEqual(
            validate_v12_monotonic_upgrade(
                baseline_version=11,
                proposed_version=12,
                approval_version=11,
                device_ceiling=11,
            ),
            (False, "version_above_ceiling"),
        )
        # D1 + PR #161 M1: reserved v10 is rejected as either baseline or proposed version
        for base_v, prop_v in ((9, 10), (10, 12), (11, 10)):
            with self.subTest(reserved_v10=(base_v, prop_v)):
                self.assertEqual(
                    validate_v12_monotonic_upgrade(
                        baseline_version=base_v,
                        proposed_version=prop_v,
                        approval_version=12,
                        device_ceiling=12,
                    ),
                    (False, "reserved_schema_version"),
                )
        # D1 + #76 item 15: downward (v12 -> v11) and equal (v11 -> v11, v12 -> v12) refused
        for base_v, prop_v in ((11, 11), (12, 11), (12, 12)):
            with self.subTest(baseline=base_v, proposed=prop_v):
                self.assertEqual(
                    validate_v12_monotonic_upgrade(
                        baseline_version=base_v,
                        proposed_version=prop_v,
                        approval_version=12,
                        device_ceiling=12,
                    ),
                    (False, "non_monotonic_version_bump"),
                )
        # Approval record floor == ceiling: v12 device refuses v11 approval record
        self.assertEqual(
            validate_v12_monotonic_upgrade(
                baseline_version=11,
                proposed_version=12,
                approval_version=11,
                device_ceiling=12,
            ),
            (False, "approval_version_mismatch"),
        )
        # Booleans never accepted as integer schema_version
        self.assertEqual(
            validate_v12_monotonic_upgrade(
                baseline_version=11,
                proposed_version=True,
                approval_version=12,
                device_ceiling=12,
            ),
            (False, "invalid_proposed_version"),
        )


class DeveloperModeAndFlavourBoundaryTests(unittest.TestCase):
    """Smaller 1 + R6 + docs/agents/android-shizukutendcf.md items 1–5."""

    FIXED_NOW = datetime.datetime(2026, 12, 19, 0, 0, 0, tzinfo=datetime.timezone.utc)

    def test_public_build_developer_mode_enforces_r6_and_honors_revoke(self) -> None:
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=True,
                revoked=False,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (True, "allowed"),
        )
        # Public build ALWAYS honors revocation
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=True,
                revoked=True,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (False, "grant_revoked"),
        )
        # Public build NEVER permits ignore-revoke override
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=True,
                revoked=True,
                ignore_revoke=True,
                now=self.FIXED_NOW,
            ),
            (False, "public_build_forbids_ignore_revoke"),
        )
        # R6: ordinary-only, >= privileged ceremony, not_after required, persistent indicator required
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="privileged",
                ceremony_level="privileged",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=True,
                revoked=False,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (False, "r6_developer_mode_ordinary_only"),
        )
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="ordinary",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=True,
                revoked=False,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (False, "r6_developer_mode_requires_privileged_ceremony"),
        )
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after=None,
                persistent_indicator=True,
                revoked=False,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (False, "r6_developer_mode_requires_not_after"),
        )
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=False,
                revoked=False,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (False, "smaller1_requires_persistent_indicator"),
        )

    def test_contributor_dev_build_never_publishable(self) -> None:
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="contributor-dev",
                publishable=False,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=True,
                revoked=True,
                ignore_revoke=True,
                now=self.FIXED_NOW,
            ),
            (True, "allowed"),
        )
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="contributor-dev",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=True,
                revoked=True,
                ignore_revoke=True,
                now=self.FIXED_NOW,
            ),
            (False, "contributor_dev_build_never_publishable"),
        )

        # Strict RFC 3339 calendar validation (#76 item 17) rejects impossible dates like Feb 30
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-02-30T23:59:59Z",
                persistent_indicator=True,
                revoked=False,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (False, "invalid_not_after_timestamp"),
        )
        # Expired not_after is refused
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="public",
                publishable=True,
                developer_mode=True,
                grant_class="ordinary",
                ceremony_level="privileged",
                not_after="2026-12-18T00:00:00Z",
                persistent_indicator=True,
                revoked=False,
                ignore_revoke=False,
                now=self.FIXED_NOW,
            ),
            (False, "grant_expired"),
        )
        # Contributor dev build ignore-revoke is narrowed strictly to developer_mode ordinary grants (C-android-03)
        self.assertEqual(
            validate_developer_mode_enrollment(
                build_flavour="contributor-dev",
                publishable=False,
                developer_mode=False,
                grant_class="baseline",
                ceremony_level="baseline",
                not_after="2026-12-31T23:59:59Z",
                persistent_indicator=False,
                revoked=True,
                ignore_revoke=True,
                now=self.FIXED_NOW,
            ),
            (False, "ignore_revoke_scope_violation"),
        )


if __name__ == "__main__":
    unittest.main()
