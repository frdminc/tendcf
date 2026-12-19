"""Hermetic Stage 14 NixOS gateway & VPS passthrough verification suite (D3/D12).

Runs cleanly under BOTH:
  - `python3 -I -S -W error -m unittest discover -s tests/passthrough -v`
    (pure-stdlib isolated mode: exercises `v11_contract`, `projector`,
    `unit_classifier`, `tuf_release`, `tendcf_validate`, `schema/goal-file.schema.json`
    structural checks, and `policy/tendcf_services.cf` NixOS guard checks)
  - `(cd compiler && uv run --locked pytest -c pyproject.toml ../tests/passthrough -v)`
    (full compiler environment: additionally executes Draft 2020-12 `jsonschema`
    validation on every positive and adversarial fixture, plus `tools/schema_lint.py`
    cross-entry / CLI validation on positive fixtures and representative adversarial
    refusals).

All synthetic topologies use RFC 2606 `.example.invalid` hostnames, RFC 5737
documentation IP addresses, and deterministic test keys only.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any

try:
    import jsonschema
    import referencing
    import referencing.jsonschema
    import rfc8785

    HAVE_SCHEMA_DEPS = True
except ImportError:  # pragma: no cover - pure-stdlib `python3 -I -S` execution
    jsonschema = None  # type: ignore[assignment]
    referencing = None  # type: ignore[assignment]
    rfc8785 = None  # type: ignore[assignment]
    HAVE_SCHEMA_DEPS = False

REQUIRE_SCHEMA_DEPS = os.environ.get("TENDCF_REQUIRE_PASSTHROUGH_SCHEMA_DEPS") == "1"


def _minimal_subprocess_env(*, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "LANG": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env

REPO = Path(__file__).resolve().parents[2]
PASSTHROUGH_DIR = REPO / "deploy" / "linux" / "passthrough"
SCHEMA_DIR = REPO / "schema"
POLICY_SERVICES = REPO / "policy" / "tendcf_services.cf"


def _load_mod(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load module {name!r} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_V11C = _load_mod("_tendcf_v11_contract", REPO / "tools" / "v11_contract.py")
_PROJ = _load_mod("_w5d_projector", REPO / "tools" / "projector.py")
_UC = _load_mod("_w5d_unit_classifier", REPO / "tools" / "unit_classifier.py")
_TUF = _load_mod("_w5d_tuf_release", REPO / "tools" / "tuf_release.py")
_DV = _load_mod("_w5d_tendcf_validate", REPO / "tools" / "tendcf_validate.py")
_SIGNER = _load_mod("_w5d_ed25519_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")

NOW = datetime.datetime(2026, 12, 18, 19, 0, 0, tzinfo=datetime.timezone.utc)

# Public-safe RFC 2606 / RFC 5737 synthetic NixOS reference topologies.
GW_HOST_ID = "gw-01.example.invalid"
GW_IPV4 = "192.0.2.10"
GW_WG_ENDPOINT = "198.51.100.1:51820"
GW_HOST_KEY = "ed25519:" + "11" * 32

VPS_HOST_ID = "vps-01.example.invalid"
VPS_IPV4 = "203.0.113.20"
VPS_HOST_KEY = "ed25519:" + "22" * 32

OWNER_ADVISOR_KEY = "ed25519:" + "33" * 32
DEFAULT_POLICY_SHA = "sha256:" + "c3" * 32
DEFAULT_AGENT_SHA = "sha256:" + "d4" * 32

NIX_ETC_STORE = "/nix/store/00000000000000000000000000000001-etc/systemd/system"
NIX_WG_UNIT_STORE = (
    "/nix/store/00000000000000000000000000000002-unit-wg-quick-wg0.service/wg-quick-wg0.service"
)
NIX_NFT_UNIT_STORE = (
    "/nix/store/00000000000000000000000000000003-unit-nftables.service/nftables.service"
)
NIX_CADDY_UNIT_STORE = (
    "/nix/store/00000000000000000000000000000004-unit-caddy.service/caddy.service"
)
NIX_RELAY_UNIT_STORE = (
    "/nix/store/00000000000000000000000000000005-unit-nats-relay.service/nats-relay.service"
)

RESERVED_EXECD_UNITS = frozenset({"tendcf-execd.service", "tendcf-execd.timer"})


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for k, _ in pairs:
        if k in seen:
            raise AssertionError(f"duplicate JSON key {k!r}")
        seen.add(k)
    return dict(pairs)


def _jcs_dumps(doc: dict[str, Any]) -> bytes:
    if rfc8785 is not None:
        return rfc8785.dumps(doc)
    return _PROJ._stdlib_jcs_dumps(doc)


def _make_nixos_goal(
    *,
    host_key: str,
    extra_unmanaged_domains: tuple[str, ...] = (),
    policy_sha: str = DEFAULT_POLICY_SHA,
    tier: str = "operator",
    local_yes_required: bool = False,
    advisor_keys: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Construct a valid Schema v11 NixOS passthrough goal-file document."""
    dt_entries: dict[str, Any] = {
        "agent": {
            "tendcf-agent": {
                "sha256": DEFAULT_AGENT_SHA,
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
            "host": {
                "name": "nixos",
                "state": "present",
            }
        },
        "trust-policy": {
            "consent": {
                "local_yes_required": local_yes_required,
                "state": "present",
                "tier": tier,
            }
        },
    }
    if advisor_keys is not None:
        dt_entries["advisor-key"] = advisor_keys

    domains: dict[str, Any] = {
        "device-trust": {
            "coverage": "comprehensive",
            "entries": dt_entries,
        },
        "supervision": {
            "coverage": "deliberately-unmanaged",
        },
    }
    for dom in extra_unmanaged_domains:
        domains[dom] = {"coverage": "deliberately-unmanaged"}

    return {
        "domains": domains,
        "host": host_key,
        "schema_version": 11,
    }


def _make_gateway_goal(*, policy_sha: str = DEFAULT_POLICY_SHA) -> dict[str, Any]:
    """Synthetic NixOS gateway (`gw-01.example.invalid`) Schema v11 goal file."""
    return _make_nixos_goal(
        host_key=GW_HOST_KEY,
        extra_unmanaged_domains=("gateway-routing", "wireguard-tunnel", "firewall-nftables"),
        policy_sha=policy_sha,
        tier="operator",
        local_yes_required=False,
        advisor_keys={OWNER_ADVISOR_KEY: {"role": "owner", "state": "present"}},
    )


def _make_vps_goal(
    *,
    policy_sha: str = DEFAULT_POLICY_SHA,
    tier: str = "operator",
    local_yes_required: bool = False,
) -> dict[str, Any]:
    """Synthetic operator-fleet NixOS VPS (`vps-01.example.invalid`) Schema v11 goal file."""
    return _make_nixos_goal(
        host_key=VPS_HOST_KEY,
        extra_unmanaged_domains=("reverse-proxy", "relay-ingress"),
        policy_sha=policy_sha,
        tier=tier,
        local_yes_required=local_yes_required,
        advisor_keys={OWNER_ADVISOR_KEY: {"role": "owner", "state": "present"}},
    )


def _make_systemd_service_entry(unit_cmd: list[str], *, bundle: str = "net") -> dict[str, Any]:
    return {
        "bundle": bundle,
        "command": unit_cmd,
        "run_as": "nobody",
        "state": "present",
        "unit": {
            "systemd": {
                "enabled": True,
                "restart": "on-failure",
                "wanted_by": "multi-user.target",
            }
        },
        "working_dir": "/",
    }


def _build_draft202012_validator() -> Any:
    """Build a local Draft 2020-12 validator for `schema/goal-file.schema.json`."""
    assert jsonschema is not None and referencing is not None
    resources: list[tuple[str, Any]] = []
    for spath in sorted(SCHEMA_DIR.glob("*.schema.json")):
        doc = json.loads(spath.read_text(encoding="utf-8"))
        res = referencing.Resource.from_contents(
            doc, default_specification=referencing.jsonschema.DRAFT202012
        )
        sid = doc.get("$id")
        if sid:
            resources.append((sid, res))
        resources.append((spath.name, res))
    registry = referencing.Registry().with_resources(resources)
    goal_schema = json.loads((SCHEMA_DIR / "goal-file.schema.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(
        goal_schema,
        registry=registry,
        format_checker=jsonschema.FormatChecker(),
    )


def _load_schema_lint() -> Any:
    return _load_mod("_w5d_schema_lint", REPO / "tools" / "schema_lint.py")


def _mk_signer(seed_byte: int) -> tuple[Any, str]:
    seed = bytes([seed_byte] * 32)
    pub = _SIGNER.public_key_from_seed(seed)
    kid = "ed25519:" + pub.hex()
    return _TUF.CallbackSigner(kid, lambda msg, s=seed: _SIGNER.sign(s, msg)), kid


def _build_policy_tar_bytes(files: dict[str, tuple[int, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        seen_dirs: set[str] = set()
        for rel in sorted(files.keys()):
            parts = rel.split("/")
            for i in range(1, len(parts)):
                drel = "/".join(parts[:i])
                if drel not in seen_dirs:
                    seen_dirs.add(drel)
                    di = tarfile.TarInfo(name=f"policy/{drel}")
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    di.uid = 0
                    di.gid = 0
                    di.mtime = 0
                    tf.addfile(di)
            mode, data = files[rel]
            fi = tarfile.TarInfo(name=f"policy/{rel}")
            fi.type = tarfile.REGTYPE
            fi.mode = mode
            fi.uid = 0
            fi.gid = 0
            fi.mtime = 0
            fi.size = len(data)
            tf.addfile(fi, io.BytesIO(data))
    return buf.getvalue()


def _base_custom(release_num: int) -> dict[str, Any]:
    return {
        "release_number": release_num,
        "site_repo": "https://example.invalid/tendcf-nixos-passthrough-test",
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
        "job_a_run_id": f"gha-w5d-{release_num}",
        "job_b_prime_run_id": f"gha-w5d-bp-{release_num}",
        "ceremony_marker_id": None,
    }


def _make_tuf_keyring() -> dict[str, Any]:
    r1, r1k = _mk_signer(41)
    r2, r2k = _mk_signer(42)
    r3, r3k = _mk_signer(43)
    ts, tsk = _mk_signer(51)
    sn, snk = _mk_signer(52)
    tg, tgk = _mk_signer(53)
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
        "root_signers": (r1, r2, r3),
        "ts": ts,
        "sn": sn,
        "tg": tg,
        "roles": roles,
        "root_v1": root_v1,
    }


def _cut_release(
    release_dir: Path,
    *,
    kr: dict[str, Any],
    release_version: int,
    policy_tar_bytes: bytes,
    host_goals: dict[str, bytes],
    previous_hwm: Any = None,
    now: datetime.datetime = NOW,
) -> Any:
    targets_dir = release_dir / "targets"
    targets_dir.mkdir(parents=True, exist_ok=True)
    _TUF.atomic_write_bytes(release_dir / "root.json", kr["root_v1"], mode=0o644)
    _TUF.atomic_write_bytes(targets_dir / "policy-tree.tar", policy_tar_bytes, mode=0o644)
    target_digests: dict[str, tuple[int, str]] = {
        "targets/policy-tree.tar": (len(policy_tar_bytes), _TUF.sha256_hex(policy_tar_bytes)),
    }
    for host_id, gbytes in host_goals.items():
        _TUF.atomic_write_bytes(targets_dir / f"{host_id}.goal.json", gbytes, mode=0o644)
        target_digests[f"targets/{host_id}.goal.json"] = (len(gbytes), _TUF.sha256_hex(gbytes))
    return _TUF.build_and_sign_tuf_release(
        trusted_root_bytes=kr["root_v1"],
        release_dir=release_dir,
        target_digests=target_digests,
        custom=_base_custom(release_version),
        release_version=release_version,
        targets_signers=(kr["tg"],),
        snapshot_signers=(kr["sn"],),
        timestamp_signers=(kr["ts"],),
        previous_hwm=previous_hwm,
        now=now,
    )


def _check_nixos_passthrough_host_declaration(decl: dict[str, Any]) -> list[str]:
    """Check the D3/D12 invariants on a synthetic NixOS host declaration."""
    errors: list[str] = []
    if decl.get("supervisor") != "nixos":
        errors.append("supervisor must be 'nixos'")
    if decl.get("supervision_coverage") != "deliberately-unmanaged":
        errors.append("supervision_coverage must be 'deliberately-unmanaged'")
    cf_mod = decl.get("services_cfengine_tendcf", {})
    if cf_mod.get("execd_enable") is not False:
        errors.append("D3 violation: services.cfengine-tendcf.execd.enable must remain false")
    if decl.get("etc_systemd_system_symlink") != "/etc/static/systemd/system":
        errors.append("NixOS /etc/systemd/system must remain a read-only static store symlink")
    declared_cf_units = set(decl.get("cfengine_actuated_units", ()))
    if declared_cf_units:
        errors.append(f"D3 violation: cfengine must not actuate any units on NixOS: {sorted(declared_cf_units)}")
    nix_units = decl.get("nixos_store_units", {})
    for unit_name, store_target in nix_units.items():
        if unit_name in RESERVED_EXECD_UNITS:
            errors.append(f"D3 violation: reserved scheduler unit {unit_name!r} must not be enabled on NixOS")
        if not isinstance(store_target, str) or not store_target.startswith("/nix/store/"):
            errors.append(f"NixOS unit {unit_name!r} must resolve into /nix/store/")
    return errors


class FakeNixOSEnv(_UC.Env):
    """Canned NixOS filesystem + systemd manager for hermetic `unit_classifier` tests."""

    def __init__(self, *, have_dpkg: bool = False, have_pacman: bool = False) -> None:
        self.have_dpkg = have_dpkg
        self.have_pacman = have_pacman
        self.pkg_manager = "auto"
        self.dpkg_admindir = None
        self.pacman_dbpath = None
        self.path = "/run/current-system/sw/bin"
        self.commands: list[list[str]] = []
        self.manager = True

        # NixOS layout: /etc/systemd/system -> /etc/static/systemd/system -> /nix/store/...-etc/systemd/system
        self.fs: dict[str, tuple[str, ...]] = {
            "/etc/systemd/system": ("link", "/etc/static/systemd/system"),
            "/etc/static/systemd/system": ("link", NIX_ETC_STORE),
            NIX_ETC_STORE: ("dir",),
        }
        self.units: dict[str, dict[str, str]] = {}
        self.files: dict[str, str] = {}
        self.owners: dict[str, list[str]] = {}
        if have_dpkg:
            self.owners["/usr/bin/dpkg-query"] = ["dpkg"]
            self.owners["/usr/bin/dpkg"] = ["dpkg"]

    def add_nixos_unit(
        self,
        unit_name: str,
        store_target: str,
        *,
        dangling: bool = False,
        ufs: str = "linked",
    ) -> None:
        etc_path = f"/etc/systemd/system/{unit_name}"
        store_etc_path = f"{NIX_ETC_STORE}/{unit_name}"
        # Keep the unit symlink only under the store etc tree so lookups from
        # /etc/systemd/system/<unit> must traverse /etc/systemd/system -> /etc/static/systemd/system -> NIX_ETC_STORE.
        self.fs[store_etc_path] = ("link", store_target)
        if not dangling:
            self.fs[store_target] = ("file",)
        self.units[unit_name] = {
            "Id": unit_name,
            "Names": unit_name,
            "LoadState": "loaded",
            "UnitFileState": ufs,
            "FragmentPath": store_target if not dangling else etc_path,
            "SourcePath": "",
            "DropInPaths": "",
            "Transient": "no",
        }
        self.files[unit_name] = ufs

    def which(self, tool: str) -> str | None:
        if tool == "dpkg-query":
            return "/usr/bin/dpkg-query" if self.have_dpkg else None
        if tool == "pacman":
            return "/usr/bin/pacman" if self.have_pacman else None
        return f"/run/current-system/sw/bin/{tool}"

    def manager_up(self) -> bool:
        return self.manager

    def _resolve_path(self, path: str, *, follow_final: bool) -> str:
        norm = os.path.normpath(path)
        if norm == "/":
            return "/"
        parts = [seg for seg in norm.split("/") if seg]
        cur = "/"
        hops = 0
        while parts:
            seg = parts.pop(0)
            if seg == ".":
                continue
            if seg == "..":
                cur = os.path.dirname(cur)
                continue
            cur = f"/{seg}" if cur == "/" else f"{cur}/{seg}"
            if parts or follow_final:
                st = self.fs.get(cur)
                if st is not None and st[0] == "link":
                    hops += 1
                    if hops > 40:
                        raise RuntimeError(f"symlink loop resolving {path!r}")
                    tgt = st[1]
                    if tgt.startswith("/"):
                        cur = "/"
                        tgt_parts = [s for s in os.path.normpath(tgt).split("/") if s]
                    else:
                        parent = os.path.dirname(cur)
                        joined = os.path.normpath(os.path.join(parent, tgt))
                        cur = "/"
                        tgt_parts = [s for s in joined.split("/") if s]
                    parts = tgt_parts + parts
        return cur

    def lstat(self, path: str) -> tuple[str, ...] | None:
        p = self._resolve_path(path, follow_final=False)
        if p in self.fs:
            return self.fs[p]
        if any(k.startswith(p + "/") for k in self.fs):
            return ("dir",)
        return None

    def listdir(self, path: str) -> list[str]:
        p = self._resolve_path(path, follow_final=True)
        return sorted({k[len(p) + 1 :].split("/")[0] for k in self.fs if k.startswith(p + "/")})

    def realpath(self, path: str) -> str:
        return self._resolve_path(path, follow_final=True)

    def run(self, argv: list[str]) -> tuple[int, str, str]:
        self.commands.append(list(argv))
        tool = os.path.basename(argv[0])
        allowed = _UC.ALLOWED_COMMANDS.get(tool)
        if allowed is None:
            raise PermissionError(f"read-only classifier refuses to run {argv!r}")
        rest = list(argv[1:])
        check_rest = tuple(rest)
        if tool == "dpkg-query" and check_rest[:1] == ("--admindir",):
            check_rest = check_rest[2:]
        if not any(check_rest[: len(prefix)] == prefix for prefix in allowed):
            raise PermissionError(f"read-only classifier refuses to run {argv!r}")
        if tool == "systemd-analyze":
            if rest != ["unit-paths"]:
                raise PermissionError(f"unexpected systemd-analyze arguments: {argv!r}")
            return 0, "/etc/systemd/system\n/run/systemd/system\n", ""
        if tool == "systemctl":
            return self._systemctl(rest)
        if tool == "dpkg-query":
            return self._dpkg(rest)
        raise AssertionError(f"unexpected command in FakeNixOSEnv: {argv!r}")

    def _systemctl(self, args: list[str]) -> tuple[int, str, str]:
        subcmd = args[0]
        if subcmd == "list-unit-files":
            return 0, "".join(f"{n:<45} {st:<10} enabled\n" for n, st in sorted(self.files.items())), ""
        if subcmd == "list-units":
            return 0, "".join(f"{n:<45} loaded active running NixOS unit\n" for n in sorted(self.units)), ""
        name = args[args.index("--") + 1] if "--" in args else args[-1]
        if subcmd == "show":
            props = self.units.get(name)
            if props is None:
                props = {
                    "Id": name,
                    "Names": name,
                    "LoadState": "not-found",
                    "UnitFileState": "",
                    "FragmentPath": "",
                    "SourcePath": "",
                    "DropInPaths": "",
                    "Transient": "no",
                }
            return 0, "".join(f"{k}={v}\n" for k, v in props.items()), ""
        if subcmd == "cat":
            props = self.units[name]
            return 0, f"# {props['FragmentPath']}\n[Unit]\nDescription=NixOS unit\n", ""
        raise AssertionError(f"unexpected systemctl subcommand: {args!r}")

    def _dpkg(self, args: list[str]) -> tuple[int, str, str]:
        assert args[0] == "-S"
        out: list[str] = []
        err: list[str] = []
        rc = 0
        for esc in args[1:]:
            p = re.sub(r"\\(.)", r"\1", esc)
            if p in self.owners:
                out.append(f"{', '.join(self.owners[p])}: {p}")
            else:
                err.append(f"dpkg-query: no path found matching pattern {esc}")
                rc = 1
        return rc, "\n".join(out) + ("\n" if out else ""), "\n".join(err) + ("\n" if err else "")


class InTreePassthroughFixtureParityTests(unittest.TestCase):
    """Group 1: In-tree `deploy/linux/passthrough/` fixture parity and zero-actuation contract."""

    def test_in_tree_goal_file_is_canonical_jcs_and_v11_nixos(self) -> None:
        goal_path = PASSTHROUGH_DIR / "goal-file.json"
        raw = goal_path.read_bytes()
        self.assertFalse(raw.endswith(b"\n"), "goal-file.json must have no trailing newline")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
        self.assertEqual(raw, _jcs_dumps(doc), "deploy/linux/passthrough/goal-file.json must be canonical JCS")
        self.assertEqual(doc["schema_version"], 11)
        self.assertEqual(
            doc["domains"]["device-trust"]["entries"]["supervisor"]["host"],
            {"name": "nixos", "state": "present"},
        )
        self.assertEqual(doc["domains"]["supervision"], {"coverage": "deliberately-unmanaged"})
        self.assertEqual(_V11C.validate_v11_goal_structure(doc), [])

    def test_in_tree_projection_matches_host_specific_byte_for_byte(self) -> None:
        goal_doc = json.loads((PASSTHROUGH_DIR / "goal-file.json").read_text(encoding="utf-8"))
        expected_bytes = (PASSTHROUGH_DIR / "host_specific.json").read_bytes()
        projected_1 = _PROJ.project(goal_doc)
        projected_2 = _PROJ.project(goal_doc)

        self.assertEqual(expected_bytes, b'{"vars":{}}')
        self.assertEqual(projected_1, expected_bytes)
        self.assertEqual(projected_2, projected_1)
        self.assertEqual(_PROJ.check_projection(projected_1, schema_version=11), [])

        parsed = json.loads(projected_1.decode("utf-8"))
        self.assertEqual(parsed, {"vars": {}})
        for forbidden_key in ("tendcf_service", "tendcf_interlock", "tendcf_file", "tendcf_symlink", "device-trust"):
            self.assertNotIn(forbidden_key, parsed["vars"])

    def test_in_tree_passthrough_passes_schema_lint_and_jsonschema(self) -> None:
        if not HAVE_SCHEMA_DEPS:
            if REQUIRE_SCHEMA_DEPS:
                self.fail("TENDCF_REQUIRE_PASSTHROUGH_SCHEMA_DEPS=1 set but jsonschema/rfc8785 unavailable")
            self.skipTest("requires jsonschema/rfc8785 (run via uv run --locked pytest)")

        goal_path = PASSTHROUGH_DIR / "goal-file.json"
        raw = goal_path.read_bytes()
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)

        validator = _build_draft202012_validator()
        self.assertEqual(list(validator.iter_errors(doc)), [])

        lint = _load_schema_lint()
        schemas, registry = lint.load_schemas()
        lint.findings.clear()
        try:
            lint.check_canonical_bytes(raw, "deploy/linux/passthrough/goal-file.json")
            loaded = {"goal-file.json": doc}
            lint.validate_loaded(loaded, schemas, registry, label_prefix="deploy/linux/passthrough/goal-file.json")
            lint.check_goal_file_cross_file(loaded, "goal-file.json")
            self.assertEqual(lint.findings, [], f"unexpected schema_lint findings: {lint.findings!r}")
        finally:
            lint.findings.clear()

        res = subprocess.run(
            [sys.executable, "-I", "-B", str(REPO / "tools" / "schema_lint.py"), "--check-goal-file", str(goal_path)],
            capture_output=True,
            text=True,
            env=_minimal_subprocess_env(),
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"schema_lint --check-goal-file failed: {res.stdout}\n{res.stderr}")


class SyntheticNixOSGatewayAndVPSTests(unittest.TestCase):
    """Group 2: Synthetic NixOS gateway & operator-fleet VPS Schema v11 passthrough fixtures."""

    def test_gateway_and_vps_goal_files_are_canonical_and_v11_valid(self) -> None:
        for role, doc in (
            (GW_HOST_ID, _make_gateway_goal()),
            (VPS_HOST_ID, _make_vps_goal()),
            (f"{VPS_HOST_ID}-consented", _make_vps_goal(tier="consented", local_yes_required=True)),
        ):
            with self.subTest(role=role):
                raw = _jcs_dumps(doc)
                self.assertFalse(raw.endswith(b"\n"))
                reparsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
                self.assertEqual(raw, _jcs_dumps(reparsed))
                self.assertEqual(_V11C.validate_v11_goal_structure(reparsed), [])
                self.assertEqual(
                    reparsed["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"],
                    "nixos",
                )
                self.assertEqual(reparsed["domains"]["supervision"], {"coverage": "deliberately-unmanaged"})
                for dname, dbody in reparsed["domains"].items():
                    if dname != "device-trust":
                        self.assertNotIn("entries", dbody)

    def test_gateway_and_vps_project_empty_and_idempotent(self) -> None:
        for role, doc in (
            (GW_HOST_ID, _make_gateway_goal()),
            (VPS_HOST_ID, _make_vps_goal()),
        ):
            with self.subTest(role=role):
                proj_1 = _PROJ.project(doc)
                proj_2 = _PROJ.project(copy.deepcopy(doc))
                self.assertEqual(proj_1, b'{"vars":{}}')
                self.assertEqual(proj_2, proj_1)
                self.assertEqual(_PROJ.check_projection(proj_1, schema_version=11), [])
                # Zero device-trust keys or digests leak into augments.
                text = proj_1.decode("utf-8")
                self.assertNotIn("ed25519:", text)
                self.assertNotIn("sha256:", text)
                self.assertNotIn("tendcf_service", text)
                self.assertNotIn("tendcf_interlock", text)

    def test_gateway_and_vps_validate_against_real_schema_and_schema_lint(self) -> None:
        if not HAVE_SCHEMA_DEPS:
            if REQUIRE_SCHEMA_DEPS:
                self.fail("TENDCF_REQUIRE_PASSTHROUGH_SCHEMA_DEPS=1 set but jsonschema/rfc8785 unavailable")
            self.skipTest("requires jsonschema/rfc8785 (run via uv run --locked pytest)")

        validator = _build_draft202012_validator()
        lint_script = REPO / "tools" / "schema_lint.py"
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            for fname, doc in (
                ("gw-01.example.invalid.goal.json", _make_gateway_goal()),
                ("vps-01.example.invalid.goal.json", _make_vps_goal()),
                (
                    "vps-01-consented.example.invalid.goal.json",
                    _make_vps_goal(tier="consented", local_yes_required=True),
                ),
            ):
                with self.subTest(fixture=fname):
                    self.assertEqual(list(validator.iter_errors(doc)), [])
                    p = tdp / fname
                    p.write_bytes(_jcs_dumps(doc))
                    res = subprocess.run(
                        [sys.executable, "-I", "-B", str(lint_script), "--check-goal-file", str(p)],
                        capture_output=True,
                        text=True,
                        env=_minimal_subprocess_env(),
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, f"{fname}: {res.stdout}\n{res.stderr}")

    def test_schema_document_declares_nixos_passthrough_allof_contract(self) -> None:
        """Pure-stdlib verification of `schema/goal-file.schema.json` NixOS allOf[0] & Q7 writer rules."""
        schema_doc = json.loads((SCHEMA_DIR / "goal-file.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema_doc["properties"]["schema_version"]["const"], 11)

        nixos_rule = schema_doc["allOf"][0]
        if_sup = (
            nixos_rule["if"]["properties"]["domains"]["properties"]["device-trust"]["properties"]["entries"][
                "properties"
            ]["supervisor"]["properties"]["host"]["properties"]["name"]["const"]
        )
        self.assertEqual(if_sup, "nixos")

        then_doms = nixos_rule["then"]["properties"]["domains"]
        self.assertEqual(then_doms["required"], ["supervision"])
        self.assertEqual(
            then_doms["properties"]["supervision"]["properties"]["coverage"]["const"],
            "deliberately-unmanaged",
        )
        self.assertIs(then_doms["properties"]["supervision"]["properties"]["entries"], False)

        forbidden_kinds = then_doms["additionalProperties"]["properties"]["entries"]["properties"]
        expected_forbidden = {
            "service",
            "interlock",
            "unit-writer",
            "unit-package",
            "artifact-tree",
            "file",
            "symlink",
            "link-writer",
        }
        self.assertEqual(set(forbidden_kinds.keys()), expected_forbidden)
        for kind in expected_forbidden:
            self.assertIs(forbidden_kinds[kind], False, f"expected {kind!r} forbidden on nixos")

        # Schema v4 Q7: retired `nixos` writer is NOT in the unit-writer enum.
        writer_enum = schema_doc["$defs"]["unit_writer_entry"]["properties"]["writer"]["enum"]
        self.assertNotIn("nixos", writer_enum)


class AdversarialRefusalAndNonMutationTests(unittest.TestCase):
    """Group 3: Adversarial refusal, NixOS unit-classifier safety, D3 cf-execd OFF, & device validator."""

    def _assert_valid_under_supervisor(
        self,
        doc: dict[str, Any],
        supervisor: str,
        *,
        label: str,
    ) -> None:
        """Prove a negative NixOS fixture has zero unrelated schema/contract errors under a control supervisor."""
        ctrl = copy.deepcopy(doc)
        ctrl["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = supervisor
        ctrl_errs = _V11C.validate_v11_goal_structure(ctrl)
        self.assertEqual(
            ctrl_errs,
            [],
            f"{label}: control fixture under supervisor={supervisor!r} must be valid, got {ctrl_errs!r}",
        )
        if HAVE_SCHEMA_DEPS:
            validator = _build_draft202012_validator()
            schema_errs = [
                (tuple(str(p) for p in e.absolute_path), e.message)
                for e in validator.iter_errors(ctrl)
            ]
            self.assertEqual(
                schema_errs,
                [],
                f"{label}: control fixture under supervisor={supervisor!r} failed Draft 2020-12: {schema_errs!r}",
            )

    def _assert_rejected_by_all_validators(
        self,
        bad_doc: dict[str, Any],
        *,
        label: str,
        expected_codes: set[str],
        expected_schema_paths: tuple[tuple[str, ...], ...] = (),
        require_nixos_allof: bool = True,
        check_schema_lint_cli: bool = False,
    ) -> None:
        errs = _V11C.validate_v11_goal_structure(bad_doc)
        actual_codes = {code for code, _ in errs}
        self.assertEqual(
            actual_codes,
            expected_codes,
            f"{label}: expected exact v11_contract codes {sorted(expected_codes)}, got {errs!r}",
        )
        with self.assertRaises(_PROJ.ProjectionRefused, msg=f"{label}: expected ProjectionRefused") as cm_proj:
            _PROJ.project(bad_doc)
        proj_msg = str(cm_proj.exception)
        for code in expected_codes:
            self.assertIn(
                code,
                proj_msg,
                f"{label}: expected projector refusal reason to include {code!r}, got {proj_msg!r}",
            )
        if HAVE_SCHEMA_DEPS:
            validator = _build_draft202012_validator()
            schema_errs = list(validator.iter_errors(bad_doc))
            self.assertTrue(schema_errs, f"{label}: expected Draft 2020-12 schema refusal")
            if require_nixos_allof:
                self.assertTrue(
                    any(tuple(err.absolute_schema_path)[:3] == ("allOf", 0, "then") for err in schema_errs),
                    f"{label}: expected Draft 2020-12 refusal from nixos allOf[0], got "
                    f"{[tuple(err.absolute_schema_path) for err in schema_errs]!r}",
                )
            if expected_schema_paths:
                actual_paths = [tuple(str(p) for p in err.absolute_path) for err in schema_errs]
                for expected_path in expected_schema_paths:
                    self.assertIn(
                        expected_path,
                        actual_paths,
                        f"{label}: expected Draft 2020-12 error at path {expected_path!r}, got {actual_paths!r}",
                    )
            if check_schema_lint_cli:
                with tempfile.TemporaryDirectory() as td:
                    bad_path = Path(td) / f"{label}.goal.json"
                    bad_path.write_bytes(_jcs_dumps(bad_doc))
                    res = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-B",
                            str(REPO / "tools" / "schema_lint.py"),
                            "--check-goal-file",
                            str(bad_path),
                        ],
                        capture_output=True,
                        text=True,
                        env=_minimal_subprocess_env(),
                        check=False,
                    )
                    self.assertNotEqual(
                        res.returncode,
                        0,
                        f"{label}: expected schema_lint.py --check-goal-file refusal, got rc=0",
                    )

    def test_refuse_service_and_interlock_on_nixos_passthrough(self) -> None:
        # 1. Present systemd service smuggled into sibling domain (`gateway-routing`) while
        #    `supervision` remains valid `deliberately-unmanaged` (isolates `nixos_forbids_unit_kind`).
        gw_svc = _make_gateway_goal()
        gw_svc["domains"]["gateway-routing"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "service": {
                    "wg-quick-wg0.service": _make_systemd_service_entry(["/usr/bin/wg", "show"]),
                }
            },
        }
        self._assert_valid_under_supervisor(gw_svc, "systemd", label="gateway-present-systemd-service")
        self._assert_rejected_by_all_validators(
            gw_svc,
            label="gateway-present-systemd-service",
            expected_codes={"nixos_forbids_unit_kind"},
            expected_schema_paths=(("domains", "gateway-routing", "entries"),),
            check_schema_lint_cli=True,
        )

        # 2. Tombstone targeting a NixOS unit in sibling domain (`reverse-proxy`) while `supervision` stays valid.
        vps_tomb = _make_vps_goal()
        vps_tomb["domains"]["reverse-proxy"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "service": {
                    "caddy.service": {"state": "absent"},
                }
            },
        }
        self._assert_valid_under_supervisor(vps_tomb, "systemd", label="vps-tombstone-systemd-unit")
        self._assert_rejected_by_all_validators(
            vps_tomb,
            label="vps-tombstone-systemd-unit",
            expected_codes={"nixos_forbids_unit_kind"},
            expected_schema_paths=(("domains", "reverse-proxy", "entries"),),
        )

        # 3. Non-systemd (`launchd`) service smuggled into sibling domain (`gateway-routing`) on NixOS host.
        gw_launchd = _make_gateway_goal()
        gw_launchd["domains"]["gateway-routing"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "service": {
                    "org.example.gw.agent": {
                        "bundle": "net",
                        "command": ["/usr/bin/true"],
                        "run_as": "nobody",
                        "state": "present",
                        "unit": {"launchd": {"domain": "system", "keep_alive": True, "run_at_load": True}},
                        "working_dir": "/",
                    }
                }
            },
        }
        self._assert_valid_under_supervisor(gw_launchd, "launchd", label="gateway-launchd-unit-smuggle")
        self._assert_rejected_by_all_validators(
            gw_launchd,
            label="gateway-launchd-unit-smuggle",
            expected_codes={"nixos_forbids_unit_kind"},
            expected_schema_paths=(("domains", "gateway-routing", "entries"),),
        )

        # 4. Otherwise-valid interlock smuggled into sibling domain (`gateway-routing`) on NixOS host.
        gw_interlock = _make_gateway_goal()
        gw_interlock["domains"]["gateway-routing"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "interlock": {
                    "nft-check": {
                        "blocks": "enclosing-bundle",
                        "bundle": "net",
                        "defines_class": "nft_ok",
                        "pre_action": {
                            "command": ["/usr/sbin/nft", "-c", "-f", "/etc/nftables.conf"],
                            "expect_exit": 0,
                            "timeout_seconds": 30,
                        },
                        "report": True,
                        "state": "present",
                    }
                }
            },
        }
        self._assert_valid_under_supervisor(gw_interlock, "systemd", label="gateway-interlock-in-sibling-domain")
        self._assert_rejected_by_all_validators(
            gw_interlock,
            label="gateway-interlock-in-sibling-domain",
            expected_codes={"nixos_forbids_unit_kind"},
            expected_schema_paths=(("domains", "gateway-routing", "entries"),),
            check_schema_lint_cli=True,
        )

        # 5. Service smuggled into sibling domain (`reverse-proxy`) on VPS while `supervision` stays valid.
        vps_sibling = _make_vps_goal()
        vps_sibling["domains"]["reverse-proxy"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "service": {
                    "caddy.service": _make_systemd_service_entry(["/usr/bin/caddy", "run"]),
                }
            },
        }
        self._assert_valid_under_supervisor(vps_sibling, "systemd", label="vps-service-in-sibling-domain")
        self._assert_rejected_by_all_validators(
            vps_sibling,
            label="vps-service-in-sibling-domain",
            expected_codes={"nixos_forbids_unit_kind"},
            expected_schema_paths=(("domains", "reverse-proxy", "entries"),),
        )

        # 6. Combined violation: comprehensive `supervision` carrying a service entry triggers both guards.
        gw_combined = _make_gateway_goal()
        gw_combined["domains"]["supervision"] = {
            "coverage": "comprehensive",
            "entries": {
                "service": {
                    "wg-quick-wg0.service": _make_systemd_service_entry(["/usr/bin/wg", "show"]),
                }
            },
        }
        self._assert_valid_under_supervisor(gw_combined, "systemd", label="gateway-supervision-service-combined")
        self._assert_rejected_by_all_validators(
            gw_combined,
            label="gateway-supervision-service-combined",
            expected_codes={"nixos_supervision_invalid", "nixos_forbids_unit_kind"},
            expected_schema_paths=(
                ("domains", "supervision", "coverage"),
                ("domains", "supervision"),
            ),
        )

    def test_refuse_unit_writer_unit_package_and_v11_user_kinds_on_nixos(self) -> None:
        # 1. Otherwise-valid `unit-writer` (`cfengine`) on nixos
        gw_uw_cf = _make_gateway_goal()
        gw_uw_cf["domains"]["wireguard-tunnel"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "unit-writer": {
                    "wg-quick-wg0.service": {"state": "present", "writer": "cfengine"},
                }
            },
        }
        self._assert_valid_under_supervisor(gw_uw_cf, "systemd", label="nixos-unit-writer-cfengine")
        self._assert_rejected_by_all_validators(
            gw_uw_cf,
            label="nixos-unit-writer-cfengine",
            expected_codes={"nixos_forbids_unit_kind"},
            expected_schema_paths=(("domains", "wireguard-tunnel", "entries"),),
        )

        # 2. `unit-writer` with retired `writer: "nixos"` (Q7) on nixos
        gw_uw_nix = _make_gateway_goal()
        gw_uw_nix["domains"]["wireguard-tunnel"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "unit-writer": {
                    "wg-quick-wg0.service": {"state": "present", "writer": "nixos"},
                }
            },
        }
        self._assert_rejected_by_all_validators(
            gw_uw_nix,
            label="nixos-retired-writer-nixos",
            expected_codes={"nixos_forbids_unit_kind", "invalid_unit_writer_entry"},
            expected_schema_paths=(
                ("domains", "wireguard-tunnel", "entries"),
                ("domains", "wireguard-tunnel", "entries", "unit-writer", "wg-quick-wg0.service", "writer"),
            ),
        )

        # 3. Retired `writer: "nixos"` even on a `systemd` host must be rejected (Q7)
        sysd_bad_writer = _make_vps_goal()
        sysd_bad_writer["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = "systemd"
        sysd_bad_writer["domains"]["supervision"] = {
            "coverage": "comprehensive",
            "entries": {
                "unit-writer": {
                    "caddy.service": {"state": "present", "writer": "nixos"},
                }
            },
        }
        self._assert_rejected_by_all_validators(
            sysd_bad_writer,
            label="systemd-retired-writer-nixos",
            expected_codes={"invalid_unit_writer_entry"},
            expected_schema_paths=(
                ("domains", "supervision", "entries", "unit-writer", "caddy.service", "writer"),
            ),
            require_nixos_allof=False,
        )

        # 4. Otherwise-valid `unit-package` (`writer: "dpkg"`) on nixos
        vps_upkg = _make_vps_goal()
        vps_upkg["domains"]["reverse-proxy"] = {
            "coverage": "not-yet-migrated",
            "entries": {
                "unit-package": {
                    "caddy": {"state": "present", "writer": "dpkg"},
                }
            },
        }
        self._assert_valid_under_supervisor(vps_upkg, "systemd", label="nixos-unit-package")
        self._assert_rejected_by_all_validators(
            vps_upkg,
            label="nixos-unit-package",
            expected_codes={"nixos_forbids_unit_kind", "unit_package_requires_systemd"},
            expected_schema_paths=(("domains", "reverse-proxy", "entries"),),
        )

        # 5. Otherwise-valid Schema v11 user-scope kinds (`file`, `symlink`, `artifact-tree`, `link-writer`) on nixos.
        #    Each case is validated as a zero-error control under `supervisor: "launchd"`.
        v11_cases: tuple[tuple[str, dict[str, Any]], ...] = (
            ("file", {"file": {"/home/operator/.profile": {"state": "absent"}}}),
            ("symlink", {"symlink": {"/home/operator/.bashrc": {"state": "absent"}}}),
            (
                "artifact-tree",
                {
                    "artifact-tree": {
                        "gw-tree": {
                            "file_count": 1,
                            "sha256": "sha256:" + "ab" * 32,
                            "state": "present",
                            "total_bytes": 512,
                        }
                    },
                    "symlink": {
                        "/home/operator/.config/gw": {
                            "bundle": "net",
                            "conflict_policy": "refuse",
                            "group": "staff",
                            "owner": "operator",
                            "state": "present",
                            "target": {"relpath": "gw.conf", "tree": "gw-tree"},
                        }
                    },
                },
            ),
            (
                "link-writer",
                {"link-writer": {"/home/operator/.config/nix*": {"state": "present", "writer": "third-party"}}},
            ),
        )
        for kind_label, entries_map in v11_cases:
            bad_v11 = _make_gateway_goal()
            bad_v11["domains"]["gateway-routing"] = {
                "coverage": "not-yet-migrated",
                "entries": entries_map,
            }
            self._assert_valid_under_supervisor(bad_v11, "launchd", label=f"nixos-forbids-v11-{kind_label}")
            self._assert_rejected_by_all_validators(
                bad_v11,
                label=f"nixos-forbids-v11-{kind_label}",
                expected_codes={"v11_non_launchd_kind"},
                expected_schema_paths=(("domains", "gateway-routing", "entries"),),
            )

    def test_refuse_supervision_coverage_drift_or_omission_on_nixos(self) -> None:
        for cov in ("comprehensive", "not-yet-migrated"):
            doc = _make_gateway_goal()
            doc["domains"]["supervision"] = {"coverage": cov}
            self._assert_valid_under_supervisor(doc, "systemd", label=f"nixos-supervision-coverage-{cov}")
            self._assert_rejected_by_all_validators(
                doc,
                label=f"nixos-supervision-coverage-{cov}",
                expected_codes={"nixos_supervision_invalid"},
                expected_schema_paths=(("domains", "supervision", "coverage"),),
            )

        omitted = _make_vps_goal()
        del omitted["domains"]["supervision"]
        self._assert_valid_under_supervisor(omitted, "systemd", label="nixos-supervision-omitted")
        self._assert_rejected_by_all_validators(
            omitted,
            label="nixos-supervision-omitted",
            expected_codes={"nixos_supervision_invalid"},
            expected_schema_paths=(("domains",),),
        )

    def test_unit_classifier_gates_off_nixos_passthrough_with_zero_subprocesses(self) -> None:
        env = FakeNixOSEnv(have_dpkg=False, have_pacman=False)
        env.add_nixos_unit("wg-quick-wg0.service", NIX_WG_UNIT_STORE)
        env.add_nixos_unit("nftables.service", NIX_NFT_UNIT_STORE)
        env.add_nixos_unit("caddy.service", NIX_CADDY_UNIT_STORE)
        env.add_nixos_unit("nats-relay.service", NIX_RELAY_UNIT_STORE)

        in_tree = json.loads((PASSTHROUGH_DIR / "goal-file.json").read_text(encoding="utf-8"))
        forged_comp = _make_gateway_goal()
        forged_comp["domains"]["supervision"] = {"coverage": "comprehensive"}

        for label, doc, expected_reason in (
            ("in-tree-passthrough", in_tree, "supervision.coverage is not comprehensive"),
            ("synthetic-gateway", _make_gateway_goal(), "supervision.coverage is not comprehensive"),
            ("synthetic-vps", _make_vps_goal(), "supervision.coverage is not comprehensive"),
            ("forged-comprehensive-on-nixos", forged_comp, "supervisor is not systemd"),
        ):
            with self.subTest(case=label):
                env.commands.clear()
                claims = _UC.load_claims(doc)
                self.assertEqual(claims.gate, "not-run")
                self.assertEqual(claims.gate_reason, expected_reason)
                result = _UC.classify(env, claims)
                self.assertEqual(result["summary"]["extra_scan"], "not-run")
                self.assertEqual(result["units"], [])
                self.assertEqual(env.commands, [], f"{label} must invoke zero host subprocesses")
                for count_key in ("extra_entries", "two_writers", "unmet_absence"):
                    self.assertNotIn(count_key, result["summary"])

    def test_unit_classifier_fails_closed_on_nixos_host_without_dpkg_or_pacman(self) -> None:
        """Even if a caller bypasses schema with forged `systemd` claims, a NixOS host fails closed."""
        env = FakeNixOSEnv(have_dpkg=False, have_pacman=False)
        env.add_nixos_unit("wg-quick-wg0.service", NIX_WG_UNIT_STORE)
        env.add_nixos_unit("caddy.service", NIX_CADDY_UNIT_STORE)

        forged_systemd_claims = _UC.load_claims(
            {
                "domains": {
                    "device-trust": {
                        "coverage": "comprehensive",
                        "entries": {"supervisor": {"host": {"name": "systemd", "state": "present"}}},
                    },
                    "supervision": {"coverage": "comprehensive"},
                }
            }
        )
        self.assertEqual(forged_systemd_claims.gate, "run")
        result = _UC.classify(env, forged_systemd_claims)
        self.assertEqual(result["summary"]["extra_scan"], "incomplete")
        self.assertEqual(result["units"], [])
        self.assertTrue(
            any("neither dpkg-query nor pacman" in msg for msg in result["incomplete"]),
            f"expected fail-closed package-manager diagnostic, got {result['incomplete']!r}",
        )
        for count_key in ("extra_entries", "two_writers", "unmet_absence"):
            self.assertNotIn(count_key, result["summary"])

    def _assert_commands_match_allowlist(self, commands: list[list[str]], *, label: str) -> None:
        self.assertTrue(commands, f"{label}: expected at least one classifier command")
        for cmd in commands:
            tool = os.path.basename(cmd[0])
            allowed = _UC.ALLOWED_COMMANDS.get(tool)
            self.assertIsNotNone(allowed, f"{label}: disallowed tool in {cmd!r}")
            rest = tuple(cmd[1:])
            if tool == "dpkg-query" and rest[:1] == ("--admindir",):
                rest = rest[2:]
            assert allowed is not None
            self.assertTrue(
                any(rest[: len(prefix)] == prefix for prefix in allowed),
                f"{label}: command vector {cmd!r} violated ALLOWED_COMMANDS",
            )
            if tool == "systemd-analyze":
                self.assertEqual(cmd[1:], ["unit-paths"], f"{label}: unexpected systemd-analyze vector {cmd!r}")

    def test_unit_classifier_traces_nixos_store_symlinks_read_only_and_refuses_mutation(self) -> None:
        """Verify symlink chain tracing into `/nix/store`, writer verdicts, and strict read-only `Env.run`."""
        env = FakeNixOSEnv(have_dpkg=True, have_pacman=False)
        env.add_nixos_unit("wg-quick-wg0.service", NIX_WG_UNIT_STORE)
        env.add_nixos_unit("caddy.service", NIX_CADDY_UNIT_STORE)

        # 1. Symlink resolution traces through /etc/systemd/system -> /etc/static/systemd/system -> NIX_ETC_STORE
        #    while canon_path keeps the final unit-name component unresolved (matching production unit_classifier.py).
        final_wg, devnull_wg, problem_wg = _UC.link_final(env, "/etc/systemd/system/wg-quick-wg0.service")
        self.assertEqual(final_wg, NIX_WG_UNIT_STORE)
        self.assertFalse(devnull_wg)
        self.assertIsNone(problem_wg)
        self.assertEqual(
            _UC.canon_path(env, "/etc/systemd/system/wg-quick-wg0.service"),
            f"{NIX_ETC_STORE}/wg-quick-wg0.service",
        )
        # Prove parent symlinks are actually traversed rather than bypassed by a direct shortcut.
        broken_parent_env = FakeNixOSEnv(have_dpkg=True, have_pacman=False)
        broken_parent_env.add_nixos_unit("wg-quick-wg0.service", NIX_WG_UNIT_STORE)
        broken_parent_env.fs["/etc/static/systemd/system"] = ("link", "/nix/store/wrong-etc/systemd/system")
        broken_final, _, broken_problem = _UC.link_final(
            broken_parent_env, "/etc/systemd/system/wg-quick-wg0.service"
        )
        self.assertIsNone(broken_final)
        self.assertIsNotNone(broken_problem)
        self.assertEqual(
            _UC.canon_path(broken_parent_env, "/etc/systemd/system/wg-quick-wg0.service"),
            "/nix/store/wrong-etc/systemd/system/wg-quick-wg0.service",
        )

        # 2. Explicit non-cfengine writer claims classify NixOS store units as external-writer-owned (`clean`).
        ext_claims = _UC.load_claims(
            {
                "domains": {
                    "device-trust": {
                        "coverage": "comprehensive",
                        "entries": {"supervisor": {"host": {"name": "systemd", "state": "present"}}},
                    },
                    "supervision": {
                        "coverage": "comprehensive",
                        "entries": {
                            "unit-writer": {
                                "wg-quick-wg0.service": {"state": "present", "writer": "third-party"},
                                "caddy.service": {"state": "present", "writer": "third-party"},
                            }
                        },
                    },
                }
            }
        )
        env.commands.clear()
        res_ext = _UC.classify(env, ext_claims)
        self.assertEqual(res_ext["summary"]["extra_scan"], "complete")
        self.assertEqual(res_ext["summary"]["extra_entries"], 0)
        self.assertEqual(res_ext["summary"]["two_writers"], 0)
        self.assertEqual(res_ext["summary"]["unmet_absence"], 0)
        by_id = {u["id"]: u for u in res_ext["units"]}
        self.assertEqual(by_id["wg-quick-wg0.service"]["verdict"], "clean")
        self.assertEqual(by_id["caddy.service"]["verdict"], "clean")
        wg_targets = [a["path"] for a in by_id["wg-quick-wg0.service"]["artifacts"]]
        self.assertIn(NIX_WG_UNIT_STORE, wg_targets)
        self.assertIn(f"{NIX_ETC_STORE}/wg-quick-wg0.service", wg_targets)
        self._assert_commands_match_allowlist(env.commands, label="external-hybrid-scan")

        # 3. Hostile cfengine unit-writer claim + tombstone over a NixOS /nix/store unit -> flagged `unmet-absence`
        # (and never `clean`), while zero mutating commands are ever executed.
        hostile_claims = _UC.load_claims(
            {
                "domains": {
                    "device-trust": {
                        "coverage": "comprehensive",
                        "entries": {"supervisor": {"host": {"name": "systemd", "state": "present"}}},
                    },
                    "supervision": {
                        "coverage": "comprehensive",
                        "entries": {
                            "service": {
                                "wg-quick-wg0.service": {"state": "absent"},
                            },
                            "unit-writer": {
                                "wg-quick-wg0.service": {"state": "present", "writer": "cfengine"},
                                "caddy.service": {"state": "present", "writer": "cfengine"},
                            },
                        },
                    },
                }
            }
        )
        env.commands.clear()
        res_hostile = _UC.classify(env, hostile_claims)
        self.assertEqual(res_hostile["summary"]["extra_scan"], "complete")
        hostile_by_id = {u["id"]: u for u in res_hostile["units"]}
        self.assertEqual(hostile_by_id["wg-quick-wg0.service"]["verdict"], "unmet-absence")
        self.assertEqual(hostile_by_id["caddy.service"]["verdict"], "extra")
        self.assertEqual(res_hostile["summary"]["unmet_absence"], 1)
        self.assertEqual(res_hostile["summary"]["extra_entries"], 1)
        self._assert_commands_match_allowlist(env.commands, label="hostile-hybrid-scan")

        # 4. Dangling /nix/store unit symlink fails closed to `incomplete`.
        dangling_env = FakeNixOSEnv(have_dpkg=True, have_pacman=False)
        dangling_env.add_nixos_unit(
            "wg-quick-wg0.service",
            "/nix/store/ffffffffffffffffffffffffffffffff-missing/wg-quick-wg0.service",
            dangling=True,
        )
        res_dangling = _UC.classify(dangling_env, ext_claims)
        self.assertEqual(res_dangling["summary"]["extra_scan"], "incomplete")
        self.assertEqual(res_dangling["units"][0]["verdict"], "incomplete")
        self._assert_commands_match_allowlist(dangling_env.commands, label="dangling-hybrid-scan")

        # 5. Real `uc.Env.run` hard-refuses every mutating or malformed command before spawning.
        real_env = _UC.Env(path="")
        for forbidden_argv in (
            ["systemctl", "stop", "wg-quick-wg0.service"],
            ["systemctl", "disable", "--now", "caddy.service"],
            ["systemctl", "mask", "nftables.service"],
            ["systemd-analyze", "unit-path"],
            ["rm", "-f", "/etc/systemd/system/wg-quick-wg0.service"],
        ):
            with self.subTest(argv=forbidden_argv):
                with self.assertRaises(PermissionError):
                    real_env.run(forbidden_argv)

    def test_cf_execd_disabled_invariant_and_policy_nixos_refusal_guards(self) -> None:
        gw_decl = {
            "hostname": GW_HOST_ID,
            "ipv4": GW_IPV4,
            "wg_endpoint": GW_WG_ENDPOINT,
            "supervisor": "nixos",
            "supervision_coverage": "deliberately-unmanaged",
            "etc_systemd_system_symlink": "/etc/static/systemd/system",
            "services_cfengine_tendcf": {"enable": True, "execd_enable": False},
            "cfengine_actuated_units": [],
            "nixos_store_units": {
                "wg-quick-wg0.service": NIX_WG_UNIT_STORE,
                "nftables.service": NIX_NFT_UNIT_STORE,
            },
        }
        vps_decl = {
            "hostname": VPS_HOST_ID,
            "ipv4": VPS_IPV4,
            "supervisor": "nixos",
            "supervision_coverage": "deliberately-unmanaged",
            "etc_systemd_system_symlink": "/etc/static/systemd/system",
            "services_cfengine_tendcf": {"enable": True, "execd_enable": False},
            "cfengine_actuated_units": [],
            "nixos_store_units": {
                "caddy.service": NIX_CADDY_UNIT_STORE,
                "nats-relay.service": NIX_RELAY_UNIT_STORE,
            },
        }
        self.assertEqual(_check_nixos_passthrough_host_declaration(gw_decl), [])
        self.assertEqual(_check_nixos_passthrough_host_declaration(vps_decl), [])

        # Negative D3 checks: enabling cf-execd, actuating a unit, or declaring tendcf-execd.service fails.
        bad_execd = copy.deepcopy(gw_decl)
        bad_execd["services_cfengine_tendcf"]["execd_enable"] = True
        self.assertTrue(
            any("execd.enable" in e for e in _check_nixos_passthrough_host_declaration(bad_execd))
        )

        bad_actuate = copy.deepcopy(vps_decl)
        bad_actuate["cfengine_actuated_units"] = ["caddy.service"]
        self.assertTrue(
            any("must not actuate" in e for e in _check_nixos_passthrough_host_declaration(bad_actuate))
        )

        bad_sched_unit = copy.deepcopy(vps_decl)
        bad_sched_unit["nixos_store_units"]["tendcf-execd.service"] = (
            "/nix/store/00000000000000000000000000000009-unit/tendcf-execd.service"
        )
        self.assertTrue(
            any("tendcf-execd.service" in e for e in _check_nixos_passthrough_host_declaration(bad_sched_unit))
        )

        # Read-only check that policy/tendcf_services.cf retains the NixOS symlink-directory guards.
        policy_text = POLICY_SERVICES.read_text(encoding="utf-8")
        for required_token in (
            '"tendcf_systemd_units_writable"',
            'expression => "tendcf_systemd_units_dir.!tendcf_systemd_units_link";',
            '"tendcf_systemd_units_elsewhere"',
            '"tendcf_svc_tombstone_elsewhere__$(service_canon[$(service_ids)])"',
            "(supervisor nixos), not by cfengine",
            "tombstone not actuated: /etc/systemd/system is not a writable directory",
        ):
            self.assertIn(required_token, policy_text)

    def test_tendcf_validate_verify_and_dry_run_on_signed_nixos_passthrough_release(self) -> None:
        """Signed TUF NixOS release verifies cleanly under `verify`, `apply --dry-run`, & scratch `apply`."""
        kr = _make_tuf_keyring()
        pol_bytes = _build_policy_tar_bytes(
            {
                "promises.cf": (0o644, b'body common control { bundlesequence => { "tendcf_services" }; }\n'),
                "tendcf_services.cf": (0o644, b"# synthetic passthrough test policy\n"),
            }
        )
        pol_sha = "sha256:" + hashlib.sha256(pol_bytes).hexdigest()

        gw_goal_bytes = _jcs_dumps(_make_gateway_goal(policy_sha=pol_sha))
        vps_goal_bytes = _jcs_dumps(_make_vps_goal(policy_sha=pol_sha))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rel1_dir = root / "rel-1"
            v1 = _cut_release(
                rel1_dir,
                kr=kr,
                release_version=1,
                policy_tar_bytes=pol_bytes,
                host_goals={
                    GW_HOST_ID: gw_goal_bytes,
                    VPS_HOST_ID: vps_goal_bytes,
                },
                now=NOW,
            )

            # 1. Per-host bundle isolation between gateway and VPS.
            gw_bundle = _DV.bundle_host_release(rel1_dir, host_id=GW_HOST_ID)
            vps_bundle = _DV.bundle_host_release(rel1_dir, host_id=VPS_HOST_ID)
            with tarfile.open(fileobj=io.BytesIO(gw_bundle), mode="r:") as tf:
                gw_names = set(tf.getnames())
            self.assertIn(f"targets/{GW_HOST_ID}.goal.json", gw_names)
            self.assertNotIn(f"targets/{VPS_HOST_ID}.goal.json", gw_names)
            with tarfile.open(fileobj=io.BytesIO(vps_bundle), mode="r:") as tf:
                vps_names = set(tf.getnames())
            self.assertIn(f"targets/{VPS_HOST_ID}.goal.json", vps_names)
            self.assertNotIn(f"targets/{GW_HOST_ID}.goal.json", vps_names)

            gw_bundle_path = root / "gw.bundle.tar"
            gw_bundle_path.write_bytes(gw_bundle)
            vps_bundle_path = root / "vps.bundle.tar"
            vps_bundle_path.write_bytes(vps_bundle)

            for host_id, host_key, bundle_path, bundle_bytes in (
                (GW_HOST_ID, GW_HOST_KEY, gw_bundle_path, gw_bundle),
                (VPS_HOST_ID, VPS_HOST_KEY, vps_bundle_path, vps_bundle),
            ):
                with self.subTest(host=host_id):
                    state_dir = root / f"state-{host_id}"
                    proj_out = root / f"data-{host_id}" / "host_specific.json"
                    proj_out.parent.mkdir(parents=True)
                    policy_link = root / f"inputs-{host_id}"

                    init_rep = _DV.init_device_state(
                        state_dir,
                        bootstrap_root_bytes=kr["root_v1"],
                        host_id=host_id,
                        host_key=host_key,
                        expected_supervisor="nixos",
                        now=NOW,
                    )
                    self.assertEqual(init_rep["status"], "initialized")

                    env = _minimal_subprocess_env(extra={"TENDCF_ALLOW_TEST_CLOCK": "1"})
                    now_str = _TUF.format_utc_timestamp(NOW)

                    # 2. CLI `verify` (read-only): exits 0 and writes zero state.
                    res_verify = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            str(REPO / "tools" / "tendcf_validate.py"),
                            "verify",
                            "--state-dir",
                            str(state_dir),
                            "--bundle",
                            str(bundle_path),
                            "--projection-out",
                            str(proj_out),
                            "--policy-symlink",
                            str(policy_link),
                            "--now",
                            now_str,
                        ],
                        capture_output=True,
                        text=True,
                        env=env,
                        check=False,
                    )
                    self.assertEqual(
                        res_verify.returncode,
                        0,
                        f"verify failed for {host_id}: stdout={res_verify.stdout} stderr={res_verify.stderr}",
                    )
                    verify_doc = json.loads(res_verify.stdout)
                    self.assertEqual(verify_doc["status"], "dry_run")
                    self.assertTrue(verify_doc["would_change"])
                    self.assertFalse((state_dir / "hwm.json").exists())
                    self.assertFalse(os.path.lexists(state_dir / "current"))
                    self.assertFalse(proj_out.exists())
                    self.assertFalse(os.path.lexists(policy_link))

                    # 3. CLI `apply --dry-run`: exits 0 and leaves zero persistent mutations.
                    res_dry = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            str(REPO / "tools" / "tendcf_validate.py"),
                            "apply",
                            "--dry-run",
                            "--state-dir",
                            str(state_dir),
                            "--bundle",
                            str(bundle_path),
                            "--projection-out",
                            str(proj_out),
                            "--policy-symlink",
                            str(policy_link),
                            "--now",
                            now_str,
                        ],
                        capture_output=True,
                        text=True,
                        env=env,
                        check=False,
                    )
                    self.assertEqual(
                        res_dry.returncode,
                        0,
                        f"dry-run failed for {host_id}: stdout={res_dry.stdout} stderr={res_dry.stderr}",
                    )
                    dry_doc = json.loads(res_dry.stdout)
                    self.assertEqual(dry_doc["status"], "dry_run")
                    self.assertTrue(dry_doc["would_change"])
                    self.assertFalse((state_dir / "hwm.json").exists())
                    self.assertFalse(os.path.lexists(state_dir / "current"))
                    self.assertFalse(proj_out.exists())
                    self.assertFalse(os.path.lexists(policy_link))

                    # 4. Scratch `apply` produces byte-exact `{"vars":{}}` projection with 0600 mode.
                    apply_rep = _DV.verify_and_apply_release(
                        state_dir,
                        release_source=bundle_bytes,
                        is_bundle=True,
                        projection_out=proj_out,
                        policy_symlink=policy_link,
                        now=NOW,
                    )
                    self.assertEqual(apply_rep["status"], "applied")
                    self.assertEqual(apply_rep["new_version"], 1)
                    self.assertEqual(proj_out.read_bytes(), b'{"vars":{}}')
                    self.assertEqual(stat.S_IMODE(os.lstat(proj_out).st_mode), 0o600)

                    status_rep = _DV.get_device_status(state_dir)
                    self.assertTrue(status_rep["integrity_verified"])
                    self.assertEqual(status_rep["high_water_mark"]["targets_version"], 1)

                    # 5. Idempotent re-apply reports unchanged.
                    re_rep = _DV.verify_and_apply_release(
                        state_dir,
                        release_source=bundle_bytes,
                        is_bundle=True,
                        projection_out=proj_out,
                        now=NOW + datetime.timedelta(minutes=5),
                    )
                    self.assertEqual(re_rep["status"], "unchanged")

            # 6. Adversarial signed v2 release:
            #    - gateway tries to switch supervisor from `nixos` to `systemd`
            #    - VPS keeps `supervision` valid (`deliberately-unmanaged`) and smuggles a systemd service
            #      into `reverse-proxy` under `supervisor: nixos` (isolating `nixos_forbids_unit_kind`)
            bad_gw_doc = _make_gateway_goal(policy_sha=pol_sha)
            bad_gw_doc["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"] = "systemd"
            bad_gw_doc["domains"]["supervision"] = {
                "coverage": "comprehensive",
                "entries": {
                    "service": {
                        "wg-quick-wg0.service": _make_systemd_service_entry(["/usr/bin/wg", "show"]),
                    },
                    "unit-writer": {
                        "wg-quick-wg0.service": {"state": "present", "writer": "cfengine"},
                    },
                },
            }

            bad_vps_doc = _make_vps_goal(policy_sha=pol_sha)
            bad_vps_doc["domains"]["reverse-proxy"] = {
                "coverage": "not-yet-migrated",
                "entries": {
                    "service": {
                        "caddy.service": _make_systemd_service_entry(["/usr/bin/caddy", "run"]),
                    }
                },
            }
            self._assert_valid_under_supervisor(bad_vps_doc, "systemd", label="signed-vps-hostile-service-smuggle")

            rel2_dir = root / "rel-2-hostile"
            _cut_release(
                rel2_dir,
                kr=kr,
                release_version=2,
                policy_tar_bytes=pol_bytes,
                host_goals={
                    GW_HOST_ID: _jcs_dumps(bad_gw_doc),
                    VPS_HOST_ID: _jcs_dumps(bad_vps_doc),
                },
                previous_hwm=v1.next_high_water_mark,
                now=NOW + datetime.timedelta(hours=1),
            )

            def _snapshot_installed_outputs(
                state_path: Path, proj_path: Path, pol_path: Path
            ) -> tuple[bytes, int, str, str, dict[str, Any]]:
                return (
                    proj_path.read_bytes(),
                    stat.S_IMODE(os.lstat(proj_path).st_mode),
                    os.readlink(pol_path),
                    os.readlink(state_path / "current"),
                    copy.deepcopy(_DV.get_device_status(state_path)["high_water_mark"]),
                )

            # 6a. Gateway supervisor flip (`nixos` -> `systemd`) refused by device validator without mutating
            #     any installed output (separate `state_dir/rejects/` logging is permitted).
            gw_state = root / f"state-{GW_HOST_ID}"
            gw_proj = root / f"data-{GW_HOST_ID}" / "host_specific.json"
            gw_pol_link = root / f"inputs-{GW_HOST_ID}"
            gw_before = _snapshot_installed_outputs(gw_state, gw_proj, gw_pol_link)
            gw_hostile_bundle = _DV.bundle_host_release(rel2_dir, host_id=GW_HOST_ID)
            with self.assertRaises(_DV.DeviceValidateError) as cm_gw:
                _DV.verify_and_apply_release(
                    gw_state,
                    release_source=gw_hostile_bundle,
                    is_bundle=True,
                    projection_out=gw_proj,
                    policy_symlink=gw_pol_link,
                    now=NOW + datetime.timedelta(hours=1),
                )
            self.assertEqual(cm_gw.exception.code, "schema_invalid")
            self.assertIn("expected_supervisor", str(cm_gw.exception))
            self.assertEqual(_snapshot_installed_outputs(gw_state, gw_proj, gw_pol_link), gw_before)
            self.assertEqual(gw_before[0], b'{"vars":{}}')
            self.assertEqual(gw_before[1], 0o600)
            self.assertEqual(gw_before[4]["targets_version"], 1)

            # 6b. VPS service smuggling under `supervisor: nixos` is refused BOTH at
            #     `bundle_host_release` AND on-device even if a hand-packed bundle bypasses bundler.
            vps_state = root / f"state-{VPS_HOST_ID}"
            vps_proj = root / f"data-{VPS_HOST_ID}" / "host_specific.json"
            vps_pol_link = root / f"inputs-{VPS_HOST_ID}"
            vps_before = _snapshot_installed_outputs(vps_state, vps_proj, vps_pol_link)
            with self.assertRaises(_DV.DeviceValidateError) as cm_vps_bundle:
                _DV.bundle_host_release(rel2_dir, host_id=VPS_HOST_ID)
            self.assertEqual(cm_vps_bundle.exception.code, "schema_invalid")
            self.assertIn("nixos_forbids_unit_kind", str(cm_vps_bundle.exception))

            raw_vps_bundle_buf = io.BytesIO()
            with tarfile.open(fileobj=raw_vps_bundle_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for rel_name in (
                    "root.json",
                    "timestamp.json",
                    "snapshot.json",
                    "targets.json",
                    "targets/policy-tree.tar",
                    f"targets/{VPS_HOST_ID}.goal.json",
                ):
                    data = (rel2_dir / rel_name).read_bytes()
                    ti = tarfile.TarInfo(name=rel_name)
                    ti.size = len(data)
                    ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(_DV.DeviceValidateError) as cm_vps_dev:
                _DV.verify_and_apply_release(
                    vps_state,
                    release_source=raw_vps_bundle_buf.getvalue(),
                    is_bundle=True,
                    projection_out=vps_proj,
                    policy_symlink=vps_pol_link,
                    now=NOW + datetime.timedelta(hours=1),
                )
            self.assertEqual(cm_vps_dev.exception.code, "schema_invalid")
            self.assertIn("nixos_forbids_unit_kind", str(cm_vps_dev.exception))
            self.assertEqual(_snapshot_installed_outputs(vps_state, vps_proj, vps_pol_link), vps_before)
            self.assertEqual(vps_before[0], b'{"vars":{}}')
            self.assertEqual(vps_before[1], 0o600)
            self.assertEqual(vps_before[4]["targets_version"], 1)

            # 7. Consented-tier NixOS passthrough goal (`local_yes_required: true`) is gated on push-only apply
            #    in BOTH dry-run mode and normal committing apply (the operator-tier apply above is the success control).
            consented_state = root / "state-vps-consented"
            _DV.init_device_state(
                consented_state,
                bootstrap_root_bytes=kr["root_v1"],
                host_id=VPS_HOST_ID,
                host_key=VPS_HOST_KEY,
                expected_supervisor="nixos",
                now=NOW,
            )
            rel_consented_dir = root / "rel-consented"
            _cut_release(
                rel_consented_dir,
                kr=kr,
                release_version=1,
                policy_tar_bytes=pol_bytes,
                host_goals={
                    VPS_HOST_ID: _jcs_dumps(
                        _make_vps_goal(policy_sha=pol_sha, tier="consented", local_yes_required=True)
                    ),
                },
                now=NOW,
            )
            consented_bundle = _DV.bundle_host_release(rel_consented_dir, host_id=VPS_HOST_ID)
            with self.assertRaises(_DV.DeviceValidateError) as cm_consent:
                _DV.verify_and_apply_release(
                    consented_state,
                    release_source=consented_bundle,
                    is_bundle=True,
                    dry_run=True,
                    now=NOW,
                )
            self.assertEqual(cm_consent.exception.code, "consent_required")

            consented_commit_state = root / "state-vps-consented-commit"
            consented_proj = root / "data-vps-consented-commit" / "host_specific.json"
            consented_proj.parent.mkdir(parents=True)
            consented_policy_link = root / "inputs-vps-consented-commit"
            _DV.init_device_state(
                consented_commit_state,
                bootstrap_root_bytes=kr["root_v1"],
                host_id=VPS_HOST_ID,
                host_key=VPS_HOST_KEY,
                expected_supervisor="nixos",
                now=NOW,
            )
            with self.assertRaises(_DV.DeviceValidateError) as cm_consent_commit:
                _DV.verify_and_apply_release(
                    consented_commit_state,
                    release_source=consented_bundle,
                    is_bundle=True,
                    projection_out=consented_proj,
                    policy_symlink=consented_policy_link,
                    dry_run=False,
                    now=NOW,
                )
            self.assertEqual(cm_consent_commit.exception.code, "consent_required")
            self.assertFalse((consented_commit_state / "hwm.json").exists())
            self.assertFalse(os.path.lexists(consented_commit_state / "current"))
            self.assertFalse(consented_proj.exists())
            self.assertFalse(os.path.lexists(consented_policy_link))


if __name__ == "__main__":
    unittest.main()
