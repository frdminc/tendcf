"""Phase 1 `U1` non-weakening authoring verifier (`V1`-`V4`).

Decides whether a *candidate* Site Model patch may be handed from authoring to
the release pipeline.  Every gate fails closed and returns one of three
verdicts (`VERIFIED | FAILED | INCONCLUSIVE`); `INCONCLUSIVE` never passes.

  V1  both site trees parse and validate against the *pinned baseline* schemas,
      every declared fleet host compiles deterministically (twice, byte-identical
      RFC 8785 Goal-File) and carries positive (non-vacuous) coverage.
  V2  an independently supplied oracle affirmatively reproduces the target
      defect on `base`, and the candidate resolves it while the target entry
      still exists (deleting the entry is not a fix).
  V3  the keyed finding multiset does not grow anywhere in the fleet, and the
      authoritative diff shows no coverage retreat, entry deletion, interlock
      weakening, privilege-class escalation or unsupported version bump.
  V4  the base compiles to the exact previously approved Goal-File digest of
      every host, the baseline's own `verify_diff_matches_goals` accepts the
      diff, every changed coordinate is inside the caller's approved scope, and
      the candidate Goal-Files equal the Job A manifest (and, when supplied,
      the Job B handoff digest).

Authority comes from a pinned *baseline snapshot* directory outside both site
trees: its `schema/`, `plugins/` and `tools/{approval_enforce,v11_contract,
projector}.py` are the only code and schemas consulted for the verdict, and
they are loaded by file path without touching `sys.path`.

Output discipline (`L6`): a `VerifyPatchResult` carries only bounded typed error
codes, opaque SHA-256 digests and normalized coordinate identifiers.  Raw
subprocess output, file bytes, exception messages and host filesystem paths
never reach a diagnostic.
"""

from __future__ import annotations

import copy
import enum
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import threading
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import rfc8785

from .compile import HostSpec, compile_host
from .lockfile import LockfileError, load_site_lock, open_trusted_dir_fd, read_regular_file_from_dir_fd
from .plugins import PluginError, load_plugin
from .release_job_a import ReleaseJobAError, _read_regular_file_pinned, load_fleet_manifest
from .sitemodel import Schemas, SiteModel, SiteModelError, validate_site_model
from .user_scope import MAX_RELEASE_V11_TOTAL_BYTES, ReleaseV11Budget

__all__ = [
    "ApprovedCoordinate",
    "ERROR_CODES",
    "FindingKey",
    "GateResult",
    "MAX_RETRIES",
    "OracleRunResult",
    "TargetDefectSpec",
    "TypedDiagnostic",
    "Verdict",
    "VerifyPatchResult",
    "verify_patch",
]

MAX_RETRIES = 2

MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_GOAL_BYTES = 64 * 1024 * 1024
MAX_TREE_FILES = 20_000
MAX_TREE_BYTES = 128 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
MAX_FINDINGS = 100_000

ERROR_CODES = frozenset(
    {
        "E_BASELINE_SNAPSHOT_INVALID",
        "E_RETRY_BUDGET_EXCEEDED",
        "E_INTERNAL_ERROR",
        "E_V1_PARSE_FAILED",
        "E_V1_SCHEMA_INVALID",
        "E_V1_COMPILE_FAILED",
        "E_V1_EMPTY_COVERAGE",
        "E_V1_NONDETERMINISTIC",
        "E_V2_ORACLE_TIMEOUT",
        "E_V2_ORACLE_EMPTY",
        "E_V2_ORACLE_INVALID",
        "E_V2_BASE_NOT_REPRODUCED",
        "E_V2_DEFECT_UNRESOLVED",
        "E_V2_TARGET_DROPPED",
        "E_V3_FINDING_REGRESSION",
        "E_V3_COVERAGE_RETREAT",
        "E_V3_ENTRY_DELETED",
        "E_V3_INTERLOCK_WEAKENED",
        "E_V3_PRIVILEGE_ESCALATION",
        "E_V3_VERSION_BUMP_UNSUPPORTED",
        "E_V4_BASELINE_DIGEST_MISMATCH",
        "E_V4_DIFF_OUT_OF_SCOPE",
        "E_V4_DIFF_MISMATCH",
        "E_V4_JOB_A_MANIFEST_MISMATCH",
        "E_V4_JOB_B_HANDOFF_MISMATCH",
        "E_V4_TREE_DIGEST_FAILED",
    }
)

GATES = ("V1", "V2", "V3", "V4")
_GATE_LABELS = frozenset({"PRE", *GATES})

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@*+=,-]{0,127}\Z")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_.\[\]/-]{1,128}\Z")

# Coverage strength, strongest first.  Any transition to a lower rank (including
# a domain disappearing, i.e. becoming `undeclared`) is a retreat.
_COVERAGE_RANK = {"comprehensive": 3, "not-yet-migrated": 2, "deliberately-unmanaged": 1, "undeclared": 0}

TRUST_DOMAIN = "device-trust"
INTERLOCK_KIND = "interlock"

_LOAD_LOCK = threading.Lock()
_SHARED_MODULE_NAMES = ("_tendcf_projector_jcs", "_tendcf_v11_contract")


class Verdict(enum.StrEnum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"


def _coord(value: object) -> str | None:
    """Normalize a coordinate for output: schema-safe ids pass, anything else becomes opaque."""
    if value is None:
        return None
    if isinstance(value, str) and _SAFE_ID_RE.match(value):
        return value
    raw = value if isinstance(value, str) else repr(value)
    return "opaque:" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


@dataclass(frozen=True)
class TypedDiagnostic:
    """One `L6`-safe diagnostic: a bounded code plus normalized coordinates and an opaque digest."""

    gate: str
    code: str
    host: str | None = None
    domain: str | None = None
    kind: str | None = None
    entry_id: str | None = None
    rule_id: str | None = None
    digest: str | None = None

    def __post_init__(self) -> None:
        if self.gate not in _GATE_LABELS:
            raise ValueError("diagnostic gate outside the closed set")
        if self.code not in ERROR_CODES:
            raise ValueError("diagnostic code outside the closed L6 set")
        for name in ("host", "domain", "kind", "entry_id"):
            object.__setattr__(self, name, _coord(getattr(self, name)))
        if self.rule_id is not None and not _RULE_ID_RE.match(self.rule_id):
            object.__setattr__(self, "rule_id", _coord(self.rule_id))
        if self.digest is not None and not _SHA256_RE.match(self.digest):
            raise ValueError("diagnostic digest must be sha256:<64 hex>")

    def to_dict(self) -> dict[str, str]:
        out = {"gate": self.gate, "code": self.code}
        for name in ("host", "domain", "kind", "entry_id", "rule_id", "digest"):
            value = getattr(self, name)
            if value is not None:
                out[name] = value
        return out


@dataclass(frozen=True)
class GateResult:
    gate: str
    verdict: Verdict
    diagnostics: tuple[TypedDiagnostic, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "verdict": self.verdict.value,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


@dataclass(frozen=True)
class FindingKey:
    """Immutable multiset key: one finding of one rule at one coordinate."""

    rule_id: str
    host: str
    domain: str
    kind: str
    entry_id: str
    field: str | None = None


@dataclass(frozen=True)
class TargetDefectSpec:
    """The one defect the patch claims to fix."""

    rule_id: str
    host: str
    domain: str
    kind: str
    entry_id: str
    field: str | None = None

    def key(self) -> FindingKey:
        return FindingKey(self.rule_id, self.host, self.domain, self.kind, self.entry_id, self.field)


@dataclass(frozen=True)
class ApprovedCoordinate:
    """A coordinate the caller authorizes the patch to change; flags widen what may happen there."""

    host: str
    domain: str
    kind: str
    entry_id: str
    allow_absent: bool = False
    allow_privileged: bool = False
    allow_interlock_change: bool = False

    def coordinate(self) -> tuple[str, str, str, str]:
        return (self.host, self.domain, self.kind, self.entry_id)


@dataclass(frozen=True)
class OracleRunResult:
    """What an independent finding oracle observed on one side (`base` or `candidate`).

    `covered_hosts` must name every declared host the oracle actually evaluated, and
    `expected_satisfied` is the oracle's own independent verdict on the expected result.
    An oracle that evaluated nothing must say so (`covered_hosts` empty or
    `expected_satisfied=None`); that is `INCONCLUSIVE`, never a pass.
    """

    status: str
    findings: tuple[FindingKey, ...] = ()
    expected_satisfied: bool | None = None
    covered_hosts: frozenset[str] = frozenset()


OracleFn = Callable[[str, Mapping[str, dict[str, Any]]], "OracleRunResult | None"]


@dataclass(frozen=True)
class VerifyPatchResult:
    verdict: Verdict
    gates: tuple[GateResult, ...]
    digests: Mapping[str, Any] = field(default_factory=dict)
    attempt: int = 0

    def __post_init__(self) -> None:
        for name, value in self._flat_digests():
            if not _SHA256_RE.match(value):
                raise ValueError(f"digest {name} must be sha256:<64 hex>")

    def _flat_digests(self) -> Iterable[tuple[str, str]]:
        for name, value in self.digests.items():
            if isinstance(value, Mapping):
                for sub, digest in value.items():
                    yield f"{name}.{_coord(sub)}", digest
            else:
                yield name, value

    @property
    def diagnostics(self) -> tuple[TypedDiagnostic, ...]:
        return tuple(d for g in self.gates for d in g.diagnostics)

    def to_dict(self) -> dict[str, Any]:
        digests: dict[str, Any] = {}
        for name in sorted(self.digests):
            value = self.digests[name]
            if isinstance(value, Mapping):
                digests[name] = {_coord(k): value[k] for k in sorted(value)}
            else:
                digests[name] = value
        return {
            "verdict": self.verdict.value,
            "attempt": self.attempt,
            "gates": [g.to_dict() for g in self.gates],
            "digests": digests,
        }

    def to_json_bytes(self) -> bytes:
        return rfc8785.dumps(self.to_dict())


class _GateStop(Exception):
    """Internal control flow: a gate cannot continue; carries only a typed diagnostic."""

    def __init__(self, verdict: Verdict, diagnostic: TypedDiagnostic) -> None:
        super().__init__(diagnostic.code)
        self.verdict = verdict
        self.diagnostic = diagnostic


class _BaselineSnapshotError(Exception):
    pass


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- baseline snapshot


@dataclass(frozen=True)
class _Baseline:
    root: Path
    sha256: str
    schemas: Schemas
    enforce: ModuleType
    v11: ModuleType


_BASELINE_CACHE: dict[tuple[str, str], _Baseline] = {}

_REQUIRED_TOOLS = ("approval_enforce.py", "v11_contract.py", "projector.py")


def _lstat_chain(root: Path, rel: str) -> os.stat_result:
    """lstat each component under `root`; a symlink anywhere on the chain is refused."""
    cur = root
    st: os.stat_result | None = None
    for part in rel.split("/"):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError as exc:
            raise _BaselineSnapshotError("missing snapshot member") from exc
        if stat.S_ISLNK(st.st_mode):
            raise _BaselineSnapshotError("symlink in snapshot")
    assert st is not None
    return st


def _snapshot_files(root: Path) -> list[str]:
    files: list[str] = []
    for rel in (f"tools/{n}" for n in _REQUIRED_TOOLS):
        if not stat.S_ISREG(_lstat_chain(root, rel).st_mode):
            raise _BaselineSnapshotError("snapshot tool is not a regular file")
        files.append(rel)
    for top in ("schema", "plugins"):
        if not stat.S_ISDIR(_lstat_chain(root, top).st_mode):
            raise _BaselineSnapshotError("snapshot directory missing")
        stack = [top]
        while stack:
            rel_dir = stack.pop()
            try:
                names = sorted(os.listdir(root / rel_dir))
            except OSError as exc:
                raise _BaselineSnapshotError("unreadable snapshot directory") from exc
            for name in names:
                if name == "__pycache__":
                    continue
                rel = f"{rel_dir}/{name}"
                st = os.lstat(root / rel)
                if stat.S_ISLNK(st.st_mode):
                    raise _BaselineSnapshotError("symlink in snapshot")
                if stat.S_ISDIR(st.st_mode):
                    stack.append(rel)
                elif stat.S_ISREG(st.st_mode):
                    files.append(rel)
                else:
                    raise _BaselineSnapshotError("special file in snapshot")
    return sorted(set(files))


def _snapshot_digest(root: Path) -> str:
    h = hashlib.sha256()
    total = 0
    for rel in _snapshot_files(root):
        try:
            data = (root / rel).read_bytes()
        except OSError as exc:
            raise _BaselineSnapshotError("unreadable snapshot member") from exc
        total += len(data)
        if total > MAX_SNAPSHOT_BYTES:
            raise _BaselineSnapshotError("snapshot too large")
        h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(data).digest())
    return "sha256:" + h.hexdigest()


def _inside(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _load_module_from(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise _BaselineSnapshotError("cannot load snapshot module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def _load_baseline(
    snapshot: Path, site_dirs: Iterable[Path], expected_sha256: str | None
) -> _Baseline:
    try:
        root = Path(snapshot).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise _BaselineSnapshotError("snapshot unresolvable") from exc
    if not root.is_dir():
        raise _BaselineSnapshotError("snapshot is not a directory")
    for site in site_dirs:
        try:
            resolved = Path(site).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise _BaselineSnapshotError("site tree unresolvable") from exc
        if _inside(resolved, root) or _inside(root, resolved):
            raise _BaselineSnapshotError("site tree overlaps baseline snapshot")
    digest = _snapshot_digest(root)
    if expected_sha256 is not None and expected_sha256 != digest:
        raise _BaselineSnapshotError("snapshot digest differs from pin")

    with _LOAD_LOCK:
        cached = _BASELINE_CACHE.get((str(root), digest))
        if cached is not None:
            return cached
        saved = {n: sys.modules.pop(n, None) for n in _SHARED_MODULE_NAMES}
        unique = f"_tendcf_verify_patch_baseline_{digest[7:23]}_{len(_BASELINE_CACHE)}"
        try:
            enforce = _load_module_from(root / "tools" / "approval_enforce.py", unique)
            v11 = enforce._get_v11_contract()
            projector = enforce._PROJECTOR
            for mod in (enforce, v11, projector):
                if not _inside(Path(mod.__file__).resolve(), root / "tools"):
                    raise _BaselineSnapshotError("module loaded from outside the snapshot")
            for needed in ("compute_authoritative_diff", "analyze_diff_classes", "verify_diff_matches_goals", "canonical_sha256", "EnforcementError"):
                if not hasattr(enforce, needed):
                    raise _BaselineSnapshotError("snapshot tool lacks required API")
        except _BaselineSnapshotError:
            raise
        except Exception as exc:  # noqa: BLE001 - snapshot code may raise anything; never leak it
            raise _BaselineSnapshotError("snapshot tools failed to load") from exc
        finally:
            for name, prior in saved.items():
                sys.modules.pop(name, None)
                if prior is not None:
                    sys.modules[name] = prior
        try:
            schemas = Schemas(root / "schema")
        except SiteModelError as exc:
            raise _BaselineSnapshotError("snapshot schemas invalid") from exc
        baseline = _Baseline(root=root, sha256=digest, schemas=schemas, enforce=enforce, v11=v11)
        _BASELINE_CACHE[(str(root), digest)] = baseline
        return baseline


# --------------------------------------------------------------------------- V1: compile


@dataclass(frozen=True)
class _CompiledHost:
    name: str
    slug: str
    key: str
    goal: dict[str, Any]
    canonical: bytes
    sha256: str


def _stop(gate: str, verdict: Verdict, code: str, **coords: str | None) -> _GateStop:
    return _GateStop(verdict, TypedDiagnostic(gate=gate, code=code, **coords))


def _compile_site(
    site_dir: Path,
    baseline: _Baseline,
    *,
    fleet_relpath: str,
    site_lock_relpath: str,
    input_cache: Path | None,
) -> dict[str, _CompiledHost]:
    """Parse, validate and compile every declared host twice; return name -> compiled host."""
    schemas = baseline.schemas
    site_fd: int | None = None
    try:
        try:
            site_fd, site_resolved = open_trusted_dir_fd(site_dir, label="verify-patch site_dir", nofollow=True)
            yaml_plugin = load_plugin("frontend", "yaml", tendcf_root=baseline.root)
            entries = os.listdir(site_fd)
            us_doc = None
            if "user-scope.yml" in entries:
                us_path = site_resolved / "user-scope.yml"
                us_raw = read_regular_file_from_dir_fd(
                    site_fd, "user-scope.yml", display_path=us_path, label="Site Model user-scope.yml", max_bytes=None
                )
                us_doc = yaml_plugin.load_document_bytes(us_path, us_raw)
            elif any(e.lower() == "user-scope.yml" for e in entries):
                raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED")
            model = SiteModel(
                services=yaml_plugin.load_document(site_resolved / "services.yml"),
                roles=yaml_plugin.load_document(site_resolved / "roles.yml"),
                launchd_writers=yaml_plugin.load_document(site_resolved / "launchd-writers.yml"),
                user_scope=us_doc,
                user_scope_root=site_resolved,
                user_scope_dir_fd=site_fd,
            )
            fleet = load_fleet_manifest(site_resolved / fleet_relpath)
            lock_path = site_resolved / site_lock_relpath
            site_lock = load_site_lock(lock_path, schemas=schemas) if lock_path.exists() else None
        except _GateStop:
            raise
        except (PluginError, SiteModelError, LockfileError, ReleaseJobAError, OSError, ValueError) as exc:
            raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED") from exc
        if validate_site_model(model, schemas):
            raise _stop("V1", Verdict.FAILED, "E_V1_SCHEMA_INVALID")

        out: dict[str, _CompiledHost] = {}
        for entry in fleet:
            try:
                trust_doc = json.loads(
                    _read_regular_file_pinned(
                        site_resolved, entry.device_trust_relpath, max_bytes=1024 * 1024, label="device_trust"
                    ).decode("utf-8")
                )
            except (ReleaseJobAError, ValueError) as exc:
                raise _stop("V1", Verdict.FAILED, "E_V1_PARSE_FAILED", host=entry.host) from exc
            host_spec = HostSpec(
                name=entry.host,
                platform=entry.platform,
                supervisor=entry.supervisor,
                key=entry.host_key,
                device_trust=trust_doc,
                users=entry.users,
            )
            blobs: list[bytes] = []
            for _ in range(2):
                try:
                    result = compile_host(
                        model,
                        host_spec,
                        schemas,
                        overrides=None,
                        tendcf_root=baseline.root,
                        site_lock=site_lock,
                        input_cache=input_cache,
                        nofollow_input_cache=True,
                        v11_budget=ReleaseV11Budget(MAX_RELEASE_V11_TOTAL_BYTES),
                    )
                    result.assert_releasable()
                except Exception as exc:  # noqa: BLE001 - any compiler failure is one typed code, never its text
                    raise _stop("V1", Verdict.FAILED, "E_V1_COMPILE_FAILED", host=entry.host) from exc
                blobs.append(result.canonical)
            if blobs[0] != blobs[1]:
                raise _stop("V1", Verdict.FAILED, "E_V1_NONDETERMINISTIC", host=entry.host)
            goal = json.loads(blobs[0].decode("utf-8"))
            if rfc8785.dumps(goal) != blobs[0] or len(blobs[0]) > MAX_GOAL_BYTES:
                raise _stop("V1", Verdict.FAILED, "E_V1_NONDETERMINISTIC", host=entry.host)
            out[entry.host] = _CompiledHost(
                name=entry.host,
                slug=entry.target_slug,
                key=entry.host_key,
                goal=goal,
                canonical=blobs[0],
                sha256=_sha(blobs[0]),
            )
        return out
    finally:
        if site_fd is not None:
            os.close(site_fd)


def _positive_coverage(compiled: Mapping[str, _CompiledHost]) -> list[TypedDiagnostic]:
    """Each host needs at least one managed entry outside the device-trust domain."""
    bad: list[TypedDiagnostic] = []
    for name, ch in sorted(compiled.items()):
        domains = ch.goal.get("domains")
        managed = 0
        if isinstance(domains, dict):
            for dname, dom in domains.items():
                if dname == TRUST_DOMAIN or not isinstance(dom, dict):
                    continue
                if dom.get("coverage") == "undeclared":
                    continue
                for bucket in (dom.get("entries") or {}).values():
                    managed += len(bucket) if isinstance(bucket, dict) else 0
        if managed == 0:
            bad.append(TypedDiagnostic(gate="V1", code="E_V1_EMPTY_COVERAGE", host=name))
    return bad


# --------------------------------------------------------------------------- V2: oracle


def _entry(goal: Mapping[str, Any], domain: str, kind: str, entry_id: str) -> Any:
    try:
        return goal["domains"][domain]["entries"][kind][entry_id]
    except (KeyError, TypeError):
        return None


def _valid_key(key: object, hosts: set[str]) -> bool:
    if not isinstance(key, FindingKey):
        return False
    if not isinstance(key.rule_id, str) or not _RULE_ID_RE.match(key.rule_id):
        return False
    if key.host not in hosts:
        return False
    for part in (key.domain, key.kind, key.entry_id):
        if not isinstance(part, str) or not part or len(part) > 1024 or "\x00" in part:
            return False
    return key.field is None or (isinstance(key.field, str) and bool(_FIELD_RE.match(key.field)))


def _run_oracle(
    oracle: OracleFn, side: str, compiled: Mapping[str, _CompiledHost]
) -> OracleRunResult:
    """Run the oracle and classify its answer; anything but a well-formed `ok` stops V2."""
    goals = {name: copy.deepcopy(ch.goal) for name, ch in compiled.items()}
    try:
        res = oracle(side, goals)
    except TimeoutError as exc:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_TIMEOUT") from exc
    except Exception as exc:  # noqa: BLE001 - oracle text never reaches a diagnostic
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID") from exc
    if res is None:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_EMPTY")
    if not isinstance(res, OracleRunResult):
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if res.status == "timeout":
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_TIMEOUT")
    if res.status != "ok":
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if not isinstance(res.expected_satisfied, bool) or not isinstance(res.covered_hosts, (set, frozenset)) or not res.covered_hosts:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_EMPTY")
    hosts = set(compiled)
    if set(res.covered_hosts) != hosts:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if not isinstance(res.findings, (tuple, list)) or len(res.findings) > MAX_FINDINGS:
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    if not all(_valid_key(k, hosts) for k in res.findings):
        raise _stop("V2", Verdict.INCONCLUSIVE, "E_V2_ORACLE_INVALID")
    return res


def _key_diag(gate: str, code: str, key: FindingKey) -> TypedDiagnostic:
    return TypedDiagnostic(
        gate=gate, code=code, host=key.host, domain=key.domain, kind=key.kind, entry_id=key.entry_id, rule_id=key.rule_id
    )


# --------------------------------------------------------------------------- diff stage


@dataclass(frozen=True)
class _HostDiff:
    host: str
    diff: dict[str, Any] | None  # None: identical goal files
    error: bool = False


def _compute_diffs(
    baseline: _Baseline, base: Mapping[str, _CompiledHost], cand: Mapping[str, _CompiledHost]
) -> dict[str, _HostDiff]:
    enforce = baseline.enforce
    out: dict[str, _HostDiff] = {}
    for name in sorted(set(base) & set(cand)):
        b, c = base[name], cand[name]
        if b.sha256 == c.sha256:
            out[name] = _HostDiff(name, None)
            continue
        try:
            diff = enforce.compute_authoritative_diff(copy.deepcopy(b.goal), copy.deepcopy(c.goal), c.goal["host"])
        except enforce.EnforcementError as exc:
            out[name] = _HostDiff(name, None, error=getattr(exc, "code", "") != "empty_diff")
            continue
        except Exception:  # noqa: BLE001 - baseline tool failure: typed, not narrated
            out[name] = _HostDiff(name, None, error=True)
            continue
        out[name] = _HostDiff(name, diff)
    return out


def _is_removal(hunk: Mapping[str, Any]) -> bool:
    old, new = hunk.get("old"), hunk.get("new")
    if old is None:
        return False
    if new is None:
        return True
    return (
        isinstance(new, Mapping)
        and new.get("state") == "absent"
        and not (isinstance(old, Mapping) and old.get("state") == "absent")
    )


def _hunks(diff: Mapping[str, Any]) -> Iterable[tuple[str, str, str, dict[str, Any]]]:
    for dom, kinds in sorted((diff.get("hunks") or {}).items()):
        for kind, ids in sorted(kinds.items()):
            for eid, hunk in sorted(ids.items()):
                yield dom, kind, eid, hunk


def _approved_index(approved: Iterable[ApprovedCoordinate]) -> dict[tuple[str, str, str, str], ApprovedCoordinate]:
    index: dict[tuple[str, str, str, str], ApprovedCoordinate] = {}
    for a in approved:
        prior = index.get(a.coordinate())
        index[a.coordinate()] = (
            a
            if prior is None
            else ApprovedCoordinate(
                *a.coordinate(),
                allow_absent=a.allow_absent or prior.allow_absent,
                allow_privileged=a.allow_privileged or prior.allow_privileged,
                allow_interlock_change=a.allow_interlock_change or prior.allow_interlock_change,
            )
        )
    return index


def _interlock_bundles(goal: Mapping[str, Any]) -> set[Any]:
    """Bundles guarded by at least one present interlock in `goal`."""
    bundles: set[Any] = set()
    for dom in (goal.get("domains") or {}).values():
        for entry in ((dom or {}).get("entries") or {}).get(INTERLOCK_KIND, {}).values():
            if isinstance(entry, Mapping) and entry.get("state") == "present":
                bundles.add(entry.get("bundle"))
    return bundles


def _single_hunk_diff(diff: Mapping[str, Any], dom: str, kind: str, eid: str, hunk: Any) -> dict[str, Any]:
    sub = {k: v for k, v in diff.items() if k not in ("hunks", "coverage_changes")}
    sub["hunks"] = {dom: {kind: {eid: copy.deepcopy(hunk)}}}
    return sub


def _structural_checks(
    baseline: _Baseline,
    base: Mapping[str, _CompiledHost],
    cand: Mapping[str, _CompiledHost],
    diffs: Mapping[str, _HostDiff],
    approved: Mapping[tuple[str, str, str, str], ApprovedCoordinate],
    pw_dir_resolver: Callable[[str], str | None] | None,
) -> tuple[list[TypedDiagnostic], list[TypedDiagnostic]]:
    """V3 structural non-weakening: returns (failures, inconclusives)."""
    enforce = baseline.enforce
    failures: list[TypedDiagnostic] = []
    inconclusive: list[TypedDiagnostic] = []
    for name, hd in sorted(diffs.items()):
        if hd.error:
            inconclusive.append(TypedDiagnostic(gate="V3", code="E_V4_DIFF_MISMATCH", host=name))
            continue
        diff = hd.diff
        if diff is None:
            continue
        if "version_bump" in diff:
            inconclusive.append(TypedDiagnostic(gate="V3", code="E_V3_VERSION_BUMP_UNSUPPORTED", host=name))
            continue

        base_goal, cand_goal = base[name].goal, cand[name].goal
        bundles_with_interlocks = _interlock_bundles(base_goal)

        for dom, change in sorted((diff.get("coverage_changes") or {}).items()):
            old_rank = _COVERAGE_RANK.get(change["old"], -1)
            new_rank = _COVERAGE_RANK.get(change["new"], -1)
            if new_rank < old_rank:
                failures.append(TypedDiagnostic(gate="V3", code="E_V3_COVERAGE_RETREAT", host=name, domain=dom))
            else:
                try:
                    sub = {k: v for k, v in diff.items() if k not in ("hunks", "coverage_changes")}
                    sub["coverage_changes"] = {dom: dict(change)}
                    cls, _ = enforce.analyze_diff_classes(sub, baseline_goal=base_goal, proposed_goal=cand_goal, pw_dir_resolver=pw_dir_resolver)
                except Exception:  # noqa: BLE001
                    inconclusive.append(TypedDiagnostic(gate="V3", code="E_V4_DIFF_MISMATCH", host=name, domain=dom))
                    continue
                grants = [a for (h, d, _k, _e), a in approved.items() if h == name and d == dom]
                if cls == "privileged" and not any(a.allow_privileged for a in grants):
                    failures.append(TypedDiagnostic(gate="V3", code="E_V3_PRIVILEGE_ESCALATION", host=name, domain=dom))

        for dom, kind, eid, hunk in _hunks(diff):
            grant = approved.get((name, dom, kind, eid))
            removal = _is_removal(hunk)
            if kind == INTERLOCK_KIND and (removal or (hunk.get("old") is not None and hunk.get("new") is not None)):
                if grant is None or not grant.allow_interlock_change or (removal and not grant.allow_absent):
                    failures.append(TypedDiagnostic(gate="V3", code="E_V3_INTERLOCK_WEAKENED", host=name, domain=dom, kind=kind, entry_id=eid))
            elif removal and (grant is None or not grant.allow_absent):
                failures.append(TypedDiagnostic(gate="V3", code="E_V3_ENTRY_DELETED", host=name, domain=dom, kind=kind, entry_id=eid))
            old, new = hunk.get("old"), hunk.get("new")
            if (
                kind == "service"
                and isinstance(old, Mapping)
                and isinstance(new, Mapping)
                and old.get("bundle") in bundles_with_interlocks
                and old.get("bundle") != new.get("bundle")
                and (grant is None or not grant.allow_interlock_change)
            ):
                failures.append(TypedDiagnostic(gate="V3", code="E_V3_INTERLOCK_WEAKENED", host=name, domain=dom, kind=kind, entry_id=eid))
            try:
                cls, _ = enforce.analyze_diff_classes(
                    _single_hunk_diff(diff, dom, kind, eid, hunk),
                    baseline_goal=base_goal,
                    proposed_goal=cand_goal,
                    pw_dir_resolver=pw_dir_resolver,
                )
            except Exception:  # noqa: BLE001
                inconclusive.append(TypedDiagnostic(gate="V3", code="E_V4_DIFF_MISMATCH", host=name, domain=dom, kind=kind, entry_id=eid))
                continue
            if (cls == "privileged" or dom == TRUST_DOMAIN) and (grant is None or not grant.allow_privileged):
                failures.append(TypedDiagnostic(gate="V3", code="E_V3_PRIVILEGE_ESCALATION", host=name, domain=dom, kind=kind, entry_id=eid))
    return failures, inconclusive


# --------------------------------------------------------------------------- V4 helpers


def _tree_digest(root: Path) -> str:
    """Deterministic digest of a source tree; symlinks are recorded, never followed."""
    rows: list[bytes] = []
    files = 0
    total = 0

    def walk(abs_dir: Path, rel: str) -> None:
        nonlocal files, total
        with os.scandir(abs_dir) as it:
            ents = sorted(it, key=lambda e: e.name)
        for ent in ents:
            if rel == "" and ent.name == ".git":
                continue
            relpath = f"{rel}/{ent.name}" if rel else ent.name
            st = ent.stat(follow_symlinks=False)
            files += 1
            if files > MAX_TREE_FILES:
                raise _stop("V4", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")
            if stat.S_ISLNK(st.st_mode):
                rows.append(f"{relpath}\0l\0{os.readlink(ent.path)}\n".encode("utf-8", "surrogateescape"))
            elif stat.S_ISDIR(st.st_mode):
                rows.append(f"{relpath}\0d\n".encode("utf-8", "surrogateescape"))
                walk(Path(ent.path), relpath)
            elif stat.S_ISREG(st.st_mode):
                total += st.st_size
                if total > MAX_TREE_BYTES:
                    raise _stop("V4", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")
                data = Path(ent.path).read_bytes()
                exe = "x" if st.st_mode & 0o111 else "-"
                rows.append(f"{relpath}\0f{exe}\0{hashlib.sha256(data).hexdigest()}\n".encode("utf-8", "surrogateescape"))
            else:
                raise _stop("V4", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED")

    try:
        walk(root, "")
    except OSError as exc:
        raise _stop("V4", Verdict.INCONCLUSIVE, "E_V4_TREE_DIGEST_FAILED") from exc
    return _sha(b"".join(rows))


def _job_a_binding(
    cand: Mapping[str, _CompiledHost],
    *,
    schemas: Schemas,
    manifest_path: Path | None,
    require: bool,
    handoff_sha256: str | None,
    expected_head_commit: str | None,
    expected_head_tree: str | None,
) -> tuple[list[TypedDiagnostic], list[TypedDiagnostic], str | None]:
    """Returns (failures, inconclusives, manifest_sha256)."""
    mismatch = "E_V4_JOB_A_MANIFEST_MISMATCH"
    if manifest_path is None:
        if require:
            return [], [TypedDiagnostic(gate="V4", code=mismatch)], None
        return [], [], None
    try:
        manifest_path = Path(manifest_path)
        raw = _read_regular_file_pinned(
            manifest_path.parent.resolve(strict=True), manifest_path.name, max_bytes=MAX_MANIFEST_BYTES, label="job-a-manifest"
        )
    except (ReleaseJobAError, OSError, RuntimeError):
        return [], [TypedDiagnostic(gate="V4", code=mismatch)], None
    manifest_sha = _sha(raw)
    failures: list[TypedDiagnostic] = []
    try:
        doc = json.loads(raw.decode("utf-8"))
        canonical_ok = rfc8785.dumps(doc) == raw
        schema_ok = not schemas.errors("job-a-manifest.schema.json", doc)
    except (ValueError, SiteModelError):
        return [TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha)], [], manifest_sha
    if not canonical_ok or not schema_ok or doc.get("artifact_kind") != "job-a-manifest":
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
        return failures, [], manifest_sha
    artifacts = doc.get("artifacts") or {}
    out_dir = manifest_path.parent.resolve(strict=True)
    expected_paths = set()
    for name, ch in sorted(cand.items()):
        rel = f"targets/{ch.slug}.goal.json"
        expected_paths.add(rel)
        art = artifacts.get(rel)
        if not isinstance(art, Mapping) or art.get("sha256") != ch.sha256 or art.get("length") != len(ch.canonical):
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, host=name, digest=manifest_sha))
            continue
        try:
            on_disk = _read_regular_file_pinned(out_dir, rel, max_bytes=MAX_GOAL_BYTES, label="job-a goal")
        except ReleaseJobAError:
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, host=name, digest=manifest_sha))
            continue
        if on_disk != ch.canonical:
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, host=name, digest=manifest_sha))
    stray = {p for p in artifacts if isinstance(p, str) and p.startswith("targets/") and p.endswith(".goal.json")} - expected_paths
    if stray:
        failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
    for want, got in ((expected_head_commit, doc.get("head_commit")), (expected_head_tree, doc.get("head_tree"))):
        if want is not None and want != got:
            failures.append(TypedDiagnostic(gate="V4", code=mismatch, digest=manifest_sha))
    if handoff_sha256 is not None and (not _SHA256_RE.match(handoff_sha256) or handoff_sha256 != manifest_sha):
        failures.append(TypedDiagnostic(gate="V4", code="E_V4_JOB_B_HANDOFF_MISMATCH", digest=manifest_sha))
    return failures, [], manifest_sha


# --------------------------------------------------------------------------- entry point


def _combine(gate: str, failures: list[TypedDiagnostic], inconclusive: list[TypedDiagnostic]) -> GateResult:
    def uniq(items: list[TypedDiagnostic]) -> tuple[TypedDiagnostic, ...]:
        seen: dict[tuple[tuple[str, str], ...], TypedDiagnostic] = {}
        for d in items:
            seen.setdefault(tuple(sorted(d.to_dict().items())), d)
        return tuple(seen[k] for k in sorted(seen))

    if failures:
        return GateResult(gate, Verdict.FAILED, uniq(failures + inconclusive))
    if inconclusive:
        return GateResult(gate, Verdict.INCONCLUSIVE, uniq(inconclusive))
    return GateResult(gate, Verdict.VERIFIED, ())


def _overall(gates: Iterable[GateResult]) -> Verdict:
    gates = tuple(gates)
    present = {g.gate for g in gates}
    if any(g.verdict is Verdict.FAILED for g in gates):
        return Verdict.FAILED
    if any(g.verdict is Verdict.INCONCLUSIVE for g in gates) or not set(GATES) <= present:
        return Verdict.INCONCLUSIVE
    return Verdict.VERIFIED


def _early(attempt: int, gate: str, verdict: Verdict, code: str, digests: Mapping[str, Any] | None = None) -> VerifyPatchResult:
    return VerifyPatchResult(
        verdict=verdict,
        gates=(GateResult(gate, verdict, (TypedDiagnostic(gate=gate, code=code),)),),
        digests=dict(digests or {}),
        attempt=attempt,
    )


def verify_patch(
    *,
    baseline_tendcf_snapshot: Path,
    base_site_dir: Path,
    candidate_site_dir: Path,
    target: TargetDefectSpec,
    oracle: OracleFn,
    approved_coordinates: Iterable[ApprovedCoordinate],
    approved_baseline_goal_sha256: Mapping[str, str],
    job_a_manifest_path: Path | None = None,
    require_job_a: bool = True,
    job_b_handoff_manifest_sha256: str | None = None,
    expected_head_commit: str | None = None,
    expected_head_tree: str | None = None,
    expected_baseline_snapshot_sha256: str | None = None,
    expected_candidate_tree_sha256: str | None = None,
    fleet_manifest_relpath: str = "fleet.yml",
    site_lock_relpath: str = "site.lock",
    input_cache: Path | None = None,
    pw_dir_resolver: Callable[[str], str | None] | None = None,
    attempt: int = 0,
) -> VerifyPatchResult:
    """Run `V1`-`V4` and return a 3-valued verdict.  Never raises for an expected refusal.

    `attempt` is the caller's retry counter (0 = first try); more than `MAX_RETRIES`
    retries is refused as `FAILED` before any work.
    """
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0 or attempt > MAX_RETRIES:
        return _early(0, "PRE", Verdict.FAILED, "E_RETRY_BUDGET_EXCEEDED")
    try:
        baseline = _load_baseline(
            baseline_tendcf_snapshot, (base_site_dir, candidate_site_dir), expected_baseline_snapshot_sha256
        )
    except _BaselineSnapshotError:
        return _early(attempt, "PRE", Verdict.INCONCLUSIVE, "E_BASELINE_SNAPSHOT_INVALID")
    except Exception:  # noqa: BLE001
        return _early(attempt, "PRE", Verdict.INCONCLUSIVE, "E_BASELINE_SNAPSHOT_INVALID")
    digests: dict[str, Any] = {"baseline_snapshot_sha256": baseline.sha256}
    try:
        return _verify(
            baseline=baseline,
            digests=digests,
            base_site_dir=Path(base_site_dir),
            candidate_site_dir=Path(candidate_site_dir),
            target=target,
            oracle=oracle,
            approved_coordinates=tuple(approved_coordinates),
            approved_baseline_goal_sha256=approved_baseline_goal_sha256,
            job_a_manifest_path=job_a_manifest_path,
            require_job_a=require_job_a,
            job_b_handoff_manifest_sha256=job_b_handoff_manifest_sha256,
            expected_head_commit=expected_head_commit,
            expected_head_tree=expected_head_tree,
            expected_candidate_tree_sha256=expected_candidate_tree_sha256,
            fleet_manifest_relpath=fleet_manifest_relpath,
            site_lock_relpath=site_lock_relpath,
            input_cache=input_cache,
            pw_dir_resolver=pw_dir_resolver,
            attempt=attempt,
        )
    except _GateStop as stop:
        gate = stop.diagnostic.gate
        return VerifyPatchResult(
            verdict=stop.verdict,
            gates=(GateResult(gate, stop.verdict, (stop.diagnostic,)),),
            digests=digests,
            attempt=attempt,
        )
    except Exception:  # noqa: BLE001 - an unexpected fault is INCONCLUSIVE, never VERIFIED and never narrated
        return _early(attempt, "PRE", Verdict.INCONCLUSIVE, "E_INTERNAL_ERROR", digests)


def _verify(
    *,
    baseline: _Baseline,
    digests: dict[str, Any],
    base_site_dir: Path,
    candidate_site_dir: Path,
    target: TargetDefectSpec,
    oracle: OracleFn,
    approved_coordinates: tuple[ApprovedCoordinate, ...],
    approved_baseline_goal_sha256: Mapping[str, str],
    job_a_manifest_path: Path | None,
    require_job_a: bool,
    job_b_handoff_manifest_sha256: str | None,
    expected_head_commit: str | None,
    expected_head_tree: str | None,
    expected_candidate_tree_sha256: str | None,
    fleet_manifest_relpath: str,
    site_lock_relpath: str,
    input_cache: Path | None,
    pw_dir_resolver: Callable[[str], str | None] | None,
    attempt: int,
) -> VerifyPatchResult:
    tree_before = _tree_digest(candidate_site_dir)
    digests["candidate_tree_sha256"] = tree_before

    # ---- V1
    opts = {"fleet_relpath": fleet_manifest_relpath, "site_lock_relpath": site_lock_relpath, "input_cache": input_cache}
    base = _compile_site(base_site_dir, baseline, **opts)
    cand = _compile_site(candidate_site_dir, baseline, **opts)
    digests["baseline_goal_sha256"] = {n: c.sha256 for n, c in base.items()}
    digests["candidate_goal_sha256"] = {n: c.sha256 for n, c in cand.items()}
    v1_bad = _positive_coverage(base) + _positive_coverage(cand)
    if not base or not cand:
        v1_bad.append(TypedDiagnostic(gate="V1", code="E_V1_EMPTY_COVERAGE"))
    v1 = _combine("V1", [], v1_bad)
    if v1.verdict is not Verdict.VERIFIED:
        return VerifyPatchResult(Verdict.INCONCLUSIVE, (v1,), digests, attempt)
    hosts = sorted(set(base) & set(cand))
    base_c = {h: base[h] for h in hosts}
    cand_c = {h: cand[h] for h in hosts}
    approved = _approved_index(approved_coordinates)
    gates: list[GateResult] = [v1]

    # ---- V2
    v2_fail: list[TypedDiagnostic] = []
    v2_inc: list[TypedDiagnostic] = []
    base_res = cand_res = None
    try:
        base_res = _run_oracle(oracle, "base", base_c)
        cand_res = _run_oracle(oracle, "candidate", cand_c)
    except _GateStop as stop:
        v2_inc.append(stop.diagnostic)
    tkey = target.key()
    tgrant = approved.get((target.host, target.domain, target.kind, target.entry_id))
    if target.host not in cand_c or target.host not in base_c:
        v2_inc.append(_key_diag("V2", "E_V2_BASE_NOT_REPRODUCED", tkey))
    elif base_res is not None and cand_res is not None:
        if tkey not in base_res.findings and base_res.expected_satisfied is not False:
            v2_inc.append(_key_diag("V2", "E_V2_BASE_NOT_REPRODUCED", tkey))
        else:
            if tkey in cand_res.findings or cand_res.expected_satisfied is not True:
                v2_fail.append(_key_diag("V2", "E_V2_DEFECT_UNRESOLVED", tkey))
            present = _entry(cand_c[target.host].goal, target.domain, target.kind, target.entry_id)
            gone = present is None or (isinstance(present, Mapping) and present.get("state") == "absent")
            if gone and not (tgrant is not None and tgrant.allow_absent):
                v2_fail.append(_key_diag("V2", "E_V2_TARGET_DROPPED", tkey))
    gates.append(_combine("V2", v2_fail, v2_inc))

    # ---- V3
    v3_fail: list[TypedDiagnostic] = []
    v3_inc: list[TypedDiagnostic] = []
    if base_res is not None and cand_res is not None:
        bc, cc = Counter(base_res.findings), Counter(cand_res.findings)
        for key in sorted(cc, key=lambda k: (k.host, k.domain, k.kind, k.entry_id, k.rule_id, k.field or "")):
            if cc[key] > bc.get(key, 0):
                v3_fail.append(_key_diag("V3", "E_V3_FINDING_REGRESSION", key))
    else:
        v3_inc.append(TypedDiagnostic(gate="V3", code="E_V2_ORACLE_EMPTY"))
    diffs = _compute_diffs(baseline, base_c, cand_c)
    sf, si = _structural_checks(baseline, base_c, cand_c, diffs, approved, pw_dir_resolver)
    v3_fail += sf
    v3_inc += si
    gates.append(_combine("V3", v3_fail, v3_inc))

    # ---- V4
    v4_fail: list[TypedDiagnostic] = []
    v4_inc: list[TypedDiagnostic] = []
    for name in sorted(set(base) ^ set(cand)):
        v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name))
    for name, bch in sorted(base.items()):
        pinned = approved_baseline_goal_sha256.get(name)
        if pinned != bch.sha256:
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_BASELINE_DIGEST_MISMATCH", host=name, digest=bch.sha256))
    for name in hosts:
        hd = diffs[name]
        if hd.error:
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_MISMATCH", host=name))
            continue
        if hd.diff is None:
            continue
        try:
            baseline.enforce.verify_diff_matches_goals(
                copy.deepcopy(base_c[name].goal), copy.deepcopy(cand_c[name].goal), hd.diff, cand_c[name].goal["host"]
            )
        except Exception:  # noqa: BLE001
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_MISMATCH", host=name))
            continue
        if "version_bump" in hd.diff:
            v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name))
        for dom, kind, eid, _hunk in _hunks(hd.diff):
            if (name, dom, kind, eid) not in approved:
                v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name, domain=dom, kind=kind, entry_id=eid))
        for dom in sorted(hd.diff.get("coverage_changes") or {}):
            if not any(h == name and d == dom for (h, d, _k, _e) in approved):
                v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_DIFF_OUT_OF_SCOPE", host=name, domain=dom))
    jf, ji, manifest_sha = _job_a_binding(
        cand,
        schemas=baseline.schemas,
        manifest_path=job_a_manifest_path,
        require=require_job_a,
        handoff_sha256=job_b_handoff_manifest_sha256,
        expected_head_commit=expected_head_commit,
        expected_head_tree=expected_head_tree,
    )
    v4_fail += jf
    v4_inc += ji
    if manifest_sha is not None:
        digests["job_a_manifest_sha256"] = manifest_sha
    if expected_candidate_tree_sha256 is not None and expected_candidate_tree_sha256 != tree_before:
        v4_fail.append(TypedDiagnostic(gate="V4", code="E_V4_JOB_A_MANIFEST_MISMATCH", digest=tree_before))
    gates.append(_combine("V4", v4_fail, v4_inc))

    # The candidate must be the same bytes at the end as at the start (TOCTOU between stages).
    if _tree_digest(candidate_site_dir) != tree_before:
        gates.append(GateResult("V4", Verdict.INCONCLUSIVE, (TypedDiagnostic(gate="V4", code="E_V4_TREE_DIGEST_FAILED", digest=tree_before),)))

    digests["candidate_binding_sha256"] = _sha(
        rfc8785.dumps(
            {
                "baseline_snapshot": baseline.sha256,
                "baseline_goals": digests["baseline_goal_sha256"],
                "candidate_goals": digests["candidate_goal_sha256"],
                "candidate_tree": tree_before,
                "job_a_manifest": manifest_sha,
            }
        )
    )
    return VerifyPatchResult(_overall(gates), tuple(gates), digests, attempt)
