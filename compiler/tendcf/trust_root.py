"""Site trust-root declaration loader and Gate 1 verification (`site-trust-root.json`).

Implements Step 6c Gate 1 trust-root rules (`docs/architecture/change-process.md`
§2 rule 6, §6 gate 1; `docs/architecture/plugin-layout.md` §4 "The tendcf pin",
operator rulings 16 and 17):

  - The site trust root declares the accepted `tendcf` repository HTTPS URL and
    protected branch allowlist (default: `https://github.com/frdminc/tendcf` and
    `("master",)`), plus `external_import.without_ai` (`"require-human-ack"` by
    default). It is neither TUF `root` metadata nor DC-1's device-local trust root.
  - Gate 1 ALWAYS reads the trust-root declaration from the protected base, never
    from the pull request under test. A pull request that changes the trust-root
    declaration may not also move the `tendcf` pin.
  - A `tendcf` pin pointing at any other `url` or `ref` is refused outright (never
    admitted by a per-PR ceremony marker).
  - Every declared `tendcf` branch must satisfy all four operator-ruled branch
    protection requirements: required review, no force-push, no deletion, and no
    administrator bypass (`enforce_admins: true`), with evidence bound to the
    exact repository, branch, and verification run/timestamp.
  - Local `external_import.without_ai` callers inherit the trusted site policy as
    a floor and may only tighten (never weaken) it.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785

from .ed25519_verify import (
    Ed25519VerificationError,
    parse_ed25519_public_key,
    verify_signed_jcs_object,
)
from .lockfile import (
    LockfileError,
    LockedInput,
    SiteLock,
    _check_depth_and_nfc,
    _reject_duplicate_keys,
    open_trusted_dir_fd,
    read_regular_file_from_dir_fd,
    validate_site_lock_ref,
    validate_site_lock_url,
)
from .sitemodel import Schemas

TRUST_ROOT_FILENAME = "site-trust-root.json"
TRUST_ROOT_SCHEMA_VERSION = 1
MAX_TRUST_ROOT_BYTES = 64 * 1024
MAX_TRUST_ROOT_BRANCHES = 32
MAX_TRUST_ROOT_DEPTH = 16
MAX_BRANCH_PROTECTION_RESPONSE_BYTES = 256 * 1024
DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS = 3600
MAX_CLOCK_FUTURE_SKEW_SECONDS = 60
DEFAULT_GITHUB_API_TIMEOUT = 15.0

DEFAULT_TENDCF_URL = "https://github.com/frdminc/tendcf"
DEFAULT_TENDCF_BRANCHES: tuple[str, ...] = ("master",)
DEFAULT_WITHOUT_AI = "require-human-ack"

WITHOUT_AI_VALUES: tuple[str, ...] = ("warn", "require-human-ack", "refuse")
_WITHOUT_AI_STRICTNESS: dict[str, int] = {
    "warn": 0,
    "require-human-ack": 1,
    "refuse": 2,
}
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}\Z")


def _validate_run_id(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not _RUN_ID_RE.match(value):
        raise TrustRootError(
            f"{label} must be a 1..128-char ASCII identifier matching "
            f"[A-Za-z0-9][A-Za-z0-9._:@/-]* with no whitespace, got {value!r}"
        )
    return value


MAX_TRUST_ROOT_KEYS = 32
BRANCH_PROTECTION_ATTESTATION_KIND = "gate1-branch-protection"


class TrustRootError(LockfileError):
    """Site trust-root loading or Gate 1 trust-root verification failed closed."""


@dataclass(frozen=True)
class SiteTrustRoot:
    """Validated site trust-root declaration."""

    tendcf_url: str
    tendcf_branches: tuple[str, ...]
    without_ai: str = DEFAULT_WITHOUT_AI
    ceremony_keys: tuple[str, ...] = ()
    attestation_keys: tuple[str, ...] = ()
    schema_version: int = TRUST_ROOT_SCHEMA_VERSION
    path: Path | None = None
    sha256: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "tendcf": {
                "url": self.tendcf_url,
                "branches": list(self.tendcf_branches),
            },
            "external_import": {
                "without_ai": self.without_ai,
            },
        }
        if self.ceremony_keys:
            out["ceremony_keys"] = list(self.ceremony_keys)
        if self.attestation_keys:
            out["attestation_keys"] = list(self.attestation_keys)
        return out

    def canonical_bytes(self) -> bytes:
        return rfc8785.dumps(self.to_canonical_dict())

    def policy_key(self) -> tuple[str, tuple[str, ...], str, tuple[str, ...], tuple[str, ...]]:
        return (
            canonicalize_git_https_url(self.tendcf_url),
            tuple(sorted(self.tendcf_branches)),
            self.without_ai,
            tuple(sorted(self.ceremony_keys)),
            tuple(sorted(self.attestation_keys)),
        )


DEFAULT_TRUST_ROOT = SiteTrustRoot(
    tendcf_url=DEFAULT_TENDCF_URL,
    tendcf_branches=DEFAULT_TENDCF_BRANCHES,
    without_ai=DEFAULT_WITHOUT_AI,
)


@dataclass(frozen=True)
class BranchProtectionCheck:
    """Result of verifying the four operator-ruled branch protection properties."""

    repo: str
    branch: str
    required_review: bool
    no_force_push: bool
    no_deletion: bool
    no_admin_bypass: bool
    missing: tuple[str, ...]
    checked_at: str | None = None
    run_id: str | None = None

    @property
    def ok(self) -> bool:
        return (
            self.required_review
            and self.no_force_push
            and self.no_deletion
            and self.no_admin_bypass
            and not self.missing
        )


@dataclass(frozen=True)
class Gate1PrivilegedChanges:
    """Structured Gate 1 / Gate 5 privileged-change signals comparing protected base vs PR head."""

    trust_root_changed: bool
    without_ai_lowered: bool
    tendcf_pin_changed: bool
    added_inputs: tuple[str, ...]
    removed_inputs: tuple[str, ...]
    changed_urls: tuple[str, ...]
    changed_revs: tuple[str, ...]
    non_descendant_pins: tuple[str, ...] = ()
    unresolved_descent_pins: tuple[str, ...] = ()

    @property
    def requires_ceremony_marker(self) -> bool | None:
        """True if privileged change confirmed; None (unresolved) if changed revs lack descent proof; else False."""
        if (
            self.trust_root_changed
            or self.without_ai_lowered
            or self.added_inputs
            or self.changed_urls
            or self.non_descendant_pins
        ):
            return True
        if self.unresolved_descent_pins:
            return None
        return False


def canonicalize_git_https_url(url: str) -> str:
    """Return canonical HTTPS git URL for exact repository identity comparison.

    Only strips an optional trailing `.git` suffix and folds path case on `github.com`
    (where GitHub treats `<owner>/<repo>` and `<owner>/<repo>.git` as aliases). Custom
    HTTPS hosts preserve exact path bytes and `.git` suffixes so distinct endpoints
    cannot be conflated.
    """
    err = validate_site_lock_url(url)
    if err is not None:
        raise TrustRootError(f"invalid HTTPS git URL {url!r}: {err}")
    rest = url[len("https://") :]
    authority, path_part = rest.split("/", 1)
    if ":" in authority:
        host, port_s = authority.rsplit(":", 1)
        port = int(port_s)
        norm_auth = host.lower() if port == 443 else f"{host.lower()}:{port}"
    else:
        host = authority
        norm_auth = host.lower()

    segments = path_part.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise TrustRootError(
            f"invalid HTTPS git URL {url!r}: path must not contain empty, '.', or '..' segments"
        )
    if norm_auth == "github.com":
        if segments[-1].endswith(".git") and len(segments[-1]) > 4:
            segments[-1] = segments[-1][:-4]
        segments = [seg.lower() for seg in segments]
    return f"https://{norm_auth}/" + "/".join(segments)


def validate_without_ai_mode(mode: str) -> str:
    if not isinstance(mode, str) or mode not in _WITHOUT_AI_STRICTNESS:
        raise TrustRootError(
            f"invalid external_import.without_ai value {mode!r} "
            f"(expected one of: {', '.join(WITHOUT_AI_VALUES)})"
        )
    return mode


def is_without_ai_lowered(base_mode: str, head_mode: str) -> bool:
    validate_without_ai_mode(base_mode)
    validate_without_ai_mode(head_mode)
    return _WITHOUT_AI_STRICTNESS[head_mode] < _WITHOUT_AI_STRICTNESS[base_mode]


def resolve_effective_without_ai(
    *,
    site_policy: str,
    cli_override: str | None = None,
) -> str:
    """Derive effective local `without_ai` policy using `site_policy` as a non-weakenable floor."""
    floor = validate_without_ai_mode(site_policy)
    if cli_override is None:
        return floor
    requested = validate_without_ai_mode(cli_override)
    if _WITHOUT_AI_STRICTNESS[requested] < _WITHOUT_AI_STRICTNESS[floor]:
        raise TrustRootError(
            f"REFUSED: cannot weaken site external_import.without_ai policy from {floor!r} "
            f"to {requested!r} via CLI flag (callers may only tighten the site policy)"
        )
    return requested


def _validate_branch_name(branch: Any, *, label: str) -> str:
    if not isinstance(branch, str) or not branch:
        raise TrustRootError(f"{label}: branch name must be a non-empty string")
    if branch.startswith("refs/"):
        raise TrustRootError(
            f"{label}: branch {branch!r} must be a short branch name (omit 'refs/heads/')"
        )
    if len(branch) > 200:
        raise TrustRootError(f"{label}: branch {branch!r} exceeds 200 characters")
    ref_err = validate_site_lock_ref(branch)
    if ref_err is not None:
        raise TrustRootError(f"{label}: invalid branch {branch!r}: {ref_err}")
    return branch


def _parse_trust_root_bytes(
    raw: bytes,
    path: Path,
    *,
    schemas: Schemas | None = None,
) -> SiteTrustRoot:
    if len(raw) > MAX_TRUST_ROOT_BYTES:
        raise TrustRootError(
            f"{path}: size {len(raw)} exceeds maximum {MAX_TRUST_ROOT_BYTES} bytes"
        )
    if raw.endswith((b"\n", b"\r")):
        raise TrustRootError(
            f"{path}: canonical RFC 8785 site trust root must not have a trailing newline"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TrustRootError(f"{path}: invalid UTF-8: {exc}") from exc
    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, LockfileError) as exc:
        raise TrustRootError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise TrustRootError(f"{path}: root must be a JSON object")

    _check_depth_and_nfc(data, max_depth=MAX_TRUST_ROOT_DEPTH, path=path)

    try:
        canonical = rfc8785.dumps(data)
    except Exception as exc:
        raise TrustRootError(f"{path}: cannot serialize canonical RFC 8785 JSON: {exc}") from exc
    if raw != canonical:
        raise TrustRootError(
            f"{path}: bytes are not canonical RFC 8785 (JCS) JSON "
            "(sorted keys, compact separators, no trailing newline)"
        )

    if schemas is not None:
        schema_errs = schemas.errors("site-trust-root.schema.json", data)
        if schema_errs:
            raise TrustRootError(f"{path}: " + "; ".join(schema_errs))

    allowed_top = {"schema_version", "tendcf", "external_import", "ceremony_keys", "attestation_keys"}
    extra_top = sorted(set(data.keys()) - allowed_top)
    if extra_top:
        raise TrustRootError(f"{path}: unexpected top-level fields: {', '.join(extra_top)}")
    sv = data.get("schema_version")
    if isinstance(sv, bool) or sv != TRUST_ROOT_SCHEMA_VERSION:
        raise TrustRootError(
            f"{path}: schema_version must be {TRUST_ROOT_SCHEMA_VERSION}, got {sv!r}"
        )

    tendcf_obj = data.get("tendcf")
    if not isinstance(tendcf_obj, dict):
        raise TrustRootError(f"{path}: missing required 'tendcf' object")
    extra_t = sorted(set(tendcf_obj.keys()) - {"url", "branches"})
    if extra_t:
        raise TrustRootError(f"{path}: unexpected tendcf fields: {', '.join(extra_t)}")

    url = tendcf_obj.get("url")
    if not isinstance(url, str):
        raise TrustRootError(f"{path}: tendcf.url must be a string")
    canonicalize_git_https_url(url)

    branches_raw = tendcf_obj.get("branches")
    if not isinstance(branches_raw, list) or not branches_raw:
        raise TrustRootError(f"{path}: tendcf.branches must be a non-empty list")
    if len(branches_raw) > MAX_TRUST_ROOT_BRANCHES:
        raise TrustRootError(
            f"{path}: tendcf.branches exceeds maximum {MAX_TRUST_ROOT_BRANCHES} entries"
        )
    seen_branches: set[str] = set()
    branches: list[str] = []
    for br in branches_raw:
        validated = _validate_branch_name(br, label=str(path))
        if validated in seen_branches:
            raise TrustRootError(f"{path}: duplicate branch {validated!r} in tendcf.branches")
        seen_branches.add(validated)
        branches.append(validated)

    without_ai = DEFAULT_WITHOUT_AI
    ext_imp = data.get("external_import")
    if ext_imp is not None:
        if not isinstance(ext_imp, dict):
            raise TrustRootError(f"{path}: external_import must be an object")
        extra_ext = sorted(set(ext_imp.keys()) - {"without_ai"})
        if extra_ext:
            raise TrustRootError(
                f"{path}: unexpected external_import fields: {', '.join(extra_ext)}"
            )
        if "without_ai" not in ext_imp:
            raise TrustRootError(f"{path}: external_import requires 'without_ai'")
        without_ai = validate_without_ai_mode(ext_imp["without_ai"])

    def _parse_key_list(field_name: str) -> tuple[str, ...]:
        raw_list = data.get(field_name)
        if raw_list is None:
            return ()
        if not isinstance(raw_list, list) or not raw_list:
            raise TrustRootError(f"{path}: {field_name} must be a non-empty array when present")
        if len(raw_list) > MAX_TRUST_ROOT_KEYS:
            raise TrustRootError(
                f"{path}: {field_name} exceeds maximum {MAX_TRUST_ROOT_KEYS} keys"
            )
        seen_k: set[str] = set()
        out_k: list[str] = []
        for k in raw_list:
            try:
                parse_ed25519_public_key(k, label=f"{path} {field_name}")
            except Ed25519VerificationError as exc:
                raise TrustRootError(str(exc)) from exc
            assert isinstance(k, str)
            if k in seen_k:
                raise TrustRootError(f"{path}: duplicate key {k!r} in {field_name}")
            seen_k.add(k)
            out_k.append(k)
        return tuple(out_k)

    ceremony_keys = _parse_key_list("ceremony_keys")
    attestation_keys = _parse_key_list("attestation_keys")
    key_overlap = sorted(set(ceremony_keys) & set(attestation_keys))
    if key_overlap:
        raise TrustRootError(
            f"{path}: ceremony_keys and attestation_keys must be strictly disjoint "
            f"(overlapping key(s): {', '.join(key_overlap)})"
        )

    return SiteTrustRoot(
        tendcf_url=url,
        tendcf_branches=tuple(branches),
        without_ai=without_ai,
        ceremony_keys=ceremony_keys,
        attestation_keys=attestation_keys,
        schema_version=TRUST_ROOT_SCHEMA_VERSION,
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def load_site_trust_root(
    path: Path,
    *,
    schemas: Schemas | None = None,
    site_root_fd: int | None = None,
) -> SiteTrustRoot:
    """Load canonical `site-trust-root.json` via pinned dir-fd (regular non-symlink file)."""
    raw_path = Path(path)
    if "\x00" in str(raw_path):
        raise TrustRootError("trust-root path must not contain NUL bytes")
    if site_root_fd is not None:
        try:
            raw = read_regular_file_from_dir_fd(
                site_root_fd,
                raw_path.name,
                display_path=raw_path,
                max_bytes=MAX_TRUST_ROOT_BYTES,
                label="site trust root",
            )
        except LockfileError as exc:
            raise TrustRootError(str(exc)) from exc
        return _parse_trust_root_bytes(raw, raw_path, schemas=schemas)

    try:
        parent_fd, parent_resolved = open_trusted_dir_fd(
            raw_path.parent, label="site trust root parent directory", nofollow=False
        )
    except LockfileError as exc:
        raise TrustRootError(str(exc)) from exc
    try:
        resolved_display = parent_resolved / raw_path.name
        try:
            raw = read_regular_file_from_dir_fd(
                parent_fd,
                raw_path.name,
                display_path=resolved_display,
                max_bytes=MAX_TRUST_ROOT_BYTES,
                label="site trust root",
            )
        except LockfileError as exc:
            raise TrustRootError(str(exc)) from exc
    finally:
        os.close(parent_fd)
    return _parse_trust_root_bytes(raw, resolved_display, schemas=schemas)


def find_and_load_site_trust_root(
    site_root: Path,
    *,
    schemas: Schemas | None = None,
    site_root_fd: int | None = None,
) -> SiteTrustRoot:
    """Load `<site_root>/site-trust-root.json` if present, else return `DEFAULT_TRUST_ROOT`."""
    owned_fd: int | None = None
    if site_root_fd is None:
        owned_fd, resolved_root = open_trusted_dir_fd(
            site_root, label="site directory", nofollow=False
        )
        dir_fd = owned_fd
    else:
        dir_fd = site_root_fd
        resolved_root = site_root
    try:
        try:
            st = os.lstat(TRUST_ROOT_FILENAME, dir_fd=dir_fd)
        except FileNotFoundError:
            return DEFAULT_TRUST_ROOT
        except OSError as exc:
            raise TrustRootError(
                f"cannot inspect {resolved_root / TRUST_ROOT_FILENAME}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise TrustRootError(
                f"site trust root must be a regular non-symlink file: {resolved_root / TRUST_ROOT_FILENAME}"
            )
        return load_site_trust_root(
            resolved_root / TRUST_ROOT_FILENAME, schemas=schemas, site_root_fd=dir_fd
        )
    finally:
        if owned_fd is not None:
            os.close(owned_fd)


def normalize_tendcf_pin_branch(ref: str) -> str | None:
    """Extract the short branch name from a `tendcf` pin ref, or None if not a branch ref."""
    if not isinstance(ref, str) or not ref:
        return None
    if ref.startswith("refs/heads/"):
        short = ref[len("refs/heads/") :]
        return short if short and not short.startswith("refs/") else None
    if ref.startswith("refs/"):
        return None
    return ref


def verify_gate1_tendcf_pin(
    locked_tendcf: LockedInput,
    trust_root: SiteTrustRoot = DEFAULT_TRUST_ROOT,
) -> str:
    """Enforce Gate 1 tendcf `url` and `ref` allowlist against `trust_root` (returns matched branch)."""
    if locked_tendcf.name != "tendcf":
        raise TrustRootError(
            f"verify_gate1_tendcf_pin called on non-tendcf input {locked_tendcf.name!r}"
        )
    expected_url = canonicalize_git_https_url(trust_root.tendcf_url)
    actual_url = canonicalize_git_https_url(locked_tendcf.url)
    if not hmac.compare_digest(actual_url, expected_url):
        raise TrustRootError(
            f"Gate 1 REFUSED: tendcf pin url {locked_tendcf.url!r} (canonical {actual_url!r}) "
            f"does not match site trust-root tendcf.url {trust_root.tendcf_url!r} "
            "(change-process.md §2 rule 6; a per-PR marker never admits a tendcf fork)"
        )

    short_branch = normalize_tendcf_pin_branch(locked_tendcf.ref)
    if short_branch is None or short_branch not in trust_root.tendcf_branches:
        allowed = ", ".join(trust_root.tendcf_branches)
        raise TrustRootError(
            f"Gate 1 REFUSED: tendcf pin ref {locked_tendcf.ref!r} is not an allowed protected "
            f"branch in site trust root (allowed: {allowed}; change-process.md §6 gate 1)"
        )
    return short_branch


def verify_gate1_pr_invariants(
    *,
    base_trust_root: SiteTrustRoot | None,
    head_trust_root: SiteTrustRoot | None,
    base_lock: SiteLock,
    head_lock: SiteLock,
    release_lock: SiteLock | None = None,
    first_release: bool = False,
    descent_verified: Mapping[str, bool] | None = None,
) -> tuple[str, Gate1PrivilegedChanges]:
    """Verify Gate 1 PR invariants strictly reading the trust root from the protected base.

    Requires explicit `base_lock` and explicit base/head trust-root state (`None` means the
    declaration file was explicitly absent at that revision, using `DEFAULT_TRUST_ROOT`).
    Input additions and URL changes are detected against BOTH `base_lock` (the PR's own
    changes, `change-process.md` §6 gate 2) and `release_lock` (unreleased changes since the
    previous release, `change-process.md` §6 gate 5). Descent is verified against
    `release_lock` even when `head_lock == base_lock`. When `release_lock` is omitted and
    `first_release` is False, descent against the previous release cannot be proven
    (`unresolved`); `first_release=True` represents an authenticated bootstrap release with no
    prior release lock (mutually exclusive with `release_lock`).
    """
    if base_lock is None:
        raise TrustRootError(
            "Gate 1 PR verification requires protected-base site.lock (missing comparison evidence)"
        )
    if first_release and release_lock is not None:
        raise TrustRootError(
            "Gate 1 REFUSED: first_release=True is mutually exclusive with release_lock"
        )

    base_present = base_trust_root is not None
    head_present = head_trust_root is not None
    base_eff = base_trust_root if base_trust_root is not None else DEFAULT_TRUST_ROOT
    head_eff = head_trust_root if head_trust_root is not None else DEFAULT_TRUST_ROOT

    trust_root_changed = (base_present != head_present) or (
        base_eff.policy_key() != head_eff.policy_key()
    )
    without_ai_lowered = is_without_ai_lowered(base_eff.without_ai, head_eff.without_ai)

    # Always judge head_lock's tendcf pin against PROTECTED BASE trust root!
    matched_branch = verify_gate1_tendcf_pin(head_lock.inputs["tendcf"], base_eff)

    base_tendcf = base_lock.inputs["tendcf"]
    head_tendcf = head_lock.inputs["tendcf"]
    tendcf_pin_changed = (
        canonicalize_git_https_url(base_tendcf.url)
        != canonicalize_git_https_url(head_tendcf.url)
        or base_tendcf.ref != head_tendcf.ref
        or base_tendcf.rev != head_tendcf.rev
        or base_tendcf.tree != head_tendcf.tree
    )
    if trust_root_changed and tendcf_pin_changed:
        raise TrustRootError(
            "Gate 1 REFUSED: pull request changes the site trust-root declaration AND moves "
            "the tendcf pin in the same PR (change-process.md §2 rule 6; merge the trust-root "
            "change first, then move the tendcf pin in a later PR)"
        )

    # Preserve PR-relative (base -> head) additions/URL changes alongside release-relative
    # (release -> head) additions/URL changes and descent (`A1`).
    base_names = set(base_lock.inputs.keys())
    head_names = set(head_lock.inputs.keys())
    rel_names = set(release_lock.inputs.keys()) if release_lock is not None else set()

    added_set = set(head_names - base_names)
    removed_set = set(base_names - head_names)
    if release_lock is not None:
        added_set |= head_names - rel_names
        removed_set |= rel_names - head_names
    added_inputs = sorted(added_set)
    removed_inputs = sorted(removed_set)

    changed_urls_set: set[str] = set()
    changed_revs_set: set[str] = set()
    non_descendant: list[str] = []
    unresolved_descent: list[str] = []
    descent_map = descent_verified or {}

    for name in sorted(base_names & head_names):
        b = base_lock.inputs[name]
        h = head_lock.inputs[name]
        if canonicalize_git_https_url(b.url) != canonicalize_git_https_url(h.url):
            changed_urls_set.add(name)
        if b.rev != h.rev or b.tree != h.tree:
            changed_revs_set.add(name)

    if release_lock is not None:
        for name in sorted(rel_names & head_names):
            r = release_lock.inputs[name]
            h = head_lock.inputs[name]
            if canonicalize_git_https_url(r.url) != canonicalize_git_https_url(h.url):
                changed_urls_set.add(name)
            if r.rev != h.rev or r.tree != h.tree:
                changed_revs_set.add(name)
                if name in descent_map:
                    if descent_map[name] is False:
                        non_descendant.append(name)
                else:
                    unresolved_descent.append(name)
    elif not first_release:
        # Even when head == base, without the previous release lock (and not an
        # authenticated first release) we cannot prove that head descends from the last release.
        for name in sorted(head_names):
            unresolved_descent.append(name)

    changed_urls = sorted(changed_urls_set)
    changed_revs = sorted(changed_revs_set)

    return matched_branch, Gate1PrivilegedChanges(
        trust_root_changed=trust_root_changed,
        without_ai_lowered=without_ai_lowered,
        tendcf_pin_changed=tendcf_pin_changed,
        added_inputs=tuple(added_inputs),
        removed_inputs=tuple(removed_inputs),
        changed_urls=tuple(changed_urls),
        changed_revs=tuple(changed_revs),
        non_descendant_pins=tuple(non_descendant),
        unresolved_descent_pins=tuple(unresolved_descent),
    )


def _parse_utc_timestamp(ts: str, *, label: str) -> datetime.datetime:
    if not isinstance(ts, str) or not _RFC3339_UTC_RE.match(ts):
        raise TrustRootError(f"{label}: invalid RFC 3339 UTC timestamp {ts!r}")
    try:
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError as exc:
        raise TrustRootError(f"{label}: invalid calendar timestamp {ts!r}: {exc}") from exc


def _verify_github_protection_url_identity(
    url_val: Any, *, expected_repo: str, expected_branch: str
) -> None:
    if not isinstance(url_val, str) or not url_val.startswith("https://api.github.com/repos/"):
        raise TrustRootError(
            f"branch protection payload url {url_val!r} is missing or not a GitHub protection endpoint"
        )
    quoted_branch = urllib.parse.quote(expected_branch, safe="")
    expected_prefix = f"https://api.github.com/repos/"
    rest = url_val[len(expected_prefix) :]
    parts = rest.split("/branches/", 1)
    if len(parts) != 2 or not parts[1].endswith("/protection"):
        raise TrustRootError(f"branch protection payload url {url_val!r} has invalid shape")
    got_repo = parts[0].lower()
    got_branch_raw = parts[1][: -len("/protection")]
    if got_repo != expected_repo.lower() or (
        got_branch_raw != quoted_branch and urllib.parse.unquote(got_branch_raw) != expected_branch
    ):
        raise TrustRootError(
            f"branch protection payload url {url_val!r} does not match expected "
            f"{expected_repo}:{expected_branch}"
        )


def verify_branch_protection_snapshot(
    payload: Mapping[str, Any],
    *,
    repo: str,
    branch: str,
    checked_at: str | None = None,
    run_id: str | None = None,
    require_payload_identity: bool = True,
) -> BranchProtectionCheck:
    """Verify the four operator-ruled branch protection properties and identity binding fail-closed.

    Accepts either:
      - GitHub REST `/repos/{owner}/{repo}/branches/{branch}/protection` JSON payload
        (must carry `"url"` matching `(repo, branch)` when `require_payload_identity=True`), OR
      - A normalized dict carrying `"repo"` + `"branch"` matching `(repo, branch)` and
        explicit booleans (`required_review`, `no_force_push`, `no_deletion`, `no_admin_bypass`).
    """
    if not isinstance(payload, Mapping):
        raise TrustRootError(
            f"branch protection payload for {repo}:{branch} must be a JSON object"
        )

    if require_payload_identity:
        if "url" in payload:
            _verify_github_protection_url_identity(
                payload.get("url"), expected_repo=repo, expected_branch=branch
            )
        elif "repo" in payload and "branch" in payload:
            got_repo = payload.get("repo")
            got_branch = payload.get("branch")
            if not isinstance(got_repo, str) or not isinstance(got_branch, str):
                raise TrustRootError(
                    f"branch protection payload identity fields must be strings for {repo}:{branch}"
                )
            norm_got = (
                canonicalize_git_https_url(got_repo)
                if got_repo.startswith("https://")
                else got_repo.lower()
            )
            norm_exp = (
                canonicalize_git_https_url(repo) if repo.startswith("https://") else repo.lower()
            )
            if norm_got != norm_exp or got_branch != branch:
                raise TrustRootError(
                    f"branch protection payload identity ({got_repo}:{got_branch}) "
                    f"does not match requested ({repo}:{branch})"
                )
        else:
            raise TrustRootError(
                f"branch protection payload for {repo}:{branch} lacks repository/branch identity "
                "(expected GitHub 'url' or explicit 'repo'+'branch' fields)"
            )

    # 1. Required review
    if "required_pull_request_reviews" in payload:
        pr_rev = payload.get("required_pull_request_reviews")
        if isinstance(pr_rev, Mapping):
            cnt = pr_rev.get("required_approving_review_count")
            required_review = isinstance(cnt, int) and not isinstance(cnt, bool) and cnt >= 1
        else:
            required_review = False
    else:
        required_review = payload.get("required_review") is True

    # 2. No force-push
    if "allow_force_pushes" in payload:
        afp = payload.get("allow_force_pushes")
        no_force_push = isinstance(afp, Mapping) and afp.get("enabled") is False
    else:
        no_force_push = payload.get("no_force_push") is True

    # 3. No deletion
    if "allow_deletions" in payload:
        ad = payload.get("allow_deletions")
        no_deletion = isinstance(ad, Mapping) and ad.get("enabled") is False
    else:
        no_deletion = payload.get("no_deletion") is True

    # 4. No administrator bypass
    if "enforce_admins" in payload:
        ea = payload.get("enforce_admins")
        no_admin_bypass = isinstance(ea, Mapping) and ea.get("enabled") is True
    else:
        no_admin_bypass = payload.get("no_admin_bypass") is True

    missing: list[str] = []
    if not required_review:
        missing.append("required_review")
    if not no_force_push:
        missing.append("no_force_push")
    if not no_deletion:
        missing.append("no_deletion")
    if not no_admin_bypass:
        missing.append("no_admin_bypass")

    return BranchProtectionCheck(
        repo=repo,
        branch=branch,
        required_review=required_review,
        no_force_push=no_force_push,
        no_deletion=no_deletion,
        no_admin_bypass=no_admin_bypass,
        missing=tuple(missing),
        checked_at=checked_at,
        run_id=run_id,
    )


def verify_branch_protection_envelope(
    envelope: Mapping[str, Any],
    *,
    trust_root: SiteTrustRoot,
    expected_run_id: str | None = None,
    max_age_seconds: int = DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
) -> dict[str, BranchProtectionCheck]:
    """Verify an offline multi-branch protection snapshot bound to repo, freshness, run_id, and ALL declared branches."""
    if not isinstance(envelope, Mapping):
        raise TrustRootError("branch protection snapshot envelope must be a JSON object")
    sv = envelope.get("schema_version")
    if isinstance(sv, bool) or sv != 1:
        raise TrustRootError(f"branch protection envelope schema_version must be 1, got {sv!r}")

    env_repo = envelope.get("repo")
    if not isinstance(env_repo, str) or not env_repo:
        raise TrustRootError("branch protection envelope requires 'repo' HTTPS URL")
    exp_canon = canonicalize_git_https_url(trust_root.tendcf_url)
    got_canon = canonicalize_git_https_url(env_repo)
    if not hmac.compare_digest(got_canon, exp_canon):
        raise TrustRootError(
            f"branch protection envelope repo {env_repo!r} does not match trust-root tendcf.url "
            f"{trust_root.tendcf_url!r}"
        )

    run_id = _validate_run_id(envelope.get("run_id"), label="branch protection envelope run_id")
    if expected_run_id is not None:
        exp_run_id = _validate_run_id(expected_run_id, label="expected_run_id")
        if not hmac.compare_digest(run_id.encode("ascii"), exp_run_id.encode("ascii")):
            raise TrustRootError(
                f"Gate 1 REFUSED: branch protection envelope run_id {run_id!r} "
                f"does not match expected consuming run_id {exp_run_id!r}"
            )

    checked_at_raw = envelope.get("checked_at")
    checked_dt = _parse_utc_timestamp(checked_at_raw, label="branch protection envelope checked_at")
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < 0:
        raise TrustRootError(f"max_age_seconds must be a non-negative integer, got {max_age_seconds!r}")
    cur_now = now if now is not None else datetime.datetime.now(datetime.timezone.utc)
    age_s = (cur_now - checked_dt).total_seconds()
    if age_s < -MAX_CLOCK_FUTURE_SKEW_SECONDS:
        raise TrustRootError(
            f"branch protection envelope checked_at {checked_at_raw!r} is in the future"
        )
    if age_s > max_age_seconds:
        raise TrustRootError(
            f"branch protection envelope checked_at {checked_at_raw!r} is stale "
            f"(age {int(age_s)}s > max {max_age_seconds}s)"
        )

    branches_map = envelope.get("branches")
    if not isinstance(branches_map, Mapping):
        raise TrustRootError("branch protection envelope requires 'branches' object")

    repo_id = (
        parse_github_repo_slug(trust_root.tendcf_url)
        if exp_canon.startswith("https://github.com/")
        else exp_canon
    )
    results: dict[str, BranchProtectionCheck] = {}
    for br in trust_root.tendcf_branches:
        if br not in branches_map:
            raise TrustRootError(
                f"Gate 1 REFUSED: branch protection snapshot omits declared protected branch "
                f"{br!r} (all {len(trust_root.tendcf_branches)} trust-root branches must be covered)"
            )
        chk = verify_branch_protection_snapshot(
            branches_map[br],
            repo=repo_id,
            branch=br,
            checked_at=checked_at_raw,
            run_id=run_id,
            require_payload_identity=True,
        )
        if not chk.ok:
            raise TrustRootError(
                f"Gate 1 REFUSED: branch {chk.repo}:{chk.branch} fails required protection rules "
                f"(missing: {', '.join(chk.missing)}; change-process.md §6 gate 1)"
            )
        results[br] = chk
    return results


def is_signed_branch_protection_envelope(envelope: Mapping[str, Any]) -> bool:
    """Return True if the envelope carries any signed-attestation provenance fields."""
    return any(k in envelope for k in ("attestation_kind", "signer", "sig_alg", "signature"))


def verify_signed_branch_protection_attestation(
    raw_bytes: bytes,
    *,
    trust_root: SiteTrustRoot,
    expected_run_id: str | None = None,
    schemas: Schemas | None = None,
    max_age_seconds: int = DEFAULT_BRANCH_PROTECTION_MAX_AGE_SECONDS,
    now: datetime.datetime | None = None,
    label: str = "branch protection attestation",
) -> tuple[dict[str, BranchProtectionCheck], str]:
    """Verify a canonical JCS Ed25519-signed Gate 1 branch-protection attestation (`Step 6d`).

    Returns `(branch_checks_by_branch, verified_signer)`. Refuses non-canonical bytes,
    untrusted signers (must be in protected-base `trust_root.attestation_keys`), wrong
    `attestation_kind`, bad signature, stale `checked_at`, mismatched `expected_run_id`,
    or any missing/weak protection rule across all declared branches.
    """
    if len(raw_bytes) > MAX_BRANCH_PROTECTION_RESPONSE_BYTES:
        raise TrustRootError(
            f"{label}: size {len(raw_bytes)} exceeds maximum {MAX_BRANCH_PROTECTION_RESPONSE_BYTES} bytes"
        )
    if raw_bytes.endswith((b"\n", b"\r")):
        raise TrustRootError(
            f"{label}: canonical RFC 8785 attestation must not have a trailing newline"
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TrustRootError(f"{label}: invalid UTF-8: {exc}") from exc
    try:
        doc = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, LockfileError) as exc:
        raise TrustRootError(f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise TrustRootError(f"{label}: root must be a JSON object")

    _check_depth_and_nfc(doc, max_depth=MAX_TRUST_ROOT_DEPTH, path=Path(label))
    try:
        canon = rfc8785.dumps(doc)
    except Exception as exc:
        raise TrustRootError(f"{label}: cannot serialize RFC 8785 JCS: {exc}") from exc
    if raw_bytes != canon:
        raise TrustRootError(f"{label}: bytes are not canonical RFC 8785 (JCS) JSON")

    if schemas is not None:
        errs = schemas.errors("branch-protection-attestation.schema.json", doc)
        if errs:
            raise TrustRootError(f"{label}: " + "; ".join(errs))

    allowed_top = {
        "schema_version",
        "attestation_kind",
        "repo",
        "run_id",
        "checked_at",
        "branches",
        "signer",
        "sig_alg",
        "signature",
    }
    extra_top = sorted(set(doc.keys()) - allowed_top)
    if extra_top:
        raise TrustRootError(f"{label}: unexpected top-level fields: {', '.join(extra_top)}")

    try:
        verified_signer = verify_signed_jcs_object(
            doc,
            expected_kind=BRANCH_PROTECTION_ATTESTATION_KIND,
            allowed_signers=trust_root.attestation_keys,
            label=label,
        )
    except Ed25519VerificationError as exc:
        raise TrustRootError(str(exc)) from exc

    results = verify_branch_protection_envelope(
        doc,
        trust_root=trust_root,
        expected_run_id=expected_run_id,
        max_age_seconds=max_age_seconds,
        now=now,
    )
    return results, verified_signer


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise TrustRootError(
            f"refusing HTTP {code} redirect while querying GitHub branch protection API"
        )


def parse_github_repo_slug(url: str) -> str:
    """Extract `owner/repo` from a canonical `https://github.com/<owner>/<repo>` URL."""
    canonical = canonicalize_git_https_url(url)
    prefix = "https://github.com/"
    if not canonical.startswith(prefix):
        raise TrustRootError(
            f"online branch-protection query currently supports github.com URLs only (got {url!r}); "
            "pass an offline --branch-protection-file envelope for non-GitHub forges"
        )
    slug = canonical[len(prefix) :]
    parts = slug.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise TrustRootError(f"invalid GitHub repository URL {url!r} (expected owner/repo)")
    return slug


def fetch_github_branch_protection(
    repo_url: str,
    branch: str,
    *,
    token: str | None = None,
    timeout: float = DEFAULT_GITHUB_API_TIMEOUT,
) -> BranchProtectionCheck:
    """Opt-in online query to GitHub's branch protection API for `repo_url` + `branch`."""
    _validate_branch_name(branch, label="branch protection query")
    slug = parse_github_repo_slug(repo_url)
    quoted_branch = urllib.parse.quote(branch, safe="")
    api_url = f"https://api.github.com/repos/{slug}/branches/{quoted_branch}/protection"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "tendcf-gate1/1",
    }
    tok = token if token is not None else os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    req = urllib.request.Request(api_url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BRANCH_PROTECTION_RESPONSE_BYTES + 1)
    except TrustRootError:
        raise
    except urllib.error.HTTPError as exc:
        raise TrustRootError(
            f"GitHub branch protection query for {slug}:{branch} failed (HTTP {exc.code}); "
            "unprotected branch or insufficient token scope"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TrustRootError(
            f"cannot reach GitHub branch protection API for {slug}:{branch}: {exc}"
        ) from exc

    if len(raw) > MAX_BRANCH_PROTECTION_RESPONSE_BYTES:
        raise TrustRootError(
            f"GitHub branch protection response for {slug}:{branch} exceeds "
            f"{MAX_BRANCH_PROTECTION_RESPONSE_BYTES} bytes"
        )
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, LockfileError) as exc:
        raise TrustRootError(
            f"invalid JSON from GitHub branch protection API for {slug}:{branch}: {exc}"
        ) from exc

    now_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    check = verify_branch_protection_snapshot(
        payload, repo=slug, branch=branch, checked_at=now_ts, require_payload_identity=True
    )
    if not check.ok:
        raise TrustRootError(
            f"Gate 1 REFUSED: branch {slug}:{branch} fails required protection rules "
            f"(missing: {', '.join(check.missing)}; change-process.md §6 gate 1)"
        )
    return check


def fetch_all_github_branch_protections(
    trust_root: SiteTrustRoot,
    *,
    token: str | None = None,
    timeout: float = DEFAULT_GITHUB_API_TIMEOUT,
) -> dict[str, BranchProtectionCheck]:
    """Query and verify ALL declared `trust_root.tendcf_branches` against GitHub branch protection."""
    results: dict[str, BranchProtectionCheck] = {}
    for br in trust_root.tendcf_branches:
        results[br] = fetch_github_branch_protection(
            trust_root.tendcf_url, br, token=token, timeout=timeout
        )
    return results
