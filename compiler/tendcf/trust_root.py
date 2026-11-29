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
    administrator bypass (`enforce_admins: true`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785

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


class TrustRootError(LockfileError):
    """Site trust-root loading or Gate 1 trust-root verification failed closed."""


@dataclass(frozen=True)
class SiteTrustRoot:
    """Validated site trust-root declaration."""

    tendcf_url: str
    tendcf_branches: tuple[str, ...]
    without_ai: str = DEFAULT_WITHOUT_AI
    schema_version: int = TRUST_ROOT_SCHEMA_VERSION
    path: Path | None = None
    sha256: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tendcf": {
                "url": self.tendcf_url,
                "branches": list(self.tendcf_branches),
            },
            "external_import": {
                "without_ai": self.without_ai,
            },
        }

    def canonical_bytes(self) -> bytes:
        return rfc8785.dumps(self.to_canonical_dict())

    def policy_key(self) -> tuple[str, tuple[str, ...], str]:
        return (
            canonicalize_git_https_url(self.tendcf_url),
            tuple(sorted(self.tendcf_branches)),
            self.without_ai,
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
    """Structured Gate 1 / Gate 5 privileged-change signals comparing base vs head."""

    trust_root_changed: bool
    without_ai_lowered: bool
    tendcf_pin_changed: bool
    added_inputs: tuple[str, ...]
    removed_inputs: tuple[str, ...]
    changed_urls: tuple[str, ...]
    changed_revs: tuple[str, ...]

    @property
    def requires_ceremony_marker(self) -> bool:
        return bool(
            self.trust_root_changed
            or self.without_ai_lowered
            or self.added_inputs
            or self.changed_urls
        )


def canonicalize_git_https_url(url: str) -> str:
    """Return canonical HTTPS git URL for exact repository identity comparison."""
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
    if segments[-1].endswith(".git") and len(segments[-1]) > 4:
        segments[-1] = segments[-1][:-4]
    if norm_auth == "github.com":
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

    allowed_top = {"schema_version", "tendcf", "external_import"}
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
    # Also enforces strict HTTPS + no dot-segments.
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

    return SiteTrustRoot(
        tendcf_url=url,
        tendcf_branches=tuple(branches),
        without_ai=without_ai,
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
        # Tags (refs/tags/*), PR refs (refs/pull/*), notes, etc. are NOT allowed branches!
        return None
    return ref


def verify_gate1_tendcf_pin(
    locked_tendcf: LockedInput,
    trust_root: SiteTrustRoot = DEFAULT_TRUST_ROOT,
) -> str:
    """Enforce Gate 1 tendcf `url` and `ref` allowlist against `trust_root` (returns matched branch).

    Refuses outright on mismatch (never overridden by a per-PR ceremony marker;
    `docs/architecture/change-process.md` §2 rule 6, §6 gate 1).
    """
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
    base_trust_root: SiteTrustRoot,
    head_trust_root: SiteTrustRoot,
    base_lock: SiteLock | None,
    head_lock: SiteLock,
) -> tuple[str, Gate1PrivilegedChanges]:
    """Verify Gate 1 PR invariants strictly reading the trust root from the protected base.

    Enforces `docs/architecture/change-process.md` §2 rule 6:
      1. `head_lock.inputs['tendcf']` is ALWAYS validated against `base_trust_root`
         (NEVER `head_trust_root`), so a trust-root change takes effect only after merge.
      2. A PR that changes the trust-root declaration may NOT also move the `tendcf` pin.
      3. Computes structured privileged-change signals for Gate 1 / Gate 5 holds.
    """
    trust_root_changed = base_trust_root.policy_key() != head_trust_root.policy_key()
    without_ai_lowered = is_without_ai_lowered(
        base_trust_root.without_ai, head_trust_root.without_ai
    )

    # Always judge head_lock's tendcf pin against PROTECTED BASE trust root!
    matched_branch = verify_gate1_tendcf_pin(head_lock.inputs["tendcf"], base_trust_root)

    tendcf_pin_changed = False
    added_inputs: list[str] = []
    removed_inputs: list[str] = []
    changed_urls: list[str] = []
    changed_revs: list[str] = []

    if base_lock is not None:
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

        base_names = set(base_lock.inputs.keys())
        head_names = set(head_lock.inputs.keys())
        added_inputs = sorted(head_names - base_names)
        removed_inputs = sorted(base_names - head_names)
        for name in sorted(base_names & head_names):
            b = base_lock.inputs[name]
            h = head_lock.inputs[name]
            if canonicalize_git_https_url(b.url) != canonicalize_git_https_url(h.url):
                changed_urls.append(name)
            if b.rev != h.rev or b.tree != h.tree:
                changed_revs.append(name)
    elif trust_root_changed:
        # Without a base site.lock, a PR modifying trust root cannot be proven not to move tendcf.
        tendcf_pin_changed = True

    return matched_branch, Gate1PrivilegedChanges(
        trust_root_changed=trust_root_changed,
        without_ai_lowered=without_ai_lowered,
        tendcf_pin_changed=tendcf_pin_changed,
        added_inputs=tuple(added_inputs),
        removed_inputs=tuple(removed_inputs),
        changed_urls=tuple(changed_urls),
        changed_revs=tuple(changed_revs),
    )


def verify_branch_protection_snapshot(
    payload: Mapping[str, Any],
    *,
    repo: str,
    branch: str,
) -> BranchProtectionCheck:
    """Verify the four operator-ruled branch protection properties fail-closed.

    Accepts either:
      - GitHub REST `/repos/{owner}/{repo}/branches/{branch}/protection` JSON payload, OR
      - A normalized dict with explicit booleans (`required_review`, `no_force_push`,
        `no_deletion`, `no_admin_bypass`).
    """
    if not isinstance(payload, Mapping):
        raise TrustRootError(
            f"branch protection payload for {repo}:{branch} must be a JSON object"
        )

    # 1. Required review
    if "required_pull_request_reviews" in payload:
        pr_rev = payload.get("required_pull_request_reviews")
        if isinstance(pr_rev, Mapping):
            cnt = pr_rev.get("required_approving_review_count")
            required_review = (
                isinstance(cnt, int) and not isinstance(cnt, bool) and cnt >= 1
            )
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
    )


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
            "pass an offline --branch-protection-file snapshot for non-GitHub forges"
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

    check = verify_branch_protection_snapshot(payload, repo=slug, branch=branch)
    if not check.ok:
        raise TrustRootError(
            f"Gate 1 REFUSED: branch {slug}:{branch} fails required protection rules "
            f"(missing: {', '.join(check.missing)}; change-process.md §6 gate 1)"
        )
    return check
