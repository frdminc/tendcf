#!/usr/bin/env python3
"""Single-writer ADE hook/symlink capsule fixture builder (Phase 1 `U0-3`, issue #98).

Pure-stdlib module (compatible with `python3 -I`) that builds an isolated ops workspace
holding a `#98`-compliant `tendcf-private-<site>` / optional `tendcf-public-<site>` pair, a
`site.lock`, an isolated `input-cache/` directory, and the Site Model for one **single-writer
ADE hook/symlink capsule** across a three-release lifecycle:

  Release 1 (imperative-installer G-6 handoff): `state: absent` tombstones release the
      destinations the imperative installer owns today (the two takeover destinations Release 2
      claims, plus two retired legacy links); the `paseo*` link-writer reservation keeps the
      co-writer's links out of the managed set.
  Release 2 (install): one deterministic `artifact-tree` (read-only skill + hook payload), a
      standalone executable hook helper copied from a digest-verified blob, and two
      `symlink` entries whose targets are `{tree, relpath}` pairs resolving only into the
      digest-bound staged generation tree (never `dev_path`, never a Git checkout).
  Release 3 (signed clean removal): explicit `state: absent` tombstones for the helper and
      both symlinks, keeping the `paseo*` reservation.

Used by the authoring/release tests (`compiler/tests/test_u0_3_ade_capsule_authoring.py`) now
and intended for the `U1` disposable-Mac `state1_vm.py` canary later, so the capsule shape is
declared once. This module compiles nothing and signs nothing: callers drive `tendcf compile`,
`compile_fleet_job_a`, and `tools/release_pipeline.py` over the directories it writes.

All values are synthetic: host `canary-mac`, fixed fake keys, caller-supplied scratch paths.
No real operator paths, hostnames, secrets, or keys appear here.
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent

SITE_SLUG = "canary"
HOST_ID = "canary-mac"
DOMAIN = "ade-user"
BUNDLE = "ade-capsule"
FOREIGN_NAMESPACE = "ade"
TREE_NAME = "ade-capsule-tree"
PUBLIC_RECIPE_URL = "https://github.com/example/tendcf-public-canary.git"
TENDCF_URL = "https://github.com/frdminc/tendcf.git"
TENDCF_REF = "master"
SITE_REPO = "https://github.com/example/tendcf-private-canary"
FAKE_TENDCF_REV = "a" * 40
FAKE_TENDCF_TREE = "b" * 40

# Home-relative destinations (all resolved against the host user's declared home).
HELPER_REL = ".local/libexec/ade/pre-tool-hook"
SKILL_LINK_REL = ".claude/skills/steps"
HOOK_LINK_REL = ".claude/hooks/ade-guard"
LEGACY_SKILL_LINK_REL = ".claude/skills/legacy-ade-skill"
LEGACY_HOOK_LINK_REL = ".claude/hooks/legacy-ade-hook"
PASEO_PREFIX_REL = ".claude/skills/paseo*"
PASEO_SAMPLE_REL = ".claude/skills/paseo-helper"
UNMANAGED_REL = ".claude/settings.local.json"
# A link the imperative installer keeps writing after the transition (it is NOT released).
STILL_IMPERATIVE_REL = ".claude/skills/ade-extra"

# Tree-relative members and payload bytes.
SKILL_RELPATH = "skills/steps"
SKILL_MEMBER = "skills/steps/SKILL.md"
HOOK_RELPATH = "hooks/ade-guard.sh"
SKILL_BYTES = b"# steps\n\nSingle-writer ADE capsule skill (read-only).\n"
HOOK_TREE_BYTES = b"#!/bin/sh\n# ade-guard hook payload (read-only tree member)\necho ade-guard-ok\nexit 0\n"
HOOK_STDOUT = b"ade-guard-ok\n"
HELPER_BYTES = b"#!/bin/sh\n# standalone ADE pre-tool hook helper\nexit 0\n"
HELPER_BLOB_REL = "blobs/pre-tool-hook.sh"
TREE_SOURCE_REL = f"trees/{TREE_NAME}"
UNMANAGED_BYTES = b'{"unmanaged": "operator-owned settings must survive every release"}\n'

RELEASES = (1, 2, 3)

# What the imperative installer links today (home-relative destination -> source relative to its checkout).
IMPERATIVE_LINKS: dict[str, str] = {
    SKILL_LINK_REL: "skills/steps",
    HOOK_LINK_REL: "hooks/ade-guard.sh",
    LEGACY_SKILL_LINK_REL: "skills/legacy-ade-skill",
    LEGACY_HOOK_LINK_REL: "hooks/legacy-ade-hook.sh",
    STILL_IMPERATIVE_REL: "skills/ade-extra",
}
# Destinations Release 1 releases (tombstones); Release 2 then claims the first two.
RELEASED_AT_TRANSITION: tuple[str, ...] = (
    SKILL_LINK_REL,
    HOOK_LINK_REL,
    LEGACY_SKILL_LINK_REL,
    LEGACY_HOOK_LINK_REL,
)

_GIT_ENV_FIXED = {
    "GIT_AUTHOR_NAME": "tendcf-test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "tendcf-test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_AUTHOR_DATE": "2026-12-02T12:00:00Z",
    "GIT_COMMITTER_DATE": "2026-12-02T12:00:00Z",
    # Hermetic: ignore host/system/global config so e.g. `commit.gpgSign=true` never breaks commits.
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
}


class CapsuleFixtureError(RuntimeError):
    """Raised when the fixture cannot build a requested workspace/release."""


@dataclass(frozen=True)
class CapsuleHost:
    """Synthetic single-user macOS host inventory for the capsule (slot `primary`)."""

    host_key: str
    owner: str
    group: str
    home: str
    host_id: str = HOST_ID

    def user_home_flag(self) -> str:
        """Value for `tendcf compile --user-home`."""
        return f"primary={self.owner}:{self.group}:{self.home}"

    def abs_path(self, rel: str) -> str:
        return f"{self.home}/{rel}"


@dataclass(frozen=True)
class CapsuleWorkspace:
    """An isolated `#98` ops workspace holding the capsule's private (and optional public) repo."""

    ops_root: Path
    site: str
    private_dir: Path
    public_dir: Path | None
    input_cache: Path
    host: CapsuleHost

    @property
    def site_lock_path(self) -> Path:
        return self.private_dir / "site.lock"

    @property
    def fleet_path(self) -> Path:
        return self.private_dir / "fleet.yml"

    @property
    def device_trust_path(self) -> Path:
        return self.private_dir / "device-trust.json"

    @property
    def plugins_path(self) -> Path:
        return self.private_dir / "plugins.toml"


@dataclass(frozen=True)
class ForeignPin:
    """Git identity of the pinned foreign recipe repository (`tendcf-public-<site>`)."""

    rev: str
    tree: str


def git(repo: Path, *args: str) -> str:
    """Run one hermetic git command inside `repo` and return stripped stdout."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.fspath(repo.parent), **_GIT_ENV_FIXED}
    res = subprocess.run(
        ["git", "-C", os.fspath(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return res.stdout.strip()


def commit_repo(repo: Path) -> ForeignPin:
    """`git init` (first call) + `add -A` + `commit` with fixed identity/dates; return `(rev, tree)`."""
    if not (repo / ".git").exists():
        git(repo, "init", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-m", "capsule recipe")
    return ForeignPin(rev=git(repo, "rev-parse", "HEAD"), tree=git(repo, "rev-parse", "HEAD^{tree}"))


def policy_tree_sha256() -> str:
    """`sha256:<hex>` of the deterministic `policy/` tarball Job A will package (shared canary helper).

    Loads the adjacent `v11_canary_pack.py` by path (no process-wide `sys.path` change).
    """
    import hashlib

    name = "_ade_capsule_fixture_canary_pack"
    mod = sys.modules.get(name)
    if mod is None:
        spec = importlib.util.spec_from_file_location(name, HERE / "v11_canary_pack.py")
        if spec is None or spec.loader is None:
            raise CapsuleFixtureError("cannot load v11_canary_pack.py next to the fixture")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod  # dataclasses in the module resolve their own module via sys.modules
        spec.loader.exec_module(mod)
    return "sha256:" + hashlib.sha256(mod.build_deterministic_policy_tar_bytes()).hexdigest()


def device_trust_doc(*, owner_key: str, policy_sha: str) -> dict[str, object]:
    """Comprehensive `device-trust` domain for a launchd host (owner advisor key + policy-tree pin)."""
    return {
        "coverage": "comprehensive",
        "entries": {
            "policy-tree": {"tree": {"state": "present", "sha256": policy_sha}},
            "trust-policy": {"consent": {"state": "present", "tier": "operator", "local_yes_required": False}},
            "agent": {
                "tendcf-agent": {"state": "present", "version": "2026-12-03.1", "sha256": "sha256:" + "cc" * 32}
            },
            "advisor-key": {owner_key: {"state": "present", "role": "owner"}},
            "supervisor": {"host": {"state": "present", "name": "launchd"}},
        },
    }


def _entry_yaml(
    kind: str,
    *,
    state: str,
    domain: str,
    bundle: str | None,
    home_path: str,
    extra: str = "",
    host_id: str = HOST_ID,
) -> str:
    lines = [
        f"  - state: {state}" if kind != "link_writers" else f"  - domain: {domain}",
    ]
    if kind != "link_writers":
        lines.append(f"    domain: {domain}")
        if bundle is not None:
            lines.append(f"    bundle: {bundle}")
    lines += [
        "    platforms: [macos]",
        f"    hosts: [{host_id}]",
        "    user: primary",
        f"    home_path: {home_path}",
    ]
    body = "\n".join(lines)
    if extra:
        body += "\n" + textwrap.indent(textwrap.dedent(extra).strip("\n"), "    ")
    return body


def _header(domain_description: str, *, bundle: str | None) -> str:
    out = f"contract_version: 1\ndomains:\n  {DOMAIN}:\n    description: {domain_description}\n"
    if bundle is not None:
        out += f"bundles:\n  {bundle}:\n    description: Single-writer ADE hook/symlink capsule\n    domain: {DOMAIN}\n"
    return out


def _link_writers_yaml(host_id: str) -> str:
    entry = _entry_yaml(
        "link_writers",
        state="present",
        domain=DOMAIN,
        bundle=None,
        home_path=PASEO_PREFIX_REL,
        extra="writer: paseo\nnote: Paseo manages its own skill links under the paseo* basename prefix.",
        host_id=host_id,
    )
    return f"link_writers:\n{entry}\n"


def _tombstones_yaml(rels: tuple[str, ...], *, kind_by_rel: dict[str, str], host_id: str) -> tuple[str, str]:
    files: list[str] = []
    links: list[str] = []
    for rel in rels:
        entry = _entry_yaml(
            kind_by_rel[rel],
            state="absent",
            domain=DOMAIN,
            bundle=None,
            home_path=rel,
            host_id=host_id,
        )
        (files if kind_by_rel[rel] == "files" else links).append(entry)
    files_yaml = ("files:\n" + "\n".join(files) + "\n") if files else ""
    links_yaml = ("symlinks:\n" + "\n".join(links) + "\n") if links else ""
    return files_yaml, links_yaml


def capsule_install_yaml(*, host_id: str = HOST_ID, bundle: str = BUNDLE, with_header: bool = True) -> str:
    """Release-2 body: one tree, one helper file, two tree-bound symlinks, the `paseo*` reservation."""
    tree = textwrap.dedent(
        f"""\
        artifact_trees:
          - name: {TREE_NAME}
            domain: {DOMAIN}
            platforms: [macos]
            hosts: [{host_id}]
            source_dir: {TREE_SOURCE_REL}
            description: Read-only skill and hook payload packaged as a deterministic USTAR archive.
        """
    )
    helper = "files:\n" + _entry_yaml(
        "files",
        state="present",
        domain=DOMAIN,
        bundle=bundle,
        home_path=HELPER_REL,
        extra=f'mode: "0755"\nsource: {HELPER_BLOB_REL}\nconflict_policy: refuse',
        host_id=host_id,
    )
    skill = _entry_yaml(
        "symlinks",
        state="present",
        domain=DOMAIN,
        bundle=bundle,
        home_path=SKILL_LINK_REL,
        extra=f"target:\n  tree: {TREE_NAME}\n  relpath: {SKILL_RELPATH}\nconflict_policy: refuse",
        host_id=host_id,
    )
    hook = _entry_yaml(
        "symlinks",
        state="present",
        domain=DOMAIN,
        bundle=bundle,
        home_path=HOOK_LINK_REL,
        extra=f"target:\n  tree: {TREE_NAME}\n  relpath: {HOOK_RELPATH}\nconflict_policy: refuse",
        host_id=host_id,
    )
    head = _header("Single-writer ADE hook/symlink capsule (comprehensive)", bundle=bundle) if with_header else ""
    return head + tree + helper + "\n" + "symlinks:\n" + skill + "\n" + hook + "\n" + _link_writers_yaml(host_id)


def release_user_scope_yaml(release: int, *, host_id: str = HOST_ID) -> str:
    """Private-site `user-scope.yml` for lifecycle `release` (1, 2, or 3)."""
    if release == 1:
        _, links = _tombstones_yaml(
            RELEASED_AT_TRANSITION,
            kind_by_rel=dict.fromkeys(RELEASED_AT_TRANSITION, "symlinks"),
            host_id=host_id,
        )
        return _header("Single-writer ADE capsule (imperative-installer G-6 handoff)", bundle=BUNDLE) + links + _link_writers_yaml(host_id)
    if release == 2:
        return capsule_install_yaml(host_id=host_id)
    if release == 3:
        files, links = _tombstones_yaml(
            (HELPER_REL, SKILL_LINK_REL, HOOK_LINK_REL),
            kind_by_rel={HELPER_REL: "files", SKILL_LINK_REL: "symlinks", HOOK_LINK_REL: "symlinks"},
            host_id=host_id,
        )
        return _header("Single-writer ADE capsule (signed clean removal)", bundle=BUNDLE) + files + links + _link_writers_yaml(host_id)
    raise CapsuleFixtureError(f"unknown capsule release {release!r}; expected one of {RELEASES}")


def foreign_recipe_user_scope_yaml(*, host_id: str = HOST_ID) -> str:
    """`user-scope.yml` of the pinned foreign `tendcf-public-<site>` recipe (release-2 capsule body)."""
    return capsule_install_yaml(host_id=host_id)


def private_foreign_declaration_yaml() -> str:
    """Private-site `user-scope.yml` that only declares the comprehensive domain a foreign recipe fills."""
    return _header("Private site opts into the comprehensive ADE capsule domain", bundle="site-local")


def write_capsule_payload(root: Path) -> None:
    """Write the release-2 tree sources and helper blob under `root` (private site or foreign repo)."""
    skill_dir = root / TREE_SOURCE_REL / "skills" / "steps"
    hook_dir = root / TREE_SOURCE_REL / "hooks"
    skill_dir.mkdir(parents=True, exist_ok=True)
    hook_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_bytes(SKILL_BYTES)
    hook = hook_dir / "ade-guard.sh"
    hook.write_bytes(HOOK_TREE_BYTES)
    hook.chmod(0o755)  # the compiler preserves the executable distinction; the hook must be invocable
    (root / "blobs").mkdir(parents=True, exist_ok=True)
    (root / HELPER_BLOB_REL).write_bytes(HELPER_BYTES)


def write_site_lock(
    private_dir: Path,
    *,
    tendcf_rev: str = FAKE_TENDCF_REV,
    tendcf_tree: str = FAKE_TENDCF_TREE,
    foreign: ForeignPin | None = None,
) -> Path:
    """Write canonical `site.lock` pinning `tendcf` and (optionally) the foreign `ade` recipe."""
    inputs: dict[str, object] = {
        "tendcf": {
            "type": "git",
            "url": TENDCF_URL,
            "ref": TENDCF_REF,
            "rev": tendcf_rev,
            "tree": tendcf_tree,
        }
    }
    if foreign is not None:
        inputs[FOREIGN_NAMESPACE] = {
            "type": "git",
            "url": PUBLIC_RECIPE_URL,
            "ref": "refs/heads/main",
            "rev": foreign.rev,
            "tree": foreign.tree,
            "namespace": FOREIGN_NAMESPACE,
        }
    path = private_dir / "site.lock"
    path.write_text(
        json.dumps({"schema_version": 1, "inputs": inputs}, separators=(",", ":"), sort_keys=True),
        encoding="utf-8",
    )
    return path


def build_ops_workspace(
    ops_root: Path,
    *,
    host: CapsuleHost,
    owner_key: str,
    policy_sha: str,
    site: str = SITE_SLUG,
    with_public: bool = False,
) -> CapsuleWorkspace:
    """Create `<ops>/tendcf-private-<site>` (+ optional public dir) and an isolated `<ops>/input-cache`.

    The private directory receives the base Site Model, `device-trust.json`, `fleet.yml`,
    `plugins.toml`, and a `site.lock` pinning only `tendcf`; call `select_release` afterward.
    """
    ops_root.mkdir(parents=True, exist_ok=True)
    private_dir = ops_root / f"tendcf-private-{site}"
    private_dir.mkdir(parents=True, exist_ok=True)
    public_dir: Path | None = None
    if with_public:
        public_dir = ops_root / f"tendcf-public-{site}"
        public_dir.mkdir(parents=True, exist_ok=True)
    input_cache = ops_root / "input-cache"
    input_cache.mkdir(mode=0o700, exist_ok=True)

    (private_dir / "services.yml").write_text(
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
    (private_dir / "roles.yml").write_text(
        textwrap.dedent(
            f"""\
            contract_version: 1
            roles:
              canary:
                description: Disposable macOS capsule canary
                main: {host.host_id}
            """
        ),
        encoding="utf-8",
    )
    (private_dir / "launchd-writers.yml").write_text(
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
    (private_dir / "device-trust.json").write_text(
        json.dumps(device_trust_doc(owner_key=owner_key, policy_sha=policy_sha), sort_keys=True),
        encoding="utf-8",
    )
    (private_dir / "fleet.yml").write_text(
        textwrap.dedent(
            f"""\
            hosts:
              - host: {json.dumps(host.host_id)}
                platform: macos
                supervisor: launchd
                host_key: {json.dumps(host.host_key)}
                device_trust: device-trust.json
                users:
                  primary:
                    owner: {json.dumps(host.owner)}
                    group: {json.dumps(host.group)}
                    home: {json.dumps(host.home)}
            """
        ),
        encoding="utf-8",
    )
    (private_dir / "plugins.toml").write_text(
        'schema_version = 1\n[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "in-tree"\n',
        encoding="utf-8",
    )
    write_site_lock(private_dir)
    return CapsuleWorkspace(
        ops_root=ops_root,
        site=site,
        private_dir=private_dir,
        public_dir=public_dir,
        input_cache=input_cache,
        host=host,
    )


def _clear_payload(root: Path) -> None:
    import shutil

    for rel in ("trees", "blobs"):
        target = root / rel
        if target.exists():
            shutil.rmtree(target)


def select_release(
    ws: CapsuleWorkspace,
    release: int,
    *,
    foreign_recipe: bool = False,
    tendcf_rev: str = FAKE_TENDCF_REV,
    tendcf_tree: str = FAKE_TENDCF_TREE,
) -> ForeignPin | None:
    """Rewrite the private site (and, for `foreign_recipe`, the public repo) for one lifecycle release.

    With `foreign_recipe=True` (release 2 only) the capsule body lives in the pinned foreign
    `tendcf-public-<site>` Git repo (committed, then pinned in `site.lock`) and the private
    site only declares the comprehensive domain; the caller caches that repo into
    `ws.input_cache`. Returns the foreign pin when one was written, else `None`.
    """
    if release not in RELEASES:
        raise CapsuleFixtureError(f"unknown capsule release {release!r}; expected one of {RELEASES}")
    if foreign_recipe:
        if release != 2:
            raise CapsuleFixtureError("foreign recipe mode only carries the release-2 capsule body")
        if ws.public_dir is None:
            raise CapsuleFixtureError("foreign recipe mode needs a workspace built with with_public=True")
    _clear_payload(ws.private_dir)
    user_scope = ws.private_dir / "user-scope.yml"
    if foreign_recipe:
        user_scope.write_text(private_foreign_declaration_yaml(), encoding="utf-8")
        write_capsule_payload(ws.public_dir)
        (ws.public_dir / "user-scope.yml").write_text(
            foreign_recipe_user_scope_yaml(host_id=ws.host.host_id), encoding="utf-8"
        )
        pin = commit_repo(ws.public_dir)
        write_site_lock(ws.private_dir, tendcf_rev=tendcf_rev, tendcf_tree=tendcf_tree, foreign=pin)
        return pin
    user_scope.write_text(release_user_scope_yaml(release, host_id=ws.host.host_id), encoding="utf-8")
    if release == 2:
        write_capsule_payload(ws.private_dir)
    write_site_lock(ws.private_dir, tendcf_rev=tendcf_rev, tendcf_tree=tendcf_tree)
    return None


def run_imperative_installer(home: Path, checkout: Path, *, post_transition: bool) -> list[str]:
    """Idempotent `ln -sfn`-style imperative installer; returns the home-relative links it (re)wrote.

    Pre-transition it owns every entry of `IMPERATIVE_LINKS` and will replace a symlink that points
    elsewhere (including into a generation tree). Post-transition (VM/U2) it has released
    `RELEASED_AT_TRANSITION` and must never create, replace or remove those destinations; it keeps
    writing only `STILL_IMPERATIVE_REL`. It never clobbers a non-symlink.
    """
    changed: list[str] = []
    for rel, src in IMPERATIVE_LINKS.items():
        if post_transition and rel in RELEASED_AT_TRANSITION:
            continue
        link = home / rel
        want = checkout / src
        if link.is_symlink() and os.readlink(link) == os.fspath(want):
            continue
        if os.path.lexists(link) and not link.is_symlink():
            continue
        link.parent.mkdir(parents=True, exist_ok=True)
        if link.is_symlink():
            link.unlink()
        link.symlink_to(want)
        changed.append(rel)
    return changed


def run_cowriter(home: Path, target: Path) -> bool:
    """Unrelated co-writer (paseo): ensure `<home>/.claude/skills/paseo-helper` -> `target`; True if written."""
    link = home / PASEO_SAMPLE_REL
    if link.is_symlink() and os.readlink(link) == os.fspath(target):
        return False
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.is_symlink():
        link.unlink()
    link.symlink_to(target)
    return True


def prepare_legacy_home(home: Path, *, legacy_checkout: Path) -> dict[str, Path]:
    """Populate a synthetic home as the imperative installer + unrelated tools leave it today.

    `legacy_checkout` is a fake `.../src/<ade-checkout>/` directory (created here, with a `.git`
    marker dir). The pre-transition installer links every `IMPERATIVE_LINKS` destination into it,
    including the two takeover destinations (`.claude/skills/steps`, `.claude/hooks/ade-guard`)
    that Release 2 later claims. Also writes one unmanaged operator file and one `paseo*`
    co-writer link. Returns the created paths by role.
    """
    (legacy_checkout / ".git").mkdir(parents=True, exist_ok=True)
    for rel, src in IMPERATIVE_LINKS.items():
        source = legacy_checkout / src
        source.parent.mkdir(parents=True, exist_ok=True)
        if src.startswith("skills/"):
            source.mkdir(exist_ok=True)
            (source / "SKILL.md").write_text(f"# legacy {rel}\n", encoding="utf-8")
        else:
            source.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            source.chmod(source.stat().st_mode | stat.S_IXUSR)
    paseo_src = legacy_checkout.parent / "paseo-owned" / "paseo-helper"
    paseo_src.mkdir(parents=True, exist_ok=True)

    home.mkdir(parents=True, exist_ok=True)
    wrote = run_imperative_installer(home, legacy_checkout, post_transition=False)
    if sorted(wrote) != sorted(IMPERATIVE_LINKS):
        raise CapsuleFixtureError(f"imperative installer seeded {wrote!r}, expected {sorted(IMPERATIVE_LINKS)!r}")
    run_cowriter(home, paseo_src)
    unmanaged = home / UNMANAGED_REL
    unmanaged.parent.mkdir(parents=True, exist_ok=True)
    unmanaged.write_bytes(UNMANAGED_BYTES)
    return {
        "legacy_skill": home / LEGACY_SKILL_LINK_REL,
        "legacy_hook": home / LEGACY_HOOK_LINK_REL,
        "takeover_skill": home / SKILL_LINK_REL,
        "takeover_hook": home / HOOK_LINK_REL,
        "still_imperative": home / STILL_IMPERATIVE_REL,
        "unmanaged": unmanaged,
        "paseo": home / PASEO_SAMPLE_REL,
        "paseo_target": paseo_src,
    }
