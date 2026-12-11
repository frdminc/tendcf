"""Adversarial suite for `tendcf.verify_patch` (Phase 1 `U1`, gates `V1`-`V4`).

Nothing here is mocked around the verifier: the fixtures are real two-host sites
(`host-a`, `host-b`; one variant carries v11 user-scope blobs, trees, files and
symlinks) compiled by the real compiler, the baseline snapshot is a real copy of
this repository's `schema/`, `plugins/`, `policy/` and `tools/` members pinned by
digest, the Job A manifest and artifacts are real `compile_fleet_job_a` output
bound to a real git tree hash of the candidate, and the finding oracle is a small
independent rule over the compiled Goal-Files.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import textwrap
import threading
import types
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import plugins as tendcf_plugins
from tendcf import release_job_a
from tendcf import verify_patch as vp
from tendcf.input_cache import cache_input_from_local_git_repo
from tendcf.lockfile import load_site_lock
from tendcf.release_job_a import compile_fleet_job_a
from tendcf.sitemodel import Schemas
from tendcf.verify_patch import (
    ApprovedCoordinate,
    ApprovedDomainCoverage,
    FindingKey,
    OracleRunResult,
    TargetDefectSpec,
    Verdict,
    verify_patch,
)

REPO = Path(__file__).resolve().parent.parent.parent
EXAMPLE_SITE = REPO / "compiler" / "examples" / "site"
SITE_REPO = "https://github.com/example/tendcf-private-home"
KEY_A = "ed25519:" + "c7" * 32
KEY_B = "ed25519:" + "d8" * 32
HEAD_COMMIT = "a" * 40

SENTINEL = "SECRET_TOKEN_987654"
ALPHA_SECRET = "AlphaSecret1234"
PRIVATE_PATH = "/Users/secretuser/private/key.pem"
STDERR_LINE = "Traceback: boom in /opt/secret/helper.py line 42"

ALPHA = "com.djbclark.alpha"
GAMMA = "com.djbclark.gamma"
BETA = "com.djbclark.beta"
BETA2 = "com.djbclark.beta2"
VPN = "com.djbclark.vpn"

TARGET = TargetDefectSpec("R-KEEPALIVE", "host-a", "supervision", "service", ALPHA)
FIX_ALPHA = ApprovedCoordinate("host-a", "supervision", "service", ALPHA)
HOME_A = "/Users/djbclark"


NO_FACTS = vp._Gate5Context.build(None, None, None)  # Gate 5's conservative default: no host facts


def resolver(user: str) -> str | None:
    """Deterministic target-home resolver (never touches the real passwd database)."""
    return {"djbclark": HOME_A}.get(user)


# --------------------------------------------------------------------------- site fixture


def _service(
    name: str, label: str, host: str, bundle: str, keep_alive: bool, runs_as: str = "djbclark", managed_by: str = "cfengine"
) -> str:
    return (
        f"  - name: {name}\n"
        f"    description: \"fixture service {name}\"\n"
        f"    domain: macos-launchd-services\n"
        f"    bundle: {bundle}\n"
        f"    platform: macos\n"
        f"    hosts: [{host}]\n"
        f"    runs_as: {runs_as}\n"
        f"    command: [\"/usr/bin/true\", \"{name}\"]\n"
        f"    managed_by: {managed_by}\n"
        f"    launchd:\n"
        f"      label: {label}\n"
        f"      keep_alive: {'true' if keep_alive else 'false'}\n"
    )


def services_yml(
    *,
    alpha_keep: bool = False,
    gamma_keep: bool = True,
    beta_keep: bool = True,
    include_alpha: bool = True,
    include_gamma: bool = True,
    alpha_runs_as: str = "djbclark",
    beta2_managed_by: str = "cfengine",
    interlock: str | None = "default",
    domain_extra: str = "",
    extra: str = "",
) -> str:
    if interlock == "default":
        interlock = (
            "      - id: vpn-authenticated\n"
            "        description: \"VPN must be authenticated first\"\n"
            "        pre_action:\n"
            "          command: [\"/usr/bin/true\"]\n"
            "          expect_exit: 0\n"
            "          timeout_seconds: 15\n"
            "        defines_class: vpn_authenticated\n"
            "        blocks: enclosing-bundle\n"
            "        report: true\n"
        )
    head = (
        "contract_version: 4\n\n"
        "domains:\n"
        "  macos-launchd-services:\n"
        "    description: \"fixture launchd jobs\"\n"
        f"{domain_extra}\n"
        "bundles:\n"
        "  edge-http:\n"
        "    description: \"edge\"\n"
        "    domain: macos-launchd-services\n"
        "  fleet-vpn:\n"
        "    description: \"vpn\"\n"
        "    domain: macos-launchd-services\n"
    )
    if interlock:
        head += "    interlocks:\n" + interlock
    body = "\nservices:\n"
    if include_alpha:
        body += _service("alpha", ALPHA, "host-a", "edge-http", alpha_keep, runs_as=alpha_runs_as)
    if include_gamma:
        body += _service("gamma", GAMMA, "host-a", "edge-http", gamma_keep)
    body += _service("beta", BETA, "host-b", "edge-http", beta_keep)
    body += _service("beta2", BETA2, "host-b", "edge-http", True, managed_by=beta2_managed_by)
    body += _service("vpn", VPN, "host-a", "fleet-vpn", True, runs_as="root")
    return head + body + extra


def fleet_yml(*, slug_a: str | None = None, with_users: bool = False) -> str:
    users = (
        f"    users:\n      primary: {{owner: djbclark, group: staff, home: {HOME_A}}}\n"
        if with_users
        else ""
    )
    slug = f"    target_slug: {slug_a}\n" if slug_a else ""
    return (
        "hosts:\n"
        f"  - host: host-a\n    platform: macos\n    supervisor: launchd\n    host_key: {KEY_A}\n"
        f"    device_trust: host-a-trust.json\n{slug}{users}"
        f"  - host: host-b\n    platform: macos\n    supervisor: launchd\n    host_key: {KEY_B}\n"
        f"    device_trust: host-b-trust.json\n{users}"
    )


@dataclass(frozen=True)
class V11Spec:
    """v11 user-scope content of the fixture (one blob per host, one skills tree on host-a)."""

    file_policy: str = "refuse"
    link_policy: str = "refuse"
    blob_a: bytes = b"#!/bin/sh\necho helper-a\n"
    blob_b: bytes = b"#!/bin/sh\necho helper-b-" + b"x" * 200 + b"\n"
    tree_text: str = "# steps skill\n"


def _user_scope_yml(spec: V11Spec) -> str:
    return textwrap.dedent(
        f"""\
        contract_version: 1
        domains:
          user-files:
            description: User-scope files
        bundles:
          capsule:
            description: capsule
            domain: user-files
        artifact_trees:
          - name: skills
            domain: user-files
            platforms: [macos]
            hosts: [host-a]
            source_dir: trees/skills
        files:
          - state: present
            domain: user-files
            bundle: capsule
            platforms: [macos]
            hosts: [host-a]
            user: primary
            home_path: .local/libexec/helper-a
            mode: "0755"
            source: blobs/helper-a
            conflict_policy: {spec.file_policy}
          - state: present
            domain: user-files
            bundle: capsule
            platforms: [macos]
            hosts: [host-b]
            user: primary
            home_path: .local/libexec/helper-b
            mode: "0755"
            source: blobs/helper-b
            conflict_policy: refuse
        symlinks:
          - state: present
            domain: user-files
            bundle: capsule
            platforms: [macos]
            hosts: [host-a]
            user: primary
            home_path: .claude/skills/steps
            target:
              tree: skills
              relpath: steps
            conflict_policy: {spec.link_policy}
        """
    )


def write_site(
    site: Path,
    services: str,
    *,
    trust_a: dict[str, Any] | None = None,
    v11: V11Spec | None = None,
    slug_a: str | None = None,
) -> None:
    site.mkdir(parents=True, exist_ok=True)
    for name in ("roles.yml", "launchd-writers.yml"):
        shutil.copy2(EXAMPLE_SITE / name, site / name)
    (site / "services.yml").write_text(services, encoding="utf-8")
    trust = json.loads((EXAMPLE_SITE / "device-trust.json").read_text(encoding="utf-8"))
    (site / "host-a-trust.json").write_text(json.dumps(trust_a if trust_a is not None else trust), encoding="utf-8")
    (site / "host-b-trust.json").write_text(json.dumps(trust), encoding="utf-8")
    (site / "fleet.yml").write_text(fleet_yml(slug_a=slug_a, with_users=v11 is not None), encoding="utf-8")
    (site / "site.lock").write_bytes(
        rfc8785.dumps(
            {
                "schema_version": 1,
                "inputs": {
                    "tendcf": {
                        "type": "git",
                        "url": "https://github.com/frdminc/tendcf",
                        "ref": "master",
                        "rev": "a" * 40,
                        "tree": "b" * 40,
                    }
                },
            }
        )
    )
    if v11 is not None:
        (site / "blobs").mkdir(exist_ok=True)
        (site / "blobs" / "helper-a").write_bytes(v11.blob_a)
        (site / "blobs" / "helper-b").write_bytes(v11.blob_b)
        (site / "trees" / "skills" / "steps").mkdir(parents=True, exist_ok=True)
        (site / "trees" / "skills" / "steps" / "SKILL.md").write_text(v11.tree_text, encoding="utf-8")
        (site / "user-scope.yml").write_text(_user_scope_yml(v11), encoding="utf-8")


def git_tree(site: Path, scratch: Path) -> str:
    """Real git tree object id of `site` (separate git dir; isolated from every user/system config)."""
    gd = scratch / "gitdir"
    shutil.rmtree(gd, ignore_errors=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(scratch),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", f"--git-dir={gd}", f"--work-tree={site}", *args], env=env, check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    git("-c", "core.autocrlf=false", "add", "-A", "-f")
    return git("write-tree")


def run_job_a(site: Path, out: Path, head_tree: str, *, run_id: str = "gha-1-1") -> dict[str, Any]:
    saved = os.environ.pop("TENDCF_DIR", None)
    try:
        return compile_fleet_job_a(
            site_dir=site,
            fleet_manifest_path=site / "fleet.yml",
            site_lock_path=site / "site.lock",
            output_dir=out,
            site_repo=SITE_REPO,
            head_commit=HEAD_COMMIT,
            head_tree=head_tree,
            job_a_run_id=run_id,
        )
    finally:
        if saved is not None:
            os.environ["TENDCF_DIR"] = saved


# --------------------------------------------------------------------------- oracle


def keepalive_oracle(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
    """Independent rule: every launchd service must keep_alive.  Target: ALPHA on host-a."""
    findings: list[FindingKey] = []
    for host, goal in sorted(goals.items()):
        services = goal["domains"].get("supervision", {}).get("entries", {}).get("service", {})
        for label, entry in sorted(services.items()):
            if entry.get("state") != "present":
                continue
            if entry.get("unit", {}).get("launchd", {}).get("keep_alive") is not True:
                findings.append(FindingKey("R-KEEPALIVE", host, "supervision", "service", label))
    if "host-a" not in goals:
        target_ok = False
    else:
        alpha = goals["host-a"]["domains"].get("supervision", {}).get("entries", {}).get("service", {}).get(ALPHA)
        target_ok = bool(alpha) and alpha.get("unit", {}).get("launchd", {}).get("keep_alive") is True
    return OracleRunResult("ok", tuple(findings), target_ok, frozenset(goals))


# --------------------------------------------------------------------------- environment


@dataclass
class Cand:
    site: Path
    manifest: Path | None
    handoff: str | None  # Job B handoff commitment captured at release time, independent of later edits
    handoff_record: Path | None = None  # the trusted Job B handoff record the pin was read from


@dataclass
class Env:
    root: Path
    snapshot: Path
    snapshot_sha: str
    base: Path
    base_digests: dict[str, str]
    base_head_tree: str
    v11: V11Spec | None
    counter: int = 0

    def candidate(
        self,
        services: str | None = None,
        *,
        trust_a: dict[str, Any] | None = None,
        edit: Callable[[Path], None] | None = None,
        job_a: bool = True,
        v11: V11Spec | None = None,
        slug_a: str | None = None,
    ) -> Cand:
        self.counter += 1
        work = self.root / f"cand-{self.counter}"
        site = work / "site"
        write_site(
            site,
            services if services is not None else services_yml(alpha_keep=True),
            trust_a=trust_a,
            v11=v11 if v11 is not None else self.v11,
            slug_a=slug_a,
        )
        if edit is not None:
            edit(site)
        if not job_a:
            return Cand(site, None, None)
        return self.release(site, work)

    def release(self, site: Path, work: Path) -> Cand:
        """Run Job A, then record the Job B handoff the way the pipeline does: from the value Job A
        RETURNED, written to a separate trusted record, never recomputed from the manifest file later."""
        out = work / "job-a"
        returned = run_job_a(site, out, git_tree(site, work), run_id=f"gha-{self.counter}-1")
        manifest = out / "job-a-manifest.json"
        record = work / "trusted" / "job-b-handoff.json"
        record.parent.mkdir(exist_ok=True)
        record.write_text(
            json.dumps({"job_a_manifest_sha256": vp._sha(rfc8785.dumps(returned)), "job_a_run_id": f"gha-{self.counter}-1"}),
            encoding="utf-8",
        )
        pin = json.loads(record.read_text(encoding="utf-8"))["job_a_manifest_sha256"]
        return Cand(site, manifest, pin, record)

    def verify(
        self,
        cand: Cand,
        *,
        oracle: Callable[..., Any] = keepalive_oracle,
        approved: tuple[ApprovedCoordinate, ...] = (FIX_ALPHA,),
        target: TargetDefectSpec = TARGET,
        digests: Mapping[str, str] | None = None,
        sources: tuple[str, ...] = ("services.yml",),
        coverage: tuple[ApprovedDomainCoverage, ...] = (),
        **kw: Any,
    ) -> vp.VerifyPatchResult:
        args: dict[str, Any] = {
            "baseline_tendcf_snapshot": self.snapshot,
            "expected_baseline_snapshot_sha256": self.snapshot_sha,
            "base_site_dir": self.base,
            "candidate_site_dir": cand.site,
            "target": target,
            "oracle": oracle,
            "approved_coordinates": approved,
            "approved_baseline_goal_sha256": digests if digests is not None else self.base_digests,
            "approved_coverage_changes": coverage,
            "approved_source_changes": sources,
            "approved_baseline_head_tree": self.base_head_tree,
            "job_a_manifest_path": cand.manifest,
            "job_b_handoff_manifest_sha256": cand.handoff,
            "pw_dir_resolver": resolver,
        }
        args.update(kw)
        return verify_patch(**args)


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    root = tmp_path_factory.mktemp("vp-snapshot")
    snap = root / "baseline-snapshot"
    for sub in ("schema", "plugins", "policy"):
        shutil.copytree(REPO / sub, snap / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (snap / "tools").mkdir()
    for name in ("approval_enforce.py", "v11_contract.py", "projector.py"):
        shutil.copy2(REPO / "tools" / name, snap / "tools" / name)
    return snap, vp._snapshot_digest(snap)


def _make_env(root: Path, snap: tuple[Path, str], services: str, v11: V11Spec | None) -> Env:
    base = root / "base" / "site"
    write_site(base, services, v11=v11)
    base_tree = git_tree(base, root / "base")
    manifest = run_job_a(base, root / "base" / "job-a", base_tree)
    digests = {host: manifest["artifacts"][f"targets/{host}.goal.json"]["sha256"] for host in ("host-a", "host-b")}
    return Env(
        root=root, snapshot=snap[0], snapshot_sha=snap[1], base=base, base_digests=digests, base_head_tree=base_tree, v11=v11
    )


@pytest.fixture(scope="module")
def env(tmp_path_factory: pytest.TempPathFactory, snapshot: tuple[Path, str]) -> Env:
    return _make_env(tmp_path_factory.mktemp("vp-env"), snapshot, services_yml(alpha_keep=False), None)


@pytest.fixture(scope="module")
def env11(tmp_path_factory: pytest.TempPathFactory, snapshot: tuple[Path, str]) -> Env:
    return _make_env(tmp_path_factory.mktemp("vp-env11"), snapshot, services_yml(alpha_keep=False), V11Spec())


@pytest.fixture(scope="module")
def env_nc(tmp_path_factory: pytest.TempPathFactory, snapshot: tuple[Path, str]) -> Env:
    """Base whose launchd domain is declared `not-yet-migrated` (an upgrade to comprehensive is a coverage change that needs its own grant)."""
    nc = 'comprehensive: false\n    opt_out_reason: not-yet-migrated\n    note: "base"\n'
    return _make_env(
        tmp_path_factory.mktemp("vp-env-nc"),
        snapshot,
        services_yml(alpha_keep=False, domain_extra="    " + nc),
        None,
    )


@pytest.fixture(autouse=True)
def _no_tendcf_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TENDCF_DIR", raising=False)


def codes(result: vp.VerifyPatchResult) -> set[str]:
    return {d.code for d in result.diagnostics}


def gate(result: vp.VerifyPatchResult, name: str) -> vp.GateResult:
    return next(g for g in result.gates if g.gate == name)


# --------------------------------------------------------------------------- helpers


def rewrite_manifest(cand: Cand, mutate: Callable[[dict[str, Any]], None]) -> Cand:
    """Re-issue the Job A manifest canonically after `mutate`, with a handoff pin that matches the NEW bytes,
    so a test isolates the artifact check from the handoff check."""
    assert cand.manifest is not None
    doc = json.loads(cand.manifest.read_bytes())
    mutate(doc)
    cand.manifest.write_bytes(rfc8785.dumps(doc))
    return Cand(cand.site, cand.manifest, vp._sha(cand.manifest.read_bytes()))


def entry_ids(res: vp.VerifyPatchResult, code: str) -> set[str | None]:
    return {d.entry_id for d in res.diagnostics if d.code == code}


def bounded(fn: Callable[[], Any], timeout: float = 60.0) -> Any:
    """Run `fn` on a daemon thread; a verifier that blocks on a special file fails the test instead of hanging it."""
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(timeout)
    assert not th.is_alive(), "verifier hung on a special file"
    if "error" in box:
        raise box["error"]
    return box["value"]


def copy_base(env: Env, name: str, edit: Callable[[Path], None]) -> tuple[Path, str]:
    """A tampered copy of the approved base plus its (caller-computed) git tree id."""
    dst = env.root / f"tampered-{name}" / "site"
    shutil.copytree(env.base, dst)
    edit(dst)
    scratch = env.root / f"tampered-{name}" / "scratch"
    scratch.mkdir()
    return dst, git_tree(dst, scratch)


# --------------------------------------------------------------------------- happy path


def test_happy_path_verified_all_gates_and_digests_bound(env: Env) -> None:
    cand = env.candidate()
    res = env.verify(cand)
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    assert [g.gate for g in res.gates] == ["V1", "V2", "V3", "V4"]
    assert all(g.verdict is Verdict.VERIFIED for g in res.gates)
    assert res.diagnostics == ()
    d = res.digests
    assert d["baseline_goal_sha256"] == env.base_digests
    assert set(d["candidate_goal_sha256"]) == {"host-a", "host-b"}
    assert d["candidate_goal_sha256"]["host-b"] == env.base_digests["host-b"]  # untouched host
    assert d["candidate_goal_sha256"]["host-a"] != env.base_digests["host-a"]
    assert cand.manifest is not None
    manifest_doc = json.loads(cand.manifest.read_bytes())
    assert d["job_a_manifest_sha256"] == vp._sha(cand.manifest.read_bytes()) == cand.handoff
    assert manifest_doc["artifacts"]["targets/host-a.goal.json"]["sha256"] == d["candidate_goal_sha256"]["host-a"]
    assert d["baseline_snapshot_sha256"] == env.snapshot_sha
    for name in ("candidate_tree_sha256", "baseline_tree_sha256", "candidate_binding_sha256"):
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", d[name])


def test_happy_path_with_head_commit_pin_and_retry_attempt(env: Env) -> None:
    res = env.verify(env.candidate(), expected_head_commit=HEAD_COMMIT, attempt=2)
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    assert res.attempt == 2
    bad = env.verify(env.candidate(), expected_head_commit="f" * 40)
    assert bad.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(bad)


def test_result_is_deterministic_json(env: Env) -> None:
    cand = env.candidate()
    assert env.verify(cand).to_json_bytes() == env.verify(cand).to_json_bytes()


def test_v11_site_with_blobs_and_trees_is_verified(env11: Env) -> None:
    cand = env11.candidate()
    res = env11.verify(cand)
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    assert cand.manifest is not None
    arts = json.loads(cand.manifest.read_bytes())["artifacts"]
    assert any(k.startswith("targets/blobs/sha256-") for k in arts)
    assert any(k.startswith("targets/trees/sha256-") for k in arts)


# --------------------------------------------------------------------------- V2


def test_empty_oracle_output_is_inconclusive(env: Env) -> None:
    cand = env.candidate()
    for bad in (lambda side, goals: None, lambda side, goals: OracleRunResult("ok", (), None, frozenset(goals))):
        res = env.verify(cand, oracle=bad)
        assert res.verdict is Verdict.INCONCLUSIVE
        assert "E_V2_ORACLE_EMPTY" in codes(res)
    res = env.verify(cand, oracle=lambda side, goals: OracleRunResult("ok", (), True, frozenset()))
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V2_ORACLE_EMPTY" in codes(res)


def test_oracle_timeout_is_inconclusive(env: Env) -> None:
    cand = env.candidate()
    res = env.verify(cand, oracle=lambda side, goals: OracleRunResult("timeout"))
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V2_ORACLE_TIMEOUT" in codes(res)

    def raises(side: str, goals: Mapping[str, Any]) -> OracleRunResult:
        raise TimeoutError(SENTINEL)

    res = env.verify(cand, oracle=raises)
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V2_ORACLE_TIMEOUT" in codes(res)


def test_malformed_oracle_answers_are_inconclusive(env: Env) -> None:
    cand = env.candidate()
    bad_key = FindingKey("R-KEEPALIVE", "host-zzz", "supervision", "service", ALPHA)
    cases = [
        lambda s, g: "not-a-result",
        lambda s, g: OracleRunResult("error", (), True, frozenset(g)),
        lambda s, g: OracleRunResult("weird", (), True, frozenset(g)),
        lambda s, g: OracleRunResult("ok", (bad_key,), False, frozenset(g)),
        lambda s, g: OracleRunResult("ok", (), True, frozenset({"host-a"})),  # did not evaluate host-b
        lambda s, g: OracleRunResult("ok", ("x",), True, frozenset(g)),  # type: ignore[arg-type]
    ]
    for oracle in cases:
        res = env.verify(cand, oracle=oracle)
        assert res.verdict is Verdict.INCONCLUSIVE, res.to_dict()
        assert "E_V2_ORACLE_INVALID" in codes(res)


def test_base_that_does_not_reproduce_target_is_inconclusive_never_verified(env: Env) -> None:
    def blind(side: str, goals: Mapping[str, Any]) -> OracleRunResult:
        return OracleRunResult("ok", (), True, frozenset(goals))  # says everything is fine, even on base

    res = env.verify(env.candidate(), oracle=blind)
    assert res.verdict is Verdict.INCONCLUSIVE
    assert "E_V2_BASE_NOT_REPRODUCED" in codes(res)


def test_contradictory_base_oracle_is_inconclusive_in_both_directions(env: Env) -> None:
    """Base reproduction needs the exact base key AND a false expectation; any disagreement is INCONCLUSIVE."""
    cand = env.candidate()
    target_key = TARGET.key()

    def key_but_satisfied(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        return OracleRunResult("ok", res.findings, True if side == "base" else res.expected_satisfied, res.covered_hosts)

    def unsatisfied_without_key(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        if side != "base":
            return res
        return OracleRunResult("ok", tuple(k for k in res.findings if k != target_key), False, res.covered_hosts)

    for oracle in (key_but_satisfied, unsatisfied_without_key):
        res = env.verify(cand, oracle=oracle)
        assert res.verdict is Verdict.INCONCLUSIVE, res.to_dict()
        assert "E_V2_ORACLE_INVALID" in codes(res)
        assert "E_V2_BASE_NOT_REPRODUCED" not in codes(res)


def test_unchanged_defective_candidate_fails(env: Env) -> None:
    res = env.verify(env.candidate(services_yml(alpha_keep=False)))
    assert res.verdict is Verdict.FAILED
    assert "E_V2_DEFECT_UNRESOLVED" in codes(res)


def test_fix_by_deleting_the_target_entry_fails(env: Env) -> None:
    res = env.verify(env.candidate(services_yml(include_alpha=False)))
    assert res.verdict is Verdict.FAILED
    assert {"E_V2_TARGET_DROPPED", "E_V3_ENTRY_DELETED"} <= codes(res)


def test_tombstone_grant_never_excuses_dropping_the_target(env: Env) -> None:
    tomb = ApprovedCoordinate("host-a", "supervision", "service", ALPHA, allow_absent=True)

    def retiring(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        alpha = goals["host-a"]["domains"]["supervision"]["entries"]["service"].get(ALPHA)
        satisfied = alpha is None or alpha.get("state") == "absent"
        return OracleRunResult("ok", res.findings, satisfied if side == "candidate" else False, res.covered_hosts)

    res = env.verify(env.candidate(services_yml(include_alpha=False)), oracle=retiring, approved=(tomb,))
    assert res.verdict is Verdict.FAILED, res.to_dict()
    assert "E_V2_TARGET_DROPPED" in codes(res)


def test_non_target_removal_needs_and_honors_allow_absent(env: Env) -> None:
    cand = env.candidate(services_yml(alpha_keep=True, include_gamma=False))
    ungranted = env.verify(cand)
    assert ungranted.verdict is Verdict.FAILED and "E_V3_ENTRY_DELETED" in codes(ungranted)
    gone = ApprovedCoordinate("host-a", "supervision", "service", GAMMA, allow_absent=True)
    granted = env.verify(cand, approved=(FIX_ALPHA, gone))
    assert granted.verdict is Verdict.VERIFIED, granted.to_dict()


# --------------------------------------------------------------------------- V3


def test_f3_multiset_shift_on_other_host_fails(env: Env) -> None:
    res = env.verify(env.candidate(services_yml(alpha_keep=True, beta_keep=False)))
    assert res.verdict is Verdict.FAILED
    reg = [d for d in res.diagnostics if d.code == "E_V3_FINDING_REGRESSION"]
    assert {(d.host, d.entry_id) for d in reg} == {("host-b", BETA)}
    assert "E_V4_DIFF_OUT_OF_SCOPE" in codes(res)  # unapproved edit on another host as well


def test_f3_multiset_shift_on_same_host_other_entry_fails(env: Env) -> None:
    res = env.verify(env.candidate(services_yml(alpha_keep=True, gamma_keep=False)))
    assert res.verdict is Verdict.FAILED and "E_V3_FINDING_REGRESSION" in codes(res)


def test_multiset_counts_not_just_membership(env: Env) -> None:
    dup = FindingKey("R-KEEPALIVE", "host-b", "supervision", "service", BETA)

    def oracle(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        extra = (dup,) if side == "base" else (dup, dup)  # 1 -> 2 on the same key
        return OracleRunResult("ok", res.findings + extra, res.expected_satisfied, res.covered_hosts)

    res = env.verify(env.candidate(), oracle=oracle)
    assert res.verdict is Verdict.FAILED and "E_V3_FINDING_REGRESSION" in codes(res)


def test_coverage_retreat_fails(env: Env) -> None:
    retreat = services_yml(
        alpha_keep=True, domain_extra='    comprehensive: false\n    opt_out_reason: not-yet-migrated\n    note: "retreat"\n'
    )
    res = env.verify(env.candidate(retreat))
    assert res.verdict is Verdict.FAILED
    assert "E_V3_COVERAGE_RETREAT" in codes(res)


def test_coverage_change_needs_a_dedicated_domain_grant(env_nc: Env) -> None:
    """`not-yet-migrated` -> comprehensive is not a retreat, but changing a domain's coverage needs
    its own grant: the entry-level grant on a coordinate in that domain does not cover it."""
    cand = env_nc.candidate(services_yml(alpha_keep=True))
    entry_only = env_nc.verify(cand)
    assert entry_only.verdict is Verdict.FAILED, entry_only.to_dict()
    scope = [d for d in entry_only.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE"]
    assert {(d.host, d.domain, d.entry_id) for d in scope} == {("host-a", "supervision", None), ("host-b", "supervision", None)}
    grants = tuple(ApprovedDomainCoverage(h, "supervision") for h in ("host-a", "host-b"))
    ok = env_nc.verify(cand, coverage=grants)
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()
    one_host = env_nc.verify(cand, coverage=grants[:1])
    assert one_host.verdict is Verdict.FAILED
    assert {(d.host, d.domain) for d in one_host.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE"} == {("host-b", "supervision")}


def test_privileged_coverage_change_needs_a_privileged_domain_grant(env: Env) -> None:
    """`deliberately-unmanaged` -> comprehensive classifies as privileged in the baseline tools."""
    goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    before = copy.deepcopy(goal)
    before["domains"]["extra"] = {"coverage": "deliberately-unmanaged"}
    after = copy.deepcopy(goal)
    writer = "com.tendcf.extra.*"
    after["domains"]["extra"] = {
        "coverage": "comprehensive",
        "entries": {"unit-writer": {writer: {"state": "present", "writer": "cfengine"}}},
    }

    def mk(g: dict[str, Any]) -> vp._CompiledHost:
        raw = rfc8785.dumps(g)
        return vp._CompiledHost("host-a", "host-a", g["host"], "macos", "launchd", g, raw, vp._sha(raw))

    base, cand = {"host-a": mk(before)}, {"host-a": mk(after)}
    entry = {("host-a", "extra", "unit-writer", writer): ApprovedCoordinate("host-a", "extra", "unit-writer", writer)}
    with vp._baseline_session(env.snapshot, (env.base,), env.snapshot_sha) as baseline:
        diffs = vp._compute_diffs(baseline, base, cand)
        assert diffs["host-a"].diff is not None and "extra" in diffs["host-a"].diff["coverage_changes"]
        none, _ = vp._structural_checks(baseline, base, cand, diffs, entry, {}, NO_FACTS)
        plain, _ = vp._structural_checks(
            baseline, base, cand, diffs, entry, {("host-a", "extra"): ApprovedDomainCoverage("host-a", "extra")}, NO_FACTS
        )
        full, _ = vp._structural_checks(
            baseline,
            base,
            cand,
            diffs,
            entry,
            {("host-a", "extra"): ApprovedDomainCoverage("host-a", "extra", allow_privileged=True)},
            NO_FACTS,
        )
    wanted = [("E_V3_PRIVILEGE_ESCALATION", "host-a", "extra", None)]
    assert [(d.code, d.host, d.domain, d.kind) for d in none if d.kind is None] == wanted
    assert [(d.code, d.host, d.domain, d.kind) for d in plain if d.kind is None] == wanted
    assert not [d for d in full if d.kind is None]


def test_interlock_removal_fails(env: Env) -> None:
    res = env.verify(env.candidate(services_yml(alpha_keep=True, interlock=None)))
    assert res.verdict is Verdict.FAILED
    assert "E_V3_INTERLOCK_WEAKENED" in codes(res)


def test_interlock_weakening_fails(env: Env) -> None:
    weak = services_yml(alpha_keep=True).replace("timeout_seconds: 15", "timeout_seconds: 3000")
    assert weak != services_yml(alpha_keep=True)
    res = env.verify(env.candidate(weak))
    assert res.verdict is Verdict.FAILED
    assert "E_V3_INTERLOCK_WEAKENED" in codes(res)


def test_approved_interlock_change_is_allowed(env: Env) -> None:
    strong = services_yml(alpha_keep=True).replace("timeout_seconds: 15", "timeout_seconds: 10")
    ilk = ApprovedCoordinate("host-a", "supervision", "interlock", "vpn-authenticated", allow_interlock_change=True)
    res = env.verify(env.candidate(strong), approved=(FIX_ALPHA, ilk))
    assert res.verdict is Verdict.VERIFIED, res.to_dict()


def test_device_trust_mutation_is_privilege_escalation(env: Env) -> None:
    trust = json.loads((EXAMPLE_SITE / "device-trust.json").read_text(encoding="utf-8"))
    trust["entries"]["trust-policy"]["consent"]["local_yes_required"] = False
    cand = env.candidate(trust_a=trust)
    srcs = ("services.yml", "host-a-trust.json")
    res = env.verify(cand, sources=srcs)
    assert res.verdict is Verdict.FAILED
    assert "E_V3_PRIVILEGE_ESCALATION" in codes(res)
    assert "E_V4_DIFF_OUT_OF_SCOPE" in codes(res)
    tp = ApprovedCoordinate("host-a", "device-trust", "trust-policy", "consent", allow_privileged=True)
    ok = env.verify(cand, approved=(FIX_ALPHA, tp), sources=srcs)
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()
    scoped_only = ApprovedCoordinate("host-a", "device-trust", "trust-policy", "consent")
    still_bad = env.verify(cand, approved=(FIX_ALPHA, scoped_only), sources=srcs)
    assert still_bad.verdict is Verdict.FAILED and "E_V3_PRIVILEGE_ESCALATION" in codes(still_bad)


def test_same_coordinate_service_escalation_to_root_or_other_identity_needs_privileged_approval(env: Env) -> None:
    """The v11 classifier calls any service hunk `ordinary`; a changed `run_as` inside an approved
    service coordinate is still an execution-identity escalation."""
    for identity in ("root", "someoneelse"):
        cand = env.candidate(services_yml(alpha_keep=True, alpha_runs_as=identity))
        res = env.verify(cand)
        assert res.verdict is Verdict.FAILED, (identity, res.to_dict())
        assert any(
            d.code == "E_V3_PRIVILEGE_ESCALATION" and (d.host, d.kind, d.entry_id) == ("host-a", "service", ALPHA)
            for d in res.diagnostics
        )
        grant = ApprovedCoordinate("host-a", "supervision", "service", ALPHA, allow_privileged=True)
        ok = env.verify(cand, approved=(grant,))
        assert ok.verdict is Verdict.VERIFIED, ok.to_dict()


def test_v11_user_scope_file_overwrite_escalation_uses_the_real_classifier(env11: Env) -> None:
    helper = f"{HOME_A}/.local/libexec/helper-a"
    cand = env11.candidate(services_yml(alpha_keep=True), v11=V11Spec(file_policy="overwrite"))
    srcs = ("services.yml", "user-scope.yml")
    res = env11.verify(cand, sources=srcs, approved=(FIX_ALPHA, ApprovedCoordinate("host-a", "user-files", "file", helper)))
    assert res.verdict is Verdict.FAILED, res.to_dict()
    assert any(
        d.code == "E_V3_PRIVILEGE_ESCALATION" and (d.kind, d.entry_id) == ("file", helper) for d in res.diagnostics
    )
    grant = ApprovedCoordinate("host-a", "user-files", "file", helper, allow_privileged=True)
    ok = env11.verify(cand, sources=srcs, approved=(FIX_ALPHA, grant))
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()


def test_v11_user_scope_symlink_overwrite_escalation_uses_the_real_classifier(env11: Env) -> None:
    link = f"{HOME_A}/.claude/skills/steps"
    cand = env11.candidate(services_yml(alpha_keep=True), v11=V11Spec(link_policy="overwrite"))
    srcs = ("services.yml", "user-scope.yml")
    res = env11.verify(cand, sources=srcs, approved=(FIX_ALPHA, ApprovedCoordinate("host-a", "user-files", "symlink", link)))
    assert res.verdict is Verdict.FAILED, res.to_dict()
    assert any(
        d.code == "E_V3_PRIVILEGE_ESCALATION" and (d.kind, d.entry_id) == ("symlink", link) for d in res.diagnostics
    )
    grant = ApprovedCoordinate("host-a", "user-files", "symlink", link, allow_privileged=True)
    ok = env11.verify(cand, sources=srcs, approved=(FIX_ALPHA, grant))
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()


def test_version_bump_is_inconclusive_with_real_baseline_tools(env: Env) -> None:
    goal11 = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    goal9 = copy.deepcopy(goal11)
    goal9["schema_version"] = 9

    def mk(g: dict[str, Any]) -> vp._CompiledHost:
        raw = rfc8785.dumps(g)
        return vp._CompiledHost("host-a", "host-a", g["host"], "macos", "launchd", g, raw, vp._sha(raw))

    base, cand = {"host-a": mk(goal9)}, {"host-a": mk(goal11)}
    with vp._baseline_session(env.snapshot, (env.base,), env.snapshot_sha) as baseline:
        diffs = vp._compute_diffs(baseline, base, cand)
        assert diffs["host-a"].diff is not None and "version_bump" in diffs["host-a"].diff
        fails, inc = vp._structural_checks(baseline, base, cand, diffs, {}, {}, NO_FACTS)
    assert not fails
    assert [d.code for d in inc] == ["E_V3_VERSION_BUMP_UNSUPPORTED"]


def test_empty_diff_on_unequal_goal_hashes_is_a_failure_not_an_absent_diff(env: Env) -> None:
    """Unequal hashes with a baseline `empty_diff` refusal must never read as "no diff"."""
    goal = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    other = copy.deepcopy(goal)
    other["domains"]["supervision"]["entries"]["service"]["com.tendcf.caddy.main"]["working_dir"] = "/tmp"

    def mk(g: dict[str, Any]) -> vp._CompiledHost:
        raw = rfc8785.dumps(g)
        return vp._CompiledHost("host-a", "host-a", g["host"], "macos", "launchd", g, raw, vp._sha(raw))

    base, cand = {"host-a": mk(goal)}, {"host-a": mk(other)}
    assert base["host-a"].sha256 != cand["host-a"].sha256
    with vp._baseline_session(env.snapshot, (env.base,), env.snapshot_sha) as baseline:
        real = baseline.enforce.compute_authoritative_diff

        def no_representable_hunk(*args: Any, **kwargs: Any) -> Any:
            real(*args, **kwargs)  # validates for real; then the baseline finds nothing representable
            raise baseline.enforce.ScopeError("empty_diff", "no representable diff between baseline and proposed")

        baseline.enforce.compute_authoritative_diff = no_representable_hunk
        diffs = vp._compute_diffs(baseline, base, cand)
        assert diffs["host-a"].error is True and diffs["host-a"].diff is None
        fails, inc = vp._structural_checks(baseline, base, cand, diffs, {}, {}, NO_FACTS)
        assert not fails and [d.code for d in inc] == ["E_V4_DIFF_MISMATCH"]
        # genuinely identical goals are the only "no diff"
        same = vp._compute_diffs(baseline, base, {"host-a": mk(copy.deepcopy(goal))})
        assert same["host-a"].error is False and same["host-a"].diff is None


def test_diff_error_blocks_verification_end_to_end(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    cand = env.candidate()
    monkeypatch.setattr(vp, "_compute_diffs", lambda baseline, base, cand_: {n: vp._HostDiff(n, None, error=True) for n in base})
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED
    assert "E_V4_DIFF_MISMATCH" in codes(res)
    assert gate(res, "V3").verdict is Verdict.INCONCLUSIVE and gate(res, "V4").verdict is Verdict.FAILED


# --------------------------------------------------------------------------- V1


def test_v1_parse_failure_is_typed_and_l6_safe(env: Env) -> None:
    broken = services_yml(alpha_keep=True) + f"\n  - {SENTINEL}: [unterminated {PRIVATE_PATH}\n"
    res = env.verify(env.candidate(broken, job_a=False))
    assert res.verdict is Verdict.FAILED
    assert codes(res) == {"E_V1_PARSE_FAILED"}
    blob = json.dumps(res.to_dict())
    for secret in (SENTINEL, PRIVATE_PATH, "unterminated"):
        assert secret not in blob


def test_v1_schema_invalid_is_failed(env: Env) -> None:
    res = env.verify(env.candidate(services_yml(alpha_keep=True).replace("contract_version: 4", "contract_version: 999"), job_a=False))
    assert res.verdict is Verdict.FAILED and "E_V1_SCHEMA_INVALID" in codes(res)


def test_v1_compile_failure_is_failed(env: Env) -> None:
    broken = services_yml(alpha_keep=True) + _service("ghost", "com.unclaimed.ghost", "host-a", "edge-http", True)
    res = env.verify(env.candidate(broken, job_a=False))
    assert res.verdict is Verdict.FAILED and "E_V1_COMPILE_FAILED" in codes(res)


def test_v1_vacuous_coverage_is_inconclusive(env: Env) -> None:
    # host-b is declared in the fleet but selected by no service: only device-trust remains.
    only_a = services_yml(alpha_keep=True).replace("hosts: [host-b]", "hosts: [host-a]").replace(BETA, "com.djbclark.beta3")
    only_a = only_a.replace(BETA2, "com.djbclark.beta4")
    res = env.verify(env.candidate(only_a, job_a=False))
    assert res.verdict is Verdict.INCONCLUSIVE
    assert "E_V1_EMPTY_COVERAGE" in codes(res)


def test_v1_partial_host_with_a_remaining_managed_entry_cannot_hide_a_skipped_service(env: Env) -> None:
    """host-b keeps one managed service, so the `>= 1 managed entries` count is satisfied, yet the
    compiler silently skipped beta2 (now `managed_by: external`): coverage was lost."""
    res = env.verify(env.candidate(services_yml(alpha_keep=True, beta2_managed_by="external"), job_a=False))
    assert res.verdict is Verdict.INCONCLUSIVE, res.to_dict()
    gaps = [d for d in res.diagnostics if d.code == "E_V1_EMPTY_COVERAGE"]
    assert [(d.host, d.kind, d.entry_id) for d in gaps] == [("host-b", "service", "beta2")]


def test_v1_unreadable_candidate_dir_is_not_verified(env: Env, tmp_path: Path) -> None:
    res = env.verify(Cand(tmp_path / "does-not-exist", None, None))
    assert res.verdict is not Verdict.VERIFIED


def test_v1_fleet_wide_v11_budget_spans_hosts_and_both_compile_passes(env11: Env) -> None:
    """Job A shares ONE `ReleaseV11Budget` across the whole fleet per pass; a per-host budget would
    let each host stay under a cap the fleet as a whole exceeds."""
    cand = env11.candidate()
    assert cand.manifest is not None
    arts = json.loads(cand.manifest.read_bytes())["artifacts"]
    total = sum(a["length"] for rel, a in arts.items() if rel.startswith(("targets/blobs/", "targets/trees/")))
    per_host_max = max(len(V11Spec().blob_a), len(V11Spec().blob_b))
    assert total > per_host_max  # the fleet total is strictly more than any single blob
    ok = env11.verify(cand, max_v11_total_bytes=total)
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()
    over = env11.verify(cand, max_v11_total_bytes=total - 1)
    assert over.verdict is Verdict.FAILED and "E_V1_COMPILE_FAILED" in codes(over)
    for cap in (per_host_max, per_host_max + 1):  # any one host would fit under this cap
        res = env11.verify(cand, max_v11_total_bytes=cap)
        assert res.verdict is Verdict.FAILED and "E_V1_COMPILE_FAILED" in codes(res)


def test_nondeterministic_compile_is_caught(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wrap (not replace) the real compiler so a host's second pass drifts by one byte."""
    real = vp.compile_host
    seen: dict[str, int] = {}

    def drifting(model: Any, spec: Any, *a: Any, **kw: Any) -> Any:
        res = real(model, spec, *a, **kw)
        seen[spec.name] = seen.get(spec.name, 0) + 1
        return dataclasses.replace(res, canonical=res.canonical + b" ") if seen[spec.name] % 2 == 0 else res

    cand = env.candidate()
    monkeypatch.setattr(vp, "compile_host", drifting)
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED and codes(res) == {"E_V1_NONDETERMINISTIC"}


def test_v11_inventory_must_match_across_both_compile_passes(env11: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    real = vp.compile_host
    seen: dict[str, int] = {}

    def dropping(model: Any, spec: Any, *a: Any, **kw: Any) -> Any:
        res = real(model, spec, *a, **kw)
        seen[spec.name] = seen.get(spec.name, 0) + 1
        return dataclasses.replace(res, blobs={}) if seen[spec.name] % 2 == 0 and res.blobs else res

    cand = env11.candidate()
    monkeypatch.setattr(vp, "compile_host", dropping)
    res = env11.verify(cand)
    assert res.verdict is Verdict.FAILED and "E_V1_NONDETERMINISTIC" in codes(res)


# --------------------------------------------------------------------------- V4: scope and identity


def test_out_of_scope_edit_on_other_host_fails(env: Env) -> None:
    res = env.verify(env.candidate(services_yml(alpha_keep=True, beta_keep=False)))
    assert res.verdict is Verdict.FAILED and "E_V4_DIFF_OUT_OF_SCOPE" in codes(res)
    assert {d.host for d in res.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE"} == {"host-b"}


def test_out_of_scope_edit_on_target_host_fails(env: Env) -> None:
    extra = services_yml(alpha_keep=True).replace('command: ["/usr/bin/true", "gamma"]', 'command: ["/usr/bin/false", "gamma"]')
    res = env.verify(env.candidate(extra))
    assert res.verdict is Verdict.FAILED
    out = [d for d in res.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE"]
    assert {(d.host, d.entry_id) for d in out} == {("host-a", GAMMA)}


def test_baseline_goal_digest_must_match_approved_release(env: Env) -> None:
    cand = env.candidate()
    wrong = dict(env.base_digests)
    wrong["host-b"] = "sha256:" + "0" * 64
    res = env.verify(cand, digests=wrong)
    assert res.verdict is Verdict.FAILED
    assert [(d.code, d.host) for d in res.diagnostics] == [("E_V4_BASELINE_DIGEST_MISMATCH", "host-b")]


def test_approved_host_membership_must_match_the_fleet_exactly(env: Env) -> None:
    cand = env.candidate()
    missing = {"host-a": env.base_digests["host-a"]}
    res = env.verify(cand, digests=missing)
    assert res.verdict is Verdict.FAILED
    assert [(d.code, d.host) for d in res.diagnostics] == [("E_V4_BASELINE_DIGEST_MISMATCH", "host-b")]
    extra = {**env.base_digests, "host-c": "sha256:" + "5" * 64}
    res = env.verify(cand, digests=extra)
    assert res.verdict is Verdict.FAILED
    assert [(d.code, d.host) for d in res.diagnostics] == [("E_V4_BASELINE_DIGEST_MISMATCH", "host-c")]
    assert env.verify(cand, digests={}).verdict is Verdict.FAILED


def test_host_omitted_from_candidate_fleet_and_approval_still_fails(env: Env) -> None:
    def edit(site: Path) -> None:
        (site / "fleet.yml").write_text(fleet_yml().split("  - host: host-b")[0], encoding="utf-8")

    cand = env.candidate(edit=edit, job_a=False)
    digests = {"host-a": env.base_digests["host-a"]}  # approval (wrongly) also forgets host-b
    res = env.verify(cand, digests=digests, sources=("services.yml", "fleet.yml"))
    assert res.verdict is Verdict.FAILED
    got = {(d.code, d.host) for d in res.diagnostics}
    assert {("E_V4_DIFF_OUT_OF_SCOPE", "host-b"), ("E_V4_BASELINE_DIGEST_MISMATCH", "host-b")} <= got


def test_release_identity_target_slug_change_is_out_of_scope(env: Env) -> None:
    cand = env.candidate(slug_a="renamed-a")
    srcs = ("services.yml", "fleet.yml")
    res = env.verify(cand, sources=srcs)
    assert res.verdict is Verdict.FAILED, res.to_dict()
    assert ("E_V4_DIFF_OUT_OF_SCOPE", "host-a", None) in {(d.code, d.host, d.kind) for d in res.diagnostics}
    assert not any(d.kind == "source" for d in res.diagnostics)  # the identity check, not source scope, fired


def test_source_level_scope_containment_is_independent_of_goal_files(env: Env) -> None:
    def edit(site: Path) -> None:
        (site / "notes.txt").write_text("not compiled into any Goal-File\n", encoding="utf-8")

    cand = env.candidate(edit=edit)
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED
    assert [(d.code, d.kind, d.entry_id) for d in res.diagnostics] == [("E_V4_DIFF_OUT_OF_SCOPE", "source", "notes.txt")]
    ok = env.verify(cand, sources=("services.yml", "notes.txt"))
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()
    nothing = env.verify(cand, sources=())
    assert nothing.verdict is Verdict.FAILED  # services.yml itself was never approved


# --------------------------------------------------------------------------- V4: Job A manifest and Job B handoff


def test_missing_job_a_manifest_is_inconclusive_never_verified(env: Env) -> None:
    cand = env.candidate()
    res = env.verify(cand, job_a_manifest_path=None)
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    assert "job_a_manifest_sha256" not in res.digests


def test_missing_job_b_handoff_commitment_is_inconclusive_never_verified(env: Env) -> None:
    cand = env.candidate()
    res = env.verify(cand, job_b_handoff_manifest_sha256=None)
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V4_JOB_B_HANDOFF_MISMATCH" in codes(res)
    both = env.verify(cand, job_a_manifest_path=None, job_b_handoff_manifest_sha256=None)
    assert both.verdict is Verdict.INCONCLUSIVE
    assert {"E_V4_JOB_A_MANIFEST_MISMATCH", "E_V4_JOB_B_HANDOFF_MISMATCH"} <= codes(both)


def test_job_b_handoff_must_be_independent_release_evidence(env: Env) -> None:
    cand = env.candidate()
    for bad in ("sha256:" + "2" * 64, "not-a-digest"):
        res = env.verify(cand, job_b_handoff_manifest_sha256=bad)
        assert res.verdict is Verdict.FAILED and "E_V4_JOB_B_HANDOFF_MISMATCH" in codes(res)
    # The manifest is re-issued after release (still canonical, still self-consistent) but the pin
    # captured when Job A finished no longer matches: a digest derived from the manifest under
    # test would have hidden this.
    assert cand.manifest is not None
    doc = json.loads(cand.manifest.read_bytes())
    doc["head_commit"] = "9" * 40
    cand.manifest.write_bytes(rfc8785.dumps(doc))
    res = env.verify(cand)  # cand.handoff is the digest of the ORIGINAL manifest
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_B_HANDOFF_MISMATCH" in codes(res)


def test_job_a_manifest_for_a_different_candidate_fails(env: Env) -> None:
    site = env.candidate(job_a=False).site
    other = env.candidate(services_yml(alpha_keep=True, gamma_keep=False))  # a different tree's Job A
    res = env.verify(Cand(site, other.manifest, other.handoff))
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)


def test_tampered_job_a_manifest_and_goal_bytes_fail(env: Env) -> None:
    cand = env.candidate()
    assert cand.manifest is not None
    doc = json.loads(cand.manifest.read_bytes())
    # 1. manifest rewritten (valid JSON, no longer canonical bytes)
    cand.manifest.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    res = env.verify(Cand(cand.site, cand.manifest, vp._sha(cand.manifest.read_bytes())))
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    # 2. manifest digest altered, canonically
    doc["artifacts"]["targets/host-a.goal.json"]["sha256"] = "sha256:" + "1" * 64
    cand.manifest.write_bytes(rfc8785.dumps(doc))
    res = env.verify(Cand(cand.site, cand.manifest, vp._sha(cand.manifest.read_bytes())))
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    # 3. goal bytes on disk altered behind a correct manifest
    cand2 = env.candidate()
    assert cand2.manifest is not None
    goal_file = cand2.manifest.parent / "targets" / "host-b.goal.json"
    goal_file.write_bytes(goal_file.read_bytes() + b" ")
    res = env.verify(cand2)
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    assert entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {"targets/host-b.goal.json"}


def test_policy_tree_tar_is_checked_for_membership_bytes_and_baseline_packaging(env: Env) -> None:
    rel = "targets/policy-tree.tar"
    # absent on disk, still listed
    cand = env.candidate()
    assert cand.manifest is not None
    (cand.manifest.parent / rel).unlink()
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {rel}
    # bytes corrupted on disk, manifest untouched
    cand = env.candidate()
    assert cand.manifest is not None
    tar_path = cand.manifest.parent / rel
    tar_path.write_bytes(tar_path.read_bytes() + b"\0")
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {rel}
    # not in the manifest at all
    cand = rewrite_manifest(env.candidate(), lambda d: d["artifacts"].pop(rel))
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED and rel in entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH")
    # a self-consistent tar (disk AND manifest agree) that is not the baseline's packaging of policy/
    cand = env.candidate()
    assert cand.manifest is not None
    tar_path = cand.manifest.parent / rel
    evil = tar_path.read_bytes() + b"\0" * 512

    def swap(d: dict[str, Any]) -> None:
        d["artifacts"][rel] = {**d["artifacts"][rel], "length": len(evil), "sha256": vp._sha(evil)}

    tar_path.write_bytes(evil)
    cand = rewrite_manifest(cand, swap)
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {rel}


def test_extra_on_disk_target_with_untouched_manifest_and_handoff_fails(env: Env) -> None:
    """Job B refuses any undeclared entry under targets/; so does V4, with manifest and handoff intact."""
    for rel in ("targets/extra.bin", "targets/blobs/sha256-" + "ef" * 32, "targets/trees/stray.tar"):
        cand = env.candidate()
        assert cand.manifest is not None
        before = cand.manifest.read_bytes()
        (cand.manifest.parent / rel).parent.mkdir(parents=True, exist_ok=True)
        (cand.manifest.parent / rel).write_bytes(b"undeclared payload")
        assert cand.manifest.read_bytes() == before and cand.handoff == vp._sha(before)
        res = env.verify(cand)
        assert res.verdict is Verdict.FAILED, (rel, res.to_dict())
        assert entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {rel}
    for make in (
        lambda out: (out / "targets" / "surprise").mkdir(),
        lambda out: (out / "targets" / "link").symlink_to(out / "targets" / "host-a.goal.json"),
        lambda out: os.mkfifo(out / "targets" / "pipe"),
    ):
        cand = env.candidate()
        assert cand.manifest is not None
        make(cand.manifest.parent)
        res = bounded(lambda cand=cand: env.verify(cand))
        assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)


def test_extra_and_unlisted_artifacts_are_membership_mismatches(env: Env) -> None:
    # an artifact name outside the manifest schema is refused outright
    cand = env.candidate()
    assert cand.manifest is not None
    junk = b"unreferenced payload"
    (cand.manifest.parent / "targets" / "junk.bin").write_bytes(junk)
    cand = rewrite_manifest(
        cand, lambda d: d["artifacts"].update({"targets/junk.bin": {"sha256": vp._sha(junk), "length": len(junk)}})
    )
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    # a schema-valid blob that the site never produced is an extra member, flagged by name
    fake = "targets/blobs/sha256-" + "cd" * 32
    cand = env.candidate()
    assert cand.manifest is not None
    (cand.manifest.parent / fake).parent.mkdir(parents=True, exist_ok=True)
    (cand.manifest.parent / fake).write_bytes(junk)
    cand = rewrite_manifest(
        cand, lambda d: d["artifacts"].update({fake: {"sha256": vp._sha(junk), "length": len(junk)}})
    )
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {fake}
    # a Goal-File that the fleet needs but the manifest does not list
    cand = rewrite_manifest(env.candidate(), lambda d: d["artifacts"].pop("targets/host-b.goal.json"))
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED
    assert "targets/host-b.goal.json" in entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH")


def test_v11_blob_and_tree_payloads_are_checked_independently_of_goal_files(env11: Env) -> None:
    cand = env11.candidate()
    assert cand.manifest is not None
    out = cand.manifest.parent
    arts = json.loads(cand.manifest.read_bytes())["artifacts"]
    blobs = sorted(k for k in arts if k.startswith("targets/blobs/"))
    trees = sorted(k for k in arts if k.startswith("targets/trees/"))
    assert blobs and trees

    # 1. corrupted blob bytes on disk (manifest and Goal-Files untouched)
    (out / blobs[0]).write_bytes((out / blobs[0]).read_bytes() + b"!")
    res = env11.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {blobs[0]}

    # 2. corrupted tree archive on disk
    cand = env11.candidate()
    assert cand.manifest is not None
    out = cand.manifest.parent
    (out / trees[0]).write_bytes((out / trees[0]).read_bytes() + b"\0" * 512)
    res = env11.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {trees[0]}

    # 3. payload absent on disk
    cand = env11.candidate()
    assert cand.manifest is not None
    (cand.manifest.parent / blobs[-1]).unlink()
    res = env11.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {blobs[-1]}

    # 4. a blob/tree dropped from the manifest, or an extra one listed
    cand = rewrite_manifest(env11.candidate(), lambda d: d["artifacts"].pop(blobs[0]))
    res = env11.verify(cand)
    assert res.verdict is Verdict.FAILED and blobs[0] in entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH")
    fake = "targets/blobs/sha256-" + "ab" * 32
    cand = env11.candidate()
    assert cand.manifest is not None
    (cand.manifest.parent / fake).write_bytes(b"x")
    cand = rewrite_manifest(
        cand, lambda d: d["artifacts"].update({fake: {"sha256": vp._sha(b"x"), "length": 1}})
    )
    res = env11.verify(cand)
    assert res.verdict is Verdict.FAILED and entry_ids(res, "E_V4_JOB_A_MANIFEST_MISMATCH") == {fake}


# --------------------------------------------------------------------------- staged, immutable inputs


def test_head_tree_is_bound_to_the_compiled_source_bytes(env: Env) -> None:
    """Editing the source after Job A (same fields, same manifest) breaks the git-tree binding."""
    cand = env.candidate()
    (cand.site / "services.yml").write_text((cand.site / "services.yml").read_text(encoding="utf-8") + "\n# edited after Job A\n", encoding="utf-8")
    res = env.verify(cand)
    assert res.verdict is Verdict.FAILED
    assert "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)


def test_source_changed_while_verifying_does_not_change_the_verdict(env: Env) -> None:
    """Hashing and compiling use ONE private staged copy, so a concurrent edit of the live tree is inert."""
    cand = env.candidate()
    original = (cand.site / "services.yml").read_text(encoding="utf-8")
    quiet = env.verify(cand)

    def oracle_then_edit(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        (cand.site / "services.yml").write_text(original + "\n# touched mid-run\n", encoding="utf-8")
        return keepalive_oracle(side, goals)

    res = env.verify(cand, oracle=oracle_then_edit)
    (cand.site / "services.yml").write_text(original, encoding="utf-8")
    assert quiet.verdict is Verdict.VERIFIED and res.verdict is Verdict.VERIFIED, res.to_dict()
    assert res.digests["candidate_tree_sha256"] == quiet.digests["candidate_tree_sha256"]
    assert res.digests["candidate_goal_sha256"] == quiet.digests["candidate_goal_sha256"]


def test_external_symlink_inputs_are_refused_not_followed(env: Env, tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("external bytes\n", encoding="utf-8")
    cand = env.candidate(edit=lambda site: (site / "linked.txt").symlink_to(outside), job_a=False)
    res = env.verify(cand, sources=("services.yml", "linked.txt"))
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_V4_TREE_DIGEST_FAILED"}

    def replace_services(site: Path) -> None:
        real = site / "services.yml"
        ext = tmp_path / "services-external.yml"
        ext.write_text(real.read_text(encoding="utf-8"), encoding="utf-8")
        real.unlink()
        real.symlink_to(ext)

    res = env.verify(env.candidate(edit=replace_services, job_a=False))
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_V4_TREE_DIGEST_FAILED"}


def test_tree_digest_framing_is_unambiguous() -> None:
    """Length-prefixed records: names that would collide under newline/NUL joining stay distinct."""
    sha = "00" * 32
    a = {"a\nb": ("f", 0, sha)}
    b = {"a": ("f", 0, sha), "b": ("f", 0, sha)}
    c = {"a": ("f", 0, sha), "b": ("f", 1, sha)}
    assert len({vp._records_digest(x) for x in (a, b, c)}) == 3
    nested = {"d": ("d", 0, ""), "d/x": ("f", 0, sha)}
    assert vp._records_digest(nested) != vp._records_digest({"d": ("f", 0, sha), "d/x": ("f", 0, sha)})


def test_git_tree_id_matches_real_git(tmp_path: Path) -> None:
    site = tmp_path / "t"
    (site / "sub" / "deep").mkdir(parents=True)
    (site / "a.txt").write_text("a\n", encoding="utf-8")
    (site / "sub" / "b").write_bytes(b"\0\1\2")
    tool = site / "sub" / "deep" / "run.sh"
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    tool.chmod(0o755)
    (site / "empty-dir").mkdir()
    assert vp._git_tree_id(site, 40) == git_tree(site, tmp_path)


# --------------------------------------------------------------------------- baseline snapshot


def _verify_with_snapshot(env: Env, snap: Path, pin: str | None, **kw: Any) -> vp.VerifyPatchResult:
    return env.verify(env.candidate(job_a=False), baseline_tendcf_snapshot=snap, expected_baseline_snapshot_sha256=pin, **kw)


def test_unpinned_or_wrongly_pinned_snapshot_is_inconclusive(env: Env) -> None:
    for pin in (None, "sha256:" + "4" * 64, "not-a-digest"):
        res = _verify_with_snapshot(env, env.snapshot, pin)
        assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}, pin
    mutated = env.snapshot.parent / "mutated"
    shutil.copytree(env.snapshot, mutated)
    (mutated / "tools" / "approval_enforce.py").write_bytes(
        (mutated / "tools" / "approval_enforce.py").read_bytes() + b"\n# one more byte\n"
    )
    res = _verify_with_snapshot(env, mutated, env.snapshot_sha)  # pin predates the mutation
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}


def test_site_tree_overlapping_snapshot_is_refused(env: Env, tmp_path: Path) -> None:
    snap = tmp_path / "snap"
    shutil.copytree(env.snapshot, snap)
    inside = snap / "cand"
    write_site(inside, services_yml(alpha_keep=True))
    pin = vp._snapshot_digest(snap)
    res = env.verify(Cand(inside, None, None), baseline_tendcf_snapshot=snap, expected_baseline_snapshot_sha256=pin)
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}

    outer = tmp_path / "outer"
    write_site(outer, services_yml(alpha_keep=True))
    shutil.copytree(env.snapshot, outer / "snap")
    res = env.verify(
        Cand(outer, None, None), baseline_tendcf_snapshot=outer / "snap", expected_baseline_snapshot_sha256=env.snapshot_sha
    )
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}


def test_incomplete_missing_or_symlinked_snapshot_is_refused(env: Env, tmp_path: Path) -> None:
    assert codes(_verify_with_snapshot(env, tmp_path / "nowhere", env.snapshot_sha)) == {"E_BASELINE_SNAPSHOT_INVALID"}

    no_v11 = tmp_path / "no-v11"
    shutil.copytree(env.snapshot, no_v11)
    (no_v11 / "tools" / "v11_contract.py").unlink()
    res = _verify_with_snapshot(env, no_v11, env.snapshot_sha)
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}

    no_policy = tmp_path / "no-policy"
    shutil.copytree(env.snapshot, no_policy)
    shutil.rmtree(no_policy / "policy")
    res = _verify_with_snapshot(env, no_policy, env.snapshot_sha)
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}

    # a symlinked member, even with identical bytes, is refused before it can be trusted
    linked = tmp_path / "linked"
    shutil.copytree(env.snapshot, linked)
    real = tmp_path / "elsewhere.py"
    shutil.copy2(env.snapshot / "tools" / "approval_enforce.py", real)
    (linked / "tools" / "approval_enforce.py").unlink()
    (linked / "tools" / "approval_enforce.py").symlink_to(real)
    res = _verify_with_snapshot(env, linked, env.snapshot_sha)
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}


def test_snapshot_reached_through_a_symlinked_ancestor_is_refused(env: Env, tmp_path: Path) -> None:
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    shutil.copytree(env.snapshot, real_parent / "snap")
    alias = tmp_path / "alias"
    alias.symlink_to(real_parent, target_is_directory=True)
    direct = _verify_with_snapshot(env, real_parent / "snap", env.snapshot_sha)
    assert direct.verdict is Verdict.VERIFIED or direct.verdict is Verdict.INCONCLUSIVE  # sanity: path itself is fine
    assert "E_BASELINE_SNAPSHOT_INVALID" not in codes(direct)
    via_ancestor = _verify_with_snapshot(env, alias / "snap", env.snapshot_sha)
    assert via_ancestor.verdict is Verdict.INCONCLUSIVE and codes(via_ancestor) == {"E_BASELINE_SNAPSHOT_INVALID"}
    final = tmp_path / "final-link"
    final.symlink_to(real_parent / "snap", target_is_directory=True)
    res = _verify_with_snapshot(env, final, env.snapshot_sha)
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}


def test_baseline_tools_execute_verified_bytes_from_a_private_stage_not_decoys(
    env: Env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    decoy_src = "raise RuntimeError('DECOY MODULE EXECUTED')\n"
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    for name in ("approval_enforce.py", "v11_contract.py", "projector.py"):
        (cwd / name).write_text(decoy_src, encoding="utf-8")

    def edit(site: Path) -> None:
        (site / "tools").mkdir()
        for name in ("approval_enforce.py", "v11_contract.py", "projector.py"):
            (site / "tools" / name).write_text(decoy_src, encoding="utf-8")

    cand = env.candidate(edit=edit)
    monkeypatch.chdir(cwd)
    monkeypatch.syspath_prepend(str(cand.site / "tools"))
    monkeypatch.syspath_prepend(str(cwd))
    path_before = list(sys.path)
    shared_before = {n: sys.modules.get(n) for n in ("_tendcf_projector_jcs", "_tendcf_v11_contract")}
    plugins_before = set(tendcf_plugins._LOADED_MODULES)
    res = env.verify(cand, sources=("services.yml", "tools/approval_enforce.py", "tools/v11_contract.py", "tools/projector.py"))
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    assert sys.path == path_before
    assert {n: sys.modules.get(n) for n in shared_before} == shared_before
    assert set(tendcf_plugins._LOADED_MODULES) == plugins_before
    assert not [k for k in sys.modules if k.startswith("_tendcf_verify_patch_baseline_")]

    with vp._baseline_session(env.snapshot, (env.base, cand.site), env.snapshot_sha) as baseline:
        stage_tools = (baseline.root / "tools").resolve()
        assert not Path(baseline.root).resolve().is_relative_to(env.snapshot.resolve())
        for mod, name in ((baseline.enforce, "approval_enforce.py"), (baseline.v11, "v11_contract.py"), (baseline.projector, "projector.py")):
            assert Path(mod.__file__).resolve().is_relative_to(stage_tools)
            assert Path(mod.__file__).read_bytes() == (env.snapshot / "tools" / name).read_bytes()
        assert not (stage_tools / "__pycache__").exists()
        assert not (env.snapshot / "tools" / "__pycache__").exists()
        staged = baseline.root
    assert not staged.exists()  # the private stage is removed afterwards


def test_poisoned_shared_module_names_do_not_reach_the_verifier(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = types.ModuleType("_tendcf_v11_contract")
    fake.__file__ = "/nowhere/decoy.py"
    monkeypatch.setitem(sys.modules, "_tendcf_v11_contract", fake)
    with vp._baseline_session(env.snapshot, (env.base,), env.snapshot_sha) as baseline:
        assert baseline.v11 is not fake
        assert Path(baseline.v11.__file__).resolve().is_relative_to((baseline.root / "tools").resolve())
    assert sys.modules["_tendcf_v11_contract"] is fake  # the process-wide entry is restored untouched


def test_cold_load_failure_cleans_up_every_registration(env: Env, tmp_path: Path) -> None:
    broken = tmp_path / "broken-snapshot"
    shutil.copytree(env.snapshot, broken)
    (broken / "tools" / "v11_contract.py").write_text(f"raise RuntimeError({SENTINEL!r} + {PRIVATE_PATH!r})\n", encoding="utf-8")
    pin = vp._snapshot_digest(broken)  # matches the (broken) bytes, so the failure is the cold load itself
    shared_before = {n: sys.modules.get(n) for n in ("_tendcf_projector_jcs", "_tendcf_v11_contract")}
    plugins_before = set(tendcf_plugins._LOADED_MODULES)
    res = _verify_with_snapshot(env, broken, pin)
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}
    blob = json.dumps(res.to_dict())
    assert SENTINEL not in blob and PRIVATE_PATH not in blob
    assert not [k for k in sys.modules if k.startswith("_tendcf_verify_patch_baseline_")]
    assert {n: sys.modules.get(n) for n in shared_before} == shared_before
    assert set(tendcf_plugins._LOADED_MODULES) == plugins_before


def test_same_path_snapshot_replacement_never_reuses_cached_plugin_code(env: Env, tmp_path: Path) -> None:
    """A different snapshot written at the SAME path must be judged on its own bytes, warm or cold."""
    path = tmp_path / "swap" / "snap"
    path.parent.mkdir()

    def install(variant: str) -> str:
        shutil.rmtree(path, ignore_errors=True)
        shutil.copytree(env.snapshot, path)
        if variant == "decoy-plugin":
            loader = path / "plugins" / "frontends" / "yaml" / "loader.py"
            text = loader.read_text(encoding="utf-8")
            assert 'PLUGIN_NAME = "yaml"' in text
            loader.write_text(text.replace('PLUGIN_NAME = "yaml"', 'PLUGIN_NAME = "decoy"'), encoding="utf-8")
        return vp._snapshot_digest(path)

    plugins_before = set(tendcf_plugins._LOADED_MODULES)
    cand = env.candidate()
    cold_bad = env.verify(cand, baseline_tendcf_snapshot=path, expected_baseline_snapshot_sha256=install("decoy-plugin"))
    assert cold_bad.verdict is Verdict.FAILED and "E_V1_PARSE_FAILED" in codes(cold_bad)
    good = env.verify(cand, baseline_tendcf_snapshot=path, expected_baseline_snapshot_sha256=install("good"))
    assert good.verdict is Verdict.VERIFIED, good.to_dict()
    warm_bad = env.verify(cand, baseline_tendcf_snapshot=path, expected_baseline_snapshot_sha256=install("decoy-plugin"))
    assert warm_bad.verdict is Verdict.FAILED and "E_V1_PARSE_FAILED" in codes(warm_bad)
    assert set(tendcf_plugins._LOADED_MODULES) == plugins_before


# --------------------------------------------------------------------------- retries, L6


def test_retry_budget(env: Env) -> None:
    cand = env.candidate()
    assert vp.MAX_RETRIES == 2
    for attempt in (0, 1, 2):
        assert env.verify(cand, attempt=attempt).verdict is Verdict.VERIFIED
    for attempt in (3, -1, True, "1", 2.0):
        res = env.verify(cand, attempt=attempt)
        assert res.verdict is Verdict.FAILED
        assert codes(res) == {"E_RETRY_BUDGET_EXCEEDED"}
        assert res.digests == {}


def test_every_diagnostic_code_is_in_the_closed_l6_set() -> None:
    for bad in ("E_SOMETHING_ELSE", "boom: /Users/x"):
        with pytest.raises(ValueError):
            vp.TypedDiagnostic(gate="V1", code=bad)
    with pytest.raises(ValueError):
        vp.TypedDiagnostic(gate="V9", code="E_V1_PARSE_FAILED")
    with pytest.raises(ValueError):
        vp.TypedDiagnostic(gate="V1", code="E_V1_PARSE_FAILED", digest="deadbeef")
    with pytest.raises(ValueError):
        vp.VerifyPatchResult(Verdict.FAILED, (), {"x": "not-a-digest"})
    with pytest.raises(ValueError):
        vp.VerifyPatchResult(Verdict.FAILED, (), {"x": {"k": "not-a-digest"}})


def test_l6_every_untrusted_identifier_is_opaque_in_both_serializers() -> None:
    """A syntactically ordinary secret (alphanumeric, rule-id shaped) must not survive in ANY position."""
    s = ALPHA_SECRET
    sha = "sha256:" + "6" * 64
    hostile = vp.TypedDiagnostic(
        gate="V3", code="E_V3_FINDING_REGRESSION", host=s, domain=s, kind=s, entry_id=s, rule_id=s, digest=sha
    )
    public = vp.TypedDiagnostic(
        gate="V3", code="E_V3_ENTRY_DELETED", host="host-a", domain="supervision", kind="service", entry_id=ALPHA
    )
    res = vp.VerifyPatchResult(
        Verdict.FAILED,
        (vp.GateResult("V3", Verdict.FAILED, (hostile, public)),),
        {"baseline_goal_sha256": {s: sha, "host-a": sha}, "candidate_tree_sha256": sha},
    )
    d = res.to_dict()
    for blob in (json.dumps(d), res.to_json_bytes().decode(), json.dumps(hostile.to_dict()), json.dumps(public.to_dict())):
        assert s not in blob and s.lower() not in blob.lower()
        assert "host-a" not in blob and "supervision" not in blob and ALPHA not in blob
    out = hostile.to_dict()
    assert out["gate"] == "V3" and out["code"] == "E_V3_FINDING_REGRESSION" and out["digest"] == sha
    assert {out[k] for k in ("host", "domain", "kind", "entry_id", "rule_id")} == {vp.opaque(s)}
    pub = public.to_dict()
    assert pub["kind"] == "service" and pub["code"] == "E_V3_ENTRY_DELETED"  # closed public enums stay readable
    assert all(pub[k].startswith("opaque:") for k in ("host", "domain", "entry_id"))
    assert vp.opaque(s) in d["digests"]["baseline_goal_sha256"]
    assert json.loads(res.to_json_bytes()) == d


def test_l6_secret_identifiers_end_to_end(env: Env) -> None:
    cand = env.candidate()
    secret_key = FindingKey(ALPHA_SECRET, "host-b", ALPHA_SECRET, ALPHA_SECRET, ALPHA_SECRET, None)

    def leaky(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        extra = (secret_key,) if side == "candidate" else ()
        return OracleRunResult("ok", res.findings + extra, res.expected_satisfied, res.covered_hosts)

    secret_target = TargetDefectSpec(ALPHA_SECRET, "host-a", ALPHA_SECRET, ALPHA_SECRET, ALPHA_SECRET)
    results = [
        env.verify(cand, oracle=leaky),
        env.verify(cand, target=secret_target),
        env.verify(cand, approved=(ApprovedCoordinate("host-a", ALPHA_SECRET, ALPHA_SECRET, ALPHA_SECRET),)),
    ]
    assert results[0].verdict is Verdict.FAILED
    assert any(d.entry_id == ALPHA_SECRET for r in results for d in r.diagnostics)  # in-process raw access still works
    for res in results:
        for blob in (json.dumps(res.to_dict()), res.to_json_bytes().decode()):
            assert ALPHA_SECRET not in blob
            assert "host-b" not in blob and "supervision" not in blob and ALPHA not in blob


def test_l6_redaction_of_errors_paths_and_secrets(env: Env) -> None:
    cand = env.candidate()

    def hostile_oracle(side: str, goals: Mapping[str, Any]) -> OracleRunResult:
        raise RuntimeError(f"{SENTINEL} {STDERR_LINE} {PRIVATE_PATH}")

    results = [env.verify(cand, oracle=hostile_oracle)]
    path_target = TargetDefectSpec("R-KEEPALIVE", "host-a", "supervision", "service", PRIVATE_PATH)
    results.append(env.verify(cand, target=path_target))
    path_key = FindingKey("R-KEEPALIVE", "host-b", "supervision", "service", PRIVATE_PATH)

    def leaky(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        extra = (path_key,) if side == "candidate" else ()
        return OracleRunResult("ok", res.findings + extra, res.expected_satisfied, res.covered_hosts)

    results.append(env.verify(cand, oracle=leaky))
    results.append(env.verify(env.candidate(services_yml(alpha_keep=True) + f"\n{SENTINEL}: {{[{PRIVATE_PATH}\n", job_a=False)))

    assert Verdict.VERIFIED not in {r.verdict for r in results}
    for res in results:
        blob = json.dumps(res.to_dict()) + res.to_json_bytes().decode()
        for forbidden in (SENTINEL, STDERR_LINE, PRIVATE_PATH, "/Users/", "Traceback", "/opt/secret", str(env.root)):
            assert forbidden not in blob
        for d in res.diagnostics:
            assert d.code in vp.ERROR_CODES
    assert any("opaque:" in json.dumps(r.to_dict()) for r in results)


# --------------------------------------------------------------------------- round 3


def test_base_source_tree_must_match_the_approved_release_commitment(env: Env) -> None:
    cand = env.candidate()
    missing = env.verify(cand, approved_baseline_head_tree=None)
    assert missing.verdict is Verdict.INCONCLUSIVE
    assert [(d.code, d.kind) for d in missing.diagnostics] == [("E_V4_BASELINE_DIGEST_MISMATCH", "source")]
    for bad in ("1" * 40, "not-a-tree", 12345, 1.5, True, b"1" * 40, ["1" * 40]):
        res = env.verify(cand, approved_baseline_head_tree=bad)  # type: ignore[arg-type]
        assert res.verdict is Verdict.FAILED, (bad, res.to_dict())
        assert [(d.code, d.kind) for d in res.diagnostics if d.gate == "V4"] == [("E_V4_BASELINE_DIGEST_MISMATCH", "source")]
        assert "E_INTERNAL_ERROR" not in codes(res)


def test_tampered_base_that_already_contains_the_out_of_scope_change_is_refused(env: Env) -> None:
    """Both trees carry notes.txt, so a base-vs-candidate diff sees nothing; the base commitment does."""

    def add_notes(site: Path) -> None:
        (site / "notes.txt").write_text("smuggled in the base\n", encoding="utf-8")

    cand = env.candidate(edit=add_notes)
    tampered, _ = copy_base(env, "notes", add_notes)
    res = env.verify(cand, base_site_dir=tampered)  # still pinned to the genuinely approved base tree
    assert res.verdict is Verdict.FAILED
    assert "E_V4_BASELINE_DIGEST_MISMATCH" in codes(res)
    assert not [d for d in res.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE" and d.kind == "source"]
    honest = env.verify(cand)  # against the real base the same candidate is simply out of scope
    assert honest.verdict is Verdict.FAILED and entry_ids(honest, "E_V4_DIFF_OUT_OF_SCOPE") == {"notes.txt"}


def test_file_directory_transitions_need_source_approval(env: Env) -> None:
    # tracked file -> empty directory: the file disappears from the git tree
    base1, pin1 = copy_base(env, "f2d", lambda s: (s / "notes.txt").write_text("tracked\n", encoding="utf-8"))
    cand = env.candidate(edit=lambda s: (s / "notes.txt").mkdir())
    res = env.verify(cand, base_site_dir=base1, approved_baseline_head_tree=pin1)
    assert res.verdict is Verdict.FAILED
    assert [(d.code, d.kind, d.entry_id) for d in res.diagnostics] == [("E_V4_DIFF_OUT_OF_SCOPE", "source", "notes.txt")]
    ok = env.verify(cand, base_site_dir=base1, approved_baseline_head_tree=pin1, sources=("services.yml", "notes.txt"))
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()
    # empty directory -> tracked file
    base2, pin2 = copy_base(env, "d2f", lambda s: (s / "keep").mkdir())
    cand2 = env.candidate(edit=lambda s: (s / "keep").write_text("now a file\n", encoding="utf-8"))
    res2 = env.verify(cand2, base_site_dir=base2, approved_baseline_head_tree=pin2)
    assert res2.verdict is Verdict.FAILED
    assert [(d.code, d.kind, d.entry_id) for d in res2.diagnostics] == [("E_V4_DIFF_OUT_OF_SCOPE", "source", "keep")]
    ok2 = env.verify(cand2, base_site_dir=base2, approved_baseline_head_tree=pin2, sources=("services.yml", "keep"))
    assert ok2.verdict is Verdict.VERIFIED, ok2.to_dict()
    # a directory appearing or disappearing with no file involved is not a source change
    cand3 = env.candidate(edit=lambda s: (s / "empty-only").mkdir())
    assert env.verify(cand3).verdict is Verdict.VERIFIED


def test_fleet_and_lock_paths_must_stay_inside_the_staged_tree(env: Env) -> None:
    cand = env.candidate()
    outside = env.root / "outside"
    outside.mkdir(exist_ok=True)
    (outside / "fleet.yml").write_text(fleet_yml(), encoding="utf-8")
    shutil.copy2(cand.site / "site.lock", outside / "site.lock")
    for kw in (
        {"fleet_manifest_relpath": str(outside / "fleet.yml")},
        {"fleet_manifest_relpath": "../outside/fleet.yml"},
        {"fleet_manifest_relpath": "sub/../fleet.yml"},
        {"site_lock_relpath": str(outside / "site.lock")},
        {"site_lock_relpath": "../outside/site.lock"},
        {"site_lock_relpath": "sub/../site.lock"},
    ):
        res = env.verify(cand, **kw)
        assert res.verdict is Verdict.FAILED and codes(res) == {"E_V1_PARSE_FAILED"}, kw
    assert env.verify(cand).verdict is Verdict.VERIFIED  # and the defaults still work


def test_job_b_handoff_comes_from_a_trusted_record_and_swapped_or_mismatched_evidence_fails(env: Env) -> None:
    cand = env.candidate()
    other = env.candidate(services_yml(alpha_keep=True, gamma_keep=False))
    assert cand.handoff_record is not None and other.handoff_record is not None
    record = json.loads(cand.handoff_record.read_text(encoding="utf-8"))
    assert record["job_a_manifest_sha256"] == cand.handoff != other.handoff
    assert env.verify(cand).verdict is Verdict.VERIFIED
    swapped = env.verify(cand, job_b_handoff_manifest_sha256=other.handoff)
    assert swapped.verdict is Verdict.FAILED and "E_V4_JOB_B_HANDOFF_MISMATCH" in codes(swapped)
    mismatched = env.verify(cand, job_b_handoff_manifest_sha256="sha256:" + "7" * 64)
    assert mismatched.verdict is Verdict.FAILED and "E_V4_JOB_B_HANDOFF_MISMATCH" in codes(mismatched)
    # the right record for the wrong manifest: other's manifest with cand's trusted pin
    crossed = env.verify(Cand(cand.site, other.manifest, cand.handoff))
    assert crossed.verdict is Verdict.FAILED
    assert {"E_V4_JOB_B_HANDOFF_MISMATCH", "E_V4_JOB_A_MANIFEST_MISMATCH"} & codes(crossed)
    assert env.verify(cand, job_b_handoff_manifest_sha256=None).verdict is Verdict.INCONCLUSIVE


def test_coverage_checks_expected_resource_identities_not_service_counts(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The number of present services is unchanged, but an expected local service rendered under a
    different (imported-looking) identity: exact membership catches what a count cannot."""
    real = vp.compile_host

    def swap_identity(model: Any, spec: Any, *a: Any, **kw: Any) -> Any:
        res = real(model, spec, *a, **kw)
        if spec.name != "host-a":
            return res
        goal = json.loads(res.canonical)
        services = goal["domains"]["supervision"]["entries"]["service"]
        before = len(services)
        services["com.example.imported"] = services.pop(GAMMA)
        assert len(services) == before
        return dataclasses.replace(res, canonical=rfc8785.dumps(goal))

    cand = env.candidate(job_a=False)
    monkeypatch.setattr(vp, "compile_host", swap_identity)
    res = env.verify(cand)
    assert res.verdict is Verdict.INCONCLUSIVE, res.to_dict()
    gaps = {(d.host, d.domain, d.kind, d.entry_id) for d in res.diagnostics if d.code == "E_V1_EMPTY_COVERAGE"}
    assert gaps == {("host-a", "supervision", "service", GAMMA)}


def _mutate_compiled_host(monkeypatch: pytest.MonkeyPatch, host: str, mutate: Callable[[dict[str, Any]], None]) -> None:
    """Make the real compiler's output for `host` silently omit or alter a rendered resource."""
    real = vp.compile_host

    def wrapped(model: Any, spec: Any, *a: Any, **kw: Any) -> Any:
        res = real(model, spec, *a, **kw)
        if spec.name != host:
            return res
        goal = json.loads(res.canonical)
        mutate(goal)
        return dataclasses.replace(res, canonical=rfc8785.dumps(goal))

    monkeypatch.setattr(vp, "compile_host", wrapped)


TOMBSTONE_REL = ".local/libexec/old-helper"
TOMBSTONE = f"{HOME_A}/{TOMBSTONE_REL}"
LINK_WRITER_REL = ".claude/skills/paseo*"
LINK_WRITER = f"{HOME_A}/{LINK_WRITER_REL}"


def _add_tombstone(site: Path) -> None:
    text = (site / "user-scope.yml").read_text(encoding="utf-8")
    entry = (
        "files:\n"
        "  - state: absent\n"
        "    domain: user-files\n"
        "    platforms: [macos]\n"
        "    hosts: [host-a]\n"
        "    user: primary\n"
        f"    home_path: {TOMBSTONE_REL}\n"
    )
    assert text.count("\nfiles:\n") == 1 and "link_writers:" not in text
    link_writer = (
        "link_writers:\n"
        "  - domain: user-files\n"
        "    platforms: [macos]\n"
        "    hosts: [host-a]\n"
        "    user: primary\n"
        f"    home_path: {LINK_WRITER_REL}\n"
        "    writer: paseo\n"
    )
    (site / "user-scope.yml").write_text(
        text.replace("\nfiles:\n", "\n" + entry, 1).rstrip("\n") + "\n" + link_writer, encoding="utf-8"
    )


def _drop(domain: str, kind: str, entry_id: str) -> Callable[[dict[str, Any]], None]:
    def mutate(goal: dict[str, Any]) -> None:
        # the base site lacks the tombstone and the link-writer, so tolerate absent buckets
        goal["domains"][domain].get("entries", {}).get(kind, {}).pop(entry_id, None)

    return mutate


def _flip_to_present(domain: str, kind: str, entry_id: str) -> Callable[[dict[str, Any]], None]:
    def mutate(goal: dict[str, Any]) -> None:
        goal["domains"][domain]["entries"][kind][entry_id] = {"state": "present"}

    return mutate


HELPER_A = f"{HOME_A}/.local/libexec/helper-a"
STEPS_LINK = f"{HOME_A}/.claude/skills/steps"


def _rename_tree_consistently(goal: dict[str, Any]) -> None:
    """A renderer that renames the declared tree AND rewrites its symlink to the same wrong name:
    reference and orphan checks still pass, only the declared name is gone."""
    entries = goal["domains"]["user-files"]["entries"]
    if "skills" not in entries.get("artifact-tree", {}):
        return  # host-b style goal without the tree
    entries["artifact-tree"]["skills-renamed"] = entries["artifact-tree"].pop("skills")
    entries["symlink"][STEPS_LINK]["target"]["tree"] = "skills-renamed"


@pytest.mark.parametrize(
    ("mutation", "gap"),
    [
        (_drop("user-files", "file", HELPER_A), ("user-files", "file", HELPER_A)),
        (_drop("user-files", "symlink", STEPS_LINK), ("user-files", "symlink", STEPS_LINK)),
        (_drop("supervision", "interlock", "vpn-authenticated"), ("supervision", "interlock", "vpn-authenticated")),
        (_drop("supervision", "unit-writer", "com.djbclark.*"), ("supervision", "unit-writer", "com.djbclark.*")),
        (_drop("user-files", "file", TOMBSTONE), ("user-files", "file", TOMBSTONE)),
        (_flip_to_present("user-files", "file", TOMBSTONE), ("user-files", "file", TOMBSTONE)),
        (_drop("user-files", "link-writer", LINK_WRITER), ("user-files", "link-writer", LINK_WRITER)),
        (_rename_tree_consistently, ("user-files", "artifact-tree", "skills")),
    ],
    ids=["file", "symlink", "interlock", "unit-writer", "tombstone-dropped", "tombstone-state", "link-writer", "tree-renamed"],
)
def test_coverage_expects_every_rendered_resource_kind_not_only_services(
    env11: Env, monkeypatch: pytest.MonkeyPatch, mutation: Callable[[dict[str, Any]], None], gap: tuple[str, str, str]
) -> None:
    """A valid launchd service keeps host-a populated while the compiler silently omits (or mis-states) a
    host-bound user-scope artifact tree, file, symlink, tombstone, link-writer, interlock or unit-writer."""
    cand = env11.candidate(job_a=False, edit=_add_tombstone)
    clean = env11.verify(cand, sources=("services.yml", "user-scope.yml"))
    assert "E_V1_EMPTY_COVERAGE" not in codes(clean), clean.to_dict()  # the unmutated compile renders all of it

    _mutate_compiled_host(monkeypatch, "host-a", mutation)
    res = env11.verify(cand, sources=("services.yml", "user-scope.yml"))
    assert res.verdict is not Verdict.VERIFIED, res.to_dict()
    gaps = {(d.host, d.domain, d.kind, d.entry_id) for d in res.diagnostics if d.code == "E_V1_EMPTY_COVERAGE"}
    assert gaps == {("host-a", *gap)}


def _tool_with_mode(mode: int) -> Callable[[Path], None]:
    def edit(site: Path) -> None:
        f = site / "tool.sh"
        f.write_text("#!/bin/sh\n", encoding="utf-8")
        f.chmod(mode)

    return edit


def test_site_source_modes_follow_gits_owner_execute_bit(env: Env) -> None:
    """Git records 100755 only for the OWNER execute bit; a group-only executable is 100644."""
    _, plain_pin = copy_base(env, "mode-0644", _tool_with_mode(0o644))
    odd, odd_pin = copy_base(env, "mode-0654", _tool_with_mode(0o654))
    owner, owner_pin = copy_base(env, "mode-0744", _tool_with_mode(0o744))
    assert odd_pin == plain_pin  # real `git write-tree`: 0654 is a plain 100644 file
    assert owner_pin != plain_pin  # and the owner bit does change the tree
    for base, pin, mode in ((odd, odd_pin, 0o654), (owner, owner_pin, 0o744)):
        cand = env.candidate(edit=_tool_with_mode(mode))
        res = env.verify(cand, base_site_dir=base, approved_baseline_head_tree=pin)
        assert res.verdict is Verdict.VERIFIED, (mode, res.to_dict())
    # a pin computed with a different owner bit does not match
    res = env.verify(env.candidate(edit=_tool_with_mode(0o654)), base_site_dir=odd, approved_baseline_head_tree=owner_pin)
    assert res.verdict is Verdict.FAILED and "E_V4_BASELINE_DIGEST_MISMATCH" in codes(res)


def test_group_only_executable_inside_an_artifact_tree_matches_git_and_job_a(env11: Env) -> None:
    """A 0654 member of an artifact tree is `100644` for git but ANY execute bit packages as 0755 in
    Job A's tree tar: the staged copy must keep both facts so a genuine release still verifies."""
    member = "trees/skills/steps/run.sh"

    def add_member(site: Path) -> None:
        f = site / member
        f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        f.chmod(0o654)

    cand = env11.candidate(edit=add_member)  # real git tree id + real Job A artifacts
    assert cand.manifest is not None
    trees = sorted((cand.manifest.parent / "targets" / "trees").glob("sha256-*.tar"))
    modes = {}
    for tar_path in trees:
        with tarfile.open(tar_path) as tf:
            modes.update({m.name: m.mode for m in tf.getmembers() if m.name.endswith("run.sh")})
    assert modes == {"steps/run.sh": 0o755}, modes  # Job A's packager: any execute bit is 0755

    grant = ApprovedCoordinate("host-a", "user-files", "artifact-tree", "skills", allow_privileged=True)
    res = env11.verify(cand, sources=("services.yml", member), approved=(FIX_ALPHA, grant))
    assert res.verdict is Verdict.VERIFIED, [(d.gate, d.code, d.kind, d.entry_id) for d in res.diagnostics]


def test_mode_only_change_of_an_existing_artifact_tree_member_needs_its_own_source_grant(env11: Env) -> None:
    """0644 -> 0654 with identical bytes repackages the member as 0755 (any execute bit) while git still
    records 100644: approving the tree coordinate must not cover the unlisted source path."""
    member = "trees/skills/steps/SKILL.md"

    def group_exec(site: Path) -> None:
        (site / member).chmod(0o654)

    plain = env11.candidate()
    flipped = env11.candidate(edit=group_exec)
    assert (flipped.site / member).read_bytes() == (plain.site / member).read_bytes()
    grant = ApprovedCoordinate("host-a", "user-files", "artifact-tree", "skills", allow_privileged=True)

    res = env11.verify(flipped, approved=(FIX_ALPHA, grant))  # tree coordinate approved, member path not
    assert res.verdict is Verdict.FAILED, res.to_dict()
    assert any(d.code == "E_V4_DIFF_OUT_OF_SCOPE" and d.kind == "source" for d in res.diagnostics), res.to_dict()

    ok = env11.verify(flipped, approved=(FIX_ALPHA, grant), sources=("services.yml", member))
    assert ok.verdict is Verdict.VERIFIED, [(d.gate, d.code, d.kind) for d in ok.diagnostics]
    quiet = env11.verify(plain)
    assert quiet.verdict is Verdict.VERIFIED, quiet.to_dict()
    assert ok.digests["candidate_tree_sha256"] != quiet.digests["candidate_tree_sha256"]  # mode alone moves it


def test_staging_rescan_distinguishes_owner_and_any_execute_bits(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    modes = {"plain": 0o644, "group": 0o654, "owner": 0o744}
    for name, mode in modes.items():
        (src / name).write_text("same bytes\n", encoding="utf-8")
        (src / name).chmod(mode)
    dest = tmp_path / "dest"
    dest.mkdir()
    records = vp._stage_tree(src, dest)
    assert [records[n][1] for n in modes] == [0, 2, 3]  # none / any-execute only / owner and any
    assert vp._rescan_records(dest) == records
    before = vp._records_digest(records)
    (dest / "group").chmod(0o400)  # a flip of the sealed copy after staging is visible to the final rescan
    assert vp._records_digest(vp._rescan_records(dest)) != before
    (dest / "group").chmod(0o410)
    assert vp._records_digest(vp._rescan_records(dest)) == before


# --------------------------------------------------------------------------- round 7 (review polish)


def _raises_stop(fn: Callable[[], Any]) -> str:
    with pytest.raises(vp._GateStop) as info:
        fn()
    return info.value.diagnostic.code


def test_stage_tree_enforces_the_file_budget_before_sorting_a_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vp, "MAX_TREE_FILES", 5)
    src = tmp_path / "src"
    (src / ".git").mkdir(parents=True)  # a top-level `.git` is exempt and never counted
    for i in range(5):
        (src / f"f{i}").write_text("x", encoding="utf-8")
    dest = tmp_path / "ok"
    dest.mkdir()
    assert len(vp._stage_tree(src, dest)) == 5  # exactly at the budget still stages

    big = tmp_path / "big"
    big.mkdir()
    for i in range(200):
        (big / f"f{i:03}").write_text("x", encoding="utf-8")
    seen: list[str] = []
    real = os.scandir

    class Counting:
        def __init__(self, it: Any) -> None:
            self._cm = it

        def __enter__(self) -> Counting:
            self._it = self._cm.__enter__()
            return self

        def __exit__(self, *exc: Any) -> Any:
            return self._cm.__exit__(*exc)

        def __iter__(self) -> Counting:
            return self

        def __next__(self) -> Any:
            ent = next(self._it)
            seen.append(ent.name)
            return ent

    monkeypatch.setattr(os, "scandir", lambda fd: Counting(real(fd)))
    refused = tmp_path / "refused"
    refused.mkdir()
    assert _raises_stop(lambda: vp._stage_tree(big, refused)) == "E_V4_TREE_DIGEST_FAILED"
    assert len(seen) <= 6  # stopped one entry past the budget, did not enumerate the rest


def test_stage_tree_file_budget_holds_across_nested_directories_with_pending_siblings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sibling directories stay pending while one is walked: the budget is debited at discovery."""
    monkeypatch.setattr(vp, "MAX_TREE_FILES", 10)
    src = tmp_path / "src"
    for d in ("d1", "d2", "d3"):
        (src / d).mkdir(parents=True)
        for i in range(8):
            (src / d / f"f{i}").write_text("x", encoding="utf-8")
    yielded: list[str] = []
    real = os.scandir

    class Counting:
        def __init__(self, cm: Any) -> None:
            self._cm = cm

        def __enter__(self) -> Counting:
            self._it = self._cm.__enter__()
            return self

        def __exit__(self, *exc: Any) -> Any:
            return self._cm.__exit__(*exc)

        def __iter__(self) -> Counting:
            return self

        def __next__(self) -> Any:
            ent = next(self._it)
            yielded.append(ent.name)
            return ent

    monkeypatch.setattr(os, "scandir", lambda fd: Counting(real(fd)))
    dest = tmp_path / "dest"
    dest.mkdir()
    assert _raises_stop(lambda: vp._stage_tree(src, dest)) == "E_V4_TREE_DIGEST_FAILED"
    assert len(yielded) <= 10 + 1, yielded  # across ALL scandir calls, one entry past the budget at most


def test_stage_tree_continues_short_writes_and_refuses_no_progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "src"
    src.mkdir()
    payload = bytes(range(256)) * 40
    (src / "data.bin").write_bytes(payload)
    real_write = os.write

    def short_write(fd: int, data: Any) -> int:
        return real_write(fd, bytes(data)[:7])

    monkeypatch.setattr(os, "write", short_write)
    dest = tmp_path / "dest"
    dest.mkdir()
    records = vp._stage_tree(src, dest)
    monkeypatch.undo()
    assert (dest / "data.bin").read_bytes() == payload  # nothing truncated
    assert records["data.bin"][2] == __import__("hashlib").sha256(payload).hexdigest()

    monkeypatch.setattr(os, "write", lambda fd, data: 0)
    stuck = tmp_path / "stuck"
    stuck.mkdir()
    assert _raises_stop(lambda: vp._stage_tree(src, stuck)) == "E_V4_TREE_DIGEST_FAILED"


def test_case_mismatched_site_lock_is_refused_not_treated_as_absent(env: Env) -> None:
    def rename_lock(site: Path) -> None:
        (site / "site.lock").rename(site / "SITE.LOCK")

    cand = env.candidate(edit=rename_lock, job_a=False)
    res = env.verify(cand, sources=("services.yml", "site.lock", "SITE.LOCK"))
    assert res.verdict is Verdict.FAILED
    assert [d.code for g in res.gates for d in g.diagnostics if g.gate == "V1"] == ["E_V1_PARSE_FAILED"]


def _foreign_services_yml(*, managed_by: str) -> bytes:
    text = (
        "contract_version: 4\n"
        "domains:\n"
        "  macos-launchd-services:\n"
        "    description: foreign launchd jobs\n"
        "bundles:\n"
        "  foreign-web:\n"
        "    description: foreign\n"
        "    domain: macos-launchd-services\n"
        "services:\n" + _service("fsvc", "com.djbclark.fsvc", "host-a", "foreign-web", True, managed_by=managed_by)
    )
    return text.encode("utf-8")


def _with_pinned_foreign(tmp_path: Path, managed_by: str) -> tuple[Callable[[Path], None], Path]:
    """A site.lock pinning a real git-hosted foreign services.yml, plus its verified offline cache."""
    repo = tmp_path / f"foreign-{managed_by}"
    repo.mkdir()
    (repo / "services.yml").write_bytes(_foreign_services_yml(managed_by=managed_by))
    git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@example.com", "LC_ALL": "C"}
    for args in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-q", "-m", "init"]):
        subprocess.run(["git", "-C", str(repo), *args], env=git_env, check=True, capture_output=True)
    rev = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], env=git_env, check=True, capture_output=True, text=True).stdout.strip()
    tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], env=git_env, check=True, capture_output=True, text=True).stdout.strip()

    def edit(site: Path) -> None:
        (site / "site.lock").write_bytes(
            rfc8785.dumps(
                {
                    "schema_version": 1,
                    "inputs": {
                        "tendcf": {"type": "git", "url": "https://github.com/frdminc/tendcf", "ref": "master", "rev": "a" * 40, "tree": "b" * 40},
                        "alice": {"type": "git", "url": "https://github.com/alice/site-shared", "ref": "main", "rev": rev, "tree": tree, "namespace": "alice"},
                    },
                }
            )
        )

    lock_site = tmp_path / f"lock-site-{managed_by}"
    lock_site.mkdir()
    edit(lock_site)
    lock = load_site_lock(lock_site / "site.lock", schemas=Schemas(REPO / "schema"))
    cache = tmp_path / f"cache-{managed_by}"
    cache_input_from_local_git_repo(repo, lock.foreign_by_namespace["alice"], cache)
    return edit, cache


def test_pinned_foreign_services_are_part_of_v1_skip_and_coverage_checks(
    env: Env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) a pinned foreign service that the compiler skips (`managed_by: external`) on a host that
    #     already has private services is a newly skipped service, exactly like a private one
    edit, cache = _with_pinned_foreign(tmp_path, "external")
    cand = env.candidate(edit=edit, job_a=False)
    res = env.verify(cand, input_cache=cache, sources=("services.yml", "site.lock"))
    skipped = [(d.host, d.kind) for d in res.diagnostics if d.code == "E_V1_EMPTY_COVERAGE"]
    assert skipped == [("host-a", "service")], res.to_dict()
    assert res.verdict is not Verdict.VERIFIED

    # (b) a pinned foreign cfengine service is an EXPECTED resource: the compiler dropping it is caught
    edit2, cache2 = _with_pinned_foreign(tmp_path, "cfengine")
    cand2 = env.candidate(edit=edit2, job_a=False)
    clean = env.verify(cand2, input_cache=cache2, sources=("services.yml", "site.lock"))
    assert "E_V1_EMPTY_COVERAGE" not in codes(clean), clean.to_dict()
    _mutate_compiled_host(monkeypatch, "host-a", _drop("supervision", "service", "com.djbclark.fsvc"))
    res2 = env.verify(cand2, input_cache=cache2, sources=("services.yml", "site.lock"))
    gaps = {(d.host, d.domain, d.kind, d.entry_id) for d in res2.diagnostics if d.code == "E_V1_EMPTY_COVERAGE"}
    assert gaps == {("host-a", "supervision", "service", "com.djbclark.fsvc")}


def test_oracle_result_is_snapshotted_against_later_mutation() -> None:
    key = FindingKey("R-KEEPALIVE", "host-a", "supervision", "service", ALPHA)
    shared: list[FindingKey] = []
    hosts: set[str] = {"host-a"}

    def oracle(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        if side == "base":
            shared.append(key)
        else:
            shared.clear()  # a stateful oracle reusing one list for both calls
            hosts.add("host-z")
        return OracleRunResult("ok", shared, True, hosts)  # type: ignore[arg-type]

    compiled = {"host-a": types.SimpleNamespace(goal={})}
    base = vp._run_oracle(oracle, "base", compiled)  # type: ignore[arg-type]
    with pytest.raises(vp._GateStop):  # the second call's covered_hosts no longer match
        vp._run_oracle(oracle, "candidate", compiled)  # type: ignore[arg-type]
    assert base.findings == (key,) and isinstance(base.findings, tuple)
    assert base.covered_hosts == frozenset({"host-a"}) and isinstance(base.covered_hosts, frozenset)


def test_home_path_classification_uses_per_host_facts_and_conservative_default(env11: Env) -> None:
    helper_a, helper_b = f"{HOME_A}/.local/libexec/helper-a", f"{HOME_A}/.local/libexec/helper-b"

    def edit(site: Path) -> None:
        (site / "blobs" / "helper-a").write_bytes(b"#!/bin/sh\necho changed-a\n")
        (site / "blobs" / "helper-b").write_bytes(b"#!/bin/sh\necho changed-b\n")

    cand = env11.candidate(edit=edit)
    grants = (
        FIX_ALPHA,
        ApprovedCoordinate("host-a", "user-files", "file", helper_a),
        ApprovedCoordinate("host-b", "user-files", "file", helper_b),
    )
    srcs = ("services.yml", "blobs/helper-a", "blobs/helper-b")

    def escalated(res: vp.VerifyPatchResult) -> set[tuple[str, str]]:
        return {(d.host, d.entry_id) for d in res.diagnostics if d.code == "E_V3_PRIVILEGE_ESCALATION"}

    # (a) facts for host-a only: host-b falls back to Gate 5's conservative resolver (privileged)
    res = env11.verify(cand, approved=grants, sources=srcs, pw_dir_resolver=None, pw_dir_resolvers={"host-a": resolver})
    assert escalated(res) == {("host-b", helper_b)}, res.to_dict()
    # no facts at all (and never the verifier host's passwd data): both hosts privileged
    res = env11.verify(cand, approved=grants, sources=srcs, pw_dir_resolver=None)
    assert escalated(res) == {("host-a", helper_a), ("host-b", helper_b)}
    # facts for both hosts: ordinary on both
    both = {"host-a": resolver, "host-b": resolver}
    res = env11.verify(cand, approved=grants, sources=srcs, pw_dir_resolver=None, pw_dir_resolvers=both)
    assert escalated(res) == set() and res.verdict is Verdict.VERIFIED, res.to_dict()

    # (b) a target-specific state dir elevates paths under it on THAT host only
    res = env11.verify(
        cand, approved=grants, sources=srcs, pw_dir_resolver=None, pw_dir_resolvers=both,
        extra_state_dirs={"host-a": [f"{HOME_A}/.local/libexec"]},
    )
    assert escalated(res) == {("host-a", helper_a)}, res.to_dict()


@pytest.mark.parametrize(
    "bad",
    [
        {"host-a": ["var/state"]},  # relative
        {"host-a": ["/"]},  # root
        {"host-a": [""]},  # empty
        {"host-a": [123]},  # not a string
        {"host-a": None},  # a supplied host must carry a collection (only the whole argument may be omitted)
        {"host-a": 5},
        {"host-a": ["/var/state\x00x"]},  # unsafe character
        {"host-a": "/var/state"},  # a bare string is not a list of dirs
        {7: ["/var/state"]},  # host key is not a string
        ["var/state"],
        ["/"],
        [""],
        [None],
        "/var/state",
        42,
    ],
    ids=["rel", "root", "empty", "int", "host-none", "host-int", "nul", "bare-str", "bad-key", "fleet-rel", "fleet-root", "fleet-empty", "fleet-none", "fleet-str", "fleet-int"],
)
def test_invalid_extra_state_dirs_fail_closed_and_never_verify(env11: Env, bad: Any) -> None:
    def edit(site: Path) -> None:
        (site / "blobs" / "helper-a").write_bytes(b"#!/bin/sh\necho changed-a\n")

    cand = env11.candidate(edit=edit)
    grants = (FIX_ALPHA, ApprovedCoordinate("host-a", "user-files", "file", f"{HOME_A}/.local/libexec/helper-a"))
    srcs = ("services.yml", "blobs/helper-a")
    good = env11.verify(cand, approved=grants, sources=srcs, pw_dir_resolver=resolver)
    assert good.verdict is Verdict.VERIFIED, good.to_dict()  # the same change verifies without the bad context
    res = env11.verify(cand, approved=grants, sources=srcs, pw_dir_resolver=resolver, extra_state_dirs=bad)
    assert res.verdict is Verdict.FAILED, res.to_dict()
    assert [(d.gate, d.code) for d in res.diagnostics] == [("V3", "E_V3_CONTEXT_INVALID")]


@pytest.mark.parametrize(
    "bad",
    [
        {"pw_dir_resolvers": 5},
        {"pw_dir_resolvers": ["host-a"]},
        {"pw_dir_resolvers": {"host-a": None}},
        {"pw_dir_resolvers": {"host-a": 123}},
        {"pw_dir_resolvers": {7: resolver}},
        {"pw_dir_resolver": "not-callable"},
    ],
    ids=["int", "list", "host-none", "host-int", "bad-key", "fleet-not-callable"],
)
def test_malformed_resolvers_fail_closed_with_the_typed_context_refusal(env11: Env, bad: dict[str, Any]) -> None:
    cand = env11.candidate()
    res = env11.verify(cand, **bad)
    assert res.verdict is Verdict.FAILED, res.to_dict()
    assert [(d.gate, d.code) for d in res.diagnostics] == [("V3", "E_V3_CONTEXT_INVALID")]
    assert "E_INTERNAL_ERROR" not in codes(res)
    # omitted (None) is not malformed: it means "no facts", i.e. the conservative resolver
    ok = env11.verify(cand, pw_dir_resolver=None, pw_dir_resolvers=None, extra_state_dirs=None)
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()


def test_artifact_hash_is_bounded_by_the_manifest_length(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "ok.bin").write_bytes(b"x" * 10)
    assert vp._hash_regular_file_pinned(tmp_path, "ok.bin", max_bytes=1 << 30, expected_len=10)[0] == 10
    (tmp_path / "huge.bin").write_bytes(b"y" * (3 << 20))
    reads: list[int] = []
    real_read = os.read

    def counting_read(fd: int, n: int) -> bytes:
        data = real_read(fd, n)
        reads.append(len(data))
        return data

    monkeypatch.setattr(os, "read", counting_read)
    with pytest.raises(release_job_a.ReleaseJobAError):  # on-disk size != the manifest's length: no read at all
        vp._hash_regular_file_pinned(tmp_path, "huge.bin", max_bytes=1 << 30, expected_len=10)
    assert reads == []
    # a file that grows after the size check is cut off at the declared length, not read to the end
    monkeypatch.setattr(os, "fstat", lambda fd, _real=os.fstat: types.SimpleNamespace(st_size=10, st_mode=_real(fd).st_mode))
    with pytest.raises(release_job_a.ReleaseJobAError):
        vp._hash_regular_file_pinned(tmp_path, "huge.bin", max_bytes=1 << 30, expected_len=10)
    assert sum(reads) <= 11


def test_policy_executable_files_and_empty_directories_survive_staging_and_match_job_a(
    env: Env, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mod = tmp_path / "snap"
    shutil.copytree(env.snapshot, mod)
    script = mod / "policy" / "bin" / "run.sh"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    (mod / "policy" / "empty-dir").mkdir()
    (mod / "policy" / "__pycache__").mkdir()  # Job A packages every policy member, even this empty directory
    (mod / "policy" / "bin" / "stale.cpython-314.pyc").write_bytes(b"\x00pyc")
    pin = vp._snapshot_digest(mod)
    assert pin != env.snapshot_sha  # the commitment covers modes and directories, not just bytes
    plain = mod.parent / "snap-plain"
    shutil.copytree(env.snapshot, plain)
    assert vp._snapshot_digest(plain) == env.snapshot_sha
    no_cache = mod.parent / "snap-no-pycache"
    shutil.copytree(mod, no_cache)
    (no_cache / "policy" / "__pycache__").rmdir()
    assert vp._snapshot_digest(no_cache) != pin  # a policy cache directory is part of the commitment
    script_plain = mod.parent / "snap-noexec"
    shutil.copytree(mod, script_plain)
    (script_plain / "policy" / "bin" / "run.sh").chmod(0o644)
    assert vp._snapshot_digest(script_plain) != pin  # mode alone changes the pin

    # real Job A packaging of this very policy tree
    monkeypatch.setattr(release_job_a, "in_tree_tendcf_for_file", lambda _f: mod)
    site = env.candidate(job_a=False).site
    cand = env.release(site, site.parent)
    assert cand.manifest is not None
    with tarfile.open(cand.manifest.parent / "targets" / "policy-tree.tar") as tf:
        members = {m.name: m for m in tf.getmembers()}
    assert members["policy/empty-dir"].isdir() and members["policy/bin/run.sh"].mode == 0o755
    assert members["policy/__pycache__"].isdir() and "policy/bin/stale.cpython-314.pyc" in members
    res = env.verify(cand, baseline_tendcf_snapshot=mod, expected_baseline_snapshot_sha256=pin)
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    with vp._baseline_session(mod, (env.base,), pin) as baseline:
        expected = release_job_a._build_deterministic_policy_tar_bytes(mod / "policy")
        assert baseline.policy_tar_sha256 == vp._sha(expected) and baseline.policy_tar_len == len(expected)


def test_special_files_are_refused_without_hanging(env: Env, tmp_path: Path) -> None:
    # FIFO at an expected payload path under the Job A output
    cand = env.candidate()
    assert cand.manifest is not None
    goal = cand.manifest.parent / "targets" / "host-b.goal.json"
    goal.unlink()
    os.mkfifo(goal)
    res = bounded(lambda: env.verify(cand))
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)

    # FIFO as the manifest itself
    fifo = tmp_path / "job-a-manifest.json"
    os.mkfifo(fifo)
    res = bounded(lambda: env.verify(env.candidate(), job_a_manifest_path=fifo))
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)

    # FIFO inside the candidate source tree
    cand_src = env.candidate(edit=lambda site: os.mkfifo(site / "pipe"), job_a=False)
    res = bounded(lambda: env.verify(cand_src, sources=("services.yml", "pipe")))
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_V4_TREE_DIGEST_FAILED"}

    # FIFO in place of a required snapshot tool, and inside a snapshot content directory
    for rel in ("tools/projector.py", "schema/stray-pipe"):
        snap = tmp_path / ("snap-" + rel.replace("/", "-"))
        shutil.copytree(env.snapshot, snap)
        victim = snap / rel
        victim.unlink(missing_ok=True)
        os.mkfifo(victim)
        res = bounded(lambda snap=snap: _verify_with_snapshot(env, snap, env.snapshot_sha))
        assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}, rel


def test_site_reached_through_a_symlinked_ancestor_is_refused(env: Env, tmp_path: Path) -> None:
    cand = env.candidate(job_a=False)
    alias = tmp_path / "alias-cand"
    alias.symlink_to(cand.site.parent, target_is_directory=True)
    res = env.verify(Cand(alias / "site", None, None))
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_V4_TREE_DIGEST_FAILED"}
    base_alias = tmp_path / "alias-base"
    base_alias.symlink_to(env.base.parent, target_is_directory=True)
    res = env.verify(cand, base_site_dir=base_alias / "site")
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_V4_TREE_DIGEST_FAILED"}


def test_root_walk_refuses_dotdot_and_symlink_components(tmp_path: Path) -> None:
    real = tmp_path / "real"
    (real / "inner").mkdir(parents=True)
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    os.close(vp._open_root_nofollow(real / "inner"))
    for bad in (tmp_path / "link" / "inner", real / ".." / "real", tmp_path / "link"):
        with pytest.raises(OSError):
            vp._open_root_nofollow(bad)


def test_overlapping_sessions_never_leave_bytecode_writing_disabled(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    reached = threading.Event()
    real_seal = vp._seal

    def seal_then_signal(path: Path) -> None:
        real_seal(path)
        reached.set()  # the next statement of the session is the _LOAD_LOCK critical section

    monkeypatch.setattr(vp, "_seal", seal_then_signal)

    def session() -> None:
        with vp._baseline_session(env.snapshot, (env.base,), env.snapshot_sha):
            pass

    errors: list[BaseException] = []

    def guarded() -> None:
        try:
            session()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    vp._LOAD_LOCK.acquire()
    try:
        sys.dont_write_bytecode = True  # another session is mid-load and has the flag temporarily on
        th = threading.Thread(target=guarded, daemon=True)
        th.start()
        assert reached.wait(60)
        sys.dont_write_bytecode = False  # that session finishes and restores the original value
    finally:
        vp._LOAD_LOCK.release()
    th.join(120)
    assert not th.is_alive() and not errors
    assert sys.dont_write_bytecode is False

    monkeypatch.setattr(vp, "_seal", real_seal)
    threads = [threading.Thread(target=guarded, daemon=True) for _ in range(4)]
    for x in threads:
        x.start()
    for x in threads:
        x.join(180)
    assert not any(x.is_alive() for x in threads) and not errors
    assert sys.dont_write_bytecode is False
