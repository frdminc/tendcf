"""Adversarial suite for `tendcf.verify_patch` (Phase 1 `U1`, gates `V1`-`V4`).

Nothing here is mocked around the verifier: the fixture is a real two-host site
(`host-a`, `host-b`) compiled by the real compiler, the baseline snapshot is a
real copy of this repository's `schema/`, `plugins/` and `tools/` members, the
Job A manifest is real `compile_fleet_job_a` output, and the finding oracle is a
small independent rule over the compiled Goal-Files.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import verify_patch as vp
from tendcf.release_job_a import compile_fleet_job_a
from tendcf.verify_patch import (
    ApprovedCoordinate,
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

SENTINEL = "SECRET_TOKEN_987654"
PRIVATE_PATH = "/Users/secretuser/private/key.pem"
STDERR_LINE = "Traceback: boom in /opt/secret/helper.py line 42"

ALPHA = "com.djbclark.alpha"
GAMMA = "com.djbclark.gamma"
BETA = "com.djbclark.beta"
VPN = "com.djbclark.vpn"

TARGET = TargetDefectSpec("R-KEEPALIVE", "host-a", "supervision", "service", ALPHA)
FIX_ALPHA = ApprovedCoordinate("host-a", "supervision", "service", ALPHA)


# --------------------------------------------------------------------------- site fixture


def _service(name: str, label: str, host: str, bundle: str, keep_alive: bool, runs_as: str = "djbclark") -> str:
    return (
        f"  - name: {name}\n"
        f"    description: \"fixture service {name}\"\n"
        f"    domain: macos-launchd-services\n"
        f"    bundle: {bundle}\n"
        f"    platform: macos\n"
        f"    hosts: [{host}]\n"
        f"    runs_as: {runs_as}\n"
        f"    command: [\"/usr/bin/true\", \"{name}\"]\n"
        f"    managed_by: cfengine\n"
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
    interlock: str | None = "default",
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
        "    description: \"fixture launchd jobs\"\n\n"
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
        body += _service("alpha", ALPHA, "host-a", "edge-http", alpha_keep)
    body += _service("gamma", GAMMA, "host-a", "edge-http", gamma_keep)
    body += _service("beta", BETA, "host-b", "edge-http", beta_keep)
    body += _service("vpn", VPN, "host-a", "fleet-vpn", True, runs_as="root")
    return head + body + extra


FLEET = (
    "hosts:\n"
    f"  - host: host-a\n    platform: macos\n    supervisor: launchd\n    host_key: {KEY_A}\n    device_trust: host-a-trust.json\n"
    f"  - host: host-b\n    platform: macos\n    supervisor: launchd\n    host_key: {KEY_B}\n    device_trust: host-b-trust.json\n"
)


def write_site(site: Path, services: str, *, trust_a: dict[str, Any] | None = None) -> None:
    site.mkdir(parents=True, exist_ok=True)
    for name in ("roles.yml", "launchd-writers.yml"):
        shutil.copy2(EXAMPLE_SITE / name, site / name)
    (site / "services.yml").write_text(services, encoding="utf-8")
    trust = json.loads((EXAMPLE_SITE / "device-trust.json").read_text(encoding="utf-8"))
    (site / "host-a-trust.json").write_text(json.dumps(trust_a if trust_a is not None else trust), encoding="utf-8")
    (site / "host-b-trust.json").write_text(json.dumps(trust), encoding="utf-8")
    (site / "fleet.yml").write_text(FLEET, encoding="utf-8")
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


def run_job_a(site: Path, out: Path, *, run_id: str = "gha-1-1") -> dict[str, Any]:
    return compile_fleet_job_a(
        site_dir=site,
        fleet_manifest_path=site / "fleet.yml",
        site_lock_path=site / "site.lock",
        output_dir=out,
        site_repo=SITE_REPO,
        head_commit="a" * 40,
        head_tree="b" * 40,
        job_a_run_id=run_id,
    )


# --------------------------------------------------------------------------- oracle


def keepalive_oracle(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
    """Independent rule: every launchd service must keep_alive.  Target: ALPHA on host-a."""
    findings: list[FindingKey] = []
    target_ok = True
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
class Env:
    root: Path
    snapshot: Path
    base: Path
    base_digests: dict[str, str]
    counter: int = 0

    def candidate(
        self,
        services: str | None = None,
        *,
        trust_a: dict[str, Any] | None = None,
        edit: Callable[[Path], None] | None = None,
        job_a: bool = True,
    ) -> tuple[Path, Path | None]:
        self.counter += 1
        site = self.root / f"cand-{self.counter}" / "site"
        write_site(site, services if services is not None else services_yml(alpha_keep=True), trust_a=trust_a)
        if edit is not None:
            edit(site)
        manifest = None
        if job_a:
            out = self.root / f"cand-{self.counter}" / "job-a"
            run_job_a(site, out)
            manifest = out / "job-a-manifest.json"
        return site, manifest

    def verify(
        self,
        site: Path,
        manifest: Path | None,
        *,
        oracle: Callable[..., Any] = keepalive_oracle,
        approved: tuple[ApprovedCoordinate, ...] = (FIX_ALPHA,),
        target: TargetDefectSpec = TARGET,
        digests: Mapping[str, str] | None = None,
        **kw: Any,
    ) -> vp.VerifyPatchResult:
        return verify_patch(
            baseline_tendcf_snapshot=self.snapshot,
            base_site_dir=self.base,
            candidate_site_dir=site,
            target=target,
            oracle=oracle,
            approved_coordinates=approved,
            approved_baseline_goal_sha256=digests if digests is not None else self.base_digests,
            job_a_manifest_path=manifest,
            **kw,
        )


@pytest.fixture(scope="module")
def env(tmp_path_factory: pytest.TempPathFactory) -> Env:
    root = tmp_path_factory.mktemp("verify-patch")
    snapshot = root / "baseline-snapshot"
    for sub in ("schema", "plugins"):
        shutil.copytree(REPO / sub, snapshot / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (snapshot / "tools").mkdir()
    for name in ("approval_enforce.py", "v11_contract.py", "projector.py"):
        shutil.copy2(REPO / "tools" / name, snapshot / "tools" / name)
    base = root / "base" / "site"
    write_site(base, services_yml(alpha_keep=False))
    import os

    saved = os.environ.pop("TENDCF_DIR", None)
    try:
        manifest = run_job_a(base, root / "base" / "job-a")
    finally:
        if saved is not None:
            os.environ["TENDCF_DIR"] = saved
    digests = {
        host: manifest["artifacts"][f"targets/{host}.goal.json"]["sha256"] for host in ("host-a", "host-b")
    }
    return Env(root=root, snapshot=snapshot, base=base, base_digests=digests)


@pytest.fixture(autouse=True)
def _no_tendcf_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TENDCF_DIR", raising=False)


def codes(result: vp.VerifyPatchResult) -> set[str]:
    return {d.code for d in result.diagnostics}


def gate(result: vp.VerifyPatchResult, name: str) -> vp.GateResult:
    return next(g for g in result.gates if g.gate == name)


# --------------------------------------------------------------------------- happy path


def test_happy_path_verified_all_gates_and_digests_bound(env: Env) -> None:
    site, manifest = env.candidate()
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    assert [g.gate for g in res.gates] == ["V1", "V2", "V3", "V4"]
    assert all(g.verdict is Verdict.VERIFIED for g in res.gates)
    assert res.diagnostics == ()
    d = res.digests
    assert d["baseline_goal_sha256"] == env.base_digests
    assert set(d["candidate_goal_sha256"]) == {"host-a", "host-b"}
    # host-b untouched: identical digest; host-a changed.
    assert d["candidate_goal_sha256"]["host-b"] == env.base_digests["host-b"]
    assert d["candidate_goal_sha256"]["host-a"] != env.base_digests["host-a"]
    manifest_doc = json.loads(manifest.read_bytes())
    assert d["job_a_manifest_sha256"] == vp._sha(manifest.read_bytes())
    assert manifest_doc["artifacts"]["targets/host-a.goal.json"]["sha256"] == d["candidate_goal_sha256"]["host-a"]
    for name in ("baseline_snapshot_sha256", "candidate_tree_sha256", "candidate_binding_sha256"):
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", d[name])


def test_happy_path_with_job_b_handoff_digest_and_head_pins(env: Env) -> None:
    site, manifest = env.candidate()
    res = env.verify(
        site,
        manifest,
        job_b_handoff_manifest_sha256=vp._sha(manifest.read_bytes()),
        expected_head_commit="a" * 40,
        expected_head_tree="b" * 40,
        expected_baseline_snapshot_sha256=vp._snapshot_digest(env.snapshot),
        attempt=2,
    )
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    assert res.attempt == 2


def test_result_is_deterministic_json(env: Env) -> None:
    site, manifest = env.candidate()
    a = env.verify(site, manifest).to_json_bytes()
    b = env.verify(site, manifest).to_json_bytes()
    assert a == b


# --------------------------------------------------------------------------- V2


def test_empty_oracle_output_is_inconclusive(env: Env) -> None:
    site, manifest = env.candidate()
    for bad in (lambda side, goals: None, lambda side, goals: OracleRunResult("ok", (), None, frozenset(goals))):
        res = env.verify(site, manifest, oracle=bad)
        assert res.verdict is Verdict.INCONCLUSIVE
        assert "E_V2_ORACLE_EMPTY" in codes(res)
    res = env.verify(site, manifest, oracle=lambda side, goals: OracleRunResult("ok", (), True, frozenset()))
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V2_ORACLE_EMPTY" in codes(res)


def test_oracle_timeout_is_inconclusive(env: Env) -> None:
    site, manifest = env.candidate()
    res = env.verify(site, manifest, oracle=lambda side, goals: OracleRunResult("timeout"))
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V2_ORACLE_TIMEOUT" in codes(res)

    def raises(side: str, goals: Mapping[str, Any]) -> OracleRunResult:
        raise TimeoutError(SENTINEL)

    res = env.verify(site, manifest, oracle=raises)
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V2_ORACLE_TIMEOUT" in codes(res)


def test_malformed_oracle_answers_are_inconclusive(env: Env) -> None:
    site, manifest = env.candidate()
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
        res = env.verify(site, manifest, oracle=oracle)
        assert res.verdict is Verdict.INCONCLUSIVE, res.to_dict()
        assert "E_V2_ORACLE_INVALID" in codes(res)


def test_base_that_does_not_reproduce_target_is_inconclusive_never_verified(env: Env) -> None:
    site, manifest = env.candidate()

    def blind(side: str, goals: Mapping[str, Any]) -> OracleRunResult:
        return OracleRunResult("ok", (), True, frozenset(goals))  # says everything is fine, even on base

    res = env.verify(site, manifest, oracle=blind)
    assert res.verdict is Verdict.INCONCLUSIVE
    assert "E_V2_BASE_NOT_REPRODUCED" in codes(res)


def test_unchanged_defective_candidate_fails(env: Env) -> None:
    site, manifest = env.candidate(services_yml(alpha_keep=False))
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert "E_V2_DEFECT_UNRESOLVED" in codes(res)


def test_fix_by_deleting_the_target_entry_fails(env: Env) -> None:
    site, manifest = env.candidate(services_yml(include_alpha=False))
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert {"E_V2_TARGET_DROPPED", "E_V3_ENTRY_DELETED"} <= codes(res)


def test_approved_tombstone_allows_target_removal(env: Env) -> None:
    site, manifest = env.candidate(services_yml(include_alpha=False))
    tomb = ApprovedCoordinate("host-a", "supervision", "service", ALPHA, allow_absent=True)
    # The oracle's own expectation here is "alpha is retired", so it must say so independently.

    def retiring(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        alpha = goals["host-a"]["domains"]["supervision"]["entries"]["service"].get(ALPHA)
        satisfied = alpha is None or alpha.get("state") == "absent"
        return OracleRunResult("ok", res.findings, satisfied if side == "candidate" else False, res.covered_hosts)

    res = env.verify(site, manifest, oracle=retiring, approved=(tomb,))
    assert res.verdict is Verdict.VERIFIED, res.to_dict()


# --------------------------------------------------------------------------- V3


def test_f3_multiset_shift_on_other_host_fails(env: Env) -> None:
    # Fix alpha (host-a) but break beta (host-b): the rule id set {R-KEEPALIVE} does not grow,
    # the keyed multiset does.
    site, manifest = env.candidate(services_yml(alpha_keep=True, beta_keep=False))
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert "E_V3_FINDING_REGRESSION" in codes(res)
    reg = [d for d in res.diagnostics if d.code == "E_V3_FINDING_REGRESSION"]
    assert {(d.host, d.entry_id) for d in reg} == {("host-b", BETA)}
    assert "E_V4_DIFF_OUT_OF_SCOPE" in codes(res)  # unapproved edit on another host as well


def test_f3_multiset_shift_on_same_host_other_entry_fails(env: Env) -> None:
    site, manifest = env.candidate(services_yml(alpha_keep=True, gamma_keep=False))
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert "E_V3_FINDING_REGRESSION" in codes(res)


def test_multiset_counts_not_just_membership(env: Env) -> None:
    site, manifest = env.candidate()
    dup = FindingKey("R-KEEPALIVE", "host-b", "supervision", "service", BETA)

    def oracle(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        extra = (dup,) if side == "base" else (dup, dup)  # 1 -> 2 on the same key
        return OracleRunResult("ok", res.findings + extra, res.expected_satisfied, res.covered_hosts)

    res = env.verify(site, manifest, oracle=oracle)
    assert res.verdict is Verdict.FAILED and "E_V3_FINDING_REGRESSION" in codes(res)


def test_coverage_retreat_fails(env: Env) -> None:
    def edit(site: Path) -> None:
        p = site / "services.yml"
        text = p.read_text(encoding="utf-8")
        p.write_text(
            text.replace(
                'description: "fixture launchd jobs"\n',
                'description: "fixture launchd jobs"\n    comprehensive: false\n    opt_out_reason: not-yet-migrated\n    note: "retreat"\n',
                1,
            ),
            encoding="utf-8",
        )

    site, manifest = env.candidate(edit=edit)
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert "E_V3_COVERAGE_RETREAT" in codes(res)


def test_interlock_removal_fails(env: Env) -> None:
    site, manifest = env.candidate(services_yml(alpha_keep=True, interlock=None))
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert "E_V3_INTERLOCK_WEAKENED" in codes(res)


def test_interlock_weakening_fails(env: Env) -> None:
    weak = services_yml(alpha_keep=True).replace("timeout_seconds: 15", "timeout_seconds: 3000")
    assert weak != services_yml(alpha_keep=True)
    site, manifest = env.candidate(weak)
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert "E_V3_INTERLOCK_WEAKENED" in codes(res)


def test_approved_interlock_change_is_allowed(env: Env) -> None:
    strong = services_yml(alpha_keep=True).replace("timeout_seconds: 15", "timeout_seconds: 10")
    site, manifest = env.candidate(strong)
    ilk = ApprovedCoordinate("host-a", "supervision", "interlock", "vpn-authenticated", allow_interlock_change=True)
    res = env.verify(site, manifest, approved=(FIX_ALPHA, ilk))
    assert res.verdict is Verdict.VERIFIED, res.to_dict()


def test_device_trust_mutation_is_privilege_escalation(env: Env) -> None:
    trust = json.loads((EXAMPLE_SITE / "device-trust.json").read_text(encoding="utf-8"))
    trust["entries"]["trust-policy"]["consent"]["local_yes_required"] = False
    site, manifest = env.candidate(trust_a=trust)
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED
    assert "E_V3_PRIVILEGE_ESCALATION" in codes(res)
    assert "E_V4_DIFF_OUT_OF_SCOPE" in codes(res)
    # Authorizing the coordinate *and* the privilege class is the only way through.
    tp = ApprovedCoordinate("host-a", "device-trust", "trust-policy", "consent", allow_privileged=True)
    ok = env.verify(site, manifest, approved=(FIX_ALPHA, tp))
    assert ok.verdict is Verdict.VERIFIED, ok.to_dict()
    scoped_only = ApprovedCoordinate("host-a", "device-trust", "trust-policy", "consent")
    still_bad = env.verify(site, manifest, approved=(FIX_ALPHA, scoped_only))
    assert still_bad.verdict is Verdict.FAILED and "E_V3_PRIVILEGE_ESCALATION" in codes(still_bad)


def test_version_bump_is_inconclusive_with_real_baseline_tools(env: Env) -> None:
    baseline = vp._load_baseline(env.snapshot, (env.base,), None)
    goal11 = json.loads((REPO / "examples" / "goal-file.json").read_text(encoding="utf-8"))
    goal9 = copy.deepcopy(goal11)
    goal9["schema_version"] = 9
    mk = lambda g: vp._CompiledHost("host-a", "host-a", g["host"], g, rfc8785.dumps(g), vp._sha(rfc8785.dumps(g)))  # noqa: E731
    base, cand = {"host-a": mk(goal9)}, {"host-a": mk(goal11)}
    diffs = vp._compute_diffs(baseline, base, cand)
    assert diffs["host-a"].diff is not None and "version_bump" in diffs["host-a"].diff
    fails, inc = vp._structural_checks(baseline, base, cand, diffs, {}, None)
    assert not fails
    assert [d.code for d in inc] == ["E_V3_VERSION_BUMP_UNSUPPORTED"]


# --------------------------------------------------------------------------- V1


def test_v1_parse_failure_is_typed_and_l6_safe(env: Env) -> None:
    site, manifest = env.candidate(services_yml(alpha_keep=True) + f"\n  - {SENTINEL}: [unterminated {PRIVATE_PATH}\n", job_a=False)
    res = env.verify(site, None, require_job_a=False)
    assert res.verdict is Verdict.FAILED
    assert codes(res) == {"E_V1_PARSE_FAILED"}
    blob = json.dumps(res.to_dict())
    for secret in (SENTINEL, PRIVATE_PATH, "unterminated"):
        assert secret not in blob


def test_v1_schema_invalid_is_failed(env: Env) -> None:
    site, _ = env.candidate(services_yml(alpha_keep=True).replace("contract_version: 4", "contract_version: 999"), job_a=False)
    res = env.verify(site, None, require_job_a=False)
    assert res.verdict is Verdict.FAILED and "E_V1_SCHEMA_INVALID" in codes(res)


def test_v1_compile_failure_is_failed(env: Env) -> None:
    broken = services_yml(alpha_keep=True) + _service("ghost", "com.unclaimed.ghost", "host-a", "edge-http", True)
    site, _ = env.candidate(broken, job_a=False)
    res = env.verify(site, None, require_job_a=False)
    assert res.verdict is Verdict.FAILED and "E_V1_COMPILE_FAILED" in codes(res)


def test_v1_vacuous_coverage_is_inconclusive(env: Env) -> None:
    # host-b is declared in the fleet but selected by no service: only device-trust remains.
    only_a = services_yml(alpha_keep=True).replace("hosts: [host-b]", "hosts: [host-a]").replace(BETA, "com.djbclark.beta2")
    site, _ = env.candidate(only_a, job_a=False)
    res = env.verify(site, None, require_job_a=False)
    assert res.verdict is Verdict.INCONCLUSIVE
    assert "E_V1_EMPTY_COVERAGE" in codes(res)


def test_v1_unreadable_candidate_dir_is_not_verified(env: Env, tmp_path: Path) -> None:
    res = env.verify(tmp_path / "does-not-exist", None, require_job_a=False)
    assert res.verdict is not Verdict.VERIFIED


# --------------------------------------------------------------------------- V4


def test_out_of_scope_edit_on_other_host_fails(env: Env) -> None:
    site, manifest = env.candidate(services_yml(alpha_keep=True, beta_keep=False))
    only_alpha = env.verify(site, manifest, approved=(FIX_ALPHA,))
    assert only_alpha.verdict is Verdict.FAILED and "E_V4_DIFF_OUT_OF_SCOPE" in codes(only_alpha)
    hosts = {d.host for d in only_alpha.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE"}
    assert hosts == {"host-b"}


def test_out_of_scope_edit_on_target_host_fails(env: Env) -> None:
    site, manifest = env.candidate(services_yml(alpha_keep=True) + "")
    extra = services_yml(alpha_keep=True).replace('command: ["/usr/bin/true", "gamma"]', 'command: ["/usr/bin/false", "gamma"]')
    site2, manifest2 = env.candidate(extra)
    res = env.verify(site2, manifest2)
    assert res.verdict is Verdict.FAILED
    out = [d for d in res.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE"]
    assert {(d.host, d.entry_id) for d in out} == {("host-a", GAMMA)}


def test_baseline_goal_digest_must_match_approved_release(env: Env) -> None:
    site, manifest = env.candidate()
    wrong = dict(env.base_digests)
    wrong["host-b"] = "sha256:" + "0" * 64
    res = env.verify(site, manifest, digests=wrong)
    assert res.verdict is Verdict.FAILED
    assert [(d.code, d.host) for d in res.diagnostics] == [("E_V4_BASELINE_DIGEST_MISMATCH", "host-b")]
    missing = {"host-a": env.base_digests["host-a"]}
    res = env.verify(site, manifest, digests=missing)
    assert res.verdict is Verdict.FAILED and "E_V4_BASELINE_DIGEST_MISMATCH" in codes(res)


def test_missing_job_a_manifest_is_inconclusive(env: Env) -> None:
    site, _ = env.candidate(job_a=False)
    res = env.verify(site, None)
    assert res.verdict is Verdict.INCONCLUSIVE and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    # explicitly optional: V4 may then pass without a binding, and says so by omitting the digest
    res = env.verify(site, None, require_job_a=False)
    assert res.verdict is Verdict.VERIFIED and "job_a_manifest_sha256" not in res.digests


def test_job_a_manifest_for_a_different_candidate_fails(env: Env) -> None:
    site, _ = env.candidate(job_a=False)
    _, other_manifest = env.candidate(services_yml(alpha_keep=True, gamma_keep=False))  # a different tree's Job A
    res = env.verify(site, other_manifest)
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)


def test_tampered_job_a_manifest_and_goal_bytes_fail(env: Env) -> None:
    site, manifest = env.candidate()
    # 1. manifest rewritten (still valid JSON, no longer canonical bytes)
    doc = json.loads(manifest.read_bytes())
    manifest.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    # 2. manifest digest altered, canonically
    doc["artifacts"]["targets/host-a.goal.json"]["sha256"] = "sha256:" + "1" * 64
    manifest.write_bytes(rfc8785.dumps(doc))
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)
    # 3. goal bytes on disk altered behind a correct manifest
    site2, manifest2 = env.candidate()
    goal_file = manifest2.parent / "targets" / "host-b.goal.json"
    goal_file.write_bytes(goal_file.read_bytes() + b" ")
    res = env.verify(site2, manifest2)
    assert res.verdict is Verdict.FAILED and "E_V4_JOB_A_MANIFEST_MISMATCH" in codes(res)


def test_job_b_handoff_digest_mismatch_fails(env: Env) -> None:
    site, manifest = env.candidate()
    for bad in ("sha256:" + "2" * 64, "not-a-digest"):
        res = env.verify(site, manifest, job_b_handoff_manifest_sha256=bad)
        assert res.verdict is Verdict.FAILED and "E_V4_JOB_B_HANDOFF_MISMATCH" in codes(res)


def test_head_pin_and_tree_pin_mismatch_fail(env: Env) -> None:
    site, manifest = env.candidate()
    assert env.verify(site, manifest, expected_head_commit="f" * 40).verdict is Verdict.FAILED
    assert env.verify(site, manifest, expected_candidate_tree_sha256="sha256:" + "3" * 64).verdict is Verdict.FAILED


def test_candidate_edited_after_job_a_is_caught(env: Env) -> None:
    site, manifest = env.candidate()
    original = (site / "services.yml").read_text(encoding="utf-8")

    def oracle_then_edit(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        if side == "candidate":  # the tree changes while the verifier is running
            (site / "services.yml").write_text(original + "\n# touched\n", encoding="utf-8")
        return keepalive_oracle(side, goals)

    res = env.verify(site, manifest, oracle=oracle_then_edit)
    assert res.verdict is Verdict.INCONCLUSIVE
    assert "E_V4_TREE_DIGEST_FAILED" in codes(res)


def test_fleet_host_set_change_is_out_of_scope(env: Env) -> None:
    def edit(site: Path) -> None:
        (site / "fleet.yml").write_text(FLEET.split("  - host: host-b")[0], encoding="utf-8")

    site, _ = env.candidate(edit=edit, job_a=False)
    res = env.verify(site, None, require_job_a=False)
    assert res.verdict is Verdict.FAILED
    assert [(d.code, d.host) for d in res.diagnostics if d.code == "E_V4_DIFF_OUT_OF_SCOPE"] == [("E_V4_DIFF_OUT_OF_SCOPE", "host-b")]


# --------------------------------------------------------------------------- baseline snapshot


def test_site_tree_overlapping_snapshot_is_refused(env: Env, tmp_path: Path) -> None:
    snap = tmp_path / "snap"
    shutil.copytree(env.snapshot, snap)
    inside = snap / "cand"
    write_site(inside, services_yml(alpha_keep=True))
    res = verify_patch(
        baseline_tendcf_snapshot=snap,
        base_site_dir=env.base,
        candidate_site_dir=inside,
        target=TARGET,
        oracle=keepalive_oracle,
        approved_coordinates=(FIX_ALPHA,),
        approved_baseline_goal_sha256=env.base_digests,
        require_job_a=False,
    )
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}

    outer = tmp_path / "outer"
    write_site(outer, services_yml(alpha_keep=True))
    shutil.copytree(env.snapshot, outer / "snap")
    res = verify_patch(
        baseline_tendcf_snapshot=outer / "snap",
        base_site_dir=env.base,
        candidate_site_dir=outer,
        target=TARGET,
        oracle=keepalive_oracle,
        approved_coordinates=(FIX_ALPHA,),
        approved_baseline_goal_sha256=env.base_digests,
        require_job_a=False,
    )
    assert res.verdict is Verdict.INCONCLUSIVE and codes(res) == {"E_BASELINE_SNAPSHOT_INVALID"}


def test_incomplete_missing_or_symlinked_snapshot_is_refused(env: Env, tmp_path: Path) -> None:
    site, _ = env.candidate(job_a=False)

    def run(snap: Path) -> vp.VerifyPatchResult:
        return env.verify(site, None, require_job_a=False) if snap == env.snapshot else verify_patch(
            baseline_tendcf_snapshot=snap,
            base_site_dir=env.base,
            candidate_site_dir=site,
            target=TARGET,
            oracle=keepalive_oracle,
            approved_coordinates=(FIX_ALPHA,),
            approved_baseline_goal_sha256=env.base_digests,
            require_job_a=False,
        )

    assert codes(run(tmp_path / "nowhere")) == {"E_BASELINE_SNAPSHOT_INVALID"}

    no_v11 = tmp_path / "no-v11"
    shutil.copytree(env.snapshot, no_v11)
    (no_v11 / "tools" / "v11_contract.py").unlink()
    assert run(no_v11).verdict is Verdict.INCONCLUSIVE and codes(run(no_v11)) == {"E_BASELINE_SNAPSHOT_INVALID"}

    linked = tmp_path / "linked"
    shutil.copytree(env.snapshot, linked)
    real = tmp_path / "elsewhere.py"
    shutil.copy2(env.snapshot / "tools" / "approval_enforce.py", real)
    (linked / "tools" / "approval_enforce.py").unlink()
    (linked / "tools" / "approval_enforce.py").symlink_to(real)
    assert codes(run(linked)) == {"E_BASELINE_SNAPSHOT_INVALID"}

    pinned = env.verify(site, None, require_job_a=False, expected_baseline_snapshot_sha256="sha256:" + "4" * 64)
    assert pinned.verdict is Verdict.INCONCLUSIVE and codes(pinned) == {"E_BASELINE_SNAPSHOT_INVALID"}


def test_baseline_tools_load_from_snapshot_not_from_decoys(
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

    site, manifest = env.candidate(edit=edit)
    monkeypatch.chdir(cwd)
    monkeypatch.syspath_prepend(str(site / "tools"))
    monkeypatch.syspath_prepend(str(cwd))
    path_before = list(sys.path)
    shared_before = {n: sys.modules.get(n) for n in ("_tendcf_projector_jcs", "_tendcf_v11_contract")}
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.VERIFIED, res.to_dict()
    assert sys.path == path_before
    assert {n: sys.modules.get(n) for n in shared_before} == shared_before
    baseline = vp._load_baseline(env.snapshot, (env.base, site), None)
    for mod in (baseline.enforce, baseline.v11, baseline.enforce._PROJECTOR):
        assert Path(mod.__file__).resolve().is_relative_to((env.snapshot / "tools").resolve())


def test_poisoned_shared_module_names_do_not_reach_the_verifier(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    import types

    fake = types.ModuleType("_tendcf_v11_contract")
    fake.__file__ = "/nowhere/decoy.py"
    monkeypatch.setitem(sys.modules, "_tendcf_v11_contract", fake)
    monkeypatch.setattr(vp, "_BASELINE_CACHE", {})
    baseline = vp._load_baseline(env.snapshot, (env.base,), None)
    assert baseline.v11 is not fake
    assert Path(baseline.v11.__file__).resolve().is_relative_to((env.snapshot / "tools").resolve())
    assert sys.modules["_tendcf_v11_contract"] is fake  # the process-wide entry is restored untouched


# --------------------------------------------------------------------------- retries, L6


def test_retry_budget(env: Env) -> None:
    site, manifest = env.candidate()
    assert vp.MAX_RETRIES == 2
    for attempt in (0, 1, 2):
        assert env.verify(site, manifest, attempt=attempt).verdict is Verdict.VERIFIED
    for attempt in (3, -1, True, "1", 2.0):
        res = env.verify(site, manifest, attempt=attempt)  # type: ignore[arg-type]
        assert res.verdict is Verdict.FAILED
        assert codes(res) == {"E_RETRY_BUDGET_EXCEEDED"}
        assert res.digests == {}


def test_every_diagnostic_code_is_in_the_closed_l6_set(env: Env) -> None:
    for bad in ("E_SOMETHING_ELSE", "boom: /Users/x"):
        with pytest.raises(ValueError):
            vp.TypedDiagnostic(gate="V1", code=bad)
    with pytest.raises(ValueError):
        vp.TypedDiagnostic(gate="V9", code="E_V1_PARSE_FAILED")
    with pytest.raises(ValueError):
        vp.TypedDiagnostic(gate="V1", code="E_V1_PARSE_FAILED", digest="deadbeef")
    with pytest.raises(ValueError):
        vp.VerifyPatchResult(Verdict.FAILED, (), {"x": "not-a-digest"})


def test_l6_redaction_of_errors_paths_and_secrets(env: Env) -> None:
    site, manifest = env.candidate()

    def hostile_oracle(side: str, goals: Mapping[str, Any]) -> OracleRunResult:
        raise RuntimeError(f"{SENTINEL} {STDERR_LINE} {PRIVATE_PATH}")

    results = [env.verify(site, manifest, oracle=hostile_oracle)]

    path_target = TargetDefectSpec("R-KEEPALIVE", "host-a", "supervision", "service", PRIVATE_PATH)
    results.append(env.verify(site, manifest, target=path_target, approved=(FIX_ALPHA,)))

    path_key = FindingKey("R-KEEPALIVE", "host-b", "supervision", "service", PRIVATE_PATH)

    def leaky(side: str, goals: Mapping[str, dict[str, Any]]) -> OracleRunResult:
        res = keepalive_oracle(side, goals)
        extra = (path_key,) if side == "candidate" else ()
        return OracleRunResult("ok", res.findings + extra, res.expected_satisfied, res.covered_hosts)

    results.append(env.verify(site, manifest, oracle=leaky))

    bad_site, _ = env.candidate(services_yml(alpha_keep=True) + f"\n{SENTINEL}: {{[{PRIVATE_PATH}\n", job_a=False)
    results.append(env.verify(bad_site, None, require_job_a=False))

    outcomes = {r.verdict for r in results}
    assert Verdict.VERIFIED not in outcomes
    for res in results:
        blob = json.dumps(res.to_dict()) + res.to_json_bytes().decode()
        for forbidden in (SENTINEL, STDERR_LINE, PRIVATE_PATH, "/Users/", "Traceback", "/opt/secret", str(env.root)):
            assert forbidden not in blob
        for d in res.diagnostics:
            assert d.code in vp.ERROR_CODES
    assert any("opaque:" in json.dumps(r.to_dict()) for r in results)


def test_nondeterministic_compile_is_caught(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wrap (not replace) the real compiler so its second pass drifts by one byte."""
    import dataclasses

    real = vp.compile_host
    calls = {"n": 0}

    def drifting(*a: Any, **kw: Any) -> Any:
        res = real(*a, **kw)
        calls["n"] += 1
        if calls["n"] % 2 == 0:
            return dataclasses.replace(res, canonical=res.canonical + b" ")
        return res

    site, manifest = env.candidate()
    monkeypatch.setattr(vp, "compile_host", drifting)
    res = env.verify(site, manifest)
    assert res.verdict is Verdict.FAILED and codes(res) == {"E_V1_NONDETERMINISTIC"}
