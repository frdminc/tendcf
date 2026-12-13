"""Unit tests for the trusted release handoff of `tendcf.verify_patch` (issue #205).

Covers the pieces `tools/release_pipeline.py` relies on: the durable attempt ledger (the only source of the
retry counter), the custody commitment, and `run_trusted_verify_patch` (ledger-owned attempt number, signed
receipt, fail-closed behaviour).  The pipeline side (receipt verification, Job B' / Job B wiring) is covered
end to end by `tests/release/test_issue205_verify_patch_handoff.py`.
"""

from __future__ import annotations

import datetime
import json
import os
import threading
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import verify_patch as vp
from tendcf.verify_patch import TrustedVerifyPatchCustody, VerifyAttemptLedger, Verdict

# Reuse the real two-host fixtures of the verifier's own suite (module-scoped pytest fixtures).
from test_verify_patch import (  # noqa: F401  (fixtures are consumed by name)
    FIX_ALPHA,
    HEAD_COMMIT,
    SITE_REPO,
    TARGET,
    Env,
    _no_tendcf_dir,
    env,
    keepalive_oracle,
    resolver,
    snapshot,
)

NOW = datetime.datetime(2026, 12, 13, 16, 0, 0, tzinfo=datetime.timezone.utc)
CHAIN = "sha256:" + "ab" * 32
OTHER_CHAIN = "sha256:" + "cd" * 32


class FakeSigner:
    keyid = "ed25519:" + "11" * 32

    def sign(self, message: bytes) -> str:
        return "ed25519-sig:" + "22" * 64


@pytest.fixture
def ledger_path(tmp_path: Path) -> Path:
    d = tmp_path / "ledger"
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return d / "attempts.json"


# --------------------------------------------------------------------------- ledger


def test_ledger_admits_first_try_plus_two_retries_then_refuses(ledger_path: Path) -> None:
    ledger = VerifyAttemptLedger(ledger_path)
    assert [ledger.reserve(CHAIN) for _ in range(5)] == [0, 1, 2, None, None]
    assert vp.MAX_RETRIES == 2
    assert ledger.attempts_started(CHAIN) == 3  # refusals never advance the counter


def test_ledger_counter_is_durable_across_instances_and_isolated_per_chain(ledger_path: Path) -> None:
    assert VerifyAttemptLedger(ledger_path).reserve(CHAIN) == 0
    assert VerifyAttemptLedger(ledger_path).reserve(CHAIN) == 1
    assert VerifyAttemptLedger(ledger_path).reserve(OTHER_CHAIN) == 0
    assert VerifyAttemptLedger(ledger_path).attempts_started(CHAIN) == 2


def test_ledger_file_is_private_canonical_json(ledger_path: Path) -> None:
    VerifyAttemptLedger(ledger_path).reserve(CHAIN)
    assert (ledger_path.stat().st_mode & 0o777) == 0o600
    raw = ledger_path.read_bytes()
    assert rfc8785.dumps(json.loads(raw)) == raw
    assert json.loads(raw)["ledger_kind"] == vp.LEDGER_KIND


def test_ledger_never_refunds_a_started_attempt_even_if_the_run_never_records(ledger_path: Path) -> None:
    ledger = VerifyAttemptLedger(ledger_path)
    ledger.reserve(CHAIN)  # "crashed" run: no record_receipt follows
    assert ledger.reserve(CHAIN) == 1


def test_ledger_records_a_receipt_only_for_a_reserved_attempt(ledger_path: Path) -> None:
    ledger = VerifyAttemptLedger(ledger_path)
    sha = "sha256:" + "01" * 32
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, 0, sha)  # never reserved
    ledger.reserve(CHAIN)
    ledger.record_receipt(CHAIN, 0, sha)
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, 1, sha)  # attempt 1 was not reserved
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, 0, "not-a-digest")
    assert json.loads(ledger_path.read_bytes())["chains"][CHAIN]["receipts"] == {sha: 0}


def test_ledger_refuses_unsafe_directory(tmp_path: Path) -> None:
    d = tmp_path / "open"
    d.mkdir()
    os.chmod(d, 0o777)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(d / "attempts.json").reserve(CHAIN)
    os.chmod(d, 0o770)  # group-writable is also refused
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(d / "attempts.json").reserve(CHAIN)


def test_ledger_refuses_missing_directory_and_bad_chain_id(tmp_path: Path, ledger_path: Path) -> None:
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(tmp_path / "nope" / "attempts.json").reserve(CHAIN)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve("../../etc/passwd")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.write_bytes(b"{not json"),
        lambda p: p.write_bytes(b'{"ledger_kind":"verify-patch-attempt-ledger","chains":{},"schema_version":1} '),  # not canonical
        lambda p: p.write_bytes(rfc8785.dumps({"schema_version": 2, "ledger_kind": vp.LEDGER_KIND, "chains": {}})),
        lambda p: p.write_bytes(rfc8785.dumps({"schema_version": 1, "ledger_kind": "other", "chains": {}})),
        lambda p: p.write_bytes(
            rfc8785.dumps({"schema_version": 1, "ledger_kind": vp.LEDGER_KIND, "chains": {CHAIN: {"attempts_started": -1, "receipts": {}}}})
        ),
        lambda p: p.write_bytes(
            rfc8785.dumps({"schema_version": 1, "ledger_kind": vp.LEDGER_KIND, "chains": {"bad": {"attempts_started": 0, "receipts": {}}}})
        ),
        lambda p: os.chmod(p, 0o644),
    ],
)
def test_ledger_fails_closed_on_malformed_or_unsafe_file(ledger_path: Path, mutate: Any) -> None:
    VerifyAttemptLedger(ledger_path).reserve(CHAIN)
    mutate(ledger_path)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)


def test_ledger_refuses_a_symlinked_ledger(ledger_path: Path) -> None:
    real = ledger_path.parent / "real.json"
    VerifyAttemptLedger(real).reserve(CHAIN)
    ledger_path.symlink_to(real)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)


def test_ledger_concurrent_reservations_are_unique(ledger_path: Path) -> None:
    got: list[int | None] = []
    lock = threading.Lock()

    def worker() -> None:
        r = VerifyAttemptLedger(ledger_path).reserve(CHAIN)
        with lock:
            got.append(r)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(x for x in got if x is not None) == [0, 1, 2]
    assert got.count(None) == 5


# --------------------------------------------------------------------------- custody


def make_custody(env: Env, cand: Any, **over: Any) -> TrustedVerifyPatchCustody:
    args: dict[str, Any] = {
        "site_repo": SITE_REPO,
        "head_commit": HEAD_COMMIT,
        "head_tree": "t" * 40,
        "job_a_run_id": "gha-1-1",
        "site_lock_sha256": "sha256:" + "5" * 64,
        "previous_release_version": 1,
        "baseline_tendcf_snapshot": env.snapshot,
        "expected_baseline_snapshot_sha256": env.snapshot_sha,
        "base_site_dir": env.base,
        "candidate_site_dir": cand.site,
        "target": TARGET,
        "oracle": keepalive_oracle,
        "oracle_id": "keepalive-v1",
        "approved_coordinates": (FIX_ALPHA,),
        "approved_baseline_goal_sha256": env.base_digests,
        "approved_baseline_head_tree": env.base_head_tree,
        "job_a_manifest_path": cand.manifest,
        "job_b_handoff_manifest_sha256": cand.handoff,
        "approved_source_changes": ("services.yml",),
        "pw_dir_resolver": resolver,
    }
    args.update(over)
    return TrustedVerifyPatchCustody(**args)


def test_chain_id_is_candidate_independent_and_baseline_dependent(env: Env) -> None:
    a, b = env.candidate(), env.candidate()
    assert make_custody(env, a).chain_id() == make_custody(env, b).chain_id()
    assert make_custody(env, a).chain_id() != make_custody(env, a, previous_release_version=2).chain_id()
    other = dict(env.base_digests, **{"host-a": "sha256:" + "00" * 32})
    assert make_custody(env, a).chain_id() != make_custody(env, a, approved_baseline_goal_sha256=other).chain_id()
    assert make_custody(env, a).chain_id() != make_custody(env, a, approved_baseline_head_tree="f" * 40).chain_id()
    assert make_custody(env, a).chain_id() != make_custody(env, a, site_repo="https://example.invalid/r").chain_id()


def test_commitment_binds_every_custody_held_input(env: Env) -> None:
    cand = env.candidate()
    base = make_custody(env, cand).commitment_sha256()
    assert base == make_custody(env, cand).commitment_sha256()
    variants: list[dict[str, Any]] = [
        {"oracle_id": "other-oracle"},
        {"approved_coordinates": ()},
        {"approved_source_changes": ()},
        {"approved_coverage_changes": (vp.ApprovedDomainCoverage("host-a", "supervision"),)},
        {"job_b_handoff_manifest_sha256": "sha256:" + "7" * 64},
        {"expected_baseline_snapshot_sha256": "sha256:" + "8" * 64},
        {"head_commit": "c" * 40},
        {"head_tree": "d" * 40},
        {"job_a_run_id": "gha-9-9"},
        {"site_lock_sha256": "sha256:" + "9" * 64},
    ]
    for over in variants:
        assert make_custody(env, cand, **over).commitment_sha256() != base, over


# --------------------------------------------------------------------------- runner


def test_runner_issues_a_signed_ledger_recorded_receipt_for_a_verified_patch(env: Env, ledger_path: Path) -> None:
    cand = env.candidate()
    custody = make_custody(env, cand)
    out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert out.result.verdict is Verdict.VERIFIED, out.result.to_dict()
    assert out.receipt is not None and out.receipt_sha256 == vp._sha(out.receipt)
    doc = json.loads(out.receipt)
    assert rfc8785.dumps(doc) == out.receipt
    assert doc["attestation_kind"] == vp.RECEIPT_KIND and doc["verdict"] == "VERIFIED"
    assert doc["gates"] == {g: "VERIFIED" for g in vp.GATES}
    assert doc["attempt"] == 0 and doc["chain_id"] == custody.chain_id()
    assert doc["custody_sha256"] == custody.commitment_sha256()
    assert doc["signer"] == FakeSigner.keyid and doc["sig_alg"] == "ed25519" and doc["signature"].startswith("ed25519-sig:")
    assert doc["candidate_goal_sha256"] == dict(out.result.digests["candidate_goal_sha256"])
    assert doc["baseline_goal_sha256"] == env.base_digests
    assert doc["result_sha256"] == vp._sha(out.result.to_json_bytes())
    assert doc["issued_at"] == "2026-12-13T16:00:00Z" and doc["expires_at"] == "2026-12-13T17:00:00Z"
    recorded = json.loads(ledger_path.read_bytes())["chains"][custody.chain_id()]
    assert recorded == {"attempts_started": 1, "receipts": {out.receipt_sha256: 0}}


def test_runner_attempt_number_comes_from_the_ledger_and_the_budget_is_enforced(env: Env, ledger_path: Path) -> None:
    bad = env.candidate(_unfixed_services())
    custody_bad = make_custody(env, bad)
    seen = []
    for _ in range(3):
        out = vp.run_trusted_verify_patch(custody_bad, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
        assert out.result.verdict is Verdict.FAILED
        assert out.receipt is not None  # a FAILED receipt exists; the release gate refuses it
        seen.append(json.loads(out.receipt)["attempt"])
    assert seen == [0, 1, 2]
    good = make_custody(env, env.candidate())  # same chain: candidates do not reset the budget
    assert good.chain_id() == custody_bad.chain_id()
    out = vp.run_trusted_verify_patch(good, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert out.result.verdict is Verdict.FAILED and out.receipt is None
    assert {d.code for d in out.result.diagnostics} == {"E_RETRY_BUDGET_EXCEEDED"}


def test_runner_rejects_a_proposer_supplied_attempt_count_without_burning_budget(env: Env, ledger_path: Path) -> None:
    custody = make_custody(env, env.candidate())
    for claimed in (1, 2, 3, -1):
        out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), claimed_attempt=claimed, now=NOW)
        assert out.receipt is None and out.result.verdict is Verdict.FAILED
        assert {d.code for d in out.result.diagnostics} == {"E_RETRY_BUDGET_EXCEEDED"}
    assert VerifyAttemptLedger(ledger_path).attempts_started(custody.chain_id()) == 0  # nothing was spent
    ok = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), claimed_attempt=0, now=NOW)
    assert ok.result.verdict is Verdict.VERIFIED  # a claim equal to the ledger's own count is merely redundant


def test_runner_never_issues_a_receipt_when_the_ledger_is_unusable(env: Env, tmp_path: Path) -> None:
    custody = make_custody(env, env.candidate())
    out = vp.run_trusted_verify_patch(custody, ledger_path=tmp_path / "missing-dir" / "a.json", signer=FakeSigner(), now=NOW)
    assert out.receipt is None and out.result.verdict is Verdict.INCONCLUSIVE
    assert {d.code for d in out.result.diagnostics} == {"E_INTERNAL_ERROR"}


def test_runner_inconclusive_run_still_spends_an_attempt_and_gets_a_non_passing_receipt(env: Env, ledger_path: Path) -> None:
    custody = make_custody(env, env.candidate(), oracle=lambda side, goals: None)
    out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert out.result.verdict is Verdict.INCONCLUSIVE and out.receipt is not None
    assert json.loads(out.receipt)["verdict"] == "INCONCLUSIVE"
    assert VerifyAttemptLedger(ledger_path).attempts_started(custody.chain_id()) == 1


def test_runner_validates_ttl(env: Env, ledger_path: Path) -> None:
    custody = make_custody(env, env.candidate())
    for ttl in (0, 59, 86401, True):
        with pytest.raises(ValueError):
            vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), ttl_seconds=ttl, now=NOW)  # type: ignore[arg-type]


def _unfixed_services() -> str:
    from test_verify_patch import services_yml

    return services_yml(alpha_keep=False)  # does not fix the target defect
