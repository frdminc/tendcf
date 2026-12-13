"""Unit tests for the trusted release handoff of `tendcf.verify_patch` (issue #205).

Covers the pieces `tools/release_pipeline.py` relies on: the durable attempt ledger (the only source of the
retry counter), the custody commitment, and `run_trusted_verify_patch` (ledger-owned attempt number, signed
receipt, fail-closed behaviour).  The pipeline side (receipt verification, Job B' / Job B wiring) is covered
end to end by `tests/release/test_issue205_verify_patch_handoff.py`.
"""

from __future__ import annotations

import datetime
import fcntl
import json
import os
import threading
import types
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import verify_patch as vp
from tendcf.verify_patch import TrustedVerifyPatchCustody, VerifyAttemptLedger, Verdict

# Reuse the real two-host fixtures of the verifier's own suite (module-scoped pytest fixtures).
from test_verify_patch import (  # noqa: F401  (fixtures are consumed by name)
    FIX_ALPHA,
    HOME_A,
    TARGET,
    Env,
    _no_tendcf_dir,
    env,
    keepalive_oracle,
    snapshot,
)

NOW = datetime.datetime(2026, 12, 13, 16, 0, 0, tzinfo=datetime.timezone.utc)
CHAIN = "sha256:" + "ab" * 32
OTHER_CHAIN = "sha256:" + "cd" * 32


class FakeSigner:
    keyid = "ed25519:" + "11" * 32

    def sign(self, message: bytes) -> str:
        return "ed25519-sig:" + "22" * 64


# real, canonical, non-small-order Ed25519 public keys (RFC 8032 section 7.1 test vectors 2 and 1); "51"*32
# style constants are not curve points and are (correctly) refused by the strict proposer-key validation
PROPOSER = "ed25519:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
PROPOSER_2 = "ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


def _empty_oracle(side: str, goals: Any) -> Any:
    return None  # an oracle that evaluated nothing


vp.register_oracle("keepalive-v1", keepalive_oracle)
vp.register_oracle("empty-v1", _empty_oracle)


@pytest.fixture
def ledger_path(tmp_path: Path) -> Path:
    d = tmp_path / "ledger"
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    path = d / "attempts.json"
    VerifyAttemptLedger(path).initialize()
    return path


def _ledger_doc(chains: dict[str, Any]) -> bytes:
    return rfc8785.dumps({"schema_version": 1, "ledger_kind": vp.LEDGER_KIND, "chains": chains})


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


def test_ledger_records_exactly_one_receipt_per_reserved_attempt(ledger_path: Path) -> None:
    ledger = VerifyAttemptLedger(ledger_path)
    sha = "sha256:" + "01" * 32
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, 0, sha)  # never reserved
    ledger.reserve(CHAIN)
    ledger.record_receipt(CHAIN, 0, sha)
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, 0, "sha256:" + "02" * 32)  # a second receipt for the same attempt
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, 1, sha)  # attempt 1 was not reserved
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, True, sha)  # type: ignore[arg-type]  # bool is not an attempt number
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt("not-a-chain", 0, sha)
    with pytest.raises(vp.VerifyLedgerError):
        ledger.record_receipt(CHAIN, 0, "not-a-digest")
    assert json.loads(ledger_path.read_bytes())["chains"][CHAIN]["receipts"] == {sha: 0}


def test_ledger_must_be_initialized_explicitly_and_a_missing_ledger_is_never_an_empty_one(ledger_path: Path) -> None:
    ledger = VerifyAttemptLedger(ledger_path)
    with pytest.raises(vp.VerifyLedgerError, match="already|exist|write failed"):
        ledger.initialize()  # refuses to overwrite
    os.unlink(ledger_path)  # deleted to "reset" the budget
    for call in (lambda: ledger.reserve(CHAIN), lambda: ledger.attempts_started(CHAIN), lambda: ledger.record_receipt(CHAIN, 0, CHAIN)):
        with pytest.raises(vp.VerifyLedgerError, match="missing"):
            call()
    assert not ledger_path.exists()  # nothing was silently recreated


def test_ledger_refuses_unsafe_directory(tmp_path: Path) -> None:
    d = tmp_path / "open"
    d.mkdir()
    for mode in (0o777, 0o770, 0o750, 0o705):
        os.chmod(d, mode)
        with pytest.raises(vp.VerifyLedgerError):
            VerifyAttemptLedger(d / "attempts.json").initialize()
        with pytest.raises(vp.VerifyLedgerError):
            VerifyAttemptLedger(d / "attempts.json").reserve(CHAIN)


def test_ledger_refuses_a_group_or_world_writable_ancestor(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    outer.mkdir()
    leaf = outer / "ledger"
    leaf.mkdir(mode=0o700)
    os.chmod(leaf, 0o700)
    os.chmod(outer, 0o770)
    with pytest.raises(vp.VerifyLedgerError, match="ancestor"):
        VerifyAttemptLedger(leaf / "attempts.json").initialize()
    os.chmod(outer, 0o700)
    VerifyAttemptLedger(leaf / "attempts.json").initialize()  # same path is fine once the ancestor is closed


def test_ledger_refuses_missing_directory_bad_chain_id_and_invalid_names(tmp_path: Path, ledger_path: Path) -> None:
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(tmp_path / "nope" / "attempts.json").reserve(CHAIN)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve("../../etc/passwd")
    for bad in (Path("/"), Path(""), Path(".."), tmp_path / "ledger" / "..", str(ledger_path) + os.sep, str(ledger_path) + os.sep + "."):
        with pytest.raises(vp.VerifyLedgerError):
            VerifyAttemptLedger(bad)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.write_bytes(b"{not json"),
        lambda p: p.write_bytes(b'{"ledger_kind":"verify-patch-attempt-ledger","chains":{},"schema_version":1} '),  # not canonical
        lambda p: p.write_bytes(rfc8785.dumps({"schema_version": 2, "ledger_kind": vp.LEDGER_KIND, "chains": {}})),
        lambda p: p.write_bytes(rfc8785.dumps({"schema_version": 1, "ledger_kind": "other", "chains": {}})),
        lambda p: p.write_bytes(_ledger_doc({CHAIN: {"attempts_started": -1, "receipts": {}}})),
        lambda p: p.write_bytes(_ledger_doc({CHAIN: {"attempts_started": 4, "receipts": {}}})),
        lambda p: p.write_bytes(_ledger_doc({CHAIN: {"attempts_started": True, "receipts": {}}})),
        lambda p: p.write_bytes(_ledger_doc({"bad": {"attempts_started": 0, "receipts": {}}})),
        lambda p: p.write_bytes(_ledger_doc({CHAIN: {"attempts_started": 1, "receipts": {}, "extra": 1}})),
        lambda p: p.write_bytes(_ledger_doc({CHAIN: {"attempts_started": 2, "receipts": {"sha256:" + "01" * 32: True}}})),
        lambda p: p.write_bytes(_ledger_doc({CHAIN: {"attempts_started": 2, "receipts": {"sha256:" + "01" * 32: 5}}})),
        lambda p: p.write_bytes(
            _ledger_doc({CHAIN: {"attempts_started": 2, "receipts": {"sha256:" + "01" * 32: 0, "sha256:" + "02" * 32: 0}}})
        ),  # two receipts for one attempt
        lambda p: p.write_bytes(_ledger_doc({CHAIN: {"attempts_started": 1, "receipts": {"not-a-digest": 0}}})),
        lambda p: p.write_bytes(
            _ledger_doc({CHAIN: {"attempts_started": 1, "receipts": {"sha256:" + "01" * 32: 0, "sha256:" + "02" * 32: 1}}})
        ),  # more receipts than attempts
        lambda p: os.chmod(p, 0o644),
    ],
)
def test_ledger_fails_closed_on_malformed_or_unsafe_file(ledger_path: Path, mutate: Any) -> None:
    mutate(ledger_path)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).attempts_started(CHAIN)


def test_ledger_refuses_a_symlinked_ledger_and_a_symlinked_lock(ledger_path: Path) -> None:
    real = ledger_path.parent / "real.json"
    VerifyAttemptLedger(real).initialize()
    os.unlink(ledger_path)
    ledger_path.symlink_to(real)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)
    os.unlink(ledger_path)
    VerifyAttemptLedger(ledger_path).initialize()
    lock = Path(str(ledger_path) + ".lock")
    if lock.exists():
        os.unlink(lock)
    lock.symlink_to(ledger_path.parent / "elsewhere.lock")
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)
    assert not (ledger_path.parent / "elsewhere.lock").exists()  # the dangling lock target was never created


def test_ledger_fifo_in_place_of_the_file_does_not_hang_and_is_refused(ledger_path: Path) -> None:
    os.unlink(ledger_path)
    os.mkfifo(ledger_path, 0o600)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)  # O_NONBLOCK open + fstat: never blocks on a writer


def test_ledger_reads_a_file_larger_than_one_read_chunk(ledger_path: Path) -> None:
    chains = {f"sha256:{i:064x}": {"attempts_started": 1, "receipts": {}} for i in range(400)}  # ~30 KiB > a pipe-sized read
    ledger_path.write_bytes(_ledger_doc(chains))
    os.chmod(ledger_path, 0o600)
    assert VerifyAttemptLedger(ledger_path).attempts_started(f"sha256:{7:064x}") == 1


def test_ledger_size_cap_is_a_clean_refusal_before_the_file_is_touched(ledger_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vp, "MAX_LEDGER_BYTES", 400)
    ledger = VerifyAttemptLedger(ledger_path)
    admitted = []
    with pytest.raises(vp.VerifyLedgerError, match="full"):
        for i in range(50):
            ledger.reserve(f"sha256:{i:064x}")
            admitted.append(i)
    assert admitted  # some chains fit
    before = ledger_path.read_bytes()
    assert len(before) <= 400
    with pytest.raises(vp.VerifyLedgerError, match="full"):
        ledger.reserve(f"sha256:{99:064x}")
    assert ledger_path.read_bytes() == before  # unchanged: nothing evicted, nothing refunded
    assert ledger.attempts_started(f"sha256:{0:064x}") == 1
    assert [p.name for p in ledger_path.parent.iterdir() if p.name.endswith(".tmp")] == []


def test_ledger_oserrors_become_ledger_errors_and_leave_no_temp_files(ledger_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ledger = VerifyAttemptLedger(ledger_path)
    ledger.reserve(CHAIN)
    before = ledger_path.read_bytes()

    def boom(*a: Any, **k: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(vp.os, "replace", boom)
    with pytest.raises(vp.VerifyLedgerError):
        ledger.reserve(CHAIN)
    monkeypatch.undo()
    assert ledger_path.read_bytes() == before
    assert [p.name for p in ledger_path.parent.iterdir() if p.name.endswith(".tmp")] == []

    def no_flock(*a: Any, **k: Any) -> None:
        raise OSError(4, "interrupted")

    monkeypatch.setattr(fcntl, "flock", no_flock)
    with pytest.raises(vp.VerifyLedgerError):
        ledger.reserve(CHAIN)


def test_ledger_claimed_attempt_is_checked_atomically_under_the_same_lock(ledger_path: Path) -> None:
    ledger = VerifyAttemptLedger(ledger_path)
    for bad in (1, 2, -1, True, "0", 0.0, None.__class__):
        with pytest.raises(vp.VerifyLedgerClaimMismatch):
            ledger.reserve(CHAIN, claimed_attempt=bad)  # type: ignore[arg-type]
    assert ledger.attempts_started(CHAIN) == 0  # nothing was spent by the mismatches
    assert ledger.reserve(CHAIN, claimed_attempt=0) == 0
    results: list[Any] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            r: Any = VerifyAttemptLedger(ledger_path).reserve(CHAIN, claimed_attempt=1)
        except vp.VerifyLedgerClaimMismatch:
            r = "mismatch"
        with lock:
            results.append(r)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(1) == 1 and results.count("mismatch") == 7  # exactly one racer owned attempt 1
    assert ledger.attempts_started(CHAIN) == 2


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


def _manifest(cand: Any) -> dict[str, Any]:
    return json.loads(cand.manifest.read_bytes())


def baseline_goals(env: Env) -> dict[str, dict[str, str]]:
    """`{slug: {host_key, sha256}}` of the baseline site's real compiled Goal-Files."""
    out: dict[str, dict[str, str]] = {}
    for slug in ("host-a", "host-b"):
        raw = (env.root / "base" / "job-a" / "targets" / f"{slug}.goal.json").read_bytes()
        out[slug] = {"host_key": json.loads(raw)["host"], "sha256": vp._sha(raw)}
        assert out[slug]["sha256"] == env.base_digests[slug]
    return out


def make_custody(env: Env, cand: Any, **over: Any) -> TrustedVerifyPatchCustody:
    man = _manifest(cand)
    args: dict[str, Any] = {
        "site_repo": man["site_repo"],
        "head_commit": man["head_commit"],
        "head_tree": man["head_tree"],
        "job_a_run_id": man["job_a_run_id"],
        "site_lock_sha256": man["site_lock_sha256"],
        "previous_release_version": 1,
        "baseline_tendcf_snapshot": env.snapshot,
        "expected_baseline_snapshot_sha256": env.snapshot_sha,
        "base_site_dir": env.base,
        "candidate_site_dir": cand.site,
        "target": TARGET,
        "oracle_id": "keepalive-v1",
        "approved_coordinates": (FIX_ALPHA,),
        "approved_baseline_goals": baseline_goals(env),
        "approved_baseline_head_tree": env.base_head_tree,
        "job_a_manifest_path": cand.manifest,
        "job_b_handoff_manifest_sha256": cand.handoff,
        "proposer_key_ids": (PROPOSER,),
        "approved_source_changes": ("services.yml",),
        "fallback_home_dirs": {"djbclark": HOME_A},
    }
    args.update(over)
    return TrustedVerifyPatchCustody(**args)


def test_custody_has_no_proposer_chosen_attempt_or_head_commit_split(env: Env) -> None:
    cand = env.candidate()
    for gone in ("attempt", "expected_head_commit", "pw_dir_resolver", "pw_dir_resolvers", "oracle"):
        with pytest.raises(TypeError):
            make_custody(env, cand, **{gone: 0})


@pytest.mark.parametrize(
    "proposers",
    [
        PROPOSER,  # a bare string is not a collection of key ids
        PROPOSER.encode(),
        (),
        [],
        ("ed25519:" + "AB" * 32,),  # uppercase hex
        ("ed25519:" + "5" * 63,),
        ("ed25519:xyz",),
        ("sha256:" + "51" * 32,),
        (PROPOSER, 7),
        (None,),
    ],
)
def test_custody_rejects_malformed_proposer_key_ids(env: Env, proposers: Any) -> None:
    with pytest.raises(ValueError, match="proposer_key_ids"):
        make_custody(env, env.candidate(), proposer_key_ids=proposers)


def test_custody_canonicalizes_proposer_key_ids(env: Env) -> None:
    c = make_custody(env, env.candidate(), proposer_key_ids=[PROPOSER_2, PROPOSER])
    assert c.proposer_key_ids == tuple(sorted((PROPOSER, PROPOSER_2)))


def test_custody_baseline_identity_is_slug_plus_host_key(env: Env) -> None:
    doc = make_custody(env, env.candidate()).baseline_goals_doc()
    assert set(doc) == {"host-a", "host-b"}
    assert all(set(v) == {"host_key", "sha256"} for v in doc.values())
    assert doc["host-a"]["host_key"] != doc["host-b"]["host_key"] and "host-a" not in doc["host-a"]["host_key"]
    bad = {"host-a": {"sha256": "sha256:" + "00" * 32}}  # no host key: not one key space
    with pytest.raises(ValueError, match="approved_baseline_goals"):
        make_custody(env, env.candidate(), approved_baseline_goals=bad)


def test_chain_id_is_candidate_independent_and_baseline_dependent(env: Env) -> None:
    a, b = env.candidate(), env.candidate()
    assert make_custody(env, a).chain_id() == make_custody(env, b).chain_id()
    assert make_custody(env, a).chain_id() != make_custody(env, a, previous_release_version=2).chain_id()
    other = baseline_goals(env)
    other["host-a"] = dict(other["host-a"], sha256="sha256:" + "00" * 32)
    assert make_custody(env, a).chain_id() != make_custody(env, a, approved_baseline_goals=other).chain_id()
    rekeyed = baseline_goals(env)
    rekeyed["host-a"] = dict(rekeyed["host-a"], host_key="ed25519:" + "99" * 32)
    assert make_custody(env, a).chain_id() != make_custody(env, a, approved_baseline_goals=rekeyed).chain_id()
    assert make_custody(env, a).chain_id() != make_custody(env, a, approved_baseline_head_tree="f" * 40).chain_id()
    assert make_custody(env, a).chain_id() != make_custody(env, a, site_repo="https://example.invalid/r").chain_id()
    # the proposer set is NOT part of the chain: rotating proposers must not reset the retry budget
    assert make_custody(env, a).chain_id() == make_custody(env, a, proposer_key_ids=(PROPOSER_2,)).chain_id()


def test_commitment_binds_every_custody_held_input(env: Env) -> None:
    cand = env.candidate()
    base = make_custody(env, cand).commitment_sha256()
    assert base == make_custody(env, cand).commitment_sha256()
    variants: list[dict[str, Any]] = [
        {"oracle_id": "empty-v1"},
        {"approved_coordinates": ()},
        {"approved_source_changes": ()},
        {"approved_coverage_changes": (vp.ApprovedDomainCoverage("host-a", "supervision"),)},
        {"job_b_handoff_manifest_sha256": "sha256:" + "7" * 64},
        {"expected_baseline_snapshot_sha256": "sha256:" + "8" * 64},
        {"head_commit": "c" * 40},
        {"head_tree": "d" * 40},
        {"job_a_run_id": "gha-9-9"},
        {"site_lock_sha256": "sha256:" + "9" * 64},
        {"proposer_key_ids": (PROPOSER_2,)},
        {"proposer_key_ids": (PROPOSER, PROPOSER_2)},
        {"extra_state_dirs": ("/Users/djbclark/.state",)},
        {"extra_state_dirs": {"host-a": ("/Users/djbclark/.state",)}},
        {"fleet_manifest_relpath": "other-fleet.yml"},
        {"site_lock_relpath": "other.lock"},
        {"input_cache": Path("/var/cache/tendcf-inputs")},
        {"fallback_home_dirs": {"djbclark": "/Users/other"}},
        {"fallback_home_dirs": {}},
        {"host_home_dirs": {"host-a": {"djbclark": HOME_A}}},
        {"host_home_dirs": {"host-b": {"djbclark": "/Users/elsewhere"}}},
    ]
    seen = {base}
    for over in variants:
        digest = make_custody(env, cand, **over).commitment_sha256()
        assert digest not in seen, over
        seen.add(digest)


def test_commitment_is_order_insensitive_for_sets_and_mappings(env: Env) -> None:
    cand = env.candidate()
    a = make_custody(env, cand, extra_state_dirs=("/b", "/a"), proposer_key_ids=(PROPOSER_2, PROPOSER))
    b = make_custody(env, cand, extra_state_dirs=("/a", "/b"), proposer_key_ids=(PROPOSER, PROPOSER_2))
    assert a.commitment_sha256() == b.commitment_sha256()


def test_oracle_identity_is_a_pinned_digest_not_a_free_label(env: Env) -> None:
    cand = env.candidate()
    with pytest.raises(ValueError, match="not pinned"):
        make_custody(env, cand, oracle_id="never-registered").commitment_sha256()
    same = vp.oracle_fingerprint(keepalive_oracle)
    assert vp.register_oracle("keepalive-v1", keepalive_oracle) == same  # idempotent
    with pytest.raises(ValueError, match="different oracle"):
        vp.register_oracle("keepalive-v1", _empty_oracle)  # ids are immutable once pinned
    assert vp.oracle_fingerprint(_empty_oracle) != same
    a = make_custody(env, cand, oracle_id="keepalive-v1").commitment_sha256()
    b = make_custody(env, cand, oracle_id="empty-v1").commitment_sha256()
    assert a != b  # a different callable moves the commitment even though everything else is equal
    captured = object()
    with pytest.raises(ValueError, match="simple immutable"):
        vp.oracle_fingerprint(lambda side, goals: captured)


def test_commitment_moves_when_the_callable_behind_a_pinned_id_changes(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    custody = make_custody(env, env.candidate())
    before = custody.commitment_sha256()
    swapped = (_empty_oracle, vp.oracle_fingerprint(_empty_oracle))
    monkeypatch.setitem(vp._ORACLES, "keepalive-v1", swapped)  # same label, different pinned callable and digest
    assert custody.commitment_sha256() != before  # the digest, not the label, is what the receipt commits to


def test_a_pinned_oracle_that_no_longer_matches_its_fingerprint_is_refused(env: Env, ledger_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custody = make_custody(env, env.candidate())
    monkeypatch.setitem(vp._ORACLES, "keepalive-v1", (_empty_oracle, vp.oracle_fingerprint(keepalive_oracle)))
    with pytest.raises(ValueError, match="no longer matches"):
        custody.commitment_sha256()
    with pytest.raises(ValueError, match="no longer matches"):
        vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert VerifyAttemptLedger(ledger_path).attempts_started(custody.chain_id()) == 0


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
    assert doc["proposer_key_ids"] == [PROPOSER]
    assert doc["oracle_sha256"] == vp.oracle_fingerprint(keepalive_oracle)
    assert doc["signer"] == FakeSigner.keyid and doc["sig_alg"] == "ed25519" and doc["signature"].startswith("ed25519-sig:")
    # one key space: slug AND the goal's own Ed25519 host key, for both sides
    assert doc["baseline_goals"] == baseline_goals(env)
    man = _manifest(cand)
    for slug in ("host-a", "host-b"):
        goal = json.loads((cand.manifest.parent / "targets" / f"{slug}.goal.json").read_bytes())
        assert doc["candidate_goals"][slug] == {
            "host_key": goal["host"],
            "sha256": man["artifacts"][f"targets/{slug}.goal.json"]["sha256"],
        }
    assert set(doc["candidate_goals"]) == {"host-a", "host-b"}
    assert "baseline_goal_sha256" not in doc and "candidate_goal_sha256" not in doc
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
    for claimed in (1, 2, 3, -1, True, "0"):
        out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), claimed_attempt=claimed, now=NOW)  # type: ignore[arg-type]
        assert out.receipt is None and out.result.verdict is Verdict.FAILED
        assert {d.code for d in out.result.diagnostics} == {"E_RETRY_BUDGET_EXCEEDED"}
    assert VerifyAttemptLedger(ledger_path).attempts_started(custody.chain_id()) == 0  # nothing was spent
    ok = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), claimed_attempt=0, now=NOW)
    assert ok.result.verdict is Verdict.VERIFIED  # a claim equal to the ledger's own count is merely redundant


def test_runner_never_issues_a_receipt_when_the_ledger_is_unusable(env: Env, tmp_path: Path, ledger_path: Path) -> None:
    custody = make_custody(env, env.candidate())
    out = vp.run_trusted_verify_patch(custody, ledger_path=tmp_path / "missing-dir" / "a.json", signer=FakeSigner(), now=NOW)
    assert out.receipt is None and out.result.verdict is Verdict.INCONCLUSIVE
    assert {d.code for d in out.result.diagnostics} == {"E_INTERNAL_ERROR"}
    os.unlink(ledger_path)  # an uninitialized (deleted) ledger is the same refusal, never a fresh budget
    out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert out.receipt is None and out.result.verdict is Verdict.INCONCLUSIVE
    assert not ledger_path.exists()


def test_runner_inconclusive_run_still_spends_an_attempt_and_gets_a_non_passing_receipt(env: Env, ledger_path: Path) -> None:
    custody = make_custody(env, env.candidate(), oracle_id="empty-v1")
    out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert out.result.verdict is Verdict.INCONCLUSIVE and out.receipt is not None
    assert json.loads(out.receipt)["verdict"] == "INCONCLUSIVE"
    assert VerifyAttemptLedger(ledger_path).attempts_started(custody.chain_id()) == 1


def test_runner_refuses_an_unpinned_oracle_before_spending_an_attempt(env: Env, ledger_path: Path) -> None:
    custody = make_custody(env, env.candidate(), oracle_id="never-registered")
    with pytest.raises(ValueError, match="not pinned"):
        vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert VerifyAttemptLedger(ledger_path).attempts_started(custody.chain_id()) == 0


@pytest.mark.parametrize(
    "field,value",
    [
        ("site_repo", "https://example.invalid/other"),
        ("head_commit", "c" * 40),
        ("head_tree", "d" * 40),
        ("job_a_run_id", "gha-9-9"),
        ("site_lock_sha256", "sha256:" + "9" * 64),
    ],
)
def test_runner_never_verifies_when_the_receipt_identity_differs_from_the_job_a_manifest(
    env: Env, ledger_path: Path, field: str, value: str
) -> None:
    custody = make_custody(env, env.candidate(), **{field: value})  # the receipt would claim a different release
    out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert out.result.verdict is Verdict.FAILED, out.result.to_dict()
    assert "E_V4_JOB_A_MANIFEST_MISMATCH" in {d.code for d in out.result.diagnostics}
    assert json.loads(out.receipt)["verdict"] == "FAILED"  # type: ignore[arg-type]


def test_verify_patch_baseline_is_checked_per_slug_and_host_key(env: Env) -> None:
    cand = env.candidate()
    good = baseline_goals(env)

    def run(goals: dict[str, dict[str, str]]) -> Any:
        return vp.verify_patch(
            baseline_tendcf_snapshot=env.snapshot,
            expected_baseline_snapshot_sha256=env.snapshot_sha,
            base_site_dir=env.base,
            candidate_site_dir=cand.site,
            target=TARGET,
            oracle=keepalive_oracle,
            approved_coordinates=(FIX_ALPHA,),
            approved_baseline_goals=goals,
            approved_baseline_head_tree=env.base_head_tree,
            job_a_manifest_path=cand.manifest,
            job_b_handoff_manifest_sha256=cand.handoff,
            approved_source_changes=("services.yml",),
            pw_dir_resolver=lambda user: {"djbclark": HOME_A}.get(user),
        )

    assert run(good).verdict is Verdict.VERIFIED
    swapped = {
        "host-a": dict(good["host-a"], sha256=good["host-b"]["sha256"]),
        "host-b": dict(good["host-b"], sha256=good["host-a"]["sha256"]),
    }
    assert run(swapped).verdict is Verdict.FAILED  # same digest multiset, wrong host: not "sorted values"
    rekeyed = {"host-a": dict(good["host-a"], host_key=good["host-b"]["host_key"]), "host-b": good["host-b"]}
    assert run(rekeyed).verdict is Verdict.FAILED
    assert run({"host-a": good["host-a"]}).verdict is Verdict.FAILED  # a missing host is not an empty one


def test_runner_validates_ttl(env: Env, ledger_path: Path) -> None:
    custody = make_custody(env, env.candidate())
    for ttl in (0, 59, 86401, True):
        with pytest.raises(ValueError):
            vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), ttl_seconds=ttl, now=NOW)  # type: ignore[arg-type]
    assert VerifyAttemptLedger(ledger_path).attempts_started(custody.chain_id()) == 0


def _unfixed_services() -> str:
    from test_verify_patch import services_yml

    return services_yml(alpha_keep=False)  # does not fix the target defect


# --------------------------------------------------------------------------- Round 3: strict proposer keys


def _load_tuf() -> Any:
    import importlib.util
    import sys

    name = "_i205_unit_tuf"
    if name in sys.modules:
        return sys.modules[name]
    path = Path(__file__).resolve().parents[2] / "tools" / "tuf_release.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_SMALL_ORDER_AND_BAD = [
    "ed25519:" + "00" * 32,  # y = 0: not on the curve
    "ed25519:01" + "00" * 31,  # the neutral element (order 1)
    "ed25519:ec" + "ff" * 30 + "7f",  # (0, -1): order 2
    "ed25519:" + "ff" * 31 + "7f",  # non-canonical y >= p
    "ed25519:" + "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",  # 32 random-looking bytes that do not decompress to a curve point
    "ed25519:" + "ab" * 31,  # short
    "ed25519:" + "AB" * 32,  # uppercase hex
    "ed25519:" + "g" * 64,
    "sha256:" + "11" * 32,
    "ed25519:",
    "",
]


@pytest.mark.parametrize("bad", _SMALL_ORDER_AND_BAD)
def test_strict_key_validation_refuses_what_job_b_prime_would_refuse(bad: str) -> None:
    assert vp.is_strict_ed25519_keyid(bad) is False
    with pytest.raises(_load_tuf().TufReleaseError):
        _load_tuf().parse_ed25519_keyid(bad)  # the pipeline's validator agrees


def test_strict_key_validation_matches_the_pipelines_validator_on_many_vectors() -> None:
    import hashlib

    tuf = _load_tuf()
    vectors = [PROPOSER, PROPOSER_2, *_SMALL_ORDER_AND_BAD]
    vectors += ["ed25519:" + hashlib.sha256(bytes([i])).hexdigest() for i in range(200)]  # ~half decompress
    accepted = 0
    for v in vectors:
        try:
            tuf.parse_ed25519_keyid(v)
            theirs = True
        except tuf.TufReleaseError:
            theirs = False
        assert vp.is_strict_ed25519_keyid(v) is theirs, v
        accepted += theirs
    assert 20 < accepted < len(vectors) - 20  # the sample really exercises both outcomes


def test_strict_key_validation_refuses_non_strings() -> None:
    for bad in (None, 7, b"ed25519:" + b"11" * 32, ("ed25519:",)):
        assert vp.is_strict_ed25519_keyid(bad) is False  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "proposers",
    [
        (p for p in (PROPOSER,)),  # a single-use generator: validated once, consumed once, never re-iterable
        iter((PROPOSER,)),
        {PROPOSER: 1},  # a mapping is not a collection of key ids
        (PROPOSER, PROPOSER),  # duplicates
        [PROPOSER, PROPOSER_2, PROPOSER],
        ("ed25519:" + "00" * 32,),  # small-order / not a point: Job B' would refuse it later, so never sign a receipt
        ("ed25519:01" + "00" * 31,),
        ("ed25519:" + "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",),
        (PROPOSER, "ed25519:" + "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"),
    ],
)
def test_custody_refuses_unusable_proposer_sets_before_any_attempt_is_reserved(env: Env, ledger_path: Path, proposers: Any) -> None:
    with pytest.raises(ValueError, match="proposer_key_ids"):
        make_custody(env, env.candidate(), proposer_key_ids=proposers)
    assert VerifyAttemptLedger(ledger_path).attempts_started(CHAIN) == 0


@pytest.mark.parametrize("kind", [list, tuple, set, frozenset])
def test_custody_accepts_list_tuple_set_and_frozenset_and_sorts_them(env: Env, kind: Any) -> None:
    c = make_custody(env, env.candidate(), proposer_key_ids=kind([PROPOSER_2, PROPOSER]))
    assert c.proposer_key_ids == tuple(sorted((PROPOSER, PROPOSER_2)))


# --------------------------------------------------------------------------- Round 3: oracle digest covers keyword-only defaults


def _mk_oracle(default: str) -> Any:
    def oracle(side: str, goals: Any, *, mode: str = default) -> Any:
        return None

    return oracle


def test_oracle_digest_covers_keyword_only_defaults_and_restricts_callable_shapes(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    a, b = _mk_oracle("a"), _mk_oracle("b")
    assert a.__code__.co_code == b.__code__.co_code and a.__qualname__ == b.__qualname__ and not a.__closure__  # differ ONLY in a kw default
    assert a.__kwdefaults__ != b.__kwdefaults__
    assert vp.oracle_fingerprint(a) != vp.oracle_fingerprint(b)
    assert vp.oracle_fingerprint(_mk_oracle("a")) == vp.oracle_fingerprint(a)  # stable for an identical oracle
    # the same label pinned to the other revision moves the commitment (which is what the receipt carries)
    vp.register_oracle("kwdef-v1", a)
    custody = make_custody(env, env.candidate(), oracle_id="kwdef-v1")
    before = custody.commitment_sha256()
    monkeypatch.setitem(vp._ORACLES, "kwdef-v1", (b, vp.oracle_fingerprint(b)))
    assert custody.commitment_sha256() != before
    # ... and a callable edited after pinning no longer matches its pinned digest
    monkeypatch.setitem(vp._ORACLES, "kwdef-v1", (b, vp.oracle_fingerprint(a)))
    with pytest.raises(ValueError, match="no longer matches"):
        custody.commitment_sha256()
    monkeypatch.undo()
    # restricted shapes: only plain functions with simple immutable defaults/closure values
    import functools

    class Callable_:
        def __call__(self, side: str, goals: Any) -> Any:
            return None

    for bad in (functools.partial(a, mode="z"), Callable_(), print, a.__call__, functools.wraps(a)(lambda side, goals: None)):
        with pytest.raises(ValueError):
            vp.oracle_fingerprint(bad)
    with pytest.raises(ValueError, match="simple immutable"):
        vp.oracle_fingerprint(lambda side, goals, *, cfg={"k": 1}: None)  # a mapping/object default is not covered
    opaque = object()
    with pytest.raises(ValueError, match="simple immutable"):
        vp.oracle_fingerprint(lambda side, goals, cfg=opaque: None)
    # mutable defaults/captures are refused at registration: a list (or any container whose contents can change
    # between the base and candidate oracle calls) is never accepted, however deeply it is nested
    shared = [1, 2]
    for _label, bad_fn in (
        ("list kwdefault", lambda side, goals, *, cfg=shared: None),
        ("list default", lambda side, goals, cfg=shared: None),
        ("list in tuple", lambda side, goals, cfg=(1, shared): None),
    ):
        with pytest.raises(ValueError, match="simple immutable"):
            vp.oracle_fingerprint(bad_fn)
        with pytest.raises(ValueError, match="simple immutable"):
            vp.register_oracle("kwdef-list-v1", bad_fn)
    assert "kwdef-list-v1" not in vp._ORACLES

    def closure_over(value: Any) -> Any:
        return lambda side, goals: value

    with pytest.raises(ValueError, match="simple immutable"):
        vp.oracle_fingerprint(closure_over(shared))
    with pytest.raises(ValueError, match="simple immutable"):
        vp.oracle_fingerprint(closure_over({"k": 1}))
    # a subclass of a built-in scalar/container can carry mutable state the digest cannot see: refused by exact type
    class StatefulInt(int):
        pass

    class StatefulStr(str):
        pass

    class StatefulBytes(bytes):
        pass

    class StatefulTuple(tuple):  # type: ignore[type-arg]
        pass

    class StatefulFrozenSet(frozenset):  # type: ignore[type-arg]
        pass

    class StatefulFloat(float):
        pass

    class StatefulDict(dict):  # type: ignore[type-arg]
        pass

    def stateful(cls: Any, *args: Any) -> Any:
        obj = cls(*args)
        obj.extra = [1]  # state invisible to repr()/value
        return obj

    subclass_values = [
        stateful(StatefulInt, 7),
        stateful(StatefulStr, "x"),
        stateful(StatefulBytes, b"x"),
        stateful(StatefulTuple, (1, 2)),
        stateful(StatefulFrozenSet, [1]),
        stateful(StatefulFloat, 1.5),
        (1, stateful(StatefulInt, 7)),  # nested inside an exact tuple
        frozenset({stateful(StatefulStr, "x")}),
    ]
    for value in subclass_values:
        with pytest.raises(ValueError, match="simple immutable"):
            vp.oracle_fingerprint(lambda side, goals, cfg=value: None)
        with pytest.raises(ValueError, match="simple immutable"):
            vp.oracle_fingerprint(lambda side, goals, *, cfg=value: None)
        with pytest.raises(ValueError, match="simple immutable"):
            vp.oracle_fingerprint(closure_over(value))
    # the keyword-default mapping itself is encoded, never accepted as a value; non-string names are refused
    def odd_names(side: str, goals: Any) -> Any:
        return None

    odd_names.__kwdefaults__ = {1: "x"}  # type: ignore[assignment]
    with pytest.raises(ValueError, match="exact strings"):
        vp.oracle_fingerprint(odd_names)
    odd_names.__kwdefaults__ = StatefulDict(cfg=1)  # type: ignore[assignment]
    with pytest.raises(ValueError, match="plain mapping"):
        vp.oracle_fingerprint(odd_names)
    # exact immutable built-ins (nested tuples/frozensets of them) are still accepted and stable
    exact = lambda side, goals, a=(1, "x", b"y", None, True, 2.5, (3, (4,))), *, f=frozenset({1, "z"}): None  # noqa: E731
    assert vp.oracle_fingerprint(exact) == vp.oracle_fingerprint(
        lambda side, goals, a=(1, "x", b"y", None, True, 2.5, (3, (4,))), *, f=frozenset({"z", 1}): None
    )


def test_oracle_pinning_uses_identity_and_validates_falsey_container_defaults() -> None:
    class Meta(type):
        def __eq__(cls, other: object) -> bool:  # a type that claims to equal anything, e.g. `int`/`NoneType`
            return True

        __hash__ = type.__hash__

    class LyingInt(int, metaclass=Meta):
        pass

    class LyingStr(str, metaclass=Meta):
        pass

    assert LyingInt in (int, str) and LyingInt == type(None)  # the premise: tuple membership would accept it
    for value in (LyingInt(3), LyingStr("x"), (1, LyingInt(3))):
        with pytest.raises(ValueError, match="simple immutable"):
            vp.oracle_fingerprint(lambda side, goals, cfg=value: None)
        with pytest.raises(ValueError, match="simple immutable"):
            vp.register_oracle("meta-eq-v1", lambda side, goals, *, cfg=value: None)
    assert "meta-eq-v1" not in vp._ORACLES

    class EmptySub(tuple):  # type: ignore[type-arg]
        def __bool__(self) -> bool:
            return False

    class FalseyDict(dict):  # type: ignore[type-arg]
        def __bool__(self) -> bool:
            return False

    def fresh() -> Any:
        def oracle(side: str, goals: Any, x: int = 1, *, y: int = 2) -> Any:
            return None

        return oracle

    base = vp.oracle_fingerprint(fresh())
    falsey_defaults = fresh()
    falsey_defaults.__defaults__ = EmptySub()  # falsey: `fn.__defaults__ or ()` would have skipped validation
    assert not falsey_defaults.__defaults__ and isinstance(falsey_defaults.__defaults__, tuple)
    with pytest.raises(ValueError, match="simple immutable"):
        vp.oracle_fingerprint(falsey_defaults)
    with pytest.raises(ValueError, match="simple immutable"):
        vp.register_oracle("falsey-defaults-v1", falsey_defaults)
    falsey_kw = fresh()
    falsey_kw.__kwdefaults__ = FalseyDict()
    assert not falsey_kw.__kwdefaults__
    with pytest.raises(ValueError, match="plain mapping"):
        vp.oracle_fingerprint(falsey_kw)
    with pytest.raises(ValueError, match="plain mapping"):
        vp.register_oracle("falsey-kwdefaults-v1", falsey_kw)
    assert "falsey-defaults-v1" not in vp._ORACLES and "falsey-kwdefaults-v1" not in vp._ORACLES
    # controls: no defaults at all (None) and a genuine empty tuple/dict still fingerprint
    plain = lambda side, goals: None  # noqa: E731
    assert plain.__defaults__ is None and plain.__kwdefaults__ is None
    assert vp.oracle_fingerprint(plain)
    assert vp.oracle_fingerprint(fresh()) == base


def test_oracle_proxy_with_a_spoofed_class_is_refused_by_exact_type_check() -> None:
    def real(side: str, goals: Any, x: int = 1, *, y: int = 2) -> Any:
        return None

    class Proxy:
        """Looks like `real` through every delegated attribute, claims `__class__` is FunctionType, hides state."""

        def __init__(self, target: Any) -> None:
            self._target = target
            self.hidden = [0]  # mutable state the digest cannot see

        @property
        def __class__(self) -> type:  # type: ignore[override]
            return types.FunctionType

        def __getattr__(self, name: str) -> Any:  # delegate everything a function exposes to the real one
            return getattr(self._target, name)

        def __call__(self, side: str, goals: Any) -> Any:
            self.hidden[0] += 1
            return None

    proxy = Proxy(real)
    assert isinstance(proxy, types.FunctionType)  # the premise: isinstance is fooled
    assert type(proxy) is Proxy
    before = dict(vp._ORACLES)
    with pytest.raises(ValueError, match="plain function"):
        vp.oracle_fingerprint(proxy)
    with pytest.raises(ValueError, match="plain function"):
        vp.register_oracle("spoofed-class-v1", proxy)
    assert "spoofed-class-v1" not in vp._ORACLES and vp._ORACLES == before
    assert vp.oracle_fingerprint(real)  # the genuine function is still fine
    with pytest.raises(ValueError, match="short identifier"):
        vp.register_oracle(type("S", (str,), {})("sub-id-v1"), real)  # a str subclass is not an exact-str id


def test_constant_fingerprint_keeps_distinct_constant_types_apart() -> None:
    def consts(fn: Any) -> list[Any]:
        return list(fn.__code__.co_consts)

    in_tuple = lambda side, goals: side in (1,)  # noqa: E731
    in_frozenset = lambda side, goals: side in {1}  # noqa: E731
    assert (1,) in consts(in_tuple) and frozenset({1}) in consts(in_frozenset)  # the constants really differ in type
    assert in_tuple.__code__.co_code == in_frozenset.__code__.co_code  # ...and nothing else does
    ret_true = lambda side, goals: True  # noqa: E731
    ret_one = lambda side, goals: 1  # noqa: E731
    ret_float = lambda side, goals: 1.0  # noqa: E731
    ret_str = lambda side, goals: "x"  # noqa: E731
    ret_bytes = lambda side, goals: b"x"  # noqa: E731
    ret_none = lambda side, goals: None  # noqa: E731
    ret_tuple_tag = lambda side, goals: ("tuple", (1,))  # noqa: E731  # a tuple that looks like a tag list
    ret_frozen = lambda side, goals: side in {("tuple", (1,))}  # noqa: E731
    ret_tuple_in = lambda side, goals: side in (("tuple", (1,)),)  # noqa: E731
    candidates = {
        "tuple": in_tuple, "frozenset": in_frozenset, "True": ret_true, "1": ret_one, "1.0": ret_float,
        "str": ret_str, "bytes": ret_bytes, "None": ret_none, "tag-shaped tuple": ret_tuple_tag,
        "frozenset of tag-shaped tuple": ret_frozen, "tuple of tag-shaped tuple": ret_tuple_in,
    }
    digests = {name: vp.oracle_fingerprint(fn) for name, fn in candidates.items()}
    assert len(set(digests.values())) == len(digests), digests  # no two constant types collide
    assert vp.oracle_fingerprint(lambda side, goals: side in (1,)) == digests["tuple"]  # and the digest is stable
    # a pinned label cannot be re-pinned to the oracle that differs only in constant type, nor True for 1
    for first, second in ((in_tuple, in_frozenset), (ret_true, ret_one), (ret_one, ret_float)):
        oid = f"const-type-{len(vp._ORACLES)}-v1"
        vp.register_oracle(oid, first)
        try:
            with pytest.raises(ValueError, match="already pinned to a different oracle"):
                vp.register_oracle(oid, second)
            assert vp._ORACLES[oid][0] is first
        finally:
            del vp._ORACLES[oid]


def _fd_accounting(monkeypatch: pytest.MonkeyPatch, *, fail_close_for: Any, fail_fstat_for: Any = None) -> tuple[list[int], list[int]]:
    """Spy every os.open/os.close; `fail_close_for(fd)` closes then raises ENOSPC; `fail_fstat_for(fd)` raises EIO."""
    import errno

    real_open, real_close, real_fstat = os.open, os.close, os.fstat
    opened: list[int] = []
    closed: list[int] = []

    def spy_open(p: Any, *a: Any, **k: Any) -> int:
        fd = real_open(p, *a, **k)
        opened.append(fd)
        spy_open.names[fd] = p  # type: ignore[attr-defined]
        return fd

    spy_open.names = {}  # type: ignore[attr-defined]

    def spy_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)
        if fail_close_for(fd, spy_open.names.get(fd)):  # type: ignore[attr-defined]
            raise OSError(errno.ENOSPC, "No space left on device")

    def spy_fstat(fd: Any) -> Any:
        if fail_fstat_for is not None and fail_fstat_for(fd, spy_open.names.get(fd)):  # type: ignore[attr-defined]
            raise OSError(errno.EIO, "Input/output error")
        return real_fstat(fd)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "close", spy_close)
    monkeypatch.setattr(os, "fstat", spy_fstat)
    return opened, closed


def test_ledger_standalone_close_errors_are_ledger_errors_and_every_fd_is_still_closed_once(ledger_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = ledger_path.name
    cases = {
        "ledger file": (lambda fd, n: n == name, "ledger could not be released"),
        "lock": (lambda fd, n: isinstance(n, str) and n.endswith(".lock"), "lock could not be released"),
    }
    for label, (pred, message) in cases.items():
        opened, closed = _fd_accounting(monkeypatch, fail_close_for=pred)
        with pytest.raises(vp.VerifyLedgerError, match=message):
            VerifyAttemptLedger(ledger_path).attempts_started(CHAIN)
        monkeypatch.undo()
        assert sorted(closed) == sorted(opened), label  # the other descriptors were still released, none twice
    # the directory descriptor handed back by the trusted walk is the last to be released
    real_walk = vp._open_trusted_dir_chain
    dirs: list[int] = []

    def walk(path: Any) -> int:
        fd = real_walk(path)
        dirs.append(fd)
        return fd

    opened, closed = _fd_accounting(monkeypatch, fail_close_for=lambda fd, n: bool(dirs) and fd == dirs[-1])
    monkeypatch.setattr(vp, "_open_trusted_dir_chain", walk)
    with pytest.raises(vp.VerifyLedgerError, match="directory could not be released"):
        VerifyAttemptLedger(ledger_path).attempts_started(CHAIN)
    monkeypatch.undo()
    assert dirs and sorted(closed) == sorted(opened)
    assert VerifyAttemptLedger(ledger_path).attempts_started(CHAIN) == 0  # nothing else was disturbed


def test_ledger_close_error_during_an_existing_refusal_preserves_that_refusal(ledger_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno

    name = ledger_path.name
    opened, closed = _fd_accounting(
        monkeypatch,
        fail_close_for=lambda fd, n: True,  # EVERY close also fails
        fail_fstat_for=lambda fd, n: n == name,  # the ledger read itself fails with EIO
    )
    with pytest.raises(vp.VerifyLedgerError, match="^ledger unreadable$") as info:
        VerifyAttemptLedger(ledger_path).attempts_started(CHAIN)
    monkeypatch.undo()
    cause = info.value.__cause__
    assert isinstance(cause, OSError) and cause.errno == errno.EIO  # the original EIO, not the close failures (ENOSPC)
    assert sorted(closed) == sorted(opened)


# --------------------------------------------------------------------------- Round 3: ledger directory walk (no realpath)


def test_ledger_refuses_a_symlinked_leaf_directory_even_when_it_points_at_a_valid_private_directory(tmp_path: Path, ledger_path: Path) -> None:
    link = tmp_path / "ledger-link"
    link.symlink_to(ledger_path.parent, target_is_directory=True)
    for op in ("initialize", "reserve"):
        with pytest.raises(vp.VerifyLedgerError):
            getattr(VerifyAttemptLedger(link / "attempts.json"), op)(*([CHAIN] if op == "reserve" else []))
    assert VerifyAttemptLedger(ledger_path).attempts_started(CHAIN) == 0


@pytest.mark.parametrize("parent_mode", [0o700, 0o777])
def test_ledger_refuses_an_ancestor_symlink_in_an_own_or_world_writable_directory(tmp_path: Path, ledger_path: Path, parent_mode: int) -> None:
    parent = tmp_path / "parent"
    parent.mkdir()
    (parent / "alias").symlink_to(tmp_path)  # parent/alias/ledger is the real private ledger directory
    os.chmod(parent, parent_mode)
    try:
        via = parent / "alias" / "ledger" / "attempts.json"
        assert via.exists()  # the path as written does reach the real, valid ledger
        for op in ("initialize", "reserve", "attempts_started"):
            with pytest.raises(vp.VerifyLedgerError):
                getattr(VerifyAttemptLedger(via), op)(*([CHAIN] if op != "initialize" else []))
    finally:
        os.chmod(parent, 0o700)
    assert VerifyAttemptLedger(ledger_path).attempts_started(CHAIN) == 0


def test_ledger_refuses_a_file_directly_under_the_filesystem_root_and_non_canonical_paths(tmp_path: Path, ledger_path: Path) -> None:
    with pytest.raises(vp.VerifyLedgerError, match="below /"):  # refused by the path rule, not by "file not found"
        VerifyAttemptLedger(Path("/attempts.json")).reserve(CHAIN)
    with pytest.raises(vp.VerifyLedgerError, match="below /"):
        VerifyAttemptLedger(Path("/attempts.json")).initialize()
    for bad in (Path("attempts.json"), Path("relative/dir/attempts.json"), ledger_path.parent / ".." / "ledger" / "attempts.json"):
        with pytest.raises(vp.VerifyLedgerError):
            VerifyAttemptLedger(bad).reserve(CHAIN)
        with pytest.raises(vp.VerifyLedgerError):
            VerifyAttemptLedger(bad).initialize()
    assert not Path("/attempts.json").exists()
    with pytest.raises(vp.VerifyLedgerError):
        vp._open_trusted_dir_chain("/")
    with pytest.raises(vp.VerifyLedgerError):
        vp._open_trusted_dir_chain(str(ledger_path.parent) + "\0")


def test_ledger_follows_only_root_owned_system_alias_symlinks_in_root_owned_parents(tmp_path: Path) -> None:
    import stat

    try:
        link, parent = os.lstat("/var/run"), os.lstat("/var")
    except OSError:
        pytest.skip("no /var/run alias here")
    if not (stat.S_ISLNK(link.st_mode) and link.st_uid == 0 and parent.st_uid == 0 and not parent.st_mode & 0o022):
        pytest.skip("/var/run is not a root-owned alias in a root-owned parent")
    runtime = Path("/run/user") / str(os.getuid())
    if not runtime.is_dir() or runtime.stat().st_mode & 0o077:
        pytest.skip("no private per-user runtime directory")
    import shutil
    import tempfile

    d = Path(tempfile.mkdtemp(prefix="i205-alias-", dir=runtime))
    try:
        os.chmod(d, 0o700)
        VerifyAttemptLedger(d / "attempts.json").initialize()
        via = Path("/var/run/user") / str(os.getuid()) / d.name / "attempts.json"
        assert VerifyAttemptLedger(via).reserve(CHAIN) == 0  # the exact root-owned alias is accepted
    finally:
        shutil.rmtree(d, ignore_errors=True)
    # a user-owned alias to the same place is NOT: only root-owned links in root-owned parents are followed
    ours = tmp_path / "ours"
    ours.symlink_to(tmp_path)
    with pytest.raises(vp.VerifyLedgerError):
        vp._open_trusted_dir_chain(str(ours / "x"))


def test_ledger_alias_hop_cap_and_non_alias_targets_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vp, "_LEDGER_ALIAS_MAX_HOPS", 0)
    # with no hops allowed, even a would-be-acceptable alias (here: one the walk can't prove root-owned) is refused
    ours = tmp_path / "a"
    ours.symlink_to(tmp_path)
    with pytest.raises(vp.VerifyLedgerError):
        vp._open_trusted_dir_chain(str(ours / "ledger"))


def test_ledger_root_reopen_failure_in_an_absolute_alias_never_double_closes(monkeypatch: pytest.MonkeyPatch) -> None:
    import errno
    import stat as _stat

    real_open, real_close, real_lstat, real_readlink = os.open, os.close, os.lstat, os.readlink
    root_opens: list[int] = []
    closed: list[int] = []

    def fake_open(p: Any, flags: int, *a: Any, **k: Any) -> int:
        if p == "fakealias" and k.get("dir_fd") is not None:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        if p == os.sep:
            if root_opens:
                raise OSError(errno.EMFILE, "Too many open files")  # the alias's replacement `/` open fails
            root_opens.append(real_open(p, flags))
            return root_opens[0]
        return real_open(p, flags, *a, **k)

    def fake_lstat(p: Any, *a: Any, **k: Any) -> Any:
        if p == "fakealias":
            return os.stat_result((_stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))  # a root-owned symlink
        return real_lstat(p, *a, **k)

    def fake_readlink(p: Any, *a: Any, **k: Any) -> str:
        return "/elsewhere" if p == "fakealias" else real_readlink(p, *a, **k)

    def spy_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)
    monkeypatch.setattr(os, "close", spy_close)
    with pytest.raises(vp.VerifyLedgerError, match="unavailable"):
        vp._open_trusted_dir_chain("/fakealias/ledger")
    monkeypatch.undo()
    assert root_opens, "the walk never reached the alias"
    assert closed == root_opens  # the one live descriptor was released exactly once, never a stale number


def test_ledger_cleanup_close_failure_never_masks_the_original_refusal(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real_close = os.close

    def failing_close(fd: int) -> None:
        real_close(fd)
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "close", failing_close)
    with pytest.raises(vp.VerifyLedgerError, match="ancestor|directory"):  # the path rule, not an EIO from close
        vp._open_trusted_dir_chain(tmp_path / "missing" / "ledger")


def test_ledger_lock_fstat_oserror_is_a_ledger_error_and_the_runner_is_inconclusive(env: Env, ledger_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock_fds: set[int] = set()
    real_open, real_fstat = os.open, os.fstat

    def spy_open(path: Any, *a: Any, **k: Any) -> int:
        fd = real_open(path, *a, **k)
        if isinstance(path, str) and path.endswith(".lock"):
            lock_fds.add(fd)
        return fd

    def flaky_fstat(fd: Any) -> Any:
        if fd in lock_fds:
            raise OSError(5, "Input/output error")
        return real_fstat(fd)

    custody = make_custody(env, env.candidate())  # built before the faults are injected
    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "fstat", flaky_fstat)
    with pytest.raises(vp.VerifyLedgerError, match="lock"):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)
    out = vp.run_trusted_verify_patch(custody, ledger_path=ledger_path, signer=FakeSigner(), now=NOW)
    assert lock_fds  # the spy really observed the lock descriptor
    assert out.receipt is None and out.result.verdict is Verdict.INCONCLUSIVE
    monkeypatch.undo()
    assert VerifyAttemptLedger(ledger_path).attempts_started(CHAIN) == 0


@pytest.mark.parametrize("bad_version", [True, False, "1", None, 2, 0])
def test_ledger_schema_version_must_be_the_integer_one_not_a_bool(ledger_path: Path, bad_version: Any) -> None:
    ledger_path.write_bytes(rfc8785.dumps({"schema_version": bad_version, "ledger_kind": vp.LEDGER_KIND, "chains": {}}))
    os.chmod(ledger_path, 0o600)
    with pytest.raises(vp.VerifyLedgerError):
        VerifyAttemptLedger(ledger_path).reserve(CHAIN)
