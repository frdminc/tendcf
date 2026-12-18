"""Phase 2 stateful sequence-FSM `hypothesis` property suite for approval enforcement (#217).

Exercises realistic and adversarial transition sequences over `tools/approval_enforce.py`
paired against the independent pure-stdlib reference oracle in
`tests/property/approval_fsm_oracle.py`:

  1. `ApprovalLifecycleStateMachine` (backed by a separate-directory `FileRollbackAnchor`):
     - Standing enrollment across all four modes (`standing-approval`, `hold-window`,
       `wait-for-user`, `standing-refusal`), `ordinary` and `privileged` classes,
       `developer_mode`, and multi-generation upgrades.
     - Duplicate delivery and replay: Option B zero-write idempotent active-enrollment
       redelivery, equivocation refusal, stale generation refusal, consumed/expired nonce
       refusal, direct wire replay of previously captured standing applications and
       per-change records, and stale `application_seq` / `approval_seq` refusal.
     - Standing applications (direct apply, `wait-for-user` park, `standing-refusal` block,
       `hold-window` intake -> display confirmation -> monotonic timer completion,
       multi-grant most-restrictive-wins precedence, R1/R7 `device-trust` carve-out refusal).
     - Per-change owner `accept`, `reject` (including DC-2 persisted-reject precedence over
       standing grants and narrow Item 18 hold-window override), and `withdraw`.
     - Terminal revocation (nonce-less, any generation, unseen grant IDs) and revocation
       permanence across fresh re-enrollment attempts, replays, and restarts.
     - Expiry and clock monotonicity: `not_after` expiry, non-reversible observed expiry,
       nonce TTL expiry, UTC clock rollback refusal, monotonic clock rollback and reboot
       (`boot_epoch`) reset.
     - Clean process restart / state reload from disk (`ReplayStore` + `FileRollbackAnchor`).
     - Malformed and unknown record states failing closed with zero store mutation.
  2. `RollbackAndRecoveryStateMachine`:
     - Directory snapshot rollback detection, active store file byte tampering with poisoned
       fields, fail-closed store voiding (`store_voided`), zero untrusted field leak, and
       owner `recover_after_store_loss`.
  3. Targeted deterministic boundary tests (microsecond expiry non-reversibility,
     `InMemoryRollbackAnchor` vs `FileRollbackAnchor` parity, Schema v11 `briefing_sha256`
     enforcement) plus a derandomization tripwire.

Run (uses `hypothesis` from `compiler/uv.lock` dev dependencies; `tools/` stays pure stdlib):

    cd compiler && uv run --locked pytest -c pyproject.toml tests ../tests/property
"""

from __future__ import annotations

import copy
import dataclasses
import datetime
import importlib.util
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


AE = _load("_tendcf_fsm_approval_enforce", REPO / "tools" / "approval_enforce.py")
SIGNER = _load(
    "_tendcf_fsm_ed25519_signer",
    REPO / "tests" / "approval" / "_ed25519_test_signer.py",
)
ORACLE = _load(
    "_tendcf_fsm_approval_oracle",
    Path(__file__).resolve().with_name("approval_fsm_oracle.py"),
)


# ---------------------------------------------------------------------------
# Deterministic synthetic test keys & fixtures (zero real/private secrets)
# ---------------------------------------------------------------------------

SEED_HOST = bytes([0x11]) * 32
SEED_OTHER_HOST = bytes([0x22]) * 32
SEED_OWNER = bytes([0x33]) * 32
SEED_OWNER2 = bytes([0x44]) * 32
SEED_COVERED = bytes([0x55]) * 32
SEED_COVERED2 = bytes([0x66]) * 32
SEED_DEV = bytes([0x77]) * 32
SEED_ATTACKER = bytes([0x88]) * 32

KEY_HOST = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_HOST))
KEY_OTHER_HOST = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_OTHER_HOST))
KEY_OWNER = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_OWNER))
KEY_OWNER2 = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_OWNER2))
KEY_COVERED = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_COVERED))
KEY_COVERED2 = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_COVERED2))
KEY_DEV = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_DEV))
KEY_ATTACKER = AE.key_id_from_pubkey(SIGNER.public_key_from_seed(SEED_ATTACKER))

KEY_TO_SEED: dict[str, bytes] = {
    KEY_HOST: SEED_HOST,
    KEY_OTHER_HOST: SEED_OTHER_HOST,
    KEY_OWNER: SEED_OWNER,
    KEY_OWNER2: SEED_OWNER2,
    KEY_COVERED: SEED_COVERED,
    KEY_COVERED2: SEED_COVERED2,
    KEY_DEV: SEED_DEV,
    KEY_ATTACKER: SEED_ATTACKER,
}

GRANT_IDS = ("grant-a", "grant-b", "grant-c")
STANDING_MODES = ("standing-approval", "hold-window", "wait-for-user", "standing-refusal")
T_BASE = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)


_SIGN_CACHE: dict[tuple[bytes, bytes], bytes] = {}


def _sign_record(unsigned: dict[str, Any], seed: bytes) -> bytes:
    """Sign `unsigned` with deterministic RFC 8032 Ed25519 (cached by `(seed, payload)`)."""
    payload = AE.jcs_dumps({k: v for k, v in unsigned.items() if k != "signature"})
    key = (seed, payload)
    cached = _SIGN_CACHE.get(key)
    if cached is not None:
        return cached
    signed = SIGNER.sign_approval_record(unsigned, seed, AE.jcs_dumps)
    raw = AE.jcs_dumps(signed)
    if len(_SIGN_CACHE) < 4096:
        _SIGN_CACHE[key] = raw
    return raw


def _make_baseline_goal(*, schema_version: int = 9) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "host": KEY_HOST,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "advisor-key": {
                        KEY_OWNER: {"role": "owner", "state": "present"},
                        KEY_OWNER2: {"role": "owner", "state": "present"},
                        KEY_COVERED: {"role": "covered-signer", "state": "present"},
                        KEY_COVERED2: {"role": "covered-signer", "state": "present"},
                    },
                    "agent": {
                        "tendcf-agent": {
                            "sha256": "sha256:" + "d4" * 32,
                            "state": "present",
                            "version": "ops-v1.0.0",
                        }
                    },
                    "policy-tree": {
                        "tree": {
                            "sha256": "sha256:" + "c3" * 32,
                            "state": "present",
                        }
                    },
                    "supervisor": {
                        "host": {
                            "name": "launchd",
                            "state": "present",
                        }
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
                        "com.tendcf.fsm.svc": {
                            "bundle": "fsm",
                            "command": ["/usr/bin/echo", "rev-0"],
                            "run_as": "nobody",
                            "state": "present",
                            "unit": {
                                "launchd": {
                                    "domain": "system",
                                    "keep_alive": False,
                                    "run_at_load": True,
                                }
                            },
                            "working_dir": "/",
                        }
                    }
                },
            },
        },
    }


def _mutate_goal(baseline: dict[str, Any], *, change_kind: str, rev: int) -> tuple[dict[str, Any], str, bool]:
    """Build a strictly distinct proposed goal from `baseline`.

    Returns `(proposed_goal, derived_class, carved_out)`.
    """
    proposed = copy.deepcopy(baseline)
    if change_kind == "ordinary":
        svc = proposed["domains"]["supervision"]["entries"]["service"]["com.tendcf.fsm.svc"]
        svc["command"] = ["/usr/bin/echo", f"rev-{rev}"]
        return proposed, "ordinary", False
    if change_kind == "privileged-supervisor":
        cur_name = baseline["domains"]["device-trust"]["entries"]["supervisor"]["host"]["name"]
        if baseline.get("schema_version") == 11:
            next_name = "systemd" if cur_name != "systemd" else "launchd"
        else:
            next_name = f"launchd-rev-{rev}"
        proposed["domains"]["device-trust"]["entries"]["supervisor"]["host"] = {
            "name": next_name,
            "state": "present",
        }
        return proposed, "privileged", False
    if change_kind == "carved-out-policy-tree":
        hex_byte = f"{(rev % 250) + 1:02x}"
        proposed["domains"]["device-trust"]["entries"]["policy-tree"]["tree"]["sha256"] = (
            "sha256:" + hex_byte * 32
        )
        return proposed, "privileged", True
    raise ValueError(f"unknown change_kind: {change_kind!r}")


def _fmt_not_after(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclasses.dataclass
class _CapturedEnrollment:
    raw: bytes
    unsigned: dict[str, Any]
    not_after: datetime.datetime | None


@dataclasses.dataclass
class _CapturedApplication:
    raw: bytes
    unsigned: dict[str, Any]
    proposed_goal: dict[str, Any]
    derived_class: str
    carved_out: bool
    consumed: bool


@dataclasses.dataclass
class _CapturedPerChange:
    raw: bytes
    unsigned: dict[str, Any]
    proposed_goal: dict[str, Any]
    derived_class: str


# ---------------------------------------------------------------------------
# FSM 1: Full approval lifecycle, precedence, expiry, replay, restart, fuzz
# ---------------------------------------------------------------------------


class ApprovalLifecycleStateMachine(RuleBasedStateMachine):
    """Stateful sequence-FSM comparing `ApprovalEnforcer` + `ReplayStore` against `ApprovalSequenceOracle`."""

    def __init__(self) -> None:
        super().__init__()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="tendcf-fsm-")
        self.tmp = Path(self._tmpdir.name)
        self.store_dir = self.tmp / "replay-store"
        self.anchor_path = self.tmp / "anchor-domain" / "hw.anchor"

        self.now_utc: datetime.datetime = T_BASE
        self.now_mono: float = 100.0
        self.boot_epoch: str = "boot-epoch-1"
        self.boot_epoch_idx: int = 1
        self._prop_rev: int = 0

        initial_goal = _make_baseline_goal(schema_version=9)
        self.anchor = AE.FileRollbackAnchor(self.anchor_path)
        self.store = AE.ReplayStore.provision(
            self.store_dir,
            KEY_HOST,
            anchor=self.anchor,
            baseline_goal=initial_goal,
        )
        self.enforcer = AE.ApprovalEnforcer(KEY_HOST, self.store)
        self.oracle = ORACLE.ApprovalSequenceOracle(
            host=KEY_HOST,
            owner_keys={KEY_OWNER, KEY_OWNER2},
            covered_signer_keys={KEY_COVERED, KEY_COVERED2},
            initial_baseline_sha256=AE.canonical_sha256(initial_goal),
        )

        # Track live goal documents by hash (for hold completion and per-change re-accept).
        self.goals_by_hash: dict[str, dict[str, Any]] = {
            AE.canonical_sha256(initial_goal): initial_goal,
        }
        # Captured signed wire records for realistic duplicate-delivery / replay attacks.
        self.captured_enrollments: list[_CapturedEnrollment] = []
        self.captured_applications: list[_CapturedApplication] = []
        self.captured_per_changes: list[_CapturedPerChange] = []
        # Track issued nonces (valid, expired, consumed) for adversarial reuse tests.
        self.all_issued_nonces: list[str] = []
        # Track rejected proposals `(base_sha, derived_class, carved_out)` by `prop_sha`.
        self.rejected_targets: dict[str, tuple[str, str, bool]] = {}
        # Track pre-issued per-change nonces `(nonce, base_sha, prop_sha, derived_class)` for expiry tests.
        self.delayed_per_change_nonces: list[tuple[str, str, str, str]] = []

    def teardown(self) -> None:
        self._tmpdir.cleanup()

    def _current_baseline(self) -> dict[str, Any]:
        goal = self.enforcer.baseline_goal
        assert goal is not None
        return goal

    def _next_proposal(self, change_kind: str) -> tuple[dict[str, Any], str, str, bool]:
        self._prop_rev += 1
        base = self._current_baseline()
        proposed, derived_class, carved_out = _mutate_goal(
            base, change_kind=change_kind, rev=self._prop_rev
        )
        prop_hash = AE.canonical_sha256(proposed)
        self.goals_by_hash[prop_hash] = proposed
        return proposed, prop_hash, derived_class, carved_out

    def _assert_zero_mutation(self, snap_before: dict[str, Any], writes_before: int) -> None:
        assert self.store.write_count == writes_before
        snap_after = self.store.snapshot(allow_voided=True)
        assert snap_after == snap_before

    # ------------------------------------------------------------------
    # Rule 1: Standing enrollment (active, multi-gen, all 4 modes, dev mode)
    # ------------------------------------------------------------------

    @rule(
        grant_id=st.sampled_from(GRANT_IDS),
        mode=st.sampled_from(STANDING_MODES),
        grant_class=st.sampled_from(["ordinary", "privileged"]),
        developer_mode=st.booleans(),
        signer_choice=st.sampled_from(["covered1", "covered2", "both"]),
        hold_seconds=st.sampled_from([30, 120]),
        expiry_delta_s=st.sampled_from([None, 60, 600, 3600]),
        gen_delta=st.sampled_from([1, 2]),
        owner_key=st.sampled_from([KEY_OWNER, KEY_OWNER2]),
        use_insufficient_ceremony=st.booleans(),
    )
    def enroll_standing_grant(
        self,
        grant_id: str,
        mode: str,
        grant_class: str,
        developer_mode: bool,
        signer_choice: str,
        hold_seconds: int,
        expiry_delta_s: int | None,
        gen_delta: int,
        owner_key: str,
        use_insufficient_ceremony: bool,
    ) -> None:
        # Developer mode is only schema-valid on ordinary class with not_after.
        if developer_mode:
            grant_class = "ordinary"
            covered_signers = [KEY_DEV]
        elif signer_choice == "covered1":
            covered_signers = [KEY_COVERED]
        elif signer_choice == "covered2":
            covered_signers = [KEY_COVERED2]
        else:
            covered_signers = sorted([KEY_COVERED, KEY_COVERED2])

        eff_hold = hold_seconds if mode == "hold-window" else None
        needs_not_after = mode in ("standing-approval", "hold-window") or developer_mode
        if needs_not_after and expiry_delta_s is None:
            expiry_delta_s = 300
        if expiry_delta_s is not None:
            not_after_dt: datetime.datetime | None = self.now_utc + datetime.timedelta(
                seconds=expiry_delta_s
            )
            not_after_str: str | None = _fmt_not_after(not_after_dt)
        else:
            not_after_dt = None
            not_after_str = None

        required_ceremony = "privileged" if (developer_mode or grant_class == "privileged") else "ordinary"
        ceremony_level = (
            "ordinary" if (use_insufficient_ceremony and required_ceremony == "privileged") else required_ceremony
        )

        # Issue fresh device-bound enrollment nonce (short TTL so clock advances test expiry).
        ttl = 300
        nonce = self.enforcer.issue_enrollment_nonce(
            grant_id=grant_id,
            mode=mode,
            covered_signers=covered_signers,
            grant_class=grant_class,
            developer_mode=developer_mode,
            ceremony_level=ceremony_level,
            hold_seconds=eff_hold,
            not_after=not_after_str,
            now_utc=self.now_utc,
            nonce_ttl_seconds=ttl,
        )
        nonce_outcome = self.oracle.issue_enrollment_nonce(
            nonce=nonce,
            grant_id=grant_id,
            mode=mode,
            covered_signers=covered_signers,
            grant_class=grant_class,
            developer_mode=developer_mode,
            ceremony_level=ceremony_level,
            hold_seconds=eff_hold,
            not_after_str=not_after_str,
            now_dt=self.now_utc,
            ttl_seconds=ttl,
        )
        assert nonce_outcome.ok
        self.all_issued_nonces.append(nonce)

        existing = self.oracle.grants.get(grant_id)
        generation = (existing.generation if existing is not None else 0) + gen_delta

        unsigned: dict[str, Any] = {
            "schema_version": 9,
            "record_kind": "standing-enrollment",
            "host": KEY_HOST,
            "signer": owner_key,
            "sig_alg": "ed25519",
            "grant_id": grant_id,
            "generation": generation,
            "grant_state": "active",
            "nonce": nonce,
            "mode": mode,
            "covered_signers": covered_signers,
            "class": grant_class,
            "developer_mode": developer_mode,
        }
        if eff_hold is not None:
            unsigned["hold_seconds"] = eff_hold
        if not_after_str is not None:
            unsigned["not_after"] = not_after_str

        raw = _sign_record(unsigned, KEY_TO_SEED[owner_key])
        payload_bytes = AE.jcs_dumps(unsigned)

        expected = self.oracle.process_enrollment(
            signer=owner_key,
            grant_id=grant_id,
            generation=generation,
            grant_state="active",
            now_dt=self.now_utc,
            nonce=nonce,
            mode=mode,
            covered_signers=covered_signers,
            grant_class=grant_class,
            developer_mode=developer_mode,
            hold_seconds=eff_hold,
            not_after=not_after_dt,
            not_after_str=not_after_str,
            payload_bytes=payload_bytes,
        )

        writes_before = self.store.write_count
        if expected.ok:
            receipt = self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            assert receipt.status == "accepted"
            assert receipt.grant_id == grant_id
            assert receipt.generation == generation
            assert receipt.grant_state == "active"
            self.captured_enrollments.append(
                _CapturedEnrollment(raw=raw, unsigned=unsigned, not_after=not_after_dt)
            )
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            assert exc.value.code == expected.error_code
            if expected.zero_write:
                assert self.store.write_count == writes_before

    # ------------------------------------------------------------------
    # Rule 2: Duplicate active enrollment (Option B zero-write) / equivocation / stale gen
    # ------------------------------------------------------------------

    @precondition(lambda self: bool(self.captured_enrollments))
    @rule(
        idx=st.integers(min_value=0, max_value=100),
        variant=st.sampled_from(["exact-redelivery", "equivocate-same-gen", "stale-gen", "reuse-nonce-next-gen"]),
    )
    def redeliver_or_attack_enrollment(self, idx: int, variant: str) -> None:
        cap = self.captured_enrollments[idx % len(self.captured_enrollments)]
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count
        consumes_before = self.store.nonce_consume_count

        unsigned = copy.deepcopy(cap.unsigned)
        not_after_dt = cap.not_after
        if variant == "exact-redelivery":
            raw = cap.raw
        elif variant == "equivocate-same-gen":
            # Change a signed scope field at the SAME generation (e.g., flip mode or extend not_after).
            if unsigned["mode"] == "wait-for-user":
                unsigned["mode"] = "standing-refusal"
            else:
                unsigned["mode"] = "wait-for-user"
                unsigned.pop("hold_seconds", None)
            raw = _sign_record(unsigned, KEY_TO_SEED[unsigned["signer"]])
        elif variant == "stale-gen":
            if unsigned["generation"] > 1:
                unsigned["generation"] -= 1
            raw = _sign_record(unsigned, KEY_TO_SEED[unsigned["signer"]])
        else:  # reuse-nonce-next-gen
            existing = self.oracle.grants.get(unsigned["grant_id"])
            unsigned["generation"] = (existing.generation if existing else unsigned["generation"]) + 1
            raw = _sign_record(unsigned, KEY_TO_SEED[unsigned["signer"]])

        payload_bytes = AE.jcs_dumps(unsigned)
        expected = self.oracle.process_enrollment(
            signer=unsigned["signer"],
            grant_id=unsigned["grant_id"],
            generation=unsigned["generation"],
            grant_state="active",
            now_dt=self.now_utc,
            nonce=unsigned["nonce"],
            mode=unsigned["mode"],
            covered_signers=unsigned["covered_signers"],
            grant_class=unsigned["class"],
            developer_mode=unsigned["developer_mode"],
            hold_seconds=unsigned.get("hold_seconds"),
            not_after=not_after_dt,
            not_after_str=unsigned.get("not_after"),
            payload_bytes=payload_bytes,
        )

        if expected.ok:
            receipt = self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            assert receipt.status == "accepted"
            assert receipt.grant_id == unsigned["grant_id"]
            assert receipt.generation == unsigned["generation"]
            assert receipt.grant_state == "active"
            # Option B zero-write / zero-nonce-consume proof!
            assert expected.zero_write is True
            assert self.store.nonce_consume_count == consumes_before
            self._assert_zero_mutation(snap_before, writes_before)
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            assert exc.value.code == expected.error_code
            assert self.store.nonce_consume_count == consumes_before
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 3: Terminal revocation (any generation, including unseen grant_id)
    # ------------------------------------------------------------------

    @rule(
        grant_id=st.sampled_from(GRANT_IDS),
        generation=st.sampled_from([1, 2, 5, 10]),
        signer=st.sampled_from([KEY_OWNER, KEY_OWNER2, KEY_COVERED, KEY_ATTACKER]),
    )
    def revoke_grant(self, grant_id: str, generation: int, signer: str) -> None:
        unsigned = {
            "schema_version": 9,
            "record_kind": "standing-enrollment",
            "host": KEY_HOST,
            "signer": signer,
            "sig_alg": "ed25519",
            "grant_id": grant_id,
            "generation": generation,
            "grant_state": "revoked",
        }
        raw = _sign_record(unsigned, KEY_TO_SEED[signer])
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count

        expected = self.oracle.process_enrollment(
            signer=signer,
            grant_id=grant_id,
            generation=generation,
            grant_state="revoked",
            now_dt=self.now_utc,
        )
        if expected.ok:
            receipt = self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            assert receipt.status == "accepted"
            assert receipt.grant_state == "revoked"
            assert receipt.grant_id == grant_id
            assert receipt.generation == generation
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            assert exc.value.code == expected.error_code
            self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 4: Standing application (realistic + adversarial seq/nonce/signer/carve-out)
    # ------------------------------------------------------------------

    @rule(
        grant_id=st.sampled_from(GRANT_IDS),
        change_kind=st.sampled_from(["ordinary", "privileged-supervisor", "carved-out-policy-tree"]),
        signer=st.sampled_from([KEY_COVERED, KEY_COVERED2, KEY_DEV, KEY_OWNER, KEY_ATTACKER]),
        seq_mode=st.sampled_from(["next", "next", "same-as-mark", "below-mark"]),
        tamper_mode=st.sampled_from(["none", "none", "none", "wrong-enonce", "wrong-gen", "wrong-class"]),
        display_confirmed=st.booleans(),
        target_persisted_reject=st.booleans(),
    )
    def standing_application(
        self,
        grant_id: str,
        change_kind: str,
        signer: str,
        seq_mode: str,
        tamper_mode: str,
        display_confirmed: bool,
        target_persisted_reject: bool,
    ) -> None:
        base = self._current_baseline()
        base_sha = AE.canonical_sha256(base)
        matching_rejects = [
            ph
            for ph in sorted(self.oracle.persisted_rejects)
            if ph in self.rejected_targets and self.rejected_targets[ph][0] == base_sha
        ]
        if target_persisted_reject and matching_rejects:
            prop_sha = matching_rejects[0]
            proposed = self.goals_by_hash[prop_sha]
            _, derived_class, carved_out = self.rejected_targets[prop_sha]
        else:
            proposed, prop_sha, derived_class, carved_out = self._next_proposal(change_kind)

        grant = self.oracle.grants.get(grant_id)
        if grant is not None and grant.grant_state == "active":
            gen = grant.generation
            enonce = grant.enrollment_nonce or ("e" * 32)
            mark = grant.application_seq_mark
        else:
            gen = (grant.generation if grant else 1)
            enonce = "e" * 32
            mark = grant.application_seq_mark if grant else 0

        if seq_mode == "next":
            app_seq = mark + 1
        elif seq_mode == "same-as-mark":
            app_seq = max(1, mark)
        else:
            app_seq = max(1, mark - 1)

        asserted_class = derived_class
        if tamper_mode == "wrong-enonce":
            enonce = "z" * 32
        elif tamper_mode == "wrong-gen":
            gen = gen + 1
        elif tamper_mode == "wrong-class":
            asserted_class = "privileged" if derived_class == "ordinary" else "ordinary"

        unsigned = {
            "schema_version": 9,
            "record_kind": "standing-application",
            "host": KEY_HOST,
            "signer": signer,
            "sig_alg": "ed25519",
            "grant_id": grant_id,
            "generation": gen,
            "application_seq": app_seq,
            "enrollment_nonce": enonce,
            "baseline_sha256": base_sha,
            "proposed_sha256": prop_sha,
            "ceremony_class": asserted_class,
        }
        raw = _sign_record(unsigned, KEY_TO_SEED[signer])
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count
        act_before = self.enforcer.actuation_count

        expected = self.oracle.process_standing_application(
            signer=signer,
            grant_id=grant_id,
            generation=gen,
            application_seq=app_seq,
            enrollment_nonce=enonce,
            baseline_sha256=base_sha,
            proposed_sha256=prop_sha,
            asserted_class=asserted_class,
            derived_class=derived_class,
            carved_out=carved_out,
            now_dt=self.now_utc,
            display_confirmed=display_confirmed,
            now_mono=self.now_mono if display_confirmed else None,
            boot_epoch=self.boot_epoch if display_confirmed else None,
        )

        if expected.ok:
            res = self.enforcer.process_standing_application(
                raw,
                proposed_goal=proposed,
                now_utc=self.now_utc,
                now_mono=self.now_mono if display_confirmed else None,
                boot_epoch=self.boot_epoch if display_confirmed else None,
                display_confirmed=display_confirmed,
            )
            assert res.decision == expected.decision
            assert res.effective_mode == expected.effective_mode
            if expected.decision == "applied":
                assert self.enforcer.actuation_count == act_before + 1
            else:
                assert self.enforcer.actuation_count == act_before
            if expected.decision == "held":
                assert res.hold_id == expected.hold_id
                assert res.hold_seconds == expected.hold_seconds
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)
            self.captured_applications.append(
                _CapturedApplication(
                    raw=raw,
                    unsigned=unsigned,
                    proposed_goal=proposed,
                    derived_class=derived_class,
                    carved_out=carved_out,
                    consumed=(expected.decision != "parked"),
                )
            )
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_standing_application(
                    raw,
                    proposed_goal=proposed,
                    now_utc=self.now_utc,
                    now_mono=self.now_mono if display_confirmed else None,
                    boot_epoch=self.boot_epoch if display_confirmed else None,
                    display_confirmed=display_confirmed,
                )
            assert exc.value.code == expected.error_code
            assert self.enforcer.actuation_count == act_before
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 5: Replay a previously captured standing application wire payload
    # ------------------------------------------------------------------

    @precondition(lambda self: bool(self.captured_applications))
    @rule(idx=st.integers(min_value=0, max_value=100))
    def replay_captured_standing_application(self, idx: int) -> None:
        cap = self.captured_applications[idx % len(self.captured_applications)]
        u = cap.unsigned
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count
        act_before = self.enforcer.actuation_count

        expected = self.oracle.process_standing_application(
            signer=u["signer"],
            grant_id=u["grant_id"],
            generation=u["generation"],
            application_seq=u["application_seq"],
            enrollment_nonce=u["enrollment_nonce"],
            baseline_sha256=u["baseline_sha256"],
            proposed_sha256=u["proposed_sha256"],
            asserted_class=u["ceremony_class"],
            derived_class=cap.derived_class,
            carved_out=cap.carved_out,
            now_dt=self.now_utc,
        )

        # A previously consumed (applied/held) standing application MUST NEVER re-apply.
        # A previously parked wait-for-user application did not consume its application_seq,
        # so if the wait-for-user grant was later revoked or expired, redelivery follows
        # the oracle's current precedence decision (and once consumed, future replays fail).
        if expected.ok:
            assert not cap.consumed, "previously consumed standing application unexpectedly re-accepted"
            res = self.enforcer.process_standing_application(
                cap.raw,
                proposed_goal=cap.proposed_goal,
                now_utc=self.now_utc,
            )
            assert res.decision == expected.decision
            assert res.effective_mode == expected.effective_mode
            if expected.decision == "applied":
                assert self.enforcer.actuation_count == act_before + 1
                cap.consumed = True
            else:
                assert self.enforcer.actuation_count == act_before
            if expected.decision == "held":
                assert res.hold_id == expected.hold_id
                assert res.hold_seconds == expected.hold_seconds
                cap.consumed = True
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_standing_application(
                    cap.raw,
                    proposed_goal=cap.proposed_goal,
                    now_utc=self.now_utc,
                )
            assert exc.value.code == expected.error_code
            assert self.enforcer.actuation_count == act_before
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 6: Confirm hold display & complete hold window
    # ------------------------------------------------------------------

    @precondition(lambda self: bool(self.oracle.pending_holds))
    @rule(idx=st.integers(min_value=0, max_value=100))
    def confirm_pending_hold_displayed(self, idx: int) -> None:
        keys = sorted(self.oracle.pending_holds)
        prop_sha = keys[idx % len(keys)]
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count

        expected = self.oracle.confirm_hold_displayed(
            prop_sha,
            now_mono=self.now_mono,
            boot_epoch=self.boot_epoch,
        )
        if expected.ok:
            hold_id = self.enforcer.confirm_hold_displayed(
                prop_sha,
                now_mono=self.now_mono,
                boot_epoch=self.boot_epoch,
            )
            assert hold_id == expected.hold_id
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.confirm_hold_displayed(
                    prop_sha,
                    now_mono=self.now_mono,
                    boot_epoch=self.boot_epoch,
                )
            assert exc.value.code == expected.error_code
            self._assert_zero_mutation(snap_before, writes_before)

    @precondition(lambda self: bool(self.oracle.pending_holds))
    @rule(
        idx=st.integers(min_value=0, max_value=100),
        mono_rollback=st.booleans(),
    )
    def complete_pending_hold(self, idx: int, mono_rollback: bool) -> None:
        keys = sorted(self.oracle.pending_holds)
        prop_sha = keys[idx % len(keys)]
        hold = self.oracle.pending_holds[prop_sha]
        proposed_goal = self.goals_by_hash[prop_sha]

        if mono_rollback and hold.displayed and hold.first_shown_mono is not None and hold.first_shown_mono > 0:
            test_mono = max(0.0, hold.first_shown_mono - 1.0)
        else:
            test_mono = self.now_mono

        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count
        act_before = self.enforcer.actuation_count

        expected = self.oracle.complete_hold_window(
            prop_sha,
            now_dt=self.now_utc,
            now_mono=test_mono,
            boot_epoch=self.boot_epoch,
        )
        if expected.ok:
            res = self.enforcer.complete_hold_window(
                prop_sha,
                proposed_goal=proposed_goal,
                now_utc=self.now_utc,
                now_mono=test_mono,
                boot_epoch=self.boot_epoch,
            )
            assert res.decision == expected.decision
            if expected.decision == "applied":
                assert self.enforcer.actuation_count == act_before + 1
            else:
                assert self.enforcer.actuation_count == act_before
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.complete_hold_window(
                    prop_sha,
                    proposed_goal=proposed_goal,
                    now_utc=self.now_utc,
                    now_mono=test_mono,
                    boot_epoch=self.boot_epoch,
                )
            assert exc.value.code == expected.error_code
            assert self.enforcer.actuation_count == act_before
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 7: Per-change owner accept / reject / withdraw (incl. hold override)
    # ------------------------------------------------------------------

    @rule(
        verdict=st.sampled_from(["accept", "reject", "withdraw"]),
        change_kind=st.sampled_from(["ordinary", "privileged-supervisor", "carved-out-policy-tree"]),
        target_mode=st.sampled_from(["fresh", "pending-hold", "persisted-reject"]),
        signer=st.sampled_from([KEY_OWNER, KEY_OWNER2, KEY_COVERED]),
        seq_mode=st.sampled_from(["next", "next", "stale"]),
        use_stale_nonce=st.booleans(),
    )
    def per_change_verdict(
        self,
        verdict: str,
        change_kind: str,
        target_mode: str,
        signer: str,
        seq_mode: str,
        use_stale_nonce: bool,
    ) -> None:
        base = self._current_baseline()
        base_sha = AE.canonical_sha256(base)

        matching_rejects = [
            ph
            for ph in sorted(self.oracle.persisted_rejects)
            if ph in self.rejected_targets and self.rejected_targets[ph][0] == base_sha
        ]
        if target_mode == "pending-hold" and self.oracle.pending_holds:
            prop_sha = sorted(self.oracle.pending_holds)[0]
            hold = self.oracle.pending_holds[prop_sha]
            proposed = self.goals_by_hash[prop_sha]
            derived_class = hold.ceremony_class
            carved_out = False
            # Only use this target when baseline still matches (or for narrow hold-override reject!).
            if hold.baseline_sha256 != base_sha and verdict != "reject":
                proposed, prop_sha, derived_class, carved_out = self._next_proposal(change_kind)
        elif target_mode == "persisted-reject" and matching_rejects:
            prop_sha = matching_rejects[0]
            proposed = self.goals_by_hash[prop_sha]
            _, derived_class, carved_out = self.rejected_targets[prop_sha]
        else:
            proposed, prop_sha, derived_class, carved_out = self._next_proposal(change_kind)

        is_hold_override = verdict == "reject" and prop_sha in self.oracle.pending_holds
        if is_hold_override:
            # Narrow Item 18 hold override works WITHOUT a device nonce and with approval_seq=0!
            nonce = "h" * 32
            approval_seq = 0
        else:
            if use_stale_nonce and self.all_issued_nonces:
                nonce = self.all_issued_nonces[0]
            else:
                ttl = 300
                nonce = self.enforcer.issue_per_change_nonce(
                    proposed_sha256=prop_sha,
                    ceremony_class=derived_class,
                    now_utc=self.now_utc,
                    nonce_ttl_seconds=ttl,
                )
                n_out = self.oracle.issue_per_change_nonce(
                    nonce=nonce,
                    proposed_sha256=prop_sha,
                    ceremony_class=derived_class,
                    now_dt=self.now_utc,
                    ttl_seconds=ttl,
                )
                assert n_out.ok
                self.all_issued_nonces.append(nonce)
            if seq_mode == "next":
                approval_seq = self.oracle.approval_seq_hwm + 1
            else:
                approval_seq = max(0, self.oracle.approval_seq_hwm)

        unsigned: dict[str, Any] = {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": signer,
            "sig_alg": "ed25519",
            "baseline_sha256": base_sha,
            "proposed_sha256": prop_sha,
            "nonce": nonce,
            "approval_seq": approval_seq,
            "verdict": verdict,
            "ceremony_class": derived_class,
        }
        if verdict == "reject":
            unsigned["refused"] = ["operator-refusal"]

        raw = _sign_record(unsigned, KEY_TO_SEED[signer])
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count
        act_before = self.enforcer.actuation_count

        expected = self.oracle.process_per_change(
            signer=signer,
            verdict=verdict,
            baseline_sha256=base_sha,
            proposed_sha256=prop_sha,
            nonce=nonce,
            approval_seq=approval_seq,
            asserted_class=derived_class,
            derived_class=derived_class,
            now_dt=self.now_utc,
        )

        if expected.ok:
            res = self.enforcer.process_per_change(
                raw,
                proposed_goal=proposed,
                now_utc=self.now_utc,
            )
            assert res.decision == expected.decision
            assert res.approval_seq == expected.approval_seq
            assert res.cancelled_holds == expected.cancelled_holds
            if expected.decision == "applied":
                assert self.enforcer.actuation_count == act_before + 1
                self.rejected_targets.pop(prop_sha, None)
            else:
                assert self.enforcer.actuation_count == act_before
                if expected.decision == "rejected":
                    self.rejected_targets[prop_sha] = (base_sha, derived_class, carved_out)
            self.captured_per_changes.append(
                _CapturedPerChange(
                    raw=raw,
                    unsigned=unsigned,
                    proposed_goal=proposed,
                    derived_class=derived_class,
                )
            )
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_per_change(
                    raw,
                    proposed_goal=proposed,
                    now_utc=self.now_utc,
                )
            assert exc.value.code == expected.error_code
            assert self.enforcer.actuation_count == act_before
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 7b: Delayed per-change nonce issuance & later consumption (nonce TTL expiry)
    # ------------------------------------------------------------------

    @rule(ttl_seconds=st.sampled_from([60, 180]))
    def issue_delayed_per_change_nonce(self, ttl_seconds: int) -> None:
        base = self._current_baseline()
        base_sha = AE.canonical_sha256(base)
        _, prop_sha, derived_class, _ = self._next_proposal("ordinary")
        nonce = self.enforcer.issue_per_change_nonce(
            proposed_sha256=prop_sha,
            ceremony_class=derived_class,
            now_utc=self.now_utc,
            nonce_ttl_seconds=ttl_seconds,
        )
        n_out = self.oracle.issue_per_change_nonce(
            nonce=nonce,
            proposed_sha256=prop_sha,
            ceremony_class=derived_class,
            now_dt=self.now_utc,
            ttl_seconds=ttl_seconds,
        )
        assert n_out.ok
        self.all_issued_nonces.append(nonce)
        self.delayed_per_change_nonces.append((nonce, base_sha, prop_sha, derived_class))

    @precondition(lambda self: bool(self.delayed_per_change_nonces))
    @rule(idx=st.integers(min_value=0, max_value=100))
    def consume_delayed_per_change_nonce(self, idx: int) -> None:
        nonce, orig_base_sha, prop_sha, derived_class = self.delayed_per_change_nonces[
            idx % len(self.delayed_per_change_nonces)
        ]
        proposed = self.goals_by_hash[prop_sha]
        cur_base_sha = AE.canonical_sha256(self._current_baseline())
        approval_seq = self.oracle.approval_seq_hwm + 1
        unsigned = {
            "schema_version": 9,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "baseline_sha256": orig_base_sha,
            "proposed_sha256": prop_sha,
            "nonce": nonce,
            "approval_seq": approval_seq,
            "verdict": "withdraw",
            "ceremony_class": derived_class,
        }
        raw = _sign_record(unsigned, SEED_OWNER)
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count

        expected = self.oracle.process_per_change(
            signer=KEY_OWNER,
            verdict="withdraw",
            baseline_sha256=orig_base_sha,
            proposed_sha256=prop_sha,
            nonce=nonce,
            approval_seq=approval_seq,
            asserted_class=derived_class,
            derived_class=derived_class,
            now_dt=self.now_utc,
        )
        if expected.ok:
            assert orig_base_sha == cur_base_sha
            res = self.enforcer.process_per_change(raw, proposed_goal=proposed, now_utc=self.now_utc)
            assert res.decision == "withdrawn"
            assert res.approval_seq == approval_seq
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_per_change(raw, proposed_goal=proposed, now_utc=self.now_utc)
            assert exc.value.code == expected.error_code
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 8: Replay a previously captured per-change record
    # ------------------------------------------------------------------

    @precondition(lambda self: bool(self.captured_per_changes))
    @rule(idx=st.integers(min_value=0, max_value=100))
    def replay_captured_per_change(self, idx: int) -> None:
        cap = self.captured_per_changes[idx % len(self.captured_per_changes)]
        u = cap.unsigned
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count
        act_before = self.enforcer.actuation_count

        expected = self.oracle.process_per_change(
            signer=u["signer"],
            verdict=u["verdict"],
            baseline_sha256=u["baseline_sha256"],
            proposed_sha256=u["proposed_sha256"],
            nonce=u["nonce"],
            approval_seq=u["approval_seq"],
            asserted_class=u["ceremony_class"],
            derived_class=cap.derived_class,
            now_dt=self.now_utc,
        )
        # Replayed per-change records must NEVER re-apply!
        assert expected.decision != "applied"
        if expected.ok:
            res = self.enforcer.process_per_change(
                cap.raw,
                proposed_goal=cap.proposed_goal,
                now_utc=self.now_utc,
            )
            assert res.decision == expected.decision
        else:
            with pytest.raises(AE.EnforcementError) as exc:
                self.enforcer.process_per_change(
                    cap.raw,
                    proposed_goal=cap.proposed_goal,
                    now_utc=self.now_utc,
                )
            assert exc.value.code == expected.error_code
            assert self.enforcer.actuation_count == act_before
            if expected.zero_write:
                self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 9: Advance clocks (expiry + hold elapsed + optional reboot)
    # ------------------------------------------------------------------

    @rule(
        utc_delta_s=st.sampled_from([0, 30, 120, 400, 1200]),
        mono_delta_s=st.sampled_from([0.0, 20.0, 60.0, 200.0]),
        reboot=st.booleans(),
    )
    def advance_clocks(self, utc_delta_s: int, mono_delta_s: float, reboot: bool) -> None:
        self.now_utc = self.now_utc + datetime.timedelta(seconds=utc_delta_s)
        if reboot:
            self.boot_epoch_idx += 1
            self.boot_epoch = f"boot-epoch-{self.boot_epoch_idx}"
            self.now_mono = 5.0
        else:
            self.now_mono += mono_delta_s

    # ------------------------------------------------------------------
    # Rule 10: Adversarial UTC clock rollback (must fail closed, zero writes)
    # ------------------------------------------------------------------

    @precondition(lambda self: self.oracle.last_seen_utc is not None)
    @rule(
        back_seconds=st.sampled_from([1, 10, 3600]),
        op=st.sampled_from(["revoke", "nonce", "dev-indicator"]),
    )
    def attempt_utc_clock_rollback(self, back_seconds: int, op: str) -> None:
        assert self.oracle.last_seen_utc is not None
        past_utc = self.oracle.last_seen_utc - datetime.timedelta(seconds=back_seconds)
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count

        if op == "revoke":
            unsigned = {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": KEY_HOST,
                "signer": KEY_OWNER,
                "sig_alg": "ed25519",
                "grant_id": "grant-a",
                "generation": 1,
                "grant_state": "revoked",
            }
            raw = _sign_record(unsigned, SEED_OWNER)
            with pytest.raises(AE.ClockRollbackError) as exc:
                self.enforcer.process_enrollment(raw, now_utc=past_utc)
            assert exc.value.code == "utc_clock_rollback"
        elif op == "nonce":
            with pytest.raises(AE.ClockRollbackError) as exc:
                self.enforcer.issue_per_change_nonce(
                    proposed_sha256="sha256:" + "ab" * 32,
                    ceremony_class="ordinary",
                    now_utc=past_utc,
                )
            assert exc.value.code == "utc_clock_rollback"
        else:
            with pytest.raises(AE.ClockRollbackError) as exc:
                self.enforcer.developer_mode_indicator_active(past_utc)
            assert exc.value.code == "utc_clock_rollback"

        self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Rule 11: Developer-mode indicator query (also persists observed expiry)
    # ------------------------------------------------------------------

    @rule()
    def check_developer_mode_indicator(self) -> None:
        ok, expected_on, err_code = self.oracle.developer_mode_indicator(self.now_utc)
        assert ok and err_code is None
        got = self.enforcer.developer_mode_indicator_active(self.now_utc)
        assert got is expected_on

    # ------------------------------------------------------------------
    # Rule 12: Clean restart / state reload from persisted FileRollbackAnchor
    # ------------------------------------------------------------------

    @rule()
    def restart_and_reload(self) -> None:
        pre_snap = self.store.snapshot(allow_voided=True)
        self.anchor = AE.FileRollbackAnchor(self.anchor_path)
        self.store = AE.ReplayStore(self.store_dir, KEY_HOST, anchor=self.anchor)
        self.enforcer = AE.ApprovalEnforcer(KEY_HOST, self.store)
        post_snap = self.store.snapshot(allow_voided=True)
        assert post_snap == pre_snap
        self.oracle.assert_matches_store_snapshot(post_snap)

    # ------------------------------------------------------------------
    # Rule 13: Malformed / unknown record states (fail closed, zero mutation)
    # ------------------------------------------------------------------

    @rule(
        case=st.sampled_from(
            [
                "invalid-json",
                "duplicate-key",
                "non-nfc",
                "nan-constant",
                "bad-schema-v8",
                "bad-schema-v10",
                "bad-schema-bool",
                "unknown-record-kind",
                "unknown-grant-state",
                "unknown-verdict",
                "unknown-mode",
                "bool-as-approval-seq",
                "bool-as-generation",
                "unexpected-field",
                "bad-signature",
                "wrong-host",
                "host-key-signer",
            ]
        ),
        endpoint=st.sampled_from(["enrollment", "application", "per-change"]),
    )
    def submit_malformed_or_unknown_record(self, case: str, endpoint: str) -> None:
        snap_before = self.store.snapshot(allow_voided=True)
        writes_before = self.store.write_count
        base = self._current_baseline()
        base_sha = AE.canonical_sha256(base)
        prop_goal, prop_sha, _, _ = self._next_proposal("ordinary")

        raw: bytes
        if case == "invalid-json":
            raw = b"{not-valid-json"
        elif case == "duplicate-key":
            raw = b'{"schema_version":9,"schema_version":9}'
        elif case == "non-nfc":
            raw = '{"schema_version":9,"note":"cafe\u0301"}'.encode("utf-8")
        elif case == "nan-constant":
            raw = b'{"schema_version":NaN}'
        elif case == "bad-schema-v8":
            raw = b'{"schema_version":8}'
        elif case == "bad-schema-v10":
            raw = b'{"schema_version":10}'
        elif case == "bad-schema-bool":
            raw = b'{"schema_version":true}'
        elif case == "unknown-record-kind":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "unknown-kind",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "signature": "ed25519-sig:" + "00" * 64,
                }
            ).encode("utf-8")
        elif case == "unknown-grant-state":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "grant_id": "grant-a",
                    "generation": 1,
                    "grant_state": "suspended",
                    "signature": "ed25519-sig:" + "00" * 64,
                }
            ).encode("utf-8")
        elif case == "unknown-verdict":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "baseline_sha256": base_sha,
                    "proposed_sha256": prop_sha,
                    "nonce": "n" * 32,
                    "approval_seq": 1,
                    "verdict": "defer",
                    "ceremony_class": "ordinary",
                    "signature": "ed25519-sig:" + "00" * 64,
                }
            ).encode("utf-8")
        elif case == "unknown-mode":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "grant_id": "grant-a",
                    "generation": 1,
                    "grant_state": "active",
                    "nonce": "n" * 32,
                    "mode": "yolo-auto",
                    "covered_signers": [KEY_COVERED],
                    "class": "ordinary",
                    "developer_mode": False,
                    "signature": "ed25519-sig:" + "00" * 64,
                }
            ).encode("utf-8")
        elif case == "bool-as-approval-seq":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "per-change",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "baseline_sha256": base_sha,
                    "proposed_sha256": prop_sha,
                    "nonce": "n" * 32,
                    "approval_seq": True,
                    "verdict": "accept",
                    "ceremony_class": "ordinary",
                    "signature": "ed25519-sig:" + "00" * 64,
                }
            ).encode("utf-8")
        elif case == "bool-as-generation":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "grant_id": "grant-a",
                    "generation": True,
                    "grant_state": "revoked",
                    "signature": "ed25519-sig:" + "00" * 64,
                }
            ).encode("utf-8")
        elif case == "unexpected-field":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "grant_id": "grant-a",
                    "generation": 1,
                    "grant_state": "revoked",
                    "extra_field": 123,
                    "signature": "ed25519-sig:" + "00" * 64,
                }
            ).encode("utf-8")
        elif case == "bad-signature":
            raw = json.dumps(
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "grant_id": "grant-a",
                    "generation": 1,
                    "grant_state": "revoked",
                    "signature": "ed25519-sig:" + "ab" * 64,
                }
            ).encode("utf-8")
        elif case == "wrong-host":
            rec = {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": KEY_OTHER_HOST,
                "signer": KEY_OWNER,
                "sig_alg": "ed25519",
                "grant_id": "grant-a",
                "generation": 1,
                "grant_state": "revoked",
            }
            raw = _sign_record(rec, SEED_OWNER)
        else:  # host-key-signer
            rec = {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": KEY_HOST,
                "signer": KEY_HOST,
                "sig_alg": "ed25519",
                "grant_id": "grant-a",
                "generation": 1,
                "grant_state": "revoked",
            }
            raw = _sign_record(rec, SEED_HOST)

        with pytest.raises(AE.EnforcementError):
            if endpoint == "enrollment":
                self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            elif endpoint == "application":
                self.enforcer.process_standing_application(
                    raw,
                    proposed_goal=prop_goal,
                    now_utc=self.now_utc,
                )
            else:
                self.enforcer.process_per_change(
                    raw,
                    proposed_goal=prop_goal,
                    now_utc=self.now_utc,
                )
        self._assert_zero_mutation(snap_before, writes_before)

    # ------------------------------------------------------------------
    # Global invariant checked after EVERY transition
    # ------------------------------------------------------------------

    @invariant()
    def store_matches_independent_oracle(self) -> None:
        snap = self.store.snapshot(allow_voided=True)
        readonly = self.store.inspect_readonly(allow_voided=True)
        assert readonly == snap
        self.oracle.assert_matches_store_snapshot(snap)


ApprovalLifecycleStateMachine.TestCase.settings = settings(
    derandomize=True,
    database=None,
    deadline=None,
    max_examples=40,
    stateful_step_count=18,
)
TestApprovalLifecycleFSM = ApprovalLifecycleStateMachine.TestCase


# ---------------------------------------------------------------------------
# FSM 2: Rollback snapshot restore, file tampering, fail-closed void & recovery
# ---------------------------------------------------------------------------


class RollbackAndRecoveryStateMachine(RuleBasedStateMachine):
    """Stateful FSM for store-directory rollback, tampering, fail-closed voiding, and recovery."""

    def __init__(self) -> None:
        super().__init__()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="tendcf-fsm-rb-")
        self.tmp = Path(self._tmpdir.name)
        self.store_dir = self.tmp / "replay-store"
        self.anchor_path = self.tmp / "anchor-domain" / "hw.anchor"
        self.snap_root = self.tmp / "snapshots"
        self.snap_root.mkdir(parents=True, exist_ok=True)

        self.now_utc: datetime.datetime = T_BASE
        self._snap_seq: int = 0
        self.saved_snapshots: list[tuple[int, Path]] = []

        self.baseline = _make_baseline_goal(schema_version=9)
        self.baseline_sha = AE.canonical_sha256(self.baseline)
        self.anchor = AE.FileRollbackAnchor(self.anchor_path)
        self.store = AE.ReplayStore.provision(
            self.store_dir,
            KEY_HOST,
            anchor=self.anchor,
            baseline_goal=self.baseline,
        )
        self.enforcer = AE.ApprovalEnforcer(KEY_HOST, self.store)
        self.oracle = ORACLE.ApprovalSequenceOracle(
            host=KEY_HOST,
            owner_keys={KEY_OWNER, KEY_OWNER2},
            covered_signer_keys={KEY_COVERED, KEY_COVERED2},
            initial_baseline_sha256=self.baseline_sha,
        )

    def teardown(self) -> None:
        self._tmpdir.cleanup()

    @rule(grant_id=st.sampled_from(["grant-a", "grant-b"]))
    def enroll_or_revoke(self, grant_id: str) -> None:
        existing = self.oracle.grants.get(grant_id)
        if existing is None or (existing.grant_state == "active" and not existing.tombstoned):
            do_revoke = existing is not None
        else:
            do_revoke = True

        if do_revoke:
            gen = (existing.generation if existing else 0) + 1
            raw = _sign_record(
                {
                    "schema_version": 9,
                    "record_kind": "standing-enrollment",
                    "host": KEY_HOST,
                    "signer": KEY_OWNER,
                    "sig_alg": "ed25519",
                    "grant_id": grant_id,
                    "generation": gen,
                    "grant_state": "revoked",
                },
                SEED_OWNER,
            )
            expected = self.oracle.process_enrollment(
                signer=KEY_OWNER,
                grant_id=grant_id,
                generation=gen,
                grant_state="revoked",
                now_dt=self.now_utc,
            )
            if expected.ok:
                receipt = self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
                assert receipt.grant_state == "revoked"
            else:
                with pytest.raises(AE.StoreRollbackError) as exc:
                    self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
                assert exc.value.code == expected.error_code
        else:
            not_after_dt = self.now_utc + datetime.timedelta(hours=1)
            not_after_str = _fmt_not_after(not_after_dt)
            if self.oracle.voided:
                with pytest.raises(AE.StoreRollbackError) as exc:
                    self.enforcer.issue_enrollment_nonce(
                        grant_id=grant_id,
                        mode="standing-approval",
                        covered_signers=[KEY_COVERED],
                        grant_class="ordinary",
                        developer_mode=False,
                        ceremony_level="ordinary",
                        not_after=not_after_str,
                        now_utc=self.now_utc,
                    )
                assert exc.value.code == "store_voided"
                return
            nonce = self.enforcer.issue_enrollment_nonce(
                grant_id=grant_id,
                mode="standing-approval",
                covered_signers=[KEY_COVERED],
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                not_after=not_after_str,
                now_utc=self.now_utc,
            )
            self.oracle.issue_enrollment_nonce(
                nonce=nonce,
                grant_id=grant_id,
                mode="standing-approval",
                covered_signers=[KEY_COVERED],
                grant_class="ordinary",
                developer_mode=False,
                ceremony_level="ordinary",
                hold_seconds=None,
                not_after_str=not_after_str,
                now_dt=self.now_utc,
                ttl_seconds=AE.DEFAULT_NONCE_TTL_SECONDS,
            )
            unsigned = {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": KEY_HOST,
                "signer": KEY_OWNER,
                "sig_alg": "ed25519",
                "grant_id": grant_id,
                "generation": 1,
                "grant_state": "active",
                "nonce": nonce,
                "mode": "standing-approval",
                "covered_signers": [KEY_COVERED],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": not_after_str,
            }
            raw = _sign_record(unsigned, SEED_OWNER)
            expected = self.oracle.process_enrollment(
                signer=KEY_OWNER,
                grant_id=grant_id,
                generation=1,
                grant_state="active",
                now_dt=self.now_utc,
                nonce=nonce,
                mode="standing-approval",
                covered_signers=[KEY_COVERED],
                grant_class="ordinary",
                developer_mode=False,
                not_after=not_after_dt,
                not_after_str=not_after_str,
                payload_bytes=AE.jcs_dumps(unsigned),
            )
            assert expected.ok
            receipt = self.enforcer.process_enrollment(raw, now_utc=self.now_utc)
            assert receipt.grant_state == "active"

    @precondition(lambda self: not self.oracle.voided)
    @rule()
    def take_store_snapshot(self) -> None:
        self._snap_seq += 1
        dst = self.snap_root / f"snap-{self._snap_seq}"
        shutil.copytree(self.store_dir, dst)
        self.saved_snapshots.append((self.oracle.store_generation, dst))

    @precondition(
        lambda self: (not self.oracle.voided)
        and any(gen < self.oracle.store_generation for gen, _ in self.saved_snapshots)
    )
    @rule()
    def restore_stale_snapshot_must_void(self) -> None:
        stale = [(g, p) for g, p in self.saved_snapshots if g < self.oracle.store_generation]
        _, snap_path = stale[0]
        anchor_before = self.anchor.read()
        assert anchor_before is not None

        shutil.rmtree(self.store_dir)
        shutil.copytree(snap_path, self.store_dir)

        # Read-only inspect detects rollback without mutating; mutating load voids fail-closed!
        with pytest.raises(AE.StoreRollbackError) as ro_exc:
            self.store.inspect_readonly(allow_voided=True)
        assert ro_exc.value.code == "store_missing_rollback"

        with pytest.raises(AE.StoreRollbackError) as exc:
            self.enforcer.issue_per_change_nonce(
                proposed_sha256="sha256:" + "12" * 32,
                ceremony_class="ordinary",
                now_utc=self.now_utc,
            )
        assert exc.value.code == "store_missing_rollback"
        self.oracle.record_fail_closed_void(anchor_gen=anchor_before.store_generation)

    @precondition(lambda self: not self.oracle.voided)
    @rule()
    def tamper_active_store_file_with_poison_must_void_cleanly(self) -> None:
        cur_path = self.store.current_store_path
        assert cur_path is not None
        anchor_before = self.anchor.read()
        assert anchor_before is not None

        tampered = json.loads(cur_path.read_text(encoding="utf-8"))
        tampered["last_seen_utc"] = "9999-12-31T23:59:59Z"
        tampered["approval_seq"] = AE.MAX_SAFE_INT
        tampered["persisted_rejects"]["sha256:" + "de" * 32] = {
            "recorded_utc": "2026-12-01T00:00:00Z",
            "refused": ["poison"],
            "signer": KEY_OWNER,
        }
        cur_path.write_bytes(AE.jcs_dumps(tampered))

        with pytest.raises(AE.StoreRollbackError) as exc:
            self.enforcer.issue_per_change_nonce(
                proposed_sha256="sha256:" + "34" * 32,
                ceremony_class="ordinary",
                now_utc=self.now_utc,
            )
        assert exc.value.code == "store_rollback_detected"
        self.oracle.record_fail_closed_void(anchor_gen=anchor_before.store_generation)

    @precondition(lambda self: self.oracle.voided)
    @rule()
    def recover_from_void(self) -> None:
        self.store.recover_after_store_loss(baseline_goal=self.baseline)
        self.oracle.recover_after_store_loss(baseline_sha256=self.baseline_sha)
        # Clear stale pre-recovery snapshots and reset historical trackers for the fresh epoch.
        self.oracle.tombstoned_ever.clear()
        self.oracle.consumed_nonces.clear()
        self.oracle.high_water_approval_seq = -1
        self.oracle.high_water_app_seq.clear()
        self.oracle.high_water_utc = None
        self.saved_snapshots.clear()

    @rule()
    def reload_from_disk(self) -> None:
        self.anchor = AE.FileRollbackAnchor(self.anchor_path)
        self.store = AE.ReplayStore(self.store_dir, KEY_HOST, anchor=self.anchor)
        self.enforcer = AE.ApprovalEnforcer(KEY_HOST, self.store)

    @invariant()
    def store_matches_oracle(self) -> None:
        snap = self.store.snapshot(allow_voided=True)
        self.oracle.assert_matches_store_snapshot(snap)
        # Poisoned fields MUST NEVER survive void or recovery!
        assert snap["approval_seq"] != AE.MAX_SAFE_INT
        assert snap["last_seen_utc"] != "9999-12-31T23:59:59Z"
        assert ("sha256:" + "de" * 32) not in snap["persisted_rejects"]


RollbackAndRecoveryStateMachine.TestCase.settings = settings(
    derandomize=True,
    database=None,
    deadline=None,
    max_examples=25,
    stateful_step_count=12,
)
TestRollbackAndRecoveryFSM = RollbackAndRecoveryStateMachine.TestCase


# ---------------------------------------------------------------------------
# Targeted deterministic boundary & parity tests + derandomization tripwire
# ---------------------------------------------------------------------------


def test_microsecond_expiry_boundary_is_strict_and_non_reversible() -> None:
    """Exact `not_after` timestamp is valid; `+1us` expires and durably advances `last_seen_utc`."""
    with tempfile.TemporaryDirectory(prefix="tendcf-fsm-exp-") as td:
        tmp = Path(td)
        baseline = _make_baseline_goal(schema_version=9)
        anchor = AE.InMemoryRollbackAnchor()
        store = AE.ReplayStore.provision(tmp / "store", KEY_HOST, anchor=anchor, baseline_goal=baseline)
        enf = AE.ApprovalEnforcer(KEY_HOST, store)

        exp_dt = T_BASE + datetime.timedelta(seconds=60)
        exp_str = _fmt_not_after(exp_dt)
        nonce = enf.issue_enrollment_nonce(
            grant_id="grant-exp",
            mode="standing-approval",
            covered_signers=[KEY_COVERED],
            grant_class="ordinary",
            developer_mode=False,
            ceremony_level="ordinary",
            not_after=exp_str,
            now_utc=T_BASE,
        )
        enr = _sign_record(
            {
                "schema_version": 9,
                "record_kind": "standing-enrollment",
                "host": KEY_HOST,
                "signer": KEY_OWNER,
                "sig_alg": "ed25519",
                "grant_id": "grant-exp",
                "generation": 1,
                "grant_state": "active",
                "nonce": nonce,
                "mode": "standing-approval",
                "covered_signers": [KEY_COVERED],
                "class": "ordinary",
                "developer_mode": False,
                "not_after": exp_str,
            },
            SEED_OWNER,
        )
        assert enf.process_enrollment(enr, now_utc=T_BASE).status == "accepted"

        # Exactly at `not_after`: still allowed!
        prop1, _, _ = _mutate_goal(baseline, change_kind="ordinary", rev=1)
        app1 = _sign_record(
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": KEY_HOST,
                "signer": KEY_COVERED,
                "sig_alg": "ed25519",
                "grant_id": "grant-exp",
                "generation": 1,
                "application_seq": 1,
                "enrollment_nonce": nonce,
                "baseline_sha256": AE.canonical_sha256(baseline),
                "proposed_sha256": AE.canonical_sha256(prop1),
                "ceremony_class": "ordinary",
            },
            SEED_COVERED,
        )
        res1 = enf.process_standing_application(app1, proposed_goal=prop1, now_utc=exp_dt)
        assert res1.decision == "applied"

        # One microsecond past `not_after`: expired, and `last_seen_utc` advances durably.
        past_1us = exp_dt + datetime.timedelta(microseconds=1)
        prop2, _, _ = _mutate_goal(prop1, change_kind="ordinary", rev=2)
        app2 = _sign_record(
            {
                "schema_version": 9,
                "record_kind": "standing-application",
                "host": KEY_HOST,
                "signer": KEY_COVERED,
                "sig_alg": "ed25519",
                "grant_id": "grant-exp",
                "generation": 1,
                "application_seq": 2,
                "enrollment_nonce": nonce,
                "baseline_sha256": AE.canonical_sha256(prop1),
                "proposed_sha256": AE.canonical_sha256(prop2),
                "ceremony_class": "ordinary",
            },
            SEED_COVERED,
        )
        with pytest.raises(AE.ScopeError) as exc_exp:
            enf.process_standing_application(app2, proposed_goal=prop2, now_utc=past_1us)
        assert exc_exp.value.code == "grant_expired"

        # Stepping the clock back to `exp_dt` MUST fail closed with ClockRollbackError!
        with pytest.raises(AE.ClockRollbackError) as exc_rb:
            enf.process_standing_application(app2, proposed_goal=prop2, now_utc=exp_dt)
        assert exc_rb.value.code == "utc_clock_rollback"
        assert store.snapshot()["grants"]["grant-exp"]["application_seq_mark"] == 1


def test_v11_privileged_per_change_accept_requires_matching_briefing_sha256() -> None:
    """Schema v11 privileged per-change accept fails closed without matching `briefing_sha256` (O-2)."""
    with tempfile.TemporaryDirectory(prefix="tendcf-fsm-v11-") as td:
        tmp = Path(td)
        baseline = _make_baseline_goal(schema_version=11)
        anchor = AE.InMemoryRollbackAnchor()
        store = AE.ReplayStore.provision(tmp / "store", KEY_HOST, anchor=anchor, baseline_goal=baseline)
        enf = AE.ApprovalEnforcer(KEY_HOST, store)

        proposed, _, _ = _mutate_goal(baseline, change_kind="carved-out-policy-tree", rev=1)
        prop_sha = AE.canonical_sha256(proposed)
        briefing_sha = "sha256:" + "ab" * 32
        wrong_briefing_sha = "sha256:" + "cd" * 32

        nonce = enf.issue_per_change_nonce(
            proposed_sha256=prop_sha,
            ceremony_class="privileged",
            now_utc=T_BASE,
        )
        base_rec = {
            "schema_version": 11,
            "record_kind": "per-change",
            "host": KEY_HOST,
            "signer": KEY_OWNER,
            "sig_alg": "ed25519",
            "baseline_sha256": AE.canonical_sha256(baseline),
            "proposed_sha256": prop_sha,
            "nonce": nonce,
            "approval_seq": 0,
            "verdict": "accept",
            "ceremony_class": "privileged",
        }

        # Missing briefing_sha256 fails shape validation with zero store mutation.
        snap_before = store.snapshot()
        with pytest.raises(AE.MalformedRecordError) as exc_missing:
            enf.process_per_change(
                _sign_record(base_rec, SEED_OWNER),
                proposed_goal=proposed,
                now_utc=T_BASE,
                expected_briefing_sha256=briefing_sha,
            )
        assert exc_missing.value.code == "missing_briefing_sha256"
        assert store.snapshot() == snap_before

        # Wrong briefing_sha256 fails closed without consuming nonce or advancing approval_seq.
        with pytest.raises(AE.ScopeError) as exc_mismatch:
            enf.process_per_change(
                _sign_record({**base_rec, "briefing_sha256": wrong_briefing_sha}, SEED_OWNER),
                proposed_goal=proposed,
                now_utc=T_BASE,
                expected_briefing_sha256=briefing_sha,
            )
        assert exc_mismatch.value.code == "briefing_sha256_mismatch"
        assert store.snapshot() == snap_before

        # Matching briefing_sha256 succeeds and advances approval_seq monotonically.
        res = enf.process_per_change(
            _sign_record({**base_rec, "briefing_sha256": briefing_sha}, SEED_OWNER),
            proposed_goal=proposed,
            now_utc=T_BASE,
            expected_briefing_sha256=briefing_sha,
        )
        assert res.decision == "applied"
        assert res.approval_seq == 0
        assert store.snapshot()["approval_seq"] == 0


def test_rolled_back_or_corrupt_anchor_refuses_and_colocated_anchor_is_rejected() -> None:
    """Co-located FileRollbackAnchor is refused; rolled-back or corrupt anchors fail closed."""
    with tempfile.TemporaryDirectory(prefix="tendcf-fsm-anchor-") as td:
        tmp = Path(td)
        baseline = _make_baseline_goal(schema_version=9)

        # 1. Co-located FileRollbackAnchor inside store_dir is refused at construction.
        with pytest.raises(ValueError):
            AE.ReplayStore(
                tmp / "same-dir",
                KEY_HOST,
                anchor=AE.FileRollbackAnchor(tmp / "same-dir" / "hw.anchor"),
            )

        # 2. Rolling back an InMemoryRollbackAnchor to a stale generation fails closed and voids.
        mem_anchor = AE.InMemoryRollbackAnchor()
        mem_store = AE.ReplayStore.provision(tmp / "mem-store", KEY_HOST, anchor=mem_anchor, baseline_goal=baseline)
        mem_enf = AE.ApprovalEnforcer(KEY_HOST, mem_store)
        stale_anchor_state = mem_anchor.read()
        assert stale_anchor_state is not None
        mem_enf.issue_per_change_nonce(
            proposed_sha256="sha256:" + "11" * 32,
            ceremony_class="ordinary",
            now_utc=T_BASE,
        )
        # Rewind anchor to stale generation 0 while store already cleaned up v0 -> fails closed!
        mem_anchor.write(stale_anchor_state)
        with pytest.raises(AE.StoreRollbackError) as exc_mem:
            mem_store.snapshot(allow_voided=False)
        assert exc_mem.value.code == "store_missing_rollback"
        with pytest.raises(AE.StoreRollbackError) as exc_void:
            mem_store.snapshot(allow_voided=False)
        assert exc_void.value.code == "store_voided"

        # 3. Corrupting a FileRollbackAnchor file fails closed on reload without silently re-provisioning.
        fs_anchor_path = tmp / "fs-anchor" / "hw.anchor"
        fs_store_dir = tmp / "fs-store"
        fs_store = AE.ReplayStore.provision(
            fs_store_dir,
            KEY_HOST,
            anchor=AE.FileRollbackAnchor(fs_anchor_path),
            baseline_goal=baseline,
        )
        assert fs_store.snapshot()["store_generation"] == 0
        fs_anchor_path.write_text("{corrupt-anchor-json", encoding="utf-8")
        reloaded = AE.ReplayStore(fs_store_dir, KEY_HOST, anchor=AE.FileRollbackAnchor(fs_anchor_path))
        with pytest.raises(AE.StoreRollbackError):
            reloaded.snapshot(allow_voided=True)


def test_parked_application_follows_updated_precedence_and_still_prevents_replay_once_consumed() -> None:
    """A parked wait-for-user application did not consume application_seq, so revoking
    the wait-for-user grant lets redelivery follow updated precedence once, after which
    a further replay is refused."""
    m = ApprovalLifecycleStateMachine()
    try:
        m.enroll_standing_grant(
            grant_id="g-0",
            mode="standing-approval",
            grant_class="ordinary",
            developer_mode=False,
            signer_choice="covered1",
            hold_seconds=60,
            expiry_delta_s=600,
            gen_delta=1,
            owner_key=KEY_OWNER,
            use_insufficient_ceremony=False,
        )
        m.enroll_standing_grant(
            grant_id="g-1",
            mode="wait-for-user",
            grant_class="ordinary",
            developer_mode=False,
            signer_choice="covered1",
            hold_seconds=60,
            expiry_delta_s=600,
            gen_delta=1,
            owner_key=KEY_OWNER,
            use_insufficient_ceremony=False,
        )
        # Apply against g-0 while g-1 (wait-for-user) dominates -> parked without consuming seq.
        m.standing_application(
            grant_id="g-0",
            change_kind="ordinary",
            signer=KEY_COVERED,
            seq_mode="next",
            tamper_mode="none",
            display_confirmed=False,
            target_persisted_reject=False,
        )
        assert len(m.captured_applications) == 1
        assert m.captured_applications[0].consumed is False
        assert m.enforcer.actuation_count == 0

        # Replay while g-1 is still active -> still parked, still not consumed.
        m.replay_captured_standing_application(0)
        assert m.captured_applications[0].consumed is False
        assert m.enforcer.actuation_count == 0

        # Revoke g-1 (wait-for-user), then redeliver the previously parked application -> applies once.
        m.revoke_grant(grant_id="g-1", generation=2, signer=KEY_OWNER)
        m.replay_captured_standing_application(0)
        assert m.captured_applications[0].consumed is True
        assert m.enforcer.actuation_count == 1

        # Replaying again after consumption must fail replay protection without actuating.
        m.replay_captured_standing_application(0)
        assert m.enforcer.actuation_count == 1
    finally:
        m.teardown()


def test_every_state_machine_here_is_derandomized_without_database_or_deadline() -> None:
    """Tripwire matching `test_v11_jcs_r1_properties.py`: pinned, deterministic CI execution."""
    machines = [ApprovalLifecycleStateMachine, RollbackAndRecoveryStateMachine]
    for cls in machines:
        cfg = cls.TestCase.settings
        assert cfg.derandomize is True, cls.__name__
        assert cfg.database is None, cls.__name__
        assert cfg.deadline is None, cls.__name__
        assert cfg.max_examples >= 25, cls.__name__
        assert cfg.stateful_step_count >= 12, cls.__name__
