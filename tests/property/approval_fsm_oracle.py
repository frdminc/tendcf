"""Independent pure-stdlib reference oracle for the tendcf approval sequence FSM.

Written directly from the tendcf approval specification
(`docs/agents/android-shizukutendcf.md`, issue #76 rulings, and
`schema/approval-record.schema.json`), without importing `tools/approval_enforce.py`.

Maintains an independent lightweight state model of:
  - monotonic per-host watermarks (`approval_seq`, `last_seen_utc`, `store_generation`)
  - standing grants (active generations, Option B canonical payload equality,
    monotonic `application_seq_mark`, terminal revocation tombstones)
  - device-issued ceremony nonces (binding scope, TTL deadlines, single-use
    consumption permanence)
  - pending hold windows (display confirmation, monotonic timer, boot-epoch
    continuity, re-evaluation precedence)
  - persisted DC-2 owner rejects (win over all standing grants/holds; cleared
    only by a later owner per-change accept of the same `proposed_sha256`)
  - fail-closed voiding and clean owner recovery after store/anchor rollback

Pure stdlib, zero `hypothesis` imports: imported by file path from
`tests/property/test_approval_sequence_fsm.py`.
"""

from __future__ import annotations

import copy
import dataclasses
import datetime
import hmac
from typing import Any

MODE_RESTRICTIVENESS: dict[str, int] = {
    "standing-approval": 1,
    "hold-window": 2,
    "wait-for-user": 3,
    "standing-refusal": 4,
}
CEREMONY_RANK: dict[str, int] = {
    "ordinary": 1,
    "privileged": 2,
    "baseline": 3,
}


def format_utc(dt: datetime.datetime) -> str:
    """Format an aware UTC datetime matching the store's canonical representation."""
    utc = dt.astimezone(datetime.timezone.utc)
    if utc.microsecond:
        return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclasses.dataclass
class OracleGrant:
    grant_id: str
    generation: int
    grant_state: str  # "active" | "revoked"
    tombstoned: bool
    mode: str | None = None
    covered_signers: tuple[str, ...] = ()
    grant_class: str | None = None
    developer_mode: bool = False
    hold_seconds: int | None = None
    not_after: datetime.datetime | None = None
    not_after_str: str | None = None
    enrollment_nonce: str | None = None
    active_payload_bytes: bytes | None = None
    application_seq_mark: int = 0


@dataclasses.dataclass
class OracleNonce:
    nonce: str
    record_kind: str  # "standing-enrollment" | "per-change"
    host: str
    issued_at: datetime.datetime
    expires_at: datetime.datetime
    # standing-enrollment scope
    grant_id: str | None = None
    mode: str | None = None
    covered_signers: tuple[str, ...] = ()
    grant_class: str | None = None
    developer_mode: bool = False
    hold_seconds: int | None = None
    not_after_str: str | None = None
    ceremony_level: str | None = None
    # per-change scope
    proposed_sha256: str | None = None
    ceremony_class: str | None = None


@dataclasses.dataclass
class OracleHold:
    hold_id: str
    grant_id: str
    generation: int
    enrollment_nonce: str
    signer: str
    ceremony_class: str
    baseline_sha256: str
    proposed_sha256: str
    hold_seconds: int
    application_seq: int
    displayed: bool = False
    first_shown_mono: float | None = None
    boot_epoch: str | None = None


@dataclasses.dataclass(frozen=True)
class OracleOutcome:
    ok: bool
    decision: str | None = None  # "accepted" | "applied" | "held" | "parked" | "rejected" | "withdrawn"
    error_code: str | None = None
    zero_write: bool = False
    effective_mode: str | None = None
    hold_seconds: int | None = None
    hold_id: str | None = None
    approval_seq: int | None = None
    cancelled_holds: tuple[str, ...] = ()


class ApprovalSequenceOracle:
    """Independent reference state machine for a single host's approval store."""

    def __init__(
        self,
        *,
        host: str,
        owner_keys: set[str] | frozenset[str],
        covered_signer_keys: set[str] | frozenset[str],
        initial_baseline_sha256: str,
    ) -> None:
        self.host = host
        self.owner_keys: frozenset[str] = frozenset(owner_keys)
        self.covered_signer_keys: frozenset[str] = frozenset(covered_signer_keys)

        self.applied_baseline_sha256: str = initial_baseline_sha256
        self.store_generation: int = 0
        self.approval_seq_hwm: int = -1
        self.last_seen_utc: datetime.datetime | None = None
        self.voided: bool = False

        self.grants: dict[str, OracleGrant] = {}
        self.outstanding_nonces: dict[str, OracleNonce] = {}
        self.pending_holds: dict[str, OracleHold] = {}
        self.persisted_rejects: set[str] = set()

        # Historical invariant trackers (never reset on normal transitions/restarts).
        self.tombstoned_ever: set[str] = set()
        self.consumed_nonces: set[str] = set()
        self.high_water_approval_seq: int = -1
        self.high_water_app_seq: dict[str, int] = {}
        self.high_water_utc: datetime.datetime | None = None
        self.write_count: int = 0
        self.nonce_consume_count: int = 0
        self.actuation_count: int = 0

    def clone(self) -> "ApprovalSequenceOracle":
        return copy.deepcopy(self)

    # ------------------------------------------------------------------
    # Internal clock & precedence helpers
    # ------------------------------------------------------------------

    def _is_clock_rollback(self, now_dt: datetime.datetime) -> bool:
        return self.last_seen_utc is not None and now_dt < self.last_seen_utc

    def _advance_utc(self, now_dt: datetime.datetime) -> None:
        assert not self._is_clock_rollback(now_dt), (now_dt, self.last_seen_utc)
        self.last_seen_utc = now_dt
        if self.high_water_utc is None or now_dt > self.high_water_utc:
            self.high_water_utc = now_dt

    def _commit(self, *, count_write: bool = True) -> None:
        self.store_generation += 1
        if count_write:
            self.write_count += 1

    @staticmethod
    def _is_expired(not_after: datetime.datetime | None, now_dt: datetime.datetime) -> bool:
        return not_after is not None and now_dt > not_after

    def _prune_expired_nonces(self, now_dt: datetime.datetime) -> None:
        expired = [k for k, v in self.outstanding_nonces.items() if now_dt > v.expires_at]
        for k in expired:
            del self.outstanding_nonces[k]

    def _resolve_covering_precedence(
        self,
        *,
        signer: str,
        derived_class: str,
        now_dt: datetime.datetime,
    ) -> tuple[str | None, int | None, bool]:
        winning_mode: str | None = None
        winning_rank = 0
        longest_hold: int | None = None
        observed_expired = False

        for grant in self.grants.values():
            if grant.grant_state != "active" or grant.tombstoned:
                continue
            if self._is_expired(grant.not_after, now_dt):
                observed_expired = True
                continue
            if grant.grant_class != derived_class:
                continue
            if signer not in grant.covered_signers:
                continue
            mode = grant.mode
            if mode not in MODE_RESTRICTIVENESS:
                continue
            if not grant.developer_mode and mode in ("standing-approval", "hold-window"):
                if signer not in self.covered_signer_keys:
                    continue
            rank = MODE_RESTRICTIVENESS[mode]
            if rank > winning_rank:
                winning_rank = rank
                winning_mode = mode
                longest_hold = grant.hold_seconds if mode == "hold-window" else None
            elif rank == winning_rank and mode == "hold-window":
                hs = grant.hold_seconds
                if longest_hold is None or (hs is not None and hs > longest_hold):
                    longest_hold = hs

        return winning_mode, longest_hold, observed_expired

    def _record_observed_expiry(self, now_dt: datetime.datetime) -> None:
        self._advance_utc(now_dt)
        self._commit()

    # ------------------------------------------------------------------
    # Nonce issuance
    # ------------------------------------------------------------------

    def issue_enrollment_nonce(
        self,
        *,
        nonce: str,
        grant_id: str,
        mode: str,
        covered_signers: list[str],
        grant_class: str,
        developer_mode: bool,
        ceremony_level: str,
        hold_seconds: int | None,
        not_after_str: str | None,
        now_dt: datetime.datetime,
        ttl_seconds: int,
    ) -> OracleOutcome:
        if self.voided:
            return OracleOutcome(ok=False, error_code="store_voided", zero_write=True)
        if self._is_clock_rollback(now_dt):
            return OracleOutcome(ok=False, error_code="utc_clock_rollback", zero_write=True)
        self._prune_expired_nonces(now_dt)
        self._advance_utc(now_dt)
        self.outstanding_nonces[nonce] = OracleNonce(
            nonce=nonce,
            record_kind="standing-enrollment",
            host=self.host,
            issued_at=now_dt,
            expires_at=now_dt + datetime.timedelta(seconds=ttl_seconds),
            grant_id=grant_id,
            mode=mode,
            covered_signers=tuple(covered_signers),
            grant_class=grant_class,
            developer_mode=developer_mode,
            hold_seconds=hold_seconds,
            not_after_str=not_after_str,
            ceremony_level=ceremony_level,
        )
        self._commit()
        return OracleOutcome(ok=True, decision="issued")

    def issue_per_change_nonce(
        self,
        *,
        nonce: str,
        proposed_sha256: str,
        ceremony_class: str,
        now_dt: datetime.datetime,
        ttl_seconds: int,
    ) -> OracleOutcome:
        if self.voided:
            return OracleOutcome(ok=False, error_code="store_voided", zero_write=True)
        if self._is_clock_rollback(now_dt):
            return OracleOutcome(ok=False, error_code="utc_clock_rollback", zero_write=True)
        self._prune_expired_nonces(now_dt)
        self._advance_utc(now_dt)
        self.outstanding_nonces[nonce] = OracleNonce(
            nonce=nonce,
            record_kind="per-change",
            host=self.host,
            issued_at=now_dt,
            expires_at=now_dt + datetime.timedelta(seconds=ttl_seconds),
            proposed_sha256=proposed_sha256,
            ceremony_class=ceremony_class,
        )
        self._commit()
        return OracleOutcome(ok=True, decision="issued")

    # ------------------------------------------------------------------
    # Enrollment & terminal revocation
    # ------------------------------------------------------------------

    def process_enrollment(
        self,
        *,
        signer: str,
        grant_id: str,
        generation: int,
        grant_state: str,
        now_dt: datetime.datetime,
        nonce: str | None = None,
        mode: str | None = None,
        covered_signers: list[str] | None = None,
        grant_class: str | None = None,
        developer_mode: bool = False,
        hold_seconds: int | None = None,
        not_after: datetime.datetime | None = None,
        not_after_str: str | None = None,
        payload_bytes: bytes | None = None,
    ) -> OracleOutcome:
        if signer == self.host:
            return OracleOutcome(ok=False, error_code="host_key_as_signer", zero_write=True)
        if self.voided:
            return OracleOutcome(ok=False, error_code="store_voided", zero_write=True)
        if self._is_clock_rollback(now_dt):
            return OracleOutcome(ok=False, error_code="utc_clock_rollback", zero_write=True)
        if signer not in self.owner_keys:
            return OracleOutcome(ok=False, error_code="signer_not_owner", zero_write=True)

        existing = self.grants.get(grant_id)

        if grant_state == "revoked":
            prev_mark = existing.application_seq_mark if existing else 0
            prev_gen = existing.generation if existing else 0
            self.grants[grant_id] = OracleGrant(
                grant_id=grant_id,
                generation=max(prev_gen, generation),
                grant_state="revoked",
                tombstoned=True,
                application_seq_mark=prev_mark,
            )
            self.tombstoned_ever.add(grant_id)
            for h in [ph for ph, hold in self.pending_holds.items() if hold.grant_id == grant_id]:
                del self.pending_holds[h]
            self._advance_utc(now_dt)
            self._commit()
            return OracleOutcome(ok=True, decision="accepted")

        # Active enrollment: expiry is observed and persisted BEFORE tombstone / Option B.
        if self._is_expired(not_after, now_dt):
            self._record_observed_expiry(now_dt)
            return OracleOutcome(ok=False, error_code="enrollment_expired")

        # Terminal tombstone refuses any active enrollment forever.
        if existing is not None and (existing.tombstoned or existing.grant_state == "revoked"):
            return OracleOutcome(ok=False, error_code="grant_tombstoned", zero_write=True)

        # Option B zero-write identical redelivery vs equivocation at equal generation.
        if existing is not None and generation == existing.generation:
            if (
                existing.grant_state == "active"
                and existing.active_payload_bytes is not None
                and payload_bytes is not None
                and hmac.compare_digest(payload_bytes, existing.active_payload_bytes)
            ):
                return OracleOutcome(ok=True, decision="accepted", zero_write=True)
            return OracleOutcome(ok=False, error_code="enrollment_equivocation", zero_write=True)

        if existing is not None and generation < existing.generation:
            return OracleOutcome(ok=False, error_code="stale_generation", zero_write=True)

        cs_list = list(covered_signers or ())
        for cs in cs_list:
            if cs == self.host:
                return OracleOutcome(ok=False, error_code="host_key_in_covered_signers", zero_write=True)
            if cs in self.owner_keys:
                return OracleOutcome(ok=False, error_code="owner_in_covered_signers", zero_write=True)
            if not developer_mode and cs not in self.covered_signer_keys:
                return OracleOutcome(ok=False, error_code="untrusted_covered_signer", zero_write=True)

        assert nonce is not None
        bound = self.outstanding_nonces.get(nonce)
        if bound is None:
            return OracleOutcome(ok=False, error_code="unknown_or_consumed_nonce", zero_write=True)
        if now_dt > bound.expires_at:
            del self.outstanding_nonces[nonce]
            self._advance_utc(now_dt)
            self._commit()
            return OracleOutcome(ok=False, error_code="nonce_expired")
        if bound.record_kind != "standing-enrollment" or bound.host != self.host:
            return OracleOutcome(ok=False, error_code="nonce_scope_mismatch", zero_write=True)
        if (
            bound.grant_id != grant_id
            or bound.mode != mode
            or bound.covered_signers != tuple(cs_list)
            or bound.grant_class != grant_class
            or bound.developer_mode != developer_mode
            or bound.hold_seconds != hold_seconds
            or bound.not_after_str != not_after_str
        ):
            return OracleOutcome(ok=False, error_code="nonce_scope_mismatch", zero_write=True)

        assert grant_class is not None
        req_rank = max(CEREMONY_RANK[grant_class], CEREMONY_RANK["privileged"] if developer_mode else 0)
        if bound.ceremony_level not in CEREMONY_RANK or CEREMONY_RANK[bound.ceremony_level] < req_rank:
            return OracleOutcome(ok=False, error_code="insufficient_ceremony_level", zero_write=True)

        # Atomic install: consume nonce once, preserve application_seq_mark, prune old holds for grant_id.
        del self.outstanding_nonces[nonce]
        self.consumed_nonces.add(nonce)
        prev_mark = existing.application_seq_mark if existing else 0
        for h in [ph for ph, hold in self.pending_holds.items() if hold.grant_id == grant_id]:
            del self.pending_holds[h]

        self.grants[grant_id] = OracleGrant(
            grant_id=grant_id,
            generation=generation,
            grant_state="active",
            tombstoned=False,
            mode=mode,
            covered_signers=tuple(cs_list),
            grant_class=grant_class,
            developer_mode=developer_mode,
            hold_seconds=hold_seconds,
            not_after=not_after,
            not_after_str=not_after_str,
            enrollment_nonce=nonce,
            active_payload_bytes=payload_bytes,
            application_seq_mark=prev_mark,
        )
        self._advance_utc(now_dt)
        self._commit()
        self.nonce_consume_count += 1
        return OracleOutcome(ok=True, decision="accepted")

    # ------------------------------------------------------------------
    # Standing application, hold display confirm, hold completion
    # ------------------------------------------------------------------

    def process_standing_application(
        self,
        *,
        signer: str,
        grant_id: str,
        generation: int,
        application_seq: int,
        enrollment_nonce: str,
        baseline_sha256: str,
        proposed_sha256: str,
        asserted_class: str,
        derived_class: str,
        carved_out: bool,
        now_dt: datetime.datetime,
        mixed_class: bool = False,
        display_confirmed: bool = False,
        now_mono: float | None = None,
        boot_epoch: str | None = None,
    ) -> OracleOutcome:
        if signer == self.host:
            return OracleOutcome(ok=False, error_code="host_key_as_signer", zero_write=True)
        if self.voided:
            return OracleOutcome(ok=False, error_code="store_voided", zero_write=True)
        if self._is_clock_rollback(now_dt):
            return OracleOutcome(ok=False, error_code="utc_clock_rollback", zero_write=True)
        if baseline_sha256 != self.applied_baseline_sha256:
            return OracleOutcome(ok=False, error_code="baseline_sha256_mismatch", zero_write=True)
        if carved_out:
            return OracleOutcome(ok=False, error_code="carve_out_device_trust", zero_write=True)
        if mixed_class:
            return OracleOutcome(ok=False, error_code="mixed_class_application", zero_write=True)
        if asserted_class != derived_class:
            return OracleOutcome(ok=False, error_code="ceremony_class_mismatch", zero_write=True)
        if signer in self.owner_keys:
            return OracleOutcome(ok=False, error_code="owner_cannot_sign_application", zero_write=True)
        if proposed_sha256 in self.persisted_rejects:
            return OracleOutcome(ok=False, error_code="persisted_reject_active", zero_write=True)

        grant = self.grants.get(grant_id)
        if grant is None:
            return OracleOutcome(ok=False, error_code="unknown_grant", zero_write=True)
        if grant.tombstoned or grant.grant_state != "active":
            return OracleOutcome(ok=False, error_code="grant_revoked", zero_write=True)
        if generation != grant.generation:
            return OracleOutcome(ok=False, error_code="generation_mismatch", zero_write=True)
        if grant.enrollment_nonce != enrollment_nonce:
            return OracleOutcome(ok=False, error_code="enrollment_nonce_mismatch", zero_write=True)
        if self._is_expired(grant.not_after, now_dt):
            self._record_observed_expiry(now_dt)
            return OracleOutcome(ok=False, error_code="grant_expired")
        if grant.grant_class != derived_class:
            return OracleOutcome(ok=False, error_code="grant_class_mismatch", zero_write=True)
        if signer not in grant.covered_signers:
            return OracleOutcome(ok=False, error_code="signer_not_covered", zero_write=True)
        if not grant.developer_mode and signer not in self.covered_signer_keys:
            return OracleOutcome(ok=False, error_code="signer_not_covered_signer_role", zero_write=True)

        effective_mode, effective_hold_seconds, observed_expired = self._resolve_covering_precedence(
            signer=signer,
            derived_class=derived_class,
            now_dt=now_dt,
        )
        if effective_mode is None:
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(ok=False, error_code="no_covering_grant", zero_write=not observed_expired)

        if effective_mode == "standing-refusal":
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(ok=False, error_code="standing_refusal", zero_write=not observed_expired)

        if effective_mode == "hold-window" and proposed_sha256 in self.pending_holds:
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(
                ok=False, error_code="duplicate_pending_hold", zero_write=not observed_expired
            )

        if application_seq <= grant.application_seq_mark:
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(
                ok=False, error_code="stale_application_seq", zero_write=not observed_expired
            )

        if effective_mode == "wait-for-user":
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(
                ok=True,
                decision="parked",
                effective_mode="wait-for-user",
                zero_write=not observed_expired,
            )

        # Persist application_seq_mark BEFORE hold or actuation.
        grant.application_seq_mark = application_seq
        prev_hwm = self.high_water_app_seq.get(grant_id, 0)
        assert application_seq > prev_hwm
        self.high_water_app_seq[grant_id] = application_seq
        self._advance_utc(now_dt)

        if effective_mode == "hold-window":
            assert effective_hold_seconds is not None
            hold_id = f"{grant_id}:{generation}:{application_seq}"
            self.pending_holds[proposed_sha256] = OracleHold(
                hold_id=hold_id,
                grant_id=grant_id,
                generation=generation,
                enrollment_nonce=enrollment_nonce,
                signer=signer,
                ceremony_class=derived_class,
                baseline_sha256=baseline_sha256,
                proposed_sha256=proposed_sha256,
                hold_seconds=effective_hold_seconds,
                application_seq=application_seq,
                displayed=bool(display_confirmed),
                first_shown_mono=float(now_mono) if display_confirmed and now_mono is not None else None,
                boot_epoch=boot_epoch if display_confirmed else None,
            )
            self._commit()
            return OracleOutcome(
                ok=True,
                decision="held",
                effective_mode="hold-window",
                hold_seconds=effective_hold_seconds,
                hold_id=hold_id,
            )

        # standing-approval: Phase A commit (reservation + pending_actuation) + Phase C commit (baseline publish).
        self._commit()
        self.applied_baseline_sha256 = proposed_sha256
        self.pending_holds.pop(proposed_sha256, None)
        self._commit()
        self.actuation_count += 1
        return OracleOutcome(ok=True, decision="applied", effective_mode="standing-approval")

    def confirm_hold_displayed(
        self,
        proposed_sha256: str,
        *,
        now_mono: float,
        boot_epoch: str,
    ) -> OracleOutcome:
        if self.voided:
            return OracleOutcome(ok=False, error_code="store_voided", zero_write=True)
        hold = self.pending_holds.get(proposed_sha256)
        if hold is None:
            return OracleOutcome(ok=False, error_code="no_pending_hold", zero_write=True)
        if hold.displayed and hold.boot_epoch == boot_epoch:
            return OracleOutcome(ok=False, error_code="hold_already_displayed", zero_write=True)
        hold.displayed = True
        hold.first_shown_mono = float(now_mono)
        hold.boot_epoch = boot_epoch
        self._commit()
        return OracleOutcome(ok=True, decision="displayed", hold_id=hold.hold_id)

    def complete_hold_window(
        self,
        proposed_sha256: str,
        *,
        now_dt: datetime.datetime,
        now_mono: float,
        boot_epoch: str,
    ) -> OracleOutcome:
        if self.voided:
            return OracleOutcome(ok=False, error_code="store_voided", zero_write=True)
        if self._is_clock_rollback(now_dt):
            return OracleOutcome(ok=False, error_code="utc_clock_rollback", zero_write=True)
        hold = self.pending_holds.get(proposed_sha256)
        if hold is None:
            return OracleOutcome(ok=False, error_code="no_pending_hold", zero_write=True)

        def prune_dead_hold() -> None:
            self.pending_holds.pop(proposed_sha256, None)
            self._advance_utc(now_dt)
            self._commit()

        if not hold.displayed or hold.first_shown_mono is None or hold.boot_epoch is None:
            return OracleOutcome(ok=False, error_code="hold_display_unconfirmed", zero_write=True)
        if hold.boot_epoch != boot_epoch:
            hold.displayed = False
            hold.first_shown_mono = None
            hold.boot_epoch = None
            self._advance_utc(now_dt)
            self._commit()
            return OracleOutcome(ok=False, error_code="monotonic_boot_epoch_mismatch")
        if now_mono < hold.first_shown_mono:
            return OracleOutcome(ok=False, error_code="monotonic_clock_rollback", zero_write=True)
        if proposed_sha256 in self.persisted_rejects:
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="persisted_reject_active")
        if hold.baseline_sha256 != self.applied_baseline_sha256:
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="baseline_changed_during_hold")

        grant = self.grants.get(hold.grant_id)
        if grant is None or grant.tombstoned or grant.grant_state != "active":
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="grant_inactive_at_hold_apply")
        if grant.generation != hold.generation:
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="generation_changed_during_hold")
        if grant.enrollment_nonce != hold.enrollment_nonce:
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="enrollment_nonce_changed_during_hold")
        if self._is_expired(grant.not_after, now_dt):
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="grant_expired_at_hold_apply")
        if hold.signer in self.owner_keys:
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="owner_cannot_sign_application")
        if hold.signer not in grant.covered_signers:
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="signer_removed_from_grant")
        if not grant.developer_mode and hold.signer not in self.covered_signer_keys:
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="signer_role_revoked_during_hold")

        effective_mode, effective_hold_seconds, observed_expired = self._resolve_covering_precedence(
            signer=hold.signer,
            derived_class=hold.ceremony_class,
            now_dt=now_dt,
        )
        if effective_mode is None:
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(ok=False, error_code="no_covering_grant", zero_write=not observed_expired)
        if effective_mode == "standing-refusal":
            prune_dead_hold()
            return OracleOutcome(ok=False, error_code="standing_refusal_at_hold_apply")
        if effective_mode == "wait-for-user":
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(
                ok=True,
                decision="parked",
                effective_mode="wait-for-user",
                zero_write=not observed_expired,
            )

        required_hold = max(hold.hold_seconds, effective_hold_seconds or 0)
        elapsed = now_mono - hold.first_shown_mono
        if not (elapsed >= required_hold):
            if observed_expired:
                self._record_observed_expiry(now_dt)
            return OracleOutcome(
                ok=False, error_code="hold_window_not_elapsed", zero_write=not observed_expired
            )

        # Phase A commit + Phase C baseline publish commit.
        del self.pending_holds[proposed_sha256]
        self._advance_utc(now_dt)
        self._commit()
        self.applied_baseline_sha256 = proposed_sha256
        self._commit()
        self.actuation_count += 1
        return OracleOutcome(
            ok=True,
            decision="applied",
            effective_mode="hold-window",
            hold_seconds=required_hold,
            hold_id=hold.hold_id,
        )

    # ------------------------------------------------------------------
    # Per-change owner verdict (accept / reject / withdraw)
    # ------------------------------------------------------------------

    def process_per_change(
        self,
        *,
        signer: str,
        verdict: str,
        baseline_sha256: str,
        proposed_sha256: str,
        nonce: str,
        approval_seq: int,
        asserted_class: str,
        derived_class: str,
        now_dt: datetime.datetime,
    ) -> OracleOutcome:
        if signer == self.host:
            return OracleOutcome(ok=False, error_code="host_key_as_signer", zero_write=True)
        if self.voided:
            return OracleOutcome(ok=False, error_code="store_voided", zero_write=True)
        if self._is_clock_rollback(now_dt):
            return OracleOutcome(ok=False, error_code="utc_clock_rollback", zero_write=True)
        if signer not in self.owner_keys:
            return OracleOutcome(ok=False, error_code="signer_not_owner", zero_write=True)

        # Narrow Item 18 hold-window override reject: bypasses nonce & approval_seq!
        if verdict == "reject" and proposed_sha256 in self.pending_holds:
            hold = self.pending_holds.pop(proposed_sha256)
            self.persisted_rejects.add(proposed_sha256)
            self._advance_utc(now_dt)
            self._commit()
            return OracleOutcome(
                ok=True,
                decision="rejected",
                approval_seq=None,
                cancelled_holds=(hold.hold_id,),
            )

        if baseline_sha256 != self.applied_baseline_sha256:
            return OracleOutcome(ok=False, error_code="baseline_sha256_mismatch", zero_write=True)
        if asserted_class != derived_class:
            return OracleOutcome(ok=False, error_code="ceremony_class_mismatch", zero_write=True)

        bound = self.outstanding_nonces.get(nonce)
        if bound is None:
            return OracleOutcome(ok=False, error_code="unknown_or_consumed_nonce", zero_write=True)
        if now_dt > bound.expires_at:
            del self.outstanding_nonces[nonce]
            self._advance_utc(now_dt)
            self._commit()
            return OracleOutcome(ok=False, error_code="nonce_expired")
        if (
            bound.record_kind != "per-change"
            or bound.host != self.host
            or bound.proposed_sha256 != proposed_sha256
            or bound.ceremony_class != derived_class
        ):
            return OracleOutcome(ok=False, error_code="nonce_scope_mismatch", zero_write=True)

        if approval_seq <= self.approval_seq_hwm:
            return OracleOutcome(ok=False, error_code="stale_approval_seq", zero_write=True)

        # Consume nonce and advance approval_seq monotonically.
        del self.outstanding_nonces[nonce]
        self.consumed_nonces.add(nonce)
        self.approval_seq_hwm = approval_seq
        assert approval_seq > self.high_water_approval_seq
        self.high_water_approval_seq = approval_seq

        cancelled: list[str] = []
        if verdict == "reject":
            if proposed_sha256 in self.pending_holds:
                cancelled.append(self.pending_holds.pop(proposed_sha256).hold_id)
            self.persisted_rejects.add(proposed_sha256)
            self._advance_utc(now_dt)
            self._commit()
            self.nonce_consume_count += 1
            return OracleOutcome(
                ok=True,
                decision="rejected",
                approval_seq=approval_seq,
                cancelled_holds=tuple(cancelled),
            )

        if verdict == "withdraw":
            self._advance_utc(now_dt)
            self._commit()
            self.nonce_consume_count += 1
            return OracleOutcome(
                ok=True,
                decision="withdrawn",
                approval_seq=approval_seq,
            )

        # verdict == "accept": clears persisted reject, cancels hold, Phase A + Phase C commits.
        self.persisted_rejects.discard(proposed_sha256)
        if proposed_sha256 in self.pending_holds:
            cancelled.append(self.pending_holds.pop(proposed_sha256).hold_id)
        self._advance_utc(now_dt)
        self._commit()
        self.nonce_consume_count += 1
        self.applied_baseline_sha256 = proposed_sha256
        self._commit()
        self.actuation_count += 1
        return OracleOutcome(
            ok=True,
            decision="applied",
            approval_seq=approval_seq,
            cancelled_holds=tuple(cancelled),
        )

    # ------------------------------------------------------------------
    # Developer mode indicator & rollback/recovery
    # ------------------------------------------------------------------

    def developer_mode_indicator(self, now_dt: datetime.datetime) -> tuple[bool, bool, str | None]:
        """Return `(ok, indicator_on, error_code)`."""
        if self.voided:
            return True, False, None
        if self._is_clock_rollback(now_dt):
            return False, False, "utc_clock_rollback"
        indicator_on = False
        observed_expired = False
        for grant in self.grants.values():
            if grant.grant_state != "active" or grant.tombstoned:
                continue
            if self._is_expired(grant.not_after, now_dt):
                observed_expired = True
                continue
            if grant.developer_mode:
                indicator_on = True
        should_advance = self.last_seen_utc is None or now_dt > self.last_seen_utc
        if observed_expired or should_advance:
            self._record_observed_expiry(now_dt)
        return True, indicator_on, None

    def record_fail_closed_void(self, *, anchor_gen: int) -> None:
        """Model `_fail_closed_void_unlocked` after rollback/tamper detection."""
        self.store_generation = max(0, anchor_gen) + 1
        self.voided = True
        self.approval_seq_hwm = -1
        self.last_seen_utc = None
        self.grants = {}
        self.outstanding_nonces = {}
        self.pending_holds = {}
        self.persisted_rejects = set()
        self.write_count += 1

    def recover_after_store_loss(self, *, baseline_sha256: str) -> None:
        """Model `recover_after_store_loss` after owner recovery ceremony."""
        assert self.voided
        self.voided = False
        self.grants = {gid: g for gid, g in self.grants.items() if g.tombstoned}
        self.outstanding_nonces = {}
        self.pending_holds = {}
        self.applied_baseline_sha256 = baseline_sha256
        self._commit()

    # ------------------------------------------------------------------
    # Full state & invariant verification against ReplayStore.snapshot()
    # ------------------------------------------------------------------

    def assert_matches_store_snapshot(self, snap: dict[str, Any]) -> None:
        """Assert exact agreement between the oracle and `ReplayStore.snapshot()`."""
        assert snap["host"] == self.host
        assert snap["voided"] is self.voided
        assert snap["store_generation"] == self.store_generation, (
            f"store_generation mismatch: store={snap['store_generation']} oracle={self.store_generation}"
        )
        assert snap["approval_seq"] == self.approval_seq_hwm, (
            f"approval_seq mismatch: store={snap['approval_seq']} oracle={self.approval_seq_hwm}"
        )
        expected_utc = format_utc(self.last_seen_utc) if self.last_seen_utc is not None else None
        assert snap["last_seen_utc"] == expected_utc, (
            f"last_seen_utc mismatch: store={snap['last_seen_utc']!r} oracle={expected_utc!r}"
        )
        if not self.voided:
            assert snap["applied_baseline_sha256"] == self.applied_baseline_sha256, (
                f"baseline_sha256 mismatch: store={snap['applied_baseline_sha256']} "
                f"oracle={self.applied_baseline_sha256}"
            )
        assert snap["pending_actuation"] is None

        # Persisted rejects set matches exactly.
        assert set(snap["persisted_rejects"]) == self.persisted_rejects, (
            f"persisted_rejects mismatch: store={set(snap['persisted_rejects'])} oracle={self.persisted_rejects}"
        )

        # Outstanding nonces: exact set, and zero consumed nonces may ever reappear!
        store_nonces = set(snap["outstanding_nonces"])
        assert store_nonces == set(self.outstanding_nonces), (
            f"outstanding_nonces mismatch: store={len(store_nonces)} oracle={len(self.outstanding_nonces)}"
        )
        assert store_nonces.isdisjoint(self.consumed_nonces), "consumed nonce reappeared in outstanding_nonces!"

        # Grants: exact state, generation, application_seq_mark, and revocation permanence!
        assert set(snap["grants"]) == set(self.grants), (
            f"grant keys mismatch: store={set(snap['grants'])} oracle={set(self.grants)}"
        )
        for gid, og in self.grants.items():
            sg = snap["grants"][gid]
            assert sg["generation"] == og.generation, (gid, sg["generation"], og.generation)
            assert sg["grant_state"] == og.grant_state, (gid, sg["grant_state"], og.grant_state)
            assert sg["tombstoned"] is og.tombstoned, (gid, sg["tombstoned"], og.tombstoned)
            assert sg["application_seq_mark"] == og.application_seq_mark, (
                gid,
                sg["application_seq_mark"],
                og.application_seq_mark,
            )
            if not self.voided:
                assert sg["application_seq_mark"] == self.high_water_app_seq.get(gid, 0)
            if og.tombstoned:
                assert sg["grant_state"] == "revoked"
                assert sg["enrollment_nonce"] is None
                assert sg["scope"] is None
                assert sg["active_payload_jcs_b64"] is None
            else:
                assert sg["grant_state"] == "active"
                assert sg["enrollment_nonce"] == og.enrollment_nonce
                assert sg["scope"]["mode"] == og.mode
                assert tuple(sg["scope"]["covered_signers"]) == og.covered_signers
                assert sg["scope"]["class"] == og.grant_class
                assert sg["scope"]["developer_mode"] is og.developer_mode
                assert sg["scope"]["hold_seconds"] == og.hold_seconds
                assert sg["scope"]["not_after"] == og.not_after_str

        # Revocation permanence invariant (when store is not voided/reset).
        if not self.voided:
            for gid in self.tombstoned_ever:
                assert gid in snap["grants"], f"tombstoned grant {gid!r} disappeared!"
                assert snap["grants"][gid]["tombstoned"] is True
                assert snap["grants"][gid]["grant_state"] == "revoked"

        # Pending holds match exactly.
        assert set(snap["pending_holds"]) == set(self.pending_holds), (
            f"pending_holds mismatch: store={set(snap['pending_holds'])} oracle={set(self.pending_holds)}"
        )
        for ph, oh in self.pending_holds.items():
            sh = snap["pending_holds"][ph]
            assert sh["hold_id"] == oh.hold_id
            assert sh["grant_id"] == oh.grant_id
            assert sh["generation"] == oh.generation
            assert sh["enrollment_nonce"] == oh.enrollment_nonce
            assert sh["signer"] == oh.signer
            assert sh["ceremony_class"] == oh.ceremony_class
            assert sh["baseline_sha256"] == oh.baseline_sha256
            assert sh["hold_seconds"] == oh.hold_seconds
            assert sh["application_seq"] == oh.application_seq
            assert sh["displayed"] is oh.displayed
            assert sh["first_shown_mono"] == oh.first_shown_mono
            assert sh["boot_epoch"] == oh.boot_epoch

        # Monotonic high-water invariants (when store is not voided).
        if not self.voided:
            assert snap["approval_seq"] == self.high_water_approval_seq
            if self.high_water_utc is not None:
                assert snap["last_seen_utc"] == format_utc(self.high_water_utc)
