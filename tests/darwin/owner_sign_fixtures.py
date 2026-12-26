#!/usr/bin/env python3
"""Real-tool fixtures for the `tendcf-owner-sign` tests and `deploy/darwin/owner-sign/h1_probe.sh`.

The repo's device code produces briefings and nonces on a committed Schema v11 test device built by
`tests/release/test_v11_u1_doctor_and_gates.py::_Device`. The fixtures construct unsigned per-change proposals,
active enrollments and safeguard updates from this device output. A revoked enrollment is a literal record with no nonce.

Run as a script it writes proposal/briefing files for the H1 probe:

    python3 tests/darwin/owner_sign_fixtures.py --out DIR --signer ed25519:<64 hex>
"""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))


def _load(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# Same module name tests/release/test_v11_delegated_safeguards.py uses, so both share one set of module instances.
U1 = _load("_u1_doctor_gates_mod", REPO / "tests" / "release" / "test_v11_u1_doctor_and_gates.py")
DV = U1._DV
AE = U1._AE
H = U1._H
V11C = DV._get_v11_contract()
SIGNER = U1._SIGNER
NOW = U1.NOW
HOST_ID = U1.HOST_ID
HOST_KEY = U1.HOST_KEY
OWNER_KEY = U1.OWNER_KEY
SEED_OWNER = U1.SEED_OWNER

CASES = ("first-accept", "update-accept", "update-reject", "update-withdraw")


def jcs(obj: Any) -> bytes:
    return AE.jcs_dumps(obj)


class RealFixtures:
    """One committed v11 device plus the real `propose_release` outputs for its first adoption and an update."""

    def __init__(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="tendcf-owner-sign-fixtures-")
        self.root = Path(self._td.name).resolve()
        self.root.chmod(0o700)
        anchor_dir = self.root / "anchor_domain"
        anchor_dir.mkdir(mode=0o700)
        with U1._env():
            self.dev = U1._Device(self.root, anchor=anchor_dir / "anchor.json", same_fs=True)
            self.rel2 = self.dev.release2()
            self.prop1 = self.dev.prop1
            self.prop2 = DV.propose_release(
                self.dev.state, release_source=self.rel2, allow_same_fs_anchor=True, now=NOW
            )
        for prop in (self.prop1, self.prop2):
            if AE.canonical_sha256(prop["briefing"]) != prop["briefing_sha256"]:
                raise AssertionError("propose_release briefing_sha256 is not canonical_sha256(briefing)")

    def close(self) -> None:
        self._td.cleanup()

    def per_change(self, case: str, signer: str = OWNER_KEY) -> tuple[dict[str, Any], dict[str, Any]]:
        """Return `(unsigned_record, briefing_doc)` for `case`, in the shape the repo tools emit."""
        if case == "first-accept":
            raw = U1._per_change_record(self.prop1, seq=1, briefing=True, baseline=True)
            prop = self.prop1
        elif case == "update-accept":
            raw = U1._per_change_record(self.prop2, seq=2, briefing=True)
            prop = self.prop2
        elif case == "update-reject":
            raw = U1._per_change_record(
                self.prop2, seq=2, briefing=True, verdict="reject", refused=["owner review: change not wanted"]
            )
            prop = self.prop2
        elif case == "update-withdraw":
            raw = U1._per_change_record(self.prop2, seq=2, briefing=True, verdict="withdraw")
            prop = self.prop2
        else:
            raise ValueError(case)
        rec = json.loads(raw)
        rec.pop("signature")
        rec["signer"] = signer
        return rec, json.loads(jcs(prop["briefing"]))

    def write_case(self, out: Path, case: str, signer: str = OWNER_KEY) -> tuple[Path, Path]:
        rec, brief = self.per_change(case, signer)
        proposal = out / f"{case}.proposal.json"
        briefing = out / f"{case}.briefing.json"
        proposal.write_bytes(jcs(rec))
        briefing.write_bytes(jcs(brief))
        return proposal, briefing


def enrollment_active_record(
    dev: Any, *, grant_id: str = "ai-pilot-1", signer: str = OWNER_KEY,
    mode: str = "standing-approval", grant_class: str = "ordinary", hold_seconds: int | None = None, developer_mode: bool = False,
) -> dict[str, Any]:
    """Unsigned active standing-enrollment record built from a nonce the real device issued."""
    not_after = None
    if developer_mode or mode in ("standing-approval", "hold-window"):
        not_after = (NOW + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    en = DV.issue_enrollment_nonce_for_device(
        dev.state,
        grant_id=grant_id,
        mode=mode,
        covered_signers=(U1.ADVISOR_KEY,),
        grant_class=grant_class,
        developer_mode=developer_mode,
        ceremony_level="privileged" if developer_mode else grant_class,
        hold_seconds=hold_seconds,
        not_after=not_after,
        now=NOW,
        **dev._anc_kw(),
    )
    record = {
        "schema_version": 11,
        "record_kind": "standing-enrollment",
        "host": HOST_KEY,
        "signer": signer,
        "sig_alg": "ed25519",
        "nonce": en["nonce"],
        "grant_id": grant_id,
        "grant_state": "active",
        "generation": 1,
        "mode": mode,
        "covered_signers": [U1.ADVISOR_KEY],
        "class": grant_class,
        "developer_mode": developer_mode,
    }
    if hold_seconds is not None:
        record["hold_seconds"] = hold_seconds
    if not_after is not None:
        record["not_after"] = not_after
    return record


def enrollment_revoked_record(*, grant_id: str = "ai-pilot-1", generation: int = 2, signer: str = OWNER_KEY) -> dict[str, Any]:
    return {
        "schema_version": 11,
        "record_kind": "standing-enrollment",
        "host": HOST_KEY,
        "signer": signer,
        "sig_alg": "ed25519",
        "grant_id": grant_id,
        "grant_state": "revoked",
        "generation": generation,
    }


def safeguard_update_doc(
    dev: Any, *, disabled: tuple[str, ...] = (), signer: str = OWNER_KEY, max_entries: int = 10, max_domains: int = 2
) -> dict[str, Any]:
    """Unsigned safeguard-policy-update document built from a nonce the real device issued."""
    sn = DV.issue_safeguard_update_nonce(dev.state, now=NOW, **dev._anc_kw())
    r9 = any(c in V11C.SAFEGUARD_R9_CATEGORIES for c in disabled)
    doc: dict[str, Any] = {
        "kind": V11C.SAFEGUARD_UPDATE_KIND,
        "host_id": HOST_ID,
        "host": HOST_KEY,
        "nonce": sn["nonce"],
        "signer": signer,
        "sig_alg": "ed25519",
        "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "safeguard_policy": {
            "disabled_categories": sorted(disabled),
            "max_changed_entries": max_entries,
            "max_changed_domains": max_domains,
            "r9_disclosure_acknowledged": r9,
        },
    }
    if r9:
        doc["r9_disclosure_sha256"] = V11C.SAFEGUARD_R9_DISCLOSURE_SHA256
    return doc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--signer", required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    fx = RealFixtures()
    try:
        for case in CASES:
            fx.write_case(args.out, case, args.signer)
        (args.out / "manifest.json").write_text(
            json.dumps({"host_key": HOST_KEY, "signer": args.signer, "cases": list(CASES)}, indent=1) + "\n",
            encoding="utf-8",
        )
    finally:
        fx.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
