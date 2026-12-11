#!/usr/bin/env python3
"""Build and verify the operator trace exercise (PROTOCOL.md).

`build` runs tendcf's own tools on the synthetic inputs and saves what they
emit. `verify` re-runs them and checks every provenance statement in the reader
packet. Nothing touches a device, a service manager or the network.

    uv run --frozen --project compiler python \
        docs/paper/evaluation/trace-exercise/trace.py verify
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import rfc8785
import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
ART = HERE / "artifacts"
INPUTS = HERE / "inputs"
T_DECIDE = datetime.datetime(2026, 11, 29, 15, 0, 0, tzinfo=datetime.timezone.utc)


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(REPO / "compiler"))
from tendcf.sitemodel import Schemas  # noqa: E402

AE = _load("trace_approval_enforce", REPO / "tools" / "approval_enforce.py")
AUDIT = _load("trace_audit_log", REPO / "tools" / "audit_log.py")
SIGNER = _load("trace_test_signer", REPO / "tests" / "approval" / "_ed25519_test_signer.py")


def seed(role: str) -> bytes:
    """A PUBLIC test seed. Anyone can derive these keys; they protect nothing."""
    return hashlib.sha256(f"tendcf-trace-exercise-public-test-key:{role}".encode()).digest()


def key_id(role: str) -> str:
    return AE.key_id_from_pubkey(SIGNER.public_key_from_seed(seed(role)))


HOST, OWNER, RELEASE = key_id("device"), key_id("owner"), key_id("release-automation")


def dumps(doc: Any) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------
# Real compiler runs
# --------------------------------------------------------------------------

def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TENDCF_", "GIT_"))}
    env.update(PYTHONPATH=str(REPO / "compiler"), GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Example Recipe Author",
               GIT_AUTHOR_EMAIL="author@example.invalid",
               GIT_COMMITTER_NAME="Example Recipe Author",
               GIT_COMMITTER_EMAIL="author@example.invalid",
               GIT_AUTHOR_DATE="2026-11-29T12:00:00Z", GIT_COMMITTER_DATE="2026-11-29T12:00:00Z")
    return env


def _run(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, env=_env(), capture_output=True, text=True, timeout=120, check=False)


def _checked(argv: list[str], cwd: Path) -> str:
    run = _run(argv, cwd)
    if run.returncode:
        raise SystemExit(f"{argv[:4]} failed ({run.returncode}): {run.stderr}")
    return run.stdout.strip()


def compiler_stage() -> dict[str, str]:
    """Baseline compile, conflicting compile, resolved compile, as artifact texts."""
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        site, recipe, cache = root / "site", root / "recipe", root / "cache"
        site.mkdir()
        shutil.copytree(INPUTS / "recipe", recipe)
        git = ["git"]  # _env() ignores the user's and the system's Git configuration
        _checked([*git, "init", "-q", "-b", "main", "--object-format", "sha1"], recipe)
        _checked([*git, "add", "."], recipe)
        _checked([*git, "commit", "-q", "-m", "recipe"], recipe)
        rev = _checked([*git, "rev-parse", "HEAD"], recipe)
        tree = _checked([*git, "rev-parse", "HEAD^{tree}"], recipe)
        for name in ("roles.yml", "launchd-writers.yml"):
            shutil.copy(INPUTS / "private" / name, site / name)
        trust = {"coverage": "comprehensive", "entries": {
            "advisor-key": {OWNER: {"role": "owner", "state": "present"},
                            RELEASE: {"role": "covered-signer", "state": "present"}},
            "agent": {"tendcf-agent": {"sha256": "sha256:" + "d4" * 32, "state": "present",
                                       "version": "ops-v1.0.0"}},
            "policy-tree": {"tree": {"sha256": "sha256:" + "c3" * 32, "state": "present"}},
            "supervisor": {"host": {"name": "launchd", "state": "present"}},
            "trust-policy": {"consent": {"local_yes_required": True, "state": "present",
                                         "tier": "consented"}}}}
        (root / "device-trust.json").write_text(dumps(trust))
        cli = [sys.executable, "-m", "tendcf.cli"]
        compile_ = [*cli, "compile", "--host", "mac", "--platform", "macos", "--supervisor",
                    "launchd", "--host-key", HOST, "--device-trust", str(root / "device-trust.json"),
                    "--site", str(site), "--tendcf", str(REPO)]
        clean = lambda text: text.replace(str(root) + "/", "").replace(str(REPO), "<tendcf>")

        shutil.copy(INPUTS / "private" / "services.before.yml", site / "services.yml")
        first = _run(compile_, site)
        if first.returncode:
            raise SystemExit(f"baseline compile failed: {first.stderr}")
        out["baseline.goal.json"] = first.stdout
        out["baseline.stderr.txt"] = clean(first.stderr)

        lock = {"schema_version": 1, "inputs": {
            "tendcf": {"type": "git", "url": "https://github.com/frdminc/tendcf", "ref": "master",
                       "rev": "a" * 40, "tree": "b" * 40},
            "shared": {"type": "git", "url": "https://example.invalid/shared-recipes",
                       "ref": "main", "rev": rev, "tree": tree, "namespace": "shared"}}}
        (site / "site.lock").write_bytes(rfc8785.dumps(lock))
        out["site.lock"] = (site / "site.lock").read_text() + "\n"
        _checked([*cli, "lock", "cache-input", "--namespace", "shared", "--repo", str(recipe),
                  "--verify-ref", "--site", str(site), "--input-cache", str(cache), "--json"], site)
        pinned = [*compile_, "--input-cache", str(cache)]
        conflict = _run(pinned, site)
        if conflict.returncode == 0 or conflict.stdout:
            raise SystemExit("the conflicting declarations were not refused")
        out["conflict.stderr.txt"] = clean(conflict.stderr)
        out["conflict.exit.txt"] = f"{conflict.returncode}\n"

        shutil.copy(INPUTS / "private" / "services.yml", site / "services.yml")
        resolved = _run(pinned, site)
        if resolved.returncode:
            raise SystemExit(f"resolved compile failed: {resolved.stderr}")
        out["proposed.goal.json"] = resolved.stdout
        out["proposed.stderr.txt"] = clean(resolved.stderr)
    baseline, proposed = (json.loads(out[f"{n}.goal.json"]) for n in ("baseline", "proposed"))
    out["goal-diff.json"] = dumps(AE.compute_authoritative_diff(baseline, proposed, HOST))
    return out


# --------------------------------------------------------------------------
# Real approval enforcement, with harness-signed records
# --------------------------------------------------------------------------

def per_change_record(role: str, nonce: str, ceremony: str, art: dict[str, str]) -> dict[str, Any]:
    baseline, proposed = (json.loads(art[f"{n}.goal.json"]) for n in ("baseline", "proposed"))
    unsigned = {"schema_version": 9, "record_kind": "per-change", "host": HOST,
                "signer": key_id(role), "sig_alg": "ed25519",
                "baseline_sha256": AE.canonical_sha256(baseline),
                "proposed_sha256": AE.canonical_sha256(proposed), "nonce": nonce,
                "approval_seq": 1, "verdict": "accept", "ceremony_class": ceremony}
    return SIGNER.sign_approval_record(unsigned, seed(role), AE.jcs_dumps)


def approval_stage(art: dict[str, str]) -> dict[str, str]:
    baseline, proposed = (json.loads(art[f"{n}.goal.json"]) for n in ("baseline", "proposed"))
    ceremony = AE.analyze_diff_classes(json.loads(art["goal-diff.json"]))[0]
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as tmp:
        store = AE.ReplayStore.provision(Path(tmp).resolve() / "store", HOST,
                                         anchor=AE.InMemoryRollbackAnchor(), baseline_goal=baseline)
        enforcer = AE.ApprovalEnforcer(HOST, store)
        for stem, role in (("refused", "release-automation"), ("approval", "owner")):
            nonce = enforcer.issue_per_change_nonce(
                proposed_sha256=AE.canonical_sha256(proposed), ceremony_class=ceremony,
                now_utc=T_DECIDE)
            record = per_change_record(role, nonce, ceremony, art)
            out[f"{stem}.record.json"] = dumps(record)
            try:
                result = enforcer.process_per_change(AE.jcs_dumps(record), proposed_goal=proposed,
                                                     now_utc=T_DECIDE)
                verdict = {"accepted": True, "decision": result.decision,
                           "proposed_sha256": result.proposed_sha256,
                           "approval_seq": result.approval_seq}
            except AE.EnforcementError as exc:
                verdict = {"accepted": False, "error": type(exc).__name__, "code": exc.code,
                           "message": str(exc)}
            verdict["store_baseline_sha256_after"] = AE.canonical_sha256(enforcer.baseline_goal)
            out[f"{stem}.result.json"] = dumps(verdict)
    return out


def audit_stage(art: dict[str, str]) -> str:
    """One consent_decision envelope assembled by this harness with the real library."""
    record = json.loads(art["approval.record.json"])
    envelope = AUDIT.build_envelope(
        host="mac", boot_id="00000000-0000-4000-8000-000000000000", seq=1,
        prev=AUDIT.GENESIS_PREV, event_type="consent_decision",
        data={"verdict": record["verdict"], "key_id": record["signer"],
              "decided_at": "2026-11-29T15:00:00Z",
              "decision_sha256": AE.canonical_sha256(record),
              "ceremony_class": record["ceremony_class"]},
        ts="2026-11-29T15:00:01Z", mono_ms=1000)
    return AUDIT.jcs_dumps(envelope).decode() + "\n"


def build_artifacts() -> dict[str, str]:
    art = compiler_stage()
    art.update(approval_stage(art))
    art["audit.jsonl"] = audit_stage(art)
    return art


# --------------------------------------------------------------------------
# Reader packet: rendered only from inputs and artifacts
# --------------------------------------------------------------------------

def numbered(path: Path) -> str:
    return "\n".join(f"{i:>3}  {line}" for i, line in
                     enumerate(path.read_text().rstrip("\n").split("\n"), 1))


def render_packet(art: dict[str, str]) -> str:
    diff = json.loads(art["goal-diff.json"])
    lock = json.loads(art["site.lock"])["inputs"]["shared"]
    record = json.loads(art["approval.record.json"])
    result = json.loads(art["approval.result.json"])
    refused = json.loads(art["refused.result.json"])
    refused_by = json.loads(art["refused.record.json"])["signer"]
    audit = json.loads(art["audit.jsonl"])
    trust = json.loads(art["baseline.goal.json"])["domains"]["device-trust"]["entries"]
    rows = yaml.safe_load((INPUTS / "report-rows.synthetic.yml").read_text())
    template = (HERE / "packet.template.md").read_text()
    values = {
        "HOST": HOST,
        "TRUST": "\n".join(f"{k}  role: {v['role']}" for k, v in sorted(trust["advisor-key"].items())),
        "PRIVATE_BEFORE": numbered(INPUTS / "private" / "services.before.yml"),
        "RECIPE": numbered(INPUTS / "recipe" / "site" / "services.yml"),
        "LOCK": dumps(lock).rstrip(),
        "CONFLICT": art["conflict.stderr.txt"].rstrip(),
        "PRIVATE_AFTER": numbered(INPUTS / "private" / "services.yml"),
        "PROPOSED_STDERR": art["proposed.stderr.txt"].rstrip(),
        "DIFF": dumps(diff).rstrip(),
        "REFUSED_BY": refused_by,
        "REFUSED": dumps(refused).rstrip(),
        "RECORD": dumps({k: v for k, v in record.items() if k != "signature"}).rstrip(),
        "RESULT": dumps(result).rstrip(),
        "AUDIT": dumps(audit).rstrip(),
        "ROWS": yaml.safe_dump(rows, sort_keys=False).rstrip(),
    }
    for name, value in values.items():
        token = "{{" + name + "}}"
        if token not in template:
            raise SystemExit(f"packet.template.md lacks {token}")
        template = template.replace(token, value)
    if "{{" in template:
        raise SystemExit("unfilled placeholder in packet.template.md")
    return template


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------

def line_of(path: Path, needle: str) -> int:
    hits = [i for i, line in enumerate(path.read_text().split("\n"), 1) if needle in line]
    if not hits:
        raise SystemExit(f"{path.name} lacks {needle!r}")
    return hits[0]


def claims(art: dict[str, str]) -> list[tuple[str, bool]]:
    """Each statement the answer key relies on, tested against real artifacts."""
    base, prop = (json.loads(art[f"{n}.goal.json"]) for n in ("baseline", "proposed"))
    diff = json.loads(art["goal-diff.json"])
    record = json.loads(art["approval.record.json"])
    result = json.loads(art["approval.result.json"])
    refused = json.loads(art["refused.result.json"])
    audit = json.loads(art["audit.jsonl"])
    rows = yaml.safe_load((INPUTS / "report-rows.synthetic.yml").read_text())
    services = prop["domains"]["supervision"]["entries"]["service"]
    hunks = diff["hunks"]["supervision"]["service"]
    keys = base["domains"]["device-trust"]["entries"]["advisor-key"]
    entry = services.get("com.shared.web.proxy", {})
    recipe = yaml.safe_load((INPUTS / "recipe" / "site" / "services.yml").read_text())["services"][0]
    conflict = art["conflict.stderr.txt"]
    pinned_tree = json.loads(art["site.lock"])["inputs"]["shared"]["tree"]
    private_line = line_of(INPUTS / "private" / "services.before.yml", "- name: web-proxy")
    recipe_line = line_of(INPUTS / "recipe" / "site" / "services.yml", "- name: web-proxy")
    prop_digest, base_digest = AE.canonical_sha256(prop), AE.canonical_sha256(base)
    try:
        AE.verify_record_signature(record)
        signature_ok = True
    except AE.EnforcementError:
        signature_ok = False
    goal_text = art["proposed.goal.json"]
    return [
        ("compiler refused the conflict with exit 1", art["conflict.exit.txt"] == "1\n"),
        ("refusal names the shared token", "port:443" in conflict),
        ("refusal locates the private declaration", f"(site/services.yml:{private_line})" in conflict),
        ("refusal names the recipe service", "shared.web-proxy" in conflict),
        ("refusal gives the recipe declaration's line, under the pinned tree",
         f"(cache/{pinned_tree}/site/services.yml:{recipe_line})" in conflict),
        ("only the recipe's service is proposed", list(services) == ["com.shared.web.proxy"]),
        ("approved command equals the recipe's", entry.get("command") == recipe["command"]),
        ("bundle id carries the namespace", entry.get("bundle") == "shared--web"),
        ("goal file carries no source file or line", "services.yml" not in goal_text
         and "site-shared" not in goal_text),
        ("goal file carries no recipe revision",
         json.loads(art["site.lock"])["inputs"]["shared"]["rev"] not in goal_text),
        ("diff adds the recipe entry", "new" in hunks["com.shared.web.proxy"]
         and "old" not in hunks["com.shared.web.proxy"]),
        ("diff drops the private entry", "old" in hunks["com.example.web.proxy"]
         and "new" not in hunks["com.example.web.proxy"]),
        ("diff binds both goal digests", diff["baseline_sha256"] == base_digest
         and diff["proposed_sha256"] == prop_digest),
        ("approval signature verifies", signature_ok),
        ("approval signer is the owner-role key", record["signer"] == OWNER
         and keys[OWNER]["role"] == "owner"),
        ("approval binds this device and these goals", record["host"] == prop["host"] == HOST
         and record["proposed_sha256"] == prop_digest and record["baseline_sha256"] == base_digest),
        ("owner record advanced the stored baseline", result["accepted"] is True
         and result["decision"] == "applied"
         and result["store_baseline_sha256_after"] == prop_digest),
        ("covered-signer record was refused", refused["accepted"] is False
         and keys[RELEASE]["role"] == "covered-signer"),
        ("refusal left the stored baseline alone",
         refused["store_baseline_sha256_after"] == base_digest),
        ("audit envelope chain verifies",
         AUDIT.verify_chain_records([audit], expected_host="mac") == []),
        ("audit envelope points at this approval record",
         audit["data"]["decision_sha256"] == AE.canonical_sha256(record)),
        ("no observation row names the private entry",
         all(r.get("entry") != "com.example.web.proxy" for r in rows)),
        ("coverage row counts one unnamed extra entry",
         any(r.get("extra_entries") == 1 and "entry" not in r for r in rows)),
        ("every observation message is marked synthetic",
         all(r["message"].startswith("SYNTHETIC") for r in rows if "message" in r)),
    ]


def schema_errors(art: dict[str, str]) -> list[str]:
    schemas = Schemas(REPO / "schema")
    checks: list[tuple[str, str, Any]] = [
        ("goal-file", "baseline", json.loads(art["baseline.goal.json"])),
        ("goal-file", "proposed", json.loads(art["proposed.goal.json"])),
        ("goal-diff", "diff", json.loads(art["goal-diff.json"])),
        ("approval-record", "approval", json.loads(art["approval.record.json"])),
        ("approval-record", "refused", json.loads(art["refused.record.json"])),
        ("audit-envelope", "audit", json.loads(art["audit.jsonl"])),
        ("site-lock", "lock", json.loads(art["site.lock"])),
    ]
    rows = yaml.safe_load((INPUTS / "report-rows.synthetic.yml").read_text())
    checks += [("report-row", f"row {i}", row) for i, row in enumerate(rows, 1)]
    return [f"{name}: {err}" for schema, name, doc in checks
            for err in schemas.errors(f"{schema}.schema.json", doc)]


def frozen_text() -> str:
    files = sorted(p for p in HERE.rglob("*") if p.is_file() and p.name != "FREEZE.sha256"
                   and "__pycache__" not in p.parts)
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(HERE).as_posix()}\n"
                   for p in files)


def verify() -> tuple[list[str], int]:
    problems: list[str] = []
    committed = {p.name: p.read_text() for p in sorted(ART.iterdir()) if p.is_file()}
    fresh = build_artifacts()
    if set(committed) != set(fresh):
        return [f"artifact set differs: {sorted(set(committed) ^ set(fresh))}"], 0
    # Nonces are random, so signed records differ per run. The audit entry hashes the
    # approval record, so it is rebuilt from the committed record and must match in full.
    varying = {"approval.record.json", "refused.record.json"}
    fresh["audit.jsonl"] = audit_stage(committed)
    problems += [f"re-running tendcf does not reproduce artifacts/{n}"
                 for n in sorted(set(fresh) - varying) if fresh[n] != committed[n]]
    for name in ("approval.record.json", "refused.record.json"):
        a, b = (json.loads(x[name]) for x in (committed, fresh))
        for volatile in ("nonce", "signature"):
            a.pop(volatile), b.pop(volatile)
        if a != b:
            problems.append(f"{name} differs beyond nonce and signature")
        try:
            AE.verify_record_signature(json.loads(committed[name]))
        except AE.EnforcementError as exc:
            problems.append(f"{name}: signature does not verify: {exc}")
    results = claims(committed)
    problems += [f"claim fails: {text}" for text, ok in results if not ok]
    problems += schema_errors(committed)
    packet = (HERE / "reader" / "packet.md").read_text()
    if packet != render_packet(committed):
        problems.append("reader/packet.md differs from a fresh rendering")
    key = (HERE / "facilitator" / "answer-key.md").read_text()
    for line in key.split("\n"):
        if line.startswith("- Answer:") and line[len("- Answer:"):].strip() in packet:
            problems.append(f"reader packet contains a key answer: {line[:60]}")
    if "answer key" in packet.lower() or "answer-key" in packet.lower():
        problems.append("reader packet refers to the answer key")
    freeze = HERE / "FREEZE.sha256"
    if not freeze.exists() or freeze.read_text() != frozen_text():
        problems.append("FREEZE.sha256 does not match the packet files")
    return problems, len(results)


def main() -> int:
    parser = argparse.ArgumentParser(description="Operator trace exercise builder and verifier")
    parser.add_argument("command", choices=["build", "render", "freeze", "verify"])
    command = parser.parse_args().command
    if command == "build":
        ART.mkdir(exist_ok=True)
        for name, body in build_artifacts().items():
            (ART / name).write_text(body)
    if command in ("build", "render"):
        art = {p.name: p.read_text() for p in ART.iterdir() if p.is_file()}
        (HERE / "reader" / "packet.md").write_text(render_packet(art))
    elif command == "freeze":
        (HERE / "FREEZE.sha256").write_text(frozen_text())
    elif command == "verify":
        problems, count = verify()
        for problem in problems:
            print(f"FAIL {problem}")
        print(f"{'FAIL' if problems else 'OK'}: {count} provenance claims, "
              f"{len(problems)} problem(s)")
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
