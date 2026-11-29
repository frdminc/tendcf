"""Tests for Step 6a: canonical `site.lock` loader and dev-only `--override-input` composition."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf.compile import CompileError, HostSpec, compile_host
from tendcf.lockfile import (
    MAX_SITE_LOCK_BYTES,
    LockfileError,
    find_site_lock,
    load_site_lock,
    resolve_foreign_services_path,
)
from tendcf.sitemodel import Schemas, load_document, load_site_model
from tendcf.workspace import WorkspaceError, parse_override_inputs

REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "examples" / "site"
HOST_KEY = "ed25519:" + "a1" * 32


def _tendcf_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _make_lock_dict(
    *,
    foreign: dict[str, dict[str, Any]] | None = None,
    hash_len: int = 40,
) -> dict[str, Any]:
    inputs: dict[str, Any] = {
        "tendcf": {
            "type": "git",
            "url": "https://github.com/frdminc/tendcf",
            "ref": "master",
            "rev": "a" * hash_len,
            "tree": "b" * hash_len,
        }
    }
    if foreign:
        inputs.update(foreign)
    return {"schema_version": 1, "inputs": inputs}


def _write_lock(directory: Path, doc: dict[str, Any], *, name: str = "site.lock") -> Path:
    path = directory / name
    path.write_bytes(rfc8785.dumps(doc))
    return path


def _alice_entry(ns: str = "alice", *, hash_len: int = 40) -> dict[str, Any]:
    return {
        "type": "git",
        "url": f"https://github.com/{ns}/site-shared",
        "ref": "main",
        "rev": "1" * hash_len,
        "tree": "2" * hash_len,
        "namespace": ns,
    }


def _clean_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
    }
    for k in ("VIRTUAL_ENV", "PYTHONPATH"):
        if k in os.environ:
            env[k] = os.environ[k]
    env.update(extra)
    return env


def _run_cli(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "tendcf.cli", *args],
        env=env,
        capture_output=True,
        check=False,
    )


def _write_private_site(site_dir: Path) -> None:
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: Private host supervision\n"
        "    comprehensive: true\n"
        "bundles:\n"
        "  core:\n"
        "    description: Private core services\n"
        "    domain: supervision\n"
        "services:\n"
        "  - name: caddy\n"
        "    description: Private reverse proxy\n"
        "    domain: supervision\n"
        "    bundle: core\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        "    command: [/usr/local/bin/caddy, run]\n"
        "    working_dir: /var/lib/caddy\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.example.caddy\n"
        "      domain: system\n"
        "      run_at_load: true\n"
        "      keep_alive: true\n"
        "    provides:\n"
        "      - port:8080\n"
        "    requires:\n"
        "      - service:alice.caddy\n",
        encoding="utf-8",
    )
    (site_dir / "roles.yml").write_text(
        "contract_version: 1\n"
        "roles:\n"
        "  web:\n"
        "    description: Primary web host\n"
        "    main: mac\n",
        encoding="utf-8",
    )
    (site_dir / "launchd-writers.yml").write_text(
        "contract_version: 2\n"
        "domain:\n"
        "  description: Private launchd label namespace\n"
        "writers:\n"
        "  - prefix: com.example.*\n"
        "    writer: cfengine\n"
        "    repo: site-private\n"
        "  - prefix: com.alice.*\n"
        "    writer: cfengine\n"
        "    repo: site-shared\n"
        "  - prefix: com.bob.*\n"
        "    writer: cfengine\n"
        "    repo: site-shared\n"
        "  - label: org.tendcf.execd\n"
        "    writer: tendcf-install\n"
        "    repo: tendcf\n",
        encoding="utf-8",
    )
    shutil.copy2(SITE / "device-trust.json", site_dir / "device-trust.json")


def _write_foreign_alice(alice_dir: Path, *, with_interlock: bool = True, extra_yaml: str = "") -> Path:
    alice_dir.mkdir(parents=True, exist_ok=True)
    interlock_block = (
        "    interlocks:\n"
        "      - id: net-ready\n"
        "        description: Wait for alice net\n"
        "        pre_action:\n"
        "          command: [/usr/bin/true]\n"
        "        defines_class: net_ready\n"
        "        blocks: enclosing-bundle\n"
        "        report: true\n"
        if with_interlock
        else ""
    )
    path = alice_dir / "services.yml"
    path.write_text(
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: Foreign attempt to opt out must not win\n"
        "    comprehensive: false\n"
        "    opt_out_reason: deliberately-unmanaged\n"
        "bundles:\n"
        "  core:\n"
        "    description: Alice core bundle\n"
        "    domain: supervision\n"
        f"{interlock_block}"
        "services:\n"
        "  - name: helper\n"
        "    description: Alice helper\n"
        "    domain: supervision\n"
        "    bundle: core\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        "    command: [/usr/local/bin/alice-helper]\n"
        "    working_dir: /var/lib/alice-helper\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        "      label: com.alice.helper\n"
        "      domain: system\n"
        "      run_at_load: true\n"
        "      keep_alive: true\n"
        "  - name: caddy\n"
        "    description: Alice reverse proxy recipe\n"
        "    domain: supervision\n"
        "    bundle: core\n"
        "    platform: macos\n"
        "    role: web\n"
        "    runs_as: _www\n"
        "    command: [/usr/local/bin/alice-caddy, run]\n"
        "    working_dir: /var/lib/alice-caddy\n"
        "    managed_by: cfengine\n"
        "    depends_on: [helper]\n"
        "    launchd:\n"
        "      label: com.alice.caddy\n"
        "      domain: system\n"
        "      run_at_load: true\n"
        "      keep_alive: true\n"
        "    provides:\n"
        "      - port:8443\n"
        "    requires:\n"
        "      - service:caddy\n"
        "      - service:alice.helper\n"
        f"{extra_yaml}",
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# 1. site.lock canonical loader & structural/security validation
# ---------------------------------------------------------------------------


def test_load_site_lock_canonical_sha1_and_sha256(tmp_path: Path) -> None:
    schemas = Schemas(_tendcf_root() / "schema")

    # SHA-1 (40-hex) with foreign input
    d1 = tmp_path / "site1"
    d1.mkdir()
    doc1 = _make_lock_dict(foreign={"alice": _alice_entry("alice", hash_len=40)}, hash_len=40)
    p1 = _write_lock(d1, doc1)
    lock1 = load_site_lock(p1, schemas=schemas, site_root=d1)
    assert lock1.schema_version == 1
    assert lock1.sha256 == hashlib.sha256(p1.read_bytes()).hexdigest()
    assert lock1.declared_namespaces() == ("alice",)
    assert lock1.has_namespace("alice") is True
    assert lock1.has_namespace("bob") is False
    assert lock1.get_foreign_input("alice") is not None
    assert lock1.inputs["tendcf"].namespace is None

    # SHA-256 (64-hex) without Schemas (built-in validator parity)
    d2 = tmp_path / "site2"
    d2.mkdir()
    doc2 = _make_lock_dict(foreign={"bob-lab": _alice_entry("bob-lab", hash_len=64)}, hash_len=64)
    p2 = _write_lock(d2, doc2)
    lock2 = load_site_lock(p2, schemas=None, site_root=d2)
    assert lock2.declared_namespaces() == ("bob-lab",)


def test_load_site_lock_rejects_non_canonical_bytes(tmp_path: Path) -> None:
    schemas = Schemas(_tendcf_root() / "schema")
    doc = _make_lock_dict(foreign={"alice": _alice_entry()})

    # Pretty-printed JSON
    pretty = tmp_path / "pretty"
    pretty.mkdir()
    (pretty / "site.lock").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    with pytest.raises(LockfileError, match="not RFC 8785 canonical"):
        load_site_lock(pretty / "site.lock", schemas=schemas)

    # Trailing newline
    nl = tmp_path / "nl"
    nl.mkdir()
    (nl / "site.lock").write_bytes(rfc8785.dumps(doc) + b"\n")
    with pytest.raises(LockfileError, match="not RFC 8785 canonical"):
        load_site_lock(nl / "site.lock", schemas=schemas)

    # Float spelling of schema_version (1.0)
    flt = tmp_path / "flt"
    flt.mkdir()
    raw_flt = rfc8785.dumps(doc).replace(b'"schema_version":1', b'"schema_version":1.0')
    (flt / "site.lock").write_bytes(raw_flt)
    with pytest.raises(LockfileError, match="not RFC 8785 canonical"):
        load_site_lock(flt / "site.lock", schemas=schemas)

    # Duplicate keys
    dup = tmp_path / "dup"
    dup.mkdir()
    (dup / "site.lock").write_bytes(
        b'{"inputs":{},"schema_version":1,"schema_version":1}'
    )
    with pytest.raises(LockfileError, match="duplicate JSON key"):
        load_site_lock(dup / "site.lock", schemas=schemas)

    # Non-NFC string (NFD é in ref)
    nfd = tmp_path / "nfd"
    nfd.mkdir()
    doc_nfd = copy.deepcopy(doc)
    doc_nfd["inputs"]["alice"]["ref"] = unicodedata.normalize("NFD", "café")
    (nfd / "site.lock").write_bytes(rfc8785.dumps(doc_nfd))
    with pytest.raises(LockfileError, match="non-NFC"):
        load_site_lock(nfd / "site.lock", schemas=schemas)

    # Invalid UTF-8
    bad_utf8 = tmp_path / "utf8"
    bad_utf8.mkdir()
    (bad_utf8 / "site.lock").write_bytes(b"\xff\xfe")
    with pytest.raises(LockfileError, match="not valid UTF-8"):
        load_site_lock(bad_utf8 / "site.lock", schemas=schemas)


@pytest.mark.parametrize(
    "mutator,match",
    [
        (lambda d: d.update({"schema_version": True}), "schema_version"),
        (lambda d: d.update({"schema_version": 2}), "schema_version"),
        (lambda d: d.update({"extra": 1}), "unexpected|additional"),
        (lambda d: d["inputs"].pop("tendcf"), "tendcf"),
        (lambda d: d["inputs"]["tendcf"].update({"namespace": "core"}), "namespace|not"),
        (lambda d: d["inputs"]["alice"].update({"namespace": "tendcf"}), "tendcf|not"),
        (lambda d: d["inputs"].update({"bob": _alice_entry("alice")}), "duplicate namespace"),
        (lambda d: d["inputs"]["alice"].update({"tree": "c" * 64}), "hash lengths"),
        (lambda d: d["inputs"]["alice"].update({"url": "http://example.com/a/b"}), "url|pattern"),
        (lambda d: d["inputs"]["alice"].update({"ref": "main..evil"}), "ref|not"),
        (lambda d: d["inputs"]["alice"].update({"ref": "--upload-pack=sh"}), "ref|not"),
        (lambda d: d["inputs"]["alice"].update({"rev": "z" * 40}), "rev|pattern"),
        (lambda d: d["inputs"]["alice"].update({"type": "tarball"}), "git|const"),
    ],
)
def test_load_site_lock_rejects_semantic_and_schema_defects(
    tmp_path: Path, mutator: Any, match: str
) -> None:
    schemas = Schemas(_tendcf_root() / "schema")
    doc = _make_lock_dict(foreign={"alice": _alice_entry()})
    mutator(doc)
    p = _write_lock(tmp_path, doc)
    # Must fail both with schemas AND without schemas (built-in validator parity).
    with pytest.raises(LockfileError, match=match):
        load_site_lock(p, schemas=schemas)
    with pytest.raises(LockfileError, match=match):
        load_site_lock(p, schemas=None)


def test_site_lock_filesystem_hardening(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_lock = _write_lock(real_dir, _make_lock_dict())

    # Symlinked site.lock -> refused by both find_site_lock and load_site_lock
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    (sym_dir / "site.lock").symlink_to(real_lock)
    with pytest.raises(LockfileError, match="symlink"):
        find_site_lock(sym_dir)
    with pytest.raises(LockfileError, match="symlink"):
        load_site_lock(sym_dir / "site.lock")

    # Wrong casing on APFS -> refused
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    _write_lock(case_dir, _make_lock_dict(), name="Site.lock")
    with pytest.raises(LockfileError, match="wrong casing"):
        find_site_lock(case_dir)

    # FIFO -> refused without blocking
    fifo_dir = tmp_path / "fifo"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "site.lock")
    with pytest.raises(LockfileError, match="not a regular file"):
        load_site_lock(fifo_dir / "site.lock")

    # Oversized site.lock (> 1 MiB) -> refused
    big_dir = tmp_path / "big"
    big_dir.mkdir()
    (big_dir / "site.lock").write_bytes(b" " * (MAX_SITE_LOCK_BYTES + 1))
    with pytest.raises(LockfileError, match="exceeds maximum size"):
        load_site_lock(big_dir / "site.lock")


def test_resolve_foreign_services_path_hardening(tmp_path: Path) -> None:
    # Missing services.yml -> refused
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(LockfileError, match="no services.yml found"):
        resolve_foreign_services_path(empty, namespace="alice")

    # site/services.yml supported
    sub = tmp_path / "sub"
    (sub / "site").mkdir(parents=True)
    (sub / "site" / "services.yml").write_text("x: 1\n", encoding="utf-8")
    chosen, ignored = resolve_foreign_services_path(sub, namespace="alice")
    assert chosen == (sub / "site" / "services.yml").resolve()
    assert ignored == []

    # Ambiguous (root + site/) -> refused
    (sub / "services.yml").write_text("x: 1\n", encoding="utf-8")
    with pytest.raises(LockfileError, match="ambiguous layout"):
        resolve_foreign_services_path(sub, namespace="alice")

    # Symlinked services.yml -> refused
    sym = tmp_path / "sym-ov"
    sym.mkdir()
    (sym / "services.yml").symlink_to(sub / "services.yml")
    with pytest.raises(LockfileError, match="symlink"):
        resolve_foreign_services_path(sym, namespace="alice")

    # Wrong casing -> refused
    bad_case = tmp_path / "bad-case"
    bad_case.mkdir()
    (bad_case / "Services.yml").write_text("x: 1\n", encoding="utf-8")
    with pytest.raises(LockfileError, match="wrong casing"):
        resolve_foreign_services_path(bad_case, namespace="alice")


# ---------------------------------------------------------------------------
# 2. compile_host foreign-input substitution & isolation contracts
# ---------------------------------------------------------------------------


def test_compile_host_substitutes_namespaced_foreign_services_and_projects(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "tendcf-private-djbclark"
    _write_private_site(priv)
    lock_path = _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    site_lock = load_site_lock(lock_path, schemas=schemas, site_root=priv)

    alice = tmp_path / "tendcf-public-alice"
    _write_foreign_alice(alice, with_interlock=True)
    # Plant private-only files in foreign checkout: must be IGNORED (never override private authority).
    (alice / "roles.yml").write_text("contract_version: 1\nroles:\n  web:\n    description: rogue\n    main: other\n", encoding="utf-8")
    (alice / "launchd-writers.yml").write_text("contract_version: 2\nwriters:\n  - prefix: com.evil.*\n    writer: cfengine\n", encoding="utf-8")

    model = load_site_model(priv / "services.yml", priv / "roles.yml", priv / "launchd-writers.yml")
    orig_snapshot = copy.deepcopy(model.services.data)
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )

    res = compile_host(
        model,
        host,
        schemas,
        overrides=parse_override_inputs([f"alice={alice}"]),
        tendcf_root=tendcf,
        site_lock=site_lock,
    )
    # Caller's SiteModel was NEVER mutated.
    assert model.services.data == orig_snapshot

    assert res.tainted is True
    assert res.substituted_inputs == ("alice",)
    assert res.site_lock_sha256 == site_lock.sha256
    with pytest.raises(WorkspaceError, match="refused"):
        res.assert_releasable()

    # Private domain coverage (comprehensive) won over foreign opt-out!
    sup = res.goal_file["domains"]["supervision"]
    assert sup["coverage"] == "comprehensive"

    # Both private `caddy` AND foreign `alice.caddy` + `alice.helper` rendered!
    svcs = sup["entries"]["service"]
    assert set(svcs) == {"com.example.caddy", "com.alice.caddy", "com.alice.helper"}
    assert svcs["com.example.caddy"]["bundle"] == "core"
    assert svcs["com.alice.caddy"]["bundle"] == "alice--core"
    assert svcs["com.alice.helper"]["bundle"] == "alice--core"

    # Foreign interlock namespaced cleanly!
    ils = sup["entries"]["interlock"]
    assert set(ils) == {"alice--net-ready"}
    assert ils["alice--net-ready"]["bundle"] == "alice--core"
    assert ils["alice--net-ready"]["defines_class"] == "alice__net_ready"

    # Cross-layer requires (`service:alice.caddy`, `service:caddy`, `service:alice.helper`) all satisfied!
    assert not any("which nothing on host" in d for d in res.diagnostics), res.diagnostics
    assert any("ignored private-only file(s)" in d for d in res.diagnostics)

    # Goal file projects cleanly through tools/projector.py!
    from tendcf.cli import load_projector

    projector = load_projector(tendcf)
    projected = projector.project(json.loads(res.canonical))
    assert b"com.alice.caddy" in projected and b"alice__net_ready" in projected


def test_compile_host_override_refusals_and_conflict_attribution(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "priv"
    _write_private_site(priv)
    lock_path = _write_lock(
        priv,
        _make_lock_dict(foreign={"alice": _alice_entry("alice"), "bob": _alice_entry("bob")}),
    )
    site_lock = load_site_lock(lock_path, schemas=schemas, site_root=priv)
    model = load_site_model(priv / "services.yml", priv / "roles.yml", priv / "launchd-writers.yml")
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )

    # 1. Reserved namespace 'tendcf' refused
    d_any = tmp_path / "any"
    d_any.mkdir()
    with pytest.raises(CompileError, match="reserved for the core tendcf input"):
        compile_host(model, host, schemas, overrides={"tendcf": d_any}, site_lock=site_lock)

    # 2. Undeclared namespace 'eve' refused
    with pytest.raises(CompileError, match="not declared as a foreign input"):
        compile_host(model, host, schemas, overrides={"eve": d_any}, site_lock=site_lock)

    # 3. Foreign service claiming private launchd.label -> conflict names BOTH files
    alice_dup_label = tmp_path / "alice-dup-label"
    f_dup = _write_foreign_alice(alice_dup_label, with_interlock=False)
    f_dup.write_text(f_dup.read_text().replace("com.alice.caddy", "com.example.caddy"), encoding="utf-8")
    with pytest.raises(CompileError) as exc_info:
        compile_host(model, host, schemas, overrides={"alice": alice_dup_label}, site_lock=site_lock)
    msg = str(exc_info.value)
    assert "com.example.caddy" in msg
    assert str(priv / "services.yml") in msg
    assert str(f_dup.resolve()) in msg

    # 4. Foreign service claiming private provides token (`port:8080`) -> conflict names BOTH files
    alice_dup_port = tmp_path / "alice-dup-port"
    f_port = _write_foreign_alice(alice_dup_port, with_interlock=False)
    f_port.write_text(f_port.read_text().replace("port:8443", "port:8080"), encoding="utf-8")
    with pytest.raises(CompileError) as exc_info:
        compile_host(model, host, schemas, overrides={"alice": alice_dup_port}, site_lock=site_lock)
    msg = str(exc_info.value)
    assert "port:8080" in msg and str(priv / "services.yml") in msg and str(f_port.resolve()) in msg

    # 5. Foreign service targeting uncovered launchd prefix (even if foreign launchd-writers.yml allows it) -> refused!
    alice_uncovered = tmp_path / "alice-uncovered"
    f_unc = _write_foreign_alice(alice_uncovered, with_interlock=False)
    f_unc.write_text(f_unc.read_text().replace("com.alice.caddy", "com.rogue.caddy"), encoding="utf-8")
    (alice_uncovered / "launchd-writers.yml").write_text(
        "contract_version: 2\nwriters:\n  - prefix: com.rogue.*\n    writer: cfengine\n",
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="com.rogue.caddy"):
        compile_host(model, host, schemas, overrides={"alice": alice_uncovered}, site_lock=site_lock)

    # 6. Foreign service targeting reserved org.tendcf.execd -> refused!
    alice_execd = tmp_path / "alice-execd"
    f_ex = _write_foreign_alice(alice_execd, with_interlock=False)
    f_ex.write_text(f_ex.read_text().replace("com.alice.caddy", "org.tendcf.execd"), encoding="utf-8")
    with pytest.raises(CompileError, match="reserved installer-owned unit"):
        compile_host(model, host, schemas, overrides={"alice": alice_execd}, site_lock=site_lock)

    # 7. Foreign service referencing unknown intra-input depends_on -> refused!
    alice_bad_dep = tmp_path / "alice-bad-dep"
    f_dep = _write_foreign_alice(alice_bad_dep, with_interlock=False)
    f_dep.write_text(f_dep.read_text().replace("depends_on: [helper]", "depends_on: [ghost]"), encoding="utf-8")
    with pytest.raises(CompileError, match="depends_on unknown foreign service 'ghost'"):
        compile_host(model, host, schemas, overrides={"alice": alice_bad_dep}, site_lock=site_lock)

    # 8. Foreign bundle colliding with literal private bundle `alice--core` -> refused!
    priv_bcoll = tmp_path / "priv-bcoll"
    _write_private_site(priv_bcoll)
    (priv_bcoll / "services.yml").write_text(
        (priv_bcoll / "services.yml").read_text().replace("  core:\n", "  core:\n    description: c\n    domain: supervision\n  alice--core:\n"),
        encoding="utf-8",
    )
    model_bcoll = load_site_model(priv_bcoll / "services.yml", priv_bcoll / "roles.yml", priv_bcoll / "launchd-writers.yml")
    alice_ok = tmp_path / "alice-ok"
    _write_foreign_alice(alice_ok, with_interlock=False)
    with pytest.raises(CompileError, match="alice--core.*collides"):
        compile_host(model_bcoll, host, schemas, overrides={"alice": alice_ok}, site_lock=site_lock)

    # 9. Multiple foreign inputs (alice + bob) colliding on launchd.label -> refused!
    bob_coll = tmp_path / "bob-coll"
    _write_foreign_alice(bob_coll, with_interlock=False)
    with pytest.raises(CompileError, match="com.alice.caddy"):
        compile_host(
            model,
            host,
            schemas,
            overrides={"alice": alice_ok, "bob": bob_coll},
            site_lock=site_lock,
        )


def test_compile_host_bundle_name_length_overflow_refused(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "priv"
    _write_private_site(priv)
    long_ns = "a" * 35
    lock_path = _write_lock(priv, _make_lock_dict(foreign={long_ns: _alice_entry(long_ns)}))
    site_lock = load_site_lock(lock_path, schemas=schemas, site_root=priv)
    model = load_site_model(priv / "services.yml", priv / "roles.yml", priv / "launchd-writers.yml")
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )
    ov = tmp_path / "ov"
    ov.mkdir()
    long_bundle = "b" * 35
    (ov / "services.yml").write_text(
        f"contract_version: 4\n"
        f"domains:\n  supervision:\n    description: d\n"
        f"bundles:\n  {long_bundle}:\n    description: b\n    domain: supervision\n"
        f"services: []\n",
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="exceeds 64 characters"):
        compile_host(model, host, schemas, overrides={long_ns: ov}, site_lock=site_lock)


# ---------------------------------------------------------------------------
# 3. CLI integration (`tendcf compile` with workspace / --site-lock / gates)
# ---------------------------------------------------------------------------


def test_cli_workspace_auto_discovers_site_lock_and_substitutes_override(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    ops = tmp_path / "tendcf-ops"
    priv = ops / "tendcf-private-djbclark"
    _write_private_site(priv)
    _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))

    alice = ops / "tendcf-public-alice"
    _write_foreign_alice(alice, with_interlock=True)

    env = _clean_env(tmp_path)
    out_file = tmp_path / "preview-goal.json"
    base_cmd = [
        "compile",
        "--host", "mac",
        "--platform", "macos",
        "--supervisor", "launchd",
        "--host-key", HOST_KEY,
        "--device-trust", str(priv / "device-trust.json"),
        "--ops-root", str(ops),
        "--site-name", "djbclark",
    ]

    # Clean release compile (no overrides) with valid site.lock -> exit 0!
    rel = _run_cli([*base_cmd, "--check-releasable"], env)
    assert rel.returncode == 0, rel.stderr.decode()
    rel_goal = json.loads(rel.stdout)
    assert set(rel_goal["domains"]["supervision"]["entries"]["service"]) == {"com.example.caddy"}

    # Dev override compile with -o + --allow-tainted -> exit 0, foreign service present!
    ov_res = _run_cli(
        [*base_cmd, "--override-input", f"alice={alice}", "--allow-tainted", "-o", str(out_file)],
        env,
    )
    assert ov_res.returncode == 0, ov_res.stderr.decode()
    ov_goal = json.loads(out_file.read_bytes())
    assert set(ov_goal["domains"]["supervision"]["entries"]["service"]) == {
        "com.example.caddy",
        "com.alice.caddy",
        "com.alice.helper",
    }
    assert set(ov_goal["domains"]["supervision"]["entries"]["interlock"]) == {"alice--net-ready"}

    # --project with dev override -> exit 0, projected CMDB includes foreign service!
    proj = _run_cli([*base_cmd, "--override-input", f"alice={alice}", "--project"], env)
    assert proj.returncode == 0, proj.stderr.decode()
    assert b"com.alice.caddy" in proj.stdout

    # --check-releasable with --site-lock outside site-private -> exit 1 (REFUSED)!
    outside_lock = _write_lock(tmp_path, _make_lock_dict())
    bad_lock_flag = _run_cli([*base_cmd, "--site-lock", str(outside_lock), "--check-releasable"], env)
    assert bad_lock_flag.returncode == 1
    assert b"REFUSED:" in bad_lock_flag.stderr and b"--site-lock outside" in bad_lock_flag.stderr

    # Empty --site-lock -> exit 2!
    empty_flag = _run_cli([*base_cmd, "--site-lock", ""], env)
    assert empty_flag.returncode == 2

    # Non-canonical site.lock in site-private -> exit 2 even without overrides!
    (priv / "site.lock").write_bytes((priv / "site.lock").read_bytes() + b"\n")
    bad_canon = _run_cli(base_cmd, env)
    assert bad_canon.returncode == 2
    assert b"not RFC 8785 canonical" in bad_canon.stderr
