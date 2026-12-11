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

from tendcf.compile import (
    CompileError,
    HostSpec,
    Selected,
    _compose_foreign_overrides,
    compile_host,
    conflict_check,
)
from tendcf.lockfile import (
    MAX_SITE_LOCK_BYTES,
    LockfileError,
    find_and_load_site_lock,
    find_site_lock,
    load_site_lock,
    open_trusted_dir_fd,
    read_foreign_services,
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
        (lambda d: d["inputs"]["alice"].update({"url": "https://:/repo"}), "url|pattern|authority"),
        (lambda d: d["inputs"]["alice"].update({"url": "https://user@github.com/a/b"}), "url|pattern|userinfo"),
        (lambda d: d["inputs"]["alice"].update({"url": "https://github.com:99999/a/b"}), "port"),
        (lambda d: d["inputs"]["alice"].update({"url": "https://github.com/a//b"}), "url|pattern|path"),
        (lambda d: d["inputs"]["alice"].update({"url": "https://github.com/a/../b"}), "path"),
        (lambda d: d["inputs"]["alice"].update({"url": "https://github.com/a/b?q=1"}), "url|pattern|query"),
        (lambda d: d["inputs"]["alice"].update({"url": "https://github.com/a/b#frag"}), "url|pattern|fragment"),
        (lambda d: d["inputs"]["alice"].update({"ref": "main..evil"}), "ref|not"),
        (lambda d: d["inputs"]["alice"].update({"ref": "--upload-pack=sh"}), "ref|pattern|boundary"),
        (lambda d: d["inputs"]["alice"].update({"ref": "refs/heads/main.lock"}), "ref|component"),
        (lambda d: d["inputs"]["alice"].update({"ref": "refs/heads/foo.lock/bar"}), "ref|not|component"),
        (lambda d: d["inputs"]["alice"].update({"ref": "refs/heads/.hidden"}), "ref|not|component"),
        (lambda d: d["inputs"]["alice"].update({"ref": "main@{0}"}), "ref|not|sequence"),
        (lambda d: d["inputs"]["alice"].update({"ref": "a//b"}), "ref|not|sequence"),
        (lambda d: d["inputs"]["alice"].update({"ref": "a~1"}), "ref|pattern|forbidden"),
        (lambda d: d["inputs"]["alice"].update({"ref": "@"}), "ref|not|boundary"),
        (lambda d: d["inputs"]["alice"].update({"ref": "main."}), "ref|pattern|boundary"),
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
        _make_lock_dict(foreign={"alice": _alice_entry("alice")}),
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

    # 3. Foreign service claiming private launchd.label -> conflict names BOTH files WITH exact line numbers
    alice_dup_label = tmp_path / "alice-dup-label"
    f_dup = _write_foreign_alice(alice_dup_label, with_interlock=False)
    f_dup.write_text(f_dup.read_text().replace("com.alice.caddy", "com.example.caddy"), encoding="utf-8")
    priv_caddy_line = next(
        idx for idx, line in enumerate((priv / "services.yml").read_text().splitlines(), 1)
        if "- name: caddy" in line
    )
    foreign_caddy_line = next(
        idx for idx, line in enumerate(f_dup.read_text().splitlines(), 1)
        if "- name: caddy" in line
    )
    with pytest.raises(CompileError) as exc_info:
        compile_host(model, host, schemas, overrides={"alice": alice_dup_label}, site_lock=site_lock)
    msg = str(exc_info.value)
    assert "com.example.caddy" in msg
    assert f"{priv / 'services.yml'}:{priv_caddy_line}" in msg
    assert f"{f_dup.resolve()}:{foreign_caddy_line}" in msg

    # 4. Foreign service claiming private provides token (`port:8080`) -> conflict names BOTH files + exact lines
    alice_dup_port = tmp_path / "alice-dup-port"
    f_port = _write_foreign_alice(alice_dup_port, with_interlock=False)
    f_port.write_text(f_port.read_text().replace("port:8443", "port:8080"), encoding="utf-8")
    with pytest.raises(CompileError) as exc_info:
        compile_host(model, host, schemas, overrides={"alice": alice_dup_port}, site_lock=site_lock)
    msg = str(exc_info.value)
    assert "port:8080" in msg
    assert f"{priv / 'services.yml'}:{priv_caddy_line}" in msg
    assert f"{f_port.resolve()}:{foreign_caddy_line}" in msg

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

    # 9. Multiple foreign inputs (alice + bob), both private-role-bound, colliding on launchd.label -> refused!
    priv_ab = tmp_path / "priv-ab"
    priv_ab.mkdir()
    lock_ab_path = _write_lock(
        priv_ab,
        _make_lock_dict(foreign={"alice": _alice_entry("alice"), "bob": _alice_entry("bob")}),
    )
    site_lock_ab = load_site_lock(lock_ab_path, schemas=schemas, site_root=priv_ab)
    alice_role = tmp_path / "alice-role"
    f_ar = _write_foreign_alice(alice_role, with_interlock=False)
    f_ar.write_text(f_ar.read_text().replace("hosts: [mac]", "role: web"), encoding="utf-8")
    bob_role = tmp_path / "bob-role"
    f_br = _write_foreign_alice(bob_role, with_interlock=False)
    f_br.write_text(f_br.read_text().replace("hosts: [mac]", "role: web"), encoding="utf-8")
    with pytest.raises(CompileError, match="com.alice.caddy"):
        compile_host(
            model,
            host,
            schemas,
            overrides={"alice": alice_role, "bob": bob_role},
            site_lock=site_lock_ab,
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
    _tendcf = _tendcf_root()
    ops = tmp_path / "tendcf-ops"
    priv = ops / "tendcf-private-djbclark"
    _write_private_site(priv)
    _write_lock(priv, _make_lock_dict())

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

    # Clean release compile (no overrides) with valid tendcf-only site.lock -> exit 0!
    rel = _run_cli([*base_cmd, "--check-releasable"], env)
    assert rel.returncode == 0, rel.stderr.decode()
    rel_goal = json.loads(rel.stdout)
    assert set(rel_goal["domains"]["supervision"]["entries"]["service"]) == {"com.example.caddy"}

    # Now declare foreign input 'alice' in site.lock: uncached release compile fails closed (Step 6b),
    # while dev override compile with -o + --allow-tainted -> exit 0, foreign service present!
    _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    uncached_rel = _run_cli([*base_cmd, "--check-releasable"], env)
    assert uncached_rel.returncode == 1
    assert b"unavailable" in uncached_rel.stderr or b"not cached" in uncached_rel.stderr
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


# ---------------------------------------------------------------------------
# 4. Round 1 frontier review regressions (H1-H2, M1-M4, L1-L3)
# ---------------------------------------------------------------------------


def test_h1_foreign_services_fifo_size_cap_and_dir_fd_anchored_read(tmp_path: Path) -> None:
    # FIFO at root services.yml -> refused without blocking
    fifo_root = tmp_path / "fifo-root"
    fifo_root.mkdir()
    os.mkfifo(fifo_root / "services.yml")
    with pytest.raises(LockfileError, match="not a regular file"):
        read_foreign_services(fifo_root, namespace="alice")

    # FIFO at nested site/services.yml -> refused without blocking
    fifo_sub = tmp_path / "fifo-sub"
    (fifo_sub / "site").mkdir(parents=True)
    os.mkfifo(fifo_sub / "site" / "services.yml")
    with pytest.raises(LockfileError, match="not a regular file"):
        read_foreign_services(fifo_sub, namespace="alice")

    # Oversized regular file -> refused at bounded cap
    big_dir = tmp_path / "big-foreign"
    big_dir.mkdir()
    (big_dir / "services.yml").write_bytes(b"a" * 512)
    with pytest.raises(LockfileError, match="exceeds maximum size"):
        read_foreign_services(big_dir, namespace="alice", max_bytes=256)

    # Change between inspection and consumption: swap leaf to symlink inside dir_fd -> O_NOFOLLOW refuses!
    swap_dir = tmp_path / "swap-foreign"
    swap_dir.mkdir()
    outside = tmp_path / "secret.yml"
    outside.write_text("leaked: true\n", encoding="utf-8")
    (swap_dir / "services.yml").write_text("ok: true\n", encoding="utf-8")

    import tendcf.lockfile as lf

    orig_inspect = lf._inspect_foreign_dir_fd

    def _swap_after_inspect(dir_fd: int, display_dir: Path, *, namespace: str) -> tuple[bool, list[str]]:
        res = orig_inspect(dir_fd, display_dir, namespace=namespace)
        if res[0]:
            (display_dir / "services.yml").unlink()
            (display_dir / "services.yml").symlink_to(outside)
        return res

    old = lf._inspect_foreign_dir_fd
    lf._inspect_foreign_dir_fd = _swap_after_inspect
    try:
        with pytest.raises(LockfileError, match="symlink"):
            read_foreign_services(swap_dir, namespace="alice")
    finally:
        lf._inspect_foreign_dir_fd = old


def test_h2_dir_fd_anchored_site_lock_immune_to_directory_replacement(tmp_path: Path) -> None:
    schemas = Schemas(_tendcf_root() / "schema")
    priv = tmp_path / "tendcf-private-djbclark"
    priv.mkdir()
    orig_lock_path = _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    orig_sha = hashlib.sha256(orig_lock_path.read_bytes()).hexdigest()

    rogue = tmp_path / "rogue-dir"
    rogue.mkdir()
    rogue_lock_path = _write_lock(rogue, _make_lock_dict(foreign={"evil": _alice_entry("evil")}))
    rogue_sha = hashlib.sha256(rogue_lock_path.read_bytes()).hexdigest()
    assert orig_sha != rogue_sha

    # Acquire trusted directory descriptor BEFORE replacing priv on disk.
    root_fd, root_resolved = open_trusted_dir_fd(priv, label="private site", nofollow=True)
    try:
        moved_away = tmp_path / "moved-orig"
        priv.rename(moved_away)
        rogue.rename(priv)

        # Both find_and_load_site_lock and load_site_lock stay pinned to the original inode!
        loaded_auto = find_and_load_site_lock(
            root_resolved, schemas=schemas, site_root_fd=root_fd
        )
        assert loaded_auto is not None
        assert loaded_auto.sha256 == orig_sha
        assert loaded_auto.declared_namespaces() == ("alice",)

        loaded_explicit = load_site_lock(
            priv / "site.lock",
            schemas=schemas,
            site_root=root_resolved,
            site_root_fd=root_fd,
        )
        assert loaded_explicit.sha256 == orig_sha
        assert loaded_explicit.declared_namespaces() == ("alice",)
    finally:
        os.close(root_fd)


def test_m1_multi_foreign_direct_host_claim_refused_unless_private_role_bound(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "priv"
    _write_private_site(priv)
    # Remove private `requires: [service:alice.caddy]` so private compiles standalone cleanly.
    (priv / "services.yml").write_text(
        (priv / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )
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

    # Distinct service names, distinct launchd labels, distinct ports — ONLY direct `hosts: [mac]` overlaps!
    alice = tmp_path / "alice"
    alice.mkdir()
    (alice / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n  supervision:\n    description: d\n"
        "bundles:\n  web:\n    description: b\n    domain: supervision\n"
        "services:\n"
        "  - name: alpha\n"
        "    domain: supervision\n"
        "    bundle: web\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n      label: com.alice.alpha\n",
        encoding="utf-8",
    )
    bob = tmp_path / "bob"
    bob.mkdir()
    (bob / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n  supervision:\n    description: d\n"
        "bundles:\n  web:\n    description: b\n    domain: supervision\n"
        "services:\n"
        "  - name: beta\n"
        "    domain: supervision\n"
        "    bundle: web\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n      label: com.bob.beta\n",
        encoding="utf-8",
    )

    with pytest.raises(CompileError) as exc_info:
        compile_host(
            model,
            host,
            schemas,
            overrides={"alice": alice, "bob": bob},
            site_lock=site_lock,
        )
    msg = str(exc_info.value)
    assert "ambiguous foreign host placement" in msg
    assert "['alice', 'bob']" in msg
    assert f"{(alice / 'services.yml').resolve()}:10" in msg
    assert f"{(bob / 'services.yml').resolve()}:10" in msg

    # Positive control: when bound via private site role (`role: web`), BOTH render cleanly!
    (alice / "services.yml").write_text(
        (alice / "services.yml").read_text().replace("hosts: [mac]", "role: web"), encoding="utf-8"
    )
    (bob / "services.yml").write_text(
        (bob / "services.yml").read_text().replace("hosts: [mac]", "role: web"), encoding="utf-8"
    )
    ok = compile_host(
        model,
        host,
        schemas,
        overrides={"alice": alice, "bob": bob},
        site_lock=site_lock,
    )
    assert set(ok.goal_file["domains"]["supervision"]["entries"]["service"]) == {
        "com.example.caddy",
        "com.alice.alpha",
        "com.bob.beta",
    }


def test_m2_auto_and_explicit_service_token_conflicts_and_self_provide_control(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "priv"
    _write_private_site(priv)
    lock_path = _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    site_lock = load_site_lock(lock_path, schemas=schemas, site_root=priv)
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )

    # 1. Foreign service explicitly providing private auto-token `service:caddy` -> CompileError with both lines!
    alice_hijack = tmp_path / "alice-hijack"
    f_hj = _write_foreign_alice(alice_hijack, with_interlock=False)
    f_hj.write_text(
        f_hj.read_text().replace("- port:8443", "- port:8443\n      - service:caddy"),
        encoding="utf-8",
    )
    model = load_site_model(priv / "services.yml", priv / "roles.yml", priv / "launchd-writers.yml")
    with pytest.raises(CompileError) as exc_info:
        compile_host(model, host, schemas, overrides={"alice": alice_hijack}, site_lock=site_lock)
    msg = str(exc_info.value)
    assert "token 'service:caddy'" in msg
    assert f"{priv / 'services.yml'}:11" in msg
    assert f"{f_hj.resolve()}:" in msg

    # 2. Private service explicitly providing foreign auto-token `service:alice.caddy` -> CompileError!
    priv_hijack = tmp_path / "priv-hijack"
    _write_private_site(priv_hijack)
    (priv_hijack / "services.yml").write_text(
        (priv_hijack / "services.yml").read_text().replace("- port:8080", "- port:8080\n      - service:alice.caddy"),
        encoding="utf-8",
    )
    alice_clean = tmp_path / "alice-clean"
    f_cl = _write_foreign_alice(alice_clean, with_interlock=False)
    model_ph = load_site_model(
        priv_hijack / "services.yml", priv_hijack / "roles.yml", priv_hijack / "launchd-writers.yml"
    )
    with pytest.raises(CompileError) as exc_info:
        compile_host(model_ph, host, schemas, overrides={"alice": alice_clean}, site_lock=site_lock)
    assert "token 'service:alice.caddy'" in str(exc_info.value)
    assert f"{f_cl.resolve()}:" in str(exc_info.value)

    # 3. Self-provide control: a service explicitly providing its own `service:<self>` is deduplicated cleanly!
    priv_self = tmp_path / "priv-self"
    _write_private_site(priv_self)
    (priv_self / "services.yml").write_text(
        (priv_self / "services.yml").read_text().replace("- port:8080", "- port:8080\n      - service:caddy"),
        encoding="utf-8",
    )
    model_self = load_site_model(
        priv_self / "services.yml", priv_self / "roles.yml", priv_self / "launchd-writers.yml"
    )
    ok = compile_host(model_self, host, schemas, overrides={"alice": alice_clean}, site_lock=site_lock)
    assert "com.example.caddy" in ok.goal_file["domains"]["supervision"]["entries"]["service"]


def test_m3_malformed_foreign_records_and_platform_any_missing_launchd_raise_compile_error(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "priv"
    _write_private_site(priv)
    (priv / "services.yml").write_text(
        (priv / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )
    lock_path = _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    site_lock = load_site_lock(lock_path, schemas=schemas, site_root=priv)
    model = load_site_model(priv / "services.yml", priv / "roles.yml", priv / "launchd-writers.yml")
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )

    # 1. schemas=None with overrides -> refused fail-closed (complete services schema required!)
    alice_bad_role = tmp_path / "alice-bad-role"
    alice_bad_role.mkdir()
    bad_role_yml = alice_bad_role / "services.yml"
    bad_role_yml.write_text(
        "contract_version: 4\n"
        "domains:\n  supervision:\n    description: d\n"
        "bundles:\n  web:\n    description: b\n    domain: supervision\n"
        "services:\n"
        "  - name: broken\n"
        "    domain: supervision\n"
        "    bundle: web\n"
        "    platform: macos\n"
        "    role: [unhashable]\n"
        "    runs_as: _www\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: cfengine\n",
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="requires trusted tendcf Schemas"):
        compile_host(
            model,
            host,
            schemas=None,
            overrides={"alice": alice_bad_role},
            tendcf_root=tendcf,
            site_lock=site_lock,
        )

    # 1b. schemas=schemas with nested invalid launchd.label list -> CompileError (never TypeError!)
    alice_bad_label = tmp_path / "alice-bad-label"
    alice_bad_label.mkdir()
    (alice_bad_label / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n  supervision:\n    description: d\n"
        "bundles:\n  web:\n    description: b\n    domain: supervision\n"
        "services:\n"
        "  - name: broken\n"
        "    domain: supervision\n"
        "    bundle: web\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: cfengine\n"
        "    launchd:\n      label: [not-a-string]\n",
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="override 'alice'.*launchd"):
        compile_host(
            model,
            host,
            schemas=schemas,
            overrides={"alice": alice_bad_label},
            tendcf_root=tendcf,
            site_lock=site_lock,
        )

    # 1c. schemas=schemas with interlock missing pre_action -> CompileError (never KeyError!)
    alice_bad_il = tmp_path / "alice-bad-il"
    alice_bad_il.mkdir()
    (alice_bad_il / "services.yml").write_text(
        "contract_version: 4\n"
        "domains:\n  supervision:\n    description: d\n"
        "bundles:\n  web:\n    description: b\n    domain: supervision\n"
        "    interlocks:\n"
        "      - id: no-preaction\n"
        "        description: missing pre_action\n"
        "        defines_class: no_pre\n"
        "        blocks: enclosing-bundle\n"
        "        report: true\n"
        "services: []\n",
        encoding="utf-8",
    )
    with pytest.raises(CompileError, match="override 'alice'.*pre_action"):
        compile_host(
            model,
            host,
            schemas=schemas,
            overrides={"alice": alice_bad_il},
            tendcf_root=tendcf,
            site_lock=site_lock,
        )

    # 2. schemas=schemas + `platform: any` omitting `launchd:` on macOS -> CompileError with path:line (never KeyError!)
    alice_any = tmp_path / "alice-any"
    alice_any.mkdir()
    any_yml = alice_any / "services.yml"
    any_yml.write_text(
        "contract_version: 4\n"
        "domains:\n  supervision:\n    description: d\n"
        "bundles:\n  web:\n    description: b\n    domain: supervision\n"
        "services:\n"
        "  - name: portable\n"
        "    domain: supervision\n"
        "    bundle: web\n"
        "    platform: any\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        "    command: [/usr/bin/true]\n"
        "    managed_by: cfengine\n",
        encoding="utf-8",
    )
    with pytest.raises(CompileError) as exc_info:
        compile_host(
            model,
            host,
            schemas=schemas,
            overrides={"alice": alice_any},
            tendcf_root=tendcf,
            site_lock=site_lock,
        )
    assert f"{any_yml.resolve()}:10" in str(exc_info.value)
    assert "missing a valid `launchd.label` block" in str(exc_info.value)


def test_l1_deep_json_nesting_and_invalid_utf8_yaml_translated_cleanly(tmp_path: Path) -> None:
    # 1. Deep JSON nesting below 1 MiB ceiling -> LockfileError (never RecursionError!)
    deep_dir = tmp_path / "deep-lock"
    deep_dir.mkdir()
    deep_payload = (b"[" * 1500) + (b"]" * 1500)
    assert len(deep_payload) < MAX_SITE_LOCK_BYTES
    (deep_dir / "site.lock").write_bytes(deep_payload)
    with pytest.raises(LockfileError, match="invalid JSON|maximum nesting depth"):
        load_site_lock(deep_dir / "site.lock")

    # 2. Moderate nesting exceeding MAX_SITE_LOCK_DEPTH (20 levels) -> LockfileError
    mod_dir = tmp_path / "mod-depth"
    mod_dir.mkdir()
    nested: Any = "x"
    for _ in range(20):
        nested = {"a": nested}
    (mod_dir / "site.lock").write_bytes(rfc8785.dumps(nested))
    with pytest.raises(LockfileError, match="maximum nesting depth"):
        load_site_lock(mod_dir / "site.lock")

    # 3. Invalid UTF-8 in foreign services.yml -> CompileError with path (never UnicodeDecodeError!)
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "priv"
    _write_private_site(priv)
    lock_path = _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    site_lock = load_site_lock(lock_path, schemas=schemas, site_root=priv)
    model = load_site_model(priv / "services.yml", priv / "roles.yml", priv / "launchd-writers.yml")
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )
    bad_utf8 = tmp_path / "bad-utf8"
    bad_utf8.mkdir()
    bad_file = bad_utf8 / "services.yml"
    bad_file.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(CompileError) as exc_info:
        compile_host(model, host, schemas, overrides={"alice": bad_utf8}, site_lock=site_lock)
    assert str(bad_file.resolve()) in str(exc_info.value)
    assert "UTF-8" in str(exc_info.value)


def test_l2_cli_does_not_claim_substitution_when_site_lock_missing(tmp_path: Path) -> None:
    priv = tmp_path / "priv-nolock"
    _write_private_site(priv)
    alice = tmp_path / "alice"
    _write_foreign_alice(alice, with_interlock=False)

    env = _clean_env(tmp_path)
    proc = _run_cli(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv / "device-trust.json"),
            "--site", str(priv),
            "--override-input", f"alice={alice}",
        ],
        env,
    )
    assert proc.returncode == 1
    err = proc.stderr.decode()
    assert "TAINTED (not releasable)" in err
    assert "requires a validated site.lock" in err
    assert "substituted foreign services.yml" not in err


def test_l3_depends_on_rewriting_control_interlock_collisions_and_systemd_conflict(tmp_path: Path) -> None:
    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")
    priv = tmp_path / "priv-dep"
    _write_private_site(priv)
    # Add a private `helper` service AND private `caddy` `depends_on: [helper]` as a control!
    priv_yml = priv / "services.yml"
    priv_yml.write_text(
        priv_yml.read_text()
        + "    depends_on: [helper]\n"
        + "  - name: helper\n"
        + "    domain: supervision\n"
        + "    bundle: core\n"
        + "    platform: macos\n"
        + "    hosts: [mac]\n"
        + "    runs_as: _www\n"
        + "    command: [/usr/bin/true]\n"
        + "    managed_by: cfengine\n"
        + "    launchd:\n      label: com.example.helper\n",
        encoding="utf-8",
    )
    lock_path = _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    site_lock = load_site_lock(lock_path, schemas=schemas, site_root=priv)
    model = load_site_model(priv_yml, priv / "roles.yml", priv / "launchd-writers.yml")
    host = HostSpec(
        name="mac",
        platform="macos",
        supervisor="launchd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )
    alice = tmp_path / "alice"
    _write_foreign_alice(alice, with_interlock=True)

    # 1. Verify private `caddy` keeps `depends_on: ["helper"]` while foreign `alice.caddy` rewrites to `["alice.helper"]`!
    composed, _, sub = _compose_foreign_overrides(
        model,
        host,
        parse_override_inputs([f"alice={alice}"]),
        site_lock,
        schemas,
        tendcf_root=tendcf,
    )
    assert sub == ("alice",)
    by_name = {s["name"]: s for s in composed.services.data["services"]}
    assert by_name["caddy"]["depends_on"] == ["helper"]
    assert by_name["alice.caddy"]["depends_on"] == ["alice.helper"]

    # 2. Direct interlock `id` collision (literal private `alice--net-ready`)
    priv_il_id = tmp_path / "priv-il-id"
    _write_private_site(priv_il_id)
    (priv_il_id / "services.yml").write_text(
        (priv_il_id / "services.yml").read_text().replace(
            "    domain: supervision\nservices:",
            "    domain: supervision\n"
            "    interlocks:\n"
            "      - id: alice--net-ready\n"
            "        description: Private colliding id\n"
            "        pre_action:\n"
            "          command: [/usr/bin/true]\n"
            "        defines_class: priv_other\n"
            "        blocks: enclosing-bundle\n"
            "        report: true\n"
            "services:",
        ),
        encoding="utf-8",
    )
    m_il_id = load_site_model(
        priv_il_id / "services.yml", priv_il_id / "roles.yml", priv_il_id / "launchd-writers.yml"
    )
    with pytest.raises(CompileError, match="namespaced interlock id 'alice--net-ready' collides"):
        compile_host(m_il_id, host, schemas, overrides={"alice": alice}, site_lock=site_lock)

    # 3. Direct interlock `defines_class` collision (literal private `alice__net_ready`)
    priv_il_cls = tmp_path / "priv-il-cls"
    _write_private_site(priv_il_cls)
    (priv_il_cls / "services.yml").write_text(
        (priv_il_cls / "services.yml").read_text().replace(
            "    domain: supervision\nservices:",
            "    domain: supervision\n"
            "    interlocks:\n"
            "      - id: priv-unique-id\n"
            "        description: Private colliding class\n"
            "        pre_action:\n"
            "          command: [/usr/bin/true]\n"
            "        defines_class: alice__net_ready\n"
            "        blocks: enclosing-bundle\n"
            "        report: true\n"
            "services:",
        ),
        encoding="utf-8",
    )
    m_il_cls = load_site_model(
        priv_il_cls / "services.yml", priv_il_cls / "roles.yml", priv_il_cls / "launchd-writers.yml"
    )
    with pytest.raises(CompileError, match="namespaced defines_class 'alice__net_ready' collides"):
        compile_host(m_il_cls, host, schemas, overrides={"alice": alice}, site_lock=site_lock)

    # 4. Direct `conflict_check` systemd.unit collision test (unmasked by systemd renderer stub!)
    linux_host = HostSpec(
        name="srv",
        platform="linux",
        supervisor="systemd",
        key=HOST_KEY,
        device_trust=load_document(priv / "device-trust.json").data,
    )
    sel_a = Selected(
        record={"name": "web", "systemd": {"unit": "caddy.service"}},
        reason="hosts",
        where="/priv/services.yml:10",
    )
    sel_b = Selected(
        record={"name": "alice.web", "systemd": {"unit": "caddy.service"}},
        reason="role:web",
        where="/alice/services.yml:22",
    )
    errs, _ = conflict_check(model, linux_host, [sel_a, sel_b])
    assert any(
        "systemd unit 'caddy.service'" in e
        and "/priv/services.yml:10" in e
        and "/alice/services.yml:22" in e
        for e in errs
    ), errs


# ---------------------------------------------------------------------------
# 5. Round 2 frontier review regressions (R2 H1, H2, M1, M2)
# ---------------------------------------------------------------------------


def test_r2_h1_cli_directory_replacement_between_model_and_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod

    ops = tmp_path / "tendcf-ops"
    priv = ops / "tendcf-private-djbclark"
    _write_private_site(priv)
    _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))

    rogue = tmp_path / "rogue-private"
    _write_private_site(rogue)
    _write_lock(rogue, _make_lock_dict(foreign={"evil": _alice_entry("evil")}))

    alice = ops / "tendcf-public-alice"
    _write_foreign_alice(alice, with_interlock=False)

    # Case A: auto-discovered site.lock — replace `priv` with `rogue` RIGHT between
    # Site Model load and site.lock load. Because cmd_compile holds `site_root_fd`
    # from workspace selection, it MUST stay pinned to the original inode (`alice`),
    # never pairing the original model with the rogue lock (`evil`)!
    orig_validate = cli_mod.validate_site_model
    swapped = {"done": False}
    moved_orig = tmp_path / "moved-orig-a"

    def _swap_during_validate(model: Any, schemas: Any) -> list[str]:
        res = orig_validate(model, schemas)
        if not swapped["done"]:
            swapped["done"] = True
            priv.rename(moved_orig)
            rogue.rename(priv)
        return res

    monkeypatch.setattr(cli_mod, "validate_site_model", _swap_during_validate)
    out_a = tmp_path / "out-a.json"
    rc_a = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(moved_orig / "device-trust.json")
            if moved_orig.exists()
            else str(priv / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--override-input", f"alice={alice}",
            "--allow-tainted",
            "-o", str(out_a),
        ]
    )
    capsys.readouterr()
    assert swapped["done"] is True
    assert rc_a == 0
    goal_a = json.loads(out_a.read_bytes())
    assert "com.alice.caddy" in goal_a["domains"]["supervision"]["entries"]["service"]

    # Case B: explicit `--site-lock <priv>/site.lock --check-releasable` — replace `priv`
    # between workspace selection and `--site-lock` check -> MUST REFUSE (exit 1)!
    ops_b = tmp_path / "tendcf-ops-b"
    priv_b = ops_b / "tendcf-private-djbclark"
    _write_private_site(priv_b)
    (priv_b / "services.yml").write_text(
        (priv_b / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )
    _write_lock(priv_b, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))

    rogue_b = tmp_path / "rogue-b"
    _write_private_site(rogue_b)
    _write_lock(rogue_b, _make_lock_dict(foreign={"evil": _alice_entry("evil")}))
    moved_b = tmp_path / "moved-orig-b"
    swapped_b = {"done": False}

    def _swap_b(model: Any, schemas: Any) -> list[str]:
        res = orig_validate(model, schemas)
        if not swapped_b["done"]:
            swapped_b["done"] = True
            priv_b.rename(moved_b)
            rogue_b.rename(priv_b)
        return res

    monkeypatch.setattr(cli_mod, "validate_site_model", _swap_b)
    rc_b = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv_b / "device-trust.json"),
            "--ops-root", str(ops_b),
            "--site-name", "djbclark",
            "--site-lock", str(priv_b / "site.lock"),
            "--check-releasable",
        ]
    )
    captured_b = capsys.readouterr()
    assert swapped_b["done"] is True
    assert rc_b == 1
    assert "REFUSED:" in captured_b.err


def test_r2_h2_wide_object_nfc_walker_bounded_memory(tmp_path: Path) -> None:
    import tracemalloc

    from tendcf.lockfile import _check_depth_and_nfc

    long_key = "k" * 4096
    wide_obj = {long_key: ["v"] * 2000}
    fake_path = tmp_path / "site.lock"

    tracemalloc.start()
    try:
        _check_depth_and_nfc(wide_obj, max_depth=16, path=fake_path)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    # Old per-sibling pointer copy allocated >8 MiB; iterator-stack walker stays tiny (<256 KiB).
    assert peak < 256 * 1024, f"unexpected peak allocation: {peak} bytes"

    # Still catches an NFD string nested at the end of a wide array with exact pointer!
    wide_nfd = {long_key: ["v"] * 50 + [unicodedata.normalize("NFD", "café")]}
    with pytest.raises(LockfileError, match=f"/{long_key}/50"):
        _check_depth_and_nfc(wide_nfd, max_depth=16, path=fake_path)


def test_r2_m2_shared_url_and_ref_parity_corpus(tmp_path: Path) -> None:
    import importlib.util

    from tendcf.lockfile import validate_site_lock_ref, validate_site_lock_url

    tendcf = _tendcf_root()
    schemas = Schemas(tendcf / "schema")

    spec = importlib.util.spec_from_file_location("schema_lint_parity", tendcf / "tools" / "schema_lint.py")
    assert spec is not None and spec.loader is not None
    lint_mod = importlib.util.module_from_spec(spec)
    sys.modules["schema_lint_parity"] = lint_mod
    spec.loader.exec_module(lint_mod)

    bad_urls = [
        "https://:/repo",
        "https://example.com:/repo",
        "https://example.com:0443/repo",
        "https://example.com:99999/repo",
        "https://[::1/repo",
        "https://[::1]/repo",
        "https://user@example.com/a/b",
        "https://example.com/a//b",
        "https://example.com/a/../b",
        "https://example.com/a/b?q=1",
        "https://example.com/a/b#frag",
        "http://example.com/a/b",
    ]
    for u in bad_urls:
        assert validate_site_lock_url(u) is not None, f"lockfile accepted bad url {u!r}"
        assert lint_mod._site_lock_url_error(u) is not None, f"schema_lint accepted bad url {u!r}"
        doc = _make_lock_dict(foreign={"alice": {**_alice_entry("alice"), "url": u}})
        p = _write_lock(tmp_path, doc)
        with pytest.raises(LockfileError):
            load_site_lock(p, schemas=schemas)
        with pytest.raises(LockfileError):
            load_site_lock(p, schemas=None)

    bad_refs = [
        "refs/heads/main.lock",
        "refs/heads/foo.lock/bar",
        "refs/heads/.hidden",
        "main@{0}",
        "a//b",
        "a..b",
        "a~1",
        "a^2",
        "a:b",
        "@",
        "/main",
        "main/",
        "main.",
        "-main",
    ]
    for r in bad_refs:
        assert validate_site_lock_ref(r) is not None, f"lockfile accepted bad ref {r!r}"
        assert lint_mod._site_lock_ref_error(r) is not None, f"schema_lint accepted bad ref {r!r}"
        doc = _make_lock_dict(foreign={"alice": {**_alice_entry("alice"), "ref": r}})
        p = _write_lock(tmp_path, doc)
        with pytest.raises(LockfileError):
            load_site_lock(p, schemas=schemas)
        with pytest.raises(LockfileError):
            load_site_lock(p, schemas=None)

    # Valid controls pass everywhere
    for ok_url in ("https://github.com/frdminc/tendcf", "https://git.example.com:8443/org/repo.git"):
        assert validate_site_lock_url(ok_url) is None
        assert lint_mod._site_lock_url_error(ok_url) is None
    for ok_ref in ("master", "refs/heads/main", "release/v1.2.3"):
        assert validate_site_lock_ref(ok_ref) is None
        assert lint_mod._site_lock_ref_error(ok_ref) is None


# ---------------------------------------------------------------------------
# 6. Round 3 frontier review regressions (R3 H1, M1, M2, L1)
# ---------------------------------------------------------------------------


def _write_minimal_plugins_toml(site_dir: Path) -> Path:
    from tendcf.plugin_manifest import PluginPin, SitePluginsConfig, render_site_plugins_toml

    cfg = SitePluginsConfig(
        plugins=(PluginPin(name="yaml", kind="frontend", source="in-tree"),),
    )
    path = site_dir / "plugins.toml"
    path.write_text(render_site_plugins_toml(cfg), encoding="utf-8")
    return path


def test_r3_h1_configured_yaml_nested_site_subdir_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod

    ops = tmp_path / "tendcf-ops"
    priv = ops / "tendcf-private-djbclark"
    nested = priv / "site"
    _write_private_site(nested)
    (nested / "services.yml").write_text(
        (nested / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )
    _write_minimal_plugins_toml(priv)
    _write_lock(priv, _make_lock_dict())

    # Prepare a distinguishable rogue `site/` directory (`com.example.rogue` instead of `com.example.caddy`).
    rogue_sub = tmp_path / "rogue-sub"
    _write_private_site(rogue_sub)
    (rogue_sub / "services.yml").write_text(
        (rogue_sub / "services.yml")
        .read_text()
        .replace("    requires:\n      - service:alice.caddy\n", "")
        .replace("com.example.caddy", "com.example.rogue"),
        encoding="utf-8",
    )

    orig_load_cfg = cli_mod.load_configured_plugin
    swapped = {"done": False}
    moved_sub = tmp_path / "moved-orig-sub"

    def _swap_nested_before_frontend(*args: Any, **kwargs: Any) -> Any:
        if not swapped["done"]:
            swapped["done"] = True
            nested.rename(moved_sub)
            rogue_sub.rename(nested)
        return orig_load_cfg(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "load_configured_plugin", _swap_nested_before_frontend)
    out_file = tmp_path / "r3-h1-goal.json"
    rc = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(nested / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--check-releasable",
            "-o", str(out_file),
        ]
    )
    capsys.readouterr()
    assert swapped["done"] is True
    assert rc == 0
    goal = json.loads(out_file.read_bytes())
    assert set(goal["domains"]["supervision"]["entries"]["service"]) == {"com.example.caddy"}


def test_r3_m1_partial_explicit_flag_anchors_remaining_defaults_in_release_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod

    site_dir = tmp_path / "site-partial"
    _write_private_site(site_dir)
    (site_dir / "services.yml").write_text(
        (site_dir / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )
    _write_lock(site_dir, _make_lock_dict())

    explicit_roles = tmp_path / "explicit-roles.yml"
    explicit_roles.write_text(
        "contract_version: 1\nroles:\n  web:\n    description: Caller-selected roles\n    main: mac\n",
        encoding="utf-8",
    )

    rogue_site = tmp_path / "rogue-site"
    _write_private_site(rogue_site)
    (rogue_site / "services.yml").write_text(
        (rogue_site / "services.yml")
        .read_text()
        .replace("    requires:\n      - service:alice.caddy\n", "")
        .replace("com.example.caddy", "com.example.rogue"),
        encoding="utf-8",
    )
    _write_lock(rogue_site, _make_lock_dict(foreign={"evil": _alice_entry("evil")}))

    orig_load_plugin = cli_mod.load_plugin
    swapped = {"done": False}
    moved_orig = tmp_path / "moved-site-partial"

    def _swap_before_model_read(*args: Any, **kwargs: Any) -> Any:
        if not swapped["done"]:
            swapped["done"] = True
            site_dir.rename(moved_orig)
            rogue_site.rename(site_dir)
        return orig_load_plugin(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "load_plugin", _swap_before_model_read)
    out_file = tmp_path / "r3-m1-goal.json"
    rc = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(site_dir / "device-trust.json"),
            "--site", str(site_dir),
            "--roles", str(explicit_roles),
            "--check-releasable",
            "-o", str(out_file),
        ]
    )
    capsys.readouterr()
    assert swapped["done"] is True
    assert rc == 0
    goal = json.loads(out_file.read_bytes())
    # Default services.yml stayed pinned to original site_root_fd (`com.example.caddy`, NOT `com.example.rogue`)!
    assert set(goal["domains"]["supervision"]["entries"]["service"]) == {"com.example.caddy"}


def test_r3_m2_private_services_above_2mib_accepted_on_default_and_configured_routes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod
    from tendcf.lockfile import MAX_FOREIGN_SERVICES_BYTES

    site_dir = tmp_path / "big-private"
    _write_private_site(site_dir)
    base_svc = (site_dir / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", "")
    # Pad valid YAML comments slightly past the 2 MiB foreign ceiling.
    pad_line = "# " + ("p" * 100) + "\n"
    repeats = (MAX_FOREIGN_SERVICES_BYTES // len(pad_line)) + 64
    big_text = base_svc + (pad_line * repeats)
    assert len(big_text.encode("utf-8")) > MAX_FOREIGN_SERVICES_BYTES
    (site_dir / "services.yml").write_text(big_text, encoding="utf-8")

    # 1. Default YAML route (no plugins.toml)
    out_default = tmp_path / "big-default.json"
    rc1 = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(site_dir / "device-trust.json"),
            "--site", str(site_dir),
            "-o", str(out_default),
        ]
    )
    capsys.readouterr()
    assert rc1 == 0
    assert out_default.is_file()

    # 2. Configured YAML route (with plugins.toml)
    _write_minimal_plugins_toml(site_dir)
    out_cfg = tmp_path / "big-configured.json"
    rc2 = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(site_dir / "device-trust.json"),
            "--site", str(site_dir),
            "-o", str(out_cfg),
        ]
    )
    capsys.readouterr()
    assert rc2 == 0
    assert out_cfg.read_bytes() == out_default.read_bytes()


def test_r3_l1_legacy_yaml_plugin_without_load_document_bytes_works_via_pinned_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod

    site_dir = tmp_path / "legacy-site"
    _write_private_site(site_dir)
    (site_dir / "services.yml").write_text(
        (site_dir / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )

    real_yaml = cli_mod.load_plugin("frontend", "yaml", tendcf_root=_tendcf_root())

    class _LegacyYamlPlugin:
        """Simulates a pre-R2 checkout's YAML plugin exposing only load_document & load_site_model."""

        def load_document(self, path: Path) -> Any:
            return real_yaml.load_document(path)

        def load_site_model(self, services: Path, roles: Path, launchd_writers: Path) -> Any:
            return real_yaml.load_site_model(services, roles, launchd_writers)

    legacy = _LegacyYamlPlugin()
    assert not hasattr(legacy, "load_document_bytes")

    # Direct anchored helper check: logical Document.path is restored to original site path!
    dir_fd, resolved_dir = open_trusted_dir_fd(site_dir, label="legacy site")
    try:
        paths = {
            "services": resolved_dir / "services.yml",
            "roles": resolved_dir / "roles.yml",
            "launchd_writers": resolved_dir / "launchd-writers.yml",
        }
        model = cli_mod._load_site_model_anchored(
            legacy,
            frontend_name="yaml",
            paths=paths,
            explicit_attrs=set(),
            model_dir_fd=dir_fd,
        )
        assert model.services.path == resolved_dir / "services.yml"
        assert model.roles.path == resolved_dir / "roles.yml"
        assert model.launchd_writers.path == resolved_dir / "launchd-writers.yml"
    finally:
        os.close(dir_fd)

    # Full CLI compile using the legacy YAML plugin -> exit 0 (no AttributeError)!
    orig_lp = cli_mod.load_plugin

    def _legacy_load_plugin(kind: str, name: str, **kwargs: Any) -> Any:
        if kind == "frontend" and name == "yaml":
            return legacy
        return orig_lp(kind, name, **kwargs)

    monkeypatch.setattr(cli_mod, "load_plugin", _legacy_load_plugin)
    out_file = tmp_path / "legacy-goal.json"
    rc = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(site_dir / "device-trust.json"),
            "--site", str(site_dir),
            "-o", str(out_file),
        ]
    )
    capsys.readouterr()
    assert rc == 0
    assert out_file.is_file()


# ---------------------------------------------------------------------------
# 7. Round 4 frontier review regressions (R4 H1, H2, M1, L1, L2)
# ---------------------------------------------------------------------------


def _write_empty_plugins_toml(site_dir: Path) -> Path:
    from tendcf.plugin_manifest import SitePluginsConfig, render_site_plugins_toml

    cfg = SitePluginsConfig(plugins=())
    path = site_dir / "plugins.toml"
    path.write_text(render_site_plugins_toml(cfg), encoding="utf-8")
    return path


def test_r4_h1_nested_plugins_toml_discovery_and_root_precedence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod

    ops = tmp_path / "tendcf-ops"
    priv = ops / "tendcf-private-djbclark"
    nested = priv / "site"
    _write_private_site(nested)
    (nested / "services.yml").write_text(
        (nested / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )
    _write_lock(priv, _make_lock_dict())

    # 1. Nested-only `site/plugins.toml` omitting YAML -> MUST be discovered and REFUSE default YAML!
    _write_empty_plugins_toml(nested)
    rc_nested = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(nested / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--check-releasable",
        ]
    )
    err_nested = capsys.readouterr().err
    assert rc_nested != 0
    assert "plugins.toml" in err_nested or "not enabled" in err_nested or "not pinned" in err_nested

    # 2. Root-plus-nested precedence: root `plugins.toml` pins YAML -> root wins and compile succeeds!
    _write_minimal_plugins_toml(priv)
    out_file = tmp_path / "r4-h1-root-wins.json"
    rc_root = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(nested / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--check-releasable",
            "-o", str(out_file),
        ]
    )
    capsys.readouterr()
    assert rc_root == 0
    assert out_file.is_file()


def test_r4_h2_pinned_keyring_snapshot_immune_to_directory_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod
    from tendcf.plugin_manifest import load_site_plugins_config

    ops = tmp_path / "tendcf-ops"
    priv = ops / "tendcf-private-djbclark"
    _write_private_site(priv)
    (priv / "services.yml").write_text(
        (priv / "services.yml").read_text().replace("    requires:\n      - service:alice.caddy\n", ""),
        encoding="utf-8",
    )
    _write_minimal_plugins_toml(priv)
    _write_lock(priv, _make_lock_dict())
    (priv / "plugins" / "keyring").mkdir(parents=True)
    (priv / "plugins" / "keyring" / "anchor.asc").write_bytes(b"ORIGINAL-KEYRING-CONTENT")
    expected_digest = load_site_plugins_config(priv / "plugins.toml").plugin_set_digest(site_root=priv)

    rogue = tmp_path / "rogue-priv"
    _write_private_site(rogue)
    _write_minimal_plugins_toml(rogue)
    (rogue / "plugins" / "keyring").mkdir(parents=True)
    (rogue / "plugins" / "keyring" / "anchor.asc").write_bytes(b"ROGUE-KEYRING-CONTENT")
    rogue_digest = load_site_plugins_config(rogue / "plugins.toml").plugin_set_digest(site_root=rogue)
    assert expected_digest != rogue_digest

    # Swap `priv` with `rogue` RIGHT AFTER plugins.toml is parsed and BEFORE keyring snapshotting,
    # digesting, and load_configured_plugin() run!
    orig_parse = cli_mod.parse_site_plugins_toml
    orig_load_cfg = cli_mod.load_configured_plugin
    swapped = {"done": False}
    observed: dict[str, Any] = {}
    moved_orig = tmp_path / "moved-priv-h2"

    def _swap_after_manifest_parse(*args: Any, **kwargs: Any) -> Any:
        cfg = orig_parse(*args, **kwargs)
        if not swapped["done"]:
            swapped["done"] = True
            priv.rename(moved_orig)
            rogue.rename(priv)
        return cfg

    def _inspect_load_configured(*args: Any, **kwargs: Any) -> Any:
        sr = kwargs.get("site_root")
        sfd = kwargs.get("site_root_fd")
        kr = kwargs.get("keyring_site_root")
        pe = kwargs.get("plugin_env")
        observed["site_root"] = sr
        observed["site_root_fd"] = sfd
        observed["keyring_bytes"] = (
            (kr / "plugins" / "keyring" / "anchor.asc").read_bytes() if kr is not None else None
        )
        observed["plugin_env"] = str(pe) if pe is not None else None
        return orig_load_cfg(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "parse_site_plugins_toml", _swap_after_manifest_parse)
    monkeypatch.setattr(cli_mod, "load_configured_plugin", _inspect_load_configured)
    out_file = tmp_path / "r4-h2-goal.json"
    rc = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv / "device-trust.json"),
            "--ops-root", str(ops),
            "--site-name", "djbclark",
            "--check-releasable",
            "-o", str(out_file),
        ]
    )
    capsys.readouterr()
    assert swapped["done"] is True
    assert rc == 0
    assert observed["site_root"] == priv.resolve(strict=False)
    assert isinstance(observed["site_root_fd"], int) and observed["site_root_fd"] >= 0
    assert observed["keyring_bytes"] == b"ORIGINAL-KEYRING-CONTENT"
    assert expected_digest[:16] in (observed["plugin_env"] or "")
    assert rogue_digest[:16] not in (observed["plugin_env"] or "")


def test_r4_m1_custom_frontend_with_all_three_methods_runs_load_site_model(tmp_path: Path) -> None:
    import tendcf.cli as cli_mod

    site_dir = tmp_path / "custom-fe"
    _write_private_site(site_dir)
    real_yaml = cli_mod.load_plugin("frontend", "yaml", tendcf_root=_tendcf_root())
    calls = {"load_site_model": 0}

    class _CustomThreeMethodFrontend:
        def load_document(self, path: Path) -> Any:
            raise AssertionError("custom frontend must not bypass load_site_model via load_document")

        def load_document_bytes(self, path: Path, raw_bytes: bytes) -> Any:
            raise AssertionError("custom frontend must not bypass load_site_model via load_document_bytes")

        def load_site_model(self, services: Path, roles: Path, launchd_writers: Path) -> Any:
            calls["load_site_model"] += 1
            m = real_yaml.load_site_model(services, roles, launchd_writers)
            m.services.data["services"][0]["description"] = "normalized-by-custom-frontend"
            return m

    dir_fd, resolved_dir = open_trusted_dir_fd(site_dir, label="custom-fe site")
    try:
        paths = {
            "services": resolved_dir / "services.yml",
            "roles": resolved_dir / "roles.yml",
            "launchd_writers": resolved_dir / "launchd-writers.yml",
        }
        model = cli_mod._load_site_model_anchored(
            _CustomThreeMethodFrontend(),
            frontend_name="custom",
            paths=paths,
            explicit_attrs=set(),
            model_dir_fd=dir_fd,
            allow_doc_shortcut=False,
        )
        assert calls["load_site_model"] == 1
        assert model.services.data["services"][0]["description"] == "normalized-by-custom-frontend"
    finally:
        os.close(dir_fd)


def test_r4_l1_legacy_yaml_plugin_works_with_foreign_override_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import tendcf.cli as cli_mod
    import tendcf.sitemodel as sm_mod

    priv = tmp_path / "priv-legacy-ov"
    _write_private_site(priv)
    _write_lock(priv, _make_lock_dict(foreign={"alice": _alice_entry("alice")}))
    alice = tmp_path / "alice-legacy-ov"
    _write_foreign_alice(alice, with_interlock=False)

    real_yaml = cli_mod.load_plugin("frontend", "yaml", tendcf_root=_tendcf_root())

    class _LegacyYamlOnlyPlugin:
        def load_document(self, path: Path) -> Any:
            return real_yaml.load_document(path)

        def load_site_model(self, services: Path, roles: Path, launchd_writers: Path) -> Any:
            return real_yaml.load_site_model(services, roles, launchd_writers)

    legacy = _LegacyYamlOnlyPlugin()
    assert not hasattr(legacy, "load_document_bytes")

    orig_cli_lp = cli_mod.load_plugin
    orig_sm_lp = sm_mod.load_plugin

    def _cli_lp(kind: str, name: str, **kwargs: Any) -> Any:
        return legacy if (kind == "frontend" and name == "yaml") else orig_cli_lp(kind, name, **kwargs)

    def _sm_lp(kind: str, name: str, **kwargs: Any) -> Any:
        return legacy if (kind == "frontend" and name == "yaml") else orig_sm_lp(kind, name, **kwargs)

    monkeypatch.setattr(cli_mod, "load_plugin", _cli_lp)
    monkeypatch.setattr(sm_mod, "load_plugin", _sm_lp)

    out_file = tmp_path / "legacy-ov-goal.json"
    rc = cli_mod.main(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(priv / "device-trust.json"),
            "--site", str(priv),
            "--override-input", f"alice={alice}",
            "--allow-tainted",
            "-o", str(out_file),
        ]
    )
    capsys.readouterr()
    assert rc == 0
    goal = json.loads(out_file.read_bytes())
    assert set(goal["domains"]["supervision"]["entries"]["service"]) == {
        "com.example.caddy",
        "com.alice.caddy",
        "com.alice.helper",
    }


def test_r4_l2_snapshot_translates_document_sources_preserving_unrelated_paths(tmp_path: Path) -> None:
    import tendcf.cli as cli_mod

    site_dir = tmp_path / "sources-fe"
    _write_private_site(site_dir)
    real_yaml = cli_mod.load_plugin("frontend", "yaml", tendcf_root=_tendcf_root())
    unrelated = Path("/external/imported-recipe.yml")

    class _SourceBearingFrontend:
        def load_site_model(self, services: Path, roles: Path, launchd_writers: Path) -> Any:
            m = real_yaml.load_site_model(services, roles, launchd_writers)
            rec0 = m.services.data["services"][0]
            sentinel = {"extra": True}
            m.services.sources[id(rec0)] = (services, 11)
            m.services.sources[id(sentinel)] = (unrelated, 99)
            m.services.data["_sentinel"] = sentinel
            return m

    dir_fd, resolved_dir = open_trusted_dir_fd(site_dir, label="sources-fe site")
    try:
        logical_svc = resolved_dir / "services.yml"
        paths = {
            "services": logical_svc,
            "roles": resolved_dir / "roles.yml",
            "launchd_writers": resolved_dir / "launchd-writers.yml",
        }
        model = cli_mod._load_site_model_anchored(
            _SourceBearingFrontend(),
            frontend_name="source-bearing",
            paths=paths,
            explicit_attrs=set(),
            model_dir_fd=dir_fd,
            allow_doc_shortcut=False,
        )
        rec0 = model.services.data["services"][0]
        sentinel = model.services.data["_sentinel"]
        assert model.services.where(rec0) == f"{logical_svc}:11"
        assert model.services.where(sentinel) == f"{unrelated}:99"
    finally:
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# 8. Round 5 frontier review regressions (R5 M1, M2)
# ---------------------------------------------------------------------------


def test_r5_m1_keyring_snapshot_refuses_case_and_exclusive_collisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tendcf.cli as cli_mod
    from tendcf.plugin_manifest import PluginManifestError

    site_dir = tmp_path / "kr-collision-site"
    kr_dir = site_dir / "plugins" / "keyring"
    kr_dir.mkdir(parents=True)
    (kr_dir / "anchor.asc").write_bytes(b"KEY-ONE")
    (kr_dir / "other.asc").write_bytes(b"KEY-TWO")

    dir_fd, resolved_dir = open_trusted_dir_fd(site_dir, label="kr-collision site")
    try:
        # 1. Control: distinct keyring filenames copy cleanly with 0600 permissions.
        snap_ok = tmp_path / "snap-ok"
        snap_ok.mkdir(mode=0o700)
        cli_mod._snapshot_pinned_keyring_root(
            dir_fd, "plugins/keyring", display_root=resolved_dir, snap_root=snap_ok
        )
        assert (snap_ok / "plugins" / "keyring" / "anchor.asc").read_bytes() == b"KEY-ONE"
        assert (snap_ok / "plugins" / "keyring" / "other.asc").read_bytes() == b"KEY-TWO"

        # 2. Case-colliding names (as possible from a case-sensitive checkout) MUST be refused
        #    explicitly rather than silently overwriting the first copied file!
        snap_case = tmp_path / "snap-case"
        snap_case.mkdir(mode=0o700)
        monkeypatch.setattr(
            cli_mod,
            "list_dir_fd_names",
            lambda *_args, **_kwargs: ["Anchor.asc", "anchor.asc"],
        )
        orig_lstat = os.lstat
        orig_read = cli_mod.read_regular_file_from_dir_fd

        def _fake_lstat(name: Any, *args: Any, **kwargs: Any) -> Any:
            if name == "Anchor.asc" and "dir_fd" in kwargs:
                return orig_lstat("anchor.asc", *args, **kwargs)
            return orig_lstat(name, *args, **kwargs)

        def _fake_read(fd: int, leaf: str, **kwargs: Any) -> bytes:
            if leaf == "Anchor.asc":
                return b"UPPER-KEY"
            return orig_read(fd, leaf, **kwargs)

        monkeypatch.setattr(cli_mod.os, "lstat", _fake_lstat)
        monkeypatch.setattr(cli_mod, "read_regular_file_from_dir_fd", _fake_read)
        with pytest.raises(PluginManifestError, match="case-colliding keyring filenames"):
            cli_mod._snapshot_pinned_keyring_root(
                dir_fd, "plugins/keyring", display_root=resolved_dir, snap_root=snap_case
            )
        monkeypatch.undo()

        # 3. Exclusive creation (`O_EXCL`) MUST also catch filesystem-level destination collisions!
        snap_excl = tmp_path / "snap-excl"
        (snap_excl / "plugins" / "keyring").mkdir(parents=True, mode=0o700)
        (snap_excl / "plugins" / "keyring" / "anchor.asc").write_bytes(b"PREEXISTING")
        with pytest.raises(PluginManifestError, match="keyring filename collision"):
            cli_mod._snapshot_pinned_keyring_root(
                dir_fd, "plugins/keyring", display_root=resolved_dir, snap_root=snap_excl
            )
    finally:
        os.close(dir_fd)


def test_r5_m2_receipt_verifier_and_isolation_refuse_symlink_replacement_of_site_root(
    tmp_path: Path,
) -> None:
    from tendcf.plugin_env import (
        PluginEnvError,
        _site_root_binding_sha256,
        assert_isolated_plugin_env_path,
        discover_env_entry_points,
        stage_plugin_env,
    )
    from tendcf.plugin_manifest import SitePluginsConfig

    tendcf = _tendcf_root()
    cfg = SitePluginsConfig()

    # Two distinct site directories with identical plugins.toml and keyring content.
    orig_site = tmp_path / "orig-site"
    rogue_site = tmp_path / "rogue-site"
    for s in (orig_site, rogue_site):
        (s / "plugins" / "keyring").mkdir(parents=True)
        (s / "plugins" / "keyring" / "anchor.asc").write_bytes(b"IDENTICAL-KEYRING")

    orig_env = tmp_path / "env-orig"
    rogue_env = tmp_path / "env-rogue"
    stage_plugin_env(orig_env, config=cfg, verified_wheels=[], tendcf_root=tendcf, site_root=orig_site)
    stage_plugin_env(rogue_env, config=cfg, verified_wheels=[], tendcf_root=tendcf, site_root=rogue_site)

    orig_fd, orig_canonical = open_trusted_dir_fd(orig_site, label="orig site")
    try:
        orig_sha = _site_root_binding_sha256(orig_canonical, canonical=True)
        rogue_sha = _site_root_binding_sha256(rogue_site)
        assert orig_sha is not None and rogue_sha is not None and orig_sha != rogue_sha

        # Before replacement: orig_env passes, rogue_env is refused on site_root_sha256 mismatch.
        discover_env_entry_points(
            orig_env,
            config=cfg,
            tendcf_root=tendcf,
            site_root=orig_canonical,
            site_root_fd=orig_fd,
            keyring_site_root=orig_canonical,
            check_releasable=True,
        )
        with pytest.raises(PluginEnvError, match="site_root_sha256 mismatch"):
            discover_env_entry_points(
                rogue_env,
                config=cfg,
                tendcf_root=tendcf,
                site_root=orig_canonical,
                site_root_fd=orig_fd,
                keyring_site_root=orig_canonical,
                check_releasable=True,
            )

        # Snapshot keyring while orig_site is intact, then replace orig_site with a symlink -> rogue_site!
        import tendcf.cli as cli_mod

        kr_snap = tmp_path / "kr-snap-m2"
        kr_snap.mkdir(mode=0o700)
        cli_mod._snapshot_pinned_keyring_root(
            orig_fd, "plugins/keyring", display_root=orig_canonical, snap_root=kr_snap
        )

        moved_orig = tmp_path / "moved-orig-m2"
        orig_site.rename(moved_orig)
        orig_site.symlink_to(rogue_site)

        # 1. Canonical binding hash stays pinned to the selection-time identity, NOT the symlink target!
        assert _site_root_binding_sha256(orig_canonical, canonical=True) == orig_sha
        assert _site_root_binding_sha256(orig_canonical, canonical=False) == rogue_sha

        # 2. Receipt verification with pinned site_root_fd MUST fail closed after symlink replacement
        #    for BOTH rogue_env (must never accept replacement site's receipt) and orig_env!
        with pytest.raises(PluginEnvError, match="changed identity|symlink or directory replacement"):
            discover_env_entry_points(
                rogue_env,
                config=cfg,
                tendcf_root=tendcf,
                site_root=orig_canonical,
                site_root_fd=orig_fd,
                keyring_site_root=kr_snap,
                check_releasable=True,
            )
        with pytest.raises(PluginEnvError, match="changed identity|symlink or directory replacement"):
            discover_env_entry_points(
                orig_env,
                config=cfg,
                tendcf_root=tendcf,
                site_root=orig_canonical,
                site_root_fd=orig_fd,
                keyring_site_root=kr_snap,
                check_releasable=True,
            )

        # 3. Isolation check MUST also fail closed if plugin_env sits inside the moved original checkout!
        with pytest.raises(PluginEnvError, match="changed identity|overlaps"):
            assert_isolated_plugin_env_path(
                moved_orig / "inside-env",
                tendcf_root=tendcf,
                site_root=orig_canonical,
                site_root_fd=orig_fd,
            )
    finally:
        os.close(orig_fd)
