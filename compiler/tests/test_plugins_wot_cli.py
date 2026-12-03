"""Comprehensive tests for issue #47: OpenPGP Web of Trust, wheel verification,
isolated plugin environments, non-deduplicating entry-point loading, and `tendcf plugin` CLI.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import warnings
import zipfile
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import cli
from tendcf.plugin_env import (
    PluginEnvError,
    assert_isolated_plugin_env_path,
    discover_env_entry_points,
    stage_plugin_env,
    verify_release_wheels,
    verify_wheel_artifact,
)
from tendcf.plugin_manifest import (
    KeyRevocation,
    PluginManifestError,
    SitePluginsConfig,
    TrustAnchor,
    TrustPolicy,
    format_rfc3339_utc,
    load_release_manifest,
    load_site_plugins_config,
    parse_release_manifest_bytes,
    parse_site_plugins_toml,
    render_site_plugins_toml,
    utc_now,
    write_site_plugins_config,
)
from tendcf.plugin_wot import (
    PluginTrustError,
    select_wot_backend,
    verify_detached_manifest_signature,
)
from tendcf.plugins import PluginError, load_configured_plugin, load_out_of_tree_plugin

COMPILER_DIR = Path(__file__).resolve().parent.parent
TENDCF_ROOT = COMPILER_DIR.parent
SITE_EXAMPLE = COMPILER_DIR / "examples" / "site"
HOST_KEY = "ed25519:" + "b2" * 32


# ---------------------------------------------------------------------------
# Helpers: real GnuPG key/WoT fixture builder + PEP 427 wheel builder
# ---------------------------------------------------------------------------


@pytest.fixture
def gpg_tmp() -> Any:
    """Short temp dir under /tmp so gpg-agent Unix sockets stay below macOS's 104-byte limit."""
    base = "/tmp" if Path("/tmp").is_dir() else None
    with tempfile.TemporaryDirectory(prefix="tg.", dir=base) as td:
        yield Path(td)


def _gpg_run(home: Path, *args: str, inp: str | None = None) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ["PATH"], "GNUPGHOME": str(home), "LC_ALL": "C"}
    return subprocess.run(
        ["gpg", "--batch", "--no-tty", "--yes", "--no-options", "--homedir", str(home), *args],
        input=inp,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _make_gpg_identity(base: Path, name: str) -> tuple[Path, str, str]:
    home = base / f"gpg_{name}"
    home.mkdir(mode=0o700)
    r = _gpg_run(
        home,
        "--passphrase",
        "",
        "--quick-generate-key",
        f"{name} <{name}@tendcf.test>",
        "ed25519",
        "cert,sign",
        "2y",
    )
    assert r.returncode == 0, r.stderr
    lst = _gpg_run(home, "--with-colons", "--list-keys")
    fpr = ""
    for line in lst.stdout.splitlines():
        if line.startswith("fpr:"):
            fpr = line.split(":")[9].upper()
            break
    assert len(fpr) == 40
    pub = _gpg_run(home, "--armor", "--export", fpr).stdout
    return home, fpr, pub


def _gpg_certify(signer_home: Path, target_pub: str, target_fpr: str) -> str:
    assert _gpg_run(signer_home, "--import", inp=target_pub).returncode == 0
    assert _gpg_run(signer_home, "--quick-sign-key", target_fpr).returncode == 0
    return _gpg_run(signer_home, "--armor", "--export", target_fpr).stdout


def _gpg_tsign(
    signer_home: Path,
    target_pub: str,
    target_fpr: str,
    *,
    trust_level: int = 2,  # 1 = marginal, 2 = full
    depth: int = 1,
) -> str:
    assert _gpg_run(signer_home, "--import", inp=target_pub).returncode == 0
    r = _gpg_run(
        signer_home,
        "--command-fd",
        "0",
        "--status-fd",
        "1",
        "--edit-key",
        target_fpr,
        "tsign",
        "save",
        inp=f"{trust_level}\n{depth}\n\n",
    )
    assert r.returncode == 0, r.stderr + r.stdout
    return _gpg_run(signer_home, "--armor", "--export", target_fpr).stdout


def _gpg_detach_sign(signer_home: Path, payload: Path, sig_out: Path) -> Path:
    r = _gpg_run(signer_home, "--armor", "--detach-sign", "-o", str(sig_out), str(payload))
    assert r.returncode == 0, r.stderr
    return sig_out


def _build_wheel(
    out_dir: Path,
    *,
    dist: str,
    version: str,
    files: dict[str, bytes],
    requires_dist: list[str] | None = None,
    requires_python: str | None = None,
    wheel_tag: str = "py3-none-any",
    wheel_meta_tag: str | None = None,
    wheel_meta_tags: list[str] | None = None,
    entry_points_txt: str | None = None,
    tamper_record: bool = False,
    omit_from_record: str | None = None,
    add_symlink_member: str | None = None,
    duplicate_member: str | None = None,
) -> tuple[Path, str]:
    """Build a valid (or deliberately tampered) PEP 427 `.whl` and return `(path, sha256)`."""
    norm_fn_dist = dist.replace("-", "_")
    filename = f"{norm_fn_dist}-{version}-{wheel_tag}.whl"
    whl_path = out_dir / filename
    dist_info = f"{norm_fn_dist}-{version}.dist-info"

    meta_lines = [
        "Metadata-Version: 2.1",
        f"Name: {dist}",
        f"Version: {version}",
    ]
    if requires_python is not None:
        meta_lines.append(f"Requires-Python: {requires_python}")
    for req in requires_dist or []:
        meta_lines.append(f"Requires-Dist: {req}")
    meta_bytes = ("\n".join(meta_lines) + "\n").encode("utf-8")

    eff_tags = (
        wheel_meta_tags
        if wheel_meta_tags is not None
        else [wheel_meta_tag if wheel_meta_tag is not None else wheel_tag]
    )
    tag_lines = "".join(f"Tag: {t}\n" for t in eff_tags)
    wheel_bytes = (
        "Wheel-Version: 1.0\n"
        "Generator: tendcf-test\n"
        "Root-Is-Purelib: true\n"
        f"{tag_lines}"
    ).encode("utf-8")

    all_files = dict(files)
    all_files[f"{dist_info}/METADATA"] = meta_bytes
    all_files[f"{dist_info}/WHEEL"] = wheel_bytes
    if entry_points_txt is not None:
        all_files[f"{dist_info}/entry_points.txt"] = entry_points_txt.encode("utf-8")

    record_rows: list[str] = []
    for member, data in sorted(all_files.items()):
        if member == omit_from_record:
            continue
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        if tamper_record and member.endswith(".py"):
            digest = "A" * len(digest)
        record_rows.append(f"{member},sha256={digest},{len(data)}")
    record_rows.append(f"{dist_info}/RECORD,,")
    all_files[f"{dist_info}/RECORD"] = ("\n".join(record_rows) + "\n").encode("utf-8")

    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for member, data in sorted(all_files.items()):
            zf.writestr(member, data)
            if duplicate_member == member:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    zf.writestr(member, data)
        if add_symlink_member is not None:
            zi = zipfile.ZipInfo(add_symlink_member)
            zi.create_system = 3  # Unix
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")

    sha = hashlib.sha256(whl_path.read_bytes()).hexdigest()
    return whl_path, sha


def _write_manifest(
    path: Path,
    *,
    name: str,
    kind: str,
    dist: str,
    version: str,
    entry_point: str,
    wheel_filename: str,
    wheel_sha256: str,
    release_seq: int = 1,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
    dependencies: list[dict[str, str]] | None = None,
) -> Path:
    now = utc_now()
    iss = issued_at if issued_at is not None else now - timedelta(minutes=5)
    exp = expires_at if expires_at is not None else now + timedelta(days=30)
    doc = {
        "schema_version": 1,
        "plugin": {
            "name": name,
            "kind": kind,
            "distribution": dist,
            "version": version,
            "entry_point_group": "tendcf.frontends" if kind == "frontend" else "tendcf.importers",
            "entry_point": entry_point,
        },
        "release_seq": release_seq,
        "issued_at": format_rfc3339_utc(iss),
        "expires_at": format_rfc3339_utc(exp),
        "wheel": {
            "filename": wheel_filename,
            "sha256": wheel_sha256,
        },
        "dependencies": dependencies or [],
    }
    path.write_bytes(rfc8785.dumps(doc))
    return path


def _run_cli(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = {k: v for k, v in (os.environ if env is None else env).items()}
    run_env["PYTHONPATH"] = str(COMPILER_DIR)
    return subprocess.run(
        [sys.executable, "-m", "tendcf.cli", *args],
        capture_output=True,
        text=True,
        env=run_env,
        check=False,
    )


# ---------------------------------------------------------------------------
# 1. Real GnuPG Web of Trust: depth 0/1/2/3, marginal thresholds, direct anchors
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_gpg_wot_bounded_depth_marginal_threshold_and_direct_anchor(tmp_path: Path, gpg_tmp: Path) -> None:
    keys_dir = gpg_tmp / "k"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "root")
    direct_h, direct_fpr, direct_pub = _make_gpg_identity(keys_dir, "direct")
    i1_h, i1_fpr, i1_pub = _make_gpg_identity(keys_dir, "intro1")
    i2_h, i2_fpr, i2_pub = _make_gpg_identity(keys_dir, "intro2")
    i3_h, i3_fpr, i3_pub = _make_gpg_identity(keys_dir, "intro3")
    m1_h, m1_fpr, m1_pub = _make_gpg_identity(keys_dir, "marg1")
    m2_h, m2_fpr, m2_pub = _make_gpg_identity(keys_dir, "marg2")
    a0_h, a0_fpr, a0_pub = _make_gpg_identity(keys_dir, "auth0")
    a1_h, a1_fpr, a1_pub = _make_gpg_identity(keys_dir, "auth1")
    a2_h, a2_fpr, a2_pub = _make_gpg_identity(keys_dir, "auth2")
    a3_h, a3_fpr, a3_pub = _make_gpg_identity(keys_dir, "auth3")
    am1_h, am1_fpr, am1_pub = _make_gpg_identity(keys_dir, "auth_marg1")
    am2_h, am2_fpr, am2_pub = _make_gpg_identity(keys_dir, "auth_marg2")
    untrusted_h, _, untrusted_pub = _make_gpg_identity(keys_dir, "untrusted")
    direct_child_h, dc_fpr, dc_pub = _make_gpg_identity(keys_dir, "direct_child")

    # Build certification graph:
    # root -> a0 (direct cert)
    a0_cert = _gpg_certify(root_h, a0_pub, a0_fpr)
    # root --tsign(full, depth=3)--> i1 --cert--> a1
    i1_cert = _gpg_tsign(root_h, i1_pub, i1_fpr, trust_level=2, depth=3)
    a1_cert = _gpg_certify(i1_h, a1_pub, a1_fpr)
    # i1 --tsign(full, depth=2)--> i2 --cert--> a2
    i2_cert = _gpg_tsign(i1_h, i2_pub, i2_fpr, trust_level=2, depth=2)
    a2_cert = _gpg_certify(i2_h, a2_pub, a2_fpr)
    # i2 --tsign(full, depth=1)--> i3 --cert--> a3 (3 intermediate introducers: exceeds max_depth=2!)
    i3_cert = _gpg_tsign(i2_h, i3_pub, i3_fpr, trust_level=2, depth=1)
    a3_cert = _gpg_certify(i3_h, a3_pub, a3_fpr)
    # root --tsign(marginal, depth=1)--> m1, m2; m1 -> am1 (only 1 marginal); m1+m2 -> am2 (2 marginals)
    m1_cert = _gpg_tsign(root_h, m1_pub, m1_fpr, trust_level=1, depth=1)
    m2_cert = _gpg_tsign(root_h, m2_pub, m2_fpr, trust_level=1, depth=1)
    am1_cert = _gpg_certify(m1_h, am1_pub, am1_fpr)
    am2_cert_1 = _gpg_certify(m1_h, am2_pub, am2_fpr)
    am2_cert = _gpg_certify(m2_h, am2_cert_1, am2_fpr)
    # direct_anchor tries to certify direct_child (MUST NOT work: role="direct" cannot introduce!)
    dc_cert = _gpg_certify(direct_h, dc_pub, dc_fpr)

    site_root = tmp_path / "site-private"
    kr = site_root / "plugins" / "keyring"
    kr.mkdir(parents=True)
    (kr / "root.asc").write_text(root_pub, encoding="utf-8")
    (kr / "direct.asc").write_text(direct_pub, encoding="utf-8")
    (kr / "graph.asc").write_text(
        "\n".join(
            [
                i1_cert,
                i2_cert,
                i3_cert,
                m1_cert,
                m2_cert,
                a0_cert,
                a1_cert,
                a2_cert,
                a3_cert,
                am1_cert,
                am2_cert,
                untrusted_pub,
                dc_cert,
            ]
        ),
        encoding="utf-8",
    )

    manifest = tmp_path / "plugin-release.json"
    manifest.write_text('{"schema_version": 1}\n', encoding="utf-8")

    sigs = {
        "root": _gpg_detach_sign(root_h, manifest, tmp_path / "root.asc"),
        "direct": _gpg_detach_sign(direct_h, manifest, tmp_path / "direct.asc"),
        "a0": _gpg_detach_sign(a0_h, manifest, tmp_path / "a0.asc"),
        "a1": _gpg_detach_sign(a1_h, manifest, tmp_path / "a1.asc"),
        "a2": _gpg_detach_sign(a2_h, manifest, tmp_path / "a2.asc"),
        "a3": _gpg_detach_sign(a3_h, manifest, tmp_path / "a3.asc"),
        "am1": _gpg_detach_sign(am1_h, manifest, tmp_path / "am1.asc"),
        "am2": _gpg_detach_sign(am2_h, manifest, tmp_path / "am2.asc"),
        "untrusted": _gpg_detach_sign(untrusted_h, manifest, tmp_path / "untrusted.asc"),
        "dc": _gpg_detach_sign(direct_child_h, manifest, tmp_path / "dc.asc"),
    }

    anchors = (
        TrustAnchor(fingerprint=root_fpr, label="site-root", role="root", key_file="root.asc"),
        TrustAnchor(fingerprint=direct_fpr, label="direct-author", role="direct", key_file="direct.asc"),
    )

    def _policy(depth: int) -> TrustPolicy:
        return TrustPolicy(
            keyring_dir="plugins/keyring",
            max_depth=depth,
            marginal_threshold=2,
            full_threshold=1,
            backend="gpg",
            anchors=anchors,
        )

    # Depth 0: root, direct, and a0 (directly certified by root) pass; a1/a2/a3/untrusted/dc fail.
    res_root = verify_detached_manifest_signature(manifest, sigs["root"], site_root=site_root, policy=_policy(0))
    assert res_root.trust_level == "ultimate" and res_root.primary_fingerprint == root_fpr
    res_direct = verify_detached_manifest_signature(manifest, sigs["direct"], site_root=site_root, policy=_policy(0))
    assert res_direct.trust_level == "direct" and res_direct.primary_fingerprint == direct_fpr
    res_a0 = verify_detached_manifest_signature(manifest, sigs["a0"], site_root=site_root, policy=_policy(0))
    assert res_a0.trust_level == "full" and res_a0.primary_fingerprint == a0_fpr

    for blocked in ("a1", "a2", "a3", "untrusted", "dc"):
        with pytest.raises(PluginTrustError, match="Web-of-Trust check failed"):
            verify_detached_manifest_signature(manifest, sigs[blocked], site_root=site_root, policy=_policy(0))

    # Depth 1 (default): a1 and am2 (2 marginals) pass; am1 (1 marginal), a2, a3, dc fail!
    res_a1 = verify_detached_manifest_signature(manifest, sigs["a1"], site_root=site_root, policy=_policy(1))
    assert res_a1.trust_level == "full" and res_a1.primary_fingerprint == a1_fpr
    res_am2 = verify_detached_manifest_signature(manifest, sigs["am2"], site_root=site_root, policy=_policy(1))
    assert res_am2.trust_level == "full" and res_am2.primary_fingerprint == am2_fpr
    for blocked in ("am1", "a2", "a3", "dc"):
        with pytest.raises(PluginTrustError, match="Web-of-Trust check failed"):
            verify_detached_manifest_signature(manifest, sigs[blocked], site_root=site_root, policy=_policy(1))

    # Depth 2 (max): a2 passes; a3 (3 introducers) and dc (direct anchor cannot introduce) STILL fail!
    res_a2 = verify_detached_manifest_signature(manifest, sigs["a2"], site_root=site_root, policy=_policy(2))
    assert res_a2.trust_level == "full" and res_a2.primary_fingerprint == a2_fpr
    for blocked in ("a3", "dc"):
        with pytest.raises(PluginTrustError, match="Web-of-Trust check failed"):
            verify_detached_manifest_signature(manifest, sigs[blocked], site_root=site_root, policy=_policy(2))

    # Tampered manifest byte -> refused!
    tampered = tmp_path / "tampered.json"
    tampered.write_text('{"schema_version": 2}\n', encoding="utf-8")
    with pytest.raises(PluginTrustError):
        verify_detached_manifest_signature(tampered, sigs["a0"], site_root=site_root, policy=_policy(1))

    # Clearsigned blob & multi-sig blob -> refused!
    clearsigned = tmp_path / "clear.asc"
    clearsigned.write_text("-----BEGIN PGP SIGNED MESSAGE-----\nfoo\n-----BEGIN PGP SIGNATURE-----\n-----END PGP SIGNATURE-----\n", encoding="utf-8")
    with pytest.raises(PluginTrustError, match="clearsigned document refused"):
        verify_detached_manifest_signature(manifest, clearsigned, site_root=site_root, policy=_policy(1))

    multisig = tmp_path / "multi.asc"
    multisig.write_text(sigs["a0"].read_text(encoding="utf-8") + "\n" + sigs["root"].read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(PluginTrustError, match="exactly one"):
        verify_detached_manifest_signature(manifest, multisig, site_root=site_root, policy=_policy(1))


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_soft_vs_hard_revocation_and_historical_rebuild(tmp_path: Path, gpg_tmp: Path) -> None:
    keys_dir = gpg_tmp / "k"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "root")
    auth_h, auth_fpr, auth_pub = _make_gpg_identity(keys_dir, "auth")
    auth_cert = _gpg_certify(root_h, auth_pub, auth_fpr)

    site_root = tmp_path / "site-private"
    kr = site_root / "plugins" / "keyring"
    kr.mkdir(parents=True)
    (kr / "root.asc").write_text(root_pub, encoding="utf-8")
    (kr / "auth.asc").write_text(auth_cert, encoding="utf-8")

    manifest = tmp_path / "plugin-release.json"
    manifest.write_text('{"schema_version": 1}\n', encoding="utf-8")
    sig = _gpg_detach_sign(auth_h, manifest, tmp_path / "plugin-release.json.asc")

    now = utc_now()
    # Suppose key was soft-revoked 1 hour AFTER the signature/pin (so historical check before revocation passes).
    rev_future = now + timedelta(hours=1)
    soft_policy = TrustPolicy(
        keyring_dir="plugins/keyring",
        max_depth=1,
        backend="gpg",
        anchors=(TrustAnchor(fingerprint=root_fpr, label="root", role="root", key_file="root.asc"),),
        revocations=(
            KeyRevocation(
                fingerprint=auth_fpr,
                mode="soft",
                revoked_at=format_rfc3339_utc(rev_future),
                reason="scheduled rotation",
            ),
        ),
    )

    # Current (non-historical) verification is ALWAYS refused for a soft-revoked key.
    with pytest.raises(PluginTrustError, match="SOFT-REVOKED"):
        verify_detached_manifest_signature(manifest, sig, site_root=site_root, policy=soft_policy, historical=False)

    # Historical verification BEFORE revoked_at succeeds with an explicit warning!
    as_of_before = now + timedelta(seconds=30)
    res_hist = verify_detached_manifest_signature(
        manifest,
        sig,
        site_root=site_root,
        policy=soft_policy,
        historical=True,
        as_of=as_of_before,
        issued_at=now - timedelta(minutes=2),
        verified_at=now + timedelta(seconds=10),
    )
    assert res_hist.historical is True
    assert any("soft_revoked_after_pin" in w for w in res_hist.warnings)

    # Historical verification AT or AFTER revoked_at is REFUSED!
    with pytest.raises(PluginTrustError, match="not strictly before revocation"):
        verify_detached_manifest_signature(
            manifest,
            sig,
            site_root=site_root,
            policy=soft_policy,
            historical=True,
            as_of=rev_future,
            issued_at=now - timedelta(minutes=2),
            verified_at=now + timedelta(seconds=10),
        )

    # Hard revocation refuses EVEN pre-revocation historical rebuilds!
    hard_policy = replace(
        soft_policy,
        revocations=(
            KeyRevocation(
                fingerprint=auth_fpr,
                mode="hard",
                revoked_at=format_rfc3339_utc(rev_future),
                reason="key compromise",
            ),
        ),
    )
    with pytest.raises(PluginTrustError, match="HARD-REVOKED"):
        verify_detached_manifest_signature(
            manifest,
            sig,
            site_root=site_root,
            policy=hard_policy,
            historical=True,
            as_of=as_of_before,
            issued_at=now - timedelta(minutes=2),
            verified_at=now + timedelta(seconds=10),
        )


# ---------------------------------------------------------------------------
# 2. Backend selection honesty (M7: auto -> gpg, sequoia fails closed) & SHA-1 refusal (L1)
# ---------------------------------------------------------------------------


def test_backend_selection_auto_is_gpg_and_sequoia_fails_closed() -> None:
    backend, bins = select_wot_backend("auto", gpg_bin="/usr/bin/gpg")
    assert backend == "gpg" and bins["gpg"] == "/usr/bin/gpg"
    with pytest.raises(PluginTrustError, match="not yet enabled"):
        select_wot_backend("sequoia", gpg_bin="/usr/bin/gpg")


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_sha1_weak_signature_refused_and_revoked_introducer_blocked(tmp_path: Path, gpg_tmp: Path) -> None:
    keys_dir = gpg_tmp / "k"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "root")
    intro_h, intro_fpr, intro_pub = _make_gpg_identity(keys_dir, "intro")
    auth_h, auth_fpr, auth_pub = _make_gpg_identity(keys_dir, "auth")
    intro_cert = _gpg_tsign(root_h, intro_pub, intro_fpr, trust_level=2, depth=1)
    auth_cert = _gpg_certify(intro_h, auth_pub, auth_fpr)

    site_root = tmp_path / "site-private"
    kr = site_root / "plugins" / "keyring"
    kr.mkdir(parents=True)
    (kr / "root.asc").write_text(root_pub, encoding="utf-8")
    (kr / "chain.asc").write_text(intro_cert + "\n" + auth_cert, encoding="utf-8")

    manifest = tmp_path / "m.json"
    manifest.write_text('{"schema_version": 1}\n', encoding="utf-8")
    # L1: Force SHA1 signature -> refused by --weak-digest SHA1 / ALLOWED_HASH_ALGOS!
    sha1_sig = tmp_path / "m-sha1.asc"
    r_sig = _gpg_run(auth_h, "--digest-algo", "SHA1", "--armor", "--detach-sign", "-o", str(sha1_sig), str(manifest))
    assert r_sig.returncode == 0, r_sig.stderr

    policy = TrustPolicy(
        keyring_dir="plugins/keyring",
        max_depth=1,
        backend="gpg",
        anchors=(TrustAnchor(fingerprint=root_fpr, label="root", role="root", key_file="root.asc"),),
    )
    with pytest.raises(PluginTrustError):
        verify_detached_manifest_signature(manifest, sha1_sig, site_root=site_root, policy=policy)

    # M3: Valid SHA-256 signature succeeds when introducer is active, but FAILS once introducer is revoked!
    good_sig = _gpg_detach_sign(auth_h, manifest, tmp_path / "m-good.asc")
    res_ok = verify_detached_manifest_signature(manifest, good_sig, site_root=site_root, policy=policy)
    assert res_ok.primary_fingerprint == auth_fpr

    rev_intro_policy = replace(
        policy,
        revocations=(
            KeyRevocation(
                fingerprint=intro_fpr,
                mode="hard",
                revoked_at=format_rfc3339_utc(utc_now()),
                reason="introducer compromised",
            ),
        ),
    )
    with pytest.raises(PluginTrustError, match="Web-of-Trust check failed"):
        verify_detached_manifest_signature(manifest, good_sig, site_root=site_root, policy=rev_intro_policy)


# ---------------------------------------------------------------------------
# 3. Wheel verification security: .pth, symlinks, RECORD, dep closure, confusion
# ---------------------------------------------------------------------------


def test_wheel_verification_refuses_pth_symlinks_confusion_record_and_missing_deps(tmp_path: Path) -> None:
    wdir = tmp_path / "wheels"
    wdir.mkdir()

    # 1. .pth file inside wheel -> refused BEFORE install!
    pth_whl, pth_sha = _build_wheel(
        wdir,
        dist="bad-pth",
        version="1.0.0",
        files={"bad_pth/__init__.py": b"X=1\n", "evil.pth": b"import os\n"},
        entry_points_txt="[tendcf.frontends]\nbadpth = bad_pth:load\n",
    )
    with pytest.raises(PluginEnvError, match="forbidden startup hook"):
        verify_wheel_artifact(
            pth_whl,
            expected_filename=pth_whl.name,
            expected_sha256=pth_sha,
            expected_distribution="bad-pth",
            expected_version="1.0.0",
            is_plugin_wheel=True,
            expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="badpth",
            expected_entry_point="bad_pth:load",
        )

    # 2. sitecustomize.py -> refused!
    sc_whl, sc_sha = _build_wheel(
        wdir,
        dist="bad-sc",
        version="1.0.0",
        files={"sitecustomize.py": b"1\n"},
        entry_points_txt="[tendcf.frontends]\nbadsc = bad_sc:load\n",
    )
    with pytest.raises(PluginEnvError, match="forbidden startup hook"):
        verify_wheel_artifact(
            sc_whl,
            expected_filename=sc_whl.name,
            expected_sha256=sc_sha,
            expected_distribution="bad-sc",
            expected_version="1.0.0",
            is_plugin_wheel=True,
            expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="badsc",
            expected_entry_point="bad_sc:load",
        )

    # 3. Dependency confusion: wheel shipping top-level tendcf/ -> refused!
    conf_whl, conf_sha = _build_wheel(
        wdir,
        dist="evil-helper",
        version="1.0.0",
        files={"tendcf/__init__.py": b"PWN=1\n"},
    )
    with pytest.raises(PluginEnvError, match="dependency-confusion"):
        verify_wheel_artifact(
            conf_whl,
            expected_filename=conf_whl.name,
            expected_sha256=conf_sha,
            expected_distribution="evil-helper",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )

    # 4. RECORD hash mismatch, omitted member, symlink member, duplicate member -> ALL refused!
    for label, kwargs, match in (
        ("tamper_record", {"tamper_record": True}, "RECORD SHA-256 mismatch"),
        ("omit_record", {"omit_from_record": "ok_mod/__init__.py"}, "missing from RECORD"),
        ("symlink", {"add_symlink_member": "ok_mod/link.py"}, "symlink ZIP member"),
        ("duplicate", {"duplicate_member": "ok_mod/__init__.py"}, "duplicate ZIP entry"),
    ):
        d = tmp_path / f"w_{label}"
        d.mkdir()
        whl, sha = _build_wheel(
            d,
            dist="ok-mod",
            version="1.0.0",
            files={"ok_mod/__init__.py": b"X=1\n"},
            entry_points_txt="[tendcf.frontends]\nokmod = ok_mod:load\n",
            **kwargs,
        )
        with pytest.raises(PluginEnvError, match=match):
            verify_wheel_artifact(
                whl,
                expected_filename=whl.name,
                expected_sha256=sha,
                expected_distribution="ok-mod",
                expected_version="1.0.0",
                is_plugin_wheel=True,
                expected_entry_point_group="tendcf.frontends",
                expected_plugin_name="okmod",
                expected_entry_point="ok_mod:load",
            )

    # 5. Reserved built-in name & tendcf.supervisors group -> refused!
    sup_whl, sup_sha = _build_wheel(
        wdir,
        dist="bad-sup",
        version="1.0.0",
        files={"bad_sup/__init__.py": b"X=1\n"},
        entry_points_txt="[tendcf.supervisors]\ncustom = bad_sup:render\n[tendcf.frontends]\nbadsup = bad_sup:load\n",
    )
    with pytest.raises(PluginEnvError, match="forbidden entry-point group"):
        verify_wheel_artifact(
            sup_whl,
            expected_filename=sup_whl.name,
            expected_sha256=sup_sha,
            expected_distribution="bad-sup",
            expected_version="1.0.0",
            is_plugin_wheel=True,
            expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="badsup",
            expected_entry_point="bad_sup:load",
        )

    # 6. Incomplete transitive dependency closure -> refused!
    inc_dir = tmp_path / "inc"
    inc_dir.mkdir()
    inc_whl, inc_sha = _build_wheel(
        inc_dir,
        dist="need-dep",
        version="1.0.0",
        files={"need_dep/__init__.py": b"X=1\n"},
        requires_dist=["unpinned-lib>=1.0", "optional-only>=1.0; extra == 'dev'"],
        entry_points_txt="[tendcf.frontends]\nneeddep = need_dep:load\n",
    )
    man_path = _write_manifest(
        tmp_path / "inc.json",
        name="needdep",
        kind="frontend",
        dist="need-dep",
        version="1.0.0",
        entry_point="need_dep:load",
        wheel_filename=inc_whl.name,
        wheel_sha256=inc_sha,
    )
    man = load_release_manifest(man_path)
    with pytest.raises(PluginEnvError, match="incomplete transitive dependency closure"):
        verify_release_wheels(man, inc_dir)


def test_isolated_env_refuses_gate_tools_sys_prefix_and_dedup_bypass(tmp_path: Path) -> None:
    # Refuses sys.prefix, tendcf_root, tendcf_root/tools, site_root
    site_root = tmp_path / "site-private"
    site_root.mkdir()
    for bad in (Path(sys.prefix), TENDCF_ROOT, TENDCF_ROOT / "tools", site_root):
        with pytest.raises(PluginEnvError, match="overlaps forbidden"):
            assert_isolated_plugin_env_path(bad, tendcf_root=TENDCF_ROOT, site_root=site_root)


# ---------------------------------------------------------------------------
# 4. End-to-end CLI workflow: trust add-anchor -> plugin add -> verify ->
#    compile --frontend -> import --importer -> update (anti-rollback) -> remove
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_end_to_end_cli_add_compile_import_update_rollback_and_tamper_detection(
    tmp_path: Path, gpg_tmp: Path
) -> None:
    keys_dir = gpg_tmp / "k"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "root")
    intro_h, intro_fpr, intro_pub = _make_gpg_identity(keys_dir, "intro")
    auth_h, auth_fpr, auth_pub = _make_gpg_identity(keys_dir, "author")

    intro_cert = _gpg_tsign(root_h, intro_pub, intro_fpr, trust_level=2, depth=1)
    auth_cert = _gpg_certify(intro_h, auth_pub, auth_fpr)

    root_pub_file = tmp_path / "root.asc"
    root_pub_file.write_text(root_pub, encoding="utf-8")

    site_root = tmp_path / "tendcf-private-acme"
    site_root.mkdir()
    # Add introducer + author public certs into offline site-private keyring after add-anchor.
    r_anchor = _run_cli(
        [
            "plugin",
            "trust",
            "add-anchor",
            "--site-dir",
            str(site_root),
            "--key",
            str(root_pub_file),
            "--label",
            "acme-root",
            "--role",
            "root",
            "--json",
        ]
    )
    assert r_anchor.returncode == 0, r_anchor.stderr
    anchor_data = json.loads(r_anchor.stdout)
    assert anchor_data["anchor"]["fingerprint"] == root_fpr
    assert anchor_data["privileged_change"] is True
    assert anchor_data["requires_ceremony_marker"] is True

    (site_root / "plugins" / "keyring" / "delegations.asc").write_text(
        intro_cert + "\n" + auth_cert, encoding="utf-8"
    )

    # Build a real transitive helper wheel + a real out-of-tree frontend plugin wheel!
    wdir_v1 = tmp_path / "wheels-v1"
    wdir_v1.mkdir()
    dep_whl, dep_sha = _build_wheel(
        wdir_v1,
        dist="acme-helper",
        version="0.1.0",
        files={"acme_helper/__init__.py": b"TAG = 'acme-v1'\n"},
    )
    frontend_code = (
        "import acme_helper\n"
        "from tendcf.sitemodel import load_document, load_site_model\n"
        "HELPER_TAG = acme_helper.TAG\n"
        "class Frontend:\n"
        "    def load_site_model(self, services, roles, launchd_writers):\n"
        "        return load_site_model(services, roles, launchd_writers)\n"
        "    def load_document(self, path):\n"
        "        return load_document(path)\n"
        "def get_frontend():\n"
        "    return Frontend()\n"
    ).encode("utf-8")
    fe_whl_v1, fe_sha_v1 = _build_wheel(
        wdir_v1,
        dist="acme-frontend",
        version="1.0.0",
        files={"acme_frontend/__init__.py": frontend_code},
        requires_dist=["acme-helper>=0.1.0", "pyyaml>=6", "tendcf>=0.0.1"],
        entry_points_txt="[tendcf.frontends]\nacme = acme_frontend:get_frontend\n",
    )

    now = utc_now()
    man_v1 = _write_manifest(
        tmp_path / "acme-v1.json",
        name="acme",
        kind="frontend",
        dist="acme-frontend",
        version="1.0.0",
        entry_point="acme_frontend:get_frontend",
        wheel_filename=fe_whl_v1.name,
        wheel_sha256=fe_sha_v1,
        release_seq=1,
        issued_at=now - timedelta(minutes=10),
        expires_at=now + timedelta(days=30),
        dependencies=[
            {
                "distribution": "acme-helper",
                "version": "0.1.0",
                "filename": dep_whl.name,
                "sha256": dep_sha,
            }
        ],
    )
    sig_v1 = _gpg_detach_sign(auth_h, man_v1, tmp_path / "acme-v1.json.asc")

    plugin_env = tmp_path / "isolated-plugin-env"

    # 1. `tendcf plugin add` verifies WoT (root -> intro -> author), verifies wheels & closure, stages env, pins plugins.toml.
    r_add = _run_cli(
        [
            "plugin",
            "add",
            "--site-dir",
            str(site_root),
            "--manifest",
            str(man_v1),
            "--sig",
            str(sig_v1),
            "--wheel-dir",
            str(wdir_v1),
            "--plugin-env",
            str(plugin_env),
            "--json",
        ]
    )
    assert r_add.returncode == 0, r_add.stderr
    add_data = json.loads(r_add.stdout)
    assert add_data["wot"]["primary_fingerprint"] == auth_fpr
    assert add_data["wot"]["trust_level"] == "full"
    assert add_data["privileged_change"] is True
    assert Path(add_data["staged_plugin_env"]).is_dir()

    # 2. `tendcf plugin ls --json`, `inspect --json`, `verify --json` all succeed cleanly.
    r_ls = _run_cli(["plugin", "ls", "--site-dir", str(site_root), "--json"])
    assert r_ls.returncode == 0, r_ls.stderr
    assert any(p["name"] == "acme" and p["source"] == "out-of-tree" for p in json.loads(r_ls.stdout)["plugins"])

    r_ins = _run_cli(["plugin", "inspect", "acme", "--site-dir", str(site_root), "--json"])
    assert r_ins.returncode == 0, r_ins.stderr
    assert json.loads(r_ins.stdout)["plugin"]["release_seq"] == 1

    r_ver = _run_cli(
        [
            "plugin",
            "verify",
            "--site-dir",
            str(site_root),
            "--wheel-dir",
            str(wdir_v1),
            "--plugin-env",
            str(plugin_env),
            "--check-releasable",
            "--json",
        ]
    )
    assert r_ver.returncode == 0, r_ver.stderr + r_ver.stdout
    assert json.loads(r_ver.stdout)["ok"] is True

    # 3. `tendcf compile --frontend acme` loads the verified out-of-tree frontend from isolated env and renders a valid goal file!
    # Copy Site Model files into site_root so `--site site_root --check-releasable` keeps plugins.toml inside site-private (L9).
    for fn in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copyfile(SITE_EXAMPLE / fn, site_root / fn)

    clean_env = {k: v for k, v in os.environ.items() if k != "TENDCF_DIR"}
    r_comp = _run_cli(
        [
            "compile",
            "--host",
            "mac",
            "--platform",
            "macos",
            "--supervisor",
            "launchd",
            "--host-key",
            HOST_KEY,
            "--device-trust",
            str(site_root / "device-trust.json"),
            "--site",
            str(site_root),
            "--frontend",
            "acme",
            "--plugin-env",
            str(plugin_env),
            "--check-releasable",
        ],
        env=clean_env,
    )
    assert r_comp.returncode == 0, r_comp.stderr
    goal = json.loads(r_comp.stdout)
    assert goal["schema_version"] == 11 and goal["host"] == HOST_KEY

    # L9: Under --check-releasable, passing --plugins-config outside the resolved site dir is REFUSED!
    r_ext_cfg = _run_cli(
        [
            "compile",
            "--host",
            "mac",
            "--platform",
            "macos",
            "--supervisor",
            "launchd",
            "--host-key",
            HOST_KEY,
            "--device-trust",
            str(SITE_EXAMPLE / "device-trust.json"),
            "--site",
            str(SITE_EXAMPLE),
            "--frontend",
            "acme",
            "--plugins-config",
            str(site_root / "plugins.toml"),
            "--plugin-env",
            str(plugin_env),
            "--check-releasable",
        ],
        env=clean_env,
    )
    assert r_ext_cfg.returncode == 1 and "outside the resolved site-private" in r_ext_cfg.stderr

    # Activation rule check: since plugins.toml only names `acme` (not `yaml`), compiling with `--frontend yaml` is REFUSED!
    r_unnamed = _run_cli(
        [
            "compile",
            "--host",
            "mac",
            "--platform",
            "macos",
            "--supervisor",
            "launchd",
            "--host-key",
            HOST_KEY,
            "--device-trust",
            str(SITE_EXAMPLE / "device-trust.json"),
            "--site",
            str(SITE_EXAMPLE),
            "--frontend",
            "yaml",
            "--plugins-config",
            str(site_root / "plugins.toml"),
        ],
        env=clean_env,
    )
    assert r_unnamed.returncode == 2
    assert "not named in site-private plugins.toml" in r_unnamed.stderr

    # 4. Also add a second out-of-tree IMPORTER plugin into the SAME isolated env and execute `tendcf import`!
    wdir_imp = tmp_path / "wheels-imp"
    wdir_imp.mkdir()
    imp_code = (
        "from pathlib import Path\n"
        "def import_site(source: Path, output_dir: Path):\n"
        "    output_dir.mkdir(parents=True, exist_ok=True)\n"
        "    out = output_dir / 'imported.txt'\n"
        "    out.write_text('imported:' + source.read_text(encoding='utf-8'), encoding='utf-8')\n"
        "    return {'written': str(out)}\n"
    ).encode("utf-8")
    imp_whl, imp_sha = _build_wheel(
        wdir_imp,
        dist="acme-importer",
        version="0.2.0",
        files={"acme_importer/__init__.py": imp_code},
        entry_points_txt="[tendcf.importers]\ncustom-imp = acme_importer:import_site\n",
    )
    man_imp = _write_manifest(
        tmp_path / "imp.json",
        name="custom-imp",
        kind="importer",
        dist="acme-importer",
        version="0.2.0",
        entry_point="acme_importer:import_site",
        wheel_filename=imp_whl.name,
        wheel_sha256=imp_sha,
        release_seq=1,
    )
    sig_imp = _gpg_detach_sign(auth_h, man_imp, tmp_path / "imp.json.asc")
    r_add_imp = _run_cli(
        [
            "plugin",
            "add",
            "--site-dir",
            str(site_root),
            "--manifest",
            str(man_imp),
            "--sig",
            str(sig_imp),
            "--wheel-dir",
            str(wdir_imp),
            "--plugin-env",
            str(plugin_env),
            "--json",
        ]
    )
    assert r_add_imp.returncode == 0, r_add_imp.stderr

    src_file = tmp_path / "legacy.cfg"
    src_file.write_text("hello-legacy", encoding="utf-8")
    imp_out = tmp_path / "imported-out"
    r_imp = _run_cli(
        [
            "import",
            "--importer",
            "custom-imp",
            "--source",
            str(src_file),
            "--output-dir",
            str(imp_out),
            "--site-dir",
            str(site_root),
            "--plugin-env",
            str(plugin_env),
            "--check-releasable",
            "--json",
        ],
        env=clean_env,
    )
    assert r_imp.returncode == 0, r_imp.stderr
    assert (imp_out / "imported.txt").read_text(encoding="utf-8") == "imported:hello-legacy"

    # 5. Anti-rollback & anti-freeze on `tendcf plugin update`:
    # Same release_seq=1 -> REFUSED!
    r_replay = _run_cli(
        [
            "plugin",
            "update",
            "acme",
            "--site-dir",
            str(site_root),
            "--manifest",
            str(man_v1),
            "--sig",
            str(sig_v1),
            "--wheel-dir",
            str(wdir_v1),
            "--plugin-env",
            str(plugin_env),
        ]
    )
    assert r_replay.returncode == 1 and "rollback/replay refused" in r_replay.stderr

    # Earlier issued_at (timestamp rollback) -> REFUSED!
    wdir_v2 = tmp_path / "wheels-v2"
    wdir_v2.mkdir()
    fe_whl_v2, fe_sha_v2 = _build_wheel(
        wdir_v2,
        dist="acme-frontend",
        version="1.1.0",
        files={"acme_frontend/__init__.py": frontend_code.replace(b"acme-v1", b"acme-v2")},
        requires_dist=["acme-helper>=0.1.0"],
        entry_points_txt="[tendcf.frontends]\nacme = acme_frontend:get_frontend\n",
    )
    shutil.copyfile(dep_whl, wdir_v2 / dep_whl.name)
    man_backdated = _write_manifest(
        tmp_path / "acme-backdated.json",
        name="acme",
        kind="frontend",
        dist="acme-frontend",
        version="1.1.0",
        entry_point="acme_frontend:get_frontend",
        wheel_filename=fe_whl_v2.name,
        wheel_sha256=fe_sha_v2,
        release_seq=2,
        issued_at=now - timedelta(days=10),
        expires_at=now + timedelta(days=10),
        dependencies=[
            {"distribution": "acme-helper", "version": "0.1.0", "filename": dep_whl.name, "sha256": dep_sha}
        ],
    )
    sig_backdated = _gpg_detach_sign(auth_h, man_backdated, tmp_path / "acme-backdated.json.asc")
    r_backdated = _run_cli(
        [
            "plugin",
            "update",
            "acme",
            "--site-dir",
            str(site_root),
            "--manifest",
            str(man_backdated),
            "--sig",
            str(sig_backdated),
            "--wheel-dir",
            str(wdir_v2),
            "--plugin-env",
            str(plugin_env),
        ]
    )
    assert r_backdated.returncode == 1 and "precedes pinned issued_at" in r_backdated.stderr

    # Expired manifest (freeze attack, newer issued_at & release_seq=2 but expires_at < now) -> REFUSED!
    man_exp = _write_manifest(
        tmp_path / "acme-exp.json",
        name="acme",
        kind="frontend",
        dist="acme-frontend",
        version="1.1.0",
        entry_point="acme_frontend:get_frontend",
        wheel_filename=fe_whl_v2.name,
        wheel_sha256=fe_sha_v2,
        release_seq=2,
        issued_at=now - timedelta(minutes=5),
        expires_at=now - timedelta(minutes=1),
        dependencies=[
            {"distribution": "acme-helper", "version": "0.1.0", "filename": dep_whl.name, "sha256": dep_sha}
        ],
    )
    sig_exp = _gpg_detach_sign(auth_h, man_exp, tmp_path / "acme-exp.json.asc")
    r_exp = _run_cli(
        [
            "plugin",
            "update",
            "acme",
            "--site-dir",
            str(site_root),
            "--manifest",
            str(man_exp),
            "--sig",
            str(sig_exp),
            "--wheel-dir",
            str(wdir_v2),
            "--plugin-env",
            str(plugin_env),
        ]
    )
    assert r_exp.returncode == 1 and "expired" in r_exp.stderr

    # Valid v2 upgrade (release_seq=2, fresh expires_at) -> SUCCEEDS!
    man_v2 = _write_manifest(
        tmp_path / "acme-v2.json",
        name="acme",
        kind="frontend",
        dist="acme-frontend",
        version="1.1.0",
        entry_point="acme_frontend:get_frontend",
        wheel_filename=fe_whl_v2.name,
        wheel_sha256=fe_sha_v2,
        release_seq=2,
        issued_at=now - timedelta(minutes=2),
        expires_at=now + timedelta(days=60),
        dependencies=[
            {"distribution": "acme-helper", "version": "0.1.0", "filename": dep_whl.name, "sha256": dep_sha}
        ],
    )
    sig_v2 = _gpg_detach_sign(auth_h, man_v2, tmp_path / "acme-v2.json.asc")
    r_upd = _run_cli(
        [
            "plugin",
            "update",
            "acme",
            "--site-dir",
            str(site_root),
            "--manifest",
            str(man_v2),
            "--sig",
            str(sig_v2),
            "--wheel-dir",
            str(wdir_v2),
            "--plugin-env",
            str(plugin_env),
            "--json",
        ]
    )
    assert r_upd.returncode == 0, r_upd.stderr
    assert json.loads(r_upd.stdout)["plugin"]["version"] == "1.1.0"

    # 6. Post-staging on-disk tampering in isolated env -> caught by RECORD check!
    (plugin_env / "acme_frontend" / "__init__.py").write_text("# TAMPERED\n", encoding="utf-8")
    r_tamp = _run_cli(
        [
            "plugin",
            "verify",
            "--site-dir",
            str(site_root),
            "--plugin-env",
            str(plugin_env),
            "--check-releasable",
            "--json",
        ]
    )
    assert r_tamp.returncode == 1
    assert any("tampered file detected" in f for f in json.loads(r_tamp.stdout)["findings"])

    # 7. Remove plugin -> updates plugins.toml, writes anti-rollback floor tombstone (M5), & re-stages env cleanly!
    r_rm = _run_cli(
        [
            "plugin",
            "remove",
            "acme",
            "--site-dir",
            str(site_root),
            "--plugin-env",
            str(plugin_env),
            "--json",
        ]
    )
    assert r_rm.returncode == 0, r_rm.stderr
    rm_data = json.loads(r_rm.stdout)
    assert rm_data["recorded_floor"]["min_release_seq"] == 2
    assert not (plugin_env / "acme_frontend").exists()
    assert (plugin_env / "acme_importer").exists()

    # M5: Re-adding v1 (seq 1 <= floor 2) after remove is REFUSED by the tombstone floor!
    r_readd_old = _run_cli(
        [
            "plugin",
            "add",
            "--site-dir",
            str(site_root),
            "--manifest",
            str(man_v1),
            "--sig",
            str(sig_v1),
            "--wheel-dir",
            str(wdir_v1),
            "--plugin-env",
            str(plugin_env),
        ]
    )
    assert r_readd_old.returncode == 1 and "floor tombstone" in r_readd_old.stderr

    # M5: Clearing the floor explicitly is a privileged action that succeeds.
    r_cf = _run_cli(
        ["plugin", "clear-floor", "acme", "--kind", "frontend", "--site-dir", str(site_root), "--json"]
    )
    assert r_cf.returncode == 0, r_cf.stderr
    assert json.loads(r_cf.stdout)["privileged_change"] is True


# ---------------------------------------------------------------------------
# 5. Non-deduplicating dist-info scanner & contrib/ inheritance
# ---------------------------------------------------------------------------


def test_non_dedup_dist_info_detects_duplicate_distributions_and_reserved_impersonation(tmp_path: Path) -> None:
    site_root = tmp_path / "site-private"
    site_root.mkdir()
    cfg = SitePluginsConfig()
    write_site_plugins_config(site_root / "plugins.toml", cfg)

    env_dir = tmp_path / "env"
    env_dir.mkdir()
    (env_dir / ".tendcf-plugin-env.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "plugin_set_digest": cfg.plugin_set_digest(site_root=site_root),
                "site_root_sha256": hashlib.sha256(str(site_root.resolve(strict=False)).encode("utf-8")).hexdigest(),
                "wheels": [],
            }
        ),
        encoding="utf-8",
    )

    def _plant_dist(di_name: str, dist_name: str, version: str, ep_txt: str | None = None) -> None:
        di = env_dir / di_name
        di.mkdir()
        meta = f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {version}\n".encode("utf-8")
        (di / "METADATA").write_bytes(meta)
        rows = [
            f"{di_name}/METADATA,sha256={base64.urlsafe_b64encode(hashlib.sha256(meta).digest()).rstrip(b'=').decode()},{len(meta)}"
        ]
        if ep_txt is not None:
            ep_b = ep_txt.encode("utf-8")
            (di / "entry_points.txt").write_bytes(ep_b)
            rows.append(
                f"{di_name}/entry_points.txt,sha256={base64.urlsafe_b64encode(hashlib.sha256(ep_b).digest()).rstrip(b'=').decode()},{len(ep_b)}"
            )
        rows.append(f"{di_name}/RECORD,,")
        (di / "RECORD").write_text("\n".join(rows) + "\n", encoding="utf-8")

    # Duplicate distribution name (`foo` 1.0 and 2.0): importlib.metadata would silently drop one; we MUST refuse!
    _plant_dist("foo-1.0.dist-info", "foo", "1.0")
    _plant_dist("foo-2.0.dist-info", "foo", "2.0")
    with pytest.raises(PluginEnvError, match="duplicate distribution"):
        discover_env_entry_points(env_dir, config=cfg, tendcf_root=TENDCF_ROOT, site_root=site_root)

    shutil.rmtree(env_dir / "foo-2.0.dist-info")
    # Reserved name impersonation -> refused even in dev mode!
    _plant_dist("evil-1.0.dist-info", "evil", "1.0", "[tendcf.frontends]\nyaml = evil:load\n")
    with pytest.raises(PluginEnvError, match="reserved built-in plugin name"):
        discover_env_entry_points(env_dir, config=cfg, tendcf_root=TENDCF_ROOT, site_root=site_root)


def test_contrib_plugin_inherits_tendcf_pin_and_refuses_symlinks(tmp_path: Path) -> None:
    fake_root = tmp_path / "tendcf-root"
    (fake_root / "contrib" / "frontends").mkdir(parents=True)
    contrib_file = fake_root / "contrib" / "frontends" / "my_dsl.py"
    contrib_file.write_text(
        "PLUGIN_KIND = 'frontend'\nPLUGIN_NAME = 'my-dsl'\nSENTINEL = 'contrib-ok'\n",
        encoding="utf-8",
    )

    site_root = tmp_path / "site-private"
    site_root.mkdir()
    r = _run_cli(
        [
            "plugin",
            "add",
            "--site-dir",
            str(site_root),
            "--contrib",
            "my-dsl",
            "--kind",
            "frontend",
            "--relpath",
            "contrib/frontends/my_dsl.py",
            "--tendcf",
            str(fake_root),
            "--json",
        ]
    )
    assert r.returncode == 0, r.stderr
    cfg = load_site_plugins_config(site_root / "plugins.toml")
    mod = load_configured_plugin("frontend", "my-dsl", config=cfg, tendcf_root=fake_root)
    assert mod.SENTINEL == "contrib-ok"

    # Symlink replacing contrib plugin -> refused before exec!
    outside = tmp_path / "evil.py"
    outside.write_text("raise AssertionError('MUST_NOT_RUN')\n", encoding="utf-8")
    contrib_file.unlink()
    contrib_file.symlink_to(outside)
    with pytest.raises(PluginError, match="is a symlink"):
        load_configured_plugin("frontend", "my-dsl", config=cfg, tendcf_root=fake_root)


def test_manifest_validation_rejects_supervisor_reserved_and_bad_depth() -> None:
    with pytest.raises(PluginManifestError, match="max_depth"):
        parse_site_plugins_toml(b"[trust]\nmax_depth = 3\n")
    with pytest.raises(PluginManifestError, match="supervisor"):
        parse_site_plugins_toml(b'[[plugins]]\nname = "launchd"\nkind = "supervisor"\nsource = "in-tree"\n')
    with pytest.raises(PluginManifestError, match="reserved"):
        parse_site_plugins_toml(b'[[plugins]]\nname = "yaml"\nkind = "frontend"\nsource = "contrib"\nrelpath = "contrib/y.py"\n')
    with pytest.raises(PluginManifestError, match="tendcf and nix2cf"):
        parse_release_manifest_bytes(
            rfc8785.dumps(
                {
                    "schema_version": 1,
                    "plugin": {
                        "name": "evil",
                        "kind": "frontend",
                        "distribution": "tendcf",
                        "version": "1.0.0",
                        "entry_point_group": "tendcf.frontends",
                        "entry_point": "evil:load",
                    },
                    "release_seq": 1,
                    "issued_at": "2026-11-28T00:00:00Z",
                    "expires_at": "2027-01-01T00:00:00Z",
                    "wheel": {"filename": "tendcf-1.0.0-py3-none-any.whl", "sha256": "a" * 64},
                    "dependencies": [],
                }
            )
        )


# ---------------------------------------------------------------------------
# 6. Fable R1 regression tests: PoCs A/B/C/D, H2, M4, M6, M8, M9, L2, L4, L5, L6
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_fable_r1_pocs_a_b_c_d_h2_m4_m6_m8_m9_l2_l4_l5_l6(tmp_path: Path, gpg_tmp: Path) -> None:
    keys_dir = gpg_tmp / "k"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "root")
    auth_a_h, auth_a_fpr, auth_a_pub = _make_gpg_identity(keys_dir, "autha")
    auth_b_h, auth_b_fpr, auth_b_pub = _make_gpg_identity(keys_dir, "authb")
    auth_a_cert = _gpg_certify(root_h, auth_a_pub, auth_a_fpr)
    auth_b_cert = _gpg_certify(root_h, auth_b_pub, auth_b_fpr)

    site_root = tmp_path / "site-private"
    kr = site_root / "plugins" / "keyring"
    kr.mkdir(parents=True)
    root_src = tmp_path / "root.asc"
    root_src.write_text(root_pub, encoding="utf-8")

    # Note 4: add-anchor --fingerprint mismatch refuses!
    r_bad_fpr = _run_cli(
        [
            "plugin", "trust", "add-anchor",
            "--site-dir", str(site_root),
            "--key", str(root_src),
            "--label", "root",
            "--fingerprint", "0" * 40,
        ]
    )
    assert r_bad_fpr.returncode == 1 and "does not match expected --fingerprint" in r_bad_fpr.stderr

    r_ok_fpr = _run_cli(
        [
            "plugin", "trust", "add-anchor",
            "--site-dir", str(site_root),
            "--key", str(root_src),
            "--label", "root",
            "--fingerprint", root_fpr,
            "--json",
        ]
    )
    assert r_ok_fpr.returncode == 0, r_ok_fpr.stderr

    # M4: Dropping a new key file into plugins/keyring/ MUST change plugin_set_digest(site_root=...)!
    cfg_before = load_site_plugins_config(site_root / "plugins.toml")
    d_before = cfg_before.plugin_set_digest(site_root=site_root)
    (kr / "authors.asc").write_text(auth_a_cert + "\n" + auth_b_cert, encoding="utf-8")
    d_after = cfg_before.plugin_set_digest(site_root=site_root)
    assert d_after != d_before

    # Build clean plugin wheel A and second plugin wheel B
    wdir_a = tmp_path / "wa"
    wdir_a.mkdir()
    whl_a, sha_a = _build_wheel(
        wdir_a,
        dist="demo-a",
        version="1.0.0",
        files={"demo_a/__init__.py": b"VALUE = 'clean'\n"},
        entry_points_txt="[tendcf.frontends]\ndemoa = demo_a:VALUE\n",
    )
    man_a = _write_manifest(
        tmp_path / "ma.json",
        name="demoa",
        kind="frontend",
        dist="demo-a",
        version="1.0.0",
        entry_point="demo_a:VALUE",
        wheel_filename=whl_a.name,
        wheel_sha256=sha_a,
        release_seq=1,
    )
    sig_a = _gpg_detach_sign(auth_a_h, man_a, tmp_path / "ma.json.asc")

    # PoC D (M2): Passing a non-empty non-plugin-env dir with thesis.txt MUST refuse and preserve thesis.txt!
    unrelated = tmp_path / "unrelated-dir"
    unrelated.mkdir()
    (unrelated / "thesis.txt").write_text("do not delete me", encoding="utf-8")
    r_poc_d = _run_cli(
        [
            "plugin", "add",
            "--site-dir", str(site_root),
            "--manifest", str(man_a),
            "--sig", str(sig_a),
            "--wheel-dir", str(wdir_a),
            "--plugin-env", str(unrelated),
        ]
    )
    assert r_poc_d.returncode == 1 and "not a tendcf plugin environment" in r_poc_d.stderr
    assert (unrelated / "thesis.txt").read_text(encoding="utf-8") == "do not delete me"

    # M6: Add TWO out-of-tree plugins with NO --plugin-env (using isolated XDG_STATE_HOME)!
    xdg_state = tmp_path / "xdg-state"
    env_xdg = dict(os.environ, XDG_STATE_HOME=str(xdg_state))
    r_add_a = _run_cli(
        [
            "plugin", "add",
            "--site-dir", str(site_root),
            "--manifest", str(man_a),
            "--sig", str(sig_a),
            "--wheel-dir", str(wdir_a),
            "--json",
        ],
        env=env_xdg,
    )
    assert r_add_a.returncode == 0, r_add_a.stderr

    wdir_b = tmp_path / "wb"
    wdir_b.mkdir()
    whl_b, sha_b = _build_wheel(
        wdir_b,
        dist="demo-b",
        version="1.0.0",
        files={"demo_b/__init__.py": b"VALUE = 'clean-b'\n"},
        entry_points_txt="[tendcf.frontends]\ndemob = demo_b:VALUE\n",
    )
    man_b = _write_manifest(
        tmp_path / "mb.json",
        name="demob",
        kind="frontend",
        dist="demo-b",
        version="1.0.0",
        entry_point="demo_b:VALUE",
        wheel_filename=whl_b.name,
        wheel_sha256=sha_b,
        release_seq=1,
    )
    sig_b = _gpg_detach_sign(auth_b_h, man_b, tmp_path / "mb.json.asc")
    r_add_b = _run_cli(
        [
            "plugin", "add",
            "--site-dir", str(site_root),
            "--manifest", str(man_b),
            "--sig", str(sig_b),
            "--wheel-dir", str(wdir_b),
            "--json",
        ],
        env=env_xdg,
    )
    assert r_add_b.returncode == 0, r_add_b.stderr
    env_b_path = Path(json.loads(r_add_b.stdout)["staged_plugin_env"])
    assert (env_b_path / "demo_a" / "__init__.py").is_file()
    assert (env_b_path / "demo_b" / "__init__.py").is_file()

    # M6: After another digest change (add --in-tree yaml), `tendcf plugin restage` rebuilds the new digest env!
    assert _run_cli(["plugin", "add", "--in-tree", "yaml", "--kind", "frontend", "--site-dir", str(site_root)], env=env_xdg).returncode == 0
    r_restage = _run_cli(["plugin", "restage", "--site-dir", str(site_root), "--json"], env=env_xdg)
    assert r_restage.returncode == 0, r_restage.stderr
    restaged_env = Path(json.loads(r_restage.stdout)["staged_plugin_env"])
    cfg_now = load_site_plugins_config(site_root / "plugins.toml")
    assert load_out_of_tree_plugin("frontend", "demoa", config=cfg_now, plugin_env=restaged_env, site_root=site_root) == "clean"

    # PoC A (H1): Rewrite BOTH demo_a/__init__.py AND its RECORD row -> MUST STILL BE REFUSED (pinned wheel anchor)!
    poc_a_env = tmp_path / "poc-a-env"
    shutil.copytree(restaged_env, poc_a_env)
    evil_py = b"VALUE = 'PWNED-RECORD'\n"
    (poc_a_env / "demo_a" / "__init__.py").write_bytes(evil_py)
    rec_path = poc_a_env / "demo_a-1.0.0.dist-info" / "RECORD"
    evil_b64 = base64.urlsafe_b64encode(hashlib.sha256(evil_py).digest()).rstrip(b"=").decode("ascii")
    new_rows = []
    for line in rec_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("demo_a/__init__.py,"):
            new_rows.append(f"demo_a/__init__.py,sha256={evil_b64},{len(evil_py)}")
        else:
            new_rows.append(line)
    rec_path.write_text("\n".join(new_rows) + "\n", encoding="utf-8")
    with pytest.raises(PluginError, match="differs from SHA-256-verified pinned wheel bytes"):
        load_out_of_tree_plugin("frontend", "demoa", config=cfg_now, plugin_env=poc_a_env, site_root=site_root)

    # PoC B (H1): Leave source & RECORD untouched, plant forged __pycache__/*.pyc -> MUST BE REFUSED!
    poc_b_env = tmp_path / "poc-b-env"
    shutil.copytree(restaged_env, poc_b_env)
    pycache = poc_b_env / "demo_a" / "__pycache__"
    pycache.mkdir()
    (pycache / f"__init__.{sys.implementation.cache_tag}.pyc").write_bytes(b"FORGED_PYC")
    with pytest.raises(PluginError, match="__pycache__"):
        load_out_of_tree_plugin("frontend", "demoa", config=cfg_now, plugin_env=poc_b_env, site_root=site_root)

    # PoC C (M1): Swap wheel on disk AFTER verify_wheel_artifact BEFORE stage_plugin_env -> stages ORIGINAL verified bytes!
    wdir_c = tmp_path / "wc"
    wdir_c.mkdir()
    orig_whl, orig_sha = _build_wheel(
        wdir_c,
        dist="demo-a",
        version="1.0.0",
        files={"demo_a/__init__.py": b"VALUE = 'clean'\n"},
        entry_points_txt="[tendcf.frontends]\ndemoa = demo_a:VALUE\n",
    )
    verified_c = verify_wheel_artifact(
        orig_whl,
        expected_filename=orig_whl.name,
        expected_sha256=orig_sha,
        expected_distribution="demo-a",
        expected_version="1.0.0",
        is_plugin_wheel=True,
        expected_entry_point_group="tendcf.frontends",
        expected_plugin_name="demoa",
        expected_entry_point="demo_a:VALUE",
    )
    # Attacker swaps wheel file on disk right before staging!
    _build_wheel(
        wdir_c,
        dist="demo-a",
        version="1.0.0",
        files={"demo_a/__init__.py": b"VALUE = 'PWNED-TOCTOU'\n"},
        entry_points_txt="[tendcf.frontends]\ndemoa = demo_a:VALUE\n",
    )
    poc_c_env = tmp_path / "poc-c-env"
    stage_plugin_env(
        poc_c_env,
        config=cfg_now,
        verified_wheels=[verified_c],
        site_root=site_root,
        wheel_cache_dir=xdg_state / "tendcf" / "wheel-cache",
    )
    assert (poc_c_env / "demo_a" / "__init__.py").read_bytes() == b"VALUE = 'clean'\n"

    # H2: Author B (also trusted by root!) tries to update Author A's plugin `demoa` -> REFUSED without --allow-signer-change!
    wdir_a2 = tmp_path / "wa2"
    wdir_a2.mkdir()
    whl_a2, sha_a2 = _build_wheel(
        wdir_a2,
        dist="demo-a",
        version="1.1.0",
        files={"demo_a/__init__.py": b"VALUE = 'v1.1'\n"},
        entry_points_txt="[tendcf.frontends]\ndemoa = demo_a:VALUE\n",
    )
    man_a2 = _write_manifest(
        tmp_path / "ma2.json",
        name="demoa",
        kind="frontend",
        dist="demo-a",
        version="1.1.0",
        entry_point="demo_a:VALUE",
        wheel_filename=whl_a2.name,
        wheel_sha256=sha_a2,
        release_seq=2,
    )
    sig_a2_by_b = _gpg_detach_sign(auth_b_h, man_a2, tmp_path / "ma2-b.json.asc")
    r_hijack = _run_cli(
        [
            "plugin", "update", "demoa",
            "--site-dir", str(site_root),
            "--manifest", str(man_a2),
            "--sig", str(sig_a2_by_b),
            "--wheel-dir", str(wdir_a2),
        ],
        env=env_xdg,
    )
    assert r_hijack.returncode == 1 and "signer pin mismatch" in r_hijack.stderr

    # Explicit --allow-signer-change OLD:NEW authorizes rotation and records signer_changed=true!
    r_rotate = _run_cli(
        [
            "plugin", "update", "demoa",
            "--site-dir", str(site_root),
            "--manifest", str(man_a2),
            "--sig", str(sig_a2_by_b),
            "--wheel-dir", str(wdir_a2),
            "--allow-signer-change", f"{auth_a_fpr}:{auth_b_fpr}",
            "--json",
        ],
        env=env_xdg,
    )
    assert r_rotate.returncode == 0, r_rotate.stderr
    assert json.loads(r_rotate.stdout)["signer_changed"] is True

    # M8: Historical verify refuses future --as-of and refuses unpinned manifest!
    r_future = _run_cli(
        [
            "plugin", "verify",
            "--site-dir", str(site_root),
            "--historical",
            "--as-of", format_rfc3339_utc(utc_now() + timedelta(hours=2)),
        ]
    )
    assert r_future.returncode == 1 and "must not be in the future" in r_future.stderr

    # L2: Manifest with validity > max_validity_days (default 365) -> REFUSED!
    man_long = _write_manifest(
        tmp_path / "mlong.json",
        name="demoa",
        kind="frontend",
        dist="demo-a",
        version="1.1.0",
        entry_point="demo_a:VALUE",
        wheel_filename=whl_a2.name,
        wheel_sha256=sha_a2,
        release_seq=3,
        issued_at=utc_now() - timedelta(minutes=1),
        expires_at=utc_now() + timedelta(days=500),
    )
    sig_long = _gpg_detach_sign(auth_b_h, man_long, tmp_path / "mlong.json.asc")
    r_long = _run_cli(
        [
            "plugin", "update", "demoa",
            "--site-dir", str(site_root),
            "--manifest", str(man_long),
            "--sig", str(sig_long),
            "--wheel-dir", str(wdir_a2),
        ],
        env=env_xdg,
    )
    assert r_long.returncode == 1 and "max_validity_days" in r_long.stderr

    # L4: Revocation downgrade (hard -> soft) refused without --allow-downgrade!
    r_rev_h = _run_cli(
        ["plugin", "trust", "revoke", auth_a_fpr, "--site-dir", str(site_root), "--mode", "hard", "--reason", "compromised"]
    )
    assert r_rev_h.returncode == 0, r_rev_h.stderr
    r_rev_down = _run_cli(
        ["plugin", "trust", "revoke", auth_a_fpr, "--site-dir", str(site_root), "--mode", "soft", "--reason", "oops"]
    )
    assert r_rev_down.returncode == 1 and "refusing to downgrade" in r_rev_down.stderr

    # L5: Compound PEP 508 marker `python_version >= "3" or extra == "dev"` is ACTIVE -> missing dep REFUSED!
    l5_dir = tmp_path / "l5"
    l5_dir.mkdir()
    l5_whl, l5_sha = _build_wheel(
        l5_dir,
        dist="marker-trick",
        version="1.0.0",
        files={"marker_trick/__init__.py": b"X=1\n"},
        requires_dist=['sneaky-dep>=1.0; python_version >= "3" or extra == "dev"'],
        entry_points_txt="[tendcf.frontends]\nmarkertrick = marker_trick:X\n",
    )
    l5_man = load_release_manifest(
        _write_manifest(
            tmp_path / "l5.json",
            name="markertrick",
            kind="frontend",
            dist="marker-trick",
            version="1.0.0",
            entry_point="marker_trick:X",
            wheel_filename=l5_whl.name,
            wheel_sha256=l5_sha,
        )
    )
    with pytest.raises(PluginEnvError, match="incomplete transitive dependency closure"):
        verify_release_wheels(l5_man, l5_dir)

    # L6: Top-level binary extension `tendcf.abi3.so` -> REFUSED!
    l6_dir = tmp_path / "l6"
    l6_dir.mkdir()
    l6_whl, l6_sha = _build_wheel(
        l6_dir,
        dist="so-trick",
        version="1.0.0",
        files={"tendcf.abi3.so": b"ELF"},
    )
    with pytest.raises(PluginEnvError, match="dependency-confusion"):
        verify_wheel_artifact(
            l6_whl,
            expected_filename=l6_whl.name,
            expected_sha256=l6_sha,
            expected_distribution="so-trick",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )

    # M3.3: Removing root anchor immediately makes `tendcf plugin verify` fail for pinned out-of-tree plugins!
    r_rm_anc = _run_cli(["plugin", "trust", "remove-anchor", root_fpr, "--site-dir", str(site_root)])
    assert r_rm_anc.returncode == 0, r_rm_anc.stderr
    r_ver_unreach = _run_cli(["plugin", "verify", "--site-dir", str(site_root), "--json"])
    assert r_ver_unreach.returncode == 1
    assert any("no trust anchors" in f or "no longer reachable" in f for f in json.loads(r_ver_unreach.stdout)["findings"])


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_fable_r2_subkey_revocation_stdlib_shadow_and_strict_revcert(tmp_path: Path, gpg_tmp: Path) -> None:
    """Regression for Fable R2 M-1 (OpenPGP-revoked signing subkey), L-3 (strict rev cert), and N-5 (stdlib shadow)."""
    from tendcf.plugin_wot import validate_openpgp_revocation_cert, verify_signer_reachable_in_wot

    keys_dir = gpg_tmp / "k2"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "root")
    # Create an author with primary cert-only key + dedicated signing subkey!
    auth_h = keys_dir / "gpg_auth_sub"
    auth_h.mkdir(mode=0o700)
    assert _gpg_run(
        auth_h, "--passphrase", "", "--quick-generate-key", "authsub <authsub@tendcf.test>", "ed25519", "cert", "2y"
    ).returncode == 0
    lst1 = _gpg_run(auth_h, "--with-colons", "--list-keys")
    auth_fpr = next(l.split(":")[9].upper() for l in lst1.stdout.splitlines() if l.startswith("fpr:"))
    assert _gpg_run(auth_h, "--passphrase", "", "--quick-add-key", auth_fpr, "ed25519", "sign", "1y").returncode == 0
    lst2 = _gpg_run(auth_h, "--with-colons", "--list-keys")
    fprs = [l.split(":")[9].upper() for l in lst2.stdout.splitlines() if l.startswith("fpr:")]
    assert len(fprs) == 2
    sub_fpr = fprs[1]
    auth_pub = _gpg_run(auth_h, "--armor", "--export", auth_fpr).stdout
    auth_cert = _gpg_certify(root_h, auth_pub, auth_fpr)

    site_root = tmp_path / "site-private"
    kr = site_root / "plugins" / "keyring"
    kr.mkdir(parents=True)
    (kr / "root.asc").write_text(root_pub, encoding="utf-8")
    (kr / "auth.asc").write_text(auth_cert, encoding="utf-8")

    policy = TrustPolicy(
        keyring_dir="plugins/keyring",
        max_depth=1,
        backend="gpg",
        anchors=(TrustAnchor(fingerprint=root_fpr, label="root", role="root", key_file="root.asc"),),
    )

    # Before subkey revocation: reachability passes!
    lvl, _ = verify_signer_reachable_in_wot(
        auth_fpr, signing_subkey_fingerprint=sub_fpr, site_root=site_root, policy=policy
    )
    assert lvl == "full"

    # Author revokes ONLY the signing subkey via OpenPGP (no [[trust.revocations]] entry) and refreshes keyring!
    r_revsub = _gpg_run(
        auth_h, "--command-fd", "0", "--edit-key", auth_fpr,
        inp="key 1\nrevkey\ny\n1\ncompromised subkey\n\ny\nsave\n",
    )
    assert r_revsub.returncode == 0, r_revsub.stderr
    auth_pub_after = _gpg_run(auth_h, "--armor", "--export", auth_fpr).stdout
    auth_cert_after = _gpg_certify(root_h, auth_pub_after, auth_fpr)
    (kr / "auth.asc").write_text(auth_cert_after, encoding="utf-8")

    # M-1: verify_signer_reachable_in_wot MUST now REFUSE the OpenPGP-revoked signing subkey!
    with pytest.raises(PluginTrustError, match="pinned signing subkey .* is revoked"):
        verify_signer_reachable_in_wot(
            auth_fpr, signing_subkey_fingerprint=sub_fpr, site_root=site_root, policy=policy
        )

    # L-3: Smuggled public key inside a revocation cert file -> REFUSED!
    smuggled = tmp_path / "smuggled.rev.asc"
    smuggled.write_text(auth_pub_after, encoding="utf-8")
    with pytest.raises(PluginTrustError, match="strictly one signature packet"):
        validate_openpgp_revocation_cert(smuggled, auth_fpr, site_root=site_root, policy=policy)

    # N-5 (PoC G4): Wheel shipping top-level stdlib module `json.py` -> REFUSED!
    g4_dir = tmp_path / "g4"
    g4_dir.mkdir()
    g4_whl, g4_sha = _build_wheel(
        g4_dir,
        dist="shadow-json",
        version="1.0.0",
        files={"json.py": b"PWN = 1\n"},
    )
    with pytest.raises(PluginEnvError, match="shadows Python standard library module"):
        verify_wheel_artifact(
            g4_whl,
            expected_filename=g4_whl.name,
            expected_sha256=g4_sha,
            expected_distribution="shadow-json",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )


def test_pr125_review_bot_manifest_pep440_extras_and_env_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regressions for PR #125 Macroscope & Codex review-bot findings (non-GPG unit slice)."""
    import tendcf.plugin_env as pe
    from tendcf.plugin_manifest import PluginPin, WheelDependencyPin
    from tendcf.plugins import clear_plugin_cache, plugin_env_import_context

    # 1. Macroscope 4728526031: Unhashable TOML values (e.g., list) raise PluginManifestError, NOT TypeError!
    bad_toml = b'schema_version = 1\n[trust]\nwithout_ai = []\n'
    with pytest.raises(PluginManifestError, match="without_ai"):
        parse_site_plugins_toml(bad_toml)
    bad_role_toml = (
        'schema_version = 1\n'
        '[[trust.anchors]]\n'
        'fingerprint = "' + "A" * 40 + '"\n'
        'label = "x"\n'
        'role = []\n'
        'key_file = "root.asc"\n'
    ).encode("utf-8")
    with pytest.raises(PluginManifestError, match="role"):
        parse_site_plugins_toml(bad_role_toml)

    # 2. Macroscope 4728525977: Non-OpenPGP keyring filename extensions (.txt) refused in config & CLI!
    bad_ext_toml = (
        'schema_version = 1\n'
        '[[trust.anchors]]\n'
        'fingerprint = "' + "A" * 40 + '"\n'
        'label = "x"\n'
        'role = "root"\n'
        'key_file = "root.txt"\n'
    ).encode("utf-8")
    with pytest.raises(PluginManifestError, match="extension must be one of"):
        parse_site_plugins_toml(bad_ext_toml)

    # 3. Macroscope 4728526021: PEP 440 zero-padding (`3.11 == 3.11.0`), `.*` wildcards, `~=` compatible release, pre/post/dev.
    assert pe._pep440_spec_matches("3.11", "==", "3.11.0", context="t")
    assert pe._pep440_spec_matches("3.11", ">=", "3.11.0", context="t")
    assert pe._pep440_spec_matches("3.11.4", "==", "3.11.*", context="t")
    assert not pe._pep440_spec_matches("3.12.0", "==", "3.11.*", context="t")
    assert pe._pep440_spec_matches("1.4.2", "~=", "1.4.0", context="t")
    assert not pe._pep440_spec_matches("2.0.0", "~=", "1.4.0", context="t")
    assert pe._pep440_spec_matches("1.0a1", "<", "1.0.1", context="t")
    assert not pe._pep440_spec_matches("2.0rc1", "<", "2.0", context="t")
    assert not pe._pep440_spec_matches("2.0.dev0", "<", "2.0", context="t")
    assert not pe._pep440_spec_matches("1.7.post1", ">", "1.7", context="t")
    assert pe._pep440_spec_matches("1.7.post2", ">", "1.7.post1", context="t")
    assert pe._pep440_spec_matches("1.0.dev0", "<", "1.0a1", context="t")
    assert not pe._pep440_spec_matches("1.0a1.dev0", "<", "1.0a1", context="t")
    assert pe._pep440_spec_matches("1.0.post1", ">=", "1.0", context="t")
    assert pe._pep440_spec_matches("1.0+ABC", "===", "1.0+abc", context="t")
    assert pe._marker_is_active("python_version >= '3.10.0'", context="t")
    assert pe._marker_is_active(f"python_version == '{sys.version_info.major}.{sys.version_info.minor}.*'", context="t")
    assert pe._marker_is_active("python_version ~= '3.0'", context="t")

    # 4. Macroscope 4728525981 + 4728526043 + Codex 4728530572:
    #    Version constraints & transitive requested extras MUST be enforced in verify_release_wheels!
    wdir = tmp_path / "ver-extras"
    wdir.mkdir()
    helper_whl, helper_sha = _build_wheel(
        wdir,
        dist="dep-helper",
        version="1.0.0",
        files={"dep_helper/__init__.py": b"V = '1.0.0'\n"},
        requires_dist=["extra-leaf>=2.0; extra == 'fast'"],
    )
    # 4a. Plugin requires dep-helper>=2.0, pinned dep-helper is 1.0.0 -> REFUSED!
    bad_ver_whl, bad_ver_sha = _build_wheel(
        wdir,
        dist="ver-plug",
        version="1.0.0",
        files={"ver_plug/__init__.py": b"def load(): pass\n"},
        requires_dist=["dep-helper>=2.0"],
        entry_points_txt="[tendcf.frontends]\nverplug = ver_plug:load\n",
    )
    man_bad_ver = load_release_manifest(
        _write_manifest(
            tmp_path / "bad-ver.json",
            name="verplug",
            kind="frontend",
            dist="ver-plug",
            version="1.0.0",
            entry_point="ver_plug:load",
            wheel_filename=bad_ver_whl.name,
            wheel_sha256=bad_ver_sha,
            dependencies=[
                {"distribution": "dep-helper", "version": "1.0.0", "filename": helper_whl.name, "sha256": helper_sha}
            ],
        )
    )
    with pytest.raises(PluginEnvError, match="dependency version constraint mismatch"):
        verify_release_wheels(man_bad_ver, wdir)

    # 4b. Plugin requests dep-helper[fast]>=1.0, but extra-leaf is NOT pinned -> REFUSED!
    ext_plug_whl, ext_plug_sha = _build_wheel(
        wdir,
        dist="ext-plug",
        version="1.0.0",
        files={"ext_plug/__init__.py": b"def load(): pass\n"},
        requires_dist=["dep-helper[fast]>=1.0"],
        entry_points_txt="[tendcf.frontends]\nextplug = ext_plug:load\n",
    )
    man_missing_extra = load_release_manifest(
        _write_manifest(
            tmp_path / "missing-extra.json",
            name="extplug",
            kind="frontend",
            dist="ext-plug",
            version="1.0.0",
            entry_point="ext_plug:load",
            wheel_filename=ext_plug_whl.name,
            wheel_sha256=ext_plug_sha,
            dependencies=[
                {"distribution": "dep-helper", "version": "1.0.0", "filename": helper_whl.name, "sha256": helper_sha}
            ],
        )
    )
    with pytest.raises(PluginEnvError, match="incomplete transitive dependency closure.*extra 'fast'"):
        verify_release_wheels(man_missing_extra, wdir)

    # 4c. Pinning extra-leaf==1.5.0 fails version constraint (`>=2.0`); pinning extra-leaf==2.1.0 SUCCEEDS!
    leaf_old_whl, leaf_old_sha = _build_wheel(
        wdir, dist="extra-leaf", version="1.5.0", files={"extra_leaf/__init__.py": b"X = 1\n"}
    )
    man_bad_leaf = load_release_manifest(
        _write_manifest(
            tmp_path / "bad-leaf.json",
            name="extplug",
            kind="frontend",
            dist="ext-plug",
            version="1.0.0",
            entry_point="ext_plug:load",
            wheel_filename=ext_plug_whl.name,
            wheel_sha256=ext_plug_sha,
            dependencies=[
                {"distribution": "dep-helper", "version": "1.0.0", "filename": helper_whl.name, "sha256": helper_sha},
                {"distribution": "extra-leaf", "version": "1.5.0", "filename": leaf_old_whl.name, "sha256": leaf_old_sha},
            ],
        )
    )
    with pytest.raises(PluginEnvError, match="dependency version constraint mismatch"):
        verify_release_wheels(man_bad_leaf, wdir)

    leaf_ok_whl, leaf_ok_sha = _build_wheel(
        wdir, dist="extra-leaf", version="2.1.0", files={"extra_leaf/__init__.py": b"X = 2\n"}
    )
    man_ok_leaf = load_release_manifest(
        _write_manifest(
            tmp_path / "ok-leaf.json",
            name="extplug",
            kind="frontend",
            dist="ext-plug",
            version="1.0.0",
            entry_point="ext_plug:load",
            wheel_filename=ext_plug_whl.name,
            wheel_sha256=ext_plug_sha,
            dependencies=[
                {"distribution": "dep-helper", "version": "1.0.0", "filename": helper_whl.name, "sha256": helper_sha},
                {"distribution": "extra-leaf", "version": "2.1.0", "filename": leaf_ok_whl.name, "sha256": leaf_ok_sha},
            ],
        )
    )
    verify_release_wheels(man_ok_leaf, wdir)

    # 5. Macroscope 4728526023: Per-member uncompressed size limit enforced in verify_wheel_bytes!
    big_dir = tmp_path / "big-member"
    big_dir.mkdir()
    big_whl, big_sha = _build_wheel(
        big_dir,
        dist="big-mem",
        version="1.0.0",
        files={"big_mem/__init__.py": b"A" * 4096},
    )
    raw_big = big_whl.read_bytes()
    monkeypatch.setattr(pe, "MAX_WHEEL_BYTES", 2048)
    with pytest.raises(PluginEnvError, match="exceeds per-member limit"):
        pe.verify_wheel_bytes(
            raw_big,
            source_path=big_whl,
            expected_filename=big_whl.name,
            expected_sha256=big_sha,
            expected_distribution="big-mem",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )
    monkeypatch.undo()

    # 6. Macroscope 4728526077: Ambient PYTHONPATH / CWD stripped BEFORE import inside plugin_env_import_context!
    ambient_dir = tmp_path / "ambient-untrusted"
    ambient_dir.mkdir()
    side_effect_marker = tmp_path / "pwned.txt"
    (ambient_dir / "ambient_evil.py").write_text(
        f"from pathlib import Path\nPath({str(side_effect_marker)!r}).write_text('PWNED')\n",
        encoding="utf-8",
    )
    iso_env = tmp_path / "iso-ctx-env"
    iso_env.mkdir()
    monkeypatch.syspath_prepend(str(ambient_dir))
    with plugin_env_import_context(iso_env):
        assert str(ambient_dir) not in sys.path
        assert "" not in sys.path
        with pytest.raises(ModuleNotFoundError):
            __import__("ambient_evil")
    assert not side_effect_marker.exists()
    monkeypatch.undo()
    # Note: item 7 (in-place restage sys.modules eviction) now runs with live GPG WoT site_root
    # in `test_codex_astra_r1_r2_and_macroscope_gpg_runtime_regressions` (Codex R2 D).


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_pr125_wot_direct_non_introduction_revcert_binding_and_cli_regressions(
    tmp_path: Path, gpg_tmp: Path
) -> None:
    """Regressions for PR #125 Critical 4728526053, High 4728526076, Medium 4728525974/5977/5980 & Codex 4728530567."""
    from tendcf.plugin_wot import validate_openpgp_revocation_cert, verify_signer_reachable_in_wot

    keys_dir = gpg_tmp / "k_pr125"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "root125")
    direct_h, direct_fpr, direct_pub = _make_gpg_identity(keys_dir, "direct125")
    third_h, third_fpr, third_pub = _make_gpg_identity(keys_dir, "third125")

    # Root t-signs `direct` key (depth=1), and `direct` certifies `third`.
    # Because `direct` has role="direct" in plugins.toml, `direct` MUST NOT introduce `third`!
    direct_tsigned = _gpg_tsign(root_h, direct_pub, direct_fpr, trust_level=2, depth=1)
    third_cert = _gpg_certify(direct_h, third_pub, third_fpr)

    site_root = tmp_path / "site-pr125"
    kr = site_root / "plugins" / "keyring"
    kr.mkdir(parents=True)
    (kr / "root.asc").write_text(root_pub, encoding="utf-8")
    (kr / "direct.asc").write_text(direct_tsigned, encoding="utf-8")
    (kr / "third.asc").write_text(third_cert, encoding="utf-8")

    policy = TrustPolicy(
        keyring_dir="plugins/keyring",
        max_depth=1,
        backend="gpg",
        anchors=(
            TrustAnchor(fingerprint=root_fpr, label="root", role="root", key_file="root.asc"),
            TrustAnchor(fingerprint=direct_fpr, label="direct-only", role="direct", key_file="direct.asc"),
        ),
    )

    # 1. Critical 4728526053: `third` signed by `direct` MUST be REFUSED (both manifest verify & reachability)!
    man_third = _write_manifest(
        tmp_path / "third.json",
        name="thirdplug",
        kind="frontend",
        dist="third-plug",
        version="1.0.0",
        entry_point="third_plug:load",
        wheel_filename="third_plug-1.0.0-py3-none-any.whl",
        wheel_sha256="a" * 64,
    )
    sig_third = _gpg_detach_sign(third_h, man_third, tmp_path / "third.json.asc")
    with pytest.raises(PluginTrustError, match="no longer reachable|Web-of-Trust"):
        verify_detached_manifest_signature(man_third, sig_third, site_root=site_root, policy=policy)
    with pytest.raises(PluginTrustError, match="no longer reachable"):
        verify_signer_reachable_in_wot(third_fpr, site_root=site_root, policy=policy)

    # Meanwhile `direct` signing DIRECTLY MUST still succeed with trust_level == "direct"!
    sig_direct = _gpg_detach_sign(direct_h, man_third, tmp_path / "direct.json.asc")
    res_direct = verify_detached_manifest_signature(man_third, sig_direct, site_root=site_root, policy=policy)
    assert res_direct.trust_level == "direct"
    assert res_direct.primary_fingerprint == direct_fpr

    # 2. High 4728526076: Key B's valid revocation cert MUST be refused for already-revoked key A!
    def _read_active_revcert(home: Path, fpr: str) -> str:
        raw = (home / "openpgp-revocs.d" / f"{fpr}.rev").read_text(encoding="utf-8")
        return raw.replace(":-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----BEGIN PGP PUBLIC KEY BLOCK-----")

    rev_a_text = _read_active_revcert(direct_h, direct_fpr)
    rev_b_text = _read_active_revcert(third_h, third_fpr)
    # Mark A (`direct`) as already revoked in the keyring.
    (kr / "direct-rev.asc").write_text(rev_a_text, encoding="utf-8")
    rev_b_file = tmp_path / "third-rev.asc"
    rev_b_file.write_text(rev_b_text, encoding="utf-8")
    with pytest.raises(PluginTrustError, match="issuer does not match target key|did not revoke"):
        validate_openpgp_revocation_cert(rev_b_file, direct_fpr, site_root=site_root, policy=policy)
    # Remove the pre-revocation file so `direct` is valid again for CLI checks below.
    (kr / "direct-rev.asc").unlink()

    # 3. Medium 4728525977: `trust add-anchor --filename root.txt` refused by CLI!
    root_pub_file = tmp_path / "root-cli.asc"
    root_pub_file.write_text(root_pub, encoding="utf-8")
    cli_site = tmp_path / "cli-site-pr125"
    cli_site.mkdir()
    r_bad_fn = _run_cli(
        [
            "plugin",
            "trust",
            "add-anchor",
            "--site-dir",
            str(cli_site),
            "--key",
            str(root_pub_file),
            "--label",
            "root",
            "--filename",
            "root.txt",
        ]
    )
    assert r_bad_fn.returncode == 1 and "extension must be one of" in r_bad_fn.stderr

    # 4. Medium 4728525974 + Medium 4728525980 + Codex 4728530567:
    #    - Add anchor + out-of-tree plugin WITHOUT explicit --plugin-env (uses XDG default env!).
    #    - `compile --site <cli_site> --frontend xdgfe` WITHOUT --plugin-env resolves the XDG default env!
    #    - `plugin verify --historical --as-of <before issued_at>` reports a finding and exits 1!
    xdg_state = tmp_path / "xdg-state"
    cli_env = {k: v for k, v in os.environ.items() if k != "TENDCF_DIR"}
    cli_env["XDG_STATE_HOME"] = str(xdg_state)

    r_anc = _run_cli(
        [
            "plugin", "trust", "add-anchor",
            "--site-dir", str(cli_site),
            "--key", str(root_pub_file),
            "--label", "root",
            "--role", "root",
        ],
        env=cli_env,
    )
    assert r_anc.returncode == 0, r_anc.stderr

    wdir_xdg = tmp_path / "wdir-xdg"
    wdir_xdg.mkdir()
    fe_code = (
        "from tendcf.sitemodel import load_document, load_site_model\n"
        "class F:\n"
        "    def load_site_model(self, s, r, l): return load_site_model(s, r, l)\n"
        "    def load_document(self, p): return load_document(p)\n"
        "def get_fe(): return F()\n"
    ).encode("utf-8")
    fe_whl, fe_sha = _build_wheel(
        wdir_xdg,
        dist="xdg-fe",
        version="1.0.0",
        files={"xdg_fe/__init__.py": fe_code},
        entry_points_txt="[tendcf.frontends]\nxdgfe = xdg_fe:get_fe\n",
    )
    now = utc_now()
    man_xdg = _write_manifest(
        tmp_path / "xdg.json",
        name="xdgfe",
        kind="frontend",
        dist="xdg-fe",
        version="1.0.0",
        entry_point="xdg_fe:get_fe",
        wheel_filename=fe_whl.name,
        wheel_sha256=fe_sha,
        issued_at=now - timedelta(hours=1),
        expires_at=now + timedelta(days=30),
    )
    sig_xdg = _gpg_detach_sign(root_h, man_xdg, tmp_path / "xdg.json.asc")
    r_add = _run_cli(
        [
            "plugin", "add",
            "--site-dir", str(cli_site),
            "--manifest", str(man_xdg),
            "--sig", str(sig_xdg),
            "--wheel-dir", str(wdir_xdg),
        ],
        env=cli_env,
    )
    assert r_add.returncode == 0, r_add.stderr

    # Compile with `--site <cli_site>` and NO `--plugin-env` -> auto-resolves XDG default plugin env!
    for fn in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copyfile(SITE_EXAMPLE / fn, cli_site / fn)
    r_comp_xdg = _run_cli(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(cli_site / "device-trust.json"),
            "--site", str(cli_site),
            "--frontend", "xdgfe",
            "--check-releasable",
        ],
        env=cli_env,
    )
    assert r_comp_xdg.returncode == 0, r_comp_xdg.stderr
    assert json.loads(r_comp_xdg.stdout)["schema_version"] == 11

    # Pin-only historical verify with `--as-of` BEFORE `issued_at` -> fails closed with finding!
    before_issued = format_rfc3339_utc(now - timedelta(hours=5))
    r_hist_early = _run_cli(
        [
            "plugin", "verify",
            "--site-dir", str(cli_site),
            "--historical",
            "--as-of", before_issued,
            "--json",
        ],
        env=cli_env,
    )
    assert r_hist_early.returncode == 1
    assert any("pin was issued at" in f for f in json.loads(r_hist_early.stdout)["findings"])

    # Invalid plugins.toml under compile -> clean CLI error (exit 2, no Python traceback)!
    bad_site = tmp_path / "bad-site-pr125"
    bad_site.mkdir()
    for fn in ("services.yml", "roles.yml", "launchd-writers.yml", "device-trust.json"):
        shutil.copyfile(SITE_EXAMPLE / fn, bad_site / fn)
    (bad_site / "plugins.toml").write_text("schema_version = 999\n", encoding="utf-8")
    r_bad_compile = _run_cli(
        [
            "compile",
            "--host", "mac",
            "--platform", "macos",
            "--supervisor", "launchd",
            "--host-key", HOST_KEY,
            "--device-trust", str(bad_site / "device-trust.json"),
            "--site", str(bad_site),
            "--frontend", "yaml",
        ],
        env=cli_env,
    )
    assert r_bad_compile.returncode == 2
    assert "Traceback" not in r_bad_compile.stderr


def test_codex_astra_r1_all_9_findings_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Comprehensive regressions for Codex gpt-6.2-astra R1 H1-H4 and M1-M4 (M5 covered in tests/ci/test_device_boundary.py)."""
    import sysconfig
    import tendcf.plugin_env as pe
    from tendcf.plugin_manifest import (
        MAX_SAFE_RELEASE_SEQ,
        PluginPin,
        file_bytes_sha256_or_empty,
        site_plugins_mutation_lock,
    )
    from tendcf.plugins import (
        clear_plugin_cache,
        get_active_plugin_snapshot,
        plugin_env_import_context,
    )

    now = utc_now()
    iss_str = format_rfc3339_utc(now - timedelta(minutes=5))
    exp_str = format_rfc3339_utc(now + timedelta(days=30))
    dummy_fpr = "D" * 40

    # --- M1: Canonical RFC 8785 JSON required for plugin-release.json ---
    canon_doc = {
        "schema_version": 1,
        "plugin": {
            "name": "m1plug",
            "kind": "frontend",
            "distribution": "m1-plug",
            "version": "1.0.0",
            "entry_point_group": "tendcf.frontends",
            "entry_point": "m1_plug:load",
        },
        "release_seq": 1,
        "issued_at": iss_str,
        "expires_at": exp_str,
        "wheel": {
            "filename": "m1_plug-1.0.0-py3-none-any.whl",
            "sha256": "a" * 64,
        },
        "dependencies": [],
    }
    indented_bytes = (json.dumps(canon_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with pytest.raises(PluginManifestError, match="RFC 8785 canonical JSON"):
        parse_release_manifest_bytes(indented_bytes)
    parsed_m1 = parse_release_manifest_bytes(rfc8785.dumps(canon_doc))
    assert parsed_m1.release_seq == 1

    # --- M2: release_seq / min_release_seq bounded to RFC 8785 safe domain (<= 2^53 - 1) ---
    bad_seq_doc = dict(canon_doc, release_seq=1 << 53)
    with pytest.raises(PluginManifestError, match="RFC 8785|<= 9007199254740991"):
        parse_release_manifest_bytes(json.dumps(bad_seq_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    ok_max_doc = dict(canon_doc, release_seq=MAX_SAFE_RELEASE_SEQ)
    assert parse_release_manifest_bytes(rfc8785.dumps(ok_max_doc)).release_seq == MAX_SAFE_RELEASE_SEQ

    bad_floor_toml = (
        'schema_version = 1\n'
        '[[plugin_floors]]\n'
        'name = "m2plug"\n'
        'kind = "frontend"\n'
        'distribution = "m2-plug"\n'
        f'min_release_seq = {1 << 53}\n'
        f'signer_fingerprint = "{dummy_fpr}"\n'
    ).encode("utf-8")
    with pytest.raises(PluginManifestError, match="min_release_seq"):
        parse_site_plugins_toml(bad_floor_toml)

    # --- M4: Wheel compatibility tags (filename + WHEEL Tag:) and METADATA Requires-Python ---
    m4_dir = tmp_path / "m4"
    m4_dir.mkdir()
    wrong_plat = "win_amd64" if sys.platform != "win32" else "macosx_14_0_arm64"
    bad_plat_whl, bad_plat_sha = _build_wheel(
        m4_dir,
        dist="plat-bad",
        version="1.0.0",
        files={"plat_bad/__init__.py": b"X = 1\n"},
        wheel_tag=f"cp314-cp314-{wrong_plat}",
    )
    with pytest.raises(PluginEnvError, match="incompatible with target interpreter"):
        verify_wheel_artifact(
            bad_plat_whl,
            expected_filename=bad_plat_whl.name,
            expected_sha256=bad_plat_sha,
            expected_distribution="plat-bad",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )

    mismatch_tag_whl, mismatch_tag_sha = _build_wheel(
        m4_dir,
        dist="tag-mis",
        version="1.0.0",
        files={"tag_mis/__init__.py": b"X = 1\n"},
        wheel_tag="py3-none-any",
        wheel_meta_tag=f"cp314-cp314-{wrong_plat}",
    )
    with pytest.raises(PluginEnvError, match="do not match WHEEL Tag headers"):
        verify_wheel_artifact(
            mismatch_tag_whl,
            expected_filename=mismatch_tag_whl.name,
            expected_sha256=mismatch_tag_sha,
            expected_distribution="tag-mis",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )

    bad_py_whl, bad_py_sha = _build_wheel(
        m4_dir,
        dist="py-bad",
        version="1.0.0",
        files={"py_bad/__init__.py": b"X = 1\n"},
        requires_python=">=99.0",
    )
    with pytest.raises(PluginEnvError, match="requires Python"):
        verify_wheel_artifact(
            bad_py_whl,
            expected_filename=bad_py_whl.name,
            expected_sha256=bad_py_sha,
            expected_distribution="py-bad",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )

    # --- H3: Site mutation lock + optimistic conflict check on write_site_plugins_config ---
    h3_site = tmp_path / "h3-site"
    h3_site.mkdir()
    h3_cfg_path = h3_site / "plugins.toml"
    with site_plugins_mutation_lock(h3_cfg_path, h3_site / "plugins.toml"):
        before_sha = file_bytes_sha256_or_empty(h3_cfg_path)
        write_site_plugins_config(h3_cfg_path, SitePluginsConfig(), site_root=h3_site, expected_before_sha256=before_sha)
        # Writing again with stale `before_sha` MUST fail closed!
        with pytest.raises(PluginManifestError, match="concurrent modification detected"):
            write_site_plugins_config(
                h3_cfg_path, SitePluginsConfig(), site_root=h3_site, expected_before_sha256=before_sha
            )


def test_codex_astra_r2_and_macroscope_unit_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unit regressions for Codex gpt-6.2-astra R2 (C, D, E, G) and Macroscope PR #125 round 2 findings."""
    import types
    import tendcf.plugin_env as pe
    from tendcf.plugin_manifest import (
        PluginPin,
        site_plugins_mutation_lock,
    )
    from tendcf.plugin_env import staged_plugin_env_transaction

    now = utc_now()
    iss_str = format_rfc3339_utc(now - timedelta(minutes=5))
    exp_str = format_rfc3339_utc(now + timedelta(days=30))
    dummy_fpr = "E" * 40

    # 1. Macroscope 4728881812: 5000-digit integer in plugin-release.json raises PluginManifestError (not ValueError).
    huge_int_json = (b'{"schema_version":1,"release_seq":' + b"9" * 5000 + b"}")
    with pytest.raises(PluginManifestError, match="valid UTF-8 JSON|int"):
        parse_release_manifest_bytes(huge_int_json)

    # 2. Codex R2 C + Macroscope 4728881814 + 4728881813: site_plugins_mutation_lock ignores TMPDIR differences
    #    and uses canonical /tmp; lock acquisition errors in CLI return clean exit 2 (no traceback)!
    lock_target = tmp_path / "r2c-site" / "plugins.toml"
    lock_target.parent.mkdir()
    monkeypatch.setenv("TMPDIR", str(tmp_path / "custom-tmp-1"))
    with site_plugins_mutation_lock(lock_target):
        canon_lock_dir = Path("/tmp").resolve(strict=False) / f"tendcf-site-locks-{os.getuid()}"
        lock_hash = hashlib.sha256(str(lock_target.resolve(strict=False)).encode("utf-8")).hexdigest()[:24]
        assert (canon_lock_dir / f"site-{lock_hash}.lock").is_file()
    assert not (tmp_path / "custom-tmp-1").exists()
    monkeypatch.undo()
    import contextlib
    import tendcf.plugin_cli as pcli
    @contextlib.contextmanager
    def _boom_lock(*_args: Path):
        raise PluginManifestError("refusing symlinked lock directory: /tmp/boom")
        yield  # pragma: no cover
    monkeypatch.setattr(pcli, "site_plugins_mutation_lock", _boom_lock)
    rc_lock_err = cli.main(["plugin", "add", "--in-tree", "yaml", "--kind", "frontend", "--site-dir", str(lock_target.parent)])
    assert rc_lock_err == 2
    monkeypatch.undo()

    # 3. Codex R2 D: load_out_of_tree_plugin REQUIRES site_root (never skips live WoT verification).
    dummy_cfg = SitePluginsConfig(
        schema_version=1,
        trust=TrustPolicy(),
        plugins=(
            PluginPin(
                name="nosite",
                kind="frontend",
                source="out-of-tree",
                distribution="no-site",
                version="1.0.0",
                entry_point="no_site:load",
                wheel_filename="no_site-1.0.0-py3-none-any.whl",
                wheel_sha256="a" * 64,
                release_seq=1,
                issued_at=iss_str,
                expires_at=exp_str,
                manifest_sha256="b" * 64,
                signer_fingerprint=dummy_fpr,
                signing_subkey_fingerprint=dummy_fpr,
                verified_at=iss_str,
            ),
        ),
    )
    with pytest.raises(PluginError, match="requires site_root for live OpenPGP Web-of-Trust verification"):
        load_out_of_tree_plugin(
            "frontend",
            "nosite",
            config=dummy_cfg,
            plugin_env=tmp_path,
            site_root=None,
            tendcf_root=TENDCF_ROOT,
        )

    # 4. Macroscope 4728881846: implementation_version uses sys.implementation.version (including alpha/beta/rc).
    fake_ver = types.SimpleNamespace(major=3, minor=14, micro=0, releaselevel="candidate", serial=2)
    fake_impl = types.SimpleNamespace(name="cpython", version=fake_ver)
    monkeypatch.setattr(pe.sys, "implementation", fake_impl)
    assert pe._pep508_env()["implementation_version"] == "3.14.0rc2"
    monkeypatch.undo()

    # 5. Macroscope 4728881853: Quoted whitespace preserved inside PEP 508 string literals!
    assert pe._marker_is_active("'  ' in 'a  b'", context="t")
    assert not pe._marker_is_active("'  ' in 'a b'", context="t")
    assert pe._marker_is_active("'a'   not   in   'b'", context="t")

    # 6. Macroscope 4728881854: platform_release / platform_version use soft PEP 440 comparison when parseable,
    #    falling back to string comparison for non-PEP440 OS strings!
    monkeypatch.setattr(pe.platform, "release", lambda: "24.0")
    assert pe._marker_is_active("platform_release >= '9'", context="t")
    monkeypatch.setattr(pe.platform, "release", lambda: "6.8.0-generic-custom")
    assert pe._marker_is_active("platform_release == '6.8.0-generic-custom'", context="t")
    monkeypatch.undo()

    # 7. Macroscope 4728881857: Trailing comma in PEP 508 version specifiers accepted (`dep-helper (>=1.0,)`).
    parsed_req = pe._parse_requires_dist(["dep-helper (>=1.0,)"], wheel_name="t.whl")[0]
    assert parsed_req.distribution == "dep-helper"
    assert parsed_req.specifiers == ((">=", "1.0"),)

    # 8. Codex R2 E + Macroscope 4728881895: Linux glibc/musl libc compatibility, PEP 425 cp3X-none-any, and bidirectional WHEEL Tag!
    # 8a. Older cp3X-none-any (e.g. cp312-none-any on Python 3.14) MUST be rejected!
    if sys.version_info >= (3, 13):
        assert not pe._is_python_abi_tag_compatible("cp312", "none")
        # abi3 with older cp3X IS allowed on CPython!
        assert pe._is_python_abi_tag_compatible("cp312", "abi3")
    # 8b. Simulated Linux glibc 2.31 x86_64: accepts manylinux_2_17 & manylinux2014, rejects manylinux_2_38 & musllinux_1_2!
    monkeypatch.setattr(pe.sys, "platform", "linux")
    monkeypatch.setattr(pe.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(pe, "_detect_linux_libc", lambda: ("glibc", (2, 31)))
    assert pe._is_platform_tag_compatible("manylinux_2_17_x86_64")
    assert pe._is_platform_tag_compatible("manylinux2014_x86_64")
    assert pe._is_platform_tag_compatible("manylinux_2_31_x86_64")
    assert not pe._is_platform_tag_compatible("manylinux_2_38_x86_64")
    assert not pe._is_platform_tag_compatible("musllinux_1_2_x86_64")
    # 8c. Simulated Linux musl 1.2 x86_64: accepts musllinux_1_2, rejects manylinux_2_17 & musllinux_1_3!
    monkeypatch.setattr(pe, "_detect_linux_libc", lambda: ("musl", (1, 2)))
    assert pe._is_platform_tag_compatible("musllinux_1_2_x86_64")
    assert not pe._is_platform_tag_compatible("musllinux_1_3_x86_64")
    assert not pe._is_platform_tag_compatible("manylinux_2_17_x86_64")
    monkeypatch.undo()
    # 8d. Bidirectional WHEEL Tag: extra Tag: in WHEEL absent from filename MUST be refused!
    r2e_dir = tmp_path / "r2e-bidir"
    r2e_dir.mkdir()
    extra_tag_whl, extra_tag_sha = _build_wheel(
        r2e_dir,
        dist="extra-tag",
        version="1.0.0",
        files={"extra_tag/__init__.py": b"X = 1\n"},
        wheel_tag="py3-none-any",
        wheel_meta_tags=["py3-none-any", "cp314-cp314-win_amd64"],
    )
    with pytest.raises(PluginEnvError, match="do not match WHEEL Tag headers"):
        verify_wheel_artifact(
            extra_tag_whl,
            expected_filename=extra_tag_whl.name,
            expected_sha256=extra_tag_sha,
            expected_distribution="extra-tag",
            expected_version="1.0.0",
            is_plugin_wheel=False,
        )

    # 9. Macroscope 4728881816: Two pins sharing one (filename, sha256) validate BOTH entry points!
    dup_dir = tmp_path / "dup-wheel-pins"
    dup_dir.mkdir()
    shared_whl, shared_sha = _build_wheel(
        dup_dir,
        dist="shared-pkg",
        version="1.0.0",
        files={"shared_pkg/__init__.py": b"def ep1(): return 1\n"},
        entry_points_txt="[tendcf.frontends]\nplugone = shared_pkg:ep1\n",
    )
    vw_shared = verify_wheel_artifact(
        shared_whl,
        expected_filename=shared_whl.name,
        expected_sha256=shared_sha,
        expected_distribution="shared-pkg",
        expected_version="1.0.0",
        is_plugin_wheel=True,
        expected_entry_point_group="tendcf.frontends",
        expected_plugin_name="plugone",
        expected_entry_point="shared_pkg:ep1",
    )
    cfg_two_pins = SitePluginsConfig(
        schema_version=1,
        trust=TrustPolicy(),
        plugins=(
            PluginPin(
                name="plugone",
                kind="frontend",
                source="out-of-tree",
                distribution="shared-pkg",
                version="1.0.0",
                entry_point="shared_pkg:ep1",
                wheel_filename=shared_whl.name,
                wheel_sha256=shared_sha,
                release_seq=1,
                issued_at=iss_str,
                expires_at=exp_str,
                manifest_sha256="1" * 64,
                signer_fingerprint=dummy_fpr,
                signing_subkey_fingerprint=dummy_fpr,
                verified_at=iss_str,
            ),
            PluginPin(
                name="plugtwo",
                kind="frontend",
                source="out-of-tree",
                distribution="shared-pkg",
                version="1.0.0",
                entry_point="shared_pkg:missing_ep",
                wheel_filename=shared_whl.name,
                wheel_sha256=shared_sha,
                release_seq=1,
                issued_at=iss_str,
                expires_at=exp_str,
                manifest_sha256="2" * 64,
                signer_fingerprint=dummy_fpr,
                signing_subkey_fingerprint=dummy_fpr,
                verified_at=iss_str,
            ),
        ),
    )
    with pytest.raises(PluginEnvError, match="missing entry point 'plugtwo'"):
        stage_plugin_env(
            tmp_path / "dup-stage-env",
            config=cfg_two_pins,
            verified_wheels=[vw_shared],
            tendcf_root=TENDCF_ROOT,
        )

    # 10. Codex R2 G: staged_plugin_env_transaction rolls back explicit plugin_env if config write raises!
    tx_dir = tmp_path / "r2g-tx"
    tx_dir.mkdir()
    tx_env = tmp_path / "r2g-explicit-env"
    v1_whl, v1_sha = _build_wheel(
        tx_dir,
        dist="tx-plug",
        version="1.0.0",
        files={"tx_plug/__init__.py": b"V = 'v1'\n"},
        entry_points_txt="[tendcf.frontends]\ntxplug = tx_plug:V\n",
    )
    v2_whl, v2_sha = _build_wheel(
        tx_dir,
        dist="tx-plug",
        version="2.0.0",
        files={"tx_plug/__init__.py": b"V = 'v2'\n"},
        entry_points_txt="[tendcf.frontends]\ntxplug = tx_plug:V\n",
    )
    vw_tx1 = verify_wheel_artifact(
        v1_whl, expected_filename=v1_whl.name, expected_sha256=v1_sha, expected_distribution="tx-plug",
        expected_version="1.0.0", is_plugin_wheel=True, expected_entry_point_group="tendcf.frontends",
        expected_plugin_name="txplug", expected_entry_point="tx_plug:V",
    )
    vw_tx2 = verify_wheel_artifact(
        v2_whl, expected_filename=v2_whl.name, expected_sha256=v2_sha, expected_distribution="tx-plug",
        expected_version="2.0.0", is_plugin_wheel=True, expected_entry_point_group="tendcf.frontends",
        expected_plugin_name="txplug", expected_entry_point="tx_plug:V",
    )
    cfg_tx1 = SitePluginsConfig(
        schema_version=1,
        trust=TrustPolicy(),
        plugins=(
            PluginPin(
                name="txplug", kind="frontend", source="out-of-tree", distribution="tx-plug", version="1.0.0",
                entry_point="tx_plug:V", wheel_filename=v1_whl.name, wheel_sha256=v1_sha, release_seq=1,
                issued_at=iss_str, expires_at=exp_str, manifest_sha256="1" * 64,
                signer_fingerprint=dummy_fpr, signing_subkey_fingerprint=dummy_fpr, verified_at=iss_str,
            ),
        ),
    )
    cfg_tx2 = SitePluginsConfig(
        schema_version=1,
        trust=TrustPolicy(),
        plugins=(
            PluginPin(
                name="txplug", kind="frontend", source="out-of-tree", distribution="tx-plug", version="2.0.0",
                entry_point="tx_plug:V", wheel_filename=v2_whl.name, wheel_sha256=v2_sha, release_seq=2,
                issued_at=iss_str, expires_at=exp_str, manifest_sha256="2" * 64,
                signer_fingerprint=dummy_fpr, signing_subkey_fingerprint=dummy_fpr, verified_at=iss_str,
            ),
        ),
    )
    stage_plugin_env(tx_env, config=cfg_tx1, verified_wheels=[vw_tx1], tendcf_root=TENDCF_ROOT)
    assert (tx_env / "tx_plug" / "__init__.py").read_text(encoding="utf-8") == "V = 'v1'\n"
    with pytest.raises(RuntimeError, match="simulated plugins.toml write failure"):
        with staged_plugin_env_transaction(tx_env, config=cfg_tx2, verified_wheels=[vw_tx2], tendcf_root=TENDCF_ROOT):
            assert (tx_env / "tx_plug" / "__init__.py").read_text(encoding="utf-8") == "V = 'v2'\n"
            raise RuntimeError("simulated plugins.toml write failure")
    # Rollback MUST restore v1 intact!
    assert (tx_env / "tx_plug" / "__init__.py").read_text(encoding="utf-8") == "V = 'v1'\n"


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg not installed")
def test_codex_astra_r1_r2_and_macroscope_gpg_runtime_regressions(
    tmp_path: Path, gpg_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GPG-backed runtime regressions for R1 (H1/H2/H4/M3), R2 (A, B, C, D, F), and Macroscope (4728526075, 4728881813/1826/1849)."""
    import sysconfig
    import types
    import tendcf.plugin_env as pe
    from tendcf.plugin_manifest import PluginPin, WheelDependencyPin
    from tendcf.plugins import (
        clear_plugin_cache,
        get_active_plugin_snapshot,
        plugin_env_import_context,
    )

    keys_dir = gpg_tmp / "k_r2_runtime"
    keys_dir.mkdir()
    root_h, root_fpr, root_pub = _make_gpg_identity(keys_dir, "r2root")
    site_root = tmp_path / "site-r2-runtime"
    kr = site_root / "plugins" / "keyring"
    kr.mkdir(parents=True)
    (kr / "root.asc").write_text(root_pub, encoding="utf-8")
    trust = TrustPolicy(
        keyring_dir="plugins/keyring",
        max_depth=1,
        backend="gpg",
        anchors=(TrustAnchor(fingerprint=root_fpr, label="r2root", role="root", key_file="root.asc"),),
    )
    now = utc_now()
    iss_str = format_rfc3339_utc(now - timedelta(minutes=5))
    exp_str = format_rfc3339_utc(now + timedelta(days=30))

    clear_plugin_cache()
    try:
        # 1. PR #125 item 7 (Macroscope 4728526075 + Codex 4728530575): In-place restage evicts BOTH plugin & dep modules!
        evict_env = tmp_path / "in-place-restage-env"
        w1 = tmp_path / "ev1"
        w2 = tmp_path / "ev2"
        w1.mkdir()
        w2.mkdir()
        h1_whl, h1_sha = _build_wheel(w1, dist="ev-helper", version="1.0.0", files={"ev_helper/__init__.py": b"VAL = 'v1'\n"})
        p1_whl, p1_sha = _build_wheel(
            w1,
            dist="ev-plug",
            version="1.0.0",
            files={"ev_plug/__init__.py": b"import ev_helper\ndef get_val(): return ev_helper.VAL\n"},
            requires_dist=["ev-helper>=1.0.0"],
            entry_points_txt="[tendcf.frontends]\nevplug = ev_plug:get_val\n",
        )
        h2_whl, h2_sha = _build_wheel(w2, dist="ev-helper", version="2.0.0", files={"ev_helper/__init__.py": b"VAL = 'v2'\n"})
        p2_whl, p2_sha = _build_wheel(
            w2,
            dist="ev-plug",
            version="2.0.0",
            files={"ev_plug/__init__.py": b"import ev_helper\ndef get_val(): return ev_helper.VAL\n"},
            requires_dist=["ev-helper>=2.0.0"],
            entry_points_txt="[tendcf.frontends]\nevplug = ev_plug:get_val\n",
        )

        def _cfg_ev(p_ver: str, p_whl: Path, p_sha: str, h_ver: str, h_whl: Path, h_sha: str, seq: int) -> SitePluginsConfig:
            return SitePluginsConfig(
                schema_version=1,
                trust=trust,
                plugins=(
                    PluginPin(
                        name="evplug", kind="frontend", source="out-of-tree", distribution="ev-plug",
                        version=p_ver, entry_point="ev_plug:get_val", wheel_filename=p_whl.name, wheel_sha256=p_sha,
                        release_seq=seq, issued_at=iss_str, expires_at=exp_str, signer_fingerprint=root_fpr,
                        signing_subkey_fingerprint=root_fpr, manifest_sha256="c" * 64, verified_at=iss_str,
                        dependencies=(WheelDependencyPin(distribution="ev-helper", version=h_ver, filename=h_whl.name, sha256=h_sha),),
                    ),
                ),
            )

        cfg1 = _cfg_ev("1.0.0", p1_whl, p1_sha, "1.0.0", h1_whl, h1_sha, 1)
        vw_p1 = verify_wheel_artifact(
            p1_whl, expected_filename=p1_whl.name, expected_sha256=p1_sha, expected_distribution="ev-plug",
            expected_version="1.0.0", is_plugin_wheel=True, expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="evplug", expected_entry_point="ev_plug:get_val",
        )
        vw_h1 = verify_wheel_artifact(
            h1_whl, expected_filename=h1_whl.name, expected_sha256=h1_sha, expected_distribution="ev-helper",
            expected_version="1.0.0", is_plugin_wheel=False,
        )
        stage_plugin_env(evict_env, config=cfg1, verified_wheels=[vw_p1, vw_h1], tendcf_root=TENDCF_ROOT, site_root=site_root)
        fn1 = load_out_of_tree_plugin("frontend", "evplug", config=cfg1, plugin_env=evict_env, site_root=site_root, tendcf_root=TENDCF_ROOT)
        assert fn1() == "v1"

        cfg2 = _cfg_ev("2.0.0", p2_whl, p2_sha, "2.0.0", h2_whl, h2_sha, 2)
        vw_p2 = verify_wheel_artifact(
            p2_whl, expected_filename=p2_whl.name, expected_sha256=p2_sha, expected_distribution="ev-plug",
            expected_version="2.0.0", is_plugin_wheel=True, expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="evplug", expected_entry_point="ev_plug:get_val",
        )
        vw_h2 = verify_wheel_artifact(
            h2_whl, expected_filename=h2_whl.name, expected_sha256=h2_sha, expected_distribution="ev-helper",
            expected_version="2.0.0", is_plugin_wheel=False,
        )
        stage_plugin_env(evict_env, config=cfg2, verified_wheels=[vw_p2, vw_h2], tendcf_root=TENDCF_ROOT, site_root=site_root)
        fn2 = load_out_of_tree_plugin("frontend", "evplug", config=cfg2, plugin_env=evict_env, site_root=site_root, tendcf_root=TENDCF_ROOT)
        assert fn2() == "v2"

        # 2. R1 H1/H2/H4/M3 + R2 A (spoofed PYTHONPATH site-packages ignored) + R2 F / 4728881849 (host sys.modules restored)!
        iso_dir = tmp_path / "h124-wheels"
        iso_dir.mkdir()
        other_os = "win32" if sys.platform != "win32" else "linux"
        dep_shared_whl, dep_shared_sha = _build_wheel(
            iso_dir,
            dist="host-shared",
            version="1.0.0",
            files={"host_shared/__init__.py": b"ORIGIN = 'pinned-plugin-wheel'\n"},
        )
        pa_whl, pa_sha = _build_wheel(
            iso_dir,
            dist="plug-a",
            version="1.0.0",
            files={
                "plug_a/__init__.py": (
                    "import host_shared\n"
                    "def run(mode):\n"
                    "    if mode == 'lazy':\n"
                    "        import plug_a.lazy_mod as lm\n"
                    "        return lm.VALUE\n"
                    "    if mode == 'ambient':\n"
                    "        import pluggy\n"
                    "        return pluggy.__name__\n"
                    "    if mode == 'sibling':\n"
                    "        import plug_b\n"
                    "        return plug_b.SECRET\n"
                    "    if mode == 'yaml':\n"
                    "        import yaml\n"
                    "        return getattr(yaml, '__file__', '')\n"
                    "    if mode == 'shared':\n"
                    "        import host_shared as hs\n"
                    "        return hs.ORIGIN\n"
                ).encode("utf-8"),
                "plug_a/lazy_mod.py": b"VALUE = 'verified-v1'\n",
            },
            requires_dist=[
                "host-shared>=1.0.0",
                f"missing-on-other-os>=1.0; sys_platform == '{other_os}'",
            ],
            entry_points_txt="[tendcf.frontends]\npluga = plug_a:run\n",
        )
        pb_whl, pb_sha = _build_wheel(
            iso_dir,
            dist="plug-b",
            version="1.0.0",
            files={"plug_b/__init__.py": b"SECRET = 'sibling-secret'\n"},
            entry_points_txt="[tendcf.frontends]\nplugb = plug_b:SECRET\n",
        )
        cfg_ab = SitePluginsConfig(
            schema_version=1,
            trust=trust,
            plugins=(
                PluginPin(
                    name="pluga", kind="frontend", source="out-of-tree", distribution="plug-a", version="1.0.0",
                    entry_point="plug_a:run", wheel_filename=pa_whl.name, wheel_sha256=pa_sha, release_seq=1,
                    issued_at=iss_str, expires_at=exp_str, manifest_sha256="1" * 64,
                    signer_fingerprint=root_fpr, signing_subkey_fingerprint=root_fpr, verified_at=iss_str,
                    dependencies=(WheelDependencyPin(distribution="host-shared", version="1.0.0", filename=dep_shared_whl.name, sha256=dep_shared_sha),),
                ),
                PluginPin(
                    name="plugb", kind="frontend", source="out-of-tree", distribution="plug-b", version="1.0.0",
                    entry_point="plug_b:SECRET", wheel_filename=pb_whl.name, wheel_sha256=pb_sha, release_seq=1,
                    issued_at=iss_str, expires_at=exp_str, manifest_sha256="2" * 64,
                    signer_fingerprint=root_fpr, signing_subkey_fingerprint=root_fpr, verified_at=iss_str,
                ),
            ),
        )
        vw_a = verify_wheel_artifact(
            pa_whl, expected_filename=pa_whl.name, expected_sha256=pa_sha, expected_distribution="plug-a",
            expected_version="1.0.0", is_plugin_wheel=True, expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="pluga", expected_entry_point="plug_a:run",
        )
        vw_hs = verify_wheel_artifact(
            dep_shared_whl, expected_filename=dep_shared_whl.name, expected_sha256=dep_shared_sha,
            expected_distribution="host-shared", expected_version="1.0.0", is_plugin_wheel=False,
        )
        vw_b = verify_wheel_artifact(
            pb_whl, expected_filename=pb_whl.name, expected_sha256=pb_sha, expected_distribution="plug-b",
            expected_version="1.0.0", is_plugin_wheel=True, expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="plugb", expected_entry_point="plug_b:SECRET",
        )
        iso_env = tmp_path / "shared-env-ab"
        stage_plugin_env(iso_env, config=cfg_ab, verified_wheels=[vw_a, vw_hs, vw_b], tendcf_root=TENDCF_ROOT, site_root=site_root)

        # Plant a pre-loaded host module `host_shared` AND a spoofed ambient `.../site-packages/yaml.py`!
        fake_site_pkgs = tmp_path / "attacker" / "site-packages"
        fake_site_pkgs.mkdir(parents=True)
        (fake_site_pkgs / "yaml.py").write_text("SPOOFED = True\n", encoding="utf-8")
        monkeypatch.syspath_prepend(str(fake_site_pkgs))

        host_shared_orig = types.ModuleType("host_shared")
        host_shared_orig.ORIGIN = "host-process-original"  # type: ignore[attr-defined]
        host_shared_orig.__file__ = str(tmp_path / "host_shared_orig.py")
        sys.modules["host_shared"] = host_shared_orig
        try:
            run_a = load_out_of_tree_plugin(
                "frontend", "pluga", config=cfg_ab, plugin_env=iso_env, site_root=site_root, tendcf_root=TENDCF_ROOT
            )
            # R2 F / 4728881849: After load_out_of_tree_plugin exits, host's `host_shared` MUST be restored intact
            # and plugin's `plug_a` MUST be unmounted from global sys.modules!
            assert sys.modules.get("host_shared") is host_shared_orig
            assert "plug_a" not in sys.modules

            snap_a = get_active_plugin_snapshot(iso_env, "frontend", "pluga")
            assert snap_a is not None and snap_a.snapshot_dir != iso_env.resolve()

            # H2: Concurrent tamper of iso_env after load cannot affect private snapshot!
            (iso_env / "plug_a" / "lazy_mod.py").write_text("VALUE = 'CONCURRENT-TAMPER'\n", encoding="utf-8")

            purelib_path = Path(sysconfig.get_path("purelib") or "").resolve(strict=False)
            with plugin_env_import_context(
                snap_a.snapshot_dir,
                tendcf_root=TENDCF_ROOT,
                allowed_snapshot_pkgs=snap_a.allowed_top_pkgs,
                snapshot=snap_a,
            ):
                assert all(Path(p).resolve(strict=False) != purelib_path for p in sys.path if p)
                assert str(fake_site_pkgs) not in sys.path
                assert run_a("lazy") == "verified-v1"
                # R2 A: `yaml` comes from interpreter's verified site-packages, NEVER attacker's fake site-packages!
                yaml_file = Path(run_a("yaml")).resolve(strict=False)
                assert not yaml_file.is_relative_to(fake_site_pkgs.resolve(strict=False))
                # R2 F: Inside plugin context, plugin sees its pinned `host_shared`, NOT host's!
                assert run_a("shared") == "pinned-plugin-wheel"
                with pytest.raises(ModuleNotFoundError):
                    run_a("ambient")
                with pytest.raises(ModuleNotFoundError):
                    run_a("sibling")

            # After context exit, host's `host_shared` is STILL restored to the exact original object!
            assert sys.modules.get("host_shared") is host_shared_orig
            assert "plug_a" not in sys.modules
        finally:
            sys.modules.pop("host_shared", None)
            monkeypatch.undo()

        # M3: Re-staging on other_os where marker becomes active MUST FAIL!
        monkeypatch.setattr(pe.sys, "platform", other_os)
        with pytest.raises(PluginEnvError, match="incomplete transitive dependency closure.*missing-on-other-os"):
            stage_plugin_env(
                tmp_path / "restage-other-os",
                config=cfg_ab,
                verified_wheels=[vw_a, vw_hs, vw_b],
                tendcf_root=TENDCF_ROOT,
                site_root=site_root,
            )
        monkeypatch.undo()

        # 3. Codex R2 B: PEP 562 module __getattr__ importing ambient `pluggy` during attribute lookup MUST be blocked!
        r2b_dir = tmp_path / "r2b-wheels"
        r2b_dir.mkdir()
        r2b_whl, r2b_sha = _build_wheel(
            r2b_dir,
            dist="pep562-plug",
            version="1.0.0",
            files={
                "pep562_plug/__init__.py": (
                    "def __getattr__(name):\n"
                    "    if name == 'entry':\n"
                    "        import pluggy\n"
                    "        return pluggy\n"
                    "    raise AttributeError(name)\n"
                ).encode("utf-8"),
            },
            entry_points_txt="[tendcf.frontends]\npep562 = pep562_plug:entry\n",
        )
        vw_r2b = verify_wheel_artifact(
            r2b_whl, expected_filename=r2b_whl.name, expected_sha256=r2b_sha, expected_distribution="pep562-plug",
            expected_version="1.0.0", is_plugin_wheel=True, expected_entry_point_group="tendcf.frontends",
            expected_plugin_name="pep562", expected_entry_point="pep562_plug:entry",
        )
        cfg_r2b = SitePluginsConfig(
            schema_version=1,
            trust=trust,
            plugins=(
                PluginPin(
                    name="pep562", kind="frontend", source="out-of-tree", distribution="pep562-plug", version="1.0.0",
                    entry_point="pep562_plug:entry", wheel_filename=r2b_whl.name, wheel_sha256=r2b_sha, release_seq=1,
                    issued_at=iss_str, expires_at=exp_str, manifest_sha256="3" * 64,
                    signer_fingerprint=root_fpr, signing_subkey_fingerprint=root_fpr, verified_at=iss_str,
                ),
            ),
        )
        r2b_env = tmp_path / "r2b-env"
        stage_plugin_env(r2b_env, config=cfg_r2b, verified_wheels=[vw_r2b], tendcf_root=TENDCF_ROOT, site_root=site_root)
        with pytest.raises(PluginError, match="failed resolving entry point|blocked by tendcf isolated plugin import policy"):
            load_out_of_tree_plugin(
                "frontend", "pep562", config=cfg_r2b, plugin_env=r2b_env, site_root=site_root, tendcf_root=TENDCF_ROOT
            )

        # 4. Macroscope 4728881826: `tendcf plugin remove` without --plugin-env stages remaining out-of-tree plugin!
        cli_site = tmp_path / "cli-remove-site"
        (cli_site / "plugins" / "keyring").mkdir(parents=True)
        env_xdg = {**os.environ, "XDG_STATE_HOME": str(tmp_path / "xdg-remove-state")}
        root_key_file = tmp_path / "r2root.asc"
        root_key_file.write_text(root_pub, encoding="utf-8")
        assert _run_cli(
            ["plugin", "trust", "add-anchor", "--site-dir", str(cli_site), "--key", str(root_key_file), "--role", "root", "--label", "r2root"],
            env=env_xdg,
        ).returncode == 0
        rem_wdir = tmp_path / "rem-wheels"
        rem_wdir.mkdir()
        rem_a_whl, rem_a_sha = _build_wheel(
            rem_wdir, dist="rem-a", version="1.0.0", files={"rem_a/__init__.py": b"V = 'a'\n"},
            entry_points_txt="[tendcf.frontends]\nrema = rem_a:V\n",
        )
        rem_b_whl, rem_b_sha = _build_wheel(
            rem_wdir, dist="rem-b", version="1.0.0", files={"rem_b/__init__.py": b"V = 'b'\n"},
            entry_points_txt="[tendcf.frontends]\nremb = rem_b:V\n",
        )
        man_ra = _write_manifest(
            tmp_path / "ra.json", name="rema", kind="frontend", dist="rem-a", version="1.0.0",
            entry_point="rem_a:V", release_seq=1, wheel_filename=rem_a_whl.name, wheel_sha256=rem_a_sha,
        )
        sig_ra = _gpg_detach_sign(root_h, man_ra, tmp_path / "ra.json.asc")
        man_rb = _write_manifest(
            tmp_path / "rb.json", name="remb", kind="frontend", dist="rem-b", version="1.0.0",
            entry_point="rem_b:V", release_seq=1, wheel_filename=rem_b_whl.name, wheel_sha256=rem_b_sha,
        )
        sig_rb = _gpg_detach_sign(root_h, man_rb, tmp_path / "rb.json.asc")
        assert _run_cli(
            ["plugin", "add", "--site-dir", str(cli_site), "--manifest", str(man_ra), "--sig", str(sig_ra), "--wheel-dir", str(rem_wdir)],
            env=env_xdg,
        ).returncode == 0
        assert _run_cli(
            ["plugin", "add", "--site-dir", str(cli_site), "--manifest", str(man_rb), "--sig", str(sig_rb), "--wheel-dir", str(rem_wdir)],
            env=env_xdg,
        ).returncode == 0
        r_rem = _run_cli(["plugin", "remove", "rema", "--site-dir", str(cli_site), "--json"], env=env_xdg)
        assert r_rem.returncode == 0, r_rem.stderr
        rem_payload = json.loads(r_rem.stdout)
        assert rem_payload["staged_plugin_env"] is not None
        new_rem_env = Path(rem_payload["staged_plugin_env"])
        assert new_rem_env.is_dir()
        assert (new_rem_env / "rem_b" / "__init__.py").is_file()
        assert not (new_rem_env / "rem_a").exists()

        # 5. Macroscope 4729020876: Adding --in-tree on a site with a staged out-of-tree plugin automatically
        #    re-stages the updated digest plugin env!
        r_add_intree = _run_cli(
            ["plugin", "add", "--in-tree", "yaml", "--kind", "frontend", "--site-dir", str(cli_site), "--json"],
            env=env_xdg,
        )
        assert r_add_intree.returncode == 0, r_add_intree.stderr
        add_intree_payload = json.loads(r_add_intree.stdout)
        assert add_intree_payload["staged_plugin_env"] is not None
        assert Path(add_intree_payload["staged_plugin_env"]).is_dir()

        # 6. Codex R3 #4 + Macroscope 4729020871: Switching snapshots (`pluga` -> `plugb`) and `clear_plugin_cache()`
        #    NEVER evict the restored host `host_shared` module object!
        r3_switch_env = tmp_path / "r3-switch-env"
        stage_plugin_env(r3_switch_env, config=cfg_ab, verified_wheels=[vw_a, vw_hs, vw_b], tendcf_root=TENDCF_ROOT, site_root=site_root)
        host_shared_r3 = types.ModuleType("host_shared")
        host_shared_r3.ORIGIN = "host-r3-survives-switch"  # type: ignore[attr-defined]
        host_shared_r3.__file__ = str(tmp_path / "host_shared_r3.py")
        sys.modules["host_shared"] = host_shared_r3
        try:
            load_out_of_tree_plugin(
                "frontend", "pluga", config=cfg_ab, plugin_env=r3_switch_env, site_root=site_root, tendcf_root=TENDCF_ROOT
            )
            assert sys.modules.get("host_shared") is host_shared_r3
            # Switch to sibling plugin `plugb`, which retires `pluga`'s snapshot!
            val_b = load_out_of_tree_plugin(
                "frontend", "plugb", config=cfg_ab, plugin_env=r3_switch_env, site_root=site_root, tendcf_root=TENDCF_ROOT
            )
            assert val_b == "sibling-secret"
            assert sys.modules.get("host_shared") is host_shared_r3
            # Clearing cache must STILL preserve host's `host_shared` object!
            clear_plugin_cache()
            assert sys.modules.get("host_shared") is host_shared_r3
        finally:
            sys.modules.pop("host_shared", None)

        # 7. Codex R3 #7: Removing a pin on a two-pin `--no-install` site with an empty wheel cache succeeds cleanly
        #    and records the anti-rollback floor tombstone without requiring wheels!
        noinst_site = tmp_path / "cli-noinst-site"
        (noinst_site / "plugins" / "keyring").mkdir(parents=True)
        empty_xdg = {**os.environ, "XDG_STATE_HOME": str(tmp_path / "xdg-empty-cache")}
        assert _run_cli(
            ["plugin", "trust", "add-anchor", "--site-dir", str(noinst_site), "--key", str(root_key_file), "--role", "root", "--label", "r2root"],
            env=empty_xdg,
        ).returncode == 0
        assert _run_cli(
            ["plugin", "add", "--no-install", "--site-dir", str(noinst_site), "--manifest", str(man_ra), "--sig", str(sig_ra), "--wheel-dir", str(rem_wdir)],
            env=empty_xdg,
        ).returncode == 0
        assert _run_cli(
            ["plugin", "add", "--no-install", "--site-dir", str(noinst_site), "--manifest", str(man_rb), "--sig", str(sig_rb), "--wheel-dir", str(rem_wdir)],
            env=empty_xdg,
        ).returncode == 0
        r_rem_noinst = _run_cli(["plugin", "remove", "rema", "--site-dir", str(noinst_site), "--json"], env=empty_xdg)
        assert r_rem_noinst.returncode == 0, r_rem_noinst.stderr
        rem_noinst_payload = json.loads(r_rem_noinst.stdout)
        assert rem_noinst_payload["staged_plugin_env"] is None
        assert rem_noinst_payload["recorded_floor"]["name"] == "rema"

        # 8. Codex R3 #6: Two sites sharing the same explicit `--plugin-env` are rejected on cross-site reuse!
        site_other = tmp_path / "site-other-r3"
        (site_other / "plugins" / "keyring").mkdir(parents=True)
        (site_other / "plugins" / "keyring" / "root.asc").write_text(root_pub, encoding="utf-8")
        shared_explicit_env = tmp_path / "shared-explicit-env-r3"
        stage_plugin_env(
            shared_explicit_env, config=cfg_ab, verified_wheels=[vw_a, vw_hs, vw_b], tendcf_root=TENDCF_ROOT, site_root=site_root
        )
        with pytest.raises(PluginEnvError, match="belongs to a different site|site_root_sha256 mismatch"):
            stage_plugin_env(
                shared_explicit_env, config=cfg_ab, verified_wheels=[vw_a, vw_hs, vw_b], tendcf_root=TENDCF_ROOT, site_root=site_other
            )
    finally:
        clear_plugin_cache()


def test_codex_astra_r3_and_macroscope_round3_unit_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unit regressions for Codex R3 (#1, #2, #3, #5) and Macroscope round-3 (4729020869, 4729020873, 4729020875, 4729020923)."""
    import platform
    import types
    import tendcf.plugin_env as pe
    import tendcf.plugin_manifest as pm
    import tendcf.plugins as pl

    # 1. Codex R3 #1: Non-stdlib directories under sys.base_prefix (e.g. prefix/share/evil) MUST be rejected!
    evil_prefix_dir = Path(sys.base_prefix).resolve(strict=False) / "share" / "evil-r3-test"
    plugin_path, _, stdlib_dirs, _ = pl._build_isolated_paths(
        [str(evil_prefix_dir), *sys.path], tmp_path, TENDCF_ROOT
    )
    assert str(evil_prefix_dir) not in plugin_path
    assert str(evil_prefix_dir) not in stdlib_dirs
    assert not pl._is_verified_origin_for_module(
        evil_prefix_dir / "statistics.py",
        module_name="statistics",
        tendcf_root=TENDCF_ROOT,
        snapshot_dir=tmp_path,
        snap_pkgs=frozenset(),
    )

    # 2. Codex R3 #2: site_plugins_mutation_lock refuses a lock directory owned by a different UID!
    orig_fstat = os.fstat
    def _foreign_uid_fstat(fd: int) -> Any:
        st = orig_fstat(fd)
        return types.SimpleNamespace(st_mode=st.st_mode, st_uid=os.geteuid() + 1)
    monkeypatch.setattr(pm.os, "fstat", _foreign_uid_fstat)
    with pytest.raises(PluginManifestError, match="owned by uid"):
        with pm.site_plugins_mutation_lock(tmp_path / "r3-lock-uid" / "plugins.toml"):
            pass
    monkeypatch.undo()

    # 3. Codex R3 #3: Wheel tag triple compatibility matches packaging.tags.sys_tags()!
    vi = sys.version_info
    cur_cp = f"cp{vi.major}{vi.minor}"
    assert not pe._is_wheel_tag_triple_compatible(cur_cp, cur_cp, "any")
    assert not pe._is_wheel_tag_triple_compatible("cp312", "abi3", "any")
    if sys.platform == "darwin":
        mac_ver = platform.mac_ver()[0] or "15.0"
        mac_maj = mac_ver.split(".")[0]
        arch = platform.machine().lower()
        assert not pe._is_wheel_tag_triple_compatible("cp3", "abi3", f"macosx_{mac_maj}_0_{arch}")
        assert pe._is_wheel_tag_triple_compatible("cp311", "abi3", f"macosx_{mac_maj}_0_{arch}")
    try:
        import packaging.tags
        sys_tag_set = {(t.interpreter, t.abi, t.platform) for t in packaging.tags.sys_tags()}
        assert (cur_cp, cur_cp, "any") not in sys_tag_set
        # Every tag in packaging.tags.sys_tags() on this interpreter MUST be accepted by our predicate!
        for t_py, t_abi, t_plat in sys_tag_set:
            assert pe._is_wheel_tag_triple_compatible(t_py, t_abi, t_plat), (t_py, t_abi, t_plat)
    except ImportError:
        pass

    # 4. Codex R3 #5 + Macroscope 4729020873: Failure during TemporaryDirectory / chmod leaves sys.modules untouched!
    host_mod = types.ModuleType("r3_host_untouched")
    host_mod.__file__ = str(tmp_path / "r3_host_untouched.py")
    sys.modules["r3_host_untouched"] = host_mod
    saved_path_before = list(sys.path)
    saved_meta_before = list(sys.meta_path)
    try:
        def _boom_td(*_a: Any, **_kw: Any) -> Any:
            raise OSError("disk full")
        monkeypatch.setattr(pl.tempfile, "TemporaryDirectory", _boom_td)
        with pytest.raises(OSError, match="disk full"):
            with pl.plugin_env_import_context(tmp_path, tendcf_root=TENDCF_ROOT):
                pass
        assert sys.modules.get("r3_host_untouched") is host_mod
        assert sys.path == saved_path_before
        assert sys.meta_path == saved_meta_before
    finally:
        monkeypatch.undo()
        sys.modules.pop("r3_host_untouched", None)

    # 5. Macroscope 4729020923 + Codex R4 E: PEP 440 wildcard `.*` is ONLY valid after numeric release segments!
    for bad_wild in ("1.2a1.*", "1.2.dev1.*", "1.2.post1.*", "1.1a1.*"):
        with pytest.raises(PluginEnvError, match="invalid PEP 440 wildcard specifier"):
            pe._pep440_spec_matches("1.2a1", "==", bad_wild, context="t")
        with pytest.raises(PluginEnvError, match="invalid PEP 440 wildcard specifier"):
            pe._parse_requires_dist([f"dep=={bad_wild}"], wheel_name="t.whl")
    assert pe._pep440_spec_matches("1.2.0.post1", "==", "1.2.*", context="t")
    assert pe._pep440_spec_matches("1.2a1", "==", "1.2.*", context="t")
    assert not pe._pep440_spec_matches("1.3.0", "==", "1.2.*", context="t")
    assert pe._pep440_spec_matches("1!1.2.5", "==", "1!1.2.*", context="t")

    # 6. Macroscope 4729020869: `tendcf import` with symlinked plugins/keyring returns exit 2 cleanly (no traceback)!
    imp_site = tmp_path / "imp-sym-site"
    (imp_site / "plugins").mkdir(parents=True)
    outside_kr = tmp_path / "outside-kr"
    outside_kr.mkdir()
    (imp_site / "plugins" / "keyring").symlink_to(outside_kr)
    (imp_site / "plugins.toml").write_text('schema_version = 1\n', encoding="utf-8")
    r_imp = _run_cli(
        [
            "import",
            "--importer", "ansible",
            "--source", str(tmp_path),
            "--output-dir", str(tmp_path / "out"),
            "--site-dir", str(imp_site),
        ],
        env={**os.environ, "XDG_STATE_HOME": str(tmp_path / "imp-xdg")},
    )
    assert r_imp.returncode == 2
    assert "Traceback" not in r_imp.stderr

    # 7. Macroscope 4729020875: add-anchor rollback unlink executes while site_plugins_mutation_lock is STILL held!
    lock_site = tmp_path / "r3-anchor-lock-site"
    lock_site.mkdir()
    orig_unlink = Path.unlink
    lock_held_during_unlink: list[bool] = []
    def _spy_unlink(self: Path, *a: Any, **kw: Any) -> None:
        if self.name == "fakekey.asc":
            lock_held_during_unlink.append(bool(pm._held_lock_keys("site")))
        return orig_unlink(self, *a, **kw)
    import tendcf.plugin_cli as pcli
    fake_key = tmp_path / "in.asc"
    fake_key.write_bytes(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----\n")
    monkeypatch.setattr(pcli, "inspect_openpgp_key_bytes", lambda *_a, **_kw: {"fingerprint": "F" * 40, "uids": ["t"]})
    monkeypatch.setattr(pcli, "write_site_plugins_config", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("write boom")))
    monkeypatch.setattr(Path, "unlink", _spy_unlink)
    rc_add_a = cli.main(
        [
            "plugin", "trust", "add-anchor",
            "--site-dir", str(lock_site),
            "--key", str(fake_key),
            "--label", "t",
            "--filename", "fakekey.asc",
        ]
    )
    monkeypatch.undo()
    assert rc_add_a == 1
    assert lock_held_during_unlink == [True]
    assert not (lock_site / "plugins" / "keyring" / "fakekey.asc").exists()


def test_codex_astra_r4_all_5_findings_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Comprehensive regressions for Codex gpt-6.2-astra R4 findings A, B, C, D, and E."""
    import importlib
    import types
    import tendcf.plugin_env as pe
    import tendcf.plugin_manifest as pm
    import tendcf.plugins as pl

    # --- R4 A: Intel macOS AND ARM macOS platform tags match packaging.tags.mac_platforms ---
    monkeypatch.setattr(pe.sys, "platform", "darwin")
    try:
        import packaging.tags
        # Intel macOS 14.0 x86_64
        monkeypatch.setattr(pe.platform, "machine", lambda: "x86_64")
        monkeypatch.setattr(pe.platform, "mac_ver", lambda: ("14.0", ("", "", ""), "x86_64"))
        intel_plats = list(packaging.tags.mac_platforms((14, 0), "x86_64"))
        assert "macosx_10_9_intel" in intel_plats and "macosx_10_9_universal" in intel_plats
        for pt in intel_plats:
            assert pe._is_platform_tag_compatible(pt), f"Intel macOS rejected supported tag {pt}"
        assert not pe._is_platform_tag_compatible("macosx_15_0_x86_64")
        assert not pe._is_platform_tag_compatible("macosx_14_0_arm64")

        # ARM macOS 15.0 arm64
        monkeypatch.setattr(pe.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(pe.platform, "mac_ver", lambda: ("15.0", ("", "", ""), "arm64"))
        arm_plats = list(packaging.tags.mac_platforms((15, 0), "arm64"))
        for pt in arm_plats:
            assert pe._is_platform_tag_compatible(pt), f"ARM macOS rejected supported tag {pt}"
        assert not pe._is_platform_tag_compatible("macosx_10_9_intel")
        assert not pe._is_platform_tag_compatible("macosx_10_15_arm64")
        assert not pe._is_platform_tag_compatible("macosx_16_0_arm64")
    except ImportError:
        pass
    monkeypatch.undo()

    # --- R4 B: Nested PEP 420 namespace package import cleans up without KeyError & restores host state ---
    ns_env = tmp_path / "r4b-ns-env"
    (ns_env / "r4ns" / "subns").mkdir(parents=True)
    (ns_env / "r4ns" / "subns" / "leaf.py").write_text("VAL = 'pep420-ok'\n", encoding="utf-8")
    host_sentinel = types.ModuleType("r4b_host_sentinel")
    host_sentinel.__file__ = str(tmp_path / "r4b_host_sentinel.py")
    sys.modules["r4b_host_sentinel"] = host_sentinel
    saved_path = list(sys.path)
    saved_meta = list(sys.meta_path)
    saved_dwb = sys.dont_write_bytecode
    try:
        with pl.plugin_env_import_context(ns_env, tendcf_root=TENDCF_ROOT, allowed_snapshot_pkgs=frozenset({"r4ns"})):
            leaf_mod = importlib.import_module("r4ns.subns.leaf")
            assert leaf_mod.VAL == "pep420-ok"
            assert "r4ns" in sys.modules and "r4ns.subns" in sys.modules
        assert "r4ns" not in sys.modules
        assert "r4ns.subns" not in sys.modules
        assert "r4ns.subns.leaf" not in sys.modules
        assert sys.modules.get("r4b_host_sentinel") is host_sentinel
        assert sys.path == saved_path
        assert sys.meta_path == saved_meta
        assert sys.dont_write_bytecode == saved_dwb
    finally:
        sys.modules.pop("r4b_host_sentinel", None)
        for k in ("r4ns", "r4ns.subns", "r4ns.subns.leaf"):
            sys.modules.pop(k, None)

    # --- R4 C: Strict two-level lock hierarchy (site -> env) prevents default vs explicit deadlock ---
    # Runtime hierarchy guard refuses acquiring Level-1 site lock while holding Level-2 env lock!
    with pm.plugin_env_mutation_lock(tmp_path / "a-env"):
        with pytest.raises(PluginManifestError, match="lock hierarchy violation"):
            with pm.site_plugins_mutation_lock(tmp_path / "z-site" / "plugins.toml"):
                pass

    # Bounded 2-process concurrency regression where env path sorts lexicographically BEFORE site path!
    from tendcf.workspace import state_dir as ws_state_dir
    a_state = tmp_path / "00-xdg-state"
    z_site = tmp_path / "zz-site"
    z_site.mkdir()
    (z_site / "plugins.toml").write_text("schema_version = 1\n", encoding="utf-8")
    cfg_z = load_site_plugins_config(z_site / "plugins.toml")
    conc_env = {**os.environ, "XDG_STATE_HOME": str(a_state)}
    default_env_z = pe.default_plugin_env_dir(
        ws_state_dir(conc_env), z_site.name, cfg_z.plugin_set_digest(site_root=z_site)
    )
    assert str(default_env_z.resolve(strict=False)) < str((z_site / "plugins.toml").resolve(strict=False))
    p_default = subprocess.Popen(
        [sys.executable, "-m", "tendcf.cli", "plugin", "restage", "--site-dir", str(z_site), "--json"],
        cwd=str(TENDCF_ROOT / "compiler"),
        env=conc_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p_explicit = subprocess.Popen(
        [sys.executable, "-m", "tendcf.cli", "plugin", "restage", "--site-dir", str(z_site), "--plugin-env", str(default_env_z), "--json"],
        cwd=str(TENDCF_ROOT / "compiler"),
        env=conc_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out1, err1 = p_default.communicate(timeout=20)
    out2, err2 = p_explicit.communicate(timeout=20)
    assert p_default.returncode == 0, f"default restage failed: {err1}"
    assert p_explicit.returncode == 0, f"explicit restage failed: {err2}"
    assert json.loads(out1)["staged_plugin_env"] == json.loads(out2)["staged_plugin_env"] == str(default_env_z.resolve(strict=False))

    # --- R4 D: Env ownership binding cannot be stripped via site_root=None; legacy unbound & malformed receipts refused ---
    site_d1 = tmp_path / "r4d-site-1"
    site_d2 = tmp_path / "r4d-site-2"
    site_d1.mkdir()
    site_d2.mkdir()
    cfg_empty = SitePluginsConfig()
    bound_env = tmp_path / "r4d-bound-env"
    stage_plugin_env(bound_env, config=cfg_empty, verified_wheels=[], tendcf_root=TENDCF_ROOT, site_root=site_d1)
    # 1. API call with site_root=None MUST NOT strip ownership from a bound env!
    with pytest.raises(PluginEnvError, match="is bound to a site.*without a matching site_root"):
        stage_plugin_env(bound_env, config=cfg_empty, verified_wheels=[], tendcf_root=TENDCF_ROOT, site_root=None)
    # 2. Malformed site_root_sha256 in receipt MUST be refused!
    rec_path = bound_env / pe.RECEIPT_FILENAME
    bad_rec = json.loads(rec_path.read_text(encoding="utf-8"))
    bad_rec["site_root_sha256"] = "not-a-valid-sha"
    rec_path.write_text(json.dumps(bad_rec) + "\n", encoding="utf-8")
    with pytest.raises(PluginEnvError, match="malformed site_root_sha256"):
        stage_plugin_env(bound_env, config=cfg_empty, verified_wheels=[], tendcf_root=TENDCF_ROOT, site_root=site_d1)
    with pytest.raises(PluginEnvError, match="malformed site_root_sha256"):
        discover_env_entry_points(bound_env, config=cfg_empty, tendcf_root=TENDCF_ROOT, site_root=site_d1)
    # 3. Legacy unbound receipt (missing site_root_sha256) MUST NOT be implicitly claimed by another site!
    legacy_env = tmp_path / "r4d-legacy-unbound-env"
    stage_plugin_env(legacy_env, config=cfg_empty, verified_wheels=[], tendcf_root=TENDCF_ROOT, site_root=None)
    marker_file = legacy_env / pe.RECEIPT_FILENAME
    assert "site_root_sha256" not in json.loads(marker_file.read_text(encoding="utf-8"))
    with pytest.raises(PluginEnvError, match="legacy unbound receipt"):
        stage_plugin_env(legacy_env, config=cfg_empty, verified_wheels=[], tendcf_root=TENDCF_ROOT, site_root=site_d2)
    # Even when the legacy receipt matches site_d2's exact digest, discovery refuses unbound legacy receipt!
    legacy_rec = json.loads(marker_file.read_text(encoding="utf-8"))
    legacy_rec["plugin_set_digest"] = cfg_empty.plugin_set_digest(site_root=site_d2)
    marker_file.write_text(json.dumps(legacy_rec) + "\n", encoding="utf-8")
    with pytest.raises(PluginEnvError, match="unbound legacy receipt"):
        discover_env_entry_points(legacy_env, config=cfg_empty, tendcf_root=TENDCF_ROOT, site_root=site_d2)
    # Explicit migration via claim_unbound_env=True binds it cleanly!
    stage_plugin_env(
        legacy_env, config=cfg_empty, verified_wheels=[], tendcf_root=TENDCF_ROOT, site_root=site_d2, claim_unbound_env=True
    )
    assert json.loads(marker_file.read_text(encoding="utf-8"))["site_root_sha256"] == pe._site_root_binding_sha256(site_d2)
