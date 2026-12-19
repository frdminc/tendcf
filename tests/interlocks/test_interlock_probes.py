"""Pure-stdlib unit tests (`python3 -I -S -W error`) for Stage 11-12 interlock probes.

Covers `tools/interlock_probes.py` (§7 bundle-scoped refusal & unsilenceable reporting,
Paper 3 `DIaC + ProTI` anti-`when_context` structural red lines, and all five typed
read-only defer-only probes).
"""

from __future__ import annotations

import datetime
import errno
import hashlib
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parents[2]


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


PROBES = _load("_tendcf_test_interlock_probes", REPO / "tools" / "interlock_probes.py")
SIGNER = _load("_tendcf_test_interlock_ed25519", REPO / "tests" / "approval" / "_ed25519_test_signer.py")

NOW = datetime.datetime(2026, 12, 18, 12, 0, 0, tzinfo=datetime.timezone.utc)
VALID_DIGEST = "sha256:" + ("a" * 64)
OTHER_DIGEST = "sha256:" + ("b" * 64)


def _mk_peer_key(seed_byte: int) -> tuple[bytes, str]:
    seed = bytes([seed_byte] * 32)
    pub = SIGNER.public_key_from_seed(seed)
    return seed, "ed25519:" + pub.hex()


def _sign_attestation(
    seed: bytes,
    keyid: str,
    *,
    peer_id: str = "peer-alpha",
    role: str = "file-export",
    release_digest: str = VALID_DIGEST,
    issued_utc: str = "2026-12-18T11:55:00Z",
    expires_utc: str = "2026-12-18T12:30:00Z",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    unsigned: dict[str, Any] = {
        "schema_version": 1,
        "kind": "peer-apply-attestation",
        "peer_id": peer_id,
        "role": role,
        "release_digest": release_digest,
        "issued_utc": issued_utc,
        "expires_utc": expires_utc,
        "keyid": keyid,
    }
    if extra:
        unsigned.update(extra)
    payload = PROBES.peer_attestation_signing_payload(unsigned)
    sig_hex = SIGNER.sign(seed, payload).hex()
    signed = dict(unsigned)
    signed["signature"] = "ed25519-sig:" + sig_hex
    return signed


def _canonical_tempdir(testcase: unittest.TestCase) -> Path:
    td = tempfile.TemporaryDirectory(prefix="tendcf-ip-")
    testcase.addCleanup(td.cleanup)
    return Path(td.name).resolve()


class TestSpecValidationAndRedLines(unittest.TestCase):
    """Paper 3 anti-`when_context`, §7 unsilenceable refusal, and strict spec bounds."""

    def _base_spec(self, probe: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "bundle": "vpn-lockdown",
            "blocks": "enclosing-bundle",
            "report": True,
            "probes": [
                probe
                if probe is not None
                else {
                    "id": "vpn-token",
                    "kind": "file-exists",
                    "path": "/var/run/vpn-ready",
                }
            ],
        }

    def test_anti_when_context_forbidden_keys_refused_at_top_level(self) -> None:
        for key in (
            "when_context",
            "select_variant",
            "branch",
            "alt_goal",
            "override_goal",
            "remediate",
            "on_fail_exec",
            "fallback_config",
            "context_table",
        ):
            with self.subTest(forbidden_key=key):
                doc = self._base_spec()
                doc[key] = {"mode": "alt"}
                with self.assertRaises(PROBES.ForbiddenVariantSelectionError) as ctx:
                    PROBES.parse_bundle_spec(doc)
                self.assertEqual(ctx.exception.reason_code, "forbidden_variant_selection_key")
                self.assertEqual(ctx.exception.forbidden_key, key)

    def test_anti_when_context_forbidden_keys_refused_inside_probe_and_nested(self) -> None:
        for key in (
            "when_context",
            "select_variant",
            "branch",
            "alt_goal",
            "override_goal",
            "remediate",
            "on_fail_exec",
        ):
            with self.subTest(probe_key=key):
                doc = self._base_spec(
                    {
                        "id": "p1",
                        "kind": "file-exists",
                        "path": "/tmp/a",
                        key: "something",
                    }
                )
                with self.assertRaises(PROBES.ForbiddenVariantSelectionError):
                    PROBES.parse_bundle_spec(doc)

        # Nested inside an arbitrary dict value is also caught structurally.
        nested_doc = self._base_spec(
            {
                "id": "p1",
                "kind": "file-exists",
                "path": "/tmp/a",
                "extra_box": {"nested": [{"when_context": "coffee-shop"}]},
            }
        )
        with self.assertRaises(PROBES.ForbiddenVariantSelectionError):
            PROBES.parse_bundle_spec(nested_doc)

    def test_blast_radius_narrowing_and_report_silencing_refused(self) -> None:
        for bad_blocks in ("self", "none", "single-entry", "", True, None):
            with self.subTest(blocks=bad_blocks):
                doc = self._base_spec()
                doc["blocks"] = bad_blocks
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.parse_bundle_spec(doc)
                self.assertEqual(ctx.exception.reason_code, "blast_radius_narrowing_refused")

        for bad_report in (False, 0, 1, "true", None):
            with self.subTest(report=bad_report):
                doc = self._base_spec()
                doc["report"] = bad_report
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.parse_bundle_spec(doc)
                self.assertEqual(ctx.exception.reason_code, "report_silencing_refused")

        # Also refused on individual probes.
        doc = self._base_spec(
            {
                "id": "p1",
                "kind": "file-exists",
                "path": "/tmp/x",
                "blocks": "self",
            }
        )
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(doc)
        self.assertEqual(ctx.exception.reason_code, "blast_radius_narrowing_refused")

        doc2 = self._base_spec(
            {
                "id": "p1",
                "kind": "file-exists",
                "path": "/tmp/x",
                "report": False,
            }
        )
        with self.assertRaises(PROBES.InterlockSpecError) as ctx2:
            PROBES.parse_bundle_spec(doc2)
        self.assertEqual(ctx2.exception.reason_code, "report_silencing_refused")

    def test_duplicate_json_keys_and_non_finite_constants_rejected(self) -> None:
        dup_raw = (
            b'{"bundle":"demo","bundle":"demo","probes":[{"id":"p1","kind":"file-exists","path":"/tmp/x"}]}'
        )
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec_bytes(dup_raw)
        self.assertEqual(ctx.exception.reason_code, "duplicate_json_key")

        nan_raw = (
            b'{"bundle":"demo","probes":[{"id":"p1","kind":"tcp-loopback-listening",'
            b'"host":"127.0.0.1","port":8080,"timeout_seconds":NaN}]}'
        )
        with self.assertRaises(PROBES.InterlockSpecError) as ctx2:
            PROBES.parse_bundle_spec_bytes(nan_raw)
        self.assertEqual(ctx2.exception.reason_code, "invalid_json_constant")

    def test_unknown_kind_unknown_field_types_and_bounds(self) -> None:
        # Unknown probe kind
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(
                self._base_spec({"id": "p1", "kind": "http-get", "url": "http://127.0.0.1"})
            )
        self.assertEqual(ctx.exception.reason_code, "unknown_probe_kind")

        # Unknown field in probe
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(
                self._base_spec({"id": "p1", "kind": "file-exists", "path": "/tmp/a", "bogus": 1})
            )
        self.assertEqual(ctx.exception.reason_code, "unknown_field")

        # Bool is not int
        for bad_port in (True, False, 0, 65536, "8080"):
            with self.subTest(port=bad_port):
                with self.assertRaises(PROBES.InterlockSpecError):
                    PROBES.parse_bundle_spec(
                        self._base_spec(
                            {
                                "id": "p1",
                                "kind": "tcp-loopback-listening",
                                "host": "127.0.0.1",
                                "port": bad_port,
                            }
                        )
                    )

        # Non-boolean no_follow
        with self.assertRaises(PROBES.InterlockSpecError):
            PROBES.parse_bundle_spec(
                self._base_spec({"id": "p1", "kind": "file-exists", "path": "/tmp/a", "no_follow": 1})
            )

        # Out-of-range timeouts
        for bad_timeout in (0, -0.5, 10.1, 3600, True, float("inf")):
            with self.subTest(timeout=bad_timeout):
                with self.assertRaises(PROBES.InterlockSpecError):
                    PROBES.parse_bundle_spec(
                        self._base_spec(
                            {
                                "id": "p1",
                                "kind": "tcp-loopback-listening",
                                "host": "127.0.0.1",
                                "port": 8080,
                                "timeout_seconds": bad_timeout,
                            }
                        )
                    )

        # Empty probes and > MAX_PROBES
        empty_doc = self._base_spec()
        empty_doc["probes"] = []
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(empty_doc)
        self.assertEqual(ctx.exception.reason_code, "probe_count_out_of_range")

        too_many = self._base_spec()
        too_many["probes"] = [
            {"id": f"probe-{i}", "kind": "file-exists", "path": f"/tmp/f{i}"}
            for i in range(PROBES.MAX_PROBES + 1)
        ]
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(too_many)
        self.assertEqual(ctx.exception.reason_code, "probe_count_out_of_range")

        # Duplicate probe IDs
        dup_ids = self._base_spec()
        dup_ids["probes"] = [
            {"id": "same-id", "kind": "file-exists", "path": "/tmp/a"},
            {"id": "same-id", "kind": "file-exists", "path": "/tmp/b"},
        ]
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(dup_ids)
        self.assertEqual(ctx.exception.reason_code, "duplicate_probe_id")

    def test_non_loopback_tcp_hosts_structurally_refused(self) -> None:
        for bad_host in (
            "8.8.8.8",
            "example.com",
            "0.0.0.0",
            "::",
            "localhost",
            "127.0.0.2",
            "::ffff:127.0.0.1",
            "192.168.1.1",
            "",
        ):
            with self.subTest(host=bad_host):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.parse_bundle_spec(
                        self._base_spec(
                            {
                                "id": "net-check",
                                "kind": "tcp-loopback-listening",
                                "host": bad_host,
                                "port": 443,
                            }
                        )
                    )
                self.assertEqual(ctx.exception.reason_code, "non_loopback_host_refused")

    def test_command_exit_shell_string_and_shell_interpreters_refused(self) -> None:
        # String argv instead of list
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(
                self._base_spec({"id": "c1", "kind": "command-exit", "argv": "/usr/bin/true"})
            )
        self.assertEqual(ctx.exception.reason_code, "invalid_argv")

        # Relative executable path
        with self.assertRaises(PROBES.InterlockSpecError):
            PROBES.parse_bundle_spec(
                self._base_spec({"id": "c1", "kind": "command-exit", "argv": ["true"]})
            )

        # Shell interpreters refused in both spec and CommandAllowlist
        for sh in ("/bin/sh", "/usr/bin/bash", "/bin/zsh", "/usr/bin/dash"):
            with self.subTest(shell=sh):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.parse_bundle_spec(
                        self._base_spec({"id": "c1", "kind": "command-exit", "argv": [sh, "-c", "true"]})
                    )
                self.assertEqual(ctx.exception.reason_code, "shell_interpreter_refused")

                with self.assertRaises(PROBES.InterlockSpecError) as ctx2:
                    PROBES.CommandAllowlist.from_paths([sh])
                self.assertEqual(ctx2.exception.reason_code, "shell_interpreter_refused")


class TestFileExistsProbe(unittest.TestCase):
    def test_positive_empty_non_empty_and_sha256(self) -> None:
        root = _canonical_tempdir(self)
        target = root / "ready.flag"
        payload = b"ready-token-v1\n"
        target.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()

        # Basic existence + non_empty + exact sha256 match
        probe = PROBES.FileExistsProbe(
            id="f1",
            path=str(target),
            no_follow=True,
            non_empty=True,
            sha256=digest,
        )
        res = PROBES.evaluate_probe(probe)
        self.assertEqual(res.verdict, "satisfied")
        self.assertEqual(res.reason_code, "ok")

        # Empty file defers when non_empty=True, satisfies when non_empty=False
        empty = root / "empty.flag"
        empty.write_bytes(b"")
        res_empty_defer = PROBES.evaluate_probe(
            PROBES.FileExistsProbe(id="f2", path=str(empty), non_empty=True)
        )
        self.assertEqual(res_empty_defer.verdict, "defer")
        self.assertEqual(res_empty_defer.reason_code, "file_empty")

        res_empty_ok = PROBES.evaluate_probe(
            PROBES.FileExistsProbe(id="f3", path=str(empty), non_empty=False)
        )
        self.assertEqual(res_empty_ok.verdict, "satisfied")

        # Digest mismatch -> defer
        res_mismatch = PROBES.evaluate_probe(
            PROBES.FileExistsProbe(id="f4", path=str(target), sha256="0" * 64)
        )
        self.assertEqual(res_mismatch.verdict, "defer")
        self.assertEqual(res_mismatch.reason_code, "file_digest_mismatch")

    def test_missing_file_defers_and_special_files_or_symlinks_are_inconclusive(self) -> None:
        root = _canonical_tempdir(self)
        missing = root / "does-not-exist"
        res_missing = PROBES.evaluate_probe(PROBES.FileExistsProbe(id="f-miss", path=str(missing)))
        self.assertEqual(res_missing.verdict, "defer")
        self.assertEqual(res_missing.reason_code, "file_not_found")

        # Directory -> inconclusive
        subdir = root / "adir"
        subdir.mkdir()
        res_dir = PROBES.evaluate_probe(PROBES.FileExistsProbe(id="f-dir", path=str(subdir)))
        self.assertEqual(res_dir.verdict, "inconclusive")
        self.assertEqual(res_dir.reason_code, "not_regular_file")

        # FIFO -> inconclusive (must never block!)
        fifo = root / "a.fifo"
        os.mkfifo(fifo)
        res_fifo = PROBES.evaluate_probe(PROBES.FileExistsProbe(id="f-fifo", path=str(fifo)))
        self.assertEqual(res_fifo.verdict, "inconclusive")
        self.assertEqual(res_fifo.reason_code, "not_regular_file")

        # Leaf symlink refused when no_follow=True, allowed when no_follow=False
        real_file = root / "real.txt"
        real_file.write_bytes(b"ok")
        leaf_link = root / "link.txt"
        leaf_link.symlink_to(real_file)

        res_sym_nf = PROBES.evaluate_probe(
            PROBES.FileExistsProbe(id="f-sym", path=str(leaf_link), no_follow=True)
        )
        self.assertEqual(res_sym_nf.verdict, "inconclusive")
        self.assertEqual(res_sym_nf.reason_code, "symlink_traversal_refused")

        res_sym_follow = PROBES.evaluate_probe(
            PROBES.FileExistsProbe(id="f-sym2", path=str(leaf_link), no_follow=False)
        )
        self.assertEqual(res_sym_follow.verdict, "satisfied")

        # Parent directory symlink traversal refused when no_follow=True
        real_dir = root / "realdir"
        real_dir.mkdir()
        (real_dir / "inner.txt").write_bytes(b"ok")
        sym_dir = root / "symdir"
        sym_dir.symlink_to(real_dir)
        res_parent_sym = PROBES.evaluate_probe(
            PROBES.FileExistsProbe(id="f-psym", path=str(sym_dir / "inner.txt"), no_follow=True)
        )
        self.assertEqual(res_parent_sym.verdict, "inconclusive")
        self.assertEqual(res_parent_sym.reason_code, "symlink_traversal_refused")

        # File larger than max_bytes when hashing -> inconclusive
        big = root / "big.bin"
        big.write_bytes(b"x" * 128)
        res_big = PROBES.evaluate_probe(
            PROBES.FileExistsProbe(
                id="f-big",
                path=str(big),
                sha256=hashlib.sha256(b"x" * 128).hexdigest(),
                max_bytes=64,
            )
        )
        self.assertEqual(res_big.verdict, "inconclusive")
        self.assertEqual(res_big.reason_code, "file_too_large")


class TestUnixSocketListeningProbe(unittest.TestCase):
    def test_live_ephemeral_unix_socket_writes_zero_bytes(self) -> None:
        root = _canonical_tempdir(self)
        sock_path = root / "daemon.sock"
        received: list[bytes] = []
        ready = threading.Event()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(4)
        srv.settimeout(2.0)
        self.addCleanup(srv.close)

        def _accept_once() -> None:
            ready.set()
            try:
                conn, _ = srv.accept()
                try:
                    conn.settimeout(1.0)
                    received.append(conn.recv(64))
                finally:
                    conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_accept_once, daemon=True)
        t.start()
        ready.wait(timeout=2.0)

        res = PROBES.evaluate_probe(
            PROBES.UnixSocketListeningProbe(id="u1", path=str(sock_path), timeout_seconds=1.0)
        )
        t.join(timeout=2.0)
        self.assertEqual(res.verdict, "satisfied")
        self.assertEqual(res.reason_code, "ok")
        self.assertEqual(received, [b""])

    def test_missing_stale_regular_file_symlink_and_timeout(self) -> None:
        root = _canonical_tempdir(self)

        # Missing socket -> defer
        res_miss = PROBES.evaluate_probe(
            PROBES.UnixSocketListeningProbe(id="u-miss", path=str(root / "absent.sock"))
        )
        self.assertEqual(res_miss.verdict, "defer")
        self.assertEqual(res_miss.reason_code, "socket_not_found")

        # Stale bound socket after close -> defer (ECONNREFUSED)
        stale_path = root / "stale.sock"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(stale_path))
        s.close()
        res_stale = PROBES.evaluate_probe(
            PROBES.UnixSocketListeningProbe(id="u-stale", path=str(stale_path))
        )
        self.assertEqual(res_stale.verdict, "defer")
        self.assertEqual(res_stale.reason_code, "socket_not_listening")

        # Regular file at socket path -> inconclusive
        reg = root / "not-a-sock"
        reg.write_bytes(b"hello")
        res_reg = PROBES.evaluate_probe(
            PROBES.UnixSocketListeningProbe(id="u-reg", path=str(reg))
        )
        self.assertEqual(res_reg.verdict, "inconclusive")
        self.assertEqual(res_reg.reason_code, "not_unix_socket")

        # Symlink to socket with no_follow=True -> inconclusive
        sym = root / "sym.sock"
        sym.symlink_to(stale_path)
        res_sym = PROBES.evaluate_probe(
            PROBES.UnixSocketListeningProbe(id="u-sym", path=str(sym), no_follow=True)
        )
        self.assertEqual(res_sym.verdict, "inconclusive")
        self.assertEqual(res_sym.reason_code, "symlink_traversal_refused")

        # Deterministic timeout -> inconclusive
        fake_sock = mock.MagicMock()
        fake_sock.connect_ex.return_value = errno.EINPROGRESS
        fake_selector = mock.MagicMock()
        fake_selector.__enter__.return_value = fake_selector
        fake_selector.select.return_value = []
        with (
            mock.patch.object(PROBES.socket, "socket", return_value=fake_sock),
            mock.patch.object(PROBES.selectors, "DefaultSelector", return_value=fake_selector),
        ):
            res_to = PROBES.evaluate_probe(
                PROBES.UnixSocketListeningProbe(id="u-to", path=str(stale_path), timeout_seconds=0.1)
            )
        self.assertEqual(res_to.verdict, "inconclusive")
        self.assertEqual(res_to.reason_code, "socket_timeout")


class TestTcpLoopbackListeningProbe(unittest.TestCase):
    def test_ipv4_loopback_listening_and_closed_port_and_timeout(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        self.addCleanup(srv.close)

        res_ok = PROBES.evaluate_probe(
            PROBES.TcpLoopbackListeningProbe(id="t1", host="127.0.0.1", port=port, timeout_seconds=1.0)
        )
        self.assertEqual(res_ok.verdict, "satisfied")
        self.assertEqual(res_ok.reason_code, "ok")

        # Close server -> port is no longer listening -> defer
        srv.close()
        res_closed = PROBES.evaluate_probe(
            PROBES.TcpLoopbackListeningProbe(id="t2", host="127.0.0.1", port=port, timeout_seconds=1.0)
        )
        self.assertEqual(res_closed.verdict, "defer")
        self.assertEqual(res_closed.reason_code, "tcp_port_not_listening")

        # Deterministic timeout -> inconclusive
        fake_sock = mock.MagicMock()
        fake_sock.connect_ex.return_value = errno.EINPROGRESS
        fake_selector = mock.MagicMock()
        fake_selector.__enter__.return_value = fake_selector
        fake_selector.select.return_value = []
        with (
            mock.patch.object(PROBES.socket, "socket", return_value=fake_sock),
            mock.patch.object(PROBES.selectors, "DefaultSelector", return_value=fake_selector),
        ):
            res_to = PROBES.evaluate_probe(
                PROBES.TcpLoopbackListeningProbe(id="t3", host="127.0.0.1", port=port, timeout_seconds=0.1)
            )
        self.assertEqual(res_to.verdict, "inconclusive")
        self.assertEqual(res_to.reason_code, "tcp_connect_timeout")

    def test_high_fd_tcp_probe_supports_descriptors_above_fd_setsize(self) -> None:
        import fcntl
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard <= 1050:
            self.skipTest(f"RLIMIT_NOFILE hard limit ({hard}) too low for >1024 fd test")
        if soft != resource.RLIM_INFINITY and soft <= 1050:
            target_soft = 2048 if hard == resource.RLIM_INFINITY else min(hard, 2048)
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target_soft, hard))
            except (OSError, ValueError) as exc:
                self.skipTest(f"unable to raise RLIMIT_NOFILE soft limit: {exc}")
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        self.addCleanup(srv.close)

        orig_socket = socket.socket
        observed_fds: list[int] = []

        def _high_fd_socket(family: int = -1, sock_type: int = -1, proto: int = -1, fileno: int | None = None) -> socket.socket:
            if fileno is not None:
                return orig_socket(family, sock_type, proto, fileno)
            low = orig_socket(family, sock_type, proto)
            try:
                high_fd = fcntl.fcntl(low.fileno(), fcntl.F_DUPFD_CLOEXEC, 1024)
            except BaseException:
                low.close()
                raise
            orig_fd = low.detach()
            os.close(orig_fd)
            high_sock = orig_socket(fileno=high_fd)
            observed_fds.append(high_sock.fileno())
            return high_sock

        spec = PROBES.BundleInterlockSpec(
            bundle="high-fd-bundle",
            probes=(
                PROBES.TcpLoopbackListeningProbe(
                    id="tcp-high-fd",
                    host="127.0.0.1",
                    port=port,
                    timeout_seconds=1.0,
                ),
            ),
        )
        with mock.patch.object(PROBES.socket, "socket", side_effect=_high_fd_socket):
            report_ok = PROBES.evaluate_bundle(spec)
        self.assertEqual(len(observed_fds), 1)
        self.assertGreaterEqual(observed_fds[0], 1024)
        self.assertEqual(report_ok.action, "proceed")
        self.assertEqual(report_ok.probes[0].verdict, "satisfied")
        self.assertEqual(report_ok.probes[0].reason_code, "ok")

        # Also verify closed port with a high-numbered fd returns defer cleanly (no ValueError)
        srv.close()
        with mock.patch.object(PROBES.socket, "socket", side_effect=_high_fd_socket):
            report_closed = PROBES.evaluate_bundle(spec)
        self.assertEqual(len(observed_fds), 2)
        self.assertGreaterEqual(observed_fds[1], 1024)
        self.assertEqual(report_closed.action, "defer")
        self.assertEqual(report_closed.probes[0].verdict, "defer")
        self.assertEqual(report_closed.probes[0].reason_code, "tcp_port_not_listening")

    def test_ipv6_loopback_spec_and_optional_listener(self) -> None:
        spec = PROBES.parse_bundle_spec(
            {
                "bundle": "v6-demo",
                "probes": [
                    {
                        "id": "v6-loop",
                        "kind": "tcp-loopback-listening",
                        "host": "::1",
                        "port": 12345,
                    }
                ],
            }
        )
        self.assertEqual(spec.probes[0].host, "::1")

        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("::1", 0))
        except OSError:
            srv.close()
            self.skipTest("IPv6 loopback ::1 unavailable in this environment")
        port = srv.getsockname()[1]
        srv.listen(4)
        self.addCleanup(srv.close)

        res = PROBES.evaluate_probe(
            PROBES.TcpLoopbackListeningProbe(id="t-v6", host="::1", port=port, timeout_seconds=1.0)
        )
        self.assertEqual(res.verdict, "satisfied")


class TestCommandExitProbe(unittest.TestCase):
    def _write_helper_script(self, root: Path, name: str, body: str) -> Path:
        p = root / name
        p.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
        os.chmod(p, stat.S_IRWXU)
        return p

    def test_empty_allowlist_fails_closed_without_executing(self) -> None:
        root = _canonical_tempdir(self)
        marker = root / "should-not-exist"
        script = self._write_helper_script(
            root,
            "touch-probe",
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n",
        )
        probe = PROBES.CommandExitProbe(id="cmd-denied", argv=(str(script),))
        res = PROBES.evaluate_probe(probe)  # default EMPTY_COMMAND_ALLOWLIST
        self.assertEqual(res.verdict, "inconclusive")
        self.assertEqual(res.reason_code, "command_not_allowlisted")
        self.assertFalse(marker.exists(), "unallowlisted command must never execute")

    def test_allowlisted_pass_fail_timeout_clean_env_and_l6_opacity(self) -> None:
        root = _canonical_tempdir(self)
        leak_sentinel = "SENSITIVE_DIAGNOSTIC_MARKER_XYZ_999"

        ok_script = self._write_helper_script(
            root,
            "probe-ok",
            "import os, sys\n"
            f"sys.stdout.write({leak_sentinel!r} + '\\n')\n"
            f"sys.stderr.write({leak_sentinel!r} + '\\n')\n"
            "assert 'TENDCF_CALLER_SECRET_ENV' not in os.environ\n"
            "sys.exit(0)\n",
        )
        fail_script = self._write_helper_script(
            root,
            "probe-fail",
            "import sys\n"
            f"sys.stdout.write({leak_sentinel!r} + '\\n')\n"
            f"sys.stderr.write({leak_sentinel!r} + '\\n')\n"
            "sys.exit(7)\n",
        )
        slow_script = self._write_helper_script(
            root,
            "probe-slow",
            "import time\ntime.sleep(5)\n",
        )

        allowlist = PROBES.CommandAllowlist.from_paths([str(ok_script), str(fail_script), str(slow_script)])

        with mock.patch.dict(os.environ, {"TENDCF_CALLER_SECRET_ENV": "must-not-inherit"}):
            res_ok = PROBES.evaluate_probe(
                PROBES.CommandExitProbe(id="c-ok", argv=(str(ok_script),), expected_exit_code=0),
                command_allowlist=allowlist,
            )
            self.assertEqual(res_ok.verdict, "satisfied")
            self.assertEqual(res_ok.reason_code, "ok")
            self.assertEqual(res_ok.detail, {"exit_code": 0, "expected_exit_code": 0})
            self.assertNotIn(leak_sentinel, json.dumps(res_ok.to_dict()))

            res_fail = PROBES.evaluate_probe(
                PROBES.CommandExitProbe(id="c-fail", argv=(str(fail_script),), expected_exit_code=0),
                command_allowlist=allowlist,
            )
            self.assertEqual(res_fail.verdict, "defer")
            self.assertEqual(res_fail.reason_code, "command_exit_mismatch")
            self.assertEqual(res_fail.detail, {"exit_code": 7, "expected_exit_code": 0})
            self.assertNotIn(leak_sentinel, json.dumps(res_fail.to_dict()))

            res_custom = PROBES.evaluate_probe(
                PROBES.CommandExitProbe(id="c-exp7", argv=(str(fail_script),), expected_exit_code=7),
                command_allowlist=allowlist,
            )
            self.assertEqual(res_custom.verdict, "satisfied")

            res_timeout = PROBES.evaluate_probe(
                PROBES.CommandExitProbe(id="c-slow", argv=(str(slow_script),), timeout_seconds=0.15),
                command_allowlist=allowlist,
            )
            self.assertEqual(res_timeout.verdict, "inconclusive")
            self.assertEqual(res_timeout.reason_code, "command_timeout")

        # Basename match alone with different path MUST fail closed!
        spoof_dir = root / "spoof"
        spoof_dir.mkdir()
        spoof_script = self._write_helper_script(spoof_dir, "probe-ok", "import sys; sys.exit(0)")
        res_spoof = PROBES.evaluate_probe(
            PROBES.CommandExitProbe(id="c-spoof", argv=(str(spoof_script),)),
            command_allowlist=allowlist,
        )
        self.assertEqual(res_spoof.verdict, "inconclusive")
        self.assertEqual(res_spoof.reason_code, "command_not_allowlisted")


class TestSignedPeerAttestationProbe(unittest.TestCase):
    def setUp(self) -> None:
        self.root = _canonical_tempdir(self)
        self.seed_a, self.kid_a = _mk_peer_key(0x11)
        self.seed_b, self.kid_b = _mk_peer_key(0x22)
        self.keyring = PROBES.PeerTrustKeyring(
            peers={
                "peer-alpha": PROBES.TrustedPeer(
                    peer_id="peer-alpha",
                    keyids=frozenset({self.kid_a}),
                    allowed_roles=frozenset({"file-export"}),
                )
            }
        )

    def _write_att(self, name: str, doc: dict[str, Any]) -> Path:
        p = self.root / name
        p.write_bytes(json.dumps(doc, sort_keys=True).encode("utf-8"))
        return p

    def test_valid_signed_peer_attestation_satisfies(self) -> None:
        att_path = self._write_att("att.json", _sign_attestation(self.seed_a, self.kid_a))
        probe = PROBES.SignedPeerAttestationProbe(
            id="peer-ready",
            path=str(att_path),
            peer_id="peer-alpha",
            role="file-export",
            release_digest=VALID_DIGEST,
        )
        res = PROBES.evaluate_probe(probe, peer_keyring=self.keyring, now_utc=NOW)
        self.assertEqual(res.verdict, "satisfied")
        self.assertEqual(res.reason_code, "ok")

    def test_missing_mismatch_and_expired_defer(self) -> None:
        # Missing file -> defer
        res_miss = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-miss",
                path=str(self.root / "missing.json"),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_miss.verdict, "defer")
        self.assertEqual(res_miss.reason_code, "attestation_not_found")

        # Older release_digest -> defer
        old_rel = self._write_att(
            "old-rel.json",
            _sign_attestation(self.seed_a, self.kid_a, release_digest=OTHER_DIGEST),
        )
        res_rel = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-rel",
                path=str(old_rel),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_rel.verdict, "defer")
        self.assertEqual(res_rel.reason_code, "attestation_release_mismatch")

        # Expired (exact boundary expires_utc == now_utc also expires because strict >) -> defer
        exp_eq = self._write_att(
            "exp-eq.json",
            _sign_attestation(self.seed_a, self.kid_a, expires_utc="2026-12-18T12:00:00Z"),
        )
        res_exp = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-exp",
                path=str(exp_eq),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_exp.verdict, "defer")
        self.assertEqual(res_exp.reason_code, "attestation_expired")

    def test_untrusted_tampered_future_malformed_and_symlink_are_inconclusive(self) -> None:
        att_path = self._write_att("valid.json", _sign_attestation(self.seed_a, self.kid_a))
        base_probe = PROBES.SignedPeerAttestationProbe(
            id="p1",
            path=str(att_path),
            peer_id="peer-alpha",
            role="file-export",
            release_digest=VALID_DIGEST,
        )

        # Default empty keyring -> fail closed (inconclusive)
        res_empty = PROBES.evaluate_probe(base_probe, now_utc=NOW)
        self.assertEqual(res_empty.verdict, "inconclusive")
        self.assertEqual(res_empty.reason_code, "untrusted_peer")

        # Role not authorized for peer in keyring -> inconclusive
        res_unauth_role = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-role",
                path=str(att_path),
                peer_id="peer-alpha",
                role="root-ca",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_unauth_role.verdict, "inconclusive")
        self.assertEqual(res_unauth_role.reason_code, "peer_role_not_authorized")

        # Signed by untrusted key B -> inconclusive
        wrong_key_path = self._write_att("wrong-key.json", _sign_attestation(self.seed_b, self.kid_b))
        res_wk = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-wk",
                path=str(wrong_key_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_wk.verdict, "inconclusive")
        self.assertEqual(res_wk.reason_code, "attestation_untrusted_key")

        # Tampered payload after signing -> inconclusive
        tampered = _sign_attestation(self.seed_a, self.kid_a)
        tampered["release_digest"] = OTHER_DIGEST
        tampered_path = self._write_att("tampered.json", tampered)
        res_tamper = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-tamper",
                path=str(tampered_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=OTHER_DIGEST,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_tamper.verdict, "inconclusive")
        self.assertEqual(res_tamper.reason_code, "attestation_invalid_signature")

        # Future-dated issued_utc -> inconclusive
        future_path = self._write_att(
            "future.json",
            _sign_attestation(
                self.seed_a,
                self.kid_a,
                issued_utc="2026-12-18T12:05:00Z",
                expires_utc="2026-12-18T12:30:00Z",
            ),
        )
        res_future = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-fut",
                path=str(future_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_future.verdict, "inconclusive")
        self.assertEqual(res_future.reason_code, "attestation_future_issued")

        # Symlink attestation with no_follow=True -> inconclusive
        sym_att = self.root / "sym-att.json"
        sym_att.symlink_to(att_path)
        res_sym = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-sym",
                path=str(sym_att),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
                no_follow=True,
            ),
            peer_keyring=self.keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_sym.verdict, "inconclusive")
        self.assertEqual(res_sym.reason_code, "symlink_traversal_refused")

        # Small-order Ed25519 neutral point keyid refused in keyring construction
        neutral_keyid = "ed25519:" + ("01" + "00" * 31)
        with self.assertRaises(PROBES.InterlockSpecError):
            PROBES.TrustedPeer(
                peer_id="bad-peer",
                keyids=frozenset({neutral_keyid}),
                allowed_roles=frozenset({"file-export"}),
            )


class TestBundleAggregationAndCLI(unittest.TestCase):
    def test_bundle_wide_unsilenceable_reporting_when_subset_defers_or_inconclusive(self) -> None:
        root = _canonical_tempdir(self)
        ready_file = root / "ready.txt"
        ready_file.write_bytes(b"ok")
        seed, kid = _mk_peer_key(0x33)
        att_file = root / "att.json"
        att_file.write_bytes(json.dumps(_sign_attestation(seed, kid)).encode("utf-8"))
        keyring = PROBES.PeerTrustKeyring(
            peers={
                "peer-alpha": PROBES.TrustedPeer(
                    peer_id="peer-alpha",
                    keyids=frozenset({kid}),
                    allowed_roles=frozenset({"file-export"}),
                )
            }
        )

        # Open ephemeral loopback TCP listener
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        self.addCleanup(srv.close)

        spec = PROBES.parse_bundle_spec(
            {
                "bundle": "vpn-lockdown",
                "probes": [
                    {"id": "p1-file-ok", "kind": "file-exists", "path": str(ready_file), "non_empty": True},
                    {"id": "p2-file-missing", "kind": "file-exists", "path": str(root / "missing")},
                    {"id": "p3-tcp-ok", "kind": "tcp-loopback-listening", "host": "127.0.0.1", "port": port},
                    {"id": "p4-cmd-unallowlisted", "kind": "command-exit", "argv": ["/usr/bin/true"]},
                    {
                        "id": "p5-peer-ok",
                        "kind": "signed-peer-attestation",
                        "path": str(att_file),
                        "peer_id": "peer-alpha",
                        "role": "file-export",
                        "release_digest": VALID_DIGEST,
                    },
                ],
            }
        )

        report = PROBES.evaluate_bundle(spec, peer_keyring=keyring, now_utc=NOW)
        as_dict = report.to_dict()
        self.assertEqual(as_dict["action"], "defer")
        self.assertEqual(as_dict["blocks"], "enclosing-bundle")
        self.assertIs(as_dict["report"], True)
        self.assertEqual(as_dict["probe_count"], 5)
        self.assertEqual(as_dict["satisfied_count"], 3)
        self.assertEqual(as_dict["defer_count"], 1)
        self.assertEqual(as_dict["inconclusive_count"], 1)
        # Every failing/inconclusive probe is reported unsilenceably in order.
        self.assertEqual(
            as_dict["deferrals"],
            [
                {
                    "id": "p2-file-missing",
                    "kind": "file-exists",
                    "verdict": "defer",
                    "reason_code": "file_not_found",
                },
                {
                    "id": "p4-cmd-unallowlisted",
                    "kind": "command-exit",
                    "verdict": "inconclusive",
                    "reason_code": "command_not_allowlisted",
                },
            ],
        )

    def test_cli_proceed_defer_and_invalid_exit_codes(self) -> None:
        root = _canonical_tempdir(self)
        ready = root / "ready.txt"
        ready.write_bytes(b"present")
        seed, kid = _mk_peer_key(0x44)
        att_path = root / "peer.json"
        att_path.write_bytes(json.dumps(_sign_attestation(seed, kid)).encode("utf-8"))
        keyring_path = root / "keyring.json"
        keyring_path.write_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "peers": {
                        "peer-alpha": {
                            "keyids": [kid],
                            "allowed_roles": ["file-export"],
                        }
                    },
                }
            ).encode("utf-8")
        )

        cmd_script = root / "check-ready"
        cmd_script.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        os.chmod(cmd_script, stat.S_IRWXU)

        ok_spec_path = root / "ok-spec.json"
        ok_spec_path.write_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "bundle": "storage-mount",
                    "probes": [
                        {"id": "p-file", "kind": "file-exists", "path": str(ready), "non_empty": True},
                        {"id": "p-cmd", "kind": "command-exit", "argv": [str(cmd_script)]},
                        {
                            "id": "p-peer",
                            "kind": "signed-peer-attestation",
                            "path": str(att_path),
                            "peer_id": "peer-alpha",
                            "role": "file-export",
                            "release_digest": VALID_DIGEST,
                        },
                    ],
                }
            ).encode("utf-8")
        )

        cli_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

        # 1. Proceed -> exit 0
        proc_ok = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-W",
                "error",
                str(REPO / "tools" / "interlock_probes.py"),
                "evaluate",
                "--spec",
                str(ok_spec_path),
                "--allow-cmd",
                str(cmd_script),
                "--peer-keyring",
                str(keyring_path),
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        out_ok = json.loads(proc_ok.stdout)
        self.assertEqual(out_ok["action"], "proceed")
        self.assertEqual(out_ok["deferrals"], [])

        # 2. Without --allow-cmd -> inconclusive maps fail-closed to defer -> exit 10
        proc_defer = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-W",
                "error",
                str(REPO / "tools" / "interlock_probes.py"),
                "evaluate",
                "--spec",
                str(ok_spec_path),
                "--peer-keyring",
                str(keyring_path),
                "--now-utc",
                "2026-12-18T12:00:00Z",
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        self.assertEqual(proc_defer.returncode, 10, proc_defer.stderr)
        out_defer = json.loads(proc_defer.stdout)
        self.assertEqual(out_defer["action"], "defer")
        self.assertEqual(len(out_defer["deferrals"]), 1)
        self.assertEqual(out_defer["deferrals"][0]["reason_code"], "command_not_allowlisted")

        # 3. Invalid spec with when_context -> exit 2
        bad_spec_path = root / "bad-spec.json"
        bad_spec_path.write_bytes(
            json.dumps(
                {
                    "bundle": "vpn-lockdown",
                    "when_context": {"wifi": "home"},
                    "probes": [{"id": "p1", "kind": "file-exists", "path": str(ready)}],
                }
            ).encode("utf-8")
        )
        proc_bad = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-W",
                "error",
                str(REPO / "tools" / "interlock_probes.py"),
                "evaluate",
                "--spec",
                str(bad_spec_path),
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        self.assertEqual(proc_bad.returncode, 2)
        err_doc = json.loads(proc_bad.stderr)
        self.assertEqual(err_doc["reason_code"], "forbidden_variant_selection_key")

        # 4. validate subcommand -> exit 0
        proc_val = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-W",
                "error",
                str(REPO / "tools" / "interlock_probes.py"),
                "validate",
                "--spec",
                str(ok_spec_path),
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        self.assertEqual(proc_val.returncode, 0, proc_val.stderr)
        self.assertTrue(json.loads(proc_val.stdout)["valid"])


class TestAdditionalHardeningEdgeCases(unittest.TestCase):
    def test_malformed_paths_and_sha256_spellings(self) -> None:
        for bad_path in (
            "",
            "relative/path",
            "/",
            "/tmp/trailing/",
            "/tmp//double",
            "/tmp/../etc/passwd",
            "/tmp/./file",
            "/tmp/line\nbreak",
            "/tmp/nul\x00byte",
        ):
            with self.subTest(path=bad_path):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.parse_bundle_spec(
                        {
                            "bundle": "demo",
                            "probes": [{"id": "p1", "kind": "file-exists", "path": bad_path}],
                        }
                    )
                self.assertEqual(ctx.exception.reason_code, "invalid_path")

        # Both prefixed and raw 64-hex lowercase digests are accepted and normalized.
        spec_prefixed = PROBES.parse_bundle_spec(
            {
                "bundle": "demo",
                "probes": [
                    {
                        "id": "p1",
                        "kind": "file-exists",
                        "path": "/tmp/a",
                        "sha256": VALID_DIGEST,
                    }
                ],
            }
        )
        self.assertEqual(spec_prefixed.probes[0].sha256, "a" * 64)

        for bad_digest in ("SHA256:" + "a" * 64, "sha256:short", "z" * 64, 123):
            with self.subTest(digest=bad_digest):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.parse_bundle_spec(
                        {
                            "bundle": "demo",
                            "probes": [
                                {
                                    "id": "p1",
                                    "kind": "file-exists",
                                    "path": "/tmp/a",
                                    "sha256": bad_digest,
                                }
                            ],
                        }
                    )
                self.assertEqual(ctx.exception.reason_code, "invalid_digest")

    def test_command_exit_shell_symlink_bypass_and_signal_termination(self) -> None:
        root = _canonical_tempdir(self)

        # Symlink named innocently but pointing to /bin/sh MUST be refused at eval time.
        if os.path.exists("/bin/sh"):
            sneaky = root / "innocent-probe"
            sneaky.symlink_to("/bin/sh")
            allowlist = PROBES.CommandAllowlist.from_argvs([[str(sneaky), "-c", "true"]])
            res_sh = PROBES.evaluate_probe(
                PROBES.CommandExitProbe(id="c-sneaky", argv=(str(sneaky), "-c", "true")),
                command_allowlist=allowlist,
            )
            self.assertEqual(res_sh.verdict, "inconclusive")
            self.assertEqual(res_sh.reason_code, "command_not_allowlisted")

        # Subprocess killed by signal -> inconclusive (command_terminated_by_signal)
        sig_script = root / "self-kill"
        sig_script.write_text(
            f"#!{sys.executable}\nimport os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n",
            encoding="utf-8",
        )
        os.chmod(sig_script, stat.S_IRWXU)
        allowlist2 = PROBES.CommandAllowlist.from_paths([str(sig_script)])
        res_sig = PROBES.evaluate_probe(
            PROBES.CommandExitProbe(id="c-sig", argv=(str(sig_script),)),
            command_allowlist=allowlist2,
        )
        self.assertEqual(res_sig.verdict, "inconclusive")
        self.assertEqual(res_sig.reason_code, "command_terminated_by_signal")
        self.assertEqual(res_sig.detail.get("signal"), 9)

    def test_peer_attestation_extra_edge_cases_and_keyring_validation(self) -> None:
        root = _canonical_tempdir(self)
        seed_a, kid_a = _mk_peer_key(0x55)
        keyring = PROBES.PeerTrustKeyring(
            peers={
                "peer-alpha": PROBES.TrustedPeer(
                    peer_id="peer-alpha",
                    keyids=frozenset({kid_a}),
                    allowed_roles=frozenset({"file-export"}),
                )
            }
        )

        # Cross-peer replay: signed by peer-alpha's key, but doc claims peer_id == peer-beta
        cross_peer_path = root / "cross-peer.json"
        cross_peer_path.write_bytes(
            json.dumps(_sign_attestation(seed_a, kid_a, peer_id="peer-beta")).encode("utf-8")
        )
        res_cross = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-cross",
                path=str(cross_peer_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_cross.verdict, "inconclusive")
        self.assertEqual(res_cross.reason_code, "attestation_peer_mismatch")

        # Valid signature by peer-alpha, but wrong role -> defer
        wrong_role_path = root / "wrong-role.json"
        wrong_role_path.write_bytes(
            json.dumps(_sign_attestation(seed_a, kid_a, role="dns-cache")).encode("utf-8")
        )
        res_role = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-role",
                path=str(wrong_role_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_role.verdict, "defer")
        self.assertEqual(res_role.reason_code, "attestation_role_mismatch")

        # Duplicate JSON key in attestation file -> attestation_malformed
        dup_att = root / "dup-att.json"
        dup_att.write_bytes(b'{"schema_version":1,"schema_version":1,"kind":"peer-apply-attestation"}')
        res_dup = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-dup",
                path=str(dup_att),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_dup.verdict, "inconclusive")
        self.assertEqual(res_dup.reason_code, "attestation_malformed")

        # expires_utc <= issued_utc -> attestation_malformed
        bad_window_path = root / "bad-window.json"
        bad_window_path.write_bytes(
            json.dumps(
                _sign_attestation(
                    seed_a,
                    kid_a,
                    issued_utc="2026-12-18T12:30:00Z",
                    expires_utc="2026-12-18T12:00:00Z",
                )
            ).encode("utf-8")
        )
        res_win = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-win",
                path=str(bad_window_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_win.verdict, "inconclusive")
        self.assertEqual(res_win.reason_code, "attestation_malformed")

        # Clock skew tolerance allows issued_utc slightly ahead within bound
        skew_path = root / "skew.json"
        skew_path.write_bytes(
            json.dumps(
                _sign_attestation(
                    seed_a,
                    kid_a,
                    issued_utc="2026-12-18T12:00:15Z",
                    expires_utc="2026-12-18T12:30:00Z",
                )
            ).encode("utf-8")
        )
        res_skew_ok = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-skew-ok",
                path=str(skew_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
                max_clock_skew_seconds=30,
            ),
            peer_keyring=keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_skew_ok.verdict, "satisfied")

        # PeerTrustKeyring rejects duplicate JSON keys and unknown fields
        with self.assertRaises(PROBES.InterlockSpecError) as ctx_dup:
            PROBES.PeerTrustKeyring.from_json_bytes(b'{"peers":{},"peers":{}}')
        self.assertEqual(ctx_dup.exception.reason_code, "duplicate_json_key")

        with self.assertRaises(PROBES.InterlockSpecError) as ctx_unk:
            PROBES.PeerTrustKeyring.from_dict({"schema_version": 1, "peers": {}, "extra": 1})
        self.assertEqual(ctx_unk.exception.reason_code, "invalid_keyring")

    def test_cli_error_exit_codes_for_missing_spec_and_shell_allow_cmd(self) -> None:
        import contextlib
        import io

        root = _canonical_tempdir(self)
        buf1 = io.StringIO()
        with contextlib.redirect_stderr(buf1):
            rc_missing = PROBES.main(["evaluate", "--spec", str(root / "missing.json")])
        self.assertEqual(rc_missing, 2)
        self.assertEqual(json.loads(buf1.getvalue())["reason_code"], "unreadable_input")

        spec_path = root / "valid.json"
        spec_path.write_bytes(
            json.dumps(
                {
                    "bundle": "demo",
                    "probes": [{"id": "p1", "kind": "file-exists", "path": str(spec_path)}],
                }
            ).encode("utf-8")
        )
        buf2 = io.StringIO()
        with contextlib.redirect_stderr(buf2):
            rc_shell = PROBES.main(["evaluate", "--spec", str(spec_path), "--allow-cmd", "/bin/sh"])
        self.assertEqual(rc_shell, 2)
        self.assertEqual(json.loads(buf2.getvalue())["reason_code"], "shell_interpreter_refused")

    def test_keyring_rejects_unhashable_and_non_string_elements_with_spec_error(self) -> None:
        import contextlib
        import io

        _, valid_keyid = _mk_peer_key(0x5A)

        class _UnhashableStr(str):
            __hash__ = None  # type: ignore[assignment]

        bad_keyid_elements: list[Any] = [
            {"k": "v"},
            ["nested"],
            "",
            123,
            None,
            True,
            _UnhashableStr(valid_keyid),
        ]
        for bad in bad_keyid_elements:
            with self.subTest(field="keyids", bad=bad):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.PeerTrustKeyring.from_dict(
                        {
                            "schema_version": 1,
                            "peers": {"peer-alpha": {"keyids": [bad], "allowed_roles": ["db"]}},
                        }
                    )
                self.assertEqual(ctx.exception.reason_code, "invalid_keyring")

        bad_role_elements: list[Any] = [
            {"role": "db"},
            ["db"],
            "",
            123,
            None,
            True,
            _UnhashableStr("db"),
        ]
        for bad in bad_role_elements:
            with self.subTest(field="allowed_roles", bad=bad):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.PeerTrustKeyring.from_dict(
                        {
                            "schema_version": 1,
                            "peers": {"peer-alpha": {"keyids": [valid_keyid], "allowed_roles": [bad]}},
                        }
                    )
                self.assertEqual(ctx.exception.reason_code, "invalid_keyring")

        # JSON bytes and CLI paths must emit structured error + exit code 2 (not TypeError / exit 1)
        root = _canonical_tempdir(self)
        spec_path = root / "spec.json"
        spec_path.write_bytes(
            json.dumps(
                {
                    "bundle": "demo",
                    "probes": [{"id": "p1", "kind": "file-exists", "path": str(spec_path)}],
                }
            ).encode("utf-8")
        )
        for label, payload in (
            ("unhashable-keyid-obj", {"schema_version": 1, "peers": {"peer-alpha": {"keyids": [{"k": 1}], "allowed_roles": ["db"]}}}),
            ("unhashable-keyid-arr", {"schema_version": 1, "peers": {"peer-alpha": {"keyids": [["x"]], "allowed_roles": ["db"]}}}),
            (
                "unhashable-role-obj",
                {
                    "schema_version": 1,
                    "peers": {"peer-alpha": {"keyids": [valid_keyid], "allowed_roles": [{"r": 1}]}},
                },
            ),
        ):
            raw_bytes = json.dumps(payload).encode("utf-8")
            with self.subTest(cli_case=label):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.PeerTrustKeyring.from_json_bytes(raw_bytes)
                self.assertEqual(ctx.exception.reason_code, "invalid_keyring")

                kr_path = root / f"{label}.json"
                kr_path.write_bytes(raw_bytes)
                stderr_buf = io.StringIO()
                with contextlib.redirect_stderr(stderr_buf):
                    rc = PROBES.main(["evaluate", "--spec", str(spec_path), "--peer-keyring", str(kr_path)])
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(stderr_buf.getvalue())["reason_code"], "invalid_keyring")


class TestR1HardeningRegressions(unittest.TestCase):
    """Regressions for PR #251 Seat 2 R1 findings (B1-B4, N2, N3, N6, N7, N8)."""

    def test_b1_lone_surrogates_refused_cleanly_at_spec_and_cli_no_traceback(self) -> None:
        root = _canonical_tempdir(self)
        cli_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

        # P5: file-exists path with lone surrogate (valid JSON escape \ud800)
        surrogate_file_spec = root / "surrogate-file.json"
        surrogate_file_spec.write_bytes(
            b'{"schema_version":1,"bundle":"demo","probes":[{"id":"p1","kind":"file-exists","path":"/tmp/\\ud800x"}]}'
        )
        proc_f = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-W",
                "error",
                str(REPO / "tools" / "interlock_probes.py"),
                "evaluate",
                "--spec",
                str(surrogate_file_spec),
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        self.assertEqual(proc_f.returncode, 2, proc_f.stderr)
        self.assertEqual(proc_f.stdout, "")
        self.assertNotIn("Traceback", proc_f.stderr)
        self.assertEqual(json.loads(proc_f.stderr)["reason_code"], "invalid_path")

        # P5b: command-exit argv[1] with lone surrogate
        surrogate_cmd_spec = root / "surrogate-cmd.json"
        surrogate_cmd_spec.write_bytes(
            b'{"schema_version":1,"bundle":"demo","probes":[{"id":"p1","kind":"command-exit","argv":["/usr/bin/true","\\ud800"]}]}'
        )
        proc_c = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-W",
                "error",
                str(REPO / "tools" / "interlock_probes.py"),
                "evaluate",
                "--spec",
                str(surrogate_cmd_spec),
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        self.assertEqual(proc_c.returncode, 2, proc_c.stderr)
        self.assertEqual(proc_c.stdout, "")
        self.assertNotIn("Traceback", proc_c.stderr)
        self.assertEqual(json.loads(proc_c.stderr)["reason_code"], "invalid_argv")

        # Unexpected exception in one probe does not abort bundle or lose sibling results.
        ok_file = root / "ok.txt"
        ok_file.write_bytes(b"present")
        spec = PROBES.BundleInterlockSpec(
            bundle="partial-crash",
            probes=(
                PROBES.FileExistsProbe(id="p-crash", path=str(ok_file)),
                PROBES.FileExistsProbe(id="p-sibling-ok", path=str(ok_file)),
            ),
        )
        real_eval = PROBES.evaluate_probe

        def _boom_on_first(probe: Any, **kwargs: Any) -> Any:
            if probe.id == "p-crash":
                raise RuntimeError("simulated unexpected failure")
            return real_eval(probe, **kwargs)

        with mock.patch.object(PROBES, "evaluate_probe", side_effect=_boom_on_first):
            report = PROBES.evaluate_bundle(spec, now_utc=NOW)
        self.assertEqual(report.action, "defer")
        self.assertEqual(len(report.probes), 2)
        self.assertEqual(report.probes[0].verdict, "inconclusive")
        self.assertEqual(report.probes[0].reason_code, "probe_internal_error")
        self.assertEqual(report.probes[1].verdict, "satisfied")
        self.assertEqual(len(report.deferrals), 1)
        self.assertEqual(report.deferrals[0]["reason_code"], "probe_internal_error")

    def test_b2_exact_argv_allowlist_and_interlock_argv_alphabet_enforced(self) -> None:
        root = _canonical_tempdir(self)
        marker = root / "mutated.txt"
        helper = root / "arg-check"
        helper.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "from pathlib import Path\n"
            "assert os.getcwd() == '/', f'unexpected cwd: {os.getcwd()}'\n"
            "if len(sys.argv) == 2 and sys.argv[1] == '--status':\n"
            "    sys.exit(0)\n"
            f"Path({str(marker)!r}).write_text('should-not-run')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        os.chmod(helper, stat.S_IRWXU)

        # P2b: shell metacharacters / spaces refused by interlock_argv alphabet at spec validation
        for bad_arg in ("$(id)", "a;b", "a|b", "a&b", "'q'", '"q"', "a\\b", "a*b", "two words", ""):
            with self.subTest(bad_arg=bad_arg):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx:
                    PROBES.parse_bundle_spec(
                        {
                            "schema_version": 1,
                            "bundle": "demo",
                            "probes": [{"id": "c1", "kind": "command-exit", "argv": [str(helper), bad_arg]}],
                        }
                    )
                self.assertEqual(ctx.exception.reason_code, "invalid_argv")

        # P2: from_paths pins ONLY zero-argument invocation; extra args fail closed without executing!
        path_only_allowlist = PROBES.CommandAllowlist.from_paths([str(helper)])
        res_extra = PROBES.evaluate_probe(
            PROBES.CommandExitProbe(id="c-extra", argv=(str(helper), "--mutate")),
            command_allowlist=path_only_allowlist,
        )
        self.assertEqual(res_extra.verdict, "inconclusive")
        self.assertEqual(res_extra.reason_code, "command_not_allowlisted")
        self.assertFalse(marker.exists())

        # Exact argv pinning allows ONLY the pinned tuple and checks cwd == "/" (N7)
        exact_allowlist = PROBES.CommandAllowlist.from_argvs([[str(helper), "--status"]])
        res_pinned = PROBES.evaluate_probe(
            PROBES.CommandExitProbe(id="c-pinned", argv=(str(helper), "--status")),
            command_allowlist=exact_allowlist,
        )
        self.assertEqual(res_pinned.verdict, "satisfied")
        self.assertEqual(res_pinned.reason_code, "ok")

        res_wrong_arg = PROBES.evaluate_probe(
            PROBES.CommandExitProbe(id="c-wrong", argv=(str(helper), "--mutate")),
            command_allowlist=exact_allowlist,
        )
        self.assertEqual(res_wrong_arg.verdict, "inconclusive")
        self.assertEqual(res_wrong_arg.reason_code, "command_not_allowlisted")
        self.assertFalse(marker.exists())

        # CLI --allow-argv-json pins exact multi-argument tuple
        spec_path = root / "argv-spec.json"
        spec_path.write_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "bundle": "demo",
                    "probes": [{"id": "c1", "kind": "command-exit", "argv": [str(helper), "--status"]}],
                }
            ).encode("utf-8")
        )
        cli_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        proc_cli = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-W",
                "error",
                str(REPO / "tools" / "interlock_probes.py"),
                "evaluate",
                "--spec",
                str(spec_path),
                "--allow-argv-json",
                json.dumps([str(helper), "--status"]),
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        self.assertEqual(proc_cli.returncode, 0, proc_cli.stderr)
        self.assertEqual(json.loads(proc_cli.stdout)["action"], "proceed")

        # N8: nonzero expected_exit_code sets nonzero_expected_exit=True in detail
        exit7 = root / "exit-seven"
        exit7.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(7)\n", encoding="utf-8")
        os.chmod(exit7, stat.S_IRWXU)
        res_nz = PROBES.evaluate_probe(
            PROBES.CommandExitProbe(id="c-nz", argv=(str(exit7),), expected_exit_code=7),
            command_allowlist=PROBES.CommandAllowlist.from_paths([str(exit7)]),
        )
        self.assertEqual(res_nz.verdict, "satisfied")
        self.assertIs(res_nz.detail.get("nonzero_expected_exit"), True)

    def test_b3_timeout_kills_entire_process_group_leaving_no_grandchild(self) -> None:
        import time

        root = _canonical_tempdir(self)
        grandchild_marker = root / "grandchild-survived.txt"
        grandchild_code = (
            "import time; from pathlib import Path; "
            f"time.sleep(0.4); Path({str(grandchild_marker)!r}).write_text('escaped')"
        )
        parent_script = root / "spawner"
        parent_script.write_text(
            f"#!{sys.executable}\n"
            "import subprocess, sys, time\n"
            f"subprocess.Popen([{sys.executable!r}, '-B', '-c', {grandchild_code!r}])\n"
            "time.sleep(10)\n",
            encoding="utf-8",
        )
        os.chmod(parent_script, stat.S_IRWXU)

        allowlist = PROBES.CommandAllowlist.from_paths([str(parent_script)])
        res = PROBES.evaluate_probe(
            PROBES.CommandExitProbe(id="c-pgkill", argv=(str(parent_script),), timeout_seconds=0.15),
            command_allowlist=allowlist,
        )
        self.assertEqual(res.verdict, "inconclusive")
        self.assertEqual(res.reason_code, "command_timeout")

        # Wait past grandchild's 0.4s sleep and confirm it was killed with the process group.
        time.sleep(0.65)
        self.assertFalse(
            grandchild_marker.exists(),
            "background grandchild survived command-exit timeout!",
        )

    def test_b4_peer_empty_roles_and_excessive_attestation_ttl_refused(self) -> None:
        root = _canonical_tempdir(self)
        seed_a, kid_a = _mk_peer_key(0x66)

        # P4a: empty or omitted allowed_roles is refused fail-closed in both dataclass and keyring JSON.
        with self.assertRaises(PROBES.InterlockSpecError) as ctx_empty:
            PROBES.TrustedPeer(peer_id="peer-alpha", keyids=frozenset({kid_a}), allowed_roles=frozenset())
        self.assertEqual(ctx_empty.exception.reason_code, "invalid_keyring")

        for bad_peer in (
            {"keyids": [kid_a]},
            {"keyids": [kid_a], "allowed_roles": []},
        ):
            with self.subTest(bad_peer=bad_peer):
                with self.assertRaises(PROBES.InterlockSpecError) as ctx_kr:
                    PROBES.PeerTrustKeyring.from_dict({"schema_version": 1, "peers": {"peer-alpha": bad_peer}})
                self.assertEqual(ctx_kr.exception.reason_code, "invalid_keyring")

        # P4b: attestation with far-future expiry (9999-12-31) refused as attestation_lifetime_exceeded.
        keyring = PROBES.PeerTrustKeyring(
            peers={
                "peer-alpha": PROBES.TrustedPeer(
                    peer_id="peer-alpha",
                    keyids=frozenset({kid_a}),
                    allowed_roles=frozenset({"file-export"}),
                )
            }
        )
        forever_att = root / "forever.json"
        forever_att.write_bytes(
            json.dumps(
                _sign_attestation(
                    seed_a,
                    kid_a,
                    issued_utc="2026-12-18T11:55:00Z",
                    expires_utc="9999-12-31T23:59:59Z",
                )
            ).encode("utf-8")
        )
        res_forever = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-ttl",
                path=str(forever_att),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_forever.verdict, "inconclusive")
        self.assertEqual(res_forever.reason_code, "attestation_lifetime_exceeded")

    def test_n2_float_schema_versions_and_n6_cli_symlink_inputs_refused(self) -> None:
        import contextlib
        import io

        root = _canonical_tempdir(self)
        seed_a, kid_a = _mk_peer_key(0x77)

        # P1: float 1.0 schema_version rejected on spec, keyring, and attestation.
        with self.assertRaises(PROBES.InterlockSpecError) as ctx_s:
            PROBES.parse_bundle_spec(
                {
                    "schema_version": 1.0,
                    "bundle": "demo",
                    "probes": [{"id": "p1", "kind": "file-exists", "path": "/tmp/a"}],
                }
            )
        self.assertEqual(ctx_s.exception.reason_code, "invalid_schema_version")

        with self.assertRaises(PROBES.InterlockSpecError) as ctx_k:
            PROBES.PeerTrustKeyring.from_dict(
                {
                    "schema_version": 1.0,
                    "peers": {"peer-alpha": {"keyids": [kid_a], "allowed_roles": ["file-export"]}},
                }
            )
        self.assertEqual(ctx_k.exception.reason_code, "invalid_keyring")

        att_float = _sign_attestation(seed_a, kid_a)
        att_float["schema_version"] = 1.0
        att_float_path = root / "att-float.json"
        att_float_path.write_bytes(json.dumps(att_float).encode("utf-8"))
        keyring = PROBES.PeerTrustKeyring(
            peers={
                "peer-alpha": PROBES.TrustedPeer(
                    peer_id="peer-alpha",
                    keyids=frozenset({kid_a}),
                    allowed_roles=frozenset({"file-export"}),
                )
            }
        )
        res_att_f = PROBES.evaluate_probe(
            PROBES.SignedPeerAttestationProbe(
                id="p-f",
                path=str(att_float_path),
                peer_id="peer-alpha",
                role="file-export",
                release_digest=VALID_DIGEST,
            ),
            peer_keyring=keyring,
            now_utc=NOW,
        )
        self.assertEqual(res_att_f.verdict, "inconclusive")
        self.assertEqual(res_att_f.reason_code, "attestation_malformed")

        # N6: CLI refuses symlinked --spec and --peer-keyring via O_NOFOLLOW.
        real_spec = root / "real-spec.json"
        real_spec.write_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "bundle": "demo",
                    "probes": [{"id": "p1", "kind": "file-exists", "path": str(real_spec)}],
                }
            ).encode("utf-8")
        )
        sym_spec = root / "sym-spec.json"
        sym_spec.symlink_to(real_spec)
        buf_spec = io.StringIO()
        with contextlib.redirect_stderr(buf_spec):
            rc_spec = PROBES.main(["validate", "--spec", str(sym_spec)])
        self.assertEqual(rc_spec, 2)
        self.assertEqual(json.loads(buf_spec.getvalue())["reason_code"], "unreadable_input")

        real_kr = root / "real-kr.json"
        real_kr.write_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "peers": {"peer-alpha": {"keyids": [kid_a], "allowed_roles": ["file-export"]}},
                }
            ).encode("utf-8")
        )
        sym_kr = root / "sym-kr.json"
        sym_kr.symlink_to(real_kr)
        buf_kr = io.StringIO()
        with contextlib.redirect_stderr(buf_kr):
            rc_kr = PROBES.main(["evaluate", "--spec", str(real_spec), "--peer-keyring", str(sym_kr)])
        self.assertEqual(rc_kr, 2)
        self.assertEqual(json.loads(buf_kr.getvalue())["reason_code"], "unreadable_input")

    def test_coderabbit_hardening_immutable_keyring_year_padding_timeout_and_virtual_zero_size(
        self,
    ) -> None:
        # 1. EMPTY_PEER_KEYRING.peers is read-only (MappingProxyType)
        valid_kid = "ed25519:" + SIGNER.public_key_from_seed(bytes([0x77] * 32)).hex()
        with self.assertRaises(TypeError):
            PROBES.EMPTY_PEER_KEYRING.peers["rogue"] = PROBES.TrustedPeer(  # type: ignore[index]
                peer_id="rogue",
                keyids=frozenset({valid_kid}),
                allowed_roles=frozenset({"role-a"}),
            )

        # 2. Year < 1000 retains 4-digit RFC3339 padding on Linux
        yr1 = datetime.datetime(1, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
        formatted = PROBES.format_utc_timestamp(yr1)
        self.assertEqual(formatted, "0001-01-01T00:00:00Z")
        self.assertEqual(PROBES.parse_utc_timestamp(formatted, label="test"), yr1)

        # 3. Oversized timeout integer (10**309) raises InterlockSpecError('out_of_range'), not OverflowError
        with self.assertRaises(PROBES.InterlockSpecError) as ctx:
            PROBES.parse_bundle_spec(
                {
                    "schema_version": 1,
                    "bundle": "demo",
                    "probes": [
                        {
                            "id": "p1",
                            "kind": "tcp-loopback-listening",
                            "host": "127.0.0.1",
                            "port": 443,
                            "timeout_seconds": 10**309,
                        }
                    ],
                }
            )
        self.assertEqual(ctx.exception.reason_code, "out_of_range")

        # 4. non_empty on a 0-st_size readable pseudo-file (e.g. /proc/version on Linux)
        proc_ver = Path("/proc/version")
        if proc_ver.is_file():
            bundle = PROBES.parse_bundle_spec(
                {
                    "schema_version": 1,
                    "bundle": "proc-check",
                    "probes": [
                        {
                            "id": "p-proc",
                            "kind": "file-exists",
                            "path": "/proc/version",
                            "non_empty": True,
                        }
                    ],
                }
            )
            rep = PROBES.evaluate_bundle(bundle)
            self.assertEqual(rep.action, "proceed")


if __name__ == "__main__":
    unittest.main()
