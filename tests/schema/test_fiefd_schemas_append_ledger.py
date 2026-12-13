"""Vendored `frdminc/fiefd-schemas` `append-ledger/v1`: lock drift check and tools/audit_log.py cross-check.

tendcf reads the Apache-2.0 `fiefd-schemas` repository, pinned by an exact
commit in `schema/fiefd-schemas.lock`, into `schema/vendor/fiefd-schemas/`
(never the other way: no GPL code goes into `fiefd-schemas`).  This suite proves
three things, all offline:

  1. Drift: every file in the lock exists with the exact size and SHA-256, and
     nothing else (extra, missing, symlinked, special or modified) is present.
  2. The vendored `schema.json` is loaded into an offline `referencing`
     registry whose `retrieve` hook refuses (and records) any remote lookup,
     and every vendored positive and negative vector agrees with its layer
     (README.md "Vectors": an invalid vector's `error.layer` is the first layer
     it fails; every layer before it passes).  `$id` is an identifier, never
     fetched.
  3. `tools/audit_log.py`, the first producer, agrees with the vectors: every
     valid vector tagged `"profiles": ["tendcf"]` is accepted line for line
     (strict parse, envelope validation with hash, the canonical-wire rule
     `line == JCS(record)` that AuditSink enforces, and the chain), the real
     `AuditSink.ingest_batch` accepts it with nothing quarantined, and every
     invalid vector is rejected, never later than the line the vector names.
     A disagreement is a finding to report, not a check to weaken or a reason
     to edit tools/audit_log.py.

Pure stdlib parts (1, 3 and the vector structure checks) run under
`python3 -B -I -S -m unittest`.  Part 2 needs `jsonschema` and `referencing`,
and the JCS parity check needs `rfc8785`; without them those tests skip, unless
`TENDCF_REQUIRE_FIEFD_SCHEMA_DEPS=1` (set in CI), when a missing dependency is a
failure instead, so CI cannot pass with a skip.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from typing import Any

try:  # optional: schema-aware tests
    import jsonschema
    import referencing
    import referencing.exceptions
    import referencing.jsonschema

    HAVE_SCHEMA_DEPS = True
except ImportError:  # pragma: no cover - exercised under python3 -I -S
    HAVE_SCHEMA_DEPS = False

try:  # optional: independent RFC 8785 reference
    import rfc8785

    HAVE_RFC8785 = True
except ImportError:  # pragma: no cover - exercised under python3 -I -S
    HAVE_RFC8785 = False

REPO_ROOT = Path(__file__).resolve().parents[2]
VENDOR_ROOT = REPO_ROOT / "schema" / "vendor" / "fiefd-schemas"
LOCK_PATH = REPO_ROOT / "schema" / "fiefd-schemas.lock"
REUSE_TOML = REPO_ROOT / "REUSE.toml"
AUDIT_TOOL = REPO_ROOT / "tools" / "audit_log.py"

SCHEMA_REL = "append-ledger/v1/schema.json"
README_REL = "append-ledger/v1/README.md"
VECTORS_REL = "append-ledger/v1/vectors"
EXPECTED_REPOSITORY = "https://github.com/frdminc/fiefd-schemas.git"
EXPECTED_SCHEMA_ID = "https://fiefd.com/schemas/append-ledger/v1/schema.json"
VENDOR_REUSE_GLOB = "schema/vendor/fiefd-schemas/**"
TENDCF_PROFILE = "tendcf"

REQUIRE_ENV = "TENDCF_REQUIRE_FIEFD_SCHEMA_DEPS"
REQUIRED = os.environ.get(REQUIRE_ENV) == "1"

HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
TAG_RE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+\Z")
REL_PATH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*\Z")
LOCK_KEYS = frozenset(
    {"_comment", "commit", "files", "license", "peeled_ref", "repository", "schema_id", "tag", "tag_object"}
)
VECTOR_KEYS = frozenset({"description", "lines", "lines_hex", "canonical", "profiles", "error"})
LAYERS = ("parse", "schema", "contract", "hash", "chain")


# ---------------------------------------------------------------------------
# Lock loading and drift checking (pure stdlib)
# ---------------------------------------------------------------------------
def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON object key {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token}")


def strict_json_loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)


def load_lock_text(path: Path) -> tuple[str, dict[str, Any]]:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path} is not a regular file (symlink or special file)")
    text = path.read_bytes().decode("utf-8")
    lock = strict_json_loads(text)
    if not isinstance(lock, dict):
        raise ValueError("lock must be a JSON object")
    return text, lock


def lock_shape_errors(lock: dict[str, Any]) -> list[str]:
    """Structural problems with the lock itself (not with the tree)."""
    errors: list[str] = []
    keys = set(lock)
    if keys != LOCK_KEYS:
        errors.append(f"lock keys differ: missing {sorted(LOCK_KEYS - keys)}, extra {sorted(keys - LOCK_KEYS)}")
        return errors
    if lock["repository"] != EXPECTED_REPOSITORY:
        errors.append(f"repository must be {EXPECTED_REPOSITORY}, got {lock['repository']!r}")
    tag = lock["tag"]
    if not isinstance(tag, str) or not TAG_RE.match(tag):
        errors.append(f"tag must look like v1.2.3, got {tag!r}")
    elif lock["peeled_ref"] != f"refs/tags/{tag}^{{}}":
        errors.append(f"peeled_ref must be refs/tags/{tag}^{{}}, got {lock['peeled_ref']!r}")
    for key in ("commit", "tag_object"):
        value = lock[key]
        if not isinstance(value, str) or not HEX40.match(value):
            errors.append(f"{key} must be 40 lowercase hex digits, got {value!r}")
    if lock["license"] != "Apache-2.0":
        errors.append(f"license must be Apache-2.0, got {lock['license']!r}")
    if lock["schema_id"] != EXPECTED_SCHEMA_ID:
        errors.append(f"schema_id must be {EXPECTED_SCHEMA_ID}, got {lock['schema_id']!r}")
    files = lock["files"]
    if not isinstance(files, dict) or not files:
        errors.append("files must be a non-empty object")
        return errors
    for rel, meta in files.items():
        if not isinstance(rel, str) or not REL_PATH_RE.match(rel):
            errors.append(f"files: unsafe or non-normalized path {rel!r}")
            continue
        if rel != "LICENSE" and not rel.startswith("append-ledger/v1/"):
            errors.append(f"files: {rel!r} is outside append-ledger/v1/ and LICENSE")
        if not isinstance(meta, dict) or set(meta) != {"sha256", "size"}:
            errors.append(f"files: {rel!r} must map to exactly sha256 and size")
            continue
        digest, size = meta["sha256"], meta["size"]
        if not isinstance(digest, str) or not HEX64.match(digest):
            errors.append(f"files: {rel!r} sha256 must be 64 lowercase hex digits")
        if type(size) is not int or size < 0:
            errors.append(f"files: {rel!r} size must be a non-negative integer")
    for required in (SCHEMA_REL, README_REL, "LICENSE"):
        if required not in files:
            errors.append(f"files: {required!r} is not locked")
    return errors


def _walk_vendor_tree(root: Path) -> tuple[dict[str, Path], set[str], list[str]]:
    """Return (regular files by relative path, directories, structural problems); never follows symlinks."""
    problems: list[str] = []
    files: dict[str, Path] = {}
    dirs: set[str] = set()
    try:
        root_st = os.lstat(root)
    except FileNotFoundError:
        return files, dirs, [f"{root} does not exist"]
    if not stat.S_ISDIR(root_st.st_mode):
        return files, dirs, [f"{root} is not a real directory (symlink?)"]
    stack = [(root, "")]
    while stack:
        directory, prefix = stack.pop()
        with os.scandir(directory) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            rel = f"{prefix}{entry.name}"
            st = os.lstat(entry.path)
            if stat.S_ISLNK(st.st_mode):
                problems.append(f"symlink: {rel}")
            elif stat.S_ISDIR(st.st_mode):
                dirs.add(rel)
                stack.append((Path(entry.path), rel + "/"))
            elif stat.S_ISREG(st.st_mode):
                files[rel] = Path(entry.path)
            else:
                problems.append(f"special file: {rel}")
    return files, dirs, problems


def _read_regular(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
    finally:
        os.close(fd)


def vendor_drift_errors(root: Path, lock: dict[str, Any]) -> list[str]:
    """Differences between the lock and the vendored tree; empty means no drift."""
    errors = list(lock_shape_errors(lock))
    if errors:
        return errors
    locked: dict[str, dict[str, Any]] = lock["files"]
    on_disk, dirs, problems = _walk_vendor_tree(root)
    errors.extend(problems)
    for rel in sorted(set(on_disk) - set(locked)):
        errors.append(f"extra file not in lock: {rel}")
    for rel in sorted(set(locked) - set(on_disk)):
        errors.append(f"missing file listed in lock: {rel}")
    allowed_dirs = {"/".join(rel.split("/")[:i]) for rel in locked for i in range(1, len(rel.split("/")))}
    for rel in sorted(dirs - allowed_dirs):
        errors.append(f"extra directory not in lock: {rel}")
    for rel in sorted(set(locked) & set(on_disk)):
        try:
            data = _read_regular(on_disk[rel])
        except OSError as exc:
            errors.append(f"unreadable: {rel}: {exc}")
            continue
        meta = locked[rel]
        if len(data) != meta["size"]:
            errors.append(f"size mismatch: {rel}: lock {meta['size']}, disk {len(data)}")
        if hashlib.sha256(data).hexdigest() != meta["sha256"]:
            errors.append(f"sha256 mismatch: {rel}")
    return errors


# ---------------------------------------------------------------------------
# Vector loading (pure stdlib)
# ---------------------------------------------------------------------------
def vector_lines(vector: dict[str, Any]) -> list[bytes]:
    """The wire lines of one vector as raw bytes, without the trailing LF."""
    if "lines_hex" in vector:
        return [bytes.fromhex(item) for item in vector["lines_hex"]]
    return [line.encode("utf-8", "surrogatepass") for line in vector["lines"]]


def load_vectors(root: Path = VENDOR_ROOT) -> dict[str, list[tuple[str, dict[str, Any]]]]:
    out: dict[str, list[tuple[str, dict[str, Any]]]] = {"valid": [], "invalid": []}
    for kind in out:
        directory = root / VECTORS_REL / kind
        for path in sorted(directory.glob("*.json")):
            out[kind].append((f"{kind}/{path.name}", strict_json_loads(path.read_text(encoding="utf-8"))))
    return out


def _load_audit_module():
    spec = importlib.util.spec_from_file_location("_tendcf_audit_log_fiefd_schemas_test", AUDIT_TOOL)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # never leave tools/__pycache__ behind
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


def _require_or_skip(case: unittest.TestCase, available: bool, what: str) -> None:
    if available:
        return
    if REQUIRED:
        case.fail(f"{what} is not importable but {REQUIRE_ENV}=1 requires it (CI must run this with 0 skips)")
    case.skipTest(f"{what} not installed (set {REQUIRE_ENV}=1 to make this a failure)")


# ---------------------------------------------------------------------------
# 1. Lock integrity and drift
# ---------------------------------------------------------------------------
class LockfileDriftTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text, self.lock = load_lock_text(LOCK_PATH)

    def test_lock_shape_and_pin(self) -> None:
        self.assertEqual(lock_shape_errors(self.lock), [])
        self.assertEqual(self.lock["tag"], "v0.1.0")
        self.assertEqual(self.lock["tag_object"], "3cfffcdfd8c2908f9d0fa14790a2c850d9645b5c")
        self.assertEqual(self.lock["commit"], "dbea78eacb999113fabc921dd653c2f770f3bd65")
        self.assertEqual(self.lock["peeled_ref"], "refs/tags/v0.1.0^{}")

    def test_lock_is_canonical_sorted_json(self) -> None:
        self.assertEqual(self.text, json.dumps(self.lock, indent=2, sort_keys=True) + "\n")

    def test_vendored_tree_matches_lock_exactly(self) -> None:
        self.assertEqual(vendor_drift_errors(VENDOR_ROOT, self.lock), [])

    def test_lock_covers_a_nonvacuous_vector_set(self) -> None:
        vectors = [rel for rel in self.lock["files"] if rel.startswith(f"{VECTORS_REL}/") and rel.endswith(".json")]
        self.assertGreaterEqual(len([v for v in vectors if "/valid/" in v]), 6)
        self.assertGreaterEqual(len([v for v in vectors if "/invalid/" in v]), 50)

    def test_every_locked_path_resolves_to_apache_in_reuse_toml(self) -> None:
        try:
            import tomllib
        except ImportError:  # Python < 3.11
            _require_or_skip(self, False, "tomllib")
            return
        annotations = tomllib.loads(REUSE_TOML.read_text(encoding="utf-8"))["annotations"]
        rels = sorted(self.lock["files"])
        self.assertGreaterEqual(len(rels), 62)
        self.assertEqual(reuse_vendor_errors(annotations, rels), [])
        self.assertTrue((REPO_ROOT / "LICENSES" / "Apache-2.0.txt").is_file())


class ReuseEvaluatorTests(unittest.TestCase):
    """The effective-license evaluator, and that it fails on every way the vendored files could lose Apache-2.0."""

    ANN_GPL_ALL = {
        "path": ["schema/**"],
        "SPDX-FileCopyrightText": "x",
        "SPDX-License-Identifier": "GPL-3.0-or-later",
    }
    ANN_APACHE = {
        "path": VENDOR_REUSE_GLOB,
        "precedence": "override",
        "SPDX-FileCopyrightText": "2026 x",
        "SPDX-License-Identifier": "Apache-2.0",
    }
    RELS = [
        "LICENSE",
        "append-ledger/v1/README.md",
        "append-ledger/v1/schema.json",
        "append-ledger/v1/vectors/valid/001-genesis-heartbeat.json",
        "append-ledger/v1/vectors/invalid/001-parse-duplicate-key.json",
    ]

    def test_glob_semantics(self) -> None:
        cases = [
            ("schema/**", "schema/vendor/x/y.json", True),
            ("schema/*", "schema/vendor/x.json", False),
            ("schema/*", "schema/x.json", True),
            ("*", "README.md", True),
            ("*", "docs/README.md", False),
            ("a/**/c", "a/b/b/c", True),
            ("a/**/c", "a/c", True),
            ("a/**/c", "a/xc", True),  # REUSE 6.3.0 turns `**/` into `.*`
            ("a/**/c", "ab/c", False),
            ("**/LICENSE", "LICENSE", True),
            ("**/LICENSE", "x/y/LICENSE", True),
            ("**/LICENSE", "x/NOTLICENSE", True),  # REUSE 6.3.0 turns `**/` into `.*`
            ("schema/**/ENSE", "schema/LICENSE", True),
            ("schema/**/ENSE", "schema/ENS", False),
            ("a/b\\*c", "a/b*c", True),
            ("a/b\\*c", "a/bxc", False),
            ("tools/**", "toolsx/a", False),
        ]
        for pattern, path, expected in cases:
            with self.subTest(pattern=pattern, path=path):
                self.assertEqual(bool(reuse_glob_regex(pattern).fullmatch(path)), expected)

    def test_apache_after_broad_gpl_is_accepted(self) -> None:
        self.assertEqual(reuse_vendor_errors([self.ANN_GPL_ALL, self.ANN_APACHE], self.RELS), [])

    def test_failure_modes_are_reported(self) -> None:
        gpl_vectors = {
            "path": [f"{VENDOR_REUSE_GLOB[:-2]}append-ledger/v1/vectors/**"],
            "SPDX-FileCopyrightText": "x",
            "SPDX-License-Identifier": "GPL-3.0-or-later",
        }
        no_override = {k: v for k, v in self.ANN_APACHE.items() if k != "precedence"}
        closest = {**self.ANN_APACHE, "precedence": "closest"}
        no_copyright = {**self.ANN_APACHE, "SPDX-FileCopyrightText": ""}
        gpl_and = {**self.ANN_APACHE, "SPDX-License-Identifier": "Apache-2.0 AND GPL-3.0-or-later"}
        later_aggregate = {**gpl_vectors, "precedence": "aggregate"}
        gpl_license_file = {
            "path": [f"{VENDOR_REUSE_GLOB[:-2]}**/LICENSE"],
            "SPDX-FileCopyrightText": "x",
            "SPDX-License-Identifier": "GPL-3.0-or-later",
        }
        gpl_ense = {
            "path": [f"{VENDOR_REUSE_GLOB[:-2]}**/ENSE"],  # `**/` is `.*` in REUSE 6.3.0: eats "LIC"
            "SPDX-FileCopyrightText": "x",
            "SPDX-License-Identifier": "GPL-3.0-or-later",
        }
        cases = {
            "apache before the broad GPL": [self.ANN_APACHE, self.ANN_GPL_ALL],
            "later GPL annotation over vectors": [self.ANN_GPL_ALL, self.ANN_APACHE, gpl_vectors],
            "later aggregate annotation over vectors": [self.ANN_GPL_ALL, self.ANN_APACHE, later_aggregate],
            "later GPL `**/LICENSE` (zero directories) over the top-level LICENSE": [
                self.ANN_GPL_ALL,
                self.ANN_APACHE,
                gpl_license_file,
            ],
            "later GPL `**/ENSE` (`.*` eats LIC) over the top-level LICENSE": [
                self.ANN_GPL_ALL,
                self.ANN_APACHE,
                gpl_ense,
            ],
            "only GPL": [self.ANN_GPL_ALL],
            "no precedence": [self.ANN_GPL_ALL, no_override],
            "precedence closest": [self.ANN_GPL_ALL, closest],
            "empty copyright": [self.ANN_GPL_ALL, no_copyright],
            "license expression with GPL": [self.ANN_GPL_ALL, gpl_and],
            "narrower glob leaves vectors to GPL": [
                self.ANN_GPL_ALL,
                {**self.ANN_APACHE, "path": [f"{VENDOR_REUSE_GLOB[:-2]}append-ledger/v1/*.md"]},
            ],
        }
        for name, case_annotations in cases.items():
            with self.subTest(name):
                self.assertNotEqual(reuse_vendor_errors(case_annotations, self.RELS), [])


class DriftCheckerFailsClosedTests(unittest.TestCase):
    """The drift checker itself: each kind of tampering must be reported."""

    def setUp(self) -> None:
        _, self.lock = load_lock_text(LOCK_PATH)
        self.tmp = Path(tempfile.mkdtemp(prefix="tendcf-fiefd-drift-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "fiefd-schemas"
        shutil.copytree(VENDOR_ROOT, self.root, symlinks=True)
        self.assertEqual(vendor_drift_errors(self.root, self.lock), [])

    def _errors(self) -> list[str]:
        return vendor_drift_errors(self.root, self.lock)

    def test_modified_file_same_size(self) -> None:
        path = self.root / SCHEMA_REL
        data = bytearray(path.read_bytes())
        data[10] ^= 0x01
        path.write_bytes(bytes(data))
        errors = self._errors()
        self.assertTrue(any(e == f"sha256 mismatch: {SCHEMA_REL}" for e in errors), errors)
        self.assertFalse(any("size mismatch" in e for e in errors), errors)

    def test_modified_file_different_size(self) -> None:
        path = self.root / README_REL
        path.write_bytes(path.read_bytes() + b"\n")
        errors = self._errors()
        self.assertTrue(any(e.startswith(f"size mismatch: {README_REL}") for e in errors), errors)

    def test_missing_file(self) -> None:
        (self.root / "append-ledger/v1/vectors/valid/001-genesis-heartbeat.json").unlink()
        self.assertIn(
            "missing file listed in lock: append-ledger/v1/vectors/valid/001-genesis-heartbeat.json", self._errors()
        )

    def test_extra_file(self) -> None:
        (self.root / "append-ledger/v1/vectors/valid/007-extra.json").write_text("{}", encoding="utf-8")
        self.assertIn("extra file not in lock: append-ledger/v1/vectors/valid/007-extra.json", self._errors())

    def test_extra_unrelated_schema_file(self) -> None:
        (self.root / "fleet-profile").mkdir()
        (self.root / "fleet-profile/schema.json").write_text("{}", encoding="utf-8")
        errors = self._errors()
        self.assertIn("extra file not in lock: fleet-profile/schema.json", errors)
        self.assertIn("extra directory not in lock: fleet-profile", errors)

    def test_extra_empty_directory(self) -> None:
        (self.root / "append-ledger/v1/vectors/scratch").mkdir()
        self.assertIn("extra directory not in lock: append-ledger/v1/vectors/scratch", self._errors())

    def test_file_replaced_by_symlink(self) -> None:
        path = self.root / SCHEMA_REL
        path.unlink()
        os.symlink(self.root / README_REL, path)
        errors = self._errors()
        self.assertIn(f"symlink: {SCHEMA_REL}", errors)
        self.assertIn(f"missing file listed in lock: {SCHEMA_REL}", errors)

    def test_directory_replaced_by_symlink(self) -> None:
        directory = self.root / "append-ledger/v1/vectors/invalid"
        moved = self.tmp / "elsewhere"
        shutil.move(str(directory), str(moved))
        os.symlink(moved, directory)
        errors = self._errors()
        self.assertIn("symlink: append-ledger/v1/vectors/invalid", errors)
        self.assertTrue(any(e.startswith("missing file listed in lock: append-ledger/v1/vectors/invalid/") for e in errors))

    def test_vendor_root_is_a_symlink(self) -> None:
        link = self.tmp / "link"
        os.symlink(self.root, link)
        self.assertTrue(any("not a real directory" in e for e in vendor_drift_errors(link, self.lock)))

    def test_fifo_is_rejected(self) -> None:
        os.mkfifo(self.root / "append-ledger/v1/fifo")
        errors = self._errors()
        self.assertIn("special file: append-ledger/v1/fifo", errors)

    def test_bad_lock_shapes_are_rejected(self) -> None:
        def mutated(**changes: Any) -> dict[str, Any]:
            lock = json.loads(json.dumps(self.lock))
            lock.update(changes)
            return lock

        bad_cases = {
            "short commit": mutated(commit="dbea78e"),
            "uppercase commit": mutated(commit=self.lock["commit"].upper()),
            "tag object not hex": mutated(tag_object="z" * 40),
            "wrong peeled ref": mutated(peeled_ref="refs/tags/v0.1.0"),
            "gpl license": mutated(license="GPL-3.0-or-later"),
            "wrong repository": mutated(repository="https://example.invalid/fiefd-schemas.git"),
            "unknown key": mutated(extra="x"),
            "no files": mutated(files={}),
        }
        for name, lock in bad_cases.items():
            with self.subTest(name):
                self.assertNotEqual(lock_shape_errors(lock), [])
        for name, rel in {"traversal": "../x", "absolute": "/x", "backslash": "a\\b", "dot segment": "a/./b"}.items():
            with self.subTest(name):
                lock = mutated()
                lock["files"][rel] = {"sha256": "0" * 64, "size": 0}
                self.assertNotEqual(lock_shape_errors(lock), [])
        for name, meta in {
            "uppercase digest": {"sha256": "A" * 64, "size": 0},
            "bool size": {"sha256": "0" * 64, "size": True},
            "extra field": {"sha256": "0" * 64, "size": 0, "mode": 420},
        }.items():
            with self.subTest(name):
                lock = mutated()
                lock["files"]["append-ledger/v1/x"] = meta
                self.assertNotEqual(lock_shape_errors(lock), [])

    def test_lock_with_duplicate_keys_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            strict_json_loads('{"commit": "a", "commit": "b"}')


# ---------------------------------------------------------------------------
# Vector files themselves (structure)
# ---------------------------------------------------------------------------
class VectorStructureTests(unittest.TestCase):
    def test_vector_files_have_the_documented_shape(self) -> None:
        vectors = load_vectors()
        self.assertTrue(vectors["valid"] and vectors["invalid"])
        for name, vector in vectors["valid"] + vectors["invalid"]:
            with self.subTest(name):
                self.assertLessEqual(set(vector), VECTOR_KEYS)
                self.assertIsInstance(vector["description"], str)
                self.assertEqual(("lines" in vector) + ("lines_hex" in vector), 1)
                lines = vector_lines(vector)
                self.assertGreaterEqual(len(lines), 1)
                if "profiles" in vector:
                    self.assertIsInstance(vector["profiles"], list)
                    self.assertTrue(all(isinstance(p, str) for p in vector["profiles"]))
        for name, vector in vectors["valid"]:
            with self.subTest(name):
                self.assertIn("lines", vector)
                self.assertEqual(len(vector["canonical"]), len(vector["lines"]))
                self.assertNotIn("error", vector)
        for name, vector in vectors["invalid"]:
            with self.subTest(name):
                self.assertNotIn("canonical", vector)
                self.assertNotIn("profiles", vector)
                self.assertIn("error", vector)
                error = vector["error"]
                self.assertEqual(set(error), {"line", "layer"})
                self.assertIn(error["layer"], LAYERS)
                self.assertTrue(0 <= error["line"] < len(vector_lines(vector)))

    def test_tendcf_profile_vectors_exist(self) -> None:
        tagged = [n for n, v in load_vectors()["valid"] if TENDCF_PROFILE in v.get("profiles", [])]
        self.assertGreaterEqual(len(tagged), 3, tagged)


# ---------------------------------------------------------------------------
# REUSE.toml: effective license of the vendored paths (pure stdlib)
# ---------------------------------------------------------------------------
def reuse_glob_regex(pattern: str) -> "re.Pattern[str]":
    """The path glob of REUSE.toml as the REUSE tool CI pins (6.3.0) translates it.

    CI runs `reuse lint` from `.github/reuse-requirements.txt` (reuse 6.3.0), so
    this mirrors that translator's behaviour (fsfe/reuse-tool v6.3.0,
    `global_licensing.py`, `_paths_regex`; GPL-3.0-or-later OR Apache-2.0),
    quirks included, rather than the spec prose: `*` is a run without `/`, `**`
    is `.*`, and the `/` right after `**` is swallowed, so `**/` is also just
    `.*` (`a/**/c` matches `a/xc`, `**/LICENSE` matches `x/NOTLICENSE`); a
    backslash escapes `*` or itself.
    """
    blocks: list[str] = []
    escaping = globstar = False
    previous = ""
    for ch in pattern:
        if ch == "\\":
            if previous == "\\" and escaping:
                escaping = False
                blocks.append("\\\\")
            else:
                escaping = True
        elif ch == "*":
            if escaping:
                blocks.append(re.escape("*"))
                escaping = False
            elif previous == "*" and not globstar:
                globstar = True
                blocks.append(".*")
        elif ch == "/":
            if not globstar:
                if previous == "*":
                    blocks.append("[^/]*")
                blocks.append("/")
            escaping = False
        else:
            if previous == "*" and not globstar:
                blocks.append("[^/]*")
            blocks.append(re.escape(ch))
            globstar = False
            escaping = False
        previous = ch
    if previous == "*" and not globstar:
        blocks.append("[^/]*")
    return re.compile("".join(blocks))


def _annotation_paths(annotation: dict[str, Any]) -> list[str]:
    path = annotation["path"]
    return [path] if isinstance(path, str) else list(path)


def reuse_effective_annotation(annotations: list[dict[str, Any]], rel_path: str) -> int | None:
    """Index of the last annotation matching rel_path (REUSE: when several match, the last one wins)."""
    winner = None
    for idx, annotation in enumerate(annotations):
        if any(reuse_glob_regex(pattern).fullmatch(rel_path) for pattern in _annotation_paths(annotation)):
            winner = idx
    return winner


def reuse_vendor_errors(annotations: list[dict[str, Any]], locked_rels: list[str]) -> list[str]:
    """Every locked path must resolve to the vendored override annotation, Apache-2.0 and nothing else."""
    errors: list[str] = []
    for rel in locked_rels:
        path = f"schema/vendor/fiefd-schemas/{rel}"
        idx = reuse_effective_annotation(annotations, path)
        if idx is None:
            errors.append(f"{path}: no REUSE.toml annotation matches")
            continue
        ann = annotations[idx]
        if VENDOR_REUSE_GLOB not in _annotation_paths(ann):
            errors.append(f"{path}: effective annotation #{idx} is not the vendored one ({_annotation_paths(ann)})")
            continue
        if ann.get("precedence") != "override":
            errors.append(f"{path}: vendored annotation must set precedence = \"override\"")
        if ann.get("SPDX-License-Identifier") != "Apache-2.0":
            errors.append(f"{path}: effective license is {ann.get('SPDX-License-Identifier')!r}, not Apache-2.0")
        copyright_text = ann.get("SPDX-FileCopyrightText")
        if not copyright_text or (isinstance(copyright_text, list) and not all(copyright_text)):
            errors.append(f"{path}: effective annotation has no copyright text")
    return sorted(set(errors))


# ---------------------------------------------------------------------------
# Independent five-layer verifier of append-ledger/v1 (README.md "Contract layers")
#
# Written from the vendored README, not from tools/audit_log.py, so a vector's
# (line, layer) can be checked exactly: parse -> schema -> contract -> hash ->
# chain.  The schema layer is delegated to a callable (jsonschema, offline) so
# the other four layers stay pure stdlib.
# ---------------------------------------------------------------------------
FORBIDDEN_DATA_KEYS = frozenset(
    {
        "api_key", "cmdb", "cmdb_values", "command_output", "content", "contents", "env", "environment",
        "goal_file", "host_specific", "key_material", "message", "output", "passwd", "password",
        "private_key", "prompt", "raw_input", "reason", "reason_text", "secret", "secrets", "stderr",
        "stdout", "token", "typed_text", "vars",
    }
)  # fmt: skip
GENESIS_PREV = "sha256:" + "0" * 64
MAX_SAFE_INTEGER = 2**53 - 1
MAX_LINE_BYTES = 65536
MAX_NESTING = 16
INTEGER_TOKEN = re.compile(r"(?:0|-?[1-9][0-9]{0,15})\Z")
TS_PARTS = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?Z\Z")


class LayerReject(ValueError):
    pass


def _nesting_depth(text: str) -> int:
    depth = deepest = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            deepest = max(deepest, depth)
        elif ch in "}]":
            depth -= 1
    return deepest


def layer_parse(raw: bytes) -> dict[str, Any]:
    """Layer 1. Raises LayerReject; returns the record."""
    if len(raw) > MAX_LINE_BYTES:
        raise LayerReject("line longer than 65536 bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise LayerReject("byte order mark")
    for forbidden in (b"\x00", b"\r", b"\n"):
        if forbidden in raw:
            raise LayerReject(f"{forbidden!r} byte inside the line")
    try:
        text = raw.decode("utf-8")  # strict: invalid UTF-8 and encoded surrogates raise
    except UnicodeDecodeError as exc:
        raise LayerReject("invalid UTF-8") from exc
    if _nesting_depth(text) > MAX_NESTING:
        raise LayerReject("nesting deeper than 16")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            if key in out:
                raise LayerReject("duplicate object key")
            out[key] = value
        return out

    def constant(token: str) -> Any:
        raise LayerReject(f"non-finite constant {token}")

    def integer(token: str) -> int:
        if not INTEGER_TOKEN.match(token):  # check the token text before converting
            raise LayerReject(f"number token {token[:24]!r} is not a plain integer")
        value = int(token)
        if abs(value) > MAX_SAFE_INTEGER:
            raise LayerReject("integer outside +-(2^53 - 1)")
        return value

    def not_integer(token: str) -> Any:
        raise LayerReject(f"number token {token[:24]!r} is not a plain integer")

    try:
        record = json.loads(
            text, object_pairs_hook=pairs, parse_constant=constant, parse_int=integer, parse_float=not_integer
        )
    except (ValueError, RecursionError) as exc:  # includes JSONDecodeError (unescaped control characters, ...)
        raise LayerReject(f"malformed JSON: {type(exc).__name__}") from exc
    if not isinstance(record, dict):
        raise LayerReject("top level is not an object")
    return record


def _jcs(value: Any) -> str:
    """RFC 8785 for the value space of this contract: objects, strings, booleans, integers."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, dict):
        members = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(f"{json.dumps(key, ensure_ascii=False)}:{_jcs(value[key])}" for key in members) + "}"
    raise LayerReject(f"value of type {type(value).__name__} has no JCS form in this contract")


def _strings(node: Any):
    """Yield every string (keys and values) of a parsed tree."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _strings(value)
    elif isinstance(node, str):
        yield node


def _ascii_lower(text: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _data_keys(node: Any):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _data_keys(value)


def layer_contract(raw: bytes, record: dict[str, Any]) -> None:
    """Layer 3: rules JSON Schema cannot express."""
    for text in _strings(record):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
            raise LayerReject("lone surrogate")
        if unicodedata.normalize("NFC", text) != text:
            raise LayerReject("string is not NFC")
    match = TS_PARTS.match(record["ts"])
    if match is None:
        raise LayerReject("ts shape")
    year, month, day, hour, minute, second = (int(group) for group in match.groups())
    try:
        datetime.datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        raise LayerReject("ts is not a real calendar date and time") from exc
    for key in _data_keys(record["data"]):
        if _ascii_lower(key) in FORBIDDEN_DATA_KEYS:
            raise LayerReject(f"forbidden key {key!r} in data")
    if _jcs(record).encode("utf-8") != raw:
        raise LayerReject("line is not exactly JCS(record)")


def layer_hash(record: dict[str, Any]) -> None:
    """Layer 4: h = sha256: + hex(SHA-256(ASCII(prev) || JCS(record without h)))."""
    unsigned = {key: value for key, value in record.items() if key != "h"}
    digest = hashlib.sha256(record["prev"].encode("ascii") + _jcs(unsigned).encode("utf-8")).hexdigest()
    if not hmac.compare_digest(("sha256:" + digest).encode("ascii"), record["h"].encode("ascii")):
        raise LayerReject("h does not match")


def verify_stream(lines: list[bytes], schema_valid=None) -> tuple[int, str, str] | None:
    """The first failing (line, layer, reason) of one stream, or None when every layer accepts it.

    schema_valid(record) -> bool is layer 2; None means the caller guarantees it.
    """
    previous: dict[str, Any] | None = None
    for index, raw in enumerate(lines):
        try:
            record = layer_parse(raw)
        except LayerReject as exc:
            return index, "parse", str(exc)
        if schema_valid is not None and not schema_valid(record):
            return index, "schema", "does not validate against schema.json"
        try:
            layer_contract(raw, record)
        except LayerReject as exc:
            return index, "contract", str(exc)
        try:
            layer_hash(record)
        except LayerReject as exc:
            return index, "hash", str(exc)
        if previous is None:
            if record["seq"] != 1:
                return index, "chain", "stream does not start at seq 1"
        elif (
            record["seq"] != previous["seq"] + 1
            or record["prev"] != previous["h"]
            or record["host"] != previous["host"]
            or record["src"] != previous["src"]
        ):
            return index, "chain", "seq, prev, host or src does not follow the previous record"
        previous = record
    return None


class FiveLayerWithoutSchemaTests(unittest.TestCase):
    """Pure stdlib: every layer but `schema` is checked exactly; schema-layer vectors need the schema (below)."""

    def test_valid_streams_are_accepted(self) -> None:
        valid = load_vectors()["valid"]
        self.assertEqual(len(valid), 6)
        for name, vector in valid:
            with self.subTest(name):
                self.assertIsNone(verify_stream(vector_lines(vector)))

    def test_non_schema_invalid_vectors_fail_at_exactly_their_line_and_layer(self) -> None:
        checked = {layer: 0 for layer in LAYERS}
        for name, vector in load_vectors()["invalid"]:
            expected = (vector["error"]["line"], vector["error"]["layer"])
            if expected[1] == "schema":
                continue
            with self.subTest(name):
                result = verify_stream(vector_lines(vector))
                self.assertIsNotNone(result, "accepted an invalid vector")
                self.assertEqual(result[:2], expected, result)
                checked[expected[1]] += 1
        for layer in ("parse", "contract", "hash", "chain"):
            self.assertGreater(checked[layer], 0, layer)

    def test_a_relabeled_vector_would_fail(self) -> None:
        by_name = dict(load_vectors()["invalid"])
        result = verify_stream(vector_lines(by_name["invalid/301-hash-tampered-data.json"]))
        self.assertEqual(result[:2], (0, "hash"))
        self.assertNotEqual(result[:2], (0, "chain"))


# ---------------------------------------------------------------------------
# 2. Offline JSON Schema validation (needs jsonschema + referencing)
# ---------------------------------------------------------------------------
class RemoteRetrievalRefused(Exception):
    pass


def build_offline_registry(schema_doc: dict[str, Any], refused: list[str]):
    """A registry holding only the vendored schema; any retrieval attempt is refused and recorded."""

    def _refuse_remote(uri: str):
        refused.append(uri)
        raise RemoteRetrievalRefused(uri)

    resource = referencing.Resource.from_contents(
        schema_doc, default_specification=referencing.jsonschema.DRAFT202012
    )
    return referencing.Registry(retrieve=_refuse_remote).with_resource(schema_doc["$id"], resource)


class OfflineSchemaVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema_text = (VENDOR_ROOT / SCHEMA_REL).read_text(encoding="utf-8")
        cls.schema = strict_json_loads(cls.schema_text)

    def setUp(self) -> None:
        _require_or_skip(self, HAVE_SCHEMA_DEPS, "jsonschema and referencing")
        self.refused: list[str] = []
        self.registry = build_offline_registry(self.schema, self.refused)
        self.validator = jsonschema.Draft202012Validator(self.schema, registry=self.registry)

    def test_schema_id_matches_lock_and_schema_is_valid(self) -> None:
        self.assertEqual(self.schema["$id"], EXPECTED_SCHEMA_ID)
        self.assertEqual(self.schema["$id"], load_lock_text(LOCK_PATH)[1]["schema_id"])
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        jsonschema.Draft202012Validator.check_schema(self.schema)

    def test_id_resolves_from_the_registry_without_retrieval(self) -> None:
        wrapper = {"$ref": f"{EXPECTED_SCHEMA_ID}#/$defs/sha256"}
        validator = jsonschema.Draft202012Validator(wrapper, registry=self.registry)
        validator.validate("sha256:" + "0" * 64)
        with self.assertRaises(jsonschema.ValidationError):
            validator.validate("sha256:" + "0" * 63 + "F")
        self.assertEqual(self.refused, [])

    def test_unresolved_ref_fails_closed_and_is_never_fetched(self) -> None:
        for ref in (
            "https://example.invalid/other-schema.json",
            "https://fiefd.com/schemas/append-ledger/v1/other.json",
            f"{EXPECTED_SCHEMA_ID}x",
        ):
            with self.subTest(ref):
                self.refused.clear()
                validator = jsonschema.Draft202012Validator({"$ref": ref}, registry=self.registry)
                with self.assertRaises(Exception) as ctx:  # referencing's Unresolvable family
                    validator.validate({})
                self.assertNotIsInstance(ctx.exception, jsonschema.ValidationError)
                self.assertTrue(self.refused, "the retrieve hook must have been consulted and refused")

    def _schema_valid(self, record: dict[str, Any]) -> bool:
        return self.validator.is_valid(record)

    def test_every_valid_vector_line_passes_the_schema(self) -> None:
        for name, vector in load_vectors()["valid"]:
            for index, line in enumerate(vector_lines(vector)):
                with self.subTest(f"{name}[{index}]"):
                    errors = list(self.validator.iter_errors(strict_json_loads(line.decode("utf-8", "surrogatepass"))))
                    self.assertEqual([e.message for e in errors], [])
        self.assertEqual(self.refused, [])

    def test_five_layer_verifier_accepts_every_valid_stream_with_zero_retrieval(self) -> None:
        valid = load_vectors()["valid"]
        self.assertEqual(len(valid), 6)
        for name, vector in valid:
            with self.subTest(name):
                self.assertIsNone(verify_stream(vector_lines(vector), self._schema_valid))
        self.assertEqual(self.refused, [])

    def test_five_layer_verifier_finds_exactly_the_named_line_and_layer_for_every_invalid_vector(self) -> None:
        checked = {layer: 0 for layer in LAYERS}
        invalid = load_vectors()["invalid"]
        for name, vector in invalid:
            expected = (vector["error"]["line"], vector["error"]["layer"])
            with self.subTest(name):
                result = verify_stream(vector_lines(vector), self._schema_valid)
                self.assertIsNotNone(result, "accepted an invalid vector")
                self.assertEqual(result[:2], expected, result)
            checked[expected[1]] += 1
        self.assertEqual(sum(checked.values()), len(invalid))
        for layer in LAYERS:
            self.assertGreater(checked[layer], 0, layer)
        self.assertEqual(self.refused, [], "no remote retrieval may happen")


# ---------------------------------------------------------------------------
# 3. Cross-check against tools/audit_log.py (pure stdlib)
# ---------------------------------------------------------------------------
class AuditLogCrossCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.audit = _load_audit_module()
        cls.vectors = load_vectors()

    def _verify_stream(self, lines: list[bytes]) -> tuple[int | None, str]:
        """Offline verify of one stream the way AuditSink admits lines, then the chain.

        Returns (index of the first rejected line, reason), or (None, "") when
        every line is accepted.  Per line: strict parse, envelope validation
        including the hash, and the canonical-wire rule `line == JCS(record)`
        (AuditSink.ingest_batch and _load_jsonl_records_in_dir); after each
        line, `verify_chain_records` over the stream so far.
        """
        audit = self.audit
        records: list[dict[str, Any]] = []
        for index, line in enumerate(lines):
            try:
                record = audit.strict_json_loads(line)
                audit.validate_envelope(record, verify_hash=True)
                if audit.jcs_dumps(record) != line:
                    raise audit.AuditValidationError("non-canonical JCS encoding")
            except audit.AuditError as exc:
                return index, f"{type(exc).__name__}: {exc}"
            records.append(record)
            findings = audit.verify_chain_records(records)
            if findings:
                return index, findings[0].code
        return None, ""

    def test_tendcf_profile_valid_vectors_are_accepted_line_for_line(self) -> None:
        tagged = [(n, v) for n, v in self.vectors["valid"] if TENDCF_PROFILE in v.get("profiles", [])]
        self.assertGreaterEqual(len(tagged), 3)
        for name, vector in tagged:
            with self.subTest(name):
                lines = vector_lines(vector)
                self.assertEqual(self._verify_stream(lines), (None, ""))

    def test_tendcf_profile_valid_vectors_are_ingested_by_a_real_audit_sink(self) -> None:
        audit = self.audit
        tagged = [(n, v) for n, v in self.vectors["valid"] if TENDCF_PROFILE in v.get("profiles", [])]
        self.assertGreaterEqual(len(tagged), 3)
        for name, vector in tagged:
            with self.subTest(name):
                lines = vector_lines(vector)
                first = json.loads(lines[0].decode("utf-8"))
                last = json.loads(lines[-1].decode("utf-8"))
                tmp = Path(tempfile.mkdtemp(prefix="tendcf-fiefd-sink-"))
                self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
                os.chmod(tmp, 0o700)
                sink = audit.AuditSink(tmp / "sink", expected_host=first["host"], expected_src=first["src"])
                result = sink.ingest_batch(b"\n".join(lines) + b"\n", receive_ts="2026-12-12T00:00:00.000000Z")
                self.assertTrue(result.ok)
                self.assertEqual(
                    (result.accepted, result.duplicates, result.quarantined, result.last_seq, result.last_h),
                    (len(lines), 0, 0, last["seq"], last["h"]),
                )
                self.assertFalse(sink.quarantine_path.exists() and sink.quarantine_path.stat().st_size > 0)

    def test_every_valid_vector_matches_audit_log_jcs_and_hash(self) -> None:
        """Vocabulary-independent: JCS bytes and the chain hash agree for all valid vectors."""
        audit = self.audit
        for name, vector in self.vectors["valid"]:
            lines = vector_lines(vector)
            with self.subTest(name):
                prev_h = None
                for index, line in enumerate(lines):
                    record = audit.strict_json_loads(line)
                    self.assertEqual(audit.jcs_dumps(record), line, "line is exactly JCS(record)")
                    unsigned = {k: v for k, v in record.items() if k != "h"}
                    canonical = audit.jcs_dumps(unsigned)
                    self.assertEqual(canonical.decode("utf-8"), vector["canonical"][index])
                    self.assertEqual(audit.compute_envelope_hash(unsigned), record["h"])
                    expected = "sha256:" + hashlib.sha256(record["prev"].encode("ascii") + canonical).hexdigest()
                    self.assertEqual(record["h"], expected)
                    if prev_h is not None:
                        self.assertEqual(record["prev"], prev_h)
                    prev_h = record["h"]

    def test_every_invalid_vector_is_rejected_no_later_than_its_line(self) -> None:
        for name, vector in self.vectors["invalid"]:
            with self.subTest(name):
                rejected_at, reason = self._verify_stream(vector_lines(vector))
                self.assertIsNotNone(rejected_at, "tools/audit_log.py accepted an invalid vector")
                self.assertLessEqual(
                    rejected_at,
                    vector["error"]["line"],
                    f"rejected only at line {rejected_at} ({reason}); vector names line {vector['error']['line']}",
                )

    def test_jcs_matches_rfc8785_reference_on_all_vectors(self) -> None:
        _require_or_skip(self, HAVE_RFC8785, "rfc8785")
        audit = self.audit
        for name, vector in self.vectors["valid"]:
            with self.subTest(name):
                for line in vector_lines(vector):
                    record = audit.strict_json_loads(line)
                    self.assertEqual(rfc8785.dumps(record), line)
                    self.assertEqual(rfc8785.dumps(record), audit.jcs_dumps(record))


class DepsRequiredTests(unittest.TestCase):
    def test_schema_deps_present_when_required(self) -> None:
        if REQUIRED:
            self.assertTrue(HAVE_SCHEMA_DEPS, "jsonschema/referencing missing but required")
            self.assertTrue(HAVE_RFC8785, "rfc8785 missing but required")


if __name__ == "__main__":
    unittest.main()
