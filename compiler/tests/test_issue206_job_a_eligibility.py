"""Issue #206 (`E7`/`E8`/`E11`/`L6`): Job A pre-evaluation recipe eligibility, executable identity,
no-network provenance and a uniform opaque diagnostic boundary.

Stub `nix-instantiate` executables here record whether they ran, so every
"refused before evaluation" claim is checked by the absence of that marker.
Digests, option sets and file modes are computed independently in the tests
(never by calling the function under test) so a bug cannot confirm itself.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest
import rfc8785
import yaml

from tendcf import release_job_a
from tendcf.cli import main as cli_main
from tendcf.plugins import load_plugin
from tendcf.release_job_a import ReleaseJobAError, compile_fleet_job_a, public_diagnostic


def _strict_executable_policy(fn: Any) -> Any:
    """Mark a test of the executable-ownership policy itself: the user-owned stub double never applies."""
    fn._strict_executable_policy = True
    return fn


def _requires_memfd_sealing(fn: Any) -> Any:
    """Mark a test of behaviour only the Linux kernel-sealed memfd path has (a user-owned executable that runs).

    Where sealing is unavailable (macOS, or `TENDCF_TEST_SIMULATE_NO_MEMFD=1`) Job A refuses every
    current-user-owned executable (`untrusted_owner`, asserted by its own strict test), so these cannot
    run there and are skipped rather than weakened.
    """
    fn._requires_memfd_sealing = True
    return fn


@pytest.fixture(autouse=True)
def _user_owned_stub_evaluator_double(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """Linux runs the REAL kernel-sealed memfd path for the user-owned temp stub evaluators below.

    Where sealing is unavailable (macOS) Job A refuses a current-user-owned executable by design
    (`untrusted_owner`). These tests cover
    schema, L6 and compiler behaviour, not that policy, so there a double lets exactly that one refusal
    through to a path-based identity. Tests of the executable policy itself carry `@_strict_executable_policy` and are
    never doubled. Set `TENDCF_TEST_SIMULATE_NO_MEMFD=1` to exercise this branch on Linux.
    """
    from tendcf import release_job_a as rja  # noqa: PLC0415

    simulated = bool(os.environ.get("TENDCF_TEST_SIMULATE_NO_MEMFD"))
    if simulated:
        monkeypatch.setattr(rja, "_memfd_exec_supported", lambda: False)  # EVERY test sees the platform
    if getattr(request.function, "_requires_memfd_sealing", False) and not rja._memfd_exec_supported():
        pytest.skip("needs the Linux kernel-sealed memfd path (a user-owned executable is refused here by design)")
    if getattr(request.function, "_strict_executable_policy", False):
        return  # tests of the ownership policy itself never get the stub double
    if not simulated and rja._memfd_exec_supported():
        return
    real = rja._authenticate_nix_executable

    def double(path: Any, expected_sha256: str | None, *, keep_fd: bool = False) -> Any:
        try:
            return real(path, expected_sha256, keep_fd=keep_fd)
        except rja.ReleaseJobAError as exc:
            if str(exc) != "REFUSED: nix_executable_invalid (untrusted_owner)":
                raise
        resolved = os.path.realpath(path)
        digest = "sha256:" + hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise rja.ReleaseJobAError("REFUSED: nix_executable_digest_mismatch")
        return rja.NixExecutableIdentity(sha256=digest, real_path=resolved, fd=-1)

    monkeypatch.setattr(rja, "_authenticate_nix_executable", double)

SENTINEL = "SECRET_TOKEN_206_NEVER_LEAK"
COMPILER = Path(__file__).resolve().parent.parent
REPO = COMPILER.parent
EXAMPLE_SITE = COMPILER / "examples" / "site"
SITE_LOCK = REPO / "examples" / "site-lock.json"
HOST_KEY = "ed25519:" + "0" * 64
MODEL_FILES = {"services": "services.yml", "roles": "roles.yml", "launchd_writers": "launchd-writers.yml"}
# Independent oracle for the offline policy (E11): written out here, not read from the module under test.
EXPECTED_OPTIONS = {
    "restrict-eval": "true",
    "allow-import-from-derivation": "false",
    "allowed-uris": "",
    "allow-unsafe-native-code-during-evaluation": "false",
}
PRIVATE_HOST = "private-host-name"


@pytest.fixture(autouse=True)
def _no_tendcf_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TENDCF_DIR", raising=False)


class _FakeResult:
    canonical = b'{"fake":"goal"}'
    blobs: dict[str, bytes] = {}
    trees: dict[str, bytes] = {}

    def assert_releasable(self) -> None:
        return None


@pytest.fixture
def fake_compile(monkeypatch: pytest.MonkeyPatch) -> None:
    """Per-host compilation is covered elsewhere; these tests exercise the Job A entry wrapper."""
    monkeypatch.setattr(release_job_a, "compile_host", lambda *_a, **_k: _FakeResult())


def _model() -> dict[str, object]:
    return {k: yaml.safe_load((EXAMPLE_SITE / f).read_bytes()) for k, f in MODEL_FILES.items()}


def _sha(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _tree_oracle(root: Path) -> str:
    """Independent re-implementation of the tree pin: sha256 of canonical `{"dirs": [...], "files": {relpath: sha256}}`."""
    files, dirs = {}, []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if rel.parts[0] == ".git":
            continue
        if p.is_dir():
            dirs.append(rel.as_posix())
        elif p.is_file():
            files[rel.as_posix()] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
    body = json.dumps({"dirs": sorted(dirs), "files": files}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(body.encode("ascii")).hexdigest()


def _stub(tmp_path: Path, model: object, *, extra: str = "", name: str = "nix-instantiate") -> tuple[Path, Path]:
    """A python stub `nix-instantiate`; mode 0500 like a (non-writable) Nix store file."""
    ran = tmp_path / f"ran-{name}"
    stub = tmp_path / name
    stub.write_text(
        f"#!{sys.executable}\nimport json, os, pathlib, sys\npathlib.Path({str(ran)!r}).touch()\n{extra}\n"
        f"sys.stdout.write({json.dumps(model)!r})\n",
        encoding="utf-8",
    )
    stub.chmod(0o500)
    return stub, ran


def _site(tmp_path: Path, entry: str = "{}\n") -> Path:
    site = tmp_path / "site"
    site.mkdir()
    (site / "site.nix").write_text(entry, encoding="utf-8")
    (site / "trust.json").write_text("{}", encoding="utf-8")
    (site / "fleet.yml").write_text(
        f"hosts:\n  - host: {PRIVATE_HOST}\n    platform: macos\n    supervisor: launchd\n"
        f"    host_key: {HOST_KEY}\n    device_trust: trust.json\n    target_slug: mac\n",
        encoding="utf-8",
    )
    return site


def _kwargs(site: Path, out: Path, **extra: object) -> dict[str, object]:
    return {
        "site_dir": site, "fleet_manifest_path": site / "fleet.yml", "site_lock_path": SITE_LOCK,
        "output_dir": out, "site_repo": "https://github.com/example/tendcf-private-home",
        "head_commit": "a" * 40, "head_tree": "b" * 40, "job_a_run_id": "gha-206-1", **extra,
    }


def _nix_kwargs(tmp_path: Path, site: Path, stub: Path, **extra: object) -> dict[str, object]:
    return _kwargs(site, tmp_path / "out", frontend="nix", nix_instantiate=stub, **extra)


def _refused(kwargs: dict[str, object]) -> str:
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**kwargs)
    assert err.value.__cause__ is None
    return str(err.value)


def _nix_plugin() -> Any:
    return load_plugin("frontend", "nix", tendcf_root=release_job_a.in_tree_tendcf_for_file(release_job_a.__file__))


# --- E7/E8: refusals happen before any Nix subprocess exists ---------------------------------------


def _symlink(site: Path) -> None:
    (site / "real.txt").write_text("x", encoding="utf-8")
    (site / "link").symlink_to("real.txt")


def _symlink_dir(site: Path) -> None:
    (site / "real").mkdir()
    (site / "dirlink").symlink_to("real", target_is_directory=True)


def _fifo(site: Path) -> None:
    os.mkfifo(site / "pipe")


def _flake(site: Path) -> None:
    (site / "flake.nix").write_text("{}\n", encoding="utf-8")


def _flake_lock(site: Path) -> None:
    (site / "flake.lock").write_text("{}\n", encoding="utf-8")


def _imported(content: str | bytes, name: str = "helper.nix"):
    """The entry imports `name`, which holds `content`: only the static import closure is vetted."""

    def make(site: Path) -> None:
        (site / "site.nix").write_text(f"import ./{name}\n", encoding="utf-8")
        target = site / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))

    return make


def _entry(content: str):
    def make(site: Path) -> None:
        (site / "site.nix").write_text(content, encoding="utf-8")

    return make


@pytest.mark.parametrize(("mutate", "reason"), [
    (_symlink, "recipe_set_symlink"),
    (_symlink_dir, "recipe_set_symlink"),
    (_fifo, "recipe_set_special_file"),
    (_flake, "foreign_recipe_flake"),
    (_flake_lock, "foreign_recipe_flake"),
    # (a) an imported file, including an EXTENSIONLESS one, with a fetcher is refused pre-eval
    (_imported('builtins.fetchurl "x"\n'), "foreign_recipe_source"),
    (_imported('builtins.fetchTarball { url = "x"; }\n', "lib/helper"), "foreign_recipe_source"),
    (_imported('builtins.fetchGit { url = "x"; }\n', "vendor"), "foreign_recipe_source"),
    (_imported("import <nixpkgs> {}\n"), "foreign_recipe_source"),
    (_imported("https://example.invalid/x\n"), "foreign_recipe_source"),
    (_imported('builtins.getFlake "x"\n'), "foreign_recipe_source"),
    (_imported('builtins.importNative "a" "b"\n'), "foreign_recipe_source"),
    (_imported('builtins.exec [ "x" ]\n'), "foreign_recipe_source"),
    (_imported('builtins.storePath "/nix/store/x"\n'), "foreign_recipe_source"),
    (_imported('builtins.findFile [] "x"\n'), "foreign_recipe_source"),
    (_imported("builtins.nixPath\n"), "foreign_recipe_source"),
    (_imported("builtins.builtins.fetchurl\n"), "foreign_recipe_source"),
    (_entry('builtins.fetchTarball { url = "x"; }\n'), "foreign_recipe_source"),
    # (b) dynamic builtins / import are refused
    (_entry('builtins."fetchTarball" {}\n'), "recipe_dynamic_construct"),
    (_entry('builtins.${"fetch" + "Tarball"} {}\n'), "recipe_dynamic_construct"),
    (_entry("with builtins; fetchurl\n"), "recipe_dynamic_construct"),
    (_entry('import (./a + "/b")\n'), "recipe_dynamic_construct"),
    (_entry('let p = "x"; in import p\n'), "recipe_dynamic_construct"),
    (_entry("import /etc/passwd\n"), "recipe_path_escape"),
    (_imported(b"\xff\xfe{}"), "recipe_not_utf8"),
    (_imported(b"{}\x00"), "recipe_not_utf8"),
    # positive builtins allowlist: unlisted builtins and non-static readFile operands are refused
    (_entry("builtins.path { path = ./.; }\n"), "recipe_builtin_not_allowed"),
    (_entry("builtins.readDir ./.\n"), "recipe_builtin_not_allowed"),
    (_entry("builtins.pathExists ./site.nix\n"), "recipe_builtin_not_allowed"),
    (_entry('builtins.toFile "x" "y"\n'), "recipe_builtin_not_allowed"),
    (_entry('builtins.getEnv "HOME"\n'), "recipe_builtin_not_allowed"),
    (_entry("builtins.currentTime\n"), "recipe_builtin_not_allowed"),
    (_entry("builtins.someFutureBuiltin\n"), "recipe_builtin_not_allowed"),
    (_entry('builtins.readFile "/etc/passwd"\n'), "recipe_dynamic_construct"),
    (_entry('builtins.readFile (./a + "/b")\n'), "recipe_dynamic_construct"),
    (_entry("let p = ./x; in builtins.readFile p\n"), "recipe_dynamic_construct"),
    (_entry("builtins.readFile /etc/passwd\n"), "recipe_path_escape"),
    (_entry("builtins.readFile ../outside.json\n"), "recipe_path_escape"),
    (_entry("builtins.readFile ./missing.json\n"), "recipe_import_unresolved"),
    (_entry("builtins.map builtins.readFile []\n"), "recipe_dynamic_construct"),
    # dynamic attribute SELECTION / has-attr is refused (attribute-set KEY interpolation is allowed, below)
    (_entry('let k = "x"; s = {}; in s.${k}\n'), "recipe_dynamic_construct"),
    (_entry('{ a.${"b"} = 1; }\n'), "recipe_dynamic_construct"),
    (_entry('let k = "x"; in {} ? ${k}\n'), "recipe_dynamic_construct"),
    # quoted INTERPOLATED selectors are dynamic selection too (declaration keys stay allowed, below)
    (_entry('let k = "x"; s = {}; in s."${k}"\n'), "recipe_dynamic_construct"),
    (_entry('let k = "x"; in {} ? "${k}"\n'), "recipe_dynamic_construct"),
    (_entry('let k = "x"; s = {}; in s.a."b${k}"\n'), "recipe_dynamic_construct"),
    # list elements are NOT applications: `import`/`readFile` stay first-class function values there
    (_entry("[ import ./a.nix ]\n"), "recipe_dynamic_construct"),
    (_entry("{ x = [ 1 import ./a.nix 2 ]; }\n"), "recipe_dynamic_construct"),
    (_entry("[ builtins.readFile ./a.json ]\n"), "recipe_dynamic_construct"),
    (_entry("[ builtins.readFile (./a.json) ]\n"), "recipe_dynamic_construct"),
    (_entry("[ (import) ./a.nix ]\n"), "recipe_dynamic_construct"),
    # left-associative application: `f import ./a.nix` hands `import` to `f` (`(f import) ./a.nix`)
    (_entry("let f = x: y: y; in f import ./a.nix\n"), "recipe_dynamic_construct"),
    (_entry("let f = x: y: y; in f builtins.readFile ./a.json\n"), "recipe_dynamic_construct"),
    (_entry("let f = x: y: y; in (f x) import ./a.nix\n"), "recipe_dynamic_construct"),
    (_entry("let f = x: y: y; in f 1 builtins.readFile ./a.json\n"), "recipe_dynamic_construct"),
    (_entry('let f = x: y: y; in f "s" import ./a.nix\n'), "recipe_dynamic_construct"),
    (_entry("let f = x: y: y; in f ./p import ./a.nix\n"), "recipe_dynamic_construct"),
    (_entry("let f = x: y: y; in {} import ./a.nix\n"), "recipe_dynamic_construct"),
    (_entry("let f = x: y: y; in [] builtins.readFile ./a.json\n"), "recipe_dynamic_construct"),
    (_entry("let f = x: y: y; s = {}; in f s.a import ./a.nix\n"), "recipe_dynamic_construct"),
    # `or` is ambiguous (an attribute may be NAMED `or`): it never introduces a callee
    (_entry("let a = { or = x: x; }; in a.or import ./x.nix\n"), "recipe_dynamic_construct"),
    (_entry("let a = { or = x: x; }; in a.or builtins.readFile ./x.json\n"), "recipe_dynamic_construct"),
    (_entry("let a = { b = 1; }; in a.b or import ./x.nix\n"), "recipe_dynamic_construct"),
    # `..` may not leave the staged root, however it is spelled
    (_entry("import ../outside.nix\n"), "recipe_path_escape"),
    (_entry("import ./a/../../outside.nix\n"), "recipe_path_escape"),

    (_imported(b"#" * (release_job_a.MAX_RECIPE_FILE_BYTES + 1)), "recipe_file_too_large"),
])
def test_ineligible_recipe_set_is_refused_before_nix_runs(tmp_path: Path, mutate, reason: str) -> None:
    site = _site(tmp_path)
    mutate(site)
    stub, ran = _stub(tmp_path, _model())
    text = _refused(_nix_kwargs(tmp_path, site, stub))
    assert text == f"REFUSED: nix_recipe_invalid ({reason})"
    assert not ran.exists(), "Nix must not be spawned for an ineligible recipe set"
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("entry", [
    # (c) comments and ordinary string URLs are not recipes sources
    "# builtins.fetchTarball https://example.invalid/x\n/* import <nixpkgs> {} */ {}\n",
    '{ homepage = "https://example.invalid/x"; note = \'\'see https://example.invalid/y\'\'; }\n',
    "{ a = 4 / 2; b = {} // {}; }\n",
])
def test_comments_and_string_urls_pass_the_eligibility_gate(tmp_path: Path, entry: str, fake_compile: None) -> None:
    site = _site(tmp_path, entry)
    stub, ran = _stub(tmp_path, _model())
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub))
    assert ran.exists()


def _write(site: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        target = site / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


@pytest.mark.parametrize(("entry", "files"), [
    # static in-tree data read (the existing e2e shape) and JSON decoding
    ("builtins.fromJSON (builtins.readFile ./model.json)\n", {"model.json": "{}"}),
    ('{ services = {}; "${builtins.readFile ./private.txt}" = {}; }\n', {"private.txt": "k"}),
    ("builtins.readFile (./nested/data.txt)\n", {"nested/data.txt": "x"}),
    # pure builtins from the allowlist
    ("builtins.map (x: x + 1) [ 1 2 ]\n", {}),
    ("builtins.concatStringsSep \",\" [ \"a\" \"b\" ]\n", {}),
    # attribute-set KEY interpolation (declaration), not selection
    ('let k = "x"; in { ${k} = 1; "${k}-b" = 2; }\n', {}),
    ('let k = "x"; in { a = 1; ${k} = 2; }\n', {}),
    # declaration key whose quoted string interpolates a static in-tree read (the existing e2e shape)
    ('{ "${builtins.readFile ./private.txt}" = {}; services = {}; }\n', {"private.txt": "k"}),
    # plain (non-interpolated) quoted selectors are static
    ('let s = { x = 1; }; in s."x"\n', {}),
    # an application parenthesised inside a list is a real application; braces inside a list start a new context
    ("[ (import ./a.nix) (builtins.readFile ./x.json) ]\n", {"a.nix": "{}\n", "x.json": "{}"}),
    # `import` / `readFile` where a callee can start: after `=`, `(`, `{`, `;`, `:`, `in`, `then`, `else`, an operator
    ("{ x = import ./a.nix; }\n", {"a.nix": "{}\n"}),
    ("let f = x: x; in f (import ./a.nix)\n", {"a.nix": "{}\n"}),
    ("let a = import ./a.nix; in a\n", {"a.nix": "{}\n"}),
    ("if true then import ./a.nix else import ./b.nix\n", {"a.nix": "{}\n", "b.nix": "{}\n"}),
    ("let f = x: builtins.readFile ./x.json; in f 1\n", {"x.json": "{}"}),
    ("{ a = 1; b = import ./a.nix; } // import ./a.nix\n", {"a.nix": "{}\n"}),
    ("with import ./a.nix; {}\n", {"a.nix": "{}\n"}),
    ('{ "x" = builtins.readFile ./x.json + "y"; }\n', {"x.json": "{}"}),
    ("import ./a.nix ./b.nix\n", {"a.nix": "x: x\n", "b.nix": "{}\n"}),
    ("let a = { b = 1; }; in a.b or (import ./x.nix)\n", {"x.nix": "{}\n"}),
    ("[ { a = import ./a.nix; b = builtins.readFile ./x.json; } ]\n", {"a.nix": "{}\n", "x.json": "{}"}),
    # `..` that stays inside the staged root, from a nested file
    ("import ./nix/custom.nix\n", {"nix/custom.nix": "import ../shared.nix\n", "shared.nix": "{}\n"}),
    ("import ./a/b/../c.nix\n", {"a/c.nix": "{}\n"}),
])
def test_positive_grammar_accepts_static_in_tree_forms(
    tmp_path: Path, fake_compile: None, entry: str, files: dict[str, str]
) -> None:
    site = _site(tmp_path, entry)
    _write(site, files)
    stub, ran = _stub(tmp_path, _model())
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub))
    assert ran.exists()


def test_unreferenced_recipe_with_a_fetcher_is_never_evaluated_so_it_is_not_refused(
    tmp_path: Path, fake_compile: None
) -> None:
    site = _site(tmp_path)
    (site / "unused.nix").write_text('builtins.fetchTarball "x"\n', encoding="utf-8")
    stub, ran = _stub(tmp_path, _model())
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub))
    assert ran.exists()


def test_missing_entry_is_refused_before_nix_runs(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / "site.nix").unlink()
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (entry_missing)"
    assert not ran.exists()


def test_symlink_nested_in_a_subdirectory_is_refused(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / "sub").mkdir()
    (site / "sub" / "escape.nix").symlink_to(tmp_path / "outside.nix")
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (recipe_set_symlink)"
    assert not ran.exists()


def test_recipe_tree_pin_mismatch_is_refused_before_nix_runs(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    text = _refused(_nix_kwargs(tmp_path, site, stub, recipe_tree_sha256="sha256:" + "0" * 64))
    assert text == "REFUSED: recipe_tree_digest_mismatch"
    assert not ran.exists()


# --- (1) the tree that was hashed is the tree that is evaluated ------------------------------------


def _probe_stub(tmp_path: Path, model: object, extra: str = "") -> tuple[Path, Path, Path]:
    """A stub that records argv, the staged root's listing/modes and whether it can write into the staged root."""
    report = tmp_path / "probe.json"
    body = (
        "argv = sys.argv\n"
        "root = argv[argv.index('-I') + 1]\n"
        "rec = {'argv': argv, 'root': root, 'ls': sorted(os.listdir(root)), "
        "'root_mode': oct(os.stat(root).st_mode & 0o777), "
        "'entry_mode': oct(os.stat(argv[-1]).st_mode & 0o777)}\n"
        "try:\n    open(os.path.join(root, 'late.txt'), 'w').write('x'); rec['wrote'] = True\n"
        "except OSError:\n    rec['wrote'] = False\n"
        f"pathlib.Path({str(report)!r}).write_text(json.dumps(rec))\n{extra}"
    )
    stub, ran = _stub(tmp_path, model, extra=body)
    return stub, ran, report


def test_nix_evaluates_an_immutable_private_copy_and_never_the_original_site(
    tmp_path: Path, fake_compile: None
) -> None:
    site = _site(tmp_path)
    (site / ".git").mkdir()
    (site / ".git" / "hidden.nix").write_text('builtins.fetchTarball "x"\n', encoding="utf-8")
    stub, ran, report = _probe_stub(tmp_path, _model())
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub, provenance_out=provenance))
    rec = json.loads(report.read_text())
    assert rec["root"] != str(site) and not rec["root"].startswith(str(site) + os.sep)
    assert not any(str(site) in a for a in rec["argv"][1:]), "the original site dir must never reach Nix"
    assert ".git" not in rec["ls"], "root .git is excluded from the copy (nothing can hide in it)"
    assert rec["root_mode"] == "0o500" and rec["entry_mode"] == "0o400"
    assert rec["wrote"] is False, "the evaluator cannot add files to the staged copy"
    assert not Path(rec["root"]).exists(), "the staged copy is cleaned up afterwards"
    assert provenance["recipe_tree_sha256"] == _tree_oracle(site)


def test_mutating_or_replacing_the_original_site_during_evaluation_cannot_affect_it(
    tmp_path: Path, fake_compile: None
) -> None:
    site = _site(tmp_path, "{ a = 1; }\n")
    extra = (
        f"s = pathlib.Path({str(site)!r})\n"
        "(s / 'site.nix').unlink()\n"
        "(s / 'site.nix').write_text('builtins.fetchTarball \"evil\"')\n"
        "(s / 'evil.nix').write_text('{}')\n"
        "(s / '.git').mkdir()\n"
        "(s / '.git' / 'hidden.nix').write_text('{}')\n"
        "rec2 = {'entry': pathlib.Path(argv[-1]).read_text(), 'ls': sorted(os.listdir(root))}\n"
        f"pathlib.Path({str(tmp_path / 'probe2.json')!r}).write_text(json.dumps(rec2))\n"
    )
    stub, _, _ = _probe_stub(tmp_path, _model(), extra=extra)
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub, provenance_out=provenance))
    rec2 = json.loads((tmp_path / "probe2.json").read_text())
    assert rec2["entry"] == "{ a = 1; }\n", "Nix saw the validated bytes, not the swapped original"
    assert "evil.nix" not in rec2["ls"]
    original_digest = "sha256:" + hashlib.sha256(b"{ a = 1; }\n").hexdigest()
    assert provenance["nix_entry_sha256"] == original_digest


def test_staged_copy_changed_during_evaluation_is_refused(tmp_path: Path) -> None:
    site = _site(tmp_path)
    extra = (
        "os.chmod(root, 0o700)\n"
        "os.chmod(argv[-1], 0o600)\n"
        "open(argv[-1], 'a').write('# tampered\\n')\n"
    )
    stub, ran, _ = _probe_stub(tmp_path, _model(), extra=extra)
    text = _refused(_nix_kwargs(tmp_path, site, stub))
    assert text == "REFUSED: recipe_tree_changed_during_evaluation"
    assert ran.exists()
    assert not (tmp_path / "out").exists()


def test_staging_directory_is_removed_after_a_refusal(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, _, report = _probe_stub(tmp_path, _model(), extra="sys.exit(3)\n")
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_eval_failed (exit 3)"
    assert not Path(json.loads(report.read_text())["root"]).exists()


# --- (9) tree bounds are enforced during enumeration -----------------------------------------------


class _CountingScandir:
    """Wraps `os.scandir` so a test can see how many directory entries were actually consumed."""

    def __init__(self, real: Any, counter: dict[str, int]) -> None:
        self._real, self._counter, self._it = real, counter, None

    def __enter__(self) -> _CountingScandir:
        self._it = self._real.__enter__()
        return self

    def __exit__(self, *exc: object) -> Any:
        return self._real.__exit__(*exc)

    def __iter__(self) -> _CountingScandir:
        return self

    def __next__(self) -> Any:
        item = next(self._it)
        self._counter["n"] += 1
        return item


def test_oversized_directory_is_refused_as_soon_as_the_entry_budget_is_exceeded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _site(tmp_path)
    big = site / "big"
    big.mkdir()
    for i in range(300):
        (big / f"f{i}.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr(release_job_a, "MAX_SITE_TREE_ENTRIES", 20)
    counter = {"n": 0}
    real_scandir = os.scandir
    real_cleanup = release_job_a.StagedRecipeTree.cleanup

    def cleanup_after_the_walk(self: Any) -> None:  # cleanup's own rmtree scans are not part of the walk
        frozen.update(done=True)
        real_cleanup(self)

    frozen: dict[str, bool] = {}
    monkeypatch.setattr(release_job_a.StagedRecipeTree, "cleanup", cleanup_after_the_walk)
    monkeypatch.setattr(
        os, "scandir",
        lambda target=".": _CountingScandir(
            real_scandir(target), counter if isinstance(target, int) and not frozen else {"n": 0}
        ),
    )
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (recipe_set_too_large)"
    assert not ran.exists()
    assert counter["n"] <= 21 + 5, f"enumeration must stop at the budget, consumed {counter['n']}"


def test_byte_budget_is_enforced_while_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _site(tmp_path)
    (site / "data.bin").write_bytes(b"x" * 5000)
    monkeypatch.setattr(release_job_a, "MAX_SITE_TREE_BYTES", 1000)
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (recipe_set_too_large)"
    assert not ran.exists()


def test_deep_tree_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _site(tmp_path)
    (site / "a" / "b" / "c").mkdir(parents=True)
    monkeypatch.setattr(release_job_a, "MAX_SITE_TREE_DEPTH", 1)
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (recipe_set_too_deep)"
    assert not ran.exists()


def test_fifo_in_the_tree_is_refused_without_blocking(tmp_path: Path) -> None:
    site = _site(tmp_path)
    os.mkfifo(site / "nested-pipe")
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_recipe_invalid (recipe_set_special_file)"
    assert not ran.exists()


# --- (7) YAML: the gate and the load use one pinned open -------------------------------------------


def _yaml_site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    site.mkdir()
    for name in MODEL_FILES.values():
        shutil.copy(EXAMPLE_SITE / name, site / name)
    (site / "trust.json").write_text("{}", encoding="utf-8")
    (site / "fleet.yml").write_text(_host(), encoding="utf-8")
    return site


def test_yaml_symlinked_input_is_refused_before_load(tmp_path: Path) -> None:
    site = _yaml_site(tmp_path)
    real = tmp_path / "real-services.yml"
    shutil.copy(EXAMPLE_SITE / "services.yml", real)
    (site / "services.yml").unlink()
    (site / "services.yml").symlink_to(real)
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == "REFUSED: yaml_site_model_load_failed (input_not_regular)"


def test_yaml_fifo_input_is_refused_without_blocking(tmp_path: Path) -> None:
    site = _yaml_site(tmp_path)
    (site / "roles.yml").unlink()
    os.mkfifo(site / "roles.yml")
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == "REFUSED: yaml_site_model_load_failed (input_not_regular)"


@pytest.mark.parametrize("swap", ["symlink", "fifo"])
def test_yaml_input_swapped_after_the_gate_is_refused_by_the_load_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap: str
) -> None:
    """The gate and the loader must not use different opens: a swap between them is caught by the loader's pinned open."""
    site = _yaml_site(tmp_path)
    real_gate = release_job_a._assert_yaml_inputs_eligible

    def gate_then_swap(site_fd: int) -> None:
        real_gate(site_fd)
        (site / "services.yml").unlink()
        if swap == "symlink":
            (site / "services.yml").symlink_to(EXAMPLE_SITE / "services.yml")
        else:
            os.mkfifo(site / "services.yml")

    monkeypatch.setattr(release_job_a, "_assert_yaml_inputs_eligible", gate_then_swap)
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == "REFUSED: yaml_site_model_load_failed (input_not_regular)"


def test_yaml_oversized_input_is_refused(tmp_path: Path) -> None:
    site = _yaml_site(tmp_path)
    fd = os.open(site, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(ReleaseJobAError) as err:
            release_job_a._read_site_input_bytes(fd, "services.yml", max_bytes=10)
        assert str(err.value) == "REFUSED: yaml_site_model_load_failed (input_too_large)"
        assert release_job_a._read_site_input_bytes(fd, "services.yml") == (site / "services.yml").read_bytes()
    finally:
        os.close(fd)


# --- (3) E11: executable identity ------------------------------------------------------------------


@_strict_executable_policy
@_requires_memfd_sealing
def test_executable_digest_pin_mismatch_is_refused_before_nix_runs(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    text = _refused(_nix_kwargs(tmp_path, site, stub, nix_executable_sha256="sha256:" + "1" * 64))
    assert text == "REFUSED: nix_executable_digest_mismatch"
    assert not ran.exists()


@pytest.mark.parametrize(("kw", "code"), [
    ({"nix_executable_sha256": "deadbeef"}, "nix_executable_pin_invalid"),
    ({"recipe_tree_sha256": "SHA256:" + "A" * 64}, "recipe_tree_pin_invalid"),
])
def test_malformed_pins_are_refused(tmp_path: Path, kw: dict[str, str], code: str) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub, **kw)) == f"REFUSED: {code}"
    assert not ran.exists()


@_strict_executable_policy
def test_pins_require_the_nix_frontend(tmp_path: Path) -> None:
    site = _site(tmp_path)
    text = _refused(_kwargs(site, tmp_path / "out", nix_executable_sha256="sha256:" + "1" * 64))
    assert text == "REFUSED: Nix digest pins require --frontend nix"


def _auth(path: Path | str, pin: str | None = None):
    """Authenticate with the descriptor-bound launch mode (Linux); the descriptor is closed again here."""
    identity = release_job_a._authenticate_nix_executable(path, pin, keep_fd=True)
    identity.close()
    return identity


@_strict_executable_policy
def test_relative_and_traversal_executable_paths_are_refused(tmp_path: Path) -> None:
    for bad, reason in (("nix-instantiate", "not_absolute"), (str(tmp_path / "a" / ".." / "b"), "traversal")):
        with pytest.raises(ReleaseJobAError) as err:
            _auth(bad)
        assert str(err.value) == f"REFUSED: nix_executable_invalid ({reason})"


@_strict_executable_policy
@pytest.mark.parametrize(("mode", "reason"), [
    (0o700, "writable"),        # owner-writable: the owner (or a same-uid process) could rewrite it in place
    (0o200 | 0o500, "writable"),
    (0o722, "writable"),
    (0o755, "writable"),
    (0o600, "not_executable_regular_file"),
    (0o400, "not_executable_regular_file"),
])
def test_executable_must_be_a_non_writable_executable_regular_file(tmp_path: Path, mode: int, reason: str) -> None:
    stub, _ = _stub(tmp_path, {})
    stub.chmod(mode)
    with pytest.raises(ReleaseJobAError) as err:
        _auth(stub)
    assert str(err.value) == f"REFUSED: nix_executable_invalid ({reason})"


@_strict_executable_policy
def test_directory_and_missing_executables_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ReleaseJobAError, match=r"not_executable_regular_file"):
        _auth(tmp_path)
    with pytest.raises(ReleaseJobAError) as err:
        _auth(tmp_path / f"{SENTINEL}-missing")
    assert str(err.value) == "REFUSED: nix_executable_invalid (unreadable)"


@_strict_executable_policy
def test_fifo_executable_is_refused_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "nix-fifo"
    os.mkfifo(fifo, 0o500)
    with pytest.raises(ReleaseJobAError) as err:
        _auth(fifo)  # a blocking open(O_RDONLY) of a FIFO with no writer would hang here
    assert str(err.value) == "REFUSED: nix_executable_invalid (not_executable_regular_file)"


@_strict_executable_policy
@_requires_memfd_sealing
def test_symlinked_executable_hashes_the_resolved_target_bytes(tmp_path: Path) -> None:
    stub, _ = _stub(tmp_path, {})
    link_dir = tmp_path / "bin"
    link_dir.mkdir(mode=0o700)
    link = link_dir / "nix-instantiate"
    link.symlink_to(stub)
    ident = _auth(link)
    assert ident.sha256 == _sha(stub)
    assert ident.real_path == os.path.realpath(stub)
    assert _auth(stub, _sha(stub)).sha256 == _sha(stub)


@_strict_executable_policy
@_requires_memfd_sealing
def test_group_or_world_writable_ancestor_is_refused_unless_sticky(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    stub, _ = _stub(tmp_path, {})
    inside = shared / "nix-instantiate"
    shutil.copy(stub, inside)
    inside.chmod(0o500)
    shared.chmod(0o777)
    with pytest.raises(ReleaseJobAError) as err:
        _auth(inside)
    assert str(err.value) == "REFUSED: nix_executable_invalid (untrusted_path_component)"
    shared.chmod(0o770)
    with pytest.raises(ReleaseJobAError, match="untrusted_path_component"):
        _auth(inside)
    shared.chmod(0o1777)  # sticky (like /tmp): entries cannot be renamed or replaced by others
    assert _auth(inside).sha256 == _sha(stub)


@_strict_executable_policy
def test_symlink_hop_in_an_untrusted_directory_is_refused(tmp_path: Path) -> None:
    stub, _ = _stub(tmp_path, {})
    open_dir = tmp_path / "open"
    open_dir.mkdir()
    (open_dir / "nix").symlink_to(stub)
    open_dir.chmod(0o777)
    with pytest.raises(ReleaseJobAError, match="untrusted_path_component"):
        _auth(open_dir / "nix")


@_strict_executable_policy
def test_components_and_symlinks_owned_by_other_accounts_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub, _ = _stub(tmp_path, {})
    link_dir = tmp_path / "bin"
    link_dir.mkdir(mode=0o700)
    (link_dir / "nix").symlink_to(stub)
    monkeypatch.setattr(release_job_a, "_trusted_owner_ids", lambda: frozenset({2**31 - 5}))
    with pytest.raises(ReleaseJobAError, match="untrusted_path_component"):
        _auth(link_dir / "nix")


@_strict_executable_policy
@_requires_memfd_sealing
def test_retargeting_a_symlink_hop_between_verification_and_use_is_detected(tmp_path: Path) -> None:
    stub1, _ = _stub(tmp_path, {}, name="nix-one")
    stub2, _ = _stub(tmp_path, {"other": 1}, name="nix-two")
    link_dir = tmp_path / "bin"
    link_dir.mkdir(mode=0o700)
    link = link_dir / "nix"
    link.symlink_to(stub1)
    ident = _auth(link)
    link.unlink()
    link.symlink_to(stub2)
    with pytest.raises(ReleaseJobAError, match="nix_executable_digest_mismatch"):
        _auth(link, ident.sha256)


@_strict_executable_policy
@_requires_memfd_sealing
def test_retargeting_the_symlink_during_evaluation_cannot_change_what_runs(tmp_path: Path, fake_compile: None) -> None:
    """Linux: the verified inode is executed through its descriptor, so a path swap mid-run is harmless."""
    link_dir = tmp_path / "bin"
    link_dir.mkdir(mode=0o700)
    link = link_dir / "nix-instantiate"
    stub2, ran2 = _stub(tmp_path, _model(), extra="# different bytes\n", name="nix-two")
    flip = f"os.unlink({str(link)!r}); os.symlink({str(stub2)!r}, {str(link)!r})\n"
    stub1, ran1 = _stub(tmp_path, _model(), extra=flip, name="nix-one")
    link.symlink_to(stub1)
    site = _site(tmp_path)
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, link, provenance_out=provenance))
    assert ran1.exists() and not ran2.exists()
    assert provenance["nix_executable_sha256"] == _sha(stub1)


@_strict_executable_policy
@_requires_memfd_sealing
def test_in_place_modification_of_the_original_cannot_change_the_executed_bytes(
    tmp_path: Path, fake_compile: None
) -> None:
    """The user-owned stub chmods and rewrites ITS ORIGINAL while it runs: it runs from a sealed copy, so it is moot."""
    site = _site(tmp_path)
    modify = (
        f"p = {str(tmp_path / 'nix-instantiate')!r}\n"
        "os.chmod(p, 0o700)\n"
        "open(p, 'a').write('# modified in place\\n')\n"
    )
    stub, ran = _stub(tmp_path, _model(), extra=modify)
    original = _sha(stub)
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub, provenance_out=provenance))
    assert ran.exists()
    assert _sha(stub) != original, "the original really was modified while the sealed copy ran"
    assert provenance["nix_executable_sha256"] == original, "provenance names the bytes that actually ran"


@_strict_executable_policy
@_requires_memfd_sealing
def test_a_changed_executed_object_after_evaluation_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_compile: None
) -> None:
    """A root-owned inode cannot be changed by this user, but a changed rehash must still refuse."""
    monkeypatch.setattr(release_job_a.NixExecutableIdentity, "rehash", lambda self: "sha256:" + "9" * 64)
    stub, _ = _stub(tmp_path, _model())
    text = _refused(_nix_kwargs(tmp_path, _site(tmp_path), stub))
    assert text == "REFUSED: nix_executable_changed_during_evaluation"


# --- (3) user-owned executables run from a kernel-sealed memfd; root-owned ones from the verified inode ---


needs_memfd = pytest.mark.skipif(not release_job_a._memfd_exec_supported(), reason="needs Linux memfd sealing")


@_strict_executable_policy
@needs_memfd
@_requires_memfd_sealing
def test_user_owned_executable_is_sealed_in_a_memfd_and_cannot_be_changed(tmp_path: Path) -> None:
    import fcntl  # noqa: PLC0415

    stub, _ = _stub(tmp_path, _model())
    original = stub.read_bytes()
    identity = release_job_a._authenticate_nix_executable(stub, None, keep_fd=True)
    try:
        assert identity.sealed and identity.fd_bound
        assert identity.sha256 == "sha256:" + hashlib.sha256(original).hexdigest()
        seals = fcntl.fcntl(identity.fd, 1034)  # F_GET_SEALS
        assert seals & 0x000F == 0x000F, "write, shrink, grow and seal-seal are all set"
        assert os.readlink(f"/proc/self/fd/{identity.fd}").startswith("/memfd:")
        # nothing can write, grow, truncate or unseal it, whatever path it takes
        with pytest.raises(OSError):
            os.write(identity.fd, b"x")
        reopened = os.open(f"/proc/self/fd/{identity.fd}", os.O_WRONLY)  # opening is allowed; writing is not
        try:
            with pytest.raises(OSError):
                os.write(reopened, b"x")
        finally:
            os.close(reopened)
        with pytest.raises(OSError):
            os.ftruncate(identity.fd, 0)
        with pytest.raises(OSError):
            fcntl.fcntl(identity.fd, 1033, 0x0010)  # F_ADD_SEALS after F_SEAL_SEAL
        # the same user rewrites the original after authentication: the sealed bytes are unchanged
        stub.chmod(0o700)
        stub.write_bytes(b"#!/bin/sh\necho tampered\n")
        assert identity.rehash() == identity.sha256
        assert os.pread(identity.fd, len(original) + 1, 0) == original
    finally:
        identity.close()


@_strict_executable_policy
@needs_memfd
@_requires_memfd_sealing
def test_the_sealed_copy_is_what_runs_even_after_the_original_is_replaced(tmp_path: Path) -> None:
    import subprocess  # noqa: PLC0415

    stub, _ = _stub(tmp_path, _model(), name="orig")
    identity = release_job_a._authenticate_nix_executable(stub, None, keep_fd=True)
    try:
        stub.chmod(0o700)
        stub.write_text(f"#!{sys.executable}\nprint('TAMPERED')\n", encoding="utf-8")
        out = subprocess.run(
            [str(stub), "x"], executable=f"/proc/self/fd/{identity.fd}", pass_fds=(identity.fd,),
            capture_output=True, check=True, timeout=60,
        ).stdout
        assert b"TAMPERED" not in out and json.loads(out) == _model()
    finally:
        identity.close()


@_strict_executable_policy
@needs_memfd
@_requires_memfd_sealing
def test_a_pin_is_checked_against_the_sealed_bytes(tmp_path: Path) -> None:
    stub, _ = _stub(tmp_path, _model())
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._authenticate_nix_executable(stub, "sha256:" + "0" * 64, keep_fd=True)
    assert str(err.value) == "REFUSED: nix_executable_digest_mismatch"
    ok = release_job_a._authenticate_nix_executable(stub, _sha(stub), keep_fd=True)
    ok.close()


@_strict_executable_policy
@needs_memfd
@_requires_memfd_sealing
def test_a_failed_seal_verification_refuses_and_leaks_no_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl  # noqa: PLC0415

    real_fcntl = fcntl.fcntl
    monkeypatch.setattr(
        release_job_a.fcntl, "fcntl",
        lambda fd, cmd, *a: 0 if cmd == 1034 else real_fcntl(fd, cmd, *a),  # F_GET_SEALS reports no seals
    )
    stub, _ = _stub(tmp_path, _model())
    before = set(os.listdir("/proc/self/fd"))
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._authenticate_nix_executable(stub, None, keep_fd=True)
    assert str(err.value) == "REFUSED: nix_executable_invalid (changed)"
    assert set(os.listdir("/proc/self/fd")) - before <= set(), "no descriptor leaked"


@_strict_executable_policy
def test_a_root_owned_executable_takes_the_immutable_inode_path_not_a_copy() -> None:
    real = shutil.which("nix-instantiate")
    if real is None or not os.path.realpath(real).startswith("/nix/store/"):
        pytest.skip("needs a root-owned /nix/store nix-instantiate")
    assert os.stat(os.path.realpath(real)).st_uid == 0
    identity = release_job_a._authenticate_nix_executable(real, None, keep_fd=True)
    try:
        assert not identity.sealed
        assert identity.fd_bound == release_job_a._fd_exec_supported()
        if identity.fd_bound:
            assert os.fstat(identity.fd).st_ino == os.stat(os.path.realpath(real)).st_ino, "the real inode, not a memfd"
        assert identity.sha256 == _sha(Path(os.path.realpath(real)))
    finally:
        identity.close()


@_strict_executable_policy
def test_a_root_owned_executable_in_a_user_writable_directory_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Root ownership alone is not enough: every ancestor must be root-owned too (simulated owner)."""
    stub, _ = _stub(tmp_path, _model())
    real_fstat = os.fstat

    def as_root(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, st.st_gid, st.st_size,
                               int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))

    monkeypatch.setattr(release_job_a.os, "fstat", as_root)
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._authenticate_nix_executable(stub, None, keep_fd=True)
    assert str(err.value) == "REFUSED: nix_executable_invalid (mutable_parent)"


@_requires_memfd_sealing
def test_replacing_the_verified_file_before_spawn_still_executes_the_authenticated_inode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_compile: None
) -> None:
    good, ran_good = _stub(tmp_path, _model(), name="nix-good")
    evil, ran_evil = _stub(tmp_path, _model(), name="nix-evil")
    link_dir = tmp_path / "bin"
    link_dir.mkdir(mode=0o700)
    link = link_dir / "nix-instantiate"
    link.symlink_to(good)
    real_factory = release_job_a._make_launch_validator

    def swapping_factory(**kw: Any) -> Any:
        inner = real_factory(**kw)

        def validate(argv: list[str], env: dict[str, str]) -> None:
            inner(argv, env)
            os.replace(evil, good)  # the resolved leaf now holds different bytes (and a different inode)
            link.unlink()
            link.symlink_to(evil)   # and the spelled path points somewhere else too

        return validate

    monkeypatch.setattr(release_job_a, "_make_launch_validator", swapping_factory)
    site = _site(tmp_path)
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, link))
    assert ran_good.exists(), "the authenticated inode ran"
    assert not ran_evil.exists(), "the replacement must never run"


@_strict_executable_policy
def test_without_descriptor_execution_a_user_owned_executable_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-Linux fallback: a user-owned file can be chmod-ed and rewritten in place, so path execution is refused."""
    monkeypatch.setattr(release_job_a, "_fd_exec_supported", lambda: False)
    stub, ran = _stub(tmp_path, _model())
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._authenticate_nix_executable(stub, None, keep_fd=True)
    assert str(err.value) == "REFUSED: nix_executable_invalid (untrusted_owner)"
    site = _site(tmp_path)
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_executable_invalid (untrusted_owner)"
    assert not ran.exists()


@_strict_executable_policy
def test_user_owned_executable_in_a_root_owned_parent_is_refused_without_memfd_sealing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulated darwin / no-memfd kernel: even `/proc` fd execution cannot freeze a user-owned file."""
    monkeypatch.setattr(release_job_a, "_memfd_exec_supported", lambda: False)
    monkeypatch.setattr(release_job_a, "_check_immutable_chain", lambda real: None)  # as if the parent were root-owned
    stub, ran = _stub(tmp_path, _model())
    for keep_fd in (True, False):
        with pytest.raises(ReleaseJobAError) as err:
            release_job_a._authenticate_nix_executable(stub, None, keep_fd=keep_fd)
        assert str(err.value) == "REFUSED: nix_executable_invalid (untrusted_owner)"
    assert _refused(_nix_kwargs(tmp_path, _site(tmp_path), stub)) == "REFUSED: nix_executable_invalid (untrusted_owner)"
    assert not ran.exists()


@_strict_executable_policy
@pytest.mark.skipif(not Path("/nix/store").is_dir(), reason="needs an immutable root-owned path (/nix/store)")
def test_without_descriptor_execution_an_immutable_store_path_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    real = shutil.which("nix-instantiate")
    if real is None or not os.path.realpath(real).startswith("/nix/store/"):
        pytest.skip("no /nix/store nix-instantiate")
    monkeypatch.setattr(release_job_a, "_fd_exec_supported", lambda: False)
    identity = release_job_a._authenticate_nix_executable(real, None, keep_fd=True)
    assert identity.fd < 0 and identity.real_path.startswith("/nix/store/")


@_strict_executable_policy
@pytest.mark.skipif(shutil.which("nix-instantiate") is None, reason="needs a real nix-instantiate")
def test_real_nix_runs_through_the_authenticated_descriptor_with_multicall_argv0(
    tmp_path: Path, fake_compile: None
) -> None:
    exe = shutil.which("nix-instantiate")
    assert exe is not None
    site = _site(tmp_path, "{ services = builtins.fromJSON (builtins.readFile ./services.json);"
                           " roles = builtins.fromJSON (builtins.readFile ./roles.json);"
                           " launchd_writers = builtins.fromJSON (builtins.readFile ./writers.json); }\n")
    for key, fname in (("services", "services.json"), ("roles", "roles.json"), ("launchd_writers", "writers.json")):
        (site / fname).write_text(json.dumps(_model()[key]), encoding="utf-8")
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**{**_kwargs(site, tmp_path / "out", frontend="nix", nix_instantiate=exe),
                           "provenance_out": provenance})
    assert provenance["nix_executable_sha256"] == _sha(Path(os.path.realpath(exe)))
    assert provenance["no_network_policy"]["launch_argv_verified"] is True


# --- (8) E11: the no-network policy is verified on the concrete launch ------------------------------


def _staged_for(tmp_path: Path) -> tuple[release_job_a.StagedRecipeTree, int]:
    site = _site(tmp_path)
    fd = os.open(site, os.O_RDONLY | os.O_DIRECTORY)
    return release_job_a._stage_site_tree(fd, entry_relpath="site.nix"), fd


def _good_argv(exe: str, staged: release_job_a.StagedRecipeTree) -> list[str]:
    argv = [exe, "--eval", "--strict", "--json"]
    for name, value in EXPECTED_OPTIONS.items():
        argv += ["--option", name, value]
    return [*argv, "-I", os.path.realpath(staged.root), os.path.realpath(staged.root / "site.nix")]


def _mkdir_private(path: str) -> None:
    os.mkdir(path, 0o700)
    os.chmod(path, 0o700)  # independent of the umask


def _good_env(tmp_path: Path) -> dict[str, str]:
    """The environment `eval_nix_file` builds, backed by real objects: a private 0700 HOME holding an empty
    config directory and a 0-byte config file."""
    home = tempfile.mkdtemp(prefix="tendcf-nix-conf.", dir=tmp_path)
    _mkdir_private(home + "/conf.d")
    Path(home, "empty.conf").write_text("", encoding="utf-8")
    return {
        "PATH": os.defpath, "HOME": home, "TMPDIR": home, "LC_ALL": "C", "LANG": "C", "TZ": "UTC",
        "NIX_PATH": "", "NIX_CONF_DIR": home + "/conf.d", "NIX_USER_CONF_FILES": home + "/empty.conf",
    }


def test_required_option_set_matches_the_independent_oracle() -> None:
    assert dict(release_job_a.REQUIRED_NO_NETWORK_OPTIONS) == EXPECTED_OPTIONS


def test_a_correct_concrete_launch_is_accepted_and_recorded(tmp_path: Path) -> None:
    staged, fd = _staged_for(tmp_path)
    try:
        record: dict[str, Any] = {}
        validate = release_job_a._make_launch_validator(
            spelled_exe="/pinned/nix", staged=staged, entry_relpath="site.nix", record=record
        )
        validate(_good_argv("/pinned/nix", staged), _good_env(tmp_path))
        assert record["id"] == "tendcf-nix-eval-offline/v1"
        assert record["launch_argv_verified"] is True and record["eval_only"] is True
        assert record["options"] == dict(sorted(EXPECTED_OPTIONS.items()))
    finally:
        os.close(fd)
        staged.cleanup()


def _drop_option(name: str):
    def mutate(argv: list[str]) -> list[str]:
        i = argv.index(name)
        return argv[: i - 1] + argv[i + 2 :]  # the "--option" before it and its value

    return mutate


def _flip_option(name: str, value: str):
    def mutate(argv: list[str]) -> list[str]:
        out = list(argv)
        out[out.index(name) + 1] = value
        return out

    return mutate


@pytest.mark.parametrize("drift", [
    pytest.param(_drop_option("restrict-eval"), id="drop-restrict-eval"),
    pytest.param(_drop_option("allow-import-from-derivation"), id="drop-ifd"),
    pytest.param(_drop_option("allowed-uris"), id="drop-allowed-uris"),
    pytest.param(_drop_option("allow-unsafe-native-code-during-evaluation"), id="drop-native-code"),
    pytest.param(_flip_option("restrict-eval", "false"), id="restrict-eval-false"),
    pytest.param(_flip_option("allow-import-from-derivation", "true"), id="ifd-true"),
    pytest.param(_flip_option("allowed-uris", "https://example.invalid/"), id="allowed-uris-open"),
    pytest.param(_flip_option("allow-unsafe-native-code-during-evaluation", "true"), id="native-code-true"),
    pytest.param(lambda a: [*a[:4], "--impure", *a[4:]], id="impure"),
    pytest.param(lambda a: [*a[:4], "--option", "substitute", "true", *a[4:]], id="extra-option"),
    pytest.param(lambda a: [*a[:4], "--option", "restrict-eval", "true", *a[4:]], id="duplicate-option"),
    pytest.param(lambda a: [*a, "--arg", "x", "1"], id="trailing-args"),
    pytest.param(lambda a: ["/other/nix", *a[1:]], id="different-executable"),
    pytest.param(lambda a: [a[0], "--eval", "--json", *a[3:]], id="no-strict"),
    pytest.param(lambda a: [*a[:-3], "-I", "/etc", *a[-2:]], id="allowed-dir-escapes-staged-root"),
    pytest.param(lambda a: [*a[:-1], "/etc/passwd"], id="entry-outside-staged-root"),
])
def test_argument_dependent_drift_is_refused_by_the_concrete_launch_validator(tmp_path: Path, drift) -> None:
    staged, fd = _staged_for(tmp_path)
    try:
        validate = release_job_a._make_launch_validator(
            spelled_exe="/pinned/nix", staged=staged, entry_relpath="site.nix", record={}
        )
        with pytest.raises(ReleaseJobAError) as err:
            validate(drift(_good_argv("/pinned/nix", staged)), _good_env(tmp_path))
        assert str(err.value) == "REFUSED: nix_no_network_policy_violated"
    finally:
        os.close(fd)
        staged.cleanup()


def _validate_env(tmp_path: Path, env: dict[str, str]) -> None:
    staged, fd = _staged_for(tmp_path)
    try:
        validate = release_job_a._make_launch_validator(
            spelled_exe="/pinned/nix", staged=staged, entry_relpath="site.nix", record={}
        )
        validate(_good_argv("/pinned/nix", staged), env)
    finally:
        os.close(fd)
        staged.cleanup()


@pytest.mark.parametrize("env_change", [
    {"NIX_PATH": "nixpkgs=/x"}, {"PATH": "/usr/bin"}, {"EXTRA": "1"}, {"NIX_CONF_DIR": "/etc/nix"},
])
def test_child_environment_drift_is_refused(tmp_path: Path, env_change: dict[str, str]) -> None:
    with pytest.raises(ReleaseJobAError, match="nix_no_network_policy_violated"):
        _validate_env(tmp_path, {**_good_env(tmp_path), **env_change})


def test_a_real_private_launch_directory_is_accepted(tmp_path: Path) -> None:
    _validate_env(tmp_path, _good_env(tmp_path))


def _nonexistent_conf_dir(env: dict[str, str]) -> None:
    os.rmdir(env["NIX_CONF_DIR"])


def _nonempty_conf_dir(env: dict[str, str]) -> None:
    Path(env["NIX_CONF_DIR"], "extra.conf").write_text("", encoding="utf-8")


def _nonexistent_conf_file(env: dict[str, str]) -> None:
    os.unlink(env["NIX_USER_CONF_FILES"])


def _nonempty_conf_file(env: dict[str, str]) -> None:
    Path(env["NIX_USER_CONF_FILES"]).write_text("substituters = https://example.invalid\n", encoding="utf-8")


def _conf_file_symlink(env: dict[str, str]) -> None:
    target = Path(env["HOME"]) / "real.conf"
    target.write_text("", encoding="utf-8")
    os.unlink(env["NIX_USER_CONF_FILES"])
    os.symlink(target, env["NIX_USER_CONF_FILES"])


def _conf_dir_symlink(env: dict[str, str]) -> None:
    os.rmdir(env["NIX_CONF_DIR"])
    os.mkdir(env["HOME"] + "/other")
    os.symlink(env["HOME"] + "/other", env["NIX_CONF_DIR"])


def _conf_dir_world_readable(env: dict[str, str]) -> None:
    os.chmod(env["NIX_CONF_DIR"], 0o755)


def _conf_dir_group_writable_private_home(env: dict[str, str]) -> None:
    os.chmod(env["NIX_CONF_DIR"], 0o770)


def _conf_dir_unreadable(env: dict[str, str]) -> None:
    os.chmod(env["NIX_CONF_DIR"], 0o500)


def _home_group_readable(env: dict[str, str]) -> None:
    os.chmod(env["HOME"], 0o750)


def _extra_entry_in_home(env: dict[str, str]) -> None:
    Path(env["HOME"], "nix.conf").write_text("", encoding="utf-8")


def _tmpdir_differs(env: dict[str, str]) -> None:
    env["TMPDIR"] = "/tmp"


def _home_is_a_symlink(env: dict[str, str]) -> None:
    real = env["HOME"]
    link = real.rstrip("/") + "-link"
    os.symlink(real, link)
    link_env = {k: v.replace(real, link) for k, v in env.items()}
    env.update(link_env)


def _external_home(env: dict[str, str]) -> None:
    ext = tempfile.mkdtemp(prefix="elsewhere.", dir=Path(env["HOME"]).parent)
    _mkdir_private(ext + "/conf.d")
    Path(ext, "empty.conf").write_text("", encoding="utf-8")
    env.update(HOME=ext, TMPDIR=ext, NIX_CONF_DIR=ext + "/conf.d", NIX_USER_CONF_FILES=ext + "/empty.conf")


def _conf_objects_outside_home(env: dict[str, str]) -> None:
    ext = tempfile.mkdtemp(prefix="outside.", dir=Path(env["HOME"]).parent)
    _mkdir_private(ext + "/conf.d")
    Path(ext, "empty.conf").write_text("", encoding="utf-8")
    env.update(NIX_CONF_DIR=ext + "/conf.d", NIX_USER_CONF_FILES=ext + "/empty.conf")


def _home_relative(env: dict[str, str]) -> None:
    env.update(HOME="relative/home", TMPDIR="relative/home")


@pytest.mark.parametrize("mutate", [
    _nonexistent_conf_dir, _nonempty_conf_dir, _nonexistent_conf_file, _nonempty_conf_file,
    _conf_file_symlink, _conf_dir_symlink, _home_group_readable, _extra_entry_in_home, _tmpdir_differs,
    _home_is_a_symlink, _external_home, _conf_objects_outside_home, _home_relative,
    _conf_dir_world_readable, _conf_dir_group_writable_private_home, _conf_dir_unreadable,
])
def test_config_environment_must_denote_the_launchs_real_private_objects(tmp_path: Path, mutate) -> None:
    env = _good_env(tmp_path)
    mutate(env)
    with pytest.raises(ReleaseJobAError) as err:
        _validate_env(tmp_path, env)
    assert str(err.value) == "REFUSED: nix_no_network_policy_violated"


@pytest.mark.parametrize("dropped", sorted(EXPECTED_OPTIONS))
def test_a_weakened_plugin_option_set_is_refused_before_spawn_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dropped: str
) -> None:
    """The plugin's real concrete argv is what gets verified: weaken it and Nix is never spawned."""
    plugin = _nix_plugin()
    monkeypatch.setattr(
        plugin, "NIX_RESTRICTED_OPTIONS",
        tuple((n, v) for n, v in plugin.NIX_RESTRICTED_OPTIONS if n != dropped),
    )
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: nix_no_network_policy_violated"
    assert not ran.exists()


def test_validator_failure_in_eval_nix_file_prevents_the_spawn(tmp_path: Path) -> None:
    plugin = _nix_plugin()
    recipe = tmp_path / "r.nix"
    recipe.write_text("{}\n", encoding="utf-8")
    stub, ran = _stub(tmp_path, {})

    def refuse(argv: list[str], env: dict[str, str]) -> None:
        raise ReleaseJobAError("REFUSED: nix_no_network_policy_violated")

    with pytest.raises(ReleaseJobAError):
        plugin.eval_nix_file(recipe, recipe_dir=tmp_path, nix_instantiate=stub, argv_validator=refuse)
    assert not ran.exists()


@pytest.mark.parametrize("umask", [0o022, 0o002, 0o000])
def test_eval_creates_the_config_dir_as_0700_whatever_the_umask(tmp_path: Path, umask: int) -> None:
    plugin = _nix_plugin()
    recipe = tmp_path / "r.nix"
    recipe.write_text("{}\n", encoding="utf-8")
    stub, ran = _stub(tmp_path, {})
    seen: list[int] = []

    def observe(argv: list[str], env: dict[str, str]) -> None:
        seen.append(stat.S_IMODE(os.stat(env["NIX_CONF_DIR"]).st_mode))
        raise ReleaseJobAError("REFUSED: nix_no_network_policy_violated")

    old = os.umask(umask)
    try:
        with pytest.raises(ReleaseJobAError):
            plugin.eval_nix_file(recipe, recipe_dir=tmp_path, nix_instantiate=stub, argv_validator=observe)
    finally:
        os.umask(old)
    assert seen == [0o700] and not ran.exists()


# --- Success path: provenance, manifest compatibility ----------------------------------------------


def _full_nix_site(tmp_path: Path) -> Path:
    site = _site(tmp_path)
    (site / "nix").mkdir()
    (site / "nix" / "extra.nix").write_text("import ../site.nix\n", encoding="utf-8")
    return site


MANIFEST_KEYS = {"schema_version", "artifact_kind", "site_repo", "head_commit", "head_tree", "job_a_run_id",
                 "site_lock_sha256", "tendcf_rev", "tendcf_tree", "artifacts"}


def test_nix_job_a_records_verified_provenance_without_changing_the_manifest(tmp_path: Path, fake_compile: None) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    provenance: dict[str, object] = {}
    manifest = compile_fleet_job_a(
        **_nix_kwargs(tmp_path, site, stub, nix_executable_sha256=_sha(stub),
                      recipe_tree_sha256=_tree_oracle(site), provenance_out=provenance)
    )
    assert ran.exists()
    assert set(manifest) == MANIFEST_KEYS
    assert provenance["nix_executable_sha256"] == _sha(stub)
    assert provenance["recipe_tree_sha256"] == _tree_oracle(site)
    assert provenance["nix_entry_sha256"] == _sha(site / "site.nix")
    # the static import closure of the entry: site.nix only (nix/extra.nix is never imported)
    assert set(provenance["recipe_files"]) == {"site.nix"}
    policy = provenance["no_network_policy"]
    assert policy["id"] == "tendcf-nix-eval-offline/v1"
    assert policy["launch_argv_verified"] is True
    assert policy["options"] == dict(sorted(EXPECTED_OPTIONS.items()))
    out_files = {p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*") if p.is_file()}
    assert "job-a-manifest.json" in out_files
    assert not any("provenance" in name for name in out_files), "provenance stays out of the Job B input tree"


def test_import_closure_is_recorded_for_a_real_import_chain(tmp_path: Path, fake_compile: None) -> None:
    site = _site(tmp_path, "import ./nix/extra.nix\n")
    (site / "nix").mkdir()
    (site / "nix" / "extra.nix").write_text("import ./lib/helper\n", encoding="utf-8")
    (site / "nix" / "lib").mkdir()
    (site / "nix" / "lib" / "helper").write_text("{}\n", encoding="utf-8")
    stub, _ = _stub(tmp_path, _model())
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub, provenance_out=provenance))
    assert set(provenance["recipe_files"]) == {"site.nix", "nix/extra.nix", "nix/lib/helper"}
    for rel, digest in provenance["recipe_files"].items():
        assert digest == _sha(site / rel)


def test_yaml_job_a_produces_no_nix_provenance(tmp_path: Path, fake_compile: None) -> None:
    site = _yaml_site(tmp_path)
    provenance: dict[str, object] = {}
    compile_fleet_job_a(**_kwargs(site, tmp_path / "out", provenance_out=provenance))
    assert provenance == {}


def _cli_argv(site: Path, stub: Path, out: Path, *extra: str, command: tuple[str, ...] = ("release-job-a",)) -> list[str]:
    return [
        *command, "--frontend", "nix", "--nix-instantiate", str(stub),
        "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(out), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-2", *extra,
    ]


@pytest.mark.parametrize("entry_point", ["tendcf.cli", "release_job_a.main"])
def test_cli_writes_owner_only_provenance_bound_to_the_manifest(
    tmp_path: Path, fake_compile: None, capsys: pytest.CaptureFixture[str], entry_point: str
) -> None:
    site = _full_nix_site(tmp_path)
    stub, _ = _stub(tmp_path, _model())
    prov = tmp_path / "provenance" / "job-a-provenance.json"
    prov.parent.mkdir()
    run = cli_main if entry_point == "tendcf.cli" else release_job_a.main
    rc = run(_cli_argv(site, stub, tmp_path / "out", "--nix-instantiate-sha256", _sha(stub),
                       "--provenance-out", str(prov)))
    assert rc == 0, capsys.readouterr().err
    record = json.loads(prov.read_bytes())
    assert record["artifact_kind"] == "job-a-provenance"
    assert record["nix_executable_sha256"] == _sha(stub)
    manifest_bytes = (tmp_path / "out" / "job-a-manifest.json").read_bytes()
    assert record["job_a_manifest_sha256"] == "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
    assert prov.read_bytes() == rfc8785.dumps(record)
    assert stat.S_IMODE(prov.stat().st_mode) == 0o600


def test_cli_provenance_out_requires_nix_frontend(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = _site(tmp_path)
    rc = cli_main([
        "release-job-a", "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(tmp_path / "out"), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-3",
        "--provenance-out", str(tmp_path / "p.json"),
    ])
    assert rc == 1
    assert capsys.readouterr().err == "REFUSED: --provenance-out requires --frontend nix\n"


# --- (4) provenance can never replace or live among the Job B artifacts ----------------------------


def test_provenance_directly_inside_the_output_dir_is_refused_before_compilation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    out = tmp_path / "out"
    (out / "targets").mkdir(parents=True)
    for dest in (out / "sidecar.json", out / "targets" / "x.json"):
        rc = cli_main(_cli_argv(site, stub, out, "--provenance-out", str(dest)))
        assert rc == 1
        assert capsys.readouterr().err == "REFUSED: provenance_out_invalid (inside_output_dir)\n"
        assert not dest.exists()
    assert not ran.exists(), "refused before any compilation"


def test_provenance_equal_to_the_manifest_cannot_replace_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    out = tmp_path / "out"
    out.mkdir()
    dest = out / "job-a-manifest.json"
    dest.write_text("PRE-EXISTING", encoding="utf-8")
    rc = cli_main(_cli_argv(site, stub, out, "--provenance-out", str(dest)))
    assert rc == 1
    assert capsys.readouterr().err == "REFUSED: provenance_out_invalid (inside_output_dir)\n"
    assert dest.read_text() == "PRE-EXISTING"
    assert not ran.exists()


def test_provenance_through_a_symlink_alias_of_the_output_dir_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    out = tmp_path / "out"
    out.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(out, target_is_directory=True)
    rc = cli_main(_cli_argv(site, stub, out, "--provenance-out", str(alias / "job-a-manifest.json")))
    assert rc == 1
    assert capsys.readouterr().err == "REFUSED: provenance_out_invalid (inside_output_dir)\n"
    assert not ran.exists()
    assert list(out.iterdir()) == []


def test_provenance_in_a_subdirectory_or_parent_alias_of_the_output_dir_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    out = tmp_path / "out"
    (out / "targets").mkdir(parents=True)
    deep_alias = tmp_path / "deep"
    deep_alias.symlink_to(out / "targets", target_is_directory=True)
    for dest in (out / "targets" / "p.json", deep_alias / "p.json"):
        rc = cli_main(_cli_argv(site, stub, out, "--provenance-out", str(dest)))
        assert rc == 1
        assert capsys.readouterr().err == "REFUSED: provenance_out_invalid (inside_output_dir)\n"
    assert not ran.exists()


def test_provenance_hardlinked_to_an_existing_artifact_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    out = tmp_path / "out"
    out.mkdir()
    (out / "job-a-manifest.json").write_text("{}", encoding="utf-8")
    link = tmp_path / "linked.json"
    os.link(out / "job-a-manifest.json", link)
    rc = cli_main(_cli_argv(site, stub, out, "--provenance-out", str(link)))
    assert rc == 1
    assert capsys.readouterr().err in (
        "REFUSED: provenance_out_invalid (inside_output_dir)\n",
        "REFUSED: provenance_out_invalid (destination_multiply_linked)\n",
    )
    assert not ran.exists()


def test_provenance_destination_that_is_a_symlink_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    dest = tmp_path / "prov.json"
    dest.symlink_to(victim)
    rc = cli_main(_cli_argv(site, stub, tmp_path / "out", "--provenance-out", str(dest)))
    assert rc == 1
    assert capsys.readouterr().err == "REFUSED: provenance_out_invalid (symlink_destination)\n"
    assert victim.read_text() == "keep"
    assert not ran.exists()


def test_provenance_missing_parent_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    rc = cli_main(_cli_argv(site, stub, tmp_path / "out", "--provenance-out", str(tmp_path / "nope" / "p.json")))
    assert rc == 1
    assert capsys.readouterr().err == "REFUSED: provenance_out_invalid (parent_missing)\n"
    assert not ran.exists()


def test_provenance_sibling_of_the_output_dir_is_allowed_and_overwritten_as_owner_only(
    tmp_path: Path, fake_compile: None, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _full_nix_site(tmp_path)
    stub, _ = _stub(tmp_path, _model())
    dest = tmp_path / "prov.json"
    dest.write_text("old", encoding="utf-8")
    dest.chmod(0o644)
    rc = cli_main(_cli_argv(site, stub, tmp_path / "out", "--provenance-out", str(dest)))
    assert rc == 0, capsys.readouterr().err
    assert json.loads(dest.read_bytes())["artifact_kind"] == "job-a-provenance"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600


# --- the tree pin covers directories, not only files -----------------------------------------------


def _stage(site: Path) -> tuple[release_job_a.StagedRecipeTree, int]:
    fd = os.open(site, os.O_RDONLY | os.O_DIRECTORY)
    return release_job_a._stage_site_tree(fd, entry_relpath="site.nix"), fd


def test_tree_digest_changes_when_an_empty_directory_is_added(tmp_path: Path) -> None:
    site = _site(tmp_path)
    staged, fd = _stage(site)
    before = staged.tree_sha256
    assert before == _tree_oracle(site)
    staged.cleanup()
    os.close(fd)
    (site / "emptydir").mkdir()
    staged2, fd2 = _stage(site)
    try:
        assert staged2.tree_sha256 != before
        assert staged2.tree_sha256 == _tree_oracle(site)
    finally:
        staged2.cleanup()
        os.close(fd2)


def test_verify_refuses_an_empty_directory_added_to_or_removed_from_the_staged_copy(tmp_path: Path) -> None:
    site = _site(tmp_path)
    (site / "keep").mkdir()
    staged, fd = _stage(site)
    try:
        staged.verify()
        os.chmod(staged.root, 0o700)
        os.mkdir(staged.root / "added")
        with pytest.raises(ReleaseJobAError, match="recipe_tree_changed_during_evaluation"):
            staged.verify()
        os.rmdir(staged.root / "added")
        staged.verify()
        os.chmod(staged.root / "keep", 0o700)
        os.rmdir(staged.root / "keep")
        with pytest.raises(ReleaseJobAError, match="recipe_tree_changed_during_evaluation"):
            staged.verify()
    finally:
        staged.cleanup()
        os.close(fd)


def test_empty_directory_added_by_the_evaluator_is_refused_end_to_end(tmp_path: Path) -> None:
    site = _site(tmp_path)
    extra = "os.chmod(root, 0o700)\nos.mkdir(os.path.join(root, 'sneaky'))\n"
    stub, _, _ = _probe_stub(tmp_path, _model(), extra=extra)
    assert _refused(_nix_kwargs(tmp_path, site, stub)) == "REFUSED: recipe_tree_changed_during_evaluation"


def test_recipe_tree_pin_must_include_empty_directories(tmp_path: Path, fake_compile: None) -> None:
    site = _site(tmp_path)
    (site / "emptydir").mkdir()
    stub, _ = _stub(tmp_path, _model())
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub, recipe_tree_sha256=_tree_oracle(site)))
    files_only = "sha256:" + hashlib.sha256(json.dumps(
        {"files": {p.name: _sha(p) for p in sorted(site.iterdir()) if p.is_file()}},
        sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert _refused(_nix_kwargs(tmp_path, site, stub, recipe_tree_sha256=files_only)) == (
        "REFUSED: recipe_tree_digest_mismatch"
    )


# --- (1, round 3) provenance disjointness is never decided on a lexically normalised path -----------


def test_symlink_then_parent_segment_cannot_aim_the_sidecar_at_the_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`link/../out` is `tmp/out` lexically but `elsewhere/out` for the kernel: both spellings must be refused."""
    site = _full_nix_site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    deep = tmp_path / "elsewhere" / "deep"
    deep.mkdir(parents=True)
    victim_dir = tmp_path / "elsewhere" / "out"
    victim_dir.mkdir()
    (victim_dir / "job-a-manifest.json").write_text("PRE-EXISTING", encoding="utf-8")
    (tmp_path / "out").mkdir()
    link = tmp_path / "link"
    link.symlink_to(deep, target_is_directory=True)
    cases = [
        # (output-dir spelling, provenance spelling, expected reason)
        (str(tmp_path / "out"), f"{link}/../out/job-a-manifest.json", "parent_segment"),
        (f"{link}/../out", str(tmp_path / "out" / "job-a-manifest.json"), "output_dir_parent_segment"),
        (f"{link}/../out", f"{link}/../out/job-a-manifest.json", "parent_segment"),
        (str(tmp_path / "out"), f"{tmp_path}/out/../out/job-a-manifest.json", "parent_segment"),
    ]
    for out_spelling, prov_spelling, reason in cases:
        rc = cli_main(_cli_argv(site, stub, Path(out_spelling), "--provenance-out", prov_spelling))
        assert rc == 1
        assert capsys.readouterr().err == f"REFUSED: provenance_out_invalid ({reason})\n"
    assert (victim_dir / "job-a-manifest.json").read_text() == "PRE-EXISTING"
    assert not ran.exists(), "refused before any compilation"


def test_provenance_resolves_against_the_same_directory_identity_the_output_dir_opens(
    tmp_path: Path, fake_compile: None, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without `..`, a symlinked output-dir spelling and its target name one directory: provenance inside is refused."""
    site = _full_nix_site(tmp_path)
    stub, _ = _stub(tmp_path, _model())
    real_out = tmp_path / "real-out"
    real_out.mkdir()
    out_alias = tmp_path / "out-alias"
    out_alias.symlink_to(real_out, target_is_directory=True)
    rc = cli_main(_cli_argv(site, stub, out_alias, "--provenance-out", str(real_out / "job-a-manifest.json")))
    assert rc == 1
    assert capsys.readouterr().err == "REFUSED: provenance_out_invalid (inside_output_dir)\n"
    assert list(real_out.iterdir()) == []


def _ident(path: Path) -> tuple[int, int]:
    st = os.stat(path)
    return (st.st_dev, st.st_ino)


def test_the_pinned_output_identity_is_retained_from_compilation(tmp_path: Path, fake_compile: None) -> None:
    site = _full_nix_site(tmp_path)
    stub, _ = _stub(tmp_path, _model())
    sink: list[tuple[int, int]] = []
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub, output_identity_out=sink))
    assert sink[0] == _ident(tmp_path / "out")  # the root identity is retained first (and again with every subdirectory)


def test_descriptor_ancestry_check_covers_the_output_dir_its_descendants_and_aliases(tmp_path: Path) -> None:
    out = tmp_path / "out"
    (out / "deep" / "er").mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(out / "deep", target_is_directory=True)
    ids = [_ident(out)]

    def check(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            release_job_a._assert_dir_fd_outside_output(fd, ids)
        finally:
            os.close(fd)

    for inside in (out, out / "deep", out / "deep" / "er", alias):
        with pytest.raises(ReleaseJobAError) as err:
            check(inside)
        assert str(err.value) == "REFUSED: provenance_out_invalid (inside_output_dir)"
    check(other)
    check(tmp_path)
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._assert_dir_fd_outside_output(os.open(other, os.O_RDONLY | os.O_DIRECTORY), [])
    assert str(err.value) == "REFUSED: provenance_out_invalid (output_dir_unreadable)"


def test_provenance_ancestor_swapped_between_the_path_check_and_the_open_is_refused_on_the_opened_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    (out / "dir").mkdir(parents=True)
    safe = tmp_path / "safe"
    (safe / "dir").mkdir(parents=True)
    real_cls = release_job_a.PinnedOutputDir

    class Swapping(real_cls):  # type: ignore[valid-type, misc]
        def __enter__(self) -> Any:
            # after `_resolve_provenance_destination` has passed, an ancestor is retargeted into the output tree
            os.rename(safe, tmp_path / "safe-away")
            os.symlink(out, safe)
            return super().__enter__()

    monkeypatch.setattr(release_job_a, "PinnedOutputDir", Swapping)
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._write_provenance_file(
            (safe / "dir", "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)]
        )
    assert str(err.value) == "REFUSED: provenance_out_invalid (inside_output_dir)"
    assert list((out / "dir").iterdir()) == [], "nothing was written into the output tree"


def test_provenance_directory_moved_into_the_output_tree_after_the_write_is_removed_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    dest = tmp_path / "side"
    dest.mkdir()
    real_check = release_job_a._assert_dir_fd_outside_output
    calls: list[int] = []

    def flaky(fd: int, ids: Any) -> None:
        calls.append(fd)
        if len(calls) == 2:
            raise release_job_a._prov_refusal("inside_output_dir")
        real_check(fd, ids)

    monkeypatch.setattr(release_job_a, "_assert_dir_fd_outside_output", flaky)
    with pytest.raises(ReleaseJobAError):
        release_job_a._write_provenance_file((dest, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert len(calls) == 2 and not (dest / "prov.json").exists()


def test_provenance_write_without_a_swap_is_owner_only(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert stat.S_IMODE((side / "prov.json").stat().st_mode) == 0o600
    assert json.loads((side / "prov.json").read_bytes())["frontend"] == "nix"


def test_directory_identities_cover_every_output_subdirectory(tmp_path: Path) -> None:
    root = tmp_path / "out"
    (root / "targets" / "blobs").mkdir(parents=True)
    (root / "targets" / "trees").mkdir()
    (root / "empty").mkdir()
    (root / "f.txt").write_text("x", encoding="utf-8")
    (root / "link").symlink_to(root / "empty", target_is_directory=True)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        found = release_job_a._directory_identities_under(fd)
    finally:
        os.close(fd)
    expected = {_ident(root / p) for p in ("", "targets", "targets/blobs", "targets/trees", "empty")}
    assert set(found) == expected and len(found) == len(expected)


def test_compilation_retains_the_identity_of_every_output_directory(tmp_path: Path, fake_compile: None) -> None:
    site = _full_nix_site(tmp_path)
    stub, _ = _stub(tmp_path, _model())
    sink: list[tuple[int, int]] = []
    compile_fleet_job_a(**_nix_kwargs(tmp_path, site, stub, output_identity_out=sink))
    out = tmp_path / "out"
    dirs = [out] + sorted(p for p in out.rglob("*") if p.is_dir())
    assert len(dirs) > 1 and {_ident(d) for d in dirs} <= set(sink)


def test_a_bind_mounted_output_subdirectory_is_refused_whose_parent_leaves_the_tree(tmp_path: Path) -> None:
    """A bind mount of `out/sub` elsewhere: its identity is `out/sub`'s, but `..` goes to the mountpoint's parent.

    Simulated by making the `..` walk see the mountpoint parent (a directory outside the output tree) while the
    descriptor under test carries the identity of the output subdirectory.
    """
    out = tmp_path / "out"
    (out / "sub").mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    ids = release_job_a._directory_identities_under(os.open(out, os.O_RDONLY | os.O_DIRECTORY))
    sub_fd = os.open(out / "sub", os.O_RDONLY | os.O_DIRECTORY)
    other_fd = os.open(elsewhere, os.O_RDONLY | os.O_DIRECTORY)
    real_open, real_fstat = os.open, os.fstat
    sub_ident = _ident(out / "sub")

    def fake_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        if path == ".." and dir_fd is not None and real_fstat(dir_fd).st_ino == sub_ident[1]:
            return real_open(elsewhere, flags)  # the mountpoint's parent: outside the output tree
        return real_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path, flags, mode)

    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(release_job_a.os, "open", fake_open)
            # root-only identities (the round-4 behaviour) would walk sub -> elsewhere -> tmp -> / and accept it
            with pytest.raises(ReleaseJobAError) as err:
                release_job_a._assert_dir_fd_outside_output(sub_fd, ids)
            assert str(err.value) == "REFUSED: provenance_out_invalid (inside_output_dir)"
            release_job_a._assert_dir_fd_outside_output(sub_fd, [_ident(out)])  # documents the old blind spot
    finally:
        os.close(sub_fd)
        os.close(other_fd)


def test_provenance_directory_really_renamed_into_the_output_tree_is_refused_and_unlinked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    real_publish = release_job_a._publish_sidecar

    def publish_then_move(parent_fd: int, name: str, data: bytes, **kw: Any) -> tuple[int, int]:
        ident = real_publish(parent_fd, name, data, **kw)
        os.rename(side, out / "moved")  # a REAL rename: the old pathname disappears
        return ident

    monkeypatch.setattr(release_job_a, "_publish_sidecar", publish_then_move)
    with pytest.raises(OSError):  # verify_root_unchanged: the pathname is gone (the CLI maps this to write_failed)
        release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert (out / "moved").is_dir() and list((out / "moved").iterdir()) == [], "our published sidecar was unlinked"


def test_provenance_cleanup_removes_only_the_file_this_invocation_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    real_publish = release_job_a._publish_sidecar

    def publish_replace_move(parent_fd: int, name: str, data: bytes, **kw: Any) -> tuple[int, int]:
        ident = real_publish(parent_fd, name, data, **kw)
        (side / "other").write_text("someone else's", encoding="utf-8")
        os.replace(side / "other", side / name)  # a different inode now sits at the name
        os.rename(side, out / "moved")
        return ident

    monkeypatch.setattr(release_job_a, "_publish_sidecar", publish_replace_move)
    with pytest.raises(OSError):
        release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert (out / "moved" / "prov.json").read_text(encoding="utf-8") == "someone else's"


def test_a_failing_publication_leaves_no_temporary_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    monkeypatch.setattr(release_job_a.os, "rename", lambda *a, **k: (_ for _ in ()).throw(OSError("boom")))
    with pytest.raises(OSError):
        release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert list(side.iterdir()) == []


def test_error_with_a_mixed_valid_and_invalid_finding_is_suppressed_as_a_whole(schema_vocab: None) -> None:
    good = release_job_a.SchemaFinding.parse(REAL_FINDING)
    bad = release_job_a.SchemaFinding("services", "type", pointer=(PRIVATE_HOST,))
    for kwargs in (
        {"code": "nix_site_model_invalid", "findings": (good, bad)},
        {"phrase": "unsupported Job A frontend", "findings": (good, bad)},
        {"code": "nix_site_model_invalid", "findings": (good, "raw_secret")},
        {"code": "nix_site_model_invalid", "findings": [good]},       # not a tuple
        {"code": "nix_site_model_invalid", "findings": ()},           # empty
        {"code": "nix_site_model_invalid", "findings": "raw_secret"},
    ):
        exc = ReleaseJobAError("x", **kwargs)
        assert (exc.code, exc.phrase, exc.reasons, exc.findings) == (None, None, (), None), kwargs
        assert exc.render_public() is None
        assert public_diagnostic(exc) == "REFUSED: job_a_diagnostic_suppressed"


def test_findings_mutated_after_construction_are_suppressed_without_an_exception(schema_vocab: None) -> None:
    good = release_job_a.SchemaFinding.parse(REAL_FINDING)
    exc = ReleaseJobAError("x", findings=(good,))
    assert public_diagnostic(exc).startswith("REFUSED: Site Model schema validation failed: site-model#services:")
    for mutated in (("raw_secret",), [good], (good, object()), (), "raw_secret", 5):
        exc.findings = mutated  # type: ignore[assignment]
        assert exc.render_public() is None
        assert public_diagnostic(exc) == "REFUSED: job_a_diagnostic_suppressed"
    exc2 = ReleaseJobAError("x", code="nix_site_model_invalid", findings=(good,))
    exc2.findings = ("raw_secret",)  # type: ignore[assignment]
    assert public_diagnostic(exc2) == "REFUSED: job_a_diagnostic_suppressed"


def test_a_wide_output_tree_is_traversed_with_descriptors_bounded_by_depth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "out"
    for i in range(70):
        (root / f"d{i:02d}" / "leaf").mkdir(parents=True)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    open_now = peak = 0
    real_open, real_close, real_dup = os.open, os.close, os.dup

    def count_open(*a: Any, **k: Any) -> int:
        nonlocal open_now, peak
        r = real_open(*a, **k)
        open_now += 1
        peak = max(peak, open_now)
        return r

    def count_dup(*a: Any, **k: Any) -> int:
        nonlocal open_now, peak
        r = real_dup(*a, **k)
        open_now += 1
        peak = max(peak, open_now)
        return r

    def count_close(f: int) -> None:
        nonlocal open_now
        real_close(f)
        open_now -= 1

    try:
        with monkeypatch.context() as mp:
            mp.setattr(release_job_a.os, "open", count_open)
            mp.setattr(release_job_a.os, "dup", count_dup)
            mp.setattr(release_job_a.os, "close", count_close)
            found = release_job_a._directory_identities_under(fd)
    finally:
        real_close(fd)
    assert len(found) == 1 + 70 * 2 and len(set(found)) == len(found)
    assert open_now == 0, "every descriptor opened by the walk was closed"
    assert peak <= 6, f"peak simultaneously open descriptors {peak} must track depth, not the 70 siblings"


@pytest.mark.parametrize("mode", [0o777, 0o775, 0o757, 0o770 | 0o002])
def test_a_group_or_world_writable_sidecar_parent_is_refused(tmp_path: Path, mode: int) -> None:
    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    os.chmod(side, mode)
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert str(err.value) == "REFUSED: provenance_out_invalid (write_failed)"
    assert list(side.iterdir()) == []


def test_the_sidecar_parent_is_locked_exclusively_across_publish_verify_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl  # noqa: PLC0415

    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    held: dict[str, bool] = {}
    where = {"dir": side}  # follows the directory when the test moves it

    def locked() -> bool:
        probe = os.open(where["dir"], os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        finally:
            os.close(probe)
        return False

    real_assert, real_unlink, real_publish = (
        release_job_a._assert_dir_fd_outside_output,
        release_job_a._unlink_if_published,
        release_job_a._publish_sidecar,
    )
    calls = {"assert": 0}

    def assert_spy(*a: Any, **k: Any) -> None:
        calls["assert"] += 1
        held[f"assert{calls['assert']}"] = locked()
        return real_assert(*a, **k)

    def publish_spy(*a: Any, **k: Any) -> tuple[int, int]:
        held["publish"] = locked()
        before = k.get("before_publication")
        if before is not None:
            def wrapped() -> None:
                held["before_publication"] = locked()
                before()
                held["after_before_publication_check"] = locked()

            k["before_publication"] = wrapped
        ident = real_publish(*a, **k)
        os.rename(side, out / "moved")  # force the post-publication failure so cleanup runs
        where["dir"] = out / "moved"
        return ident

    def unlink_spy(*a: Any, **k: Any) -> None:
        held["cleanup"] = locked()
        real_unlink(*a, **k)

    monkeypatch.setattr(release_job_a, "_assert_dir_fd_outside_output", assert_spy)
    monkeypatch.setattr(release_job_a, "_publish_sidecar", publish_spy)
    monkeypatch.setattr(release_job_a, "_unlink_if_published", unlink_spy)
    with pytest.raises(OSError):
        release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert held["publish"] and held["before_publication"] and held["after_before_publication_check"]
    assert held["assert1"] and held["cleanup"]
    probe = os.open(out / "moved", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)  # released afterwards
    finally:
        os.close(probe)


def test_a_rename_during_the_temp_write_aborts_before_the_name_is_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    real_fsync = os.fsync
    state = {"moved": False}

    def fsync_then_move(fd: int) -> None:
        real_fsync(fd)
        if not state["moved"]:
            state["moved"] = True
            os.rename(side, out / "moved")  # REAL rename while the temp file is being written

    monkeypatch.setattr(release_job_a.os, "fsync", fsync_then_move)
    with pytest.raises(OSError):
        release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert state["moved"]
    assert list((out / "moved").iterdir()) == [], "neither the name nor the temp file remains"


def _write_sidecar_with_acl_probe(tmp_path: Path) -> Path:
    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    os.chmod(side, 0o700)  # owner-only mode bits: only the ACL probe can tell the directory is not exclusive
    release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    return side


def _assert_refused_before_any_write(tmp_path: Path) -> None:
    out = tmp_path / "out"
    side = tmp_path / "side"
    with pytest.raises(ReleaseJobAError) as err:
        _write_sidecar_with_acl_probe(tmp_path)
    assert str(err.value) == "REFUSED: provenance_out_invalid (write_failed)"
    assert list(side.iterdir()) == [] and list(out.iterdir()) == []


class _FakeDarwinLibc:
    def __init__(self, *, handle: int, errno_: int = 0, entry_rc: int = 0, entry_errno: int = 0) -> None:
        self.handle, self.errno_, self.entry_rc, self.entry_errno = handle, errno_, entry_rc, entry_errno
        self.freed: list[int] = []
        self.fds: list[tuple[int, int]] = []

    def acl_get_fd_np(self, fd: int, acl_type: int) -> int:
        import ctypes  # noqa: PLC0415

        self.fds.append((fd, acl_type))
        ctypes.set_errno(self.errno_)
        return self.handle

    def acl_get_entry(self, acl: int, which: int, entry: Any) -> int:
        import ctypes  # noqa: PLC0415

        ctypes.set_errno(self.entry_errno)
        return self.entry_rc

    def acl_free(self, acl: int) -> int:
        self.freed.append(acl)
        return 0


def _as_platform(monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    import types  # noqa: PLC0415

    from tendcf import input_cache  # noqa: PLC0415

    monkeypatch.setattr(input_cache, "sys", types.SimpleNamespace(platform=platform))


def test_a_darwin_named_acl_grant_on_the_sidecar_parent_is_refused_before_any_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tendcf import input_cache  # noqa: PLC0415

    libc = _FakeDarwinLibc(handle=0xACE, entry_rc=0)  # a non-NULL ACL with an entry: another principal has rights
    _as_platform(monkeypatch, "darwin")
    monkeypatch.setattr(input_cache, "_get_darwin_acl_libc", lambda: libc)
    _assert_refused_before_any_write(tmp_path)
    assert libc.freed == [0xACE], "the ACL handle is freed"
    assert libc.fds and libc.fds[0][1] == 0x00000100, "ACL_TYPE_EXTENDED on the opened directory descriptor"


@pytest.mark.parametrize("fake", [
    {"handle": 0, "errno_": 2},                          # NULL + ENOENT: no extended ACL
    {"handle": 0, "errno_": errno.EOPNOTSUPP},           # NULL + EOPNOTSUPP: not supported on this fs
    {"handle": 0xACE, "entry_rc": -1, "entry_errno": 22},  # an empty ACL (EINVAL: no first entry)
])
def test_a_darwin_sidecar_parent_without_acl_entries_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: dict[str, int]
) -> None:
    from tendcf import input_cache  # noqa: PLC0415

    libc = _FakeDarwinLibc(**fake)
    _as_platform(monkeypatch, "darwin")
    monkeypatch.setattr(input_cache, "_get_darwin_acl_libc", lambda: libc)
    side = _write_sidecar_with_acl_probe(tmp_path)
    assert (side / "prov.json").is_file()
    # probed twice (once under the lock before any write, once just before publication); every handle freed
    assert libc.freed == ([fake["handle"]] * 2 if fake["handle"] else [])


@pytest.mark.parametrize(("rc", "err"), [(-1, 0), (1, errno.EINVAL), (1, 0), (2, errno.EIO), (-1, errno.EIO), (-1, errno.ENOENT)])
def test_a_darwin_acl_entry_lookup_other_than_minus_one_einval_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rc: int, err: int
) -> None:
    from tendcf import input_cache  # noqa: PLC0415

    libc = _FakeDarwinLibc(handle=0xACE, entry_rc=rc, entry_errno=err)
    _as_platform(monkeypatch, "darwin")
    monkeypatch.setattr(input_cache, "_get_darwin_acl_libc", lambda: libc)
    _assert_refused_before_any_write(tmp_path)
    assert libc.freed == [0xACE], "the ACL handle is freed on every refusal"


def test_a_darwin_acl_probe_error_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tendcf import input_cache  # noqa: PLC0415

    libc = _FakeDarwinLibc(handle=0, errno_=5)  # NULL + EIO: the probe could not run
    _as_platform(monkeypatch, "darwin")
    monkeypatch.setattr(input_cache, "_get_darwin_acl_libc", lambda: libc)
    _assert_refused_before_any_write(tmp_path)


def test_a_darwin_acl_symbol_missing_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tendcf import input_cache  # noqa: PLC0415

    def no_libc() -> Any:
        raise input_cache.InputCacheError("cannot load macOS ACL inspection routines")

    _as_platform(monkeypatch, "darwin")
    monkeypatch.setattr(input_cache, "_get_darwin_acl_libc", no_libc)
    _assert_refused_before_any_write(tmp_path)


_MINIMAL_ACL = (2).to_bytes(4, "little") + b"".join(
    tag.to_bytes(2, "little") + perm.to_bytes(2, "little") + (0xFFFFFFFF).to_bytes(4, "little")
    for tag, perm in ((0x01, 7), (0x04, 0), (0x20, 0))
)
_NAMED_USER_ACL = (2).to_bytes(4, "little") + b"".join(
    tag.to_bytes(2, "little") + perm.to_bytes(2, "little") + ident.to_bytes(4, "little")
    for tag, perm, ident in ((0x01, 7, 0xFFFFFFFF), (0x02, 7, 1234), (0x04, 0, 0xFFFFFFFF), (0x10, 7, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF))
)


def _fake_xattrs(monkeypatch: pytest.MonkeyPatch, values: dict[str, bytes | int], listed: list[str] | None = None) -> None:
    """`values` maps an attribute to its bytes, or to an errno raised instead."""
    from tendcf import input_cache  # noqa: PLC0415

    def getxattr(fd: int, name: str) -> bytes:
        v = values.get(name, errno.ENODATA)
        if isinstance(v, int):
            raise OSError(v, os.strerror(v))
        return v

    def listxattr(fd: int) -> list[str]:
        return list(listed or [])

    monkeypatch.setattr(input_cache.os, "getxattr", getxattr, raising=False)
    monkeypatch.setattr(input_cache.os, "listxattr", listxattr, raising=False)
    _as_platform(monkeypatch, "linux")


@pytest.mark.parametrize("values", [
    {"system.posix_acl_access": _NAMED_USER_ACL},     # a named user entry: not minimal
    {"system.posix_acl_default": _MINIMAL_ACL},       # any default ACL is inherited by new entries
    {"system.nfs4_acl": b"\x00"},
    {"system.posix_acl_access": errno.EIO},           # the probe itself failed
    {"system.posix_acl_default": errno.EACCES},
])
def test_a_linux_acl_on_the_sidecar_parent_is_refused_or_fails_closed_before_any_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, values: dict[str, bytes | int]
) -> None:
    _fake_xattrs(monkeypatch, values)
    _assert_refused_before_any_write(tmp_path)


@pytest.mark.parametrize("values", [
    {},                                                                    # ENODATA for every ACL attribute
    {a: errno.EOPNOTSUPP for a in ("system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl", "system.richacl")},
    {"system.posix_acl_access": _MINIMAL_ACL},                             # base entries only: equals the mode bits
])
def test_a_linux_sidecar_parent_without_extended_acls_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, values: dict[str, bytes | int]
) -> None:
    _fake_xattrs(monkeypatch, values)
    side = _write_sidecar_with_acl_probe(tmp_path)
    assert (side / "prov.json").is_file()


@pytest.mark.parametrize("platform", ["freebsd14", "openbsd7", "win32", "sunos5"])
def test_an_unknown_platform_fails_closed_for_the_sidecar_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    _as_platform(monkeypatch, platform)
    _assert_refused_before_any_write(tmp_path)


def test_the_acl_probe_runs_on_the_locked_directory_before_the_temp_file_is_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl  # noqa: PLC0415

    out = tmp_path / "out"
    out.mkdir()
    side = tmp_path / "side"
    side.mkdir()
    seen: dict[str, object] = {}

    def probe(fd: int, display: Path) -> None:
        other = os.open(side, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            seen.setdefault("locked", False)
        except BlockingIOError:
            seen.setdefault("locked", True)
        finally:
            os.close(other)
        seen.setdefault("entries_at_first_probe", sorted(p.name for p in side.iterdir()))

    monkeypatch.setattr(release_job_a, "_assert_no_fd_acls", probe)
    release_job_a._write_provenance_file((side, "prov.json"), {"frontend": "nix"}, {"k": "v"}, out, [_ident(out)])
    assert seen["locked"] is True and seen["entries_at_first_probe"] == []


# --- (6) argparse errors never reach the terminal: both entry points -------------------------------


@pytest.mark.parametrize("entry_point", ["tendcf.cli", "release_job_a.main"])
@pytest.mark.parametrize("bad", [
    lambda s: ["release-job-a", f"--{s}-unknown-flag", s],
    lambda s: ["release-job-a", "--site", s, "--frontend", s],                 # invalid choice echoes the value
    lambda s: ["release-job-a", "--site"],                                      # missing value
    lambda s: ["release-job-a", "--site", s],                                   # missing required options
    lambda s: ["release-job-a", s],                                             # unexpected positional
    lambda s: ["release", "compile-fleet", f"--{s}"],
    lambda s: ["release", "compile-fleet", "--frontend", s],
    lambda s: ["release", s],
])
def test_argparse_errors_are_opaque_through_both_entry_points(
    capsys: pytest.CaptureFixture[str], entry_point: str, bad
) -> None:
    argv = bad(SENTINEL)
    run = cli_main if entry_point == "tendcf.cli" else release_job_a.main
    with pytest.raises(SystemExit) as exit_info:
        run(argv)
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "REFUSED: job_a_cli_usage_error\n"
    assert SENTINEL not in captured.err and "usage:" not in captured.err


@pytest.mark.parametrize("prefix", [
    [f"--{SENTINEL}"], [f"--{SENTINEL}", "x"], ["-Z", SENTINEL], [f"--{SENTINEL}=1"],
])
@pytest.mark.parametrize("command", [["release-job-a"], ["release", "compile-fleet"], ["release"]])
def test_leading_unknown_option_before_the_job_a_command_is_opaque_on_the_main_cli(
    capsys: pytest.CaptureFixture[str], prefix: list[str], command: list[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli_main([*prefix, *command, "--site", SENTINEL])
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "REFUSED: job_a_cli_usage_error\n"
    assert SENTINEL not in captured.err


# --- L6: one opaque diagnostic boundary across the whole entry point -------------------------------


def _assert_opaque(text: str, tmp_path: Path) -> None:
    assert SENTINEL not in text
    assert str(tmp_path) not in text
    assert PRIVATE_HOST not in text and "mac2" not in text
    assert "\n" not in text.rstrip("\n")


def _leak_site(tmp_path: Path, fleet: str) -> Path:
    site = tmp_path / f"{SENTINEL}-site"
    site.mkdir()
    for name in MODEL_FILES.values():
        shutil.copy(EXAMPLE_SITE / name, site / name)
    (site / "trust.json").write_text("{}", encoding="utf-8")
    (site / "fleet.yml").write_text(fleet, encoding="utf-8")
    return site


def _host(**over: str) -> str:
    fields = {"host": PRIVATE_HOST, "platform": "macos", "supervisor": "launchd",
              "host_key": HOST_KEY, "device_trust": "trust.json", "target_slug": "mac", **over}
    first, *rest = [f"{k}: {v}" for k, v in fields.items()]
    return "hosts:\n  - " + first + "\n" + "".join(f"    {line}\n" for line in rest)


@pytest.mark.parametrize(("fleet", "expected"), [
    (f"hosts: [{SENTINEL}: : :\n", "REFUSED: fleet_manifest_invalid (unparseable)"),
    (_host(supervisor=SENTINEL), "REFUSED: fleet_manifest_invalid (supervisor_unsupported) fleet_index=0"),
    (_host(target_slug=f"{SENTINEL}/bad"), "REFUSED: fleet_manifest_invalid (target_slug_invalid) fleet_index=0"),
    (_host(device_trust=f"../{SENTINEL}"), "REFUSED: fleet_manifest_invalid (device_trust_path_invalid) fleet_index=0"),
    (_host(device_trust=f"/{SENTINEL}"), "REFUSED: fleet_manifest_invalid (device_trust_path_invalid) fleet_index=0"),
    (_host(host_key=SENTINEL), "REFUSED: fleet_manifest_invalid (host_key_invalid) fleet_index=0"),
    (_host() + _host().replace("hosts:\n", ""), "REFUSED: fleet_manifest_invalid (duplicate_host_key_or_slug)"),
    (f"hosts: {SENTINEL}\n", "REFUSED: fleet_manifest_invalid (hosts_missing)"),
    (_host() + f"    users: {SENTINEL}\n", "REFUSED: fleet_manifest_invalid (users_invalid) fleet_index=0"),
])
def test_fleet_manifest_failures_are_opaque(tmp_path: Path, fleet: str, expected: str) -> None:
    site = _leak_site(tmp_path, fleet)
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == expected
    _assert_opaque(text, tmp_path)
    assert public_diagnostic(ReleaseJobAError(text)) == text


def test_fleet_manifest_missing_is_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    text = _refused(_kwargs(site, tmp_path / "out", fleet_manifest_path=site / f"{SENTINEL}-absent.yml"))
    assert text == "REFUSED: fleet_manifest_invalid (unreadable)"


def test_lockfile_failures_are_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    bad = tmp_path / f"{SENTINEL}-site.lock"
    bad.write_text(f'{{"{SENTINEL}": "{SENTINEL}"', encoding="utf-8")
    for lock, expected in (
        (bad, "REFUSED: site_lock_load_failed (lockfile_error)"),
        (tmp_path / f"{SENTINEL}-missing.lock", "REFUSED: site_lock_load_failed (os_error)"),
    ):
        text = _refused(_kwargs(site, tmp_path / "out", site_lock_path=lock))
        assert text == expected
        _assert_opaque(text, tmp_path)


def test_site_lock_with_valid_json_but_wrong_shape_is_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    bad = tmp_path / "shape.lock"
    bad.write_text(json.dumps({SENTINEL: [SENTINEL]}), encoding="utf-8")
    text = _refused(_kwargs(site, tmp_path / "out", site_lock_path=bad))
    assert text.startswith("REFUSED: site_lock_load_failed")
    _assert_opaque(text, tmp_path)


def test_caller_supplied_identifiers_are_never_echoed(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    for key, value in (("site_repo", f"http://{SENTINEL}"), ("job_a_run_id", f"{SENTINEL}\n bad"),
                       ("frontend", SENTINEL)):
        text = _refused(_kwargs(site, tmp_path / "out", **{key: value}))
        _assert_opaque(text, tmp_path)


def test_input_cache_failure_is_opaque(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    text = _refused(_kwargs(site, tmp_path / "out", input_cache_dir=Path(f"../{SENTINEL}")))
    assert text == "REFUSED: invalid --input-cache"


def test_nix_entry_recipe_path_is_opaque(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, ran = _stub(tmp_path, _model())
    for entry, expected in ((f"../{SENTINEL}.nix", "REFUSED: nix_entry_invalid"),
                            (f"{SENTINEL}-absent.nix", "REFUSED: nix_recipe_invalid (entry_missing)")):
        text = _refused(_nix_kwargs(tmp_path, site, stub, nix_entry=entry))
        assert text == expected
        _assert_opaque(text, tmp_path)
    assert not ran.exists()


def test_evaluator_failure_with_sentinel_stderr_is_opaque(tmp_path: Path) -> None:
    site = _site(tmp_path)
    stub, _ = _stub(tmp_path, _model(), extra=f"sys.stderr.write({SENTINEL!r}); sys.exit(3)")
    text = _refused(_nix_kwargs(tmp_path, site, stub))
    assert text == "REFUSED: nix_eval_failed (exit 3)"


def test_unexpected_exceptions_become_a_fixed_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _leak_site(tmp_path, _host())

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError(f"{tmp_path}/{SENTINEL}")

    monkeypatch.setattr(release_job_a, "_load_yaml_site_model", boom)
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == "REFUSED: job_a_unexpected_error"


def test_unparseable_recipe_yaml_does_not_leak(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _host())
    (site / "services.yml").write_text(f"{SENTINEL}: [unclosed\n", encoding="utf-8")
    text = _refused(_kwargs(site, tmp_path / "out"))
    _assert_opaque(text, tmp_path)
    assert text.startswith("REFUSED: ")


def _two_host_fleet() -> str:
    second = _host(host="mac2-private", host_key="ed25519:" + "1" * 64, target_slug="mac2-slug")
    return _host() + second.replace("hosts:\n", "")


def test_compile_stage_failures_name_only_a_target_index_never_the_host_or_slug(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _leak_site(tmp_path, _two_host_fleet())

    def fail_second(model: object, host: Any, *a: object, **k: object) -> _FakeResult:
        if host.name == "mac2-private":
            raise ValueError(f"/private/{SENTINEL} mac2-private")
        return _FakeResult()

    monkeypatch.setattr(release_job_a, "compile_host", fail_second)
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text.startswith("REFUSED: job_a_compile_failed (") and text.endswith(" target_index=1")
    for private in ("mac2", PRIVATE_HOST, SENTINEL, str(tmp_path)):
        assert private not in text
    assert public_diagnostic(ReleaseJobAError(text)) == text


def test_device_trust_failure_names_only_a_target_index(tmp_path: Path) -> None:
    site = _leak_site(tmp_path, _two_host_fleet())
    (site / "trust.json").write_bytes(b"\xff" + SENTINEL.encode())
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == "REFUSED: device_trust_invalid target_index=0"


def test_output_write_failures_never_carry_a_slug_or_filename(
    tmp_path: Path, fake_compile: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _leak_site(tmp_path, _host())
    out = tmp_path / "out"
    (out / "targets").mkdir(parents=True)
    (out / "targets" / "mac.goal.json").symlink_to(tmp_path / f"{SENTINEL}-elsewhere")
    text = _refused(_kwargs(site, out))
    assert text.startswith("REFUSED: output_write_failed (goal_file, ")
    assert text.endswith(") target_index=0")
    for private in ("mac.goal", SENTINEL, str(tmp_path)):
        assert private not in text


@pytest.mark.parametrize(("mutate", "code"), [
    (lambda p: (p / "ln.cf").symlink_to(p / "a.cf"), "symlink"),
    (lambda p: os.mkfifo(p / "pipe.cf"), "non_regular"),
])
def test_policy_tar_failures_use_fixed_codes_without_filenames(tmp_path: Path, mutate, code: str) -> None:
    policy = tmp_path / f"policy-{SENTINEL}"
    policy.mkdir()
    (policy / "a.cf").write_text("bundle agent a {}\n")
    mutate(policy)
    with pytest.raises(ReleaseJobAError) as err:
        release_job_a.build_deterministic_policy_tar(policy, tmp_path / "out.tar")
    text = str(err.value)
    assert text == f"REFUSED: policy_tree_unreadable ({code})"
    for private in ("bad name", "ln.cf", "pipe.cf", SENTINEL):
        assert private not in text


def test_cli_never_prints_raw_exceptions_or_unsafe_messages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _leak_site(tmp_path, _host())
    argv = [
        "release-job-a", "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(tmp_path / "out"), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-4",
    ]
    for raised, expected in (
        (KeyError(f"{tmp_path}/{SENTINEL}"), "REFUSED: job_a_unexpected_error\n"),
        (OSError(2, SENTINEL, f"{tmp_path}/{SENTINEL}"), "REFUSED: job_a_unexpected_error\n"),
        (ReleaseJobAError(f"REFUSED: {SENTINEL}\n{tmp_path}\x1b[31m"), "REFUSED: job_a_diagnostic_suppressed\n"),
        (ReleaseJobAError("something else entirely"), "REFUSED: job_a_diagnostic_suppressed\n"),
    ):
        def boom(_raised: BaseException = raised, **_k: object) -> None:
            raise _raised

        monkeypatch.setattr(release_job_a, "compile_fleet_job_a", boom)
        assert cli_main(argv) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == expected
        _assert_opaque(captured.err, tmp_path)


@pytest.mark.parametrize("message", [
    "REFUSED: nix_recipe_invalid (recipe_set_symlink)",
    "REFUSED: job_a_compile_failed (v11_budget_exceeded) target_index=1",
    "REFUSED: fleet_manifest_invalid (hosts_missing)",
    "REFUSED: fleet_manifest_invalid (host_key_invalid) fleet_index=12",
    "REFUSED: output_write_failed (goal_file, os_error) target_index=0",
    "REFUSED: nix_eval_failed (exit 3)",
    "REFUSED: device_trust_invalid target_index=7",
    "REFUSED: job_a_cli_usage_error",
    "REFUSED: --site-repo must be an https:// URL",
])
def test_public_diagnostic_renders_closed_vocabulary_messages(message: str) -> None:
    assert public_diagnostic(ReleaseJobAError(message)) == message


def test_public_diagnostic_renders_from_explicit_typed_fields_not_from_the_message_text() -> None:
    exc = ReleaseJobAError(f"{SENTINEL} /home/private/path", code="nix_recipe_invalid", reasons=("recipe_set_symlink",))
    assert public_diagnostic(exc) == "REFUSED: nix_recipe_invalid (recipe_set_symlink)"
    exc = ReleaseJobAError("anything", code="job_a_compile_failed", reasons=("compile_error",), index=4,
                           index_kind="target_index")
    assert public_diagnostic(exc) == "REFUSED: job_a_compile_failed (compile_error) target_index=4"
    assert exc.code == "job_a_compile_failed" and exc.index == 4


@pytest.mark.parametrize("message", [
    "REFUSED: my_secret_host",                                     # lowercase private slug as a code
    "REFUSED: fixed_code (a_b)",                                   # well-formed but not in the closed set
    f"REFUSED: nix_recipe_invalid ({SENTINEL.lower()})",           # lowercase private token as a reason
    "REFUSED: nix_recipe_invalid (my_secret_host)",
    "REFUSED: job_a_compile_failed (my_secret_host) target_index=1",
    "REFUSED: fleet_manifest_invalid (hosts_missing, my_secret_host)",
    "REFUSED: job_a_compile_failed (compile_error) host=mac",
    "REFUSED: job_a_compile_failed (compile_error) target_index=abc",
    "REFUSED: device_trust_invalid (host=mac)",
    "REFUSED: Site Model schema validation failed: /etc/secret/path",
    "REFUSED: Site Model schema validation failed: site-model#services: /etc/secret/path",
    "schema validation failed: /etc/secret/path",
    "REFUSED: " + "x" * (release_job_a.DIAGNOSTIC_MAX_CHARS + 1),
    "REFUSED: cannot safely write targets/trees/abc",
    "REFUSED: relpath ../private/secret.yml is bad",
    "REFUSED: fixed_code\nsecond line",
    "REFUSED: nix_recipe_invalid (recipe_set_symlink) \x1b[31m",
    "no prefix at all",
    "",
])
def test_public_diagnostic_suppresses_anything_outside_the_closed_vocabulary(message: str) -> None:
    exc = ReleaseJobAError(message)
    assert exc.render_public() is None
    assert public_diagnostic(exc) == "REFUSED: job_a_diagnostic_suppressed"


REAL_FINDING = (
    "site-model#services: /services/*/name: schema_violation (type) schema=/properties/services/items expected=string"
)


@pytest.fixture
def schema_vocab() -> None:
    from tendcf.sitemodel import Schemas  # noqa: PLC0415

    release_job_a.register_schema_vocabulary(Schemas(REPO / "schema"))


def test_schema_findings_render_only_from_validated_structured_findings(schema_vocab: None) -> None:
    finding = release_job_a.SchemaFinding.parse(REAL_FINDING)
    assert finding is not None and finding.is_valid()
    assert finding.keyword == "type" and finding.expected == ("string",)
    assert finding.pointer == ("services", "*", "name")
    assert public_diagnostic(ReleaseJobAError("anything", findings=(finding,))) == (
        f"REFUSED: Site Model schema validation failed: {REAL_FINDING}"
    )


@pytest.mark.parametrize("bad", [
    REAL_FINDING,                                                      # preformatted strings are never accepted
    "site-model#services: /etc/secret/path",
    (REAL_FINDING,),                                                   # nor a tuple of strings
])
def test_raw_or_preformatted_finding_strings_are_suppressed(schema_vocab: None, bad: Any) -> None:
    assert public_diagnostic(ReleaseJobAError("x", findings=bad)) == "REFUSED: job_a_diagnostic_suppressed"


@pytest.mark.parametrize("make", [
    lambda: release_job_a.SchemaFinding("services", "type", pointer=(PRIVATE_HOST,)),
    lambda: release_job_a.SchemaFinding("services", "type", pointer=("services", "/etc/secret")),
    lambda: release_job_a.SchemaFinding("services", "type", schema_pointer=(PRIVATE_HOST, "items")),
    lambda: release_job_a.SchemaFinding("services", "required", missing=(PRIVATE_HOST,)),
    lambda: release_job_a.SchemaFinding("services", "type", expected=(PRIVATE_HOST,)),
    lambda: release_job_a.SchemaFinding("services", PRIVATE_HOST),
    lambda: release_job_a.SchemaFinding(PRIVATE_HOST, "type"),
    lambda: release_job_a.SchemaFinding("services", "type", pointer=(True,)),
    lambda: release_job_a.SchemaFinding("services", "type", pointer=(-1,)),
    lambda: release_job_a.SchemaFinding("services", "type", pointer=(b"services",)),
    lambda: release_job_a.SchemaFinding("services", "type", pointer=("<redacted>",)),
    lambda: release_job_a.SchemaFinding("services", "type", pointer=("a",) * (release_job_a.MAX_FINDING_SEGMENTS + 1)),
])
def test_a_finding_with_an_unapproved_segment_is_invalid_and_suppressed(schema_vocab: None, make) -> None:
    finding = make()
    assert not finding.is_valid() and finding.render() is None
    good = release_job_a.SchemaFinding.parse(REAL_FINDING)
    for findings in ((finding,), (good, finding)):
        exc = ReleaseJobAError("x", findings=findings)
        assert exc.findings is None and exc.render_public() is None
        assert public_diagnostic(exc) == "REFUSED: job_a_diagnostic_suppressed"
        assert PRIVATE_HOST not in public_diagnostic(exc)


def test_a_private_name_cannot_be_added_to_the_vocabulary_from_recipe_text(schema_vocab: None) -> None:
    line = f"site-model#services: /services/{PRIVATE_HOST}/name: schema_violation (type) schema=/properties/services/items expected=string"
    assert release_job_a.SchemaFinding.parse(line) is None
    assert release_job_a.schema_findings_from_problems([REAL_FINDING, line]) is None


def test_an_unrepresentable_schema_problem_refuses_with_a_fixed_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = _yaml_site(tmp_path)
    (site / "services.yml").write_text(f"services: {SENTINEL.lower()}\n", encoding="utf-8")
    monkeypatch.setattr(release_job_a, "validate_site_model", lambda *a, **k: [f"site-model#services: /{PRIVATE_HOST}"])
    text = _refused(_kwargs(site, tmp_path / "out"))
    assert text == "REFUSED: site_model_schema_invalid"
    assert public_diagnostic(ReleaseJobAError(text)) == text


def test_a_real_schema_failure_is_reported_through_structured_findings(tmp_path: Path) -> None:
    site = _yaml_site(tmp_path)
    (site / "services.yml").write_text(f"services: {SENTINEL.lower()}\n", encoding="utf-8")
    with pytest.raises(ReleaseJobAError) as err:
        compile_fleet_job_a(**_kwargs(site, tmp_path / "out"))
    assert err.value.findings, "schema findings are carried as structured findings"
    text = public_diagnostic(err.value)
    assert text.startswith("REFUSED: Site Model schema validation failed: site-model#")
    assert SENTINEL.lower() not in text and str(tmp_path) not in text


def test_public_diagnostic_non_job_a_errors_become_a_fixed_code() -> None:
    assert public_diagnostic(ValueError(SENTINEL)) == "REFUSED: job_a_unexpected_error"
    assert public_diagnostic(KeyError("REFUSED: nix_recipe_invalid (recipe_set_symlink)")) == "REFUSED: job_a_unexpected_error"


def test_device_trust_and_compile_stage_diagnostics_stay_opaque_via_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    site = _leak_site(tmp_path, _host())
    (site / "trust.json").write_bytes(b"\xff" + SENTINEL.encode())
    rc = cli_main([
        "release-job-a", "--site", str(site), "--fleet", str(site / "fleet.yml"), "--site-lock", str(SITE_LOCK),
        "--output-dir", str(tmp_path / "out"), "--site-repo", "https://github.com/example/tendcf-private-home",
        "--head-commit", "a" * 40, "--head-tree", "b" * 40, "--job-a-run-id", "gha-206-5",
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == "REFUSED: device_trust_invalid target_index=0\n"
    _assert_opaque(captured.out + captured.err, tmp_path)
