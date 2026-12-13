"""Issue #206 (`E7`/`E8`/`E11`/`L6`): Job A pre-evaluation recipe eligibility, executable identity,
no-network provenance and a uniform opaque diagnostic boundary.

Stub `nix-instantiate` executables here record whether they ran, so every
"refused before evaluation" claim is checked by the absence of that marker.
Digests, option sets and file modes are computed independently in the tests
(never by calling the function under test) so a bug cannot confirm itself.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
import rfc8785
import yaml

from tendcf import release_job_a
from tendcf.cli import main as cli_main
from tendcf.plugins import load_plugin
from tendcf.release_job_a import ReleaseJobAError, compile_fleet_job_a, public_diagnostic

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
    """Independent re-implementation of the tree pin: sha256 of canonical `{"files": {relpath: sha256}}`."""
    files = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if rel.parts[0] == ".git" or not p.is_file():
            continue
        files[rel.as_posix()] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
    body = json.dumps({"files": files}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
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


def test_pins_require_the_nix_frontend(tmp_path: Path) -> None:
    site = _site(tmp_path)
    text = _refused(_kwargs(site, tmp_path / "out", nix_executable_sha256="sha256:" + "1" * 64))
    assert text == "REFUSED: Nix digest pins require --frontend nix"


def _auth(path: Path | str, pin: str | None = None):
    return release_job_a._authenticate_nix_executable(path, pin)


def test_relative_and_traversal_executable_paths_are_refused(tmp_path: Path) -> None:
    for bad, reason in (("nix-instantiate", "not_absolute"), (str(tmp_path / "a" / ".." / "b"), "traversal")):
        with pytest.raises(ReleaseJobAError) as err:
            _auth(bad)
        assert str(err.value) == f"REFUSED: nix_executable_invalid ({reason})"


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


def test_directory_and_missing_executables_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ReleaseJobAError, match=r"not_executable_regular_file"):
        _auth(tmp_path)
    with pytest.raises(ReleaseJobAError) as err:
        _auth(tmp_path / f"{SENTINEL}-missing")
    assert str(err.value) == "REFUSED: nix_executable_invalid (unreadable)"


def test_fifo_executable_is_refused_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "nix-fifo"
    os.mkfifo(fifo, 0o500)
    with pytest.raises(ReleaseJobAError) as err:
        _auth(fifo)  # a blocking open(O_RDONLY) of a FIFO with no writer would hang here
    assert str(err.value) == "REFUSED: nix_executable_invalid (not_executable_regular_file)"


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


def test_symlink_hop_in_an_untrusted_directory_is_refused(tmp_path: Path) -> None:
    stub, _ = _stub(tmp_path, {})
    open_dir = tmp_path / "open"
    open_dir.mkdir()
    (open_dir / "nix").symlink_to(stub)
    open_dir.chmod(0o777)
    with pytest.raises(ReleaseJobAError, match="untrusted_path_component"):
        _auth(open_dir / "nix")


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


def test_retargeting_the_symlink_during_evaluation_is_refused(tmp_path: Path) -> None:
    link_dir = tmp_path / "bin"
    link_dir.mkdir(mode=0o700)
    link = link_dir / "nix-instantiate"
    stub2, _ = _stub(tmp_path, _model(), extra="# different bytes\n", name="nix-two")
    flip = f"os.unlink({str(link)!r}); os.symlink({str(stub2)!r}, {str(link)!r})\n"
    stub1, ran1 = _stub(tmp_path, _model(), extra=flip, name="nix-one")
    link.symlink_to(stub1)
    site = _site(tmp_path)
    text = _refused(_nix_kwargs(tmp_path, site, link))
    assert ran1.exists()
    assert text == "REFUSED: nix_executable_changed_during_evaluation"
    assert not (tmp_path / "out").exists()


def test_execution_is_bound_to_the_verified_path_not_the_current_symlink_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good, ran_good = _stub(tmp_path, _model(), name="nix-good")
    evil, ran_evil = _stub(tmp_path, _model(), name="nix-evil")
    link_dir = tmp_path / "bin"
    link_dir.mkdir(mode=0o700)
    link = link_dir / "nix-instantiate"
    link.symlink_to(good)
    real_factory = release_job_a._make_launch_validator

    def flipping_factory(**kw: Any) -> Any:
        inner = real_factory(**kw)

        def validate(argv: list[str], env: dict[str, str]) -> None:
            inner(argv, env)
            link.unlink()  # swap the path right before spawn, after verification
            link.symlink_to(evil)

        return validate

    monkeypatch.setattr(release_job_a, "_make_launch_validator", flipping_factory)
    site = _site(tmp_path)
    text = _refused(_nix_kwargs(tmp_path, site, link))
    assert ran_good.exists(), "the verified file ran"
    assert not ran_evil.exists(), "the swapped-in file must never run"
    assert text == "REFUSED: nix_executable_changed_during_evaluation"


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


def _good_env(tmp_path: Path) -> dict[str, str]:
    home = str(tmp_path / "home")
    return {
        "PATH": os.defpath, "HOME": home, "TMPDIR": home, "LC_ALL": "C", "LANG": "C", "TZ": "UTC",
        "NIX_PATH": "", "NIX_CONF_DIR": home + "/nix-conf", "NIX_USER_CONF_FILES": home + "/nix.conf",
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


@pytest.mark.parametrize("env_change", [
    {"NIX_PATH": "nixpkgs=/x"}, {"PATH": "/usr/bin"}, {"EXTRA": "1"}, {"NIX_CONF_DIR": "/etc/nix"},
])
def test_child_environment_drift_is_refused(tmp_path: Path, env_change: dict[str, str]) -> None:
    staged, fd = _staged_for(tmp_path)
    try:
        validate = release_job_a._make_launch_validator(
            spelled_exe="/pinned/nix", staged=staged, entry_relpath="site.nix", record={}
        )
        with pytest.raises(ReleaseJobAError, match="nix_no_network_policy_violated"):
            validate(_good_argv("/pinned/nix", staged), {**_good_env(tmp_path), **env_change})
    finally:
        os.close(fd)
        staged.cleanup()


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
    "REFUSED: fixed_code (a_b)",
    "REFUSED: fixed_code (a_b) target_index=3",
    "REFUSED: fixed_code fleet_index=12",
    "REFUSED: nix_recipe_invalid (recipe_set_symlink)",
    "REFUSED: job_a_compile_failed (v11_budget_exceeded) target_index=1",
    "REFUSED: nix_eval_failed (exit 3)",
])
def test_public_diagnostic_passes_the_allowlisted_grammar(message: str) -> None:
    assert public_diagnostic(ReleaseJobAError(message)) == message


@pytest.mark.parametrize("message", [
    "REFUSED: " + "x" * (release_job_a.DIAGNOSTIC_MAX_CHARS + 1),
    f"REFUSED: fixed_code ({SENTINEL})",                       # uppercase / unlisted free text in the reason
    "REFUSED: fixed_code (host=my-private-host)",
    "REFUSED: fixed_code (path=/home/user/secret)",
    "REFUSED: fixed_code target_index=abc",
    "REFUSED: fixed_code host=mac",
    "REFUSED: device_trust_invalid (host=mac)",
    "REFUSED: cannot safely write targets/trees/abc",
    "REFUSED: relpath ../private/secret.yml is bad",
    "REFUSED: fixed_code\nsecond line",
    "REFUSED: fixed_code \x1b[31m",
    "no prefix at all",
    "",
])
def test_public_diagnostic_suppresses_anything_outside_the_grammar(message: str) -> None:
    assert public_diagnostic(ReleaseJobAError(message)) == "REFUSED: job_a_diagnostic_suppressed"


def test_public_diagnostic_non_job_a_errors_become_a_fixed_code() -> None:
    assert public_diagnostic(ValueError(SENTINEL)) == "REFUSED: job_a_unexpected_error"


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
