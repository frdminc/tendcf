"""Shared helpers for the one-host device observations (tendcf issue 137).

Test-only. Stdlib only. Everything these helpers create lives inside one
private scratch directory that they made themselves; cleanup refuses to
remove any directory that does not carry this harness's sentinel.
"""

from __future__ import annotations

import datetime
import getpass
import grp
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SENTINEL = ".tendcf-evidence-workspace"


def refuse_root() -> None:
    """These fixtures are for an unprivileged user in a disposable directory."""
    if os.geteuid() == 0:
        sys.exit("refusing to run as root: use an unprivileged user")


def load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except (FileNotFoundError, PermissionError):
        return None


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Workspace:
    """A private scratch directory owned by one run."""

    def __init__(self, keep: bool = False) -> None:
        # realpath: macOS's $TMPDIR is behind a symlink (/var -> /private/var).
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="tendcf-evidence-")))
        self.root.chmod(0o700)
        (self.root / SENTINEL).write_text(f"{os.getpid()}\n", encoding="ascii")
        self.keep = keep
        self.cleanup_result = "not run"

    def __enter__(self) -> "Workspace":
        return self

    def __exit__(self, *exc: object) -> None:
        self.cleanup()

    def cleanup(self) -> str:
        if self.cleanup_result != "not run":
            return self.cleanup_result
        if self.keep:
            self.cleanup_result = f"kept on request: {self.root}"
        elif not (self.root / SENTINEL).is_file():
            self.cleanup_result = "refused: sentinel missing, nothing removed"
        else:
            for dirpath, dirnames, filenames in os.walk(self.root):
                # A scenario may leave a file unreadable on purpose.
                for name in dirnames + filenames:
                    entry = Path(dirpath) / name
                    if not entry.is_symlink():
                        entry.chmod(entry.stat().st_mode | 0o600 | (0o100 if entry.is_dir() else 0))
            shutil.rmtree(self.root)
            self.cleanup_result = "removed" if not self.root.exists() else "removal failed"
        return self.cleanup_result


def _git(*args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(REPO), *args], capture_output=True, text=True, check=False
    )
    return done.stdout.strip() if done.returncode == 0 else f"unknown (git rc={done.returncode})"


class Recorder:
    """Collect steps and checks; a failed check is recorded, never hidden."""

    def __init__(self, observation: str, components: list[Path], extra: dict[str, Any]) -> None:
        self.doc: dict[str, Any] = {
            "observation": observation,
            "started_utc": utc_now(),
            "source": {
                "head": _git("rev-parse", "HEAD"),
                # Tracked or untracked changes in anything the run executes.
                "dirty_paths": _git(
                    "status", "--porcelain", "--", "tools", "policy", "tests/evidence/device",
                    "tests/policy/fixtures/test-done.cf", "tests/approval/_ed25519_test_signer.py",
                    "overlay/fork.json", ":(exclude)tests/evidence/device/records",
                ).splitlines(),
                "component_sha256": {
                    str(p.relative_to(REPO)): sha256_file(p) for p in components
                },
            },
            "platform": {
                "system": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
                "python": platform.python_version(),
                "euid_is_root": os.geteuid() == 0,
            },
            **extra,
            "scenarios": [],
        }
        self._scenario: dict[str, Any] | None = None

    def scenario(self, name: str, boundary: str) -> None:
        self._scenario = {"name": name, "boundary": boundary, "steps": [], "checks": []}
        self.doc["scenarios"].append(self._scenario)

    def step(self, name: str, **fields: Any) -> None:
        assert self._scenario is not None
        self._scenario["steps"].append({"step": name, **fields})

    def check(self, what: str, expected: Any, observed: Any) -> bool:
        assert self._scenario is not None
        ok = expected == observed
        self._scenario["checks"].append(
            {"check": what, "expected": expected, "observed": observed, "ok": ok}
        )
        return ok

    def finish(self, workspace: Workspace, out: Path | None) -> int:
        checks = [c for s in self.doc["scenarios"] for c in s["checks"]]
        failed = [c for c in checks if not c["ok"]]
        self.doc["finished_utc"] = utc_now()
        self.doc["summary"] = {
            "scenarios": len(self.doc["scenarios"]),
            "checks": len(checks),
            "failed": len(failed),
        }
        self.doc["cleanup"] = workspace.cleanup()
        text = json.dumps(self.doc, indent=2, ensure_ascii=False) + "\n"
        # Records are published: replace host-specific paths with placeholders.
        for needle, label in (
            (str(workspace.root), "$WS"),
            (str(REPO), "$REPO"),
            (str(Path.home()), "$HOME"),
        ):
            text = text.replace(needle, label)
        for name, label in (
            (getpass.getuser(), "$USER"),
            (grp.getgrgid(os.getgid()).gr_name, "$GROUP"),
        ):
            text = re.sub(rf"\b{re.escape(name)}\b", lambda _: label, text)
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
        for case in self.doc["scenarios"]:
            bad = [c for c in case["checks"] if not c["ok"]]
            print(f"{'FAIL' if bad else 'ok  '} {case['name']} ({len(case['checks'])} checks)")
            for item in bad:
                print(f"     {item['check']}: expected {item['expected']!r}, got {item['observed']!r}")
        print(
            f"summary: {len(checks)} checks, {len(failed)} failed; cleanup: "
            f"{self.doc['cleanup'].replace(str(workspace.root), '$WS')}"
        )
        return 1 if failed else 0
