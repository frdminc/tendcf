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
from typing import Any, Iterator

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


# A host path or account name ends here, not in the middle of a longer name.
NAME_END = r"(?![\w-]|\.\w)"
ACCOUNT_WORD = re.compile(r"\b(?:owner|group|user)s?\b", re.IGNORECASE)


def host_identity() -> tuple[str, str]:
    return getpass.getuser(), grp.getgrgid(os.getgid()).gr_name


def redact(value: Any, paths: list[tuple[str, str]], accounts: list[tuple[str, str]]) -> Any:
    """Return a copy with host paths and account names replaced in string values.

    Keys, numbers and booleans are never touched. An account name is replaced
    only where the text marks it as one (a directory under /Users or /home, or
    a quoted word on a line about owners, groups or users), so a login such as
    "old" or "true" cannot rewrite the evidence itself.
    """
    if isinstance(value, dict):
        return {key: redact(item, paths, accounts) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item, paths, accounts) for item in value]
    if not isinstance(value, str):
        return value
    for path, label in paths:
        value = re.sub(re.escape(path) + NAME_END, lambda _, *, label=label: label, value)
    for name, label in accounts:
        for home_root in ("/Users/", "/home/"):
            value = re.sub(
                re.escape(home_root + name) + NAME_END, lambda _, *, home_root=home_root, label=label: home_root + label, value
            )
        value = "\n".join(
            line.replace(f"'{name}'", f"'{label}'") if ACCOUNT_WORD.search(line) else line
            for line in value.split("\n")
        )
    return value


def strings_in(value: Any) -> Iterator[str]:
    """Every string value (not key) inside a JSON-like document."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from strings_in(item)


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
                    "status", "--porcelain", "--", "tools", "policy", "deploy/darwin",
                    "deploy/linux", "tests/evidence/device",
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
        # Records are published: replace host-specific values with placeholders,
        # before serialising so that JSON syntax and types cannot be altered.
        user, group = host_identity()
        paths = [(str(workspace.root), "$WS"), (str(REPO), "$REPO")]
        if len(Path.home().parts) > 1:  # a home of "/" would match every path
            paths.append((str(Path.home()), "$HOME"))
        published = redact(self.doc, paths, [(user, "$USER"), (group, "$GROUP")])
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                json.dumps(published, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            named = re.compile(rf"(?<![\w$])(?:{re.escape(user)}|{re.escape(group)})(?!\w)")
            left = sum(1 for text in strings_in(published) if named.search(text))
            if left:
                print(f"note: {left} record strings contain the account or group name "
                      "as a word; read them before publishing")  # fmt: skip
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
