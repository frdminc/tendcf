#!/usr/bin/env python3
"""Rebuild evidence runner (issue #137, "Rebuild and release evidence").

Compiles pinned public inputs in separately initialized work directories and
writes one JSON record per builder: source revision, toolchain, input and
canonical output digests per attempt, and what the offline input cache did when
its origin was missing or its content did not match the locked digest.

    rebuild_evidence.py run --out record.json --work-root DIR [--attempts 2]
        [--source URL|PATH] [--rev SHA] [--network] [--builder-label NAME]
    rebuild_evidence.py compare [--expect LABEL ...] record-a.json record-b.json [...]

`run` gives each attempt its own HOME, XDG directories, TMPDIR, uv cache, uv
environment, source checkout and input caches. That is process and filesystem
isolation on ONE machine; only records from different machines can be compared
as separate builders, and `compare` reports how far apart they are.

Case results are classified from observed facts (exit status, output file,
and a snapshot of the cache before and after: names, permission bits, bytes, and
the target of any symlink in it). A refusal must in addition show every part of
its expected reason, including the path or object id it is about:

  accepted   exit 0; a requested output file is present and non-empty; for
             `lock verify` and `compile` the cache is unchanged; an existing
             cache entry is unchanged
  refused    non-zero exit, no output file, cache unchanged
  repaired   exit 0, an existing entry replaced, and a new `.corrupt-*` entry
             identical to the old one
  anything else is reported as `unexpected:<why>:<facts>` and fails the attempt.

Standard library only: it runs before any project environment exists.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

RECORD_SCHEMA = "tendcf-rebuild-evidence/2"
# The compiler under test (base of the evidence branch, tendcf master).
PINNED_REV = "f3a2dc3dca5f2b5154379ab5333b148f5e0d24eb"
DEFAULT_SOURCE = "https://github.com/frdminc/tendcf"
HOST_KEY = "ed25519:" + "a1" * 32  # same public fixture key as the compiler goldens
SITE_NAME = "evidence"
NAMESPACE = "evshared"
# Declared origin of the synthetic foreign input. It does not exist, on purpose.
MISSING_ORIGIN = "https://github.com/frdminc/tendcf-evidence-missing-origin"
FIXED_DATE = "2026-01-01T00:00:00+00:00"
# Every builder must construct byte-identical foreign input from these bytes.
EXPECTED_FOREIGN_REV = "f2f2f1fcb7fca218d22a74114c9ebdc5a5526868"
EXPECTED_FOREIGN_TREE = "79a7d6a7ae2308734e50d58d4039a78add3d3c06"
SUBTREES = ("compiler", "schema", "plugins", "tools")
CLI = "from tendcf.cli import main; raise SystemExit(main())"
# Fragments of the compiler's own messages that identify why it refused. Cases
# combine them with the cache path, tree or commit id the message must name.
UNAVAILABLE = "Populate"
NO_REPO = "cannot resolve local git repository"
NO_COMMIT = "verify commit"
MISMATCH = "cached tree hash mismatch"
SYMLINK_READ = "is a symlink (refused"
SYMLINK_WRITE = "refusing symlinked cache entry"


def _service(name: str, label: str, command: str, *, requires: str = "") -> str:
    req = f"    requires:\n      - {requires}\n" if requires else ""
    return (
        f"  - name: {name}\n"
        f"    description: Evidence fixture {name}\n"
        "    domain: supervision\n"
        "    bundle: web\n"
        "    platform: macos\n"
        "    hosts: [mac]\n"
        "    runs_as: _www\n"
        f"    command: [{command}, run]\n"
        f"    working_dir: /var/lib/{name}\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        f"      label: {label}\n"
        "      domain: system\n"
        "      run_at_load: true\n"
        "      keep_alive: true\n"
        f"{req}"
    )


def _services_doc(entry: str) -> bytes:
    return (
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: Evidence supervision\n"
        "    comprehensive: true\n"
        "bundles:\n"
        "  web:\n"
        "    description: Evidence bundle\n"
        "    domain: supervision\n"
        "services:\n" + entry
    ).encode()


FOREIGN_FILES = {
    "services.yml": _services_doc(
        _service("proxy", "com.evshared.proxy", "/usr/local/bin/shared-proxy")
    ),
    "roles.yml": b"contract_version: 1\nroles: {}\n",
}
# A well-formed but different tree, used to put wrong content under the locked digest.
OTHER_FILES = {
    "services.yml": _services_doc(
        _service("proxy", "com.evshared.proxy", "/usr/local/bin/substituted-proxy")
    ),
    "roles.yml": b"contract_version: 1\nroles: {}\n",
}
PRIVATE_FILES = {
    "services.yml": _services_doc(
        _service(
            "local-proxy",
            "com.example.proxy",
            "/usr/local/bin/local-proxy",
            requires=f"service:{NAMESPACE}.proxy",
        )
    ),
    "roles.yml": b"contract_version: 1\nroles:\n  edge:\n    description: Edge host\n    main: mac\n",
    "launchd-writers.yml": (
        b"contract_version: 2\ndomain:\n  description: Evidence label namespace\nwriters:\n"
        b"  - prefix: com.example.*\n    writer: cfengine\n    repo: site-private\n"
        b"  - prefix: com.evshared.*\n    writer: cfengine\n    repo: site-shared\n"
        b"  - label: org.tendcf.execd\n    writer: tendcf-install\n    repo: tendcf\n"
    ),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot(root: Path) -> dict[str, str]:
    """Map `root` (as ".") and everything under it to permission bits and digests.

    A missing root is the empty map, so creating it counts as a change. A symlink
    is recorded by its target text, and what it points to, inside `root` or not,
    is recorded under "<entry> -> target", so a write through the link shows.
    The compiler's `.cache.lock` file is ignored.
    """
    out: dict[str, str] = {}

    def add(path: Path, key: str, follow: bool) -> None:
        st = os.lstat(path)
        mode = f"{stat.S_IMODE(st.st_mode):o}"
        if stat.S_ISLNK(st.st_mode):
            out[key] = f"link:{sha256(os.readlink(path).encode())}"
            if follow and os.path.exists(path):
                add(Path(os.path.realpath(path)), f"{key} -> target", False)
        elif stat.S_ISDIR(st.st_mode):
            out[key] = f"dir:{mode}"
            for name in sorted(os.listdir(path)):
                if name != ".cache.lock":
                    add(path / name, name if key == "." else f"{key}/{name}", follow)
        else:
            out[key] = f"{mode}:{sha256(path.read_bytes())}"

    if os.path.lexists(root):
        add(root, ".", True)
    return out


def _subtree(snap: dict[str, str], key: str) -> dict[str, str]:
    """The entry `key` and everything under it, with names relative to it."""
    return {k[len(key):]: v for k, v in snap.items() if k == key or k.startswith(key + "/")}


def classify(rc: int, output: str | None, before: dict, after: dict, tree: str, *,
             read_only: bool) -> str:
    """Name what happened from facts alone.

    `output` is None for a command given no output path, else "present",
    "empty" or "missing". `read_only` marks commands that must not write a cache.
    """
    changed = before != after

    def unexpected(why: str) -> str:
        return f"unexpected:{why}:rc={rc},output={output},cache_changed={changed}"

    if rc != 0:
        if output in (None, "missing") and not changed:
            return "refused"
        return unexpected("failed-but-left-effects")
    if output not in (None, "present"):
        return unexpected("no-output")
    if read_only:
        return unexpected("read-only-command-changed-cache") if changed else "accepted"
    old = _subtree(before, tree)
    if old and _subtree(after, tree) != old:
        prefix = f".corrupt-{tree[:12]}-"
        added = [k for k in after if k not in before and "/" not in k and k.startswith(prefix)]
        if any(_subtree(after, k) == old for k in added):
            return "repaired"
        return unexpected("old-entry-not-preserved")
    return "accepted"


def case_failed(row: dict) -> bool:
    """Whether a case's recorded facts miss its expectation, whatever a summary says."""
    if "expected" not in row or row["expected"] != row.get("observed"):
        return True
    needs_reason = row["expected"] == "refused" and row.get("command") != "check"
    if needs_reason:
        return row.get("reason_matched") is not True
    return row.get("reason_matched") is False


class Attempt:
    """One attempt: a work directory, an isolated environment and a compiler command."""

    def __init__(self, work: Path, checkout: Path, python: list[str], env: dict[str, str]):
        self.work = work.resolve()  # the compiler prints resolved paths
        self.checkout = checkout
        self.python = python
        self.env = env
        self.cases: list[dict] = []
        self.digests: dict[str, str] = {}
        self.last_stdout = ""  # of the latest compiler command; not recorded

    def scrub(self, text: str) -> str:
        for path, name in (
            (str(self.work.resolve()), "$ATTEMPT"),
            (str(self.work), "$ATTEMPT"),
            (str(self.checkout.resolve()), "$CHECKOUT"),
            (str(self.checkout), "$CHECKOUT"),
            (str(Path.home()), "$HOME"),
        ):
            text = text.replace(path, name)
        return text

    def run(self, argv: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            argv, cwd=cwd, env=self.env, capture_output=True, text=True, timeout=600, check=False
        )

    def git(self, repo: Path, *args: str) -> str:
        r = self.run(["git", "-C", str(repo), *args])
        if r.returncode != 0:
            raise RuntimeError(self.scrub(f"git {args[0]} failed: {r.stderr.strip()}"))
        return r.stdout.strip()

    def case(
        self,
        case_id: str,
        expect: str,
        args: list[str],
        *,
        cache: Path,
        tree: str,
        output: Path | None = None,
        reason: str | tuple[str, ...] | None = None,
    ) -> dict:
        if (expect == "refused") != (reason is not None):
            raise ValueError(f"case {case_id}: a reason goes with 'refused' and only with it")
        before = snapshot(cache)
        argv = [*args, "-o", str(output)] if output is not None else args
        r = self.run([*self.python, "-c", CLI, *argv], cwd=self.checkout / "compiler")
        self.last_stdout = r.stdout
        after = snapshot(cache)
        exists = output is not None and output.exists()
        state = None
        if output is not None:
            state = "missing" if not exists else ("present" if output.stat().st_size else "empty")
        read_only = args[0] == "compile" or args[:2] == ["lock", "verify"]
        observed = classify(r.returncode, state, before, after, tree, read_only=read_only)
        row = {
            "id": case_id,
            "command": " ".join(args[:2] if args[0] == "lock" else args[:1]),
            "expected": expect,
            "observed": observed,
            "exit": r.returncode,
            "output_sha256": sha256(output.read_bytes()) if exists else None,
            "cache_changed": before != after,
            "message": self.scrub(r.stderr.strip())[-600:],
        }
        if reason is not None:
            parts = (reason,) if isinstance(reason, str) else reason
            row["reason_expected"] = [self.scrub(part) for part in parts]
            row["reason_matched"] = all(part in r.stderr for part in parts)
        self.cases.append(row)
        return row

    def check(self, case_id: str, ok: bool, detail: str) -> None:
        """Record a non-command assertion (digest equality, golden match)."""
        self.cases.append(
            {"id": case_id, "command": "check", "expected": "true",
             "observed": "true" if ok else "false", "detail": detail}
        )

    def check_same(self, case_id: str, first: str | None, second: str | None,
                   detail: str) -> None:
        """Two digests are equal and both exist."""
        self.check(case_id, first is not None and first == second, detail)

    # -- fixtures ---------------------------------------------------------

    def make_repo(self, repo: Path, files: dict[str, bytes]) -> tuple[str, str]:
        repo.mkdir(parents=True)
        self.git(repo, "init", "-q", "-b", "main", "--object-format=sha1")
        for rel, data in sorted(files.items()):
            (repo / rel).write_bytes(data)
            os.chmod(repo / rel, 0o644)
        self.git(repo, "add", ".")
        self.git(repo, "commit", "-q", "--no-gpg-sign", "-m", "evidence fixture")
        return self.git(repo, "rev-parse", "HEAD"), self.git(repo, "rev-parse", "HEAD^{tree}")

    def make_site(self, ops: Path, foreign: dict) -> Path:
        """A private site whose lock pins this checkout as `tendcf` (schema requires it)."""
        head = self.git(self.checkout, "rev-parse", "HEAD")
        head_tree = self.git(self.checkout, "rev-parse", "HEAD^{tree}")
        inputs = {**foreign, "tendcf": {"ref": "master", "rev": head, "tree": head_tree,
                                        "type": "git", "url": DEFAULT_SOURCE}}
        site = ops / f"tendcf-private-{SITE_NAME}"
        site.mkdir(parents=True)
        for rel, data in PRIVATE_FILES.items():
            (site / rel).write_bytes(data)
        shutil.copyfile(
            self.checkout / "compiler" / "examples" / "site" / "device-trust.json",
            site / "device-trust.json",
        )
        # ASCII strings and small integers only, so this is the RFC 8785 form.
        (site / "site.lock").write_bytes(
            json.dumps({"inputs": inputs, "schema_version": 1}, sort_keys=True,
                       separators=(",", ":")).encode()
        )
        return site

    # -- scenarios --------------------------------------------------------

    def example_compile(self) -> None:
        """The in-tree public example, checked against the committed golden."""
        site = self.checkout / "compiler" / "examples" / "site"
        none = self.work / "no-cache"
        base = ["compile", "--host", "mac", "--platform", "macos", "--supervisor", "launchd",
                "--host-key", HOST_KEY, "--device-trust", str(site / "device-trust.json"),
                "--site", str(site)]
        goal = self.work / "example-goal.json"
        proj = self.work / "example-projection.json"
        a = self.case("example.compile", "accepted", base, cache=none, tree="-", output=goal)
        b = self.case("example.project", "accepted", [*base, "--project"], cache=none,
                      tree="-", output=proj)
        golden = (self.checkout / "compiler" / "tests" / "golden"
                  / "example-site_mac.goal-file.json")
        self.check("example.goal-equals-committed-golden",
                   goal.exists() and goal.read_bytes() == golden.read_bytes(),
                   f"golden sha256={sha256(golden.read_bytes())}")
        self._canonical("example.goal-is-canonical", goal)
        self.digests["example_goal"] = a["output_sha256"]
        self.digests["example_projection"] = b["output_sha256"]

    def _canonical(self, case_id: str, path: Path) -> None:
        """Re-serialize with the project's RFC 8785 library and compare bytes."""
        code = ("import json,sys,rfc8785; b=open(sys.argv[1],'rb').read(); "
                "sys.exit(0 if rfc8785.dumps(json.loads(b))==b else 1)")
        ok = path.exists() and self.run([*self.python, "-c", code, str(path)]).returncode == 0
        self.check(case_id, ok, "rfc8785.dumps(parsed) == bytes")

    def pinned_input_cases(self) -> None:
        origin = self.work / "foreign-origin"
        rev, tree = self.make_repo(origin, FOREIGN_FILES)
        other = self.work / "other-origin"
        _, other_tree = self.make_repo(other, OTHER_FILES)
        self.digests["foreign_rev"], self.digests["foreign_tree"] = rev, tree
        self.check("input.foreign-matches-pin",
                   (rev, tree) == (EXPECTED_FOREIGN_REV, EXPECTED_FOREIGN_TREE),
                   f"rev={rev} tree={tree}")
        absent = self.work / "origin-that-does-not-exist"

        def lock_entry(r: str, t: str) -> dict:
            return {NAMESPACE: {"namespace": NAMESPACE, "ref": "main", "rev": r, "tree": t,
                                "type": "git", "url": MISSING_ORIGIN}}

        ops = self.work / "ops"
        self.make_site(ops, lock_entry(rev, tree))
        self.digests["site_lock"] = sha256(
            (ops / f"tendcf-private-{SITE_NAME}" / "site.lock").read_bytes())

        def flags(cache: Path, ops_root: Path = ops) -> list[str]:
            return ["--ops-root", str(ops_root), "--site-name", SITE_NAME,
                    "--input-cache", str(cache)]

        def compile_args(cache: Path, ops_root: Path = ops, project: bool = False) -> list[str]:
            site = ops_root / f"tendcf-private-{SITE_NAME}"
            return ["compile", "--host", "mac", "--platform", "macos", "--supervisor", "launchd",
                    "--host-key", HOST_KEY, "--device-trust", str(site / "device-trust.json"),
                    *flags(cache, ops_root), "--check-releasable",
                    *(["--project"] if project else [])]

        def import_args(cache: Path, repo: Path, ops_root: Path = ops) -> list[str]:
            return ["lock", "cache-input", "--namespace", NAMESPACE, "--repo", str(repo),
                    "--verify-ref", *flags(cache, ops_root)]

        def run(case_id: str, expect: str, args: list[str], cache: Path,
                output: bool = False, reason: tuple[str, ...] | None = None) -> dict:
            out = self.work / "out" / f"{case_id}.json" if output else None
            if out is not None:
                out.parent.mkdir(exist_ok=True)
            return self.case(case_id, expect, args, cache=cache, tree=tree, output=out,
                             reason=reason)

        def no_repo(repo: Path) -> tuple[str, ...]:
            return (f"{NO_REPO} {repo}",)

        def no_commit(commit: str) -> tuple[str, ...]:
            return (f"git {NO_COMMIT} {commit} failed",)

        def mismatch(cache: Path, entry: str) -> tuple[str, ...]:
            return (f"{MISMATCH} at {cache / entry}", f"expected {entry}")

        def not_cached(cache: Path, entry: str) -> tuple[str, ...]:
            return (f"not cached at {cache / entry}", "No such file or directory", UNAVAILABLE)

        # 1a. Cold: the cache directory does not exist, and neither does the origin.
        cold = self.work / "cache-cold"
        no_dir = (f"tree {tree}", f"cannot open offline input cache directory {cold}",
                  UNAVAILABLE)
        run("cold.verify", "refused", ["lock", "verify", *flags(cold)], cold, reason=no_dir)
        run("cold.compile", "refused", compile_args(cold), cold, output=True, reason=no_dir)
        run("cold.import-missing-origin", "refused", import_args(cold, absent), cold,
            reason=no_repo(absent))
        self.check("cold.cache-never-created", not os.path.lexists(cold), "no directory")

        # 1b. Empty: the cache directory exists but holds no entry.
        empty = self.work / "cache-empty"
        empty.mkdir()
        os.chmod(empty, 0o700)
        run("empty.verify", "refused", ["lock", "verify", *flags(empty)], empty,
            reason=not_cached(empty, tree))
        run("empty.compile", "refused", compile_args(empty), empty, output=True,
            reason=not_cached(empty, tree))
        run("empty.import-missing-origin", "refused", import_args(empty, absent), empty,
            reason=no_repo(absent))
        left = sorted(os.listdir(empty)) if empty.is_dir() else None
        self.check("empty.cache-still-empty", left in ([], [".cache.lock"]), f"holds {left}")

        # 2. Baseline import and compile, then the origin disappears.
        warm = self.work / "cache-baseline"
        run("baseline.import", "accepted", import_args(warm, origin), warm)
        run("baseline.verify", "accepted", ["lock", "verify", *flags(warm)], warm)
        goal = run("baseline.compile", "accepted", compile_args(warm), warm, output=True)
        proj = run("baseline.project", "accepted", compile_args(warm, project=True), warm,
                   output=True)
        goal_path = self.work / "out" / "baseline.compile.json"
        self._canonical("baseline.goal-is-canonical", goal_path)
        # The output binds the input tree, not the commit that was named for it.
        self.check("baseline.goal-omits-input-rev",
                   goal_path.is_file() and rev.encode() not in goal_path.read_bytes(),
                   "the locked commit id does not appear in the goal file")
        self.digests["pinned_goal"] = goal["output_sha256"]
        self.digests["pinned_projection"] = proj["output_sha256"]
        hidden = self.work / "foreign-origin.moved"
        origin.rename(hidden)
        again = run("origin-gone.compile", "accepted", compile_args(warm), warm, output=True)
        self.check_same("origin-gone.same-goal-digest", again["output_sha256"],
                        goal["output_sha256"], "warm cache, no origin")
        run("origin-gone.reimport", "refused", import_args(warm, origin), warm,
            reason=no_repo(origin))
        hidden.rename(origin)

        # 3. Cache content that does not match the locked digest.
        def flip(entry: Path) -> None:
            p = entry / "services.yml"
            data = bytearray(p.read_bytes())
            data[-2] ^= 0x01
            p.write_bytes(bytes(data))

        def substitute(entry: Path) -> None:
            for rel, data in OTHER_FILES.items():
                (entry / rel).write_bytes(data)

        def extra(entry: Path) -> None:
            (entry / "extra.txt").write_bytes(b"not in the locked tree\n")

        def missing_file(entry: Path) -> None:
            (entry / "roles.yml").unlink()

        def mode(entry: Path) -> None:
            os.chmod(entry / "services.yml", 0o700)

        def symlink(entry: Path) -> None:
            moved = entry.parent.parent / (entry.parent.name + "-real")
            entry.rename(moved)
            entry.symlink_to(moved)

        corruptions = (
            ("flipped-byte", flip, "repaired"),
            ("substituted-tree", substitute, "repaired"),
            ("extra-file", extra, "repaired"),
            ("missing-file", missing_file, "repaired"),
            ("mode-change", mode, "repaired"),
            # Content is correct, but the entry is a symlink: not repaired.
            ("symlinked-entry", symlink, "refused"),
        )
        for name, damage, repair in corruptions:
            cache = self.work / f"cache-{name}"
            run(f"{name}.seed", "accepted", import_args(cache, origin), cache)
            damage(cache / tree)
            kept = repair == "refused"
            why = ((f"{cache / tree} {SYMLINK_READ}",) if kept else mismatch(cache, tree))
            run(f"{name}.verify", "refused", ["lock", "verify", *flags(cache)], cache,
                reason=why)
            run(f"{name}.compile", "refused", compile_args(cache), cache, output=True,
                reason=why)
            run(f"{name}.import-missing-origin", "refused", import_args(cache, absent), cache,
                reason=no_repo(absent))
            run(f"{name}.import-wrong-origin", "refused", import_args(cache, other), cache,
                reason=no_commit(rev))
            run(f"{name}.import-good-origin", repair, import_args(cache, origin), cache,
                reason=(f"{SYMLINK_WRITE} at {cache / tree}",) if kept else None)
            row = run(f"{name}.compile-after", "refused" if kept else "accepted",
                      compile_args(cache), cache, output=True, reason=why if kept else None)
            if not kept:
                self.check_same(f"{name}.same-goal-digest", row["output_sha256"],
                                goal["output_sha256"], "after repair")

        # 4. The lock names a digest that nothing satisfies.
        wrong_tree = tree[:-1] + ("0" if tree[-1] != "0" else "1")
        ops_t = self.work / "ops-wrong-tree"
        self.make_site(ops_t, lock_entry(rev, wrong_tree))
        run("lock-wrong-tree.compile", "refused", compile_args(warm, ops_t), warm, output=True,
            reason=not_cached(warm, wrong_tree))
        run("lock-wrong-tree.import", "refused", import_args(warm, origin, ops_t), warm,
            reason=(f"has tree {tree}, expected {wrong_tree}",))
        # A correct tree filed under the wrong digest must not satisfy the lock.
        renamed = self.work / "cache-renamed"
        run("renamed-entry.seed", "accepted", import_args(renamed, origin), renamed)
        (renamed / tree).rename(renamed / wrong_tree)
        run("renamed-entry.compile", "refused", compile_args(renamed, ops_t), renamed,
            output=True, reason=mismatch(renamed, wrong_tree))

        # 5. Right tree, wrong commit id. Offline compile reads the cache by tree
        #    only, so it accepts; the commit id is checked at import time.
        wrong_rev = rev[:-1] + ("0" if rev[-1] != "0" else "1")
        ops_r = self.work / "ops-wrong-rev"
        self.make_site(ops_r, lock_entry(wrong_rev, tree))
        run("lock-wrong-rev.import", "refused", import_args(warm, origin, ops_r), warm,
            reason=no_commit(wrong_rev))
        run("lock-wrong-rev.verify", "accepted", ["lock", "verify", *flags(warm, ops_r)], warm)
        row = run("lock-wrong-rev.compile", "accepted", compile_args(warm, ops_r), warm,
                  output=True)
        self.check_same("lock-wrong-rev.same-goal-digest", row["output_sha256"],
                        goal["output_sha256"],
                        "compile output does not depend on the locked commit id")
        self.check("input.substitute-tree-differs", other_tree != tree, f"other tree={other_tree}")

    def network_cases(self) -> None:
        """Opt-in HTTPS probes: the declared origin that is missing, and the public one."""
        ops = self.work / "ops-network"
        self.make_site(ops, {
            NAMESPACE: {"namespace": NAMESPACE, "ref": "main", "rev": EXPECTED_FOREIGN_REV,
                        "tree": EXPECTED_FOREIGN_TREE, "type": "git", "url": MISSING_ORIGIN},
        })
        cache = self.work / "cache-network"
        flags = ["--ops-root", str(ops), "--site-name", SITE_NAME, "--input-cache", str(cache),
                 "--default-trust-root", "--timeout", "180"]
        self.case(
            "network.fetch-missing-origin", "refused",
            ["lock", "fetch", "--namespace", NAMESPACE, *flags], cache=cache,
            tree=EXPECTED_FOREIGN_TREE,
            reason=(f"fetch pinned input '{NAMESPACE}' ({MISSING_ORIGIN} ref 'main')",
                    "git fetch failed"),
        )
        head = self.git(self.checkout, "rev-parse", "HEAD")
        head_tree = self.git(self.checkout, "rev-parse", "HEAD^{tree}")
        pin = self.case("network.fetch-public-tendcf-pin", "accepted",
                        ["lock", "fetch", "--input", "tendcf", *flags, "--json"], cache=cache,
                        tree=head_tree)
        try:
            fetched = [(f["input_name"], f["rev"], f["tree"], f["cached_dir"])
                       for f in json.loads(self.last_stdout)["fetched"]]
        except (ValueError, KeyError, TypeError):
            fetched = []
        # The compiler caches foreign inputs only; the tendcf pin is verified.
        self.check("network.public-pin-verified",
                   fetched == [("tendcf", head, head_tree, None)]
                   and pin["cache_changed"] is False,
                   f"fetch reports tendcf rev {head} tree {head_tree}, nothing cached")
        # A refused fetch of an absent origin looks like a network outage. It says
        # something about the origin only if another fetch worked alongside it.
        self.check("network.missing-origin-interpretable", pin["observed"] == "accepted",
                   "public pin fetched in the same attempt")

    def failures(self) -> list[str]:
        return [c["id"] for c in self.cases if case_failed(c)]


def isolated_env(work: Path) -> dict[str, str]:
    """Environment built from an allowlist; every writable default lives under `work`."""
    keep = ("PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "https_proxy", "NO_PROXY",
            "no_proxy")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    dirs = {"HOME": "home", "XDG_CACHE_HOME": "xdg-cache", "XDG_STATE_HOME": "xdg-state",
            "XDG_CONFIG_HOME": "xdg-config", "XDG_DATA_HOME": "xdg-data", "TMPDIR": "tmp",
            "UV_CACHE_DIR": "uv-cache"}
    for key, name in dirs.items():
        (work / name).mkdir(parents=True, exist_ok=True)
        env[key] = str(work / name)
    env.update({
        "UV_PROJECT_ENVIRONMENT": str(work / "venv"), "UV_PYTHON_DOWNLOADS": "never",
        "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "tendcf-evidence", "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
        "GIT_COMMITTER_NAME": "tendcf-evidence",
        "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        "GIT_AUTHOR_DATE": FIXED_DATE, "GIT_COMMITTER_DATE": FIXED_DATE,
    })
    return env


def full_attempt(number: int, work_root: Path, source: str, rev: str, network: bool) -> dict:
    work = work_root / f"attempt-{number}"
    work.mkdir(parents=True, exist_ok=False)  # a reused directory is not a clean attempt
    env = isolated_env(work)
    checkout = work / "src"
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    t0 = time.monotonic()
    att = Attempt(work, checkout, [str(work / "venv" / "bin" / "python"), "-B"], env)
    record: dict = {"attempt": number, "started": started,
                    "source": source if "://" in source else "local-git-repository"}
    try:
        checkout.mkdir()
        att.git(checkout, "init", "-q")
        att.git(checkout, "fetch", "-q", "--depth", "1", "--no-tags", source, rev)
        att.git(checkout, "checkout", "-q", "--detach", "FETCH_HEAD")
        head = att.git(checkout, "rev-parse", "HEAD")
        if head != rev:
            raise RuntimeError(f"fetched {head}, wanted {rev}")
        tree = att.git(checkout, "rev-parse", "HEAD^{tree}")
        site = checkout / "compiler" / "examples" / "site"
        record["input_availability"] = "source revision retrieved"
        record["inputs"] = {
            "rev": head,
            "tree": tree,
            "subtrees": {s: att.git(checkout, "rev-parse", f"HEAD:{s}") for s in SUBTREES},
            "uv_lock_sha256": sha256((checkout / "compiler" / "uv.lock").read_bytes()),
            "example_site_sha256": {p.name: sha256(p.read_bytes()) for p in sorted(site.iterdir())},
        }
        sync = att.run(["uv", "sync", "--locked", "--no-dev", "--python", sys.executable,
                        "--project", str(checkout / "compiler")])
        if sync.returncode != 0:
            raise RuntimeError("uv sync --locked failed: " + att.scrub(sync.stderr)[-600:])
        probe = att.run([*att.python, "-c", (
            "import json,platform,importlib.metadata as m;"
            "print(json.dumps({'python':platform.python_version(),"
            "'implementation':platform.python_implementation(),"
            "'packages':{d.metadata['Name'].lower():d.version for d in m.distributions()}},"
            "sort_keys=True))")])
        probe.check_returncode()
        record["toolchain"] = {
            **json.loads(probe.stdout),
            "git": att.run(["git", "--version"]).stdout.strip(),
            "uv": att.run(["uv", "--version"]).stdout.strip(),
        }
        att.example_compile()
        att.pinned_input_cases()
        if network:
            att.network_cases()
        dirty = att.git(checkout, "status", "--porcelain")
        att.check("source.unmodified-after-run", dirty == "", dirty[:300])
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
        record["error"] = att.scrub(str(exc))[-900:]
        record.setdefault("input_availability", "source revision NOT retrieved")
    record["digests"] = att.digests
    record["cases"] = att.cases
    record["failed_cases"] = att.failures()
    record["outcome"] = "pass" if att.cases and not record["failed_cases"] and "error" not in record \
        else "fail"
    record["seconds"] = round(time.monotonic() - t0, 1)
    return record


def builder_identity(label: str) -> dict:
    gha = os.environ.get("GITHUB_ACTIONS") == "true"
    info = {
        "label": label,
        "provider": "github-hosted" if gha and os.environ.get("RUNNER_ENVIRONMENT") ==
        "github-hosted" else ("github-actions-other" if gha else "local"),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
    }
    if gha:
        info["ci"] = {k: os.environ.get(k) for k in (
            "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
            "GITHUB_JOB", "GITHUB_WORKFLOW_REF", "RUNNER_NAME", "RUNNER_ARCH", "RUNNER_OS",
            "RUNNER_ENVIRONMENT", "ImageOS", "ImageVersion")}
    return info


def cmd_run(args: argparse.Namespace) -> int:
    attempts = [
        full_attempt(n, Path(args.work_root).resolve(), args.source, args.rev, args.network)
        for n in range(1, args.attempts + 1)
    ]
    record = {
        "schema": RECORD_SCHEMA,
        "runner_sha256": sha256(Path(__file__).read_bytes()),
        "pinned_rev": args.rev,
        "network_probes": args.network,
        "builder": builder_identity(args.builder_label),
        "attempts": attempts,
    }
    Path(args.out).write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    for a in attempts:
        print(f"attempt {a['attempt']}: {a['outcome']} cases={len(a['cases'])} "
              f"failed={a['failed_cases']} {a.get('error', '')}")
        print("  " + json.dumps(a["digests"], sort_keys=True))
    return 0 if all(a["outcome"] == "pass" for a in attempts) else 1


CORRUPTION_NAMES = ("flipped-byte", "substituted-tree", "extra-file", "missing-file",
                    "mode-change", "symlinked-entry")
DIGEST_KEYS = ("example_goal", "example_projection", "foreign_rev", "foreign_tree",
               "pinned_goal", "pinned_projection", "site_lock")


def case_inventory(network: bool) -> dict[str, str]:
    """Every case a complete attempt holds, with the outcome it must expect."""
    out: dict[str, str] = {}

    def add(expected: str, prefix: str, names: str) -> None:
        out.update({f"{prefix}.{name}": expected for name in names.split()})

    add("accepted", "example", "compile project")
    add("true", "example", "goal-equals-committed-golden goal-is-canonical")
    add("true", "input", "foreign-matches-pin substitute-tree-differs")
    for state, check in (("cold", "cache-never-created"), ("empty", "cache-still-empty")):
        add("refused", state, "verify compile import-missing-origin")
        add("true", state, check)
    add("accepted", "baseline", "import verify compile project")
    add("true", "baseline", "goal-is-canonical goal-omits-input-rev")
    add("accepted", "origin-gone", "compile")
    add("true", "origin-gone", "same-goal-digest")
    add("refused", "origin-gone", "reimport")
    for name in CORRUPTION_NAMES:
        kept = name == "symlinked-entry"
        add("accepted", name, "seed")
        add("refused", name, "verify compile import-missing-origin import-wrong-origin")
        add("refused" if kept else "repaired", name, "import-good-origin")
        add("refused" if kept else "accepted", name, "compile-after")
        if not kept:
            add("true", name, "same-goal-digest")
    add("refused", "lock-wrong-tree", "compile import")
    add("accepted", "renamed-entry", "seed")
    add("refused", "renamed-entry", "compile")
    add("refused", "lock-wrong-rev", "import")
    add("accepted", "lock-wrong-rev", "verify compile")
    add("true", "lock-wrong-rev", "same-goal-digest")
    add("true", "source", "unmodified-after-run")
    if network:
        add("refused", "network", "fetch-missing-origin")
        add("accepted", "network", "fetch-public-tendcf-pin")
        add("true", "network", "public-pin-verified missing-origin-interpretable")
    return out


INPUT_KEYS = ("rev", "tree", "subtrees", "uv_lock_sha256", "example_site_sha256")
TOOLCHAIN_KEYS = ("python", "implementation", "packages", "git", "uv")
BUILDER_KEYS = ("label", "provider", "system", "machine")


def case_command(case_id: str, expected: str) -> str:
    """The kind of command behind a case; an attempt may not record it as another."""
    if expected == "true":
        return "check"
    if case_id.endswith((".compile", ".project", ".compile-after")):
        return "compile"
    if case_id.endswith(".verify"):
        return "lock verify"
    return "lock fetch" if case_id.startswith("network.fetch-") else "lock cache-input"


def identity_defects(record: dict) -> list[str]:
    """Identity a record must state, so removing it everywhere cannot look like agreement."""
    builder = record.get("builder") or {}
    out = [f"missing builder {k}" for k in BUILDER_KEYS if not builder.get(k)]
    out += [f"missing {k}" for k in ("runner_sha256", "pinned_rev") if not record.get(k)]
    if builder.get("provider") != "local":
        ci = builder.get("ci") or {}
        out += [f"missing builder ci {k}" for k in ("GITHUB_SHA", "GITHUB_RUN_ID", "RUNNER_NAME")
                if not ci.get(k)]
    for a in record.get("attempts", []):
        where = f"attempt {a.get('attempt')}:"
        out += [f"{where} missing {k}" for k in ("source", "input_availability") if not a.get(k)]
        if not isinstance(a.get("failed_cases"), list):
            out.append(f"{where} missing failed_cases")
        inputs = a.get("inputs") or {}
        out += [f"{where} missing input {k}" for k in INPUT_KEYS if not inputs.get(k)]
        subtrees = inputs.get("subtrees") or {}
        out += [f"{where} missing subtree {k}" for k in SUBTREES if not subtrees.get(k)]
        tools = a.get("toolchain") or {}
        out += [f"{where} missing toolchain {k}" for k in TOOLCHAIN_KEYS if not tools.get(k)]
        # The record's own pin, which --rev may set, not the script's default.
        if inputs.get("rev") != record.get("pinned_rev"):
            out.append(f"{where} observed rev differs from the record's pinned_rev")
    return out


def attempt_defects(attempt: dict, network: bool) -> list[str]:
    """Omissions, repeats, and raw fields that contradict a row's classification."""
    cases = attempt.get("cases", [])
    inventory = case_inventory(network)
    ids = [c.get("id") for c in cases]
    out = [f"missing case {i}" for i in inventory if i not in ids]
    out += [f"unknown case {i}" for i in ids if i not in inventory]
    out += [f"repeated case {i}" for i in sorted({str(i) for i in ids if ids.count(i) > 1})]
    digests = attempt.get("digests") or {}
    out += [f"missing digest {k}" for k in DIGEST_KEYS if not digests.get(k)]
    for c in cases:
        name = str(c.get("id"))
        if name in inventory and c.get("expected") != inventory[name]:
            out.append(f"{name}: expected {c.get('expected')}, study expects {inventory[name]}")
        if name not in inventory:
            continue
        command = case_command(name, inventory[name])
        if c.get("command") != command:
            out.append(f"{name}: recorded as {c.get('command')}, study runs {command}")
        if command == "check":
            continue
        if inventory[name] == "refused" and not c.get("reason_expected"):
            out.append(f"{name}: reason_expected not recorded")
        if "output_sha256" not in c:
            out.append(f"{name}: output_sha256 not recorded")
        seen, code, changed = c.get("observed"), c.get("exit"), c.get("cache_changed")
        output = c.get("output_sha256")
        compiles = name.endswith((".compile", ".project", ".compile-after"))
        if type(code) is not int or type(changed) is not bool:
            out.append(f"{name}: raw exit or cache_changed absent")
            continue
        read_only = compiles or name.endswith(".verify")
        wrong = (
            (seen in ("accepted", "repaired") and code != 0)
            or (seen == "refused" and (code == 0 or changed or output is not None))
            or (seen == "repaired" and not changed)
            or (seen == "accepted" and read_only and changed)
            or (seen == "accepted" and compiles and not output)
        )
        if wrong:
            out.append(f"{name}: raw fields contradict {seen}")
        if seen == "accepted" and compiles:
            if name.startswith("example."):
                key = "example_goal" if name == "example.compile" else "example_projection"
            else:
                key = "pinned_projection" if name == "baseline.project" else "pinned_goal"
            if output != digests.get(key):
                out.append(f"{name}: output differs from the attempt's {key}")
    by_id = {c.get("id"): c for c in cases}
    pin = by_id.get("network.fetch-public-tendcf-pin", {})
    verified = by_id.get("network.public-pin-verified", {})
    if verified.get("observed") == "true" and pin.get("cache_changed") is not False:
        out.append("network.public-pin-verified is true but the fetch changed the cache")
    return out


def failure_kind(case: dict) -> str:
    """What the record shows went wrong. It does not name a cause."""
    if case.get("command") == "check":
        return "assertion-failed"
    if "expected" in case and case["expected"] == case.get("observed"):
        return "reason-mismatch"
    if case["id"].startswith("network.") and "git fetch failed" in case.get("message", ""):
        return "fetch-error"
    return "unexpected-command-result"


def compare(records: list[dict], expect: tuple[str, ...] = (),
            unreadable: tuple[str, ...] = (), attempts: int = 2,
            network_study: bool = True) -> dict:
    """Agreement across builder records. One record alone is never agreement.

    Failures are recomputed from each case's recorded facts; a record whose own
    summary says otherwise is itself a problem. `expect` names the builder labels
    that must be present, so a builder that produced nothing is named.

    `agreement` needs every expected record and every case as expected.
    `commands_as_expected` says only that about the cases. `outputs_agree` answers
    a narrower question (equal inputs, digests and offline outcomes on two
    reported platforms). It ignores network cases, so it says nothing about fetch
    or refusal behaviour and is never a pass.
    """
    differences: list[str] = []  # the builders' results differ
    structural: list[str] = []  # the records cannot support a comparison
    failed: list[str] = []  # attempts with a failed case or an error
    failures: list[dict] = []
    network: dict[str, dict] = {}
    seen: dict[str, tuple[str, object]] = {}

    def same(key: str, value: object, where: str) -> None:
        if key not in seen:
            seen[key] = (where, value)
        elif seen[key][1] != value:
            differences.append(f"{key} differs: {seen[key][0]} vs {where}")

    def failure(where: str, case: str | None, kind: str, message: str) -> None:
        failures.append({"where": where, "case": case, "kind": kind, "message": message[-300:]})

    labels = []
    for rec in records:
        label = rec.get("builder", {}).get("label", "?")
        labels.append(label)
        if rec.get("schema") != RECORD_SCHEMA:
            structural.append(f"{label}: unknown record schema")
        same("pinned_rev", rec.get("pinned_rev"), label)
        same("runner_sha256", rec.get("runner_sha256"), label)
        structural.extend(f"{label}: {d}" for d in identity_defects(rec))
        if not rec.get("attempts"):
            structural.append(f"{label}: no attempts")
        numbers = [a.get("attempt") for a in rec.get("attempts", [])]
        if numbers and (len(numbers) < attempts or numbers != list(range(1, len(numbers) + 1))):
            structural.append(f"{label}: attempts {numbers}, need 1 to at least {attempts}")
        if rec.get("network_probes") is not network_study:
            structural.append(f"{label}: network_probes is not {network_study}")
        for a in rec.get("attempts", []):
            where = f"{label}#{a.get('attempt')}"
            # attempt_defects reports a row without an id; the rest needs a name for it.
            cases = [{**c, "id": str(c.get("id"))} for c in a.get("cases", [])]
            bad = [c for c in cases if case_failed(c)]
            passed = bool(cases) and not bad and "error" not in a
            outcome = "pass" if passed else "fail"
            structural.extend(f"{where}: {d}" for d in attempt_defects(a, network_study))
            claimed = (a.get("outcome"), sorted(a.get("failed_cases", [])))
            if claimed != (outcome, sorted(c["id"] for c in bad)):
                structural.append(f"{where}: summary disagrees with its case facts "
                                  f"(recorded {claimed[0]} {claimed[1]}, facts say {outcome} "
                                  f"{sorted(c['id'] for c in bad)})")
            if not passed:
                failed.append(f"{where}: outcome fail")
            for c in bad:
                failure(where, c["id"], failure_kind(c),
                        c.get("message", c.get("detail", "")))
            if "error" in a:
                kind = ("fetch-error" if a["error"].startswith("git fetch failed")
                        else "attempt-error")
                failure(where, None, kind, a["error"])
            network[where] = {c["id"]: c.get("observed") for c in cases
                              if c["id"].startswith("network.")}
            if not a.get("digests") or any(v is None for v in a["digests"].values()):
                differences.append(f"{where}: missing digests")
            same("inputs", a.get("inputs"), where)
            same("digests", a.get("digests"), where)
            # Network probes are optional per record; offline cases must match.
            same("classifications",
                 [(c["id"], c.get("observed")) for c in cases
                  if not c["id"].startswith("network.")], where)
    if not records:
        structural.append("no records")
    if len(set(labels)) != len(labels):
        structural.append("duplicate builder labels")
    missing = [label for label in expect if label not in labels]
    for label in missing:
        structural.append(f"{label}: expected builder has no record")
        failure(label, None, "missing-record", "no record from this builder")
    for name in unreadable:
        structural.append(f"unreadable record: {name}")
        failure(name, None, "unreadable-record", "not a readable JSON record")
    platforms = {
        (r["builder"].get("provider"), r["builder"].get("system"), r["builder"].get("machine"),
         (r["builder"].get("ci") or {}).get("RUNNER_NAME"))
        for r in records if "builder" in r
    }
    if len(records) < 2 or len(platforms) < 2:
        differences.append("fewer than two distinct reported platforms")
    providers = sorted({str(m[0]) for m in platforms})
    on_network = [f for f in failures if str(f["case"]).startswith("network.")]
    off_network = [f for f in failures if not str(f["case"]).startswith("network.")]
    problems = differences + structural + failed
    counts: dict[str, int] = {}
    for f in failures:
        counts[f["kind"]] = counts.get(f["kind"], 0) + 1
    return {
        "agreement": not problems,
        "outputs_agree": not differences and not structural and not off_network,
        "commands_as_expected": bool(records) and not (missing or unreadable or failed),
        "failures": failures,
        "failure_counts": counts,
        "network_failures": len(on_network),
        "other_failures": len(off_network),
        "network_outcomes": network,
        "missing_records": missing,
        "builders": labels,
        "distinct_reported_platforms": len(platforms),
        "reported_providers": providers,
        "more_than_one_reported_provider": len(providers) > 1,
        "local_builders_without_provenance": [
            r["builder"].get("label", "?") for r in records
            if r.get("builder", {}).get("provider") == "local"
        ],
        "digests": seen.get("digests", (None, None))[1],
        "problems": problems,
        "note": "provider, system, machine and runner name are what each record says "
                "about itself and are not verified here: one machine reporting two "
                "architectures (native and emulated) counts twice. Check hosted runs "
                "against the CI service's API. outputs_agree is not a pass.",
    }


def cmd_compare(args: argparse.Namespace) -> int:
    records, unreadable = [], []
    for name in args.records:
        try:
            record = json.loads(Path(name).read_text())
            if not isinstance(record, dict):
                raise ValueError("not an object")
        except (OSError, ValueError):
            unreadable.append(Path(name).name)
            continue
        records.append(record)
    result = compare(records, tuple(args.expect), tuple(unreadable), args.attempts,
                     not args.no_network)
    print(json.dumps(result, indent=1, sort_keys=True))
    return 0 if result["agreement"] else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--work-root", required=True, help="parent of the new attempt-N directories")
    r.add_argument("--attempts", type=int, default=2)
    r.add_argument("--source", default=DEFAULT_SOURCE)
    r.add_argument("--rev", default=PINNED_REV)
    r.add_argument("--network", action="store_true", help="also run the HTTPS lock-fetch probes")
    r.add_argument("--builder-label", default="local")
    r.set_defaults(func=cmd_run)
    c = sub.add_parser("compare")
    c.add_argument("records", nargs="*")
    c.add_argument("--expect", action="append", default=[], metavar="LABEL",
                   help="a builder label that must have a record (repeatable)")
    c.add_argument("--attempts", type=int, default=2, help="attempts each record must hold")
    c.add_argument("--no-network", action="store_true",
                   help="the study ran without the HTTPS probes")
    c.set_defaults(func=cmd_compare)
    args = ap.parse_args(argv)
    if args.cmd == "run" and args.attempts < 1:
        ap.error("--attempts must be at least 1")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
