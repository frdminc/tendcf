#!/usr/bin/env python3
"""Read-only prototype of the v5 unit-namespace classifier (S1).

Implements the detector contract of
docs/architecture/schema-v5-dpkg-reconciliation-2026-11-02.md section 3 so that
section 3.5's behaviours and the section 6 fixtures can be proven on a real
systemd host before slice S2 freezes the schema. It is a prototype of the
detector, not the detector: nothing here is wired into the policy bundle.

Input: a JSON file in the goal-file shape (section 2.1): ``domains.<d>.coverage``
and ``domains.<d>.entries`` carrying ``unit-writer``, ``unit-package``,
``service`` and the host ``supervisor``. No schema is validated; S2 owns that.

Output (stdout): one JSON object: ``summary`` (a section 2.3(2) report-row
fragment: ``extra_scan`` plus the three counters, present only when
``complete``), per-unit ``units`` with verdicts and evidence, and the
``conflicts`` and ``incomplete`` reasons that justify an ``incomplete`` scan.

READ-ONLY, enforced in code: every subprocess goes through ``Env.run``, which
refuses any argv outside ALLOWED_COMMANDS (``systemctl show|cat|list-units|
list-unit-files``, ``systemd-analyze unit-paths``, ``dpkg-query -S``,
``pacman -Qo --``, ``pacman -Ql``). The filesystem is only ever ``lstat``ed, ``readlink``ed and
listed for the drop-in directories of a unit's own names (a name lookup, never
a walk of a unit directory). One caveat is inherent in enumerating through the
manager: ``systemctl show NAME`` makes the manager load NAME. That is a read
for every purpose of this contract and never starts, stops, enables or reloads
anything.

Run on a Debian/Ubuntu or Arch/Omarchy host (python3 and systemd; no root
needed, nothing is written):
    tools/unit_classifier.py --claims CLAIMS.json
or from a workstation with nothing copied to the host:
    ssh HOST python3 - --claims-json "'$(tr -d '\\n' < CLAIMS.json)'" < tools/unit_classifier.py
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field

TYPES = ("service", "socket", "timer", "path")
TYPE_RE = r"(?:service|socket|timer|path)"
TEMPLATE_RE = re.compile(r"^(.+@)\.(" + TYPE_RE + r")\Z")
INSTANCE_RE = re.compile(r"^(.+@)(.+)\.(" + TYPE_RE + r")\Z")
UNIT_NAME_RE = re.compile(r"^[^/\s]+\.(?:service|socket|timer|path)\Z")

SHOW_PROPS = ("Id", "Names", "LoadState", "UnitFileState", "FragmentPath",
              "SourcePath", "DropInPaths", "Transient")

# The only commands this program may run. Prefix match on argv[1:].
ALLOWED_COMMANDS = {
    "systemctl": (("show",), ("cat",), ("list-units",), ("list-unit-files",)),
    "systemd-analyze": (("unit-paths",),),
    "dpkg-query": (("-S",),),
    "pacman": (("-Qo", "--"), ("-Ql",)),
}
PKG_MANAGERS = ("auto", "dpkg", "pacman")
GENERATOR_DIR_RE = re.compile(r"^/run/systemd/generator(?:\.early|\.late)?\Z")
DEV_NULL = "/dev/null"
LINK_LIMIT = 10
# Per-command bound (seconds). A command that exceeds it is a failed command (rc 124),
# which every caller already turns into `incomplete`: a hung manager never hangs a scan.
RUN_TIMEOUT = 120


# --------------------------------------------------------------------------
# Environment: the only door to the host. Tests inject a fake.
# --------------------------------------------------------------------------

class Env:
    """Real host access. Subclass or replace for canned tests."""

    dpkg_admindir = None
    pacman_dbpath = None
    # Preserves pre-pacman Env subclasses that override __init__ without calling super().
    pkg_manager = "dpkg"

    def __init__(self, dpkg_admindir=None, path=None, timeout=RUN_TIMEOUT,
                 pkg_manager="auto", pacman_dbpath=None):
        self.dpkg_admindir = dpkg_admindir
        self.pacman_dbpath = pacman_dbpath
        self.pkg_manager = pkg_manager
        self.path = path if path is not None else os.environ.get("PATH", "")
        self.timeout = timeout

    # -- commands
    def which(self, tool):
        return shutil.which(tool, path=self.path)

    def run(self, argv):
        tool = os.path.basename(argv[0])
        allowed = ALLOWED_COMMANDS.get(tool)
        if allowed is None:
            raise PermissionError("read-only classifier refuses to run %r" % (argv,))
        rest = tuple(argv[1:])
        if tool == "dpkg-query" and rest[:1] == ("--admindir",):
            rest = rest[2:]
        elif tool == "pacman" and rest[:1] == ("--dbpath",):
            if (len(rest) < 2 or not isinstance(rest[1], str) or not rest[1]
                    or rest[1].startswith("-") or "\x00" in rest[1]):
                raise PermissionError("read-only classifier refuses to run %r" % (argv,))
            rest = rest[2:]
        if tool == "pacman" and rest[:1] == ("-Ql",) and rest != ("-Ql",):
            raise PermissionError("read-only classifier refuses to run %r" % (argv,))
        if not any(rest[:len(p)] == p for p in allowed):
            raise PermissionError("read-only classifier refuses to run %r" % (argv,))
        exe = self.which(tool)
        if exe is None:
            return 127, "", "%s: not found in PATH" % tool
        env = {"LC_ALL": "C", "LANG": "C", "SYSTEMD_COLORS": "0",
               "SYSTEMD_PAGER": "", "PATH": self.path}
        try:
            if tool == "pacman":
                # Capture raw bytes so CPython text-mode universal newlines cannot
                # silently fold CR/CRLF into LF before strict pacman line validation.
                r = subprocess.run([exe] + list(argv[1:]), capture_output=True,
                                   env=env, timeout=self.timeout, check=False)
                return (
                    r.returncode,
                    r.stdout.decode("utf-8", errors="replace"),
                    r.stderr.decode("utf-8", errors="replace"),
                )
            r = subprocess.run([exe] + list(argv[1:]), capture_output=True, text=True,
                               errors="replace", env=env, timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            return 124, "", "%s: timed out after %ss" % (tool, self.timeout)
        return r.returncode, r.stdout, r.stderr

    # -- filesystem (lstat / readlink / listing only)
    def lstat(self, path):
        """None | ('file',) | ('dir',) | ('link', target) | ('other',)"""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        except NotADirectoryError:
            return None
        import stat as _s
        if _s.S_ISLNK(st.st_mode):
            return ("link", os.readlink(path))
        if _s.S_ISREG(st.st_mode):
            return ("file",)
        if _s.S_ISDIR(st.st_mode):
            return ("dir",)
        return ("other",)

    def listdir(self, path):
        return sorted(os.listdir(path))

    def realpath(self, path):
        return os.path.realpath(path)

    def manager_up(self):
        return os.path.isdir("/run/systemd/system")


# --------------------------------------------------------------------------
# Claims (section 2.1, 3.1)
# --------------------------------------------------------------------------

def template_of(name):
    m = INSTANCE_RE.match(name)
    if m and not TEMPLATE_RE.match(name):
        return "%s.%s" % (m.group(1), m.group(3))
    return None


def covers(key, name):
    """Section 2.2(1) `covers`, verbatim."""
    if key.endswith("*"):
        return name.startswith(key[:-1])
    if name == key:
        return True
    m = TEMPLATE_RE.match(key)
    if m:
        anchor, suffix = m.group(1), "." + m.group(2)
        return (name.startswith(anchor) and name.endswith(suffix)
                and len(name) > len(anchor) + len(suffix))
    return False


@dataclass
class Claims:
    gate: str                       # "run" | "not-run"
    gate_reason: str = ""
    writers: list = field(default_factory=list)    # (key, writer, domain)
    packages: dict = field(default_factory=dict)   # pkg -> [domain]
    services: list = field(default_factory=list)   # (domain, id, state)

    def covering(self, name):
        return [w for w in self.writers if covers(w[0], name)]

    def conflicts(self):
        """Service ids declared both present and absent (section 3.1)."""
        by_id = {}
        for d, i, s in self.services:
            by_id.setdefault(i, []).append((d, s))
        out = []
        for i, decls in sorted(by_id.items()):
            if len({s for _, s in decls}) > 1:
                out.append({"id": i, "addresses": [
                    "%s/service/%s=%s" % (d, i, s) for d, s in decls]})
        return out


def load_claims(doc):
    domains = doc.get("domains", {}) if isinstance(doc, dict) else {}
    writers, packages, services = [], {}, []
    supervisor = None
    for dname, dom in sorted(domains.items()):
        entries = (dom or {}).get("entries", {})
        for key, ent in (entries.get("unit-writer") or {}).items():
            writers.append((key, (ent or {}).get("writer"), dname))
        for pkg in (entries.get("unit-package") or {}):
            packages.setdefault(pkg, []).append(dname)
        for sid, ent in (entries.get("service") or {}).items():
            services.append((dname, sid, (ent or {}).get("state")))
        sup = (entries.get("supervisor") or {}).get("host")
        if sup:
            supervisor = sup.get("name")
    sv = domains.get("supervision") or {}
    if sv.get("coverage") != "comprehensive":
        return Claims("not-run", "supervision.coverage is not comprehensive",
                      writers, packages, services)
    if supervisor != "systemd":
        return Claims("not-run", "supervisor is not systemd", writers, packages, services)
    return Claims("run", "", writers, packages, services)


# --------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------

@dataclass
class Artifact:
    path: str
    kind: str          # fragment | dropin | mask | alias | target | source
    link_target: str = None
    alias_of: str = None
    authorized: bool = False
    owners: list = None          # [] unowned, None unverifiable
    owners_raw: list = field(default_factory=list)
    problem: str = None
    name: str = None             # lookup name it was found under
    via: str = None              # for a link's final target: the link's canonical path
    role: str = "fragment"       # for a link's final target: what the chain belongs to (fragment | dropin)

    @property
    def unverifiable(self):
        return self.problem is not None

    @property
    def owned(self):
        return bool(self.owners)

    @property
    def local(self):
        return self.owners == [] and self.problem is None


@dataclass
class Unit:
    id: str
    names: set
    lookups: set
    props: dict = field(default_factory=dict)
    template: bool = False
    artifacts: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    verdict: str = None
    rule: int = None
    why: str = ""
    transient: bool = False
    not_found: bool = False


def parse_show(text):
    props = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    return props


def parse_records(text, min_fields):
    """(names, malformed lines) of a list-units / list-unit-files listing. A record
    whose first field is not a unit name of the four types, or that has fewer than
    min_fields fields, is malformed: dropping it silently would under-count."""
    names, bad = [], []
    for line in text.splitlines():
        t = line.split()
        if not t:
            continue
        if len(t) < min_fields or not UNIT_NAME_RE.match(t[0]):
            bad.append(line.strip()[:120])
        else:
            names.append((t[0], t[1]))
    return names, bad


CAT_HEADER_RE = re.compile(r"^# (/\S+)$")


def alias_names_from_cat(text, accept_dropin_dirs=None):
    """[Install] Alias= as `systemctl cat` prints it (fragment plus drop-ins; an
    empty assignment resets).

    Observed (S1, systemd 255 and 259): `systemctl enable` acts on an Alias= from
    the unit's own `<name>.d` (and its template's) but NOT from a dash-truncated
    `foo-.service.d` or a type-wide `service.d`, while `systemctl cat` prints all
    of them. `accept_dropin_dirs` (a set of directory names) restricts drop-in
    files to the ones `enable` acts on; None accepts every file.
    """
    aliases, section, accept = [], None, True
    for raw in text.splitlines():
        line = raw.strip()
        h = CAT_HEADER_RE.match(line)
        if h:
            d = os.path.basename(os.path.dirname(h.group(1)))
            accept = (not d.endswith(".d") or accept_dropin_dirs is None
                      or d in accept_dropin_dirs)
            section = None
            continue
        if not line or line[0] in "#;" or not accept:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section == "Install" and "=" in line:
            k, v = line.split("=", 1)
            if k.strip() == "Alias":
                if v.strip() == "":
                    aliases = []
                else:
                    aliases += v.split()
    return aliases


# -- ownership ---------------------------------------------------------------

def glob_escape(path):
    return re.sub(r"([*?\[\\])", r"\\\1", path)


def strip_arch(owner):
    # `pkg:arch` -> pkg. Package names contain no colon (Debian Policy 5.6.1).
    return owner.split(":", 1)[0]


class PkgDbUnavailable(Exception):
    pass


class DpkgUnavailable(PkgDbUnavailable):
    pass


class PacmanUnavailable(PkgDbUnavailable):
    pass


def spellings(env, canon_path):
    """Section 3.3: under /usr/lib on a merged host, ask both spellings."""
    out = [canon_path]
    if canon_path.startswith("/usr/lib/") and env.realpath("/lib") == "/usr/lib":
        out.append("/lib/" + canon_path[len("/usr/lib/"):])
    return out


def dpkg_prefix(env):
    argv = ["dpkg-query"]
    if env.dpkg_admindir:
        argv += ["--admindir", env.dpkg_admindir]
    return argv


# Observed (S1, dpkg 1.22.6 and 1.23.7): `dpkg-query --admindir /nonexistent -S x`
# exits 1 with "no path found", exactly like a missing path in a healthy
# database. A "no match" answer therefore proves nothing about the database, and
# the gate needs a positive control: a path that must be owned.
CONTROL_PATHS = ("/usr/bin/dpkg-query", "/usr/bin/dpkg")


def dpkg_usable(env):
    if env.which("dpkg-query") is None:
        return False, "dpkg-query not found in PATH"
    paths = []
    for c in CONTROL_PATHS:
        paths += [c, "/bin/" + os.path.basename(c)]
    try:
        res = query_dpkg(env, paths)
    except DpkgUnavailable as e:
        return False, str(e)
    if any(r[0] == "owners" and r[1] for r in res.values()):
        return True, ""
    return False, "dpkg database answers no owner for dpkg's own binaries (empty or unreadable database)"


NO_MATCH_RE = re.compile(r"^dpkg-query: no path found matching pattern (.+)$")
DIVERSION_RE = re.compile(r"^(?:local diversion|diversion by \S+) (from|to): (/.*)$")


def query_dpkg(env, paths, chunk=200):
    """Return {literal_path: ("owners", [raw owners]) | ("diverted",) | ("unknown", why)}.
    Raises DpkgUnavailable when the database cannot be queried at all."""
    result = {}
    paths = list(dict.fromkeys(paths))
    for i in range(0, len(paths), chunk):
        batch = paths[i:i + chunk]
        esc = {glob_escape(p): p for p in batch}
        rc, out, err = env.run(dpkg_prefix(env) + ["-S"] + list(esc))
        if rc not in (0, 1):
            raise DpkgUnavailable("dpkg-query rc=%s: %s" % (rc, err.strip()[:200]))
        owners, diverted, nomatch = {}, set(), set()
        for line in out.splitlines():
            if not line.strip():
                continue
            m = DIVERSION_RE.match(line)
            if m:
                diverted.add(m.group(2))
                continue
            k = line.find(": /")
            if k < 0:
                raise DpkgUnavailable("unparseable dpkg-query line: %r" % line[:200])
            who = [w.strip() for w in line[:k].split(", ")]
            owners.setdefault(line[k + 2:], []).extend(who)
        for line in err.splitlines():
            m = NO_MATCH_RE.match(line.strip())
            if m:
                nomatch.add(m.group(1))
        for e, p in esc.items():
            if p in diverted or e in diverted:
                result[p] = ("diverted",)
            elif p in owners:
                result[p] = ("owners", owners[p])
            elif e in nomatch or p in nomatch:
                result[p] = ("owners", [])
            else:
                result[p] = ("unknown", "no answer from dpkg-query")
    return result


# Arch Linux PKGBUILD(5) / libalpm package name and version rules:
# pkgname uses [a-z0-9@._+-] and cannot start with '-' or '.'.
PACMAN_PKG_RE = re.compile(r"^[a-z0-9@_+][a-z0-9@._+-]*\Z")
PACMAN_VER_RE = re.compile(r"^[A-Za-z0-9.+_:~-]+\Z")
PACMAN_NO_OWNER_RE = re.compile(r"^error: No package owns (/.+)\Z")
PACMAN_CONTROL_PATHS = ("/usr/bin/pacman",)
_PACMAN_AMBIGUOUS_SEPS = frozenset("\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
_PACMAN_BAD_PATH_CHARS = _PACMAN_AMBIGUOUS_SEPS | frozenset("\n\x00\ufffd")


def _validate_pacman_dbpath(dbpath):
    """Return None if valid (or omitted), else a human-readable error reason."""
    if dbpath is None:
        return None
    if not isinstance(dbpath, str) or not dbpath:
        return "pacman dbpath must be a non-empty string"
    if dbpath.startswith("-"):
        return "pacman dbpath must not start with '-'"
    if any(ch in _PACMAN_BAD_PATH_CHARS for ch in dbpath):
        return "pacman dbpath contains forbidden control or replacement character"
    return None


def _validate_pacman_query_path(path):
    if not isinstance(path, str) or not path.startswith("/"):
        raise PacmanUnavailable("invalid non-absolute path for pacman query: %r" % (path,))
    if any(ch in _PACMAN_BAD_PATH_CHARS for ch in path):
        raise PacmanUnavailable("invalid control/separator character in pacman query path: %r" % (path[:200],))


def _split_pacman_lines(text, label, allow_replacement=False):
    """Split pacman output strictly on LF without stripping literal path whitespace.
    Rejects NUL, ambiguous Unicode/CR line separators, blank lines, and (by default)
    UTF-8 replacement characters from lossy decoding."""
    if not isinstance(text, str):
        raise PacmanUnavailable("non-string %s" % label)
    if "\x00" in text:
        raise PacmanUnavailable("NUL byte in %s" % label)
    if any(ch in _PACMAN_AMBIGUOUS_SEPS for ch in text):
        raise PacmanUnavailable("ambiguous line separator in %s" % label)
    if not allow_replacement and "\ufffd" in text:
        raise PacmanUnavailable("lossy UTF-8 decoding in %s" % label)
    if not text:
        return []
    body = text[:-1] if text.endswith("\n") else text
    lines = body.split("\n")
    for line in lines:
        if line == "":
            raise PacmanUnavailable("unexpected blank line in %s" % label)
    return lines


def _run_pacman(env, argv):
    try:
        return env.run(argv)
    except (OSError, ValueError) as e:
        raise PacmanUnavailable("pacman launch failed: %s" % (e,)) from e


def pacman_prefix(env):
    dbpath = getattr(env, "pacman_dbpath", None)
    err = _validate_pacman_dbpath(dbpath)
    if err is not None:
        raise PacmanUnavailable(err)
    argv = ["pacman"]
    if dbpath is not None:
        argv += ["--dbpath", dbpath]
    return argv


def parse_pacman_qo_line(line):
    """Parse one stdout line of `pacman -Qo -- <path>`:
    `<abs_path> is owned by <pkgname> <version>`.
    Raises PacmanUnavailable on any malformed output."""
    marker = " is owned by "
    if marker not in line:
        raise PacmanUnavailable("unparseable pacman -Qo line: %r" % line[:200])
    path, rest = line.rsplit(marker, 1)
    if not path.startswith("/"):
        raise PacmanUnavailable("non-absolute path in pacman -Qo line: %r" % line[:200])
    parts = rest.split(" ")
    if len(parts) != 2:
        raise PacmanUnavailable("malformed owner/version in pacman -Qo line: %r" % line[:200])
    pkg, ver = parts
    if not PACMAN_PKG_RE.match(pkg):
        raise PacmanUnavailable("invalid pacman package name %r in line: %r" % (pkg[:80], line[:200]))
    if not PACMAN_VER_RE.match(ver):
        raise PacmanUnavailable("invalid pacman package version %r in line: %r" % (ver[:80], line[:200]))
    return path, pkg, ver


# Pacman's query_fileowner() increments its return code by 1 for each unowned
# target in a batch (and exits with that count). Keeping batch size <= 100
# guarantees a legitimate miss count never collides with timeout (124),
# not-found (127), signal (>= 128), or 8-bit exit-status wraparound (256).
PACMAN_MAX_CHUNK = 100


def query_pacman_manifest(env, wanted_paths):
    """Cross-check queried paths against the complete installed ALPM file list
    (`pacman -Ql`) because `pacman -Qo` stops at the first matching package for
    regular files and symlinks. Canonicalizes parent directories while preserving
    final symlinks so usrmerge aliases (`/lib/...` vs `/usr/lib/...`) cannot hide
    a second owning package. Always verifies the positive-control binary in each
    manifest and rejects duplicate records for queried/control paths.
    Returns {canonical_parent_path: sorted_unique_pkg_list}."""
    dir_cache = {}

    def canon_cached(path):
        parent = os.path.dirname(path)
        cparent = dir_cache.get(parent)
        if cparent is None:
            cparent = env.realpath(parent)
            dir_cache[parent] = cparent
        return os.path.join(cparent, os.path.basename(path))

    wanted_canon = {canon_cached(p) for p in wanted_paths}
    control_canon = {canon_cached(p) for p in PACMAN_CONTROL_PATHS}
    tracked_canon = wanted_canon | control_canon
    tracked_dirs = {os.path.dirname(cp) for cp in tracked_canon}
    rc, out, err = _run_pacman(env, pacman_prefix(env) + ["-Ql"])
    if rc != 0:
        raise PacmanUnavailable("pacman -Ql rc=%s: %s" % (rc, err.strip()[:200]))
    if err:
        raise PacmanUnavailable("unexpected pacman -Ql stderr: %s" % err.strip()[:200])
    lines = _split_pacman_lines(out, "pacman -Ql stdout", allow_replacement=True)
    owners_by_canon = {}
    for line in lines:
        pkg, sep, path = line.partition(" ")
        if sep != " " or not PACMAN_PKG_RE.match(pkg) or not path.startswith("/"):
            raise PacmanUnavailable("malformed pacman -Ql line: %r" % line[:200])
        if path.endswith("/"):
            if "\ufffd" in path and os.path.dirname(canon_cached(path.rstrip("/") or "/")) in tracked_dirs:
                raise PacmanUnavailable("lossy UTF-8 decoding in pacman -Ql near queried path: %r" % path[:200])
            continue
        cpath = canon_cached(path)
        if "\ufffd" in path:
            if os.path.dirname(cpath) in tracked_dirs:
                raise PacmanUnavailable("lossy UTF-8 decoding in pacman -Ql near queried path: %r" % path[:200])
            continue
        if cpath in tracked_canon:
            pkgs = owners_by_canon.setdefault(cpath, [])
            if pkg in pkgs:
                raise PacmanUnavailable("duplicate pacman -Ql record for %s (%s)" % (cpath, pkg))
            pkgs.append(pkg)
    control_owners = [owners_by_canon.get(cp, []) for cp in sorted(control_canon)]
    if any(len(pkgs) > 1 for pkgs in control_owners):
        raise PacmanUnavailable("ambiguous pacman -Ql control ownership for %s" % (PACMAN_CONTROL_PATHS[0],))
    if not any(len(pkgs) == 1 for pkgs in control_owners):
        raise PacmanUnavailable(
            "pacman -Ql manifest reports no owner for positive-control binary %s" % (PACMAN_CONTROL_PATHS[0],)
        )
    return {cp: sorted(pkgs) for cp, pkgs in owners_by_canon.items()}


def query_pacman(env, paths, chunk=PACMAN_MAX_CHUNK):
    """Return {literal_path: ("owners", [pkg]) | ("owners", []) | ("unknown", why)}.
    Raises PacmanUnavailable when pacman cannot be queried or emits malformed/error/partial output."""
    if isinstance(chunk, bool) or not isinstance(chunk, int) or chunk < 1:
        raise PacmanUnavailable("invalid pacman batch size: %r" % (chunk,))
    step = min(chunk, PACMAN_MAX_CHUNK)
    paths = list(dict.fromkeys(paths))
    if not paths:
        return {}
    for p in paths:
        _validate_pacman_query_path(p)
    prefix = pacman_prefix(env)
    qo_owners = {}
    qo_nomatch = set()
    for i in range(0, len(paths), step):
        batch = paths[i:i + step]
        batch_set = set(batch)
        rc, out, err = _run_pacman(env, prefix + ["-Qo", "--"] + batch)
        if isinstance(rc, bool) or not isinstance(rc, int) or rc < 0 or rc >= 124:
            raise PacmanUnavailable("pacman -Qo rc=%s: %s" % (rc, err.strip()[:200]))
        owners = {}
        nomatch = set()
        for line in _split_pacman_lines(out, "pacman -Qo stdout"):
            path, pkg, _ver = parse_pacman_qo_line(line)
            if path not in batch_set:
                raise PacmanUnavailable("unexpected path in pacman -Qo output: %r" % path[:200])
            if path in owners:
                raise PacmanUnavailable("multiple pacman owners reported for %s" % path)
            owners[path] = pkg
        for line in _split_pacman_lines(err, "pacman -Qo stderr"):
            m = PACMAN_NO_OWNER_RE.match(line)
            if not m:
                raise PacmanUnavailable("pacman -Qo error: %s" % line[:200])
            miss = m.group(1)
            if miss not in batch_set:
                raise PacmanUnavailable("unexpected unowned path in pacman -Qo stderr: %r" % miss[:200])
            if miss in nomatch:
                raise PacmanUnavailable("duplicate unowned diagnostic in pacman -Qo stderr for %s" % miss)
            nomatch.add(miss)
        overlap = owners.keys() & nomatch
        if overlap:
            raise PacmanUnavailable("contradictory pacman -Qo output for %s" % sorted(overlap)[0])
        if rc != len(nomatch):
            raise PacmanUnavailable(
                "pacman -Qo rc=%s does not match unowned target count %d: %s"
                % (rc, len(nomatch), err.strip()[:200])
            )
        missing = [p for p in batch if p not in owners and p not in nomatch]
        if missing:
            raise PacmanUnavailable(
                "pacman -Qo omitted %d requested path(s), e.g. %r" % (len(missing), missing[0][:200])
            )
        qo_owners.update(owners)
        qo_nomatch.update(nomatch)

    manifest = query_pacman_manifest(env, paths)
    result = {}
    for p in paths:
        ql_pkgs = manifest.get(canon_path(env, p), [])
        if p in qo_owners:
            qo_pkg = qo_owners[p]
            if ql_pkgs == [qo_pkg]:
                result[p] = ("owners", [qo_pkg])
            elif len(ql_pkgs) > 1:
                result[p] = (
                    "unknown",
                    "ambiguous pacman ownership (multiple ALPM packages list %s: %s)"
                    % (p, ", ".join(ql_pkgs)),
                )
            else:
                result[p] = (
                    "unknown",
                    "unverifiable pacman ownership (pacman -Qo reported %s, pacman -Ql lists %s)"
                    % (qo_pkg, ", ".join(ql_pkgs) if ql_pkgs else "none"),
                )
        else:
            if not ql_pkgs:
                result[p] = ("owners", [])
            else:
                result[p] = (
                    "unknown",
                    "contradictory pacman ownership (pacman -Qo reported unowned, pacman -Ql lists %s)"
                    % ", ".join(ql_pkgs),
                )
    return result


def pacman_usable(env):
    """K7 positive-control health check for the pacman/ALPM local database."""
    err = _validate_pacman_dbpath(getattr(env, "pacman_dbpath", None))
    if err is not None:
        return False, err
    if env.which("pacman") is None:
        return False, "pacman not found in PATH"
    try:
        res = query_pacman(env, list(PACMAN_CONTROL_PATHS))
    except PkgDbUnavailable as e:
        return False, str(e)
    for r in res.values():
        if r[0] == "owners" and r[1]:
            return True, ""
        if r[0] == "unknown":
            return False, r[1]
    return False, "pacman database answers no owner for pacman's own binary (empty or unreadable database)"


def select_pkg_manager(env):
    """Select the active package-ownership backend ('dpkg' | 'pacman').
    Returns (backend, '') on success, or (None, reason) to fail closed."""
    mode = getattr(env, "pkg_manager", "dpkg")
    dpkg_admindir = getattr(env, "dpkg_admindir", None)
    pacman_dbpath = getattr(env, "pacman_dbpath", None)
    if mode not in PKG_MANAGERS:
        return None, "unsupported package manager %r (expected one of: %s)" % (
            mode, ", ".join(PKG_MANAGERS))
    db_err = _validate_pacman_dbpath(pacman_dbpath)
    if db_err is not None:
        return None, db_err
    if dpkg_admindir and pacman_dbpath:
        return None, "cannot specify both dpkg admindir and pacman dbpath"
    if mode == "dpkg":
        if pacman_dbpath is not None:
            return None, "pacman dbpath cannot be used with pkg_manager='dpkg'"
        return "dpkg", ""
    if mode == "pacman":
        if dpkg_admindir:
            return None, "dpkg admindir cannot be used with pkg_manager='pacman'"
        return "pacman", ""
    if dpkg_admindir:
        return "dpkg", ""
    if pacman_dbpath is not None:
        return "pacman", ""
    if env.which("dpkg-query") is not None:
        return "dpkg", ""
    if env.which("pacman") is not None:
        return "pacman", ""
    return None, "neither dpkg-query nor pacman found in PATH"


def resolve_ownership(env, artifacts, pkg_manager="dpkg"):
    """Fill owners/problem on each artifact (section 3.3)."""
    if pkg_manager == "pacman":
        res = query_pacman(env, [a.path for a in artifacts])
        for a in artifacts:
            r = res[a.path]
            if r[0] == "unknown":
                a.problem, a.owners = "%s: %s" % (a.path, r[1]), None
            else:
                a.owners_raw = sorted(set(r[1]))
                a.owners = sorted(set(r[1]))
        return
    if pkg_manager != "dpkg":
        raise PkgDbUnavailable("unsupported package manager: %r" % (pkg_manager,))
    canon_to_spell = {a.path: spellings(env, a.path) for a in artifacts}
    lits = [s for sp in canon_to_spell.values() for s in sp]
    res = query_dpkg(env, lits)
    for a in artifacts:
        raw, problem = [], None
        for s in canon_to_spell[a.path]:
            r = res[s]
            if r[0] == "diverted":
                problem = "dpkg diversion on %s" % s
            elif r[0] == "unknown":
                problem = "%s: %s" % (s, r[1])
            else:
                raw += r[1]
        if problem:
            a.problem, a.owners = problem, None
        else:
            a.owners_raw = sorted(set(raw))
            a.owners = sorted({strip_arch(o) for o in raw})


# --------------------------------------------------------------------------
# Enumeration and probe (section 3.2)
# --------------------------------------------------------------------------

def dir_variants(name):
    """Drop-in directory names systemd.unit(5) reads for one unit name."""
    m = re.match(r"^(.*)\.([a-z]+)\Z", name)
    if not m:
        return [name + ".d"]
    base, suffix = m.group(1), m.group(2)
    out = [name + ".d"]
    t = template_of(name)
    if t:
        out.append(t + ".d")
    if "@" not in base:
        b = base
        while "-" in b:
            b = b[:b.rindex("-")]
            if b:
                out.append("%s-.%s.d" % (b, suffix))
    return out


def link_final(env, path, limit=LINK_LIMIT):
    """Follow a link chain by hand. Returns (final_path, hits_dev_null, problem).
    problem is None for a resolved chain (final_path set; /dev/null sets hits_dev_null)
    and otherwise says why the chain has no final target: dangling, cycle or too long.
    An unresolved chain is unverifiable (R3d), never a silently dropped target."""
    cur, seen = path, set()
    for _ in range(limit + 1):   # `limit` link hops, then the final non-link
        if cur in seen:
            return None, False, "link cycle at %s" % cur
        seen.add(cur)
        st = env.lstat(cur)
        if st is None:
            return None, False, "dangling link: %s does not exist" % cur
        if st[0] != "link":
            return cur, cur == DEV_NULL, None
        tgt = st[1]
        if tgt == DEV_NULL:
            return DEV_NULL, True, None
        cur = tgt if tgt.startswith("/") else os.path.join(os.path.dirname(cur), tgt)
        cur = os.path.normpath(cur)
        if cur == DEV_NULL:
            return DEV_NULL, True, None
    return None, False, "link chain from %s is longer than %d hops" % (path, limit)


def canon_path(env, path):
    """Resolve the directory through links, never the last component (3.3)."""
    return os.path.join(env.realpath(os.path.dirname(path)), os.path.basename(path))


class Scan:
    def __init__(self, env, claims):
        self.env, self.claims = env, claims
        self.incomplete = []
        self.units = []
        self.load_path = []

    # ---- manager
    def systemctl(self, *args):
        # --no-pager before any `--`, where it would be read as a unit name
        return self.env.run(["systemctl", args[0], "--no-pager"] + list(args[1:]))

    def enumerate_names(self):
        types = ",".join(TYPES)
        names = {}
        # An empty listing is legitimate; an unparseable record is not (R3d).
        for what, args, min_fields in (
                ("list-unit-files", ("list-unit-files", "--no-legend", "--plain", "--type=" + types), 2),
                ("list-units", ("list-units", "--all", "--no-legend", "--plain", "--type=" + types), 4)):
            rc, out, err = self.systemctl(*args)
            if rc != 0:
                self.incomplete.append("%s failed rc=%s: %s" % (what, rc, err.strip()[:200]))
                continue
            recs, bad = parse_records(out, min_fields)
            for b in bad:
                self.incomplete.append("%s: malformed record %r" % (what, b))
            for n, st in recs:
                if what == "list-unit-files":
                    names[n] = st
                else:
                    names.setdefault(n, "")
        return names

    def read_load_path(self):
        rc, out, err = self.env.run(["systemd-analyze", "unit-paths"])
        if rc != 0:
            self.incomplete.append("systemd-analyze unit-paths failed rc=%s: %s" % (rc, err.strip()[:200]))
            return
        seen = set()
        for line in out.splitlines():
            p = line.strip()
            if not p:
                continue
            if not p.startswith("/"):
                self.incomplete.append("systemd-analyze unit-paths: malformed record %r" % p[:120])
                continue
            real = self.env.realpath(p)
            if real in seen:
                continue
            seen.add(real)
            self.load_path.append(p)
        if not self.load_path:
            self.incomplete.append("systemd-analyze unit-paths gave no absolute path: the load path is unknown")

    def show(self, name):
        rc, out, err = self.systemctl("show", "--property=" + ",".join(SHOW_PROPS), "--", name)
        if rc != 0:
            return None, "systemctl show %s rc=%s: %s" % (name, rc, err.strip()[:200])
        return parse_show(out), None

    # ---- build units
    def build_units(self, names):
        groups = {}
        for n in sorted(names):
            if TEMPLATE_RE.match(n):
                u = groups.setdefault(n, Unit(n, {n}, {n}, template=True))
                continue
            props, why = self.show(n)
            if props is None or not props.get("Id"):
                u = groups.setdefault(n, Unit(n, {n}, {n}))
                u.problems.append(why or "show returned no Id")
                continue
            uid = props["Id"]
            u = groups.get(uid)
            if u is None:
                u = groups[uid] = Unit(uid, set(props.get("Names", uid).split()) | {uid}, set(), props)
            else:
                u.names |= set(props.get("Names", "").split())
            u.lookups.add(n)
            if n == uid or not u.props:
                u.props = props
        for u in groups.values():
            u.transient = u.props.get("Transient") == "yes"
            u.not_found = u.props.get("LoadState") == "not-found"
        return [u for u in groups.values() if not u.transient]

    # ---- probe
    def probe(self, u):
        env = self.env
        found = {}  # (canonical path, chain) -> Artifact

        def add(art):
            # One file can be reached through two chains: as a fragment and as a drop-in's
            # target. Each chain keeps its own record (shared ownership is asked per path), so
            # the order in which load-path directories are scanned never hides a fragment.
            c = canon_path(env, art.path)
            art.path = c
            chain = "layer" if (art.kind == "dropin" or (art.kind == "target" and art.role == "dropin")) else "fragment"
            key = (c, chain)
            old = found.get(key)
            if old is None or (art.kind in ("alias", "mask") and old.kind == "fragment"):
                found[key] = art
            elif art.kind == "target" and art.via and not old.via:
                old.via = art.via      # the same file met first as a fragment keeps the link that leads to it (K10)
            return found[key]

        look = set(u.names) | set(u.lookups)
        for n in list(look):
            t = template_of(n)
            if t:
                look.add(t)
        for d in self.load_path:
            for n in sorted(look):
                p = os.path.join(d, n)
                st = env.lstat(p)
                if st is None or st[0] == "dir":
                    continue
                if st[0] == "file":
                    add(Artifact(p, "fragment", name=n))
                elif st[0] == "link":
                    final, devnull, why = link_final(env, p)
                    if why:
                        u.problems.append("%s: %s" % (p, why))
                    if devnull:
                        add(Artifact(p, "mask", link_target=DEV_NULL, name=n))
                    else:
                        tb = os.path.basename(st[1])
                        if tb != n and UNIT_NAME_RE.match(tb):
                            add(Artifact(p, "alias", link_target=st[1], alias_of=tb, name=n))
                        else:
                            add(Artifact(p, "fragment", link_target=st[1], name=n))
                        if final is not None:
                            add(Artifact(final, "target", name=n, via=canon_path(env, p)))
                else:
                    u.problems.append("unsupported file type at %s" % p)
            dnames = []
            for n in sorted(look):
                dnames += dir_variants(n)
            for suffix in sorted({n.rsplit(".", 1)[1] for n in look if "." in n}):
                dnames.append(suffix + ".d")
            for dn in dict.fromkeys(dnames):
                dp = os.path.join(d, dn)
                st = env.lstat(dp)
                if st is None or st[0] != "dir":
                    continue
                try:
                    entries = env.listdir(dp)
                except OSError as e:
                    u.problems.append("cannot list %s: %s" % (dp, e))
                    continue
                for e in entries:
                    if not e.endswith(".conf"):
                        continue
                    fp = os.path.join(dp, e)
                    fst = env.lstat(fp)
                    if fst is None or fst[0] == "dir":
                        continue
                    if fst[0] == "link":
                        final, devnull, why = link_final(env, fp)
                        if why:
                            u.problems.append("%s: %s" % (fp, why))
                        add(Artifact(fp, "dropin", link_target=fst[1], role="dropin"))
                        if final is not None and not devnull:
                            add(Artifact(final, "target", name=e, role="dropin", via=canon_path(env, fp)))
                    else:
                        add(Artifact(fp, "dropin", role="dropin"))
        return found

    def cross_check(self, u, found):
        """FragmentPath and DropInPaths against the probe (section 3.2(4))."""
        env = self.env
        paths_known = {}
        for (c, _chain), a in found.items():
            paths_known[c] = a
            if a.link_target:
                final, _, _ = link_final(env, c)
                if final:
                    paths_known[canon_path(env, final)] = a
        fp = u.props.get("FragmentPath", "")
        if fp and fp != DEV_NULL:
            if canon_path(env, fp) not in paths_known:
                u.problems.append("FragmentPath %s not found by the probe" % fp)
        elif not fp and u.props.get("LoadState") not in (None, "not-found", "masked", "error"):
            if u.props.get("UnitFileState") != "generated":
                u.problems.append("loaded unit with empty FragmentPath")
        for dp in u.props.get("DropInPaths", "").split():
            if canon_path(env, dp) not in paths_known:
                u.problems.append("DropInPaths entry %s not found by the probe" % dp)

    def finish_artifacts(self, u, found):
        """Generated units are judged via their SourcePath (R2)."""
        arts = list(found.values())
        generated = (u.props.get("UnitFileState") == "generated"
                     or any(GENERATOR_DIR_RE.match(os.path.dirname(a.path)) for a in arts
                            if a.kind == "fragment"))
        if generated:
            arts = [a for a in arts if not (a.kind == "fragment"
                                            and GENERATOR_DIR_RE.match(os.path.dirname(a.path)))]
            src = u.props.get("SourcePath", "")
            if not src:
                # R9 (K5): a generator's unit with no source cannot be attributed
                # through its generator, and is not attributed through its
                # package either. An exact non-cfengine name claim on the unit
                # (its Id or, for an instance, its template) covers it; with no
                # such claim the scan stays incomplete, because the evidence is
                # missing, never silently clean.
                if not exact_noncf(self.claims, u):
                    u.problems.append("generated unit with empty SourcePath (unverifiable)")
            else:
                arts.append(Artifact(canon_path(self.env, src), "source"))
        return arts

    # ---- alias authorization
    def authorize_aliases(self, u):
        links = [a for a in u.artifacts if a.kind == "alias" and a.owners == []]
        if not links:
            return
        rc, out, err = self.systemctl("cat", "--", u.id)
        if rc != 0:
            u.problems.append("systemctl cat %s rc=%s: %s" % (u.id, rc, err.strip()[:200]))
            return
        dirs = {u.id + ".d"}
        if template_of(u.id):
            dirs.add(template_of(u.id) + ".d")
        wanted = set(alias_names_from_cat(out, dirs))
        for a in links:
            a.authorized = os.path.basename(a.path) in wanted

    # ---- driver
    def run(self):
        env = self.env
        if not env.manager_up():
            self.incomplete.append("manager unreachable (/run/systemd/system absent)")
            return
        pkg_mgr, why = select_pkg_manager(env)
        if pkg_mgr is None:
            self.incomplete.append("package database cannot be queried: " + why)
            return
        if pkg_mgr == "dpkg":
            ok, why = dpkg_usable(env)
        else:
            ok, why = pacman_usable(env)
        if not ok:
            self.incomplete.append("%s database cannot be queried: %s" % (pkg_mgr, why))
            return
        self.read_load_path()
        if self.incomplete:
            return
        names = self.enumerate_names()
        units = self.build_units(names)
        probes = {}
        # A unit the manager reports not-found has no fragment to judge; a drop-in
        # directory beside it is an orphan the manager ignores (section 7 item 14).
        units = [u for u in units if not u.not_found]
        for u in units:
            try:
                found = self.probe(u)
                if not u.template:
                    self.cross_check(u, found)
            except Exception as e:  # noqa: BLE001  Any probe fault marks the unit unverifiable.
                u.problems.append("probe error %r" % (e,))
                found = {}
            probes[u.id] = found
            u.artifacts = self.finish_artifacts(u, found)
        every = [a for u in units for a in u.artifacts]
        try:
            resolve_ownership(env, every, pkg_manager=pkg_mgr)
        except PkgDbUnavailable as e:
            self.incomplete.append("%s database cannot be queried: %s" % (pkg_mgr, e))
            return
        for u in units:
            for a in u.artifacts:
                if a.problem:
                    u.problems.append("%s: %s" % (a.path, a.problem))
            self.authorize_aliases(u)
        self.units = units


# --------------------------------------------------------------------------
# Verdicts (section 3.4)
# --------------------------------------------------------------------------

def exact_noncf(claims, u):
    """An exact (or template) non-cfengine claim on the unit name. A template
    key counts as exact for its instances (R7)."""
    names = {u.id}
    t = template_of(u.id)
    if t:
        names.add(t)
    for key, writer, _dom in claims.writers:
        if writer == "cfengine" or key.endswith("*"):
            continue
        if any(covers(key, n) for n in names):
            return True
    return False


def judge(claims, u, conflict_ids):
    packages = set(claims.packages)
    arts = list(u.artifacts)
    names = set(u.names) | set(u.lookups)
    cf = [w for n in names for w in claims.covering(n) if w[1] == "cfengine"]
    any_claim = [w for n in names for w in claims.covering(n)]
    owned = [a for a in arts if a.owned]
    local = [a for a in arts if a.local]
    # An owned link to an unowned target is one fragment chain, and the target is
    # local: the link does not launder it (astra A5), nor is it a second fragment.
    # A link target keeps the role of the chain it ends (a drop-in's target is part of the
    # layer, never a fragment): only fragment-chain targets feed vendor_frag and local_frag.
    def frag(a):
        return a.kind in ("fragment", "source") or (a.kind == "target" and a.role == "fragment")

    def layer(a):
        return a.kind in ("dropin", "mask") or (a.kind == "target" and a.role == "dropin")

    linked_local = {a.via for a in local if frag(a) and a.via}
    vendor_frag = [a for a in owned if frag(a) and a.path not in linked_local]
    local_frag = [a for a in local if frag(a)]
    local_layer = [a for a in local if layer(a)]
    svc = [(d, s) for d, i, s in claims.services if i in names]
    tomb = any(s == "absent" for _, s in svc)

    if u.problems:
        return 1, "incomplete", "; ".join(u.problems)[:300]
    if names & conflict_ids:
        return 1, "incomplete", "contradictory service declarations"
    if cf and vendor_frag:
        return 2, "two-writers", "cfengine claim %s over a vendor fragment" % cf[0][0]
    if local_frag and vendor_frag:
        return 3, "two-writers", "local fragment %s hides a vendor fragment" % local_frag[0].path
    if local_layer and vendor_frag and not exact_noncf(claims, u):
        return 4, "two-writers", "local %s %s on a vendor unit without an exact non-cfengine claim" % (
            local_layer[0].kind, local_layer[0].path)
    if local_layer and cf and not vendor_frag:
        return 5, "two-writers", "local %s under a cfengine claim, no vendor fragment" % local_layer[0].kind
    if cf and local_frag and tomb:
        return 6, "unmet-absence", "tombstone but %s survives" % local_frag[0].path
    if cf and local_frag and not svc:
        return 7, "extra", "cfengine-claimed fragment with no service entry"
    for a in owned:
        if not set(a.owners) <= packages:
            return 8, "extra", "%s owned by undeclared package(s) %s" % (
                a.path, sorted(set(a.owners) - packages))
    for a in local:
        if a.kind == "alias" and not a.authorized:
            return 9, "extra", "alias link %s not authorized by the target's Alias=" % a.path
    for a in local:
        if a.kind == "alias" and a.authorized:
            continue
        if not any_claim:
            return 10, "extra", "%s %s covered by no claim" % (a.kind, a.path)
    return 11, "clean", ""


def classify(env, claims):
    summary = {"row_type": "domain_coverage", "domain": "supervision"}
    out = {"summary": summary, "units": [], "conflicts": [], "incomplete": []}
    if claims.gate == "not-run":
        summary["extra_scan"] = "not-run"
        out["incomplete"] = [claims.gate_reason]
        return out
    scan = Scan(env, claims)
    scan.run()
    out["conflicts"] = claims.conflicts()
    conflict_ids = {c["id"] for c in out["conflicts"]}
    counts = {"extra": 0, "two-writers": 0, "unmet-absence": 0}
    for u in scan.units:
        u.rule, u.verdict, u.why = judge(claims, u, conflict_ids)
        if u.verdict in counts:
            counts[u.verdict] += 1
        out["units"].append({
            "id": u.id, "names": sorted(u.names | u.lookups), "verdict": u.verdict,
            "rule": u.rule, "why": u.why,
            "state": u.props.get("UnitFileState", ""),
            "artifacts": [{"path": a.path, "kind": a.kind, "owners": a.owners,
                           "owners_raw": a.owners_raw, "authorized": a.authorized, "role": a.role, "via": a.via,
                           "link_target": a.link_target, "problem": a.problem}
                          for a in u.artifacts],
        })
    reasons = list(scan.incomplete)
    reasons += ["%s: %s" % (x["id"], x["why"]) for x in out["units"] if x["verdict"] == "incomplete"]
    reasons += ["contradictory service declarations for %s: %s" % (c["id"], ", ".join(c["addresses"]))
                for c in out["conflicts"]]
    out["incomplete"] = reasons
    if reasons:
        summary["extra_scan"] = "incomplete"
    else:
        summary["extra_scan"] = "complete"
        summary["extra_entries"] = counts["extra"]
        summary["two_writers"] = counts["two-writers"]
        summary["unmet_absence"] = counts["unmet-absence"]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only unit-namespace classifier (schema v5, S1)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--claims", help="goal-file-shaped JSON file with unit-writer/unit-package/service claims")
    g.add_argument("--claims-json", help="the same JSON inline, so the script can be piped over ssh with nothing written on the host")
    ap.add_argument("--pkg-manager", choices=PKG_MANAGERS, default="auto",
                    help="package ownership backend (default: auto; prefers dpkg-query, else pacman)")
    ap.add_argument("--dpkg-admindir", help="dpkg database directory (test databases; default: the host's)")
    ap.add_argument("--pacman-dbpath", help="pacman database directory (test databases; default: the host's)")
    ap.add_argument("--quiet", action="store_true", help="print only the summary row")
    a = ap.parse_args(argv)
    db_err = _validate_pacman_dbpath(a.pacman_dbpath)
    if db_err is not None:
        ap.error("--pacman-dbpath: " + db_err)
    if a.dpkg_admindir and a.pacman_dbpath is not None:
        ap.error("--dpkg-admindir and --pacman-dbpath are mutually exclusive")
    if a.pkg_manager == "dpkg" and a.pacman_dbpath is not None:
        ap.error("--pacman-dbpath cannot be used with --pkg-manager dpkg")
    if a.pkg_manager == "pacman" and a.dpkg_admindir:
        ap.error("--dpkg-admindir cannot be used with --pkg-manager pacman")
    if a.claims_json is not None:
        claims = load_claims(json.loads(a.claims_json))
    else:
        with open(a.claims) as f:
            claims = load_claims(json.load(f))
    out = classify(Env(dpkg_admindir=a.dpkg_admindir, pkg_manager=a.pkg_manager,
                       pacman_dbpath=a.pacman_dbpath), claims)
    json.dump(out["summary"] if a.quiet else out, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    for r in out["incomplete"]:
        print("incomplete: " + r, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
