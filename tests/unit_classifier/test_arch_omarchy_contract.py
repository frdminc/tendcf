"""Hermetic Arch Linux / Omarchy contract tests for tools/unit_classifier.py (#166).

Pure stdlib, zero root, zero real pacman, zero real systemd required. Intended
to run isolated with warnings treated as errors:

    PYTHONDONTWRITEBYTECODE=1 python3 -I -S -B -W error \
        -m unittest discover -s tests/unit_classifier \
        -p 'test_arch_omarchy_contract.py' -v

Covers the Arch/Omarchy contract documented in docs/architecture/arch-omarchy-target.md:
  1. Synthetic FakeArchEnv configured with pkg_manager="pacman" and --dbpath:
     pacman-owned Arch/Omarchy vendor units, shipped drop-ins, aliases, and
     masks classify cleanly without false two-writers.
  2. Conflict detection when tendcf (cfengine) claims a pacman-owned unit vs
     legitimate unit-package ownership and exact non-cfengine external claims
     (mapped to schema writer "third-party" / "tendcf-install"), plus local
     fragment/drop-in/mask overrides and tombstones.
  3. Read-only ALLOWED_COMMANDS enforcement (including direct uc.Env.run()
     refusal of mutating pacman -S/-R/-U, missing --, extra -Ql args, and
     non-allowlisted Arch/Omarchy tools) plus assertion that scans pass
     --dbpath and never invoke dpkg-query or systemctl --user.
  4. Fail-closed extra_scan="incomplete" (with summary counts omitted) when
     pacman is absent, fails K7 control probe, errors, times out, returns
     mismatched miss counts, emits malformed/ambiguous/lossy output, or
     disagrees with the full pacman -Ql manifest (including /lib vs /usr/lib
     usr-merge aliases), plus a real-subprocess synthetic ALPM DB check.

Note: tests/unit_classifier/test_pacman_classifier.py already provides deep
backend parser/subprocess coverage (50 tests). This module focuses on the
end-to-end Arch/Omarchy target contract via FakeArchEnv.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
import unit_classifier as uc  # noqa: E402

U = "/usr/lib/systemd/system"
E = "/etc/systemd/system"
R = "/run/systemd/system"
DEFAULT_DBPATH = "/var/lib/pacman"
# 12-directory system load path order matching systemd-analyze unit-paths
# (schema-v5-dpkg-reconciliation-2026-11-02.md section 6 row 7).
ARCH_UNIT_PATHS = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    E,
    "/etc/systemd/system.attached",
    R,
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    U,
    "/run/systemd/generator.late",
]


class FakeArchEnv(uc.Env):
    """Synthetic Arch Linux / Omarchy systemd host using pacman + --dbpath."""

    def __init__(self, pacman_dbpath=DEFAULT_DBPATH, pkg_manager="pacman",
                 have_pacman=True, have_dpkg=False, dpkg_admindir=None,
                 timeout=uc.RUN_TIMEOUT):
        super().__init__(
            dpkg_admindir=dpkg_admindir,
            path="",
            timeout=timeout,
            pkg_manager=pkg_manager,
            pacman_dbpath=pacman_dbpath,
        )
        # Arch Linux is fully usr-merged (/lib -> usr/lib, /bin -> usr/bin, /sbin -> usr/bin).
        self.fs = {
            "/lib": ("link", "usr/lib"),
            "/bin": ("link", "usr/bin"),
            "/sbin": ("link", "usr/bin"),
            "/usr/sbin": ("link", "bin"),
            "/usr/bin/pacman": ("file",),
        }
        # path -> (pkgname, version) or [(pkgname, version), ...]
        self.alpm_files = {"/usr/bin/pacman": ("pacman", "7.1.0.r1.g0000000-1")}
        self.units = {}
        self.unit_files = {}
        self.install_alias = {}
        self.manager = True
        self.have_pacman = have_pacman
        self.have_dpkg = have_dpkg
        self.pacman_error = None     # optional (rc, out, err) override for all pacman calls
        self.qo_handler = None       # optional callable(paths, argv) -> (rc, out, err)
        self.ql_handler = None       # optional callable(argv) -> (rc, out, err)
        self.commands = []
        self.dbpath_checked = []

    def which(self, tool):
        if tool == "pacman":
            return "/usr/bin/pacman" if self.have_pacman else None
        if tool == "dpkg-query":
            return "/usr/bin/dpkg-query" if self.have_dpkg else None
        return "/usr/bin/" + tool

    def manager_up(self):
        return self.manager

    def lstat(self, path):
        path = os.path.normpath(path)
        if path in self.fs:
            return self.fs[path]
        if any(k.startswith(path + "/") for k in self.fs):
            return ("dir",)
        return None

    def listdir(self, path):
        path = os.path.normpath(path)
        return sorted({k[len(path) + 1:].split("/")[0] for k in self.fs if k.startswith(path + "/")})

    def realpath(self, path):
        if path == "/lib":
            return "/usr/lib"
        if path.startswith("/lib/"):
            return "/usr/lib/" + path[5:]
        if path in ("/bin", "/sbin", "/usr/sbin"):
            return "/usr/bin"
        if path.startswith("/bin/"):
            return "/usr/bin/" + path[5:]
        if path.startswith("/sbin/"):
            return "/usr/bin/" + path[6:]
        if path.startswith("/usr/sbin/"):
            return "/usr/bin/" + path[10:]
        return path

    def run(self, argv):
        self.commands.append(list(argv))
        tool = os.path.basename(argv[0])
        rest = list(argv[1:])
        if tool == "systemd-analyze":
            return 0, "\n".join(ARCH_UNIT_PATHS) + "\n", ""
        if tool == "systemctl":
            return self._systemctl(rest)
        if tool == "pacman":
            return self._pacman(rest, argv)
        if tool == "dpkg-query":
            return 2, "", "dpkg-query: unexpected invocation on Arch host\n"
        raise AssertionError("unexpected tool in FakeArchEnv: %r" % (argv,))

    def _systemctl(self, args):
        if args[0] == "list-unit-files":
            rows = ["%-48s %-10s enabled\n" % (n, st) for n, st in sorted(self.unit_files.items())]
            return 0, "".join(rows), ""
        if args[0] == "list-units":
            rows = ["%-48s loaded active running arch\n" % n for n in sorted(self.units)]
            return 0, "".join(rows), ""
        name = args[args.index("--") + 1] if "--" in args else args[-1]
        if args[0] == "show":
            props = self.units.get(name)
            if props is None:
                props = {
                    "Id": name,
                    "Names": name,
                    "LoadState": "not-found",
                    "UnitFileState": "",
                    "FragmentPath": "",
                    "SourcePath": "",
                    "DropInPaths": "",
                    "Transient": "no",
                }
            return 0, "".join("%s=%s\n" % kv for kv in props.items()), ""
        if args[0] == "cat":
            props = self.units[name]
            aliases = self.install_alias.get(props["Id"], [])
            body = "# %s\n[Unit]\nDescription=arch\n[Install]\n%s" % (
                props["FragmentPath"],
                "".join("Alias=%s\n" % a for a in aliases),
            )
            return 0, body, ""
        raise AssertionError("unexpected systemctl args: %r" % (args,))

    def _owner_records(self, path):
        rec = self.alpm_files.get(path)
        if rec is None:
            return []
        if isinstance(rec, list):
            return list(rec)
        return [rec]

    def _pacman(self, args, full_argv):
        if not self.have_pacman:
            return 127, "", "pacman: not found in PATH"
        dbpath = None
        if args[:1] == ["--dbpath"]:
            dbpath = args[1]
            self.dbpath_checked.append(dbpath)
            args = args[2:]
        else:
            self.dbpath_checked.append(None)
        if self.pacman_error is not None:
            return self.pacman_error
        if self.pacman_dbpath is not None and dbpath != self.pacman_dbpath:
            return 1, "", "error: failed to initialize alpm library\n"
        if args == ["-Ql"]:
            if self.ql_handler is not None:
                return self.ql_handler(full_argv)
            lines = []
            for p in sorted(self.alpm_files):
                for pkg, _ver in self._owner_records(p):
                    lines.append("%s %s" % (pkg, p))
            return 0, "\n".join(lines) + ("\n" if lines else ""), ""
        if args[:2] != ["-Qo", "--"]:
            raise AssertionError("disallowed pacman args reached FakeArchEnv: %r" % (full_argv,))
        paths = args[2:]
        if self.qo_handler is not None:
            return self.qo_handler(paths, full_argv)
        out, err, rc = [], [], 0
        for p in paths:
            recs = self._owner_records(p)
            if recs:
                # Mirror real pacman 7.x query_fileowner(): first match wins.
                pkg, ver = recs[0]
                out.append("%s is owned by %s %s" % (p, pkg, ver))
            else:
                err.append("error: No package owns %s" % p)
                rc += 1
        return rc, "\n".join(out) + ("\n" if out else ""), "\n".join(err) + ("\n" if err else "")

    # ---- fixture builders
    def put(self, path, entry, pkg=None, ver="1.0-1"):
        self.fs[path] = entry
        if pkg is not None:
            self.alpm_files[path] = (pkg, ver)

    def add_unit(self, uid, frag="", names=None, dropins=(), ufs="static",
                 load="loaded", source="", transient="no", lookup=True):
        self.units[uid] = {
            "Id": uid,
            "Names": " ".join(names or [uid]),
            "LoadState": load,
            "UnitFileState": ufs,
            "FragmentPath": frag,
            "SourcePath": source,
            "DropInPaths": " ".join(dropins),
            "Transient": transient,
        }
        if lookup:
            self.unit_files[uid] = ufs

    def pacman_unit(self, name, pkg, ver="1.0-1", d=U, aliases=(), **kw):
        path = "%s/%s" % (d, name)
        self.put(path, ("file",), pkg=pkg, ver=ver)
        self.add_unit(name, frag=path, **kw)
        if aliases:
            self.install_alias[name] = list(aliases)
        return path

    def local_unit(self, name, d=E, **kw):
        path = "%s/%s" % (d, name)
        self.put(path, ("file",))
        self.add_unit(name, frag=path, **kw)
        return path

    def dropin(self, unit, d=E, fname="override.conf", pkg=None, ver="1.0-1", sub=None):
        path = "%s/%s.d/%s" % (d, sub or unit, fname)
        self.put(path, ("file",), pkg=pkg, ver=ver)
        if unit in self.units:
            cur = self.units[unit]["DropInPaths"]
            self.units[unit]["DropInPaths"] = (cur + " " + path).strip()
        return path

    def alias(self, name, target, d=E, pkg=None, ver="1.0-1"):
        tgt = target if "/" in target else U + "/" + target
        self.put("%s/%s" % (d, name), ("link", tgt), pkg=pkg, ver=ver)
        tid = os.path.basename(target)
        self.unit_files[name] = "alias"
        base = self.units[tid]
        self.units[name] = dict(base, Names=(base["Names"] + " " + name))
        self.units[tid] = dict(base, Names=(base["Names"] + " " + name))

    def mask(self, name, d=E, pkg=None, ver="1.0-1"):
        self.put("%s/%s" % (d, name), ("link", "/dev/null"), pkg=pkg, ver=ver)
        if name in self.units:
            self.units[name]["LoadState"] = "masked"
            self.units[name]["UnitFileState"] = "masked"
            self.units[name]["FragmentPath"] = "%s/%s" % (d, name)


def make_claims(pkgs=(), writers=None, services=None, pkg_writer="pacman",
                coverage="comprehensive", supervisor="systemd"):
    ents = {}
    if writers:
        ents["unit-writer"] = {k: {"state": "present", "writer": w} for k, w in writers.items()}
    if pkgs:
        ents["unit-package"] = {p: {"state": "present", "writer": pkg_writer} for p in pkgs}
    if services:
        ents["service"] = {k: {"state": st} for k, st in services.items()}
    doc = {
        "domains": {
            "supervision": {"coverage": coverage, "entries": ents},
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {"supervisor": {"host": {"state": "present", "name": supervisor}}},
            },
        }
    }
    return uc.load_claims(doc)


def unit_entry(out, name):
    matches = [u for u in out["units"] if name in u["names"]]
    assert len(matches) == 1, matches
    return matches[0]


def write_alpm_pkg(dbpath, name, version, abs_paths):
    pkgdir = os.path.join(dbpath, "local", "%s-%s" % (name, version))
    os.makedirs(pkgdir, exist_ok=True)
    with open(os.path.join(pkgdir, "desc"), "w", encoding="utf-8") as fh:
        fh.write("%%NAME%%\n%s\n\n%%VERSION%%\n%s\n" % (name, version))
    with open(os.path.join(pkgdir, "files"), "w", encoding="utf-8") as fh:
        fh.write("%FILES%\n")
        for p in abs_paths:
            fh.write(p.lstrip("/") + "\n")


SYNTHETIC_PACMAN_SCRIPT = """#!{python}
import os
import sys

args = sys.argv[1:]
dbpath = None
if len(args) >= 2 and args[0] == "--dbpath":
    dbpath = args[1]
    args = args[2:]
if args == ["-Ql"]:
    mode, paths = "ql", []
elif args[:2] == ["-Qo", "--"]:
    mode, paths = "qo", args[2:]
else:
    sys.stderr.write("error: invalid option\\n")
    sys.exit(2)
local_dir = os.path.join(dbpath, "local") if dbpath else "/nonexistent"
if not os.path.isdir(local_dir):
    sys.stderr.write("error: failed to initialize alpm library\\n")
    sys.exit(1)
first_owner = {{}}
entries = []
for ent in sorted(os.listdir(local_dir)):
    edir = os.path.join(local_dir, ent)
    desc_p = os.path.join(edir, "desc")
    files_p = os.path.join(edir, "files")
    if not (os.path.isfile(desc_p) and os.path.isfile(files_p)):
        continue
    name = ver = ""
    sec = None
    with open(desc_p, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line.startswith("%") and line.endswith("%"):
                sec = line
                continue
            if not line:
                sec = None
                continue
            if sec == "%NAME%":
                name = line
            elif sec == "%VERSION%":
                ver = line
    in_files = False
    with open(files_p, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line == "%FILES%":
                in_files = True
                continue
            if not line:
                in_files = False
                continue
            if in_files:
                abs_p = "/" + line
                entries.append((name, abs_p))
                if not line.endswith("/") and abs_p not in first_owner:
                    first_owner[abs_p] = (name, ver)
if mode == "ql":
    for name, abs_p in entries:
        sys.stdout.write("%s %s\\n" % (name, abs_p))
    sys.exit(0)
rc = 0
for p in paths:
    hit = first_owner.get(p)
    if hit:
        sys.stdout.write("%s is owned by %s %s\\n" % (p, hit[0], hit[1]))
    else:
        sys.stderr.write("error: No package owns %s\\n" % p)
        rc += 1
sys.exit(rc)
"""


class ArchOmarchyCleanOwnership(unittest.TestCase):
    """pacman-owned Arch/Omarchy vendor units classify cleanly without false two-writers."""

    def test_omarchy_stack_vendor_units_and_dropins_classify_clean(self):
        env = FakeArchEnv(pacman_dbpath="/tmp/omarchy-db")
        env.pacman_unit("sshd.service", "openssh", ver="9.9p1-2")
        env.pacman_unit("iwd.service", "iwd", ver="3.3-1")
        env.pacman_unit("dbus-broker.service", "dbus-broker-units", ver="36-4")
        env.alias("dbus.service", "dbus-broker.service", d=U, pkg="dbus-broker-units", ver="36-4")
        env.pacman_unit("snapper-timeline.timer", "snapper", ver="0.12.1-1")
        env.pacman_unit("limine-snapper-sync.service", "limine-snapper-sync", ver="1.8.0-1")
        env.dropin("limine-snapper-sync.service", d=E, fname="10-omarchy.conf", pkg="omarchy-config", ver="1.0-1")
        env.pacman_unit("legacy-hwclock.service", "systemd", ver="257.3-1")
        env.mask("legacy-hwclock.service", d=U, pkg="systemd", ver="257.3-1")

        cl = make_claims(pkgs=[
            "openssh",
            "iwd",
            "dbus-broker-units",
            "snapper",
            "limine-snapper-sync",
            "omarchy-config",
            "systemd",
        ])
        out = uc.classify(env, cl)
        self.assertEqual(
            out["summary"],
            {
                "row_type": "domain_coverage",
                "domain": "supervision",
                "extra_scan": "complete",
                "extra_entries": 0,
                "two_writers": 0,
                "unmet_absence": 0,
            },
            out["incomplete"],
        )
        for uid in (
            "sshd.service",
            "iwd.service",
            "dbus-broker.service",
            "snapper-timeline.timer",
            "limine-snapper-sync.service",
            "legacy-hwclock.service",
        ):
            with self.subTest(unit=uid):
                u = unit_entry(out, uid)
                self.assertEqual((u["verdict"], u["rule"]), ("clean", 11))
        self.assertTrue(env.dbpath_checked)
        self.assertTrue(all(p == "/tmp/omarchy-db" for p in env.dbpath_checked))

    def test_arch_pkgbuild_names_and_epoch_versions_supported(self):
        env = FakeArchEnv()
        env.pacman_unit("r-serve.service", "r", ver="4.4.1-1")
        env.pacman_unit("p7zip.service", "7zip", ver="24.09-1")
        env.pacman_unit("sync_helper.service", "limine_snapper@git+1", ver="1:2.3.arch1~rc1-2.1")

        out = uc.classify(env, make_claims(pkgs=["r", "7zip", "limine_snapper@git+1"]))
        self.assertEqual(out["summary"]["extra_scan"], "complete", out["incomplete"])
        self.assertEqual(out["summary"]["two_writers"], 0)
        self.assertEqual(out["summary"]["extra_entries"], 0)

    def test_real_subprocess_dbpath_classifies_synthetic_alpm_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            dbpath = os.path.join(tmp, "alpm-db")
            os.mkdir(bindir)
            exe = os.path.join(bindir, "pacman")
            with open(exe, "w", encoding="utf-8") as fh:
                fh.write(SYNTHETIC_PACMAN_SCRIPT.format(python=sys.executable))
            os.chmod(exe, 0o755)
            write_alpm_pkg(dbpath, "pacman", "7.1.0-1", ["/usr/bin/pacman"])
            write_alpm_pkg(dbpath, "openssh", "9.9p1-2", [U + "/sshd.service"])
            write_alpm_pkg(dbpath, "snapper", "0.12.1-1", [U + "/snapper-timeline.timer"])

            # Route pacman calls through the real uc.Env.run() while keeping systemctl canned.
            real_env = uc.Env(path=bindir, pkg_manager="pacman", pacman_dbpath=dbpath)

            class HybridArchEnv(FakeArchEnv):
                def which(self, tool):
                    if tool == "pacman":
                        return real_env.which(tool)
                    return super().which(tool)

                def run(self, argv):
                    self.commands.append(list(argv))
                    if os.path.basename(argv[0]) == "pacman":
                        return real_env.run(argv)
                    return super().run(argv)

            env = HybridArchEnv(pacman_dbpath=dbpath)
            env.pacman_unit("sshd.service", "openssh", ver="9.9p1-2")
            env.pacman_unit("snapper-timeline.timer", "snapper", ver="0.12.1-1")
            env.local_unit("tendcf.canary.service")

            cl = make_claims(
                pkgs=["openssh", "snapper"],
                writers={"tendcf.canary.*": "cfengine"},
                services={"tendcf.canary.service": "present"},
            )
            out = uc.classify(env, cl)
            self.assertEqual(
                out["summary"],
                {
                    "row_type": "domain_coverage",
                    "domain": "supervision",
                    "extra_scan": "complete",
                    "extra_entries": 0,
                    "two_writers": 0,
                    "unmet_absence": 0,
                },
                out["incomplete"],
            )
            self.assertEqual(unit_entry(out, "sshd.service")["verdict"], "clean")
            self.assertEqual(unit_entry(out, "snapper-timeline.timer")["verdict"], "clean")
            self.assertEqual(unit_entry(out, "tendcf.canary.service")["verdict"], "clean")
            pac_cmds = [c for c in env.commands if os.path.basename(c[0]) == "pacman"]
            self.assertTrue(pac_cmds)
            self.assertTrue(all(c[1:3] == ["--dbpath", dbpath] for c in pac_cmds))


class ArchOmarchyConflictContracts(unittest.TestCase):
    """Conflict detection: tendcf vs pacman-owned units vs legitimate unit-package/external claims."""

    def test_tendcf_claim_over_pacman_unit_is_two_writers(self):
        cases = (
            ("exact_cfengine_with_service", {"sshd.service": "cfengine"}, {"sshd.service": "present"}),
            ("exact_cfengine_without_service", {"sshd.service": "cfengine"}, None),
            ("prefix_cfengine_with_service", {"ssh*": "cfengine"}, {"sshd.service": "present"}),
        )
        for label, writers, services in cases:
            with self.subTest(label=label):
                env = FakeArchEnv()
                env.pacman_unit("sshd.service", "openssh", ver="9.9p1-2")
                out = uc.classify(env, make_claims(pkgs=["openssh"], writers=writers, services=services))
                self.assertEqual(out["summary"]["extra_scan"], "complete")
                self.assertEqual(out["summary"]["two_writers"], 1)
                self.assertEqual(out["summary"]["extra_entries"], 0)
                u = unit_entry(out, "sshd.service")
                self.assertEqual((u["verdict"], u["rule"]), ("two-writers", 2))

    def test_tendcf_claim_on_pacman_alias_is_two_writers(self):
        env = FakeArchEnv()
        env.pacman_unit("dbus-broker.service", "dbus-broker-units")
        env.alias("dbus.service", "dbus-broker.service", d=U, pkg="dbus-broker-units")
        out = uc.classify(
            env,
            make_claims(
                pkgs=["dbus-broker-units"],
                writers={"dbus.service": "cfengine"},
                services={"dbus.service": "present"},
            ),
        )
        self.assertEqual(out["summary"]["two_writers"], 1)
        u = unit_entry(out, "dbus-broker.service")
        self.assertEqual((u["verdict"], u["rule"]), ("two-writers", 2))

    def test_unit_package_and_legitimate_external_claims_do_not_conflict(self):
        env = FakeArchEnv()
        env.pacman_unit("sshd.service", "openssh")
        env.pacman_unit("iwd.service", "iwd")
        env.dropin("iwd.service", d=E, fname="local-wifi.conf")
        env.local_unit("tendcf-execd.service")
        env.local_unit("tendcf.canary.service")
        env.local_unit("external-helper.service")

        cl = make_claims(
            pkgs=["openssh", "iwd"],
            writers={
                "iwd.service": "third-party",
                "tendcf-execd.service": "tendcf-install",
                "tendcf.canary.*": "cfengine",
                "external-helper.service": "third-party",
            },
            services={"tendcf.canary.service": "present"},
        )
        out = uc.classify(env, cl)
        self.assertEqual(out["summary"]["extra_scan"], "complete", out["incomplete"])
        self.assertEqual(out["summary"]["two_writers"], 0)
        self.assertEqual(out["summary"]["extra_entries"], 0)
        for uid in (
            "sshd.service",
            "iwd.service",
            "tendcf-execd.service",
            "tendcf.canary.service",
            "external-helper.service",
        ):
            self.assertEqual(unit_entry(out, uid)["verdict"], "clean", uid)

    def test_local_overrides_and_undeclared_pacman_unit(self):
        env = FakeArchEnv()
        # Local fragment hiding pacman vendor unit -> rule 3 even under third-party claim.
        env.pacman_unit("snapper-cleanup.service", "snapper")
        env.put(E + "/snapper-cleanup.service", ("file",))
        env.units["snapper-cleanup.service"]["FragmentPath"] = E + "/snapper-cleanup.service"
        # Unclaimed local drop-in over pacman vendor unit -> rule 4.
        env.pacman_unit("limine-snapper-sync.service", "limine-snapper-sync")
        env.dropin("limine-snapper-sync.service", d=E, fname="custom.conf")
        # Undeclared pacman vendor unit -> rule 8 extra.
        env.pacman_unit("unexpected-pkg.service", "unlisted-pkg")
        # Surviving cfengine-tombstoned local unit -> rule 6 unmet-absence.
        env.local_unit("tendcf.old.service")

        cl = make_claims(
            pkgs=["snapper", "limine-snapper-sync"],
            writers={
                "snapper-cleanup.service": "third-party",
                "tendcf.old.*": "cfengine",
            },
            services={"tendcf.old.service": "absent"},
        )
        out = uc.classify(env, cl)
        self.assertEqual(
            out["summary"],
            {
                "row_type": "domain_coverage",
                "domain": "supervision",
                "extra_scan": "complete",
                "extra_entries": 1,
                "two_writers": 2,
                "unmet_absence": 1,
            },
        )
        self.assertEqual((unit_entry(out, "snapper-cleanup.service")["verdict"],
                          unit_entry(out, "snapper-cleanup.service")["rule"]), ("two-writers", 3))
        self.assertEqual((unit_entry(out, "limine-snapper-sync.service")["verdict"],
                          unit_entry(out, "limine-snapper-sync.service")["rule"]), ("two-writers", 4))
        self.assertEqual((unit_entry(out, "unexpected-pkg.service")["verdict"],
                          unit_entry(out, "unexpected-pkg.service")["rule"]), ("extra", 8))
        self.assertEqual((unit_entry(out, "tendcf.old.service")["verdict"],
                          unit_entry(out, "tendcf.old.service")["rule"]), ("unmet-absence", 6))


class ArchOmarchyReadOnlyEnforcement(unittest.TestCase):
    """Enforces read-only ALLOWED_COMMANDS (refuses mutating pacman -S/-R/-U and host tools)."""

    def test_refuses_mutating_pacman_and_omarchy_commands(self):
        env = uc.Env(path="")
        forbidden = (
            ["pacman", "-S", "openssh"],
            ["pacman", "-Syu"],
            ["pacman", "-Sy"],
            ["pacman", "-Sy", "snapper"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-Sy", "openssh"],
            ["pacman", "-R", "openssh"],
            ["pacman", "-Rns", "openssh"],
            ["pacman", "-U", "/tmp/tendcf-1.0-1-x86_64.pkg.tar.zst"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-S", "openssh"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-R", "openssh"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-U", "/tmp/pkg.tar.zst"],
            ["pacman", "-Q"],
            ["pacman", "-Qm"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-Qm"],
            ["pacman", "-Qi", "openssh"],
            ["pacman", "-Ql", "openssh"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-Ql", "openssh"],
            ["pacman", "-Qo", "/usr/bin/pacman"],
            ["pacman", "-Qo", "-S", "openssh"],
            ["pacman", "--dbpath", "-S", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "--dbpath", "", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "--dbpath", "/tmp/db\x00bad", "-Qo", "--", "/usr/bin/pacman"],
            ["yay", "-S", "aur-helper-pkg"],
            ["paru", "-S", "aur-helper-pkg"],
            ["makepkg", "-si"],
            ["omarchy", "update"],
            ["snapper", "create"],
            ["limine-update"],
            ["systemctl", "start", "sshd.service"],
            ["systemctl", "enable", "sshd.service"],
            ["systemctl", "daemon-reload"],
        )
        for argv in forbidden:
            with self.subTest(argv=argv):
                with self.assertRaises(PermissionError):
                    env.run(argv)

    def test_allows_only_read_only_pacman_query_forms(self):
        env = uc.Env(path="")
        allowed = (
            ["pacman", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "-Ql"],
            ["pacman", "--dbpath", DEFAULT_DBPATH, "-Ql"],
        )
        for argv in allowed:
            with self.subTest(argv=argv):
                # Empty PATH yields rc=127 after passing the allowlist (never PermissionError).
                rc, _out, err = env.run(argv)
                self.assertEqual(rc, 127)
                self.assertIn("not found", err)

    def test_scan_stays_read_only_system_scope_and_skips_dpkg(self):
        env = FakeArchEnv(pacman_dbpath="/tmp/arch-alpm")
        env.pacman_unit("sshd.service", "openssh", aliases=["ssh.service"])
        env.alias("ssh.service", "sshd.service", d=E)
        env.local_unit("custom.service")

        out = uc.classify(env, make_claims(pkgs=["openssh"], writers={"custom.service": "third-party"}))
        self.assertEqual(out["summary"]["extra_scan"], "complete", out["incomplete"])
        self.assertFalse(any(os.path.basename(c[0]) == "dpkg-query" for c in env.commands))
        for argv in env.commands:
            tool = os.path.basename(argv[0])
            rest = tuple(argv[1:])
            if tool == "systemctl":
                self.assertNotIn("--user", rest, argv)
            if tool == "pacman":
                self.assertEqual(rest[:2], ("--dbpath", "/tmp/arch-alpm"), argv)
                rest = rest[2:]
                self.assertNotIn("-Qm", rest, argv)
                if rest[:1] == ("-Ql",):
                    self.assertEqual(rest, ("-Ql",), argv)
            self.assertTrue(any(rest[:len(p)] == p for p in uc.ALLOWED_COMMANDS[tool]), argv)

    def test_foreign_aur_package_classified_like_repo_and_never_runs_qm(self):
        # Foreign/AUR packages installed via pacman -U reside in the local ALPM DB:
        # declared owners are clean, undeclared owners surface as extra (rule 8),
        # and the classifier never invokes pacman -Qm.
        env = FakeArchEnv(pacman_dbpath="/tmp/arch-alpm")
        env.pacman_unit("aur-declared.service", "custom-aur-pkg")
        env.pacman_unit("aur-undeclared.service", "foreign-unlisted-pkg")

        out = uc.classify(env, make_claims(pkgs=["custom-aur-pkg"]))
        self.assertEqual(out["summary"]["extra_scan"], "complete", out["incomplete"])
        self.assertEqual(out["summary"]["extra_entries"], 1)
        self.assertEqual(unit_entry(out, "aur-declared.service")["verdict"], "clean")
        self.assertEqual(
            (unit_entry(out, "aur-undeclared.service")["verdict"],
             unit_entry(out, "aur-undeclared.service")["rule"]),
            ("extra", 8),
        )
        self.assertFalse(
            any("-Qm" in argv for argv in env.commands),
            env.commands,
        )


class ArchOmarchyFailClosed(unittest.TestCase):
    """Fail-closed extra_scan='incomplete' (no counts) when pacman is absent or errors."""

    def assert_incomplete(self, out, label=""):
        self.assertEqual(
            out["summary"],
            {"row_type": "domain_coverage", "domain": "supervision", "extra_scan": "incomplete"},
            label,
        )
        self.assertTrue(out["incomplete"], label)

    def test_absent_pacman_fails_closed(self):
        for mode in ("pacman", "auto"):
            with self.subTest(mode=mode):
                env = FakeArchEnv(pkg_manager=mode, have_pacman=False, have_dpkg=False)
                env.pacman_unit("sshd.service", "openssh")
                out = uc.classify(env, make_claims(pkgs=["openssh"]))
                self.assert_incomplete(out, mode)
                self.assertEqual(out["units"], [])

    def test_alpm_init_error_and_empty_db_fail_closed(self):
        env_err = FakeArchEnv()
        env_err.pacman_unit("sshd.service", "openssh")
        env_err.pacman_error = (1, "", "error: failed to initialize alpm library\n")
        out_err = uc.classify(env_err, make_claims(pkgs=["openssh"]))
        self.assert_incomplete(out_err, "alpm_init")
        self.assertEqual(out_err["units"], [])

        env_empty = FakeArchEnv()
        env_empty.pacman_unit("sshd.service", "openssh")
        env_empty.alpm_files.clear()
        out_empty = uc.classify(env_empty, make_claims(pkgs=["openssh"]))
        self.assert_incomplete(out_empty, "empty_db")
        self.assertEqual(out_empty["units"], [])

    def test_qo_errors_timeout_and_mismatched_rc_fail_closed(self):
        p = U + "/sshd.service"
        cases = (
            ("timeout_124", 124, "", "pacman: timed out after 120s\n"),
            ("permission_denied", 1, "", "error: failed to read file '%s': Permission denied\n" % p),
            ("mismatched_rc", 2, "", "error: No package owns %s\n" % p),
            ("malformed_stdout", 0, "garbage line\n", ""),
            ("crlf_stdout", 0, "%s is owned by openssh 9.9p1-2\r\n" % p, ""),
            ("lossy_utf8_stdout", 0, "%s is owned by openssh 9.9p1-2\n\ufffd" % p, ""),
        )
        for label, rc, stdout_text, stderr_text in cases:
            with self.subTest(label=label):
                env = FakeArchEnv()
                env.pacman_unit("sshd.service", "openssh")

                def handler(paths, _argv, _rc=rc, _out=stdout_text, _err=stderr_text):
                    if paths == ["/usr/bin/pacman"]:
                        return 0, "/usr/bin/pacman is owned by pacman 7.1.0-1\n", ""
                    return _rc, _out, _err

                env.qo_handler = handler
                self.assert_incomplete(uc.classify(env, make_claims(pkgs=["openssh"])), label)

    def test_ql_error_and_usrmerge_multi_owner_fail_closed(self):
        env_ql_err = FakeArchEnv()
        env_ql_err.pacman_unit("sshd.service", "openssh")
        env_ql_err.ql_handler = lambda _argv: (1, "", "error: failed to initialize alpm library\n")
        self.assert_incomplete(uc.classify(env_ql_err, make_claims(pkgs=["openssh"])), "ql_error")

        # /lib -> usr/lib alias hides a second package owner from -Qo alone; -Ql must catch it.
        env_alias = FakeArchEnv()
        env_alias.pacman_unit("sshd.service", "openssh")
        env_alias.ql_handler = lambda _argv: (
            0,
            "pacman /usr/bin/pacman\n"
            "openssh /usr/lib/systemd/system/sshd.service\n"
            "shadow-ssh /lib/systemd/system/sshd.service\n",
            "",
        )
        out = uc.classify(env_alias, make_claims(pkgs=["openssh"]))
        self.assert_incomplete(out, "usrmerge_multi_owner")
        self.assertIn("ambiguous pacman ownership", unit_entry(out, "sshd.service")["why"])

    def test_spawn_oserror_and_invalid_dbpath_fail_closed(self):
        env_oserr = FakeArchEnv()
        env_oserr.pacman_unit("sshd.service", "openssh")

        def raise_oserror(_paths, _argv):
            raise OSError("Exec format error")

        env_oserr.qo_handler = raise_oserror
        out_oserr = uc.classify(env_oserr, make_claims(pkgs=["openssh"]))
        self.assert_incomplete(out_oserr, "oserror")
        self.assertTrue(any("pacman launch failed" in r for r in out_oserr["incomplete"]))

        for bad_db in ("-invalid", "", "/tmp/db\x00bad", "/tmp/db\nbad"):
            with self.subTest(bad_db=bad_db):
                env_bad = FakeArchEnv(pacman_dbpath=bad_db)
                env_bad.pacman_unit("sshd.service", "openssh")
                out_bad = uc.classify(env_bad, make_claims(pkgs=["openssh"]))
                self.assert_incomplete(out_bad, repr(bad_db))
                self.assertEqual(env_bad.commands, [])

    def test_conflicting_dpkg_and_pacman_db_options_fail_closed(self):
        env = FakeArchEnv(
            pkg_manager="auto",
            dpkg_admindir="/tmp/dpkg",
            pacman_dbpath=DEFAULT_DBPATH,
        )
        out = uc.classify(env, make_claims())
        self.assert_incomplete(out, "both_db_paths")
        self.assertEqual(env.commands, [])


if __name__ == "__main__":
    unittest.main()
