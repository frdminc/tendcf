"""Hermetic pure-stdlib tests for tools/unit_classifier.py's pacman backend (#166).

Zero root, zero real pacman, zero real systemd required. Exercises:
  - Arch/Omarchy vendor units under /usr/lib/systemd/system via `pacman -Qo --`
  - Unowned local units, drop-in overrides (two-writers), and symlink chains
  - Strict fail-closed parsing of malformed, multi-owner, contradictory, and
    ALPM-error outputs (never misclassifying broken pacman as owned or unowned)
  - K7 positive-control DB health check and auto/explicit backend selection
  - Read-only ALLOWED_COMMANDS enforcement and real subprocess execution
    against a synthetic local ALPM database (<dbpath>/local/<pkg>-<ver>/files)

Run with:
    python3 -I -S -m unittest discover -s tests/unit_classifier -v
"""
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
import unit_classifier as uc  # noqa: E402

U = "/usr/lib/systemd/system"
E = "/etc/systemd/system"
R = "/run/systemd/system"
UNIT_PATHS = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    E,
    R,
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    U,
    "/run/systemd/generator.late",
]


class FakePacmanSystem(uc.Env):
    """Canned Arch/Omarchy systemd host with injectable `pacman -Qo --` behaviour."""

    def __init__(self, pkg_manager="auto", have_dpkg=False, have_pacman=True,
                 pacman_dbpath=None, dpkg_admindir=None):
        super().__init__(
            dpkg_admindir=dpkg_admindir,
            path="",
            pkg_manager=pkg_manager,
            pacman_dbpath=pacman_dbpath,
        )
        self.fs = {
            "/lib": ("link", "usr/lib"),
            "/bin": ("link", "usr/bin"),
            "/usr/bin/pacman": ("file",),
        }
        # path -> (pkgname, version) or [(pkgname, version), ...]
        self.pacman_owners = {"/usr/bin/pacman": ("pacman", "7.0.0.r6.gc685ae6-2")}
        self.dpkg_owners = {"/usr/bin/dpkg-query": ["dpkg"], "/usr/bin/dpkg": ["dpkg"]}
        self.units = {}
        self.files = {}
        self.install_alias = {}
        self.manager = True
        self.have_dpkg = have_dpkg
        self.have_pacman = have_pacman
        self.dpkg_broken = False
        self.pacman_handler = None  # optional callable(paths, argv) -> (rc, out, err) for -Qo
        self.pacman_ql_handler = None  # optional callable(argv) -> (rc, out, err) for -Ql
        self.commands = []

    def which(self, tool):
        if tool == "dpkg-query":
            return "/usr/bin/dpkg-query" if self.have_dpkg else None
        if tool == "pacman":
            return "/usr/bin/pacman" if self.have_pacman else None
        return "/usr/bin/" + tool

    def manager_up(self):
        return self.manager

    def lstat(self, p):
        p = os.path.normpath(p)
        if p in self.fs:
            return self.fs[p]
        if any(k.startswith(p + "/") for k in self.fs):
            return ("dir",)
        return None

    def listdir(self, p):
        p = os.path.normpath(p)
        return sorted({k[len(p) + 1:].split("/")[0] for k in self.fs if k.startswith(p + "/")})

    def realpath(self, p):
        if p == "/lib":
            return "/usr/lib"
        if p.startswith("/lib/"):
            return "/usr/lib/" + p[5:]
        if p == "/bin":
            return "/usr/bin"
        if p.startswith("/bin/"):
            return "/usr/bin/" + p[5:]
        return p

    def run(self, argv):
        self.commands.append(list(argv))
        tool = os.path.basename(argv[0])
        rest = list(argv[1:])
        if tool == "systemd-analyze":
            return 0, "\n".join(UNIT_PATHS) + "\n", ""
        if tool == "systemctl":
            return self._systemctl(rest)
        if tool == "pacman":
            return self._pacman(rest, argv)
        if tool == "dpkg-query":
            return self._dpkg(rest)
        raise AssertionError("unexpected command: %r" % (argv,))

    def _systemctl(self, a):
        if a[0] == "list-unit-files":
            return 0, "".join("%-45s %-10s enabled\n" % (n, s) for n, s in sorted(self.files.items())), ""
        if a[0] == "list-units":
            return 0, "".join("%-45s loaded active running x\n" % n for n in sorted(self.units)), ""
        name = a[a.index("--") + 1] if "--" in a else a[-1]
        if a[0] == "show":
            p = self.units.get(name)
            if p is None:
                p = {
                    "Id": name,
                    "Names": name,
                    "LoadState": "not-found",
                    "UnitFileState": "",
                    "FragmentPath": "",
                    "SourcePath": "",
                    "DropInPaths": "",
                    "Transient": "no",
                }
            return 0, "".join("%s=%s\n" % kv for kv in p.items()), ""
        if a[0] == "cat":
            p = self.units[name]
            uid = p["Id"]
            al = self.install_alias.get(uid, [])
            return 0, "# %s\n[Unit]\nDescription=x\n[Install]\n%s" % (
                p["FragmentPath"],
                "".join("Alias=%s\n" % x for x in al),
            ), ""
        raise AssertionError(a)

    def _pacman_owner_records(self, path):
        rec = self.pacman_owners.get(path)
        if rec is None:
            return []
        if isinstance(rec, list):
            return list(rec)
        return [rec]

    def _pacman(self, a, full_argv):
        if a[:1] == ["--dbpath"]:
            a = a[2:]
        if a == ["-Ql"]:
            if self.pacman_ql_handler is not None:
                return self.pacman_ql_handler(full_argv)
            lines = []
            for p in sorted(self.pacman_owners):
                for pkg, _ver in self._pacman_owner_records(p):
                    lines.append("%s %s" % (pkg, p))
            return 0, "\n".join(lines) + ("\n" if lines else ""), ""
        assert a[:2] == ["-Qo", "--"], full_argv
        paths = a[2:]
        if self.pacman_handler is not None:
            return self.pacman_handler(paths, full_argv)
        out, err, rc = [], [], 0
        for p in paths:
            recs = self._pacman_owner_records(p)
            if recs:
                # Real pacman -Qo stops at the first matching package for files/symlinks.
                pkg, ver = recs[0]
                out.append("%s is owned by %s %s" % (p, pkg, ver))
            else:
                err.append("error: No package owns %s" % p)
                rc += 1
        return rc, "\n".join(out) + ("\n" if out else ""), "\n".join(err) + ("\n" if err else "")

    def _dpkg(self, a):
        if self.dpkg_broken:
            return 2, "", "dpkg-query: error: cannot access archive database\n"
        assert a[0] == "-S"
        out, err, rc = [], [], 0
        for esc in a[1:]:
            if esc in self.dpkg_owners:
                out.append("%s: %s" % (", ".join(self.dpkg_owners[esc]), esc))
            else:
                err.append("dpkg-query: no path found matching pattern %s" % esc)
                rc = 1
        return rc, "\n".join(out) + ("\n" if out else ""), "\n".join(err) + ("\n" if err else "")

    # ---- builders
    def _put(self, path, entry, pkg=None, ver="1.0-1"):
        self.fs[path] = entry
        if pkg is not None:
            self.pacman_owners[path] = (pkg, ver)

    def unit(self, uid, frag="", names=None, dropins=(), ufs="static",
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
            self.files[uid] = ufs

    def vendor(self, name, pkg, ver="1.0-1", d=U, aliases=(), **kw):
        path = "%s/%s" % (d, name)
        self._put(path, ("file",), pkg=pkg, ver=ver)
        self.unit(name, frag=path, **kw)
        if aliases:
            self.install_alias[name] = list(aliases)
        return path

    def local(self, name, d=E, **kw):
        path = "%s/%s" % (d, name)
        self._put(path, ("file",))
        self.unit(name, frag=path, **kw)
        return path

    def dropin(self, unit, d=E, fname="override.conf", pkg=None, ver="1.0-1", sub=None):
        path = "%s/%s.d/%s" % (d, sub or unit, fname)
        self._put(path, ("file",), pkg=pkg, ver=ver)
        if unit in self.units:
            cur = self.units[unit]["DropInPaths"]
            self.units[unit]["DropInPaths"] = (cur + " " + path).strip()
        return path

    def alias(self, name, target, d=E, pkg=None, ver="1.0-1"):
        link_tgt = target if "/" in target else U + "/" + target
        self._put("%s/%s" % (d, name), ("link", link_tgt), pkg=pkg, ver=ver)
        tid = os.path.basename(target)
        self.files[name] = "alias"
        t = self.units[tid]
        self.units[name] = dict(t, Names=(t["Names"] + " " + name))
        self.units[tid] = dict(t, Names=(t["Names"] + " " + name))


def claims(pkgs=(), writers=None, services=None, pkg_writer="pacman"):
    ents = {}
    if writers:
        ents["unit-writer"] = {k: {"state": "present", "writer": w} for k, w in writers.items()}
    if pkgs:
        ents["unit-package"] = {p: {"state": "present", "writer": pkg_writer} for p in pkgs}
    if services:
        ents["service"] = {k: {"state": s} for k, s in services.items()}
    doc = {
        "domains": {
            "supervision": {"coverage": "comprehensive", "entries": ents},
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {"supervisor": {"host": {"state": "present", "name": "systemd"}}},
            },
        }
    }
    return uc.load_claims(doc)


def one_unit(out, name):
    hit = [u for u in out["units"] if name in u["names"]]
    assert len(hit) == 1, hit
    return hit[0]


class PacmanVerdictTable(unittest.TestCase):
    def test_pacman_owned_vendor_unit_declared_is_clean(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh", ver="9.9p1-2")
        out = uc.classify(s, claims(pkgs=["openssh"]))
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
        )
        u = one_unit(out, "sshd.service")
        self.assertEqual((u["verdict"], u["rule"]), ("clean", 11))
        self.assertEqual(u["artifacts"][0]["owners"], ["openssh"])

    def test_pacman_owned_vendor_unit_undeclared_is_extra(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh", ver="9.9p1-2")
        out = uc.classify(s, claims())
        self.assertEqual(out["summary"]["extra_scan"], "complete")
        self.assertEqual(out["summary"]["extra_entries"], 1)
        self.assertEqual(out["summary"]["two_writers"], 0)
        u = one_unit(out, "sshd.service")
        self.assertEqual((u["verdict"], u["rule"]), ("extra", 8))

    def test_pacman_valid_arch_package_names_and_versions(self):
        cases = [
            ("r", "4.4.1-1"),
            ("1password", "8.10.52-1"),
            ("foo_bar", "1:2.3+r45.g1234-1"),
            ("pkg@1.0+extra-git", "0.1~rc1-2.1"),
            ("libfoo.so", "6.12.1.arch1-1"),
        ]
        for idx, (pkg, ver) in enumerate(cases):
            with self.subTest(pkg=pkg, ver=ver):
                s = FakePacmanSystem()
                unit = "svc-%d.service" % idx
                s.vendor(unit, pkg, ver=ver)
                out = uc.classify(s, claims(pkgs=[pkg]))
                self.assertEqual(out["summary"]["extra_scan"], "complete", out["incomplete"])
                self.assertEqual(one_unit(out, unit)["verdict"], "clean")

    def test_unowned_local_unit_in_etc_extra_and_cfengine_clean(self):
        s = FakePacmanSystem()
        s.local("tendcf.canary.service")
        self.assertEqual(one_unit(uc.classify(s, claims()), "tendcf.canary.service")["verdict"], "extra")
        self.assertEqual(
            one_unit(
                uc.classify(s, claims(writers={"tendcf.canary.*": "cfengine"})),
                "tendcf.canary.service",
            )["verdict"],
            "extra",
        )
        out = uc.classify(
            s,
            claims(
                writers={"tendcf.canary.*": "cfengine"},
                services={"tendcf.canary.service": "present"},
            ),
        )
        self.assertEqual(out["summary"]["extra_scan"], "complete")
        self.assertEqual(out["summary"]["extra_entries"], 0)
        self.assertEqual(one_unit(out, "tendcf.canary.service")["verdict"], "clean")

    def test_local_dropin_over_pacman_vendor_unit(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh", ver="9.9p1-2")
        s.dropin("sshd.service", d=E, fname="override.conf")

        out_unclaimed = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out_unclaimed["summary"]["extra_scan"], "complete")
        self.assertEqual(out_unclaimed["summary"]["two_writers"], 1)
        self.assertEqual((one_unit(out_unclaimed, "sshd.service")["verdict"],
                          one_unit(out_unclaimed, "sshd.service")["rule"]), ("two-writers", 4))

        out_claimed = uc.classify(s, claims(pkgs=["openssh"], writers={"sshd.service": "third-party"}))
        self.assertEqual(out_claimed["summary"]["two_writers"], 0)
        self.assertEqual(one_unit(out_claimed, "sshd.service")["verdict"], "clean")

        out_cf = uc.classify(
            s,
            claims(pkgs=["openssh"], writers={"sshd.service": "cfengine"}, services={"sshd.service": "present"}),
        )
        self.assertEqual((one_unit(out_cf, "sshd.service")["verdict"],
                          one_unit(out_cf, "sshd.service")["rule"]), ("two-writers", 2))

    def test_local_copy_hiding_pacman_vendor_unit_is_two_writers(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s._put(E + "/sshd.service", ("file",))
        s.units["sshd.service"]["FragmentPath"] = E + "/sshd.service"
        out = uc.classify(s, claims(pkgs=["openssh"], writers={"sshd.service": "third-party"}))
        u = one_unit(out, "sshd.service")
        self.assertEqual((u["verdict"], u["rule"]), ("two-writers", 3))

    def test_pacman_shipped_dropin_under_etc_is_clean(self):
        s = FakePacmanSystem()
        s.vendor("foo.service", "foo-pkg")
        s.dropin("foo.service", d=E, fname="10-arch.conf", pkg="foo-pkg")
        out = uc.classify(s, claims(pkgs=["foo-pkg"]))
        self.assertEqual(out["summary"]["extra_scan"], "complete")
        self.assertEqual(one_unit(out, "foo.service")["verdict"], "clean")

    def test_mixed_owned_and_unowned_batch_in_single_scan(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh", ver="9.9p1-2")
        s.vendor("iwd.service", "iwd", ver="3.3-1")
        s.vendor("tailscaled.service", "tailscale", ver="1.78.1-1")
        s.dropin("tailscaled.service", d=E, fname="override.conf")
        s.local("rogue.service")

        out = uc.classify(s, claims(pkgs=["openssh", "tailscale"]))
        self.assertEqual(
            out["summary"],
            {
                "row_type": "domain_coverage",
                "domain": "supervision",
                "extra_scan": "complete",
                "extra_entries": 2,
                "two_writers": 1,
                "unmet_absence": 0,
            },
        )
        self.assertEqual(one_unit(out, "sshd.service")["verdict"], "clean")
        self.assertEqual(one_unit(out, "iwd.service")["verdict"], "extra")
        self.assertEqual(one_unit(out, "tailscaled.service")["verdict"], "two-writers")
        self.assertEqual(one_unit(out, "rogue.service")["verdict"], "extra")


class PacmanSymlinks(unittest.TestCase):
    def test_pacman_shipped_alias_to_pacman_unit_is_clean_when_declared(self):
        s = FakePacmanSystem()
        s.vendor("dbus-broker.service", "dbus-broker-units", ver="36-4")
        s.alias("dbus.service", "dbus-broker.service", d=U, pkg="dbus-broker-units", ver="36-4")
        out = uc.classify(s, claims(pkgs=["dbus-broker-units"]))
        self.assertEqual(out["summary"]["extra_scan"], "complete")
        self.assertEqual(one_unit(out, "dbus.service")["verdict"], "clean")
        self.assertEqual(one_unit(uc.classify(s, claims()), "dbus.service")["verdict"], "extra")

    def test_enable_created_alias_authorized_vs_unauthorized(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh", aliases=["ssh.service"])
        s.alias("ssh.service", "sshd.service", d=E)
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out["summary"]["extra_scan"], "complete")
        self.assertEqual(one_unit(out, "ssh.service")["verdict"], "clean")

        s2 = FakePacmanSystem()
        s2.vendor("sshd.service", "openssh")
        s2.alias("evil.service", "sshd.service", d=E)
        self.assertEqual(one_unit(uc.classify(s2, claims(pkgs=["openssh"])), "evil.service")["verdict"], "extra")

    def test_pacman_owned_symlink_to_unowned_target_is_extra_unless_claimed(self):
        s = FakePacmanSystem()
        s._put(U + "/ext.service", ("link", "/opt/custom/ext.service"), pkg="ext-pkg")
        s._put("/opt/custom/ext.service", ("file",))
        s.unit("ext.service", frag="/opt/custom/ext.service")
        self.assertEqual(one_unit(uc.classify(s, claims(pkgs=["ext-pkg"])), "ext.service")["verdict"], "extra")
        self.assertEqual(
            one_unit(
                uc.classify(s, claims(pkgs=["ext-pkg"], writers={"ext.service": "third-party"})),
                "ext.service",
            )["verdict"],
            "clean",
        )

    def test_unowned_etc_symlink_to_pacman_unit_is_two_writers(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s._put(E + "/sshd.service", ("link", U + "/sshd.service"))
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual((one_unit(out, "sshd.service")["verdict"],
                          one_unit(out, "sshd.service")["rule"]), ("two-writers", 3))

    def test_dangling_unit_symlink_is_incomplete(self):
        s = FakePacmanSystem()
        s._put(E + "/broken.service", ("link", "/nonexistent/broken.service"))
        s.unit("broken.service", frag=E + "/broken.service")
        out = uc.classify(s, claims())
        self.assertEqual(out["summary"], {"row_type": "domain_coverage", "domain": "supervision", "extra_scan": "incomplete"})
        self.assertEqual(one_unit(out, "broken.service")["verdict"], "incomplete")
        self.assertIn("dangling", one_unit(out, "broken.service")["why"])

    def test_dangling_dropin_symlink_and_cycle_are_incomplete(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s._put(E + "/sshd.service.d/dead.conf", ("link", "/nonexistent/dead.conf"))
        s.units["sshd.service"]["DropInPaths"] = E + "/sshd.service.d/dead.conf"
        out = uc.classify(s, claims(pkgs=["openssh"], writers={"sshd.service": "third-party"}))
        self.assertEqual(out["summary"]["extra_scan"], "incomplete")
        self.assertEqual(one_unit(out, "sshd.service")["verdict"], "incomplete")

        s2 = FakePacmanSystem()
        s2.vendor("sshd.service", "openssh")
        s2._put("/opt/a.conf", ("link", "/opt/b.conf"))
        s2._put("/opt/b.conf", ("link", "/opt/a.conf"))
        s2._put(E + "/sshd.service.d/loop.conf", ("link", "/opt/a.conf"))
        s2.units["sshd.service"]["DropInPaths"] = E + "/sshd.service.d/loop.conf"
        out2 = uc.classify(s2, claims(pkgs=["openssh"], writers={"sshd.service": "third-party"}))
        self.assertEqual(out2["summary"]["extra_scan"], "incomplete")
        self.assertIn("cycle", one_unit(out2, "sshd.service")["why"])


class PacmanFailClosed(unittest.TestCase):
    def _system_with_unit_response(self, rc, out, err):
        """Pass K7 health check for /usr/bin/pacman, then return (rc, out, err) for unit queries."""
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")

        def handler(paths, _argv):
            if paths == ["/usr/bin/pacman"]:
                return 0, "/usr/bin/pacman is owned by pacman 7.0.0-1\n", ""
            return rc, out, err

        s.pacman_handler = handler
        return s

    def assert_incomplete_no_counts(self, out, msg=None):
        self.assertEqual(
            out["summary"],
            {"row_type": "domain_coverage", "domain": "supervision", "extra_scan": "incomplete"},
            msg,
        )
        self.assertTrue(out["incomplete"], msg)

    def test_malformed_qo_output_variants_fail_closed(self):
        p = U + "/sshd.service"
        malformed_lines = [
            ("garbage", "totally unrelated garbage line\n"),
            ("missing_marker", "%s owned by openssh 9.9p1-2\n" % p),
            ("empty_pkg_and_ver", "%s is owned by \n" % p),
            ("missing_version", "%s is owned by openssh\n" % p),
            ("extra_token", "%s is owned by openssh 9.9p1-2 extra\n" % p),
            ("trailing_space", "%s is owned by openssh 9.9p1-2 \n" % p),
            ("double_space", "%s is owned by openssh  9.9p1-2\n" % p),
            ("uppercase_pkg", "%s is owned by OpenSSH 9.9p1-2\n" % p),
            ("leading_dash_pkg", "%s is owned by -openssh 9.9p1-2\n" % p),
            ("leading_dot_pkg", "%s is owned by .openssh 9.9p1-2\n" % p),
            ("comma_multi_pkg", "%s is owned by openssh,other 9.9p1-2\n" % p),
            ("invalid_ver_slash", "%s is owned by openssh 9.9/1\n" % p),
            ("relative_path", "usr/lib/systemd/system/sshd.service is owned by openssh 9.9p1-2\n"),
            ("leading_space_path", " %s is owned by openssh 9.9p1-2\n" % p),
            ("unexpected_path", "/usr/lib/systemd/system/other.service is owned by openssh 9.9p1-2\n"),
        ]
        for label, stdout_text in malformed_lines:
            with self.subTest(label=label):
                s = self._system_with_unit_response(0, stdout_text, "")
                out = uc.classify(s, claims(pkgs=["openssh"]))
                self.assert_incomplete_no_counts(out, label)

    def test_multi_owner_duplicate_lines_fail_closed(self):
        p = U + "/sshd.service"
        for label, stdout_text in (
            ("two_different_pkgs", "%s is owned by openssh 9.9p1-2\n%s is owned by shadow-ssh 1.0-1\n" % (p, p)),
            ("same_pkg_twice", "%s is owned by openssh 9.9p1-2\n%s is owned by openssh 9.9p1-2\n" % (p, p)),
        ):
            with self.subTest(label=label):
                s = self._system_with_unit_response(0, stdout_text, "")
                out = uc.classify(s, claims(pkgs=["openssh", "shadow-ssh"]))
                self.assert_incomplete_no_counts(out, label)
                self.assertTrue(any("multiple pacman owners" in r for r in out["incomplete"]), out["incomplete"])

    def test_contradictory_owned_and_unowned_output_fails_closed(self):
        p = U + "/sshd.service"
        s = self._system_with_unit_response(
            1,
            "%s is owned by openssh 9.9p1-2\n" % p,
            "error: No package owns %s\n" % p,
        )
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        self.assertTrue(any("contradictory" in r for r in out["incomplete"]), out["incomplete"])

    def test_alpm_init_error_with_rc1_is_incomplete_not_unowned(self):
        s = self._system_with_unit_response(
            1,
            "",
            "error: failed to initialize alpm library\n(could not find or read directory: /var/lib/pacman)\n",
        )
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        self.assertTrue(any("alpm" in r for r in out["incomplete"]), out["incomplete"])

    def test_permission_denied_with_rc1_is_incomplete_not_unowned(self):
        p = U + "/sshd.service"
        s = self._system_with_unit_response(
            1,
            "",
            "error: failed to read file '%s': Permission denied\n" % p,
        )
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        self.assertTrue(any("Permission denied" in r for r in out["incomplete"]), out["incomplete"])

    def test_rc1_without_no_package_owns_diagnostic_is_incomplete(self):
        s = self._system_with_unit_response(1, "", "")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)

    def test_rc0_with_missing_answer_for_queried_path_is_incomplete(self):
        s = self._system_with_unit_response(0, "", "")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        self.assertTrue(any("omitted" in r for r in out["incomplete"]), out["incomplete"])

    def test_rc0_with_unowned_stderr_is_incomplete(self):
        p = U + "/sshd.service"
        s = self._system_with_unit_response(0, "", "error: No package owns %s\n" % p)
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)

    def test_nonzero_exit_and_timeout_fail_closed(self):
        for label, rc, err in (
            ("rc2", 2, "pacman: unexpected error\n"),
            ("timeout_124", 124, "pacman: timed out after 120s\n"),
            ("not_found_127", 127, "pacman: not found in PATH\n"),
        ):
            with self.subTest(label=label):
                s = self._system_with_unit_response(rc, "", err)
                out = uc.classify(s, claims(pkgs=["openssh"]))
                self.assert_incomplete_no_counts(out, label)

    def test_unexpected_path_in_stderr_fails_closed(self):
        s = self._system_with_unit_response(1, "", "error: No package owns /etc/systemd/system/other.service\n")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)

    def test_mismatched_rc_vs_unowned_count_fails_closed(self):
        p = U + "/sshd.service"
        s = self._system_with_unit_response(2, "", "error: No package owns %s\n" % p)
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        self.assertTrue(any("does not match unowned target count" in r for r in out["incomplete"]), out["incomplete"])

        s2 = FakePacmanSystem()
        s2.local("a.service")
        s2.local("b.service")

        def collapsed_rc1(paths, _argv):
            if paths == ["/usr/bin/pacman"]:
                return 0, "/usr/bin/pacman is owned by pacman 7.0.0-1\n", ""
            return 1, "", "".join("error: No package owns %s\n" % x for x in paths)

        s2.pacman_handler = collapsed_rc1
        out2 = uc.classify(s2, claims())
        self.assert_incomplete_no_counts(out2)

    def test_duplicate_unowned_stderr_line_fails_closed(self):
        p = U + "/sshd.service"
        s = self._system_with_unit_response(1, "", "error: No package owns %s\nerror: No package owns %s\n" % (p, p))
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        self.assertTrue(any("duplicate unowned diagnostic" in r for r in out["incomplete"]), out["incomplete"])

    def test_partial_output_whitespace_separators_and_lossy_utf8_fail_closed(self):
        p1 = U + "/sshd.service"
        p2 = E + "/rogue.service"
        cases = [
            ("partial_rc0_one_of_two", 0, "%s is owned by openssh 9.9p1-2\n" % p1, ""),
            ("partial_rc1_one_miss_one_omitted", 1, "", "error: No package owns %s\n" % p2),
            ("mismatched_rc2_for_one_miss", 2, "%s is owned by openssh 9.9p1-2\n" % p1, "error: No package owns %s\n" % p2),
            ("trailing_space_miss_not_stripped", 1, "%s is owned by openssh 9.9p1-2\n" % p1,
             "error: No package owns %s \n" % p2),
            ("cr_line_separator_stdout", 1, "%s is owned by openssh 9.9p1-2\r\n" % p1,
             "error: No package owns %s\n" % p2),
            ("unicode_ls_separator_stderr", 1, "%s is owned by openssh 9.9p1-2\n" % p1,
             "error: No package owns %s\u2028" % p2),
            ("lossy_utf8_stdout", 1, "%s is owned by openssh 9.9p1-2\n\ufffd" % p1,
             "error: No package owns %s\n" % p2),
            ("lossy_utf8_stderr", 1, "%s is owned by openssh 9.9p1-2\n" % p1,
             "error: No package owns %s\ufffd\n" % p2),
        ]
        for label, rc, stdout_text, stderr_text in cases:
            with self.subTest(label=label):
                s = FakePacmanSystem()
                s.vendor("sshd.service", "openssh")
                s.local("rogue.service")

                def handler(paths, _argv, _rc=rc, _out=stdout_text, _err=stderr_text):
                    if paths == ["/usr/bin/pacman"]:
                        return 0, "/usr/bin/pacman is owned by pacman 7.0.0-1\n", ""
                    return _rc, _out, _err

                s.pacman_handler = handler
                out = uc.classify(s, claims(pkgs=["openssh"]))
                self.assert_incomplete_no_counts(out, label)

    def test_two_unowned_paths_in_one_batch_rc2_succeeds(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s.local("rogue-a.service")
        s.local("rogue-b.service")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out["summary"]["extra_scan"], "complete")
        self.assertEqual(out["summary"]["extra_entries"], 2)
        self.assertEqual(one_unit(out, "sshd.service")["verdict"], "clean")
        self.assertEqual(one_unit(out, "rogue-a.service")["verdict"], "extra")
        self.assertEqual(one_unit(out, "rogue-b.service")["verdict"], "extra")

    def test_shared_alpm_file_two_owners_first_match_only_in_qo_marks_incomplete(self):
        p = U + "/sshd.service"
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s.pacman_owners[p] = [("openssh", "9.9p1-2"), ("shadow-ssh", "1.0-1")]
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        u = one_unit(out, "sshd.service")
        self.assertEqual(u["verdict"], "incomplete")
        self.assertIn("ambiguous pacman ownership", u["why"])
        self.assertIn("shadow-ssh", u["why"])

    def test_ql_manifest_unverifiable_contradictory_and_error_fail_closed(self):
        p = U + "/sshd.service"
        s1 = FakePacmanSystem()
        s1.vendor("sshd.service", "openssh")
        s1.pacman_ql_handler = lambda _argv: (0, "pacman /usr/bin/pacman\n", "")
        out1 = uc.classify(s1, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out1)
        self.assertIn("unverifiable pacman ownership", one_unit(out1, "sshd.service")["why"])

        s2 = FakePacmanSystem()
        s2.local("rogue.service")
        s2.pacman_ql_handler = lambda _argv: (
            0, "pacman /usr/bin/pacman\nrogue-pkg %s/rogue.service\n" % E, ""
        )
        out2 = uc.classify(s2, claims())
        self.assert_incomplete_no_counts(out2)
        self.assertIn("contradictory pacman ownership", one_unit(out2, "rogue.service")["why"])

        s3 = FakePacmanSystem()
        s3.vendor("sshd.service", "openssh")
        s3.pacman_ql_handler = lambda _argv: (1, "", "error: failed to initialize alpm library\n")
        out3 = uc.classify(s3, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out3)

        s4 = FakePacmanSystem()
        s4.vendor("sshd.service", "openssh")
        s4.pacman_ql_handler = lambda _argv: (
            0,
            "pacman /usr/bin/pacman\nopenssh %s\ndocs /usr/share/doc/caf\ufffd.txt\n" % p,
            "",
        )
        out4 = uc.classify(s4, claims(pkgs=["openssh"]))
        self.assertEqual(out4["summary"]["extra_scan"], "complete")

        s5 = FakePacmanSystem()
        s5.vendor("sshd.service", "openssh")
        s5.pacman_ql_handler = lambda _argv: (
            0,
            "pacman /usr/bin/pacman\nopenssh %s\nweird %s/caf\ufffd.service\n" % (p, U),
            "",
        )
        out5 = uc.classify(s5, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out5)

    def test_ql_symlinked_parent_alias_catches_second_owner_and_preserves_final_link(self):
        # /lib -> usr/lib: -Qo reports only declared 'openssh' for /usr/lib/systemd/system/sshd.service,
        # while -Ql lists 'openssh' under /usr/lib/... and 'shadow-ssh' under /lib/...
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s.pacman_ql_handler = lambda _argv: (
            0,
            "pacman /usr/bin/pacman\n"
            "openssh /usr/lib/systemd/system/sshd.service\n"
            "shadow-ssh /lib/systemd/system/sshd.service\n",
            "",
        )
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out)
        u = one_unit(out, "sshd.service")
        self.assertEqual(u["verdict"], "incomplete")
        self.assertIn("ambiguous pacman ownership", u["why"])
        self.assertIn("shadow-ssh", u["why"])

        # Final leaf symlink is NOT resolved when matching -Ql: an alias link under /usr/lib/...
        # pointing to sshd.service matches its own path, not its target's path.
        s2 = FakePacmanSystem()
        s2.vendor("sshd.service", "openssh")
        s2._put(U + "/ssh.service", ("link", "sshd.service"), pkg="openssh")
        s2.units["sshd.service"]["Names"] = "sshd.service ssh.service"
        s2.pacman_ql_handler = lambda _argv: (
            0,
            "pacman /usr/bin/pacman\n"
            "openssh /usr/lib/systemd/system/sshd.service\n"
            "openssh /lib/systemd/system/ssh.service\n",
            "",
        )
        out2 = uc.classify(s2, claims(pkgs=["openssh"]))
        self.assertEqual(out2["summary"]["extra_scan"], "complete")
        self.assertEqual(one_unit(out2, "sshd.service")["verdict"], "clean")

    def test_ql_empty_second_manifest_and_duplicate_queried_records_fail_closed(self):
        # Case 1: K7 control passes, then scan's -Ql returns rc=0 empty while -Qo only has misses.
        s1 = FakePacmanSystem()
        s1.local("rogue.service")
        ql_calls = {"n": 0}

        def ql_empty_second(_argv):
            ql_calls["n"] += 1
            if ql_calls["n"] == 1:
                return 0, "pacman /usr/bin/pacman\n", ""
            return 0, "", ""

        s1.pacman_ql_handler = ql_empty_second
        out1 = uc.classify(s1, claims())
        self.assert_incomplete_no_counts(out1)
        self.assertTrue(any("positive-control" in r for r in out1["incomplete"]), out1["incomplete"])

        # Case 2: Duplicate (pkg, path) record in -Ql (including via /lib vs /usr/lib alias).
        for label, ql_out in (
            ("exact_duplicate",
             "pacman /usr/bin/pacman\nopenssh /usr/lib/systemd/system/sshd.service\n"
             "openssh /usr/lib/systemd/system/sshd.service\n"),
            ("alias_duplicate",
             "pacman /usr/bin/pacman\nopenssh /usr/lib/systemd/system/sshd.service\n"
             "openssh /lib/systemd/system/sshd.service\n"),
        ):
            with self.subTest(label=label):
                s2 = FakePacmanSystem()
                s2.vendor("sshd.service", "openssh")
                s2.pacman_ql_handler = lambda _argv, _o=ql_out: (0, _o, "")
                out2 = uc.classify(s2, claims(pkgs=["openssh"]))
                self.assert_incomplete_no_counts(out2, label)
                self.assertTrue(any("duplicate pacman -Ql record" in r for r in out2["incomplete"]), out2["incomplete"])

    def test_spawn_oserror_and_invalid_api_paths_fail_closed_to_json(self):
        s_ctrl = FakePacmanSystem()
        s_ctrl.vendor("sshd.service", "openssh")

        def raise_on_ctrl(paths, _argv):
            raise OSError("Exec format error")

        s_ctrl.pacman_handler = raise_on_ctrl
        out_ctrl = uc.classify(s_ctrl, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out_ctrl)
        self.assertTrue(any("pacman launch failed" in r for r in out_ctrl["incomplete"]), out_ctrl["incomplete"])

        s_batch = FakePacmanSystem()
        s_batch.vendor("sshd.service", "openssh")

        def raise_on_batch(paths, _argv):
            if paths == ["/usr/bin/pacman"]:
                return 0, "/usr/bin/pacman is owned by pacman 7.0.0-1\n", ""
            raise PermissionError("pacman became non-executable")

        s_batch.pacman_handler = raise_on_batch
        out_batch = uc.classify(s_batch, claims(pkgs=["openssh"]))
        self.assert_incomplete_no_counts(out_batch)
        self.assertTrue(any("pacman launch failed" in r for r in out_batch["incomplete"]), out_batch["incomplete"])

        for bad_db in ("-bad", "", "/tmp/db\x00evil", "/tmp/db\nevil"):
            with self.subTest(bad_db=bad_db):
                s_bad = FakePacmanSystem(pkg_manager="pacman", pacman_dbpath=bad_db)
                s_bad.vendor("sshd.service", "openssh")
                out_bad = uc.classify(s_bad, claims(pkgs=["openssh"]))
                self.assert_incomplete_no_counts(out_bad)
                self.assertEqual(s_bad.commands, [])

        s_path = FakePacmanSystem()
        for bad_p in ("/etc/systemd/system/a\x00b.service", "/etc/systemd/system/a\nb.service", "relative.service"):
            with self.subTest(bad_p=bad_p):
                with self.assertRaises(uc.PacmanUnavailable):
                    uc.query_pacman(s_path, [bad_p])
        self.assertEqual(s_path.commands, [])


class PacmanHealthCheckAndBackendSelection(unittest.TestCase):
    def test_k7_health_probe_fails_when_pacman_does_not_own_its_binary(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s.pacman_owners.pop("/usr/bin/pacman")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out["summary"], {"row_type": "domain_coverage", "domain": "supervision", "extra_scan": "incomplete"})
        self.assertEqual(out["units"], [])
        self.assertTrue(any("pacman database cannot be queried" in r for r in out["incomplete"]), out["incomplete"])

    def test_k7_health_probe_fails_on_alpm_error(self):
        s = FakePacmanSystem()
        s.vendor("sshd.service", "openssh")
        s.pacman_handler = lambda _paths, _argv: (1, "", "error: failed to initialize alpm library\n")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out["summary"]["extra_scan"], "incomplete")
        self.assertEqual(out["units"], [])

    def test_explicit_pacman_without_binary_fails_closed(self):
        s = FakePacmanSystem(pkg_manager="pacman", have_pacman=False)
        s.vendor("sshd.service", "openssh")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out["summary"]["extra_scan"], "incomplete")
        self.assertTrue(any("pacman not found in PATH" in r for r in out["incomplete"]), out["incomplete"])

    def test_auto_selection_picks_pacman_when_dpkg_absent(self):
        s = FakePacmanSystem(pkg_manager="auto", have_dpkg=False, have_pacman=True)
        s.vendor("sshd.service", "openssh")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out["summary"]["extra_scan"], "complete")
        self.assertTrue(any(os.path.basename(c[0]) == "pacman" for c in s.commands))
        self.assertFalse(any(os.path.basename(c[0]) == "dpkg-query" for c in s.commands))

    def test_auto_selection_prefers_dpkg_and_never_falls_back_on_broken_dpkg(self):
        s = FakePacmanSystem(pkg_manager="auto", have_dpkg=True, have_pacman=True)
        s.dpkg_broken = True
        s.vendor("sshd.service", "openssh")
        out = uc.classify(s, claims(pkgs=["openssh"]))
        self.assertEqual(out["summary"]["extra_scan"], "incomplete")
        self.assertTrue(any("dpkg database cannot be queried" in r for r in out["incomplete"]), out["incomplete"])
        self.assertFalse(any(os.path.basename(c[0]) == "pacman" for c in s.commands))

    def test_auto_selection_fails_closed_when_neither_backend_present(self):
        s = FakePacmanSystem(pkg_manager="auto", have_dpkg=False, have_pacman=False)
        s.vendor("sshd.service", "openssh")
        out = uc.classify(s, claims())
        self.assertEqual(out["summary"]["extra_scan"], "incomplete")
        joined = " ".join(out["incomplete"])
        self.assertIn("dpkg-query", joined)
        self.assertIn("pacman", joined)

    def test_conflicting_backend_and_db_options_fail_closed(self):
        for label, kw in (
            ("both_db_paths", {"pkg_manager": "auto", "dpkg_admindir": "/tmp/d", "pacman_dbpath": "/tmp/p"}),
            ("dpkg_with_pacman_db", {"pkg_manager": "dpkg", "pacman_dbpath": "/tmp/p"}),
            ("pacman_with_dpkg_db", {"pkg_manager": "pacman", "dpkg_admindir": "/tmp/d"}),
            ("unsupported_backend", {"pkg_manager": "rpm"}),
        ):
            with self.subTest(label=label):
                s = FakePacmanSystem(**kw)
                out = uc.classify(s, claims())
                self.assertEqual(out["summary"]["extra_scan"], "incomplete", label)
                self.assertEqual(s.commands, [], label)

    def test_readonly_allowlist_for_pacman(self):
        env = uc.Env(path="")
        for bad in (
            ["pacman", "-Syu"],
            ["pacman", "-S", "openssh"],
            ["pacman", "-R", "openssh"],
            ["pacman", "-U", "pkg.tar.zst"],
            ["pacman", "-Q"],
            ["pacman", "-Ql", "openssh"],
            ["pacman", "--dbpath", "/tmp/db", "-Ql", "openssh"],
            ["pacman", "-Qo", "/usr/bin/pacman"],
            ["pacman", "-Qo", "-S", "openssh"],
            ["pacman", "--dbpath", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "--dbpath", "", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "--dbpath", "/tmp/db\x00x", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "--dbpath", "/tmp/db", "-S", "openssh"],
        ):
            with self.subTest(argv=bad):
                with self.assertRaises(PermissionError):
                    env.run(bad)
        # Allowed forms reach executable lookup (rc=127 on empty PATH), never PermissionError.
        for ok in (
            ["pacman", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "--dbpath", "/tmp/db", "-Qo", "--", "/usr/bin/pacman"],
            ["pacman", "-Ql"],
            ["pacman", "--dbpath", "/tmp/db", "-Ql"],
        ):
            with self.subTest(argv=ok):
                rc, _out, _err = env.run(ok)
                self.assertEqual(rc, 127)

    def test_whole_pacman_scan_only_issues_allowed_commands(self):
        s = FakePacmanSystem(pkg_manager="pacman", pacman_dbpath="/var/lib/pacman")
        s.vendor("sshd.service", "openssh", aliases=["ssh.service"])
        s.alias("ssh.service", "sshd.service", d=E)
        s.local("rogue.service")
        uc.classify(s, claims(pkgs=["openssh"]))
        self.assertTrue(any(os.path.basename(c[0]) == "pacman" for c in s.commands))
        for argv in s.commands:
            tool = os.path.basename(argv[0])
            rest = tuple(argv[1:])
            if tool == "pacman" and rest[:1] == ("--dbpath",):
                rest = rest[2:]
            self.assertTrue(any(rest[:len(p)] == p for p in uc.ALLOWED_COMMANDS[tool]), argv)


FAKE_PACMAN_SCRIPT = """#!{python}
import os
import sys

args = sys.argv[1:]
dbpath = None
if len(args) >= 2 and args[0] == "--dbpath":
    dbpath = args[1]
    args = args[2:]
mode = None
if args == ["-Ql"]:
    mode = "ql"
    paths = []
elif args[:2] == ["-Qo", "--"]:
    mode = "qo"
    paths = args[2:]
else:
    sys.stderr.write("error: invalid option\\n")
    sys.exit(2)
local_dir = os.path.join(dbpath, "local") if dbpath else "/nonexistent"
if not os.path.isdir(local_dir):
    sys.stderr.write("error: failed to initialize alpm library\\n")
    sys.stderr.write("(could not find or read directory: %s)\\n" % (dbpath or ""))
    sys.exit(1)
first_owner = {{}}
all_entries = []
for entry in sorted(os.listdir(local_dir)):
    edir = os.path.join(local_dir, entry)
    if not os.path.isdir(edir):
        continue
    desc_p = os.path.join(edir, "desc")
    files_p = os.path.join(edir, "files")
    if not (os.path.isfile(desc_p) and os.path.isfile(files_p)):
        continue
    name = ver = ""
    section = None
    with open(desc_p, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("%") and line.endswith("%"):
                section = line
                continue
            if not line:
                section = None
                continue
            if section == "%NAME%":
                name = line
            elif section == "%VERSION%":
                ver = line
    in_files = False
    with open(files_p, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if line == "%FILES%":
                in_files = True
                continue
            if not line:
                in_files = False
                continue
            if in_files:
                abs_p = "/" + line
                all_entries.append((name, abs_p))
                if not line.endswith("/") and abs_p not in first_owner:
                    # Match real pacman 7.1.0 query_fileowner: first match wins.
                    first_owner[abs_p] = (name, ver)
if mode == "ql":
    for name, abs_p in all_entries:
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


def write_alpm_package(dbpath, name, version, abs_paths):
    pkgdir = os.path.join(dbpath, "local", "%s-%s" % (name, version))
    os.makedirs(pkgdir, exist_ok=True)
    with open(os.path.join(pkgdir, "desc"), "w", encoding="utf-8") as f:
        f.write("%%NAME%%\n%s\n\n%%VERSION%%\n%s\n" % (name, version))
    with open(os.path.join(pkgdir, "files"), "w", encoding="utf-8") as f:
        f.write("%FILES%\n")
        for p in abs_paths:
            f.write(p.lstrip("/") + "\n")


class PacmanSyntheticAlpmDbSubprocess(unittest.TestCase):
    """Exercises real Env.run() subprocess execution against a synthetic ALPM DB on disk."""

    def _make_fake_pacman(self, bindir, script_text=None):
        exe = os.path.join(bindir, "pacman")
        body = script_text if script_text is not None else FAKE_PACMAN_SCRIPT.format(python=sys.executable)
        with open(exe, "w", encoding="utf-8") as f:
            f.write(body)
        os.chmod(exe, 0o755)
        return exe

    def test_real_env_run_queries_synthetic_alpm_db_and_health_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            dbpath = os.path.join(tmp, "alpm-db")
            os.mkdir(bindir)
            self._make_fake_pacman(bindir)
            write_alpm_package(dbpath, "pacman", "7.0.0-1", ["/usr/bin/pacman"])
            write_alpm_package(dbpath, "openssh", "9.9p1-2", [U + "/sshd.service"])

            env = uc.Env(path=bindir, pkg_manager="auto", pacman_dbpath=dbpath)
            self.assertEqual(uc.select_pkg_manager(env), ("pacman", ""))
            self.assertEqual(uc.pacman_usable(env), (True, ""))

            # Two unowned targets in one batch: pacman exits 2 (per-target miss count).
            res = uc.query_pacman(env, [U + "/sshd.service", E + "/rogue-a.service", E + "/rogue-b.service"])
            self.assertEqual(res[U + "/sshd.service"], ("owners", ["openssh"]))
            self.assertEqual(res[E + "/rogue-a.service"], ("owners", []))
            self.assertEqual(res[E + "/rogue-b.service"], ("owners", []))

    def test_real_env_run_chunks_over_max_batch_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            dbpath = os.path.join(tmp, "alpm-db")
            os.mkdir(bindir)
            self._make_fake_pacman(bindir)
            write_alpm_package(dbpath, "pacman", "7.0.0-1", ["/usr/bin/pacman"])
            write_alpm_package(dbpath, "openssh", "9.9p1-2", [U + "/sshd.service"])

            env = uc.Env(path=bindir, pkg_manager="pacman", pacman_dbpath=dbpath)
            unowned = ["%s/local-%03d.service" % (E, i) for i in range(105)]
            res = uc.query_pacman(env, [U + "/sshd.service"] + unowned, chunk=500)
            self.assertEqual(res[U + "/sshd.service"], ("owners", ["openssh"]))
            self.assertTrue(all(res[p] == ("owners", []) for p in unowned))

    def test_real_env_run_shared_alpm_file_cross_checked_by_ql(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            dbpath = os.path.join(tmp, "alpm-db")
            os.mkdir(bindir)
            self._make_fake_pacman(bindir)
            write_alpm_package(dbpath, "pacman", "7.1.0-1", ["/usr/bin/pacman"])
            write_alpm_package(dbpath, "openssh", "9.9p1-2", [U + "/sshd.service"])
            write_alpm_package(dbpath, "shadow-ssh", "1.0-1", [U + "/sshd.service"])

            env = uc.Env(path=bindir, pkg_manager="pacman", pacman_dbpath=dbpath)
            rc, out, err = env.run(["pacman", "--dbpath", dbpath, "-Qo", "--", U + "/sshd.service"])
            self.assertEqual((rc, err), (0, ""))
            self.assertEqual(out.strip(), "%s is owned by openssh 9.9p1-2" % (U + "/sshd.service"))

            res = uc.query_pacman(env, [U + "/sshd.service"])
            self.assertEqual(res[U + "/sshd.service"][0], "unknown")
            self.assertIn("openssh", res[U + "/sshd.service"][1])
            self.assertIn("shadow-ssh", res[U + "/sshd.service"][1])

    def test_real_env_run_unexecutable_pacman_translates_oserror(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.mkdir(bindir)
            bad_exec = "#!/nonexistent-tendcf-interpreter-path\n"
            self._make_fake_pacman(bindir, script_text=bad_exec)
            env = uc.Env(path=bindir, pkg_manager="pacman")
            ok, why = uc.pacman_usable(env)
            self.assertFalse(ok)
            self.assertIn("pacman launch failed", why)

    def test_real_env_run_rejects_raw_crlf_cr_and_invalid_utf8_in_qo_and_ql(self):
        # Proves real Env.run captures raw bytes for pacman (no Python text-mode CR/CRLF folding).
        p = U + "/sshd.service"
        cases = [
            ("qo_stdout_crlf",
             "if args[:2] == ['-Qo', '--']: sys.stdout.buffer.write(b'%s is owned by openssh 9.9p1-2\\r\\n'); sys.exit(0)\n"
             "sys.stdout.buffer.write(b'pacman /usr/bin/pacman\\nopenssh %s\\n'); sys.exit(0)\n" % (p, p)),
            ("qo_stderr_crlf",
             "if args[:2] == ['-Qo', '--']: sys.stderr.buffer.write(b'error: No package owns %s\\r\\n'); sys.exit(1)\n"
             "sys.stdout.buffer.write(b'pacman /usr/bin/pacman\\n'); sys.exit(0)\n" % p),
            ("qo_stdout_bad_utf8",
             "if args[:2] == ['-Qo', '--']: sys.stdout.buffer.write(b'%s is owned by openssh 9.9p1-2\\xff\\n'); sys.exit(0)\n"
             "sys.stdout.buffer.write(b'pacman /usr/bin/pacman\\nopenssh %s\\n'); sys.exit(0)\n" % (p, p)),
            ("qo_stderr_bad_utf8",
             "if args[:2] == ['-Qo', '--']: sys.stderr.buffer.write(b'error: No package owns %s\\xff\\n'); sys.exit(1)\n"
             "sys.stdout.buffer.write(b'pacman /usr/bin/pacman\\n'); sys.exit(0)\n" % p),
            ("ql_stdout_crlf",
             "if args[:2] == ['-Qo', '--']: sys.stdout.buffer.write(b'%s is owned by openssh 9.9p1-2\\n'); sys.exit(0)\n"
             "sys.stdout.buffer.write(b'pacman /usr/bin/pacman\\r\\nopenssh %s\\n'); sys.exit(0)\n" % (p, p)),
            ("ql_stdout_bad_utf8_in_unit_dir",
             "if args[:2] == ['-Qo', '--']: sys.stdout.buffer.write(b'%s is owned by openssh 9.9p1-2\\n'); sys.exit(0)\n"
             "sys.stdout.buffer.write(b'pacman /usr/bin/pacman\\nopenssh %s\\nweird %s/bad\\xff.service\\n'); sys.exit(0)\n"
             % (p, p, U)),
        ]
        for label, body_tail in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                bindir = os.path.join(tmp, "bin")
                os.mkdir(bindir)
                script = "#!%s\nimport sys\nargs = sys.argv[1:]\n%s" % (sys.executable, body_tail)
                self._make_fake_pacman(bindir, script_text=script)
                env = uc.Env(path=bindir, pkg_manager="pacman")
                with self.assertRaises(uc.PacmanUnavailable):
                    uc.query_pacman(env, [p])

    def test_real_env_run_fails_closed_on_missing_or_empty_alpm_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            empty_db = os.path.join(tmp, "empty-db")
            os.mkdir(bindir)
            os.makedirs(os.path.join(empty_db, "local"))
            self._make_fake_pacman(bindir)

            env_missing = uc.Env(path=bindir, pkg_manager="pacman", pacman_dbpath=os.path.join(tmp, "missing-db"))
            ok, why = uc.pacman_usable(env_missing)
            self.assertFalse(ok)
            self.assertIn("alpm", why)

            env_empty = uc.Env(path=bindir, pkg_manager="pacman", pacman_dbpath=empty_db)
            ok2, why2 = uc.pacman_usable(env_empty)
            self.assertFalse(ok2)
            self.assertIn("no owner", why2)

    def test_real_env_run_hung_pacman_times_out_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.mkdir(bindir)
            hung = "#!%s\nimport time\ntime.sleep(30)\n" % sys.executable
            exe = self._make_fake_pacman(bindir, script_text=hung)
            os.chmod(exe, os.stat(exe).st_mode | stat.S_IXUSR)

            env = uc.Env(path=bindir, timeout=1, pkg_manager="pacman")
            ok, why = uc.pacman_usable(env)
            self.assertFalse(ok)
            self.assertIn("timed out", why)

    def test_cli_flag_validation_for_pkg_manager_and_db_paths(self):
        claims_json = json.dumps({
            "domains": {
                "supervision": {"coverage": "not-yet-migrated", "entries": {}},
                "device-trust": {
                    "coverage": "comprehensive",
                    "entries": {"supervisor": {"host": {"state": "present", "name": "systemd"}}},
                },
            }
        })
        for bad_args in (
            ["--claims-json", claims_json, "--dpkg-admindir", "/tmp/d", "--pacman-dbpath", "/tmp/p"],
            ["--claims-json", claims_json, "--pkg-manager", "dpkg", "--pacman-dbpath", "/tmp/p"],
            ["--claims-json", claims_json, "--pkg-manager", "pacman", "--dpkg-admindir", "/tmp/d"],
            ["--claims-json", claims_json, "--pkg-manager", "rpm"],
            ["--claims-json", claims_json, "--pkg-manager", "pacman", "--pacman-dbpath=-bad"],
            ["--claims-json", claims_json, "--pkg-manager", "pacman", "--pacman-dbpath", ""],
            ["--claims-json", claims_json, "--pkg-manager", "pacman", "--pacman-dbpath", "/tmp/a\x00b"],
        ):
            with self.subTest(args=bad_args):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                    uc.main(bad_args)
                self.assertEqual(cm.exception.code, 2)

        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            rc = uc.main(["--claims-json", claims_json, "--pkg-manager", "pacman", "--quiet"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["extra_scan"], "not-run")


if __name__ == "__main__":
    unittest.main()
