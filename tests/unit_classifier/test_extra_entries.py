"""Hermetic pure-stdlib tests for tools/extra_entries.py (Stage 11 / D28).

Zero root, zero live systemd/launchd/dpkg/pacman binaries, zero network, zero
third-party packages. Runs cleanly under:
    python3 -I -S -W error -m unittest discover -s tests/unit_classifier -p 'test_extra_entries.py' -v
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_TOOLS_DIR = _REPO_ROOT / "tools"
_TESTS_DIR = Path(__file__).resolve().parent

if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

import extra_entries as ee  # noqa: E402
import unit_classifier as uc  # noqa: E402
from test_logic import FakeSystem  # noqa: E402
from test_pacman_classifier import FakePacmanSystem  # noqa: E402

HOST_A = "ed25519:" + "a1" * 32
HOST_B = "ed25519:" + "b2" * 32
OWNER_KEY = "ed25519:" + "c3" * 32
SHA_TREE = "sha256:" + "11" * 32
SHA_AGENT = "sha256:" + "22" * 32
SHA_BLOB = "sha256:" + "33" * 32


def _make_goal(
    *,
    supervisor: str = "systemd",
    host: str = HOST_A,
    extra_domains: dict | None = None,
) -> dict:
    """Build a valid Schema v11 goal document."""
    domains: dict = {
        "device-trust": {
            "coverage": "comprehensive",
            "entries": {
                "advisor-key": {OWNER_KEY: {"role": "owner", "state": "present"}},
                "agent": {
                    "tendcf-agent": {
                        "sha256": SHA_AGENT,
                        "state": "present",
                        "version": "ops-v1.0.0",
                    }
                },
                "policy-tree": {"tree": {"sha256": SHA_TREE, "state": "present"}},
                "supervisor": {"host": {"name": supervisor, "state": "present"}},
                "trust-policy": {
                    "consent": {
                        "local_yes_required": True,
                        "state": "present",
                        "tier": "consented",
                    }
                },
            },
        }
    }
    if extra_domains:
        domains.update(extra_domains)
    return {
        "schema_version": 11,
        "host": host,
        "domains": domains,
    }


def _systemd_service(bundle: str = "app") -> dict:
    return {
        "state": "present",
        "bundle": bundle,
        "run_as": "appuser",
        "command": ["/usr/bin/app", "--serve"],
        "working_dir": "/",
        "unit": {
            "systemd": {
                "enabled": True,
                "restart": "on-failure",
                "wanted_by": "multi-user.target",
            }
        },
    }


def _launchd_service(bundle: str = "app", env: dict | None = None) -> dict:
    svc: dict = {
        "state": "present",
        "bundle": bundle,
        "run_as": "nobody",
        "command": ["/bin/sleep", "60"],
        "working_dir": "/",
        "unit": {
            "launchd": {
                "domain": "system",
                "keep_alive": True,
                "run_at_load": True,
            }
        },
    }
    if env:
        svc["env"] = env
    return svc


def _v11_file(owner: str = "alice") -> dict:
    return {
        "state": "present",
        "bundle": "capsule-files",
        "owner": owner,
        "group": "staff",
        "mode": "0644",
        "content": {"blob": {"sha256": SHA_BLOB, "size_bytes": 128}},
        "conflict_policy": "refuse",
    }


def _v11_symlink(tree: str = "capsule-tree", relpath: str = "bin/tool", owner: str = "alice") -> dict:
    return {
        "state": "present",
        "bundle": "capsule-links",
        "owner": owner,
        "group": "staff",
        "target": {"tree": tree, "relpath": relpath},
        "conflict_policy": "refuse",
    }


# ---------------------------------------------------------------------------
# 1. Integration with real tools/unit_classifier.py outputs
# ---------------------------------------------------------------------------


class TestUnitClassifierIntegration(unittest.TestCase):
    def test_systemd_dpkg_clean_comprehensive(self) -> None:
        goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {
                            "app-web.service": _systemd_service(),
                            "app-old.service": {"state": "absent"},
                        },
                        "unit-writer": {
                            "app-*": {"state": "present", "writer": "cfengine"},
                            "tendcf-execd.service": {"state": "present", "writer": "tendcf-install"},
                        },
                        "unit-package": {
                            "openssh-server": {"state": "present", "writer": "dpkg"},
                        },
                    },
                }
            },
        )
        sys_env = FakeSystem()
        sys_env.local("app-web.service")
        sys_env.local("tendcf-execd.service")
        sys_env.vendor("ssh.service", "openssh-server")

        uc_out = uc.classify(sys_env, uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "complete")

        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "clean")
        sup = report["domains"]["supervision"]
        self.assertEqual(sup["coverage"], "comprehensive")
        self.assertEqual(sup["domain_status"], "clean")
        self.assertEqual(sup["extra_scan"], "complete")
        self.assertEqual(sup["declared_present"], 1)
        self.assertEqual(sup["declared_absent"], 1)
        self.assertEqual(sup["matched_present"], 1)
        self.assertEqual(sup["missing_present"], 0)
        self.assertEqual(sup["unmet_absence"], 0)
        self.assertEqual(sup["two_writers"], 0)
        self.assertEqual(sup["extra_entries"], 0)
        self.assertEqual(sup["unknown_entries"], 0)
        self.assertEqual(sup["migration_completion_pct"], 100.0)
        self.assertEqual(sup["findings"], [])

        dt = report["domains"]["device-trust"]
        self.assertEqual(dt["domain_status"], "clean")
        self.assertEqual(dt["extra_entries"], 0)

    def test_systemd_dpkg_detects_extra_two_writers_unmet_absence_and_missing(self) -> None:
        goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {
                            "tendcf-ok.service": _systemd_service(),
                            "tendcf-missing.service": _systemd_service(),
                            "tendcf-retired.service": {"state": "absent"},
                        },
                        "unit-writer": {
                            "tendcf-*": {"state": "present", "writer": "cfengine"},
                        },
                        "unit-package": {
                            "openssh-server": {"state": "present", "writer": "dpkg"},
                        },
                    },
                }
            },
        )
        sys_env = FakeSystem()
        sys_env.local("tendcf-ok.service")
        # Surviving tombstone -> unmet-absence (rule 6)
        sys_env.local("tendcf-retired.service")
        # Undeclared cfengine unit -> extra (rule 7)
        sys_env.local("tendcf-stray.service")
        # Undeclared vendor package -> extra (rule 8)
        sys_env.vendor("nginx.service", "nginx-core")
        # Local drop-in on vendor unit without exact non-cf claim -> two-writers (rule 4)
        sys_env.vendor("ssh.service", "openssh-server")
        sys_env.dropin("ssh.service")

        uc_out = uc.classify(sys_env, uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "complete")
        self.assertEqual(uc_out["summary"]["extra_entries"], 2)
        self.assertEqual(uc_out["summary"]["two_writers"], 1)
        self.assertEqual(uc_out["summary"]["unmet_absence"], 1)

        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "violation")
        sup = report["domains"]["supervision"]
        self.assertEqual(sup["domain_status"], "violation")
        self.assertEqual(sup["declared_present"], 2)
        self.assertEqual(sup["declared_absent"], 1)
        self.assertEqual(sup["matched_present"], 1)
        self.assertEqual(sup["missing_present"], 1)
        self.assertEqual(sup["unmet_absence"], 1)
        self.assertEqual(sup["two_writers"], 1)
        self.assertEqual(sup["extra_entries"], 2)
        self.assertEqual(sup["unknown_entries"], 0)
        # migrated=1, extra=2 => 1 / (1 + 2) = 33.33%
        self.assertEqual(sup["migration_completion_pct"], 33.33)

        by_entry = {f["entry_id"]: (f["category"], f["reason_code"]) for f in sup["findings"]}
        self.assertEqual(
            by_entry["tendcf-retired.service"],
            ("unmet_absence", "tombstone_unit_survives"),
        )
        self.assertEqual(
            by_entry["tendcf-stray.service"],
            ("extra_entry", "cfengine_claim_without_service_entry"),
        )
        self.assertEqual(
            by_entry["nginx.service"],
            ("extra_entry", "undeclared_package_owner"),
        )
        self.assertEqual(
            by_entry["ssh.service"],
            ("two_writers", "local_layer_without_exact_noncf_claim"),
        )
        self.assertEqual(
            by_entry["tendcf-missing.service"],
            ("missing_present", "declared_service_missing"),
        )

    def test_systemd_pacman_integration(self) -> None:
        goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {
                            "tendcf-worker.service": _systemd_service(),
                        },
                        "unit-writer": {
                            "tendcf-*": {"state": "present", "writer": "cfengine"},
                        },
                        "unit-package": {
                            "openssh": {"state": "present", "writer": "dpkg"},
                        },
                    },
                }
            },
        )
        pac_env = FakePacmanSystem(pkg_manager="pacman", have_dpkg=False, have_pacman=True)
        pac_env.local("tendcf-worker.service")
        pac_env.vendor("sshd.service", "openssh")
        pac_env.vendor("docker.service", "docker")

        uc_out = uc.classify(pac_env, uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "complete")
        self.assertEqual(uc_out["summary"]["extra_entries"], 1)

        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "violation")
        sup = report["domains"]["supervision"]
        self.assertEqual(sup["matched_present"], 1)
        self.assertEqual(sup["extra_entries"], 1)
        self.assertEqual(sup["two_writers"], 0)
        self.assertEqual(sup["unmet_absence"], 0)
        self.assertEqual(sup["domain_status"], "violation")
        self.assertEqual(
            sup["findings"],
            [
                {
                    "category": "extra_entry",
                    "kind": "service",
                    "entry_id": "docker.service",
                    "reason_code": "undeclared_package_owner",
                }
            ],
        )

    def test_systemd_incomplete_scan_fails_closed_never_zero_extras(self) -> None:
        goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {"tendcf-app.service": _systemd_service()},
                        "unit-writer": {"tendcf-*": {"state": "present", "writer": "cfengine"}},
                    },
                }
            },
        )
        sys_env = FakeSystem()
        sys_env.dpkg_broken = True

        uc_out = uc.classify(sys_env, uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "incomplete")

        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "violation")
        sup = report["domains"]["supervision"]
        self.assertEqual(sup["extra_scan"], "incomplete")
        self.assertIsNone(sup["extra_entries"])
        self.assertGreaterEqual(sup["unknown_entries"], 1)
        self.assertEqual(sup["domain_status"], "violation")
        self.assertIsNone(sup["migration_completion_pct"])
        self.assertIsNone(report["summary"]["migration_completion_pct"])

    def test_nixos_deliberately_unmanaged_with_unit_classifier_not_run(self) -> None:
        goal = _make_goal(
            supervisor="nixos",
            extra_domains={"supervision": {"coverage": "deliberately-unmanaged"}},
        )
        sys_env = FakeSystem()
        uc_out = uc.classify(sys_env, uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "not-run")

        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "clean")
        sup = report["domains"]["supervision"]
        self.assertEqual(sup["coverage"], "deliberately-unmanaged")
        self.assertEqual(sup["domain_status"], "unmanaged")
        self.assertEqual(sup["extra_scan"], "not-run")
        # Never claims zero extras on deliberately-unmanaged!
        self.assertIsNone(sup["extra_entries"])
        self.assertEqual(sup["two_writers"], 0)
        self.assertEqual(sup["unmet_absence"], 0)
        self.assertEqual(sup["unknown_entries"], 0)

    def test_launchd_real_v11_example_fixture_with_normalized_inventory(self) -> None:
        v11_goal = ee.load_json_file(_REPO_ROOT / "examples" / "v11" / "goal-file.json")
        inventory = {
            "inventory_version": 1,
            "supervisor": "launchd",
            "scan_status": "complete",
            "entries": [
                {
                    "id": "com.tendcf.canary.main",
                    "kind": "service",
                    "writer": "cfengine",
                    "managed_by_tendcf": True,
                },
                {
                    "id": "org.tendcf.execd",
                    "kind": "service",
                    "writer": "tendcf-install",
                },
                # Darwin casefold match for /Users/djbclark/.local/libexec/ade/mcp-lazy
                {
                    "id": "/Users/DJBCLARK/.local/libexec/ade/MCP-LAZY",
                    "kind": "file",
                    "writer": "tendcf",
                    "managed_by_tendcf": True,
                },
                {
                    "id": "/Users/djbclark/.claude/skills/loose",
                    "kind": "symlink",
                    "writer": "tendcf",
                    "link_target_in_generations": True,
                },
                {
                    "id": "/Users/djbclark/.claude/skills/steps",
                    "kind": "symlink",
                    "writer": "tendcf",
                    "link_target_in_generations": True,
                },
                {
                    "id": "/Users/djbclark/.local/bin/ade-update",
                    "kind": "symlink",
                    "writer": "tendcf",
                    "link_target_in_generations": True,
                },
                # Allowed link-writer entries (paseo* and brew)
                {
                    "id": "/Users/djbclark/.claude/skills/paseo-handoff",
                    "kind": "symlink",
                    "writer": "paseo",
                },
                {
                    "id": "/Users/djbclark/.local/bin/brew",
                    "kind": "symlink",
                    "writer": "homebrew",
                },
                # dev-links (not-yet-migrated): 1 declared matched + 2 extras to burn down
                {
                    "id": "/Users/djbclark/.config/tendcf-dev/scratch",
                    "kind": "symlink",
                    "writer": "tendcf",
                },
                {
                    "id": "/Users/djbclark/.config/tendcf-dev/unmigrated-a",
                    "kind": "symlink",
                    "domain": "dev-links",
                    "writer": "operator",
                },
                {
                    "id": "/Users/djbclark/.config/tendcf-dev/unmigrated-b",
                    "kind": "file",
                    "domain": "dev-links",
                    "writer": "operator",
                },
            ],
        }

        report = ee.build_extra_entries_report(v11_goal, inventory)
        self.assertEqual(report["overall_status"], "burning-down")
        self.assertEqual(report["domains"]["supervision"]["domain_status"], "clean")
        self.assertEqual(report["domains"]["supervision"]["matched_present"], 1)
        self.assertEqual(report["domains"]["supervision"]["extra_entries"], 0)

        cap = report["domains"]["ade-capsule"]
        self.assertEqual(cap["domain_status"], "clean")
        self.assertEqual(cap["declared_present"], 4)
        self.assertEqual(cap["declared_absent"], 1)
        self.assertEqual(cap["matched_present"], 4)
        self.assertEqual(cap["missing_present"], 0)
        self.assertEqual(cap["unmet_absence"], 0)
        self.assertEqual(cap["two_writers"], 0)
        self.assertEqual(cap["extra_entries"], 0)
        self.assertEqual(cap["migration_completion_pct"], 100.0)

        dev = report["domains"]["dev-links"]
        self.assertEqual(dev["coverage"], "not-yet-migrated")
        self.assertEqual(dev["domain_status"], "burning-down")
        self.assertEqual(dev["matched_present"], 1)
        self.assertEqual(dev["extra_entries"], 2)
        self.assertEqual(dev["migration_completion_pct"], 33.33)
        self.assertEqual(report["summary"]["not_yet_migrated_backlog"], 2)


# ---------------------------------------------------------------------------
# 2. All Three Coverage Modes & Exact Counters
# ---------------------------------------------------------------------------


class TestCoverageSemantics(unittest.TestCase):
    def test_comprehensive_violation_on_each_trigger(self) -> None:
        base_goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "capsule": {
                    "coverage": "comprehensive",
                    "entries": {
                        "file": {
                            "/Users/alice/.config/app/main.conf": _v11_file(),
                            "/Users/alice/.config/app/removed.conf": {"state": "absent"},
                        }
                    },
                }
            },
        )
        # (a) extra_entries > 0 -> violation
        r_extra = ee.build_extra_entries_report(
            base_goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"},
                    {"id": "/Users/alice/.config/app/stray.conf", "kind": "file", "writer": "operator"},
                ],
            },
        )
        self.assertEqual(r_extra["domains"]["capsule"]["domain_status"], "violation")
        self.assertEqual(r_extra["domains"]["capsule"]["extra_entries"], 1)

        # (b) unknown_entries > 0 -> violation
        r_unknown = ee.build_extra_entries_report(
            base_goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"},
                    {
                        "id": "/Users/alice/.config/app/mystery.conf",
                        "kind": "file",
                        "ownership_known": False,
                    },
                ],
            },
        )
        self.assertEqual(r_unknown["domains"]["capsule"]["domain_status"], "violation")
        self.assertEqual(r_unknown["domains"]["capsule"]["unknown_entries"], 1)
        self.assertEqual(r_unknown["domains"]["capsule"]["extra_scan"], "incomplete")
        self.assertIsNone(r_unknown["domains"]["capsule"]["extra_entries"])

        # (c) two_writers > 0 -> violation
        r_two = ee.build_extra_entries_report(
            base_goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {
                        "id": "/Users/alice/.config/app/main.conf",
                        "kind": "file",
                        "writers": ["tendcf", "homebrew"],
                    }
                ],
            },
        )
        self.assertEqual(r_two["domains"]["capsule"]["domain_status"], "violation")
        self.assertEqual(r_two["domains"]["capsule"]["two_writers"], 1)
        self.assertEqual(r_two["domains"]["capsule"]["matched_present"], 0)

        # (d) unmet_absence > 0 -> violation
        r_absent = ee.build_extra_entries_report(
            base_goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"},
                    {"id": "/Users/alice/.config/app/removed.conf", "kind": "file", "writer": "tendcf"},
                ],
            },
        )
        self.assertEqual(r_absent["domains"]["capsule"]["domain_status"], "violation")
        self.assertEqual(r_absent["domains"]["capsule"]["unmet_absence"], 1)

    def test_not_yet_migrated_burning_down_and_violations(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "legacy-apps": {
                    "coverage": "not-yet-migrated",
                    "entries": {
                        "service": {
                            "com.example.migrated": _launchd_service(),
                            "com.example.tombstone": {"state": "absent"},
                        },
                        "unit-writer": {
                            "com.example.*": {"state": "present", "writer": "cfengine"},
                        },
                    },
                }
            },
        )

        # Clean burn-down with 3 extras remaining.
        r_burn = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "com.example.migrated", "kind": "service", "domain": "legacy-apps", "writer": "cfengine"},
                    {"id": "com.example.todo1", "kind": "service", "domain": "legacy-apps", "writer": "operator"},
                    {"id": "com.example.todo2", "kind": "service", "domain": "legacy-apps", "writer": "operator"},
                    {"id": "com.example.todo3", "kind": "service", "domain": "legacy-apps", "writer": "operator"},
                ],
            },
        )
        d_burn = r_burn["domains"]["legacy-apps"]
        self.assertEqual(d_burn["domain_status"], "burning-down")
        self.assertEqual(d_burn["matched_present"], 1)
        self.assertEqual(d_burn["extra_entries"], 3)
        self.assertEqual(d_burn["two_writers"], 0)
        self.assertEqual(d_burn["unmet_absence"], 0)
        self.assertEqual(d_burn["migration_completion_pct"], 25.0)
        self.assertEqual(r_burn["overall_status"], "burning-down")

        # two_writers in not-yet-migrated MUST still raise violation!
        r_tw = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {
                        "id": "com.example.migrated",
                        "kind": "service",
                        "domain": "legacy-apps",
                        "writers": ["cfengine", "homebrew"],
                    }
                ],
            },
        )
        self.assertEqual(r_tw["domains"]["legacy-apps"]["domain_status"], "violation")
        self.assertEqual(r_tw["domains"]["legacy-apps"]["two_writers"], 1)
        self.assertEqual(r_tw["overall_status"], "violation")

        # unmet_absence in not-yet-migrated MUST still raise violation!
        r_ua = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "com.example.migrated", "kind": "service", "domain": "legacy-apps", "writer": "cfengine"},
                    {"id": "com.example.tombstone", "kind": "service", "domain": "legacy-apps", "writer": "cfengine"},
                ],
            },
        )
        self.assertEqual(r_ua["domains"]["legacy-apps"]["domain_status"], "violation")
        self.assertEqual(r_ua["domains"]["legacy-apps"]["unmet_absence"], 1)

    def test_deliberately_unmanaged_never_claims_zero_extras_but_flags_violations(self) -> None:
        # Pure deliberately-unmanaged with observed extras -> unmanaged, extra_entries is None.
        goal_clean = _make_goal(
            supervisor="launchd",
            extra_domains={"vendor-os": {"coverage": "deliberately-unmanaged"}},
        )
        r_clean = ee.build_extra_entries_report(
            goal_clean,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "com.apple.spotlight", "kind": "service", "domain": "vendor-os", "writer": "apple"},
                    {"id": "com.apple.finder", "kind": "service", "domain": "vendor-os", "writer": "apple"},
                ],
            },
        )
        vd = r_clean["domains"]["vendor-os"]
        self.assertEqual(vd["domain_status"], "unmanaged")
        self.assertEqual(vd["extra_scan"], "not-run")
        self.assertIsNone(vd["extra_entries"])
        self.assertIsNone(vd["migration_completion_pct"])
        self.assertEqual(r_clean["overall_status"], "clean")

        # deliberately-unmanaged with a declared tombstone still present -> violation!
        goal_with_decl = _make_goal(
            supervisor="launchd",
            extra_domains={
                "vendor-os": {
                    "coverage": "deliberately-unmanaged",
                    "entries": {
                        "service": {
                            "com.example.bad": {"state": "absent"},
                            "com.example.shared": _launchd_service(),
                        }
                    },
                }
            },
        )
        r_ua = ee.build_extra_entries_report(
            goal_with_decl,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "com.example.bad", "kind": "service", "domain": "vendor-os", "writer": "third-party"},
                    {"id": "com.example.shared", "kind": "service", "domain": "vendor-os", "writer": "cfengine"},
                ],
            },
        )
        self.assertEqual(r_ua["domains"]["vendor-os"]["domain_status"], "violation")
        self.assertEqual(r_ua["domains"]["vendor-os"]["unmet_absence"], 1)
        self.assertIsNone(r_ua["domains"]["vendor-os"]["extra_entries"])

        r_tw = ee.build_extra_entries_report(
            goal_with_decl,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {
                        "id": "com.example.shared",
                        "kind": "service",
                        "domain": "vendor-os",
                        "writers": ["tendcf", "third-party"],
                    }
                ],
            },
        )
        self.assertEqual(r_tw["domains"]["vendor-os"]["domain_status"], "violation")
        self.assertEqual(r_tw["domains"]["vendor-os"]["two_writers"], 1)
        self.assertIsNone(r_tw["domains"]["vendor-os"]["extra_entries"])


# ---------------------------------------------------------------------------
# 3. Burn-Down Delta Comparison Tests
# ---------------------------------------------------------------------------


class TestBurndownComparison(unittest.TestCase):
    def _build_stage(
        self,
        *,
        coverage: str,
        declared_names: list[str],
        extra_names: list[str],
    ) -> dict:
        entries_decl = {
            "service": {name: _launchd_service() for name in declared_names}
        } if declared_names else None
        dom_obj: dict = {"coverage": coverage}
        if entries_decl is not None:
            dom_obj["entries"] = entries_decl
        goal = _make_goal(supervisor="launchd", extra_domains={"workloads": dom_obj})
        inv_entries = [
            {"id": n, "kind": "service", "domain": "workloads", "writer": "cfengine"}
            for n in declared_names
        ] + [
            {"id": n, "kind": "service", "domain": "workloads", "writer": "operator"}
            for n in extra_names
        ]
        return ee.build_extra_entries_report(
            goal,
            {"inventory_version": 1, "supervisor": "launchd", "entries": inv_entries},
        )

    def test_burndown_progress(self) -> None:
        r_before = self._build_stage(
            coverage="not-yet-migrated",
            declared_names=["svc.a", "svc.b"],
            extra_names=["svc.c", "svc.d", "svc.e", "svc.f", "svc.g", "svc.h"],
        )
        r_after = self._build_stage(
            coverage="not-yet-migrated",
            declared_names=["svc.a", "svc.b", "svc.c", "svc.d", "svc.e", "svc.f"],
            extra_names=["svc.g", "svc.h"],
        )

        diff = ee.compare_burndown(r_before, r_after)
        self.assertFalse(diff["has_regressions"])
        self.assertEqual(diff["overall_trend"], "progress")
        self.assertFalse(diff["summary"]["full_migration_complete"])
        self.assertEqual(diff["summary"]["extra_entries_delta"], -4)
        self.assertEqual(diff["summary"]["extra_entries_reduced"], 4)
        self.assertEqual(diff["summary"]["previous_migration_completion_pct"], 25.0)
        self.assertEqual(diff["summary"]["current_migration_completion_pct"], 75.0)
        self.assertEqual(diff["summary"]["migration_completion_pct_delta"], 50.0)

        w = diff["domains"]["workloads"]
        self.assertEqual(w["domain_trend"], "progress")
        self.assertEqual(w["coverage_transition"], "unchanged")
        self.assertEqual(w["extra_entries_delta"], -4)
        self.assertEqual(w["regressions"], [])

    def test_burndown_regression_extras_increased(self) -> None:
        r_before = self._build_stage(
            coverage="not-yet-migrated",
            declared_names=["svc.a", "svc.b"],
            extra_names=["svc.c"],
        )
        r_after = self._build_stage(
            coverage="not-yet-migrated",
            declared_names=["svc.a", "svc.b"],
            extra_names=["svc.c", "svc.d", "svc.e"],
        )

        diff = ee.compare_burndown(r_before, r_after)
        self.assertTrue(diff["has_regressions"])
        self.assertEqual(diff["overall_trend"], "regression")
        w = diff["domains"]["workloads"]
        self.assertEqual(w["extra_entries_delta"], 2)
        self.assertIn("extra_entries_increased", w["regressions"])
        self.assertEqual(w["domain_trend"], "regression")

    def test_burndown_regression_coverage_retreat(self) -> None:
        r_comp = self._build_stage(
            coverage="comprehensive",
            declared_names=["svc.a", "svc.b"],
            extra_names=[],
        )
        r_retreat = self._build_stage(
            coverage="not-yet-migrated",
            declared_names=["svc.a", "svc.b"],
            extra_names=[],
        )

        diff = ee.compare_burndown(r_comp, r_retreat)
        self.assertTrue(diff["has_regressions"])
        self.assertEqual(diff["overall_trend"], "regression")
        w = diff["domains"]["workloads"]
        self.assertEqual(w["previous_coverage"], "comprehensive")
        self.assertEqual(w["current_coverage"], "not-yet-migrated")
        self.assertEqual(w["coverage_transition"], "retreat")
        self.assertIn("coverage_retreat", w["regressions"])

        # Also check not-yet-migrated -> deliberately-unmanaged retreat.
        r_unmanaged = self._build_stage(
            coverage="deliberately-unmanaged",
            declared_names=[],
            extra_names=["svc.a"],
        )
        diff2 = ee.compare_burndown(r_retreat, r_unmanaged)
        self.assertTrue(diff2["has_regressions"])
        self.assertEqual(diff2["domains"]["workloads"]["coverage_transition"], "retreat")
        self.assertIn("coverage_retreat", diff2["domains"]["workloads"]["regressions"])

    def test_burndown_full_migration_completion(self) -> None:
        r_before = self._build_stage(
            coverage="not-yet-migrated",
            declared_names=["svc.a", "svc.b"],
            extra_names=["svc.c", "svc.d", "svc.e"],
        )
        r_after = self._build_stage(
            coverage="comprehensive",
            declared_names=["svc.a", "svc.b", "svc.c", "svc.d", "svc.e"],
            extra_names=[],
        )

        diff = ee.compare_burndown(r_before, r_after)
        self.assertFalse(diff["has_regressions"])
        self.assertEqual(diff["overall_trend"], "completed")
        self.assertTrue(diff["summary"]["full_migration_complete"])
        self.assertEqual(diff["summary"]["domains_completed"], 1)
        self.assertEqual(diff["summary"]["previous_migration_completion_pct"], 40.0)
        self.assertEqual(diff["summary"]["current_migration_completion_pct"], 100.0)
        self.assertEqual(diff["summary"]["migration_completion_pct_delta"], 60.0)

        w = diff["domains"]["workloads"]
        self.assertEqual(w["coverage_transition"], "tightened")
        self.assertEqual(w["extra_entries_delta"], -3)
        self.assertEqual(w["extra_entries_reduced"], 3)
        self.assertEqual(w["domain_trend"], "completed")

    def test_burndown_rejects_cross_host_comparison(self) -> None:
        g1 = _make_goal(host=HOST_A, supervisor="launchd")
        g2 = _make_goal(host=HOST_B, supervisor="launchd")
        inv = {"inventory_version": 1, "supervisor": "launchd", "entries": []}
        r1 = ee.build_extra_entries_report(g1, inv)
        r2 = ee.build_extra_entries_report(g2, inv)
        with self.assertRaises(ee.InvalidInputError) as ctx:
            ee.compare_burndown(r1, r2)
        self.assertEqual(ctx.exception.reason_code, "host_mismatch")


# ---------------------------------------------------------------------------
# 4. Fail-Closed Validation, L6 Opacity, Report-Row Compatibility & CLI
# ---------------------------------------------------------------------------


class TestSafetyOpacityAndCli(unittest.TestCase):
    def test_reject_duplicate_json_keys_and_non_finite_numbers(self) -> None:
        with self.assertRaises(ee.InvalidInputError) as ctx1:
            ee.parse_strict_json('{"a": 1, "a": 2}')
        self.assertEqual(ctx1.exception.reason_code, "duplicate_json_key")

        with self.assertRaises(ee.InvalidInputError) as ctx2:
            ee.parse_strict_json('{"nested": {"k": 1, "k": 2}}')
        self.assertEqual(ctx2.exception.reason_code, "duplicate_json_key")

        for bad_num in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ee.InvalidInputError) as ctx3:
                ee.parse_strict_json(f'{{"x": {bad_num}}}')
            self.assertEqual(ctx3.exception.reason_code, "non_finite_json_number")

    def test_reject_invalid_coverage_and_non_int_counts(self) -> None:
        bad_goal = _make_goal(
            supervisor="launchd",
            extra_domains={"bad": {"coverage": "mostly-managed"}},
        )
        inv = {"inventory_version": 1, "supervisor": "launchd", "entries": []}
        with self.assertRaises(ee.InvalidInputError) as ctx:
            ee.build_extra_entries_report(bad_goal, inv)
        self.assertEqual(ctx.exception.reason_code, "invalid_coverage")

        # Bool-as-int and float counts in unit_classifier summary must fail closed.
        valid_goal = _make_goal(
            supervisor="systemd",
            extra_domains={"supervision": {"coverage": "comprehensive"}},
        )
        for bad_val in (True, 0.0, "0", -1):
            bad_uc = {
                "summary": {
                    "row_type": "domain_coverage",
                    "domain": "supervision",
                    "extra_scan": "complete",
                    "extra_entries": bad_val,
                    "two_writers": 0,
                    "unmet_absence": 0,
                },
                "units": [],
                "conflicts": [],
                "incomplete": [],
            }
            with self.assertRaises(ee.InvalidInputError) as ctx_cnt:
                ee.build_extra_entries_report(valid_goal, bad_uc)
            self.assertEqual(ctx_cnt.exception.reason_code, "invalid_count")

    def test_malformed_or_missing_inventory_never_treated_as_zero_extras(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={"supervision": {"coverage": "comprehensive"}},
        )
        for bad_inv in ({}, [], "not-an-object", {"inventory_version": 1}):
            with self.assertRaises(ee.InvalidInputError):
                ee.build_extra_entries_report(goal, bad_inv)

        # Per-domain inventory missing a declared comprehensive domain fails closed!
        goal_two = _make_goal(
            supervisor="launchd",
            extra_domains={
                "dom-a": {"coverage": "comprehensive"},
                "dom-b": {"coverage": "comprehensive"},
            },
        )
        partial_inv = {
            "inventory_version": 1,
            "supervisor": "launchd",
            "domains": {"dom-a": {"scan_status": "complete", "entries": []}},
        }
        report = ee.build_extra_entries_report(goal_two, partial_inv)
        self.assertEqual(report["overall_status"], "violation")
        self.assertEqual(report["domains"]["dom-a"]["domain_status"], "clean")
        self.assertEqual(report["domains"]["dom-b"]["domain_status"], "violation")
        self.assertIsNone(report["domains"]["dom-b"]["extra_entries"])
        self.assertEqual(report["domains"]["dom-b"]["extra_scan"], "not-run")
        self.assertEqual(report["domains"]["dom-b"]["unknown_entries"], 1)

    def test_refuse_symlink_path_traversal_and_non_regular_input(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            real_file = td_path / "real.json"
            real_file.write_text('{"ok": true}\n', encoding="utf-8")
            link_file = td_path / "link.json"
            os.symlink(real_file, link_file)

            with self.assertRaises(ee.InvalidInputError) as ctx_link:
                ee.load_json_file(link_file)
            self.assertEqual(ctx_link.exception.reason_code, "symlink_input_refused")

            with self.assertRaises(ee.InvalidInputError) as ctx_trav:
                ee.load_json_file(str(td_path / "sub" / ".." / "real.json"))
            self.assertEqual(ctx_trav.exception.reason_code, "path_traversal")

            with self.assertRaises(ee.InvalidInputError) as ctx_dir:
                ee.load_json_file(td_path)
            self.assertEqual(ctx_dir.exception.reason_code, "non_regular_input_file")

    def test_l6_opacity_never_echoes_secrets_or_raw_why_prose(self) -> None:
        secret_env_marker = "SYNTH_ENV_SENTINEL_MARKER_9911"
        raw_why_marker = "RAW_SUBPROCESS_STDERR_LEAK_MARKER_7733"
        goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {
                            "tendcf-svc.service": {
                                **_systemd_service(),
                                "env": {secret_env_marker: secret_env_marker},
                            }
                        },
                        "unit-writer": {"tendcf-*": {"state": "present", "writer": "cfengine"}},
                    },
                }
            },
        )
        uc_out = {
            "summary": {
                "row_type": "domain_coverage",
                "domain": "supervision",
                "extra_scan": "complete",
                "extra_entries": 1,
                "two_writers": 0,
                "unmet_absence": 0,
            },
            "units": [
                {
                    "id": "tendcf-svc.service",
                    "names": ["tendcf-svc.service"],
                    "verdict": "clean",
                    "rule": 11,
                    "why": "",
                    "artifacts": [],
                },
                {
                    "id": "stray.service",
                    "names": ["stray.service"],
                    "verdict": "extra",
                    "rule": 10,
                    "why": f"fragment /etc/systemd/system/stray.service {raw_why_marker}",
                    "artifacts": [],
                },
            ],
            "conflicts": [],
            "incomplete": [],
        }
        report = ee.build_extra_entries_report(goal, uc_out)
        serialized = json.dumps(report, sort_keys=True)
        self.assertNotIn(secret_env_marker, serialized)
        self.assertNotIn(raw_why_marker, serialized)
        self.assertIn("stray.service", serialized)
        self.assertIn("unclaimed_local_artifact", serialized)

    def test_domain_coverage_row_projection_matches_report_row_schema(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "comp": {
                    "coverage": "comprehensive",
                    "entries": {"service": {"com.example.a": _launchd_service()}},
                },
                "migrating": {"coverage": "not-yet-migrated"},
                "unm": {"coverage": "deliberately-unmanaged"},
            },
        )
        inv = {
            "inventory_version": 1,
            "supervisor": "launchd",
            "entries": [
                {"id": "com.example.a", "kind": "service", "domain": "comp", "writer": "cfengine"},
                {"id": "com.example.b", "kind": "service", "domain": "migrating", "writer": "operator"},
            ],
        }
        report = ee.build_extra_entries_report(goal, inv)
        rows = ee.to_domain_coverage_rows(
            report,
            device="workstation-1",
            recorded_at="2026-12-18T19:00:00Z",
            release="release-1.0.0",
        )
        by_dom = {r["domain"]: r for r in rows}
        self.assertEqual(by_dom["comp"]["extra_scan"], "complete")
        self.assertEqual(by_dom["comp"]["extra_entries"], 0)
        self.assertEqual(by_dom["comp"]["two_writers"], 0)
        self.assertEqual(by_dom["comp"]["unmet_absence"], 0)
        self.assertEqual(by_dom["migrating"]["not_yet_migrated"], 1)
        self.assertEqual(by_dom["migrating"]["extra_entries"], 1)
        # deliberately-unmanaged has extra_scan='not-run' and MUST omit extra counters!
        self.assertEqual(by_dom["unm"]["extra_scan"], "not-run")
        self.assertNotIn("extra_entries", by_dom["unm"])
        self.assertNotIn("two_writers", by_dom["unm"])
        self.assertNotIn("unmet_absence", by_dom["unm"])

    def test_cli_exit_codes_report_and_diff(self) -> None:
        script = str(_TOOLS_DIR / "extra_entries.py")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            goal_clean_p = td_path / "goal_clean.json"
            inv_clean_p = td_path / "inv_clean.json"
            inv_viol_p = td_path / "inv_viol.json"
            rep_before_p = td_path / "rep_before.json"
            rep_after_ok_p = td_path / "rep_after_ok.json"
            rep_after_reg_p = td_path / "rep_after_reg.json"
            dup_json_p = td_path / "dup.json"
            symlink_p = td_path / "symlink.json"

            goal = _make_goal(
                supervisor="launchd",
                extra_domains={
                    "supervision": {
                        "coverage": "comprehensive",
                        "entries": {"service": {"com.example.a": _launchd_service()}},
                    }
                },
            )
            goal_clean_p.write_text(json.dumps(goal), encoding="utf-8")
            inv_clean_p.write_text(
                json.dumps(
                    {
                        "inventory_version": 1,
                        "supervisor": "launchd",
                        "entries": [
                            {
                                "id": "com.example.a",
                                "kind": "service",
                                "domain": "supervision",
                                "writer": "cfengine",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            inv_viol_p.write_text(
                json.dumps(
                    {
                        "inventory_version": 1,
                        "supervisor": "launchd",
                        "entries": [
                            {
                                "id": "com.example.a",
                                "kind": "service",
                                "domain": "supervision",
                                "writer": "cfengine",
                            },
                            {
                                "id": "com.example.stray",
                                "kind": "service",
                                "domain": "supervision",
                                "writer": "operator",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            dup_json_p.write_text('{"schema_version": 11, "schema_version": 11}\n', encoding="utf-8")
            os.symlink(goal_clean_p, symlink_p)

            # 1. Clean report -> exit 0
            r0 = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", script, "report", "--goal", str(goal_clean_p), "--inventory", str(inv_clean_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r0.returncode, 0, msg=r0.stderr)
            rep_after_ok_p.write_text(r0.stdout, encoding="utf-8")

            # 2. Violation report -> exit 1
            r1 = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", script, "report", "--goal", str(goal_clean_p), "--inventory", str(inv_viol_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 1, msg=r1.stderr)
            rep_after_reg_p.write_text(r1.stdout, encoding="utf-8")

            # 3. Duplicate key / symlink / missing file -> exit 2
            for bad_goal, bad_inv in (
                (str(dup_json_p), str(inv_clean_p)),
                (str(symlink_p), str(inv_clean_p)),
                (str(goal_clean_p), str(td_path / "does_not_exist.json")),
            ):
                r2 = subprocess.run(
                    [sys.executable, "-I", "-S", "-W", "error", script, "report", "--goal", bad_goal, "--inventory", bad_inv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=(r2.stdout, r2.stderr))

            # 4. Diff progress/clean -> exit 0; diff regression -> exit 1
            rep_before_p.write_text(r0.stdout, encoding="utf-8")
            d0 = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", script, "diff", "--before", str(rep_before_p), "--after", str(rep_after_ok_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(d0.returncode, 0, msg=d0.stderr)

            d1 = subprocess.run(
                [sys.executable, "-I", "-S", "-W", "error", script, "diff", "--before", str(rep_before_p), "--after", str(rep_after_reg_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(d1.returncode, 1, msg=d1.stderr)
            diff_doc = json.loads(d1.stdout)
            self.assertTrue(diff_doc["has_regressions"])

            # 5. Unreadable inventory (chmod 000 when non-root) -> exit 2
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                unreadable_p = td_path / "unreadable.json"
                unreadable_p.write_text('{"inventory_version": 1, "entries": []}\n', encoding="utf-8")
                os.chmod(unreadable_p, 0)
                try:
                    ru = subprocess.run(
                        [sys.executable, "-I", "-S", "-W", "error", script, "report", "--goal", str(goal_clean_p), "--inventory", str(unreadable_p)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(ru.returncode, 2, msg=(ru.stdout, ru.stderr))
                finally:
                    os.chmod(unreadable_p, stat.S_IRUSR | stat.S_IWUSR)

    def test_duplicate_observed_entry_and_inconsistent_unit_classifier_rejected(self) -> None:
        goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {"app-web.service": _systemd_service()},
                        "unit-writer": {"app-*": {"state": "present", "writer": "cfengine"}},
                    },
                }
            },
        )
        # Duplicate observed entry in normalized inventory.
        dup_inv = {
            "inventory_version": 1,
            "supervisor": "systemd",
            "entries": [
                {"id": "app-web.service", "kind": "service", "domain": "supervision", "writer": "cfengine"},
                {"id": "app-web.service", "kind": "service", "domain": "supervision", "writer": "cfengine"},
            ],
        }
        with self.assertRaises(ee.InvalidInputError) as ctx_dup:
            ee.build_extra_entries_report(goal, dup_inv)
        self.assertEqual(ctx_dup.exception.reason_code, "duplicate_observed_entry")

        # Tampered unit_classifier summary claiming 0 extras when a unit has verdict 'extra'.
        tampered_uc = {
            "summary": {
                "row_type": "domain_coverage",
                "domain": "supervision",
                "extra_scan": "complete",
                "extra_entries": 0,
                "two_writers": 0,
                "unmet_absence": 0,
            },
            "units": [
                {
                    "id": "stray.service",
                    "names": ["stray.service"],
                    "verdict": "extra",
                    "rule": 10,
                    "why": "unclaimed",
                    "artifacts": [],
                }
            ],
            "conflicts": [],
            "incomplete": [],
        }
        with self.assertRaises(ee.InvalidInputError) as ctx_tamper:
            ee.build_extra_entries_report(goal, tampered_uc)
        self.assertEqual(ctx_tamper.exception.reason_code, "inconsistent_classifier_output")

        # unit_classifier claiming 'complete' while incomplete reasons exist.
        contradictory_uc = {
            "summary": {
                "row_type": "domain_coverage",
                "domain": "supervision",
                "extra_scan": "complete",
                "extra_entries": 0,
                "two_writers": 0,
                "unmet_absence": 0,
            },
            "units": [],
            "conflicts": [],
            "incomplete": ["dpkg database broken"],
        }
        with self.assertRaises(ee.InvalidInputError) as ctx_inc:
            ee.build_extra_entries_report(goal, contradictory_uc)
        self.assertEqual(ctx_inc.exception.reason_code, "inconsistent_classifier_output")

    def test_burndown_scan_regressed_to_incomplete(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {"service": {"com.example.a": _launchd_service()}},
                }
            },
        )
        r_ok = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.a", "kind": "service", "domain": "supervision", "writer": "cfengine"}
                ],
            },
        )
        r_inc = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "incomplete",
                "incomplete_reasons": ["launchd_probe_timeout"],
            },
        )
        self.assertEqual(r_inc["overall_status"], "violation")
        self.assertIsNone(r_inc["domains"]["supervision"]["extra_entries"])
        diff = ee.compare_burndown(r_ok, r_inc)
        self.assertTrue(diff["has_regressions"])
        self.assertEqual(diff["overall_trend"], "regression")
        self.assertIn(
            "scan_regressed_to_incomplete",
            diff["domains"]["supervision"]["regressions"],
        )

    def test_real_example_goal_file_json_clean_and_tombstone_violation(self) -> None:
        ex_goal = ee.load_json_file(_REPO_ROOT / "examples" / "goal-file.json")
        r_clean = ee.build_extra_entries_report(
            ex_goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {
                        "id": "com.tendcf.caddy.main",
                        "kind": "service",
                        "writer": "cfengine",
                    }
                ],
            },
        )
        self.assertEqual(r_clean["overall_status"], "clean")
        self.assertEqual(r_clean["domains"]["supervision"]["declared_present"], 1)
        self.assertEqual(r_clean["domains"]["supervision"]["declared_absent"], 1)
        self.assertEqual(r_clean["domains"]["supervision"]["matched_present"], 1)
        self.assertEqual(r_clean["domains"]["supervision"]["unmet_absence"], 0)

        r_unmet = ee.build_extra_entries_report(
            ex_goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "entries": [
                    {"id": "com.tendcf.caddy.main", "kind": "service", "writer": "cfengine"},
                    {"id": "com.tendcf.caddy.retired", "kind": "service", "writer": "cfengine"},
                ],
            },
        )
        self.assertEqual(r_unmet["overall_status"], "violation")
        self.assertEqual(r_unmet["domains"]["supervision"]["unmet_absence"], 1)


if __name__ == "__main__":
    unittest.main()
