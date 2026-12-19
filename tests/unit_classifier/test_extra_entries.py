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
        self.assertEqual(dt["domain_status"], "not-scanned")
        self.assertEqual(dt["extra_scan"], "not-run")
        self.assertIsNone(dt["extra_entries"])
        self.assertIsNone(dt["two_writers"])
        self.assertIsNone(dt["unmet_absence"])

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
        # Never claims zero extras on deliberately-unmanaged; all scan counters are None (B3/R3d)!
        self.assertIsNone(sup["extra_entries"])
        self.assertIsNone(sup["two_writers"])
        self.assertIsNone(sup["unmet_absence"])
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

    def test_direct_unit_classifier_not_run_fails_closed_for_launchd_file_only_capsule(self) -> None:
        # Hermetic reproduction of P1: launchd goal with comprehensive file-only
        # capsule domain and direct unit_classifier output (extra_scan='not-run').
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "capsule": {
                    "coverage": "comprehensive",
                    "entries": {
                        "file": {
                            "/Users/alice/.config/app/main.conf": _v11_file(),
                        }
                    },
                }
            },
        )
        uc_out = uc.classify(FakeSystem(), uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "not-run")

        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "violation")
        cap = report["domains"]["capsule"]
        self.assertEqual(cap["extra_scan"], "not-run")
        self.assertIsNone(cap["extra_entries"])
        self.assertEqual(cap["unknown_entries"], 1)
        self.assertEqual(cap["domain_status"], "violation")
        self.assertIsNone(cap["migration_completion_pct"])
        self.assertIsNone(report["summary"]["migration_completion_pct"])
        self.assertIn(
            {
                "category": "scan_incomplete",
                "kind": "domain",
                "entry_id": "capsule",
                "reason_code": "domain_inventory_missing",
            },
            cap["findings"],
        )

        # Also verify the real v11 launchd example fails closed across all non-unmanaged domains.
        v11_goal = ee.load_json_file(_REPO_ROOT / "examples" / "v11" / "goal-file.json")
        v11_uc = uc.classify(FakeSystem(), uc.load_claims(v11_goal))
        self.assertEqual(v11_uc["summary"]["extra_scan"], "not-run")
        v11_report = ee.build_extra_entries_report(v11_goal, v11_uc)
        self.assertEqual(v11_report["overall_status"], "violation")
        for dname in ("supervision", "ade-capsule", "dev-links"):
            dom_out = v11_report["domains"][dname]
            self.assertEqual(dom_out["extra_scan"], "not-run", msg=dname)
            self.assertIsNone(dom_out["extra_entries"], msg=dname)
            self.assertEqual(dom_out["domain_status"], "violation", msg=dname)
            self.assertGreaterEqual(dom_out["unknown_entries"], 1, msg=dname)

    def test_direct_unit_classifier_complete_fails_closed_for_unscanned_and_mixed_domains(self) -> None:
        # (a) Systemd goal with clean service-only supervision + unscanned path domains.
        goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {"app-web.service": _systemd_service()},
                        "unit-writer": {"app-*": {"state": "present", "writer": "cfengine"}},
                    },
                },
                "capsule": {
                    "coverage": "comprehensive",
                    "entries": {
                        "file": {"/etc/app/main.conf": _v11_file(owner="root")},
                    },
                },
                "dev-links": {
                    "coverage": "not-yet-migrated",
                    "entries": {
                        "symlink": {"/usr/local/bin/dev-tool": _v11_symlink(owner="root")},
                    },
                },
                "vendor-os": {"coverage": "deliberately-unmanaged"},
            },
        )
        sys_env = FakeSystem()
        sys_env.local("app-web.service")
        uc_out = uc.classify(sys_env, uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "complete")

        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "violation")
        self.assertEqual(report["domains"]["supervision"]["domain_status"], "clean")
        self.assertEqual(report["domains"]["supervision"]["extra_scan"], "complete")
        self.assertEqual(report["domains"]["supervision"]["extra_entries"], 0)
        for unscanned in ("capsule", "dev-links"):
            dom = report["domains"][unscanned]
            self.assertEqual(dom["extra_scan"], "not-run", msg=unscanned)
            self.assertIsNone(dom["extra_entries"], msg=unscanned)
            self.assertEqual(dom["unknown_entries"], 1, msg=unscanned)
            self.assertEqual(dom["domain_status"], "violation", msg=unscanned)
        self.assertEqual(report["domains"]["vendor-os"]["domain_status"], "unmanaged")
        self.assertIsNone(report["summary"]["migration_completion_pct"])

        # Combining unit_classifier with per-domain normalized path scans covers all domains cleanly.
        combined_inv = {
            "inventory_version": 1,
            "supervisor": "systemd",
            "scan_status": "complete",
            "unit_classifier": uc_out,
            "domains": {
                "capsule": {
                    "scan_status": "complete",
                    "entries": [
                        {"id": "/etc/app/main.conf", "kind": "file", "writer": "tendcf"}
                    ],
                },
                "dev-links": {
                    "scan_status": "complete",
                    "entries": [
                        {"id": "/usr/local/bin/dev-tool", "kind": "symlink", "writer": "tendcf"}
                    ],
                },
            },
        }
        combined_report = ee.build_extra_entries_report(goal, combined_inv)
        self.assertEqual(combined_report["overall_status"], "burning-down")
        self.assertEqual(combined_report["domains"]["supervision"]["domain_status"], "clean")
        self.assertEqual(combined_report["domains"]["capsule"]["domain_status"], "clean")
        self.assertEqual(combined_report["domains"]["dev-links"]["domain_status"], "burning-down")

        # (b) Mixed domain declaring both service and file entries cannot be marked
        # complete by service-only unit_classifier output (direct OR embedded).
        mixed_goal = _make_goal(
            supervisor="systemd",
            extra_domains={
                "supervision": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {"app-web.service": _systemd_service()},
                        "unit-writer": {"app-*": {"state": "present", "writer": "cfengine"}},
                        "file": {"/etc/app/main.conf": _v11_file(owner="root")},
                    },
                }
            },
        )
        mixed_uc = uc.classify(sys_env, uc.load_claims(mixed_goal))
        self.assertEqual(mixed_uc["summary"]["extra_scan"], "complete")

        for inv in (
            mixed_uc,
            {
                "inventory_version": 1,
                "supervisor": "systemd",
                "scan_status": "complete",
                "unit_classifier": mixed_uc,
            },
        ):
            mixed_rep = ee.build_extra_entries_report(mixed_goal, inv)
            self.assertEqual(mixed_rep["overall_status"], "violation")
            sup = mixed_rep["domains"]["supervision"]
            self.assertEqual(sup["extra_scan"], "incomplete")
            self.assertIsNone(sup["extra_entries"])
            self.assertEqual(sup["unknown_entries"], 1)
            self.assertEqual(sup["domain_status"], "violation")
            self.assertIn(
                {
                    "category": "scan_incomplete",
                    "kind": "domain",
                    "entry_id": "supervision",
                    "reason_code": "path_inventory_missing",
                },
                sup["findings"],
            )

    def test_direct_unit_classifier_not_run_non_supervision_service_domain_fails_closed(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "workloads": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {"com.example.worker": _launchd_service()},
                    },
                }
            },
        )
        uc_out = uc.classify(FakeSystem(), uc.load_claims(goal))
        self.assertEqual(uc_out["summary"]["extra_scan"], "not-run")
        report = ee.build_extra_entries_report(goal, uc_out)
        self.assertEqual(report["overall_status"], "violation")
        wl = report["domains"]["workloads"]
        self.assertEqual(wl["extra_scan"], "not-run")
        self.assertIsNone(wl["extra_entries"])
        self.assertEqual(wl["unknown_entries"], 1)
        self.assertEqual(wl["domain_status"], "violation")
        self.assertIn(
            {
                "category": "scan_incomplete",
                "kind": "domain",
                "entry_id": "workloads",
                "reason_code": "scan_not_run_for_comprehensive_domain",
            },
            wl["findings"],
        )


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
                "scan_status": "complete",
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
                "scan_status": "complete",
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
        self.assertIsNone(r_unknown["domains"]["capsule"]["two_writers"])
        self.assertIsNone(r_unknown["domains"]["capsule"]["unmet_absence"])

        # (c) two_writers > 0 -> violation
        r_two = ee.build_extra_entries_report(
            base_goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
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
                "scan_status": "complete",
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
                "scan_status": "complete",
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
                "scan_status": "complete",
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
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.migrated", "kind": "service", "domain": "legacy-apps", "writer": "cfengine"},
                    {"id": "com.example.tombstone", "kind": "service", "domain": "legacy-apps", "writer": "cfengine"},
                ],
            },
        )
        self.assertEqual(r_ua["domains"]["legacy-apps"]["domain_status"], "violation")
        self.assertEqual(r_ua["domains"]["legacy-apps"]["unmet_absence"], 1)

    def test_deliberately_unmanaged_never_claims_zero_extras_but_flags_violations(self) -> None:
        # Pure deliberately-unmanaged with observed extras -> unmanaged, all scan counters None.
        goal_clean = _make_goal(
            supervisor="launchd",
            extra_domains={"vendor-os": {"coverage": "deliberately-unmanaged"}},
        )
        r_clean = ee.build_extra_entries_report(
            goal_clean,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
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
        self.assertIsNone(vd["two_writers"])
        self.assertIsNone(vd["unmet_absence"])
        self.assertIsNone(vd["migration_completion_pct"])
        self.assertEqual(r_clean["overall_status"], "clean")

        # N5 / §9.7: deliberately-unmanaged domain declaring entries is a schema violation (exit 2).
        goal_with_decl = _make_goal(
            supervisor="launchd",
            extra_domains={
                "vendor-os": {
                    "coverage": "deliberately-unmanaged",
                    "entries": {
                        "service": {
                            "com.example.bad": {"state": "absent"},
                        }
                    },
                }
            },
        )
        with self.assertRaises(ee.InvalidInputError) as ctx_decl:
            ee.validate_goal_file(goal_with_decl)
        self.assertEqual(ctx_decl.exception.reason_code, "invalid_domain")

        # Observed two-writers or unmet-absence inside deliberately-unmanaged STILL flags violation
        # in findings + domain_status while keeping partial count fields null (B3/R3d).
        r_tw = ee.build_extra_entries_report(
            goal_clean,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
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
        self.assertIsNone(r_tw["domains"]["vendor-os"]["two_writers"])
        self.assertIsNone(r_tw["domains"]["vendor-os"]["extra_entries"])
        self.assertEqual(r_tw["domains"]["vendor-os"]["findings"][0]["category"], "two_writers")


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
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": inv_entries,
            },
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
        inv = {"inventory_version": 1, "supervisor": "launchd", "scan_status": "complete", "entries": []}
        r1 = ee.build_extra_entries_report(g1, inv)
        r2 = ee.build_extra_entries_report(g2, inv)
        with self.assertRaises(ee.InvalidInputError) as ctx:
            ee.compare_burndown(r1, r2)
        self.assertEqual(ctx.exception.reason_code, "host_mismatch")

    def test_burndown_detects_new_unattributed_extra_and_cli_exits_violation(self) -> None:
        # Hermetic reproduction of P2: clean snapshot vs snapshot with a newly
        # observed unattributed tendcf-managed file outside declared domains.
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "capsule": {
                    "coverage": "comprehensive",
                    "entries": {
                        "file": {"/Users/alice/.config/app/main.conf": _v11_file()},
                    },
                }
            },
        )
        r_clean = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"}
                ],
            },
        )
        self.assertEqual(r_clean["overall_status"], "clean")
        self.assertNotIn("undeclared_domains", r_clean)

        r_unattr = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"},
                    {
                        "id": "/Users/alice/.outside/stray.conf",
                        "kind": "file",
                        "writer": "tendcf",
                        "managed_by_tendcf": True,
                    },
                ],
            },
        )
        self.assertEqual(r_unattr["overall_status"], "violation")
        self.assertIn("undeclared_domains", r_unattr)
        self.assertEqual(r_unattr["summary"]["total_extra_entries"], 1)
        self.assertEqual(r_unattr["summary"]["migration_completion_pct"], 50.0)

        diff = ee.compare_burndown(r_clean, r_unattr)
        self.assertTrue(diff["has_regressions"])
        self.assertEqual(diff["overall_trend"], "regression")
        self.assertFalse(diff["summary"]["full_migration_complete"])
        self.assertEqual(diff["summary"]["previous_undeclared_findings"], 0)
        self.assertEqual(diff["summary"]["current_undeclared_findings"], 1)
        self.assertEqual(diff["summary"]["undeclared_findings_delta"], 1)
        self.assertEqual(diff["summary"]["extra_entries_delta"], 1)
        self.assertEqual(diff["summary"]["current_extra_entries_total"], 1)
        self.assertEqual(diff["summary"]["current_migration_completion_pct"], 50.0)
        self.assertIn(
            {"domain": "undeclared", "reason_code": "undeclared_extra_entries_increased"},
            diff["regressions"],
        )
        self.assertEqual(diff["undeclared_domains"]["undeclared"]["current_extra_entries"], 1)

        # CLI `diff` MUST also exit with EXIT_VIOLATION (1), never 0!
        script = str(_TOOLS_DIR / "extra_entries.py")
        with tempfile.TemporaryDirectory() as td:
            before_p = Path(td) / "before.json"
            after_p = Path(td) / "after.json"
            before_p.write_text(json.dumps(r_clean), encoding="utf-8")
            after_p.write_text(json.dumps(r_unattr), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-W",
                    "error",
                    script,
                    "diff",
                    "--before",
                    str(before_p),
                    "--after",
                    str(after_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, ee.EXIT_VIOLATION, msg=(proc.stdout, proc.stderr))
            cli_diff = json.loads(proc.stdout)
            self.assertTrue(cli_diff["has_regressions"])
            self.assertFalse(cli_diff["summary"]["full_migration_complete"])

    def test_burndown_unattributed_unknown_persisting_cleared_and_inconsistent_reports(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "capsule": {
                    "coverage": "comprehensive",
                    "entries": {
                        "file": {"/Users/alice/.config/app/main.conf": _v11_file()},
                    },
                }
            },
        )
        r_clean = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"}
                ],
            },
        )
        r_unk = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"},
                    {
                        "id": "/Users/alice/.outside/mystery.conf",
                        "kind": "file",
                        "ownership_known": False,
                    },
                ],
            },
        )
        self.assertEqual(r_unk["overall_status"], "violation")
        self.assertIsNone(r_unk["summary"]["migration_completion_pct"])

        # (a) Clean -> unattributed unknown entry: regression + incomplete totals.
        diff_unk = ee.compare_burndown(r_clean, r_unk)
        self.assertTrue(diff_unk["has_regressions"])
        self.assertEqual(diff_unk["overall_trend"], "regression")
        self.assertFalse(diff_unk["summary"]["full_migration_complete"])
        self.assertIsNone(diff_unk["summary"]["current_extra_entries_total"])
        self.assertIsNone(diff_unk["summary"]["current_migration_completion_pct"])
        self.assertIn(
            {"domain": "undeclared", "reason_code": "undeclared_unknown_entries_present"},
            diff_unk["regressions"],
        )

        # (b) Persisting or partially-reduced unattributed extras still block completion.
        r_two_unattr = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"},
                    {"id": "/Users/alice/.outside/stray1.conf", "kind": "file", "writer": "tendcf"},
                    {"id": "/Users/alice/.outside/stray2.conf", "kind": "file", "writer": "tendcf"},
                ],
            },
        )
        r_one_unattr = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "/Users/alice/.config/app/main.conf", "kind": "file", "writer": "tendcf"},
                    {"id": "/Users/alice/.outside/stray1.conf", "kind": "file", "writer": "tendcf"},
                ],
            },
        )
        diff_partial = ee.compare_burndown(r_two_unattr, r_one_unattr)
        self.assertTrue(diff_partial["has_regressions"])
        self.assertFalse(diff_partial["summary"]["full_migration_complete"])
        self.assertEqual(diff_partial["summary"]["undeclared_findings_delta"], -1)
        self.assertIn(
            {"domain": "undeclared", "reason_code": "undeclared_extra_entries_present"},
            diff_partial["regressions"],
        )

        # (c) Clearing all unattributed extras reaches completed + full_migration_complete.
        diff_cleared = ee.compare_burndown(r_one_unattr, r_clean)
        self.assertFalse(diff_cleared["has_regressions"])
        self.assertTrue(diff_cleared["summary"]["full_migration_complete"])
        self.assertEqual(diff_cleared["overall_trend"], "completed")
        self.assertEqual(diff_cleared["summary"]["undeclared_findings_delta"], -1)
        self.assertEqual(diff_cleared["summary"]["extra_entries_delta"], -1)
        self.assertEqual(diff_cleared["summary"]["extra_entries_reduced"], 1)

        # (d) Tampered report claiming overall_status='clean' while undeclared_domains exists fails closed.
        tampered = json.loads(json.dumps(r_one_unattr))
        tampered["overall_status"] = "clean"
        with self.assertRaises(ee.InvalidInputError) as ctx_tampered:
            ee.compare_burndown(r_clean, tampered)
        self.assertEqual(ctx_tampered.exception.reason_code, "inconsistent_report")

        # (e) Report with unexplained overall_status='violation' fails closed (never clean/complete).
        opaque_viol = json.loads(json.dumps(r_clean))
        opaque_viol["overall_status"] = "violation"
        diff_viol = ee.compare_burndown(r_clean, opaque_viol)
        self.assertTrue(diff_viol["has_regressions"])
        self.assertFalse(diff_viol["summary"]["full_migration_complete"])
        self.assertIn(
            {"domain": "__overall__", "reason_code": "overall_status_violation"},
            diff_viol["regressions"],
        )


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
        inv = {"inventory_version": 1, "supervisor": "launchd", "scan_status": "complete", "entries": []}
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
            "scan_status": "complete",
            "domains": {"dom-a": {"scan_status": "complete", "entries": []}},
        }
        report = ee.build_extra_entries_report(goal_two, partial_inv)
        self.assertEqual(report["overall_status"], "violation")
        self.assertEqual(report["domains"]["dom-a"]["domain_status"], "clean")
        self.assertEqual(report["domains"]["dom-b"]["domain_status"], "violation")
        self.assertIsNone(report["domains"]["dom-b"]["extra_entries"])
        self.assertIsNone(report["domains"]["dom-b"]["two_writers"])
        self.assertIsNone(report["domains"]["dom-b"]["unmet_absence"])
        self.assertEqual(report["domains"]["dom-b"]["extra_scan"], "not-run")
        self.assertEqual(report["domains"]["dom-b"]["unknown_entries"], 1)
        # B3/R3d: summary totals MUST be null when any contributing domain is not-run/incomplete!
        self.assertIsNone(report["summary"]["total_extra_entries"])
        self.assertIsNone(report["summary"]["not_yet_migrated_backlog"])
        self.assertIsNone(report["summary"]["total_two_writers"])
        self.assertIsNone(report["summary"]["total_unmet_absence"])
        self.assertIsNone(report["summary"]["total_unknown_entries"])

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
        # Complete scanned state domains project cleanly; device-trust is excluded (B1).
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "comp": {
                    "coverage": "comprehensive",
                    "entries": {"service": {"com.example.a": _launchd_service()}},
                },
                "migrating": {"coverage": "not-yet-migrated"},
            },
        )
        inv = {
            "inventory_version": 1,
            "supervisor": "launchd",
            "scan_status": "complete",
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
        self.assertNotIn("device-trust", by_dom)
        self.assertEqual(by_dom["comp"]["extra_scan"], "complete")
        self.assertEqual(by_dom["comp"]["extra_entries"], 0)
        self.assertEqual(by_dom["comp"]["two_writers"], 0)
        self.assertEqual(by_dom["comp"]["unmet_absence"], 0)
        self.assertEqual(by_dom["migrating"]["not_yet_migrated"], 1)
        self.assertEqual(by_dom["migrating"]["extra_entries"], 1)

        # B4: deliberately-unmanaged or incomplete domains MUST be refused rather than fabricating zeros.
        goal_unm = _make_goal(
            supervisor="launchd",
            extra_domains={
                "comp": {"coverage": "comprehensive"},
                "unm": {"coverage": "deliberately-unmanaged"},
            },
        )
        rep_unm = ee.build_extra_entries_report(
            goal_unm,
            {"inventory_version": 1, "supervisor": "launchd", "scan_status": "complete", "entries": []},
        )
        with self.assertRaises(ee.InvalidInputError) as ctx_unm:
            ee.to_domain_coverage_rows(
                rep_unm,
                device="workstation-1",
                recorded_at="2026-12-18T19:00:00Z",
                release="release-1.0.0",
            )
        self.assertEqual(ctx_unm.exception.reason_code, "cannot_project_unscanned_or_unmanaged_domain")

        rep_inc = ee.build_extra_entries_report(
            goal,
            {"inventory_version": 1, "supervisor": "launchd", "scan_status": "incomplete"},
        )
        with self.assertRaises(ee.InvalidInputError) as ctx_inc:
            ee.to_domain_coverage_rows(
                rep_inc,
                device="workstation-1",
                recorded_at="2026-12-18T19:00:00Z",
                release="release-1.0.0",
            )
        self.assertEqual(ctx_inc.exception.reason_code, "cannot_project_unscanned_or_unmanaged_domain")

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
                        "scan_status": "complete",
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
                        "scan_status": "complete",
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
                [sys.executable, "-I", "-S", "-B", "-W", "error", script, "report", "--goal", str(goal_clean_p), "--inventory", str(inv_clean_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r0.returncode, 0, msg=r0.stderr)
            rep_after_ok_p.write_text(r0.stdout, encoding="utf-8")

            # 2. Violation report -> exit 1
            r1 = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-W", "error", script, "report", "--goal", str(goal_clean_p), "--inventory", str(inv_viol_p)],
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
                    [sys.executable, "-I", "-S", "-B", "-W", "error", script, "report", "--goal", bad_goal, "--inventory", bad_inv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=(r2.stdout, r2.stderr))

            # 4. Diff progress/clean -> exit 0; diff regression -> exit 1
            rep_before_p.write_text(r0.stdout, encoding="utf-8")
            d0 = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-W", "error", script, "diff", "--before", str(rep_before_p), "--after", str(rep_after_ok_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(d0.returncode, 0, msg=d0.stderr)

            d1 = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-W", "error", script, "diff", "--before", str(rep_before_p), "--after", str(rep_after_reg_p)],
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
                unreadable_p.write_text('{"inventory_version": 1, "scan_status": "complete", "entries": []}\n', encoding="utf-8")
                os.chmod(unreadable_p, 0)
                try:
                    ru = subprocess.run(
                        [sys.executable, "-I", "-S", "-B", "-W", "error", script, "report", "--goal", str(goal_clean_p), "--inventory", str(unreadable_p)],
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
            "scan_status": "complete",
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
                "scan_status": "complete",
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
                "scan_status": "complete",
                "entries": [
                    {"id": "com.tendcf.caddy.main", "kind": "service", "writer": "cfengine"},
                    {"id": "com.tendcf.caddy.retired", "kind": "service", "writer": "cfengine"},
                ],
            },
        )
        self.assertEqual(r_unmet["overall_status"], "violation")
        self.assertEqual(r_unmet["domains"]["supervision"]["unmet_absence"], 1)

    # ------------------------------------------------------------------
    # R1 review regression tests (B2, B3, B5, N1, N2, N3, N4, N8)
    # ------------------------------------------------------------------

    def test_b2_missing_scan_status_refused_top_level_and_per_domain(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={"apps": {"coverage": "comprehensive"}},
        )
        with self.assertRaises(ee.InvalidInputError) as ctx_top:
            ee.build_extra_entries_report(goal, {"inventory_version": 1, "entries": []})
        self.assertEqual(ctx_top.exception.reason_code, "invalid_inventory")

        with self.assertRaises(ee.InvalidInputError) as ctx_dom:
            ee.build_extra_entries_report(
                goal,
                {
                    "inventory_version": 1,
                    "scan_status": "complete",
                    "domains": {"apps": {"entries": []}},
                },
            )
        self.assertEqual(ctx_dom.exception.reason_code, "invalid_inventory")

    def test_b5_diff_flags_unresolved_violations_and_persistent_incomplete_scans(self) -> None:
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "apps": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {
                            "com.example.a": _launchd_service(),
                            "com.example.b": _launchd_service(),
                        }
                    },
                }
            },
        )
        # D1: two_writers drops from 2 -> 1 while both reports remain violations -> MUST still regress!
        r_prev = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.a", "kind": "service", "domain": "apps", "writers": ["cfengine", "homebrew"]},
                    {"id": "com.example.b", "kind": "service", "domain": "apps", "writers": ["cfengine", "homebrew"]},
                    {"id": "com.example.x1", "kind": "service", "domain": "apps", "writer": "operator"},
                    {"id": "com.example.x2", "kind": "service", "domain": "apps", "writer": "operator"},
                ],
            },
        )
        r_curr = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.a", "kind": "service", "domain": "apps", "writer": "cfengine"},
                    {"id": "com.example.b", "kind": "service", "domain": "apps", "writers": ["cfengine", "homebrew"]},
                    {"id": "com.example.x1", "kind": "service", "domain": "apps", "writer": "operator"},
                ],
            },
        )
        diff = ee.compare_burndown(r_prev, r_curr)
        self.assertTrue(diff["has_regressions"])
        self.assertEqual(diff["overall_trend"], "regression")
        self.assertIn("two_writers_present", diff["domains"]["apps"]["regressions"])
        self.assertEqual(diff["domains"]["apps"]["two_writers_delta"], -1)

        # D5: comprehensive domain incomplete in both snapshots with unknown_entries 2 -> 1 -> STILL regression!
        r_inc2 = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.a", "kind": "service", "domain": "apps", "ownership_known": False},
                    {"id": "com.example.b", "kind": "service", "domain": "apps", "ownership_known": False},
                ],
            },
        )
        r_inc1 = ee.build_extra_entries_report(
            goal,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.a", "kind": "service", "domain": "apps", "writer": "cfengine"},
                    {"id": "com.example.b", "kind": "service", "domain": "apps", "ownership_known": False},
                ],
            },
        )
        diff_inc = ee.compare_burndown(r_inc2, r_inc1)
        self.assertTrue(diff_inc["has_regressions"])
        self.assertEqual(diff_inc["overall_trend"], "regression")
        self.assertIn("comprehensive_scan_incomplete", diff_inc["domains"]["apps"]["regressions"])
        self.assertIn("unknown_entries_present", diff_inc["domains"]["apps"]["regressions"])
        self.assertEqual(diff_inc["domains"]["apps"]["unknown_entries_delta"], -1)

    def test_n1_n2_fifo_and_symlinked_parent_dir_fail_closed_without_hanging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # N1: FIFO fails closed immediately via O_NONBLOCK + S_ISREG.
            fifo_p = td_path / "pipe.json"
            os.mkfifo(fifo_p)
            with self.assertRaises(ee.InvalidInputError) as ctx_fifo:
                ee.load_json_file(fifo_p)
            self.assertEqual(ctx_fifo.exception.reason_code, "non_regular_input_file")

            # N2: Symlinked parent directory fails closed with symlink_input_refused.
            real_dir = td_path / "real_dir"
            real_dir.mkdir()
            (real_dir / "data.json").write_text('{"ok": true}\n', encoding="utf-8")
            sym_dir = td_path / "sym_dir"
            os.symlink(real_dir, sym_dir)
            with self.assertRaises(ee.InvalidInputError) as ctx_sym_parent:
                ee.load_json_file(sym_dir / "data.json")
            self.assertEqual(ctx_sym_parent.exception.reason_code, "symlink_input_refused")

    def test_n3_n4_n8_privileged_transition_matched_regression_and_status_consistency(self) -> None:
        # N3: deliberately-unmanaged -> comprehensive flags privileged_transition (never plain progress).
        g_unm = _make_goal(
            supervisor="launchd",
            extra_domains={"apps": {"coverage": "deliberately-unmanaged"}},
        )
        g_comp = _make_goal(
            supervisor="launchd",
            extra_domains={"apps": {"coverage": "comprehensive"}},
        )
        r_unm = ee.build_extra_entries_report(
            g_unm,
            {"inventory_version": 1, "supervisor": "launchd", "scan_status": "complete", "entries": []},
        )
        r_comp = ee.build_extra_entries_report(
            g_comp,
            {"inventory_version": 1, "supervisor": "launchd", "scan_status": "complete", "entries": []},
        )
        diff_priv = ee.compare_burndown(r_unm, r_comp)
        self.assertTrue(diff_priv["domains"]["apps"]["privileged_transition"])
        self.assertEqual(diff_priv["domains"]["apps"]["domain_trend"], "privileged-transition")
        self.assertEqual(diff_priv["summary"]["privileged_transitions"], 1)

        # N4: drop in matched_present / rise in missing_present flags regression.
        g_two = _make_goal(
            supervisor="launchd",
            extra_domains={
                "apps": {
                    "coverage": "comprehensive",
                    "entries": {
                        "service": {
                            "com.example.a": _launchd_service(),
                            "com.example.b": _launchd_service(),
                        }
                    },
                }
            },
        )
        r_both = ee.build_extra_entries_report(
            g_two,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.a", "kind": "service", "domain": "apps", "writer": "cfengine"},
                    {"id": "com.example.b", "kind": "service", "domain": "apps", "writer": "cfengine"},
                ],
            },
        )
        r_one_missing = ee.build_extra_entries_report(
            g_two,
            {
                "inventory_version": 1,
                "supervisor": "launchd",
                "scan_status": "complete",
                "entries": [
                    {"id": "com.example.a", "kind": "service", "domain": "apps", "writer": "cfengine"},
                ],
            },
        )
        diff_drop = ee.compare_burndown(r_both, r_one_missing)
        self.assertTrue(diff_drop["has_regressions"])
        self.assertIn("matched_present_decreased", diff_drop["domains"]["apps"]["regressions"])
        self.assertIn("missing_present_increased", diff_drop["domains"]["apps"]["regressions"])

        # N8: tampered comprehensive/complete report claiming domain_status='clean' with extra_entries=5 rejected.
        tampered = json.loads(json.dumps(r_both))
        tampered["domains"]["apps"]["extra_entries"] = 5
        with self.assertRaises(ee.InvalidInputError) as ctx_n8:
            ee.compare_burndown(r_both, tampered)
        self.assertEqual(ctx_n8.exception.reason_code, "inconsistent_report")

    def test_b7_du_domain_two_writers_and_unmet_absence_nulls_summary_totals(self) -> None:
        # B7 regression (Probe U1): a deliberately-unmanaged domain carrying a two-writers
        # finding next to a clean comprehensive domain must NOT produce non-null
        # summary.total_two_writers == 0 / summary.total_unmet_absence == 0.
        goal = _make_goal(
            supervisor="launchd",
            extra_domains={
                "apps": {
                    "coverage": "comprehensive",
                    "entries": {"service": {"com.example.a": _launchd_service()}},
                },
                "vendor": {"coverage": "deliberately-unmanaged"},
            },
        )
        inv_tw = {
            "inventory_version": 1,
            "supervisor": "launchd",
            "scan_status": "complete",
            "domains": {
                "apps": {
                    "scan_status": "complete",
                    "entries": [
                        {"id": "com.example.a", "kind": "service", "writer": "cfengine"},
                    ],
                },
                "vendor": {
                    "scan_status": "complete",
                    "entries": [
                        {"id": "com.vendor.v", "kind": "service", "verdict": "two-writers"},
                    ],
                },
            },
        }
        rep_tw = ee.build_extra_entries_report(goal, inv_tw)
        self.assertEqual(rep_tw["overall_status"], "violation")
        self.assertEqual(rep_tw["domains"]["vendor"]["domain_status"], "violation")
        self.assertEqual(rep_tw["domains"]["vendor"]["extra_scan"], "not-run")
        self.assertIsNone(rep_tw["domains"]["vendor"]["two_writers"])
        self.assertEqual(rep_tw["summary"]["domains_violation"], 1)
        self.assertIsNone(rep_tw["summary"]["total_two_writers"])
        self.assertIsNone(rep_tw["summary"]["total_unmet_absence"])
        self.assertTrue(
            any(f["category"] == "two_writers" for f in rep_tw["domains"]["vendor"]["findings"])
        )


if __name__ == "__main__":
    unittest.main()
