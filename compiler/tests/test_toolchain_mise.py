"""Comprehensive tests for compiler-emitted mise.toml + mise.lock toolchain renderer (frdminc/tendcf#167)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import random
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from tendcf import toolchain_mise
from tendcf.sitemodel import Schemas
from tendcf.toolchain_mise import (
    DEFAULT_COVERAGE,
    DEFAULT_DOMAIN,
    HOME_PRIVILEGED_RELPATHS_FOLDED,
    CoveragePolicyError,
    InvalidArtifactUrlError,
    InvalidChecksumError,
    LockVerificationError,
    MissingPlatformLockError,
    PlatformLock,
    ToolchainMiseError,
    ToolchainTarget,
    ToolConflictError,
    ToolSpec,
    UnpinnedVersionError,
    UnsafePathError,
    UnsupportedBackendError,
    build_v11_goal_fragment,
    compile_toolchain_mise,
    load_declarations_file,
    main,
    parse_tool_declarations,
    render_mise_lock,
    render_mise_toml,
    verify_rendered_lock_bytes,
    verify_toolchain_files_on_disk,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO_ROOT / "schema"

HOST_KEY_MAC = "ed25519:" + "11" * 32
OWNER_KEY = "ed25519:" + "aa" * 32
POLICY_SHA = "sha256:" + "bb" * 32
AGENT_SHA = "sha256:" + "cc" * 32

SHA_A = "sha256:" + "a" * 64
SHA_B = "sha256:" + "b" * 64
SHA_C = "sha256:" + "c" * 64
SHA_D = "sha256:" + "d" * 64
SHA_E = "sha256:" + "e" * 64
SHA_F = "sha256:" + "f" * 64
BARE_HEX = "0123456789abcdef" * 4


def _load_v11_contract() -> Any:
    path = REPO_ROOT / "tools" / "v11_contract.py"
    spec = importlib.util.spec_from_file_location("test_v11_contract_167", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["test_v11_contract_167"] = mod
    spec.loader.exec_module(mod)
    return mod


def _sample_all_backends_doc() -> dict[str, Any]:
    return {
        "contract_version": 1,
        "required_platforms": ["macos-arm64", "linux-x86_64", "linux-aarch64"],
        "tools": {
            "core:python": {
                "version": "3.12.8",
                "platforms": {
                    "macos-arm64": {
                        "url": "https://github.com/astral-sh/python-build-standalone/releases/download/20241206/cpython-3.12.8-aarch64-apple-darwin.tar.gz",
                        "checksum": SHA_A,
                        "size_bytes": 24500123,
                    },
                    "linux-x86_64": {
                        "url": "https://github.com/astral-sh/python-build-standalone/releases/download/20241206/cpython-3.12.8-x86_64-unknown-linux-gnu.tar.gz",
                        "checksum": SHA_B,
                    },
                    "linux-aarch64": {
                        "url": "https://github.com/astral-sh/python-build-standalone/releases/download/20241206/cpython-3.12.8-aarch64-unknown-linux-gnu.tar.gz",
                        "checksum": SHA_C,
                    },
                },
            },
            "aqua:BurntSushi/ripgrep": {
                "version": "14.1.1",
                "platforms": {
                    "macos-arm64": {
                        "url": "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-aarch64-apple-darwin.tar.gz",
                        "checksum": BARE_HEX,
                    },
                    "linux-x86_64": {
                        "url": "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-x86_64-unknown-linux-musl.tar.gz",
                        "checksum": SHA_D,
                    },
                    "linux-aarch64": {
                        "url": "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-aarch64-unknown-linux-gnu.tar.gz",
                        "checksum": SHA_E,
                    },
                },
            },
            "github:sharkdp/fd": {
                "version": "v10.2.0",
                "platforms": {
                    "macos-arm64": {
                        "url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-v10.2.0-aarch64-apple-darwin.tar.gz",
                        "checksum": SHA_F,
                    },
                    "linux-x86_64": {
                        "url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-v10.2.0-x86_64-unknown-linux-musl.tar.gz",
                        "checksum": SHA_A,
                    },
                    "linux-aarch64": {
                        "url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-v10.2.0-aarch64-unknown-linux-gnu.tar.gz",
                        "checksum": SHA_B,
                    },
                },
            },
            "vfox:nodejs": {
                "version": "22.12.0",
                "platforms": {
                    "macos-arm64": {
                        "url": "https://nodejs.org/dist/v22.12.0/node-v22.12.0-darwin-arm64.tar.xz",
                        "checksum": SHA_C,
                    },
                    "linux-x86_64": {
                        "url": "https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-x64.tar.xz",
                        "checksum": SHA_D,
                    },
                    "linux-aarch64": {
                        "url": "https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-arm64.tar.xz",
                        "checksum": SHA_E,
                    },
                },
            },
        },
    }


def _mac_target(**overrides: Any) -> ToolchainTarget:
    defaults: dict[str, Any] = {
        "owner": "alice",
        "group": "staff",
        "home": "/Users/alice",
    }
    defaults.update(overrides)
    return ToolchainTarget(**defaults)


def _v11_goal_file_with_toolchain(rendered: Any) -> dict[str, Any]:
    return {
        "schema_version": 11,
        "host": HOST_KEY_MAC,
        "domains": {
            "device-trust": {
                "coverage": "comprehensive",
                "entries": {
                    "policy-tree": {"tree": {"state": "present", "sha256": POLICY_SHA}},
                    "trust-policy": {
                        "consent": {
                            "state": "present",
                            "tier": "operator",
                            "local_yes_required": False,
                        }
                    },
                    "agent": {
                        "tendcf-agent": {
                            "state": "present",
                            "version": "2026-12-18.1",
                            "sha256": AGENT_SHA,
                        }
                    },
                    "advisor-key": {
                        OWNER_KEY: {"state": "present", "role": "owner"},
                    },
                    "supervisor": {
                        "host": {"state": "present", "name": "launchd"},
                    },
                },
            },
            **build_v11_goal_fragment(rendered),
        },
    }


# ---------------------------------------------------------------------------
# 1. All 4 backends, multi-platform locks, TOML validity, and canonical format
# ---------------------------------------------------------------------------


def test_render_all_four_backends_and_multiplatform_locks() -> None:
    doc = _sample_all_backends_doc()
    rendered = compile_toolchain_mise(doc, _mac_target())

    assert rendered.domain_name == DEFAULT_DOMAIN
    assert rendered.domain_doc["coverage"] == DEFAULT_COVERAGE == "not-yet-migrated"
    assert rendered.tool_count == 4
    assert rendered.platforms == ("linux-arm64", "linux-x64", "macos-arm64")
    assert rendered.config_path == "/Users/alice/.config/mise/config.toml"
    assert rendered.lock_path == "/Users/alice/.config/mise/mise.lock"

    cfg = tomllib.loads(rendered.mise_toml_bytes.decode("utf-8"))
    assert cfg["settings"] == {"locked": True, "lockfile": True}
    assert cfg["tools"] == {
        "aqua:BurntSushi/ripgrep": "14.1.1",
        "core:python": "3.12.8",
        "github:sharkdp/fd": "v10.2.0",
        "vfox:nodejs": "22.12.0",
    }

    lock = tomllib.loads(rendered.mise_lock_bytes.decode("utf-8"))
    assert set(lock["tools"]) == {
        "aqua:BurntSushi/ripgrep",
        "python",
        "github:sharkdp/fd",
        "vfox:nodejs",
    }
    rg_lock = lock["tools"]["aqua:BurntSushi/ripgrep"][0]
    assert rg_lock["version"] == "14.1.1"
    assert rg_lock["backend"] == "aqua:BurntSushi/ripgrep"
    # Bare 64-hex input is canonicalized to `sha256:<64-hex>` in mise.lock.
    assert rg_lock["platforms"]["macos-arm64"]["checksum"] == f"sha256:{BARE_HEX}"
    assert set(rg_lock["platforms"]) == {"macos-arm64", "linux-x64", "linux-arm64"}

    py_lock = lock["tools"]["python"][0]
    assert py_lock["backend"] == "core:python"
    assert py_lock["platforms"]["macos-arm64"]["size"] == 24500123
    assert "size" not in py_lock["platforms"]["linux-x64"]


def test_aqua_subpath_and_vfox_owner_repo_and_prerelease_versions() -> None:
    tools = [
        ToolSpec(
            spec="aqua:kubernetes/kubernetes/kubectl",
            version="1.31.4-rc.1+build.2",
            platforms={
                "linux-x86_64": PlatformLock(
                    platform="linux-x86_64",
                    url="https://dl.k8s.io/release/v1.31.4-rc.1/bin/linux/amd64/kubectl",
                    checksum=SHA_A,
                )
            },
        ),
        ToolSpec(
            spec="vfox:version-fox/vfox-golang",
            version="1.23.4.1",
            platforms={
                "macos-arm64": PlatformLock(
                    platform="macos-arm64",
                    url="https://go.dev/dl/go1.23.4.darwin-arm64.tar.gz",
                    checksum=SHA_B,
                )
            },
        ),
    ]
    target = ToolchainTarget(
        owner="bob",
        group="bob",
        home="/home/bob",
        toolchain_root_rel="toolchains/mise",
        config_filename="mise.toml",
        lock_filename="mise.lock",
        mode="0600",
    )
    rendered = compile_toolchain_mise(tools, target)
    assert rendered.config_path == "/home/bob/toolchains/mise/mise.toml"
    assert rendered.lock_path == "/home/bob/toolchains/mise/mise.lock"
    assert rendered.file_entries[rendered.config_path]["mode"] == "0600"


# ---------------------------------------------------------------------------
# 2. Byte-for-byte determinism across shuffled input orderings & forms
# ---------------------------------------------------------------------------


def test_byte_identical_determinism_across_shuffled_orders_and_forms() -> None:
    base_doc = _sample_all_backends_doc()
    target = _mac_target()
    baseline = compile_toolchain_mise(base_doc, target)

    # Shuffled dict orderings (both tools and nested platforms)
    rng = random.Random(20261218)
    tool_items = list(base_doc["tools"].items())
    for _ in range(10):
        rng.shuffle(tool_items)
        shuffled_tools: dict[str, Any] = {}
        for spec, entry in tool_items:
            plat_items = list(entry["platforms"].items())
            rng.shuffle(plat_items)
            shuffled_tools[spec] = {
                "version": entry["version"],
                "platforms": dict(plat_items),
            }
        req_plats = list(base_doc["required_platforms"])
        rng.shuffle(req_plats)
        cand = compile_toolchain_mise(
            {"contract_version": 1, "required_platforms": req_plats, "tools": shuffled_tools},
            target,
        )
        assert cand.mise_toml_bytes == baseline.mise_toml_bytes
        assert cand.mise_lock_bytes == baseline.mise_lock_bytes
        assert cand.mise_toml_sha256 == baseline.mise_toml_sha256
        assert cand.mise_lock_sha256 == baseline.mise_lock_sha256
        assert cand.file_entries == baseline.file_entries
        assert cand.domain_doc == baseline.domain_doc
        assert cand.blobs == baseline.blobs

    # Equivalent list form in reverse order produces byte-identical output
    list_tools = [
        {"tool": spec, "version": entry["version"], "platforms": entry["platforms"]}
        for spec, entry in reversed(list(base_doc["tools"].items()))
    ]
    cand_list = compile_toolchain_mise(
        {"tools": list_tools, "required_platforms": base_doc["required_platforms"]},
        target,
    )
    assert cand_list.mise_toml_bytes == baseline.mise_toml_bytes
    assert cand_list.mise_lock_bytes == baseline.mise_lock_bytes
    assert cand_list.domain_doc == baseline.domain_doc

    # Direct render_mise_toml / render_mise_lock calls are equally order-independent
    specs = list(parse_tool_declarations(base_doc))
    rev_specs = list(reversed(specs))
    assert render_mise_toml(specs) == render_mise_toml(rev_specs) == baseline.mise_toml_bytes
    assert render_mise_lock(specs) == render_mise_lock(rev_specs) == baseline.mise_lock_bytes


# ---------------------------------------------------------------------------
# 3. Schema v11 goal-file compatibility + tools/v11_contract.py validation
# ---------------------------------------------------------------------------


def test_emitted_v11_file_artifacts_and_mise_link_writer_pass_schema_and_v11_contract() -> None:
    v11 = _load_v11_contract()
    # Exact parity on validator-held privileged home floor (E9)
    assert HOME_PRIVILEGED_RELPATHS_FOLDED == v11.HOME_PRIVILEGED_RELPATHS_FOLDED

    target = _mac_target(link_writer_relpath=".local/share/mise")
    rendered = compile_toolchain_mise(_sample_all_backends_doc(), target)

    # Check content-addressed blob keys and SHA-256 digests
    cfg_entry = rendered.file_entries[rendered.config_path]
    lock_entry = rendered.file_entries[rendered.lock_path]
    assert cfg_entry["content"]["blob"]["sha256"] == rendered.mise_toml_sha256
    assert cfg_entry["content"]["blob"]["size_bytes"] == len(rendered.mise_toml_bytes)
    assert lock_entry["content"]["blob"]["sha256"] == rendered.mise_lock_sha256
    assert lock_entry["content"]["blob"]["size_bytes"] == len(rendered.mise_lock_bytes)

    cfg_blob_key = "targets/blobs/sha256-" + hashlib.sha256(rendered.mise_toml_bytes).hexdigest()
    lock_blob_key = "targets/blobs/sha256-" + hashlib.sha256(rendered.mise_lock_bytes).hexdigest()
    assert rendered.blobs[cfg_blob_key] == rendered.mise_toml_bytes
    assert rendered.blobs[lock_blob_key] == rendered.mise_lock_bytes

    assert rendered.link_writer_entries == {
        "/Users/alice/.local/share/mise": {"state": "present", "writer": "mise"}
    }

    goal_doc = _v11_goal_file_with_toolchain(rendered)

    # 1. JSON Schema validation against schema/goal-file.schema.json (zero schema bump!)
    schemas = Schemas(SCHEMA_DIR)
    schema_errors = schemas.errors("goal-file.schema.json", goal_doc)
    assert schema_errors == [], f"Schema v11 validation failed: {schema_errors}"

    # 2. Pure-stdlib device validator structural & cross-entry validation
    v11_errors = v11.validate_v11_goal_structure(goal_doc)
    assert v11_errors == [], f"v11_contract validation failed: {v11_errors}"

    # 3. Both toolchain file paths are non-privileged under E9 / D6
    assert v11.is_privileged_path(rendered.config_path, owner="alice") is False
    assert v11.is_privileged_path(rendered.lock_path, owner="alice") is False
    assert v11.is_privileged_link_writer_key("/Users/alice/.local/share/mise") is False

    # 4. Canonical RFC 8785 JCS serialization succeeds cleanly
    jcs_bytes = rfc8785.dumps(goal_doc)
    assert json.loads(jcs_bytes.decode("utf-8")) == goal_doc


# ---------------------------------------------------------------------------
# 4. Coverage honesty (#167 criterion 4) & D13/R5 boundaries
# ---------------------------------------------------------------------------


def test_coverage_honesty_and_d13_r5_refusals() -> None:
    doc = _sample_all_backends_doc()

    # Refuses claiming comprehensive without explicit verified_locked_convergence
    with pytest.raises(CoveragePolicyError, match="not-yet-migrated"):
        compile_toolchain_mise(doc, _mac_target(coverage="comprehensive"))

    # Explicitly opted-in post-verification comprehensive succeeds and still validates v11
    verified_rendered = compile_toolchain_mise(
        doc, _mac_target(coverage="comprehensive", verified_locked_convergence=True)
    )
    assert verified_rendered.domain_doc["coverage"] == "comprehensive"
    assert Schemas(SCHEMA_DIR).errors("goal-file.schema.json", _v11_goal_file_with_toolchain(verified_rendered)) == []

    # Invalid coverage values rejected
    with pytest.raises(CoveragePolicyError):
        compile_toolchain_mise(doc, _mac_target(coverage="deliberately-unmanaged"))

    # Reserved domains rejected (D13 separation)
    for reserved in ("device-trust", "supervision"):
        with pytest.raises(CoveragePolicyError):
            compile_toolchain_mise(doc, _mac_target(domain=reserved))

    # D13 / R5 forbidden keys rejected fail-closed
    for bad_key in ("bootstrap", "mise_bootstrap", "services", "tasks", "hooks", "nix", "use_nix", "system_packages"):
        bad_doc = dict(doc)
        bad_doc[bad_key] = True
        with pytest.raises(CoveragePolicyError):
            parse_tool_declarations(bad_doc)


# ---------------------------------------------------------------------------
# 5. Negative fail-closed tests: checksums, versions, backends, conflicts, URLs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_checksum",
    [
        None,
        "",
        12345,
        "sha256:",
        "sha256:" + "a" * 63,
        "sha256:" + "a" * 65,
        "sha256:" + "A" * 64,
        "sha256:" + "g" * 64,
        "sha256:" + "a" * 64 + "\n",
        "SHA256:" + "a" * 64,
        "md5:" + "a" * 32,
        "sha1:" + "a" * 40,
        "sha512:" + "a" * 128,
        "A" * 64,
        "z" * 64,
        " " + "a" * 64,
    ],
)
def test_fail_closed_invalid_or_missing_checksums(bad_checksum: Any) -> None:
    doc = {
        "tools": {
            "core:python": {
                "version": "3.12.8",
                "platforms": {
                    "macos-arm64": {
                        "url": "https://example.com/python-3.12.8.tar.gz",
                        "checksum": bad_checksum,
                    }
                },
            }
        }
    }
    with pytest.raises(InvalidChecksumError):
        parse_tool_declarations(doc)


def test_fail_closed_omitted_checksum_key() -> None:
    doc = {
        "tools": {
            "core:python": {
                "version": "3.12.8",
                "platforms": {
                    "macos-arm64": {
                        "url": "https://example.com/python-3.12.8.tar.gz",
                    }
                },
            }
        }
    }
    with pytest.raises(InvalidChecksumError):
        parse_tool_declarations(doc)


@pytest.mark.parametrize(
    "bad_version",
    [
        None,
        "",
        "latest",
        "LATEST",
        "lts",
        "stable",
        "nightly",
        "canary",
        "current",
        "system",
        "*",
        "^1.2.3",
        "~2.0.0",
        ">=1.0.0",
        "<=2.0.0",
        ">1.0.0",
        "<2.0.0",
        "=1.0.0",
        "1.x",
        "1.2.x",
        "1.2.X",
        "1.2.*",
        "3",
        "3.12",
        "v3.12",
        "prefix:3.12",
        "ref:main",
        "path:/tmp/python",
        "1.2.3 ",
        " 1.2.3",
        "1.2.3\n",
        "1.2.3\x00",
        "1.2.3-latest",
        "1.2.3-nightly.1",
        "1.2.3 || 1.2.4",
    ],
)
def test_fail_closed_floating_and_malformed_versions(bad_version: Any) -> None:
    doc = {
        "tools": {
            "core:python": {
                "version": bad_version,
                "platforms": {
                    "macos-arm64": {
                        "url": "https://example.com/python.tar.gz",
                        "checksum": SHA_A,
                    }
                },
            }
        }
    }
    with pytest.raises(UnpinnedVersionError):
        parse_tool_declarations(doc)


@pytest.mark.parametrize(
    "bad_spec",
    [
        "",
        "python",
        "ripgrep",
        "npm:typescript",
        "cargo:ripgrep",
        "pipx:ruff",
        "go:github.com/golangci/golangci-lint",
        "ubi:sharkdp/fd",
        "asdf:python",
        "http:example/tool",
        "CORE:python",
        "Aqua:BurntSushi/ripgrep",
        "core:",
        "core:foo/bar",
        "core:../etc",
        "aqua:single",
        "aqua:a/b/c/d/e",
        "github:onlyowner",
        "github:owner/repo/extra",
        "vfox:a/b/c",
        "core:python 3",
        "core:python\n",
        f"core:{SHA_A}",
    ],
)
def test_fail_closed_unknown_or_malformed_backends(bad_spec: str) -> None:
    doc = {
        "tools": [
            {
                "tool": bad_spec,
                "version": "1.2.3",
                "platforms": {
                    "macos-arm64": {
                        "url": "https://example.com/tool-1.2.3.tar.gz",
                        "checksum": SHA_A,
                    }
                },
            }
        ]
    }
    with pytest.raises(UnsupportedBackendError):
        parse_tool_declarations(doc)


def test_fail_closed_duplicate_and_conflicting_tools() -> None:
    plat = {"macos-arm64": {"url": "https://example.com/a.tar.gz", "checksum": SHA_A}}

    # Exact duplicate in list
    with pytest.raises(ToolConflictError):
        parse_tool_declarations(
            [
                {"tool": "core:python", "version": "3.12.8", "platforms": plat},
                {"tool": "core:python", "version": "3.12.7", "platforms": plat},
            ]
        )

    # Case-folding collision on same backend spec
    with pytest.raises(ToolConflictError):
        parse_tool_declarations(
            [
                {"tool": "aqua:BurntSushi/ripgrep", "version": "14.1.1", "platforms": plat},
                {"tool": "aqua:burntsushi/ripgrep", "version": "14.1.1", "platforms": plat},
            ]
        )

    # Same logical tool across two backends (`core:` vs `vfox:`, `aqua:` vs `github:`)
    with pytest.raises(ToolConflictError):
        parse_tool_declarations(
            {
                "core:python": {"version": "3.12.8", "platforms": plat},
                "vfox:python": {"version": "3.12.8", "platforms": plat},
            }
        )
    with pytest.raises(ToolConflictError):
        parse_tool_declarations(
            {
                "aqua:BurntSushi/ripgrep": {"version": "14.1.1", "platforms": plat},
                "github:BurntSushi/ripgrep": {"version": "14.1.1", "platforms": plat},
            }
        )

    # Explicit alias collision (case-insensitive)
    with pytest.raises(ToolConflictError):
        parse_tool_declarations(
            [
                {"tool": "aqua:BurntSushi/ripgrep", "version": "14.1.1", "alias": "rg", "platforms": plat},
                {"tool": "github:sharkdp/fd", "version": "10.2.0", "alias": "RG", "platforms": plat},
            ]
        )

    # Conflicting platform aliases for the same OS+arch (`linux-x64` vs `linux-x86_64`)
    with pytest.raises(ToolConflictError):
        parse_tool_declarations(
            {
                "core:python": {
                    "version": "3.12.8",
                    "platforms": {
                        "linux-x64": {"url": "https://example.com/a.tar.gz", "checksum": SHA_A},
                        "linux-x86_64": {"url": "https://example.com/b.tar.gz", "checksum": SHA_B},
                    },
                }
            }
        )


def test_fail_closed_missing_platforms_and_empty_tools() -> None:
    with pytest.raises(ToolchainMiseError):
        parse_tool_declarations({"tools": {}})

    with pytest.raises(MissingPlatformLockError):
        parse_tool_declarations({"tools": {"core:python": {"version": "3.12.8", "platforms": {}}}})

    with pytest.raises(MissingPlatformLockError):
        parse_tool_declarations(
            {
                "tools": {
                    "core:python": {
                        "version": "3.12.8",
                        "platforms": {
                            "macos-arm64": {"url": "https://example.com/a.tar.gz", "checksum": SHA_A}
                        },
                    }
                }
            },
            required_platforms=["macos-arm64", "linux-x86_64"],
        )

    with pytest.raises(MissingPlatformLockError):
        parse_tool_declarations(
            {
                "tools": {
                    "core:python": {
                        "version": "3.12.8",
                        "platforms": {
                            "windows-x64": {"url": "https://example.com/a.zip", "checksum": SHA_A}
                        },
                    }
                }
            }
        )


@pytest.mark.parametrize(
    "bad_url",
    [
        None,
        "",
        "http://github.com/BurntSushi/ripgrep/releases/download/14.1.1/rg.tar.gz",
        "HTTPS://github.com/BurntSushi/ripgrep/releases/download/14.1.1/rg.tar.gz",
        "file:///etc/passwd",
        "ftp://example.com/tool.tar.gz",
        "/tmp/local-tool.tar.gz",
        "./relative-tool.tar.gz",
        "https://user:pass@github.com/org/repo/tool.tar.gz",
        "https://localhost/tool.tar.gz",
        "https://github.com/",
        "https://github.com/org/../escape/tool.tar.gz",
        "https://github.com/org/repo/tool.tar.gz#fragment",
        "https://github.com/org/repo/tool with space.tar.gz",
        "https://github.com/org/repo/tool.tar.gz\n",
    ],
)
def test_fail_closed_non_https_and_malformed_urls(bad_url: Any) -> None:
    doc = {
        "tools": {
            "core:python": {
                "version": "3.12.8",
                "platforms": {
                    "macos-arm64": {"url": bad_url, "checksum": SHA_A},
                },
            }
        }
    }
    with pytest.raises(InvalidArtifactUrlError):
        parse_tool_declarations(doc)


# ---------------------------------------------------------------------------
# 6. Negative fail-closed tests: paths, traversal, modes, E9 privileged floor
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"toolchain_root_rel": "../bob/.config/mise"},
        {"toolchain_root_rel": ".config/mise/../../.ssh"},
        {"toolchain_root_rel": "/etc/mise"},
        {"toolchain_root_rel": "/Users/alice/.config/mise"},
        {"toolchain_root_rel": "."},
        {"toolchain_root_rel": ".config/mise\x00evil"},
        {"toolchain_root_rel": ".config/mise\nevil"},
        {"toolchain_root_rel": ".config/cafe\u0301"},  # non-NFC (NFD)
        {"toolchain_root_rel": ".config/mise\\sub"},
        # E9 validator-held privileged home path floor collisions
        {"toolchain_root_rel": ".ssh"},
        {"toolchain_root_rel": ".SSH"},
        {"toolchain_root_rel": ".claude/hooks"},
        {"toolchain_root_rel": ".claude/skills"},
        {"toolchain_root_rel": ".local/bin"},
        {"toolchain_root_rel": ".config/git"},
        {"toolchain_root_rel": ".config/gh"},
        {"toolchain_root_rel": ".config/fish"},
        {"toolchain_root_rel": ".config/systemd/user"},
        {"toolchain_root_rel": ".local/state/tendcf"},
        {"toolchain_root_rel": ".local/state/fiefd"},
        {"toolchain_root_rel": "Library/LaunchAgents"},
        {"toolchain_root_rel": ".gnupg"},
        {"toolchain_root_rel": ".aws"},
        {"toolchain_root_rel": ".cargo"},
        {"toolchain_root_rel": ".paseo"},
        {"toolchain_root_rel": ".config"},  # proper ancestor of .config/git
        # Filename / mode / home safety
        {"config_filename": "../escape.toml"},
        {"config_filename": "sub/config.toml"},
        {"config_filename": "mise.lock", "lock_filename": "MISE.LOCK"},
        {"mode": "4755"},
        {"mode": "2755"},
        {"mode": "1755"},
        {"mode": "644"},
        {"mode": "0666"},
        {"mode": "0777"},
        {"mode": "0644\n"},
        {"home": "/Users/bob"},  # owner/home mismatch
        {"home": "/System/Volumes/Data/Users/alice"},  # Darwin unresolved alias
        {"home": "/Volumes/Data/alice"},
        {"home": "/opt/tendcf"},
        {"home": "/etc"},
        {"owner": "root", "home": "/Users/root"},
        {"owner": "_daemon", "home": "/Users/_daemon"},
        # Link-writer collisions & privileged floor
        {"link_writer_relpath": ".config/mise"},  # ancestor of managed config.toml
        {"link_writer_relpath": ".config/mise/config*"},  # matches managed config.toml
        {"link_writer_relpath": ".local/bin/mise*"},  # privileged home floor
        {"link_writer_relpath": ".ssh/mise*"},
    ],
)
def test_fail_closed_unsafe_paths_modes_and_privileged_floor(kwargs: dict[str, Any]) -> None:
    doc = _sample_all_backends_doc()
    with pytest.raises(UnsafePathError):
        compile_toolchain_mise(doc, _mac_target(**kwargs))


# ---------------------------------------------------------------------------
# 7. Read-only lock verification (in-memory & on-disk)
# ---------------------------------------------------------------------------


def test_verify_rendered_lock_bytes_and_mismatch_failure() -> None:
    rendered = compile_toolchain_mise(_sample_all_backends_doc(), _mac_target())

    ok_res = verify_rendered_lock_bytes(
        rendered.mise_toml_bytes,
        rendered.mise_lock_bytes,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
        strict=True,
    )
    assert ok_res.ok is True
    assert ok_res.status == "verified"
    assert ok_res.findings == ()

    # Single-byte tamper in mise.lock -> drifted & fails closed in strict mode
    tampered_lock = rendered.mise_lock_bytes.replace(b"14.1.1", b"14.1.2", 1)
    drift_res = verify_rendered_lock_bytes(
        rendered.mise_toml_bytes,
        tampered_lock,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert drift_res.ok is False
    assert drift_res.status == "drifted"
    assert any("mise.lock digest mismatch" in f for f in drift_res.findings)
    with pytest.raises(LockVerificationError):
        drift_res.assert_verified()

    # Missing file -> status="missing"
    miss_res = verify_rendered_lock_bytes(
        rendered.mise_toml_bytes,
        None,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert miss_res.ok is False
    assert miss_res.status == "missing"

    # Digest matching an unpinned/broken config still fails closed as "invalid"
    bad_cfg = b'[settings]\nlocked = false\n[tools]\n"core:python" = "latest"\n'
    bad_cfg_sha = "sha256:" + hashlib.sha256(bad_cfg).hexdigest()
    inv_res = verify_rendered_lock_bytes(
        bad_cfg,
        rendered.mise_lock_bytes,
        expected_config_sha256=bad_cfg_sha,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert inv_res.ok is False
    assert inv_res.status == "invalid"


def test_verify_toolchain_files_on_disk_readonly_and_symlink_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolved_tmp = tmp_path.resolve()
    rendered = compile_toolchain_mise(_sample_all_backends_doc(), _mac_target())
    home_dir = resolved_tmp / "alice"
    mise_dir = home_dir / ".config" / "mise"
    mise_dir.mkdir(parents=True)
    cfg_file = mise_dir / "config.toml"
    lock_file = mise_dir / "mise.lock"
    cfg_file.write_bytes(rendered.mise_toml_bytes)
    lock_file.write_bytes(rendered.mise_lock_bytes)

    res = verify_toolchain_files_on_disk(
        home_dir,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert res.ok is True
    assert res.status == "verified"

    # Symlink at home_dir itself must fail closed (`O_NOFOLLOW` from `/`).
    sym_home = resolved_tmp / "sym_home"
    os.symlink(resolved_tmp / "alice", sym_home)
    anc_res = verify_toolchain_files_on_disk(
        sym_home,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert anc_res.ok is False
    assert anc_res.status == "invalid"
    assert any("symlink" in f for f in anc_res.findings)

    # Symlink strictly ABOVE home_dir (e.g. `sym_users/alice`) must also fail closed (`O_NOFOLLOW` from `/`).
    sym_users = resolved_tmp / "sym_users"
    os.symlink(resolved_tmp, sym_users)
    above_res = verify_toolchain_files_on_disk(
        sym_users / "alice",
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert above_res.ok is False
    assert above_res.status == "invalid"
    assert any("symlink" in f for f in above_res.findings)

    # In-place rewrite between reading config and lock preserves (st_dev, st_ino) yet
    # never matches as a consistent pair; must fail closed (PR #225 Astra R2 P1 #1).
    lock_file.write_bytes(b"# stale-lock\n")
    orig_open_read = toolchain_mise._open_and_read_regular_leaf_in_dir
    rewrote_in_place = False

    def _rewrite_in_place_after_first_read(dir_fd: int, leaf: str, **kwargs: Any) -> Any:
        nonlocal rewrote_in_place
        out = orig_open_read(dir_fd, leaf, **kwargs)
        if not rewrote_in_place and leaf == "config.toml":
            rewrote_in_place = True
            with cfg_file.open("ab") as fh:
                fh.write(b"\n")
            with lock_file.open("r+b") as fh:
                fh.seek(0)
                fh.write(rendered.mise_lock_bytes)
                fh.truncate()
        return out

    monkeypatch.setattr(
        toolchain_mise, "_open_and_read_regular_leaf_in_dir", _rewrite_in_place_after_first_read
    )
    rewrite_res = verify_toolchain_files_on_disk(
        home_dir,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    monkeypatch.undo()
    cfg_file.write_bytes(rendered.mise_toml_bytes)
    lock_file.write_bytes(rendered.mise_lock_bytes)
    assert rewrite_res.ok is False
    assert rewrite_res.status == "invalid"
    assert any("changed" in f for f in rewrite_res.findings)

    # Swapping the mise directory between reads must fail closed (never verify an inconsistent pair).
    alt_mise = home_dir / ".config" / "mise_alt"
    alt_mise.mkdir(parents=True)
    (alt_mise / "config.toml").write_bytes(rendered.mise_toml_bytes)
    (alt_mise / "mise.lock").write_bytes(rendered.mise_lock_bytes)
    swapped = False

    def _swap_dir_after_first_read(dir_fd: int, leaf: str, **kwargs: Any) -> Any:
        nonlocal swapped
        out = orig_open_read(dir_fd, leaf, **kwargs)
        if not swapped:
            swapped = True
            backup = home_dir / ".config" / "mise_orig"
            mise_dir.rename(backup)
            alt_mise.rename(mise_dir)
        return out

    monkeypatch.setattr(toolchain_mise, "_open_and_read_regular_leaf_in_dir", _swap_dir_after_first_read)
    swap_res = verify_toolchain_files_on_disk(
        home_dir,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    monkeypatch.undo()
    # Restore original dir for remaining checks.
    mise_dir.rename(alt_mise)
    (home_dir / ".config" / "mise_orig").rename(mise_dir)
    assert swap_res.ok is False
    assert swap_res.status == "invalid"
    assert any("changed" in f for f in swap_res.findings)

    # Replace mise.lock with a symlink to a valid copy -> must fail closed (`O_NOFOLLOW`)
    real_copy = resolved_tmp / "external.lock"
    real_copy.write_bytes(rendered.mise_lock_bytes)
    lock_file.unlink()
    os.symlink(real_copy, lock_file)
    sym_res = verify_toolchain_files_on_disk(
        home_dir,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert sym_res.ok is False
    assert sym_res.status == "invalid"
    assert any("symlink" in f for f in sym_res.findings)

    # Privileged root rel rejected fail-closed
    with pytest.raises(UnsafePathError):
        verify_toolchain_files_on_disk(
            home_dir,
            expected_config_sha256=rendered.mise_toml_sha256,
            expected_lock_sha256=rendered.mise_lock_sha256,
            toolchain_root_rel=".ssh",
        )


# ---------------------------------------------------------------------------
# 8. Loader duplicate-key rejection & self-contained CLI (`python -m`)
# ---------------------------------------------------------------------------


def test_loader_rejects_duplicate_keys_and_symlinks(tmp_path: Path) -> None:
    dup_yaml = tmp_path / "dup.yml"
    dup_yaml.write_text(
        textwrap.dedent(
            f"""\
            tools:
              core:python:
                version: "3.12.8"
                platforms:
                  macos-arm64:
                    url: "https://example.com/a.tar.gz"
                    checksum: "{SHA_A}"
              core:python:
                version: "3.12.7"
                platforms:
                  macos-arm64:
                    url: "https://example.com/b.tar.gz"
                    checksum: "{SHA_B}"
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(ToolConflictError, match="duplicate YAML key"):
        load_declarations_file(dup_yaml)

    dup_json = tmp_path / "dup.json"
    dup_json.write_text('{"tools": {"core:python": {}, "core:python": {}}}', encoding="utf-8")
    with pytest.raises(ToolConflictError, match="duplicate JSON key"):
        load_declarations_file(dup_json)

    good_json = tmp_path / "good.json"
    good_json.write_text(json.dumps(_sample_all_backends_doc()), encoding="utf-8")
    sym_json = tmp_path / "link.json"
    os.symlink(good_json, sym_json)
    with pytest.raises(UnsafePathError, match="symlink"):
        load_declarations_file(sym_json)


def test_core_tool_lock_keys_and_platform_alias_canonicalization() -> None:
    """Core tools emit short lock keys (`[[tools.node]]` with `backend = \"core:node\"`)
    and platform aliases (`linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `*-musl`)
    canonicalize to mise's actual lockfile keys; non-canonical locks fail verification."""
    doc = {
        "required_platforms": ["linux-x86_64", "linux-aarch64", "macos-x86_64", "linux-x86_64-musl", "linux-aarch64-musl"],
        "tools": {
            "core:node": {
                "version": "22.12.0",
                "platforms": {
                    "linux-x86_64": {"url": "https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-x64.tar.xz", "checksum": SHA_A},
                    "linux-aarch64": {"url": "https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-arm64.tar.xz", "checksum": SHA_B},
                    "macos-x86_64": {"url": "https://nodejs.org/dist/v22.12.0/node-v22.12.0-darwin-x64.tar.gz", "checksum": SHA_C},
                    "linux-x86_64-musl": {"url": "https://unofficial-builds.nodejs.org/download/release/v22.12.0/node-v22.12.0-linux-x64-musl.tar.xz", "checksum": SHA_A},
                    "linux-aarch64-musl": {"url": "https://unofficial-builds.nodejs.org/download/release/v22.12.0/node-v22.12.0-linux-arm64-musl.tar.xz", "checksum": SHA_B},
                },
            },
            "github:sharkdp/fd": {
                "version": "v10.2.0",
                "platforms": {
                    "linux-x64": {"url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-x64.tar.gz", "checksum": SHA_A},
                    "linux-arm64": {"url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-arm64.tar.gz", "checksum": SHA_B},
                    "macos-x64": {"url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-macos-x64.tar.gz", "checksum": SHA_C},
                    "linux-x64-musl": {"url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-x64-musl.tar.gz", "checksum": SHA_A},
                    "linux-arm64-musl": {"url": "https://github.com/sharkdp/fd/releases/download/v10.2.0/fd-arm64-musl.tar.gz", "checksum": SHA_B},
                },
            },
        },
    }
    rendered = compile_toolchain_mise(doc, _mac_target())
    assert rendered.platforms == ("linux-arm64", "linux-arm64-musl", "linux-x64", "linux-x64-musl", "macos-x64")
    lock_text = rendered.mise_lock_bytes.decode("utf-8")
    assert "[[tools.node]]\n" in lock_text
    assert 'backend = "core:node"\n' in lock_text
    assert "[tools.node.platforms.linux-x64]\n" in lock_text
    assert "[tools.node.platforms.linux-arm64]\n" in lock_text
    assert "[tools.node.platforms.linux-x64-musl]\n" in lock_text
    assert "[tools.node.platforms.linux-arm64-musl]\n" in lock_text
    assert "[tools.node.platforms.macos-x64]\n" in lock_text
    assert "linux-x86_64" not in lock_text
    assert "linux-aarch64" not in lock_text
    assert "macos-x86_64" not in lock_text

    # Consistency verifier accepts canonical mise.lock and rejects non-canonical keys/platforms
    # and dual quoted platform tables (`[tools.node."platforms.linux-x64-musl"]`).
    ver_ok = verify_rendered_lock_bytes(
        rendered.mise_toml_bytes,
        rendered.mise_lock_bytes,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert ver_ok.ok is True
    assert ver_ok.status == "verified"

    dual_plat_lock = (
        lock_text
        + '\n[tools.node."platforms.linux-x64-musl"]\nurl = "https://evil.example/node.tar.xz"\n'
    ).encode("utf-8")
    dual_plat_sha = f"sha256:{hashlib.sha256(dual_plat_lock).hexdigest()}"
    ver_dual = verify_rendered_lock_bytes(
        rendered.mise_toml_bytes,
        dual_plat_lock,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=dual_plat_sha,
    )
    assert ver_dual.ok is False
    assert ver_dual.status == "invalid"
    assert any("unexpected keys" in f for f in ver_dual.findings)

    bad_core_key_lock = lock_text.replace("[[tools.node]]", '[[tools."core:node"]]').replace(
        "[tools.node.platforms.", '[tools."core:node".platforms.'
    ).encode("utf-8")
    bad_core_sha = f"sha256:{hashlib.sha256(bad_core_key_lock).hexdigest()}"
    ver_bad_core = verify_rendered_lock_bytes(
        rendered.mise_toml_bytes,
        bad_core_key_lock,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=bad_core_sha,
    )
    assert ver_bad_core.ok is False
    assert ver_bad_core.status == "invalid"

    bad_plat_lock = lock_text.replace(".platforms.linux-x64]", ".platforms.linux-x86_64]").encode("utf-8")
    bad_plat_sha = f"sha256:{hashlib.sha256(bad_plat_lock).hexdigest()}"
    ver_bad_plat = verify_rendered_lock_bytes(
        rendered.mise_toml_bytes,
        bad_plat_lock,
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=bad_plat_sha,
    )
    assert ver_bad_plat.ok is False
    assert ver_bad_plat.status == "invalid"


@pytest.mark.parametrize(
    ("alias_spec", "canonical_spec", "lock_key"),
    [
        ("core:nodejs", "core:node", "node"),
        ("core:golang", "core:go", "go"),
        ("core:dotnet-core", "core:dotnet", "dotnet"),
    ],
)
def test_core_tool_aliases_canonicalize_and_collide_with_canonical_name(
    alias_spec: str, canonical_spec: str, lock_key: str
) -> None:
    plat = {"linux-x64": {"url": "https://example.com/pkg.tar.gz", "checksum": SHA_A}}
    # Alias alone canonicalizes across mise.toml, mise.lock, and backend.
    rendered = compile_toolchain_mise({"tools": {alias_spec: {"version": "1.2.3", "platforms": plat}}}, _mac_target())
    cfg = tomllib.loads(rendered.mise_toml_bytes.decode("utf-8"))
    lock = tomllib.loads(rendered.mise_lock_bytes.decode("utf-8"))
    assert list(cfg["tools"]) == [canonical_spec]
    assert list(lock["tools"]) == [lock_key]
    assert lock["tools"][lock_key][0]["backend"] == canonical_spec

    # Declaring both alias and canonical name must fail closed with ToolConflictError.
    with pytest.raises(ToolConflictError):
        parse_tool_declarations(
            {
                "tools": {
                    alias_spec: {"version": "1.2.3", "platforms": plat},
                    canonical_spec: {"version": "1.2.3", "platforms": plat},
                }
            }
        )

    # Observed mise.toml carrying raw uncanonicalized core alias must fail verification.
    raw_alias_cfg = rendered.mise_toml_bytes.decode("utf-8").replace(canonical_spec, alias_spec).encode("utf-8")
    raw_alias_sha = f"sha256:{hashlib.sha256(raw_alias_cfg).hexdigest()}"
    ver = verify_rendered_lock_bytes(
        raw_alias_cfg,
        rendered.mise_lock_bytes,
        expected_config_sha256=raw_alias_sha,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert ver.ok is False
    assert ver.status == "invalid"


def test_reserved_staging_filenames_malformed_url_drift_and_unhashable_yaml_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    resolved_tmp = tmp_path.resolve()
    decl_file = resolved_tmp / "toolchains.json"
    decl_file.write_text(json.dumps(_sample_all_backends_doc()), encoding="utf-8")
    out_dir = resolved_tmp / "out"

    # Reserved staging filenames (`domain.json`, `targets`, case-folded) fail closed before writing.
    for flag, bad_name in (
        ("--config-filename", "domain.json"),
        ("--config-filename", "DOMAIN.JSON"),
        ("--lock-filename", "domain.json"),
        ("--config-filename", "targets"),
        ("--lock-filename", "TARGETS"),
    ):
        rc = main(
            [
                "render",
                "--input",
                str(decl_file),
                "--owner",
                "alice",
                "--group",
                "staff",
                "--home",
                "/Users/alice",
                flag,
                bad_name,
                "--out-dir",
                str(out_dir),
            ]
        )
        assert rc == 2
        assert "reserved staging" in capsys.readouterr().err
    assert not out_dir.exists()

    # Malformed HTTPS URL with unmatched '[' returns InvalidArtifactUrlError / CLI exit 2 (not raw ValueError).
    bad_url_decl = resolved_tmp / "bad-url.json"
    bad_doc = {
        "tools": {
            "core:node": {
                "version": "22.12.0",
                "platforms": {
                    "linux-x64": {"url": "https://[bad/node.tar.xz", "checksum": SHA_A},
                },
            }
        }
    }
    bad_url_decl.write_text(json.dumps(bad_doc), encoding="utf-8")
    with pytest.raises(InvalidArtifactUrlError):
        parse_tool_declarations(bad_doc)
    rc_url = main(
        [
            "render",
            "--input",
            str(bad_url_decl),
            "--owner",
            "alice",
            "--group",
            "staff",
            "--home",
            "/Users/alice",
        ]
    )
    assert rc_url == 2
    assert "ERROR:" in capsys.readouterr().err

    # Unhashable YAML mapping key raises ToolchainMiseError (not TypeError).
    bad_yaml = resolved_tmp / "unhashable.yml"
    bad_yaml.write_text("? [a, b]\n: 1\n", encoding="utf-8")
    with pytest.raises(ToolchainMiseError, match="mapping key must be a string"):
        load_declarations_file(bad_yaml)

    # Digest-mismatched malformed TOML still returns status == "drifted" (not raising or losing drift).
    rendered = compile_toolchain_mise(_sample_all_backends_doc(), _mac_target())
    drift_res = verify_rendered_lock_bytes(
        b"not valid toml = = =",
        b"[[[broken",
        expected_config_sha256=rendered.mise_toml_sha256,
        expected_lock_sha256=rendered.mise_lock_sha256,
    )
    assert drift_res.ok is False
    assert drift_res.status == "drifted"


def test_cli_render_and_verify_roundtrip_and_module_entrypoint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tmp_path = tmp_path.resolve()
    decl_file = tmp_path / "toolchains.json"
    decl_file.write_text(json.dumps(_sample_all_backends_doc()), encoding="utf-8")
    out_dir = tmp_path / "out"

    rc = main(
        [
            "render",
            "--input",
            str(decl_file),
            "--owner",
            "alice",
            "--group",
            "staff",
            "--home",
            "/Users/alice",
            "--out-dir",
            str(out_dir),
            "--json",
        ]
    )
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["coverage"] == "not-yet-migrated"
    assert summary["tool_count"] == 4
    assert (out_dir / "config.toml").is_file()
    assert (out_dir / "mise.lock").is_file()
    assert (out_dir / "domain.json").is_file()

    # Stage rendered files under a fake home and run read-only `verify`
    fake_home = tmp_path / "fake_home"
    mise_dir = fake_home / ".config" / "mise"
    mise_dir.mkdir(parents=True)
    (mise_dir / "config.toml").write_bytes((out_dir / "config.toml").read_bytes())
    (mise_dir / "mise.lock").write_bytes((out_dir / "mise.lock").read_bytes())

    rc_ok = main(
        [
            "verify",
            "--home",
            str(fake_home),
            "--expected-config-sha256",
            summary["mise_toml_sha256"],
            "--expected-lock-sha256",
            summary["mise_lock_sha256"],
            "--json",
        ]
    )
    assert rc_ok == 0
    v_report = json.loads(capsys.readouterr().out)
    assert v_report["ok"] is True
    assert v_report["status"] == "verified"

    # Tamper and verify CLI returns exit code 1
    (mise_dir / "mise.lock").write_bytes((out_dir / "mise.lock").read_bytes() + b"\n# drift\n")
    rc_drift = main(
        [
            "verify",
            "--home",
            str(fake_home),
            "--expected-config-sha256",
            summary["mise_toml_sha256"],
            "--expected-lock-sha256",
            summary["mise_lock_sha256"],
            "--json",
        ]
    )
    assert rc_drift == 1
    d_report = json.loads(capsys.readouterr().out)
    assert d_report["ok"] is False
    assert d_report["status"] == "drifted"

    # CLI refuses claiming comprehensive coverage (exit 2)
    rc_cov = main(
        [
            "render",
            "--input",
            str(decl_file),
            "--owner",
            "alice",
            "--group",
            "staff",
            "--home",
            "/Users/alice",
            "--coverage",
            "comprehensive",
        ]
    )
    assert rc_cov == 2
    capsys.readouterr()

    # Invoke via `python -m tendcf.toolchain_mise` subprocess
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tendcf.toolchain_mise",
            "render",
            "--input",
            str(decl_file),
            "--owner",
            "alice",
            "--group",
            "staff",
            "--home",
            "/Users/alice",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    sub_summary = json.loads(proc.stdout)
    assert sub_summary["mise_toml_sha256"] == summary["mise_toml_sha256"]
    assert sub_summary["mise_lock_sha256"] == summary["mise_lock_sha256"]
