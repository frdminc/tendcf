# Stage 14 NixOS Gateway & VPS Passthrough Verification Harness

Status: **verification spec & hermetic contract suite** (Stage 14, schema-v4 `D3` and map `D12`/`D49`, Schema `v11`).

This document specifies the offline verification contract (runnable locally or in Linux CI) for NixOS gateway and operator-fleet VPS hosts managed in **passthrough mode** under `tendcf`. The executable hermetic suite lives at [`tests/passthrough/test_nixos_passthrough_contract.py`](../../tests/passthrough/test_nixos_passthrough_contract.py).

## 1. Governing Rulings (schema-v4 `D3` and map `D12`/`D49`)

Two operator rulings define the NixOS passthrough boundary and are non-negotiable across every layer of `tendcf`:

1. **schema-v4 `D3` (2026-10-31 — report and refuse only; `cf-execd` stays OFF):** On a NixOS host, `tendcf` enforces nothing. It only verifies, reports, and refuses; `cf-execd` stays disabled (`services.cfengine-tendcf.execd.enable = false`), and `tendcf` performs zero mutations against NixOS-owned systemd units under `/etc/systemd/system` or `/nix/store`. See [`nixos-passthrough-plan.md`](nixos-passthrough-plan.md) §3–§4 and [`schema-v4-reconciliation-2026-10-31.md`](schema-v4-reconciliation-2026-10-31.md) §1.
2. **map `D12` (2026-10-29 — existing NixOS configurations verbatim; amended by `D49` for real-Nix authoring without changing passthrough):** A host that already runs NixOS keeps its existing NixOS configuration unchanged. Services, packages, firewall rules, and units stay NixOS's; per schema-v4 `D2` and `Q3`, the host-level fact `device-trust/supervisor/host.name = "nixos"` claims the entire host unit namespace, and `supervision.coverage` is fixed to `deliberately-unmanaged`. See [`linux-targets.md`](linux-targets.md) §5 and [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md).

Because NixOS mounts `/nix/store` read-only and symlinks `/etc/systemd/system` into `/etc/static/systemd/system` (and from there into `/nix/store`), `tendcf` treats any attempt to actuate a unit or smuggle CFEngine enforcement onto a `nixos`-supervisor host as a **policy and schema refusal**, never as a runtime write failure.

## 2. Synthetic Reference Topologies

All fixtures in the verification suite are public-safe synthetic topologies using RFC 2606 `.example.invalid` hostnames, RFC 5737 documentation addresses, and deterministic test keys. No real hostnames, domains, IP addresses, or secrets appear anywhere in the suite or this guide.

| Role | Synthetic Hostname | RFC 5737 Address | Supervisor | `supervision.coverage` | Declared Passthrough Domains (0 entries) | Example NixOS-Owned Store Units (`/etc/systemd/system/*.service -> /nix/store/...`) |
| --- | --- | --- | --- | --- | --- | --- |
| NixOS Gateway | `gw-01.example.invalid` | `192.0.2.10` / `198.51.100.1` | `nixos` | `deliberately-unmanaged` | `gateway-routing`, `wireguard-tunnel`, `firewall-nftables` | `wg-quick-wg0.service`, `nftables.service`, `kea-dhcp4-server.service` |
| Operator-Fleet VPS | `vps-01.example.invalid` | `203.0.113.20` | `nixos` | `deliberately-unmanaged` | `reverse-proxy`, `relay-ingress` | `caddy.service`, `nats-relay.service`, `sshd.service` |

Both roles declare `services.cfengine-tendcf.execd.enable = false` in their synthetic NixOS host configuration metadata and carry zero enforceable entries in their Schema `v11` goal files.

## 3. Hermetic Verification Invariants

[`tests/passthrough/test_nixos_passthrough_contract.py`](../../tests/passthrough/test_nixos_passthrough_contract.py) verifies five invariant groups hermetically with zero network access, zero root privileges, and zero live NixOS VM dependency:

### 3.1 In-Tree Passthrough Fixture Parity

- [`deploy/linux/passthrough/goal-file.json`](../../deploy/linux/passthrough/goal-file.json) is canonical RFC 8785 JCS (no duplicate keys, no trailing newline), declares `schema_version: 11`, `supervisor.host.name: "nixos"`, and `supervision: {"coverage": "deliberately-unmanaged"}`, and passes [`tools/v11_contract.py`](../../tools/v11_contract.py), [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json) (Draft 2020-12), and [`tools/schema_lint.py`](../../tools/schema_lint.py).
- Projecting [`deploy/linux/passthrough/goal-file.json`](../../deploy/linux/passthrough/goal-file.json) through [`tools/projector.py`](../../tools/projector.py) produces bytes byte-identical to [`deploy/linux/passthrough/host_specific.json`](../../deploy/linux/passthrough/host_specific.json) (`{"vars":{}}`), matching [`deploy/linux/canary/check.py`](../../deploy/linux/canary/check.py) and [`deploy/linux/passthrough/README.md`](../../deploy/linux/passthrough/README.md).
- Zero `tendcf_service`, `tendcf_interlock`, `tendcf_file`, `tendcf_symlink`, or `device-trust` keys appear in the projected CFEngine CMDB augments file.

### 3.2 Synthetic NixOS Gateway & Operator-Fleet VPS Goal Files

- Representative Schema `v11` canonical JCS goal files for `gw-01.example.invalid` (gateway) and `vps-01.example.invalid` (operator-fleet VPS) validate cleanly against [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json), [`tools/v11_contract.py`](../../tools/v11_contract.py), and [`tools/schema_lint.py`](../../tools/schema_lint.py).
- Both project through [`tools/projector.py`](../../tools/projector.py) to exact empty CMDB augments `{"vars":{}}`, pass `check_projection(..., schema_version=11)` with zero findings, leak zero `device-trust` digests or service promises, and satisfy byte-for-byte double-projection idempotency.

### 3.3 Writer-Ownership & Fail-Closed Refusal Boundaries

- **Schema `v11` `allOf[0]` (`nixos` member, expanding schema-v4 `R2` to all v11 state kinds):** Any `nixos`-supervisor goal file MUST carry `domains.supervision` with `coverage: "deliberately-unmanaged"` and `entries: false`, and MUST NOT carry any of the eight state kinds (`service`, `interlock`, `unit-writer`, `unit-package`, `artifact-tree`, `file`, `symlink`, `link-writer`) in any domain.
- **Retired `writer: "nixos"` (Schema v4 Q7):** `"nixos"` is absent from the `unit-writer` enum in [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json) and rejected across all supervisors (`nixos` and `systemd` alike).
- **Projector refusal:** Any attempt to attach a present service (`systemd`, `launchd`, or `runit`), a service tombstone (`{"state": "absent"}`), an interlock, a `unit-writer` claim, a `unit-package` claim, or a Schema `v11` user-scope entry (`file`, `symlink`, `artifact-tree`, `link-writer`) to a `nixos` goal file fails `v11_contract.validate_v11_goal_structure()` and raises `ProjectionRefused` in [`tools/projector.py`](../../tools/projector.py).
- **Coverage drift refusal:** Switching `supervision.coverage` from `deliberately-unmanaged` to `comprehensive` or `not-yet-migrated`, or omitting `domains.supervision` altogether, fails schema validation and raises `ProjectionRefused`.

### 3.4 Read-Only `tools/unit_classifier.py` & `/nix/store` Symlink Safety

[`tools/unit_classifier.py`](../../tools/unit_classifier.py) is verified across three scenarios against synthetic NixOS `/etc/systemd/system -> /etc/static/systemd/system -> /nix/store/...` symlink trees (including `wg-quick-wg0.service -> /nix/store/<hash>-unit-wg-quick-wg0.service/wg-quick-wg0.service` and `caddy.service -> /nix/store/<hash>-unit-caddy.service/caddy.service`):

1. **Normal NixOS passthrough gate (`extra_scan: "not-run"`):** For valid NixOS passthrough goal files — and even for a malformed goal file that sets `supervision.coverage: "comprehensive"` while keeping `supervisor: "nixos"` — `load_claims()` gates off scanning (`gate == "not-run"`), emits `summary.extra_scan == "not-run"` with `units == []`, and invokes **zero** host subprocesses.
2. **Fail-closed on NixOS hosts lacking `dpkg-query`/`pacman`:** Even if an adversarial caller bypasses the schema and feeds forged `supervisor: "systemd"` + `supervision.coverage: "comprehensive"` claims to a NixOS host where neither `dpkg-query` nor `pacman` exists in `PATH`, `select_pkg_manager()` fails closed and `classify()` returns `summary.extra_scan == "incomplete"` with counts omitted.
3. **`/nix/store` symlink resolution & read-only enforcement:** On a synthetic hybrid probe where `dpkg-query` is available and `/etc/systemd/system/*.service` symlinks point into `/nix/store/...`:
   - `link_final()` and `canon_path()` trace the symlink chains and record the `/nix/store/...` target paths in artifact evidence.
   - Explicit non-`cfengine` external writer claims classify NixOS store units cleanly as external-writer-owned (`verdict == "clean"`), never as `cfengine`-owned or `extra`.
   - Adversarial `cfengine` `unit-writer` claims (with or without a tombstone) targeting a `/nix/store/...` unit are flagged (`unmet-absence` or `extra`, never `clean`), and dangling `/nix/store/...` links fail closed to `incomplete`.
   - `Env.run()` enforces `ALLOWED_COMMANDS` strictly: mutating commands (`systemctl stop`, `systemctl disable`, `systemctl mask`, `rm`) raise `PermissionError` before any process is spawned.

### 3.5 `cf-execd` Disabled Invariant & On-Device `tendcf_validate.py` Verification

- **`cf-execd` disabled reference model (schema-v4 `D3`):** A test-local reference checker documents the intended `D3` host-declaration shape (`services.cfengine-tendcf.execd.enable == False` and zero `tendcf-execd.service` / `tendcf-execd.timer` actuation); no repository component enforces it, and live host-flake enforcement is covered by §6 items 1–2.
- **Policy guard verification (read-only inspection):** [`policy/tendcf_services.cf`](../../policy/tendcf_services.cf) retains `tendcf_systemd_units_writable` (`isdir("/etc/systemd/system")` and `!islink("/etc/systemd/system")`), `tendcf_systemd_units_elsewhere`, `tendcf_svc_tombstone_elsewhere`, and the explicit `supervisor nixos` refusal/non-actuation report lines (exercised live by `tests/policy/run.sh` check 7).
- **Signed TUF release verification via [`tools/tendcf_validate.py`](../../tools/tendcf_validate.py):**
  - Per-host TUF bundles for `gw-01.example.invalid` and `vps-01.example.invalid` maintain strict per-host isolation (`bundle_host_release` excludes sibling hosts' goal files).
  - Running `python3 -I -S -B tools/tendcf_validate.py verify` and `apply --dry-run` against an isolated scratch `--state-dir` initialized via `init_device_state(..., expected_supervisor="nixos")` exits `0` without activating a release or writing activation outputs (`hwm.json`, `current`, `host_specific.json`, and `policy_symlink` remain absent; both commands still acquire and `fchmod` `state_dir/lock`).
  - Calling `verify_and_apply_release` (Python API) in an isolated scratch `--state-dir` atomically installs `host_specific.json` containing byte-exact `{"vars":{}}` (`0600`), verifies `get_device_status()["integrity_verified"] is True`, and reports `unchanged` on idempotent re-apply.
  - Signed releases attempting to switch a `nixos`-pinned device to `supervisor: "systemd"` or smuggle a `systemd` service into a `nixos` goal file fail closed with `DeviceValidateError(code="schema_invalid")`, leaving the active generation and installed outputs untouched (non-dry-run `apply` may still record the refusal under `state_dir/rejects/`).
  - A `consented`-tier NixOS passthrough goal file (`local_yes_required: true`) is gated on push-only `apply` (both `--dry-run` and normal commit `apply`) with `code="consent_required"` (requiring Step 9 local approval) before any activation outputs are written.

## 4. Defense-in-Depth Boundary Matrix

| Layer | Component | What It Enforces on `nixos` Hosts | Fail-Closed Behavior |
| --- | --- | --- | --- |
| 1. Schema | [`schema/goal-file.schema.json`](../../schema/goal-file.schema.json) (`allOf[0]`) | Requires `supervision.coverage == "deliberately-unmanaged"`, `supervision.entries: false`; forbids all 8 state kinds across every domain; excludes `"nixos"` from `unit-writer` enum | Draft 2020-12 `ValidationError` |
| 2. Pure-stdlib v11 contract | [`tools/v11_contract.py`](../../tools/v11_contract.py) | Enforces identical `nixos` structural and kind bans without third-party dependencies | Non-empty `(code, msg)` error list (`nixos_supervision_invalid`, `nixos_forbids_unit_kind`) |
| 3. Projector | [`tools/projector.py`](../../tools/projector.py) | Validates Schema `v11` structure before projecting; emits `{"vars":{}}` only for valid passthrough goals | Raises `ProjectionRefused`; emits zero bytes |
| 4. On-device TUF validator | [`tools/tendcf_validate.py`](../../tools/tendcf_validate.py) | Pins `expected_supervisor == "nixos"`, verifies TUF chain + host key + goal schema + consent tier before writing `host_specific.json` | Raises `DeviceValidateError` (`schema_invalid` or `consent_required`); no activation (non-dry-run `apply` may record the refusal under `state_dir/rejects/`) |
| 5. Read-only classifier | [`tools/unit_classifier.py`](../../tools/unit_classifier.py) | Gates off non-`systemd` / non-`comprehensive` hosts (`not-run`), fails closed without `dpkg`/`pacman` (`incomplete`), blocks mutating commands | `extra_scan: "not-run" \| "incomplete"`, `PermissionError` on disallowed commands |
| 6. CFEngine policy bundle | [`policy/tendcf_services.cf`](../../policy/tendcf_services.cf) | Requires `/etc/systemd/system` to be a real non-symlink directory; refuses present services and skips tombstones when symlinked (`supervisor nixos`) | Reports refusal / `tombstone not actuated`; zero file writes, zero `systemctl` calls |
| 7. Host flake module (schema-v4 `D3`) | Host NixOS flake (`services.cfengine-tendcf`) | Installs binaries and workdir only; keeps `execd.enable = false` | **Not verified by this harness** (external host flake; live enforcement is §6 items 1–2) |

## 5. Running the Verification Harness

From the repository root:

```bash
# Pure-stdlib isolated mode (zero third-party dependencies, zero .pyc, warnings as errors)
python3 -I -S -B -W error -m unittest discover -s tests/passthrough -v

# Full compiler environment (adds Draft 2020-12 jsonschema + tools/schema_lint.py checks;
# TENDCF_REQUIRE_PASSTHROUGH_SCHEMA_DEPS=1 fails instead of skipping if schema deps are absent)
(cd compiler && TENDCF_REQUIRE_PASSTHROUGH_SCHEMA_DEPS=1 uv run --locked pytest -c pyproject.toml ../tests/passthrough -v)

# Existing canary & passthrough fixture parity check
deploy/linux/canary/check.py
```

## 6. Honest Verification Limits (Live NixOS Run Boundary)

This hermetic Linux harness proves the offline schema, projector, unit-classifier, TUF validator, and static policy guard contracts, **not** live NixOS runtime behavior. The following checks still require a live NixOS VM or target host run (outside the cloud sandbox):

1. **Live `cf-agent -n -K -I` dry-run on NixOS:** Running the fork `cf-agent` binary built from the host flake against a real booted NixOS `/etc/systemd/system -> /etc/static/systemd/system -> /nix/store/...` read-only tree with `services.cfengine-tendcf.execd.enable = false`, confirming:
   - zero actuation on `deploy/linux/passthrough/host_specific.json` (`{"vars":{}}`),
   - explicit `supervisor nixos` refusal and zero `systemctl` invocations on negative `systemd-present` and `systemd-absent` fixtures, and
   - `systemctl is-enabled cf-execd` (or the flake's unit name) remaining disabled per `D3`.
2. **Host-flake closure & consent diff (`D1` / `Q6`):** Running `nix build` and `nix store diff-closures` on the host flake PR in a Nix-enabled builder to prove only `cfengine-tendcf` and its runtime libraries enter the system closure and `execd.enable` stays `false`.
3. **Real systemd manager & kernel behavior on NixOS:** Live `sd_booted(3)` (`/run/systemd/system`), `systemd-analyze unit-paths`, and `systemctl show` / `list-unit-files` interaction against an active NixOS generation.
