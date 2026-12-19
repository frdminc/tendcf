# Windows Target Comparative Architecture Research Memo (`frdminc/tendcf#154`)

> **Research memo, not a decision.** Non-normative comparative analysis for the Phase 4 `later` backlog item [`frdminc/tendcf#154`](https://github.com/frdminc/tendcf/issues/154). Nothing in this document adopts a Windows target, modifies schemas, alters `D1` version allocations, edits `overlay/`, changes CI workflows, or affects State 1–2 execution. On any conflict with current design, [`../paper/tendcf-architecture-guide.md`](../paper/tendcf-architecture-guide.md) and [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (`map`) govern.

- **Tracker:** [frdminc/tendcf#154](https://github.com/frdminc/tendcf/issues/154)
- **Placement:** Phase 4 (`later` backlog) per [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md) (Section "5.2 Open `frdminc/tendcf` issues")
- **Repository baseline:** `59aa374e60d97df1376124e7af155cbb3763471b` (`origin/master`)
- **Verification date:** `2026-12-19` (primary public documentation and upstream repositories opened directly; see §5)
- **State 1–2 impact:** **None** (zero schema bumps, zero `D1` allocation shifts, zero `overlay/` changes, zero changes to `tools/`, `policy/`, or `.github/workflows/`)

---

## Executive summary

1. **Option A (CFEngine for Windows) is not viable for `tendcf`.** Upstream CFEngine 3.27 LTS (updated `2026-12-04`) ships Community binaries for Linux only; Windows `services:` and `ms_registry` promises are Enterprise-only; Enterprise Windows clients support only Windows Server 2012, 2016, and 2019 (`x86-64`) with no Windows 10/11 desktop, Server 2022/2025, or ARM64; proprietary Enterprise binaries cannot carry `tendcf`'s `frdminc/core` + `frdminc/libntech` overlay ([`overlay/fork.json`](../../overlay/fork.json)); and `cfengine/buildscripts` marks `MinGW-w64` outdated.
2. **Option B1 (PowerShell DSC v3 Rust `dsc.exe`, standalone `.zip` — `v3.3.0` GA) is the clear lowest-TCB target when Windows is eventually scheduled.** It is MIT-licensed, requires no PowerShell runtime, has **no resident Local Configuration Manager (LCM) daemon** (preserving `map §15` D45's single-command validation shape), validates JSON documents against JSON Schema, exposes semantic exit codes (`0`–`6`), and emits structured JSON for drift (`dsc config test`), preview (`dsc config set --what-if`), and discovery (`dsc config export`).
3. **WinGet Configure, Intune/MDM CSPs, and Group Policy are unsuitable as primary convergence drivers.** WinGet Configure (`v3` schema) delegates to `dscv3` and is best considered only as a bounded future package resource provider (`Microsoft.WinGet/Package`), not the orchestrator (OS/Server Core limits, App Execution Alias reparse-point fragility, telemetry, and ~30×–75× slower adapted PSDSC evaluations). Intune/MDM CSPs conflict with `tendcf`'s owner-sovereign, non-MDM design (`map §2` R4 / `map §12` B3 sub 3 principle). AD GPO requires domain join and central push; `LGPO.exe` lacks declarative JSON diffing, service/package convergence, and structured drift output.
4. **Hardest Windows-specific engineering gaps are in `tendcf`'s own trust boundary, not the actuator:** (a) POSIX-to-Win32 replacement across `204` / `111` / `3` lines matching POSIX primitives in [`tools/tendcf_validate.py`](../../tools/tendcf_validate.py), [`tools/v11_device_stage4.py`](../../tools/v11_device_stage4.py), and [`tools/v11_contract.py`](../../tools/v11_contract.py); (b) Step-9 owner presence & cryptography (`Windows Hello` uses RSA PKCS#1 v1.5 and requires an MSA/Entra account; CNG KSPs document RSA and ECDSA P-256/P-384/P-521 rather than Ed25519; `schema/approval-record.schema.json` currently admits `ed25519` only); and (c) an independent rollback anchor without a documented Windows-supported app lifecycle for TPM 2.0 NV counters.
5. **Recommendation:** Keep [`frdminc/tendcf#154`](https://github.com/frdminc/tendcf/issues/154) in **Phase 4 (`later` backlog)** with **zero impact on State 1–2**. Record standalone Rust `dsc.exe` + Windows-ported `tendcf-validate` + Task Scheduler as the lowest-TCB target blueprint to revisit only once demand justifies the Win32 trust-boundary work.

---

## 1. Option A — CFEngine for Windows

### 1.1 Upstream packaging and toolchain (Cygwin, MinGW-w64, native Win32, WSL)

- **Historical Cygwin vs Enterprise native Win32:** CFEngine 3 initially relied on Cygwin on Windows. On `2009-11-16`, CFEngine announced that **CFEngine Nova (the commercial Enterprise edition)** would run natively on Windows NT without Cygwin starting in early 2010 ([CFEngine 3 on Windows](https://cfengine.com/blog/2009/cfengine-3-on-windows/)). That split persists in upstream packaging.
- **Current Community build infrastructure:** [`cfengine/core`](https://github.com/cfengine/core) is an autotools-based C codebase targeting POSIX platforms (latest observed commit `812ae79` on `2026-12-19`). In [`cfengine/buildscripts`](https://github.com/cfengine/buildscripts) (`430e983`), the README explicitly labels:
  - `MinGW-w64`: **`OUTDATED needed for redmine#2932`** (noting autobuild/buildslave changes would be required).
  - `libgnurx 2.5.1` and `pthreads-w32 2-9-1`: tagged **`Windows Enterprise agent`** only.
  - Windows build/packaging prerequisites: `FreeSSHd`, `7z`, and `WiX`.
- **WSL recommendation in upstream docs:** The current 3.27 LTS getting-started guide ([Installing CFEngine](https://docs.cfengine.com/docs/lts/getting-started/01-installing-cfengine/), updated `2026-12-04`) recommends **Windows Subsystem for Linux (WSL)** with Ubuntu 24.04 for Windows users. WSL manages a Linux guest, not native Windows host state (Registry, Win32 services, NTFS ACLs, or Windows Scheduled Tasks).

### 1.2 Supported platforms matrix and Community vs Enterprise licensing

Per [Supported platforms and versions](https://docs.cfengine.com/docs/lts/release-notes/supported-platforms/) (CFEngine 3.27 LTS, updated `2026-12-04`):

- **Binary availability:** CFEngine publishes **Community** binary packages for popular Linux distributions only (RHEL/CentOS, Debian, Ubuntu — `x86-64` and `arm64`). There are **no prebuilt Community Windows binaries**.
- **Enterprise Windows client matrix:** Only **Windows 2012, 2016, 2019 (`x86-64`)** are listed — **no Windows 10 or Windows 11 desktop, no Windows Server 2022 or 2025, and no ARM64**. No Windows hub is supported.
- **Licensing and `tendcf` compatibility:**
  - `tendcf` is licensed `GPL-3.0-or-later` (see [`REUSE.toml`](../../REUSE.toml); note that the older issue `#154` backlog triage period predated `REUSE.toml`, which is now present at `59aa374e`).
  - Upstream `cfengine/core` is `GPL-3.0-only` with OpenSSL/BerkeleyDB/PCRE2 linking permission (tracked in [`LICENSES/LicenseRef-CFEngine-core-GPL-3.0-only-linking.txt`](../../LICENSES/LicenseRef-CFEngine-core-GPL-3.0-only-linking.txt)).
  - **CFEngine Enterprise** is commercial/proprietary software: free for evaluation or deployments with fewer than 25 agents connected to a Policy Server (no expiry), and requiring a signed `license.dat` installed via `cf-key --install-license` beyond 25 agents ([Installing Enterprise for production](https://docs.cfengine.com/docs/lts/getting-started/01-installing-cfengine/general-installation/installation-enterprise/), updated `2026-12-04`).
- **Disk overhead caveat:** The same Enterprise installation doc notes that Windows lacks support for sparse files used opportunistically by LMDB, so upstream recommends **5 GB** for `C:\Program Files\Cfengine` (typical reported size **~1 GB**), compared with 100–250 MB typical on Unix-like systems.

### 1.3 Promise coverage on Windows

- **Windows services (`services:`):** Upstream explicitly states: **"Services promises for Windows are only available in CFEngine Enterprise."** (`on_demand` startup is unsupported on Windows; `service_bundle` is ignored when `service_type => "windows"`, and allowed `service_policy` values are restricted to `start`, `stop`, `enable`, `disable`.) Source: [`services`](https://docs.cfengine.com/docs/lts/reference/promise-types/services/) (updated `2026-12-04`).
- **Windows Registry (`databases:`):** Upstream explicitly states: **"Registry - Microsoft Registry … (Only CFEngine Enterprise)"**. Supported value types are limited to **`REG_SZ`, `REG_EXPAND_SZ`, and `REG_DWORD`** (no `REG_QWORD`, `REG_MULTI_SZ`, or `REG_BINARY`). Values containing commas require backslash escaping (`\,`). Source: [`databases`](https://docs.cfengine.com/docs/lts/reference/promise-types/databases/) (updated `2026-12-04`).
- **Maintenance signals:** Upstream blog posts tagged [`windows`](https://cfengine.com/tags/windows/) reflect occasional maintenance and experimental Build modules (`findfiles` glob-engine rewrite in 3.24.0; `package-method-winget`, `windows-capability`, and `windows-optional-feature` build modules in late 2024; PowerShell invocation in Enterprise since 2013), not parity with Linux platforms.

### 1.4 Security/isolation model and `tendcf` pipeline compatibility

- **Fork overlay incompatibility:** `tendcf` pins a patched CFEngine fork (`frdminc/core` + `frdminc/libntech`) in [`overlay/fork.json`](../../overlay/fork.json) (currently `core` commit `403faf88f83ecac541cb435c91fb8c99ae2f96b6`, with strict-JSON/CMDB safety semantics). Proprietary Enterprise MSI binaries cannot carry `tendcf`'s `overlay/` patches, and building the Community fork natively on Windows would require maintaining an unsupported Win32/MinGW-w64 port outside upstream's build infrastructure.
- **Privilege and daemon mismatch (`D45`):** `map §15` D45 prohibits resident daemons beside CFEngine on non-Android hosts and routes validation and projection through a one-shot `tendcf-validate` command. CFEngine's Windows `services:` docs note that running from the command line frequently fails with *"Access is denied"*, expecting execution through the **`CfengineNovaExec` Enterprise Executor service** — the resident hub-oriented service model that also conflicts with `tendcf`'s per-change consent gate and non-blocking convergence design.
- **Hub-centric reporting vs Stage 7 local JSONL:** CFEngine Enterprise's reporting differential database assumes collection by an Enterprise Policy Server (PostgreSQL + Apache Mission Portal), rather than `tendcf`'s local append-only JSONL capture (`tools/audit_log.py`) and rebuildable SQLite index (`map §8`, `map §13` Stage 7).

**Verdict on Option A:** Disqualified as a viable Windows target.

---

## 2. Option B — Native Microsoft targets and hybrids

### 2.1 PowerShell DSC v3 (`PowerShell/DSC`, Rust `dsc.exe`)

- **Status, implementation, and license:** Actively maintained open-source project ([`PowerShell/DSC`](https://github.com/PowerShell/DSC)), written primarily in **Rust** (`66.4%` Rust, `33.4%` PowerShell on `main` at `9af1965`), **MIT license** (compatible with `GPL-3.0-or-later`).
  - **Latest GA release:** **`v3.3.0`** (`4b49240`, released `2026-09-17`), shipping prebuilt Windows archives with SHA-256 checksums published on the [Releases page](https://github.com/PowerShell/DSC/releases):
    - `DSC-3.3.0-x86_64-pc-windows-msvc.zip` (`12.4 MB`, `sha256:3f8b27f648661903d066cc19d5a6e7a8c13bd07eb738d4d765ce7239619b8b5f`)
    - `DSC-3.3.0-aarch64-pc-windows-msvc.zip` (`11.3 MB`, `sha256:4e4297429489893309d8b8061c3c1628c173debd6ea1812343d738d8135a997e`)
    - `DSC-3.3.0-Win.msixbundle` (`24.6 MB`, `sha256:f4fe3d33cb7b23238a8dffea3caf89e10cee189d63b79d2f571a97fdd20dff37`)
  - **Active preview line (`v3.4.0-preview.1`–`preview.5`, through `2026-12-07`):** Illustrates rapid development and why production pinning must stay on GA releases with asset smoke tests — in `v3.4.0-preview.5`, an OCI resource-packaging refactor (`#1826`) removed 12 Windows executables (including `windows_service.exe` and Registry executables) while leaving their manifests in the `.zip` ([`PowerShell/DSC#1863`](https://github.com/PowerShell/DSC/issues/1863)).
- **No PowerShell dependency and no resident LCM service:** Per [Microsoft Desired State Configuration overview](https://learn.microsoft.com/en-us/powershell/dsc/overview?view=dsc-3.0) (updated `2026-09-10`), `dsc.exe` runs without PowerShell, Windows PowerShell, or `PSDesiredStateConfiguration`, and **has no Local Configuration Manager (LCM) daemon**. It is invoked strictly on demand as a CLI command, matching `tendcf`'s `D45` execution shape where `tendcf-validate` retains control over consent, scheduling, rollback anchors, and convergence cadence.
- **Native JSON, schema, drift, preview, and export primitives:**
  - Accepts UTF-8 JSON or YAML configuration documents via `--file` (including stdin `-`) or `--input`, validating against JSON Schema before invoking resources ([`dsc` CLI reference](https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/?view=dsc-3.0), updated `2025-03-26`).
  - Semantic exit codes: `0` ok, `1` invalid arguments, `2` resource error, `3` JSON serialization error, `4` invalid YAML/JSON parse, `5` JSON Schema invalid, `6` cancelled (`Ctrl+C`).
  - [`dsc config test`](https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/config/test?view=dsc-3.0) (updated `2025-07-04`) checks desired vs actual state without mutating the host and emits JSON Lines (`--output-format json`) when captured or requested.
  - [`dsc config set --what-if`](https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/config/set?view=dsc-3.0) (updated `2025-07-04`) previews intended changes with `ExecutionType: WhatIf` instead of `Actual`.
  - [`dsc config export`](https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/config/export?view=dsc-3.0) (updated `2025-07-04`) enumerates live instances for resources declaring an `export` manifest section (export-filter support landed in `v3.3.0`, `#1621`).
  - `--trace-format json` and `--progress-format json` emit structured stderr JSON. **Important redaction hazard:** Microsoft warns that `--trace-level trace` emits **unsanitized** JSON input/output and must never be redirected to persistent storage.
- **Built-in and `v3.3.0+` Windows resource surface:**
  - Per [Built-in DSC resources reference](https://learn.microsoft.com/en-us/powershell/dsc/reference/resources/builtin?view=dsc-3.0) (updated `2026-08-13`): `Microsoft.Windows/Registry`, `Microsoft.Windows/Service`, `Microsoft.Windows/FirewallRuleList`, `Microsoft.Windows/OptionalFeatureList`, `Microsoft.Windows/FeatureOnDemandList`, `Microsoft.Windows/RebootPending`, `Microsoft/OSInfo`, `Microsoft.DSC/Group`, `Microsoft.DSC/Assertion`, `Microsoft.DSC/Include`, `Microsoft.DSC.Debug/Echo`, `Microsoft.DSC.Transitional/{RunCommandOnSet, PowerShellScript, WindowsPowerShellScript}`, `Microsoft.Windows/WMI`, and adapters `Microsoft.Adapter/{PowerShell, WindowsPowerShell}` (replacing deprecated `Microsoft.DSC/PowerShell` and `Microsoft.Windows/WindowsPowerShell`). Note that DISM-based resources (`OptionalFeatureList`, `FeatureOnDemandList`) require the `.zip` distribution rather than Appx/MSIX.
  - Added in `v3.3.0` (`2026-09-17` release notes): `Microsoft.Filesystem.File/Content` (`#1676`), Windows environment variable resource (`#1675`), Group Policy template adapter (`#1686`), `Microsoft.Windows/UpdateList` `--what-if` (`#1616`), and offline registry support via `offreg.dll` (`#1604`).
  - Added in `v3.4.0-preview.2`–`preview.4` (not yet GA): environment path variable (`#1726`), Windows CSP adapter (`#1774`), `SecurityPolicy` (`#1759`), `AuditPolicy` (`#1758`), `Microsoft.Windows.Filesystem/AccessControlList` (`#1819`), cross-platform process resource (`#1797`), and `Microsoft.Windows.Action/RestartService` (`#1796`).
  - Custom resources in any language integrate via JSON over stdin/stdout with `.dsc.resource.json` manifests (and scoped JSON-RPC in `v3.4.0-preview.4`).
- **Key security & TCB hazards to guard against:**
  - **Path/resource hijacking (`DSC_RESOURCE_PATH` vs `DSC_RESTRICTED_PATH`):** Prior to `v3.3.0`, setting `DSC_RESOURCE_PATH` replaced `PATH` for both manifest discovery and executable lookup. In `v3.3.0` (`#1636`, fixing [`PowerShell/DSC#1632`](https://github.com/PowerShell/DSC/issues/1632)), `DSC_RESOURCE_PATH` was narrowed to **manifest discovery only**, and **`DSC_RESTRICTED_PATH`** was introduced to restrict executable lookup. Setting `DSC_RESOURCE_PATH` alone is therefore insufficient on `v3.3.0+`; any `tendcf` runner must set `DSC_RESTRICTED_PATH` (and `DSC_RESOURCE_PATH`) to admin-/owner-controlled directories only, plus `DSC_IGNORE_SETTINGS_FILE` (added in `v3.2.3`/`v3.3.0-preview.4`, `#1628`) so ambient policy/user settings cannot alter execution.
  - **ARM-style expression evaluation (`[...]`):** DSC configuration documents evaluate functions placed inside square brackets in string values (`[envvar(...)]`, `[parameters(...)]`, `[variables(...)]`, `[reference(...)]`, `[resourceId(...)]`, `[base64(...)]`, `[concat(...)]`, etc.; [DSC Configuration document functions reference](https://learn.microsoft.com/en-us/powershell/dsc/reference/schemas/config/functions/overview?view=dsc-3.0), updated `2025-07-04`). Just as [`tools/projector.py`](../../tools/projector.py) (`EXPANSION_SEQUENCES = ("$(", "${", "@(", "@{")` at line `348`) refuses CFEngine expansion syntax in literal data, a Windows projector must refuse `[...]` expression syntax (or prove escaping) in projected literal strings so `envvar()` or nested expressions cannot exfiltrate data or shift semantics post-approval.
  - **Non-idempotent / arbitrary-code resources:** `Microsoft.DSC.Transitional/RunCommandOnSet` has no `test` operation (always reports out of desired state); `PowerShellScript`, `WindowsPowerShellScript`, and legacy PSDSC adapters expand the TCB to PowerShell 7 / 5.1; `Microsoft.DSC/Include` pulls nested documents outside the single flat JCS projection. All should be **forbidden** by default.
  - **Extra surface introduced in `v3.3.0`–`v3.4.0-preview`:** `dsc-lib-telemetry` (`#1663`), minimal OpenTelemetry (`#1795`), JSON-RPC/MCP server mode (`parse_expression`, `invoke_dsc_function`), and OCI registry resource discovery (`#1826`, `#1828`, `#1861`). A lowest-TCB `tendcf` wrapper invokes `dsc.exe` strictly offline against a pinned local directory, never using server/MCP mode or OCI auto-fetch.

### 2.2 WinGet Configuration (`winget configure` v3 schema / `dscv3`)

- **Status, license, and architecture:** [`microsoft/winget-cli`](https://github.com/microsoft/winget-cli) (latest observed `1.30.320`, **MIT license**). Since WinGet `v1.11+`, the [WinGet Configuration file v3 schema](https://learn.microsoft.com/en-us/windows/package-manager/configuration/create-v3) (updated `2026-06-22`) uses the **`dscv3` processor** (`Microsoft.DesiredStateConfiguration`, installed automatically by WinGet) and provides `Microsoft.WinGet/Package` plus `metadata.winget.securityContext: elevated` (UAC prompt).
- **OS support limits:** Per the `winget-cli` README, WinGet supports **Windows 10 `1809` (build 17763), Windows 11, and Windows Server 2025**. Windows Server 2019 and 2022 are explicitly **"experimentally (not supported)"** via `.msixbundle` extraction, and **Windows Server Core is unsupported** due to hard dependencies on `IsWow64Process2` and MSIX.
- **Measured evaluation cost:** From Microsoft Learn's `winget configure test` reference table (`~23 s` fixed `dscv3` processor startup overhead):

  | Resource type | Approx. cost per resource | Scaling behavior |
  | --- | --- | --- |
  | `Microsoft.Windows/Registry` (native v3) | ~3 s | Linear |
  | `Microsoft.DSC.Transitional/RunCommandOnSet` | ~5 s | Linear |
  | `Microsoft.WinGet/Package` | ~8–16 s | Linear |
  | `Microsoft.Windows.Developer/*` (adapted v2) | ~30–122 s | Super-linear, worse elevated |
  | `Microsoft.Windows.Settings/*` (adapted v2) | ~95 s | Variable |
  | `PSDscResources/Registry` (adapted v2) | ~89–228 s | Super-linear |

- **Orchestration & TCB drawbacks:**
  - **Adapted PSDSC modules:** Unlike v2, v3 does not auto-install PowerShell modules; Microsoft's own docs instruct authors to use `RunCommandOnSet` running `Install-PSResource -TrustRepository -AcceptLicense` — an unacceptable supply-chain hole for `tendcf`.
  - **MSIX App Execution Alias fragility:** When `dsc.exe` is installed via MSIX instead of standalone `.zip`, WinGet resolves a zero-byte `IO_REPARSE_TAG_APPEXECLINK` reparse point (`0x8000001b`). WinGet `1.29.250` RC regressed with Win32 error `1920` (`ERROR_CANT_ACCESS_FILE`) during processor-path integrity hashing in limit mode ([`winget-cli#6304`](https://github.com/microsoft/winget-cli/issues/6304), fixed in `#6307`), illustrating why pinning the standalone `dsc.exe` `.zip` binary directly avoids an extra reparse-point/COM remoting layer. *(Note: [`winget-cli#5966`](https://github.com/microsoft/winget-cli/issues/5966) on Server 2022 elevated `0x80004002` was closed by its author after running `Repair-WinGetPackageManager`, though maintainers reiterated that Server 2022 remains experimental.)*
  - **Telemetry & Store terms:** Prebuilt `winget.exe` sends usage/diagnostic telemetry to Microsoft unless opted out via Windows privacy settings or built from source (documented in the `winget-cli` README), and `msstore` sources require interactive package agreements.

**Role:** At most a bounded future package resource provider (`Microsoft.WinGet/Package`, with strict source/version pinning and explicit review) invoked beneath DSC v3 — **not** the primary orchestrator.

### 2.3 Windows MDM CSPs / Intune (and WMI Bridge Provider)

- **Intune / MDM authority:** [Set the mobile device management authority](https://learn.microsoft.com/en-us/intune/fundamentals/setup-mdm-authority) (updated `2026-11-12`) requires an Entra ID / Microsoft 365 tenant, an assigned Intune license, and cloud check-in (transitions can take up to 8 hours; devices removed 180 days after cert expiration). It is a cloud-pushed enterprise control plane with no offline owner-sovereign local-consent ceremony. Using it would directly violate the non-MDM principle established for Android (`map §2` R4, `map §12` B3 sub 3: never occupy the exclusive MDM/DPC slot or require MDM enrollment).
- **Local CSP access via WMI Bridge (`root\cimv2\mdm\dmmap`):** [Using PowerShell scripting with the WMI Bridge Provider](https://learn.microsoft.com/en-us/windows/client-management/using-powershell-scripting-with-the-wmi-bridge-provider) (updated `2025-08-04`) confirms that for **all device settings** (and cross-user settings), the WMI Bridge client (`DMWmiBridgeProv`) **must execute under `LocalSystem` (`SYSTEM`)** — Microsoft's own docs tell testers to use `psexec.exe -i -s`. Running `tendcf` persistently as `SYSTEM` to poke CIM classes offers no native declarative diff, no JSON Schema validation, and a far larger privilege boundary than unprivileged/user-scoped DSC v3. (DSC v3 `v3.4.0-preview.2` `#1774` added a preview CSP adapter, which could be re-evaluated later only for narrow allowlisted CSPs if ever needed.)

### 2.4 Group Policy (AD GPO vs Local GPO / `LGPO.exe`)

- **Active Directory GPO:** Requires domain join, Active Directory infrastructure, and centralized Domain Controller policy push — directly contradicting `map §2` R2 (no permanent control node) and offline peer autonomy (`map §15` D33, D50).
- **Local Group Policy (`LGPO.exe`):** Part of the [Microsoft Security Compliance Toolkit](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10) (updated `2025-08-18`), `LGPO.exe` automates non-domain-joined local policy by importing/exporting binary `Registry.pol` files, security templates, Advanced Auditing backups, and `"LGPO text"` files (paired with `Policy Analyzer` and `SetObjectSecurity.exe`). However, it is a proprietary binary download with no declarative JSON diff, no structured drift/audit exit contract, and no package/service/file convergence. (Note that DSC v3 `v3.3.0` added a Group Policy template adapter, `#1686`, which would keep DSC v3 as the unified interface if GPO settings are ever required.)

### 2.5 Hybrid options (DSC v3 + Windows Hello / TPM 2.0 CNG / hardware tokens)

Because DSC v3 is purely a stateless local actuator, `tendcf`'s Windows trust layer separates cleanly into three orthogonal hybrid choices:

| Hybrid | Actuator | Owner signing / presence mechanism | Schema `v11` (`sig_alg: ["ed25519"]`) impact | Primary trade-off |
| --- | --- | --- | --- | --- |
| **H1 (Wrapped Ed25519)** | DSC v3 `.zip` | Windows one-shot helper unwraps a per-host Ed25519 seed (parallel to macOS `Ruling A` Branch A1 `tendcf-owner-sign`, `map §12`) | **Zero schema bump** (`ed25519` kept) | Windows Hello `KeyCredentialManager` does **not** provide raw P-256 ECDH key-agreement unwrap like Apple `CryptoKit` `SecureEnclave.P256.KeyAgreement`; DPAPI/TPM-sealed blobs lack a documented `.biometryCurrentSet`-equivalent biometric-only revocation guarantee |
| **H2 (Native Windows Hello / TPM CNG)** | DSC v3 `.zip` | `KeyCredentialManager.RequestSignAsync` (RSA PKCS#1 v1.5 + SHA-256) or `MS_PLATFORM_CRYPTO_PROVIDER` (CNG TPM KSP, RSA / ECDSA P-256) | **Requires `sig_alg` schema bump** (two-frontier review, `Branch A2`-style) | Native non-exportable TPM key, **but** Hello requires MSA/Entra ID, falls back to software without TPM, allows PIN (not biometric-only), resets delete keys, and public docs do not guarantee fresh non-cacheable per-signature authorization on PCP |
| **H3 (Offline PIV/FIDO2 Ed25519 token)** | DSC v3 `.zip` | Hardware token (e.g., YubiKey firmware 5.7+ PIV Ed25519 with `--touch-policy always`, matching `map §12` item 3 design note) | **Zero schema bump** (`ed25519` kept) | Strongest cross-platform physical presence + hardware non-exportability; requires external token (unsuited as sole default if touchless laptops are expected; attestation still unverified in this repo) |
| **H4 (DSC v3 + WinGet leaf)** | DSC v3 `.zip` + optional `Microsoft.WinGet/Package` | Any of H1–H3 above | Same as chosen H1–H3 | Adds package convenience at the cost of WinGet's AppX/MSIX, Windows Server 2019/2022/Core exclusions, and Microsoft telemetry opt-out burden |

---

## 3. Structured trade-off matrix

| Criterion | Option A1: CFEngine Enterprise (Windows MSI) | Option A2: CFEngine Community (source / Cygwin / WSL) | Option B1: PowerShell DSC v3 (`dsc.exe` `.zip`) | Option B2: WinGet Configure (`v3` / `dscv3`) | Option B3: Intune / MDM CSPs (incl. WMI Bridge) | Option B4: AD GPO / Local `LGPO.exe` | Hybrid: DSC v3 + `tendcf-validate` + Hello/TPM/PIV |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Step-9 consent & local presence (`sig_alg` / `v11`)** | Conflicts: hub/executor model; no consent helper or Ed25519 ceremony | No native Windows build; WSL isolates guest from Windows host | Actuator only; delegates Step 9 to `tendcf-validate` (clean separation) | Interactive UAC UX, but lacks cryptographic `briefing_sha256`/nonce binding | **Incompatible:** remote admin push; no owner-sovereign consent ceremony | **Incompatible** (AD GPO push) / none (`LGPO.exe`) | **Best fit for H3 (PIV Ed25519) or H1** (`v11` kept); H2 requires `sig_alg` bump + two-frontier review |
| **Independent rollback anchor** | None (LMDB local state only) | None | None built in; `tendcf-validate` must own anchor externally | None built in | Cloud compliance state only | None | **Open gap:** requires secondary volume or external witness (TPM NV lacks supported app lifecycle; §3.1) |
| **Non-blocking convergence / no daemon (`D45`)** | Fails: expects `CfengineNovaExec` resident executor; 5-min daemon | N/A (not natively supported) | **Best fit:** stateless CLI, no LCM; Task Scheduler invokes `tendcf-validate` | Poor in Session 0/`SYSTEM` (AppX/per-user registration); COM remoting | Fails: cloud check-in (up to 8 h transition delay) | AD GPO background refresh; `LGPO.exe` manual | **Best fit:** Task Scheduler -> `tendcf-validate` -> `dsc.exe` (zero resident daemon) |
| **Drift / repair / `doctor` 5-value `halt_status`** | Enterprise-only Windows services/registry (`REG_SZ`/`EXPAND_SZ`/`DWORD`); hub diffs | No native Windows `services:` or `ms_registry` | **Strong:** `dsc config test` (JSON), `set --what-if`, `export`, exit codes `0`–`6` | Delegates to `dscv3`; adapted v2 PSDSC `~30–228 s`/resource | Portal compliance / MDM sync; no local read-only `doctor` | `Policy Analyzer` / `gpresult`; no JSON drift contract | **Strong:** `tendcf-validate` maps `dsc config test` JSON + exit codes onto `doctor` display enum |
| **Stage 7 JSONL audit & redaction (`tools/audit_log.py`)** | Proprietary Enterprise hub PostgreSQL; not local JSONL | Manual/unusable on native Windows | `--trace-format json` + structured stdout feed `audit_log.py` closed allowlists (**never** `--trace-level trace`) | Verbose logs; not schema-bound to `tendcf` closed allowlists | Cloud audit logs only | Event Log / binary backups | **Strong:** `tendcf-validate` emits redacted `promise_outcome` / `consent_decision` rows (no raw DSC stdout) |
| **Packaging, Authenticode & TUF SHA-256 pinning** | Proprietary MSI; cannot apply `overlay/fork.json` | No official Windows packages; `MinGW-w64` outdated | **Best fit:** official GitHub `.zip` (`x86_64` + `aarch64`) with published SHA-256 digests; easy TUF pin | MSIX/Store delivery; `APPEXECLINK` reparse-point edge cases (`#6304`) | OS/cloud-managed; unpinnable | SCT manual download; unversioned binary | **Best fit:** TUF pins `dsc.exe` `.zip` + Authenticode + `tendcf-validate` signed via Artifact Signing / OV / SignPath (§3.2) |
| **License (`GPL-3.0-or-later` / `REUSE.toml`)** | **Incompatible** (proprietary; free `<25` agents, paid `>=25`) | `GPL-3.0-only` + linking exception (`core`); unusable natively | **Compatible (MIT)** | **Compatible (MIT)** | **Incompatible** (proprietary cloud service) | Proprietary binary tools (`SCT`) | **Compatible** (MIT `dsc.exe` + `GPL-3.0-or-later` `tendcf`) |
| **GitHub Actions `windows-latest` CI testability** | Poor: no free native Community build; Enterprise lacks Server 2022/2025 | Poor: WSL tests Linux, not Windows host | **Excellent:** unzip `DSC-3.3.0-x86_64-pc-windows-msvc.zip` on `windows-latest` / `windows-2025` (plus `windows-11-arm`) | Moderate: preinstalled on newer images, but Server vs client SKU gaps; no Server Core | **Not testable** hermetically (needs Entra/Intune tenant) | **Not testable** hermetically (AD GPO needs DC); `LGPO.exe` downloadable only | **Good** for `dsc.exe` + validator logic; physical TPM/Hello biometrics untestable on hosted runners |
| **Supported OS / ARM64 coverage** | Win 2012/2016/2019 `x86-64` only (no Win 10/11, 2022/2025, ARM64) | Linux only (binaries); WSL Linux guest | Win `x86_64` & `aarch64` (`.zip` + `.msixbundle`), cross-platform | Win10 1809+, Win11, Server 2025 (2019/2022 experimental; no Server Core) | Win10/11 Pro/Enterprise (Entra/Intune SKU) | Win10/11, Server 2016–2025 (`SCT`) | Same as DSC v3 (`x86_64` + `aarch64`) |

### 3.1 Step-9 presence, rollback anchors, and POSIX-to-Win32 validator gaps

- **Windows Hello / TPM 2.0 CNG vs macOS Touch ID (`.biometryCurrentSet`):**
  - On macOS (`map §12` `2026-12-11` erratum), `Ruling A` Branch A1 uses a one-shot Swift helper (`tendcf-owner-sign`) whose `CryptoKit` `SecureEnclave.P256.KeyAgreement` key is bound to `[.privateKeyUsage, .biometryCurrentSet]` with `touchIDAuthenticationAllowableReuseDuration = 0`, no passcode/Watch fallback, and unwraps a per-host `v11` Ed25519 seed.
  - On Windows, [`Windows Hello`](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello) documents **four concrete mismatches** with Branch A1: (1) enabling Hello requires connecting a Microsoft Entra ID account or Microsoft Account in Windows settings; (2) `KeyCredentialManager.RequestSignAsync` signs using **RSA (`RSASSA-PKCS1-v1_5` + SHA-256)** rather than Ed25519 or raw P-256 ECDH unwrap; (3) without an onboard TPM, Hello falls back to **software-protected keys**; and (4) `UserConsentVerifier` and Hello accept PIN or biometric gestures (no documented strict biometric-only revocation equivalent to `.biometryCurrentSet`), and a PIN reset wipes stored keys.
  - Per [CNG Key Storage Providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) (updated `2026-11-16`), the **Microsoft Software KSP** and **Smart Card KSP** document DH/DSA/ECDH/ECDSA (`P256`/`P384`/`P521`) and RSA; the preview **Microsoft Pluton KSP** (Windows Insider build `26340.10013`) documents RSA-2048, ECDSA `P256`/`P384`, AES, and HMAC — **Ed25519 is not listed**. The **Microsoft Platform Crypto Provider** (`MS_PLATFORM_CRYPTO_PROVIDER`) provides TPM-backed non-exportable keys integrated with CNG, which would still require a `sig_alg` schema bump ([`schema/approval-record.schema.json`](../../schema/approval-record.schema.json) lines `439`–`444` currently restrict `sig_alg` to `["ed25519"]`).
  - *Non-normative community forum caveat (observed via Microsoft Learn Q&A search snippets, not official SLA docs; to be re-verified directly against Microsoft specs if Windows enters design):* public Win32 docs do **not** establish that `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` on the TPM 2.0 Platform Crypto Provider guarantees fresh, non-cacheable per-signature authorization across handles/same-user processes, nor do they specify a supported application lifecycle (ownership, collision avoidance, retirement, `TPM2_NV_Certify`) for raw TBS-submitted TPM 2.0 NV monotonic counters.
- **Independent rollback anchor (vs Option B1 second APFS volume):**
  - On macOS, Option B1 (`map §12` erratum item 1) uses a dedicated second APFS volume excluded from Time Machine and Spotlight, checked by `st_dev` before any write.
  - Windows has no turnkey OS-managed app NV monotonic counter API (above). A future Windows port would therefore need to choose between: (a) a dedicated **secondary NTFS/ReFS volume or partition** checked by Win32 volume GUID / `GetVolumeInformationByHandleW` (excluding it from VSS/File History/cloud sync, with real unmount/reboot/stale-witness drills mirroring `N4`), or (b) an **external peer witness** (deferred to Stage 9 on other platforms).
- **Existing `tendcf` validator POSIX coupling (verified on `59aa374e`):**
  - Current Python validator modules contain **`204`** lines in [`tools/tendcf_validate.py`](../../tools/tendcf_validate.py), **`111`** lines in [`tools/v11_device_stage4.py`](../../tools/v11_device_stage4.py), and **`3`** lines in [`tools/v11_contract.py`](../../tools/v11_contract.py) matching `fcntl.flock`, `os.O_NOFOLLOW`, `os.fchmod`, `pwd.*`, `os.geteuid`, or `st_dev`.
  - A Windows port requires an explicit Win32 file-safety abstraction using `LockFileEx`, handle-based ACL/SID ownership checks (replacing `fchmod` / `geteuid` / `pwd.getpwnam`), reparse-point refusal (`FILE_FLAG_OPEN_REPARSE_POINT` + checking `FILE_ATTRIBUTE_REPARSE_POINT` for symlinks, junctions, and `IO_REPARSE_TAG_APPEXECLINK`), and volume-GUID identity checks (replacing `st_dev`/`st_ino`/`mnt_id`).
- **`doctor` and Stage 7 JSONL audit fit:**
  - [`schema/doctor-report.schema.json`](../../schema/doctor-report.schema.json) defines a platform-agnostic, display-only five-value `halt_status` (`self-clearing | needs-reconverge | needs-owner | needs-release | integrity`). DSC v3's `dsc config test` JSON output and exit codes map cleanly to `needs-reconverge` (live drift) vs `integrity` (schema/resource/binary-hash failures), without exposing raw file contents.
  - [`tools/audit_log.py`](../../tools/audit_log.py) (lines `270`–`282`; companion [`tools/audit_index.py`](../../tools/audit_index.py) and [`tools/audit_spool_shipper.py`](../../tools/audit_spool_shipper.py) exist on `59aa374e`, while emitters remain unscheduled per [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md)) enforces **9 closed `EVENT_TYPES`** (`release_decision`, `consent_decision`, `promise_outcome`, `service_change`, `package_change`, `trust_change`, `lifecycle`, `tripwire`, `heartbeat`) and strict redaction allowlists (`FORBIDDEN_KEY_NAMES`). Only parsed outcome enums and opaque identifiers may enter `promise_outcome`; raw DSC stderr/traces (especially `--trace-level trace`) must never be written to the ledger.

### 3.2 Packaging, Authenticode signing, TUF, and `windows-latest` CI testability

- **Authenticode signing options for `tendcf`-built Windows binaries** ([Code signing options for Windows app developers](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options), updated `2026-11-10`):
  - **Azure Artifact Signing (formerly Trusted Signing):** `~$9.99/month`, no USB token required, GitHub Actions/ADO integration; **geographic limits** apply (organizations: USA, Canada, EU, UK; individuals: USA and Canada only). SmartScreen reputation builds over time.
  - **Traditional OV certificate:** `$150–300/year`, worldwide; since June 2023 requires HSM/hardware-token key custody; same SmartScreen reputation curve.
  - **EV certificate:** `$400+/year`; **no longer bypasses SmartScreen instantly** (removed in 2024 — same reputation behavior as OV).
  - **Microsoft Store (MSIX):** Free Store re-signing with no SmartScreen warnings, though less natural for a CLI/security tool requiring tight TUF pinning.
  - **SignPath Foundation:** Free OV-level code signing option for qualifying open-source projects via a managed pipeline (worth checking eligibility if `tendcf` ships Windows binaries publicly).
  - **Upstream `dsc.exe` TUF pinning:** Pinning `PowerShell/DSC`'s GitHub release `.zip` SHA-256 digest in `device-trust` / TUF targets (alongside verifying Microsoft's Authenticode signature on extracted `.exe` binaries and smoke-testing every manifest's executable exists) keeps supply-chain verification independent of the Store and avoids WinGet's MSIX alias path.
- **GitHub Actions Windows runners (`2026-12-19` status):**
  - `windows-latest` and `windows-2025` map to **Windows Server 2025**; **`windows-11-arm`** (Windows 11 Arm64) became GA and switched to Visual Studio 2026 in September 2026 ([`actions/runner-images#14602`](https://github.com/actions/runner-images/issues/14602)).
  - Version-specific labels `windows-2025-vs2026` and `windows-11-vs2026-arm` began deprecation in December 2026 in favor of `windows-latest`, `windows-2025`, and `windows-11-arm` (note: Microsoft originally announced a "Visual Studio 2027" rebrand for v18.12 and paused the naming change on Nov 30, 2026, keeping the product name Visual Studio 2026 in place — [`actions/runner-images#15373`](https://github.com/actions/runner-images/issues/15373)).
  - **What hosted Windows CI can test:** Downloading and SHA-256-verifying `DSC-3.3.0-x86_64-pc-windows-msvc.zip` (and `aarch64` on `windows-11-arm`), running hermetic offline `dsc config test` / `set --what-if` / `set` against temp registry keys (`HKCU\...`), temp files, and `Microsoft.Windows/Service` fixtures, verifying `tendcf-validate` Win32 locking/reparse-point refusal, and verifying `DSC_RESTRICTED_PATH` confinement.
  - **What hosted Windows CI cannot test hermetically:** Intune/MDM enrollment (needs Entra/Intune tenant), AD GPO (needs Domain Controller), client-SKU WinGet/Session-0 behavior on Server runners, physical TPM 2.0 attestation, and real Windows Hello biometric enrollment.

---

## 4. Lowest-TCB recommendation and Phase 4 placement

### Recommendation

1. **Selected target architecture (when scheduled):** **Option B1 — PowerShell DSC v3 standalone Rust `dsc.exe` (pinned GA `.zip` release, currently `v3.3.0`)** orchestrated by a Windows-ported pure-stdlib Python **`tendcf-validate`** and invoked on demand via **Windows Task Scheduler** (no resident daemon, no PowerShell dependency, no LCM, no CFEngine, no Intune/MDM).
2. **Schedule disposition (explicit):** **Keep [`frdminc/tendcf#154`](https://github.com/frdminc/tendcf/issues/154) in Phase 4 (`later` backlog)** with **zero impact on State 1–2**:
   - Zero changes to `schema/` or `D1` version allocations (Stage 6 Android retains `v12`, Darwin Slice 4 retains `v13+`, per `map §12` `2026-12-11` erratum item 4).
   - Zero changes to `overlay/fork.json`, `tools/`, `policy/`, or `.github/workflows/`.
   - Zero preemption of Phase 1 `U2` (macOS daily driver), Phase 2 State 1 (Android Stage 6, Stage 7 log archive, Stage 8 score/TUI), or Phase 3 State 2 (Linux/Omarchy/`nix-darwin`).

### Fail-closed blueprint (for when Phase 4 work is triggered)

When a concrete Windows host creates demand, any implementation PR must pass the applicable review tier (`docs/agents/review-rule-3.md`) and include:

1. **Native v3 resource allowlist only:** Compile approved canonical goal-file entries into canonical DSC v3 JSON targeting only allowlisted native resources (e.g., `Microsoft.Windows/Registry`, `Microsoft.Windows/Service`, `Microsoft.Windows/FirewallRuleList`, `Microsoft.Filesystem.File/Content`, environment variables). Explicitly **forbid** `Microsoft.DSC.Transitional/RunCommandOnSet`, `PowerShellScript`, `WindowsPowerShellScript`, legacy PSDSC adapters (`Microsoft.Adapter/*`, `Microsoft.DSC/PowerShell`, `Microsoft.Windows/WindowsPowerShell`), `Microsoft.DSC/Include`, and MCP/JSON-RPC server mode.
2. **Expression-injection refusal (mirroring `tools/projector.py:348`):** Reject DSC `[...]` expression syntax (or require a proven canonical escape oracle) inside projected literal string values so `envvar()`, `parameters()`, `variables()`, or `reference()` cannot execute post-approval.
3. **Confinement environment and offline pinning:**
   - Set **both** `DSC_RESTRICTED_PATH` and `DSC_RESOURCE_PATH` to an admin-/owner-controlled directory containing only the pinned DSC bundle (never ambient user `PATH`), and set `DSC_IGNORE_SETTINGS_FILE=1`.
   - Pin the GA `.zip` SHA-256 digest in `device-trust` / TUF targets, verify Microsoft's Authenticode signature on extracted executables, and run a manifest-to-executable completeness smoke test (guarding against regressions like [`PowerShell/DSC#1863`](https://github.com/PowerShell/DSC/issues/1863)).
   - Never capture `--trace-level trace` into logs or `tools/audit_log.py`.
4. **Win32 validator & custody gates (required operator rulings before coding):**
   - Win32 safety-primitive design review covering `LockFileEx`, handle-based ACL/SID ownership checks, reparse-point refusal (`FILE_FLAG_OPEN_REPARSE_POINT`), and independent rollback anchor semantics (secondary volume GUID vs external witness).
   - Owner-signing custody ruling: keep `ed25519` (`v11`-compatible H1 or H3 PIV token) **or** open a dedicated `Branch A2`-style two-frontier schema review if adding CNG P-256 / RSA (`H2`).
   - Windows binary Authenticode signing path (SignPath Foundation eligibility vs Azure Artifact Signing vs OV certificate).
   - Windows-specific `doctor` mapping and closed-allowlist Stage 7 `promise_outcome` emitter contract.

---

## 5. Verified primary sources (`2026-12-19`)

All URLs below were opened directly during research on `2026-12-19`:

| Area | Exact opened URL | Key verified facts (date shown on page) |
| --- | --- | --- |
| CFEngine platforms | <https://docs.cfengine.com/docs/lts/release-notes/supported-platforms/> | 3.27 LTS: Community Linux-only binaries; Enterprise Windows `2012, 2016, 2019` `x86-64` only (`2026-12-04`) |
| CFEngine Enterprise | <https://docs.cfengine.com/docs/lts/getting-started/01-installing-cfengine/general-installation/installation-enterprise/> | `<25` agents free, `license.dat` above 25; Windows `5 GB` LMDB disk guidance (`2026-12-04`) |
| CFEngine install | <https://docs.cfengine.com/docs/lts/getting-started/01-installing-cfengine/> | Recommends WSL (Ubuntu 24.04) on Windows (`2026-12-04`) |
| CFEngine `services` | <https://docs.cfengine.com/docs/lts/reference/promise-types/services/> | Windows `services:` Enterprise-only, no `on_demand`, `CfengineNovaExec` (`2026-12-04`) |
| CFEngine `databases` | <https://docs.cfengine.com/docs/lts/reference/promise-types/databases/> | `ms_registry` Enterprise-only; `REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD` only (`2026-12-04`) |
| CFEngine `core` | <https://github.com/cfengine/core> | GPL-3.0, autotools/POSIX C codebase (`812ae79`) |
| CFEngine `buildscripts` | <https://github.com/cfengine/buildscripts> | `MinGW-w64 OUTDATED needed for redmine#2932`; `libgnurx`/`pthreads-w32` Enterprise Windows; `WiX`, `FreeSSHd` (`430e983`) |
| CFEngine history | <https://cfengine.com/blog/2009/cfengine-3-on-windows/> | Native Win32 (no Cygwin) introduced in commercial Nova (`2009-11-16`) |
| CFEngine Windows blog | <https://cfengine.com/tags/windows/> | `findfiles` rewrite (3.24.0), Build modules for `winget`/capabilities/optional features, PowerShell in Enterprise |
| DSC v3 repo | <https://github.com/PowerShell/DSC> | MIT license, Rust `66.4%` / PowerShell `33.4%`, GA `v3.3.0`, active `main` (`9af1965`) |
| DSC v3 releases | <https://github.com/PowerShell/DSC/releases> | `v3.3.0` (`2026-09-17`, SHA-256 digests), `v3.4.0-preview.1`–`preview.5` notes |
| DSC v3 path hardening | <https://github.com/PowerShell/DSC/issues/1632> | `DSC_RESOURCE_PATH` narrowed; `DSC_RESTRICTED_PATH` added in `#1636` for `v3.3.0` (`2026-07-16`) |
| DSC v3 preview issue | <https://github.com/PowerShell/DSC/issues/1863> | Missing 12 Windows exes (incl. `windows_service.exe`) in `v3.4.0-preview.5` due to `#1826` (`2026-12-12`) |
| DSC v3 overview | <https://learn.microsoft.com/en-us/powershell/dsc/overview?view=dsc-3.0> | No PowerShell dependency, no LCM daemon, JSON/YAML docs (`2026-09-10`) |
| DSC v3 CLI | <https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/?view=dsc-3.0> | Exit codes `0`–`6`, `--trace-format json`, unsanitized `--trace-level trace` warning (`2025-03-26`) |
| DSC `config test` | <https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/config/test?view=dsc-3.0> | `--output-format json` / `pretty-json` / `yaml`, read-only check (`2025-07-04`) |
| DSC `config set` | <https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/config/set?view=dsc-3.0> | `--what-if` (`ExecutionType: WhatIf`), test-before-set (`2025-07-04`) |
| DSC `config export` | <https://learn.microsoft.com/en-us/powershell/dsc/reference/cli/config/export?view=dsc-3.0> | Live export for manifest-declared exportable resources (`2025-07-04`) |
| DSC built-in resources | <https://learn.microsoft.com/en-us/powershell/dsc/reference/resources/builtin?view=dsc-3.0> | Built-in resource list, deprecation of `Microsoft.DSC/PowerShell` & `Microsoft.Windows/WindowsPowerShell` (`2026-08-13`) |
| DSC functions | <https://learn.microsoft.com/en-us/powershell/dsc/reference/schemas/config/functions/overview?view=dsc-3.0> | `[func(...)]` expression syntax, `envvar()`, `parameters()`, `variables()`, `reference()` (`2025-07-04`) |
| WinGet CLI | <https://github.com/microsoft/winget-cli> | MIT, `1.30.320`, Win10 1809 / Win11 / Server 2025, 2019/2022 experimental, no Server Core, telemetry opt-out |
| WinGet Config v3 | <https://learn.microsoft.com/en-us/windows/package-manager/configuration/create-v3> | `dscv3` processor, `Microsoft.WinGet/Package`, `securityContext: elevated`, perf benchmark table (`2026-06-22`) |
| WinGet `#6304` | <https://github.com/microsoft/winget-cli/issues/6304> | `1.29.250` RC `IO_REPARSE_TAG_APPEXECLINK` error `1920` (fixed in `#6307`) |
| WinGet `#5966` | <https://github.com/microsoft/winget-cli/issues/5966> | Server 2022 experimental note; closed by reporter after `Repair-WinGetPackageManager` |
| Intune MDM authority | <https://learn.microsoft.com/en-us/intune/fundamentals/setup-mdm-authority> | Entra/Intune licensing, up to 8 h transition, 180-day cleanup (`2026-11-12`) |
| WMI Bridge Provider | <https://learn.microsoft.com/en-us/windows/client-management/using-powershell-scripting-with-the-wmi-bridge-provider> | `root\cimv2\mdm\dmmap` device/cross-user ops require `LocalSystem` (`SYSTEM`) (`2025-08-04`) |
| Security Compliance Toolkit | <https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10> | `LGPO.exe`, `Registry.pol`, `Policy Analyzer`, `SetObjectSecurity.exe` (`2025-08-18`) |
| Windows Hello | <https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello> | MSA/Entra req, RSA `RSASSA-PKCS1-v1_5`+SHA-256, software fallback without TPM, PIN reset deletes keys |
| CNG KSPs | <https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers> | Software/Smart Card/Platform Crypto/Pluton KSPs; documented algorithms (no Ed25519 listed) (`2026-11-16`) |
| Windows code signing | <https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options> | Artifact Signing `~$9.99/mo` geo limits, OV `$150–300/yr` HSM, EV `$400+/yr` lost instant bypass (2024), SignPath OSS (`2026-11-10`) |
| Actions `windows-11-arm` | <https://github.com/actions/runner-images/issues/14602> | `windows-11-arm` GA, VS 2026 default rollout Sep 2026 |
| Actions Windows labels | <https://github.com/actions/runner-images/issues/15373> | `windows-2025-vs2026` / `windows-11-vs2026-arm` consolidating into `windows-latest` / `windows-2025` / `windows-11-arm`; VS 2027 rebrand paused Nov 30, 2026 |

**Additional search-indexed Microsoft Learn Q&A threads consulted (non-normative; flagged in §3.1):**
- TPM 2.0 NV counter lifecycle/TBS caveats (`learn.microsoft.com/en-au/answers/questions/6083797`, Nov 26, 2026) and PCP per-signature authorization (`learn.microsoft.com/en-us/answers/questions/6083987`, Nov 26, 2026). Both surfaced via search snippets only and must be verified against official Microsoft support/spec documents before any Windows security design relies on them.

**Local repository files inspected at `59aa374e`:**
- [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (`map §0`, `§2`, `§8`, `§9`, `§12`, `§13`, `§15` D45–D50)
- [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md)
- [`../../overlay/fork.json`](../../overlay/fork.json)
- [`../../REUSE.toml`](../../REUSE.toml) and [`../../LICENSES/LicenseRef-CFEngine-core-GPL-3.0-only-linking.txt`](../../LICENSES/LicenseRef-CFEngine-core-GPL-3.0-only-linking.txt)
- [`../../schema/approval-record.schema.json`](../../schema/approval-record.schema.json) (`sig_alg` enum lines `439`–`444`)
- [`../../schema/doctor-report.schema.json`](../../schema/doctor-report.schema.json) (`halt_status` enum)
- [`../../schema/report-row.schema.json`](../../schema/report-row.schema.json)
- [`../../tools/projector.py`](../../tools/projector.py) (`EXPANSION_SEQUENCES` line `348`)
- [`../../tools/audit_log.py`](../../tools/audit_log.py) (`EVENT_TYPES` lines `270`–`282`, `FORBIDDEN_KEY_NAMES`)
- [`../../tools/tendcf_validate.py`](../../tools/tendcf_validate.py), [`../../tools/v11_device_stage4.py`](../../tools/v11_device_stage4.py), [`../../tools/v11_contract.py`](../../tools/v11_contract.py) (POSIX primitive counts)
