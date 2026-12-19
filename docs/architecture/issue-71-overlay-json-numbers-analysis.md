# Issue #71: Overlay JSON numbers — comparative analysis and decision memo

**Date:** 2026-12-19.
**Scope:** [frdminc/tendcf#71](https://github.com/frdminc/tendcf/issues/71) and [frdminc/tendcf#3](https://github.com/frdminc/tendcf/issues/3), evaluated at `tendcf` `59aa374e` (`origin/master`).
**Status:** Decision memo — **recommend keeping the 2026-11-17 ruling (defer)**, with explicit revisit triggers updated for current upstream drift and Schema v11.

This memo records live verification of upstream `cfengine/core` and `NorthernTechHQ/libntech`, a complete audit of numeric fields crossing the `host_specific.json` → CFEngine CMDB boundary, and the updated case for and against carrying the fork's JSON-number patch series (register B-4, B-10, B-11, and the core `rlist.c` / `iteration.c` fix) in `overlay/`. It does not modify `overlay/`, `docs/architecture/upstream-overlay.md`, `policy/`, `schema/`, or `tools/`.

*(Path note: overlay patches live in `overlay/core/*.patch` and `overlay/libntech/*.patch` with manifests at [`overlay/overlay.json`](../../overlay/overlay.json) and [`overlay/fork.json`](../../overlay/fork.json); there is no `overlay/patches/` directory.)*

## 1. Executive summary

- **Upstream status (2026-12-19): unchanged — all numeric defects remain open on both upstream `master` branches.** Neither `NorthernTechHQ/libntech#294` nor `cfengine/core#6314` was merged or superseded; both were closed unmerged on 2026-08-19 in the bulk review-volume closure. The only subsequent `libutils/json.c` commit upstream (`6e7a8e3818`, PR `#303`, merged 2026-12-18) changes UTF-8 string encoding only.
- **Boundary audit: zero projected fields reach the vulnerable code paths today.** Across `schema/**/*.json`, there are 60 `"type": "integer"` fields and 0 `"type": "number"` fields. Only 2 integer fields cross into `host_specific.json` (`pre_action.expect_exit` in `0..255` and `pre_action.timeout_seconds` in `1..3600`), both nested inside the object container `vars.tendcf_interlock.<id>.pre_action`. None of Schema v11's 3 new integer fields project. `tools/projector.py` rejects floats (including `1.0` and `1e5`), non-canonical `-0`, and integers outside `[-(2^53)+1, 2^53-1]`.
- **Production exposure:** Linux CI and hosts build the full fork pinned in [`overlay/fork.json`](../../overlay/fork.json) (`403faf88f83e`, `libntech` submodule `e7f582f0e7e5`), which already carries B-4, B-10, B-11, and the core rendering fixes plus the `cmdb_test` numeric unit test (`frdminc/core#105`). Only a consumer building upstream + `overlay/` *and* feeding it a hand-edited `host_specific.json` with a top-level bare scalar or primitive array containing `1e5`, `>LONG_MAX`, or a multi-decimal real encounters the gap.
- **Recommendation: keep deferred** (reaffirm the 2026-11-17 ruling recorded in commit `e003445f` / PR `#73` and the 2026-12-18 `#71` update). Do not open a standalone PR solely to port B-4/B-10/B-11/`rlist.c` into `overlay/`. Revisit and bundle them only under the explicit triggers in §6 — most realistically during the impending `overlay/core` base bump forced by weekly `overlay-drift` already failing since 2026-11-23 on `cmdb.c` → `host_data.c`.

## 2. Current upstream status of numeric handling gaps

All upstream lines and SHAs below were fetched directly via `gh api` on 2026-12-19 against:

- `NorthernTechHQ/libntech` `master`: `5cc96fa8b00b8348ffd1e8a5c5958883843e9cce` (7 commits ahead of overlay base `0c0620d6c5f8f8d1cae212f084b021cff0b86ce6`).
- `cfengine/core` `master`: `812ae79e64b3865d3fe422428f15ae265a14c2f9` (371 commits ahead of overlay base `a0bca6aaf310515f69fef60e6c56b3e60bd337ac`; pins `libntech` submodule `a453e5bc361b76c7c88fd653cb78be5907c58a07`).
- Pinned fork (`overlay/fork.json`): `frdminc/core` `tendcf-integration` at `403faf88f83ecac541cb435c91fb8c99ae2f96b6` (bumped in `frdminc/tendcf#215`, merged 2026-12-16), `frdminc/libntech` submodule at `e7f582f0e7e5a8e8a55164d08936b112ca8122d4`.

### 2.1 Closed upstream PRs and exact commit history

| Repo / PR | Register / Jira | Status | Diff size & files | Commits |
| --- | --- | --- | --- | --- |
| [NorthernTechHQ/libntech#294](https://github.com/NorthernTechHQ/libntech/pull/294) (`fix/json-number-handling`) | B-4, B-10, B-11 / `CFE-4724` | Closed unmerged 2026-08-19 (`cfengine/core#6293#issuecomment-5340989869`) | `+287 / -19` across 3 files: `libutils/json.c` (`+36/-9`), `libutils/mustache.c` (`+7/-10`), `tests/unit/json_test.c` (`+244/0`) | [`f9d461d9e6`](https://github.com/NorthernTechHQ/libntech/commit/f9d461d9e695351f06238073414a8aa5ab427f1c) (B-4 render), [`6c618d5fdd`](https://github.com/NorthernTechHQ/libntech/commit/6c618d5fddd3bdb7b2d3ed38869a5de360dbe202) (B-4 test), [`59d7c03f11`](https://github.com/NorthernTechHQ/libntech/commit/59d7c03f11a19434f2c8de0342411c4a081dcc18) (B-10 fatal exit), [`2ba0dae10d`](https://github.com/NorthernTechHQ/libntech/commit/2ba0dae10d3595ce45404f500a52949bc1266862) (B-10 tests), [`796ca0b734`](https://github.com/NorthernTechHQ/libntech/commit/796ca0b734bb01497b9c1b1d2ff12559e1c46a8e) (B-11 `JsonCopy()`), [`eda43f00db`](https://github.com/NorthernTechHQ/libntech/commit/eda43f00dbd0f9db1df83373b81168ab636b8769) (`JsonSelect()` oversized index) |
| [cfengine/core#6314](https://github.com/cfengine/core/pull/6314) (`fix/json-number-rendering`) | B-10 core half / `CFE-4737` (dup `CFE-4725`) | Closed unmerged 2026-08-19 (`cfengine/core#6293#issuecomment-5340989869`) | `+92 / -25` across 5 files: `libpromises/rlist.c` (`+6/-11`), `libpromises/iteration.c` (`+4/-9`), `libpromises/generic_agent.c` (`+11/-1`), `libenv/unix_iface.c` (`+12/-4`), `tests/unit/rlist_test.c` (`+59/0`) | [`c35bb04743`](https://github.com/cfengine/core/commit/c35bb0474338a935a881c930158fd8db82011dc0) (list & iteration lexemes), [`2c8c6d4c78`](https://github.com/cfengine/core/commit/2c8c6d4c78dbb8aeacecf06685637c75e2f20c6e) (`unix_iface.c` & validated timestamp), [`13fff92dca`](https://github.com/cfengine/core/commit/13fff92dcaba72fe8e2cf1a2b0882de89316c068) (`rlist_test.c` >`long` coverage) |

All 6 `libntech#294` commits are merged on `frdminc/libntech` (`f7bf8964c9`, present at `e7f582f0e7e5`), and the `rlist.c` / `iteration.c` lexeme changes are present on `frdminc/core` at `403faf88f83e` (`rlist.c:1728-1736`, `iteration.c:699-705`). Notice that `#6314` is wider than `rlist.c` alone: it also fixed `SeqAppendContainerPrimitive()` in `iteration.c` plus two non-CMDB `JsonPrimitiveGetAsInteger()` sites (`unix_iface.c` default-route metric and `generic_agent.c` policy-validated timestamp, the latter area later refactored by `#6484`).

### 2.2 Per-site status on upstream `master` vs overlay vs fork

| Code site | Upstream `master` (2026-12-19) | Upstream + `overlay/` (4 core + 9 libntech) | Pinned fork (`403faf88f83e` / `e7f582f0e7e5`) |
| --- | --- | --- | --- |
| `libntech` `libutils/json.c` `JsonPrimitiveToString()` | **Vulnerable** (`:803-833`): calls `StringFromLong(JsonPrimitiveGetAsInteger(...))` (`:817`) and `StringFromDouble(JsonPrimitiveGetAsReal(...))` (`:821`). | **Vulnerable** (unchanged by `overlay/libntech/0001..0009`). | **Fixed** (`:857-886`): returns `xstrdup(JsonPrimitiveGetAsString(primitive))`. |
| `libntech` `libutils/json.c` `JsonPrimitiveGetAsInteger()` | **Fatal exit** (`:844-851`): calls `StringToLongExitOnError()` (`:850`, `libutils/string_lib.c:652`). | **Fatal exit**. | Callers avoid it on render paths; still exits only on direct integer callers. |
| `libntech` `libutils/string_lib.c` `StringFromDouble()` | **`%.2f` truncation** (`:922-925`). | **`%.2f` truncation**. | Bypassed by `JsonPrimitiveToString()` / `mustache.c` / `rlist.c` / `iteration.c`. |
| `libntech` `libutils/json.c` `JsonParseAsNumber()` | **Misclassifies exponents** (`:2489`): `if (seen_dot)` omits `seen_exponent`, so `1e5` and `1e-8` become `JSON_PRIMITIVE_TYPE_INTEGER`. Also accepts `1e2.3` (crashes `StringToDouble`). | **Partially hardened** by `overlay/libntech/0009` (`641f8120c7ec`): refactored into `JsonParseAsNumberMode(..., strict)`, rejects `1e2.3` unconditionally in both strict and lenient modes, and rejects `-00`/`-01` in strict mode. Still uses `if (seen_dot)` (`1e5` remains `INTEGER`). | **Fixed** (`:2869-2952`): `1e2.3` rejected and `if (seen_dot || seen_exponent)` (`:2941`) classifies exponents as `REAL`. |
| `libntech` `libutils/json.c` `JsonPrimitiveCopy()` (B-11) | **Lossy/fatal copy** (`:238-265`): rebuilds via `JsonIntegerCreate()` / `JsonRealCreate()` (`%.4f`). | **Lossy/fatal copy**. | **Fixed** (keeps parsed lexeme via `libntech#294` commit `796ca0b734`). |
| `libntech` `libutils/json.c` `JsonSelect()` | **Fatal exit** (`:949`): `StringToLongExitOnError(index)`. | **Fatal exit**. | **Fixed** (checked `StringToLong()`, `eda43f00db`). |
| `libntech` `libutils/mustache.c` `RenderVariablePrimitive()` | **Vulnerable** (`:391,399`): uses `StringFromLong()` / `StringFromDouble()`. | **Vulnerable**. | **Fixed** (emits parsed lexeme). |
| `core` `libpromises/rlist.c` `RlistAppendContainerPrimitive()` | **Vulnerable** (`:1719-1750`): calls `StringFromLong(JsonPrimitiveGetAsInteger(...))` (`:1730`) and `StringFromDouble(JsonPrimitiveGetAsReal(...))` (`:1737`). | **Vulnerable** (no `overlay/core` patch touches `rlist.c`). | **Fixed** (`:1728-1736`): `RlistAppendScalar(list, JsonPrimitiveGetAsString(primitive))`. |
| `core` `libpromises/iteration.c` `SeqAppendContainerPrimitive()` | **Vulnerable** (`:697-715`): calls `StringFromLong()` (`:701`) and `StringFromDouble()` (`:707`). | **Vulnerable**. | **Fixed** (`:699-705`): `SeqAppend(seq, xstrdup(JsonPrimitiveGetAsString(primitive)))`. |

*Note on `storejson()` / `JsonWriteCompact()`:* `storejson()` emits parsed numeric lexemes directly without calling `JsonPrimitiveToString()`, `StringFromLong()`, or `StringFromDouble()`, so container serialization is unaffected on both builds (as noted in `libntech#294`'s `JsonPrimitiveToString()` patch comment).

### 2.3 Related upstream activity since 2026-08-15 (affecting rebase context)

No upstream commit or PR since 2026-08-15 addresses JSON number classification or rendering, as verified by `gh api` commit histories and `gh search prs` on both repositories:

- **`NorthernTechHQ/libntech`**: PR [`#303`](https://github.com/NorthernTechHQ/libntech/pull/303) ([`6e7a8e3818`](https://github.com/NorthernTechHQ/libntech/commit/6e7a8e3818b335fe2146ffbdd1e5cd0a57e860a6), merged 2026-12-18 as `5cc96fa8b00b`) updates `JsonObjectCreate()` and `JsonEncodeStringWriter()` to emit valid UTF-8 as-is. Zero commits touched `libutils/string_lib.c` or `libutils/mustache.c` after 2026-08-01.
- **`cfengine/core`**:
  - [`671d53ff07`](https://github.com/cfengine/core/commit/671d53ff07b967ee4098a7cff93e5022b3a21ef1) (2026-08-21, secrets tracking) changed `EvalContextVariableGet()` to 4 arguments and introduced `EvalContextVariableGetPlaintext()` — Risk R1 in [`upstream-overlay.md`](upstream-overlay.md) §5.
  - PR [`#6484`](https://github.com/cfengine/core/pull/6484) (merged 2026-11-17 as `01412a0f5a`; commit `f9f2f469f9`, 2026-11-09) refactored shared code from `cmdb.c` and `augments.c` into `libpromises/host_data.c` (and moved augments code out of `generic_agent.c`, removing 746 lines). `host_data.c:38` still calls lenient `JsonParseFile()`, not `JsonParseFileStrict()`.
  - PR [`#6507`](https://github.com/cfengine/core/pull/6507) (merged 2026-11-24 as `03bc9a3e23`; backports `#6522` for `3.24.x` merged 2026-11-26 and `#6523` for `3.27.x` merged 2026-11-25) merged B-20's skip-and-continue JSON `null` crash fix (`libpromises/cmdb.c:86-94`). `overlay/core/0002` keeps all-or-nothing refusal, so `#6507` does **not** retire `overlay/core/0002`.
  - **Live CI drift:** Because of `#6484`, weekly `overlay-drift` in `.github/workflows/check.yml` has failed for **four consecutive scheduled runs** (`2026-11-23` run `45236171873`, `2026-11-30` run `46493626279`, `2026-12-07` run `47901979528`, `2026-12-15` run `49441770589`): `core/0001` fails `git apply` at `libpromises/cmdb.c:67` against `origin/master`. `libntech` 9/9 still applied cleanly against `a453e5bc361b` on 2026-12-15, prior to `#303` merging on 2026-12-18 (not yet re-checked by scheduled `overlay-drift`).

## 3. Audit of numeric fields crossing `host_specific.json` → CFEngine CMDB

### 3.1 Schema inventory (`schema/**/*.json`)

A recursive scan of every JSON schema under `schema/` (including `schema/compat/` and `schema/vendor/fiefd-schemas/`) finds **60** `"type": "integer"` fields and **0** `"type": "number"` (float) fields:

| Schema group | Integer fields | Float (`"type": "number"`) | Crosses `host_specific.json`? |
| --- | --- | --- | --- |
| `schema/goal-file.schema.json` (Schema v11, Draft 2020-12) | 5 | 0 | **2 of 5** (nested object container only; see below) |
| `schema/compat/goal-file-v9.schema.json` | 2 (`expect_exit`, `timeout_seconds`) | 0 | **2 of 2** (same 2 fields on v9) |
| `schema/common.schema.json` | 4 (`contract_version`, `source_location.line`, base `expect_exit` default `0`, base `timeout_seconds` min `1` default `30`) | 0 | Only via tightened `goal-file.schema.json` constraints |
| All other schemas (19 files: `ai-review-attestation`, `approval-record`, `audit-envelope`, `branch-protection-attestation`, `ceremony-marker`, `doctor-report`, `first-release-bootstrap`, `goal-diff`, `import-verdicts`, `job-a-manifest`, `job-b-prime-approval`, `report-row`, `site-lock`, `site-trust-root`, `tuf-root`, `tuf-snapshot`, `tuf-targets`, `tuf-timestamp`, `vendor/fiefd-schemas/append-ledger/v1/schema.json`) | 49 (versions, counts, byte lengths, `2^53-1` safe-int sequence/timestamp caps) | 0 | **No** (never projected into `host_specific.json`) |

Exact classification of the 5 integer fields in `schema/goal-file.schema.json`:

| Field | Line | Range | Projected to `host_specific.json`? | Target CFEngine type & path |
| --- | --- | --- | --- | --- |
| `interlock_entry.pre_action.expect_exit` | `:856` | `0..255` | Yes (v9 & v11) | `CF_DATA_TYPE_CONTAINER` member `vars.tendcf_interlock.<id>.pre_action.expect_exit` |
| `interlock_entry.pre_action.timeout_seconds` | `:861` | `1..3600` | Yes (v9 & v11) | `CF_DATA_TYPE_CONTAINER` member `vars.tendcf_interlock.<id>.pre_action.timeout_seconds` |
| `artifact_tree_entry.file_count` | `:1282` | `1..65536` | **No** | — |
| `artifact_tree_entry.total_bytes` | `:1288` | `1..536870912` | **No** | — |
| `file_present.content.blob.size_bytes` | `:1353` | `0..16777216` | **No** | — |

[`tools/projector.py`](../../tools/projector.py) (`:665-777`) emits only string-valued fields (`state`, `bundle`, `owner`, `group`, `mode`, `source`, `target`, `conflict_policy`, `target_kind`) into `vars.tendcf_file` and `vars.tendcf_symlink`; none of Schema v11's 3 new integers cross the CMDB boundary.

### 3.2 Edge-case matrix: `1.0` vs `1`, scientific notation, `>2^53`, and `-0`

Production `data/host_specific.json` is re-projected from the validated goal file, SHA-256 checked against `release-meta.json`, and written atomically (`0600`) by `tools/tendcf_validate.py` (`:3667-3680`, `:24525`). [`tools/projector.py`](../../tools/projector.py) enforces RFC 8785 JCS via `rfc8785.dumps` or its stdlib fallback (`:175-176`, `:265-273`, `:317-321`) and validates bytes in `check_projection()` (`:801-1290`, float refusal at `:1227-1234`, `N-7, E-8`).

Probing `projector.check_projection()` directly at `59aa374e`:

| Edge case | Draft 2020-12 JSON Schema | `tools/projector.py` (`check_projection`) | `policy/tendcf_services.cf` | Upstream + `overlay/` `LoadCMDBData()` |
| --- | --- | --- | --- | --- |
| Ordinary integer (`1`, `0`, `30`) | Accepts | **0 findings** (serialized via `str(n)`) | Accepted if `timeout_seconds` in `1..3600`, `expect_exit` in `0..255` | Object container (`CF_DATA_TYPE_CONTAINER`): unaffected by B-4/B-10/`rlist.c` |
| `1.0` vs `1` | Matches `"type": "integer"` (zero fractional part) | **Refused (2 findings)**: non-JCS-canonical bytes + `isinstance(node, float)` (`N-7, E-8`) | Rejected by anchored integer regex (`:925-934`) | Container bypasses `JsonPrimitiveToString()`; a hand-edited top-level scalar/slist installs `"1.00"` (`StringFromDouble()`) instead of `"1.0"` |
| Scientific notation (`1e5`, `1e-8`, `1e2.3`) | `1e5` matches `"integer"` mathematically; `1e-8` fails; `1e2.3` invalid JSON | **Refused (2 findings)**: non-JCS-canonical + Python `json.loads` yields `float` (`N-7, E-8`) | Rejected by regex (`:925-934`) | `1e2.3` rejected by `overlay/libntech/0009`; top-level `vars` scalar/slist `1e5` or `1e-8` triggers **`StringToLongExitOnError()` exit** in `GenericAgentDiscoverContext()` before policy runs |
| `>2^53` integers (`2^53`, `2^63`) | Matches `common.schema.json` `expect_exit` (no max); rejected by `goal-file.schema.json` (`0..255` / `1..3600`) | **Refused (1 finding)**: `ValueError: exceeds safe integer domain for JSON floats` (`_JCS_INT_MAX = 2^53 - 1`, safely inside 64-bit `long`) | Regex rejects out-of-range ints (`islessthan` deliberately avoided per `:837-839` because CFEngine `and()` does not short-circuit) | Hand-edited top-level `vars` scalar/slist `>= 2^63` (or `> 2^31 - 1` on 32-bit `long`) triggers **`StringToLongExitOnError()` exit** before policy runs |
| `-0` / `-0.0` | `-0` matches `"integer"`; `-0.0` matches `"integer"` | **Refused**: `-0` yields 1 finding (non-JCS-canonical; JCS emits `0`); `-0.0` yields 2–3 findings (non-canonical + float) | Regex rejects `-0` (expects `0` or `[1-9]...`) | Not a crash; note fork's `cmdb_test.c:1062-1068` pins `-0` installing verbatim as `"-0"` (which differs from JCS `0`) |

All checked-in non-broken fixtures (`examples/host_specific.json`, `examples/policy/host_specific-interlock-blocked.json`, `examples/v11/goal-file.json`, `examples/v11/ordinary-goal-file.json`, `deploy/darwin/canary/host_specific.json`, and all `tests/policy/fixtures/*.json`) were scanned and contain **0** floats, **0** exponents, **0** `>2^53` integers, and **0** `-0` tokens.

### 3.3 Policy consumption (`policy/tendcf_services.cf` and `policy/templates/`)

- `tendcf_cmdb` (`:184-367`, `:503-593`) reads `host_specific.json` with `readjson("$(file)", 5242880)` and requires every `vars.<key>` to be an object container matching `storejson("data:variables.<key>")`. Top-level scalars and primitive arrays are refused *when policy runs* — **except** that `LoadCMDBData()` executes in `GenericAgentDiscoverContext()` *before* any bundle, so a hand-edited top-level `1e5` or `>LONG_MAX` exits `cf-agent` before `tendcf_cmdb` can report it.
- `tendcf_interlock_run` (`:833-961`) validates `timeout_seconds` and `expect_exit` with anchored pure regexes over both the scalar string and `storejson(pre_action)`, then passes them as strings to `exec_timeout => "$(timeout)"` (`tendcf_interlock_contain`, `:2588`) and `kept_returncodes`/`repaired_returncodes => { "$(code)" }` (`tendcf_interlock_result`, `:2814-2815`).
- Both shipped Mustache templates (`policy/templates/launchd.plist.mustache`, `policy/templates/systemd.service.mustache`) render only `tendcf_service` fields (`id`, `command`, `run_as`, `launchd_session_type`, `working_dir`, booleans `run_at_load`/`keep_alive`, `restart`, `wanted_by`) — **zero numeric fields**.

## 4. Case FOR and AGAINST carrying the numeric series in `overlay/`

### 4.1 Case FOR carrying B-4 / B-10 / B-11 / `rlist.c` (`+` `iteration.c`)

1. **Closes the parity gap in `upstream-overlay.md` §7.** "Upstream plus `overlay/` matches the pinned fork" becomes true for bare JSON numbers too, retiring the §7 caveat and the corresponding note in `overlay/overlay.json`.
2. **Eliminates pre-policy `cf-agent` exit on hand-edited files.** A hand-edited or third-party `host_specific.json` containing a top-level `1e5` or `>LONG_MAX` scalar or primitive array would load as a string lexeme and be refused/reported cleanly by `tendcf_cmdb`, rather than calling `StringToLongExitOnError()` in `GenericAgentDiscoverContext()` before policy runs (no partial install either way, but policy-level diagnostics are strictly better).
3. **Lower test-authoring cost than on 2026-11-17.** Since 2026-11-25/29, `overlay-build` runs `json_test` and `cmdb_test` under ASan/UBSan/LSan, and `frdminc/core#105` (`b1d8b3652`, `tendcf#136`) already wrote `test_numbers_install_as_written` (`tests/unit/cmdb_test.c:1000-1140`), shrinking the fixture cost previously cited as Con #4 on `#71`.
4. **Modest raw diff size.** `libntech#294` is `+287/-19` (only `+43/-19` non-test lines across `json.c` and `mustache.c`) and the CMDB-relevant subset of `core#6314` (`rlist.c` + `iteration.c`) is `+10/-20` non-test lines.
5. **Prevents repeated review rediscovery.** Independent reviews (PR `#65` MED1 and Fable A1) flagged this divergence twice; closing it eliminates a recurring review footnote.

### 4.2 Case AGAINST carrying the numeric series now

1. **Zero reach from any shipped or projected input.** All projected data passes through `projector.py` (which refuses floats, `1e5`, `-0`, and `>2^53-1`) into object containers (`vars.tendcf_interlock`, `vars.tendcf_service`, and v11's string-only `vars.tendcf_file`/`vars.tendcf_symlink`). Schema v11 added 0 projected numerics. There have been zero user reports of `cf-agent` exits on hand-edited files.
2. **Violates `upstream-overlay.md` §2 load-bearing rule.** The overlay intentionally admits only patches load-bearing for shipped code. Shipped policy does not emit or consume top-level bare numbers, numeric primitive arrays, floats, exponents, or `>2^53` integers, and neither Mustache template renders a number.
3. **Permanent, fork-only rebase surface — with conflict already guaranteed.** Upstream closed `#294` and `#6314` unmerged with zero subsequent movement on numeric handling, so there is no upstream retirement path on the horizon. Worse, `overlay/libntech/0009` refactored `JsonParseAsNumber()` into `JsonParseAsNumberMode(..., strict)` and added `if (seen_exponent)` in `case '.':`, so `#294`'s 4th hunk cannot even be cherry-picked verbatim onto the current 9-patch `libntech` stack — it must be manually adapted and re-exported. On `core`, the `overlay/` base (`a0bca6aaf`) is 4 months / 371 commits behind upstream `master` and already needs a rebase across Risk R1 (`671d53ff07`) and `#6484` (`cmdb.c` → `host_data.c`, 4 consecutive red `overlay-drift` runs); adding more patches ahead of that base bump increases churn on the trust-boundary stack.
4. **Expanded semantic drift risk on `cmdb_test` / `overlay/` parity.** Taking `#294` also brings in `JsonSelect()` and `mustache.c` changes, and deciding whether to include `#6314`'s non-CMDB hunks (`unix_iface.c`, `generic_agent.c`/`augments.c`) expands scope beyond the CMDB loader. Also, the fork's `test_numbers_install_as_written` pins `-0` → `"-0"`, which would need explicit review if `overlay/` ever aims to align with JCS (`0`) rather than fork lexeme-preservation.
5. **The production Linux artifact already carries the fixes.** Under the 2026-10-29 operator ruling, Linux CI and hosts build `overlay/fork.json` (`403faf88f83e` / `e7f582f0e7e5`), which already includes B-4, B-10, B-11, `rlist.c`, and `iteration.c` (plus `core#105` test coverage). Since 2026-11-26, `overlay/fork.json` moved 5 times (`#126`, `#136`, `#157`, `#170`, `#215`) without touching `overlay/` patches.

## 5. Minor doc drift noted during audit (read-only; not edited here)

Three stale citations remain in [`docs/architecture/upstream-overlay.md`](upstream-overlay.md) (outside this task's owned-file scope):

- §7 errata stop at `bf78024be103` (2026-12-08) and do not yet list `frdminc/tendcf#215` / `403faf88f83e` (`e78587b`, 2026-12-16).
- Line 429 cites `tools/projector.py:523` for float refusal; on `59aa374e` it sits at `tools/projector.py:1227-1234` (as also noted in the 2026-12-18 `#71` comment).
- Lines 411 and 417 cite the older fork `libntech` pin `cc892efae`; current `overlay/fork.json`'s submodule pointer is `e7f582f0e7e5`.

## 6. Decision and trigger conditions for revisiting the 2026-11-17 ruling

**Recommendation:** **Keep deferred** — leave `overlay/` untouched for JSON numbers and retain the documented §7 caveat. This matches both the 2026-11-17 ruling (`e003445f`) and the 2026-12-18 `#71` re-evaluation comment.

Revisit and bundle B-4 / B-10 / B-11 + core `rlist.c` / `iteration.c` (adapted to `JsonParseAsNumberMode()` and accompanied by `test_numbers_install_as_written` from `frdminc/core#105`) if **any** of the following triggers fires:

1. **Imminent `overlay/core` base bump (most likely near-term trigger).** When the project rebases `overlay/core` off `a0bca6aaf` past `671d53ff07` (Risk R1) and `#6484` (`cmdb.c` → `host_data.c`) to clear the 4-week red `overlay-drift` check — and re-evaluates `overlay/libntech` against `#303` (`5cc96fa8b00b`) — evaluate bundling `#294` + the `rlist.c`/`iteration.c` hunks in that single re-export pass rather than as a separate churn cycle. *(Trigger 1 is an evaluation point, not an automatic mandate: only include them if the operator chooses to relax §2's load-bearing rule for parity.)*
2. **Projector or schema expansion.** `tools/projector.py` begins emitting floats, scientific notation, `-0`, integers outside `[-(2^53)+1, 2^53-1]`, or any top-level numeric `vars` scalar or numeric primitive array; or a future goal-file schema introduces `"type": "number"` or projects numeric metadata outside object containers.
3. **Policy or template numeric rendering.** A shipped Mustache template under `policy/templates/` begins rendering a numeric field directly, or shipped policy drops the anchored regex validation in `tendcf_interlock_run` in favor of numeric comparison functions over unvalidated inputs.
4. **Operational incident.** Any operator or user reports a `cf-agent` `StringToLongExitOnError()` exit or `%.2f` truncation on an upstream + `overlay/` build (including from hand-edited or third-party `host_specific.json` files).
5. **Upstream movement.** Upstream `NorthernTechHQ/libntech` or `cfengine/core` merges a partial or reworked fix for `#294` / `#6314`, changing the retirement/rebase calculus (`tools/overlay.py retired --strict`).
