# Upstream `cfengine/core` and `NorthernTechHQ/libntech` overlay drift audit

**Date:** 2026-12-20. **Issue:** Refs #3 ([frdminc/tendcf#3](https://github.com/frdminc/tendcf/issues/3)).
**Audited `tendcf` base:** `4c193958272fb994d358e9d45317b3f7f0c8b2d9` (`master`).
**Scope:** read-only empirical drift and retirement audit of all 13 overlay
patches (`4` in `core`, `9` in `libntech`) against live upstream `origin/master`
and release tags, plus comparison with the pinned full-fork CI path in
[`overlay/fork.json`](../../overlay/fork.json). No files in `overlay/`,
`tools/`, or `.github/` are modified by this audit.

> **Note on patch count and canonical `libntech` URL:** While the initial
> 2026-10-09 overlay held 6 patches (`2` `core` + `4` `libntech`), subsequent
> errata documented in [`upstream-overlay.md`](upstream-overlay.md) §7 expanded
> [`overlay/overlay.json`](../../overlay/overlay.json) to **13 patches** (`4`
> `core` + `9` `libntech`) on the same pinned 2026-08-15 bases. The canonical
> upstream URL configured in `overlay/overlay.json` and
> [`.github/workflows/check.yml`](../../.github/workflows/check.yml) for
> `libntech` is `https://github.com/NorthernTechHQ/libntech` (with fork
> `https://github.com/frdminc/libntech`).

---

## 1. Executive summary

Both upstream `origin/master` branches now **DRIFT** on patch `0001` of their
respective series, while **zero** patches are reported as retirable by
`tools/overlay.py retired --strict`:

- **`cfengine/core`** (`origin/master` `812ae79e64b3`, 2026-12-16): `DRIFT` on
  `core/0001` at `libpromises/cmdb.c:67`, introduced on 2026-11-17 by merge
  `01412a0f5a12` (PR `#6484`, commit `f9f2f469f93d`), which moved shared JSON
  helpers into `libpromises/host_data.c`. Release tags `3.27.3-build2`
  (`cf78257eb700`) and `3.29.0` / `3.29.0-build3` (`73d79aec8487`) still pass
  textual `overlay.py check core` 4/4, though `3.29.0` already breaks compilation
  under risk R1 (`EvalContextVariableGet` signature split in `671d53ff07b9`).
- **`NorthernTechHQ/libntech`** (`origin/master` `5cc96fa8b00b`, 2026-12-18):
  **newly observed** `DRIFT` on `libntech/0001` at `libutils/json.c:977` and
  `tests/unit/json_test.c:1875`, introduced on 2026-12-18 by merge
  `5cc96fa8b00b` (PR `#303`, commit `6e7a8e3818b3`). That upstream commit
  implements raw UTF-8 emission in `JsonEncodeStringWriter()`, creating a direct
  semantic conflict with `0001`'s `\uXXXX` escaping in the encoder half while
  leaving `0001`'s `JsonDecodeStringWriter()` fixes unmerged. Prior upstream
  `a453e5bc361b` (the submodule pin currently used by `cfengine/core`
  `origin/master` and already merged into `frdminc/libntech`
  `tendcf-integration`) still passes `overlay.py check libntech` 9/9.

| Component | Patch file | Register / Ref | Pinned base SHA | Live upstream HEAD | `overlay.py check` vs `origin/master` | `overlay.py retired --strict` | Disposition |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `core` | `0001-Rejected-CMDB-data-now-names-the-offending-entry-and.patch` | `B-5a` (carrier; PR #6315 closed) | `a0bca6aaf310` | `812ae79e64b3` | **DRIFT** (`libpromises/cmdb.c:67`) | `keep` | Rebase when bumping `core.base` past `01412a0f5a12`; keep pinned on current base |
| `core` | `0002-Made-CMDB-loading-all-or-nothing-one-bad-entry-insta.patch` | `B-5b` replaced (`B-20`, `B-7`) | `a0bca6aaf310` | `812ae79e64b3` | Blocked behind `0001` (standalone: **FAIL** on `cmdb.c:23`, `13-null-values.cf{,.json}`, `15-*.cf.json`) | `keep` | Rework against `host_data.c`, PR #6507, and R1 (`EvalContextVariableGetPlaintext()`) on bump; **do not retire** (all-or-nothing R13 still unmerged) |
| `core` | `0003-Refused-unknown-keys-inside-CMDB-class-and-variable-.patch` | `#68` (fork PR djbclark/core#100) | `a0bca6aaf310` | `812ae79e64b3` | Blocked behind `0001`–`0002` (standalone: **FAIL** on `cmdb.c:690`, missing `cmdb_test.c`) | `keep` | Keep; re-apply after `0002` is rebased |
| `core` | `0004-Added-loader-level-embedded-NUL-fixture-to-cmdb_test.patch` | `#69` (fork PR djbclark/core#100) | `a0bca6aaf310` | `812ae79e64b3` | Blocked behind `0002`–`0003` (standalone: **FAIL** missing `cmdb_test.c`) | `keep` | Keep; test-only companion for `cmdb_test` |
| `libntech` | `0001-Fix-non-conformant-uXXXX-handling-in-the-JSON-string.patch` | `B-13` (carrier; PR #293 closed) | `0c0620d6c5f8` | `5cc96fa8b00b` | **DRIFT** (`libutils/json.c:977`, `tests/unit/json_test.c:1875`) | `keep` | Semantic conflict with PR #303 on encoder; keep decoder + `Utf8EncodeCodePointWriter()` on bump (or drop encoder half) |
| `libntech` | `0002-Fixed-the-JSON-string-parser-decoding-backslash-esca.patch` | `B-14` (PR #297 closed) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (standalone: applies, **won't compile** without `0001`'s `Utf8EncodeCodePointWriter()`) | `keep` | Keep; rebase alongside `0001` |
| `libntech` | `0003-Added-unit-tests-for-MustacheRender.patch` | `B-22` (carrier; PR #296 closed) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (applies cleanly alone and in `0002`–`0009` sequence) | `keep` | Keep; no upstream overlap |
| `libntech` | `0004-Fixed-a-log-truncation-format-bug-and-an-OOB-pointer.patch` | `B-23` (PR #298 closed) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (applies cleanly alone and in `0002`–`0009` sequence) | `keep` | Keep; no upstream overlap |
| `libntech` | `0005-Added-JsonParseStrict-and-JsonParseFileStrict.patch` | `B-24` (fork PR djbclark/libntech#11) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (applies cleanly alone and in `0002`–`0009` sequence) | `keep` | Keep; required by `core/0002` |
| `libntech` | `0006-Fixed-JsonParseFileStrict-missing-a-null-byte-in-the.patch` | `B-24` (fork PR djbclark/libntech#11) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (applies cleanly after `0005`) | `keep` | Keep; required by `core/0002` |
| `libntech` | `0007-Fixed-JsonParseAsString-reading-past-NUL-on-a-traili.patch` | `#66` (fork PR djbclark/libntech#12) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (applies cleanly alone and after `0006`) | `keep` | Keep; OOB read guard |
| `libntech` | `0008-Hardened-JsonParseStrict-against-non-JSON-forms-quad.patch` | `#67` (fork PR djbclark/libntech#13) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (applies cleanly after `0007`) | `keep` | Keep; strict JSON hardening |
| `libntech` | `0009-Tightened-JsonParseStrict-to-reject-remaining-non-RF.patch` | `#118` (fork PR djbclark/libntech#14) | `0c0620d6c5f8` | `5cc96fa8b00b` | Blocked behind `0001` (applies cleanly after `0008`) | `keep` | Keep; RFC 8259 tightening |

*Hermetic baseline checks verified at `4c193958272f`:* `tools/overlay.py lint`
reported `0 finding(s)`; `tools/overlay.py self-test` passed `21/21` assertions;
`tools/overlay.py check core` and `tools/overlay.py check libntech` against their
pinned bases passed `4/4` and `9/9`, respectively.

*`tools/overlay.py retired --strict` counts:* `core` scanned `255` non-merge
upstream commits in `a0bca6aaf310..origin/master` (`371` total commits);
`libntech` scanned `4` non-merge upstream commits in
`0c0620d6c5f8..origin/master` (`7` total commits). None matched by
`git patch-id --stable` or subject.

---

## 2. Exact upstream commits causing drift

### 2.1 `cfengine/core`: `libpromises/cmdb.c` drift (and related commits)

The manual Check workflow run reported in issue #3 (`b25e2a7ff825`, 2026-12-03)
and this audit's run against `origin/master` (`812ae79e64b3`, 2026-12-16) fail
on the exact same commit boundary, bisected empirically:

- `tools/overlay.py check core --against 01412a0f5a12^` (`a8ac0dc7e775`): **ok 4/4**.
- `tools/overlay.py check core --against 01412a0f5a12`: **DRIFT** on `core/0001`
  at `libpromises/cmdb.c:67`.

| Commit SHA | Date | Merge / PR | Subject | Relevance to overlay |
| --- | --- | --- | --- | --- |
| `f9f2f469f93d11c54abd943ee1418c248aac1945` | 2026-11-09 | `01412a0f5a12` (2026-11-17, PR #6484, `CFE-3658`) | `Moved shared code between augments.c and cmdb.c into host_data.c` | **Primary drift cause.** Removed `CMDB_VARIABLES_*`, `CMDB_CLASSES_*`, `CMDB_COMMENT_KEY`, `ReadJsonFile()`, `GetCMDBVariableRef()`, `GetTagsFromJsonTags()`, and `GetCMDBComment()` from `libpromises/cmdb.c` (`138` lines net removed) into new `libpromises/host_data.c` (`140` lines) and `libpromises/host_data.h` (`83` lines), shared with `libpromises/augments.c`. |
| `9e309c635a57a8c157af574daf57e61940c24bbd` | 2026-11-12 | `03bc9a3e23d3` (2026-11-24, PR #6507) | `Fixed crash on JSON null values in host_specific.json` | Adds `JSON_PRIMITIVE_TYPE_NULL` check inside `AddCMDBVariable()` (returning `false` per entry, keeping other valid entries installed) and creates `tests/acceptance/00_basics/06_host_specific_data/13-null-values.cf{,.json}` — **colliding** with `core/0002`'s all-or-nothing version of those files. |
| `671d53ff07b967ee4098a7cff93e5022b3a21ef1` | 2026-08-21 | PR #6304 (`a1bd31c5c841`, 2026-09-02) | `Added tracking of secret variables for later redaction` | **Compile-time drift (R1), invisible to `overlay.py check`.** Changes `EvalContextVariableGet()` in `libpromises/eval_context.h` from 3 arguments to 4 arguments (adding `bool get_secret`) and adds `EvalContextVariableGetPlaintext()`. Present in `3.29.0` and `origin/master`; absent in `3.27.3-build2`. |

Note also that PR #6484 added
`tests/acceptance/00_basics/06_host_specific_data/12-augments-no-override-class.cf{,.def.json,.json}`,
which shares the `12-` numeric prefix (no filename collision) with `core/0001`'s
`12-variable-references-name-offender.cf{,.json}`.

Tag ancestry verified against the live `cfengine/core` clone:

| Tag / Ref | SHA | Date | `01412a0f5a12` (PR #6484) | `03bc9a3e23d3` (PR #6507) | `671d53ff07b9` (R1 API) | `overlay.py check core` | `overlay.py retired --strict` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `3.27.3-build2` | `cf78257eb700` | 2026-10-16 | no | no | no (3-arg) | **ok 4/4** | `keep` 4/4 (`137` commits) |
| `3.29.0` | `73d79aec8487` | 2026-11-06 | no | no | **yes (4-arg)** | **ok 4/4** (textual only) | `keep` 4/4 (`185` commits) |
| `3.29.0-build3` | `73d79aec8487` | 2026-11-06 | no | no | **yes (4-arg)** | **ok 4/4** (textual only) | `keep` 4/4 (same commit) |
| `origin/master` | `812ae79e64b3` | 2026-12-16 | **yes** | **yes** | **yes (4-arg)** | **DRIFT** (`0001`) | `keep` 4/4 (`255` commits) |

Two additional commits between `a0bca6aaf310` and `origin/master` touched
`tests/unit/Makefile.am` (unrelated tests such as `package_watcher_test.c` and
`cf-reactor` watcher tests); `core/0002`'s one-line `cmdb_test` hunk in
`tests/unit/Makefile.am` still applied cleanly under `git apply --3way`.

### 2.2 `NorthernTechHQ/libntech`: `libutils/json.c` drift (new since 2026-12-18)

All commits in `0c0620d6c5f8..origin/master` (`5cc96fa8b00b`):

| Commit SHA | Date | Merge / PR | Subject | Overlap with overlay |
| --- | --- | --- | --- | --- |
| `79ed4783f516` | 2026-08-18 | `3c2147919c60` (2026-08-20, PR #295) | `Added BufferAppendFileContent()` | None (`overlay.py check` ok 9/9 at `3c2147919c60`) |
| `a05341cf5309` | 2026-11-20 | `a453e5bc361b` (2026-12-04, PR #301) | `Use strerror() for pthread error codes in mutex.c and threaded_queue.c` | None (`overlay.py check` ok 9/9 at `a453e5bc361b`) |
| `a2945ecb2e52` | 2026-11-20 | `a453e5bc361b` (2026-12-04, PR #301) | `Adapted sequence.h prototypes to take void arguments in C23` | Touches `tests/unit/json_test.c:2425` (`JsonNullCreate(true)` -> `JsonNullCreate()`); zero hunk conflict (`overlay.py check` ok 9/9 at `a453e5bc361b`) |
| `6e7a8e3818b335fe2146ffbdd1e5cd0a57e860a6` | 2026-12-15 | `5cc96fa8b00b` (2026-12-18, PR #303) | `Json parser now writes valid UTF-8 in JSON strings as-is instead of escaping each byte` | **Drift cause on `libntech/0001`.** Adds `Utf8IsContinuation` / `Utf8IsLead{2,3,4}` / `Utf8IsOverlong{3,4}` / `Utf8IsSurrogate` / `Utf8IsAboveMax` / `Utf8SequenceLength()` at `libutils/json.c:977`, updates `JsonEncodeStringWriter()` at line `1119` (`WriterWriteLen` for valid UTF-8, byte-by-byte `\u%04x` otherwise), and adds `test_string_escape_utf8()` at `tests/unit/json_test.c:1875` (`+114/-1` in `json.c`, `+73` in `json_test.c`). |

Bisection verified empirically: `overlay.py check libntech --against a453e5bc361b`
passes **9/9**; `--against 6e7a8e3818b3` reports **DRIFT** on `libntech/0001`.

---

## 3. Detailed hunk and semantic analysis

### 3.1 `core/0001` (`B-5a`, carrier)

`core/0001` starts its `libpromises/cmdb.c` hunk at line `67` using the last 3
lines of `ReadJsonFile()` (`return doc; }`) as leading context, then replaces
the two `ARG_UNUSED void *data` visitors and adds
`CheckCMDBDataForUnexpandedVars()`. Because `f9f2f469f93d` moved
`ReadJsonFile()` out of `cmdb.c` into `host_data.c`, plain `git apply` fails at
`libpromises/cmdb.c:67`.

Testing `git apply --3way` in a disposable detached worktree at
`cfengine/core` `origin/master` (`812ae79e64b3`):

- The 4 new acceptance test files (`12-variable-references-name-offender.cf{,.json}`
  and `15-variable-references-metadata-format.cf{,.json}`) applied cleanly.
- `libpromises/cmdb.c` produced **one conflict marker block** immediately after
  `CheckObjectForUnexpandedVars()`:
  - `ours` (`origin/master`): deleted `GetCMDBVariableRef()` (moved to
    `host_data.c` as `GetVariableRefFromDataKey()`).
  - `theirs` (`core/0001`): inserted `CheckCMDBDataForUnexpandedVars()` followed
    by the original unchanged `GetCMDBVariableRef()` as trailing context.
- Resolution is **structurally clean** for `core/0001` alone: keep
  `CheckCMDBDataForUnexpandedVars()` and drop the re-introduced
  `GetCMDBVariableRef()` (calling `GetVariableRefFromDataKey()` from
  `host_data.h`). Note: `core/0001`'s `CheckPrimitiveForUnexpandedVars` /
  `CheckObjectForUnexpandedVars` logic itself is not upstream and remains
  unmerged.

### 3.2 `core/0002` (`B-5b` replaced, load-bearing all-or-nothing loader)

In the `--3way` sequence after `core/0001` conflicted, `core/0002` could not
merge `libpromises/cmdb.c` because it remained unmerged in the index. Inspecting
the hunks directly shows **four real semantic/architectural conflicts** that
prevent a mechanical rebase:

1. **Moved shared helpers (`host_data.c` vs `cmdb.c`):** `core/0002` modifies
   four helpers that now reside in `libpromises/host_data.c` and are also called
   by `libpromises/augments.c`:
   - `ReadJsonFile()` -> `ReadJsonFileMode(..., bool strict)` calling
     `JsonParseFileStrict()` (`libntech/0005`–`0006`).
   - `GetCMDBVariableRef()` -> `GetVariableRefFromDataKey()` in `host_data.c`.
   - `GetTagsFromJsonTags()` -> adds a `bool *entry_valid` out-parameter in
     `core/0002` (upstream `host_data.c` has no out-parameter and logs+ignores
     invalid tags for both `augments.c` and `cmdb.c`).
   - `GetCMDBComment()` -> `GetCommentFromJsonData()` in `host_data.c` (same
     `&entry_valid` mismatch).
   Rebasing `core/0002` must either extend `host_data.h` without altering
   `augments.c` behavior or keep strict/out-param variants local to `cmdb.c`.
2. **Null-value handling (`03bc9a3e23d3`, PR #6507):** Upstream now checks
   `JsonGetPrimitiveType(data) == JSON_PRIMITIVE_TYPE_NULL` inside
   `AddCMDBVariable()` and returns `false` *per entry* (leaving other entries
   installed). `core/0002` validates null earlier in the prepare step, adds
   `assert(JsonGetPrimitiveType(data) != JSON_PRIMITIVE_TYPE_NULL)` before
   `JsonPrimitiveToString()`, and refuses the **entire file** (ruling R13).
3. **Exact test-file collision (`13-null-values.cf` and `13-null-values.cf.json`):**
   `git apply --3way` flagged both files with conflicts (`UU`): upstream's
   `13-null-values.cf` asserts per-entry rejection where `good_variables`,
   `good_vars`, `null_container`, `null_list`, and `null_value_list` are still
   installed, whereas `core/0002`'s version asserts that **nothing** is
   installed. The rebase must consciously replace upstream's test expectation
   with all-or-nothing semantics (matching `07-invalid-data.cf`,
   `08-class-expression.cf`, and `09-class-reg-expression.cf`, which all applied
   cleanly under `--3way`).
4. **R1 secrets-tracking API (`671d53ff07b9`):** `core/0002` has three call
   sites spelling `EvalContextVariableGet(ctx, ref, &type)` (one in
   `libpromises/cmdb.c`, two in `tests/unit/cmdb_test.c`). On any base at or
   after `671d53ff07b9` (including both `3.29.0` and `origin/master`), those
   three calls must switch back to `EvalContextVariableGetPlaintext(ctx, ref,
   &type)`.

### 3.3 `core/0003` and `core/0004` (`#68`, `#69`)

- `core/0003` adds `CheckCMDBMetadataKeys()` and invokes it in
  `PrepareCMDBVariables()` and `PrepareCMDBClasses()` (functions introduced by
  `core/0002`), referencing `CMDB_VARIABLES_*`, `CMDB_CLASSES_*`, and
  `CMDB_COMMENT_KEY` — macros that `f9f2f469f93d` renamed to
  `JSON_DATA_KEY_*` in `libpromises/host_data.h`. It also extends
  `tests/unit/cmdb_test.c` (added by `core/0002`).
- `core/0004` modifies only `tests/unit/cmdb_test.c` (replacing
  `WriteCMDBFile()` with `WriteCMDBFileBytes()` and adding
  `test_embedded_nul_byte_installs_nothing()`). It has zero upstream overlap
  beyond depending on `core/0002`–`0003`.

### 3.4 `libntech/0001`–`0009`

In a disposable detached worktree at `NorthernTechHQ/libntech` `origin/master`
(`5cc96fa8b00b`):

- **`libntech/0001` (`B-13`, carrier) conflicts both textually and semantically**
  under `git apply --3way` in two places:
  1. `libutils/json.c:977`: upstream PR #303 (`6e7a8e3818b3`) inserted
     `Utf8SequenceLength()` and changed `JsonEncodeStringWriter()` to emit valid
     UTF-8 bytes **as-is** per RFC 8259 §7 (`"caf\xc3\xa9"` -> `"caf\xc3\xa9"`,
     `"\xe4\xb8\xad"` -> `"\xe4\xb8\xad"`, `"\xf0\x9f\x98\x80"` ->
     `"\xf0\x9f\x98\x80"`). Overlay `0001` instead inserts
     `Utf8DecodeCodePoint()` + `Utf8EncodeCodePointWriter()` and changes
     `JsonEncodeStringWriter()` to escape valid UTF-8 as `\uXXXX` / UTF-16
     surrogate pairs (`"caf\xc3\xa9"` -> `"caf\\u00e9"`, `"\xe4\xb8\xad"` ->
     `"\\u4e2d"`, `"\xf0\x9f\x98\x80"` -> `"\\ud83d\\ude00"`).
  2. `tests/unit/json_test.c:1875`: upstream added
     `test_string_escape_utf8()` expecting raw UTF-8; overlay `0001` added
     `test_string_encode_unicode()` expecting `\uXXXX` escapes, plus
     `test_string_decode_unicode()` and `test_parse_unicode_strings()`.
  - **Crucial unmerged half:** PR #303 did **not** touch
    `JsonDecodeStringWriter()` (or `HexStringToChar()` ->
    `FourHexDigitsToInt()`), and did **not** add `Utf8EncodeCodePointWriter()`.
    Therefore `libntech/0001` cannot simply be retired: its decoder fix and
    `Utf8EncodeCodePointWriter()` helper are still needed.
- **`libntech/0002` (`B-14`, load-bearing):** applies cleanly after `0001` is
  skipped, **but will not compile** without `0001`'s
  `Utf8EncodeCodePointWriter()` (called at two sites in `0002`).
- **`libntech/0003`–`0009`:** tested empirically in sequence onto `5cc96fa8b00b`
  (omitting `0001`): all eight patches `0002`–`0009` applied cleanly with zero
  conflicts. `libntech/0003`–`0004` (`mustache.c` / `mustache_test.c`) have zero
  upstream commits touching mustache files in `0c0620d6c5f8..5cc96fa8b00b`.
  `libntech/0005`–`0009` (`JsonParseStrict()` / `JsonParseFileStrict()`) have
  no upstream equivalent in `0c0620d6c5f8..5cc96fa8b00b` and are required by
  `core/0002`.

### 3.5 Overlay path vs full-fork CI path (`overlay/fork.json`)

Live refs queried read-only via `gh api` on 2026-12-20:

| Path | `core` ref / SHA | `core` commit date | `libntech` submodule / ref / SHA | Delta vs live upstream `origin/master` |
| --- | --- | --- | --- | --- |
| `overlay/overlay.json` (pinned bases) | `a0bca6aaf310` | 2026-08-15 | `0c0620d6c5f8` | `core`: 371 commits behind (`DRIFT` on `0001`); `libntech`: 7 commits behind (`DRIFT` on `0001`) |
| `overlay/fork.json` (`tendcf-integration` pin, bumped in `e78587b` / PR #215) | `403faf88f83e` | 2026-12-13 | `e7f582f0e7e5` (2026-12-05) | Merges upstream `core` through `26f04763cbec` (2026-12-11, **16 commits behind** `812ae79e64b3`); merges upstream `libntech` through `a453e5bc361b` (**2 commits behind** `5cc96fa8b00b`, i.e., before PR #303) |
| Live `frdminc/core` `tendcf-integration` | `403faf88f83e` | 2026-12-13 | `e7f582f0e7e5` | Matches `overlay/fork.json` exactly |
| Live `frdminc/core` `master` | `b9a5c7acc20f` | 2026-11-26 | *(mirror of older upstream master)* | Older than `tendcf-integration` merge parent `26f04763cbec` |
| Live `frdminc/libntech` `tendcf-integration` | — | — | `e7f582f0e7e5` (2026-12-05) | Already carries `a453e5bc361b`; has not yet merged PR #303 (`5cc96fa8b00b`) |
| Live `frdminc/libntech` `master` | — | — | `3c2147919c60` (2026-08-20) | Pre-`a453e5bc361b`; passes `overlay.py check libntech` 9/9 |
| Live `cfengine/core` `origin/master` | `812ae79e64b3` | 2026-12-16 | `a453e5bc361b` (2026-12-04) | Its own `libntech` pin (`a453e5bc361b`) still passes `overlay.py check libntech` 9/9 |

Minor documentation lag noted during comparison: the last errata entry in
[`upstream-overlay.md`](upstream-overlay.md) §7 records `bf78024be103`
(2026-12-08), whereas `overlay/fork.json` was subsequently bumped to
`403faf88f83e` in `e78587b` (PR #215, 2026-12-16).

---

## 4. Recommended operator decision options

### Option A: Refresh both overlay bases and re-export rebased series

- **`core` base -> `812ae79e64b3` (or next `3.29.x` / `3.30.x` tag)** and
  **`libntech` base -> `5cc96fa8b00b` (or `a453e5bc361b` to match `core`
  `origin/master`'s coherent submodule pin without taking PR #303 yet).**
- For `core`: rebase `0001` dropping the re-added `GetCMDBVariableRef()`;
  rework `0002` against `libpromises/host_data.c` (preserving `augments.c`
  behavior), keep all-or-nothing rejection replacing PR #6507's per-entry null
  skip and `13-null-values.cf{,.json}`, and restore
  `EvalContextVariableGetPlaintext()` at the three call sites; rebase `0003` onto
  `JSON_DATA_KEY_*` macros and re-apply `0004`.
- For `libntech`: if bumping to `a453e5bc361b`, all 9 patches apply cleanly
  with no conflict resolution. If bumping to `5cc96fa8b00b` (PR #303), decide
  whether to adopt upstream's raw UTF-8 `JsonEncodeStringWriter()` (removing the
  encoder half of `0001` and keeping only `Utf8EncodeCodePointWriter()` +
  `JsonDecodeStringWriter()` fixes) so the fork/overlay aligns with upstream RFC
  8259 §7 output, then re-export `0001`–`0009` and update `applied_tree` in
  `overlay/overlay.json`.
- **Trade-off:** Restores green weekly `overlay-drift` on `origin/master`, but
  requires non-trivial C rework and full Linux CI rebuild + sanitizer testing.

### Option B (Recommended short-term): Keep current pinned bases until next release re-pin

- Keep `core.base = a0bca6aaf310` and `libntech.base = 0c0620d6c5f8` in
  `overlay/overlay.json` so `overlay-build` continues building the verified
  coherent tree (`core` tree `82ee0ecaf99d`, `libntech` tree `e29ed2037175`)
  without churn while upstream `master` is mid-cycle post-`3.29.0`.
- Track this drift report under #3 (and note that `overlay/fork.json` already
  carries upstream security fixes through `26f04763cbec` / `a453e5bc361b` for
  Linux CI and hosts).
- Defer Option A until the next planned `core` release tag / `tendcf-integration`
  re-pin that pulls in PR #6484, PR #6507, and `libntech` PR #303 together.
- **Note:** Because weekly `overlay-drift` in
  [`.github/workflows/check.yml`](../../.github/workflows/check.yml) checks
  `origin/master`, that scheduled job will stay red until Option A lands; this
  is expected signal (not a broken `overlay-build` or `check` required gate).

### Option C: Retire upstreamed patches

- **Not applicable for any whole patch today:** `tools/overlay.py retired
  --strict` returns `keep` for all 13 patches.
- Partial upstreaming observed (informational only, **cannot** drop the patch):
  - `core/0002` subsumes `B-20` (null crash fix); upstream PR #6507
    (`03bc9a3e23d3`) prevents the crash per entry, **not** all-or-nothing (R13).
  - `libntech/0001` encoder half overlaps upstream PR #303 (`5cc96fa8b00b`) with
    different RFC 8259 output semantics (raw UTF-8 vs `\uXXXX`); its decoder
    fixes and `Utf8EncodeCodePointWriter()` helper remain unmerged.

### Local / CI verification required for Option A (not runnable in this cloud audit)

If the operator chooses Option A (or updates `overlay/overlay.json` on a branch),
the following C build and runtime gates from
[`.github/workflows/linux.yml`](../../.github/workflows/linux.yml) (`overlay-build`)
and [`upstream-overlay.md`](upstream-overlay.md) §4 must pass before merge:

```bash
python3 tools/overlay.py lint
python3 tools/overlay.py self-test
python3 tools/overlay.py apply core --checkout <core-checkout-at-new-base>
python3 tools/overlay.py apply libntech --checkout <core-checkout-at-new-base>/libntech
git -C <core-checkout-at-new-base> add libntech
# Inside <core-checkout-at-new-base> (matches overlay-build in linux.yml):
./autogen.sh --enable-debug --prefix=<prefix> --with-systemd-service=no
make -j"$(nproc)" CFLAGS="-Wall" && make install
# Plus ASan/UBSan/LSan pass on json_test and cmdb_test (verifying libasan + __ubsan_),
# unit tests (cmdb_test, json_test, mustache_test), acceptance suite:
#   ./testall --printlog --tests=common,errorlog,errorexit,errorpass 00_basics/06_host_specific_data
# and policy gate:
TENDCF_REQUIRE_FORK_LOADER=1 tests/policy/run.sh --bindir <prefix>/bin
```

---

## 5. Scope and cloud-verification limits

- **What was empirically verified here:**
  - `tools/overlay.py lint` (`0` findings) and `tools/overlay.py self-test`
    (`21/21` assertions passed).
  - Blobless clones of live `https://github.com/cfengine/core` and
    `https://github.com/NorthernTechHQ/libntech` in a disposable temp directory
    (removed after the audit), with history fetched back to both pinned bases.
  - `tools/overlay.py check` against pinned bases, both `origin/master` tips,
    `cfengine/core` tags `3.27.3-build2`, `3.29.0`, `3.29.0-build3`, commit
    boundary `01412a0f5a12^`/`01412a0f5a12`, and `NorthernTechHQ/libntech`
    commits `3c2147919c60`, `a453e5bc361b`, and `6e7a8e3818b3`.
  - `tools/overlay.py retired --strict` against `origin/master` for both
    components and against `3.27.3-build2` / `3.29.0` for `core`.
  - `git apply --3way` conflict inspection on disposable detached worktrees for
    `core/0001`–`0004` and `libntech/0001`, plus sequential plain apply of
    `libntech/0002`–`0009` onto `5cc96fa8b00b`.
  - Read-only `gh api` queries for `frdminc/core` and `frdminc/libntech` branch
    tips, submodule pointers, and commit ancestry.
- **What was NOT executed in this cloud audit:**
  - No C compilation (`autogen.sh` / `configure` / `make`), no ASan/UBSan/LSan
    unit tests (`cmdb_test`, `json_test`, `mustache_test`), no CFEngine
    acceptance suite (`06_host_specific_data`), and no `tests/policy/run.sh` run.
  - The `libntech/0002` compile failure without `0001` is a static source
    dependency check (`Utf8EncodeCodePointWriter()` is defined only in `0001`,
    absent in `origin/master`, and called by `0002`), not a compiler diagnostic.
  - The `3.29.0` / `origin/master` `EvalContextVariableGet()` incompatibility is
    a header-signature comparison against `libpromises/eval_context.h` (matching
    [`upstream-overlay.md`](upstream-overlay.md) §5 R1), not a build failure log.
  - No `overlay/` files, manifests, fork branches, upstream PRs, or CI
    workflows were edited or triggered.
