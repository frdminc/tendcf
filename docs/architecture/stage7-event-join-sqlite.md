# Stage 7: Authenticated Release-Identity Event Join and Rebuildable SQLite Audit Index (Issue #219)

**Status:** Normative Stage 7 specification and reference pure-stdlib implementation ([`tools/audit_index.py`](../../tools/audit_index.py), [`tests/audit/test_audit_index.py`](../../tests/audit/test_audit_index.py)), landing ahead of live `cf-agent` / `tendcf-validate` JSONL emitter wiring per [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md) (Phase 2.3) and [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (map §8, map §12 item 7, map §13 Stage 7, D18, D45, Smaller 6 REVISED).

**Zero `schema/` bump:** This specification operates strictly over the existing frozen v1 [`schema/audit-envelope.schema.json`](../../schema/audit-envelope.schema.json) (`append-ledger/v1`, vendored in [`schema/vendor/fiefd-schemas/append-ledger/v1/README.md`](../../schema/vendor/fiefd-schemas/append-ledger/v1/README.md)), [`schema/approval-record.schema.json`](../../schema/approval-record.schema.json) (v11), and [`schema/report-row.schema.json`](../../schema/report-row.schema.json).

---

## 1. Authority, Scope, and Device Boundary (D18, D45, Smaller 6 REVISED)

1. **JSONL is the sole durable authority.** A device's local hash-chained JSONL capture ([`tools/audit_log.py`](../../tools/audit_log.py)) and its authenticated off-device append-only sink witness (`<sink_root>/<host>/<src>/YYYY-MM-DD.jsonl`) are the only durable records. SQLite is strictly a **disposable, 100% rebuildable index** derived from verified JSONL streams (map §8, D18). The index destination (and its `-wal`/`-shm`/`-journal`/`.lock` sidecars) MUST live at a separate path disjoint from every input file, spool directory, sink stream directory, and sink root; `rebuild(...)` refuses overlapping destinations and refuses overwriting unrelated non-SQLite or non-audit-index existing files before touching the filesystem.
2. **Both per-device and fleet-wide indexes (Smaller 6 REVISED, 2026-11-14).** Per the operator ruling recorded in map §8 and map §12 item 7 ("make that both", option 3 "Both"), [`tools/audit_index.py`](../../tools/audit_index.py) supports:
   - **Per-device index (`scope = "device"`):** pinned to exactly one `(host, src)` stream; refuses records from any other host or stream fail-closed.
   - **Fleet-wide index (`scope = "fleet"`):** indexes many independent `(host, src)` streams on the `log-archive` role (each stream isolated by `(host, src)`), supporting out-of-order multi-host arrival while enforcing strict chain order within every stream.
3. **Engine isolation & short spool locks.** CFEngine never opens SQLite (map §8). Index updates never sit on the `cf-agent` convergence path or hold spool/sink shared locks across full-file verification: `.spool.lock` / `.sink.lock` (`LOCK_SH`) is held only to read small cursor/state metadata and capture append-only file byte bounds, then released immediately before bounded-memory streaming verification runs. On Android, `tendcf-agent` owns both JSONL and SQLite in app-private storage (D45, [`audit-android-push.md`](audit-android-push.md)).
4. **Bare-host stdlib boundary.** [`tools/audit_index.py`](../../tools/audit_index.py) depends solely on the Python standard library (`sqlite3`, `json`, `hashlib`, `pathlib`, etc.) and the sibling [`tools/audit_log.py`](../../tools/audit_log.py). It runs cleanly under `python3 -I -S` with zero third-party packages and passes [`tools/device_boundary_lint.py`](../../tools/device_boundary_lint.py).

---

## 2. Fail-Closed Verification Boundary (Before Any Live SQLite Write)

No unverified byte may enter the live SQLite index. Every ingestion path stream-verifies its inputs line-by-line via [`tools/audit_log.py`](../../tools/audit_log.py) into an ephemeral private `0600` staging database (created via pinned `dir_fd` + `O_CREAT | O_EXCL` in the private parent directory) **before** opening a write transaction on the live index, and then copies verified rows in bounded chunks (`STREAM_CHUNK_SIZE = 256`) inside a single atomic `BEGIN IMMEDIATE` transaction (rolling back completely on any conflict so zero partial or tainted rows persist).

**Explicit memory and lock bounds:**
- **Event streaming & live commit:** Bounded `O(STREAM_CHUNK_SIZE)` (`256` rows per chunk) Python memory regardless of stream length, via the private staging SQLite file.
- **Local spool lock (`.spool.lock`, `LOCK_SH`):** Held only to read `cursor.json` (`<= 64 KiB`) and `open`/`fstat` `audit.jsonl` (`O(1)` lock work and memory), then released before streaming verification.
- **Append-only sink lock (`.sink.lock`, `LOCK_SH`):** Held only to read `state.json` (`<= 64 KiB`), `lstat` `quarantine.jsonl`, and capture `O(D)` daily-file `(dev, ino, size)` bounds (`D` = number of `YYYY-MM-DD.jsonl` files in the stream) — zero `recovered_partials/` or event-file content I/O executes under `.sink.lock`. During unlocked verification, `recovered_partials/` pin filenames are indexed per day (`O(P)` filenames for `P` pin files in the stream) while pin file contents are read and validated lazily one pin at a time and discarded per day.
- **Bounded queries vs. full export:** `query_fleet_status`, `query_release_joins`, `query_promise_joins`, and `query_unlinked_events` use SQL `LIMIT`/`OFFSET` pagination and SQL aggregates (`promise_summary`, fleet anomaly counts, full-history `consent_status`/`consent_verification`), scope release-digest conflict checks strictly to the current paginated page (or SQL-filtered/paginated `ambiguous_release_stamps`), and bound high-cardinality nested event lists with explicit total counts and truncation flags (while per-release latest `domain_coverage` scales `O(distinct domains)` per release):
  - Embedded `promise_outcomes` per release in `query_release_joins`: capped by `outcome_limit` (default `DEFAULT_MAX_OUTCOMES_PER_RELEASE = 256`, CLI `--outcome-limit`), surfacing exact SQL `promise_summary` and `promise_outcomes_truncated`. Callers needing full paginated outcome inspection use `query_promise_joins(release=..., limit=..., offset=...)`.
  - Embedded `consent_decisions` per release/promise in `query_release_joins`, `query_promise_joins`, and `query_unlinked_events`: capped by `consent_limit` (default `DEFAULT_MAX_CONSENTS_PER_RELEASE = 64`, CLI `--consent-limit`), surfacing exact SQL `consent_count`, `consents_truncated`, and full-history `consent_status` / `consent_verification` computed directly in SQL across all witnessed consents (not just the returned slice).
  - Embedded `distinct_digests` per ambiguous release stamp in `query_unlinked_events`: capped by `conflict_digest_limit` (default `DEFAULT_MAX_CONFLICT_DIGESTS = 64`, CLI `--conflict-digest-limit`), surfacing exact SQL `total_distinct_digests` and `digests_truncated`.
  - Per-release `domain_coverage`: selected directly in SQL via `ROW_NUMBER() OVER (PARTITION BY domain ORDER BY recorded_at_utc DESC, row_sha256 DESC)` (`WHERE rn = 1`), returning one latest row per distinct domain (`O(distinct domains)` per release without truncation, while avoiding loading historical coverage revisions into Python).
  - `export_canonical_snapshot()` intentionally passes `outcome_limit=None`, `consent_limit=None`, and `conflict_digest_limit=None` to materialize the complete deterministic index snapshot in memory for diffing.

### 2.1 Five-layer `append-ledger/v1` verification

Every JSONL line from a local spool (`audit.jsonl`), a single JSONL file, or a sink stream directory (`<sink_root>/<host>/<src>/`) MUST pass all five layers of [`schema/vendor/fiefd-schemas/append-ledger/v1/README.md`](../../schema/vendor/fiefd-schemas/append-ledger/v1/README.md) as enforced by [`tools/audit_log.py`](../../tools/audit_log.py):

1. **Parse:** strict UTF-8, `<= 65536` bytes per line, no UTF-8 BOM, no NUL/CR, no blank or unterminated trailing lines (except verified sink `recovered_partials/` pins), no duplicate JSON keys, no `NaN`/`Infinity`, nesting depth `<= 16`, exact safe integers only (`±(2^53 - 1)`), JSON object root.
2. **Schema:** exact 11 v1 envelope fields (`v`, `src`, `host`, `boot_id`, `seq`, `ts`, `mono_ms`, `prev`, `type`, `data`, `h`), closed `type` enum, and closed per-type `data` allowlists (`additionalProperties: false`).
3. **Contract:** Unicode NFC strings, no lone surrogates or control characters, real calendar UTC RFC 3339 timestamp with `Z`, redaction gate (`FORBIDDEN_KEY_NAMES` and `FORBIDDEN_VALUE_PATTERNS`), and exact canonical RFC 8785 JCS wire-byte equality (`raw_line == jcs_dumps(envelope)`).
4. **Hash:** constant-time match of `h == "sha256:" + SHA-256(ascii(prev) || jcs(entry_without_h))`.
5. **Chain:** contiguous `seq` starting at `1` (`prev == sha256:0000...0000` iff `seq == 1`), `prev == prior.h` for every `seq > 1`, and immutable `(host, src)` across the entire stream.

### 2.2 Private storage, file identity, and source integrity checks

- **Trusted private storage & stable file identity:** The SQLite parent directory must have no symlinked ancestors, be owned by `euid`, and carry private `0700` permissions (no group/other/SUID/SGID bits). Existing DB, lock, and SQLite sidecar (`-wal`, `-shm`, `-journal`) files must be owned by `euid`, carry private non-executable permissions (`0600` / `0400` read-only), and have `st_nlink == 1`. New DB, staging, temp, and lock files are created exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`) via pinned `dir_fd`, `fchmod` failures never silently pass, and live read-only pinning descriptors (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`) keep both staging and existing destination inodes allocated in the kernel across the entire critical interval (preventing inode recycling on unlink/recreate) while verifying `lstat` against `fstat` before every mutation, journal retirement, and `os.replace`. Ephemeral staging and rebuild temp DBs run with non-file journal modes (`OFF` / `MEMORY`) so SQLite never creates on-disk sidecars for them; any sidecar appearing beside them is refused and never deleted during cleanup, and cleanup unlinks only the pinned leaf itself iff its identity still matches `pin_fd`.
- **Strict existing-DB & projection validation (no silent initialization on reads):** `AuditIndex(..., create=False, read_only=True)` (used by CLI `query-joins` and `status`) refuses missing databases without creating files. Opening any existing file (even with `create=True`) validates the 16-byte SQLite header, `index_meta` keys (`schema_version`, `scope`, `pinned_host`, `pinned_src`), all required tables, table readability, and 1:1 row + full typed-column consistency between `audit_events` (envelope columns and `data_json`), all five typed projection tables (`release_decisions`, `consent_decisions`, `promise_outcomes`, `heartbeats`, `lifecycle_events`), and `streams` (including `tip_h`/`last_ts`/`boot_id`) BEFORE any `PRAGMA journal_mode` or schema DDL — refusing 0-byte, truncated, unrelated, or partially damaged databases (including missing projection rows or same-key/same-`h` projection payload drift) with a rebuild-required error while preserving file bytes untouched. Replays verify every stored `audit_events` and typed projection column against the verified incoming event, and open readers detect external modifications on the next query via `PRAGMA data_version`.
- **Local spool (`AuditSpool` directory):** Acquires `.spool.lock` (`LOCK_SH`) briefly to read and fully validate `cursor.json` (`host`, `src`, exact-int `local_seq`/`acked_seq` and optional offsets, genesis hashes when `seq == 0`, non-genesis hashes when `seq > 0`, `acked <= local`) and open `audit.jsonl` with its snapshot byte length, then releases `.spool.lock` immediately before streaming verification. Cursor metadata is validated even when `audit.jsonl` is absent or `local_seq == 0`.
- **Append-only sink stream (`<sink_root>/<host>/<src>/`):** Acquires `.sink.lock` (`LOCK_SH`) briefly to validate `state.json` (including `last_seq == 0` genesis checks and non-bool exact integer checks) and snapshot append-only daily `YYYY-MM-DD.jsonl` and `quarantine.jsonl` bounds, then releases `.sink.lock` before lazily validating `recovered_partials/` pins and streaming verification. Any `state.json` mismatch, truncation, or corrupt committed line fails closed. Quarantine-only streams (`0` verified events, `quarantine_count > 0`) are persisted in `streams` so fleet status surfaces the quarantine diagnostics; callers needing strict forensic purity may pass `fail_on_quarantine=True`.
- **Fleet sink root (`<sink_root>/`):** Discovers `<host>/<src>` directories without following symlinks, validates directory names against `HOST_NAME_RE` and `SRC_RE`, stream-verifies **all** discovered streams through private staging before touching the live DB, and commits atomically so a corrupt host stream cannot leave a partial fleet ingest behind.
- **Incremental fork & truncation refusal:** When a stream `(host, src)` is already indexed through `(last_seq, tip_h)`:
  - Any incoming stream with `max_seq < last_seq` is refused as **truncation** (`IndexConflictError`).
  - Every overlapping record `seq <= last_seq` MUST match the indexed `(h, canonical_sha256)` in constant time; any discrepancy is refused as a **fork / equivocation** (`IndexConflictError`).
  - The first new record (`seq == last_seq + 1`) MUST have `prev == tip_h`; any mismatch aborts and rolls back.

---

## 3. Authenticated Release-Identity Event Linkage (No Mutable Prose)

Stage 7 joins `release_decision`, `consent_decision`, and `promise_outcome` (plus `heartbeat` and optional `domain_coverage` / `device_convergence` report rows) **exclusively from verified structured identity and digest fields**.

### 3.1 Non-authority of mutable prose

- In `audit-envelope` v1, free-text fields (`message`, `reason`, `reason_text`, `typed_text`, `raw_input`, `prompt`, `content`, etc.) are structurally blocked by `tools/audit_log.py`'s redaction gate and cannot enter the verified ledger.
- In [`schema/approval-record.schema.json`](../../schema/approval-record.schema.json), `refused` hunk annotations are validated for schema conformance (`required` iff `verdict == "reject"`) but remain non-authoritative prose/metadata; the indexer NEVER stores or joins on `refused`.
- In [`schema/report-row.schema.json`](../../schema/report-row.schema.json), `promise_outcome.message` is free-text prose and report-row files are not hash-chained. Unchained `promise_outcome` rows from a `report-row` file are **refused** by the report-row ingestor and NEVER admitted into the authenticated `audit_events` / `promise_outcomes` tables.

### 3.2 Cryptographic release anchor (`release_decision`)

Every verified `release_decision` record on `(host, src)` anchors a release stamp to exact content digests at chain position `(seq, h)`:

```text
(host, src, seq, h) -> (release, release_sha256, goal_sha256, projection_sha256, verdict, validator_version?)
```

- **Equivocation detection (`release_digest_conflict`):** If the same `(host, src, release)` stamp appears in two `release_decision` records carrying different `(release_sha256, goal_sha256, projection_sha256)` tuples, the index explicitly flags `release_digest_conflict = true`. Label equality alone is never silently promoted to cryptographic certainty (see [`iac-papers-research-report-2026-12-10.md`](iac-papers-research-report-2026-12-10.md)).

### 3.3 Joining `release_decision` ↔ `consent_decision` (zero schema bump)

In frozen v1 `audit-envelope.schema.json` (`tools/audit_log.py`), `consent_decision.data` carries `(verdict, key_id, decided_at, decision_sha256, ceremony_class, [grant_id])` and intentionally omits `release` and `goal_sha256`. By construction (`approval-record` digest convention), `decision_sha256 == "sha256:" + SHA-256(JCS(approval_record))`.

To provide **schema-enforced digest linkage without bumping `schema/`** while honestly distinguishing digest correlation from upstream Ed25519 signature/trust-root verification:

1. **Schema-validated digest witness join (`link_mode = "digest_witness"`):**
   - When an `approval_record` document (`per-change` or `standing-application`) is supplied to `ingest_approval_record(...)` / `ingest_approval_records_file(...)` / `rebuild(...)`, the indexer strictly validates the full frozen v11 [`schema/approval-record.schema.json`](../../schema/approval-record.schema.json) contract: `schema_version == 11`, `record_kind`, `host`, `signer` (`!= host`, prefix matching `sig_alg`), `sig_alg == "ed25519"`, non-empty `signature`, `additionalProperties: false`, Unicode NFC strings, per-kind mandatory fields (`nonce`, `approval_seq`, `verdict`, `ceremony_class`, O-2 mandatory `briefing_sha256` on `per-change` `privileged`/`baseline` accepts, `refused` required iff `verdict == "reject"`; and all 13 mandatory fields including `baseline_sha256`, `generation >= 1`, `enrollment_nonce`, `application_seq >= 1` on `standing-application`). Invalid records are rejected fail-closed even if their JCS SHA-256 matches an envelope's `decision_sha256`.
   - The indexer computes `decision_sha256 = "sha256:" + SHA-256(JCS(record))` using `audit_log.jcs_dumps`, ignores `refused` prose, and verifies exact equality against any indexed `consent_decision` sharing `(host, src, decision_sha256)` (`signer == key_id`, `ceremony_class`, `verdict`, and `grant_id`). Any mismatch fails closed.
   - **Honest verification boundary:** Stage 7 does **not** hold the device baseline trust root or verify Ed25519 signatures; every linked witness explicitly records `signature_verified = false`, `digest_correlated = true`, `schema_validated = true`, `evidence_authority = "envelope_digest_correlation"`, and `target_key_bound = true|false` (true only when the caller explicitly bound `expected_target_key_id` / `--host-key-id` matching `approval.host`). Release and promise joins surface `consent_verification` (`"digest_correlated_target_bound"`, `"digest_correlated_target_unbound"`, or `"unwitnessed"`). Cryptographic authorization rests on the trusted upstream validator (`tendcf-validate` / `tools/approval_enforce.py`) that emitted the verified hash-chained `consent_decision` envelope.
   - `release_decision` then joins `consent_decision` **strictly on authenticated digests within the same `(host, src)` stream**:
     ```text
     consent_decisions.host            = release_decisions.host
     AND consent_decisions.src         = release_decisions.src
     AND consent_witnesses.host        = consent_decisions.host
     AND consent_witnesses.src         = consent_decisions.src
     AND consent_witnesses.decision_sha256 = consent_decisions.decision_sha256
     AND consent_witnesses.proposed_sha256 = release_decisions.goal_sha256
     ```
   - When multiple witnessed `consent_decision` rows bind the same `goal_sha256` on `(host, src)` (for example, an earlier `reject` followed by a later `accept`, or an `accept` followed by a `withdraw`), all rows are returned in strict chain `seq` order and the effective `consent_status` reflects the latest chain-ordered verdict (`"accepted"`, `"rejected"`, or `"withdrawn"`).
2. **Honest unwitnessed state (`consent_status = "unwitnessed"`):**
   - When no verified `approval_record` witness has been indexed for a `consent_decision.decision_sha256`, the index **never** guesses a join from timestamps, clock proximity, or prose. The `consent_decision` remains queryable by `(host, src, decision_sha256, key_id)` and surfaces in `query_unlinked_events()` under `unwitnessed_consent_decisions`, while the release join honestly reports `consent_status = "unwitnessed"` and `consent_verification = "unwitnessed"`.
3. **Future v2 envelope note (non-normative):** If a future coordinated schema bump adds optional `goal_sha256` / `release_sha256` fields directly to `consent_decision` and `promise_outcome`, the SQLite index can populate the exact same digest columns directly from the envelope while preserving identical join predicates.

### 3.4 Joining `release_decision` ↔ `promise_outcome` and `heartbeat`

In v1 `audit-envelope.schema.json`, `promise_outcome.data` carries `(release, domain, bundle, entry, mode, outcome, [blocked_by_interlock])`.

- **Strict stream-scoped chain-order join:** Each `promise_outcome` on `(host, src)` joins to the **latest preceding** `release_decision` in the **same** `(host, src)` hash-chained stream matching `release_decision.release == promise_outcome.release` with `release_decision.seq < promise_outcome.seq`.
- **Cross-host isolation:** Records on `host-a` never join with records on `host-b`, even when both share identical `release` stamps or `goal_sha256` digests.
- **Explicit linkage classification (`link_status`):**
  - `linked_pass`: preceded by a `release_decision` for `(host, src, release)` with `verdict == "pass"` and `release_digest_conflict == false`.
  - `linked_pass_ambiguous_stamp`: preceded by a `pass` `release_decision`, but the `(host, src, release)` stamp has conflicting digest triples in the stream (operator/auditor alert).
  - `linked_non_pass`: preceded only by a `fail` or `refused` `release_decision` (flags anomalous execution of an unapproved release).
  - `unlinked_no_release_decision`: no preceding `release_decision` exists for `(host, src, release)` in the stream.
- **Heartbeat convergence corroboration:** Verified `heartbeat` records join to `release_decision` strictly on `(host, src, running_release == release, goal_sha256 == goal_sha256, projection_sha256 == projection_sha256)`, providing authenticated convergence confirmation without relying on label equality alone.

### 3.5 Optional `domain_coverage` and `device_convergence` rows (`report-row.schema.json`)

When verified `domain_coverage` or `device_convergence` JSONL rows conforming strictly to [`schema/report-row.schema.json`](../../schema/report-row.schema.json) are ingested via `ingest_report_rows_file(...)`:

- `domain_coverage` enforces the exact `extra_scan` conditional contract (`complete` requires `extra_entries`, `two_writers`, `unmet_absence`; `incomplete` and `not-run` forbid all three) and preserves the mandatory separation between `not_yet_migrated` (backlog) and `deliberately_unmanaged` (permanent).
- `device_convergence` enforces required `converged_release`, `converged_at`, boolean `complete`, and integer `schema_ceiling >= 1` (plus optional `validator_version`).
- Rows are stream-verified through private staging, deduplicated by `(host, row_sha256)` where `row_sha256 = "sha256:" + SHA-256(JCS(row))`, stored in separate tables (`domain_coverage_rows`, `device_convergence_rows`), and joined to `release_decision` strictly on `(device == host, release == release)` as supplementary coverage/convergence context.

---

## 4. SQLite Schema, Pragmas, Snapshot Consistency, and Pagination

Both `scope = "device"` and `scope = "fleet"` use the same normalized SQLite schema (`INDEX_SCHEMA_VERSION = 1`). Writable connections run with:

```sql
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
```

Read-only opens (`create=False, read_only=True`, used by CLI `query-joins` and `status`) connect via `?mode=ro` with `PRAGMA query_only = ON` and never mutate `journal_mode` or execute DDL.

- **Single-snapshot read transactions:** Every outer query (`query_release_joins`, `query_promise_joins`, `query_unlinked_events`, `query_fleet_status`, `export_canonical_snapshot`) executes inside one shared `BEGIN DEFERRED` read transaction reused by all nested helpers so concurrent writers cannot produce mixed-commit results.
- **SQL aggregates & bounded pagination:** `query_fleet_status` computes `unlinked_promise_count`, `unwitnessed_consent_count`, and `ambiguous_release_count` directly in SQL without materializing promise or consent histories in Python. Release-digest conflict checks are scoped strictly to the paginated page or SQL-paginated `ambiguous_release_stamps`, `query_release_joins` computes exact SQL `promise_summary` aggregates while bounding embedded `promise_outcomes` via `outcome_limit` (default `256`, CLI `--outcome-limit`), linked `consent_decisions` are bounded via `consent_limit` (default `64`, CLI `--consent-limit`) while preserving exact SQL `consent_count` and full-history `consent_status`/`consent_verification`, `ambiguous_release_stamps.distinct_digests` is bounded via `conflict_digest_limit` (default `64`, CLI `--conflict-digest-limit`) with exact SQL `total_distinct_digests`, and per-release `domain_coverage` selects only the latest row per domain directly in SQL via `ROW_NUMBER()`. All query methods and CLI read subcommands accept bounded `limit` and `offset` parameters (`--limit`, `--offset`), and reject unsupported mode/filter or `--scope fleet` + `--pinned-host`/`--pinned-src` combinations fail-closed.

| Table | Primary / Dedup Key | Role |
| --- | --- | --- |
| `index_meta` | `PRIMARY KEY (key)` | Stores `schema_version`, `scope` (`device`\|`fleet`), `pinned_host`, `pinned_src`. Validated before any write on every open (fail closed on missing/mismatched meta). |
| `streams` | `PRIMARY KEY (host, src)` | Per-stream high-water mark (`first_seq`, `last_seq`, `tip_h`, `last_ts`, `boot_id`, `quarantine_count`, `event_count`), including zero-event quarantine-only streams (`last_seq = 0`, `quarantine_count > 0`). |
| `audit_events` | `PRIMARY KEY (host, src, seq)`, `UNIQUE (host, src, h)` | Every verified `append-ledger/v1` envelope with `canonical_sha256 = sha256(raw_jcs_line)` and canonical `data_json`. |
| `release_decisions` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `release_decision` (`release`, `release_sha256`, `goal_sha256`, `projection_sha256`, `verdict`, `validator_version`). Indexed on `(host, src, release, seq)` and `(host, src, goal_sha256, seq)`. |
| `consent_decisions` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `consent_decision` (`verdict`, `key_id`, `decided_at`, `decision_sha256`, `ceremony_class`, `grant_id`). Indexed on `(host, src, decision_sha256)`. |
| `promise_outcomes` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `promise_outcome` (`release`, `domain`, `bundle`, `entry`, `mode`, `outcome`, `blocked_by_interlock`). Indexed on `(host, src, release, seq)`. |
| `heartbeats` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `heartbeat` (`running_release`, `goal_sha256`, `projection_sha256`, `converged`, `unshipped_count`). |
| `lifecycle_events` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `lifecycle` (`action`, `release`, `prefix_sha256`, `policy_sha256`, `projector_sha256`). |
| `consent_witnesses` | `PRIMARY KEY (host, src, decision_sha256)` | Frozen v11 `approval-record` digest bindings (`schema_version`, `sig_alg`, `record_kind`, `target_key_id`, `signer_key_id`, `verdict`, `ceremony_class`, `grant_id`, `proposed_sha256`, `baseline_sha256`, `briefing_sha256`, `target_key_verified`, `signature_verified`). Never stores `refused` prose. |
| `domain_coverage_rows` | `PRIMARY KEY (host, row_sha256)` | Verified `report-row.schema.json` `domain_coverage` rows, indexed chronologically on `(host, release, domain, recorded_at_utc)` (`YYYY-MM-DDTHH:MM:SS.NNNNNNNNNZ` UTC normalization while preserving original `recorded_at` and `row_sha256`). |
| `device_convergence_rows` | `PRIMARY KEY (host, row_sha256)` | Verified `report-row.schema.json` `device_convergence` rows, indexed chronologically on `(host, release, recorded_at_utc)`. |

---

## 5. Offline Spool Reconnect, Idempotent Replay, and Atomic Delete-and-Rebuild

1. **Offline spool disconnect/reconnect:** While disconnected from the `log-archive` sink, a device keeps appending to its local `AuditSpool` (`seq = K+1 .. N`). When connectivity returns, `AuditShipper` drains unshipped records (potentially redelivering overlapping prefixes on dropped acks). Ingesting the pre-disconnect prefix (`1..K`), re-ingesting `1..K`, and then ingesting the full post-reconnect stream (`1..N`) verifies the overlapping prefix `1..K` byte-for-byte against `(h, canonical_sha256)`, skips duplicates with zero row duplication, checks `rec[K+1].prev == tip_h`, and atomically appends `K+1..N`.
2. **Out-of-order multi-device fleet arrival:** A fleet index (`scope = "fleet"`) accepts streams from devices in arbitrary order (`host-b` before `host-a`, interleaved updates as intermittent devices reconnect). Each `(host, src)` stream maintains an independent hash chain and watermark.
3. **Full delete-and-rebuild guarantee (`rebuild(...)`):**
   - Deleting the SQLite file loses zero durable history because all inputs remain in the verified JSONL streams (and signed approval-record / report-row files).
   - `rebuild(...)` requires at least one input source, refuses any destination/sidecar/lock overlapping an input file or directory, refuses orphan sidecars (`-wal`, `-shm`, `-journal`) beside an absent destination, and requires positive tendcf audit-index identification of the **latest committed SQLite view** (never trusting an `immutable=1` probe of a stale checkpointed main file when `-wal` or `-journal` exists — copying main + `-wal` / `-journal` into an isolated private `0700` temp directory for zero-mutation recovery inspection) before overwriting any existing file, preserving unrelated or WAL-shadowed files byte-for-byte before creating any lock or temp file.
   - Every open `AuditIndex` connection holds a **shared lifetime advisory lock** (`flock(LOCK_SH)`) on `.<db_name>.lock`. `rebuild(...)` acquires a **non-blocking exclusive advisory lock** (`flock(LOCK_EX | LOCK_NB)`) on `.<db_name>.lock` **before reading or capturing any source** (refusing fail-closed with `IndexConflictError` if any `AuditIndex` connection or sibling rebuild is active, and serializing any newly arriving writer until publication completes so no completed update can ever be silently discarded).
   - Under that exclusive lock and pinned `dir_fd`, `rebuild(...)` holds live read-only pinning descriptors (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`) on both the existing destination (when present) and the private `0600` sibling staging temp file (built in `PRAGMA journal_mode = MEMORY` so SQLite writes standard format-1 DB header bytes while creating zero on-disk sidecars) across the entire critical interval from creation/capture through journal retirement and `os.replace` (preventing kernel inode recycling on unlink/recreate), verifies `lstat` against `fstat` and refuses any foreign temp sidecars before open, DDL, `BEGIN IMMEDIATE`, and every mutation (unlinking only the pinned temp leaf on constructor failure), `fsync`s the pinned temp FD, **cleanly retires the previous database's journal generation first** (re-confirming positive audit-index identity on the pinned destination's latest committed view via an isolated zero-mutation copy BEFORE opening `?mode=rw` or touching any journal, verifying connected path/inode identity against the live pin, and requiring `PRAGMA wal_checkpoint(TRUNCATE)` `busy == 0` with `log == checkpointed` and `PRAGMA journal_mode = DELETE` returning `"delete"` — aborting fail-closed BEFORE any sidecar unlink if recovery or detachment fails — followed by `close`, pinned destination re-check, verified private sidecar `unlink` via `dir_fd`, and directory `fsync`), refuses any destination sidecars after retirement through publication (even for an absent target), re-confirms positive committed-view identity on the pinned destination, re-verifies parent, both live-pinned leaves, and temp/destination sidecar absence immediately before publication, atomically publishes via `os.replace(..., src_dir_fd=dfd, dst_dir_fd=dfd)`, and `fsync`s the parent directory.
   - **External non-cooperating writer boundary:** Cooperating `AuditIndex` connections and `rebuild(...)` serialize via POSIX advisory `flock` on `.<db_name>.lock`. Reconfirming the destination's committed view immediately before journal retirement and before `os.replace` catches in-place schema replacement by a non-cooperating external writer prior to publication; concurrent non-cooperating writes racing the kernel `os.replace` syscall itself remain outside POSIX advisory-lock guarantees.
   - If any source or identity check fails during `rebuild(...)`, cleanup verifies the staging leaf still matches its live-pinned FD before unlinking only the temp leaf itself (never unlinking any sidecar or swapped decoy), and preserves any pre-existing SQLite database untouched.
   - **Query-equivalence invariant:** `export_canonical_snapshot()`, `query_release_joins()`, `query_promise_joins()`, `query_unlinked_events()`, and `query_fleet_status()` produce identical deterministic output whether the DB was built incrementally across offline reconnects and duplicate deliveries or deleted and rebuilt from scratch via `rebuild(...)`.

---

## 6. Reference Implementation and Non-Goals

- **Implementation:** [`tools/audit_index.py`](../../tools/audit_index.py) (CLI subcommands: `ingest`, `rebuild`, `query-joins`, `status`).
- **Contract and fault tests:** [`tests/audit/test_audit_index.py`](../../tests/audit/test_audit_index.py), runnable via `python3 -I -S -m unittest discover -s tests/audit -v`.
- **Explicit non-goals for this PR:**
  - No edits to `schema/` or [`tools/audit_log.py`](../../tools/audit_log.py).
  - No live wiring of `cf-agent` or `tendcf-validate` emitters (tracked separately in Stage 7 rollout).
  - No `monitor` role or cross-host alerting daemon (State 2 Stage 9, map §8 and map §13).
