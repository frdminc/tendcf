# Stage 7: Authenticated Release-Identity Event Join and Rebuildable SQLite Audit Index (Issue #219)

**Status:** Normative Stage 7 specification and reference pure-stdlib implementation ([`tools/audit_index.py`](../../tools/audit_index.py), [`tests/audit/test_audit_index.py`](../../tests/audit/test_audit_index.py)), landing ahead of live `cf-agent` / `tendcf-validate` JSONL emitter wiring per [`master-implementation-plan-2026-12-10.md`](master-implementation-plan-2026-12-10.md) (Phase 2.3) and [`architecture-DEFINITIVE-v3.md`](architecture-DEFINITIVE-v3.md) (map §8, map §12 item 7, map §13 Stage 7, D18, D45, Smaller 6 REVISED).

**Zero `schema/` bump:** This specification operates strictly over the existing frozen v1 [`schema/audit-envelope.schema.json`](../../schema/audit-envelope.schema.json) (`append-ledger/v1`, vendored in [`schema/vendor/fiefd-schemas/append-ledger/v1/README.md`](../../schema/vendor/fiefd-schemas/append-ledger/v1/README.md)), [`schema/approval-record.schema.json`](../../schema/approval-record.schema.json), and [`schema/report-row.schema.json`](../../schema/report-row.schema.json).

---

## 1. Authority, Scope, and Device Boundary (D18, D45, Smaller 6 REVISED)

1. **JSONL is the sole durable authority.** A device's local hash-chained JSONL capture ([`tools/audit_log.py`](../../tools/audit_log.py)) and its authenticated off-device append-only sink witness (`<sink_root>/<host>/<src>/YYYY-MM-DD.jsonl`) are the only durable records. SQLite is strictly a **disposable, 100% rebuildable index** derived from verified JSONL streams (map §8, D18).
2. **Both per-device and fleet-wide indexes (Smaller 6 REVISED, 2026-11-14).** Per the operator ruling recorded in map §8 and map §12 item 7 ("make that both", option 3 "Both"), [`tools/audit_index.py`](../../tools/audit_index.py) supports:
   - **Per-device index (`scope = "device"`):** pinned to exactly one `(host, src)` stream; refuses records from any other host or stream fail-closed.
   - **Fleet-wide index (`scope = "fleet"`):** indexes many independent `(host, src)` streams on the `log-archive` role (each stream isolated by `(host, src)`), supporting out-of-order multi-host arrival while enforcing strict chain order within every stream.
3. **Engine isolation.** CFEngine never opens SQLite (map §8). Index updates never sit on the `cf-agent` convergence path or block local JSONL spool append. On Android, `tendcf-agent` owns both JSONL and SQLite in app-private storage (D45, [`audit-android-push.md`](audit-android-push.md)).
4. **Bare-host stdlib boundary.** [`tools/audit_index.py`](../../tools/audit_index.py) depends solely on the Python standard library (`sqlite3`, `json`, `hashlib`, `pathlib`, etc.) and the sibling [`tools/audit_log.py`](../../tools/audit_log.py). It runs cleanly under `python3 -I -S` with zero third-party packages and passes [`tools/device_boundary_lint.py`](../../tools/device_boundary_lint.py).

---

## 2. Fail-Closed Verification Boundary (Before Any SQLite Write)

No unverified byte may enter SQLite. Every ingestion and rebuild path verifies the entire input stream via [`tools/audit_log.py`](../../tools/audit_log.py) **before** opening a SQLite write transaction, and commits each verified stream inside a single atomic `BEGIN IMMEDIATE` transaction (rolling back completely on any error so zero partial or tainted rows persist).

### 2.1 Five-layer `append-ledger/v1` verification

Every JSONL line from a local spool (`audit.jsonl`), a single JSONL file, or a sink stream directory (`<sink_root>/<host>/<src>/`) MUST pass all five layers of [`schema/vendor/fiefd-schemas/append-ledger/v1/README.md`](../../schema/vendor/fiefd-schemas/append-ledger/v1/README.md) as enforced by [`tools/audit_log.py`](../../tools/audit_log.py):

1. **Parse:** strict UTF-8, `<= 65536` bytes per line, no UTF-8 BOM, no NUL/CR, no blank or unterminated trailing lines (except verified sink `recovered_partials/` pins), no duplicate JSON keys, no `NaN`/`Infinity`, nesting depth `<= 16`, exact safe integers only (`±(2^53 - 1)`), JSON object root.
2. **Schema:** exact 11 v1 envelope fields (`v`, `src`, `host`, `boot_id`, `seq`, `ts`, `mono_ms`, `prev`, `type`, `data`, `h`), closed `type` enum, and closed per-type `data` allowlists (`additionalProperties: false`).
3. **Contract:** Unicode NFC strings, no lone surrogates or control characters, real calendar UTC RFC 3339 timestamp with `Z`, redaction gate (`FORBIDDEN_KEY_NAMES` and `FORBIDDEN_VALUE_PATTERNS`), and exact canonical RFC 8785 JCS wire-byte equality (`raw_line == jcs_dumps(envelope)`).
4. **Hash:** constant-time match of `h == "sha256:" + SHA-256(ascii(prev) || jcs(entry_without_h))`.
5. **Chain:** contiguous `seq` starting at `1` (`prev == sha256:0000...0000` iff `seq == 1`), `prev == prior.h` for every `seq > 1`, and immutable `(host, src)` across the entire stream.

### 2.2 Source-specific integrity and filesystem checks

- **Symlink & regular-file refusal:** Every read and write path is checked with `audit_log`'s ancestor non-symlink walk, `dir_fd`-pinned `O_NOFOLLOW`, and `fstat` regular-file checks. Symlinked JSONL files, FIFOs, and symlinked SQLite database targets are refused fail-closed.
- **Local spool (`AuditSpool` directory):** When `cursor.json` is present beside `audit.jsonl`, the indexer validates `cursor.json` (`host`, `src`, `local_seq`, `local_h`, `acked_seq`, `acked_h`) and refuses if `audit.jsonl` is truncated below `cursor.local_seq` or disagrees with `cursor.local_h` / `cursor.acked_h`.
- **Append-only sink stream (`<sink_root>/<host>/<src>/`):** Acquires shared advisory lock (`.sink.lock` if present), loads verified `recovered_partials/` pins, verifies all committed `YYYY-MM-DD.jsonl` files in sorted day order, cross-checks `state.json` (`host`, `src`, `last_seq`, `last_h`) against the committed chain, and counts `quarantine.jsonl`. Any `state.json` mismatch, truncation, or corrupt committed line fails closed. `quarantine_count` is always recorded on the stream metadata; callers needing strict forensic purity may pass `fail_on_quarantine=True` to refuse streams with non-zero quarantine entries.
- **Fleet sink root (`<sink_root>/`):** Discovers `<host>/<src>` directories without following symlinks, validates directory names against `HOST_NAME_RE` and `SRC_RE`, verifies **all** discovered streams before committing, and commits atomically so a corrupt host stream cannot leave a partial fleet ingest behind.
- **Incremental fork & truncation refusal:** When a stream `(host, src)` is already indexed through `(last_seq, tip_h)`:
  - Any incoming stream with `max_seq < last_seq` is refused as **truncation** (`IndexConflictError`).
  - Every overlapping record `seq <= last_seq` MUST match the indexed `(h, canonical_sha256)` in constant time; any discrepancy is refused as a **fork / equivocation** (`IndexConflictError`).
  - The first new record (`seq == last_seq + 1`) MUST have `prev == tip_h`; any mismatch aborts and rolls back.

---

## 3. Authenticated Release-Identity Event Linkage (No Mutable Prose)

Stage 7 joins `release_decision`, `consent_decision`, and `promise_outcome` (plus `heartbeat` and optional `domain_coverage` / `device_convergence` report rows) **exclusively from verified structured identity and digest fields**.

### 3.1 Non-authority of mutable prose

- In `audit-envelope` v1, free-text fields (`message`, `reason`, `reason_text`, `typed_text`, `raw_input`, `prompt`, `content`, etc.) are structurally blocked by `tools/audit_log.py`'s redaction gate and cannot enter the verified ledger.
- In [`schema/approval-record.schema.json`](../../schema/approval-record.schema.json), `refused` hunk annotations are non-authoritative prose/metadata; the indexer NEVER reads or joins on `refused`.
- In [`schema/report-row.schema.json`](../../schema/report-row.schema.json), `promise_outcome.message` is free-text prose and report-row files are not hash-chained. Unchained `promise_outcome` rows from a `report-row` file are **refused** by the report-row ingestor and NEVER admitted into the authenticated `audit_events` / `promise_outcomes` tables.

### 3.2 Cryptographic release anchor (`release_decision`)

Every verified `release_decision` record on `(host, src)` anchors a release stamp to exact content digests at chain position `(seq, h)`:

```text
(host, src, seq, h) -> (release, release_sha256, goal_sha256, projection_sha256, verdict, validator_version?)
```

- **Equivocation detection (`release_digest_conflict`):** If the same `(host, src, release)` stamp appears in two `release_decision` records carrying different `(release_sha256, goal_sha256, projection_sha256)` tuples, the index explicitly flags `release_digest_conflict = true`. Label equality alone is never silently promoted to cryptographic certainty (see [`iac-papers-research-report-2026-12-10.md`](iac-papers-research-report-2026-12-10.md)).

### 3.3 Joining `release_decision` ↔ `consent_decision` (zero schema bump)

In frozen v1 `audit-envelope.schema.json` (`tools/audit_log.py`), `consent_decision.data` carries `(verdict, key_id, decided_at, decision_sha256, ceremony_class, [grant_id])` and intentionally omits `release` and `goal_sha256`. By construction (`approval-record` digest convention), `decision_sha256 == "sha256:" + SHA-256(JCS(approval_record))`.

To provide **cryptographically authenticated linkage without bumping `schema/`**:

1. **Cryptographic witness join (`link_mode = "cryptographic_witness"`):**
   - When the signed `approval_record` document (`per-change` or `standing-application`) is supplied to `ingest_approval_record(...)`, the indexer strictly parses the JSON, computes `computed_sha256 = "sha256:" + SHA-256(JCS(record))` using `audit_log.jcs_dumps`, validates required structured fields (`record_kind`, `host` key ID, `signer` key ID, `ceremony_class`, `proposed_sha256`, optional `baseline_sha256`, `verdict` / `grant_id`), ignores `refused` prose, and verifies exact equality against any indexed `consent_decision` sharing `(host, src, decision_sha256)` (`signer == key_id`, `ceremony_class`, `verdict`, and `grant_id`). Any mismatch fails closed.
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
   - When no verified `approval_record` witness has been indexed for a `consent_decision.decision_sha256`, the index **never** guesses a join from timestamps, clock proximity, or prose. The `consent_decision` remains queryable by `(host, src, decision_sha256, key_id)` and surfaces in `query_unlinked_events()` under `unwitnessed_consent_decisions`, while the release join honestly reports `consent_status = "unwitnessed"`.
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
- Rows are deduplicated by `(host, row_sha256)` where `row_sha256 = "sha256:" + SHA-256(JCS(row))`, stored in separate tables (`domain_coverage_rows`, `device_convergence_rows`), and joined to `release_decision` strictly on `(device == host, release == release)` as supplementary coverage/convergence context.

---

## 4. SQLite Schema, Pragmas, and Dedup Keys

Both `scope = "device"` and `scope = "fleet"` use the same normalized SQLite schema (`INDEX_SCHEMA_VERSION = 1`), opened with:

```sql
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
```

`synchronous = FULL` with `WAL` matches map §8's durability requirement against power loss and OEM/OS process kills.

| Table | Primary / Dedup Key | Role |
| --- | --- | --- |
| `index_meta` | `PRIMARY KEY (key)` | Stores `schema_version`, `scope` (`device`\|`fleet`), `pinned_host`, `pinned_src`. Checked on every open (fail closed on scope/host mismatch). |
| `streams` | `PRIMARY KEY (host, src)` | Per-stream high-water mark (`first_seq`, `last_seq`, `tip_h`, `last_ts`, `boot_id`, `quarantine_count`, `event_count`). |
| `audit_events` | `PRIMARY KEY (host, src, seq)`, `UNIQUE (host, src, h)` | Every verified `append-ledger/v1` envelope with `canonical_sha256 = sha256(raw_jcs_line)` and canonical `data_json`. |
| `release_decisions` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `release_decision` (`release`, `release_sha256`, `goal_sha256`, `projection_sha256`, `verdict`, `validator_version`). Indexed on `(host, src, release, seq)` and `(host, src, goal_sha256, seq)`. |
| `consent_decisions` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `consent_decision` (`verdict`, `key_id`, `decided_at`, `decision_sha256`, `ceremony_class`, `grant_id`). Indexed on `(host, src, decision_sha256)`. |
| `promise_outcomes` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `promise_outcome` (`release`, `domain`, `bundle`, `entry`, `mode`, `outcome`, `blocked_by_interlock`). Indexed on `(host, src, release, seq)`. |
| `heartbeats` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `heartbeat` (`running_release`, `goal_sha256`, `projection_sha256`, `converged`, `unshipped_count`). |
| `lifecycle_events` | `PRIMARY KEY (host, src, seq)` (FK → `audit_events`) | Typed projection of `lifecycle` (`action`, `release`, `prefix_sha256`, `policy_sha256`, `projector_sha256`). |
| `consent_witnesses` | `PRIMARY KEY (host, src, decision_sha256)` | Verified `approval-record` digest bindings (`proposed_sha256`, `baseline_sha256`, `signer_key_id`, `target_key_id`, `record_kind`, `verdict`, `ceremony_class`, `grant_id`). Never stores `refused` prose. |
| `domain_coverage_rows` | `PRIMARY KEY (host, row_sha256)` | Verified `report-row.schema.json` `domain_coverage` rows, indexed chronologically on `(host, release, domain, recorded_at_utc)` (`YYYY-MM-DDTHH:MM:SS.NNNNNNNNNZ` UTC normalization while preserving original `recorded_at` and `row_sha256`). |
| `device_convergence_rows` | `PRIMARY KEY (host, row_sha256)` | Verified `report-row.schema.json` `device_convergence` rows, indexed chronologically on `(host, release, recorded_at_utc)`. |

---

## 5. Offline Spool Reconnect, Idempotent Replay, and Atomic Delete-and-Rebuild

1. **Offline spool disconnect/reconnect:** While disconnected from the `log-archive` sink, a device keeps appending to its local `AuditSpool` (`seq = K+1 .. N`). When connectivity returns, `AuditShipper` drains unshipped records (potentially redelivering overlapping prefixes on dropped acks). Ingesting the pre-disconnect prefix (`1..K`), re-ingesting `1..K`, and then ingesting the full post-reconnect stream (`1..N`) verifies the overlapping prefix `1..K` byte-for-byte against `(h, canonical_sha256)`, skips duplicates with zero row duplication, checks `rec[K+1].prev == tip_h`, and atomically appends `K+1..N`.
2. **Out-of-order multi-device fleet arrival:** A fleet index (`scope = "fleet"`) accepts streams from devices in arbitrary order (`host-b` before `host-a`, interleaved updates as intermittent devices reconnect). Each `(host, src)` stream maintains an independent hash chain and watermark.
3. **Full delete-and-rebuild guarantee (`rebuild(...)`):**
   - Deleting the SQLite file loses zero durable history because all inputs remain in the verified JSONL streams (and signed approval-record / report-row files).
   - Every open `AuditIndex` connection holds a **shared lifetime advisory lock** (`flock(LOCK_SH)`) on `.<db_name>.lock`. `rebuild(...)` builds a fresh SQLite database in a private `0600` sibling temporary file, verifies and ingests all specified sources, switches the temporary database to `PRAGMA journal_mode = DELETE` and closes it cleanly (so no orphaned WAL frames exist), `fsync`s the file, acquires a **non-blocking exclusive advisory lock** (`flock(LOCK_EX | LOCK_NB)`) on `.<db_name>.lock` (refusing fail-closed with `IndexConflictError` if any `AuditIndex` connection is still open on `db_path`, so an open writer can never silently commit to an unlinked inode), atomically `os.replace`s the target database path, removes any stale `<db>-wal` / `<db>-shm` sidecars left by a prior database, and `fsync`s the parent directory.
   - If any source fails verification during `rebuild(...)`, the temporary file is removed and any pre-existing SQLite database remains untouched.
   - **Query-equivalence invariant:** `export_canonical_snapshot()`, `query_release_joins()`, `query_promise_joins()`, `query_unlinked_events()`, and `query_fleet_status()` produce identical deterministic output whether the DB was built incrementally across offline reconnects and duplicate deliveries or deleted and rebuilt from scratch via `rebuild(...)`.

---

## 6. Reference Implementation and Non-Goals

- **Implementation:** [`tools/audit_index.py`](../../tools/audit_index.py) (CLI subcommands: `ingest`, `rebuild`, `query-joins`, `status`).
- **Contract and fault tests:** [`tests/audit/test_audit_index.py`](../../tests/audit/test_audit_index.py), runnable via `python3 -I -S -m unittest discover -s tests/audit -v`.
- **Explicit non-goals for this PR:**
  - No edits to `schema/` or [`tools/audit_log.py`](../../tools/audit_log.py).
  - No live wiring of `cf-agent` or `tendcf-validate` emitters (tracked separately in Stage 7 rollout).
  - No `monitor` role or cross-host alerting daemon (State 2 Stage 9, map §8 and map §13).
