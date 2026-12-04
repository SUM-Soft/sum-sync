# SumSync Spec — SQLite State, OS+Fencing Locks, Migrations & Crash Recovery (`sumsync-state`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §7)  
> **Scope & Context:** Depends on `sumsync-model`; see [`model.md`](model.md), [`runner.md`](runner.md), & [`security.md`](security.md)

---

## 7. SQLite State, OS+Fencing Locks, Migrations & Crash Recovery (`sumsync-state`)

Enable on every connection:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### 7.1 Schema Versioning & Safe Migrations
- Track schema version via `PRAGMA user_version` + `schema_migrations`.
- **Downgrade Guard:** Refuse to open DB when `user_version > CURRENT_SCHEMA_VERSION` (`StateError::NewerSchemaVersion`).
- **Pre-Migration Online Backup:** Before migrating `v -> v+1`, copy DB via SQLite online backup API to `state.db.bak.v<v>`, then apply forward migration inside a single transaction.

### 7.2 Complete SQLite Schema (`v1`)

```sql
CREATE TABLE schema_migrations (
    version             INTEGER PRIMARY KEY,
    app_version         TEXT NOT NULL,
    applied_at_ms       INTEGER NOT NULL
);

CREATE TABLE jobs (
    job_id              TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    mode                TEXT NOT NULL,            -- 'two_way' | 'mirror' | 'update'
    compare_method      TEXT NOT NULL,
    conflict_policy     TEXT NOT NULL,
    symlink_policy      TEXT NOT NULL,
    verify_policy       TEXT NOT NULL,
    left_endpoint_json  TEXT NOT NULL,            -- Non-secret config ONLY (references keyring account_id)
    right_endpoint_json TEXT NOT NULL,
    filter_rules_json   TEXT NOT NULL,
    versioning_json     TEXT NOT NULL,
    safety_json         TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- Monotonic fencing-token lease paired with mandatory OS exclusive file lock (`locks/<job_id>.lock`)
-- Row is retained on unlock (owner_id = NULL) so `fencing_token` NEVER resets or decreases.
CREATE TABLE job_locks (
    job_id              TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL DEFAULT 0,
    owner_id            TEXT,                     -- NULL when unlocked; "<hostname>:<pid>:<uuid>" when held
    acquired_at_ms      INTEGER,
    heartbeat_at_ms     INTEGER,
    lease_ttl_ms        INTEGER NOT NULL DEFAULT 30000
);

CREATE TABLE endpoint_cursors (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL,            -- 'left' | 'right'
    delta_cursor        TEXT,                     -- OneDrive @odata.deltaLink
    root_item_id        TEXT,                     -- Canonical remote root item_id for top-down RelPath reconstruction
    root_fingerprint    TEXT,                     -- Detects swapped USB drive / remounted share
    last_full_scan_ms   INTEGER,
    PRIMARY KEY (job_id, side)
);

-- Maintained by `sumsync-runner` via `sumsync-state` (never touched directly by `sumsync-onedrive`)
CREATE TABLE remote_item_index (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL,            -- 'left' | 'right'
    item_id             TEXT NOT NULL,
    parent_id           TEXT,
    name                TEXT NOT NULL,
    rel_path            TEXT,                     -- NULL for out-of-scope ancestor chains tracked above root_item_id
    entry_json          TEXT NOT NULL,
    PRIMARY KEY (job_id, side, item_id)
);
CREATE INDEX idx_remote_item_path ON remote_item_index(job_id, side, rel_path);

-- Canonical 3-way sync baseline (updated ATOMICALLY per completed & verified action or action_group)
CREATE TABLE baseline_entries (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    rel_path            TEXT NOT NULL,
    kind                TEXT NOT NULL,            -- 'file' | 'directory' | 'symlink'
    size_bytes          INTEGER NOT NULL,
    left_file_id        TEXT,
    right_file_id       TEXT,
    left_mtime_ms       INTEGER NOT NULL,
    right_mtime_ms      INTEGER NOT NULL,
    left_etag           TEXT,
    right_etag          TEXT,
    left_ctag           TEXT,
    right_ctag          TEXT,
    hash_alg            TEXT,
    hash_value          TEXT,
    symlink_target      TEXT,                     -- Populated when kind == 'symlink'
    synced_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (job_id, rel_path)
);

CREATE TABLE sync_runs (
    run_id              TEXT PRIMARY KEY,
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL,
    started_at_ms       INTEGER NOT NULL,
    finished_at_ms      INTEGER,
    status              TEXT NOT NULL,            -- 'planned' | 'reconciling' | 'running' | 'completed' | 'aborted' | 'failed'
    unchanged_count     INTEGER NOT NULL DEFAULT 0,
    files_copied        INTEGER NOT NULL DEFAULT 0,
    files_moved         INTEGER NOT NULL DEFAULT 0,
    files_deleted       INTEGER NOT NULL DEFAULT 0,
    conflicts_count     INTEGER NOT NULL DEFAULT 0,
    bytes_transferred   INTEGER NOT NULL DEFAULT 0,
    error_summary       TEXT
);

-- Two-phase intent journal closing the FS/Cloud-vs-SQLite dual-write crash window
CREATE TABLE transfer_journal (
    run_id                  TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    job_id                  TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    op_index                INTEGER NOT NULL,
    op_id                   TEXT NOT NULL UNIQUE, -- UUID for deterministic temp & version naming
    action_group_id         TEXT,                 -- Links compound steps (e.g. ReplaceSubtree + Copy); baseline commits on group completion
    resumed_from_op_id      TEXT,                 -- Links adopted OneDrive upload session back to prior run's op_id without mutating old run
    fencing_token           INTEGER NOT NULL,
    rel_path                TEXT NOT NULL,
    action_json             TEXT NOT NULL,
    status                  TEXT NOT NULL,        -- 'pending' | 'in_progress' | 'reconcile_required' | 'resumable' | 'superseded' | 'reconciled' | 'done' | 'failed' | 'aborted'
    source_pre_state_json   TEXT,
    target_pre_state_json   TEXT,
    expected_size           INTEGER,
    expected_hash_alg       TEXT,
    expected_hash_value     TEXT,
    upload_session_url_enc  BLOB,                 -- AEAD envelope (Section 9.3); cleared on terminal status
    session_expires_ms      INTEGER,              -- Refreshed on EVERY chunk checkpoint from Graph expirationDateTime
    bytes_transferred       INTEGER NOT NULL DEFAULT 0,
    total_bytes             INTEGER NOT NULL DEFAULT 0,
    last_error              TEXT,
    updated_at_ms           INTEGER NOT NULL,
    PRIMARY KEY (run_id, op_index)
);
CREATE INDEX idx_journal_resumable ON transfer_journal(job_id, status, rel_path);
CREATE INDEX idx_journal_group ON transfer_journal(run_id, action_group_id);

-- By default, persists ONLY non-UnchangedBothSides decisions (unless verbose diagnostics requested);
-- unchanged totals are recorded in `sync_runs.unchanged_count`.
CREATE TABLE run_audit_events (
    run_id              TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    rel_path            TEXT NOT NULL,
    decision_reason     TEXT NOT NULL,
    action_summary      TEXT,
    outcome             TEXT NOT NULL,            -- 'planned' | 'executed' | 'skipped' | 'conflict' | 'blocked' | 'failed'
    detail_json         TEXT,
    timestamp_ms        INTEGER NOT NULL,
    PRIMARY KEY (run_id, seq)
);
```

### 7.3 Two-Layer Mutual Exclusion: OS Exclusive Process Lock + Monotonic `fencing_token`
To eliminate the single-host split-brain race where a paused Process A resumes after its SQLite lease expires while Process B is running:
1. **Layer 1 — Kernel-Enforced OS Exclusive Lock (Acquired FIRST):**
   - Derive `<canonical_db_dir>/locks/<job_id>.lock` from the canonicalized `state.db` directory (`0600` permissions) and acquire a non-blocking exclusive OS lock:
     - **Linux / macOS:** `flock(LOCK_EX | LOCK_NB)`
     - **Windows:** `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)`
   - Hold the open file descriptor for the **entire duration** of the run. If another local process tries to run the same job while Process A is alive (even if Process A is paused by the OS scheduler or stalled on I/O), the kernel rejects Process B immediately with `RunnerError::JobAlreadyRunning`. If Process A crashes (`SIGKILL` / power loss), the OS kernel automatically releases the lock!
2. **Layer 2 — SQLite `job_locks` Lease + Monotonic `fencing_token` (Acquired SECOND):**
   - Once Layer 1's OS exclusive lock is held, any existing non-`NULL` `owner_id` in `job_locks` belongs to a dead local process and is **immediately superseded** (no waiting `lease_ttl_ms`): inside `BEGIN IMMEDIATE`, increment `fencing_token = fencing_token + 1`, set `owner_id`, `acquired_at_ms`, `heartbeat_at_ms`.
   - Heartbeat updates every `lease_ttl_ms / 3` (10s); failure cancels all internal worker tasks via `CancellationToken` (`RunnerError::LeaseLost`).
   - Every SQLite write verifies `(job_id, owner_id, fencing_token)` inside `BEGIN IMMEDIATE` (protecting against stale internal tasks or simulated lease takeover).
3. **Release Order:** Clear `job_locks.owner_id = NULL` (preserving `fencing_token`) -> drop OS file lock.
4. **Scope Honesty:** Local OS lock + local SQLite `fencing_token` guarantees single-host split-brain exclusion. Running the same job concurrently from *multiple independent machines* against a shared remote is explicitly unsupported in the single-host core (`v0.1`–`v0.5`) and would require distributed lock coordination or server-side fencing tokens.

### 7.4 Transfer Journal Lifecycle, Startup Reconciliation, Compound Groups & Clean Resumable Handoff

#### Journal Status States
| Status | Meaning |
|---|---|
| `pending` | Planned, not yet started |
| `in_progress` | Actively executing under current `fencing_token` |
| `reconcile_required` | Set on startup for crashed `in_progress` ops awaiting endpoint inspection |
| `resumable` | Interrupted chunked upload with valid, unexpired `upload_session_url_enc` available to be adopted |
| `superseded` | Prior run's `resumable` row cleanly adopted (or replaced) by a newer `sync_run` (old run history stays immutable!) |
| `reconciled` | Verified committed on endpoint during Startup Reconciliation; baseline updated |
| `done` | Completed and verified normally; baseline updated |
| `failed` | Terminal error; not auto-resumed |
| `aborted` | Rolled back / temp files cleaned; will be re-planned fresh if still needed |

#### Startup Reconciliation Decision Matrix (Pre-Scan Recovery)
On job startup (under OS lock + `fencing_token`), any interrupted `in_progress` rows are transitioned to `reconcile_required` and resolved before scanning:

- **Pre-step — Stranded `.sumsync.swap.*` / `.sumsync.case.*` Recovery:** Match stranded swap/case temp paths against `reconcile_required` `Move` rows before scanning or running `cleanup_temp_files`:
  - If destination is absent and source/temp matches expected source state, complete the intended rename and advance to **Case A**;
  - If destination already exists or rename cannot complete safely, roll back the temp entry to its original path (when original is absent) and fall into **Case B**;
  - Generic `cleanup_temp_files` MUST NEVER delete `.sumsync.swap.*` or `.sumsync.case.*`.

| Outcome | Applies When | Recovery Action |
|---|---|---|
| **Case A — Committed on Target** | Target matches expected post-state (`expected_size` + `expected_hash` for `Copy`, destination matches & source absent for `Move`, target absent for `Delete`, dir/symlink present for `CreateDir`/`CreateSymlink`) | Mark row `reconciled`, clear `upload_session_url_enc = NULL`, update `baseline_entries` (or commit full `action_group_id` once the final step of the group is verified). |
| **Case B — Uncommitted / External Edit** | (1) Target still matches `target_pre_state` (or `.sumsync.tmp.<job8>.<op_id>` remains): OR (2) on an atomic endpoint (`supports_atomic_rename == true`), target matches NEITHER `target_pre_state` NOR expected post-state (external concurrent edit during crash). | For (1): delete `.sumsync.tmp.*` (or keep valid unexpired OneDrive `upload_session_url_enc` as `resumable`), mark `aborted` (or `resumable`), leave `baseline_entries` untouched. For (2): do NOT mutate target or baseline; clean temp file, mark `aborted`, let the next fresh scan surface a normal conflict. |
| **Case C — Non-Atomic Overwrite Interrupted Mid-Write** | `!supports_atomic_rename` AND an overwriting `Copy` crashed mid-write leaving target matching NEITHER `target_pre_state` NOR expected post-state. | If versioning copy exists at `<version_root>/<ts>_<run_id>/<op_id>/<rel_path>`: restore it atomically/back to `rel_path`, mark `aborted`, keep `baseline_entries` untouched so the next fresh plan retries cleanly with zero data loss. If `PermanentDelete` + `allow_non_atomic_overwrite = true` (no backup exists): mark `failed`, keep `baseline_entries` untouched, and emit an explicit recovery audit event rather than guessing which version won. |

#### Compound Group (`action_group_id`) Crash-Recovery Rule
- When operations belong to an `action_group_id` (e.g., `ReplaceSubtree(Project/)` + `Copy(File Project)`):
  1. Each step writes its own `transfer_journal` row sharing `action_group_id`.
  2. `baseline_entries` for the group (`Project/` and its old children + the new `File Project`) MUST NOT be updated until the **final step** of the group completes and passes verification — then all baseline deletions + new baseline insert commit in **one atomic SQLite transaction**.
  3. If a crash happens mid-group (e.g., `ReplaceSubtree` moved `Project/` to `.sumsync-versions`, crash before `Copy(File Project)`): Startup Reconciliation sees the incomplete group, verifies whether the final `Copy` landed (Case A -> commit entire group baseline; Case B -> mark incomplete steps `aborted` while keeping `baseline_entries` intact and preserving the `.sumsync-versions` copy so the next fresh plan safely completes the replacement without losing data!).

#### Clean Resumable Upload Adoption Across Runs
- When a new `sync_run` (`new_run_id`, `new_fencing_token`) plans a `Copy` to OneDrive for `rel_path`, it checks for the latest `status = 'resumable'` row for `(job_id, rel_path)`:
  - **If `source_pre_state` matches current source AND `now_ms < session_expires_ms`:**
    1. Decrypt `upload_session_url_enc` (using old row's full Section 9.3 AAD: `version || key_id || job_id || old_run_id || old_op_id`), verify via `GET uploadUrl` -> `nextExpectedRanges`.
    2. Create a **brand-new** `transfer_journal` row in `new_run_id` (`new_op_id`, `new_fencing_token`, **`resumed_from_op_id = old_op_id`**), re-encrypting the session URL under the new row's Section 9.3 AAD (`version || key_id || job_id || new_run_id || new_op_id`).
    3. Mark the old row `status = 'superseded'` and clear `old.upload_session_url_enc = NULL` in the same SQLite transaction (never mutating the old run's `fencing_token` or run summary!).
    4. Resume uploading chunks, updating `session_expires_ms` and `bytes_transferred` on the **new** row at every chunk checkpoint!
  - **If expired, `HTTP 404`, source changed, or no longer in plan:** best-effort `DELETE uploadUrl`, clear `upload_session_url_enc`, mark old row `'aborted'`.

### 7.5 `BaselineEntry` Consistency & Update Rules
`baseline_entries` represents ONLY the **last verified, mutually consistent state** across both sides:
- **Updated ONLY on:** verified `Copy`/`Move`/`CreateDir`/`CreateSymlink`, completed `action_group_id` (`ReplaceSubtree + Copy`), `RecordBaselineOnly`, completed `Delete`, `ForgetBaseline`, or `RefreshFileIdOnly` (updates `file_id` only).
- **NEVER updated on:** unresolved `Conflict`, failed `VerifyPolicy`, `SkippedConcurrentModification`, incomplete `action_group_id`, partial transfer, `PlanIssue` block, or single-side unpropagated mutation.
