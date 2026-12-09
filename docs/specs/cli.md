# SumSync Spec — CLI Surface (`sumsync-cli`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §11)  
> **Scope & Context:** Headless CLI & daemon frontend; see [`../SPEC.md`](../SPEC.md) & [`runner.md`](runner.md)

---

## 11. CLI Surface (`sumsync-cli`)

```bash
# Create, list, inspect, update, and safely delete local sync jobs
# (Mirror requires explicit --confirm-mirror-destructive in scripts)
sumsync job create "Home-Backup" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/backup/Docs \
  --exclude "**/node_modules/**" --exclude "**/.git/**" \
  --versioning trash:30d
sumsync job list
sumsync job show "Home-Backup"
sumsync job update "Home-Backup" --exclude "**/node_modules/**" --exclude "**/*.tmp" --max-delete-count 100
sumsync job delete "Home-Backup" [--yes] [--force] [--json]

# Dry-run diff preview (default safe workflow; supports --json)
sumsync plan "Home-Backup"
sumsync plan "Home-Backup" --json

# Execute planned sync (--force-delete-override is interactive-only and forbidden with --non-interactive)
sumsync sync "Home-Backup"

# Inspect audit trail, conflicts, and version snapshots (v0.2+)
sumsync audit <run-id> --json
sumsync conflicts list "Home-Backup" [--run-id <run-id>] [--json]
sumsync conflicts resolve "Home-Backup" <path> --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
sumsync conflicts resolve "Home-Backup" --all --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
sumsync versions list "Home-Backup"

# Authenticate Microsoft account (v0.3+: PKCE or --device-code)
sumsync auth login onedrive --name home
sumsync auth login onedrive --name work --tenant <tenant-id> --client-id <optional-byo-id>

# Daemon mode (runs scheduled & real-time jobs; systemd-ready)
sumsync daemon --config ~/.config/sumsync/config.toml
```

### 11.1 Safe Job Deletion (`sumsync job delete`)

```bash
sumsync job delete <job> [--yes] [--force] [--json]
```

- **Target Resolution:** Resolves `<job>` by unique job name first, then by `job_id` (consistent with `job show`, `plan`, and `sync`). Fails with `JobNotFound` if no matching job exists without creating a lock file.
- **Metadata-Only Guarantee:** Deletes **only** the `jobs` row and its cascaded SQLite state (`job_locks`, `endpoint_cursors`, `remote_item_index`, `baseline_entries`, `sync_runs`, `transfer_journal`, `run_audit_events`). It MUST NEVER modify or delete files on Left/Right endpoints or `.sumsync-versions` snapshots.
- **Mutual Exclusion & Lock Cleanup (never bypassed by `--force`):**
  1. Acquires the Layer-1 kernel-enforced OS exclusive lock (`<canonical_db_dir>/locks/<job_id>.lock`) **before** inspecting recovery state, prompting, or deleting. Fails immediately with `RunnerError::JobAlreadyRunning` if another process holds the OS lock.
  2. Re-verifies the job row exists under the OS lock and checks `job_locks.owner_id`: fails cleanly with `StateError::JobLocked` if an active SQLite lease is held (also enforced atomically inside `StateStore::delete_job`).
  3. Only after `StateStore::delete_job` commits successfully, releases and closes the OS lock handle and removes `locks/<job_id>.lock` (ignoring `NotFound`). On refusal or error, the lock file is released without unlinking.
- **Crash-Recovery Guard (`--force`):**
  - Inspects `transfer_journal` for unfinished recovery rows in statuses `in_progress`, `reconcile_required`, or `resumable`.
  - If any exist and `--force` is NOT passed, refuses deletion with an actionable diagnostic warning stating the per-status counts, warning that deletion discards recovery state for potentially stranded `.sumsync.swap.*` / `.sumsync.case.*` files or resumable upload sessions, and recommending `sumsync sync <job>` to reconcile or `--force` to discard recovery state.
- **Confirmation Guard (`--yes`):**
  - Unless `--yes` is passed, requires interactive TTY confirmation (`yes`), clearly stating that deletion permanently wipes the job's 3-way baseline and audit history while leaving endpoint files and `.sumsync-versions` snapshots untouched (and calling out discarded recovery rows if `--force` is active).
  - Fails closed when stdin is not a TTY and `--yes` is omitted (never bypassed by `--force`).
  - Interrupt signals (`SIGINT`/`SIGTERM`) cancel the interactive prompt cooperatively, releasing the OS lock cleanly without deleting the job or unlinking the lock file.
- **Structured Output (`--json`):** Emits a `JobDeleteReport` JSON object containing `job_id`, `job_name`, `deleted`, `endpoint_files_touched` (`false`), `baseline_entries_removed`, `sync_runs_removed`, `discarded_recovery_entries`, `forced`, and `lock_file_removed`.

### 11.2 Safe Job Updates (`sumsync job update`)

```bash
sumsync job update <job> [options] [--json]
```

- **Target Resolution & Patch Semantics:**
  - Resolves `<job>` by unique job name first, then by `job_id` (consistent with `job show`, `job delete`, `plan`, and `sync`). Fails with `JobNotFound` without creating a lock file if no matching job exists.
  - Applies **patch semantics**: only explicitly provided flags are updated; all unspecified policy, safety, and filter fields retain their persisted values.
  - Rejects no-op invocations where no mutable update flag is supplied before opening the state store or acquiring locks.
- **Allowed Mutable Fields:**
  - **Rename:** `--name <new-name>` (non-empty; unique-name validation enforced).
  - **Sync Policies:** `--mode <two-way|mirror|update>`, `--compare <hash-if-available|time-and-size|content-hash-always>`, `--conflict <mark-for-review|keep-both-rename|prefer-left|prefer-right|prefer-newer-mtime>`, `--symlink <skip|follow|preserve-if-supported>`, `--verify <stream-hash|verify-read-back|size-only>`, `--versioning <trash:<N>d|trash:<folder>:<N>d|permanent|recycle-bin>`.
  - **Safety Policy:** `--max-delete-count <COUNT>`, `--max-delete-percent <PERCENT>`, `--no-delete-limits` (conflicts with `--max-delete-count` / `--max-delete-percent`), `--allow-unattended-deletes` / `--no-allow-unattended-deletes`, and `--allow-non-atomic-overwrite` / `--no-allow-non-atomic-overwrite`.
  - **Filter Rules:** `--include <GLOB>` (repeatable; replaces current include list) / `--clear-includes`, `--exclude <GLOB>` (repeatable; replaces current exclude list) / `--clear-excludes`, `--min-size <BYTES>` / `--clear-min-size`, and `--max-size <BYTES>` / `--clear-max-size`. Updating filters post-baseline preserves existing `baseline_entries`; excluded entries remain protected under `ExcludedByUserFilter` (`docs/SPEC.md` §13).
- **Safety Guards:**
  - **Immutable Endpoints:** `--left` and `--right` endpoints MUST NOT be accepted or modified by `sumsync job update`. Changing endpoint roots while retaining `baseline_entries` / `endpoint_cursors` would corrupt 3-way diff semantics; users must create a new job instead.
  - **Mutual Exclusion:**
    1. Acquires the Layer-1 kernel-enforced OS exclusive lock (`<canonical_db_dir>/locks/<job_id>.lock`) **before** checking active leases, prompting, or updating. Fails immediately with `RunnerError::JobAlreadyRunning` if another process holds the OS lock.
    2. Re-reads the job row under the OS lock and checks `job_locks.owner_id`: fails cleanly with `StateError::JobLocked` if an active SQLite lease is held (also enforced atomically inside `StateStore::update_job`).
    3. Releases the OS lock handle on completion without unlinking the lock file (unless the job row was confirmed absent under the lock).
  - **Pre-Write Validation:** Validates `--versioning`, non-empty `--name`, duplicate target name, and `JobConfig::validate()` (glob compilation, size range `min_size <= max_size`, delete percentage `0.0..=100.0`, versioning folder/retention) **before** prompting or persisting.
  - **Destructive Mode Confirmation:** Switching `--mode` from `two-way` or `update` to `mirror` MUST enforce the same confirmation guard as `sumsync job create`: pass `--confirm-mirror-destructive` in non-interactive/scripted usage (or when `--non-interactive` is set, which fails closed without prompting), or confirm interactively on a TTY (`yes`, cooperatively cancellable via `SIGINT`/`SIGTERM`). Updates on a job already in `mirror` mode do not re-prompt.
- **Structured Output (`--json`):** Emits the updated `JobShowReport` JSON object (same schema as `sumsync job create --json` and `sumsync job show --json`), reflecting the persisted `JobRecord`, endpoint URIs, `baseline_entries`, and `latest_run`.

### 11.3 Conflict Inspection & Targeted Resolution (`sumsync conflicts list` / `resolve`)

```bash
sumsync conflicts list <job> [--run-id <run-id>] [--json]
sumsync conflicts resolve <job> <path> --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
sumsync conflicts resolve <job> --all --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
```

#### Listing Unresolved Conflicts (`sumsync conflicts list`)

- **Target Resolution (Read-Only):** Resolves `<job>` by unique job name first, then by `job_id` (consistent with `job show`, `plan`, and `sync`). Fails with `RunnerError::JobNotFound` without acquiring write locks or creating lock files if no matching job exists.
- **Run Selection & Ownership Validation:**
  - When `--run-id <run-id>` is omitted, reads `AuditOutcome::Conflict` rows from the most recent `sync_runs` record for `<job>` (ordered by `fencing_token DESC, started_at_ms DESC, run_id DESC`). If the job has no persisted runs yet, returns an empty conflict list cleanly with `run_id: null` and `run: null`.
  - When `--run-id <run-id>` is provided, validates that `<run-id>` exists (`RunnerError::RunNotFound`) AND belongs to `<job>` (`RunnerError::RunJobMismatch`), then reads its `AuditOutcome::Conflict` rows from `run_audit_events`.
- **Human-Readable & Structured Output (`--json`):**
  - Human-readable text displays the job identity, target run metadata, conflict count, and for each conflict: relative path, conflict kind/reason, and both sides' metadata (`kind`, `size`, `mtime_ms`, `hash`, `symlink_target`, or `(absent)`).
  - `--json` emits a `ConflictListOutcome` JSON object containing:
    - `job_id`: string
    - `job_name`: string
    - `run_id`: string or `null`
    - `run`: persisted `SyncRun` object or `null`
    - `conflicts`: array of `ListedConflict` objects (`seq`, `path`, `kind`, `reason`, `left`, `right`, `timestamp_ms`)

#### Targeted & Bulk Resolution (`sumsync conflicts resolve`)

- **Upfront Argument & Flag Validation (before opening locks or touching endpoints):**
  - Exactly one target selector MUST be supplied: either `<path>` OR `--all`. Passing both `<path>` and `--all`, or passing neither, is rejected as a usage error.
  - `--choose <left|right|keep-both|newer>` is required and maps to `PreferLeft`, `PreferRight`, `KeepBothRename`, and `PreferNewerMtime` respectively.
  - `<path>` is validated and NFC-normalized via `RelPath::new` (rejecting empty paths, leading/trailing `/`, `.`/`..` traversal segments, and NUL bytes).
  - `--force-delete-override` is interactive-only and MUST be rejected when combined with `--non-interactive`.
- **Two-Layer Locking, Startup Reconciliation & Live Conflict Verification:**
  1. Resolves `<job>` by unique name first, then `job_id`.
  2. Acquires full two-layer mutual exclusion (Layer-1 kernel-enforced `OsJobLock` + Layer-2 monotonic SQLite `fencing_token` lease + heartbeat; fails immediately with `RunnerError::JobAlreadyRunning` if locked, and aborts with `RunnerError::LeaseLost` if the lease is superseded).
  3. Runs full Startup Reconciliation (`reconcile_startup_state`) strictly under lock before scanning.
  4. Performs a fresh endpoint scan + bounded two-pass hash comparison under lock using `ConflictPolicy::MarkForReview` to discover the live set of active conflicts.
  5. Evaluates `SafetyViolation::PossibleUnmountedRoot` on the live scan before declaring zero conflicts (Invariant **I8**).
  6. For `<path>`: verifies `<path>` is currently in conflict on live endpoints. If already resolved or absent, fails closed with `RunnerError::ConflictNotFound` without overwriting the latest run's conflict history (if Startup Reconciliation emitted recovery audit events, those events plus the live conflicts are persisted on an `aborted` run before returning `ConflictNotFound`).
  7. For `--all`: if zero live conflicts exist, records a clean `completed` run with `conflicts_count = 0` and exits `0`.
- **Scoped Execution, Compound Groups & Preserving Sibling Conflicts / Ties:**
  - Plans and executes **only** the actions needed to resolve the selected conflict(s) under `--choose`, while evaluating full snapshots so occupied paths, post-plan case collisions (Invariant **I6**), unreadable/excluded subtree barriers (Invariant **I10**), and empty-root detection remain exact.
  - Includes required ancestor `CreateDir` ops (e.g., recreating deleted parent directories when restoring a `ModifyDelete` file), compound `action_group_id` steps (`ReplaceSubtree + Copy`, `PreReplaceDelete + CreateDir`, `KeepBothRename`), and descendant actions (e.g., `TypeMismatch` `File <-> Dir` or `DeleteModifySubtree` resolution).
  - Skips heuristic rename pairing (Step 3) so unrelated non-conflict files are never moved or mutated, and preserves valid prior `resumable` upload sessions for paths outside the selected conflict scope.
  - **Equal-Mtime Tie Preservation (`--choose newer`):** When `|left.mtime_ms - right.mtime_ms| <= mtime_tolerance_ms` (or for `ModifyDelete` / `DeleteModifySubtree` where one side has no mtime), NEVER silently picks a winner; leaves both sides and baseline untouched, records the conflict under `unresolved_selected_paths` and `remaining_conflicts`, and keeps it visible in `run_audit_events`.
  - **Unidirectional `Mirror` Mode Safety:** Because `Mirror` jobs never mutate `Left`, resolving a `Mirror` `DeleteModifySubtree` conflict (caused by an excluded or unreadable descendant vetoing `ReplaceSubtree`) with `--choose right`, `--choose keep-both`, or `--choose newer` preserves the conflict and its nested directories untouched without deleting on `Right` or mutating `Left`; `--choose left` on an individual non-excluded child deletes that child on `Right` (subject to versioning and safety guardrails) while preserving the root's excluded/unreadable veto.
  - **Sibling Conflict & Failure Visibility:** Every unselected unresolved conflict — plus any selected conflict that remained unresolved (equal-mtime tie, blocking `PlanIssue`, `SafetyBlocked`, concurrent modification skip, cancellation, or execution failure) — remains untouched on endpoints and is recorded as `AuditOutcome::Conflict` in `run_audit_events` for the new run so subsequent `sumsync conflicts list` calls continue to surface it accurately.
  - **Safety Circuit Breakers & Versioning:** Enforces standard `SafetyPolicy` guardrails (`max_delete_count`, `max_delete_percent`, `block_if_root_empty`, `allow_unattended_deletes`, `allow_non_atomic_overwrite`, interactive-only `--force-delete-override`) scoped to the selected resolution's planned deletes, collision-free versioning before destructive ops, two-sided TOCTOU guards, post-copy verification, and post-run retention cleanup on clean completion.
- **Structured Output (`--json`) & Exit Status:**
  - `--json` emits a `ConflictResolveOutcome` JSON object containing:
    - `job_id`, `job_name`, `selection` (`{"path": "..."}` or `"all"`), `choice` (`"left" | "right" | "keep_both" | "newer"`)
    - `selected_conflicts`: array of matched conflict `RelPath`s
    - `resolved_paths`: array of selected conflict `RelPath`s resolved in this run
    - `unresolved_selected_paths`: array of selected conflict `RelPath`s preserved unresolved
    - `remaining_conflicts`: array of all remaining `Conflict` objects (with both sides' metadata)
    - `run`: persisted `SyncRun` record
    - `plan`: scoped `DiffPlan`
    - `actions_executed`, `actions_skipped_concurrent`, `actions_failed`, `versions_pruned`, `history_runs_pruned`
  - Exits `0` when the run finishes with `status = completed` (including clean equal-mtime tie preservation under `--choose newer` and zero-conflict `--all` runs); exits non-zero on invalid flags, `JobNotFound`, `ConflictNotFound`, `JobAlreadyRunning`, `LeaseLost`, `SafetyBlocked`, cancellation, or `failed`/`aborted` runs.

