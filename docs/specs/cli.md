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
sumsync versions list "Home-Backup" [--side <left|right>] [--path <rel-path>] [--json]
sumsync versions restore "Home-Backup" <rel-path> [--side <left|right>] [--run-id <run-id>] [--op-id <op-id>] [--to <dest-rel-path>] [--overwrite] [--json]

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

### 11.3 Conflict Inspection & Resolution (`sumsync conflicts`)

```bash
sumsync conflicts list <job> [--run-id <run-id>] [--json]
sumsync conflicts resolve <job> <path> --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
sumsync conflicts resolve <job> --all --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
```

- **Listing (`conflicts list`):** Resolves `<job>` by name or `job_id` and reads persisted `AuditOutcome::Conflict` rows from `run_audit_events` for the latest `sync_runs` record (or `--run-id` after validating it belongs to `<job>`), displaying both sides' metadata.
- **Targeted Resolution (`conflicts resolve`):** Acquires full two-layer mutual exclusion (`OsJobLock` + fenced SQLite lease), runs Startup Reconciliation, re-scans under lock, verifies `<path>` is currently in conflict (failing with `ConflictNotFound` otherwise), and executes ONLY the actions (plus compound `action_group_id`s / descendants) needed to resolve the selected conflict(s) under the chosen strategy (`left`, `right`, `keep-both`, `newer`) while preserving any other unresolved conflicts in `run_audit_events`.

### 11.4 Version Snapshot Listing & Atomic Restore (`sumsync versions`)

```bash
sumsync versions list <job> [--side <left|right>] [--path <rel-path>] [--json]
sumsync versions restore <job> <rel-path> [--side <left|right>] [--run-id <run-id>] [--op-id <op-id>] [--to <dest-rel-path>] [--overwrite] [--json]
```

- **Listing (`versions list`):** Scans `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` on one or both local endpoints with strict symlink containment, returning snapshots ordered newest-first.
- **Atomic Restore (`versions restore`):** Acquires the Layer-1 OS exclusive lock and verifies no active SQLite lease before restoring. Files are restored atomically via `StorageEndpoint::write_stream` with `VerifyPolicy::VerifyReadBack` (keeping the original snapshot intact in `.sumsync-versions`). Fails closed when the destination already exists unless `--overwrite` is passed, in which case the existing destination is first preserved into a fresh collision-free version slot. If snapshots exist on both Left and Right and `--side` is omitted, fails closed requesting `--side`.

