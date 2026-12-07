# SumSync Spec — CLI Surface (`sumsync-cli`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §11)  
> **Scope & Context:** Headless CLI & daemon frontend; see [`../SPEC.md`](../SPEC.md) & [`runner.md`](runner.md)

---

## 11. CLI Surface (`sumsync-cli`)

```bash
# Create, list, inspect, and safely delete local sync jobs
# (Mirror requires explicit --confirm-mirror-destructive in scripts)
sumsync job create "Home-Backup" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/backup/Docs \
  --exclude "**/node_modules/**" --exclude "**/.git/**" \
  --versioning trash:30d
sumsync job list
sumsync job show "Home-Backup"
sumsync job delete "Home-Backup" [--yes] [--force] [--json]

# Dry-run diff preview (default safe workflow; supports --json)
sumsync plan "Home-Backup"
sumsync plan "Home-Backup" --json

# Execute planned sync (--force-delete-override is interactive-only and forbidden with --non-interactive)
sumsync sync "Home-Backup"

# Inspect audit trail, conflicts, and version snapshots (v0.2+)
sumsync audit <run-id> --json
sumsync conflicts list "Home-Backup"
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

