//! End-to-end subprocess integration tests for the `sumsync` CLI binary (`apps/sumsync-cli`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use sumsync_model::{
    Action, EntryKind, ExpectedEntryState, JournalStatus, RelPath, RemoteItemMetadata, Side,
};
use sumsync_runner::OsJobLock;
use sumsync_state::{EndpointCursor, NewJournalEntry, RunStatus, StateStore, UpsertRemoteItem};
use uuid::Uuid;

struct CliTestEnv {
    root: PathBuf,
    left: PathBuf,
    right: PathBuf,
    state_db: PathBuf,
}

impl CliTestEnv {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-cli-{name}-{}", Uuid::new_v4()));
        let left = root.join("left");
        let right = root.join("right");
        let state_db = root.join("state").join("state.db");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        Self {
            root,
            left,
            right,
            state_db,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sumsync"))
            .arg("--state-db")
            .arg(&self.state_db)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("failed to spawn sumsync binary")
    }

    fn left_uri(&self) -> String {
        let p = self.left.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("local://{p}")
        } else {
            format!("local:///{p}")
        }
    }

    fn right_uri(&self) -> String {
        let p = self.right.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("local://{p}")
        } else {
            format!("local:///{p}")
        }
    }
}

impl Drop for CliTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, bytes).unwrap();
}

#[test]
fn cli_job_crud_plan_sync_and_audit_end_to_end() {
    let env = CliTestEnv::new("e2e");
    write_file(&env.left, "notes.txt", b"hello cli");
    write_file(&env.left, "node_modules/ignored.js", b"ignored");

    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    // 1. Create a two-way job with exclude glob and trash versioning.
    let create_out = env.run(&[
        "job",
        "create",
        "Home-Backup",
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--exclude",
        "**/node_modules/**",
        "--versioning",
        "trash:30d",
        "--json",
    ]);
    assert!(
        create_out.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let created: Value = serde_json::from_slice(&create_out.stdout).unwrap();
    assert_eq!(created["job"]["name"], "Home-Backup");

    // 2. `job list --json` and `job show --json`.
    let list_out = env.run(&["job", "list", "--json"]);
    assert!(list_out.status.success());
    let jobs: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(jobs.as_array().unwrap().len(), 1);

    let show_out = env.run(&["job", "show", "Home-Backup", "--json"]);
    assert!(show_out.status.success());
    let shown: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(shown["job"]["name"], "Home-Backup");
    assert_eq!(shown["baseline_entries"], 0);

    // 3. `plan --json` previews copy of `notes.txt` (excluding `node_modules`) without modifying Right.
    let plan_out = env.run(&["plan", "Home-Backup", "--json"]);
    assert!(
        plan_out.status.success(),
        "plan failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["dry_run"], true);
    assert_eq!(plan_json["summary"]["copies"], 1);
    assert!(!env.right.join("notes.txt").exists());

    // 4. `sync --dry-run --json` also leaves Right untouched.
    let dry_out = env.run(&["sync", "Home-Backup", "--dry-run", "--json"]);
    assert!(dry_out.status.success());
    assert!(!env.right.join("notes.txt").exists());

    // 5. Real `sync --json` copies `notes.txt`, skips `node_modules`, and returns `run_id`.
    let sync_out = env.run(&["sync", "Home-Backup", "--json"]);
    assert!(
        sync_out.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&sync_out.stdout).unwrap();
    let run_id = sync_json["run"]["run_id"].as_str().unwrap().to_owned();
    assert_eq!(sync_json["run"]["status"], "completed");
    assert_eq!(sync_json["run"]["counters"]["files_copied"], 1);
    assert_eq!(fs::read(env.right.join("notes.txt")).unwrap(), b"hello cli");
    assert!(!env.right.join("node_modules/ignored.js").exists());

    // 6. `audit <run-id> --json` and human-readable `audit <run-id>`.
    let audit_json_out = env.run(&["audit", &run_id, "--json"]);
    assert!(
        audit_json_out.status.success(),
        "audit --json failed: {}",
        String::from_utf8_lossy(&audit_json_out.stderr)
    );
    let audit_json: Value = serde_json::from_slice(&audit_json_out.stdout).unwrap();
    assert_eq!(audit_json["run"]["run_id"], run_id);
    assert!(
        audit_json["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["rel_path"] == "notes.txt" && e["outcome"] == "executed")
    );

    let audit_text_out = env.run(&["audit", &run_id]);
    assert!(audit_text_out.status.success());
    let audit_text = String::from_utf8_lossy(&audit_text_out.stdout);
    assert!(audit_text.contains(&run_id));
    assert!(audit_text.contains("notes.txt"));

    // 7. Re-planning immediately reports 0 actions (idempotency).
    let second_plan_out = env.run(&["plan", "Home-Backup", "--json"]);
    assert!(second_plan_out.status.success());
    let second_plan_json: Value = serde_json::from_slice(&second_plan_out.stdout).unwrap();
    assert_eq!(second_plan_json["summary"]["actions"], 0);
}

#[test]
fn cli_enforces_mirror_confirmation_and_rejects_forbidden_override_combo() {
    let env = CliTestEnv::new("guards");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();

    // 1. Mirror creation WITHOUT `--confirm-mirror-destructive` (non-TTY stdin) MUST fail.
    let denied = env.run(&[
        "job",
        "create",
        "Mirror-Job",
        "--mode",
        "mirror",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
    ]);
    assert!(
        !denied.status.success(),
        "mirror creation without confirmation should have failed"
    );
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_err.contains("--confirm-mirror-destructive"));

    // Confirm no job was persisted.
    let list_empty = env.run(&["job", "list", "--json"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&list_empty.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 2. Mirror creation WITH `--confirm-mirror-destructive` succeeds.
    let created = env.run(&[
        "job",
        "create",
        "Mirror-Job",
        "--mode",
        "mirror",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--max-delete-count",
        "1",
        "--max-delete-percent",
        "100",
        "--confirm-mirror-destructive",
    ]);
    assert!(
        created.status.success(),
        "mirror creation with confirmation failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );

    // 3. Combining `--force-delete-override` with `--non-interactive` MUST be rejected!
    let forbidden = env.run(&[
        "sync",
        "Mirror-Job",
        "--non-interactive",
        "--force-delete-override",
    ]);
    assert!(
        !forbidden.status.success(),
        "combining --non-interactive and --force-delete-override must fail"
    );
    let forbidden_err = String::from_utf8_lossy(&forbidden.stderr);
    assert!(forbidden_err.contains("--force-delete-override"));
    assert!(forbidden_err.contains("--non-interactive"));

    // 4. Verify interactive `--force-delete-override` lifts DeleteThresholdExceeded.
    write_file(&env.left, "keep.txt", b"keep");
    write_file(&env.right, "keep.txt", b"keep");
    write_file(&env.right, "del1.txt", b"d1");
    write_file(&env.right, "del2.txt", b"d2");

    // Without override -> blocked because 2 deletes > max_delete_count(1).
    let blocked = env.run(&["sync", "Mirror-Job"]);
    assert!(!blocked.status.success());
    assert!(env.right.join("del1.txt").exists());
    assert!(env.right.join("del2.txt").exists());

    // With `--force-delete-override` -> succeeds and deletes del1/del2 (versioned in trash).
    let forced = env.run(&["sync", "Mirror-Job", "--force-delete-override"]);
    assert!(
        forced.status.success(),
        "sync with --force-delete-override failed: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert!(!env.right.join("del1.txt").exists());
    assert!(!env.right.join("del2.txt").exists());
    assert!(env.right.join("keep.txt").exists());
    assert!(env.right.join(".sumsync-versions").exists());
}

fn collect_files_recursive(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !dir.exists() {
        return files;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(collect_files_recursive(&path));
        } else {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn create_local_two_way_job(env: &CliTestEnv, name: &str) -> String {
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let out = env.run(&[
        "job",
        "create",
        name,
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--versioning",
        "trash:30d",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "job create '{name}' failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    json["job"]["job_id"].as_str().unwrap().to_owned()
}

fn seed_remote_cursor_and_index(state_db: &Path, job_id: &str) {
    let mut store = StateStore::open(state_db).unwrap();
    let lease = store
        .acquire_lease(job_id, "test-seed:1:uuid", 30_000, 1_000)
        .unwrap();
    let cursor = EndpointCursor {
        job_id: job_id.to_owned(),
        side: Side::Right,
        delta_cursor: Some("delta-token-1".to_owned()),
        root_item_id: Some("root-1".to_owned()),
        root_fingerprint: Some("fp-1".to_owned()),
        last_full_scan_ms: Some(1_000),
    };
    let remote_item = UpsertRemoteItem {
        item_id: "item-1".to_owned(),
        parent_id: Some("root-1".to_owned()),
        name: "doc.txt".to_owned(),
        rel_path: Some(RelPath::new("doc.txt").unwrap()),
        metadata: RemoteItemMetadata {
            kind: EntryKind::File,
            size: 10,
            mtime_ms: 1_000,
            file_id: Some("item-1".to_owned()),
            etag: Some("etag-1".to_owned()),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        },
    };
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            true,
            &[remote_item],
            &[],
            Some(&cursor),
        )
        .unwrap();
    store.release_lease(&lease).unwrap();
}

fn assert_job_state_cascaded(state_db: &Path, deleted_id: &str, run_id: &str, sibling_id: &str) {
    let store = StateStore::open(state_db).unwrap();
    assert!(store.get_job(deleted_id).unwrap().is_none());
    assert!(store.get_job_lock(deleted_id).unwrap().is_none());
    assert!(
        store
            .get_endpoint_cursor(deleted_id, Side::Right)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .load_remote_item_index(deleted_id, Side::Right)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(store.count_baseline_entries(deleted_id).unwrap(), 0);
    assert_eq!(store.list_sync_runs(deleted_id, None).unwrap().len(), 0);
    assert!(store.get_sync_run(run_id).unwrap().is_none());
    assert_eq!(store.list_audit_events(run_id, None).unwrap().len(), 0);
    assert_eq!(store.list_journal_entries_for_run(run_id).unwrap().len(), 0);
    assert!(store.get_job(sibling_id).unwrap().is_some());
}

fn seed_journal_entry(state_db: &Path, job_id: &str, status: JournalStatus, now_ms: i64) {
    let mut store = StateStore::open(state_db).unwrap();
    let lease = store
        .acquire_lease(job_id, "crashed-host:1:uuid", 30_000, now_ms)
        .unwrap();
    let run_id = Uuid::new_v4().to_string();
    store
        .start_sync_run(&lease, &run_id, RunStatus::Running, now_ms)
        .unwrap();
    let entry = NewJournalEntry {
        run_id,
        op_index: 0,
        op_id: Uuid::new_v4().to_string(),
        action_group_id: None,
        resumed_from_op_id: None,
        rel_path: RelPath::new("important.txt").unwrap(),
        action: Action::Copy {
            from: Side::Left,
            to: Side::Right,
            path: RelPath::new("important.txt").unwrap(),
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        },
        status,
        source_pre_state: None,
        target_pre_state: None,
        expected_size: Some(11),
        expected_hash: None,
        upload_session_url_enc: (status == JournalStatus::Resumable).then(|| vec![1, 2, 3, 4]),
        session_expires_ms: (status == JournalStatus::Resumable).then_some(999_999_999),
        bytes_transferred: 4,
        total_bytes: 11,
        last_error: (status == JournalStatus::Aborted).then(|| "cancelled".to_owned()),
        updated_at_ms: now_ms + 1,
    };
    store.insert_journal_entries(&lease, &[entry]).unwrap();
    store.release_lease(&lease).unwrap();
}

#[test]
fn cli_job_delete_cascades_sqlite_state_cleans_lock_and_preserves_endpoints() {
    let env = CliTestEnv::new("delete-cascade");
    write_file(&env.left, "doc.txt", b"v1 content");

    let target_id = create_local_two_way_job(&env, "Target-Job");
    let sibling_id = create_local_two_way_job(&env, "Sibling-Job");

    // Run initial sync, then overwrite on Left and sync again to produce `.sumsync-versions` snapshot.
    let sync1 = env.run(&["sync", "Target-Job", "--json"]);
    assert!(
        sync1.status.success(),
        "sync1 failed: {}",
        String::from_utf8_lossy(&sync1.stderr)
    );
    let sync1_json: Value = serde_json::from_slice(&sync1.stdout).unwrap();
    let run1_id = sync1_json["run"]["run_id"].as_str().unwrap().to_owned();

    write_file(&env.left, "doc.txt", b"v2 updated content with more bytes");
    let sync2 = env.run(&["sync", "Target-Job", "--json"]);
    assert!(
        sync2.status.success(),
        "sync2 failed: {}",
        String::from_utf8_lossy(&sync2.stderr)
    );

    let version_files_before = collect_files_recursive(&env.right.join(".sumsync-versions"));
    assert!(
        !version_files_before.is_empty(),
        "expected .sumsync-versions snapshot to exist before job delete"
    );
    let version_snapshot_contents: Vec<(PathBuf, Vec<u8>)> = version_files_before
        .iter()
        .map(|p| (p.clone(), fs::read(p).unwrap()))
        .collect();

    // Populate `endpoint_cursors` and `remote_item_index` so every cascaded child table has data.
    seed_remote_cursor_and_index(&env.state_db, &target_id);

    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    let target_lock_path = locks_dir.join(format!("{target_id}.lock"));
    assert!(
        target_lock_path.exists(),
        "expected lock file {} to exist after sync",
        target_lock_path.display()
    );

    // Delete Target-Job by name with `--yes --json`.
    let del_out = env.run(&["job", "delete", "Target-Job", "--yes", "--json"]);
    assert!(
        del_out.status.success(),
        "job delete failed: {}",
        String::from_utf8_lossy(&del_out.stderr)
    );
    let report: Value = serde_json::from_slice(&del_out.stdout).unwrap();
    assert_eq!(report["job_id"], target_id);
    assert_eq!(report["job_name"], "Target-Job");
    assert_eq!(report["deleted"], true);
    assert_eq!(report["endpoint_files_touched"], false);
    assert!(report["baseline_entries_removed"].as_u64().unwrap() >= 1);
    assert!(report["sync_runs_removed"].as_u64().unwrap() >= 2);
    assert_eq!(report["discarded_recovery_entries"], 0);
    assert_eq!(report["forced"], false);
    assert_eq!(report["lock_file_removed"], true);
    assert!(!target_lock_path.exists());

    assert_job_state_cascaded(&env.state_db, &target_id, &run1_id, &sibling_id);

    // Verify Left, Right, and `.sumsync-versions` files are completely untouched.
    assert_eq!(
        fs::read(env.left.join("doc.txt")).unwrap(),
        b"v2 updated content with more bytes"
    );
    assert_eq!(
        fs::read(env.right.join("doc.txt")).unwrap(),
        b"v2 updated content with more bytes"
    );
    for (path, expected_bytes) in &version_snapshot_contents {
        assert!(
            path.exists(),
            "version snapshot {} disappeared",
            path.display()
        );
        assert_eq!(&fs::read(path).unwrap(), expected_bytes);
    }

    // Delete Sibling-Job by `job_id` in human-readable mode (no `--json`).
    let del_sibling = env.run(&["job", "delete", &sibling_id, "--yes"]);
    assert!(
        del_sibling.status.success(),
        "job delete by job_id failed: {}",
        String::from_utf8_lossy(&del_sibling.stderr)
    );
    let del_sibling_stdout = String::from_utf8_lossy(&del_sibling.stdout);
    assert!(del_sibling_stdout.contains("Sibling-Job"));
    assert!(del_sibling_stdout.contains("untouched"));
    assert!(!locks_dir.join(format!("{sibling_id}.lock")).exists());

    // Deleting a nonexistent job fails cleanly without creating a lock file.
    let missing_out = env.run(&["job", "delete", "does-not-exist", "--yes"]);
    assert!(!missing_out.status.success());
    assert!(String::from_utf8_lossy(&missing_out.stderr).contains("job not found"));
    assert!(!locks_dir.join("does-not-exist.lock").exists());
}

#[test]
fn cli_job_delete_refuses_non_interactive_without_yes() {
    let env = CliTestEnv::new("delete-no-yes");
    write_file(&env.left, "alpha.txt", b"alpha");
    let job_id = create_local_two_way_job(&env, "Protected-Job");
    assert!(env.run(&["sync", "Protected-Job"]).status.success());

    // Without `--yes` on non-TTY stdin (`Stdio::null()`), deletion MUST fail closed.
    let denied = env.run(&["job", "delete", "Protected-Job"]);
    assert!(
        !denied.status.success(),
        "job delete without --yes should fail in non-interactive mode"
    );
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(stderr.contains("--yes"), "stderr missing --yes: {stderr}");
    assert!(
        stderr.contains("3-way baseline"),
        "stderr missing baseline warning: {stderr}"
    );
    assert!(
        stderr.contains("audit history"),
        "stderr missing audit history warning: {stderr}"
    );
    assert!(
        stderr.contains("untouched"),
        "stderr missing untouched files reassurance: {stderr}"
    );

    // Passing `--force` without `--yes` in non-interactive mode MUST still fail closed.
    let denied_force = env.run(&["job", "delete", "Protected-Job", "--force"]);
    assert!(
        !denied_force.status.success(),
        "--force must not bypass non-interactive confirmation without --yes"
    );
    assert!(String::from_utf8_lossy(&denied_force.stderr).contains("--yes"));

    // Job and baseline must remain untouched.
    let store = StateStore::open(&env.state_db).unwrap();
    assert!(store.get_job(&job_id).unwrap().is_some());
    assert_eq!(store.count_baseline_entries(&job_id).unwrap(), 1);
}

#[test]
fn cli_job_delete_refuses_while_os_lock_or_sqlite_lease_is_held() {
    let env = CliTestEnv::new("delete-locks");
    write_file(&env.left, "locked.txt", b"data");
    let job_id = create_local_two_way_job(&env, "Locked-Job");
    assert!(env.run(&["sync", "Locked-Job"]).status.success());

    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    let lock_path = locks_dir.join(format!("{job_id}.lock"));

    // 1. Active Layer-1 OS exclusive lock held -> MUST fail even with `--yes --force`.
    {
        let _held_os_lock = OsJobLock::acquire(&locks_dir, &job_id).unwrap();
        let blocked = env.run(&["job", "delete", "Locked-Job", "--yes", "--force"]);
        assert!(
            !blocked.status.success(),
            "job delete must fail while OS exclusive lock is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("already running"),
            "unexpected stderr for OS lock contention: {stderr}"
        );
        assert!(lock_path.exists());
    }

    // 2. Active Layer-2 SQLite lease held (without OS lock) -> MUST fail even with `--yes --force`.
    let lease = {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store
            .acquire_lease(&job_id, "active-host:4242:lease-uuid", 30_000, 5_000)
            .unwrap()
    };
    {
        let blocked = env.run(&["job", "delete", "Locked-Job", "--yes", "--force"]);
        assert!(
            !blocked.status.success(),
            "job delete must fail while active SQLite lease is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("locked by owner"),
            "unexpected stderr for active SQLite lease: {stderr}"
        );
        let store = StateStore::open(&env.state_db).unwrap();
        assert!(store.get_job(&job_id).unwrap().is_some());
    }

    // Release SQLite lease -> deletion now succeeds cleanly and removes lock file.
    {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store.release_lease(&lease).unwrap();
    }
    let deleted = env.run(&["job", "delete", "Locked-Job", "--yes"]);
    assert!(
        deleted.status.success(),
        "job delete after releasing locks failed: {}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    assert!(!lock_path.exists());
}

#[test]
fn cli_job_delete_recovery_guard_blocks_unfinished_journal_rows_until_forced() {
    let env = CliTestEnv::new("delete-recovery");
    write_file(&env.left, "important.txt", b"preserve me");
    write_file(&env.right, "important.txt", b"preserve me");

    let cases = [
        (
            "Recovery-InProgress",
            JournalStatus::InProgress,
            "in_progress=1",
        ),
        (
            "Recovery-Reconcile",
            JournalStatus::ReconcileRequired,
            "reconcile_required=1",
        ),
        (
            "Recovery-Resumable",
            JournalStatus::Resumable,
            "resumable=1",
        ),
    ];

    for (job_name, status, expected_counter) in cases {
        let job_id = create_local_two_way_job(&env, job_name);
        seed_journal_entry(&env.state_db, &job_id, status, 10_000);

        // Without `--force`, deletion MUST be refused with actionable recovery diagnostics.
        let blocked = env.run(&["job", "delete", job_name, "--yes"]);
        assert!(
            !blocked.status.success(),
            "job delete must refuse when {status:?} journal row exists without --force"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(stderr.contains(expected_counter), "stderr: {stderr}");
        assert!(stderr.contains(".sumsync.swap.*"), "stderr: {stderr}");
        assert!(stderr.contains(".sumsync.case.*"), "stderr: {stderr}");
        assert!(
            stderr.contains("resumable upload sessions"),
            "stderr: {stderr}"
        );
        assert!(stderr.contains("--force"), "stderr: {stderr}");

        let store = StateStore::open(&env.state_db).unwrap();
        assert!(store.get_job(&job_id).unwrap().is_some());
        drop(store);

        // With `--force --yes --json`, deletion succeeds and cleans up SQLite + lock file.
        let forced = env.run(&["job", "delete", job_name, "--yes", "--force", "--json"]);
        assert!(
            forced.status.success(),
            "job delete with --force failed for {status:?}: {}",
            String::from_utf8_lossy(&forced.stderr)
        );
        let report: Value = serde_json::from_slice(&forced.stdout).unwrap();
        assert_eq!(report["deleted"], true);
        assert_eq!(report["forced"], true);
        assert_eq!(report["discarded_recovery_entries"], 1);
        assert_eq!(report["endpoint_files_touched"], false);
        assert_eq!(report["lock_file_removed"], true);

        let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
        assert!(!locks_dir.join(format!("{job_id}.lock")).exists());
        let store = StateStore::open(&env.state_db).unwrap();
        assert!(store.get_job(&job_id).unwrap().is_none());
    }

    // Terminal journal entries (e.g., `aborted`) MUST NOT require `--force`.
    let terminal_job_id = create_local_two_way_job(&env, "Terminal-Only-Job");
    seed_journal_entry(
        &env.state_db,
        &terminal_job_id,
        JournalStatus::Aborted,
        20_000,
    );
    let del_terminal = env.run(&["job", "delete", "Terminal-Only-Job", "--yes"]);
    assert!(
        del_terminal.status.success(),
        "terminal-only journal rows should not require --force: {}",
        String::from_utf8_lossy(&del_terminal.stderr)
    );

    // Endpoint files MUST still be intact across all deletions.
    assert_eq!(
        fs::read(env.left.join("important.txt")).unwrap(),
        b"preserve me"
    );
    assert_eq!(
        fs::read(env.right.join("important.txt")).unwrap(),
        b"preserve me"
    );
}

fn create_rich_two_way_job(env: &CliTestEnv, name: &str) -> Value {
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let create_out = env.run(&[
        "job",
        "create",
        name,
        "--mode",
        "two-way",
        "--left",
        &left_uri,
        "--right",
        &right_uri,
        "--compare",
        "content-hash-always",
        "--conflict",
        "keep-both-rename",
        "--symlink",
        "follow",
        "--verify",
        "verify-read-back",
        "--include",
        "*.txt",
        "--exclude",
        "*.bak",
        "--min-size",
        "10",
        "--max-size",
        "1000",
        "--versioning",
        "trash:.custom-trash:14d",
        "--max-delete-count",
        "42",
        "--max-delete-percent",
        "12.5",
        "--allow-unattended-deletes",
        "--allow-non-atomic-overwrite",
        "--json",
    ]);
    assert!(
        create_out.status.success(),
        "job create '{name}' failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    serde_json::from_slice(&create_out.stdout).unwrap()
}

#[test]
fn cli_job_update_partial_patch_semantics_and_json_output() {
    let env = CliTestEnv::new("update-patch");
    let created = create_rich_two_way_job(&env, "Patch-Job");
    let job_id = created["job"]["job_id"].as_str().unwrap().to_owned();
    let created_at_ms = created["job"]["created_at_ms"].as_i64().unwrap();

    // Partial update by name (`--json`): change only conflict policy & max_delete_count.
    let update1 = env.run(&[
        "job",
        "update",
        "Patch-Job",
        "--conflict",
        "prefer-left",
        "--max-delete-count",
        "99",
        "--json",
    ]);
    assert!(
        update1.status.success(),
        "update1 failed: {}",
        String::from_utf8_lossy(&update1.stderr)
    );
    let u1: Value = serde_json::from_slice(&update1.stdout).unwrap();
    assert_eq!(u1["job"]["job_id"], job_id);
    assert_eq!(u1["job"]["name"], "Patch-Job");
    assert_eq!(u1["job"]["created_at_ms"], created_at_ms);
    assert!(u1["job"]["updated_at_ms"].as_i64().unwrap() >= created_at_ms);
    assert_eq!(
        u1["job"]["left_endpoint_json"],
        created["job"]["left_endpoint_json"]
    );
    assert_eq!(
        u1["job"]["right_endpoint_json"],
        created["job"]["right_endpoint_json"]
    );
    assert_eq!(u1["left_uri"], created["left_uri"]);
    assert_eq!(u1["right_uri"], created["right_uri"]);
    assert_eq!(u1["baseline_entries"], 0);
    // Updated fields:
    assert_eq!(u1["job"]["config"]["conflict_policy"], "prefer_left");
    assert_eq!(u1["job"]["config"]["safety"]["max_delete_count"], 99);
    // Untouched fields MUST be preserved:
    assert_eq!(u1["job"]["config"]["mode"], "two_way");
    assert_eq!(u1["job"]["config"]["compare_method"], "content_hash_always");
    assert_eq!(u1["job"]["config"]["symlink_policy"], "follow");
    assert_eq!(u1["job"]["config"]["verify_policy"], "verify_read_back");
    assert_eq!(
        u1["job"]["config"]["versioning"],
        serde_json::json!({
            "move_to_trash_folder": {
                "folder_name": ".custom-trash",
                "retention_days": 14
            }
        })
    );
    assert_eq!(u1["job"]["config"]["safety"]["max_delete_percent"], 12.5);
    assert_eq!(u1["job"]["config"]["safety"]["block_if_root_empty"], true);
    assert_eq!(
        u1["job"]["config"]["safety"]["allow_unattended_deletes"],
        true
    );
    assert_eq!(
        u1["job"]["config"]["safety"]["allow_non_atomic_overwrite"],
        true
    );
    assert_eq!(
        u1["job"]["config"]["filters"]["include_globs"],
        serde_json::json!(["*.txt"])
    );
    assert_eq!(
        u1["job"]["config"]["filters"]["exclude_globs"],
        serde_json::json!(["*.bak"])
    );
    assert_eq!(u1["job"]["config"]["filters"]["min_size"], 10);
    assert_eq!(u1["job"]["config"]["filters"]["max_size"], 1000);
}

#[test]
fn cli_job_update_filter_clear_policies_and_safety_toggle_roundtrip() {
    let env = CliTestEnv::new("update-toggles");
    let created = create_rich_two_way_job(&env, "Toggle-Job");
    let job_id = created["job"]["job_id"].as_str().unwrap().to_owned();

    // 1. Update by `job_id` (human-readable): disable safety toggles, clear limits/includes/min-size, update policies.
    let update1 = env.run(&[
        "job",
        "update",
        &job_id,
        "--compare",
        "time-and-size",
        "--symlink",
        "preserve-if-supported",
        "--verify",
        "size-only",
        "--versioning",
        "permanent",
        "--no-delete-limits",
        "--no-allow-unattended-deletes",
        "--no-allow-non-atomic-overwrite",
        "--clear-includes",
        "--clear-min-size",
    ]);
    assert!(
        update1.status.success(),
        "update1 failed: {}",
        String::from_utf8_lossy(&update1.stderr)
    );
    let u1_text = String::from_utf8_lossy(&update1.stdout);
    assert!(u1_text.contains("Updated sync job 'Toggle-Job'"));
    assert!(u1_text.contains(&job_id));

    let s1: Value =
        serde_json::from_slice(&env.run(&["job", "show", &job_id, "--json"]).stdout).unwrap();
    let cfg1 = &s1["job"]["config"];
    assert_eq!(cfg1["compare_method"], "time_and_size");
    assert_eq!(cfg1["symlink_policy"], "preserve_if_supported");
    assert_eq!(cfg1["verify_policy"], "size_only");
    assert_eq!(cfg1["versioning"], "permanent_delete");
    assert_eq!(cfg1["safety"]["max_delete_count"], Value::Null);
    assert_eq!(cfg1["safety"]["max_delete_percent"], Value::Null);
    assert_eq!(cfg1["safety"]["block_if_root_empty"], true);
    assert_eq!(cfg1["safety"]["allow_unattended_deletes"], false);
    assert_eq!(cfg1["safety"]["allow_non_atomic_overwrite"], false);
    assert_eq!(cfg1["filters"]["include_globs"], serde_json::json!([]));
    assert_eq!(
        cfg1["filters"]["exclude_globs"],
        serde_json::json!(["*.bak"])
    );
    assert_eq!(cfg1["filters"]["min_size"], Value::Null);
    assert_eq!(cfg1["filters"]["max_size"], 1000);

    // 2. Re-enable safety flags, replace excludes with multiple patterns, clear max-size.
    let update2 = env.run(&[
        "job",
        "update",
        "Toggle-Job",
        "--exclude",
        "*.tmp",
        "--exclude",
        "*.log",
        "--clear-max-size",
        "--max-delete-percent",
        "33.5",
        "--allow-unattended-deletes",
        "--allow-non-atomic-overwrite",
        "--json",
    ]);
    assert!(
        update2.status.success(),
        "update2 failed: {}",
        String::from_utf8_lossy(&update2.stderr)
    );
    let u2: Value = serde_json::from_slice(&update2.stdout).unwrap();
    let cfg2 = &u2["job"]["config"];
    assert_eq!(
        cfg2["filters"]["exclude_globs"],
        serde_json::json!(["*.tmp", "*.log"])
    );
    assert_eq!(cfg2["filters"]["max_size"], Value::Null);
    assert_eq!(cfg2["safety"]["max_delete_count"], Value::Null);
    assert_eq!(cfg2["safety"]["max_delete_percent"], 33.5);
    assert_eq!(cfg2["safety"]["allow_unattended_deletes"], true);
    assert_eq!(cfg2["safety"]["allow_non_atomic_overwrite"], true);

    // 3. Clear excludes explicitly.
    let update3 = env.run(&["job", "update", "Toggle-Job", "--clear-excludes", "--json"]);
    assert!(update3.status.success());
    let u3: Value = serde_json::from_slice(&update3.stdout).unwrap();
    assert_eq!(
        u3["job"]["config"]["filters"]["exclude_globs"],
        serde_json::json!([])
    );
}

#[test]
fn cli_job_update_rejects_immutable_endpoints_noop_and_invalid_configs() {
    let env = CliTestEnv::new("update-invalid");
    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    let created = create_rich_two_way_job(&env, "Guard-Job");
    let job_id = created["job"]["job_id"].as_str().unwrap().to_owned();

    // 1. Immutable endpoint flags (`--left` / `--right`) MUST be rejected.
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--left", &right_uri])
            .status
            .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--right", &left_uri])
            .status
            .success()
    );

    // 2. No-op calls without any mutable update flag MUST be rejected.
    let noop1 = env.run(&["job", "update", "Guard-Job"]);
    assert!(!noop1.status.success());
    assert!(String::from_utf8_lossy(&noop1.stderr).contains("no update flags provided"));
    let noop2 = env.run(&["job", "update", "Guard-Job", "--json"]);
    assert!(!noop2.status.success());
    assert!(String::from_utf8_lossy(&noop2.stderr).contains("no update flags provided"));

    // 3. Invalid config updates MUST fail without mutating persisted state.
    assert!(
        !env.run(&[
            "job",
            "update",
            "Guard-Job",
            "--min-size",
            "500",
            "--max-size",
            "100",
        ])
        .status
        .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--exclude", "[unclosed"])
            .status
            .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--max-delete-percent", "150"])
            .status
            .success()
    );
    assert!(
        !env.run(&["job", "update", "Guard-Job", "--versioning", "trash:0d"])
            .status
            .success()
    );

    // 4. Nonexistent job fails cleanly without creating a lock file.
    let missing = env.run(&["job", "update", "No-Such-Job", "--compare", "time-and-size"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("job not found"));
    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    assert!(!locks_dir.join("No-Such-Job.lock").exists());

    // Endpoints and config remain strictly unchanged after all rejected calls.
    let final_show: Value =
        serde_json::from_slice(&env.run(&["job", "show", &job_id, "--json"]).stdout).unwrap();
    assert_eq!(
        final_show["job"]["left_endpoint_json"],
        created["job"]["left_endpoint_json"]
    );
    assert_eq!(
        final_show["job"]["right_endpoint_json"],
        created["job"]["right_endpoint_json"]
    );
    assert_eq!(final_show["job"]["config"], created["job"]["config"]);
}

#[test]
fn cli_job_update_rename_and_reject_duplicate_or_empty_names() {
    let env = CliTestEnv::new("update-rename");
    let alpha_id = create_local_two_way_job(&env, "Job-Alpha");
    let beta_id = create_local_two_way_job(&env, "Job-Beta");

    // Duplicate name MUST be rejected and leave both jobs intact.
    let dup = env.run(&["job", "update", "Job-Alpha", "--name", "Job-Beta"]);
    assert!(
        !dup.status.success(),
        "renaming to an existing job name should fail"
    );
    let dup_err = String::from_utf8_lossy(&dup.stderr);
    assert!(
        dup_err.contains("already exists"),
        "unexpected duplicate-name stderr: {dup_err}"
    );

    // Empty / whitespace-only name MUST be rejected.
    let empty = env.run(&["job", "update", "Job-Alpha", "--name", "   "]);
    assert!(!empty.status.success());

    // Valid rename succeeds and preserves job_id.
    let renamed = env.run(&[
        "job",
        "update",
        "Job-Alpha",
        "--name",
        "Job-Gamma",
        "--json",
    ]);
    assert!(
        renamed.status.success(),
        "rename failed: {}",
        String::from_utf8_lossy(&renamed.stderr)
    );
    let renamed_json: Value = serde_json::from_slice(&renamed.stdout).unwrap();
    assert_eq!(renamed_json["job"]["job_id"], alpha_id);
    assert_eq!(renamed_json["job"]["name"], "Job-Gamma");

    // Old name is no longer resolvable; new name and job_id both resolve to the renamed job.
    let old_lookup = env.run(&["job", "show", "Job-Alpha"]);
    assert!(!old_lookup.status.success());
    let new_lookup: Value =
        serde_json::from_slice(&env.run(&["job", "show", "Job-Gamma", "--json"]).stdout).unwrap();
    assert_eq!(new_lookup["job"]["job_id"], alpha_id);

    // Idempotent rename to its own current name succeeds cleanly.
    let same_name = env.run(&["job", "update", &alpha_id, "--name", "Job-Gamma", "--json"]);
    assert!(
        same_name.status.success(),
        "idempotent rename to own name failed: {}",
        String::from_utf8_lossy(&same_name.stderr)
    );

    // Sibling job remains untouched.
    let beta_show: Value =
        serde_json::from_slice(&env.run(&["job", "show", &beta_id, "--json"]).stdout).unwrap();
    assert_eq!(beta_show["job"]["name"], "Job-Beta");
}

#[test]
fn cli_job_update_post_baseline_filter_protects_baseline_under_excluded_by_user_filter() {
    let env = CliTestEnv::new("update-post-baseline-filter");
    write_file(&env.left, "keep.txt", b"keep v1");
    write_file(&env.left, "debug.log", b"important baseline log");

    let job_id = create_local_two_way_job(&env, "Filter-Safety-Job");

    // Initial sync establishes baseline for both `keep.txt` and `debug.log`.
    let sync1 = env.run(&["sync", "Filter-Safety-Job", "--json"]);
    assert!(
        sync1.status.success(),
        "initial sync failed: {}",
        String::from_utf8_lossy(&sync1.stderr)
    );
    assert_eq!(fs::read(env.right.join("keep.txt")).unwrap(), b"keep v1");
    assert_eq!(
        fs::read(env.right.join("debug.log")).unwrap(),
        b"important baseline log"
    );

    // Add `--exclude "*.log"` post-baseline.
    let upd = env.run(&[
        "job",
        "update",
        "Filter-Safety-Job",
        "--exclude",
        "*.log",
        "--json",
    ]);
    assert!(
        upd.status.success(),
        "filter update failed: {}",
        String::from_utf8_lossy(&upd.stderr)
    );
    let upd_json: Value = serde_json::from_slice(&upd.stdout).unwrap();
    assert_eq!(upd_json["baseline_entries"], 2);
    assert_eq!(
        upd_json["job"]["config"]["filters"]["exclude_globs"],
        serde_json::json!(["*.log"])
    );

    // Delete `debug.log` on Left, add a new excluded `new.log` on Left, and edit `keep.txt` on Left.
    fs::remove_file(env.left.join("debug.log")).unwrap();
    write_file(&env.left, "new.log", b"never sync me");
    write_file(&env.left, "keep.txt", b"keep v2 updated");

    // Plan with `--verbose --json` MUST classify `debug.log` and `new.log` as
    // `excluded_by_user_filter` and plan ZERO deletes (only copying `keep.txt`).
    let plan_out = env.run(&["plan", "Filter-Safety-Job", "--verbose", "--json"]);
    assert!(
        plan_out.status.success(),
        "plan after filter update failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["summary"]["deletes"], 0);
    assert_eq!(plan_json["summary"]["copies"], 1);
    let decisions = plan_json["plan"]["decisions"].as_array().unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d["path"] == "debug.log" && d["reason"] == "excluded_by_user_filter"),
        "expected debug.log decision to be excluded_by_user_filter, got: {decisions:?}"
    );
    assert!(
        decisions
            .iter()
            .any(|d| d["path"] == "new.log" && d["reason"] == "excluded_by_user_filter"),
        "expected new.log decision to be excluded_by_user_filter, got: {decisions:?}"
    );

    // Execute sync: `keep.txt` updates on Right, `debug.log` on Right stays intact, `new.log` is skipped,
    // and baseline row for `debug.log` remains preserved.
    let sync2 = env.run(&["sync", "Filter-Safety-Job", "--json"]);
    assert!(
        sync2.status.success(),
        "second sync failed: {}",
        String::from_utf8_lossy(&sync2.stderr)
    );
    assert_eq!(
        fs::read(env.right.join("keep.txt")).unwrap(),
        b"keep v2 updated"
    );
    assert_eq!(
        fs::read(env.right.join("debug.log")).unwrap(),
        b"important baseline log"
    );
    assert!(!env.right.join("new.log").exists());

    let store = StateStore::open(&env.state_db).unwrap();
    assert_eq!(store.count_baseline_entries(&job_id).unwrap(), 2);
}

#[test]
fn cli_job_update_mirror_mode_requires_confirmation_when_switching_into_mirror() {
    let env = CliTestEnv::new("update-mirror-guard");
    let job_id = create_local_two_way_job(&env, "Mode-Guard-Job");

    // 1. Switching from `two-way` -> `mirror` without `--confirm-mirror-destructive` (non-TTY) MUST fail.
    let denied_tw = env.run(&["job", "update", "Mode-Guard-Job", "--mode", "mirror"]);
    assert!(
        !denied_tw.status.success(),
        "switching two-way -> mirror without confirmation must fail"
    );
    assert!(String::from_utf8_lossy(&denied_tw.stderr).contains("--confirm-mirror-destructive"));

    let show_still_tw: Value =
        serde_json::from_slice(&env.run(&["job", "show", &job_id, "--json"]).stdout).unwrap();
    assert_eq!(show_still_tw["job"]["config"]["mode"], "two_way");

    // 2. Switching `two-way` -> `update` requires no destructive confirmation.
    let to_update = env.run(&["job", "update", "Mode-Guard-Job", "--mode", "update"]);
    assert!(to_update.status.success());

    // 3. Switching from `update` -> `mirror` without `--confirm-mirror-destructive` MUST also fail.
    let denied_upd = env.run(&["job", "update", "Mode-Guard-Job", "--mode", "mirror"]);
    assert!(
        !denied_upd.status.success(),
        "switching update -> mirror without confirmation must fail"
    );
    assert!(String::from_utf8_lossy(&denied_upd.stderr).contains("--confirm-mirror-destructive"));

    // 4. Switching `update` -> `mirror` WITH `--confirm-mirror-destructive` succeeds.
    let confirmed = env.run(&[
        "job",
        "update",
        "Mode-Guard-Job",
        "--mode",
        "mirror",
        "--confirm-mirror-destructive",
        "--json",
    ]);
    assert!(
        confirmed.status.success(),
        "confirmed switch to mirror failed: {}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    let confirmed_json: Value = serde_json::from_slice(&confirmed.stdout).unwrap();
    assert_eq!(confirmed_json["job"]["config"]["mode"], "mirror");

    // 5. Updating another field (or re-specifying `--mode mirror`) on an already-Mirror job
    // does NOT require `--confirm-mirror-destructive`.
    let already_mirror = env.run(&[
        "job",
        "update",
        "Mode-Guard-Job",
        "--mode",
        "mirror",
        "--exclude",
        "*.tmp",
        "--json",
    ]);
    assert!(
        already_mirror.status.success(),
        "updating already-mirror job should not re-require confirmation: {}",
        String::from_utf8_lossy(&already_mirror.stderr)
    );
}

#[test]
fn cli_job_update_refuses_while_os_lock_or_sqlite_lease_is_held() {
    let env = CliTestEnv::new("update-locks");
    write_file(&env.left, "locked.txt", b"data");
    let job_id = create_local_two_way_job(&env, "Update-Locked-Job");
    assert!(env.run(&["sync", "Update-Locked-Job"]).status.success());

    let locks_dir = OsJobLock::locks_dir_for_db(&env.state_db).unwrap();
    let lock_path = locks_dir.join(format!("{job_id}.lock"));

    // 1. Active Layer-1 OS exclusive lock held -> MUST fail with `already running`.
    {
        let _held_os_lock = OsJobLock::acquire(&locks_dir, &job_id).unwrap();
        let blocked = env.run(&[
            "job",
            "update",
            "Update-Locked-Job",
            "--conflict",
            "prefer-left",
        ]);
        assert!(
            !blocked.status.success(),
            "job update must fail while OS exclusive lock is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("already running"),
            "unexpected stderr for OS lock contention: {stderr}"
        );
        assert!(lock_path.exists());
    }

    // 2. Active Layer-2 SQLite lease held (without OS lock) -> MUST fail with `locked by owner`.
    let lease = {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store
            .acquire_lease(&job_id, "active-host:9999:lease-uuid", 30_000, 5_000)
            .unwrap()
    };
    {
        let blocked = env.run(&[
            "job",
            "update",
            "Update-Locked-Job",
            "--conflict",
            "prefer-left",
        ]);
        assert!(
            !blocked.status.success(),
            "job update must fail while active SQLite lease is held"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("locked by owner"),
            "unexpected stderr for active SQLite lease: {stderr}"
        );
        let store = StateStore::open(&env.state_db).unwrap();
        assert_eq!(
            store
                .get_job(&job_id)
                .unwrap()
                .unwrap()
                .config
                .conflict_policy,
            sumsync_model::ConflictPolicy::MarkForReview
        );
    }

    // 3. Release SQLite lease -> update now succeeds cleanly and keeps lock file intact.
    {
        let mut store = StateStore::open(&env.state_db).unwrap();
        store.release_lease(&lease).unwrap();
    }
    let updated = env.run(&[
        "job",
        "update",
        "Update-Locked-Job",
        "--conflict",
        "prefer-left",
        "--json",
    ]);
    assert!(
        updated.status.success(),
        "job update after releasing locks failed: {}",
        String::from_utf8_lossy(&updated.stderr)
    );
    let updated_json: Value = serde_json::from_slice(&updated.stdout).unwrap();
    assert_eq!(
        updated_json["job"]["config"]["conflict_policy"],
        "prefer_left"
    );
    assert!(lock_path.exists());
}

#[test]
fn cli_conflicts_list_and_resolve_single_and_all_end_to_end() {
    let env = CliTestEnv::new("conflicts-cli");
    write_file(&env.left, "a.txt", b"left-alpha");
    write_file(&env.right, "a.txt", b"right-alpha");
    write_file(&env.left, "b.txt", b"left-beta");
    write_file(&env.right, "b.txt", b"right-beta");

    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    assert!(
        env.run(&[
            "job",
            "create",
            "Conflict-Job",
            "--left",
            &left_uri,
            "--right",
            &right_uri,
            "--conflict",
            "mark-for-review",
        ])
        .status
        .success()
    );

    // Sync detects 2 unresolved conflicts and leaves both sides untouched.
    let sync_out = env.run(&["sync", "Conflict-Job", "--json"]);
    assert!(sync_out.status.success());
    let sync_json: Value = serde_json::from_slice(&sync_out.stdout).unwrap();
    assert_eq!(sync_json["run"]["counters"]["conflicts_count"], 2);

    // `sumsync conflicts list --json` and text output show both conflicts.
    let list_json_out = env.run(&["conflicts", "list", "Conflict-Job", "--json"]);
    assert!(list_json_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_json_out.stdout).unwrap();
    assert_eq!(list_json["conflicts"].as_array().unwrap().len(), 2);

    let list_text_out = env.run(&["conflicts", "list", "Conflict-Job"]);
    assert!(list_text_out.status.success());
    let list_text = String::from_utf8_lossy(&list_text_out.stdout);
    assert!(list_text.contains("a.txt"));
    assert!(list_text.contains("b.txt"));

    // Resolve ONLY `a.txt` choosing `--choose left`.
    let res_a = env.run(&[
        "conflicts",
        "resolve",
        "Conflict-Job",
        "a.txt",
        "--choose",
        "left",
        "--json",
    ]);
    assert!(
        res_a.status.success(),
        "resolve a.txt failed: {}",
        String::from_utf8_lossy(&res_a.stderr)
    );
    assert_eq!(fs::read(env.right.join("a.txt")).unwrap(), b"left-alpha");
    assert_eq!(fs::read(env.left.join("b.txt")).unwrap(), b"left-beta");
    assert_eq!(fs::read(env.right.join("b.txt")).unwrap(), b"right-beta");

    // `conflicts list` now shows ONLY `b.txt`!
    let list_after_a = env.run(&["conflicts", "list", "Conflict-Job", "--json"]);
    assert!(list_after_a.status.success());
    let list_after_a_json: Value = serde_json::from_slice(&list_after_a.stdout).unwrap();
    let remaining = list_after_a_json["conflicts"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["path"], "b.txt");

    // Resolve remaining conflict with `--all --choose right`.
    let res_all = env.run(&[
        "conflicts",
        "resolve",
        "Conflict-Job",
        "--all",
        "--choose",
        "right",
    ]);
    assert!(res_all.status.success());
    assert_eq!(fs::read(env.left.join("b.txt")).unwrap(), b"right-beta");

    // Now 0 conflicts remain.
    let list_final = env.run(&["conflicts", "list", "Conflict-Job", "--json"]);
    assert!(list_final.status.success());
    let list_final_json: Value = serde_json::from_slice(&list_final.stdout).unwrap();
    assert_eq!(list_final_json["conflicts"].as_array().unwrap().len(), 0);
}

#[test]
fn cli_versions_list_and_atomic_restore_end_to_end() {
    let env = CliTestEnv::new("versions-cli");
    write_file(&env.left, "report.txt", b"v1-original");

    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    assert!(
        env.run(&[
            "job",
            "create",
            "Ver-Job",
            "--left",
            &left_uri,
            "--right",
            &right_uri,
            "--versioning",
            "trash:30d",
        ])
        .status
        .success()
    );
    assert!(env.run(&["sync", "Ver-Job"]).status.success());

    // Overwrite `report.txt` on Left and sync -> v1-original preserved on Right in `.sumsync-versions`.
    write_file(&env.left, "report.txt", b"v2-updated-content");
    assert!(env.run(&["sync", "Ver-Job"]).status.success());
    assert_eq!(
        fs::read(env.right.join("report.txt")).unwrap(),
        b"v2-updated-content"
    );

    // `sumsync versions list --json` and text output show the snapshot on Right.
    let list_out = env.run(&["versions", "list", "Ver-Job", "--json"]);
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let snaps = list_json["snapshots"].as_array().unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0]["side"], "right");
    assert_eq!(snaps[0]["rel_path"], "report.txt");

    // Restoring to original path WITHOUT `--overwrite` fails closed.
    let denied = env.run(&[
        "versions",
        "restore",
        "Ver-Job",
        "report.txt",
        "--side",
        "right",
    ]);
    assert!(!denied.status.success());
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("already exists"),
        "expected already-exists error, got: {}",
        String::from_utf8_lossy(&denied.stderr)
    );

    // Restoring to alternate `--to` destination succeeds atomically.
    let restore_to = env.run(&[
        "versions",
        "restore",
        "Ver-Job",
        "report.txt",
        "--side",
        "right",
        "--to",
        "recovered/report-v1.txt",
        "--json",
    ]);
    assert!(
        restore_to.status.success(),
        "restore --to failed: {}",
        String::from_utf8_lossy(&restore_to.stderr)
    );
    assert_eq!(
        fs::read(env.right.join("recovered/report-v1.txt")).unwrap(),
        b"v1-original"
    );

    // Restoring in-place WITH `--overwrite` replaces `report.txt` atomically AND preserves v2 in versions!
    let restore_ow = env.run(&[
        "versions",
        "restore",
        "Ver-Job",
        "report.txt",
        "--side",
        "right",
        "--overwrite",
        "--json",
    ]);
    assert!(
        restore_ow.status.success(),
        "restore --overwrite failed: {}",
        String::from_utf8_lossy(&restore_ow.stderr)
    );
    let ow_json: Value = serde_json::from_slice(&restore_ow.stdout).unwrap();
    assert!(ow_json["overwritten_backup"].is_string());
    assert_eq!(
        fs::read(env.right.join("report.txt")).unwrap(),
        b"v1-original"
    );
}

#[test]
fn cli_versions_restore_rejects_both_sides_ambiguity_and_restores_directory_subtree() {
    let env = CliTestEnv::new("versions-edge");
    write_file(&env.left, "shared.txt", b"v1");
    write_file(&env.left, "folder/nested.txt", b"nested-v1");
    fs::create_dir_all(env.left.join("folder/empty_sub")).unwrap();

    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    assert!(
        env.run(&[
            "job",
            "create",
            "Ver-Edge",
            "--left",
            &left_uri,
            "--right",
            &right_uri,
            "--versioning",
            "trash:30d",
        ])
        .status
        .success()
    );
    assert!(env.run(&["sync", "Ver-Edge"]).status.success());

    // Overwrite `shared.txt` on Left -> snapshot on Right; then overwrite on Right -> snapshot on Left.
    write_file(&env.left, "shared.txt", b"v2-from-left");
    assert!(env.run(&["sync", "Ver-Edge"]).status.success());
    write_file(&env.right, "shared.txt", b"v3-from-right");
    assert!(env.run(&["sync", "Ver-Edge"]).status.success());

    // Without `--side`, restoring `shared.txt` MUST fail closed due to both-sides ambiguity.
    let ambig = env.run(&[
        "versions",
        "restore",
        "Ver-Edge",
        "shared.txt",
        "--to",
        "ambig.txt",
    ]);
    assert!(!ambig.status.success());
    assert!(
        String::from_utf8_lossy(&ambig.stderr).contains("--side"),
        "expected --side guidance on ambiguity, got: {}",
        String::from_utf8_lossy(&ambig.stderr)
    );

    // Replace directory `folder/` with a regular file on Left -> ReplaceSubtree archives `folder/` on Right.
    fs::remove_dir_all(env.left.join("folder")).unwrap();
    write_file(&env.left, "folder", b"replaced-by-file");
    assert!(env.run(&["sync", "Ver-Edge"]).status.success());

    // Restore directory subtree `folder` to `recovered-folder` on Right.
    let restore_dir = env.run(&[
        "versions",
        "restore",
        "Ver-Edge",
        "folder",
        "--side",
        "right",
        "--to",
        "recovered-folder",
        "--json",
    ]);
    assert!(
        restore_dir.status.success(),
        "directory subtree restore failed: {}",
        String::from_utf8_lossy(&restore_dir.stderr)
    );
    let report: Value = serde_json::from_slice(&restore_dir.stdout).unwrap();
    assert_eq!(report["files_restored"], 1);
    assert_eq!(
        fs::read(env.right.join("recovered-folder/nested.txt")).unwrap(),
        b"nested-v1"
    );
    assert!(env.right.join("recovered-folder/empty_sub").is_dir());
}

#[test]
fn cli_conflicts_resolve_enforces_safety_gates_and_preserves_list_on_not_found() {
    let env = CliTestEnv::new("conflicts-safety");
    write_file(&env.left, "keep.txt", b"keep");
    write_file(&env.left, "victim.txt", b"v1-base");

    let left_uri = env.left_uri();
    let right_uri = env.right_uri();
    assert!(
        env.run(&[
            "job",
            "create",
            "Safe-Conflict",
            "--left",
            &left_uri,
            "--right",
            &right_uri,
            "--conflict",
            "mark-for-review",
            "--max-delete-count",
            "0",
            "--max-delete-percent",
            "100",
        ])
        .status
        .success()
    );
    assert!(env.run(&["sync", "Safe-Conflict"]).status.success());

    // Delete on Left, modify on Right -> ModifyDelete conflict.
    fs::remove_file(env.left.join("victim.txt")).unwrap();
    write_file(&env.right, "victim.txt", b"right-modified-longer");
    assert!(env.run(&["sync", "Safe-Conflict"]).status.success());

    // Resolving a nonexistent conflict path fails AND keeps `victim.txt` visible in `conflicts list`.
    let missing = env.run(&[
        "conflicts",
        "resolve",
        "Safe-Conflict",
        "does-not-exist.txt",
        "--choose",
        "left",
    ]);
    assert!(!missing.status.success());
    let list_after_missing = env.run(&["conflicts", "list", "Safe-Conflict", "--json"]);
    assert!(list_after_missing.status.success());
    let listed: Value = serde_json::from_slice(&list_after_missing.stdout).unwrap();
    assert_eq!(listed["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(listed["conflicts"][0]["path"], "victim.txt");

    // Choosing `--choose left` (which deletes Right:victim.txt) MUST fail when `max_delete_count == 0`.
    let blocked = env.run(&[
        "conflicts",
        "resolve",
        "Safe-Conflict",
        "victim.txt",
        "--choose",
        "left",
    ]);
    assert!(!blocked.status.success());
    assert!(env.right.join("victim.txt").exists());

    // Passing `--force-delete-override` lifts the delete threshold and resolves cleanly.
    let allowed = env.run(&[
        "conflicts",
        "resolve",
        "Safe-Conflict",
        "victim.txt",
        "--choose",
        "left",
        "--force-delete-override",
    ]);
    assert!(
        allowed.status.success(),
        "resolve with --force-delete-override failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(!env.right.join("victim.txt").exists());
}
