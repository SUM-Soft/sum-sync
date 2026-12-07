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
