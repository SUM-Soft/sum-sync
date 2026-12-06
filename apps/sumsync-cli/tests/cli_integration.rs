//! End-to-end subprocess integration tests for the `sumsync` CLI binary (`apps/sumsync-cli`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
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
