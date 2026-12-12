//! Step 5d integration & property-based tests for conflict inspection (`list_job_conflicts`)
//! and targeted/bulk conflict resolution (`resolve_job_conflicts`, `resolve_endpoint_conflicts`)
//! (`docs/specs/cli.md` §11.3, Invariants **I1**, **I2**, **I6**, **I7**, **I8**, **I10**, **I11**, **I12**).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use proptest::prelude::*;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, AuditOutcome, CompareMethod, ConflictKind, ConflictPolicy, EndpointCapabilities,
    EntryKind, ExpectedEntryState, JobConfig, JournalStatus, RelPath, SafetyPolicy,
    SafetyViolation, Side, SyncMode, VersioningPolicy,
};
use sumsync_runner::{
    ConflictChoice, ConflictSelection, EndpointConfig, EventEmitter, OsJobLock,
    ResolveConflictsOptions, RunnerError, SyncOptions, list_job_conflicts, plan_endpoints,
    plan_job, resolve_endpoint_conflicts, resolve_job_conflicts, sync_endpoints, sync_job,
};
use sumsync_state::{JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore};
use sumsync_storage::{MemoryEndpoint, StorageEndpoint};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempWorkspace {
    root: PathBuf,
    left: PathBuf,
    right: PathBuf,
    db_path: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-5d-{prefix}-{}", Uuid::new_v4()));
        let left = root.join("left");
        let right = root.join("right");
        let db_path = root.join("state").join("state.db");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        Self {
            root,
            left,
            right,
            db_path,
        }
    }

    fn open_store(&self) -> Arc<Mutex<StateStore>> {
        Arc::new(Mutex::new(StateStore::open(&self.db_path).unwrap()))
    }

    fn create_local_job(
        &self,
        store: &Arc<Mutex<StateStore>>,
        name: &str,
        config: JobConfig,
    ) -> JobRecord {
        let left_json = EndpointConfig::local(&self.left).to_json().unwrap();
        let right_json = EndpointConfig::local(&self.right).to_json().unwrap();
        let mut guard = store.lock().unwrap();
        guard
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: name.to_owned(),
                config,
                left_endpoint_json: left_json,
                right_endpoint_json: right_json,
                now_ms: 1_700_000_000_000,
            })
            .unwrap()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn rp(s: &str) -> RelPath {
    RelPath::new(s).unwrap()
}

fn assert_empty<T: std::fmt::Debug>(slice: &[T]) {
    assert!(slice.is_empty(), "expected empty slice, got {slice:?}");
}

fn read_mem_bytes(ep: &MemoryEndpoint, path: &RelPath) -> Option<Vec<u8>> {
    let segs: Vec<&str> = path.segments().collect();
    ep.read_raw_bytes(&segs).unwrap().map(|b| b.to_vec())
}

fn mem_paths(ep: &MemoryEndpoint) -> Vec<RelPath> {
    ep.snapshot().unwrap().entries.into_keys().collect()
}

async fn mem_delete(ep: &MemoryEndpoint, path: &RelPath) {
    let entry = ep.stat(path).await.unwrap().expect("entry must exist");
    ep.delete_entry_if_unchanged(path, &ExpectedEntryState::from_entry(&entry))
        .await
        .unwrap();
}

fn create_mem_job(store: &Arc<Mutex<StateStore>>, name: &str, config: JobConfig) -> JobRecord {
    let mut guard = store.lock().unwrap();
    guard
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: name.to_owned(),
            config,
            left_endpoint_json: r#"{"kind":"memory","side":"left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"memory","side":"right"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap()
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, bytes).unwrap();
}

fn collect_all_files(root: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if let Ok(rel) = p.strip_prefix(base) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[tokio::test]
async fn conflicts_list_latest_explicit_run_and_wrong_job_refusal() {
    let ws = TempWorkspace::new("list");
    let store = ws.open_store();
    let job_a = ws.create_local_job(&store, "Job-A", JobConfig::default());
    let job_b = ws.create_local_job(&store, "Job-B", JobConfig::default());

    // 0 runs recorded -> empty conflict list cleanly.
    {
        let guard = store.lock().unwrap();
        let listed = list_job_conflicts(&guard, "Job-A", None).unwrap();
        assert_eq!(listed.job_id, job_a.job_id);
        assert_eq!(listed.run_id, None);
        assert!(listed.run.is_none());
        assert_empty(&listed.conflicts);
    }

    // Create two conflicts on Job-A (`alpha.txt` and `beta.txt`) and run sync.
    write_file(&ws.left, "alpha.txt", b"left-alpha");
    write_file(&ws.right, "alpha.txt", b"right-alpha-v2");
    write_file(&ws.left, "beta.txt", b"left-beta");
    write_file(&ws.right, "beta.txt", b"right-beta-v2");

    let run1 = sync_job(Arc::clone(&store), "Job-A", SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(run1.run.status, RunStatus::Completed);
    assert_eq!(run1.run.counters.conflicts_count, 2);

    // Resolve `alpha.txt` -> run2 only has `beta.txt` remaining.
    let res_opts = ResolveConflictsOptions::new(
        ConflictSelection::Path(rp("alpha.txt")),
        ConflictChoice::Left,
    );
    let run2 = resolve_job_conflicts(Arc::clone(&store), &job_a.job_id, res_opts)
        .await
        .unwrap();
    assert_eq!(run2.resolved_paths, vec![rp("alpha.txt")]);
    assert_eq!(run2.remaining_conflicts.len(), 1);
    assert_eq!(run2.remaining_conflicts[0].path, rp("beta.txt"));

    let guard = store.lock().unwrap();

    // Latest run on Job-A shows only `beta.txt` with both sides' metadata.
    let latest = list_job_conflicts(&guard, "Job-A", None).unwrap();
    assert_eq!(latest.run_id.as_deref(), Some(run2.run.run_id.as_str()));
    assert_eq!(latest.conflicts.len(), 1);
    assert_eq!(latest.conflicts[0].path, rp("beta.txt"));
    assert_eq!(
        latest.conflicts[0].kind,
        Some(ConflictKind::BothCreatedDifferent)
    );
    assert_eq!(latest.conflicts[0].left.as_ref().unwrap().size, 9);
    assert_eq!(latest.conflicts[0].right.as_ref().unwrap().size, 13);

    // Explicit `--run-id` pointing to run1 shows both `alpha.txt` and `beta.txt`.
    let hist = list_job_conflicts(&guard, &job_a.job_id, Some(&run1.run.run_id)).unwrap();
    assert_eq!(hist.run_id.as_deref(), Some(run1.run.run_id.as_str()));
    let hist_paths: Vec<&str> = hist.conflicts.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(hist_paths, vec!["alpha.txt", "beta.txt"]);

    // Wrong-job `--run-id` MUST fail closed with `RunJobMismatch`.
    let mismatch = list_job_conflicts(&guard, "Job-B", Some(&run1.run.run_id)).unwrap_err();
    assert!(matches!(
        mismatch,
        RunnerError::RunJobMismatch {
            ref expected_job_id,
            ref actual_job_id,
            ..
        } if expected_job_id == &job_b.job_id && actual_job_id == &job_a.job_id
    ));

    // Missing `--run-id` MUST fail closed with `RunNotFound`.
    let missing = list_job_conflicts(&guard, "Job-A", Some("nonexistent-run")).unwrap_err();
    assert!(matches!(missing, RunnerError::RunNotFound(_)));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn targeted_single_path_resolution_left_right_keep_both_newer_preserves_siblings_and_unrelated()
 {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, "targeted-mem", JobConfig::default());
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    // Establish initial synced baseline.
    for (p, data) in [
        ("c_left.txt", b"base-l".as_slice()),
        ("c_right.txt", b"base-r".as_slice()),
        ("c_kb.txt", b"base-k".as_slice()),
        ("c_newer.txt", b"base-n".as_slice()),
        ("sibling.txt", b"base-s".as_slice()),
        ("unrelated_del.txt", b"keep-me-for-now".as_slice()),
    ] {
        left.seed_file(&rp(p), data.to_vec(), 1_000).unwrap();
    }
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_001_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Introduce 5 conflicts PLUS 2 unrelated non-conflict changes (new file on Left, delete on Left).
    left.seed_file(&rp("c_left.txt"), b"left-wins".to_vec(), 2_000)
        .unwrap();
    right
        .seed_file(&rp("c_left.txt"), b"right-loses".to_vec(), 2_500)
        .unwrap();

    left.seed_file(&rp("c_right.txt"), b"left-loses".to_vec(), 2_500)
        .unwrap();
    right
        .seed_file(&rp("c_right.txt"), b"right-wins".to_vec(), 2_000)
        .unwrap();

    left.seed_file(&rp("c_kb.txt"), b"kb-left-newer".to_vec(), 4_000)
        .unwrap();
    right
        .seed_file(&rp("c_kb.txt"), b"kb-right-older".to_vec(), 2_000)
        .unwrap();

    left.seed_file(&rp("c_newer.txt"), b"newer-left".to_vec(), 5_000)
        .unwrap();
    right
        .seed_file(&rp("c_newer.txt"), b"older-right".to_vec(), 2_000)
        .unwrap();

    left.seed_file(&rp("sibling.txt"), b"sib-left".to_vec(), 2_000)
        .unwrap();
    right
        .seed_file(&rp("sibling.txt"), b"sib-right".to_vec(), 3_000)
        .unwrap();

    left.seed_file(&rp("unrelated_new.txt"), b"pending-new".to_vec(), 2_000)
        .unwrap();
    mem_delete(&left, &rp("unrelated_del.txt")).await;

    // 1. Resolve `c_left.txt` with `--choose left`.
    let mut opts1 = ResolveConflictsOptions::new(
        ConflictSelection::Path(rp("c_left.txt")),
        ConflictChoice::Left,
    );
    opts1.now_ms_override = Some(1_700_000_010_000);
    let out1 =
        resolve_endpoint_conflicts(Arc::clone(&store), &job, left.clone(), right.clone(), opts1)
            .await
            .unwrap();
    assert_eq!(out1.resolved_paths, vec![rp("c_left.txt")]);
    assert_empty(&out1.unresolved_selected_paths);
    assert_eq!(out1.remaining_conflicts.len(), 4);
    assert_eq!(
        read_mem_bytes(&right, &rp("c_left.txt")).unwrap(),
        b"left-wins"
    );
    // Unrelated pending changes MUST be completely untouched!
    assert!(read_mem_bytes(&right, &rp("unrelated_new.txt")).is_none());
    assert_eq!(
        read_mem_bytes(&right, &rp("unrelated_del.txt")).unwrap(),
        b"keep-me-for-now"
    );
    // Loser bytes preserved in `.sumsync-versions` (Invariant I2).
    assert!(mem_paths(&right).iter().any(
        |p| p.as_str().starts_with(".sumsync-versions/") && p.as_str().ends_with("/c_left.txt")
    ));

    // 2. Resolve `c_right.txt` with `--choose right`.
    let mut opts2 = ResolveConflictsOptions::new(
        ConflictSelection::Path(rp("c_right.txt")),
        ConflictChoice::Right,
    );
    opts2.now_ms_override = Some(1_700_000_020_000);
    let out2 =
        resolve_endpoint_conflicts(Arc::clone(&store), &job, left.clone(), right.clone(), opts2)
            .await
            .unwrap();
    assert_eq!(out2.resolved_paths, vec![rp("c_right.txt")]);
    assert_eq!(out2.remaining_conflicts.len(), 3);
    assert_eq!(
        read_mem_bytes(&left, &rp("c_right.txt")).unwrap(),
        b"right-wins"
    );

    // 3. Resolve `c_kb.txt` with `--choose keep-both`.
    let mut opts3 = ResolveConflictsOptions::new(
        ConflictSelection::Path(rp("c_kb.txt")),
        ConflictChoice::KeepBoth,
    );
    opts3.now_ms_override = Some(1_700_000_030_000);
    let out3 =
        resolve_endpoint_conflicts(Arc::clone(&store), &job, left.clone(), right.clone(), opts3)
            .await
            .unwrap();
    assert_eq!(out3.resolved_paths, vec![rp("c_kb.txt")]);
    assert_eq!(out3.remaining_conflicts.len(), 2);
    assert_eq!(
        read_mem_bytes(&left, &rp("c_kb.txt")).unwrap(),
        b"kb-left-newer"
    );
    assert_eq!(
        read_mem_bytes(&right, &rp("c_kb.txt")).unwrap(),
        b"kb-left-newer"
    );
    let conflict_copy = mem_paths(&left)
        .into_iter()
        .find(|p| p.as_str().starts_with("c_kb (conflict ") && p.as_str().ends_with(" right).txt"))
        .expect("expected conflict-renamed copy on Left");
    assert_eq!(
        read_mem_bytes(&left, &conflict_copy).unwrap(),
        b"kb-right-older"
    );
    assert_eq!(
        read_mem_bytes(&right, &conflict_copy).unwrap(),
        b"kb-right-older"
    );

    // 4. Resolve `c_newer.txt` with `--choose newer`.
    let mut opts4 = ResolveConflictsOptions::new(
        ConflictSelection::Path(rp("c_newer.txt")),
        ConflictChoice::Newer,
    );
    opts4.now_ms_override = Some(1_700_000_040_000);
    let out4 =
        resolve_endpoint_conflicts(Arc::clone(&store), &job, left.clone(), right.clone(), opts4)
            .await
            .unwrap();
    assert_eq!(out4.resolved_paths, vec![rp("c_newer.txt")]);
    assert_eq!(out4.remaining_conflicts.len(), 1);
    assert_eq!(out4.remaining_conflicts[0].path, rp("sibling.txt"));
    assert_eq!(
        read_mem_bytes(&right, &rp("c_newer.txt")).unwrap(),
        b"newer-left"
    );

    // Sibling conflict `sibling.txt` and unrelated paths are STILL completely untouched!
    assert_eq!(
        read_mem_bytes(&left, &rp("sibling.txt")).unwrap(),
        b"sib-left"
    );
    assert_eq!(
        read_mem_bytes(&right, &rp("sibling.txt")).unwrap(),
        b"sib-right"
    );
    assert!(read_mem_bytes(&right, &rp("unrelated_new.txt")).is_none());
    assert_eq!(
        read_mem_bytes(&right, &rp("unrelated_del.txt")).unwrap(),
        b"keep-me-for-now"
    );

    // `list_job_conflicts` on latest run MUST still display `sibling.txt`!
    let listed = {
        let guard = store.lock().unwrap();
        list_job_conflicts(&guard, &job.job_id, None).unwrap()
    };
    assert_eq!(listed.conflicts.len(), 1);
    assert_eq!(listed.conflicts[0].path, rp("sibling.txt"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn resolve_all_and_zero_conflicts_and_conflict_not_found_preserves_siblings() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, "bulk-mem", JobConfig::default());
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left.seed_file(&rp("a.txt"), b"left-a".to_vec(), 2_000)
        .unwrap();
    right
        .seed_file(&rp("a.txt"), b"right-a".to_vec(), 3_000)
        .unwrap();
    left.seed_file(&rp("b.txt"), b"left-b".to_vec(), 2_000)
        .unwrap();
    right
        .seed_file(&rp("b.txt"), b"right-b".to_vec(), 3_000)
        .unwrap();

    // Initial sync records both conflicts in `run_audit_events`.
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Requesting a non-conflicting / absent path MUST fail closed with `ConflictNotFound`
    // AND MUST NOT wipe existing conflicts from `list_job_conflicts`!
    let err = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(
            ConflictSelection::Path(rp("absent.txt")),
            ConflictChoice::Left,
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RunnerError::ConflictNotFound(ref p) if p == &rp("absent.txt")));

    {
        let guard = store.lock().unwrap();
        let listed = list_job_conflicts(&guard, &job.job_id, None).unwrap();
        assert_eq!(listed.conflicts.len(), 2);
    }

    // `--all --choose right` resolves both conflicts cleanly and achieves idempotency (I1).
    let out_all = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Right),
    )
    .await
    .unwrap();
    assert_eq!(out_all.run.status, RunStatus::Completed);
    assert_eq!(out_all.resolved_paths, vec![rp("a.txt"), rp("b.txt")]);
    assert_empty(&out_all.remaining_conflicts);
    assert_eq!(read_mem_bytes(&left, &rp("a.txt")).unwrap(), b"right-a");
    assert_eq!(read_mem_bytes(&left, &rp("b.txt")).unwrap(), b"right-b");

    // Re-attempting single-path resolution on already-resolved `a.txt` -> `ConflictNotFound`.
    let already_resolved = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(ConflictSelection::Path(rp("a.txt")), ConflictChoice::Left),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        already_resolved,
        RunnerError::ConflictNotFound(ref p) if p == &rp("a.txt")
    ));

    // `--all` when zero conflicts exist succeeds cleanly with 0 actions and 0 conflicts.
    let zero_out = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Left),
    )
    .await
    .unwrap();
    assert_eq!(zero_out.run.status, RunStatus::Completed);
    assert_empty(&zero_out.selected_conflicts);
    assert_empty(&zero_out.resolved_paths);
    assert_empty(&zero_out.remaining_conflicts);
    assert_eq!(zero_out.actions_executed, 0);

    // Re-planning immediately produces 0 actions and 0 conflicts (Invariant I1).
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let replan = plan_endpoints(
        left.as_ref(),
        right.as_ref(),
        baseline,
        &job.config,
        1_700_000_099_000,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert_empty(&replan.diff_plan.actions);
    assert_empty(&replan.diff_plan.conflicts);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn equal_mtime_tie_and_fat32_tolerance_preserved_under_choose_newer() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, "tie-mem", JobConfig::default());
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left.seed_file(&rp("tie.txt"), b"left-tie".to_vec(), 5_000)
        .unwrap();
    right
        .seed_file(&rp("tie.txt"), b"right-tie".to_vec(), 5_000)
        .unwrap();
    left.seed_file(&rp("clear.txt"), b"left-newer".to_vec(), 9_000)
        .unwrap();
    right
        .seed_file(&rp("clear.txt"), b"right-older".to_vec(), 2_000)
        .unwrap();

    // Single-path `--choose newer` on equal-mtime tie -> untouched, still listed as conflict.
    let out_single = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(
            ConflictSelection::Path(rp("tie.txt")),
            ConflictChoice::Newer,
        ),
    )
    .await
    .unwrap();
    assert_eq!(out_single.run.status, RunStatus::Completed);
    assert_empty(&out_single.resolved_paths);
    assert_eq!(out_single.unresolved_selected_paths, vec![rp("tie.txt")]);
    assert_eq!(out_single.remaining_conflicts.len(), 2);
    assert_eq!(read_mem_bytes(&left, &rp("tie.txt")).unwrap(), b"left-tie");
    assert_eq!(
        read_mem_bytes(&right, &rp("tie.txt")).unwrap(),
        b"right-tie"
    );

    // `--all --choose newer` resolves `clear.txt` while cleanly preserving `tie.txt`.
    let out_all = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Newer),
    )
    .await
    .unwrap();
    assert_eq!(out_all.run.status, RunStatus::Completed);
    assert_eq!(out_all.resolved_paths, vec![rp("clear.txt")]);
    assert_eq!(out_all.unresolved_selected_paths, vec![rp("tie.txt")]);
    assert_eq!(out_all.remaining_conflicts.len(), 1);
    assert_eq!(out_all.remaining_conflicts[0].path, rp("tie.txt"));
    assert_eq!(
        read_mem_bytes(&right, &rp("clear.txt")).unwrap(),
        b"left-newer"
    );
    assert_eq!(read_mem_bytes(&left, &rp("tie.txt")).unwrap(), b"left-tie");
    assert_eq!(
        read_mem_bytes(&right, &rp("tie.txt")).unwrap(),
        b"right-tie"
    );

    // FAT32 2000ms tolerance tie (`left=6000ms`, `right=5000ms` -> diff 1000ms <= 2000ms, I7).
    let job_fat = create_mem_job(&store, "fat-tie", JobConfig::default());
    let fat_left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let fat_right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::fat32_usb(),
    ));
    fat_left
        .seed_file(&rp("usb.txt"), b"linux-bytes".to_vec(), 6_000)
        .unwrap();
    fat_right
        .seed_file(&rp("usb.txt"), b"fat32-bytes".to_vec(), 5_000)
        .unwrap();
    let fat_out = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job_fat,
        fat_left.clone(),
        fat_right.clone(),
        ResolveConflictsOptions::new(
            ConflictSelection::Path(rp("usb.txt")),
            ConflictChoice::Newer,
        ),
    )
    .await
    .unwrap();
    assert_empty(&fat_out.resolved_paths);
    assert_eq!(fat_out.unresolved_selected_paths, vec![rp("usb.txt")]);
    assert_eq!(
        read_mem_bytes(&fat_left, &rp("usb.txt")).unwrap(),
        b"linux-bytes"
    );
    assert_eq!(
        read_mem_bytes(&fat_right, &rp("usb.txt")).unwrap(),
        b"fat32-bytes"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ancestor_createdir_and_compound_action_group_type_mismatch_and_delete_modify_subtree() {
    let ws = TempWorkspace::new("compound");
    let store = ws.open_store();
    let _job = ws.create_local_job(&store, "compound-job", JobConfig::default());

    // 1. Ancestor CreateDir: baseline has `deep/sub/note.txt`; Left deletes `deep/`, Right modifies `deep/sub/note.txt`.
    write_file(&ws.left, "deep/sub/note.txt", b"v1");
    sync_job(Arc::clone(&store), "compound-job", SyncOptions::default())
        .await
        .unwrap();

    fs::remove_dir_all(ws.left.join("deep")).unwrap();
    write_file(&ws.right, "deep/sub/note.txt", b"v2-modified-on-right");

    // Also add a TypeMismatch `proj` (Left File vs Right Dir with `proj/a.txt`, `proj/sub/b.txt`).
    write_file(&ws.left, "proj", b"file-at-proj");
    write_file(&ws.right, "proj/a.txt", b"dir-child-a");
    write_file(&ws.right, "proj/sub/b.txt", b"dir-child-b");

    // Resolve `deep/sub/note.txt --choose right` -> synthesizes CreateDir("deep"), CreateDir("deep/sub"), Copy.
    let res_anc = resolve_job_conflicts(
        Arc::clone(&store),
        "compound-job",
        ResolveConflictsOptions::new(
            ConflictSelection::Path(rp("deep/sub/note.txt")),
            ConflictChoice::Right,
        ),
    )
    .await
    .unwrap();
    assert_eq!(res_anc.run.status, RunStatus::Completed);
    assert_eq!(res_anc.resolved_paths, vec![rp("deep/sub/note.txt")]);
    assert_eq!(
        fs::read(ws.left.join("deep/sub/note.txt")).unwrap(),
        b"v2-modified-on-right"
    );
    // `proj` TypeMismatch remains completely untouched!
    assert!(ws.left.join("proj").is_file());
    assert!(ws.right.join("proj").is_dir());

    // Resolve `proj --choose left` -> compound `ReplaceSubtree + Copy` (`action_group_id`) with versioning!
    let res_tm = resolve_job_conflicts(
        Arc::clone(&store),
        "compound-job",
        ResolveConflictsOptions::new(ConflictSelection::Path(rp("proj")), ConflictChoice::Left),
    )
    .await
    .unwrap();
    assert_eq!(res_tm.run.status, RunStatus::Completed);
    assert!(res_tm.resolved_paths.contains(&rp("proj")));
    assert_empty(&res_tm.remaining_conflicts);
    assert_eq!(fs::read(ws.right.join("proj")).unwrap(), b"file-at-proj");
    // Replaced Right directory contents MUST be versioned under `.sumsync-versions` (I2 & I11).
    let right_files = collect_all_files(&ws.right);
    assert!(
        right_files
            .iter()
            .any(|p| p.starts_with(".sumsync-versions/") && p.ends_with("/proj/a.txt")),
        "expected versioned proj/a.txt in {right_files:?}"
    );
    assert!(
        right_files
            .iter()
            .any(|p| p.starts_with(".sumsync-versions/") && p.ends_with("/proj/sub/b.txt")),
        "expected versioned proj/sub/b.txt in {right_files:?}"
    );

    // 2. DeleteModifySubtree resolution (`--choose right`):
    //    Baseline has `box/item.txt` and `box/keep.txt`; Left replaces `box/` with File `box`;
    //    Right modifies `box/item.txt`. Choosing Right MUST replace Left's file with Dir + both files!
    write_file(&ws.left, "box/item.txt", b"item-v1");
    write_file(&ws.left, "box/keep.txt", b"keep-v1");
    sync_job(Arc::clone(&store), "compound-job", SyncOptions::default())
        .await
        .unwrap();

    fs::remove_dir_all(ws.left.join("box")).unwrap();
    write_file(&ws.left, "box", b"left-now-a-file");
    write_file(&ws.right, "box/item.txt", b"item-v2-modified");

    let res_dms = resolve_job_conflicts(
        Arc::clone(&store),
        "compound-job",
        ResolveConflictsOptions::new(ConflictSelection::Path(rp("box")), ConflictChoice::Right),
    )
    .await
    .unwrap();
    assert_eq!(res_dms.run.status, RunStatus::Completed);
    assert!(res_dms.resolved_paths.contains(&rp("box")));
    assert_empty(&res_dms.remaining_conflicts);
    assert!(ws.left.join("box").is_dir());
    assert_eq!(
        fs::read(ws.left.join("box/item.txt")).unwrap(),
        b"item-v2-modified"
    );
    assert_eq!(fs::read(ws.left.join("box/keep.txt")).unwrap(), b"keep-v1");

    // Re-plan is completely clean (0 actions, 0 conflicts — Invariant I1).
    let read_store = StateStore::open(&ws.db_path).unwrap();
    let (_, replan) = plan_job(
        &read_store,
        "compound-job",
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert_empty(&replan.diff_plan.actions);
    assert_empty(&replan.diff_plan.conflicts);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn safety_guardrails_delete_threshold_unattended_empty_root_and_versioning() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        safety: SafetyPolicy {
            max_delete_count: Some(1),
            max_delete_percent: None,
            block_if_root_empty: true,
            allow_unattended_deletes: false,
            allow_non_atomic_overwrite: false,
        },
        ..JobConfig::default()
    };
    let job = create_mem_job(&store, "safety-mem", cfg);
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    // Seed 3 files & sync baseline.
    for p in ["d1.txt", "d2.txt", "stay.txt"] {
        left.seed_file(&rp(p), b"base".to_vec(), 1_000).unwrap();
    }
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Left deletes `d1.txt` and `d2.txt`; Right modifies BOTH (`ModifyDelete { Right }`).
    mem_delete(&left, &rp("d1.txt")).await;
    mem_delete(&left, &rp("d2.txt")).await;
    right
        .seed_file(&rp("d1.txt"), b"right-mod-1".to_vec(), 2_000)
        .unwrap();
    right
        .seed_file(&rp("d2.txt"), b"right-mod-2".to_vec(), 2_000)
        .unwrap();

    // 1. Forbidden flag combination (`--non-interactive` + `--force-delete-override`) fails upfront.
    let mut bad_opts = ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Left);
    bad_opts.non_interactive = true;
    bad_opts.force_delete_override = true;
    assert!(matches!(
        resolve_endpoint_conflicts(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            bad_opts,
        )
        .await,
        Err(RunnerError::InvalidFlags(_))
    ));

    // 2. `--non-interactive` on a single delete (`d1.txt --choose left`) triggers `UnattendedDeletesDisabled`.
    let mut unatt_opts =
        ResolveConflictsOptions::new(ConflictSelection::Path(rp("d1.txt")), ConflictChoice::Left);
    unatt_opts.non_interactive = true;
    let err_unatt = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        unatt_opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_unatt,
        RunnerError::SafetyBlocked { ref violations, .. }
            if violations.iter().any(|v| matches!(v, SafetyViolation::UnattendedDeletesDisabled { planned_deletes: 1 }))
    ));
    // Blocked run MUST preserve BOTH conflicts in `run_audit_events` so `conflicts list` still sees them!
    {
        let guard = store.lock().unwrap();
        let listed = list_job_conflicts(&guard, &job.job_id, None).unwrap();
        assert_eq!(listed.conflicts.len(), 2);
    }

    // 3. `--all --choose left` (2 deletes > max_delete_count 1) triggers `DeleteThresholdExceeded`.
    let err_thresh = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Left),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_thresh,
        RunnerError::SafetyBlocked { ref violations, .. }
            if violations.iter().any(|v| matches!(v, SafetyViolation::DeleteThresholdExceeded { planned_deletes: 2, .. }))
    ));

    // 4. Interactive `--force-delete-override` lifts `DeleteThresholdExceeded` and versions deleted files.
    let mut override_opts =
        ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Left);
    override_opts.force_delete_override = true;
    let ok = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        override_opts,
    )
    .await
    .unwrap();
    assert_eq!(ok.run.status, RunStatus::Completed);
    assert_eq!(ok.resolved_paths, vec![rp("d1.txt"), rp("d2.txt")]);
    assert!(read_mem_bytes(&right, &rp("d1.txt")).is_none());
    assert!(read_mem_bytes(&right, &rp("d2.txt")).is_none());
    // Both victims preserved in `.sumsync-versions`.
    assert!(
        mem_paths(&right).iter().any(
            |p| p.as_str().starts_with(".sumsync-versions/") && p.as_str().ends_with("/d1.txt")
        )
    );
    assert!(
        mem_paths(&right).iter().any(
            |p| p.as_str().starts_with(".sumsync-versions/") && p.as_str().ends_with("/d2.txt")
        )
    );

    // 5. Empty root circuit breaker (`PossibleUnmountedRoot`, Invariant I8):
    //    Wipe Left completely (0 live entries vs non-empty baseline) -> MUST block with SafetyBlocked!
    mem_delete(&left, &rp("stay.txt")).await;
    let err_empty = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Left),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_empty,
        RunnerError::SafetyBlocked { ref violations, .. }
            if violations.iter().any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { empty_side: Side::Left, .. }))
    ));
    assert_eq!(read_mem_bytes(&right, &rp("stay.txt")).unwrap(), b"base");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn locking_startup_reconciliation_before_resolution_and_preserves_unrelated_resumable() {
    let ws = TempWorkspace::new("lock-reconcile");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "lock-rec-job", JobConfig::default());

    // 1. OS exclusive lock held -> `resolve_job_conflicts` fails immediately with `JobAlreadyRunning` (I12).
    {
        let held_lock = {
            let guard = store.lock().unwrap();
            OsJobLock::acquire_for_store(&guard, &job.job_id)
                .unwrap()
                .expect("file-backed store must create OS lock")
        };
        let err = resolve_job_conflicts(
            Arc::clone(&store),
            "lock-rec-job",
            ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Left),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RunnerError::JobAlreadyRunning { .. }));
        drop(held_lock);
    }

    // 2. Seed an interrupted prior run with BOTH:
    //    - an `in_progress` Copy for `already_landed.txt` (Case A dual-write crash -> must reconcile!)
    //    - a valid unexpired `resumable` Copy for unrelated `big_upload.bin` (must remain preserved!)
    write_file(&ws.left, "already_landed.txt", b"reconciled-data");
    write_file(&ws.right, "already_landed.txt", b"reconciled-data");
    write_file(&ws.left, "conflict.txt", b"left-conflict");
    write_file(&ws.right, "conflict.txt", b"right-conflict");
    write_file(&ws.left, "big_upload.bin", b"0123456789");

    let expected_hash = sumsync_model::ContentHash {
        alg: sumsync_model::HashAlgorithm::Blake3,
        value: blake3::hash(b"reconciled-data").to_hex().to_string(),
    };
    let resumable_op_id = Uuid::new_v4().to_string();
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "crashed-owner", 30_000, 1_700_000_000_000)
            .unwrap();
        guard
            .start_sync_run(&lease, "crashed-run", RunStatus::Running, 1_700_000_000_000)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "crashed-run".to_owned(),
                        op_index: 0,
                        op_id: Uuid::new_v4().to_string(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rp("already_landed.txt"),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: rp("already_landed.txt"),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(15),
                        expected_hash: Some(expected_hash),
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 15,
                        total_bytes: 15,
                        last_error: None,
                        updated_at_ms: 1_700_000_000_500,
                    },
                    NewJournalEntry {
                        run_id: "crashed-run".to_owned(),
                        op_index: 1,
                        op_id: resumable_op_id.clone(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rp("big_upload.bin"),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: rp("big_upload.bin"),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::Resumable,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(10),
                        expected_hash: None,
                        upload_session_url_enc: Some(b"opaque-encrypted-session".to_vec()),
                        session_expires_ms: Some(1_700_000_999_000),
                        bytes_transferred: 5,
                        total_bytes: 10,
                        last_error: None,
                        updated_at_ms: 1_700_000_000_500,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let mut opts = ResolveConflictsOptions::new(
        ConflictSelection::Path(rp("conflict.txt")),
        ConflictChoice::Left,
    );
    opts.now_ms_override = Some(1_700_000_050_000);
    let out = resolve_job_conflicts(Arc::clone(&store), "lock-rec-job", opts)
        .await
        .unwrap();
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(out.resolved_paths, vec![rp("conflict.txt")]);
    assert_eq!(
        fs::read(ws.right.join("conflict.txt")).unwrap(),
        b"left-conflict"
    );

    let guard = store.lock().unwrap();
    // Startup Reconciliation MUST have finalized `crashed-run` and reconciled `already_landed.txt` into baseline!
    assert_eq!(
        guard.get_sync_run("crashed-run").unwrap().unwrap().status,
        RunStatus::Aborted
    );
    assert!(
        guard
            .load_baseline(&job.job_id)
            .unwrap()
            .contains_key(&rp("already_landed.txt")),
        "Startup Reconciliation must commit Case A baseline before resolution"
    );
    // Unrelated valid resumable session MUST remain preserved (not aborted by targeted resolution)!
    let res_row = guard.get_journal_entry(&resumable_op_id).unwrap().unwrap();
    assert_eq!(res_row.status, JournalStatus::Resumable);
    assert!(res_row.upload_session_url_enc.is_some());
}

#[tokio::test]
async fn case_collision_against_unselected_sibling_conflict_blocks_safely_i6() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, "case-safe", JobConfig::default());
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::windows_ntfs(),
    ));

    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "seed", 30_000, 1_700_000_000_000)
            .unwrap();
        guard
            .upsert_baseline_entry(
                &lease,
                &sumsync_model::BaselineEntry {
                    path: rp("Report.txt"),
                    kind: EntryKind::File,
                    size: 4,
                    left_file_id: Some("L1".to_owned()),
                    right_file_id: Some("R1".to_owned()),
                    left_mtime_ms: 1_000,
                    right_mtime_ms: 1_000,
                    left_etag: None,
                    right_etag: None,
                    left_ctag: None,
                    right_ctag: None,
                    hash: Some(sumsync_model::ContentHash {
                        alg: sumsync_model::HashAlgorithm::Blake3,
                        value: blake3::hash(b"orig").to_hex().to_string(),
                    }),
                    symlink_target: None,
                    synced_at_ms: 1_000,
                },
            )
            .unwrap();
        guard
            .upsert_baseline_entry(
                &lease,
                &sumsync_model::BaselineEntry {
                    path: rp("report.txt"),
                    kind: EntryKind::File,
                    size: 4,
                    left_file_id: Some("L2".to_owned()),
                    right_file_id: Some("R2".to_owned()),
                    left_mtime_ms: 1_000,
                    right_mtime_ms: 1_000,
                    left_etag: None,
                    right_etag: None,
                    left_ctag: None,
                    right_ctag: None,
                    hash: Some(sumsync_model::ContentHash {
                        alg: sumsync_model::HashAlgorithm::Blake3,
                        value: blake3::hash(b"orig").to_hex().to_string(),
                    }),
                    symlink_target: None,
                    synced_at_ms: 1_000,
                },
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    left.seed_file(&rp("Report.txt"), b"left-upper".to_vec(), 2_000)
        .unwrap();
    right
        .seed_file(&rp("report.txt"), b"right-lower".to_vec(), 2_000)
        .unwrap();

    // Resolving ONLY `Report.txt --choose left` MUST block via CaseCollision rather than
    // overwriting `report.txt` on NTFS, and MUST preserve BOTH conflicts in `run_audit_events`!
    let out = resolve_endpoint_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        ResolveConflictsOptions::new(
            ConflictSelection::Path(rp("Report.txt")),
            ConflictChoice::Left,
        ),
    )
    .await
    .unwrap();
    assert_eq!(out.actions_executed, 0);
    assert_empty(&out.resolved_paths);
    assert_eq!(out.unresolved_selected_paths, vec![rp("Report.txt")]);
    assert_eq!(out.remaining_conflicts.len(), 2);
    assert_eq!(
        read_mem_bytes(&right, &rp("report.txt")).unwrap(),
        b"right-lower"
    );

    let guard = store.lock().unwrap();
    let events = guard
        .list_audit_events(&out.run.run_id, Some(AuditOutcome::Conflict))
        .unwrap();
    assert_eq!(events.len(), 2);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r1_modify_delete_dir_deletion_and_nested_dms_no_phantom_conflict() {
    let ws = TempWorkspace::new("r1-regressions");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "r1-job", JobConfig::default());

    // 1. Baseline file `item` deleted on Left, replaced by non-empty Dir `item/sub/child.txt` on Right.
    //    Also keep an anchor file so Left is not empty (no PossibleUnmountedRoot).
    write_file(&ws.left, "anchor.txt", b"anchor");
    write_file(&ws.left, "item", b"orig-file");
    sync_job(Arc::clone(&store), "r1-job", SyncOptions::default())
        .await
        .unwrap();

    fs::remove_file(ws.left.join("item")).unwrap();
    fs::remove_file(ws.right.join("item")).unwrap();
    write_file(&ws.right, "item/sub/child.txt", b"new-child-on-right");

    // First delete ONLY `item/sub` with `--choose left` -> deletes `item/sub/child.txt` and
    // `item/sub` on Right while keeping parent `item` in conflict and never copying to Left!
    let res_sub = resolve_job_conflicts(
        Arc::clone(&store),
        "r1-job",
        ResolveConflictsOptions::new(
            ConflictSelection::Path(rp("item/sub")),
            ConflictChoice::Left,
        ),
    )
    .await
    .unwrap();
    assert_eq!(res_sub.run.status, RunStatus::Completed);
    assert!(!ws.left.join("item").exists());
    assert!(!ws.right.join("item/sub").exists());
    assert!(ws.right.join("item").is_dir());
    assert_eq!(res_sub.remaining_conflicts.len(), 1);
    assert_eq!(res_sub.remaining_conflicts[0].path, rp("item"));

    // Re-add `item/sub/child.txt` on Right and resolve `item --choose left` -> deletes entire `item/`!
    write_file(&ws.right, "item/sub/child.txt", b"second-child");
    let res_root = resolve_job_conflicts(
        Arc::clone(&store),
        "r1-job",
        ResolveConflictsOptions::new(ConflictSelection::Path(rp("item")), ConflictChoice::Left),
    )
    .await
    .unwrap();
    assert_eq!(res_root.run.status, RunStatus::Completed);
    assert!(!ws.left.join("item").exists());
    assert!(!ws.right.join("item").exists());
    assert_empty(&res_root.remaining_conflicts);

    // 2. Baselined nested directory under `DeleteModifySubtree` (`proj/sub/a.txt`) under `--choose newer`:
    //    MUST NOT emit a phantom conflict on `proj/sub` in `remaining_conflicts` or `list_job_conflicts`!
    write_file(&ws.left, "proj/sub/a.txt", b"v1");
    write_file(&ws.left, "proj/sub/same.txt", b"same");
    sync_job(Arc::clone(&store), "r1-job", SyncOptions::default())
        .await
        .unwrap();

    fs::remove_dir_all(ws.left.join("proj")).unwrap();
    write_file(&ws.left, "proj", b"file-now");
    write_file(&ws.right, "proj/sub/a.txt", b"v2-modified");

    let res_newer = resolve_job_conflicts(
        Arc::clone(&store),
        "r1-job",
        ResolveConflictsOptions::new(ConflictSelection::Path(rp("proj")), ConflictChoice::Newer),
    )
    .await
    .unwrap();
    assert_eq!(res_newer.run.status, RunStatus::Completed);
    assert_eq!(res_newer.actions_executed, 0);
    let remaining_paths: Vec<&str> = res_newer
        .remaining_conflicts
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(
        remaining_paths,
        vec!["proj", "proj/sub/a.txt", "proj/sub/same.txt"]
    );
    let listed = {
        let guard = store.lock().unwrap();
        list_job_conflicts(&guard, &job.job_id, None).unwrap()
    };
    let listed_paths: Vec<&str> = listed.conflicts.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(listed_paths, remaining_paths);
    assert!(!listed_paths.contains(&"proj/sub"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r2_mirror_delete_modify_subtree_preserves_right_under_non_left_choices() {
    let ws = TempWorkspace::new("r2-mirror-dms");
    let store = ws.open_store();
    let mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        filters: sumsync_model::FilterRules {
            exclude_globs: vec!["**/*.log".to_owned()],
            ..sumsync_model::FilterRules::default()
        },
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "mirror-dms-job", mirror_cfg);

    // Left has File `mproj`; Right has Dir `mproj` containing excluded `secret.log`,
    // normal `a.txt`, and an empty subdirectory `empty_sub/`.
    write_file(&ws.left, "mproj", b"left-file");
    write_file(&ws.right, "mproj/a.txt", b"right-file-a");
    write_file(&ws.right, "mproj/secret.log", b"excluded-secret");
    fs::create_dir_all(ws.right.join("mproj/empty_sub")).unwrap();

    // Resolving root or child with `right`, `keep-both`, or `newer` MUST NOT delete
    // `mproj/a.txt` or `mproj/empty_sub`, MUST NOT mutate Left, and MUST NOT create a phantom
    // conflict on `mproj/empty_sub`!
    for choice in [
        ConflictChoice::Right,
        ConflictChoice::KeepBoth,
        ConflictChoice::Newer,
    ] {
        for selection in [
            ConflictSelection::Path(rp("mproj/a.txt")),
            ConflictSelection::Path(rp("mproj")),
            ConflictSelection::All,
        ] {
            let out = resolve_job_conflicts(
                Arc::clone(&store),
                "mirror-dms-job",
                ResolveConflictsOptions::new(selection, choice),
            )
            .await
            .unwrap();
            assert_eq!(out.run.status, RunStatus::Completed);
            assert_eq!(out.actions_executed, 0);
            assert_empty(&out.resolved_paths);
            assert_eq!(
                fs::read(ws.right.join("mproj/a.txt")).unwrap(),
                b"right-file-a"
            );
            assert!(ws.right.join("mproj/empty_sub").is_dir());
            assert_eq!(fs::read(ws.left.join("mproj")).unwrap(), b"left-file");

            let rem_paths: Vec<&str> = out
                .remaining_conflicts
                .iter()
                .map(|c| c.path.as_str())
                .collect();
            assert_eq!(rem_paths, vec!["mproj", "mproj/a.txt"]);

            let listed = {
                let guard = store.lock().unwrap();
                list_job_conflicts(&guard, &job.job_id, None).unwrap()
            };
            let listed_paths: Vec<&str> =
                listed.conflicts.iter().map(|c| c.path.as_str()).collect();
            assert_eq!(listed_paths, vec!["mproj", "mproj/a.txt"]);
        }
    }

    // Resolving standalone child `mproj/a.txt --choose left` deletes ONLY `mproj/a.txt` on Right
    // (with versioning) while leaving `mproj`, `secret.log`, and `empty_sub/` intact.
    let out_left_child = resolve_job_conflicts(
        Arc::clone(&store),
        "mirror-dms-job",
        ResolveConflictsOptions::new(
            ConflictSelection::Path(rp("mproj/a.txt")),
            ConflictChoice::Left,
        ),
    )
    .await
    .unwrap();
    assert_eq!(out_left_child.run.status, RunStatus::Completed);
    assert_eq!(out_left_child.resolved_paths, vec![rp("mproj/a.txt")]);
    assert!(!ws.right.join("mproj/a.txt").exists());
    assert!(ws.right.join("mproj/secret.log").exists());
    assert!(ws.right.join("mproj/empty_sub").is_dir());
    let right_files = collect_all_files(&ws.right);
    assert!(
        right_files
            .iter()
            .any(|p| p.starts_with(".sumsync-versions/") && p.ends_with("/mproj/a.txt"))
    );
}

#[tokio::test]
async fn regression_r3_unbaselined_nested_dir_under_dms_no_phantom_conflict() {
    let ws = TempWorkspace::new("r3-unbaselined-dms");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "r3-dms-job", JobConfig::default());

    // Baseline has Dir `proj` (plus an anchor so Left isn't empty).
    fs::create_dir_all(ws.left.join("proj")).unwrap();
    write_file(&ws.left, "anchor.txt", b"anchor");
    sync_job(Arc::clone(&store), "r3-dms-job", SyncOptions::default())
        .await
        .unwrap();

    // Left replaces `proj` with a File; Right creates unbaselined `proj/newsub/f.txt`.
    fs::remove_dir_all(ws.left.join("proj")).unwrap();
    write_file(&ws.left, "proj", b"file-now");
    write_file(&ws.right, "proj/newsub/f.txt", b"unbaselined-child");

    let out = resolve_job_conflicts(
        Arc::clone(&store),
        "r3-dms-job",
        ResolveConflictsOptions::new(ConflictSelection::Path(rp("proj")), ConflictChoice::Newer),
    )
    .await
    .unwrap();
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(out.actions_executed, 0);
    let rem_paths: Vec<&str> = out
        .remaining_conflicts
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(rem_paths, vec!["proj", "proj/newsub/f.txt"]);

    let listed = {
        let guard = store.lock().unwrap();
        list_job_conflicts(&guard, &job.job_id, None).unwrap()
    };
    let listed_paths: Vec<&str> = listed.conflicts.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(listed_paths, vec!["proj", "proj/newsub/f.txt"]);
    assert!(!listed_paths.contains(&"proj/newsub"));
}

// ---------------------------------------------------------------------------
// Deterministic `proptest` verifying Invariants I1 & I2 across targeted/bulk resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ConflictFileSpec {
    name: String,
    left_bytes: Vec<u8>,
    right_bytes: Vec<u8>,
    left_mtime: i64,
    right_mtime: i64,
}

fn arb_conflict_specs() -> impl Strategy<Value = Vec<ConflictFileSpec>> {
    prop::collection::vec(
        (
            prop::collection::vec(any::<u8>(), 1..=24),
            prop::collection::vec(any::<u8>(), 1..=24),
            1_000i64..=9_000i64,
            1_000i64..=9_000i64,
        )
            .prop_filter("sides must differ", |(l, r, _, _)| l != r),
        2..=5,
    )
    .prop_map(|items| {
        items
            .into_iter()
            .enumerate()
            .map(
                |(idx, (left_bytes, right_bytes, left_mtime, right_mtime))| ConflictFileSpec {
                    name: format!("item_{idx}.bin"),
                    left_bytes,
                    right_bytes,
                    left_mtime,
                    right_mtime,
                },
            )
            .collect()
    })
}

fn arb_choice() -> impl Strategy<Value = ConflictChoice> {
    prop_oneof![
        Just(ConflictChoice::Left),
        Just(ConflictChoice::Right),
        Just(ConflictChoice::KeepBoth),
        Just(ConflictChoice::Newer),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_conflict_resolution_preserves_invariants_i1_i2_and_sibling_isolation(
        specs in arb_conflict_specs(),
        target_idx_raw in 0usize..5usize,
        choice in arb_choice(),
        resolve_all in any::<bool>(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let job = create_mem_job(&store, "prop-job", JobConfig {
                mode: SyncMode::TwoWay,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::default(),
                ..JobConfig::default()
            });
            let left = Arc::new(MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()));
            let right = Arc::new(MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()));

            // Unrelated pending file that MUST NEVER be touched by conflict resolution.
            left.seed_file(&rp("unrelated.txt"), b"do-not-touch".to_vec(), 4_000)
                .unwrap();

            let mut orig_left: BTreeMap<RelPath, Vec<u8>> = BTreeMap::new();
            let mut orig_right: BTreeMap<RelPath, Vec<u8>> = BTreeMap::new();
            for spec in &specs {
                let p = rp(&spec.name);
                left.seed_file(&p, spec.left_bytes.clone(), spec.left_mtime)
                    .unwrap();
                right
                    .seed_file(&p, spec.right_bytes.clone(), spec.right_mtime)
                    .unwrap();
                orig_left.insert(p.clone(), spec.left_bytes.clone());
                orig_right.insert(p, spec.right_bytes.clone());
            }

            let target_idx = target_idx_raw % specs.len();
            let target_path = rp(&specs[target_idx].name);
            let selection = if resolve_all {
                ConflictSelection::All
            } else {
                ConflictSelection::Path(target_path.clone())
            };

            let mut opts = ResolveConflictsOptions::new(selection, choice);
            opts.now_ms_override = Some(1_700_000_000_000);
            let out = resolve_endpoint_conflicts(
                Arc::clone(&store),
                &job,
                left.clone(),
                right.clone(),
                opts,
            )
            .await
            .unwrap();

            assert_eq!(out.run.status, RunStatus::Completed);

            // Unrelated file MUST remain completely untouched on Right.
            assert!(read_mem_bytes(&right, &rp("unrelated.txt")).is_none());
            assert_eq!(
                read_mem_bytes(&left, &rp("unrelated.txt")).unwrap(),
                b"do-not-touch"
            );

            // Collect every surviving byte blob across Left + Right (including `.sumsync-versions`)
            // to assert Invariant I2 (Zero Silent Data Loss).
            let mut all_surviving_blobs: Vec<Vec<u8>> = Vec::new();
            for ep in [&left, &right] {
                for p in mem_paths(ep) {
                    if let Some(bytes) = read_mem_bytes(ep, &p) {
                        all_surviving_blobs.push(bytes);
                    }
                }
            }

            let mtime_tolerance_ms = left
                .capabilities()
                .mtime_granularity_ms
                .max(right.capabilities().mtime_granularity_ms);

            for (idx, spec) in specs.iter().enumerate() {
                let p = rp(&spec.name);
                // Invariant I2: both Left's and Right's modified bytes MUST still exist somewhere
                // (at `p`, at a conflict-renamed path, or inside `.sumsync-versions`)!
                assert!(
                    all_surviving_blobs.iter().any(|b| b == &spec.left_bytes),
                    "lost Left bytes for {p}"
                );
                assert!(
                    all_surviving_blobs.iter().any(|b| b == &spec.right_bytes),
                    "lost Right bytes for {p}"
                );

                let was_selected = resolve_all || idx == target_idx;
                if !was_selected {
                    // Sibling conflict MUST be untouched and still listed in remaining_conflicts.
                    assert_eq!(read_mem_bytes(&left, &p).unwrap(), orig_left[&p]);
                    assert_eq!(read_mem_bytes(&right, &p).unwrap(), orig_right[&p]);
                    assert!(out.remaining_conflicts.iter().any(|c| c.path == p));
                } else if choice == ConflictChoice::Newer
                    && spec.left_mtime.abs_diff(spec.right_mtime) <= mtime_tolerance_ms
                {
                    // Within-tolerance mtime tie under `newer` MUST remain untouched & listed unresolved.
                    assert_eq!(read_mem_bytes(&left, &p).unwrap(), orig_left[&p]);
                    assert_eq!(read_mem_bytes(&right, &p).unwrap(), orig_right[&p]);
                    assert!(out.unresolved_selected_paths.contains(&p));
                    assert!(out.remaining_conflicts.iter().any(|c| c.path == p));
                } else {
                    // Resolved conflict MUST be converged identically on Left & Right.
                    assert!(out.resolved_paths.contains(&p));
                    assert!(!out.remaining_conflicts.iter().any(|c| c.path == p));
                    assert_eq!(read_mem_bytes(&left, &p), read_mem_bytes(&right, &p));
                }
            }

            // `list_job_conflicts` MUST exactly match `out.remaining_conflicts`.
            let listed = {
                let guard = store.lock().unwrap();
                list_job_conflicts(&guard, &job.job_id, None).unwrap()
            };
            let listed_paths: Vec<RelPath> = listed.conflicts.into_iter().map(|c| c.path).collect();
            let remaining_paths: Vec<RelPath> =
                out.remaining_conflicts.iter().map(|c| c.path.clone()).collect();
            assert_eq!(listed_paths, remaining_paths);

            // Invariant I1: re-planning MUST emit ZERO actions and ZERO conflicts for every
            // path in `out.resolved_paths`!
            let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
            let replan = plan_endpoints(
                left.as_ref(),
                right.as_ref(),
                baseline,
                &job.config,
                1_700_000_050_000,
                PlanOptions::default(),
                &CancellationToken::new(),
                &EventEmitter::noop(),
            )
            .await
            .unwrap();
            for resolved in &out.resolved_paths {
                assert!(
                    !replan.diff_plan.conflicts.iter().any(|c| &c.path == resolved),
                    "resolved path {resolved} re-appeared as conflict"
                );
                assert!(
                    !replan.diff_plan.actions.iter().any(|a| a.primary_path() == resolved),
                    "resolved path {resolved} emitted follow-up action on replan (violates I1)"
                );
            }
        });
    }
}
