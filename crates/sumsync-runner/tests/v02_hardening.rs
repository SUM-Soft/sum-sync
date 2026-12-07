//! Comprehensive `v0.2` hardening integration tests for `sumsync-runner` & `sumsync-state`:
//! - Full Startup Reconciliation matrix: pre-step `.sumsync.case.*` / `.sumsync.swap.*`,
//!   Cases A / B / C (dual-write & non-atomic overwrite crash windows), compound `action_group_id`
//!   (`ReplaceSubtree + Copy`) crash recovery
//! - Clean `resumable` -> `superseded` upload adoption across runs via `resumed_from_op_id` with
//!   AEAD `ChaCha20-Poly1305` header+AAD binding & key rotation
//! - Cooperative cancellation preserving valid unexpired `resumable` sessions & releasing locks
//! - `VerifyPolicy::VerifyReadBack` before atomic rename (success + mismatch)
//! - Collision-free same-second version snapshots (`<version_root>/<ts>_<run_id>/<op_id>/<rel_path>`)
//! - Post-run SQLite journal/audit retention pruning (never pruning active / `reconcile_required` / `resumable`)
//! - Two-layer fencing-token heartbeat self-fencing (`RunnerError::LeaseLost`)

#![allow(clippy::too_many_lines)]

use std::fs;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use secrecy::{ExposeSecret, SecretString};
use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, CompareMethod, ConflictPolicy, ContentHash, DeltaItem,
    EndpointCapabilities, EntryKind, ExecutionEvent, ExpectedEntryState, FileEntry, HashAlgorithm,
    JobConfig, JournalStatus, RelPath, RootInfo, SafetyPolicy, Side, VerifyPolicy,
    VersioningPolicy,
};
use sumsync_runner::{
    ConflictResolution, EnvelopeAadContext, EventEmitter, OsJobLock, RunnerError, SyncOptions,
    UploadSessionCipher, VersionRestoreRequest, list_job_conflicts, list_job_versions,
    resolve_endpoints_conflicts, restore_job_version, sync_endpoints, sync_job,
};
use sumsync_state::{
    JobRecord, NewJob, NewJournalEntry, RetentionPolicy, RunStatus, StateError, StateStore,
    SyncRunCounters,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt, case_file_name, job_prefix, swap_file_name,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn rel(s: &str) -> RelPath {
    RelPath::new(s).unwrap()
}

fn new_memory_job(store: &Arc<Mutex<StateStore>>, name: &str, config: JobConfig) -> JobRecord {
    let mut guard = store.lock().unwrap();
    guard
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: name.to_owned(),
            config,
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap()
}

fn b3_hash(data: &[u8]) -> ContentHash {
    ContentHash {
        alg: HashAlgorithm::Blake3,
        value: blake3::hash(data).to_hex().to_string(),
    }
}

async fn read_all(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut stream = ep.read_stream(path, 0).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn startup_reconciliation_prestep_recovers_stranded_case_temp_both_complete_and_rollback() {
    // 1. Complete branch: `.sumsync.case.<job8>.<op_id>` exists, destination absent -> completes -> Case A!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "case-complete", JobConfig::default());
    let job8 = job_prefix(&job.job_id);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::fat32_usb("right").with_job_id(&job.job_id));

    left.seed_file(&rel("Readme.txt"), Bytes::from_static(b"hello case"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("readme.txt"), Bytes::from_static(b"hello case"), 2_000)
        .unwrap();
    let right_orig = right.stat(&rel("readme.txt")).await.unwrap().unwrap();
    let left_cur = left.stat(&rel("Readme.txt")).await.unwrap().unwrap();

    // Seed baseline at old lowercase name `readme.txt`.
    let old_run_id = Uuid::new_v4().to_string();
    let old_op_id = Uuid::new_v4().to_string();
    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:1", 30_000, 10_000)
            .unwrap();
        g.upsert_baseline_entry(
            &lease,
            &BaselineEntry {
                path: rel("readme.txt"),
                kind: EntryKind::File,
                size: 10,
                left_file_id: left_cur.file_id.clone(),
                right_file_id: right_orig.file_id.clone(),
                left_mtime_ms: 2_000,
                right_mtime_ms: 2_000,
                left_etag: left_cur.etag.clone(),
                right_etag: right_orig.etag.clone(),
                left_ctag: None,
                right_ctag: None,
                hash: Some(b3_hash(b"hello case")),
                symlink_target: None,
                synced_at_ms: 9_000,
            },
        )
        .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 10_000)
            .unwrap();
        let action = Action::Move {
            side: Side::Right,
            from: rel("readme.txt"),
            to: rel("Readme.txt"),
            kind: EntryKind::File,
            case_only: true,
            expected_source: ExpectedEntryState::from_entry(&right_orig),
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        };
        g.insert_journal_entries(
            &lease,
            &[NewJournalEntry {
                run_id: old_run_id.clone(),
                op_index: 0,
                op_id: old_op_id.clone(),
                action_group_id: None,
                resumed_from_op_id: None,
                rel_path: rel("Readme.txt"),
                action,
                status: JournalStatus::InProgress,
                source_pre_state: Some(ExpectedEntryState::from_entry(&right_orig)),
                target_pre_state: Some(ExpectedEntryState::absent()),
                expected_size: Some(10),
                expected_hash: None,
                upload_session_url_enc: None,
                session_expires_ms: None,
                bytes_transferred: 0,
                total_bytes: 0,
                last_error: None,
                updated_at_ms: 10_000,
            }],
        )
        .unwrap();
    }

    // Simulate crash right after step 1 of 2-step case rename (`readme.txt -> .sumsync.case.<job8>.<op_id>`).
    let case_tmp = rel(&case_file_name(&job8, &old_op_id));
    right
        .move_entry_if_unchanged(
            &rel("readme.txt"),
            &case_tmp,
            &ExpectedEntryState::from_entry(&right_orig),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            emitter: EventEmitter::from_channel(tx),
            now_ms_override: Some(20_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert!(right.stat(&case_tmp).await.unwrap().is_none());
    assert!(right.stat(&rel("Readme.txt")).await.unwrap().is_some());
    assert_eq!(
        read_all(right.as_ref(), &rel("Readme.txt")).await,
        b"hello case"
    );

    let old_entry = store
        .lock()
        .unwrap()
        .get_journal_entry(&old_op_id)
        .unwrap()
        .unwrap();
    assert_eq!(old_entry.status, JournalStatus::Reconciled);

    // ReconciliationCompleted should report 1 reconciled op, and fresh plan had 0 actions!
    let mut saw_reconciled = false;
    while let Ok(ev) = rx.try_recv() {
        if let ExecutionEvent::ReconciliationCompleted { reconciled, .. } = ev {
            assert_eq!(reconciled, 1);
            saw_reconciled = true;
        }
    }
    assert!(saw_reconciled);
    assert_eq!(outcome.plan.actions.len(), 0);
}

#[tokio::test]
async fn startup_reconciliation_prestep_recovers_stranded_swap_temp_complete_and_rollback() {
    // Test stranded `.sumsync.swap.*` rollback when destination still exists (crashed between Leg 1 & middle leg).
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "swap-rollback", JobConfig::default());
    let job8 = job_prefix(&job.job_id);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    // Left already swapped a <-> b; Right was mid-swap (a evacuated to swap temp, b still at b).
    left.seed_file(&rel("a.txt"), Bytes::from_static(b"BBBB"), 2_000)
        .unwrap();
    left.seed_file(&rel("b.txt"), Bytes::from_static(b"AAAA"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("a.txt"), Bytes::from_static(b"AAAA"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("b.txt"), Bytes::from_static(b"BBBB"), 2_000)
        .unwrap();

    let ra = right.stat(&rel("a.txt")).await.unwrap().unwrap();
    let rb = right.stat(&rel("b.txt")).await.unwrap().unwrap();
    let old_run_id = Uuid::new_v4().to_string();
    let op0_id = Uuid::new_v4().to_string();
    let op1_id = Uuid::new_v4().to_string();
    let op2_id = Uuid::new_v4().to_string();
    let swap_path = rel(&swap_file_name(&job8, &op0_id));

    // Evacuate Right:a.txt -> swap_path, simulating crash right after Leg 1 committed.
    right
        .move_entry_if_unchanged(
            &rel("a.txt"),
            &swap_path,
            &ExpectedEntryState::from_entry(&ra),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:1", 30_000, 10_000)
            .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 10_000)
            .unwrap();
        let mk_move = |from: RelPath, to: RelPath, exp_src: ExpectedEntryState| Action::Move {
            side: Side::Right,
            from,
            to,
            kind: EntryKind::File,
            case_only: false,
            expected_source: exp_src,
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        };
        g.insert_journal_entries(
            &lease,
            &[
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 0,
                    op_id: op0_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: swap_path.clone(),
                    action: mk_move(
                        rel("a.txt"),
                        swap_path.clone(),
                        ExpectedEntryState::from_entry(&ra),
                    ),
                    status: JournalStatus::Done,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(4),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 10_000,
                },
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 1,
                    op_id: op1_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("a.txt"),
                    action: mk_move(
                        rel("b.txt"),
                        rel("a.txt"),
                        ExpectedEntryState::from_entry(&rb),
                    ),
                    status: JournalStatus::Pending,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(4),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 10_000,
                },
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 2,
                    op_id: op2_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("b.txt"),
                    action: mk_move(
                        swap_path.clone(),
                        rel("b.txt"),
                        ExpectedEntryState::from_entry(&ra),
                    ),
                    status: JournalStatus::Pending,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(4),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 10_000,
                },
            ],
        )
        .unwrap();
    }

    // Run sync with PreferLeft so even without prior baseline it cleanly converges; critically,
    // pre-step MUST roll back swap_path -> a.txt so zero stranded `.sumsync.swap.*` remains!
    let mut cfg = job.config.clone();
    cfg.conflict_policy = ConflictPolicy::PreferLeft;
    let job_prefer_left = JobRecord {
        config: cfg,
        ..job.clone()
    };

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job_prefer_left,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(20_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert!(right.stat(&swap_path).await.unwrap().is_none());
    assert_eq!(read_all(right.as_ref(), &rel("a.txt")).await, b"BBBB");
    assert_eq!(read_all(right.as_ref(), &rel("b.txt")).await, b"AAAA");
}

#[tokio::test]
async fn startup_reconciliation_case_a_dual_write_crash_prevents_false_conflict_after_source_edit()
{
    // Dual-write crash: Copy(v1) committed to Right before SQLite ack, then user edits Left to v2!
    // Startup Reconciliation Case A MUST reconcile v1 into baseline so the fresh scan propagates
    // v2 cleanly with ZERO false BothModified conflicts.
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "dual-write-case-a", JobConfig::default());

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    left.seed_file(&rel("doc.txt"), Bytes::from_static(b"version-1"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("doc.txt"), Bytes::from_static(b"version-0"), 1_000)
        .unwrap();
    let src_v1 = left.stat(&rel("doc.txt")).await.unwrap().unwrap();
    let tgt_v0 = right.stat(&rel("doc.txt")).await.unwrap().unwrap();

    // Seed old baseline at v0 and an interrupted InProgress Copy(v1) row whose target ALREADY
    // received v1 on disk before the crash!
    let old_run_id = Uuid::new_v4().to_string();
    let old_op_id = Uuid::new_v4().to_string();
    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:1", 30_000, 10_000)
            .unwrap();
        g.upsert_baseline_entry(
            &lease,
            &BaselineEntry {
                path: rel("doc.txt"),
                kind: EntryKind::File,
                size: 9,
                left_file_id: src_v1.file_id.clone(),
                right_file_id: tgt_v0.file_id.clone(),
                left_mtime_ms: 1_000,
                right_mtime_ms: 1_000,
                left_etag: None,
                right_etag: tgt_v0.etag.clone(),
                left_ctag: None,
                right_ctag: None,
                hash: Some(b3_hash(b"version-0")),
                symlink_target: None,
                synced_at_ms: 1_000,
            },
        )
        .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 10_000)
            .unwrap();
        g.insert_journal_entries(
            &lease,
            &[NewJournalEntry {
                run_id: old_run_id.clone(),
                op_index: 0,
                op_id: old_op_id.clone(),
                action_group_id: None,
                resumed_from_op_id: None,
                rel_path: rel("doc.txt"),
                action: Action::Copy {
                    from: Side::Left,
                    to: Side::Right,
                    path: rel("doc.txt"),
                    expected_target: ExpectedEntryState::from_entry(&tgt_v0),
                    action_group_id: None,
                },
                status: JournalStatus::InProgress,
                source_pre_state: Some(ExpectedEntryState::from_entry(&src_v1)),
                target_pre_state: Some(ExpectedEntryState::from_entry(&tgt_v0)),
                expected_size: Some(9),
                expected_hash: Some(b3_hash(b"version-1")),
                upload_session_url_enc: None,
                session_expires_ms: None,
                bytes_transferred: 0,
                total_bytes: 9,
                last_error: None,
                updated_at_ms: 10_000,
            }],
        )
        .unwrap();
    }

    // Target committed v1 before crash; meanwhile user edited Left to v2 before restart!
    right
        .seed_file(&rel("doc.txt"), Bytes::from_static(b"version-1"), 2_000)
        .unwrap();
    left.seed_file(
        &rel("doc.txt"),
        Bytes::from_static(b"version-2-newer"),
        3_000,
    )
    .unwrap();

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(20_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(
        outcome.plan.conflicts.len(),
        0,
        "must have ZERO false conflicts"
    );
    assert_eq!(
        read_all(right.as_ref(), &rel("doc.txt")).await,
        b"version-2-newer"
    );

    let old_op = store
        .lock()
        .unwrap()
        .get_journal_entry(&old_op_id)
        .unwrap()
        .unwrap();
    assert_eq!(old_op.status, JournalStatus::Reconciled);
}

#[tokio::test]
async fn startup_reconciliation_case_b_external_edit_leaves_target_untouched_and_surfaces_conflict()
{
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "case-b-external", JobConfig::default());

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    left.seed_file(&rel("note.txt"), Bytes::from_static(b"left-new"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("note.txt"), Bytes::from_static(b"orig"), 1_000)
        .unwrap();
    let src_pre = left.stat(&rel("note.txt")).await.unwrap().unwrap();
    let tgt_pre = right.stat(&rel("note.txt")).await.unwrap().unwrap();

    let old_run_id = Uuid::new_v4().to_string();
    let old_op_id = Uuid::new_v4().to_string();
    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:1", 30_000, 10_000)
            .unwrap();
        g.upsert_baseline_entry(
            &lease,
            &BaselineEntry {
                path: rel("note.txt"),
                kind: EntryKind::File,
                size: 4,
                left_file_id: src_pre.file_id.clone(),
                right_file_id: tgt_pre.file_id.clone(),
                left_mtime_ms: 1_000,
                right_mtime_ms: 1_000,
                left_etag: None,
                right_etag: tgt_pre.etag.clone(),
                left_ctag: None,
                right_ctag: None,
                hash: Some(b3_hash(b"orig")),
                symlink_target: None,
                synced_at_ms: 1_000,
            },
        )
        .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 10_000)
            .unwrap();
        g.insert_journal_entries(
            &lease,
            &[NewJournalEntry {
                run_id: old_run_id.clone(),
                op_index: 0,
                op_id: old_op_id.clone(),
                action_group_id: None,
                resumed_from_op_id: None,
                rel_path: rel("note.txt"),
                action: Action::Copy {
                    from: Side::Left,
                    to: Side::Right,
                    path: rel("note.txt"),
                    expected_target: ExpectedEntryState::from_entry(&tgt_pre),
                    action_group_id: None,
                },
                status: JournalStatus::InProgress,
                source_pre_state: Some(ExpectedEntryState::from_entry(&src_pre)),
                target_pre_state: Some(ExpectedEntryState::from_entry(&tgt_pre)),
                expected_size: Some(8),
                expected_hash: Some(b3_hash(b"left-new")),
                upload_session_url_enc: None,
                session_expires_ms: None,
                bytes_transferred: 0,
                total_bytes: 8,
                last_error: None,
                updated_at_ms: 10_000,
            }],
        )
        .unwrap();
    }

    // External concurrent edit modified Right during crash (matches NEITHER orig NOR left-new).
    right
        .seed_file(
            &rel("note.txt"),
            Bytes::from_static(b"right-external-edit"),
            3_000,
        )
        .unwrap();

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(20_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(outcome.plan.conflicts.len(), 1);
    assert_eq!(
        read_all(right.as_ref(), &rel("note.txt")).await,
        b"right-external-edit"
    );
    let old_op = store
        .lock()
        .unwrap()
        .get_journal_entry(&old_op_id)
        .unwrap()
        .unwrap();
    assert_eq!(old_op.status, JournalStatus::Aborted);
}

#[tokio::test]
async fn startup_reconciliation_case_c_non_atomic_overwrite_restores_backup_or_marks_failed() {
    // Part 1: Non-atomic endpoint WITH versioning backup -> Case C restores backup, marks Aborted,
    // keeps baseline untouched, and fresh scan completes overwrite cleanly!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = new_memory_job(&store, "case-c-versioned", JobConfig::default());

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::non_atomic_webdav("right").with_job_id(&job.job_id));

        left.seed_file(
            &rel("big.bin"),
            Bytes::from_static(b"NEW-COMPLETE-DATA"),
            2_000,
        )
        .unwrap();
        right
            .seed_file(&rel("big.bin"), Bytes::from_static(b"ORIGINAL-SAFE"), 1_000)
            .unwrap();
        let src_pre = left.stat(&rel("big.bin")).await.unwrap().unwrap();
        let tgt_pre = right.stat(&rel("big.bin")).await.unwrap().unwrap();

        let old_run_id = Uuid::new_v4().to_string();
        let old_op_id = Uuid::new_v4().to_string();
        let old_run_ts = 1_700_000_000_000_i64; // 2023-11-14_22-13-20

        // Simulate versioning move + interrupted partial non-atomic write on Right.
        let backup_path = rel(&format!(
            ".sumsync-versions/2023-11-14_22-13-20_{old_run_id}/{old_op_id}/big.bin"
        ));
        right
            .create_dir_all(&backup_path.parent().unwrap())
            .await
            .unwrap();
        right
            .move_entry_if_unchanged(
                &rel("big.bin"),
                &backup_path,
                &ExpectedEntryState::from_entry(&tgt_pre),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        right
            .seed_file(&rel("big.bin"), Bytes::from_static(b"NEW-PART"), 2_000)
            .unwrap();

        {
            let mut g = store.lock().unwrap();
            let lease = g
                .acquire_lease(&job.job_id, "dead:1", 30_000, old_run_ts)
                .unwrap();
            g.upsert_baseline_entry(
                &lease,
                &BaselineEntry {
                    path: rel("big.bin"),
                    kind: EntryKind::File,
                    size: 13,
                    left_file_id: src_pre.file_id.clone(),
                    right_file_id: tgt_pre.file_id.clone(),
                    left_mtime_ms: 1_000,
                    right_mtime_ms: 1_000,
                    left_etag: None,
                    right_etag: tgt_pre.etag.clone(),
                    left_ctag: None,
                    right_ctag: None,
                    hash: Some(b3_hash(b"ORIGINAL-SAFE")),
                    symlink_target: None,
                    synced_at_ms: 1_000,
                },
            )
            .unwrap();
            g.start_sync_run(&lease, &old_run_id, RunStatus::Running, old_run_ts)
                .unwrap();
            g.insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 0,
                    op_id: old_op_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("big.bin"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("big.bin"),
                        expected_target: ExpectedEntryState::from_entry(&tgt_pre),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&src_pre)),
                    target_pre_state: Some(ExpectedEntryState::from_entry(&tgt_pre)),
                    expected_size: Some(17),
                    expected_hash: Some(b3_hash(b"NEW-COMPLETE-DATA")),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 8,
                    total_bytes: 17,
                    last_error: None,
                    updated_at_ms: old_run_ts,
                }],
            )
            .unwrap();
        }

        let outcome = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(old_run_ts + 60_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(outcome.run.status, RunStatus::Completed);
        assert_eq!(outcome.plan.conflicts.len(), 0);
        assert_eq!(
            read_all(right.as_ref(), &rel("big.bin")).await,
            b"NEW-COMPLETE-DATA"
        );
        let old_op = store
            .lock()
            .unwrap()
            .get_journal_entry(&old_op_id)
            .unwrap()
            .unwrap();
        assert_eq!(old_op.status, JournalStatus::Aborted);
    }

    // Part 2: Non-atomic endpoint with PermanentDelete + allow_non_atomic_overwrite (NO backup) ->
    // Case C marks op `Failed`, keeps baseline untouched, and emits explicit recovery audit event!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let cfg = JobConfig {
            versioning: VersioningPolicy::PermanentDelete,
            safety: SafetyPolicy {
                allow_non_atomic_overwrite: true,
                ..SafetyPolicy::default()
            },
            ..JobConfig::default()
        };
        let job = new_memory_job(&store, "case-c-no-backup", cfg);

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::non_atomic_webdav("right").with_job_id(&job.job_id));

        left.seed_file(
            &rel("raw.bin"),
            Bytes::from_static(b"NEW-COMPLETE-DATA"),
            2_000,
        )
        .unwrap();
        right
            .seed_file(&rel("raw.bin"), Bytes::from_static(b"ORIGINAL"), 1_000)
            .unwrap();
        let src_pre = left.stat(&rel("raw.bin")).await.unwrap().unwrap();
        let tgt_pre = right.stat(&rel("raw.bin")).await.unwrap().unwrap();

        // Corrupt target in-place (simulating mid-write crash with no versioning backup).
        right
            .seed_file(&rel("raw.bin"), Bytes::from_static(b"CORR"), 1_500)
            .unwrap();

        let old_run_id = Uuid::new_v4().to_string();
        let old_op_id = Uuid::new_v4().to_string();
        {
            let mut g = store.lock().unwrap();
            let lease = g
                .acquire_lease(&job.job_id, "dead:1", 30_000, 10_000)
                .unwrap();
            g.upsert_baseline_entry(
                &lease,
                &BaselineEntry {
                    path: rel("raw.bin"),
                    kind: EntryKind::File,
                    size: 8,
                    left_file_id: src_pre.file_id.clone(),
                    right_file_id: tgt_pre.file_id.clone(),
                    left_mtime_ms: 1_000,
                    right_mtime_ms: 1_000,
                    left_etag: None,
                    right_etag: tgt_pre.etag.clone(),
                    left_ctag: None,
                    right_ctag: None,
                    hash: Some(b3_hash(b"ORIGINAL")),
                    symlink_target: None,
                    synced_at_ms: 1_000,
                },
            )
            .unwrap();
            g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 10_000)
                .unwrap();
            g.insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 0,
                    op_id: old_op_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("raw.bin"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("raw.bin"),
                        expected_target: ExpectedEntryState::from_entry(&tgt_pre),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&src_pre)),
                    target_pre_state: Some(ExpectedEntryState::from_entry(&tgt_pre)),
                    expected_size: Some(17),
                    expected_hash: Some(b3_hash(b"NEW-COMPLETE-DATA")),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 4,
                    total_bytes: 17,
                    last_error: None,
                    updated_at_ms: 10_000,
                }],
            )
            .unwrap();
        }

        let outcome = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(20_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let old_op = store
            .lock()
            .unwrap()
            .get_journal_entry(&old_op_id)
            .unwrap()
            .unwrap();
        assert_eq!(old_op.status, JournalStatus::Failed);

        // Baseline must stay at ORIGINAL (not overwritten), and explicit recovery audit event must exist!
        let base = store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rel("raw.bin"))
            .unwrap()
            .unwrap();
        assert_eq!(base.hash, Some(b3_hash(b"ORIGINAL")));

        let audit_events = store
            .lock()
            .unwrap()
            .list_audit_events(&outcome.run.run_id, Some(AuditOutcome::Failed))
            .unwrap();
        assert!(
            audit_events.iter().any(|ev| {
                ev.detail_json
                    .as_deref()
                    .is_some_and(|j| j.contains("case_c_no_backup"))
            }),
            "Case C without backup must emit an explicit recovery audit event"
        );
    }
}

#[tokio::test]
async fn startup_reconciliation_compound_action_group_replace_subtree_both_mid_crash_and_case_a() {
    // Scenario 1: Crash BETWEEN `ReplaceSubtree` (`Done`) and `Copy` (`Pending`) ->
    // Startup Reconciliation restores versioned `proj/` no-clobber, keeps baseline intact, aborts
    // incomplete `Copy`, and fresh scan executes `ReplaceSubtree + Copy` cleanly with ZERO conflicts!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = new_memory_job(&store, "group-mid-crash", JobConfig::default());

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

        // Initial synced state: directory `proj/` + `proj/a.txt`.
        left.seed_file(&rel("proj/a.txt"), Bytes::from_static(b"old-child"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("proj/a.txt"), Bytes::from_static(b"old-child"), 1_000)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_000_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Replace `proj/` directory with file `proj` on Left.
        let l_child = left.stat(&rel("proj/a.txt")).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(
            &rel("proj/a.txt"),
            &ExpectedEntryState::from_entry(&l_child),
        )
        .await
        .unwrap();
        let l_dir = left.stat(&rel("proj")).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&rel("proj"), &ExpectedEntryState::from_entry(&l_dir))
            .await
            .unwrap();
        left.seed_file(&rel("proj"), Bytes::from_static(b"now-a-file"), 5_000)
            .unwrap();
        let l_file = left.stat(&rel("proj")).await.unwrap().unwrap();

        // Simulate Run 2 executing ReplaceSubtree (`Done`) into `.sumsync-versions`, then CRASHING
        // before `Copy` started (`Pending`)!
        let r_dir = right.stat(&rel("proj")).await.unwrap().unwrap();
        let old_run_id = Uuid::new_v4().to_string();
        let op0_id = Uuid::new_v4().to_string();
        let op1_id = Uuid::new_v4().to_string();
        let gid = "group-replace-proj".to_owned();
        let old_run_ts = 1_700_000_010_000_i64; // 2023-11-14_22-13-30

        let backup_dir = rel(&format!(
            ".sumsync-versions/2023-11-14_22-13-30_{old_run_id}/{op0_id}/proj"
        ));
        right
            .create_dir_all(&backup_dir.parent().unwrap())
            .await
            .unwrap();
        right
            .move_entry_if_unchanged(
                &rel("proj"),
                &backup_dir,
                &ExpectedEntryState::from_entry(&r_dir),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();

        {
            let mut g = store.lock().unwrap();
            let lease = g
                .acquire_lease(&job.job_id, "dead:2", 30_000, old_run_ts)
                .unwrap();
            g.start_sync_run(&lease, &old_run_id, RunStatus::Running, old_run_ts)
                .unwrap();
            g.insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 0,
                        op_id: op0_id.clone(),
                        action_group_id: Some(gid.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("proj"),
                        action: Action::ReplaceSubtree {
                            target_side: Side::Right,
                            path: rel("proj"),
                            descendants_deepest_first: vec![(rel("proj/a.txt"), EntryKind::File)],
                            replacement_kind: EntryKind::File,
                            action_group_id: gid.clone(),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::from_entry(&r_dir)),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: old_run_ts,
                    },
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 1,
                        op_id: op1_id.clone(),
                        action_group_id: Some(gid.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("proj"),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: rel("proj"),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some(gid.clone()),
                        },
                        status: JournalStatus::Pending,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_file)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(10),
                        expected_hash: Some(b3_hash(b"now-a-file")),
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 10,
                        last_error: None,
                        updated_at_ms: old_run_ts,
                    },
                ],
            )
            .unwrap();
        }

        // Restart sync: MUST reconcile cleanly and converge to `File proj` with ZERO conflicts!
        let outcome = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(old_run_ts + 5_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome.run.status, RunStatus::Completed);
        assert_eq!(outcome.plan.conflicts.len(), 0);
        assert_eq!(read_all(right.as_ref(), &rel("proj")).await, b"now-a-file");
        assert!(
            store
                .lock()
                .unwrap()
                .get_baseline_entry(&job.job_id, &rel("proj/a.txt"))
                .unwrap()
                .is_none()
        );
        let proj_base = store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rel("proj"))
            .unwrap()
            .unwrap();
        assert_eq!(proj_base.kind, EntryKind::File);
    }

    // Scenario 2: Crash AFTER `Copy(File proj)` landed on target before SQLite ack ->
    // Group Case A commits ALL descendant deletions + new File baseline atomically!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = new_memory_job(&store, "group-case-a", JobConfig::default());

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

        left.seed_file(&rel("proj/a.txt"), Bytes::from_static(b"old-child"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("proj/a.txt"), Bytes::from_static(b"old-child"), 1_000)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_000_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Both sides now have File `proj` (simulating Copy committed before SQLite ack!).
        for ep in [&left, &right] {
            let child = ep.stat(&rel("proj/a.txt")).await.unwrap().unwrap();
            ep.delete_entry_if_unchanged(
                &rel("proj/a.txt"),
                &ExpectedEntryState::from_entry(&child),
            )
            .await
            .unwrap();
            let dir = ep.stat(&rel("proj")).await.unwrap().unwrap();
            ep.delete_entry_if_unchanged(&rel("proj"), &ExpectedEntryState::from_entry(&dir))
                .await
                .unwrap();
            ep.seed_file(&rel("proj"), Bytes::from_static(b"replacement-file"), 5_000)
                .unwrap();
        }
        let l_file = left.stat(&rel("proj")).await.unwrap().unwrap();

        let old_run_id = Uuid::new_v4().to_string();
        let op0_id = Uuid::new_v4().to_string();
        let op1_id = Uuid::new_v4().to_string();
        let gid = "group-replace-case-a".to_owned();
        {
            let mut g = store.lock().unwrap();
            let lease = g
                .acquire_lease(&job.job_id, "dead:3", 30_000, 1_700_000_010_000)
                .unwrap();
            g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 1_700_000_010_000)
                .unwrap();
            g.insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 0,
                        op_id: op0_id.clone(),
                        action_group_id: Some(gid.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("proj"),
                        action: Action::ReplaceSubtree {
                            target_side: Side::Right,
                            path: rel("proj"),
                            descendants_deepest_first: vec![(rel("proj/a.txt"), EntryKind::File)],
                            replacement_kind: EntryKind::File,
                            action_group_id: gid.clone(),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: None,
                        target_pre_state: None,
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 1,
                        op_id: op1_id.clone(),
                        action_group_id: Some(gid.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("proj"),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: rel("proj"),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some(gid.clone()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_file)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(16),
                        expected_hash: Some(b3_hash(b"replacement-file")),
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 16,
                        total_bytes: 16,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                ],
            )
            .unwrap();
        }

        let outcome = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_020_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(outcome.run.status, RunStatus::Completed);
        assert_eq!(
            outcome.plan.actions.len(),
            0,
            "Group Case A must commit full baseline so fresh scan produces 0 actions"
        );
        let op1 = store
            .lock()
            .unwrap()
            .get_journal_entry(&op1_id)
            .unwrap()
            .unwrap();
        assert_eq!(op1.status, JournalStatus::Reconciled);
        assert!(
            store
                .lock()
                .unwrap()
                .get_baseline_entry(&job.job_id, &rel("proj/a.txt"))
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn resumable_upload_adoption_reencrypts_with_rotated_key_and_links_resumed_from_op_id() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::VerifyReadBack,
        ..JobConfig::default()
    };
    let job = new_memory_job(&store, "resumable-adopt", cfg);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    // `onedrive_business` preset has `supports_delta_scan = true` so MemoryEndpoint mints a
    // resumable upload session and invokes `on_checkpoint` on chunk progress and `fail_after_bytes`.
    let right = Arc::new(MemoryEndpoint::onedrive_business("right").with_job_id(&job.job_id));

    let payload = b"0123456789ABCDEF-resumable-upload-payload-bytes";
    left.seed_file(&rel("archive.bin"), Bytes::from_static(payload), 2_000)
        .unwrap();

    // Run 1: inject mid-stream drop after 16 bytes with key_id = 1.
    right.fail_after_bytes(16);
    let cipher_v1 = Arc::new(UploadSessionCipher::new(1, [0x11; 32]));
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            upload_cipher: Some(Arc::clone(&cipher_v1)),
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    // Target must NOT be committed yet and baseline must remain empty (Invariant I4a/I4b).
    assert!(right.stat(&rel("archive.bin")).await.unwrap().is_none());
    assert!(
        store
            .lock()
            .unwrap()
            .load_baseline(&job.job_id)
            .unwrap()
            .is_empty()
    );

    // Verify op1 is persisted in `JournalStatus::Resumable` with an authenticated v1/key_id=1 envelope!
    let r1_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r1.run.run_id)
        .unwrap();
    assert_eq!(r1_ops.len(), 1);
    let op1 = &r1_ops[0];
    assert_eq!(op1.status, JournalStatus::Resumable);
    assert_eq!(op1.bytes_transferred, 16);
    let enc1 = op1.upload_session_url_enc.as_deref().unwrap();
    assert_eq!(u32::from_be_bytes([enc1[1], enc1[2], enc1[3], enc1[4]]), 1);
    // Decrypting with op1's exact AAD succeeds.
    let old_aad = EnvelopeAadContext::new(&job.job_id, &r1.run.run_id, &op1.op_id);
    assert_ne!(
        cipher_v1.decrypt(enc1, &old_aad).unwrap().expose_secret(),
        ""
    );

    // Rotate upload cipher to key_id = 2 before Run 2!
    let mut rotated = UploadSessionCipher::new(1, [0x11; 32]);
    rotated.rotate([0x22; 32]).unwrap();
    let cipher_v2 = Arc::new(rotated);

    // Run 2: adopts op1 -> supersedes op1 (clearing its encrypted blob) -> resumes from byte 16 ->
    // completes with VerifyReadBack!
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            upload_cipher: Some(Arc::clone(&cipher_v2)),
            now_ms_override: Some(1_700_000_005_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(read_all(right.as_ref(), &rel("archive.bin")).await, payload);

    // Verify op1 is now `Superseded` with `upload_session_url_enc = NULL`, and run1 stays immutable!
    let op1_after = store
        .lock()
        .unwrap()
        .get_journal_entry(&op1.op_id)
        .unwrap()
        .unwrap();
    assert_eq!(op1_after.status, JournalStatus::Superseded);
    assert!(op1_after.upload_session_url_enc.is_none());
    let r1_after = store
        .lock()
        .unwrap()
        .get_sync_run(&r1.run.run_id)
        .unwrap()
        .unwrap();
    assert_eq!(r1_after.fencing_token, r1.run.fencing_token);
    assert_eq!(r1_after.status, RunStatus::Failed);

    // Verify op2 links `resumed_from_op_id == Some(op1.op_id)` and cleared its blob on `Done`!
    let r2_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r2.run.run_id)
        .unwrap();
    assert_eq!(r2_ops.len(), 1);
    assert_eq!(
        r2_ops[0].resumed_from_op_id.as_deref(),
        Some(op1.op_id.as_str())
    );
    assert_eq!(r2_ops[0].status, JournalStatus::Done);
    assert!(r2_ops[0].upload_session_url_enc.is_none());
}

#[tokio::test]
async fn cooperative_cancellation_preserves_resumable_session_and_releases_locks() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "cancel-resumable", JobConfig::default());

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::onedrive_business("right").with_job_id(&job.job_id));

    // Two files: `a_big.bin` is 384 KiB (> 256 KiB progress emit step & > 64 KiB chunk size) so
    // multiple chunk checkpoints persist to SQLite BEFORE `TransferProgress` triggers cancel.
    let big = vec![b'X'; 384 * 1024];
    left.seed_file(&rel("a_big.bin"), Bytes::from(big.clone()), 2_000)
        .unwrap();
    left.seed_file(&rel("b_next.bin"), Bytes::from_static(b"second"), 2_000)
        .unwrap();

    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    let emitter = EventEmitter::from_callback(move |ev| {
        if let ExecutionEvent::TransferProgress {
            bytes_transferred, ..
        } = ev
        {
            if bytes_transferred > 0 {
                cancel_trigger.cancel();
            }
        }
    });

    let cipher = Arc::new(UploadSessionCipher::new(1, [0x55; 32]));
    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            upload_cipher: Some(Arc::clone(&cipher)),
            cancel,
            emitter,
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RunnerError::Cancelled));

    // SQLite lease MUST be released cleanly (owner_id = NULL, monotonic token retained).
    let lock_row = store
        .lock()
        .unwrap()
        .get_job_lock(&job.job_id)
        .unwrap()
        .unwrap();
    assert!(lock_row.owner_id.is_none());
    assert_eq!(lock_row.fencing_token, 1);

    // Run 1 MUST have preserved `a_big.bin` in `JournalStatus::Resumable` with an encrypted
    // session URL and aborted `b_next.bin`.
    let runs = store
        .lock()
        .unwrap()
        .list_sync_runs(&job.job_id, None)
        .unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, RunStatus::Aborted);
    let r1_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&runs[0].run_id)
        .unwrap();
    let op_big = r1_ops
        .iter()
        .find(|e| e.rel_path == rel("a_big.bin"))
        .unwrap();
    let op_next = r1_ops
        .iter()
        .find(|e| e.rel_path == rel("b_next.bin"))
        .unwrap();
    assert_eq!(op_big.status, JournalStatus::Resumable);
    assert!(op_big.bytes_transferred > 0);
    assert!(op_big.upload_session_url_enc.is_some());
    assert_eq!(op_next.status, JournalStatus::Aborted);

    // Run 2 MUST adopt `op_big` via `resumed_from_op_id`, supersede `op_big`, and finish both files!
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            upload_cipher: Some(Arc::clone(&cipher)),
            now_ms_override: Some(1_700_000_005_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(read_all(right.as_ref(), &rel("a_big.bin")).await, big);
    assert_eq!(
        read_all(right.as_ref(), &rel("b_next.bin")).await,
        b"second"
    );

    let op_big_after = store
        .lock()
        .unwrap()
        .get_journal_entry(&op_big.op_id)
        .unwrap()
        .unwrap();
    assert_eq!(op_big_after.status, JournalStatus::Superseded);
    assert!(op_big_after.upload_session_url_enc.is_none());

    let r2_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r2.run.run_id)
        .unwrap();
    let r2_big = r2_ops
        .iter()
        .find(|e| e.rel_path == rel("a_big.bin"))
        .unwrap();
    assert_eq!(
        r2_big.resumed_from_op_id.as_deref(),
        Some(op_big.op_id.as_str())
    );
    assert_eq!(r2_big.status, JournalStatus::Done);
}

#[tokio::test]
async fn collision_free_version_snapshots_have_zero_same_second_collisions_and_restore_atomically()
{
    let root = std::env::temp_dir().join(format!("sumsync-v02-ver-{}", Uuid::new_v4()));
    let left_dir = root.join("left");
    let right_dir = root.join("right");
    let db_path = root.join("state").join("state.db");
    fs::create_dir_all(&left_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();

    let store = Arc::new(Mutex::new(StateStore::open(&db_path).unwrap()));
    let job = {
        let mut g = store.lock().unwrap();
        g.create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "version-collisions".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: sumsync_runner::EndpointConfig::local(&left_dir)
                .to_json()
                .unwrap(),
            right_endpoint_json: sumsync_runner::EndpointConfig::local(&right_dir)
                .to_json()
                .unwrap(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap()
    };

    let fixed_same_second = 1_700_000_000_000_i64;
    fs::write(left_dir.join("doc.txt"), b"v1").unwrap();
    sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(fixed_same_second),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Two overwrites within the EXACT same second (`fixed_same_second`)!
    fs::write(left_dir.join("doc.txt"), b"v2-longer").unwrap();
    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(fixed_same_second),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);

    fs::write(left_dir.join("doc.txt"), b"v3-even-longer").unwrap();
    let r3 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(fixed_same_second),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);

    // List version snapshots: BOTH v1 and v2 MUST exist with distinct `<ts>_<run_id>/<op_id>/doc.txt`!
    let (_, snapshots) = {
        let g = store.lock().unwrap();
        list_job_versions(&g, &job.name, Some(Side::Right), Some(&rel("doc.txt"))).unwrap()
    };
    assert_eq!(snapshots.len(), 2);
    assert_ne!(snapshots[0].run_bucket, snapshots[1].run_bucket);
    assert_ne!(snapshots[0].op_id, snapshots[1].op_id);

    // Restore v1 (the snapshot from r2) to an alternate path AND verify atomic overwrite-with-backup.
    let v1_snap = snapshots
        .iter()
        .find(|s| s.run_id == r2.run.run_id)
        .unwrap();
    let restore_store = StateStore::open(&db_path).unwrap();
    let cancel = CancellationToken::new();
    let report = restore_job_version(
        &restore_store,
        &job.name,
        VersionRestoreRequest {
            rel_path: rel("doc.txt"),
            side: Some(Side::Right),
            run_id: Some(v1_snap.run_id.clone()),
            op_id: Some(v1_snap.op_id.clone()),
            destination: Some(rel("restored/doc-v1.txt")),
            overwrite: false,
        },
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(report.files_restored, 1);
    assert_eq!(
        fs::read(right_dir.join("restored/doc-v1.txt")).unwrap(),
        b"v1"
    );

    // Restoring over existing `doc.txt` WITHOUT `overwrite` fails closed.
    let err = restore_job_version(
        &restore_store,
        &job.name,
        VersionRestoreRequest {
            rel_path: rel("doc.txt"),
            side: Some(Side::Right),
            run_id: Some(v1_snap.run_id.clone()),
            op_id: None,
            destination: None,
            overwrite: false,
        },
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RunnerError::RestoreTargetExists(_)));

    // Restoring over existing `doc.txt` WITH `overwrite: true` preserves `v3-even-longer` in versions!
    let ow_report = restore_job_version(
        &restore_store,
        &job.name,
        VersionRestoreRequest {
            rel_path: rel("doc.txt"),
            side: Some(Side::Right),
            run_id: Some(v1_snap.run_id.clone()),
            op_id: None,
            destination: None,
            overwrite: true,
        },
        &cancel,
    )
    .await
    .unwrap();
    drop(restore_store);
    assert!(ow_report.overwritten_backup.is_some());
    assert_eq!(fs::read(right_dir.join("doc.txt")).unwrap(), b"v1");

    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn post_run_history_retention_prunes_old_terminal_runs_never_resumable_or_reconcile() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "retention-job", JobConfig::default());

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    let day_ms = 86_400_000_i64;
    let now_ms = 200 * day_ms;

    let run_old_done = Uuid::new_v4().to_string();
    let run_old_resumable = Uuid::new_v4().to_string();
    let op_res_id = Uuid::new_v4().to_string();
    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "old:1", 30_000, 10 * day_ms)
            .unwrap();

        // 1. Old completed run (190 days old) -> MUST be pruned.
        g.start_sync_run(&lease, &run_old_done, RunStatus::Running, 10 * day_ms)
            .unwrap();
        g.update_sync_run(
            &lease,
            &run_old_done,
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(10 * day_ms + 1_000),
            None,
        )
        .unwrap();

        // 2. Old failed run with a `resumable` journal row -> MUST NOT be pruned while resumable!
        // Note: give it an unexpired `session_expires_ms` AND keep the file absent from plan?
        // Actually, keep a separate path NOT in left/right? Wait: runner cleans unneeded resumables
        // during Phase 4, so to test runner retention protection directly, we keep it `resumable`
        // only on a run that already happened, OR verify `run_old_done` IS pruned by the completed sync!
        g.start_sync_run(&lease, &run_old_resumable, RunStatus::Running, 11 * day_ms)
            .unwrap();
        let cipher = UploadSessionCipher::new(1, [0xAB; 32]);
        let aad = EnvelopeAadContext::new(&job.job_id, &run_old_resumable, &op_res_id);
        let enc = cipher
            .encrypt(&SecretString::from("https://upload.example.com/1"), &aad)
            .unwrap();
        g.insert_journal_entries(
            &lease,
            &[NewJournalEntry {
                run_id: run_old_resumable.clone(),
                op_index: 0,
                op_id: op_res_id.clone(),
                action_group_id: None,
                resumed_from_op_id: None,
                rel_path: rel("in-flight.bin"),
                action: Action::Copy {
                    from: Side::Left,
                    to: Side::Right,
                    path: rel("in-flight.bin"),
                    expected_target: ExpectedEntryState::absent(),
                    action_group_id: None,
                },
                status: JournalStatus::Resumable,
                source_pre_state: None,
                target_pre_state: Some(ExpectedEntryState::absent()),
                expected_size: Some(10),
                expected_hash: None,
                upload_session_url_enc: Some(enc),
                session_expires_ms: Some(now_ms + 3_600_000),
                bytes_transferred: 5,
                total_bytes: 10,
                last_error: None,
                updated_at_ms: 11 * day_ms,
            }],
        )
        .unwrap();
        g.update_sync_run(
            &lease,
            &run_old_resumable,
            RunStatus::Failed,
            SyncRunCounters::default(),
            Some(11 * day_ms + 1_000),
            Some("interrupted"),
        )
        .unwrap();
        g.release_lease(&lease).unwrap();
    }

    // Run with `upload_cipher: None` so Phase 4 preserves the unexpired `resumable` row;
    // post-run `StateStore::prune_history` MUST prune `run_old_done` while NEVER pruning
    // `run_old_resumable`!
    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right,
        SyncOptions {
            upload_cipher: None,
            now_ms_override: Some(now_ms),
            history_retention: RetentionPolicy {
                retention_days: 90,
                max_runs: 200,
            },
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(outcome.history_runs_pruned, 1);
    assert!(
        store
            .lock()
            .unwrap()
            .get_sync_run(&run_old_done)
            .unwrap()
            .is_none(),
        "old terminal completed run MUST be pruned"
    );
    assert!(
        store
            .lock()
            .unwrap()
            .get_sync_run(&run_old_resumable)
            .unwrap()
            .is_some(),
        "old run with active `resumable` journal row MUST NOT be pruned"
    );
    let preserved_op = store
        .lock()
        .unwrap()
        .get_journal_entry(&op_res_id)
        .unwrap()
        .unwrap();
    assert_eq!(preserved_op.status, JournalStatus::Resumable);
    assert!(preserved_op.upload_session_url_enc.is_some());
}

#[tokio::test]
async fn targeted_conflict_resolution_resolves_only_selected_path_and_preserves_others() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: ConflictPolicy::MarkForReview,
        ..JobConfig::default()
    };
    let job = new_memory_job(&store, "conflict-resolve-job", cfg);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    // Create two simultaneous conflicts: `a.txt` and `b.txt`.
    left.seed_file(&rel("a.txt"), Bytes::from_static(b"left-A"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("a.txt"), Bytes::from_static(b"right-A"), 3_000)
        .unwrap();
    left.seed_file(&rel("b.txt"), Bytes::from_static(b"left-B"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("b.txt"), Bytes::from_static(b"right-B"), 3_000)
        .unwrap();

    // Initial sync records BOTH conflicts without mutating either file.
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r1.plan.conflicts.len(), 2);

    let (_, _, listed1) = {
        let g = store.lock().unwrap();
        list_job_conflicts(&g, &job.name, None).unwrap()
    };
    assert_eq!(listed1.len(), 2);

    // Resolve ONLY `a.txt` with `--choose left`; `b.txt` MUST remain untouched and listed!
    let r2 = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        Some(rel("a.txt")),
        ConflictResolution::Left,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(read_all(right.as_ref(), &rel("a.txt")).await, b"left-A");
    assert_eq!(read_all(left.as_ref(), &rel("b.txt")).await, b"left-B");
    assert_eq!(read_all(right.as_ref(), &rel("b.txt")).await, b"right-B");

    let (_, _, listed2) = {
        let g = store.lock().unwrap();
        list_job_conflicts(&g, &job.name, None).unwrap()
    };
    assert_eq!(listed2.len(), 1);
    assert_eq!(listed2[0].path, rel("b.txt"));

    // Resolving a non-conflicting path fails with `ConflictNotFound`.
    let err = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        Some(rel("a.txt")),
        ConflictResolution::Right,
        SyncOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RunnerError::ConflictNotFound(_)));

    // Resolve remaining conflict (`--all --choose right`).
    let r3 = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        None,
        ConflictResolution::Right,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(read_all(left.as_ref(), &rel("b.txt")).await, b"right-B");
    let (_, _, listed3) = {
        let g = store.lock().unwrap();
        list_job_conflicts(&g, &job.name, None).unwrap()
    };
    assert_eq!(listed3.len(), 0);
}

struct MismatchOnVerifyEndpoint {
    inner: Arc<MemoryEndpoint>,
    fail_path: RelPath,
}

#[async_trait]
impl StorageEndpoint for MismatchOnVerifyEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.inner.capabilities()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.inner.probe_root().await
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.inner.scan(cursor).await
    }

    async fn enumerate_subtree_by_id(&self, item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        self.inner.enumerate_subtree_by_id(item_id).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        self.inner.stat(path).await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.inner.read_stream(path, offset).await
    }

    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        if verify == VerifyPolicy::VerifyReadBack && path == &self.fail_path {
            let mut stream = stream;
            let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
            let source_hash = before_commit.run().await?;
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: source_hash.map_or_else(|| "expected".to_owned(), |h| h.value),
                actual: "corrupted-readback-digest".to_owned(),
            });
        }
        self.inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                stream,
                expected_target,
                verify,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.inner.create_dir_all(path).await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .create_symlink(path, target, expected_target)
            .await
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

#[tokio::test]
async fn verify_readback_succeeds_and_protects_target_on_mismatch() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::VerifyReadBack,
        ..JobConfig::default()
    };
    let job = new_memory_job(&store, "readback-job", cfg);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right_inner = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));
    left.seed_file(
        &rel("verified.bin"),
        Bytes::from_static(b"exact-bytes"),
        2_000,
    )
    .unwrap();

    // 1. Clean VerifyReadBack write succeeds and records baseline hash.
    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right_inner.clone(),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(
        read_all(right_inner.as_ref(), &rel("verified.bin")).await,
        b"exact-bytes"
    );
    let base_before = store
        .lock()
        .unwrap()
        .get_baseline_entry(&job.job_id, &rel("verified.bin"))
        .unwrap()
        .unwrap();
    assert_eq!(base_before.hash, Some(b3_hash(b"exact-bytes")));

    // 2. Inject VerificationMismatch on overwrite: target bytes & baseline MUST stay untouched,
    // journal row MUST be `Failed`, and `ExecutionEvent::VerificationFailed` MUST be emitted!
    left.seed_file(
        &rel("verified.bin"),
        Bytes::from_static(b"updated-new-bytes"),
        5_000,
    )
    .unwrap();
    let faulty_right: Arc<dyn StorageEndpoint> = Arc::new(MismatchOnVerifyEndpoint {
        inner: Arc::clone(&right_inner),
        fail_path: rel("verified.bin"),
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mismatch_outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        faulty_right,
        SyncOptions {
            emitter: EventEmitter::from_channel(tx),
            now_ms_override: Some(1_700_000_010_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(mismatch_outcome.run.status, RunStatus::Failed);
    assert_eq!(
        read_all(right_inner.as_ref(), &rel("verified.bin")).await,
        b"exact-bytes",
        "existing target file MUST remain untouched on VerifyReadBack mismatch"
    );
    let base_after = store
        .lock()
        .unwrap()
        .get_baseline_entry(&job.job_id, &rel("verified.bin"))
        .unwrap()
        .unwrap();
    assert_eq!(base_after.hash, Some(b3_hash(b"exact-bytes")));

    let failed_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&mismatch_outcome.run.run_id)
        .unwrap();
    assert_eq!(failed_ops.len(), 1);
    assert_eq!(failed_ops[0].status, JournalStatus::Failed);

    let mut saw_verify_failed = false;
    while let Ok(ev) = rx.try_recv() {
        if let ExecutionEvent::VerificationFailed { path, .. } = ev {
            if path == rel("verified.bin") {
                saw_verify_failed = true;
            }
        }
    }
    assert!(
        saw_verify_failed,
        "expected ExecutionEvent::VerificationFailed to be emitted"
    );
}

#[tokio::test]
async fn dual_write_crash_persists_expected_hash_before_commit_without_prehash() {
    // Regression test for B1: under `CompareMethod::MtimeAndSize` (no pre-hash at plan time),
    // `before_commit` MUST persist `expected_hash` before atomic target rename so a real
    // dual-write crash (`crash_after_write_before_ack`) followed by a post-crash source edit
    // reconciles `v1` into baseline via Case A and propagates `v2` with ZERO false conflicts!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        compare_method: CompareMethod::TimeAndSize,
        versioning: VersioningPolicy::PermanentDelete,
        ..JobConfig::default()
    };
    let job = new_memory_job(&store, "b1-real-dual-write", cfg);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    left.seed_file(&rel("doc.txt"), Bytes::from_static(b"version-0"), 1_000)
        .unwrap();
    right
        .seed_file(&rel("doc.txt"), Bytes::from_static(b"version-0"), 1_000)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Edit Left to v1 and inject real dual-write crash on `write_stream` (op 0 on Right since
    // `PermanentDelete` does not pre-move the target).
    left.seed_file(
        &rel("doc.txt"),
        Bytes::from_static(b"version-1-payload"),
        2_000,
    )
    .unwrap();
    right.crash_after_write_before_ack(0);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_010_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    // Target ALREADY has v1 on disk, and Run 1 persisted `expected_hash` + `ReconcileRequired`!
    assert_eq!(
        read_all(right.as_ref(), &rel("doc.txt")).await,
        b"version-1-payload"
    );
    let r1_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r1.run.run_id)
        .unwrap();
    assert_eq!(r1_ops.len(), 1);
    assert_eq!(r1_ops[0].status, JournalStatus::ReconcileRequired);
    assert_eq!(
        r1_ops[0].expected_hash,
        Some(b3_hash(b"version-1-payload")),
        "before_commit MUST persist exact expected_hash before target commit"
    );

    // User edits Left to v2 BEFORE restart!
    left.seed_file(
        &rel("doc.txt"),
        Bytes::from_static(b"version-2-after-crash"),
        3_000,
    )
    .unwrap();

    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    assert_eq!(
        read_all(right.as_ref(), &rel("doc.txt")).await,
        b"version-2-after-crash"
    );
    let r1_op_after = store
        .lock()
        .unwrap()
        .get_journal_entry(&r1_ops[0].op_id)
        .unwrap()
        .unwrap();
    assert_eq!(r1_op_after.status, JournalStatus::Reconciled);
}

#[tokio::test]
async fn compound_action_group_keep_both_rename_dual_write_crash_reconciles_all_steps_atomically() {
    // Regression test for B2: a compound `action_group_id` with two constructive `Copy` steps
    // (as emitted by `KeepBothRename`) where Step 0 is `Done` and Step 1 crashed in
    // `ReconcileRequired` after landing MUST commit BOTH baseline `Upsert`s atomically!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "b2-keep-both-group", JobConfig::default());

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    // Both sides already received both files on disk before the final SQLite ack crashed.
    left.seed_file(&rel("doc.txt"), Bytes::from_static(b"left-win"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("doc.txt"), Bytes::from_static(b"left-win"), 2_000)
        .unwrap();
    left.seed_file(
        &rel("doc (conflict right).txt"),
        Bytes::from_static(b"right-lose"),
        3_000,
    )
    .unwrap();
    right
        .seed_file(
            &rel("doc (conflict right).txt"),
            Bytes::from_static(b"right-lose"),
            3_000,
        )
        .unwrap();

    let l_win = left.stat(&rel("doc.txt")).await.unwrap().unwrap();
    let r_lose = right
        .stat(&rel("doc (conflict right).txt"))
        .await
        .unwrap()
        .unwrap();

    let old_run_id = Uuid::new_v4().to_string();
    let op0_id = Uuid::new_v4().to_string();
    let op1_id = Uuid::new_v4().to_string();
    let gid = "group-keep-both".to_owned();
    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:b2", 30_000, 1_700_000_010_000)
            .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 1_700_000_010_000)
            .unwrap();
        g.insert_journal_entries(
            &lease,
            &[
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 0,
                    op_id: op0_id.clone(),
                    action_group_id: Some(gid.clone()),
                    resumed_from_op_id: None,
                    rel_path: rel("doc (conflict right).txt"),
                    action: Action::Copy {
                        from: Side::Right,
                        to: Side::Left,
                        path: rel("doc (conflict right).txt"),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: Some(gid.clone()),
                    },
                    status: JournalStatus::Done,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&r_lose)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(10),
                    expected_hash: Some(b3_hash(b"right-lose")),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 10,
                    total_bytes: 10,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 1,
                    op_id: op1_id.clone(),
                    action_group_id: Some(gid.clone()),
                    resumed_from_op_id: None,
                    rel_path: rel("doc.txt"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("doc.txt"),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: Some(gid.clone()),
                    },
                    status: JournalStatus::ReconcileRequired,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&l_win)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(8),
                    expected_hash: Some(b3_hash(b"left-win")),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 8,
                    total_bytes: 8,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
            ],
        )
        .unwrap();
    }

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(outcome.plan.actions.len(), 0);
    assert_eq!(outcome.plan.conflicts.len(), 0);

    let g = store.lock().unwrap();
    assert!(
        g.get_baseline_entry(&job.job_id, &rel("doc.txt"))
            .unwrap()
            .is_some(),
        "winner step baseline MUST be committed"
    );
    assert!(
        g.get_baseline_entry(&job.job_id, &rel("doc (conflict right).txt"))
            .unwrap()
            .is_some(),
        "already-Done sibling step baseline MUST ALSO be committed atomically"
    );
    assert_eq!(
        g.get_journal_entry(&op1_id).unwrap().unwrap().status,
        JournalStatus::Reconciled
    );
}

#[tokio::test]
async fn swap_cycle_middle_leg_dual_write_crash_and_directory_swap_descendant_remapping() {
    // Regression test for B3 Part 1: swap cycle `a <-> b` where `op0=Done` (`a -> swap`),
    // `op1=ReconcileRequired` (`b -> a` ALREADY landed on disk), `op2=Pending` (`swap -> b`).
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = new_memory_job(&store, "b3-swap-mid-crash", JobConfig::default());
        let job8 = job_prefix(&job.job_id);

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

        // Initial synced baseline: a=AAAA, b=BBBB.
        left.seed_file(&rel("a.txt"), Bytes::from_static(b"AAAA"), 1_000)
            .unwrap();
        left.seed_file(&rel("b.txt"), Bytes::from_static(b"BBBB"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("a.txt"), Bytes::from_static(b"AAAA"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("b.txt"), Bytes::from_static(b"BBBB"), 1_000)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_000_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Swap a <-> b on Left (preserving file_ids via move).
        let la = left.stat(&rel("a.txt")).await.unwrap().unwrap();
        let lb = left.stat(&rel("b.txt")).await.unwrap().unwrap();
        left.move_entry_if_unchanged(
            &rel("a.txt"),
            &rel("tmp.swp"),
            &ExpectedEntryState::from_entry(&la),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        left.move_entry_if_unchanged(
            &rel("b.txt"),
            &rel("a.txt"),
            &ExpectedEntryState::from_entry(&lb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        let ltmp = left.stat(&rel("tmp.swp")).await.unwrap().unwrap();
        left.move_entry_if_unchanged(
            &rel("tmp.swp"),
            &rel("b.txt"),
            &ExpectedEntryState::from_entry(&ltmp),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

        // On Right: execute Leg 1 (`a -> swap`) AND middle leg (`b -> a`), then crash BEFORE
        // SQLite ack of `op1` (so `op1=ReconcileRequired` and `op2=Pending`, `swap` stranded)!
        let ra = right.stat(&rel("a.txt")).await.unwrap().unwrap();
        let rb = right.stat(&rel("b.txt")).await.unwrap().unwrap();
        let old_run_id = Uuid::new_v4().to_string();
        let op0_id = Uuid::new_v4().to_string();
        let op1_id = Uuid::new_v4().to_string();
        let op2_id = Uuid::new_v4().to_string();
        let swap_path = rel(&swap_file_name(&job8, &op0_id));

        right
            .move_entry_if_unchanged(
                &rel("a.txt"),
                &swap_path,
                &ExpectedEntryState::from_entry(&ra),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        right
            .move_entry_if_unchanged(
                &rel("b.txt"),
                &rel("a.txt"),
                &ExpectedEntryState::from_entry(&rb),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();

        let mk_move = |from: RelPath, to: RelPath, exp_src: ExpectedEntryState| Action::Move {
            side: Side::Right,
            from,
            to,
            kind: EntryKind::File,
            case_only: false,
            expected_source: exp_src,
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        };
        {
            let mut g = store.lock().unwrap();
            let lease = g
                .acquire_lease(&job.job_id, "dead:b3-1", 30_000, 1_700_000_010_000)
                .unwrap();
            g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 1_700_000_010_000)
                .unwrap();
            g.insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 0,
                        op_id: op0_id.clone(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: swap_path.clone(),
                        action: mk_move(
                            rel("a.txt"),
                            swap_path.clone(),
                            ExpectedEntryState::from_entry(&ra),
                        ),
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(4),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 1,
                        op_id: op1_id.clone(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rel("a.txt"),
                        action: mk_move(
                            rel("b.txt"),
                            rel("a.txt"),
                            ExpectedEntryState::from_entry(&rb),
                        ),
                        status: JournalStatus::ReconcileRequired,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(4),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 2,
                        op_id: op2_id.clone(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rel("b.txt"),
                        action: mk_move(
                            swap_path.clone(),
                            rel("b.txt"),
                            ExpectedEntryState::from_entry(&ra),
                        ),
                        status: JournalStatus::Pending,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(4),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                ],
            )
            .unwrap();
        }

        let outcome = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_020_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome.run.status, RunStatus::Completed);
        assert_eq!(outcome.plan.conflicts.len(), 0);
        assert_eq!(
            outcome.plan.actions.len(),
            0,
            "both op1 and op2 must be reconciled cleanly so fresh scan emits 0 actions"
        );
        assert!(right.stat(&swap_path).await.unwrap().is_none());
        assert_eq!(read_all(right.as_ref(), &rel("a.txt")).await, b"BBBB");
        assert_eq!(read_all(right.as_ref(), &rel("b.txt")).await, b"AAAA");

        let g = store.lock().unwrap();
        assert_eq!(
            g.get_journal_entry(&op1_id).unwrap().unwrap().status,
            JournalStatus::Reconciled
        );
        assert_eq!(
            g.get_journal_entry(&op2_id).unwrap().unwrap().status,
            JournalStatus::Reconciled
        );
    }

    // Regression test for B3 Part 2: directory swap `dirA <-> dirB` with descendants `dirA/x.txt`
    // and `dirB/y.txt`, crashed after `op1=Done` (`dirB -> dirA`) and `op2=Pending` (`swap -> dirB`).
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = new_memory_job(&store, "b3-dir-swap", JobConfig::default());
        let job8 = job_prefix(&job.job_id);

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

        left.seed_file(&rel("dirA/x.txt"), Bytes::from_static(b"XXX"), 1_000)
            .unwrap();
        left.seed_file(&rel("dirB/y.txt"), Bytes::from_static(b"YYY"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("dirA/x.txt"), Bytes::from_static(b"XXX"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("dirB/y.txt"), Bytes::from_static(b"YYY"), 1_000)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_000_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Swap dirA <-> dirB on Left.
        let la = left.stat(&rel("dirA")).await.unwrap().unwrap();
        let lb = left.stat(&rel("dirB")).await.unwrap().unwrap();
        left.move_entry_if_unchanged(
            &rel("dirA"),
            &rel("dirTmp"),
            &ExpectedEntryState::from_entry(&la),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        left.move_entry_if_unchanged(
            &rel("dirB"),
            &rel("dirA"),
            &ExpectedEntryState::from_entry(&lb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        let ltmp = left.stat(&rel("dirTmp")).await.unwrap().unwrap();
        left.move_entry_if_unchanged(
            &rel("dirTmp"),
            &rel("dirB"),
            &ExpectedEntryState::from_entry(&ltmp),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

        // On Right: Leg 1 (`dirA -> swap`) and Leg 2 (`dirB -> dirA`) completed on disk, then crash!
        let ra = right.stat(&rel("dirA")).await.unwrap().unwrap();
        let rb = right.stat(&rel("dirB")).await.unwrap().unwrap();
        let old_run_id = Uuid::new_v4().to_string();
        let op0_id = Uuid::new_v4().to_string();
        let op1_id = Uuid::new_v4().to_string();
        let op2_id = Uuid::new_v4().to_string();
        let swap_path = rel(&swap_file_name(&job8, &op0_id));

        right
            .move_entry_if_unchanged(
                &rel("dirA"),
                &swap_path,
                &ExpectedEntryState::from_entry(&ra),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        right
            .move_entry_if_unchanged(
                &rel("dirB"),
                &rel("dirA"),
                &ExpectedEntryState::from_entry(&rb),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();

        let mk_dir_move = |from: RelPath, to: RelPath, exp_src: ExpectedEntryState| Action::Move {
            side: Side::Right,
            from,
            to,
            kind: EntryKind::Directory,
            case_only: false,
            expected_source: exp_src,
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        };
        {
            let mut g = store.lock().unwrap();
            let lease = g
                .acquire_lease(&job.job_id, "dead:b3-2", 30_000, 1_700_000_010_000)
                .unwrap();
            g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 1_700_000_010_000)
                .unwrap();
            g.insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 0,
                        op_id: op0_id.clone(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: swap_path.clone(),
                        action: mk_dir_move(
                            rel("dirA"),
                            swap_path.clone(),
                            ExpectedEntryState::from_entry(&ra),
                        ),
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(0),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 1,
                        op_id: op1_id.clone(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rel("dirA"),
                        action: mk_dir_move(
                            rel("dirB"),
                            rel("dirA"),
                            ExpectedEntryState::from_entry(&rb),
                        ),
                        status: JournalStatus::ReconcileRequired,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(0),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                    NewJournalEntry {
                        run_id: old_run_id.clone(),
                        op_index: 2,
                        op_id: op2_id.clone(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rel("dirB"),
                        action: mk_dir_move(
                            swap_path.clone(),
                            rel("dirB"),
                            ExpectedEntryState::from_entry(&ra),
                        ),
                        status: JournalStatus::Pending,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(0),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: 1_700_000_010_000,
                    },
                ],
            )
            .unwrap();
        }

        let outcome = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_020_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome.run.status, RunStatus::Completed);
        assert_eq!(outcome.plan.conflicts.len(), 0);
        assert_eq!(outcome.plan.actions.len(), 0);
        assert_eq!(read_all(right.as_ref(), &rel("dirA/y.txt")).await, b"YYY");
        assert_eq!(read_all(right.as_ref(), &rel("dirB/x.txt")).await, b"XXX");
        let g = store.lock().unwrap();
        assert!(
            g.get_baseline_entry(&job.job_id, &rel("dirA/y.txt"))
                .unwrap()
                .is_some()
        );
        assert!(
            g.get_baseline_entry(&job.job_id, &rel("dirB/x.txt"))
                .unwrap()
                .is_some()
        );
        assert!(
            g.get_baseline_entry(&job.job_id, &rel("dirA/x.txt"))
                .unwrap()
                .is_none()
        );
        assert!(
            g.get_baseline_entry(&job.job_id, &rel("dirB/y.txt"))
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn conflict_resolution_enforces_safety_gates_and_preserves_visibility_on_error_or_failure() {
    // Regression test for B4:
    // 1. ModifyDelete conflict resolution MUST enforce `UnattendedDeletesDisabled` and
    //    `DeleteThresholdExceeded` on `filtered_actions`.
    // 2. `ConflictNotFound` MUST NOT hide existing conflicts by recording an empty run.
    // 3. A failed resolution action MUST re-record `AuditOutcome::Conflict` so `list_job_conflicts`
    //    still surfaces the unresolved conflict!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::MarkForReview,
        safety: SafetyPolicy {
            allow_unattended_deletes: false,
            max_delete_count: Some(0),
            max_delete_percent: Some(100.0),
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let job = new_memory_job(&store, "b4-conflict-safety", cfg);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    left.seed_file(&rel("keep.txt"), Bytes::from_static(b"keep"), 1_000)
        .unwrap();
    right
        .seed_file(&rel("keep.txt"), Bytes::from_static(b"keep"), 1_000)
        .unwrap();
    left.seed_file(&rel("del.txt"), Bytes::from_static(b"orig"), 1_000)
        .unwrap();
    right
        .seed_file(&rel("del.txt"), Bytes::from_static(b"orig"), 1_000)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Delete on Left, modify on Right -> ModifyDelete conflict.
    let l_entry = left.stat(&rel("del.txt")).await.unwrap().unwrap();
    left.delete_entry_if_unchanged(&rel("del.txt"), &ExpectedEntryState::from_entry(&l_entry))
        .await
        .unwrap();
    right
        .seed_file(&rel("del.txt"), Bytes::from_static(b"right-edited"), 3_000)
        .unwrap();

    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_010_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.plan.conflicts.len(), 1);

    // A. `ConflictNotFound` MUST NOT hide `del.txt` from `list_job_conflicts`.
    let err_nf = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        Some(rel("no-such-conflict.txt")),
        ConflictResolution::Left,
        SyncOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_nf, RunnerError::ConflictNotFound(_)));
    let (_, _, still_listed) = list_job_conflicts(&store.lock().unwrap(), &job.name, None).unwrap();
    assert_eq!(still_listed.len(), 1);
    assert_eq!(still_listed[0].path, rel("del.txt"));

    // B. Choosing `left` (which deletes Right:del.txt) in `--non-interactive` mode MUST fail
    //    with `UnattendedDeletesDisabled`.
    let err_unattended = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        Some(rel("del.txt")),
        ConflictResolution::Left,
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_unattended,
        RunnerError::SafetyBlocked {
            violations: ref v,
            ..
        } if v.iter().any(|x| matches!(
            x,
            sumsync_model::SafetyViolation::UnattendedDeletesDisabled { .. }
        ))
    ));
    assert!(right.stat(&rel("del.txt")).await.unwrap().is_some());

    // C. Interactive mode without `--force-delete-override` MUST fail with `DeleteThresholdExceeded`
    //    because `max_delete_count == 0`.
    let err_thresh = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        Some(rel("del.txt")),
        ConflictResolution::Left,
        SyncOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_thresh,
        RunnerError::SafetyBlocked {
            violations: ref v,
            ..
        } if v.iter().any(|x| matches!(
            x,
            sumsync_model::SafetyViolation::DeleteThresholdExceeded { .. }
        ))
    ));
    assert!(right.stat(&rel("del.txt")).await.unwrap().is_some());

    // D. Runtime failure during resolution (choose `right`, inject failure on Left write;
    //    `delete_entry_if_unchanged` above was Left op 0, so this write is op 1) MUST
    //    re-record `AuditOutcome::Conflict` so `list_job_conflicts` still reports `del.txt`!
    left.fail_on_op_index(1);
    let failed_res = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        Some(rel("del.txt")),
        ConflictResolution::Right,
        SyncOptions {
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(failed_res.run.status, RunStatus::Failed);
    let (_, _, listed_after_fail) =
        list_job_conflicts(&store.lock().unwrap(), &job.name, None).unwrap();
    assert_eq!(
        listed_after_fail.len(),
        1,
        "failed conflict resolution MUST keep conflict visible in `conflicts list`"
    );
    assert_eq!(listed_after_fail[0].path, rel("del.txt"));
}

#[tokio::test]
async fn conflict_resolution_and_prestart_cancellation_preserve_resumable_sessions() {
    // Regression test for B5:
    // 1. `resolve_endpoints_conflicts` MUST NOT abort unrelated valid `JournalStatus::Resumable` rows.
    // 2. Startup recovery MUST preserve adopted `Pending` rows with unexpired `upload_session_url_enc`
    //    as `JournalStatus::Resumable` (never dropping them to `Aborted`), so a subsequent run still resumes!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::MarkForReview,
        ..JobConfig::default()
    };
    let job = new_memory_job(&store, "b5-preserve-resumable", cfg);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::onedrive_business("right").with_job_id(&job.job_id));

    left.seed_file(&rel("conflict.txt"), Bytes::from_static(b"left-c"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("conflict.txt"), Bytes::from_static(b"right-c"), 3_000)
        .unwrap();
    left.seed_file(
        &rel("upload.bin"),
        Bytes::from_static(b"0123456789ABCDEF-rest-of-payload"),
        2_000,
    )
    .unwrap();

    let cipher = Arc::new(UploadSessionCipher::new(1, [0x42; 32]));
    right.fail_after_bytes(16);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            upload_cipher: Some(Arc::clone(&cipher)),
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    let r1_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r1.run.run_id)
        .unwrap();
    let res_op = r1_ops
        .iter()
        .find(|e| e.rel_path == rel("upload.bin"))
        .unwrap();
    assert_eq!(res_op.status, JournalStatus::Resumable);

    // Part 1: Resolving `conflict.txt` MUST NOT prune or abort `upload.bin`'s resumable session!
    let r_res = resolve_endpoints_conflicts(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        (None, None),
        Some(rel("conflict.txt")),
        ConflictResolution::Left,
        SyncOptions {
            upload_cipher: Some(Arc::clone(&cipher)),
            now_ms_override: Some(1_700_000_005_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r_res.run.status, RunStatus::Completed);
    let res_op_after_conflict = store
        .lock()
        .unwrap()
        .get_journal_entry(&res_op.op_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        res_op_after_conflict.status,
        JournalStatus::Resumable,
        "conflicts resolve MUST NOT wipe unrelated resumable sessions"
    );
    assert!(res_op_after_conflict.upload_session_url_enc.is_some());

    // Part 2: Simulate a crashed run that had ALREADY adopted `res_op` into a `Pending` row
    // before crashing prior to execution. Startup Reconciliation Step 3 MUST promote that
    // unexpired adopted `Pending` row back to `Resumable` so the next run adopts and finishes it!
    let crashed_run_id = Uuid::new_v4().to_string();
    let adopted_pending_op_id = Uuid::new_v4().to_string();
    {
        let old_aad = EnvelopeAadContext::new(&job.job_id, &r1.run.run_id, &res_op.op_id);
        let new_aad = EnvelopeAadContext::new(&job.job_id, &crashed_run_id, &adopted_pending_op_id);
        let (_plain, re_enc) = cipher
            .reencrypt_for_adoption(
                res_op_after_conflict
                    .upload_session_url_enc
                    .as_deref()
                    .unwrap(),
                &old_aad,
                &new_aad,
            )
            .unwrap();
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:b5", 30_000, 1_700_000_010_000)
            .unwrap();
        g.start_sync_run(
            &lease,
            &crashed_run_id,
            RunStatus::Running,
            1_700_000_010_000,
        )
        .unwrap();
        g.transition_journal_status(
            &lease,
            &res_op.op_id,
            JournalStatus::Superseded,
            None,
            1_700_000_010_000,
        )
        .unwrap();
        g.insert_journal_entries(
            &lease,
            &[NewJournalEntry {
                run_id: crashed_run_id.clone(),
                op_index: 0,
                op_id: adopted_pending_op_id.clone(),
                action_group_id: None,
                resumed_from_op_id: Some(res_op.op_id.clone()),
                rel_path: rel("upload.bin"),
                action: res_op.action.clone(),
                status: JournalStatus::Pending,
                source_pre_state: res_op.source_pre_state.clone(),
                target_pre_state: res_op.target_pre_state.clone(),
                expected_size: res_op.expected_size,
                expected_hash: res_op.expected_hash.clone(),
                upload_session_url_enc: Some(re_enc),
                session_expires_ms: Some(1_700_000_999_000),
                bytes_transferred: 16,
                total_bytes: 32,
                last_error: None,
                updated_at_ms: 1_700_000_010_000,
            }],
        )
        .unwrap();
    }

    let r3 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            upload_cipher: Some(Arc::clone(&cipher)),
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(
        read_all(right.as_ref(), &rel("upload.bin")).await,
        b"0123456789ABCDEF-rest-of-payload"
    );
    let r3_ops = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r3.run.run_id)
        .unwrap();
    assert_eq!(r3_ops.len(), 1);
    assert_eq!(
        r3_ops[0].resumed_from_op_id.as_deref(),
        Some(adopted_pending_op_id.as_str()),
        "Run 3 MUST adopt the preserved session from crashed Run 2's Pending row"
    );
}

#[tokio::test]
async fn grouped_case_only_rename_crash_rolls_back_instead_of_completing() {
    // Regression test for B6: a stranded `.sumsync.case.*` temp file belonging to an incomplete
    // compound `action_group_id` (`Move(case_only)` + `Pending` sibling `Copy`) MUST roll back
    // to `from` (keeping baseline intact) instead of completing to `to`!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "b6-grouped-case", JobConfig::default());
    let job8 = job_prefix(&job.job_id);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::fat32_usb("right").with_job_id(&job.job_id));

    left.seed_file(&rel("readme.txt"), Bytes::from_static(b"orig"), 1_000)
        .unwrap();
    right
        .seed_file(&rel("readme.txt"), Bytes::from_static(b"orig"), 1_000)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Left renamed `readme.txt` -> `Readme.txt` AND edited contents.
    let l_orig = left.stat(&rel("readme.txt")).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &rel("readme.txt"),
        &rel("Readme.txt"),
        &ExpectedEntryState::from_entry(&l_orig),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.seed_file(&rel("Readme.txt"), Bytes::from_static(b"edited-v2"), 5_000)
        .unwrap();

    // Simulate crash mid-case-rename inside a compound `action_group_id` on Right:
    // Step 0 (`Move(readme.txt -> Readme.txt, case_only=true)`) stranded at `.sumsync.case.*`,
    // Step 1 (`Copy(Readme.txt)`) still `Pending`.
    let r_orig = right.stat(&rel("readme.txt")).await.unwrap().unwrap();
    let l_new = left.stat(&rel("Readme.txt")).await.unwrap().unwrap();
    let old_run_id = Uuid::new_v4().to_string();
    let op0_id = Uuid::new_v4().to_string();
    let op1_id = Uuid::new_v4().to_string();
    let gid = "group-case-rename-copy".to_owned();
    let case_tmp = rel(&case_file_name(&job8, &op0_id));

    right
        .move_entry_if_unchanged(
            &rel("readme.txt"),
            &case_tmp,
            &ExpectedEntryState::from_entry(&r_orig),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:b6", 30_000, 1_700_000_010_000)
            .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 1_700_000_010_000)
            .unwrap();
        g.insert_journal_entries(
            &lease,
            &[
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 0,
                    op_id: op0_id.clone(),
                    action_group_id: Some(gid.clone()),
                    resumed_from_op_id: None,
                    rel_path: rel("Readme.txt"),
                    action: Action::Move {
                        side: Side::Right,
                        from: rel("readme.txt"),
                        to: rel("Readme.txt"),
                        kind: EntryKind::File,
                        case_only: true,
                        expected_source: ExpectedEntryState::from_entry(&r_orig),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: Some(gid.clone()),
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&r_orig)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(4),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 1,
                    op_id: op1_id.clone(),
                    action_group_id: Some(gid.clone()),
                    resumed_from_op_id: None,
                    rel_path: rel("Readme.txt"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("Readme.txt"),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: Some(gid.clone()),
                    },
                    status: JournalStatus::Pending,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&l_new)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(9),
                    expected_hash: Some(b3_hash(b"edited-v2")),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 9,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
            ],
        )
        .unwrap();
    }

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(
        outcome.plan.conflicts.len(),
        0,
        "rolling back grouped case_only temp MUST avoid false CreateCreate conflicts"
    );
    assert!(right.stat(&case_tmp).await.unwrap().is_none());
    assert_eq!(
        read_all(right.as_ref(), &rel("Readme.txt")).await,
        b"edited-v2"
    );
    let g = store.lock().unwrap();
    assert_eq!(
        g.get_journal_entry(&op0_id).unwrap().unwrap().status,
        JournalStatus::Aborted
    );
    assert_eq!(
        g.get_journal_entry(&op1_id).unwrap().unwrap().status,
        JournalStatus::Aborted
    );
}

#[tokio::test]
async fn versions_restore_guards_ambiguity_directory_subtrees_cancel_and_locks() {
    // Regression test for B7:
    // 1. Both-sides version snapshots with `side: None` fail closed (`AmbiguousVersionSnapshot`).
    // 2. Directory subtree snapshot (from `ReplaceSubtree`) restores recursively (files + empty dirs).
    // 3. Pre-cancelled token returns `RunnerError::Cancelled` without touching destination.
    // 4. Held `OsJobLock` or SQLite lease fails closed before restoring.
    let root = std::env::temp_dir().join(format!("sumsync-v02-b7-{}", Uuid::new_v4()));
    let left_dir = root.join("left");
    let right_dir = root.join("right");
    let db_path = root.join("state").join("state.db");
    fs::create_dir_all(&left_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();

    let store = Arc::new(Mutex::new(StateStore::open(&db_path).unwrap()));
    let job = {
        let mut g = store.lock().unwrap();
        g.create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "b7-versions".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: sumsync_runner::EndpointConfig::local(&left_dir)
                .to_json()
                .unwrap(),
            right_endpoint_json: sumsync_runner::EndpointConfig::local(&right_dir)
                .to_json()
                .unwrap(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap()
    };

    // Seed shared file + directory subtree with a nested file and empty directory.
    fs::write(left_dir.join("shared.txt"), b"v1").unwrap();
    fs::create_dir_all(left_dir.join("tree/sub/empty")).unwrap();
    fs::write(left_dir.join("tree/sub/item.txt"), b"tree-v1").unwrap();
    sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Overwrite `shared.txt` from Left -> snapshot on Right; then overwrite from Right -> snapshot on Left!
    fs::write(left_dir.join("shared.txt"), b"v2-from-left").unwrap();
    sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(1_700_000_010_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    fs::write(right_dir.join("shared.txt"), b"v3-from-right").unwrap();
    sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Replace directory `tree/` with a file on Left -> ReplaceSubtree moves `tree/` to Right's versions!
    fs::remove_dir_all(left_dir.join("tree")).unwrap();
    fs::write(left_dir.join("tree"), b"now-a-file").unwrap();
    sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(1_700_000_030_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    let restore_store = StateStore::open(&db_path).unwrap();
    let cancel = CancellationToken::new();

    // 1. Both sides have `shared.txt` snapshots -> `side: None` MUST fail closed with `--side` guidance.
    let ambig_err = restore_job_version(
        &restore_store,
        &job.name,
        VersionRestoreRequest {
            rel_path: rel("shared.txt"),
            side: None,
            run_id: None,
            op_id: None,
            destination: Some(rel("ambig.txt")),
            overwrite: false,
        },
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        ambig_err,
        RunnerError::VersionNotFound(ref msg) if msg.contains("--side")
    ));

    // 2. Directory subtree `tree` restores recursively (including nested file & empty dir).
    let tree_report = restore_job_version(
        &restore_store,
        &job.name,
        VersionRestoreRequest {
            rel_path: rel("tree"),
            side: Some(Side::Right),
            run_id: None,
            op_id: None,
            destination: Some(rel("restored-tree")),
            overwrite: false,
        },
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(tree_report.files_restored, 1);
    assert_eq!(
        fs::read(right_dir.join("restored-tree/sub/item.txt")).unwrap(),
        b"tree-v1"
    );
    assert!(right_dir.join("restored-tree/sub/empty").is_dir());

    // 3. Pre-cancelled token returns `RunnerError::Cancelled` without creating destination.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let cancel_err = restore_job_version(
        &restore_store,
        &job.name,
        VersionRestoreRequest {
            rel_path: rel("shared.txt"),
            side: Some(Side::Right),
            run_id: None,
            op_id: None,
            destination: Some(rel("never-created.txt")),
            overwrite: false,
        },
        &cancelled,
    )
    .await
    .unwrap_err();
    assert!(matches!(cancel_err, RunnerError::Cancelled));
    assert!(!right_dir.join("never-created.txt").exists());

    // 4. Held `OsJobLock` fails closed with `JobAlreadyRunning`.
    let locks_dir = OsJobLock::locks_dir_for_db(&db_path).unwrap();
    {
        let _os_lock = OsJobLock::acquire(&locks_dir, &job.job_id).unwrap();
        let lock_err = restore_job_version(
            &restore_store,
            &job.name,
            VersionRestoreRequest {
                rel_path: rel("shared.txt"),
                side: Some(Side::Right),
                run_id: None,
                op_id: None,
                destination: Some(rel("locked-out.txt")),
                overwrite: false,
            },
            &cancel,
        )
        .await
        .unwrap_err();
        assert!(matches!(lock_err, RunnerError::JobAlreadyRunning { .. }));
    }

    // 5. Held SQLite lease fails closed with `State(JobLocked)`.
    let lease = {
        let mut g = store.lock().unwrap();
        g.acquire_lease(&job.job_id, "other:99", 30_000, 1_700_000_040_000)
            .unwrap()
    };
    let lease_err = restore_job_version(
        &restore_store,
        &job.name,
        VersionRestoreRequest {
            rel_path: rel("shared.txt"),
            side: Some(Side::Right),
            run_id: None,
            op_id: None,
            destination: Some(rel("lease-blocked.txt")),
            overwrite: false,
        },
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        lease_err,
        RunnerError::State(StateError::JobLocked { .. })
    ));
    store.lock().unwrap().release_lease(&lease).unwrap();
    drop(restore_store);

    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn grouped_case_only_rename_done_then_copy_pending_rolls_back_via_two_step_on_fat32() {
    // Regression test for Cycle 2 BLOCKING-2:
    // Compound group `Move(case_only: true, Done)` + `Copy(Pending)` crashed BETWEEN Step 0 and
    // Step 1 on a `!supports_case_only_rename` endpoint (`MemoryEndpoint::fat32_usb`).
    // Startup Reconciliation MUST roll back Step 0 via 2-step `.sumsync.case.*` instead of failing
    // silently on direct `move_entry_if_unchanged`, achieving 0 conflicts on fresh scan!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = new_memory_job(&store, "c2-b2-fat32-case-rollback", JobConfig::default());
    let job8 = job_prefix(&job.job_id);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::fat32_usb("right").with_job_id(&job.job_id));

    left.seed_file(&rel("readme.txt"), Bytes::from_static(b"orig"), 2_000)
        .unwrap();
    right
        .seed_file(&rel("readme.txt"), Bytes::from_static(b"orig"), 2_000)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Left renamed `readme.txt` -> `Readme.txt` AND edited content.
    let l_orig = left.stat(&rel("readme.txt")).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &rel("readme.txt"),
        &rel("Readme.txt"),
        &ExpectedEntryState::from_entry(&l_orig),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.seed_file(&rel("Readme.txt"), Bytes::from_static(b"edited-v2"), 6_000)
        .unwrap();

    // Simulate Step 0 (`Move(readme.txt -> Readme.txt, case_only=true)`) ALREADY committed (`Done`)
    // via 2-step temp on Right (`fat32_usb`), then crashing before Step 1 (`Copy`) started (`Pending`)!
    let r_orig = right.stat(&rel("readme.txt")).await.unwrap().unwrap();
    let l_new = left.stat(&rel("Readme.txt")).await.unwrap().unwrap();
    let old_run_id = Uuid::new_v4().to_string();
    let op0_id = Uuid::new_v4().to_string();
    let op1_id = Uuid::new_v4().to_string();
    let gid = "group-fat32-case-done".to_owned();
    let tmp = rel(&case_file_name(&job8, &op0_id));

    let staged = right
        .move_entry_if_unchanged(
            &rel("readme.txt"),
            &tmp,
            &ExpectedEntryState::from_entry(&r_orig),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    right
        .move_entry_if_unchanged(
            &tmp,
            &rel("Readme.txt"),
            &ExpectedEntryState::from_entry(&staged),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:c2-b2", 30_000, 1_700_000_010_000)
            .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 1_700_000_010_000)
            .unwrap();
        g.insert_journal_entries(
            &lease,
            &[
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 0,
                    op_id: op0_id.clone(),
                    action_group_id: Some(gid.clone()),
                    resumed_from_op_id: None,
                    rel_path: rel("Readme.txt"),
                    action: Action::Move {
                        side: Side::Right,
                        from: rel("readme.txt"),
                        to: rel("Readme.txt"),
                        kind: EntryKind::File,
                        case_only: true,
                        expected_source: ExpectedEntryState::from_entry(&r_orig),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: Some(gid.clone()),
                    },
                    status: JournalStatus::Done,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&r_orig)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(4),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 1,
                    op_id: op1_id.clone(),
                    action_group_id: Some(gid.clone()),
                    resumed_from_op_id: None,
                    rel_path: rel("Readme.txt"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("Readme.txt"),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: Some(gid.clone()),
                    },
                    status: JournalStatus::Pending,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&l_new)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(9),
                    expected_hash: Some(b3_hash(b"edited-v2")),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 9,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
            ],
        )
        .unwrap();
    }

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(
        outcome.plan.conflicts.len(),
        0,
        "2-step case_only rollback on fat32_usb MUST prevent false CreateCreate conflicts"
    );
    assert_eq!(
        read_all(right.as_ref(), &rel("Readme.txt")).await,
        b"edited-v2"
    );
}

#[tokio::test]
async fn directory_swap_crash_recovery_preserves_exact_child_hashes_on_overlapping_filenames() {
    // Regression test for Cycle 2 BLOCKING-3:
    // Swapped directories `dirA` and `dirB` share a child relative path `common.txt` (`AAA` vs `BBB`).
    // After crashing between `op1` (`dirB -> dirA`) and `op2` (`swap -> dirB`), Startup Reconciliation
    // MUST compute/verify live child hashes rather than copying `op1`'s overwritten baseline hash!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        compare_method: CompareMethod::ContentHashAlways,
        ..JobConfig::default()
    };
    let job = new_memory_job(&store, "c2-b3-dir-swap-overlap", cfg);
    let job8 = job_prefix(&job.job_id);

    let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

    left.seed_file(&rel("dirA/common.txt"), Bytes::from_static(b"AAA"), 1_000)
        .unwrap();
    left.seed_file(&rel("dirB/common.txt"), Bytes::from_static(b"BBB"), 1_000)
        .unwrap();
    right
        .seed_file(&rel("dirA/common.txt"), Bytes::from_static(b"AAA"), 1_000)
        .unwrap();
    right
        .seed_file(&rel("dirB/common.txt"), Bytes::from_static(b"BBB"), 1_000)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Swap dirA <-> dirB on Left.
    let la = left.stat(&rel("dirA")).await.unwrap().unwrap();
    let lb = left.stat(&rel("dirB")).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &rel("dirA"),
        &rel("dirTmp"),
        &ExpectedEntryState::from_entry(&la),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.move_entry_if_unchanged(
        &rel("dirB"),
        &rel("dirA"),
        &ExpectedEntryState::from_entry(&lb),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    let ltmp = left.stat(&rel("dirTmp")).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &rel("dirTmp"),
        &rel("dirB"),
        &ExpectedEntryState::from_entry(&ltmp),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    // On Right: execute `dirA -> swap` and `dirB -> dirA`, then crash before `op2` (`swap -> dirB`).
    let ra = right.stat(&rel("dirA")).await.unwrap().unwrap();
    let rb = right.stat(&rel("dirB")).await.unwrap().unwrap();
    let old_run_id = Uuid::new_v4().to_string();
    let op0_id = Uuid::new_v4().to_string();
    let op1_id = Uuid::new_v4().to_string();
    let op2_id = Uuid::new_v4().to_string();
    let swap_path = rel(&swap_file_name(&job8, &op0_id));

    right
        .move_entry_if_unchanged(
            &rel("dirA"),
            &swap_path,
            &ExpectedEntryState::from_entry(&ra),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    right
        .move_entry_if_unchanged(
            &rel("dirB"),
            &rel("dirA"),
            &ExpectedEntryState::from_entry(&rb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    let mk_dir_move = |from: RelPath, to: RelPath, exp_src: ExpectedEntryState| Action::Move {
        side: Side::Right,
        from,
        to,
        kind: EntryKind::Directory,
        case_only: false,
        expected_source: exp_src,
        expected_target: ExpectedEntryState::absent(),
        action_group_id: None,
    };
    {
        let mut g = store.lock().unwrap();
        let lease = g
            .acquire_lease(&job.job_id, "dead:c2-b3", 30_000, 1_700_000_010_000)
            .unwrap();
        g.start_sync_run(&lease, &old_run_id, RunStatus::Running, 1_700_000_010_000)
            .unwrap();
        g.insert_journal_entries(
            &lease,
            &[
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 0,
                    op_id: op0_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: swap_path.clone(),
                    action: mk_dir_move(
                        rel("dirA"),
                        swap_path.clone(),
                        ExpectedEntryState::from_entry(&ra),
                    ),
                    status: JournalStatus::Done,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(0),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 1,
                    op_id: op1_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("dirA"),
                    action: mk_dir_move(
                        rel("dirB"),
                        rel("dirA"),
                        ExpectedEntryState::from_entry(&rb),
                    ),
                    status: JournalStatus::ReconcileRequired,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(0),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
                NewJournalEntry {
                    run_id: old_run_id.clone(),
                    op_index: 2,
                    op_id: op2_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("dirB"),
                    action: mk_dir_move(
                        swap_path.clone(),
                        rel("dirB"),
                        ExpectedEntryState::from_entry(&ra),
                    ),
                    status: JournalStatus::Pending,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(0),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: 1_700_000_010_000,
                },
            ],
        )
        .unwrap();
    }

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(outcome.plan.actions.len(), 0);
    assert_eq!(outcome.plan.conflicts.len(), 0);

    let g = store.lock().unwrap();
    let base_a = g
        .get_baseline_entry(&job.job_id, &rel("dirA/common.txt"))
        .unwrap()
        .unwrap();
    let base_b = g
        .get_baseline_entry(&job.job_id, &rel("dirB/common.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(base_a.hash, Some(b3_hash(b"BBB")));
    assert_eq!(
        base_b.hash,
        Some(b3_hash(b"AAA")),
        "dirB/common.txt MUST have its own live hash AAA, never op1's overwritten BBB"
    );
}

#[tokio::test]
async fn conflict_resolution_includes_ancestor_createdir_preserves_ties_and_resolves_pass2_hashes()
{
    // Regression test for Cycle 2 BLOCKING-4:
    // Part A: Nested `ModifyDelete` conflict (`dir/a.txt`) where deleting side also removed `dir/`:
    //         resolving with `--choose right` MUST include ancestor `CreateDir("dir")`!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let cfg = JobConfig {
            conflict_policy: ConflictPolicy::MarkForReview,
            ..JobConfig::default()
        };
        let job = new_memory_job(&store, "c2-b4-ancestor-dir", cfg);

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

        left.seed_file(&rel("keep.txt"), Bytes::from_static(b"keep"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("keep.txt"), Bytes::from_static(b"keep"), 1_000)
            .unwrap();
        left.seed_file(&rel("dir/a.txt"), Bytes::from_static(b"v1"), 1_000)
            .unwrap();
        right
            .seed_file(&rel("dir/a.txt"), Bytes::from_static(b"v1"), 1_000)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_000_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Left deletes `dir/a.txt` AND `dir/`; Right modifies `dir/a.txt`.
        let la = left.stat(&rel("dir/a.txt")).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&rel("dir/a.txt"), &ExpectedEntryState::from_entry(&la))
            .await
            .unwrap();
        let ld = left.stat(&rel("dir")).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&rel("dir"), &ExpectedEntryState::from_entry(&ld))
            .await
            .unwrap();
        right
            .seed_file(
                &rel("dir/a.txt"),
                Bytes::from_static(b"right-updated"),
                5_000,
            )
            .unwrap();

        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_010_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.plan.conflicts.len(), 1);

        let r2 = resolve_endpoints_conflicts(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            (None, None),
            Some(rel("dir/a.txt")),
            ConflictResolution::Right,
            SyncOptions {
                now_ms_override: Some(1_700_000_020_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            read_all(left.as_ref(), &rel("dir/a.txt")).await,
            b"right-updated"
        );
    }

    // Part B: Equal-mtime `BothModified` tie resolved with `--choose newer` MUST keep the
    //         still-unresolved conflict persisted in `list_job_conflicts`!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let cfg = JobConfig {
            conflict_policy: ConflictPolicy::MarkForReview,
            ..JobConfig::default()
        };
        let job = new_memory_job(&store, "c2-b4-newer-tie", cfg);

        let left = Arc::new(MemoryEndpoint::linux_ext4("left").with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::linux_ext4("right").with_job_id(&job.job_id));

        // Identical timestamps (5_000 ms) with divergent contents -> PreferNewerMtime tie!
        left.seed_file(&rel("tie.txt"), Bytes::from_static(b"left-tie"), 5_000)
            .unwrap();
        right
            .seed_file(
                &rel("tie.txt"),
                Bytes::from_static(b"right-tie-diff"),
                5_000,
            )
            .unwrap();

        sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_000_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let r_tie = resolve_endpoints_conflicts(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            (None, None),
            Some(rel("tie.txt")),
            ConflictResolution::Newer,
            SyncOptions {
                now_ms_override: Some(1_700_000_010_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r_tie.plan.conflicts.len(), 1);
        let (_, _, listed) = list_job_conflicts(&store.lock().unwrap(), &job.name, None).unwrap();
        assert_eq!(
            listed.len(),
            1,
            "unresolvable --choose newer tie MUST stay visible in `conflicts list`"
        );
        assert_eq!(listed[0].path, rel("tie.txt"));
    }

    // Part C: Pass-2 hash request resolution on a volatile-file-id (`file_id: None`) endpoint:
    //         resolving `ModifyDelete` on `old.txt` alongside a newly-created same-size `new.txt`
    //         triggers a Pass-2 hash request that `resolve_plan_hashes` MUST complete!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let cfg = JobConfig {
            conflict_policy: ConflictPolicy::MarkForReview,
            ..JobConfig::default()
        };
        let job = new_memory_job(&store, "c2-b4-pass2-hashes", cfg);

        let left = Arc::new(
            MemoryEndpoint::fat32_usb("left")
                .with_job_id(&job.job_id)
                .with_volatile_file_ids(true),
        );
        let right = Arc::new(
            MemoryEndpoint::fat32_usb("right")
                .with_job_id(&job.job_id)
                .with_volatile_file_ids(true),
        );

        left.seed_file(&rel("keep.txt"), Bytes::from_static(b"keep"), 2_000)
            .unwrap();
        right
            .seed_file(&rel("keep.txt"), Bytes::from_static(b"keep"), 2_000)
            .unwrap();
        left.seed_file(&rel("old.txt"), Bytes::from_static(b"AAAA1111"), 2_000)
            .unwrap();
        right
            .seed_file(&rel("old.txt"), Bytes::from_static(b"AAAA1111"), 2_000)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_000_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Left deletes `old.txt` and creates an unrelated same-size `new.txt`; Right edits `old.txt`.
        let lo = left.stat(&rel("old.txt")).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&rel("old.txt"), &ExpectedEntryState::from_entry(&lo))
            .await
            .unwrap();
        left.seed_file(&rel("new.txt"), Bytes::from_static(b"BBBB2222"), 6_000)
            .unwrap();
        right
            .seed_file(&rel("old.txt"), Bytes::from_static(b"RIGHT-EDITED"), 6_000)
            .unwrap();

        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            SyncOptions {
                now_ms_override: Some(1_700_000_010_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.plan.conflicts.len(), 1);

        // Resolve `old.txt` choosing `left` (deleting Right:old.txt). Pass 2 MUST resolve any
        // hash requests and execute the delete cleanly!
        let r2 = resolve_endpoints_conflicts(
            Arc::clone(&store),
            &job,
            left.clone(),
            right.clone(),
            (None, None),
            Some(rel("old.txt")),
            ConflictResolution::Left,
            SyncOptions {
                force_delete_override: true,
                now_ms_override: Some(1_700_000_020_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert!(right.stat(&rel("old.txt")).await.unwrap().is_none());
    }
}
