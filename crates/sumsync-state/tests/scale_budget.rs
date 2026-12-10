#![allow(clippy::too_many_lines)]
//! Opt-in 500,000-row SQLite scale & query-budget harness (`docs/SPEC.md` §13
//! "Memory & Scale Budgets", issue #48).
//!
//! Verifies `baseline_entries` load/upsert/prune and `run_audit_events` default
//! filtering scale linearly at 500k rows without quadratic blowups or excessive
//! WAL growth. Run locally or via manual/nightly CI (see `docs/scale-budget.md`):
//!
//! ```text
//! cargo test -p sumsync-state --test scale_budget -- --ignored --nocapture
//! ```

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use sumsync_model::{AuditOutcome, BaselineEntry, DecisionReason, EntryKind, JobConfig, RelPath};
use sumsync_state::{
    BaselineMutation, DEFAULT_LEASE_TTL_MS, NewAuditEvent, NewJob, RunStatus, StateStore,
};

/// Issue #48 scale target: >= 500,000 rows per table.
const SCALE_ROWS: usize = 500_000;

/// Smaller store used for the linear-scaling (quadratic-blowup) comparison.
const SMALL_ROWS: usize = 100_000;

/// Rows persisted per fenced `baseline_entries` batch.
const BASELINE_BATCH: usize = 5_000;

/// Generous wall-clock budget per phase (quadratic-blowup tripwire, not CI timing).
const PHASE_BUDGET: Duration = Duration::from_secs(600);

/// Sanity ceiling for the database file after all bulk operations.
const DB_SIZE_CEILING_BYTES: u64 = 1024 * 1024 * 1024;

/// Per-row load time ratio tolerated between the 500k and 100k stores before
/// declaring a quadratic blowup. Linear scaling is ~1.0; quadratic is ~5.0.
const PER_ROW_RATIO_CEILING: f64 = 4.0;

const NOW_MS: i64 = 1_700_000_000_000;

/// Reporting-only f64 conversion for row counts / byte sizes (no precision-critical math).
#[allow(clippy::cast_precision_loss)]
fn count_f64(value: u64) -> f64 {
    value as f64
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "sumsync-state-scale-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&path);
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn rel_path(index: usize) -> RelPath {
    let dir = index / 1_000;
    RelPath::new(format!("dir_{dir:03}/file_{index:06}.bin")).expect("valid RelPath")
}

fn baseline_entry(index: usize) -> BaselineEntry {
    BaselineEntry {
        path: rel_path(index),
        kind: EntryKind::File,
        size: 128,
        left_file_id: Some(format!("L{index}")),
        right_file_id: Some(format!("R{index}")),
        left_mtime_ms: NOW_MS,
        right_mtime_ms: NOW_MS,
        left_etag: Some(format!("etag-L{index}")),
        right_etag: Some(format!("etag-R{index}")),
        left_ctag: Some(format!("ctag-L{index}")),
        right_ctag: Some(format!("ctag-R{index}")),
        hash: None,
        symlink_target: None,
        synced_at_ms: NOW_MS,
    }
}

fn sample_new_job(job_id: &str, name: &str) -> NewJob {
    NewJob {
        job_id: job_id.to_owned(),
        name: name.to_owned(),
        config: JobConfig::default(),
        left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
        right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
        now_ms: NOW_MS,
    }
}

/// Persists `row_count` baseline rows into a fresh file-backed store under one lease.
fn seed_baseline(
    store: &mut StateStore,
    job_id: &str,
    row_count: usize,
) -> sumsync_state::JobLease {
    let lease = store
        .acquire_lease(job_id, "scale-seed", DEFAULT_LEASE_TTL_MS, NOW_MS)
        .expect("acquire lease");
    let mut index = 0usize;
    while index < row_count {
        let end = (index + BASELINE_BATCH).min(row_count);
        let batch: Vec<BaselineMutation> = (index..end)
            .map(|i| BaselineMutation::Upsert(baseline_entry(i)))
            .collect();
        store
            .apply_baseline_mutations(&lease, &batch)
            .expect("apply baseline batch");
        index = end;
    }
    lease
}

/// Measures `load_baseline` for a seeded store, returning (map size, elapsed).
fn measure_load(store: &StateStore, job_id: &str) -> (usize, Duration) {
    let started = Instant::now();
    let baseline = store.load_baseline(job_id).expect("load_baseline");
    (baseline.len(), started.elapsed())
}

#[test]
#[ignore = "500k-row SQLite scale harness: run manually or in nightly CI (docs/scale-budget.md)"]
fn sqlite_500k_baseline_and_audit_query_scale() {
    // --- 500k-row store: bulk insert, load, upsert, prune, audit ----------------
    let dir = TempDir::new("500k");
    let db_path = dir.path.join("state.db");
    let mut store = StateStore::open(&db_path).expect("open state store");
    let job = store
        .create_job(&sample_new_job("job-500k", "Scale 500k"))
        .expect("create job");

    let insert_started = Instant::now();
    let lease = seed_baseline(&mut store, &job.job_id, SCALE_ROWS);
    let insert_elapsed = insert_started.elapsed();
    assert!(insert_elapsed < PHASE_BUDGET, "bulk insert exceeded budget");
    assert_eq!(
        store.count_baseline_entries(&job.job_id).expect("count"),
        SCALE_ROWS
    );
    eprintln!(
        "[scale-sqlite] inserted {SCALE_ROWS} baseline_entries rows in {insert_elapsed:.1?} ({:.0} rows/s)",
        count_f64(u64::try_from(SCALE_ROWS).expect("rows fit u64"))
            / insert_elapsed.as_secs_f64().max(1e-9)
    );

    let (loaded, load_elapsed) = measure_load(&store, &job.job_id);
    assert_eq!(loaded, SCALE_ROWS);
    assert!(load_elapsed < PHASE_BUDGET, "load_baseline exceeded budget");
    eprintln!("[scale-sqlite] load_baseline of {SCALE_ROWS} rows in {load_elapsed:.1?}");

    // Fenced single-row upserts (per-action baseline commit path).
    let upsert_started = Instant::now();
    for i in 0..1_000 {
        store
            .upsert_baseline_entry(&lease, &baseline_entry(i))
            .expect("upsert baseline entry");
    }
    let upsert_elapsed = upsert_started.elapsed();
    assert!(
        upsert_elapsed < PHASE_BUDGET,
        "single upserts exceeded budget"
    );
    eprintln!(
        "[scale-sqlite] 1,000 fenced single-row upserts in {upsert_elapsed:.1?} ({:.0} upserts/s)",
        count_f64(1_000) / upsert_elapsed.as_secs_f64().max(1e-9)
    );

    // Batched prune of 100k explicitly excluded paths.
    let prune_started = Instant::now();
    let prune_paths: Vec<RelPath> = (0..100_000).map(rel_path).collect();
    let pruned = store
        .prune_baseline_paths(&lease, &prune_paths)
        .expect("prune baseline paths");
    let prune_elapsed = prune_started.elapsed();
    assert_eq!(pruned, 100_000);
    assert_eq!(
        store.count_baseline_entries(&job.job_id).expect("count"),
        SCALE_ROWS - 100_000
    );
    assert!(prune_elapsed < PHASE_BUDGET, "prune exceeded budget");
    eprintln!("[scale-sqlite] pruned 100,000 baseline rows in {prune_elapsed:.1?}");

    // Audit: 500k events, default writer omits UnchangedBothSides.
    let run_id = "run-500k";
    store
        .start_sync_run(&lease, run_id, RunStatus::Running, NOW_MS + 1)
        .expect("start sync run");
    let unchanged_total = SCALE_ROWS - 100;
    let events: Vec<NewAuditEvent> = (0..SCALE_ROWS)
        .map(|i| NewAuditEvent {
            seq: u64::try_from(i).expect("seq fits u64"),
            rel_path: rel_path(i),
            decision_reason: if i < 100 {
                DecisionReason::CreatedOnSource
            } else {
                DecisionReason::UnchangedBothSides
            },
            action_summary: None,
            outcome: AuditOutcome::Executed,
            detail_json: None,
            timestamp_ms: NOW_MS + 2,
        })
        .collect();

    let audit_started = Instant::now();
    let stats = store
        .record_audit_events(&lease, run_id, &events, false)
        .expect("record audit events");
    let audit_elapsed = audit_started.elapsed();
    assert_eq!(stats.inserted, 100);
    assert_eq!(stats.omitted_unchanged, unchanged_total);
    assert!(audit_elapsed < PHASE_BUDGET, "audit insert exceeded budget");
    eprintln!(
        "[scale-sqlite] filtered 500k audit events ({} persisted, {} omitted) in {audit_elapsed:.1?}",
        stats.inserted, stats.omitted_unchanged
    );

    // Verbose run materializes all 500k rows; querying must stay linear.
    let verbose_run_id = "run-500k-verbose";
    store
        .start_sync_run(&lease, verbose_run_id, RunStatus::Running, NOW_MS + 3)
        .expect("start verbose sync run");
    let verbose_stats = store
        .record_audit_events(&lease, verbose_run_id, &events, true)
        .expect("record verbose audit events");
    assert_eq!(verbose_stats.inserted, SCALE_ROWS);
    let listed_started = Instant::now();
    let listed = store
        .list_audit_events(verbose_run_id, None)
        .expect("list audit events");
    let listed_elapsed = listed_started.elapsed();
    assert_eq!(listed.len(), SCALE_ROWS);
    assert!(
        listed_elapsed < PHASE_BUDGET,
        "audit listing exceeded budget"
    );
    eprintln!("[scale-sqlite] listed {SCALE_ROWS} persisted audit rows in {listed_elapsed:.1?}");
    drop(events);

    // --- DB / WAL size reporting -------------------------------------------------
    let db_size = fs::metadata(&db_path).expect("state.db metadata").len();
    let wal_path = dir.path.join("state.db-wal");
    let wal_size = fs::metadata(&wal_path).map_or(0, |m| m.len());
    assert!(
        db_size < DB_SIZE_CEILING_BYTES,
        "state.db grew to {db_size} bytes, exceeding sanity ceiling"
    );
    eprintln!(
        "[scale-sqlite] DB size: state.db = {db_size} bytes ({:.1} MiB), state.db-wal = {wal_size} bytes ({:.1} MiB)",
        count_f64(db_size / 1_048_576),
        count_f64(wal_size / 1_048_576)
    );

    // --- Linear scaling check: 100k store vs 500k store --------------------------
    let small_dir = TempDir::new("100k");
    let mut small_store =
        StateStore::open(small_dir.path.join("state.db")).expect("open small store");
    let small_job = small_store
        .create_job(&sample_new_job("job-100k", "Scale 100k"))
        .expect("create small job");
    let _small_lease = seed_baseline(&mut small_store, &small_job.job_id, SMALL_ROWS);

    let (_, small_load) = measure_load(&small_store, &small_job.job_id);
    let per_row_small =
        small_load.as_secs_f64() / count_f64(u64::try_from(SMALL_ROWS).expect("rows fit u64"));
    let per_row_large =
        load_elapsed.as_secs_f64() / count_f64(u64::try_from(SCALE_ROWS).expect("rows fit u64"));
    let ratio = per_row_large / per_row_small.max(f64::EPSILON);
    eprintln!(
        "[scale-sqlite] per-row load_baseline: 100k = {:.3} us/row, 500k = {:.3} us/row (ratio {ratio:.2})",
        per_row_small * 1e6,
        per_row_large * 1e6
    );
    assert!(
        ratio < PER_ROW_RATIO_CEILING,
        "quadratic blowup suspected: per-row load_baseline ratio {ratio:.2} >= {PER_ROW_RATIO_CEILING}"
    );

    store.release_lease(&lease).expect("release lease");
}
