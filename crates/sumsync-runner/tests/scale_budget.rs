//! Memory & Scale Budget verification harness (`docs/SPEC.md` §13, issue #48).
//!
//! Two tiers:
//! - **Fast default regression** (runs in `cargo test --workspace --locked`):
//!   `UnchangedBothSides` rows are omitted from `DiffPlan.decisions` and
//!   `run_audit_events` by default, summarized in `sync_runs.unchanged_count`,
//!   and materialized only when verbose diagnostics are requested.
//! - **Opt-in 500,000-entry scale harness** (`#[ignore]`; run locally or via
//!   manual/nightly CI with `--ignored --nocapture`, see `docs/scale-budget.md`):
//!   steady-state + incremental sync of a 500k-entry job through
//!   `sumsync-state` + `sumsync-engine` + `sumsync-runner` on paired
//!   [`MemoryEndpoint`]s, verifying bounded plan/audit representation and
//!   `unchanged_count` accuracy within documented time bounds.

// The shared chaos `common` harness exposes many helpers unused by this focused
// test binary; suppress their dead-code warnings for this compilation unit.
#![allow(dead_code)]

mod common;

use std::time::{Duration, Instant};

use common::{ChaosHarness, rp};
use sumsync_model::{
    BaselineEntry, DecisionReason, EndpointCapabilities, EntryKind, ExpectedEntryState, JobConfig,
};
use sumsync_state::BaselineMutation;
use sumsync_storage::StorageEndpoint;

/// Deterministic seed timestamp shared by all fixture entries.
const SEED_TS: i64 = common::DEFAULT_BASE_NOW_MS;

/// Fast regression fixture size (entries per side).
const FAST_ENTRIES: usize = 20;

/// Issue #48 scale target: >= 500,000 entries per job.
const SCALE_ENTRY_COUNT: usize = 500_000;

/// Mutation mix at scale (100 total changed entries: 34 edits + 33 adds + 33 deletes
/// over disjoint path ranges so every mutation classifies cleanly).
const SCALE_EDIT_COUNT: usize = 34;
const SCALE_ADD_COUNT: usize = 33;
const SCALE_DELETE_COUNT: usize = 33;

/// Edit/delete index bases kept disjoint: edits occupy `file_000000..`, deletes
/// `file_001000..` so no path is both modified and deleted (`ModifyDelete` conflict).
const SCALE_EDIT_BASE: usize = 0;
const SCALE_DELETE_BASE: usize = 1_000;

/// Unchanged entries expected after the 100 mutations: 500,000 baseline paths minus
/// the 34 edited and 33 deleted ones (adds have no baseline row and never count).
const SCALE_UNCHANGED_EXPECTED: usize = SCALE_ENTRY_COUNT - SCALE_EDIT_COUNT - SCALE_DELETE_COUNT;

/// Rows persisted per fenced `baseline_entries` batch.
const BASELINE_BATCH: usize = 5_000;

/// Generous wall-clock budget per phase. The point of this harness is detecting
/// quadratic blowups and unbounded memory growth, not enforcing CI-precise timings;
/// recorded baseline numbers live in `docs/scale-budget.md`.
const PHASE_BUDGET: Duration = Duration::from_secs(900);

fn payload(seed: u8) -> Vec<u8> {
    vec![seed.wrapping_mul(31).wrapping_add(7); 32]
}

fn edited_payload(seed: u8) -> Vec<u8> {
    vec![seed.wrapping_mul(17).wrapping_add(101); 48]
}

fn seed_u8(value: usize) -> u8 {
    u8::try_from(value % 251).expect("masked to u8")
}

/// Reporting-only f64 conversion for entry counts (no precision-critical math).
#[allow(clippy::cast_precision_loss)]
fn count_f64(value: u64) -> f64 {
    value as f64
}

// ============================================================================
// Fast default regression (no #[ignore]) — runs in standard cargo test CI.
// ============================================================================

#[tokio::test]
async fn unchanged_rows_omitted_from_plan_decisions_and_audit_by_default() {
    let harness = ChaosHarness::new(
        "scale-budget-fast",
        JobConfig::default(),
        EndpointCapabilities::linux_ext4(),
        EndpointCapabilities::linux_ext4(),
    );

    for i in 0..FAST_ENTRIES {
        let path = rp(&format!("file_{i:02}.bin"));
        harness
            .left
            .seed_file(&path, payload(seed_u8(i)), SEED_TS)
            .expect("seed left");
        harness
            .right
            .seed_file(&path, payload(seed_u8(i)), SEED_TS)
            .expect("seed right");
    }

    // Run 1 establishes the baseline (Left -> Right copies).
    let first = harness.sync_at(SEED_TS).await.expect("first sync");
    assert_eq!(first.actions_executed, FAST_ENTRIES);

    // Default planning summarizes unchanged rows without materializing per-path
    // decisions (SPEC §13: `DiffPlan.decisions` omits unchanged rows).
    let plan = harness.plan_at(SEED_TS + 1_000).await.expect("plan");
    assert_eq!(plan.diff_plan.unchanged_count, FAST_ENTRIES);
    assert_eq!(plan.diff_plan.actions.len(), 0);
    assert!(
        plan.diff_plan
            .decisions
            .iter()
            .all(|d| d.reason != DecisionReason::UnchangedBothSides),
        "DiffPlan.decisions must omit UnchangedBothSides rows by default"
    );

    // Default execution records the summary count in `sync_runs.unchanged_count`
    // and persists NO UnchangedBothSides audit rows.
    let second = harness.sync_at(SEED_TS + 2_000).await.expect("second sync");
    assert_eq!(second.actions_executed, 0);
    assert_eq!(second.run.counters.unchanged_count, FAST_ENTRIES as u64);
    let audit = harness.audit_events_for_run(&second.run.run_id);
    assert!(
        audit
            .iter()
            .all(|e| e.decision_reason != DecisionReason::UnchangedBothSides),
        "run_audit_events must omit UnchangedBothSides rows by default"
    );
    assert!(
        audit.len() <= FAST_ENTRIES,
        "audit rows must stay proportional to changed entries, got {}",
        audit.len()
    );

    // Verbose diagnostics explicitly materialize unchanged rows.
    let mut verbose = harness.options_at(SEED_TS + 3_000);
    verbose.verbose_decisions = true;
    let third = harness
        .sync_with_options(verbose)
        .await
        .expect("verbose sync");
    let verbose_audit = harness.audit_events_for_run(&third.run.run_id);
    assert_eq!(
        verbose_audit
            .iter()
            .filter(|e| e.decision_reason == DecisionReason::UnchangedBothSides)
            .count(),
        FAST_ENTRIES,
        "verbose diagnostics must materialize every unchanged row"
    );
}

// ============================================================================
// Opt-in 500,000-entry scale harness (#[ignore]; see docs/scale-budget.md).
// ============================================================================

/// Populates a `SCALE_ENTRY_COUNT`-entry `baseline_entries` + endpoint pair, applies
/// 100 mutations, and verifies steady-state + incremental sync stay bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "500k-entry scale harness: run manually or in nightly CI (docs/scale-budget.md)"]
#[allow(clippy::too_many_lines)]
async fn scale_500k_entries_steady_state_and_incremental_sync() {
    let harness = ChaosHarness::new(
        "scale-500k",
        JobConfig::default(),
        EndpointCapabilities::linux_ext4(),
        EndpointCapabilities::linux_ext4(),
    );

    // --- Phase 0: seed 500,000 identical entries on both sides -----------------
    let seed_started = Instant::now();
    let mut paths = Vec::with_capacity(SCALE_ENTRY_COUNT);
    for i in 0..SCALE_ENTRY_COUNT {
        let path = rp(&format!("file_{i:06}.bin"));
        let data = payload(seed_u8(i));
        harness
            .left
            .seed_file(&path, data.clone(), SEED_TS)
            .unwrap_or_else(|e| panic!("seed left {path}: {e}"));
        harness
            .right
            .seed_file(&path, data, SEED_TS)
            .unwrap_or_else(|e| panic!("seed right {path}: {e}"));
        paths.push(path);
    }
    let seed_elapsed = seed_started.elapsed();
    let seed_rate = count_f64(u64::try_from(SCALE_ENTRY_COUNT).expect("count fits u64"))
        / seed_elapsed.as_secs_f64().max(1e-9);
    eprintln!(
        "[scale-500k] seeded {SCALE_ENTRY_COUNT} entries per side in {seed_elapsed:.1?} ({seed_rate:.0} entries/s)"
    );

    // --- Build the canonical baseline from the paired seeded entries -----------
    let baseline_started = Instant::now();
    let mut mutations = Vec::with_capacity(SCALE_ENTRY_COUNT);
    for path in &paths {
        let left_entry = harness
            .left
            .stat(path)
            .await
            .expect("stat left")
            .expect("left");
        let right_entry = harness
            .right
            .stat(path)
            .await
            .expect("stat right")
            .expect("right");
        mutations.push(BaselineMutation::Upsert(BaselineEntry {
            path: path.clone(),
            kind: EntryKind::File,
            size: left_entry.size,
            left_file_id: left_entry.file_id.clone(),
            right_file_id: right_entry.file_id.clone(),
            left_mtime_ms: left_entry.mtime_ms,
            right_mtime_ms: right_entry.mtime_ms,
            left_etag: left_entry.etag.clone(),
            right_etag: right_entry.etag.clone(),
            left_ctag: left_entry.ctag.clone(),
            right_ctag: right_entry.ctag.clone(),
            hash: None,
            symlink_target: None,
            synced_at_ms: SEED_TS,
        }));
    }
    {
        let mut store = harness.store.lock().expect("lock store");
        let lease = store
            .acquire_lease(&harness.job.job_id, "scale-setup", 30_000, SEED_TS)
            .expect("acquire setup lease");
        for batch in mutations.chunks(BASELINE_BATCH) {
            store
                .apply_baseline_mutations(&lease, batch)
                .expect("apply baseline batch");
        }
        store.release_lease(&lease).expect("release setup lease");
    }
    drop(mutations);
    let baseline_elapsed = baseline_started.elapsed();
    eprintln!(
        "[scale-500k] loaded + persisted {SCALE_ENTRY_COUNT} baseline_entries rows in {baseline_elapsed:.1?}"
    );

    // --- Phase 1: steady-state plan must stay bounded at 500k entries ----------
    let plan_started = Instant::now();
    let steady_plan = harness
        .plan_at(SEED_TS + 60_000)
        .await
        .expect("steady plan");
    let plan_elapsed = plan_started.elapsed();
    assert!(
        steady_plan.diff_plan.actions.is_empty(),
        "steady-state plan emitted {} actions",
        steady_plan.diff_plan.actions.len()
    );
    assert_eq!(steady_plan.diff_plan.hash_requests.len(), 0);
    assert_eq!(
        steady_plan.diff_plan.unchanged_count, SCALE_ENTRY_COUNT,
        "steady-state unchanged_count must summarize all 500k entries"
    );
    assert!(
        steady_plan
            .diff_plan
            .decisions
            .iter()
            .all(|d| d.reason != DecisionReason::UnchangedBothSides),
        "DiffPlan.decisions must omit UnchangedBothSides rows at 500k scale"
    );
    assert!(plan_elapsed < PHASE_BUDGET, "steady plan exceeded budget");
    eprintln!(
        "[scale-500k] steady-state plan of 500k entries in {plan_elapsed:.1?} (actions = {}, conflicts = {}, issues = {}, decisions = {}, unchanged = {})",
        steady_plan.diff_plan.actions.len(),
        steady_plan.diff_plan.conflicts.len(),
        steady_plan.diff_plan.issues.len(),
        steady_plan.diff_plan.decisions.len(),
        steady_plan.diff_plan.unchanged_count
    );

    // --- Apply 100 mutations across the two sides -------------------------------
    for k in 0..SCALE_EDIT_COUNT {
        let idx = SCALE_EDIT_BASE + k;
        let path = rp(&format!("file_{idx:06}.bin"));
        harness
            .left
            .edit_file_in_place(&path, edited_payload(seed_u8(k)), SEED_TS + 10_000)
            .expect("edit left file");
    }
    for k in 0..SCALE_ADD_COUNT {
        let path = rp(&format!("added_{k:06}.bin"));
        harness
            .left
            .seed_file(&path, edited_payload(seed_u8(k + 100)), SEED_TS + 10_000)
            .expect("add left file");
    }
    for k in 0..SCALE_DELETE_COUNT {
        let idx = SCALE_DELETE_BASE + k;
        let path = rp(&format!("file_{idx:06}.bin"));
        let entry = harness
            .right
            .stat(&path)
            .await
            .expect("stat right for delete")
            .expect("right entry present for delete");
        harness
            .right
            .delete_entry_if_unchanged(&path, &ExpectedEntryState::from_entry(&entry))
            .await
            .expect("delete right file");
    }

    // --- Phase 2: incremental sync with 100 changed entries --------------------
    let sync_started = Instant::now();
    let outcome = harness
        .sync_with_options(harness.options_at(SEED_TS + 120_000))
        .await
        .expect("incremental sync");
    let sync_elapsed = sync_started.elapsed();
    assert!(
        sync_elapsed < PHASE_BUDGET,
        "incremental sync exceeded budget"
    );
    let changes = SCALE_EDIT_COUNT + SCALE_ADD_COUNT + SCALE_DELETE_COUNT;
    eprintln!(
        "[scale-500k] incremental sync of 500k entries ({changes} changes) in {sync_elapsed:.1?}"
    );

    // Diagnostics: action breakdown + counters (visible with --nocapture).
    let mut action_kinds: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for action in &outcome.plan.actions {
        let kind = match action {
            sumsync_model::Action::CreateDir { .. } => "CreateDir",
            sumsync_model::Action::CreateSymlink { .. } => "CreateSymlink",
            sumsync_model::Action::Copy { .. } => "Copy",
            sumsync_model::Action::Move { .. } => "Move",
            sumsync_model::Action::Delete { .. } => "Delete",
            sumsync_model::Action::ReplaceSubtree { .. } => "ReplaceSubtree",
            sumsync_model::Action::RecordBaselineOnly { .. } => "RecordBaselineOnly",
            sumsync_model::Action::RefreshFileIdOnly { .. } => "RefreshFileIdOnly",
            sumsync_model::Action::ForgetBaseline { .. } => "ForgetBaseline",
        };
        *action_kinds.entry(kind).or_default() += 1;
    }
    eprintln!(
        "[scale-500k] plan actions = {} {:?}; executed = {}, skipped_concurrent = {}, failed = {}, unchanged_count = {}",
        outcome.plan.actions.len(),
        action_kinds,
        outcome.actions_executed,
        outcome.actions_skipped_concurrent,
        outcome.actions_failed,
        outcome.run.counters.unchanged_count
    );

    assert_eq!(
        outcome.actions_executed, changes,
        "expected exactly the 100 mutated entries to execute"
    );
    assert_eq!(
        outcome.run.counters.unchanged_count, SCALE_UNCHANGED_EXPECTED as u64,
        "sync_runs.unchanged_count must record the exact unchanged summary"
    );

    // Audit stays proportional to CHANGED entries, never 500k rows.
    let audit = harness.audit_events_for_run(&outcome.run.run_id);
    assert!(
        audit
            .iter()
            .all(|e| e.decision_reason != DecisionReason::UnchangedBothSides),
        "run_audit_events must omit UnchangedBothSides rows at 500k scale"
    );
    assert!(
        audit.len() <= 2 * changes,
        "run_audit_events must stay proportional to changed entries, got {} rows",
        audit.len()
    );

    // Baseline converges: 33 deletions + 33 additions cancel out.
    {
        let store = harness.store.lock().expect("lock store");
        assert_eq!(
            store
                .count_baseline_entries(&harness.job.job_id)
                .expect("count baseline"),
            SCALE_ENTRY_COUNT,
            "baseline_entries must hold exactly 500k rows after convergence"
        );
    }

    // Spot-check convergence on the mutated entries.
    for k in 0..SCALE_EDIT_COUNT {
        let idx = SCALE_EDIT_BASE + k;
        let path = rp(&format!("file_{idx:06}.bin"));
        let right_entry = harness
            .right
            .stat(&path)
            .await
            .expect("stat right")
            .expect("edited entry propagated to Right");
        let expected_size = u64::try_from(edited_payload(seed_u8(k)).len()).expect("size fits u64");
        assert_eq!(
            right_entry.size, expected_size,
            "edited entry must have propagated to Right"
        );
    }
    for k in 0..SCALE_ADD_COUNT {
        let path = rp(&format!("added_{k:06}.bin"));
        assert!(
            harness
                .right
                .stat(&path)
                .await
                .expect("stat right")
                .is_some(),
            "added entry must exist on Right after sync"
        );
    }
    for k in 0..SCALE_DELETE_COUNT {
        let idx = SCALE_DELETE_BASE + k;
        let path = rp(&format!("file_{idx:06}.bin"));
        assert!(
            harness.left.stat(&path).await.expect("stat left").is_none(),
            "deleted entry must be gone from Left"
        );
        assert!(
            harness
                .right
                .stat(&path)
                .await
                .expect("stat right")
                .is_none(),
            "deleted entry must be gone from Right"
        );
    }

    // --- I1 idempotency at scale: a replan must emit 0 actions ------------------
    let replan_started = Instant::now();
    let replan = harness.plan_at(SEED_TS + 180_000).await.expect("I1 replan");
    let replan_elapsed = replan_started.elapsed();
    assert!(
        replan.diff_plan.actions.is_empty(),
        "I1 violated at 500k scale: replan emitted {} actions",
        replan.diff_plan.actions.len()
    );
    assert_eq!(
        replan.diff_plan.unchanged_count, SCALE_ENTRY_COUNT,
        "post-convergence replan must summarize all remaining entries as unchanged"
    );
    eprintln!("[scale-500k] I1 replan of 500k entries in {replan_elapsed:.1?}");
}
