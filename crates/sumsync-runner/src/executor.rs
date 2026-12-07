//! Core Local <-> Local execution orchestrator: two-layer locking, startup recovery prep,
//! two-pass hash planning, safety gating, journaled atomic execution, `PreCommitHook` TOCTOU
//! guards, `StreamHash`/`VerifyReadBack` verification, collision-free versioning, and audit logging.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sumsync_engine::{BaselineMap, PlanOptions};
use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, Conflict, ContentHash, DecisionReason, DiffPlan,
    EndpointCapabilities, EndpointSnapshot, EntryKind, ExecutionEvent, ExpectedEntryState,
    FileEntry, HashAlgorithm, IssueScope, IssueSeverity, JournalStatus, PlanIssue, RelPath,
    SafetyViolation, Side, VerifyPolicy,
};
use sumsync_state::{
    BaselineMutation, DEFAULT_LEASE_TTL_MS, EndpointCursor, JobLease, JobRecord, NewAuditEvent,
    NewJournalEntry, RetentionPolicy, RunStatus, StateError, StateStore, SyncRun, SyncRunCounters,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, StorageEndpoint, StorageError,
    case_file_name, job_prefix,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::crypto::{EnvelopeAadContext, UploadSessionCipher};
use crate::endpoint_config::EndpointConfig;
use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::lock::{FencedJobLock, current_unix_ms};
use crate::planner::{PlanOutcome, plan_endpoints};
use crate::reconcile::reconcile_startup_state;
use crate::stream::{HashingProgressStream, StreamHashState};
use crate::versioning::{ActiveVersioning, move_to_version_folder, prune_local_version_root};

/// Options controlling a [`sync_job`] or [`sync_endpoints`] execution run.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct SyncOptions {
    /// Non-interactive / unattended execution mode (daemon or `--non-interactive`).
    pub non_interactive: bool,
    /// Interactive-only single-run override for [`SafetyViolation::DeleteThresholdExceeded`].
    /// Forbidden when `non_interactive == true`.
    pub force_delete_override: bool,
    /// Interactive-only single-run confirmation for [`SafetyViolation::PossibleUnmountedRoot`].
    /// Forbidden when `non_interactive == true`.
    pub confirm_empty_root: bool,
    /// Materialize `UnchangedBothSides` rows into `DiffPlan::decisions` and `run_audit_events`.
    pub verbose_decisions: bool,
    /// Optional explicit directory for Layer-1 OS lock files (defaults to `<db_dir>/locks`).
    pub locks_dir_override: Option<PathBuf>,
    /// SQLite lease TTL in milliseconds (defaults to [`DEFAULT_LEASE_TTL_MS`]).
    pub lease_ttl_ms: i64,
    /// Optional deterministic timestamp override (Unix epoch ms) for tests.
    pub now_ms_override: Option<i64>,
    /// Optional AEAD cipher for encrypting/adopting resumable `upload_session_url_enc` envelopes.
    pub upload_cipher: Option<Arc<UploadSessionCipher>>,
    /// Retention policy for pruning historical terminal `sync_runs`, `transfer_journal`, and
    /// `run_audit_events` after a clean completed sync (default: 90 days / 200 runs).
    pub history_retention: RetentionPolicy,
    /// Cooperative cancellation token (e.g. wired to `SIGINT`/`SIGTERM`).
    pub cancel: CancellationToken,
    /// Structured [`ExecutionEvent`] sink.
    pub emitter: EventEmitter,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            non_interactive: false,
            force_delete_override: false,
            confirm_empty_root: false,
            verbose_decisions: false,
            locks_dir_override: None,
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms_override: None,
            upload_cipher: None,
            history_retention: RetentionPolicy::default(),
            cancel: CancellationToken::new(),
            emitter: EventEmitter::noop(),
        }
    }
}

impl SyncOptions {
    /// Validates mutually exclusive flag combinations before acquiring locks or touching endpoints.
    pub fn validate(&self) -> Result<(), RunnerError> {
        if self.non_interactive && self.force_delete_override {
            return Err(RunnerError::InvalidFlags(
                "--force-delete-override is interactive-only and cannot be combined with --non-interactive"
                    .to_owned(),
            ));
        }
        if self.non_interactive && self.confirm_empty_root {
            return Err(RunnerError::InvalidFlags(
                "--confirm-empty-root is interactive-only and cannot be combined with --non-interactive"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Summary returned by a completed or failed [`sync_job`] / [`sync_endpoints`] run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOutcome {
    pub run: SyncRun,
    pub plan: DiffPlan,
    pub actions_executed: usize,
    pub actions_skipped_concurrent: usize,
    pub actions_failed: usize,
    pub versions_pruned: usize,
    pub history_runs_pruned: usize,
}

/// Looks up a job by `name` first, then by `job_id`.
pub fn resolve_job(store: &StateStore, name_or_id: &str) -> Result<JobRecord, RunnerError> {
    if let Some(job) = store.get_job_by_name(name_or_id)? {
        return Ok(job);
    }
    if let Some(job) = store.get_job(name_or_id)? {
        return Ok(job);
    }
    Err(RunnerError::JobNotFound(name_or_id.to_owned()))
}

/// Runs a read-only dry-run preview (`sumsync plan`) for a persisted job without acquiring
/// write locks or mutating endpoints/baseline.
pub async fn plan_job(
    store: &StateStore,
    name_or_id: &str,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<(JobRecord, PlanOutcome), RunnerError> {
    let job = resolve_job(store, name_or_id)?;
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    let left = left_cfg.build_endpoint("left", &job.job_id, job.config.symlink_policy)?;
    let right = right_cfg.build_endpoint("right", &job.job_id, job.config.symlink_policy)?;
    let baseline = store.load_baseline(&job.job_id)?;
    let now_ms = current_unix_ms();

    let outcome = plan_endpoints(
        left.as_ref(),
        right.as_ref(),
        baseline,
        &job.config,
        now_ms,
        options,
        cancel,
        emitter,
    )
    .await?;

    emitter.emit(ExecutionEvent::PlanReady {
        actions: outcome.diff_plan.actions.len(),
        conflicts: outcome.diff_plan.conflicts.len(),
        issues: outcome.diff_plan.issues.len(),
        safety_violations: outcome.diff_plan.safety_violations.len(),
    });

    Ok((job, outcome))
}

/// Executes a persisted Local <-> Local sync job under two-layer mutual exclusion.
pub async fn sync_job(
    store: Arc<Mutex<StateStore>>,
    name_or_id: &str,
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    options.validate()?;

    let job = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        resolve_job(&guard, name_or_id)?
    };

    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    let left = left_cfg.build_endpoint("left", &job.job_id, job.config.symlink_policy)?;
    let right = right_cfg.build_endpoint("right", &job.job_id, job.config.symlink_policy)?;

    let local_roots = (
        left_cfg.local_path().map(PathBuf::from),
        right_cfg.local_path().map(PathBuf::from),
    );

    sync_endpoints_inner(store, &job, left, right, local_roots, options).await
}

/// Executes a sync run for `job` against arbitrary [`StorageEndpoint`] instances (used by both
/// [`sync_job`] and `MemoryEndpoint` chaos/integration test suites).
pub async fn sync_endpoints(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    options.validate()?;
    sync_endpoints_inner(store, job, left, right, (None, None), options).await
}

#[allow(clippy::too_many_lines)]
async fn sync_endpoints_inner(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<PathBuf>, Option<PathBuf>),
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    let run_started_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);

    // Phase 0: Acquire Layer-1 OS exclusive lock FIRST, Layer-2 SQLite fencing lease SECOND.
    let fenced_lock = FencedJobLock::acquire(
        &store,
        options.locks_dir_override.as_deref(),
        &job.job_id,
        options.lease_ttl_ms,
        run_started_ms,
        &options.cancel,
        &options.emitter,
    )?;
    let lease = fenced_lock.lease().clone();

    let exec_result = run_under_lease(
        &store,
        &lease,
        job,
        left,
        right,
        local_roots,
        run_started_ms,
        &options,
    )
    .await;

    // Always release Layer-2 SQLite lease before dropping Layer-1 OS lock.
    let (recorded_lease_loss, release_res) = fenced_lock.release(&store).await;
    if let Some((job_id, fencing_token)) = recorded_lease_loss {
        return Err(RunnerError::LeaseLost {
            job_id,
            fencing_token,
        });
    }
    let final_res = match (exec_result, release_res) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Ok(_), Err(release_err)) => Err(release_err),
        (Err(RunnerError::Cancelled), Err(err @ RunnerError::LeaseLost { .. })) => Err(err),
        (Err(exec_err), _) => Err(exec_err),
    };
    // Emit `ExecutionEvent::LeaseLost` when detected synchronously by a fenced SQLite write
    // or lease release before the background heartbeat fired (heartbeat already emitted when
    // `recorded_lease_loss` is `Some`).
    if let Err(RunnerError::LeaseLost {
        ref job_id,
        fencing_token,
    }) = final_res
    {
        options.emitter.emit(ExecutionEvent::LeaseLost {
            job_id: job_id.clone(),
            fencing_token,
        });
    }
    final_res
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_under_lease(
    store: &Arc<Mutex<StateStore>>,
    lease: &JobLease,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<PathBuf>, Option<PathBuf>),
    run_started_ms: i64,
    options: &SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    let run_id = Uuid::new_v4().to_string();

    // Start new `sync_runs` row in `Reconciling` status stamped with our active fencing_token
    // BEFORE running Startup Reconciliation so recovery audit events (e.g. Case C) attach cleanly
    // to this run without colliding with `abort_interrupted_runs` (which only aborts `< token`).
    {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .start_sync_run(lease, &run_id, RunStatus::Reconciling, run_started_ms)
            .map_err(RunnerError::from_state)?;
    }

    let mut reconcile_audit_events: Vec<NewAuditEvent> = Vec::new();
    let mut audit_seq = 1u64;

    // Phase 0b: Full Startup Reconciliation matrix (pre-step swap/case recovery, Cases A/B/C,
    // compound `action_group_id` recovery, and orphan `.sumsync.tmp.*` cleanup).
    if let Err(err) = reconcile_startup_state(
        store,
        lease,
        job,
        left.as_ref(),
        right.as_ref(),
        run_started_ms,
        &options.cancel,
        &mut reconcile_audit_events,
        &mut audit_seq,
        &options.emitter,
    )
    .await
    {
        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        if !reconcile_audit_events.is_empty() {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = guard.record_audit_events(
                lease,
                &run_id,
                &reconcile_audit_events,
                options.verbose_decisions,
            );
        }
        let status = if matches!(err, RunnerError::Cancelled) {
            RunStatus::Aborted
        } else {
            RunStatus::Failed
        };
        let _ = finalize_run_record(
            store,
            lease,
            &run_id,
            status,
            SyncRunCounters::default(),
            Some(&err.to_string()),
            finish_ms,
            &options.emitter,
        );
        return Err(err);
    }

    // Transition `Reconciling -> Running`.
    {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .update_sync_run(
                lease,
                &run_id,
                RunStatus::Running,
                SyncRunCounters::default(),
                None,
                None,
            )
            .map_err(RunnerError::from_state)?;
    }

    let baseline = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.load_baseline(&job.job_id)?
    };

    // Phase 1 + 2: Fresh scan & two-pass hash comparison loop strictly under the job lock.
    let plan_res = plan_endpoints(
        left.as_ref(),
        right.as_ref(),
        baseline,
        &job.config,
        run_started_ms,
        PlanOptions {
            unattended: options.non_interactive,
            verbose_decisions: options.verbose_decisions,
        },
        &options.cancel,
        &options.emitter,
    )
    .await;

    let plan_outcome = match plan_res {
        Ok(outcome) => outcome,
        Err(err) => {
            let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
            if !reconcile_audit_events.is_empty() {
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = guard.record_audit_events(
                    lease,
                    &run_id,
                    &reconcile_audit_events,
                    options.verbose_decisions,
                );
            }
            let status = if matches!(err, RunnerError::Cancelled) {
                RunStatus::Aborted
            } else {
                RunStatus::Failed
            };
            let _ = finalize_run_record(
                store,
                lease,
                &run_id,
                status,
                SyncRunCounters::default(),
                Some(&err.to_string()),
                finish_ms,
                &options.emitter,
            );
            return Err(err);
        }
    };

    options.emitter.emit(ExecutionEvent::PlanReady {
        actions: plan_outcome.diff_plan.actions.len(),
        conflicts: plan_outcome.diff_plan.conflicts.len(),
        issues: plan_outcome.diff_plan.issues.len(),
        safety_violations: plan_outcome.diff_plan.safety_violations.len(),
    });

    execute_filtered_plan_under_lease(
        store,
        lease,
        job,
        &run_id,
        left,
        right,
        local_roots,
        run_started_ms,
        plan_outcome,
        reconcile_audit_events,
        audit_seq,
        options.upload_cipher.is_some(),
        HashMap::new(),
        options,
    )
    .await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn execute_filtered_plan_under_lease(
    store: &Arc<Mutex<StateStore>>,
    lease: &JobLease,
    job: &JobRecord,
    run_id: &str,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<PathBuf>, Option<PathBuf>),
    run_started_ms: i64,
    plan_outcome: PlanOutcome,
    mut initial_audit_events: Vec<NewAuditEvent>,
    mut audit_seq: u64,
    prune_unadopted_resumables: bool,
    fallback_conflicts: HashMap<RelPath, Conflict>,
    options: &SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    let job8 = job_prefix(&job.job_id);
    let active_versioning =
        ActiveVersioning::from_policy(&job.config.versioning, run_started_ms, run_id);
    let diff_plan = plan_outcome.diff_plan;

    // Record endpoint root fingerprints / full-scan timestamps.
    record_endpoint_cursors(
        store,
        lease,
        &plan_outcome.left_root,
        &plan_outcome.right_root,
        run_started_ms,
    )?;

    // Phase 3: Safety & Preview Gate.
    if let Some((blocking_violations, reason)) = evaluate_safety_gate(&diff_plan, options) {
        options.emitter.emit(ExecutionEvent::SafetyBlocked {
            violations: blocking_violations.clone(),
        });

        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        let blocked_events = build_plan_audit_events(
            &diff_plan,
            &mut audit_seq,
            finish_ms,
            true,
            options.verbose_decisions,
        );
        initial_audit_events.extend(blocked_events);
        if !initial_audit_events.is_empty() {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = guard.record_audit_events(
                lease,
                run_id,
                &initial_audit_events,
                options.verbose_decisions,
            );
        }

        let counters = SyncRunCounters {
            unchanged_count: diff_plan.unchanged_count as u64,
            conflicts_count: diff_plan.conflicts.len() as u64,
            ..SyncRunCounters::default()
        };
        let _ = finalize_run_record(
            store,
            lease,
            run_id,
            RunStatus::Aborted,
            counters,
            Some(&reason),
            finish_ms,
            &options.emitter,
        );

        return Err(RunnerError::SafetyBlocked {
            violations: blocking_violations,
            reason,
        });
    }

    // Phase 4: Pre-execution transfer journal materialization (`Pending`) + clean
    // `resumable` -> `superseded` adoption into this run via `resumed_from_op_id` (§7.4).
    let planned_ops: Vec<(usize, String, Action)> = diff_plan
        .actions
        .iter()
        .enumerate()
        .map(|(idx, action)| (idx, Uuid::new_v4().to_string(), action.clone()))
        .collect();

    let mut adopted_resumes: HashMap<String, ResumeContext> = HashMap::new();
    let mut non_adopted_entries: Vec<NewJournalEntry> = Vec::new();

    for (idx, op_id, action) in &planned_ops {
        let mut entry = build_pending_journal_entry(
            run_id,
            *idx as u64,
            op_id,
            action,
            &plan_outcome.left_snapshot,
            &plan_outcome.right_snapshot,
            run_started_ms,
        );

        let mut adopted = false;
        if let (Action::Copy { from, to, path, .. }, Some(cipher)) =
            (action, options.upload_cipher.as_ref())
        {
            let prior = {
                let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard.find_latest_resumable_upload(&job.job_id, path)?
            };
            if let Some(old_op) = prior {
                let same_dir = matches!(
                    old_op.action,
                    Action::Copy { from: f, to: t, .. } if f == *from && t == *to
                );
                let src_matches = old_op.source_pre_state.is_some()
                    && old_op.source_pre_state == entry.source_pre_state
                    && old_op.source_pre_state.as_ref().is_some_and(|s| s.exists);
                let unexpired = old_op
                    .session_expires_ms
                    .is_some_and(|exp| exp > run_started_ms);

                if same_dir && src_matches && unexpired {
                    if let (Some(old_enc), Some(exp)) = (
                        old_op.upload_session_url_enc.as_deref(),
                        old_op.session_expires_ms,
                    ) {
                        let old_aad =
                            EnvelopeAadContext::new(&job.job_id, &old_op.run_id, &old_op.op_id);
                        let new_aad = EnvelopeAadContext::new(&job.job_id, run_id, op_id);
                        match cipher.reencrypt_for_adoption(old_enc, &old_aad, &new_aad) {
                            Ok((secret_url, fresh_enc)) => {
                                entry.resumed_from_op_id = Some(old_op.op_id.clone());
                                entry.upload_session_url_enc = Some(fresh_enc);
                                entry.session_expires_ms = Some(exp);
                                entry.bytes_transferred = old_op.bytes_transferred;
                                let mut guard =
                                    store.lock().unwrap_or_else(PoisonError::into_inner);
                                guard
                                    .adopt_resumable_upload(
                                        lease,
                                        &old_op.op_id,
                                        &entry,
                                        run_started_ms,
                                    )
                                    .map_err(RunnerError::from_state)?;
                                adopted_resumes.insert(
                                    op_id.clone(),
                                    ResumeContext {
                                        upload_session_url: secret_url,
                                        bytes_transferred: old_op.bytes_transferred,
                                        session_expires_ms: exp,
                                    },
                                );
                                adopted = true;
                            }
                            Err(err) => {
                                warn!(
                                    old_op_id = %old_op.op_id,
                                    path = %path,
                                    error = %err,
                                    "failed to decrypt resumable upload envelope; aborting stale session"
                                );
                                transition_journal(
                                    store,
                                    lease,
                                    &old_op.op_id,
                                    JournalStatus::Aborted,
                                    Some("could not decrypt resumable upload session envelope"),
                                    run_started_ms,
                                )?;
                            }
                        }
                    }
                }
            }
        }

        if !adopted {
            non_adopted_entries.push(entry);
        }
    }

    if !non_adopted_entries.is_empty() {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .insert_journal_entries(lease, &non_adopted_entries)
            .map_err(RunnerError::from_state)?;
    }

    // Abort any remaining prior `resumable` rows that are expired, OR (only on a full run with an
    // active `upload_cipher`) no longer needed in the fresh plan, clearing `upload_session_url_enc`
    // (§7.4). Filtered conflict-only runs and runs without an `upload_cipher` NEVER wipe valid
    // unexpired resumable sessions (B5).
    let stale_resumables = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.list_journal_entries_by_status(&job.job_id, JournalStatus::Resumable)?
    };
    for old_res in stale_resumables {
        let expired = old_res
            .session_expires_ms
            .is_none_or(|exp| exp <= run_started_ms);
        if expired || prune_unadopted_resumables {
            transition_journal(
                store,
                lease,
                &old_res.op_id,
                JournalStatus::Aborted,
                Some("aborted expired, source-changed, or unneeded resumable upload session"),
                run_started_ms,
            )?;
        }
    }

    // Group accounting for atomic `action_group_id` baseline commits and count-tracked follow-up
    // maps (distinguishing target mutations from leaf move sources so exact-path swaps and move
    // chains never suppress baseline commits).
    let mut group_remaining: HashMap<String, usize> = HashMap::new();
    let mut pending_target_ops: HashMap<(Side, RelPath), usize> = HashMap::new();
    let mut pending_leaf_move_from: HashMap<(Side, RelPath), usize> = HashMap::new();
    for (_, _, action) in &planned_ops {
        if let Some(gid) = action.action_group_id() {
            *group_remaining.entry(gid.to_owned()).or_insert(0) += 1;
        }
        match action {
            Action::Copy { to, path, .. } => {
                *pending_target_ops.entry((*to, path.clone())).or_insert(0) += 1;
            }
            Action::CreateSymlink { side, path, .. } | Action::Delete { side, path, .. } => {
                *pending_target_ops.entry((*side, path.clone())).or_insert(0) += 1;
            }
            Action::Move {
                side, from, kind, ..
            } if *kind != EntryKind::Directory => {
                *pending_leaf_move_from
                    .entry((*side, from.clone()))
                    .or_insert(0) += 1;
            }
            _ => {}
        }
    }

    let mut ctx = ExecutionContext {
        store,
        lease,
        job,
        run_id,
        job8: &job8,
        left,
        right,
        left_caps: plan_outcome.left_caps,
        right_caps: plan_outcome.right_caps,
        left_snapshot: plan_outcome.left_snapshot,
        right_snapshot: plan_outcome.right_snapshot,
        live_baseline: plan_outcome.baseline,
        versioning: active_versioning.as_ref(),
        options,
        adopted_resumes,
        group_remaining,
        group_mutations: HashMap::new(),
        failed_groups: HashSet::new(),
        pending_target_ops,
        pending_leaf_move_from,
        refreshed_etags: HashMap::new(),
        swap_origins: HashMap::new(),
        swap_baseline_snapshot: HashMap::new(),
        counters: SyncRunCounters {
            unchanged_count: diff_plan.unchanged_count as u64,
            conflicts_count: diff_plan.conflicts.len() as u64,
            ..SyncRunCounters::default()
        },
        actions_executed: 0,
        actions_skipped_concurrent: 0,
        actions_failed: 0,
        first_error: None,
        audit_events: initial_audit_events,
        audit_seq,
        action_reasons: map_action_reasons(&diff_plan),
    };

    // Execute planned actions in deterministic 5-stage + baseline order.
    let mut cancelled = false;
    let mut unresolved_fallback_roots: HashSet<RelPath> = HashSet::new();
    let record_unresolved_fallback =
        |action: &Action,
         fallback_conflicts: &HashMap<RelPath, Conflict>,
         unresolved: &mut HashSet<RelPath>| {
            let p = action.primary_path();
            for root in fallback_conflicts.keys() {
                if p == root || p.is_descendant_of(root) {
                    unresolved.insert(root.clone());
                }
            }
        };
    for (op_index, op_id, action) in planned_ops {
        ctx.consume_pending_op(&action);

        if options.cancel.is_cancelled() {
            cancelled = true;
            record_unresolved_fallback(
                &action,
                &fallback_conflicts,
                &mut unresolved_fallback_roots,
            );
            let now_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
            // B5: If this unstarted `Pending` op adopted a valid unexpired resumable upload
            // session in Phase 4, preserve it as `Resumable` instead of wiping its session URL!
            if let Some(cp) = ctx.adopted_resumes.remove(&op_id) {
                if cp.session_expires_ms > now_ms {
                    let res = {
                        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.mark_journal_resumable(
                            lease,
                            &op_id,
                            None,
                            cp.session_expires_ms,
                            cp.bytes_transferred,
                            Some("preserved adopted resumable session on pre-start cancellation"),
                            now_ms,
                        )
                    };
                    if let Err(err @ StateError::LeaseLost { .. }) = res {
                        return Err(RunnerError::from_state(err));
                    }
                    continue;
                }
            }
            if let Err(err @ RunnerError::LeaseLost { .. }) = transition_journal(
                store,
                lease,
                &op_id,
                JournalStatus::Aborted,
                Some("run cancelled before starting operation"),
                now_ms,
            ) {
                return Err(err);
            }
            continue;
        }

        if let Some(gid) = action.action_group_id() {
            if ctx.failed_groups.contains(gid) {
                record_unresolved_fallback(
                    &action,
                    &fallback_conflicts,
                    &mut unresolved_fallback_roots,
                );
                let now_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                if let Err(err @ RunnerError::LeaseLost { .. }) = transition_journal(
                    store,
                    lease,
                    &op_id,
                    JournalStatus::Aborted,
                    Some("skipped because an earlier step in action_group failed"),
                    now_ms,
                ) {
                    return Err(err);
                }
                ctx.push_action_audit(
                    op_index,
                    &action,
                    AuditOutcome::Skipped,
                    Some("skipped due to failed action_group prerequisite"),
                    now_ms,
                );
                continue;
            }
        }

        // Transition Pending -> InProgress inside SQLite (fencing-token check BEFORE endpoint I/O).
        let step_now_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        match transition_journal(
            store,
            lease,
            &op_id,
            JournalStatus::InProgress,
            None,
            step_now_ms,
        ) {
            Ok(()) => {}
            Err(err @ RunnerError::LeaseLost { .. }) => {
                return Err(err);
            }
            Err(err) => return Err(err),
        }

        options.emitter.emit(ExecutionEvent::ActionStarted {
            op_index,
            op_id: op_id.clone(),
            path: action.primary_path().clone(),
        });

        match ctx.execute_single_action(op_index, &op_id, &action).await {
            Ok(OpOutcome::Executed) => {
                ctx.actions_executed += 1;
                options.emitter.emit(ExecutionEvent::ActionCompleted {
                    op_index,
                    op_id: op_id.clone(),
                    path: action.primary_path().clone(),
                });
            }
            Ok(OpOutcome::PausedResumable {
                cancelled: was_cancelled,
                reason,
            }) => {
                // Journal row was ALREADY transitioned to `JournalStatus::Resumable` preserving
                // its encrypted upload session; do NOT overwrite with `Aborted` or `Failed`!
                ctx.mark_group_failed(&action);
                record_unresolved_fallback(
                    &action,
                    &fallback_conflicts,
                    &mut unresolved_fallback_roots,
                );
                let now_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                if was_cancelled {
                    cancelled = true;
                    ctx.push_action_audit(
                        op_index,
                        &action,
                        AuditOutcome::Skipped,
                        Some(&reason),
                        now_ms,
                    );
                } else {
                    ctx.actions_failed += 1;
                    if ctx.first_error.is_none() {
                        ctx.first_error = Some(reason.clone());
                    }
                    ctx.push_action_audit(
                        op_index,
                        &action,
                        AuditOutcome::Failed,
                        Some(&reason),
                        now_ms,
                    );
                }
            }
            Ok(OpOutcome::SkippedConcurrent { side, reason }) => {
                ctx.actions_skipped_concurrent += 1;
                ctx.mark_group_failed(&action);
                record_unresolved_fallback(
                    &action,
                    &fallback_conflicts,
                    &mut unresolved_fallback_roots,
                );
                let now_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                transition_journal(
                    store,
                    lease,
                    &op_id,
                    JournalStatus::Aborted,
                    Some(&reason),
                    now_ms,
                )?;
                options
                    .emitter
                    .emit(ExecutionEvent::SkippedConcurrentModification {
                        op_id: op_id.clone(),
                        side,
                        path: action.primary_path().clone(),
                    });
                ctx.push_action_audit(
                    op_index,
                    &action,
                    AuditOutcome::Skipped,
                    Some(&reason),
                    now_ms,
                );
            }
            Err(err @ RunnerError::LeaseLost { .. }) => {
                return Err(err);
            }
            Err(RunnerError::Cancelled) => {
                cancelled = true;
                ctx.mark_group_failed(&action);
                record_unresolved_fallback(
                    &action,
                    &fallback_conflicts,
                    &mut unresolved_fallback_roots,
                );
                let now_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                if let Err(err @ RunnerError::LeaseLost { .. }) = transition_journal(
                    store,
                    lease,
                    &op_id,
                    JournalStatus::Aborted,
                    Some("cancelled during execution"),
                    now_ms,
                ) {
                    return Err(err);
                }
                ctx.push_action_audit(
                    op_index,
                    &action,
                    AuditOutcome::Skipped,
                    Some("cancelled during execution"),
                    now_ms,
                );
            }
            Err(err) => {
                ctx.actions_failed += 1;
                ctx.mark_group_failed(&action);
                record_unresolved_fallback(
                    &action,
                    &fallback_conflicts,
                    &mut unresolved_fallback_roots,
                );
                let err_msg = err.to_string();
                if ctx.first_error.is_none() {
                    ctx.first_error = Some(err_msg.clone());
                }
                let now_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                // Uncertain-outcome errors (`Transient` / `Throttled`, including dual-write
                // `crash_after_write_before_ack` and post-commit timeouts) MUST transition to
                // `ReconcileRequired` so Startup Reconciliation inspects target state on the next
                // run (`docs/specs/state.md` §7.4). Deterministic failures transition to `Failed`.
                let next_status = if matches!(
                    err,
                    RunnerError::Storage(
                        StorageError::Transient(_) | StorageError::Throttled { .. }
                    )
                ) {
                    JournalStatus::ReconcileRequired
                } else {
                    JournalStatus::Failed
                };
                transition_journal(store, lease, &op_id, next_status, Some(&err_msg), now_ms)?;
                if matches!(
                    err,
                    RunnerError::Storage(StorageError::VerificationMismatch { .. })
                ) {
                    options.emitter.emit(ExecutionEvent::VerificationFailed {
                        op_id: op_id.clone(),
                        path: action.primary_path().clone(),
                        reason: err_msg.clone(),
                    });
                }
                ctx.push_action_audit(
                    op_index,
                    &action,
                    AuditOutcome::Failed,
                    Some(&err_msg),
                    now_ms,
                );
                warn!(op_id = %op_id, path = %action.primary_path(), error = %err_msg, "sync operation failed");
            }
        }
    }

    // Best-effort no-clobber rollback of any `.sumsync.swap.*` entries still evacuated
    // (e.g., if cancellation or a mid-cycle error interrupted a swap cycle before Leg 2 ran).
    ctx.rollback_all_stranded_swaps().await;

    // Append audit events for conflicts, blocking issues, and non-action path decisions.
    let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
    let plan_events = build_plan_audit_events(
        &diff_plan,
        &mut ctx.audit_seq,
        finish_ms,
        false,
        options.verbose_decisions,
    );
    ctx.audit_events.extend(plan_events);

    // B4: Re-record any targeted conflict whose resolution failed, skipped, or was cancelled so
    // `sumsync conflicts list` never hides still-unresolved conflicts.
    if !unresolved_fallback_roots.is_empty() {
        let mut sorted_roots: Vec<RelPath> = unresolved_fallback_roots.into_iter().collect();
        sorted_roots.sort();
        for root in sorted_roots {
            if let Some(conflict) = fallback_conflicts.get(&root) {
                let seq = ctx.audit_seq;
                ctx.audit_seq += 1;
                ctx.counters.conflicts_count += 1;
                ctx.audit_events.push(NewAuditEvent {
                    seq,
                    rel_path: conflict.path.clone(),
                    decision_reason: DecisionReason::ConflictDetected(conflict.kind.clone()),
                    action_summary: None,
                    outcome: AuditOutcome::Conflict,
                    detail_json: serde_json::to_string(conflict).ok(),
                    timestamp_ms: finish_ms,
                });
            }
        }
    }

    if !ctx.audit_events.is_empty() {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .record_audit_events(lease, run_id, &ctx.audit_events, options.verbose_decisions)
            .map_err(RunnerError::from_state)?;
    }

    let final_status = if cancelled {
        RunStatus::Aborted
    } else if ctx.actions_failed > 0 {
        RunStatus::Failed
    } else {
        RunStatus::Completed
    };

    let error_summary = if cancelled {
        Some("sync run cancelled".to_owned())
    } else {
        ctx.first_error.clone()
    };

    let run = finalize_run_record(
        store,
        lease,
        run_id,
        final_status,
        ctx.counters,
        error_summary.as_deref(),
        finish_ms,
        &options.emitter,
    )?;

    // Retention cleanup (versions + SQLite journal/audit history) runs ONLY after a sync finishes
    // with status `'completed'` and zero errors (§8.4 & §13), while our fencing lease is still held (I12).
    let mut versions_pruned = 0usize;
    let mut history_runs_pruned = 0usize;
    if final_status == RunStatus::Completed
        && ctx.actions_failed == 0
        && ctx.verify_lease_held().is_ok()
    {
        if let Some(ref active) = active_versioning {
            for root in [&local_roots.0, &local_roots.1].into_iter().flatten() {
                let root_owned = root.clone();
                let folder_name = active.folder_name.clone();
                let retention_days = active.retention_days;
                match tokio::task::spawn_blocking(move || {
                    prune_local_version_root(&root_owned, &folder_name, retention_days, finish_ms)
                })
                .await
                {
                    Ok(Ok(n)) => versions_pruned += n,
                    Ok(Err(err)) => {
                        warn!(root = %root.display(), error = %err, "version retention cleanup failed");
                    }
                    Err(join_err) => {
                        warn!(root = %root.display(), error = %join_err, "version retention cleanup task failed");
                    }
                }
            }
        }

        // Prune expired historical terminal `sync_runs` (cascading journal & audit rows),
        // NEVER pruning active, `reconcile_required`, or `resumable` rows (`StateStore::prune_history`).
        let prune_res = {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.prune_history(lease, &options.history_retention, finish_ms)
        };
        match prune_res {
            Ok(stats) => history_runs_pruned = stats.runs_deleted,
            Err(err @ StateError::LeaseLost { .. }) => return Err(RunnerError::from_state(err)),
            Err(err) => {
                warn!(job_id = %job.job_id, error = %err, "journal/audit history retention pruning failed");
            }
        }
    }

    info!(
        run_id = %run.run_id,
        status = %run.status.as_str(),
        copied = run.counters.files_copied,
        moved = run.counters.files_moved,
        deleted = run.counters.files_deleted,
        conflicts = run.counters.conflicts_count,
        "sync run finished"
    );

    if cancelled {
        return Err(RunnerError::Cancelled);
    }

    Ok(SyncOutcome {
        run,
        plan: diff_plan,
        actions_executed: ctx.actions_executed,
        actions_skipped_concurrent: ctx.actions_skipped_concurrent,
        actions_failed: ctx.actions_failed,
        versions_pruned,
        history_runs_pruned,
    })
}

enum OpOutcome {
    Executed,
    SkippedConcurrent { side: Side, reason: String },
    PausedResumable { cancelled: bool, reason: String },
}

struct ExecutionContext<'a> {
    store: &'a Arc<Mutex<StateStore>>,
    lease: &'a JobLease,
    job: &'a JobRecord,
    run_id: &'a str,
    job8: &'a str,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    left_caps: EndpointCapabilities,
    right_caps: EndpointCapabilities,
    left_snapshot: EndpointSnapshot,
    right_snapshot: EndpointSnapshot,
    live_baseline: BaselineMap,
    versioning: Option<&'a ActiveVersioning>,
    options: &'a SyncOptions,
    adopted_resumes: HashMap<String, ResumeContext>,
    group_remaining: HashMap<String, usize>,
    group_mutations: HashMap<String, Vec<BaselineMutation>>,
    failed_groups: HashSet<String>,
    pending_target_ops: HashMap<(Side, RelPath), usize>,
    pending_leaf_move_from: HashMap<(Side, RelPath), usize>,
    refreshed_etags: HashMap<(Side, RelPath), (Option<String>, Option<String>)>,
    swap_origins: HashMap<(Side, RelPath), RelPath>,
    swap_baseline_snapshot: HashMap<RelPath, BaselineEntry>,
    counters: SyncRunCounters,
    actions_executed: usize,
    actions_skipped_concurrent: usize,
    actions_failed: usize,
    first_error: Option<String>,
    audit_events: Vec<NewAuditEvent>,
    audit_seq: u64,
    action_reasons: HashMap<usize, DecisionReason>,
}

impl ExecutionContext<'_> {
    fn endpoint(&self, side: Side) -> Arc<dyn StorageEndpoint> {
        match side {
            Side::Left => Arc::clone(&self.left),
            Side::Right => Arc::clone(&self.right),
        }
    }

    fn caps(&self, side: Side) -> &EndpointCapabilities {
        match side {
            Side::Left => &self.left_caps,
            Side::Right => &self.right_caps,
        }
    }

    fn snapshot(&self, side: Side) -> &EndpointSnapshot {
        match side {
            Side::Left => &self.left_snapshot,
            Side::Right => &self.right_snapshot,
        }
    }

    fn snapshot_mut(&mut self, side: Side) -> &mut EndpointSnapshot {
        match side {
            Side::Left => &mut self.left_snapshot,
            Side::Right => &mut self.right_snapshot,
        }
    }

    fn now_ms(&self) -> i64 {
        self.options.now_ms_override.unwrap_or_else(current_unix_ms)
    }

    fn mark_group_failed(&mut self, action: &Action) {
        if let Some(gid) = action.action_group_id() {
            self.failed_groups.insert(gid.to_owned());
            self.group_mutations.remove(gid);
        }
    }

    fn consume_pending_op(&mut self, action: &Action) {
        let decrement = |map: &mut HashMap<(Side, RelPath), usize>, side: Side, path: &RelPath| {
            let key = (side, path.clone());
            if let Some(cnt) = map.get_mut(&key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&key);
                }
            }
        };
        match action {
            Action::Copy { to, path, .. } => decrement(&mut self.pending_target_ops, *to, path),
            Action::CreateSymlink { side, path, .. } | Action::Delete { side, path, .. } => {
                decrement(&mut self.pending_target_ops, *side, path);
            }
            Action::Move {
                side, from, kind, ..
            } if *kind != EntryKind::Directory => {
                decrement(&mut self.pending_leaf_move_from, *side, from);
            }
            _ => {}
        }
    }

    fn has_pending_target_op(&self, side: Side, path: &RelPath) -> bool {
        self.pending_target_ops
            .get(&(side, path.clone()))
            .copied()
            .unwrap_or(0)
            > 0
    }

    fn has_pending_descendant_followup(&self, side: Side, path: &RelPath) -> bool {
        self.has_pending_target_op(side, path)
            || self
                .pending_leaf_move_from
                .get(&(side, path.clone()))
                .copied()
                .unwrap_or(0)
                > 0
    }

    fn complete_op_and_maybe_commit(
        &mut self,
        op_id: &str,
        action: &Action,
        mutations: Vec<BaselineMutation>,
    ) -> Result<(), RunnerError> {
        let now_ms = self.now_ms();
        let to_commit = if let Some(gid) = action.action_group_id() {
            self.group_mutations
                .entry(gid.to_owned())
                .or_default()
                .extend(mutations);
            let remaining = self.group_remaining.get_mut(gid).map_or(0, |rem| {
                *rem = rem.saturating_sub(1);
                *rem
            });
            if remaining == 0 {
                self.group_mutations.remove(gid).unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            mutations
        };

        {
            let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .complete_journal_op_with_baseline(
                    self.lease,
                    op_id,
                    JournalStatus::Done,
                    &to_commit,
                    now_ms,
                )
                .map_err(RunnerError::from_state)?;
        }

        // Keep in-memory baseline mirror aligned with committed SQLite mutations.
        for mutation in to_commit {
            match mutation {
                BaselineMutation::Upsert(entry) => {
                    self.live_baseline.insert(entry.path.clone(), entry);
                }
                BaselineMutation::Delete(path) => {
                    self.live_baseline.remove(&path);
                }
                BaselineMutation::RefreshFileIds {
                    path,
                    left_file_id,
                    right_file_id,
                    synced_at_ms,
                } => {
                    if let Some(existing) = self.live_baseline.get_mut(&path) {
                        existing.left_file_id = left_file_id;
                        existing.right_file_id = right_file_id;
                        existing.synced_at_ms = synced_at_ms;
                    }
                }
            }
        }

        Ok(())
    }

    fn push_action_audit(
        &mut self,
        op_index: usize,
        action: &Action,
        outcome: AuditOutcome,
        detail: Option<&str>,
        timestamp_ms: i64,
    ) {
        let seq = self.audit_seq;
        self.audit_seq += 1;

        let reason = self
            .action_reasons
            .get(&op_index)
            .cloned()
            .unwrap_or_else(|| default_reason_for_action(action));
        let detail_json = detail.map(|msg| serde_json::json!({ "message": msg }).to_string());

        self.audit_events.push(NewAuditEvent {
            seq,
            rel_path: action.primary_path().clone(),
            decision_reason: reason,
            action_summary: Some(summarize_action(action)),
            outcome,
            detail_json,
            timestamp_ms,
        });
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_single_action(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
    ) -> Result<OpOutcome, RunnerError> {
        match action {
            Action::CreateDir { side, path, .. } => {
                self.exec_create_dir(op_index, op_id, action, *side, path)
                    .await
            }
            Action::CreateSymlink {
                side,
                path,
                target,
                expected_target,
                ..
            } => {
                self.exec_create_symlink(
                    op_index,
                    op_id,
                    action,
                    *side,
                    path,
                    target,
                    expected_target,
                )
                .await
            }
            Action::Copy {
                from,
                to,
                path,
                expected_target,
                ..
            } => {
                self.exec_copy(op_index, op_id, action, *from, *to, path, expected_target)
                    .await
            }
            Action::Move {
                side,
                from,
                to,
                kind,
                case_only,
                expected_source,
                expected_target,
                ..
            } => {
                self.exec_move(
                    op_index,
                    op_id,
                    action,
                    *side,
                    from,
                    to,
                    *kind,
                    *case_only,
                    expected_source,
                    expected_target,
                )
                .await
            }
            Action::Delete {
                side,
                path,
                kind,
                expected_target,
                pre_replace,
                ..
            } => {
                self.exec_delete(
                    op_index,
                    op_id,
                    action,
                    *side,
                    path,
                    *kind,
                    expected_target,
                    *pre_replace,
                )
                .await
            }
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                self.exec_replace_subtree(
                    op_index,
                    op_id,
                    action,
                    *target_side,
                    path,
                    descendants_deepest_first,
                )
                .await
            }
            Action::RecordBaselineOnly { path } => {
                self.exec_record_baseline_only(op_index, op_id, action, path)
            }
            Action::RefreshFileIdOnly { path } => {
                self.exec_refresh_file_id_only(op_index, op_id, action, path)
            }
            Action::ForgetBaseline { path } => {
                self.exec_forget_baseline(op_index, op_id, action, path)
            }
        }
    }

    async fn exec_create_dir(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        self.verify_lease_held()?;
        let ep = self.endpoint(side);
        if let Err(err) = ep.create_dir_all(path).await {
            if let StorageError::PreconditionFailed { reason, .. } = err {
                return Ok(OpOutcome::SkippedConcurrent { side, reason });
            }
            return Err(RunnerError::Storage(err));
        }

        let created = ep.stat(path).await?.ok_or_else(|| {
            RunnerError::Storage(StorageError::Transient(format!(
                "created directory '{path}' vanished immediately after create_dir_all"
            )))
        })?;
        if created.kind != EntryKind::Directory {
            return Ok(OpOutcome::SkippedConcurrent {
                side,
                reason: format!(
                    "created directory '{path}' was concurrently replaced by {:?}",
                    created.kind
                ),
            });
        }
        self.snapshot_mut(side)
            .entries
            .insert(path.clone(), created.clone());

        let now_ms = self.now_ms();
        let mut mutations = Vec::new();
        if let Some(other_entry) = self.snapshot(side.other()).entries.get(path) {
            if other_entry.kind == EntryKind::Directory {
                let (left_e, right_e) = order_pair(side, &created, other_entry);
                mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                    path, left_e, right_e, None, now_ms,
                )));
            }
        }

        self.complete_op_and_maybe_commit(op_id, action, mutations)?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    fn refresh_expected_state(
        &self,
        side: Side,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> ExpectedEntryState {
        let mut refreshed = expected.clone();
        if let Some((orig_etag, latest_etag)) = self.refreshed_etags.get(&(side, path.clone())) {
            if refreshed.etag == *orig_etag {
                refreshed.etag.clone_from(latest_etag);
            }
        }
        refreshed
    }

    fn record_move_etag_transition(
        &mut self,
        side: Side,
        from: &RelPath,
        to: &RelPath,
        plan_source_etag: Option<String>,
        post_move_etag: Option<String>,
    ) {
        let orig_plan_etag = self
            .refreshed_etags
            .remove(&(side, from.clone()))
            .map_or(plan_source_etag, |(orig, _)| orig);
        self.refreshed_etags
            .insert((side, to.clone()), (orig_plan_etag, post_move_etag));
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_create_symlink(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<OpOutcome, RunnerError> {
        let ep = self.endpoint(side);
        let refreshed_target = self.refresh_expected_state(side, path, expected_target);
        let mut effective_expected = refreshed_target.clone();
        let mut versioned_victim: Option<RelPath> = None;

        if refreshed_target.exists {
            if let Some(versioning) = self.versioning {
                self.verify_lease_held()?;
                match move_to_version_folder(
                    ep.as_ref(),
                    versioning,
                    op_id,
                    path,
                    &refreshed_target,
                )
                .await
                {
                    Ok(vpath) => {
                        versioned_victim = Some(vpath);
                        effective_expected = ExpectedEntryState::absent();
                    }
                    Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        reason, ..
                    })) => {
                        return Ok(OpOutcome::SkippedConcurrent { side, reason });
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        self.verify_lease_held()?;
        let created = match ep.create_symlink(path, target, &effective_expected).await {
            Ok(entry) => entry,
            Err(StorageError::PreconditionFailed { reason, .. }) => {
                self.best_effort_restore_victim(ep.as_ref(), versioned_victim.as_ref(), path)
                    .await;
                return Ok(OpOutcome::SkippedConcurrent { side, reason });
            }
            Err(err) => {
                self.best_effort_restore_victim(ep.as_ref(), versioned_victim.as_ref(), path)
                    .await;
                return Err(RunnerError::Storage(err));
            }
        };

        self.snapshot_mut(side)
            .entries
            .insert(path.clone(), created.clone());
        self.counters.files_copied += 1;

        let now_ms = self.now_ms();
        let mut mutations = Vec::new();
        if let Some(other_entry) = self.snapshot(side.other()).entries.get(path) {
            if other_entry.kind == EntryKind::Symlink
                && other_entry.symlink_target.as_deref() == Some(target)
            {
                let (left_e, right_e) = order_pair(side, &created, other_entry);
                mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                    path, left_e, right_e, None, now_ms,
                )));
            }
        }

        self.complete_op_and_maybe_commit(op_id, action, mutations)?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn exec_copy(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        from: Side,
        to: Side,
        path: &RelPath,
        expected_target: &ExpectedEntryState,
    ) -> Result<OpOutcome, RunnerError> {
        let source_ep = self.endpoint(from);
        let target_ep = self.endpoint(to);
        let source_caps = self.caps(from).clone();
        let target_caps = self.caps(to).clone();

        // Snapshot source immediately before reading and ensure it still matches our scan.
        let Some(source_pre) = source_ep.stat(path).await? else {
            return Ok(OpOutcome::SkippedConcurrent {
                side: from,
                reason: "source file vanished before transfer".to_owned(),
            });
        };
        if source_pre.kind != EntryKind::File {
            return Ok(OpOutcome::SkippedConcurrent {
                side: from,
                reason: format!(
                    "source entry kind changed to {:?} before transfer",
                    source_pre.kind
                ),
            });
        }
        if let Some(scanned_src) = self.snapshot(from).entries.get(path) {
            if !entry_matches_snapshot(&source_pre, scanned_src) {
                return Ok(OpOutcome::SkippedConcurrent {
                    side: from,
                    reason: "source file modified between scan and transfer".to_owned(),
                });
            }
        }

        // Versioning before destructive overwrite (§8.4), refreshing any etag rotated by Stage 2 Move.
        let refreshed_target = self.refresh_expected_state(to, path, expected_target);
        let mut effective_expected_target = refreshed_target.clone();
        let mut versioned_victim: Option<RelPath> = None;
        if refreshed_target.exists {
            if let Some(versioning) = self.versioning {
                self.verify_lease_held()?;
                match move_to_version_folder(
                    target_ep.as_ref(),
                    versioning,
                    op_id,
                    path,
                    &refreshed_target,
                )
                .await
                {
                    Ok(vpath) => {
                        versioned_victim = Some(vpath);
                        effective_expected_target = ExpectedEntryState::absent();
                    }
                    Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        reason, ..
                    })) => {
                        return Ok(OpOutcome::SkippedConcurrent { side: to, reason });
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        // Determine streaming hash algorithm according to VerifyPolicy and endpoint capabilities.
        let verify_policy = self.job.config.verify_policy;
        let stream_hash_alg = select_transfer_hash_alg(verify_policy, &source_caps, &target_caps);
        let stream_state = StreamHashState::new(stream_hash_alg);

        // Adopt any valid resumable upload context carried forward from a prior run (§7.4).
        let adopted_resume = self.adopted_resumes.remove(op_id);
        let resume_offset = adopted_resume
            .as_ref()
            .map_or(0, |ctx| ctx.bytes_transferred);
        let expected_stream_bytes = source_pre.size.saturating_sub(resume_offset);

        let raw_stream = match source_ep.read_stream(path, resume_offset).await {
            Ok(s) => s,
            Err(err) => {
                self.best_effort_restore_victim(
                    target_ep.as_ref(),
                    versioned_victim.as_ref(),
                    path,
                )
                .await;
                return Err(RunnerError::Storage(err));
            }
        };

        let wrapped_stream: BoxAsyncRead = Box::pin(HashingProgressStream::new(
            raw_stream,
            Arc::clone(&stream_state),
            op_id.to_owned(),
            path.clone(),
            expected_stream_bytes,
            self.options.emitter.clone(),
            self.options.cancel.clone(),
        ));

        // Wire encrypted chunk checkpoint callback when an `UploadSessionCipher` is configured.
        let latest_checkpoint: Arc<Mutex<Option<ResumeContext>>> =
            Arc::new(Mutex::new(adopted_resume.clone()));
        let on_checkpoint = if let Some(cipher) = self.options.upload_cipher.as_ref() {
            let cipher = Arc::clone(cipher);
            let cp_store = Arc::clone(self.store);
            let cp_lease = self.lease.clone();
            let cp_job_id = self.job.job_id.clone();
            let cp_run_id = self.run_id.to_owned();
            let cp_op_id = op_id.to_owned();
            let cp_now_override = self.options.now_ms_override;
            let cp_latest = Arc::clone(&latest_checkpoint);

            CheckpointCallback::new(move |resume: ResumeContext| {
                let cipher = Arc::clone(&cipher);
                let cp_store = Arc::clone(&cp_store);
                let cp_lease = cp_lease.clone();
                let cp_job_id = cp_job_id.clone();
                let cp_run_id = cp_run_id.clone();
                let cp_op_id = cp_op_id.clone();
                let cp_latest = Arc::clone(&cp_latest);

                async move {
                    let aad = EnvelopeAadContext::new(&cp_job_id, &cp_run_id, &cp_op_id);
                    let enc = cipher
                        .encrypt(&resume.upload_session_url, &aad)
                        .map_err(|err| StorageError::Permanent(err.to_string()))?;
                    let now_ms = cp_now_override.unwrap_or_else(current_unix_ms);
                    {
                        let mut guard = cp_store.lock().unwrap_or_else(PoisonError::into_inner);
                        guard
                            .checkpoint_upload_progress(
                                &cp_lease,
                                &cp_op_id,
                                resume.bytes_transferred,
                                Some(&enc),
                                Some(resume.session_expires_ms),
                                now_ms,
                            )
                            .map_err(|err| StorageError::Transient(err.to_string()))?;
                    }
                    {
                        let mut guard = cp_latest.lock().unwrap_or_else(PoisonError::into_inner);
                        *guard = Some(resume);
                    }
                    Ok(())
                }
            })
        } else {
            CheckpointCallback::noop()
        };

        // Build PreCommitHook source stability & lease fencing guard (§8.2 & I12).
        let source_mutated = Arc::new(AtomicBool::new(false));
        let source_hash_cell: Arc<Mutex<Option<ContentHash>>> = Arc::new(Mutex::new(None));
        let before_commit = {
            let src_ep = Arc::clone(&source_ep);
            let src_path = path.clone();
            let src_pre = source_pre.clone();
            let st = Arc::clone(&stream_state);
            let mutated_flag = Arc::clone(&source_mutated);
            let hash_out = Arc::clone(&source_hash_cell);
            let cancel_tok = self.options.cancel.clone();
            let lease_store = Arc::clone(self.store);
            let lease_copy = self.lease.clone();
            let op_id_copy = op_id.to_owned();
            let now_override = self.options.now_ms_override;

            PreCommitHook::new(move || async move {
                if cancel_tok.is_cancelled() {
                    return Err(StorageError::Transient(
                        "cancelled before target commit".to_owned(),
                    ));
                }

                // Verify SQLite fencing lease before committing to the target endpoint (I12).
                {
                    let guard = lease_store.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.verify_lease(&lease_copy).is_err() {
                        return Err(StorageError::Transient(
                            "lease lost before target commit".to_owned(),
                        ));
                    }
                }

                let read_bytes = st.bytes_read();
                if read_bytes != expected_stream_bytes {
                    mutated_flag.store(true, Ordering::Release);
                    return Err(StorageError::PreconditionFailed {
                        path: src_path,
                        reason: format!(
                            "source byte count changed mid-read (expected {expected_stream_bytes}, read {read_bytes})"
                        ),
                    });
                }

                let post_stat = src_ep.stat(&src_path).await?;
                let stable = post_stat
                    .as_ref()
                    .is_some_and(|post| source_stable_across_read(&src_pre, post));
                if !stable {
                    mutated_flag.store(true, Ordering::Release);
                    return Err(StorageError::PreconditionFailed {
                        path: src_path,
                        reason: "source modified during read".to_owned(),
                    });
                }

                // For resumed uploads (`resume_offset > 0`), `StreamHashState` only observed the
                // tail slice; compute the exact full-file source hash so `VerifyReadBack` and
                // `StreamHash` verify the complete committed target accurately.
                let computed = if resume_offset == 0 {
                    st.finalize_hash()
                } else if let Some(alg) = stream_hash_alg {
                    if src_pre.hash.as_ref().is_some_and(|h| h.alg == alg) {
                        src_pre.hash.clone()
                    } else if src_ep.capabilities().supported_hashes.contains(&alg) {
                        Some(src_ep.compute_hash(&src_path, alg).await?)
                    } else {
                        src_pre.hash.clone()
                    }
                } else {
                    None
                };

                // B1: Persist the exact computed source hash into `transfer_journal` strictly
                // BEFORE target atomic rename so a dual-write crash (`crash_after_write_before_ack`)
                // followed by a post-crash source edit still reconciles via Case A with zero false
                // conflicts (**I3**)!
                if let Some(ref hash) = computed {
                    let now_ms = now_override.unwrap_or_else(current_unix_ms);
                    let mut guard = lease_store.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Err(err) =
                        guard.set_journal_expected_hash(&lease_copy, &op_id_copy, hash, now_ms)
                    {
                        return Err(StorageError::Transient(format!(
                            "failed persisting expected_hash before commit: {err}"
                        )));
                    }
                }

                {
                    let mut guard = hash_out.lock().unwrap_or_else(PoisonError::into_inner);
                    (*guard).clone_from(&computed);
                }
                Ok(computed)
            })
        };

        self.verify_lease_held()?;
        let write_res = target_ep
            .write_stream(
                op_id,
                path,
                source_pre.size,
                source_pre.mtime_ms,
                wrapped_stream,
                Some(&effective_expected_target),
                verify_policy,
                adopted_resume,
                on_checkpoint,
                before_commit,
            )
            .await;

        let receipt = match write_res {
            Ok(r) => r,
            Err(err) => {
                // Verify lease BEFORE attempting any victim-restore or resumable persistence (I12).
                self.verify_lease_held()?;

                let is_cancelled = self.options.cancel.is_cancelled();
                let mut is_source_mutated = source_mutated.load(Ordering::Acquire);
                if !is_source_mutated
                    && (matches!(err, StorageError::VerificationMismatch { .. })
                        || stream_state.bytes_read() != expected_stream_bytes)
                {
                    if let Ok(post_opt) = source_ep.stat(path).await {
                        let stable = post_opt
                            .as_ref()
                            .is_some_and(|post| source_stable_across_read(&source_pre, post));
                        if !stable {
                            is_source_mutated = true;
                        }
                    }
                }

                // Preserve valid, unexpired resumable upload sessions on transient failure or
                // cooperative cancellation (`docs/SPEC.md` §13 & `docs/specs/state.md` §7.4).
                let resumable_candidate = if !is_source_mutated
                    && !matches!(
                        err,
                        StorageError::PreconditionFailed { .. }
                            | StorageError::VerificationMismatch { .. }
                    )
                    && (is_cancelled
                        || matches!(
                            err,
                            StorageError::Transient(_) | StorageError::Throttled { .. }
                        )) {
                    latest_checkpoint
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                } else {
                    None
                };

                if let (Some(cp), Some(cipher)) =
                    (resumable_candidate, self.options.upload_cipher.as_ref())
                {
                    let now_ms = self.now_ms();
                    if cp.session_expires_ms > now_ms {
                        let aad = EnvelopeAadContext::new(&self.job.job_id, self.run_id, op_id);
                        if let Ok(enc) = cipher.encrypt(&cp.upload_session_url, &aad) {
                            let reason = if is_cancelled {
                                "upload paused on cancellation; resumable session preserved"
                                    .to_owned()
                            } else {
                                format!("upload interrupted ({err}); resumable session preserved")
                            };
                            {
                                let mut guard =
                                    self.store.lock().unwrap_or_else(PoisonError::into_inner);
                                guard
                                    .mark_journal_resumable(
                                        self.lease,
                                        op_id,
                                        Some(&enc),
                                        cp.session_expires_ms,
                                        cp.bytes_transferred,
                                        Some(&reason),
                                        now_ms,
                                    )
                                    .map_err(RunnerError::from_state)?;
                            }
                            self.best_effort_restore_victim(
                                target_ep.as_ref(),
                                versioned_victim.as_ref(),
                                path,
                            )
                            .await;
                            return Ok(OpOutcome::PausedResumable {
                                cancelled: is_cancelled,
                                reason,
                            });
                        }
                    }
                }

                // On non-atomic endpoints, clean up any partial uncommitted bytes left at `path`
                // before restoring our versioned victim back to `path` (Case C / I4c).
                if !target_caps.supports_atomic_rename && versioned_victim.is_some() {
                    if let Ok(Some(partial)) = target_ep.stat(path).await {
                        let _ = target_ep
                            .delete_entry_if_unchanged(
                                path,
                                &ExpectedEntryState::from_entry(&partial),
                            )
                            .await;
                    }
                }

                // Restore any versioned victim on write failure if the target slot is still vacant.
                self.best_effort_restore_victim(
                    target_ep.as_ref(),
                    versioned_victim.as_ref(),
                    path,
                )
                .await;

                if is_cancelled {
                    return Err(RunnerError::Cancelled);
                }

                if is_source_mutated {
                    return Ok(OpOutcome::SkippedConcurrent {
                        side: from,
                        reason: "source modified during read".to_owned(),
                    });
                }
                if let StorageError::PreconditionFailed { reason, .. } = err {
                    return Ok(OpOutcome::SkippedConcurrent { side: to, reason });
                }
                return Err(RunnerError::Storage(err));
            }
        };

        // Post-copy defense-in-depth verification (§8.3).
        if receipt.bytes_written != source_pre.size {
            return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: format!("{} bytes", source_pre.size),
                actual: format!("{} bytes", receipt.bytes_written),
            }));
        }

        let source_hash = {
            let guard = source_hash_cell
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.clone()
        };
        let mut target_verified_hash = receipt.verified_hash.clone();
        if verify_policy == VerifyPolicy::VerifyReadBack && target_verified_hash.is_none() {
            if let Some(ref src_h) = source_hash {
                if target_caps.supported_hashes.contains(&src_h.alg) {
                    target_verified_hash = Some(target_ep.compute_hash(path, src_h.alg).await?);
                }
            }
        }
        if verify_policy != VerifyPolicy::SizeOnly {
            if let (Some(src_h), Some(tgt_h)) = (&source_hash, &target_verified_hash) {
                if src_h.alg == tgt_h.alg && src_h.value != tgt_h.value {
                    return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: src_h.value.clone(),
                        actual: tgt_h.value.clone(),
                    }));
                }
            }
        }

        let verified_hash = target_verified_hash
            .or(source_hash)
            .or_else(|| source_pre.hash.clone());

        let mut updated_source = source_pre.clone();
        if updated_source.hash.is_none() {
            updated_source.hash.clone_from(&verified_hash);
        }
        let mut updated_target = receipt.entry.clone();
        if updated_target.hash.is_none() {
            updated_target.hash.clone_from(&verified_hash);
        }

        self.snapshot_mut(from)
            .entries
            .insert(path.clone(), updated_source.clone());
        self.snapshot_mut(to)
            .entries
            .insert(path.clone(), updated_target.clone());

        self.counters.files_copied += 1;
        self.counters.bytes_transferred = self
            .counters
            .bytes_transferred
            .saturating_add(receipt.bytes_written);

        let now_ms = self.now_ms();
        let (left_e, right_e) = order_pair(from, &updated_source, &updated_target);
        let baseline_entry = build_baseline_entry(path, left_e, right_e, verified_hash, now_ms);

        // Persist final `bytes_transferred` on the transfer_journal row before completion.
        {
            let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .checkpoint_upload_progress(
                    self.lease,
                    op_id,
                    receipt.bytes_written,
                    None,
                    None,
                    now_ms,
                )
                .map_err(RunnerError::from_state)?;
        }

        self.complete_op_and_maybe_commit(
            op_id,
            action,
            vec![BaselineMutation::Upsert(baseline_entry)],
        )?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    /// Verifies that this run still holds the active SQLite fencing lease.
    ///
    /// Used before any best-effort endpoint rollback/restore mutation so a stale task
    /// that lost its lease never mutates endpoints after takeover (Invariant I12).
    fn verify_lease_held(&self) -> Result<(), RunnerError> {
        let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .verify_lease(self.lease)
            .map_err(RunnerError::from_state)
    }

    async fn best_effort_restore_victim(
        &self,
        target_ep: &dyn StorageEndpoint,
        versioned_victim: Option<&RelPath>,
        original_path: &RelPath,
    ) {
        let Some(vpath) = versioned_victim else {
            return;
        };
        if self.verify_lease_held().is_err() {
            debug!(
                from = %vpath,
                to = %original_path,
                "skipping victim restore after lease loss (Invariant I12)"
            );
            return;
        }
        if let Ok(Some(v_entry)) = target_ep.stat(vpath).await {
            let expected_src = ExpectedEntryState::from_entry(&v_entry);
            if let Err(err) = target_ep
                .move_entry_if_unchanged(
                    vpath,
                    original_path,
                    &expected_src,
                    &ExpectedEntryState::absent(),
                )
                .await
            {
                debug!(
                    from = %vpath,
                    to = %original_path,
                    error = %err,
                    "best-effort victim restore skipped; backup remains safe in versions folder"
                );
            }
        }
    }

    /// Performs a best-effort no-clobber rollback of an evacuated `.sumsync.swap.*` staging entry
    /// back to its original path (`orig_from`) when swap Leg 2 fails/skips or the run is cancelled.
    async fn rollback_swap_entry(&mut self, side: Side, swap_path: &RelPath) {
        if self.verify_lease_held().is_err() {
            debug!(
                from = %swap_path,
                "skipping swap rollback after lease loss (Invariant I12)"
            );
            return;
        }
        let Some(orig_from) = self.swap_origins.remove(&(side, swap_path.clone())) else {
            return;
        };
        let ep = self.endpoint(side);
        let Ok(Some(swap_entry)) = ep.stat(swap_path).await else {
            return;
        };
        let expected_src = ExpectedEntryState::from_entry(&swap_entry);
        match ep
            .move_entry_if_unchanged(
                swap_path,
                &orig_from,
                &expected_src,
                &ExpectedEntryState::absent(),
            )
            .await
        {
            Ok(restored) => {
                let kind = restored.kind;
                let snap = self.snapshot_mut(side);
                snap.entries.remove(swap_path);
                snap.entries.insert(orig_from.clone(), restored);
                if kind == EntryKind::Directory {
                    let desc_paths: Vec<RelPath> = snap
                        .entries
                        .keys()
                        .filter(|p| p.is_descendant_of(swap_path))
                        .cloned()
                        .collect();
                    for old_p in desc_paths {
                        if let Some(mut entry) = snap.entries.remove(&old_p) {
                            if let Some(rel) = old_p.strip_prefix(swap_path) {
                                let restored_p = orig_from.join_path(&rel);
                                entry.path = restored_p.clone();
                                snap.entries.insert(restored_p, entry);
                            }
                        }
                    }
                }
            }
            Err(err) => {
                debug!(
                    from = %swap_path,
                    to = %orig_from,
                    error = %err,
                    "best-effort swap rollback skipped (original slot may be occupied)"
                );
            }
        }
    }

    /// Rolls back any remaining evacuated `.sumsync.swap.*` entries still present in `swap_origins`.
    async fn rollback_all_stranded_swaps(&mut self) {
        if self.swap_origins.is_empty() || self.verify_lease_held().is_err() {
            return;
        }
        let mut stranded: Vec<(Side, RelPath)> = self.swap_origins.keys().cloned().collect();
        stranded.sort_by(|a, b| a.1.cmp(&b.1));
        for (side, swap_path) in stranded {
            self.rollback_swap_entry(side, &swap_path).await;
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn exec_move(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        from: &RelPath,
        to: &RelPath,
        kind: EntryKind,
        case_only: bool,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<OpOutcome, RunnerError> {
        let ep = self.endpoint(side);
        let caps = self.caps(side).clone();

        let refreshed_source = self.refresh_expected_state(side, from, expected_source);
        let refreshed_target = self.refresh_expected_state(side, to, expected_target);
        let mut effective_expected_target = refreshed_target.clone();
        let mut versioned_victim: Option<RelPath> = None;

        if refreshed_target.exists {
            if let Some(versioning) = self.versioning {
                self.verify_lease_held()?;
                match move_to_version_folder(ep.as_ref(), versioning, op_id, to, &refreshed_target)
                    .await
                {
                    Ok(vpath) => {
                        versioned_victim = Some(vpath);
                        effective_expected_target = ExpectedEntryState::absent();
                    }
                    Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        reason, ..
                    })) => {
                        return Ok(OpOutcome::SkippedConcurrent { side, reason });
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        self.verify_lease_held()?;
        let moved_entry = if case_only && !caps.supports_case_only_rename {
            // Two-step case-only rename through `.sumsync.case.<job8>.<op_id>` in the same parent.
            let temp_name = case_file_name(self.job8, op_id);
            let temp_seg = RelPath::from_segments([temp_name.as_str()])?;
            let temp_path = match from.parent() {
                Some(parent) => parent.join_path(&temp_seg),
                None => temp_seg,
            };

            let step1 = match ep
                .move_entry_if_unchanged(
                    from,
                    &temp_path,
                    &refreshed_source,
                    &ExpectedEntryState::absent(),
                )
                .await
            {
                Ok(entry) => entry,
                Err(StorageError::PreconditionFailed { reason, .. }) => {
                    self.best_effort_restore_victim(ep.as_ref(), versioned_victim.as_ref(), to)
                        .await;
                    return Ok(OpOutcome::SkippedConcurrent { side, reason });
                }
                Err(err) => {
                    self.best_effort_restore_victim(ep.as_ref(), versioned_victim.as_ref(), to)
                        .await;
                    return Err(RunnerError::Storage(err));
                }
            };

            let temp_expected = ExpectedEntryState::from_entry(&step1);
            self.verify_lease_held()?;
            match ep
                .move_entry_if_unchanged(&temp_path, to, &temp_expected, &effective_expected_target)
                .await
            {
                Ok(entry) => entry,
                Err(err) => {
                    // Best-effort rollback of temp staging path back to `from` and restore victim,
                    // only while the fencing lease is still held (Invariant I12).
                    if self.verify_lease_held().is_ok() {
                        let _ = ep
                            .move_entry_if_unchanged(
                                &temp_path,
                                from,
                                &temp_expected,
                                &ExpectedEntryState::absent(),
                            )
                            .await;
                    }
                    self.best_effort_restore_victim(ep.as_ref(), versioned_victim.as_ref(), to)
                        .await;
                    if let StorageError::PreconditionFailed { reason, .. } = err {
                        return Ok(OpOutcome::SkippedConcurrent { side, reason });
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
        } else {
            match ep
                .move_entry_if_unchanged(from, to, &refreshed_source, &effective_expected_target)
                .await
            {
                Ok(entry) => entry,
                Err(StorageError::PreconditionFailed { reason, .. }) => {
                    self.best_effort_restore_victim(ep.as_ref(), versioned_victim.as_ref(), to)
                        .await;
                    if is_swap_temp_path(from) {
                        self.rollback_swap_entry(side, from).await;
                    }
                    return Ok(OpOutcome::SkippedConcurrent { side, reason });
                }
                Err(err) => {
                    self.best_effort_restore_victim(ep.as_ref(), versioned_victim.as_ref(), to)
                        .await;
                    if is_swap_temp_path(from) {
                        self.rollback_swap_entry(side, from).await;
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
        };

        // Record runner-caused `etag` rotation so follow-up ops (swap leg 2, grouped rename+edit,
        // RewriteLeafMove+Copy) pass the updated precondition instead of failing on stale scan etag.
        self.record_move_etag_transition(
            side,
            from,
            to,
            expected_source.etag.clone(),
            moved_entry.etag.clone(),
        );

        // Remap in-memory snapshot for `side`.
        let mut moved_descendants: Vec<(RelPath, RelPath, FileEntry)> = Vec::new();
        {
            let snap = self.snapshot_mut(side);
            snap.entries.remove(from);
            snap.entries.insert(to.clone(), moved_entry.clone());

            if kind == EntryKind::Directory {
                let old_desc_paths: Vec<RelPath> = snap
                    .entries
                    .keys()
                    .filter(|p| p.is_descendant_of(from))
                    .cloned()
                    .collect();
                for old_p in old_desc_paths {
                    if let Some(mut entry) = snap.entries.remove(&old_p) {
                        if let Some(rel) = old_p.strip_prefix(from) {
                            let new_p = to.join_path(&rel);
                            entry.path = new_p.clone();
                            moved_descendants.push((old_p, new_p.clone(), entry.clone()));
                            snap.entries.insert(new_p, entry);
                        }
                    }
                }
            }
        }

        let is_swap_evac = is_swap_temp_path(to);
        let is_swap_complete = is_swap_temp_path(from);
        if !is_swap_evac {
            self.counters.files_moved += 1;
        }

        let now_ms = self.now_ms();
        let mut mutations = Vec::new();

        if is_swap_evac {
            // Leg 1 of a §6.7.2 swap cycle: remember original source path and snapshot its
            // pre-swap baseline entries (preserving hashes and descendants for Leg 2).
            self.swap_origins.insert((side, to.clone()), from.clone());
            if let Some(base_entry) = self.live_baseline.get(from).cloned() {
                self.swap_baseline_snapshot.insert(from.clone(), base_entry);
            }
            if kind == EntryKind::Directory {
                let desc_entries: Vec<(RelPath, BaselineEntry)> = self
                    .live_baseline
                    .iter()
                    .filter(|(p, _)| p.is_descendant_of(from))
                    .map(|(p, b)| (p.clone(), b.clone()))
                    .collect();
                for (p, b) in desc_entries {
                    self.swap_baseline_snapshot.insert(p, b);
                }
            }
        } else {
            let orig_from = if is_swap_complete {
                self.swap_origins.remove(&(side, from.clone()))
            } else {
                Some(from.clone())
            };

            if let Some(other_entry) = self.snapshot(side.other()).entries.get(to).cloned() {
                if other_entry.kind == moved_entry.kind {
                    // Delete old baseline root if it is not a surviving destination on `other`
                    // and has no pending follow-up mutation (e.g. from another swap leg).
                    if let Some(ref orig) = orig_from {
                        let orig_survives_on_other =
                            self.snapshot(side.other()).entries.contains_key(orig);
                        let orig_has_pending = self.has_pending_descendant_followup(side, orig);
                        if orig != to
                            && (!is_swap_complete || (!orig_survives_on_other && !orig_has_pending))
                        {
                            mutations.push(BaselineMutation::Delete(orig.clone()));
                        }
                    }

                    // Only defer upserting `to` when a future Stage 3/4 Copy/CreateSymlink/Delete
                    // targets `to` (e.g., grouped case-only rename + edit); NEVER conflate with
                    // Stage 2 leaf move sources (`pending_leaf_move_from`) so exact-path swaps and
                    // file chains always commit their upserted baseline entries cleanly!
                    let has_followup_at_to =
                        kind != EntryKind::Directory && self.has_pending_target_op(side, to);
                    if has_followup_at_to {
                        // For non-grouped moves with a follow-up op, preserve original v1 baseline
                        // metadata at `to`; grouped moves defer commit until the follow-up Copy.
                        if action.action_group_id().is_none() {
                            if let Some(orig_base) = orig_from.as_ref().and_then(|o| {
                                self.swap_baseline_snapshot
                                    .get(o)
                                    .or_else(|| self.live_baseline.get(o))
                            }) {
                                mutations.push(BaselineMutation::Upsert(
                                    remap_baseline_for_moved_side(
                                        orig_base,
                                        to,
                                        side,
                                        &moved_entry,
                                        now_ms,
                                    ),
                                ));
                            }
                        }
                    } else {
                        let old_hash = orig_from
                            .as_ref()
                            .and_then(|o| {
                                self.swap_baseline_snapshot
                                    .get(o)
                                    .or_else(|| self.live_baseline.get(o))
                            })
                            .and_then(|b| b.hash.clone())
                            .or_else(|| other_entry.hash.clone())
                            .or_else(|| moved_entry.hash.clone());
                        let (left_e, right_e) = order_pair(side, &moved_entry, &other_entry);
                        mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                            to, left_e, right_e, old_hash, now_ms,
                        )));
                    }

                    if kind == EntryKind::Directory {
                        if let Some(ref orig) = orig_from {
                            // For swap leg 2, collect pre-swap baseline descendants ONLY from
                            // `swap_baseline_snapshot` (never `live_baseline`, which may already
                            // hold newly remapped rows from an earlier completed swap leg!).
                            let old_base_desc: HashSet<RelPath> = if is_swap_complete {
                                self.swap_baseline_snapshot
                                    .keys()
                                    .filter(|p| p.is_descendant_of(orig))
                                    .cloned()
                                    .collect()
                            } else {
                                self.live_baseline
                                    .keys()
                                    .filter(|p| p.is_descendant_of(orig))
                                    .cloned()
                                    .collect()
                            };
                            for old_p in old_base_desc {
                                let survives_on_other =
                                    self.snapshot(side.other()).entries.contains_key(&old_p);
                                let has_pending =
                                    self.has_pending_descendant_followup(side, &old_p);
                                if !is_swap_complete || (!survives_on_other && !has_pending) {
                                    mutations.push(BaselineMutation::Delete(old_p));
                                }
                            }
                        }

                        for (old_p, new_p, moved_child) in &moved_descendants {
                            let orig_desc_path = if is_swap_complete {
                                orig_from.as_ref().and_then(|orig| {
                                    old_p.strip_prefix(from).map(|rel| orig.join_path(&rel))
                                })
                            } else {
                                Some(old_p.clone())
                            };
                            let orig_desc_base = orig_desc_path.as_ref().and_then(|orig_d| {
                                self.swap_baseline_snapshot
                                    .get(orig_d)
                                    .or_else(|| self.live_baseline.get(orig_d))
                            });

                            if self.has_pending_descendant_followup(side, new_p) {
                                // Descendant still has a pending Stage 2/3/4 overwrite, delete,
                                // or leaf-move: remap ONLY its original baseline metadata to
                                // `new_p` (updating moved-side id/etag) so failure/skip never
                                // causes silent divergence or resurrection!
                                if let Some(old_base) = orig_desc_base {
                                    mutations.push(BaselineMutation::Upsert(
                                        remap_baseline_for_moved_side(
                                            old_base,
                                            new_p,
                                            side,
                                            moved_child,
                                            now_ms,
                                        ),
                                    ));
                                }
                            } else if let Some(other_child) =
                                self.snapshot(side.other()).entries.get(new_p)
                            {
                                if other_child.kind == moved_child.kind {
                                    let child_hash = orig_desc_base
                                        .and_then(|b| b.hash.clone())
                                        .or_else(|| other_child.hash.clone())
                                        .or_else(|| moved_child.hash.clone());
                                    let (lc, rc) = order_pair(side, moved_child, other_child);
                                    mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                                        new_p, lc, rc, child_hash, now_ms,
                                    )));
                                }
                            }
                        }
                    }
                }
            } else if kind == EntryKind::Directory && action.action_group_id().is_some() {
                // `KeepBothRename` loser directory move on `Side::Left` (runs before `CreateDir`
                // on `Side::Right`): queue deletion of old baseline descendants into the atomic
                // `action_group_id` so they are cleaned up when the conflict group commits.
                if let Some(ref orig) = orig_from {
                    let old_base_desc: Vec<RelPath> = self
                        .live_baseline
                        .keys()
                        .filter(|p| p.is_descendant_of(orig))
                        .cloned()
                        .collect();
                    for old_p in old_base_desc {
                        mutations.push(BaselineMutation::Delete(old_p));
                    }
                }
            }
        }

        self.complete_op_and_maybe_commit(op_id, action, mutations)?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_delete(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        path: &RelPath,
        kind: EntryKind,
        expected_target: &ExpectedEntryState,
        pre_replace: bool,
    ) -> Result<OpOutcome, RunnerError> {
        let ep = self.endpoint(side);
        let refreshed_target = self.refresh_expected_state(side, path, expected_target);

        // Stage 5 directory deletes MUST ALWAYS use non-recursive `delete_entry_if_unchanged`
        // (`rmdir` semantics, `docs/specs/engine.md` §6.7.5) so a skipped Stage 4 child delete or
        // concurrently created file inside `path` is never swept out of the working tree!
        let use_versioning = self.versioning.is_some() && kind != EntryKind::Directory;

        if use_versioning {
            if let Some(versioning) = self.versioning {
                self.verify_lease_held()?;
                match move_to_version_folder(
                    ep.as_ref(),
                    versioning,
                    op_id,
                    path,
                    &refreshed_target,
                )
                .await
                {
                    Ok(_) => {}
                    Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        reason, ..
                    })) => {
                        return Ok(OpOutcome::SkippedConcurrent { side, reason });
                    }
                    Err(err) => return Err(err),
                }
            }
        } else {
            self.verify_lease_held()?;
            if let Err(err) = ep.delete_entry_if_unchanged(path, &refreshed_target).await {
                if let StorageError::PreconditionFailed { reason, .. } = err {
                    return Ok(OpOutcome::SkippedConcurrent { side, reason });
                }
                return Err(RunnerError::Storage(err));
            }
        }

        self.snapshot_mut(side).entries.remove(path);
        if !pre_replace {
            self.counters.files_deleted += 1;
        }

        let now_ms = self.now_ms();
        // Always emit `BaselineMutation::Delete(path)`:
        // - For standalone deletes (including ungrouped Stage 1 case-collision `pre_replace: true`
        //   deletes like `A.txt` before `Copy(a.txt)`), this removes the deleted path immediately.
        // - For grouped same-path replacements (`action_group_id.is_some()`), this queues inside
        //   `group_mutations` and commits atomically alongside the follow-up `Upsert(path)`.
        let mutations = vec![BaselineMutation::Delete(path.clone())];

        self.complete_op_and_maybe_commit(op_id, action, mutations)?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    #[allow(clippy::too_many_lines)]
    async fn exec_replace_subtree(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        target_side: Side,
        path: &RelPath,
        descendants_deepest_first: &[(RelPath, EntryKind)],
    ) -> Result<OpOutcome, RunnerError> {
        let ep = self.endpoint(target_side);
        let caps = self.caps(target_side).clone();

        let expected_root = match self.snapshot(target_side).entries.get(path) {
            Some(entry) => ExpectedEntryState::from_entry(entry),
            None => {
                return Ok(OpOutcome::SkippedConcurrent {
                    side: target_side,
                    reason: format!("directory '{path}' vanished before ReplaceSubtree"),
                });
            }
        };

        if let Some(versioning) = self.versioning {
            if caps.supports_dir_move {
                self.verify_lease_held()?;
                match move_to_version_folder(ep.as_ref(), versioning, op_id, path, &expected_root)
                    .await
                {
                    Ok(_) => {}
                    Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        reason, ..
                    })) => {
                        return Ok(OpOutcome::SkippedConcurrent {
                            side: target_side,
                            reason,
                        });
                    }
                    Err(err) => return Err(err),
                }
            } else {
                // Fallback when directory move is unsupported: version leaf entries individually,
                // then remove empty directories deepest-first.
                for (desc_path, desc_kind) in descendants_deepest_first {
                    self.verify_lease_held()?;
                    let expected_desc = match self.snapshot(target_side).entries.get(desc_path) {
                        Some(entry) => ExpectedEntryState::from_entry(entry),
                        None => continue,
                    };
                    if *desc_kind == EntryKind::Directory {
                        if let Err(err) = ep
                            .delete_entry_if_unchanged(desc_path, &expected_desc)
                            .await
                        {
                            if let StorageError::PreconditionFailed { reason, .. } = err {
                                return Ok(OpOutcome::SkippedConcurrent {
                                    side: target_side,
                                    reason,
                                });
                            }
                            return Err(RunnerError::Storage(err));
                        }
                    } else {
                        match move_to_version_folder(
                            ep.as_ref(),
                            versioning,
                            op_id,
                            desc_path,
                            &expected_desc,
                        )
                        .await
                        {
                            Ok(_) => {}
                            Err(RunnerError::Storage(StorageError::PreconditionFailed {
                                reason,
                                ..
                            })) => {
                                return Ok(OpOutcome::SkippedConcurrent {
                                    side: target_side,
                                    reason,
                                });
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }
                self.verify_lease_held()?;
                if let Err(err) = ep.delete_entry_if_unchanged(path, &expected_root).await {
                    if let StorageError::PreconditionFailed { reason, .. } = err {
                        return Ok(OpOutcome::SkippedConcurrent {
                            side: target_side,
                            reason,
                        });
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
        } else {
            // PermanentDelete: delete descendants deepest-first, then root directory.
            for (desc_path, _) in descendants_deepest_first {
                self.verify_lease_held()?;
                let expected_desc = match self.snapshot(target_side).entries.get(desc_path) {
                    Some(entry) => ExpectedEntryState::from_entry(entry),
                    None => continue,
                };
                if let Err(err) = ep
                    .delete_entry_if_unchanged(desc_path, &expected_desc)
                    .await
                {
                    if let StorageError::PreconditionFailed { reason, .. } = err {
                        return Ok(OpOutcome::SkippedConcurrent {
                            side: target_side,
                            reason,
                        });
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
            self.verify_lease_held()?;
            if let Err(err) = ep.delete_entry_if_unchanged(path, &expected_root).await {
                if let StorageError::PreconditionFailed { reason, .. } = err {
                    return Ok(OpOutcome::SkippedConcurrent {
                        side: target_side,
                        reason,
                    });
                }
                return Err(RunnerError::Storage(err));
            }
        }

        // Remove replaced directory and all its descendants from live snapshot.
        {
            let snap = self.snapshot_mut(target_side);
            snap.entries.remove(path);
            for (desc_path, _) in descendants_deepest_first {
                snap.entries.remove(desc_path);
            }
        }
        self.counters.files_deleted += (descendants_deepest_first.len() + 1) as u64;

        // Queue descendant baseline deletions into this `action_group_id` — they will commit
        // atomically ONLY when the follow-up replacement Copy/CreateSymlink completes!
        let mutations: Vec<BaselineMutation> = descendants_deepest_first
            .iter()
            .map(|(p, _)| BaselineMutation::Delete(p.clone()))
            .collect();

        let now_ms = self.now_ms();
        self.complete_op_and_maybe_commit(op_id, action, mutations)?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    fn exec_record_baseline_only(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        let (Some(left_e), Some(right_e)) = (
            self.left_snapshot.entries.get(path).cloned(),
            self.right_snapshot.entries.get(path).cloned(),
        ) else {
            return Ok(OpOutcome::SkippedConcurrent {
                side: Side::Left,
                reason: format!("converged entry '{path}' missing from snapshot"),
            });
        };

        // Only record hashes verified from live snapshot entries — never inherit a stale
        // hash from `live_baseline`, which would pair an outdated hash with updated size/mtime
        // under `TimeAndSize` or when no common hash algorithm exists (Invariant I2).
        let hash = left_e.hash.clone().or_else(|| right_e.hash.clone());

        let now_ms = self.now_ms();
        let entry = build_baseline_entry(path, &left_e, &right_e, hash, now_ms);
        self.complete_op_and_maybe_commit(op_id, action, vec![BaselineMutation::Upsert(entry)])?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    fn exec_refresh_file_id_only(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        let left_file_id = self
            .left_snapshot
            .entries
            .get(path)
            .and_then(|e| e.file_id.clone());
        let right_file_id = self
            .right_snapshot
            .entries
            .get(path)
            .and_then(|e| e.file_id.clone());

        let now_ms = self.now_ms();
        let mutation = BaselineMutation::RefreshFileIds {
            path: path.clone(),
            left_file_id,
            right_file_id,
            synced_at_ms: now_ms,
        };
        self.complete_op_and_maybe_commit(op_id, action, vec![mutation])?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    fn exec_forget_baseline(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        let now_ms = self.now_ms();
        self.complete_op_and_maybe_commit(
            op_id,
            action,
            vec![BaselineMutation::Delete(path.clone())],
        )?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }
}

/// Evaluates run-level safety violations and blocking plan issues (`docs/specs/engine.md` §6.6).
///
/// Returns `Some((blocking_violations, reason))` if execution MUST be blocked.
fn evaluate_safety_gate(
    plan: &DiffPlan,
    options: &SyncOptions,
) -> Option<(Vec<SafetyViolation>, String)> {
    let mut blocking_violations = Vec::new();
    for violation in &plan.safety_violations {
        let overridden = match violation {
            SafetyViolation::DeleteThresholdExceeded { .. } => {
                !options.non_interactive && options.force_delete_override
            }
            SafetyViolation::PossibleUnmountedRoot { .. } => {
                !options.non_interactive && options.confirm_empty_root
            }
            SafetyViolation::UnattendedDeletesDisabled { .. } => false,
        };
        if !overridden {
            blocking_violations.push(violation.clone());
        }
    }

    if !blocking_violations.is_empty() {
        let reason = blocking_violations
            .iter()
            .map(format_safety_violation)
            .collect::<Vec<_>>()
            .join("; ");
        return Some((blocking_violations, reason));
    }

    // Any EntireRun error issue always blocks execution.
    let entire_run_errors: Vec<&PlanIssue> = plan
        .issues
        .iter()
        .filter(|issue| {
            issue.severity == IssueSeverity::Error && issue.scope == IssueScope::EntireRun
        })
        .collect();
    if !entire_run_errors.is_empty() {
        return Some((
            Vec::new(),
            format!(
                "{} run-blocking plan issue(s) prevented execution",
                entire_run_errors.len()
            ),
        ));
    }

    // Unattended/non-interactive runs NEVER perform destructive actions when any blocking
    // `PlanIssue` exists (`docs/SPEC.md` §1.5).
    if options.non_interactive {
        let has_blocking_issue = plan
            .issues
            .iter()
            .any(|issue| issue.severity == IssueSeverity::Error);
        let has_destructive_action = plan.actions.iter().any(is_destructive_action);
        if has_blocking_issue && has_destructive_action {
            return Some((
                Vec::new(),
                "non-interactive run blocked: destructive actions cannot proceed while blocking plan issues exist"
                    .to_owned(),
            ));
        }
    }

    None
}

fn is_destructive_action(action: &Action) -> bool {
    match action {
        Action::Delete { .. } | Action::ReplaceSubtree { .. } => true,
        Action::Copy {
            expected_target, ..
        }
        | Action::CreateSymlink {
            expected_target, ..
        }
        | Action::Move {
            expected_target, ..
        } => expected_target.exists,
        Action::CreateDir { .. }
        | Action::RecordBaselineOnly { .. }
        | Action::RefreshFileIdOnly { .. }
        | Action::ForgetBaseline { .. } => false,
    }
}

fn format_safety_violation(violation: &SafetyViolation) -> String {
    match violation {
        SafetyViolation::PossibleUnmountedRoot {
            empty_side,
            baseline_count,
        } => format!(
            "possible unmounted root on {empty_side:?} (0 entries scanned vs {baseline_count} baseline entries; pass --confirm-empty-root interactively if intentional)"
        ),
        SafetyViolation::DeleteThresholdExceeded {
            planned_deletes,
            baseline_count,
            delete_percent,
            max_count,
            max_percent,
        } => format!(
            "delete threshold exceeded: {planned_deletes} planned delete(s) ({delete_percent:.1}% of {baseline_count} baseline entries; limits count={max_count:?}, percent={max_percent:?}; pass --force-delete-override interactively to override)"
        ),
        SafetyViolation::UnattendedDeletesDisabled { planned_deletes } => format!(
            "unattended deletes are disabled ({planned_deletes} delete(s) planned; enable safety.allow_unattended_deletes on the job or run interactively)"
        ),
    }
}

fn record_endpoint_cursors(
    store: &Arc<Mutex<StateStore>>,
    lease: &JobLease,
    left_root: &sumsync_model::RootInfo,
    right_root: &sumsync_model::RootInfo,
    now_ms: i64,
) -> Result<(), RunnerError> {
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    for (side, root) in [(Side::Left, left_root), (Side::Right, right_root)] {
        let existing = guard.get_endpoint_cursor(&lease.job_id, side)?;
        let cursor = EndpointCursor {
            job_id: lease.job_id.clone(),
            side,
            delta_cursor: existing.and_then(|c| c.delta_cursor),
            root_item_id: root.root_id.clone(),
            root_fingerprint: Some(root.fingerprint.clone()),
            last_full_scan_ms: Some(now_ms),
        };
        guard
            .upsert_endpoint_cursor(lease, &cursor)
            .map_err(RunnerError::from_state)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_run_record(
    store: &Arc<Mutex<StateStore>>,
    lease: &JobLease,
    run_id: &str,
    status: RunStatus,
    counters: SyncRunCounters,
    error_summary: Option<&str>,
    finished_at_ms: i64,
    emitter: &EventEmitter,
) -> Result<SyncRun, RunnerError> {
    let run = {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .update_sync_run(
                lease,
                run_id,
                status,
                counters,
                Some(finished_at_ms),
                error_summary,
            )
            .map_err(RunnerError::from_state)?
    };

    emitter.emit(ExecutionEvent::RunFinished {
        run_id: run.run_id.clone(),
        status: run.status.as_str().to_owned(),
        files_copied: usize::try_from(run.counters.files_copied).unwrap_or(usize::MAX),
        files_moved: usize::try_from(run.counters.files_moved).unwrap_or(usize::MAX),
        files_deleted: usize::try_from(run.counters.files_deleted).unwrap_or(usize::MAX),
        conflicts: usize::try_from(run.counters.conflicts_count).unwrap_or(usize::MAX),
    });

    Ok(run)
}

fn transition_journal(
    store: &Arc<Mutex<StateStore>>,
    lease: &JobLease,
    op_id: &str,
    status: JournalStatus,
    last_error: Option<&str>,
    now_ms: i64,
) -> Result<(), RunnerError> {
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    guard
        .transition_journal_status(lease, op_id, status, last_error, now_ms)
        .map_err(RunnerError::from_state)?;
    Ok(())
}

fn build_pending_journal_entry(
    run_id: &str,
    op_index: u64,
    op_id: &str,
    action: &Action,
    left_snapshot: &EndpointSnapshot,
    right_snapshot: &EndpointSnapshot,
    now_ms: i64,
) -> NewJournalEntry {
    let snapshot_for = |side: Side| match side {
        Side::Left => left_snapshot,
        Side::Right => right_snapshot,
    };

    let (source_pre_state, target_pre_state, expected_size, expected_hash, total_bytes) =
        match action {
            Action::Copy {
                from,
                path,
                expected_target,
                ..
            } => {
                let src = snapshot_for(*from).entries.get(path);
                let src_state = src.map(ExpectedEntryState::from_entry);
                let size = src.map(|e| e.size);
                let hash = src.and_then(|e| e.hash.clone());
                (
                    src_state,
                    Some(expected_target.clone()),
                    size,
                    hash,
                    size.unwrap_or(0),
                )
            }
            Action::Move {
                expected_source,
                expected_target,
                ..
            } => (
                Some(expected_source.clone()),
                Some(expected_target.clone()),
                expected_source.size,
                None,
                0,
            ),
            Action::Delete {
                expected_target, ..
            }
            | Action::CreateSymlink {
                expected_target, ..
            } => (None, Some(expected_target.clone()), None, None, 0),
            Action::ReplaceSubtree {
                target_side, path, ..
            } => {
                let tgt_state = snapshot_for(*target_side)
                    .entries
                    .get(path)
                    .map(ExpectedEntryState::from_entry);
                (None, tgt_state, None, None, 0)
            }
            Action::CreateDir { .. }
            | Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => (None, None, None, None, 0),
        };

    NewJournalEntry {
        run_id: run_id.to_owned(),
        op_index,
        op_id: op_id.to_owned(),
        action_group_id: action.action_group_id().map(ToOwned::to_owned),
        resumed_from_op_id: None,
        rel_path: action.primary_path().clone(),
        action: action.clone(),
        status: JournalStatus::Pending,
        source_pre_state,
        target_pre_state,
        expected_size,
        expected_hash,
        upload_session_url_enc: None,
        session_expires_ms: None,
        bytes_transferred: 0,
        total_bytes,
        last_error: None,
        updated_at_ms: now_ms,
    }
}

fn select_transfer_hash_alg(
    verify: VerifyPolicy,
    source_caps: &EndpointCapabilities,
    target_caps: &EndpointCapabilities,
) -> Option<HashAlgorithm> {
    match verify {
        VerifyPolicy::SizeOnly => None,
        VerifyPolicy::StreamHash | VerifyPolicy::VerifyReadBack => source_caps
            .common_hash_algorithm(target_caps)
            .or(target_caps.preferred_hash)
            .or(source_caps.preferred_hash)
            .or(Some(HashAlgorithm::Blake3)),
    }
}

fn entry_matches_snapshot(current: &FileEntry, scanned: &FileEntry) -> bool {
    current.kind == scanned.kind
        && current.size == scanned.size
        && current.mtime_ms == scanned.mtime_ms
        && current.file_id == scanned.file_id
        && current.etag == scanned.etag
        && current.ctag == scanned.ctag
}

fn source_stable_across_read(before: &FileEntry, after: &FileEntry) -> bool {
    before.kind == after.kind
        && before.size == after.size
        && before.mtime_ms == after.mtime_ms
        && before.file_id == after.file_id
        && before.etag == after.etag
        && before.ctag == after.ctag
}

pub(crate) fn order_pair<'a>(
    first_side: Side,
    first: &'a FileEntry,
    second: &'a FileEntry,
) -> (&'a FileEntry, &'a FileEntry) {
    match first_side {
        Side::Left => (first, second),
        Side::Right => (second, first),
    }
}

pub(crate) fn build_baseline_entry(
    path: &RelPath,
    left: &FileEntry,
    right: &FileEntry,
    hash: Option<ContentHash>,
    synced_at_ms: i64,
) -> BaselineEntry {
    let symlink_target = if left.kind == EntryKind::Symlink {
        left.symlink_target
            .clone()
            .or_else(|| right.symlink_target.clone())
    } else {
        None
    };

    BaselineEntry {
        path: path.clone(),
        kind: left.kind,
        size: if left.kind == EntryKind::Directory {
            0
        } else {
            left.size
        },
        left_file_id: left.file_id.clone(),
        right_file_id: right.file_id.clone(),
        left_mtime_ms: left.mtime_ms,
        right_mtime_ms: right.mtime_ms,
        left_etag: left.etag.clone(),
        right_etag: right.etag.clone(),
        left_ctag: left.ctag.clone(),
        right_ctag: right.ctag.clone(),
        hash: if left.kind == EntryKind::File {
            hash
        } else {
            None
        },
        symlink_target,
        synced_at_ms,
    }
}

/// Remaps a baseline row from an old path to `new_path` after a directory/leaf move on `moved_side`,
/// updating ONLY `moved_side`'s post-move `file_id`/`etag`/`ctag` while preserving the original
/// baseline `size`, `hash`, and `other_side` metadata so any pending follow-up overwrite/delete
/// still retries cleanly if aborted or skipped.
pub(crate) fn remap_baseline_for_moved_side(
    orig: &BaselineEntry,
    new_path: &RelPath,
    moved_side: Side,
    moved_entry: &FileEntry,
    synced_at_ms: i64,
) -> BaselineEntry {
    let mut remapped = orig.clone();
    remapped.path = new_path.clone();
    remapped.synced_at_ms = synced_at_ms;
    match moved_side {
        Side::Left => {
            remapped.left_file_id.clone_from(&moved_entry.file_id);
            remapped.left_etag.clone_from(&moved_entry.etag);
            remapped.left_ctag.clone_from(&moved_entry.ctag);
        }
        Side::Right => {
            remapped.right_file_id.clone_from(&moved_entry.file_id);
            remapped.right_etag.clone_from(&moved_entry.etag);
            remapped.right_ctag.clone_from(&moved_entry.ctag);
        }
    }
    remapped
}

pub(crate) fn is_swap_temp_path(path: &RelPath) -> bool {
    path.segments()
        .any(|seg| seg.starts_with(sumsync_storage::SWAP_PREFIX))
}

fn map_action_reasons(plan: &DiffPlan) -> HashMap<usize, DecisionReason> {
    let mut map = HashMap::new();
    for decision in &plan.decisions {
        for &idx in &decision.action_indices {
            map.entry(idx).or_insert_with(|| decision.reason.clone());
        }
    }
    map
}

fn default_reason_for_action(action: &Action) -> DecisionReason {
    match action {
        Action::CreateDir { .. } | Action::Copy { .. } | Action::CreateSymlink { .. } => {
            DecisionReason::ModifiedOnSource
        }
        Action::Move {
            kind: EntryKind::Directory,
            ..
        } => DecisionReason::PromotedToDirMove,
        Action::Move {
            case_only: true, ..
        } => DecisionReason::PromotedToCaseOnlyRename,
        Action::Move { .. } => DecisionReason::PromotedToFileMove,
        Action::Delete { .. } => DecisionReason::DeletedOnSource,
        Action::ReplaceSubtree { .. } => DecisionReason::ReplacedEntryKind,
        Action::RecordBaselineOnly { .. } => DecisionReason::ConvergedIdentical,
        Action::RefreshFileIdOnly { .. } => DecisionReason::UnchangedFileIdRefreshed,
        Action::ForgetBaseline { .. } => DecisionReason::DeletedOnBothSides,
    }
}

pub(crate) fn summarize_action(action: &Action) -> String {
    match action {
        Action::CreateDir { side, path, .. } => format!("create_dir {side:?}:{path}"),
        Action::CreateSymlink {
            side, path, target, ..
        } => format!("create_symlink {side:?}:{path} -> {target}"),
        Action::Copy { from, to, path, .. } => format!("copy {from:?}->{to:?}:{path}"),
        Action::Move {
            side,
            from,
            to,
            case_only,
            ..
        } => {
            if *case_only {
                format!("case_rename {side:?}:{from} -> {to}")
            } else {
                format!("move {side:?}:{from} -> {to}")
            }
        }
        Action::Delete {
            side,
            path,
            pre_replace,
            ..
        } => {
            if *pre_replace {
                format!("pre_replace_delete {side:?}:{path}")
            } else {
                format!("delete {side:?}:{path}")
            }
        }
        Action::ReplaceSubtree {
            target_side,
            path,
            descendants_deepest_first,
            ..
        } => format!(
            "replace_subtree {target_side:?}:{path} ({} descendants)",
            descendants_deepest_first.len()
        ),
        Action::RecordBaselineOnly { path } => format!("record_baseline:{path}"),
        Action::RefreshFileIdOnly { path } => format!("refresh_file_id:{path}"),
        Action::ForgetBaseline { path } => format!("forget_baseline:{path}"),
    }
}

fn build_plan_audit_events(
    plan: &DiffPlan,
    seq_counter: &mut u64,
    timestamp_ms: i64,
    run_blocked: bool,
    include_unchanged: bool,
) -> Vec<NewAuditEvent> {
    let mut events = Vec::new();
    for decision in &plan.decisions {
        // Actions are already audited individually during execution unless the whole run was blocked.
        if !run_blocked && !decision.action_indices.is_empty() {
            continue;
        }
        if !include_unchanged && decision.reason == DecisionReason::UnchangedBothSides {
            continue;
        }

        let (outcome, detail_json) = if let Some(ref conflict) = decision.conflict {
            (AuditOutcome::Conflict, serde_json::to_string(conflict).ok())
        } else if !decision.issue_indices.is_empty() {
            let issues: Vec<&PlanIssue> = decision
                .issue_indices
                .iter()
                .filter_map(|&idx| plan.issues.get(idx))
                .collect();
            (AuditOutcome::Blocked, serde_json::to_string(&issues).ok())
        } else if run_blocked && !decision.action_indices.is_empty() {
            (
                AuditOutcome::Blocked,
                serde_json::to_string(&plan.safety_violations).ok(),
            )
        } else {
            (AuditOutcome::Skipped, None)
        };

        let action_summary = if decision.action_indices.is_empty() {
            None
        } else {
            let parts: Vec<String> = decision
                .action_indices
                .iter()
                .filter_map(|&idx| plan.actions.get(idx))
                .map(summarize_action)
                .collect();
            Some(parts.join("; "))
        };

        let seq = *seq_counter;
        *seq_counter += 1;
        events.push(NewAuditEvent {
            seq,
            rel_path: decision.path.clone(),
            decision_reason: decision.reason.clone(),
            action_summary,
            outcome,
            detail_json,
            timestamp_ms,
        });
    }
    events
}

// Compile-time check that StateError is mapped cleanly.
const _: fn(StateError) -> RunnerError = RunnerError::from_state;
