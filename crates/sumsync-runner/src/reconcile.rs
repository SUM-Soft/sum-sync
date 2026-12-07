//! Full Startup Reconciliation matrix (`docs/specs/state.md` §7.4):
//!
//! 1. **Pre-step — Stranded `.sumsync.swap.*` / `.sumsync.case.*` recovery** (strictly before
//!    `cleanup_temp_files` or fresh scanning; `cleanup_temp_files` never touches swap/case temps).
//! 2. **Case A — Committed on Target:** verify expected post-state (size + hash for `Copy`,
//!    destination present & source absent for `Move`, target absent for `Delete`, entry present
//!    for `CreateDir`/`CreateSymlink`), transition to `Reconciled`, clear `upload_session_url_enc`,
//!    and commit `baseline_entries` atomically.
//! 3. **Case B — Uncommitted / External Edit:** clean `.sumsync.tmp.*` (or preserve valid
//!    unexpired upload session as `Resumable` when target still matches `target_pre_state`),
//!    restore any versioned victim when the target slot is vacant, leave externally edited targets
//!    and `baseline_entries` untouched, and transition to `Aborted` (or `Resumable`).
//! 4. **Case C — Non-Atomic Overwrite Interrupted Mid-Write:** on `!supports_atomic_rename`
//!    endpoints where target matches neither `target_pre_state` nor expected post-state, restore
//!    the collision-free version backup `<version_root>/<ts>_<run_id>/<op_id>/<rel_path>` back to
//!    `rel_path` (`Aborted`, baseline untouched), or when no backup exists (`PermanentDelete` +
//!    `allow_non_atomic_overwrite`), mark `Failed`, keep baseline untouched, and emit an explicit
//!    recovery audit event.
//! 5. **Compound `action_group_id` Recovery (`ReplaceSubtree + Copy`, etc.):** commit all baseline
//!    deletions + replacement insert in ONE atomic SQLite transaction ONLY when every step in the
//!    group is verified landed; otherwise abort incomplete steps, restore versioned victims
//!    no-clobber, and keep `baseline_entries` intact.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use sumsync_model::policy::DEFAULT_VERSIONS_FOLDER;
use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, ContentHash, DecisionReason, EntryKind, ExecutionEvent,
    ExpectedEntryState, FileEntry, HashAlgorithm, JournalStatus, RelPath, Side, VersioningPolicy,
};
use sumsync_state::{
    BaselineMutation, JobLease, JobRecord, NewAuditEvent, StateStore, TransferJournalEntry,
};
use sumsync_storage::{StorageEndpoint, case_file_name, job_prefix};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::executor::{
    build_baseline_entry, is_swap_temp_path, order_pair, remap_baseline_for_moved_side,
    summarize_action,
};
use crate::versioning::{ActiveVersioning, format_utc_timestamp};

/// Summary returned by [`reconcile_startup_state`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReconciliationReport {
    pub reconciled: usize,
    pub resumable: usize,
    pub aborted: usize,
    pub failed: usize,
}

struct ReconcileContext<'a> {
    store: &'a Arc<Mutex<StateStore>>,
    lease: &'a JobLease,
    job: &'a JobRecord,
    job8: String,
    left: &'a dyn StorageEndpoint,
    right: &'a dyn StorageEndpoint,
    now_ms: i64,
    cancel: &'a CancellationToken,
    audit_events: &'a mut Vec<NewAuditEvent>,
    audit_seq: &'a mut u64,
    run_timestamps: HashMap<String, i64>,
    run_journals: HashMap<String, Vec<TransferJournalEntry>>,
    report: ReconciliationReport,
}

impl<'a> ReconcileContext<'a> {
    fn endpoint(&self, side: Side) -> &'a dyn StorageEndpoint {
        match side {
            Side::Left => self.left,
            Side::Right => self.right,
        }
    }

    fn verify_lease(&self) -> Result<(), RunnerError> {
        let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .verify_lease(self.lease)
            .map_err(RunnerError::from_state)
    }

    fn check_cancel(&self) -> Result<(), RunnerError> {
        if self.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        Ok(())
    }

    fn run_started_at_ms(&mut self, run_id: &str) -> Result<Option<i64>, RunnerError> {
        if let Some(&ts) = self.run_timestamps.get(run_id) {
            return Ok(Some(ts));
        }
        let started = {
            let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get_sync_run(run_id)?.map(|r| r.started_at_ms)
        };
        if let Some(ts) = started {
            self.run_timestamps.insert(run_id.to_owned(), ts);
        }
        Ok(started)
    }

    fn journal_for_run(&mut self, run_id: &str) -> Result<Vec<TransferJournalEntry>, RunnerError> {
        if let Some(entries) = self.run_journals.get(run_id) {
            return Ok(entries.clone());
        }
        let entries = {
            let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.list_journal_entries_for_run(run_id)?
        };
        self.run_journals.insert(run_id.to_owned(), entries.clone());
        Ok(entries)
    }

    fn version_folders_to_probe(&self) -> Vec<String> {
        let mut folders = Vec::new();
        match &self.job.config.versioning {
            VersioningPolicy::MoveToTrashFolder { folder_name, .. } => {
                folders.push(folder_name.clone());
            }
            VersioningPolicy::OsRecycleBin | VersioningPolicy::PermanentDelete => {
                folders.push(DEFAULT_VERSIONS_FOLDER.to_owned());
            }
        }
        if !folders.iter().any(|f| f == DEFAULT_VERSIONS_FOLDER) {
            folders.push(DEFAULT_VERSIONS_FOLDER.to_owned());
        }
        folders
    }

    /// Computes candidate `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` paths
    /// for a prior run's operation.
    fn candidate_version_paths(
        &mut self,
        run_id: &str,
        op_id: &str,
        rel_path: &RelPath,
    ) -> Result<Vec<RelPath>, RunnerError> {
        let Some(started_ms) = self.run_started_at_ms(run_id)? else {
            return Ok(Vec::new());
        };
        let run_bucket = format!("{}_{}", format_utc_timestamp(started_ms), run_id);
        let mut out = Vec::new();
        for folder in self.version_folders_to_probe() {
            let active = ActiveVersioning {
                folder_name: folder,
                retention_days: 30,
                run_bucket: run_bucket.clone(),
            };
            if let Ok(path) = active.version_path_for(op_id, rel_path) {
                out.push(path);
            }
        }
        Ok(out)
    }

    /// Finds an existing versioned backup for `(run_id, op_id, rel_path)` on `side`, if present.
    async fn find_versioned_backup(
        &mut self,
        side: Side,
        run_id: &str,
        op_id: &str,
        rel_path: &RelPath,
    ) -> Result<Option<(RelPath, FileEntry)>, RunnerError> {
        let candidates = self.candidate_version_paths(run_id, op_id, rel_path)?;
        let ep = self.endpoint(side);
        for vpath in candidates {
            if let Some(entry) = ep.stat(&vpath).await? {
                return Ok(Some((vpath, entry)));
            }
        }
        Ok(None)
    }

    /// Best-effort no-clobber restore of a versioned victim back to `original_path` when the
    /// target slot is currently vacant.
    async fn restore_versioned_victim_if_absent(
        &mut self,
        side: Side,
        run_id: &str,
        op_id: &str,
        original_path: &RelPath,
    ) -> Result<bool, RunnerError> {
        self.verify_lease()?;
        let ep = self.endpoint(side);
        if ep.stat(original_path).await?.is_some() {
            return Ok(false);
        }
        let Some((vpath, backup_entry)) = self
            .find_versioned_backup(side, run_id, op_id, original_path)
            .await?
        else {
            return Ok(false);
        };
        if let Some(parent) = original_path.parent() {
            ep.create_dir_all(&parent).await?;
        }
        self.verify_lease()?;
        let expected_src = ExpectedEntryState::from_entry(&backup_entry);
        match ep
            .move_entry_if_unchanged(
                &vpath,
                original_path,
                &expected_src,
                &ExpectedEntryState::absent(),
            )
            .await
        {
            Ok(_) => {
                debug!(
                    side = ?side,
                    from = %vpath,
                    to = %original_path,
                    "reconcile restored versioned victim back to original path"
                );
                Ok(true)
            }
            Err(err) => {
                debug!(
                    side = ?side,
                    from = %vpath,
                    to = %original_path,
                    error = %err,
                    "reconcile skipped victim restore; backup remains intact in versions folder"
                );
                Ok(false)
            }
        }
    }

    /// Restores a versioned `ReplaceSubtree` directory (either as a whole directory move or
    /// leaf-by-leaf fallback when `!supports_dir_move`).
    async fn restore_replace_subtree_backup(
        &mut self,
        side: Side,
        run_id: &str,
        op_id: &str,
        root_path: &RelPath,
        descendants_deepest_first: &[(RelPath, EntryKind)],
    ) -> Result<bool, RunnerError> {
        // Primary path: whole directory was moved to `<version_root>/<bucket>/<op_id>/<root_path>`.
        if self
            .restore_versioned_victim_if_absent(side, run_id, op_id, root_path)
            .await?
        {
            return Ok(true);
        }

        // Fallback path (`!supports_dir_move`): individual leaf files/symlinks were moved to
        // `<version_root>/<bucket>/<op_id>/<desc_path>` and directories were removed.
        let ep = self.endpoint(side);
        if ep.stat(root_path).await?.is_some() {
            return Ok(false);
        }

        let mut restored_any = false;
        let mut to_restore: Vec<(RelPath, RelPath, FileEntry)> = Vec::new();
        for (desc_path, desc_kind) in descendants_deepest_first {
            if *desc_kind == EntryKind::Directory {
                continue;
            }
            if let Some((vpath, entry)) = self
                .find_versioned_backup(side, run_id, op_id, desc_path)
                .await?
            {
                to_restore.push((desc_path.clone(), vpath, entry));
            }
        }

        if to_restore.is_empty() {
            return Ok(false);
        }

        self.verify_lease()?;
        ep.create_dir_all(root_path).await?;
        for (desc_path, desc_kind) in descendants_deepest_first.iter().rev() {
            if *desc_kind == EntryKind::Directory {
                self.verify_lease()?;
                ep.create_dir_all(desc_path).await?;
            }
        }
        for (desc_path, vpath, entry) in to_restore {
            if let Some(parent) = desc_path.parent() {
                ep.create_dir_all(&parent).await?;
            }
            self.verify_lease()?;
            let expected_src = ExpectedEntryState::from_entry(&entry);
            if ep
                .move_entry_if_unchanged(
                    &vpath,
                    &desc_path,
                    &expected_src,
                    &ExpectedEntryState::absent(),
                )
                .await
                .is_ok()
            {
                restored_any = true;
            }
        }
        Ok(restored_any)
    }

    fn push_recovery_audit(
        &mut self,
        op: &TransferJournalEntry,
        outcome: AuditOutcome,
        recovery_case: &str,
        message: &str,
    ) {
        let seq = *self.audit_seq;
        *self.audit_seq += 1;
        let detail = serde_json::json!({
            "recovery_case": recovery_case,
            "interrupted_run_id": op.run_id,
            "op_id": op.op_id,
            "message": message,
        })
        .to_string();
        self.audit_events.push(NewAuditEvent {
            seq,
            rel_path: op.rel_path.clone(),
            decision_reason: DecisionReason::ModifiedOnSource,
            action_summary: Some(format!("reconcile: {}", summarize_action(&op.action))),
            outcome,
            detail_json: Some(detail),
            timestamp_ms: self.now_ms,
        });
    }

    fn transition_status(
        &self,
        op_id: &str,
        status: JournalStatus,
        last_error: Option<&str>,
    ) -> Result<(), RunnerError> {
        let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .transition_journal_status(self.lease, op_id, status, last_error, self.now_ms)
            .map_err(RunnerError::from_state)?;
        Ok(())
    }

    fn complete_reconciled_with_baseline(
        &self,
        op_id: &str,
        mutations: &[BaselineMutation],
    ) -> Result<(), RunnerError> {
        let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .complete_journal_op_with_baseline(
                self.lease,
                op_id,
                JournalStatus::Reconciled,
                mutations,
                self.now_ms,
            )
            .map_err(RunnerError::from_state)?;
        Ok(())
    }
}

/// Runs the full Startup Reconciliation matrix under an active fenced [`JobLease`], before any
/// endpoint scan or `cleanup_temp_files` runs (`docs/specs/state.md` §7.4).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn reconcile_startup_state(
    store: &Arc<Mutex<StateStore>>,
    lease: &JobLease,
    job: &JobRecord,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    now_ms: i64,
    cancel: &CancellationToken,
    audit_events: &mut Vec<NewAuditEvent>,
    audit_seq: &mut u64,
    emitter: &EventEmitter,
) -> Result<ReconciliationReport, RunnerError> {
    let (reconcile_ops, stale_pending_ops) = {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .abort_interrupted_runs(lease, now_ms, "interrupted prior run aborted on startup")
            .map_err(RunnerError::from_state)?;
        let reconcile = guard
            .mark_interrupted_ops_for_reconciliation(lease, now_ms)
            .map_err(RunnerError::from_state)?;
        let stale_pending: Vec<_> = guard
            .list_journal_entries_by_status(&lease.job_id, JournalStatus::Pending)
            .map_err(RunnerError::from_state)?
            .into_iter()
            .filter(|op| op.fencing_token < lease.fencing_token)
            .collect();
        (reconcile, stale_pending)
    };

    let mut ctx = ReconcileContext {
        store,
        lease,
        job,
        job8: job_prefix(&job.job_id),
        left,
        right,
        now_ms,
        cancel,
        audit_events,
        audit_seq,
        run_timestamps: HashMap::new(),
        run_journals: HashMap::new(),
        report: ReconciliationReport::default(),
    };

    let has_interrupted_work = !reconcile_ops.is_empty() || !stale_pending_ops.is_empty();

    if !reconcile_ops.is_empty() {
        let mut by_run: BTreeMap<String, usize> = BTreeMap::new();
        for op in &reconcile_ops {
            *by_run.entry(op.run_id.clone()).or_insert(0) += 1;
        }
        for (interrupted_run_id, count) in by_run {
            emitter.emit(ExecutionEvent::ReconciliationStarted {
                interrupted_run_id,
                pending_ops: count,
            });
        }
    } else if !stale_pending_ops.is_empty() {
        // Also emit reconciliation events if a prior run crashed between compound group or swap
        // steps (so `reconcile_ops` was empty, yet stale `Pending` ops need recovery).
        let mut by_run: BTreeMap<String, usize> = BTreeMap::new();
        for op in &stale_pending_ops {
            if op.action_group_id.is_some()
                || op.upload_session_url_enc.is_some()
                || matches!(&op.action, Action::Move { from, to, .. } if is_swap_temp_path(from) || is_swap_temp_path(to))
            {
                *by_run.entry(op.run_id.clone()).or_insert(0) += 1;
            }
        }
        for (interrupted_run_id, count) in by_run {
            emitter.emit(ExecutionEvent::ReconciliationStarted {
                interrupted_run_id,
                pending_ops: count,
            });
        }
    }

    if has_interrupted_work {
        let mut handled_op_ids: HashSet<String> = HashSet::new();
        let mut promoted_reconcile_ops: Vec<TransferJournalEntry> = Vec::new();

        // Pre-step: recover stranded `.sumsync.case.*` and `.sumsync.swap.*` staging entries
        // BEFORE Case A/B/C inspection or `cleanup_temp_files`.
        recover_stranded_case_and_swap_entries(
            &mut ctx,
            &reconcile_ops,
            &stale_pending_ops,
            &mut handled_op_ids,
            &mut promoted_reconcile_ops,
        )
        .await?;

        // Collect all compound `(run_id, action_group_id)` groups touched by interrupted ops
        // (both `ReconcileRequired` AND stale `Pending` so mid-group crashes between steps are
        // recovered cleanly).
        let mut touched_groups: BTreeSet<(String, String)> = BTreeSet::new();
        for op in reconcile_ops.iter().chain(stale_pending_ops.iter()) {
            if let Some(ref gid) = op.action_group_id {
                touched_groups.insert((op.run_id.clone(), gid.clone()));
            }
        }

        // Step 1: Reconcile compound `action_group_id` groups atomically.
        for (run_id, gid) in touched_groups {
            ctx.check_cancel()?;
            reconcile_action_group(&mut ctx, &run_id, &gid, &mut handled_op_ids).await?;
        }

        // Step 2: Reconcile standalone `reconcile_required` operations (Cases A / B / C),
        // including any swap Leg 2 ops promoted by the pre-step.
        for op in reconcile_ops.iter().chain(promoted_reconcile_ops.iter()) {
            if handled_op_ids.contains(&op.op_id) {
                continue;
            }
            ctx.check_cancel()?;
            reconcile_standalone_op(&mut ctx, op).await?;
            handled_op_ids.insert(op.op_id.clone());
        }

        // Step 3: Handle any remaining standalone stale `Pending` operations from prior runs.
        // Preserve adopted `Pending` ops that carry a valid, unexpired encrypted upload session
        // as `Resumable` instead of wiping their session URL (B5).
        for op in &stale_pending_ops {
            if handled_op_ids.contains(&op.op_id) {
                continue;
            }
            ctx.check_cancel()?;
            if let (Some(enc), Some(exp)) = (&op.upload_session_url_enc, op.session_expires_ms) {
                if !enc.is_empty() && exp > ctx.now_ms {
                    let mut guard = ctx.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard
                        .mark_journal_resumable(
                            ctx.lease,
                            &op.op_id,
                            None,
                            exp,
                            op.bytes_transferred,
                            Some("preserved unexpired adopted upload session from interrupted run"),
                            ctx.now_ms,
                        )
                        .map_err(RunnerError::from_state)?;
                    ctx.report.resumable += 1;
                    handled_op_ids.insert(op.op_id.clone());
                    continue;
                }
            }
            ctx.transition_status(
                &op.op_id,
                JournalStatus::Aborted,
                Some("aborted unstarted pending operation from interrupted prior run"),
            )?;
            handled_op_ids.insert(op.op_id.clone());
        }

        if ctx.report.reconciled > 0
            || ctx.report.resumable > 0
            || ctx.report.aborted > 0
            || ctx.report.failed > 0
            || !reconcile_ops.is_empty()
        {
            info!(
                reconciled = ctx.report.reconciled,
                resumable = ctx.report.resumable,
                aborted = ctx.report.aborted,
                failed = ctx.report.failed,
                "startup reconciliation completed"
            );
            emitter.emit(ExecutionEvent::ReconciliationCompleted {
                reconciled: ctx.report.reconciled,
                resumable: ctx.report.resumable,
                aborted: ctx.report.aborted,
                failed: ctx.report.failed,
            });
        }
    }

    // Best-effort cleanup of remaining job-scoped `.sumsync.tmp.<job8>.*` orphans
    // (strictly NEVER touches `.sumsync.swap.*` or `.sumsync.case.*`).
    ctx.verify_lease()?;
    let _ = left.cleanup_temp_files(None).await;
    let _ = right.cleanup_temp_files(None).await;

    Ok(ctx.report)
}

/// Pre-step (`docs/specs/state.md` §7.4): recovers stranded `.sumsync.case.*` and `.sumsync.swap.*`
/// entries by matching them against interrupted `Move` rows before scanning or temp cleanup.
#[allow(clippy::too_many_lines)]
async fn recover_stranded_case_and_swap_entries(
    ctx: &mut ReconcileContext<'_>,
    reconcile_ops: &[TransferJournalEntry],
    stale_pending_ops: &[TransferJournalEntry],
    handled_op_ids: &mut HashSet<String>,
    promoted_reconcile_ops: &mut Vec<TransferJournalEntry>,
) -> Result<(), RunnerError> {
    // 1. Recover stranded 2-step case-only renames (`.sumsync.case.<job8>.<op_id>`).
    for op in reconcile_ops {
        ctx.check_cancel()?;
        if let Action::Move {
            side,
            from,
            to,
            case_only: true,
            expected_source,
            ..
        } = &op.action
        {
            let temp_name = case_file_name(&ctx.job8, &op.op_id);
            let temp_seg = RelPath::from_segments([temp_name.as_str()])?;
            let temp_path = match from.parent() {
                Some(parent) => parent.join_path(&temp_seg),
                None => temp_seg,
            };

            let ep = ctx.endpoint(*side);
            let Some(temp_entry) = ep.stat(&temp_path).await? else {
                continue;
            };

            let to_now = ep.stat(to).await?;
            let from_now = ep.stat(from).await?;

            // If this case-only rename belongs to an incomplete compound `action_group_id`
            // (e.g., grouped case-only rename + edit where the follow-up Copy is still Pending),
            // roll back to `from` instead of completing to `to` so we never leave Right at `to`
            // with old content (preventing false CreateCreate conflicts, B6).
            let group_incomplete = if let Some(ref gid) = op.action_group_id {
                let siblings = {
                    let guard = ctx.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.list_action_group_entries(&op.run_id, gid)?
                };
                siblings.iter().any(|s| {
                    s.op_id != op.op_id
                        && matches!(
                            s.status,
                            JournalStatus::Pending | JournalStatus::Aborted | JournalStatus::Failed
                        )
                })
            } else {
                false
            };

            if !group_incomplete
                && to_now.is_none()
                && entry_matches_source_state(&temp_entry, expected_source)
            {
                ctx.verify_lease()?;
                let expected_temp = ExpectedEntryState::from_entry(&temp_entry);
                match ep
                    .move_entry_if_unchanged(
                        &temp_path,
                        to,
                        &expected_temp,
                        &ExpectedEntryState::absent(),
                    )
                    .await
                {
                    Ok(_) => {
                        debug!(
                            op_id = %op.op_id,
                            temp = %temp_path,
                            to = %to,
                            "pre-step completed stranded .sumsync.case.* rename -> advancing to Case A"
                        );
                    }
                    Err(err) => {
                        warn!(
                            op_id = %op.op_id,
                            temp = %temp_path,
                            to = %to,
                            error = %err,
                            "pre-step could not complete .sumsync.case.* rename; attempting rollback to origin"
                        );
                        if from_now.is_none() {
                            ctx.verify_lease()?;
                            let _ = ep
                                .move_entry_if_unchanged(
                                    &temp_path,
                                    from,
                                    &expected_temp,
                                    &ExpectedEntryState::absent(),
                                )
                                .await;
                        }
                    }
                }
            } else if from_now.is_none() {
                ctx.verify_lease()?;
                let expected_temp = ExpectedEntryState::from_entry(&temp_entry);
                let _ = ep
                    .move_entry_if_unchanged(
                        &temp_path,
                        from,
                        &expected_temp,
                        &ExpectedEntryState::absent(),
                    )
                    .await;
                debug!(
                    op_id = %op.op_id,
                    temp = %temp_path,
                    from = %from,
                    "pre-step rolled back stranded .sumsync.case.* entry to original path -> Case B"
                );
            }
        }
    }

    // 2. Recover stranded `.sumsync.swap.*` staging entries across interrupted runs
    // (handles both mid-op crashes and crashes between swap Leg 1, middle legs, and Leg 2).
    let mut interrupted_runs: BTreeSet<String> = BTreeSet::new();
    for op in reconcile_ops.iter().chain(stale_pending_ops.iter()) {
        interrupted_runs.insert(op.run_id.clone());
    }

    for run_id in interrupted_runs {
        ctx.check_cancel()?;
        let run_ops = ctx.journal_for_run(&run_id)?;

        // Map `(side, swap_path) -> (orig_from, expected_source)` from Leg 1 evacuations,
        // and `(side, swap_path) -> (final_to, complete_op)` from Leg 2 completions.
        let mut evac_by_swap: HashMap<(Side, RelPath), (RelPath, ExpectedEntryState)> =
            HashMap::new();
        let mut complete_by_swap: HashMap<(Side, RelPath), (RelPath, TransferJournalEntry)> =
            HashMap::new();

        for op in &run_ops {
            if let Action::Move {
                side,
                from,
                to,
                expected_source,
                ..
            } = &op.action
            {
                if is_swap_temp_path(to) {
                    evac_by_swap
                        .insert((*side, to.clone()), (from.clone(), expected_source.clone()));
                } else if is_swap_temp_path(from) {
                    complete_by_swap.insert((*side, from.clone()), (to.clone(), op.clone()));
                }
            }
        }

        let mut swap_keys: Vec<(Side, RelPath)> = evac_by_swap
            .keys()
            .chain(complete_by_swap.keys())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        swap_keys.sort_by(|a, b| {
            let side_rank = |s: Side| match s {
                Side::Left => 0u8,
                Side::Right => 1u8,
            };
            side_rank(a.0)
                .cmp(&side_rank(b.0))
                .then_with(|| a.1.cmp(&b.1))
        });

        for (side, swap_path) in swap_keys {
            ctx.check_cancel()?;
            let ep = ctx.endpoint(side);
            let Some(swap_entry) = ep.stat(&swap_path).await? else {
                continue;
            };

            let complete_info = complete_by_swap.get(&(side, swap_path.clone()));
            let evac_info = evac_by_swap.get(&(side, swap_path.clone()));
            let expected_src = evac_info.map(|(_, exp)| exp).or_else(|| {
                complete_info.and_then(|(_, op)| match &op.action {
                    Action::Move {
                        expected_source, ..
                    } => Some(expected_source),
                    _ => None,
                })
            });

            let mut completed = false;
            if let Some((final_to, complete_op)) = complete_info {
                let dest_now = ep.stat(final_to).await?;
                let matches_src =
                    expected_src.is_none_or(|exp| entry_matches_source_state(&swap_entry, exp));
                if dest_now.is_none() && matches_src {
                    // B3: Reconcile any earlier `ReconcileRequired` middle-leg `Move` that vacated
                    // `final_to` BEFORE we refill `final_to` with `swap_path`, so its Case A check
                    // sees `from == final_to` still absent and commits its baseline cleanly!
                    for mid_op in &run_ops {
                        if mid_op.status == JournalStatus::ReconcileRequired
                            && !handled_op_ids.contains(&mid_op.op_id)
                            && mid_op.action_group_id.is_none()
                        {
                            if let Action::Move {
                                side: mid_side,
                                from: mid_from,
                                ..
                            } = &mid_op.action
                            {
                                if *mid_side == side && mid_from == final_to {
                                    reconcile_standalone_op(ctx, mid_op).await?;
                                    handled_op_ids.insert(mid_op.op_id.clone());
                                }
                            }
                        }
                    }

                    ctx.verify_lease()?;
                    let exp_swap = ExpectedEntryState::from_entry(&swap_entry);
                    match ep
                        .move_entry_if_unchanged(
                            &swap_path,
                            final_to,
                            &exp_swap,
                            &ExpectedEntryState::absent(),
                        )
                        .await
                    {
                        Ok(_) => {
                            debug!(
                                swap = %swap_path,
                                to = %final_to,
                                "pre-step completed stranded .sumsync.swap.* rename -> Case A"
                            );
                            completed = true;
                            // B3: If `complete_op` was still `Pending` (crashed between middle leg
                            // and Leg 2), promote it to `ReconcileRequired` so Step 2 runs Case A
                            // and commits `baseline[final_to]` (and directory descendants)!
                            if complete_op.status == JournalStatus::Pending
                                && !handled_op_ids.contains(&complete_op.op_id)
                            {
                                ctx.transition_status(
                                    &complete_op.op_id,
                                    JournalStatus::ReconcileRequired,
                                    Some("promoted swap Leg 2 after pre-step completion"),
                                )?;
                                let mut promoted = complete_op.clone();
                                promoted.status = JournalStatus::ReconcileRequired;
                                promoted_reconcile_ops.push(promoted);
                            }
                        }
                        Err(err) => {
                            warn!(
                                swap = %swap_path,
                                to = %final_to,
                                error = %err,
                                "pre-step failed completing .sumsync.swap.* rename; will try rollback"
                            );
                        }
                    }
                }
            }

            if !completed {
                if let Some((orig_from, _)) = evac_info {
                    if ep.stat(orig_from).await?.is_none() {
                        ctx.verify_lease()?;
                        let exp_swap = ExpectedEntryState::from_entry(&swap_entry);
                        if ep
                            .move_entry_if_unchanged(
                                &swap_path,
                                orig_from,
                                &exp_swap,
                                &ExpectedEntryState::absent(),
                            )
                            .await
                            .is_ok()
                        {
                            debug!(
                                swap = %swap_path,
                                orig = %orig_from,
                                "pre-step rolled back stranded .sumsync.swap.* entry to origin -> Case B"
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Evaluates whether `op` satisfies **Case A (Committed on Target)** and returns the baseline
/// mutations it contributes when verified committed.
#[allow(clippy::too_many_lines)]
async fn evaluate_case_a(
    ctx: &mut ReconcileContext<'_>,
    op: &TransferJournalEntry,
    in_compound_group: bool,
) -> Result<Option<Vec<BaselineMutation>>, RunnerError> {
    match &op.action {
        Action::Copy { from, to, path, .. } => {
            let src_ep = ctx.endpoint(*from);
            let tgt_ep = ctx.endpoint(*to);
            let Some(tgt_now) = tgt_ep.stat(path).await? else {
                return Ok(None);
            };
            if tgt_now.kind != EntryKind::File {
                return Ok(None);
            }
            if let Some(exp_size) = op.expected_size {
                if tgt_now.size != exp_size {
                    return Ok(None);
                }
            }

            let src_now = src_ep.stat(path).await?;
            let verified_hash = if let Some(ref exp_hash) = op.expected_hash {
                let tgt_hash = resolve_entry_hash(tgt_ep, path, &tgt_now, exp_hash.alg).await?;
                if tgt_hash.as_ref() != Some(exp_hash) {
                    return Ok(None);
                }
                Some(exp_hash.clone())
            } else {
                // No pre-plan hash was persisted in the journal: require live source to still
                // match `source_pre_state` and verify identical content via a common hash alg.
                let Some(ref src_entry) = src_now else {
                    return Ok(None);
                };
                let Some(ref src_pre) = op.source_pre_state else {
                    return Ok(None);
                };
                if !entry_matches_expected_strict(Some(src_entry), src_pre) {
                    return Ok(None);
                }
                let src_caps = src_ep.capabilities();
                let tgt_caps = tgt_ep.capabilities();
                if let Some(alg) = src_caps.common_hash_algorithm(&tgt_caps) {
                    let src_h = resolve_entry_hash(src_ep, path, src_entry, alg).await?;
                    let tgt_h = resolve_entry_hash(tgt_ep, path, &tgt_now, alg).await?;
                    if src_h.is_none() || src_h != tgt_h {
                        return Ok(None);
                    }
                    src_h
                } else {
                    let gran = src_caps
                        .mtime_granularity_ms
                        .max(tgt_caps.mtime_granularity_ms);
                    let mtime_diff = src_entry.mtime_ms.abs_diff(tgt_now.mtime_ms);
                    if src_entry.size != tgt_now.size || mtime_diff > gran {
                        return Ok(None);
                    }
                    None
                }
            };

            // Build baseline entry representing the exact synced state that landed on target:
            // use live source if it still matches `source_pre_state`, otherwise reconstruct from
            // `source_pre_state` so post-crash edits on source are detected cleanly as `Modified`
            // instead of causing false `BothModified` conflicts!
            let src_for_baseline = match (&src_now, &op.source_pre_state) {
                (Some(live_src), Some(pre))
                    if entry_matches_expected_strict(Some(live_src), pre) =>
                {
                    live_src.clone()
                }
                (_, Some(pre)) => {
                    synthesize_entry_from_pre_state(path, pre, &tgt_now, verified_hash.clone())
                }
                (Some(live_src), None) => live_src.clone(),
                (None, None) => return Ok(None),
            };

            let (left_e, right_e) = order_pair(*from, &src_for_baseline, &tgt_now);
            let entry = build_baseline_entry(path, left_e, right_e, verified_hash, ctx.now_ms);
            Ok(Some(vec![BaselineMutation::Upsert(entry)]))
        }

        Action::Move {
            side,
            from,
            to,
            kind,
            expected_source,
            ..
        } => {
            let ep = ctx.endpoint(*side);
            let other_ep = ctx.endpoint(side.other());

            if is_swap_temp_path(to) {
                // Swap Leg 1 (`orig -> .sumsync.swap.*`): only considered landed if `orig` is
                // absent AND either swap temp is still present or already completed.
                let from_now = ep.stat(from).await?;
                let swap_now = ep.stat(to).await?;
                if from_now.is_none() && swap_now.is_none() {
                    // Swap already moved through to its final destination in pre-step!
                    return Ok(Some(Vec::new()));
                }
                return Ok(None);
            }

            let from_now = ep.stat(from).await?;
            let Some(to_now) = ep.stat(to).await? else {
                return Ok(None);
            };
            if from_now.is_some() {
                return Ok(None);
            }
            if to_now.kind != *kind || !entry_matches_source_state(&to_now, expected_source) {
                return Ok(None);
            }

            let mut mutations = Vec::new();
            let baseline = {
                let guard = ctx.store.lock().unwrap_or_else(PoisonError::into_inner);
                guard.load_baseline(&ctx.job.job_id)?
            };

            if !is_swap_temp_path(from) && from != to && baseline.contains_key(from) {
                mutations.push(BaselineMutation::Delete(from.clone()));
            }

            // If a later unstarted op in the same run targeted `(side, to)` (e.g., grouped
            // case-only rename + edit), remap only `side`'s moved metadata when standalone, or
            // let the compound group's follow-up op supply the final `Upsert`.
            let run_ops = ctx.journal_for_run(&op.run_id)?;
            let has_later_target_op = run_ops.iter().any(|other| {
                other.op_index > op.op_index
                    && match &other.action {
                        Action::Copy {
                            to: target_side,
                            path,
                            ..
                        }
                        | Action::CreateSymlink {
                            side: target_side,
                            path,
                            ..
                        }
                        | Action::Delete {
                            side: target_side,
                            path,
                            ..
                        } => *target_side == *side && path == to,
                        _ => false,
                    }
            });

            if !in_compound_group {
                if has_later_target_op {
                    if let Some(orig_base) = baseline.get(from) {
                        mutations.push(BaselineMutation::Upsert(remap_baseline_for_moved_side(
                            orig_base, to, *side, &to_now, ctx.now_ms,
                        )));
                    }
                } else if let Some(other_entry) = other_ep.stat(to).await? {
                    if other_entry.kind == to_now.kind {
                        let hash = baseline
                            .get(from)
                            .and_then(|b| b.hash.clone())
                            .or_else(|| other_entry.hash.clone())
                            .or_else(|| to_now.hash.clone());
                        let (left_e, right_e) = order_pair(*side, &to_now, &other_entry);
                        mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                            to, left_e, right_e, hash, ctx.now_ms,
                        )));
                    }
                }
            }

            if *kind == EntryKind::Directory {
                let swap_origin = if is_swap_temp_path(from) {
                    run_ops.iter().find_map(|other| match &other.action {
                        Action::Move {
                            side: s,
                            from: orig,
                            to: t,
                            ..
                        } if *s == *side && t == from => Some(orig.clone()),
                        _ => None,
                    })
                } else {
                    Some(from.clone())
                };

                if let Some(ref orig_root) = swap_origin {
                    let is_swap_leg2 = is_swap_temp_path(from);
                    let common_child_alg = if is_swap_leg2 {
                        let ep_hashes = &ep.capabilities().supported_hashes;
                        let other_hashes = &other_ep.capabilities().supported_hashes;
                        [
                            HashAlgorithm::Blake3,
                            HashAlgorithm::Sha256,
                            HashAlgorithm::QuickXor,
                        ]
                        .into_iter()
                        .find(|a| ep_hashes.contains(a) && other_hashes.contains(a))
                    } else {
                        None
                    };
                    let desc_entries: Vec<(RelPath, BaselineEntry)> = baseline
                        .iter()
                        .filter(|(p, _)| p.is_descendant_of(orig_root))
                        .map(|(p, b)| (p.clone(), b.clone()))
                        .collect();
                    for (old_p, old_base) in desc_entries {
                        let keep_old = is_swap_leg2 && other_ep.stat(&old_p).await?.is_some();
                        if !keep_old {
                            mutations.push(BaselineMutation::Delete(old_p.clone()));
                        }
                        if !in_compound_group {
                            if let Some(rel) = old_p.strip_prefix(orig_root) {
                                let new_p = to.join_path(&rel);
                                if let (Some(moved_child), Some(other_child)) =
                                    (ep.stat(&new_p).await?, other_ep.stat(&new_p).await?)
                                {
                                    if moved_child.kind != other_child.kind {
                                        continue;
                                    }
                                    if moved_child.kind == EntryKind::File
                                        && moved_child.size != other_child.size
                                    {
                                        continue;
                                    }
                                    if moved_child.kind == EntryKind::Symlink
                                        && moved_child.symlink_target != other_child.symlink_target
                                    {
                                        continue;
                                    }
                                    // B3: For directory swap Leg 2 (`is_swap_leg2`), `op1`
                                    // (`dirB -> dirA`) may have already overwritten
                                    // `baseline[orig_root/rel]` with `dirB`'s hash. Never copy
                                    // `old_base.hash` across a swap leg; verify live content hash
                                    // on both sides instead!
                                    let child_hash = if is_swap_leg2 {
                                        if moved_child.kind == EntryKind::File {
                                            if let Some(alg) = common_child_alg {
                                                let h1 = resolve_entry_hash(
                                                    ep,
                                                    &new_p,
                                                    &moved_child,
                                                    alg,
                                                )
                                                .await?;
                                                let h2 = resolve_entry_hash(
                                                    other_ep,
                                                    &new_p,
                                                    &other_child,
                                                    alg,
                                                )
                                                .await?;
                                                match (h1, h2) {
                                                    (Some(a), Some(b)) if a != b => continue,
                                                    (Some(a), _) => Some(a),
                                                    (None, Some(b)) => Some(b),
                                                    (None, None) => None,
                                                }
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        old_base
                                            .hash
                                            .or_else(|| other_child.hash.clone())
                                            .or_else(|| moved_child.hash.clone())
                                    };
                                    let (lc, rc) = order_pair(*side, &moved_child, &other_child);
                                    mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                                        &new_p, lc, rc, child_hash, ctx.now_ms,
                                    )));
                                }
                            }
                        }
                    }
                }
            }

            Ok(Some(mutations))
        }

        Action::Delete { side, path, .. } => {
            let ep = ctx.endpoint(*side);
            if ep.stat(path).await?.is_none() {
                Ok(Some(vec![BaselineMutation::Delete(path.clone())]))
            } else {
                Ok(None)
            }
        }

        Action::CreateDir { side, path, .. } => {
            let ep = ctx.endpoint(*side);
            let other_ep = ctx.endpoint(side.other());
            let Some(created) = ep.stat(path).await? else {
                return Ok(None);
            };
            if created.kind != EntryKind::Directory {
                return Ok(None);
            }
            let mut mutations = Vec::new();
            if let Some(other_entry) = other_ep.stat(path).await? {
                if other_entry.kind == EntryKind::Directory {
                    let (left_e, right_e) = order_pair(*side, &created, &other_entry);
                    mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                        path, left_e, right_e, None, ctx.now_ms,
                    )));
                }
            }
            Ok(Some(mutations))
        }

        Action::CreateSymlink {
            side, path, target, ..
        } => {
            let ep = ctx.endpoint(*side);
            let other_ep = ctx.endpoint(side.other());
            let Some(created) = ep.stat(path).await? else {
                return Ok(None);
            };
            if created.kind != EntryKind::Symlink
                || created.symlink_target.as_deref() != Some(target.as_str())
            {
                return Ok(None);
            }
            let mut mutations = Vec::new();
            if let Some(other_entry) = other_ep.stat(path).await? {
                if other_entry.kind == EntryKind::Symlink
                    && other_entry.symlink_target.as_deref() == Some(target.as_str())
                {
                    let (left_e, right_e) = order_pair(*side, &created, &other_entry);
                    mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                        path, left_e, right_e, None, ctx.now_ms,
                    )));
                }
            }
            Ok(Some(mutations))
        }

        Action::ReplaceSubtree {
            target_side,
            path,
            descendants_deepest_first,
            replacement_kind,
            ..
        } => {
            let ep = ctx.endpoint(*target_side);
            let tgt_now = ep.stat(path).await?;
            let landed = tgt_now.is_none()
                || tgt_now
                    .as_ref()
                    .is_some_and(|e| e.kind == *replacement_kind);
            if !landed {
                return Ok(None);
            }
            let mutations: Vec<BaselineMutation> = descendants_deepest_first
                .iter()
                .map(|(p, _)| BaselineMutation::Delete(p.clone()))
                .collect();
            Ok(Some(mutations))
        }

        Action::RecordBaselineOnly { .. }
        | Action::RefreshFileIdOnly { .. }
        | Action::ForgetBaseline { .. } => Ok(None),
    }
}

/// Reconciles an entire compound `action_group_id` (`ReplaceSubtree + Copy`,
/// `Delete(pre_replace) + CreateDir`, grouped `Move + Copy`, `KeepBothRename`) atomically
/// (`docs/specs/state.md` §7.4).
#[allow(clippy::too_many_lines)]
async fn reconcile_action_group(
    ctx: &mut ReconcileContext<'_>,
    run_id: &str,
    action_group_id: &str,
    handled_op_ids: &mut HashSet<String>,
) -> Result<(), RunnerError> {
    let siblings = {
        let guard = ctx.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.list_action_group_entries(run_id, action_group_id)?
    };
    if siblings.is_empty() {
        return Ok(());
    }

    for op in &siblings {
        handled_op_ids.insert(op.op_id.clone());
    }

    let all_already_complete = siblings
        .iter()
        .all(|op| matches!(op.status, JournalStatus::Done | JournalStatus::Reconciled));
    if all_already_complete {
        return Ok(());
    }

    // Check if EVERY step in the group either already completed (`Done`/`Reconciled`) OR passes
    // Case A endpoint verification. A group with any `Pending`, `Aborted`, `Failed`, or non-Case-A
    // step is incomplete and MUST NOT mutate `baseline_entries`!
    let mut group_complete = true;
    let mut group_mutations: Vec<BaselineMutation> = Vec::new();
    let mut reconcile_required_ids: Vec<String> = Vec::new();

    for op in &siblings {
        match op.status {
            JournalStatus::Done | JournalStatus::Reconciled => {
                // B2: Collect baseline deletions from earlier destructive/move steps AND
                // reconstruct/verify baseline `Upsert`s from already-`Done` constructive steps
                // (`Copy`, `CreateDir`, `CreateSymlink`) whose baseline commit was deferred until
                // the final step of the compound group!
                match &op.action {
                    Action::Copy { .. }
                    | Action::CreateDir { .. }
                    | Action::CreateSymlink { .. } => {
                        if let Some(mut step_muts) = evaluate_case_a(ctx, op, true).await? {
                            group_mutations.append(&mut step_muts);
                        } else {
                            group_complete = false;
                        }
                    }
                    _ => {
                        collect_completed_step_baseline_mutations(ctx, op, &mut group_mutations)?;
                    }
                }
            }
            JournalStatus::ReconcileRequired => {
                if let Some(mut step_muts) = evaluate_case_a(ctx, op, true).await? {
                    group_mutations.append(&mut step_muts);
                    reconcile_required_ids.push(op.op_id.clone());
                } else {
                    group_complete = false;
                }
            }
            JournalStatus::Pending
            | JournalStatus::InProgress
            | JournalStatus::Resumable
            | JournalStatus::Superseded
            | JournalStatus::Failed
            | JournalStatus::Aborted => {
                group_complete = false;
            }
        }
    }

    if group_complete && !reconcile_required_ids.is_empty() {
        // Group Case A: mark intermediate `ReconcileRequired` steps `Reconciled` with empty
        // baseline mutations, then commit the entire group's baseline atomically on the final step!
        let last_idx = reconcile_required_ids.len() - 1;
        for op_id in &reconcile_required_ids[..last_idx] {
            ctx.complete_reconciled_with_baseline(op_id, &[])?;
            ctx.report.reconciled += 1;
        }
        let final_op_id = &reconcile_required_ids[last_idx];
        ctx.complete_reconciled_with_baseline(final_op_id, &group_mutations)?;
        ctx.report.reconciled += 1;
        debug!(
            run_id = %run_id,
            action_group_id = %action_group_id,
            mutations = group_mutations.len(),
            "reconciled complete compound action_group_id atomically (Case A)"
        );
        return Ok(());
    }

    // Group Case B / Case C (incomplete group):
    // 1. NEVER update `baseline_entries`.
    // 2. Abort/fail all incomplete (`Pending` / `ReconcileRequired`) steps and clean temp files.
    // 3. Perform best-effort no-clobber restore of versioned victims moved by earlier steps
    //    (e.g., `ReplaceSubtree` or `Delete(pre_replace)`) when the target slot is vacant so the
    //    next fresh scan converges with zero false conflicts and zero data loss.
    for op in &siblings {
        match op.status {
            JournalStatus::ReconcileRequired => {
                reconcile_uncommitted_or_case_c(ctx, op).await?;
            }
            JournalStatus::Pending => {
                ctx.transition_status(
                    &op.op_id,
                    JournalStatus::Aborted,
                    Some("aborted incomplete compound action_group_id step during startup reconciliation"),
                )?;
                ctx.report.aborted += 1;
            }
            _ => {}
        }
    }

    // Restore victims from any earlier step in reverse order (only when target slot is absent).
    for op in siblings.iter().rev() {
        if !matches!(
            op.status,
            JournalStatus::Done | JournalStatus::Reconciled | JournalStatus::ReconcileRequired
        ) {
            continue;
        }
        match &op.action {
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                let _ = ctx
                    .restore_replace_subtree_backup(
                        *target_side,
                        &op.run_id,
                        &op.op_id,
                        path,
                        descendants_deepest_first,
                    )
                    .await?;
            }
            Action::Delete {
                side,
                path,
                pre_replace: true,
                ..
            } => {
                let _ = ctx
                    .restore_versioned_victim_if_absent(*side, &op.run_id, &op.op_id, path)
                    .await?;
            }
            Action::Move {
                side,
                from,
                to,
                case_only,
                expected_source,
                expected_target,
                ..
            } => {
                // B6 & B2: When a grouped Move (e.g. case-only rename + edit, or `KeepBothRename`
                // loser move) already moved `from -> to` while a follow-up Copy did not land,
                // perform a best-effort no-clobber rollback `to -> from` when `from` is absent
                // and `to` still matches `expected_source`. On `!supports_case_only_rename`
                // endpoints (FAT32, APFS, SMB/SFTP), use the 2-step `.sumsync.case.*` rollback so
                // `move_entry_if_unchanged` is never rejected with `Unsupported("case_only_rename")`.
                let ep = ctx.endpoint(*side);
                if ep.stat(from).await?.is_none() {
                    if let Some(to_entry) = ep.stat(to).await? {
                        if entry_matches_source_state(&to_entry, expected_source) {
                            if *case_only && !ep.capabilities().supports_case_only_rename {
                                let tmp_name =
                                    case_file_name(&job_prefix(&ctx.job.job_id), &op.op_id);
                                if let Ok(tmp_seg) = RelPath::from_segments([tmp_name.as_str()]) {
                                    let tmp_path = match from.parent() {
                                        Some(parent) => parent.join_path(&tmp_seg),
                                        None => tmp_seg,
                                    };
                                    ctx.verify_lease()?;
                                    if let Ok(staged) = ep
                                        .move_entry_if_unchanged(
                                            to,
                                            &tmp_path,
                                            &ExpectedEntryState::from_entry(&to_entry),
                                            &ExpectedEntryState::absent(),
                                        )
                                        .await
                                    {
                                        ctx.verify_lease()?;
                                        if ep
                                            .move_entry_if_unchanged(
                                                &tmp_path,
                                                from,
                                                &ExpectedEntryState::from_entry(&staged),
                                                &ExpectedEntryState::absent(),
                                            )
                                            .await
                                            .is_err()
                                        {
                                            ctx.verify_lease()?;
                                            let _ = ep
                                                .move_entry_if_unchanged(
                                                    &tmp_path,
                                                    to,
                                                    &ExpectedEntryState::from_entry(&staged),
                                                    &ExpectedEntryState::absent(),
                                                )
                                                .await;
                                        }
                                    }
                                }
                            } else {
                                ctx.verify_lease()?;
                                let _ = ep
                                    .move_entry_if_unchanged(
                                        to,
                                        from,
                                        &ExpectedEntryState::from_entry(&to_entry),
                                        &ExpectedEntryState::absent(),
                                    )
                                    .await;
                            }
                        }
                    }
                }
                if expected_target.exists {
                    let _ = ctx
                        .restore_versioned_victim_if_absent(*side, &op.run_id, &op.op_id, to)
                        .await?;
                }
            }
            _ => {}
        }
    }

    Ok(())
}

fn collect_completed_step_baseline_mutations(
    ctx: &ReconcileContext<'_>,
    op: &TransferJournalEntry,
    out: &mut Vec<BaselineMutation>,
) -> Result<(), RunnerError> {
    match &op.action {
        Action::ReplaceSubtree {
            descendants_deepest_first,
            ..
        } => {
            for (desc_path, _) in descendants_deepest_first {
                out.push(BaselineMutation::Delete(desc_path.clone()));
            }
        }
        Action::Delete { path, .. } => {
            out.push(BaselineMutation::Delete(path.clone()));
        }
        Action::Move { from, to, kind, .. } if !is_swap_temp_path(from) && from != to => {
            out.push(BaselineMutation::Delete(from.clone()));
            if *kind == EntryKind::Directory {
                let baseline = {
                    let guard = ctx.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.load_baseline(&ctx.job.job_id)?
                };
                for p in baseline.keys().filter(|p| p.is_descendant_of(from)) {
                    out.push(BaselineMutation::Delete(p.clone()));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Reconciles a single standalone `reconcile_required` operation against Cases A, B, and C.
async fn reconcile_standalone_op(
    ctx: &mut ReconcileContext<'_>,
    op: &TransferJournalEntry,
) -> Result<(), RunnerError> {
    // Check Case A (Committed on Target) first.
    if let Some(mutations) = evaluate_case_a(ctx, op, false).await? {
        // Best-effort cleanup of any residual temp file for this op.
        if let Some(side) = target_side_for_action(&op.action) {
            let _ = ctx.endpoint(side).cleanup_temp_files(Some(&op.op_id)).await;
        }
        ctx.complete_reconciled_with_baseline(&op.op_id, &mutations)?;
        ctx.report.reconciled += 1;
        debug!(
            op_id = %op.op_id,
            path = %op.rel_path,
            mutations = mutations.len(),
            "startup reconciliation Case A: verified committed on target and updated baseline"
        );
        return Ok(());
    }

    // Otherwise handle Case B (uncommitted / external edit / resumable) or Case C (non-atomic overwrite).
    reconcile_uncommitted_or_case_c(ctx, op).await
}

/// Handles Cases B and C for a `reconcile_required` operation whose expected post-state did NOT
/// land on target.
#[allow(clippy::too_many_lines)]
async fn reconcile_uncommitted_or_case_c(
    ctx: &mut ReconcileContext<'_>,
    op: &TransferJournalEntry,
) -> Result<(), RunnerError> {
    let target_side = target_side_for_action(&op.action);

    if let Action::Copy { to, path, .. } = &op.action {
        let tgt_ep = ctx.endpoint(*to);
        let tgt_caps = tgt_ep.capabilities();
        let tgt_now = tgt_ep.stat(path).await?;
        let was_overwrite = op.target_pre_state.as_ref().is_some_and(|s| s.exists);
        let matches_pre_state = op
            .target_pre_state
            .as_ref()
            .is_some_and(|pre| entry_matches_expected_strict(tgt_now.as_ref(), pre));

        // If versioning moved the existing victim out before `write_stream` crashed, leaving the
        // target slot absent, restore the versioned victim no-clobber so the next plan converges
        // with zero false ModifyDelete conflicts.
        if was_overwrite && tgt_now.is_none() {
            let restored = ctx
                .restore_versioned_victim_if_absent(*to, &op.run_id, &op.op_id, path)
                .await?;
            let _ = tgt_ep.cleanup_temp_files(Some(&op.op_id)).await;
            ctx.transition_status(
                &op.op_id,
                JournalStatus::Aborted,
                Some(if restored {
                    "Case B: restored versioned victim after interrupted copy"
                } else {
                    "Case B: aborted interrupted copy with vacant target"
                }),
            )?;
            ctx.report.aborted += 1;
            return Ok(());
        }

        // Case C — Non-Atomic Overwrite Interrupted Mid-Write (`docs/specs/state.md` §7.4):
        // `!supports_atomic_rename` AND overwriting `Copy` AND target matches NEITHER
        // `target_pre_state` NOR expected post-state.
        if !tgt_caps.supports_atomic_rename && was_overwrite && !matches_pre_state {
            let _ = tgt_ep.cleanup_temp_files(Some(&op.op_id)).await;
            if let Some((vpath, backup_entry)) = ctx
                .find_versioned_backup(*to, &op.run_id, &op.op_id, path)
                .await?
            {
                // Remove corrupted partial bytes at `path` (conditional on current partial state),
                // then move the versioned backup back to `path` no-clobber.
                ctx.verify_lease()?;
                if let Some(ref partial) = tgt_now {
                    tgt_ep
                        .delete_entry_if_unchanged(path, &ExpectedEntryState::from_entry(partial))
                        .await?;
                }
                ctx.verify_lease()?;
                tgt_ep
                    .move_entry_if_unchanged(
                        &vpath,
                        path,
                        &ExpectedEntryState::from_entry(&backup_entry),
                        &ExpectedEntryState::absent(),
                    )
                    .await?;

                let msg =
                    "Case C: restored versioned backup after interrupted non-atomic overwrite";
                ctx.transition_status(&op.op_id, JournalStatus::Aborted, Some(msg))?;
                ctx.push_recovery_audit(op, AuditOutcome::Skipped, "case_c_restored", msg);
                ctx.report.aborted += 1;
                warn!(
                    op_id = %op.op_id,
                    path = %path,
                    backup = %vpath,
                    "{msg}"
                );
                return Ok(());
            }

            // No backup exists (`PermanentDelete` + `allow_non_atomic_overwrite = true`):
            // mark `Failed`, keep `baseline_entries` untouched, and emit an explicit recovery
            // audit event rather than guessing which version won.
            let msg = "Case C: non-atomic overwrite interrupted mid-write with no versioned backup; baseline untouched and manual inspection required";
            ctx.transition_status(&op.op_id, JournalStatus::Failed, Some(msg))?;
            ctx.push_recovery_audit(op, AuditOutcome::Failed, "case_c_no_backup", msg);
            ctx.report.failed += 1;
            warn!(op_id = %op.op_id, path = %path, "{msg}");
            return Ok(());
        }

        // Case B.1 — Preserve valid, unexpired resumable upload session when target is still in
        // `target_pre_state`.
        if matches_pre_state {
            if let (Some(enc), Some(exp)) = (&op.upload_session_url_enc, op.session_expires_ms) {
                if !enc.is_empty() && exp > ctx.now_ms {
                    let mut guard = ctx.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard
                        .mark_journal_resumable(
                            ctx.lease,
                            &op.op_id,
                            None,
                            exp,
                            op.bytes_transferred,
                            Some("preserved unexpired resumable upload session during startup reconciliation"),
                            ctx.now_ms,
                        )
                        .map_err(RunnerError::from_state)?;
                    ctx.report.resumable += 1;
                    debug!(
                        op_id = %op.op_id,
                        path = %path,
                        bytes = op.bytes_transferred,
                        "startup reconciliation Case B.1: preserved resumable upload session"
                    );
                    return Ok(());
                }
            }
        }

        // Case B.1 (temp cleanup) or Case B.2 (external concurrent edit on atomic endpoint):
        // clean temp file ONLY, never mutate externally edited target or baseline, mark `Aborted`.
        let _ = tgt_ep.cleanup_temp_files(Some(&op.op_id)).await;
        let reason = if matches_pre_state {
            "Case B.1: uncommitted copy aborted and temp file cleaned"
        } else {
            "Case B.2: target changed externally during crash; aborted without mutating target or baseline"
        };
        ctx.transition_status(&op.op_id, JournalStatus::Aborted, Some(reason))?;
        ctx.report.aborted += 1;
        return Ok(());
    }

    // Non-Copy operations (Move, CreateSymlink, CreateDir, Delete, ReplaceSubtree, baseline-only):
    // If an overwriting op moved a victim into versions and left target vacant, restore no-clobber.
    match &op.action {
        Action::Move {
            side,
            to,
            expected_target,
            ..
        } if expected_target.exists => {
            let _ = ctx
                .restore_versioned_victim_if_absent(*side, &op.run_id, &op.op_id, to)
                .await?;
        }
        Action::CreateSymlink {
            side,
            path,
            expected_target,
            ..
        } if expected_target.exists => {
            let _ = ctx
                .restore_versioned_victim_if_absent(*side, &op.run_id, &op.op_id, path)
                .await?;
        }
        Action::ReplaceSubtree {
            target_side,
            path,
            descendants_deepest_first,
            ..
        } => {
            let _ = ctx
                .restore_replace_subtree_backup(
                    *target_side,
                    &op.run_id,
                    &op.op_id,
                    path,
                    descendants_deepest_first,
                )
                .await?;
        }
        _ => {}
    }

    if let Some(side) = target_side {
        let _ = ctx.endpoint(side).cleanup_temp_files(Some(&op.op_id)).await;
    }
    ctx.transition_status(
        &op.op_id,
        JournalStatus::Aborted,
        Some("Case B: aborted uncommitted operation during startup reconciliation"),
    )?;
    ctx.report.aborted += 1;
    Ok(())
}

async fn resolve_entry_hash(
    ep: &dyn StorageEndpoint,
    path: &RelPath,
    entry: &FileEntry,
    alg: HashAlgorithm,
) -> Result<Option<ContentHash>, RunnerError> {
    if let Some(ref h) = entry.hash {
        if h.alg == alg {
            return Ok(Some(h.clone()));
        }
    }
    if !ep.capabilities().supported_hashes.contains(&alg) {
        return Ok(None);
    }
    Ok(Some(ep.compute_hash(path, alg).await?))
}

fn target_side_for_action(action: &Action) -> Option<Side> {
    match action {
        Action::CreateDir { side, .. }
        | Action::CreateSymlink { side, .. }
        | Action::Move { side, .. }
        | Action::Delete { side, .. } => Some(*side),
        Action::Copy { to, .. } => Some(*to),
        Action::ReplaceSubtree { target_side, .. } => Some(*target_side),
        Action::RecordBaselineOnly { .. }
        | Action::RefreshFileIdOnly { .. }
        | Action::ForgetBaseline { .. } => None,
    }
}

fn entry_matches_source_state(actual: &FileEntry, expected: &ExpectedEntryState) -> bool {
    if !expected.exists {
        return false;
    }
    if let Some(kind) = expected.kind {
        if actual.kind != kind {
            return false;
        }
    }
    if actual.kind != EntryKind::Directory {
        if let Some(size) = expected.size {
            if actual.size != size {
                return false;
            }
        }
    }
    if let (Some(exp_fid), Some(act_fid)) = (&expected.file_id, &actual.file_id) {
        if exp_fid != act_fid {
            return false;
        }
    }
    true
}

fn entry_matches_expected_strict(
    actual: Option<&FileEntry>,
    expected: &ExpectedEntryState,
) -> bool {
    if !expected.exists {
        return actual.is_none();
    }
    let Some(entry) = actual else {
        return false;
    };
    if let Some(kind) = expected.kind {
        if entry.kind != kind {
            return false;
        }
    }
    if entry.kind != EntryKind::Directory {
        if let Some(size) = expected.size {
            if entry.size != size {
                return false;
            }
        }
        if let Some(mtime) = expected.mtime_ms {
            if entry.mtime_ms != mtime {
                return false;
            }
        }
    }
    if let (Some(exp_fid), Some(act_fid)) = (&expected.file_id, &entry.file_id) {
        if exp_fid != act_fid {
            return false;
        }
    }
    if let (Some(exp_etag), Some(act_etag)) = (&expected.etag, &entry.etag) {
        if exp_etag != act_etag {
            return false;
        }
    }
    true
}

fn synthesize_entry_from_pre_state(
    path: &RelPath,
    pre: &ExpectedEntryState,
    fallback_target: &FileEntry,
    hash: Option<ContentHash>,
) -> FileEntry {
    FileEntry {
        path: path.clone(),
        kind: pre.kind.unwrap_or(fallback_target.kind),
        size: pre.size.unwrap_or(fallback_target.size),
        mtime_ms: pre.mtime_ms.unwrap_or(fallback_target.mtime_ms),
        file_id: pre.file_id.clone(),
        etag: pre.etag.clone(),
        ctag: None,
        hash,
        symlink_target: None,
        unix_mode: None,
    }
}
