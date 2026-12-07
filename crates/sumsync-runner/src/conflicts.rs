//! Unresolved conflict inspection and targeted resolution (`sumsync conflicts list/resolve`,
//! `docs/SPEC.md` §13).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, AuditOutcome, Conflict, ConflictPolicy, DecisionReason, DiffPlan, ExecutionEvent,
    RelPath, SafetyPolicy, SafetyViolation,
};
use sumsync_state::{JobRecord, NewAuditEvent, RunStatus, StateStore};
use sumsync_storage::StorageEndpoint;

use crate::endpoint_config::EndpointConfig;
use crate::error::RunnerError;
use crate::executor::{SyncOptions, SyncOutcome, execute_filtered_plan_under_lease, resolve_job};
use crate::lock::{FencedJobLock, current_unix_ms};
use crate::planner::{plan_endpoints, resolve_plan_hashes};
use crate::reconcile::reconcile_startup_state;

/// Explicit conflict resolution strategy chosen by the user for `sumsync conflicts resolve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    /// Keep the Left endpoint's version and propagate it to Right.
    Left,
    /// Keep the Right endpoint's version and propagate it to Left.
    Right,
    /// Keep both versions by conflict-renaming the loser and syncing both.
    KeepBoth,
    /// Keep whichever side has the newer modification timestamp (`PreferNewerMtime`).
    Newer,
}

impl ConflictResolution {
    /// Maps this user choice to the corresponding pure planner [`ConflictPolicy`].
    pub const fn into_policy(self) -> ConflictPolicy {
        match self {
            Self::Left => ConflictPolicy::PreferLeft,
            Self::Right => ConflictPolicy::PreferRight,
            Self::KeepBoth => ConflictPolicy::KeepBothRename,
            Self::Newer => ConflictPolicy::PreferNewerMtime,
        }
    }
}

/// Persisted unresolved conflict entry reconstructed from `run_audit_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub run_id: String,
    pub seq: u64,
    pub path: RelPath,
    pub conflict: Option<Conflict>,
    pub timestamp_ms: i64,
}

/// Lists unresolved `Conflict` audit events from the latest `sync_runs` record (or an explicit
/// `run_id_override` belonging to `job`).
pub fn list_job_conflicts(
    store: &StateStore,
    name_or_id: &str,
    run_id_override: Option<&str>,
) -> Result<(JobRecord, Option<String>, Vec<ConflictRecord>), RunnerError> {
    let job = resolve_job(store, name_or_id)?;

    let (run_id, events) = if let Some(explicit_run_id) = run_id_override {
        let Some(run) = store.get_sync_run(explicit_run_id)? else {
            return Err(RunnerError::State(sumsync_state::StateError::RunNotFound(
                explicit_run_id.to_owned(),
            )));
        };
        if run.job_id != job.job_id {
            return Err(RunnerError::InvalidFlags(format!(
                "run '{explicit_run_id}' does not belong to job '{}'",
                job.name
            )));
        }
        let evs = store.list_audit_events(explicit_run_id, Some(AuditOutcome::Conflict))?;
        (Some(explicit_run_id.to_owned()), evs)
    } else {
        let latest_run_id = store
            .list_sync_runs(&job.job_id, Some(1))?
            .into_iter()
            .next()
            .map(|r| r.run_id);
        let evs = store.list_latest_run_conflicts(&job.job_id)?;
        (latest_run_id, evs)
    };

    let records = events
        .into_iter()
        .map(|ev| {
            let conflict = ev
                .detail_json
                .as_deref()
                .and_then(|json| serde_json::from_str::<Conflict>(json).ok());
            ConflictRecord {
                run_id: ev.run_id,
                seq: ev.seq,
                path: ev.rel_path,
                conflict,
                timestamp_ms: ev.timestamp_ms,
            }
        })
        .collect();

    Ok((job, run_id, records))
}

/// Resolves either a single conflicting `target_path` (`Some(path)`) or ALL current conflicts
/// (`None`) for a persisted local job under full two-layer mutual exclusion, Startup
/// Reconciliation, collision-free versioning, and atomic baseline commits.
pub async fn resolve_job_conflicts(
    store: Arc<Mutex<StateStore>>,
    name_or_id: &str,
    target_path: Option<RelPath>,
    resolution: ConflictResolution,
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
        left_cfg.local_path().map(std::path::PathBuf::from),
        right_cfg.local_path().map(std::path::PathBuf::from),
    );

    resolve_endpoints_conflicts(
        store,
        &job,
        left,
        right,
        local_roots,
        target_path,
        resolution,
        options,
    )
    .await
}

/// Resolves conflicts against arbitrary [`StorageEndpoint`] instances (used by both
/// [`resolve_job_conflicts`] and integration tests).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn resolve_endpoints_conflicts(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<std::path::PathBuf>, Option<std::path::PathBuf>),
    target_path: Option<RelPath>,
    resolution: ConflictResolution,
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    options.validate()?;
    let run_started_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);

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

    let exec_result = async {
        let mut reconcile_audit = Vec::new();
        let mut audit_seq = 1u64;
        reconcile_startup_state(
            &store,
            &lease,
            job,
            left.as_ref(),
            right.as_ref(),
            run_started_ms,
            &options.cancel,
            &mut reconcile_audit,
            &mut audit_seq,
            &options.emitter,
        )
        .await?;

        let baseline = {
            let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.load_baseline(&job.job_id)?
        };

        // Pass 1: Scan once and plan under `MarkForReview` to discover active conflicts.
        let mut detect_cfg = job.config.clone();
        detect_cfg.conflict_policy = ConflictPolicy::MarkForReview;
        let detect_outcome = plan_endpoints(
            left.as_ref(),
            right.as_ref(),
            baseline.clone(),
            &detect_cfg,
            run_started_ms,
            PlanOptions {
                unattended: options.non_interactive,
                verbose_decisions: options.verbose_decisions,
            },
            &options.cancel,
            &options.emitter,
        )
        .await?;

        let active_conflicts_by_path: HashMap<RelPath, Conflict> = detect_outcome
            .diff_plan
            .conflicts
            .iter()
            .map(|c| (c.path.clone(), c.clone()))
            .collect();

        let paths_to_resolve: HashSet<RelPath> = match &target_path {
            Some(p) => {
                if !active_conflicts_by_path.contains_key(p) {
                    // B4: Do NOT insert an empty `sync_runs` row that would hide existing
                    // conflicts from `sumsync conflicts list`! Only record a run if Startup
                    // Reconciliation produced recovery audit events (carrying forward active
                    // conflicts too so visibility is never lost).
                    if !reconcile_audit.is_empty() {
                        let run_id = uuid::Uuid::new_v4().to_string();
                        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                        let mut events = reconcile_audit;
                        for conflict in &detect_outcome.diff_plan.conflicts {
                            let seq = audit_seq;
                            audit_seq += 1;
                            events.push(NewAuditEvent {
                                seq,
                                rel_path: conflict.path.clone(),
                                decision_reason: DecisionReason::ConflictDetected(
                                    conflict.kind.clone(),
                                ),
                                action_summary: None,
                                outcome: AuditOutcome::Conflict,
                                detail_json: serde_json::to_string(conflict).ok(),
                                timestamp_ms: finish_ms,
                            });
                        }
                        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                        guard
                            .start_sync_run(&lease, &run_id, RunStatus::Reconciling, run_started_ms)
                            .map_err(RunnerError::from_state)?;
                        let _ = guard.record_audit_events(
                            &lease,
                            &run_id,
                            &events,
                            options.verbose_decisions,
                        );
                        let _ = guard.update_sync_run(
                            &lease,
                            &run_id,
                            RunStatus::Aborted,
                            sumsync_state::SyncRunCounters {
                                conflicts_count: detect_outcome.diff_plan.conflicts.len() as u64,
                                ..sumsync_state::SyncRunCounters::default()
                            },
                            Some(finish_ms),
                            Some(&format!("no unresolved conflict found for '{p}'")),
                        );
                    }
                    return Err(RunnerError::ConflictNotFound(p.clone()));
                }
                let mut set = HashSet::new();
                set.insert(p.clone());
                set
            }
            None => active_conflicts_by_path.keys().cloned().collect(),
        };

        // Start `sync_runs` now that target validation succeeded.
        let run_id = uuid::Uuid::new_v4().to_string();
        {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .start_sync_run(&lease, &run_id, RunStatus::Running, run_started_ms)
                .map_err(RunnerError::from_state)?;
        }

        // Pass 2 (B4): Reuse Pass 1's snapshots & capabilities (zero double scan) and run the
        // full bounded two-pass hash resolution loop with the requested resolution policy!
        let mut resolve_cfg = job.config.clone();
        resolve_cfg.conflict_policy = resolution.into_policy();
        let mut detect_outcome = detect_outcome;
        let resolve_diff_plan = resolve_plan_hashes(
            left.as_ref(),
            right.as_ref(),
            &mut detect_outcome.left_snapshot,
            &mut detect_outcome.right_snapshot,
            &detect_outcome.baseline,
            &detect_outcome.left_caps,
            &detect_outcome.right_caps,
            &resolve_cfg,
            run_started_ms,
            PlanOptions {
                unattended: options.non_interactive,
                verbose_decisions: options.verbose_decisions,
            },
            &options.cancel,
        )
        .await?;

        let mut remaining_conflicts: Vec<Conflict> = detect_outcome
            .diff_plan
            .conflicts
            .iter()
            .filter(|c| !paths_to_resolve.contains(&c.path))
            .cloned()
            .collect();
        let mut remaining_conflict_paths: HashSet<RelPath> =
            remaining_conflicts.iter().map(|c| c.path.clone()).collect();
        let mut remaining_conflict_decisions = detect_outcome
            .diff_plan
            .decisions
            .iter()
            .filter(|d| {
                d.conflict
                    .as_ref()
                    .is_some_and(|c| !paths_to_resolve.contains(&c.path))
            })
            .cloned()
            .collect::<Vec<_>>();

        // Preserve any targeted conflicts that Pass 2 still could not resolve (e.g., equal-mtime
        // tie under `--choose newer`, or `ReplaceSubtree` vetoed by excluded/unreadable children).
        for c in &resolve_diff_plan.conflicts {
            let matches_selected = paths_to_resolve
                .iter()
                .any(|root| c.path == *root || c.path.is_descendant_of(root));
            if matches_selected && remaining_conflict_paths.insert(c.path.clone()) {
                remaining_conflicts.push(c.clone());
            }
        }
        for d in &resolve_diff_plan.decisions {
            if let Some(ref c) = d.conflict {
                let matches_selected = paths_to_resolve
                    .iter()
                    .any(|root| c.path == *root || c.path.is_descendant_of(root));
                if matches_selected
                    && !remaining_conflict_decisions
                        .iter()
                        .any(|existing| existing.path == d.path)
                {
                    remaining_conflict_decisions.push(d.clone());
                }
            }
        }

        let fallback_conflicts: HashMap<RelPath, Conflict> = paths_to_resolve
            .iter()
            .filter_map(|p| {
                active_conflicts_by_path
                    .get(p)
                    .map(|c| (p.clone(), c.clone()))
            })
            .collect();

        let mut resolve_outcome = detect_outcome;
        resolve_outcome.diff_plan = slice_plan_for_resolved_conflicts(
            &resolve_diff_plan,
            &paths_to_resolve,
            remaining_conflicts,
            remaining_conflict_decisions,
            &job.config.safety,
            baseline.len(),
            options.non_interactive,
        );

        options.emitter.emit(ExecutionEvent::PlanReady {
            actions: resolve_outcome.diff_plan.actions.len(),
            conflicts: resolve_outcome.diff_plan.conflicts.len(),
            issues: resolve_outcome.diff_plan.issues.len(),
            safety_violations: resolve_outcome.diff_plan.safety_violations.len(),
        });

        execute_filtered_plan_under_lease(
            &store,
            &lease,
            job,
            &run_id,
            left,
            right,
            local_roots,
            run_started_ms,
            resolve_outcome,
            reconcile_audit,
            audit_seq,
            false, // B5: Never wipe unrelated valid resumable sessions during conflict resolution.
            fallback_conflicts,
            &options,
        )
        .await
    }
    .await;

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

/// Filters `full_plan` down to ONLY the actions (and compound `action_group_id`s / descendants)
/// required to resolve `paths_to_resolve`, preserving any unresolved `remaining_conflicts` and
/// faithfully re-evaluating delete safety guardrails (`UnattendedDeletesDisabled`,
/// `DeleteThresholdExceeded`) against the sliced action set (B4).
#[allow(clippy::too_many_arguments)]
fn slice_plan_for_resolved_conflicts(
    full_plan: &DiffPlan,
    paths_to_resolve: &HashSet<RelPath>,
    remaining_conflicts: Vec<Conflict>,
    remaining_conflict_decisions: Vec<sumsync_model::PathDecision>,
    safety: &SafetyPolicy,
    baseline_count: usize,
    non_interactive: bool,
) -> DiffPlan {
    let mut selected_indices: HashSet<usize> = HashSet::new();
    let mut selected_groups: HashSet<String> = HashSet::new();

    for decision in &full_plan.decisions {
        let matches = paths_to_resolve
            .iter()
            .any(|root| decision.path == *root || decision.path.is_descendant_of(root));
        if matches {
            for &idx in &decision.action_indices {
                selected_indices.insert(idx);
                if let Some(gid) = full_plan.actions.get(idx).and_then(Action::action_group_id) {
                    selected_groups.insert(gid.to_owned());
                }
            }
        }
    }

    // Include every step of any selected compound `action_group_id` (e.g., `ReplaceSubtree + Copy`,
    // `KeepBothRename` `Move + Copy`, or `Delete(pre_replace) + CreateDir`).
    expand_selected_action_groups(&full_plan.actions, &mut selected_indices, &selected_groups);

    // Include any ancestor `CreateDir` actions required by selected constructive targets on the
    // same side (e.g., resolving a nested `ModifyDelete` conflict `dir/a.txt` when `dir/` was
    // deleted on the target side).
    let selected_targets: Vec<(sumsync_model::Side, RelPath)> = selected_indices
        .iter()
        .filter_map(|&idx| match full_plan.actions.get(idx)? {
            Action::Copy { to, path, .. } => Some((*to, path.clone())),
            Action::CreateDir { side, path, .. } | Action::CreateSymlink { side, path, .. } => {
                Some((*side, path.clone()))
            }
            Action::Move { side, to, .. } => Some((*side, to.clone())),
            _ => None,
        })
        .collect();

    if !selected_targets.is_empty() {
        let mut added_group = false;
        for (idx, action) in full_plan.actions.iter().enumerate() {
            if let Action::CreateDir {
                side,
                path,
                action_group_id,
            } = action
            {
                let is_needed_ancestor = selected_targets
                    .iter()
                    .any(|(t_side, t_path)| t_side == side && t_path.is_descendant_of(path));
                if is_needed_ancestor {
                    selected_indices.insert(idx);
                    if let Some(gid) = action_group_id {
                        if selected_groups.insert(gid.clone()) {
                            added_group = true;
                        }
                    }
                }
            }
        }
        if added_group {
            expand_selected_action_groups(
                &full_plan.actions,
                &mut selected_indices,
                &selected_groups,
            );
        }
    }

    // Preserve original 5-stage deterministic ordering while remapping action indices.
    let mut old_to_new: HashMap<usize, usize> = HashMap::new();
    let mut filtered_actions = Vec::new();
    for (old_idx, action) in full_plan.actions.iter().enumerate() {
        if selected_indices.contains(&old_idx) {
            let new_idx = filtered_actions.len();
            old_to_new.insert(old_idx, new_idx);
            filtered_actions.push(action.clone());
        }
    }

    let mut filtered_decisions = Vec::new();
    for decision in &full_plan.decisions {
        let remapped: Vec<usize> = decision
            .action_indices
            .iter()
            .filter_map(|old| old_to_new.get(old).copied())
            .collect();
        if !remapped.is_empty() {
            let mut d = decision.clone();
            d.action_indices = remapped;
            filtered_decisions.push(d);
        }
    }
    filtered_decisions.extend(remaining_conflict_decisions);

    let filtered_violations = evaluate_filtered_safety_violations(
        &full_plan.safety_violations,
        &filtered_actions,
        safety,
        baseline_count,
        non_interactive,
    );

    DiffPlan {
        actions: filtered_actions,
        hash_requests: Vec::new(),
        conflicts: remaining_conflicts,
        issues: full_plan.issues.clone(),
        safety_violations: filtered_violations,
        unchanged_count: full_plan.unchanged_count,
        decisions: filtered_decisions,
    }
}

fn expand_selected_action_groups(
    actions: &[Action],
    selected_indices: &mut HashSet<usize>,
    selected_groups: &HashSet<String>,
) {
    if selected_groups.is_empty() {
        return;
    }
    for (idx, action) in actions.iter().enumerate() {
        if action
            .action_group_id()
            .is_some_and(|gid| selected_groups.contains(gid))
        {
            selected_indices.insert(idx);
        }
    }
}

/// Re-evaluates delete safety guardrails against `filtered_actions` while preserving any
/// unmounted-root violations from `full_plan` (B4).
fn evaluate_filtered_safety_violations(
    full_violations: &[SafetyViolation],
    filtered_actions: &[Action],
    safety: &SafetyPolicy,
    baseline_count: usize,
    non_interactive: bool,
) -> Vec<SafetyViolation> {
    let mut filtered_violations: Vec<SafetyViolation> = full_violations
        .iter()
        .filter(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. }))
        .cloned()
        .collect();

    let planned_deletes: usize = filtered_actions
        .iter()
        .map(|a| match a {
            Action::Delete {
                pre_replace: false, ..
            } => 1,
            Action::ReplaceSubtree {
                descendants_deepest_first,
                ..
            } => descendants_deepest_first.len() + 1,
            _ => 0,
        })
        .sum();

    if planned_deletes > 0 {
        if non_interactive && !safety.allow_unattended_deletes {
            filtered_violations
                .push(SafetyViolation::UnattendedDeletesDisabled { planned_deletes });
        }
        #[allow(clippy::cast_precision_loss)]
        let delete_percent = if baseline_count > 0 {
            (planned_deletes as f32 / baseline_count as f32) * 100.0
        } else {
            0.0
        };
        let count_exceeded = safety
            .max_delete_count
            .is_some_and(|max| planned_deletes > max);
        let pct_exceeded = baseline_count > 0
            && safety
                .max_delete_percent
                .is_some_and(|max| delete_percent > max);
        if count_exceeded || pct_exceeded {
            filtered_violations.push(SafetyViolation::DeleteThresholdExceeded {
                planned_deletes,
                baseline_count,
                delete_percent,
                max_count: safety.max_delete_count,
                max_percent: safety.max_delete_percent,
            });
        }
    }

    filtered_violations
}
