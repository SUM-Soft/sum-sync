//! Fresh endpoint scan and bounded two-pass hash comparison loop feeding `sumsync-engine`.

use std::collections::HashSet;

use sumsync_engine::{BaselineMap, ConflictResolutionSpec, PlanInput, PlanOptions};
use sumsync_model::{
    DiffPlan, EndpointCapabilities, EndpointSnapshot, ExecutionEvent, HashAlgorithm, JobConfig,
    RelPath, RootInfo, ScanIssue, Side,
};
use sumsync_storage::{ScanResult, StorageEndpoint, StorageError};
use tokio_util::sync::CancellationToken;

use crate::error::RunnerError;
use crate::events::EventEmitter;

/// Complete output of fresh scanning + two-pass pure planning against two endpoints.
#[derive(Debug, Clone)]
pub struct PlanOutcome {
    pub diff_plan: DiffPlan,
    pub left_snapshot: EndpointSnapshot,
    pub right_snapshot: EndpointSnapshot,
    pub left_caps: EndpointCapabilities,
    pub right_caps: EndpointCapabilities,
    pub left_root: RootInfo,
    pub right_root: RootInfo,
    pub baseline: BaselineMap,
    pub plan_now_ms: i64,
}

/// Probes both endpoints, performs fresh full scans, and runs `sumsync_engine::plan` with
/// the mandatory two-pass hash comparison loop (`HashIfAvailable` / `ContentHashAlways`).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn plan_endpoints(
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    baseline: BaselineMap,
    config: &JobConfig,
    plan_now_ms: i64,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<PlanOutcome, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Validate policy configuration upfront before touching endpoints.
    let _ = config.validate()?;

    // Probe roots first so dynamic capabilities (e.g. macOS APFS case-sensitivity probing)
    // and root availability/fingerprints are established before scanning.
    let (left_root, right_root) = tokio::try_join!(left.probe_root(), right.probe_root())?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let left_caps = left.capabilities();
    let right_caps = right.capabilities();

    let (left_scan, right_scan) = tokio::try_join!(left.scan(None), right.scan(None))?;
    let mut left_snapshot = extract_full_snapshot(left.id(), left_scan)?;
    let mut right_snapshot = extract_full_snapshot(right.id(), right_scan)?;

    emitter.emit(ExecutionEvent::ScanProgress {
        side: Side::Left,
        entries_scanned: left_snapshot.entries.len(),
    });
    emitter.emit(ExecutionEvent::ScanProgress {
        side: Side::Right,
        entries_scanned: right_snapshot.entries.len(),
    });

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Two-pass (or bounded multi-pass if ReplaceSubtree unblocks follow-up hashes) pure loop.
    let mut attempted_hashes: HashSet<(Side, RelPath, HashAlgorithm)> = HashSet::new();
    let mut diff_plan = sumsync_engine::plan(&PlanInput {
        left: &left_snapshot,
        right: &right_snapshot,
        baseline: &baseline,
        left_caps: &left_caps,
        right_caps: &right_caps,
        config,
        plan_now_ms,
        options,
    })?;

    while !diff_plan.hash_requests.is_empty() {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }

        let mut made_progress = false;
        let requests = std::mem::take(&mut diff_plan.hash_requests);

        for (side, rel_path, alg) in requests {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            if !attempted_hashes.insert((side, rel_path.clone(), alg)) {
                continue;
            }
            made_progress = true;

            let endpoint: &dyn StorageEndpoint = match side {
                Side::Left => left,
                Side::Right => right,
            };
            let snapshot = match side {
                Side::Left => &mut left_snapshot,
                Side::Right => &mut right_snapshot,
            };

            match endpoint.compute_hash(&rel_path, alg).await {
                Ok(content_hash) => {
                    if let Some(entry) = snapshot.entries.get_mut(&rel_path) {
                        entry.hash = Some(content_hash);
                    }
                }
                Err(StorageError::PermissionDenied(message)) => {
                    snapshot.issues.push(ScanIssue::PermissionDenied {
                        path: rel_path,
                        is_directory: false,
                        message,
                    });
                }
                Err(err) => return Err(RunnerError::Storage(err)),
            }
        }

        if !made_progress {
            return Err(RunnerError::HashResolutionFailed(
                "planner continued requesting hashes that were already attempted".to_owned(),
            ));
        }

        diff_plan = sumsync_engine::plan(&PlanInput {
            left: &left_snapshot,
            right: &right_snapshot,
            baseline: &baseline,
            left_caps: &left_caps,
            right_caps: &right_caps,
            config,
            plan_now_ms,
            options,
        })?;
    }

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    Ok(PlanOutcome {
        diff_plan,
        left_snapshot,
        right_snapshot,
        left_caps,
        right_caps,
        left_root,
        right_root,
        baseline,
        plan_now_ms,
    })
}

/// Runs `sumsync_engine::plan_conflict_resolution` against already-scanned snapshots with a
/// bounded hash-resolution loop in case the chosen resolution strategy requires any additional
/// content hashes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn plan_conflict_resolution_from_outcome(
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    outcome: &mut PlanOutcome,
    config: &JobConfig,
    options: PlanOptions,
    resolution: &ConflictResolutionSpec,
    cancel: &CancellationToken,
) -> Result<DiffPlan, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let mut attempted_hashes: HashSet<(Side, RelPath, HashAlgorithm)> = HashSet::new();
    let mut diff_plan = sumsync_engine::plan_conflict_resolution(
        &PlanInput {
            left: &outcome.left_snapshot,
            right: &outcome.right_snapshot,
            baseline: &outcome.baseline,
            left_caps: &outcome.left_caps,
            right_caps: &outcome.right_caps,
            config,
            plan_now_ms: outcome.plan_now_ms,
            options,
        },
        resolution,
    )?;

    while !diff_plan.hash_requests.is_empty() {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }

        let mut made_progress = false;
        let requests = std::mem::take(&mut diff_plan.hash_requests);

        for (side, rel_path, alg) in requests {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            if !attempted_hashes.insert((side, rel_path.clone(), alg)) {
                continue;
            }
            made_progress = true;

            let endpoint: &dyn StorageEndpoint = match side {
                Side::Left => left,
                Side::Right => right,
            };
            let snapshot = match side {
                Side::Left => &mut outcome.left_snapshot,
                Side::Right => &mut outcome.right_snapshot,
            };

            match endpoint.compute_hash(&rel_path, alg).await {
                Ok(content_hash) => {
                    if let Some(entry) = snapshot.entries.get_mut(&rel_path) {
                        entry.hash = Some(content_hash);
                    }
                }
                Err(StorageError::PermissionDenied(message)) => {
                    snapshot.issues.push(ScanIssue::PermissionDenied {
                        path: rel_path,
                        is_directory: false,
                        message,
                    });
                }
                Err(err) => return Err(RunnerError::Storage(err)),
            }
        }

        if !made_progress {
            return Err(RunnerError::HashResolutionFailed(
                "conflict resolution planner continued requesting hashes that were already attempted"
                    .to_owned(),
            ));
        }

        diff_plan = sumsync_engine::plan_conflict_resolution(
            &PlanInput {
                left: &outcome.left_snapshot,
                right: &outcome.right_snapshot,
                baseline: &outcome.baseline,
                left_caps: &outcome.left_caps,
                right_caps: &outcome.right_caps,
                config,
                plan_now_ms: outcome.plan_now_ms,
                options,
            },
            resolution,
        )?;
    }

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    Ok(diff_plan)
}

fn extract_full_snapshot(
    endpoint_id: &str,
    scan_result: ScanResult,
) -> Result<EndpointSnapshot, RunnerError> {
    match scan_result {
        ScanResult::Full { snapshot, .. } => Ok(snapshot),
        ScanResult::Delta(_) => Err(RunnerError::UnsupportedEndpoint(format!(
            "delta scan from '{endpoint_id}' is not supported in v0.1 local runner"
        ))),
    }
}
