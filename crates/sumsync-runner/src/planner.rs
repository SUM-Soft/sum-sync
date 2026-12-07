//! Fresh endpoint scan and bounded two-pass hash comparison loop feeding `sumsync-engine`.

use std::collections::{BTreeMap, HashMap, HashSet};

use sumsync_engine::{BaselineMap, PlanInput, PlanOptions};
use sumsync_model::{
    DeltaBatch, DeltaItem, DiffPlan, EndpointCapabilities, EndpointSnapshot, ExecutionEvent,
    FileEntry, HashAlgorithm, JobConfig, RelPath, RootInfo, ScanIssue, Side,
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
    let mut left_snapshot = extract_snapshot(left.id(), &left_root, left_scan)?;
    let mut right_snapshot = extract_snapshot(right.id(), &right_root, right_scan)?;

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

    let diff_plan = resolve_plan_hashes(
        left,
        right,
        &mut left_snapshot,
        &mut right_snapshot,
        &baseline,
        &left_caps,
        &right_caps,
        config,
        plan_now_ms,
        options,
        cancel,
    )
    .await?;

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

/// Runs the pure `sumsync_engine::plan` two-pass (or bounded multi-pass) hash-resolution loop
/// against already-scanned `left_snapshot` / `right_snapshot` without re-scanning endpoints.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_plan_hashes(
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    left_snapshot: &mut EndpointSnapshot,
    right_snapshot: &mut EndpointSnapshot,
    baseline: &BaselineMap,
    left_caps: &EndpointCapabilities,
    right_caps: &EndpointCapabilities,
    config: &JobConfig,
    plan_now_ms: i64,
    options: PlanOptions,
    cancel: &CancellationToken,
) -> Result<DiffPlan, RunnerError> {
    let mut attempted_hashes: HashSet<(Side, RelPath, HashAlgorithm)> = HashSet::new();
    let mut diff_plan = sumsync_engine::plan(&PlanInput {
        left: left_snapshot,
        right: right_snapshot,
        baseline,
        left_caps,
        right_caps,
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
                Side::Left => &mut *left_snapshot,
                Side::Right => &mut *right_snapshot,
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
            left: left_snapshot,
            right: right_snapshot,
            baseline,
            left_caps,
            right_caps,
            config,
            plan_now_ms,
            options,
        })?;
    }

    Ok(diff_plan)
}

fn extract_snapshot(
    endpoint_id: &str,
    root: &RootInfo,
    scan_result: ScanResult,
) -> Result<EndpointSnapshot, RunnerError> {
    match scan_result {
        ScanResult::Full { snapshot, .. } => Ok(snapshot),
        ScanResult::Delta(batch) => reconstruct_snapshot_from_delta(endpoint_id, root, batch),
    }
}

/// Reconstructs an [`EndpointSnapshot`] from a full-reset [`DeltaBatch`] using top-down
/// `parent_id -> RelPath` resolution anchored at `root.root_id`.
fn reconstruct_snapshot_from_delta(
    endpoint_id: &str,
    root: &RootInfo,
    batch: DeltaBatch,
) -> Result<EndpointSnapshot, RunnerError> {
    if !batch.is_full_reset {
        return Err(RunnerError::UnsupportedEndpoint(format!(
            "incremental delta merge from '{endpoint_id}' requires full reset in local runner"
        )));
    }

    let root_id = root.root_id.as_deref();
    let mut by_id: HashMap<&str, &DeltaItem> = HashMap::new();
    for item in &batch.items {
        if !item.deleted && Some(item.item_id.as_str()) != root_id {
            by_id.insert(item.item_id.as_str(), item);
        }
    }

    let mut resolved_paths: HashMap<&str, Option<RelPath>> = HashMap::new();
    let mut visiting: HashSet<&str> = HashSet::new();
    let mut entries: BTreeMap<RelPath, FileEntry> = BTreeMap::new();
    let mut raw_names_by_path: HashMap<RelPath, Vec<String>> = HashMap::new();
    let mut collided_paths: HashSet<RelPath> = HashSet::new();
    let mut issues = batch.issues;

    for item in &batch.items {
        if item.deleted || Some(item.item_id.as_str()) == root_id {
            continue;
        }
        let Some(ref meta) = item.metadata else {
            continue;
        };
        let Some(rel_path) = resolve_delta_item_path(
            item.item_id.as_str(),
            root_id,
            &by_id,
            &mut resolved_paths,
            &mut visiting,
        ) else {
            continue;
        };

        let names = raw_names_by_path.entry(rel_path.clone()).or_default();
        names.push(item.name.clone());
        if names.len() > 1 {
            collided_paths.insert(rel_path.clone());
            entries.remove(&rel_path);
            continue;
        }

        entries.insert(
            rel_path.clone(),
            FileEntry {
                path: rel_path,
                kind: meta.kind,
                size: meta.size,
                mtime_ms: meta.mtime_ms,
                file_id: meta.file_id.clone().or_else(|| Some(item.item_id.clone())),
                etag: meta.etag.clone(),
                ctag: meta.ctag.clone(),
                hash: meta.hash.clone(),
                symlink_target: meta.symlink_target.clone(),
                unix_mode: meta.unix_mode,
            },
        );
    }

    for path in collided_paths {
        let mut raw_names = raw_names_by_path.remove(&path).unwrap_or_default();
        raw_names.sort();
        issues.push(ScanIssue::NormalizationCollision {
            normalized_path: path,
            raw_names,
        });
    }

    Ok(EndpointSnapshot { entries, issues })
}

fn resolve_delta_item_path<'a>(
    item_id: &'a str,
    root_id: Option<&str>,
    by_id: &HashMap<&'a str, &'a DeltaItem>,
    memo: &mut HashMap<&'a str, Option<RelPath>>,
    visiting: &mut HashSet<&'a str>,
) -> Option<RelPath> {
    if let Some(cached) = memo.get(item_id) {
        return cached.clone();
    }
    if !visiting.insert(item_id) {
        return None;
    }

    let item = *by_id.get(item_id)?;
    let seg = RelPath::from_segments([item.name.as_str()]).ok()?;
    let resolved = match item.parent_id.as_deref() {
        pid if pid == root_id => Some(seg),
        Some(parent_id) => resolve_delta_item_path(parent_id, root_id, by_id, memo, visiting)
            .map(|parent_rel| parent_rel.join_path(&seg)),
        None => None,
    };

    visiting.remove(item_id);
    memo.insert(item_id, resolved.clone());
    resolved
}
