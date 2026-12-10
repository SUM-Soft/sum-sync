//! Fresh endpoint scan and bounded two-pass hash comparison loop feeding `sumsync-engine`.

use std::collections::{BTreeMap, HashMap, HashSet};

use sumsync_engine::{BaselineMap, ConflictResolutionSpec, PlanInput, PlanOptions};
use sumsync_model::{
    DeltaBatch, DeltaItem, DiffPlan, EndpointCapabilities, EndpointSnapshot, EntryKind,
    ExecutionEvent, FileEntry, HashAlgorithm, JobConfig, RelPath, RootInfo, ScanIssue, Side,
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
    let mut left_snapshot = snapshot_from_scan(left.id(), &left_root, left_scan)?;
    let mut right_snapshot = snapshot_from_scan(right.id(), &right_root, right_scan)?;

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

/// Converts a full scan (or full-reset [`DeltaBatch`]) into a normalized [`EndpointSnapshot`],
/// reconstructing `RelPath` top-down from `root.root_id` (`docs/specs/onedrive.md`).
pub(crate) fn snapshot_from_scan(
    endpoint_id: &str,
    root: &RootInfo,
    scan_result: ScanResult,
) -> Result<EndpointSnapshot, RunnerError> {
    match scan_result {
        ScanResult::Full { snapshot, .. } => Ok(snapshot),
        ScanResult::Delta(batch) if batch.is_full_reset => {
            Ok(reconstruct_full_reset_delta(root, batch))
        }
        ScanResult::Delta(_) => Err(RunnerError::UnsupportedEndpoint(format!(
            "incremental delta scan from '{endpoint_id}' requires remote_item_index merge"
        ))),
    }
}

fn reconstruct_full_reset_delta(root: &RootInfo, batch: DeltaBatch) -> EndpointSnapshot {
    let mut issues = batch.issues;

    // Deduplicate per `item_id` keeping the LAST state returned across the feed.
    let mut active_items: HashMap<String, DeltaItem> = HashMap::with_capacity(batch.items.len());
    for item in batch.items {
        if item.deleted || item.metadata.is_none() {
            active_items.remove(&item.item_id);
        } else {
            active_items.insert(item.item_id.clone(), item);
        }
    }

    let mut item_ids: Vec<String> = active_items.keys().cloned().collect();
    item_ids.sort();

    let mut resolved: HashMap<String, Option<RelPath>> = HashMap::with_capacity(active_items.len());
    let mut visiting: HashSet<String> = HashSet::new();
    let mut by_path: BTreeMap<RelPath, Vec<&DeltaItem>> = BTreeMap::new();

    for item_id in &item_ids {
        if let Some(rel_path) = resolve_delta_item_path(
            item_id,
            root.root_id.as_deref(),
            &active_items,
            &mut resolved,
            &mut visiting,
            &mut issues,
        ) {
            if let Some(item) = active_items.get(item_id) {
                by_path.entry(rel_path).or_default().push(item);
            }
        }
    }

    let mut collided_paths: Vec<RelPath> = Vec::new();
    let mut entries = BTreeMap::new();
    for (rel_path, group) in &by_path {
        if group.len() > 1 {
            let mut raw_names: Vec<String> = group.iter().map(|it| it.name.clone()).collect();
            raw_names.sort();
            issues.push(ScanIssue::NormalizationCollision {
                normalized_path: rel_path.clone(),
                raw_names,
            });
            collided_paths.push(rel_path.clone());
        }
    }

    for (rel_path, group) in by_path {
        if group.len() > 1 || collided_paths.iter().any(|c| rel_path.is_descendant_of(c)) {
            continue;
        }
        let item = group[0];
        let Some(meta) = &item.metadata else {
            continue;
        };
        entries.insert(
            rel_path.clone(),
            FileEntry {
                path: rel_path,
                kind: meta.kind,
                size: meta.size,
                mtime_ms: meta.mtime_ms,
                file_id: meta.file_id.clone(),
                etag: meta.etag.clone(),
                ctag: meta.ctag.clone(),
                hash: meta.hash.clone(),
                symlink_target: meta.symlink_target.clone(),
                unix_mode: meta.unix_mode,
            },
        );
    }

    EndpointSnapshot { entries, issues }
}

fn resolve_delta_item_path(
    item_id: &str,
    root_id: Option<&str>,
    active_items: &HashMap<String, DeltaItem>,
    resolved: &mut HashMap<String, Option<RelPath>>,
    visiting: &mut HashSet<String>,
    issues: &mut Vec<ScanIssue>,
) -> Option<RelPath> {
    if root_id == Some(item_id) {
        return None;
    }
    if let Some(cached) = resolved.get(item_id) {
        return cached.clone();
    }
    if !visiting.insert(item_id.to_owned()) {
        resolved.insert(item_id.to_owned(), None);
        return None;
    }

    let result = (|| {
        let item = active_items.get(item_id)?;
        let seg_rel = match RelPath::from_segments([item.name.as_str()]) {
            Ok(seg) => seg,
            Err(err) => {
                issues.push(ScanIssue::InvalidLocalPath {
                    raw_path: item.name.clone(),
                    reason: err.to_string(),
                });
                return None;
            }
        };

        if item.parent_id.as_deref() == root_id {
            return Some(seg_rel);
        }

        let parent_id = item.parent_id.as_deref()?;
        let parent_item = active_items.get(parent_id)?;
        if parent_item
            .metadata
            .as_ref()
            .is_none_or(|meta| meta.kind != EntryKind::Directory)
        {
            return None;
        }

        let parent_rel =
            resolve_delta_item_path(parent_id, root_id, active_items, resolved, visiting, issues)?;
        Some(parent_rel.join_path(&seg_rel))
    })();

    visiting.remove(item_id);
    resolved.insert(item_id.to_owned(), result.clone());
    result
}

#[cfg(test)]
mod tests {
    use sumsync_model::RemoteItemMetadata;

    use super::*;

    fn meta(kind: EntryKind, size: u64, file_id: &str) -> RemoteItemMetadata {
        RemoteItemMetadata {
            kind,
            size,
            mtime_ms: 1_700_000_000_000,
            file_id: Some(file_id.to_owned()),
            etag: Some(format!("etag-{file_id}")),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn snapshot_from_full_reset_delta_reconstructs_tree_dedups_and_isolates_collisions() {
        let root = RootInfo {
            fingerprint: "od-fp".to_owned(),
            root_id: Some("root-0".to_owned()),
        };
        let batch = DeltaBatch {
            items: vec![
                // Root folder item itself (must be ignored).
                DeltaItem {
                    item_id: "root-0".to_owned(),
                    parent_id: None,
                    name: "root".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "root-0")),
                },
                // Valid directory + nested file.
                DeltaItem {
                    item_id: "dir-1".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "docs".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "dir-1")),
                },
                DeltaItem {
                    item_id: "file-1".to_owned(),
                    parent_id: Some("dir-1".to_owned()),
                    name: "guide.md".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 42, "file-1")),
                },
                // Item deleted later in the same feed (last occurrence wins).
                DeltaItem {
                    item_id: "file-gone".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "gone.txt".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 10, "file-gone")),
                },
                DeltaItem {
                    item_id: "file-gone".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "gone.txt".to_owned(),
                    deleted: true,
                    metadata: None,
                },
                // Out-of-scope orphan + cycle (must be ignored without looping).
                DeltaItem {
                    item_id: "orphan".to_owned(),
                    parent_id: Some("external-parent".to_owned()),
                    name: "outside.txt".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 5, "orphan")),
                },
                DeltaItem {
                    item_id: "cyc-a".to_owned(),
                    parent_id: Some("cyc-b".to_owned()),
                    name: "a".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "cyc-a")),
                },
                DeltaItem {
                    item_id: "cyc-b".to_owned(),
                    parent_id: Some("cyc-a".to_owned()),
                    name: "b".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "cyc-b")),
                },
                // NFC/NFD collision on a directory + child underneath (both dirs & child omitted).
                DeltaItem {
                    item_id: "nfc-dir".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "caf\u{00e9}".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "nfc-dir")),
                },
                DeltaItem {
                    item_id: "nfd-dir".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "cafe\u{0301}".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "nfd-dir")),
                },
                DeltaItem {
                    item_id: "under-nfc".to_owned(),
                    parent_id: Some("nfc-dir".to_owned()),
                    name: "child.txt".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 7, "under-nfc")),
                },
            ],
            issues: Vec::new(),
            new_cursor: "10".to_owned(),
            is_full_reset: true,
        };

        let snap = snapshot_from_scan("od", &root, ScanResult::Delta(batch))
            .expect("full-reset delta reconstruct");
        assert!(snap.entries.contains_key(&RelPath::new("docs").unwrap()));
        assert!(
            snap.entries
                .contains_key(&RelPath::new("docs/guide.md").unwrap())
        );
        assert!(
            !snap
                .entries
                .contains_key(&RelPath::new("gone.txt").unwrap())
        );
        assert!(
            !snap
                .entries
                .contains_key(&RelPath::new("outside.txt").unwrap())
        );
        assert!(
            !snap
                .entries
                .contains_key(&RelPath::new("caf\u{00e9}").unwrap())
        );
        assert!(
            !snap
                .entries
                .contains_key(&RelPath::new("caf\u{00e9}/child.txt").unwrap())
        );
        assert!(snap.issues.iter().any(|iss| matches!(
            iss,
            ScanIssue::NormalizationCollision { normalized_path, .. }
                if *normalized_path == RelPath::new("caf\u{00e9}").unwrap()
        )));
    }

    #[test]
    fn snapshot_from_incremental_delta_still_returns_unsupported() {
        let root = RootInfo {
            fingerprint: "od-fp".to_owned(),
            root_id: Some("root-0".to_owned()),
        };
        let batch = DeltaBatch {
            items: Vec::new(),
            issues: Vec::new(),
            new_cursor: "11".to_owned(),
            is_full_reset: false,
        };
        assert!(matches!(
            snapshot_from_scan("od", &root, ScanResult::Delta(batch)),
            Err(RunnerError::UnsupportedEndpoint(_))
        ));
    }
}
