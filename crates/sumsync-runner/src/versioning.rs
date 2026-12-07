//! Collision-free versioning before destructive operations, post-run retention pruning,
//! snapshot listing, and atomic version restore (`docs/specs/runner.md` §8.4, `docs/SPEC.md` §13).
//!
//! Preserved entries are stored at:
//! `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sumsync_model::policy::DEFAULT_VERSIONS_FOLDER;
use sumsync_model::{
    EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, Side, VerifyPolicy, VersioningPolicy,
};
use sumsync_state::{JobRecord, StateError, StateStore};
use sumsync_storage::{CheckpointCallback, PreCommitHook, StorageEndpoint};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::endpoint_config::EndpointConfig;
use crate::error::RunnerError;
use crate::executor::resolve_job;
use crate::lock::{OsJobLock, current_unix_ms};

const MS_PER_DAY: i64 = 86_400_000;

/// Metadata for a single preserved entry inside `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionSnapshot {
    pub side: Side,
    pub version_folder: String,
    pub run_bucket: String,
    pub timestamp_ms: i64,
    pub run_id: String,
    pub op_id: String,
    pub rel_path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ms: i64,
}

/// Request parameters for [`restore_job_version`].
#[derive(Debug, Clone)]
pub struct VersionRestoreRequest {
    /// Original relative path of the versioned entry (file, symlink, or directory subtree).
    pub rel_path: RelPath,
    /// Endpoint side (`Left` or `Right`) whose `.sumsync-versions` store holds the snapshot.
    /// If `None`, automatically selected when only one side contains matching snapshots.
    pub side: Option<Side>,
    /// Optional `run_id` filter to select a specific run bucket.
    pub run_id: Option<String>,
    /// Optional `op_id` filter to pinpoint an exact operation snapshot.
    pub op_id: Option<String>,
    /// Optional alternate destination relative path inside the endpoint root (defaults to `rel_path`).
    pub destination: Option<RelPath>,
    /// Allow atomically replacing an existing entry at the destination (preserving the current
    /// destination into a fresh collision-free version slot first).
    pub overwrite: bool,
}

/// Structured report returned by [`restore_job_version`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRestoreReport {
    pub job_id: String,
    pub job_name: String,
    pub side: Side,
    pub snapshot: VersionSnapshot,
    pub restored_to: RelPath,
    pub files_restored: usize,
    pub overwritten_backup: Option<RelPath>,
}

/// Active versioning configuration resolved for a sync run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveVersioning {
    pub folder_name: String,
    pub retention_days: u32,
    pub run_bucket: String,
}

impl ActiveVersioning {
    /// Resolves [`VersioningPolicy`] for a sync run, returning `None` for [`VersioningPolicy::PermanentDelete`].
    ///
    /// Note: in `v0.1`, [`VersioningPolicy::OsRecycleBin`] safely falls back to the collision-free
    /// `.sumsync-versions` folder (30-day retention) so destructive operations never lose data.
    pub(crate) fn from_policy(
        policy: &VersioningPolicy,
        run_started_at_ms: i64,
        run_id: &str,
    ) -> Option<Self> {
        match policy {
            VersioningPolicy::PermanentDelete => None,
            VersioningPolicy::MoveToTrashFolder {
                folder_name,
                retention_days,
            } => Some(Self {
                folder_name: folder_name.clone(),
                retention_days: *retention_days,
                run_bucket: format!("{}_{}", format_utc_timestamp(run_started_at_ms), run_id),
            }),
            VersioningPolicy::OsRecycleBin => Some(Self {
                folder_name: DEFAULT_VERSIONS_FOLDER.to_owned(),
                retention_days: 30,
                run_bucket: format!("{}_{}", format_utc_timestamp(run_started_at_ms), run_id),
            }),
        }
    }

    /// Computes `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`.
    pub(crate) fn version_path_for(
        &self,
        op_id: &str,
        rel_path: &RelPath,
    ) -> Result<RelPath, RunnerError> {
        let prefix =
            RelPath::from_segments([self.folder_name.as_str(), self.run_bucket.as_str(), op_id])?;
        Ok(prefix.join_path(rel_path))
    }
}

/// Moves an existing victim at `rel_path` on `endpoint` into its collision-free version slot:
/// `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`.
///
/// Returns the versioned [`RelPath`] on success.
pub(crate) async fn move_to_version_folder(
    endpoint: &dyn StorageEndpoint,
    versioning: &ActiveVersioning,
    op_id: &str,
    rel_path: &RelPath,
    expected_victim: &ExpectedEntryState,
) -> Result<RelPath, RunnerError> {
    let dest = versioning.version_path_for(op_id, rel_path)?;
    if let Some(parent) = dest.parent() {
        endpoint.create_dir_all(&parent).await?;
    }
    endpoint
        .move_entry_if_unchanged(
            rel_path,
            &dest,
            expected_victim,
            &ExpectedEntryState::absent(),
        )
        .await?;
    Ok(dest)
}

/// Prunes expired run-snapshot directories inside `<local_root>/<folder_name>` whose
/// `YYYY-MM-DD_HH-MM-SS_` timestamp is strictly older than `now_ms - retention_days`.
///
/// Enforces strict symlink containment (refusing to traverse or delete if `<folder_name>` itself
/// or any bucket entry is a symlink) and uses canonical extended-length paths (`\\?\` on Windows)
/// so deeply nested versioned subtrees (>260 chars) prune cleanly.
///
/// Per `docs/specs/runner.md` §8.4, this MUST be invoked ONLY after a sync finishes with
/// `RunStatus::Completed` and zero errors.
pub(crate) fn prune_local_version_root(
    local_root: &Path,
    folder_name: &str,
    retention_days: u32,
    now_ms: i64,
) -> Result<usize, RunnerError> {
    // Canonicalize `local_root` so Windows paths receive the `\\?\` extended-length prefix.
    let canonical_root = match fs::canonicalize(local_root) {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(source) => {
            return Err(RunnerError::Io {
                path: local_root.to_path_buf(),
                source,
            });
        }
    };

    let version_root = canonical_root.join(folder_name);
    let root_meta = match fs::symlink_metadata(&version_root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(source) => {
            return Err(RunnerError::Io {
                path: version_root,
                source,
            });
        }
    };
    // Symlink & reparse-point containment guard: NEVER follow a symlinked or NTFS-junction
    // `.sumsync-versions` folder (even if it points to another directory inside `canonical_root`).
    #[cfg(windows)]
    let is_reparse_point = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (root_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    };
    #[cfg(not(windows))]
    let is_reparse_point = false;

    if root_meta.file_type().is_symlink() || is_reparse_point || !root_meta.is_dir() {
        return Ok(0);
    }
    let canonical_version_root =
        fs::canonicalize(&version_root).map_err(|source| RunnerError::Io {
            path: version_root.clone(),
            source,
        })?;
    if canonical_version_root.parent() != Some(canonical_root.as_path()) {
        return Ok(0);
    }

    let retention_ms = i64::from(retention_days).saturating_mul(MS_PER_DAY);
    let cutoff_ms = now_ms.saturating_sub(retention_ms);

    let entries = fs::read_dir(&version_root).map_err(|source| RunnerError::Io {
        path: version_root.clone(),
        source,
    })?;

    let mut pruned = 0usize;
    for item in entries {
        let entry = item.map_err(|source| RunnerError::Io {
            path: version_root.clone(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(bucket_ts_ms) = parse_run_bucket_timestamp_ms(name_str) else {
            continue;
        };
        if bucket_ts_ms < cutoff_ms {
            let bucket_path = entry.path();
            let bucket_meta = match fs::symlink_metadata(&bucket_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(RunnerError::Io {
                        path: bucket_path,
                        source,
                    });
                }
            };
            #[cfg(windows)]
            let bucket_is_reparse = {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                (bucket_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            };
            #[cfg(not(windows))]
            let bucket_is_reparse = false;

            if bucket_meta.is_dir() && !bucket_meta.file_type().is_symlink() && !bucket_is_reparse {
                fs::remove_dir_all(&bucket_path).map_err(|source| RunnerError::Io {
                    path: bucket_path,
                    source,
                })?;
                pruned += 1;
            }
        }
    }

    Ok(pruned)
}

/// Formats a UTC Unix epoch millisecond timestamp as `YYYY-MM-DD_HH-MM-SS`.
pub(crate) fn format_utc_timestamp(unix_ms: i64) -> String {
    let secs = unix_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}_{hour:02}-{minute:02}-{second:02}")
}

/// Parses the leading `YYYY-MM-DD_HH-MM-SS_` timestamp from a version run bucket directory name.
pub(crate) fn parse_run_bucket_timestamp_ms(bucket_name: &str) -> Option<i64> {
    if bucket_name.len() < 20 {
        return None;
    }
    let bytes = bucket_name.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'_'
        || bytes[13] != b'-'
        || bytes[16] != b'-'
        || bytes[19] != b'_'
    {
        return None;
    }
    for &idx in &[0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !bytes[idx].is_ascii_digit() {
            return None;
        }
    }

    let year: i64 = bucket_name[0..4].parse().ok()?;
    let month: u32 = bucket_name[5..7].parse().ok()?;
    let day: u32 = bucket_name[8..10].parse().ok()?;
    let hour: i64 = bucket_name[11..13].parse().ok()?;
    let minute: i64 = bucket_name[14..16].parse().ok()?;
    let second: i64 = bucket_name[17..19].parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    total_secs.checked_mul(1_000)
}

/// Parses `<YYYY-MM-DD_HH-MM-SS>_<run_id>` into `(timestamp_ms, run_id)`.
pub(crate) fn parse_run_bucket(bucket_name: &str) -> Option<(i64, String)> {
    let ts = parse_run_bucket_timestamp_ms(bucket_name)?;
    let run_id = &bucket_name[20..];
    if run_id.is_empty() {
        return None;
    }
    Some((ts, run_id.to_owned()))
}

fn version_folder_for_policy(policy: &VersioningPolicy) -> &str {
    match policy {
        VersioningPolicy::MoveToTrashFolder { folder_name, .. } => folder_name.as_str(),
        VersioningPolicy::OsRecycleBin | VersioningPolicy::PermanentDelete => {
            DEFAULT_VERSIONS_FOLDER
        }
    }
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    let is_reparse = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    };
    #[cfg(not(windows))]
    let is_reparse = false;

    meta.file_type().is_symlink() || is_reparse
}

fn metadata_mtime_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Lists preserved version snapshots stored under `<local_root>/<version_folder>` on one side,
/// strictly enforcing symlink containment.
pub fn list_local_version_snapshots(
    local_root: &Path,
    side: Side,
    folder_name: &str,
    path_filter: Option<&RelPath>,
) -> Result<Vec<VersionSnapshot>, RunnerError> {
    let canonical_root = match fs::canonicalize(local_root) {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(RunnerError::Io {
                path: local_root.to_path_buf(),
                source,
            });
        }
    };

    let version_root = canonical_root.join(folder_name);
    let root_meta = match fs::symlink_metadata(&version_root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(RunnerError::Io {
                path: version_root,
                source,
            });
        }
    };
    if is_reparse_or_symlink(&root_meta) || !root_meta.is_dir() {
        return Ok(Vec::new());
    }
    let canonical_version_root =
        fs::canonicalize(&version_root).map_err(|source| RunnerError::Io {
            path: version_root.clone(),
            source,
        })?;
    if canonical_version_root.parent() != Some(canonical_root.as_path()) {
        return Ok(Vec::new());
    }

    let mut snapshots = Vec::new();
    let bucket_entries = fs::read_dir(&version_root).map_err(|source| RunnerError::Io {
        path: version_root.clone(),
        source,
    })?;
    for bucket_item in bucket_entries {
        let bucket_entry = bucket_item.map_err(|source| RunnerError::Io {
            path: version_root.clone(),
            source,
        })?;
        let bucket_name = bucket_entry.file_name();
        let Some(bucket_str) = bucket_name.to_str() else {
            continue;
        };
        let Some((timestamp_ms, run_id)) = parse_run_bucket(bucket_str) else {
            continue;
        };
        let bucket_path = bucket_entry.path();
        let Ok(bucket_meta) = fs::symlink_metadata(&bucket_path) else {
            continue;
        };
        if is_reparse_or_symlink(&bucket_meta) || !bucket_meta.is_dir() {
            continue;
        }

        let op_entries = fs::read_dir(&bucket_path).map_err(|source| RunnerError::Io {
            path: bucket_path.clone(),
            source,
        })?;
        for op_item in op_entries {
            let op_entry = op_item.map_err(|source| RunnerError::Io {
                path: bucket_path.clone(),
                source,
            })?;
            let op_name = op_entry.file_name();
            let Some(op_id) = op_name.to_str() else {
                continue;
            };
            let op_path = op_entry.path();
            let Ok(op_meta) = fs::symlink_metadata(&op_path) else {
                continue;
            };
            if is_reparse_or_symlink(&op_meta) || !op_meta.is_dir() {
                continue;
            }

            collect_snapshot_entries(
                &op_path,
                &op_path,
                side,
                folder_name,
                bucket_str,
                timestamp_ms,
                &run_id,
                op_id,
                path_filter,
                &mut snapshots,
            )?;
        }
    }

    snapshots.sort_by(|a, b| {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.run_id.cmp(&a.run_id))
            .then_with(|| a.op_id.cmp(&b.op_id))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    Ok(snapshots)
}

#[allow(clippy::too_many_arguments)]
fn collect_snapshot_entries(
    op_root: &Path,
    dir: &Path,
    side: Side,
    folder_name: &str,
    run_bucket: &str,
    timestamp_ms: i64,
    run_id: &str,
    op_id: &str,
    path_filter: Option<&RelPath>,
    out: &mut Vec<VersionSnapshot>,
) -> Result<(), RunnerError> {
    let entries = fs::read_dir(dir).map_err(|source| RunnerError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for item in entries {
        let entry = item.map_err(|source| RunnerError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let full = entry.path();
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(RunnerError::Io { path: full, source });
            }
        };

        let Ok(rel_os) = full.strip_prefix(op_root) else {
            continue;
        };
        let Some(rel_path) = rel_path_from_os(rel_os) else {
            continue;
        };

        if meta.file_type().is_symlink() {
            if path_filter.is_none_or(|f| f == &rel_path || rel_path.is_descendant_of(f)) {
                out.push(VersionSnapshot {
                    side,
                    version_folder: folder_name.to_owned(),
                    run_bucket: run_bucket.to_owned(),
                    timestamp_ms,
                    run_id: run_id.to_owned(),
                    op_id: op_id.to_owned(),
                    rel_path,
                    kind: EntryKind::Symlink,
                    size: 0,
                    mtime_ms: metadata_mtime_ms(&meta),
                });
            }
        } else if meta.is_dir() && !is_reparse_or_symlink(&meta) {
            let before_len = out.len();
            collect_snapshot_entries(
                op_root,
                &full,
                side,
                folder_name,
                run_bucket,
                timestamp_ms,
                run_id,
                op_id,
                path_filter,
                out,
            )?;
            let dir_was_empty = out.len() == before_len;
            let include_dir = path_filter.map_or(dir_was_empty, |f| {
                f == &rel_path || (dir_was_empty && rel_path.is_descendant_of(f))
            });
            if include_dir {
                out.push(VersionSnapshot {
                    side,
                    version_folder: folder_name.to_owned(),
                    run_bucket: run_bucket.to_owned(),
                    timestamp_ms,
                    run_id: run_id.to_owned(),
                    op_id: op_id.to_owned(),
                    rel_path,
                    kind: EntryKind::Directory,
                    size: 0,
                    mtime_ms: metadata_mtime_ms(&meta),
                });
            }
        } else if meta.is_file()
            && path_filter.is_none_or(|f| f == &rel_path || rel_path.is_descendant_of(f))
        {
            out.push(VersionSnapshot {
                side,
                version_folder: folder_name.to_owned(),
                run_bucket: run_bucket.to_owned(),
                timestamp_ms,
                run_id: run_id.to_owned(),
                op_id: op_id.to_owned(),
                rel_path,
                kind: EntryKind::File,
                size: meta.len(),
                mtime_ms: metadata_mtime_ms(&meta),
            });
        }
    }
    Ok(())
}

/// Lists preserved version snapshots for a persisted job across one or both local endpoints.
pub fn list_job_versions(
    store: &StateStore,
    name_or_id: &str,
    side_filter: Option<Side>,
    path_filter: Option<&RelPath>,
) -> Result<(JobRecord, Vec<VersionSnapshot>), RunnerError> {
    let job = resolve_job(store, name_or_id)?;
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;
    let folder = version_folder_for_policy(&job.config.versioning);

    let mut all = Vec::new();
    if matches!(side_filter, None | Some(Side::Left)) {
        if let Some(left_root) = left_cfg.local_path() {
            all.extend(list_local_version_snapshots(
                left_root,
                Side::Left,
                folder,
                path_filter,
            )?);
        }
    }
    if matches!(side_filter, None | Some(Side::Right)) {
        if let Some(right_root) = right_cfg.local_path() {
            all.extend(list_local_version_snapshots(
                right_root,
                Side::Right,
                folder,
                path_filter,
            )?);
        }
    }

    all.sort_by(|a, b| {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.run_id.cmp(&a.run_id))
            .then_with(|| a.op_id.cmp(&b.op_id))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    Ok((job, all))
}

/// Atomically restores a preserved version snapshot (file, symlink, or replaced directory subtree)
/// to its original path (or `--to` destination) under Layer-1 OS exclusive lock and SQLite lease
/// check (`docs/SPEC.md` §13).
///
/// The source version snapshot in `.sumsync-versions` is kept intact; files are restored via
/// `StorageEndpoint::write_stream` with [`VerifyPolicy::VerifyReadBack`] (temp write -> `sync_all`
/// -> `set_mtime` -> `sync_all` -> read-back hash verify -> atomic rename). When `overwrite` is
/// enabled and the destination currently exists, the existing destination is first moved to a fresh
/// collision-free version slot so restore never silently destroys data.
#[allow(clippy::too_many_lines)]
pub async fn restore_job_version(
    store: &StateStore,
    name_or_id: &str,
    request: VersionRestoreRequest,
    cancel: &CancellationToken,
) -> Result<VersionRestoreReport, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    let resolved = resolve_job(store, name_or_id)?;

    // Acquire Layer-1 OS exclusive lock and verify no active SQLite lease so restore never
    // races with an active sync run on this job.
    let os_lock = OsJobLock::acquire_for_store(store, &resolved.job_id)?;
    let Some(job) = store.get_job(&resolved.job_id)? else {
        drop(os_lock);
        return Err(RunnerError::JobNotFound(name_or_id.to_owned()));
    };
    if let Some(owner_id) = store
        .get_job_lock(&job.job_id)?
        .and_then(|record| record.owner_id)
    {
        drop(os_lock);
        return Err(RunnerError::State(StateError::JobLocked {
            job_id: job.job_id,
            owner_id,
        }));
    }

    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;
    let folder = version_folder_for_policy(&job.config.versioning);

    let dest_path = request
        .destination
        .clone()
        .unwrap_or_else(|| request.rel_path.clone());
    if dest_path
        .segments()
        .next()
        .is_some_and(|first| first == folder)
    {
        drop(os_lock);
        return Err(RunnerError::InvalidFlags(format!(
            "cannot restore into the version folder '{folder}' itself"
        )));
    }

    // Collect candidate snapshots matching `rel_path` (plus optional `side`, `run_id`, `op_id`).
    let mut candidates = Vec::new();
    for (side, cfg) in [(Side::Left, &left_cfg), (Side::Right, &right_cfg)] {
        if request.side.is_some_and(|s| s != side) {
            continue;
        }
        let Some(root) = cfg.local_path() else {
            continue;
        };
        let found = list_local_version_snapshots(root, side, folder, Some(&request.rel_path))?;
        for snap in found {
            if snap.rel_path != request.rel_path {
                continue;
            }
            if request.run_id.as_deref().is_some_and(|r| snap.run_id != r) {
                continue;
            }
            if request.op_id.as_deref().is_some_and(|o| snap.op_id != o) {
                continue;
            }
            candidates.push(snap);
        }
    }

    if candidates.is_empty() {
        drop(os_lock);
        return Err(RunnerError::VersionNotFound(format!(
            "no version snapshot matching '{}' (side={:?}, run_id={:?}, op_id={:?})",
            request.rel_path, request.side, request.run_id, request.op_id
        )));
    }

    // If `--side` was omitted and snapshots exist on BOTH sides, fail closed and ask for `--side`.
    if request.side.is_none() {
        let has_left = candidates.iter().any(|c| c.side == Side::Left);
        let has_right = candidates.iter().any(|c| c.side == Side::Right);
        if has_left && has_right {
            drop(os_lock);
            return Err(RunnerError::VersionNotFound(format!(
                "version snapshots for '{}' exist on both Left and Right; specify --side left or --side right",
                request.rel_path
            )));
        }
    }

    candidates.sort_by(|a, b| {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.run_id.cmp(&a.run_id))
            .then_with(|| a.op_id.cmp(&b.op_id))
    });
    let chosen = candidates.remove(0);

    let (target_cfg, side_id) = match chosen.side {
        Side::Left => (&left_cfg, "left"),
        Side::Right => (&right_cfg, "right"),
    };
    let target_root = target_cfg
        .local_path()
        .ok_or_else(|| RunnerError::UnsupportedEndpoint(target_cfg.display_uri()))?;
    let endpoint = target_cfg.build_endpoint(side_id, &job.job_id, job.config.symlink_policy)?;
    // Use a non-following (`PreserveIfSupported`) reader endpoint when reading snapshots from
    // `.sumsync-versions` so symlink snapshots are never dereferenced even on `Follow` jobs.
    let snapshot_reader = target_cfg.build_endpoint(
        side_id,
        &job.job_id,
        sumsync_model::SymlinkPolicy::PreserveIfSupported,
    )?;

    // Enforce version-folder exclusion respecting the target endpoint's case-folding rules.
    let target_caps = endpoint.capabilities();
    let folder_rel = RelPath::from_segments([folder])?;
    if dest_path.segments().next().is_some_and(|first| {
        RelPath::from_segments([first])
            .is_ok_and(|f_rel| target_caps.case_fold(&f_rel) == target_caps.case_fold(&folder_rel))
    }) {
        drop(os_lock);
        return Err(RunnerError::InvalidFlags(format!(
            "cannot restore into the version folder '{folder}' itself"
        )));
    }

    // Check destination slot and preserve existing victim if `--overwrite` was explicitly requested.
    let existing = endpoint.stat(&dest_path).await?;
    let mut overwritten_backup = None;
    if let Some(ref existing_entry) = existing {
        if !request.overwrite {
            drop(os_lock);
            return Err(RunnerError::RestoreTargetExists(dest_path));
        }
        let restore_run_id = format!("restore-{}", Uuid::new_v4());
        let restore_op_id = Uuid::new_v4().to_string();
        let active = ActiveVersioning {
            folder_name: folder.to_owned(),
            retention_days: 30,
            run_bucket: format!(
                "{}_{}",
                format_utc_timestamp(current_unix_ms()),
                restore_run_id
            ),
        };
        let vpath = move_to_version_folder(
            endpoint.as_ref(),
            &active,
            &restore_op_id,
            &dest_path,
            &ExpectedEntryState::from_entry(existing_entry),
        )
        .await?;
        overwritten_backup = Some(vpath);
    }

    let snapshot_rel = RelPath::from_segments([
        chosen.version_folder.as_str(),
        chosen.run_bucket.as_str(),
        chosen.op_id.as_str(),
    ])?
    .join_path(&chosen.rel_path);

    let restore_result: Result<usize, RunnerError> = match chosen.kind {
        EntryKind::File => restore_single_file_atomically(
            snapshot_reader.as_ref(),
            endpoint.as_ref(),
            &snapshot_rel,
            &dest_path,
            chosen.mtime_ms,
            cancel,
        )
        .await
        .map(|()| 1),
        EntryKind::Symlink => {
            let link_entry = snapshot_reader.stat(&snapshot_rel).await?.ok_or_else(|| {
                RunnerError::VersionNotFound(format!(
                    "symlink snapshot '{snapshot_rel}' vanished before restore"
                ))
            })?;
            let link_target = link_entry.symlink_target.ok_or_else(|| {
                RunnerError::VersionNotFound(format!(
                    "symlink snapshot '{snapshot_rel}' has no link target"
                ))
            })?;
            if let Some(parent) = dest_path.parent() {
                endpoint.create_dir_all(&parent).await?;
            }
            endpoint
                .create_symlink(&dest_path, &link_target, &ExpectedEntryState::absent())
                .await?;
            Ok(1)
        }
        EntryKind::Directory => {
            let canonical_root =
                fs::canonicalize(target_root).map_err(|source| RunnerError::Io {
                    path: target_root.to_path_buf(),
                    source,
                })?;
            let snapshot_disk_path = resolve_nfc_disk_path(&canonical_root, &snapshot_rel)?;
            restore_directory_subtree_atomically(
                snapshot_reader.as_ref(),
                endpoint.as_ref(),
                &snapshot_disk_path,
                &snapshot_rel,
                &dest_path,
                cancel,
            )
            .await
        }
    };

    let files_restored = match restore_result {
        Ok(n) => n,
        Err(err) => {
            // Roll back `overwritten_backup` back to `dest_path` (no-clobber) so a failed or
            // cancelled `--overwrite` restore never leaves the live destination missing!
            if let Some(ref backup_path) = overwritten_backup {
                if endpoint.stat(&dest_path).await.ok().flatten().is_none() {
                    if let Ok(Some(backup_entry)) = endpoint.stat(backup_path).await {
                        let _ = endpoint
                            .move_entry_if_unchanged(
                                backup_path,
                                &dest_path,
                                &ExpectedEntryState::from_entry(&backup_entry),
                                &ExpectedEntryState::absent(),
                            )
                            .await;
                    }
                }
            }
            drop(os_lock);
            return Err(err);
        }
    };

    drop(os_lock);

    Ok(VersionRestoreReport {
        job_id: job.job_id,
        job_name: job.name,
        side: chosen.side,
        snapshot: chosen,
        restored_to: dest_path,
        files_restored,
        overwritten_backup,
    })
}

/// Converts a relative OS path into a canonical [`RelPath`] by inspecting `Component::Normal`
/// segments directly (avoiding mangling literal backslashes in Unix filenames).
fn rel_path_from_os(rel_os: &Path) -> Option<RelPath> {
    let mut segs = Vec::new();
    for comp in rel_os.components() {
        if let std::path::Component::Normal(os_seg) = comp {
            segs.push(os_seg.to_str()?);
        } else {
            return None;
        }
    }
    if segs.is_empty() {
        return None;
    }
    RelPath::from_segments(segs).ok()
}

/// Resolves an NFC [`RelPath`] under `canonical_root` to its actual on-disk [`PathBuf`],
/// verifying exact case-sensitive NFC basename equality via `read_dir`, rejecting any symlink or
/// NTFS reparse point along the path, and asserting final canonical containment inside
/// `canonical_root` (B1).
fn resolve_nfc_disk_path(canonical_root: &Path, rel: &RelPath) -> Result<PathBuf, RunnerError> {
    let mut cur = canonical_root.to_path_buf();
    for seg in rel.segments() {
        let entries = fs::read_dir(&cur).map_err(|source| RunnerError::Io {
            path: cur.clone(),
            source,
        })?;
        let mut matched: Option<PathBuf> = None;
        for item in entries {
            let entry = item.map_err(|source| RunnerError::Io {
                path: cur.clone(),
                source,
            })?;
            let name = entry.file_name();
            if let Some(name_str) = name.to_str() {
                if let Ok(norm) = RelPath::from_segments([name_str]) {
                    if norm.as_str() == seg {
                        let candidate = entry.path();
                        let meta =
                            fs::symlink_metadata(&candidate).map_err(|source| RunnerError::Io {
                                path: candidate.clone(),
                                source,
                            })?;
                        if is_reparse_or_symlink(&meta) {
                            return Err(RunnerError::Storage(
                                sumsync_storage::StorageError::PermissionDenied(format!(
                                    "refusing to follow symlink or reparse point at '{}' while resolving snapshot '{rel}'",
                                    candidate.display()
                                )),
                            ));
                        }
                        if matched.is_some() {
                            return Err(RunnerError::VersionNotFound(format!(
                                "ambiguous NFC normalization collision while resolving snapshot '{rel}'"
                            )));
                        }
                        matched = Some(candidate);
                    }
                }
            }
        }
        cur = matched.ok_or_else(|| {
            RunnerError::VersionNotFound(format!("snapshot path '{rel}' not found on disk"))
        })?;
    }

    let canonical_cur = fs::canonicalize(&cur).map_err(|source| RunnerError::Io {
        path: cur.clone(),
        source,
    })?;
    if !canonical_cur.starts_with(canonical_root) {
        return Err(RunnerError::Storage(
            sumsync_storage::StorageError::PermissionDenied(format!(
                "resolved snapshot path '{}' escapes endpoint root '{}'",
                canonical_cur.display(),
                canonical_root.display()
            )),
        ));
    }
    Ok(cur)
}

async fn restore_single_file_atomically(
    snapshot_reader: &dyn StorageEndpoint,
    endpoint: &dyn StorageEndpoint,
    snapshot_rel: &RelPath,
    dest_path: &RelPath,
    fallback_mtime_ms: i64,
    cancel: &CancellationToken,
) -> Result<(), RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    if let Some(parent) = dest_path.parent() {
        endpoint.create_dir_all(&parent).await?;
    }

    // Use `StorageEndpoint` (`LocalEndpoint`) directly so NFD raw-name resolution,
    // `O_NOFOLLOW`, canonical-root containment, and Windows `\\?\` long paths are enforced.
    let snap_entry = snapshot_reader.stat(snapshot_rel).await?.ok_or_else(|| {
        RunnerError::VersionNotFound(format!("snapshot file '{snapshot_rel}' not found"))
    })?;
    let expected_hash = snapshot_reader
        .compute_hash(snapshot_rel, HashAlgorithm::Blake3)
        .await?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let stream = snapshot_reader.read_stream(snapshot_rel, 0).await?;
    let restore_op_id = Uuid::new_v4().to_string();
    let mtime_ms = if snap_entry.mtime_ms != 0 {
        snap_entry.mtime_ms
    } else {
        fallback_mtime_ms
    };

    endpoint
        .write_stream(
            &restore_op_id,
            dest_path,
            snap_entry.size,
            mtime_ms,
            stream,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash),
        )
        .await?;
    Ok(())
}

async fn restore_directory_subtree_atomically(
    snapshot_reader: &dyn StorageEndpoint,
    endpoint: &dyn StorageEndpoint,
    src_dir: &Path,
    src_rel_root: &RelPath,
    dest_dir: &RelPath,
    cancel: &CancellationToken,
) -> Result<usize, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    endpoint.create_dir_all(dest_dir).await?;
    let mut stack = vec![(
        src_dir.to_path_buf(),
        src_rel_root.clone(),
        dest_dir.clone(),
    )];
    let mut restored_count = 0usize;

    while let Some((cur_disk, cur_snap_rel, cur_dest_rel)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        let entries = fs::read_dir(&cur_disk).map_err(|source| RunnerError::Io {
            path: cur_disk.clone(),
            source,
        })?;
        for item in entries {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            let entry = item.map_err(|source| RunnerError::Io {
                path: cur_disk.clone(),
                source,
            })?;
            let child_disk = entry.path();
            let meta = fs::symlink_metadata(&child_disk).map_err(|source| RunnerError::Io {
                path: child_disk.clone(),
                source,
            })?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let child_seg = RelPath::from_segments([name_str])?;
            let child_snap_rel = cur_snap_rel.join_path(&child_seg);
            let child_dest_rel = cur_dest_rel.join_path(&child_seg);

            if meta.file_type().is_symlink() {
                let target = fs::read_link(&child_disk).map_err(|source| RunnerError::Io {
                    path: child_disk.clone(),
                    source,
                })?;
                endpoint
                    .create_symlink(
                        &child_dest_rel,
                        &target.to_string_lossy(),
                        &ExpectedEntryState::absent(),
                    )
                    .await?;
                restored_count += 1;
            } else if is_reparse_or_symlink(&meta) {
                return Err(RunnerError::Storage(
                    sumsync_storage::StorageError::PermissionDenied(format!(
                        "refusing to traverse reparse point/junction at '{}' ({child_snap_rel})",
                        child_disk.display()
                    )),
                ));
            } else if meta.is_dir() {
                endpoint.create_dir_all(&child_dest_rel).await?;
                stack.push((child_disk, child_snap_rel, child_dest_rel));
            } else if meta.is_file() {
                restore_single_file_atomically(
                    snapshot_reader,
                    endpoint,
                    &child_snap_rel,
                    &child_dest_rel,
                    metadata_mtime_ms(&meta),
                    cancel,
                )
                .await?;
                restored_count += 1;
            }
        }
    }

    Ok(restored_count)
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 UTC -> `(year, month, day)`).
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation
)]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Inverse of [`civil_from_days`]: `(year, month, day)` -> days since 1970-01-01 UTC.
#[allow(clippy::cast_sign_loss, clippy::cast_possible_wrap)]
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 {
        u64::from(m - 3)
    } else {
        u64::from(m + 9)
    };
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamp_round_trips_deterministically() {
        let ts_ms = 1_765_026_123_000_i64; // 2025-12-06 13:02:03 UTC
        let formatted = format_utc_timestamp(ts_ms);
        assert_eq!(formatted, "2025-12-06_13-02-03");
        let parsed = parse_run_bucket_timestamp_ms(&format!("{formatted}_run-123"));
        assert_eq!(parsed, Some(ts_ms));

        let epoch = format_utc_timestamp(0);
        assert_eq!(epoch, "1970-01-01_00-00-00");
        assert_eq!(
            parse_run_bucket_timestamp_ms("1970-01-01_00-00-00_abc"),
            Some(0)
        );
    }

    #[test]
    fn builds_collision_free_version_paths() {
        let policy = VersioningPolicy::default();
        let active = ActiveVersioning::from_policy(&policy, 0, "run-1").unwrap();
        let rel = RelPath::new("docs/report.txt").unwrap();
        let vpath = active.version_path_for("op-42", &rel).unwrap();
        assert_eq!(
            vpath.as_str(),
            ".sumsync-versions/1970-01-01_00-00-00_run-1/op-42/docs/report.txt"
        );
    }

    #[test]
    fn resolve_nfc_disk_path_rejects_case_aliasing_and_symlinks() {
        let root = std::env::temp_dir().join(format!("sumsync-nfc-resolve-{}", Uuid::new_v4()));
        let outside = std::env::temp_dir().join(format!("sumsync-nfc-outside-{}", Uuid::new_v4()));
        fs::create_dir_all(root.join("Proj")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"outside").unwrap();
        let canonical_root = fs::canonicalize(&root).unwrap();

        // Exact case succeeds.
        assert!(resolve_nfc_disk_path(&canonical_root, &RelPath::new("Proj").unwrap()).is_ok());
        // Case-differing alias (`proj` vs `Proj`) MUST fail closed even on case-insensitive FS.
        assert!(matches!(
            resolve_nfc_disk_path(&canonical_root, &RelPath::new("proj").unwrap()),
            Err(RunnerError::VersionNotFound(_))
        ));

        // Symlinked directory inside root MUST fail closed with PermissionDenied (never fall through).
        let link_path = root.join("linked_dir");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&outside, &link_path).is_ok();
        #[cfg(not(any(unix, windows)))]
        let linked = false;

        if linked {
            let err = resolve_nfc_disk_path(&canonical_root, &RelPath::new("linked_dir").unwrap())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    RunnerError::Storage(sumsync_storage::StorageError::PermissionDenied(_))
                ),
                "expected PermissionDenied for symlinked directory, got: {err:?}"
            );
        }

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
