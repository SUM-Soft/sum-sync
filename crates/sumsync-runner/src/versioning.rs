//! Collision-free versioning before destructive operations and post-run retention pruning
//! (`docs/specs/runner.md` §8.4).
//!
//! Preserved entries are stored at:
//! `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`

use std::fs;
use std::path::Path;

use sumsync_model::policy::DEFAULT_VERSIONS_FOLDER;
use sumsync_model::{ExpectedEntryState, RelPath, VersioningPolicy};
use sumsync_storage::StorageEndpoint;

use crate::error::RunnerError;

const MS_PER_DAY: i64 = 86_400_000;

/// Resolves the version snapshot root directory name for a [`VersioningPolicy`].
///
/// Uses `folder_name` for [`VersioningPolicy::MoveToTrashFolder`] and falls back to
/// [`DEFAULT_VERSIONS_FOLDER`] (`.sumsync-versions`) for [`VersioningPolicy::OsRecycleBin`]
/// and [`VersioningPolicy::PermanentDelete`] so historical snapshots remain inspectable and
/// `--overwrite` restore backups always land in a collision-free version slot.
pub(crate) fn resolve_version_folder_name(policy: &VersioningPolicy) -> &str {
    match policy {
        VersioningPolicy::MoveToTrashFolder { folder_name, .. } => folder_name.as_str(),
        VersioningPolicy::OsRecycleBin | VersioningPolicy::PermanentDelete => {
            DEFAULT_VERSIONS_FOLDER
        }
    }
}

/// Returns `true` if `meta` represents a symbolic link or (on Windows) any reparse point
/// (such as an NTFS junction or directory symlink).
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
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

    /// Creates a collision-free version slot configuration for preserving an overwritten
    /// destination during `sumsync versions restore --overwrite`.
    pub(crate) fn for_restore_backup(folder_name: &str, now_ms: i64, restore_run_id: &str) -> Self {
        Self {
            folder_name: folder_name.to_owned(),
            retention_days: 30,
            run_bucket: format!("{}_{}", format_utc_timestamp(now_ms), restore_run_id),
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
/// Calls `verify_lease` immediately before each endpoint mutation (`create_dir_all` and
/// `move_entry_if_unchanged`) so a stale task aborts with [`RunnerError::LeaseLost`] before
/// mutating endpoints (Invariant I12).
///
/// Returns the versioned [`RelPath`] on success.
pub(crate) async fn move_to_version_folder<F>(
    endpoint: &dyn StorageEndpoint,
    versioning: &ActiveVersioning,
    op_id: &str,
    rel_path: &RelPath,
    expected_victim: &ExpectedEntryState,
    mut verify_lease: F,
) -> Result<RelPath, RunnerError>
where
    F: FnMut() -> Result<(), RunnerError>,
{
    let dest = versioning.version_path_for(op_id, rel_path)?;
    if let Some(parent) = dest.parent() {
        verify_lease()?;
        endpoint.create_dir_all(&parent).await?;
    }
    verify_lease()?;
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
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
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
            if bucket_meta.is_dir() && !is_symlink_or_reparse(&bucket_meta) {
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

/// Parses a version run bucket directory name `<YYYY-MM-DD_HH-MM-SS>_<run_id>` into
/// `(timestamp_str, timestamp_ms, run_id)`, enforcing strict UTC calendar validity and a
/// non-empty, path-safe `run_id`.
pub(crate) fn parse_run_bucket(bucket_name: &str) -> Option<(&str, i64, &str)> {
    let timestamp_ms = parse_run_bucket_timestamp_ms(bucket_name)?;
    let run_id = &bucket_name[20..];
    if run_id.is_empty() || run_id == "." || run_id == ".." || run_id.contains(['/', '\\', '\0']) {
        return None;
    }
    Some((&bucket_name[..19], timestamp_ms, run_id))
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
    if civil_from_days(days) != (year, month, day) {
        return None;
    }
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    total_secs.checked_mul(1_000)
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
    fn parse_run_bucket_validates_calendar_dates_and_run_id() {
        assert_eq!(
            parse_run_bucket("2024-02-29_12-34-56_run-leap"),
            Some(("2024-02-29_12-34-56", 1_709_210_096_000, "run-leap"))
        );
        // Non-leap Feb 29 and April 31 MUST be rejected.
        assert_eq!(parse_run_bucket("2025-02-29_00-00-00_bad"), None);
        assert_eq!(parse_run_bucket("2025-04-31_00-00-00_bad"), None);
        // Empty or traversal run_id MUST be rejected.
        assert_eq!(parse_run_bucket("2025-12-06_13-02-03_"), None);
        assert_eq!(parse_run_bucket("2025-12-06_13-02-03_.."), None);
        assert_eq!(parse_run_bucket("2025-12-06_13-02-03_a/b"), None);
    }
}
