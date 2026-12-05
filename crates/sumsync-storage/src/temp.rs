//! Job-scoped deterministic temporary filename helpers shared across endpoints.
//!
//! All temporary names follow the spec contract (`docs/specs/storage.md` §4.1):
//! - `.sumsync.tmp.<job8>.<op_id>` — partial/uncommitted writes (cleaned by `cleanup_temp_files`)
//! - `.sumsync.swap.<job8>.<op_id>` — stranded swap renames (NEVER deleted by `cleanup_temp_files`)
//! - `.sumsync.case.<job8>.<op_id>` — stranded 2-step case-only renames (NEVER deleted by `cleanup_temp_files`)

/// Prefix for partial write temp files cleaned by `cleanup_temp_files`.
pub const TMP_PREFIX: &str = ".sumsync.tmp.";

/// Prefix for atomic swap staging entries (handled exclusively by Startup Reconciliation).
pub const SWAP_PREFIX: &str = ".sumsync.swap.";

/// Prefix for 2-step case-only rename staging entries (handled exclusively by Startup Reconciliation).
pub const CASE_PREFIX: &str = ".sumsync.case.";

/// Derives a deterministic, filesystem-safe 8-character `<job8>` prefix from `job_id`.
///
/// Takes up to the first 8 ASCII alphanumeric characters (lowercased) and right-pads with `'0'`
/// if fewer than 8 characters are available.
pub fn job_prefix(job_id: &str) -> String {
    let mut prefix: String = job_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    while prefix.len() < 8 {
        prefix.push('0');
    }
    prefix
}

/// Builds the job-scoped partial temp filename `.sumsync.tmp.<job8>.<op_id>`.
pub fn temp_file_name(job8: &str, op_id: &str) -> String {
    format!("{TMP_PREFIX}{job8}.{op_id}")
}

/// Builds the job-scoped swap staging filename `.sumsync.swap.<job8>.<op_id>`.
pub fn swap_file_name(job8: &str, op_id: &str) -> String {
    format!("{SWAP_PREFIX}{job8}.{op_id}")
}

/// Builds the job-scoped 2-step case-rename staging filename `.sumsync.case.<job8>.<op_id>`.
pub fn case_file_name(job8: &str, op_id: &str) -> String {
    format!("{CASE_PREFIX}{job8}.{op_id}")
}

/// Returns `true` iff `file_name` is a `.sumsync.tmp.<job8>.<op_id>` partial temp file
/// belonging to `job8` (and matching `op_id_filter` when `Some`).
///
/// Strictly returns `false` for `.sumsync.swap.*`, `.sumsync.case.*`, and other jobs' temp files.
pub fn is_matching_temp_file(file_name: &str, job8: &str, op_id_filter: Option<&str>) -> bool {
    let expected_prefix = format!("{TMP_PREFIX}{job8}.");
    let Some(op_part) = file_name.strip_prefix(&expected_prefix) else {
        return false;
    };
    if op_part.is_empty() {
        return false;
    }
    match op_id_filter {
        Some(filter) => op_part == filter,
        None => true,
    }
}
