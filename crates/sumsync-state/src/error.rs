//! Typed errors returned by `sumsync-state`.

use std::path::PathBuf;

use sumsync_model::{ConfigError, HashError, JournalStatus, PathError};
use thiserror::Error;

/// Errors returned by [`crate::StateStore`] operations.
#[derive(Debug, Error)]
pub enum StateError {
    /// Underlying SQLite error from `rusqlite`.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Filesystem I/O error (e.g., creating parent directory, permissions, or backup file).
    #[error("filesystem I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Database schema version is newer than this binary supports (downgrade guard).
    #[error(
        "database schema version {found} is newer than supported version {supported}; upgrade SumSync before opening this state database"
    )]
    NewerSchemaVersion { found: u32, supported: u32 },

    /// Required SQLite durability/integrity pragma could not be enforced.
    #[error("failed to enforce SQLite pragma `{pragma}`: expected `{expected}`, got `{actual}`")]
    PragmaEnforcementFailed {
        pragma: &'static str,
        expected: String,
        actual: String,
    },

    /// Pre-migration online backup failed before applying a forward migration.
    #[error("pre-migration backup from schema v{from_version} to {backup_path} failed: {reason}")]
    BackupFailed {
        from_version: u32,
        backup_path: PathBuf,
        reason: String,
    },

    /// Forward schema migration failed and was rolled back.
    #[error("migration to schema v{target_version} failed: {source}")]
    MigrationFailed {
        target_version: u32,
        #[source]
        source: rusqlite::Error,
    },

    /// Caller's `(job_id, owner_id, fencing_token)` lease is no longer active or was superseded.
    #[error("fencing lease lost for job `{job_id}` (token {fencing_token})")]
    LeaseLost { job_id: String, fencing_token: i64 },

    /// Attempted to perform an operation on a job that is currently locked by an active owner.
    #[error("job `{job_id}` is currently locked by owner `{owner_id}`")]
    JobLocked { job_id: String, owner_id: String },

    /// Referenced job does not exist.
    #[error("job not found: {0}")]
    JobNotFound(String),

    /// Job name or ID already exists.
    #[error("job already exists: {0}")]
    JobAlreadyExists(String),

    /// Referenced sync run does not exist (or does not belong to the lease's job).
    #[error("sync run not found: {0}")]
    RunNotFound(String),

    /// Referenced transfer journal entry does not exist (or does not belong to the lease's job).
    #[error("transfer journal entry not found: {0}")]
    JournalEntryNotFound(String),

    /// Attempted an illegal transition in the 9-state `transfer_journal` lifecycle.
    #[error("invalid transfer journal transition for op `{op_id}`: {from:?} -> {to:?}")]
    InvalidJournalTransition {
        op_id: String,
        from: JournalStatus,
        to: JournalStatus,
    },

    /// Attempted to commit baseline changes for a compound `action_group_id` while sibling steps
    /// in that group have not yet completed (`Done` or `Reconciled`).
    #[error(
        "cannot commit baseline for action group `{action_group_id}` in run `{run_id}`: {incomplete_siblings} sibling operation(s) are not yet completed"
    )]
    IncompleteActionGroup {
        run_id: String,
        action_group_id: String,
        incomplete_siblings: usize,
    },

    /// Invalid resumable upload adoption request.
    #[error("invalid resumable upload adoption for op `{op_id}`: {reason}")]
    InvalidResumableAdoption { op_id: String, reason: String },

    /// Invalid input argument passed by caller.
    #[error("invalid state argument: {0}")]
    InvalidArgument(String),

    /// Job policy configuration failed validation.
    #[error("invalid job configuration: {0}")]
    InvalidConfig(#[from] ConfigError),

    /// Persisted `RelPath` failed normalization/validation.
    #[error("invalid persisted RelPath: {0}")]
    InvalidPath(#[from] PathError),

    /// Persisted `ContentHash` failed format validation.
    #[error("invalid persisted ContentHash: {0}")]
    InvalidHash(#[from] HashError),

    /// JSON serialization or deserialization failed.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Integer conversion overflowed SQLite `i64` or Rust `u64`/`usize` bounds.
    #[error("integer value out of range for field `{field}`: {value}")]
    ValueOutOfRange { field: &'static str, value: String },

    /// Persisted database row violated an expected domain invariant.
    #[error("corrupt state database record: {0}")]
    CorruptData(String),
}
