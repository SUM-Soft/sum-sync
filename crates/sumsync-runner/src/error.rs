//! Typed errors returned by `sumsync-runner`.

use std::path::PathBuf;

use sumsync_model::{ConfigError, PathError, RelPath, SafetyViolation};
use sumsync_state::StateError;
use sumsync_storage::StorageError;
use thiserror::Error;

/// Errors returned by [`crate`] planning, locking, and execution workflows.
#[derive(Debug, Error)]
pub enum RunnerError {
    /// Referenced sync job does not exist in the state database.
    #[error("job not found: {0}")]
    JobNotFound(String),

    /// Another process or active run currently holds the OS exclusive lock for this job.
    #[error("job '{job_id}' is already running (exclusive OS lock held)")]
    JobAlreadyRunning { job_id: String },

    /// SQLite fencing lease was lost or superseded during execution.
    #[error("fencing lease lost for job '{job_id}' (token {fencing_token})")]
    LeaseLost { job_id: String, fencing_token: i64 },

    /// Invalid or mutually exclusive execution flags were requested.
    #[error("invalid execution options: {0}")]
    InvalidFlags(String),

    /// Endpoint URI is malformed or empty.
    #[error("invalid endpoint URI '{uri}': {reason}")]
    InvalidEndpointUri { uri: String, reason: String },

    /// Endpoint scheme or kind is not supported in this build.
    #[error("unsupported endpoint '{0}' (local:// endpoints are currently supported)")]
    UnsupportedEndpoint(String),

    /// Execution was blocked by one or more run-level safety violations or run-blocking issues.
    #[error("sync blocked by safety guardrails: {reason}")]
    SafetyBlocked {
        violations: Vec<SafetyViolation>,
        reason: String,
    },

    /// Required content hashes could not be resolved during the two-pass planning loop.
    #[error("failed to resolve required content hashes: {0}")]
    HashResolutionFailed(String),

    /// AEAD envelope encryption, decryption, AAD validation, or CSPRNG error.
    #[error("envelope cryptography error: {0}")]
    Crypto(String),

    /// Keyfile or credential file has overly permissive filesystem permissions.
    #[error("insecure keyfile permissions on {path}: mode {mode:#o} allows non-owner access")]
    InsecureKeyfilePermissions { path: PathBuf, mode: u32 },

    /// Headless vault/daemon unlock credentials were not available or could not be loaded.
    #[error("headless vault unlock failed: {0}")]
    VaultUnlock(String),

    /// Requested conflict path does not currently have an unresolved conflict.
    #[error("no unresolved conflict found for path '{0}'")]
    ConflictNotFound(RelPath),

    /// Requested version snapshot could not be found or was ambiguous.
    #[error("version snapshot not found: {0}")]
    VersionNotFound(String),

    /// Version restore target already exists and `overwrite` was not enabled.
    #[error("restore destination '{0}' already exists (pass --overwrite to replace safely)")]
    RestoreTargetExists(RelPath),

    /// Execution was cooperatively cancelled via [`tokio_util::sync::CancellationToken`].
    #[error("sync cancelled")]
    Cancelled,

    /// Underlying persistent state store error.
    #[error("state store error: {0}")]
    State(#[from] StateError),

    /// Underlying storage endpoint error.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// Job policy validation error.
    #[error("invalid job configuration: {0}")]
    Config(#[from] ConfigError),

    /// Relative path validation error.
    #[error("invalid path: {0}")]
    Path(#[from] PathError),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Local filesystem I/O error (e.g., lock directory or version retention cleanup).
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl RunnerError {
    /// Maps a [`StateError`] into a [`RunnerError`], elevating [`StateError::LeaseLost`]
    /// directly to [`RunnerError::LeaseLost`].
    pub fn from_state(err: StateError) -> Self {
        match err {
            StateError::LeaseLost {
                job_id,
                fencing_token,
            } => Self::LeaseLost {
                job_id,
                fencing_token,
            },
            other => Self::State(other),
        }
    }
}
