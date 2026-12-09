//! Typed errors returned by `sumsync-runner`.

use std::path::PathBuf;

use sumsync_model::{ConfigError, PathError, RelPath, SafetyViolation};
use sumsync_state::StateError;
use sumsync_storage::StorageError;
use thiserror::Error;

use crate::crypto::CryptoError;
use crate::vault::VaultError;

/// Errors returned by [`crate`] planning, locking, and execution workflows.
#[derive(Debug, Error)]
pub enum RunnerError {
    /// Referenced sync job does not exist in the state database.
    #[error("job not found: {0}")]
    JobNotFound(String),

    /// Referenced sync run does not exist in the state database.
    #[error("sync run not found: {0}")]
    RunNotFound(String),

    /// Referenced sync run belongs to a different job than requested.
    #[error(
        "sync run '{run_id}' does not belong to job '{expected_job_id}' (belongs to '{actual_job_id}')"
    )]
    RunJobMismatch {
        run_id: String,
        expected_job_id: String,
        actual_job_id: String,
    },

    /// Requested path is not currently in conflict on live endpoints.
    #[error("conflict not found at path '{0}' (already resolved or absent)")]
    ConflictNotFound(RelPath),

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
    #[error("unsupported endpoint '{0}' (v0.1 supports local:// endpoints only)")]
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

    /// Execution was cooperatively cancelled via [`tokio_util::sync::CancellationToken`].
    #[error("sync cancelled")]
    Cancelled,

    /// AEAD upload-session envelope or keyring cryptographic error.
    #[error("upload session crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Headless unlock or encrypted local vault error.
    #[error("secret vault error: {0}")]
    Vault(#[from] VaultError),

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
