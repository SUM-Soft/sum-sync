//! Error types for storage endpoint and secret store operations.

use sumsync_model::RelPath;

/// Errors returned by [`crate::StorageEndpoint`] and [`crate::SecretStore`] implementations.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// Endpoint root does not exist, is inaccessible, or appears unmounted.
    #[error("root not found or unmounted: {0}")]
    RootUnavailable(String),

    /// Remote delta cursor expired (`HTTP 410 Gone`); caller must clear cursor and perform a full rescan.
    #[error("delta cursor expired (HTTP 410); full rescan required")]
    CursorExpired,

    /// Optimistic concurrency precondition (`ExpectedEntryState` or `If-Match`) failed.
    #[error("precondition failed / concurrent target modification on '{path}': {reason}")]
    PreconditionFailed { path: RelPath, reason: String },

    /// Target file is temporarily locked by another process (e.g., Windows sharing violation / AV scanner).
    #[error("target file is locked by another process: {0}")]
    TargetLocked(RelPath),

    /// Post-write byte count or content hash verification did not match expected source state.
    #[error("post-write verification mismatch on '{path}': expected {expected}, got {actual}")]
    VerificationMismatch {
        path: RelPath,
        expected: String,
        actual: String,
    },

    /// Operation is not supported by this endpoint's capabilities.
    #[error("unsupported operation on endpoint '{endpoint}': {op}")]
    Unsupported { endpoint: String, op: String },

    /// Caller lacks permission to access or mutate the target path or credential.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Remote service throttled the request (`HTTP 429` / `503`) with a retry delay.
    #[error("throttled by remote server; retry after {retry_after_secs}s")]
    Throttled { retry_after_secs: u64 },

    /// Retryable transient network, timeout, or I/O error.
    #[error("transient network/IO error: {0}")]
    Transient(String),

    /// Non-retryable permanent storage error (e.g., invalid path, missing parent, normalization collision).
    #[error("permanent storage error: {0}")]
    Permanent(String),
}
