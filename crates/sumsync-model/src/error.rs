//! Domain error types for `sumsync-model`.

use thiserror::Error;

use crate::types::HashAlgorithm;

/// Errors produced when validating or constructing a [`crate::RelPath`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathError {
    #[error("relative path must not be empty")]
    Empty,

    #[error("relative path must not start or end with '/'")]
    LeadingOrTrailingSlash,

    #[error("relative path must not contain empty segments ('//')")]
    EmptySegment,

    #[error("relative path must not contain '.' or '..' segments")]
    DotSegment,

    #[error("relative path must not contain NUL bytes")]
    NulByte,

    #[error("invalid path segment '{segment}': {reason}")]
    InvalidSegment { segment: String, reason: String },
}

/// Errors produced when validating or compiling [`crate::FilterRules`].
#[derive(Debug, Error)]
pub enum FilterError {
    #[error("invalid glob pattern '{pattern}': {source}")]
    InvalidGlob {
        pattern: String,
        #[source]
        source: globset::Error,
    },

    #[error("invalid size range: min_size ({min_size}) exceeds max_size ({max_size})")]
    InvalidSizeRange { min_size: u64, max_size: u64 },
}

/// Errors produced when validating a [`crate::ContentHash`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HashError {
    #[error("invalid {alg:?} hash value: {reason}")]
    InvalidFormat { alg: HashAlgorithm, reason: String },
}

/// Errors produced when validating job policies or configurations.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("versioning trash folder name '{0}' must be a valid single path segment")]
    InvalidTrashFolderName(String),

    #[error("versioning retention_days must be at least 1")]
    InvalidRetentionDays,

    #[error("safety max_delete_percent ({0}) must be finite and within [0.0, 100.0]")]
    InvalidDeletePercent(f32),

    #[error(transparent)]
    Filter(#[from] FilterError),
}
