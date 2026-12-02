//! Core domain entities for `sumsync-model`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::HashError;
use crate::path::RelPath;

/// One of the two synchronized sides in a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Left,
    Right,
}

impl Side {
    /// Returns the opposite side (`Left` <-> `Right`).
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// Filesystem or cloud object type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

/// Supported content-hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    Blake3,
    /// Canonical cross-OneDrive 160-bit hash (Personal + Business + SharePoint).
    QuickXor,
    Sha256,
}

/// Typed content digest paired with its algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentHash {
    pub alg: HashAlgorithm,
    /// Lowercase hex (`Blake3` / `Sha256`) or standard base64 (`QuickXor`).
    pub value: String,
}

impl ContentHash {
    /// Constructs and validates a [`ContentHash`].
    pub fn new(alg: HashAlgorithm, value: impl Into<String>) -> Result<Self, HashError> {
        let value = value.into();
        let candidate = Self { alg, value };
        candidate.validate()?;
        Ok(candidate)
    }

    /// Validates that `value` matches the canonical encoding for `alg`.
    pub fn validate(&self) -> Result<(), HashError> {
        match self.alg {
            HashAlgorithm::Blake3 | HashAlgorithm::Sha256 => {
                if self.value.len() != 64 {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: format!(
                            "expected 64 lowercase hex chars, got {}",
                            self.value.len()
                        ),
                    });
                }
                if !self
                    .value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: "expected lowercase hexadecimal characters only".to_owned(),
                    });
                }
            }
            HashAlgorithm::QuickXor => {
                // 20-byte (160-bit) QuickXorHash encodes to exactly 28 standard base64 chars ending in '='.
                if self.value.len() != 28 {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: format!(
                            "expected 28 standard base64 chars for 160-bit QuickXorHash, got {}",
                            self.value.len()
                        ),
                    });
                }
                let bytes = self.value.as_bytes();
                let body_ok = bytes[..27]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/');
                if !body_ok || bytes[27] != b'=' {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: "expected valid standard base64 with trailing '=' padding"
                            .to_owned(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Metadata snapshot of a single entry scanned from one endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix epoch milliseconds UTC.
    pub mtime_ms: i64,
    /// Stable backend ID (OneDrive `item_id`, Linux `dev:ino`, Windows `FileId`).
    pub file_id: Option<String>,
    /// Metadata + content revision tag (OneDrive `eTag`, S3/WebDAV `ETag`; used for `If-Match`).
    pub etag: Option<String>,
    /// Content-only change tag (OneDrive `cTag`; never conflated with `etag`).
    pub ctag: Option<String>,
    /// Content hash if returned cheaply by the endpoint or computed on demand.
    pub hash: Option<ContentHash>,
    /// Populated only when `kind == EntryKind::Symlink`.
    pub symlink_target: Option<String>,
    /// Optional POSIX mode bits (e.g., executable bit).
    pub unix_mode: Option<u32>,
}

/// Canonical last-synced baseline record persisted in SQLite (`baseline_entries`).
///
/// Represents ONLY the last verified, mutually consistent state between Left and Right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    pub left_file_id: Option<String>,
    pub right_file_id: Option<String>,
    pub left_mtime_ms: i64,
    pub right_mtime_ms: i64,
    pub left_etag: Option<String>,
    pub right_etag: Option<String>,
    pub left_ctag: Option<String>,
    pub right_ctag: Option<String>,
    pub hash: Option<ContentHash>,
    pub synced_at_ms: i64,
}

impl BaselineEntry {
    pub fn file_id_on(&self, side: Side) -> Option<&str> {
        match side {
            Side::Left => self.left_file_id.as_deref(),
            Side::Right => self.right_file_id.as_deref(),
        }
    }

    pub const fn mtime_ms_on(&self, side: Side) -> i64 {
        match side {
            Side::Left => self.left_mtime_ms,
            Side::Right => self.right_mtime_ms,
        }
    }

    pub fn etag_on(&self, side: Side) -> Option<&str> {
        match side {
            Side::Left => self.left_etag.as_deref(),
            Side::Right => self.right_etag.as_deref(),
        }
    }

    pub fn ctag_on(&self, side: Side) -> Option<&str> {
        match side {
            Side::Left => self.left_ctag.as_deref(),
            Side::Right => self.right_ctag.as_deref(),
        }
    }
}

/// Non-fatal scan observations propagated into the pure planner so no entry is silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanIssue {
    /// Two or more raw sibling names normalized to the same Unicode NFC [`RelPath`].
    NormalizationCollision {
        normalized_path: RelPath,
        raw_names: Vec<String>,
    },
    /// Access was denied during scanning.
    ///
    /// When `is_directory == true`, acts as an unreadable subtree barrier blocking `path`
    /// and ALL descendants so unreadable directories never cause deletions on the opposite side.
    PermissionDenied {
        path: RelPath,
        is_directory: bool,
        message: String,
    },
    /// An OS path could not be represented as a valid [`RelPath`] (e.g. non-UTF-8 bytes).
    InvalidLocalPath { raw_path: String, reason: String },
}

/// Complete immutable scan snapshot of one endpoint fed into the pure planner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSnapshot {
    pub entries: BTreeMap<RelPath, FileEntry>,
    pub issues: Vec<ScanIssue>,
}

/// Lightweight root identity returned by `StorageEndpoint::probe_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootInfo {
    /// Stable volume/drive fingerprint used to detect swapped USB drives or remounted shares.
    pub fingerprint: String,
    /// Optional remote root item identifier (e.g. OneDrive `root_item_id`).
    pub root_id: Option<String>,
}

/// Deletion tombstone emitted by incremental delta scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeletedItem {
    ByPath(RelPath),
    ByFileId(String),
}
