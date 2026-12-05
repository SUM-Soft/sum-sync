//! Core local filesystem [`StorageEndpoint`] implementation (`LocalEndpoint`).
//!
//! Implements cross-platform local storage across Linux, Windows, and macOS (`docs/specs/storage.md` §4.1):
//! - Job-scoped atomic writes (`.sumsync.tmp.<job8>.<op_id>`) opened with `O_CREAT | O_EXCL | O_NOFOLLOW`
//!   on POSIX, with full durability (`flush` -> `sync_all` -> `set_mtime` -> `sync_all` -> `before_commit`
//!   -> optional `VerifyReadBack` -> atomic rename + POSIX parent directory `fsync` / Windows
//!   `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with bounded sharing-violation retry).
//! - Pre-op `ExpectedEntryState` verification (omitting `size` / `mtime_ms` for directories) and
//!   no-clobber `move_entry_if_unchanged` (`renameat2(RENAME_NOREPLACE)` on Linux,
//!   `renamex_np(RENAME_EXCL)` on macOS, `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows).
//! - Windows `\\?\` / `\\?\UNC\` extended-length paths (`> 260` characters).
//! - Unreadable directory barriers (`ScanIssue::PermissionDenied { is_directory: true, .. }`).
//! - Filesystem-specific `file_id` (mount-scoped POSIX `ino`, Windows NTFS `FileId`, `None` on `FAT32`/`exFAT`).
//! - Symlink containment (`Skip` + `O_NOFOLLOW`, `Follow` root-contained + `(dev, ino)` cycle guard,
//!   `PreserveIfSupported` + `create_symlink`).

pub(crate) mod os;

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, Metadata};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use sumsync_model::{
    ContentHash, EndpointCapabilities, EndpointSnapshot, EntryKind, ExpectedEntryState, FileEntry,
    HashAlgorithm, RelPath, RootInfo, ScanIssue, SymlinkPolicy, VerifyPolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unicode_normalization::UnicodeNormalization;

use crate::endpoint::StorageEndpoint;
use crate::error::StorageError;
use crate::hash::ContentHasher;
use crate::temp::{is_matching_temp_file, job_prefix, temp_file_name};
use crate::types::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanResult, WriteReceipt,
};

pub use os::LockRetryConfig;

const STREAM_CHUNK_SIZE: usize = 64 * 1024;
static SYMLINK_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Local filesystem [`StorageEndpoint`] supporting Linux, Windows, and macOS.
#[derive(Debug, Clone)]
pub struct LocalEndpoint {
    id: String,
    canonical_root: PathBuf,
    platform: os::RootPlatformInfo,
    capabilities: EndpointCapabilities,
    job8: String,
    symlink_policy: SymlinkPolicy,
    lock_retry: LockRetryConfig,
}

impl LocalEndpoint {
    /// Opens a `LocalEndpoint` rooted at `root`, canonicalizing the sync root once on open
    /// and detecting host filesystem capabilities and volume identity.
    pub fn new(id: impl Into<String>, root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let root_ref = root.as_ref();
        let extended_input = os::to_extended_path(root_ref);
        let canonical = fs::canonicalize(&extended_input).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                StorageError::RootUnavailable(format!(
                    "root '{}' does not exist",
                    root_ref.display()
                ))
            } else {
                os::map_io_error(&err, root_ref.display())
            }
        })?;
        let canonical_root = os::to_extended_path(&canonical);
        let platform = os::detect_root_platform_info(&canonical_root)?;
        let capabilities = platform.capabilities.clone();

        Ok(Self {
            id: id.into(),
            canonical_root,
            platform,
            capabilities,
            job8: job_prefix("default0"),
            symlink_policy: SymlinkPolicy::Skip,
            lock_retry: LockRetryConfig::default(),
        })
    }

    /// Configures the job identifier used to derive the 8-character `<job8>` prefix for
    /// `.sumsync.tmp.<job8>.<op_id>` temp files.
    #[must_use]
    pub fn with_job_id(mut self, job_id: &str) -> Self {
        self.job8 = job_prefix(job_id);
        self
    }

    /// Configures the [`SymlinkPolicy`] applied during scanning and file access.
    #[must_use]
    pub const fn with_symlink_policy(mut self, policy: SymlinkPolicy) -> Self {
        self.symlink_policy = policy;
        self
    }

    /// Overrides the detected [`EndpointCapabilities`] (primarily for testing or explicit mounts).
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: EndpointCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Overrides the bounded Windows lock-retry policy (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`).
    #[must_use]
    pub const fn with_lock_retry_config(mut self, lock_retry: LockRetryConfig) -> Self {
        self.lock_retry = lock_retry;
        self
    }

    /// Overrides whether `file_id` values are emitted (useful for simulating `FAT32`/`exFAT` in tests).
    #[must_use]
    pub const fn with_volatile_file_ids(mut self, volatile: bool) -> Self {
        self.platform.emit_file_ids = !volatile;
        self
    }

    /// Returns the canonicalized sync root path (with `\\?\` prefix on Windows).
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    /// Returns the derived 8-character `<job8>` temp-file prefix.
    pub fn job8(&self) -> &str {
        &self.job8
    }

    /// Returns the configured [`SymlinkPolicy`].
    pub const fn symlink_policy(&self) -> SymlinkPolicy {
        self.symlink_policy
    }

    /// Returns the bounded retry configuration used for transient Windows sharing locks.
    pub const fn lock_retry_config(&self) -> LockRetryConfig {
        self.lock_retry
    }

    /// Converts an absolute path to the platform's extended-length form (`\\?\` / `\\?\UNC\` on Windows).
    pub fn to_extended_path(path: &Path) -> PathBuf {
        os::to_extended_path(path)
    }
}

// ============================================================================
// Pure / Blocking Helpers
// ============================================================================

fn ensure_root_available(canonical_root: &Path) -> Result<(), StorageError> {
    match fs::metadata(canonical_root) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(StorageError::RootUnavailable(format!(
            "root '{}' is no longer a directory",
            canonical_root.display()
        ))),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            Err(StorageError::RootUnavailable(format!(
                "root '{}' is missing or unmounted",
                canonical_root.display()
            )))
        }
        Err(err) => Err(os::map_io_error(&err, canonical_root.display())),
    }
}

fn join_rel_path(canonical_root: &Path, rel: &RelPath) -> Result<PathBuf, StorageError> {
    let mut path = canonical_root.to_path_buf();
    for seg in rel.segments() {
        os::validate_host_segment(seg)?;
        path.push(seg);
    }
    Ok(os::to_extended_path(&path))
}

fn temp_path_for(
    canonical_root: &Path,
    job8: &str,
    op_id: &str,
    rel: &RelPath,
) -> Result<PathBuf, StorageError> {
    os::validate_host_segment(op_id)?;
    let mut parent = canonical_root.to_path_buf();
    if let Some(rel_parent) = rel.parent() {
        for seg in rel_parent.segments() {
            os::validate_host_segment(seg)?;
            parent.push(seg);
        }
    }
    parent.push(temp_file_name(job8, op_id));
    Ok(os::to_extended_path(&parent))
}

/// Ensures no ancestor directory component of `rel` is a symlink/junction (used to prevent
/// intermediate symlink traversal escapes on mutation and non-`Follow` operations).
fn ensure_no_symlink_ancestors(canonical_root: &Path, rel: &RelPath) -> Result<(), StorageError> {
    let mut cur = canonical_root.to_path_buf();
    for anc_seg in rel.ancestors() {
        let seg = anc_seg.file_name();
        os::validate_host_segment(seg)?;
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if os::is_symlink_or_junction(&cur, &meta) {
                    return Err(StorageError::PermissionDenied(format!(
                        "refusing to traverse symlink/junction ancestor '{anc_seg}' for '{rel}'"
                    )));
                }
            }
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                break;
            }
            Err(err) => return Err(os::map_io_error(&err, rel)),
        }
    }
    Ok(())
}

/// Ensures the parent directory of `rel` exists, is a directory, and stays contained inside
/// `canonical_root` (never following symlinks outside root).
fn ensure_parent_dir_contained(
    canonical_root: &Path,
    rel: &RelPath,
) -> Result<PathBuf, StorageError> {
    ensure_no_symlink_ancestors(canonical_root, rel)?;
    let parent_path = match rel.parent() {
        Some(p) => join_rel_path(canonical_root, &p)?,
        None => canonical_root.to_path_buf(),
    };
    let meta = fs::symlink_metadata(&parent_path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            StorageError::Permanent(format!("parent directory does not exist for '{rel}'"))
        } else {
            os::map_io_error(&err, rel)
        }
    })?;
    if os::is_symlink_or_junction(&parent_path, &meta) {
        return Err(StorageError::PermissionDenied(format!(
            "refusing to mutate through symlink parent directory for '{rel}'"
        )));
    }
    if !meta.is_dir() {
        return Err(StorageError::Permanent(format!(
            "parent path for '{rel}' is not a directory"
        )));
    }
    Ok(parent_path)
}

fn read_symlink_target_string(path: &Path) -> Result<String, StorageError> {
    let target = fs::read_link(path).map_err(|err| os::map_io_error(&err, path.display()))?;
    target.to_str().map(ToOwned::to_owned).ok_or_else(|| {
        StorageError::Permanent(format!(
            "symlink target at '{}' is not valid UTF-8",
            path.display()
        ))
    })
}

fn build_file_entry(
    full_path: &Path,
    rel_path: RelPath,
    meta: &Metadata,
    follow_symlinks: bool,
    platform: &os::RootPlatformInfo,
) -> Result<FileEntry, StorageError> {
    let mtime_ms = os::metadata_mtime_ms(meta);
    let file_id = os::entry_file_id(full_path, meta, follow_symlinks, platform);

    if !follow_symlinks && os::is_symlink_or_junction(full_path, meta) {
        let target = read_symlink_target_string(full_path)?;
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::Symlink,
            size: target.len() as u64,
            mtime_ms,
            file_id,
            etag: None,
            ctag: None,
            hash: None,
            symlink_target: Some(target),
            unix_mode: os::entry_unix_mode(meta),
        });
    }

    if meta.is_dir() {
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::Directory,
            size: 0,
            mtime_ms,
            file_id,
            etag: None,
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        });
    }

    if meta.is_file() {
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::File,
            size: meta.len(),
            mtime_ms,
            file_id,
            etag: None,
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: os::entry_unix_mode(meta),
        });
    }

    Err(StorageError::Permanent(format!(
        "unsupported special filesystem entry at '{rel_path}'"
    )))
}

fn lstat_entry_sync(
    canonical_root: &Path,
    path: &RelPath,
    platform: &os::RootPlatformInfo,
) -> Result<Option<(PathBuf, Metadata, FileEntry)>, StorageError> {
    ensure_no_symlink_ancestors(canonical_root, path)?;
    let full = join_rel_path(canonical_root, path)?;
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        Err(err) => return Err(os::map_io_error(&err, path)),
    };
    let entry = build_file_entry(&full, path.clone(), &meta, false, platform)?;
    Ok(Some((full, meta, entry)))
}

/// Walks ancestor components of `path` under `SymlinkPolicy::Follow`, canonicalizing any
/// symlink/junction ancestor and enforcing strict containment inside `canonical_root` BEFORE
/// accessing deeper components (preventing outside-root existence oracles and dangling-link leaks).
///
/// Returns `Ok(None)` if an ancestor is missing or is a regular file (so `path` cannot exist),
/// or `Ok(Some((resolved_leaf_path, any_ancestor_symlink)))`.
fn resolve_follow_leaf_path(
    canonical_root: &Path,
    path: &RelPath,
) -> Result<Option<(PathBuf, bool)>, StorageError> {
    let mut cur = canonical_root.to_path_buf();
    let mut any_ancestor_symlink = false;

    for anc in path.ancestors() {
        let seg = anc.file_name();
        os::validate_host_segment(seg)?;
        cur.push(seg);
        let cur_ext = os::to_extended_path(&cur);
        match fs::symlink_metadata(&cur_ext) {
            Ok(m) => {
                if os::is_symlink_or_junction(&cur_ext, &m) {
                    any_ancestor_symlink = true;
                    match fs::canonicalize(&cur_ext) {
                        Ok(canonical_anc) => {
                            let canonical_anc = os::to_extended_path(&canonical_anc);
                            if !canonical_anc.starts_with(canonical_root) {
                                return Err(StorageError::PermissionDenied(format!(
                                    "symlink ancestor '{anc}' for '{path}' escapes canonical sync root"
                                )));
                            }
                            cur = canonical_anc;
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::NotFound | ErrorKind::NotADirectory
                            ) =>
                        {
                            return Ok(None);
                        }
                        Err(err) => return Err(os::map_io_error(&err, path)),
                    }
                } else if !m.is_dir() {
                    return Ok(None);
                }
            }
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(None);
            }
            Err(err) => return Err(os::map_io_error(&err, path)),
        }
    }

    let leaf_seg = path.file_name();
    os::validate_host_segment(leaf_seg)?;
    cur.push(leaf_seg);
    Ok(Some((os::to_extended_path(&cur), any_ancestor_symlink)))
}

fn stat_entry_sync(
    canonical_root: &Path,
    path: &RelPath,
    symlink_policy: SymlinkPolicy,
    platform: &os::RootPlatformInfo,
) -> Result<Option<FileEntry>, StorageError> {
    ensure_root_available(canonical_root)?;
    if symlink_policy != SymlinkPolicy::Follow {
        return lstat_entry_sync(canonical_root, path, platform).map(|opt| opt.map(|(_, _, e)| e));
    }

    // Under `SymlinkPolicy::Follow`, verify ancestor containment BEFORE touching the leaf.
    let Some((full, any_ancestor_symlink)) = resolve_follow_leaf_path(canonical_root, path)? else {
        return Ok(None);
    };
    let lmeta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        Err(err) => return Err(os::map_io_error(&err, path)),
    };

    let is_leaf_symlink = os::is_symlink_or_junction(&full, &lmeta);
    if !is_leaf_symlink && !any_ancestor_symlink {
        return build_file_entry(&full, path.clone(), &lmeta, false, platform).map(Some);
    }

    match fs::canonicalize(&full) {
        Ok(canonical_target) => {
            let canonical_target = os::to_extended_path(&canonical_target);
            if !canonical_target.starts_with(canonical_root) {
                return Err(StorageError::PermissionDenied(format!(
                    "symlink target for '{path}' escapes canonical sync root"
                )));
            }
            let tmeta =
                fs::metadata(&canonical_target).map_err(|err| os::map_io_error(&err, path))?;
            build_file_entry(&canonical_target, path.clone(), &tmeta, true, platform).map(Some)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if is_leaf_symlink {
                // Broken/dangling in-root symlink under `Follow`: report raw symlink so planner skips safely.
                build_file_entry(&full, path.clone(), &lmeta, false, platform).map(Some)
            } else {
                // Regular file vanished between `symlink_metadata` and `canonicalize`.
                Ok(None)
            }
        }
        Err(err) => Err(os::map_io_error(&err, path)),
    }
}

fn verify_expected_state(
    path: &RelPath,
    expected: &ExpectedEntryState,
    actual: Option<&FileEntry>,
) -> Result<(), StorageError> {
    if !expected.exists {
        if let Some(existing) = actual {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected entry to be absent, but {:?} exists",
                    existing.kind
                ),
            });
        }
        return Ok(());
    }

    let Some(actual) = actual else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected entry to exist, but it is absent".to_owned(),
        });
    };

    if let Some(expected_kind) = expected.kind {
        if actual.kind != expected_kind {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected kind {expected_kind:?}, found {:?}", actual.kind),
            });
        }
    }

    // Spec (§4): for EntryKind::Directory, size and mtime_ms MUST NOT be compared
    // because creating/deleting children mutates parent directory timestamps.
    if actual.kind != EntryKind::Directory {
        if let Some(expected_size) = expected.size {
            if actual.size != expected_size {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!("expected size {expected_size}, found {}", actual.size),
                });
            }
        }
        if let Some(expected_mtime) = expected.mtime_ms {
            if actual.mtime_ms != expected_mtime {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected mtime_ms {expected_mtime}, found {}",
                        actual.mtime_ms
                    ),
                });
            }
        }
    }

    if let Some(ref expected_fid) = expected.file_id {
        if actual.file_id.as_deref() != Some(expected_fid.as_str()) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected file_id '{expected_fid}', found {:?}",
                    actual.file_id
                ),
            });
        }
    }

    if let Some(ref expected_etag) = expected.etag {
        if actual.etag.as_deref() != Some(expected_etag.as_str()) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected etag '{expected_etag}', found {:?}", actual.etag),
            });
        }
    }

    if let Some(ref expected_ctag) = expected.ctag {
        if actual.ctag.as_deref() != Some(expected_ctag.as_str()) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected ctag '{expected_ctag}', found {:?}", actual.ctag),
            });
        }
    }

    Ok(())
}

fn hash_file_sync(
    mut file: fs::File,
    alg: HashAlgorithm,
    path: &RelPath,
) -> Result<ContentHash, StorageError> {
    let mut hasher = ContentHasher::new(alg);
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| os::map_io_error(&err, path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

#[allow(clippy::too_many_lines)]
fn scan_dir_recursive(
    canonical_root: &Path,
    dir_path: &Path,
    parent_rel: Option<&RelPath>,
    symlink_policy: SymlinkPolicy,
    platform: &os::RootPlatformInfo,
    active_dirs: &mut HashSet<os::DirIdentity>,
    snapshot: &mut EndpointSnapshot,
) -> Result<(), StorageError> {
    let read_dir = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            if let Some(rel) = parent_rel {
                snapshot.issues.push(ScanIssue::PermissionDenied {
                    path: rel.clone(),
                    is_directory: true,
                    message: err.to_string(),
                });
                return Ok(());
            }
            return Err(StorageError::PermissionDenied(format!(
                "root '{}' is unreadable: {err}",
                canonical_root.display()
            )));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if parent_rel.is_none() {
                return Err(StorageError::RootUnavailable(format!(
                    "root '{}' vanished during scan",
                    canonical_root.display()
                )));
            }
            return Ok(());
        }
        Err(err) => {
            return Err(os::map_io_error(&err, dir_path.display()));
        }
    };

    // Collect raw entries (retaining `DirEntry::file_type()` for fail-closed I10 barriers)
    // and group by NFC-normalized basename for collision detection and deterministic order.
    let mut raw_entries: Vec<(std::ffi::OsString, PathBuf, Option<fs::FileType>)> = Vec::new();
    for item in read_dir {
        match item {
            Ok(entry) => {
                raw_entries.push((entry.file_name(), entry.path(), entry.file_type().ok()));
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                if let Some(rel) = parent_rel {
                    snapshot.issues.push(ScanIssue::PermissionDenied {
                        path: rel.clone(),
                        is_directory: true,
                        message: err.to_string(),
                    });
                    return Ok(());
                }
                return Err(StorageError::PermissionDenied(format!(
                    "error reading root '{}': {err}",
                    canonical_root.display()
                )));
            }
            Err(err) => {
                return Err(os::map_io_error(&err, dir_path.display()));
            }
        }
    }
    raw_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut groups: BTreeMap<String, Vec<(String, PathBuf, Option<fs::FileType>)>> =
        BTreeMap::new();
    for (os_name, full_path, file_type) in raw_entries {
        let Some(raw_str) = os_name.to_str() else {
            let lossy = os_name.to_string_lossy();
            let raw_path = match parent_rel {
                Some(p) => format!("{p}/{lossy}"),
                None => lossy.into_owned(),
            };
            snapshot.issues.push(ScanIssue::InvalidLocalPath {
                raw_path,
                reason: "non-UTF-8 filename".to_owned(),
            });
            continue;
        };
        let nfc_name: String = raw_str.nfc().collect();
        groups
            .entry(nfc_name)
            .or_default()
            .push((raw_str.to_owned(), full_path, file_type));
    }

    for (nfc_name, siblings) in groups {
        let Ok(seg_rel) = RelPath::from_segments([nfc_name.as_str()]) else {
            for (raw_name, _, _) in siblings {
                let raw_path = match parent_rel {
                    Some(p) => format!("{p}/{raw_name}"),
                    None => raw_name,
                };
                snapshot.issues.push(ScanIssue::InvalidLocalPath {
                    raw_path,
                    reason: "segment could not be converted to RelPath".to_owned(),
                });
            }
            continue;
        };

        let child_rel = match parent_rel {
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel,
        };

        if siblings.len() > 1 {
            let raw_names = siblings.into_iter().map(|(r, _, _)| r).collect();
            snapshot.issues.push(ScanIssue::NormalizationCollision {
                normalized_path: child_rel,
                raw_names,
            });
            continue;
        }

        let (_, child_path, dir_entry_ft) = &siblings[0];
        let child_path = os::to_extended_path(child_path);

        let lmeta = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                // Fail closed with a subtree-protecting directory barrier (I10) unless `file_type()`
                // affirmatively confirms a regular file or non-followed symlink (e.g., POSIX `0o400`
                // parent dirs fail `lstat` on child dirs with `EACCES`).
                let is_directory = match dir_entry_ft {
                    Some(ft) if ft.is_file() => false,
                    Some(ft) if ft.is_symlink() && symlink_policy != SymlinkPolicy::Follow => false,
                    _ => true,
                };
                snapshot.issues.push(ScanIssue::PermissionDenied {
                    path: child_rel,
                    is_directory,
                    message: err.to_string(),
                });
                continue;
            }
            Err(err) => return Err(os::map_io_error(&err, &child_rel)),
        };

        let is_sym = os::is_symlink_or_junction(&child_path, &lmeta);
        if is_sym {
            match symlink_policy {
                SymlinkPolicy::Skip | SymlinkPolicy::PreserveIfSupported => {
                    record_raw_symlink_or_issue(&child_path, child_rel, &lmeta, platform, snapshot);
                }
                SymlinkPolicy::Follow => {
                    match fs::canonicalize(&child_path) {
                        Ok(canonical_target) => {
                            let canonical_target = os::to_extended_path(&canonical_target);
                            if !canonical_target.starts_with(canonical_root) {
                                // Containment guard: symlink escapes canonical sync root.
                                // Never dereference or descend; emit raw Symlink for safe skip.
                                record_raw_symlink_or_issue(
                                    &child_path,
                                    child_rel,
                                    &lmeta,
                                    platform,
                                    snapshot,
                                );
                                continue;
                            }
                            let tmeta = match fs::metadata(&canonical_target) {
                                Ok(m) => m,
                                Err(err) if err.kind() == ErrorKind::NotFound => {
                                    record_raw_symlink_or_issue(
                                        &child_path,
                                        child_rel,
                                        &lmeta,
                                        platform,
                                        snapshot,
                                    );
                                    continue;
                                }
                                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                    // Under `Follow`, an inaccessible symlink target may be a
                                    // previously-synced directory; emit a subtree barrier (I10).
                                    snapshot.issues.push(ScanIssue::PermissionDenied {
                                        path: child_rel,
                                        is_directory: true,
                                        message: err.to_string(),
                                    });
                                    continue;
                                }
                                Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                            };

                            if tmeta.is_dir() {
                                let dir_id =
                                    os::dir_identity(&canonical_target, &tmeta, &canonical_target);
                                if active_dirs.contains(&dir_id) {
                                    // Cycle guard: ancestor `(dev, ino)` already active.
                                    // Emit raw Symlink and stop recursion.
                                    record_raw_symlink_or_issue(
                                        &child_path,
                                        child_rel,
                                        &lmeta,
                                        platform,
                                        snapshot,
                                    );
                                    continue;
                                }
                                let entry = build_file_entry(
                                    &canonical_target,
                                    child_rel.clone(),
                                    &tmeta,
                                    true,
                                    platform,
                                )?;
                                snapshot.entries.insert(child_rel.clone(), entry);
                                active_dirs.insert(dir_id.clone());
                                scan_dir_recursive(
                                    canonical_root,
                                    &canonical_target,
                                    Some(&child_rel),
                                    symlink_policy,
                                    platform,
                                    active_dirs,
                                    snapshot,
                                )?;
                                active_dirs.remove(&dir_id);
                            } else if tmeta.is_file() {
                                let entry = build_file_entry(
                                    &canonical_target,
                                    child_rel.clone(),
                                    &tmeta,
                                    true,
                                    platform,
                                )?;
                                snapshot.entries.insert(child_rel, entry);
                            } else {
                                snapshot.issues.push(ScanIssue::InvalidLocalPath {
                                    raw_path: child_rel.as_str().to_owned(),
                                    reason: "symlink target is an unsupported special entry"
                                        .to_owned(),
                                });
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            // Under `Follow`, an inaccessible symlink target may be a
                            // previously-synced directory; emit a subtree barrier (I10).
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: child_rel,
                                is_directory: true,
                                message: err.to_string(),
                            });
                        }
                        Err(_) => {
                            // Broken/dangling symlink or ELOOP: emit raw Symlink for safe skip.
                            record_raw_symlink_or_issue(
                                &child_path,
                                child_rel,
                                &lmeta,
                                platform,
                                snapshot,
                            );
                        }
                    }
                }
            }
            continue;
        }

        if lmeta.is_dir() {
            let entry = build_file_entry(&child_path, child_rel.clone(), &lmeta, false, platform)?;
            snapshot.entries.insert(child_rel.clone(), entry);

            let dir_id = os::dir_identity(&child_path, &lmeta, &child_path);
            if active_dirs.insert(dir_id.clone()) {
                scan_dir_recursive(
                    canonical_root,
                    &child_path,
                    Some(&child_rel),
                    symlink_policy,
                    platform,
                    active_dirs,
                    snapshot,
                )?;
                active_dirs.remove(&dir_id);
            }
        } else if lmeta.is_file() {
            let entry = build_file_entry(&child_path, child_rel.clone(), &lmeta, false, platform)?;
            snapshot.entries.insert(child_rel, entry);
        } else {
            snapshot.issues.push(ScanIssue::InvalidLocalPath {
                raw_path: child_rel.as_str().to_owned(),
                reason: "unsupported special filesystem entry".to_owned(),
            });
        }
    }

    Ok(())
}

fn record_raw_symlink_or_issue(
    child_path: &Path,
    child_rel: RelPath,
    lmeta: &Metadata,
    platform: &os::RootPlatformInfo,
    snapshot: &mut EndpointSnapshot,
) {
    match build_file_entry(child_path, child_rel.clone(), lmeta, false, platform) {
        Ok(entry) => {
            snapshot.entries.insert(child_rel, entry);
        }
        Err(StorageError::PermissionDenied(message)) => {
            snapshot.issues.push(ScanIssue::PermissionDenied {
                path: child_rel,
                is_directory: false,
                message,
            });
        }
        Err(err) => {
            // If the symlink vanished concurrently between `symlink_metadata` and `read_link`,
            // skip it cleanly rather than emitting a blocking `InvalidLocalPath`.
            if fs::symlink_metadata(child_path).is_err_and(|e| e.kind() == ErrorKind::NotFound) {
                return;
            }
            snapshot.issues.push(ScanIssue::InvalidLocalPath {
                raw_path: child_rel.as_str().to_owned(),
                reason: err.to_string(),
            });
        }
    }
}

fn cleanup_temps_recursive(
    dir_path: &Path,
    job8: &str,
    op_id_filter: Option<&str>,
    removed: &mut usize,
) -> Result<(), StorageError> {
    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::PermissionDenied | ErrorKind::NotFound
            ) =>
        {
            return Ok(());
        }
        Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
    };

    let mut removed_in_this_dir = false;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = os::to_extended_path(&entry.path());
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let is_sym = os::is_symlink_or_junction(&path, &meta);
        if !is_sym && meta.is_dir() {
            cleanup_temps_recursive(&path, job8, op_id_filter, removed)?;
            continue;
        }
        if !is_sym && !meta.is_file() {
            continue;
        }
        let os_name = entry.file_name();
        let Some(name_str) = os_name.to_str() else {
            continue;
        };
        // Strictly removes ONLY `.sumsync.tmp.<job8>.*` (regular files OR stranded temp symlinks),
        // NEVER `.sumsync.swap.*`, `.sumsync.case.*`, or non-temp symlinks, and NEVER recurses into symlinks.
        if is_matching_temp_file(name_str, job8, op_id_filter) {
            match os::remove_temp_entry(&path, &meta, is_sym) {
                Ok(()) => {
                    *removed += 1;
                    removed_in_this_dir = true;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(os::map_io_error(&err, path.display())),
            }
        }
    }

    if removed_in_this_dir {
        let _ = os::sync_dir(dir_path);
    }

    Ok(())
}

async fn run_blocking<T, F>(f: F) -> Result<T, StorageError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StorageError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| StorageError::Transient(format!("blocking filesystem task failed: {err}")))?
}

// ============================================================================
// StorageEndpoint Implementation
// ============================================================================

#[async_trait]
impl StorageEndpoint for LocalEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.capabilities.clone()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let canonical_root = self.canonical_root.clone();
        run_blocking(move || {
            let info = os::detect_root_platform_info(&canonical_root)?;
            Ok(RootInfo {
                fingerprint: info.root_fingerprint,
                root_id: None,
            })
        })
        .await
    }

    async fn scan(&self, _cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let symlink_policy = self.symlink_policy;
        let platform = self.platform.clone();

        let snapshot = run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let root_meta = fs::metadata(&canonical_root)
                .map_err(|err| os::map_io_error(&err, canonical_root.display()))?;
            let root_id = os::dir_identity(&canonical_root, &root_meta, &canonical_root);

            let mut active_dirs = HashSet::new();
            active_dirs.insert(root_id);

            let mut snapshot = EndpointSnapshot::default();
            scan_dir_recursive(
                &canonical_root,
                &canonical_root,
                None,
                symlink_policy,
                &platform,
                &mut active_dirs,
                &mut snapshot,
            )?;
            Ok(snapshot)
        })
        .await?;

        Ok(ScanResult::Full {
            snapshot,
            new_cursor: None,
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let path = path.clone();
        let symlink_policy = self.symlink_policy;
        let platform = self.platform.clone();

        run_blocking(move || stat_entry_sync(&canonical_root, &path, symlink_policy, &platform))
            .await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let path = path.clone();
        let follow = self.symlink_policy == SymlinkPolicy::Follow;

        let std_file = run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let full = if follow {
                let Some((resolved, _)) = resolve_follow_leaf_path(&canonical_root, &path)? else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                resolved
            } else {
                ensure_no_symlink_ancestors(&canonical_root, &path)?;
                join_rel_path(&canonical_root, &path)?
            };
            let mut file = os::open_regular_file_readonly(&full, follow, &canonical_root)?;
            let len = file
                .metadata()
                .map_err(|err| os::map_io_error(&err, &path))?
                .len();
            if offset > len {
                return Err(StorageError::Permanent(format!(
                    "read offset {offset} exceeds file length {len} for '{path}'"
                )));
            }
            if offset > 0 {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|err| os::map_io_error(&err, &path))?;
            }
            Ok(file)
        })
        .await?;

        let tokio_file = tokio::fs::File::from_std(std_file);
        Ok(Box::pin(tokio_file))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        mut stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let platform = self.platform.clone();
        let job8 = self.job8.clone();
        let op_id_owned = op_id.to_owned();
        let path_owned = path.clone();
        let expected_cloned = expected_target.cloned();
        let preferred_hash = self.capabilities.preferred_hash;
        let lock_retry = self.lock_retry;

        // Phase 1: Pre-op validation, `ExpectedEntryState` check, and exclusive temp creation
        // (`O_CREAT | O_EXCL | O_NOFOLLOW` on POSIX).
        let (temp_path, target_path, std_temp_file) = {
            let root_c = canonical_root.clone();
            let path_c = path_owned.clone();
            let platform_c = platform.clone();
            let job8_c = job8.clone();
            let op_id_c = op_id_owned.clone();
            let expected_c = expected_cloned.clone();

            run_blocking(move || {
                ensure_root_available(&root_c)?;
                let _parent = ensure_parent_dir_contained(&root_c, &path_c)?;
                let target_path = join_rel_path(&root_c, &path_c)?;
                let temp_path = temp_path_for(&root_c, &job8_c, &op_id_c, &path_c)?;

                let existing = lstat_entry_sync(&root_c, &path_c, &platform_c)?;
                let existing_entry = existing.as_ref().map(|(_, _, e)| e);

                if let Some(entry) = existing_entry {
                    if entry.kind == EntryKind::Directory {
                        return Err(StorageError::PreconditionFailed {
                            path: path_c.clone(),
                            reason: "cannot overwrite a directory with a file".to_owned(),
                        });
                    }
                }
                if let Some(ref exp) = expected_c {
                    verify_expected_state(&path_c, exp, existing_entry)?;
                }

                let file = os::open_temp_file_exclusive(&temp_path).map_err(|err| {
                    if err.kind() == ErrorKind::AlreadyExists {
                        StorageError::PreconditionFailed {
                            path: path_c.clone(),
                            reason: format!(
                                "temp file '{}' already exists (O_EXCL)",
                                temp_path.display()
                            ),
                        }
                    } else {
                        os::map_io_error(&err, &path_c)
                    }
                })?;

                Ok((temp_path, target_path, file))
            })
            .await?
        };

        let cleanup_temp = |tp: PathBuf| async move {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(&tp);
            })
            .await;
        };

        // Phase 2: Stream source bytes in bounded 64 KiB chunks into the temp file + streaming hash.
        let streaming_alg = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash => preferred_hash,
            VerifyPolicy::VerifyReadBack => Some(preferred_hash.unwrap_or(HashAlgorithm::Blake3)),
        };
        let mut streaming_hasher = streaming_alg.map(ContentHasher::new);
        let mut tokio_file = tokio::fs::File::from_std(std_temp_file);
        let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
        let mut bytes_written: u64 = 0;

        let stream_result: Result<(), StorageError> = async {
            loop {
                let n = stream.read(&mut chunk).await.map_err(|err| {
                    StorageError::Transient(format!(
                        "failed reading source stream for '{path_owned}': {err}"
                    ))
                })?;
                if n == 0 {
                    break;
                }
                let next_total = bytes_written.saturating_add(n as u64);
                if next_total > total_size {
                    return Err(StorageError::VerificationMismatch {
                        path: path_owned.clone(),
                        expected: format!("{total_size} bytes"),
                        actual: format!("at least {next_total} bytes"),
                    });
                }
                let slice = &chunk[..n];
                tokio_file
                    .write_all(slice)
                    .await
                    .map_err(|err| os::map_io_error(&err, &path_owned))?;
                bytes_written = next_total;
                if let Some(ref mut hasher) = streaming_hasher {
                    hasher.update(slice);
                }
            }
            // Durability Step 1: flush()
            tokio_file
                .flush()
                .await
                .map_err(|err| os::map_io_error(&err, &path_owned))?;
            Ok(())
        }
        .await;

        if let Err(err) = stream_result {
            drop(tokio_file);
            cleanup_temp(temp_path).await;
            return Err(err);
        }

        if bytes_written != total_size {
            drop(tokio_file);
            cleanup_temp(temp_path).await;
            return Err(StorageError::VerificationMismatch {
                path: path_owned,
                expected: format!("{total_size} bytes"),
                actual: format!("{bytes_written} bytes"),
            });
        }

        // Phase 3: Durability Steps 2-4 on the open handle:
        // `sync_all()` -> `set_mtime()` -> `sync_all()` again -> close handle.
        let std_file = tokio_file.into_std().await;
        let path_for_sync = path_owned.clone();
        let sync_result = run_blocking(move || {
            std_file
                .sync_all()
                .map_err(|err| os::map_io_error(&err, &path_for_sync))?;
            os::set_file_handle_mtime(&std_file, mtime_ms)
                .map_err(|err| os::map_io_error(&err, &path_for_sync))?;
            std_file
                .sync_all()
                .map_err(|err| os::map_io_error(&err, &path_for_sync))?;
            drop(std_file);
            Ok(())
        })
        .await;

        if let Err(err) = sync_result {
            cleanup_temp(temp_path).await;
            return Err(err);
        }

        // Phase 4: Invoke `before_commit` strictly AFTER temp durability and BEFORE atomic rename.
        let source_hash = match before_commit.run().await {
            Ok(hash) => hash,
            Err(err) => {
                cleanup_temp(temp_path).await;
                return Err(err);
            }
        };

        // Phase 5: Content verification according to `VerifyPolicy`.
        let verified_hash: Option<ContentHash> = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash => {
                if let Some(expected_hash) = source_hash {
                    let computed = match streaming_hasher {
                        Some(h) if preferred_hash == Some(expected_hash.alg) => h.finalize(),
                        _ => {
                            let tp = temp_path.clone();
                            let root_c = canonical_root.clone();
                            let path_c = path_owned.clone();
                            let alg = expected_hash.alg;
                            match run_blocking(move || {
                                let f = os::open_regular_file_readonly(&tp, false, &root_c)?;
                                hash_file_sync(f, alg, &path_c)
                            })
                            .await
                            {
                                Ok(h) => h,
                                Err(err) => {
                                    cleanup_temp(temp_path).await;
                                    return Err(err);
                                }
                            }
                        }
                    };
                    if computed != expected_hash {
                        cleanup_temp(temp_path).await;
                        return Err(StorageError::VerificationMismatch {
                            path: path_owned,
                            expected: expected_hash.value,
                            actual: computed.value,
                        });
                    }
                    Some(computed)
                } else {
                    streaming_hasher.map(ContentHasher::finalize)
                }
            }
            VerifyPolicy::VerifyReadBack => {
                let alg = source_hash
                    .as_ref()
                    .map(|h| h.alg)
                    .or(preferred_hash)
                    .unwrap_or(HashAlgorithm::Blake3);
                // Always verify disk read-back against `source_hash` if provided, or against the
                // exact streaming digest of written bytes when `before_commit` returned `Ok(None)`.
                let expected_hash = source_hash.or_else(|| {
                    streaming_hasher
                        .map(ContentHasher::finalize)
                        .filter(|h| h.alg == alg)
                });
                let tp = temp_path.clone();
                let root_c = canonical_root.clone();
                let path_c = path_owned.clone();
                let computed = match run_blocking(move || {
                    let f = os::open_regular_file_readonly(&tp, false, &root_c)?;
                    hash_file_sync(f, alg, &path_c)
                })
                .await
                {
                    Ok(h) => h,
                    Err(err) => {
                        cleanup_temp(temp_path).await;
                        return Err(err);
                    }
                };
                if let Some(expected_hash) = expected_hash {
                    if computed != expected_hash {
                        cleanup_temp(temp_path).await;
                        return Err(StorageError::VerificationMismatch {
                            path: path_owned,
                            expected: expected_hash.value,
                            actual: computed.value,
                        });
                    }
                }
                Some(computed)
            }
        };

        // Phase 6: Final precondition check + atomic rename (+ POSIX parent dir `fsync` /
        // Windows `MoveFileExW` with bounded sharing-violation retry).
        let verified_for_entry = verified_hash.clone();
        let entry = run_blocking(move || {
            let commit_res: Result<FileEntry, StorageError> = (|| {
                ensure_root_available(&canonical_root)?;
                let _parent = ensure_parent_dir_contained(&canonical_root, &path_owned)?;

                let existing = lstat_entry_sync(&canonical_root, &path_owned, &platform)?;
                let existing_entry = existing.as_ref().map(|(_, _, e)| e);
                if let Some(e) = existing_entry {
                    if e.kind == EntryKind::Directory {
                        return Err(StorageError::PreconditionFailed {
                            path: path_owned.clone(),
                            reason: "target became a directory before commit".to_owned(),
                        });
                    }
                }
                if let Some(ref exp) = expected_cloned {
                    verify_expected_state(&path_owned, exp, existing_entry)?;
                }

                let no_clobber = expected_cloned.as_ref().is_some_and(|e| !e.exists);
                if no_clobber {
                    os::rename_noreplace(&temp_path, &target_path, &path_owned, lock_retry)?;
                } else {
                    os::atomic_rename_replace(&temp_path, &target_path, &path_owned, lock_retry)?;
                }

                let mut committed = lstat_entry_sync(&canonical_root, &path_owned, &platform)?
                    .map(|(_, _, e)| e)
                    .ok_or_else(|| {
                        StorageError::Transient(format!(
                            "committed file '{path_owned}' vanished immediately after rename"
                        ))
                    })?;
                committed.hash = verified_for_entry;
                Ok(committed)
            })();

            if commit_res.is_err() {
                let _ = fs::remove_file(&temp_path);
            }
            commit_res
        })
        .await?;

        Ok(WriteReceipt {
            entry,
            bytes_written,
            verified_hash,
        })
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        let canonical_root = self.canonical_root.clone();
        let path = path.clone();

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let mut cur = canonical_root.clone();
            for seg in path.segments() {
                os::validate_host_segment(seg)?;
                cur.push(seg);
                let cur_ext = os::to_extended_path(&cur);
                match fs::symlink_metadata(&cur_ext) {
                    Ok(meta) => {
                        if os::is_symlink_or_junction(&cur_ext, &meta) {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink/junction while creating '{path}'"
                            )));
                        }
                        if !meta.is_dir() {
                            return Err(StorageError::PreconditionFailed {
                                path: path.clone(),
                                reason: format!(
                                    "non-directory entry exists at segment '{seg}' of '{path}'"
                                ),
                            });
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        match fs::create_dir(&cur_ext) {
                            Ok(()) => {
                                os::sync_parent_dir(&cur_ext)
                                    .map_err(|e| os::map_io_error(&e, &path))?;
                            }
                            Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                                let meta = fs::symlink_metadata(&cur_ext)
                                    .map_err(|e| os::map_io_error(&e, &path))?;
                                if os::is_symlink_or_junction(&cur_ext, &meta) || !meta.is_dir() {
                                    return Err(StorageError::PreconditionFailed {
                                        path: path.clone(),
                                        reason: format!(
                                            "non-directory entry appeared at segment '{seg}' of '{path}'"
                                        ),
                                    });
                                }
                            }
                            Err(create_err) => return Err(os::map_io_error(&create_err, &path)),
                        }
                    }
                    Err(err) => return Err(os::map_io_error(&err, &path)),
                }
            }
            Ok(())
        })
        .await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        if !self.capabilities.supports_symlinks {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "create_symlink".to_owned(),
            });
        }

        let canonical_root = self.canonical_root.clone();
        let platform = self.platform.clone();
        let job8 = self.job8.clone();
        let path = path.clone();
        let target = target.to_owned();
        let expected_target = expected_target.clone();
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let parent_dir = ensure_parent_dir_contained(&canonical_root, &path)?;
            let full_path = join_rel_path(&canonical_root, &path)?;

            let existing = lstat_entry_sync(&canonical_root, &path, &platform)?;
            let existing_entry = existing.as_ref().map(|(_, _, e)| e);
            if let Some(entry) = existing_entry {
                if entry.kind == EntryKind::Directory {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: "cannot replace a directory with a symlink".to_owned(),
                    });
                }
            }
            verify_expected_state(&path, &expected_target, existing_entry)?;

            if expected_target.exists {
                // Atomic symlink replacement via job-scoped temp symlink + atomic rename.
                let seq = SYMLINK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp_name = temp_file_name(&job8, &format!("sym_{}_{seq}", std::process::id()));
                let tmp_path = os::to_extended_path(&parent_dir.join(tmp_name));

                os::create_platform_symlink(&tmp_path, &target)
                    .map_err(|err| os::map_io_error(&err, &path))?;

                if let Err(rename_err) =
                    os::atomic_rename_replace(&tmp_path, &full_path, &path, lock_retry)
                {
                    let _ = fs::remove_file(&tmp_path).or_else(|_| fs::remove_dir(&tmp_path));

                    // On Windows, replacing a directory symlink with a file symlink (or vice versa)
                    // via MoveFileExW can fail with PermissionDenied; fall back to remove + create
                    // only after precondition verification succeeded above.
                    #[cfg(windows)]
                    if matches!(rename_err, StorageError::PermissionDenied(_)) {
                        if let Some((ref old_path, ref old_meta, _)) = existing {
                            os::remove_entry_non_dir(old_path, old_meta, &path, lock_retry)?;
                            os::create_platform_symlink(&full_path, &target)
                                .map_err(|err| os::map_io_error(&err, &path))?;
                        } else {
                            return Err(rename_err);
                        }
                    } else {
                        return Err(rename_err);
                    }

                    #[cfg(not(windows))]
                    return Err(rename_err);
                }
            } else {
                os::create_platform_symlink(&full_path, &target).map_err(|err| {
                    if err.kind() == ErrorKind::AlreadyExists {
                        StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: "target already exists while creating symlink".to_owned(),
                        }
                    } else {
                        os::map_io_error(&err, &path)
                    }
                })?;
            }

            lstat_entry_sync(&canonical_root, &path, &platform)?
                .map(|(_, _, e)| e)
                .ok_or_else(|| {
                    StorageError::Transient(format!(
                        "symlink '{path}' vanished immediately after creation"
                    ))
                })
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        if !self.capabilities.supports_server_side_move {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "move_entry_if_unchanged".to_owned(),
            });
        }

        let is_case_only = self.capabilities.is_case_only_rename(from, to);
        if is_case_only && !self.capabilities.supports_case_only_rename {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "case_only_rename".to_owned(),
            });
        }

        let canonical_root = self.canonical_root.clone();
        let platform = self.platform.clone();
        let capabilities = self.capabilities.clone();
        let id = self.id.clone();
        let from = from.clone();
        let to = to.clone();
        let expected_source = expected_source.clone();
        let expected_target = expected_target.clone();
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let _from_parent = ensure_parent_dir_contained(&canonical_root, &from)?;
            let _to_parent = ensure_parent_dir_contained(&canonical_root, &to)?;

            let src_info = lstat_entry_sync(&canonical_root, &from, &platform)?;
            let src_entry = src_info.as_ref().map(|(_, _, e)| e);
            verify_expected_state(&from, &expected_source, src_entry)?;

            let Some((from_path, _, src_entry)) = src_info else {
                return Err(StorageError::PreconditionFailed {
                    path: from.clone(),
                    reason: "move source does not exist".to_owned(),
                });
            };

            if src_entry.kind == EntryKind::Directory {
                if !capabilities.supports_dir_move {
                    return Err(StorageError::Unsupported {
                        endpoint: id,
                        op: "move_directory".to_owned(),
                    });
                }
                if to.is_descendant_of(&from) {
                    return Err(StorageError::Permanent(format!(
                        "cannot move directory '{from}' into its own descendant '{to}'"
                    )));
                }
            }

            let to_path = join_rel_path(&canonical_root, &to)?;
            let dst_info = lstat_entry_sync(&canonical_root, &to, &platform)?;
            let dst_entry = dst_info.as_ref().map(|(_, _, e)| e);
            verify_expected_state(&to, &expected_target, dst_entry)?;

            if from == to {
                return Ok(src_entry);
            }

            if let Some(existing_dst) = dst_entry {
                if existing_dst.kind == EntryKind::Directory {
                    return Err(StorageError::PreconditionFailed {
                        path: to.clone(),
                        reason: "cannot overwrite an existing directory via move".to_owned(),
                    });
                }
                if src_entry.kind == EntryKind::Directory {
                    return Err(StorageError::PreconditionFailed {
                        path: to.clone(),
                        reason: "cannot replace a non-directory entry with a directory via move"
                            .to_owned(),
                    });
                }
            }

            if expected_target.exists {
                os::atomic_rename_replace(&from_path, &to_path, &to, lock_retry)?;
            } else {
                os::rename_noreplace(&from_path, &to_path, &to, lock_retry)?;
            }

            lstat_entry_sync(&canonical_root, &to, &platform)?
                .map(|(_, _, e)| e)
                .ok_or_else(|| {
                    StorageError::Transient(format!(
                        "moved entry '{to}' vanished immediately after rename"
                    ))
                })
        })
        .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let canonical_root = self.canonical_root.clone();
        let platform = self.platform.clone();
        let path = path.clone();
        let expected = expected.clone();
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let actual = lstat_entry_sync(&canonical_root, &path, &platform)?;
            let actual_entry = actual.as_ref().map(|(_, _, e)| e);
            verify_expected_state(&path, &expected, actual_entry)?;

            let Some((full_path, meta, entry)) = actual else {
                // `expected.exists == false` and entry is already absent: idempotent success.
                return Ok(());
            };

            if entry.kind == EntryKind::Directory {
                os::remove_empty_dir(&full_path, &path, lock_retry)
            } else {
                os::remove_entry_non_dir(&full_path, &meta, &path, lock_retry)
            }
        })
        .await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let job8 = self.job8.clone();
        let filter = op_id_filter.map(ToOwned::to_owned);

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let mut removed = 0usize;
            cleanup_temps_recursive(&canonical_root, &job8, filter.as_deref(), &mut removed)?;
            Ok(removed)
        })
        .await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        if !self.capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_hash({alg:?})"),
            });
        }

        let canonical_root = self.canonical_root.clone();
        let path = path.clone();
        let follow = self.symlink_policy == SymlinkPolicy::Follow;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let full = if follow {
                let Some((resolved, _)) = resolve_follow_leaf_path(&canonical_root, &path)? else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                resolved
            } else {
                ensure_no_symlink_ancestors(&canonical_root, &path)?;
                join_rel_path(&canonical_root, &path)?
            };
            let file = os::open_regular_file_readonly(&full, follow, &canonical_root)?;
            hash_file_sync(file, alg, &path)
        })
        .await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        if !self.capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_temp_hash({alg:?})"),
            });
        }

        let canonical_root = self.canonical_root.clone();
        let job8 = self.job8.clone();
        let op_id = op_id.to_owned();
        let path = path.clone();

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            ensure_no_symlink_ancestors(&canonical_root, &path)?;
            let temp_path = temp_path_for(&canonical_root, &job8, &op_id, &path)?;
            let file = os::open_regular_file_readonly(&temp_path, false, &canonical_root)?;
            hash_file_sync(file, alg, &path)
        })
        .await
    }
}

/// Convenience helper for configuring custom retry policies in callers and tests.
impl LockRetryConfig {
    /// Creates a custom bounded retry policy.
    #[must_use]
    pub const fn new(max_attempts: usize, base_delay: Duration, max_delay: Duration) -> Self {
        Self {
            max_attempts,
            base_delay,
            max_delay,
        }
    }
}
