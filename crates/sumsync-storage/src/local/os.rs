//! OS-specific filesystem primitives for [`crate::LocalEndpoint`].
//!
//! This module isolates all platform FFI calls (`renameat2` / `renamex_np` / `statfs` on POSIX;
//! `MoveFileExW` / `CreateFileW` / `GetFileInformationByHandleEx` / `GetVolumeInformationW` on
//! Windows) behind small, safe Rust wrappers.

#![allow(unsafe_code)]

use std::fs::{File, Metadata};
use std::io::{self, ErrorKind};
#[cfg(windows)]
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sumsync_model::EndpointCapabilities;

use crate::error::StorageError;

/// Bounded retry backoff configuration for transient Windows sharing/AV-scanner locks
/// (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRetryConfig {
    /// Maximum total attempts (including the initial try). Always clamped to `>= 1`.
    pub max_attempts: usize,
    /// Initial sleep delay before the first retry.
    pub base_delay: Duration,
    /// Upper bound on exponential backoff delay between attempts.
    pub max_delay: Duration,
}

impl Default for LockRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            base_delay: Duration::from_millis(15),
            max_delay: Duration::from_millis(250),
        }
    }
}

/// Platform-detected root characteristics computed when opening a [`crate::LocalEndpoint`].
#[derive(Debug, Clone)]
pub struct RootPlatformInfo {
    pub capabilities: EndpointCapabilities,
    pub emit_file_ids: bool,
    pub root_fingerprint: String,
    #[cfg(unix)]
    pub root_dev: u64,
    #[cfg(windows)]
    pub root_volume_serial: Option<u64>,
}

/// Stable directory identity used by the `SymlinkPolicy::Follow` cycle guard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DirIdentity {
    #[cfg(unix)]
    DevIno(u64, u64),
    #[cfg(windows)]
    VolumeFileId(u64, u128),
    #[cfg(windows)]
    CanonicalPath(PathBuf),
}

/// Converts a [`SystemTime`] to Unix epoch milliseconds UTC (flooring sub-millisecond fractions).
pub fn system_time_to_mtime_ms(st: SystemTime) -> i64 {
    match st.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
        Err(err) => {
            let dur = err.duration();
            let whole_ms = dur.as_millis();
            let extra = u128::from(dur.subsec_nanos() % 1_000_000 != 0);
            let mag = whole_ms.saturating_add(extra);
            i64::try_from(mag).map_or(i64::MIN, i64::saturating_neg)
        }
    }
}

/// Converts a filesystem modification timestamp in [`Metadata`] to Unix epoch milliseconds UTC.
pub fn metadata_mtime_ms(meta: &Metadata) -> i64 {
    meta.modified().map_or(0, system_time_to_mtime_ms)
}

/// Converts Unix epoch milliseconds UTC (including negative pre-1970 values) to a [`SystemTime`].
pub fn mtime_ms_to_system_time(mtime_ms: i64) -> io::Result<SystemTime> {
    let maybe = if mtime_ms >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_millis(mtime_ms.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_millis(mtime_ms.unsigned_abs()))
    };
    maybe.ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("mtime_ms {mtime_ms} is outside OS SystemTime range"),
        )
    })
}

/// Sets modification time on an already-open [`File`] handle.
pub fn set_file_handle_mtime(file: &File, mtime_ms: i64) -> io::Result<()> {
    let st = mtime_ms_to_system_time(mtime_ms)?;
    file.set_modified(st)
}

/// Maps an [`io::Error`] into a semantically accurate [`StorageError`].
pub fn map_io_error(err: &io::Error, context: impl std::fmt::Display) -> StorageError {
    match err.kind() {
        ErrorKind::PermissionDenied => StorageError::PermissionDenied(format!("{context}: {err}")),
        ErrorKind::Interrupted | ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            StorageError::Transient(format!("{context}: {err}"))
        }
        _ => StorageError::Permanent(format!("{context}: {err}")),
    }
}

/// Returns `true` when `err` indicates that a directory removal failed because it is non-empty.
pub fn is_dir_not_empty(err: &io::Error) -> bool {
    if err.kind() == ErrorKind::DirectoryNotEmpty {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::ERROR_DIR_NOT_EMPTY;
        err.raw_os_error() == Some(i32::try_from(ERROR_DIR_NOT_EMPTY).unwrap_or(145))
    }
}

/// Validates that a raw filename segment is legal and safe on the host OS.
pub fn validate_host_segment(seg: &str) -> Result<(), StorageError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') || seg.contains('/') {
        return Err(StorageError::Permanent(format!(
            "invalid path segment '{seg}'"
        )));
    }
    #[cfg(windows)]
    if seg.contains('\\') || seg.contains(':') {
        return Err(StorageError::Permanent(format!(
            "invalid Windows path segment containing '\\' or ':': '{seg}'"
        )));
    }
    Ok(())
}

// ============================================================================
// POSIX Implementation (Linux, macOS, other Unix)
// ============================================================================

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::{self, ErrorKind};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    use sumsync_model::{EndpointCapabilities, RelPath};

    use super::{DirIdentity, LockRetryConfig, RootPlatformInfo, map_io_error};
    use crate::error::StorageError;

    pub fn to_extended_path(path: &Path) -> PathBuf {
        path.to_path_buf()
    }

    pub fn detect_root_platform_info(
        canonical_root: &Path,
    ) -> Result<RootPlatformInfo, StorageError> {
        let meta = fs::metadata(canonical_root).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                StorageError::RootUnavailable(format!(
                    "root '{}' does not exist",
                    canonical_root.display()
                ))
            } else {
                map_io_error(&err, canonical_root.display())
            }
        })?;
        if !meta.is_dir() {
            return Err(StorageError::RootUnavailable(format!(
                "root '{}' is not a directory",
                canonical_root.display()
            )));
        }

        let root_dev = meta.dev();
        let root_ino = meta.ino();
        let is_fat_or_exfat = detect_posix_fat_or_exfat(canonical_root);

        let capabilities = if is_fat_or_exfat {
            EndpointCapabilities::fat32_usb()
        } else if cfg!(target_os = "macos") {
            EndpointCapabilities::macos_apfs()
        } else {
            EndpointCapabilities::linux_ext4()
        };

        let os_tag = if cfg!(target_os = "macos") {
            "macos"
        } else {
            "posix"
        };

        Ok(RootPlatformInfo {
            capabilities,
            emit_file_ids: !is_fat_or_exfat,
            root_fingerprint: format!("local:{os_tag}:{root_dev}:{root_ino}"),
            root_dev,
        })
    }

    #[cfg(target_os = "linux")]
    fn detect_posix_fat_or_exfat(path: &Path) -> bool {
        const MSDOS_SUPER_MAGIC: u64 = 0x4d44;
        const EXFAT_SUPER_MAGIC: u64 = 0x2011_bab0;

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `libc::statfs` is a C POD struct for which all-zero bit patterns are valid.
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a writable `libc::statfs`.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut buf) };
        if rc != 0 {
            return false;
        }
        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        let f_type = (buf.f_type as u64) & 0xffff_ffff;
        f_type == MSDOS_SUPER_MAGIC || f_type == EXFAT_SUPER_MAGIC
    }

    #[cfg(target_os = "macos")]
    fn detect_posix_fat_or_exfat(path: &Path) -> bool {
        use std::ffi::CStr;

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `libc::statfs` is a C POD struct for which all-zero bit patterns are valid.
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a writable `libc::statfs`.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut buf) };
        if rc != 0 {
            return false;
        }
        // SAFETY: `f_fstypename` is NUL-terminated by the kernel on successful `statfs`.
        let fs_name = unsafe { CStr::from_ptr(buf.f_fstypename.as_ptr()) }.to_string_lossy();
        matches!(
            fs_name.to_ascii_lowercase().as_str(),
            "msdos" | "fat" | "fat32" | "exfat"
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn detect_posix_fat_or_exfat(_path: &Path) -> bool {
        false
    }

    pub fn entry_file_id(
        _path: &Path,
        meta: &Metadata,
        _follow_symlinks: bool,
        platform: &RootPlatformInfo,
    ) -> Option<String> {
        if !platform.emit_file_ids {
            return None;
        }
        if meta.dev() == platform.root_dev {
            Some(meta.ino().to_string())
        } else {
            None
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn entry_unix_mode(meta: &Metadata) -> Option<u32> {
        Some(meta.mode() & 0o7777)
    }

    pub fn dir_identity(_path: &Path, meta: &Metadata, _canonical_path: &Path) -> DirIdentity {
        DirIdentity::DevIno(meta.dev(), meta.ino())
    }

    pub fn is_symlink_or_junction(_path: &Path, meta: &Metadata) -> bool {
        meta.file_type().is_symlink()
    }

    pub fn open_temp_file_exclusive(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    pub fn open_regular_file_readonly(
        path: &Path,
        follow_symlinks: bool,
        canonical_root: &Path,
    ) -> Result<File, StorageError> {
        if !follow_symlinks {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|err| {
                    if err.raw_os_error() == Some(libc::ELOOP) {
                        StorageError::Permanent(format!(
                            "refusing to follow symlink at '{}' (O_NOFOLLOW)",
                            path.display()
                        ))
                    } else {
                        map_io_error(&err, path.display())
                    }
                })?;
            let meta = file
                .metadata()
                .map_err(|err| map_io_error(&err, path.display()))?;
            if !meta.is_file() {
                return Err(StorageError::Permanent(format!(
                    "path '{}' is not a regular file",
                    path.display()
                )));
            }
            return Ok(file);
        }

        // Under `SymlinkPolicy::Follow`: canonicalize first, verify containment inside
        // `canonical_root`, then open the canonicalized leaf with `O_NOFOLLOW` so a concurrent
        // swap of the leaf to an outside symlink fails immediately with `ELOOP`, and re-verify
        // both `(dev, ino)` and parent containment after open.
        let canonical = fs::canonicalize(path).map_err(|err| map_io_error(&err, path.display()))?;
        if !canonical.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "symlink target '{}' escapes canonical sync root",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&canonical)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    StorageError::Transient(format!(
                        "concurrent symlink swap detected while opening '{}'",
                        path.display()
                    ))
                } else {
                    map_io_error(&err, path.display())
                }
            })?;
        let opened_meta = file
            .metadata()
            .map_err(|err| map_io_error(&err, path.display()))?;
        if !opened_meta.is_file() {
            return Err(StorageError::Permanent(format!(
                "path '{}' is not a regular file",
                path.display()
            )));
        }
        let recheck_canonical =
            fs::canonicalize(&canonical).map_err(|err| map_io_error(&err, path.display()))?;
        if !recheck_canonical.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "symlink target '{}' escaped canonical sync root during open",
                path.display()
            )));
        }
        let expected_meta = fs::symlink_metadata(&recheck_canonical)
            .map_err(|err| map_io_error(&err, path.display()))?;
        if expected_meta.file_type().is_symlink()
            || opened_meta.dev() != expected_meta.dev()
            || opened_meta.ino() != expected_meta.ino()
        {
            return Err(StorageError::Transient(format!(
                "concurrent target swap detected while opening '{}'",
                path.display()
            )));
        }
        Ok(file)
    }

    pub fn sync_dir(dir: &Path) -> io::Result<()> {
        let handle = File::open(dir)?;
        handle.sync_all()
    }

    pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        sync_dir(parent)
    }

    pub fn atomic_rename_replace(
        from: &Path,
        to: &Path,
        rel_path: &RelPath,
        _retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        fs::rename(from, to).map_err(|err| map_io_error(&err, rel_path))?;
        sync_parent_dir(to).map_err(|err| map_io_error(&err, rel_path))?;
        if from.parent() != to.parent() {
            sync_parent_dir(from).map_err(|err| map_io_error(&err, rel_path))?;
        }
        Ok(())
    }

    fn is_noreplace_unsupported_error(err: &io::Error) -> bool {
        let Some(code) = err.raw_os_error() else {
            return false;
        };
        if matches!(code, libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL) {
            return true;
        }
        // On macOS, `ENOTSUP` (45) is distinct from `EOPNOTSUPP` (102) and is returned by
        // `renamex_np(RENAME_EXCL)` on volumes without atomic no-clobber support (e.g. FAT32/SMB).
        #[cfg(target_os = "macos")]
        if code == libc::ENOTSUP {
            return true;
        }
        false
    }

    pub fn rename_noreplace(
        from: &Path,
        to: &Path,
        rel_path: &RelPath,
        _retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        let from_c = CString::new(from.as_os_str().as_bytes()).map_err(|_| {
            StorageError::Permanent(format!(
                "source path contains NUL byte: '{}'",
                from.display()
            ))
        })?;
        let to_c = CString::new(to.as_os_str().as_bytes()).map_err(|_| {
            StorageError::Permanent(format!("target path contains NUL byte: '{}'", to.display()))
        })?;

        #[cfg(target_os = "linux")]
        let noreplace_res: Result<(), io::Error> = {
            const RENAME_NOREPLACE: libc::c_uint = 1;
            // SAFETY: `from_c` and `to_c` are valid NUL-terminated C strings.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    from_c.as_ptr(),
                    libc::AT_FDCWD,
                    to_c.as_ptr(),
                    RENAME_NOREPLACE,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };

        #[cfg(target_os = "macos")]
        let noreplace_res: Result<(), io::Error> = {
            // SAFETY: `from_c` and `to_c` are valid NUL-terminated C strings.
            let rc = unsafe { libc::renamex_np(from_c.as_ptr(), to_c.as_ptr(), libc::RENAME_EXCL) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let noreplace_res: Result<(), io::Error> = {
            let _ = (&from_c, &to_c);
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        };

        match noreplace_res {
            Ok(()) => {}
            Err(err)
                if err.kind() == ErrorKind::AlreadyExists
                    || err.raw_os_error() == Some(libc::EEXIST) =>
            {
                return Err(StorageError::PreconditionFailed {
                    path: rel_path.clone(),
                    reason: "target already exists (no-clobber rename)".to_owned(),
                });
            }
            Err(err) if is_noreplace_unsupported_error(&err) => {
                // Filesystem does not support atomic RENAME_NOREPLACE / RENAME_EXCL;
                // fall back to lstat pre-check + rename.
                match fs::symlink_metadata(to) {
                    Ok(_) => {
                        return Err(StorageError::PreconditionFailed {
                            path: rel_path.clone(),
                            reason: "target already exists (no-clobber pre-check)".to_owned(),
                        });
                    }
                    Err(meta_err) if meta_err.kind() == ErrorKind::NotFound => {}
                    Err(meta_err) => return Err(map_io_error(&meta_err, rel_path)),
                }
                fs::rename(from, to).map_err(|rename_err| map_io_error(&rename_err, rel_path))?;
            }
            Err(err) => return Err(map_io_error(&err, rel_path)),
        }

        sync_parent_dir(to).map_err(|err| map_io_error(&err, rel_path))?;
        if from.parent() != to.parent() {
            sync_parent_dir(from).map_err(|err| map_io_error(&err, rel_path))?;
        }
        Ok(())
    }

    pub fn create_platform_symlink(link_path: &Path, target: &str) -> io::Result<()> {
        std::os::unix::fs::symlink(target, link_path)?;
        sync_parent_dir(link_path)
    }

    pub fn remove_temp_entry(path: &Path, _meta: &Metadata, _is_sym: bool) -> io::Result<()> {
        fs::remove_file(path)
    }

    pub fn remove_entry_non_dir(
        path: &Path,
        _meta: &Metadata,
        rel_path: &RelPath,
        _retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        fs::remove_file(path).map_err(|err| map_io_error(&err, rel_path))?;
        sync_parent_dir(path).map_err(|err| map_io_error(&err, rel_path))
    }

    pub fn remove_empty_dir(
        path: &Path,
        rel_path: &RelPath,
        _retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        fs::remove_dir(path).map_err(|err| {
            if super::is_dir_not_empty(&err) {
                StorageError::PreconditionFailed {
                    path: rel_path.clone(),
                    reason: "cannot delete non-empty directory".to_owned(),
                }
            } else {
                map_io_error(&err, rel_path)
            }
        })?;
        sync_parent_dir(path).map_err(|err| map_io_error(&err, rel_path))
    }
}

// ============================================================================
// Windows Implementation
// ============================================================================

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::{self, ErrorKind};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::ptr;

    use sumsync_model::{EndpointCapabilities, RelPath};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_DIRECTORY, ERROR_FILE_EXISTS,
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_LOCK_VIOLATION, ERROR_NO_MORE_FILES,
        ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD,
        ERROR_SHARING_VIOLATION, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileAttributeTagInfo, FileIdInfo, FindClose,
        FindFirstFileW, GetFileInformationByHandle, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, GetVolumeInformationW, GetVolumePathNameW,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
        VOLUME_NAME_DOS, WIN32_FIND_DATAW,
    };

    use super::{DirIdentity, LockRetryConfig, RootPlatformInfo, map_io_error};
    use crate::error::StorageError;

    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedFindHandle(HANDLE);

    impl Drop for OwnedFindHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is a valid search handle returned by `FindFirstFileW`.
                unsafe {
                    let _ = FindClose(self.0);
                }
            }
        }
    }

    /// Queries the exact on-disk basename of `path` using `FindFirstFileW` without following
    /// symlinks/junctions or opening the file handle (so locked files are still inspectable).
    ///
    /// Returns `Ok(None)` if the entry does not exist or if the leaf contains wildcard characters.
    pub fn exact_on_disk_basename(path: &Path) -> io::Result<Option<OsString>> {
        use std::os::windows::ffi::OsStringExt;

        let Some(leaf) = path.file_name() else {
            return Ok(None);
        };
        // Guard against both Win32 (`*`, `?`) and DOS (`<`, `>`, `"`) wildcard characters.
        if leaf.encode_wide().any(|u| {
            u == u16::from(b'*')
                || u == u16::from(b'?')
                || u == u16::from(b'<')
                || u == u16::from(b'>')
                || u == u16::from(b'"')
        }) {
            return Ok(None);
        }

        let ext = to_extended_path(path);
        let wide = encode_wide_nul(&ext);
        // SAFETY: `WIN32_FIND_DATAW` is a Win32 POD struct valid when zero-initialized.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: `wide` is NUL-terminated UTF-16 and `data` is a writable `WIN32_FIND_DATAW`.
        let handle = unsafe { FindFirstFileW(wide.as_ptr(), &raw mut data) };
        if handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0));
            if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
                || matches!(
                    code,
                    Some(
                        ERROR_FILE_NOT_FOUND
                            | ERROR_PATH_NOT_FOUND
                            | ERROR_NO_MORE_FILES
                            | ERROR_DIRECTORY
                    )
                )
            {
                return Ok(None);
            }
            return Err(err);
        }
        let _guard = OwnedFindHandle(handle);

        let nul_pos = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        Ok(Some(OsString::from_wide(&data.cFileName[..nul_pos])))
    }

    fn encode_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    /// Converts an absolute Windows path into an extended-length `\\?\` or `\\?\UNC\` path,
    /// collapsing `.` and `..` components and normalizing `/` to `\`.
    pub fn to_extended_path(path: &Path) -> PathBuf {
        let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        // Already verbatim (`\\?\...`) or Win32 device namespace (`\\.\...`).
        let is_already_prefixed = raw_wide.len() >= 4
            && raw_wide[0] == u16::from(b'\\')
            && raw_wide[1] == u16::from(b'\\')
            && (raw_wide[2] == u16::from(b'?') || raw_wide[2] == u16::from(b'.'))
            && raw_wide[3] == u16::from(b'\\');
        if is_already_prefixed {
            return path.to_path_buf();
        }

        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
        };

        let mut prefix_str = OsString::new();
        let mut normals: Vec<OsString> = Vec::new();
        let mut has_supported_prefix = false;
        let mut is_disk_prefix = false;
        let mut has_root_dir = false;

        for comp in abs.components() {
            match comp {
                Component::Prefix(pref) => match pref.kind() {
                    Prefix::Verbatim(_)
                    | Prefix::VerbatimDisk(_)
                    | Prefix::VerbatimUNC(..)
                    | Prefix::DeviceNS(_) => {
                        return abs;
                    }
                    Prefix::Disk(drive) => {
                        prefix_str.push(r"\\?\");
                        prefix_str.push(format!("{}:", char::from(drive)));
                        has_supported_prefix = true;
                        is_disk_prefix = true;
                    }
                    Prefix::UNC(server, share) => {
                        prefix_str.push(r"\\?\UNC\");
                        prefix_str.push(server);
                        prefix_str.push(r"\");
                        prefix_str.push(share);
                        has_supported_prefix = true;
                    }
                },
                Component::RootDir => {
                    has_root_dir = true;
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    let _ = normals.pop();
                }
                Component::Normal(seg) => {
                    normals.push(seg.to_os_string());
                }
            }
        }

        // Drive-relative paths like `C:subdir` lack `Component::RootDir`; leave them untouched
        // so Win32 / `fs::canonicalize` resolves the per-drive current directory accurately.
        if !has_supported_prefix || (is_disk_prefix && !has_root_dir) {
            return abs;
        }

        let mut out = prefix_str;
        if normals.is_empty() {
            out.push(r"\");
        } else {
            for seg in normals {
                out.push(r"\");
                out.push(seg);
            }
        }
        PathBuf::from(out)
    }

    fn open_metadata_handle(path: &Path, follow_symlinks: bool) -> io::Result<OwnedHandle> {
        let ext = to_extended_path(path);
        let wide = encode_wide_nul(&ext);
        let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
        if !follow_symlinks {
            flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        }
        // SAFETY: `wide` is NUL-terminated UTF-16; `dwDesiredAccess = 0` queries metadata without
        // requesting read/write access or conflicting with sharing modes.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle(handle))
    }

    fn query_handle_file_identity(handle: HANDLE) -> io::Result<(u64, u128)> {
        // SAFETY: `FILE_ID_INFO` is a Win32 POD struct for which all-zero bit patterns are valid.
        let mut id_info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<FILE_ID_INFO>()).unwrap_or(24);
        // SAFETY: `handle` is open and `id_info` is writable for `size` bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, FileIdInfo, (&raw mut id_info).cast(), size)
        };
        if ok != 0 {
            let fid = u128::from_le_bytes(id_info.FileId.Identifier);
            return Ok((id_info.VolumeSerialNumber, fid));
        }
        let err = io::Error::last_os_error();
        let fallback_allowed = matches!(
            err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
            Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
        );
        if !fallback_allowed {
            return Err(err);
        }

        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a Win32 POD struct valid when zero-initialized.
        let mut basic: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is open and `basic` is writable.
        let ok = unsafe { GetFileInformationByHandle(handle, &raw mut basic) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let fid = (u128::from(basic.nFileIndexHigh) << 32) | u128::from(basic.nFileIndexLow);
        Ok((u64::from(basic.dwVolumeSerialNumber), fid))
    }

    fn query_file_identity(path: &Path, follow_symlinks: bool) -> io::Result<(u64, u128)> {
        let handle = open_metadata_handle(path, follow_symlinks)?;
        query_handle_file_identity(handle.0)
    }

    fn query_handle_reparse_tag(handle: HANDLE) -> io::Result<Option<u32>> {
        // SAFETY: `FILE_ATTRIBUTE_TAG_INFO` is a Win32 POD struct valid when zero-initialized.
        let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(8);
        // SAFETY: `handle` is open and `tag_info` is writable for `size` bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&raw mut tag_info).cast(),
                size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            Ok(Some(tag_info.ReparseTag))
        } else {
            Ok(None)
        }
    }

    fn query_reparse_tag(path: &Path) -> io::Result<Option<u32>> {
        let handle = open_metadata_handle(path, false)?;
        query_handle_reparse_tag(handle.0)
    }

    fn query_handle_final_path(handle: HANDLE) -> io::Result<PathBuf> {
        use std::os::windows::ffi::OsStringExt;

        let mut buf = vec![0u16; 512];
        loop {
            let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `handle` is open and `buf` is writable for `cap` UTF-16 code units.
            let len = unsafe {
                GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), cap, VOLUME_NAME_DOS)
            };
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
            if len_usize < buf.len() {
                let os = OsString::from_wide(&buf[..len_usize]);
                return Ok(to_extended_path(Path::new(&os)));
            }
            buf.resize(len_usize.saturating_add(1), 0);
        }
    }

    fn query_volume_fs_and_serial(path: &Path) -> io::Result<(String, u32)> {
        let wide_path = encode_wide_nul(path);
        let mut vol_root = vec![0u16; wide_path.len().saturating_add(2).max(260)];
        let vol_root_len = u32::try_from(vol_root.len()).unwrap_or(u32::MAX);

        // SAFETY: `wide_path` is NUL-terminated UTF-16 and `vol_root` has `vol_root_len` u16s.
        let ok =
            unsafe { GetVolumePathNameW(wide_path.as_ptr(), vol_root.as_mut_ptr(), vol_root_len) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut serial: u32 = 0;
        let mut fs_name = [0u16; 64];
        let fs_name_len = u32::try_from(fs_name.len()).unwrap_or(64);
        // SAFETY: `vol_root` is NUL-terminated UTF-16 written by `GetVolumePathNameW`,
        // `serial` and `fs_name` are valid writable out-parameters.
        let ok = unsafe {
            GetVolumeInformationW(
                vol_root.as_ptr(),
                ptr::null_mut(),
                0,
                &raw mut serial,
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name_len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        let nul_pos = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        Ok((String::from_utf16_lossy(&fs_name[..nul_pos]), serial))
    }

    pub fn detect_root_platform_info(
        canonical_root: &Path,
    ) -> Result<RootPlatformInfo, StorageError> {
        let ext = to_extended_path(canonical_root);
        let meta = fs::metadata(&ext).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                StorageError::RootUnavailable(format!(
                    "root '{}' does not exist",
                    canonical_root.display()
                ))
            } else {
                map_io_error(&err, canonical_root.display())
            }
        })?;
        if !meta.is_dir() {
            return Err(StorageError::RootUnavailable(format!(
                "root '{}' is not a directory",
                canonical_root.display()
            )));
        }

        let (fs_name, vol_serial_32) = match query_volume_fs_and_serial(&ext) {
            Ok((name, serial)) => (Some(name), Some(serial)),
            Err(_) => (None, None),
        };

        let is_volatile_fs = fs_name.as_deref().is_some_and(|name| {
            matches!(
                name.to_ascii_uppercase().as_str(),
                "FAT" | "FAT32" | "EXFAT"
            )
        });

        let capabilities = if is_volatile_fs {
            EndpointCapabilities::fat32_usb()
        } else {
            EndpointCapabilities::windows_ntfs()
        };

        let root_identity = query_file_identity(&ext, true).ok();
        let root_volume_serial = root_identity
            .map(|(vol, _)| vol)
            .or_else(|| vol_serial_32.map(u64::from));

        let fs_label = fs_name.as_deref().unwrap_or("unknown");
        let root_fingerprint = match (root_identity, vol_serial_32) {
            (Some((vol, fid)), _) if !is_volatile_fs => {
                format!("local:win:{fs_label}:{vol:016x}:{fid:032x}")
            }
            (_, Some(serial)) => {
                let path_hash = blake3::hash(ext.to_string_lossy().as_bytes()).to_hex();
                format!("local:win:{fs_label}:{serial:08x}:{}", &path_hash[..16])
            }
            _ => {
                let path_hash = blake3::hash(ext.to_string_lossy().as_bytes()).to_hex();
                format!("local:win:{fs_label}:{}", &path_hash[..16])
            }
        };

        Ok(RootPlatformInfo {
            capabilities,
            emit_file_ids: !is_volatile_fs,
            root_fingerprint,
            root_volume_serial,
        })
    }

    pub fn entry_file_id(
        path: &Path,
        _meta: &Metadata,
        follow_symlinks: bool,
        platform: &RootPlatformInfo,
    ) -> Option<String> {
        if !platform.emit_file_ids {
            return None;
        }
        let (vol, fid) = query_file_identity(path, follow_symlinks).ok()?;
        if fid == 0 {
            return None;
        }
        if let Some(root_vol) = platform.root_volume_serial {
            if vol != root_vol {
                return None;
            }
        }
        Some(format!("{fid:032x}"))
    }

    pub fn entry_unix_mode(_meta: &Metadata) -> Option<u32> {
        None
    }

    pub fn dir_identity(path: &Path, _meta: &Metadata, canonical_path: &Path) -> DirIdentity {
        match query_file_identity(path, true) {
            Ok((vol, fid)) if fid != 0 => DirIdentity::VolumeFileId(vol, fid),
            _ => DirIdentity::CanonicalPath(canonical_path.to_path_buf()),
        }
    }

    pub fn is_symlink_or_junction(path: &Path, meta: &Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            if let Ok(Some(tag)) = query_reparse_tag(path) {
                return tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT;
            }
        }
        false
    }

    pub fn open_temp_file_exclusive(path: &Path) -> io::Result<File> {
        let ext = to_extended_path(path);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&ext)
    }

    pub fn open_regular_file_readonly(
        path: &Path,
        follow_symlinks: bool,
        canonical_root: &Path,
    ) -> Result<File, StorageError> {
        let ext = to_extended_path(path);
        if follow_symlinks {
            open_regular_file_follow(path, &ext, canonical_root)
        } else {
            open_regular_file_nofollow(path, &ext)
        }
    }

    fn open_regular_file_nofollow(path: &Path, ext: &Path) -> Result<File, StorageError> {
        use std::os::windows::io::AsRawHandle;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(ext)
            .map_err(|err| map_io_error(&err, path.display()))?;
        let meta = file
            .metadata()
            .map_err(|err| map_io_error(&err, path.display()))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            // Inspect the already-opened handle directly and fail closed on query error.
            let tag = query_handle_reparse_tag(file.as_raw_handle().cast())
                .map_err(|err| map_io_error(&err, path.display()))?;
            if matches!(
                tag,
                Some(IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
            ) {
                return Err(StorageError::Permanent(format!(
                    "refusing to follow symlink/junction at '{}'",
                    path.display()
                )));
            }
            // Confirmed non-symlink reparse point (e.g. cloud placeholder or deduplication):
            // reopen normally and verify handle identity matches to prevent concurrent swaps.
            let orig_id = query_handle_file_identity(file.as_raw_handle().cast())
                .map_err(|err| map_io_error(&err, path.display()))?;
            drop(file);
            let normal = OpenOptions::new()
                .read(true)
                .open(ext)
                .map_err(|err| map_io_error(&err, path.display()))?;
            let normal_id = query_handle_file_identity(normal.as_raw_handle().cast())
                .map_err(|err| map_io_error(&err, path.display()))?;
            if normal_id != orig_id {
                return Err(StorageError::Transient(format!(
                    "concurrent target swap detected while reopening '{}'",
                    path.display()
                )));
            }
            let normal_meta = normal
                .metadata()
                .map_err(|err| map_io_error(&err, path.display()))?;
            if !normal_meta.is_file() {
                return Err(StorageError::Permanent(format!(
                    "path '{}' is not a regular file",
                    path.display()
                )));
            }
            return Ok(normal);
        }
        if !meta.is_file() {
            return Err(StorageError::Permanent(format!(
                "path '{}' is not a regular file",
                path.display()
            )));
        }
        Ok(file)
    }

    fn open_regular_file_follow(
        path: &Path,
        ext: &Path,
        canonical_root: &Path,
    ) -> Result<File, StorageError> {
        use std::os::windows::io::AsRawHandle;

        // Under `SymlinkPolicy::Follow`: canonicalize first, open the canonicalized leaf with
        // `FILE_FLAG_OPEN_REPARSE_POINT` so a concurrent swap to a symlink/junction is caught,
        // and verify `GetFinalPathNameByHandleW` on the opened handle stays inside `canonical_root`.
        let canonical = fs::canonicalize(ext).map_err(|err| map_io_error(&err, path.display()))?;
        let canonical_ext = to_extended_path(&canonical);
        if !canonical_ext.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "symlink target '{}' escapes canonical sync root",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&canonical_ext)
            .map_err(|err| map_io_error(&err, path.display()))?;
        let opened_meta = file
            .metadata()
            .map_err(|err| map_io_error(&err, path.display()))?;
        let final_path = query_handle_final_path(file.as_raw_handle().cast())
            .map_err(|err| map_io_error(&err, path.display()))?;
        if !final_path.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "opened handle for '{}' escaped canonical sync root",
                path.display()
            )));
        }
        if opened_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            let tag = query_handle_reparse_tag(file.as_raw_handle().cast())
                .map_err(|err| map_io_error(&err, path.display()))?;
            if matches!(
                tag,
                Some(IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
            ) {
                return Err(StorageError::Transient(format!(
                    "concurrent symlink/junction swap detected while opening '{}'",
                    path.display()
                )));
            }
            // Confirmed non-symlink reparse point (e.g. cloud placeholder or deduplication):
            // reopen normally so Windows hydrates/reads actual file bytes, verifying handle
            // identity and final path containment remain unchanged.
            let orig_id = query_handle_file_identity(file.as_raw_handle().cast())
                .map_err(|err| map_io_error(&err, path.display()))?;
            drop(file);
            let normal = OpenOptions::new()
                .read(true)
                .open(&canonical_ext)
                .map_err(|err| map_io_error(&err, path.display()))?;
            let normal_id = query_handle_file_identity(normal.as_raw_handle().cast())
                .map_err(|err| map_io_error(&err, path.display()))?;
            let normal_final = query_handle_final_path(normal.as_raw_handle().cast())
                .map_err(|err| map_io_error(&err, path.display()))?;
            if normal_id != orig_id || !normal_final.starts_with(canonical_root) {
                return Err(StorageError::Transient(format!(
                    "concurrent target swap detected while reopening '{}'",
                    path.display()
                )));
            }
            let normal_meta = normal
                .metadata()
                .map_err(|err| map_io_error(&err, path.display()))?;
            if !normal_meta.is_file() {
                return Err(StorageError::Permanent(format!(
                    "path '{}' is not a regular file",
                    path.display()
                )));
            }
            return Ok(normal);
        }
        if !opened_meta.is_file() {
            return Err(StorageError::Permanent(format!(
                "path '{}' is not a regular file",
                path.display()
            )));
        }
        Ok(file)
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn sync_dir(_dir: &Path) -> io::Result<()> {
        Ok(())
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn sync_parent_dir(_path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn is_sharing_or_lock_violation(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
    }

    fn is_access_denied_win(err: &io::Error) -> bool {
        err.kind() == ErrorKind::PermissionDenied
            || err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0))
                == Some(ERROR_ACCESS_DENIED)
    }

    /// Probes whether `path` is actively held open by another process without `FILE_SHARE_DELETE`
    /// (which causes `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` to surface as
    /// `ERROR_ACCESS_DENIED` rather than `ERROR_SHARING_VIOLATION` on Windows NTFS).
    fn is_path_locked_by_another_handle(path: &Path) -> bool {
        let ext = to_extended_path(path);
        // A read-only attribute causes genuine PermissionDenied, not a process lock.
        if let Ok(meta) = fs::symlink_metadata(&ext) {
            if meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 {
                return false;
            }
        }
        let wide = encode_wide_nul(&ext);
        // SAFETY: `wide` is NUL-terminated UTF-16; probing `DELETE` access with share_mode = 0
        // returns `ERROR_SHARING_VIOLATION` iff another handle holds the file open without
        // allowing exclusive delete access.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            is_sharing_or_lock_violation(&io::Error::last_os_error())
        } else {
            let _guard = OwnedHandle(handle);
            false
        }
    }

    fn is_already_exists_win(err: &io::Error) -> bool {
        err.kind() == ErrorKind::AlreadyExists
            || matches!(
                err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
                Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS)
            )
    }

    fn retry_windows_lock<T, F>(
        probe_paths: &[&Path],
        rel_path: &RelPath,
        retry: LockRetryConfig,
        mut op: F,
    ) -> Result<T, StorageError>
    where
        F: FnMut() -> io::Result<T>,
    {
        let attempts = retry.max_attempts.max(1);
        let mut delay = retry.base_delay;
        for attempt in 0..attempts {
            match op() {
                Ok(val) => return Ok(val),
                Err(err) if is_sharing_or_lock_violation(&err) => {
                    if attempt + 1 >= attempts {
                        return Err(StorageError::TargetLocked(rel_path.clone()));
                    }
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        delay = delay.saturating_mul(2).min(retry.max_delay);
                    }
                }
                Err(err) if is_access_denied_win(&err) => {
                    // On Windows NTFS, `MoveFileExW` replacing an open target file (or a file
                    // briefly scanned by Windows Defender) returns `ERROR_ACCESS_DENIED` (5).
                    let locked = probe_paths
                        .iter()
                        .any(|p| is_path_locked_by_another_handle(p));
                    if attempt + 1 >= attempts {
                        return if locked {
                            Err(StorageError::TargetLocked(rel_path.clone()))
                        } else {
                            Err(map_io_error(&err, rel_path))
                        };
                    }
                    if !locked {
                        // Do not waste retry budget on genuinely read-only files.
                        let any_readonly = probe_paths.iter().any(|p| {
                            fs::symlink_metadata(to_extended_path(p)).is_ok_and(|meta| {
                                meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0
                            })
                        });
                        if any_readonly {
                            return Err(map_io_error(&err, rel_path));
                        }
                    }
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        delay = delay.saturating_mul(2).min(retry.max_delay);
                    }
                }
                Err(err) => return Err(map_io_error(&err, rel_path)),
            }
        }
        Err(StorageError::TargetLocked(rel_path.clone()))
    }

    fn move_file_ex_raw(from: &Path, to: &Path, flags: u32) -> io::Result<()> {
        let from_ext = to_extended_path(from);
        let to_ext = to_extended_path(to);
        let from_w = encode_wide_nul(&from_ext);
        let to_w = encode_wide_nul(&to_ext);
        // SAFETY: `from_w` and `to_w` are valid NUL-terminated UTF-16 paths.
        let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), flags) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn atomic_rename_replace(
        from: &Path,
        to: &Path,
        rel_path: &RelPath,
        retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
        retry_windows_lock(&[to, from], rel_path, retry, || {
            move_file_ex_raw(from, to, flags)
        })
    }

    pub fn rename_noreplace(
        from: &Path,
        to: &Path,
        rel_path: &RelPath,
        retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        let attempts = retry.max_attempts.max(1);
        let mut delay = retry.base_delay;
        for attempt in 0..attempts {
            match move_file_ex_raw(from, to, MOVEFILE_WRITE_THROUGH) {
                Ok(()) => return Ok(()),
                Err(err) if is_already_exists_win(&err) => {
                    return Err(StorageError::PreconditionFailed {
                        path: rel_path.clone(),
                        reason: "target already exists (MoveFileExW no-clobber)".to_owned(),
                    });
                }
                Err(err) if is_sharing_or_lock_violation(&err) => {
                    if attempt + 1 >= attempts {
                        return Err(StorageError::TargetLocked(rel_path.clone()));
                    }
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        delay = delay.saturating_mul(2).min(retry.max_delay);
                    }
                }
                Err(err) if is_access_denied_win(&err) => {
                    let locked = is_path_locked_by_another_handle(from)
                        || is_path_locked_by_another_handle(to);
                    if attempt + 1 >= attempts {
                        return if locked {
                            Err(StorageError::TargetLocked(rel_path.clone()))
                        } else {
                            Err(map_io_error(&err, rel_path))
                        };
                    }
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        delay = delay.saturating_mul(2).min(retry.max_delay);
                    }
                }
                Err(err) => return Err(map_io_error(&err, rel_path)),
            }
        }
        Err(StorageError::TargetLocked(rel_path.clone()))
    }

    pub fn create_platform_symlink(link_path: &Path, target: &str) -> io::Result<()> {
        let ext_link = to_extended_path(link_path);
        let target_path = Path::new(target);
        let probe_target = if target_path.is_absolute() {
            to_extended_path(target_path)
        } else if let Some(parent) = ext_link.parent() {
            // Strip `\\?\` before joining relative `target` (which may contain `/` or `..`),
            // then re-normalize into an extended-length path so Win32 resolves `..` properly.
            let stripped_parent = strip_extended_prefix(parent);
            to_extended_path(&stripped_parent.join(target_path))
        } else {
            target_path.to_path_buf()
        };
        let target_is_dir = fs::metadata(&probe_target).is_ok_and(|m| m.is_dir());
        let res = if target_is_dir {
            std::os::windows::fs::symlink_dir(target, &ext_link)
        } else {
            std::os::windows::fs::symlink_file(target, &ext_link)
        };
        res.map_err(|err| {
            if err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0))
                == Some(ERROR_PRIVILEGE_NOT_HELD)
            {
                io::Error::new(ErrorKind::PermissionDenied, err)
            } else {
                err
            }
        })
    }

    fn strip_extended_prefix(path: &Path) -> PathBuf {
        use std::os::windows::ffi::OsStringExt;

        const UNC_PREFIX: [u16; 8] = [
            b'\\' as u16,
            b'\\' as u16,
            b'?' as u16,
            b'\\' as u16,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            b'\\' as u16,
        ];
        const VERBATIM_PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];

        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if let Some(rest) = wide.strip_prefix(&UNC_PREFIX) {
            let mut out = Vec::with_capacity(rest.len() + 2);
            out.push(u16::from(b'\\'));
            out.push(u16::from(b'\\'));
            out.extend_from_slice(rest);
            PathBuf::from(OsString::from_wide(&out))
        } else if let Some(rest) = wide.strip_prefix(&VERBATIM_PREFIX) {
            PathBuf::from(OsString::from_wide(rest))
        } else {
            path.to_path_buf()
        }
    }

    pub fn remove_temp_entry(path: &Path, meta: &Metadata, is_sym: bool) -> io::Result<()> {
        let ext = to_extended_path(path);
        if is_sym && meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
            fs::remove_dir(&ext)
        } else {
            fs::remove_file(&ext)
        }
    }

    pub fn remove_entry_non_dir(
        path: &Path,
        meta: &Metadata,
        rel_path: &RelPath,
        retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        let ext = to_extended_path(path);
        // On Windows, directory symlinks must be removed via `remove_dir` rather than `remove_file`.
        let is_dir_symlink = meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0;
        retry_windows_lock(&[&ext], rel_path, retry, || {
            if is_dir_symlink {
                fs::remove_dir(&ext)
            } else {
                fs::remove_file(&ext)
            }
        })
    }

    pub fn remove_empty_dir(
        path: &Path,
        rel_path: &RelPath,
        retry: LockRetryConfig,
    ) -> Result<(), StorageError> {
        let ext = to_extended_path(path);
        let attempts = retry.max_attempts.max(1);
        let mut delay = retry.base_delay;
        for attempt in 0..attempts {
            match fs::remove_dir(&ext) {
                Ok(()) => return Ok(()),
                Err(err) if super::is_dir_not_empty(&err) => {
                    return Err(StorageError::PreconditionFailed {
                        path: rel_path.clone(),
                        reason: "cannot delete non-empty directory".to_owned(),
                    });
                }
                Err(err) if is_sharing_or_lock_violation(&err) => {
                    if attempt + 1 >= attempts {
                        return Err(StorageError::TargetLocked(rel_path.clone()));
                    }
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        delay = delay.saturating_mul(2).min(retry.max_delay);
                    }
                }
                Err(err) if is_access_denied_win(&err) => {
                    let locked = is_path_locked_by_another_handle(&ext);
                    if attempt + 1 >= attempts {
                        return if locked {
                            Err(StorageError::TargetLocked(rel_path.clone()))
                        } else {
                            Err(map_io_error(&err, rel_path))
                        };
                    }
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        delay = delay.saturating_mul(2).min(retry.max_delay);
                    }
                }
                Err(err) => return Err(map_io_error(&err, rel_path)),
            }
        }
        Err(StorageError::TargetLocked(rel_path.clone()))
    }
}

#[cfg(windows)]
pub use imp::exact_on_disk_basename;
pub use imp::{
    atomic_rename_replace, create_platform_symlink, detect_root_platform_info, dir_identity,
    entry_file_id, entry_unix_mode, is_symlink_or_junction, open_regular_file_readonly,
    open_temp_file_exclusive, remove_empty_dir, remove_entry_non_dir, remove_temp_entry,
    rename_noreplace, sync_dir, sync_parent_dir, to_extended_path,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtime_ms_round_trips_positive_zero_and_negative_timestamps() {
        for ts in [0_i64, 1_700_000_001_234, -1, -500, -1_000, -1_234_567] {
            let st = mtime_ms_to_system_time(ts).expect("valid SystemTime");
            let round_tripped = system_time_to_mtime_ms(st);
            assert_eq!(round_tripped, ts, "round-trip failed for mtime_ms={ts}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_extended_path_handles_drive_unc_dots_and_idempotency() {
        use std::path::Path;
        assert_eq!(
            to_extended_path(Path::new(r"C:\a\b\c.txt")),
            PathBuf::from(r"\\?\C:\a\b\c.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"C:/a/b/../c/./d.txt")),
            PathBuf::from(r"\\?\C:\a\c\d.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"\\server\share\dir\file.txt")),
            PathBuf::from(r"\\?\UNC\server\share\dir\file.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"\\?\C:\already\extended.txt")),
            PathBuf::from(r"\\?\C:\already\extended.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"\\?\UNC\server\share\x")),
            PathBuf::from(r"\\?\UNC\server\share\x")
        );
        assert_eq!(
            to_extended_path(Path::new(r"C:\")),
            PathBuf::from(r"\\?\C:\")
        );
        // Drive-relative paths (`C:subdir` without `\`) must NOT be corrupted into `\\?\C:\subdir`.
        assert_eq!(
            to_extended_path(Path::new(r"C:relative\subdir")),
            PathBuf::from(r"C:relative\subdir")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_exact_on_disk_basename_catches_case_alias_and_long_paths() {
        use std::ffi::OsStr;
        use std::fs;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sumsync_os_exact_name_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let upper = dir.join("README.txt");
        fs::write(&upper, b"hello").unwrap();

        // Querying with mismatched case MUST return the exact on-disk basename ("README.txt").
        let queried_lower = exact_on_disk_basename(&dir.join("readme.txt"))
            .expect("FindFirstFileW succeeds")
            .expect("file exists on case-insensitive NTFS");
        assert_eq!(queried_lower.as_os_str(), OsStr::new("README.txt"));
        assert_ne!(queried_lower.as_os_str(), OsStr::new("readme.txt"));

        // Non-existent entry returns Ok(None).
        assert_eq!(
            exact_on_disk_basename(&dir.join("does_not_exist.txt")).unwrap(),
            None
        );

        // Extended-length path > 260 chars also returns exact on-disk basename.
        let seg = "d".repeat(55);
        let deep = to_extended_path(&dir.join(&seg).join(&seg).join(&seg).join(&seg).join(&seg));
        fs::create_dir_all(&deep).unwrap();
        let deep_file = deep.join("MixedCase.Bin");
        fs::write(&deep_file, b"ok").unwrap();
        let deep_name = exact_on_disk_basename(&deep.join("mixedcase.bin"))
            .expect("FindFirstFileW on >260 char path")
            .expect("deep file exists");
        assert_eq!(deep_name.as_os_str(), OsStr::new("MixedCase.Bin"));

        let _ = fs::remove_dir_all(to_extended_path(&dir));
    }

    #[test]
    fn rename_noreplace_rejects_existing_destination_directly() {
        use std::fs;
        use sumsync_model::RelPath;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sumsync_os_noreplace_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let src = dir.join("src.txt");
        let dst = dir.join("dst.txt");
        fs::write(&src, b"source").unwrap();
        fs::write(&dst, b"existing").unwrap();

        let rel = RelPath::new("dst.txt").unwrap();
        let err = rename_noreplace(&src, &dst, &rel, LockRetryConfig::default()).unwrap_err();
        assert!(
            matches!(err, StorageError::PreconditionFailed { .. }),
            "expected PreconditionFailed from kernel no-clobber rename, got {err:?}"
        );
        assert_eq!(fs::read(&src).unwrap(), b"source");
        assert_eq!(fs::read(&dst).unwrap(), b"existing");

        let _ = fs::remove_dir_all(&dir);
    }
}
