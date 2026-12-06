//! Owner-only filesystem permission helpers for state database files and directories.
//!
//! On Unix, parent directories created by `sumsync-state` receive `0700` and database,
//! WAL, SHM, and pre-migration backup files receive `0600`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::StateError;

/// Ensures the parent directory of `file_path` exists, creating any missing directories
/// with owner-only (`0700` on Unix) permissions.
pub(crate) fn ensure_parent_dir(file_path: &Path) -> Result<(), StateError> {
    let Some(parent) = file_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|source| StateError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent).map_err(|source| StateError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    Ok(())
}

/// Pre-creates a regular file with owner-only permissions (`0600` on Unix) if it does not
/// yet exist, then restricts permissions on the existing file so there is no window with
/// group/world-readable state files.
pub(crate) fn ensure_owner_only_file(path: &Path) -> Result<(), StateError> {
    ensure_parent_dir(path)?;

    if !path.exists() {
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(StateError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }

    restrict_file_permissions(path)
}

/// Creates a brand-new regular file exclusively (`create_new`) with owner-only permissions
/// (`0600` on Unix). Fails if the path already exists.
pub(crate) fn create_new_owner_only_file(path: &Path) -> Result<(), StateError> {
    ensure_parent_dir(path)?;

    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    opts.open(path).map_err(|source| StateError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    restrict_file_permissions(path)
}

/// Restricts an existing file's permissions to owner-only (`0600` on Unix).
///
/// On Windows, `v0.1` keeps `sumsync-state` strictly `#![forbid(unsafe_code)]` with no Win32 FFI
/// dependency; owner-only Windows DACL enforcement (`docs/specs/security.md` §9.4) is scheduled
/// as a `v0.2` hardening item.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
pub(crate) fn restrict_file_permissions(path: &Path) -> Result<(), StateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms).map_err(|source| StateError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

/// Restricts permissions (`0600` on Unix) on `db_path` and any SQLite WAL/SHM sidecar files
/// (`-wal`, `-shm`) that currently exist on disk.
pub(crate) fn restrict_sqlite_sidecars(db_path: &Path) -> Result<(), StateError> {
    if db_path.exists() {
        restrict_file_permissions(db_path)?;
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar = append_suffix(db_path, suffix);
        if sidecar.exists() {
            match restrict_file_permissions(&sidecar) {
                Ok(()) => {}
                Err(StateError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

/// Appends a literal string suffix to a path without altering or stripping existing extensions.
pub(crate) fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}
