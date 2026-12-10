//! Shared real-filesystem probing helpers for Windows and macOS case-folding soundness tests.
//!
//! Included ONLY by real-FS integration test binaries (`ntfs_case_soundness.rs`,
//! `windows_vhd_case_soundness.rs`, `macos_apfs_case_soundness.rs`), never in `src/`.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::ptr;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Scoped temporary directory removed automatically on drop.
#[derive(Debug)]
pub struct TempTestDir(pub PathBuf);

impl TempTestDir {
    pub fn new_in(parent: &Path, prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!(
            "sumsync_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)
            .unwrap_or_else(|e| panic!("failed creating temp test dir '{}': {e}", dir.display()));
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Returns `true` iff the underlying OS filesystem treats raw filenames `a` and `b` as the same
/// directory entry inside a fresh isolated subdirectory `pair_{idx}`.
pub fn fs_treats_as_same_file(base_dir: &Path, idx: usize, a: &str, b: &str) -> bool {
    let sub = base_dir.join(format!("pair_{idx}"));
    fs::create_dir_all(&sub)
        .unwrap_or_else(|e| panic!("failed creating pair subdir '{}': {e}", sub.display()));

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sub.join(a))
        .unwrap_or_else(|e| {
            panic!(
                "failed creating first file {a:?} in '{}': {e}",
                sub.display()
            )
        });

    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sub.join(b))
    {
        Ok(_) => false,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => true,
        Err(err) => panic!(
            "unexpected OS error creating second file {b:?} after {a:?} in '{}': {err}",
            sub.display()
        ),
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetVolumePathNameW(
        lpsz_file_name: *const u16,
        lpsz_volume_path_name: *mut u16,
        cch_buffer_length: u32,
    ) -> i32;

    fn GetVolumeInformationW(
        lp_root_path_name: *const u16,
        lp_volume_name_buffer: *mut u16,
        n_volume_name_size: u32,
        lp_volume_serial_number: *mut u32,
        lp_maximum_component_length: *mut u32,
        lp_file_system_flags: *mut u32,
        lp_file_system_name_buffer: *mut u16,
        n_file_system_name_size: u32,
    ) -> i32;
}

/// Queries Windows `GetVolumePathNameW` + `GetVolumeInformationW` to return the exact volume
/// filesystem name (e.g., `"NTFS"`, `"FAT32"`, `"exFAT"`).
#[cfg(windows)]
pub fn volume_filesystem_name(path: &Path) -> String {
    let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut vol_root = vec![0u16; wide_path.len().max(260)];
    let vol_root_len = u32::try_from(vol_root.len()).expect("volume path buffer fits in u32");

    // SAFETY: `wide_path` is NUL-terminated UTF-16 and `vol_root` is writable for `vol_root_len` u16s.
    let ok = unsafe { GetVolumePathNameW(wide_path.as_ptr(), vol_root.as_mut_ptr(), vol_root_len) };
    assert!(
        ok != 0,
        "GetVolumePathNameW failed for '{}': {}",
        path.display(),
        std::io::Error::last_os_error()
    );

    let mut fs_name = [0u16; 64];
    let fs_name_len = u32::try_from(fs_name.len()).expect("fs name buffer fits in u32");

    // SAFETY: `vol_root` is NUL-terminated UTF-16 written by `GetVolumePathNameW`,
    // `fs_name` is writable for `fs_name_len` u16s, and optional out pointers are NULL.
    let ok = unsafe {
        GetVolumeInformationW(
            vol_root.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name_len,
        )
    };
    assert!(
        ok != 0,
        "GetVolumeInformationW failed for '{}': {}",
        path.display(),
        std::io::Error::last_os_error()
    );

    let nul_pos = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    String::from_utf16_lossy(&fs_name[..nul_pos])
}
