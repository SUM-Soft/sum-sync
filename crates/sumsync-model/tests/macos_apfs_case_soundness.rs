//! Empirical one-sided soundness test against a real case-insensitive macOS `APFS` volume.
//!
//! Safety property asserted on macOS (`macos-latest` CI and local macOS runs):
//!   `real_apfs_collision(a, b) ==> EndpointCapabilities::macos_apfs().paths_case_collide(a, b)`
//!
//! Asserts upfront that the test temp directory resides on an APFS volume (`statfs`
//! `f_fstypename == "apfs"`) AND passes a runtime case-insensitivity probe so this test can
//! never silently pass on a case-sensitive volume.
//!
//! Note: Lives in `tests/` (never `src/`), so `sumsync-model` remains 100% pure zero-I/O.

#![cfg(target_os = "macos")]

mod case_soundness_common;
#[path = "case_soundness_common/fs_probe.rs"]
mod fs_probe;

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use sumsync_model::EndpointCapabilities;

use case_soundness_common::{CASE_SOUNDNESS_PAIRS, verify_one_sided_soundness};
use fs_probe::{TempTestDir, fs_treats_as_same_file};

fn apfs_filesystem_type(path: &Path) -> String {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .unwrap_or_else(|e| panic!("temp path '{}' contains interior NUL: {e}", path.display()));

    // SAFETY: `libc::statfs` is a C POD struct for which all-zero bit patterns are valid.
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a writable `libc::statfs`.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut buf) };
    assert_eq!(
        rc,
        0,
        "statfs failed for '{}': {}",
        path.display(),
        std::io::Error::last_os_error()
    );

    let name_bytes: Vec<u8> = buf
        .f_fstypename
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| {
            #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
            {
                c as u8
            }
        })
        .collect();
    String::from_utf8_lossy(&name_bytes).to_ascii_lowercase()
}

#[test]
fn macos_apfs_one_sided_soundness() {
    let temp = TempTestDir::new_in(&std::env::temp_dir(), "macos_apfs_soundness");

    let fs_type = apfs_filesystem_type(&temp.0);
    assert_eq!(
        fs_type,
        "apfs",
        "Expected temp directory '{}' to reside on an APFS volume (`statfs` `f_fstypename == \"apfs\"`), got '{fs_type}'",
        temp.0.display()
    );

    // Upfront runtime case-insensitivity probe so this test can NEVER silently pass on a
    // case-sensitive APFS volume.
    assert!(
        fs_treats_as_same_file(&temp.0, 99_999, "CaseProbe.txt", "caseprobe.txt"),
        "Expected temp APFS directory '{}' to be case-insensitive; refusing to silently pass on a case-sensitive volume",
        temp.0.display()
    );

    let apfs = EndpointCapabilities::macos_apfs();
    let report = verify_one_sided_soundness(
        "macOS APFS (case-insensitive)",
        &apfs,
        CASE_SOUNDNESS_PAIRS,
        |idx, a_raw, b_raw| fs_treats_as_same_file(&temp.0, idx, a_raw, b_raw),
    );

    assert!(
        report.real_collisions.contains(&("Readme.md", "readme.md")),
        "expected ASCII case collision on case-insensitive macOS APFS"
    );
    assert!(
        report
            .real_collisions
            .contains(&("Caf\u{00e9}.txt", "CAF\u{00c9}.txt")),
        "expected Latin-1 accented case collision on case-insensitive macOS APFS"
    );
    assert!(
        !report.real_collisions.contains(&("\u{0131}.txt", "i.txt"))
            && !report
                .safe_overdetections
                .contains(&("\u{0131}.txt", "i.txt")),
        "locale-independent APFS and UnicodeFull must keep Turkish dotless ı distinct from ASCII i"
    );
}
