//! Empirical one-sided soundness test against a real Windows NTFS volume (`$UpCase`).
//!
//! Safety property asserted on Windows (`windows-latest` CI and local Windows runs):
//!   `real_ntfs_collision(a, b) ==> EndpointCapabilities::windows_ntfs().paths_case_collide(a, b)`
//!
//! Uses the shared NFC-distinct corpus from `case_soundness_common` so NTFS, FAT32, exFAT,
//! historical legacy-NTFS, and macOS APFS soundness checks stay consistent.
//!
//! The test first queries `GetVolumePathNameW` + `GetVolumeInformationW` and asserts the temp
//! volume filesystem is strictly `"NTFS"` so it never silently tests `ReFS` (Dev Drive) or FAT32.
//!
//! Note: Lives in `tests/` (never `src/`), so `sumsync-model` remains 100% pure zero-I/O.

#![cfg(windows)]

mod case_soundness_common;
#[path = "case_soundness_common/fs_probe.rs"]
mod fs_probe;

use sumsync_model::{EndpointCapabilities, RelPath};

use case_soundness_common::{CASE_SOUNDNESS_PAIRS, verify_one_sided_soundness};
use fs_probe::{TempTestDir, fs_treats_as_same_file, volume_filesystem_name};

#[test]
fn windows_ntfs_upcase_one_sided_soundness() {
    let temp = TempTestDir::new_in(&std::env::temp_dir(), "ntfs_upcase");
    let fs_name = volume_filesystem_name(&temp.0);
    assert_eq!(
        fs_name,
        "NTFS",
        "Expected temp directory '{}' to reside on an NTFS volume (not ReFS/Dev Drive/FAT32), got '{fs_name}'",
        temp.0.display()
    );

    let ntfs = EndpointCapabilities::windows_ntfs();
    let report = verify_one_sided_soundness(
        &format!("Windows NTFS ({fs_name}) $UpCase"),
        &ntfs,
        CASE_SOUNDNESS_PAIRS,
        |idx, a_raw, b_raw| fs_treats_as_same_file(&temp.0, idx, a_raw, b_raw),
    );

    assert!(
        report.real_collisions.contains(&("Readme.md", "readme.md")),
        "expected ASCII case collision on real Windows NTFS"
    );
    assert!(
        report
            .real_collisions
            .contains(&("Caf\u{00e9}.txt", "CAF\u{00c9}.txt")),
        "expected Latin-1 accented case collision on real Windows NTFS"
    );

    assert!(
        !report
            .safe_overdetections
            .contains(&("Stra\u{00df}e.txt", "STRASSE.txt")),
        "German ß/SS must not appear in safe_overdetections under UnicodeSimple"
    );
    assert!(
        !report
            .safe_overdetections
            .contains(&("Ma\u{00df}e.txt", "Masse.txt")),
        "German ß/ss must not appear in safe_overdetections under UnicodeSimple"
    );

    // Explicitly confirm the core German pairs are distinct on real NTFS AND not false-flagged
    assert!(!fs_treats_as_same_file(
        &temp.0,
        10_000,
        "Stra\u{00df}e.txt",
        "STRASSE.txt"
    ));
    assert!(!fs_treats_as_same_file(
        &temp.0,
        10_001,
        "Ma\u{00df}e.txt",
        "Masse.txt"
    ));
    assert!(!ntfs.paths_case_collide(
        &RelPath::new("Stra\u{00df}e.txt").unwrap(),
        &RelPath::new("STRASSE.txt").unwrap()
    ));
    assert!(!ntfs.paths_case_collide(
        &RelPath::new("Ma\u{00df}e.txt").unwrap(),
        &RelPath::new("Masse.txt").unwrap()
    ));
}

#[test]
fn windows_ntfs_allows_nfc_equivalent_raw_siblings() {
    // Demonstrates empirically that real NTFS does NOT NFC-normalize filenames, so raw
    // canonical-equivalent pairs coexist as distinct files on Windows NTFS while `RelPath`
    // collapses them to the same NFC path. Scanner-layer `ScanIssue::NormalizationCollision`
    // enforcement on Windows is gated in `sumsync-storage` (`LocalEndpoint`, v0.1).
    let temp = TempTestDir::new_in(&std::env::temp_dir(), "ntfs_nfc_siblings");
    let fs_name = volume_filesystem_name(&temp.0);
    assert_eq!(fs_name, "NTFS");

    let nfc_pairs: &[(&str, &str)] = &[
        ("Caf\u{00e9}.txt", "Cafe\u{0301}.txt"), // NFC vs NFD
        ("\u{212a}.txt", "K.txt"),               // Kelvin K vs K
        ("\u{212b}.txt", "\u{00c5}.txt"),        // Angstrom Å vs Å
        ("\u{1fbe}.txt", "\u{03b9}.txt"),        // Greek prosgegrammeni ι vs ι
    ];

    for (idx, &(a_raw, b_raw)) in nfc_pairs.iter().enumerate() {
        let a = RelPath::new(a_raw).unwrap();
        let b = RelPath::new(b_raw).unwrap();
        assert_eq!(a, b, "expected NFC equivalence for ({a_raw:?}, {b_raw:?})");
        assert!(
            !fs_treats_as_same_file(&temp.0, idx, a_raw, b_raw),
            "expected Windows NTFS to store raw canonical-equivalent names ({a_raw:?}, {b_raw:?}) as distinct siblings"
        );
    }
}
