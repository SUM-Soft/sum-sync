//! Empirical one-sided soundness tests against real Windows `FAT32` and `exFAT` VHD volumes.
//!
//! Safety property asserted on `windows-latest` CI (and local elevated runs via
//! `scripts/verify-vhd-case-soundness.ps1`):
//!   `real_fs_collision(a, b) ==> EndpointCapabilities::fat32_usb().paths_case_collide(a, b)`
//!
//! ## Windows FAT32 8.3 OEM Best-Fit Aliasing Boundary
//! On Windows `FAT32` (`fastfat.sys`), filenames fitting 8.3 length limits (stem `<= 8`, ext `<= 3`)
//! or all-ASCII LFNs are also indexed in the host-codepage OEM short-name namespace via
//! `RtlUpcaseUnicodeStringToCountedOemString`. Under US-English OEM CP437 (`windows-latest`),
//! characters not in CP437 such as Turkish `İ` (`U+0130`) and `ı` (`U+0131`) best-fit map to
//! ASCII `'I'`, so bare 8.3 names like `İ.txt`, `ı.txt`, `i.txt`, and `I.txt` all collide on the
//! host-locale-dependent 8.3 short name `I.TXT` — even though FAT32's Unicode LFN case-folding
//! table (`l_intl.nls`, `Up(Down(name))`) keeps them distinct. Because `EndpointCapabilities`
//! models locale-independent Unicode case folding (`CaseFoldingMode::UnicodeSimple`) rather than
//! host-OS OEM best-fit codepage tables (and `LocalEndpoint` fails closed at runtime on any OS
//! aliasing), the `FAT32` harness prefixes probed corpus names with `FAT32_LFN_PROBE_PREFIX`
//! (`> 8` chars with a caseless non-BMP scalar `U+1F4C4` unmappable in every Windows OEM codepage)
//! to bypass `fastfat.sys`'s 8.3 OEM / all-ASCII `RootOemNode` fast paths and exercise true FAT32
//! LFN Unicode case folding cleanly. `exFAT` has no 8.3 short names or OEM codepage and is probed
//! directly with the unprefixed shared corpus.
//!
//! Tests are marked `#[ignore]` and require explicit opt-in mount-root environment variables
//! (`SUMSYNC_FAT32_TEST_ROOT` and `SUMSYNC_EXFAT_TEST_ROOT`) so normal non-admin
//! `cargo test --workspace` runs never fail or require elevation, while explicit CI execution
//! (`cargo test -p sumsync-model --locked --test windows_vhd_case_soundness -- --ignored`)
//! fails loudly if a VHD root is missing or formatted with the wrong filesystem.
//!
//! Note: Lives in `tests/` (never `src/`), so `sumsync-model` remains 100% pure zero-I/O.

#![cfg(windows)]

mod case_soundness_common;
#[path = "case_soundness_common/fs_probe.rs"]
mod fs_probe;

use std::path::{Path, PathBuf};

use sumsync_model::{EndpointCapabilities, RelPath};

use case_soundness_common::{CASE_SOUNDNESS_PAIRS, SoundnessReport, verify_one_sided_soundness};
use fs_probe::{TempTestDir, fs_treats_as_same_file, volume_filesystem_name};

/// Prefix for `FAT32` LFN probing: `> 8` UTF-16 code units plus a caseless non-BMP symbol
/// (`U+1F4C4`, zero NFC decomposition and unmappable in every Windows OEM codepage) so
/// `fastfat.sys` skips 8.3 OEM best-fit matching and `RootOemNode` all-ASCII caching and compares
/// strictly via FAT32 Unicode LFN case folding.
const FAT32_LFN_PROBE_PREFIX: &str = "lfn_probe_\u{1f4c4}_";

fn resolve_verified_vhd_root(env_var: &str, expected_fs: &str) -> PathBuf {
    let root_raw = std::env::var(env_var).unwrap_or_else(|_| {
        panic!(
            "Environment variable {env_var} must be set to a mounted {expected_fs} VHD root \
             (run via scripts/verify-vhd-case-soundness.ps1 or mount a {expected_fs} volume)"
        )
    });
    assert!(
        !root_raw.trim().is_empty(),
        "Environment variable {env_var} is set but empty; expected a mounted {expected_fs} root"
    );

    let root = PathBuf::from(root_raw);
    assert!(
        root.is_dir(),
        "{env_var} points to '{}' which does not exist or is not a directory",
        root.display()
    );

    let fs_name = volume_filesystem_name(&root);
    assert_eq!(
        fs_name,
        expected_fs,
        "Expected {env_var}='{}' to reside on a '{expected_fs}' volume (via GetVolumeInformationW), got '{fs_name}'",
        root.display()
    );
    root
}

fn assert_vhd_report_expectations(
    temp_dir: &Path,
    fs_label: &str,
    fat_caps: &EndpointCapabilities,
    report: &SoundnessReport<'_>,
    lfn_prefix: Option<&str>,
) {
    let apply_pfx = |name: &str| match lfn_prefix {
        Some(pfx) => format!("{pfx}{name}"),
        None => name.to_owned(),
    };
    let readme_u = apply_pfx("Readme.md");
    let readme_l = apply_pfx("readme.md");
    let cafe_l = apply_pfx("Caf\u{00e9}.txt");
    let cafe_u = apply_pfx("CAF\u{00c9}.txt");
    let strasse_eszett = apply_pfx("Stra\u{00df}e.txt");
    let strasse_ss = apply_pfx("STRASSE.txt");
    let masse_eszett = apply_pfx("Ma\u{00df}e.txt");
    let masse_ss = apply_pfx("Masse.txt");

    assert!(
        report
            .real_collisions
            .contains(&(readme_u.as_str(), readme_l.as_str())),
        "expected ASCII case collision on real {fs_label}"
    );
    assert!(
        report
            .real_collisions
            .contains(&(cafe_l.as_str(), cafe_u.as_str())),
        "expected Latin-1 accented case collision on real {fs_label}"
    );
    assert!(
        !report
            .safe_overdetections
            .contains(&(strasse_eszett.as_str(), strasse_ss.as_str())),
        "German ß/SS must not appear in safe_overdetections under fat32_usb() UnicodeSimple"
    );
    assert!(
        !report
            .safe_overdetections
            .contains(&(masse_eszett.as_str(), masse_ss.as_str())),
        "German ß/ss must not appear in safe_overdetections under fat32_usb() UnicodeSimple"
    );

    // Confirm bare (unprefixed) German 1-to-1 pairs stay distinct on real FAT32/exFAT AND are not
    // false-flagged by fat32_usb().
    assert!(!fs_treats_as_same_file(
        temp_dir,
        10_000,
        "Stra\u{00df}e.txt",
        "STRASSE.txt"
    ));
    assert!(!fs_treats_as_same_file(
        temp_dir,
        10_001,
        "Ma\u{00df}e.txt",
        "Masse.txt"
    ));
    assert!(!fat_caps.paths_case_collide(
        &RelPath::new("Stra\u{00df}e.txt").unwrap(),
        &RelPath::new("STRASSE.txt").unwrap()
    ));
    assert!(!fat_caps.paths_case_collide(
        &RelPath::new("Ma\u{00df}e.txt").unwrap(),
        &RelPath::new("Masse.txt").unwrap()
    ));
}

fn verify_vhd_filesystem(env_var: &str, expected_fs: &str, prefix: &str, lfn_prefix: Option<&str>) {
    let root = resolve_verified_vhd_root(env_var, expected_fs);
    let temp = TempTestDir::new_in(&root, prefix);
    let fat_caps = EndpointCapabilities::fat32_usb();

    let owned_pairs: Vec<(String, String)> = CASE_SOUNDNESS_PAIRS
        .iter()
        .map(|&(a, b)| match lfn_prefix {
            Some(pfx) => (format!("{pfx}{a}"), format!("{pfx}{b}")),
            None => (a.to_owned(), b.to_owned()),
        })
        .collect();
    let pair_refs: Vec<(&str, &str)> = owned_pairs
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();

    let fs_label = if lfn_prefix.is_some() {
        format!("Windows {expected_fs} VHD (LFN)")
    } else {
        format!("Windows {expected_fs} VHD")
    };
    let report =
        verify_one_sided_soundness(&fs_label, &fat_caps, &pair_refs, |idx, a_raw, b_raw| {
            fs_treats_as_same_file(&temp.0, idx, a_raw, b_raw)
        });

    assert_vhd_report_expectations(&temp.0, &fs_label, &fat_caps, &report, lfn_prefix);
}

#[test]
#[ignore = "requires mounted FAT32 VHD via SUMSYNC_FAT32_TEST_ROOT (run by windows-latest CI)"]
fn windows_fat32_vhd_one_sided_soundness() {
    verify_vhd_filesystem(
        "SUMSYNC_FAT32_TEST_ROOT",
        "FAT32",
        "fat32_vhd",
        Some(FAT32_LFN_PROBE_PREFIX),
    );
}

#[test]
#[ignore = "requires mounted exFAT VHD via SUMSYNC_EXFAT_TEST_ROOT (run by windows-latest CI)"]
fn windows_exfat_vhd_one_sided_soundness() {
    verify_vhd_filesystem("SUMSYNC_EXFAT_TEST_ROOT", "exFAT", "exfat_vhd", None);
}
