//! Empirical one-sided soundness test against a real Windows NTFS volume (`$UpCase`).
//!
//! Safety property asserted on Windows (`windows-latest` CI and local Windows runs):
//!   `real_ntfs_collision(a, b) ==> EndpointCapabilities::windows_ntfs().paths_case_collide(a, b)`
//!
//! Only pairs that remain distinct after `RelPath` NFC normalization (`a != b`) are tested in the
//! case-folding soundness loop so this test relies solely on `paths_case_collide` (with zero
//! assumptions about scanner-layer `NormalizationCollision` handling, which is gated separately in
//! `LocalEndpoint` / `v0.1`).
//!
//! The test first queries `GetVolumePathNameW` + `GetVolumeInformationW` and asserts the temp
//! volume filesystem is strictly `"NTFS"` so it never silently tests `ReFS` (Dev Drive) or FAT32.
//!
//! Note: Lives in `tests/` (never `src/`), so `sumsync-model` remains 100% pure zero-I/O.

#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use sumsync_model::{EndpointCapabilities, RelPath};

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

fn volume_filesystem_name(path: &Path) -> String {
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

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("sumsync_{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir on NTFS");
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ntfs_treats_as_same_file(base_dir: &Path, idx: usize, a: &str, b: &str) -> bool {
    let sub = base_dir.join(format!("pair_{idx}"));
    fs::create_dir_all(&sub).expect("create pair subdir");

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sub.join(a))
        .unwrap_or_else(|e| panic!("failed creating first file '{a}': {e}"));

    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sub.join(b))
    {
        Ok(_) => false,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => true,
        Err(err) => panic!("unexpected OS error creating second file '{b}' after '{a}': {err}"),
    }
}

#[test]
fn windows_ntfs_upcase_one_sided_soundness() {
    let temp = TempTestDir::new("ntfs_upcase");
    let fs_name = volume_filesystem_name(&temp.0);
    assert_eq!(
        fs_name,
        "NTFS",
        "Expected temp directory '{}' to reside on an NTFS volume (not ReFS/Dev Drive/FAT32), got '{fs_name}'",
        temp.0.display()
    );

    let ntfs = EndpointCapabilities::windows_ntfs();

    // Every pair here MUST remain distinct after RelPath NFC normalization (`a != b`)
    // so this test validates `paths_case_collide` directly without relying on scanner-layer
    // `NormalizationCollision` detection.
    let case_pairs: &[(&str, &str)] = &[
        ("Readme.md", "readme.md"),
        ("Caf\u{00e9}.txt", "CAF\u{00c9}.txt"),
        ("Stra\u{00df}e.txt", "STRASSE.txt"),
        ("Ma\u{00df}e.txt", "Masse.txt"),
        ("Stra\u{00df}e.txt", "STRA\u{1e9e}E.txt"),
        ("\u{00df}.txt", "\u{1e9e}.txt"), // ß / ẞ
        (
            "\u{038c}\u{0394}\u{039f}\u{03a3}.txt",
            "\u{03cc}\u{03b4}\u{03bf}\u{03c2}.txt",
        ), // ΌΔΟΣ / όδος
        (
            "\u{03cc}\u{03b4}\u{03bf}\u{03c2}.txt",
            "\u{03cc}\u{03b4}\u{03bf}\u{03c3}.txt",
        ), // όδος / όδοσ
        ("\u{03a3}.txt", "\u{03c3}.txt"), // Σ / σ
        ("\u{03a3}.txt", "\u{03c2}.txt"), // Σ / ς
        ("\u{03c3}.txt", "\u{03c2}.txt"), // σ / ς
        ("\u{0130}.txt", "i.txt"),        // İ / i
        ("\u{0130}.txt", "I.txt"),        // İ / I
        ("\u{0131}.txt", "i.txt"),        // ı / i
        ("\u{0131}.txt", "I.txt"),        // ı / I
        ("I.txt", "i.txt"),               // I / i
        ("\u{0130}.txt", "\u{0131}.txt"), // İ / ı
        ("\u{212a}.txt", "k.txt"),        // Kelvin K / k (NFC: K / k)
        ("\u{212b}.txt", "\u{00e5}.txt"), // Angstrom Å / å (NFC: Å / å)
        ("\u{00c5}.txt", "\u{00e5}.txt"), // Å / å
        ("\u{017f}.txt", "s.txt"),        // long s ſ / s
        ("\u{00b5}.txt", "\u{03bc}.txt"), // micro µ / Greek μ
        ("\u{13a0}.txt", "\u{ab70}.txt"), // Cherokee Ꭰ / ꭰ (Unicode 8.0)
        ("\u{1c90}.txt", "\u{10d0}.txt"), // Georgian Mtavruli Ა / ა (Unicode 11.0)
        ("\u{10400}.txt", "\u{10428}.txt"), // Deseret 𐐀 / 𐐨 (surrogate pair)
        ("\u{fb01}le.txt", "file.txt"),   // ligature ﬁle / file
        ("\u{01c4}.txt", "\u{01c5}.txt"), // Latin DZ Ǆ / ǅ (titlecase digraph)
        ("\u{01c5}.txt", "\u{01c6}.txt"), // Latin Dz ǅ / ǆ
        ("\u{0401}.txt", "\u{0451}.txt"), // Cyrillic Ё / ё
        ("\u{1fbe}.txt", "\u{0399}.txt"), // Greek prosgegrammeni ι / Ι
        ("\u{2160}.txt", "\u{2170}.txt"), // Roman numeral Ⅰ / ⅰ
        ("\u{24b6}.txt", "\u{24d0}.txt"), // Circled Latin Ⓐ / ⓐ
        ("\u{ff21}.txt", "\u{ff41}.txt"), // Fullwidth Latin Ａ / ａ
        ("\u{1e9b}.txt", "\u{1e61}.txt"), // Latin long s with dot ẛ / ṡ
        ("\u{03d0}.txt", "\u{03b2}.txt"), // Greek beta symbol ϐ / β
        ("\u{03f5}.txt", "\u{03b5}.txt"), // Greek lunate epsilon ϵ / ε
    ];

    let mut safe_case_overdetections = Vec::new();
    let mut real_collisions = Vec::new();

    for (idx, &(a_raw, b_raw)) in case_pairs.iter().enumerate() {
        let a = RelPath::new(a_raw).unwrap();
        let b = RelPath::new(b_raw).unwrap();
        assert_ne!(
            a, b,
            "Pair ({a_raw:?}, {b_raw:?}) collapsed to equal NFC RelPath '{a}'; move NFC-equivalent pairs out of case_pairs"
        );

        let real_collision = ntfs_treats_as_same_file(&temp.0, idx, a_raw, b_raw);
        let model_collision = ntfs.paths_case_collide(&a, &b);

        if real_collision {
            real_collisions.push((a_raw, b_raw));
            assert!(
                model_collision,
                "UNSOUND MODEL: real Windows NTFS merged raw '{a_raw}' and '{b_raw}' (NFC '{a}' / '{b}'), but windows_ntfs().paths_case_collide() returned false!"
            );
        } else if model_collision {
            safe_case_overdetections.push((a_raw, b_raw));
        }
    }

    // Explicitly confirm the core German pairs are distinct on real NTFS AND not false-flagged
    assert!(!ntfs_treats_as_same_file(
        &temp.0,
        10_000,
        "Stra\u{00df}e.txt",
        "STRASSE.txt"
    ));
    assert!(!ntfs_treats_as_same_file(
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

    eprintln!(
        "NTFS ({fs_name}) $UpCase one-sided soundness verified across {} NFC-distinct pairs.\n  Real NTFS collisions (all caught by paths_case_collide): {:?}\n  Safe conservative CaseCollision over-detections: {:?}",
        case_pairs.len(),
        real_collisions,
        safe_case_overdetections,
    );
}

#[test]
fn windows_ntfs_allows_nfc_equivalent_raw_siblings() {
    // Demonstrates empirically that real NTFS does NOT NFC-normalize filenames, so raw
    // canonical-equivalent pairs coexist as distinct files on Windows NTFS while `RelPath`
    // collapses them to the same NFC path. Scanner-layer `ScanIssue::NormalizationCollision`
    // enforcement on Windows is gated in `sumsync-storage` (`LocalEndpoint`, v0.1).
    let temp = TempTestDir::new("ntfs_nfc_siblings");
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
            !ntfs_treats_as_same_file(&temp.0, idx, a_raw, b_raw),
            "expected Windows NTFS to store raw canonical-equivalent names ({a_raw:?}, {b_raw:?}) as distinct siblings"
        );
    }
}
