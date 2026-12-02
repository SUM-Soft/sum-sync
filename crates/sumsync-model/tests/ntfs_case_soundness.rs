//! Empirical one-sided soundness test against a real Windows NTFS volume (`$UpCase`).
//!
//! Safety property asserted on Windows (`windows-latest` CI and local Windows runs):
//!   `real_ntfs_collision(a, b) ==> EndpointCapabilities::windows_ntfs().paths_case_collide(a, b)`
//!
//! If the model flags a collision that real NTFS treats as distinct (e.g., Kelvin sign `K` vs `k`),
//! that is a safe conservative over-detection and is logged rather than treated as a failure.
//! Conversely, if real NTFS merges two filenames while our model predicts no collision, that is a
//! dangerous under-detection (overwrite risk) and FAILS this test immediately.
//!
//! Note: Lives in `tests/` (never `src/`), so `sumsync-model` remains 100% pure zero-I/O.

#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use sumsync_model::{EndpointCapabilities, RelPath};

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

fn ntfs_treats_as_same_file(base_dir: &std::path::Path, idx: usize, a: &str, b: &str) -> bool {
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
    let ntfs = EndpointCapabilities::windows_ntfs();

    let pairs: &[(&str, &str)] = &[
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
        ("\u{212a}.txt", "K.txt"),        // Kelvin K / K (NFC: K == K)
        ("\u{212b}.txt", "\u{00c5}.txt"), // Angstrom Å / Å (NFC: Å == Å)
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
        ("\u{1fbe}.txt", "\u{03b9}.txt"), // Greek prosgegrammeni ι / ι
        ("\u{2160}.txt", "\u{2170}.txt"), // Roman numeral Ⅰ / ⅰ
        ("\u{24b6}.txt", "\u{24d0}.txt"), // Circled Latin Ⓐ / ⓐ
        ("\u{ff21}.txt", "\u{ff41}.txt"), // Fullwidth Latin Ａ / ａ
        ("\u{1e9b}.txt", "\u{1e61}.txt"), // Latin long s with dot ẛ / ṡ
        ("\u{03d0}.txt", "\u{03b2}.txt"), // Greek beta symbol ϐ / β
        ("\u{03f5}.txt", "\u{03b5}.txt"), // Greek lunate epsilon ϵ / ε
    ];

    let mut safe_case_overdetections = Vec::new();
    let mut safe_nfc_overdetections = Vec::new();
    let mut real_collisions = Vec::new();

    for (idx, &(a_raw, b_raw)) in pairs.iter().enumerate() {
        let a = RelPath::new(a_raw).unwrap();
        let b = RelPath::new(b_raw).unwrap();
        // Test the RAW filenames directly on real Windows NTFS (not pre-normalized NFC).
        let real_collision = ntfs_treats_as_same_file(&temp.0, idx, a_raw, b_raw);
        let model_nfc_collision = a == b;
        let model_case_collision = ntfs.paths_case_collide(&a, &b);
        let model_collision = model_nfc_collision || model_case_collision;

        if real_collision {
            real_collisions.push((a_raw, b_raw));
            assert!(
                model_collision,
                "UNSOUND MODEL: real Windows NTFS merged raw '{a_raw}' and '{b_raw}' (NFC '{a}' / '{b}'), but windows_ntfs() predicted NO collision!"
            );
        } else if model_nfc_collision {
            safe_nfc_overdetections.push((a_raw, b_raw));
        } else if model_case_collision {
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
        "NTFS $UpCase one-sided soundness verified across {} pairs.\n  Real NTFS collisions (all caught by model): {:?}\n  Safe conservative CaseCollision over-detections: {:?}\n  Safe NFC NormalizationCollision over-detections: {:?}",
        pairs.len(),
        real_collisions,
        safe_case_overdetections,
        safe_nfc_overdetections,
    );
}
