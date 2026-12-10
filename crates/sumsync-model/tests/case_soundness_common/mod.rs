//! Shared NFC-distinct candidate pair corpus and one-sided soundness verifier for
//! cross-filesystem case-folding checks (`docs/SPEC.md` §10 Invariant **I6**).
//!
//! Safety property verified across Windows NTFS, Windows FAT32/exFAT VHDs, pure-Rust historical
//! legacy-NTFS `$UpCase` tables, and macOS case-insensitive APFS:
//!   `real_fs_collision(a, b) ==> model.paths_case_collide(a, b)`
//!
//! Pure zero-I/O helper module shared across all integration test binaries in `tests/`.

use sumsync_model::{EndpointCapabilities, RelPath};

/// Shared candidate filename pairs covering ASCII, Latin-1, German `ß`/`ẞ`/`ss`, Greek (including
/// final sigma `ς`, lunate sigma `ϲ`/`Ϲ`, ypogegrammeni `ῃ`/`ῌ`, prosgegrammeni `ι`/`Ι`, and
/// mathematical/symbol variants), Turkish `I`/`i`/`ı`/`İ`, Cyrillic, Kelvin `K`, Angstrom `Å`,
/// Cherokee (Unicode 8.0), Georgian Mtavruli (Unicode 11.0), non-BMP Deseret surrogate pairs,
/// ligatures, titlecase digraphs, Roman numerals, circled/fullwidth Latin, and historical
/// Windows XP/Vista/7 `$UpCase` edge cases.
///
/// Every pair MUST remain distinct after `RelPath` NFC normalization (`a != b`) so soundness tests
/// exercise `EndpointCapabilities::paths_case_collide` directly without relying on scanner-layer
/// `NormalizationCollision` handling.
pub const CASE_SOUNDNESS_PAIRS: &[(&str, &str)] = &[
    // ASCII & Latin-1
    ("Readme.md", "readme.md"),
    ("Caf\u{00e9}.txt", "CAF\u{00c9}.txt"),
    ("\u{00c5}.txt", "\u{00e5}.txt"), // Å / å
    ("\u{00ff}.txt", "\u{0178}.txt"), // ÿ / Ÿ
    // German sharp S (1-to-1 vs full folding boundary)
    ("Stra\u{00df}e.txt", "STRASSE.txt"),
    ("Ma\u{00df}e.txt", "Masse.txt"),
    ("Stra\u{00df}e.txt", "STRA\u{1e9e}E.txt"),
    ("\u{00df}.txt", "\u{1e9e}.txt"), // ß / ẞ
    // Greek & Coptic (final sigma, lunate sigma, polytonic & symbol variants)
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
    ("\u{03f2}.txt", "\u{03f9}.txt"), // ϲ / Ϲ (Vista/Win7+ $UpCase)
    ("\u{1fc3}.txt", "\u{1fcc}.txt"), // ῃ / ῌ (Vista inverted / Win7 fixed $UpCase)
    ("\u{1fbe}.txt", "\u{0399}.txt"), // ι / Ι (NFC: ι / Ι)
    ("\u{03d0}.txt", "\u{03b2}.txt"), // ϐ / β
    ("\u{03f5}.txt", "\u{03b5}.txt"), // ϵ / ε
    // Turkish dotted/dotless I
    ("\u{0130}.txt", "i.txt"),         // İ / i
    ("\u{0130}.txt", "I.txt"),         // İ / I
    ("\u{0130}.txt", "i\u{0307}.txt"), // İ / i + combining dot above (UnicodeFull / APFS)
    ("\u{0131}.txt", "i.txt"),         // ı / i
    ("\u{0131}.txt", "I.txt"),         // ı / I
    ("I.txt", "i.txt"),                // I / i
    ("\u{0130}.txt", "\u{0131}.txt"),  // İ / ı
    // Kelvin & Angstrom signs (singleton NFC -> ASCII/Latin-1)
    ("\u{212a}.txt", "k.txt"),        // K / k (NFC: K / k)
    ("\u{212b}.txt", "\u{00e5}.txt"), // Å / å (NFC: Å / å)
    // Latin Extended, titlecase digraphs, long s, micro, historical Win7/Vista $UpCase
    ("\u{017f}.txt", "s.txt"),        // ſ / s
    ("\u{00b5}.txt", "\u{03bc}.txt"), // µ / μ
    ("\u{01c4}.txt", "\u{01c5}.txt"), // Ǆ / ǅ
    ("\u{01c5}.txt", "\u{01c6}.txt"), // ǅ / ǆ
    ("\u{01c4}.txt", "\u{01c6}.txt"), // Ǆ / ǆ (XP/Vista/Win7 $UpCase)
    ("\u{023a}.txt", "\u{2c65}.txt"), // Ⱥ / ⱥ (Vista inverted / Win7 fixed $UpCase)
    ("\u{1d79}.txt", "\u{a77d}.txt"), // ᵹ / Ᵹ (Win7+ $UpCase)
    ("\u{1e9b}.txt", "\u{1e61}.txt"), // ẛ / ṡ
    // Cyrillic
    ("\u{0401}.txt", "\u{0451}.txt"), // Ё / ё
    (
        "\u{041f}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}.txt",
        "\u{041f}\u{0420}\u{0418}\u{0412}\u{0415}\u{0422}.txt",
    ), // Привет / ПРИВЕТ
    // Modern Unicode, non-BMP surrogate pairs, ligatures, symbols & fullwidth
    ("\u{13a0}.txt", "\u{ab70}.txt"), // Cherokee Ꭰ / ꭰ (Unicode 8.0)
    ("\u{1c90}.txt", "\u{10d0}.txt"), // Georgian Mtavruli Ა / ა (Unicode 11.0)
    ("\u{10400}.txt", "\u{10428}.txt"), // Deseret 𐐀 / 𐐨 (UTF-16 surrogate pair)
    ("\u{fb01}le.txt", "file.txt"),   // ligature ﬁle / file
    ("\u{fb00}.txt", "ff.txt"),       // ligature ﬀ / ff
    ("\u{2160}.txt", "\u{2170}.txt"), // Roman numeral Ⅰ / ⅰ
    ("\u{24b6}.txt", "\u{24d0}.txt"), // Circled Latin Ⓐ / ⓐ
    ("\u{ff21}.txt", "\u{ff41}.txt"), // Fullwidth Latin Ａ / ａ
];

/// Summary of an empirical or simulated one-sided soundness run.
#[derive(Debug)]
pub struct SoundnessReport<'a> {
    pub real_collisions: Vec<(&'a str, &'a str)>,
    pub safe_overdetections: Vec<(&'a str, &'a str)>,
}

/// Evaluates one-sided soundness over `pairs`:
///   `fs_collides(idx, a_raw, b_raw) ==> caps.paths_case_collide(a, b)`
///
/// Asserts that every pair stays distinct after `RelPath` NFC normalization (`a != b`), panics
/// immediately on any unsound miss, and logs both real collisions and safe over-detections.
pub fn verify_one_sided_soundness<'a, F>(
    fs_label: &str,
    caps: &EndpointCapabilities,
    pairs: &[(&'a str, &'a str)],
    mut fs_collides: F,
) -> SoundnessReport<'a>
where
    F: FnMut(usize, &str, &str) -> bool,
{
    let mut real_collisions = Vec::new();
    let mut safe_overdetections = Vec::new();

    for (idx, &(a_raw, b_raw)) in pairs.iter().enumerate() {
        let a = RelPath::new(a_raw).unwrap_or_else(|e| panic!("invalid RelPath {a_raw:?}: {e}"));
        let b = RelPath::new(b_raw).unwrap_or_else(|e| panic!("invalid RelPath {b_raw:?}: {e}"));
        assert_ne!(
            a, b,
            "Pair ({a_raw:?}, {b_raw:?}) collapsed to equal NFC RelPath '{a}'; \
             move NFC-equivalent pairs out of CASE_SOUNDNESS_PAIRS"
        );

        let real_collision = fs_collides(idx, a_raw, b_raw);
        let model_collision = caps.paths_case_collide(&a, &b);

        if real_collision {
            real_collisions.push((a_raw, b_raw));
            assert!(
                model_collision,
                "UNSOUND MODEL ({fs_label}): target merged raw {a_raw:?} and {b_raw:?} \
                 (NFC '{a}' / '{b}'), but paths_case_collide() under {:?} returned false!",
                caps.case_folding,
            );
        } else if model_collision {
            safe_overdetections.push((a_raw, b_raw));
        }
    }

    eprintln!(
        "{fs_label} one-sided soundness verified across {} NFC-distinct pairs.\n  \
         Real collisions (all caught by {:?}): {:?}\n  \
         Safe conservative CaseCollision over-detections: {:?}",
        pairs.len(),
        caps.case_folding,
        real_collisions,
        safe_overdetections,
    );

    SoundnessReport {
        real_collisions,
        safe_overdetections,
    }
}
