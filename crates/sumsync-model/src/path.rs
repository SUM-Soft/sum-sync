//! Canonical, NFC-normalized relative paths (`RelPath`).

use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use unicode_normalization::UnicodeNormalization;

use crate::error::PathError;

/// A validated, NFC-normalized relative path shared across `sumsync-engine` and `sumsync-state`.
///
/// # Invariants
/// - Always `/` separated (even on Windows & SMB).
/// - Never empty, never starts with `/`, never ends with `/`.
/// - Never contains empty segments (`//`), `.`, `..`, or NUL (`\0`) bytes.
/// - Normalized to Unicode **NFC** on construction and deserialization.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    /// Constructs a validated, NFC-normalized `RelPath` from a `/`-separated string.
    ///
    /// Note: Backslashes (`\`) are NOT silently rewritten to `/` here because `\` is a
    /// legal filename character on POSIX filesystems (`ext4`) and must be preserved for
    /// cross-OS filename validation (`InvalidRemoteName` when targeting Windows/OneDrive).
    /// Use [`RelPath::from_segments`] when reading OS directory components, or
    /// [`RelPath::from_slash_or_backslash`] for Windows/SMB path strings.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, PathError> {
        let raw = raw.as_ref();
        if raw.is_empty() {
            return Err(PathError::Empty);
        }
        if raw.contains('\0') {
            return Err(PathError::NulByte);
        }
        if raw.starts_with('/') || raw.ends_with('/') {
            return Err(PathError::LeadingOrTrailingSlash);
        }

        let mut normalized = String::with_capacity(raw.len());
        for (idx, seg) in raw.split('/').enumerate() {
            if seg.is_empty() {
                return Err(PathError::EmptySegment);
            }
            if seg == "." || seg == ".." {
                return Err(PathError::DotSegment);
            }
            if idx > 0 {
                normalized.push('/');
            }
            normalized.extend(seg.nfc());
        }

        Ok(Self(normalized))
    }

    /// Constructs a `RelPath` from an iterator of individual path segments.
    ///
    /// Each segment is validated to be non-empty, free of `/` and NUL bytes, and not `.` or `..`.
    pub fn from_segments<I, S>(segments: I) -> Result<Self, PathError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut normalized = String::new();
        let mut count = 0usize;

        for seg in segments {
            let seg = seg.as_ref();
            if seg.is_empty() {
                return Err(PathError::EmptySegment);
            }
            if seg.contains('\0') {
                return Err(PathError::NulByte);
            }
            if seg.contains('/') {
                return Err(PathError::InvalidSegment {
                    segment: seg.to_owned(),
                    reason: "segment must not contain '/'".to_owned(),
                });
            }
            if seg == "." || seg == ".." {
                return Err(PathError::DotSegment);
            }
            if count > 0 {
                normalized.push('/');
            }
            normalized.extend(seg.nfc());
            count += 1;
        }

        if count == 0 {
            return Err(PathError::Empty);
        }

        Ok(Self(normalized))
    }

    /// Convenience constructor for Windows/SMB strings where `\` acts as a path separator.
    pub fn from_slash_or_backslash(raw: impl AsRef<str>) -> Result<Self, PathError> {
        let converted = raw.as_ref().replace('\\', "/");
        Self::new(converted)
    }

    /// Returns the canonical NFC-normalized `/` path slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterates over the individual path segments.
    pub fn segments(&self) -> std::str::Split<'_, char> {
        self.0.split('/')
    }

    /// Returns the number of segments (`"a"` -> 1, `"a/b"` -> 2).
    pub fn depth(&self) -> usize {
        self.0.bytes().filter(|&b| b == b'/').count() + 1
    }

    /// Returns the parent directory path, or `None` for top-level entries.
    pub fn parent(&self) -> Option<Self> {
        self.0.rfind('/').map(|idx| Self(self.0[..idx].to_owned()))
    }

    /// Returns all ancestor directory paths ordered shallowest-to-deepest (excluding `self`).
    ///
    /// Example: `"a/b/c.txt"` -> `["a", "a/b"]`.
    pub fn ancestors(&self) -> Vec<Self> {
        let mut out = Vec::new();
        for (idx, ch) in self.0.char_indices() {
            if ch == '/' {
                out.push(Self(self.0[..idx].to_owned()));
            }
        }
        out
    }

    /// Returns the final segment (file or directory name).
    pub fn file_name(&self) -> &str {
        match self.0.rfind('/') {
            Some(idx) => &self.0[idx + 1..],
            None => &self.0,
        }
    }

    /// Splits the final segment into `(stem, extension)` without the leading dot on the extension.
    ///
    /// Dotfiles without a second dot (e.g. `.gitignore`) treat the entire name as the stem
    /// with `None` extension, matching standard OS conventions.
    pub fn stem_and_extension(&self) -> (&str, Option<&str>) {
        let name = self.file_name();
        match name.rfind('.') {
            Some(idx) if idx > 0 && idx + 1 < name.len() => (&name[..idx], Some(&name[idx + 1..])),
            _ => (name, None),
        }
    }

    /// Returns `true` if `self` is strictly nested inside `ancestor` on a segment boundary.
    ///
    /// - `"a/b/c".is_descendant_of("a")` -> `true`
    /// - `"a/b".is_descendant_of("a/b")` -> `false`
    /// - `"ab/c".is_descendant_of("a")` -> `false`
    pub fn is_descendant_of(&self, ancestor: &Self) -> bool {
        self.0.len() > ancestor.0.len()
            && self.0.starts_with(&ancestor.0)
            && self.0.as_bytes()[ancestor.0.len()] == b'/'
    }

    /// Strips a leading directory prefix on a strict segment boundary.
    ///
    /// Returns `None` if `self` is not strictly a descendant of `prefix`.
    pub fn strip_prefix(&self, prefix: &Self) -> Option<Self> {
        if self.is_descendant_of(prefix) {
            Some(Self(self.0[prefix.0.len() + 1..].to_owned()))
        } else {
            None
        }
    }

    /// Joins a validated relative subpath onto `self`.
    pub fn join(&self, subpath: impl AsRef<str>) -> Result<Self, PathError> {
        let sub = Self::new(subpath)?;
        Ok(self.join_path(&sub))
    }

    /// Infallibly joins an already-validated [`RelPath`] onto `self`.
    ///
    /// Concatenating two NFC strings separated by ASCII `/` (combining class 0) is guaranteed
    /// to remain in NFC form.
    #[must_use]
    pub fn join_path(&self, sub: &Self) -> Self {
        let mut combined = String::with_capacity(self.0.len() + 1 + sub.0.len());
        combined.push_str(&self.0);
        combined.push('/');
        combined.push_str(&sub.0);
        Self(combined)
    }

    /// Returns a Unicode case-folded key (NFC-normalized) for case-collision checks and
    /// case-only rename detection.
    ///
    /// Applies full Unicode `C+F` case-folding rules on top of `char::to_lowercase()`
    /// (covering e.g. `ß`/`ẞ` -> `ss`, final sigma `ς` -> `σ`, long s `ſ` -> `s`,
    /// micro sign `µ` -> `μ`, kelvin `K` -> `k`, Turkish `İ` -> `i\u{0307}`, and
    /// Latin typographic ligatures `ﬀ`..`ﬆ`) and normalizes the result to NFC.
    pub fn case_folded(&self) -> String {
        let mut folded = String::with_capacity(self.0.len());
        for ch in self.0.chars() {
            match ch {
                '\u{00DF}' | '\u{1E9E}' => folded.push_str("ss"), // ß, ẞ
                '\u{03C2}' => folded.push('\u{03C3}'),            // final sigma ς -> σ
                '\u{017F}' => folded.push('s'),                   // long s ſ -> s
                '\u{00B5}' => folded.push('\u{03BC}'),            // micro sign µ -> μ
                '\u{212A}' => folded.push('k'),                   // Kelvin sign K -> k
                '\u{0130}' => folded.push_str("i\u{0307}"),       // Turkish İ -> i + combining dot
                '\u{FB00}' => folded.push_str("ff"),              // ﬀ
                '\u{FB01}' => folded.push_str("fi"),              // ﬁ
                '\u{FB02}' => folded.push_str("fl"),              // ﬂ
                '\u{FB03}' => folded.push_str("ffi"),             // ﬃ
                '\u{FB04}' => folded.push_str("ffl"),             // ﬄ
                '\u{FB05}' | '\u{FB06}' => folded.push_str("st"), // ﬅ, ﬆ
                other => {
                    for lower in other.to_lowercase() {
                        folded.push(lower);
                    }
                }
            }
        }
        folded.nfc().collect()
    }

    /// Returns `true` when `self` and `other` differ only in character casing.
    pub fn is_case_only_rename_of(&self, other: &Self) -> bool {
        self != other && self.case_folded() == other.case_folded()
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RelPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for RelPath {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl FromStr for RelPath {
    type Err = PathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<&str> for RelPath {
    type Error = PathError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for RelPath {
    type Error = PathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl Serialize for RelPath {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RelPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}
