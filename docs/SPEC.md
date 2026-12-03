# SumSync — Technical Architecture & Specification (`SPEC.md` v0.3.3)

> **Version:** 0.3.3 (Endpoint-Driven Case Folding & Single-Source Capabilities)  
> **Brand:** SUMsoft Solutions (`sumsoftsolutions.com`)  
> **Scope:** `v0.1` Local CLI Core -> `v0.2` Hardening & Crash Recovery -> `v0.3` OneDrive Personal -> `v0.4` OneDrive Business/SharePoint -> `v0.5` NAS & Cloud Backends (SMB/SFTP/S3/WebDAV)  
> **Core Principle:** **Zero silent data loss.** All sync planning is pure, deterministic, auditable, previewable, and protected by safety guardrails before any I/O occurs.

---

## 1. Design Philosophy & Hard Constraints

1. **100% Native Rust Core:** No Go (`librclone`), no external C/Go system runtime dependencies (`libsmbclient`, `libssh2`, OpenSSL). Use `rustls`, pure-Rust protocol clients, and `rusqlite` with `bundled` (which compiles the embedded SQLite amalgamation directly, requiring no system SQLite library; note that cross-compiling to `musl`/Android still requires a C cross-compiler such as `zig cc` or Android NDK) so cross-compilation to Linux (`gnu`/`musl`), Windows, macOS, Android, and iOS stays clean.
2. **Pure Core, Thin I/O Shell:** Reconciliation, scanning, diff planning, safety gating, execution, and state persistence are strictly decoupled:
   ```text
   [0. Lock, Fence & Reconcile] -> [1. Scan Left & Right] -> [2. Pure 3-Way Planner] -> [3. Safety & Preview Gate] -> [4. Journaled Executor]
       (OS Lock + Recovery)            (Async I/O)            (Zero I/O, Pure Rust)       (Circuit Breakers + UI)      (Atomic + Verified)
   ```
3. **Linux First-Class:** Headless CLI & `systemd`-friendly daemon run 100% of the core engine—no display server required (any frontend stays a thin shell over the same crates).
4. **Cross-OS Correctness:** Explicit handling of case-sensitivity (`ext4` vs `NTFS`/OneDrive), case-only renames, timestamp granularity (`FAT32` 2s vs `NTFS`/`ext4`), Unicode normalization (`NFC` + NFC collision detection), full Unicode case folding (`icu_casemap`), Windows long paths (`\\?\`) and reserved device names, symlink containment, and OneDrive filename/path-length rules.
5. **Safe-by-Default Execution:** Dry-run planning (`sumsync plan`) is the default workflow. Unattended/automated runs NEVER perform destructive actions when any `SafetyViolation` or blocking `PlanIssue` exists, or when unattended deletes are not explicitly enabled.
6. **Simulation-Verified:** Every sync invariant (**I1–I12**) is continuously verified via deterministic in-memory chaos simulation (`MemoryEndpoint` + `proptest`) on local & simulated endpoints **before** touching real cloud APIs, complemented by real OS integration tests on Linux (`ext4`) and Windows (`NTFS`). *(Property-based testing provides strong empirical assurance across adversarial interleavings, not a formal mathematical proof.)*

---

## 2. Repository Layout, Cargo Workspace & Dependency Rules

### 2.1 Cargo Workspace Layout (`sum-sync/`)

```text
sum-sync/                             # Public repository (MIT OR Apache-2.0)
├── Cargo.toml                        # Workspace root (edition = "2024", MSRV >= 1.85)
├── LICENSE-MIT
├── LICENSE-APACHE
├── README.md
├── CONTRIBUTING.md
├── docs/
│   ├── ARCHITECTURE.md               # High-level technical architecture & safety guarantees
│   └── SPEC.md                       # This specification (canonical engineering contract)
├── crates/
│   ├── sumsync-model/                # Pure domain types, RelPath, policies, capabilities, audit (NO I/O)
│   ├── sumsync-engine/               # Pure 3-way planner, rename/ancestor/subtree passes, guards (NO I/O)
│   ├── sumsync-state/                # SQLite WAL (FULL), migrations, fencing locks, baseline, journal, audit
│   ├── sumsync-storage/              # StorageEndpoint trait, MemoryEndpoint (chaos), LocalEndpoint
│   ├── sumsync-runner/               # OS lock, reconciliation, delta merge, concurrent executor, versioning
│   ├── sumsync-onedrive/             # Microsoft Graph API (PKCE + Device Code, /delta, QuickXorHash)
│   └── sumsync-remote/               # Pure-Rust NAS/Cloud: SFTP (russh-sftp), SMB2/3 (smb2), S3/WebDAV (opendal)
└── apps/
    └── sumsync-cli/                  # Headless CLI + daemon mode (`sumsync` binary)
```

### 2.2 Strict Dependency DAG (Enforced by Code Review & CI)
- `sumsync-model` depends ONLY on: `serde`, `thiserror`, `unicode-normalization`, `icu_casemap` (official Unicode Consortium ICU4X full case folding, `no_std`, zero I/O, MSRV 1.85 compatible via Cargo resolver 3), `globset` (**NO** async runtime, **NO** I/O, **NO** `std::fs`).
- `sumsync-engine` depends ONLY on: `sumsync-model` (**NO** `tokio`, **NO** `std::fs`, **NO** network, **NO** SQLite).
- `sumsync-storage` depends on: `sumsync-model`, `tokio`, `blake3`, `bytes`, `async-trait`, `filetime`, `secrecy` (for `ResumeContext`, plus a shared `SecretStore` trait implemented once for keyring + headless Argon2id/keyfile vault access).
- `sumsync-state` depends on: `sumsync-model`, `rusqlite` (`bundled`), `serde_json`.
- `sumsync-runner` depends on: `sumsync-model`, `sumsync-engine`, `sumsync-state`, `sumsync-storage`, `tokio`, `tokio-util` (`CancellationToken`), `blake3`, `uuid`, `tracing`, `fs4` (actively maintained fork of `fs2`, or `std::fs::File::try_lock` if MSRV is bumped to 1.89), `chacha20poly1305`, `secrecy`, `rand` / `getrandom` (12-byte CSPRNG AEAD nonces).
- `sumsync-onedrive` depends on: `sumsync-model`, `sumsync-storage`, `reqwest` (`rustls-tls`), `secrecy`, `keyring`. *(Does **NOT** depend on `sumsync-state`! Uses the shared `SecretStore` trait.)*
- `sumsync-remote` depends on: `sumsync-model`, `sumsync-storage`, `russh`, `russh-sftp`, `smb2`/`smb`, `opendal`, `secrecy`. *(Uses the shared `SecretStore` trait.)*

---

## 3. Core Domain Model (`sumsync-model`)

### 3.1 Normalized Relative Paths (`RelPath`)
All internal paths inside `sumsync-engine` and `sumsync-state` MUST be represented as `RelPath`:
- Always `/` separated (even on Windows & SMB).
- Never empty, never starts with `/` or ends with `/`, never contains empty segments (`//`), `.`, `..`, or NUL (`\0`) bytes.
- Unicode normalized to **NFC** upon construction and deserialization.
- Endpoint-configured case folding via `CaseFoldingMode` (`None` on `ext4`; 1-to-1 `UnicodeSimple` `C+S` via compile-time shared `icu_casemap::CaseMapper` on known 1-to-1 endpoints NTFS/FAT32/OneDrive so distinct German names like `Straße.txt`/`STRASSE.txt` and `Maße.txt`/`Masse.txt` do NOT trigger false `CaseCollision` errors; conservative `UnicodeFull` `C+F` on `macos_apfs` and server-dependent remote endpoints like SMB NAS, SFTP, and WebDAV — with `probe_root` dynamically probing case sensitivity when writable and falling back conservatively to `UnicodeFull` if probing is unavailable), exposed through `EndpointCapabilities::case_fold(&self, path)` / `paths_case_collide(&self, a, b)` / `is_case_only_rename(&self, from, to)` (plus `RelPath::case_folded_full()`, `case_folded_simple()`, `case_folded_with()`), NFC-normalized and verified via exhaustive Unicode scalar + `proptest` monotonicity/idempotency tests plus a `v0.1` one-sided real Windows NTFS `$UpCase` soundness test (`real_ntfs_collision ==> model_collision`) on `windows-latest` CI.
- Structural helpers: `parent()`, `ancestors()`, `file_name()`, `stem_and_extension()`, `depth()`, `is_descendant_of()`, `strip_prefix()`, `join()`, `join_path()`. *(Case-only rename detection lives strictly on `EndpointCapabilities::is_case_only_rename` so planners cannot misuse endpoint-agnostic full folding on NTFS/OneDrive.)*

### 3.2 Core Types

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashStrength {
    /// Cryptographically collision-resistant integrity hash (BLAKE3, SHA-256).
    CryptographicIntegrity,
    /// Non-cryptographic backend checksum used for fast cloud comparison (OneDrive QuickXorHash).
    ProviderChecksum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    Blake3,   // HashStrength::CryptographicIntegrity
    QuickXor, // HashStrength::ProviderChecksum (OneDrive Personal + Business + SharePoint)
    Sha256,   // HashStrength::CryptographicIntegrity
}

impl HashAlgorithm {
    pub const fn strength(self) -> HashStrength {
        match self {
            Self::Blake3 | Self::Sha256 => HashStrength::CryptographicIntegrity,
            Self::QuickXor => HashStrength::ProviderChecksum,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentHash {
    pub alg: HashAlgorithm,
    pub value: String, // lowercase hex (Blake3/Sha256) or standard base64 (QuickXor)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ms: i64,                  // Unix epoch milliseconds UTC
    pub file_id: Option<String>,        // Stable backend ID (OneDrive item_id, Linux dev:ino, Windows FileId)
    pub etag: Option<String>,           // Metadata+content revision tag (OneDrive eTag, S3/WebDAV ETag; for If-Match)
    pub ctag: Option<String>,           // Optional content-only tag (OneDrive cTag; may be absent on folders / Business delta)
    pub hash: Option<ContentHash>,      // Present if endpoint returns it cheaply or after content-compare
    pub symlink_target: Option<String>, // Populated only when kind == Symlink
    pub unix_mode: Option<u32>,         // Informational/diagnostic POSIX mode bits ONLY in v0.1-v0.5 (not part of diff equality)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    pub left_file_id: Option<String>,
    pub right_file_id: Option<String>,
    pub left_mtime_ms: i64,
    pub right_mtime_ms: i64,
    pub left_etag: Option<String>,
    pub right_etag: Option<String>,
    pub left_ctag: Option<String>,
    pub right_ctag: Option<String>,
    pub hash: Option<ContentHash>,
    pub symlink_target: Option<String>, // Persisted when kind == Symlink so PreserveIfSupported is fully stateful
    pub synced_at_ms: i64,
}

/// Target precondition passed to conditional StorageEndpoint mutation methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedEntryState {
    pub exists: bool,
    pub kind: Option<EntryKind>,
    pub size: Option<u64>,
    pub mtime_ms: Option<i64>,
    pub file_id: Option<String>,
    pub etag: Option<String>,
    pub ctag: Option<String>,
}

/// Non-fatal scan observations propagated into the pure planner so no entry is silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanIssue {
    NormalizationCollision {
        normalized_path: RelPath,
        raw_names: Vec<String>,
    },
    /// When `is_directory == true`, acts as a subtree barrier blocking `path` AND all descendants.
    PermissionDenied {
        path: RelPath,
        is_directory: bool,
        message: String,
    },
    InvalidLocalPath {
        raw_path: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSnapshot {
    pub entries: BTreeMap<RelPath, FileEntry>,
    pub issues: Vec<ScanIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootInfo {
    pub fingerprint: String,
    pub root_id: Option<String>,
}
```

### 3.3 Job Configuration & Policies

#### Comparison Method Guarantee Tiers
| Mode | Strategy | Guarantee Level |
|---|---|---|
| `HashIfAvailable` (**Default — Balanced**) | Uses matching-algorithm content hash whenever available; falls back to metadata only if endpoints cannot compute a common hash. | Strong; detects content changes on hash-capable endpoints (Local, OneDrive). |
| `ContentHashAlways` (**Strict**) | Requires matching-algorithm content hash on both sides; never falls back to mtime. | Strongest content-level detection (use `Blake3` for cryptographic integrity). |
| `TimeAndSize` (**Fast — Explicit Opt-In**) | Compares file size and `mtime_ms` within tolerance. | Fast heuristic; **explicit limitation:** in-place edits that preserve both size and `mtime_ms` may go undetected. |

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    #[default]
    TwoWay, // Propagate changes & deletes both ways using SQLite baseline
    Mirror, // Left -> Right exact mirror (requires explicit creation confirmation)
    Update, // Left -> Right additive only (creates & newer updates; never deletes on Right)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMethod {
    TimeAndSize,        // Fast opt-in heuristic (size+mtime-preserving edits may go undetected)
    #[default]
    HashIfAvailable,    // Balanced default: prefer common content hash; never silently fall back on mismatched hash algs
    ContentHashAlways,  // Strict: always require matching-algorithm content hash (never falls back to TimeAndSize)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    MarkForReview,      // Default: do not mutate conflicted item until user chooses
    KeepBothRename,     // Rename loser to `stem (conflict YYYY-MM-DD HH-MM-SS <side>).ext`
    PreferLeft,
    PreferRight,
    PreferNewerMtime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymlinkPolicy {
    #[default]
    Skip,                // Default: ignore symlinks safely and record audit reason
    Follow,              // Endpoint dereferences symlink during scan (root-contained, cycle-guarded) into File/Directory entry
    PreserveIfSupported, // Preserve symlink via `create_symlink` when both sides support it; emit UnsupportedSymlink otherwise
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPolicy {
    #[default]
    StreamHash,     // Default: streaming BLAKE3 (local/integrity) or QuickXor (OneDrive provider check) + byte count verification
    VerifyReadBack, // Paranoid mode: re-read temp file on target BEFORE atomic rename (BLAKE3) or re-verify target hash
    SizeOnly,       // Explicit opt-in only
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersioningPolicy {
    PermanentDelete,
    MoveToTrashFolder {
        folder_name: String,    // Default: ".sumsync-versions"
        retention_days: u32,    // Default: 30
    },
    OsRecycleBin,               // Local endpoints only; falls back to MoveToTrashFolder on remotes
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub max_delete_count: Option<usize>,     // Default: Some(500)
    pub max_delete_percent: Option<f32>,     // Default: Some(25.0) when baseline >= 20 entries; validated finite and within 0.0..=100.0
    pub block_if_root_empty: bool,           // Default: true (catches unmounted NAS/USB)
    pub allow_unattended_deletes: bool,      // Default: false (must be explicitly enabled for unattended runs)
    pub allow_non_atomic_overwrite: bool,    // Default: false (blocks overwrite on non-atomic endpoints unless versioning active or opted in)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRules {
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobConfig {
    pub mode: SyncMode,
    pub compare_method: CompareMethod,
    pub conflict_policy: ConflictPolicy,
    pub symlink_policy: SymlinkPolicy,
    pub verify_policy: VerifyPolicy,
    pub versioning: VersioningPolicy,
    pub safety: SafetyPolicy,
    pub filters: FilterRules,
}
```

> **Validation Rule:** On config load/deserialization, `SafetyPolicy::max_delete_percent` MUST be validated to be finite (`!is_nan()`, `!is_infinite()`) and within `0.0..=100.0`, rejecting invalid configs early.

### 3.4 Formal Planning, Conflict, Issue, Safety & Audit Contracts

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOutcome {
    Equal,
    Different,
    NeedsCommonHash { target_alg: HashAlgorithm },
    UnknownHashUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    BothCreatedDifferent,
    BothModified,
    ModifyDelete { modified_side: Side },
    TypeMismatch { left_kind: EntryKind, right_kind: EntryKind },
    DeleteModifySubtree { deleted_side: Side },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueScope {
    Path,
    Subtree,
    EntireRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideRequirement {
    NotOverridable,
    InteractiveFlag { flag: String },
    ExplicitPolicyConfig { field: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanIssueKind {
    CaseCollision { target_side: Side, case_folded_key: String, paths: Vec<RelPath> },
    NormalizationCollision { side: Side, normalized_path: RelPath, raw_names: Vec<String> },
    InvalidRemoteName { target_side: Side, path: RelPath, reason: String },
    UnsupportedSymlink { target_side: Side, path: RelPath },
    UpdateTypeConflict { path: RelPath, left_kind: EntryKind, right_kind: EntryKind },
    HashUnavailable { path: RelPath, reason: String },
    SubtreeScanIncomplete { side: Side, barrier_path: RelPath, affected_path: RelPath, message: String },
    ScanPermissionDenied { side: Side, path: RelPath, message: String },
    InvalidLocalPath { side: Side, raw_path: String, reason: String },
    SizeFilterBoundaryConflict { path: RelPath, left_size: Option<u64>, right_size: Option<u64> },
    NonAtomicOverwriteBlocked { target_side: Side, path: RelPath },
}

/// Standardized pre-flight issue descriptor with explicit blocking and override semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanIssue {
    pub kind: PlanIssueKind,
    pub severity: IssueSeverity,
    pub scope: IssueScope,
    pub can_be_overridden: bool,
    pub override_requirement: OverrideRequirement,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyViolation {
    PossibleUnmountedRoot { empty_side: Side, baseline_count: usize },
    DeleteThresholdExceeded {
        planned_deletes: usize,
        baseline_count: usize,
        delete_percent: f32,
        max_count: Option<usize>,
        max_percent: Option<f32>,
    },
    UnattendedDeletesDisabled { planned_deletes: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    UnchangedBothSides,
    UnchangedFileIdRefreshed,
    CreatedOnSource,
    ModifiedOnSource,
    DeletedOnSource,
    DeletedOnBothSides,
    ConvergedIdentical,
    MirrorLeftToRight,
    MirrorDeleteExtraneousRight,
    UpdateAdditiveCopy,
    UpdateSkippedDestructive,
    PromotedToFileMove,
    PromotedToDirMove,
    PromotedToCaseOnlyRename,
    PreservedNonEmptyAncestor,
    ReplacedEntryKind,
    ExcludedBySystemRule,
    ExcludedByUserFilter,
    ExcludedBySizeBoundaryMismatch,
    SymlinkSkippedByPolicy,
    NeedsHashComparison,
    BlockedByUnreadableAncestor,
    ConflictDetected(ConflictKind),
    ConflictResolvedByPolicy(ConflictPolicy),
    BlockedByPlanIssue,
}

/// Atomic execution step inside a `DiffPlan`.
/// Compound operations (e.g. `Directory -> File` replacement) share a common `action_group_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    CreateDir {
        side: Side,
        path: RelPath,
        action_group_id: Option<String>,
    },
    CreateSymlink {
        side: Side,
        path: RelPath,
        target: String,
        expected_target: ExpectedEntryState,
        action_group_id: Option<String>,
    },
    Copy {
        from: Side,
        to: Side,
        path: RelPath,
        expected_target: ExpectedEntryState,
        action_group_id: Option<String>,
    },
    Move {
        side: Side,
        from: RelPath,
        to: RelPath,
        kind: EntryKind,
        case_only: bool,
        expected_source: ExpectedEntryState,
        expected_target: ExpectedEntryState,
        action_group_id: Option<String>,
    },
    Delete {
        side: Side,
        path: RelPath,
        kind: EntryKind,
        expected_target: ExpectedEntryState,
        pre_replace: bool,
        action_group_id: Option<String>,
    },
    /// Compound Directory -> File replacement: moves entire old subtree to `.sumsync-versions`
    /// (or removes deepest-first under PermanentDelete) before copying the replacement File.
    ReplaceSubtree {
        target_side: Side,
        path: RelPath,
        descendants_deepest_first: Vec<(RelPath, EntryKind)>,
        replacement_kind: EntryKind,
        action_group_id: String,
    },
    RecordBaselineOnly {
        path: RelPath,
    },
    RefreshFileIdOnly {
        path: RelPath,
    },
    ForgetBaseline {
        path: RelPath,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub path: RelPath,
    pub kind: ConflictKind,
    pub left: Option<FileEntry>,
    pub right: Option<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathDecision {
    pub path: RelPath,
    pub reason: DecisionReason,
    pub action_indices: Vec<usize>,
    pub conflict: Option<Conflict>,
    pub issue_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffPlan {
    pub actions: Vec<Action>,
    pub hash_requests: Vec<(Side, RelPath, HashAlgorithm)>,
    pub conflicts: Vec<Conflict>,
    pub issues: Vec<PlanIssue>,
    pub safety_violations: Vec<SafetyViolation>,
    /// By default, `UnchangedBothSides` entries are summarized via `unchanged_count`
    /// rather than materializing 500k `PathDecision` rows unless verbose diagnostics are requested.
    pub unchanged_count: usize,
    pub decisions: Vec<PathDecision>,
}
```

---

## 4. Storage Abstraction (`sumsync-storage`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseFoldingMode {
    None,          // Case-sensitive (ext4, case-sensitive APFS, or remote verified case-sensitive via probe_root)
    UnicodeSimple, // 1-to-1 C+S (known 1:1 endpoints: Windows NTFS $UpCase approximation, FAT32/exFAT, OneDrive/SharePoint; avoids false ß/ss collisions)
    UnicodeFull,   // Multi-char C+F (conservative safe default for macOS APFS and server-dependent remote endpoints: SMB NAS, SFTP, WebDAV)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointCapabilities {
    /// Single source of truth for case sensitivity (`is_case_sensitive()` == `matches!(case_folding, None)`).
    pub case_folding: CaseFoldingMode,
    pub supports_server_side_move: bool,
    pub supports_dir_move: bool,
    pub supports_case_only_rename: bool,
    pub supports_delta_scan: bool,
    pub preserves_mtime: bool,
    pub mtime_granularity_ms: u64,            // 2000 for FAT32/exFAT, 1000 for SFTP/OneDrive, 1 for ext4/NTFS
    pub supports_atomic_rename: bool,
    pub supports_symlinks: bool,
    pub preferred_hash: Option<HashAlgorithm>,
    pub supported_hashes: Vec<HashAlgorithm>,
    pub max_path_len: Option<usize>,          // Decoded drive-relative char limit (e.g. Some(400) for OneDrive)
    pub root_prefix_len: usize,               // Length of sync root prefix within remote drive (for accurate max_path_len checks)
    pub max_component_len: Option<usize>,     // e.g., Some(255)
    pub disallowed_chars: String,
    pub forbids_leading_space: bool,
    pub forbids_trailing_space_or_dot: bool,
    pub forbids_windows_reserved_names: bool,
    pub forbids_onedrive_reserved_names: bool, // Includes SharePoint root-level `forms` folder restriction
}

/// Pathless remote item metadata returned by delta-capable endpoints before `sumsync-runner`
/// reconstructs `RelPath` from `remote_item_index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteItemMetadata {
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ms: i64,
    pub file_id: Option<String>,
    pub etag: Option<String>,
    pub ctag: Option<String>,
    pub hash: Option<ContentHash>,
    pub symlink_target: Option<String>,
    pub unix_mode: Option<u32>,
}

/// Raw delta item returned by `sumsync-onedrive` without depending on `sumsync-state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaItem {
    pub item_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub deleted: bool,
    pub metadata: Option<RemoteItemMetadata>, // Present when !deleted; `RelPath` is reconstructed by runner from `remote_item_index`
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaBatch {
    /// Deduplicated per `item_id`, keeping the LAST state returned across all `@odata.nextLink` pages.
    pub items: Vec<DeltaItem>,
    pub issues: Vec<ScanIssue>,
    pub new_cursor: String,
    /// `true` when produced by an initial full scan (`cursor == None`) or `HTTP 410` reset,
    /// seeding `remote_item_index` through the same pipeline as incremental `/delta` scans.
    pub is_full_reset: bool,
}

#[derive(Debug, Clone)]
pub enum ScanResult {
    Full {
        snapshot: EndpointSnapshot,
        new_cursor: Option<String>,
    },
    Delta(DeltaBatch),
}

/// In-memory resumable upload context. Never derives `Serialize`/`Deserialize` or plain `Debug`.
pub struct ResumeContext {
    pub upload_session_url: secrecy::SecretString,
    pub bytes_transferred: u64,
    pub session_expires_ms: i64,
}

impl std::fmt::Debug for ResumeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResumeContext")
            .field("upload_session_url", &"<redacted>")
            .field("bytes_transferred", &self.bytes_transferred)
            .field("session_expires_ms", &self.session_expires_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReceipt {
    pub entry: FileEntry,
    pub bytes_written: u64,
    pub verified_hash: Option<ContentHash>,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("root not found or unmounted: {0}")]
    RootUnavailable(String),
    #[error("delta cursor expired (HTTP 410); full rescan required")]
    CursorExpired,
    #[error("precondition failed / concurrent target modification on '{path}': {reason}")]
    PreconditionFailed { path: RelPath, reason: String },
    #[error("target file is locked by another process: {0}")]
    TargetLocked(RelPath),
    #[error("post-write verification mismatch on '{path}': expected {expected}, got {actual}")]
    VerificationMismatch { path: RelPath, expected: String, actual: String },
    #[error("unsupported operation on endpoint '{endpoint}': {op}")]
    Unsupported { endpoint: String, op: String },
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("throttled by remote server; retry after {retry_after_secs}s")]
    Throttled { retry_after_secs: u64 },
    #[error("transient network/IO error: {0}")]
    Transient(String),
    #[error("permanent storage error: {0}")]
    Permanent(String),
}

#[async_trait]
pub trait StorageEndpoint: Send + Sync {
    fn id(&self) -> &str;
    fn capabilities(&self) -> EndpointCapabilities;

    /// Probes root availability, computes root fingerprint, and (for remote/APFS endpoints with
    /// server- or volume-dependent case rules) dynamically probes case sensitivity when writable
    /// using two temporary case-differing probe names — falling back conservatively to
    /// `CaseFoldingMode::UnicodeFull` whenever probing is unavailable or read-only.
    async fn probe_root(&self) -> Result<RootInfo, StorageError>;

    /// Full scan or incremental `DeltaBatch` scan when `cursor` is provided and supported.
    /// Must return `StorageError::CursorExpired` on HTTP 410 so runner retries with `cursor = None`.
    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError>;

    /// Recursively enumerates a remote subtree by backend `item_id` (used by `sumsync-runner`
    /// when a folder moves INTO the sync root during `/delta` without listing its children).
    async fn enumerate_subtree_by_id(&self, _item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id().to_owned(),
            op: "enumerate_subtree_by_id".to_owned(),
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError>;

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError>;

    /// Atomic/resumable conditional write.
    /// - Writes to job-scoped deterministic `.sumsync.tmp.<job8>.<op_id>` + rename when supported.
    /// - Invokes `before_commit: PreCommitHook` after streaming source EOF and strictly BEFORE target
    ///   atomic rename (or sending OneDrive's buffered final chunk). `before_commit` runs the
    ///   `source.stat()` stability guard and returns the computed source `ContentHash` so
    ///   `VerifyReadBack` can verify `.sumsync.tmp.<job8>.<op_id>` against the exact source hash *before* renaming.
    /// - Checks `expected_target` (using server `If-Match` where documented, or pre-check on local FS).
    /// - For `EntryKind::Directory` preconditions (`ExpectedEntryState`), `size` and `mtime_ms` MUST NOT
    ///   be compared because creating/deleting children mutates parent directory `mtime_ms`.
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError>;

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError>;

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError>;

    /// Moves/renames an entry conditionally.
    /// Enforces `expected_source` AND `expected_target` (no-clobber via `renameat2(RENAME_NOREPLACE)`
    /// on Linux / `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows when `expected_target.exists == false`).
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError>;

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError>;

    /// Deletes ONLY `.sumsync.tmp.<job8>.*` partial temp files (never `.sumsync.swap.*` or `.sumsync.case.*`,
    /// which are handled exclusively by Startup Reconciliation).
    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError>;

    async fn compute_hash(&self, path: &RelPath, alg: HashAlgorithm) -> Result<ContentHash, StorageError>;

    /// Computes hash of an uncommitted `.sumsync.tmp.<job8>.<op_id>` file prior to rename or during diagnostics.
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError>;
}

/// Shared credential store abstraction (implemented once in `sumsync-storage` for OS keyring
/// + headless Argon2id/keyfile vault) used by `sumsync-onedrive`, `sumsync-remote`, and `sumsync-runner`.
#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn get_secret(&self, key: &str) -> Result<Option<secrecy::SecretString>, StorageError>;
    async fn set_secret(&self, key: &str, value: secrecy::SecretString) -> Result<(), StorageError>;
    async fn delete_secret(&self, key: &str) -> Result<(), StorageError>;
}
```

### 4.1 `LocalEndpoint` Platform Correctness Requirements
1. **Windows Long Paths:** Prefix absolute paths with `\\?\` (or `\\?\UNC\`) on Windows so paths > 260 characters never fail with `ERROR_PATH_NOT_FOUND`.
2. **NFC Collision Detection & Raw OS Path Resolution (POSIX, Windows & macOS, `v0.1` Gate):**
   - **Collision Detection:** Because neither POSIX `ext4` nor Windows `NTFS` NFC-normalizes filenames (e.g., NFC `Café.txt` vs NFD `Cafe\u{0301}.txt`, or Kelvin `K.txt` vs `K.txt`), track `RelPath` (NFC) alongside raw OS filenames during directory traversal on **all** local platforms. If two sibling entries normalize to the same `RelPath`, record `ScanIssue::NormalizationCollision` and omit BOTH colliding entries from `entries`.
   - **Reverse Resolution (`RelPath` NFC → Raw On-Disk `PathBuf`):** Because `RelPath` is always NFC while existing files and parent directories on `ext4`/`NTFS` may have non-NFC raw names (e.g., NFD names synced from macOS), opening by NFC string directly fails with `NotFound` or leaves duplicate NFC+NFD siblings on overwrite. `LocalEndpoint` MUST resolve `RelPath` to its real on-disk `PathBuf` via a sparse hybrid mechanism:
     1. **Sparse exception map (`RwLock<HashMap<RelPath, OsString>>` storing ONLY `raw != NFC` nodes):** Do NOT duplicate 500k NFC paths in memory. Store only nodes (files/dirs/symlinks) whose own raw on-disk basename differs from NFC; for all absent entries, the NFC segment *is* the raw name. Walking `RelPath` segments substitutes only mapped non-NFC prefixes/basenames, keeping memory and mutation invalidation near zero. Newly created entries use canonical NFC inside their parent's resolved raw directory path.
     2. **Case-insensitive FS exact-name verification (anti-aliasing guard):** On case-insensitive filesystems (`!capabilities.is_case_sensitive()`, e.g., Windows NTFS and default APFS), a direct `symlink_metadata("Café.txt")` fast-path can return metadata for a *different* `RelPath` such as `CAFÉ.txt`. Whenever `!capabilities.is_case_sensitive()`, NEVER trust a direct fast-path hit without verifying the exact on-disk basename (via `FindFirstFileW` / `GetFinalPathNameByHandleW` or parent `read_dir()` exact entry match against NFC case-sensitively) — a case-only alias is NOT a match for the requested `RelPath`.
     3. **Parent-directory NFC-equivalent fallback (cold/pre-scan & stale-cache recovery):** Required for Startup Reconciliation (which runs before `scan()`) and stale exception-map entries. Walks segments from root scanning parent `read_dir()` for entries whose NFC form equals the segment (case-sensitively): `0` matches -> `NotFound`, `1` match -> cache if `raw != NFC` & use raw `OsString`, `>1` matches -> fail closed with normalization-collision error (never guessing between colliding siblings).
     4. **Fail-closed on `expected_target.exists == false`:** If a mutation expects the target slot to be vacant (`expected_target.exists == false`) and the resolver finds an existing NFC-equivalent (e.g., NFD) or case-colliding sibling on disk, MUST fail closed with `StorageError::PreconditionFailed` rather than overwriting or creating a duplicate NFC+NFD sibling.
     5. **Post-resolve `file_id` verification against `ExpectedEntryState`:** After resolving the raw `PathBuf`, every conditional mutation (`write_stream`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`, `create_symlink`) MUST re-verify `ExpectedEntryState` (including `file_id`, `kind`, and for files `size`/`mtime_ms`) against the resolved on-disk entry so a stale exception-map entry after an external rename returns `StorageError::PreconditionFailed` instead of mutating the wrong file.
     6. **No-duplicate-sibling overwrite:** On in-place overwriting `write_stream` (when target exists in NFD without prior versioning move), replace the resolved existing raw `PathBuf` atomically so an overwrite NEVER leaves an NFD original alongside a new NFC file.
   - **Mandatory `v0.1` Real-FS Tests (Linux `ext4`, Windows `NTFS`, and `macos-latest` APFS):**
     - `ScanIssue::NormalizationCollision` detection on both Linux `ext4` and Windows `NTFS`, PLUS **fail-closed operations (`>1` NFC-equivalent siblings)** confirming direct `stat`/`read_stream`/`write_stream`/`move_entry_if_unchanged`/`delete_entry_if_unchanged` refuse to guess when both NFC and NFD siblings exist.
     - Full NFD file + nested NFD directory lifecycle (`scan`, `stat`, `read_stream`, `compute_hash`, copy/overwrite without duplicate siblings, `move_entry_if_unchanged`, `delete_entry_if_unchanged`) both warm-cache and cold/pre-scan, plus `expected_target.exists == false` returning `PreconditionFailed` when an NFD sibling exists.
     - **Windows NTFS case-alias test:** `CAFÉ.txt` on disk must NOT satisfy `stat`/`read_stream`/`delete` for `Café.txt`.
     - **External rename race test:** external rename between `scan()` and operation fails cleanly with `StorageError::PreconditionFailed` via `file_id` check.
     - **`macos-latest` APFS test:** verify NFD/NFC preservation and resolution on real APFS (where NFC lookup succeeds while raw creation form is preserved on disk).
3. **Unreadable Directory Barrier:** If `read_dir` on a directory fails with `PermissionDenied`, emit `ScanIssue::PermissionDenied { path, is_directory: true, .. }` and continue scanning sibling subtrees.
4. **Symlink Containment, `O_NOFOLLOW` & `Follow` Semantics:** Canonicalize sync root once on open.
   - `SymlinkPolicy::Skip`: omit symlink from `entries` (or emit `EntryKind::Symlink` for planner audit skip); open files with `O_NOFOLLOW` on POSIX to defeat post-scan symlink swaps.
   - `SymlinkPolicy::Follow`: dereference symlink during scan, verify resolved target stays strictly inside canonical root (re-verifying containment on open), track visited `(dev, ino)` to guard cycles, and emit the resolved `EntryKind::File` or `Directory` inside `EndpointSnapshot`.
   - `SymlinkPolicy::PreserveIfSupported`: emit `EntryKind::Symlink` with `symlink_target` populated; create via `create_symlink`; open non-symlink regular files with `O_NOFOLLOW` on POSIX.
5. **Filesystem-Specific `file_id` Stability:**
   - On Windows `FAT32`/`exFAT` volumes (where Windows synthesizes volatile file IDs), emit `file_id: None`.
   - On POSIX, emit `ino` scoped to the sync root mount (verifying `st_dev == root_dev`) rather than raw `dev:ino` so USB/FUSE `st_dev` renumbering across reboots does not trigger false `file_id` churn.
6. **Atomic Local Writes, Job-Scoped Temps & Directory Durability:**
   - Use job-scoped temp names (8-char `job_id` prefix): `.sumsync.tmp.<job8>.<op_id>`, `.sumsync.swap.<job8>.<op_id>`, `.sumsync.case.<job8>.<op_id>` so overlapping job roots never delete or collide with each other's in-flight temp files. `cleanup_temp_files` removes ONLY `.sumsync.tmp.*` and NEVER `.sumsync.swap.*` or `.sumsync.case.*`.
   - Write to `<parent>/.sumsync.tmp.<job8>.<op_id>` (opened on POSIX with `O_CREAT | O_EXCL | O_NOFOLLOW`) -> `flush()` + `sync_all()` -> `set_mtime()` -> **`sync_all()` again** (persisting metadata) -> run `before_commit` source stability & hash hook -> if `VerifyReadBack`, re-read and hash temp file against expected source hash -> atomically replace target (`rename()` on POSIX; `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows, noting `ReplaceFileW` fails when destination does not yet exist, with bounded retry backoff on `ERROR_SHARING_VIOLATION` / Defender locks before returning `StorageError::TargetLocked`).
   - On POSIX, call `fsync()` on the affected parent directory after `rename()`, `move_entry_if_unchanged()`, and `delete_entry_if_unchanged()`.
   - **Honest Local TOCTOU Limit:** Local POSIX/Windows filesystems do not provide atomic version-CAS across `stat + rename/unlink`. `LocalEndpoint` enforces pre-op `ExpectedEntryState` check (and no-clobber `Move` via `RENAME_NOREPLACE` / `MoveFileExW` without replace flag when `expected_target.exists == false`) and relies on **versioning before destructive ops** and crash recovery to prevent data loss from microsecond concurrent races.
7. **Dynamic Case-Sensitivity Probing in `probe_root` (macOS APFS):** Start macOS roots on conservative `CaseFoldingMode::UnicodeFull` (`EndpointCapabilities::macos_apfs()`). When writable, `LocalEndpoint::probe_root` probes volume case sensitivity using two temporary case-differing probe files (narrowing to `CaseFoldingMode::None` on case-sensitive APFS volumes so legitimate `Readme.md`/`readme.md` pairs are not blocked, and falling back conservatively to `CaseFoldingMode::UnicodeFull` if read-only or probing fails).

### 4.2 `MemoryEndpoint` (Chaos Test Harness)
Located in `sumsync-storage::memory`. Implements `StorageEndpoint` in-memory with:
- **Raw-name storage:** Stores entries by their raw (non-normalized) segment names rather than pre-normalized `RelPath` keys, applying the exact same NFC normalization-collision detection, sparse `RelPath -> raw` resolution, case-alias checks, and `file_id` preconditions as `LocalEndpoint` so `proptest` and chaos invariants (**I3, I5, I11**) exercise real raw-name resolution and races.
- Capability presets: `linux_ext4()`, `windows_ntfs()`, `macos_apfs()`, `fat32_usb()`, `onedrive_business()`, `smb_nas()`, `non_atomic_webdav()`.
- Fault hooks: `fail_after_bytes(n)`, `fail_on_op_index(k)`, `crash_after_write_before_ack(op_index)`, `inject_clock_skew_ms(delta)`, `mutate_target_during_execution(path, bytes)`, `mutate_source_during_read(path, after_bytes, bytes)`, `simulate_unmounted_root()`, `simulate_permission_denied_dir(path)`, `simulate_normalization_collision(parent, nfc_name, nfd_name)`.

---

## 5. OneDrive Graph API Backend (`sumsync-onedrive`)

Designed for **Personal OneDrive** (`v0.3`), **OneDrive for Business (M365)**, and **SharePoint Document Libraries** (`v0.4`). Strictly depends on `sumsync-model` and `sumsync-storage` (NEVER `sumsync-state`).

### 5.1 Authentication, Least-Privilege Scopes & Enterprise Diagnostics
- **OAuth 2.0 Flows:**
  1. **Authorization Code + PKCE** (`http://127.0.0.1:<ephemeral_port>/callback` on desktop; custom URI scheme on mobile).
  2. **Device Code Flow** (`POST /oauth2/v2.0/devicecode`) for headless Linux servers/SSH CLI.
- **Tenant & Client Flexibility:** Default SUMsoft verified multi-tenant App ID (`common` / `consumers` / `organizations`); user-overridable `--client-id` + `--tenant` (BYO Entra ID app).
- **Least-Privilege Delegated Scopes:**
  - Personal AND single-user Work/School OneDrive: `offline_access`, **`Files.ReadWrite`** (least-privilege Graph delegated scope — do NOT request `.All` by default!).
  - SharePoint Document Libraries / cross-drive access (explicit opt-in): `Files.ReadWrite.All` and/or `Sites.ReadWrite.All` as required by the chosen site API.
- **Actionable Enterprise Auth Diagnostics (Distinguished Accurately):**
  - **`AADSTS65001` / `consent_required`:** Missing user or tenant administrator consent -> instruct user to request tenant admin approval or use BYO `--client-id` / `--tenant`.
  - **`AADSTS50105`:** User is not assigned to the enterprise application (when *Assignment required* is enabled in Entra ID) -> instruct user to ask their IT admin to assign their user/group to the application.

### 5.2 Graph API Mechanics, Verified Preconditions & Delta Separation
- **Base URL:** `https://graph.microsoft.com/v1.0`
- **Documented `If-Match` Precondition Matrix (Microsoft Graph v1.0):**

| Graph Operation | Documented `If-Match` Support | SumSync Policy |
|---|---|---|
| `POST .../createUploadSession` | **Yes** (`412 Precondition Failed`) | Always pass `If-Match: <eTag>` when overwriting an existing non-empty item, and set `item.fileSystemInfo.lastModifiedDateTime` directly in the session payload. |
| `PATCH /items/{id}` | **Yes** (`412 Precondition Failed`) | Always pass `If-Match: <eTag>` when patching `lastModifiedDateTime` or moving/renaming. |
| `DELETE /items/{id}` | **Yes** (`412 Precondition Failed`) | Always pass `If-Match: <eTag>` when deleting an existing item. |
| Simple `PUT .../content` (`<= 4 MiB` / `0 B`) | **Not documented as guaranteed conditional** | **0-byte carve-out:** Microsoft Graph rejects 0-byte `createUploadSession` (`400 Bad Request`), so 0-byte files MUST use `PUT .../content` (`Content-Length: 0`, verifying empty `QuickXorHash == "AAAAAAAAAAAAAAAAAAAAAAAAAAA="`) followed by `PATCH /items/{id}` for `lastModifiedDateTime` (capturing the refreshed `eTag`). For non-empty overwrites, use `createUploadSession` with `If-Match`. |

- **`eTag` vs. `cTag` Reality:**
  - **`eTag`:** Changes on *any* metadata or content update. Used strictly for documented `If-Match` preconditions; **NEVER** treated as a content hash.
  - **`cTag` is optional metadata:** Not returned for folders, and **OneDrive for Business `/delta` feeds may omit `cTag`** for created/modified items. Missing `cTag` MUST NEVER be interpreted as "unchanged"; if `cTag` is required, fetch fresh metadata via `stat()`.
- **DAG-Clean `/delta` Responsibility Split:**
  1. **`sumsync-onedrive::scan(cursor)`** uses `/drive/root/delta` on Personal OneDrive (or drive/folder delta on Business/SharePoint), fetches all `@odata.nextLink` pages up to `@odata.deltaLink`, deduplicates repeated `item_id` entries keeping the **last** occurrence in the feed, and returns `ScanResult::Delta(DeltaBatch)` with `is_full_reset: cursor.is_none()` (zero SQLite calls!).
  2. **`sumsync-runner`** loads current `remote_item_index` from `sumsync-state` (wiping it first when `batch.is_full_reset`), merges `DeltaBatch` in memory (tracking out-of-scope ancestor chains so folder moves into/out of a subfolder sync root are detected accurately without long-lived SQLite write transactions during HTTP I/O), reconstructs `RelPath` top-down from `root_item_id`, treats items whose parent chain no longer reaches `root_item_id` as deleted from scope, and calls `endpoint.enumerate_subtree_by_id(item_id)` for any newly moved-in folder whose children were omitted by Graph `/delta`.
  3. **`sumsync-runner`** commits the updated `remote_item_index` and `endpoint_cursors.delta_cursor` in **one short SQLite transaction**.
  4. On `HTTP 410 Gone` (`resyncRequired`): `sumsync-onedrive` returns `StorageError::CursorExpired`; runner clears the cursor and calls `scan(None)` (`is_full_reset = true`), rebuilding `remote_item_index`.
- **Uploads, Source Guard, Expiry Refresh & Verification:**
  - Chunk size MUST be a multiple of **320 KiB** (default `32 * 320 KiB = 10 MiB`; adaptive down to `4 * 320 KiB = 1.28 MiB`).
  - **Refresh `session_expires_ms` on EVERY chunk checkpoint:** Microsoft Graph extends upload session expiration after each accepted fragment and returns an updated `expirationDateTime`; persist the refreshed `session_expires_ms` in `transfer_journal` on every checkpoint callback!
  - **Closing the Final-Chunk Source Mutation Window:** Compute streaming `QuickXorHash` across chunks. Buffer the **final chunk** in memory FIRST, then invoke `before_commit` (which re-checks `source.stat(&path)` on `size`, `mtime_ms`, `etag`) BEFORE transmitting the final chunk. If source mutated at any point up to EOF: do NOT transmit the final chunk; call `DELETE uploadUrl` and emit `SkippedConcurrentModification`.
  - **Post-Upload Verification & SharePoint `v0.4` Caveat:** Assert Graph's returned `file.hashes.quickXorHash` equals the computed `QuickXorHash` (**Provider Checksum** — non-cryptographic; never presented as cryptographic integrity proof). On mismatch, return `StorageError::VerificationMismatch` and do NOT advance baseline. *(Note for `v0.4` SharePoint Document Libraries: SharePoint Office property promotion can rewrite `.docx`/`.xlsx`/`.pptx` bytes server-side immediately after upload; `v0.4` will record the post-promotion server metadata/hash explicitly rather than false-failing `VerificationMismatch`.)*
- **Native `QuickXorHash` in Pure Rust:** 160-bit pure-Rust implementation verified against Microsoft's official test vectors (Invariant **I9**).
- **Throttling & Compliance:** `User-Agent: ISV|SUMsoft|SumSync/<version>`; strictly honor `429`/`503` `Retry-After` + jitter; default max 4 concurrent Graph requests per endpoint.
- **Complete OneDrive Filename & Path Validation Rules:**
  - Forbidden chars: `" * : < > ? / \ |` and control chars `0x00..0x1F`.
  - Forbidden leading/trailing whitespace, trailing `.`, prefix `~$` (Office temp lock files).
  - Forbidden reserved names (exact or stem before first `.`): `CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`, `.lock`, `desktop.ini` (plus root-level `forms` folder on SharePoint).
  - Forbidden substring **`_vti_`** anywhere in any path component.
  - **400-Character Full Decoded Path Limit (UTF-16 Code Units):** Validated without off-by-one when `root_prefix_len == 0`:
    `let full_len = if caps.root_prefix_len == 0 { utf16_len(rel_path) } else { caps.root_prefix_len + 1 + utf16_len(rel_path) }; full_len <= 400`.

---

## 6. Pure 3-Way Diff Engine (`sumsync-engine`)

`sumsync-engine` performs **ZERO I/O**. Given `(LeftSnapshot, RightSnapshot, BaselineMap, LeftCaps, RightCaps, JobConfig, plan_now_ms, unattended)`, it deterministically produces a [`DiffPlan`] with actions, hash requests, conflicts, structured [`PlanIssue`]s, [`SafetyViolation`]s, and complete per-path [`PathDecision`] records.

### 6.1 Step 0 — Pre-Filtering, System Exclusions, Unreadable Subtrees & Size Boundaries
1. **Hard System Exclusions (non-overridable):** `.sumsync-versions` (or configured trash folder name), `.sumsync.tmp.*`, `.sumsync.case.*`, `.sumsync.swap.*` (including job-scoped `<job8>.<op_id>` variants).
2. **Unreadable Subtree Barriers (`ScanIssue::PermissionDenied`):**
   - If either side reports `PermissionDenied { path, is_directory: true, .. }`, register `path` as an unreadable subtree barrier.
   - Every path equal to `path` OR satisfying `p.is_descendant_of(path)` across Left, Right, and Baseline is blocked (`DecisionReason::BlockedByUnreadableAncestor` + `PlanIssue { kind: SubtreeScanIncomplete, scope: Subtree, can_be_overridden: false }`).
   - Baseline descendants inside an unreadable directory MUST NEVER be classified as `Deleted` and MUST NEVER generate `Delete` actions on the opposite side.
3. **User `FilterRules` & Cross-Side Size Boundary Protection:**
   - Glob rules (`include_globs`, `exclude_globs`) are path-based and identical on both sides; newly excluded baseline items emit `NoOp(DecisionReason::ExcludedByUserFilter)` (never `Delete`).
   - **Size Bounds (`min_size` / `max_size`) Cross-Side Rule:** Because a file can have different sizes on Left and Right (or grow past `max_size` after being in baseline), size filtering is evaluated **jointly across Left, Right, and Baseline** (only sides where the entry is present **as a `File`** participate; a `Directory`/`Symlink` occupying the path on some side neither passes nor forces a conflict):
     - If a file fails `min_size`/`max_size` on ALL present sides (and Baseline if present) -> `NoOp(DecisionReason::ExcludedByUserFilter)`.
     - If a file passes size bounds on one side (or Baseline) and fails on the other side solely because its size crossed `min_size`/`max_size` -> **DO NOT** treat the out-of-range side as absent/deleted! Emit `NoOp(DecisionReason::ExcludedBySizeBoundaryMismatch)` + `PlanIssue { kind: SizeFilterBoundaryConflict, scope: Path, can_be_overridden: false }` so growing a file past `max_size` can never cause deletion on the other side.
4. **Symlink Pre-Handling:**
   - `SymlinkPolicy::Skip`: ignore `EntryKind::Symlink` with `DecisionReason::SymlinkSkippedByPolicy`.
   - `SymlinkPolicy::Follow`: endpoints already dereferenced symlinks into `File`/`Directory` during scan.
   - `SymlinkPolicy::PreserveIfSupported`: if either side has `!caps.supports_symlinks`, emit `PlanIssue { kind: UnsupportedSymlink, scope: Path, can_be_overridden: false }`.

### 6.2 Strict Comparison Semantics (`compare_entries` -> `CompareOutcome`)
Given `C_L`, `C_R`, `mtime_tolerance_ms = max(C_L.mtime_granularity_ms, C_R.mtime_granularity_ms)`, and `common_alg = C_L.common_hash_algorithm(C_R)`:
1. **Vs-Baseline Change Detection vs. Two-Entry Content Comparison:**
   - **Against `Baseline` under `HashIfAvailable`:** If `entry.kind == baseline.kind`, `entry.size == baseline.size`, `|entry.mtime_ms - baseline_side.mtime_ms| <= tol`, `entry.file_id == baseline_side.file_id`, `entry.etag == baseline_side.etag`, and `entry.ctag == baseline_side.ctag` (and no pre-fetched hash contradicts `baseline.hash`), fast-path to `Unchanged` **without** re-hashing unchanged local disks. If `file_id` changed (editor churn) or any metadata differs, fall through to content comparison (`NeedsCommonHash` when `common_alg.is_some()`). Under `ContentHashAlways`, always require a matching content hash even against `Baseline`.
2. **Two-Entry Comparison (`compare_entries(a, b)`):**
   - `a.kind != b.kind` -> `Different`.
   - `Directory` vs `Directory` -> `Equal`.
   - `Symlink` vs `Symlink` -> `Equal` iff `a.symlink_target == b.symlink_target`, else `Different`.
   - `File` vs `File`:
     - `a.size != b.size` -> `Different`.
     - **`ContentHashAlways` (Strict — NEVER falls back to mtime):**
       - Same `HashAlgorithm` on both -> `Equal` iff `a.hash == b.hash`, else `Different`.
       - Missing or mismatched `HashAlgorithm` -> `NeedsCommonHash { target_alg }` if `common_alg == Some(target_alg)`, else `UnknownHashUnavailable` (`PlanIssue::HashUnavailable`).
     - **`HashIfAvailable` (Balanced Default — NEVER silently falls back when a common hash exists):**
       1. Both have hashes with the **same** `HashAlgorithm` -> `Equal` iff `a.hash == b.hash`, else `Different`.
       2. Else if `common_alg == Some(target_alg)` -> `NeedsCommonHash { target_alg }` (covers both-`None`, one-`None`, and mismatched algorithms whenever a common hash can be computed).
       3. Else (`common_alg.is_none()`, e.g., SFTP/SMB ↔ OneDrive) -> if `same_side_ctag_allowed` and both carry matching `Some(ctag)` -> `Equal`; else `Equal` iff `|a.mtime_ms - b.mtime_ms| <= tol`, else `Different`.
     - **`TimeAndSize` (Fast Opt-In):**
       - If `same_side_ctag_allowed` and both carry matching `Some(ctag)` -> `Equal`; else `Equal` iff `|a.mtime_ms - b.mtime_ms| <= tol`, else `Different`.
- **Two-Pass Pure Hashing Loop (in `sumsync-runner`):** If Pass 1 returns non-empty `DiffPlan.hash_requests`, runner computes requested hashes via `endpoint.compute_hash`, populates `FileEntry.hash`, and re-runs `plan()` (Pass 2).
- **Editor `file_id` Churn Rule:** If a side matches baseline as `Equal` even with a new `file_id`, classify `Unchanged` and emit `Action::RefreshFileIdOnly` (`DecisionReason::UnchangedFileIdRefreshed`).
- **Missing `cTag` Rule:** A missing `ctag` (`None`) NEVER implies `Equal`.

### 6.3 Step 1 — Exhaustive Per-Path Classification & Transition Matrix

For every non-excluded, non-blocked `path` in `Union(Left, Right, Baseline)`:

| Side Present? | Baseline Present? | `compare_entries` vs Baseline | `kind == baseline.kind`? | Side State (`Change`) |
|---|---|---|---|---|
| No | No | — | — | `Absent` |
| Yes | No | — | — | `Created` |
| No | Yes | — | — | `Deleted` |
| Yes | Yes | `Equal` | Yes | `Unchanged` |
| Yes | Yes | `Different` | Yes | `Modified` |
| Yes | Yes | `Different` | No | `TypeChanged` |
| Yes | Yes | `NeedsCommonHash` / `UnknownHashUnavailable` | Yes | `PendingHash` / `Unknown` |

#### Table 6.3a — `TwoWay` Mode when `Baseline == Absent`
| Left (`L`) | Right (`R`) | Planned Action |
|---|---|---|
| `Created` | `Absent` | `Copy` / `CreateDir` / `CreateSymlink` (`Left -> Right`) |
| `Absent` | `Created` | `Copy` / `CreateDir` / `CreateSymlink` (`Right -> Left`) |
| `Created` | `Created` (`L.kind != R.kind`) | **Conflict (`TypeMismatch`)** -> apply `ConflictPolicy` |
| `Created` | `Created` (`Equal`) | `RecordBaselineOnly` |
| `Created` | `Created` (`Different`, same kind) | **Conflict (`BothCreatedDifferent`)** -> apply `ConflictPolicy` |
| `Created` | `Created` (`NeedsCommonHash` / `Unknown`) | Emit `hash_requests` / `PlanIssue::HashUnavailable` (no mutation) |

#### Table 6.3b — `TwoWay` Mode when `Baseline == Present`
| Left (`L`) | Right (`R`) | Planned Action |
|---|---|---|
| `Unchanged` | `Unchanged` | `NoOp` (or `RefreshFileIdOnly` if `file_id` churned) |
| `Modified` | `Unchanged` | `Copy` / `CreateSymlink` (`Left -> Right`) |
| `Unchanged` | `Modified` | `Copy` / `CreateSymlink` (`Right -> Left`) |
| `TypeChanged` | `Unchanged` | Compound grouped replacement (`action_group_id`): `File -> Dir` uses `Delete(pre_replace=true)` + `CreateDir`; **`Dir -> File` uses `Action::ReplaceSubtree` + `Copy`** |
| `Unchanged` | `TypeChanged` | Mirror of above (`Right -> Left`) |
| `Deleted` | `Unchanged` | `Delete { side: Right }` |
| `Unchanged` | `Deleted` | `Delete { side: Left }` |
| `Deleted` | `Deleted` | `ForgetBaseline` |
| `Modified` | `Modified` (`Equal`) | `RecordBaselineOnly` |
| `Modified` | `Modified` (`Different`) | **Conflict (`BothModified`)** -> apply `ConflictPolicy` |
| `TypeChanged` | `TypeChanged` (same kind & `Equal`) | `RecordBaselineOnly` |
| `TypeChanged` | `TypeChanged` (different kind or content) | **Conflict (`TypeMismatch` or `BothModified`)** -> apply `ConflictPolicy` |
| `TypeChanged` | `Modified` | **Conflict (`TypeMismatch`)** -> apply `ConflictPolicy` |
| `Modified` | `TypeChanged` | **Conflict (`TypeMismatch`)** -> apply `ConflictPolicy` |
| `Modified` / `TypeChanged` | `Deleted` | **Conflict (`ModifyDelete { modified_side: Left }`)** -> apply `ConflictPolicy` |
| `Deleted` | `Modified` / `TypeChanged` | **Conflict (`ModifyDelete { modified_side: Right }`)** -> apply `ConflictPolicy` |
| Either `PendingHash` / `Unknown`, OR `L` vs `R` (`Modified`/`TypeChanged`) returns `NeedsCommonHash` / `UnknownHashUnavailable` | Any | Emit `hash_requests` / `PlanIssue::HashUnavailable` (no mutation) |

#### Table 6.3c — `Mirror` & `Update` Modes (`Left -> Right`, Ignoring `Baseline` for Deletions)
| Mode | Left (`L`) | Right (`R`) | Planned Action |
|---|---|---|---|
| `Mirror` | `Present` | `Absent` | `Copy` / `CreateDir` / `CreateSymlink` (`Left -> Right`) |
| `Mirror` | `Present` | `Present` (`Equal`) | `RecordBaselineOnly` (or `NoOp` if baseline already matches) |
| `Mirror` | `Present` | `Present` (`Different`, same kind) | `Copy` / `CreateSymlink` (`Left -> Right`) |
| `Mirror` | `Present` | `Present` (`L.kind != R.kind`) | Compound grouped replacement (`Delete(pre_replace=true)` + `CreateDir`, or `ReplaceSubtree` + `Copy`) |
| `Mirror` | `Absent` | `Present` | `Delete { side: Right }` (creating a `Mirror` job requires explicit `--confirm-mirror-destructive` / interactive prompt) |
| `Update` | `Present` | `Absent` | `Copy` / `CreateDir` / `CreateSymlink` (`Left -> Right`) |
| `Update` | `Present` | `Present` (`Equal`) | `RecordBaselineOnly` (records `Baseline` only when `Left` and `Right` converge identically) |
| `Update` | `Present` | `Present` (`Different`, `L.kind != R.kind`) | Emit `PlanIssue::UpdateTypeConflict` (no mutation) |
| `Update` | `File` | `File` (`Different`, `L.mtime_ms > R.mtime_ms + tol`) | `Copy` (`Left -> Right`) |
| `Update` | `File` | `File` (`Different`, `R.mtime_ms >= L.mtime_ms - tol`) | `NoOp` (`DecisionReason::UpdateSkippedDestructive` — never overwrites newer or ambiguous `Right` in `Update` mode) |
| `Update` | `Absent` | `Present` | `NoOp` (`DecisionReason::UpdateSkippedDestructive` — NEVER emits `Delete` or `ReplaceSubtree`) |
| `Mirror` / `Update` | `Present` | `Present` (`NeedsCommonHash` / `Unknown`) | Emit `hash_requests` / `PlanIssue::HashUnavailable` (no mutation) |

#### `ConflictPolicy` Resolution Rules
- `MarkForReview` (default): emit `Conflict`, no mutating action, block ancestor deletion via Step 2. Manual resolution via `sumsync conflicts resolve` executes immediately under the job lock with TOCTOU guards and updates `baseline_entries` directly.
- `KeepBothRename`:
  - **Loser selection:** the side with strictly older `mtime_ms` (`< other.mtime_ms - tol`), breaking ties deterministically by selecting `Right` as loser.
  - **`ModifyDelete`:** preserve and re-propagate the modified side (no rename needed).
  - **Filename generation:** `stem (conflict YYYY-MM-DD HH-MM-SS <side>).ext` using deterministic UTC `plan_now_ms`. For dotfiles (e.g. `.gitignore`), keep the full name as stem (`".gitignore (conflict ...)"` — never an empty stem with a leading space). Disambiguate existing path collisions with `-2`, `-3`, etc., and truncate `stem` to fit `max_component_len` / `max_path_len` (or fall back to `MarkForReview` + `InvalidRemoteName` if truncation cannot yield a valid name).
  - **`TypeMismatch`:** if the loser is a `Directory`, rename the directory only when `supports_dir_move == true`, otherwise fall back to `MarkForReview`.
- `PreferLeft` / `PreferRight`: winner replaces loser (grouped `ReplaceSubtree` if replacing a directory).
- `PreferNewerMtime`: higher `mtime_ms` wins; ties within `mtime_tolerance_ms` AND `ModifyDelete` conflicts (where the deleted side has no `mtime_ms`) fall back safely to `MarkForReview`.

### 6.4 Step 2 — Ancestor / Descendant & Compound Subtree Replacement Pass
1. **Preserve Non-Empty Ancestors:** Cancel `Delete { side: T, path: dir, kind: Directory }` whenever ANY descendant `d` survives on `T` (due to `Copy -> T`, `NoOp`, `Conflict`, `BlockedByUnreadableAncestor`, or `ExcludedByUserFilter`).
2. **Compound `Directory -> File` (`ReplaceSubtree`) Grouping:**
   - When `target_side` has a `Directory` at `p` (with baseline/scanned descendants) and `p` is being replaced by a `File` (or `Symlink`):
     - Verify NO descendant of `p` on `target_side` has an unresolved `Conflict`, independent edit (in `TwoWay`), or `BlockedByUnreadableAncestor` — if any does, convert to `ConflictKind::DeleteModifySubtree` / `TypeMismatch` instead of replacing!
     - Otherwise, absorb all individual descendant `Delete` actions into a single **`Action::ReplaceSubtree { target_side, path: p, descendants_deepest_first, replacement_kind, action_group_id }`** followed by **`Action::Copy { ..., path: p, action_group_id: Some(gid) }`** (suppressing separate Stage 4/5 deletes for those descendants).

### 6.5 Step 3 — Strict Move & Rename Detection Pass
1. **Case-Only Rename (`T.capabilities().is_case_only_rename(&old_path, &new_path)`):** Matched via `file_id` (or exact single-path correspondence on case-insensitive source) -> `Action::Move { case_only: true, .. }`. Covers **both files and directories** (e.g., `docs/` -> `Docs/`), updating all descendant `baseline_entries` paths atomically upon completion and exempting them from false `CaseCollision`. *(On NTFS/OneDrive `UnicodeSimple`, `Straße.txt -> STRASSE.txt` is a normal rename, NOT `case_only`.)*
2. **File Move/Rename:**
   - **Primary (Deterministic):** `S_current[new_path].file_id == Baseline[old_path].file_id_on(S)` (`Some`), `compare_entries(S_current[new_path], Baseline[old_path]) == Equal` (and `T[old_path]` is `Unchanged`), AND `T.supports_server_side_move`. If the file was **both renamed and modified**, do NOT promote to a standalone `Move` (which would lose edits); either degrade to `Copy + Delete` or emit a grouped `Move` + `Copy` under one `action_group_id`.
   - **Secondary (Strict Fallback when `file_id` unavailable):** ONLY when `kind == File`, `size > 0`, BOTH have matching `ContentHash` of the **same** `HashAlgorithm`, match is strictly **1-to-1 unique** across all unmatched deletes/creates, AND `T.supports_server_side_move`.
3. **Directory Move/Rename (with Independent-Edit Veto):**
   - Eligible ONLY when `T.supports_dir_move`, `old_dir`/`new_dir` match by primary `file_id`, AND every descendant of `old_dir` on `T` has **zero independent edits/creates/deletes/type-changes on `T`**, zero conflicts/blockers, and zero excluded/unreadable siblings inside `old_dir`. Otherwise veto atomic dir move and degrade to `CreateDir(new_dir)` + per-file `Move` for unchanged siblings.
4. **Replaced-Subtree Exclusion:** Never promote a `Move` whose source lies inside a directory scheduled for `ReplaceSubtree` (degrade to `Copy`).

### 6.6 Step 4 — Pre-Flight Validation & Safety Guardrails
1. **Scan Issues Propagation:** Every `ScanIssue` maps to a blocking `PlanIssue` (entire subtree for directory `PermissionDenied`).
2. **Post-Plan Case-Collision Check (`O(N)` Single-Pass Grouping):** If `!T.capabilities().is_case_sensitive()`, compute `T.capabilities().case_fold(&path)` **once per post-plan surviving path** and group into a map `key -> Vec<RelPath>` (never pairwise `O(N^2)` comparisons, keeping 500k-entry plans fast). Any key containing two or more distinct surviving paths flags all colliding paths with `PlanIssue { kind: CaseCollision, scope: Path, can_be_overridden: false }`.
3. **Filename & Path Validity Check:** Validate all target paths against `T.capabilities()` (forbidden chars, control chars, leading space, trailing space/dot, Windows reserved names incl. with extensions, OneDrive `~$` prefix, `_vti_` substring anywhere, SharePoint root `forms`, `max_component_len`, and full UTF-16 decoded path `<= max_path_len`).
4. **Non-Atomic Overwrite Safety Check:** If `!T.supports_atomic_rename` AND an action overwrites an existing file AND `VersioningPolicy::PermanentDelete` is active AND `!safety.allow_non_atomic_overwrite`, emit `PlanIssue { kind: NonAtomicOverwriteBlocked, scope: Path, can_be_overridden: true, override_requirement: ExplicitPolicyConfig { field: "safety.allow_non_atomic_overwrite" } }`.
5. **Empty-Root Sentinel:** `SafetyViolation::PossibleUnmountedRoot`.
6. **Delete Threshold Circuit Breaker:** `SafetyViolation::DeleteThresholdExceeded`.
7. **Unattended Delete Guard:** `SafetyViolation::UnattendedDeletesDisabled`.

#### Formal Semantics of `--force-delete-override`
- Strictly an **interactive, single-run CLI override** that overrides **ONLY** `SafetyViolation::DeleteThresholdExceeded`.
- **Forbidden** in `--non-interactive` and `daemon` modes (CLI MUST reject combining `--non-interactive` with `--force-delete-override`).
- **NEVER** overrides `SafetyViolation::PossibleUnmountedRoot` (requires separate explicit `--confirm-empty-root`) and **NEVER** overrides any `PlanIssue` with `can_be_overridden == false`.

### 6.7 Step 5 — Mandatory 5-Stage Dependency-Safe Action Ordering
1. **`PreReplaceDelete` & Grouped `ReplaceSubtree + Copy`** — removes/versions conflicting `EntryKind` entries (`File/Symlink -> Dir` pre-deletes), and executes grouped `ReplaceSubtree + Copy` (`Dir -> File/Symlink`, sharing `action_group_id`) consecutively. *(Safe because Step 3 forbids moves out of replaced subtrees.)*
2. **Dependency-Resolved `CreateDir` & `Move`** — evacuates any `Move` whose `from` path collides with a planned `CreateDir` target (or participates in swap cycles `A <-> B`) to `.sumsync.swap.<job8>.<op_id>`, executes `CreateDir` shallowest-first, then completes `Move`s topologically (`case_only: true` on `!supports_case_only_rename` uses 2-step `.sumsync.case.<job8>.<op_id>`).
   - **Planner-level swap-cycle evacuation:** the pure planner (`sumsync-engine`) pre-computes this evacuation at plan time. Any `Move` participating in an exact-path or case-fold **swap cycle** on its target side (detected as a directed cycle in the "`evacuating move` must fully execute before `destination-colliding move`" dependency graph) is emitted as two `Move` legs sharing one `action_group_id` — `from -> .sumsync.swap.<scope>.<op_id>` then `<temp> -> to` — where `<scope>` is a deterministic per-plan identifier (8 hex chars derived from `plan_now_ms`) and `<op_id>` is the planner's sequential operation id (the runner may re-scope the temp name at execution time; the `.sumsync.swap.` prefix keeps it system-excluded). Evacuation legs are ordinary renames (`case_only: false`, `expected_target: absent`); the completion leg carries the original move's overwrite precondition.
3. **`Copy` & `CreateSymlink`** — non-grouped transfers, parallelized within endpoint concurrency limit.
4. **`Delete` (Files & Symlinks)** — moves victim to version folder first when versioning enabled.
5. **`Delete` (Directories)** — deepest path first, non-recursive (`rmdir` semantics).

---

## 7. SQLite State, OS+Fencing Locks, Migrations & Crash Recovery (`sumsync-state`)

Enable on every connection:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### 7.1 Schema Versioning & Safe Migrations
- Track schema version via `PRAGMA user_version` + `schema_migrations`.
- **Downgrade Guard:** Refuse to open DB when `user_version > CURRENT_SCHEMA_VERSION` (`StateError::NewerSchemaVersion`).
- **Pre-Migration Online Backup:** Before migrating `v -> v+1`, copy DB via SQLite online backup API to `state.db.bak.v<v>`, then apply forward migration inside a single transaction.

### 7.2 Complete SQLite Schema (`v1`)

```sql
CREATE TABLE schema_migrations (
    version             INTEGER PRIMARY KEY,
    app_version         TEXT NOT NULL,
    applied_at_ms       INTEGER NOT NULL
);

CREATE TABLE jobs (
    job_id              TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    mode                TEXT NOT NULL,            -- 'two_way' | 'mirror' | 'update'
    compare_method      TEXT NOT NULL,
    conflict_policy     TEXT NOT NULL,
    symlink_policy      TEXT NOT NULL,
    verify_policy       TEXT NOT NULL,
    left_endpoint_json  TEXT NOT NULL,            -- Non-secret config ONLY (references keyring account_id)
    right_endpoint_json TEXT NOT NULL,
    filter_rules_json   TEXT NOT NULL,
    versioning_json     TEXT NOT NULL,
    safety_json         TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- Monotonic fencing-token lease paired with mandatory OS exclusive file lock (`locks/<job_id>.lock`)
-- Row is retained on unlock (owner_id = NULL) so `fencing_token` NEVER resets or decreases.
CREATE TABLE job_locks (
    job_id              TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL DEFAULT 0,
    owner_id            TEXT,                     -- NULL when unlocked; "<hostname>:<pid>:<uuid>" when held
    acquired_at_ms      INTEGER,
    heartbeat_at_ms     INTEGER,
    lease_ttl_ms        INTEGER NOT NULL DEFAULT 30000
);

CREATE TABLE endpoint_cursors (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL,            -- 'left' | 'right'
    delta_cursor        TEXT,                     -- OneDrive @odata.deltaLink
    root_item_id        TEXT,                     -- Canonical remote root item_id for top-down RelPath reconstruction
    root_fingerprint    TEXT,                     -- Detects swapped USB drive / remounted share
    last_full_scan_ms   INTEGER,
    PRIMARY KEY (job_id, side)
);

-- Maintained by `sumsync-runner` via `sumsync-state` (never touched directly by `sumsync-onedrive`)
CREATE TABLE remote_item_index (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL,            -- 'left' | 'right'
    item_id             TEXT NOT NULL,
    parent_id           TEXT,
    name                TEXT NOT NULL,
    rel_path            TEXT,                     -- NULL for out-of-scope ancestor chains tracked above root_item_id
    entry_json          TEXT NOT NULL,
    PRIMARY KEY (job_id, side, item_id)
);
CREATE INDEX idx_remote_item_path ON remote_item_index(job_id, side, rel_path);

-- Canonical 3-way sync baseline (updated ATOMICALLY per completed & verified action or action_group)
CREATE TABLE baseline_entries (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    rel_path            TEXT NOT NULL,
    kind                TEXT NOT NULL,            -- 'file' | 'directory' | 'symlink'
    size_bytes          INTEGER NOT NULL,
    left_file_id        TEXT,
    right_file_id       TEXT,
    left_mtime_ms       INTEGER NOT NULL,
    right_mtime_ms      INTEGER NOT NULL,
    left_etag           TEXT,
    right_etag          TEXT,
    left_ctag           TEXT,
    right_ctag          TEXT,
    hash_alg            TEXT,
    hash_value          TEXT,
    symlink_target      TEXT,                     -- Populated when kind == 'symlink'
    synced_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (job_id, rel_path)
);

CREATE TABLE sync_runs (
    run_id              TEXT PRIMARY KEY,
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL,
    started_at_ms       INTEGER NOT NULL,
    finished_at_ms      INTEGER,
    status              TEXT NOT NULL,            -- 'planned' | 'reconciling' | 'running' | 'completed' | 'aborted' | 'failed'
    unchanged_count     INTEGER NOT NULL DEFAULT 0,
    files_copied        INTEGER NOT NULL DEFAULT 0,
    files_moved         INTEGER NOT NULL DEFAULT 0,
    files_deleted       INTEGER NOT NULL DEFAULT 0,
    conflicts_count     INTEGER NOT NULL DEFAULT 0,
    bytes_transferred   INTEGER NOT NULL DEFAULT 0,
    error_summary       TEXT
);

-- Two-phase intent journal closing the FS/Cloud-vs-SQLite dual-write crash window
CREATE TABLE transfer_journal (
    run_id                  TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    job_id                  TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    op_index                INTEGER NOT NULL,
    op_id                   TEXT NOT NULL UNIQUE, -- UUID for deterministic temp & version naming
    action_group_id         TEXT,                 -- Links compound steps (e.g. ReplaceSubtree + Copy); baseline commits on group completion
    resumed_from_op_id      TEXT,                 -- Links adopted OneDrive upload session back to prior run's op_id without mutating old run
    fencing_token           INTEGER NOT NULL,
    rel_path                TEXT NOT NULL,
    action_json             TEXT NOT NULL,
    status                  TEXT NOT NULL,        -- 'pending' | 'in_progress' | 'reconcile_required' | 'resumable' | 'superseded' | 'reconciled' | 'done' | 'failed' | 'aborted'
    source_pre_state_json   TEXT,
    target_pre_state_json   TEXT,
    expected_size           INTEGER,
    expected_hash_alg       TEXT,
    expected_hash_value     TEXT,
    upload_session_url_enc  BLOB,                 -- AEAD envelope (Section 9.3); cleared on terminal status
    session_expires_ms      INTEGER,              -- Refreshed on EVERY chunk checkpoint from Graph expirationDateTime
    bytes_transferred       INTEGER NOT NULL DEFAULT 0,
    total_bytes             INTEGER NOT NULL DEFAULT 0,
    last_error              TEXT,
    updated_at_ms           INTEGER NOT NULL,
    PRIMARY KEY (run_id, op_index)
);
CREATE INDEX idx_journal_resumable ON transfer_journal(job_id, status, rel_path);
CREATE INDEX idx_journal_group ON transfer_journal(run_id, action_group_id);

-- By default, persists ONLY non-UnchangedBothSides decisions (unless verbose diagnostics requested);
-- unchanged totals are recorded in `sync_runs.unchanged_count`.
CREATE TABLE run_audit_events (
    run_id              TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    rel_path            TEXT NOT NULL,
    decision_reason     TEXT NOT NULL,
    action_summary      TEXT,
    outcome             TEXT NOT NULL,            -- 'planned' | 'executed' | 'skipped' | 'conflict' | 'blocked' | 'failed'
    detail_json         TEXT,
    timestamp_ms        INTEGER NOT NULL,
    PRIMARY KEY (run_id, seq)
);
```

### 7.3 Two-Layer Mutual Exclusion: OS Exclusive Process Lock + Monotonic `fencing_token`
To eliminate the single-host split-brain race where a paused Process A resumes after its SQLite lease expires while Process B is running:
1. **Layer 1 — Kernel-Enforced OS Exclusive Lock (Acquired FIRST):**
   - Derive `<canonical_db_dir>/locks/<job_id>.lock` from the canonicalized `state.db` directory (`0600` permissions) and acquire a non-blocking exclusive OS lock:
     - **Linux / macOS:** `flock(LOCK_EX | LOCK_NB)`
     - **Windows:** `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)`
   - Hold the open file descriptor for the **entire duration** of the run. If another local process tries to run the same job while Process A is alive (even if Process A is paused by the OS scheduler or stalled on I/O), the kernel rejects Process B immediately with `RunnerError::JobAlreadyRunning`. If Process A crashes (`SIGKILL` / power loss), the OS kernel automatically releases the lock!
2. **Layer 2 — SQLite `job_locks` Lease + Monotonic `fencing_token` (Acquired SECOND):**
   - Once Layer 1's OS exclusive lock is held, any existing non-`NULL` `owner_id` in `job_locks` belongs to a dead local process and is **immediately superseded** (no waiting `lease_ttl_ms`): inside `BEGIN IMMEDIATE`, increment `fencing_token = fencing_token + 1`, set `owner_id`, `acquired_at_ms`, `heartbeat_at_ms`.
   - Heartbeat updates every `lease_ttl_ms / 3` (10s); failure cancels all internal worker tasks via `CancellationToken` (`RunnerError::LeaseLost`).
   - Every SQLite write verifies `(job_id, owner_id, fencing_token)` inside `BEGIN IMMEDIATE` (protecting against stale internal tasks or simulated lease takeover).
3. **Release Order:** Clear `job_locks.owner_id = NULL` (preserving `fencing_token`) -> drop OS file lock.
4. **Scope Honesty:** Local OS lock + local SQLite `fencing_token` guarantees single-host split-brain exclusion. Running the same job concurrently from *multiple independent machines* against a shared remote is explicitly unsupported in the single-host core (`v0.1`–`v0.5`) and would require distributed lock coordination or server-side fencing tokens.

### 7.4 Transfer Journal Lifecycle, Startup Reconciliation, Compound Groups & Clean Resumable Handoff

#### Journal Status States
| Status | Meaning |
|---|---|
| `pending` | Planned, not yet started |
| `in_progress` | Actively executing under current `fencing_token` |
| `reconcile_required` | Set on startup for crashed `in_progress` ops awaiting endpoint inspection |
| `resumable` | Interrupted chunked upload with valid, unexpired `upload_session_url_enc` available to be adopted |
| `superseded` | Prior run's `resumable` row cleanly adopted (or replaced) by a newer `sync_run` (old run history stays immutable!) |
| `reconciled` | Verified committed on endpoint during Startup Reconciliation; baseline updated |
| `done` | Completed and verified normally; baseline updated |
| `failed` | Terminal error; not auto-resumed |
| `aborted` | Rolled back / temp files cleaned; will be re-planned fresh if still needed |

#### Startup Reconciliation Decision Matrix (Pre-Scan Recovery)
On job startup (under OS lock + `fencing_token`), any interrupted `in_progress` rows are transitioned to `reconcile_required` and resolved before scanning:

- **Pre-step — Stranded `.sumsync.swap.*` / `.sumsync.case.*` Recovery:** Match stranded swap/case temp paths against `reconcile_required` `Move` rows before scanning or running `cleanup_temp_files`:
  - If destination is absent and source/temp matches expected source state, complete the intended rename and advance to **Case A**;
  - If destination already exists or rename cannot complete safely, roll back the temp entry to its original path (when original is absent) and fall into **Case B**;
  - Generic `cleanup_temp_files` MUST NEVER delete `.sumsync.swap.*` or `.sumsync.case.*`.

| Outcome | Applies When | Recovery Action |
|---|---|---|
| **Case A — Committed on Target** | Target matches expected post-state (`expected_size` + `expected_hash` for `Copy`, destination matches & source absent for `Move`, target absent for `Delete`, dir/symlink present for `CreateDir`/`CreateSymlink`) | Mark row `reconciled`, clear `upload_session_url_enc = NULL`, update `baseline_entries` (or commit full `action_group_id` once the final step of the group is verified). |
| **Case B — Uncommitted / External Edit** | (1) Target still matches `target_pre_state` (or `.sumsync.tmp.<job8>.<op_id>` remains): OR (2) on an atomic endpoint (`supports_atomic_rename == true`), target matches NEITHER `target_pre_state` NOR expected post-state (external concurrent edit during crash). | For (1): delete `.sumsync.tmp.*` (or keep valid unexpired OneDrive `upload_session_url_enc` as `resumable`), mark `aborted` (or `resumable`), leave `baseline_entries` untouched. For (2): do NOT mutate target or baseline; clean temp file, mark `aborted`, let the next fresh scan surface a normal conflict. |
| **Case C — Non-Atomic Overwrite Interrupted Mid-Write** | `!supports_atomic_rename` AND an overwriting `Copy` crashed mid-write leaving target matching NEITHER `target_pre_state` NOR expected post-state. | If versioning copy exists at `<version_root>/<ts>_<run_id>/<op_id>/<rel_path>`: restore it atomically/back to `rel_path`, mark `aborted`, keep `baseline_entries` untouched so the next fresh plan retries cleanly with zero data loss. If `PermanentDelete` + `allow_non_atomic_overwrite = true` (no backup exists): mark `failed`, keep `baseline_entries` untouched, and emit an explicit recovery audit event rather than guessing which version won. |

#### Compound Group (`action_group_id`) Crash-Recovery Rule
- When operations belong to an `action_group_id` (e.g., `ReplaceSubtree(Project/)` + `Copy(File Project)`):
  1. Each step writes its own `transfer_journal` row sharing `action_group_id`.
  2. `baseline_entries` for the group (`Project/` and its old children + the new `File Project`) MUST NOT be updated until the **final step** of the group completes and passes verification — then all baseline deletions + new baseline insert commit in **one atomic SQLite transaction**.
  3. If a crash happens mid-group (e.g., `ReplaceSubtree` moved `Project/` to `.sumsync-versions`, crash before `Copy(File Project)`): Startup Reconciliation sees the incomplete group, verifies whether the final `Copy` landed (Case A -> commit entire group baseline; Case B -> mark incomplete steps `aborted` while keeping `baseline_entries` intact and preserving the `.sumsync-versions` copy so the next fresh plan safely completes the replacement without losing data!).

#### Clean Resumable Upload Adoption Across Runs
- When a new `sync_run` (`new_run_id`, `new_fencing_token`) plans a `Copy` to OneDrive for `rel_path`, it checks for the latest `status = 'resumable'` row for `(job_id, rel_path)`:
  - **If `source_pre_state` matches current source AND `now_ms < session_expires_ms`:**
    1. Decrypt `upload_session_url_enc` (using old row's full Section 9.3 AAD: `version || key_id || job_id || old_run_id || old_op_id`), verify via `GET uploadUrl` -> `nextExpectedRanges`.
    2. Create a **brand-new** `transfer_journal` row in `new_run_id` (`new_op_id`, `new_fencing_token`, **`resumed_from_op_id = old_op_id`**), re-encrypting the session URL under the new row's Section 9.3 AAD (`version || key_id || job_id || new_run_id || new_op_id`).
    3. Mark the old row `status = 'superseded'` and clear `old.upload_session_url_enc = NULL` in the same SQLite transaction (never mutating the old run's `fencing_token` or run summary!).
    4. Resume uploading chunks, updating `session_expires_ms` and `bytes_transferred` on the **new** row at every chunk checkpoint!
  - **If expired, `HTTP 404`, source changed, or no longer in plan:** best-effort `DELETE uploadUrl`, clear `upload_session_url_enc`, mark old row `'aborted'`.

### 7.5 `BaselineEntry` Consistency & Update Rules
`baseline_entries` represents ONLY the **last verified, mutually consistent state** across both sides:
- **Updated ONLY on:** verified `Copy`/`Move`/`CreateDir`/`CreateSymlink`, completed `action_group_id` (`ReplaceSubtree + Copy`), `RecordBaselineOnly`, completed `Delete`, `ForgetBaseline`, or `RefreshFileIdOnly` (updates `file_id` only).
- **NEVER updated on:** unresolved `Conflict`, failed `VerifyPolicy`, `SkippedConcurrentModification`, incomplete `action_group_id`, partial transfer, `PlanIssue` block, or single-side unpropagated mutation.

---

## 8. Execution Safety, Atomicity & Verification (`sumsync-runner`)

### 8.1 Backend Atomicity Matrix

| Backend | Atomic Write Mechanism | Capability Flag | Failure / Non-Atomic Fallback |
|---|---|---|---|
| **Local (POSIX)** | Write `.sumsync.tmp.<job8>.<op_id>` -> `sync_all` -> `set_mtime` -> `sync_all` -> `rename` -> `fsync(parent)` | `supports_atomic_rename = true` | Orphan `.sumsync.tmp.*` cleaned on startup |
| **Local (Windows)** | Write `.sumsync.tmp.<job8>.<op_id>` -> `sync_all` -> `set_mtime` -> `sync_all` -> `MoveFileExW` | `supports_atomic_rename = true` | Sharing violation leaves target untouched; returns retryable `TargetLocked` |
| **OneDrive** | Upload session atomic on final chunk (`If-Match` on `createUploadSession`) | `supports_atomic_rename = true` | Expired session restarts cleanly; `QuickXorHash` verified post-upload |
| **S3** | `PutObject` / Multipart `CompleteMultipartUpload` natively atomic | `supports_atomic_rename = true` | Abort incomplete multipart uploads on failure |
| **SMB2/3** | Write `.sumsync.tmp.<job8>.<op_id>` -> `FileRenameInformation(ReplaceIfExists)` | `supports_atomic_rename = true` | Falls back to versioning-before-overwrite if server rejects atomic replace |
| **SFTP** | Write `.sumsync.tmp.<job8>.<op_id>` -> `posix-rename@openssh.com` when advertised | Dynamic (probed) | If unsupported: `supports_atomic_rename = false`; requires versioning or explicit `allow_non_atomic_overwrite` + Case C recovery |
| **WebDAV** | `PUT` temp + `MOVE Overwrite: T` when supported | Dynamic (probed) | Same non-atomic guard + Case C recovery |

### 8.2 Two-Sided Optimistic Concurrency (TOCTOU Guards)
1. **Source Stability Guard:** Snapshot source before `read_stream`; compute streaming hash while reading; immediately after EOF (and before target rename or sending OneDrive's buffered final chunk), `before_commit` re-stats Source (`size`, `mtime_ms`, `etag`). If mutated mid-read -> abort commit, clean temp / `DELETE uploadUrl`, emit `ExecutionEvent::SkippedConcurrentModification`.
2. **Target Conditional Guard:** Pass `ExpectedEntryState` into `write_stream`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`, and `create_symlink`. Cloud endpoints pass documented `If-Match`; local endpoints perform pre-check + versioning-before-destructive-ops.

### 8.3 Post-Copy Content Verification (`VerifyPolicy`)
- **`StreamHash` (default):** Compute streaming `Blake3` (integrity hash on local/streaming copies) or `QuickXor` (provider checksum for OneDrive), assert `bytes_written == expected_size`, verify target hash when returned by endpoint, and record verified hash in baseline.
- **`VerifyReadBack`:** For local/temp-based endpoints, `write_stream` re-reads `.sumsync.tmp.<job8>.<op_id>` from disk and verifies `Blake3` hash against the exact source hash returned by `before_commit` **BEFORE** atomic rename! For remote endpoints, calls `compute_hash` on target before committing baseline.

### 8.4 Collision-Free Versioning Before Destructive Operations
- When `VersioningPolicy::MoveToTrashFolder` is active, `Delete`, overwriting `Copy`, `PreReplaceDelete`, and `ReplaceSubtree` FIRST move the existing victim (file or entire directory subtree) to:
  ```text
  <version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>
  ```
- Retention cleanup runs ONLY after a sync finishes with status `'completed'` and zero errors.

### 8.5 Formal Execution Event Stream (`ExecutionEvent`)

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEvent {
    LockAcquired { job_id: String, fencing_token: i64 },
    LeaseLost { job_id: String, fencing_token: i64 },
    ReconciliationStarted { interrupted_run_id: String, pending_ops: usize },
    ReconciliationCompleted { reconciled: usize, resumable: usize, aborted: usize, failed: usize },
    ScanProgress { side: Side, entries_scanned: usize },
    PlanReady { actions: usize, conflicts: usize, issues: usize, safety_violations: usize },
    ActionStarted { op_index: usize, op_id: String, path: RelPath },
    TransferProgress { op_id: String, path: RelPath, bytes_transferred: u64, total_bytes: u64 },
    ActionCompleted { op_index: usize, op_id: String, path: RelPath },
    SkippedConcurrentModification { op_id: String, side: Side, path: RelPath },
    VerificationFailed { op_id: String, path: RelPath, reason: String },
    SafetyBlocked { violations: Vec<SafetyViolation> },
    RunFinished { run_id: String, status: String, files_copied: usize, files_moved: usize, files_deleted: usize, conflicts: usize },
}
```

---

## 9. Security & Secrets Model

1. **Zero Secrets in Config or Job Tables:** `jobs` and TOML configs store only opaque `account_id` references.
2. **Credential Storage & Headless Daemon Unlock:** OS keyring (`keyring` crate) primary; encrypted file vault (Argon2id/keyfile + `ChaCha20-Poly1305`, `0600`) for headless Linux without D-Bus. Unattended `sumsync daemon` unlocks via `systemd` `LoadCredential=` or a `0600` keyfile (interactive runs prompt for the Argon2id passphrase when no OS keyring is available).
3. **Formal AEAD Envelope for `transfer_journal.upload_session_url_enc`:**
   - Algorithm: `ChaCha20-Poly1305` (256-bit key stored in OS keyring / headless vault).
   - Binary envelope layout:
     ```text
     version (1 byte = 0x01) || key_id (4 bytes u32 BE) || nonce (12 bytes CSPRNG, unique per encryption) || ciphertext || poly1305_tag (16 bytes)
     ```
   - **Mandatory Associated Data (AAD):** `"sumsync:transfer_journal:upload_session_url:v1:" || version (1B) || key_id (4B BE) || ":" || job_id || ":" || run_id || ":" || op_id` where `job_id`, `run_id`, and `op_id` are validated canonical UUIDs (including the 5-byte envelope header in AAD authenticates `version` and `key_id` against tampering, while preventing transplanting ciphertext across jobs, runs, or ops; adoption into a new run re-encrypts with a fresh random 12-byte nonce and the new run's AAD!).
   - **Key Rotation:** Increment `key_id`; retain previous key version in keyring/vault only until all `resumable` rows using old `key_id` are superseded/cleared.
   - Always wipe `upload_session_url_enc = NULL` on terminal status (`done`, `reconciled`, `superseded`, `failed`, `aborted`).
4. **Filesystem Permissions:** State DB (`state.db`, `-wal`, `-shm`), lock files, config dir, and audit logs created owner-only (`0700` dirs / `0600` files on Unix; owner-only ACL on Windows).
5. **In-Memory & Log Redaction:** Wrap all tokens, passwords, and session URLs in `secrecy::SecretString`; never log auth headers, tokens, or session URLs.
6. **Path Traversal Defense:** `RelPath` forbids `..`, leading `/`, NUL; `LocalEndpoint` enforces canonical root containment.

---

## 10. Verification & `proptest` Invariants (Mandatory CI Gate)

Every PR touching `sumsync-model`, `sumsync-engine`, `sumsync-state`, or `sumsync-runner` MUST pass these deterministic `proptest` suites on `MemoryEndpoint`:

| # | Invariant Name | Specification |
|---|---|---|
| **I1** | **Idempotency** | After a successful sync with zero unresolved conflicts, immediately planning a second sync MUST produce **0 actions**. |
| **I2** | **No Unintended / Silent Data Loss** | For any random mutation sequence on Left & Right, excluding explicitly authorized deletions (`Mirror` with `PermanentDelete`, or `TwoWay` delete of an unmodified baseline entry), if a file's content was modified on side `S` since baseline, its exact bytes MUST still exist after sync (at `rel_path`, in a conflict-renamed file, or in `.sumsync-versions`). |
| **I3** | **Crash, Dual-Write & Compound-Group Convergence** | Inject mid-op crashes (`fail_on_op_index(k)`), dual-write crashes (`crash_after_write_before_ack(k)`), and mid-`action_group_id` crashes (`ReplaceSubtree` before `Copy`). Restarting sync MUST reconcile cleanly and converge to the exact same final state & baseline as an uninterrupted run, with zero temp remnants and zero false conflicts. |
| **I4** | **Mid-Stream Drop & Atomicity-Aware Safety** | Inject `fail_after_bytes(n)` mid-transfer: (a) an incomplete transfer MUST NEVER update `baseline_entries` or mark a partial file synced; (b) on atomic endpoints (`supports_atomic_rename == true`), target MUST NOT be partially overwritten or corrupted; (c) on non-atomic endpoints, original target MUST be preserved in `.sumsync-versions` (or destructive overwrite blocked unless `allow_non_atomic_overwrite` opted in) and Case C MUST recover cleanly; (d) `resumable` sessions adopt into a new run via `resumed_from_op_id` cleanly. |
| **I5** | **Rename Efficiency & Ambiguity Safety** | Renaming a file or clean folder of `N` files with stable `file_id` generates zero-byte `Move` ops; ambiguous duplicates without `file_id` and folders with independently modified descendants on target MUST NEVER trigger unsafe renames. |
| **I6** | **Cross-OS Case Safety** | Syncing `linux_ext4` (`Readme.md` + `readme.md`, `Café.txt` + `CAFÉ.txt`) -> `windows_ntfs` / `onedrive_business` emits `PlanIssueKind::CaseCollision` and refuses to overwrite, while distinct 1-to-1 names (`Straße.txt` + `STRASSE.txt`, `Maße.txt` + `Masse.txt`) do NOT emit false `CaseCollision` under `CaseFoldingMode::UnicodeSimple`. Verified via exhaustive Unicode scalar + `proptest` monotonicity checks, a `v0.1` one-sided real Windows NTFS `$UpCase` soundness test (`GetVolumeInformationW == "NTFS"`, `real_ntfs_collision ==> paths_case_collide`, logging safe over-detections) on `windows-latest` CI, plus `v0.2` one-sided soundness tests across legacy-NTFS / `FAT32` / `exFAT` VHDs (`fat32_usb` `UnicodeSimple`) and `macos-latest` APFS (`macos_apfs` `UnicodeFull`). |
| **I7** | **FAT32 Granularity & Hash Strictness** | 2000ms mtime rounding on `fat32_usb` triggers zero spurious re-sync loops; mismatched hash algorithms (`Blake3` vs `QuickXor`) with equal size+mtime NEVER silently report `Equal`. |
| **I8** | **Unmounted Root Circuit Breaker** | Simulating an unmounted NAS/USB (0 files vs. non-empty baseline) triggers `SafetyViolation::PossibleUnmountedRoot` and performs **0 deletes**. |
| **I9** | **QuickXorHash Conformance** | Pure-Rust `QuickXorHash` matches Microsoft's official reference test vectors (empty, `<20B`, exact `20B`, `>1MiB`, multi-chunk streaming). |
| **I10** | **Ancestor / Descendant & Unreadable-Dir Subtree Safety** | Deleting `dir/` on side `A` while creating/modifying `dir/new.txt` on side `B`, OR `PermissionDenied` on directory `Private/` during scan, MUST NEVER delete `dir/new.txt` or descendants under `Private/`. |
| **I11** | **Type Conflict (`File <-> Dir`), Case-Only Rename & NFC Collision Safety** | Both `File -> Dir` and `Dir -> File` (`ReplaceSubtree` + `action_group_id`), case-only renames on case-insensitive targets, and Linux NFC/NFD collisions never violate ordering, fail mid-run, or lose data. |
| **I12** | **Source Mid-Read Mutation & Split-Brain Lock Exclusion** | (a) Mutating source mid-read aborts target commit without corruption; (b) **Split-Brain Test:** Process A passes `verify_fencing_token` and pauses — Process B MUST be blocked by the OS exclusive file lock while A is alive; if a simulated crash releases the OS lock and Process B advances `fencing_token`, any resumed stale task from A MUST abort with `LeaseLost` before mutating SQLite or endpoints. |

---

## 11. CLI Surface (`sumsync-cli`)

```bash
# Create a local sync job (Mirror requires explicit --confirm-mirror-destructive in scripts)
sumsync job create "Home-Backup" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/backup/Docs \
  --exclude "**/node_modules/**" --exclude "**/.git/**" \
  --versioning trash:30d

# Dry-run diff preview (default safe workflow; supports --json)
sumsync plan "Home-Backup"
sumsync plan "Home-Backup" --json

# Execute planned sync (--force-delete-override is interactive-only and forbidden with --non-interactive)
sumsync sync "Home-Backup"

# Inspect audit trail, conflicts, and version snapshots (v0.2+)
sumsync audit <run-id> --json
sumsync conflicts list "Home-Backup"
sumsync versions list "Home-Backup"

# Authenticate Microsoft account (v0.3+: PKCE or --device-code)
sumsync auth login onedrive --name home
sumsync auth login onedrive --name work --tenant <tenant-id> --client-id <optional-byo-id>

# Daemon mode (runs scheduled & real-time jobs; systemd-ready)
sumsync daemon --config ~/.config/sumsync/config.toml
```

---

## 12. Phased Release Roadmap & Engineering Rules

### 12.1 Staged Release Plan (Verify Local Core Before Cloud)

| Release | Scope | Milestones / Crates | Mandatory Gate |
|---|---|---|---|
| **v0.1** | Local ↔ Local CLI (`TwoWay` / `Mirror` / `Update`), dry-run `plan`, `sync`, `audit` | Steps 1–4 + core Step 5 + local Step 7 | Unit + exhaustive 3-way table tests |
| **v0.2** | Full hardening: OS lock + `fencing_token`, Startup Reconciliation, `ReplaceSubtree` groups, `VerifyReadBack`, migrations, conflict/version CLI | Full Step 5 hardening | **All `proptest` invariants I1–I8, I10–I12 + Linux/Windows real FS integration tests passing** |
| **v0.3** | OneDrive Personal (`PKCE` + Device Code, `/delta`, resumable chunked upload, `QuickXorHash`) | Step 6 (`sumsync-onedrive` Personal) | **I9** + mocked Graph HTTP chaos tests + real dogfooding |
| **v0.4** | OneDrive for Business & SharePoint Document Libraries (BYO Entra ID, consent & assignment diagnostics) | Step 6 (Business/SharePoint) | Work M365 + SharePoint integration suite |
| **v0.5** | NAS & Cloud backends (`SMB2/3`, `SFTP`, `S3`, `WebDAV`) | Step 8 (`sumsync-remote`) | Cross-protocol integration tests |

### 12.2 Implementation Order (Strict Dependency Order)
1. **Step 1:** Scaffold `sum-sync/` Cargo workspace + `sumsync-model` (`RelPath` NFC + `icu_casemap` full Unicode case folding, core types, `HashStrength`, `ExpectedEntryState`, policies with `HashIfAvailable` default, `DiffPlan`/`Action`/`PlanIssue` contracts + full unit tests).
2. **Step 2:** `sumsync-engine` (pure 3-way planner covering Tables 6.3a/6.3b/6.3c, unreadable subtree barriers, size-boundary cross-side protection, strict hash comparison, ancestor/descendant & `ReplaceSubtree` grouping pass, strict file/dir/case-only rename detector, pre-flight case/filename/OneDrive 400-char UTF-16/non-atomic checks, 5-stage dependency-safe ordering + exhaustive table tests).
3. **Step 3:** `sumsync-storage` (`StorageEndpoint` conditional trait incl. `stat`, `create_symlink`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`, `compute_temp_hash`, `enumerate_subtree_by_id`, `MemoryEndpoint` chaos harness, `LocalEndpoint` with atomic writes + dual `sync_all` + parent dir `fsync` + Windows `\\?\` + NFC collision detection + symlink containment).
4. **Step 4:** `sumsync-state` (SQLite WAL + `synchronous = FULL`, `user_version` migrations with online backup + downgrade guard, monotonic `fencing_token` `job_locks`, `baseline_entries` incl. `symlink_target`, `transfer_journal` incl. `action_group_id` & `resumed_from_op_id`, `run_audit_events` + CRUD tests).
5. **Step 5:** `sumsync-runner` (OS exclusive file lock + fenced SQLite lease + heartbeat, Startup Reconciliation Cases A/B/C + compound group recovery + clean `resumable` adoption, DAG-clean delta merge, two-pass hash loop, two-sided TOCTOU, `VerifyPolicy`, collision-free versioning + **all `proptest` invariants I1–I8, I10–I12** + real Linux/Windows OS integration tests).
6. **Step 6:** `sumsync-onedrive` (`QuickXorHash` + **I9**, least-privilege `Files.ReadWrite` PKCE/Device Code + `AADSTS65001`/`AADSTS50105` diagnostics, pure `DeltaBatch` returning last-occurrence deduplicated items, verified Graph `If-Match` matrix, optional `cTag`, AEAD-encrypted resumable 320 KiB chunked upload with per-chunk `session_expires_ms` refresh + final-chunk source guard + post-upload verification + mock HTTP tests).
7. **Step 7:** `sumsync-cli` (`job`, `plan`, `sync`, `audit`, `conflicts`, `versions`, `auth`, `daemon` — Local CLI delivered first for `v0.1`/`v0.2`, OneDrive commands wired in `v0.3`).
8. **Step 8:** `sumsync-remote` (`smb2` + `russh-sftp` + `opendal` for NAS & S3/WebDAV backups).

### 12.3 Hard Engineering Rules
1. **Work one crate/milestone at a time** in strict dependency order; verify each milestone before moving to the next.
2. **Never weaken an invariant test (I1–I12)** in Section 10 to make failing code pass — fix the engine, state layer, or runner instead.
3. **Never add I/O, `tokio`, or `std::fs` to `sumsync-model` or `sumsync-engine`.**
4. **Never add `sumsync-state` as a dependency of `sumsync-onedrive` or `sumsync-storage`.**
5. **Never log OAuth tokens, refresh tokens, upload session URLs, or SMB/SFTP credentials** (wrap secrets in `secrecy::SecretString`).
6. **Run the full verification suite** (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`, `cargo test --workspace --locked`, and `bash .github/scripts/check-dag.sh`) before merging changes.
7. **Follow [Conventional Commits v1.0.0](https://www.conventionalcommits.org/)** (`<type>(<optional-scope>): <description>`, e.g. `feat(engine): ...`, `fix(model): ...`, `test(model): ...`, `docs: ...`).

---

## 13. Implementation Readiness & Acceptance Criteria

| Area | Acceptance Criterion (Required Before Shipping Target Release) | Target |
|---|---|---|
| **Concurrent Execution (Split-Brain)** | Kernel-enforced OS exclusive lock (`flock`/`LockFileEx`) acquired before SQLite monotonic `fencing_token` lease; single-host split-brain prevented even across process pause/lease expiry; stale tasks abort with `LeaseLost`, verified by **I12**. | `v0.2` |
| **SQLite Durability & Recovery** | `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;` enforced on all connections; online pre-migration backup (`state.db.bak.v<N>`); downgrade guard rejects `user_version > CURRENT`. | `v0.1` |
| **Plan-to-Sync Drift** | `sumsync plan` is an advisory preview. `sumsync sync` acquires OS lock + fenced lease, runs Startup Reconciliation, performs fresh scan + plan under lock, and uses conditional target ops + source stability guards during execution. | `v0.1` |
| **Conflict Resolution (`MarkForReview`)** | Unresolved conflicts persist in `run_audit_events` with both sides' metadata and remain untouched across runs until resolved via `sumsync conflicts list/resolve` (CLI), interactive clients, or explicit policy override. | `v0.2` |
| **Cooperative Cancellation** | `SIGINT`/`SIGTERM` triggers `CancellationToken`: stops dispatching new ops, aborts in-flight temp writes cleanly, preserves valid `resumable` upload sessions, and releases SQLite lease + OS lock cleanly. | `v0.2` |
| **Filter Changes & Size Boundaries** | Adding an `--exclude` rule never deletes baseline entries (`ExcludedByUserFilter`); size filter boundary mismatches never delete files (`SizeFilterBoundaryConflict`). Explicit `sumsync baseline prune-excluded` clears stale excluded baseline rows. | `v0.1` |
| **Journal & Audit Retention** | Maintenance prunes completed/aborted/superseded `sync_runs`, `transfer_journal`, and `run_audit_events` older than retention policy (default 90 days / 200 runs), NEVER pruning active, `reconcile_required`, or `resumable` rows. | `v0.2` |
| **Versioning Uniqueness & Restore** | Every overwritten/deleted file or replaced subtree is preserved at `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` with zero same-second collisions; `sumsync versions list/restore` restores atomically. | `v0.2` |
| **Memory & Scale Budgets** | Streaming I/O with bounded chunk buffers (<= 10 MiB per worker) and bounded concurrency semaphore; file contents never buffered whole in RAM; remote metadata indexed in SQLite (`remote_item_index`); `run_audit_events` omits `UnchangedBothSides` by default (summary count stored in `sync_runs.unchanged_count`, and `DiffPlan.decisions` omits unchanged rows unless verbose diagnostics are requested) to keep 500k-entry jobs fast and bounded on disk and RAM. Target baseline: >= 500,000 entries per job. | `v0.2` |
| **Real OS Integration Tests** | Dedicated integration test suites on real **Linux (`ext4`)** and **Windows (`NTFS`)** filesystems (in addition to `MemoryEndpoint` `proptest`), covering atomic `rename`/`MoveFileExW`, sharing violations, Windows `\\?\` long paths, `PermissionDenied` directory barriers, and symlinks. | `v0.2` |
