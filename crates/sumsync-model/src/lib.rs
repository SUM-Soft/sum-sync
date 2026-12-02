#![forbid(unsafe_code)]
//! Pure, zero-I/O domain model for **SumSync**.
//!
//! This crate strictly contains only data types, normalized paths, policy
//! definitions, filter evaluation, endpoint capability descriptors, and
//! planning/audit enums. It MUST NOT depend on any async runtime, filesystem
//! I/O (`std::fs`), network stack, or database driver.

pub mod audit;
pub mod capabilities;
pub mod error;
pub mod path;
pub mod policy;
pub mod types;

pub use audit::{
    AuditOutcome, CompareOutcome, ConflictKind, DecisionReason, JournalStatus, PlanIssue,
    SafetyViolation,
};
pub use capabilities::EndpointCapabilities;
pub use error::{ConfigError, FilterError, HashError, PathError};
pub use path::RelPath;
pub use policy::{
    CompareMethod, CompiledFilterRules, ConflictPolicy, FilterDecision, FilterRules, JobConfig,
    SafetyPolicy, SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
pub use types::{
    BaselineEntry, ContentHash, DeletedItem, EndpointSnapshot, EntryKind, FileEntry, HashAlgorithm,
    RootInfo, ScanIssue, Side,
};
