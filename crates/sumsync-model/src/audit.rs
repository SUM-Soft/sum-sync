//! Planning comparison outcomes, conflicts, pre-flight issues, safety violations,
//! transfer journal states, and structured audit reasons.

use serde::{Deserialize, Serialize};

use crate::path::RelPath;
use crate::policy::ConflictPolicy;
use crate::types::{EntryKind, HashAlgorithm, Side};

/// Result of comparing two file entries under a [`crate::CompareMethod`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOutcome {
    Equal,
    Different,
    /// Runner must compute `target_alg` on missing/mismatched side(s) and re-run the pure planner.
    NeedsCommonHash {
        target_alg: HashAlgorithm,
    },
    /// Required hash comparison cannot be completed on at least one endpoint; NEVER treated as `Equal`.
    UnknownHashUnavailable,
}

/// Classification of concurrent conflicts detected during 3-way diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    BothCreatedDifferent,
    BothModified,
    ModifyDelete {
        modified_side: Side,
    },
    TypeMismatch {
        left_kind: EntryKind,
        right_kind: EntryKind,
    },
    DeleteModifySubtree {
        deleted_side: Side,
    },
}

/// Pre-flight or scan issue blocking mutation of one or more specific paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanIssue {
    CaseCollision {
        target_side: Side,
        case_folded_key: String,
        paths: Vec<RelPath>,
    },
    NormalizationCollision {
        side: Side,
        normalized_path: RelPath,
        raw_names: Vec<String>,
    },
    InvalidRemoteName {
        target_side: Side,
        path: RelPath,
        reason: String,
    },
    UnsupportedSymlink {
        target_side: Side,
        path: RelPath,
    },
    UpdateTypeConflict {
        path: RelPath,
        left_kind: EntryKind,
        right_kind: EntryKind,
    },
    HashUnavailable {
        path: RelPath,
        reason: String,
    },
    SubtreeScanIncomplete {
        side: Side,
        barrier_path: RelPath,
        affected_path: RelPath,
        message: String,
    },
    ScanPermissionDenied {
        side: Side,
        path: RelPath,
        message: String,
    },
    InvalidLocalPath {
        side: Side,
        raw_path: String,
        reason: String,
    },
}

/// Run-level safety guardrail violation that aborts automated execution unless overridden.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyViolation {
    PossibleUnmountedRoot {
        empty_side: Side,
        baseline_count: usize,
    },
    DeleteThresholdExceeded {
        planned_deletes: usize,
        baseline_count: usize,
        delete_percent: f32,
        max_count: Option<usize>,
        max_percent: Option<f32>,
    },
    UnattendedDeletesDisabled {
        planned_deletes: usize,
    },
}

/// Structured, auditable explanation for every path evaluated by `sumsync-engine`.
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
    SymlinkSkippedByPolicy,
    NeedsHashComparison,
    BlockedByUnreadableAncestor,
    ConflictDetected(ConflictKind),
    ConflictResolvedByPolicy(ConflictPolicy),
    BlockedByPlanIssue,
}

/// Canonical 8-state lifecycle for `transfer_journal` entries in `sumsync-state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStatus {
    Pending,
    InProgress,
    ReconcileRequired,
    Resumable,
    Reconciled,
    Done,
    Failed,
    Aborted,
}

/// Outcome recorded per entry in `run_audit_events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Planned,
    Executed,
    Skipped,
    Conflict,
    Blocked,
    Failed,
}
