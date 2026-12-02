//! Pure planning output contracts (`DiffPlan`, `Action`, `Conflict`, `PathDecision`)
//! produced by `sumsync-engine` and executed by `sumsync-runner`.

use serde::{Deserialize, Serialize};

use crate::audit::{ConflictKind, DecisionReason, PlanIssue, SafetyViolation};
use crate::path::RelPath;
use crate::types::{EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, Side};

/// Atomic execution step inside a [`DiffPlan`].
///
/// Compound operations (e.g. `Directory -> File` replacement via `ReplaceSubtree + Copy`)
/// share a common `action_group_id` so `baseline_entries` commits atomically only once the
/// entire logical group completes.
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
    /// Compound `Directory -> File` (or `Symlink`) replacement: moves entire old subtree to
    /// `.sumsync-versions` (or deletes deepest-first under `PermanentDelete`) before copying
    /// the replacement entry under the same `action_group_id`.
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

impl Action {
    /// Returns the primary [`RelPath`] affected by this action.
    pub fn primary_path(&self) -> &RelPath {
        match self {
            Self::CreateDir { path, .. }
            | Self::CreateSymlink { path, .. }
            | Self::Copy { path, .. }
            | Self::Delete { path, .. }
            | Self::ReplaceSubtree { path, .. }
            | Self::RecordBaselineOnly { path }
            | Self::RefreshFileIdOnly { path }
            | Self::ForgetBaseline { path } => path,
            Self::Move { to, .. } => to,
        }
    }

    /// Returns the compound `action_group_id` if this action is part of an atomic group.
    pub fn action_group_id(&self) -> Option<&str> {
        match self {
            Self::CreateDir {
                action_group_id, ..
            }
            | Self::CreateSymlink {
                action_group_id, ..
            }
            | Self::Copy {
                action_group_id, ..
            }
            | Self::Move {
                action_group_id, ..
            }
            | Self::Delete {
                action_group_id, ..
            } => action_group_id.as_deref(),
            Self::ReplaceSubtree {
                action_group_id, ..
            } => Some(action_group_id.as_str()),
            Self::RecordBaselineOnly { .. }
            | Self::RefreshFileIdOnly { .. }
            | Self::ForgetBaseline { .. } => None,
        }
    }
}

/// Unresolved concurrent conflict surfaced by `sumsync-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub path: RelPath,
    pub kind: ConflictKind,
    pub left: Option<FileEntry>,
    pub right: Option<FileEntry>,
}

/// Per-path decision audit record emitted by `sumsync-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathDecision {
    pub path: RelPath,
    pub reason: DecisionReason,
    pub action_indices: Vec<usize>,
    pub conflict: Option<Conflict>,
    pub issue_indices: Vec<usize>,
}

/// Complete deterministic output of the pure 3-way diff planner (`sumsync-engine`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiffPlan {
    pub actions: Vec<Action>,
    pub hash_requests: Vec<(Side, RelPath, HashAlgorithm)>,
    pub conflicts: Vec<Conflict>,
    pub issues: Vec<PlanIssue>,
    pub safety_violations: Vec<SafetyViolation>,
    /// Count of `UnchangedBothSides` paths summarized without materializing per-path
    /// [`PathDecision`] rows (keeping 500k-entry plans bounded unless verbose diagnostics are requested).
    pub unchanged_count: usize,
    pub decisions: Vec<PathDecision>,
}
