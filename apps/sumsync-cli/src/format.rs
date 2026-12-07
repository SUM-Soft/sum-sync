//! Human-readable and structured JSON formatting for `sumsync-cli`.

use std::fmt::Write as _;

use serde::Serialize;
use sumsync_model::{Action, DiffPlan, ExecutionEvent, JournalStatus, RelPath, SyncMode};
use sumsync_runner::{
    ConflictRecord, EndpointConfig, SyncOutcome, VersionRestoreReport, VersionSnapshot,
};
use sumsync_state::{JobRecord, RunAuditEvent, SyncRun, TransferJournalEntry};

/// Structured JSON payload for `sumsync job show --json`, `job create --json`, and `job update --json`.
#[derive(Debug, Serialize)]
pub struct JobShowReport {
    pub job: JobRecord,
    pub left_uri: String,
    pub right_uri: String,
    pub baseline_entries: usize,
    pub latest_run: Option<SyncRun>,
}

/// Structured JSON payload for `sumsync job delete --json`.
#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct JobDeleteReport {
    pub job_id: String,
    pub job_name: String,
    pub deleted: bool,
    pub endpoint_files_touched: bool,
    pub baseline_entries_removed: usize,
    pub sync_runs_removed: usize,
    pub discarded_recovery_entries: usize,
    pub forced: bool,
    pub lock_file_removed: bool,
}

/// Summary counts derived from a [`DiffPlan`].
#[derive(Debug, Serialize)]
pub struct PlanSummary {
    pub actions: usize,
    pub copies: usize,
    pub moves: usize,
    pub deletes: usize,
    pub directories: usize,
    pub replace_subtrees: usize,
    pub baseline_updates: usize,
    pub conflicts: usize,
    pub issues: usize,
    pub safety_violations: usize,
    pub unchanged: usize,
}

/// Structured JSON payload for `sumsync plan --json` and `sumsync sync --dry-run --json`.
#[derive(Debug, Serialize)]
pub struct PlanReport {
    pub job_id: String,
    pub job_name: String,
    pub mode: SyncMode,
    pub dry_run: bool,
    pub summary: PlanSummary,
    pub plan: DiffPlan,
}

/// Secret-hygiene-safe transfer journal DTO for `sumsync audit --json` (omits encrypted
/// `upload_session_url_enc` blobs so session envelopes never leave the state database).
#[derive(Debug, Serialize)]
pub struct AuditJournalRow {
    pub op_index: u64,
    pub op_id: String,
    pub action_group_id: Option<String>,
    pub resumed_from_op_id: Option<String>,
    pub rel_path: RelPath,
    pub status: JournalStatus,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

impl From<TransferJournalEntry> for AuditJournalRow {
    fn from(entry: TransferJournalEntry) -> Self {
        Self {
            op_index: entry.op_index,
            op_id: entry.op_id,
            action_group_id: entry.action_group_id,
            resumed_from_op_id: entry.resumed_from_op_id,
            rel_path: entry.rel_path,
            status: entry.status,
            bytes_transferred: entry.bytes_transferred,
            total_bytes: entry.total_bytes,
            last_error: entry.last_error,
            updated_at_ms: entry.updated_at_ms,
        }
    }
}

/// Structured JSON payload for `sumsync audit <run-id> --json`.
#[derive(Debug, Serialize)]
pub struct AuditReport {
    pub run: SyncRun,
    pub events: Vec<RunAuditEvent>,
    pub journal: Vec<AuditJournalRow>,
}

/// Structured JSON payload for `sumsync conflicts list --json`.
#[derive(Debug, Serialize)]
pub struct ConflictsListReport {
    pub job_id: String,
    pub job_name: String,
    pub run_id: Option<String>,
    pub conflicts: Vec<ConflictRecord>,
}

/// Structured JSON payload for `sumsync versions list --json`.
#[derive(Debug, Serialize)]
pub struct VersionsListReport {
    pub job_id: String,
    pub job_name: String,
    pub snapshots: Vec<VersionSnapshot>,
}

pub fn summarize_plan(plan: &DiffPlan) -> PlanSummary {
    let mut copies = 0usize;
    let mut moves = 0usize;
    let mut deletes = 0usize;
    let mut directories = 0usize;
    let mut replace_subtrees = 0usize;
    let mut baseline_updates = 0usize;

    for action in &plan.actions {
        match action {
            Action::Copy { .. } | Action::CreateSymlink { .. } => copies += 1,
            Action::Move { .. } => moves += 1,
            Action::Delete { .. } => deletes += 1,
            Action::CreateDir { .. } => directories += 1,
            Action::ReplaceSubtree { .. } => replace_subtrees += 1,
            Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => baseline_updates += 1,
        }
    }

    PlanSummary {
        actions: plan.actions.len(),
        copies,
        moves,
        deletes,
        directories,
        replace_subtrees,
        baseline_updates,
        conflicts: plan.conflicts.len(),
        issues: plan.issues.len(),
        safety_violations: plan.safety_violations.len(),
        unchanged: plan.unchanged_count,
    }
}

pub fn endpoint_uri_display(endpoint_json: &str) -> String {
    EndpointConfig::from_json(endpoint_json)
        .map_or_else(|_| endpoint_json.to_owned(), |cfg| cfg.display_uri())
}

pub fn format_job_list(jobs: &[JobRecord]) -> String {
    if jobs.is_empty() {
        return "No sync jobs configured.\n".to_owned();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<24} {:<10} {:<36} LEFT -> RIGHT",
        "NAME", "MODE", "JOB ID"
    );
    for job in jobs {
        let left = endpoint_uri_display(&job.left_endpoint_json);
        let right = endpoint_uri_display(&job.right_endpoint_json);
        let _ = writeln!(
            out,
            "{:<24} {:<10} {:<36} {} -> {}",
            job.name,
            mode_label(job.config.mode),
            job.job_id,
            left,
            right
        );
    }
    out
}

pub fn format_job_show(report: &JobShowReport) -> String {
    let job = &report.job;
    let mut out = String::new();
    let _ = writeln!(out, "Job:              {}", job.name);
    let _ = writeln!(out, "ID:               {}", job.job_id);
    let _ = writeln!(out, "Mode:             {}", mode_label(job.config.mode));
    let _ = writeln!(out, "Left:             {}", report.left_uri);
    let _ = writeln!(out, "Right:            {}", report.right_uri);
    let _ = writeln!(out, "Compare:          {:?}", job.config.compare_method);
    let _ = writeln!(out, "Conflict policy:  {:?}", job.config.conflict_policy);
    let _ = writeln!(out, "Symlink policy:   {:?}", job.config.symlink_policy);
    let _ = writeln!(out, "Verify policy:    {:?}", job.config.verify_policy);
    let _ = writeln!(out, "Versioning:       {:?}", job.config.versioning);
    let _ = writeln!(out, "Safety:           {:?}", job.config.safety);
    let _ = writeln!(out, "Filters:          {:?}", job.config.filters);
    let _ = writeln!(out, "Baseline entries: {}", report.baseline_entries);
    if let Some(ref run) = report.latest_run {
        let _ = writeln!(
            out,
            "Latest run:       {} (status={}, copied={}, moved={}, deleted={}, conflicts={})",
            run.run_id,
            run.status.as_str(),
            run.counters.files_copied,
            run.counters.files_moved,
            run.counters.files_deleted,
            run.counters.conflicts_count
        );
    } else {
        let _ = writeln!(out, "Latest run:       none");
    }
    out
}

pub fn format_job_delete(report: &JobDeleteReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Deleted sync job '{}' (id={}).",
        report.job_name, report.job_id
    );
    let _ = writeln!(
        out,
        "  SQLite metadata removed: baseline_entries={}, sync_runs={}, discarded_recovery_entries={}",
        report.baseline_entries_removed,
        report.sync_runs_removed,
        report.discarded_recovery_entries
    );
    let _ = writeln!(
        out,
        "  Endpoint files on Left/Right and '.sumsync-versions' snapshots were left untouched."
    );
    out
}

pub fn format_plan_report(report: &PlanReport) -> String {
    let mut out = String::new();
    let header = if report.dry_run {
        "Dry-Run Plan"
    } else {
        "Plan"
    };
    let _ = writeln!(
        out,
        "{header} for '{}' ({}, mode={}):",
        report.job_name,
        report.job_id,
        mode_label(report.mode)
    );
    let s = &report.summary;
    let _ = writeln!(
        out,
        "  Summary: {} action(s) [copy={}, move={}, delete={}, mkdir={}, replace_subtree={}, baseline={}], {} conflict(s), {} issue(s), {} safety violation(s), {} unchanged",
        s.actions,
        s.copies,
        s.moves,
        s.deletes,
        s.directories,
        s.replace_subtrees,
        s.baseline_updates,
        s.conflicts,
        s.issues,
        s.safety_violations,
        s.unchanged
    );

    if !report.plan.actions.is_empty() {
        let _ = writeln!(out, "\nPlanned Actions:");
        for (idx, action) in report.plan.actions.iter().enumerate() {
            let _ = writeln!(out, "  [{idx}] {}", describe_action(action));
        }
    }

    if !report.plan.conflicts.is_empty() {
        let _ = writeln!(out, "\nConflicts:");
        for conflict in &report.plan.conflicts {
            let _ = writeln!(out, "  ! {} ({:?})", conflict.path, conflict.kind);
        }
    }

    if !report.plan.issues.is_empty() {
        let _ = writeln!(out, "\nPlan Issues:");
        for issue in &report.plan.issues {
            let _ = writeln!(
                out,
                "  ! [{:?}/{:?}] {:?}",
                issue.severity, issue.scope, issue.kind
            );
        }
    }

    if !report.plan.safety_violations.is_empty() {
        let _ = writeln!(
            out,
            "\nSafety Violations (will block sync unless resolved/overridden):"
        );
        for violation in &report.plan.safety_violations {
            let _ = writeln!(out, "  ! {violation:?}");
        }
    }

    out
}

pub fn format_sync_outcome(job_name: &str, outcome: &SyncOutcome) -> String {
    let run = &outcome.run;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Sync '{}' finished: run_id={} status={} fencing_token={}",
        job_name,
        run.run_id,
        run.status.as_str(),
        run.fencing_token
    );
    let _ = writeln!(
        out,
        "  copied={} moved={} deleted={} conflicts={} unchanged={} bytes={}",
        run.counters.files_copied,
        run.counters.files_moved,
        run.counters.files_deleted,
        run.counters.conflicts_count,
        run.counters.unchanged_count,
        run.counters.bytes_transferred
    );
    if outcome.actions_skipped_concurrent > 0 || outcome.actions_failed > 0 {
        let _ = writeln!(
            out,
            "  skipped_concurrent={} failed={}",
            outcome.actions_skipped_concurrent, outcome.actions_failed
        );
    }
    if outcome.versions_pruned > 0 {
        let _ = writeln!(out, "  pruned_version_buckets={}", outcome.versions_pruned);
    }
    if outcome.history_runs_pruned > 0 {
        let _ = writeln!(out, "  pruned_history_runs={}", outcome.history_runs_pruned);
    }
    if let Some(ref err) = run.error_summary {
        let _ = writeln!(out, "  error_summary={err}");
    }
    out
}

pub fn format_conflicts_list(report: &ConflictsListReport) -> String {
    let mut out = String::new();
    let run_label = report.run_id.as_deref().unwrap_or("none");
    let _ = writeln!(
        out,
        "Conflicts for '{}' (id={}, run={}): {}",
        report.job_name,
        report.job_id,
        run_label,
        report.conflicts.len()
    );
    if report.conflicts.is_empty() {
        let _ = writeln!(out, "  No unresolved conflicts.");
        return out;
    }
    for rec in &report.conflicts {
        if let Some(ref c) = rec.conflict {
            let left_desc = c.left.as_ref().map_or_else(
                || "absent".to_owned(),
                |e| format!("{:?} ({}B)", e.kind, e.size),
            );
            let right_desc = c.right.as_ref().map_or_else(
                || "absent".to_owned(),
                |e| format!("{:?} ({}B)", e.kind, e.size),
            );
            let _ = writeln!(
                out,
                "  ! {} | {:?} | left={} | right={}",
                rec.path, c.kind, left_desc, right_desc
            );
        } else {
            let _ = writeln!(out, "  ! {} | (no detail metadata)", rec.path);
        }
    }
    out
}

pub fn format_versions_list(report: &VersionsListReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Version snapshots for '{}' (id={}): {}",
        report.job_name,
        report.job_id,
        report.snapshots.len()
    );
    if report.snapshots.is_empty() {
        let _ = writeln!(out, "  No version snapshots found.");
        return out;
    }
    let _ = writeln!(
        out,
        "  {:<6} {:<10} {:<10} {:<36} {:<36} PATH",
        "SIDE", "KIND", "SIZE", "RUN ID", "OP ID"
    );
    for snap in &report.snapshots {
        let _ = writeln!(
            out,
            "  {:<6} {:<10} {:<10} {:<36} {:<36} {}",
            format!("{:?}", snap.side).to_lowercase(),
            format!("{:?}", snap.kind).to_lowercase(),
            snap.size,
            snap.run_id,
            snap.op_id,
            snap.rel_path
        );
    }
    out
}

pub fn format_version_restore(report: &VersionRestoreReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Restored '{}' on {:?} for job '{}' (files_restored={}).",
        report.restored_to, report.side, report.job_name, report.files_restored
    );
    let _ = writeln!(
        out,
        "  source_snapshot={}/{}/{}/{}",
        report.snapshot.version_folder,
        report.snapshot.run_bucket,
        report.snapshot.op_id,
        report.snapshot.rel_path
    );
    if let Some(ref backup) = report.overwritten_backup {
        let _ = writeln!(out, "  previous_destination_preserved_at={backup}");
    }
    out
}

pub fn format_audit_report(report: &AuditReport) -> String {
    let run = &report.run;
    let mut out = String::new();
    let _ = writeln!(out, "Run ID:            {}", run.run_id);
    let _ = writeln!(out, "Job ID:            {}", run.job_id);
    let _ = writeln!(out, "Status:            {}", run.status.as_str());
    let _ = writeln!(out, "Fencing token:     {}", run.fencing_token);
    let _ = writeln!(out, "Started (ms):      {}", run.started_at_ms);
    if let Some(finished) = run.finished_at_ms {
        let _ = writeln!(out, "Finished (ms):     {finished}");
    }
    let _ = writeln!(
        out,
        "Counters:          copied={} moved={} deleted={} conflicts={} unchanged={} bytes={}",
        run.counters.files_copied,
        run.counters.files_moved,
        run.counters.files_deleted,
        run.counters.conflicts_count,
        run.counters.unchanged_count,
        run.counters.bytes_transferred
    );
    if let Some(ref err) = run.error_summary {
        let _ = writeln!(out, "Error summary:     {err}");
    }

    if report.events.is_empty() {
        let _ = writeln!(out, "\nAudit Events: (none)");
    } else {
        let _ = writeln!(out, "\nAudit Events ({}):", report.events.len());
        for ev in &report.events {
            let summary = ev.action_summary.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "  #{:<4} [{:?}] {} | {:?} | {}",
                ev.seq, ev.outcome, ev.rel_path, ev.decision_reason, summary
            );
        }
    }

    out
}

pub fn format_execution_event(event: &ExecutionEvent) -> Option<String> {
    match event {
        ExecutionEvent::LockAcquired {
            job_id,
            fencing_token,
        } => Some(format!(
            "[lock] acquired job={job_id} fencing_token={fencing_token}"
        )),
        ExecutionEvent::LeaseLost {
            job_id,
            fencing_token,
        } => Some(format!(
            "[lock] LEASE LOST job={job_id} fencing_token={fencing_token}"
        )),
        ExecutionEvent::ReconciliationStarted {
            interrupted_run_id,
            pending_ops,
        } => Some(format!(
            "[reconcile] recovering interrupted run={interrupted_run_id} pending_ops={pending_ops}"
        )),
        ExecutionEvent::ReconciliationCompleted {
            reconciled,
            resumable,
            aborted,
            failed,
        } => Some(format!(
            "[reconcile] done reconciled={reconciled} resumable={resumable} aborted={aborted} failed={failed}"
        )),
        ExecutionEvent::ScanProgress {
            side,
            entries_scanned,
        } => Some(format!("[scan] {side:?}: {entries_scanned} entries")),
        ExecutionEvent::PlanReady {
            actions,
            conflicts,
            issues,
            safety_violations,
        } => Some(format!(
            "[plan] actions={actions} conflicts={conflicts} issues={issues} safety_violations={safety_violations}"
        )),
        ExecutionEvent::ActionStarted { .. } | ExecutionEvent::TransferProgress { .. } => None,
        ExecutionEvent::ActionCompleted { op_index, path, .. } => {
            Some(format!("[op #{op_index}] completed {path}"))
        }
        ExecutionEvent::SkippedConcurrentModification { side, path, .. } => Some(format!(
            "[warn] skipped concurrent modification on {side:?}: {path}"
        )),
        ExecutionEvent::VerificationFailed { path, reason, .. } => {
            Some(format!("[error] verification failed on {path}: {reason}"))
        }
        ExecutionEvent::SafetyBlocked { violations } => {
            if violations.is_empty() {
                Some("[blocked] safety/plan guardrails prevented execution".to_owned())
            } else {
                Some(format!(
                    "[blocked] safety guardrails triggered ({} violation(s))",
                    violations.len()
                ))
            }
        }
        ExecutionEvent::RunFinished {
            run_id,
            status,
            files_copied,
            files_moved,
            files_deleted,
            conflicts,
        } => Some(format!(
            "[done] run={run_id} status={status} copied={files_copied} moved={files_moved} deleted={files_deleted} conflicts={conflicts}"
        )),
    }
}

fn mode_label(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::TwoWay => "two-way",
        SyncMode::Mirror => "mirror",
        SyncMode::Update => "update",
    }
}

fn describe_action(action: &Action) -> String {
    match action {
        Action::CreateDir { side, path, .. } => format!("MKDIR  {side:?}: {path}"),
        Action::CreateSymlink {
            side, path, target, ..
        } => format!("SYMLNK {side:?}: {path} -> {target}"),
        Action::Copy { from, to, path, .. } => format!("COPY   {from:?} -> {to:?}: {path}"),
        Action::Move {
            side,
            from,
            to,
            case_only,
            ..
        } => {
            if *case_only {
                format!("CASE   {side:?}: {from} -> {to}")
            } else {
                format!("MOVE   {side:?}: {from} -> {to}")
            }
        }
        Action::Delete {
            side,
            path,
            pre_replace,
            ..
        } => {
            if *pre_replace {
                format!("PRE-RM {side:?}: {path}")
            } else {
                format!("DELETE {side:?}: {path}")
            }
        }
        Action::ReplaceSubtree {
            target_side,
            path,
            descendants_deepest_first,
            ..
        } => format!(
            "REPLAC {target_side:?}: {path} ({} descendants)",
            descendants_deepest_first.len()
        ),
        Action::RecordBaselineOnly { path } => format!("BASE   record {path}"),
        Action::RefreshFileIdOnly { path } => format!("BASE   refresh file_id {path}"),
        Action::ForgetBaseline { path } => format!("BASE   forget {path}"),
    }
}

#[cfg(test)]
mod tests {
    use sumsync_model::{Action, DiffPlan, RelPath, SyncMode};

    use super::{PlanReport, format_plan_report, summarize_plan};

    #[test]
    fn plan_summary_counts_baseline_only_actions() {
        let plan = DiffPlan {
            actions: vec![
                Action::RefreshFileIdOnly {
                    path: RelPath::new("docs/SPEC.md").unwrap(),
                },
                Action::RecordBaselineOnly {
                    path: RelPath::new("docs/ARCHITECTURE.md").unwrap(),
                },
                Action::ForgetBaseline {
                    path: RelPath::new("old.txt").unwrap(),
                },
            ],
            decisions: Vec::new(),
            conflicts: Vec::new(),
            issues: Vec::new(),
            safety_violations: Vec::new(),
            hash_requests: Vec::new(),
            unchanged_count: 115,
        };

        let summary = summarize_plan(&plan);
        assert_eq!(summary.actions, 3);
        assert_eq!(summary.copies, 0);
        assert_eq!(summary.moves, 0);
        assert_eq!(summary.deletes, 0);
        assert_eq!(summary.directories, 0);
        assert_eq!(summary.replace_subtrees, 0);
        assert_eq!(summary.baseline_updates, 3);
        assert_eq!(
            summary.copies
                + summary.moves
                + summary.deletes
                + summary.directories
                + summary.replace_subtrees
                + summary.baseline_updates,
            summary.actions
        );

        let report = PlanReport {
            job_id: "job-1".to_owned(),
            job_name: "sumsync-test".to_owned(),
            mode: SyncMode::TwoWay,
            dry_run: true,
            summary,
            plan,
        };
        let rendered = format_plan_report(&report);
        assert!(rendered.contains(
            "Summary: 3 action(s) [copy=0, move=0, delete=0, mkdir=0, replace_subtree=0, baseline=3], 0 conflict(s), 0 issue(s), 0 safety violation(s), 115 unchanged"
        ));
    }
}
