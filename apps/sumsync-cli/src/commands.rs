//! Command handlers for `sumsync-cli`.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use sumsync_engine::PlanOptions;
use sumsync_model::{FilterRules, JobConfig, SafetyPolicy, SyncMode};
use sumsync_runner::{
    EndpointConfig, EventEmitter, RunnerError, SyncOptions, plan_job, resolve_job, sync_job,
};
use sumsync_state::{NewJob, RunStatus, StateError, StateStore};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::cli::{
    AuditArgs, Command, JobCommand, JobCreateArgs, JobListArgs, JobShowArgs, PlanArgs, SyncArgs,
    parse_versioning_spec,
};
use crate::format::{
    AuditJournalRow, AuditReport, JobShowReport, PlanReport, endpoint_uri_display,
    format_audit_report, format_execution_event, format_job_list, format_job_show,
    format_plan_report, format_sync_outcome, summarize_plan,
};

/// Typed errors surfaced by CLI command handlers.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),

    #[error("mirror confirmation required: {0}")]
    MirrorConfirmationRequired(String),

    #[error("run not found: {0}")]
    RunNotFound(String),

    #[error("sync run finished with status '{status}': {reason}")]
    RunUnsuccessful { status: String, reason: String },

    #[error(transparent)]
    Runner(#[from] RunnerError),

    #[error(transparent)]
    State(#[from] StateError),

    #[error("JSON formatting error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Executes a parsed [`Command`] against `state_db_path`, returning stdout text on success.
pub async fn dispatch(
    state_db_path: &Path,
    command: Command,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    match command {
        Command::Job { action } => match action {
            JobCommand::Create(args) => cmd_job_create(state_db_path, args),
            JobCommand::List(args) => cmd_job_list(state_db_path, &args),
            JobCommand::Show(args) => cmd_job_show(state_db_path, &args),
        },
        Command::Plan(args) => cmd_plan(state_db_path, args, cancel).await,
        Command::Sync(args) => cmd_sync(state_db_path, args, cancel).await,
        Command::Audit(args) => cmd_audit(state_db_path, args),
    }
}

fn cmd_job_create(state_db_path: &Path, args: JobCreateArgs) -> Result<String, CliError> {
    let mode: SyncMode = args.mode.into();

    let left_cfg = EndpointConfig::parse_uri(&args.left)?;
    let right_cfg = EndpointConfig::parse_uri(&args.right)?;

    let versioning = parse_versioning_spec(&args.versioning).map_err(CliError::Usage)?;

    let mut safety = SafetyPolicy::default();
    if args.no_delete_limits {
        safety.max_delete_count = None;
        safety.max_delete_percent = None;
    } else {
        if let Some(cnt) = args.max_delete_count {
            safety.max_delete_count = Some(cnt);
        }
        if let Some(pct) = args.max_delete_percent {
            safety.max_delete_percent = Some(pct);
        }
    }
    safety.allow_unattended_deletes = args.allow_unattended_deletes;
    safety.allow_non_atomic_overwrite = args.allow_non_atomic_overwrite;

    let filters = FilterRules {
        include_globs: args.includes,
        exclude_globs: args.excludes,
        min_size: args.min_size,
        max_size: args.max_size,
    };

    let config = JobConfig {
        mode,
        compare_method: args.compare.into(),
        conflict_policy: args.conflict.into(),
        symlink_policy: args.symlink.into(),
        verify_policy: args.verify.into(),
        versioning,
        safety,
        filters,
    };
    // Validate policy configuration before prompting interactively.
    let _ = config.validate().map_err(RunnerError::from)?;

    if mode == SyncMode::Mirror && !args.confirm_mirror_destructive {
        confirm_mirror_interactively(args.non_interactive)?;
    }

    let job_id = Uuid::new_v4().to_string();
    let new_job = NewJob {
        job_id,
        name: args.name,
        config,
        left_endpoint_json: left_cfg.to_json()?,
        right_endpoint_json: right_cfg.to_json()?,
        now_ms: current_unix_ms(),
    };

    let mut store = StateStore::open(state_db_path)?;
    let created = store.create_job(&new_job)?;

    let report = JobShowReport {
        left_uri: endpoint_uri_display(&created.left_endpoint_json),
        right_uri: endpoint_uri_display(&created.right_endpoint_json),
        baseline_entries: 0,
        latest_run: None,
        job: created,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format!(
            "Created sync job '{}' (id={}).\n{}",
            report.job.name,
            report.job.job_id,
            format_job_show(&report)
        ))
    }
}

fn confirm_mirror_interactively(non_interactive: bool) -> Result<(), CliError> {
    if non_interactive || !io::stdin().is_terminal() {
        return Err(CliError::MirrorConfirmationRequired(
            "Mirror mode deletes extraneous files on the Right endpoint that do not exist on Left. Pass --confirm-mirror-destructive to confirm in non-interactive or scripted usage."
                .to_owned(),
        ));
    }

    let mut stderr = io::stderr().lock();
    writeln!(
        stderr,
        "WARNING: Mirror mode is destructive and will DELETE extraneous files on the Right endpoint that do not exist on Left."
    )?;
    write!(stderr, "Type 'yes' to confirm creating this Mirror job: ")?;
    stderr.flush()?;
    drop(stderr);

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if line.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(CliError::MirrorConfirmationRequired(
            "Mirror job creation cancelled by user.".to_owned(),
        ))
    }
}

fn cmd_job_list(state_db_path: &Path, args: &JobListArgs) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let jobs = store.list_jobs()?;

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&jobs)?))
    } else {
        Ok(format_job_list(&jobs))
    }
}

fn cmd_job_show(state_db_path: &Path, args: &JobShowArgs) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;
    let baseline_entries = store.count_baseline_entries(&job.job_id)?;
    let latest_run = store
        .list_sync_runs(&job.job_id, Some(1))?
        .into_iter()
        .next();

    let report = JobShowReport {
        left_uri: endpoint_uri_display(&job.left_endpoint_json),
        right_uri: endpoint_uri_display(&job.right_endpoint_json),
        baseline_entries,
        latest_run,
        job,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_job_show(&report))
    }
}

async fn cmd_plan(
    state_db_path: &Path,
    args: PlanArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let plan_options = PlanOptions {
        unattended: args.non_interactive,
        verbose_decisions: args.verbose,
    };
    let (job, outcome) = plan_job(
        &store,
        &args.job,
        plan_options,
        &cancel,
        &EventEmitter::noop(),
    )
    .await?;

    let summary = summarize_plan(&outcome.diff_plan);
    let report = PlanReport {
        job_id: job.job_id,
        job_name: job.name,
        mode: job.config.mode,
        dry_run: true,
        summary,
        plan: outcome.diff_plan,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_plan_report(&report))
    }
}

async fn cmd_sync(
    state_db_path: &Path,
    args: SyncArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    // Reject forbidden flag combinations upfront, even in `--dry-run`.
    if args.non_interactive && args.force_delete_override {
        return Err(CliError::Usage(
            "--force-delete-override is interactive-only and cannot be combined with --non-interactive"
                .to_owned(),
        ));
    }
    if args.non_interactive && args.confirm_empty_root {
        return Err(CliError::Usage(
            "--confirm-empty-root is interactive-only and cannot be combined with --non-interactive"
                .to_owned(),
        ));
    }

    if args.dry_run {
        return cmd_plan(
            state_db_path,
            PlanArgs {
                job: args.job,
                non_interactive: args.non_interactive,
                verbose: args.verbose,
                json: args.json,
            },
            cancel,
        )
        .await;
    }

    let store = StateStore::open(state_db_path)?;
    let job_name = resolve_job(&store, &args.job)?.name;
    let shared_store = Arc::new(Mutex::new(store));

    let emitter = if args.json {
        EventEmitter::noop()
    } else {
        EventEmitter::from_callback(|event| {
            if let Some(line) = format_execution_event(&event) {
                eprintln!("{line}");
            }
        })
    };

    let options = SyncOptions {
        non_interactive: args.non_interactive,
        force_delete_override: args.force_delete_override,
        confirm_empty_root: args.confirm_empty_root,
        verbose_decisions: args.verbose,
        cancel,
        emitter,
        ..SyncOptions::default()
    };

    let outcome = sync_job(shared_store, &args.job, options).await?;
    let rendered = if args.json {
        format!("{}\n", serde_json::to_string_pretty(&outcome)?)
    } else {
        format_sync_outcome(&job_name, &outcome)
    };

    if outcome.run.status != RunStatus::Completed {
        print!("{rendered}");
        return Err(CliError::RunUnsuccessful {
            status: outcome.run.status.as_str().to_owned(),
            reason: outcome
                .run
                .error_summary
                .unwrap_or_else(|| "one or more operations failed".to_owned()),
        });
    }

    Ok(rendered)
}

fn cmd_audit(state_db_path: &Path, args: AuditArgs) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let Some(run) = store.get_sync_run(&args.run_id)? else {
        return Err(CliError::RunNotFound(args.run_id));
    };

    let outcome_filter = args.outcome.map(Into::into);
    let events = store.list_audit_events(&args.run_id, outcome_filter)?;
    let journal: Vec<AuditJournalRow> = store
        .list_journal_entries_for_run(&args.run_id)?
        .into_iter()
        .map(AuditJournalRow::from)
        .collect();

    let report = AuditReport {
        run,
        events,
        journal,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_audit_report(&report))
    }
}

fn current_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}
