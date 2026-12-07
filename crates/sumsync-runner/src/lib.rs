#![forbid(unsafe_code)]
//! Execution orchestrator for **SumSync** (`docs/specs/runner.md`, `docs/specs/state.md` §7.3).
//!
//! Coordinates:
//! - Two-layer single-host locking (`fs4` OS exclusive lock acquired before SQLite
//!   monotonic `fencing_token` lease + heartbeat)
//! - Fresh endpoint scan and bounded two-pass hash comparison loop (`HashIfAvailable` default)
//! - `TwoWay`, `Mirror`, and `Update` execution with safety gating
//! - Grouped `ReplaceSubtree + Copy` (`action_group_id`) atomic baseline commits
//! - `PreCommitHook` source stability guard and conditional target preconditions
//! - `StreamHash` / `VerifyReadBack` / `SizeOnly` post-copy verification
//! - Collision-free versioning before destructive operations and post-run retention cleanup
//! - Structured [`sumsync_model::ExecutionEvent`] stream

pub mod conflicts;
pub mod crypto;
pub mod endpoint_config;
pub mod error;
pub mod events;
pub mod executor;
pub mod lock;
pub mod planner;
pub mod vault;
pub mod versioning;

mod reconcile;
mod stream;

pub use conflicts::{
    ConflictRecord, ConflictResolution, list_job_conflicts, resolve_endpoints_conflicts,
    resolve_job_conflicts,
};
pub use crypto::{EnvelopeAadContext, UploadSessionCipher};
pub use endpoint_config::EndpointConfig;
pub use error::RunnerError;
pub use events::{EventCallback, EventEmitter};
pub use executor::{SyncOptions, SyncOutcome, plan_job, resolve_job, sync_endpoints, sync_job};
pub use lock::OsJobLock;
pub use planner::{PlanOutcome, plan_endpoints};
pub use vault::{
    DaemonUnlockSource, EncryptedFileSecretStore, load_headless_master_key,
    load_or_create_upload_cipher, save_upload_cipher,
};
pub use versioning::{
    VersionRestoreReport, VersionRestoreRequest, VersionSnapshot, list_job_versions,
    list_local_version_snapshots, restore_job_version,
};
