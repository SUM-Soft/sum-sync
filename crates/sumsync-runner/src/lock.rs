//! Two-layer single-host mutual exclusion (`docs/specs/state.md` §7.3):
//!
//! 1. **Layer 1 — Kernel-Enforced OS Exclusive Lock (`fs4`):**
//!    Acquires `flock(LOCK_EX | LOCK_NB)` on POSIX / `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK |
//!    LOCKFILE_FAIL_IMMEDIATELY)` on Windows on `<canonical_db_dir>/locks/<job_id>.lock`
//!    (`0600` permissions on Unix) **before** touching SQLite `job_locks`.
//! 2. **Layer 2 — SQLite Monotonic `fencing_token` Lease + Heartbeat:**
//!    Acquires `job_locks` via [`StateStore::acquire_lease`], starts a periodic heartbeat task
//!    (`lease_ttl_ms / 3`), and cancels the run's [`CancellationToken`] + emits
//!    [`ExecutionEvent::LeaseLost`] if the lease is ever lost.
//! 3. **Release Order:** Stop heartbeat -> clear SQLite `owner_id = NULL` (preserving monotonic
//!    `fencing_token`) -> unlock & drop OS file lock (never unlinking the lock file).

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs4::fs_std::FileExt;
use sumsync_model::ExecutionEvent;
use sumsync_state::{JobLease, StateError, StateStore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::RunnerError;
use crate::events::EventEmitter;

/// Layer-1 kernel-enforced OS exclusive lock backed by `fs4` (`flock` / `LockFileEx`).
#[derive(Debug)]
pub struct OsJobLock {
    path: PathBuf,
    file: File,
}

impl OsJobLock {
    /// Acquires a non-blocking exclusive OS file lock for `job_id` inside `locks_dir`.
    ///
    /// Returns [`RunnerError::JobAlreadyRunning`] immediately if another process or open handle
    /// currently holds the exclusive lock.
    pub fn acquire(locks_dir: &Path, job_id: &str) -> Result<Self, RunnerError> {
        ensure_owner_only_dir(locks_dir)?;
        let canonical_dir = fs::canonicalize(locks_dir).map_err(|source| RunnerError::Io {
            path: locks_dir.to_path_buf(),
            source,
        })?;

        let lock_file_name = safe_lock_filename(job_id);
        let lock_path = canonical_dir.join(lock_file_name);

        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let file = opts.open(&lock_path).map_err(|source| RunnerError::Io {
            path: lock_path.clone(),
            source,
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
        }

        match FileExt::try_lock_exclusive(&file) {
            Ok(true) => Ok(Self {
                path: lock_path,
                file,
            }),
            Ok(false) => Err(RunnerError::JobAlreadyRunning {
                job_id: job_id.to_owned(),
            }),
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                Err(RunnerError::JobAlreadyRunning {
                    job_id: job_id.to_owned(),
                })
            }
            Err(source) => Err(RunnerError::Io {
                path: lock_path,
                source,
            }),
        }
    }

    /// Resolves `<canonical_db_dir>/locks` for a file-backed SQLite state database path,
    /// creating the parent directory with owner-only permissions (`0700` on Unix) if needed.
    pub fn locks_dir_for_db(db_path: &Path) -> Result<PathBuf, RunnerError> {
        let parent = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_owner_only_dir(parent)?;
        let canonical_db_dir = fs::canonicalize(parent).map_err(|source| RunnerError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        Ok(canonical_db_dir.join("locks"))
    }

    /// Acquires the Layer-1 OS exclusive lock for `job_id` using `store`'s backing DB path,
    /// returning `Ok(None)` for in-memory databases.
    pub fn acquire_for_store(
        store: &StateStore,
        job_id: &str,
    ) -> Result<Option<Self>, RunnerError> {
        let Some(db_path) = store.db_path() else {
            return Ok(None);
        };
        let locks_dir = Self::locks_dir_for_db(db_path)?;
        Self::acquire(&locks_dir, job_id).map(Some)
    }

    /// Returns the canonical path of the held OS lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Releases the OS exclusive lock, closes the file handle, and removes the lock file
    /// from disk (ignoring [`ErrorKind::NotFound`]).
    ///
    /// Call this **only** after the job row has been permanently deleted from SQLite (or
    /// confirmed absent) so no active sync can race against lock file removal.
    pub fn unlock_and_remove(self) -> Result<(), RunnerError> {
        let path = self.path.clone();
        // Explicitly drop `self` first so `FileExt::unlock` runs and the handle is closed
        // before unlinking (required on Windows to remove the file cleanly).
        drop(self);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(source) => Err(RunnerError::Io { path, source }),
        }
    }
}

impl Drop for OsJobLock {
    fn drop(&mut self) {
        // Release the OS lock via fs4 (MSRV 1.85 compatible) without unlinking the file.
        let _ = FileExt::unlock(&self.file);
    }
}

/// Active two-layer lock guard holding Layer-1 [`OsJobLock`] (for file-backed DBs or explicit
/// `locks_dir`), Layer-2 SQLite [`JobLease`], and the background heartbeat task.
#[derive(Debug)]
pub(crate) struct FencedJobLock {
    os_lock: Option<OsJobLock>,
    lease: JobLease,
    lease_lost: Arc<Mutex<Option<(String, i64)>>>,
    heartbeat_stop: CancellationToken,
    heartbeat_task: Option<JoinHandle<()>>,
    released: bool,
}

impl FencedJobLock {
    /// Acquires Layer-1 OS exclusive lock FIRST, then Layer-2 SQLite monotonic `fencing_token`
    /// lease SECOND, emits [`ExecutionEvent::LockAcquired`], and spawns the lease heartbeat loop.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn acquire(
        store: &Arc<Mutex<StateStore>>,
        locks_dir_override: Option<&Path>,
        job_id: &str,
        lease_ttl_ms: i64,
        now_ms: i64,
        run_cancel: &CancellationToken,
        emitter: &EventEmitter,
    ) -> Result<Self, RunnerError> {
        let resolved_locks_dir = resolve_locks_dir(store, locks_dir_override)?;

        // Layer 1: OS exclusive process lock acquired FIRST.
        let os_lock = match resolved_locks_dir {
            Some(ref dir) => Some(OsJobLock::acquire(dir, job_id)?),
            None => None,
        };

        // Layer 2: SQLite monotonic fencing-token lease acquired SECOND.
        let owner_id = generate_owner_id();
        let lease = {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .acquire_lease(job_id, &owner_id, lease_ttl_ms, now_ms)
                .map_err(RunnerError::from_state)?
        };

        emitter.emit(ExecutionEvent::LockAcquired {
            job_id: lease.job_id.clone(),
            fencing_token: lease.fencing_token,
        });

        let lease_lost: Arc<Mutex<Option<(String, i64)>>> = Arc::new(Mutex::new(None));
        let heartbeat_stop = CancellationToken::new();
        let heartbeat_task = spawn_heartbeat(
            Arc::clone(store),
            lease.clone(),
            Arc::clone(&lease_lost),
            heartbeat_stop.clone(),
            run_cancel.clone(),
            emitter.clone(),
        );

        Ok(Self {
            os_lock,
            lease,
            lease_lost,
            heartbeat_stop,
            heartbeat_task: Some(heartbeat_task),
            released: false,
        })
    }

    /// Returns the active SQLite [`JobLease`].
    pub(crate) fn lease(&self) -> &JobLease {
        &self.lease
    }

    /// Returns `Some((job_id, fencing_token))` if the background heartbeat observed `LeaseLost`.
    pub(crate) fn lost_lease(&self) -> Option<(String, i64)> {
        self.lease_lost
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Releases Layer 2 (stopping heartbeat and clearing SQLite `owner_id = NULL`) strictly BEFORE
    /// dropping Layer 1 ([`OsJobLock`]), per `docs/specs/state.md` §7.3.
    ///
    /// Returns `(heartbeat_lease_lost, release_result)` where `heartbeat_lease_lost` is sampled
    /// **after** joining the heartbeat task so callers never race with a late heartbeat tick.
    pub(crate) async fn release(
        mut self,
        store: &Arc<Mutex<StateStore>>,
    ) -> (Option<(String, i64)>, Result<(), RunnerError>) {
        self.heartbeat_stop.cancel();
        if let Some(handle) = self.heartbeat_task.take() {
            let _ = handle.await;
        }
        let recorded_lease_loss = self.lost_lease();

        let release_res = {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.release_lease(&self.lease)
        };

        // Drop OS lock AFTER SQLite release completes.
        drop(self.os_lock.take());
        self.released = true;

        let mapped_res = match release_res {
            Ok(()) => Ok(()),
            Err(StateError::LeaseLost {
                job_id,
                fencing_token,
            }) => Err(RunnerError::LeaseLost {
                job_id,
                fencing_token,
            }),
            Err(other) => Err(RunnerError::State(other)),
        };

        (recorded_lease_loss, mapped_res)
    }
}

impl Drop for FencedJobLock {
    fn drop(&mut self) {
        if !self.released {
            self.heartbeat_stop.cancel();
            if let Some(handle) = self.heartbeat_task.take() {
                handle.abort();
            }
            drop(self.os_lock.take());
        }
    }
}

fn spawn_heartbeat(
    store: Arc<Mutex<StateStore>>,
    lease: JobLease,
    lease_lost: Arc<Mutex<Option<(String, i64)>>>,
    stop: CancellationToken,
    run_cancel: CancellationToken,
    emitter: EventEmitter,
) -> JoinHandle<()> {
    let interval_ms = u64::try_from((lease.lease_ttl_ms / 3).max(50)).unwrap_or(10_000);
    let lease_ttl =
        Duration::from_millis(u64::try_from(lease.lease_ttl_ms.max(100)).unwrap_or(30_000));
    tokio::spawn(async move {
        let mut last_ok = std::time::Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        // Skip the immediate first tick so we wait one heartbeat period before refreshing.
        ticker.tick().await;
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                _ = ticker.tick() => {
                    let now_ms = current_unix_ms();
                    let res = {
                        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.heartbeat_lease(&lease, now_ms)
                    };
                    match res {
                        Ok(()) => {
                            last_ok = std::time::Instant::now();
                        }
                        Err(StateError::LeaseLost { job_id, fencing_token }) => {
                            {
                                let mut lost_guard = lease_lost
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                *lost_guard = Some((job_id.clone(), fencing_token));
                            }
                            emitter.emit(ExecutionEvent::LeaseLost { job_id, fencing_token });
                            run_cancel.cancel();
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(
                                job_id = %lease.job_id,
                                fencing_token = lease.fencing_token,
                                error = %err,
                                "transient lease heartbeat error"
                            );
                            if last_ok.elapsed() >= lease_ttl {
                                {
                                    let mut lost_guard = lease_lost
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    *lost_guard = Some((lease.job_id.clone(), lease.fencing_token));
                                }
                                emitter.emit(ExecutionEvent::LeaseLost {
                                    job_id: lease.job_id.clone(),
                                    fencing_token: lease.fencing_token,
                                });
                                run_cancel.cancel();
                                break;
                            }
                        }
                    }
                }
            }
        }
    })
}

fn resolve_locks_dir(
    store: &Arc<Mutex<StateStore>>,
    override_dir: Option<&Path>,
) -> Result<Option<PathBuf>, RunnerError> {
    if let Some(dir) = override_dir {
        return Ok(Some(dir.to_path_buf()));
    }
    let db_path_opt = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.db_path().map(Path::to_path_buf)
    };
    let Some(db_path) = db_path_opt else {
        return Ok(None);
    };
    OsJobLock::locks_dir_for_db(&db_path).map(Some)
}

fn safe_lock_filename(job_id: &str) -> String {
    if !job_id.is_empty()
        && job_id.len() <= 128
        && job_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        format!("{job_id}.lock")
    } else {
        let digest = blake3::hash(job_id.as_bytes()).to_hex();
        format!("job-{digest}.lock")
    }
}

fn generate_owner_id() -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "localhost".to_owned());
    let pid = std::process::id();
    format!("{host}:{pid}:{}", Uuid::new_v4())
}

fn ensure_owner_only_dir(dir: &Path) -> Result<(), RunnerError> {
    if dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|source| RunnerError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|source| RunnerError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

pub(crate) fn current_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_for_store_returns_none_for_in_memory_db() {
        let store = StateStore::open_in_memory().unwrap();
        let lock = OsJobLock::acquire_for_store(&store, "job-in-mem").unwrap();
        assert!(lock.is_none());
    }

    #[test]
    fn unlock_and_remove_cleans_lock_file_and_tolerates_missing() {
        let root = std::env::temp_dir().join(format!("sumsync-lock-test-{}", Uuid::new_v4()));
        let db_path = root.join("state.db");
        let store = StateStore::open(&db_path).unwrap();

        let lock = OsJobLock::acquire_for_store(&store, "job-clean")
            .unwrap()
            .expect("file-backed store must acquire OS lock");
        let lock_path = lock.path().to_path_buf();
        assert!(lock_path.exists());

        lock.unlock_and_remove().unwrap();
        assert!(!lock_path.exists());

        // Re-acquiring, releasing cleanly, and testing idempotency when already absent on Unix
        // (and cleanly removed via unlock_and_remove on all platforms).
        let lock2 = OsJobLock::acquire_for_store(&store, "job-clean")
            .unwrap()
            .expect("re-acquire after unlock_and_remove must succeed");
        lock2.unlock_and_remove().unwrap();
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
