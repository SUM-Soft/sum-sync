use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sumsync_model::{
    EndpointCapabilities, EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, ScanIssue,
    SymlinkPolicy, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, PreCommitHook, ScanResult, StorageEndpoint,
    StorageError, case_file_name, compute_bytes_hash, job_prefix, swap_file_name, temp_file_name,
};
use tokio::io::AsyncReadExt;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn stream_of(bytes: &'static [u8]) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

fn stream_vec(bytes: Vec<u8>) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sumsync_local_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let extended = LocalEndpoint::to_extended_path(&self.path);
        let _ = fs::remove_dir_all(&extended);
    }
}

/// Helper to create an OS symlink in tests; returns `false` ONLY on unprivileged Windows hosts
/// that lack Developer Mode / `SeCreateSymbolicLinkPrivilege` (`ERROR_PRIVILEGE_NOT_HELD`).
fn try_create_file_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create POSIX file symlink");
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_file(target, link) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(1314) => {
                eprintln!(
                    "SKIPPING Windows symlink assertion: ERROR_PRIVILEGE_NOT_HELD (enable Developer Mode or run elevated)"
                );
                false
            }
            Err(err) => panic!(
                "unexpected error creating Windows file symlink '{}' -> '{}': {err}",
                link.display(),
                target.display()
            ),
        }
    }
}

fn try_create_dir_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create POSIX dir symlink");
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_dir(target, link) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(1314) => {
                eprintln!(
                    "SKIPPING Windows dir symlink assertion: ERROR_PRIVILEGE_NOT_HELD (enable Developer Mode or run elevated)"
                );
                false
            }
            Err(err) => panic!(
                "unexpected error creating Windows dir symlink '{}' -> '{}': {err}",
                link.display(),
                target.display()
            ),
        }
    }
}

// ============================================================================
// 1. Atomic Writes, Durability, PreCommitHook, VerifyReadBack, & O_EXCL
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn atomic_write_durability_verify_readback_and_pre_commit_abort() {
    let dir = TempDir::new("atomic_write");
    let ep = LocalEndpoint::new("local", dir.path())
        .expect("open LocalEndpoint")
        .with_job_id("JobAlpha-1234");
    let job8 = job_prefix("JobAlpha-1234");

    ep.create_dir_all(&rel("nested/sub"))
        .await
        .expect("create nested dirs");

    let payload = b"SumSync atomic durable payload 0123456789";
    let expected_hash = compute_bytes_hash(payload, HashAlgorithm::Blake3);
    let target_mtime_ms: i64 = 1_700_000_123_000;

    // 1. Create new file with VerifyReadBack + exact mtime_ms
    let r1 = ep
        .write_stream(
            "op-create",
            &rel("nested/sub/doc.bin"),
            payload.len() as u64,
            target_mtime_ms,
            stream_of(payload),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash.clone()),
        )
        .await
        .expect("atomic create succeeds");

    assert_eq!(r1.bytes_written, payload.len() as u64);
    assert_eq!(r1.verified_hash, Some(expected_hash.clone()));
    assert_eq!(r1.entry.size, payload.len() as u64);
    assert_eq!(r1.entry.mtime_ms, target_mtime_ms);
    assert_eq!(r1.entry.hash, Some(expected_hash.clone()));
    assert!(
        r1.entry.file_id.is_some(),
        "real ext4/NTFS/APFS root should emit stable file_id"
    );

    // Temp file must NOT remain after commit
    let tmp_name = temp_file_name(&job8, "op-create");
    assert!(!dir.path().join("nested/sub").join(&tmp_name).exists());

    // Stream read from offset 0 and non-zero offset + all 3 hash algorithms
    let mut reader = ep
        .read_stream(&rel("nested/sub/doc.bin"), 0)
        .await
        .expect("read offset 0");
    let mut read_all = Vec::new();
    reader.read_to_end(&mut read_all).await.unwrap();
    assert_eq!(read_all, payload);

    let mut reader_off = ep
        .read_stream(&rel("nested/sub/doc.bin"), 8)
        .await
        .expect("read offset 8");
    let mut read_tail = Vec::new();
    reader_off.read_to_end(&mut read_tail).await.unwrap();
    assert_eq!(read_tail, &payload[8..]);

    for alg in [
        HashAlgorithm::Blake3,
        HashAlgorithm::Sha256,
        HashAlgorithm::QuickXor,
    ] {
        let computed = ep
            .compute_hash(&rel("nested/sub/doc.bin"), alg)
            .await
            .expect("compute_hash");
        assert_eq!(computed, compute_bytes_hash(payload, alg));
    }

    // 2. PreCommitHook runs strictly AFTER temp flush/sync/mtime and BEFORE atomic rename;
    //    aborting inside PreCommitHook leaves live target untouched and cleans temp file.
    let ep_hook = ep.clone();
    let hook_ran = Arc::new(AtomicBool::new(false));
    let hook_flag = Arc::clone(&hook_ran);
    let updated = b"brand-new-content-not-committed";
    let updated_hash = compute_bytes_hash(updated, HashAlgorithm::Blake3);
    let orig_expected = ExpectedEntryState::from_entry(&r1.entry);

    let abort_err = ep
        .write_stream(
            "op-abort",
            &rel("nested/sub/doc.bin"),
            updated.len() as u64,
            1_700_000_555_000,
            stream_of(updated),
            Some(&orig_expected),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                // Temp file must exist and hash cleanly during before_commit
                let tmp_hash = ep_hook
                    .compute_temp_hash(
                        "op-abort",
                        &rel("nested/sub/doc.bin"),
                        HashAlgorithm::Blake3,
                    )
                    .await
                    .expect("temp file must exist during before_commit");
                assert_eq!(tmp_hash, updated_hash);

                // Live target must STILL hold original bytes
                let live_hash = ep_hook
                    .compute_hash(&rel("nested/sub/doc.bin"), HashAlgorithm::Blake3)
                    .await
                    .expect("live target hash");
                assert_eq!(live_hash, expected_hash);

                hook_flag.store(true, Ordering::SeqCst);
                Err(StorageError::PreconditionFailed {
                    path: rel("nested/sub/doc.bin"),
                    reason: "source changed mid-read (I12a)".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();

    assert!(hook_ran.load(Ordering::SeqCst));
    assert!(matches!(abort_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        fs::read(dir.path().join("nested/sub/doc.bin")).unwrap(),
        payload
    );
    assert!(
        !dir.path()
            .join("nested/sub")
            .join(temp_file_name(&job8, "op-abort"))
            .exists(),
        "aborted temp file must be cleaned up"
    );

    // 3. VerifyReadBack truly re-reads temp file from disk (catches post-write on-disk corruption!)
    let corrupt_temp_path = dir
        .path()
        .join("nested/sub")
        .join(temp_file_name(&job8, "op-corrupt"));
    let updated_hash_for_corrupt = compute_bytes_hash(updated, HashAlgorithm::Blake3);
    let corrupt_err = ep
        .write_stream(
            "op-corrupt",
            &rel("nested/sub/doc.bin"),
            updated.len() as u64,
            1_700_000_777_000,
            stream_of(updated),
            Some(&orig_expected),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                // Simulate silent bit-rot / external tampering of temp file before commit
                fs::write(&corrupt_temp_path, b"CORRUPTED_ON_DISK_TEMP_FILE_XXX")
                    .expect("corrupt temp file on disk");
                Ok(Some(updated_hash_for_corrupt))
            }),
        )
        .await
        .unwrap_err();

    assert!(matches!(
        corrupt_err,
        StorageError::VerificationMismatch { .. }
    ));
    assert_eq!(
        fs::read(dir.path().join("nested/sub/doc.bin")).unwrap(),
        payload,
        "VerifyReadBack failure must NEVER overwrite target"
    );
    assert!(
        !dir.path()
            .join("nested/sub")
            .join(temp_file_name(&job8, "op-corrupt"))
            .exists(),
        "corrupted temp file must be removed"
    );

    // 4. O_EXCL check: pre-existing temp file with same op_id fails cleanly without clobbering
    let pre_existing_tmp = dir
        .path()
        .join("nested/sub")
        .join(temp_file_name(&job8, "op-excl"));
    fs::write(&pre_existing_tmp, b"sentinel").unwrap();

    let excl_err = ep
        .write_stream(
            "op-excl",
            &rel("nested/sub/other.bin"),
            4,
            1_700_000_888_000,
            stream_of(b"test"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(excl_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(fs::read(&pre_existing_tmp).unwrap(), b"sentinel");

    // 5. Byte count mismatch fails with VerificationMismatch and removes temp file
    let size_err = ep
        .write_stream(
            "op-size-mismatch",
            &rel("nested/sub/short.bin"),
            100,
            1_700_000_999_000,
            stream_of(b"too short"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        size_err,
        StorageError::VerificationMismatch { .. }
    ));
    assert!(!dir.path().join("nested/sub/short.bin").exists());
    assert!(
        !dir.path()
            .join("nested/sub")
            .join(temp_file_name(&job8, "op-size-mismatch"))
            .exists()
    );
}

// ============================================================================
// 2. Windows Sharing Violation Retry Backoff & TargetLocked
// ============================================================================

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::permissions_set_readonly_false)]
async fn windows_sharing_violation_retries_and_returns_target_locked_or_recovers() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::Duration;

    use sumsync_storage::LockRetryConfig;

    let dir = TempDir::new("win_lock");
    let target_rel = rel("locked.txt");
    let target_disk = dir.path().join("locked.txt");

    let ep_fast_fail = LocalEndpoint::new("win", dir.path())
        .unwrap()
        .with_job_id("winlock1")
        .with_lock_retry_config(LockRetryConfig::new(
            3,
            Duration::from_millis(5),
            Duration::from_millis(15),
        ));

    let r1 = ep_fast_fail
        .write_stream(
            "op-seed",
            &target_rel,
            2,
            1_700_000_000_000,
            stream_of(b"v1"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    // Hold an exclusive Windows file handle (share_mode = 0) so MoveFileExW hits ERROR_SHARING_VIOLATION.
    let lock_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&target_disk)
        .expect("acquire exclusive lock");

    let err = ep_fast_fail
        .write_stream(
            "op-locked",
            &target_rel,
            2,
            1_700_000_010_000,
            stream_of(b"v2"),
            Some(&ExpectedEntryState::from_entry(&r1.entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(err, StorageError::TargetLocked(ref p) if p == &target_rel),
        "expected StorageError::TargetLocked, got {err:?}"
    );
    drop(lock_handle);

    // Original content preserved and temp file cleaned up
    assert_eq!(fs::read(&target_disk).unwrap(), b"v1");
    assert!(
        !dir.path()
            .join(temp_file_name(ep_fast_fail.job8(), "op-locked"))
            .exists()
    );

    // Transient lock released mid-backoff must succeed on retry
    let ep_recover = ep_fast_fail
        .clone()
        .with_lock_retry_config(LockRetryConfig::new(
            12,
            Duration::from_millis(15),
            Duration::from_millis(50),
        ));
    let transient_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&target_disk)
        .expect("acquire transient lock");

    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(45));
        drop(transient_handle);
    });

    let r2 = ep_recover
        .write_stream(
            "op-recover",
            &target_rel,
            9,
            1_700_000_020_000,
            stream_of(b"recovered"),
            Some(&ExpectedEntryState::from_entry(&r1.entry)),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("transient sharing lock should recover within retry window");

    releaser.join().unwrap();
    assert_eq!(r2.bytes_written, 9);
    assert_eq!(fs::read(&target_disk).unwrap(), b"recovered");

    // Genuinely read-only target must return PermissionDenied (not misclassified as TargetLocked)
    let mut perms = fs::metadata(&target_disk).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&target_disk, perms).unwrap();

    let ro_err = ep_fast_fail
        .write_stream(
            "op-ro",
            &target_rel,
            4,
            1_700_000_030_000,
            stream_of(b"fail"),
            Some(&ExpectedEntryState::from_entry(&r2.entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    let mut perms_restore = fs::metadata(&target_disk).unwrap().permissions();
    perms_restore.set_readonly(false);
    fs::set_permissions(&target_disk, perms_restore).unwrap();
    assert!(
        matches!(ro_err, StorageError::PermissionDenied(_)),
        "read-only target should return PermissionDenied, got {ro_err:?}"
    );
}

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn windows_ntfs_junction_containment_and_cycle_guard() {
    use std::process::Command;

    let base = TempDir::new("win_junction");
    let root_dir = base.path().join("sync_root");
    let outside_dir = base.path().join("sync_root_outside");
    fs::create_dir_all(root_dir.join("real_dir")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(root_dir.join("real_dir/child.txt"), b"inside-junc").unwrap();
    fs::write(outside_dir.join("secret.txt"), b"outside-junc").unwrap();

    let mkjunction = |link: &Path, target: &Path| {
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J failed with {status}");
    };

    mkjunction(&root_dir.join("junc_inside"), &root_dir.join("real_dir"));
    mkjunction(&root_dir.join("junc_escape"), &outside_dir);
    mkjunction(&root_dir.join("real_dir").join("junc_cycle"), &root_dir);

    // 1. Skip: does not descend into any junction and refuses writes through escaping junction
    let ep_skip = LocalEndpoint::new("win_j_skip", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Skip);
    let ScanResult::Full {
        snapshot: skip_snap,
        ..
    } = ep_skip.scan(None).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert_eq!(
        skip_snap.entries[&rel("junc_inside")].kind,
        EntryKind::Symlink
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("junc_inside/child.txt"))
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("junc_escape/secret.txt"))
    );

    let write_escape = ep_skip
        .write_stream(
            "op-junc-esc",
            &rel("junc_escape/pwn.txt"),
            3,
            1_700_000_000_000,
            stream_of(b"pwn"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(write_escape, StorageError::PermissionDenied(_)));
    assert!(!outside_dir.join("pwn.txt").exists());

    // 2. Follow: resolves in-root junction, blocks escaping junction, stops cycle junction
    let ep_follow = LocalEndpoint::new("win_j_follow", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Follow);
    let ScanResult::Full {
        snapshot: follow_snap,
        ..
    } = ep_follow
        .scan(None)
        .await
        .expect("Follow handles junctions + cycles")
    else {
        panic!("expected Full scan");
    };
    assert_eq!(
        follow_snap.entries[&rel("junc_inside")].kind,
        EntryKind::Directory
    );
    assert_eq!(
        follow_snap.entries[&rel("junc_inside/child.txt")].kind,
        EntryKind::File
    );
    assert_eq!(
        follow_snap.entries[&rel("junc_escape")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .contains_key(&rel("junc_escape/secret.txt"))
    );
    assert_eq!(
        follow_snap.entries[&rel("real_dir/junc_cycle")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .keys()
            .any(|p| p.is_descendant_of(&rel("real_dir/junc_cycle")))
    );
    let esc_read = ep_follow
        .read_stream(&rel("junc_escape/secret.txt"), 0)
        .await
        .err()
        .expect("escaping junction read must fail");
    assert!(matches!(esc_read, StorageError::PermissionDenied(_)));
    // Escaping junction ancestor must reject stat/read even for non-existent children (no existence oracle)
    assert!(matches!(
        ep_follow
            .stat(&rel("junc_escape/nonexistent.txt"))
            .await
            .unwrap_err(),
        StorageError::PermissionDenied(_)
    ));
    assert!(matches!(
        ep_follow
            .read_stream(&rel("junc_escape/nonexistent.txt"), 0)
            .await
            .err()
            .unwrap(),
        StorageError::PermissionDenied(_)
    ));
}

// ============================================================================
// 3. cleanup_temp_files Job Isolation (Never Touches .swap. or .case.)
// ============================================================================

#[tokio::test]
async fn cleanup_temp_files_only_removes_job_scoped_tmp_never_swap_or_case() {
    let dir = TempDir::new("cleanup_temps");
    let ep = LocalEndpoint::new("local", dir.path())
        .unwrap()
        .with_job_id("AlphaJob-9999");

    let job8 = job_prefix("AlphaJob-9999");
    let other_job8 = job_prefix("OtherJob-1111");

    fs::create_dir_all(dir.path().join("nested")).unwrap();

    let tmp_op1 = dir.path().join(temp_file_name(&job8, "op1"));
    let tmp_op2 = dir.path().join("nested").join(temp_file_name(&job8, "op2"));
    let tmp_other = dir.path().join(temp_file_name(&other_job8, "op1"));
    let swap_file = dir.path().join(swap_file_name(&job8, "op1"));
    let case_file = dir.path().join("nested").join(case_file_name(&job8, "op1"));
    let normal_file = dir.path().join("keep.txt");

    for f in [
        &tmp_op1,
        &tmp_op2,
        &tmp_other,
        &swap_file,
        &case_file,
        &normal_file,
    ] {
        fs::write(f, b"data").unwrap();
    }

    // Filtered cleanup removes ONLY op1 for this job
    assert_eq!(ep.cleanup_temp_files(Some("op1")).await.unwrap(), 1);
    assert!(!tmp_op1.exists());
    assert!(tmp_op2.exists());

    // Unfiltered cleanup removes remaining tmp for this job ONLY
    assert_eq!(ep.cleanup_temp_files(None).await.unwrap(), 1);
    assert!(!tmp_op2.exists());

    // Other job's tmp, .sumsync.swap.*, .sumsync.case.*, and regular files MUST remain untouched
    assert!(tmp_other.exists());
    assert!(swap_file.exists());
    assert!(case_file.exists());
    assert!(normal_file.exists());
}

// ============================================================================
// 4. Conditional Preconditions, No-Clobber Move, & Directory Rules
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn no_clobber_move_and_directory_preconditions() {
    let dir = TempDir::new("move_delete");
    let ep = LocalEndpoint::new("local", dir.path())
        .unwrap()
        .with_job_id("movejob1");

    ep.create_dir_all(&rel("work")).await.unwrap();

    let r_a = ep
        .write_stream(
            "op-a",
            &rel("work/a.txt"),
            5,
            1_700_000_001_000,
            stream_of(b"alpha"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    let r_occ = ep
        .write_stream(
            "op-occ",
            &rel("work/occupied.txt"),
            8,
            1_700_000_002_000,
            stream_of(b"occupied"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    let src_expected = ExpectedEntryState::from_entry(&r_a.entry);

    // 1. No-clobber move onto existing file MUST fail with PreconditionFailed
    let clobber_err = ep
        .move_entry_if_unchanged(
            &rel("work/a.txt"),
            &rel("work/occupied.txt"),
            &src_expected,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        clobber_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(fs::read(dir.path().join("work/a.txt")).unwrap(), b"alpha");
    assert_eq!(
        fs::read(dir.path().join("work/occupied.txt")).unwrap(),
        b"occupied"
    );

    // 2. Stale expected_source (wrong size) MUST fail with PreconditionFailed
    let mut stale = src_expected.clone();
    stale.size = Some(999);
    let stale_err = ep
        .move_entry_if_unchanged(
            &rel("work/a.txt"),
            &rel("work/b.txt"),
            &stale,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, StorageError::PreconditionFailed { .. }));

    // 3. Valid no-clobber move succeeds and preserves file_id (I5)
    let moved = ep
        .move_entry_if_unchanged(
            &rel("work/a.txt"),
            &rel("work/b.txt"),
            &src_expected,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("no-clobber move succeeds");
    assert_eq!(moved.file_id, r_a.entry.file_id);
    assert!(ep.stat(&rel("work/a.txt")).await.unwrap().is_none());
    assert_eq!(fs::read(dir.path().join("work/b.txt")).unwrap(), b"alpha");

    // 4. Directory delete refuses when non-empty, succeeds when empty even if size/mtime differ
    let dir_entry = ep
        .stat(&rel("work"))
        .await
        .unwrap()
        .expect("work dir exists");
    let mut dir_expected = ExpectedEntryState::from_entry(&dir_entry);
    // Deliberately inject bogus size & mtime_ms to confirm they are ignored for EntryKind::Directory
    dir_expected.size = Some(123_456);
    dir_expected.mtime_ms = Some(-999_999);

    let non_empty_err = ep
        .delete_entry_if_unchanged(&rel("work"), &dir_expected)
        .await
        .unwrap_err();
    assert!(matches!(
        non_empty_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Moving directory into its own descendant fails cleanly
    let desc_err = ep
        .move_entry_if_unchanged(
            &rel("work"),
            &rel("work/inside"),
            &dir_expected,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(desc_err, StorageError::Permanent(_)));

    // Clean up children, then delete directory despite bogus size/mtime_ms
    ep.delete_entry_if_unchanged(&rel("work/b.txt"), &ExpectedEntryState::from_entry(&moved))
        .await
        .unwrap();
    ep.delete_entry_if_unchanged(
        &rel("work/occupied.txt"),
        &ExpectedEntryState::from_entry(&r_occ.entry),
    )
    .await
    .unwrap();
    ep.delete_entry_if_unchanged(&rel("work"), &dir_expected)
        .await
        .expect("empty dir delete succeeds ignoring size/mtime_ms");
    assert!(ep.stat(&rel("work")).await.unwrap().is_none());

    // Idempotent delete with absent() on missing path
    ep.delete_entry_if_unchanged(&rel("work"), &ExpectedEntryState::absent())
        .await
        .expect("idempotent absent delete");
}

// ============================================================================
// 5. Extended-Length Long Paths (> 260 Characters; Windows \\?\ Prefix)
// ============================================================================

#[tokio::test]
async fn extended_length_long_paths_over_260_chars_full_lifecycle() {
    let dir = TempDir::new("long_paths");
    let ep = LocalEndpoint::new("long", dir.path())
        .unwrap()
        .with_job_id("longpath1");

    #[cfg(windows)]
    {
        let root_str = ep.root().to_string_lossy();
        assert!(
            root_str.starts_with(r"\\?\"),
            "Windows LocalEndpoint root must use extended-length prefix, got '{root_str}'"
        );
    }

    // Build a > 320-character relative path (6 segments of 50 chars + 40-char file = 346+ chars).
    let seg = "a".repeat(50);
    let deep_dir_str = format!("{seg}/{seg}/{seg}/{seg}/{seg}/{seg}");
    let deep_dir = rel(&deep_dir_str);
    let deep_file = rel(&format!("{deep_dir_str}/{}", "f".repeat(40)));
    let moved_file = rel(&format!("{deep_dir_str}/{}", "m".repeat(40)));

    assert!(
        ep.root().to_string_lossy().len() + deep_file.as_str().len() > 320,
        "full path must exceed 260-char Win32 MAX_PATH"
    );

    ep.create_dir_all(&deep_dir)
        .await
        .expect("create_dir_all > 260 chars");

    let content = b"deep-long-path-verified-payload";
    let expected_hash = compute_bytes_hash(content, HashAlgorithm::Blake3);
    let receipt = ep
        .write_stream(
            "op-long",
            &deep_file,
            content.len() as u64,
            1_700_000_050_000,
            stream_of(content),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash.clone()),
        )
        .await
        .expect("write_stream > 260 chars");
    assert_eq!(receipt.verified_hash, Some(expected_hash.clone()));

    let statted = ep
        .stat(&deep_file)
        .await
        .expect("stat > 260 chars")
        .expect("file exists");
    assert_eq!(statted.size, content.len() as u64);

    let mut reader = ep
        .read_stream(&deep_file, 0)
        .await
        .expect("read_stream > 260 chars");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, content);

    assert_eq!(
        ep.compute_hash(&deep_file, HashAlgorithm::Blake3)
            .await
            .expect("compute_hash > 260 chars"),
        expected_hash
    );

    // Scan includes the deep file cleanly
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan > 260 chars") else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&deep_file));

    // Move and delete on > 260 char paths
    let moved = ep
        .move_entry_if_unchanged(
            &deep_file,
            &moved_file,
            &ExpectedEntryState::from_entry(&statted),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move > 260 chars");
    ep.delete_entry_if_unchanged(&moved_file, &ExpectedEntryState::from_entry(&moved))
        .await
        .expect("delete > 260 chars");
    assert!(ep.stat(&moved_file).await.unwrap().is_none());
}

// ============================================================================
// 6. Unreadable Directory Barrier (PermissionDenied Continues Sibling Subtrees)
// ============================================================================

struct UnreadableDirGuard {
    path: PathBuf,
    armed: bool,
}

impl UnreadableDirGuard {
    #[allow(clippy::unnecessary_wraps)]
    fn lock(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Root (uid == 0) bypasses DAC directory permissions on Linux/macOS.
            // SAFETY: `geteuid` has no preconditions and is always safe to call.
            if unsafe { libc::geteuid() } == 0 {
                eprintln!("SKIPPING unreadable dir barrier test: running as root (uid == 0)");
                return None;
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o000))
                .expect("chmod 000 private dir");
            Some(Self {
                path: path.to_path_buf(),
                armed: true,
            })
        }
        #[cfg(windows)]
        {
            use std::process::Command;
            let status = Command::new("icacls")
                .arg(path)
                .args(["/deny", "*S-1-1-0:(OI)(CI)(R)"])
                .status()
                .expect("invoke icacls /deny");
            assert!(status.success(), "icacls /deny failed with status {status}");
            Some(Self {
                path: path.to_path_buf(),
                armed: true,
            })
        }
    }
}

impl Drop for UnreadableDirGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        {
            use std::process::Command;
            let _ = Command::new("icacls")
                .arg(&self.path)
                .args(["/remove:d", "*S-1-1-0"])
                .status();
        }
    }
}

#[tokio::test]
async fn unreadable_directory_emits_permission_denied_barrier_and_scans_siblings() {
    let dir = TempDir::new("perm_barrier");
    fs::create_dir_all(dir.path().join("alpha")).unwrap();
    fs::create_dir_all(dir.path().join("private")).unwrap();
    fs::create_dir_all(dir.path().join("zeta")).unwrap();

    fs::write(dir.path().join("alpha/visible.txt"), b"ok-a").unwrap();
    fs::write(dir.path().join("private/secret.txt"), b"hidden").unwrap();
    fs::write(dir.path().join("zeta/sibling.txt"), b"ok-z").unwrap();

    let private_path = dir.path().join("private");
    let Some(_guard) = UnreadableDirGuard::lock(&private_path) else {
        return;
    };

    let ep = LocalEndpoint::new("perm", dir.path()).unwrap();
    let ScanResult::Full { snapshot, .. } =
        ep.scan(None).await.expect("scan continues past barrier")
    else {
        panic!("expected Full scan");
    };

    assert!(
        snapshot.issues.iter().any(|issue| matches!(
            issue,
            ScanIssue::PermissionDenied {
                path,
                is_directory: true,
                ..
            } if path == &rel("private")
        )),
        "expected PermissionDenied directory barrier for 'private', got {:?}",
        snapshot.issues
    );

    assert!(
        !snapshot.entries.contains_key(&rel("private/secret.txt")),
        "unreadable directory children must not be enumerated"
    );
    assert!(
        snapshot.entries.contains_key(&rel("alpha/visible.txt")),
        "sibling subtree before barrier must be scanned"
    );
    assert!(
        snapshot.entries.contains_key(&rel("zeta/sibling.txt")),
        "sibling subtree after barrier must be scanned"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn posix_read_only_non_executable_dir_emits_directory_barrier_for_unsearchable_subtrees() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    // Root (uid == 0) bypasses DAC directory permissions on Linux/macOS.
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("SKIPPING 0o400 barrier test: running as root (uid == 0)");
        return;
    }

    let dir = TempDir::new("posix_0400_barrier");
    let non_exec = dir.path().join("non_exec");
    let sub = non_exec.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("important.txt"), b"must-not-delete").unwrap();
    fs::write(dir.path().join("sibling.txt"), b"ok").unwrap();

    // `0o400` allows `read_dir` to list `"sub"` but denies `lstat("non_exec/sub")` with EACCES.
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o400)).unwrap();
    let _restore = RestoreMode(non_exec);

    let ep = LocalEndpoint::new("posix_0400", dir.path()).unwrap();
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan succeeds") else {
        panic!("expected Full scan");
    };

    assert!(
        snapshot.issues.iter().any(|issue| matches!(
            issue,
            ScanIssue::PermissionDenied {
                path,
                is_directory: true,
                ..
            } if path == &rel("non_exec/sub")
        )),
        "0o400 child directory must emit is_directory: true barrier (I10), got {:?}",
        snapshot.issues
    );
    assert!(snapshot.entries.contains_key(&rel("sibling.txt")));
}

// ============================================================================
// 7. Filesystem-Specific file_id (POSIX Mount-Scoped ino, Windows FileId, FAT32 None)
// ============================================================================

#[tokio::test]
async fn filesystem_specific_file_id_and_volatile_fat32_none() {
    let dir = TempDir::new("file_id");
    fs::write(dir.path().join("one.txt"), b"111").unwrap();
    fs::write(dir.path().join("two.txt"), b"222").unwrap();

    let ep = LocalEndpoint::new("fid", dir.path()).unwrap();
    let one = ep.stat(&rel("one.txt")).await.unwrap().unwrap();
    let two = ep.stat(&rel("two.txt")).await.unwrap().unwrap();

    assert!(one.file_id.is_some());
    assert!(two.file_id.is_some());
    assert_ne!(one.file_id, two.file_id);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ino = fs::symlink_metadata(dir.path().join("one.txt"))
            .unwrap()
            .ino();
        assert_eq!(
            one.file_id.as_deref(),
            Some(ino.to_string().as_str()),
            "POSIX file_id must be mount-scoped ino without raw dev prefix"
        );
    }

    // Volatile FS mode (FAT32/exFAT) must emit file_id: None across stat, scan, and write_stream
    let fat_ep = LocalEndpoint::new("fat", dir.path())
        .unwrap()
        .with_capabilities(EndpointCapabilities::fat32_usb())
        .with_volatile_file_ids(true);

    let fat_stat = fat_ep.stat(&rel("one.txt")).await.unwrap().unwrap();
    assert!(fat_stat.file_id.is_none());

    let fat_write = fat_ep
        .write_stream(
            "op-fat",
            &rel("three.txt"),
            3,
            1_700_000_000_000,
            stream_of(b"333"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert!(fat_write.entry.file_id.is_none());

    let ScanResult::Full { snapshot, .. } = fat_ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.values().all(|e| e.file_id.is_none()));

    // FAT32 does not support symlinks -> Unsupported
    let sym_err = fat_ep
        .create_symlink(&rel("lnk"), "one.txt", &ExpectedEntryState::absent())
        .await
        .unwrap_err();
    assert!(matches!(sym_err, StorageError::Unsupported { .. }));
}

// ============================================================================
// 8. Symlink Containment: Skip (+ O_NOFOLLOW), Follow (Containment + Cycle Guard), PreserveIfSupported
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn symlink_containment_skip_follow_cycle_guard_and_preserve() {
    let base = TempDir::new("symlinks");
    let root_dir = base.path().join("sync_root");
    // Sibling directory sharing string prefix with `sync_root` to test path-component containment!
    let prefix_outside_dir = base.path().join("sync_root_outside");
    fs::create_dir_all(root_dir.join("real_dir")).unwrap();
    fs::create_dir_all(&prefix_outside_dir).unwrap();

    fs::write(root_dir.join("inside.txt"), b"inside-secret").unwrap();
    fs::write(root_dir.join("real_dir/nested.txt"), b"nested-data").unwrap();
    fs::write(prefix_outside_dir.join("outside.txt"), b"OUTSIDE-FORBIDDEN").unwrap();

    // Create symlinks (skip gracefully only on unprivileged Windows hosts lacking symlink privilege)
    if !try_create_file_symlink(&root_dir.join("link_inside.txt"), Path::new("inside.txt")) {
        return;
    }
    assert!(try_create_file_symlink(
        &root_dir.join("link_escape.txt"),
        &prefix_outside_dir.join("outside.txt")
    ));
    assert!(try_create_dir_symlink(
        &root_dir.join("link_real_dir"),
        Path::new("real_dir")
    ));
    assert!(try_create_dir_symlink(
        &root_dir.join("link_escape_dir"),
        &prefix_outside_dir
    ));
    // Directory cycles inside root
    assert!(try_create_dir_symlink(
        &root_dir.join("real_dir/cycle_to_root"),
        Path::new("..")
    ));
    assert!(try_create_dir_symlink(
        &root_dir.join("real_dir/cycle_to_self"),
        Path::new(".")
    ));

    // --- A. SymlinkPolicy::Skip (+ O_NOFOLLOW / reparse-point guard) ---
    let ep_skip = LocalEndpoint::new("skip", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Skip);

    let ScanResult::Full {
        snapshot: skip_snap,
        ..
    } = ep_skip.scan(None).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert_eq!(skip_snap.entries[&rel("inside.txt")].kind, EntryKind::File);
    assert_eq!(
        skip_snap.entries[&rel("link_inside.txt")].kind,
        EntryKind::Symlink
    );
    assert_eq!(
        skip_snap.entries[&rel("link_escape.txt")].kind,
        EntryKind::Symlink
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("link_real_dir/nested.txt")),
        "Skip policy must never descend into symlinked directories"
    );
    assert!(
        !skip_snap
            .entries
            .contains_key(&rel("link_escape_dir/outside.txt")),
        "Skip policy must never descend into escaping symlinked directories"
    );

    // O_NOFOLLOW defeats direct read/hash of symlinks and post-scan symlink swaps
    assert!(
        ep_skip
            .read_stream(&rel("link_inside.txt"), 0)
            .await
            .is_err()
    );
    assert!(
        ep_skip
            .read_stream(&rel("link_escape.txt"), 0)
            .await
            .is_err()
    );
    assert!(
        ep_skip
            .compute_hash(&rel("link_escape.txt"), HashAlgorithm::Blake3)
            .await
            .is_err()
    );
    // Refuses traversing symlinked directory ancestor on read or write
    let anc_write_err = ep_skip
        .write_stream(
            "op-escape",
            &rel("link_escape_dir/pwned.txt"),
            3,
            1_700_000_000_000,
            stream_of(b"pwn"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(anc_write_err, StorageError::PermissionDenied(_)));
    assert!(!prefix_outside_dir.join("pwned.txt").exists());

    // --- B. SymlinkPolicy::Follow (root-contained + (dev, ino) cycle guard + prefix-escape guard) ---
    let ep_follow = LocalEndpoint::new("follow", &root_dir)
        .unwrap()
        .with_symlink_policy(SymlinkPolicy::Follow);

    let ScanResult::Full {
        snapshot: follow_snap,
        ..
    } = ep_follow
        .scan(None)
        .await
        .expect("Follow scan terminates despite cycles")
    else {
        panic!("expected Full scan");
    };

    // In-root file symlink resolves to EntryKind::File and reads cleanly
    assert_eq!(
        follow_snap.entries[&rel("link_inside.txt")].kind,
        EntryKind::File
    );
    assert_eq!(
        follow_snap.entries[&rel("link_inside.txt")].size,
        b"inside-secret".len() as u64
    );
    let mut reader = ep_follow
        .read_stream(&rel("link_inside.txt"), 0)
        .await
        .expect("Follow reads contained symlink");
    let mut got = Vec::new();
    reader.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"inside-secret");

    // In-root dir symlink resolves to Directory and scans contained children
    assert_eq!(
        follow_snap.entries[&rel("link_real_dir")].kind,
        EntryKind::Directory
    );
    assert_eq!(
        follow_snap.entries[&rel("link_real_dir/nested.txt")].kind,
        EntryKind::File
    );

    // Cycle links are guarded (never recursed)
    assert_eq!(
        follow_snap.entries[&rel("real_dir/cycle_to_root")].kind,
        EntryKind::Symlink
    );
    assert_eq!(
        follow_snap.entries[&rel("real_dir/cycle_to_self")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .keys()
            .any(|p| p.is_descendant_of(&rel("real_dir/cycle_to_root")))
    );

    // Escaping symlinks (including `sync_root_outside` prefix-confusion dir) are NEVER dereferenced
    assert_eq!(
        follow_snap.entries[&rel("link_escape.txt")].kind,
        EntryKind::Symlink
    );
    assert_eq!(
        follow_snap.entries[&rel("link_escape_dir")].kind,
        EntryKind::Symlink
    );
    assert!(
        !follow_snap
            .entries
            .contains_key(&rel("link_escape_dir/outside.txt"))
    );

    // Direct open/stat/hash on escaping symlink and escaping ancestor under Follow is strictly rejected
    let escape_stat_err = ep_follow.stat(&rel("link_escape.txt")).await.unwrap_err();
    assert!(matches!(escape_stat_err, StorageError::PermissionDenied(_)));
    let escape_missing_stat_err = ep_follow
        .stat(&rel("link_escape_dir/nonexistent.txt"))
        .await
        .unwrap_err();
    assert!(matches!(
        escape_missing_stat_err,
        StorageError::PermissionDenied(_)
    ));
    // Outside dangling symlink reached through an escaping dir symlink must also fail with PermissionDenied
    let _ = try_create_file_symlink(
        &prefix_outside_dir.join("dangling_outside.lnk"),
        Path::new("does_not_exist_anywhere"),
    );
    let escape_dangling_err = ep_follow
        .stat(&rel("link_escape_dir/dangling_outside.lnk"))
        .await
        .unwrap_err();
    assert!(matches!(
        escape_dangling_err,
        StorageError::PermissionDenied(_)
    ));
    let escape_read_err = ep_follow
        .read_stream(&rel("link_escape.txt"), 0)
        .await
        .err()
        .expect("escaping symlink read_stream must fail");
    assert!(matches!(escape_read_err, StorageError::PermissionDenied(_)));
    let escape_hash_err = ep_follow
        .compute_hash(&rel("link_escape.txt"), HashAlgorithm::Blake3)
        .await
        .unwrap_err();
    assert!(matches!(escape_hash_err, StorageError::PermissionDenied(_)));

    // cleanup_temp_files removes stranded `.sumsync.tmp.<job8>.sym_*` symlinks without touching normal symlinks
    let ep_sym_clean = LocalEndpoint::new("sym_clean", &root_dir)
        .unwrap()
        .with_job_id("symclean");
    let stranded_sym_tmp = root_dir.join(temp_file_name(ep_sym_clean.job8(), "sym_999_1"));
    assert!(try_create_file_symlink(
        &stranded_sym_tmp,
        Path::new("inside.txt")
    ));
    assert_eq!(ep_sym_clean.cleanup_temp_files(None).await.unwrap(), 1);
    assert!(fs::symlink_metadata(&stranded_sym_tmp).is_err());
    assert!(fs::symlink_metadata(root_dir.join("link_inside.txt")).is_ok());

    // --- C. SymlinkPolicy::PreserveIfSupported (`create_symlink` + conditional replace + delete) ---
    let ep_preserve = LocalEndpoint::new("preserve", &root_dir)
        .unwrap()
        .with_job_id("symjob01")
        .with_symlink_policy(SymlinkPolicy::PreserveIfSupported);

    let created = ep_preserve
        .create_symlink(
            &rel("managed.lnk"),
            "inside.txt",
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("create_symlink succeeds");
    assert_eq!(created.kind, EntryKind::Symlink);
    assert_eq!(created.symlink_target.as_deref(), Some("inside.txt"));

    // Absent precondition fails when symlink already exists
    let dup_err = ep_preserve
        .create_symlink(
            &rel("managed.lnk"),
            "other.txt",
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(dup_err, StorageError::PreconditionFailed { .. }));

    // Conditional replacement updates target atomically
    let replaced = ep_preserve
        .create_symlink(
            &rel("managed.lnk"),
            "real_dir/nested.txt",
            &ExpectedEntryState::from_entry(&created),
        )
        .await
        .expect("conditional symlink replacement succeeds");
    assert_eq!(
        replaced.symlink_target.as_deref(),
        Some("real_dir/nested.txt")
    );

    // Non-symlink regular files still open normally while symlink refuses read_stream (O_NOFOLLOW)
    assert!(
        ep_preserve
            .read_stream(&rel("managed.lnk"), 0)
            .await
            .is_err()
    );
    let mut regular_reader = ep_preserve
        .read_stream(&rel("inside.txt"), 0)
        .await
        .expect("regular file opens under PreserveIfSupported");
    let mut regular_buf = Vec::new();
    regular_reader.read_to_end(&mut regular_buf).await.unwrap();
    assert_eq!(regular_buf, b"inside-secret");

    // Deleting symlink leaves its target file intact
    ep_preserve
        .delete_entry_if_unchanged(
            &rel("managed.lnk"),
            &ExpectedEntryState::from_entry(&replaced),
        )
        .await
        .expect("delete symlink succeeds");
    assert!(
        ep_preserve
            .stat(&rel("managed.lnk"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(root_dir.join("real_dir/nested.txt").exists());
}

// ============================================================================
// 9. probe_root & RootUnavailable Handling
// ============================================================================

#[tokio::test]
async fn probe_root_and_missing_root_unavailable() {
    let missing =
        std::env::temp_dir().join(format!("sumsync_definitely_missing_{}", std::process::id()));
    let open_err = LocalEndpoint::new("missing", &missing).unwrap_err();
    assert!(matches!(open_err, StorageError::RootUnavailable(_)));

    let dir = TempDir::new("probe_root");
    let ep = LocalEndpoint::new("probe", dir.path()).unwrap();

    let info1 = ep.probe_root().await.expect("probe_root succeeds");
    let info2 = ep.probe_root().await.expect("probe_root stable");
    assert_ne!(info1.fingerprint, "");
    assert_eq!(info1, info2);

    // Remove root directory -> probe_root, scan, and stat must return RootUnavailable
    let root_copy = dir.path().to_path_buf();
    fs::remove_dir_all(&root_copy).unwrap();

    assert!(matches!(
        ep.probe_root().await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));
    assert!(matches!(
        ep.scan(None).await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));
    assert!(matches!(
        ep.stat(&rel("anything.txt")).await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));

    // Confirm large multi-chunk streaming (> 64 KiB buffer) works cleanly in a separate fresh root
    let big_dir = TempDir::new("streaming_large");
    let big_ep = LocalEndpoint::new("big", big_dir.path()).unwrap();
    let big_payload: Vec<u8> = (0..200_000usize)
        .map(|i| u8::try_from((i * 17 + 3) & 0xff).unwrap())
        .collect();
    let big_hash = compute_bytes_hash(&big_payload, HashAlgorithm::Blake3);
    let receipt = big_ep
        .write_stream(
            "op-big",
            &rel("large.bin"),
            big_payload.len() as u64,
            1_700_000_000_000,
            stream_vec(big_payload.clone()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(big_hash.clone()),
        )
        .await
        .expect("multi-chunk streaming write");
    assert_eq!(receipt.verified_hash, Some(big_hash));
    assert_eq!(
        fs::read(big_dir.path().join("large.bin")).unwrap(),
        big_payload
    );
}

// ============================================================================
// 10. Regression Tests (VerifyReadBack + noop hook, ENOTDIR stat, Move replace/dir, Oversized stream)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_verify_readback_noop_hook_enotdir_stat_and_move_replace_dir() {
    let dir = TempDir::new("regressions");
    let ep = LocalEndpoint::new("reg", dir.path())
        .unwrap()
        .with_job_id("regjob01");
    let job8 = ep.job8().to_owned();

    // 1. VerifyReadBack MUST catch on-disk temp corruption even when PreCommitHook returns Ok(None)
    let corrupt_tmp = dir.path().join(temp_file_name(&job8, "op-noop-corrupt"));
    let err = ep
        .write_stream(
            "op-noop-corrupt",
            &rel("integrity.bin"),
            12,
            1_700_000_000_000,
            stream_of(b"clean-bytes!"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                fs::write(&corrupt_tmp, b"TAMPERED!!!!").expect("tamper temp file");
                Ok(None)
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::VerificationMismatch { .. }));
    assert!(!dir.path().join("integrity.bin").exists());

    // 2. Oversized stream fails fast with VerificationMismatch and removes temp file
    let oversize_err = ep
        .write_stream(
            "op-oversize",
            &rel("oversize.bin"),
            4,
            1_700_000_000_000,
            stream_of(b"way more than four bytes"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        oversize_err,
        StorageError::VerificationMismatch { .. }
    ));
    assert!(!dir.path().join("oversize.bin").exists());
    assert!(
        !dir.path()
            .join(temp_file_name(&job8, "op-oversize"))
            .exists()
    );

    // 3. write_stream with absent() fails on existing file; concurrent target mutation during
    //    before_commit fails with PreconditionFailed without overwriting newer bytes.
    let seeded = ep
        .write_stream(
            "op-seed",
            &rel("file.txt"),
            2,
            1_700_000_001_000,
            stream_of(b"v1"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();

    let dup_write = ep
        .write_stream(
            "op-dup",
            &rel("file.txt"),
            2,
            1_700_000_002_000,
            stream_of(b"v2"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(dup_write, StorageError::PreconditionFailed { .. }));

    let race_disk = dir.path().join("file.txt");
    let race_err = ep
        .write_stream(
            "op-race",
            &rel("file.txt"),
            2,
            1_700_000_003_000,
            stream_of(b"v2"),
            Some(&ExpectedEntryState::from_entry(&seeded.entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                fs::write(&race_disk, b"external-concurrent-edit").unwrap();
                Ok(None)
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(race_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        fs::read(dir.path().join("file.txt")).unwrap(),
        b"external-concurrent-edit"
    );

    // 4. stat("existing_file/child.txt") returns Ok(None) (POSIX ENOTDIR / Windows NotFound parity)
    assert!(
        ep.stat(&rel("file.txt/child.txt"))
            .await
            .expect("stat under regular file must return Ok(None), not ENOTDIR error")
            .is_none()
    );
    ep.delete_entry_if_unchanged(&rel("file.txt/child.txt"), &ExpectedEntryState::absent())
        .await
        .expect("absent delete under regular file succeeds idempotently");

    // 5. move_entry_if_unchanged replacing an existing file (`expected_target.exists == true`)
    //    and moving a directory preserving file_id
    let current_file = ep.stat(&rel("file.txt")).await.unwrap().unwrap();
    let other = ep
        .write_stream(
            "op-other",
            &rel("other.txt"),
            5,
            1_700_000_004_000,
            stream_of(b"other"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    let replaced = ep
        .move_entry_if_unchanged(
            &rel("other.txt"),
            &rel("file.txt"),
            &ExpectedEntryState::from_entry(&other.entry),
            &ExpectedEntryState::from_entry(&current_file),
        )
        .await
        .expect("move replacing existing target succeeds");
    assert_eq!(replaced.file_id, other.entry.file_id);
    assert_eq!(fs::read(dir.path().join("file.txt")).unwrap(), b"other");

    ep.create_dir_all(&rel("folder_a/sub")).await.unwrap();
    let dir_a = ep.stat(&rel("folder_a")).await.unwrap().unwrap();
    let moved_dir = ep
        .move_entry_if_unchanged(
            &rel("folder_a"),
            &rel("folder_b"),
            &ExpectedEntryState::from_entry(&dir_a),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("directory move succeeds");
    assert_eq!(moved_dir.kind, EntryKind::Directory);
    assert_eq!(moved_dir.file_id, dir_a.file_id);
    assert!(ep.stat(&rel("folder_b/sub")).await.unwrap().is_some());
}
