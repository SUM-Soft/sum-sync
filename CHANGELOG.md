# Changelog

All notable changes to **SumSync** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- `v0.2`: Full startup crash-recovery reconciliation, `fencing_token` hardening, collision-free versioning CLI (`conflicts` / `versions`), `proptest` chaos invariants (`I1–I8, I10–I12`), and real Linux/Windows OS integration test suites ([#10](https://github.com/SUM-Soft/sumsync/issues/10), [#11](https://github.com/SUM-Soft/sumsync/issues/11)).
- **Memory & Scale Budgets verification harness ([#48](https://github.com/SUM-Soft/sumsync/issues/48)):** fast default CI regressions for bounded `<= 10 MiB` streaming chunk buffers (`> 32 MiB` synthetic transfers on `MemoryEndpoint`) and `UnchangedBothSides` omission in `DiffPlan.decisions` / `run_audit_events`, plus opt-in `#[ignore]` 500,000-entry steady-state/incremental scale harnesses for `sumsync-runner` and `sumsync-state` with recorded baseline timings/RSS/DB sizes ([docs/scale-budget.md](docs/scale-budget.md)). Fixed the `MemoryEndpoint` O(children) NFC sibling-resolution bottleneck uncovered by benchmarking (monotonic `has_non_nfc_raw_names` fast path), lifting 500k-entry seeding from non-terminating to ~54,000 entries/s per side.

## [0.1.0] - 2026-12-06

> **Pre-release Notice:** `v0.1.0` is the initial Local ↔ Local CLI pre-release of SumSync. Full crash-recovery reconciliation hardening and the `proptest` chaos (`I1–I8, I10–I12`) + real-OS filesystem integration suites ship in `v0.2` via [#10](https://github.com/SUM-Soft/sumsync/issues/10) and [#11](https://github.com/SUM-Soft/sumsync/issues/11). Always preview changes with `sumsync plan` before running `sumsync sync` on important data.

### Added

- **Pure Domain Model (`sumsync-model`):** Zero-I/O core types, NFC-normalized `RelPath`, endpoint-driven Unicode case folding (`icu_casemap` with `UnicodeSimple` / `UnicodeFull`), comparison/conflict/symlink/verify/versioning/safety policies (`HashIfAvailable` default), `DiffPlan`/`Action`/`PlanIssue` contracts, and a real Windows NTFS `$UpCase` soundness test (`I6`).
- **Pure 3-Way Diff Engine (`sumsync-engine`):** Zero-I/O deterministic planner covering `TwoWay`, `Mirror`, and `Update` modes, unreadable subtree barriers, size-boundary protection, strict hash comparison, file/directory/case-only rename detection, ancestor/descendant & `ReplaceSubtree` compound grouping, pre-flight cross-OS case/filename/non-atomic guards, and 5-stage dependency-safe action ordering.
- **Storage Layer (`sumsync-storage`):** Conditional `StorageEndpoint` trait, `SecretStore` trait, raw-name `MemoryEndpoint` chaos harness, and `LocalEndpoint` featuring atomic temp-file writes with dual `sync_all` + parent-directory `fsync`, Windows `\\?\` long-path support, NFC/case collision guards, dynamic macOS APFS case-sensitivity probing, and symlink containment checks.
- **SQLite State Store (`sumsync-state`):** Bundled SQLite with `WAL` + `synchronous = FULL`, `user_version` migrations with pre-migration online backup and downgrade guard, monotonic `fencing_token` job leases, `baseline_entries`, 9-state `transfer_journal`, and `run_audit_events`.
- **Local Sync Runner (`sumsync-runner`):** Two-layer single-host locking (`fs4` OS exclusive lock `flock`/`LockFileEx` acquired before SQLite `fencing_token` lease), fresh root probing and bounded two-pass hash comparison, grouped atomic `action_group_id` baseline commits, `PreCommitHook` source-stability + target precondition guards, `StreamHash` / `VerifyReadBack` / `SizeOnly` verification, collision-free `.sumsync-versions` backups + retention pruning, and structured `ExecutionEvent` streaming.
- **Headless CLI (`sumsync-cli` / `sumsync` binary):**
  - `sumsync job create` / `list` / `show` (requiring explicit `--confirm-mirror-destructive` or interactive confirmation for destructive `Mirror` jobs)
  - `sumsync plan <job> [--json]` (safe dry-run preview)
  - `sumsync sync <job> [--dry-run] [--non-interactive] [--force-delete-override] [--confirm-empty-root] [--json]` (rejecting `--force-delete-override` and `--confirm-empty-root` when combined with `--non-interactive`)
  - `sumsync audit <run-id> [--outcome <filter>] [--json]`
  - Graceful cancellation on `SIGINT`/`SIGTERM`
- **Release Pipeline:** GitHub Actions release workflow (`.github/workflows/release.yml`) building release `sumsync` archives for Linux (`x86_64`), Windows (`x86_64`), and macOS (`aarch64` & `x86_64`) with `SHA256SUMS` and `sumsync --version` smoke checks.

### Known Limitations

- Full startup crash-recovery reconciliation, `fencing_token` split-brain hardening, `sumsync conflicts` / `sumsync versions` CLI commands, and the `proptest` chaos (`I1–I8, I10–I12`) & Linux/Windows real-OS integration suites are scheduled for `v0.2` ([#10](https://github.com/SUM-Soft/sumsync/issues/10), [#11](https://github.com/SUM-Soft/sumsync/issues/11)).
- OneDrive Personal/Business (`sumsync-onedrive`), NAS/Cloud backends (`sumsync-remote`), and `sumsync daemon` mode are scheduled for `v0.3`–`v0.5`.

[Unreleased]: https://github.com/SUM-Soft/sumsync/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/SUM-Soft/sumsync/releases/tag/v0.1.0
