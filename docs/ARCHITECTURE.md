# SumSync Architecture & Safety Guarantees

This document describes the engineering architecture, crate boundaries, crash-recovery design, and mandatory verification invariants of **SumSync**.

---

## 1. Execution Pipeline

SumSync strictly separates scanning, pure diff planning, safety gating, and journaled execution:

```text
[0. Fence & Reconcile] -> [1. Scan Left & Right] -> [2. Pure 3-Way Planner] -> [3. Safety & Preview Gate] -> [4. Journaled Executor]
   (Crash Recovery)            (Async I/O)           (Zero I/O, Pure Rust)       (Circuit Breakers + UI)      (Atomic + Verified)
```

1. **Fence & Reconcile (`sumsync-state` + `sumsync-runner`):** Acquires a per-job lease with a monotonically increasing `fencing_token` and runs Startup Reconciliation for any interrupted prior run before scanning.
2. **Scan (`sumsync-storage` / remote backends):** Produces `EndpointSnapshot` values containing NFC-normalized `RelPath` entries and non-fatal `ScanIssue` records (e.g., `NormalizationCollision`, directory `PermissionDenied` subtree barriers).
3. **Pure 3-Way Planner (`sumsync-engine`):** Zero-I/O pure Rust function producing an ordered `DiffPlan` and a per-path `DecisionReason` audit trail.
4. **Safety & Preview Gate:** Evaluates case collisions, cross-OS filename validity, empty-root unmounted volume sentinels, delete-threshold circuit breakers, and unattended-delete policies before any mutation occurs.
5. **Journaled Executor (`sumsync-runner`):** Executes actions in strict 6-phase order (`PreReplaceDelete` → `CreateDir` → `Move` → `Copy` → `Delete` files → `Delete` dirs) with two-sided TOCTOU checks, streaming hash verification, collision-free versioning, and atomic per-action SQLite baseline commits.

---

## 2. Crate Workspace & Strict Dependency DAG

```text
sum-sync/
├── Cargo.toml                 # Workspace root (edition = "2024", MSRV >= 1.85)
├── crates/
│   ├── sumsync-model/         # Pure domain types, RelPath, policies, audit enums (ZERO I/O)
│   ├── sumsync-engine/        # Pure 3-way diff planner, rename/ancestor passes, safety guards (ZERO I/O)
│   ├── sumsync-storage/       # StorageEndpoint trait, MemoryEndpoint (chaos), LocalEndpoint
│   ├── sumsync-state/         # SQLite WAL (synchronous = FULL), migrations, fencing locks, baseline, journal
│   ├── sumsync-runner/        # Reconciliation, fenced concurrent executor, TOCTOU, verification, versioning
│   ├── sumsync-onedrive/      # Pure-Rust Microsoft Graph client (PKCE/Device Code, /delta, QuickXorHash)
│   └── sumsync-remote/        # Pure-Rust SMB2/3, SFTP (russh-sftp), S3 & WebDAV (OpenDAL)
└── apps/
    └── sumsync-cli/           # Headless CLI & systemd-ready daemon (`sumsync` binary)
```

### Dependency Rules
- `sumsync-model`: `serde`, `thiserror`, `unicode-normalization`, `globset` only (no async runtime, no `std::fs`).
- `sumsync-engine`: `sumsync-model` only (zero I/O, deterministic pure logic).
- `sumsync-storage`, `sumsync-state`, `sumsync-runner`, `sumsync-onedrive`, `sumsync-remote`: isolated I/O crates implementing `StorageEndpoint` and state persistence.

---

## 3. Core Safety Mechanisms

### 3.1 Normalized Relative Paths (`RelPath`)
- Always `/` separated, never empty, never leading/trailing `/`, never `.` or `..` or NUL bytes.
- Unicode normalized to **NFC** on construction; `LocalEndpoint` explicitly detects POSIX NFC/NFD sibling collisions (`ScanIssue::NormalizationCollision`) instead of silently overwriting entries.
- Full Unicode `case_folded()` key used for cross-OS case-collision detection and case-only rename handling.

### 3.2 Pure 3-Way Diff Planning
- Supports **`TwoWay`**, **`Mirror`** (with mandatory destructive-direction confirmation on job creation), and **`Update`** (strictly additive, never deletes).
- Handles `EntryKind` (`File` ↔ `Directory` ↔ `Symlink`) transitions via `PreReplaceDelete` before `CreateDir`/`Copy`.
- **Unreadable Subtree Barriers:** A `PermissionDenied` error on a directory blocks that directory and **all descendants** so unreadable folders never cause deletions on the opposite side.
- **Strict Hash Comparison (`CompareOutcome`):** Incompatible hash algorithms (e.g., `Blake3` vs. `QuickXor`) and `ContentHashAlways` never silently fall back to mtime comparison.
- **Ancestor / Descendant Resolution:** Deleting a directory on one side while creating or modifying a child inside it on the other side preserves the directory and protects the child.
- **Strict Move / Rename Detection:** Deterministic `file_id` primary matching; hash-only 1-to-1 unique fallback when `file_id` is unavailable; atomic directory moves are vetoed whenever any descendant was independently modified on the target side.

### 3.3 Crash Recovery & Split-Brain Protection
- SQLite runs in `WAL` mode with `PRAGMA synchronous = FULL`, `foreign_keys = ON`, transactional `user_version` migrations with pre-migration online backups, and downgrade guards.
- **Monotonic `fencing_token` Locks:** Every run increments a monotonic fencing token in `job_locks`. Stale processes whose lease expires are fenced before any SQLite commit or destructive endpoint operation (`LeaseLost`).
- **Write-Ahead Intent + Startup Reconciliation:** Every mutating operation records `op_id`, pre-states, and `expected_hash` in `transfer_journal` before commit, closing the filesystem-vs-SQLite dual-write crash window (Cases A/B/C) and supporting `resumable` remote chunked upload adoption.
- **Two-Sided TOCTOU & Content Verification:** Verifies source stability after reading EOF (before target commit/rename) and target stability prior to overwrite/delete, computing streaming hashes (`Blake3` or `QuickXor`) on the fly.
- **Collision-Free Versioning:** Overwritten or deleted victims are moved to `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` before destructive ops.

---

## 4. Mandatory Verification Invariants (`I1–I12`)

Every change to the core crates is verified via deterministic `MemoryEndpoint` chaos property tests (`proptest`) plus real Linux (`ext4`) and Windows (`NTFS`) integration suites:

| # | Invariant | Guarantee |
|---|---|---|
| **I1** | **Idempotency** | Immediately re-planning after a clean sync with zero unresolved conflicts produces **0 actions**. |
| **I2** | **No Silent Data Loss** | Any file modified on side `S` since baseline retains its exact bytes after sync (at `rel_path`, in a conflict-renamed file, or in `.sumsync-versions`). |
| **I3** | **Crash & Dual-Write Reconciliation Convergence** | Mid-op crashes and dual-write crashes (commit before SQLite ack) reconcile cleanly on restart to the exact state of an uninterrupted run with zero temp remnants. |
| **I4** | **Mid-Stream Network Drop & Resumable Handoff** | Dropping a stream after `n` bytes never corrupts target; `resumable` sessions adopt cleanly or restart safely if expired. |
| **I5** | **Rename Efficiency & Ambiguity Safety** | Stable `file_id` renames produce zero-byte `Move` ops; ambiguous duplicates and folders with modified target descendants never trigger unsafe renames. |
| **I6** | **Cross-OS Case Safety** | Syncing case-colliding names from `ext4` to case-insensitive targets emits `PlanIssue::CaseCollision` and refuses to overwrite. |
| **I7** | **FAT32 Granularity & Hash Strictness** | 2s mtime rounding never triggers re-sync loops; mismatched hash algorithms never silently report `Equal`. |
| **I8** | **Unmounted Root Circuit Breaker** | Empty root vs. non-empty baseline triggers `SafetyViolation::PossibleUnmountedRoot` with **0 deletes**. |
| **I9** | **QuickXorHash Conformance** | Pure-Rust `QuickXorHash` matches Microsoft's official reference test vectors across edge and streaming inputs. |
| **I10** | **Ancestor/Descendant & Unreadable-Dir Subtree Safety** | Directory delete vs. child create/modify, or `PermissionDenied` on a directory, never deletes protected descendants. |
| **I11** | **Type Conflict, Case-Only Rename & NFC Collision Safety** | `File` ↔ `Dir` replacements, case-only renames on case-insensitive targets, and POSIX NFC/NFD collisions never break ordering or lose data. |
| **I12** | **Source Mid-Read Mutation & Fenced Lock Exclusion** | Mid-read source edits abort target commit cleanly; concurrent job runs are blocked and stale fencing tokens abort before mutating state. |
