# SumSync

[![CI](https://github.com/SUM-Soft/sum-sync/actions/workflows/ci.yml/badge.svg)](https://github.com/SUM-Soft/sum-sync/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**A 100% native Rust file synchronization and versioned backup engine by [SUMsoft Solutions](https://sumsoftsolutions.com/).**

> **Core Principle: Zero silent data loss.**  
> All sync planning is pure, deterministic, previewable, auditable, and protected by safety guardrails before any I/O occurs.

---

## Why SumSync?

- **100% Pure Rust Core:** No Go FFI, no external OpenSSL / `libssh2` / `libsmbclient` runtime dependencies. Built on `rustls`, pure-Rust protocol clients, and bundled SQLite (`WAL` + `synchronous = FULL`).
- **Pure Functional 3-Way Planner:** `sumsync-model` and `sumsync-engine` perform **zero I/O** (`no tokio`, `no std::fs`), making diff planning deterministic, previewable (`sumsync plan --json`), and exhaustively testable.
- **Built for Safety & Crash Recovery:**
  - Kernel-enforced OS exclusive file locks + monotonic `fencing_token` job leases preventing split-brain runs
  - Two-phase intent journal + Startup Reconciliation closing the filesystem-vs-SQLite dual-write crash window
  - Two-sided TOCTOU checks (source stability mid-read + target stability pre-overwrite/delete)
  - Collision-free version snapshots before destructive operations (`.sumsync-versions/<timestamp>_<run_id>/<op_id>/<path>`)
  - Empty-root unmounted NAS/USB circuit breaker, delete-threshold circuit breaker, case-collision & Unicode NFC collision guards
- **Linux First-Class & Cross-OS Correct:** Headless CLI and `systemd`-ready daemon sharing 100% of the core engine across Linux, Windows, and macOS.

## Architecture Overview

```text
[0. Lock, Fence & Reconcile] -> [1. Scan Left & Right] -> [2. Pure 3-Way Planner] -> [3. Safety & Preview Gate] -> [4. Journaled Executor]
   (OS Lock + Recovery)            (Async I/O)           (Zero I/O, Pure Rust)       (Circuit Breakers + UI)      (Atomic + Verified)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for a concise overview of the workspace dependency DAG, crash-recovery protocol, and mandatory verification invariants (**I1–I12**), and [docs/SPEC.md](docs/SPEC.md) (plus the modular crate specs in `docs/specs/`) for the full technical specification.

## Roadmap

Track public progress on the [SumSync Roadmap](https://github.com/users/SUM-Soft/projects/1):

- **`v0.1`:** Local ↔ Local CLI (`TwoWay`, `Mirror`, `Update`), pure 3-way planner, SQLite WAL state, dry-run `plan`, `sync`, and `audit`
- **`v0.2`:** Full crash recovery reconciliation, `fencing_token` hardening, `VerifyPolicy`, collision-free versioning, property-based chaos invariants (**I1–I8, I10–I12**), and Linux/Windows OS integration tests
- **`v0.3`:** OneDrive Personal (`sumsync-onedrive`, pure-Rust `QuickXorHash` + **I9**, PKCE & Device Code auth, transactional `/delta`, resumable 320 KiB chunked uploads)
- **`v0.4`:** OneDrive for Business & SharePoint Document Libraries (BYO Entra ID Client/Tenant ID, admin consent diagnostics)
- **`v0.5`:** Pure-Rust NAS & cloud backends (`SMB2/3`, `SFTP`, `S3`, `WebDAV`)

## Building & Testing

Requires Rust **1.85+** (`edition = "2024"`):

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Commits follow [Conventional Commits](https://www.conventionalcommits.org/), and strict dependency DAG boundaries plus all safety invariants are enforced as CI gates.

## License

Dual-licensed under either:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
