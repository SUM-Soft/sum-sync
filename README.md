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

## Installation

> **Pre-release (`v0.1.0`):** The current `v0.1` pre-release delivers the Local ↔ Local CLI (`TwoWay`, `Mirror`, `Update`), dry-run `plan`, `sync`, and `audit`. Full crash-recovery reconciliation hardening and `proptest` chaos / real-OS integration suites ship in `v0.2` ([#10](https://github.com/SUM-Soft/sum-sync/issues/10), [#11](https://github.com/SUM-Soft/sum-sync/issues/11)).

### Pre-built Binaries (GitHub Releases)

Download the archive for your platform along with `SHA256SUMS` from [GitHub Releases](https://github.com/SUM-Soft/sum-sync/releases):

- **Linux (`x86_64`):** `sumsync-v0.1.0-x86_64-unknown-linux-gnu.tar.gz`
- **Windows (`x86_64`):** `sumsync-v0.1.0-x86_64-pc-windows-msvc.zip`
- **macOS (Apple Silicon):** `sumsync-v0.1.0-aarch64-apple-darwin.tar.gz`
- **macOS (Intel):** `sumsync-v0.1.0-x86_64-apple-darwin.tar.gz`

Verify the checksum, extract, and confirm the binary runs:

```bash
# Linux
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf sumsync-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
./sumsync-v0.1.0-x86_64-unknown-linux-gnu/sumsync --version

# macOS (replace <target> with aarch64-apple-darwin or x86_64-apple-darwin)
grep "sumsync-v0.1.0-<target>.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar -xzf sumsync-v0.1.0-<target>.tar.gz
./sumsync-v0.1.0-<target>/sumsync --version
```

```powershell
# Windows (PowerShell)
Get-FileHash .\sumsync-v0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Expand-Archive .\sumsync-v0.1.0-x86_64-pc-windows-msvc.zip -DestinationPath .
.\sumsync-v0.1.0-x86_64-pc-windows-msvc\sumsync.exe --version
```

### Build from Source

Requires Rust **1.85+** (`edition = "2024"`):

```bash
cargo install --path apps/sumsync-cli --locked
sumsync --version
```

## CLI Quickstart (`v0.1` Local ↔ Local)

```bash
# 1. Create a two-way local sync job with 30-day version snapshots
sumsync job create "Home-Backup" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/backup/Docs \
  --exclude "**/node_modules/**" \
  --exclude "**/.git/**" \
  --versioning trash:30d

# (On Windows, pass e.g. --left local:///C:/Users/you/Docs --right local:///D:/Backup/Docs)

# 2. Preview the deterministic diff plan (dry-run; no files modified)
sumsync plan "Home-Backup"
sumsync plan "Home-Backup" --json

# 3. Execute the sync (or pass --dry-run to preview)
sumsync sync "Home-Backup"

# 4. Inspect configured jobs and the persisted run audit trail
sumsync job list
sumsync job show "Home-Backup"
sumsync audit <run-id>
sumsync audit <run-id> --json
```

**Safety defaults:**
- Creating a destructive `--mode mirror` job requires interactive confirmation or `--confirm-mirror-destructive` in scripts.
- Unattended runs (`--non-interactive`) never delete files unless the job was created with `--allow-unattended-deletes`, and strictly forbid `--force-delete-override` and `--confirm-empty-root`.
- State is persisted in your OS user data directory by default; override with `--state-db <PATH>` or `SUMSYNC_STATE_DB`.

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Building & Testing

Requires Rust **1.85+** (`edition = "2024"`):

```bash
# Full CI-parity verification (Linux / macOS / Git Bash)
bash scripts/verify.sh

# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Commits follow [Conventional Commits](https://www.conventionalcommits.org/), and strict dependency DAG boundaries plus all safety invariants are enforced as CI gates.

## License

Dual-licensed under either:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
