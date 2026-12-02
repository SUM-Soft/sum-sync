# Contributing to SumSync

Thank you for your interest in contributing to **SumSync**! Because SumSync is a file synchronization and backup engine where bugs can destroy user data, we enforce strict architectural boundaries and safety invariants on every change.

## Architectural Rules

### 1. Strict Crate Dependency DAG
- `sumsync-model` MUST remain pure and zero-I/O: only `serde`, `thiserror`, `unicode-normalization`, and `globset` (no `tokio`, no `std::fs`, no network, no SQLite).
- `sumsync-engine` MUST depend **only** on `sumsync-model` (zero I/O, deterministic pure functions only).
- Storage implementations (`sumsync-storage`, `sumsync-onedrive`, `sumsync-remote`) and state persistence (`sumsync-state`) stay strictly decoupled from planning logic.

### 2. Safety Invariants Are Non-Negotiable
- Never weaken or disable any property-based invariant test (**I1–I12** in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)) to make failing code pass — fix the engine, state layer, or runner instead.
- All new diff rules or edge cases must include deterministic unit tests in `sumsync-engine` and chaos simulation tests using `MemoryEndpoint`.

### 3. Security & Secret Hygiene
- Never log OAuth tokens, refresh tokens, upload session URLs, or SMB/SFTP credentials.
- Wrap secrets in `secrecy::SecretString` and keep credentials out of job tables and plaintext config files.

## Verification Checklist

Before submitting a pull request, all checks must pass cleanly with zero warnings:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

By contributing to SumSync, you agree that your contributions will be dual-licensed under the MIT License and the Apache License, Version 2.0, matching the repository licensing.
