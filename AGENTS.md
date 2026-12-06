# SumSync — Agent & Contributor SDD Operating Manual

This repository (`sumsync`) follows **Spec-Driven Development (SDD)** for the MIT/Apache-2.0 SumSync core (`v0.1`–`v0.5`).

## 1. Required Context Before Writing Code

1. Read [docs/SPEC.md](docs/SPEC.md) (specification index, strict DAG, global invariants **I1–I12**, and roadmap) and **only the relevant subsystem spec(s)** under `docs/specs/` (e.g., [docs/specs/storage.md](docs/specs/storage.md) for `sumsync-storage`) for the exact contracts, decision tables, and error types covering your task.
2. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the target GitHub issue (`gh issue view <N>`) for milestone scope and acceptance criteria.
3. Work **one crate/milestone at a time** in strict dependency order ([docs/SPEC.md](docs/SPEC.md) §12.2).
4. **Codebase Search:** Use the `air-context` MCP server (`code_search`) when exploring the codebase, locating existing implementations, APIs, dependencies, tests, or project conventions before falling back to manual file/grep searches. `air-context` searches the currently checked-out workspace state (including local feature-branch commits, uncommitted edits, and untracked files overlaid on the indexed `master` base), though it does not search other branches that are not checked out.

## 2. Spec-First Change Rule (No Silent Drift)

- Treat [docs/SPEC.md](docs/SPEC.md) and `docs/specs/*.md` as the source of truth.
- Never silently diverge from the spec to work around an edge case or compiler issue.
- If implementation uncovers a real spec ambiguity or necessary contract change, update the relevant spec file(s) in `docs/specs/` and/or [docs/SPEC.md](docs/SPEC.md) (and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) if high-level architecture changes) **in the same PR/commit** and document the rationale clearly.

## 3. Non-Negotiable Guardrails

- **Strict Dependency DAG (enforced by CI):**
  - `sumsync-model` depends ONLY on `globset`, `icu_casemap`, `serde`, `thiserror`, and `unicode-normalization` (zero I/O, no `tokio`, no `std::fs`).
  - `sumsync-engine` depends ONLY on `sumsync-model` (zero I/O, deterministic pure Rust).
  - `sumsync-storage`, `sumsync-onedrive`, and `sumsync-remote` MUST NOT depend on `sumsync-state`.
- **Safety Invariants (`I1–I12`):** Never weaken, skip, or relax any property-based invariant test or OS soundness test to make failing code pass — fix the implementation instead.
- **MSRV & Warnings:** Preserve Rust **1.85** (`edition = "2024"`) and keep `cargo clippy` (workspace pedantic lints) and `cargo doc` at zero warnings (`-D warnings`).
- **Secret Hygiene:** Wrap tokens, passwords, and upload session URLs in `secrecy::SecretString`. Never log secrets or persist them in plaintext configs/job tables.
- **Conventional Commits v1.0.0:** Format all commit messages as `<type>(<optional-scope>): <short imperative summary>` (e.g., `feat(engine): ...`, `fix(model): ...`, `test(storage): ...`, `docs(spec): ...`).

## 4. Branch, PR & Verification Workflow

- For feature milestones and multi-file code changes, work on a feature branch (e.g., `feat/step-2-engine`) and open a PR referencing the issue (`Closes #<N>`) so all 5 required CI checks (`Format, Clippy, Docs & Strict DAG`, `Test (ubuntu-latest)`, `Test (windows-latest)`, `Test (macos-latest)`, `MSRV (Rust 1.85.0)`) pass before merging into `master`.
- Run full local CI-parity verification before committing or pushing:
  - **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File scripts/verify.ps1` (or `pwsh -File scripts/verify.ps1`)
  - **Linux / macOS / Git Bash:** `bash scripts/verify.sh`
- Every PR must complete the checklist in [.github/pull_request_template.md](.github/pull_request_template.md).
