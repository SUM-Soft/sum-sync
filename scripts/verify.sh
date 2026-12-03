#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

echo "==> [1/5] cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "==> [2/5] cargo clippy --workspace --all-targets --locked -- -D warnings"
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "==> [3/5] RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

echo "==> [4/5] cargo test --workspace --locked"
cargo test --workspace --locked

echo "==> [5/5] bash .github/scripts/check-dag.sh"
bash .github/scripts/check-dag.sh

echo "All SumSync local verification checks passed."
