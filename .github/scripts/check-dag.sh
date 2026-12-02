#!/usr/bin/env bash
set -euo pipefail

check_pure_crate() {
  local crate="$1"
  local src_dir="crates/${crate}/src"
  if [[ ! -d "${src_dir}" ]]; then
    echo "Skipping ${crate} (not yet present in workspace)"
    return 0
  fi

  echo "Checking dependency tree for ${crate}..."
  local tree
  tree="$(cargo tree -p "${crate}" --edges normal --locked)"
  echo "${tree}"

  if echo "${tree}" | grep -E '(^|[^A-Za-z0-9_-])(tokio|rusqlite|reqwest|russh|opendal|mio|hyper|async-std|smb2|smb)([^A-Za-z0-9_-]|$)'; then
    echo "::error::DAG violation: ${crate} must NOT depend on async/I/O/storage/network crates!"
    exit 1
  fi

  echo "Checking source files in ${src_dir} for forbidden std I/O APIs..."
  local violations=""
  while IFS= read -r -d '' file; do
    local matches
    matches="$(sed 's/^[[:space:]]*\/\/.*//' "${file}" | grep -nE '(^|[^A-Za-z0-9_])(std::(fs|net|process|os::unix::net)|File::(open|create))([^A-Za-z0-9_]|$)' || true)"
    if [[ -n "${matches}" ]]; then
      violations+="${file}:${matches}"$'\n'
    fi
  done < <(find "${src_dir}" -type f -name '*.rs' -print0)

  if [[ -n "${violations}" ]]; then
    echo "${violations}"
    echo "::error::Purity violation: ${crate} must NOT perform filesystem, network, or process I/O!"
    exit 1
  fi
}

check_pure_crate "sumsync-model"
check_pure_crate "sumsync-engine"

if [[ -f "crates/sumsync-engine/Cargo.toml" ]]; then
  echo "Checking direct dependencies of sumsync-engine..."
  direct_deps="$(cargo tree -p sumsync-engine --depth 1 --edges normal --locked | tail -n +2)"
  echo "${direct_deps}"
  if echo "${direct_deps}" | grep -vE '(^[[:space:]]*$|sumsync-model)'; then
    echo "::error::DAG violation: sumsync-engine may depend ONLY on sumsync-model!"
    exit 1
  fi
fi

echo "Strict DAG and zero-I/O purity checks passed."
