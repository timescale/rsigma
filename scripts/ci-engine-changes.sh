#!/bin/sh
# Decide which engine test jobs in .github/workflows/engines.yml a change needs.
#
# Usage: ci-engine-changes.sh <event-name> [<base> <head>]
#
# Prints one `<engine>=true|false` line per engine job, true when any file
# changed between <base> and <head> is one that engine's tests depend on. Only
# pull_request and push events are classified; every other event, and any diff
# that fails, sets every engine to true, so a mistake here runs the engine
# tests rather than skipping them.
set -eu

engines="fibratus lynxdb postgres test_backend"

all_true() {
  for engine in $engines; do
    echo "$engine=true"
  done
  exit 0
}

event="${1:?usage: ci-engine-changes.sh <event-name> [<base> <head>]}"

case "$event" in
  pull_request | push) ;;
  *) all_true ;;
esac

base="${2:?$event needs <base> and <head>}"
head="${3:?$event needs <base> and <head>}"

# --no-renames lists both sides of a rename, as GitHub's path filters do.
if ! files="$(git diff --no-renames --name-only "$base" "$head")"; then
  all_true
fi

# Files every engine depends on: the toolchain, the workspace manifests, the
# parser and IR, the shared conversion core and engine cases, and this check.
shared() {
  case "$1" in
    .github/actions/setup-rust/* | Cargo.toml | Cargo.lock | rust-toolchain.toml) return 0 ;;
    crates/rsigma-convert/Cargo.toml | crates/rsigma-parser/Cargo.toml | crates/rsigma-parser/src/*) return 0 ;;
    crates/rsigma-ir/Cargo.toml | crates/rsigma-ir/src/*) return 0 ;;
    crates/rsigma-convert/tests/engines/mod.rs | crates/rsigma-convert/tests/engines/cases/*) return 0 ;;
    .github/workflows/engines.yml | scripts/ci-engine-changes.sh) return 0 ;;
    crates/rsigma-convert/src/*.rs)
      # Only the files directly in src/: a shell `*` also matches a slash.
      case "${1#crates/rsigma-convert/src/}" in
        */*) return 1 ;;
      esac
      return 0
      ;;
  esac
  return 1
}

# Files only one engine depends on: its backend, its engine test and harness,
# and the eval code it checks results against.
own() {
  case "$1:$2" in
    fibratus:crates/rsigma-convert/src/backends/fibratus/* | \
      fibratus:crates/rsigma-eval/Cargo.toml | \
      fibratus:crates/rsigma-eval/src/pipeline/* | \
      fibratus:crates/rsigma-eval/pipelines/fibratus_windows.yml | \
      fibratus:crates/rsigma-convert/tests/engines/fibratus/* | \
      fibratus:crates/rsigma-convert/tests/engine_fibratus.rs) return 0 ;;
    lynxdb:crates/rsigma-convert/src/backends/lynxdb/* | \
      lynxdb:crates/rsigma-eval/Cargo.toml | \
      lynxdb:crates/rsigma-eval/src/* | \
      lynxdb:crates/rsigma-convert/tests/engines/corpus.rs | \
      lynxdb:crates/rsigma-convert/tests/engines/lynxdb/* | \
      lynxdb:crates/rsigma-convert/tests/engine_lynxdb.rs) return 0 ;;
    postgres:crates/rsigma-convert/src/backends/postgres/* | \
      postgres:crates/rsigma-convert/src/backends/regex_bounds.rs | \
      postgres:crates/rsigma-convert/src/backends/regex_bounds/* | \
      postgres:crates/rsigma-eval/Cargo.toml | \
      postgres:crates/rsigma-eval/src/* | \
      postgres:crates/rsigma-convert/tests/engines/corpus.rs | \
      postgres:crates/rsigma-convert/tests/engine_postgres.rs | \
      postgres:crates/rsigma-convert/tests/postgres_integration.rs) return 0 ;;
    test_backend:crates/rsigma-convert/src/backends/test.rs | \
      test_backend:crates/rsigma-convert/tests/engines/pysigma/* | \
      test_backend:crates/rsigma-convert/tests/engine_test_backend.rs) return 0 ;;
  esac
  return 1
}

for engine in $engines; do
  needed=false
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    if shared "$file" || own "$engine" "$file"; then
      echo "$engine needed by: $file" >&2
      needed=true
      break
    fi
  done <<EOF
$files
EOF
  echo "$engine=$needed"
done
