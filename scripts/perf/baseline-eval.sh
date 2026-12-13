#!/usr/bin/env bash
# Run the offline `engine eval` matrix and print a TSV summary.
#
# Usage:
#   scripts/perf/baseline-eval.sh [FIXTURES_DIR] [LANES...]
#
# FIXTURES_DIR defaults to target/perf-fixtures (see fetch-fixtures.sh).
# LANES defaults to "raw_windows structured_windows". The binary is expected
# at target/release/rsigma, built with --all-features.
#
#   REPEAT        NDJSON repetitions (default 10)
#   RUNS          measured passes per row (default 3)
#   RSIGMA        binary to measure
#   SAMPLES_FILE  optional TSV path for each measured pass
#   FILE_WORKERS  space-separated worker counts, e.g. "1 8", to add file
#                 controls alongside the one-worker stdin matrix
#   EVTX_FILE     override the Security smoke fixture for the `evtx` lane
#   EVTX_RULES    override the dotted-path rules for that lane
#
# Keep the shell entry point for existing callers. One Python process times
# child processes with a monotonic clock, including on short smoke runs.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${script_dir}/baseline_eval.py" "$@"
