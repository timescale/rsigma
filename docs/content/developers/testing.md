---
description: "How RSigma is tested: unit, integration, golden, corpus, and docs audit tiers, which ones gate CI on every pull request, and how to run them locally."
---

# Testing

The workspace runs several test tiers. Most are gated in CI on every PR; coverage is advisory, and representative performance runs on PRs only when they carry the `performance` label, with a fuller weekly matrix.

The `CI` workflow runs on every pull request, whatever its base branch or changed paths, and on `merge_group` events, so it can serve as a required check for a merge queue. A workflow skipped by a path filter would leave its required checks pending and keep the PR out of the queue, so `CI` skips work inside the run instead. Its `Changes` job runs `scripts/ci-changes.sh`, and when a PR changes only documentation (`docs/`, `assets/`, `LICENSE`, `.gitignore`, and Markdown files outside a `tests/` directory), the docs workflow (`.github/workflows/docs.yml`), or the Dependabot config, the build and test jobs are skipped. The `cli-smoke` job still runs its [docs audit](#docs-audit) steps on those PRs. Merge queue entries always run every job. The `CI result` job reports one pass or fail for the whole run; require it rather than individual jobs, because a skipped matrix job reports one check instead of one per OS. Coverage is advisory and does not affect `CI result`. The `Security Audit` and `Workflow security (zizmor)` workflows keep their path filters but also run on PRs against any base branch, so a PR stacked on another PR's branch gets them too.

The other pull request workflows:

- `Python` (`.github/workflows/python.yml`) runs on every PR, with the same `Changes` job. One job per OS (Linux and macOS) builds the CLI and one abi3 wheel of the bindings with the dev profile, then tests the bindings and `pysigma-backend-rsigma` on the oldest and newest supported Python. The Linux job also lints both packages and runs upstream pySigma matching, the SigmaHQ corpus, and the bindings without the daemon feature.
- `Engines` (`.github/workflows/engines.yml`) runs converted queries in the engines they target, for PRs against `main`. Its `Changes` job runs `scripts/ci-engine-changes.sh`, which holds each engine's path list, and each engine job runs only when the PR touches what that engine depends on.
- `Python wheels` (`.github/workflows/python-wheels.yml`) runs when a PR changes a Cargo manifest, the lockfile, the toolchain, the bindings, or the CLI's Python packaging. It builds and smoke-tests every wheel on a runner of its own architecture, and installs each sdist outside the checkout. PRs build the wheels without LTO; `publish-python.yml` builds them with the release profiles, and a manual run of it builds and checks them without uploading.
- `Docs` (`.github/workflows/docs.yml`) builds the site and runs the sandbox blocks.

## At a glance

| Tier | Where it lives | How to run | Gated by |
|------|----------------|------------|----------|
| Unit | `src/` modules with `#[cfg(test)] mod tests` | `cargo test --workspace --all-features --locked`, or `cargo nextest run --workspace --all-features --locked` as CI does (see [Test runner](#test-runner)) | `test` job on Linux, macOS, Windows. |
| Integration (in-process) | `crates/{rsigma-parser,rsigma-eval,rsigma-convert,rsigma-runtime}/tests/*.rs` | Same. | Same. |
| End-to-end (binary + containers) | `crates/rsigma-cli/tests/cli_*.rs`, `crates/rsigma-runtime/tests/nats_e2e.rs`, `crates/rsigma-convert/tests/postgres_integration.rs` | Same; testcontainers-based tests skip when Docker is unavailable. | Same. |
| Snapshot/golden | insta snapshots mainly under `crates/rsigma-parser/tests/snapshots/`; convert/runtime/cli goldens under each crate's `tests/golden/` (or fixtures); dynamic-pipeline goldens in `tests/fixtures/dynamic-pipelines/golden/` | `cargo test` plus the `cli-smoke` job for the dynamic-pipelines goldens. | `test` and `cli-smoke` jobs. |
| SigmaHQ corpus and CLI smoke | `.github/workflows/ci.yml` -> `cli-smoke`; `scripts/mcp-smoke.py`, `scripts/output-format-smoke.sh` | `cargo build --all-features --locked -p rsigma`, then the two smoke scripts and `target/debug/rsigma rule validate …` against the pinned corpus SHA | `cli-smoke` job, on every PR. |
| Docs audit | `scripts/docs-audit/` | `python3 scripts/docs-audit/check_sources.py`; `cargo build --locked -p rsigma --all-features` then `python3 scripts/docs-audit/check_binary.py --bin target/debug/rsigma` | `cli-smoke` job, on every PR, docs-only ones included. |
| Coverage | `cargo-llvm-cov` (Linux) | CI: `cargo llvm-cov nextest --workspace --all-features --locked --no-report --profile ci`, the rstix interop suites through `cargo llvm-cov --no-report`, then `cargo llvm-cov report --lcov …`. Locally a one-shot form is fine; prefer `--locked`. | `coverage` job (advisory, not gating). |
| Representative performance | `.github/workflows/performance.yml`, `scripts/perf/` | `scripts/perf/fetch-fixtures.sh` then the offline and daemon harnesses | Coarse same-runner base/PR gate on PRs labeled `performance`; weekly full matrix plus native glibc/static musl scaling on dedicated eight-core amd64/arm64 runners. |

## Test runner

CI runs the suite with [cargo-nextest](https://nexte.st/), configured in `.config/nextest.toml`. `cargo test` runs one test binary at a time, and the workspace has close to two hundred of them; nextest runs tests from every binary in parallel, each in its own process. Plain `cargo test` still works locally and runs the same tests.

The `test` job runs three commands:

```bash
cargo nextest run --workspace --all-features --locked --profile ci
cargo test --workspace --all-features --locked --doc
cargo test --workspace --all-features --locked --test interop --test taxii_interop
```

nextest does not run doc tests, so they get their own `cargo test --doc`. The rstix `interop` and `taxii_interop` suites use their own `main` (`harness = false`): they run every case in one process and write the certification report at the end, which nextest's process-per-test model cannot drive. The nextest config's `default-filter` leaves them out, and `cargo test` runs them. That command keeps `--workspace` so features resolve as they do for the nextest build; `-p rstix` would recompile the shared dependencies with rstix's own feature set. On Linux, the job then checks the reports with `scripts/interop-report-gate.py` and `scripts/taxii-interop-report-gate.py`, which require every feature `--all-features` turns on, and uploads them as the `interop-report` and `taxii-interop-report` artifacts.

nextest flags a test that runs past 60 seconds and kills it after five minutes, so a hung daemon or container fails the job instead of holding the runner. The `ci` profile adds `fail-fast = false`, so every failure is reported.

## Unit tests

Located inside the crate modules they test. Conventional Rust:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_rule() {
        let rule = parse_sigma_yaml(MINIMAL_YAML).unwrap();
        assert_eq!(rule.rules.len(), 1);
    }
}
```

Bias toward unit tests for pure-functional logic (parsers, matchers, formatters). Bias toward integration tests for end-to-end shapes (CLI invocations, daemon HTTP round-trips, dynamic source resolution).

## Integration tests (in-process)

These tests link directly against the crate as a library and exercise multi-component flows without spawning the compiled binary.

| Crate | Files | What they cover |
|-------|-------|-----------------|
| `rsigma-parser` | `ast_snapshots.rs`, `parse_errors.rs` (+ `snapshots/` for `insta`) | Multi-document parsing, malformed YAML, directory parsing; insta-locked AST snapshots. |
| `rsigma-eval` | `integration.rs`, `correlation_edge.rs`, `error_paths.rs`, `pipeline_errors.rs`, `regression_eval.rs`, `state_snapshot.rs`, `hir_cache.rs`, `optimize_diff.rs`, `schema_classification_golden.rs`, `gcp_audit_pipeline.rs`, `ecs_linux_pipeline.rs`, `cim_events_pipeline.rs`, `ocsf_events_pipeline.rs`, `falcon_windows_pipeline.rs`, `udm_events_pipeline.rs`, `wire_shape_golden.rs`, `match_detail.rs` (+ shared `helpers/`) | Full rule-eval pipelines, correlation edge cases, snapshot replay, pipeline error semantics, HIR cache, matcher optimizer differentials, schema classification and wire-shape goldens, shipped pipeline regressions (`gcp_audit`, `cim_events`, `ocsf_events`, `falcon_windows`, `udm_events` path-only; `ecs_linux` builtin and file), match detail. |
| `rsigma-convert` | `golden_postgres.rs`, `golden_lynxdb.rs`, `golden_fibratus.rs`, `golden_lucene.rs` (+ `golden/` for committed expected outputs); live SQL via `postgres_integration.rs` in the E2E section | Backend query generation for every `--format` (`default`, `view`, `timescaledb`, `continuous_aggregate`, `sliding_window`, `minimal`, Fibratus/Lucene formats as applicable). |
| `rsigma-runtime` | `integration.rs`, `evtx_integration.rs`, `sources_integration.rs`, `ocsf_golden.rs`, `alert_pipeline_golden.rs`, `enrichment_lookup.rs`, `enrichment_integration.rs` (the `nats_*.rs` files live in the E2E section below) | Streaming runtime; EVTX file parsing against the committed `security.evtx` fixture; dynamic source resolution (HTTP, file, command, in-process mocks) with TTL, refresh, and template expansion; OCSF and alert-pipeline goldens; enrichment lookup and integration. |

Helpers (test rule fixtures, common test pipelines) live in `crates/<crate>/tests/helpers/mod.rs` or `crates/<crate>/tests/common/mod.rs`. Reuse them; do not duplicate.

Do not duplicate unit-level assertions in integration tests. Integration tests own the boundaries, the multi-component chains, and the error paths.

## End-to-end tests

E2E tests cross the binary boundary or stand up real external services through containers. They are the highest-confidence layer and the longest to run.

### CLI E2E (`crates/rsigma-cli/tests/cli_*.rs`)

The `cli_*.rs` files under [`crates/rsigma-cli/tests/`](https://github.com/timescale/rsigma/tree/main/crates/rsigma-cli/tests) are modules of one test target, `cli`, rooted at `tests/cli.rs`. The crate sets `autotests = false`, so the suite compiles and links once instead of once per file; a new file needs a `mod` line in `tests/cli.rs` and reaches the shared harness through `crate::common`. The tests invoke the freshly built `rsigma` binary via [`assert_cmd`](https://docs.rs/assert_cmd) and exercise stdin, stdout, stderr, exit codes, and (for the daemon tests) the HTTP, NATS, and OTLP wire surface.

Categories for orientation (not a contract on per-file counts):

- **Core CLI**: config, convert, eval, lint, validate, parse, fields, output format.
- **Daemon**: core daemon plus auth, TLS, tap, tail, schemas/schema routing, risk, alert pipeline, webhook, UDS, HTTP, NATS, OTLP, enrichment, fields observer, delivery, status, correlations, audit trail, sink format, incident bundle, logsource routing.
- **Detection quality/authoring**: scorecard, backtest, coverage, tune, hygiene, visibility, doc, draft, discover, classify, explain, disposition recipes.
- **Pipeline/sources**: pipeline diff, migrate-sources, sources deprecation, dump correlation state, logsource/schema routing.

List discovered tests with `cargo test -p rsigma --tests -- --list`. Prefer that over memorizing counts. To run one file's tests, filter on its module: `cargo test -p rsigma --test cli cli_daemon_nats::`.

The shared harness in `crates/rsigma-cli/tests/common/mod.rs` is the canonical reference for spawning a long-running daemon under test: it drains stdout in a background thread to prevent pipe stalls, forwards stderr lines via `mpsc`, probes the actual TCP socket with `TcpStream::connect_timeout` before returning a handle, and wraps the `Child` in a `ChildGuard` RAII type that kills it on drop. Readiness and state changes use `poll_until` to check the observable condition (HTTP status, metric counter) every 50 ms for up to 5 seconds. Do not replace these checks with `std::thread::sleep`, which is unreliable on loaded CI hosts. Use the shared harness for every new daemon-level test.

### Container E2E (NATS and Postgres via testcontainers)

Four files spin up real services in Docker containers via [`testcontainers`](https://docs.rs/testcontainers). Together they cover 29 tests, all guarded by a `can_run_linux_containers()` probe that shells out to `docker info` and checks that the daemon reports a Linux OS type. If Docker is missing or only provides Windows containers, the tests print "Skipping" and return successfully.

| File | Tests | Container | What it covers |
|------|------:|-----------|----------------|
| `crates/rsigma-runtime/tests/nats_e2e.rs` | 6 | NATS JetStream | Replay-from-offset, replay-from-timestamp, JetStream-based DLQ, consumer groups (the highest-rigor NATS surface). |
| `crates/rsigma-runtime/tests/nats_integration.rs` | 7 | NATS JetStream | Connection auth (token, NKey, JWT), TLS round-trips, ack semantics, source and sink fan-out. |
| `crates/rsigma-cli/tests/cli_daemon_nats.rs` | 8 | NATS JetStream | The full `rsigma engine daemon --input nats ...` shape: spawn the binary, point it at the container, assert against published detection matches. |
| `crates/rsigma-convert/tests/postgres_integration.rs` | 8 | PostgreSQL | Convert real Sigma rules to SQL with `convert_collection`, execute the generated queries against a live PostgreSQL container, assert match counts against the Okta cross-tenant impersonation chain from [the detection-layer-on-postgres companion project](https://github.com/mostafa/detection-layer-on-postgres). This is the only place where the documented PostgreSQL backend output formats (`default`, `view`, `timescaledb`, `continuous_aggregate`, `sliding_window`) are run as SQL against a real database; the golden tests only compare them as text. |

The `skip_without_docker!()` macro pattern is identical in all four:

```rust
macro_rules! skip_without_docker {
    () => {
        if !can_run_linux_containers() {
            eprintln!("Skipping: Docker with Linux container support is not available");
            return;
        }
    };
}
```

Use the same `skip_without_docker!()` pattern for any new test that requires an external service via testcontainers. CI runs these on the Linux matrix entry; macOS and Windows entries skip them.

### What "e2e" means here

- **Goal**: cross every internal boundary the binary has, so a regression in the dispatch, IO, metric, or exit-code surface fails CI rather than escaping to a user.
- **Scope**: the compiled binary; the HTTP API; NATS JetStream wiring (via testcontainers, 21 tests across three files); the OTLP HTTP and gRPC handlers; and the PostgreSQL backend's generated SQL (via testcontainers, 8 tests).
- **Out of scope (today)**: LynxDB, Splunk, Elastic, and KQL backends only have golden-text coverage, not live-query e2e. Kubernetes deployment has no e2e coverage in this repo.

## Golden tests

The dynamic-pipelines suite under `tests/fixtures/dynamic-pipelines/` is the canonical golden-file harness:

```text
tests/fixtures/dynamic-pipelines/
├── pipelines/                  # inputs (one *.yml per scenario)
├── source-files/               # per-scenario `--source-file` YAML (top-level sources:)
├── sources/                    # mock source bodies (HTTP, file, command output)
└── golden/                     # expected `rsigma pipeline resolve --pretty` output
```

The CI loop in the `cli-smoke` job iterates `pipelines/*.yml`, runs `rsigma pipeline resolve --pipeline … --source-file … --pretty`, and diffs against `golden/${name}.json`. To run the same check locally:

```bash
cargo build --all-features --locked -p rsigma
for pipeline in tests/fixtures/dynamic-pipelines/pipelines/*.yml; do
  name=$(basename "$pipeline" .yml)
  golden="tests/fixtures/dynamic-pipelines/golden/${name}.json"
  source_file="tests/fixtures/dynamic-pipelines/source-files/${name}.yml"
  diff -u "$golden" <(./target/debug/rsigma pipeline resolve --pipeline "$pipeline" --source-file "$source_file" --pretty) \
    || echo "FAIL: $name"
done
```

To regenerate a golden after an intentional behavior change:

```bash
./target/debug/rsigma pipeline resolve \
    --pipeline tests/fixtures/dynamic-pipelines/pipelines/<name>.yml \
    --source-file tests/fixtures/dynamic-pipelines/source-files/<name>.yml \
    --pretty \
    > tests/fixtures/dynamic-pipelines/golden/<name>.json
```

Then `git diff` the resulting golden file; if the diff matches your intent, commit it along with the code change. Otherwise revert and investigate.

## SigmaHQ corpus regression

CI clones [`SigmaHQ/sigma`](https://github.com/SigmaHQ/sigma) at the pinned SHA `994da16651194500b607a3007186c29779e1f961` (`SIGMA_CORPUS_SHA` in `.github/workflows/ci.yml`) and runs four checks (job `cli-smoke`):

```bash
# 1. Every rule must parse and compile.
./target/debug/rsigma rule validate /tmp/sigma/rules/ --verbose

# 2. `rule fmt` must format a copy of the corpus without skipping any file,
#    reach a fixed point, and leave every rule valid.
./target/debug/rsigma rule fmt --write --quiet /tmp/sigma-fmt
./target/debug/rsigma rule fmt --check /tmp/sigma-fmt
./target/debug/rsigma rule validate /tmp/sigma-fmt --verbose

# 3. The dynamic-pipelines fixtures must still resolve cleanly against
#    the live corpus, validating that the field-mapping and include
#    expansion stay compatible with rules in the wild.
./target/debug/rsigma rule validate /tmp/sigma/rules/ \
    --pipeline tests/fixtures/dynamic-pipelines/pipelines/field_mapping.yml \
    --pipeline tests/fixtures/dynamic-pipelines/pipelines/allowlist.yml \
    --pipeline tests/fixtures/dynamic-pipelines/pipelines/multi_format.yml \
    --pipeline tests/fixtures/dynamic-pipelines/pipelines/extract_languages.yml \
    --pipeline tests/fixtures/dynamic-pipelines/pipelines/include_expansion.yml \
    --source tests/fixtures/dynamic-pipelines/source-files/ \
    --resolve-sources --verbose

# 4. The dynamic-pipelines goldens must match (the diff loop shown above).
```

The same job first drives the binary through `scripts/mcp-smoke.py` (MCP over stdio and HTTP) and `scripts/output-format-smoke.sh` (`--output-format` across CLI commands). It uses a debug build: the corpus checks finish in well under a minute, and a release build with the workspace's thin LTO and single codegen unit took about six minutes to compile.

A regression in any of those steps fails the PR. Locally:

```bash
cargo build --all-features --locked -p rsigma
mkdir -p /tmp/sigma && cd /tmp/sigma
git init -q
git remote add origin https://github.com/SigmaHQ/sigma.git
git fetch --depth 1 origin 994da16651194500b607a3007186c29779e1f961
git checkout -q FETCH_HEAD
cd - >/dev/null
./target/debug/rsigma rule validate /tmp/sigma/rules/ --verbose
```

The Performance workflow also uses this pinned corpus for representative throughput and candidate-rate checks. Keep both corpus consumers pinned to the same SHA.

## Docs audit

Two standard-library Python scripts keep the docs in step with the code. The `cli-smoke` job in `.github/workflows/ci.yml` runs both on every PR, including PRs that touch no code and PRs that touch no docs, because most drift starts as a code change. `check_binary.py` drives the job's all-features debug build.

- `scripts/docs-audit/check_sources.py` reads only the source tree. It compares the hand-maintained catalogues with the code they describe: fuzz harnesses and the scheduled set, lint and metrics counts in `docs/_data/vars.yml`, metric names, daemon HTTP routes, CLI features, the config keys project files may not set, environment variables, native backends, and the navigation. It also rejects em and en dashes outside lines that describe the windash dash set.
- `scripts/docs-audit/check_binary.py --bin <path>` drives an all-features binary. Every flag in `--help` must appear on its `docs/content/cli/` page, and every flag in a page's tables must exist. `docs/rsigma.schema.json` must equal `rsigma config schema`, and every schema key must be documented directly or through its flag. Every MCP tool and resource must appear in the MCP guide, the `mcp serve` page, and the `rsigma-mcp` README. The `backend targets` and `backend formats` samples must match the output line for line. Self-contained YAML examples (rules with a `title`, pipelines, and config files) must pass `rule validate`, a pipeline load, or `config validate`. Blocks with `...` or `<placeholder>` elisions are skipped.

When a check fails, fix the docs, or fix the code if the docs describe the intended behavior.

## Coverage

The `coverage` job runs `cargo llvm-cov nextest --workspace --all-features --locked --no-report --profile ci` and `cargo llvm-cov --no-report --workspace --all-features --locked --test interop --test taxii_interop`, then `cargo llvm-cov report --lcov --output-path lcov.info`, on Linux and uploads `lcov.info`. It is advisory, not gating; there are no per-crate thresholds enforced today. Drops of more than a couple of percentage points warrant a comment on the PR.

Locally a simpler one-shot form is fine:

```bash
cargo llvm-cov --workspace --all-features --locked --lcov --output-path lcov.info
```

Prefer `--locked` so the resolve matches CI.

## Performance regressions

Criterion benchmarks live under `crates/<crate>/benches/`. Run them manually:

```bash
cargo bench -p rsigma-eval -- eval
cargo bench -p rsigma-parser -- parse
cargo bench -p rsigma-runtime -- runtime_throughput
cargo bench -p rsigma --bench output_escape
```

`output_escape` includes the CLI's std-only output escapers and audit write limiter by source path, because the `rsigma` crate has no library target. {{ added "0.29.0" }}

STIX parsing has two suites: `cargo bench -p rstix --bench email_decoding` times RFC 2047 decoding of real-world headers and of 64 KiB and 1 MiB headers that open encoded-words without closing them, and the parse of feed bundles mixing indicators and `email-message` objects, and `cargo bench -p rsigma-runtime --features stix-source --bench stix_source` times building a `format: stix` source value from feeds of 10,000 and 100,000 indicators. {{ added "0.29.0" }}

One bench target is not a Criterion suite: `correlation_memory` installs a counting global allocator and reports peak/settled heap for correlation window-state stress scenarios (high-cardinality group keys, long-lived chatty sessions), which Criterion cannot measure. It prints an aligned table and finishes in about half a minute:

```bash
cargo bench -p rsigma-eval --bench correlation_memory
```

Criterion microbenchmarks are not gated in CI. The numbers in [Benchmarks](../benchmarks.md) come from a manual run on the development workstation; if a PR makes a hot-path change, attach a before/after Criterion summary in the PR description.

The Criterion suites use synthetic, mostly exact-match-indexable rules, so they measure hot paths, not representative corpus throughput. For a representative before/after, materialize the pinned SigmaHQ workload with `scripts/perf/fetch-fixtures.sh` and run `scripts/perf/baseline-eval.sh` (offline eval matrix, single core, net of rule load) and `scripts/perf/daemon-matrix.sh` (daemon HTTP end to end across lanes and flag variants, wrapping `scripts/perf/baseline-daemon.sh`). Both take an `RSIGMA` override, so a pre-change build can be measured through the same harness for an honest before-and-after. The daemon matrix includes `--include-event` variants, including the match-heavy lane where event cloning matters most, and a handcrafted event-count/value-count/value-sum/temporal-ordered correlation lane because the pinned SigmaHQ tree contains no correlation rules.

`scripts/perf/stdin-daemon.sh` measures the daemon's stdin batch mode without fixtures. It generates a deterministic event file and two single-rule lanes under `target/perf-stdin/` (`all-match`, where every event produces one output line, and `no-match`), runs `engine daemon` to end of input `RUNS` times per lane, and prints wall, user, and system time, peak memory, and events per second from `/usr/bin/time`, plus the median per lane. `EVENTS` sets the lane size, `SINK=file` writes through a file sink instead of stdout, `DAEMON_FLAGS` passes extra daemon flags, and `RSIGMA` selects the binary.

On a PR labeled `performance`, the Performance workflow builds the PR and its base revision on the same GitHub-hosted runner, runs the load-corrected median-of-three offline matrix and the stdin daemon lanes (200,000 events, median of three) through the checked-in harnesses, verifies match and output-line counts, and rejects only a head/base EPS ratio below 0.5. The floor is intentionally coarse: it catches order-of-magnitude regressions, and shared-runner noise is too high for finer gating. Add the label to PRs that change the evaluator hot path, daemon intake, or the performance harness; the gate starts when the label is added and reruns on each push while it stays. A weekly/manual job runs five samples of the full offline matrix, reports a deterministic bootstrap 95% confidence interval, runs the daemon matrix, and retains the raw artifacts for 90 days.

Weekly/manual runs also build native glibc and static musl image binaries on dedicated eight-core amd64 and arm64 runners. `scripts/perf/inflight-compare.sh` alternates five samples each at detection depths 4 and 5, then rejects a depth-5 throughput ratio below 0.98 or a backpressure-rate increase above 0.008. This gate covers the allocator and architecture behavior that the native PR comparison cannot observe.

The production candidate index is measured directly, rather than inferred from the witness-audit simulation:

```bash
RSIGMA_DIFF_RULES="$PWD/target/perf-fixtures/sigma/rules" \
RSIGMA_DIFF_EVENTS="$PWD/target/perf-fixtures/events" \
    cargo test -p rsigma-eval --all-features \
      corpus_candidate_rate -- --ignored --nocapture
```

That ignored corpus test reports each lane's p95 candidate count/rate and fails at 10% of loaded rules. See the [SigmaHQ corpus baseline](../benchmarks.md#sigmahq-corpus-baseline-representative) for the recorded matrix.

## Tips

- **Run only the failing test first.** `cargo test -p rsigma-runtime nats_e2e::test_replay_from_offset -- --nocapture` is much faster than `--workspace`.
- **Run feature-gated tests once with the feature off.** A `#[cfg(feature = "nats")] fn test_x()` is silently skipped if you forget; CI catches that. Locally, `cargo test --no-default-features -p rsigma-runtime` is a useful smoke test.
- **In-process NATS and OTLP** servers are spawned by the integration tests in `crates/rsigma-runtime/tests/nats_integration.rs` and `crates/rsigma-cli/tests/cli_daemon_otlp.rs`; they do not need external infrastructure.
- **Container-backed NATS e2e** in `crates/rsigma-runtime/tests/nats_e2e.rs` needs Docker. On a Mac, `colima start` or Docker Desktop is the easiest local setup.
- **CLI tests use `assert_cmd`.** They invoke the compiled `rsigma` binary, so the first run is slow because it triggers a full build. Subsequent runs reuse the cache.

See also: [Fuzzing](fuzzing.md), [Benchmarks](../benchmarks.md), [Contributing](../contributing.md).
