# Contributing to rsigma

Thank you for considering a contribution to rsigma! This document covers the basics of setting up a development environment, running tests, and submitting changes.

## Getting Started

### Prerequisites

- Rust toolchain (MSRV: 1.97.1). Install via [rustup](https://rustup.rs/); opening the repository installs the pinned toolchain from `rust-toolchain.toml`.
- Docker (optional, required for integration tests that use testcontainers).
- Node.js 20+ (optional, only for building the documentation site under `docs/`; not needed for the Rust workspace).

### Building

```bash
cargo build --workspace
```

### Running Tests

```bash
# Unit and integration tests
cargo test --workspace

# Clippy lints (must pass with zero warnings)
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Formatting check
cargo fmt --all -- --check

# Dependency audit
cargo deny check
```

## Development Workflow

### Rust toolchain updates

The compiler used for development, CI, release artifacts, and the minimum supported Rust version move together. Keep `Cargo.toml`, `rust-toolchain.toml`, the Dockerfile builder tag, the README badge, and this prerequisite on the same exact `X.Y.Z` version. Update the Docker digest for that exact image tag, run `scripts/check-toolchain-version.sh` and every pre-push gate, and ship the compatibility change in its own pull request.

### Branching

- Feature branches: `feat/<name>`
- Fix branches: `fix/<name>`
- Target `main` for all PRs.

### Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/) style:

- `feat(parser): add support for temporal_ordered correlation`
- `fix(convert): prevent SQL injection in identifier interpolation`
- `test: add snapshot tests for parser AST`
- `ci: add cargo-deny job to audit workflow`

### Pull Requests

- Keep PRs focused on a single concern.
- Reference any related issue numbers.
- Ensure CI is green before requesting review.
- New public API surface should include rustdoc with examples.
- New features should include tests. Prefer integration tests for cross-crate behavior and unit tests for isolated logic.

## Code Quality

- `cargo fmt` and `cargo clippy` must pass with zero warnings.
- `cargo deny check` must pass (licenses, advisories, bans, sources).
- Do not add `unsafe` code without justification and a safety comment.
- Avoid `.unwrap()` in library crates. Use `?` or return descriptive errors. `.unwrap()` is acceptable in tests.

## Testing

- **Unit tests** live in `#[cfg(test)]` modules alongside the code they test.
- **Integration tests** go under `crates/<crate>/tests/`.
- **Snapshot tests** use [insta](https://insta.rs/). Run `cargo insta review` after updating snapshots.
- **Fuzz targets** live in `fuzz/fuzz_targets/`. Add a fuzz target for any new untrusted input surface.
- **Benchmarks** use Criterion and live in `benches/`.

### Backend engine tests

Conversion backends are tested by running their queries in the real engines. Each case in `crates/rsigma-convert/tests/engines/cases/` is a Sigma rule with sample events and the indexes of the events it must match:

```yaml
description: What the case checks.
rule: { ... }            # a Sigma rule
events: [ ... ]          # one map per event
matches: [0, 2]          # indexes of the events the rule must match
pipeline: |              # optional: processing pipeline YAML applied before the engine's own pipelines
  ...
unsupported: [lynxdb]    # optional: engines whose backend must reject the rule
unrepresentable:         # optional: engine label to why the case cannot exist there
  lynxdb: LynxDB reads a JSON array field as null, so an array value cannot be stored
known_failures:          # optional: engine label to a confirmed defect
  postgres-jsonb:
    type: match-mismatch
    reason: why the result is wrong
    actual: [1]
```

Instead of `events:`, a case can give `events_json:`, a block string with one JSON object per line. Engines receive each line as written, with the index field added without reparsing its numbers, and eval parses it with `rsigma_eval::event::parse_json`. YAML rounds number literals before any engine sees them, so a case about how numbers are read, such as `9.007199254740993e15` or `-0.0`, uses `events_json:`. The two keys are mutually exclusive.

An engine listed under `unrepresentable` skips the case, because its events or rule cannot exist in that engine's data model: LynxDB cannot store an array value, a PostgreSQL column cannot hold a present `null` apart from a missing field, and pySigma has no array selectors. This is not a mismatch entry, so it records no outcome and needs only the reason. An engine cannot be both `unrepresentable` and `unsupported` or a known failure for one case. In column mode the PostgreSQL run creates a `bigint`, `double precision`, `boolean`, or `text` column for a field whose values share that type, and a `jsonb` column for arrays, objects, and mixed types, which it declares in the backend's `array_fields` option.

The engine labels are `eval`, `postgres-jsonb`, `postgres-columns`, `lynxdb`, `fibratus`, `fibratus-nomacros`, and `test-pysigma`. Known failures use `type: match-mismatch` with the exact matched indexes, `type: engine-error` with a required error substring, `type: output-difference` with the exact rsigma and reference queries, or `type: reference-error` with the exact rsigma queries and a required substring of the error from a reference that rejects the rule. A failure that changes outcome or starts passing fails the test, so a fix must update or remove its entry. Prefer cases that probe edge behavior (missing fields, escapes, grouping, case) over happy paths. pySigma rejects the `apply_modifiers` pipeline key and always applies modifiers first, so the `test-pysigma` run sends a case's pipeline without it.

The `eval` run is part of `cargo test`. The engine runs are `#[ignore]`d and need extra tooling:

```bash
# Docker: PostgreSQL 18 (both modes), LynxDB built from its release, pySigma's test backend
cargo test -p rsigma-convert --test engine_postgres -- --ignored
cargo test -p rsigma-convert --test engine_lynxdb -- --ignored
cargo test -p rsigma-convert --test engine_test_backend -- --ignored

# Windows with Go: the Fibratus filter engine
cargo test -p rsigma-convert --test engine_fibratus -- --ignored
```

The PostgreSQL and LynxDB runs also check SigmaHQ rules whose conditions need grouping. For each rule that uses only plain string matches they build events from the rule's own values, take the expected matches from `engine eval`, and require the engine to agree (PostgreSQL in both modes). LynxDB only takes rules whose values avoid characters it renders or matches wrongly. Point them at a SigmaHQ checkout to run them. Without one they are skipped locally and fail in CI:

```bash
RSIGMA_SIGMA_CORPUS=/path/to/sigma cargo test -p rsigma-convert --test engine_postgres -- --ignored
RSIGMA_SIGMA_CORPUS=/path/to/sigma cargo test -p rsigma-convert --test engine_lynxdb -- --ignored
```
In CI each engine has its own job in `.github/workflows/engines.yml`, which runs only when its backend, its harness, the shared cases, or the conversion core changes. `scripts/ci-engine-changes.sh` holds each job's path list.

### Python bindings

`crates/rsigma-py` builds the `rsigma` Python package with [maturin](https://www.maturin.rs/). It is a Python extension module, so a Rust test binary that links it needs a Python interpreter to link against; its tests are written in Python instead. The CI steps that link Rust test binaries for the whole workspace (`cargo nextest`, `cargo test --doc`, the interop run, and coverage) pass `--exclude rsigma-py`, and locally `cargo test --workspace --exclude rsigma-py` does the same. `.github/workflows/python.yml` builds and tests the bindings and the pySigma backend.

Build and test them with [uv](https://docs.astral.sh/uv/), which installs the dev tools pinned in `crates/rsigma-py/uv.lock`. `UV_NO_SYNC=1` keeps `uv run` from rebuilding over what `maturin develop` installed:

```bash
cd crates/rsigma-py
export UV_NO_SYNC=1
uv sync --no-install-project
uv run maturin develop --uv
cargo build -p rsigma
RSIGMA_BIN=../../target/debug/rsigma uv run pytest tests
```

Tests marked `cli` compare the bindings with the binary named by `RSIGMA_BIN` and skip without it (under `CI=true` they fail instead). Run `pytest -m "not cli"` to skip them on purpose. Build with `uv run maturin develop --uv --no-default-features` to test without the `daemon` feature; the daemon tests then skip. `uv run ruff check python`, `uv run ruff format --check python`, `uv run mypy --strict python/rsigma`, and `uv run python -m mypy.stubtest rsigma._rsigma` check the Python layer and the stubs.

### pySigma backend

`python/pysigma-backend-rsigma` is the pure-Python `pysigma-backend-rsigma` package, built with uv's `uv_build` backend. `uv sync` sets up its environment with the package in editable mode and the dev tools pinned in its `uv.lock`:

```bash
cd python/pysigma-backend-rsigma
uv sync
```

The tests use three pytest markers. `cli` tests run the binary named by `RSIGMA_BIN` (build it with `cargo build -p rsigma`), and skip without it locally and fail without it under `CI=true`. `engine` tests need the `rsigma` bindings, which `uv sync --extra engine` builds from `crates/rsigma-py` into the same environment. `corpus` tests convert a SigmaHQ checkout named by `SIGMA_CORPUS` and are slow.

```bash
RSIGMA_BIN=../../target/debug/rsigma uv run pytest -m "not corpus"
uv run pytest -m "not corpus and not engine and not cli"
SIGMA_CORPUS=/path/to/sigma RSIGMA_BIN=../../target/debug/rsigma uv run pytest -m corpus
```

With the bindings installed, `uv run python ../../scripts/pysigma/run_upstream_matching.py` runs pySigma's own matching tests against `RSigmaMatcher` from a temporary clone, with the deselections in `tests/conformance/upstream_deselect.txt`. Differences between `SigmaMatcher` and `RSigmaMatcher` in the conformance suite must be listed in `tests/conformance/expectations.yaml`. `uv run ruff check .`, `uv run ruff format --check .`, and `uv run mypy --strict sigma` lint the package. `.github/workflows/python.yml` runs the tests with the binary, with the bindings, and with neither.

## Documentation

Two surfaces must stay in sync with what each release ships:

1. **Crate READMEs** (`README.md` at the workspace root, plus `crates/<crate>/README.md`) for any public API or behavior change. The root README documents runtime/security features (Docker hardening, signature verification, supported features).
2. **The docmd site under `docs/`:** the primary user-facing documentation surface, published at `https://rsigma.io/`. The whole docmd project (config, `package.json`, local plugin, assets, and Markdown under `docs/content/`) lives in `docs/`. A PR that adds or changes:
   - A user-facing capability → add or update the relevant `docs/content/guide/<topic>.md` page and an entry in `docs/docmd.config.js` navigation (under the appropriate User Guide sub-category)
   - A CLI subcommand or flag → update the matching `docs/content/cli/<group>/<command>.md` page (e.g. `docs/content/cli/engine/daemon.md`)
   - A daemon config key → update `docs/content/cli/engine/daemon.md` and any cross-referenced guide page
   - A public library API surface → update the matching `docs/content/library/<crate>.md` page
   - A Prometheus metric, HTTP endpoint, environment variable, lint rule, feature flag, or backend → update the corresponding `docs/content/reference/<topic>.md` page

The site publishes from `main`, so docs for a change that is not in a release yet must say so. Tag the page of a new command or feature on the line below its H1, a new section on the line below its heading, and a new flag, key, or table row at the end of its description, with `{{ added "unreleased" }}`. Docs that only describe already-released behavior need no tag. The release PR replaces every `{{ added "unreleased" }}` with `{{ added "X.Y.Z" }}` for the version being cut, except on lines marked with a `<!-- keep-unreleased -->` comment. The docs plugin renders the tag as a link to that version's release notes and fails the build on a version that is not in `CHANGELOG.md`. Keep section headings free of tags so their anchors stay stable.

Every page under `docs/content/` starts with YAML frontmatter holding a `description:` of at most 160 characters. It becomes the page's meta description, the text search engines show under the result, the summary in link previews, and the page's entry in `llms.txt`, so write it for someone deciding whether to click: say what the page covers and name the command or feature, and do not repeat another page's description. The docs plugin fails the build when a page has none or it is too long.

The site's [browser sandbox](https://rsigma.io/getting-started/try-in-browser/) gives every shell code block whose first program is in the sandbox (such as `rsigma`, `curl`, or `jq`) a Run button, so examples must work as written in the page's workspace. The workspaces are defined in `docs/sandbox/scenarios/`: `base` holds the shared files (rules, events, pipelines, configs) and each other directory adds files and per-machine setup scripts (`setup.soc.sh`, `setup.endpoint.sh`). A page picks its workspace with `sandbox: <name>` in its frontmatter (`daemon`, `streaming`, `taxii`, `scratch`, and so on), or `sandbox: off` to remove its Run buttons. On a fence, after the language:

- `{sandbox="reason"}` disables the block's Run button and shows the reason, for examples that need what the sandbox lacks, such as internet access or PostgreSQL.
- `{sandbox-machine="endpoint"}` runs the block on the second machine.
- `{sandbox-exit=N}` declares that the block exits with `N` on purpose, such as a lint example that reports findings.

After `npm run docs:build`, `cd docs/sandbox && node test/blocks.mjs ../site` runs every runnable block in a VM and reports the ones that fail; pass page paths to run only the pages whose paths contain them, or add `--exact` to run only the pages with exactly those paths (such as `/` or `cli/`). It needs Node 26 or later and the guest programs, which `docs/sandbox/build-assets.sh` builds into `docs/sandbox/.bin/` (Docker required). In CI, a pull request runs the blocks of the pages it changes. Every block runs on pushes to `main`, on manual runs of the Docs workflow, and on pull requests that change the sandbox, the docs plugin, `docs/_data/`, the docmd config or packages, the Docs workflow, or the rsigma build.

From `docs/`, run `npm install` once, then `npm run docs:build` and `npm run docs:validate` before pushing docs changes; `.github/workflows/docs.yml` enforces both on every PR. The `cli-smoke` job in `.github/workflows/ci.yml` also checks the docs catalogues, CLI pages, config schema, MCP tool list, backend samples, and YAML examples against the code on every PR; see [Testing: Docs audit](https://rsigma.io/developers/testing/#docs-audit) for running the two scripts locally.

Each PR adds its `CHANGELOG.md` entry at the top of `## [Unreleased]`, so the section lists the newest change first, as the released sections do. A `CHANGELOG.md` entry under `## [X.Y.Z] - YYYY-MM-DD` is part of the release commit (the same content gets copied to the GitHub Release body). For features with public-API impact, the release notes mention the affected README and `docs/` pages so reviewers can sanity-check the doc sync.

## Releases

A release publishes the crates to crates.io (`publish.yml`), the `rsigma` and `rsigma-cli` wheels to PyPI (`publish-python.yml`), and `pysigma-backend-rsigma` to PyPI (`publish-pysigma-backend.yml`), which waits until `rsigma==X.Y.Z` and `rsigma-cli==X.Y.Z` can be installed so its extras always resolve. `rsigma-py` is not published to crates.io, and takes the workspace version like every other crate. All three run on a published GitHub release; a manual run of either PyPI workflow builds without uploading.

- The release PR sets `version` and both extra pins (`engine = ["rsigma==X.Y.Z"]` and `cli = ["rsigma-cli==X.Y.Z"]`) in `python/pysigma-backend-rsigma/pyproject.toml` to the new workspace version, then runs `uv lock` in that directory. A test fails when the pins drift from the root `Cargo.toml`, and `uv sync --locked` fails in CI until the lockfile follows.
- The PyPI uploads run `uv publish` with trusted publishing, after `astral-sh/attest-action` generates the attestations, so there is no upload token. Before the first release, a maintainer registers a pending trusted publisher on PyPI for each package: `rsigma` (workflow `publish-python.yml`, environment `pypi-rsigma`), `rsigma-cli` (workflow `publish-python.yml`, environment `pypi-rsigma-cli`), and `pysigma-backend-rsigma` (workflow `publish-pysigma-backend.yml`, environment `pypi-pysigma-backend-rsigma`). PyPI rejects two pending publishers with the same workflow and environment, so each package has its own environment.

## Architecture

rsigma is a Cargo workspace with the following crates:

| Crate | Purpose |
| ----- | ------- |
| `rsigma-parser` | YAML parsing, AST, linting, auto-fix |
| `rsigma-eval` | Rule compilation, matching engine, correlation |
| `rsigma-convert` | Backend conversion (PostgreSQL, LynxDB, Fibratus) |
| `rsigma-runtime` | Streaming I/O, daemon engine, input adapters |
| `rsigma-mcp` | Model Context Protocol server exposing rsigma to AI agents |
| `rsigma-cli` | CLI binary (validate, lint, convert, daemon) and the `rsigma` library for embedding the daemon |
| `rsigma-py` | Python bindings, published to PyPI as `rsigma` |
| `rsigma-lsp` | Language Server Protocol implementation |
| `rstix` | STIX 2.1 library: typed objects, bundle parse/stream, semantic validation (TAXII client planned) |

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](https://github.com/timescale/rsigma/blob/main/LICENSE).
