# Changelog

All notable changes to RSigma are documented in this file. Each entry corresponds to a [GitHub Release](https://github.com/timescale/rsigma/releases).

## [Unreleased]

### `rule lint` merges `action: global` before checks (#930)

`rsigma rule lint` checked each YAML document on its own, so a rule that took `logsource` or detection selections from an `action: global` document failed lint while `rule validate` accepted the file. Lint and `rule lint --schema` now apply the same collection merge as the parser before those checks. `action: reset` and `action: repeat` follow the same rules as validate. Finding line spans resolve inside the document that produced the finding; when a field is inherited, the span follows each previous emit and that emit's active global for `action: repeat` before the current emit's global, not an unrelated earlier sibling, and a nested path must match the leaf key (including simple quoted keys). After that chain misses, the prefer document retries leniently so findings about a missing leaf (for example `missing_condition`) keep a span for inline suppression. When the YAML splitter and stream deserializer disagree on document count, spans fall back to the whole file. Soft collection-action errors carry the stream index so they get a line location. Inherited `filter_has_level` findings that point at a global template no longer advertise a `Remove` fix that would always fail apply. Inherited findings that share one concrete span still dedupe once; independent overrides and findings without a span stay separate. `--fix` prefers the document that owns the finding's span and, when the span is missing, applies only in a single-document file (no reverse search across documents). `Remove` fixes that target an `action: global` / `reset` template fail without searching other documents. Soft collection-action errors and merge failures stay on the lint pass and are not duplicated by `--schema`.

### The EVTX layout and rule drafting examples run in the docs sandbox (#927)

The sandbox now has the `nested-rules/` and `mixed-rules/` rulesets and the `incident.evtx` and `normal.evtx` logs that the EVTX layout and rule drafting examples read. Their **Run** buttons used to fail with a missing file.

### Evaluate directories and multiple files with `engine eval` (#926)

Run `rsigma engine eval -r rules/ -e @logs/ -e @events.ndjson` to process paths in argument order. Eval walks each directory recursively, sorts files by relative path, and selects the input format and defaults per file. Detection-only runs reuse the compiled engine across compatible files. Correlations finalize separately for each file, so windows never span files.

Eval checks all input paths before creating or truncating `--output`. It rejects destinations inside any input directory and aliases of input files, including symlinks and hard links.

### Breaking: EVTX records use flat fields by default (#925)

`engine eval`, `rule backtest`, `rule draft`, and `rule tune` now read `EventID` and `TargetUserName` at the top level of `.evtx` records. **Add `--evtx-shape nested` to restore the previous layout** for rules, filters, and pipelines that use `Event.System.*` or `Event.EventData.*`. For mixed rules, use `--evtx-shape both`. `engine eval` also accepts `eval.evtx_shape` in config. Flat and combined records use `TimeCreated` ahead of generic correlation timestamps unless explicitly overridden.

In `rsigma-runtime`, `EvtxFileReader::open` now defaults to `EvtxShape::Flat`. Use `EvtxFileReader::open_with_shape(path, EvtxShape::Nested)` to preserve the previous record layout.

### Parallel file evaluation in `engine eval` and `rule backtest` (#924)

Both commands evaluate regular NDJSON and EVTX files in bounded batches. Detection and EVTX decoding run in parallel while correlation and output follow input order. `engine eval` still processes stdin one event at a time, including redirected files. The CLI-only `--detect-threads` flag sets the worker count, followed by `RAYON_NUM_THREADS` and then Rayon's default.

With the `parallel` feature, `rsigma_eval::init_detection_pool` configures the same pool as `rsigma_runtime::init_detection_pool`. `SchemaRouter::process_batch_with_outcomes` returns each event's routing outcome alongside its result. `RulesetEngines::process_batch_counted` updates `route_counts()` for routed units. Existing `process_batch` calls are unchanged.

### CI runs fewer, shorter jobs on every pull request (#923)

A code PR ran about 42 CI jobs, 9 of them on macOS, where the organization's 5 concurrent macOS runners kept them queued for up to two hours. A dependency PR ran 92. The pull request workflows now build each thing once per job and drop to 2 macOS jobs per code PR.

- `CI`: 17 jobs become 10. The `Docs audit` workflow moves into the `cli-smoke` job, which runs on every PR and checks the docs against its all-features build. The rstix lean-feature checks and the `rsigma-py` clippy runs move into `check`. rustfmt, clippy, and rustdoc share one `lint` job, and the Linux `test` leg gates and uploads the STIX and TAXII self-certification reports instead of two jobs that rebuilt rstix.
- `Python`: the bindings and `pysigma-backend-rsigma` workflows, 21 jobs, become one workflow with one test job per OS. Each job builds the CLI and one abi3 wheel with the dev profile, instead of `maturin develop` with the release profile for each Python version, and runs every suite on Python 3.11 and 3.14.
- `Python wheels`: 32 jobs become 17. Each wheel is smoke-tested in its build job on a runner of its own architecture, so the aarch64 Linux wheels build natively. PRs build the wheels without LTO, and each sdist smoke builds its own package without LTO. Release builds keep the release profiles.
- `Engines`: the four engine workflows become one, whose `Changes` job runs `scripts/ci-engine-changes.sh` to start only the engine jobs a change needs.
- `Docs`: a sandbox block that starts a daemon passes once the daemon reports its event source started, instead of waiting out the 10-second timeout, and the sandbox rsigma build keeps its dependencies in the Actions cache.
- Caches: each build flavor shares one Rust cache across jobs instead of one per job, so the entries fit the repository's 10 GB quota. The Rust, uv, npm, and Go caches are saved from `main` only.

## [0.31.0] - 2026-12-12

**TL;DR**
RSigma v0.31.0 is the "try it live" release: the docs site runs RSigma in the reader's browser on two Linux machines with a NATS server, so every runnable example works without installing anything. It also lets the daemon start without flags by listening on loopback, makes `engine eval` refuse a run in which no rule parsed, and brings the ECS, CIM, and Falcon field maps in line with what those agents write.
* Browser sandbox: a **Try it live** button in the docs header opens a terminal on two Linux machines compiled to WebAssembly by [unkernel](https://github.com/pithings/unkernel), by Pooya Parsa and the unkernel contributors, joined by a private virtual switch whose design follows [unLAB](https://github.com/gregbell/unlab), by Greg Bell. They run an RSigma build with every feature, plus bash, jq, curl, and NATS Server. Runnable shell examples gain a **Run** button, each page opens a workspace with its rules, events, pipelines, or a running daemon, sessions save and resume in the browser, and nothing typed in the sandbox leaves the tab (#905). The first start downloads about 20 MiB instead of 39 MiB, because the machines read their programs over HTTP ranges as they run them, and the machines get compressed swap in memory (#920).
* Docs: the homepage opens with an interactive diagram of the engine that replays four real runs (#914), a new Sigma Engine Comparison page compares RSigma with twelve other engines that evaluate Sigma rules (#892), `pysigma-backend-rsigma` installs with `sigma plugin install rsigma` (#890), and the Dynamic Sources reference and the Enrichers guide are rewritten (#889).
* CLI: `engine eval` exits 2 when every rule fails to parse instead of evaluating the events against nothing, as do `rule fields`, `rule doc`, `rule tune`, and `rule backtest` when they load one rules path, and `--strict-rules` (config `eval.strict_rules`) refuses any parse error (#913). `rule reverse` turns an AND of two terms on the same field into an `|all` list or a separate selection instead of a duplicate key (#902), and writes a single converted rule into an existing `-o` directory and always reports failed queries (#901).
* Daemon: it keeps running when whatever reads its stderr goes away, instead of panicking and leaving later reloads stuck (#900).
* Pipelines: `ecs_windows` maps registry, network, hash, Security, and PowerShell fields to where Winlogbeat and Elastic Agent write them, and any other field without a dot falls through to `winlog.event_data.<field>`. `cim_events` maps the process GUID, directory, integrity level, original file name, and host fields of `process_creation` rules, and `falcon_windows` maps `User` to `UserName` there (#894).
* Dependencies: `evtx` 0.16, `jsonschema` 0.64, `rmcp` 3.12.1, `rustls` 0.23.48, `tokio-postgres` 0.7.19, and pySigma 2.4.0 in the engine test image (#921).
* Breaking: `--api-addr` (config `daemon.api.addr`) defaults to `127.0.0.1:9090` instead of `0.0.0.0:9090`, so a daemon that accepts connections from other hosts or through a container's published port needs the address given explicitly (#903). `engine eval -r` and the single-path `rule` commands exit 2 instead of 0 when every rule fails to parse (#913). Under `ecs_windows`, a field without a mapping becomes `winlog.event_data.<field>` instead of keeping its bare name (#894). The library APIs are unchanged. See the migration notes in the entries below.

### Dependency updates, `evtx` 0.16, `jsonschema` 0.64, and pySigma 2.4.0 (#921)

Rolls up the Dependabot PRs #906, #907, #909, #911, #912, #916, #917, and #918 plus the updates past the 7-day cooldown, with `Cargo.lock`, `fuzz/Cargo.lock`, `ci/wasm-smoke/Cargo.lock`, `editors/vscode/package-lock.json`, `docs/package-lock.json`, and `docs/home-diagram/package-lock.json` regenerated against current `main`. Every changed version was released on or before 2026-12-05. Rust: `evtx` 0.16.1 for EVTX input, which drops `syn` 1, `thiserror` 1, `bitflags` 1, `num-derive` 0.3, `winstructs`, and `fraction` from the dependency tree, `jsonschema` 0.64.1, `rmcp` 3.12.1, `tokio-postgres` 0.7.19, `rustls` 0.23.48, and `rcgen` 0.14.11 (#918), `http` 1.6.0 (#911), `comrak` 1.3.0 (#906, #909), `jiff` 1.1.0, `ureq` 3.6.0, and `cc` 1.13.0. CI: `taiki-e/install-action` v2.90.14 and `actions/setup-node` v7.2.0, pinned by commit SHA (#912). Docs: `vite` 8.4.1 for the homepage diagram (#917) and `lucide-static` 1.88.0, with the rendered pages unchanged. VS Code: the transitive `@azure/msal-*` packages. The pySigma engine image moves from pySigma 2.2.0 to 2.4.0 instead of the 2.3.0 that #916 asked for, on the current `python:3.13-slim` digest (#907). Not taken because they are inside the cooldown: `hyper` 1.13.1, `rustls` 0.23.49, `rmcp` 3.13, `jiff` 1.1.1, `cc` 1.14, `comrak` 1.4, `jsonschema` 0.65, `aws-lc-rs` 1.20, `tokio` 1.54.2, `indexmap` 2.15, `tikv-jemallocator` 0.8, and `serde` 1.0.230; `serde` 1.0.229 has been yanked, which `cargo audit` reports as a warning and which does not affect `--locked` builds. Held back: `fancy-regex` 0.21 (#910), because `jsonschema` 0.64 still uses 0.20 and RSigma uses it only to check the syntax of patterns the `regex` crate rejects, so 0.21 would only add a second copy. The `python:3.15-slim` base image (#727) also stays, because the first `google-re2` release with Python 3.15 wheels came out on 2026-12-08. Also held back: `testcontainers` 0.28, which `testcontainers-modules` 0.15 does not accept, `windows-sys` 0.101 and `itertools` 0.15, which would only add a second copy, and `tikv-jemallocator` 0.7.0 (#425), still excluded after the measured musl daemon throughput regression.

### The browser sandbox downloads half as much on its first start (#920)

The sandbox now reads its programs (RSigma, bash, jq, curl, and NATS Server) from one erofs image that the machines fetch over HTTP ranges as they run them, instead of downloading every program in full before booting. A first **Start** on the docs site downloads about 20 MiB instead of about 39 MiB, and on a slow connection a machine is ready in less than half the time. Commands run as fast as before; the first command that uses a part of a program not run yet fetches that part once. The browser's HTTP cache keeps what was fetched, so a later **Start** downloads nothing. The sandbox also moves to unkernel 0.3.0-261208-e33fa0c, and its machines get compressed swap in memory (zram), so a command that needs more memory than a machine has is less likely to fail. A session saved before this update does not resume; the next **Start** boots fresh machines.

### Docs pull requests test only the sandbox examples they change (#919)

The Docs workflow ran every runnable block of the site in the sandbox, about 18 minutes, on every pull request. A pull request now runs only the blocks of the pages it changes, and none when it changes no pages. Every block still runs on pushes to `main`, on manual runs, and on pull requests that change something every page depends on: the sandbox, the docs plugin, `docs/_data/`, the docmd config or packages, the Docs workflow, or the rsigma build. `test/blocks.mjs` gains `--exact`, which matches whole page paths instead of any page whose path contains the filter.

### An interactive engine diagram on the docs homepage (#914)

The docs homepage opens with an animated diagram of the detection engine. Events flow from the inputs (OTLP, HTTP, NATS, syslog, EVTX, and stdin) through format detection, rule evaluation, correlation windows, and alerting to the sinks, while rules, pipelines, and dynamic intel feed in from above. Selecting any box opens a card over the diagram, on the side away from that box, that shows what it does, a working config or command, and links to its docs. Four scenarios replay real runs: a single rule match, a brute-force correlation that fills its window and fires, a hot reload of a rule and a watchlist, and benign events that match nothing. Playback runs at 0.5×, 1×, or 2×. The diagram follows the light and dark theme, starts paused when the reader prefers reduced motion, and pauses with Space. It is built with React Flow and loads only on the homepage. On phones the header no longer scrolls sideways, because the focus mode button is hidden below 400px.

### Docs workflow changes no longer run the build and test jobs (#915)

A PR that changed the docs or docs audit workflow, or the Dependabot config, counted as a code change, so it ran the Rust, Python, and pySigma backend build and test jobs. Those files now count as documentation, like the docs themselves. The Docs and Docs audit workflows still run on such a PR and test the change.

### `engine eval` refuses a load in which every rule fails to parse (#913)

`engine eval -r <path>` skipped rules that failed to parse, as it should, but it also went on when none were left: it printed `Loaded 0 rules`, evaluated the events against nothing, and exited 0, so a CI step or script that runs one rule through eval could not tell a broken rule from one that does not match. It now exits 2 with `no rules loaded: every rule failed to parse`, the same refusal the daemon has applied since 0.26.0. A path with no rules and no parse errors still loads. The same check applies to every named ruleset in `eval --ruleset`, and to `rule fields`, `rule doc`, `rule tune`, and `rule backtest` when they load one rules path. New `--strict-rules` (config `eval.strict_rules`) makes eval exit 2 on any parse error instead of skipping the rule, matching the daemon flag of the same name.

### Run RSigma in the browser from the docs (#905)

The docs site can now run RSigma in the reader's browser tab. A **Try it live** button in the page header opens a terminal window, and runnable shell examples gain a **Run** button next to **Copy**. The sandbox boots Linux compiled to WebAssembly by [unkernel](https://github.com/pithings/unkernel), by Pooya Parsa and the unkernel contributors, with a static RSigma build that has every feature, plus bash, jq, curl, and NATS Server. Two machines, `soc` and `endpoint`, share a private virtual switch whose design follows [unLAB](https://github.com/gregbell/unlab), by Greg Bell, so the streaming pages run against a real NATS server with TLS. Cutting a machine's link from the window shows how the daemon behaves when its source goes away, and `loggen` feeds a daemon a workspace's events at a chosen rate over HTTP or NATS. Leaving the tab or pressing **Stop** saves the machines in the browser's storage, and the next **Start** resumes them with their files and background services; **Reset** boots fresh machines and deletes the saved session. Each page names a workspace in its `sandbox:` frontmatter: the shared rules, events, and pipelines, a running daemon with incidents and dispositions, NATS streaming, a TAXII store, or an empty directory. Nothing typed in the sandbox leaves the browser, and its machines have no internet access. The new Try in the Browser page explains the window, the Privacy page covers the downloads it caches, and CONTRIBUTING describes the scenario frontmatter and the `{sandbox}`, `{sandbox-machine}`, and `{sandbox-exit}` fence attributes.

Making every example runnable found examples that failed as written, which are now fixed. NATS subjects ending in `>` are quoted so the shell does not read them as a redirect. The condition example uses `not 1 of filter_*`. The migrate-sources example passes one pipeline file per `-p`. The OCSF incident example adds the `ocsf_assignee_group` that class 2005 requires. The capture example reads `spool_dir` from `--config`, since a project `rsigma.yaml` cannot set it. The quick start shows that `backend convert` prints bare SQL unless `--output-format json` is given. It also explains how to reach the daemon from another machine: bind a non-loopback address, and without authentication list the host names clients use with `--api-allowed-host`. The `backend build` and `ruleset list` table examples pass `--output-format table`, since both print JSON by default. The silence and maintenance window examples compute an `ends_at` two hours ahead with `jq`, because a fixed date expires. Output samples now match what the commands print: `rule fields` columns, `engine explain` escaping, `backend formats` spacing, abridged JSONB SQL in `backend convert` and `hunt run`, the `origin` field of `GET /api/v1/sources`, `tenant_id` in `GET /api/v1/dispositions`, key order in the list endpoints, and the `rule validate` summary lines. The prose now says which commands print pretty JSON on a terminal (the `rule backtest`, `coverage`, `scorecard`, and `visibility` reports, `engine eval` with or without `--pretty`, OCSF findings, and `config schema`), that `--pretty` does not change `rule parse` and `rule stdin` output through a pipe, that `--output-format` has no `ocsf` value, that malformed NDJSON lines are skipped without a message, and that `engine classify` writes an unrecognized event's schema as `null` in JSON. Rule paths, rule IDs, and incident IDs now match a shared example workspace.

### The daemon API listens on loopback by default (#903)

**Breaking:** the default `--api-addr` (config `daemon.api.addr`) is now `127.0.0.1:9090` instead of `0.0.0.0:9090`. Every build refuses a plaintext or unauthenticated listener on a non-loopback address, so `rsigma engine daemon -r rules/` with no address, TLS, or opt-in flags exited 3, and so did most daemon examples in the docs. It now starts and serves its API on loopback. To accept connections from other hosts or through a container's published port, pass the address explicitly, for example `--api-addr 0.0.0.0:9090`, together with TLS or `--allow-plaintext` and authentication or `--allow-unauthenticated`. The deployment guides already do. Fixes #899.

### `rule reverse` converts an AND of two terms on the same field (#902)

`rule reverse` merged every field term of an `AND` into one selection, so two terms on the same field with the same modifiers, such as `CommandLine:*vssadmin* AND CommandLine:*shadows*` or `EventID:1 AND EventID:2`, repeated a YAML key and the query failed with `duplicate entry with key`. String matches on one field with the same operator and case sensitivity now become an `|all` value list (`CommandLine|contains|all: [vssadmin, shadows]`). Any other term that would repeat a key, such as a second number, range, or regex on the field, moves to its own selection joined with `and`. Terms whose keys differ, such as `Image|endswith` and `Image|contains`, still share one selection. Fixes #898.

### `rule reverse -o <dir>` writes one rule, and reports failed queries (#901)

`rule reverse` wrote one `<name>.yml` per rule into an existing `-o` directory only when more than one rule converted. With one rule, from a single query or because the other queries failed, it tried to write a bundle to the directory path and exited 3 with `Is a directory`. That error also exited before the failed queries were reported. An existing directory now receives one file per converted rule (`rule_1.yml` for an inline query), failed queries are always reported, and the run exits 2 when a query failed to convert. Fixes #897.

### The daemon keeps running when its stderr reader exits (#900)

When whatever read the daemon's stderr went away, such as `head` in `rsigma engine daemon ... 2>&1 | head -3` or a log shipper that restarts, the next log line panicked. The log subscriber reported the failed write with `eprintln!` to the same closed pipe, which panics. During startup the daemon exited with code 101. After startup the panic killed the reload task, so later reloads answered `reload_already_pending` and never applied, and shutdown aborted with code 134. Log lines that cannot be written are now dropped, for the daemon and for the other commands, and a fatal daemon error that cannot be printed no longer turns into a panic. Fixes #896.

### De-flaked the silence body limit E2E test (#895)

`oversized_silences_are_refused_before_compiling` posted a 250 KB silence to check the 64 KiB request limit. The daemon answers 413 as soon as the body passes the limit and closes the connection, so on a slow runner the client was still writing the rest of the body and the POST failed with a broken pipe instead of returning the 413. The test now posts a body one byte over the limit, which the daemon reads in full before it replies.

### ECS, CIM, and Falcon pipeline field maps follow the vendor schemas (#894)

`ecs_windows` now matches what Winlogbeat and Elastic Agent write. `Details` on `registry_event` rules maps to `registry.data.strings` instead of `winlog.event_data.Details`, which Winlogbeat removes. `Initiated` on `network_connection` rules maps to `network.direction`, with `true` and `false` rewritten to `egress` and `ingress`. `Hashes` and `Hash` values split into the per-algorithm fields Winlogbeat writes (`process.hash.*` or `file.hash.*`, and `*.pe.imphash`) instead of mapping to `winlog.event_data.Hashes`, which Winlogbeat removes. Security rules map `IpAddress`, `IpPort`, `WorkstationName`, `ClientAddress`, `ProcessName`, `NewProcessName`, `NewProcessId`, `ParentProcessName`, and `ProcessId` to the ECS fields Winlogbeat moves them to, and also to their event data fields, which Winlogbeat keeps for other event codes and for `-` placeholders. PowerShell rules map `ScriptBlockText`, `Path`, and the other fields Winlogbeat renames to `powershell.*`, `process.*`, and `file.path`. Every other field without a dot now falls through to `winlog.event_data.<field>`, as in pySigma, so Security rules on fields such as `TargetUserName` match. Rules that relied on an unmapped field keeping its bare name under `ecs_windows` now see the prefixed name.

`cim_events.yml` maps `ProcessGuid`, `ParentProcessGuid`, `CurrentDirectory`, `IntegrityLevel`, `OriginalFileName`, and `Computer` on `process_creation` rules to the CIM Endpoint.Processes fields. `falcon_windows.yml` maps `User` to `UserName` on `process_creation` rules, as it already did for network and file events.

### Python, pySigma, and other Sigma engines on the docs home page (#892)

The home page now covers the Python packages and the pySigma backend. The hero gains a pySigma tab that converts rules with `sigma convert -t rsigma` and evaluates the IR document with `rsigma engine eval`, and its Rust tab becomes a Library tab with the Rust and Python APIs side by side. The install section gains a PyPI tab for `pip install rsigma-cli`. The root README's Python example loads a directory with `add_directory`, since `add_file` raises on a directory.

A new Sigma Engine Comparison reference page compares RSigma with twelve other engines that evaluate Sigma rules (pySigma, sigma_engine, sigma-rust, null-sigma, Chainsaw, Hayabusa, Zircolite, Tenzir, Velociraptor, sigma-go, sigmalite, and go-sigma-rule-engine) on license, form, correlation and filter rules, pipelines, live input, and modifier support, each checked against its source. The home page table now compares RSigma with pySigma, sigma_engine, Tenzir, and Velociraptor and links to the full page. It also corrects several entries: pySigma's `SigmaMatcher` evaluates events in process and handles all eight correlation types, pySigma is LGPL-2.1 and has no dynamic pipeline sources, and sigma_engine supports seven correlation types and declares the MIT license.

### Architecture and detection-loop diagrams updated for v0.30.0 (#891)

The three diagram SVGs in `assets/` (and the rendered `assets/detection-loop.png`) now reflect the features shipped through v0.30.0. `internal_architecture.svg` adds the `rsigma-py` crate with its dependency on `rsigma` (and `rsigma-convert` without the default `daemon` feature), updates `rsigma` to `binary + lib` with `completions` and the embeddable daemon, updates `rsigma-parser` from 91 to 106 lints, and adds IR JSON documents, dynamic source hot-reload, absence/deadman and late-event correlations, and PQ TLS across the crate cards; the Architecture reference page and `docs/_data/vars.yml` are updated to match the ten-crate workspace. `architecture.svg` adds IR documents, the `embedded://` source and sink, dynamic source hot-reload, maintenance windows in the HTTP API, absence/deadman and late-event correlations, PQ TLS, per-tenant NATS offsets and watchlists in SQLite state, batched sink workers, `config reload`, and a third row in the outside-the-daemon bar for `rule lower`, the Python bindings and CLI wheel, `pysigma-backend-rsigma`, and the embeddable Rust daemon. `detection-loop.svg` adds pySigma, IR documents, PyPI, dynamic source hot-reload, and absence/late-event correlations.

### `sigma plugin install rsigma` in the pySigma backend docs (#890)

`pysigma-backend-rsigma` is in the [pySigma plugin directory](https://github.com/SigmaHQ/pySigma-plugin-directory) as `rsigma`, so sigma-cli users can install it with `sigma plugin install rsigma`. The pySigma backend guide, the IR documents guide, the root README, and the package README now say so, and note that a plugin install leaves out the `engine` and `cli` extras, which still come from pip.

### Dynamic sources and enrichers docs rewrite (#889)

The Dynamic Sources reference and the Enrichers guide are rewritten for readability: sections open with full sentences, long paragraphs are split into lists and subsections (TAXII polling, full reloads, shedding at the sink, request sharing, `http` escaping, MMDB sizing), both pages gain a summary table of their types, and the `lookup` outcomes are a table like the other primitives'. The rewrite also corrects four statements. `on_error` defaults to `use_cached` in every case, and a source with no cached value fails. An `extract` with no results resolves the source to `null` and is not a failure. A refresh interval under one second is raised with a logged warning, not silently. A relative `file` source `path` resolves against the process's working directory, not the pipeline's. The `command` enricher's stdout cap is 10 MiB.

### Python install and loading examples in the docs (#888)

The Python library docs loaded a directory with `Engine.add_file("rules/")` and said it takes a file or a directory, but `add_file` raises on a directory. The example now loads one file with `add_file` and a directory with `add_directory`, which reads every YAML file and IR document in it. The `pysigma-backend-rsigma` README's quick start ran `sigma convert -p sysmon` after installing only the backend, which installs neither sigma-cli nor the Sysmon pipeline; its install line now adds both, and the pySigma backend guide and the IR documents guide say that `sigma convert` comes from sigma-cli.

[v0.30.0...v0.31.0](https://github.com/timescale/rsigma/compare/v0.30.0...v0.31.0)

## [0.30.0] - 2026-12-08

**TL;DR**
RSigma v0.30.0 is the "Python" release: rsigma is on PyPI as Python bindings, a CLI wheel, and a pySigma backend that runs pySigma output on rsigma through a new IR document format. It also lets absence correlations tolerate late and delayed events, reloads dynamic sources without a restart, and prefers post-quantum key exchange on every TLS connection.
* Python and pySigma: the `rsigma` package exposes parse, lint, fix, fmt, lower, `Engine`, `CorrelationEngine`, `convert`, and an embedded `Daemon`, and evaluates with the GIL released. `rsigma-cli` installs the `rsigma` binary, and `pysigma-backend-rsigma` adds `sigma convert -t rsigma`, `RSigmaMatcher`, rsigma's lint rules as validators, its builtin pipelines, and the native PostgreSQL, LynxDB, and Fibratus targets. Wheels cover Linux (glibc and musl), macOS, and Windows, and publish through PyPI trusted publishing with attestations (#882).
* IR documents: rsigma reads and writes a versioned IR JSON document with a committed JSON Schema. `rsigma rule lower` writes one, and every rule input, the LSP, and the VS Code extension accept it (#882).
* Embedding: the `rsigma` crate also builds a library, `rsigma::embed::start` runs the daemon in process with `embedded://` input and output, and `rsigma-eval`, `rsigma-convert`, and `rsigma-runtime` expose the pieces an in-process host needs (#882).
* Correlation: absence and deadman correlations can wait for a lagging negated log source (`rsigma.absence_max_lag`), retract an alert that a late negated hit would have cancelled (`rsigma.absence_retract`), and honor maintenance windows from a file or the daemon API. Correlation input can be reordered within a bounded event-time window (`--reorder-window`), and `--stall-after` reports tenants whose input stopped. All of it is off by default (#881).
* Dynamic sources: the daemon re-reads `--source` files on a file change, `SIGHUP`, `POST /api/v1/reload`, and `rsigma config reload`, and applies or rejects the whole change together with the rule rebuild (#880).
* TLS: every TLS connection uses rustls on aws-lc-rs and offers hybrid ML-KEM first, with `require-pq` and `cnsa2` policies for listeners and outbound clients (#878).
* NATS: each `nats_tenants` stream keeps its own position, so replay and restore are decided per tenant, with `--tenant-replay-from-sequence` (#876), and `--nats-tls-ca` names the NATS server's CA (#875), both thanks to @3noP.
* Pipelines: the `map_cidr` transformation replaces or expands networks in `cidr` items (#877, thanks to @Bhardal for reporting #854).
* Security: `serde_json` 1.0.157 fixes RUSTSEC-2026-0650 and RUSTSEC-2026-0649 (#882), and `minimatch` 11.0.10 in the VS Code extension fixes GHSA-3924-r96c-gp9w (#886).
* Dependencies: `notify` 9, `jsonschema` 0.63, `vscode-languageclient` 12, and pySigma 2.2.0 in the engine test image (#886).
* Breaking: outbound HTTPS clients trust the operating system's certificate store instead of the bundled Mozilla roots, and `rstix`, `rsigma-runtime`, and `rsigma-mcp` no longer depend on ring (#878). A state database used by this release gains the `rsigma_input_stall` and `rsigma_watchlist_removed_indicators` tables and the `source_positions` column, which 0.29.x refuses, and correlation snapshots move to version 4 (#876, #880, #881). With more than one `nats_tenants` entry, `--replay-from-sequence` is refused at startup (#876). Saved indicators of watchlists the sources no longer declare are archived at startup, and `DefaultSourceResolver::prepare_taxii` adds to the prepared set instead of replacing it (#880). In the libraries, `CorrelationConfig`, `AbsenceDetail`, `AbsenceCounters`, `WindowState`, `TenantStateSnapshot`, `CorrelationSnapshot`, `IncidentResult`, `RiskEvent`, `RiskStateSnapshot`, `CorrelationInfo`, and the webhook `ScopeConfig` gain fields and `Selector` gains a variant (#881), `Sink` gains `Embedded`, `RawEvent` gains `event_id`, `ResolveOptions` gains `reader`, and `LintRule` gains `IrDocumentError` (#882), `NatsConnectConfig` gains `tls_ca` (#875), and `Transformation` gains `MapCidr` (#877). See the migration notes in the entries below.

### Dependency updates, `notify` 9, `vscode-languageclient` 12, and pySigma 2.2.0 (#886)

Rolls up the Dependabot PRs #872, #873, #874, #879, #883, #884, and #885 plus the updates past the 7-day cooldown, with `Cargo.lock`, `fuzz/Cargo.lock`, `ci/wasm-smoke/Cargo.lock`, `editors/vscode/package-lock.json`, and `docs/package-lock.json` regenerated against current `main`. Every changed version was released on or before 2026-11-30. Rust: `notify` 9.0.0 (#873) for the daemon's rule, pipeline, and source file watchers, which now see event paths under the path they registered, `jsonschema` 0.63.2 (#874), `ipnet` 2.12.3, `ahash` 0.8.15, and `sha2` 0.11.3 (#885), `cc` 1.12.0, and `arrayvec` 0.7.9. CI: `taiki-e/install-action` v2.90.11, `EmbarkStudios/cargo-deny-action` v2.1.5, `github/codeql-action/upload-sarif` v4.39.5, and `sigstore/cosign-installer` v4.1.4, pinned by commit SHA (#872). VS Code: `vscode-languageclient` 12.0.0 (#884), whose only breaking change is the move to `minimatch` 11 that the extension already required, and `minimatch` 11.0.10 (#879), which fixes GHSA-3924-r96c-gp9w. Docs: `sharp` 0.35.6, `lucide-static` 1.84.0, and `ws` 8.23.1, with the rendered pages unchanged. The pySigma engine image moves from pySigma 2.1.2 to 2.2.0 (#883). Not taken because they are inside the cooldown: `rmcp` 3.12.1, `comrak` 1.3, `tokio-postgres` 0.7.19, `http` 1.6, `hyper` 1.13.1, `rustls` 0.23.48, `jiff` 1.1, `ureq` 3.6, `cc` 1.13, `jsonschema` 0.64 and 0.65, `fancy-regex` 0.21, `evtx` 0.16, and pySigma 2.3.0 and 2.4.0 in the engine image. Held back: the `python:3.15-slim` base image (#727), because `google-re2` still publishes no Python 3.15 wheel, `testcontainers` 0.28, which `testcontainers-modules` 0.15 does not accept, `windows-sys` 0.101 and `itertools` 0.15, which would only add a second copy, and `tikv-jemallocator` 0.7.0 (#425), still excluded after the measured musl daemon throughput regression.

### pySigma output runs on rsigma (#882)

`pysigma-backend-rsigma` turns pySigma output into rsigma IR documents with `sigma convert -t rsigma`, carrying modifiers, pipelines (including state, query expressions, postprocessing, and finalizers), filters, correlations with `window` and `gap` from the correlation section or the `rsigma.window` and `rsigma.gap` attributes, `rsigma.*` attributes, `N of` selectors, and array paths. The one construct pySigma cannot pass on is a mapping-form array block, which pySigma rejects while loading; such rules use the path form or go through `rsigma rule lower`. With the `engine` extra, `RSigmaMatcher` evaluates events with the in-process engine behind pySigma's `SigmaMatcher` API, the `rsigma_<lint_rule>` validators expose rsigma's lint rules, and the pipeline factories expose rsigma's builtin pipelines. The native targets `rsigma_postgres`, `rsigma_lynxdb`, and `rsigma_fibratus` convert in process or through the `rsigma` binary from the `cli` extra. A conformance suite compares both matchers, runs pySigma's own matching tests from a temporary clone, and reports SigmaHQ corpus agreement. The package publishes to PyPI with the rsigma version.

### Python bindings and wheels (#882)

The `rsigma` package on PyPI exposes rsigma to Python: parse, lint, fix, fmt, and lower, `Engine`, `CorrelationEngine`, `convert`, `convert_ir`, and `Daemon`, with results shaped like the CLI's NDJSON. Evaluation runs with the GIL released, logsource dispatch has a conflict mode and a strict mode, correlations take caller timestamps and event ids, and the streaming APIs deliver result batches to a Python callback. `Daemon` runs the embedded daemon and delivers batched results from a dispatcher thread. The `rsigma-cli` package installs the `rsigma` binary, built with the release features. Wheels cover Linux (glibc and musl) and macOS on x86_64 and arm64, and Windows on x86_64; `rsigma` is `abi3` for Python 3.11 and newer. Releases publish through PyPI trusted publishing with attestations.

### Embedding APIs and an embeddable daemon (#882)

`rsigma-eval` and `rsigma-convert` expose the pieces an in-process host needs: `native_backend` and `NATIVE_TARGETS`, `builtin_yaml`, `CorrelationConfig` with serde and `clamp_future_timestamps`, `process_batch_at`, `apply_pipelines_with_state_from`, `Event::event_id`, and `lower_document` for IR documents. The `rsigma` crate also builds a library of the same name, and daemon setup returns `DaemonExit` instead of exiting the process. `rsigma::embed::start` runs `engine daemon` on a dedicated thread with the in-process `embedded://` input and output (`EmbeddedSource`, `EmbeddedSink`, and `EmbeddedEvent` in `rsigma-runtime`), reload, and external shutdown, and opens the HTTP API only when `--api-addr` is given. The egress policy, the TLS key-exchange policy, and the detection thread pool size are process-wide, so a second daemon in the process with a different value fails with a configuration error. Event ids travel next to each event, through `IdentifiedEvent` and `LogProcessor::process_identified_batch_for_tenants` in `rsigma-runtime`, instead of being written into the event JSON.

Breaking for `rsigma-eval`: `CorrelationConfig` struct literals without `..Default::default()` need `clamp_future_timestamps`. Breaking for `rsigma-runtime`: `Sink` gains `Embedded`, so an exhaustive match adds an arm, and `RawEvent` gains the public field `event_id`, so a struct literal adds `event_id: None`.

### IR documents as a rule format (#882)

rsigma can read and write a versioned IR JSON document with a committed JSON Schema. `rsigma rule lower` prints rules, directories, or a named ruleset as one document after filters and optional pipelines; `--skip-unsupported` keeps the rules it can lower and drops correlations that reference a skipped rule. Every rule input accepts a document, including the CLI loaders, rulesets, `rule validate`, `rule parse`, `rule stdin`, the runtime and daemon reload, delegated sigma-cli conversion, and the MCP tools; lint, fix, format, and doc scaffold treat a document's rules as source text. The LSP diagnoses, formats, and fixes documents, and the VS Code extension activates on JSON files that declare the format. pySigma pipeline state travels in `rsigma.pipeline_state`, which the native conversion backends seed before applying rsigma pipelines. The library adds `IrDocument`, the encode and decode functions, `RuleSources`, `RuleFileReader`, and `RULE_FILE_READER`.

Breaking for `rsigma-parser`: `ResolveOptions` gains the public field `reader`. A struct literal that names every field adds `reader: RuleFileReader::YAML`, or ends with `..Default::default()`. `LintRule` gains `IrDocumentError`, so an exhaustive match adds an arm.

Security: `serde_json` 1.0.154 to 1.0.157 fixes RUSTSEC-2026-0650, where parsing a `Value` from untrusted input could overflow the stack, and RUSTSEC-2026-0649, where deserializing a `RawValue` from a map skipped JSON validation.

### Correlations tolerate late and delayed events (#881)

Absence and deadman correlations can wait for a lagging negated log source, hold overdue obligations through a backlog, retract an alert that a late negated hit would have cancelled, and honor one-off or recurring maintenance windows. Correlation input can be reordered within a bounded event-time window. The daemon can watch tenant input, stop an absence clock at a stall limit, and emit one stall result plus a resume result. Retractions propagate to parent correlations, resolve dedup alerts, shrink or resolve incidents, and subtract risk. All of this is off by default: with no new attribute, flag, key, or window, results and snapshots behave as in 0.29.0, apart from the always-registered metric families and the `absence.status` field, which is absent unless a result has a status.

`rsigma.absence_max_lag`, `--absence-max-lag`, and `daemon.correlation.absence_max_lag` hold a deadline until the negated rules' log sources pass it, for at most that long past the tenant clock. A source is the matched rule's post-pipeline logsource, and its clock also moves with the extracted event logsource; a chained or source-less negated reference uses the tenant clock. `rsigma.absence_retract`, `--absence-retract`, and `daemon.correlation.absence_retract` keep a fired absence alert retractable for a horizon: a late negated hit or heartbeat emits one result with `absence.status: retracted` per fired alert, bypassing `rsigma.suppress` and surviving `rsigma.action: reset`, and a retracted deadman is re-armed. A retracted child withdraws its hit from parent correlations, retracts an absence parent, and restores the obligations its alert had cancelled. At end of input, `engine eval` also fires the obligations that a child alert fired during finalize opens in an absence parent. `--reorder-window` and `--max-reorder-events` (`daemon.correlation.reorder_window` and `daemon.correlation.max_reorder_events`) hold correlation input until the tenant watermark passes it and apply it in event-time order; detections still emit at once, and late or capped events are applied at once and counted.

`--stall-after` and `daemon.stall_after` watch the untenanted bucket when tenancy is off, `daemon.input.tenant`, every `nats_tenants` tenant, every tenant bound to an API token, and every tenant that delivered a batch. A watched tenant with no input for that long stops its absence clock and emits one `Input stalled` result (`rule_id: rsigma-input-stalled`, `absence.status: stalled`), then a `resumed` result after its next batch. The limit must be greater than zero.

`--maintenance` on `engine eval` and `engine daemon`, and `daemon.correlation.maintenance`, load a maintenance file of one-off and recurring windows. A window matches a correlation when one of its `rules` names it and every `group` pair is in the group key; an empty list matches anything. A due obligation inside a window is dropped, a deadman is re-armed past it, and every other correlation type is suppressed while its window keeps counting. The file's `max_maintenance_duration` (default `720h`, `0` lifts it) bounds how far `ends_at` and a schedule's duration may reach, and `max_maintenance_windows` (default 1000) caps API windows. `daemon.correlation.maintenance` is a protected project-config key. The daemon API adds `GET /api/v1/maintenance`, `POST /api/v1/maintenance`, and `DELETE /api/v1/maintenance/{id}` with the `maintenance:read` and `maintenance:write` permissions; the `operator` role gains `maintenance:write`, and `daemon.tenancy.quotas.maintenance` caps API windows per tenant. Window ids are unique per tenant; a duplicate id is a 409, as is a request while no correlation rule is loaded. MCP adds `list_maintenance_windows` and `create_maintenance_window`. Recurring schedules use the optional `maintenance-schedules` feature of `rsigma-eval` (`croner`, `chrono-tz`), which the `rsigma` CLI enables by default.

The `correlation.absence.status` selector resolves to `fired`, `retracted`, `stalled`, or `resumed`. Webhooks gain `scope.absence_status`, which a `kind: detection` webhook rejects, and `${correlation.absence.*}` template variables. A dedup alert resolved by a retraction carries `dedup_resolved_by: retraction`, incidents count `retracted_count`, and incident and risk outputs use `trigger: "retracted"`; OCSF maps a retracted risk incident and a retraction risk event to activity Close with status Resolved. Three lint rules check the new attributes: `invalid_absence_max_lag`, `invalid_absence_retract`, and `absence_attribute_without_absence`. `--dump-correlation-state` shows source clocks, fired records, held events, and maintenance windows. New metric families are `rsigma_correlation_absence_held_total`, `rsigma_correlation_absence_retracted_total`, `rsigma_correlation_absence_restored_total`, `rsigma_correlation_absence_source_lag_seconds`, `rsigma_correlation_maintenance_total`, `rsigma_correlation_maintenance_windows`, `rsigma_correlation_reorder_held`, `rsigma_correlation_reorder_late_total`, `rsigma_correlation_reorder_forced_total`, `rsigma_input_stalls_total`, `rsigma_input_stalled_tenants`, `rsigma_alert_retraction_resolutions_total`, and `rsigma_risk_retractions_total`. Snapshot version 4 persists source clocks, held events, retraction ledgers, and API windows.

**Breaking changes:**

- A state database used by this release gains the `rsigma_input_stall` table, and 0.29.x refuses to open a database with a table it does not define. 0.29.x also cannot read a version 4 snapshot. Keep a copy of the database to downgrade.
- `AbsenceDetail` gains `status`; a struct literal adds `status: None`.
- `CorrelationConfig` gains `absence_max_lag`, `absence_retract`, `reorder_window`, and `max_reorder_events`; a struct literal adds them or ends with `..Default::default()`.
- `AbsenceCounters` gains `held`, `retracted`, `restored`, `maintenance_dropped`, and `maintenance_extended`; a struct literal ends with `..Default::default()`.
- `WindowState::Absence` gains `fired` and `cancelled_by_child`, and `Obligation` gains `held_from`; struct literals and exhaustive patterns add the fields or `..`.
- `TenantStateSnapshot` gains `source_clocks` and `reorder`, and `CorrelationSnapshot` gains `maintenance`; a struct literal adds `source_clocks: Vec::new()`, `reorder: None`, and `maintenance: Vec::new()`.
- `IncidentResult` gains `retracted_count`, and `RiskEvent` gains `retracted`; a struct literal adds `retracted_count: 0` and `retracted: false`.
- The webhook `ScopeConfig` in `rsigma-runtime` gains `absence_status`; a struct literal adds `absence_status: Vec::new()`.
- `CorrelationInfo` gains `negated_sources`, and `AbsenceGroupInfo` gains `source_clock`; a struct literal adds `negated_sources: Vec::new()` and `source_clock: None`.
- `RiskStateSnapshot` gains `absence`, and `RiskSnapshotSkips` gains `ledger`; a struct literal adds `absence: Vec::new()` and `ledger: 0`, or ends a `RiskSnapshotSkips` literal with `..Default::default()`.
- `Selector` in `rsigma-runtime` gains `CorrelationAbsenceStatus`; an exhaustive match adds the arm.

### Dynamic sources reload without a restart (#880)

The daemon now re-reads `--source` files on a file change, `SIGHUP`, `POST /api/v1/reload`, and `rsigma config reload`. Added, changed, and removed sources are applied together with the rule rebuild, or rejected as a whole: a file that cannot be read, a duplicate ID, a missing TAXII credential, a required source that fails to resolve, a pipeline that still uses a removed source, or a removed source a `lookup` enricher still reads keeps the previous sources, cached values, TAXII cursors, and rules running, logs the error, and increments `rsigma_source_reloads_total{result="error"}`. Rule edits in the same reload still apply. Write the sources file before the pipeline, or write both in one change. A changed source is re-fetched and its tasks restart. Removed sources are dropped from the cache and their metric series are removed. `rsigma_source_reloads_total{result="success"}` counts applied changes; unchanged declarations count nothing.

A watchlist added at runtime starts empty and expires its indicators on the same sweeper as a declared one. A removed watchlist's saved rows move to the new `rsigma_watchlist_removed_indicators` table, also at startup for IDs the sources do not declare, and are pruned past their expiry or older than `daemon.state.watchlist_archive_max_age` (default `90d`). Re-adding a watchlist starts it empty.

A `lookup` enricher naming an undeclared source warns at startup. A reload of the enrichers file that adds such a lookup is rejected, and a source change that removes a source a `lookup` enricher still names is rejected, unless the same change removes the enricher. TAXII preparation is additive, so unchanged and rejected-changed TAXII sources keep their poll cursors. The `daemon.dispositions.source` pull source is re-read on every full reload; changed declarations replace the running subscription, and a file that declares nothing stops it.

`--source` files can declare `command` sources, so anyone who can write one can run a command without a restart, the same trust the hot-reloaded enrichers file already carries.

**Breaking changes:**

- `DefaultSourceResolver::prepare_taxii` now adds to the prepared set instead of replacing it, so callers that re-prepare call `retain_taxii` to drop sources.
- Saved indicators of watchlists the sources do not declare are archived at startup instead of being left in place, so declaring the watchlist again starts it empty.
- A state database used by this release has a new table, `rsigma_watchlist_removed_indicators`, and older releases refuse to open it.

### TLS prefers post-quantum key exchange everywhere, with policies to require it (#878)

Every TLS connection rsigma opens or accepts now uses rustls on aws-lc-rs, which offers hybrid ML-KEM (`X25519MLKEM768`) first on TLS 1.3. That covers the daemon API listener, the MCP HTTP listener, HTTP enrichers and sources, webhooks, OTLP/HTTP and OTLP/gRPC export, NATS, TAXII, the MCP daemon client, the CLI's own HTTPS clients, and `hunt run` against PostgreSQL. The default policy still reaches classical peers.

Three key exchange policies are available. `prefer-pq` is the default and advertises hybrid ML-KEM first while still reaching classical peers. `require-pq` accepts only `X25519MLKEM768`, `SecP256r1MLKEM768`, or `MLKEM1024`. `cnsa2` accepts only `MLKEM1024`, only AES-256-GCM, and only ECDSA P-384 or ML-DSA-87 certificates and handshake signatures. The daemon API listener takes `--tls-kx-policy` or `daemon.api.tls.kx_policy`; the MCP HTTP listener takes `mcp serve --tls-kx-policy`; every outbound client takes `--tls-client-kx-policy`, `global.tls_client_kx_policy`, or `RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY`. Client and listener policies are independent and fixed for the process lifetime. `require-pq` and `cnsa2` refuse to start on a listener with `--tls-min-version 1.2`, because TLS 1.2 cannot negotiate ML-KEM.

Under `cnsa2`, the daemon and MCP listeners refuse to start, and a TLS reload keeps the previous certificate, unless every certificate in the served chain has an ECDSA P-384 or ML-DSA-87 subject public key and an `ecdsa-with-SHA384` or ML-DSA-87 signature algorithm. Peer chains are held to the same algorithms in both directions. RSA is excluded because TLS 1.3 requires RSA-PSS and webpki's only RSA-PSS algorithms accept 2048-bit keys, so a 3072-bit minimum cannot be enforced through the provider.

The daemon exposes `rsigma_tls_handshakes_total{kx_group}` for completed handshakes on the API listener by negotiated group. Failed handshakes stay in `rsigma_tls_handshake_failures_total`.

**Breaking changes:**

- Outbound clients that used the bundled Mozilla roots (webhooks, HTTP enrichers and sources, OTLP export, TAXII, and the CLI's own HTTPS clients) now trust the operating system's certificate store. A host without CA certificates must install them or set `SSL_CERT_FILE` to a bundle. Per-connection CA options keep their meaning: a webhook `tls.ca`, an OTLP/HTTP `ca`, and `--daemon-ca` add their CA, and an OTLP/gRPC `ca` replaces the roots.
- `rstix` (`taxii`), `rsigma-runtime`, and `rsigma-mcp` no longer depend on ring. `rsigma-runtime` and `rsigma-mcp` use reqwest 0.13.
- `rsigma-runtime` installs aws-lc-rs as the process-default rustls provider before it builds HTTP, OTLP, or NATS clients, unless the application installed one first. `rstix::taxii` builds its client config from the process default and falls back to aws-lc-rs.
- `rstix`'s `ServerTrustPolicy::SystemRoots` now uses the operating system's certificate store instead of the bundled Mozilla roots.

See [Post-quantum cryptography](https://rsigma.io/reference/security/#post-quantum-cryptography) and [Trusted root certificates](https://rsigma.io/reference/security/#trusted-root-certificates) for migration notes.

### Each tenant's NATS stream keeps its own position, and replay and restore are decided per tenant (#876)

With `daemon.input.nats_tenants`, each entry reads its own JetStream stream, numbered on its own, but the daemon kept one position for all of them: the highest sequence acked on any stream. One `--replay-from-sequence` started every tenant at unrelated events, and the restore decision compared it with a number from another stream, so a tenant could lose its correlation state with nothing of its own to replay, or wait for its stream to reach a number it had never used.

The daemon now keeps the last-acked position of each stream and saves it with the correlation snapshot, in a new `source_positions` column of `rsigma_correlation_state`. A stream with no acks since the restart keeps the stored position its restored tenant's state covers. On restart it decides each tenant against its own stream with the existing rules, and restores the correlation state of the tenants whose replay would not count events twice while clearing the others'. Alert-pipeline, risk, and disposition state are restored only when every tenant's correlation state is. `--tenant-replay-from-sequence <TENANT>=<SEQ>` replays one tenant's stream from a sequence of that stream, repeated per tenant; the tenants it does not name resume. `--replay-from-time` and `--replay-from-latest` apply to every stream as before. A single source, a single `nats_tenants` entry, and `daemon.input.tenant` are unchanged: with one entry, a database saved before this release decides against its stored position as before. The global position, also saved as `source_sequence`, now starts from the restored one too, so a restart that acks nothing no longer saves it empty. `rsigma-runtime` gains `nats_stream_name`, the stream a `NatsSource` reads for a subject, and `AckToken::nats_stream_source`, which adds the stream name to `nats_stream_position`.

Breaking: with more than one `nats_tenants` entry, `--replay-from-sequence` is refused at startup (exit `3`); give a sequence per tenant instead. A state database opened by this release gains the `source_positions` column, which earlier releases refuse. With more than one `nats_tenants` entry and a replay, a database saved before this release holds no stream positions, so every tenant starts with fresh correlation state once; resuming restores it.

### `--nats-tls-ca` names the NATS server's CA (#875)

`--nats-tls-ca <FILE>` takes the CA certificate (PEM) the NATS server's certificate must chain to, on every command that takes the `--nats-*` flags: `engine daemon` (its input, sinks, dynamic NATS sources, and control subject), `pipeline resolve`, and `rule validate --resolve-sources`. It is trusted instead of the system's roots, so a NATS server whose certificate a private CA issued is reached without pointing the process's trust store (`SSL_CERT_FILE`) at that CA. Like a client certificate, it requires TLS: a server that does not negotiate TLS is refused. `NatsConnectConfig` gains `tls_ca`, passed to async-nats' `ConnectOptions::add_root_certificates`.

Breaking for `rsigma-runtime`: `NatsConnectConfig` gains the public field `tls_ca`. A struct literal that names every field adds `tls_ca: None`, or ends with `..Default::default()`.

### `map_cidr` pipeline transformation (#877)

Pipelines can use the new `map_cidr` transformation to replace or expand networks in `cidr` detection items, which extends the private network ranges in every rule without listing rule IDs. It has the shape of `map_string`, but it compares networks rather than text: a value matches a key when both parse to the same network, so `fe80::/10` and `fe80:0::/10` are the same network, and there is no containment matching, in either direction. A matched value is replaced by the first replacement, and the other replacements are inserted right after it, in order. A network the item already lists is not duplicated, and a matched value whose replacement is listed earlier disappears instead of becoming a duplicate. `map_string` still skips `cidr` values, as pySigma does.

Mapping entries are checked when the pipeline loads: `mapping` must be a non-empty map of networks, every key and replacement must be a valid network, and two keys that parse to the same network fail with an error naming it. A one-to-one entry applies to a `cidr|all` item; a one-to-many entry on one fails the rule with an error naming the network and the rule, as appending networks would require the address to be in every network. This applies in evaluation and in conversion. Rules that match private ranges as string prefixes (for example `'CLIENT: 192.168.'`) are not `cidr` items and are not changed. A pipeline that uses `map_cidr` does not load in pySigma or sigma-cli.

Thanks to @Bhardal for reporting #854.

Breaking: `Transformation` gains a `MapCidr` variant, so code that matches it exhaustively needs a new arm. Pipeline YAML is unaffected.

[v0.29.0...v0.30.0](https://github.com/timescale/rsigma/compare/v0.29.0...v0.30.0)

## [0.29.0] - 2026-12-04

**TL;DR**
RSigma v0.29.0 is the "hardening" release: every input the engine takes, from events and OTLP requests to rules, pipelines, project config files, STIX feeds, and API calls, is bounded in size, time, and memory, output written from event data stays inert, and evaluation and conversion agree with each other and with pySigma. It also adds absence and deadman correlations and shell completions.
* Correlation: absence and deadman correlations express "A without B within T" and "no heartbeat from host X for T" with a negated rule in a `temporal` or `temporal_ordered` condition, firing at an event-time deadline that survives restarts (#816, #846, #863). `rsigma.window` and `rsigma.gap` work in `custom_attributes`, pipelines, and overlays (#795). Far-future and out-of-order timestamps no longer corrupt windows or suppression, with `--max-future-skew` and a default `max_group_entries` of 10,000 (#802). Chained value correlations aggregate the child's group-key value (#824), `value_count` keeps each distinct value once and runs 1,800 distinct values per window at about 660K events/s instead of 57K (#828), and correlation, alert-pipeline, and risk caps report what they drop and no longer discard real risk (#817). A new Correlation Rules guide covers all eight types (#794).
* pySigma parity: pipelines can set `apply_modifiers: first` to transform values after their modifiers apply, as pySigma does (#771). `add_condition` keys parse modifiers (#750, thanks to @Bhardal for reporting #749), string value transformations leave `re`, `cidr`, and `fieldref` values alone (#751), `convert_type` accepts `num` (#752), `exists` honors `neq` (#753), `hashes_fields` keeps `neq`, `all`, and `cased` (#755), field-less keys that can never match fail to parse (#758), and the `test` backend matches pySigma for `fieldref`, regex, and field-less `contains` (#761).
* Evaluation correctness: an unresolved `|expand` placeholder no longer matches everything, which made the SigmaHQ Certighost filters suppress every hit, and `fieldref` and arrays match the same way in evaluation and every backend (#825). The runtime placeholder budget covers a whole rule evaluation, a run-out leaves the rule undecided and firing instead of hidden, and each filter is compiled once, 1,050 detections instead of 51,000 for 50 filters over 1,000 rules (#845). Prefilters, schema-derived pruning, and rule partitioning no longer skip rules that could match (#799, #801). Event fields resolve the same way in rules, selectors, and templates, and `${source.*}` values match literally unless the source sets `wildcards: true` (#828). OTLP records decode as JSON whatever `--input-format` says, ruleset `when` follows schema aliases, and CEF and logfmt keep UTF-8 intact (#824).
* Backends: PostgreSQL `fields` entries can no longer change the generated SQL and reserved-word names are quoted (#813), literals read the same under every `standard_conforming_strings` setting and `hunt run` queries run read-only and time-boxed (#823), extreme numbers, regex repetitions, `fieldref` work, query templates, and view and helper names are bounded and kept apart (#848), rows past the substring field reference cap are returned (#859, #868), and `cidr` skips values that are not addresses (#754). Base64 and cased keywords convert correctly in PostgreSQL and LynxDB (#759, #760).
* Enrichment: command enrichers take event values only through `env` (#864), after argv checks that read shells, interpreters, wrappers, and container `exec` the way those programs do (#811, #826, #842, #856). Event values reach jq, JSONPath, and CEL extracts and HTTP and webhook bodies as data (#811). Enrichment runs concurrently off the delivery path with a failure cache (#810), circuit breakers open only on failures the upstream causes and still serve cached values while open (#826, #850, #861, #869), and a skipped or shed enricher never writes its status into enriched fields, folds detections together, or feeds silences, inhibition, and entity graphs (#860, #862, #865, #866, #867).
* Daemon and intake: API listeners refuse browser-driven and DNS-rebinding requests by checking `Host` and `Origin`, and bound connections, read time, and TLS handshakes (#810). Stdin, `unix://`, `POST /api/v1/events`, NATS, and OTLP keep going past bad input and stay bounded in memory, and OTLP bounds decoded memory, slow bodies, and each peer's share (#809, #826, #844). Silences, dispositions, and watchlist requests are size-limited and watchlist changes are never lost (#818). Alert-pipeline and risk snapshots restore entry by entry, and tenants can no longer probe each other's rules or evict each other's audit rows (#818, #829, #847). Alerts and incidents merge only on equal identities instead of a 64-bit hash (#808), webhooks no longer lose in-scope alerts (#815), deeply nested input no longer overflows the stack (#797), and a new state database is created in one commit (#858).
* Config trust: discovered config files must belong to the user or an administrator, and project files (`./rsigma.yaml`, `.rsigmarc`) can no longer write outside the project, replace files rsigma did not write, run sigma-cli, name downloads or network paths, or choose the state database, alert-pipeline, risk, or TLS files (#814, #822, #827, #849). Rule directories load each file once and stay inside the directory, and `|windash` expansion is bounded (#821).
* Threat intel: rstix pattern evaluation, bundle validation, store search, version history, and TAXII sync are bounded and stay near-linear (#820, #852). The TAXII client requires DNSSEC-validated DANE and SRV records and caps `Retry-After` (#812), STIX markings fail closed and stored marking definitions cannot be replaced (#830, #852), stores keep custom properties and version order (#830), and timestamps keep their instant when written back (#857).
* Output safety: table, CSV, JSON, lint, scorecard, and tap output escapes control characters on a terminal, Markdown reports write event data as literal text in linear time, and URLs stay out of errors (#829, #853). Generated YAML and SQL are checked to read back exactly, and the check no longer hangs on output that does not parse (#819, #843).
* CLI: `rsigma completions` prints a tab-completion script for bash, zsh, fish, PowerShell, or elvish (#832).
* Supply chain and CI: the documented `cosign` and `gh attestation` commands pin the exact release workflow and tag, and the fuzz corpus is restored only from trusted runs (#831). CI runs the tests with cargo-nextest, builds the CLI once for the smoke and corpus checks, keeps its caches under 10 GB, and runs the performance gate only on PRs labeled `performance` (#796, #803, #804, #805, #806, #807).
* Dependencies: `async-nats` 0.53 with its TLS changes, a fix for the NATS TLS panic thanks to @3noP, `clap` 4.6.10, `rmcp` 3.12.0, `serde_jcs` 0.4, and pySigma 2.1.2 in the engine test image (#773, #774, #870).
* Breaking: command enrichers can no longer place event values in argv (#864), and configs that put a `${detection.*}` or `${correlation.*}` reference where a program reads code fail at load (#811, #826, #842, #856). Field-less keys that can never match fail to parse (#758), `convert_type` rejects values it cannot convert (#752), cased keywords fail PostgreSQL conversion (#759), and PostgreSQL `fields` entries other than fields and simple aggregates fail conversion while a mixed-case `timestamp_field` or `json_field` is quoted (#813). A negated rule in a temporal condition now means absence, and an unknown condition identifier is a load error (#816). A chained correlation that needs a field its child does not group by fails to load (#824). An unauthenticated daemon reached under a name other than a loopback name or its bind IP answers `403` until that name is passed with `--api-allowed-host` (#810), `engine daemon` and `mcp serve` exit `3` when discovery skipped an untrusted system or user config file (#849), project files lose the keys listed above (#814, #822, #827, #849), and `${source.*}` values no longer act as wildcards (#828). `max_group_entries` defaults to 10,000 (#802). Snapshots move to versions older releases cannot read: alert pipeline version 3 (#808), correlation version 3 with absence state (#816), and risk version 4 (#828). In the libraries, `Pipeline` gains `apply_modifiers` (#771), `TextQueryConfig` gains three fields (#761), `Backend` gains `convert_keyword_str_cased` (#759), `CorrelationBody`, `CorrelationConfig`, `TenantStateSnapshot`, and `WindowState` change (#816), `group_fingerprint` is replaced by `IdentityKey::group` (#808), `FieldObservation` gains fields (#809), `DaemonClient::get` and `post` take route segments and `DispositionConfig` gains `max_rules_total` (#829), `ResolveOptions` gains `follow_external_links` (#821), `StixQuery` gains `text_match` (#820), `EngineStats` is `#[non_exhaustive]` (#825), `emit_collection` returns a `Result` (#843), `enrichment_fields` returns an `Arc` (#865), and `EvaluationResult` gains `identity_digest` (#867). See the migration notes in the entries below.
* Docs: table cells with `|` in inline code render whole and the docs build fails on an unescaped one (#756), and the custom backend examples use the real API (#762).

### Dependency updates, pySigma 2.1.2, and `serde_jcs` 0.4 (#870)

Rolls up the Dependabot PRs #833, #834, #835, #836, #837, #839, #840, #841, and #855 plus the updates past the 7-day cooldown, with `Cargo.lock`, `fuzz/Cargo.lock`, `ci/wasm-smoke/Cargo.lock`, `editors/vscode/package-lock.json`, and `docs/package-lock.json` regenerated against current `main`. Every changed version was released on or before 2026-11-26 except `pin-project-lite` 0.2.19, taken early because it fixes an unsoundness (`project_replace` was accepted together with `PinnedDrop`) and every release from 0.2.7 to 0.2.18 is yanked. `rstix`: `serde_jcs` 0.2 to 0.4 (#839) rejects an integer beyond ±2^53 that a double cannot hold, so deterministic SCO IDs now round such an integer to the nearest double before canonicalizing, as `serde_jcs` 0.2 and python-stix2 do, and every ID stays the same. Rust: `clap` 4.6.10, which the 8 MiB Windows main-thread stack now allows, `rmcp` 3.12.0, which answers malformed Streamable HTTP bodies with 400, `yamlpath` and `yamlpatch` 1.33.1 (#841), so `rule lint --fix` applies a fix when a comment sits between an anchor and its node, `hyper` 1.13.0 (#840), `hickory-resolver` 0.26.4, `cel` 0.16.1, `env_logger` 0.11.12, and the rest of the patch group (#855). CI: `taiki-e/install-action` v2.90.8, `anchore/scan-action` v7.4.3, `github/codeql-action/upload-sarif` v4.39.4, and `zizmorcore/zizmor-action` v0.9.2, which runs zizmor 1.33.1, pinned by commit SHA (#837). Docs: docmd 0.10.1 to 0.10.2, with the rendered pages unchanged. VS Code: `vscode-languageclient` 11.0.1 (#836). The pySigma engine image moves from pySigma 2.1.0 to 2.1.2 (#835), which fixes two Jinja sandbox escapes in template transformations (GHSA-2j5x-hjg8-c64g and GHSA-9fcf-jhwh-gjgq) and a ReDoS in `sigma.matching` (GHSA-49g2-8x9w-v6rm). The TAXII live harness moves to Caddy 2.11.9 (#833) and CoreDNS 1.15.0 (#834). Not taken because they are inside the cooldown: `rmcp` 3.12.1, `comrak` 1.3, `tokio-postgres` 0.7.19, `http` 1.6, `rustls` 0.23.47, and `vscode-languageclient` 12. Held back: the `python:3.15-slim` base image (#727), because `google-re2` still publishes no Python 3.15 wheel, `testcontainers` 0.28, which `testcontainers-modules` 0.15 does not accept, `reqwest` 0.13 in `rsigma-runtime` and `rsigma-mcp`, which changes the trust store of the outbound HTTP clients and needs its own change, and `tikv-jemallocator` 0.7.0 (#425), still excluded after the measured musl daemon throughput regression.
### Shed batches stay bounded under a flood, and an open circuit breaker still serves cached values (#869)

The daemon's sink now runs at most as many shed batches at once as it enriches batches, and queues sixteen times as many behind them. A batch shed while that queue is full is delivered at once without running any enricher, with `shed` in `enrichment_status` for every enricher that applies. Before, every shed batch started its own task, so a flood of detections for a slow upstream could start tasks without bound.

An `http` or `dns` enricher whose circuit breaker is open now still injects a fresh success from its response cache, with `extract` and `default` applied, instead of recording `skipped`. A cache hit no longer takes a call slot or counts toward the breaker. Only a detection whose request is not in the cache, or whose cached value fails its `extract`, is skipped.

`Enricher` has a new async `cached` method (default `None`) that returns a value the enricher already holds for a result's request, and `EnrichmentPipeline::shed_all` delivers results without running any enricher. Both are additive.

### PostgreSQL rows past the substring field reference cap survive negation (#868)

A row where either field of a substring `fieldref` has more than 1024 scalar values was returned only because the `fieldref` read as true, so `not`, `|neq`, `not 1 of`, or an array block such as `[none]` turned it into false and dropped the row, and an `[all]` block dropped it when another element did not match. The `fieldref` now compares the first 1024 values of each field, and the query returns such rows for the whole rule, regardless of its other conditions, in every output format and storage mode.

### Detections that differ only in their event no longer fold together when an enricher was skipped or shed (#867)

When a dedup or `group_by` identity is incomplete because an enricher was skipped or shed, its content digest now covers the detection's event whenever one was retained, including an event kept only for an enricher and not delivered. Before, the daemon stripped such an event before taking the digest, so two detections of one rule that differed only in fields the rule did not match folded into one alert or incident.

`EvaluationResult` has a new `identity_digest: Option<[u8; 32]>` field, never serialized and `None` for engine-emitted results, and `record_identity_digest` sets it for a result with a non-empty `enrichment_status`. Code that builds `EvaluationResult` with a struct literal needs to set the new field.

### Silences, inhibition, and entity graphs never act on enrichment values that were not computed (#866)

A silence matcher that reads the field of an enricher skipped or shed for a detection no longer matches it under any operator, so a `!=`, `=~`, or `!~` silence no longer mutes the detection on a value that was never looked up. An inhibition rule whose `equal` selector reads such a field neither inhibits nor is inhibited by the detection, an `entity_graph` entity on such a field adds no join edge even when another enricher wrote a value there, and a dedup or `group_by` identity records the field as not computed. Each counts in `rsigma_alert_identity_incomplete_total` under the new `entity_graph`, `inhibit`, and `silence` stages.

`AlertPipelineState::set_enrichment_fields`, `SilenceStore::set_enrichment_fields`, and `InhibitStore::set_enrichment_fields` take the map from `EnrichmentPipeline::enrichment_fields`; set it whenever the alert pipeline is built or rebuilt.

### Every enricher that writes a shared `inject_field` counts when it is skipped or shed (#865)

When several enrichers write the same `inject_field`, a detection for which any of them was skipped or shed now has an incomplete dedup, `group_by`, or risk-object identity on that field. Before, only the first of them counted, so a value another one never computed could still fold different detections together or name a risk entity.

`EnrichmentPipeline::enrichment_fields` now returns, and `build_alert_pipeline` and `build_risk_layer` now take, an `Arc<HashMap<Vec<String>, Vec<String>>>` that lists the id of every enricher writing each `inject_field` path.

### Command enrichers take event values only through `env` (#864)

**Breaking changes:** command enrichers can no longer place event values in argv; use env instead.

Migration: move each event value from argv into env and read it as `"$NAME"` (sh) or `$env:NAME` (pwsh). Put `--` before it where the tool supports it. See docs: [Passing event values safely](https://rsigma.io/guide/enrichers/#passing-event-values-safely).

### Fired deadman correlations release their suppression entries (#863)

Fired deadman correlations no longer leave their suppression entries in memory forever. An entry is dropped when its group fires without suppression, and otherwise once its suppression window passes on that tenant's own clock.

### Shed batches keep their in-memory enrichers, and incomplete identities never fold detections together (#862)

A shed batch still runs its `template`, `lookup`, `stix`, and `mmdb` enrichers. A detection whose dedup, `group_by`, or risk-object selector reads the field of a skipped or shed enricher is no longer folded into a different detection or credited to an entity; it counts in `rsigma_alert_identity_incomplete_total`.

### `dns`, `http`, and `command` circuit breakers count only failures the upstream causes (#861)

A `dns` enricher's circuit breaker now opens only when its resolver cannot be reached, since an event picks the zone whose owner decides SERVFAIL, REFUSED, timeouts, and slow answers. When its cooldown ends, it asks the resolver for the root zone's `NS` records instead of using a detection's query as the probe.

An `http` enricher no longer sends a request whose rendered URL or header value is over 8 KiB or whose rendered body is over 1 MiB. Such a request, or one the client cannot build, applies `on_error` without counting against the circuit breaker.

A `command` enricher no longer starts a command whose rendered arguments or environment values contain a NUL byte or add up to more than 128 KiB. Its timeouts, slow runs, and argv the system refuses as invalid or too long no longer count against the circuit breaker.

### Skipped and shed enrichers no longer write their status into enriched fields (#860)

An enricher skipped by its open circuit breaker or shed for want of capacity now leaves its `inject_field` absent and records `skipped` or `shed` under its id in the result's top-level `enrichment_status`, so no selector, matcher, or entity graph reads the status as an enriched value. An `entity_graph` selector that resolves to an object or array no longer forms a join edge.

### PostgreSQL substring field references no longer miss matches past 1024 values (#859)

PostgreSQL substring field references no longer hide matches in rows with more than 1024 values; such rows are returned as matches.

### A new state database is created with one commit (#858)

`engine daemon --state-db` created each table of a new state database, and added each migrated column, in a statement of its own, so a new database took nine commits before the daemon started listening. Every commit flushes to disk, which is slow on Windows and slower still on a busy disk: on a loaded Windows CI runner, a daemon with a new state database did not finish startup within 10 seconds. The schema is now created or migrated, and then checked, in one transaction, so a new or earlier database takes one commit and a current one takes none. On the Windows runner, opening a new state database now takes about 40 ms instead of about 100 ms, and at most 50 ms under load instead of 500 ms.

### STIX timestamps keep their instant when written back (#857)

`StixTimestamp::parse` found the fractional seconds by looking for a `T` between the date and the time, but RFC 3339, and the parser rstix uses, allow any one-byte separator there, such as a space or a lowercase `t`. A timestamp like `2024-01-01 00:00:00.5Z` therefore kept its half second but was written back as `2024-01-01T00:00:00Z`, so an object saved to a store and loaded again no longer equaled the one parsed. A leap second (`23:59:60Z`) is held as the nanosecond before it and was written back as `23:59:59Z`, a second earlier. A timestamp now records the fractional digits that follow its seconds whatever the separator, and never fewer than its instant needs, so a leap second is written as `23:59:59.999999999Z`. Timestamps written with a `T` are written back exactly as before.

### The `command` enricher reads PowerShell parameters the way PowerShell does (#856)

The `command` enricher's argv check read a PowerShell parameter only after an ASCII `-`, `--`, or `/`, as given. `pwsh` and `powershell` trim spaces from each argument and also read a parameter after an en dash, em dash, or horizontal bar (U+2013, U+2014, U+2015), so `["pwsh", " -Command", "${detection.fields.x}"]`, or the same argv with `Command` after an en dash, loaded with the reference read as an argument of a script named ` -Command`, while PowerShell ran the event value as a command. A script of `-` reads commands from stdin and leaves the parameters after it to PowerShell, so `["pwsh", "-File", "-", "-c", "${detection.fields.x}"]` loaded the same way. The check now trims each argument, reads every dash the leading-dash check already refuses as the start of a parameter, single or doubled, and keeps reading PowerShell's own parameters after a script of `-`, so these configs fail at load.

### Markdown reports render in linear time, and scorecard, lint, and tap output is safe on a terminal (#853)

The Markdown escaper behind the incident bundle, `rule doc --format markdown`, and the `rule scorecard --report` artifact looked for the closing brace of a heading-attribute group (`{#id}` at the end of a line) once for every opening brace, so a value made of many braces took quadratic time, and an event field of a few hundred kilobytes of `{` could hold a daemon worker for minutes while the bundle rendered. The escaper now works out where such a group can open once per value, so escaping takes time linear in the value's length. The Markdown bundle also cuts each incident or risk entity value (identifiers, grouping selectors and values, entities, and rule keys) longer than 4 KiB at a character boundary and ends it with `…(truncated)`, while rule titles, tags, and ADS documentation, which come from the loaded rules, are written in full. The daemon assembles and renders every bundle, JSON or Markdown, on a blocking thread instead of an async worker. The JSON bundle still carries every value in full.

The `rule scorecard` table printed the reason line under each verdict group with the rule title and reason raw, so a title in a backtest or coverage report, or a technique id in the sole-coverage note, could send escape sequences to the terminal. `rule lint` did the same with file paths in its file headers, verbose `OK` lines, `--fix` messages, and directory errors. They are now written as visible escapes such as `\x1b`, as the tables already were. `engine tap` printed captured events to a terminal as received: a `--stage raw` line could carry any control character, and a JSON line could carry the C1 controls, line separators, and bidirectional controls JSON leaves unescaped. With stdout a terminal and no `-o`, JSON lines now get `\uXXXX` escapes and still parse to the same event, and other lines get visible escapes; a file or pipe still receives the fixture byte for byte. The scorecard's input errors and the daemon's error body printed by `engine tap` are escaped the same way.

### STIX regex, store search, version history, and TAXII sync are bounded, and marking definitions cannot be replaced (#852)

Every `Pattern` kept its own cache of up to 16 MiB of compiled `MATCHES` regexes, so a daemon holding thousands of indicator patterns could hold gigabytes of compiled regexes. The regexes are now kept in one process-wide cache of `MATCHES_REGEX_CACHE_BYTES_GLOBAL` (64 MiB, replacing `MATCHES_REGEX_CACHE_BYTES`), measured by each compiled regex's heap bytes, which drops the least recently used past it. Each search also ran on a clone of the cached regex, which starts with empty search caches, and was charged at most 16 times a small regex's cost, while a large regex the lazy DFA gives up on is searched in time proportional to the string times the regex: an indicator with a 20 KB `[ab]*a[ab]...` regex took 9.5 s in a release build to evaluate over 256 observations of 15 KB. A search now walks the regex's lazy DFA with a fresh cache and is charged for the bytes it reads and the states it builds as it goes; only a search the lazy DFA quits or gives up on falls back to the full engine, charged before it starts by the string's length times the regex's NFA states, so the same evaluation always costs the same steps. `MAX_EVAL_STEPS` stops that evaluation after about 0.8 s, and regexes built to keep thousands of NFA states active over non-ASCII strings after at most about 4 s, while none of 107 `MATCHES` regexes from published STIX content and common detection shapes reaches it over 256 observations of up to 64 KiB, ASCII or not.

A `TextMatch::Token` store query searched again one character after every occurrence without a token boundary, so a term matching most positions of a long indexed value took time proportional to their product: doubling both took four times as long. It now reads each value in one pass and still finds overlapping occurrences. A store query fails with the new `StoreError::Budget` past `store::MAX_QUERY_STEPS` (10,000,000 steps, one per object checked and one per 64 bytes of text compared; `StixQuery::step_limit` changes it for one query) and releases the store and its enricher slot. A `stix` enricher term longer than 1,024 bytes fails the lookup before the store is queried.

Storing a version searched and shifted the id's whole history, and `FsStore` rewrote an id's file once for every version of it in a batch, so importing one id's history took time proportional to its square (four times as long for twice the versions). Versions are now kept in a sorted map, at most `store::MAX_VERSIONS_PER_ID` (1,000) per id: the oldest is dropped, and `ImportReport::versions_dropped` and `LoadReport::versions_dropped` count what was left out. A version without a `modified` time stored again, as writing an id's history back does, was added as another copy unless it was the newest, so every write-back grew the history; it now becomes the newest of those versions instead. `import_objects` and `import_bundle` write each id's file once. `ingest_collection` had no page or object limit; `IngestOptions` gains `max_pages_per_sync` (10,000) and `max_objects_per_sync` (1,000,000), past which an ingest fails with the new `TaxiiError::SyncLimitExceeded` and keeps what it imported, and a page holding more than twice the requested `limit` fails with the new `TaxiiError::OversizedPage` before its objects are parsed. `rsigma taxii sync` gains `--max-pages` and `--max-objects`.

A marking definition stored again under its id with different content became the latest version, so a feed could replace a restrictive statement with a permissive one, and objects referencing it were then disclosed under the new terms. Marking definitions are never versioned in STIX, so the stored definition is now kept: `import_objects` and `import_bundle` list the id in the new `ImportReport::marking_conflicts`, and an `FsStore` file holding differing entries loads the first and lists the id in `LoadReport::marking_conflicts`. `rsigma taxii sync` and `taxii store` report `versions_dropped` and `marking_conflicts` and warn about each refused definition, and the daemon logs both when it loads `--stix-store`.

The `command` enricher's argv check gains tests for `csh` and `tcsh` option words that hold an environment reference, a NUL, or a letter the shells do not document, and for the same words in `sh`, `bash`, `dash`, `zsh`, `ksh`, and `perl`. An option word is read as the program receives it, with environment references expanded, so `csh -${UNSET} ${detection.fields.x}` passes the value to the script `-`, as `csh` reads a lone `-` as its script; a word holding a result reference or a letter the parser does not know is refused, and no argv that loaded before is refused now or the reverse.

`rule lint` reported `windash_expansion_too_large` for any parse error whose message held the words of the `|windash` budget error, such as an invalid correlation `timespan` or collection `action` quoting them. A budget rejection is now the new `SigmaParserError::WindashBudget` (kind `WindashBudget`), which IR lowering and compilation carry in their existing `IrError::Parser` and `EvalError::Parser` variants, and conversion still reports as an unsupported modifier; it replaces matching on `validate::WINDASH_BUDGET_MARKER`, now removed.

### Dynamic source payloads parse within size and time limits, clearing a source's cache keeps its rules, and backslashes before spliced values stay literal (#851)

A CSV source payload turned every row into an object that repeated every column name, so a 10 MiB response with long column names and many short rows could build gigabytes, and a YAML payload built every value its aliases named, so a few kilobytes of aliases to aliases could expand into millions of values before any check ran. CSV payloads are now limited to 100,000 rows and 256 columns with names of at most 256 bytes, YAML payloads to 1,000,000 values once their aliases are expanded, and the names and values a parsed CSV holds, or the text an expanded YAML document holds, to four times the payload's size cap (`max_body_size`, `max_stdout`, 10 MiB for NATS messages, and the larger of the file's size and 10 MiB for files). YAML is measured before its value is built, so an alias bomb fails without allocating its expansion. Past a limit the source fails with `ResourceLimit` and `on_error` applies.

A parse that ran past the source's `timeout` failed the source, but the parse itself kept running on the blocking pool until it finished. Every format's parser (JSON, YAML, CSV, lines, and STIX) now checks the deadline every 1024 values, rows, or lines and stops with a timeout, and a NATS source's first message and its extract are parsed on the blocking pool like pushed messages.

`DELETE /api/v1/sources/cache/{source_id}` dropped the cached value and nothing else. The next rule rebuild then found no value for an optional source and expanded its references to null, so a watchlist's indicators, or an optional feed whose next refresh failed, stopped matching until an operator triggered a resolve. The endpoint now re-resolves the source, and a watchlist reports `pending` until the cache holds it again. A rebuild from cached values reads a watchlist with no cached value from its indicator set, keeps the value the running rules were built with for an optional source with none, and fetches only a source the running rules hold no value for. `RuntimeEngine` also kept only the expanded pipelines, so for pipelines given in memory rather than read from files, a reload had no `${source.*}` references left to expand and never applied new source values; it now keeps the configured pipelines (`configured_pipelines`) and expands them on every load. `resolve_all_cache_first` keeps its signature and fetches an optional source with no cached value rather than returning null for it. The new `resolve_all_cache_first_with_previous` also takes the running rules' values and keeps them for optional sources with no cached value, which is what rule rebuilds use. `RuntimeEngine::resolved_sources` and `set_resolved_sources` expose those values, and `DefaultSourceResolver::invalidate` and `WatchlistRegistry::mark_cache_cleared` are new.

Spliced source values are escaped to match literally, but pipeline text that ended in a backslash, as in `'C:\Temp\${source.names.0}'`, combined with the escape that starts a value such as `\*`, so the pair read as an escaped backslash followed by a live wildcard. A pattern value ending in a backslash likewise escaped the `*` after it, and in a rule's `%name%` expansion a variable ending in a backslash escaped the rule text or placeholder that followed. Every piece of pipeline text, spliced value, and placeholder value is now joined with `rsigma_eval::pipeline::sources::push_sigma_text`, which doubles a trailing odd backslash so it stays literal. A new `fuzz_source_template_escaping` harness checks both expansions.

New public items: `sources::resolve_all_cache_first_with_previous`, `sources::file::{parse_data_with, ParseLimits, MAX_CSV_ROWS, MAX_CSV_COLUMNS, MAX_CSV_HEADER_BYTES, MAX_YAML_NODES, PARSE_OUTPUT_FACTOR}`. The docs said a multi-document YAML payload concatenates into an array; such a payload fails to parse, and the reference now says so.

### Enrichment circuit breakers judge the upstream, slow enrichment no longer holds up delivery, and proxy hosts are filtered for direct requests (#850)

Enrichment: an enricher's circuit breaker counted every fetch failure, including an HTTP 4xx and a command's non-zero exit, and opened after 10 within 30 seconds. Detections whose lookups fail on their own (unknown hashes, crafted keys) could therefore switch an enricher off for every other detection, and while it was open each call failed under `on_error`, so `on_error: drop` dropped every detection that used it. The breaker now sorts each call into a health class: timeouts, connection errors, HTTP 5xx, 408, and 429, DNS SERVFAIL and REFUSED, and successes slower than half the timeout are unhealthy, and everything else is healthy. It opens when the last 100 calls within `window` number at least 20, with at least `failures` of them and half of them unhealthy. An open breaker skips the call without applying `on_error`: the detection carries `{"status": "skipped"}` under the enricher's `inject_field` and is delivered, or dropped with the new `circuit_breaker.on_breaker_open: drop` (default `deliver`).

Enrichment: once the daemon's sink had as many batches enriching as it allows, it stopped taking batches, so a flood of detections with distinct keys for a slow upstream delayed every detection behind them, including ones no enricher applies to. Those batches now go to the sinks at once. A batch that waits longer than `queue_timeout` (without it, the longest enricher timeout) for a slot, or is the longest waiting when the waiting line is full, is delivered with `{"status": "shed"}` for each enricher that applies, and a call that gets no free permit within `queue_timeout` is shed the same way instead of failing under `on_error`. `ordered_delivery: true` keeps arrival order and sheds nothing at the sink. `rsigma_enrichment_total` gains the `skipped` and `shed` statuses, and the new `rsigma_enrichment_shed_total{enricher_id}` counts shed calls.

Egress: the resolvers of the runtime's HTTP clients, the TAXII client with an address filter, and CLI downloads left any lookup of a configured proxy's host name unfiltered. A request that went straight to that host, because the proxy does not serve its scheme, `NO_PROXY` lists it, or a redirect led there, could therefore reach a denied address on it, such as another port on a loopback proxy under the `strict` policy. Direct requests now have every address filtered, and only the connection to the proxy itself is exempt.

Library: `EnrichErrorKind::Rejected` for failures that belong to the request, `CircuitBreakerConfig::on_open` and `OnBreakerOpen`, `CircuitBreakerFile::on_breaker_open`, `EnrichmentPipeline::applies_to`, `EnrichmentPipeline::shed`, `EnrichmentPipeline::intake_timeout`, and `MetricsHook::on_enrichment_shed` in `rsigma-runtime`. The built-in `http`, `dns`, and `command` enrichers return `Rejected` for an HTTP 4xx or other unlisted status, a body over the cap, a DNS response code other than SERVFAIL or REFUSED, a non-zero exit, and a key or header that renders invalid. `EnrichmentPipeline::with_circuit_breaker` takes the new window rules.

### Project config files cannot unlock overwrites, reach network paths, or pick between two config files; servers refuse to start without the operator's config (#849)

A `backend build` manifest or a `ruleset build` lockfile in the checkout counted as proof that the files around it were an earlier build's output, so a repository could commit `src/main.rs.manifest.json` and have `backend build` replace `src/main.rs`, or commit a `ruleset.lock.json` and have `ruleset build` replace and delete any `.yml` file in that directory's `rules/`, `correlations/`, and `filters/`. Neither file is evidence any more. rsigma records the SHA-256 of every file it writes at a path a project file chose in an artifact registry in the user's state directory (`$XDG_STATE_HOME/rsigma/artifacts`, created private to the user), and both commands replace or remove an existing file only when its record still matches. Both check every file before touching any, so a refused build changes nothing, and a file that already holds what the build would write is recorded as it is. A committed output rebuilt in a fresh checkout, such as in CI, now needs the new `backend build --overwrite-untracked`, `ruleset build --force`, or `global.allow_project_overwrite: true` once; an explicit `--config` file is an operator layer and is not affected.

Version-control metadata now also covers Jujutsu (`.jj`), Sapling (`.sl`), Bazaar (`.bzr`), Darcs (`_darcs`), Pijul (`.pijul`), Fossil (the `.fslckout` and `_FOSSIL_` files), and `CVS`, alongside `.git`, `.hg`, and `.svn`: a project write path may not lie in any of them, and each marks the checkout root where the `.rsigmarc` and `.rsigma-lint.yml` searches stop. Two `backend build` groups whose outputs or manifests named the same file through different spellings, such as `./x` and `sub/../x`, a symlinked directory, or a different letter case on macOS and Windows, were not caught; they now exit 3 with `convert groups '<a>' and '<b>' write the same file <path>`.

A path-typed key in a project file that names a Windows network or device path (`\\host\share`, `//host/share`, `\\?\`, or `\\.\`) is now ignored with the usual protected-key warning on every platform, before anything resolves it, since resolving a UNC path on Windows connects to that host. This covers rule, pipeline, corpus, source, overlay, schema, and lint config paths, the local form of the inputs commands download, the write paths, and `unix://` addresses. `rule lint` likewise ignores such a pipeline in a discovered `.rsigma-lint.yml`, and the MCP server refuses such a tool path, or one on another drive on Windows, as escaping `--rules-dir` without touching the filesystem; a `\\?\C:\` path, the form Windows gives canonical paths, is judged by its drive and location like any other local path.

When both `config.yaml` and `config.yml` (or `rsigma.yaml` and `rsigma.yml`) exist and either one fails the ownership check, the command now stops with exit 3 and `both <a> and <b> exist and <x> is not trusted; remove one`, instead of reading one file or neither depending on which was planted. `engine daemon` and `mcp serve` exit with code 3 when discovery skipped the system or user config file for ownership, rather than run on defaults with only a warning; the new `--allow-skipped-config` flag starts them anyway.

The MCP `lint_rules` tool read the pipeline files the server's lint config lists from anywhere, so a lint config from a project file could make it read any file the server user can read and report its parse errors; the files must now lie inside `--rules-dir`, or inside the project when the lint config came from a project file, and one outside gets the same error whether it exists or not. The language server reads them only from inside the workspace folder that holds the lint config. Every pipeline file is now read only when it is a regular file of at most 1 MiB, so a pipeline path naming a FIFO or `/dev/zero` fails at once instead of blocking or reading without end.

### PostgreSQL conversion survives extreme numbers, bounds regex and field reference work, checks template placement, and keeps every view and helper apart (#848)

Reading a JSONB number past the `float8` range scaled it by 2^1075 before testing for an infinity, which overflows `numeric` for magnitudes near its 10^131072 limit, so one such event failed the whole detection query with "value overflows numeric format". The infinity test now runs first, and the text of an infinite number is spelled out as `Infinity` or `-Infinity` instead of cast through `numeric`, which has no infinity before PostgreSQL 14. The PostgreSQL engine workflow now runs a test with numbers at the `numeric` limits on PostgreSQL 12, 16, and 18.

The PostgreSQL, LynxDB, and Fibratus backends rewrite counted regex repetitions past the engine's limit. The rewrite multiplied nested counts without overflow checks and built every piece of a sequence before looking at its size, so a count near 2^32 panicked or expanded into gigabytes. The rewritten repetitions of one pattern may now total at most 64 KiB, and for PostgreSQL nested counts may multiply to at most 65536, past which PostgreSQL refuses the pattern as too complex. A rule past either limit fails conversion with a regex error naming the repetition.

A PostgreSQL `fieldref` between two array fields compared every value of one with every value of the other, so two large arrays in one event made the query's work grow with the product of their sizes. Equality now intersects the two sets of value texts, which PostgreSQL hashes or sorts. `contains`, `startswith`, and `endswith` still compare pairs, over at most the first 1024 scalar values of each field, so a match on a later value is not found.

A pipeline query template could place `{query}` or `{table}` inside a comment or string constant, where the generated SQL's own constants end the template's and a rule value reads as SQL. Rule metadata in a block comment could also start or end with `/` or `*` and join the template's next character into a comment delimiter, and a title could complete a dollar-quote delimiter with the template's `$` characters. `{query}` and `{table}` must now be in SQL code, and the rendered query is read again to check that every value sits at token edges in the context it was rendered for; anything else fails with `InvalidQueryTemplate`.

`continuous_aggregate` helper functions were named after the view with a per-query counter, so two rules whose view names sanitize or truncate to the same text, or two conditions of one rule, emitted the same function name with different bodies, and `CREATE OR REPLACE FUNCTION` silently changed the predicate of a view created earlier. A helper's name is now the view name's first 40 bytes and 16 hex digits of a SHA-256 over the rule, the condition, the parameters, and the body, so two helpers share a name only when they have the same definition. In `view` and `continuous_aggregate` output, each condition of a rule with a condition list also created its view under the same name, so the last condition replaced the others, and a name past 63 bytes was truncated by PostgreSQL into the name of another rule's view. Later conditions now add `_1`, `_2`, and so on, and a name past 63 bytes keeps its first 46 bytes and ends in a hash of the whole name.

Within one conversion run (`backend convert`, `backend build`, the MCP `convert_rules` tool, and `convert_collection`), the PostgreSQL backend now records the views and helper functions every emitted rule creates. Two rules without IDs whose titles sanitize to the same text no longer share a view: a later rule takes the next free suffix on its base name (`sigma_same_name_2`), and names that are already unique are unchanged. A helper function name already recorded with a different definition fails conversion with an error naming both rules. The `Backend` trait gains `convert_rule_in_scope`, which `convert_collection` calls with a `ConversionScope` for the whole run; its default ignores the scope and calls `convert_rule`, so existing backends are unaffected.

### Risk snapshots restore entity by entity, silences stay cheap to match with a regex budget per tenant, and tenants cannot probe other tenants' rules or crowd out audit rows (#847)

The risk layer kept `include: results` contributions at any depth of nesting, and the daemon read the whole risk snapshot in one pass under serde_json's 128-level limit, so one deeply nested retained result, or any single entity or sample that did not parse, made the whole snapshot unreadable: the daemon started with no risk state, and a batch run exited with a configuration error. Retained results now keep at most 160 levels of nesting and store anything deeper as JSON text, as the alert pipeline does, and restore reads the snapshot entity by entity. An unreadable entity is logged, counted in the new `rsigma_state_restore_skipped_total{kind="risk_entity"}`, and left out; an unreadable sample is left out of an entity that otherwise restores with its window aggregates (`kind="risk_sample"`); and a batch run continues. Library change: `RiskStateSnapshot::from_json` parses a snapshot this way and returns `RiskSnapshotSkips`.

Every matcher of every silence resolved and copied its selector's value as text for each result, and every tenant's silences were checked, so 1000 API silences of 32 matchers against a 256 KiB matched field took about 100 ms per result in a release build, growing with the field size. A result is now checked only against its own tenant's silences and the untenanted ones, each selector is resolved once per result for all of them, string values are compared in place, and within a silence the `=` matchers run first, then `!=`, then the regexes; the same case takes about 0.6 ms whatever the field size. A regex of an API silence now runs only against values of at most 4096 bytes, and a longer value matches neither `=~` nor `!~`, so it is never muted; static silences from the config match values of any length. The regexes of one tenant's API silences may now hold at most 8 MiB of the shared 64 MiB, and all tenants' silences together at most 48 MiB, keeping 16 MiB for untenanted (operator) silences, so one tenant can no longer use up the budget other tenants need and tenants at their caps can no longer block new operator silences; a silence past a budget gets `429` naming that budget, and restored silences go through the same checks. Library change: `SilenceRejection::TenantRegexMemory` and `TenantsRegexMemory`, `SilenceStore::tenant_regex_memory` and `tenants_regex_memory`, `MAX_SILENCE_REGEX_MEMORY_PER_TENANT`, `MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS`, `SILENCE_REGEX_MEMORY_OPERATOR_RESERVE`, `MAX_SILENCE_REGEX_SUBJECT_BYTES`, `RegexLimits::max_subject_bytes`, and `Selector::resolve_text` are new.

With tenancy enabled, a disposition was accepted for any loaded rule, so a tenant could learn which rule ids other tenants' rulesets run from the ingest summary, and its counts went to a rule its own events never reach. A disposition now counts only for a rule that a ruleset evaluating its tenant holds (an unbound ruleset or one bound to that tenant). Any other rule id gets the same `rule_id '<id>' is not a loaded rule` error, status, and counters as one that does not exist, and the check follows rule reloads. Library change: `LogProcessor::knows_rule` takes the tenant, and `RuntimeEngine::rule_identities` returns a `RuleIdentities`.

The audit trail shared `max_entries` among principals made of a token and the tenant its row names, and recorded an `all_tenants` write under whatever tenant id the request named, so one `all_tenants` token writing for many made-up tenant ids made a principal per id and evicted other tokens' rows, a tenant's own included. A principal is now the acting token alone, and an `all_tenants` write is recorded under its target tenant only when the operator configured that tenant in a token, `daemon.input.tenant`, `nats_tenants`, or ruleset binding; otherwise the row has no tenant.

### Absence deadlines survive restarts, pending absence groups no longer force state sweeps, and numeric correlations skip NaN and infinity (#846)

Restoring correlation state (from `--state-db`, on a rule reload, or through `import_state`) bounded absence obligations and armed deadmen by their deadline: one whose deadline lay more than `max_future_skew` (five minutes by default) past the wall clock was dropped, and the rest had their deadlines pulled back to the wall clock, so an absence correlation with a `timespan` over five minutes lost its pending alerts on every restart or reload, and shorter ones fired early. A group holding only pending obligations, after its positive hits had aged out, was dropped as if it were empty. Restored obligations and deadmen now keep their deadlines and cancel windows; only the hits that opened them are bounded, so one opened by a hit further ahead of the wall clock than `max_future_skew` is still dropped. A restored tenant clock ahead of the wall clock, as one written on a host whose clock ran ahead would be, is now clamped to it like every other restored time, so it no longer fires deadlines early.

Pending absence groups are never evicted, but they counted toward `max_state_entries`, so once they filled it every event swept the whole store, logged the hard-cap warning, and evicted other correlations' windows, which then could not reach their thresholds. The same held per tenant under `daemon.tenancy.quotas.correlation_state`. Pending groups no longer count: `max_state_entries` bounds the other windows and `max_absence_entries` bounds the pending groups. `engine eval` and `engine daemon` now exit with code 3 when `max_absence_entries` is larger than `max_state_entries`; left at its default, the absence cap follows a lower `max_state_entries`, so a configuration that only lowered `max_state_entries` keeps working. Each deadline update also scanned every pending group of the tenant, so a heartbeat cost grew with the number of pending groups; it now takes logarithmic time, and the new `absence_index` benchmark shows the same cost at 1,000, 10,000, and 100,000 pending groups. Library change: `CorrelationConfig::validate` checks the two caps, and `WindowState::next_fire_at` returns a group's earliest deadline.

The daemon's idle tick advances a tenant's absence clock by the real time since a reference taken at the last batch. Every batch restarted that reference, even one whose events were older than the clock, so a source that kept sending stale records (a stuck replay or a lagging forwarder) froze the clock and absence correlations never fired. A batch now restarts the reference only when it moves the clock past the point the reference already reached, and stale timestamped events no longer move a tenant that follows the wall clock back to event time.

`value_sum`, `value_avg`, `value_percentile`, and `value_median` read `"NaN"`, `"inf"`, `"-Infinity"`, and `"1e999"` as numbers, so one such value made a window's sum or average NaN, which never fires, or infinite, which fires on every event. NaN and infinity are now skipped, including a chained child's group-key value, and `EventValue::as_f64` returns only finite numbers. A snapshot written while a window held such a value had `null` in its place, and loading it failed the whole correlation snapshot; such entries are now dropped and the rest restores.

A `value_count` window rebuilt its whole value store, copying and hashing every value again, whenever the stale entries left by repeated values passed a quarter of its distinct values. With a few large values held and one small value repeating, each rebuild copied all the large values for a few dozen repeats: 100 values of 64 KiB and a million repeats copied about 100 GB. A repeat now only renumbers the expiry queue, which never copies or hashes a value, so its cost does not depend on the size of the other values; the store is still rebuilt to release the space of expired values.
### The runtime placeholder budget covers a whole rule evaluation, a run-out no longer hides a detection, and filters are compiled once (#845)

The runtime placeholder budget applied to each `expand` match separately, so an array block over an event array of thousands of members gave every member a fresh budget, and `fieldref` comparisons were not charged at all: an array block comparing 10,000 members with a 10,000-value referenced field took 1.5 s per event in a release build. The budget now covers the whole evaluation of a rule against an event, every item, array member, and searched value included. An `expand` or `fieldref` item reads its placeholder or referenced field once per evaluation and every member reuses it (that event now takes about 30,000 steps), `fieldref` comparisons count against the budget, and a field-less item spends at most 4,096 steps on each event value it searches, so values that cannot match no longer use up the budget before the one that does. A value that no combination of the placeholder values can fit is rejected without spending a step, and `startswith` and `endswith` read only as much of the value as the longest combination, so a long tail or head no longer makes them run out.

A comparison that ran out did not match, and its `neq` form did not either, but an array block's `[none]`, a `not` inside an extended array block, and a filter condition with two `not` operators turned that miss into a match, so an event that inflated the arrays a filter reads could make the filter suppress the detection. A selection that ran out also never matched, so the same inflation hid a rule. A comparison that runs out is now undecided, and so is every negation over it. A rule whose condition is undecided fires, and its detection carries `"evaluation": "undecided_budget"`; a filter whose condition is undecided does not exclude the detection, which carries the same marker. The daemon counts these detections in `rsigma_eval_undecided_total`, by rule, and `engine explain` reports a leaf that ran out as `budget_exhausted`.

Loading a collection copied every filter's detections into each rule it targets, so 50 `rules: any` filters over 1,000 rules compiled 51,000 detections. Each filter is now compiled once and shared by the rules it targets (1,050 detections for that collection), and the daemon evaluates a shared filter once per event. With pipelines, a filter is still rewritten in the context of each rule it targets, and rules the pipelines treat alike share one compiled filter. A rule takes at most 64 filters: `rule validate`, `engine eval`, `engine daemon`, and the MCP `validate_rules` tool reject a 65th with `rule '<rule>' has more than 64 filters: filter '<filter>' is one too many`, and the `|windash` limit of 16,384 variants counts a rule's items and its filters' together, also for filters applied with `Engine::apply_filter`.

### OTLP intake bounds decoded memory, slow bodies, and each peer's share, record keys are always reserved, and a JSON syslog body cannot answer any header name (#844)

OTLP requests were decompressed and decoded as soon as their bodies arrived, with no limit on how many at once or on what decoding allocated. A 4 MiB request of empty `ResourceLogs`, attributes, or array items decodes into many times its size, because each item is its own allocation. Both transports now take one of 4 decode slots (`MAX_CONCURRENT_DECODES`) and 4 MiB of a shared 64 MiB decoded-bytes budget (`MAX_DECODED_IN_FLIGHT`) before a body is decompressed, give the slot back once it is decoded, and hold the bytes until its records are forwarded. A request with more than 200,000 repeated elements (`MAX_ELEMENTS_PER_REQUEST`: resources, scopes, records, attributes, entity references and their keys, and array and key-value list items at any depth) is refused before it is decoded and again from the decoded request, with HTTP `413` or gRPC `RESOURCE_EXHAUSTED`, and counted as `rsigma_otlp_errors_total{reason="too_many_elements"}`. Over gRPC, the request body withholds the frame that completes the message until those permits are taken, so tonic neither decompresses nor decodes outside them. `rsigma-runtime` adds `count_request`, `count_request_json`, `RequestCounts`, and `element_count`.

A resource attribute key repeated many times was copied into every record's event once per copy and charged once, so a request of 25,000 copies over 2,000 records kept a single-threaded runtime busy for 17.6 s in a debug build. A repeated key now counts once, with its last value, which is the one the event kept.

A body that trickled in held its share of the 64 MiB receive budget for as long as the client kept it alive, and one client could hold all of it. A body must now arrive within 30 seconds of its request starting (`MAX_RECEIVE_TIME`), or it is refused with HTTP `408` or gRPC `DEADLINE_EXCEEDED`, counted as `rsigma_otlp_errors_total{reason="receive_timeout"}`, and its budget released. Each peer may hold at most a quarter of the receive budget (`MAX_RECEIVING_BYTES_PER_PEER`, 16 MiB): the peer is the bearer token a request authenticates with, else its client IP address (the /64 network for IPv6), so collectors sharing a token or a proxy share one quarter. The HTTP listeners now give every request its peer address as an `axum::extract::ConnectInfo` extension.

A body map key or attribute named after a record field (`timestamp`, `observed_timestamp`, `severity_number`, `severity_text`, `trace_id`, `span_id`, `body`, or `@timestamp`) kept its name when the record left that field unset, so content could supply the timestamp, severity, or trace context a record lacked. Those names are now always reserved for the record, and such keys land at `attr.<key>`.

On a JSON syslog body, a top-level `syslog` array (or an object nested in arrays) could answer `syslog.hostname` and the other header names when the header had no such field, and the older names `hostname`, `timestamp`, and the rest held the body's own values. The whole `syslog` value now moves to `body.syslog` whatever its shape, every older name of a fixed header field (`hostname`, `syslog_hostname`, and the rest) moves to `body.<name>` whether or not the header has that field, and the header writes `timestamp`, `hostname`, `appname`, `procid`, `msgid`, `facility`, and `severity` as it does for a plain body. So every name of a header field holds the header's value or nothing. `syslog.timestamp` joins the default correlation timestamp fields after `@timestamp` and `timestamp`. A new `fuzz_syslog_header_lookup` target checks these names over fuzzed headers and bodies.

### Generated Sigma YAML no longer hangs its read-back check, and long keys and unusual tags read back as written (#843)

The checks that `rule draft`, correlation drafting, `rule tune`, `rule reverse`, and `ruleset build` run on the YAML they write counted its documents by iterating yaml_serde's document stream, which yields the same syntax error forever, so output that did not parse hung the command, and the MCP tool that called it, instead of failing. They now count with the new `rsigma_parser::count_yaml_documents`, which stops at the first document that fails to parse and refuses more than 1024 documents. `rule lint --schema` looped the same way on a file with a malformed document; it now stops there, and the lint pass still reports the syntax error. A CI step refuses new code that counts the iterator.

YAML readers do not read an implicit mapping key of more than 1024 bytes, and libyaml counts bytes, so the 1000-character limit correlation drafting used let a key of 998 two-byte characters through. The rule emitter, `rule draft`, `rule tune`, correlation exemplars, and the Fibratus backend's `labels` now write a key of 1024 bytes or more in the explicit `? key` form, so a long logsource key, selection name, custom attribute key, correlation alias, event key, or rule tag reads back. `rule reverse` and the MCP `reverse_convert` tool reject a field name longer than 256 bytes.

The emitter wrote a custom attribute's YAML tag as it was, so a tag holding a line break, `: `, `#`, `!`, a space, or a flow indicator produced YAML that failed to parse or read back as other keys. Tags are now percent-encoded outside the URI characters libyaml and PyYAML both accept in a tag. A nested mapping key that was itself a mapping, a sequence, or a tagged value was written in Rust's debug format; it is now written in YAML flow style. A detection field with an empty value list (`Field: []`) was written as `Field:`, which reads back as null, and a correlation alias with no rule mapping (`user: {}`) was written the same way and dropped on reading; both now keep their empty collection. A detection list that mixes plain values with mappings was written with each plain value as a nested list, which the parser rejects; each value is now its own list item. A multi-line value whose first line starts with a tab, such as a description, was written as a literal block libyaml refuses to read; it now carries an explicit indentation indicator.

`rsigma_parser::verify_emitted`, the check `ruleset build` used, is now public: it confirms that one emitted document reads back with the same kind, id, name, title, and custom attributes. `rsigma_convert::sigma_cli::emit_collection` runs it on every document and now returns a `Result`, so the MCP `convert_rules` tool and `backend convert --skip-unsupported` fail with an error naming the rule instead of handing sigma-cli a document that reads back differently. `rsigma_parser::push_yaml_key_value` writes one mapping entry with the explicit form for a long key, for code that writes Sigma YAML by hand. A new fuzz target, `fuzz_emit_roundtrip`, checks that emitted rules, correlations, and filters read back unchanged.

### Command enricher argv checks read shell, csh, and perl option groups and container `exec` options the way those programs do (#842)

The `command` enricher's argv check read a value-taking letter inside a shell's option group as taking the rest of the group. bash, dash, and busybox ash take its value from the next argument instead, so in `bash -euoc pipefail SCRIPT`, `bash -Oc extglob SCRIPT`, and `sh -oc errexit SCRIPT` the check saw no `-c` and let a `${detection.*}` or `${correlation.*}` reference into the script. A lone `-` or `+` before the script (`bash -c - SCRIPT`) was read as the script itself, leaving SCRIPT as `$0`, and `zsh --emulate sh -c SCRIPT` and every other long option a shell does not have were read as flags. The check now follows each shell's own reading: bash, dash, and ash take `-o` and `-O` values from the arguments after the group in order; zsh, yash, ksh93, and mksh take them from the rest of the group, and ksh93 and mksh skip one that starts with `-` or `+`; a lone `-` ends the options, and a lone `+` ends them in zsh and the ksh family and is skipped by the others; and `+s` turns reading the script from stdin off again. `sh`, `ash`, and `ksh` name several shells, so a reference is accepted there only where every one of them takes data. A shell's long options are limited to the ones bash and zsh document, and any other is unknown.

`tcsh -cf SCRIPT` and `csh -fcb SCRIPT` read the letters after `c` as its value and passed SCRIPT as data. Each `-c` now takes the next argument after its group as the command, whatever it starts with, and the last one wins; `-b` ends the options after its group, and `--` no longer ends them, because BSD `csh` reads it as an empty group. In `perl`, `-l` and `-0` took the rest of their group as their value, so in `perl -le CODE -e CODE` and `perl -0777e CODE -e CODE` the check saw no `-e` and read the second code as `@ARGV`. They now take only the digits attached to them (or, for `-0`, `x` and the rest of the group), and the group goes on.

`podman exec -l` or `--latest` names no container, but the check took the command as the container and the argument after it as the command, so `podman exec -l timeout 5 sh -c SCRIPT` passed SCRIPT as data. An attached `-eNAME=value` or `--env=NAME=value` was checked with the option still in front of the name (`-eBASH_ENV`, `--env=LD_PRELOAD`), so a reference could set a variable that loads code, including in a group such as `-ieLD_PRELOAD=...`, and a `-e` value without `=` that comes from a reference, which names the whole variable, was data. Both are now refused, as is a variable with an empty name and a command a wrapper would run that starts with `-`. Configs that put a reference in any of these places now fail at load.

At run time, the leading-dash check also refuses an event value that starts with an en dash, em dash, or horizontal bar (U+2013, U+2014, U+2015), which PowerShell reads as `-`, and its message names the value's first character. It decides whether the event value comes first by walking the argument's references, skipping environment references that render empty. The new `fuzz_command_argv_clusters` target checks the analyzer against readings of bash, dash, busybox ash, zsh, yash, ksh93, mksh, OpenBSD ksh, BSD `csh`, `tcsh`, and `perl`, written from each program's own argument loop: no reference one of them would run, or read as an option or an option's value, may be data.

### Shell completions (#832)

`rsigma completions [SHELL]` prints a tab-completion script for bash, zsh, fish, PowerShell, or elvish that covers every command group, subcommand, and flag, and the values of flags with a fixed set of choices. Without an argument it uses the shell named by the `SHELL` environment variable (PowerShell on Windows when `SHELL` is unset), and exits with code `3` when it cannot tell. The script is generated from the binary's own command definitions, so it matches the installed version and its compiled-in features.

### Verification commands pin the release workflow, the fuzz corpus comes only from trusted runs, and CI inputs are pinned (#831)

The documented `cosign verify` matched the signer with the unanchored pattern `github.com/timescale/rsigma`, which also accepts a signature from `timescale/rsigma-fork`, from any other workflow, or from any branch, and `gh attestation verify --owner timescale` accepted attestations from any repository of the organization. The README, installation, Docker, and home pages now pin the exact signer: the `docker.yml` workflow for images and the `release-binaries.yml` workflow for archives, at the `vX.Y.Z` release tag, with `--deny-self-hosted-runners` for attestations. Images verify with `--certificate-identity` for a pinned release or the anchored pattern `^https://github\.com/timescale/rsigma/\.github/workflows/docker\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$` for `latest`; update scripts and admission policies that use the old pattern. The install example verified a file name it had not downloaded and installed before verifying, the `SHA256SUMS` asset was undocumented, the images were described as tagged per commit, and provenance was described as SLSA Build Level 3 where GitHub artifact attestations provide Build Level 2. The docs catalogue check now rejects a documented verification command that is not pinned this way, and both release workflows verify their own output with the documented commands. `docker.yml` publishes only from a `vX.Y.Z` tag (a manual rebuild is dispatched from the tag and no longer accepts `ref` or `version` inputs) and moves `latest` only for the newest release; the release archive job refuses other tags.

The fuzz workflow restored each target's corpus from the newest artifact of that name whose run was on a branch called `main`, which a pull request from a fork's `main` branch could supply, and unzipped it as it was, symlinks included. `scripts/fuzz_corpus_restore.py` now takes the corpus only from a completed `schedule` or `workflow_dispatch` run of the fuzz workflow on the default branch of this repository, checks the download against the artifact digest, and extracts only regular files with plain names under file count and size caps; CI tests it. It tries a GitHub API call that fails with a server error, a rate limit, or a dropped connection up to four times, so one transient error no longer fails a fuzz job, and a job whose restore fails uploads no corpus, so it cannot replace the trusted corpus with the committed inputs alone.

`cargo-audit`, `cargo-nextest`, `cargo-llvm-cov`, `wasmtime`, and `cargo-fuzz` are installed at pinned versions, the ATT&CK bundle is fetched from a pinned commit and checked against its SHA-256, and the Dockerfile frontend, the TAXII live harness images, and the NATS and PostgreSQL test containers are pinned by digest. Dependabot now also tracks the docs site's npm packages, the TAXII harness images, and the MMDB fixture generator's Go modules. The crates.io rehearsal run no longer requests a publish token. `cargo audit` and `cargo deny` also run daily on `main`, and every ignored advisory, including `RUSTSEC-2026-0620` in `curve25519-dalek` 4 through `nkeys`, which has no fixed release yet, is listed with its reason and removal condition in the security reference.

The weekly fuzz workflow had failed on `main` since 2026-11-09, and fuzzing on this branch found more. Every failure but two was a real defect: the STIX marking harness counted an object's own creator as a third party, which TLP:AMBER+STRICT allows, and the formatter harness compared a file with one byte-order mark stripped against a range edit's result with none stripped. Validating an enricher or webhook config leaked a string for every templated header, `command` element, and `env` entry, so every config load and hot reload grew memory for good. With `apply_modifiers: first`, an encoding modifier hid an unresolved `${source.*}` placeholder in a value, so the rule compiled and matched the encoded literal; it now fails with the unresolved placeholder error, as it does without the pipeline. The `command` enricher's argv checks now follow the rendered command: an `=` inside a reference no longer makes a `sudo` or `env` argument an assignment (`sh${detection.{d=x}}` is the program they run), an environment reference that expands to nothing before an event value no longer hides that the value starts the argument, a value starting with `+` is refused for `sh` the way one starting with `-` is, since `sh` reads `+o` as an option, an option that takes a value at the end of the argv no longer sets the argument start past it, and a `--` taken as an option's value (`docker inspect -n -- web ${detection.x}`) no longer counts as the end of options. A TAXII SRV answer whose target is an `xn--` label that is not valid punycode is now skipped instead of kept as a target the client cannot form a URL for. Decoding a STIX model error leaked its type, extension key, or property name, so every malformed object in a parsed bundle or TAXII page grew memory for good. serde_json's `raw_value` feature, turned on by `rsigma-runtime` and by axum's `json` feature, made every JSON reader in the binary read an object whose first key is `$serde_json::private::RawValue` as the JSON text in its value: `{"$serde_json::private::RawValue":"{\"EventID\":1}"}` matched rules as `{"EventID":1}`, and such an object holding anything other than a string of valid JSON, at any depth, made the whole event unreadable, so it was dropped. The feature is now off in every build, so the key is an ordinary field. `rule fmt` took a carriage return without a line feed as part of the line, though YAML ends the line there, so it dropped or misplaced a comment that followed one; such a carriage return now ends the line, and the formatter also refuses output that adds or removes a comment. LSP range formatting of a mapping that fits on one line added a line break after it, so every request inserted another blank line, even when the mapping was already canonical; the edit now replaces the line alone. A JSONPath `extract` with nested filters or function calls took time that grows about threefold per level to compile, so an expression of a few hundred bytes could hold a source refresh or an enricher for minutes; JSONPath expressions nested more than 8 levels deep in brackets and parentheses now fail to compile. `FsStore` counted every entry of a store file in `LoadReport::versions_loaded` and the daemon's store load log, although entries that share a `modified` time are one version and only the last is kept, so the count dropped once the store was written back; it now counts the versions it keeps. The OTLP log converter checked `max_request_bytes` against an estimate of each event's size made before building it, and JSON escaping can make an event several times its estimate, so the events accepted from one request could pass the limit; an event whose built size passes it is now rejected along with the rest of the request. Library change: the `field` of `TemplateError` and of the template variants of `WebhookConfigError` is now a `Cow<'static, str>`, and `validate_template_namespace` takes `impl Into<Cow<'static, str>>`. In `rstix`, `ModelError::UnexpectedObjectType::expected`, `ExtensionDeserializeFailed::key`, `RequiredStringEmpty::property`, and `OpenVocabValueInvalid::property` are now `Cow<'static, str>`.

The audit trail's `max_entries` now holds on every recorded write: a write that takes the table past it evicts, in the same transaction, the oldest rows of the principals over their share. Rows used to pile up past `max_entries` until the next state save (30 seconds by default), although the docs called it a hard cap. The count-cap eviction warning is now logged at most once a minute, since a full table evicts a row on every write.

### STIX markings fail closed, RFC 2047 decoding is linear, stores keep every property and version order, and source parsing is bounded by the source's timeout (#830)

`MarkingResolver` permitted disclosure whenever it found no TLP level, so an object marked with a predefined TLP id whose definition the bundle left out (as `ParseOptions::interop_bundle()` and `Bundle::from_objects` allow), with a ref nothing resolved, or with a custom definition claiming an unknown TLP level could go to any audience. The nine predefined TLP 1.x and 2.0 ids now resolve from a built-in table, and a definition stored under one of them cannot change its level. A custom definition's TLP claim is read from the TLP 2.0 extension, a legacy `tlp` definition, or the level word of a `TLP:` name (`TLP:AMBER (partners only)` is AMBER). Markings on marking definitions apply transitively. A custom object's `object_marking_refs` or `granular_markings` entry that did not parse was dropped, so the object read as unmarked. `EffectiveMarking` gains `unrecognized_tlp_refs`, `invalid_marking_refs`, `is_resolved`, and `permits_disclosure`, and disclosure is refused while any marking is unresolved, unrecognized, or invalid. `permits_disclosure` now counts every granular marking, `effective_for_selector` adds the object-level markings to the granular markings that cover the selector (most restrictive wins, so a granular GREEN no longer lowers an object-level RED for that property), and granular selectors resolve against the object with its captured custom and extension properties. `MarkingResolver::permits_property_disclosure` checks one selector.

RFC 2047 decoding of `email-message` headers searched the rest of the header for each candidate word's `?=`, so a 1 MiB header that opens words without closing them took 27.6 s to decode in a release build; decoding is now linear (2.5 ms for that header) and its output is unchanged. A word whose bytes started with a byte-order mark lost that character, and one starting with `FF FE` decoded as UTF-16 whatever charset it named; the bytes are now decoded in the word's charset as written. Locating a JSON syntax error for a validation diagnostic was quadratic on a long line and is now linear.

`ParseOptions::deadline` stops a bundle, envelope, or object parse with the new `ParseError::DeadlineExceeded`; `FsStore` drops it. The TAXII client parses each objects page within its `timeout`, and parses other JSON responses over 64 KiB on the blocking pool. A dynamic source's `timeout` (default 30 s) now also bounds parsing its file, response, or stdout, and a TAXII source's value build: a parse past it fails that source with a timeout and `on_error` applies, a STIX bundle stops working at that point, and a TAXII poll whose build runs out of time keeps its pages and cursor. `MemoryStore` and `FsStore` treated the last version stored as the latest, so importing an older version again, as a repeated `taxii sync` can, made it current, brought back a revoked indicator, and grew the history on every repeat. Versions of an SDO, SRO, or custom object are now kept in `modified` order.

Stores kept only the typed fields of each object, so `MemoryStore`, `FsStore`, `taxii sync`, `taxii store`, and daemon enrichment from `--stix-store` lost custom `x_*` properties, top-level extension properties, and other unknown top-level properties, and granular markings on those properties no longer applied; TAXII envelope objects dropped them too. Writing a bundle also moved every captured property other than `x_*` into an invented `extension-definition--unknown` entry, and parsing removed the entries declaring top-level property extensions. A top-level property extension's entry now stays in `extensions`, bundles write every captured property back at the top level, and the new `Bundle::objects_with_extra_properties` gives each object with its captured properties on the object itself. Stores, `FsStore` files, and envelope objects keep that form; `Bundle::from_objects` hands a typed object's properties back to the bundle, so a store export serializes and resolves markings as the bundle it came from, and a replacing version brings its own properties. Also verified: a saved `email-message` reloads unchanged under the store's options for every fixture object, and the daemon reloads a `--stix-store` with a corrupt file beside new indicators. New fuzz targets `fuzz_rstix_marking` and `fuzz_rstix_store_load`, new modes in `fuzz_rstix_email_roundtrip`, and an `email_decoding` benchmark cover these paths.

### Output writes event data as inert text, URLs stay out of errors, tenants keep their own rule docs, correlations, and audit records, and MCP paths and routes are exact (#829)

`table` output wrote event and rule values as they were, so an ANSI escape sequence, a carriage return, a line feed, a C1 control, a Unicode line separator, or a bidirectional override in a matched value could rewrite the terminal or forge extra rows. Table cells from every command now write these characters as visible escapes (`\x1b`, `\n`, `\u{2028}`, ...), so each record takes one row. CSV and TSV keep values exact, quoted where needed, and escape the same way only when stdout is a terminal. JSON on a terminal also escapes the C1 controls, DEL, the separators, and the bidirectional controls as `\uXXXX`, which parse to the same value; piped JSON is unchanged. The human views of `rule lint` and `engine explain` escape rule and event text too.

The Markdown incident bundle interpolated incident ids, grouping selectors and values, entities, rule keys, titles, tags, ADS text, and risk entities as they were, so a value from an event could add headings, links, images, HTML, or code to the report. Every value is now written as literal text: line breaks become spaces, a character is escaped only where it could start or close markup (so identifiers, paths, hashes, and dotted field names are written unchanged), and code spans use a fence longer than any backtick run in the value. `rule doc --format markdown` and the scorecard Markdown table use the same escaper.

Webhook transport errors printed the rendered URL, which can carry secrets from `${ENV}` references, into the retry log, the DLQ `error` field, and the dropped-failure warning. HTTP request errors are now described by their kind and cause, and any part of the URL a cause still quotes is replaced by `<redacted>`; redirect failures no longer echo the `Location` header and lookup failures no longer name the host. HTTP enricher and HTTP source errors are reported the same way, and NATS URLs in daemon logs and NATS source errors are shown without credentials, query, or fragment.

An incident bundle resolved rule documentation across every ruleset, so a tenant's bundle showed the overlaid copy of a rule from a ruleset bound to another tenant. Bundles now read documentation only from the rulesets that evaluate the incident's tenant. `GET /api/v1/correlations/state` returned correlation definitions from rulesets bound only to other tenants; both correlation routes and the rules listing now share one visibility rule, `ruleset_visible_to`.

Audit retention trimmed the oldest rows of the whole table, so a token writing past `max_entries` evicted every other token's and tenant's records. `max_entries` is now a hard cap shared among principals (one token within one tenant): each keeps its newest rows up to a common share, a principal under the share keeps all of its rows, and the rows left over go to the most recently active principals, so a caller over its share evicts only its own rows and the table never holds more than `max_entries`. Audited writes are rate limited per token by the new `daemon.api.audit.rate_limit` (600 per minute by default, `requests: 0` turns it off): a refused write gets `429`, and the refusals of one window are recorded as one summary row with a `rejected` count. The audit sink is fed through a bounded queue that drops lines when full. New metrics: `rsigma_audit_evicted_total{reason}`, `rsigma_audit_rate_limited_total`, and `rsigma_audit_sink_dropped_total`. `daemon.dispositions.max_rules` now caps the rules each tenant counts, so one tenant cannot refuse another tenant's dispositions, and the new `daemon.dispositions.max_rules_total` (default 100000) caps the rules counted across all tenants, so the store stays bounded however many tenants send dispositions. A disposition refused at that cap is rejected with the reason `rule_cap_total` in `rsigma_disposition_ingest_errors_total`.

The MCP server answered a missing path behind a symlink out of `--rules-dir` with "cannot read" and the operating system's error, but an existing file there with an escape error, which told a caller which files exist outside the root. A missing path is now judged by its deepest existing ancestor with every symlink resolved, and gets the same escape error as an existing file when it would lie outside the root. `get_incident` and `get_incident_bundle` put the caller's id into the daemon URL as written, so an id with `..`, `?`, `#`, a backslash, or percent-escapes could reach another daemon route; ids are now limited to 1 to 128 ASCII letters, digits, `_`, and `-`, and the daemon client builds every URL from fixed route segments and refuses one that does not parse back to its route. A `--daemon-url` with a query or fragment is refused, its credentials stay out of hints, and the 401/403 hint names the minimal read permissions (`incidents:read`, `incident-bundles:read`, `risk:read`, `dispositions:read`, `silences:read`).

`rule lint --fix` looked up keys by the raw text between their quotes, so a rename of a single-quoted key with an escaped quote (`''`), a double-quoted key with escapes, or a block scalar key failed, and a key whose raw text matched another key's text could be picked instead. Fixes now find keys by the text YAML reads in every scalar style, rename the exact key span, and edit values through unique placeholder keys that are restored byte for byte.

Library changes: `rsigma_eval::ruleset_admits_tenant`, `rsigma_eval::ruleset_visible_to`, `RulesetEngines::rule_metadata_for_tenant`, `RuntimeEngine::rule_metadata_for_tenant`, `LogProcessor::rule_metadata_batch_for_tenant`, and `rsigma_runtime::egress::display_url`. `RulesetEngines::introspect_filtered_for_tenant` leaves out the rulesets a scoped reader may not see. `DaemonClient::route_url` builds a checked URL, and `DaemonClient::connect` refuses a URL with a query or fragment. `DispositionConfig::max_rules` applies per tenant.

**Breaking changes:** `rsigma_mcp::DaemonClient::get` and `post` take route segments (and query pairs for `get`) instead of a path string. `DispositionConfig` gains `max_rules_total` (default `DEFAULT_MAX_RULES_TOTAL`), so a literal must set it, and `IngestOutcome` gains `TotalRuleCapReached`.

New fuzz targets: `fuzz_terminal_escape`, `fuzz_markdown_escape`, `fuzz_mcp_confine`, `fuzz_incident_route`, and `fuzz_fix_key_rename`.

### Event fields resolve the same way everywhere, header and record metadata cannot come from content, feed values match literally, and value_count and risk windows count exactly (#828)

Several surfaces read an event field differently from the rule that matched it. A repeated logfmt, CEF, or syslog key matched on its first value while the retained event kept the last, and a CEF extension named like a header field (`name`, `severity`) replaced the header in the retained event. `event.<path>` selectors and `${detection.event.<path>}` templates walked nested objects only, so an event with both a flat `"actor.id"` key and a nested `actor.id` resolved to a different value than the rule matched. A key-value event now keeps the first value of a repeated key in every view, an extension never replaces a CEF header field, and the daemon counts the dropped keys in `rsigma_input_duplicate_fields_total`. Selectors and templates use the matcher's lookup (`rsigma_eval::json_field`): the literal dotted key first, then the nested path, following arrays and `name[N]` indices. Templates still read a numeric segment as an array index (`addresses.0`) when that finds nothing. A plain-text line is now the field `_raw` for rules too, as its retained event already showed. `engine tap --redact-fields` also redacts a top-level key equal to the whole path, which a rule reads first and which used to leak.

OTLP flattening wrote body map keys and attributes after the record's own fields, so a key named `timestamp`, `severity_text`, `trace_id`, or `span_id` replaced the record's value, and a key such as `resource.service.name` or `scope.name` supplied a resource or scope value the record did not carry. A body map key or attribute now keeps its name unless it collides: a record field the record writes (and `@timestamp` when it writes `timestamp`), any `resource.<name>` key or a `resource` map, and `scope.name`, `scope.version`, or a `scope` map with those members are kept under `attr.<key>`. Rules that read such a colliding key from content need the `attr.` name; every other key reads as before.

A JSON syslog body overrode the `syslog_*` header fields it named, and the plain and JSON body shapes used different names for the same header value. Both shapes now answer `syslog.timestamp`, `syslog.hostname`, `syslog.appname`, `syslog.procid`, `syslog.msgid`, `syslog.facility`, `syslog.severity`, and `syslog.sd.<id>.<param>` from the header only, and keep their older names (`hostname`, `<id>.<param>`, and the rest on plain bodies; `syslog_hostname`, `sd.<id>.<param>`, and the rest on JSON bodies). On a JSON body, a top-level `syslog.<field>` or `syslog.sd.<...>` key and the `<field>` and `sd` members of a `syslog` object move under `body.`, and a `syslog_<field>` or `sd.<id>.<param>` key moves only when the header writes that name, which it now holds. Other body keys stay where they are, and correlation windows are timed as before.

Values expanded from `${source.*}` into pipeline variables kept their Sigma wildcard meaning, so a watchlist or feed entry of `*` matched every event, `?` matched any character, and a UNC path like `\\host\share` lost a backslash. Every value spliced in from a source is now escaped so it matches only identical text; a source declares `wildcards: true` to supply patterns. STIX and TAXII sources already escape their arrays, so their values are spliced in as built, and they reject `wildcards: true`.

A `value_count` window kept one entry per event, so repeats of one value filled the per-group cap (10,000 by default) and pushed distinct values out while they were still inside the window, and the distinct count was rebuilt on every event. Each window now keeps every distinct value once with the newest time it was seen, so the cap bounds distinct values and a repeat costs nothing, and the distinct count no longer rescans the window: 1,800 distinct values per window run at about 660K events/s instead of 57K, at about 85 bytes per distinct value instead of 93 bytes per event, and 240 values per window take about 89 bytes per value. Counts stay exact whatever the value hashes. Temporal and absence windows store hits in the same second once. Entries the cap drops while still in the window are counted in `rsigma_correlation_window_truncated_total` and logged at most once a minute of event time, naming the correlation.

Risk aggregates were kept in buckets `window / 1440` seconds wide on windows over 1440 seconds, so on a `24h` window a contribution could keep counting for up to a minute after it passed the window edge. Each entity now keeps its risk sum and contribution count per second with contributions, and the newest contribution time of each tactic and source, so every aggregate drops a contribution on the second it leaves, for any window length. The risk snapshot moves to version 4; version 3 buckets still restore, each counting until its newest contribution leaves, as before.

Library changes: `rsigma_eval::json_field`; `KvEvent::new_counted` and `event::visit_flat_field_keys`; `input::SyslogEvent`, the `EventInputDecoded::Syslog` variant for a plain-body syslog line, and `parse_line_counted`; `DistinctValues`, now the payload of `WindowState::ValueCount`; `WindowState::truncate_oldest` returns the entries it dropped; `take_window_truncations` on `CorrelationEngine`, `SchemaRouter`, and `RulesetEngines`, and `RuntimeEngine::take_correlation_window_truncations`; `DynamicSource::wildcards` and `DynamicSource::escapes_values`; `TemplateExpander::expand` escapes spliced values and `TemplateExpander::expand_with_sources` honours `wildcards` and `escapes_values`; `Selector::Event` holds the field path as written; `risk::SliceSnapshot` and the version 4 `EntitySnapshot` fields; and the no-op `MetricsHook::on_input_duplicate_fields` and `on_correlation_window_truncated`.

### Project config files cannot run sigma-cli, overwrite version-control files, or choose the state database, alert-pipeline, or risk files (#827)

`backend build` handed sigma-cli the `target`, `format`, `pipelines`, and `options` of any group, including a group or `convert.defaults` from a project config file (`./rsigma.yaml`, `./rsigma.yml`, `.rsigmarc`), so building in a cloned repository ran pySigma backends and pipelines the repository chose. Such a group now fails with exit `3` before sigma-cli is spawned, in `build` and `build --check`, unless the operator passes `--allow-delegation`, sets `convert.allow_delegation: true` in an operator layer, or sets `RSIGMA_CONVERT__ALLOW_DELEGATION=true`. Native targets are unaffected. `config validate` and `config show` list the groups under `refused_delegations`.

Outputs a project file names (`eval.output`, `backtest.findings`, `scorecard.report`, `convert.*.output` and its manifest, `rulesets.*.output`) could be written into `.git`, such as `.git/config` or a hook, and could replace any existing file in the project. They are now ignored with a warning when they lie in `.git`, `.hg`, or `.svn` (in any letter case, and on Windows with trailing dots or an alternate data stream), in a Git repository directory under another name, or in the target of a `gitdir:` pointer. An existing file is replaced only when it is an earlier run's output: a file next to a `backend build` manifest, a directory holding a `ruleset build` lockfile (under any group or ruleset name, so renames keep working), and for `eval.output`, `backtest.findings`, and `scorecard.report` a file whose content is rsigma results (empty, a table, CSV, or TSV with the `engine eval` header, or JSON values that are each a detection, correlation, or rsigma OCSF finding, tolerating a cut-off last value) or a scorecard report, or whose SHA-256 rsigma recorded in `$XDG_STATE_HOME/rsigma/artifacts`. Committed outputs regenerated in CI and outputs an interrupted run left half-written are therefore replaced, while source files, dotfiles, and documents are not. Anything else fails with `refusing to replace <path>`; `global.allow_project_overwrite: true` in an operator layer lifts the rule. A dangling symlink inside the project that points outside it used to count as inside, so `eval.output`, `backtest.findings`, `scorecard.report`, or a ruleset output could create a file outside the project through it; a symlink now resolves to its target even when that target does not exist.

Project outputs are also checked again when they are written, and written through directories held open from the project directory down (directory descriptors on Unix, handles that block renames on Windows), so a directory swapped for a symlink after the check cannot redirect the write, and a symlink or hard link at the output is replaced rather than written through. `ruleset build` holds its output directory and generated subdirectories open the same way for every build, and `rule lint --fix` and `rule fmt --write` write the files a directory walk found through directories held open below it.

A project file can no longer set `daemon.state.db` at all, since a database a checkout ships could carry triggers or altered tables, nor `daemon.alert_pipeline`, `daemon.risk`, `daemon.api.tls.cert`, `daemon.api.tls.key`, `daemon.stix_store`, or `daemon.stix_store_allow_custom`. `engine daemon --state-db` now refuses a database that holds a trigger, a view, an extra index on an rsigma table, or an rsigma table defined differently from the ones rsigma creates, or whose `-wal`, `-shm`, or `-journal` file is a symlink, opens it with `PRAGMA trusted_schema = OFF`, and counts an audit insert that writes no row as a write failure.

NATS subject overrides in alert-pipeline and risk files, from any layer, must now be literal subjects: no `*` or `>` token, no empty token, and no whitespace (`validate_nats_subject_template` in `rsigma-runtime` enforces this for every publish subject, including sink subjects). When a NATS sink publishes to the server the daemon reads from, an override may not overlap the input subject, a `nats_tenants` subject, or everything for a subject-less input, at startup and on reload.

The `.rsigmarc` walk now stops at the root of a checkout (a directory holding `.git`, `.hg`, or `.svn`), so nothing above a repository is read. `.rsigma-lint.yml` discovery for `rule lint` and `rule doc` stops after `$HOME` and at a filesystem boundary, and for a relative path still stays below the working directory; a lint config found above the checkout being linted, such as one shared by several repositories, is skipped with a warning when another account could have written it, while one inside the checkout is used like the rules it lints. `LintConfig::find_in_ancestors` in `rsigma-parser` stops after the home directory and at a filesystem boundary, and the language server reads a discovered lint config only from inside an open workspace folder. The new `fuzz_project_files` target covers the `gitdir:`, manifest, lockfile, output-content, and SQL checks.

### Command enricher argv checks, Host validation with anonymous permissions, OTLP and event intake limits, bounded HTTP enricher cache, enrichment circuit breakers, and proxy-aware egress checks (#826)

The `command` enricher's check that keeps `${detection.*}` and `${correlation.*}` values out of code failed open for several argv shapes: grouped short options (`node -pe`), option values before the code flag (`osascript -l JavaScript -e`, `ruby -C dir -e`, `lua -l mod -e`), wrapper long options and assignments (`sudo --user x`, `sudo VAR=1`, `flock -w 5`, `chroot --userspec x`, `env -`), attached values (`env -S...`, `--split-string=`, `--source=`, `--expression=`), and options or sub-commands before a `jq`, `yq`, or `awk` program (`--args`, `--argfile`, `yq eval`, `gawk -i inplace`). The argv is now read with each known shell's, interpreter's, and wrapper's own option grammar, wrappers are followed into the command they run, and a reference may appear only where the receiving program takes data. An option or sub-command of a known program that the grammar does not cover, an option or operand a wrapper reads itself (a `sudo` user, a `timeout` duration), and environment variables that load code (`PATH`, `LD_*`, `BASH_ENV`, `PYTHON*`, `NODE_*`, `PERL*`, and similar, in `env` and as `NAME=value` arguments) are refused too, and `ssh`, `script`, `parallel`, `systemd-run`, `nsenter`, `unshare`, `firejail`, `bwrap`, `runas`, `mshta`, `cscript`, and `wscript` take no reference at all. Configs that put a reference in any of those places now fail at load. The leading-dash check honors only a `--` of the program that receives the value, not one belonging to a wrapper or a shell script's `$0`, and lets option values such as `jq --arg name VALUE` through. A command that writes more than 10 MB to stdout is now stopped as it writes. `docker`, `podman`, `nerdctl`, `kubectl`, and `oc` are read the same way: their read-only sub-commands take data, `exec` is followed into the command it runs (with `-e`/`--env` under the environment variable rules), and any other sub-command takes no reference. The new `fuzz_command_argv` target checks that no loading argv puts a reference outside a data position.

Any `daemon.api.auth` block made a non-loopback API listener accept every `Host` header, even when `anonymous_permissions` left routes open to a DNS-rebinding page. Such a listener now accepts only the hosts an unauthenticated one does, and `--api-allowed-host '*'` is refused with `anonymous_permissions`.

OTLP intake: the OTLP/JSON record count before decoding now reads an object written as an array of its fields by position, as decoding does, and `POST /v1/logs` also checks the decoded request against `--otlp-max-records`. Each resource's attributes are measured exactly once and every record under attributes over the 1 MiB event limit is rejected without building it, and bytes built for rejected records now count against the 64 MiB request budget. Conversion yields to other tasks every 64 records or 256 KiB, and HTTP bodies decode on the blocking pool. A request now takes one of the 16 shared OTLP slots only once its body has arrived and been decoded, so slow senders hold none, and one that waits more than 2 seconds for a slot is refused with HTTP `503` (`Retry-After: 1`) or gRPC `UNAVAILABLE`, counted as `rsigma_otlp_errors_total{reason="busy"}`. The bytes of bodies being received are bounded too: every chunk is charged to a 64 MiB budget shared by both transports as it arrives and released once the request is decoded, and a chunk that does not fit within 2 seconds gets the same busy answer. An OTLP/HTTP body is refused with `413` as soon as it declares or sends more than 2 MiB, and one that fails to arrive is counted as `body_read`. `fuzz_otlp_logs_json` now requires the count to equal the decoded record count.

`POST /api/v1/events` checks a body for an over-long line without copying it, then frames and forwards it 64 KiB at a time, yielding between pieces, instead of holding every line in memory first. A `unix://` input reads at most 1,024 connections at once.

The `http` enricher's response and `miss_status` caches now hold at most `cache_max_entries` entries (default 10,000) and `cache_max_bytes` of response bodies (default 64 MiB), evicting the least recently used entry, skip a response larger than a sixteenth of the byte budget, key entries on a SHA-256 digest of the request, and drop expired entries on every insert and lookup, so a stream of requests built from distinct event values stays bounded.

Enrichment: each `http`, `dns`, `command`, and bespoke enricher now has a circuit breaker that does not depend on the request. After 10 timeouts or fetch failures within 30 seconds it fails that enricher's calls fast under `on_error` for 30 seconds, then lets one probe through and closes when it succeeds (`circuit_breaker` with `failures`, `window`, and `cooldown` in the enrichers file; `failures: 0` turns it off), reported by `rsigma_enrichment_circuit_open` and `rsigma_enrichment_circuit_opens_total`. `max_concurrent_enrichments` now bounds calls to those enrichers rather than results, one enricher may hold at most `max_concurrent_per_enricher` of them (default: the pool divided among them), and a call waits at most `queue_timeout` (default: the enricher's timeout) for a free slot, then gets its full timeout. The daemon delivers each batch of detections, and acknowledges its events, as soon as its own enrichment finishes instead of in arrival order; the detections of one event keep their order, and `ordered_delivery: true` restores arrival order across batches. Library additions: `Enricher::calls_out`, `EnrichmentPipeline::with_max_concurrent_per_enricher`, `EnrichmentPipeline::with_circuit_breaker`, `EnrichmentPipeline::with_queue_timeout`, `EnrichmentPipeline::with_ordered_delivery`, `EnrichersFile::queue_timeout`, `EnrichersFile::ordered_delivery`, `CircuitBreakerConfig`, `MetricsHook::on_enrichment_circuit`, `HttpResponseCache::bounded`, `HttpResponseCache::insert_sized`, `CacheKey::digest`, `LogRecordConverter::next_record`, `LogRecordConverter::spent_bytes`, and `LineFramer::has_too_long_line`.

Egress: with `HTTPS_PROXY`, `HTTP_PROXY`, or `ALL_PROXY` set, the egress policy checked only IP-literal URLs and redirect targets, and `rsigma taxii sync`, OTLP sinks, and the `rule lint` schema download did not apply it at all, because the TAXII client's address filter turned proxies and redirects off. HTTP sources, HTTP enrichers, webhooks, OTLP sinks, TAXII sources, `rsigma taxii sync`, and CLI downloads, including the `rule lint` schema, now route through the proxy the environment names (with `NO_PROXY` hosts going direct) and check each destination before the proxy sees it: IP literals, cloud-metadata host names such as `metadata.google.internal` (refused with or without a proxy), and hosts that resolve locally to a denied address are refused, while the proxy's own address stays reachable. Redirects are followed one hop at a time with the same check per hop, credentials are dropped when a redirect leaves the original origin, and the TAXII client never follows a redirect from HTTPS to HTTP. OTLP gRPC sinks dial only permitted addresses. Library additions: `ProxyRoutes`, `EgressPolicy::check_destination`, `EgressPolicy::check_destination_blocking`, and `EgressDenial::CloudMetadataHost` in `rsigma-runtime`, and `TaxiiClientConfig::proxies` and `TaxiiError::Redirect` in `rstix`.

### Runtime `expand` placeholders, `fieldref` and array matching across eval and backends, continuous aggregates, and JSON numbers (#825)

A `|expand` placeholder that no pipeline resolved was filled from the event with an empty string when the field was missing, `null`, an object, or an array. With `contains`, `startswith`, or `endswith`, the empty needle matched every value, so a `not` filter such as the SigmaHQ Certighost rules' `Attributes|contains|expand: '%known_cdcs%'` suppressed every hit, and a selection such as `proc_creation_win_userdomain_variable_enumeration`'s matched every `echo` command line ([sigmacatch#129](https://github.com/frack113/sigmacatch/issues/129)). An unresolved placeholder now makes the item not match, as `fieldref` does for a missing field. Numbers and booleans resolve to their text, a present empty string resolves to itself, and an array field resolves to each of its strings, numbers, and booleans at any depth, so the item matches when any value does; with several array placeholders every combination is tried, matched without building the combinations, so no size limit changes the result. `|expand|neq` matches an unresolved value. Field-less items such as `'|contains|expand': 'run %user%'` resolve from the event and search every event value, where they never matched before.

`|fieldref` now reads both fields the same way: each side's strings, numbers, and booleans at any array depth, compared as text, and the item matches when any value of one field satisfies the operator against any value of the other. This replaces whole-value equality: `["a", "b"]` against `["b", "c"]` and a scalar against an array that contains it now match, `[]` against `[]`, two `null` fields, and two equal objects no longer match, the substring operators accept an array referenced field, and `|fieldref|cased` compares text, so `5` equals `"5"`. The `neq` forms invert accordingly.

Matching several array placeholders in one value walks the template along the value, one pass per placeholder, so four placeholders of 128 values take under 2,000 steps against a command line where their combinations would number 268 million. Each runtime placeholder match now also counts its steps against a budget, `--runtime-placeholder-budget` on `engine eval` and `engine daemon` with the `eval.runtime_placeholder_budget` and `daemon.engine.runtime_placeholder_budget` config keys (default 1,000,000 steps), and `Engine::set_runtime_placeholder_budget` in the library. A match that runs out does not match, and neither does its `neq` form, so an event that inflates the arrays a filter reads makes the filter fail open instead of suppressing the detection. `engine eval` names each rule that ran out on stderr, and the daemon logs it and counts it in the new `rsigma_runtime_placeholder_budget_exceeded_total` counter. A placeholder's automaton is now built once per event instead of once per event value.

Loading a rule that still has runtime placeholders after the pipelines ran now prints a warning naming the rule and its placeholders: `engine eval` on stderr (silenced by `-q`), the daemon on every load, with the new `rsigma_runtime_placeholder_rules` gauge, and `rule validate`, which gains a `Runtime placeholders:` line (listed with `-v`, and in `summary.runtime_placeholders` of the JSON envelope). `--runtime-placeholders <allow|warn|reject>` on `engine eval`, `engine daemon`, and `rule validate`, with the `eval.runtime_placeholders` and `daemon.engine.runtime_placeholders` config keys, silences the warning or refuses such rules as compile errors: `engine eval` and `rule validate` exit `2`, the daemon refuses the load at startup and keeps the current rules on reload. The MCP `validate_rules` tool reports the count and the rules, and `evaluate_events` returns a warning per rule.

Two lint rules: `expand_without_placeholder` (warning, safe fix) flags `|expand` on values with no placeholder, and `unresolved_placeholder` (warning) reports each `|expand` item whose placeholders the supplied pipelines leave for match time. The second runs only with pipelines, from the new `rule lint -p/--pipeline` or a `pipelines:` list in `.rsigma-lint.yml` (paths relative to the config file), in the CLI, the MCP `lint_rules` tool, and the language server.

Conversion reports a rule with unresolved placeholders with the new `ConvertError::UnresolvedPlaceholder`, once per rule and before any backend-specific check, naming the placeholders and where they occur (field and selection, keyword item, or the filter rule that added them), instead of an unrelated keyword or array error or `backend does not support modifier`. `--skip-unsupported` skips such rules. For targets delegated to sigma-cli, a rule with unresolved placeholders fails before sigma-cli runs when no pipeline is passed (some pySigma versions emitted the placeholder as literal text), and a rule that uses `fieldref` gets a warning that the target's own field comparison applies; MCP `convert_rules` returns these under `errors` and `rule_warnings`.

The Fibratus backend now knows each field's type, from a table generated from the pinned Fibratus field catalogue (`scripts/fibratus-field-types.py`) and checked against it in the Windows engine test. `fieldref` renders by field type: `(B != '' and A ~= B)` for two strings, `(B != 0 and A = B)` for numbers of the same width, Fibratus's list operators where they compare element by element, and a rejection for exact equality involving a list field, a list against a string except for case-sensitive `contains`, and fields of different types. String matchers on a list field such as `dns.answers` use the list forms (`iin`, `imatches`, `icontains`, ...), which match any element, `exists` and `null` test for an element, and `re`, `cidr`, numeric, and boolean matchers on a list field are rejected. A negated parenthesized group no longer gets a second pair of parentheses. The LynxDB backend keeps rejecting `fieldref`, with an error that explains that LynxDB reads JSON arrays as null, and its new `array_fields` option (and pipeline state key) rejects rules that match on fields declared to hold arrays.

The PostgreSQL backend now matches every value matcher and `fieldref` the way the evaluator does. In JSONB mode a field holding an array matches when any scalar in it matches, at any depth, a dotted path that crosses arrays visits every element and a key equal to the whole path wins, and numbers and booleans match string values as the evaluator prints them; numeric and boolean comparisons read numeric strings, `inf`, and floats as the evaluator does. String values keep the plain `->>` predicate, so an expression index on it still applies, and an integer JSON number in the `i64` range is matched without a subquery. Positional indexes no longer match a scalar, and array blocks treat a scalar as one member and a missing value as none and accept field-less items and keywords in the body. `fieldref` compares every value of both fields as text in both storage modes, which also fixes `fieldref|cased` between columns of different types. The new `array_fields` option (and pipeline state key) declares `jsonb` or array columns in column mode, which then match the same way. The `continuous_aggregate` format moves predicates that need a subquery into `IMMUTABLE` helper functions emitted before the view, so TimescaleDB accepts every rule. JSONB mode needs PostgreSQL 12 or later. String, boolean, and IPv4 `cidr` matchers on a top-level field or an `array_fields` column test values other than strings with SQL/JSON path predicates (`jsonb_path_exists` with `like_regex`), so a rule made of them keeps parallel workers: on one million rows such rules run three to five times faster than through a subquery and stay below the JIT thresholds. Numeric comparisons, `re`, string patterns that can match a number's text, IPv6 `cidr`, dotted paths, and `fieldref` keep a correlated subquery, since no path predicate matches them exactly, and a rule that holds one runs without parallel workers; on large tables its cost estimate passes the JIT thresholds, so the docs recommend `jit = off` for the role that runs detection queries.

PostgreSQL refuses a regex repetition bound above 255 and RE2 (Fibratus and LynxDB) a count above 1000, also as a product of nested counts, so rules such as SigmaHQ's `proc_creation_win_csc_susp_parent` (`[^\\]{1,256}`) and `proc_creation_win_powershell_abnormal_commandline_size` (`.{1000,}`) failed at query time. The backends now rewrite such repetitions into equivalent forms, nested for PostgreSQL and sequential for RE2, which match the same strings.

The Fibratus backend now tests `re`, `cidr`, and wildcard values with a literal `*` or `?` on list fields element by element through `foreach`, matches booleans on list fields against the strings rsigma reads as booleans, and renders exact and case-insensitive `fieldref` between a list field and a string field with `foreach`. Because Go reads an IPv4-mapped IPv6 address as IPv4, an IPv4 network skips list elements with a `:`, and an IPv6 network that holds mapped addresses is rejected on list fields. Numbers on list fields and exact `fieldref` between two list fields stay rejected, with errors that say why.

Filter rules are now merged into the rules they target before the processing pipelines run in `Engine` and `CorrelationEngine`, as conversion and pySigma already did. A filter used to be applied to the compiled rules after the pipelines, so field mappings and placeholder pipelines never reached its fields: a filter written against Sigma field names never suppressed on mapped events, and its placeholders were left for match time. `rule validate` and MCP `validate_rules` now also apply filter rules.

JSON event numbers are read the way PostgreSQL `jsonb` stores them: `-0.0` reads as `0`, and a number written with an exponent that leaves no fractional digits, lies above 2^53, and fits an `i64` (`9.007199254740993e15`) reads as that exact integer instead of the rounded float. The new `rsigma_eval::event::parse_json` implements this, and `engine eval`, the daemon and runtime inputs, `rule explain`, `rule draft` and `rule tune`, `classify`, and MCP `events_path` use it. `rsigma-eval` now enables serde_json's `float_roundtrip`, so floats parse correctly rounded in every build. The new `fuzz_parse_json_event` target checks that `parse_json` accepts exactly what serde_json accepts.

New library APIs: `Engine::set_runtime_placeholder_budget` (also on `CorrelationEngine`, `SchemaRouter`, `RulesetEngines`, `UnitEngine`, and `RuntimeEngine`) with `runtime_placeholder_budget_exceeded_total`, `runtime_placeholder_budget_exceeded_rules`, `BudgetRunOut`, and `matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET`, `PostgresBackend::array_fields`, `CompiledRule::runtime_placeholders` and `runtime_placeholder_rule`, `RuntimePlaceholderRule`, `rules_with_runtime_placeholders` on `Engine`, `CorrelationEngine`, `SchemaRouter`, and `UnitEngine`, `Engine::set_reject_runtime_placeholders` (also on `CorrelationEngine`) with `EvalError::RuntimePlaceholder`, `error::format_placeholders`, `lint::unresolved_placeholders`, `SigmaString::expand_placeholders`, `rsigma_parser::finalize_external_warnings`, `LintConfig::pipelines`, `RuntimeEngine::set_runtime_placeholder_policy` with `RuntimePlaceholderPolicy`, `ConvertError::UnresolvedPlaceholder`, `sigma_cli::review_delegated_rules`, and `LynxDbBackend::from_options`. `EngineStats` in `rsigma-runtime` is now `#[non_exhaustive]` and gains `runtime_placeholder_rules`; build it through `RuntimeEngine` rather than a struct literal.

### OTLP records decode as JSON, chained value correlations aggregate, ruleset `when` follows schema aliases, and CEF and logfmt keep UTF-8 intact (#824)

The daemon decoded OTLP records with the configured `--input-format`, although the OTLP receivers flatten every record into JSON. Under `plain`, `logfmt`, `cef`, or `syslog`, OTLP records lost their fields or failed to parse, so field-based rules never matched them. `RawEvent` now carries a `format` hint that the OTLP/HTTP and OTLP/gRPC receivers set to JSON, and `LogProcessor::process_batch_with_formats_detailed_for_tenants` decodes each line with its hint, falling back to the configured format. Lines from stdin, HTTP, NATS, and Unix sockets keep the configured format. The raw-stage tap captures only lines the configured format decodes the same way, so a raw fixture still replays with `--input-format`.

A correlation over another correlation fed the child's firings into `value_count`, `value_sum`, `value_avg`, `value_percentile`, and `value_median` windows as plain counts, which those windows ignore: such a parent never aggregated a value, and one with only an upper bound (`lt`/`lte`) fired on its empty window. A parent now takes its `field` value from each child firing's group key, and a parent's `group-by` resolves its `aliases` for the child, which the chain ignored before. A parent that needs a group-by or condition field the child does not group by is rejected at load, where before it silently never fired, and the new `chained_correlation_field_missing` lint rule (error) reports it within a file and across a linted directory. A window nothing has contributed a value to never satisfies a condition, on the direct and the chained path, so `value_count` with `lt: 3` no longer fires on events that lack the field. Collections with such a parent now fail to load and need the field added to the child's `group-by`.

Ruleset `when` bindings compared schema names exactly. ECS events with `host.os.type` or `winlog.channel` classify as `ecs_windows` or `ecs_linux`, so a ruleset bound to `ecs` skipped them and counted them as skipped. `when` now resolves schema aliases the way routing does: the built-in ECS specializations alias to `ecs`, `routing.aliases` from `--schema-config` count too, and chains are followed, in `engine eval` and the daemon, for single events and batches. The new `SchemaAliases` type holds the relation, `SchemaClassifier::with_aliases` and `satisfies` expose it, schema routing follows alias chains to the first bound schema, and `validate_schema_config` reports alias cycles.

The CEF header and extension unescapers and the quoted logfmt parser pushed each byte as a `char`, so every non-ASCII character arrived as several Latin-1 characters, a quoted logfmt value differed from the same value unquoted, and rules with non-ASCII values never matched those formats. Unescaping now works per character. `fuzz_input_formats` checks that any UTF-8 text escaped for CEF or quoted logfmt parses back unchanged, and the new `fuzz_correlation_chain` target checks chained correlations of every type, including that one-at-a-time and batch processing agree.

### PostgreSQL literals read the same under every server setting, and hunt queries stay read-only and time-boxed (#823)

The PostgreSQL backend escaped only single quotes in string literals. With `standard_conforming_strings` off, a backslash in a plain constant starts an escape, so a value such as `C:\Temp\` or `x\' OR 1=1 --` read differently from what the rule said, failed the query, or ended the constant early. Every literal the backend generates (values, `LIKE` patterns, regexes, keywords, correlation rule names, and JSONB keys) now renders as an `E'...'` escape string constant with backslashes doubled when it holds a backslash, and as a plain constant otherwise. The fixed numeric and CIDR patterns use `[.]` instead of `\.`. Generated SQL for values with backslashes, `%`, or `_` changes accordingly, and the new public `backends::postgres::string_literal` renders a constant the same way.

In a pipeline `query_expression_template`, `{rule.title}` and `{rule.id}` now render for where the template places them: a `'...'` or `E'...'` constant, a quoted identifier, or a comment. Placed in SQL code, in a `'...'` constant when the value holds a backslash, or where the value could end a block comment or dollar-quoted constant, they fail conversion with the new `ConvertError::InvalidQueryTemplate`. Templates that put the metadata outside a constant or comment, or that put a title with a backslash in a `'...'` constant, need `E'{rule.title}'` or a comment instead.

`hunt run` relied on the session's `default_transaction_read_only`, which an earlier query in the same session could switch off, and accepted any output that started with `SELECT`, including a pipeline template. Each rule's query now runs in its own `READ ONLY` transaction with `SET LOCAL statement_timeout` and is rolled back afterwards, so a setting one query changes cannot carry over to the next. The session sets `standard_conforming_strings = on` and checks it with `SHOW`, failing the hunt if it did not take effect. A pipeline that sets `query_expression_template` for a rule, directly or through `query_expression_placeholders`, now fails the hunt with exit code 2 for both `--emit events` and `--emit sql`. `--timeout` also bounds connecting (TLS handshake and authentication included) and is the default `connect_timeout`, and each query has a client-side deadline five seconds past it. A connection to a non-local host that ends up unencrypted under the default `sslmode=prefer` prints a warning, the new `--tls-ca` flag verifies an archive whose certificate a private CA signed (which before could only be reached in plaintext), and a failed TLS handshake now says why.

The PostgreSQL engine tests now run every case and the SigmaHQ corpus with `standard_conforming_strings` on and off, new engine cases cover backslashes before quotes, trailing backslashes, and regex escapes next to quotes, and the new `fuzz_postgres_literal` target checks that generated constants decode back to their value under both settings.

### Config discovery checks file ownership, project files cannot name downloads, and dynamic NATS sources use the operator's TLS and credentials (#822)

On Windows the system config was read from `/etc/rsigma`, a path relative to the current drive that any user can create. It now lives in `%ProgramData%\rsigma`, read from the `ProgramData` known folder, and `rsigma config path` prints every location it searched (to stderr in text mode, as `searched` in JSON) with whether each file was loaded, missing, or skipped.

System, user, and project config files were read without checking who wrote them, and the `.rsigmarc` walk went all the way to the filesystem root. A discovered file is now read only when it and its directory belong to the invoking user or an administrator (root on Unix; Administrators, SYSTEM, or TrustedInstaller on Windows) and, on Unix, are not writable by their group or by other users, with a user private group accepted. On Windows a system or user config file must also not grant write access to another account. A file that fails is skipped with a warning that names the reason, and `config validate` and `config show` list it under `skipped_files`; `--config` still reads a file as given. The `.rsigmarc` walk now stops after `$HOME` and at the boundary of the filesystem it started on.

A project config file could set `coverage.atomics`, `coverage.baseline`, `visibility.mapping`, `scorecard.metrics`, or `hygiene.metrics` to a URL, which the CLI then downloaded. Those keys are now protected when their value is an `http://` or `https://` URL and come from a project file: they are ignored with the usual warning, while local paths stay allowed. Every download of those inputs follows the daemon's default egress policy, so a URL, a hostname that resolves to, or a redirect that leads to a link-local or cloud-metadata address is refused before anything connects to it. A build without the `daemon` or `ocsf` feature refuses URL inputs with a rebuild hint.

Dynamic `type: nats` sources, their push subscriptions, and the `rsigma.control.resolve` control subject connected with default options, ignoring `--nats-require-tls`, the client certificate, and the daemon's NATS credentials, and the control subject never reached a server because its URL was never set. They now connect with the same settings as the NATS input and sinks, a server that does not offer TLS fails under `--nats-require-tls` before any credential or subscription is sent, and the control subject listens on the server of a `nats://` input. A disposition pull source uses the same settings. `pipeline resolve` and `rule validate --resolve-sources` gain the `--nats-*` flags and their environment variables. In `rsigma-runtime`, `DefaultSourceResolver::with_nats_config` and `set_nats_config`, `SourceResolver::nats_connect_config`, and `NatsConnectConfig::connect_to` are new, `sources::nats::resolve_nats_initial` takes a `NatsConnectConfig` first, and `sources::refresh::nats_control_loop` takes a `NatsConnectConfig` in place of a URL.

### Rule directories load each file once and stay inside the directory, and windash expansion is bounded (#821)

`parse_sigma_directory` followed directory symlinks with no cycle detection, so a link back to the directory or to an ancestor repeated the walk (exponentially with two such links) and loaded every rule again, and it read links that resolve outside the directory, such as a `rule.yml` pointing at a private file whose content could then appear in parse errors. The daemon's file watcher followed the same links, so a link to `/` added a watch for every directory on the filesystem. The `rule lint --schema`, `rule hygiene`, `rule backtest`, `rule reverse`, and `rule coverage` corpus walkers recursed through links with no cycle detection at all.

A new walker, `rsigma_parser::walk`, visits each real directory once and returns each real file once, and skips entries that resolve outside the directory being loaded with a warning that names the entry but not its target. Rule directories in `engine eval`, `engine daemon` (including hot-reload), `rule validate`, `backend convert`, and the other commands that take `-r`, `rule lint` (new `skipped_path` finding), ruleset sources, the corpus walkers, and MCP directory inputs use it; ruleset overlay directories, pipeline `--source` directories, and `rule migrate-sources` refuse such links. The new global `--follow-external-links` flag follows them, with cycles still detected and each file still loaded once; the file watcher only follows links with it. A Kubernetes ConfigMap mount, which reaches each rule through three links inside the mount, now loads each rule once. Rule loading also prints the first parse errors with the rule's title instead of only their count. New library API: `parse_sigma_directory_with`, `lint_yaml_directory_with_options`, `ResolveOptions::follow_external_links`, `FsOverlayLoader::with_follow_external_links`, `DiagnosticKind::SkippedPath`, `RuntimeEngine::set_follow_external_links`, `load_external_sources_with`, `parse_sources_dir_with`, and `RsigmaMcp::with_follow_external_links`. Code that builds `ResolveOptions` with a struct literal needs the new field.

The `windash` cap applied per value only, so one detection item with many dash-heavy values, or a rule with many such items, expanded into millions of patterns in evaluation and conversion, each compiled as its own matcher. The variants of one detection item may now not exceed 4,096 and those of one rule or filter 16,384, where a value with k dash characters stands for 5^k variants (three times as many with `base64offset`). The parser and IR lowering (after pipelines) reject a rule over the budget with an error naming the rule, and the new `windash_expansion_too_large` lint reports the same rules, so `rule lint` and `rule validate` predict what `engine eval` and `backend convert` will do. Evaluation compiles a `windash` value with dashes into one regex with a dash character class at each dash position instead of one matcher per combination, matching exactly what the variants matched: a rule with four five-dash values with wildcards compiles in 0.29 ms instead of 625 ms and matches in about 1.3 us instead of 6.4 ms, and a set of SigmaHQ-style windash rules evaluates about 1.4 to 1.6 times faster. Placeholder expansion is now also capped at 65,536 values per rule and one-to-many field mapping at 16,384 branches per rule.

New Criterion benchmarks cover windash compilation and matching, and the new `fuzz_walk` and `fuzz_windash_budget` targets cover directory walks over arbitrary link trees and lint and parser agreement on the budget.

### STIX pattern evaluation, bundle validation, and store search stay near-linear (#820)

A chain of `_refs[*]` dereferences over SCOs that reference each other multiplied the objects visited at every step, nested observation `AND`s re-evaluated their operands for every observation (exponential in the number of `AND`s), and every `MATCHES` comparison recompiled its regex. Each dereference step now keeps every object it reaches once and fails with the new `PatternMatchError::PathTooWide` past `MAX_PATH_TARGETS` (10,000) objects, and the type-checker rejects object paths with more than `MAX_REF_DEREFERENCES` (8) dereferences. Evaluation records whether each observation expression matches each observation, so `AND`, `OR`, `FOLLOWEDBY`, `WITHIN`, `REPEATS`, and `START`/`STOP` cost a few passes over the observations per node; a left-deep chain of 256 `AND`ed observations over 256 observations evaluates in about 30 ms. Path targets, observation checks, `IN` items, `LIKE` and `MATCHES` scans, and regex compiles count against `MAX_EVAL_STEPS` (10,000,000) and fail with the new `PatternMatchError::StepLimitExceeded`. `MATCHES` regexes are compiled once per pattern and kept up to `MATCHES_REGEX_CACHE_BYTES` (16 MiB), `LIKE` places each `%`-separated segment in one pass, `IN` no longer copies the field value for every list item, and the parser no longer scans back over every index step of a path.

Bundle parse, the `Validator`, and `Bundle::validate` serialized a `language-content` object's target once per `language-content` object, which is quadratic for one large object translated many times; each target is now serialized once. Bundle parse also moves the objects array out of the parsed JSON instead of copying it and skips the wire value of objects without granular markings. `Bundle::into_objects` takes the parsed objects without cloning them.

`MemoryStore::query` cloned every match and sorted the clones before applying `max_results`. It now filters borrowed objects against their indexed search text, sorts only the matching ids, and clones the returned page, so a match-all `text_search` with `max_results: 1` copies one object. The new `StixQuery::text_match` (`TextMatch::Substring`, the default, `Token`, or `Exact`) controls how `text_search` compares, and `StixStore::contains` checks for an id without cloning. `import_objects` reported every fingerprint conflict in the store on each call, so TAXII ingest rescanned every SCO and repeated each conflict once per page; an import now reports the conflicts of the SCOs it imports, and deleting or updating an SCO keeps the fingerprint index current without scanning it.

The `stix` enricher passed rendered event values of any length as substring searches. A rendered `text_search` term shorter than three characters now fails the lookup, the new `text_match: substring | token | exact` key selects how the term is compared (`token` keeps `10.0.0.1` from matching `10.0.0.10`), and the store query runs on the blocking pool under the enricher timeout. File, HTTP, command, and NATS sources parse their payloads, including `format: stix` builds, on the blocking pool, a TAXII poll builds its value there, the TAXII client parses envelope pages there and no longer copies each page to read its `X-TAXII-Date-Added-Last` header, and the daemon reloads its STIX store there. The STIX source takes indicators out of the parsed bundle instead of cloning them and builds each value's indicator list without rescanning it.

Code that builds `StixQuery` or `StixEnricherQuery` with a struct literal needs the new `text_match` field, and an exhaustive match on `PatternMatchError` needs the two new variants. New Criterion benchmarks cover `_refs[*]` chains, observation `AND`, `language-content` validation, and store text search; `fuzz_stix_pattern` now evaluates every pattern it parses, and the new `fuzz_rstix_store_query` target checks that exact matches are token matches, token matches are substring matches, and paging returns the same ids as one query.

### Generated YAML and SQL read back exactly (#819)

`rule draft` and `rule tune` wrote event field names as raw YAML keys and quoted values with single quotes only, so a field name holding `: `, `#`, quotes, `|`, or a line break, or a value with a line break, changed or broke the emitted rule. Keys and values are now quoted so YAML reads them back exactly, a field whose name cannot be a Sigma field (a line break, a control character, `|`, an escaped bracket, a bare `.`, or over 256 bytes) is skipped with a warning, and whole floats stay floats. Every draft, value draft, correlation draft, and tuning filter is parsed back after it is emitted and must be exactly one document of the expected kind with the planned title, id, selections, fields, modifiers, values, and condition, or the command errors; correlation drafts must also carry their exemplar events unchanged, and an event key too long for a plain YAML key is written in the explicit `? key` form.

`engine discover-schemas` writes a key or value plain only when it is an identifier-like token and quotes the rest, so every YAML line break, flow indicator, `#`, and `: ` reads back unchanged, and discovery and the daemon's unknown-shape sample skip keys with line breaks or control characters, or over 256 bytes.

A custom attribute named after a standard key of any document kind (such as `correlation`, `filter`, `title`, or `level`) or the collection key `action` was written as a bare top-level key, so writing a rule back out changed its kind, turned it into a collection action, or duplicated a real key. The emitters now write such attributes under `custom_attributes:`, the parser keeps them, with a new `CustomAttribute` warning when they appear in the `custom_attributes:` block, the same way for detection, correlation, and filter documents, and ruleset overlays also refuse `action`. Tagged custom attribute values are written as YAML tags instead of their debug form. `ruleset build`, `--check`, `ruleset diff`, and every command that loads a ruleset now parse each emitted document back and fail unless it reads back as the same kind, id, name, title, and custom attributes.

`hunt run --emit sql` writes each rule title and id on its single `--` header line, so a line break in a title can no longer end the comment and inject SQL, and the PostgreSQL, LynxDB, and generic text backends substitute `{rule.title}` and `{rule.id}` in query templates on one line. `rule reverse` returns an error unless its emitted rule reads back as the rule it converted, and the Fibratus rule envelope quotes metadata with surrounding whitespace or a YAML-typed spelling.

`rule lint --fix`, the MCP fix tool, and the language server's code actions apply each fix to the YAML document it was found in instead of the first document of the file, quote renamed keys when YAML needs it, write `|exists: true` as a boolean, and keep a fix only when the document reads back as exactly that edit with no new parse error. `rule doc --scaffold --in-place` refuses a merge that would change more than the added sections, `rule tune`'s expectations fragment quotes rule keys, and `rule migrate-sources` keeps nested source keys and leaves a pipeline unchanged when its `sources:` block cannot be removed cleanly.

New library helpers `rsigma_parser::quote_yaml_string`, `sanitize_single_line`, and `is_reserved_attribute_name`, and `FixPatch::ReplaceBool`, back these changes. A new fuzz target, `fuzz_draft_emit`, covers draft and schema discovery output, and `fuzz_rule_tune` and `fuzz_draft_groups` now fail on a round-trip mismatch.

### Daemon control-plane requests are bounded, and watchlist changes are never lost (#818)

`POST /api/v1/silences` took any number of matchers of any length and compiled each regex at the default size limit on the async runtime. Silence bodies are now capped at 64 KiB (`413`), and before anything compiles a silence may carry at most 32 matchers, 256-byte selectors, ids, and `created_by`, 1024-byte values, and a 4096-byte comment (`400`). Each regex compiles off the async runtime with a 64 KiB size limit and a 64 KiB search cache, and the regexes of all API silences share a 64 MiB budget (`429` past it). A regex value must parse on its own, which closes a hole where a value such as `x)|(.*` escaped the full-match anchors and matched anything. Silences restored from the state database go through the same checks and through `max_silences` and the tenant silence quota, which restore did not apply before.

Alert-pipeline snapshots restore entry by entry. A single unreadable dedup alert, incident, silence, or inhibition source used to discard the whole snapshot and abort a batch run; now it is logged, counted in `rsigma_alert_pipeline_restore_skipped_total`, and left out while everything else restores. A dedup sample or field, or an incident result or `group_by` value, nested past serde_json's 128-level read limit made the daemon write a snapshot it could not read back; retained values now keep up to 160 levels (deeper subtrees are stored as JSON text) and entries are read with a matching depth limit, so a value nested at the ingest maximum survives a restart unchanged.

Dispositions accepted any rule id, which grew the store and the per-rule metric series without bound, and accepted timestamps in the future. A disposition for a rule the daemon does not run is now rejected, the store counts at most `daemon.dispositions.max_rules` (default 10000) `(tenant, rule)` pairs, identity fields are capped at 256 bytes, a timestamp more than 5 minutes ahead is rejected (up to 5 minutes is placed at ingest time), one older than the window is rejected instead of leaving an empty entry, and a request carries at most 1000 records (`413`). Refreshing a rule's ratio gauge read every tracked rule, so pruning and restore were quadratic; it now reads only that rule's tenants, and pruning, restore, and pull-source ingest run off the async runtime. An incident-scoped disposition cloned every open incident under the alert-state lock and now reads only its own incident. `rsigma_disposition_tracked_rules` and the `unknown_rule`, `rule_cap`, and `batch_size` reasons of `rsigma_disposition_ingest_errors_total` are new.

The capture spool budget ignored tenant directories, so with tenancy on the spool grew past `daemon.capture.max_spool_bytes`. Every tenant's bundles now count and are eviction candidates, `rsigma_capture_spool_bytes` reports the total, and the new `daemon.tenancy.quotas.capture_spool_bytes` caps one tenant's share. A bundle's identity used the rule ids and fingerprints the disposition named, so made-up values opened new bundles; only values the captured events show now count, and a disposition whose rules never matched a captured event writes no bundle.

A watchlist change asked the refresh scheduler for a rebuild with a send that was dropped when the trigger queue was full, and a change made while the source was resolving could be dropped the same way, while the API still answered `200`. Refresh requests from the watchlist API, the expiry sweeper, `POST /api/v1/sources/resolve`, and `SIGHUP` are now never dropped and coalesce per source, so the resolve endpoints no longer return `429`, and `POST /api/v1/sources/resolve/{source_id}` returns `404` for an unknown id. Watchlists resolve without waiting for the slots network sources share, a cache-first rebuild no longer fetches an optional source with no cached value, and a full reload re-reads rules from cached source values and re-fetches sources in the background, so sources that never answer no longer hold up indicator pushes, rebuilds, or reloads. Watchlist changes return a `revision`, the indicator list reports `applied_revision` and `pending`, a change pending for 30 seconds is logged, and `rsigma_watchlist_refresh_pending` and `rsigma_watchlist_refresh_delay_seconds` track the wait.

New fuzz targets cover silence requests (`fuzz_silence_request`) and alert-pipeline snapshot restore (`fuzz_alert_pipeline_snapshot`).

Library changes: `SilenceRejection` gains `RegexMemory`, `SilenceError` gains `TooManyMatchers` and `FieldTooLong`, and `IngestOutcome` gains `RuleCapReached`. `DispositionConfig` gains `max_rules`, and `DispositionStore::prune` returns the rule ids it emptied. `AlertPipelineSnapshot::from_json`, `AlertPipeline::restore_report`, `IncidentStore::incident_rule_keys`, `RefreshScheduler::requests` (`RefreshRequests`), `WatchlistRegistry::mark_changed`, `values_at`, `mark_applied`, and `status`, `LogProcessor::knows_rule`, and `MetricsHook::on_watchlist_applied` are new.

### Risk accumulator caps no longer discard real risk (#817)

At `max_open_entities` the risk accumulator refused every new entity until tracked ones aged out, so a flood of cheap entities kept a real one from ever reaching its threshold for a whole window. A new entity now reclaims the tracked entity with the lowest window score (then the fewest distinct tactics, then the least recently seen), and an entity at or above `score_threshold` or `tactic_count_threshold` is reclaimed only when every tracked entity is. `daemon.tenancy.quotas.risk_entities` reclaims in the same order within a tenant instead of dropping the tenant's stalest entity. `rsigma_risk_evictions_total` now has a `reason` label, `aged` or `cap`, so reclaims no longer hide among normal ageing, and the daemon logs a rate-limited warning when it reclaims.

Each entity's window score and tactic, source, and result counts were recomputed from its retained contributions, a first-in, first-out list capped by `max_results_per_incident`, so a run of zero-score firings pushed a high-score firing out of the score and the tactic count. Entities now keep exact window aggregates in time buckets (one second wide for windows up to 1440 seconds, `window / 1440` otherwise) apart from the sample list, which drops the lowest-score older sample first and always keeps the newest. `result_count` counts every contribution in the window. Expired buckets leave the aggregates before a victim is chosen, `GET /api/v1/risk` leaves out buckets that expired since the last tick, and a reload that lowers a cap or changes a threshold re-ranks and trims at once.

The risk snapshot moves to version 3 and stores the window buckets, so scores survive a restart intact; version 1 and 2 snapshots still restore from their contributions, and a restore over the caps keeps the highest-scoring entities rather than an arbitrary subset. The risk config now rejects `tactic_count_threshold` outside 1 to 14, a `window` under one second, and `max_open_entities: 0`. The state-entries gauge is now kept incrementally rather than summed over every entity on each batch.

Library changes: `RiskState::restore` and `restore_detailed` take the `IncidentConfig`; `RiskState::enforce_caps` and `RiskLayer::enforce_caps` replace `enforce_tenant_cap` and `evict_tenant_oldest` and return a `RiskCapTrim`; `MetricsHook::on_risk_eviction` takes a `reason`; `RiskConfigError` has an `Incident` variant.

### Correlation and alert-pipeline caps report what they drop (#817)

Correlation windows dropped by the `max_state_entries` hard cap were visible only as a warning log, and results that could not open a dedup alert or an incident because `dedup.max_active_alerts` or `group.caps.max_open_incidents` was full only as a plateauing gauge. They now count in `rsigma_correlation_state_evictions_total` and `rsigma_alert_pipeline_cap_refused_total{store}` (`active_alerts`, `incidents`). Correlation quota and cap evictions are also reported when events go through `LogProcessor::process_batch_lines`, which reported neither.

At `max_absence_entries`, a hit that would make an absence group pending is no longer refused when a pending group would fire later than it: that group is dropped and counted in `rsigma_correlation_absence_evicted_total{reason="global_cap"}`, so a short-window obligation or deadman is not locked out by long-window ones. A newcomer that would fire last is still refused. Absence cap refusals and evictions now log a warning at most once per minute of event time.

With `daemon.tenancy.quotas.active_alerts` set, a tenant at its quota could not reclaim its own oldest alert while the global `dedup.max_active_alerts` was full, so its new fingerprints went through un-deduplicated. The tenant now evicts its own least recently seen alert first, as incident grouping already did.

New library surface: `CorrelationEngine::take_cap_evictions` (also on `SchemaRouter` and `RulesetEngines`), `RuntimeEngine::take_correlation_cap_evictions`, and `AbsenceCounters::evicted_global_cap`, and the `MetricsHook` methods `on_correlation_cap_evictions`, `on_alert_pipeline_cap_refused`, and `on_correlation_absence_evicted`, which default to no-ops.

### Absence and missing-event correlations (#816)

Correlation rules can now express "A without B within T" and entity deadman detection, "no heartbeat from host X for T". A negated rule reference in the string `condition:` of a `temporal` or `temporal_ordered` correlation is evaluated at an event-time deadline instead of the moment the positive rule matches: a negated hit inside the obligation's window cancels it, and the alert fires when the tenant clock passes the deadline. A condition made only of one negated rule is the deadman form, which arms on a heartbeat, slides on a later heartbeat, and fires once when the clock passes the deadline. `rsigma.absence_grace` delays firing past the deadline. Late negated hits cannot retract an alert.

The engine keeps a per-tenant event-time clock. Explicit timestamps and timestamps extracted from events advance it, wall-clock fallback timestamps do not, and `finalize()` fires every pending obligation at the end of a finite input, which is the whole observation. `engine eval`, every `rule backtest` and `rule hygiene` corpus file, MCP `evaluate_events`, and correlation exemplars finalize; a streaming daemon advances the clock while input is idle and never finalizes on shutdown, while a stdin batch run that reads to end of input without `--state-db` finalizes like eval. With `--state-db`, pending obligations, armed deadmen, and clocks persist across runs.

Absence results carry an `absence` object with the missing rules, the interval start, and the deadline. `--max-absence-entries` and `daemon.correlation.max_absence_entries` bound absence groups with a pending deadline; a hit that would make a group pending at the cap is refused rather than evicting a pending deadline. Five new daemon metrics report pending, fired, cancelled, refused, and late-negative counts.

Behavior changes:

- A negated rule reference in a temporal string condition now has deferred absence semantics. Under `temporal` it no longer fires the moment the positive rule matches, and under `temporal_ordered` it can fire at all.
- A condition identifier that is not in `correlation.rules` is now a load error instead of silently evaluating false or true under `not`.
- `correlation.rules` may be omitted for a string condition; the references are then derived from the condition in order of first appearance. A selector in such a condition requires `rules:`.
- `missing_correlation_rules` is not reported when the condition is a string.

Breaking changes: `CorrelationBody` gains an `absence` field, `CorrelationConfig` gains `max_absence_entries`, `TenantStateSnapshot` gains `clock`, `WindowState` gains the `Absence` variant, so exhaustive matches must handle it, and snapshots with absence state or a clock are written as version 3, which older binaries cannot read. A deployment without absence rules keeps writing version 2 snapshots.

### Webhooks no longer lose in-scope alerts, and header and signing templates are injection-safe (#815)

Results entered a webhook's bounded queue before its `kind`, `scope`, and tenant filter ran, so a stream of detections the webhook would skip could fill the queue and push out the alerts it exists for. The dispatcher now checks each sink's scope before it queues: a webhook is offered only results its `kind` and `scope` admit, a `tenant=<id>` sink only its tenant's results and incidents, and webhook and OTLP sinks no incidents. Skipped traffic never takes a queue slot or holds the source acknowledgment. When an `?on_full=drop` queue is full, the drop is still counted on `rsigma_sink_dropped_total`, and the daemon now logs a rate-limited warning naming the sink, rule id, and level, and records the dropped in-scope results on the `--dlq` when the DLQ channel has room.

A permanent failure of one webhook result (a `4xx` other than `429`, or a request that cannot be built) sent the whole delivery to the DLQ, so the remaining results were never posted. The webhook now parks that result on its own and posts the rest, and a retry never re-posts a result that went out or was parked. When any sink gives up on a delivery, the DLQ record now holds only the results that sink had not delivered (lines a failed write did not complete, messages JetStream did not confirm, webhook requests not yet posted, results of the sink's tenant), so replaying it repeats nothing. `rsigma_sink_delivery_failures_total` counts each parked webhook result.

Webhook and HTTP enricher header templates inserted event data as written, so a CR, LF, or other control byte made the request unbuildable and the alert was lost. Every rendered header value now has CR, LF, every other ASCII control character except tab, and DEL replaced with a space. Header names are checked at startup: an invalid name, or two names that differ only in case, rejects the config, as does an HTTP enricher `method` that is not a method token. Webhooks also reject an empty `id`, a zero `timeout` or `queue_size`, an invalid or repeated custom signing header name, and a `signing.custom.value_format` with control characters.

Custom webhook signing expanded `{timestamp}` and `{id}` again inside the already-inserted body, so a body containing those tokens got a signature the receiver could not verify. `signed_payload` and `value_format` are now expanded in one pass. Query templates in the conversion backends (`{field}`, `{value}`, `{op}`, and the rest) and the pipeline `template` finalizer (`{query}`, `{index}`) are filled the same way, so a field name or value that contains a placeholder is inserted verbatim.

New library surface: `DeliveryScope`, `DeadLetters`, and the `DeliverySink::scope`, `DeliverySink::attach_dead_letters`, and `DeliverySink::abandon` methods, which have defaults.

### Write paths from project config files stay inside the project (#814)

`rsigma backend build` wrote each group's `output` and `<output>.manifest.json` wherever a project file (`./rsigma.yaml`, `./rsigma.yml`, or `.rsigmarc`) pointed, so building in a cloned repository could create or replace files outside it. `convert.defaults.output`, `convert.groups.*.output`, `rulesets.*.output` (the `ruleset build` directory), and `backtest.findings` are now protected keys: from a project file they are ignored with a warning, and listed by `config validate` and `config show`, when the path or the manifest written next to it resolves outside the directory holding that file. The warning names the group or ruleset, such as `convert.groups.linux_edge.output`. `backend build` checks a project-sourced output again when it writes, creates missing directories only inside the project, and replaces a symlink at the output or manifest path instead of following it. Outputs from `--config`, the user or system config, and environment variables are unchanged.

The project-path check behind these keys and the existing `mcp.rules_dir`, `daemon.state.db`, `eval.output`, and `scorecard.report` checks now resolves symlinks in every existing component, so `missing/../link/out` can no longer reach a symlinked directory after a component that does not exist yet, and on Windows it normalizes paths the way Win32 opens them (drive-relative forms, `\\?\` and `\\.\` prefixes, device names). `daemon.state.db` is also ignored when its SQLite `-wal`, `-shm`, or `-journal` file resolves outside the project.

`ruleset build` now refuses a generated `rules/`, `correlations/`, or `filters/` directory that is a symlink, and replaces a symlinked rule file or `ruleset.lock.json` instead of writing through it. `rule lint --fix` skips files that resolve outside the linted path, such as a symlinked rule or a file under a symlinked directory, and reports how many it skipped.

### PostgreSQL `fields` entries and reserved-word names can no longer change the generated SQL (#813)

The PostgreSQL backend passed any `fields` entry containing `(` and `)` into the SELECT list as written, so a rule could add a sub-select, a call such as `pg_sleep(10)`, or a comment to the query. An entry must now be `*`, a field name, or a `count`, `sum`, `avg`, `min`, or `max` call over a field or `*`, each with an optional `AS alias`. Anything else fails conversion with `InvalidSelectField`, which names the entry. An aggregate call now groups the query by the other listed fields. In JSONB mode a selected field is named after its Sigma field, and an alias is a column name instead of a JSONB path.

Lowercase field names that are reserved PostgreSQL keywords rendered bare, so `user` and `current_user` compared the session user instead of the event's column, and `group` and `order` failed to parse. They are now double-quoted in predicates, SELECT lists, `GROUP BY`, `PARTITION BY`, and aggregates, and a reserved table or schema name is quoted in its lowercase form. `timestamp_field` and `json_field` must now be plain SQL identifiers and are quoted like field columns, so `-O timestamp_field=EventTime` renders as `"EventTime"`, as `hunt run` already did.

Correlations embedded each referenced rule's own output in their `combined_events` CTE, so a rule's `fields` hid the columns the correlation reads, and `-f view`, `-f continuous_aggregate`, and `-f sliding_window` produced invalid SQL. They now embed the rule's `default` query with every column. In JSONB mode, correlation group-by columns are named after their fields, and `value_sum`, `value_avg`, `value_percentile`, and `value_median` aggregate the value cast to `numeric`, since PostgreSQL has no `SUM` over text. A value correlation without a field fails instead of aggregating a string literal.

`continuous_aggregate` emitted `SELECT time_bucket(...) AS bucket, *` with no `GROUP BY`, which TimescaleDB rejects. It now groups by the bucket and the listed fields, and counts the matching events as `event_count` unless `fields` has an aggregate call.

JSONB path segments now accept hyphenated names such as `cs-method` and `c-uri` and a leading `@` as in `@timestamp`, and reject empty segments such as `a..b`. The LynxDB backend now validates the pipeline `index` as a LynxDB source name, as its documentation said.

A new fuzz target, `fuzz_postgres_select_fields`, converts `fields` entries in every output format and checks that rule content stays inside quoted identifiers and literals.

New library surface: `ConvertError::InvalidSelectField`, `Backend::correlation_source_query`, and `PostgresBackend::timestamp_column`.

**Breaking changes:** a `fields` entry with any other function or expression fails conversion; use a pipeline `query_expression_template` for a custom projection. A mixed-case `timestamp_field` or `json_field` is now quoted, so it must match the column's case. `continuous_aggregate` queries now aggregate as described above.

### TAXII client trust, retries, and timestamps hold up against a hostile server, and one bad file no longer stops a STIX store (#812)

With DANE and `dane_require_dnssec` (the default), the rstix TAXII client used TLSA and SRV answers whatever their DNSSEC proof state. It now uses only records the resolver proves Secure and fails with a trust error before connecting otherwise. A TLSA usage 0 (PKIX-TA) record matched any certificate the server sent; it must now match an intermediate or the trust anchor of the chain PKIX validated. `discover_via_srv` checked the certificate against the SRV target, so whoever answered the SRV query could steer the client and its credentials to any host with a valid certificate for its own name; unless the SRV record is DNSSEC-validated, the certificate must now be valid for the queried domain, and the new `TaxiiClientConfig::server_identity` names it explicitly.

A `Retry-After` longer than `RetryPolicy::max_delay`, such as `999999999` or a far-future date, made the client sleep for that long. It now ends the retries with the server's error, and no backoff wait exceeds `max_delay`. `TaxiiTimestamp::adjust_seconds` and `adjust_micros` panicked near the ends of the date range and now saturate, with `checked_adjust_*` for callers that want the overflow; digits past the microsecond are dropped on construction, so `TaxiiTimestamp::from_datetime` is no longer a `const fn`. The client shifted cursors taken from `X-TAXII-Date-Added-Last` by the `Date` header skew, which skipped objects when the server clock ran ahead. Only a caller's own `added_after` is shifted now, an offset over 24 hours is ignored, and `TaxiiClientConfig::clock_skew_correction(false)` turns the shift off. Streams and `ingest_collection` end with `RepeatedPaginationCursor` when a page does not advance, instead of looping.

`type: taxii` sources take a new `poll_timeout` key (default `5m`) that caps one poll across pages, preflight requests, and retries. Sources now resolve concurrently, at most eight at once (`MAX_CONCURRENT_RESOLVES`), and the refresh scheduler runs each source in its own task, so a slow or hung source no longer holds up startup or other sources' refreshes. A panic in a resolver fails only that source, as `SourceErrorKind::Panic`, and is counted under `error_kind="Panic"` in `rsigma_source_resolve_errors_total`. `RefreshResult::resolved` now holds the latest value of every source refreshed so far.

`EmailMessage` decoded RFC 2047 encoded-words on every deserialize, so a saved message whose decoded text looked like an encoded-word changed on reload or failed to load. Decoding now happens once, on wire input, through `ParseOptions::decode_email_encoded_words` (on by default), and serde round trips are exact. `body` is no longer decoded, and the decoder keeps malformed words and unknown charsets as written. `FsStore` now skips and reports a file it cannot read or parse in the new `LoadReport` (`reload_from_disk` returns it, `load_report` keeps it) and loads the rest, refuses a write that would not load back with `StoreError::NotReloadable`, and is opened by `rsigma taxii sync` and `taxii store` with their `--allow-custom` setting. Those commands warn about skipped files, and the daemon logs them for `--stix-store`.

New fuzz targets cover TAXII response headers, DNS SRV and TLSA record handling, and the `email-message` save and reload round trip.

### Event values reach enricher programs, request bodies, and commands as data (#811)

`lookup` and `stix` enrichers pasted `${detection.*}` and `${correlation.*}` values into their `extract` program text unescaped, so a field value containing a quote, a backslash, or an operator rewrote the jq, JSONPath, or CEL program: it could return other records, the whole source, or a compile error that sent every such detection down the `on_error` path. A reference now becomes a variable the program reads (`$__v0` in jq, `__v0` in CEL, as an interpolation or a concatenation inside a string literal), and JSONPath, which has no variables, receives each value as an escaped string literal. Every value is a string. Expressions that quote their references, like the documented ones, behave as before; one that relied on a value being pasted in as code, such as an array index or a numeric comparison, now converts it (`tonumber` in jq, `int()` in CEL). A JSONPath reference outside a string literal is valid only where a JSONPath literal is, and a CEL reference right after `.` fails at load. jq and CEL extracts are compiled once when the enricher is built, so an extract that does not compile fails at load, and lookup extracts got four to five times faster for jq and CEL in the crate benchmarks.

Every extract, in enrichers and in dynamic sources, now runs without jq's `env`, `$ENV`, `halt`, `halt_error`, and `stderr`, rejects a jq definition that calls itself, and is bounded by result count, result size, jq generator steps, and time: 10,000 results, 1 MiB, 1,000,000 steps, and the enricher `timeout` for enrichers, and 10,000,000 results, 256 MiB, 10,000,000 steps, and 60 seconds for sources. Enricher extracts run on the blocking pool, so an extract that never ends no longer holds an async worker forever, and the timeout stops it at its next step.

`http` enricher and webhook bodies inserted a placeholder outside a JSON string literal as raw text, so a value such as `1, "admin": true` added keys. In a body that is a JSON object or array, such a placeholder now receives one JSON value: the value itself when it is a JSON number, `true`, `false`, or `null`, and a quoted string otherwise.

The `command` enricher now rejects at load a `${detection.*}` or `${correlation.*}` reference in the program it runs, in the code argument of a known shell or interpreter (`sh -c`, `cmd /c`, `pwsh`, `python -c`, `awk`, `jq`, and others), and in the program a known wrapper such as `env` or `timeout` runs, and refuses an argument that would start with `-` from an event value unless `--` precedes it. Pass event values to scripts as separate arguments: `["sh", "-c", "lookup \"$1\"", "sh", "${detection.fields.Host}"]`.

`--jq` event filters no longer offer `halt` and `halt_error`, which ended the process (a running daemon included) on the first event that reached them.

### API listeners refuse browser-driven requests, bound their connections, and keep slow enrichment off the delivery path (#810)

The daemon API did not check `Host` or `Origin`, so a web page the operator opened could POST events, create silences, or trigger a reload on an unauthenticated loopback daemon (a `text/plain` POST needs no CORS preflight), and a DNS-rebinding page could read the API. A TCP API listener now validates both before authentication, routing, and body buffering, OTLP included, with the rules the MCP HTTP transport already applied, now shared in `rsigma_runtime::http_guard`. It accepts `localhost`, `127.0.0.1`, `::1`, a specific bind IP, and each `--api-allowed-host` (config `daemon.api.allowed_hosts`, which a project config file cannot set). An authenticated non-loopback listener accepts every host unless that list narrows it, and `*` accepts every host but needs authentication. A request whose `Origin` names another site gets `403`, also when every host is accepted, which covers mTLS listeners where the browser would present the operator's client certificate. `GET /healthz`, `GET /readyz`, and `unix://` listeners skip the checks.

The TLS listener completed each handshake inside `accept()` with no deadline, so one client that connected and never sent a `ClientHello` stopped every new connection on the daemon and on `rsigma mcp serve`. Handshakes now run in their own tasks, at most 256 at once, with a deadline (`--tls-handshake-timeout`, config `daemon.api.tls.handshake_timeout`, default 10s). Failures count in `rsigma_tls_handshake_failures_total{reason}`, and their warnings are rate-limited.

Neither listener limited open connections or how long a client could take to send a request, so silent, trickling, and idle keep-alive clients piled up until file descriptors ran out. Both now serve at most `--api-max-connections` connections (config `daemon.api.max_connections`, default 1024) and close a client that does not send its first bytes, a request head, or the next chunk of a request body within `--api-read-timeout` (config `daemon.api.read_timeout`, default 30s). Responses are not limited, so the `tap` and `tail` streams keep running, and HTTP/2 connections are pinged so dead peers are dropped. `rsigma mcp serve` gains `--max-connections`, `--read-timeout`, and `--tls-handshake-timeout`.

Enrichment ran one detection and one call at a time inside the sink task, so a slow upstream delayed every detection behind it by its full timeout and held up the alert pipeline's timers. Detections are now enriched concurrently, up to `max_concurrent_enrichments`, in their own tasks, and still reach the sinks and acknowledge their source events in arrival order. `http`, `dns`, and `command` enrichers make each distinct request once at a time, sharing the outcome with detections whose request is in flight, and remember a timeout or fetch failure (including a DNS SERVFAIL) for the new top-level `failure_cache_ttl` (default 60s, `0s` turns it off), so a dead upstream costs one timeout per request instead of one per detection. `rsigma_enrichment_short_circuits_total` counts the calls skipped either way.

New library surface: `rsigma_runtime::http_guard` (`HostGuard`, `Rejection`, `guard_for_listener`, `default_hosts`, `LOOPBACK_HOSTS`, `ANY_HOST`), `rsigma_runtime::http_server` (`serve`, `ServeLimits`, `FirstReadDeadline`, behind the new `http-server` feature), `Enricher::request_key`, `EnrichmentPipeline::with_failure_cache_ttl`, `EnrichmentPipeline::max_concurrent`, `DEFAULT_FAILURE_CACHE_TTL`, `MetricsHook::on_enrichment_short_circuit`, `HttpOptions::limits`, and `rsigma_mcp::ServeLimits`.

**Breaking changes:** an unauthenticated daemon reached under a name other than a loopback name or its bind IP answers `403` until that name is passed with `--api-allowed-host`. `rsigma_mcp::AllowedHosts::Any` now refuses an `Origin` that does not name the request's own host, and an `AllowedHosts::List` entry that does not parse is skipped instead of matched loosely. `EnrichersFile` gains `failure_cache_ttl`. `EnrichmentPipeline::run` keeps the order of the results it does not drop, where it used to move the last result into a dropped one's place, and identical requests in flight share one call even without `cache_ttl`.

### Event ingestion keeps going past bad input and stays bounded in memory (#809)

One stdin line that was not valid UTF-8 stopped the input for good, and a line with no newline grew without limit. Stdin, `unix://`, and `POST /api/v1/events` now cut lines with a shared framer: a line over 1 MiB is dropped as it arrives and counted in `rsigma_input_dropped_total`, and bytes that are not valid UTF-8 are replaced with `U+FFFD` and counted in `rsigma_input_invalid_utf8_total`, so only an I/O error or the end of input stops a source. `POST /api/v1/events` no longer refuses a whole batch over one bad byte, and an over-long line now refuses the request before any of its lines is queued, so a retry cannot duplicate events. A stdin read error in `--stdin-mode stream` was held open like the end of input; it now marks `/readyz` not ready (`"input_failed": true`), counts in `rsigma_input_source_failed_total`, drains, and exits `4`. The `engine eval`, `rule backtest`, and hygiene stream loop read the same way and stops at a read error instead of retrying it forever.

An empty or whitespace-only NATS message was skipped without an ack and sat in the consumer's ack window forever, across restarts. It is now acked, a message over 1 MiB is terminated, and both count in `rsigma_input_dropped_total`.

Every OTLP log record carried its own copy of the resource attributes, so a request with a large resource attribute and many records expanded to their product in memory. Records are now flattened one at a time within limits: a request with more than `--otlp-max-records` (`daemon.input.otlp_max_records`, default 10,000) records is refused before it is decoded with HTTP `413` or gRPC `RESOURCE_EXHAUSTED`, a record whose event would pass 1 MiB is rejected, and records past 64 MiB of events per request are rejected. Rejected records are reported as an OTLP partial success and counted in `rsigma_otlp_rejected_log_records_total`. At most 16 OTLP requests are decoded at once; the rest wait before their bodies are read. OTLP/gRPC now checks the bearer token and tenancy from the request headers before it reads, decompresses, or decodes the body, with the same failure counters as the HTTP API, and OTLP/HTTP answers a protobuf request with a protobuf response.

Field-key enumeration joined every leaf path with `format!`, so a long key over many leaves cost key length times leaf count, and the field and schema observers stored keys of any length. Walks now build paths in one reused buffer within a `FieldKeyBudget` (4,096 paths, 512 bytes per path, 256 KiB in total), the `has_any_field` schema predicate stops at the first leaf without building paths, and the field observer counts what it skipped in `oversized_keys` and `truncated_events` and the matching `rsigma_fields_observer_*` counters.

New library surface: `LineFramer`, `StdinSource::with_metrics`, `UnixSocketSource::bind_with_metrics`, `NatsSource::with_metrics`, the `MetricsHook` methods `on_input_dropped`, `on_input_invalid_utf8`, and `on_input_source_failed`, `LogRecordConverter`, `OtlpLimits`, `count_log_records`, `count_log_records_json`, `Event::visit_field_keys`, `Event::has_any_field`, and `FieldKeyBudget`.

**Breaking changes:** `FieldObservation` gains `oversized_keys`, `truncated_events`, `lifetime_oversized_keys`, and `lifetime_truncated_events`. `logs_request_to_raw_events` and `logs_request_to_raw_events_for` apply `OtlpLimits::default()` and leave out records past them. `StdinReadStatus::failed` reports only I/O errors, since invalid UTF-8 no longer stops the reader.

### Alerts, incidents, and other stateful keys merge only on equal identities (#808)

The dedup store, the `group_by` incident store, and the capture ring keyed on a 64-bit FNV-1a digest of a delimiter-joined string. Results merged into one alert, one incident, and one capture generation when their digests collided, and also whenever their strings matched: a selector value containing the separator could shift text into the next selector, an absent selector matched the string `"\u0000null"`, JSON `null` matched `"null"`, and `123` matched `"123"`. A collision could fold away an alert or put two tenants' results in one incident.

Both stores now key on the exact identity: the tenant, the rule (dedup only), and every selector with its typed value. An absent selector, `null`, `"null"`, `123`, and `"123"` are all different values, objects compare regardless of key order, and a rule id never matches another rule's title. `dedup_fingerprint` and the `group_by` `incident_id` become 32-character display ids, the first 128 bits of SHA-256 over the identity; when another live alert or incident holds an id, the next candidate is used, so an id never names two. Capture reuses the ids the stores assign and starts a new generation when a different identity or tenant arrives under a held id.

Alert-pipeline snapshots move to version 3 and store each identity. Snapshots from earlier releases still restore: dedup alerts and `group_by` incidents have their identities rebuilt from their stored values and keep their 16-character ids until they resolve.

Several other keys built from caller-controlled values could also run fields together. An inhibition `equal` value containing the separator could make a target match a source with different values and be muted. A multi-field `value_count` could count two distinct tuples as one. A disposition field could make two different dispositions share an idempotency key, so the second was dropped as a duplicate, or share a capture bundle. These keys now switch to a length-prefixed form when a value contains the separator, and keep their earlier form otherwise, so persisted state still matches. In `entity_graph` grouping, a JSON `null` no longer acts as a join value, so results with a null entity field stop merging into one incident. The HTTP enricher's response cache keyed on 64-bit hashes of the body and headers; it now keys on the exact request.

**Breaking changes:** `group_fingerprint` is replaced by `IdentityKey::group`, `IncidentStore::can_assign` takes an `IdentityKey`, `AdmittedEvent` gains `incident_key`, and `CacheKey` replaces `body_hash` and `headers_hash` with `body` and `headers`. Alert-pipeline snapshots move to version 3, which older releases cannot read.

### CI keeps its build caches under the repository's 10 GB limit (#807)

The Actions cache held about 10.8 GB, over the 10 GB that GitHub keeps per repository, so it evicted entries the next run needed. The three engine workflows built the same `rsigma-convert` dependencies into three entries and now share one. The weekly fuzz workflow no longer uses the cache at all: one job compiles every harness and the 33 fuzz jobs run its binaries, where each job used to compile the whole fuzz crate and install cargo-fuzz from source. Its corpus moves from the cache, which evicted it before the following week's run, to a `fuzz-corpus-<target>` artifact kept for 90 days, so each run on `main` starts from the inputs the previous one found.

### The CLI integration tests build as one test binary (#806)

Each of the 81 `cli_*.rs` files in `crates/rsigma-cli/tests/` was its own test target, so every build compiled and linked 81 executables, about 1 GB of linker output, and linking dominates the Windows and macOS test jobs. The files are now modules of a single `cli` target rooted at `tests/cli.rs` (`autotests = false`). The file layout and the 1,402 tests are unchanged; a rebuild of the suite with CI's settings drops from about 12.5 to 4.5 seconds on a 4-job macOS build. To run one file's tests, filter on its module, for example `cargo test -p rsigma --test cli cli_daemon_nats::`. The three `engine explain` insta snapshots are renamed for the new module path.

### CI builds the CLI once for its smoke and SigmaHQ corpus checks (#805)

The `Sigma Corpus Regression`, `MCP Smoke`, and `Output Format Smoke` jobs each compiled `rsigma` on their own, and the corpus job spent about six minutes on a release build (thin LTO, one codegen unit) to run about ten seconds of checks. They are now one `CLI smoke and Sigma corpus` job that builds an all-features debug binary once and runs the MCP smoke test over stdio and HTTP, the `--output-format` smoke test, and every corpus check: `rule validate`, the `rule fmt` round trip, validation with the dynamic pipelines, and the `pipeline resolve` goldens. The corpus checks take under a minute on the debug binary. The testing guide now lists the `rule fmt` check it was missing.

### CI runs the test suite with cargo-nextest (#804)

`cargo test` ran the workspace's 193 test binaries one after another, which took about 4 minutes of the Windows test job and 2.5 minutes on Linux. The `test` matrix and the `coverage` job now run the suite with [cargo-nextest](https://nexte.st/), which runs tests from every binary in parallel, each in its own process. Doc tests and the rstix `interop` and `taxii_interop` suites, which drive their own harness, still run through `cargo test`. The new `.config/nextest.toml` leaves those two suites out, flags tests that run past 60 seconds, and kills a test after five minutes so a hang fails the job instead of holding the runner. Plain `cargo test` still runs everything locally.

`rsigma mcp serve --http` now prints the address it bound rather than the one it was given, so `--http 127.0.0.1:0` reports the port the OS picked. The MCP HTTP exposure tests use this to start on port 0 instead of probing for a free port, and send each request in a single write. The server answers 401 and 403 without reading the request body, and on Windows, closing a connection with unread bytes resets it and the client loses the response; under nextest's scheduling the test client hit that race regularly on the Windows runner.

### CI no longer type-checks the workspace twice (#803)

The `Check` job ran `cargo check --workspace --all-targets --all-features` on the same pinned toolchain, targets, and features that the `Clippy` job compiles with `cargo clippy`, so the step only repeated work. It is removed; `Check` keeps the fuzz crate and the `--no-default-features` builds that no other job covers.

### Correlation windows and suppression stay correct with far-future and out-of-order timestamps (#802)

Correlation window state was kept in arrival order and expired only from the front, so one event with a far-future timestamp stopped every later entry from expiring: a sliding window grew without limit and kept firing, a tumbling window treated current events as late, a session stayed open, and an alert fired by such an event suppressed its group until the clock caught up. Any out-of-order arrival had milder versions of the same effects, and a temporal correlation could match hits further apart than its `timespan`.

Each event timestamp is now bounded by the wall clock. An event more than `max_future_skew` ahead (default `5m`, set with `--max-future-skew` on `engine eval` and `engine daemon` or `daemon.correlation.max_future_skew`) is skipped for correlation while its detections still fire, and the daemon counts it in `rsigma_correlation_future_events_skipped_total`. A smaller lead is clamped to the wall clock. State restored from `--state-db` gets the same bound, and the daemon logs how many restored windows it dropped.

Window entries and retained events are kept ordered by timestamp. A sliding window ends at the newer of the event and the group's newest entry, so a late event cannot stretch it past its `timespan`; a session window discards an event from a session that already closed instead of restarting or extending the current one; and an older event never makes a session look idle. Suppression is measured on the group's newest event time on both direct and chained correlations, a last alert after that time counts as expired, and state eviction drops such records.

`max_group_entries` now defaults to 10,000 entries per group instead of unbounded. For `event_count` and `value_count` the default rises to one more than the largest threshold in the condition, so the cap never stops a count short of a value the condition compares against (for `value_count`, once the cap counts distinct values; see the entry above). An explicit cap is used as given. The load-time warning about long windows without a cap is gone, since every group now has one.

### Rule partitioning keeps every rule an event can match, and prefilters apply under schema routing (#801)

Per-schema rule partitioning (`--schema-partition-rules`) compiles each platform-locked pipeline-set with only the rules for its schemas' products. An event whose resolved product fell outside that set missed the removed rules, although the full rule set would have evaluated them: an event whose own `product` field contradicts its schema, and an event whose schema tied with one implying a different logsource. Such events are now also evaluated against the removed rules, compiled for that set the first time an event needs them from one shared copy of the parsed rules. With `--logsource-routing`, partitioning no longer changes any result.

`--bloom-prefilter`, `--bloom-max-bytes`, and `--cross-rule-ac` had no effect with `--schema-routing`, in both `engine daemon` and `engine eval`, because the per-schema engines never received them. They now apply to every per-schema engine, through the new `SchemaRouter::set_bloom_prefilter`, `set_bloom_max_bytes`, and `set_cross_rule_ac`.

The bloom prefilter's small filters let through up to about 50 times more non-matching haystacks than their sizing target, because each trigram's bit positions formed an arithmetic progression that overlapped heavily with other trigrams'. Each position now comes from an independent hash, and measured false-positive rates match the target. Matching results are unchanged.

The daemon exposes `rsigma_cross_rule_ac_unindexed_fields`, the number of fields the cross-rule Aho-Corasick prefilter left without an automaton in the loaded rule set.

### Prefilters and schema-derived pruning no longer skip rules that could match (#799)

Three optimizations could drop a rule that would have matched. The cross-rule Aho-Corasick prefilter (`--cross-rule-ac`) pruned rules on a field that got no automaton, because the field had more than 100,000 patterns or its automaton failed to build, whenever another field kept the index non-empty. It also pruned rules with an empty `|contains`, `|startswith`, or `|endswith` value, which matches every string. A rule is now pruned only when every one of its needles is non-empty and sits in an automaton the build produced, a field left without one is logged as a warning, and `Engine::cross_rule_ac_unindexed_fields` reports how many fields that was.

The bloom prefilter (`--bloom-prefilter`) gave a field it had deliberately left unfiltered (a needle shorter than three bytes, or eviction by the memory budget) a new filter built from only the next rule added with `add_rule`, so earlier rules on that field were short-circuited. Such a field now stays unfiltered until the next full rebuild.

With `--logsource-routing` and schema routing, Windows ECS events that carry `host.os.kernel` tied between `ecs_windows` and `ecs_linux`, and the name tie-break labelled them Linux, pruning every Windows rule. `host.os.kernel` is no longer a Linux marker, and the two signatures exclude each other, so an ECS event with markers for both platforms or for neither (a macOS host, for example) is plain `ecs` and implies no product. More generally, when an event's winning schema ties at its specificity with a schema that implies a different logsource, the router now evaluates it without the schema-derived logsource and counts it in the new `rsigma_events_ambiguous_logsource_total` daemon counter (`SchemaRouter::logsource_ambiguous_total` in the library).

### Deeply nested input no longer overflows the stack (#797)

Several parsers recursed once per nesting level with no bound that covered every form of nesting, so crafted input aborted the whole process with a stack overflow instead of returning an error. A Sigma condition made of a long run of `not` operators passed the 64-level condition depth check, which counted only parentheses. Parentheses and each `not` in a run now count toward the same limit. A detection key with thousands of `[any]` or `[all]` segments desugared through one level of recursion per segment. At most 8 array quantifier scopes may now enclose a detection item, counting the quantifiers in its key, in enclosing block keys, and in the path a block body hands down. In STIX patterns, parenthesized comparisons and nested `IN` lists now go through the 64-level depth check, qualifier chains (`WITHIN`, `REPEATS`, `START`/`STOP`) count toward it, and the 256-observation and 256-comparison limits are enforced while the pattern is parsed rather than after the whole tree is built, so the observation-limit error now points at the first observation past the limit. Reverse conversion (`rule reverse` and the MCP `reverse_convert` tool) rejects a Lucene query longer than 64 KiB or nested more than 64 levels deep. Correlation cycle detection no longer recurses, so a long chain of correlation references loads in `evaluate_events` and on a daemon reload instead of crashing. A filter, and a pipeline `add_condition` step, used to wrap the condition of every rule it targets in a new `and`, so thousands of filters or steps on one rule nested its condition thousands of levels deep and crashed evaluation and conversion. The added condition is now one more operand of the rule's top-level `and`, which also drops a redundant pair of parentheses from the converted query when the rule's own condition is an `and`. Deserializing a `ConditionExpr` fails once the tree is deeper than the new `rsigma_parser::condition::MAX_CONDITION_TREE_DEPTH` (256), and deserializing an `IrCondition`, `IrDetection`, or `IrMatcher`, including from the HIR cache, fails once the levels of all three together pass the new `rsigma_ir::MAX_HIR_DEPTH` (256). The HIR cache also failed to load the deepest condition and the deepest nested detection the parser accepts, because its decoder stopped at 256 nested CBOR containers. It now allows the nesting every tree within `MAX_HIR_DEPTH` needs and decodes on its own stack.

### Performance regression gate runs only on labeled PRs (#796)

The coarse performance regression gate no longer runs on every pull request that touches the evaluator, daemon intake, dependencies, or the toolchain. It runs only on PRs labeled `performance`, starting when the label is added and again on each push while it stays. The gate spent about 20 minutes per run, mostly on two cold release builds, and its only failures were noise from the shared runner on dependency updates. Weekly and manually dispatched measurements still run the full performance matrix.

### Correlation window attributes work in `custom_attributes`, pipelines, and overlays (#795)

`rsigma.window` and `rsigma.gap` were read only as top-level keys. Inside a `custom_attributes:` block they were silently ignored, so a session window ran as a sliding one, and lint did not check them there. A pipeline's `set_custom_attribute` changed the attribute but not the window the engine and backends used, and ruleset overlays rejected both keys. All three now set the window. The `custom_attributes:` block wins over a top-level key, which wins over `correlation.window` and `correlation.gap`, and lint checks whichever spelling is in effect. Parsing stays strict, but an override that switches a session window to `sliding` or `tumbling` drops the gap rather than failing; switching to `session` still needs a gap. An overlay cannot remove these attributes with `null`. Library users who change the attributes after parsing call the new `CorrelationRule::apply_window_attributes`; `apply_pipelines_to_correlation` and overlays call it for them.

### Correlation rules guide (#794)

The docs have a new [Correlation Rules](docs/content/guide/correlations.md) guide. It covers all eight correlation types with examples, group-by and aliases, time windows and window modes, chaining, suppression and reset, state and memory, and how to test and debug a correlation. Core Concepts, Evaluating Rules, and Troubleshooting link to it.

### NATS connections over TLS no longer panic (#773)

`engine daemon` panicked on its first NATS connection whenever that connection was upgraded to TLS: with `--nats-require-tls`, a `tls://` URL, or a server that requires TLS. So did `pipeline resolve`, `rule validate --source` and the daemon on a dynamic NATS source. async-nats builds its rustls client config from the process-default `CryptoProvider`, and every build with `daemon-nats` compiles both aws-lc-rs and ring (the CLI links aws-lc-rs through jsonschema and ureq), so rustls could not choose one. The CLI now pins aws-lc-rs at startup, the provider the API listener uses, and `rsigma-runtime` pins it before each of its NATS connections when its `otlp` feature brings the second provider, as its webhook and OTLP clients already do.

### Dependency updates and `async-nats` 0.53 TLS changes (#774)

Rolls up the Dependabot PRs #764, #765, #766, #767, #768, and #769 plus the updates past the 7-day cooldown, with `Cargo.lock`, `fuzz/Cargo.lock`, `ci/wasm-smoke/Cargo.lock`, `editors/vscode/package-lock.json`, and `docs/package-lock.json` regenerated against current `main`. Every changed version was released on or before 2026-11-20. `async-nats` 0.52 to 0.53 (#767) changes how the client decides to use TLS and which cluster servers it trusts: a NATS client certificate (`--nats-tls-cert`) now requires TLS as `--nats-require-tls` does, so a daemon with a client certificate refuses a server that does not negotiate TLS. When TLS is required, it applies to every server, including the servers the cluster announces and reconnects, announced servers are verified against a host name the client trusts, and an announced entry that is not `host:port` is skipped. Rust: `rusqlite` 0.43 (#768), whose use-after-free fixes are in optional features rsigma does not enable and whose bundled SQLite is unchanged, `cel` 0.16.0 (#769), which widens durations to the `google.protobuf.Duration` range, `regex` 1.13.2 (#764, #766), which fixes two panics and incorrect match offsets for some alternations in `regex-automata`, `rmcp` 3.11.0, and the rest of the patch group (#766). `env_logger` stays at 0.11.11, since 0.11.12 only raises its MSRV and would add a second `jiff`. CI: `taiki-e/install-action` v2.90.6, `EmbarkStudios/cargo-deny-action` v2.1.3, and `actions/setup-go` v7.1.0, pinned by commit SHA (#765). Docs: `@docmd/core` and `@docmd/plugin-git` 0.9.7 to 0.10.1, with the rendered pages unchanged. The pySigma engine image takes `certifi` 2026.11.20, `pyyaml` 6.0.4, and `types-pyyaml` 6.0.12.20261113 and stays on pySigma 2.1.0. Not taken because they are inside the cooldown: `yamlpath` and `yamlpatch` 1.33, pySigma 2.1.1 and 2.1.2, `cel` 0.16.1, `rmcp` 3.12, `hickory-resolver` 0.26.4, `pest` 2.9.7, and `vscode-languageclient` 11.0.1. Held back: `clap` 4.6.8 and 4.6.9, whose derive code needs about 80 KiB more main-thread stack in debug builds, enough to overflow the 1 MiB main-thread stack of the Windows test binaries (release builds need about 140 KiB), the `python:3.15-slim` base image (#727), because `google-re2` still publishes no Python 3.15 wheel, `testcontainers` 0.28, which `testcontainers-modules` 0.15 does not accept, `reqwest` 0.13 in `rsigma-runtime` and `rsigma-mcp`, which changes the trust store of the outbound HTTP clients and needs its own change, and `tikv-jemallocator` 0.7.0 (#425), still excluded after the measured musl daemon throughput regression.

### Pipelines can apply modifiers before their transformations (#771)

pySigma applies value modifiers when it parses a rule, so its value transformations see `*foo*` for `F|contains: foo` and the encoded text for `F|base64: foo`. rsigma applies them when it compiles or converts the rule, so the same pipeline saw the raw value and could produce a rule that matches different events. For example, `set_value` on a `contains` item kept the `contains`, where pySigma makes it an exact match. A pipeline can now set `apply_modifiers: first` to rewrite the values the way pySigma does before its transformations run: `contains`, `startswith`, and `endswith` become `*` wildcards, and `base64`, `base64offset`, `wide`, `utf16`, `utf16be`, and `windash` encode the value. The default, `apply_modifiers: last`, keeps the current behavior. The processing pipelines guide describes both and the cases the rewrite leaves alone.

Breaking for library users: `Pipeline` has a new `apply_modifiers` field of type `pipeline::ApplyModifiers`, so a `Pipeline` literal must set it.

### Custom backend examples in the docs (#762)

The library docs' custom backend example used a `TextQueryConfig::PYSIGMA_DEFAULTS` constant and a `Backend::text_query_config` method that do not exist, and said the trait's default `convert_rule` does the work, when `convert_rule` has no default. The section now lists the required methods, points `convert_rule` at `convert_rule_via_ir`, and says to start a config from an existing one. The developer guide's example imported the `text_convert_*` helpers from the crate root, where they are not exported; it now imports them from `rsigma_convert::backend`.

### Test backend output matches pySigma for fieldref, regex, and field-less contains (#761)

The `test` backend rendered `fieldref` with `startswith`, `endswith`, or `contains` as `A startswith B`, where pySigma's `TextQueryTestBackend` renders `A=fieldref_startswith(B)`. It also rendered a field-less `contains` value as the bare term, `_="whoami"`, where pySigma adds wildcards: `_="*whoami*"`. A keyword list is unchanged, `_="whoami"`, as in pySigma. Its regexes now escape `bar` as well as `/`, as pySigma's test backend does. New engine cases cover these forms against pySigma, and they also check matching for fieldref with each substring operator, field-less `contains`, and a regex with a slash.

`TextQueryConfig` gains `field_eq_field_startswith_expression`, `field_eq_field_endswith_expression`, and `field_eq_field_contains_expression`, matching pySigma's `field_equals_field_*_expression`, and `Backend` gains `convert_keyword_contains`, which receives a field-less `contains` value and defaults to the regular keyword rendering. A field-less boolean now lowers to an exact match of the word in the IR, like a field-less string, and matches the same events.

Breaking for library backends: a `TextQueryConfig` literal must set the three new fields.

### Base64 keywords match in PostgreSQL and LynxDB (#760)

A keyword with `base64` or `base64offset`, such as `'|base64offset|contains': IEX`, never matched in PostgreSQL or LynxDB. Each encoded form is a fragment of a longer base64 string, and both backends searched for it as a whole word: PostgreSQL through full-text search, and LynxDB through `search`, which skips segments whose bloom filter lacks the fragment. PostgreSQL now matches each fragment as a substring of the event text with `ILIKE`, or `LIKE` with `cased`, and LynxDB with a `match(_raw, ...)` regex in `where`. Library backends receive these fragments through the new `Backend::convert_keyword_substr` method, which defaults to the regular keyword rendering.

### Cased keywords convert case-sensitively or fail (#759)

Conversion ignored `cased` on a field-less value, such as `'|cased': WhoAmI`, and rendered a case-insensitive keyword, so the converted rule also matched `whoami` while evaluation did not. LynxDB now renders a cased keyword in `where` as `match(_raw, "WhoAmI")`, without `(?i)`. PostgreSQL full-text search can't match case, so the conversion now fails, as it does for a keyword with `startswith`. The test backend keeps the plain term, as pySigma does.

Breaking for library backends: the new `Backend::convert_keyword_str_cased` method receives cased keywords, and its default rejects them. A backend that can match a keyword case-sensitively overrides it.

### Field-less keys that can never match fail to parse (#758)

A detection key without a field name, such as `'|cidr': 10.0.0.0/8`, `'|gt': 5`, `'|hour': 3`, `'|fieldref': User`, or `'': null`, parsed and compiled, but no event could match it, and with `|neq` every event matched. `rule validate` and `rule lint` accepted these rules. These keys now fail to parse with an error naming the modifier, as `'|exists': true` and a null keyword already did, and as pySigma rejects them. A field-less boolean, such as `'': true`, now matches the word `true` as a boolean keyword does, instead of never matching.

Breaking: rules with these keys no longer load. They never matched, or with `|neq` always matched, so remove the key or bind it to a field.

### Docs tables with `|` in code (#756)

Eleven table cells in the docs and two in the `rsigma-eval` README had an unescaped `|` inside inline code, such as `|expand` or `|windash`. Markdown splits table cells before it reads code spans, so each pipe ended its cell and cut the row short: the `value_placeholders` row in the processing pipelines guide stopped at "placeholders in", and the modifier rows in the conditions reference lost their descriptions. The pipes are escaped, and the docs build now fails on an unescaped `|` in a table row's inline code. The modifiers reference also said that `|all` with a single value is rejected; it is accepted, matches like the value without `|all`, and `rule lint` flags it as `single_value_all_modifier`.

### `hashes_fields` keeps `neq`, `all`, and `cased` (#755)

The `hashes_fields` transformation replaced a `Hashes` item with new per-algorithm items that had no modifiers, so a filter such as `Hashes|contains|neq: MD5=...` became a positive match on `FileMD5` and the rule fired only on the hashes it meant to exclude. `all` was dropped the same way, so a rule that required every listed hash matched any one of them, and `cased` was lost. The new items now keep `neq`, `all`, and `cased`, and are joined by De Morgan's laws: a negated item excludes every listed hash, and an `all` item requires each of them. This applied in evaluation and in conversion. pySigma 2.1.0 drops these modifiers too, so a converted negated hashes item now differs from pySigma's, which matches the excluded hashes.

### PostgreSQL `cidr` on values that are not addresses (#754)

The PostgreSQL backend cast a `cidr` field straight to `inet`, so a single row holding a value that is not an IP address, such as the `-` Windows logs for a missing address, failed the whole query with `invalid input syntax for type inet`. The value is now cast only when its text is an IPv4 or IPv6 address of the network's family, so other values do not match, as in the rsigma engine. In columns mode the address may carry a mask, so an `inet` column still matches. Converted queries change shape: `("field")::inet <<= '10.0.0.0/8'::cidr` becomes `(CASE WHEN ("field")::text ~ '^...$' THEN ("field")::inet END) <<= '10.0.0.0/8'::cidr`.

### `exists` honors `neq` (#753)

`Field|exists|neq: true` now matches when the field is missing, as `neq` negates the whole detection item. Before, lowering handled `exists` before applying `neq` and dropped it, so the item behaved like `Field|exists: true` and matched the opposite events, in evaluation and in every conversion backend, without a warning.

### `convert_type` accepts `num` and rejects values it can't convert (#752)

The `convert_type` pipeline transformation now accepts `target_type: num`, pySigma's name for a number, and parses each value as an integer or a float the way pySigma does. Before, `num` was not recognized, so a pipeline written for pySigma left every value unchanged without an error. An unknown or non-string `target_type` is now rejected when the pipeline loads, and `re`, `cidr`, `fieldref`, and `exists` values are left alone, as in pySigma.

Breaking: a value that can't be converted, such as `foo` with `target_type: num` or `int`, now fails the rule with an error naming the value and the rule, as pySigma does. Before, it was kept unchanged.

### String value transformations leave regex, CIDR, and field reference values alone (#751)

The `replace_string`, `map_string`, and `case` pipeline transformations no longer rewrite the values of `re`, `cidr`, and `fieldref` detection items, matching pySigma, whose string value transformations skip those value types. Before, `case: upper` turned the regex `^\d+$` into `^\D+$`, which matches the opposite characters, and `replace_string` or `map_string` could rewrite a CIDR network or the name of the referenced field, all without an error. This applied in evaluation and in conversion.

### Modifiers in `add_condition` keys (#750)

An `add_condition` key such as `IpAddress|cidr` is now parsed like a rule's detection key, so the condition matches `IpAddress` with the `cidr` modifier. Before, the whole key was taken as the field name and the value was compared as a plain string, so the condition never matched: a negated exclusion let every event through and a plain condition stopped the rule from firing, both silently. This applied to every modifier, in evaluation and in conversion. Keys are checked when the pipeline loads, so an unknown modifier or `|not` is an error, and a `re` value keeps `*` and `?` literal.

[v0.28.0...v0.29.0](https://github.com/timescale/rsigma/compare/v0.28.0...v0.29.0)

## [0.28.0] - 2026-11-24

**TL;DR**
RSigma v0.28.0 is the "detection engineering at scale" release: a single daemon serves several tenants with their state kept apart, named rulesets curate and pin the rules each one runs, STIX and TAXII feeds and pushed watchlists turn threat intel into detections, and five security advisories are fixed in the PostgreSQL, LynxDB, and Fibratus backends and the STIX store. It is the largest RSigma release to date.
* Multi-tenancy: one daemon serves several tenants, bound only by operator-issued tokens, sources, and NATS subscriptions. Correlation, dedup, incident, silence, risk, and disposition state is keyed per tenant, `daemon.tenancy.quotas` caps each tenant, API routes are scoped to the token's tenant, and sinks route by `{tenant}` (#732).
* Rulesets: `rulesets:` curates rules with selectors, overlays, and a deterministic lockfile, with the `rsigma ruleset` command group and `--ruleset` on the rule, eval, convert, and hunt commands (#712). Several rulesets run side by side in eval and the daemon, each with its own pipelines and correlation state (#715), and the `convert:` manifest with `rsigma backend build` converts groups of rules into queries plus a per-rule manifest (#717).
* Threat intel: TAXII 2.1 collections and STIX bundles become dynamic source values (#722), `watchlist` sources take indicators pushed over the API and rebuild the rules that reference them (#716), and `rule draft --from-stix` drafts Sigma rules from STIX indicators (#731), thanks to @SecurityEnthusiast.
* Enrichment: templates read fields the rule did not match from the event, and the daemon keeps the event only as long as an enricher needs it (#739). A lookup that finds nothing is a miss with its own `on_miss` handling, and the `http` enricher gains `default` and `miss_status` (#740). New `dns` (#708) and `mmdb` (#706) enrichers, with `mmap: true` for `mmdb` cutting idle memory with a 93 MB database from 113 MB to 21.5 MB (#741), and a hosted-API GeoIP recipe (#735, thanks to @Vlam9988).
* Throughput: daemon intake no longer wakes the whole thread pool for small batches, cutting system CPU for 1,000,000 events and one rule that matches them all from 5.66 s to 0.97 s, and `--worker-threads`, `--detect-threads`, and `--detect-inflight` size the pools (#742). Sinks deliver a batch at once, taking 100,000 events to NATS JetStream from 12.21 s to 0.65 s and to OTLP from 16.65 s to 0.59 s, and retries no longer repeat deliveries the sink knows went out (#743). A stdout sink that keeps up with its queue writes on its own thread, so batching does not slow down a daemon whose enrichers are the slow stage (#747). `engine daemon --input stdin` runs one batch to the end of input and exits, for serverless and cron callers (#714).
* Correlation and output: chained correlations carry their contributing `events` or `event_refs`, plus `event_sources` naming the rule and child correlation behind each event (#737). OCSF findings are written by eval, backtest, sinks, and webhooks (#711), and `udm_events.yml` canonicalizes Google SecOps UDM events (#705), thanks to @SecurityEnthusiast.
* Config safety: unknown keys in `rsigma.yaml` and in enricher, webhook, risk, and dynamic source files fail at load with the key named, and the daemon reloads when the enrichers, alert-pipeline, or risk file changes (#738).
* Security: the PostgreSQL backend escapes quotes in field names and expands placeholders once ([GHSA-799c-444p-fhj7](https://github.com/timescale/rsigma/security/advisories/GHSA-799c-444p-fhj7), #718), the LynxDB backend rejects unsafe field names and expands placeholders once ([GHSA-f96v-37xh-p653](https://github.com/timescale/rsigma/security/advisories/GHSA-f96v-37xh-p653), #719), the Fibratus backend rejects unsafe field names ([GHSA-98v4-pmv2-h8qq](https://github.com/timescale/rsigma/security/advisories/GHSA-98v4-pmv2-h8qq)) and escapes YAML line breaks ([GHSA-gx4c-rpx5-2w58](https://github.com/timescale/rsigma/security/advisories/GHSA-gx4c-rpx5-2w58), #734), and STIX ids are validated before they name a store file ([GHSA-g52x-rcvw-c2qw](https://github.com/timescale/rsigma/security/advisories/GHSA-g52x-rcvw-c2qw), #733), all five reported by @nexus8222. `async-nats` 0.52 stops a header `\r` from panicking the NATS source (#723), and `url` 2.5.9 fixes RUSTSEC-2026-0592 (#738).
* Dependencies: Dependabot roll-ups with pySigma 2.1.0 in the engine test image (#723, #730), `psm` 0.1.32 with the `cargo deny` license exception for `ar_archive_writer` (#726), and the VS Code extension declaring VS Code 1.91 (#725).
* Breaking: unknown `rsigma.yaml` keys stop every command with exit `3`, and unknown or inapplicable keys in enricher, webhook, risk, and source files fail to load (#738). An enricher with `default: null` injects `null` on a miss (#740). `--input stdin` exits `3` when stored state cannot be restored and `4` when a run does not complete (#714), and a zero `--buffer-size`, `--batch-size`, or `--sink-batch-max` is rejected (#742). LynxDB and Fibratus conversion rejects field names outside their identifier syntax (#719, #734), and STIX ids outside the STIX 2.1 type-name rules no longer parse (#733). Correlation, alert-pipeline, risk, and disposition snapshots move to version 2, which older releases cannot read (#732). In the libraries, `EnricherConfig` and `EnrichersConfigError` are `#[non_exhaustive]` (#738), `EnrichErrorKind` gains `Miss` (#740), `CorrelationBody` gains `event_sources` (#737), the tenancy types gain tenant fields (#732), `RuleHeader` gains `ruleset` and `CorrelationSnapshot` gains `rulesets` (#712, #715), `SourceType` and `DataFormat` gain variants (#716, #722), `DraftError` (#731) and `StixIdError` (#733) gain variants, `TickOutput` and `RiskOutput` gain `finding_links` (#711), and Fibratus `sanitize_field` is replaced by `field_ident` (#734). See the migration notes in the entries below.
* Docs and CI: the docs home page is redesigned and every internal fragment link is checked at build time (#710), the fuzz crate is checked on every PR (#724), the agent skill covers schema pipelines, hunting, and rule set review (#707), and `rsigma --features` lists every optional feature, checked against the crate manifest (#745).

### Faster stdout delivery with enrichers (#747)

A stdout sink whose worker keeps up with its queue now writes each batch on a dedicated `rsigma-stdout` thread. Before, every batch went through Tokio's `block_in_place`, which moves the runtime worker to another thread for the write. When enrichment is the slow stage, the sink worker drains about two results at a time, so that move happened about every second result, and the enrichment task kept changing threads. Batched delivery (#743) made each write cheaper, so the worker returned to its queue sooner, woke more often, and moved the runtime more often: at the default `--sink-batch-flush-ms 0`, an enriched daemon ran slower than before #743. A worker that falls behind, with results still queued behind the batch it drained, keeps writing in place, so a busy sink pays no round trip to the writer thread. Delivery order, retries, and the lines a retry skips are unchanged.

On an Apple M4 Pro (12 cores), stdin batch mode to stdout piped to `wc -l`, 1,000,000 events, wall and system seconds before #743, before this change, and after, medians of 14 interleaved runs:

- One MMDB enricher on every result: 5.63 s / 4.31 s, 6.46 s / 3.98 s, and 5.28 s / 2.41 s.
- Three MMDB enrichers with a `default` on every entry: 6.93 s / 6.48 s, 7.50 s / 5.37 s, and 6.92 s / 3.58 s.
- The same two configs with `--sink-batch-flush-ms 50`, and runs without enrichers: unchanged within noise.
- One rule matching every event, without enrichers (`scripts/perf/stdin-daemon.sh`, 11 interleaved runs): 0.86 s before and 0.87 s after.

Library API: `DeliverySink::deliver_batch` takes a `backlog` flag, set when more results were already queued behind the batch. The default implementation ignores it.

### `rsigma --features` lists `ocsf` and `mmdb-mmap` (#745)

`rsigma --features`, the `rsigma --version` features line, and the "Compiled-in features" footer of `rsigma --help` left out `ocsf` and `mmdb-mmap`, so a binary built with either feature did not report it. Both are listed now, and a default build reports `daemon` and the `ocsf` it implies. A unit test compares the list with the `[features]` table of the `rsigma` crate's `Cargo.toml`, so a feature added to the manifest without being listed fails the build's tests.

See [Detecting features at runtime](https://rsigma.io/reference/feature-flags/#detecting-features-at-runtime).

### Batched sink delivery (#743)

Each sink worker now makes the first delivery attempt for everything it drained from its queue at once, up to `--sink-batch-max` results. Stdout, `file://`, and `unix://` sinks write the batch with one write instead of one or two writes per line. The NATS sink publishes every message of the batch and then awaits the JetStream acks together, instead of one publish-and-ack round trip per message. The OTLP sink exports the batch in one request instead of one per result. A result that fails in the batch is retried on its own with the same retry budget, backoff, and DLQ routing as before. Webhooks still post one request per result.

On an Apple M4 Pro (12 cores), stdin batch mode, one rule matching every event, wall and system seconds before and after, medians of 7 interleaved runs unless noted:

- 1,000,000 events to stdout piped to `wc -l`: 1.36 s / 1.06 s to 0.93 s / 0.65 s.
- 1,000,000 events to a file sink: 3.53 s / 3.52 s to 0.94 s / 0.70 s.
- 1,000,000 events to stdout redirected to `/dev/null`, which was slower than a pipe: 2.42 s to 0.91 s wall (median of 3).
- 100,000 events to a NATS JetStream sink on a local server: 12.21 s to 0.65 s wall (median of 3), every message stored.
- 100,000 events to an OTLP/gRPC sink on a local collector: 16.65 s to 0.59 s wall (median of 3).

Retries no longer repeat deliveries the sink knows went out:

- Stdout skips the lines a failed write already delivered, and ends a line the failure cut off before the next write. Before, a retry could write lines twice.
- NATS remembers which messages of a failed result JetStream confirmed, and a retry publishes only the others. Before, a retry republished every message of the result.
- A webhook retry starts at the result whose request failed, keeping each request's signing id and timestamp. Before, a retry re-posted results of the same delivery that had already gone out.

The OTLP sink now reads the collector's partial success over both OTLP/gRPC and OTLP/HTTP. Rejected log records are counted on the new `rsigma_sink_otlp_rejected_records_total{sink}` counter and logged in a warning at most once every 10 seconds. They are not retried, as the OTLP specification asks.

`--sink-batch-flush-ms` (and `daemon.output.batch_flush_ms`) now works: a batch smaller than `--sink-batch-max` waits up to that many milliseconds for more results before it is delivered.

Library API: `DeliverySink` gains `deliver_batch` with a default that delivers one result at a time and stops at the first failure, `OtlpSink` gains `with_metrics`, and `MetricsHook` gains `on_sink_otlp_rejected_records` with a default no-op body.

Behavior changes:

- The `--sink-batch-flush-ms` default changes from 50 to 0, which delivers whatever is queued at once, as the daemon effectively did before because the setting had no effect. `DeliveryConfig::default()` changes the same way.
- The NATS sink publishes a whole batch before it awaits the acks, so a message retried after a failed ack can land after messages published after it. Before, a failed message was retried before the next one was published.

See [`engine daemon`: Output sinks and DLQ](https://rsigma.io/cli/engine/daemon/#output-sinks-and-dlq).

### Faster daemon intake (#742)

Small detection batches no longer spread across every Rayon thread. Detection runs on the calling thread until a batch's projected cost reaches 500 µs and then forks the rest, and parsing stays on the calling thread for batches under 32 KiB of input. With cheap rules or small events, waking the whole pool per batch used to cost more than the work: idle workers spun and slept between batches, which showed up as system CPU several times the wall time. Results and their order are unchanged.

The stdin reader also forwards lines in chunks of up to 256 instead of one channel send per line, and still forwards a line on a slow pipe before the next read blocks.

On an Apple M4 Pro (12 cores), stdin to stdout, 1,000,000 events, medians of 7 interleaved runs, wall and system seconds before and after:

- One trivial rule matching every event: 1.63 s / 5.66 s to 1.31 s / 0.97 s, and with correlation rules' in-flight depth of 1, 1.90 s / 13.42 s to 1.55 s / 0.98 s.
- One trivial rule matching nothing: 0.57 s / 2.77 s to 0.37 s / 0.18 s, and at in-flight depth 1, 1.19 s / 8.81 s to 0.89 s / 0.09 s.
- The 3,132-rule SigmaHQ tree over Windows events: wall time unchanged (4.87 s to 4.89 s, and 4.88 s to 4.78 s at depth 1), with system time up 5 to 9%.

The `Input channel full, backpressure applied` warning is logged at most once every 10 seconds with a `suppressed` count instead of once per occurrence; `rsigma_back_pressure_events_total` still counts every occurrence, and now counts OTLP ingestion too. The input queue gauge no longer overcounts an event whose send failed at shutdown, and the `rsigma_pipeline_latency_seconds` help text now says it stops at dispatch, before enrichment and sink delivery.

New `--worker-threads`, `--detect-threads`, and `--detect-inflight` flags and the matching `daemon.runtime` config keys size the Tokio and detection thread pools. `RAYON_NUM_THREADS` and `RSIGMA_DETECT_INFLIGHT` remain as fallbacks. The daemon logs the effective sizes at startup, and logs why the in-flight depth stays 1 when correlation rules are loaded. The daemon page gains measured tuning guidance.

Library API: `rsigma-runtime` gains `init_detection_pool` and `detection_threads`.

Behavior changes:

- `--buffer-size 0`, `--batch-size 0`, and `--sink-batch-max 0` are rejected. A zero `daemon.input.buffer_size`, `daemon.input.batch_size`, or `daemon.output.batch_max` in a config file stops the daemon with exit code 3. Before, a zero buffer size panicked and the other two were accepted without effect.

See [`engine daemon`: Throughput](https://rsigma.io/cli/engine/daemon/#throughput).

### Memory-mapped mmdb databases (#741)

An `mmdb` enricher entry can set `mmap: true` to memory-map its database instead of reading it into memory. It needs the new `mmdb-mmap` feature, which the prebuilt binaries and the Docker image include. With a 93 MB database, the daemon's idle resident memory dropped from 113 MB to 21.5 MB (18.5 MB without enrichers), and the mapped pages live in the operating system's page cache, which processes that map the same file share. Once pages are resident, lookups cost the same as with the file in memory. The default stays the eager read.

A mapped file must be replaced by renaming a new file over it, as `geoipupdate` does: writing to it in place can crash the daemon with `SIGBUS`. `mmap: true` without the feature, `mmap: true` on another enricher type, and entries on one database that disagree on `mmap` fail at load.

The enrichers guide gains sizing notes for `mmdb`: memory per database, lookup cost, and why one entry with several fields is cheaper than several entries on the same file.

Library API: `EnricherConfig` gains `mmap`, and `rsigma-runtime` gains the `mmdb-mmap` feature.

See [Enrichers](https://rsigma.io/guide/enrichers/#mmdb-local-mmdb-lookup).

### Enricher miss handling (#740)

A miss, a lookup that ran and found no data for its key, is now its own outcome. It covers a `lookup` cache miss or an extract that matched nothing, a `stix` query with no objects or an extract that returned `null`, an `mmdb` address with no record or an empty projection, a `dns` NXDOMAIN or NODATA answer, and the new `http` miss statuses.

The `http` enricher honors `default`: when the response, after the optional `extract`, is `null`, it injects the default instead of `null`, also on a cache hit. The new `miss_status` list (for example `miss_status: [404]`) turns listed statuses into misses for APIs such as VirusTotal that answer an unknown indicator with 404: the body is not read, `default` is injected when set, and the status is cached for `cache_ttl` like a body. An extract error and every other failure still apply `on_error`, even with `default` set. The VirusTotal and hosted GeoIP recipes now use `miss_status` and `default`.

An explicit `default: null` now injects `null` on a miss for every enricher type, as the recipes that use it described. Before, it behaved like no `default` at all.

The new `on_miss: skip | null | drop` key handles misses separately from `on_error` on `lookup`, `http`, `stix`, `mmdb`, and `dns`, and falls back to `on_error` when absent. So `on_error: drop` with `on_miss: skip` fails closed on errors but keeps detections whose lookup found nothing. Misses report `status="miss"` in `rsigma_enrichment_total` when they are skipped or injected as `null`, and `drop` when they drop the result.

Misses log at debug level instead of one warning per result. Other enrichment failures log at most one warning per enricher every 10 seconds, and each warning carries a `suppressed` count of the failures since the previous one.

Breaking changes:

- An enricher with `default: null` now injects `null` on a miss instead of applying `on_error`. Remove `default` to keep the old behavior.
- `on_miss` together with `default` (including `default: null`), and a `miss_status` entry outside `300..=599`, fail at load with `enricher '<id>': invalid '<field>': ...`.
- Library API: `EnrichErrorKind` is `#[non_exhaustive]` with a new `Miss` variant, so exhaustive matches need a wildcard arm. The `lookup`, `stix`, `mmdb`, and `dns` no-data outcomes return `Miss` instead of `Fetch`, displayed with a `no match:` prefix instead of `fetch failed:`. `EnricherConfig` gains `miss_status` and `on_miss`, `EnrichersConfigError` gains `InvalidValue`, and `Enricher` gains an `on_miss` method that defaults to `on_error`. `HttpEnricher` gains `with_default` and `with_miss_status`, and the five lookup types gain `with_on_miss`.

Behavior changes:

- Dashboards that sum `rsigma_enrichment_total` statuses see misses move from `skip` and `error` to `miss`.
- Enrichment failure warnings that repeated per result are folded into one warning per enricher every 10 seconds.

See [Enrichers](https://rsigma.io/guide/enrichers/#misses-and-errors).

### Enrichers read unmatched fields from the event (#739)

`${detection.fields.<name>}` in an enricher template now resolves fields the rule did not match on. A matched field still wins, even when its value is null or empty; otherwise the name is read from the event, as a whole top-level key first and then as a dotted path. Before, the value came only from `matched_fields`, so an `mmdb` or `dns` key such as `${detection.fields.SourceIp}` rendered empty for the usual rule that does not select on the address, and every lookup failed. An `mmdb` or `dns` key that still renders empty now says the field is neither a matched field nor present in the event. Webhook templates keep their behavior.

The daemon retains each detection's event automatically while a loaded enricher reads `${detection.fields.*}` or `${detection.event.*}`, so these templates no longer need `--include-event`. It strips the event right after enrichment unless `--include-event`, capture, or the rule's `rsigma.include_event: "true"` asks for it, and follows enricher reloads, logging the effective value when it changes. Retention serializes the event into every detection only while a loaded enricher reads the payload, the same work `--include-event` does. MCP `evaluate_events` retains and strips events the same way for the enrichers passed to it.

With capture on, the strip before delivery no longer removes the event of a rule that sets `rsigma.include_event: "true"`, or correlation `events`, `event_refs`, and `event_sources`.

Library API: `EnrichmentPipeline::needs_event`, `EnricherConfig::rendered_fields`, `strip_auto_retained_event`, `RuntimeEngine::set_include_event`, `LogProcessor::set_include_event` and `LogProcessor::include_event`, and in `rsigma-eval`, `set_include_event` on `SchemaRouter`, `RulesetEngines`, and `UnitEngine`.

Behavior changes:

- Enricher templates that rendered empty for unmatched fields now resolve them from the event, so enrichers that used to skip or fall back to their `default` now run.
- Capture no longer strips events that rules asked for, or correlation event payloads.

See [Enrichers](https://rsigma.io/guide/enrichers/#kind-and-template-namespaces) and [`engine daemon`](https://rsigma.io/cli/engine/daemon/).

### Strict config files (#738)

Enricher, webhook, risk, and dynamic source configs now reject keys that are unknown or that do not apply to an entry's type, at every level including `scope`, `retry`, `signing`, `stix`, `auth`, and `extract`. Each error names the key and lists the supported ones, so a typo such as `defualt:` or `fromat:` fails at load instead of being ignored. A dynamic source with an unknown `format`, `on_error`, or `refresh` value, an invalid `timeout`, or a `required` that is not a boolean fails instead of falling back to a default. In an enricher entry, a key set to an empty value (`headers: {}`) counts as absent. Duration errors in enricher, webhook, and risk configs now include the bad value.

Unknown `rsigma.yaml` keys are errors. Every command that reads the config prints `error: unknown config key '<key>' in <path>` for each one and exits `3`, and `rsigma config validate` fails on them. `rsigma config show` still prints the effective config. Keys of a feature this build leaves out, such as `daemon.stix_store` without `stix-enrich`, are known keys that only warn that the section is inert.

Bespoke enricher types registered with `register_builtin` now receive their custom keys, as the developer docs described. HTTP sources honor the documented `max_body_size` and command sources honor `max_stdout`, which override the 10 MiB cap for one source.

The daemon now reloads when the enrichers, alert-pipeline, or risk file changes, as the docs described. The watcher follows `.yml` and `.yaml` changes in the directory of each file, and a reload with an invalid file keeps the previous configuration.

`rsigma_runtime::parse_enrichers_config` validates an enrichers config without opening files or touching the network, and a new `fuzz_enrichers_config` target covers it.

Breaking changes:

- A config file with a key that is unknown or does not apply now fails to load. That includes `default` on `template` or `command` enrichers, which was ignored. For enrichers, webhooks, risk, and sources files, the daemon refuses to start and a reload keeps the previous configuration. MCP `evaluate_events` rejects the same enricher configs.
- Unknown `rsigma.yaml` keys stop every command that reads the config with exit `3`. `rsigma config validate` fails on them without `--strict`, which is kept, hidden, for compatibility.
- A dynamic source with an unknown `format`, `on_error`, or `refresh` value no longer falls back to `json`, `use_cached`, or `once`, and an invalid `timeout` or a non-boolean `required` is an error.
- Library API: `EnricherConfig` gains the public `extra` field, `output` becomes `Option<OutputFormatLabel>`, and both `EnricherConfig` and `EnrichersConfigError` are `#[non_exhaustive]`. `EnrichersConfigError` gains `UnknownField` and `InapplicableField`. `rsigma_eval::pipeline::sources::SourceType::Http` gains `max_body_size` and `SourceType::Command` gains `max_stdout`.

Migration: remove or fix the key or value the error names. Library code that matches `EnrichersConfigError` exhaustively needs a wildcard arm, and code that builds or exhaustively destructures `SourceType::Http` or `SourceType::Command` needs the new fields or `..`.

See [Enrichers](https://rsigma.io/guide/enrichers/#config-schema), [Dynamic Sources](https://rsigma.io/reference/dynamic-sources/#schema), and [`config validate`](https://rsigma.io/cli/config/validate/).

### Events and event sources on chained correlations (#737)

A chained correlation in `full` or `refs` event mode now carries the contributing `events` or `event_refs`, which it never did before. A parent receives the events its child correlations retained when they fired and fed it, so raw events behind a child that never fired are left out. Each event appears once, oldest first, even when a child re-fires and delivers it again, and the parent's own `timespan`, window mode, `rsigma.action`, and `rsigma.max_correlation_events` cap decide which events it keeps.

Every correlation result that carries `events` or `event_refs` now also carries `event_sources`, one entry per event. `rule` names the reference from the correlation's `rules:` list that the event matched, which tells the two sides of a `temporal` correlation apart, and `via` names the child correlation that delivered the event to a chained parent. OCSF findings carry `event_sources` in `evidences[].data`, and `strip_event` drops it with the events.

A parent's event mode and cap make its child correlations buffer events for it, even when their own mode is `none`. That adds memory bounded by the cap for each active child group, and the children's own results are unchanged. The default event mode is still `none`, which keeps no buffers.

Correlation state snapshots gain `seq`, `rule`, and `via` fields on buffered entries. Snapshots from earlier versions load, with an empty source, `{}`, for their restored events, and earlier versions ignore the new fields.

Breaking changes: code that builds `rsigma_eval::CorrelationBody` with a struct literal needs the new `event_sources` field. Consumers that reject unknown keys in correlation results see `event_sources` whenever an event mode is set.

See [Correlation in eval mode](https://rsigma.io/guide/evaluating-rules/#correlation-in-eval-mode).

### Hosted GeoIP API recipe (docs) (#735)

The `enrich_ip_geoip` recipe gains a hosted-API variant: an `http` enricher with a response cache, the API key in a header instead of the URL, and a jq `extract` that injects the same `{country, region, city}` shape as the `mmdb` variant, with `{country: "unknown"}` for addresses the provider has no record for. The CLI README lists the three GeoIP variants together again. Docs only.

Thanks to @Vlam9988, whose #713 proposed the hosted-API variant this recipe builds on.

### Daemon batch runs over stdin (#714)

`rsigma engine daemon --input stdin` is a one-shot batch runner for serverless and cron callers. It reads stdin to end of input, evaluates every event, drains every sink and the dead-letter queue, saves `--state-db`, and exits. A correlation window that spans batches fires in the run that completes it, and after exit the state database is a single file with no `-wal` or `-shm` sidecar.

A stdin run whose stored state cannot be restored now exits `3` instead of starting fresh. A stdin run that did not complete cleanly exits `4` (`RUNTIME_ERROR`) after logging one summary line: a signal stopped it before end of input, reading stdin failed, output reached neither a sink nor the DLQ, the final state save failed, or a pipeline task panicked. Parse errors without a `--dlq` and `on_full=drop` queue drops do not fail a run.

`--stdin-mode stream` (config `daemon.input.stdin_mode`) opts a stdin daemon out of the batch contract for a long-running pipe. It keeps running after end of input until a shutdown signal, restores state with a warning and a fresh start when the stored snapshot cannot be restored, and exits `0`. The default is `batch`.

The library surface adds `StdinReadStatus` and `StdinSource::read_status`, which report whether the stdin reader stopped on a read error rather than at end of input.

Breaking changes: with `--input stdin`, an unrestorable stored snapshot now exits `3` instead of starting fresh, and an interrupted run, a stdin read error, lost output, or a failed final save now exits `4` instead of `0`. HTTP, NATS, and unix-socket inputs keep their warn-and-start-fresh restore and exit `0` at shutdown. Pass `--stdin-mode stream` to keep that behavior for stdin, with the daemon now staying up after end of input.

See [Daemon batch runs](https://rsigma.io/cli/engine/daemon/#batch-runs). A new [Serverless](https://rsigma.io/deployment/serverless/) deployment page covers an AWS Lambda handler over Kinesis and a wrapper for scheduled container jobs.

### Fibratus output rejects unsafe field names and escapes YAML line breaks (security, #734)

The Fibratus backend passed field names through unchanged, so a field name such as `ps.name = evil or 1 = 1 or ps.name` rewrote the logic of the generated filter expression, in detection rules and in a correlation's `group-by` and `value_count` field ([GHSA-98v4-pmv2-h8qq](https://github.com/timescale/rsigma/security/advisories/GHSA-98v4-pmv2-h8qq)). The YAML rule envelope also split block scalars only on `\n` and wrote label keys unquoted, while YAML loaders such as the one Fibratus uses also break lines on `\r`, NEL, U+2028, and U+2029. A carriage return in a value, field name, or description, or a newline in a tag, could end the `condition`, `description`, or `labels` block and add top-level keys such as an `action` list with `kill` or `isolate` ([GHSA-gx4c-rpx5-2w58](https://github.com/timescale/rsigma/security/advisories/GHSA-gx4c-rpx5-2w58)).

- A field name must be a Fibratus identifier: a letter or `_`, then letters, digits, `_`, `.`, or `$`, with optional `[...]` index segments such as `evt.arg[exe]`. Any other field name fails conversion with `invalid Fibratus field name`. Unmapped Sigma names such as `Image` still convert. In the SigmaHQ rule set, only hyphenated web-log fields such as `cs-uri-query` are affected.
- A `condition` or `description` that a block scalar cannot carry is written as an escaped double-quoted scalar, and inline values and label keys with a line break or another non-printable character are double-quoted with escapes. Correlation conversion decodes a double-quoted condition from a referenced rule.

**Breaking changes:** `rsigma_convert::backends::fibratus::shared::sanitize_field` is replaced by `field_ident`, which returns `Result<&str>` and rejects names outside Fibratus identifier syntax.

Thanks to @nexus8222 for reporting both issues.

### STIX ids are validated before they name a store file (security, #733)

`StixId::parse` checked only the `--` delimiter and the UUID, and `FsStore` used the id as a file name under `objects/`. With `--allow-custom`, a bundle passed to `rsigma taxii store` or a collection read by `rsigma taxii sync` could carry an id such as `../../x--<uuid>` or `/tmp/x--<uuid>` and write a JSON file outside the store ([GHSA-g52x-rcvw-c2qw](https://github.com/timescale/rsigma/security/advisories/GHSA-g52x-rcvw-c2qw)).

- A STIX id parses only when its type name is 3 to 250 characters of `a-z`, `0-9`, and `-`, starting with a letter, as STIX 2.1 requires, and its UUID is in hyphenated form.
- `FsStore` checks the file name for every id before it writes or deletes and fails with `StoreError::InvalidObjectId`, so an id built with `StixId::generate` from an unchecked type name cannot escape the store either.

**Breaking changes:** `StixIdError` gains the `InvalidTypeName` and `NonHyphenatedUuid` variants. Ids that broke the STIX type-name rules, such as uppercase or two-character type names, no longer parse, and an `FsStore` that already holds such an id fails to open until the file is removed.

Thanks to @nexus8222 for reporting this issue.

### Multi-tenant daemon (#732)

`rsigma engine daemon` can serve several tenants in one process while keeping their state apart. A tenant comes only from an operator binding: the bearer token that authenticated a REST or OTLP ingest request, the configured tenant of the single selected pull source, or a NATS subscription declared for one tenant. Event fields, client headers, NATS message headers, and OTLP attributes are never identity. A token declares exactly one of `tenant: <id>` or `all_tenants: true`; `all_tenants` is not implied by a role, and an `all_tenants` token cannot ingest because it has no tenant to bind. A tenant id is 1 to 64 ASCII letters, digits, `_`, and `-`; a `.` is refused so an id is always one NATS subject token.

Every stateful key includes the tenant: correlation windows, dedup fingerprints, incident ids and entity join keys, inhibition sources, silences, risk entities, disposition buckets, and capture bundle identities. Hashes change only for tenanted results, so untenanted output is unchanged. Correlation, alert-pipeline, risk, and disposition snapshots move to version 2, which nests state under `tenants`; version 1 snapshots stay readable as the untenanted bucket, and a restore discards entries that do not match the current tenancy mode and logs the counts.

Named rulesets can bind to tenants. A bound ruleset receives only events whose tenant is listed, while an unbound ruleset receives every tenant's events with its state still keyed per tenant. `daemon.tenancy.quotas` caps correlation state, active alerts, incidents, and risk entities per tenant; at a tenant's cap a new entry evicts its own expired entries first, then its stalest entries, a restore or reload trims each tenant to its quota, and the global caps remain as a backstop. The `silences`, `inhibition_sources`, and `stream_sessions` quotas refuse a tenant's new dynamic silence (`429`), inhibition source, or tap and tail session (`409`) at its cap, so one tenant cannot take every slot of a shared control. Disposition idempotency ids are kept per tenant, and `max_seen_ids` bounds each tenant's set.

With tenancy enabled, startup refuses without bearer-token auth, with a quota of 0, with anonymous permissions, with a token that declares both or neither binding, with a tenant-bound token secret shorter than 32 bytes, with a non-HTTP source that has no tenant binding (checked after CLI flags such as `--input` apply), with a disposition pull source (a record's own `tenant` field is never identity), with overlapping `nats_tenants` subjects or a repeated tenant, with two tenant ids that differ only by case, with a project config layer loaded, and with a ruleset binding no token, `input.tenant`, or `nats_tenants` entry can produce. With tenancy disabled, startup refuses any tenant binding, any quota, any `{tenant}` or `tenant=` sink, and any non-empty webhook or enricher `scope.tenants`.

The API scopes every route to a tenancy class. Tenant tokens get `403` on operator-only routes that span tenants (`/metrics`, `/api/v1/status`, field and schema observers, dynamic sources, watchlists, STIX sources, and reload). Tenant-scoped reads, including the tap and the detection stream, are filtered to the token's tenant; `?tenant=` only narrows, and a tenant token naming another tenant gets `403`. A resource id owned by another tenant is `404`, so ids do not leak existence. Silences and dispositions written by a tenant token are bound to its tenant. A silence id must be unique among the silences its tenant can see, so a reused id returns `409`, and an `all_tenants` delete of an id that several tenants use returns `409` until `?tenant=` names one. An `all_tenants` token must send `tenant` on a write. The audit trail records an `all_tenants` token's silence and disposition writes under the tenant they affected, so that tenant's audit reads include them.

Findings sinks can filter by tenant with `tenant=<id>`, route NATS subjects with `{tenant}` as a whole token into one wildcard JetStream stream, and route file paths with `{tenant}` as a whole path component; file sinks create the tenant's directory and keep a bounded LRU of per-tenant handles. `{tenant}` may appear once, only in a file path or a NATS subject (including the alert pipeline and risk `nats_subject` keys), and the DLQ and audit sinks refuse `{tenant}`, `tenant=`, and `max_open=`. A result without a tenant on a `{tenant}` subject or path is a permanent delivery failure and reaches the DLQ. OTLP sinks carry `tenant_id` as a log-record attribute. The HTTP enrichment response cache includes the rendered headers in its key, so a header that carries the tenant or an event field never shares a cached response. Three metric families report tenancy: `rsigma_tenant_rejected_total`, `rsigma_tenant_quota_evictions_total`, and `rsigma_detection_matches_by_tenant_total`, the last bucketing tenants outside `daemon.tenancy.metrics_tenant_allowlist` under `other`. `rsigma_rule_false_positive_ratio` sums each rule across tenants, so one tenant's verdicts no longer overwrite the series after a restore or prune.

The MCP `create_silence` and `post_disposition` tools accept an optional `tenant` argument. The library gains `TenantId`, `tenant_at`, `WithTenant`, the `_for_tenant` and `_for_tenants` evaluation methods, `TenantStateSnapshot`, `ImportStats`, `Scope::with_tenants`, tenant bindings on rulesets, and three `MetricsHook` methods.

The architecture and detection-loop diagrams show tenancy, several rulesets in one daemon, watchlist and STIX indicator sources, rebuilds on source change, `backend build`, and `rule draft --from-stix`.

**Breaking changes:** `RuleHeader.tenant_id`, `RawEvent.tenant`, `CorrelationSnapshot.tenants`, `GroupStateInfo.tenant`, `RulesetUnit.tenants`, `RulesetStats.tenants`, `CorrelationConfig.require_tenant` and `max_state_entries_per_tenant`, both `ScopeConfig.tenants`, and `RulesetBinding.tenants` need defaults in struct literals, and so does the new `CacheKey.headers_hash`. `SilenceStore::remove_scoped` returns `SilenceRemoval`, whose `Removed` variant carries the removed silence's tenant, and `SilenceStore::try_add` also refuses a duplicate id. `CaptureRing::snapshot_incident` takes the tenant, `DispositionStore::restore` takes the tenancy flag, and `AlertPipelineConfigError` and `RiskConfigError` gain a `NatsSubject` variant. Correlation, alert-pipeline, risk, and disposition snapshots move to version 2, which older releases cannot read. Path-mode output and existing daemon behavior are unchanged with tenancy off.

### Draft rules from STIX indicators (#731)

`rsigma rule draft --from-stix` reads a STIX 2.1 bundle, or a single indicator, and prints one Sigma rule per logsource. It needs the `stix-draft` feature. The Docker image includes it, because that image is built with `--all-features`.

A rule is drafted only from simple equality and `IN` comparisons. `ipv4` and `ipv6` become `DestinationIp` on `network_connection`. An IPv6 address is written in RFC 5952 form. An `ipv6_cidr` value is kept as written. CIDR values use `|cidr`. Domains become `QueryName` on `dns_query`. URLs become `c-uri` on `proxy`. File hashes share one `Hashes|contains` selection on `process_creation`. File names become `TargetFilename|endswith` on `file_event`. Registry keys become `TargetObject|contains` on `registry_set`. The hive is removed and the remaining path is wrapped in backslashes, so the rule matches a Sysmon `TargetObject` that uses a short hive and appends the value name. Email, mutex, MAC, and ASN values are not drafted. An indicator that also has a mapped value is still used. Revoked indicators are skipped. Expired and not-yet-valid indicators are skipped unless `--include-expired` is set. An indicator whose `valid_until` equals the clock is expired.

The title comes from `--title`, or from the indicator name when one indicator contributes, or from `Indicators: <category> (<n>)`. The description is built from the indicator names and descriptions and capped at 1,000 characters. References are the external-reference URLs. MITRE ATT&CK kill-chain phases become `attack.<phase>` tags, with hyphens turned into underscores. The level is `high` only when every contributing indicator has confidence of at least 85. The rule id is a UUID v5 of the mapped logsource category and the indicator ids, so the same input yields the same id. `--date` sets the date. When it is omitted, the date is today (UTC), including for drafts from events. A `--date` that is not `YYYY-MM-DD` exits 3. `--observable` and `--include-expired` are rejected when `--from-stix` is absent.

`--emit report` prints JSON with `rules`, `used`, and `skipped`. The command exits 0 when it emits a rule, 1 when the bundle parses and nothing is draftable, 2 when the input cannot be parsed, and 3 when the flags conflict, `--date` is not `YYYY-MM-DD`, or an observable kind is unknown. A bundle that repeats an object id is a parse failure. The parser reports `duplicate bundle object id`, and the command exits 2. It does not pick the newer copy.

`rsigma-eval` adds `draft_rule_from_values`, `ValueDraftSpec`, and `ValueSelection`. The crate does not depend on `rstix`. `DraftError` gains `NoSelections`, `BadSelection`, and `EmptyTitle`.

**Breaking.** Exhaustive matches on `DraftError` must handle the new variants.

Thanks to @SecurityEnthusiast for this contribution.

### pySigma 2.1.0 and dependency follow-up for #723 (#730)

Rolls up the Dependabot PRs that opened after #723. The pySigma engine image moves to pySigma 2.1.0 (#728), with `requirements.txt` re-resolved for Python 3.13 against packages released on or before 2026-11-12, which also brings `jq` 1.13.0, `certifi` 2026.10.23, and `types-pyyaml` 6.0.12.20261111. The `test` backend still matches pySigma's output. CI: `taiki-e/install-action` v2.90.3, repinned by commit SHA (#729). Held back: the `python:3.15-slim` base image (#727), because `google-re2` publishes no Python 3.15 wheel and the slim image has no compiler to build it from source; `tikv-jemallocator` 0.7.0 (#425) remains excluded after the measured musl daemon throughput regression.

### `cargo deny` accepts `ar_archive_writer`, and `psm` moves to 0.1.32 (#726)

`psm` 0.1.28 and later build their assembly archive with `ar_archive_writer`, licensed `Apache-2.0 WITH LLVM-exception`, which `cargo deny` rejected because it matches license expressions literally. `deny.toml` now allows that license for `ar_archive_writer` alone, and `psm`, which every crate reaches through `pest`'s stack guard, moves from 0.1.27 to 0.1.32 in all three lockfiles. `ar_archive_writer` is a build dependency of `psm`, so nothing from it is linked into rsigma, and the LLVM exception only adds a permission to Apache-2.0.

### VS Code extension declares VS Code 1.91 and packages again (#725)

`npm run package` in `editors/vscode` failed because `@types/vscode` had moved past the `^1.75.0` engine requirement, which `vsce` refuses. `vscode-languageclient` 11 already needs VS Code 1.91, so `engines.vscode` is now `^1.91.0` and `@types/vscode` is pinned to `~1.91.0`, which also makes the compiler reject APIs newer than the declared minimum. Dependabot no longer proposes minor or major `@types/vscode` updates; raise it together with the engine. The editor docs state the 1.91 requirement.

### Dependency updates, `async-nats` header panic fix, and Fibratus harness toolchain (#723)

Rolls up the compatible Dependabot PRs (#700, #701, #702, #703, #704) plus the updates queued past the 7-day cooldown, with `Cargo.lock`, `fuzz/Cargo.lock`, `ci/wasm-smoke/Cargo.lock`, and `editors/vscode/package-lock.json` regenerated against current `main`. Security: `async-nats` 0.51 to 0.52 stops a `\r` in a received header value from panicking the connection task, which let any client allowed to publish on a subject the daemon consumes stop its NATS source. A header value with a line break now has each `\r` or `\n` replaced by a space. The Fibratus engine test harness, which never ships, moves `golang.org/x/net` to 0.62.0, `golang.org/x/crypto` to 0.59.0, `golang.org/x/text` to 0.44.0, `github.com/antchfx/xpath` to 1.3.9, and `github.com/yuin/goldmark` to 1.8.7, and pins `toolchain go1.26.11` so CI stops building it with Go 1.26.0. That clears the critical and high advisories `grype` and `govulncheck` reported in it. The pySigma engine image moves to pySigma 2.0.2 (#701), which replaces `diskcache` (GHSA-w8v5-vhqr-4h9v, unsafe pickle deserialization) with `diskcache-community`. Rust: `rusqlite` 0.41 to 0.42 with bundled SQLite 3.54.1, `jsonschema` 0.60 to 0.61.2, `toml` 1.2.1 (#704), `ureq` 3.5.2 (#703), `rmcp` 3.10.0, `rustls-webpki` 0.103.17, and `webpki-roots` 1.0.12, which removes the Buypass Class 2 and 3, Certigna, DigiCert Trusted Root G4, and QuoVadis Root CA 1 G3 and 3 G3 roots, so outbound HTTPS clients that use the bundled trust store no longer accept servers chaining to them. `jsonschema` 0.61 drops the duplicate `fancy-regex` 0.19 and `hashbrown` 0.16 copies. CI: `taiki-e/install-action` v2.90.1, `docker/login-action` v4.8.0, `github/codeql-action/upload-sarif` v4.39.3, `sigstore/cosign-installer` v4.1.3, and `zizmorcore/zizmor-action` v0.8.1, repinned by commit SHA (#702). VS Code: `@types/vscode` 1.146.0 (#700) and `@vscode/vsce` 4.1.1. Not taken because they are inside the cooldown: `async-nats` 0.53, `rusqlite` 0.43, `cel` 0.16, `rmcp` 3.11, and `@docmd/core` 0.10. Held back: `testcontainers` 0.28.0 waits for a `testcontainers-modules` release that accepts it; `reqwest` 0.13 changes the trust store of the outbound HTTP clients and needs its own change; `tikv-jemallocator` 0.7.0 (#425) remains excluded after the measured musl daemon throughput regression. None of them has a known vulnerability.

### Fuzz crate builds again and is checked on every PR (#724)

`fuzz_ocsf_sidecar` stopped compiling when `RuleHeader` gained its `ruleset` field (#712), which broke the weekly fuzz workflow. The target sets the field again, and the CI `Check` job now runs `cargo check --manifest-path fuzz/Cargo.toml --all-targets --locked`, so a change that breaks a fuzz target fails its own PR instead of the next scheduled run.

### STIX indicator sources (#722)

A dynamic source can turn STIX 2.1 indicators into a value the daemon already knows how to use. `type: taxii` polls a TAXII 2.1 collection. `format: stix` on a file or HTTP source reads a STIX bundle. Both need the `stix-source` feature. Without it, the daemon exits 3 and names the feature.

The value is a JSON object. Every observable kind named in `stix.observables` is present, as a sorted array, empty when nothing matched, so `${source.ti.ipv4}` does not dangle. Array values escape `\`, `*`, and `?`, so a Sigma `|expand` comparison stays exact. `indicators` maps each raw value to at most 16 metadata objects, ordered by confidence descending and then by id. An indicator is kept when its pattern type is `stix`, it is not revoked, `valid_from` is not after the resolve time, `valid_until` is unset or still ahead, confidence is unset or at least `min_confidence`, the pattern is a simple comparison, and at least one comparison is a configured observable. An indicator whose comparisons are all unmapped does not take a `max_indicators` slot. Versions of the same id keep the greatest `modified`. A newer revoked version removes the indicator. Indicators expire at the first refresh after `valid_until`, so the refresh interval is the expiry granularity.

A TAXII source polls indicators of spec version 2.1. The first poll reads from the start of the collection. Later polls ask for objects added after the last page's `X-TAXII-Date-Added-Last`. One poll reads at most `max_indicators` plus one page of objects. When the server still has more, that poll keeps what it applied, logs a warning, and the next refresh continues from one microsecond before the last page's added-date, so objects that share that date are read again instead of skipped. A collection larger than one poll therefore loads across refreshes, and with `refresh: once` only the first poll's objects load. A poll fails when a budget stop cannot move the cursor (the last page has no added-date, or one added-date covers more objects than the budget), when a page does not advance the cursor, or when HTTP 416 recovery would repeat the same filter. A failed poll keeps the pages it applied and leaves the cursor and the previous value in place, so `on_error: use_cached` keeps serving it and the next poll reads those pages again. The cursor is not saved across a restart. The process keeps the indicators that are in the value. Indicators that lose the cap stay while the retained set is under twice `max_indicators`, so a freed slot can be filled from them; past that bound they are dropped until a restart reads the collection again. Not-yet-valid indicators use the room left under that bound. Revoked and expired ids are remembered only as a `modified` time, capped with `max_indicators`, so an older copy cannot return and the set does not grow with feed churn. Skip counters count an indicator when that resolve leaves it out, and they do not count it again while it stays out. The client uses the daemon egress policy, does not follow redirects, and does not use a proxy. Credentials are the names of environment variables, read when the resolver is built. A missing variable is a startup error that names the variable.

`Pattern::simple_observables` extracts the values. TAXII envelope parsing enforces the same depth, string, and object-count limits as bundle parsing. `PollBudget` is non-exhaustive and is built with `PollBudget::new` or `PollBudget::for_indicators`. `TaxiiClient::poll_object_pages` delivers each page and returns when the budget is reached. `TaxiiClient::poll_objects` collects those pages and returns `PollBudgetExceeded` at that stop, because it cannot resume. `TaxiiTimestamp::adjust_micros` shifts a timestamp by microseconds.

**Breaking changes.** Code that matches on `SourceType` or `DataFormat` exhaustively must handle `Taxii` and `Stix`. `SourceType::File` and `SourceType::Http` gain a `stix` field: set it to `None` when the source is not `format: stix`. A TAXII envelope that exceeds the parse limits now fails instead of being parsed.

Thanks to @SecurityEnthusiast for this contribution.

### LynxDB output rejects unsafe field names and expands template placeholders once (security, #719)

The LynxDB backend rendered field names verbatim, so a field name such as `Image=* OR CommandLine` rewrote the logic of the generated `search` or `where` stage. It also substituted `{rule.title}`, `{rule.id}`, and pipeline state keys into the finished query after the detection was rendered, so a field name or regex value of `{rule.title}` was replaced by the raw title, which could close a quoted string and append pipeline stages such as `| stats count by host` ([GHSA-f96v-37xh-p653](https://github.com/timescale/rsigma/security/advisories/GHSA-f96v-37xh-p653)).

- A field name must start with a letter or `_` and contain only letters, digits, `_`, `.`, `:`, and `-`. LynxDB has no quoted identifier syntax, so any other field name fails conversion with `invalid LynxDB field name`. Every field name in the SigmaHQ rule set already fits.
- Query template placeholders are substituted in a single pass with `render_query_template`, so placeholder text inside a rule's values stays literal. Pipeline state still takes precedence over the default `index`.

**Breaking changes.** A rule or pipeline that maps a field to a name outside LynxDB identifier syntax now fails to convert for LynxDB. Such a name did not convert to a working query before.

Thanks to @nexus8222, whose PostgreSQL report ([GHSA-799c-444p-fhj7](https://github.com/timescale/rsigma/security/advisories/GHSA-799c-444p-fhj7)) led to this finding.

### PostgreSQL output escapes quotes in field names and expands template placeholders once (security, #718)

The PostgreSQL backend wrapped mixed-case field names in double quotes without doubling a `"` inside the name, so a Sigma rule with a field name such as `CommandLine" OR 1=1; --` broke out of the identifier and added its own SQL. The backend also substituted `{rule.title}` and `{rule.id}` into the finished query after the detection was rendered, so a string value of `{rule.title}` was replaced by the raw title, and a single quote in the title closed the string literal, in JSONB mode as well ([GHSA-799c-444p-fhj7](https://github.com/timescale/rsigma/security/advisories/GHSA-799c-444p-fhj7)).

- A `"` inside a quoted field name is doubled (`"a""b"`). This covers detection fields, `fields:` projections, and correlation `group-by` and aggregate fields in every output format.
- Query template placeholders are substituted in a single pass, so placeholder text inside a rule's values stays literal.
- In a `query_expression_placeholders` template, `{rule.title}` and `{rule.id}` render with single quotes doubled, for use inside a string literal.
- `rsigma-convert` adds `render_query_template`, which substitutes `{name}` placeholders in one pass. `text_finish_query` uses it, so backends built on it no longer expand placeholder text that appears in a rule's values.

No breaking changes.

Thanks to @nexus8222 for reporting this issue.

### Watchlist sources and rebuilds on source change (#716)

A dynamic source with `type: watchlist` holds indicators pushed over the daemon HTTP API. Nothing is fetched. `POST`, `PUT`, and `DELETE /api/v1/sources/{source_id}/indicators` add, replace, and delete values, and `GET` lists the unexpired ones. Each value is compared exactly, after surrounding whitespace is removed. An empty value, a value longer than `max_value_length` (default 2048 bytes), or a value containing an ASCII control character is rejected. Expiry comes from the item's `expires_at`, then the item's `ttl`, then the request `ttl`, then the source `default_ttl`. When none of those is set, the indicator stays until it is deleted. A sweeper drops expired indicators about every 10 seconds.

A successful change asks the daemon to rebuild rules from the cached source values. The HTTP response returns before that rebuild finishes. The same rebuild runs when any referenced source, not only a watchlist, gets a new value, so a file or HTTP refresh updates the rules that name it without a full reload. A result that arrives while another is still queued is not dropped: every referenced cache value is compared with the value the running rules compiled. A failed rebuild keeps the previous rules. An empty placeholder expansion matches nothing. A list written as `Field: []` in a rule is unchanged. Placeholder expansion still stops at 4096 combinations. A watchlist that a pipeline references is capped at that many indicators, and a push past the cap returns 422 and changes nothing. A watchlist that no pipeline references keeps `max_indicators`, which is how a `lookup` enricher holds a larger set. A successful reload or rebuild computes that cap again, so a pipeline edit that starts or stops referencing the watchlist changes it.

With `--state-db`, indicators are written through before the response. Writes to the indicator API are serialized, and a failed write rolls back only the source it changed, so another request's accepted indicators stay. The response is 500. A restart loads unexpired rows, leaves out rows past the source cap and logs how many, and deletes expired ones. The rows left out stay in the database until a later write replaces the set. Rows whose source is no longer a declared watchlist stay in the database and are not loaded. `--clear-state` deletes the table. Without `--state-db`, the set lives in memory only.

`POST`, `PUT`, and `DELETE` require `sources:write` and are audited. `GET` requires `sources:read` and is not audited. `DELETE` carries a JSON body. The audit trail records a SHA-256 digest of that body and does not store the body itself. A request may carry at most 10,000 indicators and 4 MiB. When the audit trail is enabled, a body larger than `daemon.api.audit.max_body_bytes` (default 64 KiB) is rejected with 413 before the handler runs. `max_indicators` (default 100,000) caps the stored set. An `expires_at` that is not later than the current time is rejected. `refresh`, `format`, `extract`, and `timeout` are rejected on a watchlist, and the ids `resolve` and `cache` are reserved.

**Breaking changes.** Rules that reference a dynamic source now change when that source's value changes, without `POST /api/v1/reload`. Code that matches on `SourceType` exhaustively must handle the `Watchlist` variant.

Thanks to @SecurityEnthusiast for this contribution.

### Conversion manifest (#717)

`rsigma.yaml` gains a `convert:` section. It holds `defaults` and named `groups`; a group sets `ruleset`, `target`, `format`, `pipelines`, `options` (the `-O key=value` equivalents), `skip_unsupported`, `without_pipeline`, `output`, and an opaque `metadata` map. Group fields override the defaults field by field, `options` merge per key, and groups replace wholesale across config layers. Pipelines come only from the group or the defaults, never from the ruleset. Groups are file-only; `RSIGMA_CONVERT__DEFAULTS__*` works, but `convert.groups.*` is ignored.

`rsigma backend build` runs every group, or the groups named with repeatable `--group`, in name order. For each group it writes the queries to `output` and a manifest to `<output>.manifest.json`. The manifest records the group, ruleset, target, format, pipelines, output, generator, query count, one entry per detection or correlation document with its canonical hash and conversion status (`converted`, `skipped`, `failed`, or `no_query` when the backend returned nothing of its own for the rule), and the group's `metadata` copied verbatim. A failed group does not stop the others: the command exits `2` when any rule failed to convert without `skip_unsupported`, `3` for configuration errors, and `1` for drift under `--check`, which writes nothing. A pipeline that fails to load fails only its group, and groups whose output or manifest paths collide are rejected before anything is written. Delegated targets materialize the resolved ruleset before sigma-cli runs, pass their pipeline names to sigma-cli untouched, and omit per-rule status from the manifest.

`config validate` reports configuration errors as `semantic_errors` entries with a dotted config `path` and a `message`, and covers the `convert` section: group names, ruleset references, the fields a group needs after defaults, and groups that write the same files. `config show --for convert` and the `RSIGMA_CONVERT__DEFAULTS__*` environment layer are supported.

No breaking changes.

### Several rulesets side by side (#715)

`rsigma-eval` adds `RulesetEngines`, a fan-out over independent named rulesets. Each `RulesetUnit` owns its compiled engine, pipelines, and correlation state; results carry the ruleset name, `when` bindings route by classified schema, and skipped events and routing outcomes are counted per unit. Classification runs once per event, and only when a unit has a `when` binding. `skipped_totals` reads the skip counts and `take_skipped` drains them. `CorrelationSnapshot` carries a per-ruleset map, with `has_collection_state` and `window_entries` helpers. A single-engine snapshot imports into a fan-out with one unit and a one-ruleset snapshot imports into a `CorrelationEngine`; any other layout mismatch fails the import instead of dropping state silently. `RuleFieldSet::extend` unions field sets, and `RuleHeader` gains an optional `ruleset` name. `UnitEngine` and `RulesetEnginesError` are `#[non_exhaustive]`.

`engine eval` takes a repeatable `--ruleset`, and `eval.rulesets` configures several entries with optional `when` schema bindings. Results in ruleset mode carry `ruleset`, table, CSV, and TSV output gain a leading `RULESET` column, `--stats` reports per-ruleset matches and skipped events, and `--dump-correlation-state` prints a map keyed by ruleset name. A CLI `--ruleset` list replaces the configured list and carries no `when`; `--schema-routing` is allowed with exactly one ruleset and no ruleset pipelines. An empty `eval.rulesets` list counts as unset. `config validate` reports undefined or duplicate names, unknown entry and `when` keys, and conflicting rule selections in `eval` and `daemon`. OCSF findings from a named ruleset carry `unmapped.ruleset`.

MCP `evaluate_events` accepts a `rulesets` list, stamps results with the ruleset name, and returns a per-ruleset matches summary. An empty list, a duplicate name, or more names than the server defines is rejected before any ruleset is resolved. MCP has no `when` bindings.

`engine daemon` accepts `--ruleset` and `daemon.rulesets`, loading several rulesets with per-ruleset pipelines and correlation state. Rule, overlay, and pipeline files hot-reload, dynamic pipeline sources resolve as in path mode, and parse errors follow the same rules as path mode (a ruleset whose rules all fail to parse, or any parse error under `--strict-rules`, keeps the old engine). The ruleset list itself is startup-only. The daemon now also watches a bare rule file name such as `rules.yml` through the working directory. `/api/v1/status` and `/api/v1/rules` gain per-ruleset rule counts, `rsigma engine status` renders them, and the daemon exports `rsigma_ruleset_rules_loaded`, `rsigma_ruleset_matches_total`, and `rsigma_ruleset_events_skipped_total`. `rsigma-runtime` exposes `RuntimeEngine::with_rulesets`, `RuntimeEngine::take_ruleset_skipped`, `RuleSource`, `RulesetBinding`, `PipelineRef`, `load_pipelines`, and `watch_paths(source, pipeline_paths)`.

Breaking changes: `RuleHeader` gains a public `ruleset` field, so struct literals must add `ruleset: None`. `CorrelationSnapshot` gains a public `rulesets` map, `CorrelationInfo` and `GroupStateInfo` gain an optional `ruleset` field, and the MCP `EvaluateInput` gains a public `rulesets` field; struct literals must add the corresponding defaults. `MetricsHook` gains four methods with no-op defaults. Path-mode output and existing daemon behavior are unchanged.

### Rulesets (#712)

A `rulesets:` section in `rsigma.yaml` declares named curations of Sigma rules. Each ruleset lists source files or directories, selectors that include or exclude candidates by id, name, title, tags, level, status, kind, logsource, or path, and a dependency policy for correlation references. `dependencies: include` pulls a referenced rule back in, while `drop` removes a correlation whose references are not kept and warns. Metadata overlays can set or append level, status, description, author, tags, references, false positives, fields, and custom attributes without editing the vendor files. Overlays validate exemplars and ADS attributes after application, so an overlay can add `rsigma.exemplars` for a vendored rule and `rule test` replays them. An overlay cannot set a standard Sigma or engine key through `custom_attributes`, and an empty `set` or `append` is rejected.

The `rsigma ruleset` command group lists and shows declared rulesets, materializes one into canonical YAML with a deterministic `ruleset.lock.json` whose digests do not depend on line endings, and compares a resolved ruleset with that lockfile. `ruleset build --check` gates committed build output, and `ruleset diff --fail-on-change` gates selector and overlay changes. The build output loads directly with `engine eval --rules` or `engine daemon --rules`.

`engine eval`, `engine explain`, `rule validate`, `rule fields`, `rule tune`, `rule doc`, `rule test`, `rule backtest`, `rule coverage`, `rule visibility`, `rule hygiene`, `backend convert`, `pipeline diff`, and `hunt run` accept `--ruleset <NAME>`, with a new `--config` flag where one was missing. `eval.ruleset`, `backtest.ruleset`, `coverage.ruleset`, and `hygiene.ruleset` supply the same selection from the configuration. Commands that take pipelines use an explicit `-p` first, then the ruleset's pipelines, then the section's configured pipelines; `pipeline diff`, `backend convert`, and `hunt run` never use a ruleset's pipelines. `rule lint` and `rule fmt` stay on raw files.

The MCP tools `validate_rules`, `evaluate_events`, `list_fields`, `convert_rules`, and `test_exemplars` accept a `ruleset` input alongside `yaml` and `path`, resolving it from the server's configuration and confining every source, overlay, and pipeline file to `--rules-dir` when one is set.

`rsigma-parser` gains a public `ruleset` module with `resolve_ruleset`, `resolve_loaded`, `load_sources`, `validate_spec`, and the spec, selector, overlay, and decision types, plus `emit_correlation_yaml` and `emit_filter_yaml`. `RulesetError` and `Decision` are `#[non_exhaustive]`. The `schema` feature derives `schemars::JsonSchema` for the ruleset types. `RsigmaMcp::with_rulesets` hands the MCP server its rulesets. `emit_rule_yaml` now writes a detection's `timeframe`, which it previously dropped.

`rsigma-cli` now depends on `sha2` unconditionally, so a `--no-default-features` build includes it.

The detection-loop, architecture, and crate dependency diagrams show `ruleset build` and the `ruleset` command group.

### OCSF finding output depth (#711)

`engine eval` accepts `--finding-format native|ocsf` and `--ocsf-version`, and `rule backtest` accepts `--findings`, `--finding-format`, and `--ocsf-version` (CLI `ocsf` feature, implied by `daemon`). On eval, OCSF composes with JSON or NDJSON output; `table`, `csv`, and `tsv` are a config error. Backtest writes OCSF findings only to `--findings` and keeps the report on stdout in the selected `--output-format`.

Class 2004 findings always set `metadata.profiles` to `security_control`, and append `host` when an `actor` is present. Dedup summaries use `finding_info.uid` `dedup-<fingerprint>-<first_seen>` and lift the window onto `count`, `start_time`, and `end_time`. Risk events set `finding_info.types` to `Risk Event`. A detection whose enrichments carry `incident_id` sets `metadata.correlation_uid` to that id.

Line sinks accept `?format=ocsf` with optional `?ocsf_version=1.1.0|1.3.0` (default `1.1.0`), optional `?ocsf_incident_class=2004|2005` (default `2004`), and `?ocsf_assignee_group=<name>`, which is required when the class is 2005 and rejected otherwise. Class 2005 incidents list contributing Detection Finding uids minted before the alert pipeline runs. `incident_finding_2005`, `risk_incident_finding_2005`, their `*_opts` and `*_with_opts` variants, and the `*_in_class` functions return `Result` and refuse to emit a class-2005 finding that has no assignee group. OTLP sinks accept `format=ocsf`, keep the native log attributes (`rule_title`, `rule_id`, `level`, `tags`), and put the finding JSON string in the log-record body. Webhook bodies may use `${detection.ocsf}` and `${correlation.ocsf}` as whole JSON values, and an optional `ocsf_version` field selects `1.1.0` or `1.3.0`.

**Breaking:** `TickOutput` and `RiskOutput` gain `finding_links`, index-aligned with `incidents`. A struct literal must add the field: use `Vec::new()` when the caller does not track finding uids, or the links returned with the tick or risk result when it does. Those uids are not part of the incident JSON.

See [OCSF Findings](https://rsigma.io/guide/ocsf-findings/) and [Output formats](https://rsigma.io/reference/output/).

Thanks to @SecurityEnthusiast for this contribution.

### Documentation home page redesign, flat anchor aliases, and fragment validation (#710)

The `rsigma.io` home page opens with a split hero, a tabbed quick-run snippet (`Evaluate`, `Daemon`, `Convert`, `Rust`), a tabbed install bar, a four-card benchmark strip, the detection-loop diagram paired with workflow cards, grouped downstream integrations, and a minimal footer, with focus mode (`Alt+F`) enabled site-wide. The version-tag legend moves to [Release Notes](https://rsigma.io/release-notes/#version-tags).

Because `docmd` prefixes nested heading IDs with ancestor slugs, `docmd-plugin-rsigma` now injects flat `<span id="..." class="docmd-anchor-alias">` anchors on unique H2-H4 headings so existing cross-links, changelog entries, and SVG diagram fragments resolve directly without breaking TOC highlighting, and `onPostBuild` validates every internal HTML and SVG `#fragment` link at build time. The Sigma v2.1.0 specification links across the docs and READMEs are pinned to the exact `v2.1.0` commit, `assets/architecture.svg` updates three mismatched fragments, and the getting-started, Neovim, privacy, and WASM ABI pages add missing feature flags, CLI groups, and cross-links.

### DNS enricher (#708)

`rsigma-runtime` adds a `type: dns` enricher that resolves forward and reverse DNS queries for an event-supplied value and injects the answers under `enrichments.<field>`. The `record_type` value selects the query: the pseudo-type `IP` runs an A and an AAAA query and merges them, and the data types `A`, `AAAA`, `ANAME`, `CAA`, `CERT`, `CNAME`, `CSYNC`, `HINFO`, `HTTPS`, `MX`, `NAPTR`, `NS`, `OPENPGPKEY`, `PTR`, `SMIMEA`, `SOA`, `SRV`, `SSHFP`, `SVCB`, `TLSA`, and `TXT` are supported. `PTR` requires an IP address in `key`, and every other type rejects one. The injected value is a JSON array of presentation-format strings filtered to the queried type, with the trailing root dot stripped from the record types whose text ends in a domain name, TXT character-strings joined the way SPF and DKIM consumers expect, and duplicates removed. `extract` and `extract_type` apply to the array.

Answers and negative answers are cached in hickory's response cache. Record TTLs are capped by `cache_ttl` (default 5m), and NXDOMAIN and NODATA answers are cached for the SOA negative TTL capped by `negative_cache_ttl` (default 1m). Transient errors such as timeouts and SERVFAIL are never cached, and setting both TTLs to `0s` disables the cache. `cache_max_entries` (default 10000) bounds the cache. `nameservers` takes `IP` or `IP:port` entries and falls back to the system resolver when empty. A miss injects `default` when it is set and otherwise reports a miss, and `on_error` applies to timeouts and resolver errors.

The daemon exposes `rsigma_enrichment_dns_cache_hits_total`, `rsigma_enrichment_dns_cache_misses_total`, and `rsigma_enrichment_dns_queries_total{result}`, so operators can watch cache effectiveness and resolver health. The enricher is gated behind the `dns-enrich` feature in `rsigma-runtime` and the CLI, and is included in the prebuilt binaries and the Docker image.

The library surface adds `DnsEnricher`, `DnsRecordType`, `DnsResolverConfig`, and `SUPPORTED_DNS_RECORD_TYPES`, plus four `MetricsHook` methods for cache hits, cache misses, query results, and label pre-registration.

Breaking changes: `EnricherConfig` gains the public `record_type`, `nameservers`, `negative_cache_ttl`, and `cache_max_entries` fields. In this release it is also `#[non_exhaustive]` (#738), so library code builds it by deserializing a config instead of with a struct literal. YAML configs are unaffected.

See [Enrichers](https://rsigma.io/guide/enrichers/#dns-dns-lookup) and [Prometheus metrics](https://rsigma.io/reference/metrics/).

### The rsigma agent skill covers schema pipelines, hunting, and rule set review (#707)

The `skills/rsigma` skill now tells agents to pass a canonicalizing pipeline with `-p` for ECS, Splunk CIM, OCSF, CrowdStrike Falcon, and Google SecOps UDM events, and notes that the path-only pipelines ship in the repository rather than in release binaries. It adds the `hunt` and `taxii` groups, `engine incidents`, and the `rule` review commands (`coverage`, `scorecard`, `visibility`, `hygiene`, `doc`), and lists the features each command needs. It also covers the bounded API silences, `--strict-rules` and the `rsigma_rule_parse_errors` gauge, and the daemon enrichers, including `mmdb`.

### UDM canonicalizing pipeline (#705)

Adds path-only `udm_events.yml` for Google SecOps UDM-shaped eval input (Chronicle / Bindplane-style nested JSON). Maps the portable five Sigma categories with `metadata.event_type` gates.

Thanks to @SecurityEnthusiast for this contribution.

### Native MMDB enricher (#706)

`rsigma-runtime` adds a `type: mmdb` enricher that looks up an IP address in an operator-supplied MaxMind DB file and injects the decoded record under `enrichments.<field>`. Any MMDB layout works (GeoLite2 and GeoIP2 City or ASN, IP2Location, IP2Proxy, and databases you build yourself) because records are decoded generically into JSON, and an optional `fields:` map projects values through dotted paths where numeric segments are array indexes. Entries that name the same `db_path` share one loaded reader, for both detection and correlation kinds.

The database is checked for replacement about once a minute. A changed file is reopened and swapped in off the hot path, and the previous reader stays active if the reopen fails. Replace databases atomically; a single-file bind mount pins the original inode, so mount the containing directory instead. `default` covers a miss or an empty projection, and `on_error` covers key and decode errors.

The daemon exposes `rsigma_enrichment_mmdb_hits_total`, `rsigma_enrichment_mmdb_misses_total`, `rsigma_enrichment_mmdb_reloads_total`, and `rsigma_enrichment_mmdb_build_epoch_seconds`, so operators can alert on a stale database and watch the miss-to-hit ratio. The enricher is gated behind the `mmdb-enrich` feature in `rsigma-runtime` and the CLI, and is included in the prebuilt binaries and the Docker image.

The library surface adds `MmdbEnricher`, `MmdbDatabase`, `MmdbFields`, and `MmdbLookupError`, six `MetricsHook` methods for hits, misses, reloads, build epoch, and label pre-registration, and an `EnrichersConfigError::Database` variant for a database that fails to open at config load.

Breaking changes: `EnrichersConfigError` gains the `Database` variant, and in this release the enum is also `#[non_exhaustive]` (#738), so a `match` on it needs a wildcard arm. `EnricherConfig` gains the public `db_path`, `key`, and `fields` fields and is built by deserializing a config (#738). YAML configs are unaffected.

See [Enrichers](https://rsigma.io/guide/enrichers/#mmdb-local-mmdb-lookup) and [Prometheus metrics](https://rsigma.io/reference/metrics/).

[v0.27.0...v0.28.0](https://github.com/timescale/rsigma/compare/v0.27.0...v0.28.0)

## [0.27.0] - 2026-11-12

**TL;DR**
RSigma v0.27.0 adds `rsigma rule fmt`, a Sigma formatter that keeps comments, adds canonicalizing pipelines for ECS Linux, Splunk CIM, OCSF, and CrowdStrike Falcon, and closes security gaps in project config files, MCP HTTP, API silences, and the egress policy.
* Formatter: `rsigma rule fmt` rewrites rules, correlations, filters, and action-chain fragments into one canonical layout, keeps comments, anchors, and tags, and refuses any rewrite that would change the parsed document. `--check`, `--diff`, `--write`, and `--stdout` cover CI, review, and editor use. The MCP server exposes it as `format_rules`, the LSP advertises document and range formatting, and `rsigma-parser` exposes `format_yaml` behind the default `fmt` feature (#673).
* Pipelines: `-p ecs_linux` is a new builtin for ECS-shaped Linux events, and the path-only `cim_events.yml`, `ocsf_events.yml`, and `falcon_windows.yml` rewrite rules for Splunk CIM, live OCSF JSON, and Falcon Windows sensor events (#674, #675, thanks to @SecurityEnthusiast).
* Security: a `./rsigma.yaml` or `.rsigmarc` in a cloned repository can no longer open MCP server gates or configure daemon sources, enrichers, sinks, or API access (#655, #656). MCP HTTP requires a token off loopback and validates `Origin` (#659). API silences are bounded in duration and scope (#658). The egress policy covers IP-literal URLs, redirects, IPv6 forms of IPv4 addresses, and more cloud metadata addresses (#654). MCP `evaluate_events` refuses `${ENV_VAR}` in template enrichers (#653), delegated `convert_rules` no longer follows symlinks out of the rules root (#657), and the VS Code extension ignores `rsigma.serverPath` in workspace settings (#651).
* Dependencies: `rmcp` 3.9.0 for RUSTSEC-2026-0462 (#696), `minimatch` 11.0.3 in the VS Code extension for GHSA-g3hv-75wg-m249 along with the Dependabot roll-up (#672), and `yamlpath` and `yamlpatch` 1.32.0 (#697). The MSRV moves to Rust 1.97.1 (#695).
* Breaking: `mcp serve --http` on a non-loopback address refuses to start without `--auth-token` or `--allow-unauthenticated` (#659). Protected `mcp.*` and `daemon.*` keys in project config files are ignored, and jq filters lose the `env` builtin (#655, #656). API silences need `ends_at` and a scoped `=` matcher, and `POST /api/v1/silences` returns `409` without an alert pipeline (#658). In the libraries, `rsigma-mcp`'s `http_router_with` and `serve_http_with` take `HttpOptions` (#659), `AlertPipeline::new` takes `SilenceLimits` (#658), and the `rsigma-parser` emitter quotes and orders its output differently (#673). See the migration notes in the entries below.
* Docs and CI: every docs page has a meta description and link preview (#676), breadcrumb structured data passes Google validation (#677), the dynamic sources and canonicalizing pipelines references describe current behavior directly (#691, #692, #694), docs-only PRs skip the build and test jobs behind one `CI result` check (#669), and CI runs for merge queues and stacked PRs (#652).

### YAML edit dependencies 1.32.0 (#697)

The rule formatter and fixer move from `yamlpath` 1.27.0 and `yamlpatch` 1.26.1 to 1.32.0, now that their `tree-sitter-iter` dependency is compatible with the workspace MSRV. The parser and fuzz harness move their direct `tree-sitter` dependency from 0.26 to the required 0.27 release.

### Bound MCP client response bodies (#696)

`rmcp` moves from 3.8.0 to 3.9.0 to resolve RUSTSEC-2026-0462. Streamable HTTP clients now reject successful JSON response bodies larger than 16 MiB and error response bodies larger than 64 KiB instead of buffering unbounded data from a malicious or compromised MCP server.

### Rust 1.97.1 MSRV (#695)

The workspace MSRV and the compiler pinned for local development, CI, release binaries, crates.io publishing, performance runs, backend engine tests, and the Docker builder move from Rust 1.96.0 to 1.97.1. Fuzzing remains on its separately pinned nightly toolchain. Formatter test patterns follow the new Clippy guidance.

### User-facing docs state current behavior directly (#694)

Processing-pipeline, testing, and `rstix` library pages now describe supported behavior and engineering constraints directly instead of framing them through the issues and pull requests that introduced them. Explicit design-decision sections retain their rationale while using product and specification language.

### Canonicalizing pipelines reference (#692)

The Canonicalizing Pipelines page now presents the shipped ECS, CIM, OCSF, and Falcon pipelines as product documentation instead of framing them around their tracking issue. It places the unreleased marker below the title, gives every pipeline an exact `-p` invocation, and separates supported categories, exclusions, and the three OCSF surfaces more clearly.

### Dynamic source documentation separates reusable sources from consumers (#691)

The Dynamic Sources reference now documents source declarations, fetch types, refresh, errors, and limits independently of their consumers. A new Dynamic Pipelines reference covers `${source.*}`, `vars:`, and `include:` binding, while the Enrichers guide makes clear that `lookup` enrichers can consume the same shared source cache without a pipeline. Navigation, API, metrics, security, CLI, and library pages use the same consumer-neutral terminology.

### Canonicalizing pipelines for ECS Linux, Splunk CIM, OCSF, and CrowdStrike Falcon (#674, #675)

Canonicalizing pipelines rewrite Sigma rule field names to match the schema of the indexed events, and run only when selected with `-p`. Each new pipeline covers the portable categories `process_creation`, `network_connection`, `file_event`, `image_load`, and `dns_query`.

- **ECS Linux:** `-p ecs_linux` is a new builtin that maps Sysmon-style Sigma fields to ECS for `product: linux` rules, matching the corresponding `ecs_windows` blocks. Use it with Filebeat, Elastic Agent, or other Linux shippers that emit ECS JSON.
- **Splunk CIM:** `cim_events.yml` maps the same categories to Splunk CIM field names.
- **OCSF:** `ocsf_events.yml` rewrites rules for OCSF JSON events on input. It is separate from the `?format=ocsf` sink output, which writes OCSF findings, and from the `ocsf_postgres.yml` conversion pipeline.
- **CrowdStrike Falcon:** `falcon_windows.yml` covers Falcon Windows sensor JSON and gates each category on its `event_simpleName` values.

The CIM, OCSF, and Falcon pipelines ship under `crates/rsigma-eval/pipelines/` and load by path, such as `-p crates/rsigma-eval/pipelines/cim_events.yml`. The builtins are now `ecs_windows`, `ecs_linux`, `fibratus_windows`, and `sysmon`, which the MCP `list_builtin_pipelines` and `resolve_pipeline` tools list too, and `gcp_audit.yml` stays path-only. Windows-only categories on non-ECS targets, Falcon macOS and Linux events, and `NetworkConnectIP6` are out of scope. See [Canonicalizing Pipelines](https://rsigma.io/reference/canonicalizing-pipelines/) for the scope and [Builtin Pipelines](https://rsigma.io/reference/builtin-pipelines/) for the field maps.

### Docs site breadcrumb structured data passes Google validation (#677)

Google Search Console rejected the breadcrumb structured data on most rsigma.io pages with `Missing field "item"`. docmd builds the trail from the sidebar, so a navigation group without a page of its own, such as Reference, rule, or Deploy and Detect, became a breadcrumb entry with no URL. The docs plugin now drops those entries and renumbers the rest, so every entry links to a page. The visible sidebar and breadcrumbs are unchanged.

### Docs site search and link preview metadata (#676)

Every page on rsigma.io now has a written meta description in its frontmatter, so search results, link previews, and `llms.txt` show a summary of the page instead of an empty description. The docs plugin fails the build when a page has no description or one over 160 characters. The home page title and heading now read "RSigma: Sigma Detection Engineering Toolkit in Rust" instead of "Welcome to RSigma's documentation!".

The RSigma social banner, which now lists the formatter among the capabilities, is committed as `assets/social-banner.png`, and every page references it through `og:image` and `twitter:image`, with its size and alt text. The docs plugin also adds `og:site_name`, a schema.org `SoftwareApplication` description of RSigma on the home page with the version and license from `Cargo.toml`, and a `<lastmod>` to every sitemap entry from the last commit to the page's source, or to the root file it inlines, such as `CHANGELOG.md` for the release notes. The home page no longer declares a structured-data search URL, because the site search does not read a query from the URL.

### `rsigma rule fmt` formats Sigma rules and keeps their comments (#673)

`rsigma rule fmt` rewrites detection rules, correlations, filters, and action-chain fragments into one canonical layout. It reports the files that would change by default, `--check` exits `1` when any file is not canonical, `--diff` prints a unified diff, `--write` rewrites files atomically, and `--stdout` prints one file for editor or pipe use. `-` reads one document from stdin for `--stdout`, `--check`, `--diff`, and the bare report; it must be the only path and cannot be combined with `--write`. Exit codes are `0` for a completed report or write, `1` for `--check` or `--diff` when a file would change, `2` when a file or stdin cannot be read, parsed, formatted, or written, and `3` for conflicting mode flags, `--stdout` without exactly one file, `--write` with `-`, or `-` mixed with file paths.

The canonical layout uses four-space indentation, block collections, a fixed root key order per document kind, `action` first, recognized `rsigma.*` attributes before other custom attributes, `timeframe` before `condition`, and `condition` last in `detection`. Comments keep their text and their attachment to the entry or item they describe, and anchors, aliases, tags, and YAML directives are preserved. A value that YAML 1.2 reads as a string but YAML 1.1 reads as a number or timestamp, such as `date: 2024-01-01` or `1_000`, keeps its source quoting so PyYAML and pySigma see the same types after formatting.

Before returning changed text the formatter runs a semantic guard that reparses the output and refuses the rewrite unless YAML values, parsed rules, correlations, filters, parser diagnostics, comment attachment, anchors, aliases, tags, directives, and action values all match the source. Files that are not Sigma documents are skipped. A file with invalid YAML or invalid Sigma is reported as an error, and the original file is left untouched.

The MCP server exposes the same formatter as `format_rules`: inline `yaml` or a confined `path`, with `write: true` persisting the result when the server runs with `--rules-dir`. Non-Sigma documents come back as `skipped`.

The LSP advertises document and range formatting and delegates both to the parser, so an editor, the CLI, and the library produce the same text. `rsigma-parser` exposes `format_yaml`, `format_yaml_range`, `FormatOutcome`, `RangeEdit`, and `FormatError` behind the default `fmt` feature, which adds `tree-sitter` and `tree-sitter-yaml`; disable default features for `wasm32-unknown-unknown` builds.

The emitter also changed: strings that YAML would read as another type are quoted, prose such as reference URLs stays plain, multi-line values become literal blocks with an explicit chomping indicator unless a line ends in a space or tab, detection field keys are quoted as a whole, empty custom-attribute collections are written as `{}` and `[]`, and recognized `rsigma.*` attributes are emitted before other custom attributes.

### Dependency follow-up and `minimatch` security fix (#672)

Rolls up the Dependabot PRs that opened after #643, with `Cargo.lock`, `fuzz/Cargo.lock`, and `ci/wasm-smoke/Cargo.lock` regenerated against current `main`. Security: the VS Code extension moves `minimatch` from 10.2.6 to 11.0.3 through a top-level npm override for GHSA-g3hv-75wg-m249 (denial of service through glob part amplification). Version 11 replaces the regular-expression matcher, and the packaged extension file list is unchanged. Rust: `async-nats` 0.50.0 to 0.51.0 (#665), which moves to `tokio-websockets` 0.13 and drops the duplicate `webpki-roots` 0.26 copy, and the patch group with `globset` 0.4.21, `pest` and `pest_derive` 2.9.5, `rusqlite` 0.41.1, `tonic` 0.14.9, and `jsonschema` 0.60.2 (#663). The compatible updates queued past the 7-day cooldown are taken too, including `rmcp` 3.8.0, `aws-lc-rs` 1.19.0, `der` 0.8.3, `ctutils` 0.4.7, and `wasm-bindgen` 0.2.130. `pest_stack_guard`, which `pest` 2.9.5 adds, stays at 1.0.0 because 1.0.1 is inside the cooldown. CI: `taiki-e/install-action` v2.88.0, `docker/login-action` v4.7.0, and `zizmorcore/zizmor-action` v0.8.0, repinned by commit SHA (#662). VS Code: `vscode-languageclient` 10.1.2 to 11.0.0 (#661), plus `@types/node` 26.6.6, `@types/vscode` 1.144.0, and `@vscode/vsce` 4.1.0 (#660). Held back: `yamlpath` and `yamlpatch` 1.31.1 (#664, #666) require rustc 1.97 through `tree-sitter-iter`, above the 1.96.0 MSRV; `testcontainers` 0.28.0 waits for a `testcontainers-modules` release; `reqwest` 0.13 changes the trust store of the outbound HTTP clients and needs its own change; `tikv-jemallocator` 0.7.0 (#425) remains excluded after the measured musl daemon throughput regression.

### Docs-only PRs skip the CI build and test jobs (#669)

- A new `Changes` job in the `CI` workflow skips the build, lint, and test jobs when a PR changes only documentation: `docs/`, `assets/`, `LICENSE`, `.gitignore`, and Markdown files outside a `tests/` directory, so golden output files still run the tests. The jobs still report, as skipped, so required checks are not left pending. Merge queue entries always run every job.
- A new `CI result` job reports one pass or fail for the workflow and is the check to require. Coverage stays advisory and does not affect it.

### MCP HTTP requires a token off loopback, validates `Origin`, and accepts the server's own host names (#659)

`rsigma mcp serve --http` on a non-loopback address started without `--auth-token`, exposing every tool to anyone who could reach the port. It now refuses to start (exit code `3`) unless `--allow-unauthenticated` is set. Loopback binds are unchanged.

Every request's `Host` header was checked against `localhost`, `127.0.0.1`, and `::1` only, so a token-guarded server on `0.0.0.0` answered `403` to clients that used its IP or DNS name. A non-loopback bind with `--auth-token` now accepts any host, since the token is the access control, and the repeatable `--allowed-host` narrows that to named hosts. A specific bind IP is always accepted. Unauthenticated binds keep the validation that stops DNS-rebinding pages from reaching the server.

The `Origin` header was not checked, so a web page on any site could send requests to a loopback MCP server through the user's browser. A request with an `Origin` header must now name an accepted host over `http` or `https`, or it gets `403`; requests without `Origin`, which is how MCP clients connect, are unaffected. Only a token-guarded bind that accepts any host skips the check. See [`rsigma mcp serve`](https://rsigma.io/cli/mcp/serve/#streamable-http).

In `rsigma-mcp`, `http_router_with` and `serve_http_with` take `HttpOptions` (bearer token and `AllowedHosts`); `http_router` and `serve_http` keep the loopback hosts and now validate `Origin` too. `HttpOptions` and `AllowedHosts` are `#[non_exhaustive]`, and an empty `AllowedHosts::List` means loopback.

Breaking changes: a non-loopback `--http` bind without `--auth-token` refuses to start; pass `--allow-unauthenticated` to keep the old behavior. An empty `--auth-token` or `RSIGMA_MCP_AUTH_TOKEN` is refused. Browser requests whose `Origin` names a host that is not accepted get `403`. A plaintext non-loopback bind without `--allow-plaintext` now exits `3` instead of `2`.

### API silences are bounded, and refused without an alert pipeline (#658)

`POST /api/v1/silences` accepted any matcher set and any `ends_at`, so one call with `rule =~ .*` and `ends_at: 9999-12-31T23:59:59Z` muted every detection indefinitely. That call can come from any token with `silences:write`, including an MCP client following prompt-injected instructions. Two alert-pipeline keys now bound silences created over the API:

- `max_silence_duration` (default `720h`): `ends_at` is required and must be no more than this far from now. `0` removes the bound.
- `allow_broad_silences` (default `false`): at least one matcher must be `=` with a non-empty value on `rule`, `match.<field>`, or `correlation.group_key.<field>`, so `rule =~ .*`, `rule != x`, or `level = high` alone is refused.

A silence that breaks either rule gets `400` with a hint naming the key. Silences declared in the alert-pipeline config are not limited. Without `--alert-pipeline` the daemon never applied silences but still returned `201`; it now returns `409`. API silences restored from `--state-db` are kept even when they exceed the limits; the daemon logs their ids at startup and on reload so they can be reviewed and deleted.

In `rsigma-runtime`, `Silence::build_api` and `SilenceLimits` implement the limits, `AlertPipeline::silence_limits` exposes them, and `SilenceError` gains `Unbounded`, `TooLong`, and `TooBroad`.

Breaking changes: API silences without `ends_at`, longer than 30 days, or without a scoped `=` matcher are refused by default; set `max_silence_duration: 0` or `allow_broad_silences: true` in the alert-pipeline config to keep the old behavior. `POST /api/v1/silences` without an alert pipeline returns `409` instead of `201`. `SilenceError` and the new `SilenceLimits` are `#[non_exhaustive]`, `AlertPipelineFile` has two new fields, and `AlertPipeline::new` takes the limits.

### Delegated `convert_rules` no longer follows symlinks out of the rules root (#657)

With `--rules-dir` and `--allow-sigma-cli`, the MCP `convert_rules` tool checked that a delegated `path` stayed inside the root, but passed a directory to sigma-cli without looking inside it. sigma-cli walks the directory itself and follows symlinks, so a link under the root to a file outside it could be read and echoed back in the converted queries. Delegated directory inputs are now refused when they contain a symlink anywhere in the tree, as the in-process tools already did, and sigma-cli is never started for them.

sigma-cli also ran with the rules root as its working directory, and pySigma opens an unknown pipeline name as a file relative to it. A bare name such as `leak` therefore reached a symlink at the root that pointed outside it. With `--rules-dir` set, sigma-cli now runs in an empty temporary directory; every path it receives is already canonical and absolute.

### Project config files cannot configure daemon sources, enrichers, sinks, or API access (#656)

Running `rsigma engine daemon` inside a cloned repository loaded that repository's `./rsigma.yaml` or `.rsigmarc`, so a planted file could add a `command` enricher or source that ran on the first detection, send detections to its own sink, weaken the API listener, send the operator's API token to its own server, have a unix socket bind delete a file, or have the daemon, `engine eval`, or `rule scorecard` truncate a file outside the repository. Project files can no longer set:

- `daemon.sources`, `daemon.enrichers`, and `daemon.dispositions.source`, which can run commands and make HTTP requests.
- `daemon.output.sinks`, `daemon.output.dlq`, `daemon.output.webhooks`, `daemon.api.audit`, `daemon.nats.consumer_group`, and a `nats://` `daemon.input.source`.
- A `daemon.api.addr` other than a loopback `host:port` or a `unix://` path inside the project, a `unix://` `daemon.input.source` outside the project, and a `daemon.state.db`, `eval.output`, or `scorecard.report` outside the project, since rsigma creates or truncates those files.
- `daemon.api.auth`, `daemon.api.allow_unauthenticated`, `daemon.api.tls.allow_plaintext`, and `daemon.api.tls.client_ca`.
- `daemon.tap.enabled`, `daemon.tail.enabled`, `daemon.capture.enabled`, and `daemon.capture.spool_dir`.
- `daemon.engine.egress_policy` and `daemon.engine.allow_remote_include`.

rsigma ignores these keys with the same warning as the protected `mcp.*` keys. Boolean opt-ins, including the `mcp.*` ones, are ignored only when set to `true`, so a project file can still turn a gate off. `rsigma config init` no longer writes `sources`, `sinks`, `egress_policy`, or `api.addr` uncommented, so the generated `./rsigma.yaml` sets no protected key.

Two related changes close paths a project file could still reach through keys it may set:

- jq event filters (`--jq`, `daemon.input.jq`) no longer have the `env` builtin, which copied the process environment, including tokens, into evaluated events and detections.
- Binding a `unix://` input or API socket replaces an existing path only when it is a stale socket. A regular file, directory, or symlink at that path now fails the bind instead of being deleted.

Breaking changes: a daemon that reads one of these keys from `./rsigma.yaml`, `./rsigma.yml`, or `.rsigmarc` no longer applies it. jq filters that call `env` fail to compile (exit `3`). Pass the file with `engine daemon --config <PATH>`, as the deployment guides do, or move the keys to `~/.config/rsigma/config.yaml` or `/etc/rsigma/config.yaml`.

### Project config files cannot open MCP server gates (#655)

`rsigma` discovers `./rsigma.yaml` and the nearest `.rsigmarc` above the current directory, so a cloned repository could configure any command run inside it. Opening an MCP client in such a repository could point `rsigma mcp serve` at another daemon (sending it the daemon token), turn on the mutating operate tools, allow sigma-cli subprocesses, unconfine paths, start an HTTP listener, or read a file outside the repository as the lint config. Project files can no longer set `mcp.http_addr`, `mcp.allow_unconfined_paths`, `mcp.allow_sigma_cli`, `mcp.daemon_url`, `mcp.daemon_ca`, or `mcp.allow_operate_writes`, or a `mcp.rules_dir` or `mcp.lint_config` that resolves outside the project file's directory (symlinks included). rsigma ignores these keys and prints a warning naming the file. The same keys still resolve from an explicit `--config`, the user and system config, `RSIGMA_MCP__*` environment variables, and flags.

- `rsigma mcp serve` gains `--config <PATH>`, which loads only that file and may set every `mcp.*` key.
- `rsigma config validate` and `rsigma config show` leave the ignored keys out of the resolved config and list them under `ignored_keys`.
- The [Configuration](https://rsigma.io/reference/configuration/#project-config-trust) and [Security](https://rsigma.io/reference/security/) references list the protected keys.

Breaking changes: an `mcp.*` key from the list above that lives in `./rsigma.yaml`, `./rsigma.yml`, or `.rsigmarc` no longer takes effect. Move it to `~/.config/rsigma/config.yaml` or `/etc/rsigma/config.yaml`, pass the file with `mcp serve --config <PATH>`, or use the matching `RSIGMA_MCP__*` variable or flag.

### The egress policy covers IP-literal URLs, redirects, IPv6 forms of IPv4 addresses, and more cloud metadata addresses (#654)

`--egress-policy` was enforced only when a hostname was resolved, and some addresses slipped through its rules, so these requests reached addresses the policy denies:

- A URL whose host is an IP literal, such as `http://169.254.169.254/latest/meta-data/` in an HTTP source, HTTP enricher, or webhook, skips DNS and was sent as is. The daemon now checks the URL before sending and fails the request with the policy's reason. A webhook delivery refused this way is permanent and goes to the DLQ instead of being retried.
- Redirects were followed without a check, so an allowed upstream could answer with a redirect to a denied IP literal. Every hop is now checked before it is followed, still with at most 10 redirects.
- The cloud-metadata rule compared against `fd00:ec:2::254` instead of the AWS IPv6 instance metadata address `fd00:ec2::254`, so the `default` preset, which allows private addresses, did not block it. It now does, along with GCP's IPv6 metadata address `fd20:ce::254` and Alibaba Cloud's `100.100.100.200`.
- Only IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) inherited the IPv4 rules. IPv4-compatible (`::a.b.c.d`), NAT64 (`64:ff9b::/96` and `/96` prefixes in `64:ff9b:1::/48`), and 6to4 (`2002::/16`) addresses now do too, so `http://[64:ff9b::10.0.0.1]/` is denied wherever `10.0.0.1` is.

Source, enricher, and webhook transport errors now include the underlying cause, so a resolution-time denial names the policy instead of reading only `error sending request`. The new `EgressPolicy::check_url` exposes the URL check to library users. When `HTTPS_PROXY`, `HTTP_PROXY`, or `ALL_PROXY` is set, the proxy resolves hostnames, so only IP-literal URLs and redirect targets are checked; the daemon now logs a warning at startup in that case.

### MCP `evaluate_events` refuses `${ENV_VAR}` in template enrichers (#653)

A `template` enricher passed to the MCP server's `evaluate_events` tool, inline or through `enrichers_path`, could reference `${NAME}`, which renders from the server process's environment. Any MCP caller could read the server's environment variables, such as cloud credentials or API tokens, from the enrichment result. The tool now refuses an enricher with a `${ENV_VAR}` reference in any templated field and names up to five of them in the error; `${detection.*}` and `${correlation.*}` references work as before. The daemon still expands `${ENV_VAR}` in its own enrichers config. The new `rsigma_runtime::env_references` returns the environment references in a template, for library users who accept templates from untrusted input.

### CI runs for merge queues and stacked PRs (#652)

- The `CI` and `Docs audit` workflows now also run on `merge_group` events, so their jobs can be required checks for a GitHub merge queue.
- Their `pull_request` trigger no longer filters on the base branch or on changed paths, so every PR, including a docs-only PR or one based on another PR's branch, reports every job.
- The `Security Audit` and `Workflow security (zizmor)` workflows also run on PRs against any base branch.

### VS Code extension: `rsigma.serverPath` is ignored in workspace settings (#651)

`rsigma.serverPath` is the program the extension starts, and it starts on opening any folder with a `.yml` or `.yaml` file. A repository could commit a `.vscode/settings.json` that pointed it at a script of its own, and a developer who opened and trusted that folder would run the script. The setting now has `machine` scope, so VS Code reads it only from user settings, or from remote settings in a remote window, and ignores it in a workspace or folder `.vscode/settings.json`.

Migration: if you set `rsigma.serverPath` in a `.vscode/settings.json`, VS Code now ignores it and the extension starts `rsigma-lsp` from `$PATH`, or fails to start if it is not there. Move the value to your user settings, or to remote settings for Remote-SSH, WSL, and Dev Containers, where the path is on the remote host. Settings Sync does not carry `machine`-scoped values, so set a custom path on each machine.

[v0.26.0...v0.27.0](https://github.com/timescale/rsigma/compare/v0.26.0...v0.27.0)

## [0.26.0] - 2026-11-02

**TL;DR**
RSigma v0.26.0 is a maintenance release: the daemon on musl builds and the Docker image loads rules at startup again, a load in which every rule fails to parse is refused instead of serving an empty engine, and dependency updates fix six RUSTSEC advisories.
* Daemon: on the static musl binary and `ghcr.io/timescale/rsigma`, 0.25.0 parsed no rule conditions at startup and ran with 0 rules. Conditions now parse on a fresh stack when little stack appears to remain (#642). Upgrade if you run the Docker image or the musl binary.
* Rule loading: a load in which every rule fails to parse exits with code `2` at startup and is refused on reload. The new `rsigma_rule_parse_errors` gauge counts skipped rules, and `--strict-rules` refuses any load with a parse error (#642). Field observer snapshots count whole events (#647).
* Security and dependencies: `rustls-webpki`, `webpki-roots` and `webpki-root-certs` for RUSTSEC-2026-0381, RUSTSEC-2026-0382 and RUSTSEC-2026-0383, `ctutils` for RUSTSEC-2026-0385, `tokio` for RUSTSEC-2026-0386, and `evtx` 0.13 drops the unmaintained `encoding` crate (#643). `evtx` 0.15.1 fixes RUSTSEC-2026-0431, whose code rsigma's build never compiled in (#649). The VS Code extension's `@azure/msal-node` dev dependency moves to 7.1 for GHSA-xcx6-jx8p-x3h5 (#646).
* Breaking: `RuntimeEngine::load_rules` returns an error when every rule fails to parse, and `EngineStats` gains `parse_errors` (#642). EVTX records reach rules in a new shape: bool fields with values other than 0 and 1 are integers (#643), and GUIDs are lowercase and in braces, unset elements are left out, and repeated `Data` names become arrays (#649). See the migration notes in the entries below.
* rstix and docs: the pattern printer and confidence scale mapping drop their panic sites (#637, #638), and the detection loop tutorial moves to the User Guide (#624).

### `evtx` 0.15.1 for RUSTSEC-2026-0431 (#649)

`evtx` moves from 0.13 to 0.15.1, which fixes RUSTSEC-2026-0431, an unbounded allocation when parsing a `.wevtcache` file. rsigma builds `evtx` without default features, so the affected `wevt_templates` code was never compiled into rsigma, but `cargo audit` and `cargo deny` flag every affected version. `utf16-simd` moves from 0.1.1 to 0.2.0 with it.

0.15 renders EVTX records closer to how Windows renders them, which changes the events `engine eval -e @file.evtx` passes to rules:

- Timestamps have seven fractional digits, such as `2016-07-08T18:12:51.6816408Z`. rsigma's timestamp parsing already accepts them.
- GUIDs are lowercase and in braces, such as `{54849625-5478-4994-a5ba-3e3b0328c30d}`. Sigma string matching ignores case by default, so only a rule that matches a whole GUID without braces needs updating.
- `Data` and `Binary` elements whose value was never set, and unset optional `System` fields, are left out instead of being present and empty.
- Consecutive `Data` elements with the same name become one field whose value is an array, which rules match when any element matches. A name that appears again later gets a numbered suffix: in event 4648 of some logs, the second `LogonGuid` is `LogonGuid_1`.
- Lone UTF-16 surrogates become U+FFFD, records of a log that wrapped around come out oldest first, and records past a corrupt record header are read instead of ending the chunk.

### VS Code extension: `@azure/msal-node` 7.1 for GHSA-xcx6-jx8p-x3h5 (#646)

The `@azure/msal-node` override in `editors/vscode/package.json` moves from `^5.2.2` to `^7.1.0`, which resolves to 7.1.1 and fixes the authorization code flow parameter disclosure in GHSA-xcx6-jx8p-x3h5. The package reaches the extension only as a development dependency, through `@vscode/vsce` and `@azure/identity`, and is not bundled into the extension.

### Field observer snapshots count whole events (#647)

`FieldObserver::snapshot`, which backs `GET /api/v1/fields` and the field report of `engine eval --observe-fields`, could catch an event halfway through being recorded: its keys were counted but its event count or its `overflow_dropped` count was not yet. `observe` now updates every counter under the same lock that `snapshot` and `reset` read and clear them under, so each snapshot reflects only whole events.

### The daemon loads rules at startup on musl builds again (#642)

On the static musl binary and the `ghcr.io/timescale/rsigma` image, `engine daemon` 0.25.0 failed to parse every rule condition during its initial load with `stack limit reached`. It then started with 0 rules and still reported ready, or exited with `unknown rule reference` when the rules included a correlation. pest 2.9.3, which 0.25.0 picked up, refuses to parse when less than 64 KiB of stack appears to remain, and on musl the main thread reports only the part of its stack it has already touched. `parse_condition` now runs on a fresh 2 MiB stack whenever less than 256 KiB of stack appears to remain, so the initial load, reloads, and every other caller parse the same way regardless of the thread they run on. Deeply nested conditions are still rejected with an error instead of overflowing the stack.

### The daemon refuses a rule load in which every rule fails to parse (#642)

A daemon whose rules all failed to parse used to start with 0 rules and report ready, and a reload in which every rule failed swapped in an empty engine. Such a load is now refused: at startup the daemon exits with code `2`, as it does for a compile error, and a refused reload keeps the current rules and increments `rsigma_reloads_failed_total`. Rules that fail to parse in an otherwise good rule set are still skipped, and the new `rsigma_rule_parse_errors` gauge counts them. `--strict-rules` (`daemon.engine.strict_rules`) refuses any load with a parse error. A rules path with no rules and no parse errors still loads, with a warning.

Migration for library users:

- `RuntimeEngine::load_rules` returns an error when every rule fails to parse, and on any parse error after `RuntimeEngine::set_strict_rules(true)`. `LogProcessor::reload_rules` carries the strict setting forward.
- `EngineStats` has a new `parse_errors` field; code that builds an `EngineStats` with a struct literal must set it.

### Dependency updates and certificate verification security fixes (#643)

Rolls up the open Dependabot PRs and the updates queued behind them, with `Cargo.lock`, `fuzz/Cargo.lock`, and `ci/wasm-smoke/Cargo.lock` regenerated against current `main`. Security: `rustls-webpki` 0.103.15 to 0.103.16 for RUSTSEC-2026-0382 and `webpki-roots` 1.0.9 to 1.0.11 for RUSTSEC-2026-0381 (distrusted intermediates accepted during certificate verification), `webpki-root-certs` 1.0.9 to 1.0.11 for RUSTSEC-2026-0383, and `ctutils` 0.4.2 to 0.4.5 for RUSTSEC-2026-0385, in both Cargo lockfiles. `tokio` 1.53.2 to 1.54.1 resolves the I/O safety unsoundness in RUSTSEC-2026-0386, and `evtx` 0.12 to 0.13 drops the unmaintained `encoding` crate (RUSTSEC-2021-0153), so `cargo audit` and `cargo deny` report no findings. Rust: the patch group with `pest` 2.9.4, `serde_json` 1.0.154, `arc-swap` 1.9.3, `jaq-core` 3.1.2, `jsonpath-rust` 1.0.12, `sha2` 0.11.1, and `opentelemetry-proto` 0.33.1 (#640), `uuid` 1.29.0 (#636), `serde_json` 1.0.154 in the fuzz crate (#631), `jsonschema` 0.58 to 0.60, `rusqlite` 0.40 to 0.41, `fancy-regex` 0.19 to 0.20, `parking_lot` 0.12 to 0.13, `p12-keystore` 0.3 to 0.4, and `rmcp` 3.7.0. The breaking bumps build without code changes. CI: `Swatinem/rust-cache` v2.9.3, `taiki-e/install-action` v2.87.30, `github/codeql-action/upload-sarif` v4.39.1, `rust-lang/crates-io-auth-action` v1.0.6, and `zizmorcore/zizmor-action` v0.7.1, repinned by commit SHA (#639). VS Code: `@types/node` 26.6.5 (#630) and `qs` 6.17.1 (#645). Docs: `markdown-it` 14.3.3 (#628). pySigma comparison tests: `certifi` 2026.10.18 (#644). Held back: `yamlpath` and `yamlpatch` 1.31.0 (#635, #634) require rustc 1.97 through `tree-sitter-iter`, above the 1.96.0 MSRV; `tikv-jemallocator` 0.7.0 (#425) remains excluded after the measured musl daemon throughput regression; `testcontainers` 0.28.0 waits for a `testcontainers-modules` release that supports it; `reqwest` 0.13 in `rsigma-runtime` and `rsigma-mcp` replaces the bundled `webpki-roots` trust store with the platform verifier, which would change which certificates the webhook and OTLP/HTTP sinks, HTTP enrichers, HTTP dynamic sources, and the MCP daemon client trust.

`evtx` 0.13 keeps the raw integer of Windows bool substitution values other than 0 and 1, which Windows uses for bitmasks in some bool fields, so such EVTX fields now reach rules as an integer instead of `true`.

### rstix: pattern canonical printer without panic sites (#638)

- The STIX pattern AST printer formats integers, booleans, hex literals, indices, and floats with infallible [`String`](https://doc.rust-lang.org/std/string/struct.String.html) appends instead of `write!(…).expect("fmt")`. Canonical pattern output is unchanged.

### rstix: confidence scale label mapping without panic sites (#637)

- Verbal confidence scales (`NiLScale`, `AdmiraltyScale`, `WepScale`, `DniScale`, `MispScale`) map known labels through private `Confidence::known` for literals in `0..=100`, replacing `.expect("in range")` on those paths. Public `Confidence::new` is unchanged.

### The detection loop tutorial moves to the User Guide (#624)

[Tutorial: The Detection Loop](https://rsigma.io/guide/detection-loop/) is now the first page under the User Guide, right after the Detection Engineering Loop map it walks through, instead of sitting in Getting Started between the Quick Start and Core Concepts. Its old URL, `/getting-started/detection-loop/`, redirects to the new one.

[v0.25.0...v0.26.0](https://github.com/timescale/rsigma/compare/v0.25.0...v0.26.0)

## [0.25.0] - 2026-10-19

**TL;DR**
RSigma v0.25.0 is the "secure defaults and trustworthy results" release: three security advisories are fixed, the daemon and MCP server refuse unsafe exposure unless told otherwise, rules match exactly what they say, and correlation state, alert pipelines, and sinks hold up under reloads, restarts, caps, and delivery failures.
* Security: OTLP/HTTP gzip bodies are capped at 4 MiB after decompression ([GHSA-vwg6-4q3h-8pvq](https://github.com/timescale/rsigma/security/advisories/GHSA-vwg6-4q3h-8pvq), #597), the MCP server refuses unconfined writes and unconfined HTTP serving ([GHSA-33jj-q567-34gj](https://github.com/timescale/rsigma/security/advisories/GHSA-33jj-q567-34gj), #598), and event values are escaped in enricher and webhook templates ([GHSA-3fh4-8r8j-8xw3](https://github.com/timescale/rsigma/security/advisories/GHSA-3fh4-8r8j-8xw3), #599). Every build now refuses to serve an unauthenticated daemon API on a non-loopback address (#601), `rustls` picks up four RUSTSEC fixes (#577), and OTLP log decoding is fuzzed (#617).
* Matching correctness: integer literals above 2^53 match exactly (#610), boolean keywords match the word (#609), partly case-insensitive regex pairs match the original text again (#608), time-part modifiers accept space-separated fractional timestamps (#611), match detail reports only the selections that decide the match (#612), `0 of` selectors are rejected (#562), and `value_percentile` thresholds apply (#621).
* State and delivery: hot-reload no longer rolls back correlation state (#604), state saves are one consistent, atomic cut (#606), restore and alert-pipeline reload enforce the dedup and incident caps (#605), entity-graph grouping no longer leaks join keys or drops live incidents (#603), the inhibit store is capped (#616), alerts dropped without a DLQ sink are logged (#615), OTLP sink exports time out (#600), and file and Unix socket sink retries no longer repeat lines (#621).
* Diagnostics, API, and performance: parse warnings are reported apart from parse errors (#566), lint and the parser agree on modifiers and conditions (#565), pipeline errors get their own variant (#561), embedders can plug in custom logsource extractors (#578, based on work by John Sonnenschein in #500), `engine eval -o` writes results to a file (#576), match detail costs one evaluation pass (#613), percentile and median checks no longer sort the window (#619), and engines no longer retain rule HIR by default (#620).
* Breaking: a non-loopback daemon API needs authentication or `--allow-unauthenticated`; `mcp serve --http` needs `--rules-dir` or `--allow-unconfined-paths`; event values in enricher and webhook URLs are encoded as one component each; `HIR_SCHEMA_VERSION` is 4 and `save_hir` requires HIR retention; `SigmaCollection::diagnostics` replaces `errors`; `EvalError` gains `Pipeline` and is `#[non_exhaustive]`; `EventFilter` takes the parsed line by value; numeric matchers and backend methods use `NumericLiteral`; `incompatible_modifiers` is a lint error; and `cel` 0.15 changes how some extract expressions evaluate. See the migration notes in the entries below.
* Platform and docs: `--no-default-features` builds compile again (#560), the docs are checked against the code on every pull request (#558, #559), the PostgreSQL backend's JSONB and correlation code moves into dedicated modules with byte-identical SQL (#567, #568), the `test` backend is compared against pySigma 2.0.1 (#564), and dependencies are updated, including the docs site's `sharp` security fix (#556, #563, #577).

### `value_percentile` thresholds apply, sink retries stop repeating lines, and smaller eval and runtime fixes (#621)

`value_percentile` correlations ignored their condition: the percentile was computed and the correlation fired whenever the window held a finite value, so a rule with `lte: 50` fired on a window whose percentile was 50.5. The predicates now apply to the percentile as they do for the other numeric aggregates.

When a delivery to the file or `unix://` sink was retried, the whole result was written again, duplicating lines that had already gone out, and a file line of 8 KiB or more cut off by a failed write was continued by the retry's first line with no newline in between. Each result's lines now go out in one write, a retry of the same delivery resumes after the lines already written, and a line a failed file write cut off is ended before anything else is appended. A Unix socket sink that loses its connection reconnects and resends from the first line that did not fully reach the old connection.

The remaining fixes:

- Library users on a current-thread Tokio runtime no longer panic in `block_in_place`. The stdout and file sinks write inline there, and `RuntimeEngine::load_rules` returns an error instead of resolving dynamic pipeline sources, which it can only do on a multi-threaded runtime.
- In the correlation engine, an event timestamp before 1970, a non-finite number, or a date past the representable range no longer counts as a timestamp. These used to clamp to 1970 or saturate to a far-future time; now the next timestamp field and then `timestamp_fallback` apply.
- `temporal_ordered` checks the order with one pass over each referenced rule's hits instead of a recursive search whose cost grew as the product of the hit counts. Results are unchanged, including for rules referenced more than once.
- A boolean rule value now matches the numbers `1` and `0`, as it already matched the strings `"1"` and `"0"`.
- When correlation state reaches `max_state_entries`, eviction selects the stalest 10% without cloning and sorting every group key, and clones only the keys it removes.

### Engines no longer retain rule HIR by default, and source references share one grammar (#620)

`Engine` kept every loaded rule's lowered HIR beside its compiled form, only so `save_hir` could write a restart cache, which nothing in the CLI, daemon, MCP server, or LSP calls. Retention is now opt-in through `Engine::set_retain_hir(true)`, which must be on before rules are loaded; loading the 3,132 SigmaHQ rules with `engine eval` peaks about 12 to 16 MB (roughly 6%) lower without it. This changes library behavior: `save_hir` now returns `EvalError::HirCache` unless retention was on for every rule loaded from parsed Sigma, rather than writing a cache that silently misses rules.

The `${source.*}` reference grammar existed twice, and the copies disagreed. Pipeline parsing ignored ids starting with a digit, so a pipeline whose only reference was `${source.1st_feed}` was treated as static and kept the literal template, and ids containing `-`, such as `threat-intel`, matched neither copy. Both sides now use `rsigma_eval::pipeline::sources::scan_source_templates`, and a reference id is one or more ASCII letters, digits, `_`, or `-`. A source declaration whose id uses any other character, such as a dot or a space, now fails to load with an error naming the id, since no template could reference it.

### Percentile and median checks no longer sort the window (#619)

`value_percentile` and `value_median` correlations sorted every finite value in the group's window on each event fed into the group. They now select the needed ranks with `select_nth_unstable_by`, which is O(n) on average and returns exactly the same values, including interpolated percentiles and even-count medians. In the new `correlation_numeric_window` benchmark, a group checked against a 5,000-value window processes events about 4x faster. Chained correlations also stop cloning every fired result, including its retained events in full event mode, just to read which correlation fired and for which group.

### OTLP log decoding is fuzzed (#617)

OTLP log ingestion decodes untrusted protobuf and flattens each record to JSON, but it was the only untrusted input surface without a `cargo-fuzz` harness. The new `fuzz_otlp_logs_decode` target decodes arbitrary bytes as `ExportLogsServiceRequest`, converts whatever decodes with `logs_request_to_raw_events`, and asserts each event is valid JSON. It runs in the weekly fuzz workflow from a committed seed corpus. Conversion recurses once per nested `AnyValue`, so its depth depends on prost's decode recursion limit; a new unit test fails if a dependency turns that limit off through prost's `no-recursion-limit` feature.

### The inhibit store is capped, and long unbounded correlation windows warn at load (#616)

`InhibitStore` was the only alert-pipeline store without a count cap: sources were pruned by `duration` only, so `equal` selectors over attacker-influenced values (source IPs, usernames) could grow it without bound. A new top-level `max_inhibit_sources` key (default 100000) caps tracked sources across all `inhibit_rules`. At the cap, a result that would open a new source is still checked as a target but is not tracked, and the refusal is counted on the new `rsigma_inhibit_sources_refused_total{rule}` counter; already-tracked sources keep refreshing. Restore and hot-reload trim the store to the cap, evicting the least recently seen sources, and `CapTrim` reports them as `inhibit_sources`. For library users, `AlertPipelineFile` gains `max_inhibit_sources`, and `MetricsHook` gains `on_inhibit_source_refused`, which defaults to a no-op.

`max_group_entries` stays unbounded by default, because a finite default would silently stop `event_count` rules whose threshold exceeds it. Instead, a correlation whose `timespan` is longer than one hour and that has no per-group cap, from `--max-group-entries` or `rsigma.max_group_entries`, now logs a warning at load, since a busy group's window grows with `timespan` x event rate.

### Delivery failures without a DLQ sink are logged (#615)

When a sink exhausted its retries and no `--dlq` was set, the daemon counted the dropped result on `rsigma_dlq_events_total` and logged it once, at `debug`, so every later dropped alert left no trace in the logs. Each drop now produces a `warn` log, rate-limited to one every 10 seconds; each warning carries the number of results dropped since the previous one and the last delivery error. A failed write to a configured DLQ sink is now counted on the new `rsigma_dlq_write_failures_total` counter, and the delivery layer and the daemon's DLQ bridge log a failure they could not queue instead of discarding it silently. The docs now say that a sink commits a failed result by handing it to the DLQ writer, so the source ack does not wait for the DLQ sink's write.

### Match detail costs one evaluation pass (#613)

With `MatchDetailLevel` above `Off`, a rule that fired was evaluated again to collect its selection names and then walked a third time to collect its field matches, re-running every matcher, including regexes. Field matches are now recorded while the selections are evaluated, so a firing rule costs one detail pass, and array members are matched once per quantifier instead of again for the report. The output is unchanged. On the `eval_matched_detail` benchmark (200 rules that all fire), `Full` drops from 314 to 307 µs and `Off` from 252 to 244 µs.

The daemon and `engine eval` also stop copying each parsed JSON line before the event filter: with no filter or a `--jq` filter the line moves through, and a `--jsonpath` filter copies only the nodes it matches. This changes public API: `rsigma_runtime::EventFilter` is now `dyn Fn(serde_json::Value) -> Vec<serde_json::Value>`, taking the parsed line by value, so a custom filter returns `vec![v]` instead of `vec![v.clone()]`. `JsonEvent::into_value` is new and unwraps the JSON value, cloning only when the event borrows it.

### Match detail reports only the selections that decide the match (#612)

`matched_selections` and `matched_fields` were built from every selection the detail pass saw match, even inside a sub-expression that ended up false, so `(s1 and s2) or s3` firing on `s3` also reported `s1` when it matched, `not sel_b or sel_a` reported `sel_b`, `a and not all of filter_*` reported the matching filters, and `a and (a or b)` reported `a` and its fields twice. Enrichment templates, OCSF findings, and `engine eval` output attributed alerts to selections that did not make them fire. Now a false `and` keeps only its failing child's selections, a true `or` keeps only its true child's, a selector reports its members only when its quantifier holds, and each name appears once. `eval_condition` follows the same rules.

### Time-part modifiers accept space-separated fractional timestamps (#611)

`rsigma-eval` had two string timestamp parsers, and the one behind `|minute`, `|hour`, `|day`, `|week`, `|month`, and `|year` lacked the `%Y-%m-%d %H:%M:%S%.f` form that the correlation engine accepted, so `"2024-07-10 12:30:00.500"` worked as a correlation timestamp but made `ts|hour: 12` never match. Both now share one parser: RFC 3339, or a `T`- or space-separated naive timestamp with an optional fractional second, plus epoch seconds and milliseconds.

### Integer literals above 2^53 match exactly (#610)

Rule integers were stored as `f64` from lowering onward, so any literal above 2^53 rounded to a neighbor: `pid: 9007199254740993` matched `9007199254740992` and not itself, `pid|gt: 9007199254740992` missed `9007199254740993`, an integer keyword searched for the rounded digits, and `backend convert` and `backend reverse` emitted the rounded number. Integers now stay exact end to end: `IrNumber::Literal` holds a new `rsigma_ir::NumericLiteral` (`Integer(i64)` or `Float(f64)`), equality and the `gt`, `gte`, `lt`, and `lte` comparisons are exact against integer, string, and float event values, and conversion renders the exact digits. Fractional values still compare as `f64`.

This changes public API. `CompiledMatcher::NumericEq`, `NumericGt`, `NumericGte`, `NumericLt`, and `NumericLte` hold a `NumericLiteral` instead of an `f64`, and the `Backend` methods `convert_field_eq_num`, `convert_field_compare_op`, and `convert_keyword_num` take a `NumericLiteral`; a custom backend renders it with `to_string()`. `HIR_SCHEMA_VERSION` is now 4, so `Engine::load_hir` and `decode_rules` reject a HIR cache written by an earlier version; rebuild it from the rules.

### Boolean keywords match the word instead of nothing (#609)

A `keywords:` detection with a YAML boolean, such as `keywords: [true]`, parsed, compiled, and passed lint, but never fired, because keyword evaluation runs only string matchers and the value lowered to a boolean equality check; `backend convert` rejected the same rule with `UnsupportedKeyword`. Boolean keywords now lower to a case-insensitive substring search for the word `true` or `false`, like any other keyword, so `keywords: [true]` matches `"true"` and `flag is TRUE now` in eval and converts as the term `true`. Keyword search still does not visit JSON booleans; use a field match such as `a: true` for those. Fixes #587.

### Partly case-insensitive regex pairs match the original text again (#608)

When a field had exactly two regex values that both looked case-insensitive, the optimizer grouped them to lowercase the event value once and match each regex against the lowercased text. The check stopped at the first `i` after `(?`, so a scoped flag such as `(?i:foo)BAR`, or a pattern that clears the flag later such as the `(?i)foo(?-i)BAR` that `|re|i` builds from `foo(?-i)BAR`, was treated as fully case-insensitive: such rules missed events they should match and matched events they should not. The optimizer now parses the pattern and groups a regex only when a leading global flag enables `i` and no later flag group, global or scoped, clears it. Fixes #584.

### Daemon state saves are one consistent, atomic cut (#606)

With `--state-db`, the periodic and shutdown saves exported the correlation snapshot before reading the NATS source position, then wrote the correlation, alert-pipeline, risk, and disposition snapshots as four separate statements with awaits in between. An event acked between the export and the position read was claimed by the position but missing from the snapshot, so a replay from that position skipped its correlation state, and a crash between the writes paired snapshots from different moments. The daemon now reads the position first, captures every snapshot back to back, and writes them in one SQLite transaction, so a failed save leaves the previous one intact. The ack task publishes the position with release ordering to match. Each save also serializes the correlation snapshot once instead of twice. Fixes #580.

### Restore and alert-pipeline reload enforce the dedup and incident caps (#605)

Restoring from `--state-db` kept every dedup alert and incident still inside its `resolve_timeout`, and an alert-pipeline hot-reload swapped in new caps without touching the carried-over stores, so after an operator lowered `dedup.max_active_alerts` or `group.caps.max_open_incidents` the stores stayed above the bound until entries aged out. Both now evict the least recently seen alerts and incidents down to the cap, without a `resolved` record, and cut each incident to `max_results_per_incident` and `max_entities_per_incident`, logging the eviction counts. The daemon trims and swaps the reloaded pipeline under the alert-state lock, and the sink task re-reads the pipeline after taking that lock, so no batch refills the stores under the old caps. In `rsigma-runtime`, `AlertPipeline::enforce_caps` applies the trim and returns a `CapTrim`. Fixes #590.

### Hot-reload no longer rolls back correlation state (#604)

A rule reload (`SIGHUP`, the file watcher, or `POST /api/v1/reload`) snapshotted correlation state before loading the new rules and imported that snapshot after, so every window update made by events processed during the load was lost and counts silently rewound on each reload under traffic. Rules still load without pausing processing, but the state is now exported from the live engine, imported, and swapped behind the batch-order lock. An ordered batch that was waiting on that lock during the swap now evaluates against the new engine instead of advancing the retired one. Fixes #579.

### Entity-graph grouping no longer leaks join keys or drops live incidents (#603)

In `entity_graph` grouping, a value that arrived after its incident's selector was full (`max_entities_per_incident`) was not stored on the incident but was still indexed as a join key. Resolve and merge only evict stored values, so those keys outlived the incident: the index grew without bound on a long-running daemon, and a later result carrying such a value could be merged into the dead incident id, which silently discarded the live incident it should have joined. Only stored values are now indexed, a stale index entry is dropped instead of being merged into, and `max_value_cardinality` counters move only for values an accepted result actually records, so a result refused by `max_open_incidents` or an over-cap value no longer inflates them. Fixes #583.

### Refuse public plaintext and unauthenticated daemon APIs in every build (#601)

**Breaking:** `engine daemon` now refuses to start on a non-loopback TCP `--api-addr` that serves an unauthenticated API, unless bearer tokens (`--api-token-env` or `daemon.api.auth`) or client certificates (`--tls-client-ca`) authenticate callers, or the operator passes the new `--allow-unauthenticated` flag (config `daemon.api.allow_unauthenticated`). The plaintext refusal and `--allow-plaintext` used to exist only in `daemon-tls` builds, so a default `cargo install rsigma` daemon served an anonymous control API on every interface; both checks now apply to every build, and `daemon.api.tls.allow_plaintext` is honored without `daemon-tls`. Opting out of authentication on a non-loopback address logs a startup warning. Loopback and `unix://` addresses are unaffected. To upgrade a public deployment, configure a token, or pass `--allow-unauthenticated` when an authenticating proxy fronts the daemon. The deployment guides now configure a token. Fixes #582.

### OTLP sink export timeouts (#600)

OTLP output sinks no longer wait forever on a collector that accepts the connection and never answers. Every export attempt now has a deadline, 10 seconds by default and tunable per sink with `?timeout=<duration>` (for example `otlp://otel-collector:4317?timeout=3s`). A timed-out attempt is retried and then dead-lettered like any other transient failure. Before this, under the default `on_full=block`, one hung collector stalled every sink behind the shared sink task. Connection setup is capped at 10 seconds on both transports, and gRPC channels send HTTP/2 keepalive pings. In `rsigma-runtime`, `OtlpSink::with_timeout` overrides the deadline and `DEFAULT_OTLP_TIMEOUT` exposes the default. Fixes #585.

### Event values are escaped in enricher and webhook URLs and enricher bodies (security, #599)

The `http` enricher substituted `${detection.*}` and `${correlation.*}` values into its request URL and body as raw text, and webhook sinks did the same for their URLs. A crafted event field could add keys to a JSON enricher body or reach other paths and query parameters on the configured host ([GHSA-3fh4-8r8j-8xw3](https://github.com/timescale/rsigma/security/advisories/GHSA-3fh4-8r8j-8xw3)).

- Enricher bodies are JSON-string-escaped, as webhook bodies already were.
- In enricher and webhook URLs, each event or correlation value is percent-encoded as one URL component, so it cannot add path segments or start a query or fragment. A value that is exactly `.` or `..` has its dots encoded twice so it cannot act as a dot segment.
- `${ENV_VAR}` values in URLs stay verbatim, so an environment variable can still hold a whole path such as a Slack webhook path.
- New `rsigma_runtime::enrichment::render_template_url` for embedders that render URL templates.

Breaking changes: an enricher URL template that relied on an event value containing `/`, `?`, `&`, or `#` to build several path segments or query parameters now receives that value as a single encoded component. An enricher body template that placed a value outside a JSON string literal still gets raw text, but a value inside a string literal is now escaped.

### MCP server refuses unconfined writes and unconfined HTTP serving (security, #598)

Without `--rules-dir`, `rsigma mcp serve` accepted any file path in its tools, so a prompt-injected agent or any client reaching the HTTP endpoint could read files outside a rules tree through `fix_rules`, and `fix_rules` with `write: true` could rewrite Sigma YAML anywhere the server user could write ([GHSA-33jj-q567-34gj](https://github.com/timescale/rsigma/security/advisories/GHSA-33jj-q567-34gj)).

- `fix_rules` with `write: true` is refused when the server has no rules root.
- `mcp serve --http` refuses to start without `--rules-dir` unless the new `--allow-unconfined-paths` flag (config key `mcp.allow_unconfined_paths`) is set, and exits with code `3`.
- `mcp serve` on stdio without `--rules-dir` prints a warning on stderr at startup. `--allow-unconfined-paths` silences it.

Breaking changes: `mcp serve --http` without `--rules-dir` no longer starts. Pass `--rules-dir`, or `--allow-unconfined-paths` to keep the old behavior. MCP clients that called `fix_rules` with `write: true` against a server without a root now get an error.

### OTLP/HTTP gzip bodies are capped at 4 MiB after decompression (security, #597)

`POST /v1/logs` inflated a `Content-Encoding: gzip` body into an unbounded buffer, so one small request could expand to gigabytes and get the daemon killed for running out of memory ([GHSA-vwg6-4q3h-8pvq](https://github.com/timescale/rsigma/security/advisories/GHSA-vwg6-4q3h-8pvq)). The decompressed body is now limited to 4 MiB, matching the decoded-message limit on the OTLP/gRPC transport. A body that inflates past the limit is rejected with `413 Payload Too Large` before decoding and counted as `rsigma_otlp_errors_total{transport="http",reason="body_too_large"}`. Affects builds with `daemon-otlp`, which includes the prebuilt binaries and the Docker image.

### Custom logsource extractors (#578)

`rsigma-eval` adds the `ExtractLogSource<E>` trait so an embedder can prune rules by a logsource its event type carries outside the matchable fields, such as metadata beside the payload. `Engine`, `CorrelationEngine`, and `SchemaRouter` are generic over the extractor type, which defaults to `LogSourceExtractor`, and call it once per event with static dispatch. Build one with `Engine::with_logsource_extractor`, `CorrelationEngine::with_logsource_extractor`, or `SchemaRouter::build_with_logsource_extractor`. Correlation through `process_event`, `process_event_at`, and `process_batch` keeps each compiled rule's identity, which precomputed detections lose for rules without an `id` that share a title. Existing code is unaffected: `LogSourceExtractor` keeps its name and inherent methods, and `SchemaRouter::build` still accepts `None`. Based on work by John Sonnenschein in #500.

### Dependency updates and `rustls` security fix (#577)

Rolls up the open Dependabot PRs and the updates queued behind them, with both Cargo lockfiles regenerated against current `main`. Security: `rustls` 0.23.45 to 0.23.46 in `Cargo.lock` and `fuzz/Cargo.lock` for RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348, and RUSTSEC-2026-0349, and `quinn-proto` 0.11.16 to 0.11.18 in `fuzz/Cargo.lock` for RUSTSEC-2026-0338 through RUSTSEC-2026-0342, matching the root lockfile. Rust: the patch group with `tokio` 1.53.2, `zeroize` 1.9.1, `rmcp` 3.5.1, and `toml` 1.1.8 (#573), `insta` 1.49.0 (#574), `arbitrary` 1.5.0 in the fuzz crate (#571), `cel` 0.14 to 0.15, `jsonschema` 0.56 to 0.58, `hyper` 1.12.0, `uuid` 1.27.0, and `pest` 2.9.3. CI: `taiki-e/install-action` v2.87.26, `actions/upload-artifact` v7.0.2, `actions/download-artifact` v8.0.2, `github/codeql-action/upload-sarif` v4.38.3, and `actions/setup-node` v7.1.0, repinned by commit SHA (#575). VS Code: `@types/node` 26.6.4 (#572). Backend engine tests: new `debian:stable-slim` (#570) and `python:3.13-slim` digests, and `markupsafe` 3.0.4 in the pySigma image. Held back: `yamlpath` and `yamlpatch` 1.30.1 (#495, #494) require rustc 1.97 through `tree-sitter-iter`, above the 1.96.0 MSRV; `tikv-jemallocator` 0.7.0 (#425) remains excluded after the measured musl daemon throughput regression; `testcontainers` 0.28.0 waits for a `testcontainers-modules` release that supports it.

`cel` 0.15 follows the CEL specification more closely, which changes how some `type: cel` extract expressions in dynamic sources and enrichers evaluate: `size()` of a string counts code points instead of bytes, a map literal that repeats a key is an error, `string(bytes)` errors on invalid UTF-8, timestamps and durations format as the specification requires and values outside its range are errors, and `all()` and `exists()` no longer fail on an element's error when a later element decides the result.

### `engine eval` writes results to a file with `-o, --output` (#576)

`engine eval -o <PATH>` writes detection and correlation results to a file instead of stdout, matching the `-o, --output` flag on `backend convert`, `hunt run`, `rule reverse`, and `engine tap`. The file is created or truncated at start and flushed on exit, including when `--fail-on-detection` exits with code `1`. Results use `--output-format` when it is set and NDJSON otherwise, and `--pretty` still applies. The processing summary and diagnostics stay on stderr, so callers that run `engine eval` without a shell, such as from the `FROM scratch` Docker image, get the results and the summary as separate streams. The `eval.output` config key sets the same path, and the flag takes precedence. A path that names the `--event` input file is rejected with exit code `3` instead of truncating the input.

### PostgreSQL JSONB rendering lives in its own module (#568)

The PostgreSQL backend renders JSONB field paths and array object-scope matches (`field[any]`, `field[all]`, `field[all_or_empty]`, `field[none]`) in a private `jsonb` module, with its tests beside it and new unit tests for negative and leading indexes and for malformed bracket paths. Generated SQL is byte-identical for the SigmaHQ ruleset and for array rules, with and without a JSONB column.

### PostgreSQL correlation conversion lives in one module (#567)

The PostgreSQL backend builds correlation queries in its `correlation` module, which now also holds the window-mode resolution and the per-type query selection that used to sit in the `Backend` impl. The aggregate and temporal query builders are private to that module. Generated SQL is byte-identical for every output format, window mode, and `correlation_method`.

### Parse warnings are reported apart from parse errors (#566)

The parser keeps a rule whose `status` or `level` is outside the allowed set, or whose `related` entries or `sigma-version` are malformed, and ignores the invalid value. It reported those problems in the same list as documents it dropped, so `rule validate` exited `2` and the MCP `validate_rules` and `parse_rule` tools returned `ok: false` for a rule that parsed and compiled. These are now parse warnings, reported next to parse errors but not failing validation by default.

- `rule validate` prints a `Parse warnings:` count, lists them under their own heading with `--verbose`, adds `parse_warnings` and `summary.parse_warnings` to the JSON envelope, and emits `parse_warning` rows in NDJSON and table output. The new `--fail-level warning` flag also exits `2` on parse warnings; the default, `error`, matches `rule lint --fail-level`.
- MCP `validate_rules` takes an optional `fail_level` input (`error` or `warning`) and returns `parse_warnings` next to `parse_errors`, which now holds only errors. `parse_rule` also returns `parse_warnings` and sets `ok` from errors only. `test_exemplars` and `tune_rules` reject a rule collection only on errors.
- `engine eval`, `engine daemon`, and the other commands that load rules report the count of parse warnings separately from parse errors.

In `rsigma-parser`, `SigmaCollection::diagnostics` replaces `SigmaCollection::errors`. Each `CollectionDiagnostic` carries a `kind` (`DiagnosticKind`), a `severity` (`DiagnosticSeverity`), the message, the zero-based index of the YAML document, the file path when the collection was read from disk, and the line and column for YAML syntax and condition errors. Its `Display` prints the same text as the old string. `SigmaCollection` gains `warning_count()`, `errors()`, and `warnings()`, and `SigmaParserError::kind()` returns the variant as a `SigmaParserErrorKind`.

Breaking changes:

- `SigmaCollection::errors` is now `SigmaCollection::diagnostics: Vec<CollectionDiagnostic>`. Call `.to_string()` or read `.message` where code used the string, or match on `kind` and `severity`. `into_result()` returns `Vec<CollectionDiagnostic>` on `Err`.
- `has_errors()`, `error_count()`, and `into_result()` no longer count warnings. Check `diagnostics.is_empty()` to keep treating a warning as a failure.
- `rule validate` exits `0`, and MCP `validate_rules` and `parse_rule` return `ok: true`, for rules that only have parse warnings. Pass `--fail-level warning` or `fail_level: warning` to keep failing on them in CI. `rule lint` still reports an invalid `status` or `level` as an `invalid_status` or `invalid_level` error.
- Consumers of `rule validate` JSON and MCP `parse_errors` read warnings from `parse_warnings`, and consumers of NDJSON or table rows see them with the `parse_warning` status.

### Lint and the parser agree on modifiers and conditions (#565)

`incompatible_modifiers` and `condition_references_unknown` now run the parser's own validators instead of separate copies, so `rule lint`, the LSP, and the MCP `lint_rules` tool flag exactly the modifier chains and condition references that `rule validate` rejects. Lint used to accept chains the parser rejects, such as `wide|utf16be`, `base64|base64offset`, `base64|re`, `i|re`, and `exists|cased`, and it missed a selector such as `1 of filter_*` that matches no detection. It also split a condition that does not parse into words and reported each word as an unknown identifier. Such a condition is now reported once by the new `invalid_condition` lint, an error that carries the parser's message and location. Each unresolved identifier or selector gets its own `condition_references_unknown` finding with the parser's wording. On the SigmaHQ corpus, the only change is in four files under `unsupported/`, whose 39 word-by-word findings become one `invalid_condition` each.

Breaking changes: `incompatible_modifiers` is an error instead of a warning, because every chain it flags fails to parse. A ruleset that passed `rule lint` at the default `--fail-level error` while carrying such a chain now fails. Fix the chain, or set `incompatible_modifiers: warning` under `severity_overrides` in `.rsigma-lint.yml` while migrating. `condition_references_unknown` messages now read `condition references unknown detection identifier 'x'` and `selector '1 of x*' matches no detection identifier`, so a CI filter that matches the old `no such detection identifier exists` text needs updating. The lint catalogue, including the MCP `rsigma://lint/catalogue` resource, has 92 entries.

### pySigma 2.0.1 as the `test` backend reference (#564)

The engine test that compares the `test` backend with pySigma's `TextQueryTestBackend` now runs against pySigma 2.0.1 instead of 1.5.1. All 69 shared cases convert the same way under both releases, so no case or known difference changes. pySigma 2.0 adds `google-re2` and `jq` to the pinned, hash-checked requirements of the test image.

### Docs site `sharp` security update (#563)

The docs site plugin that renders the favicon and touch icons now requires `sharp` 0.35.5, which bundles `libvips` 1.3.4 with the patched `librsvg` for CVE-2026-96889 ([GHSA-wq5f-xc86-pv6w](https://github.com/advisories/GHSA-wq5f-xc86-pv6w)). The change only affects building the docs. No published crate, binary, or image depends on `sharp`.

### `0 of` selectors are rejected (#562)

A condition such as `0 of selection_*` parsed, compiled, and matched every event, because at least zero of anything is always true. The parser now rejects it with a located condition error that suggests `not 1 of`, which is what such a condition almost always means. No rule in the SigmaHQ corpus uses it. A condition error raised inside a selector or a parenthesized group also no longer repeats `Condition parse error at L:C:` once per nesting level, and `rule condition` no longer prints that prefix twice.

Breaking changes for library users: `Quantifier::Count` holds a `NonZeroU64` instead of a `u64`, so a zero count cannot be built or deserialized. The serialized form of a valid count is unchanged, so `HIR_SCHEMA_VERSION` stays at 3.

### Pipeline errors get their own variant (#561)

Processing pipeline failures were reported as `invalid modifier combination: ...`, so a YAML syntax error in a pipeline file, an unknown transformation type, or a deliberate `rule_failure` read like a problem with a rule's field modifiers. They now return the new `EvalError::Pipeline` variant and print as `pipeline error: ...`, and `rule migrate-sources` reports pipeline YAML errors the same way. The rejection message for an inline pipeline `sources:` block, and the remaining docs pages that mention it, now date the removal to 0.19.0 instead of v1.0.

Breaking changes for library users: `EvalError` has a new `Pipeline(String)` variant, and errors from pipeline parsing and application move to it from `InvalidModifiers`. `EvalError` is now `#[non_exhaustive]`, so an exhaustive `match` on it needs a wildcard arm, and later variants are not breaking changes.

### `--no-default-features` builds compile again (#560)

`cargo build -p rsigma --no-default-features`, the minimal build the CLI README documents, had failed to compile since 0.22.0 because the disposition-spool reader behind `rule tune --from-dispositions` needs `rsigma-runtime`, which only the `daemon` feature pulls in. The reader is now gated on `daemon`, and in a build without it `--from-dispositions` exits `3` with a rebuild hint. The `check` CI job compiles the CLI and its tests without default features so the build stays green.

### Docs checked against the code (#559)

The CLI README lists all four native backends, and its `backend targets` and `backend formats` samples, like the LynxDB and Fibratus samples on the docs site, match the binary output. The daemon's `--stix-store-allow-custom` flag and its `daemon.stix_store_allow_custom` key, added in 0.23.0, are documented. `rule parse` and `rule stdin` report YAML syntax errors as warnings and exit `0`, and the exit-code pages now say so. The `rule parse` jq example selects through `rules[0]`, and the CLI README no longer claims JSON is always pretty-printed. The condition reference documents `any of` and counted selectors such as `2 of selection_*`, which the evaluator reads as "at least two" and conversion rejects. Inline pipeline `sources:` blocks are dated to their removal in 0.19.0 instead of a v1.0 release. Two scripts under `scripts/docs-audit/` now run on every pull request: one compares the docs catalogues with the source tree, and one checks the CLI pages, config schema, MCP tool list, backend samples, and YAML examples against an all-features binary.

### Documentation corrections (#558)

The docs site publishes the config JSON Schema at `/rsigma.schema.json`, the URL the config template and deployment units already reference. The fuzzing guide lists all 27 harnesses, including the 21 the weekly workflow runs. `RAYON_NUM_THREADS` is documented with the other environment variables. The Prometheus catalogue size is 95 metric names, 90 of them registered without a feature gate. Prose that used an em dash, including older changelog entries and crate descriptions, now uses a comma, a colon, or a separate sentence. Characters that belong to the windash set are unchanged.

### Dependency follow-up (#556)

Rolls up the compatible Dependabot PRs that opened after #550, with `Cargo.lock` regenerated against current `main`. Rust: `rmcp` 3.3.0 to 3.5.0 (#555), which renames the deprecated `ServerInfo` alias to `ServerConfig` in the MCP server handler, and `tokio-rustls` 0.26.5 to 0.26.6 (#554). CI: `taiki-e/install-action` v2.87.21 to v2.87.22, repinned by commit SHA (#553). VS Code: `@types/vscode` 1.138.0 to 1.140.0 (#552). Held back: `yamlpath` 1.30.1 (#495) and `yamlpatch` 1.30.1 (#494) require rustc 1.97 through `tree-sitter-iter`, above the 1.96.0 MSRV; `tikv-jemallocator` 0.7.0 (#425) remains excluded after the measured musl daemon throughput regression.

[v0.24.0...v0.25.0](https://github.com/timescale/rsigma/compare/v0.24.0...v0.25.0)

## [0.24.0] - 2026-10-05

**TL;DR**
RSigma v0.24.0 is the "conformance, reliability, and stability" release: Sigma rules now fail early when their semantics are invalid; modifiers, keywords, selectors, filters, correlations, and processing pipelines align more closely with Sigma and pySigma; and native backend queries are verified against real PostgreSQL, LynxDB, and Fibratus engines.
* Conformance: parse-time semantic validation rejects unusable logsources, invalid modifier/value combinations, malformed regexes and CIDRs, empty detections, and unresolved condition selectors before compilation (#543).
* Sigma semantics: value modifiers, keywords, selectors, filters, temporal and chained correlations, and processing pipelines now follow the Sigma specification and pySigma more closely (#524, #531, #532, #534, #537, #539, #540, #541).
* Conversion and reliability: native backends preserve condition precedence, encoding variants, regex flags, typed values, negation, filters, and ordered temporal correlations, with regression tests in PostgreSQL, LynxDB, Fibratus, and pySigma (#528, #530, #542).
* Breaking: parser errors move earlier, `HIR_SCHEMA_VERSION` is 3, processing-pipeline and correlation APIs change, and the PostgreSQL `case_sensitive_re` option is removed. See the migration notes in the entries below.
* Platform and docs: Rust 1.96.0 is pinned across development and release builds; deployment, tutorial, troubleshooting, version-tag, architecture, and visual documentation are refreshed; CI, release publishing, dependency, performance, and container scanning workflows are hardened (#516 through #521, #533, #538, #544, #545, #550).

### Rust toolchain pinned to 1.96.0 (#545)

The workspace MSRV rises from Rust 1.95.0 to 1.96.0. Local development, CI, release binaries, crates.io publishing, performance runs, backend engine tests, and the Docker builder now use the exact compiler pinned in `rust-toolchain.toml` instead of floating `stable`; fuzzing remains on its separately pinned nightly. A shared workflow action installs only each job's required components and targets, and CI rejects version drift across Cargo metadata, the toolchain file, Docker, the README badge, and the contributing guide.

### Dependency batch (Oct 2026) (#544, #550)

Rolls up the compatible open Dependabot PRs into a single merge, with `Cargo.lock` regenerated against current `main`. Rust: the patch group (#526) updates `pest`/`pest_derive` 2.9.1 to 2.9.2, `thiserror` 2.0.20 to 2.0.21, `rand` 0.10.2 to 0.10.3, `evtx` 0.12.2 to 0.12.3, `clap` 4.6.6 to 4.6.7, `hyper-util` 0.1.20 to 0.1.21, and `encoding_rs` 0.8.41 to 0.8.42; `tokio-postgres-rustls` moves from 0.13.0 to 0.14.0 (#527). CI (all repinned by commit SHA, #525): `taiki-e/install-action` v2.87.19 to v2.87.20 and `github/codeql-action/upload-sarif` v4.38.1 to v4.38.2. The VS Code extension updates `vscode-languageclient` 10.1.1 to 10.1.2 (#529). A follow-up updates `async-nats` 0.49.1 to 0.50.0 (#549), `opentelemetry-proto` 0.32.0 to 0.33.0 (#548), `taiki-e/install-action` v2.87.20 to v2.87.21 (#547), and the VS Code extension's `@types/node` 26.6.2 to 26.6.3 (#546). Held back: `yamlpath` 1.30.1 (#495) and `yamlpatch` 1.30.1 (#494) require rustc 1.97 through `tree-sitter-iter`, above the 1.96.0 MSRV; `tikv-jemallocator` 0.7.0 (#425) remains excluded after the measured musl daemon throughput regression.

### The parser validates rule semantics before compilation (#543)

The parser now validates each rule's meaning as well as its structure, moving pySigma-aligned checks earlier and requiring a usable logsource, so `rule parse`, `rule validate`, `engine eval`, the daemon, conversion, the LSP, and the MCP tools report a broken rule as a parse error that names the field instead of a compile error, or instead of accepting it. The new `rsigma_parser::validate` module holds the checks. A rule now fails to parse when:

- its `logsource` is missing, or sets none of `category`, `product`, and `service`, or one of those keys or `definition` is not a string. Filter rules need a `logsource` as well, as the Sigma filter specification requires.
- a field combines conflicting modifiers, such as two operators (`|gt|lt`), two UTF-16 encodings, `base64` with `base64offset`, or a string modifier before `fieldref`.
- a value has the wrong type for its modifiers: a number or boolean under `contains`, `startswith`, `endswith`, `re`, `cidr`, an encoding, `fieldref`, `expand`, or `cased`, or anything but a YAML number under `gt`, `gte`, `lt`, `lte`, or a timestamp part such as `minute`.
- a `re` value is not a valid regular expression, a `cidr` value is not `address/prefix` or has host bits set, a `fieldref`, `base64`, or `base64offset` value contains a wildcard, or a UTF-16 encoding without `base64` or `base64offset` has a non-ASCII value.
- `exists` is applied to a keyword or takes anything but a single YAML boolean, `true` or `false`. Previously any other value, such as `'yes'` or `maybe`, was treated as `true`.
- `|all` has no values, an empty value list is not bound to a field, a field value is a nested list or mapping, or a detection list contains a list.
- a named detection or condition list is empty, a keyword list contains `null`, or the condition references a detection identifier that does not exist or a `1 of x*` selector that matches none.

A regular expression with lookaround or backreferences, which pySigma accepts, still parses, and the evaluator rejects it when the rule compiles, because its regex engine does not support those constructs. Lowering repeats the detection-item checks as a backstop for items code or a pipeline rewrites after parsing, while invalid regex syntax still reaches the evaluator's regex compiler and its specific `EvalError::InvalidRegex` error. `rule reverse` exits with code `3` unless `--logsource-product`, `--logsource-category`, or `--logsource-service` is set, since the rule it would write no longer parses.

The new `deprecated_detection_timeframe` lint warns about a Sigma v1.x `timeframe:` key inside `detection:`, which has no effect. `rule validate` now accepts a single rule file as well as a directory.

Migration notes:

- Add a `logsource` with at least one of `category`, `product`, or `service` to every detection and filter rule. A filter applies only to rules whose `logsource` includes every key the filter sets, so give a filter only the keys its rules share, such as `product: windows`.
- Fix or remove values that the new checks reject. Run `rsigma rule validate` on the rules directory to list them; every message names the field and the problem.
- Pass a `--logsource-*` flag to `rule reverse`.

Breaking changes for library users: `parse_sigma_yaml`, `parse_sigma_file`, and `parse_sigma_directory` report the rules above as parse errors, so code that built rules without a `logsource` or with invalid values must fix them. `SigmaParserError` has a new `InvalidModifiers` variant. Lowering a detection item that applies `exists` to a keyword or to a non-boolean value fails with `IrError::IncompatibleValue`, and `rsigma_convert`'s reverse conversion fails with `ConvertError::RuleConversion` when no logsource is configured.

### Converted queries match what the engine evaluates (#542)

Every native backend now converts the encoding modifiers (`windash`, `wide`, `utf16le`, `utf16be`, `utf16`, `base64`, `base64offset`) into an OR of one plain match per encoded variant, as pySigma does, instead of failing with `UnsupportedModifier`. The OR stays grouped under an enclosing AND, and eval and conversion share the expansion through the new `rsigma_ir::encoding` module, so both agree on the variants a rule matches. A UTF-16 encoding without a following `base64` or `base64offset` produces NUL characters, which the PostgreSQL and Fibratus backends reject with `UnsupportedValue`. An `expand` value with placeholders no pipeline resolved now names the placeholders in its conversion error.

A `cidr` value with host bits set (`10.1.2.3/8`), or one that is not `address/prefix`, is now rejected when the rule is lowered, so evaluation and every backend refuse it as pySigma does instead of converting it. Library users of `rsigma-eval` see `EvalError::IncompatibleValue` for such values instead of `EvalError::InvalidCidr`. The `test` backend rejects `|fieldref|cased` with `UnsupportedModifier` instead of dropping `cased`.

Regex flags now reach every backend. A plain `re` converts to PostgreSQL's case-sensitive `~` instead of `~*`, as the Sigma specification requires, and `|i` selects `~*`. `|m` adds PostgreSQL's `(?w)` embedded option, joining a leading `(?i)` group because PostgreSQL reads only one, so `^` and `$` match at line breaks. The `test`, LynxDB, and Fibratus backends prepend the `i`, `m`, and `s` flags as an inline group such as `(?i)`, which they previously dropped, and the parser rejects `re|cased` as pySigma does. The new `RegexFlags::inline_prefix` renders the group for custom backends.

PostgreSQL plain equality is now case-insensitive, as Sigma requires: `User: admin` renders as `"User" ILIKE 'admin'` with `%`, `_`, and `\` escaped, and only `|cased` keeps `=`. Previously `=` missed `ADMIN`. A value without letters, such as `EventID: '4624'`, still renders as `=`, which matches the same rows and works on a non-text column; a value with letters needs a text column.

PostgreSQL renders negation as `(expr) IS NOT TRUE` instead of `NOT expr`. A comparison on a missing field is NULL, and `NOT NULL` dropped the row, so `selection and not filter` and `|neq` missed events that lack the filtered field. The `[all]` and `[all_or_empty]` array blocks use the same form, so an element without the tested field now fails the block instead of passing it.

PostgreSQL JSONB mode compares typed values correctly. A number or a `lt`/`lte`/`gt`/`gte` comparison casts the `->>` text to `numeric` when it reads as a number, instead of comparing text with an integer, which PostgreSQL rejected with "operator does not exist: text = integer". The digit counts are bounded, so an event with an oversized value such as `9e999999` compares as NULL instead of failing the query with a numeric overflow. A boolean compares the text with `ILIKE 'true'` instead of failing on `text = boolean`. Elements of a scalar array such as `ports[any]: 4444` get the same treatment. `exists` tests key presence through `->`, so a field whose value is JSON `null` now exists.

PostgreSQL `temporal_ordered` correlations now enforce the order of `rules`, which they previously ignored, rendering the same query as `temporal`. One CTE per referenced rule takes the earliest hit of that rule at or after the previous rule's hit, per group, and the query keeps a group only when the chain completes, in the sliding, tumbling, and session window modes and within each hourly bucket of the `timescaledb` format. Single-table `temporal` and `temporal_ordered` queries also select `*` instead of `*, rule_name`, which duplicated the column and made PostgreSQL reject the query as ambiguous, and multi-table queries escape quotes in rule names, which they inserted into the SQL verbatim.

LynxDB keeps a native `search` only when every value in a rule condition is one LynxDB's search matches exactly, and otherwise renders the whole condition as `FROM <index> | where ...`. Regexes and CIDR were appended as global `| where` stages, which applied them to the whole query even when they sat under an `OR` or `NOT`, and the `=~` operator matched nothing once events were flushed to segments; they now render as `match()` and `cidrmatch()` in place. `cased` keeps `contains`, `startswith`, and `endswith` instead of turning into whole-value equality, `?` matches one character instead of any run, a literal `*` no longer acts as a wildcard, and values with `/`, quotes, `>`, or a `*` between literals match the literal text. In `search`, a value with outer wildcards keeps its literal quoted, so a space or backslash in it no longer splits or doubles it, and in `where` a keyword wildcard stays within one JSON string of the raw event. Numeric comparisons parse numeric strings and skip other values, `null` no longer misses a field present with a null value, and an empty string matches through the event's raw JSON, because LynxDB columns store it as null. The `minimal` format renders a `where` query as `* | where ...`, even when a value contains `| search`.

Fibratus `exists: true` renders as `field != ''` instead of `field != false`, which never matched a string field, and `exists: false` as `field = ''` instead of `field = false`. Fibratus reads a field the event lacks as its type's zero value, so an empty-string comparison is the only absence test it has, and it also treats a present empty string as absent. The Fibratus engine tests now fill absent fields the same way. A `contains`, `startswith`, or `endswith` value with a wildcard becomes a glob with the operator's own leading or trailing `*`, since the substring operators read `*` as a literal character. A literal `*` or `?` stays verbatim instead of being backslash-escaped, which the Fibratus parser rejected as a bad escape, and a glob that also has one renders as an anchored `regex()`. A line break in a value is written as `\n`, since the parser rejects a raw one.

The `test` backend now renders what pySigma's `TextQueryTestBackend` renders. Backslashes in values are no longer doubled, a literal `*` or `?` keeps its escape, and every string value is quoted. The expression follows the value's wildcard shape, so `endswith: 'sys*.exe'` renders as `match "*sys*.exe"` and a value of `*whoami*` as `contains "whoami"`. A value list, the items of one selection, or same-field selections joined by a condition render as `Field in (...)` for OR and `Field contains-all (...)` for AND, while encoding variants stay an OR. CIDR matches render as `cidrmatch('Field', "cidr")`, and backslashes in regexes are escaped. `cased` values stay out of in-lists, which pySigma renders case-insensitively. The new `rsigma_ir::encoding::expand_encoded_matcher` expands the encodings of a single matcher.

Conversion now applies Sigma filters, as pySigma does when a collection loads: `convert_collection`, and so `backend convert`, `hunt`, and the MCP `convert_rules` tool, merges each filter into the detection rules it references before pipelines run, so field mappings reach the filter's fields. The new `rsigma_eval::apply_filters` performs the merge and targets rules the same way `Engine::apply_filter` does. A correlation rule converted with a backend that has no correlation support (`lynxdb` and `test`) is now an `UnsupportedCorrelation` error instead of being dropped silently; pass `--skip-unsupported` to convert the rest.

Breaking changes for library users: the `PostgresBackend::case_sensitive_re` field is removed, and an invalid `cidr` value fails with `EvalError::IncompatibleValue` instead of `EvalError::InvalidCidr`.

Migration notes:

- Add `|i` to a `re` value that should keep matching case-insensitively in PostgreSQL. The `case_sensitive_re` PostgreSQL option is removed because plain `re` is now case-sensitive, and `-O case_sensitive_re=...` is ignored like any unknown option.
- LynxDB queries for rules with regexes, CIDR, `null`, `cased`, numeric comparisons, or values `search` cannot match exactly now start with `FROM <index> | where` instead of `FROM <index> | search`, and scan every event in the index. Saved queries that parse the `search` expression need to accept both forms.

### Chained correlations follow Sigma output semantics, and corpus replay counts referenced rules (#541)

In a chain where a detection feeds a correlation that feeds another correlation, `engine eval`, the daemon, the MCP `evaluate_events` tool, and `backend convert` now output only the top correlation, as pySigma does, unless a referencing correlation has top-level `generate: true`. A PostgreSQL aggregate correlation (`event_count`, `value_count`, and the `value_*` types) that references another correlation, or a detection rule that failed to convert, now fails to convert instead of counting every row in the table. The referenced correlation still updates its parent's state, and `--emit-detections` and `emit_detections` now emit referenced correlations as well as referenced detections. Library users of `CorrelationEngine` see the same change, and `emit_detections: true` restores the previous output. `rule backtest` and `rule hygiene` count fires of rules that a correlation references again, so those rules are no longer reported silent. The deprecated `daemon.correlation.no_detections` config key takes effect again and prints a deprecation warning. `CorrelationEngine::process_batch` keeps the rule identity of events without a timestamp, so name-only rules that share a title still feed their correlations. `rule validate` reports a correlation reference that resolves to more than one rule, through a duplicate `id` or `name` or a `name` that equals another rule's `id`.

### Filter selectors skip hidden items and generated filters target rule names (#540)

A selector with a `*` between two literal parts no longer matches a name where the parts overlap, so `sel*lection` no longer selects `selection` in a detection condition, and `not 1 of *_main` in a filter no longer selects a filter item named `main`. In a filter condition, `them` and patterns that do not start with `_` now skip the filter's `_`-prefixed detection items, as they already did in detection conditions. `rule tune` and the MCP `tune_rules` tool now target a rule by `name` when it has no `id`, instead of writing the title reference that `rule lint` reports as deprecated. `rule lint` resolves filter references against detection rules only, matching the engine, so a correlation `name` no longer hides a filter's title reference.

### Processing pipelines follow the pySigma condition and transformation dialect (#539)

Processing pipelines now apply pySigma condition linking consistently at rule, detection-item, and field-name scope. The canonical `*_cond_op`, `*_cond_not`, and `*_cond_expr` keys are supported, `rule_cond_expression` remains an alias, condition collections accept lists or identifier-keyed mappings, and list identifiers are one-based. Unknown transformation-item keys, invalid operators, and unresolved expression references now fail pipeline parsing instead of being ignored.

`set_state` reads typed values from `val` while retaining `value` as an alias, and `processing_state` supports `eq`, `ne`, `gte`, `gt`, `lte`, and `lt`, with `eq` and `ne` comparing numbers by value. Field-name transformations honor detection-item conditions and also rewrite `fieldref` targets and the rule's `fields` list. Placeholder transformations now operate only on `|expand` values, support mutually exclusive `include`/`exclude` filters, expand the Cartesian product of multiple variables, and report unresolved `value_placeholders` variables unless `allow_unresolved: true` explicitly enables runtime substitution; `wildcard_placeholders` replaces every handled placeholder with `*`. A backslash escapes `%` in placeholder values as it does in the `expand` modifier.

Conditions match the way pySigma evaluates them:

- `match_string` and field-name regexes match from the start of the text. `match_string` sees the value with `contains`, `startswith`, and `endswith` wildcards added and literal wildcards escaped, never matches field references or other non-string values, applies `negate` per value, and accepts `cond: any|all`. `is_null` accepts `cond` too.
- Field-name conditions select a detection item through its field name or any of its field reference targets, for every transformation, including `drop_detection_item` and `detection_item_failure`.
- `include_fields` and `exclude_fields` read pySigma's `mode: plain|re` key, with `match_type` kept as an alias.
- `processing_item_applied` tracks renamed fields at field-name scope and changed items at detection-item scope instead of reporting whether the transformation ran anywhere in the rule.
- `nest` applies each inner item under its own conditions only, and correlation rules honor field-name conditions, `nest`, and `field_name_transform`.

Transformation parameters from pySigma are implemented or rejected instead of being ignored. `add_condition` accepts `name` and `template`, `replace_string` accepts `interpret_special`, and `set_value` accepts `force_type`. `hashes_fields` now replaces each `Hashes` or `Hash` item (configurable with `field_to_parse`) with an OR over per-algorithm fields, accepts `ALGO|hash` and bare hashes whose algorithm comes from their length, requires `valid_hash_algos`, and fails when no valid algorithm is found. `regex` validates `method` and rejects `plain`, `field_name_transform` rejects `apply_keyword: true`, and `query_expression_placeholders` rejects `mapping`, `include`, and `exclude`.

Migration notes:

- Add `|expand` to values whose placeholders a pipeline should expand; plain values and keywords are no longer expanded.
- Set `allow_unresolved: true` on `value_placeholders` to keep runtime substitution for variables the pipeline does not define.
- `hashes_fields` no longer prefixes field names with `File` by default and no longer splits comma-separated values. Set `field_prefix: File` to keep the previous field names.
- Add `cond: all` where a `match_string` or `is_null` condition must hold for every value.

Breaking changes for library users:

- `TransformationItem` stores each condition scope in `ConditionSet<T>` instead of separate vectors and flags. Access parsed conditions through `.conditions` and use one-based string identifiers for positional conditions. The legacy `NamedRuleCondition` type and `all_rule_conditions_match` helper remain available for callers that only need AND linking.
- Each `ProcessingState` condition carries a typed `val` and a `StateOperator`; set `StateOperator::Eq` for the previous equality behavior. `Transformation::SetState.value` is a `serde_json::Value`; wrap strings with `serde_json::Value::String`.
- `DetectionItemCondition::MatchString` and `IsNull` carry a `cond: ValueMatch`; `ValueMatch::Any` keeps the previous linking.
- `Transformation::AddCondition` gains `name` and `template`, `ReplaceString` gains `interpret_special`, `HashesFields` gains `field_to_parse`, and the placeholder variants carry their new options. Use `None`, `false`, and `vec!["Hashes".into(), "Hash".into()]` for the previous behavior.
- `PipelineState` replaces the public `detection_item_applied` set, `reset_detection_item()`, and `was_applied_to_detection_item()` with `detection_item_was_processed_by()`, and adds `field_name_applied`, `track_field_rename()`, and `field_was_processed_by()`.
- `eval_condition_expr` returns `false` for an expression that does not parse, such as an empty string.
- `Transformation::apply` with an empty field-name condition list and `field_name_cond_not: true` no longer renames fields, because the negated empty set is false.

### Grype scans keep GitHub code scanning current (#538)

The Docker workflow now scans both architectures of the published image weekly and uploads the results against the default branch. Scheduled scans reuse the existing Grype configuration without rebuilding or republishing the image.

### Filter selectors and rule references follow Sigma semantics (#537)

Filter condition selectors now remain scoped to the filter's own detection items after those items are namespaced and injected into a target rule. Patterns such as `not 1 of selection_*` and `all of them` no longer resolve against similarly named detection items from the target rule. `filter.rules` now resolves rule `name` values as well as `id`. Exact title matching remains available for compatibility and emits the new `filter_reference_by_title` lint warning so rulesets can migrate to stable identities. A title reference previously reported `unknown_rule_reference`, so lint suppressions or tooling keyed on that code should move to `filter_reference_by_title`.

### Correlation rules follow Sigma identity, validation, grouping, and output semantics (#534)

Correlation evaluation, conversion, validation, and linting now agree on Sigma correlation semantics:

- Correlations can reference detection rules and earlier correlations by `name` even when they have no `id`, including through schema routing and chained correlations.
- Events missing any `group-by` field, or carrying a non-scalar group value, do not enter correlation state.
- Zero-length timeframes, unknown condition keys, and value aggregations without a condition field are rejected during parsing.
- `rule validate` reports correlation references that resolve to no rule `id` or `name`.
- Referenced detection matches are no longer standalone output by default. Top-level `generate: true` on a correlation emits its referenced detections, while `engine eval` and `engine daemon` accept `--emit-detections` to emit every detection match. The deprecated `--no-detections` flag remains accepted. Daemon configuration uses `correlation.emit_detections`, with the inverse `no_detections` key retained for compatibility. The MCP `evaluate_events` tool exposes the same opt-in behavior.
- Correlation-capable conversion omits referenced standalone rules unless at least one referencing correlation has `generate: true`.
- `rule lint` emits the informational `correlation_only_references` hint when a correlation omits `generate: true`.

Breaking changes for library users: `CompiledRule` has a new public `name` field, so struct literals must set it, and `LintRule` has a new `CorrelationOnlyReferences` variant, so exhaustive matches need an arm for it. `GroupKey::extract` and `GroupKey::from_pairs` return `Option<Self>`, which is `None` when a group-by value is missing or not a scalar. `CorrelationConfig::default().emit_detections` is now `false` instead of `true`; set `emit_detections: true` to keep the previous output.

### Performance regression checks run only for relevant changes (#533)

The 20-minute coarse performance regression gate no longer runs for every change under `crates/`. Pull requests trigger it only when they change the evaluator hot path, dependencies, the Rust toolchain, or the performance harness. Changes limited to conversion backends, MCP, LSP, STIX, docs, integration tests, benchmarks, or unrelated CLI/daemon code no longer wait for the gate. Weekly and manually dispatched measurements still run the full performance matrix.

### Keywords and condition selectors follow the Sigma specification (#532)

`engine eval`, the daemon, and `backend convert` now interpret keyword detections and condition selectors the way the Sigma specification and pySigma define them. The new [Keywords and Conditions](https://rsigma.io/reference/conditions/) reference describes the semantics.

- A field-less `|all` list, such as `'|all': ['bash -c', '/dev/tcp/']`, never matched, because one event value had to equal every term, and conversion failed for a missing field name. Each value must now occur somewhere in the event, a field-less value without a string operator matches as a substring, and `|neq` holds when no event value matches. Conversion renders one full-text term per value. A field-less value inside an array body still matches the member itself.
- A numeric keyword such as `4624` never matched. Keyword numbers now match their decimal text, and the keyword search covers numeric event values.
- A selector pattern such as `1 of *` or `all of sel*` also matched detections whose names start with an underscore. Only patterns that start with an underscore select them now, as `them` already did.
- A selector that matches no detection, such as `all of zzz*`, was true in eval while conversion rejected the rule. It is now a compile error everywhere (`IrError::NoSelectorMatches`, which now carries the selector text).
- The PostgreSQL backend rendered keyword searches over flat columns as `ROW(*)::text`, which PostgreSQL rejects, so keyword rules failed to run without `-O json_field`. The row is now referenced by the unqualified table name.

### Value modifiers follow the Sigma specification (#531)

`engine eval`, the daemon, and filters now interpret value modifiers the way the Sigma specification and pySigma define them. Rules and filters share one interpretation, since filters are compiled through the IR like rules. The new [Value Modifiers](https://rsigma.io/reference/modifiers/) reference describes the semantics.

- A wildcard under `startswith` or `endswith` was anchored at the wrong end, so `CommandLine|startswith: 'net*user'` matched `cmd /c net user` and missed `net localuser /add`. Wildcards now also match newlines.
- `base64offset` kept a character that depends on the byte after the value, so `Data|base64offset|contains: Test` missed the encodings of `Testing`. It now trims each variant the way pySigma does.
- `windash` only treated `-` as interchangeable, so rules written with `/` never matched the `-` form. Every `-`, `/`, en dash, em dash, and horizontal bar is now interchangeable with the others, wildcards keep their meaning (`dir*-s`), and `windash` combined with `base64` encodes every variant instead of being ignored.
- `wide`, `utf16`, and `utf16be` without `base64` matched the plain text. They now match the UTF-16 string, and reject non-ASCII values.
- A wildcard under `base64` or `base64offset`, which an encoding cannot represent, is rejected instead of being encoded as a literal star.
- An `expand` value always compiled to whole-value equality, ignoring `contains`, `startswith`, `endswith`, and wildcards from pipeline variables. A value whose placeholders a pipeline resolved now matches like any other value and converts with `backend convert`; placeholders left for match time honor the string operator. A backslash now escapes `%` as the specification defines, so `C:\Users\%user%` must be written `C:\Users\\%user%` to keep the placeholder.
- `exists` treated a field set to `null` as absent. It is now a presence check.
- `neq` never matched an event without the field, so `User|neq: admin` skipped events with no `User`. It now matches missing and null fields, and the PostgreSQL backend no longer adds `IS NOT NULL` to a negated field reference.
- An empty value list (`Field: []`) is now a null check, as in pySigma.
- A modifier repeated in one key, such as `Field|neq|neq`, is now a parse error (`SigmaParserError::DuplicateModifier`).

Breaking changes for library users: `IrMatcher::Encoded` carries a wildcard-aware `pattern` instead of a plain string, `IrMatcher::Expand` and `CompiledMatcher::Expand` carry the string operator in `op`, and `HIR_SCHEMA_VERSION` is 3, so `Engine::load_hir` rejects caches written by earlier versions and they must be regenerated. `parse_expand_template` and the `value_placeholders` and `wildcard_placeholders` transformations follow the new escaping rules.

### Converted conditions are grouped by operator precedence (#530)

`backend convert` now parenthesizes nested conditions from the structure of the rule instead of from the rendered text, the way pySigma does. The PostgreSQL backend left an `OR` under an `AND` bare, so a selection with a value list and another field, such as `Image|endswith: [a, b]` with `CommandLine|contains: x`, rendered as `"Image" ILIKE '%a' OR "Image" ILIKE '%b' AND "CommandLine" ILIKE '%x%'` and matched any event with the first value. The same happened to `1 of selection_*` under `and` and to `add_condition` pipeline transformations on rules with an `or` condition, while `not 1 of filter_*` and `not` over a selection with several fields negated only the first operand. The `test` backend had the same defects. The LynxDB backend, where `OR` binds tighter than `AND`, parenthesized every `AND` and left `not 1 of filter_*` and `not (a or b)` bare, so `NOT` applied to the first operand only. `NOT` is now parenthesized only over compound operands in every backend.

Backends control grouping through a new `Backend::convert_condition_group` hook, which receives the outer and inner operators. The default parenthesizes when the outer operator is `NOT` or binds tighter than the inner one, and `text_convert_condition_group` applies the `TextQueryConfig` precedence. The PostgreSQL engine workflow also converts every SigmaHQ rule whose condition needs grouping and that uses only plain string matches, synthesizes matching and non-matching events from the rule's own values, and requires PostgreSQL to agree with `engine eval` in both JSONB and typed-column mode. The LynxDB engine workflow runs the same check over the rules whose values use only characters LynxDB renders correctly. Engine test cases accept an optional `pipeline` applied before each engine's own pipelines.

### Backend queries are tested in the engines that run them (#528)

The conversion backends now have tests that run the generated queries in the real engines instead of only comparing query text. A shared set of Sigma rules, each with sample events and the indexes of the events it must match, covers condition grouping, negation over missing fields, wildcards and escapes, case sensitivity, regular expression flags, numeric comparison, `null`, `exists`, and CIDR. Each case runs through `engine eval`, the PostgreSQL backend in PostgreSQL 18 (in both JSONB and typed-column mode), the LynxDB backend in a LynxDB v0.2.5 server, and the Fibratus backend in the Fibratus v3.1.1 filter engine (with and without macros, through the `fibratus_windows` pipeline). The `test` backend is compared textually with pySigma 1.5.1's `TextQueryTestBackend`. Confirmed defects record the exact mismatched indexes, engine error, or pair of differing outputs per case and engine. A defect that changes outcome or stops reproducing fails the test, so the fix must update or remove the record. Each engine has its own CI workflow that runs only when that backend, its harness, the shared cases, or shared parser, IR, pipeline, and conversion code changes. Contributors can run them locally as described in CONTRIBUTING.md.

### `fibratus_windows` maps `FileVersion` to a field Fibratus defines (#528)

The `fibratus_windows` pipeline mapped `FileVersion` to `process.pe.file.version` for `process_creation` and `process_termination`, a field that does not exist in Fibratus, so the Fibratus loader rejected any converted rule that used it. It now maps to `ps.pe.file.version`.

### Temporal correlations without a condition require every referenced rule (#524)

A `temporal` correlation that omits `condition` now fires only when every referenced rule matches within the timespan, as the Sigma correlation specification and pySigma define it. The parser used to default the threshold to `gte: 1`, so the first match of any single referenced rule fired the correlation. The default is now `gte: <number of distinct rules>`, which applies to `engine eval`, the daemon, and the PostgreSQL `HAVING` clause that `backend convert` emits. `temporal_ordered` already behaved correctly because its window value is non-zero only once every rule has fired in order. A temporal correlation with neither a condition nor any `rules` is now a parse error instead of a correlation that can never fire.

Temporal thresholds also count each distinct rule once: with `rules: [a, a, b]`, a hit on `a` alone no longer counts as two rules toward `gte: 2`. Fixes #523.

### Redrawn logo and a favicon set (#521)

The RSigma mark is redrawn from geometric curves in place of the traced bitmap: the same "rσ" silhouette and tiger stripes, with an even outline and a single orange gradient replacing 17 flat facets, in a file about an eighth of the size. A companion small mark (heavier outline, no stripes, flat orange) stays legible at 16 px. The `assets/` directory now holds stacked and horizontal logotypes in light and dark variants as SVG, the README header uses the stacked SVGs, and the three logotype PNGs are removed. The docs sidebar shows the horizontal logotype instead of the mark beside CSS text, and the site serves an SVG favicon with a multi-size `favicon.ico` fallback and an Apple touch icon. The diagram headers use the new mark, with an outline that turns light in dark mode.

### CLI command tree lists every subcommand (#520)

The [CLI Reference](https://rsigma.io/cli/) command tree and quick-navigation table now match the binary: they add `rule test`, `hunt run`, and `taxii store`, follow the CLI's group order, and describe `engine incidents export` as exporting one incident's evidence bundle. The feature note adds `taxii store` to `taxii-sync` and notes that `hunt run --emit events` needs `hunt-postgres`.

### Plain-text code blocks render without highlighting (#520)

Docs code blocks fenced as `text` (command trees, sample output, directory layouts) no longer pick up code coloring. The site's highlighter tokenizes every block the same way regardless of language, so an apostrophe such as the one in "daemon's" opened a colored "string" that ran to the next apostrophe; those blocks now render as escaped plain text.

### Redraw the architecture diagrams (#520)

The ecosystem diagram now shows the daemon as it runs today: rules, pipelines, log events, dynamic sources, and TAXII-synced threat intel feeding the detection engine, enrichment (including `stix` lookups), the opt-in risk, alert pipeline, and disposition layers, and the state store, with the HTTP API, operator tooling, sinks (including webhook and OCSF output), and the paths outside the daemon (`engine eval`, `backend convert`, `hunt run`, rule authoring, MCP, LSP). The crate map is now a dependency graph of all nine crates, including `rstix`, drawn from the actual `Cargo.toml` edges. Both diagrams follow the reader's light or dark preference, and on the [Architecture](https://rsigma.io/reference/architecture/) page every label links to the guide, reference, or CLI section it names. The page drops its Mermaid copy along with `assets/architecture.mmd`, and its dependency notes are corrected: `rsigma-convert` depends on `rsigma-eval`, `rsigma-runtime` depends on `rstix`, and the CLI does not depend on `rsigma-lsp`.

### Docs: version tags, deployment guides, a loop tutorial, and troubleshooting (#519)

Every CLI command page, and every guide, reference, and library page for a feature added after v0.12.0, now carries an "Added in vX" tag linking to that release's notes; sections and table rows added since v0.22.0 are tagged too, and unreleased work shows an "Unreleased" tag until the release that ships it. The build fails when a tag names an unknown release or its link does not resolve.

New pages: [Kubernetes](https://rsigma.io/deployment/kubernetes/) and [systemd](https://rsigma.io/deployment/systemd/) deployment guides, [Tutorial: The Detection Loop](https://rsigma.io/getting-started/detection-loop/), which takes one rule through draft, test, deploy, triage, tune, measure, and hunt on sample data, and a symptom-first [Troubleshooting](https://rsigma.io/getting-started/troubleshooting/) page. The cloud collection recipes and the HTTP API reference are split into shorter pages by topic. In the detection loop diagram, each item in a list such as "lint · doc · LSP · MCP for AI agents" now links to its own page or section.

Fixes: the Docker, README, and combined cloud-recipe daemon examples now start (a non-loopback plaintext bind needs `--allow-plaintext` or TLS), the home page counts the workspace crates from `Cargo.toml` and lists every command group, and two cross-page anchors that did not resolve now do.

The site now builds with docmd 0.9.7. Its new AI chat plugin, which is on by default and sends reader questions to a third-party service, is turned off. Page titles in the new focus mode render inline code instead of raw backticks.

### Interactive detection engineering loop diagram in the docs (#518)

On the [Detection Engineering Loop](https://rsigma.io/guide/detection-engineering-loop/) guide, the diagram is now interactive: hovering a stage highlights its card, leader line, and ribbon node while the other stages fade, stage headers and nodes jump to the matching section, and each command or feature links to its CLI reference or guide page. The docs plugin copies `assets/detection-loop.svg` into the site at build time, embeds it with `<object>` (keeping the image as fallback), and rewrites its `https://rsigma.io/` links to the configured base path so they follow the host serving the build. The README keeps rendering the same file as a static image.

### Redraw the detection engineering loop diagram (#517)

The README and docs diagram now draws the loop as an infinity ribbon with a clean over-under crossing, numbered stage nodes that match numbered card headers, and consistent leader lines on both sides. Cards set CLI commands in monospace so they stand apart from feature names, the logo no longer disappears in dark mode, and `assets/detection-loop.png` is regenerated from the SVG.

### Publish rstix before the crates that depend on it (#516)

The crates.io publish workflow now publishes `rstix` first, followed by an index wait. Since `rsigma-runtime` and `rsigma` gained an `rstix` dependency, publishing it last made the `rsigma-runtime` upload fail to resolve the new `rstix` version.

[v0.23.0...v0.24.0](https://github.com/timescale/rsigma/compare/v0.23.0...v0.24.0)

## [0.23.0] - 2026-09-30

**TL;DR**
RSigma v0.23.0 is the "threat intel in the loop" release: rsigma can now pull STIX 2.1 threat intel from TAXII servers or bundle files into a local store and enrich live detections from it, `fieldref` gains string comparisons with pySigma-compatible `|neq`, and two MCP server vulnerabilities are fixed.
* Security: the MCP server now confines every path argument to `--rules-dir` ([GHSA-8x2w-m5v2-phxr](https://github.com/timescale/rsigma/security/advisories/GHSA-8x2w-m5v2-phxr)) and `evaluate_events` refuses `command` and `http` enrichers ([GHSA-4q23-jm32-fhr9](https://github.com/timescale/rsigma/security/advisories/GHSA-4q23-jm32-fhr9)). Upgrade if you run `rsigma mcp serve`.
* Threat intel: `taxii sync` (#508) and `taxii store` (#509) import into a local store with validate-on-ingest (#499), the `stix` enricher and `engine daemon --stix-store` enrich detections from it (#509), and paginated ingest is tested at ATT&CK scale (#507) (thanks to @SecurityEnthusiast).
* Detection correctness: `fieldref` with `contains`, `startswith`, and `endswith`, and `|neq` now negates the whole detection item as pySigma does (#506, thanks to @Karib0u).
* Agents: an installable agent skill for the CLI and MCP loop (#501).
* Breaking: `build_enrichers_full` takes `EnricherResources` (#509), rstix `ingest_collection` returns `IngestReport` (#499), the HIR cache schema is 2 (#506), and MCP `evaluate_events` only accepts `template` enrichers.
* Dependencies: `rustls` 0.23.45 for RUSTSEC-2026-0285 (#498, thanks to @SecurityEnthusiast) and Dependabot batches across Rust, CI, the VS Code extension, and docs (#491, #512).

### rsigma-mcp: enforce `--rules-dir` confinement and refuse process and network enrichers (security)

Fixes [GHSA-8x2w-m5v2-phxr](https://github.com/timescale/rsigma/security/advisories/GHSA-8x2w-m5v2-phxr) and [GHSA-4q23-jm32-fhr9](https://github.com/timescale/rsigma/security/advisories/GHSA-4q23-jm32-fhr9). With `--rules-dir` set, `parse_rule`, `lint_rules`, `fix_rules`, `evaluate_events`, `list_fields`, `validate_rules`, `author_ads`, `resolve_pipeline`, and `convert_rules` accepted absolute and `../` paths outside the directory, so an MCP caller could read any file the server's OS user could read, and `fix_rules` with `write: true` could rewrite files outside it.

- Every path argument (`path`, `events_path`, `enrichers_path`, and file-based `pipelines`) is now canonicalized and refused if it leaves `--rules-dir`. A missing file outside the root fails the same way as an existing one. Directory inputs containing a symlink are refused, matching `tune_rules`.
- `evaluate_events` now builds only `template` enrichers (GHSA-4q23-jm32-fhr9). Inline `command` enrichers ran arbitrary local programs and `http` enrichers reached arbitrary network endpoints as the server process; both are refused, along with `lookup` and `stix`. Configure them on the daemon.
- Delegated `convert_rules` passes only bare identifiers through as sigma-cli pipeline names and runs sigma-cli from the rules root, so a relative pipeline path can no longer resolve against the server's working directory.

### Dependency batch (late Sep 2026) (#512)

Rolls up the open Dependabot PRs into a single merge, with `Cargo.lock` regenerated against current `main`. Rust: `jsonschema` 0.48.5 to 0.56.0 (#497, also moving `fancy-regex` 0.18.0 to 0.19.2 and `fraction` 0.15.4 to 0.17.0) and `dirs` 6.0.0 to 7.0.0 (#496). CI (all repinned by commit SHA, batched via the `actions-updates` group, #504): `taiki-e/install-action` v2.87.4 to v2.87.14, `docker/setup-buildx-action` v4.3.0 to v4.4.1, `docker/build-push-action` v7.3.0 to v7.4.0, `github/codeql-action/upload-sarif` v4.37.9 to v4.38.0, and `zizmorcore/zizmor-action` v0.6.3 to v0.6.4. VS Code extension: `@types/node` 26.5.1 to 26.6.1 and `@types/vscode` 1.137.0 to 1.138.0 (#502), `@vscode/vsce` 3.9.2 to 4.0.0 (#503), and the `brace-expansion` override 5.0.9 to 5.0.12 (#510). Docs: `markdown-it` 14.3.0 to 14.3.2 (#511). Held back: `yamlpath` 1.30.1 (#495) and `yamlpatch` 1.30.1 (#494) still pull `tree-sitter-iter` 1.28+ which requires rustc 1.97, above the 1.95.0 MSRV; `tikv-jemallocator` 0.7.0 (#425, jemalloc 5.3.1) still regresses musl routed daemon throughput about 4-7% versus 0.6.1.

### rsigma: `taxii store` command (#509)

- New **`taxii store`** subcommand (`taxii-sync` feature): import a local STIX 2.1 bundle JSON file (or stdin via `--bundle -`) into a local [`FsStore`](crates/rstix/README.md#rstix-graph-marking-store) with the same **`Validator::producer_strict()`** validate-on-ingest profile as [`taxii sync`](docs/content/cli/taxii/sync.md).
- Supports **`--allow-custom`** for MITRE ATT&CK bundles, default **`--strict`**, and structured import/validation summary output.

### rsigma: STIX store enrichment (`stix-enrich` feature) (#509)

- Fifth enricher primitive **`type: stix`**: query a local [`FsStore`](crates/rstix/README.md#rstix-graph-marking-store) by `stix_id`, `text_search`, or `attack_technique` (first `attack.t*` tag) and inject matching objects under `enrichments.<field>`.
- **`engine daemon --stix-store <DIR>`** (and `daemon.stix_store` in config): same on-disk layout as [`taxii sync`](docs/content/cli/taxii/sync.md). Store index reloads from disk on enricher hot-reload after external `taxii sync` writes.
- **`engine daemon --stix-store-allow-custom`**: load MITRE/custom types from disk (required when the store was populated with `--allow-custom`).
- **`rstix`:** [`FsStore::reload_from_disk`](crates/rstix/README.md#rstix-graph-marking-store) + [`MemoryStore::clear`](crates/rstix/README.md#rstix-graph-marking-store) for live refresh without reopening the store handle.
- Public API: [`EnricherResources`](crates/rsigma-runtime/README.md) + extended [`build_enrichers_full`](crates/rsigma-runtime/README.md) (breaking vs 0.22.0: third argument is now `EnricherResources`, not `Option<SourceCache>`).

### rsigma: `taxii sync` command (#508)

- New **`taxii sync`** subcommand (opt-in **`taxii-sync`** feature) imports a TAXII 2.1 collection into a local [`FsStore`](crates/rstix/README.md#rstix-graph-marking-store) with **`IngestOptions::producer_strict()`** validate-on-ingest.
- Supports bearer, basic, and API-key auth, optional mTLS client certificates, discovery-based API root resolution, and structured import/validation summary output.
- Default **`--strict`**: exit code **1** when validation rejects objects; re-sync is idempotent (`objects_deduplicated`).

### rstix: ATT&CK-scale paginated TAXII ingest tests (#507)

- Synthetic **5 000-object** paginated `ingest_collection` test with `IngestOptions::producer_strict()` runs in CI (`taxii-store` + `validate`).
- Env-gated **`RSTIX_ATTCK_BUNDLE`** corpus test for real MITRE enterprise bundles (`allow_custom` on `TaxiiClient`); pinned release **`enterprise-attack-19.2.json`** for manual workflow and local corpus path.
- Optional **`workflow_dispatch`** job **ATT&CK ingest proof** (`.github/workflows/attck-ingest.yml`); not a PR gate.

### Field references with contains, startswith, and endswith (#506)

`fieldref` may be followed by one of `contains`, `startswith`, or `endswith`. The comparison is case-insensitive unless `|cased` is also set. A wildcard in the referenced field name is rejected, and a string modifier written before `fieldref` is rejected. Thanks to @Karib0u, who reported these three combinations in #505.

PostgreSQL renders the substring forms with `strpos` and `right`, so `%` and `_` in the referenced value stay literal, and `fieldref` equality compares `lower()` of both sides unless `|cased` is set. Fibratus renders equality with `~=` and the substring forms with `icontains`, `istartswith`, and `iendswith`.

`|neq` now negates the whole detection item, as pySigma does. `Field|neq: [a, b]` matches when the field is neither `a` nor `b`; before, it matched when the field differed from either value. `re|neq`, `cidr|neq`, `fieldref|neq`, and `neq` with a timestamp part also compiled without the negation before.

`|neq` now converts. A missing referenced field counts as not equal when the left field is present. PostgreSQL expresses that as `(comparison) IS NOT TRUE AND "field" IS NOT NULL`. LynxDB negates its deferred `where` clauses (`!~`, `NOT cidrmatch`). Other backends negate the comparison directly.

`incompatible_modifiers` accepts `fieldref` followed by one of those string modifiers, and `fieldref` or a string comparison combined with `neq`. It warns when a string modifier precedes `fieldref`, and when `fieldref` is combined with `re`, `cidr`, a numeric comparison, `exists`, a timestamp part, or an encoding modifier. `neq` combines with string comparisons as well as with numbers.

`FieldRef` now carries the string operator. The HIR cache schema is 2, so a cache written by an older build is rejected and recompiled.

### Agent skill for the CLI and MCP loop (#501)

`skills/rsigma/` teaches agents the current command groups (`engine`, `rule`, `backend`, `pipeline`, `mcp`, `config`) and the write-lint-evaluate-convert loop. Install with `npx skills add timescale/rsigma -g -y`. Sigma YAML authoring stays in the sigma-rules skill.

### rstix: validate-on-ingest for TAXII collections (#499)

**Public API (breaking vs 0.22.0):**

- `ingest_collection` / `ingest_collection_with_bundle_id` now return `IngestReport` instead of `ImportReport`.
- `ingest_collection_with_bundle_id` takes a new `IngestOptions` argument.

With the `validate` feature, attach `IngestOptions::producer_strict()` (or a custom `Validator`) to validate each object before store import; invalid objects are rejected by default (`reject_invalid_objects: true`). Per-object validation skips the References phase so forward refs across TAXII pages still resolve after the full ingest.

### Security: rustls advisory + cargo-deny config (#498)

- **`Cargo.lock`:** bump `rustls` 0.23.44 → 0.23.45 ([RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285)).
- **`deny.toml`:** remove stale `RUSTSEC-2021-0153` ignore entry that triggered `advisory-not-detected`; `encoding` via `evtx` remains a workspace unmaintained warning.

### Dependency batch (mid Sep 2026) (#491)

Rolls up the open Dependabot PRs into a single merge, regenerated against current `main` rather than replaying stale lockfile bases. Rust (workspace `Cargo.lock`, with `fuzz/Cargo.lock` and `ci/wasm-smoke/Cargo.lock` synced): the patch group (#487) updates `flate2` 1.1.9 to 1.1.10, `jaq-core` 3.1.0 to 3.1.1, `jaq-json` 2.0.2 to 2.0.3, `jaq-std` 3.0.2 to 3.0.3, `rcgen` 0.14.9 to 0.14.10, `tower-http` 0.7.0 to 0.7.1, `hyper` 1.11.0 to 1.11.1, `hickory-resolver` 0.26.1 to 0.26.3 (#487 requested 0.26.2), and `toml` 1.1.4+spec-1.1.0 to 1.1.6+spec-1.1.0 (#487 requested 1.1.5); standalone updates move `tokio` 1.52.3 to 1.53.1 (#490) and `rmcp` 3.0.1 to 3.3.0 (#489 requested 3.2.0). A follow-up `cargo update` also refreshes `rustls` 0.23.43 to 0.23.44, `uuid` 1.24.1 to 1.26.1, `cel` 0.14.4 to 0.14.5, `pest` 2.8.8 to 2.9.1, `jiff` 0.2.31 to 0.2.37, `tree-sitter` 0.26.10 to 0.26.13, `zerocopy` 0.8.52 to 0.8.57, and `sse-stream` 0.2.4 to 0.2.6. CI (all repinned by commit SHA, batched via the `actions-updates` group, #486): `taiki-e/install-action` v2.87.0 to v2.87.4, `anchore/scan-action` v7.4.1 to v7.4.2, `actions/deploy-pages` v5.0.0 to v5.0.1, and `zizmorcore/zizmor-action` v0.6.2 to v0.6.3. VS Code extension: `@types/node` 26.4.0 to 26.4.1 and `@types/vscode` 1.134.0 to 1.136.0 (#485), then `npm update` brings the lockfile to `@types/node` 26.5.1 and `@types/vscode` 1.137.0. Docs (`docs/docmd-plugin-rsigma`): `sharp` 0.35.3 to 0.35.4 for [GHSA-rgj7-g3m4-5g8c](https://github.com/lovell/sharp/security/advisories/GHSA-rgj7-g3m4-5g8c) (libheif RCE in `< 0.35.4`, Dependabot alert 62). Held back: `yamlpatch` 1.30.0 (#488) still pulls `tree-sitter-iter` 1.28+ which requires rustc 1.97, so `yamlpath` stays at 1.27.0 with `yamlpatch` 1.26.1; `tikv-jemallocator` 0.7.0 (#425, jemalloc 5.3.1) still regresses musl routed daemon throughput about 4-7% versus 0.6.1.

[v0.22.0...v0.23.0](https://github.com/timescale/rsigma/compare/v0.22.0...v0.23.0)

## [0.22.0] - 2026-09-10

**TL;DR**
RSigma v0.22.0 is the "detection loop and operate-cycle" release: authors can embed, draft, hunt, and grow corpora around rules; operators can triage a live daemon from MCP; and rstix completes TAXII 2.1 TXC self-certification.
* Detection loop: embedded rsigma.exemplars and rule test (#469), correlation drafting via rule draft --groups (#477), verdict-driven TP/FP corpora (#476), read-only hunt run against PostgreSQL (#482), and rule coverage --emit atomics-plan (#480).
* Operate cycle: six read MCP tools against a running daemon, plus create_silence/post_disposition behind --allow-operate-writes (#481).
* Explain and correlation correctness: per-member array match traces in engine explain (#483), nested correlation results now emit (#468), and name-referenced temporal correlations fire (#477).
* rstix TAXII 2.1 TXC interop self-certification (39 Mandatory C-1 rows) (#451, thanks to @SecurityEnthusiast).
* Platform: MSRV 1.95.0 (#464), rsigma --features introspection (#463), rsigma-mcp rmcp 3.0 (#467).
* Dependencies: Dependabot batches across Rust and CI (#466, #479).

### Array match detail in `engine explain` and `matched_fields` (#483)

`engine explain` records per-member and per-predicate traces for array object-scope (`field[any]` / `[all]` / `[all_or_empty]` / `[none]`), including nested scopes, extended `condition:` bodies, scalar-as-one-member, vacuous empty/missing, and a 32-member diagnosis cap that keeps the decisive members first (binding members for `any`/`none`, failing members for `all`/`all_or_empty`), with a `matched_count` field counted over the full array so truncation never understates it. `matched_fields` records the binding members with indexed paths (`connections[0].protocol`) instead of the opaque container, capped at 32 members in index order; `[none]` and vacuous `[all_or_empty]` keep the container. A scalar treated as one member uses the un-indexed path so it still resolves through field lookup. CSV/TSV explain output emits one row per leaf with those indexed paths.

### `rsigma hunt run`: read-only hunt execution against PostgreSQL (#482)

`rsigma hunt run -r rule.yml -t postgres --dsn ...` closes the hunt side of the detection loop: detection rules are converted with the shipped PostgreSQL backend, wrapped with `--since`/`--until` time-window predicates, `ORDER BY`, and `--limit` (default 1000 per rule), executed read-only against the archive (`SET default_transaction_read_only = on` plus a server-side statement timeout, TLS via rustls with system roots, `sslmode` honored), and the matching rows stream back as exemplar-shaped NDJSON that `rule draft`, `rule tune`, `rule test`, and `rule backtest` consume directly. In JSONB mode (`-O json_field=data`) the stored document is emitted verbatim with the timestamp column merged in; flat-column rows are reconstructed with SQL types mapped to JSON types and NULL columns dropped. The DSN comes from `--dsn` or `RSIGMA_HUNT_DSN` and its password is never rendered in logs or errors. `--emit sql` prints the wrapped queries without connecting and works in every build; execution ships behind the new `hunt-postgres` feature (included in the prebuilt binaries and Docker image). Detection rules only; correlation rules and non-postgres targets are rejected with a pointer to `backend convert`.

### Operate-cycle MCP tools (#481)

`rsigma mcp serve --daemon-url` registers six read-only tools against a running daemon's control-plane API (`list_incidents`, `get_incident`, `get_incident_bundle`, `list_risk_entities`, `get_rule_quality`, `list_silences`). `--allow-operate-writes` adds `create_silence` and `post_disposition`. The daemon token is flag/env-only (`--daemon-token` / `RSIGMA_MCP_DAEMON_TOKEN`). Unix-socket daemon URLs are unsupported.

### Coverage atomics plan (#480)

`rsigma rule coverage --emit atomics-plan` turns the Atomic Red Team gap list (`atomics_without_rule`) into a runnable test plan: per uncovered technique, the atomic test names, GUIDs, supported platforms, and ready-to-paste `Invoke-AtomicTest` invocations. `--platforms windows,linux,macos` keeps only tests the estate can run. Default `--emit report` is unchanged. rsigma emits the plan and does not execute tests.

### Dependency batch (Sep 2026) (#479)

Rolls up the open Dependabot PRs into a single merge, regenerated against current `main` rather than replaying stale lockfile bases. Rust (workspace `Cargo.lock`, with `fuzz/Cargo.lock` and `ci/wasm-smoke/Cargo.lock` synced): the patch group (#472) updates `log` 0.4.33 to 0.4.34, `jsonpath-rust` 1.0.8 to 1.0.10, `cel` 0.14.3 to 0.14.4, and `rustls-webpki` 0.103.14 to 0.103.15; standalone updates move `daachorse` 3.0.3 to 5.0.0 (#475) and `webpki-roots` 0.26.11 to 1.0.9 (#473). `yamlpath` 1.26.1 to 1.27.0 with `tree-sitter-iter` 1.26.1 to 1.27.0 (#474 requested 1.29.0; 1.28+ pulls `tree-sitter-iter` 1.28+ which requires rustc 1.97). `yamlpatch` stays at 1.26.1 (no 1.27 release; 1.28+ requires `yamlpath` ^1.28). CI (all repinned by commit SHA, batched via the `actions-updates` group, #471): `taiki-e/install-action` v2.86.4 to v2.87.0, `anchore/scan-action` v7.4.0 to v7.4.1, and `github/codeql-action/upload-sarif` v4.37.7 to v4.37.9. Held back: `tikv-jemallocator` 0.7.0 (#425, jemalloc 5.3.1) still regresses musl routed daemon throughput about 4-7% versus 0.6.1.

### Fire name-referenced temporal correlations (#477)

A `temporal` or `temporal_ordered` correlation that referenced a detection rule by `name` never fired when that rule also carried an `id`: the engine tracked the id in the temporal window while the condition compared against the referenced name. The engine now tracks whichever identity the correlation actually references.

### Correlation drafting (#477)

`rsigma rule draft --groups` turns grouped timestamped or offset exemplar sequences into verified multi-document `temporal`/`temporal_ordered` Sigma rules. It infers recurring event slots, an unambiguous grouping entity, conservative ordering, and a rounded evidence-based window; drafts disjoint named detection rules for the slots; embeds a representative positive group under `rsigma.exemplars`; and verifies every positive/negative group in a fresh correlation engine. Strict envelope validation, repeated-slot rejection, target-id filtering, field floors, and terminal cross-slot/negative failures prevent broad or state-contaminated drafts.

### Verdict-driven corpora (#476)

Opt-in, byte-bounded capture of detection results admitted by a `group_by` alert pipeline. Capture runs after inhibition/silencing and before dedup, retains payloads internally at startup, and strips them before sink delivery unless `--include-event` was also set. Accepted dispositions enqueue one versioned bundle per original verdict: TP/BTP directories contain a bare-event backtest corpus, full `expectations.yml`, provenance, and manifest; FP directories feed `rule tune --from-dispositions`. The ring is not persisted to SQLite, not readable through the API, and gated by `capture:write` on HTTP ingest. Correlation results and `entity_graph` grouping are rejected. Closes #345.

### Embedded rule exemplars (#469)

Sigma rules can carry `rsigma.exemplars`: example events that should or should not match the host detection or correlation. `rsigma rule test` replays them through the production engines with fresh state per exemplar, and failed assertions carry a `diagnostic` explaining why in the JSON and NDJSON output. Lint adds `exemplar_shape` and `exemplar_wrong_rule_kind`. A structurally valid `expect: match` exemplar satisfies ADS validation presence when `rsigma.ads.validation` prose is absent; only `rule test` proves the current rule still matches. The MCP server exposes the same runner as `test_exemplars`.

### Emit nested correlation results (#468)

A temporal (or any parent correlation) whose `rules:` list other correlations already updated window state and marked the parent `met`, but `chain_correlations` never appended those firings to the eval result. `engine eval` and the daemon therefore showed the inner `event_count` / `value_count` alerts and omitted the parent. Chained firings are now emitted, with the same suppression and reset action as first-level correlations. Parents that reference a child by `name` rather than `id` are resolved as well. Fixes #458.

### rsigma-mcp: rmcp 3.0 (#467)

Migrates `rsigma-mcp` from `rmcp` 2.2 to 3.0.1 (#448). The SDK models MCP 2026-07-28 (MRTR-aware `read_resource` responses, cache hints on list results). `#[tool]` methods keep their signatures; the manual `ServerHandler` resource methods wrap `ReadResourceResponse` and build list results with `ListResourcesResult::with_all_items`. `serve()` and Streamable HTTP still use the legacy `initialize` handshake, so existing clients keep the 2025-11-25 wire shape.

### Dependency batch (late Aug 2026) (#466)

Rolls up the open Dependabot PRs into a single merge, regenerated against current `main` rather than replaying stale lockfile bases. Rust (workspace `Cargo.lock`, with `fuzz/Cargo.lock` and `ci/wasm-smoke/Cargo.lock` synced): the patch group (#465) updates `globset` 0.4.19 to 0.4.20, `yaml_serde` 0.10.4 to 0.10.7 (also #455 in `/fuzz`), `thiserror` 2.0.19 to 2.0.20, `aho-corasick` 1.1.4 to 1.1.5, `base64` 0.23.0 to 0.23.1, `ipnet` 2.12.0 to 2.12.1, `uuid` 1.24.0 to 1.24.1, `async-trait` 0.1.91 to 0.1.92, `jaq-json` 2.0.1 to 2.0.2, `jaq-std` 3.0.1 to 3.0.2, `jsonpath-rust` 1.0.6 to 1.0.8, `cel` 0.14.0 to 0.14.3, `futures` 0.3.33 to 0.3.34, `time` 0.3.54 to 0.3.55, `rustls` 0.23.42 to 0.23.43, `rcgen` 0.14.8 to 0.14.9, `schemars` 1.2.1 to 1.2.2, `clap` 4.6.4 to 4.6.6, `toml` 1.1.3+spec-1.1.0 to 1.1.4+spec-1.1.0, and `rustls-webpki` 0.103.13 to 0.103.14 (with `aws-lc-rs` 1.17.1 to 1.18.0 / `aws-lc-sys` 0.42.0 to 0.44.0); standalone updates move `hyper` 1.10.1 to 1.11.0 (#449) and `rusqlite` 0.39.0 to 0.40.2 (#234, unblocked now that MSRV is 1.95). CI (all repinned by commit SHA, batched via the `actions-updates` group, #460): `taiki-e/install-action` v2.85.0 to v2.86.4, `Swatinem/rust-cache` v2.9.1 to v2.9.2, `docker/setup-buildx-action` v4.2.0 to v4.3.0, `docker/login-action` v4.5.0 to v4.6.0, `github/codeql-action/upload-sarif` v4.37.3 to v4.37.7, `actions/attest-build-provenance` v4.1.1 to v4.2.2, `zizmorcore/zizmor-action` v0.6.1 to v0.6.2, and the leftover `actions/checkout` v7.0.0 pin in `performance.yml` to v7.0.1. VS Code extension (`editors/vscode`, #459 and #452): `@types/node` 26.1.1 to 26.4.0, `@types/vscode` 1.125.0 to 1.134.0, `esbuild` 0.28.1 to 0.28.2, `vscode-languageclient` 10.0.1 to 10.1.1, and transitive `js-yaml` 4.3.0 to 4.3.2. Held back: `rmcp` 3.0.1 (#448) is a breaking MCP 2026-07-28 SDK migration, not a lockfile rollup; `tikv-jemallocator` 0.7.0 (#425, jemalloc 5.3.1) still regresses musl routed daemon throughput about 4-7% versus 0.6.1.

### MSRV 1.95.0 (#464)

Workspace `rust-version` and `rust-toolchain.toml` move from 1.88.0 to 1.95.0. The MSRV CI job, README badge, and CONTRIBUTING prerequisites follow. Cargo's MSRV-aware resolver can now select transitive crate versions that require Rust 1.89 through 1.95. `rstix` CAPEC/CVE external-ref checks use match guards so `clippy::collapsible_match` stays clean on the new MSRV. The workspace lockfile moves `h2` 0.4.15 to 0.4.19 (RUSTSEC-2026-0258).

### rstix: clippy `chunks_exact_to_as_chunks` (#463)

`Pattern` hex decoding walks pairs with `as_chunks::<2>()` so workspace clippy on Rust 1.98 (`-D warnings`) stays clean.

### Compiled-in feature introspection (`rsigma --features`) (#463)

`--help` is not a detector for Cargo features: several of them have no unique flag (`evtx`, `logfmt`, `cef`, `daemon-otlp`), and `--input-format` is a free string so clap never lists the gated values. The binary now embeds the enabled `rsigma` features at compile time. `rsigma --features` prints them one per line, `rsigma --version` includes the same list, and `rsigma --help` shows a "Compiled-in features" footer.

### Docs (#462)

* Added [Garmr](https://github.com/hentorp/garmr), [sagan2sigma](https://github.com/NRGLine4Sec/sagan2sigma), and [Sheut](https://github.com/PerceptraHQ/sheut-community) to the `Built with RSigma` section on the docs home page.

### rstix: TAXII 2.1 TXC interop self-certification (C-1) (#451, thanks to @SecurityEnthusiast)

Adds an OASIS TAXII 2.1 Interoperability CSD01 (2022-03-30) **TXC** self-certification suite: all **39 Mandatory** §4.1 Table 51 rows as automated scenarios (wiremock mock TXS + local rustls mTLS for §3.1.3), with the **5 Optional** §3.13.2 rows as `REPORT_ONLY`. Scenarios assert CSD01 Tables 2-50 depth (`User-Agent`, `WWW-Authenticate` challenges, absolute/relative `api_roots`, collection id ordering, date-added headers, versions pagination via `added_after`, Status Table 28, envelope/Status `x_*` via `TaxiiEnvelope::with_custom`). Three-layer report gate matches STIX interop (export invariants, committed `gate-expectations.json`, `scripts/taxii-interop-report-gate.py`). CI job `rstix TAXII TXC interop self-certification` gates the package. Also fixes bugs the suite surfaced: preserve `added_after` when clock skew is unset (all three `with_clock_skew_*` helpers); pin rustls `ring` for mTLS when `ring` and `aws-lc-rs` are both linked; run scenarios in registry/section order (not lexicographic `test_id`); mint §3.1.3 PEMs in-process with `rcgen` so CI does not depend on gitignored `taxii-live` certs. Channels (TAXII §6 RESERVED) and TXS persona remain out of scope.

**Public API (breaking vs 0.21.0):**
- `parse_www_authenticate` now keeps auth-params attached to their challenge (RFC 7235 / CSD01 Table 2). Callers that matched on `challenges.len()` or per-challenge `scheme` for multi-challenge headers will see fewer, correct challenges.
- `TaxiiEnvelope` gains a public `custom` field (`BTreeMap` of `x_*` properties) plus `with_custom`, matching `TaxiiStatus` / `ManifestResponse`. Struct-literal construction of `TaxiiEnvelope` must include `custom` (or use `TaxiiEnvelope::new` / `with_custom`).

[v0.21.0...v0.22.0](https://github.com/timescale/rsigma/compare/v0.21.0...v0.22.0)

## [0.21.0] - 2026-08-05

**TL;DR**
RSigma v0.21.0 is the "daemon throughput and STIX interop" release: the evaluation and daemon path gain witness-based candidate indexing, parallel parsing, multicore batching, and jemalloc on musl; `rstix` completes OASIS STIX 2.1 Interoperability use-case coverage with a self-certification CI gate; and detection engineering gains verified rule tuning, OCSF findings, and post-pipeline rule inspection.
* Daemon throughput: jemalloc for the musl allocator (#412, thanks to @alltilla), parallel batch parsing and single-parse DLQ (#415), default multicore batching (#408), witness-based candidate indexing with pre-filter soundness fixes (#406), concurrent multi-batch detection (#426, #428), short-circuit condition evaluation (#427), ASCII case-insensitive Aho-Corasick and top-level key probes (#420, #419), plus representative performance baselines and cross-architecture gates (#404, #409, #429).
* `rstix` STIX interop: OASIS CSD01 golden harness through all 21 use cases (#403, #410, #413, #433, #438), self-certification CI gate (#440), STIX 2.1 wire conformance (#388), and TAXII collection ingest with DANE DNSSEC (#387, #381), thanks to @SecurityEnthusiast.
* Detection engineering: verified false-positive-driven `rule tune` (#431), post-pipeline rule retrieval for embedders (#437), OCSF Detection Finding output (#397), incident bundle export (#400), and list-valued `add_condition` (#399, thanks to @frack113).
* Operator surfaces: per-sink output formats (#396), complete `--output-format` coverage (#389), and a documentation accuracy overhaul (#435).
* Dependencies: Dependabot batches across Rust, CI actions, and the VS Code extension (#402, #432, #444).

### Dependency batch (Aug 2026 vscode) (#444)

VS Code extension transitive security updates in `editors/vscode`: `undici` 7.29.0, `brace-expansion` 5.0.9, and `fast-uri` 3.1.5, with npm overrides floors raised to match.

### rstix: STIX interop self-certification CI gate (#440)

CI runs a dedicated `rstix STIX interop self-certification` job that executes the full interop suite (every `TESTED` manifest row), stamps `generated_at` into `summary.json`, fails on a missing/stale/incomplete report via `scripts/interop-report-gate.py`, and uploads `target/interop-report/` (CSD01 §4.2 Tables 55/56, traceability CSV, risks). The gate validates artifact **content** (checklist cell results, traceability CSV row order and outcomes) against committed `gate-expectations.json`, not only file presence and row counts. Export invariants in the harness panic before writing a hollow report. That package is the operational SXP/SXC **self-certification** evidence against Interoperability **CSD01**. It is not an OASIS-issued certificate, and not a §4.1 product-persona claim.

### rstix: OASIS §3.3-§3.21 interop use-case tests (#438)

Completes the remaining OASIS STIX 2.1 Interoperability CSD01 use-case modules beyond §3.1 Attack Pattern and §3.2 Campaign. Adds Producer/Consumer/example tests and manifest TESTED rows for Confidence, Course of Action, Data Markings, Grouping, Indicator, Infrastructure, Intrusion Set, Location, Malware Analysis, Malware, Note, Observed Data, Opinion, Report, Sighting, Threat Actor, Tool, Versioning, and Vulnerability (**21/21** use cases; **506** TESTED rows: 9 harness + 18 §2.3 + 479 use-case). `REQ-CHK-SXP-3.12` and `REQ-CHK-SXP-3.16` stay **BLOCKED** on published defects 19 and 16. Not OASIS SXP/SXC certification.

Also extends the public query surface: `QueryableStixObject::get_field` now answers `["created_by_ref"]` on Infrastructure, IntrusionSet, Location, Malware, MalwareAnalysis, Report, and Vulnerability (completing coverage across all 19 SDOs that implement the trait), and IntrusionSet additionally answers `description`, `resource_level`, and `primary_motivation`.

### Post-pipeline rule retrieval (#437)

Pipelines rewrite a rule before it is compiled, and loading the rule kept only the compiled form, so the rewritten Sigma AST was reachable only by hand-rolling `apply_pipelines_with_state` around a clone. An embedder that derives runtime behavior from the rewrite, such as choosing which Windows event channels to collect from a `logsource` that `change_logsource` unified onto the sysmon service, had to duplicate the pipeline's own mapping in its code to get there.

`rsigma-eval` now exposes `transform_rule` and `transform_collection`, returning a `TransformedRule` with the rewritten rule, the sorted ids of the transformations that fired, and the merged `PipelineState`; `Engine::transform_rule` and `Engine::transform_collection` do the same over an engine's configured pipelines without loading anything. Both are inspection-only siblings of the load path: the load and evaluation paths are unchanged, no rule AST is retained on the engine, and an engine that never calls them costs exactly what it did before. `PipelineState` is now re-exported from the crate root.

The pipelines guide gains an "Inspecting the rewritten rule" section covering the CLI (`pipeline diff`) and library routes, the closing `change_logsource` that makes a routing decision readable off `logsource.service`, and the load-time-only cost. The eval library page carries the collector example and the builtin pipelines reference explains why the `sysmon` pipeline ends in `change_logsource`. The guide also correctly lists three builtin pipelines rather than two.

Corrects the ordering contract documented on the surrounding pipeline functions. `apply_pipelines`, `apply_pipelines_with_state`, and `apply_pipelines_to_correlation` walk the slice they are handed and never sort, so they no longer claim to run "in priority order"; each points at `merge_pipelines` instead, whose own docs no longer claim to apply pipelines or combine them into one, since it only sorts a slice in place. Every in-repo caller already sorts first, so this is a documentation correction rather than a behavior change. `Pipeline::apply_to_collection` and `transform_collection` now cross-reference and spell out how they differ: the former takes one pipeline and shares a single `PipelineState` across the collection, the latter takes several and scopes `applied_items` and `state` to each rule.

### Documentation accuracy overhaul (#435)

Aligns the published docmd site with current CLI flags, daemon auth and HTTP behavior, backends, feature flags, crate surfaces, and contributor workflows. Guides, CLI, library, reference, deployment, editors, ecosystem, and developers pages drop roadmap wording, correct dynamic-source `--source` / `--source-file` wiring, builtin pipelines, exit codes, NATS/OTLP/Helr examples, and WASM ABI status, and refresh testing and fuzzing inventories against CI.

### rstix: OASIS §3.2 Campaign interop use-case tests (#433)

- Adds `tests/interop/use_cases/campaign/` covering §3.2.1-§3.2.6 against normative §3.2.3 fixtures and non-gating `examples/campaign/` data.
- §3.2.1 description scope is **TESTED**: normative fixtures expose typed Campaign “Green Group Attacks Against Finance”.
- Producer `REQ-3.2-P-01`..`P-11`, Consumer `REQ-3.2-C-01`..`C-05`, checklist `REQ-CHK-SXP-3.2` / `REQ-CHK-SXC-3.2`, examples `REQ-3.2-EX-4.1` / `EX-4.2`.
- Table 4 CSD01 typo (`type` = `threat-actor`) is documented; tests enforce STIX §4.2 `campaign`.
- Tightens the equivalent §3.1 Attack Pattern rows in the same pass: `P-02` pins that caller selection renames exactly one object and that the selected name survives parse and re-validation, and `P-07` reads the id from the wire use-case object so its parse no longer restates a parse the typed lookup already performed. The RFC 3339 millisecond check both use cases share now lives in `tests/interop/common/timestamp.rs`.
- Not OASIS SXP/SXC certification (**2/21** use cases).

### Dependency batch (Aug 2026) (#432)

Rolls up four open Dependabot PRs into a single merge. Rust (workspace `Cargo.lock`, with `ci/wasm-smoke/Cargo.lock` and `fuzz/Cargo.lock` synced for the `base64` bump): the patch group (#422) updates `pest`/`pest_derive` 2.8.7 to 2.8.8, `serde_json` 1.0.150 to 1.0.151, `jsonpath-rust` 1.0.5 to 1.0.6, `tokio-stream` 0.1.18 to 0.1.19, `time` 0.3.53 to 0.3.54, `jsonschema` 0.48.1 to 0.48.5, `clap` 4.6.2 to 4.6.4, and `rustls-pki-types` 1.15.0 to 1.15.1; standalone updates move `base64` 0.22.1 to 0.23.0 (#423) and `toml` 0.8.23 to 1.1.3+spec-1.1.0 (#424). CI (all repinned by commit SHA, batched via the `actions-updates` group, #421): `actions/checkout` v7.0.0 to v7.0.1, `taiki-e/install-action` v2.83.3 to v2.85.0, `docker/login-action` v4.4.0 to v4.5.0, `github/codeql-action/upload-sarif` v4.37.1 to v4.37.3, and `zizmorcore/zizmor-action` v0.6.0 to v0.6.1. Held back: `rusqlite` 0.40.1 (#234) requires Rust 1.89 while the workspace MSRV is Rust 1.88; `tikv-jemallocator` 0.7.0 (#425, jemalloc 5.3.1) regresses musl routed daemon throughput about 4-7% versus 0.6.1 (jemalloc 5.3.0) in same-host `scripts/perf/image-compare.sh` runs while still scaling about 4x from one to six rayon threads.

### Verified false-positive-driven rule tuning (#431)

`rsigma rule tune` now contrasts false-positive events with a required true-positive corpus and proposes a standard Sigma filter rule. It verifies every label against the unfiltered target, rejects malformed corpus records, applies the emitted filter through the production engine path, and refuses any separator that suppresses a true positive. Stable value forms, wildcard escaping, and deterministic YAML emission are shared with `rule draft`; selections require stable context from at least two fields by default, disjoint benign patterns may become supported multi-selection filters, and minimum cluster support prevents single-event memorization. Pipelines transform the target before profiling so emitted fields and logsource match deployment. An optional existing backtest expectations file adds before/after counts, existing bounds, and scoped FP/TP entries to insert under its `expectations` key. The MCP server exposes the same verified workflow through `tune_rules`, with rule and pipeline paths confined to `--rules-dir` and nested directory symlinks rejected. The detection-loop and architecture diagrams now include the tuning workflow and its shared evaluator and MCP surfaces.

### Sustained-throughput tuning walkthrough (#430)

The performance guide now provides one end-to-end recipe for sizing rayon, enabling logsource routing, batching sustained traffic, selecting the detection in-flight depth, generating representative HTTP load, and distinguishing engine-only benchmarks from production sink capacity. It also consolidates the measured gains and the final 61.7% eight-worker efficiency result.

### Cross-architecture artifact scaling gate (#429)

The weekly/manual performance workflow now compares detection depths 4 and 5 on dedicated eight-core amd64 and arm64 runners for both native glibc release binaries and static musl image binaries. Alternating five-run samples gate on a 0.98 throughput ratio and no more than a 0.8 percentage-point increase in backpressure. The first four-row validation retained depth 5 with throughput ratios from 0.9985x to 1.0201x and lower backpressure in every row.

### Deeper concurrent detection pipeline (#428)

Detection-only daemons with eight or more rayon workers now keep five batches in flight by default instead of four. The sequence-numbered reducer continues to restore sink and ack order, correlation engines remain single-batch, and `RSIGMA_DETECT_INFLIGHT` still overrides the default up to 8. On the pinned SigmaHQ raw Windows workload with `--logsource-routing`, `--batch-size 512`, eight rayon threads, and 16 k6 VUs, order-balanced same-machine runs improved median throughput from about 665k to 708k events/s.

### Short-circuit nonmatching condition evaluation (#427)

Rule evaluation now decides the condition result before collecting matched-selection details. `any` and threshold selectors stop once their result is known, while the detail pass runs only for matching rules. On the pinned SigmaHQ raw Windows workload with `--logsource-routing`, `--batch-size 512`, and 16 k6 VUs, order-balanced same-machine runs improved median throughput from about 128k to 129k events/s at one thread and from about 643k to 650k events/s at eight threads.

### Concurrent detection for correlation-free engines (#426)

When the loaded rule set has no correlation rules, the daemon may evaluate more than one input batch at a time. Detection-only and routed engines share the engine under a read lock; a sequence-numbered reducer restores sink and ack order before dispatch. Correlation engines stay single-batch and exclusive. The default in-flight depth scales with the rayon pool (1 on a single worker, up to 5 on eight or more) and can be overridden with `RSIGMA_DETECT_INFLIGHT` (capped at 8).

On the pinned SigmaHQ raw Windows workload with `--logsource-routing`, `--batch-size 512`, and 16 k6 VUs, the median of three same-machine runs at eight threads moved from about 520k events/s with one in-flight batch to about 615k with two and about 654k with four, against a one-thread median of about 138k events/s on the same build.

### Candidate index ASCII case-insensitive Aho-Corasick (#420)

NeedleSet automata now build with ASCII case-insensitive search and prefer a DFA, so ASCII event strings are scanned without allocating a lowercase copy. Keyword probing visits string values in place instead of collecting them into a `Vec`, field probes that need both exact and substring witnesses fold once and reuse the folded bytes, and hot index maps use `ahash` instead of SipHash. The daemon evaluates the next batch while the previous batch's sink/ack dispatch runs, so rayon workers are not parked for the whole dispatch phase.

On the pinned SigmaHQ raw Windows workload with `--logsource-routing`, `--batch-size 512`, and 16 k6 VUs, the median of three same-machine runs moved from about 102k to 118k events/s at one thread and from about 404k to 467k events/s at eight threads versus the post-#419 baseline on the same host.

### Candidate index probes from event top-level keys (#419)

The candidate index no longer walks every indexed field on each event. When an event can report its top-level keys (`Event::top_level_keys`), the index probes only witnesses under those keys, so sparse payloads skip the miss storm over thousands of absent Sigma fields. `JsonEvent::get_field` also returns early for dotted paths whose first segment is absent at the root, avoiding path parsing on the common miss.

On the pinned SigmaHQ raw Windows workload with `--logsource-routing`, `--batch-size 512`, and 16 k6 VUs, the median of three same-machine runs moved from about 93k to 102k events/s at one thread and from about 386k to 404k events/s at eight threads versus the post-#416 baseline on the same host.

### Batch phase timing for post-parse serial regions (#416)

`rsigma_batch_phase_duration_seconds` now records `decode_merge`, `observe`, `result_merge`, and `dispatch` alongside `parse` and `evaluate`, so operators can rank the remaining ordered-batch costs after parallel parsing. `scripts/perf/baseline-daemon.sh` prints every phase delta and its share of measured batch time.

### rstix: tighten §3.1 Attack Pattern interop evidence (#418)

Closes soft gaps left after #413/#414: `EX-4.2` pins published truncated wire ids and requires bundle parse to carry the same `InvalidUuid` detail those ids share; `P-04` scopes Zero diagnostics by structured `object_id` only; `C-04` keeps `get_field` wire equalities and pins leaf-list cardinality so `KillChainPhase`/`ExternalReference` validate loops run.

### Parallel daemon parsing and single-parse DLQ routing (#415)

The daemon now parses each formatted input batch in parallel before taking the engine mutex. A separate ordering lock keeps exactly one batch in flight, so raw taps still see every line before parsing, decoded taps and observers retain input order, correlations run in order, output order is unchanged, and an in-flight batch remains attached to the engine snapshot it started with. Hot reload and correlation-state import/export coordinate with the same boundary.

The processor now reports failed input indices with its batch result. DLQ-enabled daemons use those results instead of parsing every event once to validate it and again to evaluate it, so valid and malformed events each pass through the format parser once. Daemons without an event filter also avoid the former identity filter's JSON conversion and clone.

On the pinned SigmaHQ raw Windows workload with `--logsource-routing`, `--batch-size 512`, and 16 k6 VUs, the median of three same-build runs moved from 306,351 to 384,906 events/s at eight threads while one-thread throughput remained near 90,000 events/s. Eight-core scaling improved from 3.39x to 4.19x, or from 42% to 52% efficiency, and the measured parse share fell from about 40% to 27%. A zero-copy request-body span prototype did not improve throughput and was not retained.

`rsigma_batch_phase_duration_seconds{phase="parse"|"evaluate"}` exposes cumulative batch time for the two measured regions. `scripts/perf/baseline-daemon.sh` reports their deltas and parse share after each run.

### jemalloc as the musl global allocator (#412)

The released static binary is built against musl, whose mallocng serializes the concurrent allocation that `Engine::evaluate_batch` performs on every batch. That erased the daemon's multicore scaling in the released artifact: on the pinned SigmaHQ corpus with `--logsource-routing` the daemon reached 53,435 events/s across six cores while the same binary evaluated 57,463 events/s on one, so the fan-out returned less than nothing. musl targets now use jemalloc as the global allocator, which raises that daemon figure to 160,238 events/s on fewer cores (3.00x) and 95,505 from 36,875 without routing (2.59x). Single-threaded throughput moves only ~14%, and that disproportion is what identifies the cost as allocator contention rather than per-event work. Match counts are identical either way. Rule loading, being allocation-heavy, drops from 0.86 s to 0.49 s. glibc and macOS builds keep the system allocator since neither shows the contention, so nothing changes for a native build. Building the musl target now needs a C toolchain for `jemalloc-sys`, so the Docker builder installs `build-base`. Measured with `scripts/perf/baseline-eval.sh` and the new `scripts/perf/image-compare.sh`, which sees a class of change the native harnesses cannot.

### rstix: faithful STIX id errors across the serde boundary (#414)

`ParseError::InvalidStixId` now reports the defect in the id that was actually rejected. Recovery previously rebuilt `StixIdError::InvalidUuid` by re-parsing a fixed stand-in id, so the recovered error, and the `STIX-E0003` diagnostic built from it, described the stand-in instead of the input: an id whose final UUID group is short was reported as though it had the wrong number of groups. The tagged payload now carries the rejected id and recovery replays `StixId::parse`, which reproduces the original error, `uuid` crate detail included. Ids longer than 256 bytes are left untagged rather than echoed back, so a hostile document cannot inflate an error message by the length of its own input.

Recovery no longer panics. The stand-in path asserted that a hardcoded id still failed in the expected way, on a path reachable from parsing untrusted documents; malformed payloads now fall back to `ParseError::Json`.

A wrong type prefix on a typed reference is now reported as such. `created_by_ref` and the other typed reference properties reject a mismatched id through `StixIdError::TypeMismatch`, which crossed the serde boundary as an opaque message and surfaced as `ParseError::Json` with a generic `STIX-E0001` diagnostic. Parsing a bundle whose `created_by_ref` holds, say, a `malware--` id now yields `ParseError::InvalidStixId(StixIdError::TypeMismatch { .. })`, and the pipeline reports `STIX-E0021` (wrong target type for a typed reference) naming the type the property requires. Recovery resolves the expected type through `StixObjectKind` rather than allocating a `&'static str`, so it needs neither the leak the previous reconstruction required nor a change to the error type. `StixObjectKind::as_str` is public for that lookup.

### rstix: OASIS §3.1 Attack Pattern interop use-case tests (#413)

- Adds `tests/interop/use_cases/attack_pattern/` covering §3.1.1-§3.1.7 against normative §3.1.3 fixtures and non-gating `examples/attack-pattern/` data.
- §3.1.1 description scope is **TESTED** (not `REPORT_ONLY`): normative fixtures must expose typed Attack Pattern TTPs including the doc’s “Spear Phishing” example.
- Producer `REQ-3.1-P-01`..`P-13`, Consumer `REQ-3.1-C-01`..`C-05`, checklist `REQ-CHK-SXC-3.1` / `REQ-CHK-SXP-3.1`, examples `REQ-3.1-EX-4.1` / `EX-4.2` / `EX-7.1`.
- `ex-3.1.4.2` retains published truncated UUID ids (defect 21) and asserts parse rejection. No invented digits.
- Each requirement row carries evidence distinct from its siblings: `P-04` runs `AttackPattern::validate` plus a strict bundle report instead of repeating the `P-01` gate, `C-04` reads fields through `QueryableStixObject` and validates typed leaves, and `REQ-CHK-SXC-3.1` closes `created_by_ref` to a typed Identity rather than re-validating producer data. `P-05` asserts the wire `type`, `P-11` and `P-12` require exactly three subsecond digits, and `EX-4.2` matches `ParseError::InvalidStixId(InvalidUuid)` instead of substring-matching the error text.
- Adds `ParseError::InvalidStixId` so truncated or otherwise invalid STIX ids survive the serde boundary as typed errors (same tagging approach as `ModelError`).
- Not OASIS SXP/SXC certification (**1/21** use cases).

### rstix: OASIS STIX 2.1 Interop normative fixtures and §2.3 suite checks (#410)

- Adds normative OASIS interop test-case JSON under `tests/fixtures/interop/testcases/` with provenance sidecars for the §2.3 cross-cutting and §3.x use-case inventory (44 gating fixtures; 42 exercised in the suite-wide walk; 2 recorded as `BLOCKED` on unrepairable OASIS §9.1 publisher defects).
- Runs §2.3 cross-cutting manifest rows suite-wide over walkable fixtures through the interop bundle gate, per-type producer use-case rules, wire preservation on re-serialize, and expanded consumer, identity, relationship, and SCO checks.
- **`ParseOptions::interop_bundle()`** and **`exempt_predefined_tlp_marking_refs`** extend bundle parse and reference validation for interop TLP marking fixtures; **`Validator::interop_bundle_strict()`** adds a bundle-scoped strict profile for the harness.
- **Breaking:** **`Grouping.name`** is now `Option<String>` at parse, matching STIX §4.4 (only `context` and `object_refs` are required on grouping). Callers that constructed or read `Grouping.name` as `String` must handle `Option` / provide `Some(...)` when building test fixtures.

### Cased substring bloom soundness (#411)

The bloom prefilter now normalizes ASCII `|cased` substring needles into the same comparison space used for event probes, preventing uppercase patterns such as `CMD.EXE` from being rejected before evaluation. Non-ASCII cased needles conservatively disable the field's bloom filter because context-sensitive Unicode lowercasing cannot preserve every substring relation.

### Representative performance regression gates (#409)

Representative SigmaHQ performance now has a checked-in CI contract. Pull requests that touch the evaluator or performance harness build the PR and its base revision on the same runner, run the same load-corrected median-of-three offline matrix, verify match counts, and reject a head/base throughput ratio below 0.5. The deliberately coarse floor catches roughly 2x regressions without treating shared-runner variance as a precise benchmark. Weekly and manually dispatched runs report bootstrap 95% confidence intervals over five samples and retain the full offline/daemon matrices and raw environment data for 90 days.

The daemon matrix now measures `--include-event` with and without logsource routing, including a match-heavy lane, uses a standard-library Python load driver when k6 is unavailable, and includes checked-in event-count/value-count/value-sum/temporal-ordered correlation rules/events because the pinned SigmaHQ corpus contains no correlation rules. A corpus test measures the production `CandidateIndex` directly and enforces p95 candidate sets below 10% of loaded rules. The measured p95 is 0.29-3.86% across the deterministic lanes, confirming the criterion that was previously supported only by the witness-audit simulation.

### Multicore daemon batching by default (#408)

The daemon now processes up to 128 queued events per batch by default instead of one. A batch is the unit that detection fans across rayon, so the old default left detection single-core unless operators set `--batch-size` explicitly. The daemon does not wait to fill a batch: it blocks for the first event and then drains only the events already queued, up to the configured limit.

Explicit `--batch-size` and `daemon.input.batch_size` settings continue to override the default. The effective batch size is capped at `--buffer-size`, preventing configurations where a batch can never be filled by the bounded input queue. Lower batch sizes reduce the maximum processing quantum for latency-sensitive bursts; higher values can improve sustained throughput on large rule corpora. The published SigmaHQ throughput measurements continue to use 512.

### Witness-based candidate indexing (#406)

The candidate index could only pre-filter on exact field values, so any rule built from substrings, keywords, regexes, or numeric comparisons was evaluated against every event. On the SigmaHQ corpus that left 79% of rules always-evaluated, which is why per-event cost tracked the total rule count rather than the rules an event could plausibly match.

Rules are now analyzed into witnesses: necessary conditions, at least one of which holds on every event the rule can match. The index inverts that relation across a presence list and an exact-value map per field, one Aho-Corasick automaton per field over that field's substring needles, and one automaton over keyword needles matched against every string value in the event. Rules whose conditions admit no witness, principally anything negated, remain always-evaluated.

Measured on the SigmaHQ corpus at the pinned CI SHA (3,132 rules, Apple M4 Pro), with match counts identical before and after in every cell. Offline figures are single core over 100,000 events and net of the ~0.3 s rule load; daemon figures are HTTP end-to-end at `--batch-size 512` with four concurrent posters, read from `rsigma_events_processed_total`:

| Lane | Offline before | Offline after | Daemon before | Daemon after |
|---|---:|---:|---:|---:|
| raw_windows | 2,601 | 33,884 | 20,193 | 195,639 |
| raw_windows `--logsource-routing` | 3,556 | 98,836 | 25,904 | 342,070 |
| structured_windows | 1,112 | 19,358 | 8,868 | 87,704 |
| structured_windows `--logsource-routing` | 1,695 | 29,800 | 12,550 | 113,601 |
| cisco_syslog | 2,917 | 66,434 | 21,715 | 287,000 |
| sysmon_file_event | 1,954 | 26,836 | 14,647 | 126,001 |

`--cross-rule-ac` changed sides. It used to earn its keep on top of `--logsource-routing`; now routing alone beats every AC configuration on all four lanes both offline and end-to-end, and adding AC costs 20-35%. The candidate index does the same substring work over a smaller rule population. The flag stays correct and feature-gated but is no longer recommended, and the tuning guide says so.

`scripts/perf/baseline-eval.sh` now reports throughput net of rule load (#407) and runs 100,000 events per lane instead of 10,000. Load is a fixed ~0.3 s startup cost that accounted for roughly half the wall time of a single 10k pass, so including it understated real throughput by about 2x and compressed the apparent improvement. `scripts/perf/baseline-daemon.sh` gained an `RSIGMA` override so a pre-change build can be measured with the same harness, and `scripts/perf/daemon-matrix.sh` walks the lane and flag matrix end-to-end.

Three behavior changes:

- The `rsigma_eval::rule_index` module and its `RuleIndex` type are gone, replaced by an internal `CandidateIndex`. The index was never usable on its own (it indexed `CompiledRule` slices the engine owned), so callers should reach for `Engine` instead.
- Candidate rules are now returned in ascending rule order, so a match set no longer depends on hash iteration order. Consumers that relied on the previous incidental ordering will see a different, and now stable, order.
- `Engine::logsource_pruned_total` and the daemon's `rsigma_rules_pruned_by_logsource_total` counter now count both sources of conflict pruning: always-evaluated rules the index's product partitioning skips, and candidate rules the residual logsource check drops during evaluation. Witness indexing shrinks the always-evaluated population the counter previously tracked on its own, so counting only that population would have made the metric report near-zero.

### Pre-filter soundness fixes and a full-scan differential oracle (#406)

Fixes four cases where a pre-filter silently dropped a rule that should have matched, so an affected rule produced no detection at all. Found by a new differential oracle, `Engine::evaluate_full_scan`, which evaluates every loaded rule with no candidate index, no cross-rule Aho-Corasick mask, and no bloom, and is therefore authoritative: a pre-filter may only ever over-approximate the candidate set. The `rsigma-eval` test suite now compares the two paths across a per-witness-class rule battery, a randomized rule and event generator, and an opt-in corpus run over a real rule tree and NDJSON event lanes (`RSIGMA_DIFF_RULES` / `RSIGMA_DIFF_EVENTS`).

- The candidate index decided indexability from the rule's detections alone and never looked at its condition. A rule such as `condition: selection or not filter` whose detections are all exact-valued was indexed, so an event carrying none of those values was never a candidate even though the negated branch made the rule fire. Rules with a negated condition are now always evaluated. This affects the default configuration with no flags set. The interim fix is deliberately conservative and also covers the common `selection and not filter` shape, which stays reachable through its positive conjunct; the witness-based index restores pruning for it.
- `--cross-rule-ac` indexed `|cased` needles in their original case while scanning a lowered haystack, so the needle could never be found and every rule built only from cased substring matchers was pruned on every event. Needles are now lowered on insertion, and a cased needle outside ASCII disqualifies its rule from pruning because Rust's lowering of a Greek capital sigma is position-dependent and can break the needle's contiguity in the lowered haystack.
- `--cross-rule-ac` fed only plain string field values through the automaton and skipped arrays, numbers, and bools, leaving the rule's hit bit clear, which the engine reads as "drop". The automaton now sees the same string projections the matcher does, including each array member.
- `--bloom-prefilter` inserted no bits for needles shorter than the three-byte trigram window, so a probe could answer `DefinitelyNoMatch` for a haystack that did contain the needle. A field carrying such a needle now gets no filter at all, on both the batched build and the incremental append path.

### Vendor-shape performance lanes and prefilter composition guidance (#405)

- Two new deterministic event lanes in `scripts/perf/gen_events.py`, modeled on real collector output: `cisco_syslog` (raw Cisco AAA command accounting in a single `message` field with `product`/`service` hint fields) and `sysmon_file_event` (Sysmon EventID 11 FileCreate with `product`/`category` hints and a string `EventID`, as some forwarders emit it).
- The new lanes show that `--logsource-routing` and `--cross-rule-ac` do not always compose: events whose logsource hints route to a small rule subset are faster with routing alone (21.3k vs 14.8k events/s per core on the Cisco lane, 269k vs 219.5k end-to-end in the daemon). `BENCHMARKS.md` and the performance tuning guide carry the measured rows. Witness-based candidate indexing (below) supersedes the guidance these lanes produced: `--logsource-routing` alone now wins on every lane, so the composition question no longer depends on how narrowly the traffic is tagged.
- Fixed the executable bit on `scripts/perf/baseline-eval.sh`, which was committed non-executable.

### OASIS STIX 2.1 Interop golden harness (#403)

- Adds the golden test harness for OASIS STIX 2.1 Interoperability (`stix-2.1-interop-v1.0-csd01`): `tests/interop/` target with a custom runner (`harness = false`; `validate` + `marking` + `graph`), `tests/interop_sentinel.rs` silent-skip guard, `tests/fixtures/interop/manifest.toml`, provenance-aware fixture loader, overlay on `Validator::interop_strict()` (SHOULD-level `STIX-I0002` downgrade), bundle-closure checker with TLP exemption, containment helpers, `linkme` self-registration inventory, and certification report generation to `target/interop-report/`. Harness smoke checks for §2.3 cross-cutting layout are recorded separately from OASIS-verified requirements; full normative test-case fixtures follow in subsequent interop work.

### Representative performance baseline and corpus witness audit (#404)

- New reproducible performance fixtures: `scripts/perf/fetch-fixtures.sh` pins the SigmaHQ corpus to the CI SHA and `scripts/perf/gen_events.py` deterministically generates six event lanes (raw Windows blobs, structured Windows, mixed schema, no-match, low-match, match-heavy). `scripts/perf/baseline-eval.sh` runs the offline eval flag/thread matrix and `scripts/perf/baseline-daemon.sh` measures daemon HTTP end-to-end throughput from the daemon's own processed-events counter.
- New `witness_audit` example in `rsigma-eval` (`cargo run --release -p rsigma-eval --example witness_audit`): analyzes a rule corpus at the HIR level and reports what fraction carries a sound required-positive witness (exact value, substring, keyword, regex or encoded literal, field presence), the fail-open remainder, and simulated per-lane candidate rates. On SigmaHQ at the pinned SHA: 20.8% of rules are indexable under the current exact-only index, 99.6% carry a sound witness, and simulated candidate rates are 2-3% of loaded rules on Windows-shaped traffic.
- `BENCHMARKS.md` now separates synthetic microbenchmarks from representative corpus numbers: a new "SigmaHQ corpus baseline" section records measured offline and daemon throughput (roughly 1-4k events/s per core offline and 9-40k events/s for the daemon on a 12-core machine, depending on lane and flags), and the synthetic single-event table now says why its flat rule-count scaling does not transfer to real corpora. The performance-tuning and testing docs pages carry the same correction. Those first offline figures included the fixed ~0.3 s rule load in a 10k-event pass, which understated per-event throughput by roughly 2x; the harness and the published numbers were corrected as part of the witness indexing work below.

### Dependency bumps (#402)

Rolls up six open Dependabot PRs into a single merge. Rust (workspace `Cargo.lock`): the patch group (#398) updates `globset` 0.4.18 to 0.4.19, `serde` 1.0.228 to 1.0.229, `thiserror` 2.0.18 to 2.0.19, `async-trait` 0.1.89 to 0.1.91, `jsonpath-rust` 1.0.4 to 1.0.5, `futures` 0.3.32 to 0.3.33, `rustls` 0.23.41 to 0.23.42, `anyhow` 1.0.103 to 1.0.104, and `clap` 4.6.1 to 4.6.2; standalone updates move `sha2` 0.10.9 to 0.11.0 (#384), `secrecy` 0.8.0 to 0.10.3 (#385), and `uuid` 1.23.5 to 1.24.0 (#386). CI (all repinned by commit SHA, batched via the `actions-updates` group, #382): `taiki-e/install-action` v2.83.2 to v2.83.3, `EmbarkStudios/cargo-deny-action` v2.0.20 to v2.1.1, `github/codeql-action/upload-sarif` v4.37.0 to v4.37.1, `actions/setup-node` v6.4.0 to v7.0.0, and `zizmorcore/zizmor-action` v0.5.7 to v0.6.0. VS Code extension: `brace-expansion` 5.0.7 to 5.0.8 (#390). Held back: `rusqlite` 0.40.1 (#234) requires Rust 1.89 while the workspace MSRV is Rust 1.88.

### Reject unknown alert-pipeline fields (#401)

- Alert-pipeline YAML now fails to load when any mapping contains an unknown field, including nested scope, dedup, grouping, caps, inhibition, silence, and matcher blocks. A misspelling such as `group.wait` previously selected the default `group_wait: 30s` without warning, making the daemon run with different timing than the operator configured.

### Incident bundle export (#400)

- One incident can be exported as a self-contained report joining it to the [ADS](https://rsigma.io/guide/detection-strategy/) documentation of every rule that contributed and the risk entities it overlaps: `rsigma engine incidents export <ID> [--bundle-format json|markdown] [-o PATH]`, backed by `GET /api/v1/incidents/{id}/bundle`. An incident records only rule keys and counts, so previously nothing in it said what the rules looked for or why they mattered.
- Each rule in a bundle reports how its key resolved against the currently loaded rule set: `unique`, `ambiguous` when several loaded rules carry it with differing documentation (a routed rule set compiles the same rule once per pipeline-set), or `missing` when the rule set changed while the incident was open. Risk entities join on the entity type as well as its value, and report whether the join came from a retained result's `risk.objects` enrichment or from the incident's own grouping key.
- New `GET /api/v1/incidents/{id}` serves a single incident. Both per-incident routes return `503` when the alert pipeline has no `group:` stage, distinguishing "this daemon does not track incidents" from a `404` for an unknown or already-evicted id. The bundle route additionally returns `409` while the incident is inside `group_wait` and its contents can still change.
- The bundle route requires a new `incident-bundles:read` permission rather than the `incidents:read` that gates the incident list, so a custom role can hand out the incident list without also handing out rule documentation and risk entities. The built-in `reader` role (`*:read`) covers both.
- Incident snapshots gain `sample_mode` and `bundle_ready`. `sample_mode` reports which sample kinds an incident actually retained (`refs`, `results`, `mixed`, `none`), so changing `include` while an incident is open is visible instead of silently hiding one kind. Both fields are snapshot-only and never appear on emitted incidents.
- `CompiledRule` and `CompiledCorrelation` retain `description` and `falsepositives`, and `rsigma_eval` gains a public `rule_metadata` lookup (`RuleBundleMetadata`, `RuleIdentity`, `RuleMetadataLookup`) on `Engine`, `CorrelationEngine`, `SchemaRouter`, and `RuntimeEngine`. The ADS section vocabulary is now expressed through an `AdsCarriers` trait so a compiled rule produces the same nine-section document as a parsed one.

### Support list values in `add_condition` pipeline transformation (#399)

- `add_condition` accepts YAML sequences for field values (`conditions: {EventID: [12, 13, 14]}`), and the values of one field are OR-linked, matching pySigma's `AddConditionTransformation`. Pipelines no longer need one transformation per value.
- An empty sequence (`field: []`) and a non-scalar value (a mapping, or a sequence nested inside a sequence) are load-time errors naming the offending field. Both previously produced a condition that silently matched nothing or disappeared, which widened the rule instead of failing.
- **Breaking**: `AddCondition.conditions` changed from `HashMap<String, SigmaValue>` to `HashMap<String, Vec<SigmaValue>>`. Downstream code constructing the `Transformation` enum (re-exported as `rsigma_eval::pipeline::Transformation`) must wrap scalar values in a `Vec`.
- The builtin `sysmon` pipeline gains the [Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md#windows-folder) categories it was missing: `sysmon_status` (EventID 4, 16), `registry_event` (12, 13, 14), `wmi_event` (19, 20, 21), `file_block_shredding` (28), and `sysmon_error` (255). `pipe_created` now also covers EventID 18.
- **Behavior change**: rules carrying one of those five categories previously got no `EventID` condition at all and matched every Sysmon event; they now match only the relevant EventIDs. Rules with `category: pipe_created` also match EventID 18.

### OCSF Detection Finding output (#397)

- Any line-oriented sink can emit [OCSF](https://ocsf.io) Detection Finding (class 2004) JSON instead of native NDJSON: `--output 'file:///findings.ocsf.ndjson?format=ocsf'`, or the same suffix on a `daemon.output.sinks` entry. Findings then flow natively into Splunk, Elastic, CrowdStrike NG-SIEM, and anything else that consumes OCSF.
- All four emitted shapes map to class 2004: detections and correlations as `Create`, alert-pipeline incidents as `Create`/`Update`/`Close` by trigger, and risk incidents as `Create`. ATT&CK tags become `finding_info.attacks[]`, the rule becomes `finding_info.analytic`, the level becomes `severity_id`, and the risk layer's `risk.score` and `risk.objects` enrichments become `risk_score`, `resources[]`, and `actor.user.name`.
- The mapping is lossless: anything without a faithful OCSF home rides under `unmapped` with its native key. Detections stamp `time` with the serialization clock because an `EvaluationResult` carries no event timestamp; the incident shapes carry real window bounds. Per-result OCSF identifiers and timestamps remain stable across fan-out and delivery retries. Dedup summary records and compact risk events stay native NDJSON sidecar lines, documented as such.
- Output only. rsigma does not deserialize OCSF and its input handling is unchanged. The schema version is pinned to `1.1.0`, recorded in `metadata.version`, and validated by a committed class-2004 conformance fixture (no network in CI).
- New public `rsigma_runtime::ocsf` module with an injectable clock and uid source, plus a new [OCSF Findings](https://rsigma.io/guide/ocsf-findings/) guide.

### Per-sink output format seam (#396)

- Line-oriented sinks (stdout, file, NATS, unix socket) carry a `SinkFormat` and serialize through it, so a sink's wire format is a property of the sink rather than hard-coded NDJSON. `ndjson` remains the default and its bytes are unchanged.
- Sink specs accept a `format` query parameter (`file:///findings.ndjson?format=ndjson`) on findings sinks only. `format` on an OTLP spec, a `--dlq` spec, or the audit sink is a startup config error, as is an unknown value; webhooks are declared in YAML files and have no query surface.
- `FormattedIncidentEnvelope` wraps the source-compatible native `IncidentEnvelope` with one pre-serialized line per configured format, so incidents are serialized once per format and each sink delivers its own without breaking existing runtime callers.

### Fix fuzz CI rustc ICE on floating nightly (#395)

- Pin the fuzz workflow to `nightly-2026-07-23` so AddressSanitizer builds no longer hit the rustc ICE compiling `tokio` that started on `nightly-2026-07-24` ([rust-lang/rust#159815](https://github.com/rust-lang/rust/issues/159815)).

### CI: harden coverage against corrupt LLVM profraw files (#393)

- Daemon integration tests now prefer SIGINT (with SIGKILL fallback) when tearing down instrumented `rsigma` children so LLVM coverage counters can flush.
- The Coverage job scrubs unreadable `.profraw` files before `llvm-profdata merge`, preventing intermittent `file header is corrupt` / `no profile can be merged` failures.

### Fix scheduled fuzz failures (#394)

- **rstix pattern lexer:** `decode_hex` walks ASCII nibbles by byte instead of slicing the `&str` at fixed offsets, so multi-byte UTF-8 in an `h'…'` literal returns a lex error instead of panicking on a mid-character boundary.
- **fuzz_template_expand:** drop removed `Pipeline::sources` field after source declarations moved out of pipeline structs.
- **fuzz CI:** create missing `seeds/<target>` directories before `cargo fuzz run`, and seed `fuzz_rstix_parse_bundle` so the weekly job no longer exits on a missing seeds path.

### rstix: STIX 2.1 wire conformance closure (#388)

- **T0 MUST enforcement:** non-empty SDO `name` and grouping `context`; non-empty report, grouping, note, and opinion `object_refs`; `malware-analysis` time ordering; IPv4/IPv6/MAC address format; RFC 3986 URL validation; hash map keys in `HASH_ALGORITHM_ENUM` or `x_` extension form with known-algorithm value formats; artifact `encryption_algorithm` closed vocabulary aligned with STIX 2.1 §10.4.
- **Open vocabulary (`*-ov`) at parse:** `grouping.context`, `malware-analysis.result`, and `windows-pebinary-ext.pe_type` accept any string at parse (STIX §2.14); suggested-vocabulary membership is reported as `STIX-I0001` (Info) and does not fail `Validator::interop_strict()`.
- **`object_refs` / `language-content` refs:** bundle ref kind checks accept any STIX Object (SDO, SCO, SRO, Meta), not only SDO/SCO.
- **Open vocabulary tables:** `vocab/open.rs` regenerated from normative STIX 2.1 §10 value tables.
- **Validation Pipeline:** `STIX-I0001` open-vocabulary extensions default to Info severity (spec-legal custom values pass `interop_strict`); `STIX-I0002` relationship matrix remains Warning (fails `interop_strict`).
- **Tests:** negative fixtures wired in `tests/spec.rs`; encryption moved from T1 warning to T0 parse error; pattern eval fixtures updated for valid hash values.
- **§7.1.1 language-content:** keys for properties that do not exist on the target object are silently ignored at parse and validation (removed over-strict `LanguageContentFieldUnknown` rejection and advisory warnings); `object_modified` mismatch and translation mirroring for existing target fields remain MUST at parse.
- **Unmodeled top-level properties:** restore bundle capture in `common.extra` / `Bundle::extra_properties()` instead of rejecting non-`x_` keys at parse (removed `UnknownTopLevelProperty`).
- **§7.2.3 granular selectors:** selectors MUST resolve on object wire JSON at parse (unchanged).
- **Docs:** README, library docs, plan audit files, and cursor rules aligned with MUST vs SHOULD vs ignore tiers.

### Documentation site analytics and privacy controls (#392)

- The documentation site uses GA4 with explicit cookie consent, Google Consent Mode defaults that keep analytics storage disabled until acceptance, permanently disabled advertising consent, and a dedicated privacy notice.

### CLI: complete `--output-format` coverage (#389)

- Structured report commands (`backend targets`/`formats`, `rule validate`, `pipeline resolve`/`diff`, `config validate`/`show`/`path`, and the existing eval/lint/fields/report family) honor `json`/`ndjson`/`table`/`csv`/`tsv` through a shared renderer backed by the `csv` crate.
- `backend convert` emits one NDJSON query record per line for `--output-format ndjson`; table/csv/tsv warn and keep raw query text.
- AST commands (`rule parse`/`condition`/`stdin`) warn and fall back to JSON for table/csv/tsv instead of silently ignoring the selector.
- Fixed products (`rule reverse`, `rule draft` YAML, `rule migrate-sources`, `engine tap`, `engine daemon`, `mcp serve`, `config init`/`reload`) keep their wire format and emit a standardized unsupported-format warning when an incompatible selector is set.
- `config validate`/`show` local `--format` wins over global `--output-format` with a precedence warning when both are set.
- CI runs `scripts/output-format-smoke.sh` against a full-featured binary to keep the per-command contract from drifting.

### rstix: TAXII collection ingest (`taxii-store` feature) (#387)

- **`taxii-store`:** meta-feature (`taxii` + `store`).
- **`ingest_collection`** / **`ingest_collection_with_bundle_id`:** paginated fetch with per-page `StixStore::import_objects` (bounded memory); merged `ImportReport` with final ref audit against the store.
- **`IngestError`:** wraps `TaxiiError` and `StoreError`.
- **TAXII capability checks:** with `CapabilityPolicy::Enforce`, collection `media_types` may include `application/taxii+json` or STIX 2.1 types; absent `media_types` defaults to `application/stix+json` (TAXII §5.2.1); API Root `max_content_length` must be a JSON integer > 0 (strict parse, no string coercion).
- **`StixStore::import_bundle`:** unresolved refs are reported only when the target id is missing from both the imported bundle and the store (incremental TAXII ingest).

### rstix: TAXII DANE DNSSEC validation (`taxii` feature) (#381)

- **`TaxiiClientConfig::dane_require_dnssec`:** default `true` when `ServerTrustPolicy::Dane`; DNSSEC-validates TLSA prefetch and SRV discovery (TAXII §8.5.2 SHOULD). Set `false` for unsigned lab DNS only.
- **`DnsLookupOptions`:** `validate_dnssec` on `resolve_*_with_options` helpers (default `false` for standalone calls).

[v0.20.0...v0.21.0](https://github.com/timescale/rsigma/compare/v0.20.0...v0.21.0)

## [0.20.0] - 2026-07-22

**TL;DR**
RSigma v0.20.0 is the "intermediate representation, reverse conversion, and rstix STIX closure" release: a new HIR crate becomes the compile and convert backbone, SIEM queries convert back to Sigma YAML, `rstix` gains a TAXII 2.1 client alongside graph, marking, and store modules, and the schema classifier learns the major cloud log sources.
* Intermediate representation: a new `rsigma-ir` HIR crate with `lower_rule`, a serializable HIR restart cache, and opt-in optimization passes, with `rsigma-eval` compile and the `rsigma-convert` `Backend` trait now IR-native end to end while backend output stays byte-identical (#360, #362, #363, #364, #368, #370).
* Reverse conversion: a pluggable framework that parses a SIEM query dialect into the IR, raises it to a Sigma rule, and emits canonical YAML, with Elastic Lucene as the reference frontend, exposed through `rsigma rule reverse` and the MCP `reverse_convert` tool (#348, #371).
* `rstix` threat intel: an async TAXII 2.1 client with mTLS, pagination, auth, and resilience (#373); spec-exact STIX 2.1 closure with graph traversal, TLP marking resolution, and an object store (#327); and serde-gated wire-format validator dependencies (#352), thanks to @SecurityEnthusiast.
* Detection routing: a built-in cloud schema signature bundle covering AWS CloudTrail and VPC Flow, Azure, GCP, Microsoft 365, GitHub, Okta, OneLogin, Kubernetes, Docker, and osquery (#318).
* Reliability: deterministic bloom pre-filter seeding, so the per-field substring pre-filter's bit layout is stable across runs and platforms with correctness unchanged.
* Dependencies: two rolled-up Dependabot batches across the Rust workspace, CI actions, and the VS Code extension (#354, #357).

### rstix: TAXII 2.1 Client (`taxii` feature) (#373)

- **`taxii`:** async HTTP client for TAXII 2.1 endpoint groups (discovery, API Root, collections, objects, manifest, versions, status). **Channels (§6) are RESERVED in the spec and not implemented.** Includes DNS SRV via `_taxii2._tcp` and `TaxiiClientConfig::dns_nameserver()` for custom resolvers.
- **Wire format:** `TaxiiEnvelope` for object exchange (not `Bundle`); `Accept` / `Content-Type: application/taxii+json;version=2.1` on every request; manifest requests also accept STIX JSON; trailing-slash URL rules; HTTPS enforced by default (`allow_insecure_http` for tests); `max_content_length` enforced before POST.
- **Pagination:** `TaxiiPaged<T>` returns page bodies plus `X-TAXII-Date-Added-First` / `Last` headers; cursor + header fallback on objects, manifest, object-by-id, and versions streams.
- **Auth:** `BearerAuth`, `BasicAuth`, `ApiKeyHeader` via `TaxiiAuthProvider`; secrets use `secrecy::SecretString` with redacted `Debug`.
- **Resilience:** `RetryPolicy` (503/429/network with backoff, honoring `Retry-After` on 503/429); full `TaxiiError` mapping including HTTP 415; optional `PreflightPolicy` for client-side permission guards.
- **mTLS:** `ClientCertificate::from_pem` and `ClientCertificate::from_pkcs12_der` (pure-Rust PKCS#12 via `p12-keystore`) embedded in `build_rustls_config`; single rustls TLS stack.
- **Live harness fixes:** DANE TLSA prefetch honors `dns_nameserver()`.
- **Tests:** `cargo test -p rstix --features taxii --test taxii_client`. Optional live harness: [`tests/taxii-live/README.md`](crates/rstix/tests/taxii-live/README.md) (TLS, mTLS, PKCS#12 mTLS, SRV, TLS 1.3, DANE).
- **Conformance:** TLS 1.2+, required success `Content-Type`, strict pagination headers, RFC 2782 SRV weighted selection, HTTP 416 stream recovery, HTTP `Date` clock skew for `added_after`, `WWW-Authenticate` parsing, API Root/collection capability checks, POST auto-poll (`PostSubmitPolicy`), optional SPKI pinning and DANE (`ServerTrustPolicy`), `TaxiiDiscovery::default_api_root()`, optional `StatusDetail.version`.

### Reverse conversion: SIEM queries to Sigma YAML (#348, #371)

A pluggable reverse-conversion framework, the mirror of the forward `Backend` engine: a query dialect is parsed into the intermediate representation, raised to a Sigma rule, and emitted as YAML. Elastic Lucene ships as the reference frontend.

- **`rsigma-parser`:** new `emit_rule_yaml` / `emit_collection_yaml`, the inverse of `parse_sigma_yaml`. The emitter is a deterministic canonical form (named detections, logsource custom fields, and custom attributes are sorted), reconstructs `field|modifier` keys, escapes literal wildcards in values while leaving `re`/`cidr`/`fieldref` values raw, and renders the condition from `ConditionExpr`. An empty logsource is emitted as `{}` so it re-parses.
- **`rsigma-ir`:** new `raise_rule` (`IrRule` to `SigmaRule`), the inverse of `lower_rule`: it reconstructs the modifiers each `IrMatcher` variant implies, collapses homogeneous value lists, keeps conditions selector-preserving, and rejects numeric dynamic-source references. The canonical `ir_pattern_to_sigma` moved here (re-exported from `rsigma-convert`).
- **`rsigma-convert`:** new `reverse` module: a `Frontend` trait plus a `QueryDialect` table drive a shared tokenizer and precedence-climbing boolean parser, and `assemble_rule` turns a boolean tree of leaves into named Sigma selections and a condition (AND-merged selections, same-field OR value lists, negated branches as filters). `reverse_collection` converts a batch, collecting per-query errors. The `LuceneFrontend` parses the Lucene / Elasticsearch `query_string` subset (`field:value` with wildcards, quoted phrases, `/regex/`, `[a TO b]` / `{a TO b}` ranges, comparison shorthand, `field:(a OR b)` groups, `_exists_`, keyword terms, and `AND`/`OR`/`NOT` with grouping) and rejects boosting, fuzzy/proximity, and non-numeric ranges with a structured error.
- **`rsigma` CLI:** new `rsigma rule reverse --from <dialect>` (a single entry point for every dialect, mirroring `backend convert --target`) reads queries from an inline argument, from `--file` (repeatable, files or directories: each file is one query, a directory contributes every query file it holds), or from stdin, takes `--title`/`--id`/`--level`/`--status` and `--logsource-*` hints a query cannot carry, and prints Sigma YAML (or writes it with `-o`; a directory `-o` receives one `<name>.yml` per query, batch runs title each rule from its file name). Each emitted rule is parsed back before printing, so a rule that would not round-trip never reaches the operator.
- **`rsigma-mcp`:** new `reverse_convert` tool (with a `dialect` parameter) exposes reverse conversion over MCP, returning the drafted YAML or an error envelope for inexpressible constructs (13 tools total).

### Deterministic bloom pre-filter seeding

The engine's per-field substring bloom pre-filter seeded its hasher from ahash's runtime RNG, so its exact bit layout, and therefore which non-matching values landed as false positives, varied across process runs (surfacing as a flaky `bloom_index` unit test). The filter now uses fixed seeds and is deterministic across runs and platforms. Correctness is unchanged: the bloom only ever over-approximates, never producing a false negative, regardless of seed.

### Intermediate representation crate and IR-backed compile (#360, #362, #363, #364, #368, #370)

- **`rsigma-ir`:** new sync-only crate with HIR types (`IrRule`, `IrDetection`, `IrMatcher`, `IrCondition`, `IrCorrelation`, `IrFilter`) and `lower_rule` / `lower_*` that resolve modifiers before eval. Quantified selectors are preserved so evaluation stays count-based. The matcher model is faithful and lossless: string matches keep a wildcard-aware, original-case `IrPattern` and encoding modifiers stay explicit as `IrEncoding` steps, so lowering never lowercases, compiles regexes, or expands encodings.
- **`rsigma-eval`:** `compile_rule` routes through `lower_rule` → `compile_to_compiled`, which performs the physical work (lowercasing, regex/aho-corasick, encoding expansion). Public physical API (`CompiledRule`, `evaluate_rule`, `Engine`) is unchanged.
- **`rsigma-ir` HIR cache:** all HIR types derive `serde::{Serialize, Deserialize}` (and the embedded `rsigma-parser` types gained `Deserialize`), so a lowered rule set round-trips. A new `cache` module serializes a slice of `IrRule` to a versioned, self-describing blob (a `HirCacheHeader` with `HIR_SCHEMA_VERSION` plus the rules) via `encode_rules` / `decode_rules`, with `to_json` for a debug export. `decode_rules` version-checks the header before decoding the rules. CBOR is the binary format because the embedded `LogSource`'s `#[serde(flatten)]` map has an unknown length that fixed-layout encoders reject.
- **`rsigma-eval` restart cache:** `Engine::save_hir` / `Engine::load_hir` persist and reload the engine's lowered rules through the HIR cache, so a warm start skips parse, pipeline, and lowering. The engine retains the post-pipeline HIR for rules added via the parsed-rule paths; filter injections and precompiled rules are not captured, so re-apply filters after `load_hir`.
- **`rsigma-ir`:** opt-in, semantics-preserving HIR optimization passes in `optimize`: `flatten_condition` (merge nested same-kind boolean groups, collapse `Not(Not)`, unwrap single-child groups, drop idempotent duplicate siblings), `eliminate_dead_detections` (prune detections no condition can reference, honoring `them`/glob selector patterns and recursing into `Conditional`), and `common_subexpressions` (a non-mutating report of repeated detection items). `optimize_rule` runs the structural passes in order. The passes are not run by the default eval or convert paths, so compiled-matcher behavior and byte-identical backend output are unchanged; a differential test confirms each pass preserves the match decision and the set of matched selections and fields.
- **`rsigma-convert`:** the `Backend` trait is IR-native end to end. A rule is lowered to `IrRule` once and both detection and condition walks run over the HIR (`convert_rule_via_ir` → `convert_ir_detection` / `convert_ir_detection_item`). Value leaves take the faithful HIR (`convert_field_str` over `IrStrOp` + wildcard-aware `IrPattern`, `convert_field_regex` with `RegexFlags`, `convert_field_compare_op` with `CompareOp`, `convert_keyword_str` / `convert_keyword_num`) instead of `SigmaString` / `Modifier`, so a backend never touches `rsigma-parser` to emit a value match. PostgreSQL, LynxDB, and Fibratus golden outputs are byte-identical.

### Dependency bumps (#354, #357)

Rolls up the open Dependabot PRs into a single merge. Rust (workspace `Cargo.lock` and `fuzz/Cargo.lock`): `bytes` 1.12.0 to 1.12.1 (#322), `regex` 1.12.4 to 1.13.1 (#326, #319), `jsonschema` 0.46.9 to 0.48.1 (#325), `rmcp` 2.1.0 to 2.2.0 (#323) with a co-required `sse-stream` 0.2.3 to 0.2.4 bump (`rmcp` 2.2.0 calls the renamed `SseStream::from_bytes_stream` API), and the `patch-updates` group (#356) `daachorse` 3.0.2 to 3.0.3 plus `uuid` 1.23.4 to 1.23.5. `rsigma-parser` Cargo.toml pins for `yamlpath`/`yamlpatch` move from `1.25` to `1.26` (lockfile already on 1.26.1; `yamlpath` 1.27.0 is held back until `yamlpatch` publishes a matching release). CI (all repinned by commit SHA, batched via the `actions-updates` group, #324, #355): `taiki-e/install-action` v2.82.8 to v2.83.2, `github/codeql-action/upload-sarif` v4.36.3 to v4.37.0, and `actions/setup-node` v4.4.0 to v6.4.0. VS Code extension: `typescript` 6.0.3 to 7.0.2 (#321) and `@types/node` 26.1.0 to 26.1.1 (#320). Held back: `rusqlite` 0.39 to 0.40.1 (#234) on MSRV 1.88.

### rstix: serde-gate wire-format validator dependencies (#352)

- **Wire MUST at parse (DD-DM-001):** STIX §6.4 / §6.5 / §6.15 require well-formed `domain-name`, `email-addr`, and `url` values; rstix rejects malformed values at default `serde` parse rather than accepting them and reporting later. Documented in [`crates/rstix/README.md`](crates/rstix/README.md#dd-dm-001--wire-must-at-parse).
- **`idna`, `url`, `email_address`, `base64`, `encoding_rs`:** optional deps enabled by the `serde` feature (`base64` also under `pattern`); `--no-default-features` builds omit them. Default `serde` parse still enforces **DD-DM-001** unchanged.
- **`pattern` implies `serde`:** Pattern Engine evaluation uses `Bundle`, `StixObject`, and typed SCO/SDO types that live behind the `serde` feature; `--no-default-features --features pattern` now compiles. CI adds a lean-feature matrix for `--no-default-features` on `rstix`.

### rstix STIX 2.1 spec-exact closure with Graph + Marking + Store (`graph`, `marking`, `store` features) (#327)

- **Wire MUST at parse (Decision A):** `domain-name`, `email-addr`, and `url` values use IDNA / RFC 5322 / RFC 3986 validation at the default `serde` boundary (`idna`, `email_address`, `url` are required dependencies).
- **SCO `*_enc` (§3.1 / §3.9.1):** IANA charset validation and `_enc`-without-base pairing on spec-defined `file.name_enc` and `directory.path_enc`, plus any `_enc` keys in `common.extra`; negative fixtures in `tests/fixtures/spec/sco/`.
- **Spec-audit closure:** observed-data deprecated `objects` with embedded SRO; standalone unknown top-level keys via `common.extra`; granular selector semantics, language-content nested rules, STIX-W0031, and location ISO 3166 / region-ov via `Bundle::validate()`.
- **Serialization conventions:** wire-facing JSON property bags use `BTreeMap` (stable key order for strict round-trip and JCS); internal STIX-id indexes use `HashMap`, aligned with PR #213 review (`ExtensionMap`, `LanguageContent.contents`, `common.extra`).
- **Language-content (§7.1.1):** recursive object mirroring, `""` list placeholders, unknown target fields silently ignored (no advisory).
- **Granular markings:** selector resolution on custom object wire JSON; custom objects validated in the pipeline schema phase.
- **Email-message (§6.6):** RFC 2047 encoded-word decoding on ingest for header string fields.
- **Encryption algorithm:** pipeline `property_types` check aligned to SHOULD warning (`W0010`), matching `Bundle::validate()`.

Adds three independent modules for Graph + Marking + Store:

**Graph** (`graph` feature):

* **`StixGraph::from_bundle`:** indexes SRO `relationship` edges and all typed `_ref` / `_refs` properties (including nested SCO extension refs); duplicate object ids rejected with `GraphError::DuplicateObjectId`.
* **`EdgeTraversal`:** plan-style chain: `from(id).out_edges_matching(pred).targets_as::<T>()`.
* **`RelationshipExpander`:** multi-hop expansion from any start node (`expand_from`) or an [`IndicatorId`](core::IndicatorId) (`expand_from_indicator`); collects identity, infrastructure, indicator, malware, threat-actor, campaign, attack-pattern, course-of-action, and vulnerability summaries.
* **`SroEdgePayload`:** typed access to underlying `relationship` or `sighting` SRO on graph edges; sighting edges indexed with type `"sighting"`.
* **`in_refs` / incoming SRO traversal:** bidirectional graph walking on SRO and inlined ref edges.
* **`model/ref_paths`:** path-aware ref inventory shared with bundle ref validation.

**Marking** (`marking` feature):

* **`TlpV2Level`:** all five predefined TLP 2.0 UUIDs; `TLP:AMBER+STRICT` vs `TLP:AMBER` with distinct `permits_disclosure`.
* **`MarkingResolver`:** `effective_for_object` (most restrictive), `effective_for_property` / `effective_for_selector` (granular selectors with JSON path resolution), `permits_disclosure(audience)`, and `EffectiveMarking::language_tags` for granular language markings.

**Store** (`store` feature):

* **`StixStore`** trait (object-safe) + **`MemoryStore`** with versioned SDO/SRO storage, full-text search index, `delete`, and `export_bundle`.
* **`FsStore`** (`store-fs` feature): filesystem-backed durability with JSON object files under a store root.
* **SCO asserted-id preservation:** store key is source id; UUIDv5 fingerprint reported via **`FingerprintConflict`** in **`ImportReport`**.
* **`StixQuery`** builder for typed store queries with pagination (`QueryCursor` / `next_cursor`), type-indexed scans, **`text_search`**, SCO content updates, and `StoreError::InvalidQuery` for out-of-range cursors.

### Cloud Schema Signature Bundle (#318)

Built-in schema signatures cover AWS CloudTrail (`aws_cloudtrail`), AWS VPC Flow Logs (`aws_vpcflow`), Azure Activity/SignIn/Audit logs (`azure_activitylogs`, `azure_signinlogs`, `azure_auditlogs`), GCP Cloud Audit (`gcp_audit`), Microsoft 365 unified audit log (`m365_audit`), GitHub Audit (`github_audit`), Okta System Log (`okta_system_log`), OneLogin (`onelogin_events`), Kubernetes audit (`k8s_audit`), Docker events (`docker_events`), and osquery (`osquery_result`). Each signature uses multi-field markers (high specificity, no misfires) and implies a SigmaHQ taxonomy-compatible `product`/`service` logsource for conflict-based pruning. Off-taxonomy sources (k8s, docker, osquery) ship as `logsource.custom` dimensions to stay within the no-blessed-vocabulary line, and AWS VPC Flow Logs ships as `product: aws` plus `custom: {source: vpcflow}`. A `gcp_audit.yml` pipeline strips the `data.` prefix that SigmaHQ's `gcp.audit` rules use (`data.protoPayload.*`) so they match native Cloud Logging events (`protoPayload.*`). Per-source golden fixtures (`test_event.json` + `expected_classification.yaml`) with a walk test, an end-to-end GCP routing test, and specificity-ordering unit tests guard correctness and prevent regressions. A new cloud collection recipes guide covers Vector, OTel, and Fluent Bit configs per source.

[v0.19.0...v0.20.0](https://github.com/timescale/rsigma/compare/v0.19.0...v0.20.0)

## [0.19.0] - 2026-07-13

**TL;DR**
RSigma v0.19.0 is the "secured daemon control plane and shipped threat-intel library" release: the daemon API gains authentication, granular RBAC, and an audit trail, detection authoring grows rule drafting and schema discovery, `rstix` completes its validation pipeline and pattern engine and ships to crates.io, and the documentation moves to a new docmd site on rsigma.io.
* Daemon API security and governance: opt-in bearer-token authentication with `resource:action` RBAC and anonymous permission grants (#304), plus an append-only control-plane audit trail persisted in the state database (#307).
* Detection authoring: draft a complete Sigma rule from exemplar events (#286), mine ranked candidate schema signatures from unknown events (#285), and schema and logsource routing v2 with richer signatures and schema-derived logsource pruning (#277).
* `rstix` threat-intel library: STIX pattern evaluation, canonical printer, and Indicator wiring (#276, #296); a validation pipeline taken from scaffold to all twelve checks to a conformance corpus (#297, #298, #315); and the crate now publishes to crates.io (#316), thanks to @SecurityEnthusiast.
* WASM: an ABI version 1 contract and a JavaScript-free `wasm32-unknown-unknown` build for `rsigma-parser` and `rsigma-eval` (#306).
* Dynamic sources: `http` sources can send a request body (#310), copy-paste disposition source recipes for TheHive, Jira, and GitHub Issues (#311), and pipeline-embedded `sources:` blocks are removed in favor of standalone source files (#293).
* Integrations: the MCP `convert_rules` tool can delegate to sigma-cli for the pySigma backend set (#290).
* Documentation: migrated to docmd with search on rsigma.io and refreshed branding (#312, #313, #314).
* Cleanup and performance: the deprecated flat CLI aliases are removed (#292), and the benchmark suite is refreshed with four new suites (#291).
* Fixes and dependencies: de-flaked the Windows schema-observer and macOS TLS end-to-end tests (#305, #295), and two rolled-up dependency bumps (#289, #308).

### Publish rstix to crates.io (#316)

The `rstix` STIX 2.1 library now ships as part of the release. `publish.yml` publishes it to crates.io alongside the other workspace crates (it has no workspace dependencies, so it needs no index-wait), `docs.rs` builds it with all features so the `pattern` and `validate` surfaces are documented, and the weekly fuzz workflow schedules the `fuzz_stix_pattern` target next to the existing rstix parse and validate fuzzers. The crate README and the library docs page are refreshed for the crates.io landing page and link to `docs.rs/rstix`.

### rstix Validation Pipeline: conformance corpus and diagnostic coverage (`validate` feature) (#315)

Closes Validation Pipeline conformance work for phases 1-4:

* **Per-code coverage:** `tests/validate_diagnostic_coverage.rs` asserts one integration case per `DiagnosticCode::ALL` entry (39 codes).
* **Conformance corpus:** `validate_conformance.rs` gates `conformance/` plus `validation/bundle-*.json` negatives under `interop_strict`.
* **Parse bridge:** all `ParseError` variants and mapped `ModelError` messages emit structured diagnostics; model invariants use tagged serde payloads (`model/serde_error.rs`) so validation never downgrades to `STIX-E0001` (reserved for JSON syntax/EOF).
* **Wire-format validators:** lightweight checks at parse; strict IDNA / RFC 5322 / WHATWG checks gated behind `validate` (optional `idna`, `email_address`, `url` deps) as pipeline `STIX-I0002` findings.
* **Model mapping:** exhaustive `ModelError` → `STIX-E/W/I/H` code mapping in `validate/model_mapping.rs`.

### Docmd site branding (#314)

The docmd plugin copies `assets/rsigma-logo.png` into the published site at build time, trims transparent padding with sharp, and writes a square favicon PNG. The sidebar shows the trimmed mark with an RSigma text label styled for light and dark themes.

### Docs site search on rsigma.io (#313)

Build the docmd site with base `/` and canonical URL `https://rsigma.io/` so the search client loads `search-index.json` from the site root. The previous `/rsigma/` base matched the old GitHub Pages project path but broke search after the custom domain went live.

### Documentation site migrated to docmd (#312)

Replaces MkDocs Material with [docmd](https://docs.docmd.io/) for the published docs at `https://timescale.github.io/rsigma/`. The whole docmd project is self-contained under `docs/` (config, `package.json`, local plugin, assets, and Markdown under `docs/content/`). `docs/docmd.config.js` carries the reorganized navigation (User Guide grouped into Author/Test, Deploy/Detect, Alert/Respond, Measure/Hunt, Operate, and Integrate sub-categories; Benchmarks under Reference; Editors/Ecosystem under Integrations; Release Notes/Contributing/Security under Project) and defaults to dark mode. A local `docmd-plugin-rsigma` plugin preserves Cargo.toml-synced version, MSRV, and lint-count macros and the inlining of root CHANGELOG/CONTRIBUTING/BENCHMARKS/SECURITY, and strips docmd's site-root `<base>` tag so the project subpath resolves correctly. MkDocs-specific syntax (`!!!` admonitions, Material grid cards) is converted to docmd callouts and card grids. CI builds from `docs/` with `npm run docs:build` and `npm run docs:validate` via SHA-pinned first-party GitHub Actions.

### Disposition source recipes (docs) (#311)

A new [Disposition Source Recipes](https://timescale.github.io/rsigma/guide/disposition-recipes/) guide with copy-paste `--disposition-source` configs that pull analyst verdicts from TheHive, Jira, and GitHub Issues into the triage feedback loop. Each recipe is one HTTP dynamic source with a jq `extract` that reshapes the case system's API response into disposition records, plus its verdict mapping, `${ENV_VAR}` auth, and the identity round-trip and idempotency reasoning. The three sources files are committed as test fixtures and their extracts run against canned API responses in CI, so the documented recipes cannot silently drift from what the ingest path accepts. Docs-only beyond the fixture test; no engine or daemon change.

### Request body for `http` dynamic sources (#310)

The `http` dynamic-source type gains an optional `body` field, sent verbatim after `${VAR}` environment expansion, so a source can poll a query API that requires a request body (GraphQL, an Elasticsearch/OpenSearch `_search`, TheHive 5's `/api/v1/query`). A source with a `body` and no explicit `method` defaults to `POST`; an explicit `method` still wins. `Content-Type` is not inferred and should be set in `headers`. The reference documentation for `headers` is also corrected: `${VAR}` references have always been expanded from the environment at fetch time, which the field table previously said was unimplemented.

### Dependency bumps (#308)

Rolls up five open Dependabot PRs into a single merge. Rust (workspace `Cargo.lock`): `tower-http` 0.6.11 to 0.7.0 (#299), `cel` 0.13.0 to 0.14.0 (#300), `rmcp` 1.8.0 to 2.1.0 (#301), and `phf` 0.13.1 to 0.14.0 (#303); `rsigma-mcp` is migrated to the rmcp 2.x API (`Resource`, `ContentBlock`). CI (all repinned by commit SHA, batched via the `actions-updates` group, #302): `taiki-e/install-action` v2.82.4 to v2.82.7, `docker/setup-buildx-action` v4.1.0 to v4.2.0, `docker/login-action` v4.2.0 to v4.3.0, `docker/build-push-action` v7.2.0 to v7.3.0, `github/codeql-action/upload-sarif` v4.36.2 to v4.36.3, `docker/metadata-action` v6.1.0 to v6.2.0, and `actions/attest-build-provenance` v4.1.0 to v4.1.1. The `rusqlite` 0.39 to 0.40.1 bump (#234) stays held back on MSRV 1.88.

### Control-plane API audit trail (#307)

Adds an append-only audit log for control-plane mutating daemon API calls (who, what, when, outcome), persisted in the existing SQLite state database when `--state-db` is configured. Auto-enabled with a state database; optional `daemon.api.audit` config tunes retention, optional sink emission, or disables the trail. Each record stores method, matched route pattern, token name, HTTP status, timestamp, and a SHA-256 hex digest of the request body (never the body itself). Data-plane ingest and OTLP are excluded. `GET /api/v1/audit` (`audit:read`) serves paginated entries; bodies over `max_body_bytes` (default 64 KiB) get `413` and the rejected attempt is recorded. New metrics: `rsigma_audit_records_total`, `rsigma_audit_write_errors_total`.

### WASM ABI contract and build compatibility (#306)

Documents ABI version 1 for future direct `wasm32-unknown-unknown` hosts, including the linear-memory ownership model, packed status/result values, result descriptors, stable JSON error envelopes, and compatibility rules. CI builds `rsigma-parser` and `rsigma-eval` for `wasm32-unknown-unknown` with default features disabled, then instantiates a module linking them in a JavaScript-free runtime (Wasmtime) to prove it runs and carries no JavaScript imports.

- `rsigma-parser` gains a default-on `fix` feature around the source-preserving `yamlpath`/`yamlpatch` auto-fix implementation. Parsing, validation, lint diagnostics, and fix metadata remain available without it.
- `rsigma-eval` disables `rsigma-parser` default features because evaluation does not use the auto-fix implementation, uses compile-time AHash seeding only on `wasm32-unknown-unknown`, and drops `chrono`'s `wasmbind` feature on that target so the module stays host-neutral (no `wasm-bindgen`/`js-sys` imports). Native targets retain runtime-randomized hashing and the default `chrono` behavior.
- The first-party `rsigma-wasm` guest crate and published `.wasm` artifact do not ship in this change.

### De-flaked the daemon schema-observer E2E test on Windows (#305)

`SchemaObserver::observe` bumped its `events_observed` counter before recording the classification result, so the `/api/v1/schemas` snapshot (served on a different thread than event ingestion) could report `events_observed == N` while the Nth event's `classified`/`unknown` increment had not yet landed. A reader that waited on `events_observed` then read a torn snapshot with `unknown` short by one, which surfaced as a Windows CI failure in `schemas_endpoint_reports_per_schema_and_unknown_counts`. `events_observed` is now derived as `classified + unknown` inside the snapshot, so every snapshot is internally consistent regardless of thread interleaving.

### Daemon API authentication (bearer tokens + granular RBAC) (#304)

Adds opt-in bearer-token authentication with `resource:action` permissions to the daemon API. Off by default: without configuration the routes stay open as before, and `GET /healthz` / `GET /readyz` are always unauthenticated so liveness probes never need secrets.

- **Two ways to enable.** `--api-token-env <ENV_VAR>` names an environment variable holding a single full-`admin` token (the secret never appears on the command line or in YAML), or the `daemon.api.auth` config block declares named roles and per-token role assignment. The flag and the block are mutually exclusive.
- **Granular RBAC.** Every route maps to a `resource:action` permission (`silences:write`, `reload:execute`, `tap:read`, `events:ingest`, ...); the mapping fails closed, so an unmapped route requires the full `*` grant. Roles are permission sets with `*` wildcards: built-in `reader` (`*:read`), `operator` (`*:read` plus control-plane writes except reload), `ingest` (`events:ingest` only, so a log shipper's token cannot create silences), and `admin` (`*`), plus operator-defined roles (or inline per-token `permissions`).
- **Anonymous permissions.** `anonymous_permissions` grants a permission set to requests without an `Authorization` header: `["metrics:read"]` keeps Prometheus scraping token-free, `["*:read"]` protects only the mutating endpoints. A presented-but-unrecognized token is always rejected, never downgraded to the anonymous grants.
- **Secret posture.** Each token's `token_env` names an environment variable resolved once at startup (the webhook `secret_env` posture); a missing or empty variable, a duplicate token name or secret, an unknown or redefined built-in role, or a malformed permission string fails startup with a clear message. Comparison is constant-time per candidate token.
- **Failure semantics.** Missing or invalid credentials get `401` with `WWW-Authenticate: Bearer`; a recognized token without the required permission gets `403` naming the missing permission. OTLP/gRPC clients authenticate with the same `authorization` metadata and receive `UNAUTHENTICATED`/`PERMISSION_DENIED` status codes. Rejections increment the new `rsigma_api_auth_failures_total{reason}` counter and log at warn with the token name, never the secret. The established identity is attached to the request for handlers to attribute the call.
- **Docs.** New Authentication sections in the HTTP API reference (per-endpoint permission table), the security reference, and the `engine daemon` CLI page; the config template and configuration reference cover the `daemon.api.auth` block.

### rstix Validation Pipeline: all twelve checks (`validate` feature) (#298)

Implements the full validation check set behind `validate`:

* **All twelve checks:** schema, ID structure, property types, open vocabulary, pattern parse/semantic, references, cross-object semantics, extension resolution, and TLP marking computation are wired through the dispatcher (no `STIX-I0020` stubs).
* **Shared helpers:** `model_bridge`, `object_validate`, `semantic`, and `wire` modules map `ModelError` / wire JSON to pipeline diagnostics; overlapping `Bundle::validate()` findings migrate to `STIX-E/W/I` codes per DD-VP-001.
* **Pattern split:** `Pattern::parse_ast` and `Pattern::type_check_ast` expose parse-only vs type-check phases for `STIX-E0010` / `STIX-E0011`.
* **Integration tests:** validation fixtures assert `STIX-W0031`, `STIX-E0024`, `STIX-I0002`, and `STIX-W0010` through `Validator::consumer_strict()`.
* **Conformance harness hardening:** conformance tests are locked to bundled in-repo fixtures for deterministic CI (no external env override path).

### rstix Validation Pipeline scaffold (`validate` feature) (#297)

Adds the profile-based **Validation Pipeline** module behind the optional `validate` feature (implies `serde` + `pattern`):

* **`Validator` / `ValidatorBuilder`:** four named profiles (`consumer_permissive`, `consumer_strict`, `producer_strict`, `interop_strict`) and custom check selection.
* **`Diagnostic` / `DiagnosticCode` / `Severity`:** structured `STIX-E/W/I/H` taxonomy with `ValidationReport::is_valid()` (no Error-severity diagnostics).
* **Raw JSON entry:** `validate_json_str` / `validate_json_value` emit `STIX-E0001` on malformed JSON (line/column span) instead of panicking or failing only at deserialize.
* **Check dispatcher:** all twelve `ValidationPhase` variants wired; remaining check implementations follow in a later release.
* **Leniency:** `ValidationReport::is_valid()` respects profile policy (`Standard` vs `Zero` for interop); `STIX-H0001` hint taxonomy wired.
* **Type discrimination scaffold:** non-bundle JSON roots emit `STIX-E0002` with `property_path` / `fix_suggestion`; `ValidatorBuilder::with_allow_custom` and `with_parse_options` expose parse policy.
* **Stub visibility:** not-yet-implemented checks emit informational `STIX-I0020`; profile rustdoc and [`Validator::implemented_phases`] document current coverage.
* **DD-VP-001:** documents the boundary between advisory `Bundle::validate()` (`model::ValidationReport`) and `validate::Validator`.
* **`fuzz_rstix_validate_json`:** libFuzzer target over `Validator::validate_json_str`; seeds in `fuzz/seeds/fuzz_rstix_validate_json/`.

### rstix Pattern Engine: canonical printer, Indicator wiring, and pattern semantics (#296)

Adds the remaining `pattern` feature pieces for STIX indicator patterns and closes §9.6.1 evaluation semantics:

* **`Pattern::canonical` / `Display`:** AST → canonical STIX pattern string; parse → print → parse preserves semantics (§9.8 fixture round-trips).
* **`IndicatorPattern::Stix { parsed }`:** STIX indicators deserialize with `Pattern::parse(raw)` when `pattern` is enabled; invalid patterns fail at deserialize time.
* **`IndicatorPattern::evaluate` / `evaluate_observed_data`:** delegate to the parsed pattern for STIX indicators; `NonStixPattern` for YARA/Snort/etc.
* **`IndicatorBuilder`:** fluent programmatic construction of indicators (`stix_pattern`, `external_pattern`, `valid_from`, kill-chain phases); STIX patterns parse and type-check at `build()` when `pattern` is enabled; runs [`Indicator::validate`]. Design decision [DD-PE-001](docs/library/rstix.md#dd-pe-001--indicatorbuilder-validates-at-build-not-in-setters) documents why validation runs at `build()` rather than in setters.
* **`fuzz_stix_pattern`:** libFuzzer target over parse + canonical print; seeds in `fuzz/seeds/fuzz_stix_pattern/` (§9.8 fixture lines).
* **`LIKE` / `MATCHES` NFC normalization:** pattern constants and string property haystacks NFC-normalized before comparison.
* **`MATCHES` PCRE DOTALL:** regex compilation enables `.` across newlines per §9.6.1.
* **`evaluate()` with `at: None`:** non-temporal patterns accept observations without timestamps; temporal patterns still return `MissingTimestamp`.
* **Absent optional `_ref` properties:** comparisons do not match; `EXISTS` is false; dangling or non-SCO targets still return `RefResolution`.

### De-flaked the TLS misconfiguration E2E tests on macOS (#295)

`spawn_expect_failure` in the CLI test harness raced the daemon's exit against its stderr: the collection loop broke as soon as `try_wait()` saw the process gone, so when a misconfigured daemon failed fast (as `encrypted_key_password_is_rejected_with_guidance` does, the encrypted-key check being the first thing TLS init runs), the reader thread could still be holding the error line and the test asserted against empty stderr. The helper now drains the channel after reaping the child; closing the pipe ends the reader thread, so the drain terminates deterministically.

### Removed pipeline-embedded `sources:` blocks (#293)

Dynamic source declarations no longer live inside pipeline files. A pipeline that still declares an inline `sources:` block is now rejected with a hard parse error that points at `rsigma rule migrate-sources`; source declarations come exclusively from standalone `--source` files, and a pipeline only references them with `${source.<id>}`. This completes the deprecation cycle started in v0.12.0 (#135, visible-deprecated) and continued in v0.13.0 (#136, hidden from docs).

- **Library API.** `rsigma_eval::Pipeline` drops its `sources` field; `Pipeline::is_dynamic()` is now driven purely by `${source.*}` references, and `validate_source_refs` no longer takes a pipeline-local declaration set. `parse_sources` is now exported for tooling that reads a raw `sources:` block. The runtime `RuntimeEngine` gains `set_external_sources`, resolving and expanding references against the external declarations (carried across hot-reload), and `expand_includes` takes the external sources for its remote-include check.
- **Reference detection fix.** List-valued pipeline `vars` (the common `value_placeholders` shape, e.g. `malicious_commands: ["${source.cmd_list}"]`) are now correctly recognized as dynamic source references; previously only scalar var values were scanned, which the removed inline `sources:` block had masked.
- **`rule migrate-sources`** reads the inline `sources:` block directly (rather than through the now-rejecting pipeline parser) so it keeps working as the migration path.
- **Docs and tests** move to the external-only model throughout; the runtime `pipeline_deprecation` module and its stderr warning are gone.

### Removed the deprecated flat CLI aliases (#292)

The twelve flat top-level subcommands (`eval`, `daemon`, `parse`, `validate`, `lint`, `fields`, `condition`, `stdin`, `convert`, `list-targets`, `list-formats`, `resolve`) are removed. They shipped as visible-deprecated forwarders in v0.12.0 (#124), were hidden from `rsigma --help` in v0.13.0 (#125), and reach end-of-life here. Invoking a removed alias now fails with clap's `unrecognized subcommand` error and lists the available command groups. Use the noun-led groups instead: `engine eval`, `engine daemon`, `rule parse`, `rule validate`, `rule lint`, `rule fields`, `rule condition`, `rule stdin`, `backend convert`, `backend targets`, `backend formats`, and `pipeline resolve`. The per-alias forwarding dispatch and the stderr deprecation warning are gone; the group enums remain the single source of truth for every argument.

### Benchmark refresh and two new suites (#291)

Reran every benchmark suite on current main (Apple M4 Pro, 2026-07-05) and rewrote `BENCHMARKS.md` from the results, replacing the 0.9.0-era figures and their freshness disclaimer. The refreshed doc now also covers suites that existed but were never documented: the bloom prefilter rejection sweep, logsource pruning, and result serialization.

* **New `schema` bench (`rsigma-eval`)** measures per-event `SchemaClassifier::classify` cost against the built-in signature set (early match, mid-list match, full-scan unknown, and the ambiguity-aware variant): 216-548 ns per event, so `--schema-routing` and `--observe-schemas` are effectively free at pipeline throughputs.
* **New `enrichment` bench (`rsigma-runtime`)** measures the CPU-only floor of the post-evaluation enrichment pipeline with the `template` primitive over 1,000-result batches at one and four enrichers (~0.6-0.9 us per result per enricher).
* **New `array` bench (`rsigma-eval`)** measures the `sigma-version: 3` array-matching paths against a flat-field baseline: implicit any-member matching, `[any]`/`[all]` object scopes at varying lengths and match positions, and positional indexing. Cost is linear in member count (~35-60 ns/member non-firing, ~110-250 ns/member firing, since the fan-out collects every matching member); positional indexing is O(1).
* **New `routing` bench (`rsigma-eval`)** measures end-to-end `--schema-routing` dispatch (classify, route, evaluate on the per-schema engine) over a mixed ECS/Sysmon/unknown stream against a single unrouted engine, separating the sub-microsecond dispatch cost from the real matching work the pipeline-mapped engines do.
* **New `input_formats` bench (`rsigma-runtime`, `--features logfmt,cef,evtx`)** completes the format matrix: logfmt (631K events/s), CEF (527K events/s) through the `LogProcessor` pipeline, and `EvtxFileReader` binary parsing over the `security.evtx` fixture (195K records/s).
* **New `otlp` bench (`rsigma-runtime`, `--features otlp`)** measures `logs_request_to_raw_events`, the OTLP ingest-side flattening of an `ExportLogsServiceRequest` into engine events: a flat ~2.3 us per record independent of batch size.
* **New `runtime_observe_fields` group** in the `runtime_throughput` bench measures the `--observe-fields` hot-path overhead: ~0.3 us per event on seven-key JSON events.
* **Fixed the `dynamic_pipelines` bench**, which panicked since `load_rules` gained fail-closed dynamic-source re-resolution: the engine-build and reload benchmarks now run inside the tokio runtime context they require.

### MCP sigma-cli delegation: reach the pySigma backends from `convert_rules` (#290)

Extends the native-first sigma-cli delegation that `rsigma backend convert` gained in #241 to the MCP server: when `rsigma mcp serve` runs with the new `--allow-sigma-cli` flag (config key `mcp.allow_sigma_cli`), the `convert_rules` tool delegates any target without a native backend to an installed [sigma-cli](https://github.com/SigmaHQ/sigma-cli), so an agent can convert to `splunk`, `elasticsearch`, `kusto`, `qradar`, `loki`, and the rest of the pySigma backend set. The `rsigma_convert` library API stays native-only by design.

- **Off by default.** Delegation spawns a subprocess, a category change from the server's pure in-process posture, so it is opt-in for both stdio and HTTP. With delegation off, an unknown target keeps returning the structured error, now extended with a hint that `--allow-sigma-cli` unlocks the delegated targets.
- **Hardened.** Delegated `path` and file-based `pipelines` inputs are canonicalized and confined to `--rules-dir` when one is configured (a path that escapes it is refused), inline `yaml` is staged through a private temporary file, the subprocess is spawned with `kill_on_drop` under a 60-second timeout, and at most two delegations run concurrently.
- **Envelope.** A delegated result carries `engine: "sigma-cli"`, the per-line `queries` split the CLI's JSON envelope uses, a verbatim `raw` field (the faithful copy for multi-line output formats such as Loki `ruler`), and `warnings` with sigma-cli's zero-exit stderr. A missing sigma-cli returns `ok: false` with install guidance.
- **Discovery.** `list_backends` appends the installed sigma-cli targets (flagged `engine: "sigma-cli"`, shadowed native names excluded) when delegation is enabled, mirroring `backend targets` on the CLI; native entries gain a matching `engine: "native"` flag.
- **Shared helper (public API changes).** The delegation helper moved from `rsigma-cli` into a new feature-gated `rsigma_convert::sigma_cli` module (std-only, no new dependencies) with a `classify_output` outcome classifier, so the CLI and the MCP server share one flag mapping and cannot drift; CLI behavior is unchanged. `RsigmaMcp::new` gains a third `allow_sigma_cli: bool` parameter.

### Dependency bumps (#289)

Rolls up the open Dependabot PRs into a single merge, regenerating the lockfiles against current `main` rather than replaying stale lockfile bases, then refreshes everything else `cargo update`, `npm update`, and the docs pins had pending. Rust (workspace `Cargo.lock`): `similar` 2.7.0 to 3.1.1 (#282, a major bump also reflected in `crates/rsigma-cli/Cargo.toml`), `bytes` 1.11.1 to 1.12.0 (#283), `yamlpath` 1.25.2 to 1.26.1 (#284), `cmov` 0.5.3 to 0.5.4 (#288), and the `patch-updates` group (#281) `log` 0.4.33, `uuid` 1.23.4, `rustls` 0.23.41, `env_logger` 0.11.11 plus `time` and `jsonschema`; a follow-up full `cargo update` regenerates both the workspace and `fuzz/Cargo.lock` to the latest MSRV-compatible set, notably `aws-lc-rs` 1.17.1, `bitflags` 2.13.0, `dashmap` 6.2.1, `env_filter` 2.0.0, `jiff` 0.2.31, `jsonschema` 0.46.9, `rmcp` 1.8.0, `shlex` 2.0.1, `time` 0.3.53, `tree-sitter` 0.26.10, `zerocopy` 0.8.52, and the zizmor crate family (`subfeature`, `tree-sitter-iter`, `yamlpatch`, `yamlpath`) 1.26.1. CI (all repinned by commit SHA, batched via the `actions-updates` group, #280): `actions/cache` v5.0.5 to v6.1.0, `actions/setup-python` v6.2.0 to v6.3.0, `taiki-e/install-action` v2.82.0 to v2.82.4, and `zizmorcore/zizmor-action` v0.5.6 to v0.5.7. VS Code extension: `vscode-languageclient` 10.0.0 to 10.0.1 (#278) and `@types/node` 25.9.3 to 26.0.1 (#279), then an `npm update` pass brings the lockfile to `vscode-languageclient` 10.1.0 and `@types/node` 26.1.0; `tsconfig.json` gains an explicit `"types": ["node"]` because TypeScript 6 no longer resolves the Node globals implicitly with this configuration. Docs build (`docs/requirements.txt`): `pymdown-extensions` 11.0.1, `mkdocs-section-index` 0.3.12, `mkdocs-git-revision-date-localized-plugin` 1.5.3, `mkdocs-rss-plugin` 1.19.0, `mkdocs-llmstxt` 0.5.0, and `mkdocs-redirects` 1.2.3, verified with `mkdocs build --strict`. The `rusqlite` 0.39 to 0.40.1 bump (#234) stays held back: it still pulls `libsqlite3-sys` 0.38.1, whose build script needs the `cfg_select!` macro that is unavailable on the pinned MSRV (1.88.0).

### Rule drafting from logs (#286)

Turns exemplar events into a complete draft Sigma rule, the detection-authoring sibling of schema signature discovery: feed the malicious or noteworthy events (optionally contrasted against a baseline corpus of normal traffic) and get back paste-ready standard Sigma YAML to review, edit, and commit. The tool proposes, a human decides; metadata stays as explicit `TODO` placeholders.

* **Drafting core:** a new `rsigma_eval::rule_draft` module profiles every field across the exemplars, drops volatile fields (timestamp-shaped names and values, UUID/GUID shapes, per-event counters, high-entropy unique values), scores the survivors by value stability times baseline rarity, infers a value form and modifier per field (plain equals, OR value list, `endswith`/`startswith` from a shared path tail/prefix, `contains`/`contains|all` from shared tokens with a minimum token length and baseline-generic rejection), escapes literal Sigma wildcards in observed values, splits exemplar variants into `selection_*` groups with `1 of selection_*` when the split is earned, and infers the logsource from the built-in schema classifier (a shared Sysmon EventID maps to its Sigma category). The core is pure and deterministic: the rule `id` is caller-supplied and repeated runs are byte-identical.
* **Verified before emitted:** the draft is parsed and compiled through the real evaluation engine and must match every exemplar (fields that break the match are dropped, bounded by a minimum-field floor; below it the command errors instead of emitting an over-broad rule), the lint catalogue runs over the YAML with findings surfaced as warnings, and the baseline hit count and rate are reported as the estimated false-positive rate.
* **`rule draft`:** the offline command: exemplars via inline JSON, `@file` NDJSON, `@file.evtx` (with the `evtx` feature), or stdin, plus `--baseline @file`. Flags: `--max-fields`, `--min-prevalence`, `--include-field`/`--exclude-field`, `--logsource-category`/`--logsource-product`/`--logsource-service`, `--title`, `--skip-baseline-eval`, and `--emit yaml|report` (default `yaml` prints the rule with the field report on stderr; `report` renders the full analysis through the global output formats). The UUIDv4 `id` is generated at the CLI layer.
* **Docs:** a new `rule draft` CLI page and a Drafting Rules from Logs guide, including the schema-native note: the draft uses the exemplars' native field names, so evaluate it without a mapping pipeline.

### Schema signature discovery (#285)

Turns the unknown-schema signal the schema tooling surfaces into ranked candidate declarative signatures, so operators stop hand-writing every signature from scratch. Pure-Rust, glass-box mining (clustering plus discriminative feature selection); the output is the same `schemas:` YAML the classifier already consumes, so every proposed predicate is human-readable and reviewable. Additive and opt-in throughout; no black-box model, and nothing is applied automatically.

* **Mining core:** a new `rsigma_eval::schema_discovery` module clusters unrecognized events by field-key shape, selects the fields (and low-cardinality, non-sensitive values) that discriminate each cluster with a value-based diversity guard and cardinality-weighted scoring, validates proposals against the built-ins, and renders a paste-ready `schemas:` block that round-trips through `parse_schema_signatures`.
* **`engine discover-schemas`:** an offline command that mines a JSON/NDJSON corpus (excluding events an existing built-in or `--schema-config` signature already recognizes) and prints ranked candidates plus the YAML. Flags: `--schema-config`, `--min-support`, `--similarity`, `--max-candidates`, `--max-predicates`, `--no-value-markers`, `--emit yaml|report`, and `--dry-run` (reclassify the corpus with the proposals loaded and report the before/after per-schema counts).
* **Live daemon surface:** a new `--discover-schemas` flag (implies `--observe-schemas`) enables a separate, redacted, keys-only sampler of unrecognized events, and `GET /api/v1/schemas/suggestions` mines it into presence-only candidate signatures. A new `rsigma_unknown_schema_clusters` gauge tracks how many distinct schemas discovery would propose, refreshed cheaply via a clustering-only count so `/metrics` and `GET /api/v1/schemas` never re-run the full mining pipeline. `DELETE /api/v1/schemas` resets the observer and refreshes the capped discovery sample without a restart. The shipped `unknown_shapes` semantics are unchanged.
* **Docs:** a new `engine discover-schemas` CLI page and schema-routing guide section, plus updates to the daemon CLI, HTTP API, and metrics references.

### Docs

* Added [Rustinel](https://github.com/Karib0u/rustinel), an open-source cross-platform endpoint detection engine, to the `Built with RSigma` section on the docs home page. Rustinel ships RSigma as an opt-in Sigma backend alongside its built-in matcher.

### Schema and logsource routing v2 (#277)

Extends the shipped schema routing and logsource-aware evaluation with richer signatures, schema-derived logsource correctness, authoring tooling, and hardening. All additive and opt-in; existing schema configs and `--logsource-*` invocations behave identically.

* **Schema-derived logsource pruning:** a recognized schema now supplies an event's logsource for conflict-based pruning even when the event carries no explicit `product`/`service`/`category` field, so a Sysmon-classified event prunes Cisco/Linux rules instead of false-positive matching on a mapped field. Built-in implied logsources for the platform-locked `sysmon`, `windows_eventlog`, `ecs_windows`, and `ecs_linux` schemas, overridable per binding with a `logsource:` block. Resolved per event in `SchemaRouter` (explicit fields, then the schema's implied logsource) and fed to a new conflict-based `Engine::evaluate_pruned`.
* **ECS platform specializations and schema aliases:** built-in `ecs_windows`/`ecs_linux` signatures recognize ECS events carrying a platform marker and carry the platform for pruning, while aliasing to `ecs` so existing `ecs` bindings still match them. A general `routing.aliases` map lets an event classified as one schema route as another, so one binding covers a family of related schemas.
* **Richer signature predicates:** numeric comparisons (`gt`/`gte`/`lt`/`lte`), set membership (`in`), cross-field equality (`field_equals_field`), and recursive boolean groups (`not`/`any`/`all`) so a signature can express OR/NOT and value ranges, not only AND of string/presence forms.
* **Custom logsource dimensions:** `logsource_compatible` and `LogSourceExtractor` handle arbitrary `LogSource.custom` dimensions; the `--logsource-field-map` / `--event-logsource` flags and config block accept `custom.<name>=...` entries.
* **`engine classify` tooling:** `--explain` shows per-predicate pass/fail for the matched signature (or the closest near-miss for an unknown event), `--check` statically validates a schema config (unreachable signatures, unknown or duplicate bindings, missing pipeline files) and exits non-zero on findings, and a routing section triggers a per-event routing dry-run.
* **Hardening and visibility:** ambiguous classifications (two different-name signatures tied at the winning specificity) are surfaced in `engine classify` and the `rsigma_events_ambiguous_schema_total` counter; the schema observer samples bounded, redacted field-key shapes of unknown events; `GET /api/v1/schemas` gains `unknown_shapes` and a per-schema `routing_pruning` summary; and new `rsigma_schema_rules_eligible{schema}` / `rsigma_schema_rules_pruned{schema}` gauges plus an `engine eval` end-of-run summary report per-schema pruning.
* **Per-schema rule partitioning (gated, opt-in):** `--schema-partition-rules` (or `schema.partition_rules`) compiles each platform-locked per-schema engine with only the rules whose product can apply, cutting the N-copies memory cost. Conservative and safe by construction: the default set and any set reachable by a cross-platform schema or whose pipelines rewrite product keep the full ruleset. Off by default; validate against your corpus before enabling.
* **Docs:** a new Schema Signatures reference enumerating every predicate form and its semantics, plus updates across the schema-routing and logsource-routing guides, the classify page, and the configuration, metrics, HTTP API, and library references.

### rstix Pattern Engine: evaluation (Levels 1-3) (#276)

Adds STIX pattern evaluation to the `pattern` feature:

* **`Pattern::evaluate`:** match a parsed pattern against timestamped observations (Levels 2-3: `AND`, `OR`, `FOLLOWEDBY`, `WITHIN`, `REPEATS`, `START`/`STOP`).
* **`Pattern::matches_single`:** Level 1 shortcut for a single top-level observation against one SCO.
* **`Pattern::evaluate_observed_data`:** build `ObservationContext` from `observed-data.object_refs` and evaluate against a bundle.
* **`ObservationContext` / `TimestampedObservation`:** evaluation context with optional bundle for `_ref` dereference.
* **`Pattern::matches_single_with_bundle`:** Level 1 evaluation with optional bundle for `_ref` dereference.
* **`CustomSco`:** vendor/custom SCO types deserialize and evaluate (e.g. `x-usb-device` paths).
* **`TimestampedObservation::at`:** `Option<StixTimestamp>`; temporal patterns return `MissingTimestamp` when any observation lacks a timestamp.
* **Object-path resolver:** full §9.8 paths: extension `sections[*].entropy`, ref lists `resolves_to_refs[*].value`, `body_multipart[*].body_raw_ref.name`, `dst_ref.type`/`value`, binary `payload_bin`, `EXISTS` on registry `values`, nested custom properties.
* **`pattern::security`:** regex compile size limit (1 MiB) enforced during `MATCHES` evaluation.
* **Observed-data:** embedded SRO members in deprecated `objects` are skipped (not an error).
* **Tests:** manifest-driven SCO field coverage (`tests/pattern_eval_sco_fields.rs`, 276 cases), per-operator eval (`tests/pattern_eval_operators.rs`), every `PatternMatchError` path (`tests/pattern_eval_errors.rs`), §9.8 spec eval (`tests/pattern_spec_eval.rs`); 447 tests pass with `pattern,serde`.

Canonical printer, `IndicatorPattern::Stix { ast }` serde wiring, and `fuzz_stix_pattern` remain in the next Pattern Engine slice.

[v0.18.0...v0.19.0](https://github.com/timescale/rsigma/compare/v0.18.0...v0.19.0)

## [0.18.0] - 2026-07-01

**TL;DR**
RSigma v0.18.0 is the "post-engine alerting and detection lifecycle" release: the daemon grows an Alertmanager-style processing stage and an entity risk layer, the toolkit gains the triage, hygiene, and ADS pieces that close the detection lifecycle, content-based schema and logsource routing lands, a data-aware diagnostics toolkit ships, and `rstix` completes its STIX 2.1 data model and gains a pattern engine.
* Post-engine alert processing: an alert pipeline adds deduplication, silencing, inhibition, and incident grouping to the daemon sink path (#255); risk-based alerting scores entities and emits a risk-incident layer (#264); the webhook sink can HMAC-sign every request (#266).
* Detection lifecycle: a triage feedback loop turns analyst dispositions into a live per-rule false-positive ratio (#263); a rule hygiene report surfaces retirement and clean-up candidates (#262); optional ADS metadata gains linter enforcement and an authoring command (#261).
* Schema and logsource routing: content-based schema recognition (#245) and per-schema pipeline routing (#246), plus opt-in conflict-based logsource pruning in the evaluator (#249).
* Diagnostics: an explain-and-introspect toolkit adds detection explain, pipeline transform diff, and correlation window introspection (#270).
* Daemon transport: Unix domain socket support for the input source, output sink, and API listener (#273).
* `rstix` (threat-intel library, not yet independently releasable): completes the STIX 2.1 data model and serialization (#248, #254, #265, #268) and adds a pattern engine that parses and type-checks STIX patterning Levels 1-3 (#272), thanks to @SecurityEnthusiast.
* Fixes, security, and dependencies: jq `halt`/`halt_error` can no longer terminate the process (#247); a transitive `anyhow` bump clears RUSTSEC-2026-0190 (#271); a rolled-up dependency bump (#257); and the CI/CD guide documents `rsigma-action` (#260).

### rstix Pattern Engine: parse and type-check (Levels 1-3) (#272)

Adds the `pattern` feature to `rstix` with a hand-written lexer, recursive-descent parser for STIX patterning Levels 1-3, and an SCO schema type-checker for all 18 cyber-observable types:

* **`Pattern::parse`:** lex, parse, and type-check a pattern string; returns `PatternError` with byte offset (lex/parse) or path (type-check).
* **Grammar:** single observations, top-level `AND` / `OR` / `FOLLOWEDBY`, and Level 3 `WITHIN`, `REPEATS`, and `START`/`STOP` qualifiers.
* **Type-checker:** validates property paths (including `extensions.'…'`, `_ref.type`, dictionary dot keys, custom SCO types), comparison operators, and constant types against per-SCO schemas.
* **Tests:** STIX §9.8 fixture files under `tests/fixtures/pattern/`, acceptance test modules, gap-table regression coverage.

Evaluation, canonical printer, and `IndicatorPattern` AST wiring are **deferred** to later Pattern Engine work (documented in `crates/rstix/README.md` and `docs/library/rstix.md`).

### Unix domain socket support for the daemon (input source, output sink, API listener) (#273)

The daemon now speaks `unix://` on three surfaces (Unix targets only; gated behind the new runtime `uds` feature, which the `daemon` feature enables):

* **`--input unix:///path/to.sock`** ingests newline-delimited events over a Unix domain socket, so co-located log shippers (rsyslog `omuxsock`, syslog-ng `unix-stream`, Vector, Fluent Bit) can feed the daemon without a TCP port or the HTTP-ingest overhead. One reader task per connection feeds the bounded event channel (the same back-pressure model as stdin), with a 1 MiB per-line cap so an unterminated line cannot exhaust memory.
* **`--output unix:///path/to.sock`** (also accepted by `--dlq`) writes NDJSON detections and incidents to a collector listening on a local socket, reconnecting once on a transient write failure before routing to the DLQ.
* **`--api-addr unix:///path/to.sock`** serves the health, metrics, and `/api/v1/*` API (plus OTLP ingestion when built with `daemon-otlp`) over a permission-gated local socket. The socket is created `0600` and unlinked on clean shutdown, and a stale socket left by a crashed run is reclaimed on the next start. TLS terminates on TCP only, so `--tls-cert`/`--tls-key` combined with a `unix://` address is rejected at startup, and a `unix://` address is exempt from the non-loopback plaintext-bind refusal (the socket file is the trust boundary).

On non-Unix targets `unix://` is rejected with the existing unsupported-scheme config error.

### Security: transitive `anyhow` bump for RUSTSEC-2026-0190 (#271)

`cargo deny` flagged [RUSTSEC-2026-0190](https://rustsec.org/advisories/RUSTSEC-2026-0190), an unsoundness in `anyhow`'s `Error::downcast_mut()` where adding context via `Error::context` and then calling `downcast_mut` on the returned error violates borrow rules and triggers undefined behavior. It reaches the tree transitively. A targeted `cargo update -p anyhow` moves the workspace lockfile from 1.0.102 to the fixed 1.0.103 with no other dependency changes.

### Explain and introspect toolkit: detection explain, pipeline diff, correlation introspection (#270)

A data-aware diagnostics suite that answers questions static tooling structurally cannot. Validation, linting, and the LSP operate on rule files with no event data, so they answer "is this rule well-formed?" A rule can be valid and still silently fail to match the event it was written for. This toolkit answers the orthogonal question: given this rule, this event, this pipeline, and this correlation state, why did I get this result? It ships in three independent tiers, all additive with no hot-path change.

* **Detection explain.** A new `rsigma engine explain --rules <path> --event <json|@file|->` runs a non-short-circuiting, bloom-free recording evaluator over one rule and one event and reports, for every condition node and field, whether it matched and why not (field absent, value mismatch with the actual value, case mismatch, existence, no keyword match). The default is an indented human tree with pass/fail markers and a one-line reason per failed leaf; `--output-format json|ndjson` serializes the full trace and `csv|tsv` emit a flat per-leaf table. Optional `-p/--pipeline`, `--rule-id`, and `--show-pipeline` flags mirror the eval surface. The verdict is computed from the same eval primitives the engine uses, so it can never disagree with `engine eval` (pinned by a property test). The new public `rsigma_eval::explain_rule` plus the `RuleExplanation`/`ConditionTrace`/`DetectionTrace`/`ItemTrace`/`MatchReason` model expose the same trace as a library API, reusing the `CompiledMatcher::describe()` helper from match-detail (#186).
* **Pipeline transform diff.** A new `rsigma pipeline diff --rules <path> -p <pipeline>` serializes the rule AST before and after `apply_pipelines_with_state`, prints a unified diff, and lists the applied transformation ids, so a field rename or an `AllOf` to `AnyOf` expansion that a pipeline performs is visible before evaluation. `--output-format json` emits `{ before, after, applied_items, changed }`. The same transformation summary prints before each trace under `engine explain --show-pipeline`. The `pipeline` command group no longer requires the `daemon` feature; only `pipeline resolve` stays gated.
* **Correlation window introspection.** A new read-only `CorrelationEngine::introspect()` (and an id/group filtered variant) projects, per correlation and group, the current aggregate versus the threshold (the gap made explicit), the window contents, the last alert and remaining suppression, and the seconds until the next eviction. It is surfaced offline by `engine eval --dump-correlation-state` (print the final snapshot after replaying an NDJSON file, to stderr so stdout stays machine consumable) and live by two read-only daemon endpoints, `GET /api/v1/correlations` (compiled correlation list with per-group counts) and `GET /api/v1/correlations/state` (per-group window snapshot, filterable by `?id=` and `?group=`). Both compose with schema routing through the shared correlation store.

### Complete rstix Data Model + Serialization phase (#268)

Closes the **Data Model + Serialization** phase for `rstix` with semantic validation, spec-audit alignment on MUST vs SHOULD rules, and remaining model gaps:

* **`Bundle::validate()`:** returns `ValidationReport` with advisory warnings: STIX-W0031 (TLP v1 encoding), SCO deterministic id mismatch, granular-marking selector semantics, language-content field/type/list-length checks, ISO 3166-1 alpha-2 country codes, region open vocabulary, CAPEC/CVE external references, relationship endpoint matrix, and encryption-algorithm closed vocabulary. Parse remains permissive for these SHOULD-level rules.
* **Removed `Bundle::raw_object()`:** unmodeled properties round-trip via `extra_properties` and `common.extra` only.
* **`ObservedDataEmbeddedObject`:** deprecated observed-data `objects` map accepts embedded SCO or SRO members.
* **`common.extra`** on `SdoSroCommonProps` / `ScoCommonProps`: captures unknown top-level keys on standalone leaf deserialize; drained into bundle `extra_properties` during bundle parse.
* **`email-message`:** added `subject_enc` and `body_enc` fields (STIX §6.6.2).
* **Tests:** `tests/validation.rs` with negative fixtures under `tests/fixtures/validation/`.

### STIX domain objects, bundle parse, and reference validation (`rstix`) (#265)

The **Data Model + Serialization** phase adds the full STIX 2.1 domain-object layer and bundle ingestion to `rstix`:

* **19 SDO types** under `model::sdo` with `SdoObject` enum dispatch, per-field rustdoc, `IndicatorPattern` and `ObservedDataForm` enums, typed ref unions, and strict `"type"` deserialize on every leaf type.
* **`StixObject`** top-level enum (SDO / SCO / SRO / Meta / Custom) with `QueryableStixObject` delegation and `x_*` top-level property capture during bundle parse.
* **`Bundle::parse`** / `parse_bundle()`: typed bundle container, duplicate-id rejection, bundle-scoped reference existence and kind checks, relationship matrix validation, `x_*` merge on serialize, bundle id/`spec_version` rules (STIX §8), and `extra_properties()` for vendor extensions.
* **`model/validate.rs`:** shared validators for common props, ref kinds, relationship endpoints (55 STIX 2.1 matrix entries), CAPEC/CVE external refs, and SCO format checks.
* **Fixtures and tests:** rich spec-based fixtures for all 19 SDOs, bundle integration tests, 304 crate tests with `roundtrip_strict` coverage.

Spec-audit alignment: removed stricter-than-spec empty-name and empty-collection checks; added missing ref-kind, meta-object, extension, and bundle rules documented in the crate README invariant table.

### Webhook HMAC request signing (#266)

The webhook sink can now HMAC-sign every outbound request so a receiving endpoint can verify the delivery's authenticity and integrity, and reject replays. Signing is opt-in per webhook through a `signing:` block and is computed over the exact rendered body bytes. It is most useful for the custom and internal relay endpoints an operator controls; the public chat and paging services do not verify a sender HMAC, so it complements the existing per-webhook TLS and bearer-token options rather than replacing them.

* The default `standard` scheme follows the cross-industry Standard Webhooks convention, emitting `webhook-id`, `webhook-timestamp`, and `webhook-signature: v1,<base64 HMAC-SHA256 of "{id}.{timestamp}.{body}">`. A `github` scheme emits `X-Hub-Signature-256: sha256=<hex>` over the body, and a `custom` scheme exposes the header name, algorithm (`sha256`/`sha512`), encoding (`hex`/`base64`), value format, and signed-payload template for receivers like Stripe.
* The HMAC key is read from the environment (`signing.secret_env`), resolved once at startup so a missing key fails the daemon at boot, and is never stored in the webhook YAML. `secret_encoding: base64` decodes a svix-issued `whsec_` secret, and `rotate_secret_env` emits a second signature for the duration of a key rollover (the `standard` and `custom` schemes).
* The id, timestamp, and signature are minted once per delivery and reused on every retry, so a receiver dedupes redeliveries on `webhook-id` and enforces a replay window on `webhook-timestamp`. This rides on a new per-delivery `DeliveryContext` threaded through the shared sink delivery layer (a `DeliverySink::deliver` signature change).

### Risk-based alerting: per-entity risk scoring and a risk-incident layer (#264)

A new optional post-engine daemon capability that shifts the unit of alerting from the individual detection to the entity it touches, modeled on Splunk RBA and Entity Risk Scoring. It runs in the sink path after enrichment and before the alert pipeline, so the evaluation hot path is untouched, and it is off until `--risk <path>` (or `daemon.risk`) is set.

* Stage one annotates every in-scope firing with an integer risk score and one or more risk objects (entities such as `user`, `host`, `src_ip`). The score follows a documented precedence: the `rsigma.risk_score` custom attribute, then a `tag_scores` map (exact tag or a `prefix.*` wildcard, reduced by `sum` or `max`), then a `level_scores` map, then `default_score`. Risk objects are extracted with the shared field-selector namespace (`rule`, `level`, `event.<path>`, `match.<field>`, `enrichment.<path>`, `correlation.group_key.<field>`), so one firing can raise risk on several entities and enrichers can supply entity context. The score and objects are injected into `header.enrichments` under the reserved `risk.score` / `risk.objects` keys.
* With `emit_risk_events: true`, the layer also emits a compact risk event per `(detection, risk object)` pair, disambiguated on the wire by a `risk_event` key and optionally routed to a dedicated NATS subject. `event.<path>` selectors require a retained event, with the same `strip_event` escape hatch as the alert pipeline.
* Stage two (the `incident` block) runs a per-entity sliding-window accumulator that sums risk and tracks the distinct ATT&CK tactic count (from `attack.<tactic>` tags) and the distinct contributing-source count. A `RiskIncidentResult` fires when an entity crosses `score_threshold` or `tactic_count_threshold` over the window, subject to a per-entity `cooldown`. The incident is one flat NDJSON object disambiguated by a `risk_incident_id` (UUIDv4), carrying the entity, the window score, the contributing tactics and sources, the window bounds, the `trigger`, and the top contributing detections (`include: refs | results`); it is delivered through the existing incident sink path with an optional dedicated subject. The accumulator is bounded by `max_open_entities`, `max_sources_per_entity`, and `max_results_per_incident` with eviction accounting, and ages entries out on the sink-task tick.
* Config hot-reloads on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`, keeping the previous config on a failed reload; in-flight accumulators survive the swap. Open entities are readable at `GET /api/v1/risk`.
* State persists across restarts when `--state-db` is set: a versioned `RiskStateSnapshot` is saved to the SQLite store in its own `rsigma_risk_state` table on the periodic and shutdown hooks beside the correlation and alert-pipeline snapshots, and restored on boot with window-aware pruning. `--clear-state` skips the restore; a version mismatch starts fresh with a warning.
* Nine pre-registered Prometheus metrics: `rsigma_risk_annotations_total{action}`, `rsigma_risk_annotation_score`, `rsigma_risk_objects_total`, `rsigma_risk_entities_open`, `rsigma_risk_state_entries`, `rsigma_risk_evictions_total`, `rsigma_risk_incidents_emitted_total{trigger}`, `rsigma_risk_incident_results_total`, and `rsigma_risk_layer_duration_seconds`.
* The field-selector resolver moved to a shared crate-level `rsigma_runtime::selector` module so the alert pipeline and the risk layer share one implementation; `rsigma_runtime::Selector` and `rsigma_runtime::alert_pipeline::Selector` are unchanged.

### Triage feedback loop: analyst dispositions and a per-rule false-positive ratio (#263)

A new opt-in daemon capability that captures analyst verdicts on the alerts a ruleset produces and turns them into a live per-rule false-positive ratio, the canonical SOC detection-quality metric. It is a measurement loop, not a case manager: it ingests a verdict and emits a ratio. Enabled with `--enable-dispositions` or `daemon.dispositions.enabled: true`; off by default, so existing deployments are unchanged.

* A disposition is one JSON object: `rule_id` (required, with the title fallback the per-rule metrics use), `verdict` (`true_positive`, `false_positive`, or `benign_true_positive`), an optional `scope` (`detection` default or `incident`), optional `fingerprint` and `incident_id` alert identities, an optional RFC 3339 `timestamp` (default ingest time), and optional `analyst` and `note` for traceability. An `incident`-scoped verdict with no `rule_id` resolves to the incident's contributing rules through the live alert-pipeline incident map.
* `POST /api/v1/dispositions` accepts a single object, a JSON array, or NDJSON, and returns an ingest summary (`accepted`, `duplicate`, `rejected`, plus per-record errors). `GET /api/v1/dispositions` returns the per-rule view (counts and the ratio) plus the active window, numerator, and minimum sample.
* The ratio per rule is `false_positive / total_dispositioned` over a rolling window (daily buckets, default 30 days), suppressed until the rule reaches `daemon.dispositions.min_sample` (default 5) so a single false positive cannot publish a misleading 100%. Whether `benign_true_positive` counts toward the numerator is the `daemon.dispositions.numerator` knob (`fp_only` default, or `fp_and_btp`).
* Two ingestion paths: the `POST` endpoint, and an optional pull source (`--disposition-source`, or `daemon.dispositions.source`) that reads a dynamic-source file (file, HTTP, or NATS) whose payload is the disposition records, refreshed per the source's policy. Redelivery is idempotent: dispositions dedup on `(fingerprint or incident_id, verdict)`, falling back to `(rule_id, timestamp, analyst)` when no alert identity is carried, so a file re-read, a NATS redelivery, or an HTTP re-poll never double counts.
* Four Prometheus metrics: `rsigma_rule_false_positive_ratio{rule_title}` (gauge, absent until the minimum sample), `rsigma_dispositions_total{rule_title,verdict}`, `rsigma_disposition_ingest_total{source,result}`, and `rsigma_disposition_ingest_errors_total{reason}`.
* State persists across restarts when `--state-db` is set: a versioned `DispositionSnapshot` is saved to the SQLite store in its own `rsigma_disposition_state` table on the periodic and shutdown hooks beside the correlation and alert-pipeline snapshots, and restored on boot with window-aware pruning (buckets past the window are dropped). `--clear-state` skips the restore; a version mismatch starts fresh with a warning.
* The same ratio feeds the `rule scorecard` command: the `GET /api/v1/dispositions` view deserializes directly as the scorecard's `--triage` input (a `rules` array keyed by `rule_id` carrying the true/false-positive counts and the derived `fp_ratio`), the schema this loop owns and finalizes.
* The store is orthogonal to the eval and sink paths (fed only by its ingestion paths), so it cannot affect detection throughput. Config lives under `daemon.dispositions` (`enabled`, `source`, `window`, `numerator`, `min_sample`).

### Rule hygiene and retirement report (#262)

A new `rsigma rule hygiene` subcommand assembles the signals rsigma already produces into one report of retirement and clean-up candidates, the detection-lifecycle phase the toolkit did not yet touch. It runs no evaluation: the static signals read off the parsed rules, the data-driven signals join optional snapshots. The feature is additive and ships with no new dependencies.

* **Signals.** Seven, in one report: never-fired (silence) and noisy (a robust median-plus-MAD outlier test, with an absolute `--noisy-threshold` override) over a Prometheus snapshot or endpoint window; untagged (the same `attack.*` notion `rule coverage` uses, via a shared extractor); no-owner (from a `custom_attributes` `owner` key or the `author` field); incomplete-ads (a `stable` detection rule missing required ADS sections, mirroring the lint default bar); broken-fields (a rule whose referenced fields are all in a field-observability snapshot's never-seen set); and deprecated/stale (`status: deprecated`/`unsupported`, or a `modified`/`date` older than `--stale-threshold`).
* **Command.** `rsigma rule hygiene --rules <PATH>... [--metrics <FILE|URL>] [--metrics-window <DUR>] [--corpus <PATH>] [--fields <FILE>] [--silent-threshold <DUR>] [--stale-threshold <DUR>] [--noisy-threshold <N>] [--report <FILE>] [--fail-on <COND>]...`, under the `rule` group. Only `--rules` is required; the static signals need nothing else, and `--corpus` is the offline alternative to `--metrics` for the silence and noisy signals. The report renders through the global output-format layer (TTY table, json/ndjson/csv/tsv) plus a `--report` JSON file, and a repeatable `--fail-on` (`silent`, `noisy`, `untagged`, `no-owner`, `incomplete-ads`, `broken-fields`, `deprecated`, or `any`) exits `1` under the house exit-code scheme. A `hygiene` config section carries the inputs, thresholds, and the gate default.
* **Internals.** The ATT&CK tag extraction and the Prometheus exposition reader plus metrics loader were lifted into shared `crate::rule_meta` and `crate::metrics_source` modules that `rule coverage` and `rule scorecard` now consume, so the commands cannot drift on what "untagged" means or on how the per-rule counters are parsed. Behavior-neutral; the existing coverage and scorecard tests (and the promtext fuzz target) are unchanged.

### ADS detection-strategy metadata and lint (#261)

Optional [Palantir Alerting and Detection Strategy (ADS)](https://github.com/palantir/alerting-detection-strategy-framework) metadata on Sigma rules, with enforcement in the linter and a new authoring command. The whole feature is additive metadata plus reads over it: no engine, eval, or hot-path changes, and no new dependencies.

* **Schema.** The nine ADS sections map onto a rule's existing fields where they fit (goal from `description`, categorization from `attack.*` `tags`, false positives from `falsepositives`, priority from `level`) and carry the rest under a new `rsigma.ads.*` custom-attribute namespace (`strategy`, `technical_context`, `blind_spots`, `validation`, `priority` rationale, `response`). Values are pure documentation the engine never interprets. A per-rule `rsigma.ads.exempt: true` opts a rule out of enforcement. A single source-of-truth catalogue lives in `rsigma-parser` (`ads::ads_catalogue()`), modeled on the lint catalogue.
* **Lint.** Eleven new lint rules in the built-in linter, opt-in via an `ads:` block in the layered `.rsigma-lint.yml` (`enforce_status`, `required`, `severity`): one `ads_missing_*` per section, `ads_empty_section` for a present-but-blank section, and `ads_unknown_section` for a typo under `rsigma.ads.*` (with a safe `--fix` rename). The checks fire only on detection rules whose `status` is in the configured enforce set (default `[stable]`) and reuse the existing catalogue, severity model, suppression, and `tag_namespaces` setting. The lint catalogue grows to 86 rules.
* **Command.** A new `rsigma rule doc` subcommand reports each rule's present and missing ADS sections through the global `--output-format` layer or as a canonical `--format markdown` document, with `--missing-only` for the CI view and `--scaffold`/`--in-place` to prefill the `rsigma.ads.*` sections. `--fail-on-missing` makes it a standalone CI gate under the house exit-code scheme; a `doc` config section carries the gate default.
* **MCP.** A new `author_ads` tool returns a rule's current and missing ADS sections plus a scaffold for an agent to complete, and a `rsigma://ads/schema` resource exposes the section catalogue alongside `rsigma://lint/catalogue`.

### Documentation: rsigma-action in the CI/CD guide (#260)

The [CI/CD guide](https://timescale.github.io/rsigma/guide/ci-cd/) and the README now document [`timescale/rsigma-action`](https://github.com/timescale/rsigma-action), the one-step GitHub Actions gate that wraps `rule lint`, `rule validate`, a merge-base fields-drift diff, `rule backtest`, and `rule coverage` into a single pull-request check with diff annotations, a sticky summary comment, and SLSA-attestation-verified cached binary installs. The manual multi-job workflow stays as the no-third-party-action and other-CI fallback.

### Alert pipeline (#255)

A new optional post-engine stage in the daemon sink path, between enrichment and the sinks, configured with `--alert-pipeline <path>` (or the `daemon.alert_pipeline` config key) and hot-reloaded on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`; a failed reload keeps the previous pipeline active. It deduplicates results by a configurable fingerprint, modeled on Alertmanager: the first fire passes through and opens an active alert, subsequent fires fold into it, the alert re-emits on `repeat_interval` carrying the accumulated fire count, and it emits a final `resolved` record after `resolve_timeout` and is evicted.

* Fingerprints are built from a shared field-selector namespace over `EvaluationResult`: `rule`, `level`, `event.<path>`, `match.<field>`, `enrichment.<path>`, and `correlation.group_key.<field>`. A malformed selector rejects the daemon at startup with an error naming the offending selector.
* `scope` (rules / tags / levels) restricts which results the layer acts on; out-of-scope results pass through untouched. `strip_event` retains the event for selector resolution then drops raw event payloads before delivery. `repeat_interval: 0` gives pure suppression with a single resolved summary on expiry.
* The active-alert store is bounded by `dedup.max_active_alerts` (default 100000): once full, a first-fire for a new fingerprint passes through un-deduped rather than growing the store, so a high-cardinality fingerprint cannot exhaust memory.
* Re-emit and resolved records ride the existing NDJSON wire shape, disambiguated by a `dedup_state` key in `enrichments` (alongside `dedup_fingerprint`, `dedup_fire_count`, `dedup_first_seen`, `dedup_last_seen`, and `dedup_fields`).
* The `Scope` filter moved to a shared crate-level `rsigma_runtime::scope` module; the `enrichment` module re-exports it, so `rsigma_runtime::Scope` and `rsigma_runtime::enrichment::Scope` are unchanged.

A second stage groups dedup survivors into incidents. It assigns each survivor to an incident, annotates the pass-through result with `incident_id` in `enrichments`, and emits a higher-level `IncidentResult` on the Alertmanager timers.

* Two modes: `group_by` (default) groups by equality on a selector list with a deterministic incident id stable across restarts; an opt-in `entity_graph` union-find merges incidents sharing an entity value, guarded against the giant-component failure by a `stop_values` list and a per-value `max_value_cardinality` ceiling.
* Incidents emit on `group_wait` (initial batch), `group_interval` (updates), and `repeat_interval` (re-emit), and emit a final `resolved` record after `resolve_timeout`. `include: refs | results` controls how much contributing detail is embedded, bounded by per-incident caps.
* `IncidentResult` is one flat NDJSON object disambiguated by an `incident_id` key, delivered via an additive `Sink::send_incident` across stdout/file/NATS (with an optional `nats_subject` override routing incidents to a dedicated subject); OTLP and webhook sinks do not receive incidents. Open incidents are readable at `GET /api/v1/incidents`.
* Nine Prometheus metrics across both stages: `rsigma_dedup_results_total{action}`, `rsigma_dedup_store_entries`, `rsigma_dedup_evictions_total`, `rsigma_dedup_summaries_emitted_total`, `rsigma_incidents_open`, `rsigma_incidents_emitted_total{trigger}`, `rsigma_incident_results_total`, `rsigma_incident_overmerge_total{guard}`, and `rsigma_alert_pipeline_duration_seconds`.

A silencing stage mutes results matching operator-defined matchers before dedup, modeled on Alertmanager silences.

* A matcher is `selector <op> value` over the field-selector namespace, with the `=`, `!=`, `=~`, `!~` operators (regex anchored); a matcher set is ANDed. The matcher engine is shared with the forthcoming inhibition stage.
* Silences carry a time window (optional RFC 3339 `starts_at`/`ends_at`), a derived `pending`/`active`/`expired` state, and an origin: `static` silences declared under `silences:` in the config (re-seeded on hot-reload) and `api` silences created at runtime over `POST /api/v1/silences`. Expired silences are garbage-collected.
* New endpoints: `GET`/`POST /api/v1/silences` and `DELETE /api/v1/silences/{id}`. A muted result is acked and dropped before dedup, so it neither emits nor opens an incident. Dynamic (API) silences are bounded by `max_silences` (default 1000); creation past the cap returns `429`.
* Two metrics: `rsigma_silenced_total` and `rsigma_silences_active`.

An inhibition stage mutes a target result while a matching source is active, modeled on Alertmanager `inhibit_rules`.

* Config-driven `inhibit_rules`, each `{ source_match, target_match, equal, duration }` reusing the matcher engine. While a result matching `source_match` has been seen within `duration`, any result matching `target_match` sharing the same `equal` selector values is muted.
* Carries Alertmanager's self-inhibition guard (a result matching both sides does not inhibit itself) and is non-transitive: a silenced source still inhibits its targets (the active-source index is updated from every non-inhibited result before silencing), but an inhibited target does not become a source.
* Two metrics: `rsigma_inhibited_total{rule}` and `rsigma_inhibit_sources_active`.

The alert pipeline persists its state across restarts when `--state-db` is set.

* A versioned `AlertPipelineSnapshot` (active dedup alerts, open incidents, dynamic silences, and the inhibition active-source index) is saved to the existing SQLite store in its own `rsigma_alert_pipeline_state` table, on the periodic and shutdown hooks beside the correlation snapshot, and restored on boot.
* Restore is window-aware: dedup alerts past `resolve_timeout`, incidents past their `resolve_timeout`, silences past `ends_at`, and inhibition sources past their rule's `duration` are pruned. Deterministic `group_by` incident ids survive the restart; a version mismatch starts fresh with a warning. `--clear-state` skips the restore and `--keep-state` forces it, matching the correlation-state flags.

### rstix: SCO per-field rustdoc (#254)

* Per-field documentation on all 18 SCO types, 12 predefined extensions, and nested public structs (`EmailMimePart`, `WindowsRegistryValue`, `X509V3Extensions`, PE header/section types, etc.).
* Removed `#![allow(missing_docs)]` from `model::sco` and `model::sco::extensions`; strict `cargo doc` now enforced for the SCO surface.
* Runnable `# Examples` on representative types using spec fixtures.

### rstix: STIX cyber-observable (SCO) model (#248)

All 18 STIX 2.1 cyber-observable types land in `model::sco` with strict fixture-backed round-trips:

* **Types:** `artifact`, `autonomous-system`, `directory`, `domain-name`, `email-addr`, `email-message`, `file`, `ipv4-addr`, `ipv6-addr`, `mac-addr`, `mutex`, `network-traffic`, `process`, `software`, `url`, `user-account`, `windows-registry-key`, `x509-certificate`.
* **Dispatch:** `ScoObject` (`#[non_exhaustive]`) delegates `QueryableStixObject`; `created()` / `modified()` always `None` for SCO arms.
* **Typed ref unions:** `DomainNameResolvesToRef`, `DirectoryContainsRef`, `NetworkTrafficEndpointRef`, `EmailMimeBodyRawRef` with cross-type negative fixtures.
* **Extensions:** 12 predefined SCO extensions under `model::sco::extensions` (`archive-ext`, `ntfs-ext`, `pdf-ext`, `raster-image-ext`, `windows-pebinary-ext`, `http-request-ext`, `icmp-ext`, `socket-ext`, `tcp-ext`, `unix-account-ext`, `windows-process-ext`, `windows-service-ext`) validated from parent `validate()`.
* **Invariants:** `ModelError` variants for enforced SCO rules; integration tests in `tests/spec.rs` use `roundtrip_strict`.


### Logsource-aware evaluation (#249)

Opt-in, conflict-based logsource pruning in the evaluation engine (`rsigma-eval`). `Engine::set_logsource_extractor` installs a `LogSourceExtractor` that derives each event's logsource from configurable fields (defaulting to `product`/`service`/`category`) plus optional static defaults, and the engine then skips any candidate rule whose logsource conflicts with the event's before matching. Disabled by default with the hot path unchanged, and fail-open: an event with no extractable logsource is evaluated against every rule.

* Conflict-based, not subset: a rule is skipped only when a dimension (`product`, `service`, or `category`) is set on both the rule and the event and the values differ, so an event tagged only `product: windows` skips `product: linux` rules while still evaluating Windows-category and logsource-less rules. This is distinct from the existing subset `logsource_matches`, which is unchanged.
* Backed by a product-partitioned rule index, so always-evaluated rules of a conflicting product are never iterated rather than filtered after matching; `service` and `category` remain a residual filter. Evaluation of a product-tagged event against a ruleset split across products drops roughly in proportion to the conflicting fraction.
* `--logsource-routing` on `engine eval` and `engine daemon` enables pruning; `--logsource-field-map product=...,service=...,category=...` remaps the event field names each dimension is read from; `--event-logsource product=windows,...` sets a static logsource for a single-source pipeline. The same keys live under a `logsource_routing` block in the `daemon` and `eval` config sections, with the usual CLI > env > file precedence. Schema routing and logsource pruning compose: each routed per-schema engine prunes its own candidates.
* EVTX-only format default: `engine eval -e @file.evtx` supplies `product: windows` when no explicit or static product is configured. Ambiguous wire formats (JSON, syslog, logfmt, CEF, OTLP) never infer a product, so a conflict-based misprune cannot silently drop rules.
* Two Prometheus counters on the daemon: `rsigma_rules_pruned_by_logsource_total` and `rsigma_events_without_logsource_total` (fail-open visibility).
* Correlation inherits the pruning, since `CorrelationEngine` evaluates through the same engine; hot-reload carries the extractor across engine swaps.

### Schema-aware routing (#246)

`--schema-routing` on `engine eval` and `engine daemon` classifies each event and routes it to the pipeline-set bound to its schema, instead of applying one pipeline set to every event. Bindings come from the `routing:` section of `--schema-config` (`bindings`, `default_pipelines`, `on_unknown`); `--on-unknown` overrides the unknown-handling policy (`warn`, `drop`, `passthrough`, `error`).

* Multi-engine dispatch: one detection engine is built per distinct pipeline-set; each event is classified, then evaluated against the engine for its schema's bound pipelines, with a default-set fallback for known-but-unbound and unknown schemas. Batch detection across events runs in parallel (under the `parallel` feature); correlation stays sequential.
* Unified cross-schema correlation: detections from every per-schema engine feed one shared correlation store, and group-by extraction is schema-aware, so the same entity (a user, host, or IP) correlates across schemas even when each schema names the field differently (for example ECS `user.name` versus `User`).
* Hot-reload rebuilds the per-schema engines and carries the shared correlation state across the swap. Dynamic (`${source.*}`) pipelines bound to a schema are resolved at load time and on hot-reload, with the same fail-closed policy as non-routing pipelines.
* Config-file support: the schema flags map to a `schema` block under both `daemon` (`observe`, `routing`, `config`, `on_unknown`) and `eval` (`routing`, `config`, `on_unknown`) in the layered config, a flag always winning over the file.

### Schema-aware log source recognition (#245)

Content-based schema classification that recognizes the structure of each event from its marker fields and values rather than its wire format, so a mixed JSON stream of ECS, flat Sysmon, rendered Windows Event Log, CEF, and OCSF events can be told apart.

* `engine classify`: a diagnostic that reads a single event, an NDJSON file, or stdin and reports the recognized schema (or `unknown`) per event plus a per-schema summary, rendered through the global output-format layer. `--schema-config` merges user-defined signatures over the built-ins.
* Daemon schema observability: `--observe-schemas` classifies every event and exposes the per-schema breakdown and unknown rate over `GET /api/v1/schemas` and the `rsigma_events_by_schema_total{schema}` and `rsigma_events_unknown_schema_total` metrics. An optional `--schema-config` merges user signatures over the built-ins.
* Declarative signatures (field present/absent, any-of, equals, regex) live in `rsigma-eval`; built-ins cover ECS, OCSF, rendered Windows Event Log, Sysmon, CEF, and a low-specificity `generic_json` fallback. An event matching no signature is reported as `unknown`, the signal for an unsupported schema.

### Fixed

* jq extract expressions can no longer terminate the process. The `halt` and `halt_error` filters are implemented in `jaq-std` with `std::process::exit`, so a single source or enrichment expression could take the whole engine down; both are now removed from the supported filter surface and surface as an ordinary expression error instead (#247).

### Dependency bumps (#257)

Rolls up the open Dependabot PRs into a single merge, regenerating the lockfiles against current `main` rather than replaying stale lockfile bases. Rust (workspace `Cargo.lock`): `opentelemetry_sdk` 0.32.0 to 0.32.1 (#256), `jaq-core` 3.0.0 to 3.1.0 (#235), `jaq-json` 2.0.0 to 2.0.1 and `jaq-std` 3.0.0 to 3.0.1 (#258), `insta` 1.47.2 to 1.48.0 (#233), `evtx` 0.11 to 0.12.2 (#232), and the `patch-updates` group (#253) `regex` 1.12.3 to 1.12.4, `daachorse` 3.0.1 to 3.0.2, `time` 0.3.47 to 0.3.49, `prost` 0.14.3 to 0.14.4, `getrandom` 0.4.2 to 0.4.3, and `uuid` 1.23.2 to 1.23.3 (the `getrandom` bump drops the `wit-bindgen`/`wasi` build toolchain 0.4.2 pulled in); `regex` 1.12.3 to 1.12.4 in `fuzz/Cargo.lock` (#229). CI (all repinned by commit SHA, batched via the `actions-updates` group, #252): `actions/checkout` v6.0.3 to v7.0.0, `taiki-e/install-action` v2.81.4 to v2.82.0, and `rust-lang/crates-io-auth-action` v1.0.4 to v1.0.5. VS Code extension: `@types/node` 25.9.1 to 25.9.3 and `@types/vscode` 1.120.0 to 1.125.0 (#251), plus the transitive `form-data` 4.0.5 to 4.0.6 (#224), `js-yaml` 4.1.1 to 4.2.0 (#225), `markdown-it` 14.1.1 to 14.2.0 (#226), and `undici` 7.25.0 to 7.28.0 (#236). The `rusqlite` 0.39 to 0.40.1 bump (#234) is held back: it pulls `libsqlite3-sys` 0.38.1, whose build script needs the `cfg_select!` macro that is unavailable on the pinned MSRV (1.88.0).

[v0.17.0...v0.18.0](https://github.com/timescale/rsigma/compare/v0.17.0...v0.18.0)

## [0.17.0] - 2026-06-23

**TL;DR**
RSigma v0.17.0 is the "detection-engineering toolkit" release: the rule-side reporting suite that closes the program loop, plus the daemon output-delivery layer and live daemon introspection.
* Detection-engineering reports: `rule backtest` replays an event corpus against a ruleset and diffs per-rule fire counts against declared expectations (#216); `rule coverage` maps a ruleset onto MITRE ATT&CK, exports a Navigator layer, and reports coverage gaps (#221); `rule visibility` turns the field-observability signal into a DeTT&CT administration pair and a visibility Navigator layer (#242); `rule scorecard` fuses backtest precision/recall, coverage, and fire volume into per-rule keep/tune/retire verdicts (#243).
* Output delivery: detection results now flow through a per-sink async delivery layer with bounded queues, retry/backoff, batching, and an at-least-once ack-join across fan-out (#222); an OTLP output sink exports detections over OTLP/HTTP and OTLP/gRPC (#223); a generic, template-driven webhook sink delivers to Slack, Teams, Discord, PagerDuty, or any HTTP endpoint (#227).
* Daemon introspection: `engine status` queries a running daemon from the command line (#237), `engine tap` records a redactable, replayable live event fixture (#238), and `engine tail` streams live detections to the terminal (#239).
* Conversion reach: `backend convert` resolves targets native-first and delegates anything without a native backend to an installed sigma-cli, reaching the full pySigma backend ecosystem with no new dependency (#241).
* `rstix`: Phase 2 adds STIX meta objects (#213) and relationship/sighting objects (#220), thanks to @SecurityEnthusiast; the crate is not releasable on its own yet.
* Fibratus conversion fixes: emit the required `version` field so converted rules load (#219), and map `file_access`/`file_event`/`create_remote_thread` to their idiomatic macros (#217), thanks to @rabbitstack.
* Faster NATS and daemon integration tests: deterministic waits replace fixed sleeps and long-poll timeouts, cutting each suite's runtime by roughly 7x with no production code changes (#240).
* Security: bump the transitive `quinn-proto` (via `reqwest`) to 0.11.15 to clear RUSTSEC-2026-0185, a high-severity remote memory exhaustion advisory.

### `rule scorecard`: fuse the rule-side reports into per-rule keep/tune/retire verdicts (#243)

A new `rsigma rule scorecard` subcommand fuses the toolkit's existing rule-side outputs into the per-rule keep/tune/retire verdict table a detection program reviews on a cadence. It reads JSON the toolkit already emits, so it adds no new collection or evaluation: it is an offline fusion-and-verdict layer over already-aggregated reports.

- **Inputs and the join.** Joins the `rule backtest` report (precision proxy, recall, the corpus false-positive signal, per-rule fire counts) and the `rule coverage` report (per-rule ATT&CK mapping and the per-technique rule count for sole-coverage analysis), both required, into a per-rule record keyed by `rule_id`. Optionally enriches it with a Prometheus production-volume snapshot or `/metrics` endpoint (`--metrics`, joined by `rule_title` with colliding titles summed and flagged), a Prometheus query-API range window (`--metrics-window`) for last-fired, and a triage disposition feed (`--triage`) for the live false-positive ratio and MTTD/MTTR. Every cell records which input supplied it, and a missing optional input degrades the verdict rather than blocking it.
- **Verdict model.** Bands default to the SOC quality-metrics thresholds and are configurable through flags and the `scorecard` config section: retire on a precision proxy below the retire floor (`0.10`) or zero volume across the corpus and the metrics window (a dead rule), tune on the review band or a live false-positive ratio over the ceiling (`0.50`), keep on a healthy precision proxy (`0.80`) with enough volume and a recent fire. A retire candidate that is the sole coverage for an ATT&CK technique is downgraded to tune with a coverage-risk note, so the program never silently drops coverage.
- **Output and CI.** Renders through the global `--output-format` layer (table on a TTY, json/ndjson/csv/tsv) plus a `--report` markdown or HTML program artifact grouped by verdict (extension dispatch, `--report-format` override). `--fail-on <none|tune|retire>` turns it into a CI gate. Exit codes follow the house scheme: `0` success or under policy, `1` verdicts hit `--fail-on`, `2` an input is missing or unfetchable, `3` a bad flag or a malformed/version-mismatched report.
- **Config.** A `scorecard` config section follows the layered-config conventions: the verdict thresholds carry single-source defaults (pinned to the clap flags by a drift-guard test), and every input (including the two required reports, `scorecard.backtest`/`scorecard.coverage`) and the report path can be supplied from the config file. Relatedly, `rule coverage` now also accepts its rule paths from `coverage.rules`.
- **No new dependencies.** The Prometheus exposition-snapshot parser is hand-rolled (the single new untrusted-input surface, fuzzed by `fuzz_scorecard_promtext`); the query-API path reuses the existing `ureq` client. The backtest and coverage reports deserialize through structs shared with their producers, so the consumer and producers cannot drift.

### `rule visibility`: DeTT&CT export and a visibility Navigator layer (#242)

A new `rsigma rule visibility` subcommand turns the shipped field-observability signal into the two artifacts blue teams consume for data-source maturity: a [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) administration pair and a visibility ATT&CK Navigator layer. Where `rule coverage` reports the detection axis ("which techniques your rules detect"), `rule visibility` reports the data axis ("which fields and logsources you actually see"), and the two Navigator layers stack to expose data-without-detection and detection-without-data cells.

- **Inputs and the join.** Joins the rule logsource inventory and rule field set (from `--rules`) with the observed field signal (`--observed <file|->`: the `engine eval --observe-fields` JSON, a saved `GET /api/v1/fields` snapshot, or stdin; or `--addr` for a live daemon) through a bundled, overridable mapping table (`--mapping[=<path|url>]`). With no observed signal the command reports the rule-expected baseline.
- **Mapping table.** A curated `logsource/field -> ATT&CK data source/data component/technique` table ships in-repo so the default invocation needs no network; `--mapping` reads a local JSON table or fetches a URL through the same 7-day cache the lint schema download uses. Rule logsources the table does not recognize are surfaced as a hygiene list.
- **Scoring.** Visibility rides DeTT&CT's 0-to-4 scale, derived from the fraction of a data source's mapped rule fields that were observed. A data source whose mapped fields are all unobserved is a blind spot; an observed source no rule consumes is untapped. Scores are conservative seeds marked for analyst review, with `data_quality` dimensions carrying the seed value rather than fabricated precision.
- **Outputs.** Writes a DeTT&CT data-source administration YAML (`--dettect-data-sources`), a technique-administration YAML (`--dettect-techniques`, visibility axis only), and a format 4.5 visibility Navigator layer (`--navigator`, scored 0-4). The report renders through the global `--output-format` layer (table/json/ndjson/csv/tsv).
- **CI signal.** `--fail-on-blind-spots` exits `1` when a rule-expected data source has no observed telemetry. A `visibility` config section (`mapping`, `fail_on_blind_spots`) follows the layered-config conventions.

### Reuse pySigma backends through sigma-cli delegation (#241)

`rsigma backend convert` now resolves targets native-first: it uses a native rsigma backend when one exists and otherwise delegates the conversion to an external [sigma-cli](https://github.com/SigmaHQ/sigma-cli) when one is installed, so the full pySigma backend ecosystem (`splunk`, `elasticsearch`, `kusto`, `qradar`, `loki`, `crowdstrike`, and 30+ more) is reachable from the same command. It is a light subprocess wrapper with no new dependencies; no Python runtime is required unless a delegated target is actually used.

- **Native-first dispatch.** `postgres`/`postgresql`/`pg`, `lynxdb`, and `fibratus` keep converting natively and always win; any other target is delegated. A future native backend transparently supersedes its delegated path.
- **Discovery.** sigma-cli is found via the `RSIGMA_SIGMA_CLI` path override or a bare `sigma` on `PATH`. When a target has no native backend and sigma-cli is absent, the command exits `3` with install guidance (`pipx install sigma-cli`, `sigma plugin install <target>`).
- **Flag mapping.** `-t`, `-f`, `-p`, `--without-pipeline`, `-s`, and `-O key=value` pass through to `sigma convert` verbatim; `-O correlation_method=<m>` maps to sigma-cli's `-c/--correlation-method`. The original rule files are handed to sigma-cli, which parses, pipelines, and converts them.
- **Output.** sigma-cli stdout is relayed through the normal output handling (stdout, `-o <file>`, and the `--output-format json` envelope). A non-zero sigma-cli exit maps to `2` with its stderr relayed; a missing binary or a directory `--output` in delegated mode maps to `3`.
- **Listing.** `backend targets` appends the installed sigma-cli targets, and `backend formats <target>` shows a delegated target's formats.
- **Scope.** CLI `backend convert` only; the MCP `convert` tool and the `rsigma_convert` library API convert with native backends. rsigma builtin pipeline names (`ecs_windows`, `sysmon`) are not translated; pass sigma-cli pipeline names or YAML paths in delegated mode.

### Faster NATS and daemon integration tests (#240)

The `nats_integration`, `cli_daemon_nats`, and `cli_daemon_dynamic` suites spent most of their wall time waiting on fixed sleeps and long-poll timeouts rather than doing real work. Replacing those with deterministic waits cuts each suite's runtime by roughly 7x (30.7s to ~2.7s, 15.1s to ~4.4s, and 4.2s to ~1.9s) with no production code changes.

- **Shared-consumer NATS test.** The first consumer's `messages()` pull stream prefetches the whole batch, so the second consumer in the shared group starved and its `recv()` blocked for the full ~30s pull-consumer expiry, which alone took the entire suite. Each receive is now bounded with a short timeout while still asserting that a consumer in the group receives a message.
- **NATS daemon state tests.** The state-restore tests poll the SQLite state DB until the source position is persisted instead of sleeping a fixed 3s, the backward-replay test collects only the message it inspects (it was blocking the full timeout waiting for a second message a clean run never emits), and the no-output check uses an ordered canary detection rather than a fixed wait window.
- **Dynamic-pipeline tests.** Event ingestion, `/api/v1/reload`, and `/api/v1/sources/resolve` are all asynchronous, so the tests now poll `/api/v1/status` for the observable counters and re-post events until the rebuilt engine takes effect, replacing the 500ms-to-3s sleeps that previously padded each step.

### `engine tail`: stream live detections to the terminal (#239)

A new `rsigma engine tail` subcommand (and the `GET /api/v1/detections/stream` endpoint behind it) streams a running daemon's live detections, the detections-out counterpart to `engine tap`. Each result is the same `EvaluationResult` shape the sinks emit, captured after post-evaluation enrichment and regardless of which sinks are configured, so `engine tail` and a saved sink file are the same format.

- **Server-side filters.** `--level <severity>` (minimum severity) and `--rule <substring>` (case-insensitive title/id match) are applied at the sink, so filtered-out results never cross the wire. `--duration` and `--limit` bound the stream; with neither, it streams until interrupted.
- **Lossy by design.** Each session owns a bounded buffer and drops detections (counted) when full, so a slow tail client can never backpressure the sink task or stall the at-least-once ack-join. A dropped client connection tears the session down automatically. A trailing summary record reports `{streamed, dropped}`.
- **Opt-in.** Disabled by default; enable with `--enable-tail` or `daemon.tail.enabled: true`. The config-file-only `daemon.tail` keys tune `buffer_events` (8192) and `max_sessions` (2); the endpoint returns `503` when disabled, `409` at the session cap, and `400` for a bad `level`.
- **Output.** Rendered through the global `--output-format` layer (NDJSON when piped, pretty JSON on a TTY, plus `csv`/`tsv`/`table`). The client uses the synchronous `ureq` transport, so it builds without the `daemon` feature.
- **New metrics.** `rsigma_tail_active_sessions` and `rsigma_tail_detections_dropped_total`.

### `engine tap`: record the live event stream to a replayable fixture (#238)

A new `rsigma engine tap` subcommand (and the `GET /api/v1/tap` endpoint behind it) records a bounded window of a running daemon's live event stream as an NDJSON fixture, closing the "reproduce a missed detection locally" loop: capture what the daemon is actually seeing, optionally redact sensitive fields, then replay it against candidate rules with `engine eval -e @fixture.ndjson`.

- **Two capture stages.** `--stage decoded` (the default) records what the engine evaluated (post-parse, post-event-filter), so the fixture is always valid NDJSON and replays without repeating the daemon's input flags. `--stage raw` records the input line as received, for debugging the parse/filter step.
- **Server-side redaction.** `--redact-fields user.email,src_ip` redacts named dotted paths before the data leaves the daemon; raw values never cross the wire. Redaction is deterministic per-session salted hashing (`rsigma:redacted:<hex>`), so equal values map to equal tokens within a capture (correlation cardinality survives replay) while the per-session salt blocks dictionary reversal and cross-fixture linkage. A non-numeric path segment meeting an array fans out to every element (fail-closed).
- **Bounded and lossy by design.** The capture can never apply backpressure to detection: each session owns a bounded buffer and drops events (counted) when full. `--duration` and `--limit` bound the window, a trailing summary record reports `{captured, dropped, duration_ms, stage}`, and a dropped client connection tears the session down automatically. The hook rides the same `ArcSwap` observer pattern as `--observe-fields`, so the idle hot-path cost is one load per batch.
- **Config and limits.** Opt-in: disabled by default (it exfiltrates raw events), enabled with `--enable-tap` or `daemon.tap.enabled: true`; the endpoint returns `503` when disabled. The config-file-only `daemon.tap` keys tune `buffer_events` (8192), `max_sessions` (2), and `max_duration` (5m); the endpoint returns `409` at the session cap and `400` over `max_duration`.
- **New metrics.** `rsigma_tap_sessions_total`, `rsigma_tap_active_sessions`, `rsigma_tap_events_streamed_total`, and `rsigma_tap_events_dropped_total`.
- **Security.** The tap exfiltrates raw events, so it inherits the admin surface's TLS/mTLS protections, ships with a kill switch for hardened deployments, and keeps redacted fields off the wire entirely. The client uses the synchronous `ureq` transport, so it builds without the `daemon` feature.

### `engine status`: query a running daemon from the command line (#237)

A new `rsigma engine status` subcommand fetches a running daemon's `/api/v1/status` snapshot and renders it through the shared output layer, so checking a daemon no longer requires `curl`.

- **Address resolution.** `--addr` takes a `host:port` or full URL and defaults to `daemon.api.addr` from the resolved config; wildcard binds (`0.0.0.0`, `[::]`) map to loopback, and `https://` URLs work for TLS deployments. It shares this convention with `config reload`.
- **Output.** Rendered through the global `--output-format` layer: a TTY-aware default (pretty `json` on a terminal, `ndjson` when piped) plus a `METRIC | VALUE` `table` view and `csv`/`tsv`. The snapshot covers rules loaded, events processed, detections and correlations fired, correlation state entries, uptime, and the dynamic-source summary when configured.
- **No daemon feature required.** The command uses the synchronous `ureq` client, so a build without the `daemon` feature can still inspect a remote daemon. It exits `3` when the daemon is unreachable or returns an error.

### Webhook output sink: deliver detections to Slack, Teams, Discord, PagerDuty, or any HTTP endpoint (#227)

A generic, template-driven webhook sink turns a detection or correlation into a templated HTTP request. It is one configurable sink rather than a set of bespoke integrations: Slack, Microsoft Teams, Discord, and PagerDuty ship as field-parametric YAML recipes in the [webhooks guide](https://timescale.github.io/rsigma/guide/webhooks/), while the engine stays service-agnostic.

- **Config.** `--webhook <FILE_OR_DIR>` (repeatable) and the `daemon.output.webhooks` config key declare `webhooks:` entries, each with an `id`, `kind: detection | correlation`, a `url`, optional `headers`/`body` templates, and optional `timeout`, `retry`, `rate_limit`, `scope`, and `queue_size`. Validated at startup with field-scoped errors.
- **Templating.** `url`, header values, and `body` are rendered per result with the same engine as enrichers (`${detection.*}`/`${correlation.*}` plus `${ENV_VAR}` for secrets). The body is JSON-string-escaped so an attacker-influenced rule title or event field cannot break the payload.
- **Best-effort by design.** Webhooks run as lossy (`on_full=drop`) leaves on the async delivery layer, so a third-party endpoint never blocks the at-least-once token release for durable sinks; anything undeliverable lands in the `--dlq`. Connection/timeout errors, `429` (honoring a capped `Retry-After`), and `5xx` retry; other `4xx` route straight to the DLQ.
- **Rate limiting and isolation.** An optional per-entry token bucket spaces requests; each webhook runs its own bounded queue and worker, so a slow webhook cannot stall other sinks.
- **TLS to internal endpoints.** A per-webhook `tls:` block adds a custom CA bundle (for a relay served by a private CA) and a client cert/key for mutual TLS toward the endpoint. Public endpoints use the system roots with no extra config.
- **Observability.** `rsigma_webhook_requests_total{webhook_id,outcome}` and `rsigma_webhook_request_duration_seconds{webhook_id}`; queue depth, retries, drops, and DLQ routing read from the shared per-sink series keyed by the webhook id.
- **Egress and secrets.** Webhooks use the daemon's egress-filtered HTTP client (`--egress-policy`); keep secrets in the environment and reference them with `${ENV_VAR}`.

### OTLP output sink: export detections over OTLP/HTTP and OTLP/gRPC (#223)

The daemon can now emit detection and correlation results to an OpenTelemetry collector, completing OTLP transport symmetry with the existing OTLP receiver.

- **Two transports.** `--output otlp://host:4317` exports over OTLP/gRPC; `--output otlphttp://host:4318` exports over OTLP/HTTP (protobuf, posted to `/v1/logs`). Append `?compression=gzip` for gzip on the wire. Both require a `daemon-otlp` build.
- **TLS.** The `otlps://` (gRPC) and `otlphttps://` (HTTP) schemes enable TLS, verifying the collector against the bundled public roots by default. `?ca=` verifies against a private CA, `?client_cert=`/`?client_key=` enable mutual TLS, and `?tls_domain=` overrides the verified server name.
- **Mapping.** Each result becomes one OTLP `LogRecord` under an `rsigma` resource and instrumentation scope: the Sigma `level` maps to the OTLP severity (critical to FATAL, high to ERROR, medium to WARN, low to INFO, informational to DEBUG), the rule title is the log body, and the full serialized result is attached as structured attributes.
- **Delivery.** The OTLP sink rides the async delivery layer: batched export with bounded retry and backoff, and terminal failures routed to the DLQ.

### Async sink delivery layer: per-sink workers, retry/backoff, and isolation (#222)

Detection output now flows through a per-sink delivery layer instead of a single inline sink writer. Each `--output` sink runs its own bounded queue and worker task, so a slow or flaky network sink no longer immediately head-of-line blocks the others, and transient failures are retried instead of being dropped to the dead-letter queue on the first error.

- **Per-sink workers.** Each sink drains its own bounded queue, batches opportunistically, retries with capped exponential backoff, and routes a result to the DLQ only after exhausting retries. Fan-out across `--output` sinks is isolated up to each sink's queue depth; a slow durable sink eventually applies backpressure, the honest cost of at-least-once.
- **At-least-once preserved.** An ack-join releases a source's acknowledgment only once every sink has committed the result (delivered or DLQ-parked), so the NATS at-least-once contract survives fan-out. Results still in a worker queue at shutdown are left unacked and redelivered on restart.
- **Per-sink lossy mode.** Append `?on_full=drop` to an `--output` sink to drop results when its queue is full instead of applying backpressure, trading durability for never stalling. The default (`?on_full=block`) keeps at-least-once for durable sinks.
- **Tunable.** `--sink-retry-max`, `--sink-backoff-base-ms`, `--sink-backoff-max-ms`, `--sink-batch-max`, and `--sink-batch-flush-ms` (and their `daemon.output.*` config keys) tune the shared delivery behavior; the per-sink queue depth follows `buffer_size`.
- **New metrics.** `rsigma_sink_queue_depth`, `rsigma_sink_retries_total`, `rsigma_sink_dropped_total`, and `rsigma_sink_delivery_failures_total`, all labeled by `sink`.
- **Input-source metric parity.** The HTTP (`POST /api/v1/events`) and OTLP (HTTP and gRPC) push receivers now feed `rsigma_input_queue_depth` and `rsigma_back_pressure_events_total`, which previously tracked only the stdin and NATS pull sources.

### `rule coverage`: ATT&CK Navigator export and coverage-gap analysis (#221)

A new `rsigma rule coverage` subcommand maps a rule set onto MITRE ATT&CK. It reads the `attack.*` tags off every detection and correlation rule, exports an ATT&CK Navigator layer, and reports coverage gaps against external references, the companion to `rule backtest` in a detection-as-code pipeline.

- **Navigator export.** `--navigator <FILE>` writes an ATT&CK Navigator layer (format 4.5) scored by rule count per technique, the same "score function count" semantics SigmaHQ uses, so a rsigma layer overlays cleanly on the SigmaHQ baseline. Sub-technique scores are kept exact.
- **Cross-references.** `--atomics` diffs against the Atomic Red Team index (techniques with atomics but no rule, and rules whose technique has no atomic), `--baseline` diffs against a baseline Navigator layer (the SigmaHQ heatmap by default), and `--targets` diffs against a plain-text technique list. Bare `--atomics`/`--baseline` fetch their upstream defaults over HTTP with a 7-day on-disk cache and stale-cache fallback; both also accept a local path or an atomic-red-team `atomics/` directory.
- **Sub-technique roll-up.** A rule on `attack.t1059.001` covers a `T1059` target (reported as `covered_via_subtechnique`); a parent rule does not vouch for a specific sub-technique target.
- **Output and exit codes.** The report renders through the shared output layer (`table`, `json`, `ndjson`/`csv`/`tsv` per-technique rows). `--fail-on-gaps` exits `1` when any requested cross-reference reports uncovered techniques; `2` for unreadable rules, `3` for an unfetchable cross-reference input.
- **Config.** A `coverage` section (`atomics`, `baseline`, `targets`, `fail_on_gaps`) flows through `rsigma config init/validate/show/schema`, the `RSIGMA_COVERAGE__*` environment layer, `--config`, and `--dry-run`.
- **Internal.** The multi-path rule loader shared with `backend convert` moved into a crate-level helper so the two commands cannot drift on rule loading.

### `rstix`: Phase 2: STIX relationship and sighting objects (#220)

Phase 2 adds typed STIX relationship and sighting objects (not releasable on its own until `StixObject` dispatch and `Bundle` parsing land).

- **`model::sro`:** `Relationship` (STIX §5.1, common properties via `SdoSroCommonProps` plus `relationship_type`, `source_ref`, `target_ref`, optional `description`, `start_time`, `stop_time`; `RelSourceRef` / `RelTargetRef` type aliases; charset and `stop_time` later than `start_time` enforced at deserialize), `Sighting` (STIX §5.2, common properties plus sighting-specific fields including `description`, `first_seen`, `last_seen`, `count`, `summary`, `sighting_of_ref`, `ObservedDataId` for `observed_data_refs`, and `WhereSightedRef` for identity or location in `where_sighted_refs`; `SightingOfRef` type alias; `Sighting::COUNT_MAX`; count range and `last_seen` ≥ `first_seen` enforced at deserialize), and the `SroObject` enum (`#[non_exhaustive]`). Reference-target rules for `source_ref`, `target_ref`, and `sighting_of_ref` are documented in rustdoc and deferred until bundle-level typed parsing.
- **Deserialize:** `model::type_check` hoisted from `model::meta` for shared `"type"` validation; each SRO type rejects mismatched JSON `"type"` in a single serde pass (`ModelError::UnexpectedObjectType`); no intermediate `serde_json::Value` parse. Leaf SRO and `model::meta` types require JSON `"type"`, a missing `"type"` field is a serde error, not silently defaulted.
- **`QueryableStixObject`:** `QueryValue::Id` added; `get_field` exposes reference fields on SRO and meta types (for example `source_ref`, `sighting_of_ref`, `created_by_ref`).
- **Tests:** `roundtrip_strict` minimal and rich fixtures under `tests/fixtures/spec/sro/`; negative fixtures for relationship type charset, time ordering, sighting count range, `where_sighted_refs` typing, cross-type `"type"` rejects, and missing `"type"`; unit coverage for `SroObject` and `MetaObject` `QueryableStixObject` delegation.
- **Docs:** SRO invariant decisions in `crates/rstix/README.md` and `docs/library/rstix.md`.

### Fibratus conversion: emit the required `version` field (#219)

Fibratus rules require a top-level `version` attribute (the rule content version, distinct from `min-engine-version`); the loader rejects a rule that omits it. The converted YAML envelope never emitted it, so every converted rule failed to load. Reported by @rabbitstack.

- The envelope now emits `version:` right after `id` for both detection and correlation rules, regardless of `emit_metadata`. It defaults to `1.0.0` and is overridable with `-O version=<value>`.

### Fibratus conversion: file and remote-thread macro fixes (#217)

Three Fibratus conversion bugs reported by @rabbitstack are fixed, so the converted rules now use the idiomatic macros the upstream loader expects instead of raw or unmapped predicates.

- **`file_access` rules now map to the `open_file` macro.** The `fibratus_windows` pipeline had no `file_access` handler, so file open rules (Microsoft-Windows-Kernel-File ETW provider) emitted the raw Sigma fields `FileName`/`Image` with no event scope, which the loader rejects. The pipeline now renames `FileName -> file.path` and `Image -> ps.exe` and injects the `open_file` discriminator triple (`evt.name = 'CreateFile' and file.operation = 'OPEN' and file.status = 'Success'`).
- **`file_event` rules now collapse to the `create_file` macro.** The disposition guard was appended after the rule body and lacked the success-status clause, so the run never matched the macro and left a raw `evt.name = 'CreateFile' ... and not (file.operation ~= 'OPEN')` body. The full `create_file` triple is now injected contiguously and in macro order.
- **`create_remote_thread` rules now use the `create_remote_thread` macro** instead of degrading to the bare `create_thread`. The pipeline injects the cross-process guards (`evt.pid != 4`, `evt.pid != thread.pid`) the macro requires.
- **Recognizer.** The macro recognizer now accepts the De Morgan negated-equality form (`not (field ~= 'x')`) as equivalent to a macro's `field != 'x'` clause, so disposition and cross-process guards injected through the pipeline fold back into their macros. `use_macros=false` still emits the raw expansion.
- **Pipelines.** The `add_condition` transformation gained an optional `field_refs` map that injects field-to-field comparisons (lowered through the `fieldref` modifier) rather than literals.

### `rule backtest`: corpus replay with per-rule expectations (#216)

A new `rsigma rule backtest` subcommand replays an event corpus against a ruleset and diffs the per-rule fire counts against declared expectations, the per-rule fixture harness that `engine eval --fail-on-detection` could not provide (that check is corpus-global and passes when any rule fires).

- **Corpus replay.** `--corpus` takes a file or a directory walked recursively, with extension dispatch (`.ndjson`/`.jsonl` as NDJSON, `.evtx` via the evtx feature, everything else through `--input-format`). Correlation state is reset per corpus file so each file is an independent time slice.
- **Expectations.** An optional `--expectations` YAML asserts per rule (by id or title): `at_least`, `at_most`, or `exactly`, optionally scoped to one corpus file. A rule that fires with no covering expectation is surfaced as a potential false positive, governed by `--unexpected` (`fail`/`warn`/`ignore`).
- **Reports.** The report renders through the shared output layer (`table`, `json`, `ndjson`/`csv`/`tsv` per-rule rows) and can be written to `--report` (JSON) and `--junit` (a hand-rolled JUnit XML, no new dependency). It carries per-rule fires, a per-corpus-file breakdown, the unexpected-fire set, and a per-logsource false-positive-density rollup.
- **Exit codes** follow the house scheme: `0` all expectations met, `1` a failed expectation or a policy-failing unexpected fire, `2` unreadable rules, `3` a bad expectations file or corpus path.
- **Config.** A `backtest` section (`rules`, `corpus`, `expectations`, `unexpected`, `pipelines`, and the syslog input knobs) flows through `rsigma config init/validate/show/schema`, the `RSIGMA_BACKTEST__*` environment layer, `--config`, and `--dry-run`.
- **Internal.** The format-aware eval stream loop moved into a shared `commands::eval_stream` module so `engine eval` and `rule backtest` cannot drift on input parsing; eval behavior is unchanged.

### `rstix`: Phase 2: STIX meta objects (#213)

Phase 2 adds STIX meta objects (not releasable on its own until `StixObject` dispatch and `Bundle` parsing land).

- **`model::meta`:** `MarkingDefinition` (STIX §7.2.1 optional common properties, `created_by_ref`, `external_references`, `object_marking_refs`, `granular_markings`; legacy TLP 1.x and current TLP 2.0 encodings; `IS_NON_VERSIONABLE` / `is_non_versionable()`; nine TLP UUID constants), `ExtensionDefinition` (`created_by_ref` required per §7.2.2), `LanguageContent` (`contents` as nested `BTreeMap` for stable JSON key order), and the `MetaObject` enum (`#[non_exhaustive]`).
- **Deserialize:** each meta type validates JSON `"type"` against `TYPE_NAME` in a single serde pass (`ModelError::UnexpectedObjectType`); no intermediate `serde_json::Value` parse.
- **Tests:** `roundtrip_strict` for complete types (meta objects, `ExternalReference`, `GranularMarking`, `ExtensionMap`); subset `roundtrip` for `SdoSroCommonProps` / `ScoCommonProps` fixtures that carry unmodeled SDO keys. Fixtures under `tests/fixtures/spec/meta/` include minimal TLP markings, a rich marking-def with common properties, and cross-type reject coverage. Unit pins for all nine TLP ids.
- **Docs:** STIX object model version vs TLP marking encoding in `crates/rstix/README.md` and `docs/library/rstix.md`.

### Security: transitive `quinn-proto` bump for RUSTSEC-2026-0185

`cargo audit` flagged [RUSTSEC-2026-0185](https://rustsec.org/advisories/RUSTSEC-2026-0185), a high-severity (7.5) remote memory exhaustion in `quinn-proto` from unbounded out-of-order stream reassembly, published 2026-06-22. It reaches the tree transitively through `reqwest -> quinn -> quinn-proto`. A targeted `cargo update -p quinn-proto --precise 0.11.15` moves the workspace and fuzz lockfiles from 0.11.14 to the fixed 0.11.15 with no other dependency changes.

[v0.16.0...v0.17.0](https://github.com/timescale/rsigma/compare/v0.16.0...v0.17.0)

## [0.16.0] - 2026-06-15

**TL;DR**
RSigma v0.16.0 is the "MCP server" release:
* MCP server: a new [Model Context Protocol](https://modelcontextprotocol.io) integration that exposes the Sigma toolchain to AI agents.
  * `rsigma-mcp` crate and `rsigma mcp serve` (opt-in `mcp` feature): typed tools (parse, lint, validate, evaluate, convert, fix) plus field/backend/pipeline introspection and reference resources, with enrichment-aware evaluation (#208).
  * Remote transport and config: Streamable HTTP (`rsigma mcp serve --http`), constant-time bearer-token auth, in-process TLS, and a new `mcp` config section wired through `rsigma config` and the environment layer (#209).
  * Smoke harness: `scripts/mcp-smoke.py` drives a built server end to end over stdio and HTTP across every tool and resource as a standard-library CI job (#210).
  * Prerequisite refactor: the auto-fix applier, modifier/MITRE reference data, and the 75-rule lint catalogue move into `rsigma-parser` so the CLI, the LSP, and the MCP server share one implementation, behavior unchanged (#207).
* `backend convert` per-rule file output: point `--output` at a directory to write one file per converted rule, named from the rule title with the backend's native extension (#205).
* Configurable correlation state caps: `--max-state-entries` exposes the global entry cap and a new `--max-group-entries` bounds a single group's window state, with matching config keys and a per-rule attribute (#200).
* Fibratus conversion fixes: corrected `process_creation`/`process_termination`/`create_remote_thread` field mappings and `registry_event` scoping against the Fibratus 3.0.0 vocabulary, thanks to @rabbitstack (#202).
* Correlation window-mode benchmarks: a throughput suite plus a non-Criterion peak-memory stress target for the `sliding`/`tumbling`/`session` modes shipped in v0.15.0 (#199).
* `rstix`: data-model skeleton and common property containers for the STIX 2.1 library, with leaf-type serde, thanks to @SecurityEnthusiast (not yet releasable on its own) (#201).
* Dependency and security bumps: rolls up six Dependabot PRs and patches three RustSec PostgreSQL advisories (#206).

### Developer tooling: MCP smoke harness (#210)

`scripts/mcp-smoke.py` drives a built `rsigma mcp serve` binary end to end over stdio and Streamable HTTP (with bearer auth), exercising all 11 tools and 3 resources as a post-build sanity check, and runs as the `MCP Smoke` CI job. Standard-library only.

### MCP server: Streamable HTTP transport, bearer auth, and `mcp` config keys (#209)

Adds a remote transport and configuration to the MCP server.

- **Streamable HTTP transport.** `rsigma mcp serve --http <addr>` serves the MCP endpoint at `/mcp` over HTTP (stdio stays the default). Built on rmcp's `StreamableHttpService` mounted on axum.
- **Bearer-token auth.** `--auth-token <token>` (or `RSIGMA_MCP_AUTH_TOKEN`) requires a static token on every request, compared in constant time; requests without it get `401`. The token is flag/env-only and never read from config files.
- **TLS.** `--tls-cert`/`--tls-key` terminate TLS in-process using the daemon's rustls loader (requires the `daemon-tls` feature). Plaintext binds on non-loopback addresses are refused unless `--allow-plaintext`.
- **Config keys.** A new `mcp` config section (`mcp.http_addr`, `mcp.lint_config`, `mcp.rules_dir`) is wired through `rsigma config init/validate/show/schema` and the `RSIGMA_MCP__*` environment layer. The auth token stays flag/env-only by design.

### MCP server: `rsigma mcp serve` and the `rsigma-mcp` crate (#208)

A new [Model Context Protocol](https://modelcontextprotocol.io) server exposes the rsigma Sigma toolchain to AI agents (Cursor, Claude Code, ...) as structured tools. Instead of scraping CLI text, an agent calls typed tools and gets back JSON: ASTs, lint findings with spans and fix availability, evaluation matches, backend queries, and field inventories.

- **`rsigma mcp serve`.** A new command group (`Commands::Mcp`) running the server over stdio, gated behind a new opt-in `mcp` Cargo feature (build with `--features mcp`; the prebuilt binaries and Docker image include it). Flags: `--lint-config` (applied by the lint tool) and `--rules-dir` (a default root for relative path-based tool calls).
- **`rsigma-mcp` crate.** A new library crate built on `rmcp` 1.7 with the `RsigmaMcp` handler and `serve_stdio`. Ten core tools: `parse_rule`, `parse_condition`, `lint_rules`, `validate_rules`, `evaluate_events`, `convert_rules`, `list_backends`, `list_fields`, `resolve_pipeline`, and `list_builtin_pipelines`. Every tool accepts inline content (`yaml`/`condition`/`events`) xor a file `path`; stdout is reserved for the transport and diagnostics go to stderr.
- **`fix_rules` tool.** Applies safe auto-fixes to Sigma YAML (lowercase keys, status/level typos, duplicate removal, ...) preserving comments and formatting, and returns the fixed YAML plus applied/failed/skipped-unsafe counts. Unsafe fixes are never auto-applied. `write: true` (only valid with a file `path`) persists the change to disk; an optional `lint_rules` filter restricts which lint rules are fixed.
- **MCP resources.** `rsigma://lint/catalogue` (the 75-rule catalogue as JSON), `rsigma://reference/modifiers`, and `rsigma://reference/mitre-tactics` let agents ground themselves on the exact lint vocabulary and modifier semantics without spending tool calls.
- **Enrichment-aware `evaluate_events`.** An optional `enrichers` (inline YAML/JSON) or `enrichers_path` parameter builds an enrichment pipeline and enriches results before returning; loader validation errors (including template-namespace checks) come back as structured errors, so the tool doubles as an enricher-config validator.
- **`rsigma_runtime::enrichment::config`.** The enrichers YAML loader (`load_enrichers_file`, `build_enrichers`, `build_enrichers_full`, `EnrichersFile`) moves from the CLI daemon into `rsigma-runtime` so the daemon and the MCP server share one loader. The daemon is rewired to the moved loader with behavior and error text unchanged.
- **Docs.** A new [MCP server guide](https://timescale.github.io/rsigma/guide/mcp-server/), the [`mcp serve` CLI page](https://timescale.github.io/rsigma/cli/mcp/serve/), an `rsigma-mcp` library page, and the `mcp` feature entry in the feature-flags reference.

### MCP server prerequisites: shared fix applier, reference data, and lint catalogue (#207)

Internal refactors that lift three pieces of lint and reference machinery into `rsigma-parser` so the CLI, the LSP, and the upcoming MCP server share one implementation. Behavior is unchanged for existing commands.

- **`rsigma_parser::lint::fix`.** The string-level auto-fix applier (`json_pointer_to_route`, `apply_single_fix_patch`, `apply_rename_key`) moves from `rsigma-cli` into the parser, with a new `apply_fixes_to_source(source, &[&LintWarning]) -> SourceFixOutcome` entry point that applies every safe fix to a YAML string and reports applied/failed counts. The `yamlpath`/`yamlpatch` dependencies move with it. `rsigma rule lint --fix` keeps its file-on-disk behavior through a thin wrapper.
- **`rsigma_parser::reference`.** The `MODIFIERS` and `MITRE_TACTICS` tables move out of the LSP binary (where they were unreachable cross-crate) into a public parser module; the LSP re-exports them so hover/completion are unchanged.
- **`rsigma_parser::lint::catalogue`.** A new `catalogue()` returns per-rule metadata (id, default severity, fix disposition, one-line description) for all 75 lint rules, generated from a single list whose exhaustive match makes adding a rule without a catalogue entry a compile error.

### `backend convert`: per-rule file output when `--output` is a directory (#205)

`rsigma backend convert` can now write one file per converted rule instead of a single concatenated stream. When `--output` points at a directory (an existing directory, or a path with a trailing separator that is created on demand), each rule is written to its own file named after a snake_case slug of the rule title, with the backend's native extension. This was prompted by Fibratus rule-deployment ergonomics: the engine loads one YAML rule per file from its `Rules/` directory, so the split output drops straight in without hand-separating the `---`-joined stream.

- **Naming.** File stems are a slug of the rule title (`Detect Whoami` becomes `detect_whoami`), falling back to the rule id and then a `rule` literal when the title slugifies to nothing. Colliding names get a numeric suffix (`same.yml`, `same_2.yml`) so two rules never overwrite each other. A rule that converts to several documents (for example a `temporal` correlation expanded with `-O temporal_permute=true`) keeps them together in its one file, finalized through the backend so the format-aware separators land inside.
- **Extensions.** A new `Backend::output_file_extension` hook picks the per-rule extension: `yml` for the Fibratus YAML envelope (`txt` for its bare-expression `expr` format), `sql` for PostgreSQL, and `txt` by default. Single-file and stdout output are unchanged.
- **Docs.** The Fibratus backend reference, the rule-conversion guide, and the README document the directory-output workflow (`rsigma backend convert rules/ -t fibratus -p fibratus_windows -o ./Rules/`).

### Fibratus conversion: corrected field mappings and registry event scoping (#202)

Three correctness fixes to the `fibratus_windows` pipeline shipped in #191, found while converting more of the upstream Fibratus rules library.

- **Process field coverage.** `process_creation` and `process_termination` gain the field mappings they were missing against the Fibratus 3.0.0 vocabulary: `OriginalFileName` -> `ps.pe.file.name`, `CurrentDirectory` -> `ps.cwd`, `ProcessGuid` -> `ps.uuid`, `ParentProcessGuid` -> `ps.parent.uuid`, `IntegrityLevel` -> `ps.token.integrity_level`, `Company` -> `ps.pe.company`, `Description` -> `ps.pe.description`, `Product` -> `ps.pe.product`, and `FileVersion` -> `process.pe.file.version`. `process_termination` additionally picks up the `CommandLine`, `User`, `LogonId`, and `Parent*` mappings it previously lacked entirely, so a process-exit rule that touches any of those fields now converts instead of failing.
- **Thread events.** `create_remote_thread` maps `TargetImage` -> `evt.arg[exe]`, so a rule that scopes the injected-into process converts rather than dropping the field.
- **Registry event scoping.** The `registry_event` logsource category now prepends an `evt.category = 'registry'` discriminator as its first condition, the same treatment the other categories already get. Fibratus rejects a rule at load time when it has no event-type scoping by name or category, so without this the converted `registry_event` rules would not load.

### `rstix`: Phase 2: model skeleton and common properties (#201)

Phase 2 (Data Model + Serialization) adds the model skeleton and common property containers. This work is not releasable on its own.

- **`model` module:** `ModelError` and `model::common` property containers, `SdoSroCommonProps` (required `spec_version`, `created`, `modified`; `confidence` as `Option<Confidence>`), `ScoCommonProps` (SCO-only fields), `ExternalReference` (STIX §2.5.2: non-empty `source_name` plus at least one of `description`, `url`, or `external_id` enforced on construction and deserialization), `GranularMarking` (`marking_ref` XOR `lang`; non-empty `selectors`), and `ExtensionMap` / `ExtensionType`.
- **Leaf-type serde:** `serde_impls/` for `StixId`, timestamps, and `Confidence`; typed-ID serde in the `define_typed_id!` macro; inline `LanguageTag` serde.
- **Tests:** fixture-backed integration tests in `tests/spec.rs` (`tests/fixtures/spec/common/`); core serde unit tests in `src/core/`.

### Configurable correlation state caps: `--max-state-entries` and a new per-group entry cap (#200)

The correlation engine's memory bounds are now fully operator-configurable. Previously the global `(correlation, group-key)` entry cap (`max_state_entries`, default 100,000) was a library-only setting with no CLI surface, and nothing bounded the growth of a single group's window state, which grows with `timespan` x event rate on chatty groups.

- **`--max-state-entries <N>`** on `engine eval` and `engine daemon` (config key `daemon.correlation.max_state_entries`) exposes the existing global hard cap. When reached, the stalest entries are evicted down to 90% capacity and a warning is logged, as before. A drift-guard test pins the CLI default to the engine's `CorrelationConfig` default across the two crates.
- **`--max-group-entries <N>`** (config key `daemon.correlation.max_group_entries`, per-rule `rsigma.max_group_entries` custom attribute) is a new, opt-in cap on retained entries within a single group's window state: timestamps for `event_count`, `(timestamp, value)` pairs for `value_count` and the numeric aggregations, and per-referenced-rule hits for the temporal types. On overflow the oldest entries are dropped, which can only under-count (aggregates saturate; a correlation that needed the evicted entries may not fire). Session windows always keep their oldest entry as the span anchor, so truncation cannot silently extend the `timespan` cap. Unset means unbounded, the historical behavior, so existing deployments are unaffected.
- **API.** `CorrelationConfig` gains `max_group_entries: Option<usize>`, `CompiledCorrelation` gains the matching per-rule override, and `WindowState` gains `truncate_oldest(cap, preserve_front)`. The per-rule attribute follows the same resolution order as the other `rsigma.*` correlation attributes: rule override wins over the engine default.
- **Docs.** New flags documented on the `engine eval` and `engine daemon` CLI pages, the configuration file reference, the custom-attributes reference, the processing-pipelines attribute table, and the Performance Tuning guide's correlation-memory section (which also now states that the global cap bounds group count, not bytes within a group, and is global rather than per-rule).

### Correlation window-mode benchmarks: throughput and peak-memory stress suite (#199)

Two new benchmark surfaces for the correlation window modes shipped in #192, prompted by the [SEP #214](https://github.com/SigmaHQ/sigma-specification/issues/214) discussion on memory becoming the bottleneck in stateful window correlation (high-cardinality group keys, long-lived sessions).

- **`correlation_window_modes` Criterion group** (`cargo bench -p rsigma-eval --bench correlation -- correlation_window_modes`): sliding vs tumbling vs session on an identical `event_count` workload. All three modes run at ~1.4-1.5 Melem/s, the window decision in `apply_window_open` is O(1), so declaring `window: session` is free at evaluation time.
- **`correlation_memory` bench target** (`cargo bench -p rsigma-eval --bench correlation_memory`): not a Criterion suite. It installs a counting global allocator and reports peak/settled heap deltas, which Criterion cannot observe. Three scenario families: high-cardinality session keys against the `max_state_entries` cap (1M unique keys held to a 39.8 MiB peak by stalest-first eviction; ~256 B per live session group uncapped), long-lived chatty sessions (8 B per in-window `event_count` event; `value_count` with distinct strings costs ~92 B per event and drops to 63 Kelem/s at 1,800 distinct values per window because the distinct count is recomputed per event), and a three-mode comparison on identical load (identical memory and throughput).
- **Documentation**: results recorded in `BENCHMARKS.md` (new Window Modes and Window-Mode Memory Stress sections plus Key Observations); the Performance Tuning guide's correlation-memory section now documents what the cap does and does not bound, per-event state costs by correlation type, the `value_count` distinct-count hot spot, and the cardinality-flood eviction caveat, and fixes a long-standing inaccuracy (the `max_state_entries` cap is global across all correlation rules, not per rule). The streaming-detection guide links the window-mode semantics to the measured numbers, and the developer testing guide documents the non-Criterion bench target.

### Dependency and security bumps (#206)

Rolls up six open Dependabot PRs into a single merge and patches three RustSec advisories. Rust (workspace `Cargo.lock`), batched via the `patch-updates` group (#197): `log` 0.4.30 to 0.4.32, `chrono` 0.4.44 to 0.4.45, `daachorse` 3.0.0 to 3.0.1, `async-nats` 0.49.0 to 0.49.1, `hyper` 1.10.0 to 1.10.1, and `uuid` 1.23.1 to 1.23.2; `libfuzzer-sys` 0.4.12 to 0.4.13 in `fuzz/Cargo.lock` (#195). CI (all repinned by commit SHA, batched via the `actions-updates` group, #198): `actions/checkout` v6.0.2 to v6.0.3, `github/codeql-action` v4.36.0 to v4.36.2, and `taiki-e/install-action` v2.79.12 to v2.81.4. VS Code extension: `vscode-languageclient` 9.0.1 to 10.0.0 (#196), `@vscode/vsce` 3.9.1 to 3.9.2 (#194), and `esbuild` 0.28.0 to 0.28.1 (#203); the three all touched `editors/vscode/package.json` and `package-lock.json`, resolved by keeping the newest of each and regenerating the lockfile. Security: the transitive PostgreSQL client stack pulled in through `rsigma-convert` moves `postgres-protocol` 0.6.11 to 0.6.12 and `postgres-types` 0.2.13 to 0.2.14 (RUSTSEC-2026-0179, RUSTSEC-2026-0180) and `tokio-postgres` 0.7.17 to 0.7.18 (RUSTSEC-2026-0178), closing the three denial-of-service advisories published 2026-06-12.

[v0.15.0...v0.16.0](https://github.com/timescale/rsigma/compare/v0.15.0...v0.16.0)

## [0.15.0] - 2026-06-11

**TL;DR**
RSigma v0.15.0 is the "new conversion target and Sigma extensions" release:
* Fibratus conversion backend: convert Sigma rules into Fibratus rule YAML for the first endpoint-sensor target, with a `fibratus_windows` field-mapping pipeline, idiomatic macro recognition, ATT&CK label flattening, and sequence-DSL correlation lowering (#191).
* Array matching: `[any]`/`[all]`/`[all_or_empty]`/`[none]` object-scope blocks, implicit any-member matching, and positional indexing (`args[0]`, negative indices), evaluated in the engine and lowered to PostgreSQL JSONB (#159).
* Declarable correlation window modes: `sliding`/`tumbling`/`session` windows plus a session `gap`, end to end across the parser, runtime evaluator, and PostgreSQL conversion, with pySigma-style `correlation_method` selection at convert time (#192).
* `sigma-version`: an optional top-level spec-major attribute that gates breaking spec changes by the declared version (array matching now activates only at major `3`), plus cross-document reference lints (#188).
* `rstix`: a new STIX 2.1 + TAXII 2.1 library crate; Phase 1 lands the core foundation (validated typed IDs, timestamps, deterministic SCO IDs, controlled vocabularies) (#185), thanks to @SecurityEnthusiast.
* Gated match-detail enrichment: a new `MatchDetailLevel` (`off`/`summary`/`full`) that explains why each field matched, off by default so the default wire shape is byte-for-byte unchanged (#186).
* RFC 5424 syslog now strips a leading UTF-8 BOM by default, fixing corrupted `_raw` fields, broken anchored matchers, and BOM-blocked embedded-JSON detection (#187).
* Daemon shutdown fix: `SIGINT`/`SIGTERM` handlers are now installed before the API listener is announced, closing a startup race that could hard-kill the process instead of draining cleanly.

### Fixed

- **Daemon startup signal race.** The daemon now installs its `SIGINT`/`SIGTERM` handlers eagerly, before the API listener is announced and reachable, and reuses those same streams for the serve task's graceful shutdown. Previously the handlers were installed lazily on the serve task's first poll, so a signal arriving in the window between the socket becoming connectable (the kernel completes handshakes from the listen backlog) and that first poll hit the default disposition and killed the process instead of draining cleanly.

### Fibratus conversion backend (#191)

Convert Sigma rules into rule YAML for [Fibratus](https://github.com/rabbitstack/fibratus), an Apache-2.0 kernel-event detection and EDR engine. Fibratus is the first conversion target aimed at an endpoint sensor rather than a centralized log store; rules emitted by `rsigma backend convert -t fibratus` drop into a Fibratus installation's `Rules/` directory and load with the same parser as the upstream rules library.

**Output formats.** Four format names cover two output shapes. `default` (alias `yaml`, `rule`) emits a complete YAML rule document per Sigma rule (`name`, `id`, `description`, `labels`, `condition`, `min-engine-version`, optional `action`) with `---` separators between multi-rule output so the whole stream is a valid YAML document set. `expr` strips the envelope and emits the bare filter expression only, for piping into ad-hoc Fibratus commands.

**Modifier coverage.** Sigma's case-insensitive default flips to Fibratus's case-insensitive operators (`icontains`/`istartswith`/`iendswith`); the `|cased` modifier or `-O case_sensitive=true` flips to the bare forms. Plain literal equality (no wildcards) uses the dedicated string-equality operators `~=` (case-insensitive default) and `=` (`|cased`) rather than a wildcard match, which evaluates more efficiently and reads the way the upstream rules library writes literal equality; the `evt.name` event discriminator always uses the exact `=`. Wildcard-bearing values lower to `imatches`/`matches`. Multi-value OR lists collapse into a single Fibratus list-operator clause (`field iin ('a', 'b')`, `field imatches ('a*', 'b?')`, `field icontains ('a', 'b')`, ...); a `|all` list stays AND-joined because a list right-hand side is OR-only. Regex (`|re`) lowers to the [`regex(field, 'pat1', 'pat2', ...) = true`](https://www.fibratus.io/) filter function, with multi-value lists collapsing into a single call and negation expressed as a leading `not`; patterns that use lookarounds or backreferences are rejected with a structured `UnsupportedModifier` rather than emitting something Fibratus's RE2 engine would reject at load time. CIDR (`|cidr`) lowers to `cidr_contains(field, '...')`, with multi-value lists collapsing into a single variadic call. Numeric comparisons map to `<`/`<=`/`>`/`>=`. `exists` lowers to `field != false` / `field = false` and a `null` value to `field = ''` (Fibratus has no `null` token). Field references are native (`field1 = field2`). Keywords return `UnsupportedKeyword` because Sigma keywords have no bound field and Fibratus operators require one.

**Field naming.** A new `fibratus_windows` builtin pipeline (registered alongside `ecs_windows` and `sysmon`) maps Sigma's PascalCase Windows fields to the lowercase-dotted Fibratus vocabulary and adds the right `evt.name` discriminator per logsource category (`process_creation -> CreateProcess`, `network_connection -> Connect`, `dns_query -> QueryDns`, `registry_set -> RegSetValue`, ...). Most categories map `Image -> ps.exe`, `CommandLine -> ps.cmdline`, `TargetFilename -> file.path`, `TargetObject -> registry.path`, `DestinationIp -> net.dip`, `ImageLoaded -> module.path`, `QueryName -> dns.name`. Field names target the Fibratus 3.0.0 registry: DNS fields live under `dns.*`, loaded executables/DLLs under `module.*` (the legacy `image.*` namespace is deprecated), and Sigma fields with no 3.0.0 equivalent (`SignatureStatus`/`Hashes`/`Imphash` under `image_load`/`driver_load`, `DestinationHostname`/`Initiated` under `network_connection`) are intentionally unmapped so a dependent rule fails conversion instead of emitting a field the loader rejects. The `evt.name` discriminator is injected as the *first* condition (the new `add_condition` `prepend: true` option), so the emitted rule leads with the cheapest, most selective predicate and Fibratus short-circuits before the rule body. On a Fibratus 3.0.0 `process_creation` (`CreateProcess`) event `ps.*` is the *created* (child) process, so `Image`/`CommandLine`/`ProcessId`/`User` -> `ps.exe`/`ps.cmdline`/`ps.pid`/`ps.username` and the spawning process is `ParentImage`/`ParentCommandLine`/`ParentProcessId` -> `ps.parent.exe`/`ps.parent.cmdline`/`ps.parent.pid` (Fibratus 3.0.0 decommissioned the legacy `ps.sibling.*` namespace and unified process attributes under `ps.*`). For `process_access` (`OpenProcess`) the caller is `ps.*` and the opened process is exposed as event arguments, so `TargetImage`/`TargetProcessId` -> `evt.arg[exe]`/`evt.arg[pid]` (matching the upstream LSASS-access rule) and `GrantedAccess -> ps.access.mask.names`. `file_event` (file creation) excludes the `OPEN` disposition (the `create_file` macro semantics) so it does not fire on plain file access, and `registry_set`/`registry_event` map `Details -> registry.data`. The `pipe_created` logsource is intentionally not mapped because Fibratus has no named-pipe visibility without a kernel driver. Use it whenever you convert SigmaHQ Windows rules: `rsigma backend convert rules/windows/ -t fibratus -p fibratus_windows`. ATT&CK tags in `tags:` flatten into Fibratus's `labels:` block via a static MITRE lookup: `attack.<tactic_short_name>` -> `tactic.id`/`tactic.name`/`tactic.ref`, `attack.t<NNNN>` -> `technique.id`/`technique.ref`, and `attack.t<NNNN>.<sub>` -> `subtechnique.id`/`subtechnique.ref` (the base technique and sub-technique live in separate label namespaces matching the upstream Fibratus rules library convention). Unknown tags pass through as `tag.<original>: <original>`.

**Correlation.** Sigma correlation rules lower to Fibratus's inline `sequence ... maxspan ... by <fields> | stage | | stage |` DSL (the form Fibratus 1.10 introduced when it decommissioned `policy: sequence`). The `group-by` fields, shared across every referenced rule, are emitted once as a sequence-level `by field1, field2, ...` clause (the upstream rules-library style) instead of repeated per stage, so multi-field group-by needs no inline bindings. `temporal_ordered` and `temporal` (ordered fallback) emit one `|...|` stage per referenced rule; small-threshold `event_count` and `value_count` expand into N repeated or N distinct stages capped at `-O max_repeated_slots` (default 5), with `value_count` distinctness expressed via positional pattern bindings (`field != $1.field and field != $2.field and ...`). The four math-aggregate types (`value_sum`, `value_avg`, `value_percentile`, `value_median`), thresholds above the cap, range/equality predicates, and multi-rule `event_count`/`value_count` all return `UnsupportedCorrelation` with structured rationales the operator can act on; the coverage matrix in the new [Fibratus backend reference](docs/reference/backends/fibratus.md) is the source of truth.

**Backend options.** `-O action=kill,isolate` appends an `action:` block to every rule envelope. `-O min_engine=3.0.0` sets `min-engine-version:`. `-O emit_metadata=false` drops the `description:` and `labels:` blocks for a minimal envelope. `-O max_repeated_slots=N` raises the correlation cap. `-O case_sensitive=true` forces the bare operators globally. `-O temporal_permute=true` expands a `temporal` (any-order) correlation into one ordered sequence document per permutation of the referenced rules (capped at N <= 3, so 1/2/6 documents per correlation; each permutation gets distinct title and id suffixes), so any matching order alerts; larger correlations return `UnsupportedCorrelation`. `-O use_macros` (default `true`) walks top-level `and` clauses and replaces recognized runs with idiomatic Fibratus macro calls (`spawn_process`, `create_thread`, `write_file`, `read_file`, `open_file`, `create_file`, `set_value`, `open_process`, `open_thread`, ...), greedy-longest-match so a full three-clause `open_file` triple beats the standalone `evt.name = 'CreateFile'` prefix; each clause is matched against both the exact (`=`) and case-insensitive (`~=`) operator forms, so recognition is independent of `-O case_sensitive`, and clauses that match no macro pass through verbatim.

**Correlation window modes.** The backend honors the `rsigma.window` / `rsigma.gap` extension attributes the [Correlation window modes](#correlation-window-modes-declarable-slidingtumblingsession-windows-and-a-session-gap-192) entry above adds. The native `sequence ... maxspan` DSL is itself a sliding total-span constraint per stage, so `rsigma.window: sliding` (the default) is a faithful pass-through and adds no warnings. `rsigma.window: tumbling` returns `UnsupportedCorrelation` because Fibratus has no calendar-aligned bucket primitive. `rsigma.window: session` (the SEP's "should warn" degraded case) still emits a sliding sequence with the rule's `timespan` as `maxspan`, but pushes a warning to the conversion warnings channel noting that the requested per-step `rsigma.gap` is not enforced because Fibratus has no `maxpause`-style inactivity timeout. Two new `-O` options: `correlation_method` (`sliding`/`session`; pySigma-style override that takes precedence over the rule's own `rsigma.window`) and `gap` (default session gap for rules that do not declare their own `rsigma.gap`, used in the warning text). The backend advertises these via the new `Backend::correlation_methods` and `Backend::default_correlation_method` trait methods; `tumbling` is intentionally absent from the advertised list and a `-O correlation_method=tumbling` override is rejected up-front.

**CLI integration.** `rsigma backend targets` and `rsigma backend formats fibratus` list the new target and its formats. The CLI's per-rule output joining now defers to the backend's `finalize_output`, which fixes a latent bug for PostgreSQL's `view`/`continuous_aggregate` formats (they wanted `;\n\n` between statements but got `\n`) and is what makes the Fibratus `---` document separator land correctly on stdout.

### Correlation window modes: declarable `sliding`/`tumbling`/`session` windows and a session `gap` (#192)

rsigma correlation rules can now declare how their `timespan` is anchored to the event stream, via an optional `window` attribute, plus a `gap` field for dynamic session windows, end to end across the parser, runtime evaluator, and PostgreSQL conversion. This is an rsigma-specific extension: a portable-spec version was proposed upstream and declined ([sigma-specification #214](https://github.com/SigmaHQ/sigma-specification/issues/214)), on the grounds that the window strategy is a backend-and-deployment concern rather than portable detection logic. rsigma keeps the capability where it is reliable (a stateful streaming engine has no global transaction caps) and follows the upstream guidance: rule-level window/gap live in the `rsigma.*` extension namespace, and conversion exposes the choice to the converting user the way pySigma's `correlation_methods` do.

- **New `window` attribute** with three values: `sliding` (the default, equal to today's trailing per-event window, so no existing rule changes meaning), `tumbling` (fixed, boundary-aligned, non-overlapping buckets of size `timespan`), and `session` (a dynamic window that extends while consecutive in-group events stay within `gap`, capped by `timespan` as the maximum total span).
- **New `gap` attribute** reusing the existing `timespan` grammar (`Xs`/`Xm`/`Xh`/`Xd`/`Xw`/`XM`/`Xy`). It is required when `window: session` and rejected for the other modes. The parser errors on a session window without a gap, a gap without a session window, and an unknown window mode.
- **`rsigma.*` extension namespace.** `window`/`gap` are accepted both via the `rsigma.*` engine-extension keys (`rsigma.window`, `rsigma.gap`, alongside `rsigma.suppress` and friends), which is the primary spelling, and via the first-class `correlation.window`/`correlation.gap` keys, kept as aliases. The `rsigma.*` spelling wins when both are present. The parser and linter resolve either spelling.
- **Conversion method selection (pySigma-style).** The `Backend` trait gains `correlation_methods` and `default_correlation_method`. The PostgreSQL backend advertises `sliding`/`tumbling`/`session` (default `sliding`), and `rsigma backend convert -O correlation_method=NAME` lets the converting user pick the strategy per backend, overriding a rule's own `window` hint for that conversion. `-O gap=5m` supplies the default session gap for rules that declare none (a rule's own `gap` always wins), so `correlation_method=session` works across whole rulesets. Invalid methods and malformed gaps are rejected both up front in the CLI and per-rule in the backend; `rsigma backend formats <target>` lists the available methods.
- **Runtime evaluation.** The correlation engine honors all three modes: `sliding` keeps the existing trailing per-event window, `tumbling` resets per-group state on epoch-aligned bucket boundaries, and `session` keeps a window open while consecutive in-group events stay within `gap`, restarting after a gap of inactivity or once the total span would exceed `timespan`. A late arrival belonging to an earlier tumbling bucket is discarded rather than allowed to reset the active bucket, so out-of-order stragglers cannot wipe an accumulating count. Engine-level state eviction is window-mode aware: sliding state trims by the trailing cutoff as before, while tumbling/session groups are only dropped whole once stale (trimming their front would forget the bucket/session start and silently weaken the `timespan` cap). The same window logic applies to chained correlations and to event-inclusion buffers. Window bookkeeping is derived from the existing per-group timestamps, so persisted daemon state (snapshots) stays format-compatible and survives upgrades.
- **PostgreSQL conversion.** The backend renders the windowing strategy from the rule's `window`: `tumbling` emits boundary-aligned buckets (`time_bucket` on TimescaleDB, `date_bin` on plain PostgreSQL) sized to the rule's `timespan`, and `session` emits a gaps-and-islands query (`LAG` + a running session id) that honors the `gap` exactly and enforces the `timespan` cap as a post-aggregation filter (recorded as a warning). An absent or `sliding` window keeps the existing per-output_format SQL unchanged, so no existing query changes. Tumbling and session cover every correlation type, including `temporal`/`temporal_ordered`, which bucket or sessionize the combined detections and count distinct referenced rules (order is not enforced, matching the existing temporal path).
- **Conversion warnings channel.** `ConversionResult` gains a `warnings` field and `Backend::convert_correlation_rule_with_warnings`, so a backend can emit non-fatal "should warn" diagnostics (the closest faithful approximation) while still converting, distinct from a hard `ConvertError`. `rsigma backend convert` prints these to stderr.
- **Lint rules.** Four new checks: `invalid_window_mode`, `missing_session_gap`, `gap_without_session`, and `invalid_gap_format`. Both the parser and the linter treat a `window`/`gap` key set to a non-string value (e.g. an unquoted `gap: 300`) as a type error with a quoting hint, rather than silently reading it as absent. The lint catalogue now lists 74 built-in checks plus the 1 reserved enum value (`empty_filter_rules`).
- **API.** `rsigma-parser` gains a `WindowMode` enum (`Sliding`/`Tumbling`/`Session`, default `Sliding`) and `window: WindowMode` plus `gap: Option<Timespan>` fields on `CorrelationRule`, populated from either the `rsigma.*` or the first-class spelling. `rsigma-eval` adds `window_mode` and `gap_secs` to `CompiledCorrelation` and an `apply_window_open` helper. `rsigma-convert` adds the warnings channel described above plus `Backend::correlation_methods`/`default_correlation_method` and `correlation_method`/`gap` options on `PostgresBackend`. The LSP offers a new `correlation-session` snippet that emits the primary `rsigma.window`/`rsigma.gap` spelling.
- **Backward compatible.** `window` is optional and defaults to `sliding`; `gap` is only valid under `window: session`. No existing rule changes meaning or becomes invalid.

### `sigma-version`: gate breaking spec changes by the declared specification major (#188)

rsigma now reads an optional top-level `sigma-version` attribute on a Sigma document: the Sigma specification MAJOR version the document targets (for example `sigma-version: 3`). It is the reference implementation of the rule-level spec-version mechanism proposed as [SEP #213](https://github.com/SigmaHQ/sigma-specification/issues/213), split out of array matching so that every future breaking spec change is gated by one declared version rather than a per-feature escape.

- **Fixed-floor default.** When `sigma-version` is absent, the document resolves to a fixed floor (major `2`, the v2.x line): a constant defined by the specification, not the latest version the tool supports. Existing rules keep their current semantics and are never silently reinterpreted. Only the major is significant (a release string like `"2.1.0"` is accepted and read for its major), since breaking changes occur only at major bumps.
- **Array matching is now gated.** Array-matching bracket selectors (`field[any]`, `args[0]`, ...) are active only at major `3` or higher. A rule that declares `sigma-version: 3` reads a trailing `[...]` as an array selector; at the floor (absent or major `2`) brackets are literal field-name characters, normalized to the escaped form (`args\[0\]`) so the escape-aware evaluator and converters resolve them literally. This is a behavior change to the (unreleased) always-on array matching, with no compatibility cost because the feature has not shipped.
- **Lint rules.** `unsupported_sigma_version` (error) flags a declared major newer than this build implements; `array_matching_without_version` (warning) flags a document that uses bracket-selector syntax but resolves below major `3`, where the brackets would be read literally rather than as selectors. The linter also resolves cross-document references by `id` or `name`, across a whole directory: `sigma_version_mismatch` (warning) flags a correlation/filter and a rule it references that declare different majors, and `unknown_rule_reference` (warning) flags a `correlation.rules` or `filter.rules` entry that resolves to no rule in the linted set (directory scope only, where the index is complete). Directory linting now runs a two-pass index so references resolve across sibling files. The lint catalogue now lists 70 built-in checks plus the 1 reserved enum value (`empty_filter_rules`).
- **API.** `rsigma-parser` gains a `version` module (`SPEC_VERSION_FLOOR`, `SPEC_VERSION_ARRAY_MATCHING`, `SPEC_VERSION_SUPPORTED`, `resolve_major`, `array_matching_enabled`, `is_unsupported`), an optional `sigma_version: Option<u32>` field on `SigmaRule`, `CorrelationRule`, and `FilterRule`, and a `fieldpath::escape_brackets` helper. Gating happens at parse time, so the evaluator and converters consume the already-gated AST with no version logic of their own.

### Array matching: `[any]`/`[all]`/`[all_or_empty]`/`[none]` blocks, implicit any-member, and positional indexing (#159)

rsigma can now match members of arrays in event data, an experimental extension proposed to the Sigma specification and accepted as a Sigma Enhancement Proposal ([issue #158](https://github.com/timescale/rsigma/issues/158), [sigma-specification Discussion #106](https://github.com/SigmaHQ/sigma-specification/discussions/106), [SEP #212](https://github.com/SigmaHQ/sigma-specification/issues/212)). Arrays are first-class in cloud and audit logs (CloudTrail, GCP, Okta, Azure Activity, Kubernetes audit, Windows Event Logs) and there was previously no portable way to match a member. The feature is documented in the new [Array Matching guide](docs/guide/array-matching.md) and ships marked experimental because the surface syntax is still being finalized upstream.

**Three constructs, all expressed with `[...]` selectors on the field path.**

- **Implicit any-member.** A plain field expression matches a scalar or any member of an array (`connections: '1.2.3.1'`), including through dotted paths into arrays of objects (`connections.ip|cidr: '123.1.0.0/16'`). This required fixing a first-match-wins bug in `JsonEvent::get_field`: a dotted path crossing an array now collects every element's leaf value, so any-member matching is correct rather than testing only the first element.
- **Object-scope blocks** `field[any]:`, `field[all]:`, `field[all_or_empty]:`, and `field[none]:` open a nested detection evaluated against a single array member, for same-element correlation (one connection that is both `protocol: TCP` and in a suspicious CIDR). `[any]` requires at least one matching member; `[all]` requires a non-empty array where every member matches; `[all_or_empty]` is `[all]` but also matches an empty or missing array (the vacuously-true reading); `[none]` is the dual of `[any]` (no member matches) and matches an empty or missing array. The block body comes in two forms (the dual approach accepted in SEP #212): a **basic** conjunction map (the common case), and an **extended** nested detection with its own `condition:` plus named element-scoped sub-selections, for per-element `and`/`or`/`not` (for example "any connection in the CIDR that is *not* TCP"). The basic form is the implicit-AND degenerate case of the extended form. Inside a block body, a standalone `.` references the current scalar member (with modifiers, e.g. `.|gte`), so an array of scalars can carry multiple, named, or negated per-element predicates ("any 5xx response code that is not 504").
- **Positional indexing** `field[N]` selects one element, for ordered arrays where each index carries meaning (`args[0]` is the process image, `args[1..]` are parameters). Indices may be negative (`args[-1]` is the last element, counting from the end). It is deterministic: a missing field, a non-array value, or an out-of-range index does not match. It composes with paths and quantifiers (`connections[0].ip`, `rules[any].ip[0]`).

Array selectors are kept strictly distinct from the existing `all` value-list modifier. Only an unescaped trailing `[...]` is a selector; a literal bracket in a field name is escaped as `\[` / `\]` (mirroring the existing `\*` / `\?` wildcard escaping), so `args\[0\]` matches a field literally named `args[0]` rather than index 0.

**New lint rule.** `flattened_array_correlation` (warning) flags two or more sibling keys that share a quantified array prefix (e.g. `connections[any].protocol` and `connections[any].ip`); they open independent scopes and do not correlate on the same element, so the rule points authors at the object-scope block form. The lint catalogue now lists 66 built-in checks plus the 1 reserved enum value (`empty_filter_rules`).

**Conversion.** A new `Backend::convert_array_match` hook lowers the constructs where a backend can express them and errors with `UnsupportedArrayMatching` otherwise, never emitting a query with different semantics. The PostgreSQL/TimescaleDB backend lowers object-scope blocks to `EXISTS` / `NOT EXISTS` over `jsonb_array_elements` (guarded by `jsonb_typeof(...) = 'array'`) and positional indices to `->n` / `->>n` (negative subscripts on PG 11+), in JSONB mode. Because `[none]` and `[all_or_empty]` must match an empty or missing array, they lower to a `CASE` that only unnests an actual array and treats a missing/null value as a match, so `jsonb_array_elements` is never applied to a scalar. The extended block body lowers to the same per-element primitive with a boolean inner predicate (the nested `condition:` becomes `OR` / parenthesized `NOT` over the element alias), so it costs no backend coverage. A backend that cannot lower a positional `field[N]` index rejects it (via the new `Backend::supports_field_index` capability) rather than emitting a literal field reference that would diverge from the evaluator; LynxDB, other text backends, and PostgreSQL flat-column mode report the construct as unsupported. Positional indexing is unexpressible in Elasticsearch query DSL because Lucene arrays are unordered sets, which is the strongest argument for evaluating the index in the engine.

**AST and API.** `rsigma-parser` gains `ArrayQuantifier` (`Any`, `All`, `AllOrEmpty`, `None`) and the `Detection::ArrayMatch` / `Detection::And` / `Detection::Conditional` variants, plus a `fieldpath` module of shared escape-aware helpers (bracket unescaping and unescaped-bracket detection) reused by the evaluator and converter; `rsigma-eval` gains the matching `CompiledDetection` variants. The rule index, bloom filter, and cross-rule Aho-Corasick prefilters no longer prune array-valued fields.

**Tests.** New parser, evaluator, and converter tests cover the flat-array, object-array fan-out, any/all/none/all_or_empty correlation and empty-array semantics, scalar-member, nested-quantifier, mixed-map, positional-index (including negative indices), extended-block (per-element negation, disjunction, and `[all]` with a nested condition), `.` scalar-element marker, and escaped-bracket literal-field cases, plus PostgreSQL golden SQL and unsupported-backend errors.

### Strip the UTF-8 BOM from RFC 5424 syslog messages (#187)

RFC 5424 section 6.4 mandates that a UTF-8 `MSG` begin with a byte order mark (`U+FEFF`, bytes `EF BB BF`) as an encoding marker, not as content. `syslog_loose` preserves it verbatim, and `str::trim()` does not remove it (`U+FEFF` is not Unicode `White_Space`), so the BOM previously leaked into the parsed event: it corrupted the `_raw` field and anchored matchers (`startswith`, exact equality), and it blocked embedded-JSON detection because `serde_json` errors on a leading BOM, silently degrading a BOM-prefixed JSON payload to a key/value event.

- **The syslog adapter now strips a single leading BOM from the message body by default**, gated by a new `SyslogConfig.strip_bom` field (defaults to `true`).
- **Opt out** with `rsigma engine eval --syslog-strip-bom false` / `rsigma engine daemon --syslog-strip-bom false`, or the `input.syslog_strip_bom` / `eval.syslog_strip_bom` config keys, to keep the message byte-for-byte.

### `rstix`: STIX 2.1 + TAXII 2.1 library crate, Phase 1 core foundation (#185)

Introduces `rstix`, a new workspace library crate for native STIX 2.1 and TAXII 2.1 support. This first phase lands the core foundation only; the object model, serialization dispatch, pattern engine, validation pipeline, and graph/marking/store/TAXII runtime behaviours are deferred to later phases.

- **Core primitives** (`rstix::core`): a validated `StixId` in `{type}--{uuid}` form with 42 typed-ID wrappers and SDO/SCO/SRO/Meta kind discriminants; `StixTimestamp` and `TaxiiTimestamp`, where `StixTimestamp` preserves fractional-second precision for round-tripping but compares and hashes by instant so the same moment with different digit widths is treated as equal; `Confidence` plus six interchange scales (None/Low/Medium/High, Admiralty, 0-10, WEP, DNI, MISP); `SpecVersion`; `LanguageTag`; and the `QueryableStixObject` / `QueryValue` query traits.
- **Deterministic SCO IDs** (`rstix::id`): `generate_sco_id` derives UUIDv5 identifiers from RFC 8785 (JCS) canonicalized contributing properties under the STIX namespace. Per-type property selection follows STIX 2.1, including single-hash selection by preference order, the spec-mandated UUIDv4 fallback for `process` and for objects with no contributing properties present, and a first-available-hash fallback for non-preferred algorithms. The generated IDs are pinned against python-stix2 golden vectors.
- **Vocabulary tables** (`rstix::vocab`): open and closed STIX controlled vocabularies and the ordered `OpinionValue` enum, backed by compile-time `phf` sets.
- **Surface**: `#![forbid(unsafe_code)]`, a single default `serde` feature, and `parse_bundle` reserved as a `NotImplemented` entry point for the next phase. The workspace crate map, architecture page, and feature-flags reference are updated for the new crate.

### Gated match-detail enrichment for detection results (#186)

`matched_fields` entries can now explain *why* each field matched, gated behind a new opt-in verbosity level so the default wire shape is byte-for-byte unchanged.

- **New `MatchDetailLevel { Off, Summary, Full }`** on `rsigma-eval`, configured via `Engine::set_match_detail` (and the `CorrelationEngine` passthrough). `Off` is the default and preserves the historical `{field, value}` shape exactly; all new keys are `Option`/skipped on serialization, so existing sinks, the daemon NDJSON wire format, and the golden tests are unaffected unless a caller opts in.
- **`Summary`** adds `selection` (the originating named detection), `matcher` (a new `MatcherKind` enum: `exact`, `contains`, `startswith`, `endswith`, `regex`, `one_of`, `cidr`, `numeric`, `exists`, `fieldref`, `null`, `bool`, `expand`, `timestamp`, `keyword`), and `case_sensitive`. **`Full`** additionally records `pattern`, the value the matcher tested against (truncated for very long pattern sets). Negated matchers set `negated: true`.
- **Closed two long-standing reporting gaps** (visible only at `Summary`/`Full`, so `Off` is untouched): keyword detections, which previously contributed nothing to `matched_fields`, are now reported under the sentinel field `"keyword"`; and `null`-on-absent matches, previously invisible because the field had no value, are now reported with `value: null`.
- **New `CompiledMatcher::describe()`** (returning `MatchDescriptor`) produces the structural description used to populate these fields. It runs only when a rule matches and only above `Off`, so the non-matching hot path is unchanged.
- **CLI/runtime plumbing**: `rsigma engine eval --match-detail <off|summary|full>`, `rsigma engine daemon --match-detail <…>` plus the `daemon.engine.match_detail` config key, and `RuntimeEngine::set_match_detail` (carried across hot reloads).

[v0.14.0...v0.15.0](https://github.com/timescale/rsigma/compare/v0.14.0...v0.15.0)

## [0.14.0] - 2026-06-05

**TL;DR**
RSigma v0.14.0 is the "layered config, structured output, and correctness/hardening" release:
* Layered YAML configuration with explicit precedence (flag > env > project > user > system > default) plus a new `rsigma config` group (`init`, `validate`, `show`, `schema`, `path`, `reload`).
* Structured output everywhere: a global `--output-format <json|ndjson|table|csv|tsv>` selector with a TTY-aware default, plus global `--color`, `--quiet`, and `--no-stats`.
* Custom linter tag namespaces via a repeatable `--tag-namespace` flag and a `tag_namespaces` config key, so organisation-specific tags no longer force disabling `unknown_tag_namespace` wholesale, thanks to @fwosar.
* Sigma correctness: multi-field `value_count` composite keys, compile-time rejection of multi-field numeric aggregations, empty `value_median` returns `None`, cross-crate detection-name selector consistency, and convert-side rejection of modifiers it cannot express.
* Runtime hardening: a category-based HTTP egress policy (SSRF/cloud-metadata defense applied at DNS resolution), a 10 MiB enricher response cap, hot-reload that preserves engine tuning, and fail-closed dynamic-source resolution.
* Evaluator and parser robustness: compile-time rejection of conflicting detection-modifier combinations, allocation-free `JsonEvent` dot-path traversal, and CLI diagnostics that stop silently swallowing invalid `status` / `level` / `related:` metadata.
* Detached dynamic sources: pipeline-embedded `sources:` now warns louder on stderr and through the daemon hot-reload path.
* Release pipeline, CI, Docker, and supply-chain hardening before publish, two batched Dependabot rollups, and a docs-accuracy sweep across the site.

### Documentation accuracy: TLS, feature flags, metric and lint counts, CLI surface, endpoint inventory, benchmark freshness (#181)

A docs-only sweep that closes the accuracy gaps that accumulated over the v0.13.x line. No source code changes; every fix points the documentation at the actual behaviour that ships in the binary.

- **Daemon TLS is no longer described as roadmap.** `docs/reference/http-api.md` and `docs/reference/architecture.md` previously told operators that in-process TLS termination was planned and linked to issue #128. The `daemon-tls` Cargo feature, the `--tls-cert` / `--tls-key` / `--tls-client-ca` / `--tls-min-version` flag set, and the SIGHUP cert hot-reload all shipped in the v0.14.0 release window; both pages now point at the existing `security.md#tls-termination-for-the-api-listener` write-up instead.
- **Feature flag catalogue matches the manifest again.** `docs/reference/feature-flags.md` opened by claiming a workspace of seven crates (it has been six since the binary / `rsigma-cli` split). The `daemon-tls` row listed `rustls-pemfile` as a pulled-in dependency; the actual manifest pulls `rustls`, `tokio-rustls`, `rustls-pki-types`, `x509-parser`, `hyper`, `hyper-util`, and `tower-service`. The "per-feature CI matrix" section described a per-feature opt-in matrix that does not exist in `.github/workflows/ci.yml` today (CI runs `--all-features` plus the three-OS test matrix). All three drifts are corrected, and the production-recommended `cargo install` recipe now includes `daemon-tls`.
- **Metric counts agree across the three pages that publish them.** `docs/reference/metrics.md` headlined "30 metric names across four concerns" while its own section headings summed to 37 rows; the actual registry in `crates/rsigma-cli/src/daemon/metrics.rs` exposes 38 metric names under `--all-features` (33 always-present plus 3 OTLP and 2 TLS gated on the matching build features), grouped into seven concerns. Engine core is 17 metrics, not 16. `docs/guide/streaming-detection.md` and `docs/guide/observability.md` propagated the stale "27" number; both are now aligned, and observability gains the previously missing enrichment (6) and TLS (2) rows.
- **Lint rule counts are honest.** `docs/reference/lint-rules.md` claimed 66 built-in checks; one of them (`empty_filter_rules`) is enum-only and not emitted in production. Page now reads "65 built-in checks plus 1 reserved enum value". The "Filter rules (7)" heading was actually a table of 8 rows including the reserved variant -- relabelled "Filter rules (8 IDs, 7 emitted)". The "Detection-modifier hygiene (5)" heading listed 7 rows that are not duplicates of the detection section above -- relabelled "Detection-modifier hygiene (7)" with the misleading "subset of the detection rules above" wording removed.
- **CLI global flags are fully documented.** `docs/cli/index.md` listed only `--log-format` and asserted "every subcommand accepts one global flag", missing the other four globals (`--output-format`, `--color`, `--quiet`, `--no-stats`) that have shipped alongside it. The overview now describes all five with their defaults, accepted values, effect, and the layered **flag > env > config > default** precedence model. The command tree gains the previously omitted `rule migrate-sources` entry, and `docs/cli/rule/lint.md` drops the stale command-local `--color` flag (color is global now) and documents the four machine renderers (`json`, `ndjson`, `csv`, `tsv`) the lint command honours when `--output-format` is set explicitly.
- **Command-group overviews list every group.** `docs/getting-started/concepts.md` claimed "the five command groups" but the table only listed four (`engine`, `rule`, `backend`, `pipeline`); add the missing `config` row with its six subcommands (`init`, `validate`, `show`, `schema`, `path`, `reload`). The `rule` row picks up `migrate-sources`. `docs/reference/output.md` drops `rule validate` from the `table` output consumers (the command always prints its bespoke per-file summary regardless of `--output-format`) and spells that out so operators are not surprised when the selector does nothing on that command.
- **`POST /api/v1/sources/resolve/{source_id}` is in the HTTP API inventory.** The daemon registers both the body variant (`/api/v1/sources/resolve` with a JSON body that names one source) and the path-parameter variant (`/api/v1/sources/resolve/{source_id}` with no body). Only the body variant was documented; the path variant now appears in both the summary table and a short body section with the success response (`200 {"status":"resolve_triggered","source_id":"..."}`) and the two failure responses (`404` when no dynamic sources are configured, `429` when a refresh for the same source is still in flight).
- **Benchmark figures are labelled as captured on v0.9.0.** `BENCHMARKS.md` (and the docs-site mirror `docs/benchmarks.md` that includes it) carried `Date: 2026-05-07` / `Version: 0.9.0` headers; the workspace has since shipped through v0.13.0 and parts of the hot path have moved. Relabel as "Date captured" / "Captured on version" and add a one-paragraph freshness admonition that asks anyone refreshing the numbers to update the metadata block in the same commit.
- **Site-level loose ends.** The `llmstxt` plugin block in `mkdocs.yml` now lists `rule/migrate-sources`, every `cli/config/*` page, `reference/output.md`, `reference/configuration.md`, and `guide/enrichers.md` -- five public pages that an LLM consuming the generated `llms.txt` had no way to surface before. `docs/developers/testing.md` had a stale CLI E2E table ("12 files / 167 tests") that missed seven files added since (`cli_config.rs`, `cli_daemon_enrichment.rs`, `cli_daemon_fields_observer.rs`, `cli_daemon_tls.rs`, `cli_migrate_sources.rs`, `cli_output_format.rs`, `cli_sources_deprecation.rs`); the page now lists 19 files with their per-file test counts and asks readers to verify the exact total against their tree rather than copy a stale number forward.

### Eval and convert internals: modifier validation, dot-path perf, golden routing (#180)

Three independent quality fixes for the evaluator and converter that all surface bugs the previous code silently swallowed or paid an avoidable allocation for.

**Conflicting modifier combinations are now rejected at compile time.** `compile_detection_item` previously turned the parsed modifier list into a flat boolean context and dispatched through `compile_value` in a fixed precedence order. Whichever flag the dispatch checked first won, so a rule declared as `Field|cidr|contains` silently produced a CIDR match with `contains` dropped, `Field|re|contains` produced a regex match with `contains` dropped, `Field|gt|contains` ran the numeric comparison and dropped `contains`, `Field|exists|contains` collapsed to an existence check that dropped both the substring matcher and the value, `Field|wide|utf16` silently picked whichever UTF-16 dialect the dispatch implemented first, and `Field|i` with no `|re` silently became a no-op. The rules still compiled, still matched something, but the semantics were never what the author wrote. A new `validate_modifiers` pass runs before `compile_value` and rejects five categories of contradiction: more than one operator per item (the operator set spans `contains` / `startswith` / `endswith` / `re` / `cidr` / `exists` / `fieldref` / `gt` / `gte` / `lt` / `lte` and every timestamp part); more than one UTF-16 encoding from `wide` / `utf16` / `utf16be`; `base64` together with `base64offset`; any value transformation (`base64` / `base64offset` / `wide` / `utf16` / `utf16be` / `windash` / `expand`) on a field that also carries a non-string operator that does not consume the transformed value; and the regex flag modifiers (`|i` / `|m` / `|s`) without `|re`. Legal combinations stay legal: `|re|i|m|s`, `|base64|wide`, `|contains|cased`, `|contains|all` with multiple values, `|contains|neq`, `|re|neq`, and a single timestamp part all continue to compile. Errors flow through the existing `EvalError::InvalidModifiers` variant with a message that lists every offending modifier so the rule author can pick which one to drop. The full SigmaHQ corpus (`rules/` plus `rules-compliance/` plus `rules-emerging-threats/` plus `rules-placeholder/` plus `rules-threat-hunting/`, ~3.7k detection rules at the pinned CI SHA) compiles unchanged.

**`JsonEvent` dot-path traversal no longer allocates per lookup.** `JsonEvent::get_field` is called once per detection item per event for every nested-field rule (`process.command_line`, `actor.id`, …) and also drives keyword scans, group-key extraction for correlation, value-count and numeric aggregation field reads, FieldRef matchers, and timestamp extraction. The dot-notation branch previously did `let parts: Vec<&str> = path.split('.').collect();` and walked the slice, allocating a small vector on every lookup whose only purpose was to be sliced once per recursion. The walker now consumes the leading segment with `str::split_once('.')` on each recursion and re-passes the unconsumed path on the array branch (matching the existing OR semantics for `events.actors.name` style lookups). The pathological trailing-dot case (`a.b.`) and consecutive-dot case (`a..b`) keep matching `None` rather than falsely returning the leaf or panicking; two regression tests cover both inputs.

**Postgres and LynxDB goldens are now routed through `convert_collection`.** Both runners previously parsed the `SigmaCollection` and called `Backend::convert_rule` in a loop, bypassing the orchestration layer that the `rsigma backend convert` CLI uses. The gap meant that pipeline-state plumbing, per-rule error collection, and the `_rule_tables` / `_rule_schemas` / `_rule_queries` correlation map injection were never exercised by the goldens. Both `tests/golden_postgres.rs` and `tests/golden_lynxdb.rs` now invoke `convert_collection(&backend, &collection, &[], "default")` and assert on the flattened query output, with a hard assertion on `output.errors.is_empty()` so a silent partial conversion now fails the test instead of producing an empty `actual` string. The 20 existing goldens (11 Postgres, 9 LynxDB) pass unchanged.

### Parser and CLI diagnostics: invalid metadata, output controls, panic-free migrate (#179)

Tightens five small but visible cracks in the parser and CLI surface that all silently swallowed problems an operator was almost certainly trying to catch.

**Invalid `status` / `level` and malformed `related:` entries are now surfaced.** `parse_detection_rule`, `parse_correlation_rule`, and `parse_filter_rule` previously coerced any unparseable `status:` or `level:` into a silent `None` (`get_str(m, "status").and_then(|s| s.parse().ok())`), and `parse_related` `filter_map`ped away any item that was not a mapping, was missing `id`/`type`, or carried an unknown `type`. A typo such as `status: stabel` or `type: derved` round-tripped to the in-memory rule with the field absent and no diagnostic. The parsers now thread a `&mut Vec<String>` for warnings, push index-qualified messages (`related[2] invalid type 'derved' (expected one of: derived, obsolete, merged, renamed, similar)`), and let `parse_sigma_yaml` extend `SigmaCollection.errors` with the result. Existing CLI surfaces (`rule parse`, `rule validate`, the "Loaded rules" path) already render `collection.errors`, so the new warnings flow through unchanged.

**New `SigmaCollection` ergonomics.** Three helpers cover the "treat any error as failure" path that downstream callers were re-implementing each time: `SigmaCollection::has_errors()`, `SigmaCollection::error_count()`, and `SigmaCollection::into_result()` (consumes the collection and returns `Err(Vec<String>)` when anything failed, `Ok(self)` on a clean parse). The stale doc on the `errors` field that referenced a non-existent `collect_errors` flag is replaced with the actual contract.

**`rule lint` honours `--quiet` and `--no-stats`.** Both global flags had no effect on the human renderer, so CI scrapers that piped only findings still got a "Loaded lint config: …" progress line on stderr and a "Checked N file(s): … passed, … failed" trailing summary on stdout. The summary block is now gated by `OutputCtx::show_stats()` and the config-load progress by `show_progress()`; findings still print under both flags. The structured `tracing::info!("Lint summary", …)` event continues to fire so log-based consumers still see the per-run totals.

**Invalid `global.output_format` / `global.color` config values now warn instead of silently falling back.** A typo like `output_format: xml` or `color: rainbow` in the YAML config used to bypass the `OutputFormat::parse` / `ColorChoice::parse` filter, return `None`, and revert the operator to the TTY-aware defaults with no signal. A new `output::warn_invalid_global_output` wrapper between `config::discovered_global_output` and `OutputCtx::resolve` validates both strings, emits a stderr warning that lists the accepted alternatives, and strips the bad value so the resolver still falls back cleanly. The command itself still succeeds because the warning is informational.

**`rule migrate-sources` no longer panics on a pipeline read race.** After writing the extracted `sources.yml`, the rewrite loop in `cmd_migrate_sources` re-read each pipeline file with `std::fs::read_to_string(path).unwrap()`. A file deleted between scan and rewrite (or a permission flip on a flaky filesystem) crashed the CLI. The read now matches the soft-error pattern the `std::fs::write` call below it already used: print a `warning:` line, skip the offending pipeline, and keep going. The extracted sources file is already on disk at that point, so a single unreadable pipeline does not invalidate the other rewrites.

### Release pipeline, CI, Docker, and supply-chain hardening

Tightens every link in the release chain before v0.14.0 ships so the act of publishing itself does not undermine the correctness work that already landed.

**`publish.yml`** no longer masks `cargo publish` failures with `|| echo "::warning::… already published or failed"`. A new pre-flight step dry-runs every crate in dependency order before any side-effecting publish; authentication, lockfile drift, and dependency-resolution issues now abort the workflow before any crate hits crates.io. Every actual publish passes `--locked`. The `workflow_dispatch` trigger keeps the dry-run rehearsal path; only `release: published` touches the real registry. The `Swatinem/rust-cache` step was removed to close a cache-poisoning vector against the signed artifacts.

**`release-binaries.yml`** pins the toolchain through `dtolnay/rust-toolchain@... stable` with `targets:` set inline (replacing the unpinned `rustup update` plus follow-up `rustup target add`). After downloading the per-target archives, the release job generates a `SHA256SUMS` manifest and uploads it as a release asset, covered by the same `actions/attest-build-provenance` subject path as the archives. Consumers who do not pull the SLSA attestation can still verify download integrity against the manifest.

**Workspace.** `rust-toolchain.toml` pins ambient `cargo` invocations to the MSRV of 1.88.0, so contributors who do not pass `+stable` build against the same Rust the MSRV CI job uses. A new `[profile.release]` block enables `lto = "thin"`, `codegen-units = 1`, and `strip = true`. The pin surfaced an existing 1.88.0 clippy / rustdoc backlog (collapsible-else, uninlined-format-args, duplicated `#[cfg(feature = "daemon-tls")]`, broken intra-doc links, unclosed `<host>` HTML tags); this release ships the cleanup so `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo doc --workspace --no-deps -D warnings -D rustdoc::broken-intra-doc-links` are gate-green.

**CI.** The Sigma corpus regression job now fetches `SigmaHQ/sigma` at a pinned commit (bumped by editing `SIGMA_CORPUS_SHA` in `ci.yml`) instead of `master` tip, so an upstream rule edit cannot turn the workspace red without a deliberate commit here. The MSRV check gains `--all-targets` so a test- or example-only dependency that requires a newer Rust cannot slip past the MSRV gate. The coverage job uploads `lcov.info` as an artifact for external trackers. A new `doc` job runs `cargo doc --workspace --all-features --locked --no-deps` with the strict rustdoc gate so a future broken intra-doc link fails CI rather than landing silently.

**Docker.** Both `cargo build` stages in the `Dockerfile` add `--locked`, and `rust-toolchain.toml` is part of the dependency-cache layer so the toolchain version is part of the layer's cache key. `.dockerignore` excludes `/fuzz`, `/tests`, `/docs`, `/docs-drafts`, `/site`, and `/benches` from the build context (root-anchored so per-crate `tests/` subdirectories are unaffected). The Grype vulnerability scan runs as a 2-leg matrix (`amd64` × `arm64`) so arch-specific CVEs cannot land on a release image unnoticed; SARIF uploads label findings by arch in the Security tab.

**Supply chain.** `deny.toml` denies wildcard dependency versions (`wildcards = "deny"`), surfaces unmaintained-crate advisories via `unmaintained = "workspace"`, and grows a quarterly-review note plus "Last reviewed" date on the `RUSTSEC-2021-0153` ignore. The `audit` workflow now triggers on `deny.toml` and its own workflow file in addition to manifest and lockfile changes, and pulls `cargo-audit` from `taiki-e/install-action` prebuilds instead of compiling it from source on every invocation. Dependabot picks up two new ecosystems: `docker` against `/` (so a new digest for the pinned `rust:1-alpine` base image surfaces as a PR) and `npm` against `/editors/vscode` (so the extension's TypeScript / `@vscode/vsce` / eslint deps follow the same weekly batching as the Cargo deps).

### Runtime hardening: HTTP egress policy, body cap, hot-reload tuning, fail-closed dynamic sources (#167)

Cluster of P0 hardening fixes for the daemon's HTTP surfaces and rule hot-reload. None of these were exploitable in a default deployment, but each silently produced behavior different from what the operator (or rule author) wrote, and all of them ship together before v0.14.0.

**HTTP egress policy for sources and enrichers.** Both the dynamic-source HTTP resolver and the HTTP enricher previously accepted any URL declared by a rule or pipeline, including the cloud-metadata IMDS endpoint at `169.254.169.254`, IPv6 link-local (`fe80::/10`), and the AWS IPv6 metadata address `fd00:ec2::254`. The new `rsigma_runtime::EgressPolicy` describes a category-based deny list applied at *DNS resolution time* (`EgressFilteredResolver` implements `reqwest::dns::Resolve`), so DNS rebinding cannot defeat host-string checks. Three presets ship: `default` (block link-local + cloud metadata, allow loopback + private), `strict` (also block loopback + RFC1918 private), and `permissive`. Per-category builders (`with_block_link_local`, `with_block_cloud_metadata`, `with_block_loopback`, `with_block_private`) cover the in-between cases. The policy is selectable on `rsigma engine daemon` via `--egress-policy <default|strict|permissive>` and on the layered YAML config via `daemon.engine.egress_policy`. Default is `default`.

**HTTP enricher response body cap.** `HttpEnricher::enrich` used to consume the upstream body via `reqwest::Response::bytes`, which buffers the entire response into memory. A misbehaving enrichment endpoint streaming an unbounded body could OOM the daemon. The fetch path now checks `Content-Length` up-front and streams chunks with a 10 MiB ceiling (`DEFAULT_ENRICHER_MAX_RESPONSE_BYTES`, matching the existing source-side cap), configurable per enricher via `with_max_response_bytes`.

**Engine tuning survives hot-reload.** `LogProcessor::reload_rules` rebuilt the `RuntimeEngine` through `RuntimeEngine::new`, which defaults `bloom_prefilter` off, `bloom_max_bytes` to `None`, and (with `daachorse-index`) `cross_rule_ac` off. Daemons that enabled those flags at startup silently lost them on every reload. The reload path now snapshots those settings on the old engine via three new accessors (`RuntimeEngine::bloom_prefilter`, `bloom_max_bytes`, `cross_rule_ac`) and replays them on the new engine before `load_rules` runs.

**Dynamic-source reload fails closed.** `RuntimeEngine::load_rules` resolved dynamic sources inside `block_in_place` and, when resolution returned an error, logged a warning and continued with the captured pipelines as-is. `${source.*}` placeholders stayed unexpanded, producing rules with semantics different from the operator's intent. On a hot-reload this silently replaced a healthy engine with a broken one. Both the "resolver failed" and "no tokio runtime available" branches now return an error from `load_rules`, so `LogProcessor::reload_rules` propagates it and skips the engine swap. The captured pipelines are restored before the error returns so a retry sees the same input state.

**Shared HTTP client for dynamic sources.** `resolve_http_with_limit` constructed a fresh `reqwest::Client` on every call. Under a refresh storm (a dynamic-source pipeline polling several feeds every 30 seconds) this rebuilt TLS state, DNS resolvers, and connection pools each iteration. A process-wide `OnceLock<Arc<reqwest::Client>>` exposed through `sources::http::shared_http_source_client` now backs every source fetch; per-call timeouts ride along via `RequestBuilder::timeout(...)`. HTTP enrichers already shared an `Arc<reqwest::Client>` (`build_default_http_client`), and the policy resolver above is wired through both clients.

**API additions.** `pub use` from `rsigma-runtime`: `EgressDenial`, `EgressFilteredResolver`, `EgressPolicy`, `default_egress_policy`, `set_default_egress_policy`, `enrichment::http::DEFAULT_ENRICHER_MAX_RESPONSE_BYTES`, `sources::http::shared_http_source_client`. `EngineStats` now derives `Debug` / `Clone` / `Copy`. `HttpEnricher::with_max_response_bytes` is the only new method on an existing public type.

**Tests.** Cumulative: 12 new unit + integration tests across `rsigma-runtime` (egress policy categories, IPv4-mapped IPv6 recursion, builder overrides, filtered resolver against literal `169.254.169.254` and `8.8.8.8`, body-cap rejection via `Content-Length`, body-cap rejection via chunked-stream overflow, reload tuning preservation, fail-closed dynamic source, shared client `Arc` identity) plus 2 new integration tests in `rsigma-cli` (`engine.egress_policy` config-to-flag flow and clap rejection of an invalid policy value). The 14 enrichment integration tests (wiremock on 127.0.0.1) and the 35 source integration tests continue to pass under the default policy.

### Sigma correctness: multi-field correlations, empty median, unsupported convert modifiers (#166)

Closes a cluster of silently-wrong evaluation and conversion behaviors so v0.14.0 ships none of them.

**Multi-field `value_count` now uses a composite distinct-key.** Previously the engine read `fields.first()` and ignored the rest, so `field: [User, SrcIp]` over events with the same user from different source IPs counted as one distinct value. The fix joins the rendered field values with the ASCII Unit Separator (`\u{1f}`) and counts distinct tuples; a missing field on any component drops the event (matching the prior single-field behavior). The single-field hot path keeps its old allocation profile.

**Multi-field `value_sum` / `value_avg` / `value_percentile` / `value_median` are now rejected at compile time.** The Sigma spec does not define how to combine several numeric fields under one of these aggregations. The previous behavior silently used only the first field and dropped data. The compiler now returns a structured `CorrelationError` listing the offending fields.

**Empty `value_median` windows now return `None`.** They used to return `0.0`, which spuriously satisfied predicates like `lte: 0` and `eq: 0`. The behavior now mirrors `value_percentile`, which already returned `None` for empty windows.

**Detection-name selector matching is now consistent across crates.** The evaluator's `pattern_matches` lacked the middle-`*` branch (`sel*main`) that the converter had, so the same selector pattern silently resolved to different detection sets in eval vs convert. Hoist a single `detection_name_matches` (plus `SelectorPattern::matches_detection_name`) into `rsigma-parser` and reuse it from both crates, with cross-crate tests covering exact, full wildcard, prefix wildcard, suffix wildcard, and middle wildcard cases.

**The `rsigma-convert` default item dispatch rejects modifiers it cannot express.** `default_convert_detection_item` previously fell through to `Backend::convert_field_eq_str` for any modifier it did not handle explicitly, so a rule using `|neq`, `|base64`, `|base64offset`, `|wide`, `|utf16`, `|utf16be`, `|windash`, `|expand`, regex flags without `re` (`|m`, `|s`), or timestamp parts (`|minute`/`|hour`/`|day`/`|week`/`|month`/`|year`) shipped SQL/SPL with different semantics from what the author wrote. The dispatch now returns `ConvertError::UnsupportedModifier` before the fall-through. Backends that handle one of these modifiers natively can override `Backend::convert_detection_item` and bypass the default. A defensive `ok_or_else` replaces the last `unwrap()` on the selector-dispatch path.

**Dependency cleanup.** `base64` and `ipnet` were declared in `crates/rsigma-convert/Cargo.toml` but never referenced from anywhere under `crates/rsigma-convert/src/`. Dropped.

**Docs.** `crates/rsigma-eval/README.md` now explains that `percentile` selects *which* percentile to compute (not the threshold), that an empty window does not fire, and that the four numeric aggregations require a single field.

### Custom tag namespaces for the linter (#161, #162)

`rsigma rule lint` no longer forces teams to disable `unknown_tag_namespace` wholesale just to use organisation-specific tags. A repeatable `--tag-namespace <ns>` flag and a `tag_namespaces` list in `.rsigma-lint.yml` register extra namespaces that are recognised alongside the built-in spec set (`attack`, `car`, `cve`, `d3fend`, `detection`, `stp`, `tlp`). Namespace values are normalised to lowercase, and when `unknown_tag_namespace` does fire its message lists the full combined set of known namespaces.

On the library side, `LintConfig` gains a `tag_namespaces` field that layers through the same merge path as `disabled_rules` and `exclude_patterns`. Both list-valued fields, `exclude_patterns` and `tag_namespaces`, are now de-duplicated (first occurrence wins) when a config file and CLI flags are layered, so overlapping entries no longer accumulate. Docs cover the new flag and config key across the lint CLI reference, the linting guide, the lint-rules reference, and the linter developer guide; the CLI and root READMEs list the flag.

### TTY-aware output + structured output formats (#157)

Every rsigma subcommand can now emit its structured output in one of five formats, selected by a new **global** `--output-format <json|ndjson|table|csv|tsv>` flag. The default is TTY-aware: pretty JSON when stdout is a terminal, plain NDJSON when piped or redirected, so `rsigma engine eval … | jq` does the right thing without any extra flag and `rsigma engine eval` in a terminal is finally readable.

**New global flags.** Three more global knobs ride alongside `--output-format` and the existing `--log-format`:

- `--color <auto|always|never>` honours [`NO_COLOR`](https://no-color.org/) under `auto` (the default).
- `--quiet` / `-q` suppresses every non-data line (progress, summary, fallback warnings); errors still go to stderr.
- `--no-stats` suppresses only the trailing summary line; progress messages still appear.

All four resolve through the same layered precedence as the rest of the config: **flag > `RSIGMA_GLOBAL__*` env > `global.*` in the YAML config > TTY-aware default**.

**Per-command rendering.**

- **`engine eval`** is the showcase. `table` renders a `LEVEL | RULE | TYPE | DETAIL` summary (numeric columns right-aligned). `csv` and `tsv` stream a header line plus one row per match. `--pretty` is preserved as a backwards-compatibility alias for "pretty JSON" and wins over the TTY default.
- **`rule fields`** folds its `--json` flag into the new selector; `--json` is kept as a hidden deprecated alias for `--output-format json`. The legacy table view stays the default even when piped, so existing pipelines are unchanged. `--output-format ndjson` streams one field record per line.
- **`rule lint`** keeps the coloured human view as the default. `--output-format json` emits a `{summary, findings}` envelope; `ndjson` streams one `Finding` per line; `csv` / `tsv` write a `PATH,SEVERITY,RULE,LINE,MESSAGE` table. The per-command `--color` flag is gone in favour of the global one; behaviour is identical.
- **`rule parse`**, **`rule condition`**, **`rule stdin`**: routed through the shared JSON renderer; `--pretty` still defaults to on (the AST is small and human-friendly is the default).
- **`backend convert`**: keeps its existing `-f, --format` for the backend query format and `-o, --output` for the output file unchanged. `--output-format json` wraps the queries in a `{target, format, queries: [{rule_title, rule_id, query}, …]}` envelope. The non-JSON tabular formats are not meaningful for free-form query text, so the command prints a stderr warning and falls back to raw text (the warning is itself suppressible with `--quiet`).

**Output module.** A new `crates/rsigma-cli/src/output/` module owns the `OutputFormat` and `ColorChoice` enums, the `OutputCtx` resolver, the `Tabular` trait + width-aligning `render_table` (with auto-right-align for numeric columns), the streaming `DelimitedWriter` for CSV/TSV (hand-rolled RFC 4180-style escaping, no new dependency), and the `Painter` previously in `commands/lint.rs` (now reused by every command). The lint Painter is gone; the shared one resolves color from `--color` plus `NO_COLOR` plus TTY detection just like before.

**Config schema.** `global.format` is renamed to `global.output_format` (the old key was reserved for this work and was inert), and `eval.format` is dropped (it was inert too). The committed template, the JSON Schema emitted by `rsigma config schema`, and the schema drift-guard test all reflect the rename.

**Tests.** New unit tests in `crates/rsigma-cli/src/output/mod.rs` cover format / color parsing, TTY default resolution, `--quiet` / `--no-stats` semantics, CSV/TSV escaping edge cases, and the `Tabular` row shape. A new `crates/rsigma-cli/tests/cli_output_format.rs` integration suite (19 tests) exercises every format end to end on `engine eval`, `rule lint`, `rule fields`, and `backend convert`, plus the env-layer and config-file resolution and the flag-beats-env precedence.

**Docs.** New canonical `docs/reference/output.md` page (registered in `docs/reference/.pages`) covering formats, TTY behaviour, color, quiet/no-stats, precedence, and per-command behaviour. The eval CLI doc gains an output-format section and a table-view example; the env-vars doc lists the two new variables; root README and CLI README gain a Global flags section. The configuration reference example shows the new `global.output_format` / `global.color` keys.

### Layered YAML configuration + `rsigma config` group (#152)

`engine daemon` and `engine eval` are now driven by an optional layered YAML config file with explicit precedence **CLI flag > env > project file > user file > system file > compiled default**, applied per leaf. The same machinery is exposed through a new `rsigma config` command group for scaffolding, validation, introspection, and reload.

**Discovery (lowest to highest precedence):** compiled defaults, `/etc/rsigma/config.yaml`, `$XDG_CONFIG_HOME/rsigma/config.yaml` (defaulting to `~/.config/rsigma/config.yaml`), the nearest `.rsigmarc` walked up from the current directory, `./rsigma.yaml`, the environment layer, and finally CLI flags. `--config <PATH>` replaces the discovery chain entirely with one explicit file. The XDG path is computed by honouring `XDG_CONFIG_HOME` directly, not `dirs::config_dir()`, so macOS stays under `~/.config/rsigma` to match the `rsigma install` layout.

**Schema.** A single typed `RsigmaConfigPartial` (`Option`-typed partial structs merged by a generic `merge`) covers three sections: `global` (currently `log_format`; `color`/`format` are reserved for the output-format work), `daemon` (mirrors every non-secret daemon flag, with nested `api`/`api.tls`/`input`/`output`/`correlation`/`state`/`engine`/`nats` sub-sections), and `eval` (mirrors the eval flag surface). Secret-bearing daemon settings (NATS creds/token/password/nkey, TLS key password) are deliberately absent from the schema; they remain env/flag-only.

**Resolution.** The resolver folds each layer's partial into a `serde_json::Value` with a generic deep-merge and tracks the winning layer per leaf (`default`, `file`, `env`, `flag`). CLI flag wins are detected via clap `ArgMatches::value_source`; the env layer reads a uniform `RSIGMA_<SECTION>__<KEY>` scheme (the `__` separator deliberately leaves the existing single-underscore clap-bound names like `NATS_CREDS` and `RSIGMA_CONSUMER_GROUP` untouched). Values are parsed as YAML scalars so ints/bools/lists coerce naturally. A `defaults` module of named constants is the single source of every default; clap's `default_value` attributes are referenced from those constants and a drift-guard test pins the two together.

**`rsigma config` subcommand group.** Six subcommands, all agent-friendly (data to stdout, diagnostics to stderr):

- `config init [-o PATH] [--force]` writes a commented template (default `./rsigma.yaml`) with a `# yaml-language-server: $schema=` header. Refuses to overwrite without `--force`.
- `config validate [-c PATH] [--format text|json] [--strict]` deserializes every layer, warns on unknown keys via `serde_ignored`, warns on sections set but inert in this build (`daemon.api.tls` without `daemon-tls`, `daemon.nats` without `daemon-nats`, `daemon.engine.cross_rule_ac` without `daachorse-index`), and prints a structured envelope (`{ ok, sources, unknown_keys, inactive_sections }`) in JSON mode. `--strict` upgrades unknown keys to exit `3`.
- `config show [-c PATH] [--for global|daemon|eval] [--format text|json|yaml]` prints the effective config (defaults < file < env) with the source of each leaf.
- `config schema` emits a [JSON Schema](https://json-schema.org/) (draft 2020-12) derived from the same partial structs the loader uses, via `schemars::JsonSchema`. The schema is what powers editor autocomplete (yaml-language-server) and what agents/CI can validate against.
- `config path [-c PATH]` lists the config files that would be loaded.
- `config reload [--addr ADDR] [-c PATH]` triggers a daemon hot-reload via `POST /api/v1/reload`, mapping `0.0.0.0`/`[::]` bind addresses to loopback so the client can actually connect. Cross-platform (works on Windows, where `SIGHUP` does not exist); `kill -HUP <pid>` still works on unix.

**Command wiring.** `DaemonArgs` and `EvalArgs` both gain `--config <PATH>` and `--dry-run`. `--rules` is now optional on both: it can be supplied via `daemon.rules` / `eval.rules` instead, with a clear error if neither layer provides it. `main()` now goes through `Cli::command().get_matches() + from_arg_matches` so the daemon and eval dispatch paths (including the deprecated flat `daemon` and `eval` aliases) can hand the sub-`ArgMatches` to the resolver. `global.log_format` from a discovered config file (or `RSIGMA_GLOBAL__LOG_FORMAT`) drives the CLI log subscriber when `--log-format` is not passed, so the `global` section is no longer inert.

**Dependencies.** Adds the tiny `serde_ignored 0.1` (unknown-key detection) and promotes `schemars 1.x` (already present transitively via `jsonschema`) to a direct dependency. No new top-level versions in `Cargo.lock` beyond `serde_ignored`. `--config reload` reuses the existing `ureq` dependency.

**Tests.** Unit tests cover layered file discovery, `serde_ignored` unknown-key collection, per-field precedence on both daemon and eval (CLI > env > file > default), JSON deep-merge with Null no-op, the `RSIGMA_*__*` env scheme, and the daemon-defaults drift guard. A new `crates/rsigma-cli/tests/cli_config.rs` integration suite (10 tests) exercises the real binary end to end: `config init` round-trips (the committed template validates clean and carries zero unknown keys), `--force` guard, unknown-key warnings + `--strict` exit, missing-file error, JSON schema emission, `config show` JSON source annotations, `config path`, and the config-to-command flow (`engine eval` reading rules from config, an explicit `--rules` overriding the config, and `engine daemon --dry-run` printing config values).

**Docs.** New `docs/cli/config/{init,validate,show,schema,path,reload}.md` pages with a `.pages` nav entry, a canonical `docs/reference/configuration.md` page (precedence, discovery, schema, env scheme, secrets policy, `--dry-run` semantics, `version: 1` migration field) registered in `docs/reference/.pages`, `--config` and `--dry-run` rows added to `docs/cli/engine/daemon.md` and `docs/cli/engine/eval.md`, the top-level `docs/cli/index.md` updated to include the new `config` group in the quick-nav and command tree, and `docs/reference/environment-variables.md` rewritten to document the uniform `RSIGMA_<SECTION>__<KEY>` scheme alongside the legacy single-underscore names. Root README gains a Configuration section and the CLI README a `config` block under Subcommands.

### Pipeline-embedded `sources:` deprecation gets louder (#140, closes #136)

Phase 3 of the [detached-dynamic-sources](https://github.com/timescale/rsigma/issues/135) cycle. Pipeline files that declare an inline `sources:` block now print a `warning:` line on stderr in addition to the existing `tracing::warn!` event:

```
warning: pipeline '<name>' (<path>) declares an inline 'sources:' block, which is deprecated and will be removed in v1.0. Migrate with `rsigma rule migrate-sources -p <path> -o sources.yml` and load via `--source sources.yml` on `rsigma engine daemon`.
```

The structured warning is unchanged (now enriched with a `path` field), so log aggregators that already parse the message keep working. The emission moves out of `commands/daemon.rs` into a new public `rsigma_runtime::warn_pipeline_inline_sources` helper that two paths share:

- **CLI startup.** The CLI's `load_pipelines` (the entry point for `engine eval`, `engine daemon`, `rule validate`, `rule fields`, `backend convert`) and `pipeline resolve` both call the helper directly for every pipeline file loaded at startup.
- **Daemon hot-reload.** `RuntimeEngine::load_rules` -> `reload_pipelines` in `rsigma-runtime` now calls the helper too, so a SIGHUP, file-watcher event, or `POST /api/v1/reload` that re-reads a deprecated pipeline surfaces the warning even though the daemon's reload path does not go back through the CLI's `load_pipelines`. Library consumers that drive `RuntimeEngine` themselves inherit the same behaviour.

Canonical-path deduplication via a process-wide `OnceLock<Mutex<HashSet<PathBuf>>>` inside the helper keeps the daemon from re-spamming the same pipeline path on every reload tick once the warning has already fired for it.

**Doc and README sweep.** Every example for dynamic sources now declares them in a standalone YAML file loaded via `--source`. The pipeline-embedded form is documented only as a short "Deprecated" callout that points operators at `rsigma rule migrate-sources` and the v1.0 removal issue (#137). The reference page (`docs/reference/dynamic-sources.md`), the user guide (`docs/guide/processing-pipelines.md` and `docs/guide/enrichers.md`), the daemon CLI page (`docs/cli/engine/daemon.md`), the top-level README, the CLI README, and the runtime README all switch to the external-file form. The CLI README's recipe-catalog refresh values also switch from the unsupported `{ interval: ... }` mapping form to the literal-duration syntax (`1h`, `24h`) that the parser actually accepts.

**Deprecation timeline.** v0.13.0 (#135) introduced the `tracing::warn!`. This release adds the louder stderr warning, plumbs the warning through the daemon hot-reload path, and hides the deprecated form from docs. v1.0 (#137) turns it into a hard parse error and removes the `Pipeline.sources` field.

**Tests.** A new `cli_sources_deprecation.rs` integration suite pins the stderr emission across `rule validate`, `engine eval`, and `pipeline resolve`, plus the dedup invariant when the same pipeline is passed twice via `-p`, the negative case (pipelines without inline sources do not warn), and the migration-command suggestion (the warning embeds the actual pipeline path so the suggested `rsigma rule migrate-sources` invocation is copy-pasteable). Three new unit tests in `crates/rsigma-runtime/src/engine.rs` exercise the runtime path directly: a `RuntimeEngine::load_rules` call records the canonical pipeline path in the dedup set, a clean pipeline does not, and a hot-reload (second `load_rules` call) leaves the dedup set unchanged. Two more in `crates/rsigma-runtime/src/pipeline_deprecation.rs` cover the dedup primitive in isolation.

### Dependency bumps (#156)

Rolls up four open Dependabot PRs into a single merge. Rust: `serde_json` 1.0.149 to 1.0.150 and `tower-http` 0.6.10 to 0.6.11 in the workspace `Cargo.lock` (#154), with the same `serde_json` bump applied to `fuzz/Cargo.lock` alongside a resync of that stale lockfile to the current workspace state (the jaq 3.0 migration to `jaq-core` / `jaq-json` / `jaq-std` and the internal crate versions catching up from 0.11.0 to 0.13.0) (#153). CI: `taiki-e/install-action` 2.78.0 to 2.79.3, `docker/build-push-action` 7.1.0 to 7.2.0, `github/codeql-action` 4.35.4 to 4.35.5, and `zizmorcore/zizmor-action` 0.5.5 to 0.5.6, all repinned by commit SHA (#155). VS Code extension: the `tmp` dev dependency bumps 0.2.5 to 0.2.7, picking up the upstream security fix that rejects non-string and relative `prefix` / `postfix` / `template` values.

### Dependency bumps (#178)

Rolls up eight open Dependabot PRs into a single merge. Docker: the `rust:1-alpine` base image digest moves from `606fd31` to `66f48b1` (#169). CI (all repinned by commit SHA, batched via the `actions-updates` group, #177): `taiki-e/install-action` 2.79.3 to 2.79.12, `EmbarkStudios/cargo-deny-action` 2.0.18 to 2.0.20, `docker/setup-buildx-action` 4.0.0 to 4.1.0, `docker/login-action` 4.1.0 to 4.2.0, `github/codeql-action` 4.35.5 to 4.36.0, and `docker/metadata-action` 6.0.0 to 6.1.0. Rust (workspace `Cargo.lock`): `log` 0.4.29 to 0.4.30 in the `patch-updates` group (#173), `async-nats` 0.48.0 to 0.49.0 (#174), and `hyper` 1.9.0 to 1.10.0 (#175). VS Code extension: `@types/vscode` ^1.116.0 to ^1.120.0, `@vscode/vsce` ^3.9.0 to ^3.9.1, and `esbuild` ^0.27.7 to ^0.28.0 in the `npm-updates` group (#170); `typescript` ^5.9.3 to ^6.0.3 (#171); `@types/node` ^20.19.39 to ^25.9.1 (#172). The three VS Code PRs all touched `editors/vscode/package.json` and `package-lock.json`; resolved by keeping the newest version from each PR and regenerating the lockfile with `npm install --package-lock-only --ignore-scripts`. The `rusqlite` 0.39.0 to 0.40.0 bump (#176) is deliberately deferred: it pulls in `libsqlite3-sys` 0.38.0, whose `build.rs` uses the `cfg_select!` macro that is not stable on the workspace MSRV of 1.88.0. It will be re-batched once MSRV is raised.

## [0.13.0] - 2026-05-26

**TL;DR**
RSigma v0.13.0 is the "post-evaluation enrichment, server-side TLS, and field observability" release:
* Post-evaluation enrichment between `engine.evaluate()` and the sinks: four primitives (`template`, `lookup`, `http`, `command`), strict detection-vs-correlation kind separation, scope filters, `on_error` policies, six new Prometheus metrics, and a public `register_builtin(name, factory)` registry.
* Server-side TLS on the daemon API listener (Axum REST + Prometheus + OTLP/HTTP + OTLP/gRPC sharing one socket via ALPN), gated by the new `daemon-tls` Cargo feature, with optional mutual TLS and cross-platform cert hot-reload via `POST /api/v1/reload`.
* Field observability: opt-in `--observe-fields` on `engine daemon` and `engine eval` exposes the gap and broken-coverage signals via four `/api/v1/fields/*` endpoints and three Prometheus surfaces, sharing a `RuleFieldSet` + `FieldCoverage` join primitive across CLI and daemon.
* Detached dynamic sources: declare sources in standalone YAML loaded via `--source <file_or_dir>`, with a unified `DaemonSourceRegistry` and a new `rsigma rule migrate-sources` helper. Pipeline-embedded `sources:` is visible-deprecated this release.
* Library API: `MatchResult` and `CorrelationResult` collapse into a single `EvaluationResult` (`RuleHeader` + `ResultBody`), wire shape preserved. Deprecated CLI aliases are now hidden from `rsigma --help`. The reserved-but-empty `attack` subcommand group is removed.
* Dependency bumps: jsonschema 0.46.5, jaq-core / jaq-std 1.x to 3.0 with jaq-json 2.0 (Radically Open Security audit fixes), assert_cmd 2.2.2, plus CI action bumps and two VS Code Dependabot security fixes (`@azure/msal-node` ^5.2.2, `brace-expansion` ^5.0.6).

### Unknown-field discovery API (#149)

The `engine daemon` learns to surface two halves of detection coverage live from inside the process: which event fields are not referenced by any loaded rule (gap signal) and which rule fields have never appeared in an event (broken-coverage signal). RSigma owns both rule parsing and event ingestion end-to-end, so this view does not need an external pipeline.

**Two new flags on `rsigma engine daemon`** (off by default; zero overhead when not set):

| Flag | Default | Purpose |
|------|---------|---------|
| `--observe-fields` | off | Enable the field observer. When enabled, every event evaluated by the engine task has its dotted field paths recorded. |
| `--observe-fields-max-keys <N>` | `10000` | Hard ceiling on distinct field names. Existing keys keep counting once the cap is hit; new keys are dropped and counted as overflow. |

**Four new HTTP endpoints.**

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/fields` | Snapshot bundling `summary` + `unknown` + `missing` for a one-shot dashboard read. |
| `GET` | `/api/v1/fields/unknown` | Event fields not referenced by any rule. Sorted by descending count. |
| `GET` | `/api/v1/fields/missing` | Rule fields never seen in events. Each entry includes up to 10 rule titles with a `truncated` flag for fields that span more rules. |
| `DELETE` | `/api/v1/fields/observer` | Clear the observer's counters and return `{previous_keys, previous_events}`. |

Each list endpoint accepts `?limit=N&offset=M` (default `limit=100`, cap `1000`) and returns `total` + `next_offset` for deterministic pagination. All four return `503 Service Unavailable` with `{"error":"field observation disabled","hint":"..."}` when `--observe-fields` is not set.

**Three new Prometheus surfaces.**

| Metric | Type | Description |
|--------|------|-------------|
| `rsigma_fields_observed_total` | counter | Total events scanned by the opt-in field observer. |
| `rsigma_fields_observer_unique_keys` | gauge | Distinct field names currently tracked. |
| `rsigma_fields_observer_overflow_dropped_total` | counter | New-key insert attempts dropped because the observer was at capacity. |

The gauges refresh on every `/metrics` scrape and after every successful `/api/v1/fields/*` call, so a Prometheus alert on `rsigma_fields_observer_overflow_dropped_total` fires the moment an operator's `--observe-fields-max-keys` choice is too low for the deployment.

**Shared extraction with `rsigma rule fields`.** The rule-field side of the join lives in a new `rsigma_eval::fields` module (`RuleFieldSet`) that both the CLI subcommand and the daemon import. The daemon caches the post-pipeline set on `RuntimeEngine` via `ArcSwap` and refreshes it on every successful `load_rules()`, so the HTTP handlers run lock-free against a stable view even during hot reloads.

**Shared join primitive.** `FieldObservation::coverage(&RuleFieldSet) -> FieldCoverage` lives in `rsigma-eval` and partitions an observation snapshot into the unknown / intersection / missing buckets in one pass. Both the daemon's HTTP handlers and the eval report consume this, so the partition semantics cannot drift across runtimes.

**Implementation cost.** Default-off; the engine task takes a single `ArcSwap` load per batch when no observer is attached and skips field iteration entirely. With `--observe-fields` set, the only added work is one `Event::field_keys()` walk per parsed event (one `String` allocation per leaf path, depth-capped at 64; flat formats like `KvEvent` return `Cow::Borrowed`) plus a short `std::sync::Mutex` lock to update counters. Memory is bounded by `--observe-fields-max-keys` (10k default ≈ a few hundred KB; keys stored as `Arc<str>` so snapshots refcount-bump rather than copy).

**Offline coverage report.** `rsigma engine eval` mirrors the daemon's field-observability surface with three new flags: `--observe-fields` enables observation; `--observe-fields-max-keys <N>` (default 10000, validated as `NonZeroUsize` so 0 is rejected at parse time); `--observe-fields-report <PATH>` writes the JSON report to a file (defaults to stderr if omitted so detections on stdout stay machine-consumable; clap-`requires` `--observe-fields` so the typo case fails fast). The report has the same shape as `GET /api/v1/fields`, so the same `jq` queries work against either runtime. To make this possible without coupling `engine eval` to the `daemon` Cargo feature, `FieldObserver` lives in `rsigma-eval` (which every consumer already links) and uses `std::sync::Mutex` to keep `rsigma-eval` dependency-light. `rsigma-runtime` keeps a `pub use rsigma_eval::{FieldObserver, FieldObservation, FieldObservationEntry, FieldCoverage}` re-export so existing imports continue to compile unchanged.

**Docs.** Endpoint reference under "Field observability" in `docs/reference/http-api.md`; flag rows in `docs/cli/engine/daemon.md` and `docs/cli/engine/eval.md`; metric rows in `docs/reference/metrics.md`; combined daemon/eval workflow in `docs/guide/observability.md`.

### Server-side TLS for the daemon API listener (#128)

The `engine daemon` API listener now terminates TLS in-process for every protocol that already shares `--api-addr`: the Axum HTTP REST API (`/healthz`, `/readyz`, `/metrics`, `/api/v1/*`), OTLP/HTTP on `POST /v1/logs`, and OTLP/gRPC via `LogsService/Export`. Operators can drop the sidecar reverse proxy they previously needed for confidentiality, integrity, and agent-to-daemon pinning.

**New Cargo feature.** `daemon-tls` on `rsigma-cli` gates the TLS surface and pulls in `rustls` (with the `aws-lc-rs` provider, matching the NATS client TLS path and inheriting upstream FIPS-mode work), `tokio-rustls`, `rustls-pemfile`, `rustls-pki-types`, `x509-parser`, and `hyper`/`hyper-util`. The default build is unchanged.

**Six new flags on `rsigma engine daemon`.**

| Flag | Env | Default | Purpose |
|------|-----|---------|---------|
| `--tls-cert <PATH>` | -- | -- | PEM-encoded leaf certificate (chain). Requires `--tls-key`. |
| `--tls-key <PATH>` | -- | -- | PEM-encoded private key (PKCS#8, PKCS#1, or SEC1). Requires `--tls-cert`. |
| `--tls-key-password <PASS>` | `RSIGMA_TLS_KEY_PASSWORD` | -- | Password for an encrypted `--tls-key`. Currently rejected with a clear hint pointing at `openssl rsa` for offline decryption; reserved for a future release. |
| `--tls-client-ca <PATH>` | -- | -- | PEM bundle of trusted CAs. Enables mutual TLS: clients without a CA-signed cert are rejected during the handshake. |
| `--tls-min-version <1.2\|1.3>` | -- | `1.3` | Minimum negotiated TLS protocol version. |
| `--allow-plaintext` | -- | off | Opt-in for plaintext on a non-loopback `--api-addr`. |

**Plaintext refusal policy.** When `daemon-tls` is built in, the daemon refuses to start on any non-loopback address unless either `--tls-cert`/`--tls-key` or `--allow-plaintext` is supplied. Loopback (`127.0.0.0/8`, `::1`) always allows plaintext to keep local development friction-free.

**Unified serving path.** The implementation collapses the previous split between `axum::serve` (for plaintext non-OTLP) and `tonic::transport::Server::serve_with_incoming_shutdown` (for OTLP) into a single `axum::Router` built via `tonic::service::Routes::into_axum_router`. For TLS, a small custom `axum::serve::Listener` wraps the `TcpListener` and performs the `tokio-rustls` handshake on every accepted connection. ALPN advertises both `h2` and `http/1.1`, so the same socket continues to serve REST + Prometheus + OTLP/HTTP + gRPC after TLS termination.

**Cross-platform cert hot-reload.** Cert rotation funnels through the daemon's central debounced reload task, which is triggered by `POST /api/v1/reload` (works on every platform, including Windows), `SIGHUP` (Unix), or a YAML change picked up by the file watcher. All three paths re-read the certificate and key from disk and atomically swap the active `rustls::ServerConfig` via `Arc<ArcSwap<…>>`. Inflight TLS connections are not dropped; failed reloads keep the previous certificate active, bump `rsigma_reloads_failed_total`, and log an error so a typo in the cert path cannot black-hole the listener. Encrypted-key support and ACME/Let's Encrypt automation are intentionally out of scope; operators rotate cert files (cert-manager, certbot, Vault PKI, ...) and trigger a reload.

**Two new Prometheus metrics.**

| Metric | Type | Description |
|--------|------|-------------|
| `rsigma_tls_certificate_expiry_seconds` | gauge | Seconds until the active TLS server certificate's `not_after`. Signed: negative once expired. Updated at startup and after every successful reload. |
| `rsigma_tls_active_connections` | gauge | Currently active TLS-terminated connections on the API listener. Decrements on connection close (including handshake failure). |

A single WARN is logged at startup (and after every successful reload) when the active cert expires within 30 days, so operators can plug the line into existing log-based alerting alongside the longer-horizon Prometheus alert on `rsigma_tls_certificate_expiry_seconds`.

**Docs.** Full reference under "TLS termination for the API listener" in `docs/reference/security.md`; flag table in `docs/cli/engine/daemon.md`; agent recipes (Grafana Alloy, Vector, Fluent Bit, OpenTelemetry Collector) with `tls`/mTLS blocks in `docs/guide/otlp-integration.md`; quick-start note in `docs/getting-started/quick-start.md`; new row in `docs/reference/feature-flags.md`; two new alerts in `docs/reference/metrics.md`.

### Deprecated CLI aliases hidden from `--help` (#125)

The 12 flat top-level CLI aliases (`eval`, `daemon`, `parse`, `validate`, `lint`, `fields`, `condition`, `stdin`, `convert`, `list-targets`, `list-formats`, `resolve`) introduced as visible-deprecated forwarders in v0.12.0 (PR #124) are now hidden from `rsigma --help` via `#[command(hide = true)]`. The dispatch arms and the `deprecation_warn` helper are otherwise unchanged, so:

- Every alias still runs successfully and still prints the migration warning on stderr.
- `rsigma <alias> --help` is still routable and renders the same flag list as the new grouped form, so scripts that introspect a subcommand keep working.
- `rsigma --help` now lists only the four noun-led groups (`engine`, `rule`, `backend`, `pipeline`) plus `help`.

The warning text was updated from "This alias will be hidden in the next release and removed in v1.0." to "This alias is hidden from `--help` and will be removed in v1.0." to reflect the new lifecycle stage. Removal at v1.0 is tracked in #126.

### Detached dynamic sources (#135)

Dynamic source declarations are decoupled from pipeline YAML files. Sources are now a first-class daemon-level concept declared in standalone YAML files and loaded via the new `--source <file_or_dir>` flag (repeatable). Both pipelines and enrichers reference sources by `source_id` as before; the daemon resolves them through a unified `DaemonSourceRegistry` that enforces collision-error semantics (same ID in two sites is a startup error with both paths in the message).

**Pipeline-embedded `sources:` is deprecated.** Existing pipeline files that declare `sources:` continue to work but emit a `tracing::warn!` at parse time recommending `--source` and `rsigma rule migrate-sources`. The deprecation runs over three releases: visible-deprecated this release, hidden from docs next release (#136), removed at v1.0 (#137).

**New subcommand.** `rsigma rule migrate-sources -p <pipeline-dir> -o <out>` extracts every pipeline-embedded `sources:` block into a standalone file, deduplicating by source ID with collision detection, and rewrites the pipeline files with the `sources:` block removed. Supports `--strategy single` (default, one consolidated file) and `--strategy per-pipeline`.

**CLI flag additions.** `--source-file` on `rsigma pipeline resolve` and `--source` on `rsigma rule validate --resolve-sources` so offline tooling can validate pipelines that reference external sources.

**API change.** `GET /api/v1/sources` now returns an `origin` field on each entry (`external:<path>` or `pipeline:<name>`) instead of the previous `pipeline` field.

### Post-evaluation enrichment (#134)

The daemon now runs a configurable enrichment pipeline between `engine.evaluate()` and the sinks. Each detection or correlation gets context (asset owner, IP reputation, identity, GeoIP, KEV flag, runbook URL, ...) injected into its `RuleHeader::enrichments` map before serialization, so every downstream consumer sees the same structured data without re-fetching it.

**New flag.** `rsigma engine daemon --enrichers <PATH>` points at a YAML file with `max_concurrent_enrichments: <N>` (default `16`) plus a list of enricher entries. The file is hot-reloaded on `SIGHUP`, file-watcher events, and `POST /api/v1/reload`; a reload that fails validation logs the error and keeps the previous pipeline active, so a typo never silently degrades production to "no enrichment".

**Four primitives.** Every entry declares a `type:` from a fixed set, modeled on what Splunk (`lookup` + `rest`), Cribl Stream (`Lookup` + `HTTP` + `Code` + `Eval`), and Vector (`enrichment_tables` + `remap`) all converged on:

| `type` | Surface |
|--------|---------|
| `template` | Pure string interpolation. No I/O. Used for runbook URLs and synthetic identifiers. |
| `lookup` | Reads a dynamic source (as declared today via pipeline `sources:`) from the existing `Arc<SourceCache>` by `source_id`, with an optional jq / JSONPath / CEL `extract` to slice the cached value and an optional `default` for cache miss or no extract match. Zero-network-cost. |
| `http` | Per-result `reqwest` request with template-expanded URL, headers, and optional body. Optional response cache keyed on `(method, url, body_hash)` with configurable TTL is mandatory in practice for any rate-limited API. |
| `command` | Per-result `tokio::process::Command` invocation with template-expanded argv and environment. Stdout capped at 10 MiB; output parsed as JSON (default) or raw string. |

The IRQL-style catalog (`enrich_ip_employee`, `enrich_ip_geoip`, `enrich_hash_virustotal`, `enrich_cve_kev`, `enrich_url_runbook`, `enrich_ip_passive_dns`) ships as field-parametric YAML recipes in `docs/guide/enrichers.md`, not Rust code. External crates that need a Rust-coded named enricher (bundled data, complex parser, stable contract, non-obvious algorithm) register one via the public `register_builtin(name, factory)` API.

**Strict kind separation.** Every enricher declares `kind: detection | correlation`. The kind drives two checks. At config load time, a `kind: detection` enricher may only reference `${detection.*}` template variables and a `kind: correlation` enricher may only reference `${correlation.*}`; cross-namespace references are rejected with a clear error pointing at the offending field. At runtime, the pipeline skips enrichers whose declared kind does not match the current `EvaluationResult` body variant before invoking `enrich()`, so a detection-kind enricher pays no cost on correlation results and vice versa. Available variables are documented in the Kind and template namespaces section of `docs/guide/enrichers.md`.

**`scope` filtering and `on_error` policies.** Within its declared kind, an enricher can be limited via `scope.rules` (rule ID or title glob), `scope.tags` (tag-set intersection with `prefix.*` wildcards), and `scope.levels` (severity membership). Axes are AND-ed; an empty axis is not a filter. On failure, `on_error` selects between `skip` (drop the enrichment, keep the result), `null` (inject `null`), and `drop` (drop the entire result). The default is `skip`, so an enrichment outage never silently swallows detections.

**Six new Prometheus metrics.** All six are pre-registered at startup, so every label triple renders with `# HELP` and `# TYPE` lines and zero counts on the first scrape, before any event has fired:

| Metric | Labels |
|--------|--------|
| `rsigma_enrichment_total` | `enricher_id`, `kind`, `status` (`success`/`skip`/`error`/`timeout`/`drop`) |
| `rsigma_enrichment_duration_seconds` | `enricher_id`, `kind` |
| `rsigma_enrichment_queue_depth` | -- |
| `rsigma_enrichment_http_cache_hits_total` | `enricher_id` |
| `rsigma_enrichment_http_cache_misses_total` | `enricher_id` |
| `rsigma_enrichment_http_cache_expirations_total` | `enricher_id` |

Filtered (kind- or scope-mismatched) enricher calls do not increment any counter, so cardinality stays bounded by the number of configured enrichers.

**Library API.** `rsigma-runtime` exports the `Enricher` async trait, `EnrichmentPipeline`, `EnricherKind`, `OnError`, `Scope`, the four primitive types (`TemplateEnricher`, `LookupEnricher`, `HttpEnricher`, `CommandEnricher`), `HttpEnricherClient`, `HttpResponseCache`, `OutputFormat`, the `MetricsHook` trait, and the `register_builtin(name, factory)` registry. Reserved names (`template`, `lookup`, `http`, `command`) are rejected at registration time; duplicate registrations of the same name are rejected to keep the registry append-only.

**Documentation.** New `docs/guide/enrichers.md` (config schema, the four primitives, recipes catalog, promotion criteria, output shape, metrics) and `docs/developers/adding-enrichers.md` (testing pattern, metrics wiring, naming conventions). `docs/cli/engine/daemon.md`, `docs/library/runtime.md`, and `docs/reference/metrics.md` updated. The `crates/rsigma-cli/README.md` gains a full enrichment surface section that mirrors the docs-site guide.

**New dependencies.** `humantime` and `arc-swap` in `rsigma-cli` (humantime for `5s` / `1h` duration parsing in the YAML; arc-swap for the hot-reload swap), `globset` and `jaq-core` / `jaq-std` / `jaq-json` in `rsigma-runtime` (globset for `scope.rules` / `scope.tags` patterns; the jaq additions wire the enrichment `extract` flow through jaq 3.0). `wiremock` added as a dev-dependency in both crates for HTTP enricher integration tests.

### Unified evaluation result type (#132)

`MatchResult` and `CorrelationResult` are collapsed into a single `EvaluationResult` via composition. The five fields shared between detection and correlation today (`rule_title`, `rule_id`, `level`, `tags`, `custom_attributes`) move into a new `RuleHeader` struct along with a new optional `enrichments` map. Kind-specific fields live in `DetectionBody` and `CorrelationBody`, behind a `#[serde(untagged)]` `ResultBody` enum.

**Wire shape preservation.** Both the header and the body flatten into the parent JSON object via `#[serde(flatten)]`, so each NDJSON line remains a single flat object: same field set, same values, same `skip_serializing_if` behavior. Downstream consumers continue to distinguish detection from correlation by presence of `correlation_type` (correlation-only). The one cosmetic change is key order on rules with a non-empty `custom_attributes` map: `custom_attributes` is now emitted between the rule header fields and the kind-specific body fields rather than after them. JSON objects are unordered per spec, so this is invisible to compliant consumers; the golden snapshot tests at `crates/rsigma-eval/tests/wire_shape_golden.rs` pin the new ordering for both kinds.

**Library API is breaking but pre-1.0.** The old `MatchResult`, `CorrelationResult`, and the struct shape of `ProcessResult { detections, correlations }` are replaced by:

- `EvaluationResult` (the single result type)
- `RuleHeader`, `DetectionBody`, `CorrelationBody`, `ResultBody` (the composable parts)
- `ProcessResult` (now a type alias for `Vec<EvaluationResult>`; detections come first, correlations after, in evaluation order)
- `ProcessResultExt` extension trait on `[EvaluationResult]` exposing `detections()` / `correlations()` iterators and `detection_count()` / `correlation_count()`

Migration on the consumer side:

| Before | After |
|--------|-------|
| `m.rule_title`, `m.tags`, etc. | `m.header.rule_title`, `m.header.tags`, ... |
| `m.matched_fields`, `m.event` | `m.as_detection().unwrap().matched_fields`, `m.as_detection().unwrap().event` |
| `m.correlation_type`, `m.group_key`, ... | `m.as_correlation().unwrap().correlation_type`, ... |
| `result.detections.len()` | `result.detection_count()` |
| `result.correlations.iter()` | `result.correlations()` |
| `result.detections[0]` | `result.detections().next().unwrap()` |

Internally, the three duplicated `for m in &result.detections / for m in &result.correlations` loops in the file, stdout, and NATS sinks collapse to one `for m in result` loop.

A new Criterion bench (`crates/rsigma-eval/benches/result_serialize.rs`) pins serialize throughput of the new design against a byte-for-byte copy of the old types across four representative inputs; the derived `#[serde(flatten)]` path is within ±4% of the baseline on every sample.

### Drop reserved `attack` subcommand

The empty `attack` command group that v0.12.0 reserved as a forward declaration for MITRE ATT&CK tooling is removed. The corresponding `Commands::Attack` clap variant, the `AttackCommands` enum, the dispatcher branch, the help-text test assertion, and the "reserved; populated by the upcoming MITRE ATT&CK contributor PR" README line are gone. The CLI now exposes four groups instead of five (`engine`, `rule`, `backend`, `pipeline`); the `attack` namespace remains available for a future contributor PR to populate but is no longer reserved ahead of time.

### Dependency and security bumps (#145)

Rolls up five open Dependabot PRs and closes two Dependabot security alerts. Rust: `jsonschema` 0.46.5, `assert_cmd` 2.2.2 (#141), and `jaq-core` / `jaq-std` 1.x to 3.0 with the new `jaq-json` 2.0 (#142, #143) -- the jaq 3.0 release ships the Radically Open Security audit fixes and a new `Loader` + `Compiler` + `Ctx` API that both `apply_jq` sites in `rsigma-runtime` and `rsigma-cli` are ported to; valid jq expressions in `extract:` and `--jq` are unaffected. CI: `cargo-deny-action` 2.0.18, `taiki-e/install-action` 2.78.0, `zizmor-action` 0.5.5 (#144). VS Code extension: top-level npm overrides bump `@azure/msal-node` to ^5.2.2 (drops the vulnerable `uuid` 8.x, closes [GHSA-w5hq-g745-h8pq](https://github.com/advisories/GHSA-w5hq-g745-h8pq), #138) and `brace-expansion` to ^5.0.6 (closes [CVE-2026-45149](https://nvd.nist.gov/vuln/detail/CVE-2026-45149)).

### Other changes

* **Documentation (PR #131):** version references no longer hardcode the current release in the docs site -- `rsigma.version` now reads from `Cargo.toml` at build time via the macros plugin, so the docs auto-bump on every release rather than drifting behind. `docs/guide/performance-tuning.md` gains a "Rule loading at scale" section covering the v0.12.0 single-rebuild batched loaders and amortized O(1) `add_rule` with verified Criterion numbers at 1K / 10K / 100K rules. The `rsigma-parser` README intro paragraph's stale lint count (65) was bumped to 66 to match every other authoritative location.
* **Enrichment wording:** the `lookup` enricher's startup error message and `docs/guide/enrichers.md` describe sources as "configured on the daemon" rather than "declared in your pipeline `sources:` block" so the copy stays accurate after a forthcoming release lets sources be declared independently of pipelines.
* **README and home page:** [Detection Engineering Weekly #157](https://www.detectionengineering.net/p/dew-157-shai-hulud-goes-open-source) added to the "featured in" list (`README.md` and `docs/index.md`) with a quote calling out RSigma's dynamic-pipelines model.
* **Contributing guidelines:** the `docs/` MkDocs site is now listed as a release deliverable in `CONTRIBUTING.md` alongside the crate READMEs, with a page-to-change matrix that maps each kind of change (new CLI flag, new daemon config key, new library API, new metric, new feature flag) to the page that must stay in sync.

[v0.12.0...v0.13.0](https://github.com/timescale/rsigma/compare/v0.12.0...v0.13.0)

## [0.12.0] - 2026-05-20

**TL;DR**
RSigma v0.12.0 is the "operability, performance, and documentation" release:
* Comprehensive daemon and CLI observability: tower-http API access logs, per-request OTLP tracing, batch processing spans, source resolution spans, DLQ visibility, NATS and sink lifecycle events, correlation state eviction warnings, rule load diagnostics, daemon lifecycle logs, and a global `--log-format` flag for non-daemon subcommands.
* Eval rule loading is no longer O(N²): `Engine::add_rule` is amortized O(1), and bulk loaders (`Engine::add_rules`, `extend_compiled_rules`, `add_collection`) rebuild indexes exactly once per batch. The full 3,120-rule SigmaHQ corpus that previously appeared to hang now loads in ~120 ms.
* CLI subcommands reorganized into five noun-led groups (`engine`, `rule`, `backend`, `pipeline`). Flat aliases continue to work as deprecated forwarders for one release.
* Full documentation site live at <https://timescale.github.io/rsigma/>: 47 pages spanning Getting Started, User Guide, CLI Reference, Library API, Developers, Reference (including a 66-rule lint catalogue and a 27-metric Prometheus catalogue), Deployment, Editors, and Ecosystem. Built from `docs/` on every merge to `main` via the new `.github/workflows/docs.yml`.
* Test reliability: `cli_daemon_http` and `cli_daemon_otlp` E2E suites are now flake-free on macOS under load.
* Dependency bumps: opentelemetry-proto 0.31.0 to 0.32.0, async-nats 0.47 to 0.48, yamlpath/yamlpatch 1.25.2 (with the `serde_yaml` cargo rename replaced by `yaml_serde` directly), tokio 1.52.3, jsonschema 0.46.4, tower-http 0.6.10, tonic 0.14.6.

### Daemon and CLI observability (PR #107)

The daemon and CLI ship with structured logs, distributed tracing spans, and profiling hooks across the three observability pillars. All new instrumentation flows through the existing `tracing-subscriber` (JSON, env-filter) and is controlled via `RUST_LOG`. Spans are designed to be consumable by future `tokio-console` or `tracing-opentelemetry` exporters without code changes.

**Phases.** One commit per phase, in landing order:

| Phase | Scope |
|-------|-------|
| HTTP API access logs | `tower-http::TraceLayer::new_for_http()` on the Axum router; each request produces a span with method, URI, status, and latency |
| Event pipeline | Per-batch debug span (`batch_size`, `input_format`, `match` count, `elapsed_ms`); DLQ parse-failure debug events; checked DLQ channel send with warn-on-closed; DLQ task lifecycle logging |
| Source resolution | `InstrumentedResolver` debug span (`source_id`, `source_type`); cache hit / fetch boundary events; refresh scheduler cycle completion logs (`sources`, `duration_ms`) |
| Correlation memory pressure | Warn on hard-cap eviction (current count, max, evicted, target capacity) so high-cardinality traffic causing data loss is no longer silent |
| NATS, sinks, backpressure | NATS source/sink publish and ack events; `spawn_source` backpressure warn alongside the existing metric; `Sink::FanOut` per-sink labels (`sink_index`, `sink_type`, error) |
| Rule load diagnostics | `load_rules` info span (`rules_path`, `duration_ms`); first three parse error details when bad rules fail to compile |
| OTLP per-request tracing | `otlp_ingest` debug span on both HTTP and gRPC handlers; `record_count` event after decoding `ExportLogsServiceRequest` |
| Daemon lifecycle | Health state transitions; file watcher errors; reload-channel coalesce vs closed events; periodic state snapshot duration and serialized size; SQLite migration column events; per-task shutdown-join logs |
| `--log-format` for CLI | Global `--log-format <json\|text>` initializes a stderr subscriber on non-daemon subcommands. `engine eval`, `rule validate`, and `rule lint` emit info events on completion (rules loaded, validation totals, lint summary) when a subscriber is installed. The daemon always logs JSON, so the flag is a no-op there. |

**Verbosity targets.**

| `RUST_LOG` filter | Surfaces |
|-------------------|----------|
| `info,tower_http=debug` | HTTP API access logs |
| `info,rsigma=debug` | Batch processing spans, DLQ routing, OTLP per-request fields, snapshot save duration |
| `info,rsigma_runtime::sources=debug` | Dynamic source resolution and refresh scheduler |
| `info,rsigma_eval=debug` | Correlation engine internals |

**Span correctness fix.** Holding an `EnteredSpan` guard from `Span::enter()` across `.await` is an anti-pattern on the multi-threaded tokio runtime: when the task is suspended, the thread-local span context can leak into other tasks scheduled on the same thread, producing incorrect span nesting. `InstrumentedResolver::resolve`, the OTLP HTTP and gRPC handlers, and the engine batch loop now use `.instrument()` on async blocks instead. Span fields, event payloads, and runtime behavior are unchanged.

**Documentation.** A new Observability section in the root README and an updated Logging paragraph in the CLI README list the supported `RUST_LOG` filter targets and document the new `--log-format` flag.

### Eval rule loading performance (PRs #119, #121, #122, #123)

Loading rules into an engine is no longer O(N²) in the rule count.

**Batched loaders rebuild indexes exactly once.** New `Engine::add_rules` (compiles each rule with the configured pipelines and collects per-rule compile errors without aborting the batch) and `Engine::extend_compiled_rules` (pre-compiled equivalent) rebuild the inverted index and per-field bloom exactly once at the end of the batch. `Engine::add_collection`, the `rsigma rule validate` path, and the `rsigma engine eval` rule load path now route through these APIs so the daemon and every `RuntimeEngine` caller share the one-rebuild fast path. Loading the SigmaHQ corpus (~3,120 rules) used to pay around 3K full index rebuilds and appeared to hang; it now completes in roughly 120 ms.

**Single-rule add path is amortized O(1).** `Engine::add_rule` and `Engine::add_compiled_rule` no longer rebuild the indexes from scratch on every push. They fold the new rule into the inverted index incrementally via the new `RuleIndex::append_rule(rule_idx, rule)` primitive, and into the per-field bloom via `FieldBloomIndex::append_rule(rule)`. The bloom uses a doubling watermark with a 64-rule floor to schedule full rebuilds when the rule count has at least doubled past the last rebuild, capping false-positive-rate drift while keeping the amortized per-rule cost O(1). Rules that introduce a brand-new indexed field get a fresh bloom on the fly.

| Rules   | `add_collection` | `add_rules` | `add_rule` loop |
|--------:|-----------------:|------------:|----------------:|
| 1,000   |          1.15 ms |     1.17 ms |         1.64 ms |
| 10,000  |         11.82 ms |    11.85 ms |        17.23 ms |
| 100,000 |        121.65 ms |   122.13 ms |       166.07 ms |

(M4 Pro, release build. Run via `cargo bench -p rsigma-eval --bench eval -- rule_load`.)

When `cross_rule_ac_enabled` is on, the daachorse cross-rule index has no incremental update story, so the single-rule add path falls back to a full `Engine::rebuild_index`. Bulk loaders are unaffected.

**Correctness.** Between bloom rebuilds, probes may answer `MaybeMatch` where the batched-rebuild path would answer `DefinitelyNoMatch`. Both verdicts are correct (`MaybeMatch` is always safe); the engine just evaluates the rule directly instead of short-circuiting. The new differential test `append_rule_matches_build_verdicts` pins this property by checking that positive verdicts match exactly and that disjoint haystacks are still rejected at >= 90% under incremental builds.

**Benchmarks.** A new `rule_load` Criterion group compares the three load entry points at 1K / 10K / 100K rules. Numbers recorded in `BENCHMARKS.md` under the Rule Load Paths (0.11.x) subsection.

### CLI command groups (PR #124)

The 12 flat top-level subcommands are reorganized into five noun-led command groups so the CLI scales as more subcommands arrive. The flat aliases continue to work for one release as visible-deprecated forwarders, are hidden in the next release, and are removed in v1.0. Every existing invocation keeps working, so there is no breaking change in this release.

```bash
$ rsigma
Parse, validate, and evaluate Sigma detection rules

Usage: rsigma [OPTIONS] <COMMAND>

Commands:
  engine        Run rules against events (eval / daemon)
  rule          Inspect and operate on Sigma rule files
  backend       Convert Sigma rules to backend-native queries
  pipeline      Pipeline tooling (resolve dynamic sources, …)
  attack        MITRE ATT&CK tooling (reserved; populated by the ATT&CK contributor PR)
  eval          [deprecated] Use `rsigma engine eval` instead
  daemon        [deprecated] Use `rsigma engine daemon` instead
  parse         [deprecated] Use `rsigma rule parse` instead
  validate      [deprecated] Use `rsigma rule validate` instead
  lint          [deprecated] Use `rsigma rule lint` instead
  fields        [deprecated] Use `rsigma rule fields` instead
  condition     [deprecated] Use `rsigma rule condition` instead
  stdin         [deprecated] Use `rsigma rule stdin` instead
  convert       [deprecated] Use `rsigma backend convert` instead
  list-targets  [deprecated] Use `rsigma backend targets` instead
  list-formats  [deprecated] Use `rsigma backend formats` instead
  resolve       [deprecated] Use `rsigma pipeline resolve` instead
  help          Print this message or the help of the given subcommand(s)

Options:
      --log-format <LOG_FORMAT>  Emit structured diagnostic logs to stderr (for CI / log aggregation) [possible values: json, text]
  -h, --help                     Print help (see more with '--help')
  -V, --version                  Print version
```

**Migration:**

| Old (flat) | New (grouped) |
|------------|---------------|
| `rsigma eval ...` | `rsigma engine eval ...` |
| `rsigma daemon ...` | `rsigma engine daemon ...` |
| `rsigma parse ...` | `rsigma rule parse ...` |
| `rsigma validate ...` | `rsigma rule validate ...` |
| `rsigma lint ...` | `rsigma rule lint ...` |
| `rsigma fields ...` | `rsigma rule fields ...` |
| `rsigma condition ...` | `rsigma rule condition ...` |
| `rsigma stdin ...` | `rsigma rule stdin ...` |
| `rsigma convert RULES ...` | `rsigma backend convert RULES ...` |
| `rsigma list-targets` | `rsigma backend targets` |
| `rsigma list-formats TARGET` | `rsigma backend formats TARGET` |
| `rsigma resolve ...` | `rsigma pipeline resolve ...` |

**What you'll see.** Invoking any flat alias prints one stderr line:

```
warning: `rsigma <old>` is deprecated; use `rsigma <new>` instead. This alias will be hidden in the next release and removed in v1.0.
```

stdout is unchanged. Exit codes are unchanged. Every flag accepted by the old form is accepted by the new form, with identical defaults and semantics.

**Why noun-led groups.** Every group is a noun (`engine`, `rule`, `backend`, `pipeline`), so command paths read as "rsigma's X tooling: do Y" rather than the awkward verb-on-verb chains a `run` or `convert` group would produce (`rsigma convert run RULES` vs the chosen `rsigma backend convert RULES`). The five groups are deliberately stable and small so future commands have an obvious home rather than landing as more top-level sprawl.

**Deprecation timeline.**

- **This release**: flat aliases visible in `rsigma --help` with a `[deprecated]` tag, stderr warning on invocation. Every test, script, and pipeline keeps working.
- **Next release** ([issue #125](https://github.com/timescale/rsigma/issues/125)): `#[command(hide = true)]` removes the aliases from `--help` but the invocations still work.
- **v1.0** ([issue #126](https://github.com/timescale/rsigma/issues/126)): flat aliases removed.

**Internal refactor.** The CLI dispatch layer is collapsed: each subcommand's clap arguments now live in `crates/rsigma-cli/src/commands/<name>.rs` as a `pub struct <Name>Args` deriving `clap::Args`, and the daemon's 35-field arg set + `cmd_daemon` body moved out of `main.rs` into a new `crates/rsigma-cli/src/commands/daemon.rs`. `main.rs` dropped from ~1360 lines to ~520 with no behavior change; the dispatch becomes a thin two-layer match (group -> leaf).

### Documentation site (PR #129)

A full documentation site now lives at <https://timescale.github.io/rsigma/>, built from `docs/` with [MkDocs Material](https://squidfunk.github.io/mkdocs-material/) and deployed by `.github/workflows/docs.yml`. 47 pages were written from scratch or migrated out of the README sprawl, structured so a detection engineer can get from "what is rsigma" to a running daemon in five minutes and to backend conversion or correlation in fifteen.

**Sections.**

| Section | Pages | What it covers |
|---------|-------|----------------|
| Getting Started | 3 | Installation (cargo, Docker, signed binary archives), quick-start (first eval, first daemon, first convert in five minutes), core concepts (Sigma primer, rule kinds, eval-vs-daemon, noun-led CLI). |
| User Guide | 11 | Evaluating rules, streaming detection, rule conversion, linting, processing pipelines (static + dynamic), input formats (incl EVTX), NATS streaming, OTLP integration with copy-paste recipes for Grafana Alloy / Vector / Fluent Bit / OTel Collector, CI/CD, performance tuning (matcher optimizer, bloom, cross-rule AC), observability (`--log-format`, `RUST_LOG` filter targets). |
| CLI Reference | 13 | One page per grouped subcommand (`engine eval`, `engine daemon`, `rule parse/validate/lint/fields/condition/stdin`, `backend convert/targets/formats`, `pipeline resolve`) plus an overview with the migration table from the deprecated flat aliases. |
| Library | 5 | Per-crate overviews of `rsigma-parser`, `rsigma-eval`, `rsigma-convert`, `rsigma-runtime`, each with a verified minimum working example and the public API surface that matters for embedders. |
| Developers | 6 | Orientation, testing (the five-tier CI shape), fuzzing (all 15 cargo-fuzz harnesses), walkthroughs for adding a new backend, adding a new input format, and adding a new lint rule (the linter and LSP). |
| Reference | 13 | 66-rule lint catalogue with worked examples for the trickier rules; PostgreSQL and LynxDB backend references; 27-metric Prometheus catalogue with verified labels; HTTP API; exit codes; environment variables; feature flags; custom attributes; builtin pipelines (`ecs_windows`, `sysmon`); dynamic-pipeline source spec; security hardening (input caps, resource limits, parser robustness, SQL injection prevention, network exposure, filesystem footprint, dependency policy); architecture diagram with the full crate map. |
| Deployment | 1 | Docker deployment with all hardening flags verified end-to-end against a `rsigma:local` build, including cosign signature verification and SLSA Build L3 attestation lookup via `gh attestation`. |
| Editors | 2 | VS Code / Cursor extension (wrapping `rsigma-lsp`); Neovim, Helix, Zed, Emacs `eglot`, and Sublime LSP wiring for the same server. |
| Ecosystem | 1 | Helr companion page with a full docker-compose stack pairing Helr's HTTP-API log collection with the rsigma daemon over NATS. |
| Top-level | 5 | Home (with a `Built with RSigma` section featuring [detection.studio](https://detection.studio/), a browser-based Sigma rule playground compiled from rsigma to WASM), Release Notes (mirrors this CHANGELOG), Contributing, Security Policy, Benchmarks (mirror of the root-level `BENCHMARKS.md`). |

**Verification.** Every documented CLI flag, exit code, metric label, HTTP endpoint, environment variable, feature flag, and Docker hardening flag was checked against the live binary or the workspace source rather than transcribed from memory. The Docker page was tested end-to-end against a local `rsigma:local` build from `main` (compose stacks, bind-mount permissions, `--state-db` persistence, signature verification with cosign, SLSA attestation lookup via `gh attestation`).

**CI.** `.github/workflows/docs.yml` has a `build` job that runs `mkdocs build --strict` on every PR touching `docs/`, `mkdocs.yml`, or `docs/requirements.txt`, and a `deploy` job that runs only on `main` and publishes via `actions/deploy-pages`. Every action is SHA-pinned with a version comment; top-level `permissions: {}` with least-privilege per-job overrides (`contents: read` for build, `pages: write` + `id-token: write` for deploy); `persist-credentials: false` on checkout; `concurrency` group with cancel-in-progress; `workflow_dispatch` for manual dry-runs. `zizmor --pedantic` reports zero findings.

**One-time setup.** GitHub Pages source must be set to "GitHub Actions" under `Settings -> Pages`. The first push to `main` after the v0.12.0 release does the first deploy; subsequent docs-only changes redeploy automatically.

**Deferred.** The Kubernetes deployment page is staged under `docs-drafts/` until the Helm Chart (#1a roadmap item) lands. The `attack` CLI subcommand group has a reserved enum but no docs yet; documentation will arrive with the MITRE ATT&CK contributor PR.

### Test reliability (PRs #115, #123)

The `cli_daemon_http` and `cli_daemon_otlp` E2E suites are no longer flaky on macOS under load. Three real issues caused intermittent `ConnectionRefused`:

1. The daemon's stdout was piped but never drained, so a chatty detection-match sink could fill the ~64 KiB pipe buffer and stall the daemon mid-write.
2. The spawn handshake stopped reading stderr after seeing "Sink started", so any subsequent log line could fill the stderr buffer too.
3. "Sink started" is emitted before `axum::serve` enters its accept loop; tests that fired requests immediately after the handshake sometimes hit the kernel before the listener was wired up.

The shared `DaemonProcess` helper (now in `tests/common/mod.rs`) drains stdout in a background thread, forwards interesting stderr lines to the main thread via `mpsc`, probes the actual TCP socket with `TcpStream::connect_timeout` before returning, and wraps the `Child` in a `ChildGuard` RAII type. Fixed `std::thread::sleep` waits in three OTLP tests and two HTTP tests are replaced with a `poll_until` helper that retries every 50 ms up to a 5 s deadline against the specific observable condition (metric labels present, status counters incremented). Each test now finishes in around 1.0 s, with the suite passing consistently across many consecutive macOS runs.

PR #123 also de-flaked an eval bloom test (`append_rule_matches_build_verdicts`) by replacing brittle three-needle assertions with a 1000-trigram aggregate sweep, since `BuildHasherDefault<ahash::AHasher>` uses a runtime-randomized seed by default and bit positions shift between process invocations.

### Other changes

* **Dependencies (PRs #111, #113, #114, #120):** opentelemetry-proto 0.31.0 -> 0.32.0 with handling for the new `StringValueStrindex` and `key_strindex` schema fields; async-nats 0.47 -> 0.48 (JetStream 2.14 features, panic fix); jsonschema 0.46.3 -> 0.46.4 (regex panic fix); tower-http 0.6.9 -> 0.6.10; tonic 0.14.5 -> 0.14.6; tokio 1.52.2 -> 1.52.3. yamlpath and yamlpatch bumped to 1.25.2, and the `serde_yaml` cargo rename was replaced with the real `yaml_serde` crate name across all six member manifests (~199 source references), so the manifest, source code, and compiler errors agree about which crate is in use.
* **GitHub Actions (PRs #111, #120):** taiki-e/install-action 2.75.28 -> 2.77.3, github/codeql-action 4.35.2 -> 4.35.4, sigstore/cosign-installer 4.1.1 -> 4.1.2.
* **Dependabot config (PR #114):** added a second cargo ecosystem entry pointed at `/fuzz` with the same weekly schedule and patch group as the root entry, so the fuzz workspace's lockfile no longer drifts and bleeds into unrelated PRs.
* **Architecture diagrams:** the ASCII diagram in `README.md` and the Mermaid diagram in `assets/architecture.mmd` were refreshed to reflect Dynamic Sigma Pipelines (v0.10.0), the matcher optimizer and prefilters (v0.11.0), DLQ as a sink target, broadened hot-reload over rules + pipelines, builtin pipelines (`ecs_windows`, `sysmon`), and the directory-style modules from the v0.9.0 modularization. A legend now explains feature-gated components (`*` for feature-gated and `**` for `daachorse-index`).
* **README:** install and build instructions corrected; eval prefilters mentioned in the prose; fifth blog article and BlackNoise newsletter mention added.

[v0.11.0...v0.12.0](https://github.com/timescale/rsigma/compare/v0.11.0...v0.12.0)

## [0.11.0] - 2026-05-14

**TL;DR**
RSigma v0.11.0 is the "eval performance" release:
* Matcher optimizer: batches `|contains` lists into Aho-Corasick automata, groups sibling regex matchers into RegexSet DFAs, and eliminates redundant `to_lowercase()` calls via shared case-folding groups.
* Opt-in bloom filter pre-filtering for substring matchers, skipping entire detection items when trigrams cannot match.
* Opt-in cross-rule Aho-Corasick prefilter via daachorse (behind the `daachorse-index` feature flag), pruning entire rules before evaluation with up to ~100x speedup on substring-heavy workloads.
* Security hardening for dynamic pipeline sources: 10 MB body/payload caps on HTTP, command stdout, and NATS; 30-second command execution timeout; 1-second refresh interval floor. Closes all v0.10.0 Known Limitations.
* Parser fix: the unsupported `|not` modifier is now rejected with guidance toward condition-level negation.
* Dependency bumps: criterion 0.5.1 to 0.8.2, jsonschema 0.42.2 to 0.46.3.

### Matcher optimizer (PRs #99, #100, #101, #105)

The compiler now includes an optimization pass that restructures `AnyOf` matcher trees for better runtime performance. The optimizer is always on and preserves evaluation semantics exactly. Three transformations are applied in order:

**Aho-Corasick batching.** When an `AnyOf` node contains 8 or more plain `|contains` children with the same case sensitivity, they are collapsed into a single Aho-Corasick automaton (`AhoCorasickSet`). Instead of N sequential substring scans, the engine makes one linear pass over the haystack. The threshold of 8 was chosen empirically from a benchmark sweep: below 8 patterns, sequential `str::contains` with SIMD acceleration (memchr / Two-Way) is faster; at 8 and above, throughput flattens because the AC automaton scans once regardless of pattern count.

| Patterns | h=100 B | h=1 KB | h=8 KB | h=64 KB |
|---------:|---------|--------|--------|---------|
| 1  | 13.0 Melem/s | 7.77 Melem/s | 1.85 Melem/s | 248 Kelem/s |
| 4  | 9.08 Melem/s | 2.03 Melem/s | 293 Kelem/s | 35.6 Kelem/s |
| **8**  | **5.17 Melem/s** | **620 Kelem/s** | **79.0 Kelem/s** | **9.76 Kelem/s** |
| 16 | 5.19 Melem/s | 628 Kelem/s | 78.6 Kelem/s | 9.67 Kelem/s |
| 32 | 4.99 Melem/s | 607 Kelem/s | 76.4 Kelem/s | 8.88 Kelem/s |

**RegexSet batching.** When an `AnyOf` node contains 3 or more `|re` children, they are collapsed into a single `RegexSet` DFA. One DFA pass replaces N independent regex evaluations. Falls back to individual matchers if set construction fails.

**Case-insensitive grouping.** After AC and RegexSet restructuring, if 2 or more surviving children are all case-insensitive and "pre-lowerable," they are wrapped in a `CaseInsensitiveGroup`. The haystack is lowered once via `ascii_lowercase_cow` (borrow-if-already-lower fast path), and all children use `matches_pre_lowered` against the shared lowered string, eliminating repeated allocation.

The optimizer only applies to `AnyOf` (OR) groups, never to `AllOf` (AND). This is a correctness constraint: collapsing AND-of-contains into AC with any-match semantics would change the logic.

**Correctness guarantee.** A new differential fuzz target (`fuzz_eval_matcher_diff`) asserts that `optimize_any_of(matchers)` produces identical match results to `AnyOf(matchers)` for arbitrary needle sets, haystacks, and case sensitivity.

### Bloom filter pre-filtering (PRs #102, #104)

An opt-in trigram-based bloom index that can skip expensive substring matching before it starts. The bloom filter operates at the detection-item level, inside `evaluate_rule`.

**How it works.** At rule load time, the engine extracts positive substring needles (`|contains`, `|startswith`, `|endswith`, and `AhoCorasickSet` needles) from all compiled rules and inserts every 3-byte trigram into a per-field bloom filter (double hashing from AHash-derived pairs). At eval time, for each string field value, the engine slides trigrams over the lowered haystack; if no trigram from any pattern is present in the bloom, the item returns `DefinitelyNoMatch` and the matcher is skipped entirely.

**One-sided correctness.** The bloom filter has no false negatives for "definitely no match." If it says `MaybeMatch`, the full matcher runs as usual. Negated branches, non-string fields, and short/huge values conservatively return `MaybeMatch`.

**Memory budget.** Default total budget is 1 MiB (`DEFAULT_MAX_TOTAL_BYTES`), with a 64 KiB per-field cap. If the total exceeds the budget, fields with the worst bits-per-pattern density are dropped first. The budget is configurable via `Engine::set_bloom_max_bytes`.

**CLI flags.**

```
rsigma eval -r rules/ -e @events.json --bloom-prefilter
rsigma eval -r rules/ -e @events.json --bloom-prefilter --bloom-max-bytes 131072

rsigma daemon -r rules/ --bloom-prefilter
rsigma daemon -r rules/ --bloom-prefilter --bloom-max-bytes 2097152
```

**When to enable.** The bloom index adds approximately 1 microsecond of per-event trigram probing overhead. It pays off when you have many substring-heavy rules and most events do not match (the common case for threat intel feeds against high-volume telemetry). Benchmark with your own data before enabling in production.

### Cross-rule Aho-Corasick prefilter (PR #106)

An opt-in whole-rule prefilter that prunes entire rules before `evaluate_rule` runs. This is distinct from the per-item matcher optimizer and the per-item bloom filter: it operates at the rule level.

**How it works.** At index build time, the engine collects all positive substring needles (lowered) from every rule and builds one `DoubleArrayAhoCorasick<u32>` automaton per field using the daachorse crate. Pattern IDs map back to rule indices. At eval time, for each indexed field with a string value, one overlapping scan on the lowered haystack marks which rules had at least one pattern hit. Rules that are "AC-prunable" (all detections consist exclusively of positive substring matchers, no negation in conditions, no field-less keywords) and received zero hits are skipped entirely.

**Benchmark results.** 200 non-matching events against N pure-substring rules (best-case workload):

| Rules  | Off (default)            | On (`--cross-rule-ac`)           | Speedup     |
|-------:|--------------------------|----------------------------------|-------------|
| 1,000  | 17.34 ms (11.5 Kelem/s)  | 253.0 us (790 Kelem/s)           | **~68x**    |
| 5,000  | 85.51 ms (2.34 Kelem/s)  | 883.0 us (226 Kelem/s)           | **~97x**    |
| 10,000 | 173.37 ms (1.15 Kelem/s) | 1.71 ms (117 Kelem/s)            | **~101x**   |

The cross-rule index turns O(rules x patterns) per event into O(haystack_length) for the AC scan, so throughput is essentially constant in rule count.

**Feature flag.** The daachorse dependency is optional and gated behind the `daachorse-index` Cargo feature. Build with:

```
cargo install rsigma --features daachorse-index
# or
cargo build --release --features daachorse-index
```

**CLI flags.**

```
rsigma eval -r rules/ -e @events.json --cross-rule-ac
rsigma daemon -r rules/ --cross-rule-ac
```

**When to enable.** This is off by default. For typical mixed workloads (substring + exact + regex rules, events that hit multiple fields, smaller rule sets), the index adds build-time and lookup overhead with smaller wins or none, and can cause a slowdown. Enable for large (5K+ rules), substring-heavy, shared-pattern packs where most events do not match. Always benchmark against representative data first.

**Composition.** The three prefilter layers stack: the rule index narrows by exact field values, the cross-rule AC narrows by substring patterns, and the bloom filter skips individual detection items. All three can be enabled simultaneously; regression tests assert that the combined output matches the no-prefilter baseline.

### Security hardening for dynamic pipeline sources (PR #96)

This release closes all four items listed under "Known Limitations" in the v0.10.0 release notes. Dynamic pipeline sources that fetch from HTTP, command, or NATS now enforce resource limits.

**HTTP response body size limit.** Responses are capped at 10 MB (`MAX_SOURCE_RESPONSE_BYTES`). If the server advertises a `Content-Length` exceeding the limit, the response is rejected without buffering the body. During streaming, if the accumulated body exceeds the limit, the connection is dropped. A 30-second client timeout is also enforced.

**Command execution timeout and stdout size limit.** Command sources are killed after 30 seconds (`DEFAULT_COMMAND_TIMEOUT`). Stdout is read in 8 KB chunks and capped at 10 MB; exceeding the limit kills the child process. Stderr is separately capped at 64 KB to prevent a chatty failing command from exhausting memory.

**NATS message payload size limit.** NATS messages exceeding 10 MB are rejected before parsing.

**Refresh interval floor.** Source refresh intervals below 1 second are clamped to 1 second with a structured warning log. This prevents config mistakes or hostile configs from causing tight polling loops.

All limits use a new `SourceErrorKind::ResourceLimit` variant with descriptive messages. Integration tests validate timeout killing, stdout size rejection, and NATS payload rejection.

### Parser: reject `|not` modifier (PR #103)

Writing `field|not: value` in a Sigma rule is a common mistake. The `not` keyword is a condition-level operator, not a value modifier. Previously this would produce a generic "unknown modifier" error. Now the parser returns a dedicated `NotIsNotAModifier` error with guidance:

> `not` is not a value modifier in Sigma; express negation in the condition (e.g. `not selection`) or move the inverted check into a separate detection used as a filter (e.g. `selection and not other`)

### Regression test suite (PRs #105, #106)

A new `regression_eval.rs` test file (459 lines) locks down optimizer and prefilter correctness with differential tests:

| Test | What it validates |
|------|-------------------|
| `baseline_contains_heavy_corpus` | Multi-rule contains-heavy corpus produces expected match sets |
| `allof_contains_semantics_preserved` | `\|contains\|all` requires all needles (not collapsed to AC with OR semantics) |
| `keyword_aho_corasick_path_correct` | Field-less `keywords:` block with enough terms to hit AC path |
| `bloom_prefilter_preserves_match_results` | Bloom on vs off produces identical results |
| `bloom_prefilter_handles_condition_negation` | `not other` with `\|contains` under bloom short-circuit |
| `optimizer_runs_after_pipeline_transformation` | Pipeline maps field names before optimizer runs |
| `cross_rule_ac_preserves_match_results` | Cross-rule AC on vs off produces identical results |
| `cross_rule_ac_handles_condition_negation` | `not other` with cross-rule AC |
| `cross_rule_ac_composes_with_bloom` | All three prefilters enabled together match the baseline |

### Benchmarks (PRs #105, #106)

Five new Criterion benchmark groups with dedicated data generators:

| Group | What it measures |
|-------|------------------|
| `eval_contains_heavy` | 1-200 `\|contains` patterns per rule, 1000 events |
| `eval_ac_threshold_sweep` | Pattern counts 1-32 across haystack lengths 100 B to 64 KB |
| `eval_regex_set_heavy` | 3-50 wildcard patterns per rule via RegexSet |
| `eval_bloom_rejection` | 100-5000 substring-only rules with guaranteed non-matching events, bloom on vs off |
| `eval_cross_rule_ac` | 1K-10K substring-only rules with non-matching events, cross-rule AC on vs off |

Results are recorded in `BENCHMARKS.md`.

### Other changes

* **Stale warning fix (PR #98):** replaced the Phase 1 placeholder warning for dynamic pipelines with the correct message now that the feature is complete.
* **Rustdoc (PR #106):** surfaced `Engine::set_bloom_prefilter`, `Engine::set_bloom_max_bytes`, `Engine::set_cross_rule_ac`, and `SigmaParserError::NotIsNotAModifier` in public documentation.
* **criterion migration (PR #95):** bumped criterion from 0.5.1 to 0.8.2; replaced deprecated `criterion::black_box` with `std::hint::black_box` across all benchmark files.
* **jsonschema bump (PR #94):** bumped jsonschema from 0.42.2 to 0.46.3.
* **VS Code extension (PR #97):** bumped fast-uri from 3.1.0 to 3.1.2 (Dependabot).
* **README link:** added link to the fourth blog article.

[v0.10.0...v0.11.0](https://github.com/timescale/rsigma/compare/v0.10.0...v0.11.0)

## [0.10.0] - 2026-05-08

**TL;DR**
RSigma v0.10.0 is the "dynamic pipelines" release:
* Dynamic Sigma Pipelines: declare HTTP, command, file, and NATS sources inside pipeline YAML, with template expansion, include directives, TTL caching, background refresh, and three extract languages (jq, JSONPath, CEL).
* A new `rsigma resolve` CLI command and full daemon integration with Prometheus instrumentation.
* Native EVTX input: evaluate Sigma rules directly against Windows Event Log binary files.
* Pipeline hot-reload: the daemon now watches pipeline files alongside rules.
* Builtin pipelines: `ecs_windows` and `sysmon` embedded at compile time.
* Comprehensive fuzz testing: 14 cargo-fuzz harnesses covering all untrusted input surfaces.
* Security hardening: SQL injection prevention, recursion limits, condition DoS caps, SIGTERM handler, and event size limits.
* CI and supply chain: MSRV enforcement, cargo-deny, serde_yaml migration, Dependabot, SECURITY.md, and CONTRIBUTING.md.

### Dynamic Sigma Pipelines (PRs #86-#93)

Pipelines can now declare external data sources that are resolved at runtime and injected into pipeline fields via template expansion. This is a capability unique to RSigma: no other Sigma engine supports dynamic processing pipelines.

**Four source types.** A new `sources` section in pipeline YAML declares named data sources:

```yaml
sources:
  threat_intel:
    type: http
    url: https://feeds.example.com/iocs.json
    format: json
    extract:
      expr: ".indicators[].value"
      type: jsonpath
    refresh:
      interval: 300
    on_error: use_cached
    required: false
```

| Source type | Description |
| --- | --- |
| `http` | Fetch from a URL (GET/POST) with optional headers |
| `command` | Execute a local command and capture stdout |
| `file` | Read from a local file path |
| `nats` | Subscribe to a NATS subject for push-based updates |

**Template expansion.** Pipeline field values reference resolved source data via `${source.threat_intel}` syntax. Templates are expanded after all sources resolve, before the pipeline is applied to rules.

**Three extract languages.** Source responses can be filtered before injection:

| Type | Engine | Example |
| --- | --- | --- |
| `jq` (default) | jaq | `.records[] \| .ip` |
| `jsonpath` | jsonpath-rust | `$.indicators[*].value` |
| `cel` | cel-interpreter | `data.filter(x, x.severity > 3)` |

**Include directives.** Pipelines can include other pipeline fragments via `include` sources, with a recursive depth limit of 1. Remote includes (HTTP, NATS) require the `--allow-remote-include` daemon flag.

**TTL-based caching.** Resolved source data is cached in SQLite with configurable TTL. A cache invalidation API allows on-demand refresh without waiting for expiry.

**Background refresh.** After startup, sources refresh on their configured interval in the background. Failures for non-required sources do not block the pipeline; the last cached value is used (configurable via `on_error: use_cached | fail | ignore`).

**SIGHUP re-resolution.** Sending SIGHUP to the daemon triggers both a rule reload and a full source re-resolution cycle.

**NATS control subject.** A NATS message on a configurable control subject triggers source re-resolution, enabling external orchestration of pipeline updates.

**`rsigma resolve` command (PR #88).** A new CLI subcommand resolves dynamic sources and prints results:

```
rsigma resolve -p pipelines/dynamic_threat_intel.yml
rsigma resolve -p pipelines/dynamic_threat_intel.yml -s threat_intel --pretty
rsigma resolve -p pipelines/dynamic_threat_intel.yml --dry-run
```

**`rsigma validate --resolve-sources` (PR #88).** Validate that pipeline sources can be resolved successfully alongside rule validation.

**Prometheus metrics (PR #88).** Five new metrics track source resolution in the daemon:

| Metric | Labels | Description |
| --- | --- | --- |
| `rsigma_source_resolves_total` | `source_id`, `source_type` | Total source resolution attempts |
| `rsigma_source_resolve_errors_total` | `source_id`, `error_kind` | Resolution errors by kind (Fetch, Parse, Extract, Timeout) |
| `rsigma_source_resolve_seconds` | | Resolution latency histogram |
| `rsigma_source_cache_hits_total` | | Cache hit counter |
| `rsigma_source_last_resolved_timestamp` | `source_id` | Unix timestamp of last successful resolution |

**`/api/v1/status` extension (PR #88).** The status endpoint now includes a `dynamic_sources` summary when sources are configured:

```json
{
  "status": "running",
  "dynamic_sources": {
    "total": 3,
    "resolves_total": 42,
    "errors_total": 1,
    "cache_hits": 38
  }
}
```

**Full test coverage.** Integration and E2E tests validate the entire dynamic pipeline lifecycle against real daemon instances (PR #90). Criterion benchmarks measure resolution throughput and template expansion overhead (PR #91). Seven dedicated fuzz targets cover source YAML parsing, template expansion, extract expressions, include parsing, and HTTP response handling (PR #92). SigmaHQ corpus regression validates that dynamic pipelines do not regress existing static pipeline behavior (PR #93).

### EVTX input adapter (PR #85)

RSigma can now evaluate Sigma rules directly against Windows Event Log binary files (`.evtx`). The adapter uses the `evtx` crate to parse the binary format and yield JSON records that feed directly into the detection engine.

```
rsigma eval -r rules/windows/ -e @Security.evtx
rsigma eval -r rules/ -p sysmon -e @Microsoft-Windows-Sysmon%4Operational.evtx
```

Auto-detection is extension-based: any `@path` argument ending in `.evtx` (case-insensitive) is routed through the EVTX parser. The feature is compile-time gated behind the `evtx` feature flag (included in default features).

### Pipeline hot-reload (PR #68)

The daemon file watcher now monitors pipeline YAML files alongside the rules directory. Changes to any referenced pipeline file trigger the same debounced reload cycle as rule changes:

1. **Filesystem events** on watched `.yml`/`.yaml` files (500 ms debounce)
2. **SIGHUP** signal (Unix)
3. **`POST /api/v1/reload`** endpoint

If a pipeline file fails to parse during reload, the old engine configuration is preserved and `rsigma_reloads_failed_total` is incremented.

Builtin pipelines (`ecs_windows`, `sysmon`) are embedded at compile time and excluded from the file watcher.

### Bundled pipelines (PR #69)

Two processing pipelines are now embedded in the binary via `include_str!()`:

| Name | Description |
| --- | --- |
| `ecs_windows` | Sigma/Sysmon field names to Elastic Common Schema (process creation, network, file, registry, DNS, pipe, driver, remote thread, process access) |
| `sysmon` | Adds EventID conditions for logsource-to-Sysmon-event routing |

Reference them by name instead of a file path:

```
rsigma eval -r rules/ -p ecs_windows -e @events.json
rsigma daemon -r rules/ -p sysmon
rsigma convert -r rules/ -t postgres -p ecs_windows
```

### Fuzz testing (PR #70, PR #92)

Fourteen cargo-fuzz harnesses now cover every untrusted input surface:

| Target | Surface |
| --- | --- |
| `fuzz_parse_yaml` | Sigma YAML parser |
| `fuzz_condition` | Condition expression parser |
| `fuzz_field_modifiers` | Field modifier parsing |
| `fuzz_eval_matching` | Event evaluation engine |
| `fuzz_regex_compile` | Regex pattern compilation |
| `fuzz_pipeline_yaml` | Pipeline YAML parsing |
| `fuzz_input_formats` | Input format auto-detection (JSON, syslog, logfmt, CEF) |
| `fuzz_pipeline_sources_yaml` | Dynamic source YAML parsing |
| `fuzz_extract_jq` | jq extract expression evaluation |
| `fuzz_extract_jsonpath` | JSONPath extract expression evaluation |
| `fuzz_extract_cel` | CEL extract expression evaluation |
| `fuzz_template_expand` | Template `${source.*}` expansion |
| `fuzz_include_parse` | Include directive parsing |
| `fuzz_http_response` | HTTP response body handling |

Seed corpora include real SigmaHQ rules, handcrafted adversarial inputs, and valid pipeline examples. A weekly scheduled CI job runs all targets with per-target `--max_len` limits. Crashes upload as artifacts.

### Security hardening (PRs #71-#76)

Six PRs address security, robustness, and code quality:

**SQL injection prevention (PR #71).** The PostgreSQL backend now validates all identifiers (table, schema, field segments) against `^[A-Za-z_][A-Za-z0-9_$]*$` before embedding them in SQL. Malicious inputs are rejected with `ConvertError::InvalidIdentifier` instead of being interpolated.

**Unbounded recursion limits (PR #71).** YAML deep-merge is capped at 64 levels (`MAX_DEPTH`). Exceeding the limit returns `SigmaParserError::MergeTooDeep`.

**Condition DoS caps (PR #71).** Condition expressions are limited to 64 KiB (`MAX_CONDITION_LEN`) and 64 nesting levels (`MAX_CONDITION_DEPTH`). Both limits return descriptive parse errors instead of stack overflow.

**SIGTERM handler (PR #74).** The daemon now handles `SIGTERM` with the same graceful shutdown path as `Ctrl+C`: drain the pipeline within `--drain-timeout`, persist correlation state, and exit cleanly.

**parking_lot mutexes (PR #74).** Internal mutexes migrated from `std::sync::Mutex` to `parking_lot::Mutex` for fairer scheduling and no poisoning.

**Event size cap (PR #74).** HTTP ingestion rejects individual lines exceeding 1 MiB with `413 Payload Too Large`.

**Code quality (PR #75).** `KEY_CACHE` completeness test ensures all modifier keys are cached. `partial_cmp` replaced with `total_cmp` for deterministic float comparisons.

**Testing gaps (PR #76).** Runtime integration tests and parser AST snapshot tests added to cover previously untested paths.

### CI and supply chain (PRs #72-#73)

**MSRV enforcement.** A dedicated CI job runs `cargo check --workspace --all-features --locked` on the declared MSRV (1.88.0).

**cargo-deny.** Advisory database checking and license scanning via `cargo-deny` in CI. Known advisory `RUSTSEC-2021-0153` (evtx transitive dep on `encoding`) is documented and allow-listed.

**serde_yaml migration.** All crates migrated from the unmaintained `serde_yaml` to `yaml_serde` 0.10.4 via Cargo package renaming, with zero source-level changes required.

**Dependabot (PR #84).** Automated dependency updates enabled; all flagged dependencies bumped in a single batch.

**SECURITY.md and CONTRIBUTING.md (PR #73).** Security disclosure policy and contribution guidelines added to the repository root.

### Other changes

* **`--dry-run` for `rsigma resolve`**: inspect source metadata (type, refresh policy, required flag) without performing actual resolution.
* **Cross-platform command source tests**: Windows-compatible assertions for command-type dynamic sources.
* **MSRV 1.88.0 type inference fix**: explicit type annotations for `prometheus` `with_label_values` calls to satisfy the minimum supported Rust version.
* **CI: removed semver-checks job**: semver compatibility checking removed from the CI pipeline (was producing false positives on internal API changes).
* **Benchmark documentation**: full Criterion benchmark results recorded across all crates.
* **README updates**: dynamic pipelines documented across root, rsigma-cli, and rsigma-runtime READMEs.

### Known Limitations

Dynamic pipeline sources that fetch from HTTP, NATS, or command execution do not yet enforce resource limits on response size, execution timeout, or refresh interval. Specifically:
- HTTP responses are read to completion without a body size cap
- Command sources inherit the daemon process timeout but lack a per-source timeout enforcement
- NATS push sources do not cap payload size
- No minimum floor on refresh interval (a very short interval could cause excessive load)

These hardening items are tracked as a roadmap item and will either ship in v0.10.1 or in v0.11.0. The feature is opt-in (sources must be explicitly declared in pipeline YAML by the operator), and the critical injection/recursion/DoS vectors are already addressed in this release.

[v0.9.0...v0.10.0](https://github.com/timescale/rsigma/compare/v0.9.0...v0.10.0)

## [0.9.0] - 2026-05-04

**TL;DR**
RSigma v0.9.0 is one of the largest releases yet:
* Production-grade NATS JetStream with at-least-once delivery, authentication and TLS, dead-letter queues, replay from offset or timestamp, consumer groups, and sequence-aware correlation state restoration
* Native OpenTelemetry log ingestion over HTTP (protobuf + JSON) and gRPC
* A new LynxDB conversion backend for SPL2-compatible queries
* The `rsigma fields` field catalog
* Structured exit codes for CI/CD scripting
* Per-rule Prometheus metric labels
* The entire codebase restructured into directory-based modules
* And a comprehensive E2E test suite validating every I/O path against real Postgres and NATS instances via testcontainers

### NATS production hardening (PR #59)

Five features bring the NATS pipeline from development-grade to production-ready.

**At-least-once delivery with deferred ack.** The streaming pipeline has been refactored from at-most-once to at-least-once delivery. Messages are now held in an `AckToken` until the sink confirms delivery. A new `RawEvent` struct bundles each payload with its ack token, and a dedicated ack task resolves tokens after sink confirmation. If the daemon crashes before ack, NATS redelivers the message after `ack_wait` expires. The `EventSource` trait now returns `Option<RawEvent>` instead of `Option<String>`, and `NatsSink` has been upgraded from core NATS publish to JetStream publish with server-confirmed persistence.

**Authentication and TLS.** A new `NatsConnectConfig` struct supports credentials file, token, username/password, NKey, mutual TLS (client cert + key), and require-TLS. Auth methods are mutually exclusive; the first configured one wins. Sensitive values can also be read from environment variables.

| CLI flag | Environment variable | Description |
| --- | --- | --- |
| `--nats-creds` | `NATS_CREDS` | Credentials file path |
| `--nats-token` | `NATS_TOKEN` | Authentication token |
| `--nats-user` / `--nats-password` | `NATS_USER` / `NATS_PASSWORD` | Username and password |
| `--nats-nkey` | `NATS_NKEY` | NKey seed |
| `--nats-tls-cert` / `--nats-tls-key` | | Client certificate and key for mutual TLS |
| `--nats-require-tls` | | Require TLS on the connection |

**Dead-letter queue.** Events that fail processing are routed to a configurable DLQ instead of being silently discarded. The `--dlq` flag accepts the same URL schemes as `--output` (`stdout://`, `file://`, `nats://`). Each DLQ entry is a JSON object containing `original_event`, `error`, and `timestamp`. Integration points: parse errors detected before engine processing and sink delivery failures. A new `rsigma_dlq_events_total` Prometheus counter tracks DLQ volume.

```
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --dlq file:///var/log/rsigma-dlq.ndjson
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --dlq nats://localhost:4222/dlq.rsigma
```

**Replay from offset or timestamp.** A `ReplayPolicy` enum (`Resume`, `FromSequence`, `FromTime`, `Latest`) controls the JetStream consumer's starting position. Three mutually exclusive CLI flags set the policy. Correlation state restoration is handled intelligently based on the replay direction (see "Smart correlation state restoration" below).

```
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-sequence 42
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-time 2026-04-30T00:00:00Z
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-latest
```

**Consumer groups for horizontal scaling.** The `--consumer-group` flag sets a shared durable consumer name across multiple daemon instances. All instances using the same group name pull from a single JetStream consumer, and NATS automatically distributes messages for load balancing. When not specified, the consumer name is auto-derived from the subject (existing behavior).

```
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --consumer-group detection-workers
```

### Smart correlation state restoration (PR #61)

The daemon now makes intelligent decisions about whether to restore correlation state from SQLite when restarting with a replay flag. Previously, any non-`Resume` replay policy unconditionally cleared correlation state to avoid double-counting. This was correct for forensic replay but overly conservative for forward catch-up scenarios where the daemon shuts down and restarts with `--replay-from-sequence` pointing after the last processed event.

**Sequence-aware auto-restore.** The daemon now tracks the NATS JetStream stream sequence and published timestamp of the last acknowledged message. This `SourcePosition` is stored alongside the correlation snapshot in SQLite (two new columns added via automatic schema migration). On restart, the `decide_state_restore` function compares the replay start point against the stored position: if the replay starts after the stored position (forward catch-up), state is restored safely; if at or before (backward replay), state is cleared to prevent double-counting.

**Explicit overrides.** Two new mutually exclusive CLI flags give operators direct control when the automatic decision is not appropriate:

| Flag | Behavior |
| --- | --- |
| `--keep-state` | Always restore correlation state, regardless of replay policy |
| `--clear-state` | Always clear correlation state and start fresh |
| _(neither)_ | Automatic decision based on replay direction and stored position |

```
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-sequence 1001 --state-db state.db
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-sequence 1 --state-db state.db
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-sequence 1 --state-db state.db --keep-state
```

**Timestamp fallback control.** A new `--timestamp-fallback` flag (`wallclock` or `skip`) controls how correlation windows handle events without parseable timestamp fields. The default `wallclock` substitutes the current time (existing behavior). The new `skip` mode causes detections to still fire but omits the event from correlation state updates, preventing wall-clock times from corrupting temporal windows during forensic replay of historical logs.

```
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --timestamp-fallback skip
```

**Automatic schema migration.** Existing SQLite state databases are transparently migrated on first open. The migration adds the `source_sequence` and `source_timestamp` columns without losing the existing correlation snapshot.

### Codebase modularization (PRs #46-#58)

Thirteen PRs systematically split 12 large single-file modules into directory-based module structures across all six crates, improving navigability and reducing merge conflicts. The refactoring is purely structural with no behavioral changes.

| PR | File | Result |
| --- | --- | --- |
| #46 | `lint.rs` (4,991 lines) | `lint/{mod,rules/{metadata,detection,correlation,filter,shared}}.rs` |
| #47 | `main.rs` (2,221 lines) | `commands/{parse,validate,lint,eval,convert}.rs` |
| #48 | `postgres.rs` (3,183 lines) | `postgres/{mod,correlation,tests}.rs` |
| #49 | `correlation_engine.rs` (4,395 lines) | `correlation_engine/{mod,types,tests}.rs` |
| #50 | `transformations.rs` (3,379 lines) | `pipeline/transformations/{mod,helpers,tests}.rs` |
| #51 | `parser.rs` (2,276 lines) | `parser/{mod,detection,correlation,filter,tests}.rs` |
| #52 | `pipeline/mod.rs` (2,235 lines) | `pipeline/{mod,parsing}.rs` |
| #53 | `compiler.rs` (1,824 lines) | `compiler/{mod,helpers,tests}.rs` |
| #54 | `correlation.rs` (1,781 lines) | `correlation/{mod,types,buffers,compiler,keys,window,tests}.rs` |
| #55 | `engine.rs` (1,656 lines) | `engine/{mod,filters,tests}.rs` |
| #56 | `matcher.rs` (1,118 lines) | `matcher/{mod,matching,helpers}.rs` |
| #57 | `event.rs` (758 lines) | `event/{mod,json,kv,plain,map}.rs` |
| #58 | `cli/tests/cli.rs` (1,745 lines) | `tests/{cli_parse,cli_validate,cli_lint,cli_eval,cli_daemon,common/mod}.rs` |

Additional cleanup: `is_valid_uuid` was de-duplicated across lint rule modules, and pipeline parsing logic was extracted from `mod.rs` into its own submodule.

### E2E test suite (PR #60)

A comprehensive end-to-end test suite validates every major I/O path against real infrastructure. All container-based tests use testcontainers and are automatically skipped when Docker is unavailable.

**PostgreSQL integration tests.** Convert Sigma rules to SQL and execute the generated queries against a real PostgreSQL instance. Uses the Okta cross-tenant impersonation scenario with JSONB schema, 6 sample events, and 4 SigmaHQ detection rules. Tests cover default format, `VIEW` creation, multi-rule conversion, `event_count` correlation, and the no-match case.

**NATS E2E tests (binary-level).** Spawn the `rsigma` daemon as a child process with `--input`/`--output` NATS URLs pointed at a testcontainers NATS instance. Four tests cover single detection, no-match silence, `event_count` correlation, and fan-out to multiple output subjects.

**NATS E2E tests (library-level).** Additional integration tests in `rsigma-runtime` covering JetStream publish/subscribe, detection routing, and the article scenarios from the companion blog series.

**HTTP daemon E2E tests.** Spawn the daemon with `--input http` and `--api-addr 127.0.0.1:0`, discover the ephemeral port from structured log output, and exercise all REST endpoints: `healthz`, `readyz`, `metrics`, `rules`, `status`, `reload`, and `POST /api/v1/events` with single and batch NDJSON payloads.

**Input format tests.** CLI-level tests for syslog, plain text, and auto-detect input formats on both the `daemon` and `eval` commands.

**Snapshot-based convert tests.** Integration tests for the `convert` subcommand that compare CLI output against expected snapshots.

The state restore feature adds 10 additional E2E tests (6 HTTP-based, 4 NATS-based with testcontainers) covering `--clear-state`, `--keep-state`, `--timestamp-fallback`, schema migration, and sequence-aware forward/backward replay.

In total, roughly 4,700 lines of integration tests across 10 new test files, plus 850 lines of NATS-specific tests in `rsigma-runtime`.

### OTLP log ingestion (PR #64)

Native OpenTelemetry Protocol (OTLP) log receiver for the daemon. Three transports feed into a shared conversion layer that flattens each OTLP `LogRecord` (merged with parent Resource and InstrumentationScope attributes) into a JSON event and routes it through the detection engine.

**OTLP/HTTP.** `POST /v1/logs` accepts both protobuf (`application/x-protobuf`) and JSON (`application/json`) encoding. When `Content-Encoding: gzip` is present, the body is decompressed before decoding. Protobuf is assumed when no `Content-Type` is provided, matching the OTLP/HTTP specification default.

**OTLP/gRPC.** `LogsService/Export` is registered via tonic and multiplexed with the existing Axum REST endpoints on the same `--api-addr` port using `accept_http1(true)`, so HTTP/1.1 REST clients and HTTP/2 gRPC clients share a single listener.

**Prometheus metrics.** Three new counters track OTLP traffic:

| Metric | Labels | Description |
| --- | --- | --- |
| `rsigma_otlp_requests_total` | `transport`, `encoding` | OTLP export requests received |
| `rsigma_otlp_log_records_total` | | Log records ingested via OTLP |
| `rsigma_otlp_errors_total` | `transport`, `reason` | OTLP request errors |

**Feature gating.** OTLP is compile-time gated behind the `daemon-otlp` feature flag (not in default features). Build with `cargo build --features daemon-otlp`. When enabled, OTLP endpoints are always active alongside any `--input` mode.

```
rsigma daemon -r rules/ --input http --api-addr 0.0.0.0:9090
```

Tests: 9 integration tests covering HTTP protobuf, JSON, gzip, error cases (415 unsupported content type, 400 malformed payload), end-to-end detection triggering, and metrics exposure. 7 unit tests for the LogRecord-to-JSON conversion.

### LynxDB backend (PR #62)

A new conversion backend for LynxDB, a Go-based log analytics engine with an SPL2-compatible query language. Translates Sigma detection rules into `FROM <index> | search <predicates>` queries with deferred `| where` clauses for features that require regex or CIDR evaluation.

| Sigma feature | LynxDB syntax |
| --- | --- |
| Field equality | `field=value`, `field="quoted value"` |
| Wildcard (`*`) | `field=prefix*`, `field=*contains*` |
| Wildcard (`?`) | Deferred: `\| where field =~ "regex"` |
| Regex (`\|re`) | Deferred: `\| where field =~ "pattern"` |
| CIDR (`\|cidr`) | Deferred: `\| where cidrmatch("cidr", field)` |
| Case-sensitive (`\|cased`) | `field=CASE(value)` |
| Boolean AND/OR/NOT | Explicit parenthesization for LynxDB's non-standard precedence (NOT > OR > AND) |
| IN-list | `field IN (val1, val2, ...)` |
| Keyword search | Bare value (matches `_raw`) |

Two output formats: `default` (`FROM main | search ...`) and `minimal` (search expression only, for API `q` parameters). Index selection from pipeline state, defaulting to `main`.

```
rsigma convert rules/suspicious_process.yml -t lynxdb
rsigma convert rules/ -t lynxdb -f minimal
```

Tests: 30+ unit tests and 9 golden test cases.

### `rsigma fields` subcommand (PR #65)

A new subcommand that extracts and lists every field name referenced by a set of Sigma rules. Useful for understanding field coverage, validating pipeline mappings, and auditing detection scope.

Field sources: detection item keys, correlation `group_by` and `condition` fields, correlation alias mapping values, filter detections, and rule `fields:` metadata. Each field is annotated with the source categories that reference it (`detection`, `correlation`, `filter`, `metadata`).

| Flag | Description |
| --- | --- |
| `-r` / `--rules` | Path to a rule file or directory (required) |
| `-p` / `--pipeline` | Pipeline YAML file(s) to apply; shows post-mapping field names |
| `--no-filters` | Exclude fields contributed by filter rules |
| `--json` | Output as JSON with summary stats and pipeline mapping details |

```
rsigma fields -r rules/
rsigma fields -r rules/ -p pipelines/ecs.yml --json
```

Table output sends data to stdout and stats to stderr, enabling clean piping. 16 integration tests with insta inline snapshots.

### Structured exit codes (PR #66)

All subcommands now return categorized exit codes instead of a blanket `exit(1)` on any failure, enabling reliable CI/CD scripting with `$?`.

| Exit code | Constant | Meaning |
| --- | --- | --- |
| 0 | `SUCCESS` | Operation completed successfully |
| 1 | `FINDINGS` | Detections fired (`eval`) or lint findings above threshold (`lint`) |
| 2 | `RULE_ERROR` | Rule syntax, parse, or compilation error |
| 3 | `CONFIG_ERROR` | Pipeline, configuration, or invalid argument error |

Two new flags control when a non-zero exit indicates "findings found":

- `eval --fail-on-detection`: exit 1 when any detection or correlation fires.
- `lint --fail-level <error|warning|info>`: configurable severity threshold; default `error` preserves backward compatibility.

```
rsigma eval -r rules/ events.json --fail-on-detection || exit 1
rsigma lint -r rules/ --fail-level warning
```

### Per-rule Prometheus metrics (PR #63)

Two new labeled `IntCounterVec` metrics alongside the existing aggregate counters enable per-rule alerting and dashboarding without parsing log output.

| Metric | Labels |
| --- | --- |
| `rsigma_detection_matches_by_rule_total` | `rule_title`, `level` |
| `rsigma_correlation_matches_by_rule_total` | `rule_title`, `level`, `correlation_type` |

```promql
rate(rsigma_detection_matches_by_rule_total{rule_title="Okta Cross-Tenant Impersonation"}[5m]) > 100
```

### Other changes

* **Daemon hang fix**: when the `daemon-otlp` feature was enabled with stdin or NATS input, the daemon could hang after the source completed because OTLP handler clones kept the event channel open. Fixed by signaling source completion via `tokio::sync::Notify` and draining the channel with `select!`.
* **CI hardening (PR #67 + follow-ups)**: added `cargo-llvm-cov` code coverage with native GitHub job summary report, `zizmor` workflow audit with pedantic persona and SARIF upload, concurrency groups on all workflows, and action pin fixes (`dtolnay/rust-toolchain` pinned to `v1` tag, `Swatinem/rust-cache` pinned to dereferenced commit SHA). Codecov was initially added and then replaced with the native job summary to eliminate the external service dependency.
* **README rewrite**: new Supported Features section, updated architecture diagrams, OTLP log ingestion documentation, and shield badges.
* **Test reliability**: fixed a flaky macOS test where FSEvents file watcher backpressure filled the bounded reload channel, causing a 429 on the reload endpoint. The test now retries with backoff.

[v0.8.1...v0.9.0](https://github.com/timescale/rsigma/compare/v0.8.1...v0.9.0)

## [0.8.1] - 2026-04-29

**TL;DR**
RSigma v0.8.1 is a patch release for the PostgreSQL backend. Dotted Sigma field names (like `securityContext.isProxy`) now generate correct chained JSONB operators when using `-O json_field=...`.

### Nested JSONB field paths ([#45](https://github.com/timescale/rsigma/pull/45))

When `json_field` is set (e.g. `-O json_field=data`), the PostgreSQL backend now generates chained `->` / `->>` operators for dotted Sigma field names instead of treating the entire dotted string as a single flat key.

**Before (v0.8.0):**

```sql
SELECT * FROM okta_events WHERE data->>'securityContext.isProxy' = 'true'
```

**After (v0.8.1):**

```sql
SELECT * FROM okta_events WHERE data->'securityContext'->>'isProxy' = 'true'
```

Deeply nested paths work as expected:

| Sigma field | Generated SQL |
|-------------|---------------|
| `eventType` | `data->>'eventType'` (unchanged) |
| `securityContext.isProxy` | `data->'securityContext'->>'isProxy'` |
| `actor.detail.sub.field` | `data->'actor'->'detail'->'sub'->>'field'` |

All intermediate segments use `->` (returns `jsonb`), and the final segment uses `->>` (returns `text`). Flat field names without dots are unaffected. NULL propagation works correctly for existence checks: `data->'nonexistent'->>'child'` returns NULL, so `IS NOT NULL` behaves as expected on nested paths.

This is particularly important for Okta System Log rules from SigmaHQ, where fields like `securityContext.isProxy` and `client.ipAddress` reference nested JSON objects.

[v0.8.0...v0.8.1](https://github.com/timescale/rsigma/compare/v0.8.0...v0.8.1)

## [0.8.0] - 2026-04-28

**TL;DR**
RSigma v0.8.0 is the "rule conversion" release. A new `rsigma-convert` crate transforms Sigma rules into backend-native query strings through a pluggable `Backend` trait. The first production backend targets PostgreSQL/TimescaleDB, a backend unique to RSigma and inspired by [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite) and [pySigma-backend-athena](https://github.com/SigmaHQ/pySigma-backend-athena). The CLI gains `convert`, `list-targets`, and `list-formats` commands. Multi-arch Docker images are now published to GHCR on every release. Processing pipelines support one-to-many field name mapping, and filter rules reach full behavioral parity with pySigma.

Please test this (and RSigma in general) and provide feedback. Contributions are also very welcome.

### `rsigma-convert` crate ([#36](https://github.com/timescale/rsigma/pull/36))

A new library crate for converting parsed Sigma rules into backend-native queries (SQL, SPL, KQL, Lucene, etc.):

- **`Backend` trait** with ~30 methods covering condition dispatch, detection item conversion, field/value escaping, regex, CIDR, comparison operators, field existence, field references, keywords, IN-list optimization, deferred expressions, and query finalization.
- **`TextQueryConfig`** with ~90 configuration fields mirroring pySigma's `TextQueryBackend` class variables: precedence, boolean operators, wildcards, string/field quoting, match expressions (startswith/endswith/contains + case-sensitive variants), regex/CIDR templates, compare ops, IN-list optimization, unbound values, deferred parts, and query envelope.
- **Condition tree walker** that recursively converts `ConditionExpr` nodes into query strings with selector/quantifier support.
- **Orchestrator** via `convert_collection()`, which applies pipelines, converts each rule, and collects results and errors.
- **Deferred expressions** through the `DeferredExpression` trait and `DeferredTextExpression` for backends that need post-query appendages (e.g. Splunk `| regex`, `| where`).
- **Test backend** (`TextQueryTestBackend` and `MandatoryPipelineTestBackend`) for backend-neutral foundation testing.

### PostgreSQL/TimescaleDB backend ([#37](https://github.com/timescale/rsigma/pull/37), [#38](https://github.com/timescale/rsigma/pull/38), [#43](https://github.com/timescale/rsigma/pull/43), [#44](https://github.com/timescale/rsigma/pull/44))

The first production backend, and one that has no equivalent in the pySigma ecosystem. It is inspired by [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite) and [pySigma-backend-athena](https://github.com/SigmaHQ/pySigma-backend-athena), targeting PostgreSQL natively and leveraging features that map cleanly to Sigma modifiers:

| Sigma Modifier | PostgreSQL SQL |
|----------------|---------------|
| `contains` | `ILIKE` (case-insensitive) |
| `startswith` / `endswith` | `ILIKE` |
| `cased` | `LIKE` (case-sensitive) |
| `re` | `~*` (case-insensitive regex) or `~` (with `cased`) |
| `cidr` | `field::inet <<= 'value'::cidr` |
| `exists` | `IS NOT NULL` / `IS NULL` |
| keywords | `to_tsvector() @@ plainto_tsquery()` |

Five output formats:

| Format | Description |
|--------|-------------|
| `default` | Plain `SELECT * FROM {table} WHERE ...` queries |
| `view` | `CREATE OR REPLACE VIEW sigma_{id} AS SELECT ...` |
| `timescaledb` | Queries with `time_bucket()` for TimescaleDB optimization |
| `continuous_aggregate` | `CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous)` |
| `sliding_window` | Correlation queries using window functions for per-row sliding detection |

Additional capabilities:

- **SELECT column selection** (inspired by pySigma-backend-athena): when a Sigma rule specifies `fields:`, the backend emits `SELECT field1, field2, ...` instead of `SELECT *`. Supports `field as alias` syntax and passthrough of function calls.
- **CLI backend options**: `-O key=value` flags are now wired through to the PostgreSQL backend. Recognized keys: `table`, `schema`, `database`, `timestamp_field`, `json_field`, `case_sensitive_re`.
- **Custom table/schema/database resolution** at three levels: rule-level `custom_attributes`, pipeline `set_state`, and backend defaults.
- **Multi-table temporal correlations**: when referenced detection rules target different tables (via per-logsource pipeline routing or custom attributes), the backend automatically generates a `UNION ALL` CTE. Single-table correlations use the simpler direct approach.
- **CTE-based correlation pre-filtering** (inspired by pySigma-backend-athena): non-temporal correlations wrap referenced rules' queries in a `WITH combined_events AS (q1 UNION ALL q2 ...)` CTE, so aggregations only count events matching the detection logic rather than scanning the entire table.
- **Sliding window correlations** (inspired by pySigma-backend-athena): the `sliding_window` output format uses SQL window functions (`COUNT(*) OVER (PARTITION BY ... ORDER BY ... RANGE BETWEEN INTERVAL ... PRECEDING AND CURRENT ROW)`) for `event_count` correlations. This produces a per-row sliding window that identifies every event crossing the threshold, complementing the default `GROUP BY` + `HAVING` approach for periodic polling.
- **OCSF processing pipelines**: two included pipelines for single-table (`ocsf_postgres.yml`) and per-logsource multi-table routing (`ocsf_postgres_multi_table.yml`).
- **Reference TimescaleDB schema** with hypertable setup, indexes (B-tree, GIN for full-text and JSONB), compression, retention policies, and an example continuous aggregate.
- **Correlation SQL generation** using `GROUP BY` / `HAVING` for aggregation types (`event_count`, `value_count`, `value_sum`, `value_avg`, `value_percentile`, `value_median`) and CTEs with window functions for temporal correlation.

### CLI: `convert`, `list-targets`, `list-formats`

```bash
rsigma convert -r rules/ -t postgres
rsigma convert -r rules/ -t postgres -p pipelines/ocsf_postgres.yml -f view
rsigma convert -r rules/ -t postgres -p pipelines/ocsf_postgres_multi_table.yml
rsigma convert -r rules/ -t postgres -p pipelines/ocsf_postgres.yml -f continuous_aggregate
rsigma convert -r rules/ -t postgres -O table=security_logs -O schema=public -O timestamp_field=created_at
rsigma convert -r rules/ -t postgres -f sliding_window
rsigma list-targets
rsigma list-formats postgres
```

Options include `-p` / `--pipeline` (repeatable), `-f` / `--format`, `-o` / `--output`, `--skip-unsupported`, `--without-pipeline`, and `-O` / `--option` for backend-specific key=value pairs.

### Multi-arch Docker image ([#39](https://github.com/timescale/rsigma/pull/39))

Multi-arch images (linux/amd64, linux/arm64) are published to GHCR on every release:

```bash
docker pull ghcr.io/timescale/rsigma:latest
docker run --rm ghcr.io/timescale/rsigma:latest --help
```

### One-to-many field name mapping ([#40](https://github.com/timescale/rsigma/pull/40), [#41](https://github.com/timescale/rsigma/pull/41))

Thanks to @fwosar, `FieldNameMapping` now supports mapping a single source field to multiple alternative field names. When more than one alternative is present, the matched detection item is replaced with an OR-conjunction (`AnyOf`) of items, one per alternative, preserving the rule's original AND structure across the rest of the items in the same selection via Cartesian expansion.

```yaml
transformations:
  - id: multi_field_mapping
    type: field_name_mapping
    mapping:
      CommandLine:
        - process.command_line
        - process.args
```

The expansion is capped at 4,096 combinations per detection to prevent runaway Cartesian products in rules with many multi-mapped fields. For correlation rules, `group_by` fields are expanded to include all alternatives, while `aliases` mapping values and threshold `field` reject one-to-many mappings with an error since those positions are inherently scalar.

### pySigma filter parity ([#42](https://github.com/timescale/rsigma/pull/42))

Filter rules now match pySigma semantics across parsing, application, and linting:

- `filter.rules` accepts `"any"` (string) and omission, both meaning "apply to all rules". The new `FilterRuleTarget` enum (`Any` | `Specific(Vec<String>)`) replaces the old `Vec<String>`.
- Filter condition expressions are rewritten with namespaced identifiers (`__filter_0_selection`) and applied as written, instead of hardcoding AND-NOT. Filters that exclude events must use `not selection` explicitly in their condition.
- Logsource matching changed from symmetric compatibility to asymmetric containment: every field the filter specifies must be present and equal in the rule, but fields the filter omits are treated as wildcards.
- `FilterRule` and `CorrelationRule` AST types now carry the full set of standard Sigma fields.

### Pipeline and eval changes

- **Pipeline finalizers**: new `pipeline/finalizers.rs` module for post-pipeline processing hooks used by the conversion path.
- **`QueryExpressionPlaceholders`**: this transformation now stores the expression template in pipeline state, enabling the conversion engine to apply query envelope templates.
- **`apply_field_name_transform`** now returns `Result<()>`, propagating errors from one-to-many expansion overflow.

### Breaking Changes

| Before (0.7.0) | After (0.8.0) |
|----------------|---------------|
| `FieldNameMapping { mapping: HashMap<String, String> }` | `FieldNameMapping { mapping: HashMap<String, Vec<String>> }` |
| `CorrelationCondition::Threshold { predicates, field: Option<String> }` | `CorrelationCondition::Threshold { predicates, field: Option<Vec<String>>, percentile: Option<u64> }` |
| `FilterRule { rules: Vec<String>, .. }` | `FilterRule { rules: FilterRuleTarget, .. }` |
| Filter conditions auto-negated (`AND NOT filter_cond`) | Filter conditions applied as written (use `not selection` explicitly) |

### Contributors

Thanks to @fwosar for the one-to-many field name mapping feature (#40).

[v0.7.0...v0.8.0](https://github.com/timescale/rsigma/compare/v0.7.0...v0.8.0)

## [0.7.0] - 2026-04-23

**TL;DR**
RSigma v0.7.0 is the "any log format" release. The evaluation engine now operates on a generic `Event` trait instead of raw JSON, a new `rsigma-runtime` library crate decouples the streaming pipeline from the CLI, and the daemon can ingest JSON, syslog (RFC 3164/5424), logfmt, CEF, and plain text, with auto-detection by default. Hand-rolled zero-dependency parsers for logfmt and CEF keep the dependency tree lean.

This release is inspired by [sigma_engine](https://github.com/SigmaHQ/sigma_engine), thanks to @thomaspatzke and [Sigma HQ](https://sigmahq.io/) folks.

### Generic Event trait (breaking)

The `rsigma-eval::Event` struct has been replaced by an `Event` trait with three concrete implementations:

- **`JsonEvent`**: wraps `serde_json::Value` (the previous behavior)
- **`KvEvent`**: key-value map for structured formats (syslog, logfmt, CEF)
- **`PlainEvent`**: raw text for keyword-only matching

An `EventValue` enum provides typed access to field values across all implementations. This is a breaking change: callers using `Event::new(value)` should switch to `JsonEvent::borrow(&value)` or `JsonEvent::owned(value)`.

### `rsigma-runtime` crate

The streaming pipeline has been extracted from the CLI daemon into a reusable library crate:

- **`RuntimeEngine`**: wraps `Engine` + `CorrelationEngine` with rule loading, hot-reload, and state management.
- **`LogProcessor`**: batch processing pipeline with `ArcSwap` for atomic engine swap, pluggable `MetricsHook`, and `EventFilter` for JSON payload extraction (e.g. `.records[]`).
- **Input format adapters** (`input/` module): JSON, syslog, logfmt, CEF, plain text, and auto-detect.
- **I/O primitives**: `EventSource` trait and `Sink` enum moved from the CLI.

### Multi-format input (`--input-format`)

The `daemon` and `eval` commands now accept `--input-format` and `--syslog-tz`:

```bash
rsigma daemon -r rules/
rsigma daemon -r rules/ --input-format syslog --syslog-tz +0530
rsigma eval -r rules/ --input-format logfmt < app.log
rsigma eval -r rules/ --input-format cef < arcsight.log
```

Auto-detect validates syslog parsing results (checks for facility/severity/hostname) before accepting and it won't misparse random text as syslog.

### Zero-dependency parsers

- **logfmt**: hand-rolled parser supporting quoted values with escape sequences, bare keys, and mixed whitespace. No external dependencies.
- **CEF (Common Event Format)**: hand-rolled parser for the full ArcSight CEF spec including 7-field pipe-delimited header + key=value extensions with `\=`, `\n`, `\\` escapes. Handles syslog-wrapped CEF via `find_cef_start()`.

Both are feature-gated (`logfmt`, `cef`) and thoroughly tested with real-world log samples.

### Examples and benchmarks

Baseline results (Apple M4 Pro, 100 rules):

| Format | Throughput |
|--------|-----------|
| Plain text | 5.5-10.9 Melem/s |
| Syslog | 1.26-1.40 Melem/s |
| JSON | 955 Kelem/s-1.15 Melem/s |
| Auto-detect | ~966 Kelem/s-1.09 Melem/s |

Rule-count scaling is near-flat from 100 to 1,000 rules thanks to logsource index pruning.

### Other changes

- **Custom attributes** (`custom_attributes`): propagate custom rule attributes through results, then unified across detection and correlation rules into a single `custom_attributes` field (breaking: `custom_rule_attributes` removed). Thanks to @fwosar (#26).
- **Lint `--exclude`**: glob patterns to skip files during linting, plus detection of deprecated aggregation syntax.
- **Line feeds in conditions**: fixed parsing of condition expressions containing line breaks. Thanks to @fwosar (#24).
- **Dependencies**: `notify` 7 -> 8.2, `rustls-webpki` -> 0.103.13.
- **`BENCHMARKS.md`**: documents all benchmark groups, baseline results, and the 5% regression threshold.

### Breaking Changes

| Before (0.6.0) | After (0.7.0) |
|----------------|---------------|
| `use rsigma_eval::Event;` (struct) | `use rsigma_eval::event::Event;` (trait) |
| `Event::new(value)` | `JsonEvent::borrow(&value)` or `JsonEvent::owned(value)` |
| `Event::from_value(v)` | `JsonEvent::borrow(&v)` |
| `result.custom_rule_attributes` | `result.custom_attributes` |

### Contributors

Thanks to @fwosar for their contributions to this release (#24, #26).

[v0.6.0...v0.7.0](https://github.com/timescale/rsigma/compare/v0.6.0...v0.7.0)

## [0.6.0] - 2026-04-17

**TL;DR**
RSigma grew up. v0.6.0 makes the daemon production-ready for streaming detection: plug it into NATS JetStream or HTTP, fan out to multiple sinks, and let rayon + an inverted index chew through rules **2-3x faster**. Stateful correlation still survives restarts via SQLite, stdin/stdout still works by default, and `cargo audit` is back to **zero vulnerabilities**.

This release resolves the "not meant for streaming logs" gap correctly identified in [Detection Engineering Weekly #149](https://www.detectionengineering.net/p/dew-149-roll-your-own-sigma-siem) by [Zack Allen](https://www.linkedin.com/in/zack-allen-12749a76/) and positions RSigma as a single-node streaming detection engine -- not just a CLI forensics tool. Three levels of work landed:

1. **Level 1**: pluggable I/O adapters (NATS, HTTP, file, fan-out)
2. **Level 2**: async pipeline hardening (backpressure, micro-batching, drain)
3. **Level 3**: inverted index + feature-gated rayon parallel batch evaluation

### Streaming I/O adapters (Level 1)

The daemon now speaks NATS JetStream, HTTP, and files and not just stdin/stdout.

```bash
rsigma daemon -r rules/ --input http
rsigma daemon -r rules/ --input nats://localhost:4222/events.> --output nats://localhost:4222/detections
rsigma daemon -r rules/ --output file:///var/log/detections.ndjson
rsigma daemon -r rules/ --output stdout --output file:///tmp/detections.ndjson
```

- **`EventSource` trait + `Sink` enum**: pluggable adapters with enum dispatch; async-friendly `Sink::FanOut(Vec<Sink>)` for multi-sink output.
- **`--input`/`--output` URL schemes**: `stdin://`, `http://`, `nats://`, `file://`, `stdout://`; multiple `--output` flags clone `ProcessResult` per sink via bounded mpsc channels.
- **`daemon-nats` feature flag**: gates `async-nats`; durable JetStream consumer with ACK, publisher sink.

### Async pipeline hardening (Level 2)

- **Fully async stdin** via `tokio::io::AsyncBufReadExt` (no more `spawn_blocking`).
- **Configurable back-pressure**: `--buffer-size` (default 10,000) sets bounded mpsc capacity for both source-to-engine and engine-to-sink queues.
- **Micro-batched evaluation**: `--batch-size` (default 1); engine collects up to N events per mutex acquisition via `try_recv()`.
- **Graceful drain on shutdown**: `--drain-timeout` (default 5s) lets in-flight events finish before state save; natural EOF drains without timeout.
- **5 new Prometheus metrics**: `rsigma_input_queue_depth`, `rsigma_output_queue_depth`, `rsigma_back_pressure_events_total`, `rsigma_pipeline_latency_seconds`, `rsigma_batch_size`.

### Performance: inverted index + parallel batch evaluation (Level 3)

- **Inverted index**: `RuleIndex` maps `(field, exact_value)` to rule indices at load time. `Engine::evaluate()` queries candidates instead of scanning all rules. Rules without exact-match items are marked unindexable and always evaluated (no false negatives).
- **Feature-gated rayon**: new `parallel` feature on `rsigma-eval` enables `Engine::evaluate_batch()` and `CorrelationEngine::process_batch()`. Parallel detection + sequential correlation via a borrow split.
- **Benchmark results** (5,000 rules, synthetic events):
  - Detection evaluation: **2.4-2.7x speedup** from indexing alone.
  - Correlation throughput: **~1.7x improvement** (indexed + sequential).
  - Batch evaluation scales with core count.

### New public APIs (`rsigma-eval`)

- `Engine::evaluate_batch(&self, events: &[&Event]) -> Vec<Vec<MatchResult>>`
- `CorrelationEngine::evaluate(&self, event: &Event) -> Vec<MatchResult>`
- `CorrelationEngine::process_with_detections(&mut self, event, detections, timestamp_secs) -> ProcessResult`
- `CorrelationEngine::process_batch(&mut self, events: &[&Event]) -> Vec<ProcessResult>`

### Pipeline parity

- **Named condition IDs** supported in `rule_cond_expression` (not just numeric indices).
- **Correlation rules** now apply processing pipelines consistently with detection rules.

### Dependencies and security

- `async-nats` 0.46 to 0.47 (drops pinned vulnerable `rustls-webpki 0.102.8`, `rustls-pemfile 2.2.0`, `rand 0.8.5`)
- `rustls-webpki` to 0.103.12 (RUSTSEC-2026-0049/-0098/-0099)
- `rand` to 0.9.4 (RUSTSEC-2026-0097)
- `lodash` override to 4.18.x in VS Code extension (devDependency-only)
- `cargo audit`: 0 vulnerabilities

[v0.5.0...v0.6.0](https://github.com/timescale/rsigma/compare/v0.5.0...v0.6.0)

## [0.5.0] - 2026-02-26

### Daemon mode (`rsigma daemon`)

rsigma can now run as a long-running service for real-time event processing, with hot-reload, health checks, metrics, and a REST API.

```bash
rsigma daemon -r rules/ -p ecs.yml --api-addr 127.0.0.1:8080
```

- **Hot-reload**: file watcher, SIGHUP, and `/api/v1/reload` endpoint. Correlation state is preserved across reloads.
- **Health endpoints**: `/healthz`, `/readyz`
- **Prometheus metrics**: events processed, detection/correlation matches, rules loaded, uptime, state entries
- **REST API**: `/api/v1/status`, `/api/v1/rules`, `/api/v1/reload`
- **Structured logging**: JSON via `tracing` with `RUST_LOG` control

### SQLite state persistence (`--state-db`)

Correlation state (windows, suppression timers, event buffers) now survives daemon restarts.

```bash
rsigma daemon -r rules/ -p ecs.yml --state-db ./rsigma-state.db --state-save-interval 10
```

- Periodic snapshots (configurable via `--state-save-interval`, default 30s)
- Graceful shutdown save
- Schema-versioned snapshots for forward compatibility
- Base64-encoded compressed event buffers for efficient storage
- State preserved across hot-reloads (export before engine swap, re-import after)

### CI

- All workflows now use `--all-features` to cover daemon-gated code

### Dependencies

- Removed `protobuf` transitive dependency (disabled `prometheus` default features) -- resolves RUSTSEC-2024-0437

[v0.4.0...v0.5.0](https://github.com/timescale/rsigma/compare/v0.4.0...v0.5.0)

## [0.4.0] - 2026-02-23

### Bug fixes

* **Filter name collision** -- Multiple filters sharing detection names (e.g. both using `selection`) no longer overwrite each other. Filter detections are now namespaced with a counter to prevent key collisions.
* **CVE-2026-26996** -- Upgraded `minimatch` to 10.2.1 in the VS Code extension.

### Validation improvements

* **`UnknownDetection` at compile time** -- Condition expressions referencing non-existent detections now fail eagerly during `compile_rule()` instead of silently at eval time.
* **`UnknownRuleRef` at load time** -- Correlation `rule_refs` are validated to resolve to known rules or correlations when calling `add_collection()`.

### Dependency upgrades

* `yamlpatch` 0.11 to 0.12, `yamlpath` 0.33 to 0.34 (Unicode-aware patching, empty-route `RewriteFragment` fix).
* `jsonschema` 0.29 to 0.42 (13 minor versions of improvements).
* `tower-lsp` 0.20 to `tower-lsp-server` 0.23 (actively maintained community fork; native async traits).
* 49 transitive crate updates via `cargo update`.

### Test coverage

* ~1,300 lines of new tests: end-to-end integration, correlation edge cases, parser/eval error paths, and pipeline error handling.

### Breaking changes

* Removed `EvalError::TimestampParse` variant (unused).

[v0.3.0...v0.4.0](https://github.com/timescale/rsigma/compare/v0.3.0...v0.4.0)

## [0.3.0] - 2026-02-19

### Auto-fix for Sigma lint rules

This release adds machine-applicable fix suggestions to the linter, exposed through both the CLI and the LSP server.

- **`rsigma lint --fix`** -- Apply safe fixes in-place. Uses format-preserving YAML editing (`yamlpath`/`yamlpatch`) so comments and formatting are retained.
- **LSP code actions** -- Quick-fix lightbulb in editors for all fixable lint warnings. Fixes are converted to `TextEdit`s and offered when the cursor overlaps the warning range.
- **Fix infrastructure** -- `Fix`, `FixDisposition` (Safe/Unsafe), and `FixPatch` (`ReplaceValue`, `ReplaceKey`, `Remove`) types in `rsigma-parser`. 13 lint rules carry safe fix suggestions.

### Improvements

- Improved parser error reporting with better span information.
- Expanded modifier validation and test coverage.

### Fixable lint rules

`invalid_status`, `invalid_level`, `non_lowercase_key`, `logsource_value_not_lowercase`, `unknown_key`, `duplicate_tags`, `duplicate_references`, `duplicate_fields`, `single_value_all_modifier`, `all_with_re`, `wildcard_only_value`, `filter_has_level`, `filter_has_status`

[v0.2.0...v0.3.0](https://github.com/timescale/rsigma/compare/v0.2.0...v0.3.0)

## [0.2.0] - 2026-02-17

### Linter, LSP, Processing Pipelines, and Correlation Engine

First release of rsigma -- a Sigma detection toolkit in Rust. Ships a parser, evaluation engine, 65-rule linter, LSP server, processing pipelines, correlation engine, and cross-platform CLI.

### New features

- **Parser** (`rsigma-parser`) -- Sigma YAML to strongly-typed AST via PEG grammar; 30 modifiers; multi-document YAML support.
- **Evaluation engine** (`rsigma-eval`) -- Compile-then-evaluate architecture for Sigma rules against JSON log events.
- **Linter** -- 65 built-in lint rules from the Sigma spec v2.1.0 with Error/Warning/Info/Hint severity, per-rule suppression (`rsigma-suppress`), and colored terminal output.
- **LSP server** (`rsigma-lsp`) -- Diagnostics, completions, hover, and document symbols; packaged as a VS Code extension with esbuild bundling.
- **Processing pipelines** -- All 26 pySigma transformation types for full pipeline parity (field mapping, value transforms, logsource rewriting, drop rules).
- **Correlation engine** -- All 7 Sigma correlation types plus `repeat`, `percentile`, and `range` conditions; configurable timestamp fallback; cycle detection; chain depth warnings; compressed event storage for `include_event` mode.
- **CLI** -- `parse`, `validate`, `eval`, `lint` subcommands; `@file` syntax for `--event`; `--jq`/`--jsonpath` event filters; alert suppression; `action-on-fire`; `generate` flag; NDJSON streaming.
- Binary release workflow for cross-platform builds (Linux, macOS, Windows).
- Trusted publishing workflow for crates.io.
- CI: tests on Linux/macOS/Windows, Sigma corpus regression job, `cargo-audit` security scanning.

### Fixes

- Hard cap on correlation state when time-based eviction is insufficient.
- Empty `AllOf`/`AnyOf` detections rejected at compile time.
- `|re` modifier is case-sensitive by default per Sigma spec.
- `windash` modifier includes all five Sigma spec characters.
- `Event::get_field` traverses arrays in dot-notation paths.
- Unicode-aware case folding for case-insensitive matching.
- Timestamp clamping in `process_event_at` to prevent overflow.
- Memory leak in linter.

### Performance

- Pre-compiled regex patterns in pipeline conditions.
- Eliminated hot-path cloning in correlation engine.
- Eliminated `Vec` and `String` allocations in keyword matching.

[v0.2.0](https://github.com/timescale/rsigma/commits/v0.2.0)

## [0.1.0] - 2026-02-17

Initial crates.io publish. Reserved the `rsigma` crate name with a minimal CLI binary (parser + evaluator only, no linter/LSP/pipelines/correlation). Superseded the same day by v0.2.0, which is the first feature-complete release.

[0.31.0]: https://github.com/timescale/rsigma/releases/tag/v0.31.0
[0.30.0]: https://github.com/timescale/rsigma/releases/tag/v0.30.0
[0.29.0]: https://github.com/timescale/rsigma/releases/tag/v0.29.0
[0.28.0]: https://github.com/timescale/rsigma/releases/tag/v0.28.0
[0.27.0]: https://github.com/timescale/rsigma/releases/tag/v0.27.0
[0.26.0]: https://github.com/timescale/rsigma/releases/tag/v0.26.0
[0.25.0]: https://github.com/timescale/rsigma/releases/tag/v0.25.0
[0.24.0]: https://github.com/timescale/rsigma/releases/tag/v0.24.0
[0.23.0]: https://github.com/timescale/rsigma/releases/tag/v0.23.0
[0.22.0]: https://github.com/timescale/rsigma/releases/tag/v0.22.0
[0.21.0]: https://github.com/timescale/rsigma/releases/tag/v0.21.0
[0.20.0]: https://github.com/timescale/rsigma/releases/tag/v0.20.0
[0.19.0]: https://github.com/timescale/rsigma/releases/tag/v0.19.0
[0.18.0]: https://github.com/timescale/rsigma/releases/tag/v0.18.0
[0.17.0]: https://github.com/timescale/rsigma/releases/tag/v0.17.0
[0.16.0]: https://github.com/timescale/rsigma/releases/tag/v0.16.0
[0.15.0]: https://github.com/timescale/rsigma/releases/tag/v0.15.0
[0.14.0]: https://github.com/timescale/rsigma/releases/tag/v0.14.0
[0.13.0]: https://github.com/timescale/rsigma/releases/tag/v0.13.0
[0.12.0]: https://github.com/timescale/rsigma/releases/tag/v0.12.0
[0.11.0]: https://github.com/timescale/rsigma/releases/tag/v0.11.0
[0.10.0]: https://github.com/timescale/rsigma/releases/tag/v0.10.0
[0.9.0]: https://github.com/timescale/rsigma/releases/tag/v0.9.0
[0.8.1]: https://github.com/timescale/rsigma/releases/tag/v0.8.1
[0.8.0]: https://github.com/timescale/rsigma/releases/tag/v0.8.0
[0.7.0]: https://github.com/timescale/rsigma/releases/tag/v0.7.0
[0.6.0]: https://github.com/timescale/rsigma/releases/tag/v0.6.0
[0.5.0]: https://github.com/timescale/rsigma/releases/tag/v0.5.0
[0.4.0]: https://github.com/timescale/rsigma/releases/tag/v0.4.0
[0.3.0]: https://github.com/timescale/rsigma/releases/tag/v0.3.0
[0.2.0]: https://github.com/timescale/rsigma/releases/tag/v0.2.0
[0.1.0]: https://crates.io/crates/rsigma/0.1.0
