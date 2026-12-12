---
description: "RSigma configuration file reference: the YAML schema, the config discovery chain, and how flag, environment, file, and default precedence resolves."
---

# Configuration

`rsigma engine daemon`, `rsigma engine eval`, `rsigma rule backtest`, `rsigma rule coverage`, `rsigma rule scorecard`, `rsigma rule visibility`, `rsigma rule hygiene`, and `rsigma mcp serve` can be driven by a YAML config file in addition to CLI flags and environment variables. This page describes the schema, the discovery chain, and the precedence model that decides which value wins when more than one layer sets the same key.

The same machinery is exposed through the [`rsigma config` group](../cli/config/init.md) for scaffolding, validation, introspection, and reload.

## Precedence

From highest to lowest:

1. **CLI flags** on the command line (e.g. `--rules /tmp/r`).
2. **Environment variables**: uniform `RSIGMA_<SECTION>__<KEY>` (see [Environment layer](#environment-layer)) plus the legacy clap-bound names listed in [Environment Variables](environment-variables.md).
3. **Project config**: `./rsigma.yaml` (or `./rsigma.yml`) in the current directory, then the nearest `.rsigmarc` found by walking up from the current directory. The walk stops after `$HOME` and does not leave the filesystem the current directory is on. {{ added "0.29.0" }} It also stops after the root of the checkout, a directory holding version-control metadata (see [Version-control metadata](#version-control-metadata)), so a `.rsigmarc` above the repository is never read. {{ added "0.29.0" }} Project files cannot set the security-sensitive keys listed in [Project config trust](#project-config-trust); those are ignored with a warning and resolve from the other layers. {{ added "0.27.0" }}
4. **User config**: `$XDG_CONFIG_HOME/rsigma/config.yaml` (defaulting to `~/.config/rsigma/config.yaml`).
5. **System config**: `/etc/rsigma/config.yaml` on Linux and macOS, `%ProgramData%\rsigma\config.yaml` (usually `C:\ProgramData\rsigma\config.yaml`) on Windows. {{ added "0.29.0" }}
6. **Compiled defaults** baked into the binary.

The system, user, and `./rsigma.yaml` layers also accept the `.yml` extension (`config.yml`, `rsigma.yml`); `.yaml` wins when both exist and both pass the [ownership check](#file-ownership). When both exist and either one fails it, the command stops with exit 3 and `error: both <path>.yaml and <path>.yml exist and <path> is not trusted; remove one`, because which file applied would otherwise be up to whoever could write the untrusted one. {{ added "0.29.0" }} A discovered file is read only when it passes the ownership check.

Higher layers override lower ones **per leaf**, not whole sections; a project `.rsigmarc` that only sets `eval.rules` does not erase the rest of the user config. This matches the [clig.dev guidance](https://clig.dev/#configuration) and is what most modern CLIs implement.

Use [`rsigma config show`](../cli/config/show.md) to see the resolved value for every key with the layer that supplied it.

## Discovery

All layers that exist are loaded and merged. There is no first-match-wins fallback: a system config file is always loaded if it exists and passes the ownership check, even when a project `rsigma.yaml` is also present.

The Windows system directory comes from the `ProgramData` known folder, not from the environment, and is always an absolute path on the system drive. {{ added "0.29.0" }} [`rsigma config path`](../cli/config/path.md) prints every location discovery searched, with whether each file was loaded, missing, or skipped.

Passing `--config <PATH>` replaces the discovery chain entirely: only that file is loaded (and a bad path is a hard error, so misspellings surface immediately). It is read without the ownership check.

An unknown key in any loaded file stops the command with exit 3 and prints `error: unknown config key '<key>' in <path>` for each one. [`rsigma config validate`](../cli/config/validate.md) lists them without running anything, and [`rsigma config show`](../cli/config/show.md) still prints the effective config. {{ added "0.28.0" }}

The `~/.config/rsigma` location is computed by honoring `XDG_CONFIG_HOME` explicitly rather than `dirs::config_dir()`, so on macOS the path stays under `~/.config/rsigma` instead of `~/Library/Application Support/`. The `rsigma install` workflow uses the same layout.

## File ownership

{{ added "0.29.0" }}

Discovery reads a system, user, or project file only when no other account could have written it. Otherwise it skips the file, prints a warning, and resolves the keys from the other layers:

```text
warning: skipping config ./rsigma.yaml: the file is owned by uid 1001, not by you or root; pass it with --config to read it anyway
```

| Platform | The file must | Its directory must |
|----------|---------------|--------------------|
| Linux, macOS | Belong to you or root, and not be writable by its group or other users. A group-writable file is accepted when the group is your private group: your primary group, named after you, with no other members. | Meet the same rules. When the file is a symlink, the directory holding its target must meet them too. |
| Windows | Belong to you, Administrators, SYSTEM, or TrustedInstaller. A system or user config file must also not grant write, delete, or permission-change access to any other account. | Belong to you, Administrators, SYSTEM, or TrustedInstaller. |

The Windows rules leave out two write checks on purpose. Every user may create files in a folder under `%ProgramData%` by default; such a file belongs to the account that created it, so the owner check refuses it. Folders on secondary drives grant every authenticated user modify access by default, so a project file there is checked by its owner alone.

Running `rsigma` as root (or from a container as root) in a checkout owned by another user skips that checkout's project files. Pass the file with `--config`, which is read as given, or fix the ownership (`chown`) or mode (`chmod go-w`). [`rsigma config validate`](../cli/config/validate.md) and [`rsigma config show`](../cli/config/show.md) list skipped files under `skipped_files`.

The long-running servers, [`engine daemon`](../cli/engine/daemon.md) and [`mcp serve`](../cli/mcp/serve.md), do not start without the operator's own settings: when discovery skips the system or user config file, they exit with code 3 and `error: refusing to start <command>: the <layer> config <path> was skipped: <reason>`, instead of running on defaults with only a warning. Fix the file's ownership or mode, pass it with `--config`, or pass `--allow-skipped-config` to start without it. {{ added "0.29.0" }}

## Project config trust

{{ added "0.27.0" }}

A project file (`./rsigma.yaml`, `./rsigma.yml`, or the nearest `.rsigmarc` above the current directory) ships with whatever repository is checked out, so running `rsigma` inside a cloned repository would otherwise let that repository configure the process. Project files can still set ordinary keys such as rule paths, pipelines, and output formats, but the keys below open a listener, a write path, a subprocess, or a network client, or weaken a guard, so rsigma ignores them when they come from a project file:

| Key | Why it is protected |
|-----|---------------------|
| `mcp.http_addr` | Starts a network listener instead of stdio. |
| `mcp.allow_unconfined_paths` | Lets tool calls read any file the server user can read. |
| `mcp.allow_sigma_cli` | Lets `convert_rules` spawn sigma-cli. |
| `mcp.daemon_url` | Points the operate tools, and the daemon token, at another server. |
| `mcp.daemon_ca` | Adds a trusted root CA for the daemon connection. |
| `mcp.allow_operate_writes` | Registers the mutating operate tools. |
| `mcp.rules_dir` | Only when it resolves outside the directory holding the project file, following symlinks. A rules directory inside the project is kept. |
| `mcp.lint_config` | Only when it resolves outside the directory holding the project file, following symlinks, because the server reads it at startup and prints parse errors. A lint config inside the project is kept, and without `--rules-dir` the pipeline files it lists must lie inside the project too. {{ added "0.29.0" }} |
| `daemon.sources` | Dynamic sources can run `command` sources and make HTTP requests. |
| `daemon.enrichers` | Enrichers can run `command` enrichers and make HTTP requests. |
| `daemon.dispositions.source` | A disposition pull source is a dynamic source. |
| `daemon.output.sinks` | Sends detections to files, NATS, OTLP collectors, or sockets. |
| `daemon.output.dlq` | Sends failed events to a sink. |
| `daemon.output.webhooks` | Sends detections to HTTP endpoints. |
| `daemon.input.source` | Only when it names a NATS server, which the daemon would connect to with the operator's NATS credentials, or a `unix://` path outside the project. `stdin`, `http`, and `unix://` inputs inside the project are kept. |
| `daemon.tenancy` | Turning tenancy off is the dangerous direction, so a project file may not set it at all. {{ added "0.28.0" }} |
| `daemon.input.tenant` | Binds the single pull source to a tenant. {{ added "0.28.0" }} |
| `daemon.input.nats_tenants` | Declares the tenant of each NATS subscription. {{ added "0.28.0" }} |
| `daemon.nats.consumer_group` | Joins another deployment's durable consumer and pulls its messages. |
| `daemon.api.addr` | Unless it is a loopback `host:port` (`127.0.0.1`, `::1`, `localhost`) or a `unix://` path inside the project. Client commands such as `engine incidents export` send the API token to this address, and the daemon binds it. |
| `daemon.state.db` | Always, even inside the project. The daemon restores correlation, alert, and risk state from the database and keeps the audit trail in it, and a database a checkout ships could carry triggers or altered tables. {{ added "0.29.0" }} |
| `daemon.alert_pipeline` | The alert-pipeline file sets the NATS subject incidents are published to and the limits on silences. {{ added "0.29.0" }} |
| `daemon.risk` | The risk file sets the NATS subjects risk events and incidents are published to. {{ added "0.29.0" }} |
| `daemon.correlation.maintenance` | The maintenance file suppresses correlations and sets the limits on API maintenance windows. {{ added "0.30.0" }} |
| `daemon.api.tls.cert` | A certificate and key a checkout ships are known to whoever wrote them, who could then impersonate the API to its clients. {{ added "0.29.0" }} |
| `daemon.api.tls.key` | The same, for the private key. {{ added "0.29.0" }} |
| `daemon.stix_store` | `type: stix` enrichers read indicators and their markings from this store. {{ added "0.29.0" }} |
| `daemon.stix_store_allow_custom` | Widens what the STIX store loads. {{ added "0.29.0" }} |
| `eval.output` | Only when it resolves outside the project. `engine eval` creates or truncates the file. |
| `backtest.findings` | Only when it resolves outside the project. `rule backtest` creates or truncates the file. {{ added "0.29.0" }} |
| `scorecard.report` | Only when it resolves outside the project. `rule scorecard` creates or truncates the file. |
| `convert.defaults.output` | Only when it, or the `<output>.manifest.json` written next to it, resolves outside the project. `backend build` creates or replaces both files. {{ added "0.29.0" }} |
| `convert.groups.*.output` | The same check for each group's `output`. The warning names the group, such as `convert.groups.linux_edge.output`. {{ added "0.29.0" }} |
| `rulesets.*.output` | Only when it resolves outside the project. `ruleset build` writes the directory and deletes stale generated files in it. The warning names the ruleset. {{ added "0.29.0" }} |
| `convert.allow_delegation` | Lets `backend build` hand sigma-cli a target, format, pipeline, or option a project file set. {{ added "0.29.0" }} |
| `global.allow_project_overwrite` | Lets an output a project file names replace a file rsigma did not write. {{ added "0.29.0" }} |
| `daemon.api.auth` | A planted token could name any environment variable, such as `HOME`, as its secret, and a project `auth` block replaces the operator's. |
| `daemon.api.allowed_hosts` | Widens the `Host` headers the API accepts, which reopens the API to DNS-rebinding pages. {{ added "0.29.0" }} |
| `daemon.api.allow_unauthenticated` | Serves the API without authentication on a non-loopback address. |
| `daemon.api.tls.allow_plaintext` | Serves plaintext on a non-loopback address. |
| `daemon.api.tls.client_ca` | Decides which client certificates the API accepts. |
| `daemon.api.audit` | Can turn off the control-plane audit trail or send it to a sink. |
| `daemon.tap.enabled` | Streams raw events from `GET /api/v1/tap`. |
| `daemon.tail.enabled` | Streams detections from `GET /api/v1/detections/stream`. |
| `daemon.capture.enabled` | Retains raw event payloads for spooling. |
| `daemon.capture.spool_dir` | Decides where retained payloads are written. |
| `daemon.engine.egress_policy` | Can turn off the SSRF defense for HTTP sources and enrichers. |
| `daemon.engine.allow_remote_include` | Lets pipelines include remote (HTTP or NATS) sources. |
| `coverage.atomics` | Only when it is an `http://` or `https://` URL, which `rule coverage` downloads. A local index or `atomics/` directory is kept. {{ added "0.29.0" }} |
| `coverage.baseline` | Only when it is a URL, which `rule coverage` downloads. A local Navigator layer is kept. {{ added "0.29.0" }} |
| `visibility.mapping` | Only when it is a URL, which `rule visibility` downloads. A local mapping table is kept. {{ added "0.29.0" }} |
| `scorecard.metrics` | Only when it is a URL, which `rule scorecard` fetches. A local exposition snapshot is kept. {{ added "0.29.0" }} |
| `hygiene.metrics` | Only when it is a URL, which `rule hygiene` fetches. A local exposition snapshot is kept. {{ added "0.29.0" }} |

The boolean opt-ins in the table (`mcp.allow_unconfined_paths`, `mcp.allow_sigma_cli`, `mcp.allow_operate_writes`, `daemon.api.allow_unauthenticated`, `daemon.api.tls.allow_plaintext`, `daemon.tap.enabled`, `daemon.tail.enabled`, `daemon.capture.enabled`, and `daemon.engine.allow_remote_include`) are ignored only when a project file sets them to `true`. A project file may still set them to `false`. {{ added "0.27.0" }} The same holds for `daemon.stix_store_allow_custom`, `convert.allow_delegation`, and `global.allow_project_overwrite`. {{ added "0.29.0" }}

A path is inside the project when it resolves under the directory holding the project file. Relative paths resolve against the working directory, as the commands that open them do. Every existing component is resolved as it is reached, so `..`, absolute paths, and symlinks (or Windows junctions) anywhere along the path count, and `..` after a directory that does not exist yet folds back into its parent the way it will once the directory is created. On Windows the path is first normalized the way Win32 opens it, so another drive, a drive-relative path such as `D:out`, a `\\?\` or `\\.\` prefix, and legacy device names such as `NUL` are judged by what they name. {{ added "0.29.0" }}

A symlink whose target does not exist yet counts as its target, so a dangling link inside the project that points outside it is outside. A path is also refused when it lies in version-control metadata: any directory or file name below the project directory listed in [Version-control metadata](#version-control-metadata) (in any letter case, and on Windows with trailing dots or spaces or an alternate data stream such as `.git::$INDEX_ALLOCATION`), a directory that holds a Git repository under another name (a `HEAD` file next to an `objects` directory or a worktree's `commondir` file), or the target of a `gitdir:` line in a `.git` file above the path. These keys are ignored with the usual warning. {{ added "0.29.0" }}

A path-typed key in a project file that names a Windows network or device path, a UNC share such as `\\host\share\x` or `//host/share/x`, or a `\\?\` or `\\.\` path, is ignored with the usual warning on every platform, before anything resolves it: resolving a UNC path on Windows connects to the host it names. This covers rule, pipeline, corpus, source, overlay, schema, and lint config paths, the local form of the inputs commands download when given a URL, every write path above, the `unix://` path of `daemon.input.source` and `daemon.api.addr`, and `mcp.rules_dir`. A list such as `eval.pipelines` is dropped whole when any entry is such a path, and a ruleset whose `sources` list held one is left with no sources, so it fails to resolve. `rule lint` likewise ignores, with a warning, a pipeline of that form that a discovered `.rsigma-lint.yml` lists. {{ added "0.29.0" }}

Outputs a project file named (`eval.output`, `backtest.findings`, `scorecard.report`, `convert.*.output` and its manifest, and `rulesets.*.output`) are checked again when they are written, and written through directories held open from the project directory down: on Unix through directory descriptors opened without following links, on Windows through handles that keep each directory from being renamed or replaced. A directory swapped for a symlink after the check therefore cannot redirect the write, and a symlink or hard link at the output path is replaced instead of written through. {{ added "0.29.0" }}

Such an output also does not replace an existing file that is not an earlier run's output. rsigma records a SHA-256 of every file it writes at a path a project file chose in its [artifact registry](#artifact-registry), and replaces or removes a file whose bytes still match that record. A manifest or lockfile in the checkout is not evidence, since a checkout can hold any file: `backend build` replaces a query file or manifest only when the registry recorded it, and `ruleset build` writes into a non-empty directory only when the registry recorded its `ruleset.lock.json`, and then replaces or removes each generated file only when the registry recorded that file too. Every file is checked before any is touched, so a refused build leaves the files as they were. A file that already holds exactly what the build produces is recorded as is. Pass `backend build --overwrite-untracked` or `ruleset build --force` to write anyway, for example when CI rebuilds outputs committed to the repository in a fresh checkout. {{ added "0.29.0" }} `eval.output`, `backtest.findings`, and `scorecard.report` are also replaced when it holds output of the same kind: an empty file; for `eval.output` and `backtest.findings`, a table, CSV, or TSV that starts with the header row `engine eval` prints, or JSON values (one per line or pretty-printed) that are each an rsigma detection, correlation, or OCSF finding, with a cut-off last value accepted when a complete one precedes it or it opens with `rule_title`; for `scorecard.report`, a Markdown or HTML scorecard report, or the start of one. So a committed result file regenerated in CI, or one an interrupted run left half-written, is replaced, while source files, dotfiles, and documents are not. Anything else fails with `refusing to replace <path>` (or `refusing to remove <path>` for a stale generated file) and leaves the file alone. To let project outputs replace any file, set `global.allow_project_overwrite: true` in `--config`, the user or system config, or `RSIGMA_GLOBAL__ALLOW_PROJECT_OVERWRITE=true`. Outputs from flags and operator layers are written as before. {{ added "0.29.0" }}

A `backend build` group whose target has no native backend runs sigma-cli. When sigma-cli would receive a `target`, `format`, `pipelines`, or `options` value a project file set (in the group or through `convert.defaults`), the group fails with `refusing to run sigma-cli` before anything is spawned, in `build` and `build --check` alike. Native targets are unaffected. To allow it, set `convert.allow_delegation: true` in `--config`, the user or system config, or `RSIGMA_CONVERT__ALLOW_DELEGATION=true`, or pass `--allow-delegation`. [`rsigma config validate`](../cli/config/validate.md) and [`rsigma config show`](../cli/config/show.md) list such groups under `refused_delegations`. {{ added "0.29.0" }}

### Version-control metadata

{{ added "0.29.0" }}

These directory and file names mark version-control metadata: `.git`, `.hg` (Mercurial), `.svn` (Subversion), `.jj` (Jujutsu), `.sl` (Sapling), `.bzr` (Bazaar), `_darcs` (Darcs), `.pijul` (Pijul), `.fslckout` and `_FOSSIL_` (the files a Fossil checkout keeps), and `CVS`. A directory holding any of them, as a directory or a file, is the root of a checkout for the `.rsigmarc` walk and for `.rsigma-lint.yml` discovery, and no write path a project file names may lie in or under one.

### Artifact registry

{{ added "0.29.0" }}

The artifact registry is how rsigma knows a file at a project-chosen path is its own output. Each file it writes there (`eval.output`, `backtest.findings`, `scorecard.report`, a `backend build` query file and manifest, and every file `ruleset build` writes) gets a record holding the SHA-256 of its contents, named by the SHA-256 of the file's physical path. The records live in `$XDG_STATE_HOME/rsigma/artifacts`, defaulting to `~/.local/state/rsigma/artifacts` on Linux and macOS and to the local application data folder (`%LOCALAPPDATA%\rsigma\artifacts`) on Windows. The directory is created private to you (mode `0700`, records `0600`) and lives outside any checkout, so a repository cannot forge a record. A record stops matching as soon as the file is edited, and a stale generated file `ruleset build` removes loses its record. Deleting the directory only makes the next build ask for `--overwrite-untracked`, `--force`, or `global.allow_project_overwrite` once.

Each ignored key prints a warning naming the file:

```text
warning: ignoring 'mcp.daemon_url' from project config ./rsigma.yaml; security-sensitive keys are read only from --config, the user or system config, environment variables, or flags
```

The same keys work from every other layer: an explicit `--config <PATH>` (which replaces discovery, so the file is trusted as the operator's choice), the user config, the system config, `RSIGMA_*` environment variables, and CLI flags. To keep a protected key in a repository, commit the file under another name and pass it with `--config`. [`rsigma config validate`](../cli/config/validate.md) and [`rsigma config show`](../cli/config/show.md) list the ignored keys.

With `daemon.tenancy.enabled` set, the daemon also refuses to start when any project layer was loaded at all. A project file could replace `daemon.rulesets` and drop a tenant binding, so tenancy deployments run with `engine daemon --config <PATH>`, which replaces discovery. {{ added "0.28.0" }}

## Format

A minimal example, with every supported top-level section:

```yaml
# yaml-language-server: $schema=https://rsigma.io/rsigma.schema.json
version: 1

global:
  log_format: text         # text | json (maps to --log-format)
  output_format: json      # json | ndjson | table | csv | tsv (maps to --output-format)
  color: auto              # auto | always | never (maps to --color)
  # tls_client_kx_policy: prefer-pq   # prefer-pq | require-pq | cnsa2; every outbound TLS connection
  # allow_project_overwrite: false   # let project-file outputs replace files rsigma did not write

rulesets:
  linux_edge:
    sources: [./rules/local, ./vendor/sigma/rules/linux]
    include:
      - tags: ["attack.t1059*"]
    exclude:
      - status: [deprecated, unsupported]
    dependencies: include
    overlays:
      - dir: ./overlays/linux_edge
    pipelines: [sysmon]
    output: ./build/linux_edge

convert:
  # allow_delegation: false   # let sigma-cli receive target/format/pipelines/options from project files
  defaults:
    format: default
    skip_unsupported: true
    options:
      correlation_method: join
  groups:
    linux_edge_lynxdb:
      ruleset: linux_edge
      target: lynxdb
      pipelines: [sysmon]
      output: ./build/lynxdb/linux_edge.txt
      metadata:
        rule_group: linux
        time_window: 5m

daemon:
  rules: /etc/rsigma/rules
  # rulesets:            # several named rulesets, optionally schema-bound
  #   - linux_edge
  #   - name: cloud_audit
  #     when: { schemas: [aws_cloudtrail] }
  pipelines: [ecs_windows]
  sources: [/etc/rsigma/sources]
  # alert_pipeline: /etc/rsigma/alert-pipeline.yml   # dedup (see the Alert Pipeline guide)
  # risk: /etc/rsigma/risk.yml                       # risk-based alerting (see the Risk-Based Alerting guide)
  # stall_after: 5m        # stall a watched tenant with no input for this long (must be > 0)
  api:
    addr: "127.0.0.1:9090" # TCP host:port, or unix:///run/rsigma/api.sock (Unix; no TLS)
                           # non-loopback TCP needs TLS (or tls.allow_plaintext) and auth, tls.client_ca, or allow_unauthenticated
    # allow_unauthenticated: false
    # allowed_hosts: [rsigma.internal]   # extra Host values; "*" accepts any host and needs auth without anonymous_permissions
    max_connections: 1024  # open API connections; more clients wait in the backlog
    read_timeout: 30s      # first bytes, each request head, and each request body chunk
    # tls:
    #   handshake_timeout: 10s
    #   kx_policy: prefer-pq   # prefer-pq | require-pq | cnsa2; the API listener
  input:
    source: stdin          # stdin | http | nats://... | unix:///run/rsigma/ingest.sock (Unix)
    format: auto
    buffer_size: 10000     # at least 1
    batch_size: 128        # at least 1, capped at buffer_size
    otlp_max_records: 10000   # at least 1; OTLP requests with more log records are refused
  output:
    sinks: [stdout]        # stdout | file://... | nats://... | otlp://... | unix:///run/rsigma/out.sock (Unix)
                           # query params: ?on_full=drop, ?format=ndjson|ocsf (line and OTLP sinks), ?ocsf_version=<v>, ?ocsf_incident_class=2004|2005, and ?ocsf_assignee_group=<name> (with format=ocsf; defaults 1.1.0 and 2004; assignee group is required for class 2005), ?compression=gzip and ?timeout=10s (OTLP), TLS ?ca=/?client_cert=/?client_key=/?tls_domain=
    drain_timeout: 5
    batch_max: 64          # at least 1; results per sink delivery batch
    batch_flush_ms: 0      # ms a partial batch waits for more results; 0 delivers at once
    # webhooks: [/etc/rsigma/webhooks/]   # template-driven HTTP sinks
  correlation:
    action: alert
    event_mode: none
    max_events: 10
    max_state_entries: 100000   # hard cap across all correlations and groups, pending absence groups aside
    max_absence_entries: 100000 # hard cap on absence groups with a pending deadline; at most max_state_entries
    # max_group_entries: 10000  # per-group window-state cap; unset = 10000, raised for larger count thresholds
    max_future_skew: 5m         # timestamps further ahead of the wall clock skip correlation
    emit_detections: false      # include detection and correlation matches that only feed correlations
    absence_max_lag: 0s         # hold an absence deadline this long while its negated sources lag; 0s fires on the tenant clock
    # absence_retract: 1h       # let a late negated hit retract a fired absence alert within this long after its deadline
    reorder_window: 0s          # event-time window for reordering correlation input; 0s applies it as it arrives
    max_reorder_events: 100000  # events held for reordering across all tenants
    # maintenance: /etc/rsigma/maintenance.yml   # maintenance file (see Maintenance file below)
  state:
    save_interval: 30
    watchlist_archive_max_age: 90d  # retention for saved indicators of removed watchlists
  # tenancy:
  #   enabled: true
  #   quotas:
  #     maintenance: 100    # API maintenance windows per tenant
  runtime:                  # thread pools; unset keys keep the environment variable or default
    # worker_threads: 4     # Tokio workers (--worker-threads)
    # detect_threads: 8     # parsing and detection pool (--detect-threads, else RAYON_NUM_THREADS)
    # detect_inflight: 5    # 1-8 detection batches in flight (--detect-inflight, else RSIGMA_DETECT_INFLIGHT); 1 with correlation rules
  engine:
    strict_rules: false     # refuse a rule set in which any rule fails to parse (or --strict-rules)
    runtime_placeholders: warn  # allow | warn | reject rules that fill expand placeholders at match time (or --runtime-placeholders)
    runtime_placeholder_budget: 1000000  # steps one rule evaluation may spend on expand and fieldref comparisons (or --runtime-placeholder-budget)
    bloom_prefilter: false
    match_detail: off
    observe_fields: false
    egress_policy: default
  tap:
    enabled: false          # opt-in: enable GET /api/v1/tap (or pass --enable-tap)
    buffer_events: 8192     # per-session buffer; a full buffer drops events (counted)
    max_sessions: 2         # concurrent capture sessions (a session over the cap gets 409)
    max_duration: 5m        # largest accepted ?duration (a longer one gets 400)
  tail:
    enabled: false          # opt-in: enable GET /api/v1/detections/stream (or --enable-tail)
    buffer_events: 8192     # per-session buffer; a full buffer drops detections (counted)
    max_sessions: 2         # concurrent tail sessions (a session over the cap gets 409)
  schema:
    observe: false          # opt-in: count events per recognized schema (or --observe-schemas)
    discover: false         # opt-in: sample unknown shapes for signature suggestions (or --discover-schemas; implies observe)
    routing: false          # opt-in: route each event to its schema's pipeline-set (or --schema-routing)
    partition_rules: false  # gated: compile platform-locked per-schema engines with only applicable rules (or --schema-partition-rules)
    # config: /etc/rsigma/schema.yml   # user schema signatures + routing bindings (--schema-config)
    on_unknown: warn        # warn | drop | passthrough | error, for events matching no schema
  logsource_routing:
    enabled: false          # opt-in: conflict-based logsource pruning (or --logsource-routing)
    # field_map:            # event field names per dimension (default product/service/category)
    #   product: product
    #   custom:             # extra dimensions: dimension name -> event field name
    #     tenant: org
    # event_logsource:      # static logsource when the field is absent (--event-logsource)
    #   product: windows
    #   custom:             # extra dimensions: dimension name -> literal value
    #     tenant: acme
    # strict: false         # accepted in the schema; currently ignored

eval:
  rules: ./rules
  # ruleset: linux_edge     # one named ruleset instead of rules
  # rulesets:               # several named rulesets, optionally schema-bound
  #   - linux_edge
  #   - name: cloud_audit
  #     when: { schemas: [aws_cloudtrail] }
  pipelines: [sysmon]
  input_format: auto
  evtx_shape: flat      # flat, nested, or both for .evtx files
  fail_on_detection: false
  strict_rules: false   # refuse to evaluate when any rule fails to parse (or --strict-rules)
  runtime_placeholders: warn  # allow | warn | reject rules that fill expand placeholders at match time (or --runtime-placeholders)
  runtime_placeholder_budget: 1000000  # steps one rule evaluation may spend on expand and fieldref comparisons (or --runtime-placeholder-budget)
  # finding_format: native   # native | ocsf. ocsf composes with json/ndjson output.
  # ocsf_version: "1.1.0"    # 1.1.0 | 1.3.0, only with finding_format: ocsf
  schema:
    routing: false          # opt-in: route each event to its schema's pipeline-set (or --schema-routing)
    # config: ./schema.yml
    on_unknown: warn
  logsource_routing:
    enabled: false          # opt-in: conflict-based logsource pruning (or --logsource-routing)
    # field_map:
    #   product: product
    # event_logsource:
    #   product: windows
    # strict: false         # accepted in the schema; currently ignored

doc:
  fail_on_missing: false    # CI gate for ADS metadata completeness

mcp:
  # http_addr: 127.0.0.1:3001   # unset means stdio; maps to --http
  # lint_config: ./.rsigma-lint.yml
  # rules_dir: ./rules
  # allow_unconfined_paths: false   # required for http_addr without rules_dir
  allow_sigma_cli: false    # let convert_rules delegate non-native targets
  # daemon_url: http://127.0.0.1:9090
  # daemon_ca: /etc/rsigma/tls/ca.pem
  # allow_operate_writes: false
  # daemon token is flag/env only: --daemon-token / RSIGMA_MCP_DAEMON_TOKEN

backtest:
  rules: ./rules
  # ruleset: linux_edge     # one named ruleset instead of rules
  corpus: [./ci/corpus]
  expectations: ./ci/expectations.yml
  # unexpected: warn   # fail | warn | ignore; unset lets the expectations-file default apply
  input_format: auto
  # findings: ./findings.ndjson
  # finding_format: native   # native | ocsf
  # ocsf_version: "1.1.0"

coverage:
  # rules: [./rules]
  # ruleset: linux_edge     # one named ruleset instead of rules
  # atomics: https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/Indexes/index.yaml
  # baseline: https://raw.githubusercontent.com/SigmaHQ/sigma/master/other/sigma_attack_nav_coverage.json
  # targets: ./threat-model-techniques.txt
  fail_on_gaps: false

scorecard:
  # backtest: ./backtest.json
  # coverage: ./coverage.json
  # metrics: http://localhost:9090/metrics
  # triage: ./triage.json
  fail_on: none
  min_precision: 0.8
  tune_max_precision: 0.5
  retire_max_precision: 0.1
  min_volume: 1
  stale_window: 30
  max_fp_ratio: 0.5

visibility:
  # mapping: ./mapping.json
  fail_on_blind_spots: false

hygiene:
  # rules: [./rules]
  # ruleset: linux_edge     # one named ruleset instead of rules
  # metrics: http://localhost:9090/metrics
  # fields: ./fields.json
  silent_threshold: 365d
  stale_threshold: 365d
  # noisy_threshold: 100000
  # fail_on: [silent]
```

Run [`rsigma config init`](../cli/config/init.md) to scaffold a full, commented version. The full machine-readable schema is emitted by [`rsigma config schema`](../cli/config/schema.md).

### Sections

| Section | Used by | Notes |
|---------|---------|-------|
| `global` | every subcommand | `global.log_format`, `global.output_format`, and `global.color`. See [Output Formats](output.md) for the format/color semantics. `global.allow_project_overwrite` lets outputs a project file names replace files rsigma did not write (see [Project config trust](#project-config-trust)). {{ added "0.29.0" }} |
| `rulesets` | `ruleset`, `--ruleset` commands, MCP tools | Named curation of Sigma rules: sources, selectors, dependency policy, overlays, pipelines, and build output. File-only; environment variables are ignored. See [Rulesets](../guide/rulesets.md). {{ added "0.28.0" }} |
| `convert` | `backend build` | Named conversion groups: `ruleset`, `target`, `format`, `pipelines`, `options`, `skip_unsupported`, `without_pipeline`, `output`, and opaque `metadata` copied into the manifest. `defaults` fills unset group fields. Groups are file-only; `RSIGMA_CONVERT__DEFAULTS__*` works, but `convert.groups.*` is ignored. See [`backend build`](../cli/backend/build.md). {{ added "0.28.0" }} `convert.allow_delegation` lets sigma-cli receive a target, format, pipeline, or option a project file set (see [Project config trust](#project-config-trust)). {{ added "0.29.0" }} |
| `daemon` | `engine daemon` | Mirrors every non-secret daemon flag. |
| `daemon.rulesets` | `engine daemon` | Several named rulesets evaluated side by side. Each entry is a name or `{name, when: {schemas: [...]}}`. Conflicts with `daemon.rules`. Read once at startup. See [Rulesets](../guide/rulesets.md#several-rulesets-side-by-side). {{ added "0.28.0" }} |
| `daemon.api.tls` | `engine daemon` | Inert unless the binary is built with the `daemon-tls` feature; otherwise `config validate` warns. |
| `daemon.api.auth` | `engine daemon` | Bearer-token authentication with `resource:action` permissions (`anonymous_permissions`, `roles`, `tokens`). Absent = no authentication. Token secrets stay env-only via each token's `token_env`. Mutually exclusive with `--api-token-env`. See [HTTP API: Authentication](http-api.md#authentication). |
| `daemon.api.audit` | `engine daemon` | Control-plane mutation audit trail (`enabled`, `max_entries`, `max_age`, `max_body_bytes`, `rate_limit.requests`, `rate_limit.per`, `sink`). Requires `--state-db`; auto-enabled when a state database is configured. See [HTTP API: Audit trail](http-api-state.md#audit-trail). |
| `daemon.nats` | `engine daemon` | Non-secret NATS knobs (e.g. `consumer_group`). Secrets stay env-only. Inert unless built with `daemon-nats`. |
| `daemon.tap` | `engine daemon` | Live event-tap limits (`enabled`, `buffer_events`, `max_sessions`, `max_duration`). Disabled by default; enable with `enabled: true` or `--enable-tap`. The rest are config-file-only. See [HTTP API: Live event tap](http-api-observability.md#live-event-tap). |
| `daemon.tail` | `engine daemon` | Live detection-tail limits (`enabled`, `buffer_events`, `max_sessions`). Disabled by default; enable with `enabled: true` or `--enable-tail`. The rest are config-file-only. See [HTTP API: Live detection tail](http-api-observability.md#live-detection-tail). |
| `daemon.dispositions` | `engine daemon` | Triage feedback loop (`enabled`, `source`, `window`, `numerator`, `min_sample`, `max_rules`, `max_rules_total`). Disabled by default; enable with `enabled: true`, `--enable-dispositions`, or a configured `source`. See the [Triage Feedback Loop](../guide/triage-feedback.md) guide. |
| `daemon.capture` | `engine daemon` | Verdict-driven evidence capture (`enabled`, `spool_dir`, ring and disk bounds, `ttl`, `spool_queue_capacity`). Disabled by default and startup-only; enable with `enabled: true` or `--enable-capture`. Requires dispositions, `group_by`, and `spool_dir`. See [Verdict-Driven Corpora](../guide/verdict-to-corpus.md). {{ added "0.22.0" }} |
| `daemon.engine.cross_rule_ac` | `engine daemon` | Inert unless built with `daachorse-index`. |
| `daemon.runtime` | `engine daemon` | Thread pool sizing: `worker_threads`, `detect_threads`, and `detect_inflight` (1 to 8), each at least 1. A flag beats the key, and the key beats `RAYON_NUM_THREADS` and `RSIGMA_DETECT_INFLIGHT`. See [`engine daemon`: Throughput](../cli/engine/daemon.md#throughput). {{ added "0.28.0" }} |
| `daemon.schema` | `engine daemon` | Schema classification and routing (`observe`, `discover`, `routing`, `partition_rules`, `config`, `on_unknown`). All opt-in. See [Schema Routing](../guide/schema-routing.md). |
| `daemon.logsource_routing` | `engine daemon` | Conflict-based logsource pruning (`enabled`, `field_map`, `event_logsource`). `strict` is accepted and ignored. Opt-in. See [Logsource-Aware Evaluation](../guide/logsource-routing.md). |
| `daemon.stall_after` | `engine daemon` | How long a watched tenant may deliver no input before the daemon stalls it, emitting one `rsigma-input-stalled` result and freezing its absence clock. Must be greater than zero. Unset turns the watch off. Same as `--stall-after`. {{ added "0.30.0" }} |
| `daemon.correlation.absence_max_lag` | `engine daemon` | How long an absence deadline is held while the sources of its negated rules lag. Default `0s`, which fires on the tenant clock. A correlation's `rsigma.absence_max_lag` overrides it. Same as `--absence-max-lag`. {{ added "0.30.0" }} |
| `daemon.correlation.absence_retract` | `engine daemon` | How long after its deadline a fired absence alert can be retracted by a late negated hit. Unset never retracts. A correlation's `rsigma.absence_retract` overrides it. Same as `--absence-retract`. {{ added "0.30.0" }} |
| `daemon.correlation.reorder_window` | `engine daemon` | Event-time window over which correlation input is held and released in event-time order. Default `0s`, which applies it as it arrives. Same as `--reorder-window`. {{ added "0.30.0" }} |
| `daemon.correlation.max_reorder_events` | `engine daemon` | Most correlation events held for reordering across all tenants. Default `100000`; must be at least 1 when `reorder_window` is set. Same as `--max-reorder-events`. {{ added "0.30.0" }} |
| `daemon.correlation.maintenance` | `engine daemon` | Path to the [maintenance file](#maintenance-file). Ignored in a project config file (see [Project config trust](#project-config-trust)). Same as `--maintenance`. {{ added "0.30.0" }} |
| `daemon.tenancy.quotas.maintenance` | `engine daemon` | Most API maintenance windows one tenant may hold. At the quota, `POST /api/v1/maintenance` returns `429`. Requires `daemon.tenancy.enabled`. {{ added "0.30.0" }} |
| `eval` | `engine eval` | Mirrors the eval flag surface. `--absence-max-lag`, `--absence-retract`, `--reorder-window`, `--max-reorder-events`, and `--maintenance` have no `eval` key and are set on the command line only. {{ added "0.30.0" }} |
| `eval.ruleset`, `eval.rulesets` | `engine eval` | One named ruleset, or several evaluated side by side with optional `when` schema bindings. Set at most one of them, and neither with `eval.rules`. An empty `eval.rulesets` list counts as unset. {{ added "0.28.0" }} |
| `eval.evtx_shape` | `engine eval` | [EVTX record shape](../guide/input-formats.md#choose-a-record-shape): `flat` (default), `nested` for the previous `Event.*` paths, or `both` for mixed rules. `--evtx-shape` takes precedence. This key does not apply to `rule backtest`, `rule draft`, or `rule tune`. {{ added "unreleased" }} |
| `eval.timestamp_fields` | `engine eval` | List of timestamp fields to try before the defaults, in order. Repeated `--timestamp-field` flags replace this list. {{ added "unreleased" }} |
| `eval.timestamp_fallback` | `engine eval` | If no timestamp parses, use the current time (`wallclock`, the default) or skip correlation for that event (`skip`). `--timestamp-fallback` takes precedence. {{ added "unreleased" }} |
| `eval.output` | `engine eval` | Write results to this file instead of stdout (`-o, --output`). The CLI flag takes precedence. {{ added "0.25.0" }} |
| `eval.schema` | `engine eval` | Schema routing for one-shot eval (`routing`, `config`, `on_unknown`). `observe`/`discover` have no effect here. |
| `eval.logsource_routing` | `engine eval` | Conflict-based logsource pruning for one-shot eval (`enabled`, `field_map`, `event_logsource`). `strict` is accepted and ignored. |
| `backtest` | `rule backtest` | `rules`, `corpus`, `expectations`, `unexpected`, `pipelines`, and the syslog input knobs. `unexpected` has no compiled default so the expectations-file default can apply. |
| `coverage` | `rule coverage` | `rules`, `atomics`, `baseline`, `targets`, `fail_on_gaps`. |
| `scorecard` | `rule scorecard` | The two required reports (`backtest`, `coverage`), the verdict thresholds (`min_precision`, `tune_max_precision`, `retire_max_precision`, `min_volume`, `stale_window`, `max_fp_ratio`), the optional inputs (`metrics`, `metrics_window`, `triage`), `fail_on`, and `report`. |
| `visibility` | `rule visibility` | `mapping` (logsource/field to ATT&CK data-source table path or URL; unset uses the bundled default) and `fail_on_blind_spots`. `rules` and `observed` are intentionally absent (they are invocation-specific CLI arguments). |
| `doc` | `rule doc` | `fail_on_missing` (the CI gate). The ADS bar itself (enforced statuses and required sections) lives in `.rsigma-lint.yml` under an `ads:` block, not here. See [Detection Strategy](../guide/detection-strategy.md). |
| `hygiene` | `rule hygiene` | `rules`, the optional sources (`metrics`, `metrics_window`, `fields`), the thresholds (`silent_threshold`, `stale_threshold`, `noisy_threshold`), and `fail_on`. See [Rule Hygiene](../guide/rule-hygiene.md). |
| `mcp` | `mcp serve` | `mcp.http_addr` (the `--http` bind address; unset means stdio), `mcp.lint_config`, `mcp.rules_dir`, `mcp.allow_unconfined_paths` {{ added "0.25.0" }} (run without `rules_dir`; required to serve `http_addr` without a root; off by default), `mcp.allow_sigma_cli` (let `convert_rules` delegate non-native targets to an installed sigma-cli; off by default), `mcp.daemon_url`, `mcp.daemon_ca`, and `mcp.allow_operate_writes`. The MCP HTTP auth token and the daemon token are secrets and stay flag/env-only. Inert unless built with the `mcp` feature. |

`daemon.correlation.emit_detections` defaults to `false`, so detections and correlations referenced only by correlations do not produce standalone output unless a referencing correlation has top-level `generate: true`. The inverse `daemon.correlation.no_detections` key remains accepted for compatibility but is deprecated, and the daemon prints a warning when it is set. A layer that sets only `no_detections` overrides `emit_detections` from lower layers, while `emit_detections` wins when one layer sets both. {{ added "0.24.0" }}

### Secrets policy

The schema deliberately does **not** carry any secret-bearing daemon settings:

- NATS auth (`creds`, `token`, `user`, `password`, `nkey`)
- TLS key password

Supply these via environment variables (or `--flag` for ad-hoc use). Putting them in a checked-in YAML file would silently widen exposure, so the loader has no way to accept them.

## Environment layer

Two parallel schemes are honored:

1. **Uniform `RSIGMA_<SECTION>__<KEY>` (recommended).** Nested keys use the `__` separator; single underscores stay inside a key. Values are parsed as YAML scalars so types coerce naturally (ints, bools, lists). Examples:

    | Env var | Equivalent config |
    |---------|-------------------|
    | `RSIGMA_DAEMON__API__ADDR=127.0.0.1:9090` | `daemon.api.addr` |
    | `RSIGMA_DAEMON__INPUT__BUFFER_SIZE=20000` | `daemon.input.buffer_size` |
    | `RSIGMA_GLOBAL__LOG_FORMAT=json` | `global.log_format` |
    | `RSIGMA_MCP__HTTP_ADDR=127.0.0.1:9100` | `mcp.http_addr` |
    | `RSIGMA_MCP__DAEMON_URL=http://127.0.0.1:9090` | `mcp.daemon_url` |
    | `RSIGMA_MCP__DAEMON_CA=/etc/rsigma/tls/ca.pem` | `mcp.daemon_ca` |
    | `RSIGMA_MCP__ALLOW_OPERATE_WRITES=true` | `mcp.allow_operate_writes` |
    | `RSIGMA_EVAL__RULESET=linux_edge` | `eval.ruleset` |

2. **Legacy clap-bound names** with a single underscore (`NATS_CREDS`, `RSIGMA_CONSUMER_GROUP`, `RSIGMA_TLS_KEY_PASSWORD`). These continue to work at the flag layer and are listed in [Environment Variables](environment-variables.md). Secrets are *only* readable this way.

The uniform scheme is detected by the `__` separator, so it never collides with the legacy single-underscore names.

`rulesets` is a file-only section. `RSIGMA_RULESETS__...` variables are ignored with `warning: ignoring environment variable <KEY>: rulesets are configured in files only`. Per-command keys such as `RSIGMA_EVAL__RULESET` work normally.

## `--dry-run` and `config show`

[`config show`](../cli/config/show.md) folds `default + file + env` and reports the winning layer for each leaf. To preview what a real command will use, including its flag layer, the daemon, eval, backtest, coverage, scorecard, visibility, and hygiene commands support `--dry-run`:

```bash
rsigma engine daemon --dry-run
# prints the effective daemon section as YAML, then exits 0
```

In `config show` output the layer is one of `default`, `file`, or `env`. In a command's `--dry-run` view, flag-supplied values appear on top of all three.

## Format versioning

Every config carries `version: 1` at the top level. The loader currently accepts any value (the field is informational), but future migrations will gate on it; treat it as required when authoring new files.

## Maintenance file

{{ added "0.30.0" }}

A maintenance file declares static maintenance windows, which suppress correlation alerts while a host or service is under planned work, and sets the limits on windows created through [`POST /api/v1/maintenance`](http-api-state.md#maintenance-windows). [`engine eval`](../cli/engine/eval.md) and [`engine daemon`](../cli/engine/daemon.md) load it with `--maintenance <PATH>`; the daemon also reads it from `daemon.correlation.maintenance`, which a project config file cannot set, because the file mutes correlations and widens what API callers may mute.

```yaml
max_maintenance_duration: 720h   # longest API window; 0 lifts the limit
max_maintenance_windows: 1000    # most API windows across all tenants
windows:
  # One-off window: both starts_at and ends_at.
  - id: db-01-patching
    rules: ["Host stopped sending heartbeats"]
    group:
      host.id: db-01
    starts_at: 2026-12-12T02:00:00Z
    ends_at: 2026-12-12T04:00:00Z
    comment: monthly patching
    created_by: ops
  # Recurring window: every Sunday 01:00 to 04:00 Berlin time, until the end of June.
  - id: sunday-backups
    tenant: acme
    rules: [backup-heartbeat-missing]
    schedule:
      cron: "0 1 * * SUN"
      duration: 3h
      timezone: Europe/Berlin
    ends_at: 2027-06-30T00:00:00Z
```

| Key | Description |
|-----|-------------|
| `max_maintenance_duration` | Longest API window: `ends_at` may be at most this far from the time of the request, and a schedule's `duration` at most this long. A duration string such as `720h` or `30d`. Default `720h`. `0` (also `"0"` or `0s`) lifts both bounds; any other bare number is rejected, so write `3600s` rather than `3600`. {{ added "0.30.0" }} |
| `max_maintenance_windows` | Most API windows the daemon holds, counted across all tenants. A `POST` at the limit returns `429`. Default `1000`. `daemon.tenancy.quotas.maintenance` adds a per-tenant limit. {{ added "0.30.0" }} |
| `windows[].id` | Required. The window's id, at most 256 bytes. An API window cannot reuse the id of a window, static or API, with the same `tenant`. {{ added "0.30.0" }} |
| `windows[].tenant` | Tenant the window applies to. Unset applies it to every tenant. {{ added "0.30.0" }} |
| `windows[].rules` | Correlation ids, names, or titles the window applies to, at most 32. Empty matches every correlation. {{ added "0.30.0" }} |
| `windows[].group` | Map of group-by field to exact value, at most 32 pairs. Empty matches every group. {{ added "0.30.0" }} |
| `windows[].starts_at`, `windows[].ends_at` | RFC 3339 times. A one-off window needs both, with `ends_at` after `starts_at`. With a `schedule`, either or both bound the series. {{ added "0.30.0" }} |
| `windows[].schedule.cron` | Cron expression for the start of each occurrence: five fields (minute, hour, day of month, month, day of week), with day and month names allowed. A leading seconds field (six fields) and a trailing year field (seven) are also accepted. {{ added "0.30.0" }} |
| `windows[].schedule.duration` | How long each occurrence lasts, as a duration string such as `3h`. Must be greater than zero. {{ added "0.30.0" }} |
| `windows[].schedule.timezone` | IANA time zone the cron expression is read in, such as `Europe/Berlin`. Default UTC. {{ added "0.30.0" }} |
| `windows[].comment` | Free text, at most 4096 bytes. {{ added "0.30.0" }} |
| `windows[].created_by` | Who created the window, at most 256 bytes. {{ added "0.30.0" }} |

A window matches a correlation alert when one of its `rules` names the correlation and every `group` pair is in the alert's group key; with both set, it covers only those groups of those correlations. At least one of the two must be set. A matching window suppresses alerts of every correlation type. For absence correlations it drops a pending obligation whose window overlaps an occurrence, and pushes an armed deadman's deadline out to at least the end of the occurrence plus the correlation's timespan. Times are compared with the tenant's event-time clock, so a replay through `engine eval` honors the windows that applied when the events happened. The [Correlation Rules](../guide/correlations.md#late-and-delayed-events) guide describes the effect on absence alerts in detail.

Each string field is at most 256 bytes (the `comment` aside), and unknown keys are rejected. Recurring schedules need the `maintenance-schedules` feature of `rsigma-eval`, which the `rsigma` CLI enables by default. A file that fails to parse or validate stops `engine eval` and `engine daemon` at startup with exit code 3.

The daemon re-reads the file on every reload (`SIGHUP`, `POST /api/v1/reload`, or a change the file watcher picks up). The watcher does not follow the maintenance file's own directory, so after editing the file, trigger a reload. When the file loads, its limits apply at once and its windows replace the static windows once the reload applies; API windows are kept. A file that fails to load logs a warning and keeps the previous windows and limits. The limits apply to API windows only; static windows are not bounded by them.

## See also

- [`rsigma config init`](../cli/config/init.md) to scaffold a template.
- [`rsigma config validate`](../cli/config/validate.md) for layered loading with diagnostics.
- [Environment Variables](environment-variables.md) for the legacy single-underscore names and the precedence with CLI flags.
- [Exit codes](exit-codes.md) for the `CONFIG_ERROR` (3) contract used by every config command.
