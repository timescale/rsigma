---
description: "The rsigma Python package: parse, lint, fix, format, and lower rules, evaluate and correlate events, convert, and run the daemon in process."
---

# Python

{{ added "0.30.0" }}

Three Python distributions ship with rsigma, all with the rsigma version:

| Package | Import or command | Contents |
|---------|-------------------|----------|
| `rsigma` | `import rsigma` | The Rust bindings: parse, lint, fix, fmt, lower, `Engine`, `CorrelationEngine`, `convert`, `convert_ir`, and an in-process `Daemon`. It never imports pySigma. |
| `rsigma-cli` | `rsigma` on `PATH` | The `rsigma` binary as a console executable, with no Python code. |
| `pysigma-backend-rsigma` | `sigma convert -t rsigma` | The pySigma backend, matcher, native targets, validators, and pipelines. See the [pySigma backend guide](../guide/pysigma-backend.md), and [Matching events in Python](../guide/pysigma-backend.md#matching-events-in-python) for `RSigmaMatcher`, a drop-in for pySigma's `SigmaMatcher` built on these bindings. |

## Install

```bash
pip install rsigma        # the bindings
pip install rsigma-cli    # the rsigma binary
```

Both packages publish wheels for Linux (glibc 2.28 and newer, and musl) on x86_64 and aarch64, macOS on x86_64 and arm64, and Windows on x86_64. The `rsigma` wheel is `abi3`, so one wheel per platform serves CPython 3.11 and newer. The `rsigma-cli` wheel installs the binary built with the same features as the release archives, so `rsigma mcp serve` and every daemon input and sink work. The language server is the separate `rsigma-lsp` binary and is not in the wheel. Releases are published with PyPI trusted publishing and carry attestations.

To build the bindings from a checkout, use [uv](https://docs.astral.sh/uv/), which installs [maturin](https://www.maturin.rs/) and the dev tools pinned in `crates/rsigma-py/uv.lock`:

```bash
cd crates/rsigma-py
uv sync --no-install-project
uv run --no-sync maturin develop --uv
```

Pass `--no-default-features` to build without the `daemon` feature, which drops `rsigma.Daemon` and the CLI library it embeds. `rsigma.__features__` is a `frozenset` of the compiled features (`{"daemon"}` by default), and `rsigma.__version__` is the rsigma version.

## Rules, lint, format, and lower

Every function that takes text accepts Sigma YAML or an [IR document](../guide/ir-documents.md).

```python
import rsigma

text = open("rule.yml").read()

result = rsigma.parse(text)                 # ParseResult
print(result.collection["rules"][0]["title"], result.diagnostics)

findings = rsigma.lint(text)                # list of finding dicts
fixed = rsigma.fix(text)                    # FixResult(text, applied, failed)
formatted = rsigma.fmt(text)                # canonical text

lowered = rsigma.lower(text, pipelines=["sysmon"])
open("rule.json", "w").write(lowered.document)
```

| Function | Returns |
|----------|---------|
| `parse(text, strict=True)`, `parse_file(path, strict=True)`, `parse_directory(path, strict=True)` | `ParseResult` with `collection` (the parsed rules, correlations, and filters as a dict) and `diagnostics`. With `strict=True`, any error diagnostic raises `ParseError`. |
| `lint(text, config=None)`, `lint_file(path, config=None)`, `lint_directory(path, config=None)` | A list of finding dicts. `config` is the path of a `.rsigma-lint.yml`. Findings on a document name its entry, such as `/rules/0`. |
| `lint_rules()` | The lint catalogue: one dict per lint rule with `name`, `default_severity`, `fix`, and `description`. |
| `fmt(text)` | The canonical layout of a Sigma file, or the canonical JSON of a document. |
| `fix(text, config=None)` | `FixResult` with the fixed `text` and the `applied` and `failed` counts. |
| `lower(text, pipelines=None, skip_unsupported=False)` | `LowerResult` with `document` (the pretty canonical JSON `rsigma rule lower` prints on a terminal, with producer `rsigma-py <version>`) and `skipped` (dicts with `kind`, `title`, and `message`). YAML that does not parse raises `ParseError`. Without `skip_unsupported`, a rule that cannot be lowered raises `ConvertError` with one `error: rule '<title>': <error>` line per failure. |
| `builtin_pipelines()`, `builtin_pipeline_yaml(name)` | The builtin pipeline names, and one pipeline's YAML. An unknown name raises `PipelineError`. |

`pipelines` arguments everywhere are lists of pipeline YAML strings or builtin names (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`).

## Evaluate events

```python
engine = rsigma.Engine(pipelines=["sysmon"])
engine.add_file("rules/whoami.yml")        # one file: YAML or an IR document
engine.add_directory("rules/windows/")     # every YAML file and IR document in a directory
engine.add_ir(open("rules.json").read())   # an IR document as text

matches = engine.evaluate({"CommandLine": "whoami"})
batches = engine.evaluate_batch([{"CommandLine": "whoami"}, {"CommandLine": "id"}])
```

`Engine(pipelines=None, logsource_fields=None, logsource_defaults=None, logsource_mode="conflict", match_detail=None, include_event=False, workers=None)`:

- `add_yaml(text)`, `add_file(path)`, `add_directory(path)`, and `add_ir(document)` load rules; `add_pipeline(yaml)` and `add_builtin_pipeline(name)` add pipelines, which apply to rules added after them. A parse error raises `ParseError`, a compile error `EvalError`, and a bad pipeline `PipelineError`.
- `evaluate(event, logsource=None)` returns the matches for one event. `evaluate_batch(events, logsources=None)` returns one list per event. `evaluate_ndjson(data)` takes `bytes` or `str` with one JSON event per line, skips blank lines, and raises `EvalError` naming the line number of a line that is not JSON.
- `match_detail` is `"off"`, `"summary"`, or `"full"`, as `engine eval --match-detail`, and `include_event=True` puts each matched event into its result.
- `rules()` lists the loaded rules (`title`, `id`, `name`, `logsource`, `level`), and `rule_count()` counts them.
- `explain(rule, event)` returns the `engine explain` trace for one rule. `rule` is an index into `rules()`, or a string matched against ids first, then names, then titles. An index out of range raises `IndexError`, and an unknown string `KeyError`.

Every result dict has the same fields as the CLI and daemon NDJSON output; see [Output Formats](../reference/output.md).

## Correlate events

```python
correlation = rsigma.CorrelationEngine(correlation_event_mode="refs", clamp_future_timestamps=False)
correlation.add_ir(rsigma.lower(open("brute-force.yml").read()).document)

for second, login in enumerate(logins):
    for result in correlation.process_at(login, 1_700_000_000 + second, event_id=f"login-{second}"):
        print(result["rule_title"], [ref["id"] for ref in result.get("event_refs", [])])

leftover = correlation.finalize()
```

`CorrelationEngine(config=None, logsource_fields=None, logsource_defaults=None, logsource_mode="conflict", workers=None, **config_overrides)` takes the correlation settings as a dict in `config`, keyword overrides, or both. The keys are those of `CorrelationConfig` in [`rsigma-eval`](eval.md#embedding-in-a-host), such as `emit_detections`, `correlation_event_mode`, `max_correlation_events`, `max_group_entries`, and `clamp_future_timestamps`; an unknown key raises `ValueError`.

- `process(event, logsource=None, event_id=None)` takes the timestamp from the event's timestamp fields. `process_at(event, timestamp, logsource=None, event_id=None)` uses the given time. `process_batch(events, timestamps=None, logsources=None, event_ids=None)` returns one list per event; the optional lists must match `events` in length. `process_ndjson(data)` reads timestamps from fields.
- `advance_clock(timestamp)` moves the event-time clock and returns what fires, such as absence alerts whose deadline passed. `finalize()` fires every pending obligation at the end of input.
- `export_state()` returns the correlation state as a dict, and `import_state(state)` restores it; a rejected snapshot raises `StateError`.
- The rule and pipeline methods are the same as on `Engine`.

## Logsources, event ids, and timestamps

Rules are pruned by logsource the way rsigma prunes them. Each event's `category`, `product`, and `service` come from the `logsource` argument, then from the event fields named in `logsource_fields` (for example `{"product": "host.os.type"}`) and the values in `logsource_defaults`, and are otherwise unset. `logsource` is `None`, a dict with those keys, or any object with those attributes, so a pySigma `EventLogSource` works without importing pySigma.

- `logsource_mode="conflict"` (the default) keeps rsigma's semantics: a rule is skipped only when the event's logsource conflicts with it, and an unset dimension matches any rule.
- `logsource_mode="strict"` treats every unset dimension as a value no rule has, so a rule that sets a dimension the event does not have is skipped. This is pySigma's matcher behavior.

`event_id` is a handle of your choosing. With `correlation_event_mode="refs"`, a correlation result's `event_refs[].id` holds the handles of the events that made it fire, so you can map them back to your own objects.

Timestamps are epoch seconds: an `int`, or a `datetime` truncated to the second. A naive `datetime` is UTC, never local time. `clamp_future_timestamps` defaults to `True`, like the CLI: a timestamp more than `max_future_skew` ahead of the wall clock is skipped for correlation, and a smaller lead is clamped to now. Set it to `False` to replay events from any time.

## Threads and the GIL

Evaluation converts its inputs to Rust values first, then runs with the GIL released, so other Python threads keep running during a large batch. One `Engine` can be shared by many threads for evaluation; loading rules or pipelines needs exclusive access, and a call that overlaps another raises `RuntimeError`. `CorrelationEngine` keeps state, so each processing call needs exclusive access, and concurrent calls on one instance raise `RuntimeError` instead of corrupting state. `workers=N` gives an engine its own pool of `N` threads for batch evaluation.

## Streaming with callbacks

`Engine.evaluate_stream(events, on_results, *, batch_size=1000, logsources=None)` and `CorrelationEngine.process_stream(events, on_results, *, batch_size=1000, timestamps=None, logsources=None, event_ids=None)` take any iterable and consume it lazily, `batch_size` events at a time. Each chunk is evaluated with the GIL released, then `on_results` is called once with the flat list of that chunk's results; empty chunks are not delivered. Both return the total number of results. Python code never runs inside evaluation, and an exception from the callback stops the stream and propagates unchanged. `evaluate_batch`, `evaluate_ndjson`, `process_batch`, and `process_ndjson` evaluate their whole input as one batch and hold its detection matches until they return, so their memory grows with the input; the streaming APIs bound it to `batch_size` events.

```python
total = engine.evaluate_stream(read_events(), on_results=ship, batch_size=500)
```

## The daemon in process

`rsigma.Daemon` runs `rsigma engine daemon` on a background thread inside the Python process: hot reload, enrichers, the alert pipeline, sinks, state, and metrics work as they do in the binary. It is built with the CLI's default features, so NATS, OTLP, API TLS, and the optional input formats (logfmt, CEF, EVTX) need the `rsigma-cli` binary instead.

```python
with rsigma.Daemon(["--rules", "rules/", "--api-addr", "127.0.0.1:0"], on_results=ship, batch_size=500) as daemon:
    print(daemon.api_url, daemon.health())
    for event in source():
        daemon.push(event)
```

`Daemon(args=None, *, config=None, on_results=None, batch_size=1000, flush_interval=0.5, input_queue=10000, output_queue=10000)`:

- `args` are `engine daemon` flags as on the command line, without `engine daemon`; `config` adds `--config <path>`. Without an `--input` flag, events come from `push`. Results always come back to Python, and any `--output` flags you add receive them too.
- `start()` returns once the rules are loaded, and raises `DaemonError` with the CLI's exit code and message on any startup failure. The context manager calls `start()` and `stop()`.
- `push(event, *, event_id=None)` takes a dict or a JSON line as `str` or `bytes`, and blocks with the GIL released while the input queue (`input_queue` events) is full. `push_many(events)` pushes each event.
- Without `on_results`, `results(timeout=None)` returns the result dicts that are ready, waiting up to `timeout` seconds for the first one.
- With `on_results`, a dispatcher thread named `rsigma-results` delivers results in batches: when `batch_size` results are waiting, or `flush_interval` seconds after the first undelivered one. `results()` then raises `RuntimeError`. An exception from the callback stops delivery and is raised again from `stop()` as a `DaemonError` whose `__cause__` is the original exception.
- `reload()` reloads rules and pipelines, like `SIGHUP`. `stop(timeout=30.0)` stops the daemon and waits for it. `running` reports whether it is running. A daemon that exits on its own, for example on a fatal source error, makes the next `push`, `results`, or `stop` raise its `DaemonError`.
- The HTTP API opens only when `args` include `--api-addr` (or the config sets one). `api_url` is then `http://<address>`, with the real port for `127.0.0.1:0`, and `health()` returns the `/healthz` response. Without an API address, `api_url` is `None` and `health()` raises `DaemonError`.

The egress policy for dynamic sources and enrichers, the TLS client key-exchange policy, and the detection thread pool size are process-wide. Several daemons can run in one process, one after another or side by side, when they agree on these; starting one with a different value raises `DaemonError`. See [Embedding](embedding.md#process-wide-settings).

## Convert

```python
print(rsigma.backends())                       # ["postgres", "lynxdb", "fibratus"]
result = rsigma.convert(open("rule.yml").read(), "postgres", output_format="default")
for query in result.queries:
    print(query["rule_title"], query["query"])
```

`convert(text, target, pipelines=None, output_format=None, options=None)` and `convert_ir(document, target, ...)` convert with rsigma's native backends and return a `ConversionResult` with `queries` (dicts in the CLI's JSON shape, with `rule_id`, `rule_title`, and `query`) and `warnings`. `options` is a `dict[str, str]`, the same as `-O key=value`. A rule's `rsigma.pipeline_state` attribute seeds the conversion state, so pySigma `set_state` values reach the backend. An unknown target or a conversion error raises `ConvertError`.

## Errors and input limits

All exceptions derive from `rsigma.RSigmaError`:

| Exception | Raised for |
|-----------|-----------|
| `ParseError` | Rules or documents that do not parse; `diagnostics` holds the diagnostic dicts. |
| `PipelineError` | A pipeline that does not parse, or an unknown builtin name. |
| `EvalError` | A rule that does not compile, or an NDJSON line that is not JSON. |
| `StateError` | A correlation snapshot `import_state` rejects. |
| `ConvertError` | An unknown target, a rule that fails to convert, or a rule `lower` cannot lower. |
| `DaemonError` | Any daemon failure; `code` is the CLI exit code. |

A wrong argument type raises `TypeError`, and an invalid value `ValueError`. Paths take `str` or any `os.PathLike`. A lint config that cannot be read raises `OSError`, and one that is not valid raises `ValueError`. Events cross into Rust through a checked conversion that never coerces silently: an event nested deeper than 64 levels, with more than 1,000,000 values, with a dict key that is not a `str`, with `NaN` or infinity, or with an integer outside the 64-bit range raises `ValueError`. IR documents go through the same strict decoder as everywhere else in rsigma; see [Security: IR documents](../reference/security.md#ir-documents).

## See also

- [IR Documents](../guide/ir-documents.md)
- [Embedding](embedding.md)
- [pySigma Backend](../guide/pysigma-backend.md)
- [Output Formats](../reference/output.md)
