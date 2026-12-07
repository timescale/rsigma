---
description: "Embed rsigma in Rust: lower and load IR documents, convert with native backends, and run an in-process daemon with an event source and result sink."
---

# Embedding

{{ added "unreleased" }}

The Rust crates expose the pieces an in-process host needs: a service that evaluates events it already holds, a tool that converts rules without spawning the CLI, or a language binding. The CLI, the MCP server, and the [Python bindings](python.md) use the same APIs.

## Lowering and loading IR documents

`rsigma_eval::lower_document` lowers a `SigmaCollection` to an `IrDocument`, merging filters and applying pipelines first, exactly as `rsigma rule lower` does. `rsigma_ir::document` decodes documents and raises them back into a collection:

```rust
use rsigma_eval::lower_document;

let output = lower_document(&collection, &pipelines, producer, skip_unsupported)?;
let document = output.document;
```

`LowerOutput` carries the document and the entries it skipped; each `LowerFailure` names the rule or correlation and why. Without `skip_unsupported`, the `Err` lists every failure. `rsigma_ir::document::parse_rules_text`, `parse_rules_file`, and `parse_rules_directory` accept Sigma YAML or IR documents and return a `SigmaCollection`. See [`rsigma-ir`](ir.md#ir-documents) and [IR Documents](../guide/ir-documents.md).

## Native conversion

`rsigma_convert::backends::native_backend(target, &options)` resolves `postgres` (and its aliases), `lynxdb`, and `fibratus` with their `-O` options, and returns `None` for any other target. `rsigma_convert::backends::NATIVE_TARGETS` lists the advertised names. Pass the backend to `rsigma_convert::convert_collection`, which seeds each rule's pipeline state from its `rsigma.pipeline_state` custom attribute, so pySigma pipeline state reaches the native backends. See [`rsigma-convert`](convert.md).

## Builtin pipelines

`rsigma_eval::builtin_yaml(name)` returns the YAML text of a builtin pipeline (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`), or `None` for an unknown name. It is also at `rsigma_eval::pipeline::builtin::builtin_yaml`. The pySigma pipeline plugin uses it to build pySigma `ProcessingPipeline` objects.

## Correlating at the host's clock

A host with its own clock and event objects uses `CorrelationEngine::process_batch_at` to correlate a batch at caller timestamps, `CorrelationConfig::clamp_future_timestamps = false` to keep those timestamps as given, and an `Event::event_id` override to put its own handles into correlation `event_refs`. `CorrelationConfig` deserializes from a mapping, so the host can take settings from its own configuration. See [Embedding in a host](eval.md#embedding-in-a-host).

## The embedded daemon

The `rsigma` crate is also a library. Behind its `daemon` feature, `rsigma::embed::start(args, EmbedOptions)` runs `engine daemon` on a dedicated `rsigma-daemon` thread inside the host process and returns a `DaemonHandle`:

```rust
use std::time::Duration;
use rsigma::embed::{EmbedOptions, EmbeddedEvent, start};

let mut handle = start(
    vec!["--rules".to_string(), "rules/".to_string()],
    EmbedOptions::default(),
)?;
handle.push_blocking(EmbeddedEvent {
    data: br#"{"EventID":4625}"#.to_vec(),
    event_id: Some("event-1".to_string()),
})?;
if let Some(line) = handle.recv_result_timeout(Duration::from_secs(2)) {
    // one NDJSON result line, without the trailing newline
}
handle.stop(Duration::from_secs(10))?;
```

- `args` are `engine daemon` flags exactly as on the command line, without the program name and the `engine daemon` words, parsed by the same argument parser, so every flag and `--config` file works. When `args` has no `--input`, `embedded://` is added; `embedded://` output is always added, next to any `--output` the caller passes, so results can fan out to a file or NATS as well.
- `EmbedOptions { input_capacity, output_capacity }` sizes the two bounded channels (10,000 each by default). A full input channel blocks `push_blocking`; a full result channel applies backpressure to the daemon like any other sink.
- `EmbeddedEvent { data, event_id }` carries one JSON event or several NDJSON lines; blank lines are skipped, and each line is decoded with the daemon's input format, like a stdin line. An `event_id` becomes the event's id in refs-mode correlation `event_refs`.
- `DaemonHandle` methods: `push_blocking(event)`, `try_recv_result()`, `recv_result_timeout(timeout)`, `reload()` (the same reload as `SIGHUP` or `POST /api/v1/reload`), and `stop(timeout)`, which is idempotent and returns `DaemonExit` when the daemon does not stop in time. Dropping the handle stops the daemon with a 10-second timeout.
- Unlike `rsigma engine daemon`, which listens on `0.0.0.0:9090` by default, an embedded daemon opens its HTTP API only when the caller passes `--api-addr` (or the config sets `daemon.api.addr`). `--api-addr 127.0.0.1:0` binds an ephemeral port, and the handle's `api_addr` reports the bound address. Without one, `api_addr` is `None`.
- `start` returns once the rules are loaded and the API, if any, is bound. Any failure is a `rsigma::embed::DaemonExit { code, message }`, where `code` is the CLI exit code and `message` the text `rsigma engine daemon` would print: a bad flag is `3`, a rule load failure is `2`. The daemon never exits the host process.
- `embedded://` is accepted only here. The CLI rejects it with `--input embedded:// is only available to embedded daemons` (or the `--output` form).

### Process-wide settings

Some daemon settings belong to the process, not to one daemon: the HTTP egress policy for dynamic sources and enrichers, the TLS client key-exchange policy, and the size of the detection thread pool. Several embedded daemons can run in one process, one after another or side by side, as long as they agree on these. Starting a daemon with a different egress policy than one an earlier daemon set fails with a configuration `DaemonExit` (code `3`) whose message says the egress policy is process-wide and already set to a different value; the TLS key-exchange policy and the detection thread pool size behave the same way. Run daemons that need different values in separate processes.

The daemon installs a `tracing` subscriber only when the host has not installed one, so an embedder's logging setup is kept.

## Event source and sink in `rsigma-runtime`

The embedded daemon is built from two public pieces in `rsigma_runtime::io` that any runtime host can reuse:

- `EmbeddedSource::new(receiver)` is an `EventSource` over a bounded `tokio::sync::mpsc::Receiver<EmbeddedEvent>`. It splits each pushed blob into lines and hands them to the input parser with the event id attached.
- `EmbeddedSink::new(sender, format, pretty)` is a `DeliverySink` that sends each result as the exact bytes the stdout sink would write (NDJSON or OCSF), without the trailing newline, into a bounded `mpsc::Sender<Vec<u8>>`. It is the `Sink::Embedded` variant of the runtime's sink enum and goes through the same delivery path as the other sinks.

See [`rsigma-runtime`](runtime.md).

## See also

- [Python bindings](python.md)
- [IR Documents](../guide/ir-documents.md)
- [rsigma-eval](eval.md)
- [rsigma-convert](convert.md)
- [rsigma-runtime](runtime.md)
