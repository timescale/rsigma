---
description: "How RSigma compares with pySigma, sigma_engine, Chainsaw, Hayabusa, Zircolite, Tenzir, Velociraptor, and other Rust and Go Sigma engines."
---

# Sigma Engine Comparison

Many projects evaluate Sigma rules against events. This page compares their features as of 2026-12-08. Each engine was checked against its source code on its default branch, not only its README; where the two disagree, the tables follow the source and the notes say so. Performance is out of scope: RSigma's own measurements are on [Benchmarks](../benchmarks.md).

The page covers engines that match events themselves. Converters that only translate rules into SIEM queries, such as pySigma's backends, are covered in [Rule Conversion](../guide/rule-conversion.md). If an entry is wrong or out of date, [open an issue](https://github.com/timescale/rsigma/issues).

## At a glance

| Engine | Language | License | Form | Latest release |
|--------|----------|---------|------|----------------|
| [RSigma](https://github.com/timescale/rsigma) | Rust, with Python bindings | MIT | CLI, streaming daemon, Rust crates, Python packages | v{{ rsigma.version }} |
| [pySigma](https://github.com/SigmaHQ/pySigma) (`sigma.matching`) | Python | LGPL-2.1-only | Library; `sigma match` in sigma-cli | 2.4.0 (2026-12-05) |
| [sigma_engine](https://github.com/SigmaHQ/sigma_engine) | Rust | MIT (declared in `Cargo.toml`; no license file) | Library, not on crates.io | 0.1.0 (no releases) |
| [sigma-rust](https://github.com/jopohl/sigma-rust) | Rust | MIT OR Apache-2.0 | Library | 0.7.0 (2025-11-26) |
| [null-sigma](https://github.com/Gh0st-La6z-exe/null-sigma) | Rust | Apache-2.0 | Library and CLI | 0.1.3 on crates.io (2026-07-08); 0.1.5 tagged in the repository |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | Rust | GPL-3.0 | Offline hunting CLI | 2.18.1 (2026-11-29) |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Rust | RPL-1.5 | Offline forensics timeline CLI | 4.5.2 (2026-12-08) |
| [Zircolite](https://github.com/wagga40/Zircolite) | Python | LGPL-3.0-or-later | Offline CLI that runs rules as SQL on SQLite | 4.10.2 (2026-12-02) |
| [Tenzir](https://github.com/tenzir/tenzir) (`sigma` operator) | C++ | Apache-2.0 (open-source engine) | Operator in streaming pipelines | 7.0.0 (2026-12-08) |
| [Velociraptor](https://github.com/Velocidex/velociraptor) (`sigma()` plugin) | Go | AGPL-3.0 | Endpoint visibility platform, queried with VQL | 0.77.4 (2026-11-23) |
| [sigma-go](https://github.com/bradleyjkemp/sigma-go) | Go | MIT | Library | 0.6.6 (2024-09-04) |
| [sigmalite](https://github.com/runreveal/sigmalite) | Go | Apache-2.0 | Library | Untagged (last commit 2025-09-18) |
| [go-sigma-rule-engine](https://github.com/markuskont/go-sigma-rule-engine) | Go | Apache-2.0 | Library | 0.3.0 (2022-05-05) |

## Rule features

Correlation rules are the eight Sigma v2.1 types: `event_count`, `value_count`, `temporal`, `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile`, and `value_median`. Filter rules are Sigma's global filter documents.

| Engine | Correlation rules | Filter rules | Pipelines and field mapping | Live input |
|--------|-------------------|--------------|-----------------------------|------------|
| RSigma | All 8 | Yes | pySigma-compatible pipelines, with [dynamic sources](dynamic-pipelines.md) (HTTP, file, command, NATS) | Yes: the daemon reads HTTP, NATS JetStream, OTLP, Unix sockets, and stdin |
| pySigma | All 8 | Yes | pySigma pipelines | In-process API; `sigma match` reads files or stdin |
| sigma_engine | 7 of 8 (no `value_median`) | No | A subset of pySigma's transformations, applied by the caller | In-process API |
| sigma-rust | No | No | No | In-process API, one rule at a time |
| null-sigma | No | No | Field name to field name mapping | In-process API; the CLI reads NDJSON from a file or stdin |
| Chainsaw | No; only the legacy `\| count()` aggregation, without a time window | No | Its own mapping files | Offline files |
| Hayabusa | 4 of 8 (`event_count`, `value_count`, `temporal`, `temporal_ordered`) | No | Rules are pre-converted with its own converter | Offline files |
| Zircolite | All 8 (SQLite 3.38 or newer) | Yes | pySigma pipelines, plus its own field mapping file | Offline files |
| Tenzir | No | Yes | Built-in OCSF field projection | Yes: streaming pipelines |
| Velociraptor | 3 of 8 (`event_count`, `value_count`, `temporal`) | No | VQL log sources and field mappings | Yes: client event queries |
| sigma-go | No; legacy `count`, `sum`, and `avg` aggregations with caller-supplied state | No | Legacy sigmac-style config | In-process API |
| sigmalite | No | No | No; nested fields need a caller-implemented resolver | In-process API |
| go-sigma-rule-engine | No | No | No | In-process API |

## Modifier support

RSigma implements every Sigma v2.1 value modifier, including the timestamp parts (`minute`, `hour`, `day`, `week`, `month`, `year`), `fieldref`, and `expand`, whose placeholders a pipeline resolves. See [Value Modifiers](modifiers.md).

| Engine | Not supported |
|--------|---------------|
| pySigma | Timestamp parts; `expand` without a pipeline that resolves its placeholders. Regular expressions use RE2, which rejects lookaround and backreferences. |
| sigma_engine | `cidr`, `fieldref`, and the timestamp parts are accepted but compared as plain strings. |
| sigma-rust | `neq`, the regular expression flags `i`, `m`, and `s`, `expand`, and the timestamp parts. Rules that use them fail to load. |
| null-sigma | `cased`, `neq`, `utf16`, `utf16le`, and `utf16be` (only `wide` is accepted), `expand`, and the timestamp parts. Rules that use them fail to load. |
| Chainsaw | Every modifier except `all`, `base64`, `base64offset`, `contains`, `endswith`, `startswith`, `re` (with `i`), and `windash`, as well as keyword searches. Rules that use them are skipped, and the hunt reports only how many were not loaded. |
| Hayabusa | The timestamp parts. Numeric comparisons accept only non-negative integers. |
| Zircolite | Whatever pySigma's SQLite backend cannot convert. Such rules are skipped with a warning. |
| Tenzir | `expand`, and `N of` conditions with a count above 1. Rules that use them are skipped with a warning. |
| Velociraptor | `exists`, `cased`, `fieldref`, `neq`, `utf16`, `utf16le`, and `utf16be` (only `wide` is accepted), the regular expression flags, and the timestamp parts. `re` always matches case-insensitively, and `expand` reads environment variables. |
| sigma-go | `expand`, `fieldref`, `windash`, `base64offset`, the UTF-16 modifiers, `exists`, `cased`, `neq`, the regular expression flags, and the timestamp parts, which fail at match time. Keyword searches are not evaluated, and wildcards in plain values are not honored. |
| sigmalite | `exists`, `cased`, `fieldref`, the UTF-16 modifiers, `lt`, `lte`, `gt`, `gte`, `neq`, the regular expression flags, and the timestamp parts. Rules that use them fail to load. |
| go-sigma-rule-engine | Every modifier except `contains`, `startswith`, `endswith`, `re`, and `all`. Matching is case-sensitive. |

## Notes

- **pySigma** added `sigma.matching` in 2.1.0, with all eight correlation types and extended temporal conditions. Each event carries an explicit log source, and an event with an empty log source matches no rule ([matcher.py](https://github.com/SigmaHQ/pySigma/blob/main/sigma/matching/matcher.py)). RSigma's [pySigma backend](../guide/pysigma-backend.md) provides `RSigmaMatcher`, a drop-in replacement for `SigmaMatcher`, and the [pySigma Conformance](python-conformance.md) page lists every measured difference between the two.
- **sigma_engine** is SigmaHQ's Rust library. Its install instructions name crate version 0.1.0, which is not published on crates.io. Correlation windows are kept by the engine in a dedicated worker thread, and an event's time defaults to the time it was ingested unless the caller sets one ([processor.rs](https://github.com/SigmaHQ/sigma_engine/blob/0b4d232/src/processor.rs#L118-L126)). The modifiers it accepts without matching are in [parser.rs](https://github.com/SigmaHQ/sigma_engine/blob/0b4d232/src/parser.rs#L193-L233) and [matcher.rs](https://github.com/SigmaHQ/sigma_engine/blob/0b4d232/src/matcher.rs#L283-L306).
- **sigma-rust**'s README says it supports every modifier except `expand`; the source also rejects the ones listed above ([modifier.rs](https://github.com/jopohl/sigma-rust/blob/4a24646/src/field/modifier.rs#L6-L127)). Array fields cannot be matched ([event.rs](https://github.com/jopohl/sigma-rust/blob/4a24646/src/event.rs#L162-L165)).
- **null-sigma** routes events by `category`, `product`, and `service` fields carried in the event itself ([engine.rs](https://github.com/Gh0st-La6z-exe/null-sigma/blob/5b6f903/src/engine.rs#L1114-L1125)). Its parser rejects aggregation conditions ([parser.rs](https://github.com/Gh0st-La6z-exe/null-sigma/blob/5b6f903/src/parser.rs#L375-L384)).
- **Chainsaw** converts each Sigma rule into a rule for its own engine, [tau-engine](https://github.com/WithSecureOpenSource/tau-engine), which has no Sigma support of its own. The conversion lives in [sigma.rs](https://github.com/WithSecureOpenSource/chainsaw/blob/a950126/src/rule/sigma.rs#L326-L390). Its shipped mappings target Windows event logs.
- **Hayabusa** focuses on Windows event logs. It does not interpret a rule's `logsource`; upstream rules are converted first with [sigma-to-hayabusa-converter](https://github.com/Yamato-Security/sigma-to-hayabusa-converter). Other correlation types are logged as errors and never match ([correlation_parser.rs](https://github.com/Yamato-Security/hayabusa/blob/main/src/detections/rule/correlation_parser.rs#L283-L298)).
- **Zircolite** converts rules with pySigma and [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite), loads the events into SQLite, and runs the rules as SQL. It reads EVTX, Auditd, Sysmon for Linux, CSV, XML, and JSON.
- **Tenzir** rejects correlation rules with a diagnostic and suggests its `join`, `window`, and `summarize` operators instead ([sigma.cpp](https://github.com/tenzir/tenzir/blob/main/libtenzir/src/sigma.cpp#L864-L869)). Filter rules arrived in 6.11.0. On OCSF-shaped input, it translates rule fields to OCSF paths and emits OCSF Detection Findings ([guide](https://tenzir.com/docs/guides/detect/execute-sigma-rules/)).
- **Velociraptor** parses rules with a fork of sigma-go and evaluates them with its own code, running only the log sources that have rules ([vql/sigma](https://github.com/Velocidex/velociraptor/tree/master/vql/sigma)). Correlation windows use the event's timestamp. `temporal_ordered` and the value aggregation types are not implemented ([correlation.go](https://github.com/Velocidex/velociraptor/blob/master/vql/sigma/evaluator/correlation.go)).
- **sigma-go** is used in production by Monzo. With no aggregation implementation registered, a `count()` rule fails at match time, and the bundled in-memory aggregator is described as a toy ([README](https://github.com/bradleyjkemp/sigma-go#aggregation-functions)).
- **sigmalite** compiles values into case-insensitive regular expressions and treats every field value as a string, so it has no numeric comparisons ([sigma.go](https://github.com/runreveal/sigmalite/blob/f180cb50a6a1bba454874c844500bd79f4b30a41/sigma.go)).
- **go-sigma-rule-engine**'s README says it has no aggregation or correlation support, and leaves field mapping and log source routing to the caller.

## See also

- [Why RSigma](../index.md#why-rsigma)
- [pySigma Backend](../guide/pysigma-backend.md)
- [pySigma Conformance](python-conformance.md)
- [Value Modifiers](modifiers.md)
- [Benchmarks](../benchmarks.md)
