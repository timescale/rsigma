---
description: "How RSigma is fuzzed: the cargo-fuzz harness inventory, the weekly libFuzzer workflow, seed corpora, and how to run and add fuzz targets locally."
---

# Fuzzing

The workspace ships 68 [`cargo-fuzz`](https://rust-fuzz.github.io/book/cargo-fuzz.html) harnesses under `fuzz/fuzz_targets/`. The `Fuzz` GitHub Actions workflow runs 62 of them weekly (Monday 03:00 UTC) on `libFuzzer`; specialized differential and subsystem targets remain manual. One job compiles every harness, and a job per scheduled target runs its binary from that build.

## Harness inventory

| Target | Covers | Max input len in CI |
| -------- | -------- | --------------------- |
| `fuzz_parse_yaml` | The Sigma YAML parser (`parse_sigma_yaml`). | 8192 |
| `fuzz_rule_fmt` | The Sigma formatter (`format_yaml`, `format_yaml_range`): idempotency, value equality, and comment and anchor preservation. | 8192 |
| `fuzz_condition` | Condition-expression parser only. Seeds in `fuzz/seeds/fuzz_condition/` include `not` runs and parentheses at and past the 64-level depth limit. {{ added "unreleased" }} | 512 |
| `fuzz_eval_matching` | Engine evaluation. Feeds parsed rules and constructed JSON events. Seeds in `fuzz/seeds/fuzz_eval_matching/` include runtime `expand` placeholder and `fieldref` rules and events with large, nested, and mixed arrays. {{ added "unreleased" }} | 65536 |
| `fuzz_parse_json_event` | JSON event text through `rsigma_eval::event::parse_json`: it must accept exactly the inputs serde_json accepts and return serde_json's value except for exponent-form integers above 2^53, which it returns exactly. Seeds in `fuzz/seeds/fuzz_parse_json_event/` cover exponent forms, `-0.0`, duplicate keys, escapes, nesting, and invalid input. {{ added "unreleased" }} | 16384 |
| `fuzz_eval_matcher_diff` | Differential test for the matcher optimizer (`optimize_any_of`): runs the Aho-Corasick fast path against the naive scalar fallback on the same needles and haystacks. Not in the weekly matrix; run manually. | (default) |
| `fuzz_field_modifiers` | The 30+ Sigma modifiers. | 256 |
| `fuzz_regex_compile` | The hardened regex compilation path (size and complexity caps). | 1024 |
| `fuzz_pipeline_yaml` | Pipeline YAML parser. | 4096 |
| `fuzz_apply_modifiers` | Differential test for `apply_modifiers: first`: a rule with arbitrary modifiers and values must match the same events whether a pipeline applies its modifiers first or leaves them for compilation. {{ added "unreleased" }} | 1024 |
| `fuzz_windash_budget` | The `\|windash` expansion budget on rule YAML, optionally followed by a NUL byte and an event value: lint reports `windash_expansion_too_large` whenever the parser rejects a rule for the budget and only for rules the parser rejects, and accepted rules compile and evaluate without hitting it. Seeds in `fuzz/corpus/fuzz_windash_budget/` include SigmaHQ windash rules, items and rules over and at the budget, `base64offset`, `wide`, and `cased` chains, a filter, an `action: global` merge, and context-dependent lowercasing. {{ added "unreleased" }} | 8192 |
| `fuzz_walk` | Directory walks over trees built from a line-based description of directories, files, and links (to entries, back to the root, out of the root, to `/`, and dangling). Walks must finish, return each real file once, stay inside the root unless following external links, and never let the content of an outside file reach a parser diagnostic. Seeds in `fuzz/corpus/fuzz_walk/` cover self and ancestor loops, exponential loops, outside files and directories, a link to `/`, a Kubernetes ConfigMap layout, duplicate links, and a dangling link. Unix only. {{ added "unreleased" }} | 4096 |
| `fuzz_pipeline_sources_yaml` | Dynamic source spec parser. | 8192 |
| `fuzz_watchlist_request` | Watchlist push, replace, and delete bodies. The first byte selects the operation. The rest is JSON. {{ added "0.28.0" }} | 4096 |
| `fuzz_alert_pipeline_config` | Alert-pipeline configuration parser. | 4096 |
| `fuzz_project_files` | The checks on files a project checkout supplies: the `gitdir:` pointer in a `.git` file, the conversion manifests and ruleset lockfiles that mark an earlier build's output, the content checks that recognize earlier results, findings, and scorecard reports, version-control directory names, and the SQL normalization the state database check compares table definitions with. A manifest, lockfile, or result stream rsigma would write must be recognized, every cut-off prefix of a result stream too, and normalizing SQL twice must change nothing. Seeds in `fuzz/corpus/fuzz_project_files/` cover worktree pointers, altered tables, alternate data stream names, odd JSON shapes, and cut-off results and reports. {{ added "unreleased" }} | 4096 |
| `fuzz_silence_request` | `POST /api/v1/silences` bodies through the API silence builder: size limits before any compile, the bounded regex compile, and the regex memory budget of the silence store. Seeds in `fuzz/corpus/fuzz_silence_request/` include too many matchers, an over-long value, a regex over the size limit, and a value that would escape the full-match anchors. {{ added "unreleased" }} | 65536 |
| `fuzz_alert_pipeline_snapshot` | Alert-pipeline snapshot restore (`AlertPipelineSnapshot::from_json`): unreadable entries are skipped one by one, and whatever restores must save to a snapshot that reads back with no entry skipped. Seeds in `fuzz/corpus/fuzz_alert_pipeline_snapshot/` include mixed good and bad entries, a future version, and an entry nested past the read limit. {{ added "unreleased" }} | 65536 |
| `fuzz_enrichers_config` | Enrichers configuration parsing and validation through `parse_enrichers_config`: YAML deserialization, per-type key checks, template namespaces, scope, and extract compilation. Building enrichers does I/O and is not fuzzed. Seeds in `fuzz/corpus/fuzz_enrichers_config/` cover each built-in type and adversarial keys. {{ added "0.28.0" }} | 65536 |
| `fuzz_command_argv` | `command` enricher argv, one element per line, through `parse_enrichers_config`: no argv that loads may keep a `${detection.*}` or `${correlation.*}` reference outside a data position of the program that receives it, and rendering a reference as a hostile value (`-c`, `--eval=x`, `--`, `sh`, `eval`, `x=1`, `/c`, and others) that the leading-dash check lets through must not change how any argument is read. Seeds in `fuzz/corpus/fuzz_command_argv/` cover shells, interpreters, `awk`, `sed`, `jq`, `yq`, wrappers with grouped, attached, and long options, assignments, `--`, sub-commands, and Windows `cmd` and PowerShell argv. {{ added "unreleased" }} | 4096 |
| `fuzz_command_argv_clusters` | Shell, `csh`, and `perl` argv, one element per line, through the `command` enricher's argv check, against a reading of each real program that may answer to the name (bash, dash, busybox ash, zsh, yash, ksh93, mksh, and OpenBSD ksh for `sh`; BSD `csh` and `tcsh` for `csh`). Each reading follows that program's own argument loop: option groups whose value letters take the next argument or the rest of the group, a lone `-` or `+`, `+s`, long options, each `csh` `-c` taking the next argument, and `perl -l` and `-0` digits before `-e`. No reference the program would run, or read as an option or an option's value, may be data to the analyzer. Seeds in `fuzz/corpus/fuzz_command_argv_clusters/`. {{ added "unreleased" }} | 1024 |
| `fuzz_enricher_extract` | Event values in `lookup` extract programs. The first byte selects either a fixed jq, JSONPath, or CEL lookup program, which must return exactly the record the event value names (never an error, a decoy, or a secret record), or an arbitrary extract template, which may fail but must not panic or run past its limits. The rest is `<program>\0<value>`. {{ added "unreleased" }} | 4096 |
| `fuzz_input_formats` | The line-format parser (auto-detect, JSON, syslog, logfmt, CEF, plain). Invariants: any UTF-8 text escaped as a CEF header field, a CEF extension value, or a quoted logfmt value parses back unchanged, and a logfmt value that needs no quoting parses the same quoted and unquoted. Seeds in `fuzz/seeds/fuzz_input_formats/` include 2-, 3-, and 4-byte characters next to escapes and before a trailing backslash. {{ added "unreleased" }} The harness also checks that every decoded event resolves each of its fields the same way through the matcher and through its JSON form, that a logfmt event keeps the first value of a repeated key, and that CEF extensions and syslog message bodies never change the header fields; seeds add repeated keys, an extension named like a header field, and bodies and structured data that forge syslog header fields. {{ added "unreleased" }} | 4096 |
| `fuzz_rule_tune` | False-positive-driven rule tuning over JSON FP and TP corpora. A proposed filter must never fail its own round-trip check. {{ added "unreleased" }} | 65536 |
| `fuzz_draft_groups` | Correlation draft grouping over grouped timed events (`draft_correlation`). A draft must never fail its own round-trip check. {{ added "unreleased" }} | 65536 |
| `fuzz_draft_emit` | Event field names and values written into generated YAML, one JSON event per line: `draft_rule` must never fail its own round-trip check, and the signatures `mine_events` proposes must read back exactly through `parse_schema_signatures`. Seeds in `fuzz/corpus/fuzz_draft_emit/` cover keys with YAML syntax, every YAML line break, control characters, keys over the length limits, and values that YAML would read as another type. {{ added "unreleased" }} | 65536 |
| `fuzz_extract_jq` | jq extract language. | 4096 |
| `fuzz_extract_jsonpath` | JSONPath extract language. | 4096 |
| `fuzz_extract_cel` | CEL extract language. | 4096 |
| `fuzz_template_expand` | The `${source.X}` template expander. Invariant: a string source value spliced into a variable parses back as Sigma text equal to the value with no wildcard, and a source with `wildcards: true` passes it through unchanged. {{ added "unreleased" }} | 4096 |
| `fuzz_include_parse` | Include-directive resolution. | 8192 |
| `fuzz_http_response` | The dynamic-pipeline HTTP-response parsing path. | 65536 |
| `fuzz_fix_key_rename` | `rule lint --fix` key renames across YAML scalar styles: a field key written plain, single-quoted, double-quoted with escapes, or as an explicit `? ` key with a redundant `\|all` must be fixed and read back with the same field name. The first byte selects the style. Seeds in `fuzz/corpus/fuzz_fix_key_rename/` cover escaped quotes, tabs, non-ASCII names, and YAML syntax in keys. {{ added "unreleased" }} | 512 |
| `fuzz_terminal_escape` | The terminal escapers behind `table`, `csv`, and `tsv` cells and JSON on a terminal: escaped text holds no character a terminal acts on, clean text is unchanged, the fast scan agrees with a char-by-char check, and escaped JSON reads back the same value. Seeds in `fuzz/corpus/fuzz_terminal_escape/` cover ANSI, OSC, C1, bidirectional, and separator characters. {{ added "unreleased" }} | 4096 |
| `fuzz_markdown_escape` | The Markdown escaper behind incident bundles, `rule doc`, and the scorecard report: with every GitHub Flavored Markdown extension enabled, an escaped value parses back to one list item, labelled item, heading, bold span, or table cell holding one text run with the original text, a code span with that text, or plain paragraphs with the original lines. Seeds in `fuzz/corpus/fuzz_markdown_escape/` cover headings, links, images, HTML, backtick runs, autolinks, mentions, emoji shortcodes, math, footnotes, wikilinks, lists, tables, the other extension delimiters, a leading byte order mark, and controls. {{ added "unreleased" }} | 2048 |
| `fuzz_mcp_confine` | MCP `--rules-dir` confinement over a fixed tree with a symlink out of the root and one back to its parent: a path that resolves inside stays inside, and behind any path, a file that exists only outside and a name that exists nowhere get the same answer. Unix only. {{ added "unreleased" }} | 512 |
| `fuzz_incident_route` | The MCP daemon client's incident id check and route builder: an accepted id builds only its own incident and bundle routes, and any accepted segment comes back as exactly one path segment with the query unchanged on the base's origin. The input is `<base path>\n<segment>\n<query value>`. {{ added "unreleased" }} | 1024 |
| `fuzz_lint_fix` | Linter auto-fix application and reparsing. Not in the weekly matrix; run manually. Seeds in `fuzz/seeds/fuzz_lint_fix/` cover `expand_without_placeholder` fixes and escaped percent signs. {{ added "unreleased" }} | (default) |
| `fuzz_scorecard_promtext` | Detection scorecard Prometheus text parser. Not in the weekly matrix; run manually. | (default) |
| `fuzz_disposition_record` | Disposition record parsing. Not in the weekly matrix; run manually. | (default) |
| `fuzz_capture_spool` | Disposition capture spool documents (`parse_manifest`, `parse_provenance`, `parse_corpus_events`). | 65536 |
| `fuzz_otlp_logs_decode` | OTLP log ingestion: protobuf decoding of `ExportLogsServiceRequest` (the body of `POST /v1/logs` and the gRPC `LogsService` message) and `logs_request_to_raw_events`, asserting every converted record is valid JSON. Seeds in `fuzz/seeds/fuzz_otlp_logs_decode/` cover every `AnyValue` variant, many attributes, and nesting on both sides of prost's recursion limit. {{ added "0.25.0" }} The harness also checks that `count_log_records` matches the decoded record count and that `LogRecordConverter` stays within its event and request limits and accounts for every record; seeds add a large resource over many records, thousands of empty records, an oversized record, and unknown fields and groups. {{ added "unreleased" }} Both OTLP targets also check that a flattened record's timestamp, severity, trace and span ids, and `resource.` and `scope.` keys hold the record's, its resource's, and its scope's values, and that body and attribute content cannot answer a resource or scope path; seeds forge every such key in the body and the attributes. {{ added "unreleased" }} | 65536 |
| `fuzz_otlp_logs_json` | OTLP/JSON request bodies: `count_log_records_json` must never count fewer records than serde decoding produces, and conversion of what decodes stays within its limits. Seeds cover escaped and duplicate keys, odd shapes, and deep nesting. {{ added "unreleased" }} The count must equal the decoded record count, including for objects written as arrays of their fields, and conversion must build no more than the request budget plus what escaping adds to the last resource and record; seeds add array-encoded and mixed requests. {{ added "unreleased" }} Both OTLP targets also check that a flattened record's timestamp, severity, trace and span ids, and `resource.` and `scope.` keys hold the record's, its resource's, and its scope's values, and that body and attribute content cannot answer a resource or scope path; seeds forge every such key in the body and the attributes. {{ added "unreleased" }} | 65536 |
| `fuzz_line_framer` | The `LineFramer` that cuts stdin, `unix://`, and `POST /api/v1/events` input into lines: the lines must not depend on how the stream is split into reads, every newline must yield one line, and no valid line may pass the cap. The first byte seeds the read boundaries. {{ added "unreleased" }} The whole-body check `POST /api/v1/events` runs first must find an over-long line exactly when framing does. {{ added "unreleased" }} | 4096 |
| `fuzz_host_guard` | `Host` and `Origin` validation shared by the daemon API and the MCP HTTP transport: checks never panic, are deterministic, answer only 400 or 403, and a guard built from a host accepts that host. The input is newline-separated allowed hosts, `Host`, `Origin`, and HTTP/2 authority. {{ added "unreleased" }} | 1024 |
| `fuzz_postgres_select_fields` | PostgreSQL `fields` entries, one per input line, converted in every output format over flat columns and a JSONB column. A query that converts must keep rule content inside quoted identifiers and string literals: outside them its quotes and parentheses balance and it has no `;`, `--`, or `/*`. Seeds in `fuzz/seeds/fuzz_postgres_select_fields/` cover SigmaHQ field lists, aliases, aggregates, reserved words, JSONB paths, and comments, quotes, sub-selects, nested and unknown calls, and unbalanced parentheses. {{ added "unreleased" }} | 1024 |
| `fuzz_postgres_literal` | PostgreSQL string constants. The input is one value: `string_literal` must render it so that a decoder following the PostgreSQL lexer reads it back unchanged with `standard_conforming_strings` on and off. The value is also converted as a detection value, a regex, a keyword, a correlation rule name, and a template rule title, and under both settings every query's constants and quoted identifiers must close where they open, with no `;`, `--`, or `/*` outside them. Seeds in `fuzz/corpus/fuzz_postgres_literal/` include backslashes before quotes and at the end, backslash escape sequences, `LIKE` metacharacters, SigmaHQ Windows paths and command lines, comments, dollar quotes, and Unicode. {{ added "unreleased" }} | 1024 |
| `fuzz_field_keys` | Bounded field-key walks over JSON events (`Event::visit_field_keys`): a walk must stay within its key, length, and byte budget, and `has_any_field` must agree with an unbounded walk. {{ added "unreleased" }} | 16384 |
| `fuzz_risk_config` | Risk configuration parsing. Not in the weekly matrix; run manually. | (default) |
| `fuzz_lucene_frontend` | Lucene reverse-conversion frontend. Not in the weekly matrix; run manually. Seeds in `fuzz/seeds/fuzz_lucene_frontend/` cover plain queries, value groups, and nesting past the depth limit. {{ added "unreleased" }} | (default) |
| `fuzz_stix_pattern` | STIX pattern parsing. Seeds in `fuzz/seeds/fuzz_stix_pattern/` include nested parentheses and `IN` lists, qualifier chains, and observation and comparison chains past their limits. {{ added "unreleased" }} Patterns that parse are evaluated against a bundle of mutually referencing directories and SCOs with `_ref` paths, one SCO at a time and as timestamped observations, and must give the same answer when evaluated again; seeds add `_refs[*]` chains at and past the dereference limit, a long `AND` chain, `FOLLOWEDBY` with `REPEATS` inside `WITHIN`, `START`/`STOP`, `LIKE` segments, and a large `MATCHES` regex. {{ added "unreleased" }} | 4096 |
| `fuzz_taxii_envelope` | TAXII envelope parsing, including object-count, nesting, and string-length limits. Seeds in `fuzz/seeds/fuzz_taxii_envelope/` cover a valid envelope, a truncated envelope, and an oversized envelope. {{ added "0.28.0" }} A seed carries an `email-message` with RFC 2047 encoded-words. {{ added "unreleased" }} | 65536 |
| `fuzz_taxii_headers` | TAXII response header values: `Retry-After`, the HTTP `Date` clock skew, and `X-TAXII-Date-Added-*` timestamps shifted by arbitrary deltas. A shifted timestamp must stay in the RFC 3339 range and equal the value its wire form parses to. The first byte selects the header and the next eight bytes are the delta. Seeds in `fuzz/corpus/fuzz_taxii_headers/` cover huge and overflowing delays, far-future and past dates, and cursors at both ends of the range. {{ added "unreleased" }} | 1024 |
| `fuzz_taxii_dns_records` | SRV and TLSA record selection for TAXII discovery and DANE over arbitrary DNS messages, with a DNSSEC proof state per answer, then TLSA matching against arbitrary certificate bytes. With DNSSEC required, every SRV target kept must be proven Secure, and every target must form a URL. Seeds in `fuzz/corpus/fuzz_taxii_dns_records/` cover SRV sets, `.` and port-0 targets, a target with a slash in its label, TLSA usages 0 to 3 and an unknown one, and a truncated message. {{ added "unreleased" }} | 4096 |
| `fuzz_rstix_email_roundtrip` | `email-message` RFC 2047 decoding and the save and reload round trip: whatever the wire parse accepts must serialize and deserialize to the same object, still validate, and reload unchanged with decoding off, as `FsStore` reads it. The first byte selects a header-only message, one with `subject_enc`, or raw object JSON. Seeds in `fuzz/corpus/fuzz_rstix_email_roundtrip/` cover Latin-1, UTF-8, and ISO-2022-JP words, adjacent words, nested words that decode to another encoded-word or to nothing, and malformed words. {{ added "unreleased" }} Further modes encode the input as Q or B words, which must decode back to it, and repeat it into a 256 KiB header, which must decode within the run's timeout, so quadratic decoding fails; seeds add encoded UTF-8 text and units that open words without closing them. {{ added "unreleased" }} | 8192 |
| `fuzz_rstix_marking` | `MarkingResolver` disclosure over the input parsed as an interop bundle, and over its objects parsed one by one into `Bundle::from_objects`, which skips reference checks. No object or property may be disclosed while a marking it carries is unresolved or claims an unknown TLP level, TLP:RED is never disclosed, and TLP:AMBER+STRICT never reaches a third party. Seeds in `fuzz/corpus/fuzz_rstix_marking/` cover the marking fixtures, predefined TLP ids without definitions, unresolved and cyclic markings on marking definitions, a definition reusing a predefined id, unknown TLP claims, a granular marking on a custom property, and a custom object whose marking ref is not an id. {{ added "unreleased" }} | 16384 |
| `fuzz_rstix_store_load` | `FsStore` loading with one arbitrary file beside a stored object: opening and reloading must succeed, the stored object must load unchanged, at most the arbitrary file is skipped, and whatever loads must write back and load again. The first byte picks the file name and `allow_custom`. With bit `0x40` set the rest is a bundle, which must write back to the same objects and export from a `MemoryStore`, and from an `FsStore` before and after reopening, with the same properties, custom and extension ones included, and the same markings and disclosure decisions. Seeds in `fuzz/corpus/fuzz_rstix_store_load/` cover valid envelopes, several versions written back, a misplaced file, corrupt JSON, an empty file, a bad version, a bad envelope, custom objects, and bundles with custom and extension properties, granular markings on them, a nested top-level extension property, and an `email-message`. {{ added "unreleased" }} | 16384 |
| `fuzz_stix_source` | `format: stix` bundle build at a fixed clock. A successful build must be an object with every observable key as an array and an `indicators` object. Seeds in `fuzz/seeds/fuzz_stix_source/` cover the source fixtures, a truncated bundle, duplicate ids, a 300-indicator bundle, and each unsupported pattern shape. {{ added "0.28.0" }} | 262144 |
| `fuzz_stix_draft` | Rule drafting from a STIX bundle. Bytes are parsed as a bundle or one indicator, simple observables are read out, and `draft_rule_from_values` emits YAML that must parse. Seeds in `fuzz/seeds/fuzz_stix_draft/` cover an indicator, a title and a URL that contain YAML metacharacters, and a truncated object. {{ added "0.28.0" }} | 65536 |
| `fuzz_rstix_parse_bundle` | The `rstix::parse_bundle` STIX bundle parse entrypoint. Seed locally from `tests/fixtures/spec/` or a downloaded ATT&CK bundle (see [rstix: Local MITRE ATT&CK corpus test](../library/rstix.md#rstix-testing-local-mitre-attck-corpus)). A committed seed in `fuzz/seeds/fuzz_rstix_parse_bundle/` carries an `email-message` with RFC 2047 encoded-words. {{ added "unreleased" }} | 65536 |
| `fuzz_rstix_validate_json` | The `rstix::Validator::validate_json_str` Validation Pipeline raw JSON entry (`validate` feature). Seeds in `fuzz/seeds/fuzz_rstix_validate_json/`. | 65536 |
| `fuzz_rstix_store_query` | `MemoryStore` text search with event-derived terms. The first byte picks the match mode and page size and the rest is the search term. Exact matches must be token matches, token matches must be substring matches, results must be sorted and unique, and paging through a result must give the same ids as one unpaged query. Seeds in `fuzz/corpus/fuzz_rstix_store_query/` cover IP and domain prefixes, overlapping and non-ASCII tokens, uppercase terms, an empty term, and paged id prefixes. {{ added "unreleased" }} | 1024 |
| `fuzz_mmdb_record` | MMDB decoding and field projection (`mmdb-enrich` feature): `MmdbDatabase::from_bytes` over arbitrary bytes, then lookups for a fixed set of IPv4 and IPv6 addresses with no projection and with a projection that includes an array index. Seeds in `fuzz/corpus/fuzz_mmdb_record/` cover the synthetic fixtures, a truncated file, a metadata-marker-only file, and a file with corrupted search-tree bytes. {{ added "0.28.0" }} | 65536 |
| `fuzz_dns_answer` | DNS answer formatting and query-name normalization (`dns-enrich` feature): the first input byte selects a record type, the rest goes to `DnsRecordType::format_answers` as a wire-format response, and valid UTF-8 input also goes to `query_name` for that type and for `PTR`. Seeds in `fuzz/corpus/fuzz_dns_answer/` cover one response per stub-zone case, a truncated response, a compression-pointer loop, a response with 300 answers, and key inputs with long labels, IDNA text, and IPv6 literals. {{ added "0.28.0" }} | 4096 |
| `fuzz_ruleset_resolve` | Named ruleset resolution: the first input byte selects a spec, overlay list, or selector; `validate_spec` and `resolve_loaded` then run against embedded fixture rules with the inline-only overlay loader. Seeds in `fuzz/seeds/fuzz_ruleset_resolve/` cover each mode, an invalid glob, deeply nested custom attributes, a 240-element tag list, a null patch, and unknown keys at every level. {{ added "0.28.0" }} | 4096 |
| `fuzz_ocsf_sidecar` | Dedup sidecar OCSF serialization, risk-event mapping, and webhook JSON bodies. Arbitrary JSON goes to `dedup_summary_finding_opts` and, when it is a risk event, to `risk_event_finding_opts`, for schema `1.1.0` or `1.3.0`. The same bytes are rendered with `render_webhook_body`, so `${detection.ocsf}` and `${correlation.ocsf}` are validated, including a reference inside a string. Seeds in `fuzz/corpus/fuzz_ocsf_sidecar/` cover those shapes. The `${source.X}` expander does not see webhook placeholders, so the seeds live on this target. {{ added "0.28.0" }} | 8192 |
| `fuzz_correlation_absence` | Absence correlation state: hits, clock advances, finalize, and snapshot round trips. The input selects an embedded rule collection or supplies its own, then drives `process_event_at_for_tenant`, `advance_clock`, `finalize`, and `export_state`/`import_state`. Invariants: no panic, the pending-group counter matches introspection, finalize clears every pending obligation, and a snapshot round trip exports identical JSON. Seeds in `fuzz/seeds/fuzz_correlation_absence/` cover ordered login without MFA, a B before A under `temporal`, tumbling, deadman, negated and positive disjunctions, a chained parent, and snapshot round trips. {{ added "unreleased" }} | 8192 |
| `fuzz_correlation_chain` | Chained correlations: `value_count` (single and composite fields), `value_sum`, `value_avg`, `value_percentile`, `value_median`, aliased `event_count`, and `temporal` parents over child correlations, under sliding, tumbling, and session windows. The input selects an embedded collection or supplies its own, then feeds a stream of events. Invariants: no panic, processing the stream one event at a time and in batches yields identical results, and a `value_count` result never reports fewer than one distinct value. Seeds in `fuzz/seeds/fuzz_correlation_chain/` cover each embedded parent. {{ added "unreleased" }} | 8192 |

All targets live under [`fuzz/fuzz_targets/`](https://github.com/timescale/rsigma/tree/main/fuzz/fuzz_targets). The shared `Cargo.toml` is `fuzz/Cargo.toml`; it depends on `rsigma-parser`, `rsigma-eval`, `rsigma-convert`, `rsigma-runtime` (with `logfmt`, `cef`, `otlp`, `mmdb-enrich`, `dns-enrich`, and `stix-source` features), `prost`, and `rstix` (with `serde`, `pattern`, `validate`, `taxii`, `store`, `store-fs`, and `marking` features).

## Run one target locally

Prefer the pinned nightly from CI (`FUZZ_TOOLCHAIN` in `.github/workflows/fuzz.yml`, currently `nightly-2026-07-23`). Floating `nightly` can fail under ASan:

```bash
rustup toolchain install nightly-2026-07-23 --profile minimal --component llvm-tools-preview
cargo +nightly-2026-07-23 install cargo-fuzz --locked
```

Then from the workspace root:

```bash
cargo +nightly-2026-07-23 fuzz run fuzz_parse_yaml -- -max_len=8192 -max_total_time=60
```

`-max_total_time=60` runs for one minute; drop it for an open-ended loop. Run output prints `cov:` increments as new branches are discovered; a crash dumps the offending corpus entry under `fuzz/artifacts/<target>/crash-<hash>`.

## Reproducing a crash

```bash
cargo +nightly-2026-07-23 fuzz run fuzz_parse_yaml fuzz/artifacts/fuzz_parse_yaml/crash-deadbeef...
```

You can also point a regular test at the offending bytes. Reducing the input via `cargo fuzz tmin <target> <crash-path>` before filing an issue is appreciated.

## Adding a new harness

1. Create `fuzz/fuzz_targets/fuzz_<name>.rs`:

   ```rust
   #![no_main]
   use libfuzzer_sys::fuzz_target;

   fuzz_target!(|data: &[u8]| {
       let Ok(s) = std::str::from_utf8(data) else { return; };
       let _ = rsigma_parser::parse_sigma_yaml(s);
   });
   ```

2. Register it in `fuzz/Cargo.toml`:

   ```toml
   [[bin]]
   name = "fuzz_<name>"
   path = "fuzz_targets/fuzz_<name>.rs"
   doc = false
   ```

3. Add an entry to the matrix in `.github/workflows/fuzz.yml`:

   ```yaml
   - target: fuzz_<name>
     max_len: 4096
   ```

4. Open a PR. The first weekly run will exercise the new harness for the default duration (180 seconds per target; tune via `workflow_dispatch` input).

## When to fuzz

Add a harness when you accept untrusted input and the parsing or matching code is non-trivial:

- A new input format (CEF, EVTX, …): add to `fuzz_input_formats` or a sibling.
- A new extract language: mirror the `fuzz_extract_*` targets.
- A new dynamic-source data format: extend `fuzz_pipeline_sources_yaml` or `fuzz_http_response`.
- A new binary lookup format: mirror `fuzz_mmdb_record`.
- A new condition operator: extend `fuzz_condition`.
- A new stateful correlation shape: extend `fuzz_correlation_absence`, or `fuzz_correlation_chain` for correlations over correlations.

Differential fuzz harnesses (`fuzz_eval_matcher_diff`) are the canonical guard against matcher-optimizer regressions; when you touch `optimize_any_of` or the Aho-Corasick fast path, run the diff harness before opening a PR.

## Corpus

Seed corpora are committed under `fuzz/seeds/<target>/`. Each run uploads `fuzz/corpus/<target>` as a workflow artifact named `fuzz-corpus-<target>`, kept for 90 days. The corpus is not in the Actions cache, which evicts an entry used once a week before the next run.

Any workflow run in the repository can upload an artifact with that name, including a pull request's, so `scripts/fuzz_corpus_restore.py` picks the corpus to start from with care. It takes the artifact only from the newest completed `schedule` or `workflow_dispatch` run of the `Fuzz` workflow on the default branch whose head repository is this one; a pull request run, a fork's run on a branch named `main`, a dispatch from another branch, and other workflows never feed the next run. It checks the download against the artifact's recorded SHA-256 digest and extracts only regular files with plain names, refusing directories, symlinks, and path separators. A corpus with more than 50,000 files, a file over 1 MiB, or more than 256 MiB in total is skipped with a warning, and the run starts from the committed inputs; files already in `fuzz/corpus/<target>` are kept. A GitHub API call that fails with a server error, a rate limit, or a dropped connection is tried up to four times; if the restore still fails, the job fails and uploads no corpus, so the trusted corpus is not replaced by the committed inputs alone. `python3 scripts/fuzz_corpus_restore_test.py` tests the selection, extraction, and retries, and the CI `Check` job runs it. {{ added "unreleased" }} On failure, crashes upload as a workflow artifact named `fuzz-crashes-<target>`. Download a crash artifact to reproduce locally with `cargo fuzz run <target> path/to/crash`.

## See also

- [Testing](testing.md) for the conventional test tiers.
- [Security Hardening](../reference/security.md) for the input-size and depth caps that the fuzz harnesses verify cannot be exceeded.
- The cargo-fuzz book: <https://rust-fuzz.github.io/book/cargo-fuzz.html>.
