---
description: "Reference for Sigma custom_attributes that RSigma recognizes: rsigma engine and correlation overrides and backend hints, set per rule in YAML."
---

# Custom Attributes

Sigma rules accept a `custom_attributes:` mapping for engine and backend hints that aren't part of the core Sigma spec. RSigma recognizes two namespaces:

- `rsigma.*`: engine and correlation behavior, mostly per-rule overrides of `engine eval` and `engine daemon` CLI flags.
- `postgres.*`: PostgreSQL/TimescaleDB backend routing, used by `backend convert -t postgres` to put specific rules on specific tables, schemas, or databases.

CLI flags and library API calls always take precedence over `custom_attributes` values. Engine-level attributes (`rsigma.timestamp_field`, `rsigma.suppress`, `rsigma.action`) apply only when the CLI did not already set the corresponding flag. Per-correlation attributes always override engine defaults for that rule.

## `rsigma.*` attributes

| Attribute | Effect | Equivalent CLI flag | Scope |
|-----------|--------|---------------------|-------|
| `rsigma.timestamp_field` | Prepends a field name to the timestamp extraction priority list. Default list: `@timestamp`, `timestamp`, `syslog.timestamp`, `EventTime`, `TimeCreated`, `eventTime`. The syslog header timestamp, `syslog.timestamp`, is in the default list. {{ added "0.29.0" }} | `--timestamp-field` | Engine |
| `rsigma.suppress` | Suppression window for repeated correlation alerts. Duration string: `5m`, `1h`, `30s`. | `--suppress` | Engine + per-correlation |
| `rsigma.action` | Post-fire action: `alert` (keep state, re-alert) or `reset` (clear window). | `--action` | Engine + per-correlation |
| `rsigma.window` | Correlation window mode: `sliding`, `tumbling`, or `session`. Overrides `correlation.window`. See [Correlation Rules](../guide/correlations.md#time-windows). {{ added "0.29.0" }} | None | Per-correlation |
| `rsigma.gap` | Inactivity gap that closes a session window. Duration string: `5m`, `30s`. Required with `rsigma.window: session`. On any other window mode, a gap set by a pipeline or overlay is dropped, and one written in the rule is an error. Overrides `correlation.gap`. {{ added "0.29.0" }} | None | Per-correlation |
| `rsigma.include_event` | Embed the full event JSON in detection output for this rule. `"true"` or `"false"`. | `--include-event` | Per-rule |
| `rsigma.correlation_event_mode` | Correlation event inclusion: `none`, `full` (deflate-compressed bodies), `refs` (timestamp + ID only). On a chained parent, also makes its child correlations retain events for it, while their own output keeps their own mode. {{ added "0.28.0" }} | `--correlation-event-mode` | Per-correlation |
| `rsigma.max_correlation_events` | Cap on events stored per correlation window for this rule. Integer. On a chained parent, also raises its child correlations' retention cap to at least this value. {{ added "0.28.0" }} | `--max-correlation-events` | Per-correlation |
| `rsigma.max_group_entries` | Cap on retained entries within a single group's window state for this rule (timestamps, value pairs, or per-rule hits). Oldest entries are dropped; session windows keep their span anchor. Integer, quoted. Without it or the flag, the cap is 10,000, raised to one more than the largest threshold of an `event_count` or `value_count` condition. {{ added "0.29.0" }} For `value_count` an entry is a distinct value, and for the temporal types hits in the same second are one entry. {{ added "0.29.0" }} | `--max-group-entries` | Per-correlation |
| `rsigma.absence_grace` | Delay past an absence correlation's deadline before it fires. Duration string such as `30s`; `0s` is allowed and is the default. Read at compile time, so it works at the top level, in this block, and from pipelines and overlays. An unparseable value on an absence correlation is a compile error; on any other correlation it has no effect. See [Missing events and silent entities](../guide/correlations.md#missing-events-and-silent-entities). {{ added "0.29.0" }} | None | Per-correlation |
| `rsigma.absence_max_lag` | How long an absence correlation's due deadline may be held while a negated log source lags behind the tenant clock. Duration string such as `10m`; `0s` never holds a deadline. Without it or the flag, a deadline fires as soon as the tenant clock passes the deadline plus grace. Read at compile time like `rsigma.absence_grace`. An unparseable value on an absence correlation is a compile error and is ignored on any other correlation; `rule lint` reports it as `invalid_absence_max_lag`, and a valid value on a non-absence correlation as `absence_attribute_without_absence`. See [Sources that lag behind the others](../guide/correlations.md#sources-that-lag-behind-the-others). {{ added "unreleased" }} | `--absence-max-lag` | Per-correlation |
| `rsigma.absence_retract` | How long after its deadline a fired absence alert can be retracted by a late negated hit. Duration string such as `1h`. Unset disables retraction unless the flag sets a default. Read at compile time like `rsigma.absence_grace`. An unparseable value on an absence correlation is a compile error and is ignored on any other correlation; `rule lint` reports it as `invalid_absence_retract`, and a valid value on a non-absence correlation as `absence_attribute_without_absence`. See [Retracting a fired alert](../guide/correlations.md#retracting-a-fired-alert). {{ added "unreleased" }} | `--absence-retract` | Per-correlation |
| `rsigma.exemplars` | Embedded example events that should or should not match this rule. The engine never interprets them at match time; [`rule test`](../cli/rule/test.md) executes them. | `rule test` | Per-rule |

### Example: keep full events for a brute-force rule, default for everything else

```yaml
title: Brute force login
id: aaaa1111-2222-3333-4444-555555555555
correlation:
    type: event_count
    rules: [failed_login]
    group-by: [User]
    timespan: 5m
    condition: { gte: 5 }
custom_attributes:
    rsigma.correlation_event_mode: "full"
    rsigma.max_correlation_events: 50
```

### Example: longer suppression for a noisy rule

```yaml
title: PowerShell execution
custom_attributes:
    rsigma.suppress: 30m
```

## `rsigma.exemplars`

{{ added "0.22.0" }}

A list of machine-verifiable example events on a detection or correlation rule. Nested `custom_attributes.rsigma.exemplars` wins over a top-level dotted `rsigma.exemplars` key, matching the parser's existing custom-attribute precedence. Filter rules must not carry exemplars.

```yaml
custom_attributes:
    rsigma.exemplars:
        - name: whoami fires
          expect: match
          event:
              CommandLine: whoami /all
        - name: benign hostname
          expect: no-match
          event:
              CommandLine: hostname
```

Each entry accepts exactly these keys:

| Key | Required | Value |
|-----|----------|-------|
| `name` | no | Display name, unique within the rule. Defaults to the 0-based list index. |
| `expect` | yes | `match` or `no-match`. |
| `event` | detection rules | The example event as a mapping. |
| `events` | correlation rules | A sequence of `{ offset, event }` entries. |

Exactly one of `event` or `events` must be present, and the payload must match the host rule kind. The list itself must not be empty, and unknown keys are rejected. All of these constraints are checked statically by the [`exemplar_shape` and `exemplar_wrong_rule_kind`](lint-rules.md) lint rules and again by `rule test` before execution.

Correlation rules use a timestamped `events` sequence. Each `offset` is a relative duration string (`0s`, `30s`, `5m`) parsed by the existing timespan parser and applied from a fixed base timestamp; offsets must be non-decreasing:

```yaml
custom_attributes:
    rsigma.exemplars:
        - name: burst of failures
          expect: match
          events:
              - offset: 0s
                event: { EventType: failed_login, User: alice }
              - offset: 30s
                event: { EventType: failed_login, User: alice }
```

Every exemplar runs with fresh engine state. Detection exemplars evaluate the target rule plus the source collection's filters. Correlation exemplars load the full collection, including referenced detections and filters. Results are attributed by rule `id` when present and by title otherwise; an ambiguous fallback title is a configuration error. Optional `-p` pipelines use the production collection-loading APIs. No logsource routing is enabled implicitly.

A structurally valid `expect: match` exemplar satisfies ADS validation presence when `rsigma.ads.validation` prose is absent (`N executable exemplar(s)`). That is metadata presence, not execution proof. Only a passing [`rule test`](../cli/rule/test.md) proves the current rule still matches.

A ruleset overlay can set or append `rsigma.exemplars` without editing the vendor rule file. The resolver validates the resulting exemplars with the rule's kind, so a broken overlay fails resolution before `rule test` runs. See [Rulesets](../guide/rulesets.md#overlays). {{ added "0.28.0" }}

## ADS detection-strategy attributes (`rsigma.ads.*`)

The `rsigma.ads.*` namespace carries the [Palantir Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) sections that a Sigma rule has no standard home for. These values are pure documentation: the engine never interprets them, so they carry zero runtime cost. A ruleset overlay can set or append these attributes, and the resolver validates every touched `rsigma.ads.*` key except `rsigma.ads.exempt`. {{ added "0.28.0" }} Four of the nine ADS sections reuse standard fields (`description` for the goal, `attack.*` `tags` for the categorization, `falsepositives`, and `level` for the priority); the rest live here.

| Attribute | ADS section | Value shape |
|-----------|-------------|-------------|
| `rsigma.ads.strategy` | Strategy abstract | scalar (prose) |
| `rsigma.ads.technical_context` | Technical context | scalar (prose) |
| `rsigma.ads.blind_spots` | Blind spots and assumptions | sequence |
| `rsigma.ads.validation` | Validation (true-positive recipe) | scalar (prose) |
| `rsigma.ads.priority` | Priority rationale (alongside `level`) | scalar (prose) |
| `rsigma.ads.response` | Response plan | sequence |
| `rsigma.ads.exempt` | Opt out of ADS enforcement for this rule | `true`/`false` |

### Example: a fully documented detection

```yaml
title: Whoami execution
description: Detects whoami execution, a common discovery step.
status: stable
tags:
    - attack.execution
falsepositives:
    - Administrators enumerating their own privileges
custom_attributes:
    rsigma.ads.strategy: Watch process creation for the whoami binary.
    rsigma.ads.technical_context: Requires process_creation telemetry with CommandLine.
    rsigma.ads.blind_spots:
        - Renamed whoami binaries evade the image match.
    rsigma.ads.validation: Run whoami in a lab and confirm the rule fires.
    rsigma.ads.priority: Medium because discovery sits mid-kill-chain.
    rsigma.ads.response:
        - Confirm the user and host.
```

Report or scaffold these sections with [`rsigma rule doc`](../cli/rule/doc.md), enforce them in CI with the `ads:` block documented in the [lint-rule reference](lint-rules.md#ads-detection-strategy-metadata-11), and read the full workflow in the [Detection Strategy guide](../guide/detection-strategy.md).

## `postgres.*` attributes

Used by `backend convert -t postgres`. The precedence is, from highest to lowest:

1. Rule-level `custom_attributes` (`postgres.table`, `postgres.schema`, `postgres.database`).
2. Pipeline `set_state` (`key: table`, `key: schema`, `key: database`).
3. CLI backend options (`-O table=...`, `-O schema=...`, `-O database=...`).
4. Backend defaults (`security_events`, no schema, no database).

| Attribute | Effect |
|-----------|--------|
| `postgres.table` | Override the target table for this rule. Generated SQL uses the override instead of `security_events`. |
| `postgres.schema` | Set the PostgreSQL schema for this rule. Useful for multi-tenant setups. |
| `postgres.database` | Connection-level metadata used by some output formats. |

### Example: route a process_creation rule to a dedicated table

```yaml
title: Process Creation
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
custom_attributes:
    postgres.table: process_events
    postgres.schema: siem
```

The generated SQL targets `siem.process_events` instead of the default `security_events`.

## Names that match a standard key

{{ added "0.29.0" }}

A custom attribute named after a standard key of a detection, correlation, or filter rule (such as `title`, `level`, `correlation`, or `filter`), or after the collection key `action`, never sets that key. Inside the `custom_attributes:` block, the parser keeps it as a custom attribute and reports a `CustomAttribute` warning, the same for all three document kinds. A top-level key that is standard only for another document kind, such as the `logsource` an `action: global` template merges into a correlation, is kept as a custom attribute without a warning. When RSigma writes a rule back out (for example `ruleset build` or reverse conversion), such an attribute goes under the `custom_attributes:` block so it reads back unchanged; every other custom attribute stays a top-level key. Ruleset overlays refuse to set these names.

## Writing attributes back out

{{ added "0.29.0" }}

When RSigma writes a rule back out (`ruleset build`, reverse conversion, drafts, and the rules it stages for sigma-cli), every custom attribute reads back as the same value:

- A YAML tag such as `!foo` keeps its name. Every byte outside the URI characters libyaml and PyYAML both accept in a tag (ASCII letters and digits and `-_;/?:@&=+$.~*'()`) is percent-encoded, so `!a b` is written `!a%20b`, and `!`, `#`, `,`, `[`, `]`, `{`, `}`, line breaks, and non-ASCII characters are encoded too. YAML readers decode the escapes, so the tag reads back unchanged.
- A key of 1024 bytes or more is written in the explicit `? key` form, because YAML readers do not read a longer implicit key. The same applies to logsource keys, detection and selection names, and correlation aliases.
- A mapping key that is itself a mapping, a sequence, or a tagged value is written in YAML flow style, for example `{a: b}: 1`.

Each document RSigma writes for `ruleset build` or for sigma-cli is parsed again and must read back with the same id, name, title, and custom attributes. A value YAML cannot carry fails that check with an error naming the rule instead of being written: a tag on a value that is already tagged, or a tag holding a NUL character, which libyaml reads as the end of the tag. Parsing YAML never produces either; only a library caller can build one.

## Other namespaces

The `custom_attributes:` mapping is namespace-aware: only `rsigma.*` and `postgres.*` are interpreted by the engine and PostgreSQL backend. Other namespaces survive parsing but have no behavior attached, so a typo like `rsima.suppress` is silent. Always lint with [`rule lint`](../cli/rule/lint.md), which flags unknown `rsigma.*` and `postgres.*` keys.

## See also

- [`engine eval`](../cli/engine/eval.md) and [`engine daemon`](../cli/engine/daemon.md) for the matching CLI flags.
- [Processing Pipelines: custom attributes](../guide/processing-pipelines.md#custom-attributes-rsigma-and-postgres) for setting these via `set_custom_attribute` instead of writing them per rule.
- [Rule Conversion: custom table per rule](../guide/rule-conversion.md#custom-table-per-rule) for the PostgreSQL routing flow.
- [`rsigma-eval` README: custom attributes](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/README.md#custom-attributes-rsigma) for the library API.
